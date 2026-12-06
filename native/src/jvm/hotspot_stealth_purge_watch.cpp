#include "hotspot_stealth_internal.hpp"
#include "noc/bridge_state.hpp"
#include "noc/heap_sweep.hpp"
#include "noc/hotspot_structs.hpp"
#include "noc/jvmti_guard.hpp"
#include "noc/masked_gref.hpp"
#include "noc/win_guard.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

namespace noc::stealth {
namespace {

using noc::stealth::internal::clear_exc;
using noc::stealth::internal::stealth_mutex;
struct HolderWatchState {
    detail::MaskedGlobalRef target_ref;
    detail::MaskedGlobalRef field_cls_ref;
    jfieldID field_id{nullptr};
    jlong field_offset{0};
    jlong expected_raw{0};
    detail::MaskedGlobalRef expected_obj_ref;
    std::uint8_t width{4};
    bool is_ref_field{false};
    bool active{false};
    std::uint64_t armed_gc_epoch{0};
};

struct HolderMirrorEntry {
    detail::MaskedGlobalRef player_ref;
    detail::MaskedGlobalRef inventory_ref;
    detail::MaskedGlobalRef entity_data_ref;
    detail::MaskedGlobalRef blade_stack_ref;
    detail::MaskedGlobalRef callback_ref;
    jint authorized_slot{-1};
};

HolderWatchState holder_watch{};
std::vector<HolderMirrorEntry> holder_mirrors;

void clear_holder_watch_refs_locked(JNIEnv* jni) {
    holder_watch.target_ref.clear(jni);
    holder_watch.field_cls_ref.clear(jni);
    holder_watch.expected_obj_ref.clear(jni);
    holder_watch.field_id = nullptr;
    holder_watch.field_offset = 0;
    holder_watch.expected_raw = 0;
    holder_watch.width = 4;
    holder_watch.is_ref_field = false;
    holder_watch.active = false;
    holder_watch.armed_gc_epoch = 0;
}

jlong resolve_watch_word_and_addr(JNIEnv* jni, jobject target_ref, jfieldID fid, jlong field_offset,
        bool is_ref, jobject expected_obj, jlong expected_raw,
        std::uintptr_t* out_addr, std::uint64_t* out_word) {
    std::uintptr_t oop = 0;
    if (!hotspot::read_mem_safe(reinterpret_cast<std::uintptr_t>(target_ref), &oop, sizeof(oop))
            || oop < 0x10000) {
        return -2;
    }
    const std::uintptr_t addr = oop + static_cast<std::uintptr_t>(field_offset);
    std::uint64_t exp_word = static_cast<std::uint64_t>(expected_raw);
    if (is_ref) {
        if (expected_obj != nullptr && fid != nullptr) {
            jobject cur = jni->GetObjectField(target_ref, fid);
            if (cur == nullptr || jni->IsSameObject(cur, expected_obj) != JNI_TRUE) {
                jni->SetObjectField(target_ref, fid, expected_obj);
            }
            if (cur != nullptr) jni->DeleteLocalRef(cur);
            clear_exc(jni);
            std::uint32_t coop = 0;
            if (!hotspot::read_mem_safe(addr, &coop, sizeof(coop)) || coop == 0) return -3;
            exp_word = coop;
        } else {
            exp_word = 0;
        }
    }
    *out_addr = addr;
    *out_word = exp_word;
    return 0;
}

jlong arm_or_refresh_holder_field_watch(JNIEnv* jni, jobject target_obj, jobject field_obj,
        jobject expected_obj, jlong field_offset, jlong expected_raw) {
    if (jni == nullptr) return -1;
    // Disarm path
    if (field_offset == 0 && target_obj == nullptr) {
        {
            std::lock_guard<std::mutex> lock(stealth_mutex);
            clear_holder_watch_refs_locked(jni);
        }
        platform::disarm_holder_watchpoint();
        return 0;
    }

    // GC-refresh path
    if (target_obj == nullptr && field_offset < 0) {
        for (int attempt = 0; attempt < 3; ++attempt) {
            std::uintptr_t addr = 0;
            std::uint64_t exp_word = 0;
            std::uint8_t width = 4;
            std::uint64_t cur_epoch = 0;
            {
                std::lock_guard<std::mutex> lock(stealth_mutex);
                if (!holder_watch.active || holder_watch.target_ref.empty()) return 0;
                cur_epoch = platform::get_gc_epoch();
                if (!platform::holder_watchpoint_needs_rearm() && cur_epoch == holder_watch.armed_gc_epoch) {
                    return 2;
                }
                if (platform::is_gc_in_progress()) return 3;
                const jlong rc = resolve_watch_word_and_addr(jni, holder_watch.target_ref.decode(), holder_watch.field_id,
                        holder_watch.field_offset, holder_watch.is_ref_field, holder_watch.expected_obj_ref.decode(),
                        holder_watch.expected_raw, &addr, &exp_word);
                if (rc != 0) return rc;
                width = holder_watch.width;
            }
            if (platform::arm_holder_watchpoint(addr, exp_word, width, cur_epoch)) {
                std::lock_guard<std::mutex> lock(stealth_mutex);
                if (holder_watch.active) {
                    holder_watch.armed_gc_epoch = cur_epoch;
                }
                return platform::is_gc_in_progress() ? 3 : 1;
            }
        }
        return -4;
    }

    if (target_obj == nullptr || field_offset < 8 || field_offset > 4096) return -1;

    detail::MaskedGlobalRef target_gref;
    if (!target_gref.reset(jni, target_obj)) {
        clear_exc(jni);
        return -5;
    }
    detail::MaskedGlobalRef exp_gref;
    if (expected_obj != nullptr && !exp_gref.reset(jni, expected_obj)) {
        target_gref.clear(jni);
        clear_exc(jni);
        return -5;
    }

    jfieldID fid = nullptr;
    detail::MaskedGlobalRef decl_cls_gref;
    if (field_obj != nullptr) {
        fid = jni->FromReflectedField(field_obj);
        jclass obj_cls = jni->GetObjectClass(target_obj);
        if (obj_cls != nullptr) {
            decl_cls_gref.reset(jni, obj_cls);
            jni->DeleteLocalRef(obj_cls);
        }
        clear_exc(jni);
    }

    const bool is_ref = (!exp_gref.empty()) || (fid != nullptr && expected_raw == -1LL);
    std::uint64_t armed_epoch = 0;
    bool armed = false;
    jlong last_rc = 0;
    for (int attempt = 0; attempt < 3; ++attempt) {
        const std::uint64_t cur_epoch = platform::get_gc_epoch();
        if (platform::is_gc_in_progress()) {
            last_rc = -6;
            break;
        }
        std::uintptr_t addr = 0;
        std::uint64_t exp_word = 0;
        last_rc = resolve_watch_word_and_addr(jni, target_gref.decode(), fid, field_offset,
                is_ref, exp_gref.decode(), expected_raw, &addr, &exp_word);
        if (last_rc != 0) break;
        if (platform::arm_holder_watchpoint(addr, exp_word, 4, cur_epoch)) {
            armed_epoch = cur_epoch;
            armed = true;
            break;
        }
        last_rc = -6;
    }
    if (!armed) {
        target_gref.clear(jni);
        exp_gref.clear(jni);
        decl_cls_gref.clear(jni);
        return last_rc != 0 ? last_rc : -6;
    }

    {
        std::lock_guard<std::mutex> lock(stealth_mutex);
        clear_holder_watch_refs_locked(jni);
        holder_watch.target_ref = std::move(target_gref);
        holder_watch.field_cls_ref = std::move(decl_cls_gref);
        holder_watch.field_id = fid;
        holder_watch.field_offset = field_offset;
        holder_watch.expected_raw = expected_raw;
        holder_watch.expected_obj_ref = std::move(exp_gref);
        holder_watch.width = 4;
        holder_watch.is_ref_field = is_ref;
        holder_watch.armed_gc_epoch = armed_epoch;
        holder_watch.active = true;
    }
    return 1;
}

bool is_protected_purge_sig(const char* sig) {
    if (sig == nullptr || *sig == '\0') return true;
    if (std::strcmp(sig, "Ljava/lang/ThreadLocal$ThreadLocalMap$Entry;") == 0) return false;
    static constexpr const char* kProtected[] = {
        "Ljava/lang/", "Ljava/util/", "Ljava/nio/", "Ljava/io/", "Ljava/net/",
        "Ljavax/", "Lsun/", "Ljdk/", "Lcom/sun/",
        "Lit/unimi/", "Lcom/google/",
        "Lnet/minecraft/", "Lnet/minecraftforge/", "Lcom/mojang/", "Lcpw/mods/", "Lnet/minecrell/",
        "Lorg/apache/", "Lorg/slf4j/", "Lorg/spongepowered/", "Lorg/lwjgl/", "Lorg/objectweb/", "Lorg/junit/",
        "Lio/netty/", "Lscorn/noc/"
    };
    for (const char* k : kProtected) {
        if (std::strncmp(sig, k, std::strlen(k)) == 0) return true;
    }
    return false;
}

bool is_safe_purge_array_sig(const char* sig) {
    if (sig == nullptr || sig[0] != '[' || sig[1] != 'L') return false;
    // Never null-punch [Ljava/lang/Object; (ArrayList/FastUtil backing arrays) or engine/library arrays.
    return !is_protected_purge_sig(sig + 1);
}

bool is_purge_snapshot_sig(const char* sig) {
    if (sig == nullptr) return false;
    static constexpr const char* kSigs[] = {
        "Lnet/minecraft/world/entity/Entity;",
        "Lnet/minecraft/world/entity/EntityType;",
        "Lnet/minecraft/world/level/Level;",
        "Lnet/minecraft/server/level/ServerLevel;",
        "Lnet/minecraft/client/multiplayer/ClientLevel;",
        "Lnet/minecraft/nbt/CompoundTag;",
        "Lnet/minecraft/world/phys/Vec3;",
        "Lorg/joml/Vector3f;",
        "Ljava/util/UUID;",
        "Ljava/lang/String;",
        "[J",
        "[I"
    };
    for (const char* s : kSigs) {
        if (std::strcmp(sig, s) == 0) return true;
    }
    return false;
}

jlong purge_oop_references(JNIEnv* jni, jvmtiEnv* tag_env, jobject target) {
    if (jni == nullptr || tag_env == nullptr || target == nullptr) return 0;
    static std::mutex purge_mutex;
    std::lock_guard<std::mutex> purge_lock(purge_mutex);
    constexpr jlong kPurgeTargetTag = 0x4E4F435055524731LL;
    constexpr jlong kPurgeRefTag = 0x4E4F435055524732LL;
    constexpr jlong kPurgeThreadTag = 0x4E4F435055524733LL;
    jlong prev_target_tag = 0;
    const jvmtiError get_tag_err = tag_env->GetTag(target, &prev_target_tag);
    if (get_tag_err != JVMTI_ERROR_NONE) return -1;

    if (!detail::try_acquire_stw_walk(true)) {
        return 0;
    }
    struct ScopedPurgeStw {
        bool did_stw{false};
        std::uint64_t start_ms{0};
        std::uint64_t end_ms{0};
        ~ScopedPurgeStw() noexcept { detail::release_stw_walk(start_ms, end_ms, did_stw); }
    } stw_release{};

    if (tag_env->SetTag(target, kPurgeTargetTag) != JVMTI_ERROR_NONE) return -1;

    struct PurgeScanState {
        int ref_count{0};
        int thread_count{0};
        int jni_global_hits{0};
    } scan_state{};

    jvmtiHeapCallbacks hc{};
    hc.heap_reference_callback = [](jvmtiHeapReferenceKind ref_kind, const jvmtiHeapReferenceInfo*,
            jlong, jlong, jlong, jlong* tag_ptr, jlong* referrer_tag_ptr, jint, void* ud) -> jint {
        auto* st = static_cast<PurgeScanState*>(ud);
        if (ref_kind == JVMTI_HEAP_REFERENCE_JNI_GLOBAL && tag_ptr != nullptr && *tag_ptr == kPurgeTargetTag) {
            ++st->jni_global_hits;
            return JVMTI_VISIT_OBJECTS;
        }
        if (tag_ptr != nullptr && *tag_ptr == kPurgeTargetTag
                && referrer_tag_ptr != nullptr && *referrer_tag_ptr == 0) {
            if (ref_kind == JVMTI_HEAP_REFERENCE_FIELD
                    || ref_kind == JVMTI_HEAP_REFERENCE_STATIC_FIELD
                    || ref_kind == JVMTI_HEAP_REFERENCE_ARRAY_ELEMENT) {
                if (st->ref_count < 1024) {
                    *referrer_tag_ptr = kPurgeRefTag;
                    ++st->ref_count;
                }
            } else if (ref_kind == JVMTI_HEAP_REFERENCE_STACK_LOCAL
                    || ref_kind == JVMTI_HEAP_REFERENCE_JNI_LOCAL
                    || ref_kind == JVMTI_HEAP_REFERENCE_THREAD) {
                if (st->thread_count < 32) {
                    *referrer_tag_ptr = kPurgeThreadTag;
                    ++st->thread_count;
                }
            }
        }
        return JVMTI_VISIT_OBJECTS;
    };
    stw_release.start_ms = static_cast<std::uint64_t>(GetTickCount64());
    const jvmtiError fr_err = tag_env->FollowReferences(0, nullptr, nullptr, &hc, &scan_state);
    stw_release.end_ms = static_cast<std::uint64_t>(GetTickCount64());
    stw_release.did_stw = true;
    tag_env->SetTag(target, prev_target_tag);
    if (fr_err != JVMTI_ERROR_NONE) return -2;

    {
        jint tcnt = 0;
        jobject* tobjs = nullptr;
        const jlong qtt = kPurgeThreadTag;
        if (tag_env->GetObjectsWithTags(1, &qtt, &tcnt, &tobjs, nullptr) == JVMTI_ERROR_NONE && tobjs != nullptr) {
            jclass thr_cls = jni->FindClass("java/lang/Thread");
            jmethodID get_name = thr_cls != nullptr
                    ? jni->GetMethodID(thr_cls, "getName", "()Ljava/lang/String;") : nullptr;
            clear_exc(jni);
            for (jint ti = 0; ti < tcnt; ++ti) {
                jobject tobj = tobjs[ti];
                if (tobj == nullptr) continue;
                tag_env->SetTag(tobj, 0);
                if (thr_cls != nullptr && get_name != nullptr && jni->IsInstanceOf(tobj, thr_cls) == JNI_TRUE) {
                    auto jname = static_cast<jstring>(jni->CallObjectMethod(tobj, get_name));
                    bool prot = true;
                    if (!jni->ExceptionCheck() && jname != nullptr) {
                        const char* cname = jni->GetStringUTFChars(jname, nullptr);
                        if (cname != nullptr) {
                            prot = std::strcmp(cname, "main") == 0 || std::strcmp(cname, "Render thread") == 0
                                    || std::strcmp(cname, "Server thread") == 0
                                    || std::strcmp(cname, "Attach Listener") == 0
                                    || std::strcmp(cname, "DestroyJavaVM") == 0
                                    || std::strcmp(cname, "Notification Thread") == 0
                                    || std::strcmp(cname, "Common-Cleaner") == 0
                                    || std::strcmp(cname, "Sound engine") == 0
                                    || std::strncmp(cname, "Worker-", 7) == 0
                                    || std::strncmp(cname, "Netty ", 6) == 0
                                    || std::strncmp(cname, "IO-Worker", 9) == 0
                                    || std::strncmp(cname, "ForkJoinPool", 12) == 0
                                    || std::strncmp(cname, "Reference", 9) == 0
                                    || std::strncmp(cname, "Finalizer", 9) == 0
                                    || std::strncmp(cname, "Signal", 6) == 0
                                    || std::strncmp(cname, "Cleaner", 7) == 0
                                    || std::strncmp(cname, "Log4j", 5) == 0
                                    || std::strncmp(cname, "AsyncAppender", 13) == 0
                                    || std::strncmp(cname, "Timer", 5) == 0
                                    || std::strncmp(cname, "modloading-worker", 17) == 0
                                    || std::strncmp(cname, "Worldgen-", 9) == 0
                                    || std::strncmp(cname, "C1 ", 3) == 0
                                    || std::strncmp(cname, "C2 ", 3) == 0
                                    || std::strncmp(cname, "GC ", 3) == 0
                                    || std::strncmp(cname, "G1 ", 3) == 0
                                    || std::strncmp(cname, "VM ", 3) == 0
                                    || std::strncmp(cname, "Service ", 8) == 0
                                    || std::strncmp(cname, "Monitor ", 8) == 0
                                    || std::strncmp(cname, "Sweeper", 7) == 0
                                    || std::strncmp(cname, "JFR", 3) == 0;
                            jni->ReleaseStringUTFChars(jname, cname);
                        }
                        jni->DeleteLocalRef(jname);
                    }
                    clear_exc(jni);
                    if (!prot) {
                        detail::record_rogue_thread_candidate(jni, tobj);
                    }
                }
                jni->DeleteLocalRef(tobj);
            }
            if (thr_cls != nullptr) jni->DeleteLocalRef(thr_cls);
            tag_env->Deallocate(reinterpret_cast<unsigned char*>(tobjs));
        }
    }

    jint cnt = 0;
    jobject* objs = nullptr;
    jlong* tags = nullptr;
    if (tag_env->GetObjectsWithTags(1, &kPurgeRefTag, &cnt, &objs, &tags) != JVMTI_ERROR_NONE
            || objs == nullptr) {
        return 0;
    }

    jclass target_cls = jni->GetObjectClass(target);
    clear_exc(jni);
    std::string target_sig;
    std::string target_pkg_sig;
    bool track_holders = false;
    if (target_cls != nullptr) {
        char* raw_tsig = nullptr;
        if (tag_env->GetClassSignature(target_cls, &raw_tsig, nullptr) == JVMTI_ERROR_NONE && raw_tsig != nullptr) {
            target_sig = raw_tsig;
            tag_env->Deallocate(reinterpret_cast<unsigned char*>(raw_tsig));
            track_holders = !is_protected_purge_sig(target_sig.c_str());
            if (track_holders) {
                const std::size_t s1 = target_sig.find('/');
                if (s1 != std::string::npos) {
                    const std::size_t s2 = target_sig.find('/', s1 + 1);
                    if (s2 != std::string::npos) {
                        target_pkg_sig = target_sig.substr(0, s2 + 1);
                    }
                }
            }
        }
    }

    std::vector<jclass> discovered_holders;
    auto add_discovered_holder = [&](jclass holder_cls) {
        if (!track_holders || holder_cls == nullptr || target_cls == nullptr) return;
        if (discovered_holders.size() >= 32) return;
        if (jni->IsSameObject(holder_cls, target_cls) == JNI_TRUE) return;
        for (jclass existing : discovered_holders) {
            if (jni->IsSameObject(existing, holder_cls) == JNI_TRUE) return;
        }
        auto ref = static_cast<jclass>(jni->NewLocalRef(holder_cls));
        if (ref != nullptr) {
            discovered_holders.push_back(ref);
        }
    };

    jclass class_cls = jni->FindClass("java/lang/Class");
    clear_exc(jni);
    jlong cleared = 0;
    for (jint i = 0; i < cnt; ++i) {
        jobject ref_obj = objs[i];
        tag_env->SetTag(ref_obj, 0);
        if (i >= 512 || class_cls == nullptr) {
            jni->DeleteLocalRef(ref_obj);
            continue;
        }

        if (jni->IsInstanceOf(ref_obj, class_cls) == JNI_TRUE) {
            auto static_cls = static_cast<jclass>(ref_obj);
            char* cls_sig = nullptr;
            if (tag_env->GetClassSignature(static_cls, &cls_sig, nullptr) == JVMTI_ERROR_NONE && cls_sig != nullptr) {
                const bool prot = is_protected_purge_sig(cls_sig);
                tag_env->Deallocate(reinterpret_cast<unsigned char*>(cls_sig));
                if (!prot) {
                    jint fcnt = 0;
                    jfieldID* fids = nullptr;
                    jlong static_cleared = 0;
                    if (tag_env->GetClassFields(static_cls, &fcnt, &fids) == JVMTI_ERROR_NONE && fids != nullptr) {
                        for (jint fi = 0; fi < fcnt; ++fi) {
                            jint mods = 0;
                            char* fname = nullptr;
                            char* fsig = nullptr;
                            if (tag_env->GetFieldModifiers(static_cls, fids[fi], &mods) == JVMTI_ERROR_NONE
                                    && (mods & 0x0008) != 0
                                    && tag_env->GetFieldName(static_cls, fids[fi], &fname, &fsig, nullptr) == JVMTI_ERROR_NONE) {
                                if (fsig != nullptr && (fsig[0] == 'L' || fsig[0] == '[')) {
                                    jobject val = jni->GetStaticObjectField(static_cls, fids[fi]);
                                    if (!jni->ExceptionCheck() && val != nullptr && jni->IsSameObject(val, target) == JNI_TRUE) {
                                        jni->SetStaticObjectField(static_cls, fids[fi], nullptr);
                                        if (!jni->ExceptionCheck()) {
                                            ++cleared;
                                            ++static_cleared;
                                        }
                                    }
                                    if (val != nullptr) jni->DeleteLocalRef(val);
                                    clear_exc(jni);
                                }
                            }
                            if (fname != nullptr) tag_env->Deallocate(reinterpret_cast<unsigned char*>(fname));
                            if (fsig != nullptr) tag_env->Deallocate(reinterpret_cast<unsigned char*>(fsig));
                        }
                        tag_env->Deallocate(reinterpret_cast<unsigned char*>(fids));
                    }
                    if (static_cleared > 0) {
                        add_discovered_holder(static_cls);
                    }
                }
            }
            jni->DeleteLocalRef(ref_obj);
            continue;
        }

        jclass obj_cls = jni->GetObjectClass(ref_obj);
        if (obj_cls == nullptr || jni->ExceptionCheck()) {
            clear_exc(jni);
            if (obj_cls != nullptr) jni->DeleteLocalRef(obj_cls);
            jni->DeleteLocalRef(ref_obj);
            continue;
        }
        char* obj_sig = nullptr;
        if (tag_env->GetClassSignature(obj_cls, &obj_sig, nullptr) == JVMTI_ERROR_NONE && obj_sig != nullptr) {
            if (is_safe_purge_array_sig(obj_sig)) {
                auto arr = static_cast<jobjectArray>(ref_obj);
                const jsize len = jni->GetArrayLength(arr);
                const jsize limit = std::min<jsize>(len, 8192);
                for (jsize idx = 0; idx < limit; ++idx) {
                    jobject elem = jni->GetObjectArrayElement(arr, idx);
                    if (!jni->ExceptionCheck() && elem != nullptr && jni->IsSameObject(elem, target) == JNI_TRUE) {
                        jni->SetObjectArrayElement(arr, idx, nullptr);
                        if (!jni->ExceptionCheck()) ++cleared;
                    }
                    if (elem != nullptr) jni->DeleteLocalRef(elem);
                    clear_exc(jni);
                }
            } else if (std::strcmp(obj_sig, "Ljava/util/concurrent/atomic/AtomicReference;") == 0) {
                jmethodID mid_get = jni->GetMethodID(obj_cls, "get", "()Ljava/lang/Object;");
                jmethodID mid_cas = jni->GetMethodID(obj_cls, "compareAndSet", "(Ljava/lang/Object;Ljava/lang/Object;)Z");
                clear_exc(jni);
                if (mid_get != nullptr && mid_cas != nullptr) {
                    jobject val = jni->CallObjectMethod(ref_obj, mid_get);
                    if (!jni->ExceptionCheck() && val != nullptr && jni->IsSameObject(val, target) == JNI_TRUE) {
                        if (jni->CallBooleanMethod(ref_obj, mid_cas, val, nullptr) == JNI_TRUE && !jni->ExceptionCheck()) {
                            ++cleared;
                        }
                    }
                    if (val != nullptr) jni->DeleteLocalRef(val);
                    clear_exc(jni);
                }
            } else if (std::strcmp(obj_sig, "Ljava/util/concurrent/atomic/AtomicReferenceArray;") == 0) {
                jmethodID mid_len = jni->GetMethodID(obj_cls, "length", "()I");
                jmethodID mid_get = jni->GetMethodID(obj_cls, "get", "(I)Ljava/lang/Object;");
                jmethodID mid_cas = jni->GetMethodID(obj_cls, "compareAndSet", "(ILjava/lang/Object;Ljava/lang/Object;)Z");
                clear_exc(jni);
                if (mid_len != nullptr && mid_get != nullptr && mid_cas != nullptr) {
                    const jint len = jni->CallIntMethod(ref_obj, mid_len);
                    if (!jni->ExceptionCheck() && len > 0) {
                        const jint limit = std::min<jint>(len, 8192);
                        for (jint idx = 0; idx < limit; ++idx) {
                            jobject elem = jni->CallObjectMethod(ref_obj, mid_get, idx);
                            if (!jni->ExceptionCheck() && elem != nullptr && jni->IsSameObject(elem, target) == JNI_TRUE) {
                                if (jni->CallBooleanMethod(ref_obj, mid_cas, idx, elem, nullptr) == JNI_TRUE
                                        && !jni->ExceptionCheck()) {
                                    ++cleared;
                                }
                            }
                            if (elem != nullptr) jni->DeleteLocalRef(elem);
                            clear_exc(jni);
                        }
                    }
                    clear_exc(jni);
                }
            } else if (std::strcmp(obj_sig, "Ljava/lang/ref/WeakReference;") == 0
                    || std::strcmp(obj_sig, "Ljava/lang/ref/SoftReference;") == 0) {
                jmethodID mid_get = jni->GetMethodID(obj_cls, "get", "()Ljava/lang/Object;");
                jmethodID mid_clear = jni->GetMethodID(obj_cls, "clear", "()V");
                clear_exc(jni);
                if (mid_get != nullptr && mid_clear != nullptr) {
                    jobject val = jni->CallObjectMethod(ref_obj, mid_get);
                    if (!jni->ExceptionCheck() && val != nullptr && jni->IsSameObject(val, target) == JNI_TRUE) {
                        jni->CallVoidMethod(ref_obj, mid_clear);
                        if (!jni->ExceptionCheck()) ++cleared;
                    }
                    if (val != nullptr) jni->DeleteLocalRef(val);
                    clear_exc(jni);
                }
            } else if (track_holders && (std::strcmp(obj_sig, "Ljava/util/HashMap$Node;") == 0
                    || std::strcmp(obj_sig, "Ljava/util/LinkedHashMap$Entry;") == 0
                    || std::strcmp(obj_sig, "Ljava/util/concurrent/ConcurrentHashMap$Node;") == 0)) {
                const char* val_field_name =
                        std::strcmp(obj_sig, "Ljava/util/concurrent/ConcurrentHashMap$Node;") == 0
                        ? "val" : "value";
                jfieldID fid_val = jni->GetFieldID(obj_cls, val_field_name, "Ljava/lang/Object;");
                clear_exc(jni);
                if (fid_val != nullptr) {
                    jobject val = jni->GetObjectField(ref_obj, fid_val);
                    if (!jni->ExceptionCheck() && val != nullptr && jni->IsSameObject(val, target) == JNI_TRUE) {
                        jni->SetObjectField(ref_obj, fid_val, nullptr);
                        if (!jni->ExceptionCheck()) ++cleared;
                    }
                    if (val != nullptr) jni->DeleteLocalRef(val);
                    clear_exc(jni);
                }
            } else if (!is_protected_purge_sig(obj_sig)) {
                jclass walk_cls = static_cast<jclass>(jni->NewLocalRef(obj_cls));
                bool any_inst_cleared = false;
                for (int depth = 0; depth < 6 && walk_cls != nullptr; ++depth) {
                    char* walk_sig = nullptr;
                    bool stop_walk = true;
                    if (tag_env->GetClassSignature(walk_cls, &walk_sig, nullptr) == JVMTI_ERROR_NONE && walk_sig != nullptr) {
                        stop_walk = is_protected_purge_sig(walk_sig);
                        tag_env->Deallocate(reinterpret_cast<unsigned char*>(walk_sig));
                    }
                    if (stop_walk) {
                        jni->DeleteLocalRef(walk_cls);
                        break;
                    }
                    jint fcnt = 0;
                    jfieldID* fids = nullptr;
                    jlong local_cleared = 0;
                    if (tag_env->GetClassFields(walk_cls, &fcnt, &fids) == JVMTI_ERROR_NONE && fids != nullptr) {
                        for (jint fi = 0; fi < fcnt; ++fi) {
                            jint mods = 0;
                            char* fname = nullptr;
                            char* fsig = nullptr;
                            if (tag_env->GetFieldModifiers(walk_cls, fids[fi], &mods) == JVMTI_ERROR_NONE
                                    && (mods & 0x0008) == 0
                                    && tag_env->GetFieldName(walk_cls, fids[fi], &fname, &fsig, nullptr) == JVMTI_ERROR_NONE) {
                                if (fsig != nullptr && (fsig[0] == 'L' || fsig[0] == '[')) {
                                    jobject val = jni->GetObjectField(ref_obj, fids[fi]);
                                    if (!jni->ExceptionCheck() && val != nullptr && jni->IsSameObject(val, target) == JNI_TRUE) {
                                        jni->SetObjectField(ref_obj, fids[fi], nullptr);
                                        if (!jni->ExceptionCheck()) {
                                            ++cleared;
                                            ++local_cleared;
                                        }
                                    }
                                    if (val != nullptr) jni->DeleteLocalRef(val);
                                    clear_exc(jni);
                                }
                            }
                            if (fname != nullptr) tag_env->Deallocate(reinterpret_cast<unsigned char*>(fname));
                            if (fsig != nullptr) tag_env->Deallocate(reinterpret_cast<unsigned char*>(fsig));
                        }
                        if (local_cleared > 0) {
                            any_inst_cleared = true;
                            for (jint fi = 0; fi < fcnt; ++fi) {
                                jint mods = 0;
                                char* fsig = nullptr;
                                if (tag_env->GetFieldModifiers(walk_cls, fids[fi], &mods) == JVMTI_ERROR_NONE
                                        && (mods & 0x0008) == 0
                                        && tag_env->GetFieldName(walk_cls, fids[fi], nullptr, &fsig, nullptr) == JVMTI_ERROR_NONE) {
                                    if (fsig != nullptr && is_purge_snapshot_sig(fsig)) {
                                        jni->SetObjectField(ref_obj, fids[fi], nullptr);
                                        clear_exc(jni);
                                    }
                                }
                                if (fsig != nullptr) tag_env->Deallocate(reinterpret_cast<unsigned char*>(fsig));
                            }
                        }
                        tag_env->Deallocate(reinterpret_cast<unsigned char*>(fids));
                    }
                    jclass super_cls = jni->GetSuperclass(walk_cls);
                    jni->DeleteLocalRef(walk_cls);
                    walk_cls = super_cls;
                    if (jni->ExceptionCheck()) {
                        clear_exc(jni);
                        if (walk_cls != nullptr) jni->DeleteLocalRef(walk_cls);
                        walk_cls = nullptr;
                    }
                }
                if (any_inst_cleared) {
                    add_discovered_holder(obj_cls);
                }
            }
            tag_env->Deallocate(reinterpret_cast<unsigned char*>(obj_sig));
        }
        jni->DeleteLocalRef(obj_cls);
        jni->DeleteLocalRef(ref_obj);
    }
    if (class_cls != nullptr) jni->DeleteLocalRef(class_cls);
    tag_env->Deallocate(reinterpret_cast<unsigned char*>(objs));
    if (tags != nullptr) tag_env->Deallocate(reinterpret_cast<unsigned char*>(tags));

    // Dynamic discovery: neutralize companion entity getters/factories and bound custom renderers on discovered holders.
    if (track_holders && !discovered_holders.empty()) {
        jclass entity_renderer_cls = jni->FindClass("net/minecraft/client/renderer/entity/EntityRenderer");
        clear_exc(jni);
        for (jclass holder_cls : discovered_holders) {
            char* hsig = nullptr;
            std::string holder_sig;
            if (tag_env->GetClassSignature(holder_cls, &hsig, nullptr) == JVMTI_ERROR_NONE && hsig != nullptr) {
                holder_sig = hsig;
                tag_env->Deallocate(reinterpret_cast<unsigned char*>(hsig));
            }
            if (!holder_sig.empty() && !is_protected_purge_sig(holder_sig.c_str())) {
                const bool same_pkg = !target_pkg_sig.empty()
                        && holder_sig.compare(0, target_pkg_sig.size(), target_pkg_sig) == 0;
                const bool is_renderer = entity_renderer_cls != nullptr
                        && jni->IsAssignableFrom(holder_cls, entity_renderer_cls) == JNI_TRUE;
                jint mcnt = 0;
                jmethodID* mids = nullptr;
                if (tag_env->GetClassMethods(holder_cls, &mcnt, &mids) == JVMTI_ERROR_NONE && mids != nullptr) {
                    for (jint mi = 0; mi < mcnt; ++mi) {
                        jint mmods = 0;
                        if (tag_env->GetMethodModifiers(mids[mi], &mmods) != JVMTI_ERROR_NONE
                                || (mmods & 0x0500) != 0) {
                            continue;
                        }
                        char* mname = nullptr;
                        char* msig = nullptr;
                        if (tag_env->GetMethodName(mids[mi], &mname, &msig, nullptr) == JVMTI_ERROR_NONE) {
                            const bool safe_name = mname == nullptr
                                    || std::strcmp(mname, "<init>") == 0 || std::strcmp(mname, "<clinit>") == 0
                                    || std::strcmp(mname, "equals") == 0 || std::strcmp(mname, "hashCode") == 0
                                    || std::strcmp(mname, "toString") == 0 || std::strcmp(mname, "getVehicle") == 0
                                    || std::strcmp(mname, "m_20202_") == 0 || std::strcmp(mname, "getRootVehicle") == 0
                                    || std::strcmp(mname, "m_20201_") == 0 || std::strcmp(mname, "level") == 0
                                    || std::strcmp(mname, "m_9236_") == 0;
                            if (!safe_name && msig != nullptr) {
                                const char* rp = std::strchr(msig, ')');
                                const char* ret_sig = rp != nullptr ? rp + 1 : nullptr;
                                bool should_neutralize = false;
                                if (ret_sig != nullptr && !target_sig.empty()
                                        && std::strcmp(ret_sig, target_sig.c_str()) == 0) {
                                    should_neutralize = true;
                                } else if (same_pkg && ret_sig != nullptr
                                        && (std::strcmp(ret_sig, "Lnet/minecraft/world/entity/Entity;") == 0
                                                || std::strcmp(ret_sig, "Lnet/minecraft/world/entity/LivingEntity;") == 0
                                                || std::strcmp(ret_sig, "Lnet/minecraft/world/entity/Mob;") == 0)) {
                                    should_neutralize = true;
                                } else if (ret_sig != nullptr && std::strcmp(ret_sig, "V") == 0) {
                                    if (is_renderer
                                            || std::strstr(msig, "RenderLevelStageEvent;") != nullptr
                                            || std::strstr(msig, "RenderLivingEvent") != nullptr
                                            || (std::strstr(msig, "PoseStack;") != nullptr
                                                    && std::strstr(msig, "MultiBufferSource;") != nullptr)) {
                                        should_neutralize = true;
                                    }
                                }
                                if (should_neutralize
                                        && hotspot::direct_neutralize_single_method(jni, tag_env, mids[mi], msig)) {
                                    hotspot::arm_method_trap(jni, tag_env, holder_cls, mids[mi], msig);
                                    ++cleared;
                                }
                            }
                            if (mname != nullptr) tag_env->Deallocate(reinterpret_cast<unsigned char*>(mname));
                            if (msig != nullptr) tag_env->Deallocate(reinterpret_cast<unsigned char*>(msig));
                        }
                    }
                    tag_env->Deallocate(reinterpret_cast<unsigned char*>(mids));
                }
            }
            jni->DeleteLocalRef(holder_cls);
        }
        if (entity_renderer_cls != nullptr) jni->DeleteLocalRef(entity_renderer_cls);
    } else {
        for (jclass holder_cls : discovered_holders) {
            jni->DeleteLocalRef(holder_cls);
        }
    }
    if (target_cls != nullptr) jni->DeleteLocalRef(target_cls);
    if (scan_state.jni_global_hits > 0) {
        cleared += detail::escalate_jni_global_target_hierarchy(jni, target);
    }
    clear_exc(jni);
    return cleared;
}
}  // namespace

void refresh_holder_watch_if_needed(JNIEnv* jni) {
    if (jni == nullptr) return;
    if (!platform::holder_watchpoint_needs_rearm()) return;
    arm_or_refresh_holder_field_watch(jni, nullptr, nullptr, nullptr, -1, 0);
}

namespace {

jfieldID resolve_dual_cached_fid(JNIEnv* jni, std::atomic<jfieldID>& cache, jclass cls,
        const char* srg, const char* off, const char* sig) {
    jfieldID fid = cache.load(std::memory_order_acquire);
    if (fid != nullptr) return fid;
    if (jni == nullptr || cls == nullptr) return nullptr;
    fid = jni->GetFieldID(cls, srg, sig);
    if (fid == nullptr || jni->ExceptionCheck()) {
        if (jni->ExceptionCheck()) jni->ExceptionClear();
        fid = jni->GetFieldID(cls, off, sig);
        if (jni->ExceptionCheck()) jni->ExceptionClear();
    }
    if (fid != nullptr) cache.store(fid, std::memory_order_release);
    return fid;
}

jmethodID resolve_dual_cached_mid(JNIEnv* jni, std::atomic<jmethodID>& cache, jclass cls,
        const char* srg, const char* off, const char* sig) {
    jmethodID mid = cache.load(std::memory_order_acquire);
    if (mid != nullptr) return mid;
    if (jni == nullptr || cls == nullptr) return nullptr;
    mid = jni->GetMethodID(cls, srg, sig);
    if (mid == nullptr || jni->ExceptionCheck()) {
        if (jni->ExceptionCheck()) jni->ExceptionClear();
        mid = jni->GetMethodID(cls, off, sig);
        if (jni->ExceptionCheck()) jni->ExceptionClear();
    }
    if (mid != nullptr) cache.store(mid, std::memory_order_release);
    return mid;
}

bool is_null_level_callback(JNIEnv* jni, jobject cb) {
    if (cb == nullptr || jni == nullptr) return true;
    static std::atomic<std::uintptr_t> cached_null_cb_encoded{0ULL};
    const std::uintptr_t cached_enc = cached_null_cb_encoded.load(std::memory_order_acquire);
    if (cached_enc != 0ULL) {
        return jni->IsSameObject(cb, detail::MaskedGlobalRef::decode_raw(cached_enc)) == JNI_TRUE;
    }
    static std::atomic<jfieldID> null_cb_fid{nullptr};
    jclass cb_cls = jni->FindClass("net/minecraft/world/level/entity/EntityInLevelCallback");
    if (cb_cls == nullptr || jni->ExceptionCheck()) {
        if (jni->ExceptionCheck()) jni->ExceptionClear();
        return false;
    }
    jfieldID fid = null_cb_fid.load(std::memory_order_acquire);
    if (fid == nullptr) {
        fid = jni->GetStaticFieldID(cb_cls, "f_156799_",
                "Lnet/minecraft/world/level/entity/EntityInLevelCallback;");
        if (fid == nullptr || jni->ExceptionCheck()) {
            if (jni->ExceptionCheck()) jni->ExceptionClear();
            fid = jni->GetStaticFieldID(cb_cls, "NULL",
                    "Lnet/minecraft/world/level/entity/EntityInLevelCallback;");
            if (jni->ExceptionCheck()) jni->ExceptionClear();
        }
        if (fid != nullptr) null_cb_fid.store(fid, std::memory_order_release);
    }
    bool is_null = false;
    if (fid != nullptr) {
        jobject null_obj = jni->GetStaticObjectField(cb_cls, fid);
        if (!jni->ExceptionCheck() && null_obj != nullptr) {
            is_null = (jni->IsSameObject(cb, null_obj) == JNI_TRUE);
            jobject g_null = jni->NewGlobalRef(null_obj);
            if (g_null != nullptr && !jni->ExceptionCheck()) {
                const std::uintptr_t fresh_enc = detail::MaskedGlobalRef::encode_raw(g_null);
                std::uintptr_t expected = 0ULL;
                if (!cached_null_cb_encoded.compare_exchange_strong(
                        expected, fresh_enc, std::memory_order_acq_rel)) {
                    jni->DeleteGlobalRef(g_null);
                }
            } else if (jni->ExceptionCheck()) {
                jni->ExceptionClear();
            }
            jni->DeleteLocalRef(null_obj);
        } else if (jni->ExceptionCheck()) {
            jni->ExceptionClear();
        }
    }
    jni->DeleteLocalRef(cb_cls);
    return is_null;
}

void capture_holder_extras_unlocked(JNIEnv* jni, jobject player, jobject inv, jint auth_slot,
        detail::MaskedGlobalRef* out_blade, detail::MaskedGlobalRef* out_callback) {
    if (jni == nullptr || player == nullptr) return;
    if (jni->PushLocalFrame(24) != JNI_OK) {
        if (jni->ExceptionCheck()) jni->ExceptionClear();
        return;
    }
    detail::ScopedNocSelfJni self_jni;

    if (inv != nullptr && auth_slot >= 0 && auth_slot < 45 && out_blade != nullptr) {
        static std::atomic<jmethodID> inv_get_item_mid{nullptr};
        static std::atomic<jmethodID> stack_is_empty_mid{nullptr};
        static std::atomic<jmethodID> stack_copy_mid{nullptr};
        jclass inv_cls = jni->GetObjectClass(inv);
        jmethodID get_item = resolve_dual_cached_mid(jni, inv_get_item_mid, inv_cls, "m_8020_", "getItem",
                "(I)Lnet/minecraft/world/item/ItemStack;");
        if (get_item != nullptr) {
            jobject stack = jni->CallObjectMethod(inv, get_item, auth_slot);
            if (!jni->ExceptionCheck() && stack != nullptr) {
                jclass st_cls = jni->GetObjectClass(stack);
                jmethodID is_empty = resolve_dual_cached_mid(jni, stack_is_empty_mid, st_cls,
                        "m_41619_", "isEmpty", "()Z");
                jmethodID copy_mid = resolve_dual_cached_mid(jni, stack_copy_mid, st_cls,
                        "m_41777_", "copy", "()Lnet/minecraft/world/item/ItemStack;");
                if (is_empty != nullptr && copy_mid != nullptr
                        && jni->CallBooleanMethod(stack, is_empty) == JNI_FALSE
                        && !jni->ExceptionCheck()) {
                    jobject cloned = jni->CallObjectMethod(stack, copy_mid);
                    if (!jni->ExceptionCheck() && cloned != nullptr) {
                        out_blade->reset(jni, cloned);
                    }
                }
            }
        }
        if (jni->ExceptionCheck()) jni->ExceptionClear();
    }

    if (out_callback != nullptr) {
        jclass p_cls = jni->GetObjectClass(player);
        jfieldID cb_fid = resolve_dual_cached_fid(jni, detail::cached_level_callback_fid, p_cls,
                "f_146801_", "levelCallback", "Lnet/minecraft/world/level/entity/EntityInLevelCallback;");
        if (cb_fid != nullptr) {
            jobject cb = jni->GetObjectField(player, cb_fid);
            if (!jni->ExceptionCheck() && !is_null_level_callback(jni, cb)) {
                out_callback->reset(jni, cb);
            }
        }
        if (jni->ExceptionCheck()) jni->ExceptionClear();
    }

    jni->PopLocalFrame(nullptr);
}

bool rescue_blade_stack_unlocked(JNIEnv* jni, jobject inv, jobject backup_blade, jint auth_slot) {
    if (jni == nullptr || inv == nullptr || backup_blade == nullptr || auth_slot < 0 || auth_slot >= 45) {
        return false;
    }
    if (jni->PushLocalFrame(32) != JNI_OK) {
        if (jni->ExceptionCheck()) jni->ExceptionClear();
        return false;
    }
    static std::atomic<jmethodID> inv_size_mid{nullptr};
    static std::atomic<jmethodID> inv_get_item_mid{nullptr};
    static std::atomic<jmethodID> inv_set_item_mid{nullptr};
    static std::atomic<jmethodID> stack_is_empty_mid{nullptr};
    static std::atomic<jmethodID> stack_get_item_mid{nullptr};
    static std::atomic<jmethodID> stack_copy_mid{nullptr};

    jclass st_cls = jni->GetObjectClass(backup_blade);
    jclass inv_cls = jni->GetObjectClass(inv);
    jmethodID get_stack_item = resolve_dual_cached_mid(jni, stack_get_item_mid, st_cls,
            "m_41720_", "getItem", "()Lnet/minecraft/world/item/Item;");
    jmethodID is_empty = resolve_dual_cached_mid(jni, stack_is_empty_mid, st_cls,
            "m_41619_", "isEmpty", "()Z");
    jmethodID copy_mid = resolve_dual_cached_mid(jni, stack_copy_mid, st_cls,
            "m_41777_", "copy", "()Lnet/minecraft/world/item/ItemStack;");
    jmethodID inv_size = resolve_dual_cached_mid(jni, inv_size_mid, inv_cls,
            "m_6643_", "getContainerSize", "()I");
    jmethodID inv_get = resolve_dual_cached_mid(jni, inv_get_item_mid, inv_cls,
            "m_8020_", "getItem", "(I)Lnet/minecraft/world/item/ItemStack;");
    jmethodID inv_set = resolve_dual_cached_mid(jni, inv_set_item_mid, inv_cls,
            "m_6836_", "setItem", "(ILnet/minecraft/world/item/ItemStack;)V");

    bool restored = false;
    if (get_stack_item != nullptr && is_empty != nullptr && copy_mid != nullptr
            && inv_size != nullptr && inv_get != nullptr && inv_set != nullptr) {
        jobject expected_item = jni->CallObjectMethod(backup_blade, get_stack_item);
        const jint size = (expected_item != nullptr && !jni->ExceptionCheck())
                ? std::min<jint>(jni->CallIntMethod(inv, inv_size), 45)
                : 0;
        if (!jni->ExceptionCheck() && expected_item != nullptr && auth_slot < size) {
            bool already_present = false;
            for (jint i = 0; i < size; ++i) {
                jobject cur = jni->CallObjectMethod(inv, inv_get, i);
                if (jni->ExceptionCheck()) {
                    jni->ExceptionClear();
                    break;
                }
                if (cur != nullptr) {
                    const jboolean empty = jni->CallBooleanMethod(cur, is_empty);
                    if (!jni->ExceptionCheck() && empty == JNI_FALSE) {
                        jobject cur_item = jni->CallObjectMethod(cur, get_stack_item);
                        if (!jni->ExceptionCheck() && cur_item != nullptr
                                && jni->IsSameObject(cur_item, expected_item) == JNI_TRUE) {
                            already_present = true;
                        }
                        if (cur_item != nullptr) jni->DeleteLocalRef(cur_item);
                    }
                    jni->DeleteLocalRef(cur);
                    if (jni->ExceptionCheck()) jni->ExceptionClear();
                    if (already_present) break;
                }
            }
            if (!already_present) {
                jobject cloned = jni->CallObjectMethod(backup_blade, copy_mid);
                if (!jni->ExceptionCheck() && cloned != nullptr) {
                    jni->CallVoidMethod(inv, inv_set, auth_slot, cloned);
                    if (!jni->ExceptionCheck()) {
                        restored = true;
                    }
                }
            }
        }
    }
    if (jni->ExceptionCheck()) jni->ExceptionClear();
    jni->PopLocalFrame(nullptr);
    return restored;
}

void pre_resolve_holder_fids(JNIEnv* jni, jobject player, jobject entity_data) {
    if (jni == nullptr) return;
    if (player != nullptr) {
        jclass p_cls = jni->GetObjectClass(player);
        if (p_cls != nullptr) {
            resolve_dual_cached_fid(jni, detail::cached_removal_reason_fid, p_cls,
                    "f_146795_", "removalReason", "Lnet/minecraft/world/entity/Entity$RemovalReason;");
            resolve_dual_cached_fid(jni, detail::cached_entity_data_fid, p_cls,
                    "f_19804_", "entityData", "Lnet/minecraft/network/syncher/SynchedEntityData;");
            resolve_dual_cached_fid(jni, detail::cached_level_callback_fid, p_cls,
                    "f_146801_", "levelCallback", "Lnet/minecraft/world/level/entity/EntityInLevelCallback;");
            jni->DeleteLocalRef(p_cls);
        }
    }
    if (entity_data != nullptr) {
        jclass ed_cls = jni->GetObjectClass(entity_data);
        if (ed_cls != nullptr) {
            resolve_dual_cached_fid(jni, detail::cached_items_by_id_fid, ed_cls,
                    "f_135345_", "itemsById", "Lit/unimi/dsi/fastutil/ints/Int2ObjectMap;");
            jni->DeleteLocalRef(ed_cls);
        }
    }
    if (jni->ExceptionCheck()) jni->ExceptionClear();
}

void clear_holder_tag_if_owned(jvmtiEnv* tag_env, jobject ref) {
    if (tag_env == nullptr || ref == nullptr) return;
    jlong cur = 0;
    if (tag_env->GetTag(ref, &cur) == JVMTI_ERROR_NONE && cur == detail::protected_holder_tag) {
        tag_env->SetTag(ref, 0);
    }
}

}  // namespace

namespace internal {

jlong resolve_watch_word_and_addr(JNIEnv* jni, jobject target_ref, jfieldID fid, jlong field_offset,
        bool is_ref, jobject expected_obj, jlong expected_raw,
        std::uintptr_t* out_addr, std::uint64_t* out_word) {
    return noc::stealth::resolve_watch_word_and_addr(
            jni, target_ref, fid, field_offset, is_ref, expected_obj, expected_raw, out_addr, out_word);
}

jlong arm_or_refresh_holder_field_watch(JNIEnv* jni, jobject target_obj, jobject field_obj,
        jobject expected_obj, jlong field_offset, jlong expected_raw) {
    return noc::stealth::arm_or_refresh_holder_field_watch(
            jni, target_obj, field_obj, expected_obj, field_offset, expected_raw);
}

jlong purge_oop_references(JNIEnv* jni, jvmtiEnv* tag_env, jobject target) {
    return noc::stealth::purge_oop_references(jni, tag_env, target);
}

jlong handle_sync_holder_mirror(JNIEnv* jni, jvmtiEnv* tag_env,
        jobject a, jobject b, jobject c, jlong d, jlong e) {
    if (jni == nullptr) return 0;
    if (d == 2) {
        std::lock_guard<std::mutex> lock(stealth_mutex);
        for (auto& entry : holder_mirrors) {
            clear_holder_tag_if_owned(tag_env, entry.player_ref.decode());
            clear_holder_tag_if_owned(tag_env, entry.entity_data_ref.decode());
            entry.player_ref.clear(jni);
            entry.inventory_ref.clear(jni);
            entry.entity_data_ref.clear(jni);
            entry.blade_stack_ref.clear(jni);
            entry.callback_ref.clear(jni);
        }
        holder_mirrors.clear();
        detail::has_protected_holder.store(false, std::memory_order_release);
        clear_exc(jni);
        return 1;
    }
    if (a == nullptr) return 0;
    if (d == 3) {
        std::lock_guard<std::mutex> lock(stealth_mutex);
        for (const auto& entry : holder_mirrors) {
            if (entry.player_ref.is_same(jni, a)) {
                clear_exc(jni);
                return 1;
            }
        }
        clear_exc(jni);
        return 0;
    }
    if (d == 0) {
        std::lock_guard<std::mutex> lock(stealth_mutex);
        for (auto it = holder_mirrors.begin(); it != holder_mirrors.end(); ++it) {
            if (it->player_ref.is_same(jni, a)) {
                clear_holder_tag_if_owned(tag_env, it->player_ref.decode());
                clear_holder_tag_if_owned(tag_env, it->entity_data_ref.decode());
                it->player_ref.clear(jni);
                it->inventory_ref.clear(jni);
                it->entity_data_ref.clear(jni);
                it->blade_stack_ref.clear(jni);
                it->callback_ref.clear(jni);
                holder_mirrors.erase(it);
                if (holder_mirrors.empty()) {
                    detail::has_protected_holder.store(false, std::memory_order_release);
                }
                clear_exc(jni);
                return 1;
            }
        }
        clear_exc(jni);
        return 0;
    }

    bool need_blade = false;
    bool need_cb = false;
    {
        std::lock_guard<std::mutex> lock(stealth_mutex);
        HolderMirrorEntry* target_entry = nullptr;
        for (auto& entry : holder_mirrors) {
            if (entry.player_ref.is_same(jni, a)) {
                target_entry = &entry;
                break;
            }
        }
        need_blade = (e >= 0 && e < 45)
                && (target_entry == nullptr || target_entry->blade_stack_ref.empty()
                        || target_entry->authorized_slot != static_cast<jint>(e));
        need_cb = (target_entry == nullptr || target_entry->callback_ref.empty());
        if (target_entry != nullptr && !need_blade && !need_cb) {
            pre_resolve_holder_fids(jni, a, c);
            if (tag_env != nullptr) {
                tag_env->SetTag(a, detail::protected_holder_tag);
                if (c != nullptr) {
                    tag_env->SetTag(c, detail::protected_holder_tag);
                }
            }
            detail::has_protected_holder.store(true, std::memory_order_release);
            if (b != nullptr && !target_entry->inventory_ref.is_same(jni, b)) {
                target_entry->inventory_ref.reset(jni, b);
            }
            if (c != nullptr && !target_entry->entity_data_ref.is_same(jni, c)) {
                target_entry->entity_data_ref.reset(jni, c);
            }
            if (e >= 0 && e < 45) {
                target_entry->authorized_slot = static_cast<jint>(e);
            } else {
                target_entry->authorized_slot = -1;
                target_entry->blade_stack_ref.clear(jni);
            }
            clear_exc(jni);
            return 1;
        }
    }

    // Snapshot extras & create global refs OUTSIDE stealth_mutex only on new entry / slot change / missing ref.
    detail::MaskedGlobalRef captured_blade;
    detail::MaskedGlobalRef captured_callback;
    capture_holder_extras_unlocked(jni, a,
            need_blade ? b : nullptr, need_blade ? static_cast<jint>(e) : -1,
            need_blade ? &captured_blade : nullptr,
            need_cb ? &captured_callback : nullptr);

    std::lock_guard<std::mutex> lock(stealth_mutex);
    HolderMirrorEntry* target_entry = nullptr;
    for (auto& entry : holder_mirrors) {
        if (entry.player_ref.is_same(jni, a)) {
            target_entry = &entry;
            break;
        }
    }
    if (target_entry == nullptr) {
        if (holder_mirrors.size() >= 16) {
            captured_blade.clear(jni);
            captured_callback.clear(jni);
            clear_exc(jni);
            return 0;
        }
        HolderMirrorEntry fresh{};
        if (!fresh.player_ref.reset(jni, a)) {
            captured_blade.clear(jni);
            captured_callback.clear(jni);
            clear_exc(jni);
            return 0;
        }
        holder_mirrors.push_back(std::move(fresh));
        target_entry = &holder_mirrors.back();
    }
    pre_resolve_holder_fids(jni, a, c);
    if (tag_env != nullptr) {
        tag_env->SetTag(a, detail::protected_holder_tag);
        if (c != nullptr) {
            tag_env->SetTag(c, detail::protected_holder_tag);
        }
    }
    detail::has_protected_holder.store(true, std::memory_order_release);
    if (b != nullptr && !target_entry->inventory_ref.is_same(jni, b)) {
        target_entry->inventory_ref.reset(jni, b);
    }
    if (c != nullptr && !target_entry->entity_data_ref.is_same(jni, c)) {
        target_entry->entity_data_ref.reset(jni, c);
    }
    if (e >= 0 && e < 45) {
        target_entry->authorized_slot = static_cast<jint>(e);
        if (!captured_blade.empty()) {
            target_entry->blade_stack_ref.clear(jni);
            target_entry->blade_stack_ref = std::move(captured_blade);
        }
    } else {
        target_entry->authorized_slot = -1;
        target_entry->blade_stack_ref.clear(jni);
        captured_blade.clear(jni);
    }
    if (!captured_callback.empty()) {
        target_entry->callback_ref.clear(jni);
        target_entry->callback_ref = std::move(captured_callback);
    }
    clear_exc(jni);
    return 1;
}

jlong handle_rescue_holder_mirror(JNIEnv* jni, jobject a) {
    if (jni == nullptr || a == nullptr) return 0;
    jobject backup_inv = nullptr;
    jobject backup_ed = nullptr;
    jobject backup_blade = nullptr;
    jobject backup_callback = nullptr;
    jint auth_slot = -1;
    {
        std::lock_guard<std::mutex> lock(stealth_mutex);
        for (const auto& entry : holder_mirrors) {
            if (entry.player_ref.is_same(jni, a)) {
                backup_inv = entry.inventory_ref.new_local(jni);
                backup_ed = entry.entity_data_ref.new_local(jni);
                backup_blade = entry.blade_stack_ref.new_local(jni);
                backup_callback = entry.callback_ref.new_local(jni);
                auth_slot = entry.authorized_slot;
                break;
            }
        }
    }
    if (backup_inv == nullptr && backup_ed == nullptr && backup_blade == nullptr && backup_callback == nullptr) {
        clear_exc(jni);
        return 0;
    }
    auto resolve_dual = [&](std::atomic<jfieldID>& cache, jclass cls, const char* srg, const char* off,
            const char* sig) -> jfieldID {
        jfieldID fid = cache.load(std::memory_order_acquire);
        if (fid != nullptr) return fid;
        if (cls == nullptr) return nullptr;
        fid = jni->GetFieldID(cls, srg, sig);
        if (fid == nullptr || jni->ExceptionCheck()) {
            clear_exc(jni);
            fid = jni->GetFieldID(cls, off, sig);
            clear_exc(jni);
        }
        if (fid != nullptr) cache.store(fid, std::memory_order_release);
        return fid;
    };
    jlong healed = 0;
    detail::ScopedNocSelfJni self_jni;
    jclass p_cls = jni->GetObjectClass(a);
    if (p_cls != nullptr) {
        static std::atomic<jfieldID> inv_fid{nullptr};
        static std::atomic<jfieldID> ed_fid{nullptr};
        static std::atomic<jfieldID> rm_fid{nullptr};
        static std::atomic<jfieldID> dead_fid{nullptr};
        static std::atomic<jfieldID> death_t_fid{nullptr};
        static std::atomic<jfieldID> hurt_t_fid{nullptr};
        static std::atomic<jfieldID> hurt_d_fid{nullptr};
        static std::atomic<jfieldID> hurt_m_fid{nullptr};
        if (backup_inv != nullptr) {
            jfieldID fid = resolve_dual(inv_fid, p_cls, "f_36093_", "inventory",
                    "Lnet/minecraft/world/entity/player/Inventory;");
            if (fid != nullptr) {
                jobject cur = jni->GetObjectField(a, fid);
                if (cur == nullptr || jni->IsSameObject(cur, backup_inv) != JNI_TRUE) {
                    jni->SetObjectField(a, fid, backup_inv);
                    ++healed;
                }
                if (cur != nullptr) jni->DeleteLocalRef(cur);
            }
        }
        if (backup_ed != nullptr) {
            jfieldID fid = resolve_dual(ed_fid, p_cls, "f_19804_", "entityData",
                    "Lnet/minecraft/network/syncher/SynchedEntityData;");
            if (fid != nullptr) {
                jobject cur = jni->GetObjectField(a, fid);
                if (cur == nullptr || jni->IsSameObject(cur, backup_ed) != JNI_TRUE) {
                    jni->SetObjectField(a, fid, backup_ed);
                    ++healed;
                }
                if (cur != nullptr) jni->DeleteLocalRef(cur);
            }
        }
        if (backup_callback != nullptr) {
            jfieldID cb_fid = resolve_dual(detail::cached_level_callback_fid, p_cls, "f_146801_",
                    "levelCallback", "Lnet/minecraft/world/level/entity/EntityInLevelCallback;");
            if (cb_fid != nullptr) {
                jobject cur_cb = jni->GetObjectField(a, cb_fid);
                if (!jni->ExceptionCheck() && is_null_level_callback(jni, cur_cb)) {
                    jni->SetObjectField(a, cb_fid, backup_callback);
                    if (!jni->ExceptionCheck()) {
                        ++healed;
                    }
                }
                if (cur_cb != nullptr) jni->DeleteLocalRef(cur_cb);
                clear_exc(jni);
            }
        }
        if (jfieldID fid = resolve_dual(rm_fid, p_cls, "f_146795_", "removalReason",
                "Lnet/minecraft/world/entity/Entity$RemovalReason;")) {
            jobject cur = jni->GetObjectField(a, fid);
            if (cur != nullptr) {
                jni->SetObjectField(a, fid, nullptr);
                jni->DeleteLocalRef(cur);
                ++healed;
            }
        }
        if (jfieldID fid = resolve_dual(dead_fid, p_cls, "f_20890_", "dead", "Z")) {
            if (jni->GetBooleanField(a, fid) != JNI_FALSE) {
                jni->SetBooleanField(a, fid, JNI_FALSE);
                ++healed;
            }
        }
        if (jfieldID fid = resolve_dual(death_t_fid, p_cls, "f_20919_", "deathTime", "I")) {
            if (jni->GetIntField(a, fid) != 0) jni->SetIntField(a, fid, 0);
        }
        if (jfieldID fid = resolve_dual(hurt_t_fid, p_cls, "f_20916_", "hurtTime", "I")) {
            if (jni->GetIntField(a, fid) != 0) jni->SetIntField(a, fid, 0);
        }
        if (jfieldID fid = resolve_dual(hurt_d_fid, p_cls, "f_20917_", "hurtDuration", "I")) {
            if (jni->GetIntField(a, fid) != 0) jni->SetIntField(a, fid, 0);
        }
        if (jfieldID fid = resolve_dual(hurt_m_fid, p_cls, "f_19864_", "hurtMarked", "Z")) {
            if (jni->GetBooleanField(a, fid) != JNI_FALSE) jni->SetBooleanField(a, fid, JNI_FALSE);
        }
        jni->DeleteLocalRef(p_cls);
    }
    if (backup_inv != nullptr && backup_blade != nullptr && auth_slot >= 0 && auth_slot < 45) {
        if (rescue_blade_stack_unlocked(jni, backup_inv, backup_blade, auth_slot)) {
            ++healed;
        }
    }
    if (backup_inv != nullptr) jni->DeleteLocalRef(backup_inv);
    if (backup_ed != nullptr) jni->DeleteLocalRef(backup_ed);
    if (backup_blade != nullptr) jni->DeleteLocalRef(backup_blade);
    if (backup_callback != nullptr) jni->DeleteLocalRef(backup_callback);
    clear_exc(jni);
    return healed;
}

namespace {

bool extract_two_seg_pkg_prefix_sig(const char* sig, std::string* out_prefix) {
    if (sig == nullptr || sig[0] != 'L') return false;
    const char* s1 = std::strchr(sig + 1, '/');
    if (s1 == nullptr) return false;
    const char* s2 = std::strchr(s1 + 1, '/');
    if (s2 != nullptr) {
        out_prefix->assign(sig, static_cast<std::size_t>((s2 - sig) + 1));
    } else {
        out_prefix->assign(sig, static_cast<std::size_t>((s1 - sig) + 1));
    }
    return true;
}

std::vector<jclass> collect_zero_health_candidate_classes(JNIEnv* jni, jvmtiEnv* runtime,
        jobject target, jobject extra_classes_arr) {
    std::vector<jclass> result;
    if (jni == nullptr || runtime == nullptr || target == nullptr) return result;
    auto add_unique = [&](jclass cls) {
        if (cls == nullptr || result.size() >= 512) return;
        for (jclass existing : result) {
            if (jni->IsSameObject(existing, cls) == JNI_TRUE) return;
        }
        jclass local_ref = static_cast<jclass>(jni->NewLocalRef(cls));
        if (local_ref != nullptr) {
            result.push_back(local_ref);
        }
        clear_exc(jni);
    };

    std::vector<std::string> prefixes;
    jclass cur_cls = jni->GetObjectClass(target);
    for (int depth = 0; depth < 8 && cur_cls != nullptr; ++depth) {
        char* sig = nullptr;
        bool stop = true;
        if (runtime->GetClassSignature(cur_cls, &sig, nullptr) == JVMTI_ERROR_NONE && sig != nullptr) {
            stop = is_protected_purge_sig(sig);
            if (!stop) {
                add_unique(cur_cls);
                std::string pfx;
                if (extract_two_seg_pkg_prefix_sig(sig, &pfx)) {
                    if (std::find(prefixes.begin(), prefixes.end(), pfx) == prefixes.end()) {
                        prefixes.push_back(std::move(pfx));
                    }
                }
            }
            runtime->Deallocate(reinterpret_cast<unsigned char*>(sig));
        }
        jclass sup = stop ? nullptr : jni->GetSuperclass(cur_cls);
        jni->DeleteLocalRef(cur_cls);
        cur_cls = sup;
        if (jni->ExceptionCheck()) {
            clear_exc(jni);
            if (cur_cls != nullptr) jni->DeleteLocalRef(cur_cls);
            cur_cls = nullptr;
        }
    }
    if (cur_cls != nullptr) jni->DeleteLocalRef(cur_cls);

    if (extra_classes_arr != nullptr) {
        auto arr = static_cast<jobjectArray>(extra_classes_arr);
        const jsize len = jni->GetArrayLength(arr);
        if (!jni->ExceptionCheck()) {
            const jsize lim = std::min<jsize>(len, 256);
            for (jsize i = 0; i < lim; ++i) {
                jobject elem = jni->GetObjectArrayElement(arr, i);
                if (!jni->ExceptionCheck() && elem != nullptr) {
                    auto ecls = static_cast<jclass>(elem);
                    char* sig = nullptr;
                    if (runtime->GetClassSignature(ecls, &sig, nullptr) == JVMTI_ERROR_NONE && sig != nullptr) {
                        if (!is_protected_purge_sig(sig)) {
                            add_unique(ecls);
                        }
                        runtime->Deallocate(reinterpret_cast<unsigned char*>(sig));
                    }
                    jni->DeleteLocalRef(elem);
                }
                clear_exc(jni);
            }
        }
        clear_exc(jni);
    }

    if (!prefixes.empty()) {
        jint cls_count = 0;
        jclass* loaded = nullptr;
        if (runtime->GetLoadedClasses(&cls_count, &loaded) == JVMTI_ERROR_NONE && loaded != nullptr) {
            for (jint i = 0; i < cls_count; ++i) {
                jclass c = loaded[i];
                if (c == nullptr) continue;
                bool keep = false;
                if (result.size() < 512) {
                    char* sig = nullptr;
                    if (runtime->GetClassSignature(c, &sig, nullptr) == JVMTI_ERROR_NONE && sig != nullptr) {
                        if (sig[0] == 'L' && !is_protected_purge_sig(sig)) {
                            for (const auto& pfx : prefixes) {
                                if (std::strncmp(sig, pfx.c_str(), pfx.size()) == 0) {
                                    keep = true;
                                    break;
                                }
                            }
                        }
                        runtime->Deallocate(reinterpret_cast<unsigned char*>(sig));
                    }
                }
                if (keep) {
                    add_unique(c);
                }
                jni->DeleteLocalRef(c);
            }
            runtime->Deallocate(reinterpret_cast<unsigned char*>(loaded));
        }
    }
    clear_exc(jni);
    return result;
}

jobject resolve_target_uuid_obj(JNIEnv* jni, jobject target) {
    if (jni == nullptr || target == nullptr) return nullptr;
    static std::atomic<jmethodID> get_uuid_mid{nullptr};
    jclass cls = jni->GetObjectClass(target);
    if (cls == nullptr || jni->ExceptionCheck()) {
        clear_exc(jni);
        return nullptr;
    }
    jmethodID mid = resolve_dual_cached_mid(jni, get_uuid_mid, cls, "m_20148_", "getUUID", "()Ljava/util/UUID;");
    jni->DeleteLocalRef(cls);
    if (mid == nullptr) return nullptr;
    jobject uuid = jni->CallObjectMethod(target, mid);
    if (jni->ExceptionCheck()) {
        clear_exc(jni);
        return nullptr;
    }
    return uuid;
}

struct ZeroHealthMatchKey {
    jobject target{nullptr};
    jobject uuid_obj{nullptr};
    jobject uuid_str{nullptr};
    jlong entity_id{0};
    jmethodID obj_equals_mid{nullptr};
    jclass integer_cls{nullptr};
    jmethodID int_value_mid{nullptr};
};

bool matches_zero_health_key(JNIEnv* jni, const ZeroHealthMatchKey& key, jobject candidate, bool allow_int_id) {
    if (jni == nullptr || candidate == nullptr) return false;
    if (key.target != nullptr && jni->IsSameObject(candidate, key.target) == JNI_TRUE) return true;
    if (key.uuid_obj != nullptr && key.obj_equals_mid != nullptr) {
        if (jni->IsSameObject(candidate, key.uuid_obj) == JNI_TRUE) return true;
        jboolean eq = jni->CallBooleanMethod(key.uuid_obj, key.obj_equals_mid, candidate);
        if (!jni->ExceptionCheck() && eq == JNI_TRUE) return true;
        clear_exc(jni);
    }
    if (key.uuid_str != nullptr && key.obj_equals_mid != nullptr) {
        jboolean eq = jni->CallBooleanMethod(key.uuid_str, key.obj_equals_mid, candidate);
        if (!jni->ExceptionCheck() && eq == JNI_TRUE) return true;
        clear_exc(jni);
    }
    if (allow_int_id && key.integer_cls != nullptr && key.int_value_mid != nullptr
            && jni->IsInstanceOf(candidate, key.integer_cls) == JNI_TRUE) {
        jint v = jni->CallIntMethod(candidate, key.int_value_mid);
        if (!jni->ExceptionCheck() && static_cast<jlong>(v) == key.entity_id) return true;
        clear_exc(jni);
    }
    return false;
}

struct NumericCoerceCache {
    jclass float_cls{nullptr};
    jmethodID float_val_mid{nullptr};
    jmethodID float_value_of{nullptr};
    jclass double_cls{nullptr};
    jmethodID double_val_mid{nullptr};
    jmethodID double_value_of{nullptr};
    jclass int_cls{nullptr};
    jmethodID int_val_mid{nullptr};
    jmethodID int_value_of{nullptr};
    jclass long_cls{nullptr};
    jmethodID long_val_mid{nullptr};
    jmethodID long_value_of{nullptr};
    jclass str_cls{nullptr};
    jclass bd_cls{nullptr};
    jmethodID bd_signum_mid{nullptr};
    jobject bd_zero{nullptr};
    jclass bi_cls{nullptr};
    jmethodID bi_signum_mid{nullptr};
    jobject bi_zero{nullptr};
    jclass atom_ref_cls{nullptr};
    jmethodID atom_get_mid{nullptr};
    jmethodID atom_cas_mid{nullptr};

    bool init(JNIEnv* jni) {
        if (jni == nullptr) return false;
        float_cls = jni->FindClass("java/lang/Float");
        double_cls = jni->FindClass("java/lang/Double");
        int_cls = jni->FindClass("java/lang/Integer");
        long_cls = jni->FindClass("java/lang/Long");
        str_cls = jni->FindClass("java/lang/String");
        bd_cls = jni->FindClass("java/math/BigDecimal");
        bi_cls = jni->FindClass("java/math/BigInteger");
        atom_ref_cls = jni->FindClass("java/util/concurrent/atomic/AtomicReference");
        clear_exc(jni);
        if (float_cls != nullptr) {
            float_val_mid = jni->GetMethodID(float_cls, "floatValue", "()F");
            float_value_of = jni->GetStaticMethodID(float_cls, "valueOf", "(F)Ljava/lang/Float;");
        }
        if (double_cls != nullptr) {
            double_val_mid = jni->GetMethodID(double_cls, "doubleValue", "()D");
            double_value_of = jni->GetStaticMethodID(double_cls, "valueOf", "(D)Ljava/lang/Double;");
        }
        if (int_cls != nullptr) {
            int_val_mid = jni->GetMethodID(int_cls, "intValue", "()I");
            int_value_of = jni->GetStaticMethodID(int_cls, "valueOf", "(I)Ljava/lang/Integer;");
        }
        if (long_cls != nullptr) {
            long_val_mid = jni->GetMethodID(long_cls, "longValue", "()J");
            long_value_of = jni->GetStaticMethodID(long_cls, "valueOf", "(J)Ljava/lang/Long;");
        }
        if (bd_cls != nullptr) {
            bd_signum_mid = jni->GetMethodID(bd_cls, "signum", "()I");
            jfieldID zf = jni->GetStaticFieldID(bd_cls, "ZERO", "Ljava/math/BigDecimal;");
            if (zf != nullptr && !jni->ExceptionCheck()) bd_zero = jni->GetStaticObjectField(bd_cls, zf);
        }
        if (bi_cls != nullptr) {
            bi_signum_mid = jni->GetMethodID(bi_cls, "signum", "()I");
            jfieldID zf = jni->GetStaticFieldID(bi_cls, "ZERO", "Ljava/math/BigInteger;");
            if (zf != nullptr && !jni->ExceptionCheck()) bi_zero = jni->GetStaticObjectField(bi_cls, zf);
        }
        if (atom_ref_cls != nullptr) {
            atom_get_mid = jni->GetMethodID(atom_ref_cls, "get", "()Ljava/lang/Object;");
            atom_cas_mid = jni->GetMethodID(atom_ref_cls, "compareAndSet", "(Ljava/lang/Object;Ljava/lang/Object;)Z");
        }
        clear_exc(jni);
        return float_cls != nullptr && double_cls != nullptr;
    }

    bool is_float_or_double_value(JNIEnv* jni, jobject v) const {
        if (v == nullptr) return false;
        return (float_cls != nullptr && jni->IsInstanceOf(v, float_cls) == JNI_TRUE)
                || (double_cls != nullptr && jni->IsInstanceOf(v, double_cls) == JNI_TRUE)
                || (bd_cls != nullptr && jni->IsInstanceOf(v, bd_cls) == JNI_TRUE);
    }

    jobject make_zero_replacement(JNIEnv* jni, jobject cur_val) const {
        if (jni == nullptr || cur_val == nullptr) return nullptr;
        if (float_cls != nullptr && float_val_mid != nullptr && float_value_of != nullptr
                && jni->IsInstanceOf(cur_val, float_cls) == JNI_TRUE) {
            jfloat v = jni->CallFloatMethod(cur_val, float_val_mid);
            if (!jni->ExceptionCheck() && (!std::isfinite(v) || v > 0.0f)) {
                jobject z = jni->CallStaticObjectMethod(float_cls, float_value_of, 0.0f);
                if (!jni->ExceptionCheck()) return z;
            }
            clear_exc(jni);
            return nullptr;
        }
        if (double_cls != nullptr && double_val_mid != nullptr && double_value_of != nullptr
                && jni->IsInstanceOf(cur_val, double_cls) == JNI_TRUE) {
            jdouble v = jni->CallDoubleMethod(cur_val, double_val_mid);
            if (!jni->ExceptionCheck() && (!std::isfinite(v) || v > 0.0)) {
                jobject z = jni->CallStaticObjectMethod(double_cls, double_value_of, 0.0);
                if (!jni->ExceptionCheck()) return z;
            }
            clear_exc(jni);
            return nullptr;
        }
        if (int_cls != nullptr && int_val_mid != nullptr && int_value_of != nullptr
                && jni->IsInstanceOf(cur_val, int_cls) == JNI_TRUE) {
            jint v = jni->CallIntMethod(cur_val, int_val_mid);
            if (!jni->ExceptionCheck() && v > 0) {
                jobject z = jni->CallStaticObjectMethod(int_cls, int_value_of, 0);
                if (!jni->ExceptionCheck()) return z;
            }
            clear_exc(jni);
            return nullptr;
        }
        if (long_cls != nullptr && long_val_mid != nullptr && long_value_of != nullptr
                && jni->IsInstanceOf(cur_val, long_cls) == JNI_TRUE) {
            jlong v = jni->CallLongMethod(cur_val, long_val_mid);
            if (!jni->ExceptionCheck() && v > 0) {
                jobject z = jni->CallStaticObjectMethod(long_cls, long_value_of, static_cast<jlong>(0));
                if (!jni->ExceptionCheck()) return z;
            }
            clear_exc(jni);
            return nullptr;
        }
        if (bd_cls != nullptr && bd_signum_mid != nullptr && bd_zero != nullptr
                && jni->IsInstanceOf(cur_val, bd_cls) == JNI_TRUE) {
            jint s = jni->CallIntMethod(cur_val, bd_signum_mid);
            if (!jni->ExceptionCheck() && s > 0) return jni->NewLocalRef(bd_zero);
            clear_exc(jni);
            return nullptr;
        }
        if (bi_cls != nullptr && bi_signum_mid != nullptr && bi_zero != nullptr
                && jni->IsInstanceOf(cur_val, bi_cls) == JNI_TRUE) {
            jint s = jni->CallIntMethod(cur_val, bi_signum_mid);
            if (!jni->ExceptionCheck() && s > 0) return jni->NewLocalRef(bi_zero);
            clear_exc(jni);
            return nullptr;
        }
        if (str_cls != nullptr && jni->IsInstanceOf(cur_val, str_cls) == JNI_TRUE) {
            const char* raw = jni->GetStringUTFChars(static_cast<jstring>(cur_val), nullptr);
            bool positive_or_nan = false;
            if (raw != nullptr) {
                const char* p = raw;
                while (*p != '\0' && std::isspace(static_cast<unsigned char>(*p))) ++p;
                if (*p != '\0') {
                    char* endp = nullptr;
                    const double d = std::strtod(p, &endp);
                    if (endp != p) {
                        while (*endp != '\0' && std::isspace(static_cast<unsigned char>(*endp))) ++endp;
                        if (*endp == '\0' && (!std::isfinite(d) || d > 0.0)) {
                            positive_or_nan = true;
                        }
                    }
                }
                jni->ReleaseStringUTFChars(static_cast<jstring>(cur_val), raw);
            }
            clear_exc(jni);
            if (positive_or_nan) {
                jstring zero_s = jni->NewStringUTF("0.0");
                if (!jni->ExceptionCheck()) return zero_s;
                clear_exc(jni);
            }
        }
        return nullptr;
    }

    jlong zero_value_holder_in_place(JNIEnv* jni, jobject holder) const {
        if (jni == nullptr || holder == nullptr) return 0;
        if (atom_ref_cls != nullptr && atom_get_mid != nullptr && atom_cas_mid != nullptr
                && jni->IsInstanceOf(holder, atom_ref_cls) == JNI_TRUE) {
            jobject cur = jni->CallObjectMethod(holder, atom_get_mid);
            if (!jni->ExceptionCheck() && cur != nullptr) {
                jobject repl = make_zero_replacement(jni, cur);
                if (repl != nullptr) {
                    jboolean ok = jni->CallBooleanMethod(holder, atom_cas_mid, cur, repl);
                    jni->DeleteLocalRef(repl);
                    jni->DeleteLocalRef(cur);
                    clear_exc(jni);
                    return ok == JNI_TRUE ? 1 : 0;
                }
                jni->DeleteLocalRef(cur);
            }
            clear_exc(jni);
            return 0;
        }
        jclass hcls = jni->GetObjectClass(holder);
        if (hcls == nullptr || jni->ExceptionCheck()) {
            clear_exc(jni);
            return 0;
        }
        // Single-element primitive float[1] / double[1]
        jfloatArray f_arr = nullptr;
        jdoubleArray d_arr = nullptr;
        (void)f_arr;
        (void)d_arr;
        jclass fa_cls = jni->FindClass("[F");
        jclass da_cls = jni->FindClass("[D");
        clear_exc(jni);
        jlong changed = 0;
        if (fa_cls != nullptr && jni->IsInstanceOf(holder, fa_cls) == JNI_TRUE) {
            auto arr = static_cast<jfloatArray>(holder);
            if (jni->GetArrayLength(arr) == 1) {
                jfloat cur_f = 0.0f;
                jni->GetFloatArrayRegion(arr, 0, 1, &cur_f);
                if (!jni->ExceptionCheck() && (!std::isfinite(cur_f) || cur_f > 0.0f)) {
                    jfloat zero_f = 0.0f;
                    jni->SetFloatArrayRegion(arr, 0, 1, &zero_f);
                    if (!jni->ExceptionCheck()) changed = 1;
                }
            }
            clear_exc(jni);
        } else if (da_cls != nullptr && jni->IsInstanceOf(holder, da_cls) == JNI_TRUE) {
            auto arr = static_cast<jdoubleArray>(holder);
            if (jni->GetArrayLength(arr) == 1) {
                jdouble cur_d = 0.0;
                jni->GetDoubleArrayRegion(arr, 0, 1, &cur_d);
                if (!jni->ExceptionCheck() && (!std::isfinite(cur_d) || cur_d > 0.0)) {
                    jdouble zero_d = 0.0;
                    jni->SetDoubleArrayRegion(arr, 0, 1, &zero_d);
                    if (!jni->ExceptionCheck()) changed = 1;
                }
            }
            clear_exc(jni);
        }
        if (fa_cls != nullptr) jni->DeleteLocalRef(fa_cls);
        if (da_cls != nullptr) jni->DeleteLocalRef(da_cls);
        jni->DeleteLocalRef(hcls);
        return changed;
    }
};

jlong zero_map_storage_direct(JNIEnv* jni, jvmtiEnv* runtime, jobject obj,
        const ZeroHealthMatchKey& match_key, const NumericCoerceCache& num_cache, int depth) {
    if (jni == nullptr || runtime == nullptr || obj == nullptr || depth > 2) return 0;
    if (jni->PushLocalFrame(48) != JNI_OK) {
        clear_exc(jni);
        return 0;
    }
    jclass cls = jni->GetObjectClass(obj);
    if (cls == nullptr || jni->ExceptionCheck()) {
        clear_exc(jni);
        jni->PopLocalFrame(nullptr);
        return 0;
    }
    char* cls_sig_raw = nullptr;
    std::string cls_sig;
    if (runtime->GetClassSignature(cls, &cls_sig_raw, nullptr) == JVMTI_ERROR_NONE && cls_sig_raw != nullptr) {
        cls_sig = cls_sig_raw;
        runtime->Deallocate(reinterpret_cast<unsigned char*>(cls_sig_raw));
    }
    jlong zeroed = 0;

    auto update_entry_field = [&](jobject entry, jclass entry_cls, const char* fname) -> bool {
        jfieldID vfid = jni->GetFieldID(entry_cls, fname, "Ljava/lang/Object;");
        clear_exc(jni);
        if (vfid == nullptr) return false;
        jobject cur_val = jni->GetObjectField(entry, vfid);
        if (jni->ExceptionCheck() || cur_val == nullptr) {
            clear_exc(jni);
            return false;
        }
        jobject repl = num_cache.make_zero_replacement(jni, cur_val);
        if (repl != nullptr) {
            jni->SetObjectField(entry, vfid, repl);
            const bool ok = !jni->ExceptionCheck();
            clear_exc(jni);
            return ok;
        }
        return num_cache.zero_value_holder_in_place(jni, cur_val) > 0;
    };

    auto try_node_chain_map = [&](const char* table_sig, const char* node_cls_name,
            const char* key_owner_name, const char* key_field_name,
            const char* val_field_name, const char* next_sig) -> bool {
        jfieldID tfid = jni->GetFieldID(cls, "table", table_sig);
        clear_exc(jni);
        if (tfid == nullptr) return false;
        jobject tbl_obj = jni->GetObjectField(obj, tfid);
        if (jni->ExceptionCheck() || tbl_obj == nullptr) {
            clear_exc(jni);
            return true;
        }
        jclass node_cls = jni->FindClass(node_cls_name);
        jclass key_owner_cls = key_owner_name != nullptr ? jni->FindClass(key_owner_name) : node_cls;
        clear_exc(jni);
        if (node_cls == nullptr || key_owner_cls == nullptr) return true;
        jfieldID kfid = jni->GetFieldID(key_owner_cls, key_field_name, "Ljava/lang/Object;");
        jfieldID vfid = jni->GetFieldID(node_cls, val_field_name, "Ljava/lang/Object;");
        jfieldID nfid = jni->GetFieldID(node_cls, "next", next_sig);
        clear_exc(jni);
        if (kfid == nullptr || vfid == nullptr || nfid == nullptr) return true;
        auto tbl = static_cast<jobjectArray>(tbl_obj);
        const jsize cap = std::min<jsize>(jni->GetArrayLength(tbl), 65536);
        for (jsize i = 0; i < cap; ++i) {
            if (jni->PushLocalFrame(16) != JNI_OK) {
                clear_exc(jni);
                break;
            }
            jobject node = jni->GetObjectArrayElement(tbl, i);
            int chain_steps = 0;
            while (node != nullptr && chain_steps++ < 64) {
                jobject k = jni->GetObjectField(node, kfid);
                if (!jni->ExceptionCheck() && k != nullptr) {
                    jobject v = jni->GetObjectField(node, vfid);
                    const bool allow_int = num_cache.is_float_or_double_value(jni, v);
                    if (matches_zero_health_key(jni, match_key, k, allow_int)) {
                        if (update_entry_field(node, node_cls, val_field_name)) {
                            ++zeroed;
                        }
                    }
                    if (v != nullptr) jni->DeleteLocalRef(v);
                    jni->DeleteLocalRef(k);
                }
                clear_exc(jni);
                jobject nxt = jni->GetObjectField(node, nfid);
                jni->DeleteLocalRef(node);
                node = nxt;
                clear_exc(jni);
            }
            jni->PopLocalFrame(nullptr);
        }
        return true;
    };

    jclass weak_cls = jni->FindClass("java/util/WeakHashMap");
    jclass hash_cls = jni->FindClass("java/util/HashMap");
    jclass chm_cls = jni->FindClass("java/util/concurrent/ConcurrentHashMap");
    jclass idm_cls = jni->FindClass("java/util/IdentityHashMap");
    jclass map_cls = jni->FindClass("java/util/Map");
    clear_exc(jni);

    bool handled = false;
    if (weak_cls != nullptr && jni->IsInstanceOf(obj, weak_cls) == JNI_TRUE) {
        handled = try_node_chain_map("[Ljava/util/WeakHashMap$Entry;", "java/util/WeakHashMap$Entry",
                "java/lang/ref/Reference", "referent", "value", "Ljava/util/WeakHashMap$Entry;");
    }
    if (!handled && hash_cls != nullptr && jni->IsInstanceOf(obj, hash_cls) == JNI_TRUE) {
        handled = try_node_chain_map("[Ljava/util/HashMap$Node;", "java/util/HashMap$Node",
                nullptr, "key", "value", "Ljava/util/HashMap$Node;");
    }
    if (!handled && chm_cls != nullptr && jni->IsInstanceOf(obj, chm_cls) == JNI_TRUE) {
        handled = try_node_chain_map("[Ljava/util/concurrent/ConcurrentHashMap$Node;",
                "java/util/concurrent/ConcurrentHashMap$Node",
                nullptr, "key", "val", "Ljava/util/concurrent/ConcurrentHashMap$Node;");
    }
    if (!handled && idm_cls != nullptr && jni->IsInstanceOf(obj, idm_cls) == JNI_TRUE) {
        jfieldID tfid = jni->GetFieldID(cls, "table", "[Ljava/lang/Object;");
        clear_exc(jni);
        if (tfid != nullptr) {
            jobject tbl_obj = jni->GetObjectField(obj, tfid);
            if (!jni->ExceptionCheck() && tbl_obj != nullptr) {
                auto tbl = static_cast<jobjectArray>(tbl_obj);
                const jsize len = std::min<jsize>(jni->GetArrayLength(tbl), 65536);
                for (jsize i = 0; i + 1 < len; i += 2) {
                    jobject k = jni->GetObjectArrayElement(tbl, i);
                    jobject v = jni->GetObjectArrayElement(tbl, i + 1);
                    if (!jni->ExceptionCheck() && k != nullptr && v != nullptr) {
                        if (matches_zero_health_key(jni, match_key, k, num_cache.is_float_or_double_value(jni, v))) {
                            jobject repl = num_cache.make_zero_replacement(jni, v);
                            if (repl != nullptr) {
                                jni->SetObjectArrayElement(tbl, i + 1, repl);
                                if (!jni->ExceptionCheck()) ++zeroed;
                                jni->DeleteLocalRef(repl);
                            } else if (num_cache.zero_value_holder_in_place(jni, v) > 0) {
                                ++zeroed;
                            }
                        }
                    }
                    if (k != nullptr) jni->DeleteLocalRef(k);
                    if (v != nullptr) jni->DeleteLocalRef(v);
                    clear_exc(jni);
                }
            }
            handled = true;
        }
        clear_exc(jni);
    }

    // FastUtil open-hash maps (e.g. Object2FloatOpenHashMap, Int2FloatOpenHashMap, Reference2DoubleOpenHashMap)
    if (!handled && cls_sig.rfind("Lit/unimi/dsi/fastutil/", 0) == 0) {
        jfieldID ok_fid = jni->GetFieldID(cls, "key", "[Ljava/lang/Object;");
        clear_exc(jni);
        jfieldID ik_fid = ok_fid == nullptr ? jni->GetFieldID(cls, "key", "[I") : nullptr;
        clear_exc(jni);
        jfieldID fv_fid = jni->GetFieldID(cls, "value", "[F");
        clear_exc(jni);
        jfieldID dv_fid = fv_fid == nullptr ? jni->GetFieldID(cls, "value", "[D") : nullptr;
        clear_exc(jni);
        jfieldID ov_fid = (fv_fid == nullptr && dv_fid == nullptr)
                ? jni->GetFieldID(cls, "value", "[Ljava/lang/Object;") : nullptr;
        clear_exc(jni);
        if ((ok_fid != nullptr || ik_fid != nullptr) && (fv_fid != nullptr || dv_fid != nullptr || ov_fid != nullptr)) {
            handled = true;
            std::vector<jsize> matched_indices;
            if (ok_fid != nullptr) {
                jobject karr_obj = jni->GetObjectField(obj, ok_fid);
                if (!jni->ExceptionCheck() && karr_obj != nullptr) {
                    auto karr = static_cast<jobjectArray>(karr_obj);
                    const jsize len = std::min<jsize>(jni->GetArrayLength(karr), 65536);
                    for (jsize i = 0; i < len; ++i) {
                        jobject k = jni->GetObjectArrayElement(karr, i);
                        if (!jni->ExceptionCheck() && k != nullptr
                                && matches_zero_health_key(jni, match_key, k, fv_fid != nullptr || dv_fid != nullptr)) {
                            matched_indices.push_back(i);
                        }
                        if (k != nullptr) jni->DeleteLocalRef(k);
                        clear_exc(jni);
                    }
                }
            } else if (ik_fid != nullptr && (fv_fid != nullptr || dv_fid != nullptr)) {
                jobject karr_obj = jni->GetObjectField(obj, ik_fid);
                if (!jni->ExceptionCheck() && karr_obj != nullptr) {
                    auto karr = static_cast<jintArray>(karr_obj);
                    const jsize len = std::min<jsize>(jni->GetArrayLength(karr), 65536);
                    std::vector<jint> ints(static_cast<std::size_t>(len));
                    jni->GetIntArrayRegion(karr, 0, len, ints.data());
                    if (!jni->ExceptionCheck()) {
                        for (jsize i = 0; i < len; ++i) {
                            if (static_cast<jlong>(ints[static_cast<std::size_t>(i)]) == match_key.entity_id
                                    && match_key.entity_id != 0) {
                                matched_indices.push_back(i);
                            }
                        }
                    }
                }
            }
            clear_exc(jni);
            if (!matched_indices.empty()) {
                if (fv_fid != nullptr) {
                    jobject varr_obj = jni->GetObjectField(obj, fv_fid);
                    if (!jni->ExceptionCheck() && varr_obj != nullptr) {
                        auto varr = static_cast<jfloatArray>(varr_obj);
                        const jsize vlen = jni->GetArrayLength(varr);
                        for (jsize idx : matched_indices) {
                            if (idx >= 0 && idx < vlen) {
                                jfloat cur = 0.0f;
                                jni->GetFloatArrayRegion(varr, idx, 1, &cur);
                                if (!jni->ExceptionCheck() && (!std::isfinite(cur) || cur > 0.0f)) {
                                    jfloat z = 0.0f;
                                    jni->SetFloatArrayRegion(varr, idx, 1, &z);
                                    if (!jni->ExceptionCheck()) ++zeroed;
                                }
                            }
                            clear_exc(jni);
                        }
                    }
                } else if (dv_fid != nullptr) {
                    jobject varr_obj = jni->GetObjectField(obj, dv_fid);
                    if (!jni->ExceptionCheck() && varr_obj != nullptr) {
                        auto varr = static_cast<jdoubleArray>(varr_obj);
                        const jsize vlen = jni->GetArrayLength(varr);
                        for (jsize idx : matched_indices) {
                            if (idx >= 0 && idx < vlen) {
                                jdouble cur = 0.0;
                                jni->GetDoubleArrayRegion(varr, idx, 1, &cur);
                                if (!jni->ExceptionCheck() && (!std::isfinite(cur) || cur > 0.0)) {
                                    jdouble z = 0.0;
                                    jni->SetDoubleArrayRegion(varr, idx, 1, &z);
                                    if (!jni->ExceptionCheck()) ++zeroed;
                                }
                            }
                            clear_exc(jni);
                        }
                    }
                } else if (ov_fid != nullptr) {
                    jobject varr_obj = jni->GetObjectField(obj, ov_fid);
                    if (!jni->ExceptionCheck() && varr_obj != nullptr) {
                        auto varr = static_cast<jobjectArray>(varr_obj);
                        const jsize vlen = jni->GetArrayLength(varr);
                        for (jsize idx : matched_indices) {
                            if (idx >= 0 && idx < vlen) {
                                jobject v = jni->GetObjectArrayElement(varr, idx);
                                if (!jni->ExceptionCheck() && v != nullptr) {
                                    jobject repl = num_cache.make_zero_replacement(jni, v);
                                    if (repl != nullptr) {
                                        jni->SetObjectArrayElement(varr, idx, repl);
                                        if (!jni->ExceptionCheck()) ++zeroed;
                                        jni->DeleteLocalRef(repl);
                                    } else if (num_cache.zero_value_holder_in_place(jni, v) > 0) {
                                        ++zeroed;
                                    }
                                    jni->DeleteLocalRef(v);
                                }
                            }
                            clear_exc(jni);
                        }
                    }
                }
            }
        }
        clear_exc(jni);
    }

    // Unwrap custom Map subclasses or wrapper objects up to depth 2
    if (!handled && depth < 2) {
        jclass walk = static_cast<jclass>(jni->NewLocalRef(cls));
        for (int sdepth = 0; sdepth < 4 && walk != nullptr; ++sdepth) {
            jint fcnt = 0;
            jfieldID* fids = nullptr;
            if (runtime->GetClassFields(walk, &fcnt, &fids) == JVMTI_ERROR_NONE && fids != nullptr) {
                for (jint fi = 0; fi < fcnt; ++fi) {
                    jint mods = 0;
                    char* fsig = nullptr;
                    if (runtime->GetFieldModifiers(walk, fids[fi], &mods) == JVMTI_ERROR_NONE
                            && (mods & 0x0008) == 0
                            && runtime->GetFieldName(walk, fids[fi], nullptr, &fsig, nullptr) == JVMTI_ERROR_NONE) {
                        if (fsig != nullptr && fsig[0] == 'L') {
                            jobject inner = jni->GetObjectField(obj, fids[fi]);
                            if (!jni->ExceptionCheck() && inner != nullptr
                                    && jni->IsSameObject(inner, obj) != JNI_TRUE) {
                                const bool is_inner_map = map_cls != nullptr
                                        && jni->IsInstanceOf(inner, map_cls) == JNI_TRUE;
                                if (is_inner_map || !is_protected_purge_sig(fsig)) {
                                    zeroed += zero_map_storage_direct(
                                            jni, runtime, inner, match_key, num_cache, depth + 1);
                                }
                            }
                            if (inner != nullptr) jni->DeleteLocalRef(inner);
                            clear_exc(jni);
                        }
                    }
                    if (fsig != nullptr) runtime->Deallocate(reinterpret_cast<unsigned char*>(fsig));
                }
                runtime->Deallocate(reinterpret_cast<unsigned char*>(fids));
            }
            jclass sup = jni->GetSuperclass(walk);
            jni->DeleteLocalRef(walk);
            walk = sup;
            if (jni->ExceptionCheck()) {
                clear_exc(jni);
                if (walk != nullptr) jni->DeleteLocalRef(walk);
                walk = nullptr;
            }
            if (walk != nullptr) {
                char* wsig = nullptr;
                bool stop = true;
                if (runtime->GetClassSignature(walk, &wsig, nullptr) == JVMTI_ERROR_NONE && wsig != nullptr) {
                    stop = (std::strcmp(wsig, "Ljava/lang/Object;") == 0);
                    runtime->Deallocate(reinterpret_cast<unsigned char*>(wsig));
                }
                if (stop) {
                    jni->DeleteLocalRef(walk);
                    walk = nullptr;
                }
            }
        }
        if (walk != nullptr) jni->DeleteLocalRef(walk);
    }

    jni->PopLocalFrame(nullptr);
    clear_exc(jni);
    return zeroed;
}

bool object_points_to_target_or_uuid(JNIEnv* jni, jvmtiEnv* runtime, jobject obj,
        jobject target, jobject target_uuid, jmethodID equals_mid, bool clear_matches,
        jfieldID* out_server_boss_fid, jobject* out_server_boss_cls) {
    if (jni == nullptr || runtime == nullptr || obj == nullptr) return false;
    jclass obj_cls = jni->GetObjectClass(obj);
    if (obj_cls == nullptr || jni->ExceptionCheck()) {
        clear_exc(jni);
        return false;
    }
    bool matched = false;
    jclass walk = obj_cls;
    for (int depth = 0; depth < 6 && walk != nullptr; ++depth) {
        char* wsig = nullptr;
        bool stop = true;
        if (runtime->GetClassSignature(walk, &wsig, nullptr) == JVMTI_ERROR_NONE && wsig != nullptr) {
            stop = is_protected_purge_sig(wsig);
            runtime->Deallocate(reinterpret_cast<unsigned char*>(wsig));
        }
        if (stop) break;
        jint fcnt = 0;
        jfieldID* fids = nullptr;
        if (runtime->GetClassFields(walk, &fcnt, &fids) == JVMTI_ERROR_NONE && fids != nullptr) {
            for (jint fi = 0; fi < fcnt; ++fi) {
                jint mods = 0;
                char* fsig = nullptr;
                if (runtime->GetFieldModifiers(walk, fids[fi], &mods) == JVMTI_ERROR_NONE
                        && (mods & 0x0008) == 0
                        && runtime->GetFieldName(walk, fids[fi], nullptr, &fsig, nullptr) == JVMTI_ERROR_NONE) {
                    if (fsig != nullptr && fsig[0] == 'L') {
                        jobject val = jni->GetObjectField(obj, fids[fi]);
                        if (!jni->ExceptionCheck() && val != nullptr) {
                            bool hit = (target != nullptr && jni->IsSameObject(val, target) == JNI_TRUE);
                            if (!hit && target_uuid != nullptr && equals_mid != nullptr
                                    && std::strcmp(fsig, "Ljava/util/UUID;") == 0) {
                                jboolean eq = jni->CallBooleanMethod(target_uuid, equals_mid, val);
                                hit = (!jni->ExceptionCheck() && eq == JNI_TRUE);
                                clear_exc(jni);
                            }
                            if (hit) {
                                matched = true;
                                if (clear_matches) {
                                    jni->SetObjectField(obj, fids[fi], nullptr);
                                    clear_exc(jni);
                                }
                            } else if (clear_matches && std::strcmp(fsig, "Lnet/minecraft/server/level/ServerBossEvent;") == 0) {
                                jclass sb_cls = jni->GetObjectClass(val);
                                if (!jni->ExceptionCheck() && sb_cls != nullptr) {
                                    static std::atomic<jmethodID> set_vis_mid{nullptr};
                                    static std::atomic<jmethodID> rm_all_mid{nullptr};
                                    jmethodID vis = resolve_dual_cached_mid(jni, set_vis_mid, sb_cls, "m_8321_", "setVisible", "(Z)V");
                                    jmethodID rma = resolve_dual_cached_mid(jni, rm_all_mid, sb_cls, "m_7706_", "removeAllPlayers", "()V");
                                    if (vis != nullptr) jni->CallVoidMethod(val, vis, JNI_FALSE);
                                    clear_exc(jni);
                                    if (rma != nullptr) jni->CallVoidMethod(val, rma);
                                    clear_exc(jni);
                                    jni->DeleteLocalRef(sb_cls);
                                }
                                jni->SetObjectField(obj, fids[fi], nullptr);
                                clear_exc(jni);
                            }
                        }
                        if (val != nullptr) jni->DeleteLocalRef(val);
                        clear_exc(jni);
                    }
                }
                if (fsig != nullptr) runtime->Deallocate(reinterpret_cast<unsigned char*>(fsig));
            }
            runtime->Deallocate(reinterpret_cast<unsigned char*>(fids));
        }
        jclass sup = jni->GetSuperclass(walk);
        jni->DeleteLocalRef(walk);
        walk = sup;
        if (jni->ExceptionCheck()) {
            clear_exc(jni);
            if (walk != nullptr) jni->DeleteLocalRef(walk);
            walk = nullptr;
        }
    }
    if (walk != nullptr) jni->DeleteLocalRef(walk);
    (void)out_server_boss_fid;
    (void)out_server_boss_cls;
    return matched;
}

void flip_host_lifecycle_booleans(JNIEnv* jni, jvmtiEnv* runtime, jobject obj) {
    if (jni == nullptr || runtime == nullptr || obj == nullptr) return;
    jclass walk = jni->GetObjectClass(obj);
    for (int depth = 0; depth < 6 && walk != nullptr; ++depth) {
        char* wsig = nullptr;
        bool stop = true;
        if (runtime->GetClassSignature(walk, &wsig, nullptr) == JVMTI_ERROR_NONE && wsig != nullptr) {
            stop = is_protected_purge_sig(wsig);
            runtime->Deallocate(reinterpret_cast<unsigned char*>(wsig));
        }
        if (stop) break;
        jint fcnt = 0;
        jfieldID* fids = nullptr;
        if (runtime->GetClassFields(walk, &fcnt, &fids) == JVMTI_ERROR_NONE && fids != nullptr) {
            for (jint fi = 0; fi < fcnt; ++fi) {
                jint mods = 0;
                char* fname = nullptr;
                char* fsig = nullptr;
                if (runtime->GetFieldModifiers(walk, fids[fi], &mods) == JVMTI_ERROR_NONE
                        && (mods & 0x0008) == 0
                        && runtime->GetFieldName(walk, fids[fi], &fname, &fsig, nullptr) == JVMTI_ERROR_NONE) {
                    if (fsig != nullptr && std::strcmp(fsig, "Z") == 0 && fname != nullptr) {
                        std::string low(fname);
                        for (char& ch : low) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                        if (low.find("remove") != std::string::npos || low.find("dead") != std::string::npos
                                || low.find("discard") != std::string::npos) {
                            jni->SetBooleanField(obj, fids[fi], JNI_TRUE);
                        } else if (low.find("alive") != std::string::npos) {
                            jni->SetBooleanField(obj, fids[fi], JNI_FALSE);
                        }
                        clear_exc(jni);
                    }
                }
                if (fname != nullptr) runtime->Deallocate(reinterpret_cast<unsigned char*>(fname));
                if (fsig != nullptr) runtime->Deallocate(reinterpret_cast<unsigned char*>(fsig));
            }
            runtime->Deallocate(reinterpret_cast<unsigned char*>(fids));
        }
        jclass sup = jni->GetSuperclass(walk);
        jni->DeleteLocalRef(walk);
        walk = sup;
        if (jni->ExceptionCheck()) {
            clear_exc(jni);
            if (walk != nullptr) jni->DeleteLocalRef(walk);
            walk = nullptr;
        }
    }
    if (walk != nullptr) jni->DeleteLocalRef(walk);
}

jlong remove_from_arraylist_backing_direct(JNIEnv* jni, jclass arraylist_cls, jobject col,
        jobject a, jobject b) {
    if (jni == nullptr || arraylist_cls == nullptr || col == nullptr) return 0;
    if (jni->IsInstanceOf(col, arraylist_cls) != JNI_TRUE) return 0;
    static std::atomic<jfieldID> ed_fid{nullptr};
    static std::atomic<jfieldID> sz_fid{nullptr};
    jfieldID df = ed_fid.load(std::memory_order_acquire);
    jfieldID sf = sz_fid.load(std::memory_order_acquire);
    if (df == nullptr) {
        df = jni->GetFieldID(arraylist_cls, "elementData", "[Ljava/lang/Object;");
        clear_exc(jni);
        if (df != nullptr) ed_fid.store(df, std::memory_order_release);
    }
    if (sf == nullptr) {
        sf = jni->GetFieldID(arraylist_cls, "size", "I");
        clear_exc(jni);
        if (sf != nullptr) sz_fid.store(sf, std::memory_order_release);
    }
    if (df == nullptr || sf == nullptr) return 0;
    jobject ed_obj = jni->GetObjectField(col, df);
    jint size = jni->GetIntField(col, sf);
    if (jni->ExceptionCheck() || ed_obj == nullptr || size <= 0) {
        clear_exc(jni);
        if (ed_obj != nullptr) jni->DeleteLocalRef(ed_obj);
        return 0;
    }
    auto data = static_cast<jobjectArray>(ed_obj);
    const jint arr_len = jni->GetArrayLength(data);
    const jint limit = std::min<jint>(size, arr_len);
    jint write_idx = 0;
    jlong removed = 0;
    for (jint r = 0; r < limit; ++r) {
        jobject elem = jni->GetObjectArrayElement(data, r);
        const bool drop = !jni->ExceptionCheck() && elem != nullptr
                && ((a != nullptr && jni->IsSameObject(elem, a) == JNI_TRUE)
                        || (b != nullptr && jni->IsSameObject(elem, b) == JNI_TRUE));
        clear_exc(jni);
        if (drop) {
            ++removed;
            if (elem != nullptr) jni->DeleteLocalRef(elem);
            continue;
        }
        if (write_idx != r) {
            jni->SetObjectArrayElement(data, write_idx, elem);
            clear_exc(jni);
        }
        if (elem != nullptr) jni->DeleteLocalRef(elem);
        ++write_idx;
    }
    if (removed > 0) {
        for (jint tail = write_idx; tail < limit; ++tail) {
            jni->SetObjectArrayElement(data, tail, nullptr);
            clear_exc(jni);
        }
        jni->SetIntField(col, sf, write_idx);
        clear_exc(jni);
    }
    jni->DeleteLocalRef(ed_obj);
    return removed;
}

}  // namespace

jlong zero_external_health_maps(JNIEnv* jni, jvmtiEnv* runtime, jobject target,
        jobject extra_classes_arr, jobject uuid_str_obj, jlong entity_id) {
    if (jni == nullptr || runtime == nullptr || target == nullptr) return 0;
    if (jni->PushLocalFrame(64) != JNI_OK) {
        clear_exc(jni);
        return 0;
    }
    std::vector<jclass> candidates = collect_zero_health_candidate_classes(jni, runtime, target, extra_classes_arr);
    if (candidates.empty()) {
        jni->PopLocalFrame(nullptr);
        return 0;
    }

    jclass obj_cls = jni->FindClass("java/lang/Object");
    jmethodID obj_eq = obj_cls != nullptr ? jni->GetMethodID(obj_cls, "equals", "(Ljava/lang/Object;)Z") : nullptr;
    jclass int_cls = jni->FindClass("java/lang/Integer");
    jmethodID int_val = int_cls != nullptr ? jni->GetMethodID(int_cls, "intValue", "()I") : nullptr;
    clear_exc(jni);

    ZeroHealthMatchKey match_key{};
    match_key.target = target;
    match_key.uuid_obj = resolve_target_uuid_obj(jni, target);
    match_key.uuid_str = uuid_str_obj;
    match_key.entity_id = entity_id;
    match_key.obj_equals_mid = obj_eq;
    match_key.integer_cls = int_cls;
    match_key.int_value_mid = int_val;

    NumericCoerceCache num_cache{};
    num_cache.init(jni);

    jclass map_cls = jni->FindClass("java/util/Map");
    clear_exc(jni);

    jlong total_zeroed = 0;
    for (jclass c : candidates) {
        jint fcnt = 0;
        jfieldID* fids = nullptr;
        if (runtime->GetClassFields(c, &fcnt, &fids) == JVMTI_ERROR_NONE && fids != nullptr) {
            for (jint fi = 0; fi < fcnt; ++fi) {
                jint mods = 0;
                char* fsig = nullptr;
                if (runtime->GetFieldModifiers(c, fids[fi], &mods) == JVMTI_ERROR_NONE
                        && (mods & 0x0008) != 0
                        && runtime->GetFieldName(c, fids[fi], nullptr, &fsig, nullptr) == JVMTI_ERROR_NONE) {
                    if (fsig != nullptr && fsig[0] == 'L') {
                        jobject fval = jni->GetStaticObjectField(c, fids[fi]);
                        if (!jni->ExceptionCheck() && fval != nullptr) {
                            const bool is_map = map_cls != nullptr && jni->IsInstanceOf(fval, map_cls) == JNI_TRUE;
                            if (is_map || !is_protected_purge_sig(fsig)) {
                                total_zeroed += zero_map_storage_direct(jni, runtime, fval, match_key, num_cache, 0);
                            }
                        }
                        if (fval != nullptr) jni->DeleteLocalRef(fval);
                        clear_exc(jni);
                    }
                }
                if (fsig != nullptr) runtime->Deallocate(reinterpret_cast<unsigned char*>(fsig));
            }
            runtime->Deallocate(reinterpret_cast<unsigned char*>(fids));
        }
        jni->DeleteLocalRef(c);
    }

    jni->PopLocalFrame(nullptr);
    clear_exc(jni);
    return total_zeroed;
}

jlong detach_zero_health_host(JNIEnv* jni, jvmtiEnv* runtime, jvmtiEnv* tag_env,
        jobject target, jobject extra_classes_arr, bool deep_reverse_scan) {
    if (jni == nullptr || runtime == nullptr || target == nullptr) return 0;
    (void)tag_env;
    if (jni->PushLocalFrame(64) != JNI_OK) {
        clear_exc(jni);
        return 0;
    }

    jclass entity_cls = jni->FindClass("net/minecraft/world/entity/Entity");
    jclass level_cls = jni->FindClass("net/minecraft/world/level/Level");
    jclass col_cls = jni->FindClass("java/util/Collection");
    jclass map_cls = jni->FindClass("java/util/Map");
    jclass arr_list_cls = jni->FindClass("java/util/ArrayList");
    jclass obj_arr_cls = jni->FindClass("[Ljava/lang/Object;");
    jclass obj_cls = jni->FindClass("java/lang/Object");
    jmethodID obj_eq = obj_cls != nullptr ? jni->GetMethodID(obj_cls, "equals", "(Ljava/lang/Object;)Z") : nullptr;
    clear_exc(jni);

    jobject target_uuid = resolve_target_uuid_obj(jni, target);
    struct HostCandidate {
        jobject host{nullptr};
        jobject owner_on_target{nullptr};
        jfieldID fwd_fid{nullptr};
    };
    std::vector<HostCandidate> hosts;
    auto add_host = [&](jobject h, jobject owner_on_target, jfieldID fwd_fid) {
        if (h == nullptr || hosts.size() >= 32) return;
        for (const auto& ex : hosts) {
            if (jni->IsSameObject(ex.host, h) == JNI_TRUE) return;
        }
        jobject h_ref = jni->NewLocalRef(h);
        if (h_ref != nullptr) {
            hosts.push_back(HostCandidate{h_ref, owner_on_target != nullptr ? jni->NewLocalRef(owner_on_target) : nullptr, fwd_fid});
        }
    };

    auto is_eligible_host_obj = [&](jobject val) -> bool {
        if (val == nullptr || jni->IsSameObject(val, target) == JNI_TRUE) return false;
        if (entity_cls != nullptr && jni->IsInstanceOf(val, entity_cls) == JNI_TRUE) return false;
        if (level_cls != nullptr && jni->IsInstanceOf(val, level_cls) == JNI_TRUE) return false;
        if (col_cls != nullptr && jni->IsInstanceOf(val, col_cls) == JNI_TRUE) return false;
        if (map_cls != nullptr && jni->IsInstanceOf(val, map_cls) == JNI_TRUE) return false;
        jclass vcls = jni->GetObjectClass(val);
        if (vcls == nullptr || jni->ExceptionCheck()) {
            clear_exc(jni);
            return false;
        }
        char* vsig = nullptr;
        bool eligible = false;
        if (runtime->GetClassSignature(vcls, &vsig, nullptr) == JVMTI_ERROR_NONE && vsig != nullptr) {
            eligible = vsig[0] == 'L' && !is_protected_purge_sig(vsig);
            runtime->Deallocate(reinterpret_cast<unsigned char*>(vsig));
        }
        jni->DeleteLocalRef(vcls);
        return eligible;
    };

    // Phase A: bidirectional reference discovery from target's non-static fields
    jclass walk = jni->GetObjectClass(target);
    for (int depth = 0; depth < 6 && walk != nullptr; ++depth) {
        char* wsig = nullptr;
        bool stop = true;
        if (runtime->GetClassSignature(walk, &wsig, nullptr) == JVMTI_ERROR_NONE && wsig != nullptr) {
            stop = is_protected_purge_sig(wsig);
            runtime->Deallocate(reinterpret_cast<unsigned char*>(wsig));
        }
        if (stop) break;
        jint fcnt = 0;
        jfieldID* fids = nullptr;
        if (runtime->GetClassFields(walk, &fcnt, &fids) == JVMTI_ERROR_NONE && fids != nullptr) {
            for (jint fi = 0; fi < fcnt; ++fi) {
                jint mods = 0;
                char* fsig = nullptr;
                if (runtime->GetFieldModifiers(walk, fids[fi], &mods) == JVMTI_ERROR_NONE
                        && (mods & 0x0008) == 0
                        && runtime->GetFieldName(walk, fids[fi], nullptr, &fsig, nullptr) == JVMTI_ERROR_NONE) {
                    if (fsig != nullptr && fsig[0] == 'L' && !is_protected_purge_sig(fsig)) {
                        jobject cand = jni->GetObjectField(target, fids[fi]);
                        if (!jni->ExceptionCheck() && is_eligible_host_obj(cand)
                                && object_points_to_target_or_uuid(jni, runtime, cand, target, target_uuid, obj_eq,
                                        false, nullptr, nullptr)) {
                            add_host(cand, target, fids[fi]);
                        }
                        if (cand != nullptr) jni->DeleteLocalRef(cand);
                        clear_exc(jni);
                    }
                }
                if (fsig != nullptr) runtime->Deallocate(reinterpret_cast<unsigned char*>(fsig));
            }
            runtime->Deallocate(reinterpret_cast<unsigned char*>(fids));
        }
        jclass sup = jni->GetSuperclass(walk);
        jni->DeleteLocalRef(walk);
        walk = sup;
        if (jni->ExceptionCheck()) {
            clear_exc(jni);
            if (walk != nullptr) jni->DeleteLocalRef(walk);
            walk = nullptr;
        }
    }
    if (walk != nullptr) jni->DeleteLocalRef(walk);

    std::vector<jclass> candidates = collect_zero_health_candidate_classes(jni, runtime, target, extra_classes_arr);

    // Phase B: deep reverse discovery from static fields/lists when clone respawn is observed
    if (deep_reverse_scan && !candidates.empty()) {
        for (jclass c : candidates) {
            jint fcnt = 0;
            jfieldID* fids = nullptr;
            if (runtime->GetClassFields(c, &fcnt, &fids) == JVMTI_ERROR_NONE && fids != nullptr) {
                for (jint fi = 0; fi < fcnt; ++fi) {
                    jint mods = 0;
                    char* fsig = nullptr;
                    if (runtime->GetFieldModifiers(c, fids[fi], &mods) == JVMTI_ERROR_NONE
                            && (mods & 0x0008) != 0
                            && runtime->GetFieldName(c, fids[fi], nullptr, &fsig, nullptr) == JVMTI_ERROR_NONE) {
                        if (fsig != nullptr && (fsig[0] == 'L' || fsig[0] == '[')) {
                            jobject val = jni->GetStaticObjectField(c, fids[fi]);
                            if (!jni->ExceptionCheck() && val != nullptr) {
                                if (arr_list_cls != nullptr && jni->IsInstanceOf(val, arr_list_cls) == JNI_TRUE) {
                                    jfieldID df = jni->GetFieldID(arr_list_cls, "elementData", "[Ljava/lang/Object;");
                                    jfieldID sf = jni->GetFieldID(arr_list_cls, "size", "I");
                                    clear_exc(jni);
                                    if (df != nullptr && sf != nullptr) {
                                        jobject ed_obj = jni->GetObjectField(val, df);
                                        jint sz = jni->GetIntField(val, sf);
                                        if (!jni->ExceptionCheck() && ed_obj != nullptr && sz > 0) {
                                            auto arr = static_cast<jobjectArray>(ed_obj);
                                            const jint lim = std::min<jint>(sz, jni->GetArrayLength(arr));
                                            for (jint ei = 0; ei < lim; ++ei) {
                                                jobject elem = jni->GetObjectArrayElement(arr, ei);
                                                if (!jni->ExceptionCheck() && is_eligible_host_obj(elem)
                                                        && object_points_to_target_or_uuid(jni, runtime, elem,
                                                                target, target_uuid, obj_eq, false, nullptr, nullptr)) {
                                                    add_host(elem, nullptr, nullptr);
                                                }
                                                if (elem != nullptr) jni->DeleteLocalRef(elem);
                                                clear_exc(jni);
                                            }
                                        }
                                        if (ed_obj != nullptr) jni->DeleteLocalRef(ed_obj);
                                    }
                                } else if (is_eligible_host_obj(val)
                                        && object_points_to_target_or_uuid(jni, runtime, val,
                                                target, target_uuid, obj_eq, false, nullptr, nullptr)) {
                                    add_host(val, nullptr, nullptr);
                                }
                            }
                            if (val != nullptr) jni->DeleteLocalRef(val);
                            clear_exc(jni);
                        }
                    }
                    if (fsig != nullptr) runtime->Deallocate(reinterpret_cast<unsigned char*>(fsig));
                }
                runtime->Deallocate(reinterpret_cast<unsigned char*>(fids));
            }
        }
    }

    jlong detached = 0;
    jmethodID col_remove_mid = col_cls != nullptr ? jni->GetMethodID(col_cls, "remove", "(Ljava/lang/Object;)Z") : nullptr;
    clear_exc(jni);

    for (auto& hc : hosts) {
        if (hc.host == nullptr) continue;
        object_points_to_target_or_uuid(jni, runtime, hc.host, target, target_uuid, obj_eq, true, nullptr, nullptr);
        flip_host_lifecycle_booleans(jni, runtime, hc.host);
        if (hc.owner_on_target != nullptr && hc.fwd_fid != nullptr) {
            jni->SetObjectField(hc.owner_on_target, hc.fwd_fid, nullptr);
            clear_exc(jni);
        }
        // Purge host and target references from static collections & fields across candidate classes
        for (jclass c : candidates) {
            jint fcnt = 0;
            jfieldID* fids = nullptr;
            if (runtime->GetClassFields(c, &fcnt, &fids) == JVMTI_ERROR_NONE && fids != nullptr) {
                for (jint fi = 0; fi < fcnt; ++fi) {
                    jint mods = 0;
                    char* fsig = nullptr;
                    if (runtime->GetFieldModifiers(c, fids[fi], &mods) == JVMTI_ERROR_NONE
                            && (mods & 0x0008) != 0
                            && runtime->GetFieldName(c, fids[fi], nullptr, &fsig, nullptr) == JVMTI_ERROR_NONE) {
                        if (fsig != nullptr && (fsig[0] == 'L' || fsig[0] == '[')) {
                            jobject val = jni->GetStaticObjectField(c, fids[fi]);
                            if (!jni->ExceptionCheck() && val != nullptr) {
                                if (jni->IsSameObject(val, hc.host) == JNI_TRUE && (mods & 0x0010) == 0) {
                                    jni->SetStaticObjectField(c, fids[fi], nullptr);
                                } else if (arr_list_cls != nullptr && jni->IsInstanceOf(val, arr_list_cls) == JNI_TRUE) {
                                    remove_from_arraylist_backing_direct(jni, arr_list_cls, val, hc.host, target);
                                } else if (col_cls != nullptr && col_remove_mid != nullptr
                                        && jni->IsInstanceOf(val, col_cls) == JNI_TRUE) {
                                    jni->CallBooleanMethod(val, col_remove_mid, hc.host);
                                    clear_exc(jni);
                                    jni->CallBooleanMethod(val, col_remove_mid, target);
                                } else if (obj_arr_cls != nullptr && jni->IsInstanceOf(val, obj_arr_cls) == JNI_TRUE) {
                                    auto arr = static_cast<jobjectArray>(val);
                                    const jsize alen = std::min<jsize>(jni->GetArrayLength(arr), 4096);
                                    for (jsize ai = 0; ai < alen; ++ai) {
                                        jobject elem = jni->GetObjectArrayElement(arr, ai);
                                        if (!jni->ExceptionCheck() && elem != nullptr
                                                && (jni->IsSameObject(elem, hc.host) == JNI_TRUE
                                                        || jni->IsSameObject(elem, target) == JNI_TRUE)) {
                                            jni->SetObjectArrayElement(arr, ai, nullptr);
                                        }
                                        if (elem != nullptr) jni->DeleteLocalRef(elem);
                                        clear_exc(jni);
                                    }
                                }
                            }
                            if (val != nullptr) jni->DeleteLocalRef(val);
                            clear_exc(jni);
                        }
                    }
                    if (fsig != nullptr) runtime->Deallocate(reinterpret_cast<unsigned char*>(fsig));
                }
                runtime->Deallocate(reinterpret_cast<unsigned char*>(fids));
            }
        }
        ++detached;
        jni->DeleteLocalRef(hc.host);
        if (hc.owner_on_target != nullptr) jni->DeleteLocalRef(hc.owner_on_target);
    }

    for (jclass c : candidates) {
        jni->DeleteLocalRef(c);
    }
    jni->PopLocalFrame(nullptr);
    clear_exc(jni);
    return detached;
}

}  // namespace internal
}  // namespace noc::stealth

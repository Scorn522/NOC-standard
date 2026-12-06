#include "hotspot_stealth_internal.hpp"
#include "noc/bridge_state.hpp"
#include "noc/heap_sweep.hpp"
#include "noc/hotspot_structs.hpp"
#include "noc/jvmti_guard.hpp"
#include "noc/masked_gref.hpp"
#include "noc/win_guard.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <mutex>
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

}  // namespace internal
}  // namespace noc::stealth

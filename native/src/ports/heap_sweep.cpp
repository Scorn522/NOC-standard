#include "noc/heap_sweep.hpp"
#include "noc/bridge_state.hpp"
#include "noc/hotspot_structs.hpp"
#include "noc/masked_gref.hpp"
#include "noc/win_guard.hpp"

#include <algorithm>
#include <cstring>
#include <mutex>
#include <vector>
#include <windows.h>

namespace noc::detail {

std::atomic<bool> heap_sweep_enabled{true};
std::atomic<std::uint64_t> heap_sweeps_run{0};
std::atomic<std::uint64_t> heap_refs_detached{0};
std::atomic<std::uint64_t> stw_walks_skipped{0};
std::atomic<std::uint64_t> jni_global_escalations{0};

namespace {

constexpr jlong kSuspectTag = 0x4E4F4332LL;
constexpr jlong kExcludedTag = 0x4E4F4333LL;
constexpr jlong kContainerClassTag = 0x4E4F4334LL;
constexpr jlong kThirdPartyClassTag = 0x4E4F4335LL;
constexpr jlong kTpHolderTag = 0x4E4F4336LL;
constexpr jlong kFutureClassTag = 0x4E4F4337LL;
constexpr jlong kFutureObjTag = 0x4E4F4338LL;
constexpr jlong kSterilizedWrapperTag = 0x4E4F4339LL;
constexpr jlong kRogueThreadTag = 0x4E4F433ALL;
constexpr jlong kHeapEntityClassTag = 0x4E4F433BLL;
constexpr jlong kHeapEntityObjTag = 0x4E4F433CLL;
constexpr int kMaxTaggedSuspects = 1024;

std::atomic<bool> sweep_in_progress{false};
std::atomic<std::uint64_t> last_stw_end_ms{0};
std::atomic<std::uint64_t> last_stw_duration_ms{0};
std::mutex rogue_thread_mutex;
std::vector<MaskedGlobalRef> rogue_thread_grefs;

struct ScopedStwWalk {
    bool active{false};
    bool did_stw{false};
    std::uint64_t stw_start_ms{0};
    std::uint64_t stw_end_ms{0};

    explicit ScopedStwWalk(bool high_priority) noexcept {
        active = try_acquire_stw_walk(high_priority);
    }

    void begin_stw() noexcept {
        if (active) {
            stw_start_ms = static_cast<std::uint64_t>(GetTickCount64());
        }
    }

    void end_stw() noexcept {
        if (active) {
            stw_end_ms = static_cast<std::uint64_t>(GetTickCount64());
            did_stw = true;
        }
    }

    ~ScopedStwWalk() noexcept {
        if (active) {
            release_stw_walk(stw_start_ms, stw_end_ms, did_stw);
        }
    }

    ScopedStwWalk(const ScopedStwWalk&) = delete;
    ScopedStwWalk& operator=(const ScopedStwWalk&) = delete;
};

struct SweepScanState {
    int suspect_count{0};
    int tp_holder_count{0};
    int future_count{0};
    int jni_global_hits{0};
    int rogue_thread_count{0};
};

bool starts_with(const char* text, const char* prefix) {
    return text != nullptr && std::strncmp(text, prefix, std::strlen(prefix)) == 0;
}

bool is_protected_runtime_class(const char* sig) {
    if (sig == nullptr || sig[0] != 'L') return true;
    static constexpr const char* kProtectedPrefixes[] = {
        "Ljava/", "Ljavax/", "Ljakarta/", "Ljdk/", "Lsun/", "Lcom/sun/",
        "Lnet/minecraft/", "Lcom/mojang/", "Lnet/minecraftforge/",
        "Lcpw/mods/", "Lscorn/noc/", "Lit/unimi/", "Lcom/google/",
        "Lorg/apache/", "Lorg/spongepowered/", "Lorg/lwjgl/",
        "Lorg/objectweb/", "Lorg/slf4j/", "Lio/netty/",
        "Lorg/jline/", "Ljoptsimple/", "Lcom/electronwill/",
        "Lnet/minecrell/", "Lorg/openjdk/", "Lcom/ibm/",
        "Lorg/codehaus/", "Lorg/checkerframework/"
    };
    for (const char* prefix : kProtectedPrefixes) {
        if (starts_with(sig, prefix)) return true;
    }
    return false;
}

jint JNICALL heap_reference_cb(jvmtiHeapReferenceKind reference_kind, const jvmtiHeapReferenceInfo* ref_info,
        jlong class_tag, jlong referrer_class_tag, jlong, jlong* tag_ptr, jlong* referrer_tag_ptr,
        jint, void* user_data) {
    (void)ref_info;
    auto* state = static_cast<SweepScanState*>(user_data);
    if (reference_kind == JVMTI_HEAP_REFERENCE_JNI_GLOBAL && tag_ptr != nullptr && *tag_ptr == retired_tag) {
        ++state->jni_global_hits;
        return JVMTI_VISIT_OBJECTS;
    }
    if ((reference_kind == JVMTI_HEAP_REFERENCE_STACK_LOCAL
            || reference_kind == JVMTI_HEAP_REFERENCE_JNI_LOCAL
            || reference_kind == JVMTI_HEAP_REFERENCE_THREAD)
            && tag_ptr != nullptr
            && (*tag_ptr == retired_tag || *tag_ptr == kSuspectTag || *tag_ptr == kTpHolderTag)
            && referrer_tag_ptr != nullptr && *referrer_tag_ptr == 0
            && state->rogue_thread_count < 32) {
        *referrer_tag_ptr = kRogueThreadTag;
        ++state->rogue_thread_count;
        return JVMTI_VISIT_OBJECTS;
    }
    const bool interesting_kind = reference_kind == JVMTI_HEAP_REFERENCE_FIELD
            || reference_kind == JVMTI_HEAP_REFERENCE_STATIC_FIELD
            || reference_kind == JVMTI_HEAP_REFERENCE_ARRAY_ELEMENT;
    if (!interesting_kind || tag_ptr == nullptr || referrer_tag_ptr == nullptr) {
        return JVMTI_VISIT_OBJECTS;
    }
    if (*tag_ptr == retired_tag
            && (*referrer_tag_ptr == 0 || *referrer_tag_ptr == kThirdPartyClassTag)
            && *referrer_tag_ptr != executed_entity_class_tag
            && *referrer_tag_ptr != protected_holder_tag
            && state->suspect_count < kMaxTaggedSuspects) {
        *referrer_tag_ptr = kSuspectTag;
        ++state->suspect_count;
    } else if ((referrer_class_tag == kThirdPartyClassTag || referrer_class_tag == executed_entity_class_tag
                    || *referrer_tag_ptr == kThirdPartyClassTag || referrer_class_tag == 0)
            && (class_tag == kContainerClassTag || *tag_ptr == retired_tag || *tag_ptr == kSuspectTag)
            && (*referrer_tag_ptr == 0 || *referrer_tag_ptr == kThirdPartyClassTag)
            && *referrer_tag_ptr != executed_entity_class_tag
            && *referrer_tag_ptr != protected_holder_tag
            && state->tp_holder_count < kMaxTaggedSuspects) {
        *referrer_tag_ptr = kTpHolderTag;
        ++state->tp_holder_count;
    }
    if (referrer_class_tag == kFutureClassTag && *referrer_tag_ptr == 0
            && state->future_count < 4096) {
        *referrer_tag_ptr = kFutureObjTag;
        ++state->future_count;
    }
    return JVMTI_VISIT_OBJECTS;
}

struct CachedUtilClasses {
    jclass collection_cls{nullptr};
    jmethodID collection_remove{nullptr};
    jclass map_cls{nullptr};
    jmethodID map_values{nullptr};
    jmethodID map_keyset{nullptr};
    jclass iterator_cls{nullptr};
    jmethodID iter_has_next{nullptr};
    jmethodID iter_next{nullptr};
    jmethodID iter_remove{nullptr};
    jclass iterable_cls{nullptr};
    jmethodID iterable_iter{nullptr};
    jclass reference_cls{nullptr};
    jclass future_task_cls{nullptr};
    jmethodID future_cancel{nullptr};
    jfieldID future_callable_fid{nullptr};
    jclass runnable_adapter_cls{nullptr};
    jfieldID adapter_task_fid{nullptr};

    bool init(JNIEnv* jni) {
        collection_cls = jni->FindClass("java/util/Collection");
        map_cls = jni->FindClass("java/util/Map");
        iterator_cls = jni->FindClass("java/util/Iterator");
        iterable_cls = jni->FindClass("java/lang/Iterable");
        reference_cls = jni->FindClass("java/lang/ref/Reference");
        if (jni->ExceptionCheck() || !collection_cls || !map_cls || !iterator_cls || !iterable_cls || !reference_cls) {
            clear_jni_exception(jni);
            return false;
        }
        collection_remove = jni->GetMethodID(collection_cls, "remove", "(Ljava/lang/Object;)Z");
        map_values = jni->GetMethodID(map_cls, "values", "()Ljava/util/Collection;");
        map_keyset = jni->GetMethodID(map_cls, "keySet", "()Ljava/util/Set;");
        iter_has_next = jni->GetMethodID(iterator_cls, "hasNext", "()Z");
        iter_next = jni->GetMethodID(iterator_cls, "next", "()Ljava/lang/Object;");
        iter_remove = jni->GetMethodID(iterator_cls, "remove", "()V");
        iterable_iter = jni->GetMethodID(iterable_cls, "iterator", "()Ljava/util/Iterator;");
        if (jni->ExceptionCheck() || !collection_remove || !map_values || !map_keyset
                || !iter_has_next || !iter_next || !iter_remove || !iterable_iter) {
            clear_jni_exception(jni);
            return false;
        }
        future_task_cls = jni->FindClass("java/util/concurrent/FutureTask");
        if (future_task_cls != nullptr && !jni->ExceptionCheck()) {
            future_cancel = jni->GetMethodID(future_task_cls, "cancel", "(Z)Z");
            future_callable_fid = jni->GetFieldID(future_task_cls, "callable", "Ljava/util/concurrent/Callable;");
        }
        clear_jni_exception(jni);
        runnable_adapter_cls = jni->FindClass("java/util/concurrent/Executors$RunnableAdapter");
        if (runnable_adapter_cls != nullptr && !jni->ExceptionCheck()) {
            adapter_task_fid = jni->GetFieldID(runnable_adapter_cls, "task", "Ljava/lang/Runnable;");
        }
        clear_jni_exception(jni);
        return true;
    }
};

bool is_target_or_sterilized_wrapper(JNIEnv* jni, jobject candidate, jobject target) {
    if (candidate == nullptr || target == nullptr) return false;
    if (jni->IsSameObject(candidate, target) == JNI_TRUE) return true;
    jlong tag = 0;
    return tag_env != nullptr && tag_env->GetTag(candidate, &tag) == JVMTI_ERROR_NONE
            && tag == kSterilizedWrapperTag;
}

bool is_wrapper_snapshot_field_sig(const char* sig) {
    if (sig == nullptr) return false;
    static constexpr const char* kSnapshotSigs[] = {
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
    for (const char* s : kSnapshotSigs) {
        if (std::strcmp(sig, s) == 0) return true;
    }
    return false;
}

jint detach_via_iterator(JNIEnv* jni, const CachedUtilClasses& util, jobject collection, jobject target) {
    if (collection == nullptr || target == nullptr) return 0;
    jobject it = jni->CallObjectMethod(collection, util.iterable_iter);
    if (jni->ExceptionCheck() || it == nullptr) {
        clear_jni_exception(jni);
        return 0;
    }
    jint removed = 0;
    for (int limit = 0; limit < 4096; ++limit) {
        jboolean has = jni->CallBooleanMethod(it, util.iter_has_next);
        if (jni->ExceptionCheck() || !has) {
            clear_jni_exception(jni);
            break;
        }
        jobject elem = jni->CallObjectMethod(it, util.iter_next);
        if (jni->ExceptionCheck()) {
            clear_jni_exception(jni);
            break;
        }
        if (is_target_or_sterilized_wrapper(jni, elem, target)) {
            jni->CallVoidMethod(it, util.iter_remove);
            if (jni->ExceptionCheck()) {
                clear_jni_exception(jni);
                jni->DeleteLocalRef(elem);
                break;
            }
            ++removed;
        }
        if (elem != nullptr) jni->DeleteLocalRef(elem);
    }
    jni->DeleteLocalRef(it);
    return removed;
}

jint clear_container_or_array(JNIEnv* jni, const CachedUtilClasses& util, jobject candidate,
        jobject target, bool allow_raw_object_array) {
    if (candidate == nullptr || target == nullptr || jni->IsSameObject(candidate, target)) return 0;
    if (jni->IsInstanceOf(candidate, util.reference_cls)) return 0;

    if (jni->IsInstanceOf(candidate, util.collection_cls)) {
        jint removed = 0;
        for (int tries = 0; tries < 16; ++tries) {
            jboolean ok = jni->CallBooleanMethod(candidate, util.collection_remove, target);
            if (jni->ExceptionCheck()) {
                clear_jni_exception(jni);
                break;
            }
            if (!ok) break;
            ++removed;
        }
        return removed;
    }

    if (jni->IsInstanceOf(candidate, util.map_cls)) {
        jint removed = 0;
        jobject values = jni->CallObjectMethod(candidate, util.map_values);
        if (!jni->ExceptionCheck() && values != nullptr) {
            removed += detach_via_iterator(jni, util, values, target);
            jni->DeleteLocalRef(values);
        } else {
            clear_jni_exception(jni);
        }
        jobject keys = jni->CallObjectMethod(candidate, util.map_keyset);
        if (!jni->ExceptionCheck() && keys != nullptr) {
            removed += detach_via_iterator(jni, util, keys, target);
            jni->DeleteLocalRef(keys);
        } else {
            clear_jni_exception(jni);
        }
        return removed;
    }

    jclass cls = jni->GetObjectClass(candidate);
    if (cls == nullptr) {
        clear_jni_exception(jni);
        return 0;
    }
    JvmtiBuffer<char> sig;
    const jvmtiError sig_err = tag_env->GetClassSignature(cls, &sig.bytes, nullptr);
    jni->DeleteLocalRef(cls);
    if (sig_err != JVMTI_ERROR_NONE || sig.bytes == nullptr) return 0;
    if (sig.bytes[0] != '[' || sig.bytes[1] != 'L') return 0;

    const bool entity_array = starts_with(sig.bytes, "[Lnet/minecraft/world/entity/");
    if (!allow_raw_object_array && !entity_array) return 0;

    auto arr = static_cast<jobjectArray>(candidate);
    const jsize len = jni->GetArrayLength(arr);
    if (jni->ExceptionCheck()) {
        clear_jni_exception(jni);
        return 0;
    }
    jint cleared = 0;
    for (jsize i = 0; i < len && i < 4096; ++i) {
        jobject elem = jni->GetObjectArrayElement(arr, i);
        if (jni->ExceptionCheck()) {
            clear_jni_exception(jni);
            break;
        }
        if (is_target_or_sterilized_wrapper(jni, elem, target)) {
            jni->SetObjectArrayElement(arr, i, nullptr);
            if (!jni->ExceptionCheck()) {
                ++cleared;
            } else {
                clear_jni_exception(jni);
            }
        }
        if (elem != nullptr) jni->DeleteLocalRef(elem);
    }
    return cleared;
}

jint scrub_class_hierarchy_fields(JNIEnv* jni, const CachedUtilClasses& util, jobject instance,
        jclass start_cls, jobject target, bool static_only) {
    if (start_cls == nullptr || target == nullptr) return 0;
    jint detached = 0;
    jclass cur = static_cast<jclass>(jni->NewLocalRef(start_cls));
    for (int depth = 0; depth < 8 && cur != nullptr; ++depth) {
        JvmtiBuffer<char> cls_sig;
        if (tag_env->GetClassSignature(cur, &cls_sig.bytes, nullptr) != JVMTI_ERROR_NONE
                || is_protected_runtime_class(cls_sig.bytes)) {
            jni->DeleteLocalRef(cur);
            break;
        }
        JvmtiBuffer<jfieldID> fields;
        jint field_count = 0;
        if (tag_env->GetClassFields(cur, &field_count, &fields.bytes) == JVMTI_ERROR_NONE && fields.bytes != nullptr) {
            for (jint i = 0; i < field_count; ++i) {
                jfieldID fid = fields.bytes[i];
                jint mods = 0;
                JvmtiBuffer<char> f_sig;
                if (tag_env->GetFieldModifiers(cur, fid, &mods) != JVMTI_ERROR_NONE
                        || tag_env->GetFieldName(cur, fid, nullptr, &f_sig.bytes, nullptr) != JVMTI_ERROR_NONE
                        || f_sig.bytes == nullptr) {
                    continue;
                }
                if (f_sig.bytes[0] != 'L' && f_sig.bytes[0] != '[') continue;
                const bool is_static = (mods & 0x0008) != 0;
                if (static_only && !is_static) continue;
                if (!static_only && is_static) continue;

                jobject val = is_static ? jni->GetStaticObjectField(cur, fid) : jni->GetObjectField(instance, fid);
                if (jni->ExceptionCheck()) {
                    clear_jni_exception(jni);
                    continue;
                }
                if (val == nullptr) continue;
                if (is_target_or_sterilized_wrapper(jni, val, target)) {
                    if (is_static) jni->SetStaticObjectField(cur, fid, nullptr);
                    else jni->SetObjectField(instance, fid, nullptr);
                    if (!jni->ExceptionCheck()) {
                        ++detached;
                    } else {
                        clear_jni_exception(jni);
                    }
                } else {
                    detached += clear_container_or_array(jni, util, val, target, true);
                }
                jni->DeleteLocalRef(val);
            }
            if (!static_only && instance != nullptr && detached > 0) {
                tag_env->SetTag(instance, kSterilizedWrapperTag);
                for (jint i = 0; i < field_count; ++i) {
                    jfieldID fid = fields.bytes[i];
                    jint mods = 0;
                    JvmtiBuffer<char> f_sig;
                    if (tag_env->GetFieldModifiers(cur, fid, &mods) != JVMTI_ERROR_NONE
                            || (mods & 0x0008) != 0
                            || tag_env->GetFieldName(cur, fid, nullptr, &f_sig.bytes, nullptr) != JVMTI_ERROR_NONE
                            || f_sig.bytes == nullptr) {
                        continue;
                    }
                    if (is_wrapper_snapshot_field_sig(f_sig.bytes)) {
                        jni->SetObjectField(instance, fid, nullptr);
                        clear_jni_exception(jni);
                    }
                }
            }
        }
        jclass next = static_only ? nullptr : jni->GetSuperclass(cur);
        jni->DeleteLocalRef(cur);
        cur = next;
        if (jni->ExceptionCheck()) {
            clear_jni_exception(jni);
            if (cur != nullptr) jni->DeleteLocalRef(cur);
            cur = nullptr;
        }
    }
    return detached;
}

void untag_all(JNIEnv* jni, const std::vector<jobject>& extra_tagged, jlong expected_tag) {
    for (jobject obj : extra_tagged) {
        if (obj == nullptr) continue;
        jlong cur = 0;
        if (tag_env->GetTag(obj, &cur) == JVMTI_ERROR_NONE && cur == expected_tag) {
            tag_env->SetTag(obj, 0);
        }
        jni->DeleteLocalRef(obj);
    }
}

void untag_tag_value(JNIEnv* jni, jlong tag) {
    jint count = 0;
    jobject* objs = nullptr;
    if (tag_env->GetObjectsWithTags(1, &tag, &count, &objs, nullptr) == JVMTI_ERROR_NONE && objs != nullptr) {
        for (jint i = 0; i < count; ++i) {
            if (objs[i] != nullptr) {
                tag_env->SetTag(objs[i], 0);
                jni->DeleteLocalRef(objs[i]);
            }
        }
        tag_env->Deallocate(reinterpret_cast<unsigned char*>(objs));
    }
}

}  // namespace

jint JNICALL sweep_heap_refs(JNIEnv* jni, jclass, jobject target, jobject excluded_roots) {
    platform::arm_current_thread();
    if (!heap_sweep_enabled.load() || jni == nullptr || target == nullptr || tag_env == nullptr) {
        return 0;
    }

    jlong target_tag = 0;
    if (tag_env->GetTag(target, &target_tag) != JVMTI_ERROR_NONE || target_tag != retired_tag) {
        return 0;
    }
    ScopedStwWalk stw_guard(true);
    if (!stw_guard.active) {
        return 0;
    }
    if (jni->PushLocalFrame(128) != JNI_OK) {
        clear_jni_exception(jni);
        return 0;
    }

    struct SweepCleanupGuard {
        JNIEnv* jni;
        jobject target;
        jclass* loaded_classes{nullptr};
        std::vector<jobject> tagged_excludes;
        std::vector<jobject> tagged_containers;
        std::vector<jclass> tp_classes;

        ~SweepCleanupGuard() {
            if (loaded_classes != nullptr) {
                tag_env->Deallocate(reinterpret_cast<unsigned char*>(loaded_classes));
                loaded_classes = nullptr;
            }
            untag_tag_value(jni, kSuspectTag);
            untag_tag_value(jni, kTpHolderTag);
            untag_tag_value(jni, kSterilizedWrapperTag);
            untag_tag_value(jni, kRogueThreadTag);
            untag_tag_value(jni, kFutureObjTag);
            for (jclass tp_cls : tp_classes) {
                jlong cur = 0;
                if (tag_env->GetTag(tp_cls, &cur) == JVMTI_ERROR_NONE
                        && (cur == kThirdPartyClassTag || cur == kTpHolderTag || cur == kFutureClassTag)) {
                    tag_env->SetTag(tp_cls, 0);
                }
                jni->DeleteLocalRef(tp_cls);
            }
            untag_all(jni, tagged_containers, kContainerClassTag);
            untag_all(jni, tagged_excludes, kExcludedTag);
            tag_env->SetTag(target, retired_tag);
            clear_jni_exception(jni);
            jni->PopLocalFrame(nullptr);
        }
    } cleanup{jni, target};

    CachedUtilClasses util;
    if (!util.init(jni)) {
        return 0;
    }

    jint detached = 0;
    try {
        jclass obj_array_cls = jni->FindClass("[Ljava/lang/Object;");
        if (obj_array_cls != nullptr && excluded_roots != nullptr && jni->IsInstanceOf(excluded_roots, obj_array_cls)) {
            auto arr = static_cast<jobjectArray>(excluded_roots);
            const jsize len = jni->GetArrayLength(arr);
            cleanup.tagged_excludes.reserve(static_cast<std::size_t>(len > 64 ? 64 : (len > 0 ? len : 0)));
            for (jsize i = 0; i < len && i < 64; ++i) {
                jobject root = jni->GetObjectArrayElement(arr, i);
                if (root != nullptr) {
                    jlong cur = 0;
                    if (tag_env->GetTag(root, &cur) == JVMTI_ERROR_NONE && cur == 0) {
                        cleanup.tagged_excludes.push_back(root);
                        tag_env->SetTag(root, kExcludedTag);
                    } else {
                        jni->DeleteLocalRef(root);
                    }
                }
            }
        }
        if (obj_array_cls != nullptr) jni->DeleteLocalRef(obj_array_cls);
        clear_jni_exception(jni);

        static constexpr const char* kContainerNames[] = {
            "java/util/ArrayList", "java/util/LinkedList", "java/util/concurrent/CopyOnWriteArrayList",
            "java/util/HashSet", "java/util/LinkedHashSet", "java/util/HashMap",
            "java/util/LinkedHashMap", "java/util/concurrent/ConcurrentHashMap",
            "java/util/IdentityHashMap", "java/util/WeakHashMap", "java/util/Vector"
        };
        for (const char* name : kContainerNames) {
            jclass cls = jni->FindClass(name);
            if (jni->ExceptionCheck() || cls == nullptr) {
                clear_jni_exception(jni);
                continue;
            }
            jlong cur = 0;
            if (tag_env->GetTag(cls, &cur) == JVMTI_ERROR_NONE && cur == 0) {
                cleanup.tagged_containers.push_back(cls);
                tag_env->SetTag(cls, kContainerClassTag);
            } else {
                jni->DeleteLocalRef(cls);
            }
        }

        jint loaded_count = 0;
        if (tag_env->GetLoadedClasses(&loaded_count, &cleanup.loaded_classes) == JVMTI_ERROR_NONE
                && cleanup.loaded_classes != nullptr) {
            for (jint i = 0; i < loaded_count; ++i) {
                jclass cls = cleanup.loaded_classes[i];
                if (cls == nullptr) continue;
                JvmtiBuffer<char> sig;
                if (tag_env->GetClassSignature(cls, &sig.bytes, nullptr) == JVMTI_ERROR_NONE && sig.bytes != nullptr) {
                    jlong desired_tag = 0;
                    if (util.future_task_cls != nullptr && jni->IsAssignableFrom(cls, util.future_task_cls)) {
                        desired_tag = kFutureClassTag;
                    } else if (!is_protected_runtime_class(sig.bytes)) {
                        desired_tag = kThirdPartyClassTag;
                    }
                    if (jni->ExceptionCheck()) clear_jni_exception(jni);
                    if (desired_tag != 0) {
                        jlong cur = 0;
                        if (tag_env->GetTag(cls, &cur) == JVMTI_ERROR_NONE && cur == 0) {
                            cleanup.tp_classes.push_back(cls);
                            tag_env->SetTag(cls, desired_tag);
                            continue;
                        }
                    }
                }
                jni->DeleteLocalRef(cls);
            }
            tag_env->Deallocate(reinterpret_cast<unsigned char*>(cleanup.loaded_classes));
            cleanup.loaded_classes = nullptr;
        }

        SweepScanState scan_state{};
        jvmtiHeapCallbacks callbacks{};
        callbacks.heap_reference_callback = heap_reference_cb;
        stw_guard.begin_stw();
        const jvmtiError walk_err = tag_env->FollowReferences(0, nullptr, nullptr, &callbacks, &scan_state);
        stw_guard.end_stw();

        if (walk_err == JVMTI_ERROR_NONE) {
            auto cancel_matching_futures = [&]() {
                if (util.future_task_cls == nullptr || util.future_cancel == nullptr
                        || util.future_callable_fid == nullptr) {
                    return;
                }
                jint fcount = 0;
                jobject* fobjs = nullptr;
                const jlong qtag = kFutureObjTag;
                if (tag_env->GetObjectsWithTags(1, &qtag, &fcount, &fobjs, nullptr) != JVMTI_ERROR_NONE
                        || fobjs == nullptr) {
                    return;
                }
                for (jint i = 0; i < fcount; ++i) {
                    jobject obj = fobjs[i];
                    if (obj == nullptr) continue;
                    tag_env->SetTag(obj, 0);
                    if (jni->PushLocalFrame(16) == JNI_OK) {
                        jobject payload = jni->GetObjectField(obj, util.future_callable_fid);
                        if (!jni->ExceptionCheck() && payload != nullptr) {
                            jlong ptag = 0;
                            tag_env->GetTag(payload, &ptag);
                            if (util.runnable_adapter_cls != nullptr && util.adapter_task_fid != nullptr
                                    && jni->IsInstanceOf(payload, util.runnable_adapter_cls)) {
                                jobject inner = jni->GetObjectField(payload, util.adapter_task_fid);
                                if (!jni->ExceptionCheck() && inner != nullptr) {
                                    jni->DeleteLocalRef(payload);
                                    payload = inner;
                                    ptag = 0;
                                    tag_env->GetTag(payload, &ptag);
                                }
                                clear_jni_exception(jni);
                            }
                            bool holds_target = (ptag == kSuspectTag || jni->IsSameObject(payload, target));
                            if (!holds_target) {
                                jclass pcls = jni->GetObjectClass(payload);
                                if (pcls != nullptr) {
                                    if (scrub_class_hierarchy_fields(jni, util, payload, pcls, target, false) > 0) {
                                        holds_target = true;
                                        ++detached;
                                    }
                                    jni->DeleteLocalRef(pcls);
                                }
                            }
                            if (holds_target) {
                                jboolean cancelled = jni->CallBooleanMethod(obj, util.future_cancel, JNI_FALSE);
                                clear_jni_exception(jni);
                                if (cancelled) ++detached;
                            }
                            jni->DeleteLocalRef(payload);
                        }
                        clear_jni_exception(jni);
                        jni->PopLocalFrame(nullptr);
                    }
                    jni->DeleteLocalRef(obj);
                }
                tag_env->Deallocate(reinterpret_cast<unsigned char*>(fobjs));
            };

            cancel_matching_futures();
            auto process_tagged = [&](jlong query_tag) {
                jint found = 0;
                jobject* objs = nullptr;
                if (tag_env->GetObjectsWithTags(1, &query_tag, &found, &objs, nullptr) != JVMTI_ERROR_NONE
                        || objs == nullptr) {
                    return;
                }
                for (jint i = 0; i < found; ++i) {
                    jobject obj = objs[i];
                    if (obj == nullptr) continue;
                    tag_env->SetTag(obj, 0);
                    if (jni->PushLocalFrame(32) == JNI_OK) {
                        jclass cls = jni->GetObjectClass(obj);
                        if (cls != nullptr) {
                            JvmtiBuffer<char> sig;
                            if (tag_env->GetClassSignature(cls, &sig.bytes, nullptr) == JVMTI_ERROR_NONE
                                    && sig.bytes != nullptr) {
                                if (sig.bytes[0] == '[') {
                                    detached += clear_container_or_array(jni, util, obj, target, false);
                                } else if (std::strcmp(sig.bytes, "Ljava/lang/Class;") == 0) {
                                    detached += scrub_class_hierarchy_fields(jni, util, nullptr,
                                            static_cast<jclass>(obj), target, true);
                                } else if (util.future_task_cls != nullptr && util.future_cancel != nullptr
                                        && util.future_callable_fid != nullptr
                                        && jni->IsInstanceOf(obj, util.future_task_cls)) {
                                    jobject payload = jni->GetObjectField(obj, util.future_callable_fid);
                                    if (!jni->ExceptionCheck() && payload != nullptr) {
                                        if (util.runnable_adapter_cls != nullptr && util.adapter_task_fid != nullptr
                                                && jni->IsInstanceOf(payload, util.runnable_adapter_cls)) {
                                            jobject inner = jni->GetObjectField(payload, util.adapter_task_fid);
                                            if (!jni->ExceptionCheck() && inner != nullptr) {
                                                jni->DeleteLocalRef(payload);
                                                payload = inner;
                                            }
                                            clear_jni_exception(jni);
                                        }
                                        jclass pcls = jni->GetObjectClass(payload);
                                        const jint cleaned = pcls != nullptr
                                                ? scrub_class_hierarchy_fields(jni, util, payload, pcls, target, false)
                                                : 0;
                                        if (pcls != nullptr) jni->DeleteLocalRef(pcls);
                                        if (cleaned > 0 || jni->IsSameObject(payload, target)) {
                                            jboolean cancelled = jni->CallNonvirtualBooleanMethod(
                                                    obj, util.future_task_cls, util.future_cancel, JNI_FALSE);
                                            clear_jni_exception(jni);
                                            detached += cleaned + (cancelled ? 1 : 0);
                                        }
                                        jni->DeleteLocalRef(payload);
                                    }
                                    clear_jni_exception(jni);
                                } else if (!is_protected_runtime_class(sig.bytes)) {
                                    detached += scrub_class_hierarchy_fields(jni, util, obj, cls, target, false);
                                }
                            }
                            jni->DeleteLocalRef(cls);
                        }
                        jni->PopLocalFrame(nullptr);
                    }
                    jni->DeleteLocalRef(obj);
                }
                tag_env->Deallocate(reinterpret_cast<unsigned char*>(objs));
            };

            process_tagged(kSuspectTag);
            process_tagged(kTpHolderTag);

            {
                jint rcnt = 0;
                jobject* robjs = nullptr;
                const jlong rtag = kRogueThreadTag;
                if (tag_env->GetObjectsWithTags(1, &rtag, &rcnt, &robjs, nullptr) == JVMTI_ERROR_NONE
                        && robjs != nullptr) {
                    jclass thr_cls = jni->FindClass("java/lang/Thread");
                    jmethodID get_name = thr_cls != nullptr
                            ? jni->GetMethodID(thr_cls, "getName", "()Ljava/lang/String;") : nullptr;
                    clear_jni_exception(jni);
                    for (jint ri = 0; ri < rcnt; ++ri) {
                        jobject robj = robjs[ri];
                        if (robj == nullptr) continue;
                        tag_env->SetTag(robj, 0);
                        if (thr_cls != nullptr && get_name != nullptr && jni->IsInstanceOf(robj, thr_cls)) {
                            auto jname = static_cast<jstring>(jni->CallObjectMethod(robj, get_name));
                            if (!jni->ExceptionCheck() && jname != nullptr) {
                                const char* cname = jni->GetStringUTFChars(jname, nullptr);
                                bool prot = true;
                                if (cname != nullptr) {
                                    prot = std::strcmp(cname, "main") == 0
                                            || std::strcmp(cname, "Render thread") == 0
                                            || std::strcmp(cname, "Server thread") == 0
                                            || std::strcmp(cname, "Attach Listener") == 0
                                            || std::strcmp(cname, "DestroyJavaVM") == 0
                                            || std::strcmp(cname, "Notification Thread") == 0
                                            || std::strcmp(cname, "Common-Cleaner") == 0
                                            || std::strcmp(cname, "Sound engine") == 0
                                            || starts_with(cname, "Worker-") || starts_with(cname, "Netty ")
                                            || starts_with(cname, "IO-Worker") || starts_with(cname, "ForkJoinPool")
                                            || starts_with(cname, "Reference") || starts_with(cname, "Finalizer")
                                            || starts_with(cname, "Signal") || starts_with(cname, "Cleaner")
                                            || starts_with(cname, "Log4j") || starts_with(cname, "AsyncAppender")
                                            || starts_with(cname, "Timer")
                                            || starts_with(cname, "modloading-worker") || starts_with(cname, "Worldgen-")
                                            || starts_with(cname, "C1 ") || starts_with(cname, "C2 ")
                                            || starts_with(cname, "GC ") || starts_with(cname, "G1 ")
                                            || starts_with(cname, "VM ") || starts_with(cname, "Service ")
                                            || starts_with(cname, "Monitor ") || starts_with(cname, "Sweeper")
                                            || starts_with(cname, "JFR");
                                    jni->ReleaseStringUTFChars(jname, cname);
                                }
                                jni->DeleteLocalRef(jname);
                                if (!prot) {
                                    record_rogue_thread_candidate(jni, robj);
                                }
                            }
                            clear_jni_exception(jni);
                        }
                        jni->DeleteLocalRef(robj);
                    }
                    if (thr_cls != nullptr) jni->DeleteLocalRef(thr_cls);
                    tag_env->Deallocate(reinterpret_cast<unsigned char*>(robjs));
                }
            }

            if (scan_state.jni_global_hits > 0 && runtime != nullptr) {
                detached += escalate_jni_global_target_hierarchy(jni, target);
            }
        }
    } catch (...) {
        clear_jni_exception(jni);
        return 0;
    }

    heap_sweeps_run.fetch_add(1);
    if (detached > 0) {
        heap_refs_detached.fetch_add(static_cast<std::uint64_t>(detached));
    }
    return detached;
}

bool try_acquire_stw_walk(bool high_priority) noexcept {
    bool expected = false;
    if (!sweep_in_progress.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        stw_walks_skipped.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    const std::uint64_t now = static_cast<std::uint64_t>(GetTickCount64());
    const std::uint64_t last_end = last_stw_end_ms.load(std::memory_order_acquire);
    const std::uint64_t last_dur = last_stw_duration_ms.load(std::memory_order_acquire);
    const std::uint64_t min_gap = high_priority
            ? std::clamp<std::uint64_t>(last_dur * 2ULL, 150ULL, 1500ULL)
            : std::clamp<std::uint64_t>(last_dur * 4ULL, 400ULL, 3000ULL);
    if (last_end != 0ULL && now >= last_end && (now - last_end) < min_gap) {
        sweep_in_progress.store(false, std::memory_order_release);
        stw_walks_skipped.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    return true;
}

void release_stw_walk(std::uint64_t stw_start_ms, std::uint64_t stw_end_ms, bool did_stw) noexcept {
    if (did_stw) {
        const std::uint64_t dur = stw_end_ms >= stw_start_ms ? (stw_end_ms - stw_start_ms) : 0ULL;
        last_stw_duration_ms.store(dur, std::memory_order_release);
        last_stw_end_ms.store(stw_end_ms, std::memory_order_release);
    }
    sweep_in_progress.store(false, std::memory_order_release);
}

jint escalate_jni_global_target_hierarchy(JNIEnv* jni, jobject target) {
    if (jni == nullptr || target == nullptr || runtime == nullptr || tag_env == nullptr) {
        return 0;
    }
    jclass cur = jni->GetObjectClass(target);
    clear_jni_exception(jni);
    jint total = 0;
    for (int hop = 0; hop < 6 && cur != nullptr; ++hop) {
        bool stop = true;
        JvmtiBuffer<char> sig;
        if (tag_env->GetClassSignature(cur, &sig.bytes, nullptr) == JVMTI_ERROR_NONE && sig.bytes != nullptr) {
            stop = is_protected_runtime_class(sig.bytes);
        }
        if (stop) {
            jni->DeleteLocalRef(cur);
            cur = nullptr;
            break;
        }
        total += hotspot::direct_neutralize_klass_methods(jni, runtime, cur, JNI_FALSE);
        clear_jni_exception(jni);
        jclass next = jni->GetSuperclass(cur);
        clear_jni_exception(jni);
        jni->DeleteLocalRef(cur);
        cur = next;
    }
    if (cur != nullptr) {
        jni->DeleteLocalRef(cur);
    }
    if (total > 0) {
        jni_global_escalations.fetch_add(1, std::memory_order_relaxed);
    }
    clear_jni_exception(jni);
    return total;
}

void record_rogue_thread_candidate(JNIEnv* jni, jobject thread_obj) {
    if (jni == nullptr || thread_obj == nullptr) return;
    std::lock_guard<std::mutex> lock(rogue_thread_mutex);
    for (const auto& existing : rogue_thread_grefs) {
        if (existing.is_same(jni, thread_obj)) {
            return;
        }
    }
    if (rogue_thread_grefs.size() >= 32) return;
    MaskedGlobalRef gref;
    if (gref.reset(jni, thread_obj)) {
        rogue_thread_grefs.push_back(std::move(gref));
    } else {
        clear_jni_exception(jni);
    }
}

jobjectArray drain_rogue_thread_candidates(JNIEnv* jni) {
    if (jni == nullptr) return nullptr;
    std::vector<MaskedGlobalRef> drained;
    {
        std::lock_guard<std::mutex> lock(rogue_thread_mutex);
        drained.swap(rogue_thread_grefs);
    }
    if (drained.empty()) return nullptr;
    jclass thr_cls = jni->FindClass("java/lang/Thread");
    jobjectArray arr = thr_cls != nullptr
            ? jni->NewObjectArray(static_cast<jsize>(drained.size()), thr_cls, nullptr) : nullptr;
    if (arr != nullptr && !jni->ExceptionCheck()) {
        for (jsize i = 0; i < static_cast<jsize>(drained.size()); ++i) {
            jni->SetObjectArrayElement(arr, i, drained[i].decode());
        }
    }
    for (auto& g : drained) {
        g.clear(jni);
    }
    if (thr_cls != nullptr) jni->DeleteLocalRef(thr_cls);
    clear_jni_exception(jni);
    return arr;
}

jobjectArray find_heap_entities(JNIEnv* jni, jclass entity_cls, jobject target_level, jint max_count) {
    if (jni == nullptr || entity_cls == nullptr || tag_env == nullptr) return nullptr;
    ScopedStwWalk stw_guard(false);
    if (!stw_guard.active) {
        return nullptr;
    }
    const jint limit = (max_count > 0 && max_count <= 256) ? max_count : 64;
    if (jni->PushLocalFrame(64) != JNI_OK) {
        clear_jni_exception(jni);
        return nullptr;
    }

    std::vector<jclass> matched_classes;
    bool has_executed_tagged = false;
    jclass* loaded = nullptr;
    jint loaded_cnt = 0;
    if (tag_env->GetLoadedClasses(&loaded_cnt, &loaded) == JVMTI_ERROR_NONE && loaded != nullptr) {
        for (jint i = 0; i < loaded_cnt; ++i) {
            jclass cls = loaded[i];
            if (cls == nullptr) continue;
            JvmtiBuffer<char> sig;
            if (tag_env->GetClassSignature(cls, &sig.bytes, nullptr) == JVMTI_ERROR_NONE
                    && sig.bytes != nullptr && !is_protected_runtime_class(sig.bytes)
                    && jni->IsAssignableFrom(cls, entity_cls) == JNI_TRUE) {
                jlong cur = 0;
                if (tag_env->GetTag(cls, &cur) == JVMTI_ERROR_NONE) {
                    if (cur == executed_entity_class_tag) {
                        has_executed_tagged = true;
                    } else if (cur == 0) {
                        tag_env->SetTag(cls, kHeapEntityClassTag);
                        matched_classes.push_back(cls);
                        continue;
                    }
                }
            }
            if (jni->ExceptionCheck()) clear_jni_exception(jni);
            jni->DeleteLocalRef(cls);
        }
        tag_env->Deallocate(reinterpret_cast<unsigned char*>(loaded));
    }

    struct HeapIterState {
        int count;
        int limit;
    } iter_state{0, limit};

    jobjectArray result_arr = nullptr;
    if (!matched_classes.empty() || has_executed_tagged) {
        jvmtiHeapCallbacks cbs{};
        cbs.heap_iteration_callback = [](jlong class_tag, jlong, jlong* tag_ptr, jint, void* ud) -> jint {
            auto* st = static_cast<HeapIterState*>(ud);
            if ((class_tag == kHeapEntityClassTag || class_tag == executed_entity_class_tag)
                    && tag_ptr != nullptr && *tag_ptr == 0) {
                if (st->count < st->limit) {
                    *tag_ptr = kHeapEntityObjTag;
                    ++st->count;
                }
            }
            return st->count < st->limit ? JVMTI_VISIT_OBJECTS : JVMTI_VISIT_ABORT;
        };
        stw_guard.begin_stw();
        const jvmtiError iter_err = tag_env->IterateThroughHeap(0, nullptr, &cbs, &iter_state);
        stw_guard.end_stw();
        if (iter_err == JVMTI_ERROR_NONE && iter_state.count > 0) {
            jint found = 0;
            jobject* objs = nullptr;
            const jlong qtag = kHeapEntityObjTag;
            if (tag_env->GetObjectsWithTags(1, &qtag, &found, &objs, nullptr) == JVMTI_ERROR_NONE && objs != nullptr) {
                jmethodID level_mid = jni->GetMethodID(entity_cls, "m_9236_", "()Lnet/minecraft/world/level/Level;");
                if (level_mid == nullptr || jni->ExceptionCheck()) {
                    clear_jni_exception(jni);
                    level_mid = jni->GetMethodID(entity_cls, "level", "()Lnet/minecraft/world/level/Level;");
                    clear_jni_exception(jni);
                }
                std::vector<jobject> live_matches;
                live_matches.reserve(found);
                for (jint i = 0; i < found; ++i) {
                    jobject e = objs[i];
                    if (e == nullptr) continue;
                    tag_env->SetTag(e, 0);
                    bool level_ok = (target_level == nullptr || level_mid == nullptr);
                    if (!level_ok) {
                        jobject elvl = jni->CallObjectMethod(e, level_mid);
                        if (!jni->ExceptionCheck() && elvl != nullptr) {
                            level_ok = (jni->IsSameObject(elvl, target_level) == JNI_TRUE);
                            jni->DeleteLocalRef(elvl);
                        }
                        clear_jni_exception(jni);
                    }
                    if (level_ok) {
                        live_matches.push_back(e);
                    } else {
                        jni->DeleteLocalRef(e);
                    }
                }
                tag_env->Deallocate(reinterpret_cast<unsigned char*>(objs));
                if (!live_matches.empty()) {
                    result_arr = jni->NewObjectArray(static_cast<jsize>(live_matches.size()), entity_cls, nullptr);
                    if (result_arr != nullptr && !jni->ExceptionCheck()) {
                        for (jsize i = 0; i < static_cast<jsize>(live_matches.size()); ++i) {
                            jni->SetObjectArrayElement(result_arr, i, live_matches[i]);
                        }
                    }
                }
                for (jobject e : live_matches) jni->DeleteLocalRef(e);
            }
        }
    }

    for (jclass c : matched_classes) {
        jlong cur = 0;
        if (tag_env->GetTag(c, &cur) == JVMTI_ERROR_NONE && cur == kHeapEntityClassTag) {
            tag_env->SetTag(c, 0);
        }
        jni->DeleteLocalRef(c);
    }
    clear_jni_exception(jni);
    return static_cast<jobjectArray>(jni->PopLocalFrame(result_arr));
}

}  // namespace noc::detail

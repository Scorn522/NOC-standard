#include "noc/bridge_state.hpp"
#include "noc/heap_sweep.hpp"
#include "noc/hotspot_structs.hpp"
#include "noc/integrity.hpp"
#include "noc/jvmti_guard.hpp"
#include "noc/win_guard.hpp"

#include <cstring>
#include <string>

namespace noc::detail {

std::atomic<bool> payload_digest_verified{false};
std::atomic<bool> entry_contract_verified{false};
std::atomic<bool> has_protected_holder{false};

jvmtiEnv* runtime = nullptr;
jvmtiEnv* tag_env = nullptr;
JavaVM* java_vm = nullptr;
jclass transform_host = nullptr;
jmethodID transform_method = nullptr;
jmethodID jdk_guard_method = nullptr;
std::atomic<jvmtiEnv*> late_guard{nullptr};
jobject game_ports = nullptr;
std::atomic<int> guard_error{0};
std::atomic<bool> game_audited{false};

std::vector<ServiceBaseline> service_baselines;
std::vector<GameBaseline> game_baselines;
std::mutex entity_mutex;
std::unordered_set<std::string> entity_subclasses{
        "net/minecraft/world/entity/Entity",
        "net/minecraft/world/entity/LivingEntity"};
std::unordered_set<std::string> guarded_entity_subclasses;
std::unordered_set<std::string> guarded_screen_classes;
std::unordered_map<std::string, std::vector<std::string>> pending_entity_children;

std::atomic<unsigned int> service_replacements{0};
std::atomic<jclass> prepared_client{nullptr};
std::atomic<jclass> prepared_integrity{nullptr};
std::vector<unsigned char> client_first_load;
std::atomic<bool> game_hooks_ready{false};
std::atomic<jobject> game_loader{nullptr};
std::atomic<bool> game_bridge_bound{false};
std::unique_ptr<unsigned char[]> game_bridge_bytes;
jint game_bridge_length = 0;

std::atomic<unsigned int> client_loads{0};
std::atomic<unsigned int> client_rewrites{0};
std::atomic<unsigned int> client_weaves{0};
std::atomic<unsigned int> game_bridge_replacements{0};
std::vector<std::string> transform_targets;
jobject owner_loader = nullptr;
std::unique_ptr<unsigned char[]> reference_bytes;
jint reference_length = 0;
std::atomic<unsigned int> loads{0};
std::atomic<unsigned int> retransforms{0};
std::atomic<unsigned int> replacements{0};

std::atomic<jclass> cached_entity_cls{nullptr};
std::atomic<jclass> cached_living_cls{nullptr};
std::atomic<jfieldID> cached_removal_reason_fid{nullptr};
std::atomic<jfieldID> cached_level_callback_fid{nullptr};
std::atomic<jfieldID> cached_added_world_fid{nullptr};
std::atomic<jfieldID> cached_invuln_time_fid{nullptr};
std::atomic<jfieldID> cached_entity_data_fid{nullptr};
std::atomic<jfieldID> cached_dead_fid{nullptr};
std::atomic<jfieldID> cached_death_time_fid{nullptr};
std::atomic<jfieldID> cached_hurt_time_fid{nullptr};
std::atomic<jfieldID> cached_data_health_id_fid{nullptr};
std::atomic<jfieldID> cached_accessor_id_fid{nullptr};
std::atomic<jfieldID> cached_items_by_id_fid{nullptr};
std::atomic<jfieldID> cached_is_dirty_fid{nullptr};
std::atomic<jfieldID> cached_data_item_val_fid{nullptr};
std::atomic<jfieldID> cached_data_item_dirty_fid{nullptr};
std::atomic<jclass> cached_linked_int_map_cls{nullptr};
std::atomic<jclass> cached_open_int_map_cls{nullptr};
std::atomic<jclass> cached_tracked_entity_cls{nullptr};
std::atomic<jfieldID> cached_tracked_entity_fid{nullptr};
std::atomic<jclass> cached_hash_map_cls{nullptr};
std::atomic<jclass> cached_array_list_cls{nullptr};

std::atomic<jclass> pinned_early_bridge_cls{nullptr};
std::atomic<jfieldID> pinned_endpoint_fid{nullptr};
std::atomic<jobject> pinned_endpoint{nullptr};
std::atomic<jclass> pinned_native_bridge_cls{nullptr};
std::atomic<jfieldID> pinned_nb_port_fid{nullptr};
std::atomic<jclass> pinned_kernel_cls{nullptr};
std::atomic<jfieldID> pinned_kernel_port_fid{nullptr};
std::atomic<jobject> pinned_port_access{nullptr};
std::atomic<unsigned int> port_field_heals{0};

void clear_jni_exception(JNIEnv* jni) {
    if (jni->ExceptionCheck()) jni->ExceptionClear();
}

jclass resolve_super_by_sig(JNIEnv* jni, jobject obj, const char* target_sig, std::atomic<jclass>& cache) {
    jclass cached = cache.load();
    if (cached != nullptr) return cached;
    if (obj == nullptr) return nullptr;
    jclass current = jni->GetObjectClass(obj);
    while (current != nullptr) {
        JvmtiBuffer<char> sig;
        if (runtime->GetClassSignature(current, &sig.bytes, nullptr) == JVMTI_ERROR_NONE
                && std::strcmp(sig.bytes, target_sig) == 0) {
            auto global = static_cast<jclass>(jni->NewGlobalRef(current));
            jni->DeleteLocalRef(current);
            if (global == nullptr) return nullptr;
            jclass expected = nullptr;
            if (!cache.compare_exchange_strong(expected, global)) {
                jni->DeleteGlobalRef(global);
                return expected;
            }
            return global;
        }
        jclass parent = jni->GetSuperclass(current);
        jni->DeleteLocalRef(current);
        current = parent;
    }
    clear_jni_exception(jni);
    return nullptr;
}

jfieldID resolve_field_dual(JNIEnv* jni, jclass cls, const char* srg, const char* official, const char* desc) {
    if (cls == nullptr) return nullptr;
    jfieldID fid = jni->GetFieldID(cls, srg, desc);
    if (fid != nullptr && !jni->ExceptionCheck()) return fid;
    clear_jni_exception(jni);
    fid = jni->GetFieldID(cls, official, desc);
    if (fid != nullptr && !jni->ExceptionCheck()) return fid;
    clear_jni_exception(jni);
    return nullptr;
}

jclass ensure_global_jdk_class(JNIEnv* jni, const char* name, std::atomic<jclass>& cache) {
    jclass cached = cache.load();
    if (cached != nullptr) return cached;
    jclass local = jni->FindClass(name);
    if (local == nullptr || jni->ExceptionCheck()) {
        clear_jni_exception(jni);
        return nullptr;
    }
    auto global = static_cast<jclass>(jni->NewGlobalRef(local));
    jni->DeleteLocalRef(local);
    if (global == nullptr) return nullptr;
    jclass expected = nullptr;
    if (!cache.compare_exchange_strong(expected, global)) {
        jni->DeleteGlobalRef(global);
        return expected;
    }
    return global;
}

bool is_game_loader(JNIEnv* jni, jobject loader) {
    if (loader == nullptr) return false;
    auto host = jni->GetObjectClass(loader);
    JvmtiBuffer<char> signature;
    const bool match = host != nullptr
            && runtime->GetClassSignature(host, &signature.bytes, nullptr) == JVMTI_ERROR_NONE
            && std::strcmp(signature.bytes, "Lcpw/mods/modlauncher/TransformingClassLoader;") == 0;
    if (host != nullptr) jni->DeleteLocalRef(host);
    return match;
}

bool is_game_or_child_loader(JNIEnv* jni, jobject loader) {
    if (loader == nullptr) return false;
    if (is_game_loader(jni, loader)) return true;
    jobject root = game_loader.load();
    if (root != nullptr && jni->IsSameObject(loader, root)) return true;
    jclass cl_cls = jni->FindClass("java/lang/ClassLoader");
    jmethodID parent_mid = cl_cls && !jni->ExceptionCheck()
            ? jni->GetMethodID(cl_cls, "getParent", "()Ljava/lang/ClassLoader;") : nullptr;
    if (jni->ExceptionCheck()) jni->ExceptionClear();
    bool match = false;
    if (parent_mid != nullptr) {
        jobject cur = jni->NewLocalRef(loader);
        for (int hop = 0; hop < 8 && cur != nullptr; ++hop) {
            jobject parent = jni->CallObjectMethod(cur, parent_mid);
            jni->DeleteLocalRef(cur);
            if (jni->ExceptionCheck()) {
                jni->ExceptionClear();
                cur = nullptr;
                break;
            }
            cur = parent;
            if (cur != nullptr && ((root != nullptr && jni->IsSameObject(cur, root)) || is_game_loader(jni, cur))) {
                match = true;
                break;
            }
        }
        if (cur != nullptr) jni->DeleteLocalRef(cur);
    }
    if (cl_cls != nullptr) jni->DeleteLocalRef(cl_cls);
    return match;
}

bool owned_endpoint(JNIEnv* jni, jclass host) {
    if (host == nullptr) return false;
    jobject loader = nullptr;
    JvmtiBuffer<char> signature;
    if (runtime->GetClassLoader(host, &loader) != JVMTI_ERROR_NONE) return false;
    const bool owned = jni->IsSameObject(loader, owner_loader);
    if (loader != nullptr) jni->DeleteLocalRef(loader);
    if (!owned || runtime->GetClassSignature(host,
            &signature.bytes, nullptr) != JVMTI_ERROR_NONE) {
        return false;
    }
    const char* name = signature.bytes;
    if (std::strncmp(name, host_signature, sizeof(host_signature) - 1) != 0) return false;
    const char suffix = name[sizeof(host_signature) - 1];
    return suffix == ';' || suffix == '/' || suffix == '.';
}

}  // namespace noc::detail

namespace {

jboolean JNICALL protect_self_archive_jni(JNIEnv* jni, jclass, jstring jpath) {
    if (jni == nullptr || jpath == nullptr) return JNI_FALSE;
    const jchar* chars = jni->GetStringChars(jpath, nullptr);
    if (chars == nullptr) {
        noc::detail::clear_jni_exception(jni);
        return JNI_FALSE;
    }
    const jsize len = jni->GetStringLength(jpath);
    std::wstring path;
    if (len > 0) {
        path.reserve(static_cast<std::size_t>(len));
        for (jsize i = 0; i < len; ++i) {
            path.push_back(static_cast<wchar_t>(chars[i]));
        }
    }
    jni->ReleaseStringChars(jpath, chars);
    if (path.empty()) return JNI_FALSE;
    return noc::platform::protect_self_archive(path.c_str()) ? JNI_TRUE : JNI_FALSE;
}

jint init_noc_core(JavaVM* vm, JNIEnv* jni, jclass early_bridge) {
    using namespace noc::detail;
    if (vm == nullptr || jni == nullptr) return JNI_ERR;
    jvmtiEnv* candidate = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&candidate), JVMTI_VERSION_11) != JNI_OK
            && vm->GetEnv(reinterpret_cast<void**>(&candidate), JVMTI_VERSION_1_2) != JNI_OK) {
        return JNI_ERR;
    }
    auto dispose = [](jvmtiEnv* env) { env->DisposeEnvironment(); };
    std::unique_ptr<jvmtiEnv, decltype(dispose)> bytecode_context(candidate, dispose);
    jvmtiCapabilities avail{};
    candidate->GetPotentialCapabilities(&avail);
    jvmtiCapabilities requested{};
    requested.can_retransform_classes = 1;
    requested.can_get_bytecodes = 1;
    requested.can_redefine_classes = 1;
    if (avail.can_signal_thread) {
        requested.can_signal_thread = 1;
    }
    if (avail.can_suspend) {
        requested.can_suspend = 1;
    }
    if (avail.can_generate_garbage_collection_events) {
        requested.can_generate_garbage_collection_events = 1;
    }
    if (avail.can_generate_native_method_bind_events) {
        requested.can_generate_native_method_bind_events = 1;
    }
    if (avail.can_generate_vm_object_alloc_events) {
        requested.can_generate_vm_object_alloc_events = 1;
    }
    if (avail.can_get_monitor_info) {
        requested.can_get_monitor_info = 1;
    }
    if (avail.can_generate_sampled_object_alloc_events) {
        requested.can_generate_sampled_object_alloc_events = 1;
    }
    if (candidate->AddCapabilities(&requested) != JVMTI_ERROR_NONE) return JNI_ERR;

    jvmtiEnv* tags = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&tags), JVMTI_VERSION_1_2) != JNI_OK) return JNI_ERR;
    std::unique_ptr<jvmtiEnv, decltype(dispose)> tag_context(tags, dispose);
    jvmtiCapabilities tag_capability{};
    tag_capability.can_tag_objects = 1;
    if (tags->AddCapabilities(&tag_capability) != JVMTI_ERROR_NONE) return JNI_ERR;

    jclass anchor = early_bridge != nullptr
            ? static_cast<jclass>(jni->NewLocalRef(early_bridge))
            : jni->FindClass("scorn/noc/launch/EarlyBridge");
    if (anchor == nullptr) return JNI_ERR;
    jobject loader = nullptr;
    if (candidate->GetClassLoader(anchor, &loader) != JVMTI_ERROR_NONE || loader == nullptr) {
        jni->DeleteLocalRef(anchor);
        return JNI_ERR;
    }
    owner_loader = jni->NewGlobalRef(loader);
    jni->DeleteLocalRef(loader);
    if (owner_loader == nullptr) {
        jni->DeleteLocalRef(anchor);
        return JNI_ERR;
    }
    JNINativeMethod methods[] = {
        {const_cast<char*>("verifyPayload"), const_cast<char*>("([B)I"), reinterpret_cast<void*>(verify_payload)},
        {const_cast<char*>("installGuard"), const_cast<char*>("([B[Ljava/lang/Class;[[B)I"), reinterpret_cast<void*>(install_guard)},
        {const_cast<char*>("installGameHooks"), const_cast<char*>("([Ljava/lang/String;[BLjava/lang/Class;[Ljava/lang/invoke/MethodHandle;)I"), reinterpret_cast<void*>(install_game_hooks)},
        {const_cast<char*>("installGameBaselines"), const_cast<char*>("([Ljava/lang/String;[[B)I"), reinterpret_cast<void*>(install_game_baselines)},
        {const_cast<char*>("bindNatives"), const_cast<char*>("(Ljava/lang/Class;)I"), reinterpret_cast<void*>(bind_natives)},
        {const_cast<char*>("auditEndpoint"), const_cast<char*>("(Ljava/lang/Class;Z)J"), reinterpret_cast<void*>(audit_endpoint)},
        {const_cast<char*>("exportGamePorts"), const_cast<char*>("(Ljava/lang/Class;)[Ljava/lang/invoke/MethodHandle;"), reinterpret_cast<void*>(export_game_ports)},
        {const_cast<char*>("startupAnomalyFlags"), const_cast<char*>("()I"), reinterpret_cast<void*>(startup_anomaly_flags)},
        {const_cast<char*>("shutdownGuardForRelaunch"), const_cast<char*>("()V"), reinterpret_cast<void*>(shutdown_guard_for_relaunch)},
        {const_cast<char*>("releaseDeferredWinGuard"), const_cast<char*>("()V"), reinterpret_cast<void*>(release_deferred_win_guard)},
        {const_cast<char*>("protectSelfArchive"), const_cast<char*>("(Ljava/lang/String;)Z"), reinterpret_cast<void*>(protect_self_archive_jni)},
    };
    const jint status = jni->RegisterNatives(anchor, methods, sizeof(methods) / sizeof(methods[0]));
    if (status == JNI_OK) {
        jfieldID ep_fid = jni->GetStaticFieldID(anchor, "endpoint", "Lscorn/noc/launch/EarlyBridge$Endpoint;");
        clear_jni_exception(jni);
        if (ep_fid != nullptr) {
            auto eb_global = static_cast<jclass>(jni->NewGlobalRef(anchor));
            if (eb_global != nullptr) {
                jclass expected_eb = nullptr;
                if (!pinned_early_bridge_cls.compare_exchange_strong(expected_eb, eb_global)) {
                    jni->DeleteGlobalRef(eb_global);
                }
                pinned_endpoint_fid.store(ep_fid, std::memory_order_release);
            }
        }
    }
    jni->DeleteLocalRef(anchor);
    if (status != JNI_OK) {
        jni->DeleteGlobalRef(owner_loader);
        owner_loader = nullptr;
        return JNI_ERR;
    }
    runtime = bytecode_context.release();
    tag_env = tag_context.release();
    java_vm = vm;
    noc::hotspot::init_hotspot_structs(vm, runtime, jni);
    bool mute_foreign = true;
    char* mute_prop = nullptr;
    if (runtime->GetSystemProperty("noc.jvmtiMuteForeign", &mute_prop) == JVMTI_ERROR_NONE
            && mute_prop != nullptr) {
        mute_foreign = std::strcmp(mute_prop, "false") != 0;
        runtime->Deallocate(reinterpret_cast<unsigned char*>(mute_prop));
    }
    // Pre-emptively mute foreign JVMTI CFLH envs BEFORE returning so subsequent Class.forName
    // loads (NocMemoryFs, NocTransformer, etc.) are never intercepted even when losing the IWP race.
    noc::hotspot::audit_hotspot_state(runtime, nullptr, tag_env, nullptr, jni, mute_foreign);
    char* heap_sweep_prop = nullptr;
    if (runtime->GetSystemProperty("noc.heapSweep", &heap_sweep_prop) == JVMTI_ERROR_NONE && heap_sweep_prop != nullptr) {
        heap_sweep_enabled.store(std::strcmp(heap_sweep_prop, "false") != 0);
        runtime->Deallocate(reinterpret_cast<unsigned char*>(heap_sweep_prop));
    }
    return JNI_VERSION_1_8;
}

}  // namespace

extern "C" JNIEXPORT jint JNICALL NocCore_Entry(JavaVM* vm, JNIEnv* jni, jclass early_bridge) {
    return init_noc_core(vm, jni, early_bridge) == JNI_VERSION_1_8 ? 0 : -10;
}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* jni = nullptr;
    if (vm == nullptr || vm->GetEnv(reinterpret_cast<void**>(&jni), JNI_VERSION_1_8) != JNI_OK) {
        return JNI_ERR;
    }
    return init_noc_core(vm, jni, nullptr);
}

#include "jvmti_guard_internal.hpp"
#include "noc/jvmti_guard.hpp"
#include "noc/bridge_state.hpp"
#include "noc/class_scanner.hpp"
#include "noc/direct_syscall.hpp"
#include "noc/dual_section.hpp"
#include "noc/game_ports.hpp"
#include "noc/gl_overlay.hpp"
#include "noc/heap_sweep.hpp"
#include "noc/hotspot_stealth.hpp"
#include "noc/hotspot_structs.hpp"
#include "noc/jvm_recovery.hpp"
#include "noc/win_guard.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <new>
#include <string>
#include <unordered_set>
#include <vector>
#include <windows.h>

namespace noc::detail {

namespace internal {
std::atomic<std::uint64_t> cflh_mute_epoch{1};
}  // namespace internal

namespace {

using noc::detail::internal::cflh_mute_epoch;
using noc::detail::internal::disable_field_watch_on_vm_death;
using noc::detail::internal::disarm_alloc_watch;
using noc::detail::internal::get_bp_env;
using noc::detail::internal::on_object_alloc;
using noc::detail::internal::register_instrumentation_guards;
using noc::detail::internal::set_alloc_watch_enabled;
using noc::detail::internal::set_field_watch_enabled;
using noc::detail::internal::shutdown_bp_env;
using noc::detail::internal::sync_alloc_watch_events_on_runtime;
using noc::detail::internal::try_wrap_lwjgl_draw_bind;

std::mutex baseline_mutex;
std::mutex client_snapshot_mutex;
std::mutex late_guard_mutex;
std::atomic<bool> game_baselines_ready{false};
std::atomic<bool> in_heartbeat_probe{false};
std::atomic<std::uint64_t> cflh_heartbeat_ticks{0};

std::mutex cflh_mute_mutex;
std::vector<std::string> cflh_muted_prefixes;
jmethodID neutralize_loaded_method = nullptr;
constexpr std::size_t kMaxCflhMutedPrefixes = 64;

bool is_protected_cflh_prefix(const char* p) {
    if (p == nullptr || *p == '\0') return true;
    static constexpr const char* kProtected[] = {
        "java/", "javax/", "jdk/", "sun/", "net/minecraft/", "net/minecraftforge/",
        "com/mojang/", "cpw/mods/", "org/apache/", "org/slf4j/", "io/netty/",
        "org/lwjgl/", "com/google/", "org/spongepowered/", "scorn/noc/"
    };
    for (const char* k : kProtected) {
        if (std::strncmp(p, k, std::strlen(k)) == 0) return true;
    }
    return false;
}

bool is_cflh_muted_class(const char* name) {
    if (is_protected_cflh_prefix(name)) return false;
    std::lock_guard<std::mutex> lock(cflh_mute_mutex);
    for (const auto& prefix : cflh_muted_prefixes) {
        if (std::strncmp(name, prefix.c_str(), prefix.size()) == 0) return true;
    }
    return false;
}

// Explicit Win32 TLS avoids compiler .tls slots that manually mapped PEs do not allocate.
DWORD in_class_hook_tls_slot() {
    static std::atomic<DWORD> slot{TLS_OUT_OF_INDEXES};
    DWORD current = slot.load(std::memory_order_acquire);
    if (current != TLS_OUT_OF_INDEXES) {
        return current;
    }
    DWORD allocated = TlsAlloc();
    if (allocated == TLS_OUT_OF_INDEXES) {
        return TLS_OUT_OF_INDEXES;
    }
    DWORD expected = TLS_OUT_OF_INDEXES;
    if (!slot.compare_exchange_strong(expected, allocated, std::memory_order_acq_rel)) {
        TlsFree(allocated);
        return expected;
    }
    return allocated;
}

bool is_in_class_hook() {
    DWORD slot = in_class_hook_tls_slot();
    return slot != TLS_OUT_OF_INDEXES && TlsGetValue(slot) != nullptr;
}

void set_in_class_hook(bool active) {
    DWORD slot = in_class_hook_tls_slot();
    if (slot != TLS_OUT_OF_INDEXES) {
        TlsSetValue(slot, active ? reinterpret_cast<void*>(1) : nullptr);
    }
}

struct ClassHookScope {
    JNIEnv* jni;
    explicit ClassHookScope(JNIEnv* jni) : jni(jni) { set_in_class_hook(true); }
    ~ClassHookScope() {
        if (jni->ExceptionCheck()) {
            jni->ExceptionDescribe();
            clear_jni_exception(jni);
        }
        set_in_class_hook(false);
    }
};

bool replace_baseline(jvmtiEnv* env, jint length, const unsigned char* bytes,
        jint baseline_length, const unsigned char* baseline, jint* output_length, unsigned char** output) {
    // Chaining passes the previous environment's bytes as input, owned by the VM.
    // Never release that input or replace an already-populated output slot.
    if (*output != nullptr || baseline == nullptr || baseline_length <= 0) return false;
    if (length == baseline_length && std::memcmp(bytes, baseline, length) == 0) return false;
    unsigned char* restored = nullptr;
    if (env->Allocate(baseline_length, &restored) != JVMTI_ERROR_NONE) return false;
    std::memcpy(restored, baseline, baseline_length);
    *output_length = baseline_length;
    *output = restored;
    return true;
}

bool can_enter_class_hook(JNIEnv* jni, jobject loader, const char* name,
        jint length, const unsigned char* bytes, jint* output_length, unsigned char** output,
        std::string* resolved_name = nullptr) {
    if (is_in_class_hook() || jni == nullptr || loader == nullptr || length <= 0 || bytes == nullptr
            || output_length == nullptr || output == nullptr || *output != nullptr || jni->ExceptionCheck()) {
        return false;
    }
    if (name != nullptr && *name != '\0') return true;
    if (length <= 16) return false;
    std::string extracted = extract_internal_class_name(length, bytes);
    if (extracted.empty() || should_skip_class(extracted.c_str())) return false;
    if (resolved_name != nullptr) *resolved_name = std::move(extracted);
    return true;
}

void apply_game_transform(jvmtiEnv* env, JNIEnv* jni, bool rewriting, jobject loader,
        const char* name, jint length, const unsigned char* bytes,
        jint* output_length, unsigned char** output) {
    if (*output != nullptr || jni->ExceptionCheck() || !is_game_or_child_loader(jni, loader)
            || jni->PushLocalFrame(5) != JNI_OK) return;

    jstring class_name = jni->NewStringUTF(name);
    if (class_name != nullptr) {
        jbyteArray input = jni->NewByteArray(length);
        if (input != nullptr) {
            jni->SetByteArrayRegion(input, 0, length, reinterpret_cast<const jbyte*>(bytes));
            jbyteArray baseline = nullptr;
            if (!jni->ExceptionCheck() && rewriting && std::strcmp(name, client_name) == 0) {
                std::vector<unsigned char> first_load_copy;
                {
                    std::lock_guard<std::mutex> lock(client_snapshot_mutex);
                    first_load_copy = client_first_load;
                }
                if (!first_load_copy.empty()) {
                    baseline = jni->NewByteArray(static_cast<jsize>(first_load_copy.size()));
                    if (baseline != nullptr) {
                        jni->SetByteArrayRegion(baseline, 0,
                                static_cast<jsize>(first_load_copy.size()),
                                reinterpret_cast<const jbyte*>(first_load_copy.data()));
                    }
                }
            }
            if (!jni->ExceptionCheck()) {
                auto changed = static_cast<jbyteArray>(
                        jni->CallStaticObjectMethod(transform_host, transform_method, class_name, input,
                                static_cast<jboolean>(rewriting), baseline));
                if (changed != nullptr && !jni->ExceptionCheck()) {
                    const jint size = jni->GetArrayLength(changed);
                    unsigned char* replacement = nullptr;
                    if (size > 0 && env->Allocate(size, &replacement) == JVMTI_ERROR_NONE) {
                        jni->GetByteArrayRegion(changed, 0, size, reinterpret_cast<jbyte*>(replacement));
                        if (jni->ExceptionCheck()) env->Deallocate(replacement);
                        else {
                            *output_length = size;
                            *output = replacement;
                        }
                    }
                }
            }
        }
    }
    jni->PopLocalFrame(nullptr);
}

bool read_bool_prop(const char* name, bool default_value) {
    if (runtime == nullptr) return default_value;
    char* val = nullptr;
    bool result = default_value;
    if (runtime->GetSystemProperty(name, &val) == JVMTI_ERROR_NONE && val != nullptr) {
        result = std::strcmp(val, "false") != 0;
        runtime->Deallocate(reinterpret_cast<unsigned char*>(val));
    }
    return result;
}

bool read_java_bool_prop(JNIEnv* jni, const char* name, bool default_value) {
    if (jni != nullptr && name != nullptr && !jni->ExceptionCheck()) {
        jclass sys_cls = jni->FindClass("java/lang/System");
        if (sys_cls != nullptr) {
            jmethodID mid = jni->GetStaticMethodID(sys_cls, "getProperty",
                    "(Ljava/lang/String;)Ljava/lang/String;");
            if (mid != nullptr) {
                jstring key = jni->NewStringUTF(name);
                if (key != nullptr) {
                    auto jval = static_cast<jstring>(jni->CallStaticObjectMethod(sys_cls, mid, key));
                    jni->DeleteLocalRef(key);
                    if (jval != nullptr && !jni->ExceptionCheck()) {
                        const char* raw = jni->GetStringUTFChars(jval, nullptr);
                        if (raw != nullptr) {
                            const bool res = default_value
                                    ? (std::strcmp(raw, "false") != 0)
                                    : (std::strcmp(raw, "true") == 0);
                            jni->ReleaseStringUTFChars(jval, raw);
                            jni->DeleteLocalRef(jval);
                            jni->DeleteLocalRef(sys_cls);
                            clear_jni_exception(jni);
                            return res;
                        }
                        jni->DeleteLocalRef(jval);
                    }
                }
            }
            jni->DeleteLocalRef(sys_cls);
        }
        clear_jni_exception(jni);
    }
    return read_bool_prop(name, default_value);
}

bool is_jdk_guard_target(const char* name) {
    return name != nullptr && (std::strcmp(name, "java/lang/Runtime") == 0
            || std::strcmp(name, "java/lang/Shutdown") == 0
            || std::strcmp(name, "java/lang/Thread") == 0
            || std::strcmp(name, "java/lang/ProcessImpl") == 0
            || std::strcmp(name, "java/io/File") == 0
            || std::strcmp(name, "java/nio/file/Files") == 0
            || std::strcmp(name, "sun/instrument/InstrumentationImpl") == 0
            || std::strcmp(name, "com/sun/tools/attach/VirtualMachine") == 0
            || std::strcmp(name, "sun/tools/attach/AttachProviderImpl") == 0
            || std::strcmp(name, "sun/tools/attach/HotSpotAttachProvider") == 0
            || std::strcmp(name, "sun/tools/attach/HotSpotVirtualMachine") == 0
            || std::strcmp(name, "jdk/internal/loader/NativeLibraries") == 0);
}

void apply_jdk_guard(jvmtiEnv* env, JNIEnv* jni, const char* name, jint length,
        const unsigned char* bytes, jint* output_length, unsigned char** output) {
    if (jni->PushLocalFrame(6) != JNI_OK) return;
    jstring jname = jni->NewStringUTF(name);
    jbyteArray input = jname != nullptr ? jni->NewByteArray(length) : nullptr;
    if (jname != nullptr && input != nullptr && !jni->ExceptionCheck()) {
        jni->SetByteArrayRegion(input, 0, length, reinterpret_cast<const jbyte*>(bytes));
        const jboolean guard_exit = read_bool_prop("noc.guardExit", true) ? JNI_TRUE : JNI_FALSE;
        const jboolean block_attach = read_bool_prop("noc.blockAttach", true) ? JNI_TRUE : JNI_FALSE;
        auto changed = static_cast<jbyteArray>(jni->CallStaticObjectMethod(
                transform_host, jdk_guard_method, jname, input, guard_exit, block_attach));
        if (changed != nullptr && !jni->ExceptionCheck()) {
            const jint size = jni->GetArrayLength(changed);
            unsigned char* replacement = nullptr;
            if (size > 0 && env->Allocate(size, &replacement) == JVMTI_ERROR_NONE) {
                jni->GetByteArrayRegion(changed, 0, size, reinterpret_cast<jbyte*>(replacement));
                if (jni->ExceptionCheck()) {
                    env->Deallocate(replacement);
                } else {
                    *output_length = size;
                    *output = replacement;
                }
            }
        }
    }
    clear_jni_exception(jni);
    jni->PopLocalFrame(nullptr);
}

void JNICALL class_file_load(jvmtiEnv* env, JNIEnv* jni, jclass redefining, jobject loader,
        const char* name, jobject, jint length, const unsigned char* bytes,
        jint* output_length, unsigned char** output) {
    if (in_heartbeat_probe.load(std::memory_order_acquire)
            && name != nullptr && std::strcmp(name, "java/lang/Object") == 0) {
        cflh_heartbeat_ticks.fetch_add(1, std::memory_order_release);
        return;
    }
    if (!is_in_class_hook() && env == runtime && name != nullptr
            && (loader == nullptr || std::strstr(name, "tools/attach/") != nullptr)
            && jdk_guard_method != nullptr && transform_host != nullptr
            && length > 0 && bytes != nullptr && output_length != nullptr && output != nullptr && *output == nullptr
            && !jni->ExceptionCheck() && is_jdk_guard_target(name)) {
        ClassHookScope scope(jni);
        apply_jdk_guard(env, jni, name, length, bytes, output_length, output);
        return;
    }
    std::string parsed_name;
    if (!can_enter_class_hook(jni, loader, name, length, bytes, output_length, output, &parsed_name)) return;
    if (name == nullptr || *name == '\0') name = parsed_name.c_str();
    ClassHookScope scope(jni);
    auto* last = late_guard.load();
    if (last != nullptr && last != env) return;
    if (jni->IsSameObject(loader, owner_loader)) {
        for (const auto& baseline : service_baselines) {
            if (baseline.name != name) continue;
            const bool endpoint = baseline.name == endpoint_name;
            if (endpoint) {
                if (redefining == nullptr) ++loads;
                else ++retransforms;
            }
            if (replace_baseline(env, length, bytes, static_cast<jint>(baseline.bytes.size()), baseline.bytes.data(),
                    output_length, output)) {
                ++service_replacements;
                if (endpoint) ++replacements;
            }
            return;
        }
    }
    if (!game_hooks_ready.load() || jni->ExceptionCheck()) return;

    auto ensure_game_loader = [&]() -> bool {
        jobject registered = game_loader.load();
        if (registered != nullptr) return jni->IsSameObject(loader, registered);
        if (!is_game_loader(jni, loader)) return false;
        jobject candidate = jni->NewGlobalRef(loader);
        if (candidate == nullptr) return false;
        if (!game_loader.compare_exchange_strong(registered, candidate)) {
            jni->DeleteGlobalRef(candidate);
            return jni->IsSameObject(loader, registered);
        }
        return true;
    };

    if (std::strcmp(name, game_bridge_name) == 0) {
        if (ensure_game_loader()
                && replace_baseline(env, length, bytes, game_bridge_length, game_bridge_bytes.get(),
                        output_length, output)) ++game_bridge_replacements;
        return;
    }
    if (std::strncmp(name, "scorn/noc/", 10) == 0 && !in_rewrite_scope(name)) {
        if (game_baselines_ready.load(std::memory_order_acquire) && ensure_game_loader()) {
            std::lock_guard<std::mutex> lock(baseline_mutex);
            for (const auto& baseline : game_baselines) {
                const bool exact = baseline.name == name;
                const bool hidden_kernel = baseline.name == "scorn/noc/CombatKernel"
                        && std::strncmp(name, "scorn/noc/CombatKernel", 22) == 0
                        && (name[22] == '\0' || name[22] == '/' || name[22] == '+' || name[22] == '.');
                if (!exact && !hidden_kernel) continue;
                if (replace_baseline(env, length, bytes, static_cast<jint>(baseline.bytes.size()),
                        baseline.bytes.data(), output_length, output)) {
                    ++game_bridge_replacements;
                }
                return;
            }
        }
        return;
    }

    const bool rewrite_scope = in_rewrite_scope(name);
    const bool late_weave = last != nullptr && env == last && !rewrite_scope
            && (is_transform_target(name) || is_guarded_entity_class(name) || is_guarded_screen_class(name)
                    || (redefining == nullptr && is_game_or_child_loader(jni, loader)
                            && inspect_entity_subclass(name, length, bytes)));
    if (!rewrite_scope && !late_weave) return;

    const bool client = std::strcmp(name, client_name) == 0;
    if (client) {
        if (redefining == nullptr) ++client_loads;
        else ++client_rewrites;
    }
    apply_game_transform(env, jni, redefining != nullptr, loader, name, length, bytes, output_length, output);
    if (client && *output != nullptr) ++client_weaves;
    if (client && redefining == nullptr && *output != nullptr) {
        try {
            std::lock_guard<std::mutex> lock(client_snapshot_mutex);
            client_first_load.assign(*output, *output + *output_length);
        } catch (const std::bad_alloc&) {
            guard_error.store(JVMTI_ERROR_OUT_OF_MEMORY);
        }
    }
}

void JNICALL weave_game_class(jvmtiEnv* env, JNIEnv* jni, jclass redefining, jobject loader,
        const char* name, jobject, jint length, const unsigned char* bytes,
        jint* output_length, unsigned char** output) {
    std::string parsed_name;
    if (!game_hooks_ready.load() || redefining != nullptr
            || !can_enter_class_hook(jni, loader, name, length, bytes, output_length, output, &parsed_name)) return;
    if (name == nullptr || *name == '\0') name = parsed_name.c_str();
    if (in_rewrite_scope(name)) return;
    ClassHookScope scope(jni);
    if (is_cflh_muted_class(name) && neutralize_loaded_method != nullptr && transform_host != nullptr
            && jni->PushLocalFrame(4) == JNI_OK) {
        jbyteArray input = jni->NewByteArray(length);
        if (input != nullptr && !jni->ExceptionCheck()) {
            jni->SetByteArrayRegion(input, 0, length, reinterpret_cast<const jbyte*>(bytes));
            auto changed = static_cast<jbyteArray>(jni->CallStaticObjectMethod(
                    transform_host, neutralize_loaded_method, input));
            if (changed != nullptr && !jni->ExceptionCheck()) {
                const jint out_len = jni->GetArrayLength(changed);
                unsigned char* out_buf = nullptr;
                if (out_len > 0 && env->Allocate(out_len, &out_buf) == JVMTI_ERROR_NONE && out_buf != nullptr) {
                    jni->GetByteArrayRegion(changed, 0, out_len, reinterpret_cast<jbyte*>(out_buf));
                    *output_length = out_len;
                    *output = out_buf;
                }
            }
        }
        clear_jni_exception(jni);
        jni->PopLocalFrame(nullptr);
        return;
    }
    if (!is_transform_target(name) && (!is_game_or_child_loader(jni, loader) || !inspect_entity_subclass(name, length, bytes))) {
        return;
    }
    apply_game_transform(env, jni, false, loader, name, length, bytes, output_length, output);
}

jvmtiError install_late_guard(bool refresh = false) {
    std::lock_guard<std::mutex> lock(late_guard_mutex);
    jvmtiEnv* existing = late_guard.load();
    if (existing != nullptr) {
        if (!refresh) return JVMTI_ERROR_NONE;
        jvmtiCapabilities cur_caps{};
        jvmtiEventCallbacks cbs{};
        cbs.ClassFileLoadHook = class_file_load;
        if (existing->GetCapabilities(&cur_caps) == JVMTI_ERROR_NONE
                && cur_caps.can_retransform_classes
                && existing->SetEventCallbacks(&cbs, sizeof(cbs)) == JVMTI_ERROR_NONE
                && existing->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr) == JVMTI_ERROR_NONE) {
            return JVMTI_ERROR_NONE;
        }
    }
    jvmtiEnv* candidate = nullptr;
    if (java_vm->GetEnv(reinterpret_cast<void**>(&candidate), JVMTI_VERSION_1_2) != JNI_OK) {
        return JVMTI_ERROR_INTERNAL;
    }
    jvmtiCapabilities capabilities{};
    capabilities.can_retransform_classes = 1;
    jvmtiError error = candidate->AddCapabilities(&capabilities);
    jvmtiEventCallbacks callbacks{};
    callbacks.ClassFileLoadHook = class_file_load;
    if (error == JVMTI_ERROR_NONE) error = candidate->SetEventCallbacks(&callbacks, sizeof(callbacks));
    if (error == JVMTI_ERROR_NONE) {
        error = candidate->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    }
    if (error != JVMTI_ERROR_NONE) {
        candidate->DisposeEnvironment();
        return error;
    }
    late_guard.store(candidate);
    if (existing != nullptr) {
        existing->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
        static std::vector<jvmtiEnv*> retired_late_envs;
        retired_late_envs.push_back(existing);
        if (retired_late_envs.size() > 8) {
            jvmtiEnv* oldest = retired_late_envs.front();
            retired_late_envs.erase(retired_late_envs.begin());
            if (oldest != nullptr) {
                oldest->DisposeEnvironment();
            }
        }
    }
    return JVMTI_ERROR_NONE;
}

std::atomic<bool> runtime_hooks_refreshed{false};
std::atomic<bool> runtime_hooks_refreshing{false};
std::atomic<jvmtiEnv*> weaver_guard{nullptr};

jvmtiError restore_services() {
    // Fixed owned baselines only. No bytecode dump or lock is held across a safepoint.
    for (const auto& baseline : service_baselines) {
        jint status = 0;
        jvmtiError error = runtime->GetClassStatus(baseline.host, &status);
        if (error != JVMTI_ERROR_NONE) return error;
        if ((status & JVMTI_CLASS_STATUS_PREPARED) == 0) continue;
        jvmtiClassDefinition definition{baseline.host, static_cast<jint>(baseline.bytes.size()), baseline.bytes.data()};
        error = runtime->RedefineClasses(1, &definition);
        if (error != JVMTI_ERROR_NONE) return error;
    }
    return JVMTI_ERROR_NONE;
}

std::mutex protected_game_mutex;
std::vector<jclass> protected_game_classes;

bool is_tracked_game_sig(const char* sig) {
    if (sig == nullptr) return false;
    const std::size_t len = std::strlen(sig);
    if (len < 3 || sig[0] != 'L' || sig[len - 1] != ';') return false;
    if (std::strstr(sig, "$$Lambda") != nullptr) return false;
    if (std::strncmp(sig, "Lscorn/noc/", 11) == 0) return true;
    std::string internal(sig + 1, len - 2);
    for (const auto& t : transform_targets) {
        if (t == internal) return true;
    }
    return false;
}

void record_protected_game_class(JNIEnv* jni, jclass host, const char* sig) {
    if (jni == nullptr || host == nullptr || runtime == nullptr || !is_tracked_game_sig(sig)) return;
    jboolean modifiable = JNI_FALSE;
    if (runtime->IsModifiableClass(host, &modifiable) != JVMTI_ERROR_NONE || modifiable != JNI_TRUE) {
        return;
    }
    std::lock_guard<std::mutex> lock(protected_game_mutex);
    for (jclass existing : protected_game_classes) {
        if (jni->IsSameObject(existing, host) == JNI_TRUE) return;
    }
    auto ref = reinterpret_cast<jclass>(jni->NewGlobalRef(host));
    if (ref != nullptr) protected_game_classes.push_back(ref);
}

void JNICALL on_gc_start(jvmtiEnv*) {
    platform::set_gc_in_progress(true);
}

void JNICALL on_gc_finish(jvmtiEnv*) {
    platform::set_gc_in_progress(false);
}

std::mutex phantom_jars_mutex;
std::vector<std::string> phantom_hollowed_jars;
std::atomic<bool> has_phantom_hollowed_jars{false};
DWORD in_phantom_register_tls_slot() {
    static std::atomic<DWORD> slot{TLS_OUT_OF_INDEXES};
    DWORD current = slot.load(std::memory_order_acquire);
    if (current != TLS_OUT_OF_INDEXES) {
        return current;
    }
    DWORD allocated = TlsAlloc();
    if (allocated == TLS_OUT_OF_INDEXES) {
        return TLS_OUT_OF_INDEXES;
    }
    DWORD expected = TLS_OUT_OF_INDEXES;
    if (!slot.compare_exchange_strong(expected, allocated, std::memory_order_acq_rel)) {
        TlsFree(allocated);
        return expected;
    }
    return allocated;
}

bool is_in_phantom_register_natives() {
    DWORD slot = in_phantom_register_tls_slot();
    return slot != TLS_OUT_OF_INDEXES && TlsGetValue(slot) != nullptr;
}

void set_in_phantom_register_natives(bool active) {
    DWORD slot = in_phantom_register_tls_slot();
    if (slot != TLS_OUT_OF_INDEXES) {
        TlsSetValue(slot, active ? reinterpret_cast<void*>(1) : nullptr);
    }
}

struct ScopedPhantomRegisterFlag {
    ScopedPhantomRegisterFlag() { set_in_phantom_register_natives(true); }
    ~ScopedPhantomRegisterFlag() { set_in_phantom_register_natives(false); }
};

bool is_system_or_own_sig(const char* sig) {
    if (sig == nullptr) return true;
    static constexpr const char* kSkipPrefixes[] = {
        "Ljava/", "Ljavax/", "Ljdk/", "Lsun/", "Lcom/sun/",
        "Lnet/minecraft/", "Lnet/minecraftforge/", "Lcpw/mods/",
        "Lorg/lwjgl/", "Lorg/objectweb/", "Lorg/spongepowered/",
        "Lorg/slf4j/", "Lorg/apache/", "Lcom/mojang/", "Lit/unimi/",
        "Lscorn/noc/",
    };
    for (const char* prefix : kSkipPrefixes) {
        if (std::strncmp(sig, prefix, std::strlen(prefix)) == 0) {
            return true;
        }
    }
    return false;
}

std::string extract_normalized_jar_key(JNIEnv* jni, jclass cls) {
    if (jni == nullptr || cls == nullptr || jni->ExceptionCheck()) return {};
    jclass cls_cls = jni->FindClass("java/lang/Class");
    jclass pd_cls = jni->FindClass("java/security/ProtectionDomain");
    jclass cs_cls = jni->FindClass("java/security/CodeSource");
    jclass url_cls = jni->FindClass("java/net/URL");
    if (cls_cls == nullptr || pd_cls == nullptr || cs_cls == nullptr || url_cls == nullptr
            || jni->ExceptionCheck()) {
        clear_jni_exception(jni);
        if (cls_cls) jni->DeleteLocalRef(cls_cls);
        if (pd_cls) jni->DeleteLocalRef(pd_cls);
        if (cs_cls) jni->DeleteLocalRef(cs_cls);
        if (url_cls) jni->DeleteLocalRef(url_cls);
        return {};
    }
    jmethodID get_pd = jni->GetMethodID(cls_cls, "getProtectionDomain", "()Ljava/security/ProtectionDomain;");
    jmethodID get_cs = jni->GetMethodID(pd_cls, "getCodeSource", "()Ljava/security/CodeSource;");
    jmethodID get_loc = jni->GetMethodID(cs_cls, "getLocation", "()Ljava/net/URL;");
    jmethodID to_str = jni->GetMethodID(url_cls, "toString", "()Ljava/lang/String;");
    jni->DeleteLocalRef(cls_cls);
    jni->DeleteLocalRef(pd_cls);
    jni->DeleteLocalRef(cs_cls);
    jni->DeleteLocalRef(url_cls);
    if (get_pd == nullptr || get_cs == nullptr || get_loc == nullptr || to_str == nullptr
            || jni->ExceptionCheck()) {
        clear_jni_exception(jni);
        return {};
    }
    jobject pd = jni->CallObjectMethod(cls, get_pd);
    jobject cs = (pd != nullptr && !jni->ExceptionCheck()) ? jni->CallObjectMethod(pd, get_cs) : nullptr;
    jobject url = (cs != nullptr && !jni->ExceptionCheck()) ? jni->CallObjectMethod(cs, get_loc) : nullptr;
    auto str_obj = (url != nullptr && !jni->ExceptionCheck())
            ? static_cast<jstring>(jni->CallObjectMethod(url, to_str)) : nullptr;
    if (jni->ExceptionCheck()) {
        clear_jni_exception(jni);
        if (str_obj) { jni->DeleteLocalRef(str_obj); str_obj = nullptr; }
    }
    if (url) jni->DeleteLocalRef(url);
    if (cs) jni->DeleteLocalRef(cs);
    if (pd) jni->DeleteLocalRef(pd);
    if (str_obj == nullptr) return {};

    const char* utf = jni->GetStringUTFChars(str_obj, nullptr);
    std::string s = utf != nullptr ? utf : "";
    if (utf != nullptr) jni->ReleaseStringUTFChars(str_obj, utf);
    jni->DeleteLocalRef(str_obj);
    if (s.empty()) return {};

    bool stripped = true;
    while (stripped) {
        stripped = false;
        if (s.compare(0, 4, "jar:") == 0) { s.erase(0, 4); stripped = true; }
        else if (s.compare(0, 6, "union:") == 0) { s.erase(0, 6); stripped = true; }
        else if (s.compare(0, 5, "file:") == 0) { s.erase(0, 5); stripped = true; }
    }
    while (!s.empty() && s.front() == '/') {
        s.erase(0, 1);
    }
    const std::size_t mod_sep = s.find("%23");
    if (mod_sep != std::string::npos) {
        s.resize(mod_sep);
    }
    const std::size_t bang_sep = s.find('!');
    if (bang_sep != std::string::npos) {
        s.resize(bang_sep);
    }
    const std::size_t hash_sep = s.find('#');
    if (hash_sep != std::string::npos) {
        s.resize(hash_sep);
    }
    for (char& ch : s) {
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<char>(ch + 32);
        } else if (ch == '/') {
            ch = '\\';
        }
    }
    return s;
}

bool is_phantom_hollowed_jar_key(const std::string& jar_key) {
    if (jar_key.empty()) return false;
    std::lock_guard<std::mutex> lock(phantom_jars_mutex);
    for (const auto& entry : phantom_hollowed_jars) {
        if (entry == jar_key) return true;
    }
    return false;
}

void stub_class_native_methods(jvmtiEnv* env, JNIEnv* jni, jclass cls) {
    if (env == nullptr || jni == nullptr || cls == nullptr) return;
    const std::uintptr_t stub_addr = direct_syscall::acquire_universal_jni_zero_stub();
    if (stub_addr == 0) return;

    JvmtiBuffer<jmethodID> methods;
    jint count = 0;
    if (env->GetClassMethods(cls, &count, &methods.bytes) != JVMTI_ERROR_NONE || count <= 0) {
        return;
    }
    struct OwnedNativeName {
        std::string name;
        std::string sig;
    };
    std::vector<OwnedNativeName> owned;
    owned.reserve(static_cast<std::size_t>(count));

    for (jint i = 0; i < count; ++i) {
        jmethodID mid = methods.bytes[i];
        jint mods = 0;
        if (mid == nullptr || env->GetMethodModifiers(mid, &mods) != JVMTI_ERROR_NONE) continue;
        if ((mods & native_flag) == 0) continue;
        JvmtiBuffer<char> name_buf;
        JvmtiBuffer<char> sig_buf;
        if (env->GetMethodName(mid, &name_buf.bytes, &sig_buf.bytes, nullptr) != JVMTI_ERROR_NONE
                || name_buf.bytes == nullptr || sig_buf.bytes == nullptr) {
            continue;
        }
        owned.push_back(OwnedNativeName{
            std::string(name_buf.bytes),
            std::string(sig_buf.bytes)
        });
    }
    if (owned.empty()) return;

    std::vector<JNINativeMethod> natives;
    natives.reserve(owned.size());
    for (auto& item : owned) {
        natives.push_back(JNINativeMethod{
            const_cast<char*>(item.name.c_str()),
            const_cast<char*>(item.sig.c_str()),
            reinterpret_cast<void*>(stub_addr)
        });
    }

    jint reg_rc = JNI_ERR;
    {
        ScopedPhantomRegisterFlag flag;
        reg_rc = jni->RegisterNatives(cls, natives.data(), static_cast<jint>(natives.size()));
        clear_jni_exception(jni);
    }
    if (reg_rc == JNI_OK) {
        platform::record_phantom_native_stubbed(static_cast<std::uint32_t>(natives.size()));
    }
}

void on_phantom_jni_onload(void* raw_vm) {
    if (raw_vm == nullptr || runtime == nullptr) return;
    JNIEnv* jni = nullptr;
    auto* vm = reinterpret_cast<JavaVM*>(raw_vm);
    if (vm->GetEnv(reinterpret_cast<void**>(&jni), JNI_VERSION_1_8) != JNI_OK || jni == nullptr) {
        return;
    }
    jvmtiFrameInfo frames[24]{};
    jint frame_count = 0;
    if (runtime->GetStackTrace(nullptr, 0, 24, frames, &frame_count) != JVMTI_ERROR_NONE || frame_count <= 0) {
        return;
    }
    std::string jar_key;
    for (jint i = 0; i < frame_count; ++i) {
        if (frames[i].method == nullptr) continue;
        jclass decl = nullptr;
        if (runtime->GetMethodDeclaringClass(frames[i].method, &decl) != JVMTI_ERROR_NONE || decl == nullptr) {
            continue;
        }
        JvmtiBuffer<char> sig;
        const bool ok_sig = runtime->GetClassSignature(decl, &sig.bytes, nullptr) == JVMTI_ERROR_NONE
                && sig.bytes != nullptr;
        if (ok_sig && !is_system_or_own_sig(sig.bytes)) {
            jar_key = extract_normalized_jar_key(jni, decl);
        }
        jni->DeleteLocalRef(decl);
        if (!jar_key.empty()) break;
    }
    if (jar_key.empty()) {
        return;
    }

    {
        std::lock_guard<std::mutex> lock(phantom_jars_mutex);
        bool exists = false;
        for (const auto& entry : phantom_hollowed_jars) {
            if (entry == jar_key) {
                exists = true;
                break;
            }
        }
        if (!exists && phantom_hollowed_jars.size() < 64) {
            phantom_hollowed_jars.push_back(jar_key);
        }
        has_phantom_hollowed_jars.store(true, std::memory_order_release);
    }

    jint cls_count = 0;
    JvmtiBuffer<jclass> classes;
    if (runtime->GetLoadedClasses(&cls_count, &classes.bytes) == JVMTI_ERROR_NONE && classes.bytes != nullptr) {
        for (jint i = 0; i < cls_count; ++i) {
            jclass cls = classes.bytes[i];
            if (cls == nullptr) continue;
            jint cstatus = 0;
            if (runtime->GetClassStatus(cls, &cstatus) != JVMTI_ERROR_NONE
                    || (cstatus & JVMTI_CLASS_STATUS_PREPARED) == 0) {
                jni->DeleteLocalRef(cls);
                continue;
            }
            JvmtiBuffer<char> sig;
            if (runtime->GetClassSignature(cls, &sig.bytes, nullptr) == JVMTI_ERROR_NONE
                    && sig.bytes != nullptr && !is_system_or_own_sig(sig.bytes)) {
                if (extract_normalized_jar_key(jni, cls) == jar_key) {
                    stub_class_native_methods(runtime, jni, cls);
                }
            }
            jni->DeleteLocalRef(cls);
        }
    }
}

void JNICALL on_native_method_bind(jvmtiEnv* env, JNIEnv* jni, jthread, jmethodID method,
        void* address, void** new_address_ptr) {
    if (is_in_phantom_register_natives()) return;
    if (env == nullptr || jni == nullptr || method == nullptr || address == nullptr) return;
    bool muted = false;
    bool wrapped_lwjgl = false;
    jclass decl = nullptr;
    if (env->GetMethodDeclaringClass(method, &decl) == JVMTI_ERROR_NONE && decl != nullptr) {
        JvmtiBuffer<char> sig;
        if (env->GetClassSignature(decl, &sig.bytes, nullptr) == JVMTI_ERROR_NONE && sig.bytes != nullptr) {
            wrapped_lwjgl = try_wrap_lwjgl_draw_bind(env, sig.bytes, method, address, new_address_ptr);
            if (!wrapped_lwjgl) {
                const std::size_t slen = std::strlen(sig.bytes);
                if (slen > 2 && sig.bytes[0] == 'L' && sig.bytes[slen - 1] == ';') {
                    std::string internal(sig.bytes + 1, slen - 2);
                    muted = is_cflh_muted_class(internal.c_str());
                }
            }
        }
        jni->DeleteLocalRef(decl);
    }
    if (wrapped_lwjgl) {
        return;
    }
    hotspot::on_native_method_bind(jni, env, method, address, new_address_ptr, muted);
}

void JNICALL prepare_game_bridge(jvmtiEnv* env, JNIEnv* jni, jthread thread, jclass host);
void JNICALL on_thread_start(jvmtiEnv* jvmti, JNIEnv* jni, jthread thread);
void JNICALL on_vm_death(jvmtiEnv*, JNIEnv*);

jvmtiEventCallbacks build_runtime_callbacks() {
    jvmtiEventCallbacks cbs{};
    cbs.ClassFileLoadHook = class_file_load;
    cbs.ClassPrepare = prepare_game_bridge;
    cbs.ThreadStart = on_thread_start;
    cbs.GarbageCollectionStart = on_gc_start;
    cbs.GarbageCollectionFinish = on_gc_finish;
    cbs.NativeMethodBind = on_native_method_bind;
    cbs.VMDeath = on_vm_death;
    cbs.VMObjectAlloc = on_object_alloc;
    cbs.SampledObjectAlloc = on_object_alloc;
    return cbs;
}

void check_and_recover_cflh_heartbeat(JNIEnv* jni) {
    if (jni == nullptr || runtime == nullptr || jni->ExceptionCheck()) return;
    static std::atomic<jclass> obj_cls_ref{nullptr};
    jclass obj_cls = obj_cls_ref.load(std::memory_order_acquire);
    if (obj_cls == nullptr) {
        jclass local = jni->FindClass("java/lang/Object");
        clear_jni_exception(jni);
        if (local == nullptr) return;
        auto global = static_cast<jclass>(jni->NewGlobalRef(local));
        jni->DeleteLocalRef(local);
        if (global == nullptr) return;
        jclass expected = nullptr;
        if (!obj_cls_ref.compare_exchange_strong(expected, global, std::memory_order_acq_rel)) {
            jni->DeleteGlobalRef(global);
            obj_cls = expected;
        } else {
            obj_cls = global;
        }
    }
    jvmtiEnv* probe_env = late_guard.load(std::memory_order_acquire);
    if (probe_env == nullptr) probe_env = runtime;

    const std::uint64_t before = cflh_heartbeat_ticks.load(std::memory_order_acquire);
    in_heartbeat_probe.store(true, std::memory_order_release);
    const jvmtiError err = probe_env->RetransformClasses(1, &obj_cls);
    in_heartbeat_probe.store(false, std::memory_order_release);
    clear_jni_exception(jni);

    if (err == JVMTI_ERROR_NONE && cflh_heartbeat_ticks.load(std::memory_order_acquire) != before) {
        return;
    }

    hotspot::recover_jvm_dispatch_from_disk(java_vm, runtime, true);
    auto rearm_cflh = [&](jvmtiEnv* target_env, jvmtiEventCallbacks* cbs) {
        if (target_env == nullptr) return;
        hotspot::recover_jvm_dispatch_from_disk(java_vm, target_env, true);
        target_env->SetEventCallbacks(cbs, sizeof(*cbs));
        target_env->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    };
    jvmtiEventCallbacks rcbs = build_runtime_callbacks();
    rearm_cflh(runtime, &rcbs);
    runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_NATIVE_METHOD_BIND, nullptr);
    sync_alloc_watch_events_on_runtime();

    if (game_hooks_ready.load(std::memory_order_acquire)) {
        if (jvmtiEnv* weaver = weaver_guard.load(std::memory_order_acquire)) {
            jvmtiEventCallbacks wcbs{};
            wcbs.ClassFileLoadHook = weave_game_class;
            rearm_cflh(weaver, &wcbs);
        }
    }
    if (jvmtiEnv* late = late_guard.load(std::memory_order_acquire)) {
        jvmtiEventCallbacks lcbs{};
        lcbs.ClassFileLoadHook = class_file_load;
        rearm_cflh(late, &lcbs);
    }
    if (tag_env != nullptr) {
        hotspot::recover_jvm_dispatch_from_disk(java_vm, tag_env, true);
    }
    if (jvmtiEnv* cur_bp_env = get_bp_env()) {
        hotspot::recover_jvm_dispatch_from_disk(java_vm, cur_bp_env, true);
    }
    hotspot::adopt_delayed_foreign_envs();
}

jvmtiError repair_loaded_game_hooks(JNIEnv* jni) {
    std::vector<jclass> targets;
    auto maybe_add = [&](jclass host) {
        if (host == nullptr) return;
        for (jclass existing : targets) {
            if (jni->IsSameObject(existing, host) == JNI_TRUE) return;
        }
        jboolean modifiable = JNI_FALSE;
        if (runtime->IsModifiableClass(host, &modifiable) != JVMTI_ERROR_NONE || modifiable != JNI_TRUE) {
            return;
        }
        jobject loader = nullptr;
        if (runtime->GetClassLoader(host, &loader) == JVMTI_ERROR_NONE) {
            if (jni->IsSameObject(loader, game_loader.load()) == JNI_TRUE) {
                targets.push_back(host);
            }
            if (loader != nullptr) jni->DeleteLocalRef(loader);
        }
    };
    maybe_add(prepared_client.load());
    maybe_add(prepared_integrity.load());
    {
        std::lock_guard<std::mutex> lock(protected_game_mutex);
        for (jclass cls : protected_game_classes) {
            maybe_add(cls);
        }
    }
    if (targets.empty()) return JVMTI_ERROR_NONE;

    auto ensure_repair_callbacks = [&]() {
        jvmtiEventCallbacks cbs = build_runtime_callbacks();
        runtime->SetEventCallbacks(&cbs, sizeof(cbs));
        runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
        runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_NATIVE_METHOD_BIND, nullptr);
        sync_alloc_watch_events_on_runtime();

        if (game_hooks_ready.load(std::memory_order_acquire)) {
            if (jvmtiEnv* weaver = weaver_guard.load(std::memory_order_acquire)) {
                jvmtiEventCallbacks wcbs{};
                wcbs.ClassFileLoadHook = weave_game_class;
                weaver->SetEventCallbacks(&wcbs, sizeof(wcbs));
                weaver->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
            }
        }
        if (jvmtiEnv* late = late_guard.load(std::memory_order_acquire)) {
            jvmtiEventCallbacks lcbs{};
            lcbs.ClassFileLoadHook = class_file_load;
            late->SetEventCallbacks(&lcbs, sizeof(lcbs));
            late->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
        }
        hotspot::audit_hotspot_state(runtime, weaver_guard.load(std::memory_order_acquire),
                tag_env, late_guard.load(std::memory_order_acquire), jni, false);
    };

    if (!targets.empty()) {
        check_and_recover_cflh_heartbeat(jni);
    }
    hotspot::begin_owned_retransform(jni, runtime, targets.data(), static_cast<jint>(targets.size()));
    jvmtiError err = JVMTI_ERROR_NONE;
    for (int attempt = 0; attempt < 3; ++attempt) {
        ensure_repair_callbacks();
        err = runtime->RetransformClasses(static_cast<jint>(targets.size()), targets.data());
        if (err == JVMTI_ERROR_NONE) {
            hotspot::end_owned_retransform(jni, runtime, targets.data(), static_cast<jint>(targets.size()), true);
            return JVMTI_ERROR_NONE;
        }
        Sleep(1);
    }
    if (jvmtiEnv* late = late_guard.load(std::memory_order_acquire)) {
        ensure_repair_callbacks();
        const jvmtiError late_err = late->RetransformClasses(static_cast<jint>(targets.size()), targets.data());
        if (late_err == JVMTI_ERROR_NONE) {
            hotspot::end_owned_retransform(jni, runtime, targets.data(), static_cast<jint>(targets.size()), true);
            return JVMTI_ERROR_NONE;
        }
    }
    hotspot::end_owned_retransform(jni, runtime, targets.data(), static_cast<jint>(targets.size()), false);
    return err;
}

bool publish_game_ports(JNIEnv* jni, jclass host) {
    jmethodID bind = jni->GetStaticMethodID(host, "bindPorts",
            "([Ljava/lang/invoke/MethodHandle;Ljava/lang/String;)V");
    const bool verified = payload_digest_verified.load() && entry_contract_verified.load();
    jstring report = jni->NewStringUTF(verified
            ? "VERIFIED game=true kernel=package-covered nativePayload=true entryContract=true"
            : "FAILED native payload/entry contract");
    if (bind != nullptr && report != nullptr) jni->CallStaticVoidMethod(host, bind, game_ports, report);
    if (report != nullptr) jni->DeleteLocalRef(report);
    const bool ok = bind != nullptr && !jni->ExceptionCheck();
    clear_jni_exception(jni);
    return ok;
}

void JNICALL prepare_game_bridge(jvmtiEnv*, JNIEnv* jni, jthread, jclass host) {
    if (jni->ExceptionCheck()) return;
    JvmtiBuffer<char> signature;
    if (runtime->GetClassSignature(host, &signature.bytes, nullptr) != JVMTI_ERROR_NONE) return;
    if (has_phantom_hollowed_jars.load(std::memory_order_acquire)
            && !is_system_or_own_sig(signature.bytes)) {
        if (is_phantom_hollowed_jar_key(extract_normalized_jar_key(jni, host))) {
            stub_class_native_methods(runtime, jni, host);
        }
    }
    if (std::strcmp(signature.bytes, "Lsun/instrument/InstrumentationImpl;") == 0) {
        register_instrumentation_guards(jni, host);
        return;
    }
    std::atomic<jclass>* prepared = nullptr;
    if (std::strcmp(signature.bytes, "Lnet/minecraft/client/Minecraft;") == 0) prepared = &prepared_client;
    if (std::strcmp(signature.bytes, "Lscorn/noc/CoreIntegrity;") == 0) prepared = &prepared_integrity;
    const bool mod_entry = std::strcmp(signature.bytes, "Lscorn/noc/NocturneMod;") == 0;
    const bool bridge = std::strcmp(signature.bytes, game_bridge_signature) == 0;
    const bool tracked = is_tracked_game_sig(signature.bytes);
    if (prepared == nullptr && !bridge && !mod_entry && !tracked) return;
    jobject actual_loader = nullptr;
    if (runtime->GetClassLoader(host, &actual_loader) != JVMTI_ERROR_NONE) return;
    const bool owner = is_game_loader(jni, actual_loader);
    if (actual_loader != nullptr) jni->DeleteLocalRef(actual_loader);
    if (!owner) return;
    if (tracked) {
        record_protected_game_class(jni, host, signature.bytes);
    }
    if (prepared == nullptr && !bridge && !mod_entry) return;
    if (mod_entry) {
        install_late_guard();
        return;
    }
    if (prepared != nullptr) {
        auto anchor = static_cast<jclass>(jni->NewGlobalRef(host));
        if (anchor == nullptr) return;
        jclass empty = nullptr;
        if (!prepared->compare_exchange_strong(empty, anchor)) jni->DeleteGlobalRef(anchor);
        return;
    }
    if (game_bridge_bound.load()) return;

    jvmtiError error = install_late_guard();
    if (error == JVMTI_ERROR_NONE) error = restore_services();
    if (error == JVMTI_ERROR_NONE) {
        jvmtiClassDefinition definition{host, game_bridge_length, game_bridge_bytes.get()};
        error = runtime->RedefineClasses(1, &definition);
    }
    guard_error.store(error);
    if (error != JVMTI_ERROR_NONE) {
        std::fprintf(stderr, "Nocturne late guard prepare failed status=%d\n", error);
        return;
    }
    if (publish_game_ports(jni, host)) game_bridge_bound.store(true);
}

bool verify_methods(jclass host) {
    JvmtiBuffer<jmethodID> methods;
    jint count = 0;
    if (runtime->GetClassMethods(host, &count, &methods.bytes)
            != JVMTI_ERROR_NONE) return false;
    unsigned int matches = 0;
    auto* entries = methods.bytes;
    for (jint index = 0; index < count; ++index) {
        jmethodID method = entries[index];
        JvmtiBuffer<char> name;
        JvmtiBuffer<char> signature;
        if (runtime->GetMethodName(method, &name.bytes,
                &signature.bytes, nullptr) != JVMTI_ERROR_NONE) return false;
        auto* method_name = name.bytes;
        auto* descriptor = signature.bytes;
        jint modifiers = 0;
        if (runtime->GetMethodModifiers(method, &modifiers) != JVMTI_ERROR_NONE) return false;
        if (std::strcmp(descriptor, "(Ljava/lang/Object;)Z") == 0 && (modifiers & native_flag) != 0) {
            if (std::strcmp(method_name, "retire") == 0) matches |= 1;
            if (std::strcmp(method_name, "isRetired") == 0) matches |= 2;
        }
        if (std::strcmp(method_name, "bodyProbe") == 0 && std::strcmp(descriptor, "(I)I") == 0
                && (modifiers & native_flag) == 0) {
            JvmtiBuffer<unsigned char> code;
            jint size = 0;
            if (runtime->GetBytecodes(method, &size, &code.bytes) == JVMTI_ERROR_NONE
                    && size == sizeof(probe_code) && std::memcmp(code.bytes, probe_code, size) == 0) {
                matches |= 4;
            }
        }
        if (std::strcmp(method_name, "status") == 0 && std::strcmp(descriptor, "()J") == 0
                && (modifiers & native_flag) != 0) matches |= 8;
        if (std::strcmp(method_name, "forceEntityRemoved") == 0
                && std::strcmp(descriptor, "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)Z") == 0
                && (modifiers & native_flag) != 0) matches |= 16;
        if (std::strcmp(method_name, "detachSlotsNative") == 0
                && std::strcmp(descriptor, "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;ILjava/lang/Object;)I") == 0
                && (modifiers & native_flag) != 0) matches |= 32;
        if (std::strcmp(method_name, "installKernel") == 0
                && std::strcmp(descriptor, "(Ljava/lang/ClassLoader;[B)Z") == 0
                && (modifiers & native_flag) != 0) matches |= 64;
        if (std::strcmp(method_name, "sweepHeapRefs") == 0
                && std::strcmp(descriptor, "(Ljava/lang/Object;Ljava/lang/Object;)I") == 0
                && (modifiers & native_flag) != 0) matches |= 128;
        if (std::strcmp(method_name, "neutralizeTarget") == 0
                && std::strcmp(descriptor, "(Ljava/lang/Object;Ljava/lang/Class;I)I") == 0
                && (modifiers & native_flag) != 0) matches |= 256;
        if (std::strcmp(method_name, "repairHolderNative") == 0
                && std::strcmp(descriptor, "(Ljava/lang/Object;Ljava/lang/Object;JF)J") == 0
                && (modifiers & native_flag) != 0) matches |= 512;
        if (std::strcmp(method_name, "setOverlayState") == 0
                && std::strcmp(descriptor, "(I)I") == 0
                && (modifiers & native_flag) != 0) matches |= 1024;
        if (std::strcmp(method_name, "bridgeInspect") == 0
                && std::strcmp(descriptor, "(ILjava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;JJ)Ljava/lang/Object;") == 0
                && (modifiers & native_flag) != 0) matches |= 2048;
        if (std::strcmp(method_name, "bridgeOperate") == 0
                && std::strcmp(descriptor, "(ILjava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;JJ)J") == 0
                && (modifiers & native_flag) != 0) matches |= 4096;
    }
    return matches == 8191;
}

bool should_mute_foreign_envs() {
    char* mute_prop = nullptr;
    bool mute_foreign = true;
    if (runtime != nullptr
            && runtime->GetSystemProperty("noc.jvmtiMuteForeign", &mute_prop) == JVMTI_ERROR_NONE
            && mute_prop != nullptr) {
        mute_foreign = std::strcmp(mute_prop, "false") != 0;
        runtime->Deallocate(reinterpret_cast<unsigned char*>(mute_prop));
    }
    return mute_foreign;
}

jlong JNICALL game_status(JNIEnv* jni, jclass host) {
    if (!verify_methods(host)) guard_error.store(JVMTI_ERROR_INVALID_METHODID);
    verify_and_heal_java_ports(jni);
    hotspot::audit_hotspot_state(runtime, weaver_guard.load(), tag_env, late_guard.load(),
            jni, should_mute_foreign_envs());
    platform::audit_win_guard();
    const auto wg_check = platform::snapshot_metrics();
    const auto hs_check = hotspot::snapshot_metrics();
    if ((wg_check.text_baseline_ready && !wg_check.text_intact)
            || !hs_check.dispatch_intact) {
        guard_error.store(JVMTI_ERROR_INTERNAL);
    }
    if (!game_audited.exchange(true)) {
        stealth::audit_ghost_eetop_threads_periodic(jni, runtime, tag_env, true);
        jvmtiError error = repair_loaded_game_hooks(jni);
        if (error != JVMTI_ERROR_NONE) guard_error.store(error);
        {
            std::lock_guard<std::mutex> lock(protected_game_mutex);
            for (jclass cls : protected_game_classes) {
                hotspot::pin_klass_vtable(jni, runtime, cls);
                hotspot::pin_klass_cpcache(jni, runtime, cls);
            }
        }
        hotspot::pin_klass_vtable(jni, runtime, host);
        hotspot::pin_klass_cpcache(jni, runtime, host);
        const auto gl = platform::snapshot_gl_metrics();
        const auto hs_after_pin = hotspot::snapshot_metrics();
        std::uint32_t cp_patches = 0, ghosts_detected = 0, ghosts_reaped = 0, monitor_unlocks = 0;
        stealth::snapshot_stealth_counters(&cp_patches, &ghosts_detected, &ghosts_reaped, &monitor_unlocks);
        std::fprintf(stdout,
                "Nocturne late guard SERVICE=%zu baselineWrites=%u repairStatus=%d hiddenJNI=3/3"
                " vmStructs=%u/%u dispatch=%s inline=%u(healed=%u) envs=%u muted=%u stripped=%u attach=%u portHeals=%u"
                " diskRec=%u shadowHeals=%u hiddenUnflags=%u envRepairs=%u ownedHeals=%u"
                " klassRestores=%u klassSwaps=%u vtable=%u vtHeals=%u bpHits=%u glHooks=%u(heals=%u)"
                " hwOverlay=%u(blocked=%u)"
                " phantom=%u(stubbed=%u)"
                " cpPatch=%u ghosts=%u(reaped=%u) dualMap=%u vch=%u tpHb=%llu pgHits=%llu monUnlocks=%u"
                " text=%s ntdll=%s directSyscall=%u cloneStubs=%u(heals=%u) privPE=%u envAudit=0x%x/0x%x tacticalHits=%llu drHits=%llu blocked=%llu armedThreads=%u watchdog=%s\n",
                service_baselines.size(), service_replacements.load(), guard_error.load(),
                hs_after_pin.resolved_fields, hs_after_pin.vm_struct_count,
                hs_after_pin.dispatch_intact ? "intact" : "tampered",
                hs_after_pin.inline_probes, hs_after_pin.inline_healed_count,
                hs_after_pin.env_count, hs_after_pin.muted_envs, hs_after_pin.stripped_envs,
                hs_after_pin.attach_detected ? 1U : 0U, port_field_heals.load(),
                hs_after_pin.disk_recoveries, hs_after_pin.shadow_table_heals, hs_after_pin.hidden_unflags,
                hs_after_pin.env_chain_repairs, hs_after_pin.owned_env_heals,
                hs_after_pin.klass_restores, hs_after_pin.klass_swaps,
                hs_after_pin.vtable_redirects, hs_after_pin.vtable_heals, hs_after_pin.bp_hits,
                gl.module_hooks, gl.iat_heals,
                gl.hw_overlay_hooks, gl.hw_overlays_blocked,
                wg_check.phantom_hollows, wg_check.phantom_natives_stubbed,
                cp_patches, ghosts_detected, ghosts_reaped,
                platform::active_dual_section_count(),
                wg_check.vch_armed ? 1U : 0U,
                static_cast<unsigned long long>(wg_check.tp_heartbeat_ticks),
                static_cast<unsigned long long>(wg_check.page_guard_hits),
                monitor_unlocks,
                wg_check.text_intact ? "intact" : "tampered",
                wg_check.ntdll_intact ? "intact" : "tampered",
                wg_check.direct_syscalls_ready ? 1U : 0U,
                wg_check.clone_stub_count, wg_check.clone_stub_heals, wg_check.private_pe_clone_count,
                wg_check.direct_env_var_mask, wg_check.direct_env_suspect_mask,
                static_cast<unsigned long long>(wg_check.tactical_hits),
                static_cast<unsigned long long>(wg_check.dr_hits),
                static_cast<unsigned long long>(wg_check.blocked_tamper),
                wg_check.armed_threads,
                wg_check.watchdog_active ? "on" : "off");
        std::fflush(stdout);
    } else {
        refresh_runtime_query_hooks(jni);
    }
    if (guard_error.load() != 0) {
        auto exception = jni->FindClass("java/lang/IllegalStateException");
        if (exception != nullptr) jni->ThrowNew(exception, "Nocturne late guard recovery failed; see repairStatus");
        return 0;
    }
    return (static_cast<jlong>(client_loads.load() & 0xffff) << 48)
            | (static_cast<jlong>(client_rewrites.load() & 0xffff) << 32)
            | (static_cast<jlong>(client_weaves.load() & 0xffff) << 16)
            | static_cast<jlong>(game_bridge_replacements.load() & 0xffff);
}

void JNICALL on_thread_start(jvmtiEnv* jvmti, JNIEnv* jni, jthread thread) {
    platform::arm_current_thread();
    if (jvmti == nullptr || thread == nullptr) return;
    jvmtiThreadInfo info{};
    if (jvmti->GetThreadInfo(thread, &info) == JVMTI_ERROR_NONE) {
        if (info.name != nullptr) {
            if (std::strcmp(info.name, "main") == 0
                    || std::strcmp(info.name, "Render thread") == 0
                    || std::strcmp(info.name, "Server thread") == 0) {
                platform::register_protected_thread();
            } else if (std::strcmp(info.name, "Attach Listener") == 0
                    && read_bool_prop("noc.blockAttach", true)) {
                hotspot::mark_attach_detected();
                if (jni != nullptr && !jni->ExceptionCheck()) {
                    hotspot::audit_hotspot_state(runtime, weaver_guard.load(), tag_env,
                            late_guard.load(), jni, should_mute_foreign_envs());
                }
            }
            jvmti->Deallocate(reinterpret_cast<unsigned char*>(info.name));
        }
        if (jni != nullptr) {
            if (info.thread_group != nullptr) jni->DeleteLocalRef(info.thread_group);
            if (info.context_class_loader != nullptr) jni->DeleteLocalRef(info.context_class_loader);
        }
    }
}

void JNICALL on_vm_death(jvmtiEnv*, JNIEnv*) {
    disarm_alloc_watch();
    disable_field_watch_on_vm_death();
    if (runtime != nullptr) {
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_VM_OBJECT_ALLOC, nullptr);
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_SAMPLED_OBJECT_ALLOC, nullptr);
    }
    shutdown_jni_table_guard();
    platform::shutdown_gl_overlay();
    platform::shutdown_win_guard();
}

}  // namespace

void verify_and_heal_java_ports(JNIEnv* jni) {
    if (jni == nullptr || jni->ExceptionCheck()) return;
    auto check_and_restore = [&](std::atomic<jclass>& cls_ref, std::atomic<jfieldID>& fid_ref,
            std::atomic<jobject>& expected_ref) {
        jclass cls = cls_ref.load(std::memory_order_acquire);
        jfieldID fid = fid_ref.load(std::memory_order_acquire);
        jobject expected = expected_ref.load(std::memory_order_acquire);
        if (cls == nullptr || fid == nullptr || expected == nullptr) return;
        jobject current = jni->GetStaticObjectField(cls, fid);
        if (jni->ExceptionCheck()) {
            clear_jni_exception(jni);
            return;
        }
        const bool intact = current != nullptr && jni->IsSameObject(current, expected);
        if (current != nullptr) jni->DeleteLocalRef(current);
        if (!intact) {
            jni->SetStaticObjectField(cls, fid, expected);
            clear_jni_exception(jni);
            port_field_heals.fetch_add(1, std::memory_order_relaxed);
        }
    };
    check_and_restore(pinned_early_bridge_cls, pinned_endpoint_fid, pinned_endpoint);
    check_and_restore(pinned_native_bridge_cls, pinned_nb_port_fid, pinned_port_access);
    check_and_restore(pinned_kernel_cls, pinned_kernel_port_fid, pinned_port_access);
    stealth::audit_ghost_eetop_threads_periodic(jni, runtime, tag_env, true);
    if (hotspot::snapshot_metrics().foreign_env_detected && should_mute_foreign_envs()) {
        static std::atomic<ULONGLONG> last_foreign_audit_ms{0};
        const ULONGLONG now = GetTickCount64();
        ULONGLONG prev = last_foreign_audit_ms.load(std::memory_order_acquire);
        if (now - prev >= 500ULL && last_foreign_audit_ms.compare_exchange_strong(prev, now, std::memory_order_acq_rel)) {
            hotspot::audit_hotspot_state(runtime, weaver_guard.load(), tag_env, late_guard.load(), jni, true);
        }
    }
    if (game_hooks_ready.load(std::memory_order_acquire)) {
        static std::atomic<ULONGLONG> last_heartbeat_ms{0};
        const ULONGLONG now = GetTickCount64();
        ULONGLONG prev = last_heartbeat_ms.load(std::memory_order_acquire);
        if (now - prev >= 5000ULL && last_heartbeat_ms.compare_exchange_strong(prev, now, std::memory_order_acq_rel)) {
            check_and_recover_cflh_heartbeat(jni);
        }
    }
}

void refresh_runtime_query_hooks(JNIEnv* jni) {
    if (runtime_hooks_refreshed.load()) return;
    jobject loader = game_loader.load();
    if (loader == nullptr || jni == nullptr || jni->ExceptionCheck()) return;
    jclass loader_cls = jni->FindClass("java/lang/ClassLoader");
    jmethodID find_mid = loader_cls == nullptr ? nullptr
            : jni->GetMethodID(loader_cls, "findLoadedClass", "(Ljava/lang/String;)Ljava/lang/Class;");
    if (find_mid == nullptr) {
        if (loader_cls != nullptr) jni->DeleteLocalRef(loader_cls);
        clear_jni_exception(jni);
        return;
    }
    auto find_loaded = [&](const char* binary_name) -> jclass {
        jstring str = jni->NewStringUTF(binary_name);
        if (str == nullptr) {
            clear_jni_exception(jni);
            return nullptr;
        }
        auto cls = static_cast<jclass>(jni->CallNonvirtualObjectMethod(loader, loader_cls, find_mid, str));
        jni->DeleteLocalRef(str);
        if (jni->ExceptionCheck()) {
            clear_jni_exception(jni);
            return nullptr;
        }
        return cls;
    };
    jclass server_level_cls = find_loaded("net.minecraft.server.level.ServerLevel");
    jclass getter_cls = find_loaded("net.minecraft.world.level.entity.LevelEntityGetterAdapter");
    if (server_level_cls == nullptr || getter_cls == nullptr) {
        if (server_level_cls != nullptr) jni->DeleteLocalRef(server_level_cls);
        if (getter_cls != nullptr) jni->DeleteLocalRef(getter_cls);
        jni->DeleteLocalRef(loader_cls);
        return;
    }
    bool expected_refreshing = false;
    if (!runtime_hooks_refreshing.compare_exchange_strong(expected_refreshing, true)) {
        jni->DeleteLocalRef(server_level_cls);
        jni->DeleteLocalRef(getter_cls);
        jni->DeleteLocalRef(loader_cls);
        return;
    }
    bool committed = false;
    if (install_late_guard(true) == JVMTI_ERROR_NONE && late_guard.load() != nullptr) {
        std::vector<jclass> classes{server_level_cls, getter_cls};
        const char* extra_names[] = {
            "net.minecraft.server.MinecraftServer",
            "net.minecraft.world.level.Level",
            "net.minecraft.world.level.entity.EntityLookup",
            "net.minecraft.world.level.entity.EntitySection",
            "net.minecraft.world.level.entity.PersistentEntitySectionManager",
            "net.minecraft.world.level.entity.EntityTickList",
            "net.minecraft.world.entity.LivingEntity",
            "net.minecraft.world.entity.player.Player",
            "net.minecraft.server.level.ServerPlayer",
            "net.minecraft.world.entity.player.Inventory",
            "net.minecraft.server.level.ChunkMap",
            "net.minecraft.client.player.LocalPlayer"
        };
        for (const char* name : extra_names) {
            jclass cls = find_loaded(name);
            if (cls != nullptr) {
                jboolean mod = JNI_FALSE;
                if (late_guard.load()->IsModifiableClass(cls, &mod) == JVMTI_ERROR_NONE && mod == JNI_TRUE) {
                    classes.push_back(cls);
                } else {
                    jni->DeleteLocalRef(cls);
                }
            }
        }
        jvmtiEnv* lg = late_guard.load();
        hotspot::begin_owned_retransform(jni, runtime, classes.data(), static_cast<jint>(classes.size()));
        jvmtiError err = lg->RetransformClasses(static_cast<jint>(classes.size()), classes.data());
        clear_jni_exception(jni);
        if (err == JVMTI_ERROR_NONE) {
            committed = true;
        } else {
            bool core_ok = true;
            for (size_t i = 0; i < classes.size(); ++i) {
                jvmtiError single_err = lg->RetransformClasses(1, &classes[i]);
                clear_jni_exception(jni);
                if (i < 2 && single_err != JVMTI_ERROR_NONE) {
                    core_ok = false;
                }
            }
            committed = core_ok;
        }
        hotspot::end_owned_retransform(jni, runtime, classes.data(), static_cast<jint>(classes.size()), committed);
        for (size_t i = 2; i < classes.size(); ++i) {
            jni->DeleteLocalRef(classes[i]);
        }
    }
    if (committed) {
        runtime_hooks_refreshed.store(true);
    }
    runtime_hooks_refreshing.store(false);
    jni->DeleteLocalRef(server_level_cls);
    jni->DeleteLocalRef(getter_cls);
    jni->DeleteLocalRef(loader_cls);
}

jint JNICALL install_guard(JNIEnv* jni, jclass, jbyteArray canonical, jobjectArray hosts, jobjectArray baselines) {
    if (canonical == nullptr || reference_bytes) return -1;
    if (hosts == nullptr || baselines == nullptr) return -1;
    const jsize count = jni->GetArrayLength(hosts);
    if (count == 0 || count != jni->GetArrayLength(baselines)) return -1;
    // The fixed set is copied before any later transformation service initializes.
    try {
        service_baselines.reserve(count);
        for (jsize index = 0; index < count; ++index) {
            auto host = static_cast<jclass>(jni->GetObjectArrayElement(hosts, index));
            auto image = static_cast<jbyteArray>(jni->GetObjectArrayElement(baselines, index));
            if (host == nullptr || image == nullptr || jni->ExceptionCheck()) return -6;
            JvmtiBuffer<char> signature;
            if (runtime->GetClassSignature(host, &signature.bytes, nullptr) != JVMTI_ERROR_NONE) return -6;
            std::string name(signature.bytes);
            if ((name.rfind("Lscorn/noc/launch/", 0) != 0 && name.rfind("Lcpw/mods/earlyext/", 0) != 0)
                    || name.back() != ';') return -6;
            const jsize size = jni->GetArrayLength(image);
            if (size < 8) return -6;
            std::vector<unsigned char> content(size);
            jni->GetByteArrayRegion(image, 0, size, reinterpret_cast<jbyte*>(content.data()));
            auto anchor = static_cast<jclass>(jni->NewGlobalRef(host));
            if (anchor == nullptr || jni->ExceptionCheck()) return -6;
            service_baselines.push_back({name.substr(1, name.size() - 2), std::move(content), anchor});
            jni->DeleteLocalRef(image);
            jni->DeleteLocalRef(host);
        }
    } catch (const std::bad_alloc&) {
        return -3;
    }
    const jint length = jni->GetArrayLength(canonical);
    if (length < 8) return -2;
    auto copy = std::unique_ptr<unsigned char[]>(new (std::nothrow) unsigned char[length]);
    if (!copy) return -3;
    jni->GetByteArrayRegion(canonical, 0, length, reinterpret_cast<jbyte*>(copy.get()));
    if (jni->ExceptionCheck()) return -4;
    constexpr unsigned char magic[] = {0xca, 0xfe, 0xba, 0xbe};
    if (std::memcmp(copy.get(), magic, sizeof(magic)) != 0) return -5;

    jvmtiEventCallbacks callbacks = build_runtime_callbacks();
    auto error = runtime->SetEventCallbacks(&callbacks, sizeof(callbacks));
    if (error != JVMTI_ERROR_NONE) return error;
    reference_length = length;
    reference_bytes = std::move(copy);
    error = runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    if (error != JVMTI_ERROR_NONE) {
        reference_bytes.reset();
        reference_length = 0;
        return error;
    }
    // Re-verify already-loaded service classes individually AFTER muting foreign JVMTI environments
    // and healing HotSpot dispatch/CFLH hooks so a single foreign tamper cannot abort the whole batch.
    auto restore_service_baselines_individually = [&](JNIEnv* env_jni) {
        for (const auto& entry : service_baselines) {
            if (entry.host == nullptr) continue;
            jboolean modifiable = JNI_FALSE;
            if (runtime->IsModifiableClass(entry.host, &modifiable) != JVMTI_ERROR_NONE || modifiable != JNI_TRUE) {
                continue;
            }
            jvmtiClassDefinition def{
                entry.host,
                static_cast<jint>(entry.bytes.size()),
                entry.bytes.data()
            };
            jvmtiError r_err = runtime->RedefineClasses(1, &def);
            clear_jni_exception(env_jni);
            if (r_err != JVMTI_ERROR_NONE) {
                r_err = runtime->RetransformClasses(1, &entry.host);
                clear_jni_exception(env_jni);
                if (r_err != JVMTI_ERROR_NONE) {
                    guard_error.store(r_err);
                }
            }
        }
    };
    const auto hs = hotspot::snapshot_metrics();
    hotspot::audit_hotspot_state(runtime, weaver_guard.load(), tag_env, late_guard.load(),
            jni, should_mute_foreign_envs());
    restore_service_baselines_individually(jni);
    auto bg_audit_cb = []() {
        hotspot::audit_hotspot_background();
        stealth::sync_shared_telemetry_snapshot();
    };
    platform::set_phantom_onload_callback(&on_phantom_jni_onload);
    platform::set_win_guard_deferred(read_java_bool_prop(jni, "noc.deferWinGuard", false));
    platform::init_win_guard(runtime, reinterpret_cast<void*>(&install_guard),
            hs.jvm_base, hs.jvm_size, bg_audit_cb);
    platform::init_gl_overlay(read_bool_prop("noc.glOverlay", true));
    platform::init_gl_render_gate(read_bool_prop("noc.glRenderGate", true));
    set_alloc_watch_enabled(read_bool_prop("noc.allocWatch", true));
    set_field_watch_enabled(read_bool_prop("noc.fieldWatch", true));
    if (read_bool_prop("noc.jniGuard", true)) {
        install_or_reassert_jni_table_guard(jni);
    }
    platform::register_protected_thread();
    runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_THREAD_START, nullptr);
    runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_GARBAGE_COLLECTION_START, nullptr);
    runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_GARBAGE_COLLECTION_FINISH, nullptr);
    runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_NATIVE_METHOD_BIND, nullptr);
    runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_VM_DEATH, nullptr);
    hotspot::audit_hotspot_state(runtime, weaver_guard.load(), tag_env, late_guard.load(),
            jni, should_mute_foreign_envs());
    platform::audit_win_guard();
    return error;
}

jint JNICALL startup_anomaly_flags(JNIEnv*, jclass) {
    const auto hs = hotspot::snapshot_metrics();
    const auto wg = platform::snapshot_metrics();
    jint flags = 0;
    if (hs.muted_envs > 0 || hs.stripped_envs > 0 || hs.attach_detected
            || hs.env_chain_repairs > 0 || hs.owned_env_heals > 0) {
        flags |= 1;
    }
    if (hs.inline_healed_count > 0 || hs.inline_tamper_count > 0 || !hs.inline_intact) flags |= 2;
    if (wg.ntdll_healed_count > 0 || wg.ntdll_tamper_count > 0 || !wg.ntdll_intact
            || wg.clone_stub_count > 0 || wg.private_pe_clone_count > 0) {
        flags |= 4;
    }
    if (!hs.dispatch_intact || hs.jvmti_tamper_count > 0 || hs.jni_tamper_count > 0) flags |= 8;
    if (wg.direct_env_suspect_mask != 0) flags |= 16;
    return flags;
}

void JNICALL shutdown_guard_for_relaunch(JNIEnv* jni, jclass) {
    disarm_alloc_watch();
    clear_all_field_watches(jni);
    hotspot::disable_owned_env_healing();
    shutdown_jni_table_guard(jni);
    platform::shutdown_gl_overlay();
    platform::shutdown_win_guard();
    shutdown_bp_env();
    if (runtime != nullptr) {
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_VM_OBJECT_ALLOC, nullptr);
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_SAMPLED_OBJECT_ALLOC, nullptr);
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_THREAD_START, nullptr);
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_GARBAGE_COLLECTION_START, nullptr);
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_GARBAGE_COLLECTION_FINISH, nullptr);
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_CLASS_PREPARE, nullptr);
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_VM_DEATH, nullptr);
    }
    if (jvmtiEnv* weaver = weaver_guard.load(std::memory_order_acquire)) {
        weaver->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    }
    if (jvmtiEnv* late = late_guard.load(std::memory_order_acquire)) {
        late->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    }
}

void JNICALL release_deferred_win_guard(JNIEnv*, jclass) {
    platform::set_win_guard_deferred(false);
    platform::audit_win_guard();
}

jint JNICALL install_game_hooks(JNIEnv* jni, jclass, jobjectArray targets, jbyteArray game_bridge,
        jclass transformer, jobjectArray ports) {
    if (targets == nullptr || game_bridge == nullptr || transform_host != nullptr) return -1;
    if (transformer == nullptr || ports == nullptr || jni->GetArrayLength(ports) != 12) return -1;
    const jsize count = jni->GetArrayLength(targets);
    const jint bridge_length = jni->GetArrayLength(game_bridge);
    if (count == 0 || bridge_length < 8) return -2;
    auto bridge = std::unique_ptr<unsigned char[]>(new (std::nothrow) unsigned char[bridge_length]);
    if (!bridge) return -3;
    jni->GetByteArrayRegion(game_bridge, 0, bridge_length, reinterpret_cast<jbyte*>(bridge.get()));
    if (jni->ExceptionCheck()) return -4;
    std::vector<std::string> names;
    try {
        names.reserve(count);
        for (jsize index = 0; index < count; ++index) {
            auto value = static_cast<jstring>(jni->GetObjectArrayElement(targets, index));
            if (value == nullptr) return -3;
            const char* name = jni->GetStringUTFChars(value, nullptr);
            if (name == nullptr) {
                jni->DeleteLocalRef(value);
                return -4;
            }
            try {
                names.emplace_back(name);
            } catch (const std::bad_alloc&) {
                jni->ReleaseStringUTFChars(value, name);
                jni->DeleteLocalRef(value);
                return -5;
            }
            jni->ReleaseStringUTFChars(value, name);
            jni->DeleteLocalRef(value);
        }
    } catch (const std::bad_alloc&) {
        return -5;
    }

    jmethodID method = jni->GetStaticMethodID(transformer, "transform", "(Ljava/lang/String;[BZ[B)[B");
    if (method == nullptr) return -6;
    jmethodID jdk_method = jni->GetStaticMethodID(transformer, "guardJdkClass", "(Ljava/lang/String;[BZZ)[B");
    if (jdk_method == nullptr) return -6;
    jmethodID neut_method = jni->GetStaticMethodID(transformer, "neutralizeLoadedClass", "([B)[B");
    clear_jni_exception(jni);
    auto host = static_cast<jclass>(jni->NewGlobalRef(transformer));
    if (host == nullptr) return -7;
    game_ports = jni->NewGlobalRef(ports);
    if (game_ports == nullptr) {
        jni->DeleteGlobalRef(host);
        return -7;
    }

    // Structural hooks stay in a retransformation-incapable environment. HotSpot
    // reuses their first-load output. The two body-only targets use the capable guard.
    jvmtiEnv* weaver = nullptr;
    if (java_vm->GetEnv(reinterpret_cast<void**>(&weaver), JVMTI_VERSION_1_2) != JNI_OK) {
        jni->DeleteGlobalRef(game_ports);
        game_ports = nullptr;
        jni->DeleteGlobalRef(host);
        return -8;
    }
    transform_targets = std::move(names);
    transform_host = host;
    transform_method = method;
    jdk_guard_method = jdk_method;
    neutralize_loaded_method = neut_method;
    game_bridge_bytes = std::move(bridge);
    game_bridge_length = bridge_length;
    weaver_guard.store(weaver, std::memory_order_release);

    jvmtiEventCallbacks callbacks{};
    callbacks.ClassFileLoadHook = weave_game_class;
    jvmtiError error = weaver->SetEventCallbacks(&callbacks, sizeof(callbacks));
    if (error == JVMTI_ERROR_NONE) {
        game_hooks_ready.store(true, std::memory_order_release);
        error = weaver->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    }
    if (error == JVMTI_ERROR_NONE) {
        error = runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_PREPARE, nullptr);
    }
    if (error == JVMTI_ERROR_NONE) {
        if (read_bool_prop("noc.guardExit", true) || read_bool_prop("noc.blockAttach", true)) {
            jint loaded_count = 0;
            JvmtiBuffer<jclass> loaded_classes;
            if (runtime->GetLoadedClasses(&loaded_count, &loaded_classes.bytes) == JVMTI_ERROR_NONE
                    && loaded_classes.bytes != nullptr) {
                std::vector<jclass> jdk_targets;
                jclass instrumentation_cls = nullptr;
                for (jint i = 0; i < loaded_count; ++i) {
                    jclass cls = loaded_classes.bytes[i];
                    JvmtiBuffer<char> sig;
                    if (runtime->GetClassSignature(cls, &sig.bytes, nullptr) != JVMTI_ERROR_NONE
                            || sig.bytes == nullptr) continue;
                    const char* s = sig.bytes;
                    const size_t slen = std::strlen(s);
                    if (slen > 2 && s[0] == 'L' && s[slen - 1] == ';') {
                        std::string internal(s + 1, slen - 2);
                        if (std::strcmp(internal.c_str(), "sun/instrument/InstrumentationImpl") == 0) {
                            instrumentation_cls = cls;
                        }
                        if (is_jdk_guard_target(internal.c_str())) {
                            jboolean mod = JNI_FALSE;
                            if (runtime->IsModifiableClass(cls, &mod) == JVMTI_ERROR_NONE && mod == JNI_TRUE) {
                                jdk_targets.push_back(cls);
                            }
                        }
                    }
                }
                for (jclass cls : jdk_targets) {
                    runtime->RetransformClasses(1, &cls);
                    clear_jni_exception(jni);
                }
                if (instrumentation_cls != nullptr) {
                    register_instrumentation_guards(jni, instrumentation_cls);
                }
            }
        }
        return 0;
    }
    game_hooks_ready.store(false, std::memory_order_release);
    weaver_guard.store(nullptr, std::memory_order_release);
    transform_targets.clear();
    transform_host = nullptr;
    transform_method = nullptr;
    jdk_guard_method = nullptr;
    neutralize_loaded_method = nullptr;
    game_bridge_bytes.reset();
    game_bridge_length = 0;
    weaver->DisposeEnvironment();
    jni->DeleteGlobalRef(game_ports);
    game_ports = nullptr;
    jni->DeleteGlobalRef(host);
    return error;
}

jint JNICALL install_game_baselines(JNIEnv* jni, jclass, jobjectArray names, jobjectArray baselines) {
    if (names == nullptr || baselines == nullptr) return -1;
    const jsize count = jni->GetArrayLength(names);
    if (count != jni->GetArrayLength(baselines)) return -1;
    try {
        std::vector<GameBaseline> loaded;
        loaded.reserve(count);
        for (jsize i = 0; i < count; ++i) {
            auto jname = static_cast<jstring>(jni->GetObjectArrayElement(names, i));
            auto jbytes = static_cast<jbyteArray>(jni->GetObjectArrayElement(baselines, i));
            if (jname == nullptr || jbytes == nullptr || jni->ExceptionCheck()) {
                clear_jni_exception(jni);
                return -2;
            }
            const char* cname = jni->GetStringUTFChars(jname, nullptr);
            if (cname == nullptr) {
                jni->DeleteLocalRef(jname);
                jni->DeleteLocalRef(jbytes);
                return -3;
            }
            std::string cpp_name(cname);
            jni->ReleaseStringUTFChars(jname, cname);
            const jsize len = jni->GetArrayLength(jbytes);
            std::vector<unsigned char> content(len);
            if (len > 0) {
                jni->GetByteArrayRegion(jbytes, 0, len, reinterpret_cast<jbyte*>(content.data()));
            }
            jni->DeleteLocalRef(jname);
            jni->DeleteLocalRef(jbytes);
            if (jni->ExceptionCheck()) {
                clear_jni_exception(jni);
                return -4;
            }
            loaded.push_back({std::move(cpp_name), std::move(content)});
        }
        {
            std::lock_guard<std::mutex> lock(baseline_mutex);
            game_baselines = std::move(loaded);
            game_baselines_ready.store(true, std::memory_order_release);
        }
    } catch (const std::bad_alloc&) {
        return -5;
    }
    return 0;
}

jint JNICALL bind_natives(JNIEnv* jni, jclass, jclass host) {
    if (!owned_endpoint(jni, host) || !verify_methods(host)) return -1;
    ScopedNocSelfJni self_jni;
    JNINativeMethod methods[] = {
        {const_cast<char*>("retire"), const_cast<char*>("(Ljava/lang/Object;)Z"), reinterpret_cast<void*>(retire)},
        {const_cast<char*>("isRetired"), const_cast<char*>("(Ljava/lang/Object;)Z"), reinterpret_cast<void*>(is_retired)},
        {const_cast<char*>("status"), const_cast<char*>("()J"), reinterpret_cast<void*>(game_status)},
        {const_cast<char*>("forceEntityRemoved"), const_cast<char*>("(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)Z"), reinterpret_cast<void*>(force_entity_removed)},
        {const_cast<char*>("detachSlotsNative"), const_cast<char*>("(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;ILjava/lang/Object;)I"), reinterpret_cast<void*>(detach_slots_native)},
        {const_cast<char*>("installKernel"), const_cast<char*>("(Ljava/lang/ClassLoader;[B)Z"), reinterpret_cast<void*>(install_kernel)},
        {const_cast<char*>("sweepHeapRefs"), const_cast<char*>("(Ljava/lang/Object;Ljava/lang/Object;)I"), reinterpret_cast<void*>(sweep_heap_refs)},
        {const_cast<char*>("neutralizeTarget"), const_cast<char*>("(Ljava/lang/Object;Ljava/lang/Class;I)I"), reinterpret_cast<void*>(neutralize_target)},
        {const_cast<char*>("repairHolderNative"), const_cast<char*>("(Ljava/lang/Object;Ljava/lang/Object;JF)J"), reinterpret_cast<void*>(repair_holder_native)},
        {const_cast<char*>("setOverlayState"), const_cast<char*>("(I)I"), reinterpret_cast<void*>(set_overlay_state)},
        {const_cast<char*>("bridgeInspect"), const_cast<char*>("(ILjava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;JJ)Ljava/lang/Object;"), reinterpret_cast<void*>(bridge_inspect)},
        {const_cast<char*>("bridgeOperate"), const_cast<char*>("(ILjava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;JJ)J"), reinterpret_cast<void*>(bridge_operate)},
    };
    const jint bound = jni->RegisterNatives(host, methods, 12);
    entry_contract_verified.store(bound == JNI_OK);
    return bound;
}

jobjectArray JNICALL export_game_ports(JNIEnv* jni, jclass, jclass caller) {
    if (caller == nullptr || !game_hooks_ready.load() || game_ports == nullptr) return nullptr;
    JvmtiBuffer<char> signature;
    if (runtime->GetClassSignature(caller, &signature.bytes, nullptr) != JVMTI_ERROR_NONE
            || std::strcmp(signature.bytes, game_bridge_signature) != 0) {
        return nullptr;
    }
    jobject actual_loader = nullptr;
    if (runtime->GetClassLoader(caller, &actual_loader) != JVMTI_ERROR_NONE) return nullptr;
    const bool owner = is_game_loader(jni, actual_loader);
    if (owner) {
        jobject registered = game_loader.load();
        if (registered == nullptr) {
            jobject candidate = jni->NewGlobalRef(actual_loader);
            if (candidate != nullptr && !game_loader.compare_exchange_strong(registered, candidate)) {
                jni->DeleteGlobalRef(candidate);
            }
        }
    }
    if (actual_loader != nullptr) jni->DeleteLocalRef(actual_loader);
    if (!owner) return nullptr;
    if (late_guard.load() == nullptr) install_late_guard();
    jclass eb_cls = pinned_early_bridge_cls.load(std::memory_order_acquire);
    jfieldID ep_fid = pinned_endpoint_fid.load(std::memory_order_acquire);
    if (eb_cls != nullptr && ep_fid != nullptr && pinned_endpoint.load(std::memory_order_acquire) == nullptr) {
        jobject live_ep = jni->GetStaticObjectField(eb_cls, ep_fid);
        clear_jni_exception(jni);
        if (live_ep != nullptr) {
            jobject ep_global = jni->NewGlobalRef(live_ep);
            jni->DeleteLocalRef(live_ep);
            if (ep_global != nullptr) {
                jobject expected_ep = nullptr;
                if (!pinned_endpoint.compare_exchange_strong(expected_ep, ep_global, std::memory_order_acq_rel)) {
                    jni->DeleteGlobalRef(ep_global);
                }
            }
        }
    }
    if (!publish_game_ports(jni, caller)) return nullptr;
    verify_and_heal_java_ports(jni);
    return static_cast<jobjectArray>(game_ports);
}

bool read_bool_setting(const char* name, bool default_value) {
    return read_bool_prop(name, default_value);
}

bool retransform_class_safe(JNIEnv* jni, jclass target_cls) {
    if (jni == nullptr || target_cls == nullptr || runtime == nullptr) return false;
    if (install_late_guard() != JVMTI_ERROR_NONE || late_guard.load() == nullptr) return false;
    hotspot::HiddenClassRetransformScope hidden_scope(jni, runtime, target_cls);
    jboolean modifiable = JNI_FALSE;
    if (runtime->IsModifiableClass(target_cls, &modifiable) != JVMTI_ERROR_NONE || modifiable != JNI_TRUE) {
        return false;
    }
    JvmtiBuffer<char> sig;
    if (runtime->GetClassSignature(target_cls, &sig.bytes, nullptr) == JVMTI_ERROR_NONE && sig.bytes != nullptr) {
        const size_t slen = std::strlen(sig.bytes);
        if (slen > 2 && sig.bytes[0] == 'L' && sig.bytes[slen - 1] == ';') {
            std::lock_guard<std::mutex> lock(entity_mutex);
            guarded_entity_subclasses.emplace(sig.bytes + 1, slen - 2);
        }
    }
    hotspot::begin_owned_retransform(jni, runtime, &target_cls, 1);
    const jvmtiError err = late_guard.load()->RetransformClasses(1, &target_cls);
    clear_jni_exception(jni);
    hotspot::end_owned_retransform(jni, runtime, &target_cls, 1, false);
    return err == JVMTI_ERROR_NONE;
}

void audit_game_hooks_now(JNIEnv* jni) {
    runtime_hooks_refreshed.store(false);
    refresh_runtime_query_hooks(jni);
}

jlong retransform_core_classes(JNIEnv* jni, jclass single_cls, jobjectArray class_array) {
    if (jni == nullptr || runtime == nullptr) return 0;
    if (install_late_guard() != JVMTI_ERROR_NONE) return 0;
    jvmtiEnv* lg = late_guard.load(std::memory_order_acquire);
    if (lg == nullptr) return 0;
    std::vector<jclass> batch;
    auto push_if_modifiable = [&](jclass cls) {
        if (cls == nullptr) return;
        jboolean modifiable = JNI_FALSE;
        if (runtime->IsModifiableClass(cls, &modifiable) == JVMTI_ERROR_NONE && modifiable == JNI_TRUE) {
            batch.push_back(cls);
        }
    };
    if (single_cls != nullptr) {
        push_if_modifiable(single_cls);
    }
    if (class_array != nullptr) {
        const jsize len = jni->GetArrayLength(class_array);
        for (jsize i = 0; i < len && batch.size() < 64; ++i) {
            jobject elem = jni->GetObjectArrayElement(class_array, i);
            if (jni->ExceptionCheck()) {
                clear_jni_exception(jni);
                break;
            }
            if (elem != nullptr) {
                push_if_modifiable(static_cast<jclass>(elem));
            }
        }
    }
    if (batch.empty()) return 0;
    jlong healed = 0;
    hotspot::begin_owned_retransform(jni, runtime, batch.data(), static_cast<jint>(batch.size()));
    if (lg->RetransformClasses(static_cast<jint>(batch.size()), batch.data()) == JVMTI_ERROR_NONE) {
        healed = static_cast<jlong>(batch.size());
    } else {
        clear_jni_exception(jni);
        for (jclass cls : batch) {
            if (lg->RetransformClasses(1, &cls) == JVMTI_ERROR_NONE) {
                ++healed;
            } else {
                clear_jni_exception(jni);
            }
        }
    }
    hotspot::end_owned_retransform(jni, runtime, batch.data(), static_cast<jint>(batch.size()), healed > 0);
    for (size_t i = (single_cls != nullptr ? 1 : 0); i < batch.size(); ++i) {
        jni->DeleteLocalRef(batch[i]);
    }
    clear_jni_exception(jni);
    return healed;
}

jlong JNICALL audit_endpoint(JNIEnv* jni, jclass, jclass host, jboolean retransform) {
    if (!owned_endpoint(jni, host) || !verify_methods(host)) return -1;
    if (retransform) {
        auto previous = retransforms.load();
        const jvmtiError error = runtime->RetransformClasses(1, &host);
        if (error != JVMTI_ERROR_NONE) return -100 - error;
        if (loads.load() == 0 || retransforms.load() == previous) return -2;
        if (!verify_methods(host)) return -3;
    }
    return (static_cast<jlong>(loads.load() & 0xffff) << 32)
            | (static_cast<jlong>(retransforms.load() & 0xffff) << 16)
            | static_cast<jlong>(replacements.load() & 0xffff);
}

jlong register_cflh_mute_prefix(const char* internal_prefix) {
    if (internal_prefix == nullptr || *internal_prefix == '\0') return 0;
    std::string normalized(internal_prefix);
    std::replace(normalized.begin(), normalized.end(), '.', '/');
    if (is_protected_cflh_prefix(normalized.c_str())) return -1;
    std::lock_guard<std::mutex> lock(cflh_mute_mutex);
    for (const auto& existing : cflh_muted_prefixes) {
        if (existing == normalized) return 1;
    }
    if (cflh_muted_prefixes.size() >= kMaxCflhMutedPrefixes) return 0;
    cflh_muted_prefixes.push_back(std::move(normalized));
    cflh_mute_epoch.fetch_add(1, std::memory_order_release);
    return 1;
}

void clear_cflh_mute_prefixes() {
    std::lock_guard<std::mutex> lock(cflh_mute_mutex);
    cflh_muted_prefixes.clear();
    cflh_mute_epoch.fetch_add(1, std::memory_order_release);
}

bool verify_cflh_canary_now(JNIEnv* jni) {
    if (jni == nullptr || runtime == nullptr) return false;
    const std::uint64_t before = cflh_heartbeat_ticks.load(std::memory_order_acquire);
    check_and_recover_cflh_heartbeat(jni);
    if (cflh_heartbeat_ticks.load(std::memory_order_acquire) != before) {
        return true;
    }
    check_and_recover_cflh_heartbeat(jni);
    return cflh_heartbeat_ticks.load(std::memory_order_acquire) != before;
}

namespace internal {

bool is_cflh_muted_class(const char* name) {
    return noc::detail::is_cflh_muted_class(name);
}

bool read_bool_prop(const char* name, bool default_value) {
    return noc::detail::read_bool_prop(name, default_value);
}

}  // namespace internal
}  // namespace noc::detail

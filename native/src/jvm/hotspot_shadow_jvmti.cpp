#include "hotspot_structs_internal.hpp"
#include "noc/direct_syscall.hpp"
#include "noc/win_guard.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <mutex>
#include <vector>
#include <windows.h>

namespace noc::hotspot {
namespace {

using noc::hotspot::internal::is_readable_range;
using noc::hotspot::internal::is_tracked_owned_env;
using noc::hotspot::internal::is_writable_range;
using noc::hotspot::internal::metrics;
using noc::hotspot::internal::state_mutex;
std::mutex shadow_mutex;
jvmtiInterface_1 private_jvmti_iface{};
std::atomic<bool> private_iface_ready{false};
const jvmtiInterface_1* baseline_jvmti_iface = nullptr;
jvmtiInterface_1 shadow_jvmti_table_fallback{};
jvmtiInterface_1* shadow_jvmti_table_ptr = &shadow_jvmti_table_fallback;
void* shadow_jvmti_page = nullptr;
jvmtiInterface_1 shadow_jvmti_baseline{};
std::atomic<bool> shadow_table_ready{false};

struct ShadowEnvSlot {
    jvmtiEnv* env{nullptr};
    jvmtiCapabilities fake_caps{};
    bool real_retx_stripped{false};
    bool real_redef_stripped{false};
};

constexpr std::size_t kMaxShadowEnvs = 16;
ShadowEnvSlot shadow_env_slots[kMaxShadowEnvs]{};

bool is_shadow_jvmti_table_ptr(std::uintptr_t ptr) {
    return shadow_table_ready.load(std::memory_order_acquire)
            && ptr == reinterpret_cast<std::uintptr_t>(shadow_jvmti_table_ptr);
}

void set_shadow_page_protection(DWORD protect) {
    if (shadow_jvmti_page == nullptr) return;
    noc::platform::ScopedSelfProtect auth;
    PVOID prot_base = shadow_jvmti_page;
    SIZE_T prot_sz = 0x1000;
    ULONG old_prot = 0;
    if (noc::direct_syscall::ready()) {
        noc::direct_syscall::nt_protect_virtual_memory(
                GetCurrentProcess(), &prot_base, &prot_sz, protect, &old_prot);
    } else {
        DWORD old_w = 0;
        VirtualProtect(shadow_jvmti_page, 0x1000, protect, &old_w);
    }
}

bool is_protected_jvmti_thread_name(const char* name) {
    if (name == nullptr || name[0] == '\0') return false;
    return _strnicmp(name, "Nocturne", 8) == 0
            || _strnicmp(name, "noc-", 4) == 0
            || std::strcmp(name, "main") == 0
            || std::strcmp(name, "Render thread") == 0
            || std::strcmp(name, "Server thread") == 0
            || _strnicmp(name, "Watchdog", 8) == 0;
}

bool is_protected_jvmti_thread(jvmtiEnv* env, jthread thread) {
    if (env == nullptr || thread == nullptr || baseline_jvmti_iface == nullptr
            || baseline_jvmti_iface->GetThreadInfo == nullptr) {
        return false;
    }
    jvmtiThreadInfo info{};
    if (baseline_jvmti_iface->GetThreadInfo(env, thread, &info) != JVMTI_ERROR_NONE) {
        return false;
    }
    const bool match = is_protected_jvmti_thread_name(info.name);
    if (info.name != nullptr && baseline_jvmti_iface->Deallocate != nullptr) {
        baseline_jvmti_iface->Deallocate(env, reinterpret_cast<unsigned char*>(info.name));
    }
    return match;
}

ShadowEnvSlot* find_or_alloc_shadow_slot_locked(jvmtiEnv* env) {
    if (env == nullptr) return nullptr;
    for (auto& slot : shadow_env_slots) {
        if (slot.env == env) return &slot;
    }
    for (auto& slot : shadow_env_slots) {
        if (slot.env == nullptr) {
            slot = ShadowEnvSlot{};
            slot.env = env;
            return &slot;
        }
    }
    return nullptr;
}

void merge_capabilities(jvmtiCapabilities* dst, const jvmtiCapabilities* src) {
    if (dst == nullptr || src == nullptr) return;
    auto* d = reinterpret_cast<unsigned char*>(dst);
    const auto* s = reinterpret_cast<const unsigned char*>(src);
    for (std::size_t i = 0; i < sizeof(jvmtiCapabilities); ++i) {
        d[i] |= s[i];
    }
}

void clear_capabilities(jvmtiCapabilities* dst, const jvmtiCapabilities* src) {
    if (dst == nullptr || src == nullptr) return;
    auto* d = reinterpret_cast<unsigned char*>(dst);
    const auto* s = reinterpret_cast<const unsigned char*>(src);
    for (std::size_t i = 0; i < sizeof(jvmtiCapabilities); ++i) {
        d[i] &= static_cast<unsigned char>(~s[i]);
    }
}

bool is_protected_jclass_sig(const char* sig) {
    if (sig == nullptr) return true;
    if (std::strncmp(sig, "Lscorn/noc/", 11) == 0) return true;
    static constexpr const char* kProtectedExact[] = {
        "Ljava/lang/Runtime;",
        "Ljava/lang/ProcessImpl;",
        "Ljava/io/File;",
        "Ljava/nio/file/Files;",
        "Lsun/instrument/InstrumentationImpl;",
        "Lnet/minecraft/world/level/entity/EntityLookup;",
        "Lnet/minecraft/client/Minecraft;",
        "Lnet/minecraft/server/level/ServerLevel;",
        "Lnet/minecraft/client/multiplayer/ClientLevel;",
        "Lnet/minecraft/world/entity/Entity;",
        "Lnet/minecraft/world/entity/LivingEntity;",
        "Lnet/minecraft/world/entity/player/Inventory;",
        "Lnet/minecraft/client/renderer/entity/EntityRenderDispatcher;",
        "Lnet/minecraft/client/renderer/entity/LivingEntityRenderer;",
    };
    for (const char* p : kProtectedExact) {
        if (std::strcmp(sig, p) == 0) return true;
    }
    return false;
}

bool is_protected_jclass(jvmtiEnv* env, jclass cls) {
    if (env == nullptr || cls == nullptr || baseline_jvmti_iface == nullptr) return true;
    char* sig = nullptr;
    const jvmtiError err = baseline_jvmti_iface->GetClassSignature(env, cls, &sig, nullptr);
    const bool protected_cls = (err != JVMTI_ERROR_NONE) || is_protected_jclass_sig(sig);
    if (sig != nullptr && baseline_jvmti_iface->Deallocate != nullptr) {
        baseline_jvmti_iface->Deallocate(env, reinterpret_cast<unsigned char*>(sig));
    }
    return protected_cls;
}

jvmtiError JNICALL shadow_get_capabilities(jvmtiEnv* env, jvmtiCapabilities* capabilities_ptr) {
    if (baseline_jvmti_iface == nullptr) return JVMTI_ERROR_INTERNAL;
    if (capabilities_ptr == nullptr) return JVMTI_ERROR_NULL_POINTER;
    const jvmtiError err = baseline_jvmti_iface->GetCapabilities(env, capabilities_ptr);
    if (err == JVMTI_ERROR_NONE) {
        std::lock_guard<std::mutex> lock(shadow_mutex);
        if (const auto* slot = find_or_alloc_shadow_slot_locked(env)) {
            merge_capabilities(capabilities_ptr, &slot->fake_caps);
        }
    }
    return err;
}

jvmtiError JNICALL shadow_add_capabilities(jvmtiEnv* env, const jvmtiCapabilities* capabilities_ptr) {
    if (baseline_jvmti_iface == nullptr) return JVMTI_ERROR_INTERNAL;
    if (capabilities_ptr == nullptr) return JVMTI_ERROR_NULL_POINTER;
    {
        std::lock_guard<std::mutex> lock(shadow_mutex);
        if (auto* slot = find_or_alloc_shadow_slot_locked(env)) {
            merge_capabilities(&slot->fake_caps, capabilities_ptr);
        }
    }
    jvmtiCapabilities forward = *capabilities_ptr;
    forward.can_retransform_classes = 0;
    forward.can_redefine_classes = 0;
    forward.can_generate_all_class_hook_events = 0;
    forward.can_generate_native_method_bind_events = 0;
    forward.can_generate_field_modification_events = 0;
    forward.can_generate_field_access_events = 0;
    forward.can_generate_vm_object_alloc_events = 0;
    forward.can_generate_sampled_object_alloc_events = 0;
    forward.can_tag_objects = 0;
    forward.can_generate_breakpoint_events = 0;
    forward.can_suspend = 0;
    forward.can_signal_thread = 0;
    forward.can_pop_frame = 0;
    forward.can_force_early_return = 0;
    bool any_other = false;
    const auto* raw = reinterpret_cast<const unsigned char*>(&forward);
    for (std::size_t i = 0; i < sizeof(forward); ++i) {
        if (raw[i] != 0) {
            any_other = true;
            break;
        }
    }
    if (any_other) {
        baseline_jvmti_iface->AddCapabilities(env, &forward);
    }
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_relinquish_capabilities(jvmtiEnv* env, const jvmtiCapabilities* capabilities_ptr) {
    if (baseline_jvmti_iface == nullptr) return JVMTI_ERROR_INTERNAL;
    if (capabilities_ptr == nullptr) return JVMTI_ERROR_NULL_POINTER;
    {
        std::lock_guard<std::mutex> lock(shadow_mutex);
        if (auto* slot = find_or_alloc_shadow_slot_locked(env)) {
            clear_capabilities(&slot->fake_caps, capabilities_ptr);
        }
    }
    return baseline_jvmti_iface->RelinquishCapabilities(env, capabilities_ptr);
}

jvmtiError JNICALL shadow_set_event_callbacks(jvmtiEnv* env, const jvmtiEventCallbacks* callbacks,
        jint size_of_callbacks) {
    if (baseline_jvmti_iface == nullptr) return JVMTI_ERROR_INTERNAL;
    if (callbacks == nullptr) {
        return baseline_jvmti_iface->SetEventCallbacks(env, nullptr, size_of_callbacks);
    }
    if (size_of_callbacks < 0) return JVMTI_ERROR_ILLEGAL_ARGUMENT;
    jvmtiEventCallbacks sanitized{};
    const std::size_t copy_bytes = std::min<std::size_t>(
            static_cast<std::size_t>(size_of_callbacks), sizeof(sanitized));
    std::memcpy(&sanitized, callbacks, copy_bytes);
    sanitized.ClassFileLoadHook = nullptr;
    sanitized.NativeMethodBind = nullptr;
    sanitized.Breakpoint = nullptr;
    sanitized.SingleStep = nullptr;
    sanitized.MethodEntry = nullptr;
    sanitized.FramePop = nullptr;
    sanitized.FieldModification = nullptr;
    sanitized.FieldAccess = nullptr;
    sanitized.VMObjectAlloc = nullptr;
    sanitized.SampledObjectAlloc = nullptr;
    sanitized.VMDeath = nullptr;
    return baseline_jvmti_iface->SetEventCallbacks(env, &sanitized, static_cast<jint>(copy_bytes));
}

jvmtiError JNICALL shadow_set_event_notification_mode(jvmtiEnv* env, jvmtiEventMode mode,
        jvmtiEvent event_type, jthread event_thread, ...) {
    if (baseline_jvmti_iface == nullptr) return JVMTI_ERROR_INTERNAL;
    if (mode == JVMTI_ENABLE && (event_type == JVMTI_EVENT_CLASS_FILE_LOAD_HOOK
            || event_type == JVMTI_EVENT_NATIVE_METHOD_BIND
            || event_type == JVMTI_EVENT_BREAKPOINT
            || event_type == JVMTI_EVENT_SINGLE_STEP
            || event_type == JVMTI_EVENT_METHOD_ENTRY
            || event_type == JVMTI_EVENT_FRAME_POP
            || event_type == JVMTI_EVENT_FIELD_MODIFICATION
            || event_type == JVMTI_EVENT_FIELD_ACCESS
            || event_type == JVMTI_EVENT_VM_OBJECT_ALLOC
            || event_type == JVMTI_EVENT_SAMPLED_OBJECT_ALLOC
            || event_type == JVMTI_EVENT_VM_DEATH)) {
        return JVMTI_ERROR_NONE;
    }
    return baseline_jvmti_iface->SetEventNotificationMode(env, mode, event_type, event_thread);
}

jvmtiError JNICALL shadow_stop_thread(jvmtiEnv* env, jthread thread, jobject exception) {
    if (baseline_jvmti_iface == nullptr) return JVMTI_ERROR_INTERNAL;
    if (is_protected_jvmti_thread(env, thread)) {
        return JVMTI_ERROR_NONE;
    }
    return baseline_jvmti_iface->StopThread(env, thread, exception);
}

jvmtiError JNICALL shadow_suspend_thread(jvmtiEnv* env, jthread thread) {
    if (baseline_jvmti_iface == nullptr) return JVMTI_ERROR_INTERNAL;
    if (is_protected_jvmti_thread(env, thread)) {
        return JVMTI_ERROR_NONE;
    }
    return baseline_jvmti_iface->SuspendThread(env, thread);
}

jvmtiError JNICALL shadow_suspend_thread_list(jvmtiEnv* env, jint request_count,
        const jthread* request_list, jvmtiError* results) {
    if (baseline_jvmti_iface == nullptr) return JVMTI_ERROR_INTERNAL;
    if (request_count < 0) return JVMTI_ERROR_ILLEGAL_ARGUMENT;
    if (request_count == 0) return JVMTI_ERROR_NONE;
    if (request_list == nullptr || results == nullptr) return JVMTI_ERROR_NULL_POINTER;
    std::vector<jthread> filtered;
    std::vector<jint> filtered_indices;
    filtered.reserve(static_cast<std::size_t>(request_count));
    filtered_indices.reserve(static_cast<std::size_t>(request_count));
    for (jint i = 0; i < request_count; ++i) {
        if (is_protected_jvmti_thread(env, request_list[i])) {
            results[i] = JVMTI_ERROR_NONE;
        } else {
            filtered.push_back(request_list[i]);
            filtered_indices.push_back(i);
        }
    }
    if (filtered.empty()) {
        return JVMTI_ERROR_NONE;
    }
    std::vector<jvmtiError> sub_results(filtered.size(), JVMTI_ERROR_NONE);
    const jvmtiError err = baseline_jvmti_iface->SuspendThreadList(
            env, static_cast<jint>(filtered.size()), filtered.data(), sub_results.data());
    for (std::size_t i = 0; i < filtered_indices.size(); ++i) {
        results[filtered_indices[i]] = sub_results[i];
    }
    return err;
}

jvmtiError JNICALL shadow_set_breakpoint(jvmtiEnv*, jmethodID, jlocation) {
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_add_to_bootstrap_search(jvmtiEnv*, const char*) {
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_add_to_system_search(jvmtiEnv*, const char*) {
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_set_native_method_prefix(jvmtiEnv*, const char*) {
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_set_native_method_prefixes(jvmtiEnv*, jint, char**) {
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_set_jni_function_table(jvmtiEnv*, const jniNativeInterface*) {
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_set_field_modification_watch(jvmtiEnv*, jclass, jfieldID) {
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_set_field_access_watch(jvmtiEnv*, jclass, jfieldID) {
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_follow_references(jvmtiEnv*, jint, jclass, jobject,
        const jvmtiHeapCallbacks*, const void*) {
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_iterate_through_heap(jvmtiEnv*, jint, jclass,
        const jvmtiHeapCallbacks*, const void*) {
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_pop_frame(jvmtiEnv*, jthread) {
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_force_early_return_object(jvmtiEnv*, jthread, jobject) {
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_force_early_return_int(jvmtiEnv*, jthread, jint) {
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_force_early_return_long(jvmtiEnv*, jthread, jlong) {
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_force_early_return_float(jvmtiEnv*, jthread, jfloat) {
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_force_early_return_double(jvmtiEnv*, jthread, jdouble) {
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_force_early_return_void(jvmtiEnv*, jthread) {
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_set_tag(jvmtiEnv*, jobject, jlong) {
    return JVMTI_ERROR_NONE;
}

jvmtiError JNICALL shadow_retransform_classes(jvmtiEnv* env, jint class_count, const jclass* classes) {
    if (baseline_jvmti_iface == nullptr) return JVMTI_ERROR_INTERNAL;
    if (class_count < 0) return JVMTI_ERROR_ILLEGAL_ARGUMENT;
    if (class_count == 0) return JVMTI_ERROR_NONE;
    if (classes == nullptr) return JVMTI_ERROR_NULL_POINTER;
    bool stripped = false;
    {
        std::lock_guard<std::mutex> lock(shadow_mutex);
        if (const auto* slot = find_or_alloc_shadow_slot_locked(env)) {
            stripped = slot->real_retx_stripped;
        }
    }
    if (stripped) {
        return JVMTI_ERROR_NONE;
    }
    std::vector<jclass> allowed;
    allowed.reserve(static_cast<std::size_t>(class_count));
    for (jint i = 0; i < class_count; ++i) {
        if (!is_protected_jclass(env, classes[i])) {
            allowed.push_back(classes[i]);
        }
    }
    if (allowed.empty()) {
        return JVMTI_ERROR_NONE;
    }
    return baseline_jvmti_iface->RetransformClasses(env, static_cast<jint>(allowed.size()), allowed.data());
}

jvmtiError JNICALL shadow_redefine_classes(jvmtiEnv* env, jint class_count,
        const jvmtiClassDefinition* class_definitions) {
    if (baseline_jvmti_iface == nullptr) return JVMTI_ERROR_INTERNAL;
    if (class_count < 0) return JVMTI_ERROR_ILLEGAL_ARGUMENT;
    if (class_count == 0) return JVMTI_ERROR_NONE;
    if (class_definitions == nullptr) return JVMTI_ERROR_NULL_POINTER;
    bool stripped = false;
    {
        std::lock_guard<std::mutex> lock(shadow_mutex);
        if (const auto* slot = find_or_alloc_shadow_slot_locked(env)) {
            stripped = slot->real_redef_stripped;
        }
    }
    if (stripped) {
        return JVMTI_ERROR_NONE;
    }
    std::vector<jvmtiClassDefinition> allowed;
    allowed.reserve(static_cast<std::size_t>(class_count));
    for (jint i = 0; i < class_count; ++i) {
        if (!is_protected_jclass(env, class_definitions[i].klass)) {
            allowed.push_back(class_definitions[i]);
        }
    }
    if (allowed.empty()) {
        return JVMTI_ERROR_NONE;
    }
    return baseline_jvmti_iface->RedefineClasses(env, static_cast<jint>(allowed.size()), allowed.data());
}

jvmtiError JNICALL shadow_dispose_environment(jvmtiEnv* env) {
    if (baseline_jvmti_iface == nullptr) return JVMTI_ERROR_INTERNAL;
    if (is_tracked_owned_env(env)) {
        std::lock_guard<std::mutex> lock(state_mutex);
        ++metrics.owned_env_heals;
        return JVMTI_ERROR_NONE;
    }
    if (env != nullptr) {
        if (is_readable_range(reinterpret_cast<std::uintptr_t>(env), sizeof(void*))) {
            *reinterpret_cast<const jvmtiInterface_1**>(env) = baseline_jvmti_iface;
        }
        std::lock_guard<std::mutex> lock(shadow_mutex);
        for (auto& slot : shadow_env_slots) {
            if (slot.env == env) {
                slot = ShadowEnvSlot{};
            }
        }
    }
    return baseline_jvmti_iface->DisposeEnvironment(env);
}

void init_shadow_jvmti_table_impl(const void* const* baseline_jvmti_table) {
    if (baseline_jvmti_table == nullptr || shadow_table_ready.load(std::memory_order_acquire)) {
        return;
    }
    if (!is_readable_range(reinterpret_cast<std::uintptr_t>(baseline_jvmti_table), sizeof(jvmtiInterface_1))) {
        return;
    }
    std::memcpy(&private_jvmti_iface, baseline_jvmti_table, sizeof(jvmtiInterface_1));
    private_iface_ready.store(true, std::memory_order_release);
    baseline_jvmti_iface = &private_jvmti_iface;

    void* page = VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (page != nullptr) {
        shadow_jvmti_page = page;
        shadow_jvmti_table_ptr = reinterpret_cast<jvmtiInterface_1*>(page);
    } else {
        shadow_jvmti_table_ptr = &shadow_jvmti_table_fallback;
    }

    std::memcpy(shadow_jvmti_table_ptr, baseline_jvmti_iface, sizeof(jvmtiInterface_1));
    shadow_jvmti_table_ptr->GetCapabilities = shadow_get_capabilities;
    shadow_jvmti_table_ptr->AddCapabilities = shadow_add_capabilities;
    shadow_jvmti_table_ptr->RelinquishCapabilities = shadow_relinquish_capabilities;
    shadow_jvmti_table_ptr->SetEventCallbacks = shadow_set_event_callbacks;
    shadow_jvmti_table_ptr->SetEventNotificationMode = shadow_set_event_notification_mode;
    shadow_jvmti_table_ptr->RetransformClasses = shadow_retransform_classes;
    shadow_jvmti_table_ptr->RedefineClasses = shadow_redefine_classes;
    shadow_jvmti_table_ptr->DisposeEnvironment = shadow_dispose_environment;
    shadow_jvmti_table_ptr->StopThread = shadow_stop_thread;
    shadow_jvmti_table_ptr->SuspendThread = shadow_suspend_thread;
    shadow_jvmti_table_ptr->SuspendThreadList = shadow_suspend_thread_list;
    shadow_jvmti_table_ptr->SetBreakpoint = shadow_set_breakpoint;
    shadow_jvmti_table_ptr->AddToBootstrapClassLoaderSearch = shadow_add_to_bootstrap_search;
    shadow_jvmti_table_ptr->AddToSystemClassLoaderSearch = shadow_add_to_system_search;
    shadow_jvmti_table_ptr->SetNativeMethodPrefix = shadow_set_native_method_prefix;
    shadow_jvmti_table_ptr->SetNativeMethodPrefixes = shadow_set_native_method_prefixes;
    shadow_jvmti_table_ptr->SetJNIFunctionTable = shadow_set_jni_function_table;
    shadow_jvmti_table_ptr->SetFieldModificationWatch = shadow_set_field_modification_watch;
    shadow_jvmti_table_ptr->SetFieldAccessWatch = shadow_set_field_access_watch;
    shadow_jvmti_table_ptr->FollowReferences = shadow_follow_references;
    shadow_jvmti_table_ptr->IterateThroughHeap = shadow_iterate_through_heap;
    shadow_jvmti_table_ptr->PopFrame = shadow_pop_frame;
    shadow_jvmti_table_ptr->ForceEarlyReturnObject = shadow_force_early_return_object;
    shadow_jvmti_table_ptr->ForceEarlyReturnInt = shadow_force_early_return_int;
    shadow_jvmti_table_ptr->ForceEarlyReturnLong = shadow_force_early_return_long;
    shadow_jvmti_table_ptr->ForceEarlyReturnFloat = shadow_force_early_return_float;
    shadow_jvmti_table_ptr->ForceEarlyReturnDouble = shadow_force_early_return_double;
    shadow_jvmti_table_ptr->ForceEarlyReturnVoid = shadow_force_early_return_void;
    shadow_jvmti_table_ptr->SetTag = shadow_set_tag;
    std::memcpy(&shadow_jvmti_baseline, shadow_jvmti_table_ptr, sizeof(jvmtiInterface_1));
    set_shadow_page_protection(PAGE_READONLY);
    shadow_table_ready.store(true, std::memory_order_release);
}

}  // namespace

namespace internal {

void init_shadow_jvmti_table(const void* const* baseline_jvmti_table) {
    init_shadow_jvmti_table_impl(baseline_jvmti_table);
}

bool is_shadow_jvmti_table_ptr(std::uintptr_t ptr) {
    return shadow_table_ready.load(std::memory_order_acquire)
            && ptr == reinterpret_cast<std::uintptr_t>(shadow_jvmti_table_ptr);
}

void mute_and_shadow_foreign_env(jvmtiEnv* cursor, std::uintptr_t fn_tbl, bool has_cflh,
        std::uint32_t* muted_out, std::uint32_t* stripped_out, std::uint32_t* shadowed_out) {
    if (baseline_jvmti_iface == nullptr) return;
    jvmtiCapabilities cur_caps{};
    const bool got_caps = baseline_jvmti_iface->GetCapabilities(cursor, &cur_caps) == JVMTI_ERROR_NONE;
    {
        std::lock_guard<std::mutex> slock(shadow_mutex);
        if (auto* slot = find_or_alloc_shadow_slot_locked(cursor)) {
            if (got_caps) {
                merge_capabilities(&slot->fake_caps, &cur_caps);
            }
            if (got_caps && cur_caps.can_retransform_classes) {
                slot->real_retx_stripped = true;
            }
            if (got_caps && cur_caps.can_redefine_classes) {
                slot->real_redef_stripped = true;
            }
        }
    }
    if (has_cflh) {
        baseline_jvmti_iface->SetEventNotificationMode(
                cursor, JVMTI_DISABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
        if (muted_out != nullptr) ++(*muted_out);
    }
    if (got_caps && (cur_caps.can_retransform_classes || cur_caps.can_redefine_classes)) {
        jvmtiCapabilities strip{};
        if (cur_caps.can_retransform_classes) strip.can_retransform_classes = 1;
        if (cur_caps.can_redefine_classes) strip.can_redefine_classes = 1;
        if (baseline_jvmti_iface->RelinquishCapabilities(cursor, &strip) == JVMTI_ERROR_NONE
                && stripped_out != nullptr) {
            ++(*stripped_out);
        }
    }
    if (shadow_table_ready.load(std::memory_order_acquire)
            && !is_shadow_jvmti_table_ptr(fn_tbl)
            && is_writable_range(reinterpret_cast<std::uintptr_t>(cursor), sizeof(void*))) {
        InterlockedExchangePointer(
                reinterpret_cast<PVOID volatile*>(cursor),
                reinterpret_cast<PVOID>(shadow_jvmti_table_ptr));
        if (shadowed_out != nullptr) ++(*shadowed_out);
    }
}

void verify_and_heal_shadow_table(bool should_heal,
        std::uint32_t* jvmti_tamper, std::uint32_t* unhealed_dispatch) {
    if (!shadow_table_ready.load(std::memory_order_acquire)) return;
    if (shadow_jvmti_page != nullptr) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(shadow_jvmti_page, &mbi, sizeof(mbi)) == sizeof(mbi)
                && (mbi.Protect & 0xFFU) != PAGE_READONLY) {
            set_shadow_page_protection(PAGE_READONLY);
        }
    }
    if (std::memcmp(shadow_jvmti_table_ptr, &shadow_jvmti_baseline, sizeof(jvmtiInterface_1)) != 0) {
        ++(*jvmti_tamper);
        if (should_heal) {
            set_shadow_page_protection(PAGE_READWRITE);
            std::memcpy(shadow_jvmti_table_ptr, &shadow_jvmti_baseline, sizeof(jvmtiInterface_1));
            set_shadow_page_protection(PAGE_READONLY);
            ++metrics.shadow_table_heals;
        } else {
            ++(*unhealed_dispatch);
        }
    }
}

}  // namespace internal
const jvmtiInterface_1* get_trusted_jvmti_iface() {
    if (private_iface_ready.load(std::memory_order_acquire)) {
        return &private_jvmti_iface;
    }
    return baseline_jvmti_iface;
}

bool is_shadow_table_intact() {
    if (!shadow_table_ready.load(std::memory_order_acquire)) return true;
    std::lock_guard<std::mutex> lock(state_mutex);
    return std::memcmp(shadow_jvmti_table_ptr, &shadow_jvmti_baseline, sizeof(jvmtiInterface_1)) == 0;
}

}  // namespace noc::hotspot

#include "noc/hotspot_structs.hpp"
#include "noc/direct_syscall.hpp"
#include "noc/jvm_recovery.hpp"
#include "noc/win_guard.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <mutex>
#include <utility>
#include <vector>
#include <windows.h>

namespace noc::hotspot {
namespace {

struct PrologueBaseline {
    std::uintptr_t address{0};
    std::array<unsigned char, 16> bytes{};
};

std::mutex state_mutex;
HotSpotMetrics metrics;

jvmtiEnv* tracked_primary_env = nullptr;
std::uintptr_t env_head_slot = 0;
const void* const* baseline_jvmti_table = nullptr;
const void* const* baseline_jni_table = nullptr;
const void* const* baseline_vm_table = nullptr;
std::vector<std::uintptr_t> baseline_jvmti_slots;
std::vector<std::uintptr_t> baseline_jni_slots;
std::vector<std::uintptr_t> baseline_vm_slots;
std::vector<PrologueBaseline> baseline_prologues;
struct JvmDataPtrBaseline {
    std::uintptr_t slot{0};
    std::uintptr_t expected{0};
};
struct JvmDataSpan {
    std::uintptr_t start{0};
    std::uintptr_t end{0};
};
std::vector<JvmDataPtrBaseline> baseline_jvm_data_ptrs;
std::vector<JvmDataSpan> baseline_jvm_data_spans;
std::atomic<bool> heal_inline_hooks{true};
std::atomic<bool> owned_env_healing_active{true};
std::atomic<jvmtiEnv*> extra_owned_env{nullptr};
std::atomic<jvmtiEnv*> tracked_weaver_env{nullptr};
std::atomic<jvmtiEnv*> tracked_tag_env{nullptr};
std::atomic<jvmtiEnv*> tracked_late_env{nullptr};

bool is_tracked_owned_env(jvmtiEnv* candidate) {
    return candidate != nullptr && (candidate == tracked_primary_env
            || candidate == extra_owned_env.load(std::memory_order_acquire)
            || candidate == tracked_weaver_env.load(std::memory_order_acquire)
            || candidate == tracked_tag_env.load(std::memory_order_acquire)
            || candidate == tracked_late_env.load(std::memory_order_acquire));
}

struct OwnedEnvExpectation {
    jvmtiEnv* env{nullptr};
    bool expect_cflh{false};
    bool expect_retx{false};
    bool expect_redef{false};
};
std::vector<OwnedEnvExpectation> owned_env_expectations;

bool is_readable_range(std::uintptr_t address, std::size_t size);
bool is_writable_range(std::uintptr_t address, std::size_t size);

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

void init_shadow_jvmti_table() {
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

namespace {

struct CachedMemSpan {
    std::atomic<std::uint64_t> seq{0};
    std::atomic<std::uintptr_t> base{0};
    std::atomic<std::uintptr_t> end{0};
    std::atomic<std::uint64_t> gc_epoch{0};
    std::atomic<std::uint64_t> tick_bucket{0};
};

std::array<CachedMemSpan, 128> span_cache{};

std::size_t span_hash_index(std::uintptr_t address) {
    // Index by 256KB block so unrelated metadata queries do not evict live heap/handle spans.
    const std::uintptr_t blk = address >> 18;
    return static_cast<std::size_t>((blk ^ (blk >> 7)) & 127ULL);
}

bool check_committed_range_cached(std::uintptr_t address, std::size_t size, bool require_write) {
    if (address < 0x10000 || size == 0 || address + size < address) return false;
    const std::uintptr_t req_end = address + size;
    const std::uint64_t epoch = platform::get_gc_epoch();
    const bool gc_busy = platform::is_gc_in_progress();
    const std::uint64_t tick_bucket = GetTickCount64() >> 11; // ~2048ms TTL, still invalidated immediately on gc_epoch
    auto& slot = span_cache[span_hash_index(address)];
    if (!gc_busy) {
        const std::uint64_t s0 = slot.seq.load(std::memory_order_acquire);
        if ((s0 & 1ULL) == 0) {
            const std::uintptr_t b = slot.base.load(std::memory_order_relaxed);
            const std::uintptr_t e = slot.end.load(std::memory_order_relaxed);
            const std::uint64_t ge = slot.gc_epoch.load(std::memory_order_relaxed);
            const std::uint64_t tb = slot.tick_bucket.load(std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_acquire);
            if (slot.seq.load(std::memory_order_relaxed) == s0
                    && b != 0 && ge == epoch && tb == tick_bucket && address >= b && req_end <= e) {
                return true;
            }
        }
    }

    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == 0) {
        return false;
    }
    if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) return false;
    const DWORD protect = mbi.Protect & 0xff;
    const bool writable = protect == PAGE_READWRITE || protect == PAGE_WRITECOPY
            || protect == PAGE_EXECUTE_READWRITE || protect == PAGE_EXECUTE_WRITECOPY;
    const bool readable = writable || protect == PAGE_READONLY || protect == PAGE_EXECUTE_READ;
    if (!(require_write ? writable : readable)) return false;
    const auto region_base = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
    const auto region_end = region_base + mbi.RegionSize;
    if (req_end > region_end) return false;

    // Only cache private committed read-write spans (e.g. G1 heap / JNIHandleBlock); never cache code/readonly pages.
    if (!gc_busy && writable && mbi.Type == MEM_PRIVATE && mbi.RegionSize >= 0x1000) {
        std::uint64_t s0 = slot.seq.load(std::memory_order_acquire);
        if ((s0 & 1ULL) == 0 && slot.seq.compare_exchange_strong(s0, s0 + 1ULL, std::memory_order_acq_rel)) {
            slot.base.store(region_base, std::memory_order_relaxed);
            slot.end.store(region_end, std::memory_order_relaxed);
            slot.gc_epoch.store(epoch, std::memory_order_relaxed);
            slot.tick_bucket.store(tick_bucket, std::memory_order_relaxed);
            slot.seq.store(s0 + 2ULL, std::memory_order_release);
        }
    }
    return true;
}

}  // namespace

bool is_readable_range(std::uintptr_t address, std::size_t size) {
    return check_committed_range_cached(address, size, false);
}

template <typename T>
bool read_safe(std::uintptr_t address, T* out) {
    if (!is_readable_range(address, sizeof(T))) return false;
    std::memcpy(out, reinterpret_cast<const void*>(address), sizeof(T));
    return true;
}

bool read_cstr_safe(std::uintptr_t pointer_address, std::array<char, 128>* out) {
    std::uintptr_t str_addr = 0;
    if (!read_safe(pointer_address, &str_addr) || str_addr < 0x10000) return false;
    for (std::size_t i = 0; i < out->size(); ++i) {
        char ch = 0;
        if (!read_safe(str_addr + i, &ch)) return false;
        (*out)[i] = ch;
        if (ch == '\0') return true;
    }
    (*out)[out->size() - 1] = '\0';
    return true;
}

std::uint64_t read_u64_export(HMODULE module, const char* name) {
    auto sym = reinterpret_cast<std::uintptr_t>(GetProcAddress(module, name));
    std::uint64_t value = 0;
    return read_safe(sym, &value) ? value : 0;
}

std::uint64_t fnv1a_slots(const std::vector<std::uintptr_t>& slots) {
    std::uint64_t hash = 0xcbf29ce484222325ULL;
    for (std::uintptr_t ptr : slots) {
        for (int b = 0; b < 8; ++b) {
            hash ^= (ptr >> (b * 8)) & 0xffU;
            hash *= 0x100000001b3ULL;
        }
    }
    return hash;
}

bool inside_jvm(std::uintptr_t ptr) {
    return ptr >= metrics.jvm_base && ptr < metrics.jvm_base + metrics.jvm_size;
}

void resolve_jvm_bounds() {
    HMODULE jvm = GetModuleHandleA("jvm.dll");
    if (jvm == nullptr) return;
    auto base = reinterpret_cast<std::uintptr_t>(jvm);
    IMAGE_DOS_HEADER dos{};
    if (!read_safe(base, &dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) return;
    IMAGE_NT_HEADERS64 nt{};
    if (!read_safe(base + static_cast<std::uintptr_t>(dos.e_lfanew), &nt)
            || nt.Signature != IMAGE_NT_SIGNATURE) {
        return;
    }
    metrics.jvm_base = base;
    metrics.jvm_size = nt.OptionalHeader.SizeOfImage;
}

void resolve_vm_structs(HMODULE jvm) {
    if (jvm == nullptr) return;
    const auto struct_base = static_cast<std::uintptr_t>(read_u64_export(jvm, "gHotSpotVMStructs"));
    const std::uint64_t stride = read_u64_export(jvm, "gHotSpotVMStructEntryArrayStride");
    const std::uint64_t off_type = read_u64_export(jvm, "gHotSpotVMStructEntryTypeNameOffset");
    const std::uint64_t off_field = read_u64_export(jvm, "gHotSpotVMStructEntryFieldNameOffset");
    const std::uint64_t off_static = read_u64_export(jvm, "gHotSpotVMStructEntryIsStaticOffset");
    const std::uint64_t off_offset = read_u64_export(jvm, "gHotSpotVMStructEntryOffsetOffset");
    const std::uint64_t off_address = read_u64_export(jvm, "gHotSpotVMStructEntryAddressOffset");
    if (struct_base == 0 || stride == 0 || stride > 256) return;

    std::uintptr_t universe_heap_static_addr = 0;
    std::int64_t ch_reserved_offset = -1;
    std::int64_t mr_start_offset = -1;
    std::int64_t mr_word_size_offset = -1;

    struct Binding {
        const char* type;
        const char* field;
        std::int64_t* target;
    } bindings[] = {
        {"oopDesc", "_mark", &metrics.oop_mark_offset},
        {"oopDesc", "_metadata._klass", &metrics.oop_klass_offset},
        {"InstanceKlass", "_methods", &metrics.klass_methods_offset},
        {"InstanceKlass", "_constants", &metrics.klass_constants_offset},
        {"InstanceKlass", "_fields", &metrics.klass_fields_offset},
        {"InstanceKlass", "_misc_flags", &metrics.klass_misc_flags_offset},
        {"InstanceKlass", "_init_state", &metrics.klass_init_state_offset},
        {"InstanceKlass", "_nonstatic_field_size", &metrics.ik_nonstatic_field_size_offset},
        {"InstanceKlass", "_nonstatic_oop_map_size", &metrics.ik_nonstatic_oop_map_size_offset},
        {"InstanceKlass", "_itable_len", &metrics.klass_itable_len_offset},
        {"Klass", "_vtable_len", &metrics.klass_vtable_len_offset},
        {"Klass", "_layout_helper", &metrics.klass_layout_helper_offset},
        {"Klass", "_access_flags", &metrics.klass_access_flags_offset},
        {"AccessFlags", "_flags", &metrics.af_flags_offset},
        {"Method", "_constMethod", &metrics.method_const_offset},
        {"Method", "_access_flags", &metrics.method_access_flags_offset},
        {"Method", "_vtable_index", &metrics.method_vtable_index_offset},
        {"Method", "_code", &metrics.method_code_offset},
        {"Method", "_i2i_entry", &metrics.method_i2i_offset},
        {"Method", "_from_compiled_entry", &metrics.method_compiled_offset},
        {"Method", "_from_interpreted_entry", &metrics.method_interpreted_offset},
        {"ConstMethod", "_constants", &metrics.const_constants_offset},
        {"ConstMethod", "_size_of_parameters", &metrics.const_params_size_offset},
        {"ConstMethod", "_code_size", &metrics.const_code_size_offset},
        {"ConstMethod", "_constMethod_size", &metrics.const_size_offset},
        {"ConstantPool", "_pool_holder", &metrics.cp_pool_holder_offset},
        {"ConstantPool", "_cache", &metrics.cp_cache_offset},
        {"ConstantPool", "_length", &metrics.cp_length_offset},
        {"ConstantPoolCache", "_length", &metrics.cpc_length_offset},
        {"ConstantPoolCacheEntry", "_indices", &metrics.cpc_entry_indices_offset},
        {"ConstantPoolCacheEntry", "_f1", &metrics.cpc_entry_f1_offset},
        {"ConstantPoolCacheEntry", "_f2", &metrics.cpc_entry_f2_offset},
        {"ConstantPoolCacheEntry", "_flags", &metrics.cpc_entry_flags_offset},
        {"JavaThread", "_osthread", &metrics.jt_osthread_offset},
        {"JavaThread", "_threadObj", &metrics.jt_thread_obj_offset},
        {"JavaThread", "_thread_state", &metrics.jt_thread_state_offset},
        {"ThreadShadow", "_pending_exception", &metrics.ts_pending_exc_offset},
        {"OSThread", "_thread_id", &metrics.os_thread_id_offset},
        {"CompiledMethod", "_verified_entry_point", &metrics.cm_verified_entry_offset},
        {"CompiledMethod", "_state", &metrics.nm_state_offset},
        {"nmethod", "_state", &metrics.nm_state_offset},
        {"CodeBlob", "_code_begin", &metrics.cb_code_begin_offset},
        {"CodeBlob", "_code_end", &metrics.cb_code_end_offset},
        {"CollectedHeap", "_reserved", &ch_reserved_offset},
        {"MemRegion", "_start", &mr_start_offset},
        {"MemRegion", "_word_size", &mr_word_size_offset},
    };

    std::array<char, 128> type_buf{};
    std::array<char, 128> field_buf{};
    std::uint32_t count = 0;
    for (std::uint32_t i = 0; i < 4096; ++i) {
        const std::uintptr_t entry = struct_base + i * static_cast<std::uintptr_t>(stride);
        if (!read_cstr_safe(entry + off_field, &field_buf) || field_buf[0] == '\0') break;
        if (!read_cstr_safe(entry + off_type, &type_buf)) break;
        ++count;
        std::int32_t is_static = 0;
        std::int64_t offset = -1;
        if (!read_safe(entry + off_static, &is_static)) continue;
        if (is_static != 0) {
            if (off_address != 0 && std::strcmp(type_buf.data(), "Universe") == 0
                    && std::strcmp(field_buf.data(), "_collectedHeap") == 0) {
                read_safe(entry + off_address, &universe_heap_static_addr);
            } else if (off_address != 0 && std::strcmp(type_buf.data(), "java_lang_Class") == 0
                    && std::strcmp(field_buf.data(), "_klass_offset") == 0) {
                std::int32_t koff = -1;
                if (read_safe(entry + off_address, &koff) && koff >= 0) {
                    metrics.mirror_klass_offset = koff;
                }
            }
            continue;
        }
        if (!read_safe(entry + off_offset, &offset)) continue;
        for (const auto& binding : bindings) {
            if (std::strcmp(type_buf.data(), binding.type) == 0
                    && std::strcmp(field_buf.data(), binding.field) == 0) {
                if (*binding.target < 0) {
                    *binding.target = offset;
                    if (binding.target != &ch_reserved_offset
                            && binding.target != &mr_start_offset
                            && binding.target != &mr_word_size_offset) {
                        ++metrics.resolved_fields;
                    }
                }
            }
        }
    }
    metrics.vm_struct_count = count;
    metrics.vm_structs_ready = count > 0 && metrics.resolved_fields >= 10;

    if (universe_heap_static_addr != 0 && ch_reserved_offset >= 0
            && mr_start_offset >= 0 && mr_word_size_offset >= 0) {
        std::uintptr_t heap_obj = 0;
        if (read_safe(universe_heap_static_addr, &heap_obj) && heap_obj >= 0x10000) {
            const std::uintptr_t region_addr = heap_obj + static_cast<std::uintptr_t>(ch_reserved_offset);
            std::uintptr_t start_ptr = 0;
            std::size_t words = 0;
            if (read_safe(region_addr + static_cast<std::uintptr_t>(mr_start_offset), &start_ptr)
                    && read_safe(region_addr + static_cast<std::uintptr_t>(mr_word_size_offset), &words)
                    && start_ptr >= 0x10000 && words > 0 && words < (1ULL << 40)) {
                metrics.heap_start = static_cast<std::uint64_t>(start_ptr);
                metrics.heap_end = static_cast<std::uint64_t>(start_ptr) + static_cast<std::uint64_t>(words) * sizeof(void*);
            }
        }
    }

    const auto type_base = static_cast<std::uintptr_t>(read_u64_export(jvm, "gHotSpotVMTypes"));
    const std::uint64_t type_stride = read_u64_export(jvm, "gHotSpotVMTypeEntryArrayStride");
    const std::uint64_t toff_name = read_u64_export(jvm, "gHotSpotVMTypeEntryTypeNameOffset");
    const std::uint64_t toff_size = read_u64_export(jvm, "gHotSpotVMTypeEntrySizeOffset");
    if (type_base != 0 && type_stride > 0 && type_stride <= 256) {
        std::array<char, 128> tname{};
        for (std::uint32_t i = 0; i < 4096; ++i) {
            const std::uintptr_t entry = type_base + i * static_cast<std::uintptr_t>(type_stride);
            if (!read_cstr_safe(entry + toff_name, &tname) || tname[0] == '\0') break;
            std::uint64_t sz = 0;
            if (!read_safe(entry + toff_size, &sz) || sz == 0 || sz >= 4096) continue;
            if (std::strcmp(tname.data(), "InstanceKlass") == 0 && sz >= 256) {
                metrics.instance_klass_size = (sz + sizeof(void*) - 1) & ~(sizeof(void*) - 1);
            } else if (std::strcmp(tname.data(), "ConstMethod") == 0) {
                metrics.const_method_size = (sz + sizeof(void*) - 1) & ~(sizeof(void*) - 1);
            } else if (std::strcmp(tname.data(), "ConstantPoolCache") == 0) {
                metrics.cp_cache_size = (sz + sizeof(void*) - 1) & ~(sizeof(void*) - 1);
            } else if (std::strcmp(tname.data(), "ConstantPoolCacheEntry") == 0) {
                metrics.cp_cache_entry_size = sz;
            }
        }
    }
}

void record_prologue(std::uintptr_t fn_addr) {
    if (!inside_jvm(fn_addr) || !is_readable_range(fn_addr, 16)) return;
    for (const auto& existing : baseline_prologues) {
        if (existing.address == fn_addr) return;
    }
    PrologueBaseline entry{};
    entry.address = fn_addr;
    std::memcpy(entry.bytes.data(), reinterpret_cast<const void*>(fn_addr), entry.bytes.size());
    baseline_prologues.push_back(entry);

    // Also snapshot direct rel32 JMP thunk target inside jvm.dll if present.
    if (entry.bytes[0] == 0xE9) {
        std::int32_t rel = 0;
        std::memcpy(&rel, entry.bytes.data() + 1, sizeof(rel));
        const std::uintptr_t target = static_cast<std::uintptr_t>(
                static_cast<std::intptr_t>(fn_addr) + 5 + rel);
        if (inside_jvm(target) && is_readable_range(target, 16)) {
            for (const auto& existing : baseline_prologues) {
                if (existing.address == target) return;
            }
            PrologueBaseline resolved{};
            resolved.address = target;
            std::memcpy(resolved.bytes.data(), reinterpret_cast<const void*>(target), resolved.bytes.size());
            baseline_prologues.push_back(resolved);
        }
    }
}

void snapshot_dispatch_tables(JavaVM* vm, jvmtiEnv* primary_env, JNIEnv* jni) {
    if (primary_env == nullptr || jni == nullptr || metrics.jvm_base == 0) return;
    constexpr std::size_t jvmti_slots = sizeof(jvmtiInterface_1_) / sizeof(void*);
    constexpr std::size_t jni_slots = sizeof(JNINativeInterface_) / sizeof(void*);

    const auto* jvmti_tbl = reinterpret_cast<const void* const*>(primary_env->functions);
    const auto* jni_tbl = reinterpret_cast<const void* const*>(jni->functions);
    if (!is_readable_range(reinterpret_cast<std::uintptr_t>(jvmti_tbl), jvmti_slots * sizeof(void*))
            || !is_readable_range(reinterpret_cast<std::uintptr_t>(jni_tbl), jni_slots * sizeof(void*))) {
        return;
    }

    tracked_primary_env = primary_env;
    baseline_jvmti_table = jvmti_tbl;
    baseline_jni_table = jni_tbl;
    baseline_jvmti_slots.resize(jvmti_slots);
    baseline_jni_slots.resize(jni_slots);
    for (std::size_t i = 0; i < jvmti_slots; ++i) {
        baseline_jvmti_slots[i] = reinterpret_cast<std::uintptr_t>(jvmti_tbl[i]);
    }
    for (std::size_t i = 0; i < jni_slots; ++i) {
        baseline_jni_slots[i] = reinterpret_cast<std::uintptr_t>(jni_tbl[i]);
    }
    metrics.jvmti_table_hash = fnv1a_slots(baseline_jvmti_slots);
    metrics.jni_table_hash = fnv1a_slots(baseline_jni_slots);

    // Snapshot prologue bytes of critical JVMTI / JNI / JavaVM functions in jvm.dll.
    const auto* jvmti_fns = primary_env->functions;
    const void* critical_jvmti[] = {
        reinterpret_cast<const void*>(jvmti_fns->SetTag),
        reinterpret_cast<const void*>(jvmti_fns->GetTag),
        reinterpret_cast<const void*>(jvmti_fns->FollowReferences),
        reinterpret_cast<const void*>(jvmti_fns->GetObjectsWithTags),
        reinterpret_cast<const void*>(jvmti_fns->RetransformClasses),
        reinterpret_cast<const void*>(jvmti_fns->RedefineClasses),
        reinterpret_cast<const void*>(jvmti_fns->GetLoadedClasses),
        reinterpret_cast<const void*>(jvmti_fns->GetClassSignature),
        reinterpret_cast<const void*>(jvmti_fns->GetClassMethods),
        reinterpret_cast<const void*>(jvmti_fns->GetClassFields),
        reinterpret_cast<const void*>(jvmti_fns->GetClassLoader),
        reinterpret_cast<const void*>(jvmti_fns->GetBytecodes),
        reinterpret_cast<const void*>(jvmti_fns->SetEventCallbacks),
        reinterpret_cast<const void*>(jvmti_fns->SetEventNotificationMode),
        reinterpret_cast<const void*>(jvmti_fns->AddCapabilities),
        reinterpret_cast<const void*>(jvmti_fns->DisposeEnvironment),
    };
    for (const void* fn : critical_jvmti) {
        record_prologue(reinterpret_cast<std::uintptr_t>(fn));
    }

    const auto* jni_fns = jni->functions;
    const void* critical_jni[] = {
        reinterpret_cast<const void*>(jni_fns->FindClass),
        reinterpret_cast<const void*>(jni_fns->DefineClass),
        reinterpret_cast<const void*>(jni_fns->GetMethodID),
        reinterpret_cast<const void*>(jni_fns->GetStaticMethodID),
        reinterpret_cast<const void*>(jni_fns->GetFieldID),
        reinterpret_cast<const void*>(jni_fns->SetObjectField),
        reinterpret_cast<const void*>(jni_fns->SetStaticObjectField),
        reinterpret_cast<const void*>(jni_fns->RegisterNatives),
    };
    for (const void* fn : critical_jni) {
        record_prologue(reinterpret_cast<std::uintptr_t>(fn));
    }

    if (vm != nullptr && vm->functions != nullptr) {
        constexpr std::size_t vm_slots = sizeof(JNIInvokeInterface_) / sizeof(void*);
        const auto* vm_tbl = reinterpret_cast<const void* const*>(vm->functions);
        if (is_readable_range(reinterpret_cast<std::uintptr_t>(vm_tbl), vm_slots * sizeof(void*))) {
            baseline_vm_table = vm_tbl;
            baseline_vm_slots.resize(vm_slots);
            for (std::size_t i = 0; i < vm_slots; ++i) {
                baseline_vm_slots[i] = reinterpret_cast<std::uintptr_t>(vm_tbl[i]);
            }
            record_prologue(reinterpret_cast<std::uintptr_t>(vm->functions->GetEnv));
        }
    }

    // Snapshot pointer-aligned slots in jvm.dll writable sections (.data) that currently target jvm.dll executable code.
    baseline_jvm_data_ptrs.clear();
    baseline_jvm_data_spans.clear();
    if (metrics.jvm_base != 0) {
        IMAGE_DOS_HEADER dos{};
        IMAGE_NT_HEADERS64 nt{};
        if (read_safe(metrics.jvm_base, &dos) && dos.e_magic == IMAGE_DOS_SIGNATURE
                && dos.e_lfanew >= 0 && dos.e_lfanew < 0x1000
                && read_safe(metrics.jvm_base + static_cast<std::uintptr_t>(dos.e_lfanew), &nt)
                && nt.Signature == IMAGE_NT_SIGNATURE) {
            const WORD num_sec = std::min<WORD>(nt.FileHeader.NumberOfSections, 32);
            const std::uintptr_t sec_hdr_addr = metrics.jvm_base
                    + static_cast<std::uintptr_t>(dos.e_lfanew)
                    + offsetof(IMAGE_NT_HEADERS64, OptionalHeader)
                    + nt.FileHeader.SizeOfOptionalHeader;
            struct ExecSpan {
                std::uintptr_t start;
                std::uintptr_t end;
            };
            std::vector<ExecSpan> jvm_exec_spans;
            std::vector<ExecSpan> jvm_data_spans;
            for (WORD i = 0; i < num_sec; ++i) {
                IMAGE_SECTION_HEADER sec{};
                if (!read_safe(sec_hdr_addr + i * sizeof(IMAGE_SECTION_HEADER), &sec)) break;
                const std::uintptr_t s_start = metrics.jvm_base + sec.VirtualAddress;
                const std::uintptr_t s_size = sec.Misc.VirtualSize;
                if (s_size == 0 || s_start + s_size > metrics.jvm_base + metrics.jvm_size) continue;
                if ((sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
                    jvm_exec_spans.push_back({s_start, s_start + s_size});
                } else if ((sec.Characteristics & IMAGE_SCN_MEM_READ) != 0
                        && (sec.Characteristics & IMAGE_SCN_MEM_WRITE) != 0
                        && (sec.Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0) {
                    char sec_name[9]{};
                    std::memcpy(sec_name, sec.Name, 8);
                    if (std::strcmp(sec_name, ".rsrc") != 0
                            && std::strcmp(sec_name, ".reloc") != 0
                            && std::strcmp(sec_name, ".pdata") != 0) {
                        jvm_data_spans.push_back({s_start, s_start + s_size});
                    }
                }
            }
            auto in_jvm_exec = [&](std::uintptr_t p) {
                for (const auto& sp : jvm_exec_spans) {
                    if (p >= sp.start && p < sp.end) return true;
                }
                return false;
            };
            const auto jvmti_lo = reinterpret_cast<std::uintptr_t>(baseline_jvmti_table);
            const auto jvmti_hi = jvmti_lo + baseline_jvmti_slots.size() * sizeof(void*);
            const auto jni_lo = reinterpret_cast<std::uintptr_t>(baseline_jni_table);
            const auto jni_hi = jni_lo + baseline_jni_slots.size() * sizeof(void*);
            const auto vm_lo = reinterpret_cast<std::uintptr_t>(baseline_vm_table);
            const auto vm_hi = vm_lo + baseline_vm_slots.size() * sizeof(void*);
            for (const auto& ds : jvm_data_spans) {
                const std::uintptr_t end = (ds.end - ds.start > (16ULL * 1024 * 1024))
                        ? (ds.start + 16ULL * 1024 * 1024) : ds.end;
                if (is_readable_range(ds.start, end - ds.start)) {
                    baseline_jvm_data_spans.push_back({ds.start, end});
                }
                for (std::uintptr_t slot = ds.start; slot + sizeof(void*) <= end; slot += sizeof(void*)) {
                    if ((slot >= jvmti_lo && slot < jvmti_hi)
                            || (slot >= jni_lo && slot < jni_hi)
                            || (slot >= vm_lo && slot < vm_hi)) {
                        continue;
                    }
                    std::uintptr_t val = 0;
                    if (!read_safe(slot, &val)) continue;
                    if (in_jvm_exec(val)) {
                        baseline_jvm_data_ptrs.push_back({slot, val});
                    }
                }
            }
        }
    }

    metrics.inline_probes = static_cast<std::uint32_t>(baseline_prologues.size());
    metrics.dispatch_ready = true;
    init_shadow_jvmti_table();
}

template <typename T>
bool read_safe(std::uintptr_t address, T* out);

void probe_env_bit(jvmtiEnv* env, std::int32_t* out_off, std::uint64_t* out_mask,
        bool use_cap, bool retransform, bool redefine) {
    constexpr std::int32_t probe_bytes = 256;
    const auto addr = reinterpret_cast<std::uintptr_t>(env);
    if (!is_readable_range(addr, probe_bytes)) return;
    std::array<std::uint64_t, probe_bytes / 8> before{};
    std::array<std::uint64_t, probe_bytes / 8> after{};
    std::memcpy(before.data(), reinterpret_cast<const void*>(addr), probe_bytes);
    jvmtiCapabilities cap{};
    if (retransform) cap.can_retransform_classes = 1;
    if (redefine) cap.can_redefine_classes = 1;
    const jvmtiError err = use_cap
            ? env->AddCapabilities(&cap)
            : env->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    if (err != JVMTI_ERROR_NONE) return;
    std::memcpy(after.data(), reinterpret_cast<const void*>(addr), probe_bytes);
    if (use_cap) {
        env->RelinquishCapabilities(&cap);
    } else {
        env->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    }
    std::int32_t matched_off = -1;
    std::uint64_t matched_mask = 0;
    for (std::size_t idx = 0; idx < before.size(); ++idx) {
        const std::uint64_t diff = before[idx] ^ after[idx];
        const std::uint64_t set_bits = after[idx] & diff;
        if (diff != 0 && set_bits == diff && (diff & (diff - 1)) == 0) {
            matched_off = static_cast<std::int32_t>(idx * 8);
            matched_mask = diff;
            break;
        }
    }
    if (matched_off >= 0 && matched_mask != 0) {
        *out_off = matched_off;
        *out_mask = matched_mask;
    }
}

bool valid_env_ptr(jvmtiEnv* candidate) {
    if (candidate == nullptr || baseline_jvmti_table == nullptr) return false;
    const auto addr = reinterpret_cast<std::uintptr_t>(candidate);
    if (addr < 0x10000 || !is_readable_range(addr, sizeof(void*))) return false;
    std::uintptr_t fn_tbl = 0;
    return read_safe(addr, &fn_tbl)
            && (fn_tbl == reinterpret_cast<std::uintptr_t>(baseline_jvmti_table)
                    || is_shadow_jvmti_table_ptr(fn_tbl));
}

std::uintptr_t discover_env_head_slot(jvmtiEnv* primary_env, jvmtiEnv* probe_a, jvmtiEnv* probe_b) {
    if (metrics.jvm_base == 0 || metrics.env_next_offset < 0 || baseline_jvmti_table == nullptr) return 0;
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    if (!read_safe(metrics.jvm_base, &dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const auto nt_addr = metrics.jvm_base + static_cast<std::uintptr_t>(dos.e_lfanew);
    if (!read_safe(nt_addr, &nt) || nt.Signature != IMAGE_NT_SIGNATURE) return 0;
    const std::uintptr_t sec_base = nt_addr + offsetof(IMAGE_NT_HEADERS64, OptionalHeader)
            + nt.FileHeader.SizeOfOptionalHeader;
    std::uintptr_t best_slot = 0;
    std::uint32_t best_len = 0;
    for (WORD s = 0; s < nt.FileHeader.NumberOfSections; ++s) {
        IMAGE_SECTION_HEADER sec{};
        if (!read_safe(sec_base + static_cast<std::uintptr_t>(s) * sizeof(sec), &sec)) break;
        const DWORD rw_mask = IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
        if ((sec.Characteristics & rw_mask) != rw_mask || (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
            continue;
        }
        const std::size_t vsize = sec.Misc.VirtualSize != 0 ? sec.Misc.VirtualSize : sec.SizeOfRawData;
        if (vsize < sizeof(void*) || vsize > (16ULL << 20)) continue;
        const std::uintptr_t start = metrics.jvm_base + sec.VirtualAddress;
        const std::uintptr_t end = start + (vsize & ~(sizeof(void*) - 1));
        for (std::uintptr_t region = start; region < end; ) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(region), &mbi, sizeof(mbi)) == 0 || mbi.RegionSize == 0) {
                break;
            }
            const auto mbi_end = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
            const std::uintptr_t chunk_end = std::min(end, mbi_end) & ~(sizeof(void*) - 1);
            const DWORD p = mbi.Protect & 0xff;
            const bool rw = mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0
                    && (p == PAGE_READWRITE || p == PAGE_WRITECOPY);
            if (rw && region < chunk_end) {
                for (std::uintptr_t slot = region; slot + sizeof(void*) <= chunk_end; slot += sizeof(void*)) {
                    std::uintptr_t raw = 0;
                    std::memcpy(&raw, reinterpret_cast<const void*>(slot), sizeof(raw));
                    if (raw < 0x10000 || inside_jvm(raw)) continue;
                    auto* cur = reinterpret_cast<jvmtiEnv*>(raw + static_cast<std::uintptr_t>(metrics.env_external_offset));
                    if (!valid_env_ptr(cur)) continue;
                    std::vector<jvmtiEnv*> seen;
                    bool saw_primary = false;
                    bool saw_a = false;
                    bool saw_b = false;
                    for (int step = 0; step < 64 && valid_env_ptr(cur); ++step) {
                        if (std::find(seen.begin(), seen.end(), cur) != seen.end()) break;
                        seen.push_back(cur);
                        if (cur == primary_env) saw_primary = true;
                        if (cur == probe_a) saw_a = true;
                        if (cur == probe_b) saw_b = true;
                        std::uintptr_t next_raw = 0;
                        const auto nf = static_cast<std::uintptr_t>(
                                static_cast<std::intptr_t>(reinterpret_cast<std::uintptr_t>(cur)) + metrics.env_next_offset);
                        if (!read_safe(nf, &next_raw) || next_raw == 0) break;
                        cur = reinterpret_cast<jvmtiEnv*>(next_raw + static_cast<std::uintptr_t>(metrics.env_external_offset));
                    }
                    if (saw_primary && saw_a && saw_b && seen.size() > best_len) {
                        best_len = static_cast<std::uint32_t>(seen.size());
                        best_slot = slot;
                    }
                }
            }
            region = mbi_end > region ? mbi_end : region + 4096;
        }
    }
    return best_slot;
}

void probe_env_layout(JavaVM* vm, jvmtiEnv* primary_env) {
    if (vm == nullptr) return;
    jvmtiEnv* probe_a = nullptr;
    jvmtiEnv* probe_b = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&probe_a), JVMTI_VERSION_1_2) != JNI_OK || probe_a == nullptr) {
        return;
    }
    if (vm->GetEnv(reinterpret_cast<void**>(&probe_b), JVMTI_VERSION_1_2) != JNI_OK || probe_b == nullptr) {
        probe_a->DisposeEnvironment();
        return;
    }

    const auto addr_a = reinterpret_cast<std::uintptr_t>(probe_a);
    const auto addr_b = reinterpret_cast<std::uintptr_t>(probe_b);
    for (std::int32_t ext_off : {0, 8, 16}) {
        for (std::int32_t off = -32; off <= 192; off += 8) {
            std::uintptr_t ptr_ab = 0;
            if (read_safe(static_cast<std::uintptr_t>(static_cast<std::intptr_t>(addr_a) + off), &ptr_ab)
                    && ptr_ab + static_cast<std::uintptr_t>(ext_off) == addr_b) {
                metrics.env_next_offset = off;
                metrics.env_external_offset = ext_off;
                break;
            }
            std::uintptr_t ptr_ba = 0;
            if (read_safe(static_cast<std::uintptr_t>(static_cast<std::intptr_t>(addr_b) + off), &ptr_ba)
                    && ptr_ba + static_cast<std::uintptr_t>(ext_off) == addr_a) {
                metrics.env_next_offset = off;
                metrics.env_external_offset = ext_off;
                break;
            }
        }
        if (metrics.env_next_offset >= 0) break;
    }

    probe_env_bit(probe_a, &metrics.env_cflh_offset, &metrics.env_cflh_mask, false, false, false);
    probe_env_bit(probe_a, &metrics.env_retx_offset, &metrics.env_retx_mask, true, true, false);
    probe_env_bit(probe_a, &metrics.env_redef_offset, &metrics.env_redef_mask, true, false, true);
    env_head_slot = discover_env_head_slot(primary_env, probe_a, probe_b);

    probe_b->DisposeEnvironment();
    probe_a->DisposeEnvironment();
    metrics.env_chain_ready = metrics.env_next_offset >= 0;
}

bool is_owned_env(jvmtiEnv* candidate, jvmtiEnv* primary_env, jvmtiEnv* weaver_env,
        jvmtiEnv* tag_env, jvmtiEnv* late_env) {
    return candidate == primary_env || candidate == weaver_env
            || candidate == tag_env || candidate == late_env
            || (candidate != nullptr && candidate == extra_owned_env.load(std::memory_order_acquire))
            || (candidate != nullptr && candidate == tracked_weaver_env.load(std::memory_order_acquire))
            || (candidate != nullptr && candidate == tracked_tag_env.load(std::memory_order_acquire))
            || (candidate != nullptr && candidate == tracked_late_env.load(std::memory_order_acquire));
}

bool has_env_bit(std::uintptr_t env_addr, std::int32_t off, std::uint64_t mask) {
    if (off < 0 || mask == 0) return false;
    const auto word_addr = static_cast<std::uintptr_t>(static_cast<std::intptr_t>(env_addr) + off);
    std::uint64_t bits = 0;
    return read_safe(word_addr, &bits) && (bits & mask) != 0;
}

bool set_env_bit_locked(std::uintptr_t env_addr, std::int32_t off, std::uint64_t mask) {
    if (off < 0 || mask == 0) return false;
    const auto word_addr = static_cast<std::uintptr_t>(static_cast<std::intptr_t>(env_addr) + off);
    std::uint64_t bits = 0;
    if (!read_safe(word_addr, &bits)) return false;
    if ((bits & mask) != 0) return true;
    if ((word_addr & (sizeof(std::uint64_t) - 1U)) == 0 && is_writable_range(word_addr, sizeof(std::uint64_t))) {
        InterlockedOr64(reinterpret_cast<LONGLONG volatile*>(word_addr), static_cast<LONGLONG>(mask));
        return true;
    }
    const std::uint64_t updated = bits | mask;
    return write_mem_safe(word_addr, &updated, sizeof(updated));
}

void ensure_owned_envs_integrity_locked(jvmtiEnv* primary_env, jvmtiEnv* weaver_env,
        jvmtiEnv* tag_env, jvmtiEnv* late_env, bool allow_heal) {
    if (!metrics.dispatch_ready || baseline_jvmti_table == nullptr) return;
    std::vector<jvmtiEnv*> owned;
    auto push_env = [&](jvmtiEnv* env) {
        if (env == nullptr) return;
        if (std::find(owned.begin(), owned.end(), env) == owned.end()) {
            owned.push_back(env);
        }
    };
    push_env(primary_env);
    push_env(tracked_primary_env);
    push_env(weaver_env);
    push_env(tracked_weaver_env.load(std::memory_order_acquire));
    push_env(tag_env);
    push_env(tracked_tag_env.load(std::memory_order_acquire));
    push_env(late_env);
    push_env(tracked_late_env.load(std::memory_order_acquire));
    push_env(extra_owned_env.load(std::memory_order_acquire));

    const bool heal_bits = allow_heal && owned_env_healing_active.load(std::memory_order_acquire);
    for (jvmtiEnv* env : owned) {
        const auto addr = reinterpret_cast<std::uintptr_t>(env);
        if (addr < 0x10000 || !is_readable_range(addr, sizeof(void*))) continue;

        std::uintptr_t fn_tbl = 0;
        if (read_safe(addr, &fn_tbl)
                && fn_tbl != reinterpret_cast<std::uintptr_t>(baseline_jvmti_table)) {
            ++metrics.jvmti_tamper_count;
            if (allow_heal && is_writable_range(addr, sizeof(void*))) {
                InterlockedExchangePointer(
                        reinterpret_cast<PVOID volatile*>(env),
                        const_cast<void*>(reinterpret_cast<const void*>(baseline_jvmti_table)));
                if (reinterpret_cast<const void* const*>(env->functions) == baseline_jvmti_table) {
                    ++metrics.owned_env_heals;
                }
            }
        }

        if (!metrics.env_chain_ready) continue;
        OwnedEnvExpectation* exp = nullptr;
        for (auto& slot : owned_env_expectations) {
            if (slot.env == env) {
                exp = &slot;
                break;
            }
        }
        if (exp == nullptr && owned_env_expectations.size() < 16) {
            owned_env_expectations.push_back({env, false, false, false});
            exp = &owned_env_expectations.back();
        }
        if (exp == nullptr) continue;

        const bool has_cflh = has_env_bit(addr, metrics.env_cflh_offset, metrics.env_cflh_mask);
        const bool has_retx = has_env_bit(addr, metrics.env_retx_offset, metrics.env_retx_mask);
        const bool has_redef = has_env_bit(addr, metrics.env_redef_offset, metrics.env_redef_mask);
        exp->expect_cflh = exp->expect_cflh || has_cflh;
        exp->expect_retx = exp->expect_retx || has_retx;
        exp->expect_redef = exp->expect_redef || has_redef;

        if (!heal_bits) continue;
        if (exp->expect_cflh && !has_cflh
                && set_env_bit_locked(addr, metrics.env_cflh_offset, metrics.env_cflh_mask)) {
            ++metrics.owned_env_heals;
            ++metrics.jvmti_tamper_count;
        }
        if (exp->expect_retx && !has_retx
                && set_env_bit_locked(addr, metrics.env_retx_offset, metrics.env_retx_mask)) {
            ++metrics.owned_env_heals;
            ++metrics.jvmti_tamper_count;
        }
        if (exp->expect_redef && !has_redef
                && set_env_bit_locked(addr, metrics.env_redef_offset, metrics.env_redef_mask)) {
            ++metrics.owned_env_heals;
            ++metrics.jvmti_tamper_count;
        }
    }
}

jvmtiEnv* resolve_head_env(jvmtiEnv* fallback) {
    if (env_head_slot != 0) {
        std::uintptr_t raw = 0;
        if (read_safe(env_head_slot, &raw) && raw >= 0x10000) {
            auto* head = reinterpret_cast<jvmtiEnv*>(raw + static_cast<std::uintptr_t>(metrics.env_external_offset));
            if (valid_env_ptr(head)) return head;
        }
    }
    return fallback;
}

std::uint32_t walk_env_chain(jvmtiEnv* start, jvmtiEnv* primary_env, jvmtiEnv* weaver_env,
        jvmtiEnv* tag_env, jvmtiEnv* late_env, bool mute_foreign,
        std::uint32_t* muted_out, std::uint32_t* stripped_out, std::uint32_t* foreign_out = nullptr,
        std::uint32_t* shadowed_out = nullptr) {
    if (start == nullptr || metrics.env_next_offset < 0) return 0;
    std::vector<jvmtiEnv*> seen;
    jvmtiEnv* cursor = start;
    std::uint32_t count = 0;
    for (int step = 0; step < 64 && cursor != nullptr; ++step) {
        if (std::find(seen.begin(), seen.end(), cursor) != seen.end()) break;
        const auto cur_addr = reinterpret_cast<std::uintptr_t>(cursor);
        if (!is_readable_range(cur_addr, sizeof(void*))) break;
        std::uintptr_t fn_tbl = 0;
        if (!read_safe(cur_addr, &fn_tbl) || (!inside_jvm(fn_tbl) && !is_shadow_jvmti_table_ptr(fn_tbl))) break;
        seen.push_back(cursor);
        ++count;

        const bool is_foreign = !is_owned_env(cursor, primary_env, weaver_env, tag_env, late_env);
        if (is_foreign && foreign_out != nullptr) ++(*foreign_out);

        if (mute_foreign && is_foreign && baseline_jvmti_iface != nullptr) {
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
            if (has_env_bit(cur_addr, metrics.env_cflh_offset, metrics.env_cflh_mask)) {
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
                    && is_writable_range(cur_addr, sizeof(void*))) {
                InterlockedExchangePointer(
                        reinterpret_cast<PVOID volatile*>(cursor),
                        reinterpret_cast<PVOID>(shadow_jvmti_table_ptr));
                if (shadowed_out != nullptr) ++(*shadowed_out);
            }
        }

        std::uintptr_t next_raw = 0;
        const auto next_field = static_cast<std::uintptr_t>(
                static_cast<std::intptr_t>(cur_addr) + metrics.env_next_offset);
        if (!read_safe(next_field, &next_raw) || next_raw == 0) break;
        cursor = reinterpret_cast<jvmtiEnv*>(next_raw + static_cast<std::uintptr_t>(metrics.env_external_offset));
    }
    return count;
}

std::uintptr_t env_to_internal(jvmtiEnv* env) {
    if (env == nullptr) return 0;
    return static_cast<std::uintptr_t>(
            static_cast<std::intptr_t>(reinterpret_cast<std::uintptr_t>(env))
            - static_cast<std::intptr_t>(metrics.env_external_offset));
}

jvmtiEnv* internal_to_env(std::uintptr_t raw) {
    if (raw < 0x10000) return nullptr;
    return reinterpret_cast<jvmtiEnv*>(
            static_cast<std::uintptr_t>(
                    static_cast<std::intptr_t>(raw)
                    + static_cast<std::intptr_t>(metrics.env_external_offset)));
}

std::uintptr_t env_next_field_addr(jvmtiEnv* env) {
    return static_cast<std::uintptr_t>(
            static_cast<std::intptr_t>(reinterpret_cast<std::uintptr_t>(env))
            + static_cast<std::intptr_t>(metrics.env_next_offset));
}

bool write_env_link(std::uintptr_t slot_addr, std::uintptr_t internal_ptr) {
    if ((slot_addr & (sizeof(void*) - 1U)) == 0 && is_writable_range(slot_addr, sizeof(void*))) {
        InterlockedExchangePointer(
                reinterpret_cast<PVOID volatile*>(slot_addr),
                reinterpret_cast<PVOID>(internal_ptr));
        return true;
    }
    return write_mem_safe(slot_addr, &internal_ptr, sizeof(internal_ptr));
}

std::uint32_t repair_env_chain_locked(jvmtiEnv* primary_env, jvmtiEnv* weaver_env,
        jvmtiEnv* tag_env, jvmtiEnv* late_env) {
    if (!metrics.env_chain_ready || env_head_slot == 0 || metrics.env_next_offset < 0) return 0;

    std::vector<jvmtiEnv*> owned;
    auto push_owned = [&](jvmtiEnv* candidate) {
        if (candidate == nullptr || !valid_env_ptr(candidate)) return;
        if (!is_readable_range(env_next_field_addr(candidate), sizeof(std::uintptr_t))) return;
        if (std::find(owned.begin(), owned.end(), candidate) == owned.end()) {
            owned.push_back(candidate);
        }
    };
    push_owned(primary_env);
    push_owned(tracked_primary_env);
    push_owned(weaver_env);
    push_owned(tag_env);
    push_owned(late_env);
    push_owned(extra_owned_env.load(std::memory_order_acquire));
    if (owned.empty()) return 0;

    std::uint32_t repairs = 0;
    std::uintptr_t head_raw = 0;
    const bool head_readable = read_safe(env_head_slot, &head_raw);
    jvmtiEnv* head = head_readable ? internal_to_env(head_raw) : nullptr;
    if (!head_readable || !valid_env_ptr(head)) {
        jvmtiEnv* seed = owned.front();
        std::uintptr_t seed_next_raw = 0;
        if (read_safe(env_next_field_addr(seed), &seed_next_raw) && seed_next_raw != 0) {
            jvmtiEnv* seed_next = internal_to_env(seed_next_raw);
            if (!valid_env_ptr(seed_next) || seed_next == seed) {
                write_env_link(env_next_field_addr(seed), 0);
            }
        }
        if (write_env_link(env_head_slot, env_to_internal(seed))) {
            head = seed;
            ++repairs;
        } else {
            return repairs;
        }
    }

    std::vector<jvmtiEnv*> visited;
    jvmtiEnv* tail = nullptr;
    jvmtiEnv* cursor = head;
    for (int step = 0; step < 64 && cursor != nullptr; ++step) {
        if (!valid_env_ptr(cursor)) break;
        if (std::find(visited.begin(), visited.end(), cursor) != visited.end()) break;
        visited.push_back(cursor);
        tail = cursor;

        std::uintptr_t next_raw = 0;
        const std::uintptr_t next_addr = env_next_field_addr(cursor);
        if (!read_safe(next_addr, &next_raw) || next_raw == 0) break;
        jvmtiEnv* next_env = internal_to_env(next_raw);
        if (!valid_env_ptr(next_env)
                || std::find(visited.begin(), visited.end(), next_env) != visited.end()) {
            // Break corrupted or cyclic _next links cleanly before appending missing owned envs.
            if (write_env_link(next_addr, 0)) {
                ++repairs;
            }
            break;
        }
        cursor = next_env;
    }

    if (tail == nullptr) return repairs;
    for (jvmtiEnv* env : owned) {
        if (std::find(visited.begin(), visited.end(), env) != visited.end()) continue;
        // Terminate node before linking at tail so concurrent readers never observe stale edges.
        write_env_link(env_next_field_addr(env), 0);
        if (write_env_link(env_next_field_addr(tail), env_to_internal(env))) {
            tail = env;
            visited.push_back(env);
            ++repairs;
        }
    }
    return repairs;
}

void verify_and_heal_table(const void* const* table, const std::vector<std::uintptr_t>& baseline,
        std::size_t start_idx, bool check_non_jvm, bool should_heal,
        std::uint32_t* tamper_out, std::uint32_t* unhealed_out) {
    if (table == nullptr || baseline.empty()
            || !is_readable_range(reinterpret_cast<std::uintptr_t>(table), baseline.size() * sizeof(void*))) {
        return;
    }
    for (std::size_t i = start_idx; i < baseline.size(); ++i) {
        const auto cur = reinterpret_cast<std::uintptr_t>(table[i]);
        const bool bad_target = check_non_jvm
                ? (cur != 0 && !inside_jvm(cur))
                : (inside_jvm(baseline[i]) && !inside_jvm(cur));
        if (cur == baseline[i] && !bad_target) continue;
        ++(*tamper_out);
        bool healed = false;
        if (should_heal && baseline[i] != 0) {
            noc::platform::ScopedSelfProtect auth;
            const void** writable = const_cast<const void**>(table) + i;
            DWORD old_protect = 0;
            if (VirtualProtect(writable, sizeof(void*), PAGE_READWRITE, &old_protect)) {
                *writable = reinterpret_cast<const void*>(baseline[i]);
                VirtualProtect(writable, sizeof(void*), old_protect, &old_protect);
                healed = (reinterpret_cast<std::uintptr_t>(table[i]) == baseline[i]);
            }
            if (cur >= 0x10000 && !inside_jvm(cur)) {
                noc::platform::freeze_foreign_module_threads(cur);
            }
        }
        if (!healed) ++(*unhealed_out);
    }
}

void verify_dispatch_and_prologues(jvmtiEnv* primary_env, JNIEnv* jni) {
    std::uint32_t jvmti_tamper = 0;
    std::uint32_t jni_tamper = 0;
    std::uint32_t unhealed_dispatch = 0;
    std::uint32_t inline_tamper = 0;

    if (metrics.dispatch_ready) {
        const bool should_heal = heal_inline_hooks.load(std::memory_order_acquire);
        if (primary_env != nullptr) {
            const auto* current_jvmti = reinterpret_cast<const void* const*>(primary_env->functions);
            if (current_jvmti != baseline_jvmti_table) {
                ++jvmti_tamper;
                bool restored = false;
                if (should_heal && is_readable_range(reinterpret_cast<std::uintptr_t>(baseline_jvmti_table), sizeof(void*))) {
                    *reinterpret_cast<const void* const**>(primary_env) = baseline_jvmti_table;
                    restored = (reinterpret_cast<const void* const*>(primary_env->functions) == baseline_jvmti_table);
                }
                if (!restored) ++unhealed_dispatch;
            }
        }
        verify_and_heal_table(baseline_jvmti_table, baseline_jvmti_slots, 0, true, should_heal,
                &jvmti_tamper, &unhealed_dispatch);

        if (jni != nullptr) {
            const auto* current_jni = reinterpret_cast<const void* const*>(jni->functions);
            const std::size_t table_bytes = baseline_jni_slots.size() * sizeof(void*);
            if (current_jni == nullptr
                    || (!baseline_jni_slots.empty()
                            && !is_readable_range(reinterpret_cast<std::uintptr_t>(current_jni), table_bytes))) {
                ++jni_tamper;
                bool restored = false;
                if (should_heal && is_readable_range(reinterpret_cast<std::uintptr_t>(baseline_jni_table), sizeof(void*))) {
                    *reinterpret_cast<const void* const**>(jni) = baseline_jni_table;
                    restored = (reinterpret_cast<const void* const*>(jni->functions) == baseline_jni_table);
                }
                if (!restored) ++unhealed_dispatch;
            } else if (current_jni != baseline_jni_table) {
                // Preserve per-thread JNIEnv clones (e.g. LWJGL ThreadLocalUtil reserved0..reserved3);
                // verify and heal only real JNI dispatch slots at indices 4+.
                verify_and_heal_table(current_jni, baseline_jni_slots, 4, false, should_heal,
                        &jni_tamper, &unhealed_dispatch);
            }
        }
        // Skip reserved0..reserved3 (indices 0..3); HotSpot may also bind fast array stubs in CodeCache at boot.
        verify_and_heal_table(baseline_jni_table, baseline_jni_slots, 4, false, should_heal,
                &jni_tamper, &unhealed_dispatch);
        verify_and_heal_table(baseline_vm_table, baseline_vm_slots, 0, true, should_heal,
                &jvmti_tamper, &unhealed_dispatch);

        if (shadow_table_ready.load(std::memory_order_acquire)) {
            if (shadow_jvmti_page != nullptr) {
                MEMORY_BASIC_INFORMATION mbi{};
                if (VirtualQuery(shadow_jvmti_page, &mbi, sizeof(mbi)) == sizeof(mbi)
                        && (mbi.Protect & 0xFFU) != PAGE_READONLY) {
                    set_shadow_page_protection(PAGE_READONLY);
                }
            }
            if (std::memcmp(shadow_jvmti_table_ptr, &shadow_jvmti_baseline, sizeof(jvmtiInterface_1)) != 0) {
                ++jvmti_tamper;
                if (should_heal) {
                    set_shadow_page_protection(PAGE_READWRITE);
                    std::memcpy(shadow_jvmti_table_ptr, &shadow_jvmti_baseline, sizeof(jvmtiInterface_1));
                    set_shadow_page_protection(PAGE_READONLY);
                    ++metrics.shadow_table_heals;
                } else {
                    ++unhealed_dispatch;
                }
            }
        }

        for (const auto& entry : baseline_prologues) {
            if (!is_readable_range(entry.address, entry.bytes.size())) {
                ++inline_tamper;
                continue;
            }
            if (std::memcmp(reinterpret_cast<const void*>(entry.address),
                    entry.bytes.data(), entry.bytes.size()) != 0) {
                ++inline_tamper;
                if (should_heal) {
                    noc::platform::ScopedSelfProtect auth;
                    DWORD old_protect = 0;
                    if (VirtualProtect(reinterpret_cast<LPVOID>(entry.address), entry.bytes.size(),
                            PAGE_EXECUTE_READWRITE, &old_protect)) {
                        std::memcpy(reinterpret_cast<void*>(entry.address),
                                entry.bytes.data(), entry.bytes.size());
                        FlushInstructionCache(GetCurrentProcess(),
                                reinterpret_cast<LPCVOID>(entry.address), entry.bytes.size());
                        VirtualProtect(reinterpret_cast<LPVOID>(entry.address), entry.bytes.size(),
                                old_protect, &old_protect);
                        ++metrics.inline_healed_count;
                    }
                }
            }
        }

        // Heal jvm.dll .data code pointers (such as internal redef/retransform slots) hijacked to foreign exec targets.
        const auto wg_snap = noc::platform::snapshot_metrics();
        auto is_foreign_exec = [&](std::uintptr_t ptr) -> bool {
            if (ptr < 0x10000 || inside_jvm(ptr)) return false;
            if (wg_snap.core_base != 0 && ptr >= wg_snap.core_base && ptr < wg_snap.core_base + wg_snap.core_size) {
                return false;
            }
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(ptr), &mbi, sizeof(mbi)) != sizeof(mbi)
                    || mbi.State != MEM_COMMIT) {
                return false;
            }
            const DWORD prot = mbi.Protect & 0xFFU;
            const bool exec = prot == PAGE_EXECUTE || prot == PAGE_EXECUTE_READ
                    || prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY;
            if (!exec) return false;
            return mbi.Type == MEM_IMAGE || mbi.RegionSize < (4ULL * 1024 * 1024);
        };
        std::array<std::uintptr_t, 8> frozen_bases{};
        std::size_t frozen_base_count = 0;
        std::array<bool, 8> span_ok{};
        for (std::size_t si = 0; si < baseline_jvm_data_spans.size() && si < span_ok.size(); ++si) {
            const auto& sp = baseline_jvm_data_spans[si];
            span_ok[si] = is_readable_range(sp.start, sp.end - sp.start);
        }
        auto slot_fast_readable = [&](std::uintptr_t slot) -> bool {
            for (std::size_t si = 0; si < baseline_jvm_data_spans.size() && si < span_ok.size(); ++si) {
                const auto& sp = baseline_jvm_data_spans[si];
                if (slot >= sp.start && slot + sizeof(void*) <= sp.end) {
                    return span_ok[si];
                }
            }
            return is_readable_range(slot, sizeof(void*));
        };
        for (const auto& entry : baseline_jvm_data_ptrs) {
            if (!slot_fast_readable(entry.slot)) continue;
            std::uintptr_t cur = 0;
            std::memcpy(&cur, reinterpret_cast<const void*>(entry.slot), sizeof(cur));
            if (cur == entry.expected) continue;
            if (!is_foreign_exec(cur)) continue;
            ++jvmti_tamper;
            if (should_heal) {
                noc::platform::ScopedSelfProtect auth;
                DWORD old_protect = 0;
                if (VirtualProtect(reinterpret_cast<LPVOID>(entry.slot), sizeof(void*), PAGE_READWRITE, &old_protect)) {
                    *reinterpret_cast<std::uintptr_t*>(entry.slot) = entry.expected;
                    VirtualProtect(reinterpret_cast<LPVOID>(entry.slot), sizeof(void*), old_protect, &old_protect);
                    ++metrics.inline_healed_count;
                } else {
                    ++unhealed_dispatch;
                }
                MEMORY_BASIC_INFORMATION target_mbi{};
                if (VirtualQuery(reinterpret_cast<LPCVOID>(cur), &target_mbi, sizeof(target_mbi)) == sizeof(target_mbi)) {
                    const auto ab = reinterpret_cast<std::uintptr_t>(target_mbi.AllocationBase);
                    bool seen = false;
                    for (std::size_t i = 0; i < frozen_base_count; ++i) {
                        if (frozen_bases[i] == ab) { seen = true; break; }
                    }
                    if (!seen && frozen_base_count < frozen_bases.size()) {
                        frozen_bases[frozen_base_count++] = ab;
                        const auto fz = noc::platform::freeze_foreign_module_threads(cur);
                        std::fprintf(stderr, "NocDiag: data_heal slot=%p cur=%p exp=%p frozen=%u\n",
                                reinterpret_cast<void*>(entry.slot), reinterpret_cast<void*>(cur),
                                reinterpret_cast<void*>(entry.expected), fz);
                    }
                }
            }
        }
    }

    metrics.jvmti_tamper_count += jvmti_tamper;
    metrics.jni_tamper_count += jni_tamper;
    metrics.dispatch_intact = (unhealed_dispatch == 0);
    metrics.inline_tamper_count += inline_tamper;
    metrics.inline_intact = (inline_tamper == 0);
}

std::atomic<int> klass_probe_state{0}; // 0=untested, 1=verified, -1=unsupported

bool is_writable_range(std::uintptr_t address, std::size_t size) {
    return check_committed_range_cached(address, size, true);
}

std::uint32_t read_raw_compressed_klass(jobject obj) {
    if (obj == nullptr || metrics.oop_klass_offset < 0) return 0;
    std::uintptr_t oop = 0;
    if (!read_safe(reinterpret_cast<std::uintptr_t>(obj), &oop) || oop < 0x10000) return 0;
    const auto klass_field = static_cast<std::uintptr_t>(static_cast<std::intptr_t>(oop) + metrics.oop_klass_offset);
    if (!is_writable_range(klass_field, sizeof(std::uint32_t))) return 0;
    std::uint32_t word = 0;
    std::memcpy(&word, reinterpret_cast<const void*>(klass_field), sizeof(word));
    return word;
}

bool ensure_klass_probe(JNIEnv* jni) {
    const int cur = klass_probe_state.load(std::memory_order_acquire);
    if (cur != 0) return cur > 0;
    if (jni == nullptr || metrics.oop_klass_offset < 0 || metrics.oop_klass_offset >= 16) {
        klass_probe_state.store(-1, std::memory_order_release);
        return false;
    }
    if (jni->PushLocalFrame(8) != JNI_OK) {
        if (jni->ExceptionCheck()) jni->ExceptionClear();
        return false;
    }
    bool verified = false;
    jclass obj_cls = jni->FindClass("java/lang/Object");
    jmethodID ctor = obj_cls != nullptr ? jni->GetMethodID(obj_cls, "<init>", "()V") : nullptr;
    if (obj_cls != nullptr && ctor != nullptr && !jni->ExceptionCheck()) {
        jobject a = jni->NewObject(obj_cls, ctor);
        jobject b = jni->NewObject(obj_cls, ctor);
        jintArray arr = jni->NewIntArray(0);
        if (a != nullptr && b != nullptr && arr != nullptr && !jni->ExceptionCheck()) {
            const std::uint32_t ka = read_raw_compressed_klass(a);
            const std::uint32_t kb = read_raw_compressed_klass(b);
            const std::uint32_t karr = read_raw_compressed_klass(arr);
            verified = ka != 0 && ka == kb && karr != 0 && ka != karr;
        }
    }
    if (jni->ExceptionCheck()) jni->ExceptionClear();
    jni->PopLocalFrame(nullptr);
    klass_probe_state.store(verified ? 1 : -1, std::memory_order_release);
    return verified;
}

std::uintptr_t resolve_method_ptr(jmethodID mid) {
    if (mid == nullptr) return 0;
    std::uintptr_t m = 0;
    if (!read_safe(reinterpret_cast<std::uintptr_t>(mid), &m) || m < 0x10000) return 0;
    if (!is_readable_range(m, 88)) return 0;
    return m;
}

std::uintptr_t resolve_instance_klass_from_method(std::uintptr_t method_ptr) {
    if (method_ptr == 0 || metrics.method_const_offset < 0
            || metrics.const_constants_offset < 0 || metrics.cp_pool_holder_offset < 0) {
        return 0;
    }
    std::uintptr_t cm = 0;
    if (!read_safe(method_ptr + static_cast<std::uintptr_t>(metrics.method_const_offset), &cm) || cm < 0x10000) {
        return 0;
    }
    std::uintptr_t cp = 0;
    if (!read_safe(cm + static_cast<std::uintptr_t>(metrics.const_constants_offset), &cp) || cp < 0x10000) {
        return 0;
    }
    std::uintptr_t ik = 0;
    if (!read_safe(cp + static_cast<std::uintptr_t>(metrics.cp_pool_holder_offset), &ik) || ik < 0x10000) {
        return 0;
    }
    if (!is_readable_range(ik, metrics.instance_klass_size > 0 ? metrics.instance_klass_size : 456)) {
        return 0;
    }
    return ik;
}

std::uintptr_t resolve_instance_klass_for_jclass(JNIEnv* jni, jvmtiEnv* env, jclass cls) {
    if (jni == nullptr || env == nullptr || cls == nullptr) return 0;
    jmethodID* methods = nullptr;
    jint count = 0;
    if (env->GetClassMethods(cls, &count, &methods) != JVMTI_ERROR_NONE || methods == nullptr) return 0;
    std::uintptr_t ik = 0;
    for (jint i = 0; i < count; ++i) {
        jclass decl = nullptr;
        if (env->GetMethodDeclaringClass(methods[i], &decl) == JVMTI_ERROR_NONE && decl != nullptr) {
            const bool exact = jni->IsSameObject(decl, cls) == JNI_TRUE;
            jni->DeleteLocalRef(decl);
            if (exact) {
                ik = resolve_instance_klass_from_method(resolve_method_ptr(methods[i]));
                if (ik != 0) break;
            }
        }
    }
    env->Deallocate(reinterpret_cast<unsigned char*>(methods));
    return ik;
}

std::uint16_t read_param_size(std::uintptr_t method_ptr) {
    if (method_ptr == 0 || metrics.method_const_offset < 0 || metrics.const_params_size_offset < 0) return 0xffff;
    std::uintptr_t cm = 0;
    if (!read_safe(method_ptr + static_cast<std::uintptr_t>(metrics.method_const_offset), &cm) || cm < 0x10000) {
        return 0xffff;
    }
    std::uint16_t sz = 0xffff;
    return read_safe(cm + static_cast<std::uintptr_t>(metrics.const_params_size_offset), &sz) ? sz : 0xffff;
}

}  // namespace

void init_hotspot_structs(JavaVM* vm, jvmtiEnv* primary_env, JNIEnv* jni) {
    std::lock_guard<std::mutex> lock(state_mutex);
    if (metrics.jvm_base == 0) {
        resolve_jvm_bounds();
        resolve_vm_structs(GetModuleHandleA("jvm.dll"));
    }
    if (primary_env != nullptr) {
        char* heal_prop = nullptr;
        if (primary_env->GetSystemProperty("noc.healInlineHooks", &heal_prop) == JVMTI_ERROR_NONE
                && heal_prop != nullptr) {
            heal_inline_hooks.store(std::strcmp(heal_prop, "false") != 0, std::memory_order_release);
            primary_env->Deallocate(reinterpret_cast<unsigned char*>(heal_prop));
        }
    }
    {
        std::uint32_t disk_repairs = 0;
        if (recover_jvm_dispatch_from_disk(vm, primary_env, true, &disk_repairs) && disk_repairs > 0) {
            metrics.disk_recoveries += disk_repairs;
        }
    }
    if (!metrics.dispatch_ready) {
        snapshot_dispatch_tables(vm, primary_env, jni);
    }
    if (!metrics.env_chain_ready) {
        probe_env_layout(vm, primary_env);
    }
}

void mark_attach_detected() {
    std::lock_guard<std::mutex> lock(state_mutex);
    metrics.attach_detected = true;
    metrics.foreign_env_detected = true;
}

void reinforce_trapped_klasses(JNIEnv* jni, jvmtiEnv* active);

void audit_hotspot_state(jvmtiEnv* primary_env, jvmtiEnv* weaver_env, jvmtiEnv* tag_env,
        jvmtiEnv* late_env, JNIEnv* jni, bool mute_foreign_cflh) {
    if (weaver_env != nullptr) tracked_weaver_env.store(weaver_env, std::memory_order_release);
    if (tag_env != nullptr) tracked_tag_env.store(tag_env, std::memory_order_release);
    if (late_env != nullptr) tracked_late_env.store(late_env, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(state_mutex);
        verify_dispatch_and_prologues(primary_env, jni);
        const bool heal_owned = heal_inline_hooks.load(std::memory_order_acquire);
        ensure_owned_envs_integrity_locked(primary_env, weaver_env, tag_env, late_env, heal_owned);

        if (metrics.env_chain_ready) {
            const std::uint32_t chain_repairs = repair_env_chain_locked(
                    primary_env, weaver_env, tag_env, late_env);
            metrics.env_chain_repairs += chain_repairs;
            std::uint32_t muted = 0;
            std::uint32_t stripped = 0;
            std::uint32_t foreign = 0;
            std::uint32_t shadowed = 0;
            jvmtiEnv* head = resolve_head_env(late_env != nullptr ? late_env : primary_env);
            std::uint32_t from_head = resolve_head_env(head) == nullptr ? 0
                    : walk_env_chain(head, primary_env, weaver_env, tag_env,
                            late_env, mute_foreign_cflh, &muted, &stripped, &foreign, &shadowed);
            std::uint32_t from_primary = head == primary_env ? 0
                    : walk_env_chain(primary_env, primary_env, weaver_env, tag_env,
                            late_env, mute_foreign_cflh, &muted, &stripped, &foreign, &shadowed);
            metrics.env_count = std::max(from_head, from_primary);
            metrics.muted_envs += muted;
            metrics.stripped_envs += stripped;
            metrics.shadowed_envs += shadowed;
            metrics.foreign_env_detected = (foreign > 0) || metrics.attach_detected;
        }
    }
    if (jni != nullptr) {
        jvmtiEnv* active = late_env != nullptr ? late_env : primary_env;
        if (active != nullptr) {
            reinforce_trapped_klasses(jni, active);
        }
    }
    verify_and_heal_pinned_vtables();
    verify_and_heal_pinned_cpcaches();
}

void audit_hotspot_background() {
    {
        std::lock_guard<std::mutex> lock(state_mutex);
        verify_dispatch_and_prologues(tracked_primary_env, nullptr);
        jvmtiEnv* w_env = tracked_weaver_env.load(std::memory_order_acquire);
        jvmtiEnv* t_env = tracked_tag_env.load(std::memory_order_acquire);
        jvmtiEnv* l_env = tracked_late_env.load(std::memory_order_acquire);
        const bool heal_owned = heal_inline_hooks.load(std::memory_order_acquire);
        ensure_owned_envs_integrity_locked(tracked_primary_env, w_env, t_env, l_env, heal_owned);
        if (metrics.env_chain_ready && tracked_primary_env != nullptr) {
            const std::uint32_t chain_repairs = repair_env_chain_locked(
                    tracked_primary_env, w_env, t_env, l_env);
            metrics.env_chain_repairs += chain_repairs;
            std::uint32_t foreign = 0;
            std::uint32_t muted = 0;
            std::uint32_t stripped = 0;
            std::uint32_t shadowed = 0;
            jvmtiEnv* head = resolve_head_env(tracked_primary_env);
            const std::uint32_t expected_envs = extra_owned_env.load(std::memory_order_acquire) != nullptr ? 5U : 4U;
            const std::uint32_t probe_count = walk_env_chain(head, tracked_primary_env,
                    w_env, t_env, l_env, false, nullptr, nullptr, &foreign);
            if (probe_count > metrics.env_count) {
                metrics.env_count = probe_count;
            }
            if (probe_count > expected_envs || (foreign > 0 && l_env != nullptr)) {
                metrics.foreign_env_detected = true;
                if (l_env != nullptr) {
                    walk_env_chain(head, tracked_primary_env, w_env, t_env, l_env,
                            true, &muted, &stripped, &foreign, &shadowed);
                    metrics.muted_envs += muted;
                    metrics.stripped_envs += stripped;
                    metrics.shadowed_envs += shadowed;
                }
            }
        }
    }
    verify_and_heal_pinned_methods(false);
    verify_and_heal_pinned_vtables();
    verify_and_heal_pinned_cpcaches();
}

std::atomic<std::uint64_t> atomic_klass_restores{0};
std::atomic<std::uint64_t> atomic_vtable_heals{0};
std::atomic<std::uint64_t> atomic_cpcache_heals{0};

HotSpotMetrics snapshot_metrics() {
    std::lock_guard<std::mutex> lock(state_mutex);
    HotSpotMetrics copy = metrics;
    copy.klass_restores += static_cast<std::uint32_t>(atomic_klass_restores.load(std::memory_order_relaxed));
    copy.vtable_heals += static_cast<std::uint32_t>(
            atomic_vtable_heals.load(std::memory_order_relaxed)
            + atomic_cpcache_heals.load(std::memory_order_relaxed));
    return copy;
}

bool is_zgc_active() {
    static const bool cached = []() -> bool {
        const wchar_t* cmd = GetCommandLineW();
        if (cmd == nullptr) return false;
        for (const wchar_t* p = cmd; *p != L'\0'; ++p) {
            if (_wcsnicmp(p, L"-XX:+UseZGC", 11) == 0) {
                return true;
            }
        }
        return false;
    }();
    return cached;
}

std::uint32_t read_compressed_klass(JNIEnv* jni, jobject obj) {
    if (is_zgc_active() || !ensure_klass_probe(jni)) return 0;
    return read_raw_compressed_klass(obj);
}

bool restore_compressed_klass(JNIEnv* jni, jobject obj, std::uint32_t expected_klass) {
    if (is_zgc_active() || expected_klass == 0 || !ensure_klass_probe(jni) || obj == nullptr) return false;
    std::uintptr_t oop = 0;
    if (!read_safe(reinterpret_cast<std::uintptr_t>(obj), &oop) || oop < 0x10000) return false;
    const auto klass_field = static_cast<std::uintptr_t>(static_cast<std::intptr_t>(oop) + metrics.oop_klass_offset);
    if (!is_writable_range(klass_field, sizeof(std::uint32_t))) return false;
    std::uint32_t current = 0;
    std::memcpy(&current, reinterpret_cast<const void*>(klass_field), sizeof(current));
    if (current == expected_klass) return false;
    std::memcpy(reinterpret_cast<void*>(klass_field), &expected_klass, sizeof(expected_klass));
    atomic_klass_restores.fetch_add(1, std::memory_order_relaxed);
    return true;
}

bool swap_exact_layout_klass(JNIEnv* jni, jobject target_obj, jclass replacement_cls) {
    if (!ensure_klass_probe(jni) || target_obj == nullptr || replacement_cls == nullptr) return false;
    if (metrics.klass_layout_helper_offset < 0 || metrics.ik_nonstatic_field_size_offset < 0
            || metrics.ik_nonstatic_oop_map_size_offset < 0 || tracked_primary_env == nullptr) {
        return false;
    }
    if (jni->PushLocalFrame(8) != JNI_OK) {
        if (jni->ExceptionCheck()) jni->ExceptionClear();
        return false;
    }
    bool swapped = false;
    jclass current_cls = jni->GetObjectClass(target_obj);
    jobject probe_repl = jni->AllocObject(replacement_cls);
    if (current_cls != nullptr && probe_repl != nullptr && !jni->ExceptionCheck()) {
        const std::uintptr_t ik_cur = resolve_instance_klass_for_jclass(jni, tracked_primary_env, current_cls);
        const std::uintptr_t ik_new = resolve_instance_klass_for_jclass(jni, tracked_primary_env, replacement_cls);
        const std::uint32_t new_word = read_raw_compressed_klass(probe_repl);
        if (ik_cur != 0 && ik_new != 0 && new_word != 0) {
            std::int32_t lh_a = 0, lh_b = -1, fs_a = -1, fs_b = -2, oms_a = -1, oms_b = -2;
            const bool read_ok = read_safe(ik_cur + metrics.klass_layout_helper_offset, &lh_a)
                    && read_safe(ik_new + metrics.klass_layout_helper_offset, &lh_b)
                    && read_safe(ik_cur + metrics.ik_nonstatic_field_size_offset, &fs_a)
                    && read_safe(ik_new + metrics.ik_nonstatic_field_size_offset, &fs_b)
                    && read_safe(ik_cur + metrics.ik_nonstatic_oop_map_size_offset, &oms_a)
                    && read_safe(ik_new + metrics.ik_nonstatic_oop_map_size_offset, &oms_b);
            if (read_ok && lh_a == lh_b && fs_a == fs_b && oms_a == oms_b) {
                bool oop_map_ok = (oms_a == 0) || (jni->IsAssignableFrom(replacement_cls, current_cls) == JNI_TRUE);
                if (!oop_map_ok && oms_a > 0 && oms_a <= 64 && metrics.instance_klass_size > 0
                        && metrics.klass_vtable_len_offset >= 0 && metrics.klass_itable_len_offset >= 0) {
                    std::int32_t vt_a = 0, it_a = 0, vt_b = 0, it_b = 0;
                    if (read_safe(ik_cur + metrics.klass_vtable_len_offset, &vt_a)
                            && read_safe(ik_cur + metrics.klass_itable_len_offset, &it_a)
                            && read_safe(ik_new + metrics.klass_vtable_len_offset, &vt_b)
                            && read_safe(ik_new + metrics.klass_itable_len_offset, &it_b)
                            && vt_a >= 0 && it_a >= 0 && vt_b >= 0 && it_b >= 0) {
                        const std::uintptr_t om_a = ik_cur + metrics.instance_klass_size
                                + static_cast<std::uintptr_t>(vt_a + it_a) * sizeof(void*);
                        const std::uintptr_t om_b = ik_new + metrics.instance_klass_size
                                + static_cast<std::uintptr_t>(vt_b + it_b) * sizeof(void*);
                        const std::size_t om_bytes = static_cast<std::size_t>(oms_a) * sizeof(void*);
                        if (is_readable_range(om_a, om_bytes) && is_readable_range(om_b, om_bytes)
                                && std::memcmp(reinterpret_cast<const void*>(om_a),
                                        reinterpret_cast<const void*>(om_b), om_bytes) == 0) {
                            oop_map_ok = true;
                        }
                    }
                }
                std::uintptr_t target_oop = 0;
                if (oop_map_ok && read_safe(reinterpret_cast<std::uintptr_t>(target_obj), &target_oop)
                        && target_oop >= 0x10000) {
                    const auto field_addr = target_oop + static_cast<std::uintptr_t>(metrics.oop_klass_offset);
                    if (is_writable_range(field_addr, sizeof(std::uint32_t))) {
                        std::memcpy(reinterpret_cast<void*>(field_addr), &new_word, sizeof(new_word));
                        swapped = true;
                        std::lock_guard<std::mutex> lock(state_mutex);
                        ++metrics.klass_swaps;
                    }
                }
            }
        }
    }
    if (jni->ExceptionCheck()) jni->ExceptionClear();
    jni->PopLocalFrame(nullptr);
    return swapped;
}

int redirect_target_methods(JNIEnv* jni, jvmtiEnv* env, jclass target_cls, jclass template_cls) {
    if (jni == nullptr || env == nullptr || target_cls == nullptr || template_cls == nullptr) return 0;
    if (metrics.instance_klass_size == 0 || metrics.klass_vtable_len_offset < 0
            || metrics.method_vtable_index_offset < 0 || metrics.method_code_offset < 0
            || metrics.method_i2i_offset < 0 || metrics.method_compiled_offset < 0
            || metrics.method_interpreted_offset < 0) {
        return 0;
    }

    struct Mapping {
        const char* official;
        const char* srg;
        const char* desc;
        const char* stub_name;
    };
    static constexpr Mapping kMappings[] = {
        {"tick", "m_8119_", "()V", "stubVoid"},
        {"baseTick", "m_6075_", "()V", "stubVoid"},
        {"aiStep", "m_8107_", "()V", "stubVoid"},
        {"serverAiStep", "m_8024_", "()V", "stubVoid"},
        {"onAddedToWorld", "onAddedToWorld", "()V", "stubVoid"},
        {"isAlive", "m_6084_", "()Z", "stubFalse"},
        {"isRemoved", "m_213877_", "()Z", "stubTrue"},
        {"isDeadOrDying", "m_21224_", "()Z", "stubTrue"},
        {"getHealth", "m_21223_", "()F", "stubZero"},
    };

    const std::uintptr_t ik = resolve_instance_klass_for_jclass(jni, env, target_cls);
    if (ik == 0) return 0;
    std::int32_t vtable_len = 0;
    if (!read_safe(ik + static_cast<std::uintptr_t>(metrics.klass_vtable_len_offset), &vtable_len)
            || vtable_len <= 0 || vtable_len > 4096) {
        return 0;
    }
    const std::uintptr_t vtable_base = ik + static_cast<std::uintptr_t>(metrics.instance_klass_size);
    if (!is_writable_range(vtable_base, static_cast<std::size_t>(vtable_len) * sizeof(void*))) {
        return 0;
    }

    int patched = 0;
    jmethodID* raw_methods = nullptr;
    jint method_count = 0;
    if (env->GetClassMethods(target_cls, &method_count, &raw_methods) != JVMTI_ERROR_NONE || raw_methods == nullptr) {
        return 0;
    }

    bool vtable_verified = false;
    std::lock_guard<std::mutex> lock(state_mutex);
    for (jint i = 0; i < method_count; ++i) {
        jmethodID mid = raw_methods[i];
        jclass decl = nullptr;
        if (env->GetMethodDeclaringClass(mid, &decl) != JVMTI_ERROR_NONE || decl == nullptr) continue;
        const bool declared_here = jni->IsSameObject(decl, target_cls) == JNI_TRUE;
        jni->DeleteLocalRef(decl);
        if (!declared_here) continue;

        char* mname = nullptr;
        char* mdesc = nullptr;
        if (env->GetMethodName(mid, &mname, &mdesc, nullptr) != JVMTI_ERROR_NONE || mname == nullptr || mdesc == nullptr) {
            if (mname) env->Deallocate(reinterpret_cast<unsigned char*>(mname));
            if (mdesc) env->Deallocate(reinterpret_cast<unsigned char*>(mdesc));
            continue;
        }
        const Mapping* matched = nullptr;
        for (const auto& entry : kMappings) {
            if (std::strcmp(mdesc, entry.desc) == 0
                    && (std::strcmp(mname, entry.official) == 0 || std::strcmp(mname, entry.srg) == 0)) {
                matched = &entry;
                break;
            }
        }
        env->Deallocate(reinterpret_cast<unsigned char*>(mname));
        env->Deallocate(reinterpret_cast<unsigned char*>(mdesc));
        if (matched == nullptr) continue;

        jmethodID stub_mid = jni->GetMethodID(template_cls, matched->stub_name, matched->desc);
        if (stub_mid == nullptr || jni->ExceptionCheck()) {
            if (jni->ExceptionCheck()) jni->ExceptionClear();
            continue;
        }

        const std::uintptr_t target_m = resolve_method_ptr(mid);
        const std::uintptr_t stub_m = resolve_method_ptr(stub_mid);
        if (target_m == 0 || stub_m == 0 || target_m == stub_m) continue;
        const std::uint16_t p_target = read_param_size(target_m);
        const std::uint16_t p_stub = read_param_size(stub_m);
        if (p_target == 0xffff || p_target != p_stub) continue;

        std::int32_t vtable_idx = -1;
        if (read_safe(target_m + static_cast<std::uintptr_t>(metrics.method_vtable_index_offset), &vtable_idx)
                && vtable_idx >= 0 && vtable_idx < vtable_len) {
            std::uintptr_t slot_val = 0;
            const std::uintptr_t slot_addr = vtable_base + static_cast<std::uintptr_t>(vtable_idx) * sizeof(void*);
            if (read_safe(slot_addr, &slot_val)) {
                if (slot_val == target_m || vtable_verified) {
                    vtable_verified = true;
                    std::memcpy(reinterpret_cast<void*>(slot_addr), &stub_m, sizeof(stub_m));
                    ++metrics.vtable_redirects;
                    ++patched;
                }
            }
        }
        // Also swap Method* interpreter/compiled entries + safely de-enter any compiled nmethod
        // so final/non-virtual methods and cached callers also route through stub_m cleanly.
        std::uintptr_t old_code = 0;
        if (metrics.method_code_offset >= 0 && is_writable_range(target_m + metrics.method_code_offset, sizeof(void*))) {
            old_code = reinterpret_cast<std::uintptr_t>(InterlockedExchangePointer(
                    reinterpret_cast<PVOID volatile*>(target_m + metrics.method_code_offset), nullptr));
        }
        if (old_code >= 0x10000 && metrics.nm_state_offset >= 0
                && is_writable_range(old_code + metrics.nm_state_offset, 1)) {
            volatile char* st = reinterpret_cast<volatile char*>(old_code + metrics.nm_state_offset);
            const char cur_st = *st;
            if (cur_st == 0 || cur_st == 1) {
                *st = 2;  // nmethod::not_entrant
            }
        }
        auto swap_entry = [&](std::int64_t off) {
            if (off < 0) return false;
            std::uintptr_t entry_val = 0;
            if (!read_safe(stub_m + static_cast<std::uintptr_t>(off), &entry_val) || entry_val < 0x10000) return false;
            const auto slot_ptr = target_m + static_cast<std::uintptr_t>(off);
            if (!is_writable_range(slot_ptr, sizeof(void*))) return false;
            InterlockedExchangePointer(reinterpret_cast<PVOID volatile*>(slot_ptr),
                    reinterpret_cast<PVOID>(entry_val));
            return true;
        };
        if (swap_entry(metrics.method_i2i_offset)
                | swap_entry(metrics.method_interpreted_offset)
                | swap_entry(metrics.method_compiled_offset)) {
            ++metrics.method_entry_redirects;
            ++patched;
        }
    }
    env->Deallocate(reinterpret_cast<unsigned char*>(raw_methods));
    return patched;
}

namespace {

struct PinnedNMethod {
    std::uintptr_t method_ptr{0};
    std::uintptr_t expected_const{0};
    std::uintptr_t expected_i2i{0};
    std::uintptr_t expected_from_interp{0};
    std::uintptr_t expected_code{0};
    std::uintptr_t expected_from_compiled{0};
    std::uintptr_t expected_vep{0};
    std::array<std::uint8_t, 32> expected_vep_bytes{};
    std::uint64_t expected_bc_hash{0};
    std::array<std::uint8_t, 16> expected_bc_head{};
    std::uint16_t expected_bc_size{0};
    std::size_t expected_bc_head_len{0};
    bool has_compiled{false};
};

std::mutex pin_mutex;
std::vector<PinnedNMethod> pinned_nmethods;
std::vector<std::uintptr_t> guarded_interp_entries;
std::atomic<std::uint32_t> hidden_method_sweeps{0};
std::atomic<std::uint32_t> pinned_nmethod_heals{0};

bool inside_code_cache(std::uintptr_t addr) {
    if (addr < 0x10000) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0) return false;
    if (mbi.State != MEM_COMMIT) return false;
    return (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

bool is_detour_prologue(const std::uint8_t* b, std::size_t len) {
    if (b == nullptr || len == 0) return true;
    if (b[0] == 0xE9 || b[0] == 0xCC) return true;
    if (len >= 6 && b[0] == 0xFF && b[1] == 0x25) return true;
    if (len >= 12 && b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0) return true;
    if (len >= 13 && b[0] == 0x49 && b[1] == 0xBB && b[10] == 0x41 && b[11] == 0xFF && b[12] == 0xE3) return true;
    if (len >= 6 && b[0] == 0x68 && b[5] == 0xC3) return true;
    return false;
}

std::uintptr_t resolve_detour_target(std::uintptr_t addr) {
    if (addr < 0x10000 || !inside_code_cache(addr)) return 0;
    std::uint8_t b[16]{};
    if (!read_mem_safe(addr, b, sizeof(b))) return 0;
    if (b[0] == 0xE9) {
        std::int32_t rel = 0;
        std::memcpy(&rel, b + 1, sizeof(rel));
        return static_cast<std::uintptr_t>(static_cast<std::intptr_t>(addr + 5) + rel);
    }
    if (b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0) {
        std::uintptr_t target = 0;
        std::memcpy(&target, b + 2, sizeof(target));
        return target;
    }
    if (b[0] == 0x49 && b[1] == 0xBB && b[10] == 0x41 && b[11] == 0xFF && b[12] == 0xE3) {
        std::uintptr_t target = 0;
        std::memcpy(&target, b + 2, sizeof(target));
        return target;
    }
    if (b[0] == 0xFF && b[1] == 0x25) {
        std::int32_t rel = 0;
        std::memcpy(&rel, b + 2, sizeof(rel));
        const std::uintptr_t slot = static_cast<std::uintptr_t>(static_cast<std::intptr_t>(addr + 6) + rel);
        std::uintptr_t target = 0;
        if (slot >= 0x10000 && read_safe(slot, &target)) {
            return target;
        }
    }
    if (b[0] == 0x68 && b[5] == 0xC3) {
        std::uint32_t target32 = 0;
        std::memcpy(&target32, b + 1, sizeof(target32));
        return static_cast<std::uintptr_t>(target32);
    }
    return 0;
}

bool is_guarded_interp_entry(std::uintptr_t addr) {
    if (addr < 0x10000) return false;
    std::lock_guard<std::mutex> lock(pin_mutex);
    for (std::uintptr_t base : guarded_interp_entries) {
        if (addr >= base && addr < base + 32) {
            return true;
        }
    }
    return false;
}

void guard_interpreter_entry_once(std::uintptr_t addr) {
    if (addr < 0x10000 || !inside_code_cache(addr)) return;
    {
        std::lock_guard<std::mutex> lock(pin_mutex);
        if (guarded_interp_entries.size() >= 32) return;
        for (std::uintptr_t base : guarded_interp_entries) {
            if (base == addr) return;
        }
        std::uint8_t buf[32]{};
        if (!read_mem_safe(addr, buf, sizeof(buf)) || is_detour_prologue(buf, sizeof(buf))) {
            return;
        }
        guarded_interp_entries.push_back(addr);
    }
    platform::register_guarded_region("interp_entry", reinterpret_cast<void*>(addr), 32);
}

bool hash_const_method_bytecode(std::uintptr_t cm, std::uint64_t* out_hash,
        std::uint16_t* out_size, std::uint8_t* out_head, std::size_t* out_head_len) {
    if (cm < 0x10000 || metrics.const_code_size_offset < 0 || metrics.const_size_offset < 0
            || metrics.const_method_size == 0) {
        return false;
    }
    std::uint16_t code_size = 0;
    std::uint16_t cm_words = 0;
    if (!read_safe(cm + static_cast<std::uintptr_t>(metrics.const_code_size_offset), &code_size)
            || !read_safe(cm + static_cast<std::uintptr_t>(metrics.const_size_offset), &cm_words)
            || code_size == 0 || code_size > 65535
            || metrics.const_method_size + code_size > static_cast<std::size_t>(cm_words) * 8ULL) {
        return false;
    }
    const std::uintptr_t bc_addr = cm + metrics.const_method_size;
    std::uint64_t h = 0xcbf29ce484222325ULL;
    std::uint8_t chunk[256]{};
    std::size_t remaining = code_size;
    std::size_t off = 0;
    std::size_t head_copied = 0;
    while (remaining > 0) {
        const std::size_t take = std::min<std::size_t>(remaining, sizeof(chunk));
        if (!read_mem_safe(bc_addr + off, chunk, take)) {
            return false;
        }
        if (out_head != nullptr && head_copied < 16) {
            const std::size_t htake = std::min<std::size_t>(16 - head_copied, take);
            std::memcpy(out_head + head_copied, chunk, htake);
            head_copied += htake;
        }
        for (std::size_t i = 0; i < take; ++i) {
            h ^= static_cast<std::uint64_t>(chunk[i]);
            h *= 0x100000001b3ULL;
        }
        off += take;
        remaining -= take;
    }
    if (out_hash != nullptr) *out_hash = h;
    if (out_size != nullptr) *out_size = code_size;
    if (out_head_len != nullptr) *out_head_len = head_copied;
    return true;
}

bool patch_foreign_trampoline_to_stub(std::uintptr_t addr, std::uintptr_t stub) {
    if (addr < 0x10000 || stub < 0x10000 || addr == stub || inside_jvm(addr) || is_guarded_interp_entry(addr)) {
        return false;
    }
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0) return false;
    if (mbi.State != MEM_COMMIT) return false;
    if ((mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) == 0) {
        return false;
    }
    unsigned char jmp_code[12]{};
    jmp_code[0] = 0x48;
    jmp_code[1] = 0xB8;
    std::memcpy(jmp_code + 2, &stub, sizeof(stub));
    jmp_code[10] = 0xFF;
    jmp_code[11] = 0xE0;

    PVOID base = reinterpret_cast<PVOID>(addr);
    SIZE_T region = sizeof(jmp_code);
    ULONG old_prot = 0;
    if (direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &base, &region,
                PAGE_EXECUTE_READWRITE, &old_prot) == 0) {
        std::memcpy(reinterpret_cast<void*>(addr), jmp_code, sizeof(jmp_code));
        ULONG dummy = 0;
        base = reinterpret_cast<PVOID>(addr);
        region = sizeof(jmp_code);
        direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &base, &region, old_prot, &dummy);
        FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(addr), sizeof(jmp_code));
        return true;
    }
    DWORD win_old = 0;
    if (!VirtualProtect(reinterpret_cast<LPVOID>(addr), sizeof(jmp_code), PAGE_EXECUTE_READWRITE, &win_old)) {
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(addr), jmp_code, sizeof(jmp_code));
    DWORD dummy = 0;
    VirtualProtect(reinterpret_cast<LPVOID>(addr), sizeof(jmp_code), win_old, &dummy);
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(addr), sizeof(jmp_code));
    return true;
}

std::uintptr_t pick_leaf_stub_for_sig(const char* sig) {
    char ret = 'V';
    if (sig != nullptr) {
        const char* rp = std::strchr(sig, ')');
        if (rp != nullptr && rp[1] != '\0') ret = rp[1];
    }
    switch (ret) {
        case 'V':
            return direct_syscall::acquire_leaf_void_stub();
        case 'F':
        case 'D':
            return direct_syscall::acquire_leaf_float_zero_stub();
        default:
            return direct_syscall::acquire_leaf_int_stub(0);
    }
}

bool patch_vep_to_stub(std::uintptr_t vep, std::uintptr_t stub) {
    if (vep < 0x10000 || stub < 0x10000 || !inside_code_cache(vep)) return false;
    unsigned char jmp_code[12]{};
    jmp_code[0] = 0x48;
    jmp_code[1] = 0xB8;  // mov rax, imm64
    std::memcpy(jmp_code + 2, &stub, sizeof(stub));
    jmp_code[10] = 0xFF;
    jmp_code[11] = 0xE0;  // jmp rax

    PVOID base = reinterpret_cast<PVOID>(vep);
    SIZE_T region = sizeof(jmp_code);
    ULONG old_prot = 0;
    if (direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &base, &region,
                PAGE_EXECUTE_READWRITE, &old_prot) != 0) {
        DWORD win_old = 0;
        if (!VirtualProtect(reinterpret_cast<LPVOID>(vep), sizeof(jmp_code), PAGE_EXECUTE_READWRITE, &win_old)) {
            return false;
        }
        std::memcpy(reinterpret_cast<void*>(vep), jmp_code, sizeof(jmp_code));
        DWORD dummy = 0;
        VirtualProtect(reinterpret_cast<LPVOID>(vep), sizeof(jmp_code), win_old, &dummy);
    } else {
        std::memcpy(reinterpret_cast<void*>(vep), jmp_code, sizeof(jmp_code));
        ULONG dummy = 0;
        base = reinterpret_cast<PVOID>(vep);
        region = sizeof(jmp_code);
        direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &base, &region, old_prot, &dummy);
    }
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(vep), sizeof(jmp_code));
    return true;
}

bool write_exec_bytes(std::uintptr_t addr, const std::uint8_t* data, std::size_t len) {
    if (addr < 0x10000 || data == nullptr || len == 0 || !inside_code_cache(addr)) return false;
    PVOID base = reinterpret_cast<PVOID>(addr);
    SIZE_T region = len;
    ULONG old_prot = 0;
    if (direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &base, &region,
                PAGE_EXECUTE_READWRITE, &old_prot) == 0) {
        std::memcpy(reinterpret_cast<void*>(addr), data, len);
        ULONG dummy = 0;
        base = reinterpret_cast<PVOID>(addr);
        region = len;
        direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &base, &region, old_prot, &dummy);
        FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(addr), len);
        return true;
    }
    DWORD win_old = 0;
    if (!VirtualProtect(reinterpret_cast<LPVOID>(addr), len, PAGE_EXECUTE_READWRITE, &win_old)) {
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(addr), data, len);
    DWORD dummy = 0;
    VirtualProtect(reinterpret_cast<LPVOID>(addr), len, win_old, &dummy);
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(addr), len);
    return true;
}

void mark_nmethod_not_entrant_and_patch(std::uintptr_t code, std::uintptr_t orig_from_compiled,
        std::uintptr_t fallback_stub) {
    if (code < 0x10000) return;
    if (metrics.nm_state_offset >= 0 && is_writable_range(code + static_cast<std::uintptr_t>(metrics.nm_state_offset), 1)) {
        volatile char* st = reinterpret_cast<volatile char*>(code + static_cast<std::uintptr_t>(metrics.nm_state_offset));
        const char cur = *st;
        if (cur == 0 || cur == 1) {
            *st = 2;  // nmethod::not_entrant
        }
    }
    if (fallback_stub < 0x10000) return;
    std::uintptr_t vep = 0;
    if (metrics.cm_verified_entry_offset >= 0) {
        read_safe(code + static_cast<std::uintptr_t>(metrics.cm_verified_entry_offset), &vep);
    }
    if (vep < 0x10000 && orig_from_compiled >= code && orig_from_compiled < code + 0x10000
            && inside_code_cache(orig_from_compiled)) {
        vep = orig_from_compiled;
    }
    if (vep >= 0x10000) {
        patch_vep_to_stub(vep, fallback_stub);
    }
}

bool swap_method_entries_safe(std::uintptr_t target_m, std::uintptr_t stub_m, const char* sig) {
    if (target_m == 0 || stub_m == 0 || target_m == stub_m) return false;
    if (!is_readable_range(target_m, 88) || !is_readable_range(stub_m, 88)) return false;
    const std::uint16_t p_target = read_param_size(target_m);
    const std::uint16_t p_stub = read_param_size(stub_m);
    if (p_target == 0xffff || p_target != p_stub) return false;

    std::uintptr_t orig_from_compiled = 0;
    if (metrics.method_compiled_offset >= 0) {
        read_safe(target_m + static_cast<std::uintptr_t>(metrics.method_compiled_offset), &orig_from_compiled);
    }
    std::uintptr_t old_code = 0;
    if (metrics.method_code_offset >= 0
            && is_writable_range(target_m + static_cast<std::uintptr_t>(metrics.method_code_offset), sizeof(void*))) {
        old_code = reinterpret_cast<std::uintptr_t>(InterlockedExchangePointer(
                reinterpret_cast<PVOID volatile*>(target_m + static_cast<std::uintptr_t>(metrics.method_code_offset)),
                nullptr));
    }

    bool swapped = false;
    auto copy_entry = [&](std::int64_t off) {
        if (off < 0) return false;
        std::uintptr_t val = 0;
        if (!read_safe(stub_m + static_cast<std::uintptr_t>(off), &val) || val < 0x10000) return false;
        const auto dst = target_m + static_cast<std::uintptr_t>(off);
        if (!is_writable_range(dst, sizeof(val))) return false;
        InterlockedExchangePointer(reinterpret_cast<PVOID volatile*>(dst), reinterpret_cast<PVOID>(val));
        return true;
    };
    swapped |= copy_entry(metrics.method_i2i_offset);
    swapped |= copy_entry(metrics.method_interpreted_offset);
    swapped |= copy_entry(metrics.method_compiled_offset);

    if (old_code >= 0x10000) {
        mark_nmethod_not_entrant_and_patch(old_code, orig_from_compiled, pick_leaf_stub_for_sig(sig));
        swapped = true;
    }
    if (swapped) {
        std::lock_guard<std::mutex> lock(state_mutex);
        ++metrics.method_entry_redirects;
    }
    return swapped;
}

bool neutralize_method_ptr(std::uintptr_t m, const char* sig) {
    if (m == 0 || !is_readable_range(m, 88)) return false;
    bool touched = false;

    // 1. Safely detach any active nmethod and transition its _state -> not_entrant before touching entries,
    //    and follow/neutralize any external inline-detour trampoline installed on method entry points.
    const std::uintptr_t stub = pick_leaf_stub_for_sig(sig);
    auto sweep_trampoline_hops = [&](std::uintptr_t start_addr) {
        std::uintptr_t cur = start_addr;
        for (int hop = 0; hop < 2 && cur >= 0x10000; ++hop) {
            const std::uintptr_t next = resolve_detour_target(cur);
            if (next < 0x10000 || next == stub || inside_jvm(next) || is_guarded_interp_entry(next)) {
                break;
            }
            if (patch_foreign_trampoline_to_stub(next, stub)) {
                touched = true;
            }
            cur = next;
        }
    };
    if (stub != 0 && metrics.method_i2i_offset >= 0) {
        std::uintptr_t i2i_entry = 0;
        if (read_safe(m + static_cast<std::uintptr_t>(metrics.method_i2i_offset), &i2i_entry)) {
            sweep_trampoline_hops(i2i_entry);
        }
    }
    if (stub != 0 && metrics.method_interpreted_offset >= 0) {
        std::uintptr_t interp_entry = 0;
        if (read_safe(m + static_cast<std::uintptr_t>(metrics.method_interpreted_offset), &interp_entry)) {
            sweep_trampoline_hops(interp_entry);
        }
    }
    if (metrics.method_compiled_offset >= 0) {
        const std::uintptr_t comp_slot = m + static_cast<std::uintptr_t>(metrics.method_compiled_offset);
        std::uintptr_t orig_from_compiled = 0;
        read_safe(comp_slot, &orig_from_compiled);
        if (stub != 0) {
            sweep_trampoline_hops(orig_from_compiled);
        }
        std::uintptr_t old_code = 0;
        if (metrics.method_code_offset >= 0
                && is_writable_range(m + static_cast<std::uintptr_t>(metrics.method_code_offset), sizeof(void*))) {
            old_code = reinterpret_cast<std::uintptr_t>(InterlockedExchangePointer(
                    reinterpret_cast<PVOID volatile*>(m + static_cast<std::uintptr_t>(metrics.method_code_offset)),
                    nullptr));
        }
        if (old_code >= 0x10000) {
            if (stub != 0 && metrics.cm_verified_entry_offset >= 0) {
                std::uintptr_t vep_addr = 0;
                if (read_safe(old_code + static_cast<std::uintptr_t>(metrics.cm_verified_entry_offset), &vep_addr)) {
                    sweep_trampoline_hops(vep_addr);
                }
            }
            mark_nmethod_not_entrant_and_patch(old_code, orig_from_compiled, stub);
            touched = true;
        }
        if (stub != 0 && is_writable_range(comp_slot, sizeof(stub))) {
            InterlockedExchangePointer(reinterpret_cast<PVOID volatile*>(comp_slot),
                    reinterpret_cast<PVOID>(stub));
            touched = true;
        }
    }

    // 2. Patch ConstMethod bytecode return at entry cleanly (only for non-stub native fallback).
    if (metrics.method_const_offset >= 0 && metrics.const_code_size_offset >= 0
            && metrics.const_size_offset >= 0 && metrics.const_method_size > 0) {
        std::uintptr_t cm = 0;
        if (read_safe(m + static_cast<std::uintptr_t>(metrics.method_const_offset), &cm) && cm >= 0x10000) {
            std::uint16_t code_size = 0;
            std::uint16_t cm_words = 0;
            if (read_safe(cm + static_cast<std::uintptr_t>(metrics.const_code_size_offset), &code_size)
                    && read_safe(cm + static_cast<std::uintptr_t>(metrics.const_size_offset), &cm_words)
                    && code_size > 0 && code_size <= 65535
                    && metrics.const_method_size + code_size <= static_cast<std::size_t>(cm_words) * 8ULL) {
                const std::uintptr_t bc_addr = cm + metrics.const_method_size;
                char ret = 'V';
                if (sig != nullptr) {
                    const char* rp = std::strchr(sig, ')');
                    if (rp != nullptr && rp[1] != '\0') ret = rp[1];
                }
                std::uint8_t bc_patch[2]{};
                std::size_t bc_len = 0;
                if (ret == 'V') {
                    bc_patch[0] = 0xB1;  // return
                    bc_len = 1;
                } else if (code_size >= 2) {
                    if (ret == 'J') {
                        bc_patch[0] = 0x09; bc_patch[1] = 0xAD;  // lconst_0; lreturn
                    } else if (ret == 'F') {
                        bc_patch[0] = 0x0B; bc_patch[1] = 0xAE;  // fconst_0; freturn
                    } else if (ret == 'D') {
                        bc_patch[0] = 0x0E; bc_patch[1] = 0xAF;  // dconst_0; dreturn
                    } else if (ret == 'L' || ret == '[') {
                        bc_patch[0] = 0x01; bc_patch[1] = 0xB0;  // aconst_null; areturn
                    } else {
                        bc_patch[0] = 0x03; bc_patch[1] = 0xAC;  // iconst_0; ireturn
                    }
                    bc_len = 2;
                }
                if (bc_len > 0) {
                    if (is_writable_range(bc_addr, bc_len)) {
                        std::memcpy(reinterpret_cast<void*>(bc_addr), bc_patch, bc_len);
                        touched = true;
                    } else if (is_readable_range(bc_addr, bc_len)) {
                        PVOID prot_base = reinterpret_cast<PVOID>(bc_addr);
                        SIZE_T prot_sz = bc_len;
                        ULONG old_prot = 0;
                        if (direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(),
                                &prot_base, &prot_sz, PAGE_READWRITE, &old_prot) >= 0) {
                            std::memcpy(reinterpret_cast<void*>(bc_addr), bc_patch, bc_len);
                            PVOID restore_base = prot_base;
                            SIZE_T restore_sz = prot_sz;
                            ULONG dummy_prot = 0;
                            direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(),
                                    &restore_base, &restore_sz, old_prot, &dummy_prot);
                            touched = true;
                        }
                    }
                }
            }
        }
    }
    return touched;
}

}  // namespace

int direct_neutralize_klass_methods(JNIEnv* jni, jvmtiEnv* env, jclass target_cls, jboolean include_ctor) {
    if (jni == nullptr || env == nullptr || target_cls == nullptr) return 0;
    const std::uintptr_t ik = resolve_instance_klass_for_jclass(jni, env, target_cls);
    if (ik == 0) return 0;

    struct MethodMeta {
        std::uintptr_t m_ptr;
        std::string sig;
        bool skip;
    };
    std::vector<MethodMeta> metas;

    jmethodID* raw_methods = nullptr;
    jint count = 0;
    if (env->GetClassMethods(target_cls, &count, &raw_methods) == JVMTI_ERROR_NONE && raw_methods != nullptr) {
        for (jint i = 0; i < count; ++i) {
            const std::uintptr_t m = resolve_method_ptr(raw_methods[i]);
            if (m == 0) continue;
            char* mname = nullptr;
            char* msig = nullptr;
            jint mods = 0;
            env->GetMethodModifiers(raw_methods[i], &mods);
            std::string sig_str = "()V";
            bool skip = (mods & 0x0500) != 0;  // ACC_NATIVE | ACC_ABSTRACT
            if (env->GetMethodName(raw_methods[i], &mname, &msig, nullptr) == JVMTI_ERROR_NONE) {
                if (mname != nullptr) {
                    const bool is_preserved = (!include_ctor
                                && (std::strcmp(mname, "<init>") == 0 || std::strcmp(mname, "<clinit>") == 0))
                            || std::strcmp(mname, "equals") == 0 || std::strcmp(mname, "hashCode") == 0
                            || std::strcmp(mname, "toString") == 0 || std::strcmp(mname, "clone") == 0
                            || std::strcmp(mname, "finalize") == 0
                            || std::strcmp(mname, "getId") == 0 || std::strcmp(mname, "m_19879_") == 0
                            || std::strcmp(mname, "getUUID") == 0 || std::strcmp(mname, "m_20148_") == 0
                            || std::strcmp(mname, "getStringUUID") == 0 || std::strcmp(mname, "m_20149_") == 0
                            || std::strcmp(mname, "level") == 0 || std::strcmp(mname, "m_9236_") == 0
                            || std::strcmp(mname, "getLevel") == 0
                            || std::strcmp(mname, "getType") == 0 || std::strcmp(mname, "m_6095_") == 0
                            || std::strcmp(mname, "getRemovalReason") == 0 || std::strcmp(mname, "m_146911_") == 0
                            || std::strcmp(mname, "position") == 0 || std::strcmp(mname, "m_20182_") == 0
                            || std::strcmp(mname, "blockPosition") == 0 || std::strcmp(mname, "m_20183_") == 0
                            || std::strcmp(mname, "chunkPosition") == 0 || std::strcmp(mname, "m_146902_") == 0
                            || std::strcmp(mname, "getX") == 0 || std::strcmp(mname, "m_20185_") == 0
                            || std::strcmp(mname, "getY") == 0 || std::strcmp(mname, "m_20186_") == 0
                            || std::strcmp(mname, "getZ") == 0 || std::strcmp(mname, "m_20189_") == 0
                            || std::strcmp(mname, "getBoundingBox") == 0 || std::strcmp(mname, "m_20191_") == 0
                            || std::strcmp(mname, "getBoundingBoxForCulling") == 0 || std::strcmp(mname, "m_6921_") == 0
                            || std::strcmp(mname, "getDeltaMovement") == 0 || std::strcmp(mname, "m_20184_") == 0
                            || std::strcmp(mname, "getEntityData") == 0 || std::strcmp(mname, "m_20088_") == 0
                            || std::strcmp(mname, "getPose") == 0 || std::strcmp(mname, "m_20089_") == 0
                            || std::strcmp(mname, "getName") == 0 || std::strcmp(mname, "m_7755_") == 0
                            || std::strcmp(mname, "getDisplayName") == 0 || std::strcmp(mname, "m_5446_") == 0
                            || std::strcmp(mname, "getPassengers") == 0 || std::strcmp(mname, "m_20197_") == 0
                            || std::strcmp(mname, "getRootVehicle") == 0 || std::strcmp(mname, "m_20201_") == 0
                            || std::strcmp(mname, "getVehicle") == 0 || std::strcmp(mname, "m_20202_") == 0
                            || std::strcmp(mname, "getDimensions") == 0 || std::strcmp(mname, "m_6972_") == 0
                            || std::strcmp(mname, "getEyePosition") == 0 || std::strcmp(mname, "m_146892_") == 0
                            || std::strcmp(mname, "getEyeHeight") == 0 || std::strcmp(mname, "m_20192_") == 0
                            || std::strcmp(mname, "getBbWidth") == 0 || std::strcmp(mname, "m_20205_") == 0
                            || std::strcmp(mname, "getBbHeight") == 0 || std::strcmp(mname, "m_20206_") == 0
                            || std::strcmp(mname, "getNavigation") == 0 || std::strcmp(mname, "m_21573_") == 0;
                    if (is_preserved) {
                        skip = true;
                    }
                }
                if (msig != nullptr) sig_str = msig;
                if (mname != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mname));
                if (msig != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(msig));
            }
            metas.push_back({m, sig_str, skip});
        }
        env->Deallocate(reinterpret_cast<unsigned char*>(raw_methods));
    }

    int patched = 0;
    std::vector<std::uintptr_t> seen;
    seen.reserve(metas.size() + 8);

    // Direct walk of InstanceKlass::_methods (Array<Method*>: int32 _length at +0, Method* _data[] at +8).
    if (metrics.klass_methods_offset >= 0) {
        std::uintptr_t methods_arr = 0;
        std::int32_t arr_len = 0;
        if (read_safe(ik + static_cast<std::uintptr_t>(metrics.klass_methods_offset), &methods_arr)
                && methods_arr >= 0x10000
                && read_safe(methods_arr, &arr_len) && arr_len > 0 && arr_len <= 4096) {
            const std::uintptr_t data_base = methods_arr + sizeof(void*);
            if (is_readable_range(data_base, static_cast<std::size_t>(arr_len) * sizeof(void*))) {
                for (std::int32_t i = 0; i < arr_len; ++i) {
                    std::uintptr_t m = 0;
                    if (!read_safe(data_base + static_cast<std::size_t>(i) * sizeof(void*), &m) || m == 0) {
                        continue;
                    }
                    if (resolve_instance_klass_from_method(m) != ik) continue;
                    seen.push_back(m);
                    const char* sig = nullptr;
                    bool skip = false;
                    for (const auto& mm : metas) {
                        if (mm.m_ptr == m) {
                            sig = mm.sig.c_str();
                            skip = mm.skip;
                            break;
                        }
                    }
                    if (skip) continue;
                    if (neutralize_method_ptr(m, sig)) {
                        ++patched;
                    }
                }
            }
        }
    }

    for (const auto& mm : metas) {
        if (mm.skip) continue;
        if (std::find(seen.begin(), seen.end(), mm.m_ptr) != seen.end()) continue;
        if (neutralize_method_ptr(mm.m_ptr, mm.sig.c_str())) {
            ++patched;
        }
    }

    if (patched > 0) {
        hidden_method_sweeps.fetch_add(1, std::memory_order_relaxed);
    }
    return patched;
}

bool direct_neutralize_single_method(JNIEnv*, jvmtiEnv* env, jmethodID mid, const char* sig) {
    if (mid == nullptr) return false;
    const std::uintptr_t m = resolve_method_ptr(mid);
    if (m == 0) return false;
    std::string resolved_sig;
    const char* use_sig = sig;
    if (use_sig == nullptr && env != nullptr) {
        char* mname = nullptr;
        char* msig = nullptr;
        if (env->GetMethodName(mid, &mname, &msig, nullptr) == JVMTI_ERROR_NONE) {
            if (msig != nullptr) resolved_sig = msig;
            if (mname != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mname));
            if (msig != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(msig));
        }
        if (!resolved_sig.empty()) use_sig = resolved_sig.c_str();
    }
    const bool ok = neutralize_method_ptr(m, use_sig);
    if (ok) hidden_method_sweeps.fetch_add(1, std::memory_order_relaxed);
    return ok;
}

bool swap_method_with_stub(JNIEnv* jni, jvmtiEnv* env, jobject target_method, jobject stub_method) {
    if (jni == nullptr || target_method == nullptr || stub_method == nullptr) return false;
    jmethodID target_mid = jni->FromReflectedMethod(target_method);
    jmethodID stub_mid = jni->FromReflectedMethod(stub_method);
    if (jni->ExceptionCheck()) jni->ExceptionClear();
    const std::uintptr_t target_m = resolve_method_ptr(target_mid);
    const std::uintptr_t stub_m = resolve_method_ptr(stub_mid);
    if (target_m == 0 || stub_m == 0) return false;
    std::string resolved_sig;
    if (env != nullptr) {
        char* mname = nullptr;
        char* msig = nullptr;
        if (env->GetMethodName(target_mid, &mname, &msig, nullptr) == JVMTI_ERROR_NONE) {
            if (msig != nullptr) resolved_sig = msig;
            if (mname != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mname));
            if (msig != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(msig));
        }
    }
    const bool ok = swap_method_entries_safe(target_m, stub_m,
            resolved_sig.empty() ? nullptr : resolved_sig.c_str());
    if (ok) hidden_method_sweeps.fetch_add(1, std::memory_order_relaxed);
    return ok;
}

int pin_compiled_method(JNIEnv*, jmethodID mid) {
    if (mid == nullptr || metrics.method_code_offset < 0 || metrics.method_compiled_offset < 0) {
        return -1;
    }
    const std::uintptr_t m = resolve_method_ptr(mid);
    if (m == 0 || !is_readable_range(m, 88)) return -2;

    std::uintptr_t const_ptr = 0;
    std::uintptr_t i2i = 0;
    std::uintptr_t from_interp = 0;
    if (metrics.method_const_offset >= 0) {
        read_safe(m + static_cast<std::uintptr_t>(metrics.method_const_offset), &const_ptr);
    }
    if (metrics.method_i2i_offset >= 0) {
        read_safe(m + static_cast<std::uintptr_t>(metrics.method_i2i_offset), &i2i);
    }
    if (metrics.method_interpreted_offset >= 0) {
        read_safe(m + static_cast<std::uintptr_t>(metrics.method_interpreted_offset), &from_interp);
    }

    guard_interpreter_entry_once(i2i);
    guard_interpreter_entry_once(from_interp);

    std::uint64_t bc_hash = 0;
    std::uint16_t bc_size = 0;
    std::array<std::uint8_t, 16> bc_head{};
    std::size_t bc_head_len = 0;
    if (const_ptr >= 0x10000) {
        hash_const_method_bytecode(const_ptr, &bc_hash, &bc_size, bc_head.data(), &bc_head_len);
    }

    std::uintptr_t code = 0;
    std::uintptr_t from_compiled = 0;
    std::uintptr_t vep = 0;
    std::array<std::uint8_t, 32> bytes{};
    bool has_compiled = false;
    if (read_safe(m + static_cast<std::uintptr_t>(metrics.method_code_offset), &code) && code >= 0x10000
            && read_safe(m + static_cast<std::uintptr_t>(metrics.method_compiled_offset), &from_compiled)
            && from_compiled >= 0x10000) {
        if (metrics.cm_verified_entry_offset >= 0) {
            read_safe(code + static_cast<std::uintptr_t>(metrics.cm_verified_entry_offset), &vep);
        }
        if ((vep < 0x10000 || !inside_code_cache(vep))
                && from_compiled >= code && from_compiled < code + 0x10000
                && inside_code_cache(from_compiled)) {
            vep = from_compiled;
        }
        if (vep >= 0x10000 && inside_code_cache(vep)
                && read_mem_safe(vep, bytes.data(), bytes.size())
                && !is_detour_prologue(bytes.data(), bytes.size())) {
            has_compiled = true;
        }
    }

    if (const_ptr < 0x10000 && i2i < 0x10000 && !has_compiled) {
        return -3;
    }

    std::lock_guard<std::mutex> lock(pin_mutex);
    for (auto& entry : pinned_nmethods) {
        if (entry.method_ptr == m) {
            if (const_ptr >= 0x10000) entry.expected_const = const_ptr;
            if (i2i >= 0x10000) entry.expected_i2i = i2i;
            if (from_interp >= 0x10000) entry.expected_from_interp = from_interp;
            if (bc_hash != 0) {
                entry.expected_bc_hash = bc_hash;
                entry.expected_bc_size = bc_size;
                entry.expected_bc_head = bc_head;
                entry.expected_bc_head_len = bc_head_len;
            }
            if (has_compiled) {
                entry.expected_code = code;
                entry.expected_from_compiled = from_compiled;
                entry.expected_vep = vep;
                entry.expected_vep_bytes = bytes;
                entry.has_compiled = true;
            }
            return has_compiled ? 2 : 1;
        }
    }
    if (pinned_nmethods.size() >= 256) return -8;
    PinnedNMethod rec{};
    rec.method_ptr = m;
    rec.expected_const = const_ptr;
    rec.expected_i2i = i2i;
    rec.expected_from_interp = from_interp;
    rec.expected_code = code;
    rec.expected_from_compiled = from_compiled;
    rec.expected_vep = vep;
    rec.expected_vep_bytes = bytes;
    rec.expected_bc_hash = bc_hash;
    rec.expected_bc_head = bc_head;
    rec.expected_bc_size = bc_size;
    rec.expected_bc_head_len = bc_head_len;
    rec.has_compiled = has_compiled;
    pinned_nmethods.push_back(rec);
    return has_compiled ? 2 : 1;
}

int verify_and_heal_pinned_methods(bool restore_cleared_code) {
    std::lock_guard<std::mutex> lock(pin_mutex);
    int healed = 0;
    for (auto& entry : pinned_nmethods) {
        if (!is_readable_range(entry.method_ptr, 88)) continue;
        bool changed_here = false;

        std::uintptr_t cur_const = 0;
        if (metrics.method_const_offset >= 0
                && read_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_const_offset), &cur_const)
                && entry.expected_const >= 0x10000 && cur_const != entry.expected_const) {
            if (write_mem_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_const_offset),
                        &entry.expected_const, sizeof(entry.expected_const))) {
                changed_here = true;
            }
        }

        bool bc_intact = true;
        if (entry.expected_bc_hash != 0 && entry.expected_const >= 0x10000
                && (cur_const == entry.expected_const || cur_const == 0)) {
            std::uint64_t cur_bc_hash = 0;
            std::uint16_t cur_bc_size = 0;
            std::array<std::uint8_t, 16> cur_bc_head{};
            std::size_t cur_bc_head_len = 0;
            if (hash_const_method_bytecode(entry.expected_const, &cur_bc_hash, &cur_bc_size,
                        cur_bc_head.data(), &cur_bc_head_len)) {
                if (cur_bc_size != entry.expected_bc_size || cur_bc_hash != entry.expected_bc_hash) {
                    bc_intact = false;
                    if (entry.expected_bc_head_len > 0 && cur_bc_head_len >= entry.expected_bc_head_len
                            && std::memcmp(cur_bc_head.data(), entry.expected_bc_head.data(),
                                entry.expected_bc_head_len) != 0
                            && metrics.const_method_size > 0) {
                        const std::uintptr_t bc_addr = entry.expected_const + metrics.const_method_size;
                        if (write_mem_safe(bc_addr, entry.expected_bc_head.data(), entry.expected_bc_head_len)) {
                            changed_here = true;
                        } else if (is_readable_range(bc_addr, entry.expected_bc_head_len)) {
                            PVOID prot_base = reinterpret_cast<PVOID>(bc_addr);
                            SIZE_T prot_sz = entry.expected_bc_head_len;
                            ULONG old_prot = 0;
                            if (direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(),
                                    &prot_base, &prot_sz, PAGE_READWRITE, &old_prot) >= 0) {
                                std::memcpy(reinterpret_cast<void*>(bc_addr), entry.expected_bc_head.data(),
                                        entry.expected_bc_head_len);
                                PVOID restore_base = prot_base;
                                SIZE_T restore_sz = prot_sz;
                                ULONG dummy_prot = 0;
                                direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(),
                                        &restore_base, &restore_sz, old_prot, &dummy_prot);
                                changed_here = true;
                            }
                        }
                    }
                }
            }
        }

        std::uintptr_t cur_i2i = 0;
        if (metrics.method_i2i_offset >= 0 && entry.expected_i2i >= 0x10000
                && read_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_i2i_offset), &cur_i2i)
                && cur_i2i != entry.expected_i2i && inside_code_cache(entry.expected_i2i)) {
            if (write_mem_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_i2i_offset),
                        &entry.expected_i2i, sizeof(entry.expected_i2i))) {
                changed_here = true;
            }
        }
        std::uintptr_t cur_from_interp = 0;
        if (metrics.method_interpreted_offset >= 0 && entry.expected_from_interp >= 0x10000
                && read_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_interpreted_offset),
                        &cur_from_interp)
                && cur_from_interp != entry.expected_from_interp && inside_code_cache(entry.expected_from_interp)) {
            if (write_mem_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_interpreted_offset),
                        &entry.expected_from_interp, sizeof(entry.expected_from_interp))) {
                changed_here = true;
            }
        }

        std::uintptr_t cur_code = 0;
        std::uintptr_t cur_from = 0;
        if (!read_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_code_offset), &cur_code)) {
            if (changed_here) ++healed;
            continue;
        }
        read_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_compiled_offset), &cur_from);

        // Attach newly compiled nmethod cleanly (only if ConstMethod and its bytecodes were not tampered).
        const bool const_intact = (entry.expected_const < 0x10000 || cur_const == entry.expected_const) && bc_intact;
        if (cur_code >= 0x10000 && cur_code != entry.expected_code && const_intact) {
            std::uintptr_t new_vep = 0;
            if (metrics.cm_verified_entry_offset >= 0) {
                read_safe(cur_code + static_cast<std::uintptr_t>(metrics.cm_verified_entry_offset), &new_vep);
            }
            if ((new_vep < 0x10000 || !inside_code_cache(new_vep))
                    && cur_from >= cur_code && cur_from < cur_code + 0x10000
                    && inside_code_cache(cur_from)) {
                new_vep = cur_from;
            }
            std::array<std::uint8_t, 32> new_bytes{};
            if (new_vep >= 0x10000 && inside_code_cache(new_vep)
                    && read_mem_safe(new_vep, new_bytes.data(), new_bytes.size())
                    && !is_detour_prologue(new_bytes.data(), new_bytes.size())) {
                entry.expected_code = cur_code;
                entry.expected_from_compiled = cur_from;
                entry.expected_vep = new_vep;
                entry.expected_vep_bytes = new_bytes;
                entry.has_compiled = true;
            }
            if (changed_here) ++healed;
            continue;
        }

        if (!entry.has_compiled || (cur_code == 0 && !restore_cleared_code && const_intact)) {
            if (changed_here) ++healed;
            continue;
        }
        if (!inside_code_cache(entry.expected_vep)) {
            if (changed_here) ++healed;
            continue;
        }
        std::array<std::uint8_t, 32> cur_vep_bytes{};
        if (!read_mem_safe(entry.expected_vep, cur_vep_bytes.data(), cur_vep_bytes.size())) {
            if (changed_here) ++healed;
            continue;
        }
        // Safety invariant: tail bytes [16..31] must match verbatim so we never heal into a swept/reused CodeCache block,
        // while restoring [0..15] covers 5B E9, 6B/14B FF25, 12B 48B8..FFE0, and 13B 49BB..41FFE3 inline detours.
        if (std::memcmp(cur_vep_bytes.data() + 16, entry.expected_vep_bytes.data() + 16, 16) != 0) {
            if (changed_here) ++healed;
            continue;
        }
        if (std::memcmp(cur_vep_bytes.data(), entry.expected_vep_bytes.data(), 16) != 0) {
            if (write_exec_bytes(entry.expected_vep, entry.expected_vep_bytes.data(), 16)) {
                changed_here = true;
            }
        }
        if (cur_code == 0 && (restore_cleared_code || !const_intact)) {
            if (write_mem_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_code_offset),
                        &entry.expected_code, sizeof(entry.expected_code))) {
                changed_here = true;
            }
        }
        if (cur_from != entry.expected_from_compiled
                && (cur_code == entry.expected_code || (cur_code == 0 && (restore_cleared_code || !const_intact)))) {
            if (write_mem_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_compiled_offset),
                        &entry.expected_from_compiled, sizeof(entry.expected_from_compiled))) {
                changed_here = true;
            }
        }
        if (changed_here) ++healed;
    }
    if (healed > 0) {
        pinned_nmethod_heals.fetch_add(static_cast<std::uint32_t>(healed), std::memory_order_relaxed);
    }
    return healed;
}

namespace {

struct PinnedVtableSlot {
    std::uintptr_t slot_addr{0};
    std::uintptr_t expected_method{0};
    std::uintptr_t expected_const{0};
    std::uintptr_t expected_holder{0};
};

struct PinnedVtable {
    std::uintptr_t ik{0};
    std::vector<PinnedVtableSlot> slots;
};

struct PinnedCpCache {
    std::uintptr_t ik{0};
    std::uintptr_t cpc{0};
    std::vector<PinnedVtableSlot> slots;
};

std::vector<PinnedVtable> pinned_vtables;
std::vector<PinnedCpCache> pinned_cpcaches;

std::uintptr_t read_method_const_ptr(std::uintptr_t method_ptr) {
    if (method_ptr < 0x10000 || metrics.method_const_offset < 0) return 0;
    std::uintptr_t cm = 0;
    return read_safe(method_ptr + static_cast<std::uintptr_t>(metrics.method_const_offset), &cm)
            && cm >= 0x10000 ? cm : 0;
}

std::uintptr_t read_const_holder_ptr(std::uintptr_t const_method_ptr) {
    if (const_method_ptr < 0x10000 || metrics.const_constants_offset < 0
            || metrics.cp_pool_holder_offset < 0) {
        return 0;
    }
    std::uintptr_t cp = 0;
    if (!read_safe(const_method_ptr + static_cast<std::uintptr_t>(metrics.const_constants_offset), &cp)
            || cp < 0x10000) {
        return 0;
    }
    std::uintptr_t holder = 0;
    return read_safe(cp + static_cast<std::uintptr_t>(metrics.cp_pool_holder_offset), &holder)
            && holder >= 0x10000 ? holder : 0;
}

bool is_pinned_method_live(const PinnedVtableSlot& slot) {
    if (!is_readable_range(slot.expected_method, 64)) return false;
    if (metrics.method_access_flags_offset >= 0) {
        const std::int64_t af_off = metrics.method_access_flags_offset
                + (metrics.af_flags_offset > 0 ? metrics.af_flags_offset : 0);
        std::uint32_t flags = 0;
        if (!read_safe(slot.expected_method + static_cast<std::uintptr_t>(af_off), &flags)
                || (flags & 0x00070000U) != 0) {
            return false;
        }
    }
    if (metrics.method_const_offset >= 0 && slot.expected_const >= 0x10000) {
        if (read_method_const_ptr(slot.expected_method) != slot.expected_const) {
            return false;
        }
        if (metrics.const_constants_offset >= 0 && metrics.cp_pool_holder_offset >= 0
                && slot.expected_holder >= 0x10000
                && read_const_holder_ptr(slot.expected_const) != slot.expected_holder) {
            return false;
        }
    }
    return true;
}

}  // namespace

int pin_klass_vtable(JNIEnv* jni, jvmtiEnv* env, jclass cls) {
    if (jni == nullptr || env == nullptr || cls == nullptr) return 0;
    if (metrics.instance_klass_size == 0 || metrics.klass_vtable_len_offset < 0) return 0;
    const std::uintptr_t ik = resolve_instance_klass_for_jclass(jni, env, cls);
    if (ik == 0) return 0;
    std::int32_t vtable_len = 0;
    if (!read_safe(ik + static_cast<std::uintptr_t>(metrics.klass_vtable_len_offset), &vtable_len)
            || vtable_len <= 0 || vtable_len > 4096) {
        return 0;
    }
    const std::uintptr_t vtable_base = ik + static_cast<std::uintptr_t>(metrics.instance_klass_size);
    if (!is_readable_range(vtable_base, static_cast<std::size_t>(vtable_len) * sizeof(void*))) {
        return 0;
    }

    std::vector<PinnedVtableSlot> slots;
    slots.reserve(static_cast<std::size_t>(vtable_len));
    for (std::int32_t i = 0; i < vtable_len; ++i) {
        const std::uintptr_t slot_addr = vtable_base + static_cast<std::uintptr_t>(i) * sizeof(void*);
        std::uintptr_t method_ptr = 0;
        if (read_safe(slot_addr, &method_ptr) && method_ptr >= 0x10000
                && is_readable_range(method_ptr, 64)) {
            const std::uintptr_t expected_const = read_method_const_ptr(method_ptr);
            const std::uintptr_t expected_holder = read_const_holder_ptr(expected_const);
            slots.push_back({slot_addr, method_ptr, expected_const, expected_holder});
        }
    }
    if (slots.empty()) return 0;

    std::lock_guard<std::mutex> lock(pin_mutex);
    for (auto& existing : pinned_vtables) {
        if (existing.ik == ik) {
            existing.slots = std::move(slots);
            return static_cast<int>(existing.slots.size());
        }
    }
    pinned_vtables.push_back({ik, std::move(slots)});
    return static_cast<int>(pinned_vtables.back().slots.size());
}

int verify_and_heal_pinned_vtables() {
    std::lock_guard<std::mutex> lock(pin_mutex);
    int healed = 0;
    for (const auto& pv : pinned_vtables) {
        if (!is_readable_range(pv.ik, 64)) continue;
        for (const auto& slot : pv.slots) {
            std::uintptr_t cur = 0;
            if (!read_safe(slot.slot_addr, &cur) || cur == slot.expected_method) continue;
            if (!is_pinned_method_live(slot)
                    || !is_writable_range(slot.slot_addr, sizeof(void*))) {
                continue;
            }
            InterlockedExchangePointer(reinterpret_cast<PVOID volatile*>(slot.slot_addr),
                    reinterpret_cast<PVOID>(slot.expected_method));
            ++healed;
        }
    }
    if (healed > 0) {
        atomic_vtable_heals.fetch_add(static_cast<std::uint64_t>(healed), std::memory_order_relaxed);
    }
    return healed;
}

int pin_klass_cpcache(JNIEnv* jni, jvmtiEnv* env, jclass cls) {
    if (jni == nullptr || env == nullptr || cls == nullptr) return 0;
    if (metrics.klass_constants_offset < 0 || metrics.cp_cache_offset < 0
            || metrics.cpc_length_offset < 0 || metrics.cpc_entry_indices_offset < 0
            || metrics.cpc_entry_f1_offset < 0 || metrics.cpc_entry_f2_offset < 0
            || metrics.cp_cache_size == 0 || metrics.cp_cache_entry_size == 0) {
        return 0;
    }
    const std::uintptr_t ik = resolve_instance_klass_for_jclass(jni, env, cls);
    if (ik == 0) return 0;
    std::uintptr_t cp = 0;
    std::uintptr_t cpc = 0;
    if (!read_safe(ik + static_cast<std::uintptr_t>(metrics.klass_constants_offset), &cp) || cp < 0x10000) return 0;
    if (!read_safe(cp + static_cast<std::uintptr_t>(metrics.cp_cache_offset), &cpc) || cpc < 0x10000) return 0;
    std::int32_t len = 0;
    if (!read_safe(cpc + static_cast<std::uintptr_t>(metrics.cpc_length_offset), &len)
            || len <= 0 || len > 16384) {
        return 0;
    }
    const std::uintptr_t base = cpc + static_cast<std::uintptr_t>(metrics.cp_cache_size);
    const std::size_t bytes_span = static_cast<std::size_t>(len) * metrics.cp_cache_entry_size;
    if (!is_readable_range(base, bytes_span)) return 0;

    auto is_invoke_bc = [](std::uint8_t bc) -> bool {
        return bc == 0xB6 || bc == 0xB7 || bc == 0xB8 || bc == 0xB9;
    };
    std::vector<PinnedVtableSlot> slots;
    slots.reserve(static_cast<std::size_t>(len));
    auto maybe_record_slot = [&](std::uintptr_t slot_addr) {
        std::uintptr_t method_ptr = 0;
        if (!read_safe(slot_addr, &method_ptr) || method_ptr < 0x10000
                || !is_readable_range(method_ptr, 64)) {
            return;
        }
        const std::uintptr_t expected_const = read_method_const_ptr(method_ptr);
        const std::uintptr_t expected_holder = read_const_holder_ptr(expected_const);
        if (expected_const < 0x10000 || expected_holder < 0x10000) {
            return;
        }
        slots.push_back({slot_addr, method_ptr, expected_const, expected_holder});
    };
    for (std::int32_t i = 0; i < len; ++i) {
        const std::uintptr_t entry = base + static_cast<std::uintptr_t>(i) * metrics.cp_cache_entry_size;
        std::uintptr_t indices = 0;
        if (!read_safe(entry + static_cast<std::uintptr_t>(metrics.cpc_entry_indices_offset), &indices)) {
            continue;
        }
        const std::uint8_t bc1 = static_cast<std::uint8_t>((indices >> 16) & 0xFFU);
        const std::uint8_t bc2 = static_cast<std::uint8_t>((indices >> 24) & 0xFFU);
        if (!is_invoke_bc(bc1) && !is_invoke_bc(bc2)) {
            continue;
        }
        if (bc1 == 0xB7 || bc1 == 0xB8 || bc2 == 0xB7 || bc2 == 0xB8) {
            maybe_record_slot(entry + static_cast<std::uintptr_t>(metrics.cpc_entry_f1_offset));
        }
        if (bc1 == 0xB6 || bc2 == 0xB6 || bc1 == 0xB9 || bc2 == 0xB9) {
            maybe_record_slot(entry + static_cast<std::uintptr_t>(metrics.cpc_entry_f2_offset));
        }
    }
    if (slots.empty()) return 0;

    std::lock_guard<std::mutex> lock(pin_mutex);
    for (auto& existing : pinned_cpcaches) {
        if (existing.ik == ik) {
            if (existing.cpc != cpc) {
                existing.cpc = cpc;
                existing.slots = std::move(slots);
                return static_cast<int>(existing.slots.size());
            }
            for (const auto& candidate : slots) {
                bool found = false;
                for (const auto& cur : existing.slots) {
                    if (cur.slot_addr == candidate.slot_addr) {
                        found = true;
                        break;
                    }
                }
                if (!found && existing.slots.size() < 4096) {
                    existing.slots.push_back(candidate);
                }
            }
            return static_cast<int>(existing.slots.size());
        }
    }
    if (pinned_cpcaches.size() >= 64) return 0;
    pinned_cpcaches.push_back({ik, cpc, std::move(slots)});
    return static_cast<int>(pinned_cpcaches.back().slots.size());
}

int verify_and_heal_pinned_cpcaches() {
    std::lock_guard<std::mutex> lock(pin_mutex);
    int healed = 0;
    for (const auto& pc : pinned_cpcaches) {
        if (!is_readable_range(pc.ik, 64) || !is_readable_range(pc.cpc, 16)) continue;
        for (const auto& slot : pc.slots) {
            std::uintptr_t cur = 0;
            if (!read_safe(slot.slot_addr, &cur) || cur == slot.expected_method) continue;
            if (!is_pinned_method_live(slot)
                    || !is_writable_range(slot.slot_addr, sizeof(void*))) {
                continue;
            }
            InterlockedExchangePointer(reinterpret_cast<PVOID volatile*>(slot.slot_addr),
                    reinterpret_cast<PVOID>(slot.expected_method));
            ++healed;
        }
    }
    if (healed > 0) {
        atomic_cpcache_heals.fetch_add(static_cast<std::uint64_t>(healed), std::memory_order_relaxed);
    }
    return healed;
}

std::uintptr_t resolve_oop_field_addr(JNIEnv*, jobject obj, jfieldID fid) {
    if (is_zgc_active() || obj == nullptr || fid == nullptr) return 0;
    std::uintptr_t oop = 0;
    if (!read_safe(reinterpret_cast<std::uintptr_t>(obj), &oop) || oop < 0x10000) return 0;
    if (!is_readable_range(oop, 16)) return 0;
    // HotSpot jfieldID encodes (byte_offset << 2) | 2 for instance fields.
    const std::uintptr_t offset = reinterpret_cast<std::uintptr_t>(fid) >> 2;
    if (offset < 8 || offset > 4096) return 0;
    return oop + offset;
}

void snapshot_pin_and_sweep_metrics(std::uint32_t* hidden_sweeps_out, std::uint32_t* pinned_count_out,
        std::uint32_t* pinned_heals_out) {
    if (hidden_sweeps_out != nullptr) *hidden_sweeps_out = hidden_method_sweeps.load(std::memory_order_relaxed);
    if (pinned_heals_out != nullptr) *pinned_heals_out = pinned_nmethod_heals.load(std::memory_order_relaxed);
    if (pinned_count_out != nullptr) {
        std::lock_guard<std::mutex> lock(pin_mutex);
        *pinned_count_out = static_cast<std::uint32_t>(pinned_nmethods.size());
    }
}

void record_bp_hit() {
    std::lock_guard<std::mutex> lock(state_mutex);
    ++metrics.bp_hits;
}

void register_owned_env(jvmtiEnv* env) {
    extra_owned_env.store(env, std::memory_order_release);
}

void disable_owned_env_healing() {
    owned_env_healing_active.store(false, std::memory_order_release);
}

std::uintptr_t resolve_method_ptr_from_id(jmethodID mid) {
    return resolve_method_ptr(mid);
}

std::uintptr_t resolve_instance_klass(JNIEnv* jni, jvmtiEnv* env, jclass cls) {
    return resolve_instance_klass_for_jclass(jni, env, cls);
}

jvmtiEnv* get_tracked_primary_env() {
    std::lock_guard<std::mutex> lock(state_mutex);
    return tracked_primary_env;
}

bool read_mem_safe(std::uintptr_t address, void* out, std::size_t size) {
    if (out == nullptr || !is_readable_range(address, size)) return false;
    std::memcpy(out, reinterpret_cast<const void*>(address), size);
    return true;
}

bool write_mem_safe(std::uintptr_t address, const void* in, std::size_t size) {
    if (in == nullptr || !is_writable_range(address, size)) return false;
    std::memcpy(reinterpret_cast<void*>(address), in, size);
    return true;
}

bool lock_method_metaspace(jmethodID mid, bool lock) {
    if (mid == nullptr || metrics.method_const_offset < 0
            || metrics.const_code_size_offset < 0 || metrics.const_method_size == 0) {
        return false;
    }
    const std::uintptr_t m = resolve_method_ptr(mid);
    if (m == 0) return false;
    std::uintptr_t cm = 0;
    if (!read_safe(m + static_cast<std::uintptr_t>(metrics.method_const_offset), &cm) || cm < 0x10000) {
        return false;
    }
    std::uint16_t code_size = 0;
    if (!read_safe(cm + static_cast<std::uintptr_t>(metrics.const_code_size_offset), &code_size) || code_size == 0) {
        return false;
    }
    const std::uintptr_t bc_addr = cm + metrics.const_method_size;
    return platform::lock_metaspace_range(bc_addr, code_size, lock);
}

namespace {

struct RecordedNativeBind {
    jmethodID mid{nullptr};
    std::uintptr_t method_ptr{0};
    std::uintptr_t address{0};
    char decl_internal[192]{};
};

struct TrappedKlassEntry {
    jclass cls_ref{nullptr};
};

struct TrappedMethodEntry {
    jclass decl_cls_ref{nullptr};
    jmethodID mid{nullptr};
    std::string sig;
};

std::mutex native_bind_mutex;
std::vector<RecordedNativeBind> recorded_native_binds;
std::vector<TrappedKlassEntry> trapped_klasses;
std::vector<TrappedMethodEntry> trapped_methods;

void ascii_lower_copy(const char* src, char* dst, std::size_t cap) {
    if (cap == 0) return;
    std::size_t i = 0;
    if (src != nullptr) {
        for (; src[i] != '\0' && i + 1 < cap; ++i) {
            char c = src[i];
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
            dst[i] = c;
        }
    }
    dst[i] = '\0';
}

bool contains_ascii_ci(const char* hay, const char* needle) {
    if (hay == nullptr || needle == nullptr) return false;
    char low[256]{};
    ascii_lower_copy(hay, low, sizeof(low));
    return std::strstr(low, needle) != nullptr;
}

bool is_benign_native_address(std::uintptr_t addr) {
    if (addr < 0x10000 || inside_jvm(addr)) return true;
    const auto wg = platform::snapshot_metrics();
    if (wg.core_base != 0 && addr >= wg.core_base && addr < wg.core_base + wg.core_size) {
        return true;
    }
    HMODULE mod = nullptr;
    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCSTR>(addr), &mod) || mod == nullptr) {
        return false;  // Anonymous executable memory (manual-mapped / hidden native).
    }
    char path[MAX_PATH]{};
    const DWORD len = GetModuleFileNameA(mod, path, MAX_PATH);
    if (len == 0) return false;
    char low[MAX_PATH]{};
    ascii_lower_copy(path, low, sizeof(low));
    static constexpr const char* kAllowSubstrings[] = {
        "\\windows\\system32\\", "\\windows\\syswow64\\", "\\windows\\winsxs\\",
        "\\java.dll", "\\net.dll", "\\nio.dll", "\\zip.dll", "\\verify.dll",
        "\\jimage.dll", "\\management", "\\sunmscapi.dll", "\\awt.dll",
        "\\fontmanager.dll", "\\freetype.dll", "\\lcms.dll", "\\jsound.dll",
        "\\extnet.dll", "\\instrument.dll", "\\attach.dll", "\\prefs.dll",
        "\\glfw.dll", "\\lwjgl", "\\openal", "\\jemalloc.dll", "\\stb.dll",
        "\\tinyfd.dll", "\\shaderc", "\\sapi.dll", "\\opengl32.dll",
        "\\nvoglv", "\\atio6axx", "\\ig", "\\vulkan",
    };
    for (const char* sub : kAllowSubstrings) {
        if (std::strstr(low, sub) != nullptr) return true;
    }
    return false;
}

std::uintptr_t acquire_stub_for_desc(const char* sig) {
    if (sig == nullptr) return direct_syscall::acquire_leaf_void_stub();
    const char* rp = std::strrchr(sig, ')');
    if (rp == nullptr || rp[1] == '\0') return direct_syscall::acquire_leaf_void_stub();
    const char ret = rp[1];
    if (ret == 'V') return direct_syscall::acquire_leaf_void_stub();
    if (ret == 'F' || ret == 'D') return direct_syscall::acquire_leaf_float_zero_stub();
    return direct_syscall::acquire_leaf_int_stub(0);
}

bool patch_native_method_slot(jvmtiEnv* env, jmethodID mid, std::uintptr_t known_fn_addr,
        std::uintptr_t stub_addr) {
    if (mid == nullptr || stub_addr == 0) return false;
    const std::uintptr_t m = resolve_method_ptr(mid);
    if (m == 0 || !is_readable_range(m, 160)) return false;

    bool patched = false;
    if (known_fn_addr >= 0x10000) {
        for (std::size_t off = 0; off + sizeof(void*) <= 192; off += sizeof(void*)) {
            std::uintptr_t val = 0;
            if (read_safe(m + off, &val) && val == known_fn_addr) {
                if (write_mem_safe(m + off, &stub_addr, sizeof(stub_addr))) {
                    patched = true;
                }
            }
        }
    }
    if (metrics.method_compiled_offset >= 0) {
        if (write_mem_safe(m + static_cast<std::uintptr_t>(metrics.method_compiled_offset),
                    &stub_addr, sizeof(stub_addr))) {
            patched = true;
        }
    }
    if (patched) {
        char* mname = nullptr;
        char* mdesc = nullptr;
        if (env != nullptr && env->GetMethodName(mid, &mname, &mdesc, nullptr) == JVMTI_ERROR_NONE) {
            direct_neutralize_single_method(nullptr, env, mid, mdesc);
        }
        if (mname != nullptr && env != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mname));
        if (mdesc != nullptr && env != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mdesc));
    }
    return patched;
}

}  // namespace

void on_native_method_bind(JNIEnv* jni, jvmtiEnv* env, jmethodID mid, void* address,
        void** new_address_ptr, bool package_already_muted) {
    if (jni == nullptr || env == nullptr || mid == nullptr || address == nullptr) return;
    const auto addr = reinterpret_cast<std::uintptr_t>(address);
    if (is_benign_native_address(addr)) return;

    jclass decl = nullptr;
    if (env->GetMethodDeclaringClass(mid, &decl) != JVMTI_ERROR_NONE || decl == nullptr) return;
    char* sig = nullptr;
    const bool got_sig = env->GetClassSignature(decl, &sig, nullptr) == JVMTI_ERROR_NONE && sig != nullptr;
    jni->DeleteLocalRef(decl);

    char internal[192]{};
    if (got_sig) {
        const std::size_t len = std::strlen(sig);
        if (len > 2 && sig[0] == 'L' && sig[len - 1] == ';') {
            const std::size_t copy_len = std::min<std::size_t>(len - 2, sizeof(internal) - 1);
            std::memcpy(internal, sig + 1, copy_len);
            internal[copy_len] = '\0';
        }
        env->Deallocate(reinterpret_cast<unsigned char*>(sig));
    }

    if (package_already_muted && new_address_ptr != nullptr) {
        char* mdesc = nullptr;
        env->GetMethodName(mid, nullptr, &mdesc, nullptr);
        const std::uintptr_t stub = acquire_stub_for_desc(mdesc);
        if (mdesc != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mdesc));
        if (stub != 0) {
            *new_address_ptr = reinterpret_cast<void*>(stub);
            platform::freeze_foreign_module_threads(addr);
        }
        return;
    }

    std::lock_guard<std::mutex> lock(native_bind_mutex);
    for (auto& existing : recorded_native_binds) {
        if (existing.mid == mid) {
            existing.address = addr;
            existing.method_ptr = resolve_method_ptr(mid);
            return;
        }
    }
    if (recorded_native_binds.size() < 512) {
        RecordedNativeBind rec{};
        rec.mid = mid;
        rec.method_ptr = resolve_method_ptr(mid);
        rec.address = addr;
        std::memcpy(rec.decl_internal, internal, sizeof(rec.decl_internal));
        recorded_native_binds.push_back(rec);
    }
}

int neutralize_foreign_native_methods(JNIEnv* jni, jvmtiEnv* env, jclass target_cls, const char* pkg_prefix) {
    if (jni == nullptr || env == nullptr) return 0;
    char internal_prefix[192]{};
    if (pkg_prefix != nullptr && *pkg_prefix != '\0') {
        std::size_t i = 0;
        for (; pkg_prefix[i] != '\0' && i + 1 < sizeof(internal_prefix); ++i) {
            internal_prefix[i] = (pkg_prefix[i] == '.') ? '/' : pkg_prefix[i];
        }
        internal_prefix[i] = '\0';
    }

    int count = 0;
    std::vector<RecordedNativeBind> matched;
    {
        std::lock_guard<std::mutex> lock(native_bind_mutex);
        for (const auto& rec : recorded_native_binds) {
            if (is_benign_native_address(rec.address)) continue;
            bool hit = (internal_prefix[0] != '\0' && std::strncmp(rec.decl_internal, internal_prefix, std::strlen(internal_prefix)) == 0);
            if (!hit && target_cls != nullptr && rec.mid != nullptr) {
                jclass decl = nullptr;
                if (env->GetMethodDeclaringClass(rec.mid, &decl) == JVMTI_ERROR_NONE && decl != nullptr) {
                    hit = (jni->IsSameObject(decl, target_cls) == JNI_TRUE);
                    jni->DeleteLocalRef(decl);
                }
            }
            if (hit) matched.push_back(rec);
        }
    }
    for (const auto& rec : matched) {
        char* mdesc = nullptr;
        env->GetMethodName(rec.mid, nullptr, &mdesc, nullptr);
        const std::uintptr_t stub = acquire_stub_for_desc(mdesc);
        if (mdesc != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mdesc));
        if (patch_native_method_slot(env, rec.mid, rec.address, stub)) {
            ++count;
            platform::freeze_foreign_module_threads(rec.address);
        }
    }
    if (target_cls != nullptr) {
        jmethodID* methods = nullptr;
        jint mcnt = 0;
        if (env->GetClassMethods(target_cls, &mcnt, &methods) == JVMTI_ERROR_NONE && methods != nullptr) {
            for (jint i = 0; i < mcnt; ++i) {
                jint mods = 0;
                if (env->GetMethodModifiers(methods[i], &mods) != JVMTI_ERROR_NONE || (mods & 0x0100 /*ACC_NATIVE*/) == 0) {
                    continue;
                }
                char* mdesc = nullptr;
                env->GetMethodName(methods[i], nullptr, &mdesc, nullptr);
                const std::uintptr_t stub = acquire_stub_for_desc(mdesc);
                if (mdesc != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mdesc));
                if (patch_native_method_slot(env, methods[i], 0, stub)) {
                    ++count;
                }
            }
            env->Deallocate(reinterpret_cast<unsigned char*>(methods));
        }
    }
    return count;
}

int scrub_native_fields_via_vmstructs(JNIEnv* jni, jvmtiEnv* env, jobject target_obj) {
    if (jni == nullptr || env == nullptr || target_obj == nullptr) return 0;
    std::uintptr_t oop = 0;
    if (!read_safe(reinterpret_cast<std::uintptr_t>(target_obj), &oop) || oop < 0x10000
            || !is_readable_range(oop, 16)) {
        return 0;
    }
    int scrubbed = 0;
    jclass cur = jni->GetObjectClass(target_obj);
    while (cur != nullptr) {
        char* csig = nullptr;
        bool engine_pkg = false;
        if (env->GetClassSignature(cur, &csig, nullptr) == JVMTI_ERROR_NONE && csig != nullptr) {
            engine_pkg = (std::strncmp(csig, "Ljava/", 6) == 0
                    || std::strncmp(csig, "Lnet/minecraft/", 15) == 0
                    || std::strncmp(csig, "Lnet/minecraftforge/", 20) == 0
                    || std::strncmp(csig, "Lscorn/noc/", 11) == 0);
            env->Deallocate(reinterpret_cast<unsigned char*>(csig));
        }
        if (engine_pkg) {
            jni->DeleteLocalRef(cur);
            break;
        }
        jfieldID* fids = nullptr;
        jint fcnt = 0;
        if (env->GetClassFields(cur, &fcnt, &fids) == JVMTI_ERROR_NONE && fids != nullptr) {
            for (jint i = 0; i < fcnt; ++i) {
                jint fmods = 0;
                if (env->GetFieldModifiers(cur, fids[i], &fmods) != JVMTI_ERROR_NONE || (fmods & 0x0008 /*ACC_STATIC*/) != 0) {
                    continue;
                }
                char* fname = nullptr;
                char* fsig = nullptr;
                if (env->GetFieldName(cur, fids[i], &fname, &fsig, nullptr) == JVMTI_ERROR_NONE
                        && fname != nullptr && fsig != nullptr) {
                    const std::uintptr_t faddr = resolve_oop_field_addr(jni, target_obj, fids[i]);
                    if (faddr != 0) {
                        if (fsig[0] == 'F' && (contains_ascii_ci(fname, "health") || contains_ascii_ci(fname, "hp")
                                || contains_ascii_ci(fname, "shield") || contains_ascii_ci(fname, "barrier"))) {
                            float z = 0.0F;
                            if (write_mem_safe(faddr, &z, sizeof(z))) ++scrubbed;
                        } else if (fsig[0] == 'D' && (contains_ascii_ci(fname, "health") || contains_ascii_ci(fname, "hp")
                                || contains_ascii_ci(fname, "shield") || contains_ascii_ci(fname, "barrier"))) {
                            double z = 0.0;
                            if (write_mem_safe(faddr, &z, sizeof(z))) ++scrubbed;
                        } else if (fsig[0] == 'Z' && (contains_ascii_ci(fname, "dead") || contains_ascii_ci(fname, "killed")
                                || contains_ascii_ci(fname, "removed"))) {
                            std::uint8_t t = 1;
                            if (write_mem_safe(faddr, &t, sizeof(t))) ++scrubbed;
                        } else if (fsig[0] == 'Z' && (contains_ascii_ci(fname, "alive") || contains_ascii_ci(fname, "immortal")
                                || contains_ascii_ci(fname, "invul") || contains_ascii_ci(fname, "god")
                                || contains_ascii_ci(fname, "protect"))) {
                            std::uint8_t fval = 0;
                            if (write_mem_safe(faddr, &fval, sizeof(fval))) ++scrubbed;
                        } else if (fsig[0] == 'I' && (contains_ascii_ci(fname, "shield") || contains_ascii_ci(fname, "immortal")
                                || contains_ascii_ci(fname, "revive"))) {
                            std::int32_t z = 0;
                            if (write_mem_safe(faddr, &z, sizeof(z))) ++scrubbed;
                        }
                    }
                }
                if (fname != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(fname));
                if (fsig != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(fsig));
            }
            env->Deallocate(reinterpret_cast<unsigned char*>(fids));
        }
        jclass super_cls = jni->GetSuperclass(cur);
        jni->DeleteLocalRef(cur);
        cur = super_cls;
    }
    return scrubbed;
}

bool arm_oop_klass_trap(JNIEnv* jni, jvmtiEnv* env, jclass target_cls, bool enable) {
    if (jni == nullptr || env == nullptr || target_cls == nullptr) return false;
    std::lock_guard<std::mutex> lock(native_bind_mutex);
    if (!enable) {
        for (auto it = trapped_klasses.begin(); it != trapped_klasses.end();) {
            if (jni->IsSameObject(it->cls_ref, target_cls) == JNI_TRUE) {
                jni->DeleteGlobalRef(it->cls_ref);
                it = trapped_klasses.erase(it);
            } else {
                ++it;
            }
        }
        return true;
    }
    for (const auto& entry : trapped_klasses) {
        if (jni->IsSameObject(entry.cls_ref, target_cls) == JNI_TRUE) {
            return true;
        }
    }
    if (trapped_klasses.size() < 64) {
        auto gref = static_cast<jclass>(jni->NewGlobalRef(target_cls));
        if (gref != nullptr) {
            trapped_klasses.push_back({gref});
            direct_neutralize_klass_methods(jni, env, target_cls, JNI_FALSE);
            return true;
        }
    }
    return false;
}

void reinforce_trapped_klasses(JNIEnv* jni, jvmtiEnv* active) {
    if (jni == nullptr || active == nullptr) return;
    std::vector<jclass> locals;
    struct PendingMethodTrap {
        jclass cls{nullptr};
        jmethodID mid{nullptr};
        std::string sig;
    };
    std::vector<PendingMethodTrap> method_locals;
    {
        std::lock_guard<std::mutex> lock(native_bind_mutex);
        if (trapped_klasses.empty() && trapped_methods.empty()) return;
        for (const auto& entry : trapped_klasses) {
            if (entry.cls_ref != nullptr) {
                locals.push_back(static_cast<jclass>(jni->NewLocalRef(entry.cls_ref)));
            }
        }
        for (const auto& m_entry : trapped_methods) {
            if (m_entry.decl_cls_ref != nullptr && m_entry.mid != nullptr) {
                auto cref = static_cast<jclass>(jni->NewLocalRef(m_entry.decl_cls_ref));
                if (cref != nullptr) {
                    method_locals.push_back({cref, m_entry.mid, m_entry.sig});
                }
            }
        }
    }
    for (jclass c : locals) {
        if (c != nullptr) {
            direct_neutralize_klass_methods(jni, active, c, JNI_FALSE);
            jni->DeleteLocalRef(c);
        }
    }
    for (const auto& pm : method_locals) {
        direct_neutralize_single_method(jni, active, pm.mid, pm.sig.empty() ? nullptr : pm.sig.c_str());
        jni->DeleteLocalRef(pm.cls);
    }
}

bool arm_method_trap(JNIEnv* jni, jvmtiEnv* env, jclass decl_cls, jmethodID mid, const char* sig) {
    if (jni == nullptr || env == nullptr || decl_cls == nullptr || mid == nullptr) return false;
    {
        std::lock_guard<std::mutex> lock(native_bind_mutex);
        for (const auto& existing : trapped_methods) {
            if (existing.mid == mid) {
                return true;
            }
        }
        if (trapped_methods.size() >= 128) return false;
        auto gref = static_cast<jclass>(jni->NewGlobalRef(decl_cls));
        if (gref == nullptr) return false;
        trapped_methods.push_back({gref, mid, sig != nullptr && *sig != '\0' ? std::string(sig) : std::string("()V")});
    }
    direct_neutralize_single_method(jni, env, mid, sig);
    lock_method_metaspace(mid, true);
    return true;
}

void clear_method_traps(JNIEnv* jni) {
    std::lock_guard<std::mutex> lock(native_bind_mutex);
    if (jni != nullptr) {
        for (auto& entry : trapped_methods) {
            if (entry.decl_cls_ref != nullptr) {
                jni->DeleteGlobalRef(entry.decl_cls_ref);
            }
        }
    }
    trapped_methods.clear();
}

void clear_klass_traps(JNIEnv* jni) {
    std::lock_guard<std::mutex> lock(native_bind_mutex);
    if (jni != nullptr) {
        for (auto& entry : trapped_klasses) {
            if (entry.cls_ref != nullptr) {
                jni->DeleteGlobalRef(entry.cls_ref);
            }
        }
    }
    trapped_klasses.clear();
}

bool verify_and_sweep_offheap_instance(JNIEnv* jni, jvmtiEnv* env, jobject candidate) {
    if (jni == nullptr || env == nullptr || candidate == nullptr) return false;
    std::uintptr_t oop = 0;
    if (!read_safe(reinterpret_cast<std::uintptr_t>(candidate), &oop) || oop < 0x10000) return false;

    bool off_heap = false;
    if (metrics.heap_start != 0 && metrics.heap_end > metrics.heap_start) {
        if (oop < metrics.heap_start || oop >= metrics.heap_end) {
            off_heap = true;
        }
    } else {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(oop), &mbi, sizeof(mbi)) != sizeof(mbi)
                || mbi.State != MEM_COMMIT || mbi.Type == MEM_IMAGE) {
            off_heap = true;
        }
    }
    if (!off_heap) return false;

    jclass cls = jni->GetObjectClass(candidate);
    if (cls != nullptr) {
        direct_neutralize_klass_methods(jni, env, cls, JNI_TRUE);
        jni->DeleteLocalRef(cls);
    }
    return true;
}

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

void adopt_delayed_foreign_envs() {
    std::lock_guard<std::mutex> lock(state_mutex);
    if (!metrics.env_chain_ready || tracked_primary_env == nullptr) return;
    jvmtiEnv* w_env = tracked_weaver_env.load(std::memory_order_acquire);
    jvmtiEnv* t_env = tracked_tag_env.load(std::memory_order_acquire);
    jvmtiEnv* l_env = tracked_late_env.load(std::memory_order_acquire);
    jvmtiEnv* head = resolve_head_env(l_env != nullptr ? l_env : tracked_primary_env);
    std::uint32_t muted = 0;
    std::uint32_t stripped = 0;
    std::uint32_t foreign = 0;
    std::uint32_t shadowed = 0;
    const std::uint32_t count = walk_env_chain(head, tracked_primary_env, w_env, t_env, l_env,
            true, &muted, &stripped, &foreign, &shadowed);
    if (count > metrics.env_count) metrics.env_count = count;
    metrics.muted_envs += muted;
    metrics.stripped_envs += stripped;
    metrics.shadowed_envs += shadowed;
    metrics.foreign_env_detected = (foreign > 0) || metrics.attach_detected;
}

HiddenClassRetransformScope::HiddenClassRetransformScope(JNIEnv* jni, jvmtiEnv* env, jclass target_cls) {
    if (jni == nullptr || target_cls == nullptr || metrics.klass_access_flags_offset < 0) return;
    std::uintptr_t ik = 0;
    if (metrics.mirror_klass_offset >= 0) {
        std::uintptr_t oop = 0;
        if (read_safe(reinterpret_cast<std::uintptr_t>(target_cls), &oop) && oop >= 0x10000) {
            read_safe(oop + static_cast<std::uintptr_t>(metrics.mirror_klass_offset), &ik);
        }
    }
    if (ik < 0x10000 && env != nullptr) {
        ik = resolve_instance_klass_for_jclass(jni, env, target_cls);
    }
    if (ik < 0x10000) return;

    const std::uintptr_t af_off = static_cast<std::uintptr_t>(metrics.klass_access_flags_offset)
            + static_cast<std::uintptr_t>(metrics.af_flags_offset >= 0 ? metrics.af_flags_offset : 0);
    const std::uintptr_t addr = ik + af_off;
    std::int32_t flags = 0;
    if (!read_safe(addr, &flags)) return;
    constexpr std::uint32_t kJvmAccIsHiddenClass = 0x04000000u;
    if ((static_cast<std::uint32_t>(flags) & kJvmAccIsHiddenClass) == 0u) return;

    const std::int32_t cleared = static_cast<std::int32_t>(static_cast<std::uint32_t>(flags) & ~kJvmAccIsHiddenClass);
    noc::platform::ScopedSelfProtect auth;
    if (write_mem_safe(addr, &cleared, sizeof(cleared))) {
        flags_addr_ = addr;
        original_flags_ = flags;
        restored_flag_ = true;
        std::lock_guard<std::mutex> lock(state_mutex);
        ++metrics.hidden_unflags;
    } else {
        DWORD old_prot = 0;
        if (VirtualProtect(reinterpret_cast<LPVOID>(addr), sizeof(cleared), PAGE_READWRITE, &old_prot)) {
            std::memcpy(reinterpret_cast<void*>(addr), &cleared, sizeof(cleared));
            VirtualProtect(reinterpret_cast<LPVOID>(addr), sizeof(cleared), old_prot, &old_prot);
            flags_addr_ = addr;
            original_flags_ = flags;
            restored_flag_ = true;
            std::lock_guard<std::mutex> lock(state_mutex);
            ++metrics.hidden_unflags;
        }
    }
}

HiddenClassRetransformScope::~HiddenClassRetransformScope() {
    if (!restored_flag_ || flags_addr_ == 0) return;
    noc::platform::ScopedSelfProtect auth;
    if (!write_mem_safe(flags_addr_, &original_flags_, sizeof(original_flags_))) {
        DWORD old_prot = 0;
        if (VirtualProtect(reinterpret_cast<LPVOID>(flags_addr_), sizeof(original_flags_), PAGE_READWRITE, &old_prot)) {
            std::memcpy(reinterpret_cast<void*>(flags_addr_), &original_flags_, sizeof(original_flags_));
            VirtualProtect(reinterpret_cast<LPVOID>(flags_addr_), sizeof(original_flags_), old_prot, &old_prot);
        }
    }
}

void refresh_jni_table_baseline(JNIEnv* jni, const jniNativeInterface* active_table) {
    if (active_table == nullptr) return;
    constexpr std::size_t jni_slots = sizeof(JNINativeInterface_) / sizeof(void*);
    std::lock_guard<std::mutex> lock(state_mutex);
    if (baseline_jni_slots.size() != jni_slots) return;
    const auto* tbl = reinterpret_cast<const void* const*>(active_table);
    for (std::size_t i = 4; i < jni_slots; ++i) {
        baseline_jni_slots[i] = reinterpret_cast<std::uintptr_t>(tbl[i]);
    }
    if (jni != nullptr
            && is_readable_range(reinterpret_cast<std::uintptr_t>(jni->functions), jni_slots * sizeof(void*))) {
        baseline_jni_table = reinterpret_cast<const void* const*>(jni->functions);
    }
    metrics.jni_table_hash = fnv1a_slots(baseline_jni_slots);
}

}  // namespace noc::hotspot

#pragma once

#include "noc/hotspot_structs.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>

namespace noc::hotspot::internal {

extern std::mutex state_mutex;
extern HotSpotMetrics metrics;
extern std::atomic<std::uint64_t> atomic_vtable_heals;
extern std::atomic<std::uint64_t> atomic_cpcache_heals;

bool is_tracked_owned_env(jvmtiEnv* env);
bool inside_jvm(std::uintptr_t address);
bool is_zgc_active();
bool is_readable_range(std::uintptr_t address, std::size_t size);
bool is_writable_range(std::uintptr_t address, std::size_t size);

template <typename T>
inline bool read_safe(std::uintptr_t address, T* out) {
    if (out == nullptr || !is_readable_range(address, sizeof(T))) return false;
    std::memcpy(out, reinterpret_cast<const void*>(address), sizeof(T));
    return true;
}

std::uintptr_t resolve_method_ptr(jmethodID mid);
std::uintptr_t resolve_instance_klass_from_method(std::uintptr_t method_ptr);
std::uintptr_t resolve_instance_klass_for_jclass(JNIEnv* jni, jvmtiEnv* env, jclass cls);
std::uint16_t read_param_size(std::uintptr_t method_ptr);

void init_shadow_jvmti_table(const void* const* baseline_jvmti_table);
bool is_shadow_jvmti_table_ptr(std::uintptr_t ptr);
void mute_and_shadow_foreign_env(jvmtiEnv* cursor, std::uintptr_t fn_tbl, bool has_cflh,
        std::uint32_t* muted_out, std::uint32_t* stripped_out, std::uint32_t* shadowed_out);
void verify_and_heal_shadow_table(bool should_heal,
        std::uint32_t* jvmti_tamper, std::uint32_t* unhealed_dispatch);

}  // namespace noc::hotspot::internal

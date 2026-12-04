#pragma once

#include <jni.h>
#include <jvmti.h>

#include <atomic>
#include <cstdint>

namespace noc::detail::internal {

// Core state/helpers defined in jvmti_guard.cpp.
extern std::atomic<std::uint64_t> cflh_mute_epoch;
bool is_cflh_muted_class(const char* name);
bool read_bool_prop(const char* name, bool default_value);

// LWJGL draw wrapping & alloc/respawn tracking defined in jvmti_lwjgl_alloc.cpp.
extern std::atomic<std::uint64_t> class_tag_epoch;
void JNICALL on_object_alloc(jvmtiEnv*, JNIEnv* jni, jthread, jobject object,
        jclass object_klass, jlong);
bool try_wrap_lwjgl_draw_bind(jvmtiEnv* env, const char* class_sig, jmethodID method,
        void* address, void** new_address_ptr);
bool is_wrapped_lwjgl_draw_method(const char* method_name);
void set_alloc_watch_enabled(bool enabled);
void disarm_alloc_watch();
void sync_alloc_watch_events_on_runtime();

// Instrumentation native guards defined in jvmti_jni_guard.cpp.
void register_instrumentation_guards(JNIEnv* jni, jclass inst_cls);
bool is_noc_self_jni();

// Breakpoint & field-modification watch guards defined in jvmti_watch_bp.cpp.
jvmtiEnv* get_bp_env();
void shutdown_bp_env();
void set_field_watch_enabled(bool enabled);
void disable_field_watch_on_vm_death();

}  // namespace noc::detail::internal

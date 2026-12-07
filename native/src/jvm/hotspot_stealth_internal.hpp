#pragma once

#include "noc/hotspot_stealth.hpp"

#include <atomic>
#include <cstdint>
#include <jni.h>
#include <jvmti.h>
#include <mutex>

namespace noc::stealth::internal {

inline void clear_exc(JNIEnv* jni) {
    if (jni != nullptr && jni->ExceptionCheck()) {
        jni->ExceptionClear();
    }
}

extern std::mutex stealth_mutex;
extern std::atomic<std::uint32_t> cp_cache_patch_count;
extern std::atomic<std::uint32_t> jit_stub_bind_count;
extern std::atomic<std::uint32_t> jplis_scrub_count;
extern std::atomic<std::uint32_t> frozen_thread_count;
extern std::atomic<std::uint32_t> ghost_threads_detected;
extern std::atomic<std::uint32_t> ghost_threads_reaped;
extern std::atomic<std::uint32_t> monitor_deadlocks_broken;

// JVM inspection, CP-cache / JIT stub patching, thread intervention, JPLIS scrub, redefine.
jobject extract_impl_lookup(JNIEnv* jni);
jobject extract_internal_unsafe(JNIEnv* jni);
jobjectArray list_loaded_classes(JNIEnv* jni, jvmtiEnv* runtime, jobject prefix_obj, jlong max_count);
jbyteArray read_method_bytecode_live(JNIEnv* jni, jvmtiEnv* runtime, jobject executable);
jlongArray inspect_method_structs(JNIEnv* jni, jobject executable);
jlongArray inspect_java_thread(JNIEnv* jni, jobject thread_obj);
jlongArray inspect_klass_info(JNIEnv* jni, jvmtiEnv* runtime, jobject obj_or_cls);
jlong patch_cpcache_callsite(JNIEnv* jni, jvmtiEnv* runtime, jclass caller_cls,
        jobject target_exec, jobject replacement_exec, bool restore, jint expected_cp_index = 0);
jlong patch_cpcache_field(JNIEnv* jni, jvmtiEnv* runtime, jclass caller_cls,
        jobject target_field_obj, jobject repl_field_obj, bool restore, jint expected_cp_index = 0);
jlong bind_jit_leaf_stub(JNIEnv* jni, jobject method_obj, jint ret_val, jlong mode);
jlong intervene_java_thread(JNIEnv* jni, jvmtiEnv* runtime, jobject thread_obj, jlong action);
jlong audit_and_scrub_jplis(JNIEnv* jni, jvmtiEnv* tag_env, bool scrub);
jlong reconcile_hidden_eetop_threads(JNIEnv* jni, jvmtiEnv* runtime, jvmtiEnv* tag_env,
        bool intervene, bool force_immediate = true);
jlong redefine_class_bytes(JNIEnv* jni, jvmtiEnv* runtime, jvmtiEnv* late_guard,
        jclass target_cls, jbyteArray bytes);

// Holder field watch, OOP reference purge, and holder mirror sync/rescue.
jlong resolve_watch_word_and_addr(JNIEnv* jni, jobject target_ref, jfieldID fid, jlong field_offset,
        bool is_ref, jobject expected_obj, jlong expected_raw,
        std::uintptr_t* out_addr, std::uint64_t* out_word);
jlong arm_or_refresh_holder_field_watch(JNIEnv* jni, jobject target_obj, jobject field_obj,
        jobject expected_obj, jlong field_offset, jlong expected_raw);
jlong purge_oop_references(JNIEnv* jni, jvmtiEnv* tag_env, jobject target);
jlong handle_sync_holder_mirror(JNIEnv* jni, jvmtiEnv* tag_env,
        jobject a, jobject b, jobject c, jlong d, jlong e);
jlong handle_rescue_holder_mirror(JNIEnv* jni, jobject a);
jlong purge_hidden_and_lifecycle_state(JNIEnv* jni, jvmtiEnv* runtime,
        jobject pkg_str, jobject target_cls_obj, jobject noop_runnable, jlong mask);
jlong plant_honeypot_field(JNIEnv* jni, jobject owner_or_cls,
        jobject field_obj, jobject replacement, jlong is_static);
jlong audit_object_monitor_lockout(JNIEnv* jni, jvmtiEnv* runtime, jobject target_obj, jlong mode);
jlong zero_external_health_maps(JNIEnv* jni, jvmtiEnv* runtime, jobject target,
        jobject extra_classes_arr, jobject uuid_str_obj, jlong entity_id);
jlong detach_zero_health_host(JNIEnv* jni, jvmtiEnv* runtime, jvmtiEnv* tag_env,
        jobject target, jobject extra_classes_arr, bool deep_reverse_scan);

}  // namespace noc::stealth::internal

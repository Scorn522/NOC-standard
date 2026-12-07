#pragma once

#include <jni.h>

namespace noc::detail {

void refresh_runtime_query_hooks(JNIEnv* jni);
void verify_and_heal_java_ports(JNIEnv* jni);
jlong retransform_core_classes(JNIEnv* jni, jclass single_cls, jobjectArray class_array);
jint JNICALL install_guard(JNIEnv* jni, jclass, jbyteArray canonical, jobjectArray hosts, jobjectArray baselines);
jint JNICALL install_game_hooks(JNIEnv* jni, jclass, jobjectArray targets, jbyteArray game_bridge,
        jclass transformer, jobjectArray ports);
jint JNICALL install_game_baselines(JNIEnv* jni, jclass, jobjectArray names, jobjectArray baselines);
jint JNICALL bind_natives(JNIEnv* jni, jclass, jclass host);
jlong JNICALL audit_endpoint(JNIEnv* jni, jclass, jclass host, jboolean retransform);
jobjectArray JNICALL export_game_ports(JNIEnv* jni, jclass, jclass caller);
jint JNICALL startup_anomaly_flags(JNIEnv* jni, jclass);
void JNICALL shutdown_guard_for_relaunch(JNIEnv* jni, jclass);
void JNICALL release_deferred_win_guard(JNIEnv* jni, jclass);
jlong register_cflh_mute_prefix(const char* internal_prefix);
void clear_cflh_mute_prefixes();
bool verify_cflh_canary_now(JNIEnv* jni);

bool tag_executed_entity_class(JNIEnv* jni, jclass cls);
bool is_executed_entity_class_tagged(jclass cls);
jlong clear_executed_entity_class_tags(JNIEnv* jni);
jlong alloc_watch_stats();
jobjectArray drain_caught_respawns(JNIEnv* jni, jobject target_level);
bool tag_zero_health_clone_class(JNIEnv* jni, jclass cls);
bool untag_zero_health_clone_class(JNIEnv* jni, jclass cls);
jobjectArray drain_caught_zero_health_clones(JNIEnv* jni, jobject target_level);

struct ScopedNocSelfJni {
    ScopedNocSelfJni();
    ~ScopedNocSelfJni();
    ScopedNocSelfJni(const ScopedNocSelfJni&) = delete;
    ScopedNocSelfJni& operator=(const ScopedNocSelfJni&) = delete;
};

bool install_or_reassert_jni_table_guard(JNIEnv* jni = nullptr);
void shutdown_jni_table_guard(JNIEnv* jni = nullptr);
jlong jni_table_guard_stats();

bool arm_field_watch(JNIEnv* jni, jobject target_obj, jobject field_obj, jobject expected_obj,
        jint mode, jlong expected_raw);
bool arm_offensive_field_watch(JNIEnv* jni, jobject target_obj, jobject field_obj, jobject expected_obj,
        jint mode, jlong expected_raw);
jint disarm_field_watches_for_target(JNIEnv* jni, jobject target_obj);
void clear_all_field_watches(JNIEnv* jni);
jint audit_field_watches(JNIEnv* jni);
jlong field_watch_stats();
jint arm_zero_health_breakpoints(JNIEnv* jni, jobject target_entity, jobjectArray hierarchy_classes,
        jobjectArray helper_specs);
jint disarm_zero_health_target_tag(JNIEnv* jni, jobject target_entity);

}  // namespace noc::detail

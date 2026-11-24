#pragma once

#include <jni.h>

namespace noc::detail {

jboolean JNICALL retire(JNIEnv*, jclass, jobject object);
jboolean JNICALL is_retired(JNIEnv*, jclass, jobject object);
jboolean JNICALL force_entity_removed(JNIEnv* jni, jclass, jobject entity, jobject discarded_reason, jobject null_callback);
jint JNICALL detach_slots_native(JNIEnv* jni, jclass, jobject by_id, jobject by_uuid, jobject tick_active,
        jobject chunk_map, jobject section_all, jobject section_by_class, jobject target, jint entity_id, jobject entity_uuid);
jboolean JNICALL install_kernel(JNIEnv* jni, jclass, jobject loader, jbyteArray bytes);
jint JNICALL neutralize_target(JNIEnv* jni, jclass, jobject target, jclass stub_template_cls, jint mode_flags);
jlong JNICALL repair_holder_native(JNIEnv* jni, jclass, jobject player, jobject expected_entity_data,
        jlong expected_klasses_packed, jfloat min_health);
jint JNICALL set_overlay_state(JNIEnv* jni, jclass, jint flags);
jobject JNICALL bridge_inspect(JNIEnv* jni, jclass, jint op, jobject a, jobject b, jobject c, jlong d, jlong e);
jlong JNICALL bridge_operate(JNIEnv* jni, jclass, jint op, jobject a, jobject b, jobject c, jlong d, jlong e);

}  // namespace noc::detail

#pragma once

#include <jni.h>

namespace noc::detail {

bool verify_kernel_digest(JNIEnv* jni, jbyteArray bytes);
jint JNICALL verify_payload(JNIEnv* jni, jclass, jbyteArray game);

}  // namespace noc::detail

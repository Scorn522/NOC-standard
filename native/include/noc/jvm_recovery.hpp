#pragma once

#include <cstdint>
#include <jni.h>
#include <jvmti.h>

namespace noc::hotspot {

// Recovers JNI_GetCreatedJavaVMs, JavaVM->functions, and jvmtiEnv->functions + core JVMTI
// function machine-code bodies directly from the read-only on-disk jvm.dll image when tampered.
bool recover_jvm_dispatch_from_disk(JavaVM* vm, jvmtiEnv* env, bool force_functions = false,
        std::uint32_t* repairs_out = nullptr);

}  // namespace noc::hotspot

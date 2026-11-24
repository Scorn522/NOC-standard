#pragma once

#include <atomic>
#include <cstdint>
#include <jni.h>

namespace noc::detail {

extern std::atomic<bool> heap_sweep_enabled;
extern std::atomic<std::uint64_t> heap_sweeps_run;
extern std::atomic<std::uint64_t> heap_refs_detached;

// Performs a safepoint FollowReferences sweep for external non-runtime holders referencing target.
jint JNICALL sweep_heap_refs(JNIEnv* jni, jclass, jobject target, jobject excluded_roots);

// Enumerates live non-protected custom Entity instances in the JVM heap matching target_level.
jobjectArray find_heap_entities(JNIEnv* jni, jclass entity_cls, jobject target_level, jint max_count);

// Records a detected rogue Java Thread reference and drains queued candidates for freeze intervention.
void record_rogue_thread_candidate(JNIEnv* jni, jobject thread_obj);
jobjectArray drain_rogue_thread_candidates(JNIEnv* jni);

}  // namespace noc::detail

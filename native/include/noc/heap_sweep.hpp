#pragma once

#include <atomic>
#include <cstdint>
#include <jni.h>

namespace noc::detail {

extern std::atomic<bool> heap_sweep_enabled;
extern std::atomic<std::uint64_t> heap_sweeps_run;
extern std::atomic<std::uint64_t> heap_refs_detached;
extern std::atomic<std::uint64_t> stw_walks_skipped;
extern std::atomic<std::uint64_t> jni_global_escalations;

// Coordinates Safepoint STW walks across heap_sweep/find_heap_entities/purge_oop_references with adaptive cooldown.
bool try_acquire_stw_walk(bool high_priority) noexcept;
void release_stw_walk(std::uint64_t stw_start_ms, std::uint64_t stw_end_ms, bool did_stw) noexcept;

// Walks non-protected target superclasses (up to 6 hops) and neutralizes methods when pinned via JNI_GLOBAL.
jint escalate_jni_global_target_hierarchy(JNIEnv* jni, jobject target);

// Performs a safepoint FollowReferences sweep for external non-runtime holders referencing target.
jint JNICALL sweep_heap_refs(JNIEnv* jni, jclass, jobject target, jobject excluded_roots);

// Enumerates live non-protected custom Entity instances in the JVM heap matching target_level.
jobjectArray find_heap_entities(JNIEnv* jni, jclass entity_cls, jobject target_level, jint max_count);

// Records a detected rogue Java Thread reference and drains queued candidates for freeze intervention.
void record_rogue_thread_candidate(JNIEnv* jni, jobject thread_obj);
jobjectArray drain_rogue_thread_candidates(JNIEnv* jni);

}  // namespace noc::detail

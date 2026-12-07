#pragma once

#include <cstdint>
#include <jni.h>
#include <jvmti.h>

namespace noc::stealth {

// Inspect ops (port 10 -> returns Object)
constexpr jint kInspectImplLookup = 1;
constexpr jint kInspectInternalUnsafe = 2;
constexpr jint kInspectLoadedClasses = 3;
constexpr jint kInspectMethodBytecode = 4;
constexpr jint kInspectMethodStructs = 5;
constexpr jint kInspectJavaThread = 6;
constexpr jint kInspectSharedTelemetry = 7;
constexpr jint kInspectKlassInfo = 8;
constexpr jint kInspectAllocWatchCell = 9;
constexpr jint kInspectFindHeapEntities = 10;
constexpr jint kInspectStateMirror = 11;
constexpr jint kInspectAllocRespawns = 12;
constexpr jint kInspectPageGuardAttribution = 13;

// Operate ops (port 11 -> returns jlong)
constexpr jint kOpRedefineClassBytes = 101;
constexpr jint kOpPatchCpCacheCallsite = 102;
constexpr jint kOpBindJitLeafStub = 103;
constexpr jint kOpProbeDirectSyscall = 104;
constexpr jint kOpInterveneJavaThread = 105;
constexpr jint kOpAuditScrubJplis = 106;
constexpr jint kOpSwapInstanceKlass = 107;
constexpr jint kOpArmTacticalWatchpoint = 108;
constexpr jint kOpSyncSharedTelemetry = 109;
constexpr jint kOpReadTacticalStats = 110;
constexpr jint kOpTouchWatchCell = 111;
constexpr jint kOpNeutralizeHiddenMethods = 112;
constexpr jint kOpPinCompiledMethod = 113;
constexpr jint kOpHealPinnedMethods = 114;
constexpr jint kOpArmHolderFieldWatch = 115;
constexpr jint kOpManageCflhMute = 116;
constexpr jint kOpPurgeOopRefs = 117;
constexpr jint kOpLockMetaspaceMethod = 118;
constexpr jint kOpFreezeRogueThreads = 119;
constexpr jint kOpLockAnchorDr3 = 120;
constexpr jint kOpHealNativeHooksNow = 121;
constexpr jint kOpNeutralizeForeignNatives = 122;
constexpr jint kOpScrubNativeFields = 123;
constexpr jint kOpArmOopKlassTrap = 124;
constexpr jint kOpVerifyOffHeapInstance = 125;
constexpr jint kOpSyncHolderMirror = 126;
constexpr jint kOpRescueHolderMirror = 127;
constexpr jint kOpRetransformCoreClasses = 128;
constexpr jint kOpStateMirrorAndCanary = 129;
constexpr jint kOpGlRenderGate = 130;
constexpr jint kOpObjectTagAndAllocWatch = 131;
constexpr jint kOpJniTableGuard = 132;
constexpr jint kOpFieldWatch = 133;
constexpr jint kOpGuardedRegions = 134;
constexpr jint kOpPinKlassCpCache = 135;
constexpr jint kOpPurgeHiddenAndLifecycleState = 136;
constexpr jint kOpPlantHoneypotField = 137;
constexpr jint kOpZeroExternalHealthMaps = 138;
constexpr jint kOpDetachZeroHealthHost = 139;
constexpr jint kOpArmZeroHealthBreakpoints = 140;
constexpr jint kOpPatchCpCacheField = 141;
constexpr jint kOpAuditObjectMonitor = 142;
constexpr jint kOpPageGuardWatch = 143;

jobject handle_inspect(JNIEnv* jni, jvmtiEnv* runtime, jvmtiEnv* tag_env, jint op,
        jobject a, jobject b, jobject c, jlong d, jlong e);

jlong handle_operate(JNIEnv* jni, jvmtiEnv* runtime, jvmtiEnv* tag_env, jvmtiEnv* late_guard,
        jint op, jobject a, jobject b, jobject c, jlong d, jlong e);

void sync_shared_telemetry_snapshot();
void refresh_holder_watch_if_needed(JNIEnv* jni);
void audit_ghost_eetop_threads_periodic(JNIEnv* jni, jvmtiEnv* runtime, jvmtiEnv* tag_env, bool intervene);
void snapshot_stealth_counters(std::uint32_t* cp_patches_out, std::uint32_t* ghosts_detected_out,
        std::uint32_t* ghosts_reaped_out, std::uint32_t* monitor_unlocks_out = nullptr);

}  // namespace noc::stealth

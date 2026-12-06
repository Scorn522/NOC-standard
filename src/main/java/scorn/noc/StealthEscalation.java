package scorn.noc;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import net.minecraft.network.syncher.EntityDataAccessor;
import net.minecraft.resources.ResourceKey;
import net.minecraft.server.level.ServerLevel;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.EntityType;
import net.minecraft.world.entity.LivingEntity;
import net.minecraft.world.level.Level;

/**
 * Cross-layer Java/HotSpot runtime escalation facade connecting C++ Port 10/11
 * primitives directly to Nocturne's combat, quarantine, and self-defense loops.
 */
final class StealthEscalation {
    private static final long TELEMETRY_MAGIC = 0x4E4F4354454C4D31L;
    private static final Set<ClassLoader> QUARANTINED_CUSTOM_LOADERS =
            Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final Set<EntityType<?>> QUARANTINED_CUSTOM_TYPES =
            Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final ConcurrentHashMap<Class<?>, Long> QUARANTINED_SPAWN_AURA = new ConcurrentHashMap<>();
    private static final Map<ResourceKey<Level>, ServerLevel> BASELINE_SERVER_LEVELS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, Integer> HOLDER_ATTACK_COUNTS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, Integer> SHIELD_LOG_COUNTS = new ConcurrentHashMap<>();
    private static final Set<Method> PINNED_DEFENSE_METHODS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final ConcurrentHashMap<Class<?>, int[]> PINNED_CPCACHE_PROGRESS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<Class<?>, long[]> RAPID_CLASS_KILLS = new ConcurrentHashMap<>();

    private static volatile long lastAuditTick = Long.MIN_VALUE;
    private static volatile long lastCoreHealNanos = Long.MIN_VALUE;
    private static volatile long lastJvmtiRecoveryAttemptNanos = Long.MIN_VALUE;
    private static volatile int jvmtiRecoveryFailures = 0;
    private static volatile boolean standardCanaryBlocked = false;
    private static volatile long lastStandardCanaryProbeNanos = Long.MIN_VALUE;
    private static volatile int lastObservedEnvs = 0;

    static {
        System.getProperties().put(
                StealthDisarmEngine.PROP_DISARMED_INTERNAL_PREFIXES,
                StealthDisarmEngine.DISARMED_INTERNAL_PREFIXES_VIEW);
    }

    private StealthEscalation() {}

    static void recordSuspiciousCaller(Object target) {
        if (!NativeBridge.isReady() && !NativeBridge.isStandardEdition()) {
            return;
        }
        Class<?> caller = StealthReflection.CALLER_WALKER.walk(frames -> frames
                .map(StackWalker.StackFrame::getDeclaringClass)
                .filter(c -> !StealthReflection.isSystemOrEngineClass(c) && !c.isHidden())
                .findFirst()
                .orElse(null));
        if (caller != null && StealthDisarmEngine.recordSuspiciousCaller(caller)) {
            CombatHooks.mark("stealth.caller_captured");
        }
        Thread current = Thread.currentThread();
        if (!StealthReflection.isProtectedOrSystemThread(current)
                && StealthDisarmEngine.CAPTURED_ROGUE_THREADS.size() < 32) {
            StealthDisarmEngine.CAPTURED_ROGUE_THREADS.add(current);
        }
    }

    static void recordBaselineServerLevel(ServerLevel level) {
        if (level != null && level.getClass().getName().startsWith("net.minecraft.")) {
            BASELINE_SERVER_LEVELS.put(level.dimension(), level);
        }
    }

    static void clearBaselineServerLevel(ServerLevel level) {
        if (level != null) {
            BASELINE_SERVER_LEVELS.remove(level.dimension(), level);
        }
    }

    static void neutralizeHostileEntityMachinery(ServerLevel level, Entity target, boolean hasNativeBridge) {
        if (target == null || target instanceof net.minecraft.world.entity.player.Player) return;
        Class<?> targetCls = target.getClass();
        String clsName = targetCls.getName();
        if (StealthReflection.isSystemOrEngineClass(targetCls)) return;
        String modPkg = StealthReflection.modPackagePrefix(clsName);
        neutralizeHostileMachineryCommon(targetCls, clsName, modPkg, hasNativeBridge);
        repairServerHostileTampering(level, targetCls, modPkg);
    }

    static void neutralizeHostileEntityMachineryClient(Entity target) {
        if (target == null || target instanceof net.minecraft.world.entity.player.Player) return;
        Class<?> targetCls = target.getClass();
        String clsName = targetCls.getName();
        if (StealthReflection.isSystemOrEngineClass(targetCls)) return;
        String modPkg = StealthReflection.modPackagePrefix(clsName);
        neutralizeHostileMachineryCommon(targetCls, clsName, modPkg, NativeBridge.isReady());
    }

    private static void neutralizeHostileMachineryCommon(
            Class<?> targetCls, String clsName, String modPkg, boolean hasNativeBridge) {
        StealthDisarmEngine.resetHostileClassStaticState(targetCls, targetCls);
        if (targetCls.isHidden()) {
            Class<?> superCls = targetCls.getSuperclass();
            if (superCls != null && !StealthReflection.isSystemOrEngineClass(superCls)) {
                StealthDisarmEngine.resetHostileClassStaticState(superCls, superCls);
                StealthDisarmEngine.disarmEventBusAndMutePrefix(superCls);
            }
        }
        for (Class<?> sus : StealthDisarmEngine.SUSPICIOUS_CALLERS) {
            if (sus != null && sus != targetCls && !StealthReflection.isSystemOrEngineClass(sus)
                    && modPkg != null && modPkg.equals(StealthReflection.modPackagePrefix(sus.getName()))) {
                StealthDisarmEngine.resetHostileClassStaticState(sus, targetCls);
            }
        }
        StealthDisarmEngine.resetDisarmedPackageLoadedClasses(targetCls, modPkg);
        StealthDisarmEngine.disarmEventBusAndMutePrefix(targetCls);
        if (modPkg != null && !modPkg.equals(StealthReflection.exactPackagePrefix(clsName))) {
            if (StealthDisarmEngine.DISARMED_EVENT_PREFIXES.addIfUnderLimit(modPkg, 128)) {
                StealthDisarmEngine.DISARMED_PREFIX_EPOCH.incrementAndGet();
                StealthDisarmEngine.mirrorDisarmedInternalPrefix(modPkg);
                if (NativeBridge.isReady() && modPkg.endsWith(".")) {
                    NativeBridge.registerCflhMutePrefix(modPkg.replace('.', '/'));
                }
            }
            StealthDisarmEngine.unregisterEventBusListenersForPrefix(modPkg);
        }
        if (hasNativeBridge && NativeBridge.isReady()) {
            if (!StealthReflection.isSystemOrEngineClass(targetCls)) {
                NativeBridge.tagExecutedEntityClass(targetCls);
            }
            if (targetCls.isHidden()) {
                StealthDisarmEngine.escalateHiddenShellMethods(targetCls);
            } else {
                StealthDisarmEngine.neutralizeControllerClassMethods(targetCls);
            }
            for (Class<?> sus : StealthDisarmEngine.SUSPICIOUS_CALLERS) {
                if (sus != null && sus != targetCls && !sus.isHidden()
                        && !StealthReflection.isSystemOrEnginePackage(sus.getName())
                        && modPkg != null && modPkg.equals(StealthReflection.modPackagePrefix(sus.getName()))) {
                    StealthDisarmEngine.neutralizeControllerClassMethods(sus);
                }
            }
            NativeBridge.freezeRogueThreadsNative();
        } else if (NativeBridge.isStandardAgentReady()) {
            if (!targetCls.isHidden()) {
                StealthDisarmEngine.neutralizeControllerClassMethods(targetCls);
            }
            for (Class<?> sus : StealthDisarmEngine.SUSPICIOUS_CALLERS) {
                if (sus != null && sus != targetCls && !sus.isHidden()
                        && !StealthReflection.isSystemOrEnginePackage(sus.getName())
                        && modPkg != null && modPkg.equals(StealthReflection.modPackagePrefix(sus.getName()))) {
                    StealthDisarmEngine.neutralizeControllerClassMethods(sus);
                }
            }
        }
        StealthDisarmEngine.neutralizeRogueThreadsForPrefix(targetCls, modPkg);
    }

    private static void repairServerHostileTampering(ServerLevel level, Class<?> targetCls, String modPkg) {
        if (level == null) return;
        var server = level.getServer();
        if (server == null) return;
        var commands = server.getCommands();
        if (commands != null) {
            Object dispObj = StealthReflection.readField(commands, "f_82090_", "dispatcher");
            if (dispObj instanceof com.mojang.brigadier.CommandDispatcher<?> disp
                    && disp.getClass() != com.mojang.brigadier.CommandDispatcher.class) {
                if (!StealthReflection.isSystemOrEnginePackage(disp.getClass().getName())) {
                    StealthDisarmEngine.resetHostileClassStaticState(disp.getClass(), targetCls);
                }
                @SuppressWarnings({"rawtypes", "unchecked"})
                var clean = new com.mojang.brigadier.CommandDispatcher(disp.getRoot());
                if (StealthReflection.writeField(commands, "f_82090_", "dispatcher", clean)) {
                    CombatHooks.mark("stealth.commands_dispatcher_restored");
                }
            }
        }
        Object levelsObj = StealthReflection.readField(server, "f_129762_", "levels");
        if (levelsObj instanceof Map<?, ?> rawLevels) {
            @SuppressWarnings("unchecked")
            Map<ResourceKey<Level>, ServerLevel> levels = (Map<ResourceKey<Level>, ServerLevel>) rawLevels;
            try {
                if (level.getClass().getName().startsWith("net.minecraft.")) {
                    var current = levels.get(level.dimension());
                    if (current == null || !current.getClass().getName().startsWith("net.minecraft.")) {
                        if (current != null && !StealthReflection.isSystemOrEnginePackage(current.getClass().getName())) {
                            StealthDisarmEngine.resetHostileClassStaticState(current.getClass(), targetCls);
                        }
                        levels.put(level.dimension(), level);
                        CombatHooks.mark("stealth.server_level_restored");
                    }
                }
                for (var entry : BASELINE_SERVER_LEVELS.entrySet()) {
                    var baseLevel = entry.getValue();
                    if (baseLevel == null || baseLevel.getServer() != server) continue;
                    var current = levels.get(entry.getKey());
                    if (current == null || !current.getClass().getName().startsWith("net.minecraft.")) {
                        if (current != null && !StealthReflection.isSystemOrEnginePackage(current.getClass().getName())) {
                            StealthDisarmEngine.resetHostileClassStaticState(current.getClass(), targetCls);
                        }
                        levels.put(entry.getKey(), baseLevel);
                        CombatHooks.mark("stealth.server_level_restored");
                    }
                }
            } catch (Throwable ignored) {
            }
        }
    }

    static void onQuarantineTriggered(Entity target) {
        boolean nativeReady = NativeBridge.isReady();
        if (target == null || (!nativeReady && !NativeBridge.isStandardEdition())) return;
        StealthFieldScrub.scrubTargetPrivateFields(target);
        if (nativeReady || NativeBridge.isStandardEdition()) {
            KlassShadow.shadowInstance(target);
        }
        if (nativeReady) {
            if (NativeBridge.purgeOopReferences(target) > 0L) {
                CombatHooks.mark("stealth.oop_refs_purged");
            }
        }

        Class<?> targetCls = target.getClass();
        String targetPkg = StealthReflection.modPackagePrefix(targetCls.getName());
        if (nativeReady) {
            NativeBridge.verifyAndSweepOffHeapInstance(target);
            if (!StealthReflection.isSystemOrEnginePackage(targetCls.getName())) {
                NativeBridge.armOopKlassTrap(targetCls, true);
                NativeBridge.neutralizeForeignNativeMethods(targetCls, targetPkg);
            }
        }
        Set<Object> matchedWrappers = Collections.newSetFromMap(new IdentityHashMap<>());
        StealthContainerSweep.purgeControllerFromRegistries(targetCls, null, target, matchedWrappers);
        StealthContainerSweep.purgeThreadLocalsAndLambdas(target, target.getUUID(), targetPkg, matchedWrappers);
        recordQuarantinedLineage(target);
        if (!StealthReflection.isSystemOrEnginePackage(targetCls.getName())
                && target.level() != null && QUARANTINED_SPAWN_AURA.size() < 256) {
            QUARANTINED_SPAWN_AURA.put(targetCls, Long.valueOf(target.level().getGameTime() + 200L));
        }
        if (!StealthReflection.isSystemOrEnginePackage(targetCls.getName())) {
            StealthFieldScrub.scrubEcsSnapshotArrays(targetCls, target.getUUID());
            StealthDisarmEngine.neutralizeCompanionGettersAndRenderers(targetCls);
            if ((nativeReady || (!targetCls.isHidden() && NativeBridge.isStandardAgentReady()))
                    && Modifier.isFinal(targetCls.getModifiers())) {
                StealthDisarmEngine.neutralizeControllerClassMethods(targetCls);
            }
        }
        if (targetCls.isHidden()) {
            if (nativeReady) {
                StealthDisarmEngine.escalateHiddenShellMethods(targetCls);
            }
        } else if (!StealthReflection.isSystemOrEngineClass(targetCls)) {
            StealthDisarmEngine.recordSuspiciousCaller(targetCls);
            StealthDisarmEngine.disarmEventBusAndMutePrefix(targetCls.getName());
        }
        if (nativeReady || NativeBridge.isStandardAgentReady()) {
            for (Class<?> callerCls : StealthDisarmEngine.SUSPICIOUS_CALLERS) {
                StealthDisarmEngine.analyzeAndRedirectCaller(callerCls, targetCls);
            }
        }
        if (nativeReady) {
            StealthDisarmEngine.interveneCapturedThreads();
        }
    }

    static void recordQuarantinedLineage(Entity target) {
        if (target == null) return;
        Class<?> cls = target.getClass();
        String name = cls.getName();
        if (StealthReflection.isSystemOrEnginePackage(name)) return;
        ClassLoader cl = cls.getClassLoader();
        if (cl != null && QUARANTINED_CUSTOM_LOADERS.size() < 32) {
            QUARANTINED_CUSTOM_LOADERS.add(cl);
        }
        EntityType<?> type = target.getType();
        if (type != null && QUARANTINED_CUSTOM_TYPES.size() < 64) {
            QUARANTINED_CUSTOM_TYPES.add(type);
        }
    }

    static boolean isQuarantinedCustomLineage(Entity candidate) {
        if (candidate == null || candidate instanceof net.minecraft.world.entity.player.Player) return false;
        Class<?> cls = candidate.getClass();
        if (StealthReflection.isSystemOrEnginePackage(cls.getName())) return false;
        if (QUARANTINED_CUSTOM_TYPES.contains(candidate.getType())) return true;
        ClassLoader cl = cls.getClassLoader();
        return cl != null && QUARANTINED_CUSTOM_LOADERS.contains(cl) && cls.isHidden();
    }

    static void clearSessionState() {
        if (!StealthReflection.isInternalNocturneCaller()) {
            CombatHooks.mark("stealth.session_clear_blocked");
            throw new SecurityException("Nocturne session state clear denied");
        }
        StealthDisarmEngine.ANALYZED_CALLER_TARGETS.clear();
        StealthDisarmEngine.SUSPICIOUS_CALLERS.clear();
        StealthDisarmEngine.SUSPICIOUS_CALLERS_ORDER.clear();
        StealthDisarmEngine.CAPTURED_ROGUE_THREADS.clear();
        StealthDisarmEngine.MOD_SET_SYSPROPS.clear();
        HOLDER_ATTACK_COUNTS.clear();
        SHIELD_LOG_COUNTS.clear();
        QUARANTINED_CUSTOM_LOADERS.clear();
        QUARANTINED_CUSTOM_TYPES.clear();
        QUARANTINED_SPAWN_AURA.clear();
        RAPID_CLASS_KILLS.clear();
        StealthDisarmEngine.DISARMED_EVENT_PREFIXES.clear();
        StealthDisarmEngine.DISARMED_CULPRIT_CLASSES.clear();
        StealthDisarmEngine.DISARMED_INTERNAL_PREFIXES.clear();
        System.getProperties().put(
                StealthDisarmEngine.PROP_DISARMED_INTERNAL_PREFIXES,
                StealthDisarmEngine.DISARMED_INTERNAL_PREFIXES_VIEW);
        StealthDisarmEngine.LAST_CLASS_SWEEP_NANOS.clear();
        StealthDisarmEngine.LAST_STATIC_PURGE_NANOS.clear();
        StealthDisarmEngine.LAST_RENDERER_SWEEP_NANOS.clear();
        StealthDisarmEngine.LAST_COMPANION_SWEEP_NANOS.clear();
        StealthDisarmEngine.LAST_HOLDER_RECOVERY_NANOS.clear();
        StealthDisarmEngine.LAST_GLOBAL_HEAVY_SWEEP_NANOS.set(Long.MIN_VALUE);
        StealthDisarmEngine.LAST_GLOBAL_SUB_SWEEP_FALLBACK_NANOS.set(Long.MIN_VALUE);
        StealthContainerSweep.lastGhostScanNanos = Long.MIN_VALUE;
        StealthContainerSweep.lastGhostScanLevel = null;
        StealthContainerSweep.lastGhostScanResult = List.of();
        StealthDisarmEngine.DISARMED_PREFIX_EPOCH.incrementAndGet();
        NativeBridge.clearCflhMutePrefixes();
        lastAuditTick = Long.MIN_VALUE;
        lastCoreHealNanos = Long.MIN_VALUE;
        lastJvmtiRecoveryAttemptNanos = Long.MIN_VALUE;
        jvmtiRecoveryFailures = 0;
        standardCanaryBlocked = false;
        lastStandardCanaryProbeNanos = Long.MIN_VALUE;
        lastObservedEnvs = 0;
        NativeBridge.clearNativeStateMirror();
        NativeBridge.setGlRenderGateArmed(false);
        NativeBridge.clearExecutedEntityClassTags();
    }

    static void recordCustomExecution(ServerLevel level, Entity target) {
        if (level == null || target == null || target instanceof net.minecraft.world.entity.player.Player) return;
        Class<?> targetCls = target.getClass();
        String clsName = targetCls.getName();
        if (StealthReflection.isSystemOrEnginePackage(clsName)) return;
        long now = level.getGameTime();
        long[] state = RAPID_CLASS_KILLS.computeIfAbsent(targetCls, ignored -> new long[]{now, 0L});
        if (now - state[0] > 100L) {
            state[0] = now;
            state[1] = 1L;
            return;
        }
        state[1]++;
        if (state[1] >= 3L) {
            state[0] = now;
            state[1] = 0L;
            StealthDisarmEngine.disarmEventBusAndMutePrefix(clsName);
            StealthContainerSweep.purgeControllerFromRegistries(
                    targetCls, null, target, Collections.newSetFromMap(new IdentityHashMap<>()));
            if (QUARANTINED_SPAWN_AURA.size() < 256) {
                QUARANTINED_SPAWN_AURA.put(targetCls, Long.valueOf(now + 30L));
            }
            if (NativeBridge.isReady()) {
                if (targetCls.isHidden()) {
                    StealthDisarmEngine.escalateHiddenShellMethods(targetCls);
                } else {
                    StealthDisarmEngine.recordSuspiciousCaller(targetCls);
                    NativeBridge.armOopKlassTrap(targetCls, true);
                    NativeBridge.neutralizeForeignNativeMethods(targetCls, StealthReflection.modPackagePrefix(clsName));
                }
            } else if (NativeBridge.isStandardEdition()) {
                if (!targetCls.isHidden()) {
                    KlassShadow.shadowInstance(target);
                }
                StealthFieldScrub.scrubTargetPrivateFields(target);
                StealthFieldScrub.scrubEcsSnapshotArrays(targetCls, target.getUUID());
                StealthContainerSweep.purgeEntityFromStaticContainers(target);
                NativeBridge.auditStandardNativeSurface(true);
                if (!targetCls.isHidden()) {
                    StealthDisarmEngine.recordSuspiciousCaller(targetCls);
                }
            }
            CombatHooks.mark("stealth.rapid_respawn_disarmed");
        }
    }

    static boolean isQuarantinedClassSpawnBlocked(Entity entity, long gameTime) {
        if (entity == null || QUARANTINED_SPAWN_AURA.isEmpty()) return false;
        Class<?> cls = entity.getClass();
        Long expiry = QUARANTINED_SPAWN_AURA.get(cls);
        if (expiry == null) return false;
        if (gameTime <= expiry.longValue()) {
            CombatHooks.mark("stealth.spawn_aura_blocked");
            return true;
        }
        QUARANTINED_SPAWN_AURA.remove(cls, expiry);
        return false;
    }

    static void onHolderAttacked(String reason, double payload) {
        boolean nativeReady = NativeBridge.isReady();
        if (!nativeReady && !NativeBridge.isStandardEdition()) return;
        Thread current = Thread.currentThread();
        StealthDisarmEngine.recordRogueThread(current);
        List<StackWalker.StackFrame> offenders = StealthReflection.CALLER_WALKER.walk(stream -> stream
                .filter(frame -> {
                    Class<?> cls = frame.getDeclaringClass();
                    if (cls == null) return false;
                    String name = cls.getName();
                    if (StealthReflection.isSystemOrEnginePackage(name)) return false;
                    String methodName = frame.getMethodName();
                    return !"<init>".equals(methodName) && !"<clinit>".equals(methodName);
                })
                .limit(6)
                .toList());
        if (offenders.isEmpty()) return;
        String vec = reason == null ? "unknown" : reason;
        StackWalker.StackFrame primary = offenders.get(0);
        Class<?> primaryCls = primary.getDeclaringClass();
        String methodName = primary.getMethodName();
        String methodDesc = primary.getMethodType().descriptorString();
        String key = primaryCls.getName() + "#" + methodName + methodDesc + ":" + vec;
        int hits = HOLDER_ATTACK_COUNTS.merge(key, 1, Integer::sum);
        if (hits == 1) {
            StealthDisarmEngine.recordSuspiciousCaller(primaryCls);
        }
        boolean lethalVector = vec.contains("hurt") || vec.contains("health") || vec.contains("kill")
                || vec.contains("die") || vec.contains("remove") || vec.contains("stolen")
                || vec.contains("client_screen") || vec.contains("forged_carried")
                || vec.contains("death") || vec.contains("disconnect") || vec.contains("modifier");
        boolean elevatedEnv = StealthFieldScrub.isStartupEnvironmentElevated();
        int attackerRisk = StealthFieldScrub.computeStaticRiskWeight(primaryCls);
        int strikeThreshold = (lethalVector || attackerRisk >= 4) ? 1 : (elevatedEnv ? 2 : 3);
        int freezeThreshold = lethalVector ? (attackerRisk >= 4 ? 1 : 2)
                : ((elevatedEnv || attackerRisk >= 4) ? 2 : 4);
        if (hits >= strikeThreshold && hits <= 1024) {
            if (nativeReady || NativeBridge.isStandardAgentReady()) {
                StealthDisarmEngine.neutralizeOffendingFrame(primaryCls, methodName, methodDesc, null);
            }
            if (hits >= freezeThreshold) {
                StealthDisarmEngine.disarmEventBusAndMutePrefix(primaryCls.getName());
                recordModsProvenanceFromFrames(offenders);
            }
        }
        if ((lethalVector || attackerRisk >= 4) && (nativeReady || NativeBridge.isStandardAgentReady())) {
            long now = System.nanoTime();
            if (!CoreIntegrity.asmActive() || lastCoreHealNanos == Long.MIN_VALUE
                    || now - lastCoreHealNanos >= 1_000_000_000L) {
                lastCoreHealNanos = now;
                if (healStandardCoreTargets() > 0) {
                    CombatHooks.mark(nativeReady ? "stealth.native_core_healed" : "stealth.standard_core_healed");
                }
            }
        }
        if (nativeReady && hits >= freezeThreshold && !StealthReflection.isProtectedOrSystemThread(current)) {
            try {
                current.interrupt();
            } catch (Throwable ignored) {
            }
        }
    }

    static boolean handleMainThreadThrowable(Throwable failure, boolean activeHolder) {
        if (failure == null || isProtectedSystemThrowable(failure)) return false;
        Set<String> offenderClasses = new java.util.LinkedHashSet<>();
        List<StackTraceElement> collectedFrames = new ArrayList<>();
        Throwable cursor = failure;
        for (int depth = 0; cursor != null && depth < 6; depth++) {
            StackTraceElement[] trace = cursor.getStackTrace();
            if (trace != null) {
                for (StackTraceElement el : trace) {
                    collectedFrames.add(el);
                    String cn = el.getClassName();
                    if (cn != null && !cn.isEmpty() && !StealthReflection.isSystemOrEnginePackage(cn)) {
                        offenderClasses.add(cn);
                    }
                }
            }
            Throwable next = cursor.getCause();
            if (next == cursor) break;
            cursor = next;
        }
        // Never swallow pure-vanilla UI screen exceptions; shield empty-stack fast-throw NPEs once hostile mods are disarmed.
        if (offenderClasses.isEmpty() && !(failure instanceof ThreadDeath)) {
            if (StealthDisarmEngine.hasDisarmedPrefixes() && isFastThrowEmptyStackNpe(failure)) {
                CombatHooks.mark("stealth.fast_throw_shielded");
                String logKey = "fastthrow:" + failure.getClass().getName();
                int logCount = SHIELD_LOG_COUNTS.size() < 256
                        ? SHIELD_LOG_COUNTS.merge(logKey, 1, Integer::sum)
                        : SHIELD_LOG_COUNTS.getOrDefault(logKey, 4);
                if (logCount <= 3) {
                    NocturneMod.LOGGER.warn("noc main-thread fast-throw NPE shielded type={}",
                            failure.getClass().getName());
                }
                return true;
            }
            return false;
        }
        CombatHooks.mark("stealth.exception_shielded");
        String logKey = failure.getClass().getName() + ":" + offenderClasses;
        int logCount = SHIELD_LOG_COUNTS.size() < 256
                ? SHIELD_LOG_COUNTS.merge(logKey, 1, Integer::sum)
                : SHIELD_LOG_COUNTS.getOrDefault(logKey, 4);
        if (logCount <= 3) {
            NocturneMod.LOGGER.warn("noc main-thread exception shielded type={} offenders={}",
                    failure.getClass().getName(), offenderClasses);
        }
        StackTraceElement[] frameArr = collectedFrames.toArray(new StackTraceElement[0]);
        for (String clsName : offenderClasses) {
            StealthDisarmEngine.disarmEventBusAndMutePrefix(clsName);
            try {
                Class<?> offenderCls = Class.forName(clsName, false, Thread.currentThread().getContextClassLoader());
                if (!offenderCls.isHidden()) {
                    StealthDisarmEngine.recordSuspiciousCaller(offenderCls);
                    StealthDisarmEngine.resetHostileClassStaticState(offenderCls, null);
                    for (StackTraceElement el : frameArr) {
                        if (clsName.equals(el.getClassName()) && el.getMethodName() != null
                                && !"<init>".equals(el.getMethodName()) && !"<clinit>".equals(el.getMethodName())) {
                            StealthDisarmEngine.neutralizeOffendingFrame(
                                    offenderCls, el.getMethodName(), null, frameArr);
                        }
                    }
                    StealthDisarmEngine.analyzeAndRedirectCaller(offenderCls, Entity.class);
                } else {
                    StealthDisarmEngine.neutralizeOffendingFrame(offenderCls, null, null, frameArr);
                }
            } catch (Throwable ignored) {
            }
        }
        return true;
    }

    private static void recordModsProvenanceFromFrames(List<StackWalker.StackFrame> frames) {
        if (frames == null || frames.isEmpty()) return;
        for (StackWalker.StackFrame frame : frames) {
            Class<?> cls = frame.getDeclaringClass();
            if (cls == null) continue;
            String name = cls.getName();
            if (StealthReflection.isSystemOrEnginePackage(name)) continue;
            try {
                var pd = cls.getProtectionDomain();
                var cs = pd == null ? null : pd.getCodeSource();
                var loc = cs == null ? null : cs.getLocation();
                String locStr = loc == null ? "" : loc.toString().toLowerCase(Locale.ROOT);
                if (locStr.contains("/mods/") || locStr.contains("%5cmods%5c") || locStr.endsWith(".jar")) {
                    StealthDisarmEngine.disarmEventBusAndMutePrefix(name);
                    CombatHooks.mark("stealth.mods_provenance_muted");
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static boolean isProtectedSystemThrowable(Throwable t) {
        return t instanceof OutOfMemoryError || t instanceof StackOverflowError;
    }

    private static boolean isFastThrowEmptyStackNpe(Throwable failure) {
        boolean sawEmptyNpe = false;
        Throwable cursor = failure;
        for (int depth = 0; cursor != null && depth < 6; depth++) {
            StackTraceElement[] trace = cursor.getStackTrace();
            if (cursor instanceof NullPointerException && (trace == null || trace.length == 0)) {
                sawEmptyNpe = true;
            }
            if (trace != null) {
                for (StackTraceElement el : trace) {
                    String cn = el.getClassName();
                    if (cn != null && (cn.endsWith(".PauseScreen")
                            || cn.endsWith(".TitleScreen")
                            || cn.contains(".AbstractContainerScreen")
                            || "scorn.noc.NocturneConfigScreen".equals(cn))) {
                        return false;
                    }
                }
            }
            Throwable next = cursor.getCause();
            if (next == cursor) break;
            cursor = next;
        }
        return sawEmptyNpe;
    }

    static void pinCriticalDefenseMethods() {
        if (!NativeBridge.isReady()) return;
        List<Class<?>> hosts = new ArrayList<>();
        Collections.addAll(hosts, CombatHooks.class, HolderGuard.class, HolderArmor.class, CombatKernel.class,
                LivingEntity.class, Entity.class, net.minecraft.server.level.ServerPlayer.class);
        if (net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT) {
            hosts.add(ClientCombat.class);
            for (String clientCls : new String[]{
                    "net.minecraft.client.Minecraft",
                    "net.minecraft.client.player.LocalPlayer",
                    "net.minecraft.client.MouseHandler",
                    "net.minecraft.client.renderer.GameRenderer",
                    "net.minecraft.client.renderer.LevelRenderer",
                    "net.minecraft.client.renderer.entity.EntityRenderDispatcher"}) {
                try {
                    hosts.add(Class.forName(clientCls, false, StealthEscalation.class.getClassLoader()));
                } catch (Throwable ignored) {
                }
            }
        }
        for (Class<?> host : hosts) {
            int[] cpState = PINNED_CPCACHE_PROGRESS.computeIfAbsent(host, ignored -> new int[2]);
            if (cpState[1] < 3) {
                int pinnedSlots = NativeBridge.pinKlassCpCache(host);
                if (pinnedSlots > cpState[0]) {
                    cpState[0] = pinnedSlots;
                    cpState[1] = 0;
                    CombatHooks.mark("stealth.cpcache_pinned");
                } else if (pinnedSlots > 0) {
                    cpState[1]++;
                }
            }
            for (Method m : host.getDeclaredMethods()) {
                if (PINNED_DEFENSE_METHODS.contains(m)) continue;
                int mod = m.getModifiers();
                if (Modifier.isAbstract(mod) || Modifier.isNative(mod)) continue;
                String name = m.getName();
                boolean shouldPin = false;
                if (host == CombatHooks.class) {
                    shouldPin = name.startsWith("guard") || name.startsWith("filter")
                            || name.startsWith("clamp") || name.startsWith("recoverHolder")
                            || name.startsWith("unsafe") || "committedRetirement".equals(name);
                } else if (host == HolderGuard.class) {
                    shouldPin = "maintainNative".equals(name) || "holding".equals(name)
                            || "guardEvent".equals(name) || "pulseAllHolders".equals(name)
                            || "playerTick".equals(name) || "attack".equals(name)
                            || "damage".equals(name) || "death".equals(name);
                } else if (host == HolderArmor.class) {
                    shouldPin = "syncHolder".equals(name) || "healTickFast".equals(name)
                            || "recoverStolenMainHand".equals(name) || "isGuardedHolder".equals(name)
                            || name.startsWith("guard") || name.startsWith("filter") || name.startsWith("clamp");
                } else if (host == CombatKernel.class) {
                    shouldPin = "guardHolderEvent".equals(name) || "filterHolderHealth".equals(name)
                            || "holding".equals(name) || "holdingClient".equals(name)
                            || "restoreViableHealth".equals(name) || "guardHealth".equals(name);
                } else if (host == ClientCombat.class) {
                    shouldPin = "poll".equals(name) || "pollFrame".equals(name)
                            || "guardRenderFrame".equals(name) || "guardSetScreen".equals(name)
                            || "shouldLockCursor".equals(name) || "guardDeathScreenRender".equals(name);
                } else {
                    shouldPin = "hurt".equals(name) || "m_6469_".equals(name)
                            || "actuallyHurt".equals(name) || "m_6475_".equals(name)
                            || "die".equals(name) || "m_6667_".equals(name)
                            || "kill".equals(name) || "m_6074_".equals(name)
                            || "tickDeath".equals(name) || "m_6153_".equals(name)
                            || "setHealth".equals(name) || "m_21153_".equals(name)
                            || "getHealth".equals(name) || "m_21223_".equals(name)
                            || "getMaxHealth".equals(name) || "m_21233_".equals(name)
                            || "setRemoved".equals(name) || "m_142467_".equals(name)
                            || "remove".equals(name) || "m_142687_".equals(name)
                            || "isAlive".equals(name) || "m_6084_".equals(name)
                            || "isDeadOrDying".equals(name) || "m_21224_".equals(name)
                            || "hurtTo".equals(name) || "m_108760_".equals(name)
                            || "shouldShowDeathScreen".equals(name) || "m_108632_".equals(name)
                            || "releaseMouse".equals(name) || "m_91602_".equals(name)
                            || "render".equals(name) || "m_109093_".equals(name) || "m_114384_".equals(name)
                            || "renderLevel".equals(name) || "m_109599_".equals(name) || "m_109089_".equals(name)
                            || "renderEntity".equals(name) || "m_109517_".equals(name)
                            || "shouldRender".equals(name) || "m_114397_".equals(name);
                }
                if (shouldPin && NativeBridge.pinCompiledMethod(m)) {
                    PINNED_DEFENSE_METHODS.add(m);
                    CombatHooks.mark("stealth.nmethod_pinned");
                }
            }
        }
    }

    static boolean classReferencesNocturneHooks(Class<?> cls) {
        if (cls == null) {
            return false;
        }
        if (!StealthReflection.ensureConstantPoolAccess()
                || StealthReflection.mhGetConstantPool == null
                || StealthReflection.mhCpGetSize == null
                || StealthReflection.mhCpGetTagAt == null) {
            return CoreIntegrity.asmActive();
        }
        try {
            Object cp = StealthReflection.mhGetConstantPool.invoke(StealthReflection.javaLangAccess, cls);
            if (cp == null) {
                return false;
            }
            int size = (int) StealthReflection.mhCpGetSize.invoke(cp);
            for (int i = 1; i < size; i++) {
                try {
                    Object tag = StealthReflection.mhCpGetTagAt.invoke(cp, i);
                    if (tag == StealthReflection.cpTagClass && StealthReflection.mhCpGetClassAtIfLoaded != null) {
                        Class<?> refCls = (Class<?>) StealthReflection.mhCpGetClassAtIfLoaded.invoke(cp, i);
                        if (refCls != null && refCls.getName().startsWith("scorn.noc.")) {
                            return true;
                        }
                    } else if (StealthReflection.mhCpGetMemberRefInfoAt != null
                            && (tag == StealthReflection.cpTagMethodRef
                                    || tag == StealthReflection.cpTagInterfaceMethodRef
                                    || (StealthReflection.cpTagFieldRef != null
                                            && tag == StealthReflection.cpTagFieldRef))) {
                        String[] info = (String[]) StealthReflection.mhCpGetMemberRefInfoAt.invoke(cp, i);
                        if (info != null && info.length > 0 && info[0] != null
                                && (info[0].startsWith("scorn/noc/") || info[0].startsWith("scorn.noc."))) {
                            return true;
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
            return false;
        } catch (Throwable ignored) {
            return CoreIntegrity.asmActive();
        }
    }

    static boolean isCoreTargetHealthy(Class<?> cls) {
        if (cls == null) {
            return true;
        }
        if (cls == CoreIntegrity.class) {
            return CoreIntegrity.asmActive();
        }
        if (!classReferencesNocturneHooks(cls)) {
            return false;
        }
        if (MetaspaceSurgery.isReady()) {
            String[] headMethods = switch (cls.getName()) {
                case "net.minecraft.world.entity.Entity" -> new String[]{"setRemoved", "m_142467_"};
                case "net.minecraft.world.entity.LivingEntity" ->
                        new String[]{"setHealth", "m_21153_", "getHealth", "m_21223_"};
                case "net.minecraft.client.Minecraft" ->
                        new String[]{"setScreen", "m_91152_", "runTick", "m_91383_"};
                case "net.minecraft.client.renderer.LevelRenderer" ->
                        new String[]{"renderEntity", "m_109517_", "renderLevel", "m_109599_"};
                default -> null;
            };
            if (headMethods != null) {
                for (String mName : headMethods) {
                    if (MetaspaceSurgery.isMethodHeadStubbed(cls, mName, null)) {
                        return false;
                    }
                }
            }
        }
        return true;
    }

    private static List<Class<?>> collectStandardCoreTargets() {
        List<Class<?>> targets = new ArrayList<>();
        Collections.addAll(targets,
                CoreIntegrity.class,
                Entity.class,
                LivingEntity.class,
                net.minecraft.world.entity.player.Player.class,
                net.minecraft.server.level.ServerPlayer.class,
                ServerLevel.class,
                net.minecraft.world.level.entity.PersistentEntitySectionManager.class,
                net.minecraft.world.level.entity.LevelEntityGetterAdapter.class,
                net.minecraft.world.entity.player.Inventory.class,
                net.minecraft.network.syncher.SynchedEntityData.class,
                net.minecraft.server.MinecraftServer.class);
        if (net.minecraftforge.fml.loading.FMLEnvironment.dist == net.minecraftforge.api.distmarker.Dist.CLIENT) {
            for (String clientCls : new String[]{
                    "net.minecraft.client.Minecraft",
                    "net.minecraft.client.player.LocalPlayer",
                    "net.minecraft.client.multiplayer.ClientLevel",
                    "net.minecraft.world.level.entity.TransientEntitySectionManager",
                    "net.minecraft.client.MouseHandler",
                    "net.minecraft.client.KeyMapping",
                    "net.minecraft.client.renderer.GameRenderer",
                    "net.minecraft.client.renderer.LevelRenderer",
                    "net.minecraft.client.renderer.entity.EntityRenderDispatcher",
                    "net.minecraft.client.renderer.entity.LivingEntityRenderer",
                    "net.minecraft.client.gui.Gui"}) {
                try {
                    targets.add(Class.forName(clientCls, false, StealthEscalation.class.getClassLoader()));
                } catch (Throwable ignored) {
                }
            }
        }
        return targets;
    }

    private static List<Class<?>> findDamagedStandardCoreTargets(boolean fullIfAsmInactive) {
        List<Class<?>> targets = collectStandardCoreTargets();
        if (fullIfAsmInactive && !CoreIntegrity.asmActive()) {
            return targets;
        }
        List<Class<?>> damaged = new ArrayList<>();
        for (Class<?> c : targets) {
            if (!isCoreTargetHealthy(c)) {
                damaged.add(c);
            }
        }
        return damaged;
    }

    private static int healStandardCoreTargets() {
        return NativeBridge.healStandardCoreClasses(collectStandardCoreTargets().toArray(new Class<?>[0]));
    }

    static void syncAndVerifyNativeStateMirror() {
        if (!NativeBridge.isReady()) {
            return;
        }
        long counts = NativeBridge.nativeMirrorCounts();
        int nativeExec = (int) (counts >>> 32);
        int nativeDisarmed = (int) (counts & 0xFFFFFFFFL);
        boolean execMismatch = nativeExec > ExecutedTargets.committedCount()
                || (nativeExec > 0 && NativeBridge.nativeExecutedDigest() != ExecutedTargets.committedXorDigest());
        if (execMismatch) {
            String[] rawUuids = NativeBridge.fetchNativeExecutedUuids();
            if (rawUuids != null && rawUuids.length > 0) {
                List<UUID> missing = new ArrayList<>();
                for (String s : rawUuids) {
                    if (s == null || s.isEmpty()) continue;
                    try {
                        UUID u = UUID.fromString(s);
                        if (!ExecutedTargets.isCommitted(u)) {
                            missing.add(u);
                        }
                    } catch (IllegalArgumentException ignored) {
                    }
                }
                if (!missing.isEmpty()) {
                    ExecutedTargets.restoreCommittedFromMirror(missing);
                    CombatHooks.mark("stealth.native_state_restored");
                }
            }
        }
        boolean disarmedMismatch = nativeDisarmed > StealthDisarmEngine.DISARMED_INTERNAL_PREFIXES.size()
                || (nativeDisarmed > 0
                        && NativeBridge.nativeDisarmedDigest() != StealthDisarmEngine.disarmedPrefixesXorDigest())
                || System.getProperties().get(StealthDisarmEngine.PROP_DISARMED_INTERNAL_PREFIXES)
                        != StealthDisarmEngine.DISARMED_INTERNAL_PREFIXES_VIEW;
        if (disarmedMismatch) {
            if (StealthDisarmEngine.restoreDisarmedPrefixesFromMirror(NativeBridge.fetchNativeDisarmedPrefixes())) {
                CombatHooks.mark("stealth.native_state_restored");
            }
        }
    }

    static void periodicDefenseAudit(long gameTime) {
        long nowNanos = System.nanoTime();
        boolean vigilant = StealthFieldScrub.isStartupEnvironmentElevated() || StealthDisarmEngine.hasDisarmedPrefixes();
        long intervalNanos = vigilant ? 500_000_000L : 2_000_000_000L;
        long last = lastAuditTick;
        if (last != Long.MIN_VALUE && nowNanos - last < intervalNanos) return;
        if (!NativeBridge.isReady()) {
            boolean standardEdition = NativeBridge.isStandardEdition();
            boolean agentReady = NativeBridge.isStandardAgentReady();
            if (!standardEdition && !agentReady) return;
            lastAuditTick = nowNanos;
            NativeBridge.auditStandardNativeSurface(true);
            if (standardEdition && (!CoreIntegrity.asmActive() || !agentReady)
                    && jvmtiRecoveryFailures < 2
                    && (lastJvmtiRecoveryAttemptNanos == Long.MIN_VALUE
                            || nowNanos - lastJvmtiRecoveryAttemptNanos >= 30_000_000_000L)) {
                lastJvmtiRecoveryAttemptNanos = nowNanos;
                int healed = NativeBridge.snapHealStandardJvm();
                if (healed == 0 && StandardNativeShield.cachedJvmSpanCount() == 0) {
                    NativeBridge.healStandardJvmText();
                }
                if (!agentReady) {
                    NativeBridge.retryStandardAgentAttach();
                    agentReady = NativeBridge.isStandardAgentReady();
                }
                if (agentReady && !CoreIntegrity.asmActive()) {
                    NativeBridge.recoverStandardAfterJvmtiHeal();
                }
                if (!CoreIntegrity.asmActive()) {
                    jvmtiRecoveryFailures++;
                }
            }
            if (!agentReady) return;
            if (lastCoreHealNanos == Long.MIN_VALUE) {
                lastCoreHealNanos = nowNanos;
                return;
            }
            long coreIntervalNanos = vigilant ? 5_000_000_000L : 15_000_000_000L;
            boolean duePeriodicCoreAudit = nowNanos - lastCoreHealNanos >= coreIntervalNanos;
            boolean asmBroken = !CoreIntegrity.asmActive();
            if (asmBroken || duePeriodicCoreAudit) {
                lastCoreHealNanos = nowNanos;
                List<Class<?>> damaged = findDamagedStandardCoreTargets(true);
                if (damaged.isEmpty()) {
                    return;
                }
                if (standardCanaryBlocked
                        && lastStandardCanaryProbeNanos != Long.MIN_VALUE
                        && nowNanos - lastStandardCanaryProbeNanos < 60_000_000_000L) {
                    return;
                }
                lastStandardCanaryProbeNanos = nowNanos;
                NativeBridge.snapHealStandardJvm();
                if (!NativeBridge.verifyRetransformCanary()) {
                    standardCanaryBlocked = true;
                    return;
                }
                standardCanaryBlocked = false;
                if (NativeBridge.healStandardCoreClasses(damaged.toArray(new Class<?>[0])) > 0) {
                    CombatHooks.mark("stealth.standard_core_healed");
                }
            }
            return;
        }
        lastAuditTick = nowNanos;

        syncAndVerifyNativeStateMirror();
        pinCriticalDefenseMethods();
        if (NativeBridge.healPinnedMethods(false) > 0) {
            CombatHooks.mark("stealth.nmethod_healed");
        }
        NativeBridge.refreshHolderFieldWatch();
        if (!NativeBridge.verifyJniTableGuard()) {
            CombatHooks.mark("stealth.jni_guard_reassert_failed");
        }
        long coreIntervalNanos = vigilant ? 5_000_000_000L : 15_000_000_000L;
        if (!CoreIntegrity.asmActive() || lastCoreHealNanos == Long.MIN_VALUE
                || nowNanos - lastCoreHealNanos >= coreIntervalNanos) {
            lastCoreHealNanos = nowNanos;
            if (healStandardCoreTargets() > 0) {
                CombatHooks.mark("stealth.native_core_healed");
            }
            if (!NativeBridge.verifyRetransformCanary()) {
                CombatHooks.mark("stealth.retransform_canary_failed");
            }
        }

        ByteBuffer buf = NativeBridge.sharedTelemetryBuffer();
        if (buf == null || buf.capacity() < 88) return;
        if (buf.getLong(0) != TELEMETRY_MAGIC) return;
        int envs = buf.getInt(48);
        int stripped = buf.getInt(56);
        if (envs > 5 && envs > lastObservedEnvs) {
            lastObservedEnvs = envs;
            long scrubbed = NativeBridge.auditAndScrubJplis(true);
            if ((scrubbed & 0xffffL) > 0L || stripped > 0) {
                CombatHooks.mark("stealth.jplis_scrubbed");
            }
        }
    }

    static String telemetrySummary() {
        if (!NativeBridge.isReady()) return "unavailable";
        ByteBuffer buf = NativeBridge.sharedTelemetryBuffer();
        if (buf == null || buf.capacity() < 88 || buf.getLong(0) != TELEMETRY_MAGIC) return "unready";
        for (int attempt = 0; attempt < 4; attempt++) {
            long seq1 = buf.getLong(8);
            if ((seq1 & 1L) != 0L) {
                Thread.onSpinWait();
                continue;
            }
            int flags = buf.getInt(20);
            long tacticalHits = buf.getLong(40);
            int envs = buf.getInt(48);
            int stripped = buf.getInt(56);
            int klassSwaps = buf.getInt(60);
            int cpPatches = buf.getInt(72);
            int jitBinds = buf.getInt(76);
            int jplisScrubs = buf.getInt(80);
            long holderDrSaves = buf.capacity() >= 128 ? buf.getLong(96) : 0L;
            long gcEpoch = buf.capacity() >= 128 ? buf.getLong(104) : 0L;
            int hiddenSweeps = buf.capacity() >= 128 ? buf.getInt(112) : 0;
            int pinned = buf.capacity() >= 128 ? buf.getInt(116) : 0;
            int pinnedHeals = buf.capacity() >= 128 ? buf.getInt(120) : 0;
            int frozenThreads = buf.capacity() >= 128 ? buf.getInt(124) : 0;
            if (buf.getLong(8) == seq1 || attempt == 3) {
                return "Telemetry[directSyscall=" + ((flags & 2) != 0)
                        + ", tacticalActive=" + ((flags & 16) != 0)
                        + ", holderWatch=" + ((flags & 32) != 0)
                        + ", tacticalHits=" + tacticalHits
                        + ", holderDrSaves=" + holderDrSaves
                        + ", gcEpoch=" + gcEpoch
                        + ", envs=" + envs + ", stripped=" + stripped
                        + ", klassSwaps=" + klassSwaps
                        + ", cpPatches=" + cpPatches
                        + ", jitBinds=" + jitBinds
                        + ", hiddenSweeps=" + hiddenSweeps
                        + ", pinned=" + pinned + ", pinnedHeals=" + pinnedHeals
                        + ", frozenThreads=" + frozenThreads
                        + ", holderStrikes=" + StealthDisarmEngine.HOLDER_COUNTER_STRIKES.get()
                        + ", jplisScrubs=" + jplisScrubs + "]";
            }
        }
        return "unready";
    }

    // --- Package-private facade delegates preserving existing callers & tests ---

    static boolean isApplyingZeroHealth() {
        return StealthFieldScrub.isApplyingZeroHealth();
    }

    static <T> T runZeroHealthWrite(Supplier<T> action) {
        return StealthFieldScrub.runZeroHealthWrite(action);
    }

    static int rawEntityId(Entity e) {
        return StealthReflection.rawEntityId(e);
    }

    static UUID rawEntityUuid(Entity e) {
        return StealthReflection.rawEntityUuid(e);
    }

    static net.minecraft.world.phys.Vec3 rawEntityPos(Entity e) {
        return StealthReflection.rawEntityPos(e);
    }

    static net.minecraft.world.phys.AABB rawEntityBb(Entity e) {
        return StealthReflection.rawEntityBb(e);
    }

    static Level rawEntityLevel(Entity e) {
        return StealthReflection.rawEntityLevel(e);
    }

    static boolean hasAnomalousIdentityOrBounds(Entity e) {
        return StealthReflection.hasAnomalousIdentityOrBounds(e);
    }

    static boolean isStartupEnvironmentElevated() {
        return StealthFieldScrub.isStartupEnvironmentElevated();
    }

    static Set<String> getStaticRiskTags(Class<?> cls) {
        return StealthFieldScrub.getStaticRiskTags(cls);
    }

    static int computeStaticRiskWeight(Class<?> cls) {
        return StealthFieldScrub.computeStaticRiskWeight(cls);
    }

    static long readOopKlass(Object obj) {
        return StealthReflection.readOopKlass(obj);
    }

    static boolean writeOopKlass(Object obj, long klassWord) {
        return StealthReflection.writeOopKlass(obj, klassWord);
    }

    static Object readField(Object owner, String nameA, String nameB) {
        return StealthReflection.readField(owner, nameA, nameB);
    }

    static boolean writeField(Object owner, String nameA, String nameB, Object value) {
        return StealthReflection.writeField(owner, nameA, nameB, value);
    }

    static boolean writeDoubleField(Object owner, String nameA, String nameB, double value) {
        return StealthReflection.writeDoubleField(owner, nameA, nameB, value);
    }

    static boolean writeFloatField(Object owner, String nameA, String nameB, float value) {
        return StealthReflection.writeFloatField(owner, nameA, nameB, value);
    }

    static boolean readBooleanField(Object owner, String nameA, String nameB) {
        return StealthReflection.readBooleanField(owner, nameA, nameB);
    }

    static boolean writeBooleanField(Object owner, String nameA, String nameB, boolean value) {
        return StealthReflection.writeBooleanField(owner, nameA, nameB, value);
    }

    static boolean writeIntField(Object owner, String nameA, String nameB, int value) {
        return StealthReflection.writeIntField(owner, nameA, nameB, value);
    }

    static void scrubTargetPrivateFields(Entity target) {
        StealthFieldScrub.scrubTargetPrivateFields(target);
    }

    static boolean scrubZeroHealthInstanceFields(LivingEntity target) {
        return StealthFieldScrub.scrubZeroHealthInstanceFields(target);
    }

    static ConcurrentHashMap<Class<?>, Long> heavySweepTableForTest() {
        return StealthDisarmEngine.heavySweepTableForTest();
    }

    static boolean tryAcquireHeavySweepBudget(Class<?> targetCls) {
        return StealthDisarmEngine.tryAcquireHeavySweepBudget(targetCls);
    }

    static boolean tryAcquireSubSweepWindow(
            ConcurrentHashMap<Class<?>, Long> table, Class<?> cls, long cooldownNanos) {
        return StealthDisarmEngine.tryAcquireSubSweepWindow(table, cls, cooldownNanos);
    }

    static void purgeEntityFromStaticContainers(Entity target) {
        StealthContainerSweep.purgeEntityFromStaticContainers(target);
    }

    static void purgeEntityFromStaticContainersNow(Entity target) {
        StealthContainerSweep.purgeEntityFromStaticContainersNow(target);
    }

    static int sweepThirdPartyStaticAndBusRefs(Object target, Object excludedRoots) {
        return StealthContainerSweep.sweepThirdPartyStaticAndBusRefs(target, excludedRoots);
    }

    static int sweepRendererMapCaches(Map<?, ?> rendererMap, Object target, Entity targetEntity,
            UUID targetUuid, String targetModPkg, Object... excludedRoots) {
        return StealthContainerSweep.sweepRendererMapCaches(
                rendererMap, target, targetEntity, targetUuid, targetModPkg, excludedRoots);
    }

    static Object readFirstStaticToken(Class<?> contextClass, String ownerClassName, String fieldName) {
        return StealthReflection.readFirstStaticToken(contextClass, ownerClassName, fieldName);
    }

    static boolean invokeHealthWriteBridge(LivingEntity target, float health) {
        return StealthFieldScrub.invokeHealthWriteBridge(target, health);
    }

    static boolean zeroInstanceField(Entity target, String ownerClassName, String fieldName, float value) {
        return StealthFieldScrub.zeroInstanceField(target, ownerClassName, fieldName, value);
    }

    static boolean writeSynchedHealthAccessor(Entity target, EntityDataAccessor<?> accessor, float health) {
        return StealthFieldScrub.writeSynchedHealthAccessor(target, accessor, health);
    }

    static EntityDataAccessor<Float> resolveLivingHealthAccessor() {
        return StealthFieldScrub.resolveLivingHealthAccessor();
    }

    static float safeReadEntityHealth(Entity target) {
        return StealthReflection.safeReadEntityHealth(target);
    }

    static boolean forceZeroSynchedFloatHealth(LivingEntity target, float priorHealth) {
        return StealthFieldScrub.forceZeroSynchedFloatHealth(target, priorHealth);
    }

    static void disarmAttachedControllers(Entity target, boolean hasNativeBridge) {
        StealthContainerSweep.disarmAttachedControllers(target, hasNativeBridge);
    }

    static boolean scrubPackedUuidLongArray(long[] longs, long msb, long lsb) {
        return StealthFieldScrub.scrubPackedUuidLongArray(longs, msb, lsb);
    }

    static boolean scrubSplitUuidLongArrays(List<long[]> arrays, long msb, long lsb) {
        return StealthFieldScrub.scrubSplitUuidLongArrays(arrays, msb, lsb);
    }

    static void purgeThreadLocalsAndLambdas(Entity target, UUID targetUuid, String pkgPrefix) {
        StealthContainerSweep.purgeThreadLocalsAndLambdas(target, targetUuid, pkgPrefix, null);
    }

    static List<Entity> collectGhostEntities(Level level) {
        return StealthContainerSweep.collectGhostEntities(level);
    }

    static long objectFieldOffset(Field field) {
        return StealthReflection.objectFieldOffset(field);
    }

    static boolean isInternalNocturneCaller() {
        return StealthReflection.isInternalNocturneCaller();
    }

    static boolean disarmForeignSpawnerOnStack() {
        return StealthDisarmEngine.disarmForeignSpawnerOnStack();
    }

    static boolean hasDisarmedPrefixes() {
        return StealthDisarmEngine.hasDisarmedPrefixes();
    }

    static boolean isDisarmedClass(String className) {
        return StealthDisarmEngine.isDisarmedClass(className);
    }

    static boolean isDisarmedClassFast(Class<?> cls) {
        return StealthDisarmEngine.isDisarmedClassFast(cls);
    }

    static boolean hasDisarmedCulprits() {
        return StealthDisarmEngine.hasDisarmedCulprits();
    }

    static void recordForeignSystemPropertyWrite(String key) {
        StealthDisarmEngine.recordForeignSystemPropertyWrite(key);
    }

    static boolean isExactDisarmedCulpritClass(Class<?> cls) {
        return StealthDisarmEngine.isExactDisarmedCulpritClass(cls);
    }

    static boolean isCallerDisarmed() {
        return StealthDisarmEngine.isCallerDisarmed();
    }

    static boolean shouldBlockEventBusRegistration(Object listener) {
        return StealthDisarmEngine.shouldBlockEventBusRegistration(listener);
    }

    static String modPackagePrefix(String className) {
        return StealthReflection.modPackagePrefix(className);
    }

    static int disarmedPrefixEpoch() {
        return StealthDisarmEngine.disarmedPrefixEpoch();
    }

    static void mirrorDisarmedInternalPrefixForTest(String pkgPrefix) {
        StealthDisarmEngine.mirrorDisarmedInternalPrefix(pkgPrefix);
    }

    static void disarmEventBusAndMutePrefix(Class<?> culpritCls) {
        StealthDisarmEngine.disarmEventBusAndMutePrefix(culpritCls);
    }

    static void disarmEventBusAndMutePrefix(String culpritClassName) {
        StealthDisarmEngine.disarmEventBusAndMutePrefix(culpritClassName);
    }

    static Field[] declaredFieldsRaw(Class<?> cls) {
        return StealthReflection.declaredFieldsRaw(cls);
    }

    static String jvmMethodDescriptor(Method method) {
        return StealthReflection.jvmMethodDescriptor(method);
    }

    static long fnv1a64(String s) {
        return StealthReflection.fnv1a64(s);
    }

    static long disarmedPrefixesXorDigest() {
        return StealthDisarmEngine.disarmedPrefixesXorDigest();
    }

    static boolean restoreDisarmedPrefixesFromMirror(String[] authoritativePrefixes) {
        return StealthDisarmEngine.restoreDisarmedPrefixesFromMirror(authoritativePrefixes);
    }

    static boolean shouldInterceptCall(String callerName, String owner, String mname, String desc, Class<?> targetCls) {
        return StealthDisarmEngine.shouldInterceptCall(callerName, owner, mname, desc, targetCls);
    }

    static boolean isDisguisedFrameworkClass(Class<?> cls) {
        return StealthReflection.isDisguisedFrameworkClass(cls);
    }

    static boolean isDisguisedFrameworkClass(Class<?> cls, boolean enforceJpms) {
        return StealthReflection.isDisguisedFrameworkClass(cls, enforceJpms);
    }

    static boolean isTrustedVanillaClass(Class<?> cls) {
        return StealthReflection.isTrustedVanillaClass(cls);
    }

    static boolean isSystemOrEngineClass(Class<?> cls) {
        return StealthReflection.isSystemOrEngineClass(cls);
    }

    static int recoverHijackedHolderLifecycle(net.minecraft.world.entity.player.Player player) {
        return StealthDisarmEngine.recoverHijackedHolderLifecycle(player);
    }
}

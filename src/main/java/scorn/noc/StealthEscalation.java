package scorn.noc;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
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
    private static final Set<ClassLoader> QUARANTINED_CUSTOM_LOADERS =
            Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final Set<EntityType<?>> QUARANTINED_CUSTOM_TYPES =
            Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final ConcurrentHashMap<Class<?>, Long> QUARANTINED_SPAWN_AURA = new ConcurrentHashMap<>();
    private static final Map<ResourceKey<Level>, ServerLevel> BASELINE_SERVER_LEVELS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, Integer> HOLDER_ATTACK_COUNTS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, Integer> SHIELD_LOG_COUNTS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<Class<?>, long[]> RAPID_CLASS_KILLS = new ConcurrentHashMap<>();

    private static volatile long lastAuditTick = Long.MIN_VALUE;
    private static volatile long lastCoreHealNanos = Long.MIN_VALUE;
    private static volatile long lastJvmtiRecoveryAttemptNanos = Long.MIN_VALUE;
    private static volatile int jvmtiRecoveryFailures = 0;
    private static volatile boolean standardCanaryBlocked = false;
    private static volatile long lastStandardCanaryProbeNanos = Long.MIN_VALUE;

    static {
        System.getProperties().put(
                StealthDisarmEngine.PROP_DISARMED_INTERNAL_PREFIXES,
                StealthDisarmEngine.DISARMED_INTERNAL_PREFIXES_VIEW);
    }

    private StealthEscalation() {}

    static void recordSuspiciousCaller(Object target) {
        if (!NativeBridge.isStandardEdition()) {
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
        if (target == null || CombatHooks.isRealPlayer(target)) return;
        Class<?> targetCls = target.getClass();
        String clsName = targetCls.getName();
        if (StealthReflection.isSystemOrEngineClass(targetCls)) return;
        String modPkg = StealthReflection.modPackagePrefix(clsName);
        neutralizeHostileMachineryCommon(targetCls, clsName, modPkg, hasNativeBridge);
        repairServerHostileTampering(level, targetCls, modPkg);
    }

    static void neutralizeHostileEntityMachineryClient(Entity target) {
        if (target == null || CombatHooks.isRealPlayer(target)) return;
        Class<?> targetCls = target.getClass();
        String clsName = targetCls.getName();
        if (StealthReflection.isSystemOrEngineClass(targetCls)) return;
        String modPkg = StealthReflection.modPackagePrefix(clsName);
        neutralizeHostileMachineryCommon(targetCls, clsName, modPkg, false);
    }

    private static void neutralizeHostileMachineryCommon(
            Class<?> targetCls, String clsName, String modPkg, boolean hasNativeBridge) {
        StealthDisarmEngine.StaticScrubBatch batch = new StealthDisarmEngine.StaticScrubBatch();
        StealthDisarmEngine.resetHostileClassStaticState(targetCls, targetCls, modPkg, null, batch);
        if (targetCls.isHidden()) {
            Class<?> superCls = targetCls.getSuperclass();
            if (superCls != null && !StealthReflection.isSystemOrEngineClass(superCls)) {
                StealthDisarmEngine.resetHostileClassStaticState(
                        superCls, superCls, StealthReflection.modPackagePrefix(superCls.getName()), null, batch);
                StealthDisarmEngine.disarmEventBusAndMutePrefix(superCls);
            }
        }
        for (Class<?> sus : StealthDisarmEngine.SUSPICIOUS_CALLERS) {
            if (sus != null && sus != targetCls && !StealthReflection.isSystemOrEngineClass(sus)
                    && modPkg != null && modPkg.equals(StealthReflection.modPackagePrefix(sus.getName()))) {
                StealthDisarmEngine.resetHostileClassStaticState(sus, targetCls, modPkg, null, batch);
            }
        }
        StealthDisarmEngine.resetDisarmedPackageLoadedClasses(targetCls, modPkg, batch);
        StealthDisarmEngine.disarmEventBusAndMutePrefix(targetCls);
        StealthDisarmEngine.pinDisarmedPrefix(StealthReflection.exactPackagePrefix(clsName));
        if (modPkg != null && !modPkg.equals(StealthReflection.exactPackagePrefix(clsName))) {
            StealthDisarmEngine.pinDisarmedPrefix(modPkg);
            StealthDisarmEngine.unregisterEventBusListenersForPrefix(modPkg);
        }
        if (NativeBridge.isStandardAgentReady()) {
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
        if (target == null || !NativeBridge.isStandardEdition()) return;
        StealthFieldScrub.scrubTargetPrivateFields(target);
        KlassShadow.shadowInstance(target);

        Class<?> targetCls = target.getClass();
        String targetPkg = StealthReflection.modPackagePrefix(targetCls.getName());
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
            if (!targetCls.isHidden() && NativeBridge.isStandardAgentReady()
                    && Modifier.isFinal(targetCls.getModifiers())) {
                StealthDisarmEngine.neutralizeControllerClassMethods(targetCls);
            }
        }
        if (!targetCls.isHidden() && !StealthReflection.isSystemOrEngineClass(targetCls)) {
            StealthDisarmEngine.recordSuspiciousCaller(targetCls);
            StealthDisarmEngine.disarmEventBusAndMutePrefix(targetCls.getName());
        }
        if (NativeBridge.isStandardAgentReady()) {
            for (Class<?> callerCls : StealthDisarmEngine.SUSPICIOUS_CALLERS) {
                StealthDisarmEngine.analyzeAndRedirectCaller(callerCls, targetCls);
            }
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
        if (candidate == null || CombatHooks.isRealPlayer(candidate)) return false;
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
        lastAuditTick = Long.MIN_VALUE;
        lastCoreHealNanos = Long.MIN_VALUE;
        lastJvmtiRecoveryAttemptNanos = Long.MIN_VALUE;
        jvmtiRecoveryFailures = 0;
        standardCanaryBlocked = false;
        lastStandardCanaryProbeNanos = Long.MIN_VALUE;
    }

    static void recordCustomExecution(ServerLevel level, Entity target) {
        if (level == null || target == null || CombatHooks.isRealPlayer(target)) return;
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
            if (NativeBridge.isStandardEdition()) {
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
        if (!NativeBridge.isStandardEdition()) return;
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
            if (NativeBridge.isStandardAgentReady()) {
                StealthDisarmEngine.neutralizeOffendingFrame(primaryCls, methodName, methodDesc, null);
            }
            if (hits >= freezeThreshold) {
                StealthDisarmEngine.disarmEventBusAndMutePrefix(primaryCls.getName());
                recordModsProvenanceFromFrames(offenders);
            }
        }
        if ((lethalVector || attackerRisk >= 4) && NativeBridge.isStandardAgentReady()) {
            long now = System.nanoTime();
            if (!CoreIntegrity.asmActive() || lastCoreHealNanos == Long.MIN_VALUE
                    || now - lastCoreHealNanos >= 1_000_000_000L) {
                lastCoreHealNanos = now;
                if (healStandardCoreTargets() > 0) {
                    CombatHooks.mark("stealth.standard_core_healed");
                }
            }
        }
    }

    static boolean handleMainThreadThrowable(Throwable failure, boolean activeHolder) {
        if (failure == null || isProtectedSystemThrowable(failure)) return false;
        HotSpotFlagShield.defuseNullPointerException(failure);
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
        if (MetaspaceSurgery.isReady()) {
            if (MetaspaceSurgery.healEventBusPostIfTampered(true) == 0) {
                MetaspaceSurgery.repairHijackedEventBusPostFromStack(frameArr);
            }
        }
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

    static void periodicDefenseAudit(long gameTime) {
        long nowNanos = System.nanoTime();
        boolean vigilant = StealthFieldScrub.isStartupEnvironmentElevated() || StealthDisarmEngine.hasDisarmedPrefixes();
        long intervalNanos = vigilant ? 500_000_000L : 2_000_000_000L;
        long last = lastAuditTick;
        if (last != Long.MIN_VALUE && nowNanos - last < intervalNanos) return;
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
            boolean canaryOk = NativeBridge.verifyRetransformCanary();
            Class<?>[] damagedArr = damaged.toArray(new Class<?>[0]);
            int healed = NativeBridge.healStandardCoreClasses(damagedArr);
            if (healed <= 0 && !canaryOk) {
                healed = NativeBridge.healStandardCoreClassesViaChannel4(damagedArr);
            }
            if (healed > 0) {
                standardCanaryBlocked = false;
                CombatHooks.mark(canaryOk
                        ? "stealth.standard_core_healed"
                        : "stealth.standard_core_healed_redefine");
            } else if (!canaryOk) {
                standardCanaryBlocked = true;
            } else {
                standardCanaryBlocked = false;
            }
        }
    }

    static String telemetrySummary() {
        return "unavailable";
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

    static boolean probeAndZeroMonotonicHealth(LivingEntity target) {
        return MonotonicHealthProbe.probeAndZero(target);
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

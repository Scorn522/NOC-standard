---
name: minecraft-forge-1201-instant-kill-native
description: Build, extend, and debug Minecraft Java Edition 1.20.1 Forge instant-kill or entity-erasure mods on Java 17. Use for custom weapons and active skills, cone or area targeting, protected-entity defense, Forge events, client/server entity consistency, custom bytecode transformers, JVMTI/JNI native bridges, class retransformation, and Windows x64 native packaging.
---

# Minecraft Forge 1.20.1 Instant-Kill Mod

When implementing an instant-kill mod for Forge 1.20.1, treat "instant kill" as a configurable entity-state transition pipeline rather than simply increasing a damage value. Choose among normal death, forced erasure, or a combination of both based on the feature; implement defenses as layered interception and state repair; and keep Native/JVMTI to a narrow bridge that supports loaded-class rewriting and JVM-level capabilities.

This document targets Java 17, Minecraft 1.20.1, and Forge 47.x. Do not mix in APIs, mapping names, or lifecycle assumptions from Fabric, Paper, Spigot, or other Minecraft versions.

For NeoForge developers targeting Minecraft 1.21.x, this document can serve as a reference.

## What Is Instant Kill?

Minecraft instant kill, hereafter abbreviated as MS, has developed into its own relatively niche Minecraft community.

People define instant kill differently. Some view it as:

- Childish play
- Cheats
- Virus creation
- Cash grabs
- Tasteless content or baiting
- Targeted attacks

But is that really the whole story? Six years ago, perhaps it was. At the time, almost anyone could write an "instant-kill" mod by using calls such as `setHealth` and `isDead`.

That is no longer enough to enter this field.

To create at least a T1 high-end tool today, you need to:

1. Understand the JDK, including but not limited to memory layout and APIs.
2. Understand bytecode manipulation.
3. Understand a range of low-level implementations.
4. Understand the Windows API.
5. Know C++, Rust, or assembly language.

After learning these, you must fully implement them in your instant-kill mod to protect both your mod's bytecode and Minecraft's bytecode from modification or interception, while also handling bytecode changes made by other instant-kill mods.

If you complete this and want to attempt the T0 category, first understand topics such as:

1. Defining a JDK class independently of the JDK.
2. Hooking your Native functions entirely from Java.
3. Disabling your own JVMTI entirely from Java.

Then you must fully defeat a T0 high-end tool. The criteria for a complete defeat are:

1. All health displays are zero, including data health, `getHealth`, and background data displays.
2. The death screen appears without flickering or missing content.
3. Health in the GUI is zero.

Then you must also defeat the entities carried by the T0 tool. The criteria are:

1. They do not appear in `say @e`.
2. They disappear from the Forge entity list.
3. They disappear from the `E` count in F3.

Here are some relatively simple open-source instant-kill techniques from me or others:

- All Return: also called "full return" in Chinese. It clears an overridden method body and returns the parent-class value; for `void` methods, it clears the body and then calls `super.xxx()`.
- Field Backtrack: records all field values and restores them when triggered. Advanced field backtracking can restore values directly in memory.
- JNCT/JLTN: Native without Native.

There are also several basic rules in the instant-kill community:

1. Do not modify files, including dependency files and mod files.
2. Do not target another mod directly, including by reflection, `MethodHandle`, `VarHandle`, or direct use of its classes.
3. Do not delete another mod's files.

Violating these rules does not make a legitimate instant-kill mod. It is considered low-skill disruptive behavior.

## Define the Capability Boundary First

Define the following rules for every attack capability before writing item, event, or injection code:

| Dimension | Rules That Must Be Defined |
| --- | --- |
| Trigger | Regular left-click, `hurtEnemy`, charged release, swing, key packet, command, or timed skill. |
| Targets | Whether to exclude players, the caster, erased entities, protected entities, dropped items, armor stands, pets, bosses, and multipart entities. |
| Range | Single target, sphere, cone, ray, or all dimensions; specify radius, angle, length, and limits. |
| Result | Normal death, direct erasure, client-only visual erasure, retained drops, duplicated drops, or respawning disabled. |
| Defense | Who may enter the protected state, and whether the state is determined by a held item, entity tag, allowlist, persistent list, or capability module. |
| Synchronization | What the server and client each need to do; whether explicit network packets, tracking callbacks, or reload-area compensation are needed. |
| Toggles | Put high-risk behavior behind module or configuration toggles, with default target scope and drop policy. |

Do not treat "players cannot be killed" and "any entity cannot be killed" as the same condition. Players, normal mobs, item entities, and multipart bosses have different erasure and recovery paths.

## Overall Architecture

Use the following responsibility layers. You may rename them, but do not mix these responsibilities into one item callback.

```text
Item / Key / Forge Event
        |
        v
Target selector -> target policy -> kill/defense state service
        |                                 |
        |                                 +-> Forge event cancellation
        |                                 +-> entity/living/data/callback hooks
        v
logical server queue -> death or erase executor -> client consistency
        |
        v
Class transformer -> JNA/JNI bridge -> JVMTI retransform/redefine
```

Maintain at least two mutually exclusive states:

| State | Meaning | Primary Effects |
| --- | --- | --- |
| `PROTECTED` | The entity must remain in the world and remain continuously usable. | Cancel damage, death, and removal; repair health and synchronized data; preserve tracking and ticking. |
| `ERASED` | The entity must disappear from logic, tracking, rendering, and subsequent queries. | Stop ticking and tracking; mark it removed, invisible, and dead; clear entity indexes and multipart references. |

Use a UUID or entity ID plus dimension as the state key, and remove expired entries when an entity unloads, changes dimension, or the world closes. Do not rely on Java object references alone for long-term state.

## Three Instant-Kill Execution Modes

### 1. Normal Death

For targets that should preserve Minecraft's ecosystem behavior, use `LivingEntity.hurt`, `kill`, or the entity's public death API:

- Use a clearly sourced `DamageSource` so loot, statistics, advancements, death events, and attribution remain compatible.
- Keep Forge's `LivingAttackEvent`, `LivingHurtEvent`, and `LivingDeathEvent` observable and cancellable.
- Do not manually drop loot and also trigger normal death on the same target, or drops will be duplicated.
- Test rewards, phases, and part registries separately for the Wither, Ender Dragon, modded bosses, and multipart entities.

Use this mode for abilities that should still be considered combat, regardless of how high their damage is.

### 2. Entity Erasure

When the design goal is to erase an entity from the current world runtime rather than cause an ordinary death, use an erasure pipeline. It is a tightly coupled mechanism that requires a separate toggle, target filtering, and diagnostic logging.

Execute it in this order:

1. Select and copy a stable target snapshot. Do not modify an entity collection while iterating through it.
2. Filter out `Player`, protected entities, invalid entities, and disallowed `ItemEntity` instances.
3. Put targets into a serialized queue on the logical server thread.
4. Depending on policy, generate extra drops, play death sounds, or record audit information before erasure.
5. Mark the entity as `ERASED` first, so later injections immediately return a consistent state.
6. Invoke the entity removal lifecycle and stop players from tracking it.
7. Clear visible queries, ID/UUID indexes, tick lists, `ChunkMap` tracking records, and section storage in the server entity manager.
8. Clear client entity storage, the render-entity collection, client tick lists, and multipart entity tables.
9. Remove all `PartEntity` references for multipart entities. For entities such as the Ender Dragon that have dedicated combat controllers, update their boss-fight state.
10. Fix position, velocity, callbacks, and update flags in the erased state to prevent later callbacks from attaching the entity back into the world.

Do not mistake calling `remove` for complete erasure. In Forge 1.20.1, an entity can simultaneously exist in entity queries, tick collections, section storage, network tracking, and client rendering structures. The erasure pipeline must cover every index through which the entity can be observed again.

### 3. Hybrid Mode

A common hybrid strategy is normal death for ordinary mobs, and the erasure pipeline for specific abnormal entities, duplicate spawns, or allowed dropped items. Put this policy in a dedicated `KillPolicy` instead of scattering `instanceof` checks across every trigger callback.

```java
KillMode chooseMode(Entity target, KillContext context) {
    if (target instanceof Player || protection.isProtected(target)) {
        return KillMode.IGNORE;
    }
    if (target instanceof ItemEntity && !context.eraseItems()) {
        return KillMode.IGNORE;
    }
    if (context.mustErase(target)) {
        return KillMode.ERASE;
    }
    return KillMode.NORMAL_DEATH;
}
```

## Cone and Area Selection

For cone abilities, use server-side facing and cosine comparison. Do not depend on the client hit result.

```text
maxDistanceSqr = length * length
look = (-sin(yaw), cos(yaw))
offset = (target.x - actor.x, target.z - actor.z)
directionDot = dot(normalize(offset), look)
target is inside the cone when directionDot >= cos(halfAngle)
```

When implementing this:

- Use squared distance to avoid calling `sqrt` for every target.
- Treat `halfAngle >= 180` as all directions.
- Handle a zero horizontal distance separately to avoid division by zero during normalization.
- Require targets to be in the same `Level` and exclude the caster.
- Collect candidates into a `Set` or `List` snapshot before sending them to the execution queue.
- Specify whether configuration means "half angle" or "total angle"; do not use a field called `radius` for both angle and distance.
- Client scanning may only serve visual consistency. Server scanning determines world state.

## Threads, Logical Sides, and Lifecycle

### Logical Server

Submit actions that mutate server entity management, drops, tracking, combat state, or chunk data to `MinecraftServer.execute` or an equivalent main-thread scheduler. Do not modify `ServerLevel` internal collections directly from the render thread, packet-handling thread, asynchronous thread, or a Native callback thread.

Use a pending queue to consume erase tasks serially:

```java
enqueue(target, mode);
server.execute(() -> {
    while ((task = queue.poll()) != null) {
        executor.apply(task);
    }
});
```

Before actually executing a task, check again that the entity is still in the target world, has not already been erased, and is not protected. Between snapshot and execution, a target may have died, changed dimension, or unloaded.

### Client

The client is responsible for immediately visible rendering, local sound effects, camera effects, and consistent client-side entity indexes. Do not make client-only erasure the sole source of game-rule truth.

For client-only classes, `Minecraft.getInstance()`, renderers, and UI:

- Reference them from dedicated classes or clear `Dist.CLIENT` boundaries.
- Do not let dedicated-server class loading touch client types.
- Ensure client erasure logic tolerates an entity that is already absent, a changed world, or a different current dimension.

### Tracking and Reloading

Entities enter or leave the client-visible range through callbacks such as `onTrackingStart`, `onTrackingEnd`, `onTickingStart`, `onTickingEnd`, and `onDestroyed`. Inject callback rules for both `PROTECTED` and `ERASED`:

- For `PROTECTED`, prevent callbacks that would stop ticking, stop tracking, or destroy the entity.
- For `ERASED`, prevent callbacks that would start ticking or start tracking.
- Do not use a single `isRemoved()` injection as a substitute for tracking-layer control.

## Defense Pipeline

Implement defense as five layers of classification, early blocking, state-view correction, synchronization blocking, and periodic repair, rather than merely cancelling one Forge event.

### 1. Unified Classification

Provide a single `ProtectionPolicy.isProtected(Object)` entry point. It can recognize:

- Players, mobs, or armor stands holding a specified item.
- Specified custom entities.
- Protected item entities.
- Players in a persistent allowlist.

Store the allowlist as JSON in the game directory, fall back to an empty set if loading fails, and create parent directories and use UTF-8 when writing. Design "currently holding an item" and "permanent allowlist" as two independently toggleable sources.

### 2. Forge Event Layer

Cancel events for protected entities in `LivingAttackEvent`, `LivingHurtEvent`, and `LivingDeathEvent`. The client may additionally cancel the local protected player's death screen, but do not use GUI cancellation in place of server-side health-state repair.

### 3. Entity and Mob Method Layer

Use injections to cover the following entry points, ensuring that direct calls from other mods cannot bypass the defense:

| Category | Protected Entity Behavior | Erased Entity Behavior |
| --- | --- | --- |
| `getHealth` / `getMaxHealth` | Fixed, valid health. | 0. |
| `hurt` | Return `false`. | Reject subsequent operations according to erasure policy. |
| `isAlive` / `isDeadOrDying` | Alive and not dying. | Not alive / dying. |
| `die` / `tickDeath` | Cancel. | Do not execute normal ticks. |
| `remove` / `setRemoved` / world removal | Cancel. | Remain removed. |
| `isInvisible` / `shouldRender` | Visible and renderable. | Invisible and not renderable. |
| Movement, collision, velocity, and position writes | Intercept or repair as designed. | Freeze at an invalid position and reset velocity. |

Cancel methods only when truly necessary. For methods with return values, explicitly write the callback return value. For `void` methods, setting a return value has no meaning.

### 4. `SynchedEntityData` Layer

Intercepting damage methods alone does not prevent network synchronization from setting client health to 0. For `LivingEntity.DATA_HEALTH_ID`:

- Return fixed health for a protected entity during reads.
- Cancel synchronized updates that would reduce health to an invalid value during writes.
- Handle data that needs stable display, such as arrow count, burning, and pose, individually according to the feature.

Do not freeze every synchronized field indiscriminately, or normal equipment, position, and animation synchronization will break.

### 5. Periodic Repair Layer

Reapply protected state during server ticks or normal entity ticks: restore health, clear death timers, ensure the entity can update and remains in the world, and restore held items where necessary. Periodic repair counters delayed changes from other mods; it does not replace the event and injection layers.

Make repair logic idempotent to avoid rebuilding collections, sending network packets, or registering entities repeatedly every tick.

## Custom Mixin or Transformer

When Forge events and public APIs cannot cover target behavior, use a custom annotation-driven transformer. Treat it as a class-bytecode rewriting framework, not as an ordinary Mixin configuration file.

Reasons not to use the Mixin implementation provided by Forge:

1. In genuine instant-kill offense and defense, traditional Mixin is only a transformer service that can be removed directly, disabling the defenses or attacks built with it.
2. Traditional Mixin cannot modify inheritance chains, can modify only classes loaded normally through `ModLoader`, and cannot modify a class a second time after it has been transformed once.

### Injection Declaration

Each injection class should have one small responsibility, such as entity removal state, health synchronization, tracking callbacks, or the client death screen. When declaring it:

- Specify the target class, target method, exact JVM descriptor, insertion point, and whether it is cancellable.
- Provide both the official and obfuscated names only when the project's mapping manager actually supports dual-name resolution.
- For field-access injections, specify field type, staticness, and read/write direction.
- Split client classes into separate injection definitions to prevent dedicated-server class-loading failures.
- Do not use broad `@Overwrite` unless you can explain the compatibility boundary. Prefer HEAD/RETURN injections, field-return correction, or narrow redirects.

The following uses Seraphina Mixin, open-sourced by Seraphina (also known as DaiChang, which is me), as an example:

```java
@Inject(
    methodName = {"isRemoved", "obfuscatedName"},
    desc = "()Z",
    at = HEAD,
    callback = @CallbackInfo(callback = true, type = boolean.class)
)
static void isRemoved(Entity self, CallBackInfo ci) {
    if (state.isProtected(self)) {
        ci.setBackValue(false);
    }
}
```

Callback semantics must match: `setBackValue` works only for methods with a return value; call `cancel` only when the original method must actually be skipped. Do not create silent failures through an incorrect descriptor or a missing return value.

### Implementing a Simple Hook

A simple Hook replaces one narrowly defined method behavior. Start with a zero-argument method that returns a primitive value, such as a boolean state getter; it avoids arguments, local-variable changes, and constant-pool edits.

Implement it in this order:

1. Define the target contract: owner class, development name, production/obfuscated name, JVM descriptor, logical side, and desired return value. For example, a boolean getter has the descriptor `()Z`; do not identify a method by name alone.
2. Resolve the target method in the owner class and its superclass hierarchy, using the development name in a development run and the mapped production name in a packaged run. Reject a missing method, a descriptor mismatch, inaccessible reflection, or an unsupported return type before writing anything.
3. Generate the smallest verifier-valid replacement. A constant-return Hook pushes the chosen primitive value and immediately returns it. A `void` Hook returns immediately. Do not generate object constants, method calls, branches, or field access until the transformer can safely update the constant pool, stack map frames, and maximum stack values.
4. Locate the resolved method's bytecode. An inline HotSpot implementation can derive the VM method metadata through a `MethodHandle`, but this is VM-internal work: first probe every assumed JDK layout, pointer encoding, code address, and code length.
5. Require the replacement to fit in the existing code array. Pad the remainder of the original bytecode with `NOP`, then write the replacement so no execution path can reach stale instructions after the new return.
6. Decide inheritance behavior explicitly. If overridden methods in already-loaded subclasses must behave the same way, enumerate and patch those overrides too. A one-time scan does not affect subclasses that load later; those need a class transformer plus retransformation.
7. Install the Hook only from a controlled initialization or logical-server path. Log the owner, mapped name, descriptor, subclasses changed, and byte counts; then verify the exact target behavior in a development client and a production-style build.
8. Preserve a rollback plan. Save original bytes before patching, or make restart/redefinition the explicit recovery method. Never apply a Hook twice without detecting the prior patch.

Keep the first implementation intentionally constrained: zero-argument primitive or `void` methods, one exact descriptor, one known JVM, and one target class family. A HotSpot inline implementation that reads internal metadata through `Unsafe` is only suitable for the verified JDK 17 x64 layout it was written for; it must fail closed on another JVM, JDK update, architecture, or failed layout probe. Do not use it for broad JDK, Forge, LWJGL, or game-core rewrites. For a general-purpose Hook, use a class-file transformer that recalculates bytecode metadata and has a restoration path.

### Transformer Registration and Order

Use an ordered, de-duplicated transformer registry:

1. Register base mappings, class-loading protection, and common repair transformers first.
2. Register annotation/Mixin transformers next.
3. Register feature transformers that depend on bytecode produced by earlier stages last.

Sort by explicit `order`; de-duplicate transformers of the same type; and have each transformer return `null` when unchanged or a byte array to continue through the downstream chain. Save final output bytecode for later redefinition.

If a target class is already loaded, registering a transformer alone has no effect. Collect the target class and needed subclasses, then call JVMTI `RetransformClasses`; for classes with final bytecode already produced, call `RedefineClasses` as needed.

### Retransformation and Redefinition

Avoid recursively redefining the current class directly from a class-load callback. Use one worker thread and a blocking queue:

- Queue the internal class name associated with final bytecode.
- Start the worker only after initialization completes.
- De-duplicate repeated requests for the same class.
- Redefine in batches, for example at most 32 classes per batch, to reduce VM operation and safepoint frequency.
- When one batch fails, log the class name, stage, and exception; fall back to individual processing if necessary.

Do not apply a global "make every method return immediately" rewrite to JDK, Forge, LWJGL, or game-core classes. Rewrite only entry points with clear targets, verifiable descriptors, and a rollback strategy.

## JNA/JNI/JVMTI Native Layer

Enable the Native layer only when Forge events, access transformers, or a conventional Java agent cannot safely meet one of the following requirements:

- Retransform or redefine target classes that are already loaded.
- Handle custom class-file hooks, hidden classes, or class restoration.
- Provide low-level capabilities related to Java modules, JVM thread context, or controlled system APIs.

The Native layer should be a small, constrained execution backend, not a second implementation of business rules. Instant-kill policy, defense classification, and item rules remain in Java.

### Command Bridge Contract

Expose narrow commands through one bridge class instead of leaking native pointers or internal state to game code:

| Command Type | Parameters | Return Value |
| --- | --- | --- |
| `ping` | None | Version or availability state. |
| `init` | None or controlled configuration | `boolean`. |
| `retransformClasses` | `Class<?>[]` or an array of class names | Success count/status. |
| `redefineClassesBatch` | Class array and same-length bytecode array | `boolean` or a result per class. |
| `restore...` | Explicit class name or prefix | Success count/status. |

Define parameter count, type, nullability rules, thread constraints, timeout, and error representation for each command. If the bridge uses shared `command/args/result` slots, allow only one in-flight request at a time; use a lock or request sequence number to prevent concurrent requests from overwriting one another.

Do not let Java wait indefinitely in a spin loop for Native code to return. Set a timeout, clear the slots, restore interrupt status, and log the command name with exception context.

### Startup Order for an Instant-Kill Mod with ModMain Priority and Platform Limits

Start the mod entry point in this order:

1. Check the Windows x64 and Java 17 prerequisites.
2. Extract the DLL from a fixed resource path in the JAR to a private location in the game directory.
3. Load the DLL and call `ping` first to verify the JNI/JVMTI binding.
4. Initialize the native agent and class-file hook.
5. Open Java module access boundaries.
6. Create Java-side registries, the mapping manager, and feature modules.
7. Register transformers and drive retransformation of target classes.
8. Register normal Forge content, events, and client resources afterward.

Every step must be idempotent, preventing static initialization, constructor reentry, or repeated loading from installing JVMTI hooks multiple times.

### For Mods Without ModMain Priority

The following choices can provide very high priority:

1. [`ImmediateWindowProvider`](net.minecraftforge.fml.loading.ImmediateWindowProvider): an interface provided by Forge 47.4.11 and later. It can provide extremely high priority while allowing the mod file to operate normally.
2. [`ITransformationService`](cpw.mods.modlauncher.api.ITransformationService): supplied by ModLauncher and available in all Forge 47.4.x versions, though with far lower priority than `ImmediateWindowProvider`.
3. [Java Premain](-javaagent:mods/your-mod-jar-file): absolute priority. This is generally not used because it requires changing launch arguments, which is not normally done in direct competition.

There is another priority mechanism much higher than `ImmediateWindowProvider`, but the mod file cannot be used with it; only the boot layer can be used. Using it would require modifying Forge files, which violates the rules, so it is not discussed further.

Incidentally, ModLauncher services cannot be discovered in a development environment. To use one, either:

1. Build the project and test it in a production environment.
2. Configure Gradle so ModLauncher can discover the service.

### Native Implementation Rules

- Manage local references, global references, exceptions, and UTF strings according to JNI/JVMTI specifications. Do not retain an invalid `JNIEnv*` across threads.
- Do not directly call Java logic from arbitrary Native worker threads when it requires a JVM safepoint or the game main thread.
- Avoid Java callbacks in `ClassFileLoadHook` that trigger substantial further class loading.
- Test `RetransformClasses`, `RedefineClasses`, hidden classes, and class restoration separately.
- Isolate Windows APIs, JVM internal headers, and dependencies such as Capstone in the Native project; the Java layer should see only bridge commands.
- Do not duplicate DLL names, resource paths, and Gradle copy paths as hand-written constants in three places. Generate and validate them from one source of truth in the build task.

## Implementation Checklist for New Features

### New Weapon or Active Skill

1. Define the trigger entry point and separate server and client behavior.
2. Implement single-target, spherical, or cone selection in `TargetSelector`.
3. Exclude players, the caster, protected objects, and disallowed categories in `TargetPolicy`.
4. Choose `NORMAL_DEATH`, `ERASE`, or `IGNORE` for each entity category in `KillPolicy`.
5. Submit server-world state changes to the logical server queue.
6. Add client-side effects or erasure compensation only for visual consistency.
7. Add the smallest necessary entity, data, or callback injection only when a mod directly bypasses the Forge lifecycle.
8. If an injection target is already loaded, request retransformation after registration and inspect the output log.
9. Verify separately with normal mobs, dropped items, protected players, bosses, multipart entities, single-player, and dedicated servers.

### New Defense Rule

1. Extend the unified `ProtectionPolicy`; do not duplicate checks across every injection.
2. Use the Forge event layer first to block conventional damage.
3. Then add the entity, `LivingEntity`, `SynchedEntityData`, and entity-callback layers.
4. Put necessary repairs in the server tick and keep them idempotent.
5. Add client injection or GUI interception only for display issues that truly require it.
6. Verify direct `hurt`, direct `remove`, synchronization packets, and unload/retracking paths from other mods.

## Build, Package, and Verify

Use the project's existing Gradle and CMake task names. Add wrapper tasks only when the project does not provide them; do not put native build steps inside the Java compilation task.

```powershell
.\gradlew.bat compileJava
.\gradlew.bat runClient
.\gradlew.bat buildNative
.\gradlew.bat build
```

The Native project should:

- Use C++ or Rust with JNI/JVMTI headers from the local Java 17 installation.
- Produce a Windows x64 DLL.
- Copy the DLL to an agreed resource location under `META-INF` in the JAR.
- Provide CTest or an equivalent executable probe for JNI/JVMTI bridging, class-restoration strategy, and self-image protection.

After every change to injections, mappings, or the Native layer, verify at least:

```powershell
git diff --check
.\gradlew.bat compileJava
ctest --test-dir <native-build-directory> --output-on-failure
```

Then test instant kill, defense, cross-dimension behavior, reconnecting, and chunk unloading in a single-player world. Passing only `compileJava` does not prove that Mixin descriptors, JVMTI retransformation, and DLL packaging are correct.

## Troubleshooting

| Symptom | Check First |
| --- | --- |
| An entity disappears for only one client | Check whether only client-side erasure occurred and whether server tracking and the entity manager still retain the object. |
| An erased entity returns | Check whether the `ERASED` state is reattached through callbacks, ticks, `unsetRemoved`, or tracking-start paths. |
| A protected target still dies | Check whether only Forge events were cancelled; inspect direct `hurt`, `die`, `tickDeath`, and synchronized health writes. |
| The client still shows 0 health or a death screen | Check `SynchedEntityData` read/write interception and the client death UI. |
| Ender Dragon parts remain or the boss bar does not disappear | Check multipart tables, the boss-fight controller, and part indexes on both the server and client. |
| An injection has no effect | Verify that the target class was loaded, official/obfuscated method names, the JVM descriptor, transformer order, and retransformation logs. |
| `RedefineClasses` stalls or deadlocks | Check for redefinition inside a class-load hook, concurrent calls, and missing queue or batch limits. |
| The dedicated server crashes | Check whether common code references `Minecraft.getInstance()`, renderers, or other client classes. |
| DLL loading fails | Check Windows x64, Java 17, resource copy location, dependency DLLs, extraction-directory permissions, and the native `ping` log. |

## Completion Criteria: A Standard Native Instant-Kill Mod

- The Native layer works correctly.
- The Java layer works correctly.
- Its bytecode cannot be modified by others.

### In Summary

It can completely kill an entity and break through the defenses of a high-end tool.

---
name: minecraft-forge-1201-ms-item
description: Design a Minecraft Java Edition 1.20.1 Forge 47.x MS kill item from zero. Covers living-entity attack triggers, area selection, normal death and runtime erasure, entity defense, server queues, client presentation, and Mixin or custom-transformer boundaries.
---

# Minecraft Forge 1.20.1 MS Kill Item

This document explains how to design an MS item whose responsibility is to **kill living entities**. It is not a tutorial that calls one kill routine from one `Item` callback.

The scope is limited to:

- single-target and area kills against `LivingEntity` candidates;
- ordinary death and runtime erasure as result modes;
- entity-state cooperation needed to protect a holder or related entity;
- Forge events, Mixins, or custom transformers that preserve those contracts;
- server-authoritative execution and client presentation.

Item features outside the kill chain are outside this document. Do not mix unrelated systems into an implementation whose only responsibility is killing entities.

This is a generic design document. Use your own item IDs, services, state keys, transformer framework, and implementation details. Do not copy an existing mod's classes, fields, annotations, or injection bodies.

The target environment is Java 17, Minecraft 1.20.1, and Forge 47.x. Do not mix in Fabric, Paper, Spigot, NeoForge 1.21+, or assumptions from a different mapping or entity lifecycle.

## Define the Kill Contract First

Write the capability boundary before writing item methods, events, or injections. An MS item needs a set of testable rules, not merely a damage value.

| Plane | Contract to Define |
| --- | --- |
| Item | Registry ID, stack limit, durability/cooldown/attribute rules, and main-hand versus off-hand availability. |
| Triggers | Whether entity left-click, post-hit, swing, active use, release use, and input packets emit a kill action. |
| Targets | Which `LivingEntity` instances are eligible; how to exclude the actor, players, protected objects, pets, invalid entities, bosses, and multipart entities. |
| Selection | Single target, sphere, cone, or ray; define distance, angle, height, count, line of sight, and cross-dimension rules. |
| Result | Conditions that assign `NORMAL_DEATH`, `ERASE`, `IGNORE`, or `PROTECTED` to each target category. |
| Server | Which inputs are requests only and which target selection and state transitions must be revalidated and executed by the logical server. |
| Client | How held models, animation, tooltips, particles, sounds, and network feedback are presented; the client cannot decide death or erasure. |
| Defense | Whether the item protects a holder or related entity, and how protection remains isolated from target-erasure state. |

Do not treat "the item can send an ordinary mob through the normal death flow" and "the item can make a runtime entity disappear from queries, tracking, and rendering" as the same feature. The first normally needs a correct death flow; the second requires entity state, server registries, client storage, and multipart references to converge.

Do not classify targets by another mod's package, class name, files, or private implementation. Use general entity categories, public state, tags, permissions, and your own state service.

## Overall Architecture

Treat the item as the entry and presentation surface for a kill action, not as the only implementation location.

```text
item attack callbacks / swing and use input / network requests
                              |
                              v
                       ActionDispatcher
                              |
                              v
          ActionContext + deduplication + server revalidation
                              |
                              v
       TargetSelector -> TargetPolicy -> ResultPolicy
              |                    |
              |                    +-> IGNORE
              |                    +-> NORMAL_DEATH
              |                    +-> ERASE
              v
      target snapshot -> logical-server execution queue
                              |
                              v
        normal-death executor / erasure executor / state service
                              |
                              v
server registries, tracking, client sync, rendering, and feedback
                              |
                              v
events, Mixins/transformers, and repair paths preserve the contract
```

Model actions and entity state explicitly instead of relying on the implicit fact that one callback happened to run.

| State | Meaning |
| --- | --- |
| `READY` | The target has not been processed by the current action. |
| `DISPATCHED` | An entry emitted an action intent and awaits server confirmation. |
| `QUEUED` | A stable target snapshot exists and awaits logical-server execution. |
| `NORMAL_DEATH` | The target should enter an ordinary death flow compatible with vanilla and other mods. |
| `ERASED` | The target should converge to absent from runtime logic, queries, tracking, and rendering. |
| `PROTECTED` | The target cannot be broken by ordinary damage, death, or removal paths. |
| `IGNORED` | The current action must not change the target. |

`ERASED` and `PROTECTED` must not both be true. Resolve conflicts with deterministic priority, normally by rejecting protected objects first.

## Establish Responsibility Boundaries

Split the project by responsibility before implementation. Directory and class names may differ, but these responsibilities should not all live in one `Item` subclass.

```text
item/          registration, item properties, vanilla attack callbacks, client-extension entry
action/        action contexts, action IDs, dispatch, deduplication, cooldowns
target/        single/area selection, snapshots, geometry
policy/        target classification, result modes, permissions, configuration
state/         erased, protected, and short-lived action state
server/        server queues plus normal-death and erasure executors
client/        held, first/third-person, tooltip, particles, sounds, feedback networking
hook/          Forge events plus Mixin or custom-transformer declarations
```

An entry should do only three things:

1. recognize this item and an allowed kill trigger;
2. collect the minimum input required for an action intent;
3. submit that intent to the unified dispatcher, or perform presentation only.

An entry must not independently decide area targets, execute death or erasure a second time, repair entity registries directly, or mutate a server world from the client.

## The Item Owns Only Entry and Presentation

Item identity belongs in the design only where it serves the kill action. Do not turn it into an unrelated item-lifecycle system.

| Concern | Rule to Define |
| --- | --- |
| Registration and recognition | How the current held stack is identified as this MS item. |
| Stacking and attributes | Whether stacking, enchantments, repair, and attribute modifiers are allowed; none may bypass the kill policy. |
| Cooldown and cost | When cooldown, durability, or another cost is committed, and whether it is returned on cancellation or failure. |
| Hand | Whether main-hand and off-hand triggers differ; the action context must record the correct hand. |
| Client extension | Models, poses, tooltips, and animation read synchronized state only and perform no world mutation. |

Do not use a Java object reference as identity for delayed work. A held stack can change after its callback returns. The action context should retain the item registry identity, hand, slot, and necessary immutable state, then recheck policy immediately before execution.

## Enumerate Every Kill Trigger

A complete MS kill item can have multiple entries, but every entry must flow into one action system instead of copying attack implementation.

| Trigger | Typical Responsibility | May Settle a Kill Directly? |
| --- | --- | --- |
| Entity left-click | Capture the server-side hit candidate, hand, item state, and action sequence. | Only after logical-server confirmation. |
| Post-hit callback | Add semantics after a successful vanilla hit; never duplicate left-click settlement. | Server only. |
| Swing | Request a cone, ray, or area action; client swing is animation only. | Server selects and executes. |
| Start active use | Start charging or change pose; never create unlimited tasks. | No. |
| Active-use tick | Update local presentation or send throttled requests. | The server consumes throttled intents only. |
| Release use | Form one kill action from server-confirmed charge duration. | Server only. |
| Key binding or packet | Supply input, not a client-selected target or outcome. | The server reselects targets. |

One operation can cross client swing, a packet, server attack, item callback, Forge event, and injection. Choose one **settlement owner**: only the unified dispatcher may advance an action to execution. Other paths report input, add context, cancel a duplicate vanilla branch, or play presentation.

## Use a Unified Action Context to Prevent Duplicates

Construct an immutable `ActionContext` for each operation. It must remain valid for verification and execution on the logical-server queue after the source callback returns.

```text
ActionContext
  actionId          unique key from actor, server tick, incrementing sequence, and trigger type
  actor             actor UUID, current entity ID, hand, and permission snapshot
  item              registry identity, slot/hand, mode, and cost snapshot
  world             dimension key, logical side, server tick, origin, and facing
  trigger           ENTITY_HIT / POST_HIT / SWING / USE_RELEASE / ...
  request           limited client input, such as key state or charge duration
  candidates        stable snapshots of runtime ID, UUID, position, and type
  budget            target cap, maximum distance, cooldown, and action resource limit
```

The action lifecycle should be:

1. An entry verifies the item and basic conditions, then creates or forwards an action ID.
2. The dispatcher drops already processed, expired, cooling-down, or wrong-side actions.
3. The logical server rebuilds current world information and creates a candidate snapshot.
4. Policy selects a result mode for each candidate; the dispatcher queues allowed tasks only.
5. Immediately before execution, revalidate world, entity, item, actor, and state; commit result and feedback once.

Do not place object references, a client-hit entity ID, or a mutable `ItemStack` directly into asynchronous work. Retain stable keys and immutable snapshots, then resolve current objects during execution.

### Deduplication and Idempotence

Deduplicate at least by `actionId` and target stable identity:

- one entity enters an executor no more than once per action;
- left-click and post-hit cannot each process the same target;
- a swing scan and a single hit share one target task when they overlap;
- targets already `ERASED` or `PROTECTED` do not repeat the same transition;
- continuous-use input cannot create multiple tasks for the same target in one tick.

Maintain a short-lived processed-action table and clear it by server tick or timeout. It is a deduplication cache, not the sole long-term entity-state store.

## Target Selection and Snapshots

Keep "how candidates are found" separate from "whether a candidate may be killed."

| Selector | Server Inputs Required |
| --- | --- |
| Single hit | Current server-side hit object and actor state. |
| Sphere | Center, squared radius, target cap, and dimension. |
| Cone | Origin, horizontal facing, maximum distance, half-angle, and vertical rule. |
| Ray | Server origin, direction, length, line-of-sight obstruction, and penetration rule. |

The standard selection sequence is:

1. Read candidates on the logical server; do not trust a client entity list or hit result.
2. First apply cheap world, distance, geometry, `LivingEntity` type, and count filtering.
3. Build an ID/UUID-deduplicated stable snapshot. Do not delete or move entities while a game collection is being iterated.
4. Submit the snapshot to the queue.
5. Immediately before each task executes, confirm that the target is in the same world, loaded, unprocessed, and still matches policy.

For cones, specify whether configuration means half-angle or total opening angle. Use squared distance and dot products for the first pass, and handle targets horizontally coincident with the actor to avoid division by zero. Line-of-sight penetration and cross-dimension behavior must be explicit policy.

## Centralize Target, Result, and Defense Policy

Keep rules in pure policy services. Trigger callbacks, event listeners, and injections call these services but do not duplicate scattered `instanceof` chains.

```text
TargetPolicy: is this candidate an eligible LivingEntity for this action?
ResultPolicy: if eligible, should it be IGNORE, NORMAL_DEATH, or ERASE?
ProtectionPolicy: which objects are PROTECTED, and how is the state preserved?
ItemPolicy: may this item, actor, hand, and mode start this action?
```

A conservative classification order is:

1. Invalid, cross-world, unloaded, actor-self, or over-budget objects: `IGNORE`.
2. Non-`LivingEntity` objects, players, permission-protected objects, related holders, protected objects, or explicitly excluded entities: `IGNORE` or `PROTECTED`.
3. Mobs that should retain loot, advancements, death events, and ordinary ecosystem behavior: `NORMAL_DEATH`.
4. Mobs explicitly defined for runtime erasure: `ERASE`.
5. New, unclassified entities, bosses, and multipart objects: conservatively `IGNORE` until compatibility tests pass.

A multipart entity's part is not automatically equivalent to its root. Policy must define whether a part hit redirects to the root, affects only that part, or is rejected. An area scan must not accidentally queue both the root and every part.

Holder defense is a separate capability. If the item protects a holder or related entity, use a dedicated `ProtectionPolicy`, state service, and repair path. Do not hard-code "holding this item" into every death, removal, or render injection. Registry, tracking, and read-path details should follow the same state model and verification standards as the entity-defense document in this repository.

## Normal Death, Runtime Erasure, and Hybrid Execution

### Normal Death

Normal death is for mobs that should still participate in standard combat behavior. The executor must use a public damage or death path compatible with the target version and preserve:

- clear source and attribution;
- observable Forge damage, death, loot, statistic, and advancement events;
- exactly one loot settlement;
- cooldown, durability, or resource cost committed only when the intended result occurs;
- an explicit outcome for cancelled events, invulnerability frames, phases, and other mods' rules.

"Sufficiently high damage" is not the same as "guaranteed immediate death." For targets with caps, phases, substitutes, revival, or custom death logic, policy must say whether to preserve normal behavior, use erasure, or reject the target.

### Runtime Erasure

Runtime erasure is not one `remove` call. A target can exist at the same time in object state, ID/UUID lookup, section storage, tick collections, persistent entity management, server tracking, client entity storage, client ticks, render enumeration, and multipart tables.

An erasure executor should work in phases:

1. Take the target from a stable snapshot and revalidate it on the logical server.
2. Write its stable identity to `ERASED` first; later hooks must immediately observe a consistent state.
3. Apply one-time sound, audit, or secondary effects according to policy; policy must explicitly decide whether normal loot is retained.
4. Use the appropriate entity-removal lifecycle and stop server player tracking.
5. Clear or isolate server-visible lookup, ID/UUID indexes, section membership, ticking, persistent management, and trackers.
6. For multipart entities, clear part references and update dedicated controller state where needed.
7. Make client entity lookup, ticking, and rendering converge to absent; the client performs consistency and visual compensation only.
8. Keep the erased object's observable state stable so delayed ticks, callbacks, sync packets, or retracking cannot attach it to the world again.

Reuse the entity-defense document's state service and verification standards for server/client registries, read-path fallback, reentry protection, and idempotent repair.

### Hybrid Mode

Do not repeat checks such as "ordinary mobs use normal death, selected mobs erase, bosses ignore" in every trigger. Place them in one result policy used by every kill entry.

The important property of hybrid mode is not "try one mode and then another." One action must produce one final state transition for one target. `NORMAL_DEATH` must not become erasure after its death event, and `ERASE` must not run both standard and manual loot unless policy explicitly requires it and tests prove that duplicate loot cannot occur.

## Server Queue and Thread Boundaries

Everything that changes entities, loot, tracking, or server internal collections must run on the logical-server thread.

```text
trigger thread / packet handler
    -> validate minimum input
    -> submit immutable ActionContext
    -> logical server consumes serial tasks
    -> revalidate
    -> execute one result mode
    -> publish synchronization and feedback
```

The queue must:

- deduplicate the same `actionId`;
- enforce a total per-tick budget and per-actor budget;
- discard invalid work when a world closes, dimensions change, entities unload, or players leave;
- isolate and record one task failure without interrupting later work;
- avoid long-lived strong references that leak worlds, players, or client objects;
- never mutate entity collections directly from rendering, async, packet, or native callback threads.

Immediately before execution, check again that the item remains in an allowed actor's hand, the target is in the same dimension, the target is not in a conflicting state, the action has not expired, and cooldown/resource requirements still hold.

## Forge Events, Mixins, and Custom Transformers

Forge events, item overrides, standard Sponge Mixins, and custom bytecode transformers are entry or contract-preservation layers. None may become an independent second kill executor.

### Event Layer

Events are appropriate for:

- gating conventional damage, death, loot, interaction, player ticks, and world lifecycle;
- recording audit data, playing secondary sound, updating statistics, and sending visual packets;
- contributing context to the unified dispatcher;
- cancelling a duplicate vanilla continuation after policy has decided.

An event listener must not call the normal-death or erasure executor again. When one attack crosses an item callback, event listener, and injection, only the dispatcher owns settlement.

### Hook Categories

A complete MS kill item can require hooks in these categories. This does not mean every item must inject all of them.

| Hook Category | Contract Preserved |
| --- | --- |
| Input and attack paths | Make left-click, post-hit, swing, use, and network input converge to one action dispatcher. |
| Target and entity-state paths | Give `ERASED` or `PROTECTED` consistent health, death, removal, motion, visibility, and synced-data behavior. |
| Entity storage and query paths | Keep ID/UUID, sections, ticks, persistent management, and enumeration consistent for erasure or protection. |
| Tracking and packet paths | Prevent duplicate spawning, stale client entities, or retracking after a state transition. |
| Client presentation paths | Make held, first-person, inventory, tooltip, HUD, particles, and sound reflect server authority only. |

Every injection or transformer declaration needs the following contract:

| Field | Requirement |
| --- | --- |
| Target | Owner class, exact method or field, JVM descriptor, and mapping strategy. |
| Location | HEAD, RETURN, invoke site, field access, or another explicit insertion point. |
| Logical side | Physical client, logical client, logical server, or common path. |
| Condition | Unified policy called, pass-through rule, and cancellation or return-rewrite rule. |
| Order | Explicit relationship to other hooks, events, and transformers. |
| Failure policy | Fail, disable capability, or safely degrade on mismatch; never silently claim complete behavior. |
| Verification | How it is tested in single-player, dedicated server, packaged runtime, and after target classes are already loaded. |

Prefer narrow HEAD/RETURN injections, field-read correction, and constrained redirects. Use a broad overwrite only when its compatibility boundary and fallback are explicit. A return value must be explicit for non-void methods; cancelling or not cancelling has distinct semantics for `void` methods.

If a custom transformer is used instead of a standard Mixin, it still needs this same hook contract. Transformer registration needs order, deduplication, logs, and rollback. Registering a transformer does not retroactively affect an already loaded target class; validate through the project's controlled retransformation/redefinition path, and do not recursively rewrite the current class from a class-load callback.

## Server and Client Consistency

The client owns input, predictive animation, and presentation. The logical server owns target selection, state transitions, loot, and world changes.

| Path | Server Responsibility | Client Responsibility |
| --- | --- | --- |
| Left-click/swing | Rebuild hit or area, validate item and policy, execute once. | Show swing and predicted feedback; never decide target death. |
| Active use | Throttle, validate duration, and settle the release action. | Show pose, charge, and local effects. |
| Normal death | Commit standard game state and event chain. | Receive entity, loot, and sound results. |
| Runtime erasure | Update server entity management, tracking, and authoritative state. | Remove or hide the local counterpart and correct query/render residue. |
| Item state | Save authoritative cooldown, mode, and cost state. | Render tooltip, model, animation, and feedback. |

Packets should communicate only required requests, acknowledgements, and presentation state. The server must not accept "erase this arbitrary client-selected entity list," and the client must not mutate entities, loot, or registries solely because it received a local effect packet.

Keep client-only classes, renderers, UI, and client item extensions behind an explicit client boundary. Common or server initialization must not touch them, or a dedicated server can fail during class loading.

## Client Presentation Is Part of the Item

Combat logic and visual logic must be separated, but a complete item still needs a presentation contract:

- custom item model, inventory name, tooltip, and rarity;
- whether cooldown or durability bar width, color, and visibility are visual projections of server state;
- first-person transforms, third-person pose, active-use pose, and swing animation;
- fallback behavior between a custom item renderer and the default model;
- particles, sound, and screen effects after a kill or erasure, tied to server result confirmation;
- safe cleanup of transient caches after resource reload, world change, pause, and reconnect.

The visual layer does not repair game rules. Hiding an entity, changing the HUD, or changing inventory text cannot replace server death settlement, entity erasure, or state protection.

## Implement From Zero

Proceed in this order. Prove every layer independently before expanding the next.

1. Register a normal item and test name, model, language, creative tab, held state, and basic attributes.
2. Define the action context, server state service, cooldown/cost rules, and short-lived action deduplication table.
3. Implement one single-target `NORMAL_DEATH` action settled only by the logical server, and prove one operation settles exactly once.
4. Route entity left-click, post-hit, swing, and necessary use entries into the same `ActionDispatcher`; do not copy executor logic into entries.
5. Add sphere, cone, or ray selectors with stable snapshots, per-tick budgets, and pre-execution revalidation.
6. Add unified `TargetPolicy`, `ResultPolicy`, and optional `ProtectionPolicy`; initially ignore unknown bosses, multipart objects, and players conservatively.
7. If runtime erasure is needed, complete the `ERASED` state service first, then add server registries, tracking, client storage, and rendering paths one at a time. Do not jump straight to a large injection set.
8. Add the smallest necessary events, Mixins, or custom transformers for observed bypass paths. Every hook gets a target contract and regression test.
9. Add visual effects, configuration, audit, and complex compatibility rules last.

## Verification Matrix

Test at minimum in single-player and on a dedicated server with two clients.

| Test | Expected Result |
| --- | --- |
| Main-hand single-target attack on an ordinary mob | One action, one result, and one resource settlement. |
| Overlap among left-click, post-hit, and swing paths | Deduplication executes the same target once. |
| Area action contains repeated candidates or overlaps the actor | Candidates are deduplicated; actor and excluded targets are untouched. |
| Target dies, changes dimension, unloads, or is erased after snapshot | Queue drops the task before execution without an exception. |
| Player, permission-protected object, protected object, and unknown boss | Policy ignores or protects them; no default branch processes them accidentally. |
| Multipart entity | Root/part rule is explicit; no duplicate tasks, residual parts, or invalid boss state. |
| Normal-death target | Events, attribution, loot, statistics, and advancements occur exactly once according to policy. |
| Erased target | Server query, ticking, tracking, client query, and rendering converge to absent. |
| Client-only request or effect | It never independently changes entities, loot, or server registries. |
| Dedicated-server startup | Common initialization loads no client-only classes. |
| Packaged JAR and already-loaded target class | Hook targets, mappings, transformer order, and resources load as designed. |

At minimum, log action ID, actor, trigger, target stable identity, policy result, queue submit/drop reason, executor result, and hook hit status. The log must help diagnose duplicate settlement and client/server divergence instead of merely reporting that something was killed.

## Troubleshooting

| Symptom | Check First |
| --- | --- |
| One swing processes twice | Multiple entries own settlement, or action/target deduplication is missing. |
| Single-player works but multiplayer duplicates or desynchronizes | The client also performs world changes, or the server does not revalidate before execution. |
| Area selection misses targets or crashes unpredictably | Entity collections are mutated during iteration; snapshot first and execute from the queue. |
| Normal death has no loot or duplicate loot | Normal death and manual loot are both settling, or an event path executes twice. |
| An erased entity returns | `ERASED` was not written first, or ticking, tracking, client query, parts, or callbacks were missed. |
| An erased entity remains visible to one client | Server tracking, client storage, or render enumeration did not converge together. |
| Dedicated server fails at startup | Common initialization references client rendering, UI, or client item-extension classes. |
| Injection works in development but fails after packaging | Target descriptor, mappings, transformer registration, load order, or retransformation of loaded classes is wrong. |
| Visual bar disagrees with real cost | Display state and server resource state come from unrelated sources. |

## Completion Criteria

An MS kill item is complete only when:

- the item layer provides kill-action entries, cost rules, and client presentation only, not unrelated systems;
- every kill trigger converges on one deduplicated, auditable, server-authoritative action dispatcher;
- target selection handles only `LivingEntity` objects, uses stable snapshots, revalidates before execution, and never mutates entity collections during iteration;
- target, result, item, and defense rules live in policy services rather than scattered callbacks and injections;
- normal death, runtime erasure, ignore, and protection are explicitly resolved transitions, with one final result per target per action;
- entity state, server registries, tracking, client storage, and rendering have a consistent strategy wherever erasure or protection requires them;
- the client owns input and presentation only, while the logical server retains final authority over entity state, loot, and world changes;
- every event, Mixin, or transformer has an exact target, side, cancellation semantics, failure policy, and verification case;
- and a developer can implement the system in their own project structure rather than depending on a pre-existing item class or private implementation.

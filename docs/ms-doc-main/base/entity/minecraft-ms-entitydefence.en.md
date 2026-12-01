---
name: minecraft-forge-1201-entity-defense
description: Build and debug a high-strength protected custom entity for Minecraft Java Edition 1.20.1 Forge on Java 17. Covers entity-state defense, canonical identity, server and client registry repair, query fallbacks, tracking, rendering, and optional exclusive entity-list filtering.
---

# Minecraft Forge 1.20.1 Entity Defense

This document teaches how to build a protected custom entity from zero for Minecraft 1.20.1, Forge 47.x, and Java 17.

The target is not ordinary invulnerability. The protected entity must remain valid when another mod or a game path tries to damage it, kill it, remove it, stop its ticks, remove lookup entries, stop tracking it, or make it disappear from client rendering.

This is a generic design document. Use your own entity type, service names, storage layout, and policy names. Do not copy an existing mod's fields, methods, or injection bodies.

## Define the Protection Contract

Write the contract before writing overrides or Mixins. A high-strength protected entity needs two independent guarantees:

| Plane | Guarantee |
| --- | --- |
| Object state | The entity remains alive, usable, spatially valid, and visible. |
| Registry membership | The same entity instance remains discoverable, ticked, tracked, and rendered through every relevant Minecraft registry. |

The entity is protected only when both planes are correct. An entity can reject damage but still become invisible after its tracker or client render entry disappears. Conversely, an entity can remain in every list while its health, death state, or removal flag is invalid.

### Scope the Policy

State which objects are protected and which parts of the world the policy may change:

| Question | Example Decision |
| --- | --- |
| Protected target | One custom entity instance, selected by a stable UUID and its current level. |
| Duplicate policy | Only one active instance is allowed per level or per server. |
| Damage and death | Damage is rejected; death and death ticking cannot become terminal. |
| Removal | Ordinary removal cannot permanently detach the protected instance. |
| Movement and contact | Define gravity, collision, push, knockback, projectile, and selection behavior explicitly. |
| Server visibility | The entity remains in section storage, ID/UUID lookup, tick processing, lifecycle management, and player tracking. |
| Client visibility | The client retains lookup, ticking, and rendering visibility for the same server-authoritative entity. |
| Global list policy | Decide whether broad entity lists remain complete or intentionally expose only the protected entity. |

Do not silently combine "protect one entity" with "remove all other entities from global query results." Those are different policies with very different gameplay consequences.

## Why Entity Overrides Are Not Enough

Minecraft observes one entity through multiple structures at the same time:

| Structure Family | Typical Consumers |
| --- | --- |
| Entity state | Damage, death, removal, movement, collision, health, and synchronization. |
| ID and UUID indexes | Direct lookup, commands, packets, manager bookkeeping, and tracking. |
| Section storage | Nearby searches, AABB searches, collision checks, and type-filtered queries. |
| Tick collections | Server and client entity ticking. |
| Persistent entity manager | Lifecycle transitions, visible storage, chunk transitions, and known UUIDs. |
| Server tracking table | Spawn, update, and destroy packets sent to players. |
| Client entity storage and render enumeration | Local lookup, client ticking, and world rendering. |

Cancelling `hurt`, `die`, `remove`, or `setRemoved` protects only object state. If the entity is removed from a tick collection, it may no longer run its own repair. If its tracker is missing, the server can still own it while clients cannot see it. If section storage or lookup is stale, commands and nearby queries can report that it does not exist.

## Keep One Canonical Instance

Create one canonical reference owned by a dedicated protection service. It may be held by a server-scoped manager, capability, or lifecycle service. The reference is the recovery source for every registry repair.

### Canonical-Instance Rules

1. The first valid protected entity claims the canonical reference.
2. Ordinary construction and client synchronization must not replace an existing canonical instance with a duplicate.
3. Every repaired registry must receive the exact canonical object, not a newly constructed object with matching fields.
4. Intentional replacement must be an explicit lifecycle operation: unpublish the old object, remove its registrations, then publish and register the new object.
5. A missing canonical reference means there is no active protected entity. Repair must not invent a placeholder.

Use a stable identity key, normally dimension plus UUID, for durable ownership. Keep the current runtime entity ID as a separate key because tick and tracking structures commonly use it. Do not use a Java object reference by itself as long-term persistent identity.

### State Invariants Before Repair

Before reattaching an entity to any registry, ensure that its state is self-consistent:

| Invariant | Reason |
| --- | --- |
| Runtime ID and UUID | Lookup, tick, tracking, and persistence each use one or both. |
| Entity type | Type checks, renderers, and class-filtered collections must agree. |
| Position, block position, and chunk position | Section selection and player tracking depend on these values. |
| Bounding box | AABB queries, collision, and render culling use it. |
| Previous position and rotation | Client interpolation and movement history use them. |
| Added, removed, and update flags | Lifecycle code may ignore an entity with contradictory flags. |
| Health, death, hurt, motion, and fall state | Stale transient state can immediately make a repaired entity look dead or invalid. |

Registry repair restores membership. It cannot make contradictory object state safe.

## Bootstrap Through a Normal Lifecycle

Use the normal server creation path whenever possible. Internal collection edits should repair an exceptional loss, not become the primary spawning mechanism.

Recommended startup sequence:

1. Create one custom entity on the logical server.
2. Set its initial position, bounding box, persistent identity, and required state.
3. Publish that exact instance to the protection service.
4. Add it through the normal server entity lifecycle.
5. Verify that normal processing creates section membership, lookups, ticking, persistence bookkeeping, tracking, and client visibility.
6. Enable the periodic repair pass only after the initial instance is known.

Never publish one object as canonical and register a second equivalent object in the level. Lookup can then return one object while ticks or rendering use another, causing duplicates, state drift, or packet conflicts.

## Build an Idempotent Repair Pass

Create one dedicated repair operation for the canonical instance. Its responsibilities are:

1. Confirm that the canonical reference still points to the protected object.
2. Restore required object state: alive state, removal state, update state, position, bounding box, motion, culling, and selected transient data.
3. Restore missing server-side membership.
4. Restore missing client-side membership and rendering visibility.
5. Apply the configured global list policy, if the protection profile enables one.

The operation must be idempotent. Running it when all structures are already correct must not create another entity, add duplicate collection entries, create duplicate trackers, resend a perpetual spawn stream, or invoke creation callbacks every tick.

Use a reentry guard when repair can trigger a callback that reaches repair again. A nested call should perform only the minimal state correction needed to preserve invariants, then return.

### Repair Timing

Use more than one repair point because every registry has different timing:

| Repair Point | Purpose |
| --- | --- |
| Initial construction and normal spawn | Publish the canonical instance and establish first membership. |
| Protected entity tick | Repair state before and after ordinary entity logic. |
| Independent server tick | Recover even when the ordinary entity tick route was interrupted. |
| Registry write hooks | Intercept or compensate for protected removal, untracking, unticking, or lookup deletion. |
| Registry read hooks | Close the gap between a removal and the next write-side repair. |
| Client-level and render hooks | Keep local presence and rendering from depending on one packet or one backing collection. |

All server-world mutations must run on the logical server thread. Do not edit server entity collections from render, packet, asynchronous, or native worker threads.

## Repair Server Registries

Treat each server registry as independently repairable. Adding the protected entity to only one structure is not sufficient.

| Registry | Required Repair Behavior | Failure Without It |
| --- | --- | --- |
| `EntitySection` storage | Restore the canonical object to full-instance storage and compatible class views. | Nearby, type, collision, and AABB queries can miss the entity. |
| Visible `EntityLookup` | Restore both ID and UUID entries together. | Direct lookup and manager-visible queries can return `null`. |
| `EntityTickList` | Preserve the object through active/passive collection swaps and iteration snapshots. | The entity stops receiving server ticks. |
| Persistent entity section manager | Restore visible storage, known UUID membership, and valid lifecycle visibility. | Chunk transitions and manager callbacks can discard it. |
| `ChunkMap` tracking | Ensure the current ID has a tracker for the canonical object and refresh eligible players. | Clients do not receive or retain the entity. |
| Level query adapters | Add a fallback for direct and enumerated access when backing structures are stale. | Different game subsystems disagree about whether the entity exists. |

### Section Storage

Section storage commonly has both a complete entity view and class-oriented views. The protected entity must be visible from both whenever it matches the requested type.

Do not modify a collection while another game subsystem is iterating it unless that collection explicitly permits it. Take a snapshot, publish a corrected replacement, or defer the mutation to a safe point. An unsafe repair can cause concurrent-modification failures or corrupt a section index.

### ID and UUID Lookup

Repair the ID and UUID path as one transaction. Restoring only an ID entry can make a direct lookup succeed while UUID-oriented bookkeeping still fails. Restoring only UUID causes the inverse failure.

When a lookup returns an entity, verify that it is the canonical object for the protected ID or UUID. A stale object with the same key must be replaced through a defined transition rather than allowed to coexist.

### Tick Collections

Tick collections commonly maintain active and passive maps plus an iteration view. Respect their swap discipline:

- Insert into the collection that will become active at the appropriate time.
- Preserve the canonical entry across active/passive swaps.
- Do not mutate the currently iterated map unless its contract allows it.
- Reject or compensate for removal requests directed at the protected object.

Add a read-side fallback for tick enumeration if the profile requires uninterrupted presence. This covers the short interval after a hostile removal path has changed a backing map but before the next repair pass runs.

### Persistent Management and Lifecycle

The persistent manager owns more than visible lookup. It also tracks known UUIDs and lifecycle transitions such as creation, start/stop tracking, start/stop ticking, unload, and chunk movement.

Repair must restore a real missing registration without replaying lifecycle callbacks indefinitely. Before invoking any lifecycle action, check for an actual absent-to-present transition.

### Player Tracking

The server tracking table controls spawn, movement, metadata, and destroy packets. When repairing a tracker:

- Find it by the protected entity's current runtime ID.
- Verify that it points to the canonical object.
- Create or replace it only when missing or stale.
- Refresh only players that should track the entity.
- Prevent protected removal from permanently deleting the tracker.

## Repair Client Registries

The client has separate state from the server. Do not assume server repair automatically fixes a stale client.

| Client Path | Required Repair Behavior |
| --- | --- |
| Client section storage | Restore compatible section and class visibility. |
| Client ID and UUID lookup | Restore local direct-query visibility. |
| Client tick collection | Keep the protected instance in client ticking when the feature needs local updates. |
| Removal handling | Do not let a protected removal message permanently discard the active canonical entity. |
| Entity getter and level queries | Return the canonical client entity when a stale backing structure would return nothing. |
| Render enumeration | Ensure the protected entity appears exactly once in the renderable collection. |

The client must converge on the entity represented by server authority. Creating an unrelated client-only duplicate can render briefly, but it will conflict with later spawn, movement, metadata, and destroy packets.

## Defend the Read Path

Write-side repair has a timing gap: a consumer can query a registry after removal and before the next repair pass. Close that gap by making read paths aware of the canonical protected entity.

| Query Family | Required Behavior |
| --- | --- |
| Get by runtime ID | Return the canonical object for its current ID. |
| Get by UUID | Return the canonical object for its UUID. |
| All-entity enumeration | Include the canonical object. |
| Type-filtered enumeration | Include it when it passes the type test. |
| Section and class streams | Include it when the section and type contract match. |
| AABB and nearby-entity queries | Include it when the bounding box and predicate match. |
| Client render enumeration | Include it exactly once. |

The protected entity can be available through multiple sources at once. Deduplicate result construction by object identity or canonical runtime ID. Otherwise one repair can produce duplicate command targets, repeated ticks, or multiple render passes.

## Optional: Exclusive Entity-List Defense

The strongest profile may intentionally change selected global entity lists so that only the protected entity is retained or returned. This is not a normal local protection feature. It is a global list-view policy.

Apply it only to explicitly selected paths, for example:

- World-wide entity enumeration.
- Section or class streams.
- Entity lookup enumeration.
- Tick-list contents.
- Manager UUID admission.
- Broad level entity queries.

Document the consequences before enabling it:

1. A caller that expects all nearby entities can receive only the protected entity.
2. Broad selectors and AI scans can observe a filtered world.
3. Entities excluded from a tick view can stop receiving normal updates through that path.
4. A manager admission filter can block other entities from entering a protected registry.
5. Client and server must apply compatible filtering rules or they will disagree visibly.

Use a separate, explicit toggle for this behavior. Do not hide it inside the basic damage or death defense. For most mods, complete-list behavior plus self-repair is the safer default; exclusive filtering is for a deliberately invasive protection profile.

## Protect Entity State Too

List defense answers "can the game find the entity?" State defense answers "is the found entity valid?"

| Category | Protection Contract |
| --- | --- |
| Damage | Reject damage and make invulnerability and attackability report compatible answers. |
| Health and death | Preserve valid health, alive state, and non-terminal death state. |
| Removal | Prevent ordinary removal, removal marking, client removal, and death removal from permanently detaching the protected object. |
| Contact | Define selection, collision, pushability, projectile hits, knockback, and damage contact behavior. |
| Motion | Repair gravity, fall distance, velocity, position, chunk, and bounding box according to the intended feature. |
| Visibility | Keep invisibility, culling, and render participation consistent. |
| Synchronized data | Protect health and only the data fields that must remain stable; do not freeze unrelated animation or equipment data. |

Apply state repair before ordinary ticking and again after it when normal logic can modify protected values.

## Implement From Zero

Build the feature in this order:

1. Create and normally spawn one custom entity. Verify ordinary server tick, ID lookup, UUID lookup, section query, tracking, and client rendering.
2. Add a server-owned canonical reference with an explicit replacement policy.
3. Add object-state defense for damage, death, removal, contact, movement, and visibility. Do not alter registries yet.
4. Verify normal registration in section storage, lookups, tick lists, persistent management, tracking, and the client.
5. Add an idempotent server repair pass that restores one missing registry at a time.
6. Add read-path fallbacks for ID, UUID, enumeration, type, section, AABB, and rendering queries.
7. Add client registry and render repair.
8. Add exclusive list filtering only after the self-repair path passes independently.
9. Test forced removal from each registry separately and prove that one canonical object is restored exactly once.

## Internal Collection Rules

Minecraft 1.20.1 internal entity collections are version-sensitive implementation details. Keep any Mixins, accessors, reflection, or transformer work narrow and test it against the exact Forge version and mappings.

- Match by runtime ID, UUID, and object identity before replacing an entry.
- Snapshot or copy iteration-sensitive collections before mutation.
- Preserve active/passive tick-list semantics.
- Never construct a replacement object merely because a registry entry is missing.
- Avoid duplicate class membership in section storage.
- Do not repeat creation, tracking, or ticking callbacks without a real transition.
- Rebuild a tracker only when absent or attached to the wrong object.
- Verify client and server separately.
- Log repair attempts by family: section, lookup, tick, manager, tracker, client storage, client tick, and rendering.

## Verification Matrix

Run these checks in single-player and on a dedicated server with at least two clients.

| Test | Expected Result |
| --- | --- |
| Remove the protected entity from ID lookup in a development probe. | The ID query returns the canonical entity through fallback or the next repair pass. |
| Remove it from UUID lookup. | UUID lookup returns the same object. |
| Remove it from section storage. | Area and class queries see it again with no duplicate. |
| Remove it from an active tick collection. | The next repair restores ticking and state repair continues. |
| Remove its server tracker. | Eligible clients receive or retain the entity after tracking repair. |
| Remove it from client lookup or render enumeration. | The client restores one visible canonical entity. |
| Trigger damage, knockback, projectile, death, and removal paths. | State stays protected and registry membership remains valid. |
| Query ID, UUID, all entities, type, section, and AABB during the repair gap. | Read fallbacks return a consistent result. |
| Enable exclusive list filtering. | Every selected path follows the documented filter; unaffected systems remain explicitly tested. |
| Run repair repeatedly. | No duplicate entity, list entry, tracker, command target, tick, or render pass appears. |
| Reconnect and unload/reload chunks. | Server and clients converge on one canonical entity again. |

## Troubleshooting

| Symptom | Check First |
| --- | --- |
| The entity is alive but ID lookup or broad commands cannot find it. | Visible lookup or query fallback. |
| Queries find it but it no longer updates. | Active/passive tick membership. |
| The server has it but one client cannot see it. | Server tracking, client lookup, or render enumeration. |
| Nearby or AABB queries cannot see it. | Section storage or level-query fallback. |
| It appears twice after repair. | Missing identity deduplication or duplicate canonical ownership. |
| It disappears after chunk transitions. | Persistent manager, known UUIDs, lifecycle transitions, or section repair. |
| Other gameplay stops seeing entities. | Exclusive list filtering is broader than intended; audit every selected read and write path. |
| Repair crashes during iteration. | A backing collection was mutated in place while iterated. Use a snapshot, replacement, or safe scheduling point. |
| Client and server disagree about identity or position. | A client-only duplicate exists, state is stale, or the server tracker is stale. |

## Completion Criteria

The protected custom entity is complete when:

- One canonical instance has a clear ownership and replacement contract.
- Entity state, runtime ID, UUID, type, position, chunk, and bounding box agree.
- Server section storage, lookup, tick lists, persistent management, and tracking can each recover independently.
- Client storage, lookup, ticking, and rendering converge on the server-authoritative entity.
- Read-path fallbacks close the time window between removal and write-side repair.
- Repeated repair causes no duplicates or repeated lifecycle effects.
- Any exclusive entity-list filtering is explicit, limited, documented, and tested for global side effects.
- The design can be implemented with the reader's own entity and policy code rather than copied implementation details.

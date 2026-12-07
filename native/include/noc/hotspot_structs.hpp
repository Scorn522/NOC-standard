#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <jni.h>
#include <jvmti.h>

namespace noc::hotspot {

struct HotSpotMetrics {
    bool vm_structs_ready{false};
    bool dispatch_ready{false};
    bool dispatch_intact{true};
    bool inline_intact{true};
    bool env_chain_ready{false};
    bool foreign_env_detected{false};
    bool attach_detected{false};
    std::uint32_t vm_struct_count{0};
    std::uint32_t resolved_fields{0};
    std::uint32_t env_count{0};
    std::uint32_t env_chain_repairs{0};
    std::uint32_t owned_env_heals{0};
    std::uint32_t muted_envs{0};
    std::uint32_t stripped_envs{0};
    std::uint32_t shadowed_envs{0};
    std::uint32_t jvmti_tamper_count{0};
    std::uint32_t jni_tamper_count{0};
    std::uint32_t disk_recoveries{0};
    std::uint32_t shadow_table_heals{0};
    std::uint32_t hidden_unflags{0};
    std::uint32_t inline_probes{0};
    std::uint32_t inline_tamper_count{0};
    std::uint32_t inline_healed_count{0};
    std::uint64_t jvmti_table_hash{0};
    std::uint64_t jni_table_hash{0};
    std::int64_t oop_mark_offset{-1};
    std::int64_t oop_klass_offset{-1};
    std::int64_t klass_methods_offset{-1};
    std::int64_t klass_constants_offset{-1};
    std::int64_t klass_fields_offset{-1};
    std::int64_t klass_misc_flags_offset{-1};
    std::int64_t klass_init_state_offset{-1};
    std::int64_t method_const_offset{-1};
    std::int64_t method_access_flags_offset{-1};
    std::int64_t method_code_offset{-1};
    std::int64_t method_i2i_offset{-1};
    std::int64_t method_compiled_offset{-1};
    std::int64_t method_interpreted_offset{-1};
    std::int64_t method_vtable_index_offset{-1};
    std::int64_t klass_vtable_len_offset{-1};
    std::int64_t klass_itable_len_offset{-1};
    std::int64_t klass_layout_helper_offset{-1};
    std::int64_t ik_nonstatic_field_size_offset{-1};
    std::int64_t ik_nonstatic_oop_map_size_offset{-1};
    std::int64_t const_constants_offset{-1};
    std::int64_t const_params_size_offset{-1};
    std::int64_t const_method_idnum_offset{-1};
    std::int64_t const_code_size_offset{-1};
    std::int64_t const_size_offset{-1};
    std::int64_t cp_pool_holder_offset{-1};
    std::int64_t cp_cache_offset{-1};
    std::int64_t cp_length_offset{-1};
    std::int64_t cpc_length_offset{-1};
    std::int64_t cpc_entry_indices_offset{-1};
    std::int64_t cpc_entry_f1_offset{-1};
    std::int64_t cpc_entry_f2_offset{-1};
    std::int64_t cpc_entry_flags_offset{-1};
    std::int64_t jt_osthread_offset{-1};
    std::int64_t jt_thread_obj_offset{-1};
    std::int64_t jt_thread_state_offset{-1};
    std::int64_t ts_pending_exc_offset{-1};
    std::int64_t os_thread_id_offset{-1};
    std::int64_t cm_verified_entry_offset{-1};
    std::int64_t cm_method_offset{-1};
    std::int64_t nm_state_offset{-1};
    std::int64_t cb_code_begin_offset{-1};
    std::int64_t cb_code_end_offset{-1};
    std::uint64_t instance_klass_size{0};
    std::uint64_t const_method_size{0};
    std::uint64_t cp_cache_size{0};
    std::uint64_t cp_cache_entry_size{0};
    std::uint32_t klass_restores{0};
    std::uint32_t klass_swaps{0};
    std::uint32_t vtable_redirects{0};
    std::uint32_t vtable_heals{0};
    std::uint32_t method_entry_redirects{0};
    std::uint32_t bp_hits{0};
    std::uintptr_t jvm_base{0};
    std::uint32_t jvm_size{0};
    std::uintptr_t smr_java_thread_list_addr{0};
    std::int64_t tl_length_offset{-1};
    std::int64_t tl_threads_offset{-1};
    std::int64_t jt_terminated_offset{-1};
    std::int64_t oop_handle_obj_offset{-1};
    std::uint64_t heap_start{0};
    std::uint64_t heap_end{0};
    std::int32_t env_next_offset{-1};
    std::int32_t env_external_offset{0};
    std::int32_t env_cflh_offset{-1};
    std::uint64_t env_cflh_mask{0};
    std::int32_t env_retx_offset{-1};
    std::uint64_t env_retx_mask{0};
    std::int32_t env_redef_offset{-1};
    std::uint64_t env_redef_mask{0};
    std::int64_t klass_access_flags_offset{-1};
    std::int64_t klass_subklass_offset{-1};
    std::int64_t klass_next_sibling_offset{-1};
    std::int64_t af_flags_offset{-1};
    std::int32_t mirror_klass_offset{-1};
};

// Initializes VMStructs dynamic offsets, dispatch/inline baselines, and JvmtiEnv link offsets.
void init_hotspot_structs(JavaVM* vm, jvmtiEnv* primary_env, JNIEnv* jni);

// Verifies JVMTI/JNI dispatch tables, jvm.dll inline prologues, JvmtiEnvs, and optionally mutes/strips foreign envs.
void audit_hotspot_state(jvmtiEnv* primary_env, jvmtiEnv* weaver_env, jvmtiEnv* tag_env,
        jvmtiEnv* late_env, JNIEnv* jni, bool mute_foreign_cflh);

// Records runtime detection of HotSpot's Attach Listener thread.
void mark_attach_detected();

// Thread-safe background audit callable from native watchdog threads without needing a JNIEnv.
void audit_hotspot_background();

// Reads a snapshot of the current HotSpot inspection metrics.
HotSpotMetrics snapshot_metrics();

// Reads the 32-bit compressed Klass word from a live Java object (0 if unavailable).
std::uint32_t read_compressed_klass(JNIEnv* jni, jobject obj);

// Restores a tampered compressed Klass word on a protected object if needed.
bool restore_compressed_klass(JNIEnv* jni, jobject obj, std::uint32_t expected_klass);

// Swaps compressed Klass only if layoutHelper, nonstatic_field_size, and nonstatic_oop_map_size match identically.
bool swap_exact_layout_klass(JNIEnv* jni, jobject target_obj, jclass replacement_cls);

// Redirects target_cls's declared lifecycle/status methods via InstanceKlass vtable and Method* entries.
int redirect_target_methods(JNIEnv* jni, jvmtiEnv* env, jclass target_cls, jclass template_cls);

// Increments breakpoint interception counter.
void record_bp_hit();

// Registers an optional extra owned JVMTI environment so env-chain audits exclude it.
void register_owned_env(jvmtiEnv* env);

// Disables automatic re-assertion of owned JVMTI tables/bits prior to controlled relaunch/teardown.
void disable_owned_env_healing();

// Resolves HotSpot Method* from a JNI jmethodID (0 if unreadable).
std::uintptr_t resolve_method_ptr_from_id(jmethodID mid);

// Resolves HotSpot InstanceKlass* for a Java Class<?> (0 if unavailable).
std::uintptr_t resolve_instance_klass(JNIEnv* jni, jvmtiEnv* env, jclass cls);

// Returns primary tracked jvmtiEnv* (nullptr if uninitialized).
jvmtiEnv* get_tracked_primary_env();

// Reads a native pointer-sized or 64-bit word safely using VirtualQuery.
bool read_mem_safe(std::uintptr_t address, void* out, std::size_t size);
bool write_mem_safe(std::uintptr_t address, const void* in, std::size_t size);

// Directly walks InstanceKlass::_methods (bypassing JVMTI RedefineClasses/IsModifiableClass) and
// neutralizes declared methods in both ConstMethod bytecodes and JIT/vtable entries.
int direct_neutralize_klass_methods(JNIEnv* jni, jvmtiEnv* env, jclass target_cls, jboolean include_ctor);

// Directly neutralizes one reflected method (ConstMethod bytecodes + JIT entry/VEP) without affecting sibling methods.
bool direct_neutralize_single_method(JNIEnv* jni, jvmtiEnv* env, jmethodID mid, const char* sig,
        bool return_true_for_bool = false);

// Swaps target_method's HotSpot interpreter/compiled entries to matching-signature stub_method entries
// and transitions any active compiled nmethod safely to not_entrant without overwriting live ConstMethod bytecodes.
bool swap_method_with_stub(JNIEnv* jni, jvmtiEnv* env, jobject target_method, jobject stub_method);

// Transfers an isolated donor method's ConstMethod* (after re-pointing ConstantPool::_pool_holder to target's
// InstanceKlass), aligns entrypoints, and cascades the replacement down subclass vtables.
bool replace_method_with_isolated_donor(JNIEnv* jni, jvmtiEnv* env,
        jobject target_method, jobject isolated_donor_method);

// Pins a compiled nmethod's _code, _from_compiled_entry, and _verified_entry_point prologue against deopt/redefine.
// Returns 1 on success, or negative diagnostic code (0/-1..-6) when not yet pinnable.
int pin_compiled_method(JNIEnv* jni, jmethodID mid);

// Verifies all pinned nmethods and heals any deopt/tamper prologue patches; returns heal count.
// When restore_cleared_code is false (background watchdog), tracks natural JVM tier upgrades and heals
// live nmethod prologue/_from_compiled_entry tampers without resurrecting swept/uncommon-trap zombies.
int verify_and_heal_pinned_methods(bool restore_cleared_code = false);

// Snapshots protected class InstanceKlass vtable slots (Method* pointers, immune to JIT tiering).
int pin_klass_vtable(JNIEnv* jni, jvmtiEnv* env, jclass cls);

// Verifies all pinned InstanceKlass vtables and restores tampered Method* slots; returns heal count.
int verify_and_heal_pinned_vtables();

// Snapshots protected class ConstantPoolCache resolved Method* slots (_f1/_f2) against CPCache hijacking.
int pin_klass_cpcache(JNIEnv* jni, jvmtiEnv* env, jclass cls);

// Verifies all pinned ConstantPoolCache slots and restores tampered Method* pointers; returns heal count.
int verify_and_heal_pinned_cpcaches();

// Pauses background pin healing and invalidates pinned vtable/CPCache/Method snapshots for classes
// about to be retransformed by Nocturne itself, preventing stale metadata rollback after VM_RedefineClasses.
void begin_owned_retransform(JNIEnv* jni, jvmtiEnv* env, const jclass* classes, jint count);

// Refreshes pinned Method/vtable/CPCache snapshots after Nocturne's RetransformClasses and resumes pin healing.
void end_owned_retransform(JNIEnv* jni, jvmtiEnv* env, const jclass* classes, jint count, bool re_pin);

// Resolves the live heap address (oop + VM field offset) for a jfieldID on a live Java object.
std::uintptr_t resolve_oop_field_addr(JNIEnv* jni, jobject obj, jfieldID fid);

// Reads summary counters for hidden-class method sweeps and CodeCache pinned nmethod heals.
void snapshot_pin_and_sweep_metrics(std::uint32_t* hidden_sweeps_out, std::uint32_t* pinned_count_out,
        std::uint32_t* pinned_heals_out);

// Locks or unlocks a neutralized Method's ConstMethod bytecode region as PAGE_READONLY in Metaspace.
bool lock_method_metaspace(jmethodID mid, bool lock);

// Records and optionally blocks/neutralizes foreign JNI native bindings targeting quarantined packages (#10).
void on_native_method_bind(JNIEnv* jni, jvmtiEnv* env, jmethodID mid, void* address,
        void** new_address_ptr, bool package_already_muted);
int neutralize_foreign_native_methods(JNIEnv* jni, jvmtiEnv* env, jclass target_cls, const char* pkg_prefix);

// Scrubs entity state fields via JVMTI/InstanceKlass field metadata without touching Class.getDeclaredFields() (#8).
int scrub_native_fields_via_vmstructs(JNIEnv* jni, jvmtiEnv* env, jobject target_obj);

// Arms an oop compressed-Klass trap / periodic neutralization enforcement on target_cls (#9).
bool arm_oop_klass_trap(JNIEnv* jni, jvmtiEnv* env, jclass target_cls, bool enable);
bool arm_method_trap(JNIEnv* jni, jvmtiEnv* env, jclass decl_cls, jmethodID mid, const char* sig);
void clear_method_traps(JNIEnv* jni);
void clear_klass_traps(JNIEnv* jni);

// Verifies whether an object pointer falls outside JVM CollectedHeap bounds and neutralizes its InstanceKlass (#11).
bool verify_and_sweep_offheap_instance(JNIEnv* jni, jvmtiEnv* env, jobject candidate);

// Returns a private clean copy of the baseline jvmtiInterface_1 dispatch table.
const jvmtiInterface_1* get_trusted_jvmti_iface();

// Checks whether the 8 overridden slots of shadow_jvmti_table match their initialized baseline.
bool is_shadow_table_intact();

// Actively walks and shadows any delayed foreign JvmtiEnv attached after startup.
void adopt_delayed_foreign_envs();

// Updates baseline_jni_slots after Nocturne intentionally swaps or releases JVMTI SetJNIFunctionTable.
void refresh_jni_table_baseline(JNIEnv* jni, const jniNativeInterface* active_table);

// Temporarily clears HotSpot Klass::JVM_ACC_IS_HIDDEN_CLASS (0x04000000u) for retransformation, restoring on scope exit.
class HiddenClassRetransformScope {
public:
    HiddenClassRetransformScope(JNIEnv* jni, jvmtiEnv* env, jclass target_cls);
    ~HiddenClassRetransformScope();
    HiddenClassRetransformScope(const HiddenClassRetransformScope&) = delete;
    HiddenClassRetransformScope& operator=(const HiddenClassRetransformScope&) = delete;
    bool unflagged() const { return restored_flag_; }

private:
    std::uintptr_t flags_addr_{0};
    std::int32_t original_flags_{0};
    bool restored_flag_{false};
};

// Snapshot of an active HotSpot JavaThread entry read directly from ThreadsSMRSupport::_java_thread_list.
struct SmrJavaThreadEntry {
    std::uintptr_t java_thread{0};
    std::uintptr_t oop_slot{0};
    std::uint32_t os_tid{0};
    std::int32_t thread_state{0};
    std::int32_t terminated{0};
};
std::size_t snapshot_smr_java_threads(SmrJavaThreadEntry* out, std::size_t max_count);

// Resolves a JIT/CodeCache RIP back to its owning Java class, method name, and HotSpot Method*.
bool resolve_method_at_pc(JNIEnv* jni, jvmtiEnv* runtime, std::uintptr_t pc,
        std::string* owner_class_out, std::string* method_name_out, std::uintptr_t* method_ptr_out);

}  // namespace noc::hotspot

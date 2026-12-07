#pragma once

#include <cstddef>
#include <cstdint>
#include <jvmti.h>

namespace noc::platform {

using BackgroundAuditCallback = void (*)();
using PhantomOnLoadCallback = void (*)(void* java_vm);

struct WinGuardMetrics {
    bool text_baseline_ready{false};
    bool text_intact{true};
    bool ntdll_intact{true};
    bool veh_armed{false};
    bool watchdog_active{false};
    bool direct_syscalls_ready{false};
    bool tactical_active{false};
    bool holder_watch_active{false};
    std::uintptr_t core_base{0};
    std::uint64_t core_size{0};
    std::uint64_t text_bytes{0};
    std::uint64_t text_hash{0};
    std::uint32_t text_tamper_count{0};
    std::uint32_t text_healed_count{0};
    std::uint32_t ntdll_tamper_count{0};
    std::uint32_t ntdll_healed_count{0};
    std::uint32_t armed_threads{0};
    std::uint64_t watchdog_ticks{0};
    std::uint64_t dr_hits{0};
    std::uint64_t blocked_tamper{0};
    std::uint64_t tactical_hits{0};
    std::uint64_t holder_dr_saves{0};
    std::uint64_t gc_epoch{0};
    std::uint32_t clone_stub_count{0};
    std::uint32_t clone_stub_heals{0};
    std::uint32_t private_pe_clone_count{0};
    std::uint32_t direct_env_var_mask{0};
    std::uint32_t direct_env_suspect_mask{0};
    std::uint32_t blocked_dll_loads{0};
    std::uint32_t blocked_injections{0};
    std::uint32_t jvmti_table_healed_count{0};
    std::uint32_t guarded_region_count{0};
    std::uint32_t guarded_region_heals{0};
    bool self_archive_locked{false};
    std::uint32_t self_archive_restores{0};
    std::uint32_t phantom_hollows{0};
    std::uint32_t phantom_natives_stubbed{0};
    bool vch_armed{false};
    bool tp_heartbeat_active{false};
    std::uint32_t veh_reasserts{0};
    std::uint32_t vch_recoveries{0};
    std::uint64_t tp_heartbeat_ticks{0};
    std::uint32_t page_guard_slots_active{0};
    std::uint64_t page_guard_hits{0};
};

// Marks the current thread as authorized for noc_core's own self-healing or DR arming syscalls.
struct ScopedSelfProtect {
    ScopedSelfProtect();
    ~ScopedSelfProtect();
    ScopedSelfProtect(const ScopedSelfProtect&) = delete;
    ScopedSelfProtect& operator=(const ScopedSelfProtect&) = delete;
};

// Controls deferred win_guard activation across Launch #1 anomaly probing.
void set_win_guard_deferred(bool deferred);

// Initializes .text/ntdll baselines, arms VEH + DR0~DR3 portal guards, and starts background watchdog.
void init_win_guard(jvmtiEnv* runtime_env, void* anchor_fn, std::uintptr_t jvm_base,
        std::uint32_t jvm_size, BackgroundAuditCallback bg_audit_cb);

// Re-verifies executable pages and ntdll syscall stubs, and arms current thread if needed.
void audit_win_guard();

// Verifies and heals the captured jvmtiEnv function table immediately.
bool audit_jvmti_table_now();

// Arms hardware debug breakpoints on the current thread (used from JVMTI ThreadStart & ports).
void arm_current_thread();

// Registers the current thread TID as protected against external NtTerminateThread.
void register_protected_thread();

// Returns true if the given OS thread ID is registered as a protected engine/game thread.
bool is_protected_thread_id(std::uint32_t tid);

// Stops watchdog and disarms VEH/DR guards cleanly.
void shutdown_win_guard();

// Arms/clears DR3 hardware tactical watchpoint (mode: 0=disarm, 1=data-write snapback, 2=exec hijack return).
bool arm_tactical_watchpoint(std::uintptr_t address, std::uint64_t expected_value,
        std::uint8_t width_bytes, std::uint8_t mode, std::uint32_t ttl_ms);

// GC-safe persistent DR3 hardware write watchpoint for live holder fields.
void set_gc_in_progress(bool active);
bool is_gc_in_progress();
std::uint64_t get_gc_epoch();
bool arm_holder_watchpoint(std::uintptr_t address, std::uint64_t expected_value, std::uint8_t width_bytes,
        std::uint64_t expected_gc_epoch = 0);
void disarm_holder_watchpoint();
bool holder_watchpoint_needs_rearm();
bool lock_metaspace_range(std::uintptr_t address, std::size_t size, bool lock);

// Suspends and redirects watchdog threads belonging to the exact foreign PE/allocation containing offending_code_addr.
std::uint32_t freeze_foreign_module_threads(std::uintptr_t offending_code_addr);

// Opens a thread handle with optional WRITE_DAC owner recovery and optional THREAD_SUSPEND_RESUME-only fallback.
void* open_thread_with_dacl_recovery(std::uint32_t tid, std::uint32_t desired_access,
        bool suspend_fallback = false, bool* suspend_only_out = nullptr);

// Returns a snapshot of current native protection metrics.
WinGuardMetrics snapshot_metrics();

// Registers/unregisters a byte-baseline region (<= 4096 bytes) for periodic self-healing.
std::uint64_t register_guarded_region(const char* name, void* address, std::size_t size);
void unregister_guarded_region(std::uint64_t token);
std::uint64_t guarded_region_stats();

// Locks and caches the active mod archive on Win32, restoring it from watchdog if deleted or altered.
bool protect_self_archive(const wchar_t* archive_path);
bool audit_self_archive_now(bool force_full_hash = false);

// Phantom DLL hollowing telemetry and JNI_OnLoad callback registration.
void set_phantom_onload_callback(PhantomOnLoadCallback cb);
void record_phantom_native_stubbed(std::uint32_t count);

// PAGE_GUARD + EFLAGS.TF unlimited-slot write monitor & offending RIP attribution.
std::int32_t arm_page_guard_watch(std::uintptr_t address, std::uint64_t expected_value,
        std::uint8_t width_bytes, bool enforce_snapback);
bool disarm_page_guard_watch(std::int32_t slot_idx);
bool read_page_guard_watch_event(std::int32_t slot_idx, std::uintptr_t* last_rip_out, std::uint32_t* hits_out);

}  // namespace noc::platform

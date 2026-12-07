#pragma once

#include "noc/win_guard.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <windows.h>

namespace noc::platform::internal {

constexpr std::size_t kMaxMetaspaceLocks = 64;
constexpr std::size_t kMaxStepRestores = 16;
constexpr std::size_t kMaxPageGuardWatches = 64;
constexpr std::size_t kMaxPendingPageGuardRearms = 64;

struct MetaspaceLockSlot {
    std::atomic<std::uintptr_t> page_base{0};
    std::atomic<std::uintptr_t> range_base{0};
    std::atomic<std::size_t> range_size{0};
    std::atomic<std::size_t> snap_len{0};
    std::array<unsigned char, 64> snapshot{};
};

struct PendingMsRestore {
    std::atomic<DWORD> tid{0};
    std::uintptr_t page_base{0};
    std::int32_t slot_idx{-1};
};

struct PageGuardWatchSlot {
    std::atomic<std::uintptr_t> page_base{0};
    std::atomic<std::uintptr_t> watch_addr{0};
    std::atomic<std::uint64_t> expected_val{0};
    std::atomic<std::uint8_t> width{4};
    std::atomic<bool> enforce_snapback{false};
    std::atomic<DWORD> orig_protect{PAGE_READWRITE};
    std::atomic<std::uintptr_t> last_rip{0};
    std::atomic<std::uint32_t> hits{0};
};

struct PendingPageGuardRearm {
    std::atomic<DWORD> tid{0};
    std::uintptr_t page_base{0};
    std::int32_t slot_idx{-1};
    bool was_write{false};
    std::uintptr_t offending_rip{0};
};

// Shared state defined in win_guard.cpp.
extern std::mutex guard_mutex;
extern WinGuardMetrics metrics;
extern std::atomic<bool> guard_active;
extern std::atomic<bool> guard_shutting_down;
extern std::atomic<bool> heal_ntdll_stubs;
extern std::atomic<bool> guard_native_load_enabled;
extern std::atomic<std::uintptr_t> core_range_base;
extern std::atomic<std::uintptr_t> core_range_end;
extern std::atomic<std::uintptr_t> dr0_protect_addr;
extern std::atomic<std::uintptr_t> dr1_write_addr;
extern std::atomic<std::uintptr_t> dr2_setctx_addr;
extern std::atomic<std::uintptr_t> dr3_antidebug_addr;
extern std::atomic<bool> dr3_is_antidebug;
extern std::atomic<std::uint8_t> tactical_mode;
extern std::atomic<std::uint8_t> tactical_width;
extern std::atomic<std::uintptr_t> tactical_addr;
extern std::atomic<std::uint64_t> tactical_expected;
extern std::atomic<bool> gc_in_progress;
extern std::atomic<bool> holder_needs_rearm;
extern std::atomic<std::uint64_t> holder_expected;
extern std::atomic<std::uint8_t> holder_width;
extern std::atomic<std::uint64_t> atomic_tactical_hits;
extern std::atomic<std::uint64_t> atomic_holder_dr_saves;
extern std::atomic<std::uint64_t> atomic_dr_hits;
extern std::atomic<std::uint64_t> atomic_blocked_tamper;
extern std::atomic<std::uint32_t> atomic_blocked_dll_loads;
extern std::atomic<std::uint32_t> atomic_blocked_injections;
extern std::atomic<std::uint32_t> atomic_phantom_hollows;
extern std::atomic<std::uint32_t> atomic_phantom_natives_stubbed;
extern std::atomic<PhantomOnLoadCallback> phantom_onload_callback;
extern MetaspaceLockSlot metaspace_slots[kMaxMetaspaceLocks];
extern PendingMsRestore pending_ms_restores[kMaxStepRestores];
extern PageGuardWatchSlot page_guard_slots[kMaxPageGuardWatches];
extern PendingPageGuardRearm pending_pg_rearms[kMaxPendingPageGuardRearms];
extern std::atomic<std::uint32_t> atomic_veh_reasserts;
extern std::atomic<std::uint32_t> atomic_vch_recoveries;
extern std::atomic<std::uint64_t> atomic_tp_heartbeat_ticks;
extern std::atomic<std::uint32_t> atomic_page_guard_slots_active;
extern std::atomic<std::uint64_t> atomic_page_guard_hits;
extern jvmtiEnv* saved_runtime_env;
extern std::atomic<bool> deferred_win_guard_override;

// Core helpers defined in win_guard.cpp.
bool read_bool_prop(jvmtiEnv* runtime_env, const char* key, bool default_value);
bool is_self_tid_authorized(DWORD tid);
bool is_protected_tid(DWORD tid);
bool is_protected_archive_path_wide(const wchar_t* raw_path);
bool is_malicious_archive_cmdline_wide(const wchar_t* app, const wchar_t* cmdline);
bool is_exec_protect(DWORD protect);
bool is_readable_ptr(std::uintptr_t address, std::size_t size);
bool is_writable_ptr(std::uintptr_t address, std::size_t size);
bool is_foreign_or_anon_exec(std::uintptr_t ip);
std::uintptr_t find_foreign_caller_on_stack(std::uintptr_t rsp);
std::uintptr_t unwind_find_foreign_caller(const CONTEXT* start_ctx, int max_frames, bool check_frame0);
bool is_anon_private_exec(std::uintptr_t ip);
bool is_kernel_or_base_ip(std::uintptr_t ip);
void effective_dr3_slot(std::uintptr_t* out_addr, DWORD64* out_rw_len_bits, std::uint8_t* out_mode);
void snap_back_watched_word(std::uintptr_t addr, std::uint64_t expected_val, std::uint8_t width,
        std::atomic<std::uint64_t>* hit_counter);
bool overlaps_core(std::uintptr_t addr, std::size_t span);
bool overlaps_jvm_ro(std::uintptr_t addr, std::size_t span);
bool overlaps_metaspace_ro(std::uintptr_t addr, std::size_t span);

// VEH + VCH + detour hooks defined in win_guard_veh_hooks.cpp.
LONG CALLBACK portal_veh_handler(PEXCEPTION_POINTERS info);
LONG CALLBACK portal_vch_handler(PEXCEPTION_POINTERS info);
void suspend_repeat_rogue_strikers();
void cache_loadlib_routines_locked();
void install_detour_guards_locked(HMODULE ntdll, bool guard_term, bool guard_thread, bool guard_inj);
void restore_detour_guards_locked();
bool is_detoured_stub_addr(const void* addr);
void verify_all_detours_locked();

// Foreign module / IAT / syscall-clone guards defined in win_guard_modules_iat.cpp.
bool ip_in_foreign_mod(std::uintptr_t ip);
void quarantine_module_sha256_by_ip(std::uintptr_t offending_ip);
void snapshot_ntdll_stubs(HMODULE ntdll);
bool has_ntdll_baselines();
void verify_ntdll_stubs_locked();
void verify_win32_thread_stubs_locked();
void register_ldr_dll_notification(HMODULE ntdll);
void unregister_ldr_dll_notification();
void install_java_iat_guards_locked();
void install_loadlib_iat_guards_locked();
void scan_and_install_file_process_iat_guards();
void reset_loadlib_iat_installed();
void verify_java_iat_guards_locked();
void restore_java_iat_guards_locked();
void scan_existing_foreign_modules();
void scan_direct_env_block_locked();
void scan_private_syscall_clones_locked(bool force);

}  // namespace noc::platform::internal

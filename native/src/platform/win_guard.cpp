#include "win_guard_internal.hpp"
#include "noc/direct_syscall.hpp"
#include "noc/gl_overlay.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <cwchar>
#include <mutex>
#include <string>
#include <type_traits>
#include <vector>
#include <windows.h>
#include <tlhelp32.h>

namespace noc::platform {

namespace internal {

std::mutex guard_mutex;
WinGuardMetrics metrics{};
std::atomic<bool> guard_active{false};
std::atomic<bool> guard_shutting_down{false};
std::atomic<bool> heal_ntdll_stubs{true};
std::atomic<bool> guard_native_load_enabled{true};
std::atomic<std::uintptr_t> core_range_base{0};
std::atomic<std::uintptr_t> core_range_end{0};
std::atomic<std::uintptr_t> dr0_protect_addr{0};
std::atomic<std::uintptr_t> dr1_write_addr{0};
std::atomic<std::uintptr_t> dr2_setctx_addr{0};
std::atomic<std::uintptr_t> dr3_antidebug_addr{0};
std::atomic<bool> dr3_is_antidebug{false};
std::atomic<std::uint8_t> tactical_mode{0};
std::atomic<std::uint8_t> tactical_width{4};
std::atomic<std::uintptr_t> tactical_addr{0};
std::atomic<std::uint64_t> tactical_expected{0};
std::atomic<bool> gc_in_progress{false};
std::atomic<bool> holder_needs_rearm{false};
std::atomic<std::uint64_t> holder_expected{0};
std::atomic<std::uint8_t> holder_width{4};
std::atomic<std::uint64_t> atomic_tactical_hits{0};
std::atomic<std::uint64_t> atomic_holder_dr_saves{0};
std::atomic<std::uint64_t> atomic_dr_hits{0};
std::atomic<std::uint64_t> atomic_blocked_tamper{0};
std::atomic<std::uint32_t> atomic_blocked_dll_loads{0};
std::atomic<std::uint32_t> atomic_blocked_injections{0};
std::atomic<std::uint32_t> atomic_phantom_hollows{0};
std::atomic<std::uint32_t> atomic_phantom_natives_stubbed{0};
std::atomic<PhantomOnLoadCallback> phantom_onload_callback{nullptr};
std::mutex self_archive_mutex;
std::wstring self_archive_path;
std::wstring self_archive_norm_path;
std::wstring self_archive_norm_name;
std::vector<unsigned char> self_archive_bytes;
std::uint64_t self_archive_hash{0};
FILETIME self_archive_mtime{};
std::uint64_t self_archive_last_full_hash_ms{0};
HANDLE self_archive_handle = INVALID_HANDLE_VALUE;
std::atomic<bool> atomic_self_archive_locked{false};
std::atomic<std::uint32_t> atomic_self_archive_restores{0};
MetaspaceLockSlot metaspace_slots[kMaxMetaspaceLocks]{};
PendingMsRestore pending_ms_restores[kMaxStepRestores]{};
PageGuardWatchSlot page_guard_slots[kMaxPageGuardWatches]{};
PendingPageGuardRearm pending_pg_rearms[kMaxPendingPageGuardRearms]{};
std::atomic<std::uint32_t> atomic_veh_reasserts{0};
std::atomic<std::uint32_t> atomic_vch_recoveries{0};
std::atomic<std::uint64_t> atomic_tp_heartbeat_ticks{0};
std::atomic<std::uint32_t> atomic_page_guard_slots_active{0};
std::atomic<std::uint64_t> atomic_page_guard_hits{0};
jvmtiEnv* saved_runtime_env = nullptr;
std::atomic<bool> deferred_win_guard_override{false};

}  // namespace internal

using noc::platform::internal::MetaspaceLockSlot;

namespace {

using noc::platform::internal::atomic_blocked_dll_loads;
using noc::platform::internal::atomic_blocked_injections;
using noc::platform::internal::atomic_blocked_tamper;
using noc::platform::internal::atomic_dr_hits;
using noc::platform::internal::atomic_holder_dr_saves;
using noc::platform::internal::atomic_tactical_hits;
using noc::platform::internal::cache_loadlib_routines_locked;
using noc::platform::internal::core_range_base;
using noc::platform::internal::core_range_end;
using noc::platform::internal::deferred_win_guard_override;
using noc::platform::internal::dr0_protect_addr;
using noc::platform::internal::dr1_write_addr;
using noc::platform::internal::dr2_setctx_addr;
using noc::platform::internal::dr3_antidebug_addr;
using noc::platform::internal::dr3_is_antidebug;
using noc::platform::internal::gc_in_progress;
using noc::platform::internal::guard_active;
using noc::platform::internal::guard_mutex;
using noc::platform::internal::guard_native_load_enabled;
using noc::platform::internal::guard_shutting_down;
using noc::platform::internal::has_ntdll_baselines;
using noc::platform::internal::heal_ntdll_stubs;
using noc::platform::internal::holder_expected;
using noc::platform::internal::holder_needs_rearm;
using noc::platform::internal::holder_width;
using noc::platform::internal::install_detour_guards_locked;
using noc::platform::internal::install_java_iat_guards_locked;
using noc::platform::internal::install_loadlib_iat_guards_locked;
using noc::platform::internal::scan_and_install_file_process_iat_guards;
using noc::platform::internal::ip_in_foreign_mod;
using noc::platform::internal::atomic_page_guard_hits;
using noc::platform::internal::atomic_page_guard_slots_active;
using noc::platform::internal::atomic_tp_heartbeat_ticks;
using noc::platform::internal::atomic_vch_recoveries;
using noc::platform::internal::atomic_veh_reasserts;
using noc::platform::internal::kMaxMetaspaceLocks;
using noc::platform::internal::kMaxPageGuardWatches;
using noc::platform::internal::kMaxStepRestores;
using noc::platform::internal::metaspace_slots;
using noc::platform::internal::metrics;
using noc::platform::internal::page_guard_slots;
using noc::platform::internal::pending_ms_restores;
using noc::platform::internal::portal_vch_handler;
using noc::platform::internal::portal_veh_handler;
using noc::platform::internal::register_ldr_dll_notification;
using noc::platform::internal::reset_loadlib_iat_installed;
using noc::platform::internal::restore_detour_guards_locked;
using noc::platform::internal::restore_java_iat_guards_locked;
using noc::platform::internal::saved_runtime_env;
using noc::platform::internal::scan_direct_env_block_locked;
using noc::platform::internal::scan_private_syscall_clones_locked;
using noc::platform::internal::snapshot_ntdll_stubs;
using noc::platform::internal::suspend_repeat_rogue_strikers;
using noc::platform::internal::tactical_addr;
using noc::platform::internal::tactical_expected;
using noc::platform::internal::tactical_mode;
using noc::platform::internal::tactical_width;
using noc::platform::internal::unregister_ldr_dll_notification;
using noc::platform::internal::verify_java_iat_guards_locked;
using noc::platform::internal::verify_ntdll_stubs_locked;
using noc::platform::internal::verify_win32_thread_stubs_locked;

struct AddrRange {
    std::uintptr_t base{0};
    std::uintptr_t end{0};
};

std::vector<AddrRange> code_extents;
unsigned char* text_backup_buf = nullptr;
std::size_t text_backup_bytes = 0;
std::vector<AddrRange> jvm_ro_ranges;

struct GuardedRegion {
    std::uint64_t token{0};
    unsigned char* address{nullptr};
    std::vector<unsigned char> expected;
    void* allocation_base{nullptr};
    std::uint64_t restore_count{0};
};

// Leaf mutex: never acquire guard_mutex or overlay_mutex while holding guarded_regions_mutex.
std::mutex guarded_regions_mutex;
std::vector<GuardedRegion> guarded_regions;
std::atomic<std::uint64_t> next_guarded_region_token{1};
std::atomic<std::uint32_t> atomic_guarded_region_count{0};
std::atomic<std::uint32_t> atomic_guarded_region_heals{0};

PVOID veh_handle = nullptr;
PVOID vch_handle = nullptr;
HANDLE watchdog_thread = nullptr;
HANDLE watchdog_stop_event = nullptr;
PTP_TIMER tp_heartbeat_timer = nullptr;
std::atomic<ULONGLONG> last_watchdog_alive_ms{0};
BackgroundAuditCallback registered_bg_cb = nullptr;

using JvmtiFnTablePtr = decltype(static_cast<jvmtiEnv*>(nullptr)->functions);

struct JvmtiTableSnapshot {
    bool ready{false};
    jvmtiEnv* env{nullptr};
    JvmtiFnTablePtr table_ptr{nullptr};
    void* fn_retransform{nullptr};
    void* fn_redefine{nullptr};
    void* fn_set_callbacks{nullptr};
    void* fn_set_notif{nullptr};
    void* fn_follow_refs{nullptr};
    void* fn_get_loaded{nullptr};
    void* fn_set_tag{nullptr};
    void* fn_get_tag{nullptr};
    void* fn_add_caps{nullptr};
    void* fn_relinquish_caps{nullptr};
    void* fn_dispose{nullptr};
    void* fn_get_jni_tbl{nullptr};
    void* fn_set_jni_tbl{nullptr};
    void* fn_get_stack_trace{nullptr};
    void* fn_set_heap_sampling{nullptr};
};

JvmtiTableSnapshot jvmti_table_snap{};

std::atomic<std::uint64_t> tactical_expiry_ms{0};
std::atomic<bool> pending_rearm_all_threads{false};
std::atomic<bool> holder_watch_active{false};
std::atomic<std::uintptr_t> holder_addr{0};
std::atomic<std::uint64_t> atomic_gc_epoch{0};
std::atomic<DWORD> watchdog_tid{0};
std::atomic<DWORD> authorized_self_tids[8]{};
std::atomic<DWORD> protected_tids[16]{};
std::atomic<std::uint32_t> atomic_armed_threads{0};
std::atomic<std::uint64_t> atomic_watchdog_ticks{0};

bool is_self_tid_authorized(DWORD tid) {
    if (tid == 0) return false;
    for (const auto& slot : authorized_self_tids) {
        if (slot.load(std::memory_order_acquire) == tid) return true;
    }
    return false;
}

bool is_protected_tid(DWORD tid) {
    if (tid == 0) return false;
    if (tid == watchdog_tid.load(std::memory_order_acquire)) return true;
    for (const auto& slot : protected_tids) {
        if (slot.load(std::memory_order_acquire) == tid) return true;
    }
    return false;
}

void record_protected_tid(DWORD tid) {
    if (tid == 0 || is_protected_tid(tid)) return;
    for (auto& slot : protected_tids) {
        DWORD expected = 0;
        if (slot.compare_exchange_strong(expected, tid, std::memory_order_acq_rel) || expected == tid) {
            return;
        }
    }
}

bool is_exec_protect(DWORD protect) {
    const DWORD p = protect & 0xff;
    return (p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ
            || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY)
            && (protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0;
}

bool is_readable_ptr(std::uintptr_t address, std::size_t size) {
    if (address < 0x10000 || size == 0) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == 0) return false;
    if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) return false;
    const DWORD p = mbi.Protect & 0xff;
    const bool readable = p == PAGE_READONLY || p == PAGE_READWRITE || p == PAGE_WRITECOPY
            || p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
    if (!readable) return false;
    const auto end = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    return address + size <= end;
}

bool is_writable_ptr(std::uintptr_t address, std::size_t size) {
    if (address < 0x10000 || size == 0) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == 0) return false;
    if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) return false;
    const DWORD p = mbi.Protect & 0xff;
    const bool writable = p == PAGE_READWRITE || p == PAGE_WRITECOPY
            || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
    if (!writable) return false;
    const auto end = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    return address + size <= end;
}

bool is_foreign_or_anon_exec(std::uintptr_t ip) {
    if (ip < 0x10000) return false;
    if (ip_in_foreign_mod(ip)) return true;
    const auto cb = core_range_base.load(std::memory_order_acquire);
    const auto ce = core_range_end.load(std::memory_order_acquire);
    if (cb != 0 && ip >= cb && ip < ce) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(ip), &mbi, sizeof(mbi)) == sizeof(mbi)
            && mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE
            && is_exec_protect(mbi.Protect) && mbi.RegionSize < (8ULL * 1024 * 1024)) {
        return true;
    }
    return false;
}

std::uintptr_t find_foreign_caller_on_stack(std::uintptr_t rsp) {
    if (rsp < 0x10000 || (rsp & 7ULL) != 0ULL) return 0;
    std::uintptr_t slots[48]{};
    std::size_t count = 48;
    if (!is_readable_ptr(rsp, sizeof(slots))) {
        count = 16;
        if (!is_readable_ptr(rsp, count * sizeof(std::uintptr_t))) return 0;
    }
    std::memcpy(slots, reinterpret_cast<const void*>(rsp), count * sizeof(std::uintptr_t));
    for (std::size_t i = 0; i < count; ++i) {
        if (is_foreign_or_anon_exec(slots[i])) return slots[i];
    }
    return 0;
}

std::uintptr_t unwind_find_foreign_caller(const CONTEXT* start_ctx, int max_frames, bool check_frame0) {
    if (start_ctx == nullptr || max_frames <= 0) return 0;
    CONTEXT walk_ctx = *start_ctx;
    for (int frame = 0; frame < max_frames; ++frame) {
        const auto rip = static_cast<std::uintptr_t>(walk_ctx.Rip);
        if (rip < 0x10000) break;
        if ((frame > 0 || check_frame0) && (ip_in_foreign_mod(rip) || is_foreign_or_anon_exec(rip))) {
            return rip;
        }
        const auto prev_rsp = static_cast<std::uintptr_t>(walk_ctx.Rsp);
        if (prev_rsp < 0x10000 || !is_readable_ptr(prev_rsp, sizeof(std::uintptr_t))) break;
        DWORD64 image_base = 0;
        PRUNTIME_FUNCTION rt_fn = RtlLookupFunctionEntry(walk_ctx.Rip, &image_base, nullptr);
        if (rt_fn != nullptr) {
            PVOID handler_data = nullptr;
            DWORD64 establisher_frame = 0;
            RtlVirtualUnwind(UNW_FLAG_NHANDLER, image_base, walk_ctx.Rip, rt_fn,
                    &walk_ctx, &handler_data, &establisher_frame, nullptr);
        } else {
            std::uintptr_t ret_ip = 0;
            std::memcpy(&ret_ip, reinterpret_cast<const void*>(prev_rsp), sizeof(ret_ip));
            walk_ctx.Rip = static_cast<DWORD64>(ret_ip);
            walk_ctx.Rsp = static_cast<DWORD64>(prev_rsp + sizeof(std::uintptr_t));
        }
        if (walk_ctx.Rip < 0x10000 || walk_ctx.Rsp <= prev_rsp
                || (walk_ctx.Rsp - prev_rsp) > (1ULL << 20)) {
            break;
        }
    }
    return 0;
}

bool is_anon_private_exec(std::uintptr_t ip) {
    if (ip < 0x10000) return false;
    const auto cb = core_range_base.load(std::memory_order_acquire);
    const auto ce = core_range_end.load(std::memory_order_acquire);
    if (cb != 0 && ip >= cb && ip < ce) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    return VirtualQuery(reinterpret_cast<LPCVOID>(ip), &mbi, sizeof(mbi)) == sizeof(mbi)
            && mbi.State == MEM_COMMIT
            && mbi.Type == MEM_PRIVATE
            && is_exec_protect(mbi.Protect)
            && mbi.RegionSize < (8ULL * 1024 * 1024);
}

bool is_kernel_or_base_ip(std::uintptr_t ip) {
    if (ip < 0x10000) return false;
    HMODULE mod = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCWSTR>(ip), &mod) || mod == nullptr) {
        return false;
    }
    static HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    static HMODULE kbase = GetModuleHandleW(L"kernelbase.dll");
    return mod == k32 || mod == kbase;
}


void effective_dr3_slot(std::uintptr_t* out_addr, DWORD64* out_rw_len_bits, std::uint8_t* out_mode) {
    const std::uint8_t mode = tactical_mode.load(std::memory_order_acquire);
    const std::uintptr_t t_addr = tactical_addr.load(std::memory_order_acquire);
    if (mode != 0 && t_addr >= 0x10000) {
        *out_addr = t_addr;
        *out_mode = mode;
        if (mode == 1) {
            const std::uint8_t width = tactical_width.load(std::memory_order_acquire);
            // RW3=01 (write-only), LEN3=11 (4B) or 10 (8B) in DR7 bits 28..31.
            const DWORD64 len_bits = (width == 8) ? (2ULL << 30) : (3ULL << 30);
            *out_rw_len_bits = (1ULL << 28) | len_bits;
        } else {
            *out_rw_len_bits = 0ULL;  // RW3=00 (execute), LEN3=00 (1B)
        }
        return;
    }
    const bool h_active = holder_watch_active.load(std::memory_order_acquire)
            && !gc_in_progress.load(std::memory_order_acquire)
            && !holder_needs_rearm.load(std::memory_order_acquire);
    const std::uintptr_t hold_addr = holder_addr.load(std::memory_order_acquire);
    if (h_active && hold_addr >= 0x10000) {
        const std::uint8_t width = holder_width.load(std::memory_order_acquire);
        const DWORD64 len_bits = (width == 8) ? (2ULL << 30) : (3ULL << 30);
        *out_addr = hold_addr;
        *out_rw_len_bits = (1ULL << 28) | len_bits;
        *out_mode = 3;
        return;
    }
    *out_addr = dr3_antidebug_addr.load(std::memory_order_acquire);
    *out_rw_len_bits = 0ULL;
    *out_mode = 0;
}

void snap_back_watched_word(std::uintptr_t addr, std::uint64_t expected_val, std::uint8_t width,
        std::atomic<std::uint64_t>* hit_counter) {
    if (width == 8) {
        std::uint64_t cur = 0;
        if (is_readable_ptr(addr, sizeof(cur))) {
            std::memcpy(&cur, reinterpret_cast<const void*>(addr), sizeof(cur));
            if (cur != expected_val && is_writable_ptr(addr, sizeof(cur))) {
                if (hit_counter != nullptr) hit_counter->fetch_add(1, std::memory_order_relaxed);
                std::memcpy(reinterpret_cast<void*>(addr), &expected_val, sizeof(expected_val));
            }
        }
        return;
    }
    std::uint32_t cur = 0;
    const auto exp32 = static_cast<std::uint32_t>(expected_val);
    if (is_readable_ptr(addr, sizeof(cur))) {
        std::memcpy(&cur, reinterpret_cast<const void*>(addr), sizeof(cur));
        if (cur != exp32 && is_writable_ptr(addr, sizeof(cur))) {
            if (hit_counter != nullptr) hit_counter->fetch_add(1, std::memory_order_relaxed);
            std::memcpy(reinterpret_cast<void*>(addr), &exp32, sizeof(exp32));
        }
    }
}

std::uint64_t hash_code_extents(const std::vector<AddrRange>& extents, bool* all_intact) {
    std::uint64_t hash = 0xcbf29ce484222325ULL;
    bool ok = !extents.empty();
    for (const auto& ext : extents) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(ext.base), &mbi, sizeof(mbi)) == 0
                || mbi.State != MEM_COMMIT || !is_exec_protect(mbi.Protect)) {
            ok = false;
            continue;
        }
        const auto* bytes = reinterpret_cast<const unsigned char*>(ext.base);
        const std::size_t size = ext.end - ext.base;
        for (std::size_t i = 0; i < size; ++i) {
            hash ^= bytes[i];
            hash *= 0x100000001b3ULL;
        }
    }
    if (all_intact != nullptr) *all_intact = ok;
    return hash;
}

void collect_jvm_readonly_sections(std::uintptr_t jvm_base, std::uint32_t jvm_size) {
    jvm_ro_ranges.clear();
    if (jvm_base == 0 || jvm_size < sizeof(IMAGE_DOS_HEADER)) return;
    IMAGE_DOS_HEADER dos{};
    if (!is_readable_ptr(jvm_base, sizeof(dos))) return;
    std::memcpy(&dos, reinterpret_cast<const void*>(jvm_base), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return;
    const auto nt_addr = jvm_base + static_cast<std::uintptr_t>(dos.e_lfanew);
    IMAGE_NT_HEADERS64 nt{};
    if (!is_readable_ptr(nt_addr, sizeof(nt))) return;
    std::memcpy(&nt, reinterpret_cast<const void*>(nt_addr), sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE) return;

    const auto sec_table = nt_addr + offsetof(IMAGE_NT_HEADERS64, OptionalHeader)
            + nt.FileHeader.SizeOfOptionalHeader;
    const WORD count = std::min<WORD>(nt.FileHeader.NumberOfSections, 32);
    if (!is_readable_ptr(sec_table, count * sizeof(IMAGE_SECTION_HEADER))) return;
    const auto* sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(sec_table);
    for (WORD i = 0; i < count; ++i) {
        const DWORD chars = sections[i].Characteristics;
        if ((chars & IMAGE_SCN_MEM_WRITE) != 0) continue;
        if ((chars & (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)) == 0) continue;
        const std::uintptr_t sec_base = jvm_base + sections[i].VirtualAddress;
        const std::size_t sec_size = std::max(sections[i].Misc.VirtualSize, sections[i].SizeOfRawData);
        if (sec_size > 0) {
            jvm_ro_ranges.push_back({sec_base, sec_base + sec_size});
        }
    }
}

bool overlaps_core(std::uintptr_t addr, std::size_t span) {
    if (addr == 0) return false;
    const std::uintptr_t end = addr + (span > 0 ? span : 1);
    const std::uintptr_t c_base = core_range_base.load(std::memory_order_acquire);
    const std::uintptr_t c_end = core_range_end.load(std::memory_order_acquire);
    return c_base != 0 && addr < c_end && end > c_base;
}

bool overlaps_jvm_ro(std::uintptr_t addr, std::size_t span) {
    if (addr == 0) return false;
    const std::uintptr_t end = addr + (span > 0 ? span : 1);
    for (const auto& range : jvm_ro_ranges) {
        if (addr < range.end && end > range.base) return true;
    }
    return false;
}

bool overlaps_metaspace_ro(std::uintptr_t addr, std::size_t span) {
    if (addr == 0) return false;
    const std::uintptr_t end = addr + (span > 0 ? span : 1);
    for (const auto& slot : metaspace_slots) {
        const auto pb = slot.page_base.load(std::memory_order_acquire);
        if (pb != 0 && addr < pb + 0x1000 && end > pb) return true;
    }
    return false;
}

bool apply_debug_registers(HANDLE thread) {
    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (direct_syscall::ready()) {
        if (direct_syscall::nt_get_context_thread(thread, &ctx) < 0) return false;
    } else if (!GetThreadContext(thread, &ctx)) {
        return false;
    }

    const auto dr0 = dr0_protect_addr.load(std::memory_order_acquire);
    const auto dr1 = dr1_write_addr.load(std::memory_order_acquire);
    const auto dr2 = dr2_setctx_addr.load(std::memory_order_acquire);
    std::uintptr_t dr3 = 0;
    DWORD64 dr3_rw_len = 0;
    std::uint8_t t_mode = 0;
    effective_dr3_slot(&dr3, &dr3_rw_len, &t_mode);
    DWORD64 dr7 = ctx.Dr7 & ~0xFFFF00FFULL;
    if (dr0 != 0) dr7 |= (1ULL << 0);
    if (dr1 != 0) dr7 |= (1ULL << 2);
    if (dr2 != 0) dr7 |= (1ULL << 4);
    if (dr3 != 0) dr7 |= (1ULL << 6) | dr3_rw_len;
    if (ctx.Dr0 == dr0 && ctx.Dr1 == dr1 && ctx.Dr2 == dr2 && ctx.Dr3 == dr3 && ctx.Dr7 == dr7) {
        return true;
    }
    ctx.Dr0 = dr0;
    ctx.Dr1 = dr1;
    ctx.Dr2 = dr2;
    ctx.Dr3 = dr3;
    ctx.Dr7 = dr7;
    const bool ok = direct_syscall::ready()
            ? (direct_syscall::nt_set_context_thread(thread, &ctx) >= 0)
            : (SetThreadContext(thread, &ctx) != FALSE);
    if (!ok) return false;
    atomic_armed_threads.fetch_add(1, std::memory_order_relaxed);
    return true;
}

DWORD WINAPI arm_self_helper_proc(LPVOID param) {
    HANDLE dup = reinterpret_cast<HANDLE>(param);
    if (dup != nullptr) {
        ScopedSelfProtect auth;
        if (SuspendThread(dup) != static_cast<DWORD>(-1)) {
            apply_debug_registers(dup);
            ResumeThread(dup);
        }
        CloseHandle(dup);
    }
    return 0;
}

std::mutex arm_threads_mutex;

void arm_all_process_threads() {
    std::lock_guard<std::mutex> arm_lock(arm_threads_mutex);
    ScopedSelfProtect auth;
    const DWORD pid = GetCurrentProcessId();
    const DWORD self_tid = GetCurrentThreadId();
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return;

    bool saw_self = false;
    THREADENTRY32 entry{};
    entry.dwSize = sizeof(entry);
    if (Thread32First(snapshot, &entry)) {
        do {
            if (entry.th32OwnerProcessID != pid) continue;
            if (entry.th32ThreadID == self_tid) {
                saw_self = true;
                continue;
            }
            HANDLE h_thread = static_cast<HANDLE>(open_thread_with_dacl_recovery(
                    entry.th32ThreadID, THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME,
                    false, nullptr));
            if (h_thread != nullptr) {
                if (SuspendThread(h_thread) != static_cast<DWORD>(-1)) {
                    apply_debug_registers(h_thread);
                    ResumeThread(h_thread);
                }
                CloseHandle(h_thread);
            }
        } while (Thread32Next(snapshot, &entry));
    }
    CloseHandle(snapshot);

    if (saw_self) {
        if (!apply_debug_registers(GetCurrentThread())) {
            HANDLE dup_self = nullptr;
            if (DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &dup_self,
                    THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, 0)
                    && dup_self != nullptr) {
                HANDLE helper = CreateThread(nullptr, 0, arm_self_helper_proc, dup_self, 0, nullptr);
                if (helper != nullptr) {
                    WaitForSingleObject(helper, 2000);
                    CloseHandle(helper);
                } else {
                    CloseHandle(dup_self);
                }
            }
        }
    }
}

void heal_code_extents_locked() {
    if (text_backup_buf == nullptr || text_backup_bytes == 0 || code_extents.empty()) return;
    std::size_t cursor = 0;
    for (const auto& ext : code_extents) {
        const std::size_t ext_len = ext.end - ext.base;
        if (cursor + ext_len > text_backup_bytes) break;
        std::size_t offset = 0;
        while (offset < ext_len) {
            const std::uintptr_t chunk_addr = ext.base + offset;
            const std::size_t chunk_len = std::min<std::size_t>(0x1000, ext_len - offset);
            const unsigned char* expected = text_backup_buf + cursor + offset;
            if (is_readable_ptr(chunk_addr, chunk_len)
                    && std::memcmp(reinterpret_cast<const void*>(chunk_addr), expected, chunk_len) != 0) {
                ScopedSelfProtect auth;
                PVOID prot_base = reinterpret_cast<PVOID>(chunk_addr);
                SIZE_T prot_sz = chunk_len;
                ULONG old_prot = 0;
                if (direct_syscall::nt_protect_virtual_memory(
                        GetCurrentProcess(), &prot_base, &prot_sz, PAGE_EXECUTE_READWRITE, &old_prot) >= 0) {
                    std::memcpy(reinterpret_cast<void*>(chunk_addr), expected, chunk_len);
                    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(chunk_addr), chunk_len);
                    prot_base = reinterpret_cast<PVOID>(chunk_addr);
                    prot_sz = chunk_len;
                    ULONG dummy = 0;
                    direct_syscall::nt_protect_virtual_memory(
                            GetCurrentProcess(), &prot_base, &prot_sz, old_prot, &dummy);
                    ++metrics.text_healed_count;
                    atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                }
            }
            offset += chunk_len;
        }
        cursor += ext_len;
    }
}

bool write_protected_ptr_slot(void* slot_addr, const void* value) {
    if (slot_addr == nullptr) return false;
    ScopedSelfProtect auth;
    PVOID prot_base = slot_addr;
    SIZE_T prot_sz = sizeof(void*);
    if (direct_syscall::ready()) {
        ULONG old_prot = 0;
        if (direct_syscall::nt_protect_virtual_memory(
                GetCurrentProcess(), &prot_base, &prot_sz, PAGE_READWRITE, &old_prot) >= 0) {
            *reinterpret_cast<const void**>(slot_addr) = value;
            prot_base = slot_addr;
            prot_sz = sizeof(void*);
            ULONG dummy = 0;
            direct_syscall::nt_protect_virtual_memory(
                    GetCurrentProcess(), &prot_base, &prot_sz, old_prot, &dummy);
            return true;
        }
    }
    DWORD old_win_prot = 0;
    if (VirtualProtect(slot_addr, sizeof(void*), PAGE_READWRITE, &old_win_prot) != FALSE) {
        *reinterpret_cast<const void**>(slot_addr) = value;
        DWORD dummy = 0;
        VirtualProtect(slot_addr, sizeof(void*), old_win_prot, &dummy);
        return true;
    }
    return false;
}

void capture_jvmti_table_locked(jvmtiEnv* env) {
    if (env == nullptr || env->functions == nullptr || jvmti_table_snap.ready) return;
    JvmtiFnTablePtr tbl = env->functions;
    jvmti_table_snap.env = env;
    jvmti_table_snap.table_ptr = tbl;
    jvmti_table_snap.fn_retransform = reinterpret_cast<void*>(tbl->RetransformClasses);
    jvmti_table_snap.fn_redefine = reinterpret_cast<void*>(tbl->RedefineClasses);
    jvmti_table_snap.fn_set_callbacks = reinterpret_cast<void*>(tbl->SetEventCallbacks);
    jvmti_table_snap.fn_set_notif = reinterpret_cast<void*>(tbl->SetEventNotificationMode);
    jvmti_table_snap.fn_follow_refs = reinterpret_cast<void*>(tbl->FollowReferences);
    jvmti_table_snap.fn_get_loaded = reinterpret_cast<void*>(tbl->GetLoadedClasses);
    jvmti_table_snap.fn_set_tag = reinterpret_cast<void*>(tbl->SetTag);
    jvmti_table_snap.fn_get_tag = reinterpret_cast<void*>(tbl->GetTag);
    jvmti_table_snap.fn_add_caps = reinterpret_cast<void*>(tbl->AddCapabilities);
    jvmti_table_snap.fn_relinquish_caps = reinterpret_cast<void*>(tbl->RelinquishCapabilities);
    jvmti_table_snap.fn_dispose = reinterpret_cast<void*>(tbl->DisposeEnvironment);
    jvmti_table_snap.fn_get_jni_tbl = reinterpret_cast<void*>(tbl->GetJNIFunctionTable);
    jvmti_table_snap.fn_set_jni_tbl = reinterpret_cast<void*>(tbl->SetJNIFunctionTable);
    jvmti_table_snap.fn_get_stack_trace = reinterpret_cast<void*>(tbl->GetStackTrace);
    if (is_readable_ptr(reinterpret_cast<std::uintptr_t>(&tbl->SetHeapSamplingInterval), sizeof(void*))
            && reinterpret_cast<void*>(tbl->SetHeapSamplingInterval) != nullptr) {
        jvmti_table_snap.fn_set_heap_sampling = reinterpret_cast<void*>(tbl->SetHeapSamplingInterval);
    }
    jvmti_table_snap.ready = true;
}

bool heal_jvmti_table_locked() {
    if (!jvmti_table_snap.ready || jvmti_table_snap.env == nullptr || jvmti_table_snap.table_ptr == nullptr) {
        return true;
    }
    bool ok = true;
    if (jvmti_table_snap.env->functions != jvmti_table_snap.table_ptr) {
        if (write_protected_ptr_slot(
                const_cast<void*>(reinterpret_cast<const void*>(&jvmti_table_snap.env->functions)),
                jvmti_table_snap.table_ptr)) {
            ++metrics.jvmti_table_healed_count;
            atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
        } else {
            ok = false;
        }
    }
    auto* mut_tbl = const_cast<std::remove_const_t<std::remove_pointer_t<JvmtiFnTablePtr>>*>(
            jvmti_table_snap.table_ptr);
    auto check_slot = [&](auto& member_slot, void* expected) {
        if (expected == nullptr) return;
        if (reinterpret_cast<void*>(member_slot) != expected) {
            if (write_protected_ptr_slot(&member_slot, expected)) {
                ++metrics.jvmti_table_healed_count;
                atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
            } else {
                ok = false;
            }
        }
    };
    check_slot(mut_tbl->RetransformClasses, jvmti_table_snap.fn_retransform);
    check_slot(mut_tbl->RedefineClasses, jvmti_table_snap.fn_redefine);
    check_slot(mut_tbl->SetEventCallbacks, jvmti_table_snap.fn_set_callbacks);
    check_slot(mut_tbl->SetEventNotificationMode, jvmti_table_snap.fn_set_notif);
    check_slot(mut_tbl->FollowReferences, jvmti_table_snap.fn_follow_refs);
    check_slot(mut_tbl->GetLoadedClasses, jvmti_table_snap.fn_get_loaded);
    check_slot(mut_tbl->SetTag, jvmti_table_snap.fn_set_tag);
    check_slot(mut_tbl->GetTag, jvmti_table_snap.fn_get_tag);
    check_slot(mut_tbl->AddCapabilities, jvmti_table_snap.fn_add_caps);
    check_slot(mut_tbl->RelinquishCapabilities, jvmti_table_snap.fn_relinquish_caps);
    check_slot(mut_tbl->DisposeEnvironment, jvmti_table_snap.fn_dispose);
    check_slot(mut_tbl->GetJNIFunctionTable, jvmti_table_snap.fn_get_jni_tbl);
    check_slot(mut_tbl->SetJNIFunctionTable, jvmti_table_snap.fn_set_jni_tbl);
    check_slot(mut_tbl->GetStackTrace, jvmti_table_snap.fn_get_stack_trace);
    if (jvmti_table_snap.fn_set_heap_sampling != nullptr
            && is_readable_ptr(reinterpret_cast<std::uintptr_t>(&mut_tbl->SetHeapSamplingInterval), sizeof(void*))) {
        check_slot(mut_tbl->SetHeapSamplingInterval, jvmti_table_snap.fn_set_heap_sampling);
    }
    return ok && jvmti_table_snap.env->functions == jvmti_table_snap.table_ptr;
}

bool query_guarded_region(void* addr, std::size_t size, void** alloc_base_out) {
    if (addr == nullptr || size == 0 || size > 4096) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(addr, &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
    if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) return false;
    const auto start = reinterpret_cast<std::uintptr_t>(addr);
    const auto region_end = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    if (start > region_end || size > (region_end - start)) return false;
    if (alloc_base_out != nullptr) *alloc_base_out = mbi.AllocationBase;
    return true;
}

bool write_guarded_bytes(void* addr, const void* data, std::size_t size) {
    if (addr == nullptr || data == nullptr || size == 0) return false;
    ScopedSelfProtect auth;
    PVOID prot_base = addr;
    SIZE_T prot_sz = size;
    if (direct_syscall::ready()) {
        ULONG old_prot = 0;
        if (direct_syscall::nt_protect_virtual_memory(
                GetCurrentProcess(), &prot_base, &prot_sz, PAGE_EXECUTE_READWRITE, &old_prot) >= 0) {
            std::memcpy(addr, data, size);
            FlushInstructionCache(GetCurrentProcess(), addr, size);
            prot_base = addr;
            prot_sz = size;
            ULONG dummy = 0;
            direct_syscall::nt_protect_virtual_memory(
                    GetCurrentProcess(), &prot_base, &prot_sz, old_prot, &dummy);
            return true;
        }
    }
    DWORD old_win_prot = 0;
    if (VirtualProtect(addr, size, PAGE_EXECUTE_READWRITE, &old_win_prot) != FALSE) {
        std::memcpy(addr, data, size);
        FlushInstructionCache(GetCurrentProcess(), addr, size);
        DWORD dummy = 0;
        VirtualProtect(addr, size, old_win_prot, &dummy);
        return true;
    }
    return false;
}

void verify_guarded_regions() {
    std::lock_guard<std::mutex> region_lock(guarded_regions_mutex);
    for (auto& region : guarded_regions) {
        void* alloc_base = nullptr;
        if (!query_guarded_region(region.address, region.expected.size(), &alloc_base)
                || alloc_base != region.allocation_base) {
            continue;
        }
        if (std::memcmp(region.address, region.expected.data(), region.expected.size()) != 0) {
            if (write_guarded_bytes(region.address, region.expected.data(), region.expected.size())) {
                ++region.restore_count;
                atomic_guarded_region_heals.fetch_add(1, std::memory_order_relaxed);
                atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }
}

struct ScopedSuspendCurrentThreadDr {
    CONTEXT saved{};
    bool had_active_dr{false};
    bool suspended{false};

    ScopedSuspendCurrentThreadDr() {
        saved.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        HANDLE self = GetCurrentThread();
        ScopedSelfProtect auth;
        const bool got = direct_syscall::ready()
                ? (direct_syscall::nt_get_context_thread(self, &saved) >= 0)
                : (GetThreadContext(self, &saved) != FALSE);
        if (!got) {
            had_active_dr = true;
            return;
        }
        if ((saved.Dr7 & 0xFFULL) == 0ULL) {
            return;
        }
        had_active_dr = true;
        CONTEXT cleared = saved;
        cleared.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        cleared.Dr7 &= ~0xFFULL;
        suspended = direct_syscall::ready()
                ? (direct_syscall::nt_set_context_thread(self, &cleared) >= 0)
                : (SetThreadContext(self, &cleared) != FALSE);
    }

    bool safe_for_veh_mutation() const {
        return !had_active_dr || suspended;
    }

    ~ScopedSuspendCurrentThreadDr() {
        if (!suspended) return;
        saved.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        HANDLE self = GetCurrentThread();
        ScopedSelfProtect auth;
        if (direct_syscall::ready()) {
            direct_syscall::nt_set_context_thread(self, &saved);
        } else {
            SetThreadContext(self, &saved);
        }
    }

    ScopedSuspendCurrentThreadDr(const ScopedSuspendCurrentThreadDr&) = delete;
    ScopedSuspendCurrentThreadDr& operator=(const ScopedSuspendCurrentThreadDr&) = delete;
};

void audit_locked() {
    if (metrics.text_baseline_ready) {
        bool regions_ok = false;
        std::uint64_t current_hash = hash_code_extents(code_extents, &regions_ok);
        bool match = regions_ok && current_hash == metrics.text_hash;
        if (!match) {
            ++metrics.text_tamper_count;
            if (heal_ntdll_stubs.load(std::memory_order_acquire) && text_backup_buf != nullptr) {
                heal_code_extents_locked();
                current_hash = hash_code_extents(code_extents, &regions_ok);
                match = regions_ok && current_hash == metrics.text_hash;
            }
        }
        metrics.text_intact = match;
    }
    heal_jvmti_table_locked();
    verify_ntdll_stubs_locked();
    verify_win32_thread_stubs_locked();
    verify_java_iat_guards_locked();
    scan_private_syscall_clones_locked(false);
    verify_guarded_regions();
    static std::atomic<std::uint32_t> veh_rotate_div{0};
    if (veh_handle != nullptr && metrics.veh_armed
            && !guard_shutting_down.load(std::memory_order_acquire)
            && (veh_rotate_div.fetch_add(1, std::memory_order_relaxed) & 0x0FU) == 0U) {
        ScopedSuspendCurrentThreadDr dr_guard;
        if (dr_guard.safe_for_veh_mutation()) {
            PVOID fresh_veh = AddVectoredExceptionHandler(1, portal_veh_handler);
            if (fresh_veh != nullptr) {
                PVOID old_veh = veh_handle;
                veh_handle = fresh_veh;
                atomic_veh_reasserts.fetch_add(1U, std::memory_order_relaxed);
                if (old_veh != nullptr) {
                    RemoveVectoredExceptionHandler(old_veh);
                }
            }
        }
    }
}

std::atomic<std::uintptr_t> arm_epoch{1};

DWORD arm_tls_slot() {
    static std::atomic<DWORD> slot{TLS_OUT_OF_INDEXES};
    DWORD cur = slot.load(std::memory_order_acquire);
    if (cur != TLS_OUT_OF_INDEXES) return cur;
    DWORD allocated = TlsAlloc();
    if (allocated == TLS_OUT_OF_INDEXES) return TLS_OUT_OF_INDEXES;
    DWORD expected = TLS_OUT_OF_INDEXES;
    if (!slot.compare_exchange_strong(expected, allocated, std::memory_order_acq_rel)) {
        TlsFree(allocated);
        return expected;
    }
    return allocated;
}

DWORD WINAPI watchdog_proc(LPVOID stop_param) {
    watchdog_tid.store(GetCurrentThreadId(), std::memory_order_release);
    last_watchdog_alive_ms.store(GetTickCount64(), std::memory_order_release);
    arm_current_thread();
    HANDLE stop_event = reinterpret_cast<HANDLE>(stop_param);
    DWORD tick = 0;
    while (stop_event != nullptr
            && WaitForSingleObject(stop_event, 500) == WAIT_TIMEOUT) {
        ++tick;
        last_watchdog_alive_ms.store(GetTickCount64(), std::memory_order_release);
        atomic_watchdog_ticks.fetch_add(1, std::memory_order_relaxed);
        BackgroundAuditCallback cb = nullptr;
        bool expired_tactical = false;
        {
            std::lock_guard<std::mutex> lock(guard_mutex);
            audit_locked();
            const auto exp = tactical_expiry_ms.load(std::memory_order_acquire);
            if (tactical_mode.load(std::memory_order_acquire) != 0 && exp != 0
                    && GetTickCount64() >= exp) {
                tactical_mode.store(0, std::memory_order_release);
                tactical_addr.store(0, std::memory_order_release);
                tactical_expected.store(0, std::memory_order_release);
                tactical_expiry_ms.store(0, std::memory_order_release);
                arm_epoch.fetch_add(1, std::memory_order_release);
                expired_tactical = true;
            }
            cb = registered_bg_cb;
        }
        if (expired_tactical || pending_rearm_all_threads.exchange(false, std::memory_order_acq_rel)) {
            arm_all_process_threads();
        }
        if (cb != nullptr) {
            cb();
        }
        suspend_repeat_rogue_strikers();
        if ((tick & 1U) == 0U) {
            audit_self_archive_now();
        }
        if ((tick & 7U) == 0U) {
            scan_and_install_file_process_iat_guards();
        }
        audit_gl_overlay();
        if ((tick & 3U) == 0) {
            // Periodically advance epoch so active threads refresh DR0-DR3 if stripped.
            arm_epoch.fetch_add(1, std::memory_order_release);
        }
        arm_current_thread();
        last_watchdog_alive_ms.store(GetTickCount64(), std::memory_order_release);
    }
    return 0;
}

VOID CALLBACK tp_heartbeat_callback(PTP_CALLBACK_INSTANCE, PVOID, PTP_TIMER) {
    atomic_tp_heartbeat_ticks.fetch_add(1ULL, std::memory_order_relaxed);
    if (guard_shutting_down.load(std::memory_order_acquire)
            || !guard_active.load(std::memory_order_acquire)) {
        return;
    }
    const ULONGLONG now = GetTickCount64();
    const ULONGLONG last = last_watchdog_alive_ms.load(std::memory_order_acquire);
    if (last != 0 && (now - last) > 4500ULL) {
        bool need_audit = false;
        {
            std::lock_guard<std::mutex> lock(guard_mutex);
            if (!guard_shutting_down.load(std::memory_order_acquire)
                    && guard_active.load(std::memory_order_acquire)
                    && watchdog_thread != nullptr
                    && (GetTickCount64() - last_watchdog_alive_ms.load(std::memory_order_acquire)) > 4500ULL) {
                need_audit = true;
                if (WaitForSingleObject(watchdog_thread, 0) == WAIT_OBJECT_0) {
                    CloseHandle(watchdog_thread);
                    DWORD respawned_tid = 0;
                    watchdog_thread = CreateThread(nullptr, 0, watchdog_proc,
                            watchdog_stop_event, 0, &respawned_tid);
                    if (respawned_tid != 0) {
                        watchdog_tid.store(respawned_tid, std::memory_order_release);
                    }
                    last_watchdog_alive_ms.store(GetTickCount64(), std::memory_order_release);
                    metrics.watchdog_active = (watchdog_thread != nullptr);
                } else {
                    for (int r = 0; r < 16; ++r) {
                        ULONG prev_suspend = 0;
                        const LONG st = direct_syscall::nt_resume_thread(watchdog_thread, &prev_suspend);
                        if (st < 0 || prev_suspend <= 1U) {
                            break;
                        }
                    }
                }
            }
        }
        if (need_audit) {
            audit_win_guard();
        }
    }
}

bool has_cmdline_prop_override(const char* key, bool wanted_value) {
    if (key == nullptr || key[0] == '\0') return false;
    const wchar_t* cmd = GetCommandLineW();
    if (cmd == nullptr || cmd[0] == L'\0') return false;
    std::wstring needle = L"-D";
    for (const char* p = key; *p != '\0'; ++p) {
        needle.push_back(static_cast<wchar_t>(*p));
    }
    needle += (wanted_value ? L"=true" : L"=false");
    const std::size_t nlen = needle.size();
    for (const wchar_t* cur = cmd; *cur != L'\0'; ++cur) {
        if (_wcsnicmp(cur, needle.c_str(), nlen) == 0) {
            const bool left_ok = (cur == cmd) || cur[-1] == L' ' || cur[-1] == L'\t' || cur[-1] == L'"';
            const wchar_t next = cur[nlen];
            const bool right_ok = next == L'\0' || next == L' ' || next == L'\t' || next == L'"';
            if (left_ok && right_ok) {
                return true;
            }
        }
    }
    return false;
}

bool read_bool_prop(jvmtiEnv* runtime_env, const char* key, bool default_value) {
    if (runtime_env == nullptr) return default_value;
    char* val = nullptr;
    if (runtime_env->GetSystemProperty(key, &val) != JVMTI_ERROR_NONE || val == nullptr) {
        return default_value;
    }
    const bool result = default_value ? (std::strcmp(val, "false") != 0) : (std::strcmp(val, "true") == 0);
    runtime_env->Deallocate(reinterpret_cast<unsigned char*>(val));
    if (result != default_value && !has_cmdline_prop_override(key, result)) {
        return default_value;
    }
    return result;
}

}  // namespace

namespace internal {

bool read_bool_prop(jvmtiEnv* runtime_env, const char* key, bool default_value) {
    return noc::platform::read_bool_prop(runtime_env, key, default_value);
}

bool is_self_tid_authorized(DWORD tid) {
    return noc::platform::is_self_tid_authorized(tid);
}

bool is_protected_tid(DWORD tid) {
    return noc::platform::is_protected_tid(tid);
}

bool is_exec_protect(DWORD protect) {
    return noc::platform::is_exec_protect(protect);
}

bool is_readable_ptr(std::uintptr_t address, std::size_t size) {
    return noc::platform::is_readable_ptr(address, size);
}

bool is_writable_ptr(std::uintptr_t address, std::size_t size) {
    return noc::platform::is_writable_ptr(address, size);
}

bool is_foreign_or_anon_exec(std::uintptr_t ip) {
    return noc::platform::is_foreign_or_anon_exec(ip);
}

std::uintptr_t find_foreign_caller_on_stack(std::uintptr_t rsp) {
    return noc::platform::find_foreign_caller_on_stack(rsp);
}

std::uintptr_t unwind_find_foreign_caller(const CONTEXT* start_ctx, int max_frames, bool check_frame0) {
    return noc::platform::unwind_find_foreign_caller(start_ctx, max_frames, check_frame0);
}

bool is_anon_private_exec(std::uintptr_t ip) {
    return noc::platform::is_anon_private_exec(ip);
}

bool is_kernel_or_base_ip(std::uintptr_t ip) {
    return noc::platform::is_kernel_or_base_ip(ip);
}

void effective_dr3_slot(std::uintptr_t* out_addr, DWORD64* out_rw_len_bits, std::uint8_t* out_mode) {
    noc::platform::effective_dr3_slot(out_addr, out_rw_len_bits, out_mode);
}

void snap_back_watched_word(std::uintptr_t addr, std::uint64_t expected_val, std::uint8_t width,
        std::atomic<std::uint64_t>* hit_counter) {
    noc::platform::snap_back_watched_word(addr, expected_val, width, hit_counter);
}

bool overlaps_core(std::uintptr_t addr, std::size_t span) {
    return noc::platform::overlaps_core(addr, span);
}

bool overlaps_jvm_ro(std::uintptr_t addr, std::size_t span) {
    return noc::platform::overlaps_jvm_ro(addr, span);
}

bool overlaps_metaspace_ro(std::uintptr_t addr, std::size_t span) {
    return noc::platform::overlaps_metaspace_ro(addr, span);
}

}  // namespace internal

ScopedSelfProtect::ScopedSelfProtect() {
    const DWORD tid = GetCurrentThreadId();
    for (auto& slot : authorized_self_tids) {
        DWORD expected = 0;
        if (slot.compare_exchange_strong(expected, tid, std::memory_order_acq_rel)) {
            return;
        }
    }
}

ScopedSelfProtect::~ScopedSelfProtect() {
    const DWORD tid = GetCurrentThreadId();
    for (auto& slot : authorized_self_tids) {
        DWORD expected = tid;
        if (slot.compare_exchange_strong(expected, 0, std::memory_order_acq_rel)) {
            return;
        }
    }
}

void set_win_guard_deferred(bool deferred) {
    deferred_win_guard_override.store(deferred, std::memory_order_release);
}

void init_win_guard(jvmtiEnv* runtime_env, void* anchor_fn, std::uintptr_t jvm_base,
        std::uint32_t jvm_size, BackgroundAuditCallback bg_audit_cb) {
    bool need_initial_arm = false;
    bool run_file_iat_scan = false;
    {
        std::lock_guard<std::mutex> lock(guard_mutex);
        saved_runtime_env = runtime_env;
        registered_bg_cb = bg_audit_cb;
        capture_jvmti_table_locked(runtime_env);
    if (!metrics.text_baseline_ready && anchor_fn != nullptr) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(anchor_fn, &mbi, sizeof(mbi)) != 0 && mbi.AllocationBase != nullptr) {
            const auto alloc_base = reinterpret_cast<std::uintptr_t>(mbi.AllocationBase);
            auto cursor = alloc_base;
            std::uintptr_t max_end = alloc_base;
            std::uint64_t total_exec = 0;
            code_extents.clear();
            while (VirtualQuery(reinterpret_cast<LPCVOID>(cursor), &mbi, sizeof(mbi)) != 0
                    && mbi.AllocationBase == reinterpret_cast<PVOID>(alloc_base)) {
                const auto reg_base = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
                const auto reg_end = reg_base + mbi.RegionSize;
                if (reg_end > max_end) max_end = reg_end;
                if (mbi.State == MEM_COMMIT && is_exec_protect(mbi.Protect)) {
                    code_extents.push_back({reg_base, reg_end});
                    total_exec += mbi.RegionSize;
                }
                if (reg_end <= cursor) break;
                cursor = reg_end;
            }
            bool ok = false;
            metrics.core_base = alloc_base;
            metrics.core_size = max_end - alloc_base;
            metrics.text_bytes = total_exec;
            metrics.text_hash = hash_code_extents(code_extents, &ok);
            metrics.text_intact = ok;
            metrics.text_baseline_ready = ok && !code_extents.empty();
            if (metrics.text_baseline_ready && text_backup_buf == nullptr && total_exec > 0
                    && total_exec <= (32ULL * 1024 * 1024)) {
                auto* copy = static_cast<unsigned char*>(VirtualAlloc(
                        nullptr, static_cast<SIZE_T>(total_exec), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
                if (copy != nullptr) {
                    std::size_t off = 0;
                    for (const auto& ext : code_extents) {
                        const std::size_t len = ext.end - ext.base;
                        if (is_readable_ptr(ext.base, len) && off + len <= total_exec) {
                            std::memcpy(copy + off, reinterpret_cast<const void*>(ext.base), len);
                            off += len;
                        }
                    }
                    if (off == total_exec) {
                        DWORD dummy = 0;
                        VirtualProtect(copy, static_cast<SIZE_T>(total_exec), PAGE_READONLY, &dummy);
                        text_backup_buf = copy;
                        text_backup_bytes = static_cast<std::size_t>(total_exec);
                    } else {
                        VirtualFree(copy, 0, MEM_RELEASE);
                    }
                }
            }
            core_range_base.store(alloc_base, std::memory_order_release);
            core_range_end.store(max_end, std::memory_order_release);
        }
    }

    collect_jvm_readonly_sections(jvm_base, jvm_size);

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!has_ntdll_baselines() && ntdll != nullptr) {
        snapshot_ntdll_stubs(ntdll);
    }
    metrics.direct_syscalls_ready = direct_syscall::init();
    scan_direct_env_block_locked();
    heal_ntdll_stubs.store(read_bool_prop(runtime_env, "noc.healInlineHooks", true),
            std::memory_order_release);

    const bool extreme_enabled = read_bool_prop(runtime_env, "noc.extremeNative", true);
    const bool deferred = deferred_win_guard_override.load(std::memory_order_acquire)
            || read_bool_prop(runtime_env, "noc.deferWinGuard", false);
    const bool anti_debug = read_bool_prop(runtime_env, "noc.antiDebug", false);
    const bool watchdog_enabled = read_bool_prop(runtime_env, "noc.watchdog", true);
    const bool guard_jvm_ro = read_bool_prop(runtime_env, "noc.guardJvmRo", true);
    const bool guard_dr2 = read_bool_prop(runtime_env, "noc.guardDr2", true);
    if (!guard_jvm_ro) {
        jvm_ro_ranges.clear();
    }
    if (extreme_enabled && !deferred && ntdll != nullptr) {
        register_ldr_dll_notification(ntdll);
    }
    if (extreme_enabled && !deferred) {
        install_java_iat_guards_locked();
        install_loadlib_iat_guards_locked();
        run_file_iat_scan = true;
        cache_loadlib_routines_locked();
        scan_private_syscall_clones_locked(true);
    }
    guard_native_load_enabled.store(
            read_bool_prop(runtime_env, "noc.guardNativeLoad", true), std::memory_order_release);
    if (extreme_enabled && !deferred && !metrics.veh_armed) {
        if (ntdll != nullptr) {
            dr0_protect_addr.store(reinterpret_cast<std::uintptr_t>(
                    GetProcAddress(ntdll, "NtProtectVirtualMemory")), std::memory_order_release);
            dr1_write_addr.store(reinterpret_cast<std::uintptr_t>(
                    GetProcAddress(ntdll, "NtWriteVirtualMemory")), std::memory_order_release);
            if (guard_dr2) {
                dr2_setctx_addr.store(reinterpret_cast<std::uintptr_t>(
                        GetProcAddress(ntdll, "NtSetContextThread")), std::memory_order_release);
            }
            if (anti_debug) {
                dr3_is_antidebug.store(true, std::memory_order_release);
                dr3_antidebug_addr.store(reinterpret_cast<std::uintptr_t>(
                        GetProcAddress(ntdll, "DbgUiRemoteBreakin")), std::memory_order_release);
            } else {
                dr3_is_antidebug.store(false, std::memory_order_release);
                dr3_antidebug_addr.store(reinterpret_cast<std::uintptr_t>(
                        GetProcAddress(ntdll, "NtTerminateThread")), std::memory_order_release);
            }
        }
        if (veh_handle == nullptr) {
            veh_handle = AddVectoredExceptionHandler(1, portal_veh_handler);
        }
        if (vch_handle == nullptr) {
            vch_handle = AddVectoredContinueHandler(1, portal_vch_handler);
        }
        if (veh_handle != nullptr) {
            record_protected_tid(GetCurrentThreadId());
            guard_shutting_down.store(false, std::memory_order_release);
            guard_active.store(true, std::memory_order_release);
            need_initial_arm = true;
            metrics.veh_armed = true;
            metrics.vch_armed = (vch_handle != nullptr);
        }
    }

    if (extreme_enabled && !deferred && metrics.direct_syscalls_ready) {
        install_detour_guards_locked(ntdll,
                read_bool_prop(runtime_env, "noc.guardTerminateProcess", true),
                read_bool_prop(runtime_env, "noc.guardThreadDetours", true),
                read_bool_prop(runtime_env, "noc.guardInjectionDetours", true));
    }
    if (extreme_enabled && !deferred && watchdog_enabled && watchdog_thread == nullptr) {
        watchdog_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (watchdog_stop_event != nullptr) {
            last_watchdog_alive_ms.store(GetTickCount64(), std::memory_order_release);
            DWORD created_tid = 0;
            watchdog_thread = CreateThread(nullptr, 0, watchdog_proc, watchdog_stop_event, 0, &created_tid);
            if (created_tid != 0) {
                watchdog_tid.store(created_tid, std::memory_order_release);
            }
            metrics.watchdog_active = (watchdog_thread != nullptr);
            if (tp_heartbeat_timer == nullptr) {
                tp_heartbeat_timer = CreateThreadpoolTimer(tp_heartbeat_callback, nullptr, nullptr);
                if (tp_heartbeat_timer != nullptr) {
                    FILETIME due{};
                    const LONGLONG rel_100ns = -3000LL * 10000LL;
                    due.dwLowDateTime = static_cast<DWORD>(static_cast<ULONGLONG>(rel_100ns));
                    due.dwHighDateTime = static_cast<DWORD>(static_cast<ULONGLONG>(rel_100ns) >> 32);
                    SetThreadpoolTimer(tp_heartbeat_timer, &due, 3000, 500);
                    metrics.tp_heartbeat_active = true;
                }
            }
        }
    }
    }
    if (run_file_iat_scan) {
        scan_and_install_file_process_iat_guards();
    }
    if (need_initial_arm) {
        arm_all_process_threads();
    }
}

void audit_win_guard() {
    bool promote_deferred = false;
    {
        std::lock_guard<std::mutex> lock(guard_mutex);
        audit_locked();
        if (saved_runtime_env != nullptr && !metrics.veh_armed
                && read_bool_prop(saved_runtime_env, "noc.extremeNative", true)
                && !deferred_win_guard_override.load(std::memory_order_acquire)
                && !read_bool_prop(saved_runtime_env, "noc.deferWinGuard", false)) {
            promote_deferred = true;
        }
    }
    if (promote_deferred) {
        init_win_guard(saved_runtime_env, nullptr, 0, 0, registered_bg_cb);
    }
    audit_gl_overlay();
    arm_current_thread();
}

void arm_current_thread() {
    if (!guard_active.load(std::memory_order_acquire) || guard_shutting_down.load(std::memory_order_acquire)) return;
    const DWORD slot = arm_tls_slot();
    const std::uintptr_t epoch = arm_epoch.load(std::memory_order_acquire);
    if (slot != TLS_OUT_OF_INDEXES
            && reinterpret_cast<std::uintptr_t>(TlsGetValue(slot)) == epoch) {
        return;
    }
    ScopedSelfProtect auth;
    if (apply_debug_registers(GetCurrentThread()) && slot != TLS_OUT_OF_INDEXES) {
        TlsSetValue(slot, reinterpret_cast<LPVOID>(epoch));
    }
}

void register_protected_thread() {
    record_protected_tid(GetCurrentThreadId());
    arm_current_thread();
}

bool is_protected_thread_id(std::uint32_t tid) {
    return is_protected_tid(static_cast<DWORD>(tid));
}

void shutdown_win_guard() {
    {
        std::lock_guard<std::mutex> region_lock(guarded_regions_mutex);
        guarded_regions.clear();
        atomic_guarded_region_count.store(0, std::memory_order_release);
    }
    for (auto& slot : protected_tids) {
        slot.store(0, std::memory_order_release);
    }
    HANDLE thread_to_join = nullptr;
    HANDLE event_to_close = nullptr;
    PTP_TIMER timer_to_close = nullptr;
    {
        std::lock_guard<std::mutex> lock(guard_mutex);
        guard_shutting_down.store(true, std::memory_order_release);
        timer_to_close = tp_heartbeat_timer;
        tp_heartbeat_timer = nullptr;
        metrics.tp_heartbeat_active = false;
        for (auto& pg : page_guard_slots) {
            const auto pb = pg.page_base.exchange(0, std::memory_order_acq_rel);
            pg.watch_addr.store(0, std::memory_order_release);
            if (pb != 0) {
                DWORD restore_prot = pg.orig_protect.load(std::memory_order_acquire);
                if (restore_prot == 0) restore_prot = PAGE_READWRITE;
                PVOID prot_base = reinterpret_cast<PVOID>(pb);
                SIZE_T prot_sz = 0x1000;
                ULONG old_prot = 0;
                direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz,
                        restore_prot, &old_prot);
            }
        }
        atomic_page_guard_slots_active.store(0, std::memory_order_release);
        dr0_protect_addr.store(0, std::memory_order_release);
        dr1_write_addr.store(0, std::memory_order_release);
        dr2_setctx_addr.store(0, std::memory_order_release);
        dr3_antidebug_addr.store(0, std::memory_order_release);
        dr3_is_antidebug.store(false, std::memory_order_release);
        tactical_mode.store(0, std::memory_order_release);
        tactical_addr.store(0, std::memory_order_release);
        tactical_expected.store(0, std::memory_order_release);
        tactical_expiry_ms.store(0, std::memory_order_release);
        holder_watch_active.store(false, std::memory_order_release);
        holder_needs_rearm.store(false, std::memory_order_release);
        holder_addr.store(0, std::memory_order_release);
        holder_expected.store(0, std::memory_order_release);
        gc_in_progress.store(false, std::memory_order_release);
        if (watchdog_stop_event != nullptr) {
            SetEvent(watchdog_stop_event);
        }
        thread_to_join = watchdog_thread;
        event_to_close = watchdog_stop_event;
        watchdog_thread = nullptr;
        watchdog_stop_event = nullptr;
        watchdog_tid.store(0, std::memory_order_release);
        metrics.watchdog_active = false;
        metrics.veh_armed = false;
    }
    if (timer_to_close != nullptr) {
        SetThreadpoolTimer(timer_to_close, nullptr, 0, 0);
        WaitForThreadpoolTimerCallbacks(timer_to_close, TRUE);
        CloseThreadpoolTimer(timer_to_close);
        timer_to_close = nullptr;
    }
    bool thread_exited = true;
    if (thread_to_join != nullptr) {
        thread_exited = (WaitForSingleObject(thread_to_join, 2000) == WAIT_OBJECT_0);
        if (thread_exited) {
            CloseHandle(thread_to_join);
            thread_to_join = nullptr;
        }
    }
    if (event_to_close != nullptr && thread_exited) {
        CloseHandle(event_to_close);
        event_to_close = nullptr;
    }
    arm_all_process_threads();
    std::lock_guard<std::mutex> lock(guard_mutex);
    guard_active.store(false, std::memory_order_release);
    if (!thread_exited) {
        if (watchdog_thread == nullptr) watchdog_thread = thread_to_join;
        if (watchdog_stop_event == nullptr) watchdog_stop_event = event_to_close;
    }
    if (vch_handle != nullptr) {
        RemoveVectoredContinueHandler(vch_handle);
        vch_handle = nullptr;
    }
    metrics.vch_armed = false;
    if (veh_handle != nullptr) {
        RemoveVectoredExceptionHandler(veh_handle);
        veh_handle = nullptr;
    }
    restore_detour_guards_locked();
    restore_java_iat_guards_locked();
    reset_loadlib_iat_installed();
    unregister_ldr_dll_notification();
    audit_self_archive_now(true);
    {
        std::lock_guard<std::mutex> sa_lock(internal::self_archive_mutex);
        if (internal::self_archive_handle != INVALID_HANDLE_VALUE) {
            SetHandleInformation(internal::self_archive_handle, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
            CloseHandle(internal::self_archive_handle);
            internal::self_archive_handle = INVALID_HANDLE_VALUE;
        }
        internal::atomic_self_archive_locked.store(false, std::memory_order_release);
    }
}

bool arm_tactical_watchpoint(std::uintptr_t address, std::uint64_t expected_value,
        std::uint8_t width_bytes, std::uint8_t mode, std::uint32_t ttl_ms) {
    if (!guard_active.load(std::memory_order_acquire)) return false;
    {
        std::lock_guard<std::mutex> lock(guard_mutex);
        if (mode == 0 || address < 0x10000) {
            tactical_mode.store(0, std::memory_order_release);
            tactical_addr.store(0, std::memory_order_release);
            tactical_expected.store(0, std::memory_order_release);
            tactical_expiry_ms.store(0, std::memory_order_release);
        } else {
            if (mode == 1) {
                const std::size_t w = (width_bytes == 8) ? 8 : 4;
                if (!is_writable_ptr(address, w)) return false;
                if (w == 8) {
                    std::memcpy(reinterpret_cast<void*>(address), &expected_value, sizeof(expected_value));
                } else {
                    const auto v32 = static_cast<std::uint32_t>(expected_value);
                    std::memcpy(reinterpret_cast<void*>(address), &v32, sizeof(v32));
                }
                tactical_width.store(static_cast<std::uint8_t>(w), std::memory_order_release);
            } else if (mode == 2) {
                if (!is_readable_ptr(address, 1)) return false;
                tactical_width.store(1, std::memory_order_release);
            } else {
                return false;
            }
            tactical_expected.store(expected_value, std::memory_order_release);
            tactical_addr.store(address, std::memory_order_release);
            tactical_expiry_ms.store(ttl_ms > 0 ? (GetTickCount64() + ttl_ms) : 0ULL,
                    std::memory_order_release);
            tactical_mode.store(mode, std::memory_order_release);
        }
        arm_epoch.fetch_add(1, std::memory_order_release);
    }
    arm_all_process_threads();
    return true;
}

void set_gc_in_progress(bool active) {
    if (active) {
        gc_in_progress.store(true, std::memory_order_release);
        atomic_gc_epoch.fetch_add(1, std::memory_order_release);
    } else {
        atomic_gc_epoch.fetch_add(1, std::memory_order_release);
        if (holder_watch_active.load(std::memory_order_acquire)) {
            holder_needs_rearm.store(true, std::memory_order_release);
        }
        gc_in_progress.store(false, std::memory_order_release);
    }
}

bool is_gc_in_progress() {
    return gc_in_progress.load(std::memory_order_acquire);
}

std::uint64_t get_gc_epoch() {
    return atomic_gc_epoch.load(std::memory_order_acquire);
}

bool arm_holder_watchpoint(std::uintptr_t address, std::uint64_t expected_value, std::uint8_t width_bytes,
        std::uint64_t expected_gc_epoch) {
    if (!guard_active.load(std::memory_order_acquire) || address < 0x10000) return false;
    const std::size_t w = (width_bytes == 8) ? 8 : 4;
    if (!is_writable_ptr(address, w)) return false;
    {
        std::lock_guard<std::mutex> lock(guard_mutex);
        if (gc_in_progress.load(std::memory_order_acquire)) return false;
        if (expected_gc_epoch != 0
                && atomic_gc_epoch.load(std::memory_order_acquire) != expected_gc_epoch) {
            return false;
        }
        if (w == 8) {
            std::uint64_t cur = 0;
            std::memcpy(&cur, reinterpret_cast<const void*>(address), sizeof(cur));
            if (cur != expected_value) {
                std::memcpy(reinterpret_cast<void*>(address), &expected_value, sizeof(expected_value));
            }
        } else {
            const auto v32 = static_cast<std::uint32_t>(expected_value);
            std::uint32_t cur = 0;
            std::memcpy(&cur, reinterpret_cast<const void*>(address), sizeof(cur));
            if (cur != v32) {
                std::memcpy(reinterpret_cast<void*>(address), &v32, sizeof(v32));
            }
        }
        holder_width.store(static_cast<std::uint8_t>(w), std::memory_order_release);
        holder_expected.store(expected_value, std::memory_order_release);
        holder_addr.store(address, std::memory_order_release);
        holder_needs_rearm.store(false, std::memory_order_release);
        holder_watch_active.store(true, std::memory_order_release);
        arm_epoch.fetch_add(1, std::memory_order_release);
    }
    if (tactical_mode.load(std::memory_order_acquire) == 0 && !gc_in_progress.load(std::memory_order_acquire)) {
        arm_current_thread();
        pending_rearm_all_threads.store(true, std::memory_order_release);
    }
    return true;
}

void disarm_holder_watchpoint() {
    {
        std::lock_guard<std::mutex> lock(guard_mutex);
        holder_watch_active.store(false, std::memory_order_release);
        holder_needs_rearm.store(false, std::memory_order_release);
        holder_addr.store(0, std::memory_order_release);
        holder_expected.store(0, std::memory_order_release);
        arm_epoch.fetch_add(1, std::memory_order_release);
    }
    if (guard_active.load(std::memory_order_acquire)) {
        arm_all_process_threads();
    }
}

bool holder_watchpoint_needs_rearm() {
    return holder_watch_active.load(std::memory_order_acquire)
            && holder_needs_rearm.load(std::memory_order_acquire);
}

bool lock_metaspace_range(std::uintptr_t address, std::size_t size, bool lock) {
    if (!guard_active.load(std::memory_order_acquire) || address < 0x10000 || size == 0) return false;
    const std::uintptr_t page_base = address & ~0xFFFULL;
    const std::size_t clamped_size = std::min<std::size_t>(size, (page_base + 0x1000) - address);
    std::lock_guard<std::mutex> lock_guard(guard_mutex);
    if (!lock) {
        bool cleared = false;
        bool page_still_used = false;
        for (auto& slot : metaspace_slots) {
            if (slot.range_base.load(std::memory_order_acquire) == address) {
                slot.page_base.store(0, std::memory_order_release);
                slot.range_base.store(0, std::memory_order_release);
                slot.range_size.store(0, std::memory_order_release);
                slot.snap_len.store(0, std::memory_order_release);
                cleared = true;
            } else if (slot.page_base.load(std::memory_order_acquire) == page_base) {
                page_still_used = true;
            }
        }
        if (cleared && !page_still_used) {
            PVOID prot_base = reinterpret_cast<PVOID>(page_base);
            SIZE_T prot_sz = 0x1000;
            ULONG old_prot = 0;
            direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz,
                    PAGE_READWRITE, &old_prot);
        }
        return cleared;
    }

    if (!is_readable_ptr(address, clamped_size)) return false;
    MetaspaceLockSlot* target_slot = nullptr;
    for (auto& slot : metaspace_slots) {
        const auto rb = slot.range_base.load(std::memory_order_acquire);
        if (rb == address) {
            target_slot = &slot;
            break;
        }
        if (rb == 0 && target_slot == nullptr) {
            target_slot = &slot;
        }
    }
    if (target_slot == nullptr) return false;
    const std::size_t snap_len = std::min<std::size_t>(clamped_size, target_slot->snapshot.size());
    std::memcpy(target_slot->snapshot.data(), reinterpret_cast<const void*>(address), snap_len);
    target_slot->snap_len.store(snap_len, std::memory_order_release);
    target_slot->range_size.store(clamped_size, std::memory_order_release);
    target_slot->range_base.store(address, std::memory_order_release);
    target_slot->page_base.store(page_base, std::memory_order_release);

    PVOID prot_base = reinterpret_cast<PVOID>(page_base);
    SIZE_T prot_sz = 0x1000;
    ULONG old_prot = 0;
    const LONG st = direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz,
            PAGE_READONLY, &old_prot);
    if (st < 0) {
        target_slot->page_base.store(0, std::memory_order_release);
        target_slot->range_base.store(0, std::memory_order_release);
        target_slot->range_size.store(0, std::memory_order_release);
        target_slot->snap_len.store(0, std::memory_order_release);
        return false;
    }
    return true;
}

void* open_thread_with_dacl_recovery(std::uint32_t tid, std::uint32_t desired_access,
        bool suspend_fallback, bool* suspend_only_out) {
    if (suspend_only_out != nullptr) *suspend_only_out = false;
    if (tid == 0) return nullptr;

    HANDLE thr = OpenThread(desired_access, FALSE, tid);
    if (thr != nullptr) return thr;

    if (GetLastError() == ERROR_ACCESS_DENIED) {
        HANDLE h_dac = OpenThread(WRITE_DAC, FALSE, tid);
        if (h_dac == nullptr) {
            h_dac = OpenThread(READ_CONTROL | WRITE_DAC, FALSE, tid);
        }
        if (h_dac != nullptr) {
            using InitSdFn = BOOL(WINAPI*)(PSECURITY_DESCRIPTOR, DWORD);
            using SetSdDaclFn = BOOL(WINAPI*)(PSECURITY_DESCRIPTOR, BOOL, PACL, BOOL);
            using SetKernelSecFn = BOOL(WINAPI*)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
            static HMODULE advapi = []() -> HMODULE {
                HMODULE m = GetModuleHandleW(L"advapi32.dll");
                return m != nullptr ? m : LoadLibraryW(L"advapi32.dll");
            }();
            static const auto p_init_sd = advapi != nullptr
                    ? reinterpret_cast<InitSdFn>(GetProcAddress(advapi, "InitializeSecurityDescriptor")) : nullptr;
            static const auto p_set_dacl = advapi != nullptr
                    ? reinterpret_cast<SetSdDaclFn>(GetProcAddress(advapi, "SetSecurityDescriptorDacl")) : nullptr;
            static const auto p_set_sec = advapi != nullptr
                    ? reinterpret_cast<SetKernelSecFn>(GetProcAddress(advapi, "SetKernelObjectSecurity")) : nullptr;
            if (p_init_sd != nullptr && p_set_dacl != nullptr && p_set_sec != nullptr) {
                SECURITY_DESCRIPTOR sd{};
                if (p_init_sd(&sd, SECURITY_DESCRIPTOR_REVISION) && p_set_dacl(&sd, TRUE, nullptr, FALSE)) {
                    p_set_sec(h_dac, DACL_SECURITY_INFORMATION, &sd);
                }
            }
            CloseHandle(h_dac);
            thr = OpenThread(desired_access, FALSE, tid);
            if (thr != nullptr) return thr;
        }
        if (suspend_fallback && (desired_access & THREAD_SUSPEND_RESUME) != 0
                && desired_access != THREAD_SUSPEND_RESUME) {
            thr = OpenThread(THREAD_SUSPEND_RESUME, FALSE, tid);
            if (thr != nullptr && suspend_only_out != nullptr) {
                *suspend_only_out = true;
            }
        }
    }
    return thr;
}

bool audit_jvmti_table_now() {
    std::lock_guard<std::mutex> lock(guard_mutex);
    return heal_jvmti_table_locked();
}

WinGuardMetrics snapshot_metrics() {
    std::lock_guard<std::mutex> lock(guard_mutex);
    WinGuardMetrics copy = metrics;
    copy.direct_syscalls_ready = direct_syscall::ready();
    copy.tactical_active = tactical_mode.load(std::memory_order_acquire) != 0;
    copy.holder_watch_active = holder_watch_active.load(std::memory_order_acquire);
    copy.dr_hits = atomic_dr_hits.load(std::memory_order_relaxed);
    copy.blocked_tamper = atomic_blocked_tamper.load(std::memory_order_relaxed);
    copy.armed_threads = atomic_armed_threads.load(std::memory_order_relaxed);
    copy.watchdog_ticks = atomic_watchdog_ticks.load(std::memory_order_relaxed);
    copy.tactical_hits = atomic_tactical_hits.load(std::memory_order_relaxed);
    copy.holder_dr_saves = atomic_holder_dr_saves.load(std::memory_order_relaxed);
    copy.gc_epoch = atomic_gc_epoch.load(std::memory_order_acquire);
    copy.blocked_dll_loads = atomic_blocked_dll_loads.load(std::memory_order_relaxed);
    copy.blocked_injections = atomic_blocked_injections.load(std::memory_order_relaxed);
    copy.guarded_region_count = atomic_guarded_region_count.load(std::memory_order_acquire);
    copy.guarded_region_heals = atomic_guarded_region_heals.load(std::memory_order_relaxed);
    copy.self_archive_locked = internal::atomic_self_archive_locked.load(std::memory_order_acquire);
    copy.self_archive_restores = internal::atomic_self_archive_restores.load(std::memory_order_relaxed);
    copy.phantom_hollows = internal::atomic_phantom_hollows.load(std::memory_order_relaxed);
    copy.phantom_natives_stubbed = internal::atomic_phantom_natives_stubbed.load(std::memory_order_relaxed);
    copy.veh_reasserts = atomic_veh_reasserts.load(std::memory_order_relaxed);
    copy.vch_recoveries = atomic_vch_recoveries.load(std::memory_order_relaxed);
    copy.tp_heartbeat_ticks = atomic_tp_heartbeat_ticks.load(std::memory_order_relaxed);
    copy.page_guard_slots_active = atomic_page_guard_slots_active.load(std::memory_order_acquire);
    copy.page_guard_hits = atomic_page_guard_hits.load(std::memory_order_relaxed);
    return copy;
}

std::int32_t arm_page_guard_watch(std::uintptr_t address, std::uint64_t expected_value,
        std::uint8_t width_bytes, bool enforce_snapback) {
    if (!guard_active.load(std::memory_order_acquire)
            || guard_shutting_down.load(std::memory_order_acquire)
            || address < 0x10000) {
        return -1;
    }
    const std::uint8_t w = (width_bytes == 8) ? 8 : 4;
    const std::uintptr_t page_base = address & ~0xFFFULL;
    if ((address + w) > (page_base + 0x1000)) {
        return -2;
    }
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(page_base), &mbi, sizeof(mbi)) != sizeof(mbi)
            || mbi.State != MEM_COMMIT) {
        return -3;
    }
    const DWORD base_prot = mbi.Protect & ~PAGE_GUARD;
    const bool is_writable_prot = (base_prot == PAGE_READWRITE || base_prot == PAGE_WRITECOPY
            || base_prot == PAGE_EXECUTE_READWRITE || base_prot == PAGE_EXECUTE_WRITECOPY);
    if (!is_writable_prot) {
        return -3;
    }
    std::lock_guard<std::mutex> lock(guard_mutex);
    std::int32_t target_idx = -1;
    for (std::size_t i = 0; i < kMaxPageGuardWatches; ++i) {
        const auto cur_addr = page_guard_slots[i].watch_addr.load(std::memory_order_acquire);
        if (cur_addr == address) {
            target_idx = static_cast<std::int32_t>(i);
            break;
        }
        if (cur_addr == 0 && target_idx < 0) {
            target_idx = static_cast<std::int32_t>(i);
        }
    }
    if (target_idx < 0) {
        return -4;
    }
    ScopedSelfProtect auth;
    if ((mbi.Protect & PAGE_GUARD) != 0) {
        PVOID strip_base = reinterpret_cast<PVOID>(page_base);
        SIZE_T strip_sz = 0x1000;
        ULONG strip_old = 0;
        direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &strip_base, &strip_sz,
                base_prot, &strip_old);
    }
    if (w == 8) {
        std::memcpy(reinterpret_cast<void*>(address), &expected_value, sizeof(expected_value));
    } else {
        const auto v32 = static_cast<std::uint32_t>(expected_value);
        std::memcpy(reinterpret_cast<void*>(address), &v32, sizeof(v32));
    }
    auto& slot = page_guard_slots[target_idx];
    slot.watch_addr.store(address, std::memory_order_release);
    slot.expected_val.store(expected_value, std::memory_order_release);
    slot.width.store(w, std::memory_order_release);
    slot.enforce_snapback.store(enforce_snapback, std::memory_order_release);
    slot.orig_protect.store(base_prot, std::memory_order_release);
    slot.last_rip.store(0, std::memory_order_release);
    slot.hits.store(0, std::memory_order_release);
    slot.page_base.store(page_base, std::memory_order_release);

    PVOID prot_base = reinterpret_cast<PVOID>(page_base);
    SIZE_T prot_sz = 0x1000;
    ULONG old_prot = 0;
    const LONG st = direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz,
            base_prot | PAGE_GUARD, &old_prot);
    if (st < 0) {
        slot.page_base.store(0, std::memory_order_release);
        slot.watch_addr.store(0, std::memory_order_release);
        return -5;
    }
    std::uint32_t active_cnt = 0;
    for (std::size_t i = 0; i < kMaxPageGuardWatches; ++i) {
        if (page_guard_slots[i].page_base.load(std::memory_order_acquire) != 0) ++active_cnt;
    }
    atomic_page_guard_slots_active.store(active_cnt, std::memory_order_release);
    return target_idx;
}

bool disarm_page_guard_watch(std::int32_t slot_idx) {
    if (slot_idx < 0 || static_cast<std::size_t>(slot_idx) >= kMaxPageGuardWatches) {
        return false;
    }
    std::lock_guard<std::mutex> lock(guard_mutex);
    auto& slot = page_guard_slots[slot_idx];
    const auto pb = slot.page_base.exchange(0, std::memory_order_acq_rel);
    slot.watch_addr.store(0, std::memory_order_release);
    if (pb == 0) {
        return false;
    }
    bool page_still_used = false;
    std::uint32_t active_cnt = 0;
    for (std::size_t i = 0; i < kMaxPageGuardWatches; ++i) {
        const auto cur_pb = page_guard_slots[i].page_base.load(std::memory_order_acquire);
        if (cur_pb != 0) {
            ++active_cnt;
            if (cur_pb == pb) page_still_used = true;
        }
    }
    atomic_page_guard_slots_active.store(active_cnt, std::memory_order_release);
    if (!page_still_used) {
        DWORD restore_prot = slot.orig_protect.load(std::memory_order_acquire);
        if (restore_prot == 0) restore_prot = PAGE_READWRITE;
        ScopedSelfProtect auth;
        PVOID prot_base = reinterpret_cast<PVOID>(pb);
        SIZE_T prot_sz = 0x1000;
        ULONG old_prot = 0;
        direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz,
                restore_prot, &old_prot);
    }
    return true;
}

bool read_page_guard_watch_event(std::int32_t slot_idx, std::uintptr_t* last_rip_out, std::uint32_t* hits_out) {
    if (slot_idx < 0 || static_cast<std::size_t>(slot_idx) >= kMaxPageGuardWatches) {
        return false;
    }
    const auto& slot = page_guard_slots[slot_idx];
    if (last_rip_out != nullptr) *last_rip_out = slot.last_rip.load(std::memory_order_acquire);
    if (hits_out != nullptr) *hits_out = slot.hits.load(std::memory_order_acquire);
    return true;
}

void set_phantom_onload_callback(PhantomOnLoadCallback cb) {
    internal::phantom_onload_callback.store(cb, std::memory_order_release);
}

void record_phantom_native_stubbed(std::uint32_t count) {
    if (count > 0) {
        internal::atomic_phantom_natives_stubbed.fetch_add(count, std::memory_order_relaxed);
    }
}

std::uint64_t register_guarded_region(const char* name, void* address, std::size_t size) {
    (void) name;
    void* alloc_base = nullptr;
    if (!query_guarded_region(address, size, &alloc_base)) return 0;
    std::lock_guard<std::mutex> region_lock(guarded_regions_mutex);
    if (guarded_regions.size() >= 128) return 0;
    auto* ptr = static_cast<unsigned char*>(address);
    for (auto& existing : guarded_regions) {
        if (existing.address == ptr && existing.expected.size() == size && existing.allocation_base == alloc_base) {
            std::memcpy(existing.expected.data(), ptr, size);
            return existing.token;
        }
    }
    std::uint64_t token = next_guarded_region_token.fetch_add(1, std::memory_order_relaxed);
    if (token == 0) {
        token = next_guarded_region_token.fetch_add(1, std::memory_order_relaxed);
    }
    GuardedRegion region{};
    region.token = token;
    region.address = ptr;
    region.expected.assign(ptr, ptr + size);
    region.allocation_base = alloc_base;
    guarded_regions.push_back(std::move(region));
    atomic_guarded_region_count.store(static_cast<std::uint32_t>(guarded_regions.size()),
            std::memory_order_release);
    return token;
}

void unregister_guarded_region(std::uint64_t token) {
    if (token == 0) return;
    std::lock_guard<std::mutex> region_lock(guarded_regions_mutex);
    const auto it = std::find_if(guarded_regions.begin(), guarded_regions.end(),
            [&](const GuardedRegion& r) { return r.token == token; });
    if (it != guarded_regions.end()) {
        guarded_regions.erase(it);
        atomic_guarded_region_count.store(static_cast<std::uint32_t>(guarded_regions.size()),
                std::memory_order_release);
    }
}

std::uint64_t guarded_region_stats() {
    const std::uint64_t count = atomic_guarded_region_count.load(std::memory_order_acquire);
    const std::uint64_t heals = atomic_guarded_region_heals.load(std::memory_order_relaxed);
    return (count << 32) | (heals & 0xFFFFFFFFULL);
}

namespace {

std::wstring normalize_archive_path_lower(const wchar_t* raw_path) {
    if (raw_path == nullptr || raw_path[0] == L'\0') return {};
    std::wstring s(raw_path);
    for (wchar_t& ch : s) {
        if (ch == L'/') {
            ch = L'\\';
        } else if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch - L'A' + L'a');
        }
    }
    if (s.compare(0, 4, L"\\\\?\\") == 0) {
        s.erase(0, 4);
    }
    while (s.size() > 1 && s.back() == L'\\') {
        s.pop_back();
    }
    return s;
}

bool ends_with_wstr(const std::wstring& s, const wchar_t* suffix) {
    if (suffix == nullptr) return false;
    const std::size_t slen = std::wcslen(suffix);
    return s.size() >= slen && s.compare(s.size() - slen, slen, suffix) == 0;
}

void set_handle_close_protected(HANDLE h, bool protect) {
    if (h != nullptr && h != INVALID_HANDLE_VALUE) {
        SetHandleInformation(h, HANDLE_FLAG_PROTECT_FROM_CLOSE,
                protect ? HANDLE_FLAG_PROTECT_FROM_CLOSE : 0);
    }
}

void refresh_archive_mtime_locked() {
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!internal::self_archive_path.empty()
            && GetFileAttributesExW(internal::self_archive_path.c_str(), GetFileExInfoStandard, &fad) != FALSE) {
        internal::self_archive_mtime = fad.ftLastWriteTime;
    }
    internal::self_archive_last_full_hash_ms = GetTickCount64();
}

std::uint64_t fnv1a_64_archive(const unsigned char* data, std::size_t len) {
    std::uint64_t h = 14695981039346656037ULL;
    for (std::size_t i = 0; i < len; ++i) {
        h ^= static_cast<std::uint64_t>(data[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

bool read_all_archive_bytes(HANDLE h, std::vector<unsigned char>& out) {
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER fsize{};
    if (!GetFileSizeEx(h, &fsize) || fsize.QuadPart <= 0 || fsize.QuadPart > 64LL * 1024LL * 1024LL) {
        return false;
    }
    const auto total = static_cast<std::size_t>(fsize.QuadPart);
    out.resize(total);
    std::size_t offset = 0;
    while (offset < total) {
        const auto chunk = static_cast<DWORD>(
                (std::min)(static_cast<std::size_t>(1048576U), total - offset));
        DWORD read_now = 0;
        if (!ReadFile(h, out.data() + offset, chunk, &read_now, nullptr) || read_now == 0) {
            out.clear();
            return false;
        }
        offset += read_now;
    }
    return true;
}

bool write_all_to_handle(HANDLE h, const unsigned char* data, std::size_t total) {
    if (h == INVALID_HANDLE_VALUE || data == nullptr || total == 0) return false;
    std::size_t offset = 0;
    while (offset < total) {
        const auto chunk = static_cast<DWORD>(
                (std::min)(static_cast<std::size_t>(1048576U), total - offset));
        DWORD written = 0;
        if (!WriteFile(h, data + offset, chunk, &written, nullptr) || written == 0) {
            return false;
        }
        offset += written;
    }
    FlushFileBuffers(h);
    return true;
}

bool restore_archive_bytes_locked() {
    if (internal::self_archive_path.empty() || internal::self_archive_bytes.empty()) {
        return false;
    }
    ScopedSelfProtect auth;
    if (internal::self_archive_handle != INVALID_HANDLE_VALUE) {
        set_handle_close_protected(internal::self_archive_handle, false);
        CloseHandle(internal::self_archive_handle);
        internal::self_archive_handle = INVALID_HANDLE_VALUE;
        internal::atomic_self_archive_locked.store(false, std::memory_order_release);
    }
    const std::wstring temp_path = internal::self_archive_path + L".tmp.noc";
    bool replaced = false;
    HANDLE th = CreateFileW(temp_path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL, nullptr);
    if (th != INVALID_HANDLE_VALUE) {
        const bool wrote = write_all_to_handle(
                th, internal::self_archive_bytes.data(), internal::self_archive_bytes.size());
        CloseHandle(th);
        if (wrote) {
            replaced = (MoveFileExW(temp_path.c_str(), internal::self_archive_path.c_str(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE);
        }
        if (!replaced) {
            DeleteFileW(temp_path.c_str());
        }
    }
    if (!replaced) {
        HANDLE dh = CreateFileW(internal::self_archive_path.c_str(), GENERIC_WRITE, 0, nullptr,
                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (dh != INVALID_HANDLE_VALUE) {
            replaced = write_all_to_handle(
                    dh, internal::self_archive_bytes.data(), internal::self_archive_bytes.size());
            CloseHandle(dh);
        }
    }
    HANDLE lock_h = CreateFileW(internal::self_archive_path.c_str(), GENERIC_READ, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (lock_h != INVALID_HANDLE_VALUE) {
        set_handle_close_protected(lock_h, true);
        internal::self_archive_handle = lock_h;
        internal::atomic_self_archive_locked.store(true, std::memory_order_release);
    }
    if (replaced) {
        internal::atomic_self_archive_restores.fetch_add(1, std::memory_order_relaxed);
    }
    refresh_archive_mtime_locked();
    return replaced;
}

}  // namespace

namespace internal {

bool is_protected_archive_path_wide(const wchar_t* raw_path) {
    if (raw_path == nullptr || raw_path[0] == L'\0') return false;
    const std::wstring norm = normalize_archive_path_lower(raw_path);
    if (norm.empty()) return false;
    {
        std::lock_guard<std::mutex> sa_lock(self_archive_mutex);
        if (!self_archive_norm_path.empty() && norm == self_archive_norm_path) {
            return true;
        }
    }
    const bool in_mods = norm.find(L"\\mods\\") != std::wstring::npos
            || norm.compare(0, 5, L"mods\\") == 0;
    return in_mods && (ends_with_wstr(norm, L".jar") || ends_with_wstr(norm, L".jar.disabled"));
}

bool is_malicious_archive_cmdline_wide(const wchar_t* app, const wchar_t* cmdline) {
    std::wstring combined;
    if (app != nullptr) combined += app;
    if (cmdline != nullptr) {
        if (!combined.empty()) combined.push_back(L' ');
        combined += cmdline;
    }
    if (combined.empty()) return false;
    for (wchar_t& ch : combined) {
        if (ch == L'/') {
            ch = L'\\';
        } else if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch - L'A' + L'a');
        }
    }
    const bool shell_or_mutator =
            combined.find(L"cmd") != std::wstring::npos
            || combined.find(L"powershell") != std::wstring::npos
            || combined.find(L"pwsh") != std::wstring::npos
            || combined.find(L"wscript") != std::wstring::npos
            || combined.find(L"cscript") != std::wstring::npos
            || combined.find(L"mshta") != std::wstring::npos
            || combined.find(L"robocopy") != std::wstring::npos
            || combined.find(L"xcopy") != std::wstring::npos
            || combined.find(L"takeown") != std::wstring::npos
            || combined.find(L"icacls") != std::wstring::npos;
    if (!shell_or_mutator) return false;

    bool target_hit = false;
    {
        std::lock_guard<std::mutex> sa_lock(self_archive_mutex);
        if (!self_archive_norm_name.empty()
                && combined.find(self_archive_norm_name) != std::wstring::npos) {
            target_hit = true;
        }
    }
    if (!target_hit) {
        target_hit = (combined.find(L"mods") != std::wstring::npos
                && combined.find(L".jar") != std::wstring::npos);
    }
    if (!target_hit) return false;

    return combined.find(L"del") != std::wstring::npos
            || combined.find(L"erase") != std::wstring::npos
            || combined.find(L"remove-item") != std::wstring::npos
            || combined.find(L"rm ") != std::wstring::npos
            || combined.find(L"ri ") != std::wstring::npos
            || combined.find(L"move") != std::wstring::npos
            || combined.find(L"ren") != std::wstring::npos
            || combined.find(L"clear-content") != std::wstring::npos
            || combined.find(L"set-content") != std::wstring::npos
            || combined.find(L"truncate") != std::wstring::npos
            || combined.find(L"rmdir") != std::wstring::npos
            || combined.find(L"rd ") != std::wstring::npos;
}

}  // namespace internal

bool protect_self_archive(const wchar_t* archive_path) {
    if (archive_path == nullptr || archive_path[0] == L'\0') {
        return false;
    }
    ScopedSelfProtect auth;
    std::lock_guard<std::mutex> sa_lock(internal::self_archive_mutex);
    if (internal::self_archive_handle != INVALID_HANDLE_VALUE) {
        set_handle_close_protected(internal::self_archive_handle, false);
        CloseHandle(internal::self_archive_handle);
        internal::self_archive_handle = INVALID_HANDLE_VALUE;
        internal::atomic_self_archive_locked.store(false, std::memory_order_release);
    }

    HANDLE lock_h = CreateFileW(archive_path, GENERIC_READ, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    HANDLE read_h = lock_h;
    bool owns_read_h = false;
    if (read_h == INVALID_HANDLE_VALUE) {
        read_h = CreateFileW(archive_path, GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        owns_read_h = (read_h != INVALID_HANDLE_VALUE);
    }
    if (read_h == INVALID_HANDLE_VALUE) {
        return false;
    }
    std::vector<unsigned char> buf;
    const bool read_ok = read_all_archive_bytes(read_h, buf);
    if (owns_read_h) {
        CloseHandle(read_h);
    }
    if (!read_ok || buf.empty()) {
        if (lock_h != INVALID_HANDLE_VALUE) {
            CloseHandle(lock_h);
        }
        return false;
    }
    internal::self_archive_path = archive_path;
    internal::self_archive_norm_path = normalize_archive_path_lower(archive_path);
    const auto sep = internal::self_archive_norm_path.find_last_of(L'\\');
    internal::self_archive_norm_name = (sep != std::wstring::npos)
            ? internal::self_archive_norm_path.substr(sep + 1)
            : internal::self_archive_norm_path;
    internal::self_archive_bytes = std::move(buf);
    internal::self_archive_hash = fnv1a_64_archive(
            internal::self_archive_bytes.data(), internal::self_archive_bytes.size());
    set_handle_close_protected(lock_h, true);
    internal::self_archive_handle = lock_h;
    internal::atomic_self_archive_locked.store(
            lock_h != INVALID_HANDLE_VALUE, std::memory_order_release);
    refresh_archive_mtime_locked();
    return true;
}

bool audit_self_archive_now(bool force_full_hash) {
    ScopedSelfProtect auth;
    std::lock_guard<std::mutex> sa_lock(internal::self_archive_mutex);
    if (internal::self_archive_path.empty() || internal::self_archive_bytes.empty()) {
        return false;
    }
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    const bool exists = (GetFileAttributesExW(internal::self_archive_path.c_str(),
            GetFileExInfoStandard, &fad) != FALSE)
            && ((fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0);
    const std::uint64_t disk_size = exists
            ? ((static_cast<std::uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow)
            : 0ULL;
    const bool size_matches = exists && (disk_size == internal::self_archive_bytes.size());

    if (!size_matches) {
        return restore_archive_bytes_locked();
    }

    bool handle_reopened = false;
    DWORD handle_flags = 0;
    if (internal::self_archive_handle == INVALID_HANDLE_VALUE
            || GetHandleInformation(internal::self_archive_handle, &handle_flags) == FALSE) {
        internal::self_archive_handle = INVALID_HANDLE_VALUE;
        internal::atomic_self_archive_locked.store(false, std::memory_order_release);
        HANDLE lock_h = CreateFileW(internal::self_archive_path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (lock_h != INVALID_HANDLE_VALUE) {
            set_handle_close_protected(lock_h, true);
            internal::self_archive_handle = lock_h;
            internal::atomic_self_archive_locked.store(true, std::memory_order_release);
            handle_reopened = true;
        }
    } else if ((handle_flags & HANDLE_FLAG_PROTECT_FROM_CLOSE) == 0) {
        set_handle_close_protected(internal::self_archive_handle, true);
    }

    const bool mtime_changed = (fad.ftLastWriteTime.dwLowDateTime != internal::self_archive_mtime.dwLowDateTime)
            || (fad.ftLastWriteTime.dwHighDateTime != internal::self_archive_mtime.dwHighDateTime);
    const std::uint64_t now_ms = GetTickCount64();
    const bool periodic_due = (internal::self_archive_last_full_hash_ms == 0ULL)
            || (now_ms - internal::self_archive_last_full_hash_ms >= 30000ULL);

    if ((force_full_hash || mtime_changed || handle_reopened || periodic_due)
            && internal::self_archive_handle != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER set_pos{};
        if (SetFilePointerEx(internal::self_archive_handle, set_pos, nullptr, FILE_BEGIN)) {
            std::vector<unsigned char> probe;
            if (read_all_archive_bytes(internal::self_archive_handle, probe)) {
                if (probe.size() != internal::self_archive_bytes.size()
                        || fnv1a_64_archive(probe.data(), probe.size()) != internal::self_archive_hash) {
                    return restore_archive_bytes_locked();
                }
                internal::self_archive_mtime = fad.ftLastWriteTime;
                internal::self_archive_last_full_hash_ms = now_ms;
            }
        }
    }
    return true;
}

}  // namespace noc::platform

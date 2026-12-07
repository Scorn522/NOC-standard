#include "win_guard_internal.hpp"
#include "noc/direct_syscall.hpp"
#include "noc/inline_detour.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <windows.h>

namespace noc::platform {
namespace {

using noc::platform::internal::atomic_blocked_injections;
using noc::platform::internal::atomic_blocked_tamper;
using noc::platform::internal::atomic_dr_hits;
using noc::platform::internal::atomic_holder_dr_saves;
using noc::platform::internal::atomic_tactical_hits;
using noc::platform::internal::dr0_protect_addr;
using noc::platform::internal::dr1_write_addr;
using noc::platform::internal::dr2_setctx_addr;
using noc::platform::internal::dr3_antidebug_addr;
using noc::platform::internal::dr3_is_antidebug;
using noc::platform::internal::effective_dr3_slot;
using noc::platform::internal::find_foreign_caller_on_stack;
using noc::platform::internal::gc_in_progress;
using noc::platform::internal::guard_active;
using noc::platform::internal::guard_shutting_down;
using noc::platform::internal::holder_expected;
using noc::platform::internal::holder_needs_rearm;
using noc::platform::internal::holder_width;
using noc::platform::internal::ip_in_foreign_mod;
using noc::platform::internal::is_anon_private_exec;
using noc::platform::internal::is_foreign_or_anon_exec;
using noc::platform::internal::is_kernel_or_base_ip;
using noc::platform::internal::is_protected_tid;
using noc::platform::internal::is_readable_ptr;
using noc::platform::internal::is_self_tid_authorized;
using noc::platform::internal::is_writable_ptr;
using noc::platform::internal::kMaxMetaspaceLocks;
using noc::platform::internal::kMaxPageGuardWatches;
using noc::platform::internal::kMaxPendingPageGuardRearms;
using noc::platform::internal::metaspace_slots;
using noc::platform::internal::metrics;
using noc::platform::internal::overlaps_core;
using noc::platform::internal::overlaps_jvm_ro;
using noc::platform::internal::overlaps_metaspace_ro;
using noc::platform::internal::page_guard_slots;
using noc::platform::internal::pending_ms_restores;
using noc::platform::internal::pending_pg_rearms;
using noc::platform::internal::atomic_page_guard_hits;
using noc::platform::internal::atomic_vch_recoveries;

DWORD veh_handled_tls_slot() {
    static std::atomic<DWORD> slot{TLS_OUT_OF_INDEXES};
    DWORD cur = slot.load(std::memory_order_acquire);
    if (cur != TLS_OUT_OF_INDEXES) return cur;
    DWORD alloc = TlsAlloc();
    if (alloc == TLS_OUT_OF_INDEXES) return TLS_OUT_OF_INDEXES;
    DWORD exp = TLS_OUT_OF_INDEXES;
    if (!slot.compare_exchange_strong(exp, alloc, std::memory_order_acq_rel)) {
        TlsFree(alloc);
        return exp;
    }
    return alloc;
}

void mark_veh_handled_code(DWORD code) {
    const DWORD slot = veh_handled_tls_slot();
    if (slot != TLS_OUT_OF_INDEXES) {
        TlsSetValue(slot, reinterpret_cast<LPVOID>(static_cast<std::uintptr_t>(code)));
    }
}

bool consume_veh_handled_code(DWORD code) {
    const DWORD slot = veh_handled_tls_slot();
    if (slot == TLS_OUT_OF_INDEXES) return false;
    const auto prev = static_cast<DWORD>(reinterpret_cast<std::uintptr_t>(TlsGetValue(slot)));
    if (prev == code) {
        TlsSetValue(slot, nullptr);
        return true;
    }
    if (prev != 0) {
        TlsSetValue(slot, nullptr);
    }
    return false;
}
using noc::platform::internal::quarantine_module_sha256_by_ip;
using noc::platform::internal::snap_back_watched_word;
using noc::platform::internal::tactical_addr;
using noc::platform::internal::tactical_expected;
using noc::platform::internal::tactical_mode;
using noc::platform::internal::tactical_width;
using noc::platform::internal::unwind_find_foreign_caller;

struct RogueStriker {
    std::atomic<DWORD> tid{0};
    std::atomic<std::uint32_t> strikes{0};
    std::atomic<bool> suspended{false};
};

constexpr std::size_t kMaxRogueStrikers = 32;
RogueStriker rogue_strikers[kMaxRogueStrikers]{};

std::uint32_t record_rogue_strike(DWORD tid, std::uint32_t weight) {
    if (tid == 0) return 0;
    for (auto& s : rogue_strikers) {
        if (s.tid.load(std::memory_order_acquire) == tid) {
            return s.strikes.fetch_add(weight, std::memory_order_acq_rel) + weight;
        }
    }
    for (auto& s : rogue_strikers) {
        DWORD exp = 0;
        if (s.tid.compare_exchange_strong(exp, tid, std::memory_order_acq_rel)) {
            s.strikes.store(weight, std::memory_order_release);
            return weight;
        }
    }
    return weight;
}

bool is_striker_elevated(DWORD tid) {
    if (tid == 0) return false;
    for (const auto& s : rogue_strikers) {
        if (s.tid.load(std::memory_order_acquire) == tid) {
            return s.strikes.load(std::memory_order_acquire) >= 2U;
        }
    }
    return false;
}

bool deny_syscall_stub(CONTEXT* ctx) {
    if (!is_readable_ptr(ctx->Rsp, sizeof(std::uintptr_t))) return false;
    std::uintptr_t return_ip = 0;
    std::memcpy(&return_ip, reinterpret_cast<const void*>(ctx->Rsp), sizeof(return_ip));
    ctx->Rax = 0xC0000022ULL;  // STATUS_ACCESS_DENIED
    ctx->Rip = return_ip;
    ctx->Rsp += sizeof(std::uintptr_t);
    return true;
}

detour::InlineDetour nt_term_proc_detour{};
detour::InlineDetour k32_exit_proc_detour{};
detour::InlineDetour nt_suspend_thread_detour{};
detour::InlineDetour nt_open_thread_detour{};
detour::InlineDetour nt_create_thread_ex_detour{};
detour::InlineDetour nt_queue_apc_detour{};
detour::InlineDetour nt_write_vm_detour{};
detour::InlineDetour nt_alloc_vm_detour{};
std::atomic<void*> inline_orig_exit_process{nullptr};
std::array<std::uintptr_t, 5> cached_loadlib_routines{};

void cache_loadlib_routines_locked() {
    if (cached_loadlib_routines[0] != 0) return;
    HMODULE kbase = GetModuleHandleW(L"kernelbase.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE llmod = kbase != nullptr ? kbase : k32;
    if (llmod != nullptr) {
        cached_loadlib_routines[0] = reinterpret_cast<std::uintptr_t>(GetProcAddress(llmod, "LoadLibraryA"));
        cached_loadlib_routines[1] = reinterpret_cast<std::uintptr_t>(GetProcAddress(llmod, "LoadLibraryW"));
        cached_loadlib_routines[2] = reinterpret_cast<std::uintptr_t>(GetProcAddress(llmod, "LoadLibraryExA"));
        cached_loadlib_routines[3] = reinterpret_cast<std::uintptr_t>(GetProcAddress(llmod, "LoadLibraryExW"));
    }
    if (ntdll != nullptr) {
        cached_loadlib_routines[4] = reinterpret_cast<std::uintptr_t>(GetProcAddress(ntdll, "LdrLoadDll"));
    }
}

bool is_loadlib_routine(PVOID routine) {
    const auto addr = reinterpret_cast<std::uintptr_t>(routine);
    if (addr < 0x10000) return false;
    for (std::uintptr_t r : cached_loadlib_routines) {
        if (r != 0 && addr == r) return true;
    }
    return false;
}

std::uintptr_t find_foreign_caller_ip() {
    CONTEXT cap_ctx{};
    RtlCaptureContext(&cap_ctx);
    if (const auto s = find_foreign_caller_on_stack(cap_ctx.Rsp); s != 0) {
        return s;
    }
    if (const auto u = unwind_find_foreign_caller(&cap_ctx, 24, false); u != 0) {
        return u;
    }
    void* frames[20]{};
    const USHORT count = RtlCaptureStackBackTrace(1, 20, frames, nullptr);
    for (USHORT i = 0; i < count; ++i) {
        const auto ip = reinterpret_cast<std::uintptr_t>(frames[i]);
        if (ip < 0x10000) continue;
        if (ip_in_foreign_mod(ip) || is_foreign_or_anon_exec(ip)) {
            return ip;
        }
    }
    return 0;
}

bool is_terminate_caller_foreign() {
    return find_foreign_caller_ip() != 0;
}

LONG NTAPI hooked_nt_terminate_process(HANDLE process, LONG exit_status) {
    const bool is_self = (process == reinterpret_cast<HANDLE>(-1))
            || (process != nullptr && GetProcessId(process) == GetCurrentProcessId());
    if (is_self && guard_active.load(std::memory_order_acquire)
            && !is_self_tid_authorized(GetCurrentThreadId())
            && !is_protected_tid(GetCurrentThreadId())
            && is_terminate_caller_foreign()) {
        record_rogue_strike(GetCurrentThreadId(), 2U);
        atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
        return static_cast<LONG>(0xC0000022L);  // STATUS_ACCESS_DENIED
    }
    return direct_syscall::nt_terminate_process(process, exit_status);
}

VOID WINAPI hooked_exit_process(UINT exit_code) {
    if (guard_active.load(std::memory_order_acquire)
            && !is_self_tid_authorized(GetCurrentThreadId())
            && !is_protected_tid(GetCurrentThreadId())
            && is_terminate_caller_foreign()) {
        record_rogue_strike(GetCurrentThreadId(), 2U);
        atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    using ExitProcessFn = VOID(WINAPI*)(UINT);
    auto* orig = reinterpret_cast<ExitProcessFn>(inline_orig_exit_process.load(std::memory_order_acquire));
    if (orig != nullptr) {
        orig(exit_code);
    }
    direct_syscall::nt_terminate_process(GetCurrentProcess(), static_cast<LONG>(exit_code));
}

LONG NTAPI hooked_nt_suspend_thread(HANDLE thread, PULONG previous_suspend_count) {
    const DWORD cur_tid = GetCurrentThreadId();
    if (guard_active.load(std::memory_order_acquire)
            && !is_self_tid_authorized(cur_tid)
            && !is_protected_tid(cur_tid)) {
        const DWORD target_tid = (thread != nullptr && thread != GetCurrentThread()) ? GetThreadId(thread) : cur_tid;
        if (target_tid != 0 && is_protected_tid(target_tid) && is_terminate_caller_foreign()) {
            record_rogue_strike(cur_tid, 2U);
            atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
            return static_cast<LONG>(0xC0000022L);
        }
    }
    return direct_syscall::nt_suspend_thread(thread, previous_suspend_count);
}

LONG NTAPI hooked_nt_open_thread(PHANDLE thread_handle, ACCESS_MASK desired_access,
        PVOID object_attributes, PVOID client_id) {
    const DWORD cur_tid = GetCurrentThreadId();
    if (guard_active.load(std::memory_order_acquire)
            && !is_self_tid_authorized(cur_tid)
            && !is_protected_tid(cur_tid)
            && client_id != nullptr
            && is_readable_ptr(reinterpret_cast<std::uintptr_t>(client_id), sizeof(std::uintptr_t) * 2)) {
        const DWORD target_tid = static_cast<DWORD>(reinterpret_cast<const std::uintptr_t*>(client_id)[1]);
        const ACCESS_MASK danger = desired_access
                & (THREAD_SUSPEND_RESUME | THREAD_SET_CONTEXT | THREAD_TERMINATE | WRITE_DAC | WRITE_OWNER);
        if ((danger != 0 || desired_access == THREAD_ALL_ACCESS)
                && target_tid != 0
                && is_protected_tid(target_tid)
                && is_terminate_caller_foreign()) {
            record_rogue_strike(cur_tid, 2U);
            atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
            return static_cast<LONG>(0xC0000022L);
        }
    }
    return direct_syscall::nt_open_thread(thread_handle, desired_access, object_attributes, client_id);
}

LONG NTAPI hooked_nt_create_thread_ex(PHANDLE thread_handle, ACCESS_MASK desired_access,
        PVOID object_attributes, HANDLE process_handle, PVOID start_routine, PVOID argument,
        ULONG create_flags, SIZE_T zero_bits, SIZE_T stack_size, SIZE_T maximum_stack_size,
        PVOID attribute_list) {
    const DWORD cur_tid = GetCurrentThreadId();
    if (guard_active.load(std::memory_order_acquire)
            && !is_self_tid_authorized(cur_tid)
            && !is_protected_tid(cur_tid)) {
        const bool is_self_proc = (process_handle == reinterpret_cast<HANDLE>(-1))
                || (process_handle != nullptr && GetProcessId(process_handle) == GetCurrentProcessId());
        const auto ret_addr = reinterpret_cast<std::uintptr_t>(__builtin_return_address(0));
        const auto start_addr = reinterpret_cast<std::uintptr_t>(start_routine);
        const bool loadlib_start = is_loadlib_routine(start_routine);
        const bool anon_start = is_anon_private_exec(start_addr);
        if (!is_self_proc || loadlib_start || anon_start
                || is_foreign_or_anon_exec(ret_addr) || is_foreign_or_anon_exec(start_addr)) {
            std::uintptr_t foreign_ip = is_foreign_or_anon_exec(ret_addr) ? ret_addr : find_foreign_caller_ip();
            if (foreign_ip != 0 && (!is_self_proc || loadlib_start || anon_start || is_striker_elevated(cur_tid))) {
                record_rogue_strike(cur_tid, 2U);
                quarantine_module_sha256_by_ip(foreign_ip);
                atomic_blocked_injections.fetch_add(1, std::memory_order_relaxed);
                atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                return static_cast<LONG>(0xC0000022L);
            }
        }
    }
    return direct_syscall::nt_create_thread_ex(thread_handle, desired_access, object_attributes,
            process_handle, start_routine, argument, create_flags, zero_bits, stack_size,
            maximum_stack_size, attribute_list);
}

LONG NTAPI hooked_nt_queue_apc_thread(HANDLE thread_handle, PVOID apc_routine,
        PVOID apc_arg1, PVOID apc_arg2, PVOID apc_arg3) {
    const DWORD cur_tid = GetCurrentThreadId();
    if (guard_active.load(std::memory_order_acquire)
            && !is_self_tid_authorized(cur_tid)
            && !is_protected_tid(cur_tid)) {
        const DWORD target_tid = (thread_handle != nullptr && thread_handle != GetCurrentThread())
                ? GetThreadId(thread_handle) : cur_tid;
        const auto apc_addr = reinterpret_cast<std::uintptr_t>(apc_routine);
        const bool danger_target = (target_tid != 0 && is_protected_tid(target_tid))
                || is_loadlib_routine(apc_routine) || is_anon_private_exec(apc_addr);
        if (danger_target) {
            const auto ret_addr = reinterpret_cast<std::uintptr_t>(__builtin_return_address(0));
            const std::uintptr_t foreign_ip = is_foreign_or_anon_exec(ret_addr) ? ret_addr : find_foreign_caller_ip();
            if (foreign_ip != 0) {
                record_rogue_strike(cur_tid, 2U);
                quarantine_module_sha256_by_ip(foreign_ip);
                atomic_blocked_injections.fetch_add(1, std::memory_order_relaxed);
                atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                return static_cast<LONG>(0xC0000022L);
            }
        }
    }
    return direct_syscall::nt_queue_apc_thread(thread_handle, apc_routine, apc_arg1, apc_arg2, apc_arg3);
}

LONG NTAPI hooked_nt_write_virtual_memory(HANDLE process, PVOID base_address, PVOID buffer,
        SIZE_T bytes_to_write, PSIZE_T bytes_written) {
    const DWORD cur_tid = GetCurrentThreadId();
    if (guard_active.load(std::memory_order_acquire) && !is_self_tid_authorized(cur_tid)) {
        const bool is_self_proc = (process == reinterpret_cast<HANDLE>(-1))
                || (process != nullptr && GetProcessId(process) == GetCurrentProcessId());
        const auto addr = reinterpret_cast<std::uintptr_t>(base_address);
        const auto len = static_cast<std::size_t>(bytes_to_write);
        if (is_self_proc) {
            if (overlaps_core(addr, len) || overlaps_jvm_ro(addr, len) || overlaps_metaspace_ro(addr, len)) {
                record_rogue_strike(cur_tid, 2U);
                const auto ret_addr = reinterpret_cast<std::uintptr_t>(__builtin_return_address(0));
                const std::uintptr_t foreign_ip = is_foreign_or_anon_exec(ret_addr) ? ret_addr : find_foreign_caller_ip();
                quarantine_module_sha256_by_ip(foreign_ip);
                atomic_blocked_injections.fetch_add(1, std::memory_order_relaxed);
                atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                return static_cast<LONG>(0xC0000022L);
            }
        } else {
            const auto ret_addr = reinterpret_cast<std::uintptr_t>(__builtin_return_address(0));
            const std::uintptr_t foreign_ip = is_foreign_or_anon_exec(ret_addr) ? ret_addr : find_foreign_caller_ip();
            if (foreign_ip != 0) {
                record_rogue_strike(cur_tid, 2U);
                quarantine_module_sha256_by_ip(foreign_ip);
                atomic_blocked_injections.fetch_add(1, std::memory_order_relaxed);
                atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                return static_cast<LONG>(0xC0000022L);
            }
        }
    }
    return direct_syscall::nt_write_virtual_memory(process, base_address, buffer, bytes_to_write, bytes_written);
}

LONG NTAPI hooked_nt_allocate_virtual_memory(HANDLE process, PVOID* base_address, ULONG_PTR zero_bits,
        PSIZE_T region_size, ULONG allocation_type, ULONG protect) {
    const DWORD cur_tid = GetCurrentThreadId();
    if (guard_active.load(std::memory_order_acquire)
            && !is_self_tid_authorized(cur_tid)
            && !is_protected_tid(cur_tid)) {
        const bool is_self_proc = (process == reinterpret_cast<HANDLE>(-1))
                || (process != nullptr && GetProcessId(process) == GetCurrentProcessId());
        const bool is_rwx = ((protect & 0xFFU) == PAGE_EXECUTE_READWRITE);
        if (!is_self_proc) {
            const auto ret_addr = reinterpret_cast<std::uintptr_t>(__builtin_return_address(0));
            const std::uintptr_t foreign_ip = is_foreign_or_anon_exec(ret_addr) ? ret_addr : find_foreign_caller_ip();
            if (foreign_ip != 0) {
                record_rogue_strike(cur_tid, 2U);
                quarantine_module_sha256_by_ip(foreign_ip);
                atomic_blocked_injections.fetch_add(1, std::memory_order_relaxed);
                atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                return static_cast<LONG>(0xC0000022L);
            }
        } else if (is_rwx) {
            const auto ret_addr = reinterpret_cast<std::uintptr_t>(__builtin_return_address(0));
            bool deny = is_anon_private_exec(ret_addr)
                    || (ip_in_foreign_mod(ret_addr) && is_striker_elevated(cur_tid));
            std::uintptr_t foreign_ip = deny ? ret_addr : 0;
            if (!deny && is_kernel_or_base_ip(ret_addr)) {
                void* frames[6]{};
                const USHORT count = RtlCaptureStackBackTrace(1, 6, frames, nullptr);
                for (USHORT i = 0; i < count; ++i) {
                    const auto ip = reinterpret_cast<std::uintptr_t>(frames[i]);
                    if (is_anon_private_exec(ip) || (ip_in_foreign_mod(ip) && is_striker_elevated(cur_tid))) {
                        deny = true;
                        foreign_ip = ip;
                        break;
                    }
                }
            }
            if (deny) {
                record_rogue_strike(cur_tid, 2U);
                quarantine_module_sha256_by_ip(foreign_ip);
                atomic_blocked_injections.fetch_add(1, std::memory_order_relaxed);
                atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                return static_cast<LONG>(0xC0000022L);
            }
        }
    }
    return direct_syscall::nt_allocate_virtual_memory(
            process, base_address, zero_bits, region_size, allocation_type, protect);
}

// Detour patching, relocation, verification, and removal are handled by noc::platform::detour.

void suspend_repeat_rogue_strikers() {
    const DWORD self_tid = GetCurrentThreadId();
    const std::uintptr_t sleep_stub = direct_syscall::acquire_sandbox_sleep_stub();
    if (sleep_stub == 0) return;
    for (auto& s : rogue_strikers) {
        const DWORD tid = s.tid.load(std::memory_order_acquire);
        if (tid == 0 || tid == self_tid || is_protected_tid(tid)) continue;
        if (s.strikes.load(std::memory_order_acquire) >= 4U && !s.suspended.load(std::memory_order_acquire)) {
            bool suspend_only = false;
            HANDLE thr = static_cast<HANDLE>(open_thread_with_dacl_recovery(
                    tid, THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, true, &suspend_only));
            if (thr != nullptr) {
                ULONG prev_cnt = 0;
                if (direct_syscall::nt_suspend_thread(thr, &prev_cnt) >= 0) {
                    if (suspend_only) {
                        s.suspended.store(true, std::memory_order_release);
                        atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                    } else {
                        CONTEXT ctx{};
                        ctx.ContextFlags = CONTEXT_CONTROL;
                        if (direct_syscall::nt_get_context_thread(thr, &ctx) >= 0
                                && ctx.Rip != 0 && ip_in_foreign_mod(static_cast<std::uintptr_t>(ctx.Rip))) {
                            ctx.Rip = static_cast<DWORD64>(sleep_stub);
                            direct_syscall::nt_set_context_thread(thr, &ctx);
                            FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(sleep_stub), 32);
                            s.suspended.store(true, std::memory_order_release);
                            atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                        }
                        if (prev_cnt == 0) {
                            direct_syscall::nt_resume_thread(thr, nullptr);
                        }
                    }
                }
                CloseHandle(thr);
            }
        }
    }
}

LONG CALLBACK portal_veh_handler(PEXCEPTION_POINTERS info) {
    if (info == nullptr || info->ExceptionRecord == nullptr || info->ContextRecord == nullptr) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (guard_shutting_down.load(std::memory_order_acquire)) {
        if (info->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP
                && (info->ContextRecord->Dr6 & 0xFULL) != 0) {
            info->ContextRecord->Dr0 = 0;
            info->ContextRecord->Dr1 = 0;
            info->ContextRecord->Dr2 = 0;
            info->ContextRecord->Dr3 = 0;
            info->ContextRecord->Dr7 &= ~0xFFFF00FFULL;
            info->ContextRecord->Dr6 &= ~0xFULL;
            info->ContextRecord->EFlags |= 0x10000U;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (!guard_active.load(std::memory_order_acquire)) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const DWORD exc_code = info->ExceptionRecord->ExceptionCode;
    CONTEXT* ctx = info->ContextRecord;
    const DWORD cur_tid = GetCurrentThreadId();

    if (exc_code == STATUS_GUARD_PAGE_VIOLATION
            && info->ExceptionRecord->NumberParameters >= 2) {
        const auto fault_addr = static_cast<std::uintptr_t>(info->ExceptionRecord->ExceptionInformation[1]);
        const auto page_base = fault_addr & ~0xFFFULL;
        const bool is_write = (info->ExceptionRecord->ExceptionInformation[0] == 1);
        std::uintptr_t matched_page = 0;
        std::int32_t hit_slot = -1;
        for (std::size_t i = 0; i < kMaxPageGuardWatches; ++i) {
            const auto pb = page_guard_slots[i].page_base.load(std::memory_order_acquire);
            if (pb == 0 || pb != page_base) continue;
            matched_page = pb;
            const auto wa = page_guard_slots[i].watch_addr.load(std::memory_order_acquire);
            const auto w = static_cast<std::size_t>(page_guard_slots[i].width.load(std::memory_order_acquire));
            if (wa != 0 && w > 0 && fault_addr >= wa && fault_addr < wa + w) {
                hit_slot = static_cast<std::int32_t>(i);
                break;
            }
        }
        if (matched_page == 0) {
            // Leave JVM stack guard pages untouched.
            return EXCEPTION_CONTINUE_SEARCH;
        }
        const auto rip_now = static_cast<std::uintptr_t>(ctx->Rip);
        for (auto& pending : pending_pg_rearms) {
            DWORD exp_tid = 0;
            if (pending.tid.compare_exchange_strong(exp_tid, cur_tid, std::memory_order_acq_rel)) {
                pending.page_base = matched_page;
                pending.slot_idx = hit_slot;
                pending.was_write = is_write;
                pending.offending_rip = rip_now;
                ctx->EFlags |= 0x100U;
                mark_veh_handled_code(exc_code);
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
        if (is_write && hit_slot >= 0 && !is_self_tid_authorized(cur_tid)) {
            page_guard_slots[hit_slot].last_rip.store(rip_now, std::memory_order_release);
            page_guard_slots[hit_slot].hits.fetch_add(1U, std::memory_order_relaxed);
            atomic_page_guard_hits.fetch_add(1ULL, std::memory_order_relaxed);
        }
        mark_veh_handled_code(exc_code);
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    if (exc_code == EXCEPTION_ACCESS_VIOLATION
            && info->ExceptionRecord->NumberParameters >= 2
            && info->ExceptionRecord->ExceptionInformation[0] == 1) {
        const auto fault_addr = static_cast<std::uintptr_t>(info->ExceptionRecord->ExceptionInformation[1]);
        std::uintptr_t matched_page = 0;
        std::int32_t hit_slot = -1;
        for (std::size_t i = 0; i < kMaxMetaspaceLocks; ++i) {
            const auto pb = metaspace_slots[i].page_base.load(std::memory_order_acquire);
            if (pb == 0 || fault_addr < pb || fault_addr >= pb + 0x1000) continue;
            matched_page = pb;
            const auto rb = metaspace_slots[i].range_base.load(std::memory_order_acquire);
            const auto rs = metaspace_slots[i].range_size.load(std::memory_order_acquire);
            if (rb != 0 && rs > 0 && fault_addr >= rb && fault_addr < rb + rs) {
                hit_slot = static_cast<std::int32_t>(i);
                break;
            }
        }
        if (matched_page == 0) {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        for (auto& pending : pending_pg_rearms) {
        if (pending.tid.load(std::memory_order_acquire) == cur_tid) {
            const std::uintptr_t pb = pending.page_base;
            const std::int32_t sidx = pending.slot_idx;
            const bool was_write = pending.was_write;
            const std::uintptr_t offending_rip = pending.offending_rip;
            pending.page_base = 0;
            pending.slot_idx = -1;
            pending.was_write = false;
            pending.offending_rip = 0;
            pending.tid.store(0, std::memory_order_release);
            if (was_write && sidx >= 0 && static_cast<std::size_t>(sidx) < kMaxPageGuardWatches
                    && !is_self_tid_authorized(cur_tid)) {
                auto& slot = page_guard_slots[sidx];
                const auto wa = slot.watch_addr.load(std::memory_order_acquire);
                const auto exp = slot.expected_val.load(std::memory_order_acquire);
                const auto w = slot.width.load(std::memory_order_acquire);
                const bool snap = slot.enforce_snapback.load(std::memory_order_acquire);
                slot.last_rip.store(offending_rip, std::memory_order_release);
                slot.hits.fetch_add(1U, std::memory_order_relaxed);
                atomic_page_guard_hits.fetch_add(1ULL, std::memory_order_relaxed);
                if (snap && wa != 0 && is_writable_ptr(wa, w == 8 ? 8 : 4)) {
                    if (w == 8) {
                        std::memcpy(reinterpret_cast<void*>(wa), &exp, sizeof(exp));
                    } else {
                        const auto v32 = static_cast<std::uint32_t>(exp);
                        std::memcpy(reinterpret_cast<void*>(wa), &v32, sizeof(v32));
                    }
                    atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                }
            }
            if (pb != 0) {
                bool still_armed = false;
                for (std::size_t i = 0; i < kMaxPageGuardWatches; ++i) {
                    if (page_guard_slots[i].page_base.load(std::memory_order_acquire) == pb) {
                        still_armed = true;
                        break;
                    }
                }
                if (still_armed) {
                    PVOID prot_base = reinterpret_cast<PVOID>(pb);
                    SIZE_T prot_sz = 0x1000;
                    ULONG old_prot = 0;
                    direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz,
                            PAGE_READWRITE | PAGE_GUARD, &old_prot);
                }
            }
            ctx->EFlags &= ~0x100U;
            ctx->Dr6 &= ~0x4000ULL;
            mark_veh_handled_code(exc_code);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    for (auto& pending : pending_ms_restores) {
            DWORD exp_tid = 0;
            if (pending.tid.compare_exchange_strong(exp_tid, cur_tid, std::memory_order_acq_rel)) {
                pending.page_base = matched_page;
                pending.slot_idx = hit_slot;
                PVOID prot_base = reinterpret_cast<PVOID>(matched_page);
                SIZE_T prot_sz = 0x1000;
                ULONG old_prot = 0;
                direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz,
                        PAGE_READWRITE, &old_prot);
                if (hit_slot >= 0) {
                    atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                    if (!is_self_tid_authorized(cur_tid) && !is_protected_tid(cur_tid)) {
                        if (is_foreign_or_anon_exec(static_cast<std::uintptr_t>(ctx->Rip))
                                || find_foreign_caller_on_stack(ctx->Rsp) != 0) {
                            record_rogue_strike(cur_tid, 2U);
                        }
                    }
                }
                ctx->EFlags |= 0x100U;
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }

    if (exc_code != EXCEPTION_SINGLE_STEP) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    for (auto& pending : pending_pg_rearms) {
        if (pending.tid.load(std::memory_order_acquire) == cur_tid) {
            const std::uintptr_t pb = pending.page_base;
            const std::int32_t sidx = pending.slot_idx;
            const bool was_write = pending.was_write;
            const std::uintptr_t offending_rip = pending.offending_rip;
            pending.page_base = 0;
            pending.slot_idx = -1;
            pending.was_write = false;
            pending.offending_rip = 0;
            pending.tid.store(0, std::memory_order_release);
            if (was_write && sidx >= 0 && static_cast<std::size_t>(sidx) < kMaxPageGuardWatches
                    && !is_self_tid_authorized(cur_tid)) {
                auto& slot = page_guard_slots[sidx];
                const auto wa = slot.watch_addr.load(std::memory_order_acquire);
                const auto exp = slot.expected_val.load(std::memory_order_acquire);
                const auto w = slot.width.load(std::memory_order_acquire);
                const bool snap = slot.enforce_snapback.load(std::memory_order_acquire);
                slot.last_rip.store(offending_rip, std::memory_order_release);
                slot.hits.fetch_add(1U, std::memory_order_relaxed);
                atomic_page_guard_hits.fetch_add(1ULL, std::memory_order_relaxed);
                if (snap && wa != 0 && is_writable_ptr(wa, w == 8 ? 8 : 4)) {
                    if (w == 8) {
                        std::memcpy(reinterpret_cast<void*>(wa), &exp, sizeof(exp));
                    } else {
                        const auto v32 = static_cast<std::uint32_t>(exp);
                        std::memcpy(reinterpret_cast<void*>(wa), &v32, sizeof(v32));
                    }
                    atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                }
            }
            if (pb != 0) {
                bool still_armed = false;
                for (std::size_t i = 0; i < kMaxPageGuardWatches; ++i) {
                    if (page_guard_slots[i].page_base.load(std::memory_order_acquire) == pb) {
                        still_armed = true;
                        break;
                    }
                }
                if (still_armed) {
                    PVOID prot_base = reinterpret_cast<PVOID>(pb);
                    SIZE_T prot_sz = 0x1000;
                    ULONG old_prot = 0;
                    direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz,
                            PAGE_READWRITE | PAGE_GUARD, &old_prot);
                }
            }
            ctx->EFlags &= ~0x100U;
            ctx->Dr6 &= ~0x4000ULL;
            mark_veh_handled_code(exc_code);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    for (auto& pending : pending_ms_restores) {
        if (pending.tid.load(std::memory_order_acquire) == cur_tid) {
            const std::uintptr_t pb = pending.page_base;
            const std::int32_t sidx = pending.slot_idx;
            pending.page_base = 0;
            pending.slot_idx = -1;
            pending.tid.store(0, std::memory_order_release);
            if (sidx >= 0 && static_cast<std::size_t>(sidx) < kMaxMetaspaceLocks) {
                const auto& slot = metaspace_slots[sidx];
                const auto rb = slot.range_base.load(std::memory_order_acquire);
                const auto sl = slot.snap_len.load(std::memory_order_acquire);
                if (rb != 0 && sl > 0 && sl <= slot.snapshot.size() && is_writable_ptr(rb, sl)) {
                    std::memcpy(reinterpret_cast<void*>(rb), slot.snapshot.data(), sl);
                }
            }
            if (pb != 0) {
                PVOID prot_base = reinterpret_cast<PVOID>(pb);
                SIZE_T prot_sz = 0x1000;
                ULONG old_prot = 0;
                direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz,
                        PAGE_READONLY, &old_prot);
            }
            ctx->EFlags &= ~0x100U;
            ctx->Dr6 &= ~0x4000ULL;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    // Do not intercept debugger single-step (BS bit 14) unless a DR0-DR3 condition also fired.
    if ((ctx->Dr6 & 0x4000ULL) != 0 && (ctx->Dr6 & 0xFULL) == 0) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const auto rip = static_cast<std::uintptr_t>(ctx->Rip);
    const auto dr0 = dr0_protect_addr.load(std::memory_order_acquire);
    const auto dr1 = dr1_write_addr.load(std::memory_order_acquire);
    const auto dr2 = dr2_setctx_addr.load(std::memory_order_acquire);
    std::uintptr_t dr3 = 0;
    DWORD64 dr3_rw_len = 0;
    std::uint8_t t_mode = 0;
    effective_dr3_slot(&dr3, &dr3_rw_len, &t_mode);

    const bool dr3_tactical_hit = (t_mode != 0) && ((ctx->Dr6 & 0x8ULL) != 0);
    if (dr3_tactical_hit) {
        ctx->Dr6 &= ~0x8ULL;
        atomic_dr_hits.fetch_add(1, std::memory_order_relaxed);
        if (t_mode == 1) {
            snap_back_watched_word(dr3, tactical_expected.load(std::memory_order_acquire),
                    tactical_width.load(std::memory_order_acquire), &atomic_tactical_hits);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if (t_mode == 3) {
            if (!gc_in_progress.load(std::memory_order_acquire)
                    && !holder_needs_rearm.load(std::memory_order_acquire)) {
                snap_back_watched_word(dr3, holder_expected.load(std::memory_order_acquire),
                        holder_width.load(std::memory_order_acquire), &atomic_holder_dr_saves);
            }
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        const std::uint64_t expected_val = tactical_expected.load(std::memory_order_acquire);
        if (t_mode == 2 && rip == dr3 && is_readable_ptr(ctx->Rsp, sizeof(std::uintptr_t))) {
            std::uintptr_t return_ip = 0;
            std::memcpy(&return_ip, reinterpret_cast<const void*>(ctx->Rsp), sizeof(return_ip));
            ctx->Rax = expected_val;
            ctx->Rip = return_ip;
            ctx->Rsp += sizeof(std::uintptr_t);
            atomic_tactical_hits.fetch_add(1, std::memory_order_relaxed);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    if ((ctx->Dr6 & 0x8ULL) != 0 && t_mode == 0 && (ctx->Dr7 & (3ULL << 28)) != 0) {
        ctx->Dr3 = dr3;
        ctx->Dr7 &= ~((1ULL << 6) | (0xFULL << 28));
        if (dr3 != 0) ctx->Dr7 |= (1ULL << 6);
        ctx->Dr6 &= ~0x8ULL;
        ctx->EFlags |= 0x10000U;
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    if (rip != dr0 && rip != dr1 && rip != dr2 && (t_mode != 0 || rip != dr3)) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    atomic_dr_hits.fetch_add(1, std::memory_order_relaxed);
    const bool is_self_process = (ctx->Rcx == static_cast<DWORD64>(-1));
    const bool is_authorized_tid = is_self_tid_authorized(GetCurrentThreadId());

    if (rip == dr0 && is_self_process) {
        // NtProtectVirtualMemory(ProcessHandle[rcx], PVOID* BaseAddress[rdx], PSIZE_T RegionSize[r8], ...)
        std::uintptr_t target_base = 0;
        std::size_t target_size = 0;
        if (is_readable_ptr(static_cast<std::uintptr_t>(ctx->Rdx), sizeof(target_base))) {
            std::memcpy(&target_base, reinterpret_cast<const void*>(ctx->Rdx), sizeof(target_base));
        }
        if (is_readable_ptr(static_cast<std::uintptr_t>(ctx->R8), sizeof(target_size))) {
            std::memcpy(&target_size, reinterpret_cast<const void*>(ctx->R8), sizeof(target_size));
        }
        bool block = overlaps_core(target_base, target_size)
                || (!is_authorized_tid && (overlaps_jvm_ro(target_base, target_size)
                        || overlaps_metaspace_ro(target_base, target_size)));
        std::uintptr_t caller_ip = 0;
        const bool track_caller = !is_authorized_tid && !is_protected_tid(cur_tid);
        if (!block && track_caller && target_base >= 0x10000) {
            const DWORD req_prot = static_cast<DWORD>(ctx->R9 & 0xFFU);
            const bool requests_access = req_prot == PAGE_READONLY || req_prot == PAGE_READWRITE
                    || req_prot == PAGE_WRITECOPY || req_prot == PAGE_EXECUTE_READ
                    || req_prot == PAGE_EXECUTE_READWRITE || req_prot == PAGE_EXECUTE_WRITECOPY;
            if (requests_access) {
                MEMORY_BASIC_INFORMATION tgt_mbi{};
                if (VirtualQuery(reinterpret_cast<LPCVOID>(target_base), &tgt_mbi, sizeof(tgt_mbi)) == sizeof(tgt_mbi)
                        && tgt_mbi.State == MEM_COMMIT && tgt_mbi.Type == MEM_PRIVATE
                        && (tgt_mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
                    caller_ip = find_foreign_caller_on_stack(ctx->Rsp);
                    if (caller_ip != 0) {
                        block = true;
                    }
                }
            }
        }
        if (block) {
            if (track_caller) {
                if (caller_ip == 0) {
                    caller_ip = find_foreign_caller_on_stack(ctx->Rsp);
                }
                if (caller_ip == 0 && is_readable_ptr(ctx->Rsp, sizeof(caller_ip))) {
                    std::memcpy(&caller_ip, reinterpret_cast<const void*>(ctx->Rsp), sizeof(caller_ip));
                }
                const bool from_foreign = (caller_ip != 0 && is_foreign_or_anon_exec(caller_ip));
                if (from_foreign) {
                    const auto strikes = record_rogue_strike(cur_tid, 2U);
                    const auto freeze_stub = direct_syscall::acquire_sandbox_sleep_stub();
                    if (strikes >= 4U && freeze_stub != 0 && ip_in_foreign_mod(caller_ip)) {
                        atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                        ctx->Rip = freeze_stub;
                        ctx->EFlags &= ~0x10100U;
                        return EXCEPTION_CONTINUE_EXECUTION;
                    }
                }
            }
            if (deny_syscall_stub(ctx)) {
                atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
    } else if (rip == dr1 && is_self_process) {
        // NtWriteVirtualMemory(ProcessHandle[rcx], PVOID BaseAddress[rdx], PVOID Buffer[r8], ULONG Size[r9])
        const auto target_base = static_cast<std::uintptr_t>(ctx->Rdx);
        const auto target_size = static_cast<std::size_t>(ctx->R9);
        const bool block = overlaps_core(target_base, target_size)
                || (!is_authorized_tid && (overlaps_jvm_ro(target_base, target_size)
                        || overlaps_metaspace_ro(target_base, target_size)));
        if (block) {
            const bool track_caller = !is_authorized_tid && !is_protected_tid(cur_tid);
            if (track_caller) {
                std::uintptr_t caller_ip = find_foreign_caller_on_stack(ctx->Rsp);
                if (caller_ip == 0 && is_readable_ptr(ctx->Rsp, sizeof(caller_ip))) {
                    std::memcpy(&caller_ip, reinterpret_cast<const void*>(ctx->Rsp), sizeof(caller_ip));
                }
                const bool from_foreign = (caller_ip != 0 && is_foreign_or_anon_exec(caller_ip));
                if (from_foreign) {
                    const auto strikes = record_rogue_strike(cur_tid, 2U);
                    const auto freeze_stub = direct_syscall::acquire_sandbox_sleep_stub();
                    if (strikes >= 4U && freeze_stub != 0 && ip_in_foreign_mod(caller_ip)) {
                        atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                        ctx->Rip = freeze_stub;
                        ctx->EFlags &= ~0x10100U;
                        return EXCEPTION_CONTINUE_EXECUTION;
                    }
                }
            }
            if (deny_syscall_stub(ctx)) {
                atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
    } else if (rip == dr2 && !is_authorized_tid) {
        // NtSetContextThread(HANDLE ThreadHandle[rcx], PCONTEXT Context[rdx])
        const auto ctx_addr = static_cast<std::uintptr_t>(ctx->Rdx);
        if (is_readable_ptr(ctx_addr, offsetof(CONTEXT, Dr7) + sizeof(DWORD64))) {
            DWORD flags = 0;
            std::memcpy(&flags, reinterpret_cast<const void*>(ctx_addr + offsetof(CONTEXT, ContextFlags)), sizeof(flags));
            if ((flags & 0x10U) != 0) {
                DWORD64 in_dr0 = 0;
                DWORD64 in_dr1 = 0;
                DWORD64 in_dr2 = 0;
                DWORD64 in_dr3 = 0;
                DWORD64 in_dr7 = 0;
                std::memcpy(&in_dr0, reinterpret_cast<const void*>(ctx_addr + offsetof(CONTEXT, Dr0)), sizeof(in_dr0));
                std::memcpy(&in_dr1, reinterpret_cast<const void*>(ctx_addr + offsetof(CONTEXT, Dr1)), sizeof(in_dr1));
                std::memcpy(&in_dr2, reinterpret_cast<const void*>(ctx_addr + offsetof(CONTEXT, Dr2)), sizeof(in_dr2));
                std::memcpy(&in_dr3, reinterpret_cast<const void*>(ctx_addr + offsetof(CONTEXT, Dr3)), sizeof(in_dr3));
                std::memcpy(&in_dr7, reinterpret_cast<const void*>(ctx_addr + offsetof(CONTEXT, Dr7)), sizeof(in_dr7));
                const DWORD64 req_enable = (dr0 ? 1ULL : 0ULL) | (dr1 ? 4ULL : 0ULL)
                        | (dr2 ? 16ULL : 0ULL) | (dr3 ? 64ULL : 0ULL);
                if (in_dr0 != dr0 || in_dr1 != dr1 || in_dr2 != dr2 || in_dr3 != dr3
                        || (in_dr7 & req_enable) != req_enable
                        || (in_dr7 & (0xFULL << 28)) != dr3_rw_len) {
                    if (!is_protected_tid(cur_tid) && find_foreign_caller_on_stack(ctx->Rsp) != 0) {
                        record_rogue_strike(cur_tid, 2U);
                    }
                    if (deny_syscall_stub(ctx)) {
                        atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                        return EXCEPTION_CONTINUE_EXECUTION;
                    }
                }
            }
        }
    } else if (rip == dr3 && t_mode == 0) {
        if (dr3_is_antidebug.load(std::memory_order_acquire)) {
            if (deny_syscall_stub(ctx)) {
                atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        } else if (!is_authorized_tid && ctx->Rcx != static_cast<DWORD64>(-2) && ctx->Rcx != 0) {
            // NtTerminateThread(HANDLE ThreadHandle[rcx], NTSTATUS ExitStatus[rdx])
            const DWORD target_tid = GetThreadId(reinterpret_cast<HANDLE>(ctx->Rcx));
            const bool unverified_term_handle = (target_tid == 0 && GetLastError() == ERROR_ACCESS_DENIED);
            if (unverified_term_handle || is_protected_tid(target_tid)) {
                if (!is_protected_tid(cur_tid) && find_foreign_caller_on_stack(ctx->Rsp) != 0) {
                    record_rogue_strike(cur_tid, 2U);
                }
                if (deny_syscall_stub(ctx)) {
                    atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                    return EXCEPTION_CONTINUE_EXECUTION;
                }
            }
        }
    }

    ctx->EFlags |= 0x10000U;  // Resume Flag skips cleanly past the hardware breakpoint.
    mark_veh_handled_code(exc_code);
    return EXCEPTION_CONTINUE_EXECUTION;
}

LONG CALLBACK portal_vch_handler_impl(PEXCEPTION_POINTERS info) {
    if (info == nullptr || info->ExceptionRecord == nullptr || info->ContextRecord == nullptr) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const DWORD exc_code = info->ExceptionRecord->ExceptionCode;
    if (consume_veh_handled_code(exc_code)) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (guard_shutting_down.load(std::memory_order_acquire)
            || !guard_active.load(std::memory_order_acquire)) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const DWORD cur_tid = GetCurrentThreadId();
    CONTEXT* ctx = info->ContextRecord;
    bool needs_recovery = false;
    if (exc_code == EXCEPTION_SINGLE_STEP) {
        for (const auto& pending : pending_pg_rearms) {
            if (pending.tid.load(std::memory_order_acquire) == cur_tid) {
                needs_recovery = true;
                break;
            }
        }
        if (!needs_recovery) {
            for (const auto& pending : pending_ms_restores) {
                if (pending.tid.load(std::memory_order_acquire) == cur_tid) {
                    needs_recovery = true;
                    break;
                }
            }
        }
        if (!needs_recovery && (ctx->Dr6 & 0xFULL) != 0) {
            const auto rip = static_cast<std::uintptr_t>(ctx->Rip);
            if ((ctx->Dr6 & 0x8ULL) != 0 && tactical_mode.load(std::memory_order_acquire) != 0) {
                needs_recovery = true;
            } else if (rip == dr0_protect_addr.load(std::memory_order_acquire)
                    || rip == dr1_write_addr.load(std::memory_order_acquire)
                    || rip == dr2_setctx_addr.load(std::memory_order_acquire)) {
                needs_recovery = true;
            }
        }
    } else if (exc_code == STATUS_GUARD_PAGE_VIOLATION
            && info->ExceptionRecord->NumberParameters >= 2) {
        const auto page_base = static_cast<std::uintptr_t>(info->ExceptionRecord->ExceptionInformation[1]) & ~0xFFFULL;
        for (const auto& slot : page_guard_slots) {
            if (slot.page_base.load(std::memory_order_acquire) == page_base) {
                needs_recovery = true;
                break;
            }
        }
    }
    if (!needs_recovery) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const LONG rc = portal_veh_handler(info);
    if (rc == EXCEPTION_CONTINUE_EXECUTION) {
        consume_veh_handled_code(exc_code);
        atomic_vch_recoveries.fetch_add(1U, std::memory_order_relaxed);
    }
    return rc;
}

}  // namespace

namespace internal {

LONG CALLBACK portal_veh_handler(PEXCEPTION_POINTERS info) {
    return noc::platform::portal_veh_handler(info);
}

LONG CALLBACK portal_vch_handler(PEXCEPTION_POINTERS info) {
    return noc::platform::portal_vch_handler_impl(info);
}

void suspend_repeat_rogue_strikers() {
    noc::platform::suspend_repeat_rogue_strikers();
}

void cache_loadlib_routines_locked() {
    noc::platform::cache_loadlib_routines_locked();
}

void install_detour_guards_locked(HMODULE ntdll, bool guard_term, bool guard_thread, bool guard_inj) {
    if (guard_term) {
        if (ntdll != nullptr && !nt_term_proc_detour.patched) {
            void* ntp = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtTerminateProcess"));
            detour::install_detour(ntp, reinterpret_cast<void*>(&hooked_nt_terminate_process),
                    &nt_term_proc_detour, false, nullptr);
        }
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        if (k32 != nullptr && !k32_exit_proc_detour.patched) {
            void* ep = reinterpret_cast<void*>(GetProcAddress(k32, "ExitProcess"));
            detour::install_detour(ep, reinterpret_cast<void*>(&hooked_exit_process),
                    &k32_exit_proc_detour, true, &inline_orig_exit_process);
        }
    }
    if (guard_thread && ntdll != nullptr) {
        if (!nt_suspend_thread_detour.patched) {
            void* nst = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtSuspendThread"));
            detour::install_detour(nst, reinterpret_cast<void*>(&hooked_nt_suspend_thread),
                    &nt_suspend_thread_detour, false, nullptr);
        }
        if (!nt_open_thread_detour.patched) {
            void* notp = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtOpenThread"));
            detour::install_detour(notp, reinterpret_cast<void*>(&hooked_nt_open_thread),
                    &nt_open_thread_detour, false, nullptr);
        }
    }
    if (guard_inj && ntdll != nullptr) {
        if (!nt_create_thread_ex_detour.patched
                && direct_syscall::stub_address(direct_syscall::SyscallId::NtCreateThreadEx) != 0) {
            void* ncte = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtCreateThreadEx"));
            detour::install_detour(ncte, reinterpret_cast<void*>(&hooked_nt_create_thread_ex),
                    &nt_create_thread_ex_detour, false, nullptr);
        }
        if (!nt_queue_apc_detour.patched
                && direct_syscall::stub_address(direct_syscall::SyscallId::NtQueueApcThread) != 0) {
            void* nqat = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtQueueApcThread"));
            detour::install_detour(nqat, reinterpret_cast<void*>(&hooked_nt_queue_apc_thread),
                    &nt_queue_apc_detour, false, nullptr);
        }
        if (!nt_write_vm_detour.patched
                && direct_syscall::stub_address(direct_syscall::SyscallId::NtWriteVirtualMemory) != 0) {
            void* nwvm = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtWriteVirtualMemory"));
            detour::install_detour(nwvm, reinterpret_cast<void*>(&hooked_nt_write_virtual_memory),
                    &nt_write_vm_detour, false, nullptr);
        }
        if (!nt_alloc_vm_detour.patched
                && direct_syscall::stub_address(direct_syscall::SyscallId::NtAllocateVirtualMemory) != 0) {
            void* navm = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtAllocateVirtualMemory"));
            detour::install_detour(navm, reinterpret_cast<void*>(&hooked_nt_allocate_virtual_memory),
                    &nt_alloc_vm_detour, false, nullptr);
        }
    }
}

void restore_detour_guards_locked() {
    detour::remove_detour(&k32_exit_proc_detour);
    inline_orig_exit_process.store(nullptr, std::memory_order_release);
    detour::remove_detour(&nt_term_proc_detour);
    detour::remove_detour(&nt_open_thread_detour);
    detour::remove_detour(&nt_suspend_thread_detour);
    detour::remove_detour(&nt_create_thread_ex_detour);
    detour::remove_detour(&nt_queue_apc_detour);
    detour::remove_detour(&nt_write_vm_detour);
    detour::remove_detour(&nt_alloc_vm_detour);
}

bool is_detoured_stub_addr(const void* addr) {
    return detour::is_detoured_target(addr);
}

void verify_all_detours_locked() {
    detour::InlineDetour* slots[] = {
        &nt_term_proc_detour,
        &k32_exit_proc_detour,
        &nt_suspend_thread_detour,
        &nt_open_thread_detour,
        &nt_create_thread_ex_detour,
        &nt_queue_apc_detour,
        &nt_write_vm_detour,
        &nt_alloc_vm_detour,
    };
    for (auto* s : slots) {
        if (detour::verify_and_heal_detour(s)) {
            ++metrics.ntdll_tamper_count;
        }
    }
}

}  // namespace internal
}  // namespace noc::platform

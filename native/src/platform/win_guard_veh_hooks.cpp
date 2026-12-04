#include "win_guard_internal.hpp"
#include "noc/direct_syscall.hpp"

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
using noc::platform::internal::metaspace_slots;
using noc::platform::internal::metrics;
using noc::platform::internal::overlaps_core;
using noc::platform::internal::overlaps_jvm_ro;
using noc::platform::internal::overlaps_metaspace_ro;
using noc::platform::internal::pending_ms_restores;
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

struct TermPatchSlot {
    void* target{nullptr};
    unsigned char orig_bytes[16]{};
    bool patched{false};
};

TermPatchSlot nt_term_proc_patch{};
TermPatchSlot k32_exit_proc_patch{};
TermPatchSlot nt_suspend_thread_patch{};
TermPatchSlot nt_open_thread_patch{};
TermPatchSlot nt_create_thread_ex_patch{};
TermPatchSlot nt_queue_apc_patch{};
TermPatchSlot nt_write_vm_patch{};
TermPatchSlot nt_alloc_vm_patch{};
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

void restore_12byte_jump(TermPatchSlot* slot);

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
    restore_12byte_jump(&k32_exit_proc_patch);
    if (k32_exit_proc_patch.target != nullptr) {
        reinterpret_cast<VOID(WINAPI*)(UINT)>(k32_exit_proc_patch.target)(exit_code);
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

void verify_12byte_detour_locked(TermPatchSlot* slot, void* detour) {
    if (slot == nullptr || !slot->patched || slot->target == nullptr || detour == nullptr) return;
    unsigned char expected[12]{};
    expected[0] = 0x48;
    expected[1] = 0xB8;
    const auto dst = reinterpret_cast<std::uintptr_t>(detour);
    std::memcpy(expected + 2, &dst, sizeof(dst));
    expected[10] = 0xFF;
    expected[11] = 0xE0;
    if (!is_readable_ptr(reinterpret_cast<std::uintptr_t>(slot->target), sizeof(expected))
            || std::memcmp(slot->target, expected, sizeof(expected)) == 0) {
        return;
    }
    ScopedSelfProtect auth;
    PVOID prot_base = slot->target;
    SIZE_T prot_sz = sizeof(expected);
    ULONG old_prot = 0;
    if (direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz,
            PAGE_EXECUTE_READWRITE, &old_prot) >= 0) {
        std::memcpy(slot->target, expected, sizeof(expected));
        FlushInstructionCache(GetCurrentProcess(), slot->target, sizeof(expected));
        prot_base = slot->target;
        prot_sz = sizeof(expected);
        direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz, old_prot, &old_prot);
        ++metrics.ntdll_tamper_count;
    }
}

bool patch_12byte_jump(void* target, void* detour, TermPatchSlot* slot) {
    if (target == nullptr || detour == nullptr || slot == nullptr || slot->patched) return false;
    if (!is_readable_ptr(reinterpret_cast<std::uintptr_t>(target), 16)) return false;
    std::memcpy(slot->orig_bytes, target, sizeof(slot->orig_bytes));
    slot->target = target;
    unsigned char stub[12]{};
    stub[0] = 0x48;
    stub[1] = 0xB8;
    const auto dst = reinterpret_cast<std::uintptr_t>(detour);
    std::memcpy(stub + 2, &dst, sizeof(dst));
    stub[10] = 0xFF;
    stub[11] = 0xE0;
    ScopedSelfProtect auth;
    PVOID prot_base = target;
    SIZE_T prot_sz = sizeof(stub);
    ULONG old_prot = 0;
    if (direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz,
            PAGE_EXECUTE_READWRITE, &old_prot) < 0) {
        return false;
    }
    std::memcpy(target, stub, sizeof(stub));
    FlushInstructionCache(GetCurrentProcess(), target, sizeof(stub));
    prot_base = target;
    prot_sz = sizeof(stub);
    direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz, old_prot, &old_prot);
    slot->patched = true;
    return true;
}

void restore_12byte_jump(TermPatchSlot* slot) {
    if (slot == nullptr || !slot->patched || slot->target == nullptr) return;
    ScopedSelfProtect auth;
    PVOID prot_base = slot->target;
    SIZE_T prot_sz = sizeof(slot->orig_bytes);
    ULONG old_prot = 0;
    if (direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz,
            PAGE_EXECUTE_READWRITE, &old_prot) >= 0) {
        std::memcpy(slot->target, slot->orig_bytes, sizeof(slot->orig_bytes));
        FlushInstructionCache(GetCurrentProcess(), slot->target, sizeof(slot->orig_bytes));
        prot_base = slot->target;
        prot_sz = sizeof(slot->orig_bytes);
        direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz, old_prot, &old_prot);
    }
    slot->patched = false;
}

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
    return EXCEPTION_CONTINUE_EXECUTION;
}

}  // namespace

namespace internal {

LONG CALLBACK portal_veh_handler(PEXCEPTION_POINTERS info) {
    return noc::platform::portal_veh_handler(info);
}

void suspend_repeat_rogue_strikers() {
    noc::platform::suspend_repeat_rogue_strikers();
}

void cache_loadlib_routines_locked() {
    noc::platform::cache_loadlib_routines_locked();
}

void install_detour_guards_locked(HMODULE ntdll, bool guard_term, bool guard_thread, bool guard_inj) {
    if (guard_term) {
        if (ntdll != nullptr && !nt_term_proc_patch.patched) {
            void* ntp = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtTerminateProcess"));
            patch_12byte_jump(ntp, reinterpret_cast<void*>(&hooked_nt_terminate_process), &nt_term_proc_patch);
        }
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        if (k32 != nullptr && !k32_exit_proc_patch.patched) {
            void* ep = reinterpret_cast<void*>(GetProcAddress(k32, "ExitProcess"));
            patch_12byte_jump(ep, reinterpret_cast<void*>(&hooked_exit_process), &k32_exit_proc_patch);
        }
    }
    if (guard_thread && ntdll != nullptr) {
        if (!nt_suspend_thread_patch.patched) {
            void* nst = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtSuspendThread"));
            patch_12byte_jump(nst, reinterpret_cast<void*>(&hooked_nt_suspend_thread), &nt_suspend_thread_patch);
        }
        if (!nt_open_thread_patch.patched) {
            void* notp = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtOpenThread"));
            patch_12byte_jump(notp, reinterpret_cast<void*>(&hooked_nt_open_thread), &nt_open_thread_patch);
        }
    }
    if (guard_inj && ntdll != nullptr) {
        if (!nt_create_thread_ex_patch.patched
                && direct_syscall::stub_address(direct_syscall::SyscallId::NtCreateThreadEx) != 0) {
            void* ncte = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtCreateThreadEx"));
            patch_12byte_jump(ncte, reinterpret_cast<void*>(&hooked_nt_create_thread_ex), &nt_create_thread_ex_patch);
        }
        if (!nt_queue_apc_patch.patched
                && direct_syscall::stub_address(direct_syscall::SyscallId::NtQueueApcThread) != 0) {
            void* nqat = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtQueueApcThread"));
            patch_12byte_jump(nqat, reinterpret_cast<void*>(&hooked_nt_queue_apc_thread), &nt_queue_apc_patch);
        }
        if (!nt_write_vm_patch.patched
                && direct_syscall::stub_address(direct_syscall::SyscallId::NtWriteVirtualMemory) != 0) {
            void* nwvm = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtWriteVirtualMemory"));
            patch_12byte_jump(nwvm, reinterpret_cast<void*>(&hooked_nt_write_virtual_memory), &nt_write_vm_patch);
        }
        if (!nt_alloc_vm_patch.patched
                && direct_syscall::stub_address(direct_syscall::SyscallId::NtAllocateVirtualMemory) != 0) {
            void* navm = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtAllocateVirtualMemory"));
            patch_12byte_jump(navm, reinterpret_cast<void*>(&hooked_nt_allocate_virtual_memory), &nt_alloc_vm_patch);
        }
    }
}

void restore_detour_guards_locked() {
    restore_12byte_jump(&k32_exit_proc_patch);
    restore_12byte_jump(&nt_term_proc_patch);
    restore_12byte_jump(&nt_open_thread_patch);
    restore_12byte_jump(&nt_suspend_thread_patch);
    restore_12byte_jump(&nt_create_thread_ex_patch);
    restore_12byte_jump(&nt_queue_apc_patch);
    restore_12byte_jump(&nt_write_vm_patch);
    restore_12byte_jump(&nt_alloc_vm_patch);
}

bool is_detoured_stub_addr(const void* addr) {
    return (nt_suspend_thread_patch.patched && addr == nt_suspend_thread_patch.target)
            || (nt_open_thread_patch.patched && addr == nt_open_thread_patch.target)
            || (nt_create_thread_ex_patch.patched && addr == nt_create_thread_ex_patch.target)
            || (nt_queue_apc_patch.patched && addr == nt_queue_apc_patch.target)
            || (nt_write_vm_patch.patched && addr == nt_write_vm_patch.target)
            || (nt_alloc_vm_patch.patched && addr == nt_alloc_vm_patch.target);
}

void verify_all_detours_locked() {
    verify_12byte_detour_locked(&nt_suspend_thread_patch, reinterpret_cast<void*>(&hooked_nt_suspend_thread));
    verify_12byte_detour_locked(&nt_open_thread_patch, reinterpret_cast<void*>(&hooked_nt_open_thread));
    verify_12byte_detour_locked(&nt_create_thread_ex_patch, reinterpret_cast<void*>(&hooked_nt_create_thread_ex));
    verify_12byte_detour_locked(&nt_queue_apc_patch, reinterpret_cast<void*>(&hooked_nt_queue_apc_thread));
    verify_12byte_detour_locked(&nt_write_vm_patch, reinterpret_cast<void*>(&hooked_nt_write_virtual_memory));
    verify_12byte_detour_locked(&nt_alloc_vm_patch, reinterpret_cast<void*>(&hooked_nt_allocate_virtual_memory));
}

}  // namespace internal
}  // namespace noc::platform

#pragma once

#include <cstddef>
#include <cstdint>
#include <windows.h>

namespace noc::direct_syscall {

enum class SyscallId : std::uint8_t {
    NtProtectVirtualMemory = 0,
    NtWriteVirtualMemory = 1,
    NtSetContextThread = 2,
    NtGetContextThread = 3,
    NtSuspendThread = 4,
    NtResumeThread = 5,
    NtTerminateThread = 6,
    NtQuerySystemInformation = 7,
    NtTerminateProcess = 8,
    NtOpenThread = 9,
    NtAllocateVirtualMemory = 10,
    NtCreateThreadEx = 11,
    NtQueueApcThread = 12,
    Count = 13
};

// Initializes clean KnownDlls / disk ntdll.dll SSN table and W^X-protected direct syscall stub page.
bool init();

// Returns true if clean ntdll SSNs and executable stub page are ready.
bool ready();

// Returns true if the syscall/leaf stub slab is backed by a dual-mapped RX/RW section.
bool is_dual_mapped();

// Returns extracted System Service Number for a syscall ID (-1 if unavailable).
std::int32_t ssn_of(SyscallId id);

// Returns address of the direct syscall x64 stub in RX memory (nullptr if unavailable).
std::uintptr_t stub_address(SyscallId id);

// Executes a benign NtQuerySystemInformation probe via direct syscall to verify live invocation.
LONG probe_query_basic_info();

// Direct-syscall wrappers (fall back to ntdll export only if clean stub unavailable).
LONG nt_protect_virtual_memory(HANDLE process, PVOID* base_address, PSIZE_T region_size,
        ULONG new_protect, PULONG old_protect);
LONG nt_suspend_thread(HANDLE thread, PULONG previous_suspend_count);
LONG nt_resume_thread(HANDLE thread, PULONG previous_suspend_count);
LONG nt_get_context_thread(HANDLE thread, PCONTEXT context);
LONG nt_set_context_thread(HANDLE thread, PCONTEXT context);
LONG nt_terminate_process(HANDLE process, LONG exit_status);
LONG nt_open_thread(PHANDLE thread_handle, ACCESS_MASK desired_access,
        PVOID object_attributes, PVOID client_id);
LONG nt_write_virtual_memory(HANDLE process, PVOID base_address, PVOID buffer,
        SIZE_T bytes_to_write, PSIZE_T bytes_written);
LONG nt_allocate_virtual_memory(HANDLE process, PVOID* base_address, ULONG_PTR zero_bits,
        PSIZE_T region_size, ULONG allocation_type, ULONG protect);
LONG nt_create_thread_ex(PHANDLE thread_handle, ACCESS_MASK desired_access, PVOID object_attributes,
        HANDLE process_handle, PVOID start_routine, PVOID argument, ULONG create_flags,
        SIZE_T zero_bits, SIZE_T stack_size, SIZE_T maximum_stack_size, PVOID attribute_list);
LONG nt_queue_apc_thread(HANDLE thread_handle, PVOID apc_routine,
        PVOID apc_arg1, PVOID apc_arg2, PVOID apc_arg3);

// Emits or reuses an RX x64 HotSpot leaf stub returning int32/bool (mov eax, imm32; ret) or float zero (xorps xmm0, xmm0; ret).
std::uintptr_t acquire_leaf_int_stub(std::int32_t value);
std::uintptr_t stub_address(SyscallId id);
bool stub_slab_range(std::uintptr_t* base_out, std::size_t* size_out);
std::uintptr_t acquire_leaf_float_zero_stub();
std::uintptr_t acquire_leaf_void_stub();
std::uintptr_t acquire_universal_jni_zero_stub();
std::uintptr_t acquire_sandbox_sleep_stub();

}  // namespace noc::direct_syscall

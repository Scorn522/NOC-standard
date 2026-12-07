#include "noc/direct_syscall.hpp"
#include "noc/dual_section.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <mutex>
#include <vector>

namespace noc::direct_syscall {
namespace {

constexpr std::size_t kSyscallCount = static_cast<std::size_t>(SyscallId::Count);
constexpr std::size_t kStubStride = 16;
constexpr std::size_t kSlabSize = 4096;
constexpr std::size_t kLeafOffset = 512;

struct SyscallEntry {
    const char* name;
    std::int32_t ssn{-1};
    std::uintptr_t stub{0};
};

std::mutex init_mutex;
std::atomic<bool> initialized{false};
std::atomic<bool> syscalls_ready{false};
platform::DualSection stub_section{};
std::uintptr_t stub_slab{0};
std::size_t leaf_cursor = kLeafOffset;

std::array<SyscallEntry, kSyscallCount> table = {{
    {"NtProtectVirtualMemory", -1, 0},
    {"NtWriteVirtualMemory", -1, 0},
    {"NtSetContextThread", -1, 0},
    {"NtGetContextThread", -1, 0},
    {"NtSuspendThread", -1, 0},
    {"NtResumeThread", -1, 0},
    {"NtTerminateThread", -1, 0},
    {"NtQuerySystemInformation", -1, 0},
    {"NtTerminateProcess", -1, 0},
    {"NtOpenThread", -1, 0},
    {"NtAllocateVirtualMemory", -1, 0},
    {"NtCreateThreadEx", -1, 0},
    {"NtQueueApcThread", -1, 0},
}};

std::uintptr_t void_stub_addr{0};
std::uintptr_t float_zero_stub_addr{0};
std::uintptr_t zero_int_stub_addr{0};
std::uintptr_t one_int_stub_addr{0};
std::uintptr_t sandbox_sleep_stub_addr{0};

bool rva_to_offset(std::uint32_t rva, const IMAGE_SECTION_HEADER* sections,
        std::uint16_t section_count, std::size_t image_size, bool mapped_va, std::size_t* out_offset) {
    if (mapped_va) {
        if (rva < image_size) {
            *out_offset = rva;
            return true;
        }
        return false;
    }
    if (rva < 0x1000 && rva < image_size) {
        *out_offset = rva;
        return true;
    }
    for (std::uint16_t i = 0; i < section_count; ++i) {
        const auto& sec = sections[i];
        const std::uint32_t span = std::max(sec.Misc.VirtualSize, sec.SizeOfRawData);
        if (rva >= sec.VirtualAddress && rva < sec.VirtualAddress + span) {
            const std::size_t delta = rva - sec.VirtualAddress;
            if (delta < sec.SizeOfRawData && sec.PointerToRawData + delta < image_size) {
                *out_offset = static_cast<std::size_t>(sec.PointerToRawData) + delta;
                return true;
            }
            return false;
        }
    }
    return false;
}

std::int32_t parse_ssn_from_disk_stub(const unsigned char* code, std::size_t avail);

bool extract_ssns_from_pe_bytes(const unsigned char* base, std::size_t size, bool mapped_va) {
    if (base == nullptr || size < sizeof(IMAGE_DOS_HEADER)) return false;
    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, base, sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0
            || static_cast<std::size_t>(dos.e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > size) {
        return false;
    }
    IMAGE_NT_HEADERS64 nt{};
    std::memcpy(&nt, base + dos.e_lfanew, sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE || nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        return false;
    }
    const std::size_t sec_off = static_cast<std::size_t>(dos.e_lfanew) + offsetof(IMAGE_NT_HEADERS64, OptionalHeader)
            + nt.FileHeader.SizeOfOptionalHeader;
    const std::uint16_t sec_count = nt.FileHeader.NumberOfSections;
    if (sec_off + sec_count * sizeof(IMAGE_SECTION_HEADER) > size) return false;
    const auto* sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(base + sec_off);

    const auto& exp_dir_entry = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_dir_entry.VirtualAddress == 0 || exp_dir_entry.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) return false;
    std::size_t exp_off = 0;
    if (!rva_to_offset(exp_dir_entry.VirtualAddress, sections, sec_count, size, mapped_va, &exp_off)
            || exp_off + sizeof(IMAGE_EXPORT_DIRECTORY) > size) {
        return false;
    }
    IMAGE_EXPORT_DIRECTORY exp{};
    std::memcpy(&exp, base + exp_off, sizeof(exp));

    std::size_t names_off = 0, ords_off = 0, funcs_off = 0;
    if (!rva_to_offset(exp.AddressOfNames, sections, sec_count, size, mapped_va, &names_off)
            || !rva_to_offset(exp.AddressOfNameOrdinals, sections, sec_count, size, mapped_va, &ords_off)
            || !rva_to_offset(exp.AddressOfFunctions, sections, sec_count, size, mapped_va, &funcs_off)) {
        return false;
    }
    if (names_off + static_cast<std::size_t>(exp.NumberOfNames) * 4 > size
            || ords_off + static_cast<std::size_t>(exp.NumberOfNames) * 2 > size
            || funcs_off + static_cast<std::size_t>(exp.NumberOfFunctions) * 4 > size) {
        return false;
    }

    std::size_t found = 0;
    for (DWORD i = 0; i < exp.NumberOfNames; ++i) {
        DWORD name_rva = 0;
        std::memcpy(&name_rva, base + names_off + i * 4, sizeof(name_rva));
        std::size_t n_off = 0;
        if (!rva_to_offset(name_rva, sections, sec_count, size, mapped_va, &n_off)) continue;
        const char* sym = reinterpret_cast<const char*>(base + n_off);
        const std::size_t max_len = size - n_off;
        if (::strnlen(sym, std::min<std::size_t>(max_len, 64)) >= 64) continue;
        for (auto& entry : table) {
            if (entry.ssn >= 0 || std::strcmp(sym, entry.name) != 0) continue;
            WORD ord = 0;
            std::memcpy(&ord, base + ords_off + i * 2, sizeof(ord));
            if (ord >= exp.NumberOfFunctions) break;
            DWORD fn_rva = 0;
            std::memcpy(&fn_rva, base + funcs_off + ord * 4, sizeof(fn_rva));
            std::size_t fn_off = 0;
            if (rva_to_offset(fn_rva, sections, sec_count, size, mapped_va, &fn_off) && fn_off < size) {
                entry.ssn = parse_ssn_from_disk_stub(base + fn_off, size - fn_off);
                if (entry.ssn >= 0) ++found;
            }
            break;
        }
    }
    return found >= 4;
}

bool extract_ssns_from_known_dlls() {
    struct NativeUnicodeStr {
        USHORT Length;
        USHORT MaximumLength;
        PWSTR Buffer;
    };
    struct NativeObjAttrs {
        ULONG Length;
        HANDLE RootDirectory;
        NativeUnicodeStr* ObjectName;
        ULONG Attributes;
        PVOID SecurityDescriptor;
        PVOID SecurityQualityOfService;
    };
    using NtOpenSectionFn = LONG(NTAPI*)(PHANDLE, ACCESS_MASK, NativeObjAttrs*);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (ntdll == nullptr) return false;
    auto nt_open_section = reinterpret_cast<NtOpenSectionFn>(GetProcAddress(ntdll, "NtOpenSection"));
    if (nt_open_section == nullptr) return false;

    static constexpr wchar_t kKnownPath[] = L"\\KnownDlls\\ntdll.dll";
    NativeUnicodeStr ustr{
        static_cast<USHORT>(sizeof(kKnownPath) - sizeof(wchar_t)),
        static_cast<USHORT>(sizeof(kKnownPath)),
        const_cast<wchar_t*>(kKnownPath)
    };
    NativeObjAttrs oa{sizeof(NativeObjAttrs), nullptr, &ustr, 0x00000040U /* OBJ_CASE_INSENSITIVE */, nullptr, nullptr};
    HANDLE section = nullptr;
    if (nt_open_section(&section, SECTION_MAP_READ, &oa) < 0 || section == nullptr) {
        return false;
    }
    void* view = MapViewOfFile(section, FILE_MAP_READ, 0, 0, 0);
    bool ok = false;
    if (view != nullptr) {
        const auto view_base = reinterpret_cast<std::uintptr_t>(view);
        IMAGE_DOS_HEADER dos{};
        std::memcpy(&dos, view, sizeof(dos));
        if (dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew > 0 && dos.e_lfanew < 0x1000) {
            IMAGE_NT_HEADERS64 nt{};
            std::memcpy(&nt, reinterpret_cast<const void*>(view_base + dos.e_lfanew), sizeof(nt));
            if (nt.Signature == IMAGE_NT_SIGNATURE && nt.OptionalHeader.SizeOfImage > 0) {
                ok = extract_ssns_from_pe_bytes(reinterpret_cast<const unsigned char*>(view),
                        nt.OptionalHeader.SizeOfImage, true);
            }
        }
        UnmapViewOfFile(view);
    }
    CloseHandle(section);
    return ok;
}

bool read_clean_ntdll(std::vector<unsigned char>* out_bytes) {
    wchar_t sys_dir[MAX_PATH]{};
    const UINT dir_len = GetSystemDirectoryW(sys_dir, MAX_PATH);
    if (dir_len == 0 || dir_len + 12 >= MAX_PATH) return false;
    std::wstring path(sys_dir, dir_len);
    path += L"\\ntdll.dll";
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(file, &sz) || sz.QuadPart <= 4096 || sz.QuadPart > 32 * 1024 * 1024) {
        CloseHandle(file);
        return false;
    }
    out_bytes->resize(static_cast<std::size_t>(sz.QuadPart));
    DWORD read = 0;
    const BOOL ok = ReadFile(file, out_bytes->data(), static_cast<DWORD>(out_bytes->size()), &read, nullptr);
    CloseHandle(file);
    return ok && read == out_bytes->size();
}

std::int32_t parse_ssn_from_disk_stub(const unsigned char* code, std::size_t avail) {
    if (avail < 24) return -1;
    // Standard Windows 10/11 x64 ntdll syscall stub:
    // 4C 8B D1           mov r10, rcx
    // B8 <ssn:u32>       mov eax, imm32
    // ...                test byte ptr [7FFE0308h], 1 / jnz / syscall
    // 0F 05              syscall
    if (code[0] == 0x4C && code[1] == 0x8B && code[2] == 0xD1 && code[3] == 0xB8) {
        bool has_syscall = false;
        for (std::size_t j = 8; j + 1 < std::min<std::size_t>(avail, 32); ++j) {
            if (code[j] == 0x0F && code[j + 1] == 0x05) {
                has_syscall = true;
                break;
            }
        }
        if (has_syscall) {
            std::uint32_t ssn = 0;
            std::memcpy(&ssn, code + 4, sizeof(ssn));
            if (ssn < 0x10000U) return static_cast<std::int32_t>(ssn);
        }
    }
    return -1;
}

bool extract_ssns_from_disk() {
    if (extract_ssns_from_known_dlls()) {
        return true;
    }
    std::vector<unsigned char> pe;
    if (!read_clean_ntdll(&pe)) return false;
    return extract_ssns_from_pe_bytes(pe.data(), pe.size(), false);
}

template <typename FnPtr>
FnPtr fallback_ntdll(const char* name) {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    return ntdll != nullptr ? reinterpret_cast<FnPtr>(GetProcAddress(ntdll, name)) : nullptr;
}

std::uintptr_t alloc_leaf_bytes(const unsigned char* code, std::size_t len) {
    std::lock_guard<std::mutex> lock(init_mutex);
    if (stub_slab == 0) return 0;
    const std::size_t aligned = (len + 15U) & ~static_cast<std::size_t>(15U);
    if (leaf_cursor + aligned > kSlabSize) return 0;
    const std::uintptr_t rx_addr = stub_slab + leaf_cursor;
    if (stub_section.active) {
        auto* rw_buf = static_cast<unsigned char*>(platform::dual_section_rw(stub_section));
        if (rw_buf == nullptr) return 0;
        std::memcpy(rw_buf + leaf_cursor, code, len);
        leaf_cursor += aligned;
        FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(rx_addr), len);
        return rx_addr;
    }
    DWORD old_prot = 0;
    if (!VirtualProtect(reinterpret_cast<LPVOID>(stub_slab), kSlabSize, PAGE_READWRITE, &old_prot)) {
        return 0;
    }
    std::memcpy(reinterpret_cast<void*>(rx_addr), code, len);
    leaf_cursor += aligned;
    DWORD dummy = 0;
    VirtualProtect(reinterpret_cast<LPVOID>(stub_slab), kSlabSize, PAGE_EXECUTE_READ, &dummy);
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(rx_addr), len);
    return rx_addr;
}

}  // namespace

bool init() {
    std::lock_guard<std::mutex> lock(init_mutex);
    if (initialized.load(std::memory_order_acquire)) {
        return syscalls_ready.load(std::memory_order_acquire);
    }
    initialized.store(true, std::memory_order_release);

    if (!extract_ssns_from_disk()) return false;
    const bool use_dual = platform::allocate_dual_section(
            kSlabSize, platform::DualPublicAccess::ExecuteRead, &stub_section);
    void* fallback_mem = nullptr;
    unsigned char* buf = nullptr;
    std::uintptr_t rx_base = 0;
    if (use_dual) {
        buf = static_cast<unsigned char*>(platform::dual_section_rw(stub_section));
        rx_base = stub_section.public_va;
    } else {
        fallback_mem = VirtualAlloc(nullptr, kSlabSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (fallback_mem == nullptr) return false;
        buf = reinterpret_cast<unsigned char*>(fallback_mem);
        rx_base = reinterpret_cast<std::uintptr_t>(fallback_mem);
    }
    std::memset(buf, 0xCC, kSlabSize);  // Fill unused space with INT3 traps.

    for (std::size_t i = 0; i < kSyscallCount; ++i) {
        if (table[i].ssn < 0) continue;
        unsigned char* p = buf + i * kStubStride;
        // mov r10, rcx ; mov eax, ssn ; syscall ; ret
        p[0] = 0x4C;
        p[1] = 0x8B;
        p[2] = 0xD1;
        p[3] = 0xB8;
        const auto ssn = static_cast<std::uint32_t>(table[i].ssn);
        std::memcpy(p + 4, &ssn, sizeof(ssn));
        p[8] = 0x0F;
        p[9] = 0x05;
        p[10] = 0xC3;
        table[i].stub = rx_base + i * kStubStride;
    }

    // Pre-emit base void & float-zero leaf stubs cleanly inside initial writable pass.
    // HotSpot x64 verified entry preserves r12/r15/rbx/rbp/rsi/rdi/r13/r14 untouched.
    buf[kLeafOffset] = 0xC3;  // ret
    void_stub_addr = rx_base + kLeafOffset;

    const std::size_t fzero_off = kLeafOffset + 16;
    buf[fzero_off + 0] = 0x0F;  // xorps xmm0, xmm0
    buf[fzero_off + 1] = 0x57;
    buf[fzero_off + 2] = 0xC0;
    buf[fzero_off + 3] = 0xC3;  // ret
    float_zero_stub_addr = rx_base + fzero_off;

    const std::size_t izero_off = kLeafOffset + 32;
    buf[izero_off + 0] = 0x31;  // xor eax, eax
    buf[izero_off + 1] = 0xC0;
    buf[izero_off + 2] = 0xC3;  // ret
    zero_int_stub_addr = rx_base + izero_off;

    const std::size_t ione_off = kLeafOffset + 48;
    buf[ione_off + 0] = 0xB8;  // mov eax, 1
    buf[ione_off + 1] = 0x01;
    buf[ione_off + 2] = 0x00;
    buf[ione_off + 3] = 0x00;
    buf[ione_off + 4] = 0x00;
    buf[ione_off + 5] = 0xC3;  // ret
    one_int_stub_addr = rx_base + ione_off;
    leaf_cursor = kLeafOffset + 64;

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    const auto sleep_fn = k32 != nullptr
            ? reinterpret_cast<std::uintptr_t>(GetProcAddress(k32, "Sleep")) : 0;
    if (sleep_fn != 0) {
        const std::size_t sb_off = kLeafOffset + 64;
        // and rsp, -16 ; sub rsp, 0x28 ; loop: mov ecx, 50 ; mov rax, Sleep ; call rax ; jmp loop
        unsigned char* sb = buf + sb_off;
        sb[0] = 0x48; sb[1] = 0x83; sb[2] = 0xE4; sb[3] = 0xF0;
        sb[4] = 0x48; sb[5] = 0x83; sb[6] = 0xEC; sb[7] = 0x28;
        sb[8] = 0xB9; sb[9] = 0x32; sb[10] = 0x00; sb[11] = 0x00; sb[12] = 0x00;
        sb[13] = 0x48; sb[14] = 0xB8;
        std::memcpy(sb + 15, &sleep_fn, sizeof(sleep_fn));
        sb[23] = 0xFF; sb[24] = 0xD0;
        sb[25] = 0xEB; sb[26] = 0xED;
        sandbox_sleep_stub_addr = rx_base + sb_off;
        leaf_cursor = kLeafOffset + 96;
    }

    if (!use_dual) {
        DWORD old_prot = 0;
        if (!VirtualProtect(fallback_mem, kSlabSize, PAGE_EXECUTE_READ, &old_prot)) {
            VirtualFree(fallback_mem, 0, MEM_RELEASE);
            return false;
        }
    }
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(rx_base), kSlabSize);
    stub_slab = rx_base;
    syscalls_ready.store(true, std::memory_order_release);
    return true;
}

bool ready() {
    return syscalls_ready.load(std::memory_order_acquire);
}

bool is_dual_mapped() {
    return ready() && stub_section.active;
}

std::int32_t ssn_of(SyscallId id) {
    const auto idx = static_cast<std::size_t>(id);
    if (idx >= kSyscallCount) return -1;
    return table[idx].ssn;
}

std::uintptr_t stub_address(SyscallId id) {
    const auto idx = static_cast<std::size_t>(id);
    if (idx >= kSyscallCount) return 0;
    return table[idx].stub;
}

bool stub_slab_range(std::uintptr_t* base_out, std::size_t* size_out) {
    if (!ready() || stub_slab == 0) return false;
    if (base_out != nullptr) *base_out = stub_slab;
    if (size_out != nullptr) *size_out = kSlabSize;
    return true;
}

LONG probe_query_basic_info() {
    const auto stub = stub_address(SyscallId::NtQuerySystemInformation);
    if (stub == 0) return static_cast<LONG>(0xC0000001L);
    using Fn = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
    alignas(16) unsigned char info[64]{};
    ULONG ret_len = 0;
    return reinterpret_cast<Fn>(stub)(0 /* SystemBasicInformation */, info, sizeof(info), &ret_len);
}

LONG nt_protect_virtual_memory(HANDLE process, PVOID* base_address, PSIZE_T region_size,
        ULONG new_protect, PULONG old_protect) {
    using Fn = LONG(NTAPI*)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
    auto fn = reinterpret_cast<Fn>(stub_address(SyscallId::NtProtectVirtualMemory));
    if (fn == nullptr) fn = fallback_ntdll<Fn>("NtProtectVirtualMemory");
    return fn != nullptr ? fn(process, base_address, region_size, new_protect, old_protect)
                         : static_cast<LONG>(0xC0000002L);
}

LONG nt_suspend_thread(HANDLE thread, PULONG previous_suspend_count) {
    using Fn = LONG(NTAPI*)(HANDLE, PULONG);
    auto fn = reinterpret_cast<Fn>(stub_address(SyscallId::NtSuspendThread));
    if (fn == nullptr) fn = fallback_ntdll<Fn>("NtSuspendThread");
    return fn != nullptr ? fn(thread, previous_suspend_count) : static_cast<LONG>(0xC0000002L);
}

LONG nt_resume_thread(HANDLE thread, PULONG previous_suspend_count) {
    using Fn = LONG(NTAPI*)(HANDLE, PULONG);
    auto fn = reinterpret_cast<Fn>(stub_address(SyscallId::NtResumeThread));
    if (fn == nullptr) fn = fallback_ntdll<Fn>("NtResumeThread");
    return fn != nullptr ? fn(thread, previous_suspend_count) : static_cast<LONG>(0xC0000002L);
}

LONG nt_get_context_thread(HANDLE thread, PCONTEXT context) {
    using Fn = LONG(NTAPI*)(HANDLE, PCONTEXT);
    auto fn = reinterpret_cast<Fn>(stub_address(SyscallId::NtGetContextThread));
    if (fn == nullptr) fn = fallback_ntdll<Fn>("NtGetContextThread");
    return fn != nullptr ? fn(thread, context) : static_cast<LONG>(0xC0000002L);
}

LONG nt_set_context_thread(HANDLE thread, PCONTEXT context) {
    using Fn = LONG(NTAPI*)(HANDLE, PCONTEXT);
    auto fn = reinterpret_cast<Fn>(stub_address(SyscallId::NtSetContextThread));
    if (fn == nullptr) fn = fallback_ntdll<Fn>("NtSetContextThread");
    return fn != nullptr ? fn(thread, context) : static_cast<LONG>(0xC0000002L);
}

LONG nt_terminate_process(HANDLE process, LONG exit_status) {
    using Fn = LONG(NTAPI*)(HANDLE, LONG);
    auto fn = reinterpret_cast<Fn>(stub_address(SyscallId::NtTerminateProcess));
    if (fn == nullptr) fn = fallback_ntdll<Fn>("NtTerminateProcess");
    return fn != nullptr ? fn(process, exit_status) : static_cast<LONG>(0xC0000002L);
}

LONG nt_open_thread(PHANDLE thread_handle, ACCESS_MASK desired_access,
        PVOID object_attributes, PVOID client_id) {
    using Fn = LONG(NTAPI*)(PHANDLE, ACCESS_MASK, PVOID, PVOID);
    auto fn = reinterpret_cast<Fn>(stub_address(SyscallId::NtOpenThread));
    if (fn == nullptr) fn = fallback_ntdll<Fn>("NtOpenThread");
    return fn != nullptr ? fn(thread_handle, desired_access, object_attributes, client_id)
                         : static_cast<LONG>(0xC0000002L);
}

LONG nt_write_virtual_memory(HANDLE process, PVOID base_address, PVOID buffer,
        SIZE_T bytes_to_write, PSIZE_T bytes_written) {
    using Fn = LONG(NTAPI*)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
    auto fn = reinterpret_cast<Fn>(stub_address(SyscallId::NtWriteVirtualMemory));
    if (fn == nullptr) fn = fallback_ntdll<Fn>("NtWriteVirtualMemory");
    return fn != nullptr ? fn(process, base_address, buffer, bytes_to_write, bytes_written)
                         : static_cast<LONG>(0xC0000002L);
}

LONG nt_allocate_virtual_memory(HANDLE process, PVOID* base_address, ULONG_PTR zero_bits,
        PSIZE_T region_size, ULONG allocation_type, ULONG protect) {
    using Fn = LONG(NTAPI*)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
    auto fn = reinterpret_cast<Fn>(stub_address(SyscallId::NtAllocateVirtualMemory));
    if (fn == nullptr) fn = fallback_ntdll<Fn>("NtAllocateVirtualMemory");
    return fn != nullptr
            ? fn(process, base_address, zero_bits, region_size, allocation_type, protect)
            : static_cast<LONG>(0xC0000002L);
}

LONG nt_create_thread_ex(PHANDLE thread_handle, ACCESS_MASK desired_access, PVOID object_attributes,
        HANDLE process_handle, PVOID start_routine, PVOID argument, ULONG create_flags,
        SIZE_T zero_bits, SIZE_T stack_size, SIZE_T maximum_stack_size, PVOID attribute_list) {
    using Fn = LONG(NTAPI*)(PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID,
            ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
    auto fn = reinterpret_cast<Fn>(stub_address(SyscallId::NtCreateThreadEx));
    if (fn == nullptr) fn = fallback_ntdll<Fn>("NtCreateThreadEx");
    return fn != nullptr
            ? fn(thread_handle, desired_access, object_attributes, process_handle,
                    start_routine, argument, create_flags, zero_bits, stack_size,
                    maximum_stack_size, attribute_list)
            : static_cast<LONG>(0xC0000002L);
}

LONG nt_queue_apc_thread(HANDLE thread_handle, PVOID apc_routine,
        PVOID apc_arg1, PVOID apc_arg2, PVOID apc_arg3) {
    using Fn = LONG(NTAPI*)(HANDLE, PVOID, PVOID, PVOID, PVOID);
    auto fn = reinterpret_cast<Fn>(stub_address(SyscallId::NtQueueApcThread));
    if (fn == nullptr) fn = fallback_ntdll<Fn>("NtQueueApcThread");
    return fn != nullptr ? fn(thread_handle, apc_routine, apc_arg1, apc_arg2, apc_arg3)
                         : static_cast<LONG>(0xC0000002L);
}

std::uintptr_t acquire_leaf_int_stub(std::int32_t value) {
    if (!ready() && !init()) return 0;
    if (value == 0) {
        if (zero_int_stub_addr != 0) return zero_int_stub_addr;
        const unsigned char z[3] = {0x31, 0xC0, 0xC3};  // xor eax, eax ; ret
        return alloc_leaf_bytes(z, sizeof(z));
    }
    if (value == 1 && one_int_stub_addr != 0) {
        return one_int_stub_addr;
    }
    unsigned char insn[6]{};
    insn[0] = 0xB8;  // mov eax, imm32
    std::memcpy(insn + 1, &value, sizeof(value));
    insn[5] = 0xC3;  // ret
    return alloc_leaf_bytes(insn, sizeof(insn));
}

std::uintptr_t acquire_leaf_float_zero_stub() {
    if (!ready() && !init()) return 0;
    return float_zero_stub_addr;
}

std::uintptr_t acquire_leaf_void_stub() {
    if (!ready() && !init()) return 0;
    return void_stub_addr;
}

std::uintptr_t acquire_universal_jni_zero_stub() {
    static std::atomic<std::uintptr_t> universal_jni_zero_stub_addr{0};
    static std::mutex stub_mutex;
    const std::uintptr_t cached = universal_jni_zero_stub_addr.load(std::memory_order_acquire);
    if (cached != 0) return cached;
    if (!ready() && !init()) return 0;
    std::lock_guard<std::mutex> lock(stub_mutex);
    const std::uintptr_t existing = universal_jni_zero_stub_addr.load(std::memory_order_acquire);
    if (existing != 0) return existing;
    static constexpr unsigned char kCode[6] = {
        0x31, 0xC0,        // xor eax, eax
        0x0F, 0x57, 0xC0,  // xorps xmm0, xmm0
        0xC3               // ret
    };
    const std::uintptr_t addr = alloc_leaf_bytes(kCode, sizeof(kCode));
    if (addr != 0) {
        universal_jni_zero_stub_addr.store(addr, std::memory_order_release);
    }
    return addr;
}

std::uintptr_t acquire_sandbox_sleep_stub() {
    if (!ready() && !init()) return 0;
    return sandbox_sleep_stub_addr;
}

}  // namespace noc::direct_syscall

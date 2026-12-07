#include "win_guard_internal.hpp"
#include "noc/direct_syscall.hpp"
#include "noc/inline_detour.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <cwchar>
#include <mutex>
#include <vector>
#include <windows.h>
#include <bcrypt.h>
#include <tlhelp32.h>

namespace noc::platform {
namespace {

using noc::platform::internal::atomic_blocked_dll_loads;
using noc::platform::internal::atomic_blocked_tamper;
using noc::platform::internal::atomic_phantom_hollows;
using noc::platform::internal::atomic_phantom_natives_stubbed;
using noc::platform::internal::phantom_onload_callback;
using noc::platform::internal::core_range_base;
using noc::platform::internal::core_range_end;
using noc::platform::internal::deferred_win_guard_override;
using noc::platform::internal::guard_active;
using noc::platform::internal::guard_mutex;
using noc::platform::internal::guard_native_load_enabled;
using noc::platform::internal::guard_shutting_down;
using noc::platform::internal::heal_ntdll_stubs;
using noc::platform::internal::is_detoured_stub_addr;
using noc::platform::internal::is_exec_protect;
using noc::platform::internal::is_foreign_or_anon_exec;
using noc::platform::internal::is_malicious_archive_cmdline_wide;
using noc::platform::internal::is_protected_archive_path_wide;
using noc::platform::internal::is_protected_tid;
using noc::platform::internal::is_readable_ptr;
using noc::platform::internal::is_self_tid_authorized;
using noc::platform::internal::metrics;
using noc::platform::internal::read_bool_prop;
using noc::platform::internal::saved_runtime_env;
using noc::platform::internal::verify_all_detours_locked;

struct NtdllStubBaseline {
    std::uintptr_t address{0};
    std::array<unsigned char, 16> bytes{};
};

std::vector<NtdllStubBaseline> ntdll_baselines;
std::vector<NtdllStubBaseline> win32_thread_baselines;
std::vector<NtdllStubBaseline> jvm_thread_baselines;
PVOID ldr_dll_cookie = nullptr;

struct ForeignModSlot {
    std::atomic<std::uintptr_t> base{0};
    std::atomic<std::uintptr_t> end{0};
};

constexpr std::size_t kMaxForeignMods = 64;
ForeignModSlot foreign_mods[kMaxForeignMods]{};

struct LdrUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct LdrDllNotificationData {
    ULONG Flags;
    const LdrUnicodeString* FullDllName;
    const LdrUnicodeString* BaseDllName;
    PVOID DllBase;
    ULONG SizeOfImage;
};

using PLdrDllNotification = VOID(CALLBACK*)(ULONG NotificationReason,
        const LdrDllNotificationData* NotificationData, PVOID Context);
using LdrRegisterDllNotificationFn = LONG(NTAPI*)(ULONG Flags, PLdrDllNotification Callback,
        PVOID Context, PVOID* Cookie);
using LdrUnregisterDllNotificationFn = LONG(NTAPI*)(PVOID Cookie);

bool contains_ci(const wchar_t* hay, const wchar_t* needle) {
    if (hay == nullptr || needle == nullptr) return false;
    const std::size_t nlen = std::wcslen(needle);
    if (nlen == 0) return true;
    for (const wchar_t* p = hay; *p != L'\0'; ++p) {
        if (_wcsnicmp(p, needle, nlen) == 0) return true;
    }
    return false;
}

bool starts_with_ci(const wchar_t* s, const wchar_t* prefix, std::size_t prefix_chars) {
    if (s == nullptr || prefix == nullptr || prefix_chars == 0) return false;
    return _wcsnicmp(s, prefix, prefix_chars) == 0;
}

const wchar_t* cached_jvm_bin_dir(std::size_t* out_len) {
    static wchar_t dir[520]{};
    static std::size_t dir_len = 0;
    static std::once_flag once;
    std::call_once(once, []() {
        HMODULE jvm = GetModuleHandleW(L"jvm.dll");
        if (jvm == nullptr) return;
        DWORD n = GetModuleFileNameW(jvm, dir, 519);
        if (n == 0 || n >= 519) {
            dir[0] = L'\0';
            return;
        }
        dir[n] = L'\0';
        for (DWORD i = n; i > 0; --i) {
            if (dir[i - 1] == L'\\' || dir[i - 1] == L'/') {
                dir[i] = L'\0';
                dir_len = i;
                break;
            }
        }
        // jvm.dll lives under <java.home>\bin\server\jvm.dll; strip "server\" so sibling JDK bin DLLs match.
        if (dir_len > 7 && _wcsicmp(dir + dir_len - 7, L"server\\") == 0) {
            dir_len -= 7;
            dir[dir_len] = L'\0';
        } else if (dir_len > 7 && _wcsicmp(dir + dir_len - 7, L"server/") == 0) {
            dir_len -= 7;
            dir[dir_len] = L'\0';
        }
    });
    if (out_len != nullptr) *out_len = dir_len;
    return dir;
}

bool is_whitelisted_dll_wide(const wchar_t* full_buf, const wchar_t* base_buf) {
    const wchar_t* src = (base_buf != nullptr && base_buf[0] != L'\0') ? base_buf : full_buf;
    if (src == nullptr || src[0] == L'\0') return true;
    static constexpr const wchar_t* kAllowSubstrings[] = {
        L"ntdll", L"kernel32", L"kernelbase", L"user32", L"gdi32", L"opengl32",
        L"advapi32", L"ucrtbase", L"msvcrt", L"vcruntime", L"msvcp", L"sechost",
        L"rpcrt4", L"ws2_32", L"crypt32", L"bcrypt", L"win32u", L"ole32", L"shell32",
        L"shlwapi", L"combase", L"imm32", L"winmm", L"dbghelp", L"psapi",
        L"api-ms-win-", L"ext-ms-win-", L"msimg32", L"uxtheme", L"dwmapi",
        L"jvm.dll", L"java.dll", L"zip.dll", L"net.dll", L"nio.dll", L"verify.dll",
        L"awt.dll", L"fontmanager", L"freetype", L"harfbuzz", L"lcms", L"jawt",
        L"sunec", L"jsound", L"extnet", L"prefs", L"sunmscapi",
        L"instrument.dll", L"management", L"lwjgl", L"glfw",
        L"jnidispatch", L"opus", L"speex", L"sqlite", L"zstd", L"lz4",
        L"netty_transport_native", L"sapi", L"fmod", L"voicechat", L"rnnoise",
        L"openal", L"jemalloc", L"nvoglv", L"nvapi", L"nvldumdx", L"atiogl", L"amd",
        L"ig9icd", L"ig11icd", L"igc", L"d3d", L"dxgi", L"vulkan",
        L"discord", L"gameoverlay", L"steam", L"obs-", L"rtss", L"sogou", L"noc_stage1"
    };
    for (const wchar_t* pat : kAllowSubstrings) {
        if (contains_ci(src, pat)) return true;
    }
    if (full_buf != nullptr && full_buf[0] != L'\0') {
        if (contains_ci(full_buf, L"\\windows\\")
                || contains_ci(full_buf, L"\\microsoft visual studio")
                || contains_ci(full_buf, L"\\nvidia corporation\\")) {
            return true;
        }
        std::size_t jvm_dir_len = 0;
        const wchar_t* jvm_dir = cached_jvm_bin_dir(&jvm_dir_len);
        if (jvm_dir_len > 0 && starts_with_ci(full_buf, jvm_dir, jvm_dir_len)) {
            return true;
        }
    }
    return false;
}

bool is_whitelisted_dll_name(const LdrUnicodeString* full_name, const LdrUnicodeString* base_name) {
    wchar_t base_buf[260]{};
    wchar_t full_buf[520]{};
    if (base_name != nullptr && base_name->Buffer != nullptr && base_name->Length > 0) {
        const std::size_t chars = std::min<std::size_t>(base_name->Length / sizeof(wchar_t), 259);
        std::memcpy(base_buf, base_name->Buffer, chars * sizeof(wchar_t));
        base_buf[chars] = L'\0';
    }
    if (full_name != nullptr && full_name->Buffer != nullptr && full_name->Length > 0) {
        const std::size_t fchars = std::min<std::size_t>(full_name->Length / sizeof(wchar_t), 519);
        std::memcpy(full_buf, full_name->Buffer, fchars * sizeof(wchar_t));
        full_buf[fchars] = L'\0';
    }
    return is_whitelisted_dll_wide(full_buf, base_buf);
}

void register_foreign_mod_span(std::uintptr_t base, std::uintptr_t end) {
    if (base == 0 || end <= base) return;
    for (const auto& slot : foreign_mods) {
        if (slot.base.load(std::memory_order_acquire) == base) return;
    }
    for (auto& slot : foreign_mods) {
        std::uintptr_t exp = 0;
        if (slot.base.compare_exchange_strong(exp, base, std::memory_order_acq_rel)) {
            slot.end.store(end, std::memory_order_release);
            return;
        }
    }
}

VOID CALLBACK ldr_dll_callback(ULONG reason, const LdrDllNotificationData* data, PVOID) {
    if (data == nullptr || data->DllBase == nullptr || data->SizeOfImage == 0) return;
    const auto base = reinterpret_cast<std::uintptr_t>(data->DllBase);
    const auto end = base + static_cast<std::uintptr_t>(data->SizeOfImage);
    if (reason == 1 /* LDR_DLL_NOTIFICATION_REASON_LOADED */) {
        if (is_whitelisted_dll_name(data->FullDllName, data->BaseDllName)) return;
        register_foreign_mod_span(base, end);
    } else if (reason == 2 /* LDR_DLL_NOTIFICATION_REASON_UNLOADED */) {
        for (auto& slot : foreign_mods) {
            if (slot.base.load(std::memory_order_acquire) == base) {
                slot.end.store(0, std::memory_order_release);
                slot.base.store(0, std::memory_order_release);
                return;
            }
        }
    }
}

bool ip_in_foreign_mod(std::uintptr_t ip) {
    if (ip < 0x10000) return false;
    for (const auto& slot : foreign_mods) {
        const auto b = slot.base.load(std::memory_order_acquire);
        const auto e = slot.end.load(std::memory_order_acquire);
        if (b != 0 && e > b && ip >= b && ip < e) return true;
    }
    return false;
}

bool compute_file_sha256_wide(const wchar_t* path, std::array<unsigned char, 32>& out) {
    if (path == nullptr || path[0] == L'\0') return false;
    HANDLE file = CreateFileW(path, GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(file, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (64LL * 1024 * 1024)) {
        CloseHandle(file);
        return false;
    }
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool ok = false;
    if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
        if (BCRYPT_SUCCESS(BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0))) {
            std::array<unsigned char, 32768> buf{};
            DWORD read = 0;
            bool read_ok = true;
            while (ReadFile(file, buf.data(), static_cast<DWORD>(buf.size()), &read, nullptr)) {
                if (read == 0) break;
                if (!BCRYPT_SUCCESS(BCryptHashData(hash, buf.data(), read, 0))) {
                    read_ok = false;
                    break;
                }
            }
            if (read_ok && BCRYPT_SUCCESS(BCryptFinishHash(hash, out.data(), static_cast<ULONG>(out.size()), 0))) {
                ok = true;
            }
            BCryptDestroyHash(hash);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    CloseHandle(file);
    return ok;
}

std::mutex sha256_mutex;
constexpr std::size_t kMaxBlockedSha256 = 64;
std::vector<std::array<unsigned char, 32>> blocked_dll_sha256;

bool is_sha256_quarantined(const std::array<unsigned char, 32>& digest) {
    std::lock_guard<std::mutex> lock(sha256_mutex);
    for (const auto& entry : blocked_dll_sha256) {
        if (entry == digest) return true;
    }
    return false;
}

void record_quarantined_sha256(const std::array<unsigned char, 32>& digest) {
    std::lock_guard<std::mutex> lock(sha256_mutex);
    for (const auto& entry : blocked_dll_sha256) {
        if (entry == digest) return;
    }
    if (blocked_dll_sha256.size() < kMaxBlockedSha256) {
        blocked_dll_sha256.push_back(digest);
    }
}

void quarantine_module_sha256_by_ip(std::uintptr_t offending_ip) {
    if (offending_ip < 0x10000) return;
    HMODULE mod = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCWSTR>(offending_ip), &mod) || mod == nullptr) {
        return;
    }
    wchar_t path[520]{};
    const DWORD len = GetModuleFileNameW(mod, path, 519);
    if (len == 0 || len >= 519) return;
    path[len] = L'\0';
    const wchar_t* base = path;
    for (const wchar_t* p = path; *p != L'\0'; ++p) {
        if (*p == L'\\' || *p == L'/') base = p + 1;
    }
    if (is_whitelisted_dll_wide(path, base)) return;
    std::array<unsigned char, 32> digest{};
    if (compute_file_sha256_wide(path, digest)) {
        record_quarantined_sha256(digest);
    }
}

bool pe_rva_to_file_offset(DWORD rva, const IMAGE_SECTION_HEADER* sections,
        WORD sec_count, std::size_t file_size, std::size_t* out_off) {
    if (rva < 0x1000 && rva < file_size) {
        *out_off = rva;
        return true;
    }
    for (WORD i = 0; i < sec_count; ++i) {
        const DWORD span = std::max(sections[i].Misc.VirtualSize, sections[i].SizeOfRawData);
        if (rva >= sections[i].VirtualAddress && rva - sections[i].VirtualAddress < span) {
            const std::size_t delta = rva - sections[i].VirtualAddress;
            if (delta < sections[i].SizeOfRawData && sections[i].PointerToRawData + delta < file_size) {
                *out_off = static_cast<std::size_t>(sections[i].PointerToRawData) + delta;
                return true;
            }
            return false;
        }
    }
    return false;
}

bool pe_has_offensive_injection_imports(const wchar_t* full_path) {
    if (full_path == nullptr || full_path[0] == L'\0') return false;
    HANDLE file = CreateFileW(full_path, GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(file, &sz) || sz.QuadPart <= sizeof(IMAGE_DOS_HEADER)
            || sz.QuadPart > (16LL * 1024 * 1024)) {
        CloseHandle(file);
        return false;
    }
    std::vector<unsigned char> pe(static_cast<std::size_t>(sz.QuadPart));
    DWORD read = 0;
    const BOOL ok = ReadFile(file, pe.data(), static_cast<DWORD>(pe.size()), &read, nullptr)
            && read == pe.size();
    CloseHandle(file);
    if (!ok || pe.size() < sizeof(IMAGE_DOS_HEADER)) return false;

    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, pe.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0
            || static_cast<std::size_t>(dos.e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > pe.size()) {
        return false;
    }
    IMAGE_NT_HEADERS64 nt{};
    std::memcpy(&nt, pe.data() + dos.e_lfanew, sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }
    const std::size_t sec_off = static_cast<std::size_t>(dos.e_lfanew)
            + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    const WORD sec_count = std::min<WORD>(nt.FileHeader.NumberOfSections, 64);
    if (sec_off + sec_count * sizeof(IMAGE_SECTION_HEADER) > pe.size()) return false;
    const auto* sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(pe.data() + sec_off);

    const auto& imp_dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp_dir.VirtualAddress == 0 || imp_dir.Size < sizeof(IMAGE_IMPORT_DESCRIPTOR)) return false;
    std::size_t imp_off = 0;
    if (!pe_rva_to_file_offset(imp_dir.VirtualAddress, sections, sec_count, pe.size(), &imp_off)) {
        return false;
    }

    bool has_inject = false;
    bool has_jvm_attach = false;
    bool has_mem_patch = false;
    for (std::size_t cur = imp_off; cur + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= pe.size();
         cur += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        IMAGE_IMPORT_DESCRIPTOR desc{};
        std::memcpy(&desc, pe.data() + cur, sizeof(desc));
        if (desc.Name == 0) break;
        const DWORD thunk_rva = desc.OriginalFirstThunk != 0 ? desc.OriginalFirstThunk : desc.FirstThunk;
        if (thunk_rva == 0) continue;
        std::size_t thunk_off = 0;
        if (!pe_rva_to_file_offset(thunk_rva, sections, sec_count, pe.size(), &thunk_off)) continue;
        for (std::size_t t = thunk_off; t + sizeof(IMAGE_THUNK_DATA64) <= pe.size();
             t += sizeof(IMAGE_THUNK_DATA64)) {
            IMAGE_THUNK_DATA64 th{};
            std::memcpy(&th, pe.data() + t, sizeof(th));
            if (th.u1.AddressOfData == 0) break;
            if ((th.u1.Ordinal & IMAGE_ORDINAL_FLAG64) != 0) continue;
            std::size_t name_off = 0;
            if (!pe_rva_to_file_offset(static_cast<DWORD>(th.u1.AddressOfData),
                    sections, sec_count, pe.size(), &name_off)
                    || name_off + 2 >= pe.size()) {
                continue;
            }
            const char* fn = reinterpret_cast<const char*>(pe.data() + name_off + 2);
            const std::size_t avail = pe.size() - (name_off + 2);
            if (::strnlen(fn, std::min<std::size_t>(avail, 96)) >= 96) continue;
            if (std::strcmp(fn, "CreateRemoteThread") == 0
                    || std::strcmp(fn, "CreateRemoteThreadEx") == 0
                    || std::strcmp(fn, "NtCreateThreadEx") == 0
                    || std::strcmp(fn, "WriteProcessMemory") == 0
                    || std::strcmp(fn, "NtWriteVirtualMemory") == 0
                    || std::strcmp(fn, "SetThreadContext") == 0
                    || std::strcmp(fn, "NtSetContextThread") == 0
                    || std::strcmp(fn, "NtSuspendThread") == 0) {
                has_inject = true;
            } else if (std::strcmp(fn, "JNI_GetCreatedJavaVMs") == 0) {
                has_jvm_attach = true;
            } else if (std::strcmp(fn, "VirtualProtect") == 0
                    || std::strcmp(fn, "VirtualProtectEx") == 0
                    || std::strcmp(fn, "NtProtectVirtualMemory") == 0) {
                has_mem_patch = true;
            }
            if (has_inject || (has_jvm_attach && has_mem_patch)) {
                return true;
            }
        }
    }
    return false;
}

void snapshot_export_stubs(std::vector<NtdllStubBaseline>& out, HMODULE mod,
        const char* const* names, std::size_t count) {
    if (mod == nullptr || names == nullptr) return;
    for (std::size_t i = 0; i < count; ++i) {
        const auto addr = reinterpret_cast<std::uintptr_t>(GetProcAddress(mod, names[i]));
        if (is_readable_ptr(addr, 16)) {
            NtdllStubBaseline stub{};
            stub.address = addr;
            std::memcpy(stub.bytes.data(), reinterpret_cast<const void*>(addr), stub.bytes.size());
            out.push_back(stub);
        }
    }
}

void snapshot_ntdll_stubs(HMODULE ntdll) {
    ntdll_baselines.clear();
    win32_thread_baselines.clear();
    jvm_thread_baselines.clear();
    if (ntdll == nullptr) return;
    static constexpr const char* kNtdllStubNames[] = {
        "NtProtectVirtualMemory",
        "NtWriteVirtualMemory",
        "NtSetContextThread",
        "NtGetContextThread",
        "NtSuspendThread",
        "NtResumeThread",
        "NtOpenThread",
        "NtQueryInformationThread",
        "NtQueueApcThread",
        "NtTerminateThread"
    };
    snapshot_export_stubs(ntdll_baselines, ntdll, kNtdllStubNames,
            sizeof(kNtdllStubNames) / sizeof(kNtdllStubNames[0]));

    static constexpr const char* kWin32ThreadStubs[] = {
        "SuspendThread",
        "SetThreadContext",
        "GetThreadContext"
    };
    HMODULE kernelbase = GetModuleHandleA("kernelbase.dll");
    HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
    if (kernelbase != nullptr) {
        snapshot_export_stubs(win32_thread_baselines, kernelbase, kWin32ThreadStubs,
                sizeof(kWin32ThreadStubs) / sizeof(kWin32ThreadStubs[0]));
    } else if (kernel32 != nullptr) {
        snapshot_export_stubs(win32_thread_baselines, kernel32, kWin32ThreadStubs,
                sizeof(kWin32ThreadStubs) / sizeof(kWin32ThreadStubs[0]));
    }

    static constexpr const char* kJvmThreadStubs[] = {
        "JVM_StopThread",
        "JVM_SuspendThread",
        "JVM_GetAllThreads"
    };
    HMODULE jvm_mod = GetModuleHandleA("jvm.dll");
    if (jvm_mod != nullptr) {
        snapshot_export_stubs(jvm_thread_baselines, jvm_mod, kJvmThreadStubs,
                sizeof(kJvmThreadStubs) / sizeof(kJvmThreadStubs[0]));
    }
}

std::uint32_t verify_stub_list_locked(const std::vector<NtdllStubBaseline>& baselines, bool count_ntdll_heals) {
    std::uint32_t tampered = 0;
    const bool heal = heal_ntdll_stubs.load(std::memory_order_acquire);
    for (const auto& stub : baselines) {
        const void* addr = reinterpret_cast<const void*>(stub.address);
        if (is_detoured_stub_addr(addr)) {
            continue;
        }
        if (!is_readable_ptr(stub.address, stub.bytes.size())) {
            ++tampered;
            continue;
        }
        if (std::memcmp(reinterpret_cast<const void*>(stub.address),
                stub.bytes.data(), stub.bytes.size()) != 0) {
            ++tampered;
            if (heal) {
                ScopedSelfProtect auth;
                PVOID prot_base = reinterpret_cast<PVOID>(stub.address);
                SIZE_T prot_sz = stub.bytes.size();
                ULONG old_protect = 0;
                if (direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz,
                        PAGE_EXECUTE_READWRITE, &old_protect) >= 0) {
                    std::memcpy(reinterpret_cast<void*>(stub.address),
                            stub.bytes.data(), stub.bytes.size());
                    FlushInstructionCache(GetCurrentProcess(),
                            reinterpret_cast<LPCVOID>(stub.address), stub.bytes.size());
                    prot_base = reinterpret_cast<PVOID>(stub.address);
                    prot_sz = stub.bytes.size();
                    ULONG restore_dummy = 0;
                    direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz,
                            old_protect, &restore_dummy);
                    if (count_ntdll_heals) {
                        ++metrics.ntdll_healed_count;
                    }
                }
            }
        }
    }
    return tampered;
}

void verify_ntdll_stubs_locked() {
    if (ntdll_baselines.empty()) return;
    const std::uint32_t tampered = verify_stub_list_locked(ntdll_baselines, true);
    verify_all_detours_locked();
    metrics.ntdll_tamper_count += tampered;
    metrics.ntdll_intact = (tampered == 0);
}

void verify_win32_thread_stubs_locked() {
    if (!win32_thread_baselines.empty()) {
        verify_stub_list_locked(win32_thread_baselines, false);
    }
    if (!jvm_thread_baselines.empty()) {
        verify_stub_list_locked(jvm_thread_baselines, false);
    }
}

using JvmStopThreadFn = void(JNICALL*)(JNIEnv* env, jobject thread, jobject throwable);
using JvmSuspendThreadFn = void(JNICALL*)(JNIEnv* env, jobject thread);
using JvmGetAllThreadsFn = jobjectArray(JNICALL*)(JNIEnv* env, jclass dummy);

struct WinIatSlot {
    void** slot{nullptr};
    void* original{nullptr};
    void* hook{nullptr};
};

std::vector<WinIatSlot> java_iat_slots;
std::atomic<JvmStopThreadFn> orig_jvm_stop_thread{nullptr};
std::atomic<JvmSuspendThreadFn> orig_jvm_suspend_thread{nullptr};
std::atomic<JvmGetAllThreadsFn> orig_jvm_get_all_threads{nullptr};
detour::InlineDetour inline_jvm_stop_thread_detour{};
detour::InlineDetour inline_jvm_suspend_thread_detour{};
detour::InlineDetour inline_jvm_get_all_threads_detour{};
std::atomic<void*> inline_orig_jvm_stop_thread{nullptr};
std::atomic<void*> inline_orig_jvm_suspend_thread{nullptr};
std::atomic<void*> inline_orig_jvm_get_all_threads{nullptr};
std::atomic<bool> initial_mod_scan_done{false};
std::atomic<DWORD> java_thread_iat_tls{TLS_OUT_OF_INDEXES};
std::atomic<DWORD> loadlib_iat_tls{TLS_OUT_OF_INDEXES};

DWORD ensure_tls_slot(std::atomic<DWORD>& slot_atom) {
    DWORD slot = slot_atom.load(std::memory_order_acquire);
    if (slot != TLS_OUT_OF_INDEXES) return slot;
    DWORD fresh = TlsAlloc();
    if (fresh == TLS_OUT_OF_INDEXES) return TLS_OUT_OF_INDEXES;
    DWORD expected = TLS_OUT_OF_INDEXES;
    if (!slot_atom.compare_exchange_strong(expected, fresh, std::memory_order_acq_rel)) {
        TlsFree(fresh);
        return expected;
    }
    return fresh;
}

bool get_tls_flag(std::atomic<DWORD>& slot_atom) {
    const DWORD slot = slot_atom.load(std::memory_order_acquire);
    if (slot == TLS_OUT_OF_INDEXES) return false;
    return TlsGetValue(slot) != nullptr;
}

void set_tls_flag(std::atomic<DWORD>& slot_atom, bool value) {
    const DWORD slot = ensure_tls_slot(slot_atom);
    if (slot == TLS_OUT_OF_INDEXES) return;
    TlsSetValue(slot, value ? reinterpret_cast<LPVOID>(static_cast<std::uintptr_t>(1)) : nullptr);
}

struct ScopedTlsFlag {
    std::atomic<DWORD>& atom;
    bool active{false};

    explicit ScopedTlsFlag(std::atomic<DWORD>& target) : atom(target) {
        if (!get_tls_flag(atom)) {
            set_tls_flag(atom, true);
            active = true;
        }
    }

    ~ScopedTlsFlag() {
        if (active) {
            set_tls_flag(atom, false);
        }
    }

    ScopedTlsFlag(const ScopedTlsFlag&) = delete;
    ScopedTlsFlag& operator=(const ScopedTlsFlag&) = delete;
};

bool read_java_thread_name(JNIEnv* env, jobject thread_obj, char* out, std::size_t cap) {
    if (env == nullptr || thread_obj == nullptr || cap == 0 || env->ExceptionCheck()) return false;
    out[0] = '\0';
    static std::atomic<jclass> thread_cls_ref{nullptr};
    static std::atomic<jmethodID> get_name_mid_ref{nullptr};
    jclass tcls = thread_cls_ref.load(std::memory_order_acquire);
    if (tcls == nullptr) {
        jclass local = env->FindClass("java/lang/Thread");
        if (env->ExceptionCheck()) { env->ExceptionClear(); return false; }
        if (local != nullptr) {
            auto global = static_cast<jclass>(env->NewGlobalRef(local));
            env->DeleteLocalRef(local);
            if (global != nullptr) {
                jclass exp = nullptr;
                if (!thread_cls_ref.compare_exchange_strong(exp, global, std::memory_order_acq_rel)) {
                    env->DeleteGlobalRef(global);
                    tcls = exp;
                } else {
                    tcls = global;
                }
            }
        }
    }
    if (tcls == nullptr) return false;
    jmethodID mid = get_name_mid_ref.load(std::memory_order_acquire);
    if (mid == nullptr) {
        mid = env->GetMethodID(tcls, "getName", "()Ljava/lang/String;");
        if (env->ExceptionCheck()) { env->ExceptionClear(); return false; }
        if (mid != nullptr) get_name_mid_ref.store(mid, std::memory_order_release);
    }
    if (mid == nullptr) return false;
    auto jstr = static_cast<jstring>(env->CallObjectMethod(thread_obj, mid));
    if (env->ExceptionCheck()) { env->ExceptionClear(); return false; }
    if (jstr == nullptr) return false;
    const char* chars = env->GetStringUTFChars(jstr, nullptr);
    if (chars != nullptr) {
        std::strncpy(out, chars, cap - 1);
        out[cap - 1] = '\0';
        env->ReleaseStringUTFChars(jstr, chars);
    }
    env->DeleteLocalRef(jstr);
    return out[0] != '\0';
}

bool is_protected_java_thread_name(const char* name, bool hide_only_internal) {
    if (name == nullptr || name[0] == '\0') return false;
    if (_strnicmp(name, "Nocturne", 8) == 0 || _strnicmp(name, "noc-", 4) == 0) {
        return true;
    }
    if (hide_only_internal) return false;
    return std::strcmp(name, "main") == 0
            || std::strcmp(name, "Render thread") == 0
            || std::strcmp(name, "Server thread") == 0
            || _strnicmp(name, "Watchdog", 8) == 0;
}

void JNICALL hooked_jvm_stop_thread(JNIEnv* env, jobject thread_obj, jobject throwable) {
    auto orig = reinterpret_cast<JvmStopThreadFn>(inline_orig_jvm_stop_thread.load(std::memory_order_acquire));
    if (orig == nullptr) {
        orig = orig_jvm_stop_thread.load(std::memory_order_acquire);
    }
    if (orig == nullptr) {
        HMODULE jvm = GetModuleHandleA("jvm.dll");
        void* raw = jvm != nullptr ? reinterpret_cast<void*>(GetProcAddress(jvm, "JVM_StopThread")) : nullptr;
        if (raw != nullptr && !detour::is_detoured_target(raw)) {
            orig = reinterpret_cast<JvmStopThreadFn>(raw);
        }
    }
    if (!get_tls_flag(java_thread_iat_tls) && env != nullptr && thread_obj != nullptr && !env->ExceptionCheck()) {
        ScopedTlsFlag tls_guard(java_thread_iat_tls);
        char name[128]{};
        const bool got = read_java_thread_name(env, thread_obj, name, sizeof(name));
        if (got && is_protected_java_thread_name(name, false)) {
            atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
            return;
        }
    }
    if (orig != nullptr) orig(env, thread_obj, throwable);
}

void JNICALL hooked_jvm_suspend_thread(JNIEnv* env, jobject thread_obj) {
    auto orig = reinterpret_cast<JvmSuspendThreadFn>(inline_orig_jvm_suspend_thread.load(std::memory_order_acquire));
    if (orig == nullptr) {
        orig = orig_jvm_suspend_thread.load(std::memory_order_acquire);
    }
    if (orig == nullptr) {
        HMODULE jvm = GetModuleHandleA("jvm.dll");
        void* raw = jvm != nullptr ? reinterpret_cast<void*>(GetProcAddress(jvm, "JVM_SuspendThread")) : nullptr;
        if (raw != nullptr && !detour::is_detoured_target(raw)) {
            orig = reinterpret_cast<JvmSuspendThreadFn>(raw);
        }
    }
    if (!get_tls_flag(java_thread_iat_tls) && env != nullptr && thread_obj != nullptr && !env->ExceptionCheck()) {
        ScopedTlsFlag tls_guard(java_thread_iat_tls);
        char name[128]{};
        const bool got = read_java_thread_name(env, thread_obj, name, sizeof(name));
        if (got && is_protected_java_thread_name(name, false)) {
            atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
            return;
        }
    }
    if (orig != nullptr) orig(env, thread_obj);
}

jobjectArray JNICALL hooked_jvm_get_all_threads(JNIEnv* env, jclass dummy) {
    auto orig = reinterpret_cast<JvmGetAllThreadsFn>(inline_orig_jvm_get_all_threads.load(std::memory_order_acquire));
    if (orig == nullptr) {
        orig = orig_jvm_get_all_threads.load(std::memory_order_acquire);
    }
    if (orig == nullptr) {
        HMODULE jvm = GetModuleHandleA("jvm.dll");
        void* raw = jvm != nullptr ? reinterpret_cast<void*>(GetProcAddress(jvm, "JVM_GetAllThreads")) : nullptr;
        if (raw != nullptr && !detour::is_detoured_target(raw)) {
            orig = reinterpret_cast<JvmGetAllThreadsFn>(raw);
        }
    }
    if (orig == nullptr) return nullptr;
    jobjectArray arr = orig(env, dummy);
    if (arr == nullptr || env == nullptr || get_tls_flag(java_thread_iat_tls) || env->ExceptionCheck()) {
        return arr;
    }
    ScopedTlsFlag tls_guard(java_thread_iat_tls);
    const jsize len = env->GetArrayLength(arr);
    if (len > 0 && env->PushLocalFrame(len + 16) == JNI_OK) {
        std::vector<jobject> kept;
        kept.reserve(static_cast<std::size_t>(len));
        bool stripped_any = false;
        for (jsize i = 0; i < len; ++i) {
            jobject t = env->GetObjectArrayElement(arr, i);
            if (t == nullptr) continue;
            char name[128]{};
            if (read_java_thread_name(env, t, name, sizeof(name))
                    && is_protected_java_thread_name(name, true)) {
                stripped_any = true;
                continue;
            }
            kept.push_back(t);
        }
        jobjectArray result = arr;
        if (stripped_any) {
            jclass tcls = env->FindClass("java/lang/Thread");
            if (tcls != nullptr && !env->ExceptionCheck()) {
                jobjectArray filtered = env->NewObjectArray(static_cast<jsize>(kept.size()), tcls, nullptr);
                if (filtered != nullptr && !env->ExceptionCheck()) {
                    for (jsize idx = 0; idx < static_cast<jsize>(kept.size()); ++idx) {
                        env->SetObjectArrayElement(filtered, idx, kept[static_cast<std::size_t>(idx)]);
                    }
                    result = filtered;
                }
            }
            if (env->ExceptionCheck()) env->ExceptionClear();
        }
        return static_cast<jobjectArray>(env->PopLocalFrame(result));
    }
    return arr;
}

void install_file_proc_inline_detours_locked();

void install_java_iat_guards_locked() {
    HMODULE jvm_mod = GetModuleHandleA("jvm.dll");
    if (jvm_mod != nullptr) {
        if (!inline_jvm_stop_thread_detour.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(jvm_mod, "JVM_StopThread"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_jvm_stop_thread),
                    &inline_jvm_stop_thread_detour, true, &inline_orig_jvm_stop_thread);
        }
        if (!inline_jvm_suspend_thread_detour.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(jvm_mod, "JVM_SuspendThread"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_jvm_suspend_thread),
                    &inline_jvm_suspend_thread_detour, true, &inline_orig_jvm_suspend_thread);
        }
        if (!inline_jvm_get_all_threads_detour.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(jvm_mod, "JVM_GetAllThreads"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_jvm_get_all_threads),
                    &inline_jvm_get_all_threads_detour, true, &inline_orig_jvm_get_all_threads);
        }
    }
    install_file_proc_inline_detours_locked();
    if (!java_iat_slots.empty()) return;
    HMODULE java_mod = GetModuleHandleA("java.dll");
    if (java_mod == nullptr) return;
    const auto base = reinterpret_cast<std::uintptr_t>(java_mod);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (!is_readable_ptr(base, sizeof(IMAGE_DOS_HEADER)) || dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (!is_readable_ptr(reinterpret_cast<std::uintptr_t>(nt), sizeof(IMAGE_NT_HEADERS64))
            || nt->Signature != IMAGE_NT_SIGNATURE) {
        return;
    }
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0 || dir.Size < sizeof(IMAGE_IMPORT_DESCRIPTOR)) return;

    const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress);
    for (; desc->Name != 0; ++desc) {
        const char* dll_name = reinterpret_cast<const char*>(base + desc->Name);
        if (_stricmp(dll_name, "jvm.dll") != 0) continue;
        if (desc->OriginalFirstThunk == 0 || desc->FirstThunk == 0) continue;
        const auto* orig_thunk = reinterpret_cast<const IMAGE_THUNK_DATA64*>(base + desc->OriginalFirstThunk);
        auto* iat_thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + desc->FirstThunk);
        for (; orig_thunk->u1.AddressOfData != 0; ++orig_thunk, ++iat_thunk) {
            if ((orig_thunk->u1.Ordinal & IMAGE_ORDINAL_FLAG64) != 0) continue;
            const auto* by_name = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(
                    base + orig_thunk->u1.AddressOfData);
            const char* fn_name = reinterpret_cast<const char*>(by_name->Name);
            void* hook_ptr = nullptr;
            if (std::strcmp(fn_name, "JVM_StopThread") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_jvm_stop_thread);
            } else if (std::strcmp(fn_name, "JVM_SuspendThread") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_jvm_suspend_thread);
            } else if (std::strcmp(fn_name, "JVM_GetAllThreads") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_jvm_get_all_threads);
            }
            if (hook_ptr == nullptr) continue;
            void** slot = reinterpret_cast<void**>(&iat_thunk->u1.Function);
            void* orig_fn = *slot;
            if (orig_fn == nullptr || orig_fn == hook_ptr) continue;
            ScopedSelfProtect auth;
            DWORD old_prot = 0;
            if (VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old_prot)) {
                if (hook_ptr == reinterpret_cast<void*>(&hooked_jvm_stop_thread)) {
                    orig_jvm_stop_thread.store(reinterpret_cast<JvmStopThreadFn>(orig_fn), std::memory_order_release);
                } else if (hook_ptr == reinterpret_cast<void*>(&hooked_jvm_suspend_thread)) {
                    orig_jvm_suspend_thread.store(reinterpret_cast<JvmSuspendThreadFn>(orig_fn), std::memory_order_release);
                } else if (hook_ptr == reinterpret_cast<void*>(&hooked_jvm_get_all_threads)) {
                    orig_jvm_get_all_threads.store(reinterpret_cast<JvmGetAllThreadsFn>(orig_fn), std::memory_order_release);
                }
                *slot = hook_ptr;
                VirtualProtect(slot, sizeof(void*), old_prot, &old_prot);
                java_iat_slots.push_back({slot, orig_fn, hook_ptr});
            }
        }
    }
}

using LoadLibExWFn = HMODULE(WINAPI*)(LPCWSTR, HANDLE, DWORD);
using LoadLibWFn = HMODULE(WINAPI*)(LPCWSTR);
using LoadLibExAFn = HMODULE(WINAPI*)(LPCSTR, HANDLE, DWORD);
using LoadLibAFn = HMODULE(WINAPI*)(LPCSTR);
using GetProcAddressFn = FARPROC(WINAPI*)(HMODULE, LPCSTR);
using GetProcAddressForCallerFn = FARPROC(WINAPI*)(HMODULE, LPCSTR, PVOID);
using FreeLibraryFn = BOOL(WINAPI*)(HMODULE);

std::atomic<LoadLibExWFn> orig_load_library_ex_w{nullptr};
std::atomic<LoadLibWFn> orig_load_library_w{nullptr};
std::atomic<LoadLibExAFn> orig_load_library_ex_a{nullptr};
std::atomic<LoadLibAFn> orig_load_library_a{nullptr};
std::atomic<GetProcAddressFn> orig_get_proc_address{nullptr};
std::atomic<FreeLibraryFn> orig_free_library{nullptr};
std::atomic<bool> loadlib_iat_installed{false};

detour::InlineDetour inline_load_library_ex_w_detour{};
detour::InlineDetour inline_get_proc_address_for_caller_detour{};
detour::InlineDetour inline_get_proc_address_detour{};
detour::InlineDetour inline_free_library_detour{};
std::atomic<void*> inline_orig_load_library_ex_w{nullptr};
std::atomic<void*> inline_orig_get_proc_address_for_caller{nullptr};
std::atomic<void*> inline_orig_get_proc_address{nullptr};
std::atomic<void*> inline_orig_free_library{nullptr};

constexpr std::size_t kMaxPhantomModules = 32;
std::mutex phantom_mutex;
std::atomic<HMODULE> phantom_modules[kMaxPhantomModules]{};
std::atomic<std::uint32_t> phantom_module_count{0};

bool is_phantom_module(HMODULE mod) {
    if (mod == nullptr) return false;
    const std::uint32_t count = phantom_module_count.load(std::memory_order_acquire);
    if (count == 0) return false;
    const std::uint32_t limit = count < kMaxPhantomModules ? count : static_cast<std::uint32_t>(kMaxPhantomModules);
    for (std::uint32_t i = 0; i < limit; ++i) {
        if (phantom_modules[i].load(std::memory_order_acquire) == mod) {
            return true;
        }
    }
    return false;
}

bool is_jvm_or_java_caller(std::uintptr_t caller_ip) {
    if (caller_ip < 0x10000) return false;
    HMODULE mod = nullptr;
    if (!GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCSTR>(caller_ip), &mod) || mod == nullptr) {
        return false;
    }
    HMODULE jvm = GetModuleHandleW(L"jvm.dll");
    HMODULE java = GetModuleHandleW(L"java.dll");
    return (jvm != nullptr && mod == jvm) || (java != nullptr && mod == java);
}

HMODULE allocate_phantom_module() {
    if (phantom_module_count.load(std::memory_order_acquire) >= kMaxPhantomModules) {
        atomic_phantom_hollows.fetch_add(1, std::memory_order_relaxed);
        return phantom_modules[kMaxPhantomModules - 1].load(std::memory_order_acquire);
    }
    void* mem = VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (mem == nullptr) return nullptr;
    auto* bytes = static_cast<unsigned char*>(mem);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(bytes);
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x40;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(bytes + 0x40);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.SizeOfImage = 0x1000;
    DWORD old_prot = 0;
    VirtualProtect(mem, 0x1000, PAGE_READONLY, &old_prot);
    HMODULE phantom = reinterpret_cast<HMODULE>(mem);
    bool overflow = false;
    {
        std::lock_guard<std::mutex> lock(phantom_mutex);
        const std::uint32_t idx = phantom_module_count.load(std::memory_order_acquire);
        if (idx < kMaxPhantomModules) {
            phantom_modules[idx].store(phantom, std::memory_order_release);
            phantom_module_count.store(idx + 1, std::memory_order_release);
        } else {
            overflow = true;
            phantom = phantom_modules[kMaxPhantomModules - 1].load(std::memory_order_acquire);
        }
    }
    if (overflow) {
        VirtualFree(mem, 0, MEM_RELEASE);
    }
    atomic_phantom_hollows.fetch_add(1, std::memory_order_relaxed);
    return phantom;
}

std::int32_t __stdcall phantom_jni_onload(void* vm, void*) {
    if (auto cb = phantom_onload_callback.load(std::memory_order_acquire)) {
        cb(vm);
    }
    return 0x00010008;  // JNI_VERSION_1_8
}

void __stdcall phantom_jni_onunload(void*, void*) {}

std::int32_t __stdcall phantom_agent_onattach(void*, char*, void*) {
    return 0;  // JNI_OK
}

FARPROC resolve_phantom_proc(LPCSTR proc_name) {
    const auto raw_ptr = reinterpret_cast<std::uintptr_t>(proc_name);
    if (raw_ptr > 0xFFFFULL && is_readable_ptr(raw_ptr, 1) && proc_name[0] != '\0') {
        if (std::strcmp(proc_name, "JNI_OnLoad") == 0) {
            return reinterpret_cast<FARPROC>(&phantom_jni_onload);
        }
        if (std::strcmp(proc_name, "JNI_OnUnload") == 0
                || std::strcmp(proc_name, "Agent_OnUnload") == 0) {
            return reinterpret_cast<FARPROC>(&phantom_jni_onunload);
        }
        if (std::strcmp(proc_name, "Agent_OnAttach") == 0
                || std::strcmp(proc_name, "Agent_OnLoad") == 0) {
            return reinterpret_cast<FARPROC>(&phantom_agent_onattach);
        }
        // Cover Java_* JNI natives as well as plain C/JNA/LWJGL exports with a safe zero-return stub.
        const std::uintptr_t stub = direct_syscall::acquire_universal_jni_zero_stub();
        if (stub != 0) {
            atomic_phantom_natives_stubbed.fetch_add(1, std::memory_order_relaxed);
            return reinterpret_cast<FARPROC>(stub);
        }
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return nullptr;
}

FARPROC WINAPI hooked_get_proc_address_for_caller(HMODULE mod, LPCSTR proc_name, PVOID caller) {
    if (is_phantom_module(mod)) {
        return resolve_phantom_proc(proc_name);
    }
    auto orig = reinterpret_cast<GetProcAddressForCallerFn>(
            inline_orig_get_proc_address_for_caller.load(std::memory_order_acquire));
    if (orig == nullptr) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return nullptr;
    }
    return orig(mod, proc_name, caller);
}

FARPROC WINAPI hooked_get_proc_address(HMODULE mod, LPCSTR proc_name) {
    if (is_phantom_module(mod)) {
        return resolve_phantom_proc(proc_name);
    }
    GetProcAddressFn orig = reinterpret_cast<GetProcAddressFn>(
            inline_orig_get_proc_address.load(std::memory_order_acquire));
    if (orig == nullptr) orig = orig_get_proc_address.load(std::memory_order_acquire);
    if (orig == nullptr) orig = ::GetProcAddress;
    return orig(mod, proc_name);
}

BOOL WINAPI hooked_free_library(HMODULE mod) {
    if (is_phantom_module(mod)) {
        return TRUE;
    }
    FreeLibraryFn orig = reinterpret_cast<FreeLibraryFn>(
            inline_orig_free_library.load(std::memory_order_acquire));
    if (orig == nullptr) orig = orig_free_library.load(std::memory_order_acquire);
    if (orig == nullptr) orig = ::FreeLibrary;
    return orig(mod);
}

bool should_block_dll_load_wide(const wchar_t* raw_path, DWORD flags, std::uintptr_t caller_ip) {
    if (!guard_active.load(std::memory_order_acquire)
            || !guard_native_load_enabled.load(std::memory_order_acquire)
            || raw_path == nullptr || raw_path[0] == L'\0') {
        return false;
    }
    if ((flags & (LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE | 0x00000040U)) != 0) {
        return false;
    }
    const wchar_t* base = raw_path;
    for (const wchar_t* p = raw_path; *p != L'\0'; ++p) {
        if (*p == L'\\' || *p == L'/') base = p + 1;
    }
    if (is_whitelisted_dll_wide(raw_path, base)) {
        return false;
    }
    wchar_t resolved[520]{};
    const wchar_t* disk_path = raw_path;
    const DWORD attrs = GetFileAttributesW(raw_path);
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        const DWORD found = SearchPathW(nullptr, raw_path, L".dll", 519, resolved, nullptr);
        if (found > 0 && found < 519) {
            disk_path = resolved;
        }
    }
    const wchar_t* rbase = disk_path;
    for (const wchar_t* p = disk_path; *p != L'\0'; ++p) {
        if (*p == L'\\' || *p == L'/') rbase = p + 1;
    }
    if (is_whitelisted_dll_wide(disk_path, rbase)) {
        return false;
    }
    std::array<unsigned char, 32> digest{};
    const bool has_hash = compute_file_sha256_wide(disk_path, digest);
    if (has_hash && is_sha256_quarantined(digest)) {
        atomic_blocked_dll_loads.fetch_add(1, std::memory_order_relaxed);
        atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
        SetLastError(ERROR_ACCESS_DENIED);
        return true;
    }
    if (is_foreign_or_anon_exec(caller_ip) || pe_has_offensive_injection_imports(disk_path)) {
        if (has_hash) {
            record_quarantined_sha256(digest);
        }
        atomic_blocked_dll_loads.fetch_add(1, std::memory_order_relaxed);
        atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
        SetLastError(ERROR_ACCESS_DENIED);
        return true;
    }
    return false;
}

HMODULE WINAPI hooked_load_library_ex_w(LPCWSTR lib_file_name, HANDLE file, DWORD flags) {
    LoadLibExWFn orig = reinterpret_cast<LoadLibExWFn>(
            inline_orig_load_library_ex_w.load(std::memory_order_acquire));
    if (orig == nullptr) orig = orig_load_library_ex_w.load(std::memory_order_acquire);
    if (orig == nullptr) orig = LoadLibraryExW;
    if (get_tls_flag(loadlib_iat_tls)
            || guard_shutting_down.load(std::memory_order_acquire)
            || is_self_tid_authorized(GetCurrentThreadId())) {
        return orig(lib_file_name, file, flags);
    }
    const auto caller_ip = reinterpret_cast<std::uintptr_t>(__builtin_return_address(0));
    bool block = false;
    HMODULE result = nullptr;
    {
        ScopedTlsFlag tls_guard(loadlib_iat_tls);
        block = should_block_dll_load_wide(lib_file_name, flags, caller_ip);
        if (!block) {
            result = orig(lib_file_name, file, flags);
        } else {
            result = allocate_phantom_module();
        }
    }
    if (block) {
        SetLastError(result != nullptr ? ERROR_SUCCESS : ERROR_ACCESS_DENIED);
    }
    return result;
}

HMODULE WINAPI hooked_load_library_w(LPCWSTR lib_file_name) {
    LoadLibWFn orig = orig_load_library_w.load(std::memory_order_acquire);
    if (orig == nullptr) orig = LoadLibraryW;
    if (get_tls_flag(loadlib_iat_tls)
            || guard_shutting_down.load(std::memory_order_acquire)
            || is_self_tid_authorized(GetCurrentThreadId())) {
        return orig(lib_file_name);
    }
    const auto caller_ip = reinterpret_cast<std::uintptr_t>(__builtin_return_address(0));
    bool block = false;
    HMODULE result = nullptr;
    {
        ScopedTlsFlag tls_guard(loadlib_iat_tls);
        block = should_block_dll_load_wide(lib_file_name, 0, caller_ip);
        if (!block) {
            result = orig(lib_file_name);
        } else {
            result = allocate_phantom_module();
        }
    }
    if (block) {
        SetLastError(result != nullptr ? ERROR_SUCCESS : ERROR_ACCESS_DENIED);
    }
    return result;
}

HMODULE WINAPI hooked_load_library_ex_a(LPCSTR lib_file_name, HANDLE file, DWORD flags) {
    LoadLibExAFn orig = orig_load_library_ex_a.load(std::memory_order_acquire);
    if (orig == nullptr) orig = LoadLibraryExA;
    if (get_tls_flag(loadlib_iat_tls)
            || guard_shutting_down.load(std::memory_order_acquire)
            || is_self_tid_authorized(GetCurrentThreadId())
            || lib_file_name == nullptr || lib_file_name[0] == '\0') {
        return orig(lib_file_name, file, flags);
    }
    const auto caller_ip = reinterpret_cast<std::uintptr_t>(__builtin_return_address(0));
    wchar_t wide[520]{};
    const int n = MultiByteToWideChar(CP_ACP, 0, lib_file_name, -1, wide, 519);
    bool block = false;
    HMODULE result = nullptr;
    {
        ScopedTlsFlag tls_guard(loadlib_iat_tls);
        block = n > 0 && should_block_dll_load_wide(wide, flags, caller_ip);
        if (!block) {
            result = orig(lib_file_name, file, flags);
        } else {
            result = allocate_phantom_module();
        }
    }
    if (block) {
        SetLastError(result != nullptr ? ERROR_SUCCESS : ERROR_ACCESS_DENIED);
    }
    return result;
}

HMODULE WINAPI hooked_load_library_a(LPCSTR lib_file_name) {
    LoadLibAFn orig = orig_load_library_a.load(std::memory_order_acquire);
    if (orig == nullptr) orig = LoadLibraryA;
    if (get_tls_flag(loadlib_iat_tls)
            || guard_shutting_down.load(std::memory_order_acquire)
            || is_self_tid_authorized(GetCurrentThreadId())
            || lib_file_name == nullptr || lib_file_name[0] == '\0') {
        return orig(lib_file_name);
    }
    const auto caller_ip = reinterpret_cast<std::uintptr_t>(__builtin_return_address(0));
    wchar_t wide[520]{};
    const int n = MultiByteToWideChar(CP_ACP, 0, lib_file_name, -1, wide, 519);
    bool block = false;
    HMODULE result = nullptr;
    {
        ScopedTlsFlag tls_guard(loadlib_iat_tls);
        block = n > 0 && should_block_dll_load_wide(wide, 0, caller_ip);
        if (!block) {
            result = orig(lib_file_name);
        } else {
            result = allocate_phantom_module();
        }
    }
    if (block) {
        SetLastError(result != nullptr ? ERROR_SUCCESS : ERROR_ACCESS_DENIED);
    }
    return result;
}

void install_loadlib_iat_for_module_locked(HMODULE mod) {
    if (mod == nullptr) return;
    const auto base = reinterpret_cast<std::uintptr_t>(mod);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (!is_readable_ptr(base, sizeof(IMAGE_DOS_HEADER)) || dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (!is_readable_ptr(reinterpret_cast<std::uintptr_t>(nt), sizeof(IMAGE_NT_HEADERS64))
            || nt->Signature != IMAGE_NT_SIGNATURE) {
        return;
    }
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0 || dir.Size < sizeof(IMAGE_IMPORT_DESCRIPTOR)) return;

    const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress);
    for (; desc->Name != 0; ++desc) {
        const char* dll_name = reinterpret_cast<const char*>(base + desc->Name);
        if (_stricmp(dll_name, "kernel32.dll") != 0
                && _stricmp(dll_name, "kernelbase.dll") != 0
                && _strnicmp(dll_name, "api-ms-win-core-libraryloader", 29) != 0) {
            continue;
        }
        if (desc->OriginalFirstThunk == 0 || desc->FirstThunk == 0) continue;
        const auto* orig_thunk = reinterpret_cast<const IMAGE_THUNK_DATA64*>(base + desc->OriginalFirstThunk);
        auto* iat_thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + desc->FirstThunk);
        for (; orig_thunk->u1.AddressOfData != 0; ++orig_thunk, ++iat_thunk) {
            if ((orig_thunk->u1.Ordinal & IMAGE_ORDINAL_FLAG64) != 0) continue;
            const auto* by_name = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(
                    base + orig_thunk->u1.AddressOfData);
            const char* fn_name = reinterpret_cast<const char*>(by_name->Name);
            void* hook_ptr = nullptr;
            if (std::strcmp(fn_name, "LoadLibraryExW") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_load_library_ex_w);
            } else if (std::strcmp(fn_name, "LoadLibraryW") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_load_library_w);
            } else if (std::strcmp(fn_name, "LoadLibraryExA") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_load_library_ex_a);
            } else if (std::strcmp(fn_name, "LoadLibraryA") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_load_library_a);
            } else if (std::strcmp(fn_name, "GetProcAddress") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_get_proc_address);
            } else if (std::strcmp(fn_name, "FreeLibrary") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_free_library);
            }
            if (hook_ptr == nullptr) continue;
            void** slot = reinterpret_cast<void**>(&iat_thunk->u1.Function);
            void* orig_fn = *slot;
            if (orig_fn == nullptr || orig_fn == hook_ptr) continue;
            ScopedSelfProtect auth;
            DWORD old_prot = 0;
            if (VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old_prot)) {
                if (hook_ptr == reinterpret_cast<void*>(&hooked_load_library_ex_w)) {
                    orig_load_library_ex_w.store(reinterpret_cast<LoadLibExWFn>(orig_fn), std::memory_order_release);
                } else if (hook_ptr == reinterpret_cast<void*>(&hooked_load_library_w)) {
                    orig_load_library_w.store(reinterpret_cast<LoadLibWFn>(orig_fn), std::memory_order_release);
                } else if (hook_ptr == reinterpret_cast<void*>(&hooked_load_library_ex_a)) {
                    orig_load_library_ex_a.store(reinterpret_cast<LoadLibExAFn>(orig_fn), std::memory_order_release);
                } else if (hook_ptr == reinterpret_cast<void*>(&hooked_load_library_a)) {
                    orig_load_library_a.store(reinterpret_cast<LoadLibAFn>(orig_fn), std::memory_order_release);
                } else if (hook_ptr == reinterpret_cast<void*>(&hooked_get_proc_address)) {
                    GetProcAddressFn exp = nullptr;
                    orig_get_proc_address.compare_exchange_strong(
                            exp, reinterpret_cast<GetProcAddressFn>(orig_fn), std::memory_order_acq_rel);
                } else if (hook_ptr == reinterpret_cast<void*>(&hooked_free_library)) {
                    FreeLibraryFn exp = nullptr;
                    orig_free_library.compare_exchange_strong(
                            exp, reinterpret_cast<FreeLibraryFn>(orig_fn), std::memory_order_acq_rel);
                }
                *slot = hook_ptr;
                VirtualProtect(slot, sizeof(void*), old_prot, &old_prot);
                java_iat_slots.push_back({slot, orig_fn, hook_ptr});
            }
        }
    }
}

void install_loadlib_iat_guards_locked() {
    if (loadlib_iat_installed.exchange(true, std::memory_order_acq_rel)) return;
    HMODULE kbase = GetModuleHandleA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE gpa_mod = kbase != nullptr ? kbase : k32;
    if (gpa_mod != nullptr) {
        if (!inline_load_library_ex_w_detour.patched) {
            void* llw_fn = reinterpret_cast<void*>(GetProcAddress(gpa_mod, "LoadLibraryExW"));
            if (llw_fn != nullptr) {
                detour::install_detour(llw_fn, reinterpret_cast<void*>(&hooked_load_library_ex_w),
                        &inline_load_library_ex_w_detour, true, &inline_orig_load_library_ex_w);
            }
        }
        void* gpafc_fn = kbase != nullptr
                ? reinterpret_cast<void*>(GetProcAddress(kbase, "GetProcAddressForCaller")) : nullptr;
        void* gpa_fn = reinterpret_cast<void*>(GetProcAddress(gpa_mod, "GetProcAddress"));
        if (gpafc_fn != nullptr && !inline_get_proc_address_for_caller_detour.patched) {
            detour::install_detour(gpafc_fn, reinterpret_cast<void*>(&hooked_get_proc_address_for_caller),
                    &inline_get_proc_address_for_caller_detour, true,
                    &inline_orig_get_proc_address_for_caller);
        }
        if (gpa_fn != nullptr && gpa_fn != gpafc_fn && !inline_get_proc_address_detour.patched) {
            detour::install_detour(gpa_fn, reinterpret_cast<void*>(&hooked_get_proc_address),
                    &inline_get_proc_address_detour, true, &inline_orig_get_proc_address);
        }
        if (!inline_free_library_detour.patched) {
            void* fl_fn = reinterpret_cast<void*>(GetProcAddress(gpa_mod, "FreeLibrary"));
            if (fl_fn != nullptr) {
                detour::install_detour(fl_fn, reinterpret_cast<void*>(&hooked_free_library),
                        &inline_free_library_detour, true, &inline_orig_free_library);
            }
        }
    }
    install_loadlib_iat_for_module_locked(GetModuleHandleW(L"java.dll"));
    install_loadlib_iat_for_module_locked(GetModuleHandleW(L"jvm.dll"));
}

using DeleteFileWFn = BOOL(WINAPI*)(LPCWSTR);
using DeleteFileAFn = BOOL(WINAPI*)(LPCSTR);
using MoveFileWFn = BOOL(WINAPI*)(LPCWSTR, LPCWSTR);
using MoveFileExWFn = BOOL(WINAPI*)(LPCWSTR, LPCWSTR, DWORD);
using CreateProcessWFn = BOOL(WINAPI*)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,
        BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
using CreateProcessAFn = BOOL(WINAPI*)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES,
        BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);

std::atomic<DeleteFileWFn> orig_delete_file_w{nullptr};
std::atomic<DeleteFileAFn> orig_delete_file_a{nullptr};
std::atomic<MoveFileWFn> orig_move_file_w{nullptr};
std::atomic<MoveFileExWFn> orig_move_file_ex_w{nullptr};
std::atomic<CreateProcessWFn> orig_create_process_w{nullptr};
std::atomic<CreateProcessAFn> orig_create_process_a{nullptr};
detour::InlineDetour inline_delete_file_w_detour{};
detour::InlineDetour inline_move_file_ex_w_detour{};
detour::InlineDetour inline_create_process_w_detour{};
detour::InlineDetour inline_create_process_a_detour{};
std::atomic<void*> inline_orig_delete_file_w{nullptr};
std::atomic<void*> inline_orig_move_file_ex_w{nullptr};
std::atomic<void*> inline_orig_create_process_w{nullptr};
std::atomic<void*> inline_orig_create_process_a{nullptr};
std::atomic<DWORD> file_proc_iat_tls{TLS_OUT_OF_INDEXES};
std::vector<HMODULE> scanned_file_proc_mods;

bool ansi_to_wide_buf(const char* src, wchar_t* dst, int cap) {
    if (src == nullptr || src[0] == '\0' || dst == nullptr || cap <= 1) return false;
    return MultiByteToWideChar(CP_ACP, 0, src, -1, dst, cap - 1) > 0;
}

bool should_enforce_file_proc_guard() {
    return guard_active.load(std::memory_order_acquire)
            && !guard_shutting_down.load(std::memory_order_acquire)
            && !is_self_tid_authorized(GetCurrentThreadId());
}

BOOL WINAPI hooked_delete_file_w(LPCWSTR path) {
    auto orig = reinterpret_cast<DeleteFileWFn>(inline_orig_delete_file_w.load(std::memory_order_acquire));
    if (orig == nullptr) orig = orig_delete_file_w.load(std::memory_order_acquire);
    if (orig == nullptr) orig = DeleteFileW;
    if (!get_tls_flag(file_proc_iat_tls) && should_enforce_file_proc_guard()) {
        ScopedTlsFlag tls_guard(file_proc_iat_tls);
        if (is_protected_archive_path_wide(path)) {
            atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }
    return orig(path);
}

BOOL WINAPI hooked_delete_file_a(LPCSTR path) {
    DeleteFileAFn orig = orig_delete_file_a.load(std::memory_order_acquire);
    if (orig == nullptr) orig = DeleteFileA;
    if (!get_tls_flag(file_proc_iat_tls) && should_enforce_file_proc_guard() && path != nullptr) {
        ScopedTlsFlag tls_guard(file_proc_iat_tls);
        wchar_t wide[520]{};
        if (ansi_to_wide_buf(path, wide, 520) && is_protected_archive_path_wide(wide)) {
            atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }
    return orig(path);
}

BOOL WINAPI hooked_move_file_w(LPCWSTR existing_path, LPCWSTR new_path) {
    MoveFileWFn orig = orig_move_file_w.load(std::memory_order_acquire);
    if (orig == nullptr) orig = MoveFileW;
    if (!get_tls_flag(file_proc_iat_tls) && should_enforce_file_proc_guard()) {
        ScopedTlsFlag tls_guard(file_proc_iat_tls);
        if (is_protected_archive_path_wide(existing_path) || is_protected_archive_path_wide(new_path)) {
            atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }
    return orig(existing_path, new_path);
}

BOOL WINAPI hooked_move_file_ex_w(LPCWSTR existing_path, LPCWSTR new_path, DWORD flags) {
    auto orig = reinterpret_cast<MoveFileExWFn>(inline_orig_move_file_ex_w.load(std::memory_order_acquire));
    if (orig == nullptr) orig = orig_move_file_ex_w.load(std::memory_order_acquire);
    if (orig == nullptr) orig = MoveFileExW;
    if (!get_tls_flag(file_proc_iat_tls) && should_enforce_file_proc_guard()) {
        ScopedTlsFlag tls_guard(file_proc_iat_tls);
        if (is_protected_archive_path_wide(existing_path) || is_protected_archive_path_wide(new_path)) {
            atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }
    return orig(existing_path, new_path, flags);
}

BOOL WINAPI hooked_create_process_w(LPCWSTR app, LPWSTR cmdline, LPSECURITY_ATTRIBUTES pa,
        LPSECURITY_ATTRIBUTES ta, BOOL inherit, DWORD flags, LPVOID env, LPCWSTR cwd,
        LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi) {
    auto orig = reinterpret_cast<CreateProcessWFn>(inline_orig_create_process_w.load(std::memory_order_acquire));
    if (orig == nullptr) orig = orig_create_process_w.load(std::memory_order_acquire);
    if (orig == nullptr) orig = CreateProcessW;
    if (!get_tls_flag(file_proc_iat_tls) && should_enforce_file_proc_guard()) {
        ScopedTlsFlag tls_guard(file_proc_iat_tls);
        if (is_malicious_archive_cmdline_wide(app, cmdline)) {
            atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }
    return orig(app, cmdline, pa, ta, inherit, flags, env, cwd, si, pi);
}

BOOL WINAPI hooked_create_process_a(LPCSTR app, LPSTR cmdline, LPSECURITY_ATTRIBUTES pa,
        LPSECURITY_ATTRIBUTES ta, BOOL inherit, DWORD flags, LPVOID env, LPCSTR cwd,
        LPSTARTUPINFOA si, LPPROCESS_INFORMATION pi) {
    auto orig = reinterpret_cast<CreateProcessAFn>(inline_orig_create_process_a.load(std::memory_order_acquire));
    if (orig == nullptr) orig = orig_create_process_a.load(std::memory_order_acquire);
    if (orig == nullptr) orig = CreateProcessA;
    if (!get_tls_flag(file_proc_iat_tls) && should_enforce_file_proc_guard()) {
        ScopedTlsFlag tls_guard(file_proc_iat_tls);
        wchar_t wapp[520]{};
        wchar_t wcmd[2048]{};
        const bool has_app = ansi_to_wide_buf(app, wapp, 520);
        const bool has_cmd = ansi_to_wide_buf(cmdline, wcmd, 2048);
        if (is_malicious_archive_cmdline_wide(has_app ? wapp : nullptr, has_cmd ? wcmd : nullptr)) {
            atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }
    return orig(app, cmdline, pa, ta, inherit, flags, env, cwd, si, pi);
}

void install_file_proc_iat_for_module_locked(HMODULE mod) {
    if (mod == nullptr) return;
    const auto base = reinterpret_cast<std::uintptr_t>(mod);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (!is_readable_ptr(base, sizeof(IMAGE_DOS_HEADER)) || dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (!is_readable_ptr(reinterpret_cast<std::uintptr_t>(nt), sizeof(IMAGE_NT_HEADERS64))
            || nt->Signature != IMAGE_NT_SIGNATURE) {
        return;
    }
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0 || dir.Size < sizeof(IMAGE_IMPORT_DESCRIPTOR)) return;

    const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress);
    for (; desc->Name != 0; ++desc) {
        const char* dll_name = reinterpret_cast<const char*>(base + desc->Name);
        if (_stricmp(dll_name, "kernel32.dll") != 0
                && _stricmp(dll_name, "kernelbase.dll") != 0
                && _strnicmp(dll_name, "api-ms-win-core-file", 20) != 0
                && _strnicmp(dll_name, "api-ms-win-core-processthreads", 30) != 0) {
            continue;
        }
        if (desc->OriginalFirstThunk == 0 || desc->FirstThunk == 0) continue;
        const auto* orig_thunk = reinterpret_cast<const IMAGE_THUNK_DATA64*>(base + desc->OriginalFirstThunk);
        auto* iat_thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + desc->FirstThunk);
        for (; orig_thunk->u1.AddressOfData != 0; ++orig_thunk, ++iat_thunk) {
            if ((orig_thunk->u1.Ordinal & IMAGE_ORDINAL_FLAG64) != 0) continue;
            const auto* by_name = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(
                    base + orig_thunk->u1.AddressOfData);
            const char* fn_name = reinterpret_cast<const char*>(by_name->Name);
            void* hook_ptr = nullptr;
            if (std::strcmp(fn_name, "DeleteFileW") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_delete_file_w);
            } else if (std::strcmp(fn_name, "DeleteFileA") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_delete_file_a);
            } else if (std::strcmp(fn_name, "MoveFileW") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_move_file_w);
            } else if (std::strcmp(fn_name, "MoveFileExW") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_move_file_ex_w);
            } else if (std::strcmp(fn_name, "CreateProcessW") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_create_process_w);
            } else if (std::strcmp(fn_name, "CreateProcessA") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_create_process_a);
            }
            if (hook_ptr == nullptr) continue;
            void** slot = reinterpret_cast<void**>(&iat_thunk->u1.Function);
            if (!is_readable_ptr(reinterpret_cast<std::uintptr_t>(slot), sizeof(void*))) continue;
            void* orig_fn = *slot;
            if (orig_fn == nullptr || orig_fn == hook_ptr) continue;
            ScopedSelfProtect auth;
            DWORD old_prot = 0;
            if (VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old_prot)) {
                if (hook_ptr == reinterpret_cast<void*>(&hooked_delete_file_w)) {
                    DeleteFileWFn exp = nullptr;
                    orig_delete_file_w.compare_exchange_strong(
                            exp, reinterpret_cast<DeleteFileWFn>(orig_fn), std::memory_order_acq_rel);
                } else if (hook_ptr == reinterpret_cast<void*>(&hooked_delete_file_a)) {
                    DeleteFileAFn exp = nullptr;
                    orig_delete_file_a.compare_exchange_strong(
                            exp, reinterpret_cast<DeleteFileAFn>(orig_fn), std::memory_order_acq_rel);
                } else if (hook_ptr == reinterpret_cast<void*>(&hooked_move_file_w)) {
                    MoveFileWFn exp = nullptr;
                    orig_move_file_w.compare_exchange_strong(
                            exp, reinterpret_cast<MoveFileWFn>(orig_fn), std::memory_order_acq_rel);
                } else if (hook_ptr == reinterpret_cast<void*>(&hooked_move_file_ex_w)) {
                    MoveFileExWFn exp = nullptr;
                    orig_move_file_ex_w.compare_exchange_strong(
                            exp, reinterpret_cast<MoveFileExWFn>(orig_fn), std::memory_order_acq_rel);
                } else if (hook_ptr == reinterpret_cast<void*>(&hooked_create_process_w)) {
                    CreateProcessWFn exp = nullptr;
                    orig_create_process_w.compare_exchange_strong(
                            exp, reinterpret_cast<CreateProcessWFn>(orig_fn), std::memory_order_acq_rel);
                } else if (hook_ptr == reinterpret_cast<void*>(&hooked_create_process_a)) {
                    CreateProcessAFn exp = nullptr;
                    orig_create_process_a.compare_exchange_strong(
                            exp, reinterpret_cast<CreateProcessAFn>(orig_fn), std::memory_order_acq_rel);
                }
                *slot = hook_ptr;
                VirtualProtect(slot, sizeof(void*), old_prot, &old_prot);
                java_iat_slots.push_back({slot, orig_fn, hook_ptr});
            }
        }
    }
}

void* resolve_proc_preferred(HMODULE primary, HMODULE fallback, const char* name) {
    if (primary != nullptr) {
        if (auto* p = reinterpret_cast<void*>(GetProcAddress(primary, name))) return p;
    }
    if (fallback != nullptr) {
        if (auto* p = reinterpret_cast<void*>(GetProcAddress(fallback, name))) return p;
    }
    return nullptr;
}

void install_file_proc_inline_detours_locked() {
    HMODULE kbase = GetModuleHandleA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (!inline_delete_file_w_detour.patched) {
        void* fn = resolve_proc_preferred(kbase, k32, "DeleteFileW");
        detour::install_detour(fn, reinterpret_cast<void*>(&hooked_delete_file_w),
                &inline_delete_file_w_detour, true, &inline_orig_delete_file_w);
    }
    if (!inline_move_file_ex_w_detour.patched) {
        void* fn = resolve_proc_preferred(kbase, k32, "MoveFileExW");
        detour::install_detour(fn, reinterpret_cast<void*>(&hooked_move_file_ex_w),
                &inline_move_file_ex_w_detour, true, &inline_orig_move_file_ex_w);
    }
    if (!inline_create_process_w_detour.patched) {
        void* fn = resolve_proc_preferred(kbase, k32, "CreateProcessW");
        detour::install_detour(fn, reinterpret_cast<void*>(&hooked_create_process_w),
                &inline_create_process_w_detour, true, &inline_orig_create_process_w);
    }
    if (!inline_create_process_a_detour.patched) {
        void* fn = resolve_proc_preferred(k32, kbase, "CreateProcessA");
        detour::install_detour(fn, reinterpret_cast<void*>(&hooked_create_process_a),
                &inline_create_process_a_detour, true, &inline_orig_create_process_a);
    }
}

void scan_and_install_file_process_iat_guards() {
    if (!guard_active.load(std::memory_order_acquire)
            || guard_shutting_down.load(std::memory_order_acquire)) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(guard_mutex);
        install_file_proc_inline_detours_locked();
    }
    const auto self_lo = core_range_base.load(std::memory_order_acquire);
    const auto self_hi = core_range_end.load(std::memory_order_acquire);
    static wchar_t win_dir[MAX_PATH]{};
    static std::size_t win_dir_len = 0;
    if (win_dir_len == 0) {
        const UINT len = GetWindowsDirectoryW(win_dir, MAX_PATH);
        if (len > 0 && len < MAX_PATH) {
            win_dir_len = static_cast<std::size_t>(len);
        }
    }
    std::vector<HMODULE> candidates;
    // Enumerate loaded modules BEFORE acquiring guard_mutex to avoid Loader-Lock / guard_mutex inversion.
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) {
        const wchar_t* kFallback[] = {L"java.dll", L"nio.dll", L"jvm.dll"};
        for (const wchar_t* name : kFallback) {
            HMODULE mod = GetModuleHandleW(name);
            if (mod != nullptr) candidates.push_back(mod);
        }
    } else {
        MODULEENTRY32W me{};
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                HMODULE mod = me.hModule;
                if (mod == nullptr) continue;
                const auto base = reinterpret_cast<std::uintptr_t>(me.modBaseAddr);
                if (self_lo != 0 && base >= self_lo && base < self_hi) continue;
                if (win_dir_len > 0 && starts_with_ci(me.szExePath, win_dir, win_dir_len)) continue;
                candidates.push_back(mod);
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
    }
    if (candidates.empty()) return;
    std::lock_guard<std::mutex> lock(guard_mutex);
    if (!guard_active.load(std::memory_order_acquire)
            || guard_shutting_down.load(std::memory_order_acquire)) {
        return;
    }
    for (HMODULE mod : candidates) {
        if (std::find(scanned_file_proc_mods.begin(),
                scanned_file_proc_mods.end(), mod) != scanned_file_proc_mods.end()) {
            continue;
        }
        scanned_file_proc_mods.push_back(mod);
        install_file_proc_iat_for_module_locked(mod);
    }
}

void verify_java_iat_guards_locked() {
    detour::InlineDetour* detours[] = {
        &inline_jvm_stop_thread_detour,
        &inline_jvm_suspend_thread_detour,
        &inline_jvm_get_all_threads_detour,
        &inline_delete_file_w_detour,
        &inline_move_file_ex_w_detour,
        &inline_create_process_w_detour,
        &inline_create_process_a_detour,
        &inline_load_library_ex_w_detour,
        &inline_get_proc_address_for_caller_detour,
        &inline_get_proc_address_detour,
        &inline_free_library_detour,
    };
    for (auto* d : detours) {
        if (detour::verify_and_heal_detour(d)) {
            atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
        }
    }
    for (const auto& entry : java_iat_slots) {
        if (!is_readable_ptr(reinterpret_cast<std::uintptr_t>(entry.slot), sizeof(void*))
                || *entry.slot == entry.hook) {
            continue;
        }
        ScopedSelfProtect auth;
        DWORD old_prot = 0;
        if (VirtualProtect(entry.slot, sizeof(void*), PAGE_READWRITE, &old_prot)) {
            *entry.slot = entry.hook;
            VirtualProtect(entry.slot, sizeof(void*), old_prot, &old_prot);
        }
    }
}

void restore_java_iat_guards_locked() {
    for (const auto& entry : java_iat_slots) {
        if (!is_readable_ptr(reinterpret_cast<std::uintptr_t>(entry.slot), sizeof(void*))
                || entry.original == nullptr) {
            continue;
        }
        DWORD old_prot = 0;
        if (VirtualProtect(entry.slot, sizeof(void*), PAGE_READWRITE, &old_prot)) {
            *entry.slot = entry.original;
            VirtualProtect(entry.slot, sizeof(void*), old_prot, &old_prot);
        }
    }
    java_iat_slots.clear();
    scanned_file_proc_mods.clear();
    detour::remove_detour(&inline_jvm_stop_thread_detour);
    inline_orig_jvm_stop_thread.store(nullptr, std::memory_order_release);
    detour::remove_detour(&inline_jvm_suspend_thread_detour);
    inline_orig_jvm_suspend_thread.store(nullptr, std::memory_order_release);
    detour::remove_detour(&inline_jvm_get_all_threads_detour);
    inline_orig_jvm_get_all_threads.store(nullptr, std::memory_order_release);
    detour::remove_detour(&inline_delete_file_w_detour);
    inline_orig_delete_file_w.store(nullptr, std::memory_order_release);
    detour::remove_detour(&inline_move_file_ex_w_detour);
    inline_orig_move_file_ex_w.store(nullptr, std::memory_order_release);
    detour::remove_detour(&inline_create_process_w_detour);
    inline_orig_create_process_w.store(nullptr, std::memory_order_release);
    detour::remove_detour(&inline_create_process_a_detour);
    inline_orig_create_process_a.store(nullptr, std::memory_order_release);
    detour::remove_detour(&inline_load_library_ex_w_detour);
    inline_orig_load_library_ex_w.store(nullptr, std::memory_order_release);
    detour::remove_detour(&inline_get_proc_address_for_caller_detour);
    inline_orig_get_proc_address_for_caller.store(nullptr, std::memory_order_release);
    detour::remove_detour(&inline_get_proc_address_detour);
    inline_orig_get_proc_address.store(nullptr, std::memory_order_release);
    detour::remove_detour(&inline_free_library_detour);
    inline_orig_free_library.store(nullptr, std::memory_order_release);
    loadlib_iat_installed.store(false, std::memory_order_release);
}

void scan_existing_foreign_modules() {
    if (initial_mod_scan_done.exchange(true, std::memory_order_acq_rel)) return;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    const auto self_lo = core_range_base.load(std::memory_order_acquire);
    const auto self_hi = core_range_end.load(std::memory_order_acquire);
    if (Module32FirstW(snap, &me)) {
        do {
            const auto base = reinterpret_cast<std::uintptr_t>(me.modBaseAddr);
            const auto end = base + static_cast<std::uintptr_t>(me.modBaseSize);
            if (self_lo != 0 && base >= self_lo && base < self_hi) continue;
            if (is_whitelisted_dll_wide(me.szExePath, me.szModule)) continue;
            register_foreign_mod_span(base, end);
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
}

bool ranges_overlap(std::uintptr_t a_lo, std::uintptr_t a_hi, std::uintptr_t b_lo, std::uintptr_t b_hi) {
    if (a_lo >= a_hi || b_lo >= b_hi) return false;
    return !(a_hi <= b_lo || a_lo >= b_hi);
}

bool is_clone_scan_protect(DWORD protect) {
    if ((protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) return false;
    const DWORD base = protect & 0xff;
    return base == PAGE_EXECUTE
            || base == PAGE_EXECUTE_READ
            || base == PAGE_EXECUTE_READWRITE
            || base == PAGE_EXECUTE_WRITECOPY;
}

std::vector<std::uintptr_t> seen_clone_addrs;
std::vector<std::uintptr_t> seen_private_pe_bases;
std::uint64_t next_clone_scan_ms = 0;

void scan_direct_env_block_locked() {
    LPWCH raw_env = GetEnvironmentStringsW();
    if (raw_env == nullptr) return;
    struct EnvTarget {
        const wchar_t* prefix;
        std::size_t prefix_chars;
        std::uint32_t bit;
    };
    static constexpr EnvTarget kTargets[] = {
        {L"JAVA_TOOL_OPTIONS=", 18, 1U << 0},
        {L"JDK_JAVA_OPTIONS=", 17, 1U << 1},
        {L"_JAVA_OPTIONS=", 14, 1U << 2},
    };
    std::uint32_t var_mask = 0;
    std::uint32_t suspect_mask = 0;
    for (const wchar_t* cur = raw_env; *cur != L'\0'; cur += std::wcslen(cur) + 1U) {
        for (const auto& t : kTargets) {
            if (!starts_with_ci(cur, t.prefix, t.prefix_chars)) continue;
            const wchar_t* val = cur + t.prefix_chars;
            while (*val == L' ' || *val == L'\t') ++val;
            if (*val == L'\0') break;
            var_mask |= t.bit;
            if (contains_ci(val, L"-javaagent")
                    || contains_ci(val, L"-agentlib")
                    || contains_ci(val, L"-agentpath")
                    || contains_ci(val, L"-xbootclasspath")
                    || contains_ci(val, L"-xrun")
                    || contains_ci(val, L"-dnocturne.")
                    || contains_ci(val, L"-dnoc.")) {
                suspect_mask |= t.bit;
            }
            break;
        }
    }
    FreeEnvironmentStringsW(raw_env);
    metrics.direct_env_var_mask |= var_mask;
    metrics.direct_env_suspect_mask |= suspect_mask;
}

void scan_private_syscall_clones_locked(bool force) {
    const std::uint64_t now = GetTickCount64();
    if (!force && next_clone_scan_ms != 0 && now < next_clone_scan_ms) return;
    next_clone_scan_ms = now + 8000ULL;

    scan_direct_env_block_locked();

    const std::uintptr_t self_lo = core_range_base.load(std::memory_order_acquire);
    const std::uintptr_t self_hi = core_range_end.load(std::memory_order_acquire);
    std::uintptr_t slab_base = 0;
    std::size_t slab_size = 0;
    const bool has_slab = direct_syscall::stub_slab_range(&slab_base, &slab_size);
    const std::uintptr_t slab_hi = has_slab ? (slab_base + slab_size) : 0;

    const bool allow_neutralize = metrics.direct_syscalls_ready
            && !deferred_win_guard_override.load(std::memory_order_acquire)
            && read_bool_prop(saved_runtime_env, "noc.extremeNative", true)
            && !read_bool_prop(saved_runtime_env, "noc.deferWinGuard", false)
            && read_bool_prop(saved_runtime_env, "noc.neutralizeCloneStubs", true);

    constexpr std::size_t kChunk = 65536;
    constexpr std::size_t kOverlap = 32;
    std::vector<unsigned char> buf(kChunk + kOverlap);
    const HANDLE self_proc = GetCurrentProcess();

    std::uintptr_t cursor = 0x10000ULL;
    std::uintptr_t last_checked_alloc_base = 0;
    constexpr std::uintptr_t kUserLimit = 0x00007FFFFFFE0000ULL;
    MEMORY_BASIC_INFORMATION mbi{};
    while (cursor < kUserLimit && VirtualQuery(reinterpret_cast<LPCVOID>(cursor), &mbi, sizeof(mbi)) != 0) {
        const auto reg_base = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
        const auto reg_end = reg_base + mbi.RegionSize;
        if (mbi.RegionSize == 0 || reg_end <= cursor) break;
        cursor = reg_end;

        if (mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE) continue;
        if (!is_clone_scan_protect(mbi.Protect)) continue;
        // Skip multi-megabyte allocations such as HotSpot JIT CodeCache segments.
        if (mbi.RegionSize < 16 || mbi.RegionSize > (2ULL * 1024ULL * 1024ULL)) continue;
        if (ranges_overlap(reg_base, reg_end, self_lo, self_hi)) continue;
        if (has_slab && ranges_overlap(reg_base, reg_end, slab_base, slab_hi)) continue;

        const auto alloc_base = reinterpret_cast<std::uintptr_t>(mbi.AllocationBase);
        if (alloc_base >= 0x10000ULL && alloc_base != last_checked_alloc_base) {
            last_checked_alloc_base = alloc_base;
            if (!ranges_overlap(alloc_base, alloc_base + 4096ULL, self_lo, self_hi)
                    && (!has_slab || !ranges_overlap(alloc_base, alloc_base + 4096ULL, slab_base, slab_hi))
                    && std::find(seen_private_pe_bases.begin(), seen_private_pe_bases.end(), alloc_base)
                            == seen_private_pe_bases.end()) {
                std::array<unsigned char, 1024> hdr_buf{};
                SIZE_T hdr_read = 0;
                if (ReadProcessMemory(self_proc, reinterpret_cast<LPCVOID>(alloc_base),
                        hdr_buf.data(), hdr_buf.size(), &hdr_read)
                        && hdr_read >= sizeof(IMAGE_DOS_HEADER)) {
                    IMAGE_DOS_HEADER dos{};
                    std::memcpy(&dos, hdr_buf.data(), sizeof(dos));
                    if (dos.e_magic == IMAGE_DOS_SIGNATURE
                            && dos.e_lfanew >= static_cast<LONG>(sizeof(IMAGE_DOS_HEADER))
                            && static_cast<std::size_t>(dos.e_lfanew) + sizeof(IMAGE_NT_HEADERS64) <= hdr_read) {
                        IMAGE_NT_HEADERS64 nt{};
                        std::memcpy(&nt, hdr_buf.data() + dos.e_lfanew, sizeof(nt));
                        if (nt.Signature == IMAGE_NT_SIGNATURE
                                && nt.FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64) {
                            if (seen_private_pe_bases.size() < 256) {
                                seen_private_pe_bases.push_back(alloc_base);
                            }
                            ++metrics.private_pe_clone_count;
                        }
                    }
                }
            }
        }

        for (std::uintptr_t off = reg_base; off < reg_end; off += kChunk) {
            const std::size_t remain = static_cast<std::size_t>(reg_end - off);
            const std::size_t payload = std::min<std::size_t>(remain, kChunk);
            const std::size_t to_read = std::min<std::size_t>(remain, kChunk + kOverlap);
            SIZE_T bytes_read = 0;
            if (!ReadProcessMemory(self_proc, reinterpret_cast<LPCVOID>(off), buf.data(), to_read, &bytes_read)
                    || bytes_read < 11) {
                continue;
            }
            const std::size_t scan_end = std::min<std::size_t>(payload, bytes_read - 10);
            for (std::size_t i = 0; i < scan_end; ++i) {
                if (buf[i] != 0x4C || buf[i + 1] != 0x8B || buf[i + 2] != 0xD1) {
                    continue;
                }
                // Skip up to 8 bytes of NOP/operand-size alignment padding before `mov eax, imm32`.
                std::size_t mov_idx = i + 3;
                const std::size_t max_pad = std::min<std::size_t>(bytes_read, i + 11);
                while (mov_idx < max_pad && (buf[mov_idx] == 0x90 || buf[mov_idx] == 0x66)) {
                    ++mov_idx;
                }
                if (mov_idx + 8 > bytes_read || buf[mov_idx] != 0xB8
                        || buf[mov_idx + 3] != 0x00 || buf[mov_idx + 4] != 0x00) {
                    continue;
                }
                const std::uint16_t ssn = static_cast<std::uint16_t>(buf[mov_idx + 1])
                        | (static_cast<std::uint16_t>(buf[mov_idx + 2]) << 8);
                if (ssn >= 0x0600U) continue;

                const std::size_t body = mov_idx + 5;
                bool matched = false;
                if (body + 3 <= bytes_read && buf[body] == 0x0F && buf[body + 1] == 0x05 && buf[body + 2] == 0xC3) {
                    matched = true;
                } else if (body + 13 <= bytes_read && buf[body] == 0xF6 && buf[body + 1] == 0x04
                        && buf[body + 2] == 0x25) {
                    const std::size_t max_k = std::min<std::size_t>(bytes_read - 3, body + 20);
                    for (std::size_t k = body + 6; k <= max_k; ++k) {
                        if (buf[k] == 0x0F && buf[k + 1] == 0x05 && buf[k + 2] == 0xC3) {
                            matched = true;
                            break;
                        }
                    }
                }
                if (!matched) continue;

                const std::uintptr_t stub_addr = off + i;
                if (std::find(seen_clone_addrs.begin(), seen_clone_addrs.end(), stub_addr)
                        == seen_clone_addrs.end()) {
                    if (seen_clone_addrs.size() < 256) {
                        seen_clone_addrs.push_back(stub_addr);
                    }
                    ++metrics.clone_stub_count;
                }
                if (allow_neutralize) {
                    // Return STATUS_ACCESS_DENIED (0xC0000022) before the cloned syscall executes.
                    ScopedSelfProtect auth;
                    PVOID prot_base = reinterpret_cast<PVOID>(stub_addr);
                    SIZE_T prot_sz = 8;
                    ULONG old_prot = 0;
                    if (direct_syscall::nt_protect_virtual_memory(
                            self_proc, &prot_base, &prot_sz, PAGE_EXECUTE_READWRITE, &old_prot) >= 0) {
                        static constexpr unsigned char kDenyStub[8] = {
                            0xB8, 0x22, 0x00, 0x00, 0xC0, 0xC3, 0x90, 0x90
                        };
                        std::memcpy(reinterpret_cast<void*>(stub_addr), kDenyStub, sizeof(kDenyStub));
                        FlushInstructionCache(self_proc, reinterpret_cast<LPCVOID>(stub_addr), sizeof(kDenyStub));
                        prot_base = reinterpret_cast<PVOID>(stub_addr);
                        prot_sz = 8;
                        direct_syscall::nt_protect_virtual_memory(
                                self_proc, &prot_base, &prot_sz, old_prot, &old_prot);
                        ++metrics.clone_stub_heals;
                        atomic_blocked_tamper.fetch_add(1, std::memory_order_relaxed);
                    }
                }
                i = mov_idx + 4;
            }
        }
    }
}

}  // namespace

namespace internal {

bool ip_in_foreign_mod(std::uintptr_t ip) {
    return noc::platform::ip_in_foreign_mod(ip);
}

void quarantine_module_sha256_by_ip(std::uintptr_t offending_ip) {
    noc::platform::quarantine_module_sha256_by_ip(offending_ip);
}

void snapshot_ntdll_stubs(HMODULE ntdll) {
    noc::platform::snapshot_ntdll_stubs(ntdll);
}

bool has_ntdll_baselines() {
    return !ntdll_baselines.empty();
}

void verify_ntdll_stubs_locked() {
    noc::platform::verify_ntdll_stubs_locked();
}

void verify_win32_thread_stubs_locked() {
    noc::platform::verify_win32_thread_stubs_locked();
}

void register_ldr_dll_notification(HMODULE ntdll) {
    if (ldr_dll_cookie != nullptr || ntdll == nullptr) return;
    scan_existing_foreign_modules();
    auto reg_ldr = reinterpret_cast<LdrRegisterDllNotificationFn>(
            GetProcAddress(ntdll, "LdrRegisterDllNotification"));
    if (reg_ldr != nullptr) {
        reg_ldr(0, ldr_dll_callback, nullptr, &ldr_dll_cookie);
    }
}

void unregister_ldr_dll_notification() {
    if (ldr_dll_cookie == nullptr) return;
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (ntdll != nullptr) {
        auto unreg_ldr = reinterpret_cast<LdrUnregisterDllNotificationFn>(
                GetProcAddress(ntdll, "LdrUnregisterDllNotification"));
        if (unreg_ldr != nullptr) {
            unreg_ldr(ldr_dll_cookie);
        }
    }
    ldr_dll_cookie = nullptr;
}

void install_java_iat_guards_locked() {
    noc::platform::install_java_iat_guards_locked();
}

void install_loadlib_iat_guards_locked() {
    noc::platform::install_loadlib_iat_guards_locked();
}

void scan_and_install_file_process_iat_guards() {
    noc::platform::scan_and_install_file_process_iat_guards();
}

void reset_loadlib_iat_installed() {
    loadlib_iat_installed.store(false, std::memory_order_release);
}

void verify_java_iat_guards_locked() {
    noc::platform::verify_java_iat_guards_locked();
}

void restore_java_iat_guards_locked() {
    noc::platform::restore_java_iat_guards_locked();
}

void scan_existing_foreign_modules() {
    noc::platform::scan_existing_foreign_modules();
}

void scan_direct_env_block_locked() {
    noc::platform::scan_direct_env_block_locked();
}

void scan_private_syscall_clones_locked(bool force) {
    noc::platform::scan_private_syscall_clones_locked(force);
}

}  // namespace internal

std::uint32_t freeze_foreign_module_threads(std::uintptr_t offending_code_addr) {
    if (offending_code_addr < 0x10000) return 0;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(offending_code_addr), &mbi, sizeof(mbi)) != sizeof(mbi)
            || mbi.State != MEM_COMMIT) {
        return 0;
    }
    const auto alloc_base = reinterpret_cast<std::uintptr_t>(mbi.AllocationBase);
    if (alloc_base == 0 || (metrics.core_base != 0 && alloc_base == metrics.core_base)) {
        return 0;
    }

    std::uintptr_t span_start = alloc_base;
    std::uintptr_t span_end = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    HMODULE mod = nullptr;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCSTR>(offending_code_addr), &mod) && mod != nullptr) {
        wchar_t path[MAX_PATH]{};
        const DWORD plen = GetModuleFileNameW(mod, path, MAX_PATH);
        if (plen > 0) {
            for (DWORD i = 0; i < plen; ++i) {
                if (path[i] >= L'A' && path[i] <= L'Z') path[i] = static_cast<wchar_t>(path[i] + 32);
            }
            if (std::wcsstr(path, L"\\windows\\system32\\") != nullptr
                    || std::wcsstr(path, L"\\windows\\syswow64\\") != nullptr
                    || std::wcsstr(path, L"\\jvm.dll") != nullptr
                    || std::wcsstr(path, L"\\opengl32.dll") != nullptr) {
                return 0;
            }
        }
        const auto mod_base = reinterpret_cast<std::uintptr_t>(mod);
        IMAGE_DOS_HEADER dos{};
        if (is_readable_ptr(mod_base, sizeof(dos))) {
            std::memcpy(&dos, reinterpret_cast<const void*>(mod_base), sizeof(dos));
            if (dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew >= 0 && dos.e_lfanew < 0x1000) {
                IMAGE_NT_HEADERS64 nt{};
                if (is_readable_ptr(mod_base + static_cast<std::uintptr_t>(dos.e_lfanew), sizeof(nt))) {
                    std::memcpy(&nt, reinterpret_cast<const void*>(mod_base + static_cast<std::uintptr_t>(dos.e_lfanew)),
                            sizeof(nt));
                    if (nt.Signature == IMAGE_NT_SIGNATURE && nt.OptionalHeader.SizeOfImage > 0) {
                        span_start = mod_base;
                        span_end = mod_base + nt.OptionalHeader.SizeOfImage;
                    }
                }
            }
        }
    } else {
        std::uintptr_t probe = span_end;
        for (int i = 0; i < 64; ++i) {
            MEMORY_BASIC_INFORMATION next{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(probe), &next, sizeof(next)) != sizeof(next)) break;
            if (reinterpret_cast<std::uintptr_t>(next.AllocationBase) != alloc_base || next.RegionSize == 0) break;
            span_end = probe + next.RegionSize;
            probe = span_end;
        }
    }

    HMODULE jvm_mod = GetModuleHandleA("jvm.dll");
    const auto jvm_start = reinterpret_cast<std::uintptr_t>(jvm_mod);
    if (jvm_start != 0 && span_start == jvm_start) return 0;

    quarantine_module_sha256_by_ip(offending_code_addr);

    using NtQueryInformationThreadFn = LONG (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static const auto nt_query_thread = []() -> NtQueryInformationThreadFn {
        HMODULE ntdll = GetModuleHandleA("ntdll.dll");
        return ntdll != nullptr
                ? reinterpret_cast<NtQueryInformationThreadFn>(GetProcAddress(ntdll, "NtQueryInformationThread"))
                : nullptr;
    }();
    const std::uintptr_t sleep_stub = direct_syscall::acquire_sandbox_sleep_stub();
    if (sleep_stub == 0) return 0;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    ScopedSelfProtect auth;
    const DWORD pid = GetCurrentProcessId();
    const DWORD self_tid = GetCurrentThreadId();
    std::uint32_t frozen = 0;

    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid || te.th32ThreadID == self_tid || is_protected_tid(te.th32ThreadID)) {
                continue;
            }
            HANDLE thr = static_cast<HANDLE>(open_thread_with_dacl_recovery(
                    te.th32ThreadID,
                    THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION,
                    false, nullptr));
            if (thr == nullptr) continue;

            std::uintptr_t start_addr = 0;
            if (nt_query_thread != nullptr) {
                constexpr ULONG kThreadQuerySetWin32StartAddress = 9;
                nt_query_thread(thr, kThreadQuerySetWin32StartAddress, &start_addr, sizeof(start_addr), nullptr);
            }
            const bool start_in_offender = (start_addr >= span_start && start_addr < span_end);

            ULONG prev_suspend = 0;
            const LONG s_st = direct_syscall::nt_suspend_thread(thr, &prev_suspend);
            if (s_st >= 0) {
                CONTEXT ctx{};
                ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
                if (direct_syscall::nt_get_context_thread(thr, &ctx) >= 0) {
                    const bool rip_in_offender = (ctx.Rip >= span_start && ctx.Rip < span_end);
                    const bool already_sleeping = (ctx.Rip >= sleep_stub && ctx.Rip < sleep_stub + 32);
                    bool stack_in_offender = false;
                    if (!start_in_offender && !rip_in_offender && !already_sleeping
                            && ctx.Rsp >= 0x10000 && (ctx.Rsp & 7ULL) == 0ULL) {
                        std::uintptr_t stack_slots[48]{};
                        if (is_readable_ptr(static_cast<std::uintptr_t>(ctx.Rsp), sizeof(stack_slots))) {
                            std::memcpy(stack_slots, reinterpret_cast<const void*>(ctx.Rsp), sizeof(stack_slots));
                            for (std::uintptr_t ret : stack_slots) {
                                if (ret >= span_start && ret < span_end) {
                                    stack_in_offender = true;
                                    break;
                                }
                            }
                        }
                    }
                    if ((start_in_offender || rip_in_offender || stack_in_offender) && !already_sleeping) {
                        ctx.Rip = sleep_stub;
                        ctx.ContextFlags = CONTEXT_CONTROL;
                        if (direct_syscall::nt_set_context_thread(thr, &ctx) >= 0) {
                            ++frozen;
                        }
                    }
                }
                if (prev_suspend == 0) {
                    direct_syscall::nt_resume_thread(thr, nullptr);
                }
            }
            CloseHandle(thr);
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return frozen;
}

}  // namespace noc::platform


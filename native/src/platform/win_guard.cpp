#include "noc/win_guard.hpp"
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
#include <bcrypt.h>
#include <tlhelp32.h>

namespace noc::platform {
namespace {

struct AddrRange {
    std::uintptr_t base{0};
    std::uintptr_t end{0};
};

struct NtdllStubBaseline {
    std::uintptr_t address{0};
    std::array<unsigned char, 16> bytes{};
};

std::mutex guard_mutex;
WinGuardMetrics metrics{};
std::vector<AddrRange> code_extents;
unsigned char* text_backup_buf = nullptr;
std::size_t text_backup_bytes = 0;
std::vector<AddrRange> jvm_ro_ranges;
std::vector<NtdllStubBaseline> ntdll_baselines;
std::vector<NtdllStubBaseline> win32_thread_baselines;
std::vector<NtdllStubBaseline> jvm_thread_baselines;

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
HANDLE watchdog_thread = nullptr;
HANDLE watchdog_stop_event = nullptr;
BackgroundAuditCallback registered_bg_cb = nullptr;
jvmtiEnv* saved_runtime_env = nullptr;
PVOID ldr_dll_cookie = nullptr;
std::atomic<bool> deferred_win_guard_override{false};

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

struct ForeignModSlot {
    std::atomic<std::uintptr_t> base{0};
    std::atomic<std::uintptr_t> end{0};
};

struct RogueStriker {
    std::atomic<DWORD> tid{0};
    std::atomic<std::uint32_t> strikes{0};
    std::atomic<bool> suspended{false};
};

constexpr std::size_t kMaxForeignMods = 64;
constexpr std::size_t kMaxRogueStrikers = 32;
ForeignModSlot foreign_mods[kMaxForeignMods]{};
RogueStriker rogue_strikers[kMaxRogueStrikers]{};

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

std::atomic<bool> guard_active{false};
std::atomic<bool> guard_shutting_down{false};
std::atomic<bool> heal_ntdll_stubs{true};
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
std::atomic<std::uint64_t> tactical_expiry_ms{0};
std::atomic<std::uint64_t> atomic_tactical_hits{0};
std::atomic<bool> gc_in_progress{false};
std::atomic<bool> holder_needs_rearm{false};
std::atomic<bool> pending_rearm_all_threads{false};
std::atomic<bool> holder_watch_active{false};
std::atomic<std::uintptr_t> holder_addr{0};
std::atomic<std::uint64_t> holder_expected{0};
std::atomic<std::uint8_t> holder_width{4};
std::atomic<std::uint64_t> atomic_gc_epoch{0};
std::atomic<std::uint64_t> atomic_holder_dr_saves{0};
constexpr std::size_t kMaxMetaspaceLocks = 64;
constexpr std::size_t kMaxStepRestores = 16;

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

MetaspaceLockSlot metaspace_slots[kMaxMetaspaceLocks]{};
PendingMsRestore pending_ms_restores[kMaxStepRestores]{};
std::atomic<DWORD> watchdog_tid{0};
std::atomic<DWORD> authorized_self_tids[8]{};
std::atomic<DWORD> protected_tids[16]{};
std::atomic<std::uint64_t> atomic_dr_hits{0};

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
std::atomic<std::uint64_t> atomic_blocked_tamper{0};
std::atomic<std::uint32_t> atomic_armed_threads{0};
std::atomic<std::uint64_t> atomic_watchdog_ticks{0};
std::atomic<std::uint32_t> atomic_blocked_dll_loads{0};
std::atomic<std::uint32_t> atomic_blocked_injections{0};
std::atomic<bool> guard_native_load_enabled{true};

bool is_striker_elevated(DWORD tid) {
    if (tid == 0) return false;
    for (const auto& s : rogue_strikers) {
        if (s.tid.load(std::memory_order_acquire) == tid) {
            return s.strikes.load(std::memory_order_acquire) >= 2U;
        }
    }
    return false;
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

std::mutex sha256_mutex;
constexpr std::size_t kMaxBlockedSha256 = 64;
std::vector<std::array<unsigned char, 32>> blocked_dll_sha256;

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
        if ((nt_suspend_thread_patch.patched && addr == nt_suspend_thread_patch.target)
                || (nt_open_thread_patch.patched && addr == nt_open_thread_patch.target)
                || (nt_create_thread_ex_patch.patched && addr == nt_create_thread_ex_patch.target)
                || (nt_queue_apc_patch.patched && addr == nt_queue_apc_patch.target)
                || (nt_write_vm_patch.patched && addr == nt_write_vm_patch.target)
                || (nt_alloc_vm_patch.patched && addr == nt_alloc_vm_patch.target)) {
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
    verify_12byte_detour_locked(&nt_suspend_thread_patch, reinterpret_cast<void*>(&hooked_nt_suspend_thread));
    verify_12byte_detour_locked(&nt_open_thread_patch, reinterpret_cast<void*>(&hooked_nt_open_thread));
    verify_12byte_detour_locked(&nt_create_thread_ex_patch, reinterpret_cast<void*>(&hooked_nt_create_thread_ex));
    verify_12byte_detour_locked(&nt_queue_apc_patch, reinterpret_cast<void*>(&hooked_nt_queue_apc_thread));
    verify_12byte_detour_locked(&nt_write_vm_patch, reinterpret_cast<void*>(&hooked_nt_write_virtual_memory));
    verify_12byte_detour_locked(&nt_alloc_vm_patch, reinterpret_cast<void*>(&hooked_nt_allocate_virtual_memory));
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
    JvmStopThreadFn orig = orig_jvm_stop_thread.load(std::memory_order_acquire);
    if (orig == nullptr) {
        HMODULE jvm = GetModuleHandleA("jvm.dll");
        orig = jvm != nullptr ? reinterpret_cast<JvmStopThreadFn>(GetProcAddress(jvm, "JVM_StopThread")) : nullptr;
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
    JvmSuspendThreadFn orig = orig_jvm_suspend_thread.load(std::memory_order_acquire);
    if (orig == nullptr) {
        HMODULE jvm = GetModuleHandleA("jvm.dll");
        orig = jvm != nullptr ? reinterpret_cast<JvmSuspendThreadFn>(GetProcAddress(jvm, "JVM_SuspendThread")) : nullptr;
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
    JvmGetAllThreadsFn orig = orig_jvm_get_all_threads.load(std::memory_order_acquire);
    if (orig == nullptr) {
        HMODULE jvm = GetModuleHandleA("jvm.dll");
        orig = jvm != nullptr ? reinterpret_cast<JvmGetAllThreadsFn>(GetProcAddress(jvm, "JVM_GetAllThreads")) : nullptr;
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

void install_java_iat_guards_locked() {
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

std::atomic<LoadLibExWFn> orig_load_library_ex_w{nullptr};
std::atomic<LoadLibWFn> orig_load_library_w{nullptr};
std::atomic<LoadLibExAFn> orig_load_library_ex_a{nullptr};
std::atomic<LoadLibAFn> orig_load_library_a{nullptr};
std::atomic<bool> loadlib_iat_installed{false};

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
    LoadLibExWFn orig = orig_load_library_ex_w.load(std::memory_order_acquire);
    if (orig == nullptr) orig = LoadLibraryExW;
    if (get_tls_flag(loadlib_iat_tls)) return orig(lib_file_name, file, flags);
    bool block = false;
    HMODULE result = nullptr;
    {
        ScopedTlsFlag tls_guard(loadlib_iat_tls);
        block = should_block_dll_load_wide(
                lib_file_name, flags, reinterpret_cast<std::uintptr_t>(__builtin_return_address(0)));
        result = block ? nullptr : orig(lib_file_name, file, flags);
    }
    if (block) SetLastError(ERROR_ACCESS_DENIED);
    return result;
}

HMODULE WINAPI hooked_load_library_w(LPCWSTR lib_file_name) {
    LoadLibWFn orig = orig_load_library_w.load(std::memory_order_acquire);
    if (orig == nullptr) orig = LoadLibraryW;
    if (get_tls_flag(loadlib_iat_tls)) return orig(lib_file_name);
    bool block = false;
    HMODULE result = nullptr;
    {
        ScopedTlsFlag tls_guard(loadlib_iat_tls);
        block = should_block_dll_load_wide(
                lib_file_name, 0, reinterpret_cast<std::uintptr_t>(__builtin_return_address(0)));
        result = block ? nullptr : orig(lib_file_name);
    }
    if (block) SetLastError(ERROR_ACCESS_DENIED);
    return result;
}

HMODULE WINAPI hooked_load_library_ex_a(LPCSTR lib_file_name, HANDLE file, DWORD flags) {
    LoadLibExAFn orig = orig_load_library_ex_a.load(std::memory_order_acquire);
    if (orig == nullptr) orig = LoadLibraryExA;
    if (get_tls_flag(loadlib_iat_tls) || lib_file_name == nullptr || lib_file_name[0] == '\0') {
        return orig(lib_file_name, file, flags);
    }
    wchar_t wide[520]{};
    const int n = MultiByteToWideChar(CP_ACP, 0, lib_file_name, -1, wide, 519);
    bool block = false;
    HMODULE result = nullptr;
    {
        ScopedTlsFlag tls_guard(loadlib_iat_tls);
        block = n > 0 && should_block_dll_load_wide(
                wide, flags, reinterpret_cast<std::uintptr_t>(__builtin_return_address(0)));
        result = block ? nullptr : orig(lib_file_name, file, flags);
    }
    if (block) SetLastError(ERROR_ACCESS_DENIED);
    return result;
}

HMODULE WINAPI hooked_load_library_a(LPCSTR lib_file_name) {
    LoadLibAFn orig = orig_load_library_a.load(std::memory_order_acquire);
    if (orig == nullptr) orig = LoadLibraryA;
    if (get_tls_flag(loadlib_iat_tls) || lib_file_name == nullptr || lib_file_name[0] == '\0') {
        return orig(lib_file_name);
    }
    wchar_t wide[520]{};
    const int n = MultiByteToWideChar(CP_ACP, 0, lib_file_name, -1, wide, 519);
    bool block = false;
    HMODULE result = nullptr;
    {
        ScopedTlsFlag tls_guard(loadlib_iat_tls);
        block = n > 0 && should_block_dll_load_wide(
                wide, 0, reinterpret_cast<std::uintptr_t>(__builtin_return_address(0)));
        result = block ? nullptr : orig(lib_file_name);
    }
    if (block) SetLastError(ERROR_ACCESS_DENIED);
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
    install_loadlib_iat_for_module_locked(GetModuleHandleW(L"java.dll"));
    install_loadlib_iat_for_module_locked(GetModuleHandleW(L"jvm.dll"));
}

void verify_java_iat_guards_locked() {
    for (const auto& entry : java_iat_slots) {
        if (entry.slot == nullptr || *entry.slot == entry.hook) continue;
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
        if (entry.slot == nullptr || entry.original == nullptr) continue;
        DWORD old_prot = 0;
        if (VirtualProtect(entry.slot, sizeof(void*), PAGE_READWRITE, &old_prot)) {
            *entry.slot = entry.original;
            VirtualProtect(entry.slot, sizeof(void*), old_prot, &old_prot);
        }
    }
    java_iat_slots.clear();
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

bool read_bool_prop(jvmtiEnv* runtime_env, const char* key, bool default_value);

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
        PVOID fresh_veh = AddVectoredExceptionHandler(1, portal_veh_handler);
        if (fresh_veh != nullptr) {
            PVOID old_veh = veh_handle;
            veh_handle = fresh_veh;
            if (old_veh != nullptr) {
                RemoveVectoredExceptionHandler(old_veh);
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
    arm_current_thread();
    HANDLE stop_event = reinterpret_cast<HANDLE>(stop_param);
    DWORD tick = 0;
    while (stop_event != nullptr
            && WaitForSingleObject(stop_event, 500) == WAIT_TIMEOUT) {
        ++tick;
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
        audit_gl_overlay();
        if ((tick & 3U) == 0) {
            // Periodically advance epoch so active threads refresh DR0-DR3 if stripped.
            arm_epoch.fetch_add(1, std::memory_order_release);
        }
        arm_current_thread();
    }
    return 0;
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
    if (ntdll_baselines.empty() && ntdll != nullptr) {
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
    if (extreme_enabled && !deferred && ldr_dll_cookie == nullptr && ntdll != nullptr) {
        scan_existing_foreign_modules();
        auto reg_ldr = reinterpret_cast<LdrRegisterDllNotificationFn>(
                GetProcAddress(ntdll, "LdrRegisterDllNotification"));
        if (reg_ldr != nullptr) {
            reg_ldr(0, ldr_dll_callback, nullptr, &ldr_dll_cookie);
        }
    }
    if (extreme_enabled && !deferred) {
        install_java_iat_guards_locked();
        install_loadlib_iat_guards_locked();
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
        if (veh_handle != nullptr) {
            record_protected_tid(GetCurrentThreadId());
            guard_shutting_down.store(false, std::memory_order_release);
            guard_active.store(true, std::memory_order_release);
            need_initial_arm = true;
            metrics.veh_armed = true;
        }
    }

    if (extreme_enabled && !deferred && metrics.direct_syscalls_ready
            && read_bool_prop(runtime_env, "noc.guardTerminateProcess", true)) {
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
    if (extreme_enabled && !deferred && metrics.direct_syscalls_ready
            && read_bool_prop(runtime_env, "noc.guardThreadDetours", true) && ntdll != nullptr) {
        if (!nt_suspend_thread_patch.patched) {
            void* nst = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtSuspendThread"));
            patch_12byte_jump(nst, reinterpret_cast<void*>(&hooked_nt_suspend_thread), &nt_suspend_thread_patch);
        }
        if (!nt_open_thread_patch.patched) {
            void* notp = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtOpenThread"));
            patch_12byte_jump(notp, reinterpret_cast<void*>(&hooked_nt_open_thread), &nt_open_thread_patch);
        }
    }
    if (extreme_enabled && !deferred && metrics.direct_syscalls_ready
            && read_bool_prop(runtime_env, "noc.guardInjectionDetours", true) && ntdll != nullptr) {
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
    if (extreme_enabled && !deferred && watchdog_enabled && watchdog_thread == nullptr) {
        watchdog_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (watchdog_stop_event != nullptr) {
            DWORD created_tid = 0;
            watchdog_thread = CreateThread(nullptr, 0, watchdog_proc, watchdog_stop_event, 0, &created_tid);
            if (created_tid != 0) {
                watchdog_tid.store(created_tid, std::memory_order_release);
            }
            metrics.watchdog_active = (watchdog_thread != nullptr);
        }
    }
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
    {
        std::lock_guard<std::mutex> lock(guard_mutex);
        guard_shutting_down.store(true, std::memory_order_release);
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
    if (veh_handle != nullptr) {
        RemoveVectoredExceptionHandler(veh_handle);
        veh_handle = nullptr;
    }
    restore_12byte_jump(&k32_exit_proc_patch);
    restore_12byte_jump(&nt_term_proc_patch);
    restore_12byte_jump(&nt_open_thread_patch);
    restore_12byte_jump(&nt_suspend_thread_patch);
    restore_12byte_jump(&nt_create_thread_ex_patch);
    restore_12byte_jump(&nt_queue_apc_patch);
    restore_12byte_jump(&nt_write_vm_patch);
    restore_12byte_jump(&nt_alloc_vm_patch);
    restore_java_iat_guards_locked();
    loadlib_iat_installed.store(false, std::memory_order_release);
    if (ldr_dll_cookie != nullptr) {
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
    return copy;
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

}  // namespace noc::platform

#include "noc/dual_section.hpp"

#include <atomic>
#include <cstring>
#include <intrin.h>

namespace noc::platform {
namespace {

std::atomic<std::uint32_t> dual_section_counter{0};

std::uintptr_t generate_ptr_mask(const DualSection* out) {
    std::uintptr_t m = static_cast<std::uintptr_t>(__rdtsc());
    m ^= static_cast<std::uintptr_t>(GetCurrentProcessId()) << 17;
    m ^= static_cast<std::uintptr_t>(GetCurrentThreadId()) << 33;
    m ^= reinterpret_cast<std::uintptr_t>(out) * 0x9E3779B97F4A7C15ULL;
    m ^= (m >> 29);
    if (m == 0) {
        m = 0x5A3C91E72468BDF0ULL;
    }
    return m;
}

}  // namespace

bool allocate_dual_section(std::size_t size_bytes, DualPublicAccess access, DualSection* out) {
    if (out == nullptr || size_bytes == 0) {
        return false;
    }
    *out = DualSection{};
    const std::size_t aligned = (size_bytes + 4095U) & ~static_cast<std::size_t>(4095U);
    if (aligned == 0 || aligned > 0x7FFFFFFFU) {
        return false;
    }

    const DWORD sec_protect = (access == DualPublicAccess::ExecuteRead)
            ? PAGE_EXECUTE_READWRITE
            : PAGE_READWRITE;
    HANDLE section = CreateFileMappingW(
            INVALID_HANDLE_VALUE, nullptr, sec_protect,
            0U, static_cast<DWORD>(aligned), nullptr);
    if (section == nullptr) {
        return false;
    }

    const DWORD pub_desired = (access == DualPublicAccess::ExecuteRead)
            ? (FILE_MAP_READ | FILE_MAP_EXECUTE)
            : FILE_MAP_READ;
    void* pub_view = MapViewOfFile(section, pub_desired, 0U, 0U, aligned);
    void* rw_view = MapViewOfFile(section, FILE_MAP_READ | FILE_MAP_WRITE, 0U, 0U, aligned);

    // Windows retains the section backing object through the mapped view references,
    // leaving zero open section handles in this process handle table.
    CloseHandle(section);

    if (pub_view == nullptr || rw_view == nullptr) {
        if (pub_view != nullptr) UnmapViewOfFile(pub_view);
        if (rw_view != nullptr) UnmapViewOfFile(rw_view);
        return false;
    }

    const std::uintptr_t mask = generate_ptr_mask(out);
    out->public_va = reinterpret_cast<std::uintptr_t>(pub_view);
    out->masked_rw_va = reinterpret_cast<std::uintptr_t>(rw_view) ^ mask;
    out->ptr_mask = mask;
    out->size = aligned;
    out->access = access;
    out->active = true;
    dual_section_counter.fetch_add(1U, std::memory_order_relaxed);
    return true;
}

void free_dual_section(DualSection* ds) {
    if (ds == nullptr || !ds->active) {
        return;
    }
    if (ds->public_va != 0) {
        UnmapViewOfFile(reinterpret_cast<LPCVOID>(ds->public_va));
    }
    const std::uintptr_t rw_va = ds->masked_rw_va ^ ds->ptr_mask;
    if (rw_va != 0) {
        UnmapViewOfFile(reinterpret_cast<LPCVOID>(rw_va));
    }
    *ds = DualSection{};
    std::uint32_t cur = dual_section_counter.load(std::memory_order_relaxed);
    while (cur > 0U && !dual_section_counter.compare_exchange_weak(cur, cur - 1U, std::memory_order_relaxed)) {
    }
}

std::uint32_t active_dual_section_count() {
    return dual_section_counter.load(std::memory_order_relaxed);
}

}  // namespace noc::platform

#include "noc/inline_detour.hpp"
#include "noc/hde64.hpp"

#ifndef NOC_DETOUR_STANDALONE_TEST
#include "noc/direct_syscall.hpp"
#include "noc/win_guard.hpp"
#endif

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <vector>
#include <windows.h>

namespace noc::platform::detour {
namespace {

constexpr std::size_t kPoolPageSize = 4096U;
constexpr std::size_t kSlotSize = 128U;
constexpr std::size_t kSlotsPerPage = kPoolPageSize / kSlotSize;
constexpr std::size_t kTrampolineOffset = 16U;
constexpr std::size_t kTrampolineCapacity = kSlotSize - kTrampolineOffset;
constexpr std::uintptr_t kNearSearchRadius = 0x58000000ULL;  // ~1.375 GB
constexpr std::uintptr_t kAllocGranularity = 0x10000ULL;
constexpr std::uintptr_t kMinUserAddr = 0x10000ULL;
constexpr std::uintptr_t kMaxUserAddr = 0x00007FFFFFFE0000ULL;
constexpr std::size_t kMaxDetourRegistry = 64U;

struct PoolPage {
    std::uintptr_t base{0};
    std::size_t used_slots{0};
    bool locked_rx{false};
};

std::mutex detour_pool_mutex;
std::vector<PoolPage> pool_pages;
std::array<std::atomic<std::uintptr_t>, kMaxDetourRegistry> detoured_targets{};

bool protect_memory(void* addr, std::size_t size, ULONG new_prot, ULONG* old_prot) noexcept {
    if (addr == nullptr || size == 0 || old_prot == nullptr) return false;
#ifndef NOC_DETOUR_STANDALONE_TEST
    ScopedSelfProtect auth;
    if (direct_syscall::ready()) {
        PVOID pbase = addr;
        SIZE_T psz = size;
        if (direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &pbase, &psz, new_prot, old_prot) >= 0) {
            return true;
        }
    }
#endif
    return VirtualProtect(addr, size, new_prot, old_prot) != FALSE;
}

bool is_span_readable_exec(const void* addr, std::size_t size) noexcept {
    if (addr == nullptr || size == 0) return false;
    const auto start = reinterpret_cast<std::uintptr_t>(addr);
    if (start < kMinUserAddr || start > kMaxUserAddr - size) return false;
    std::uintptr_t cursor = start;
    const std::uintptr_t end = start + size;
    while (cursor < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(cursor), &mbi, sizeof(mbi)) != sizeof(mbi)) {
            return false;
        }
        if (mbi.State != MEM_COMMIT) return false;
        if ((mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0U) return false;
        const auto region_end = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (region_end <= cursor) return false;
        cursor = region_end;
    }
    return true;
}

bool fits_rel32(std::intptr_t delta) noexcept {
    return delta >= INT32_MIN && delta <= INT32_MAX;
}

bool within_near_radius(std::uintptr_t a, std::uintptr_t b) noexcept {
    const std::uintptr_t diff = a >= b ? (a - b) : (b - a);
    return diff <= kNearSearchRadius;
}

std::uintptr_t align_up(std::uintptr_t v, std::uintptr_t align) noexcept {
    return (v + (align - 1ULL)) & ~(align - 1ULL);
}

std::uintptr_t align_down(std::uintptr_t v, std::uintptr_t align) noexcept {
    return v & ~(align - 1ULL);
}

void* try_alloc_page_at(std::uintptr_t addr) noexcept {
    if (addr < kMinUserAddr || addr >= kMaxUserAddr - kPoolPageSize) return nullptr;
    return VirtualAlloc(reinterpret_cast<LPVOID>(addr), kPoolPageSize,
            MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
}

void* alloc_near_pool_page(std::uintptr_t target_addr) noexcept {
    const std::uintptr_t min_addr = target_addr > kNearSearchRadius
            ? (std::max)(kMinUserAddr, target_addr - kNearSearchRadius)
            : kMinUserAddr;
    const std::uintptr_t max_addr = (target_addr < kMaxUserAddr - kNearSearchRadius)
            ? (target_addr + kNearSearchRadius)
            : (kMaxUserAddr - kPoolPageSize);

    // Search downward from target first.
    std::uintptr_t cursor = align_down(target_addr, kAllocGranularity);
    while (cursor >= min_addr) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(cursor), &mbi, sizeof(mbi)) != sizeof(mbi)) {
            break;
        }
        const auto region_base = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
        if (mbi.State == MEM_FREE && mbi.RegionSize >= kPoolPageSize) {
            const std::uintptr_t region_end = region_base + mbi.RegionSize;
            const std::uintptr_t upper = (std::min)(cursor, region_end - kPoolPageSize);
            const std::uintptr_t cand = align_down(upper, kAllocGranularity);
            if (cand >= min_addr && cand >= region_base && cand + kPoolPageSize <= region_end) {
                if (void* mem = try_alloc_page_at(cand)) {
                    return mem;
                }
            }
        }
        if (region_base <= min_addr || region_base < kAllocGranularity) {
            break;
        }
        cursor = align_down(region_base - 1ULL, kAllocGranularity);
    }

    // Search upward from target.
    cursor = align_up(target_addr + kAllocGranularity, kAllocGranularity);
    while (cursor <= max_addr) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(cursor), &mbi, sizeof(mbi)) != sizeof(mbi)) {
            break;
        }
        const auto region_base = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
        const std::uintptr_t region_end = region_base + mbi.RegionSize;
        if (mbi.State == MEM_FREE && mbi.RegionSize >= kPoolPageSize) {
            const std::uintptr_t cand = align_up((std::max)(cursor, region_base), kAllocGranularity);
            if (cand <= max_addr && cand + kPoolPageSize <= region_end) {
                if (void* mem = try_alloc_page_at(cand)) {
                    return mem;
                }
            }
        }
        if (region_end <= cursor || region_end >= max_addr) {
            break;
        }
        cursor = align_up(region_end, kAllocGranularity);
    }

    return nullptr;
}

bool acquire_near_slot_locked(std::uintptr_t target_addr, std::size_t* out_page_idx, std::uintptr_t* out_slot_addr) noexcept {
    for (std::size_t i = 0; i < pool_pages.size(); ++i) {
        auto& page = pool_pages[i];
        if (page.used_slots < kSlotsPerPage && within_near_radius(page.base, target_addr)) {
            *out_slot_addr = page.base + (page.used_slots * kSlotSize);
            ++page.used_slots;
            *out_page_idx = i;
            return true;
        }
    }
    void* mem = alloc_near_pool_page(target_addr);
    if (mem == nullptr) {
        return false;
    }
    std::memset(mem, 0xCC, kPoolPageSize);
    PoolPage page{};
    page.base = reinterpret_cast<std::uintptr_t>(mem);
    page.used_slots = 1;
    page.locked_rx = false;
    pool_pages.push_back(page);
    *out_page_idx = pool_pages.size() - 1U;
    *out_slot_addr = page.base;
    return true;
}

void release_slot_locked(std::size_t page_idx, std::uintptr_t slot_addr) noexcept {
    if (page_idx >= pool_pages.size()) {
        return;
    }
    auto& page = pool_pages[page_idx];
    if (page.used_slots == 0U) {
        return;
    }
    if (page.base + (page.used_slots - 1U) * kSlotSize == slot_addr) {
        --page.used_slots;
        if (page.used_slots == 0U && !page.locked_rx) {
            VirtualFree(reinterpret_cast<LPVOID>(page.base), 0, MEM_RELEASE);
            pool_pages.erase(pool_pages.begin() + static_cast<std::ptrdiff_t>(page_idx));
        }
    }
}

void write_abs_jmp14(std::uint8_t* dst, std::uintptr_t addr) noexcept {
    dst[0] = 0xFF;
    dst[1] = 0x25;
    dst[2] = 0x00;
    dst[3] = 0x00;
    dst[4] = 0x00;
    dst[5] = 0x00;
    const std::uint64_t val = static_cast<std::uint64_t>(addr);
    std::memcpy(dst + 6, &val, sizeof(val));
}

bool build_relocated_trampoline(const std::uint8_t* src, std::size_t span,
        std::uint8_t* dst, std::uintptr_t dst_runtime_addr, std::size_t dst_cap) noexcept {
    const auto src_start = reinterpret_cast<std::uintptr_t>(src);
    const auto src_end = src_start + span;
    const auto dst_start = dst_runtime_addr;

    std::size_t src_off = 0;
    std::size_t dst_off = 0;
    bool ended_with_uncond_jmp = false;

    while (src_off < span) {
        hde64::Hde64s hs{};
        const std::uint32_t ilen = hde64::disasm(src + src_off, &hs);
        if (ilen == 0U || (hs.flags & hde64::F_ERROR) != 0U || src_off + ilen > span) {
            return false;
        }

        const std::uintptr_t cur_src = src_start + src_off;
        const std::uintptr_t cur_dst = dst_start + dst_off;
        const bool two_byte = (hs.opcode == 0x0fU);

        // 1. Unconditional relative jumps: JMP rel32 (E9) / JMP rel8 (EB)
        if (!two_byte && (hs.opcode == 0xe9U || hs.opcode == 0xebU)) {
            const std::intptr_t rel = (hs.opcode == 0xebU)
                    ? static_cast<std::int8_t>(hs.imm.imm8)
                    : static_cast<std::int32_t>(hs.imm.imm32);
            const std::uintptr_t abs_target = static_cast<std::uintptr_t>(
                    static_cast<std::intptr_t>(cur_src + ilen) + rel);
            if (abs_target >= src_start && abs_target < src_end) {
                return false;
            }
            if (dst_off + 14U > dst_cap) return false;
            write_abs_jmp14(dst + dst_off, abs_target);
            dst_off += 14U;
            src_off += ilen;
            ended_with_uncond_jmp = (src_off == span);
            continue;
        }

        // 2. Relative CALL rel32 (E8)
        if (!two_byte && hs.opcode == 0xe8U) {
            if ((hs.flags & hde64::F_IMM32) == 0U) return false;
            const std::intptr_t rel = static_cast<std::int32_t>(hs.imm.imm32);
            const std::uintptr_t abs_target = static_cast<std::uintptr_t>(
                    static_cast<std::intptr_t>(cur_src + ilen) + rel);
            if (dst_off + 16U > dst_cap) return false;
            // FF 15 02 00 00 00 | EB 08 | <8B abs_target>
            dst[dst_off + 0] = 0xFF;
            dst[dst_off + 1] = 0x15;
            dst[dst_off + 2] = 0x02;
            dst[dst_off + 3] = 0x00;
            dst[dst_off + 4] = 0x00;
            dst[dst_off + 5] = 0x00;
            dst[dst_off + 6] = 0xEB;
            dst[dst_off + 7] = 0x08;
            const std::uint64_t val = static_cast<std::uint64_t>(abs_target);
            std::memcpy(dst + dst_off + 8, &val, sizeof(val));
            dst_off += 16U;
            src_off += ilen;
            continue;
        }

        // 3. Conditional jumps: Jcc rel8 (0x70..0x7F) or Jcc rel32 (0x0F 0x80..0x8F)
        const bool is_jcc_short = !two_byte && (hs.opcode >= 0x70U && hs.opcode <= 0x7fU);
        const bool is_jcc_near = two_byte && (hs.opcode2 >= 0x80U && hs.opcode2 <= 0x8fU);
        if (is_jcc_short || is_jcc_near) {
            const std::intptr_t rel = is_jcc_short
                    ? static_cast<std::int8_t>(hs.imm.imm8)
                    : static_cast<std::int32_t>(hs.imm.imm32);
            const std::uintptr_t abs_target = static_cast<std::uintptr_t>(
                    static_cast<std::intptr_t>(cur_src + ilen) + rel);
            if (abs_target >= src_start && abs_target < src_end) {
                return false;
            }
            if (dst_off + 16U > dst_cap) return false;
            const std::uint8_t cond = static_cast<std::uint8_t>(
                    0x70U | ((is_jcc_short ? hs.opcode : hs.opcode2) & 0x0fU));
            dst[dst_off + 0] = static_cast<std::uint8_t>(cond ^ 0x01U);
            dst[dst_off + 1] = 14U;
            write_abs_jmp14(dst + dst_off + 2, abs_target);
            dst_off += 16U;
            src_off += ilen;
            continue;
        }

        // 4. LOOP / JRCXZ (0xE0..0xE3) - cannot relocate reliably
        if (!two_byte && hs.opcode >= 0xe0U && hs.opcode <= 0xe3U) {
            return false;
        }

        // 5. Generic copy (with RIP-relative disp32 relocation when mod == 0 && rm == 5)
        if (dst_off + ilen > dst_cap) return false;
        std::memcpy(dst + dst_off, src + src_off, ilen);

        if ((hs.flags & hde64::F_MODRM) != 0U && hs.modrm_mod == 0U && hs.modrm_rm == 5U
                && hs.p_67 == 0U) {
            std::size_t imm_bytes = 0;
            if ((hs.flags & hde64::F_IMM8) != 0U) imm_bytes += 1U;
            if ((hs.flags & hde64::F_IMM16) != 0U) imm_bytes += 2U;
            if ((hs.flags & hde64::F_IMM32) != 0U) imm_bytes += 4U;
            if ((hs.flags & hde64::F_IMM64) != 0U) imm_bytes += 8U;
            if (ilen < 4U + imm_bytes + 2U) {
                return false;
            }
            const std::size_t disp_off = ilen - 4U - imm_bytes;
            const std::intptr_t old_disp = static_cast<std::int32_t>(hs.disp.disp32);
            const std::uintptr_t orig_abs = static_cast<std::uintptr_t>(
                    static_cast<std::intptr_t>(cur_src + ilen) + old_disp);
            const std::intptr_t new_disp = static_cast<std::intptr_t>(orig_abs)
                    - static_cast<std::intptr_t>(cur_dst + ilen);
            if (!fits_rel32(new_disp)) {
                return false;
            }
            const std::int32_t new_disp32 = static_cast<std::int32_t>(new_disp);
            std::memcpy(dst + dst_off + disp_off, &new_disp32, sizeof(new_disp32));
        }

        const bool is_ind_jmp = !two_byte && hs.opcode == 0xffU
                && (hs.modrm_reg == 4U || hs.modrm_reg == 5U);
        if (is_ind_jmp && src_off + ilen == span) {
            ended_with_uncond_jmp = true;
        }

        dst_off += ilen;
        src_off += ilen;
    }

    if (!ended_with_uncond_jmp) {
        if (dst_off + 14U > dst_cap) return false;
        write_abs_jmp14(dst + dst_off, src_end);
        dst_off += 14U;
    }

    return dst_off <= dst_cap;
}

void register_detoured_target(std::uintptr_t addr) noexcept {
    if (addr == 0) return;
    for (const auto& entry : detoured_targets) {
        if (entry.load(std::memory_order_acquire) == addr) return;
    }
    for (auto& entry : detoured_targets) {
        std::uintptr_t expected = 0;
        if (entry.compare_exchange_strong(expected, addr, std::memory_order_acq_rel)) {
            return;
        }
    }
}

void unregister_detoured_target(std::uintptr_t addr) noexcept {
    if (addr == 0) return;
    for (auto& entry : detoured_targets) {
        if (entry.load(std::memory_order_acquire) == addr) {
            entry.store(0, std::memory_order_release);
        }
    }
}

bool write_target_bytes(void* target, const unsigned char* bytes, std::size_t len, bool restoring = false) noexcept {
    const auto target_addr = reinterpret_cast<std::uintptr_t>(target);
    const bool aligned8 = (target_addr & 7ULL) == 0ULL;
    const std::size_t prot_len = (aligned8 && len <= 8U) ? 8U : len;
    ULONG old_prot = 0;
    if (!protect_memory(target, prot_len, PAGE_EXECUTE_READWRITE, &old_prot)) {
        return false;
    }
    auto* dst = static_cast<unsigned char*>(target);
    if (aligned8 && len <= 8U) {
        std::uint64_t merged = 0;
        std::memcpy(&merged, target, sizeof(merged));
        std::memcpy(&merged, bytes, len);
        InterlockedExchange64(reinterpret_cast<volatile LONG64*>(target), static_cast<LONG64>(merged));
    } else if (aligned8 && !restoring && bytes[0] == 0xE9U) {
        std::uint64_t head = 0;
        std::memcpy(&head, bytes, sizeof(head));
        InterlockedExchange64(reinterpret_cast<volatile LONG64*>(target), static_cast<LONG64>(head));
        if (len > 8U) {
            std::memcpy(dst + 8U, bytes + 8U, len - 8U);
        }
    } else if (aligned8 && restoring && len > 8U) {
        std::memcpy(dst + 8U, bytes + 8U, len - 8U);
        std::uint64_t head = 0;
        std::memcpy(&head, bytes, sizeof(head));
        InterlockedExchange64(reinterpret_cast<volatile LONG64*>(target), static_cast<LONG64>(head));
    } else {
        std::memcpy(target, bytes, len);
    }
    FlushInstructionCache(GetCurrentProcess(), target, prot_len);
    ULONG restore_dummy = 0;
    protect_memory(target, prot_len, old_prot, &restore_dummy);
    return true;
}

}  // namespace

bool install_detour(void* target, void* detour_fn, InlineDetour* out,
        bool build_trampoline, std::atomic<void*>* out_trampoline_atom) noexcept {
    if (target == nullptr || detour_fn == nullptr || out == nullptr || out->patched) {
        return false;
    }
    if (!is_span_readable_exec(target, 16U)) {
        return false;
    }

    std::lock_guard<std::mutex> lock(detour_pool_mutex);

    const auto target_addr = reinterpret_cast<std::uintptr_t>(target);
    const auto detour_addr = reinterpret_cast<std::uintptr_t>(detour_fn);

    std::size_t span = hde64::measure_prologue_span(target, 5U, 24U, true);
    bool use_near_relay = false;
    bool has_slot = false;
    std::size_t slot_page_idx = 0;
    std::uintptr_t slot_addr = 0;

    if (span >= 5U && acquire_near_slot_locked(target_addr, &slot_page_idx, &slot_addr)) {
        const std::intptr_t rel = static_cast<std::intptr_t>(slot_addr)
                - static_cast<std::intptr_t>(target_addr + 5U);
        if (fits_rel32(rel)) {
            use_near_relay = true;
            has_slot = true;
        } else {
            release_slot_locked(slot_page_idx, slot_addr);
            slot_addr = 0;
        }
    }

    if (!use_near_relay) {
        span = hde64::measure_prologue_span(target, 14U, 30U, true);
        if (span < 14U) {
            return false;
        }
        if (build_trampoline) {
            if (!acquire_near_slot_locked(target_addr, &slot_page_idx, &slot_addr)) {
                return false;
            }
            has_slot = true;
        }
    }

    if (span == 0U || span > sizeof(out->orig_bytes) || !is_span_readable_exec(target, span)) {
        if (has_slot) {
            release_slot_locked(slot_page_idx, slot_addr);
        }
        return false;
    }

    std::memset(out, 0, sizeof(*out));
    out->target = target;
    out->detour = detour_fn;
    out->patch_len = span;
    std::memcpy(out->orig_bytes, target, span);

    unsigned char slot_buf[kSlotSize]{};
    std::memset(slot_buf, 0xCC, sizeof(slot_buf));
    void* tramp_ptr = nullptr;

    if (has_slot) {
        write_abs_jmp14(slot_buf, detour_addr);
        if (build_trampoline) {
            if (!build_relocated_trampoline(static_cast<const std::uint8_t*>(target), span,
                    slot_buf + kTrampolineOffset, slot_addr + kTrampolineOffset, kTrampolineCapacity)) {
                release_slot_locked(slot_page_idx, slot_addr);
                std::memset(out, 0, sizeof(*out));
                return false;
            }
            tramp_ptr = reinterpret_cast<void*>(slot_addr + kTrampolineOffset);
        }

        void* page_ptr = reinterpret_cast<void*>(align_down(slot_addr, kPoolPageSize));
        ULONG old_pool_prot = 0;
        const ULONG rw_prot = pool_pages[slot_page_idx].locked_rx ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;
        if (!protect_memory(page_ptr, kPoolPageSize, rw_prot, &old_pool_prot)) {
            release_slot_locked(slot_page_idx, slot_addr);
            std::memset(out, 0, sizeof(*out));
            return false;
        }
        std::memcpy(reinterpret_cast<void*>(slot_addr), slot_buf, sizeof(slot_buf));
        FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(slot_addr), sizeof(slot_buf));
        ULONG dummy_prot = 0;
        protect_memory(page_ptr, kPoolPageSize, PAGE_EXECUTE_READ, &dummy_prot);
        pool_pages[slot_page_idx].locked_rx = true;
    }

    if (use_near_relay) {
        const std::int32_t rel32 = static_cast<std::int32_t>(
                static_cast<std::intptr_t>(slot_addr) - static_cast<std::intptr_t>(target_addr + 5U));
        std::memset(out->patch_bytes, 0x90, span);
        out->patch_bytes[0] = 0xE9;
        std::memcpy(out->patch_bytes + 1, &rel32, sizeof(rel32));
    } else {
        std::memset(out->patch_bytes, 0x90, span);
        write_abs_jmp14(out->patch_bytes, detour_addr);
    }

    out->trampoline = tramp_ptr;
    out->has_trampoline = (tramp_ptr != nullptr);
    if (out_trampoline_atom != nullptr && tramp_ptr != nullptr) {
        out_trampoline_atom->store(tramp_ptr, std::memory_order_release);
    }

    register_detoured_target(target_addr);
    if (!write_target_bytes(target, out->patch_bytes, span, false)) {
        unregister_detoured_target(target_addr);
        if (has_slot) {
            release_slot_locked(slot_page_idx, slot_addr);
        }
        if (out_trampoline_atom != nullptr) {
            out_trampoline_atom->store(nullptr, std::memory_order_release);
        }
        std::memset(out, 0, sizeof(*out));
        return false;
    }

    out->patched = true;
    return true;
}

bool verify_and_heal_detour(InlineDetour* slot) noexcept {
    if (slot == nullptr || !slot->patched || slot->target == nullptr || slot->patch_len == 0U) {
        return false;
    }
    if (!is_span_readable_exec(slot->target, slot->patch_len)) {
        return false;
    }
    if (std::memcmp(slot->target, slot->patch_bytes, slot->patch_len) == 0) {
        return false;
    }
    return write_target_bytes(slot->target, slot->patch_bytes, slot->patch_len, false);
}

void remove_detour(InlineDetour* slot) noexcept {
    if (slot == nullptr || !slot->patched || slot->target == nullptr || slot->patch_len == 0U) {
        return;
    }
    if (is_span_readable_exec(slot->target, slot->patch_len)) {
        write_target_bytes(slot->target, slot->orig_bytes, slot->patch_len, true);
    }
    unregister_detoured_target(reinterpret_cast<std::uintptr_t>(slot->target));
    slot->patched = false;
}

bool is_detoured_target(const void* addr) noexcept {
    if (addr == nullptr) return false;
    const auto val = reinterpret_cast<std::uintptr_t>(addr);
    for (const auto& entry : detoured_targets) {
        if (entry.load(std::memory_order_acquire) == val) {
            return true;
        }
    }
    return false;
}

}  // namespace noc::platform::detour

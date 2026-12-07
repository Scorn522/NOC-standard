#pragma once

#include <cstddef>
#include <cstdint>
#include <windows.h>

namespace noc::platform {

enum class DualPublicAccess : std::uint8_t {
    ReadOnly = 0,
    ExecuteRead = 1,
};

struct DualSection {
    std::uintptr_t public_va{0};
    std::uintptr_t masked_rw_va{0};
    std::uintptr_t ptr_mask{0};
    std::size_t size{0};
    DualPublicAccess access{DualPublicAccess::ReadOnly};
    bool active{false};
};

// Allocates an anonymous section mapped twice: a fixed RO/RX public view and an XOR-masked RW alias.
bool allocate_dual_section(std::size_t size_bytes, DualPublicAccess access, DualSection* out);

// Unmaps both views and resets the DualSection state.
void free_dual_section(DualSection* ds);

inline void* dual_section_public(const DualSection& ds) {
    return ds.active ? reinterpret_cast<void*>(ds.public_va) : nullptr;
}

inline void* dual_section_rw(const DualSection& ds) {
    return ds.active ? reinterpret_cast<void*>(ds.masked_rw_va ^ ds.ptr_mask) : nullptr;
}

std::uint32_t active_dual_section_count();

}  // namespace noc::platform

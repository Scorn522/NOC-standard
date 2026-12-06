#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>

namespace noc::platform::detour {

struct InlineDetour {
    void* target{nullptr};
    void* detour{nullptr};
    void* trampoline{nullptr};
    unsigned char orig_bytes[32]{};
    unsigned char patch_bytes[32]{};
    std::size_t patch_len{0};
    bool patched{false};
    bool has_trampoline{false};
};

// Installs a relocating inline detour on `target` redirecting to `detour_fn`.
// If `out_trampoline_atom != nullptr`, publishes the trampoline pointer before patching `target`
// so concurrent callers entering the detour immediately see a non-null trampoline.
bool install_detour(void* target, void* detour_fn, InlineDetour* out,
        bool build_trampoline = true, std::atomic<void*>* out_trampoline_atom = nullptr) noexcept;

// Checks whether the patched target bytes match `slot->patch_bytes`; if tampered, restores them.
// Returns true iff tampering was detected and healed.
bool verify_and_heal_detour(InlineDetour* slot) noexcept;

// Restores `slot->orig_bytes` back onto `slot->target` and unregisters the target address.
void remove_detour(InlineDetour* slot) noexcept;

// Lock-free query for baseline verifiers so detoured targets are not mistakenly "reverted".
bool is_detoured_target(const void* addr) noexcept;

}  // namespace noc::platform::detour

#pragma once

#include <cstdint>

namespace noc::platform {

struct GlOverlayMetrics {
    bool enabled{true};
    bool hooked{false};
    std::uint32_t module_hooks{0};
    std::uint32_t iat_heals{0};
    std::uint32_t state_flags{0};
    std::uint32_t swap_stages_mask{0};
    std::uint64_t frames_drawn{0};
};

// Installs or repairs SwapBuffers IAT hooks on loaded GL/GLFW modules when noc.glOverlay is enabled.
void init_gl_overlay(bool enabled);

// Re-verifies IAT integrity (called from watchdog/status checks) and repairs overwrites.
void audit_gl_overlay();

// Sets runtime overlay state bitmask (bit 0: holding, bit 1: screen rescue active, bit 2: execute flash).
int set_gl_overlay_state(int flags);

// Restores all patched IAT entries cleanly (called before relaunch).
void shutdown_gl_overlay();

GlOverlayMetrics snapshot_gl_metrics();

// Native OpenGL/LWJGL draw provenance gate (scoped / disarmed-caller suppression).
void init_gl_render_gate(bool enabled);
void set_gl_render_gate_armed(bool armed);
bool is_gl_render_gate_armed();
void push_gl_suppress_scope();
void pop_gl_suppress_scope();
bool is_gl_suppress_scope_active();
void record_gl_draw_wrapped();
void record_gl_draw_suppressed();
std::uint64_t gl_render_gate_stats();
std::uint32_t gl_swap_stages_mask();

}  // namespace noc::platform

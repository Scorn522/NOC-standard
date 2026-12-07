#include "noc/gl_overlay.hpp"
#include "noc/inline_detour.hpp"
#include "noc/win_guard.hpp"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <mutex>
#include <vector>
#include <windows.h>

namespace noc::platform {
namespace {

using SwapBuffersFn = BOOL(WINAPI*)(HDC);
using ShowCursorFn = int(WINAPI*)(BOOL);
using ClipCursorFn = BOOL(WINAPI*)(const RECT*);
using SetCursorFn = HCURSOR(WINAPI*)(HCURSOR);
using BitBltFn = BOOL(WINAPI*)(HDC, int, int, int, int, HDC, int, int, DWORD);
using StretchBltFn = BOOL(WINAPI*)(HDC, int, int, int, int, HDC, int, int, int, int, DWORD);
using AlphaBlendFn = BOOL(WINAPI*)(HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION);
using UpdateLayeredWindowFn = BOOL(WINAPI*)(HWND, HDC, POINT*, SIZE*, HDC, POINT*, COLORREF, BLENDFUNCTION*, DWORD);
using UpdateLayeredWindowIndirectFn = BOOL(WINAPI*)(HWND, const void*);
using DCompCreateDeviceFn = HRESULT(WINAPI*)(void*, const void*, void**);
using CreateDxgiFactoryFn = HRESULT(WINAPI*)(const void*, void**);
using CreateDxgiFactory2Fn = HRESULT(WINAPI*)(UINT, const void*, void**);
using D3D11CreateDeviceFn = HRESULT(WINAPI*)(void*, UINT, HMODULE, UINT, const UINT*, UINT, UINT, void**, UINT*, void**);
using D3D11CreateDeviceAndSwapChainFn = HRESULT(WINAPI*)(void*, UINT, HMODULE, UINT, const UINT*, UINT, UINT, const void*, void**, void**, UINT*, void**);
using GlDrawArraysFn = void(WINAPI*)(unsigned int, int, int);
using GlDrawElementsFn = void(WINAPI*)(unsigned int, int, unsigned int, const void*);
using GlDrawArraysInstancedFn = void(WINAPI*)(unsigned int, int, int, int);
using GlDrawElementsInstancedFn = void(WINAPI*)(unsigned int, int, unsigned int, const void*, int);
using WglSwapLayerBuffersFn = BOOL(WINAPI*)(HDC, UINT);
using GlfwSwapBuffersFn = void(__cdecl*)(void*);
using GlBlitFramebufferFn = void(WINAPI*)(int, int, int, int, int, int, int, int, unsigned int, unsigned int);

struct IatSlot {
    void** slot{nullptr};
    void* original{nullptr};
    void* hook{nullptr};
    std::uint64_t guard_token{0};
};

struct SwapPrologueBaseline {
    void* addr{nullptr};
    unsigned char bytes[16]{};
    std::uintptr_t mod_start{0};
    std::uintptr_t mod_end{0};
};

std::mutex overlay_mutex;
std::vector<IatSlot> patched_slots;
std::vector<SwapPrologueBaseline> swap_baselines;
std::vector<std::uint64_t> detour_guard_tokens;
std::atomic<bool> overlay_enabled{true};
std::atomic<bool> overlay_shutting_down{false};
std::atomic<std::uint32_t> iat_heals{0};
std::atomic<std::uint32_t> wndproc_restores{0};
std::atomic<std::uint32_t> rogue_windows_hidden{0};
std::atomic<std::uint32_t> hw_overlays_blocked{0};
std::atomic<std::uint32_t> current_state_flags{0};
std::atomic<std::uint32_t> swap_stages_mask{0};
std::atomic<std::uint64_t> frames_drawn{0};
std::atomic<bool> hooks_installed{false};
std::atomic<SwapBuffersFn> real_swap_buffers{nullptr};
std::atomic<SwapBuffersFn> real_wgl_swap_buffers{nullptr};
using WglMakeCurrentFn = BOOL(WINAPI*)(HDC, HGLRC);
using WglGetProcAddressFn = PROC(WINAPI*)(LPCSTR);
using GlBindFramebufferFn = void(WINAPI*)(unsigned int, unsigned int);
std::atomic<WglMakeCurrentFn> real_wgl_make_current{nullptr};
std::atomic<WglGetProcAddressFn> real_wgl_get_proc_address{nullptr};
std::atomic<WglSwapLayerBuffersFn> real_wgl_swap_layer_buffers{nullptr};
std::atomic<GlfwSwapBuffersFn> real_glfw_swap_buffers{nullptr};
std::atomic<GlBindFramebufferFn> real_gl_bind_framebuffer{nullptr};
std::atomic<GlBindFramebufferFn> real_gl_bind_framebuffer_ext{nullptr};
std::atomic<GlBlitFramebufferFn> real_gl_blit_framebuffer{nullptr};
std::atomic<GlBlitFramebufferFn> real_gl_blit_framebuffer_ext{nullptr};
std::atomic<ShowCursorFn> real_show_cursor{nullptr};
std::atomic<ClipCursorFn> real_clip_cursor{nullptr};
std::atomic<SetCursorFn> real_set_cursor{nullptr};
detour::InlineDetour detour_show_cursor{};
detour::InlineDetour detour_clip_cursor{};
detour::InlineDetour detour_set_cursor{};
detour::InlineDetour detour_gdi_swap_buffers{};
detour::InlineDetour detour_wgl_swap_buffers{};
detour::InlineDetour detour_wgl_swap_layer_buffers{};
detour::InlineDetour detour_bit_blt{};
detour::InlineDetour detour_stretch_blt{};
detour::InlineDetour detour_alpha_blend{};
detour::InlineDetour detour_gdi_alpha_blend{};
detour::InlineDetour detour_update_layered_window{};
detour::InlineDetour detour_update_layered_window_indirect{};
detour::InlineDetour detour_dcomp_create_device{};
detour::InlineDetour detour_dcomp_create_device2{};
detour::InlineDetour detour_dcomp_create_device3{};
detour::InlineDetour detour_dxgi_create_factory{};
detour::InlineDetour detour_dxgi_create_factory1{};
detour::InlineDetour detour_dxgi_create_factory2{};
detour::InlineDetour detour_d3d11_create_device{};
detour::InlineDetour detour_d3d11_create_device_and_swap_chain{};
std::atomic<void*> inline_orig_show_cursor{nullptr};
std::atomic<void*> inline_orig_clip_cursor{nullptr};
std::atomic<void*> inline_orig_set_cursor{nullptr};
std::atomic<void*> inline_orig_gdi_swap_buffers{nullptr};
std::atomic<void*> inline_orig_wgl_swap_buffers{nullptr};
std::atomic<void*> inline_orig_wgl_swap_layer_buffers{nullptr};
std::atomic<void*> inline_orig_bit_blt{nullptr};
std::atomic<void*> inline_orig_stretch_blt{nullptr};
std::atomic<void*> inline_orig_alpha_blend{nullptr};
std::atomic<void*> inline_orig_gdi_alpha_blend{nullptr};
std::atomic<void*> inline_orig_update_layered_window{nullptr};
std::atomic<void*> inline_orig_update_layered_window_indirect{nullptr};
std::atomic<void*> inline_orig_dcomp_create_device{nullptr};
std::atomic<void*> inline_orig_dcomp_create_device2{nullptr};
std::atomic<void*> inline_orig_dcomp_create_device3{nullptr};
std::atomic<void*> inline_orig_dxgi_create_factory{nullptr};
std::atomic<void*> inline_orig_dxgi_create_factory1{nullptr};
std::atomic<void*> inline_orig_dxgi_create_factory2{nullptr};
std::atomic<void*> inline_orig_d3d11_create_device{nullptr};
std::atomic<void*> inline_orig_d3d11_create_device_and_swap_chain{nullptr};
std::atomic<GlDrawArraysFn> real_gl_draw_arrays{nullptr};
std::atomic<GlDrawElementsFn> real_gl_draw_elements{nullptr};
std::atomic<GlDrawArraysInstancedFn> real_gl_draw_arrays_instanced{nullptr};
std::atomic<GlDrawElementsInstancedFn> real_gl_draw_elements_instanced{nullptr};
std::atomic<bool> gl_render_gate_enabled{true};
std::atomic<bool> gl_render_gate_armed{false};
std::atomic<std::uint32_t> gl_draws_wrapped{0};
std::atomic<std::uint64_t> gl_draws_suppressed{0};

std::atomic<DWORD> g_gl_suppress_depth_tls{TLS_OUT_OF_INDEXES};
std::atomic<DWORD> g_swap_depth_tls{TLS_OUT_OF_INDEXES};
std::atomic<DWORD> g_draw_fbo_tls{TLS_OUT_OF_INDEXES};

DWORD ensure_overlay_tls_slot(std::atomic<DWORD>& slot) {
    DWORD current = slot.load(std::memory_order_acquire);
    if (current != TLS_OUT_OF_INDEXES) {
        return current;
    }
    DWORD allocated = TlsAlloc();
    if (allocated == TLS_OUT_OF_INDEXES) {
        return TLS_OUT_OF_INDEXES;
    }
    DWORD expected = TLS_OUT_OF_INDEXES;
    if (!slot.compare_exchange_strong(expected, allocated, std::memory_order_acq_rel)) {
        TlsFree(allocated);
        return expected;
    }
    return allocated;
}

std::intptr_t read_tls_val(std::atomic<DWORD>& slot_atom) {
    const DWORD slot = slot_atom.load(std::memory_order_acquire);
    if (slot == TLS_OUT_OF_INDEXES) return 0;
    return reinterpret_cast<std::intptr_t>(TlsGetValue(slot));
}

void write_tls_val(std::atomic<DWORD>& slot_atom, std::intptr_t value) {
    const DWORD slot = ensure_overlay_tls_slot(slot_atom);
    if (slot != TLS_OUT_OF_INDEXES) {
        TlsSetValue(slot, reinterpret_cast<void*>(value));
    }
}

int read_gl_suppress_depth() {
    return static_cast<int>(read_tls_val(g_gl_suppress_depth_tls));
}

void write_gl_suppress_depth(int depth) {
    write_tls_val(g_gl_suppress_depth_tls, static_cast<std::intptr_t>(depth < 0 ? 0 : depth));
}

struct ScopedSwapDepth {
    int prev{0};
    ScopedSwapDepth() {
        prev = static_cast<int>(read_tls_val(g_swap_depth_tls));
        write_tls_val(g_swap_depth_tls, static_cast<std::intptr_t>(prev + 1));
    }
    ~ScopedSwapDepth() {
        write_tls_val(g_swap_depth_tls, static_cast<std::intptr_t>(prev < 0 ? 0 : prev));
    }
    bool outermost() const { return prev == 0; }
    ScopedSwapDepth(const ScopedSwapDepth&) = delete;
    ScopedSwapDepth& operator=(const ScopedSwapDepth&) = delete;
};
HWND tracked_hwnd = nullptr;
LONG_PTR baseline_wndproc = 0;
std::atomic<HGLRC> tracked_hglrc{nullptr};

using WglGetCurrentContextFn = void*(WINAPI*)();
using GlGetIntegervFn = void(WINAPI*)(unsigned int, int*);
using GlGetFloatvFn = void(WINAPI*)(unsigned int, float*);
using GlGetBooleanvFn = void(WINAPI*)(unsigned int, unsigned char*);
using GlIsEnabledFn = unsigned char(WINAPI*)(unsigned int);
using GlEnableFn = void(WINAPI*)(unsigned int);
using GlDisableFn = void(WINAPI*)(unsigned int);
using GlScissorFn = void(WINAPI*)(int, int, int, int);
using GlViewportFn = void(WINAPI*)(int, int, int, int);
using GlColorMaskFn = void(WINAPI*)(unsigned char, unsigned char, unsigned char, unsigned char);
using GlClearColorFn = void(WINAPI*)(float, float, float, float);
using GlClearFn = void(WINAPI*)(unsigned int);
using GlDrawBufferFn = void(WINAPI*)(unsigned int);

static constexpr const char* kGuardedIcdProcs[] = {
        "glDrawArraysInstanced",
        "glDrawElementsInstanced",
        "glDrawElementsBaseVertex",
        "glDrawElementsInstancedBaseVertex",
        "glDrawRangeElements",
        "glMultiDrawElements",
        "glMultiDrawElementsBaseVertex",
        "glDrawArraysInstancedBaseInstance",
        "glDrawElementsInstancedBaseInstance",
        "glMultiDrawArrays",
        "glMultiDrawElementsIndirect",
        "glDrawArraysIndirect",
        "glDrawElementsIndirect",
        "glBindFramebuffer",
        "glBindFramebufferEXT",
        "glBlitFramebuffer",
        "glBlitFramebufferEXT",
        "glDrawBuffers",
        "glUseProgram",
        "glBindVertexArray",
        "glDepthFunc",
        "glDepthMask",
        "glCullFace",
        "glFrontFace",
        "glColorMaski",
        "glViewportIndexedf",
        "glScissorIndexed",
        "glDisablei",
        "glEnablei",
};

bool is_guarded_icd_proc_name(const char* name) {
    if (name == nullptr) return false;
    for (const char* guarded : kGuardedIcdProcs) {
        if (std::strcmp(name, guarded) == 0) return true;
    }
    return false;
}

struct GlProcs {
    bool resolved{false};
    WglGetCurrentContextFn current_context{nullptr};
    WglGetProcAddressFn get_proc_address{nullptr};
    GlGetIntegervFn get_integerv{nullptr};
    GlGetFloatvFn get_floatv{nullptr};
    GlGetBooleanvFn get_booleanv{nullptr};
    GlIsEnabledFn is_enabled{nullptr};
    GlEnableFn enable{nullptr};
    GlDisableFn disable{nullptr};
    GlScissorFn scissor{nullptr};
    GlViewportFn viewport{nullptr};
    GlColorMaskFn color_mask{nullptr};
    GlClearColorFn clear_color{nullptr};
    GlClearFn clear{nullptr};
    GlDrawBufferFn draw_buffer{nullptr};
    GlBindFramebufferFn bind_framebuffer{nullptr};
};

GlProcs& resolve_gl_procs() {
    static GlProcs procs{};
    if (!procs.resolved) {
        HMODULE gl = GetModuleHandleA("opengl32.dll");
        if (gl != nullptr) {
            procs.current_context = reinterpret_cast<WglGetCurrentContextFn>(
                    GetProcAddress(gl, "wglGetCurrentContext"));
            procs.get_proc_address = reinterpret_cast<WglGetProcAddressFn>(
                    GetProcAddress(gl, "wglGetProcAddress"));
            procs.get_integerv = reinterpret_cast<GlGetIntegervFn>(GetProcAddress(gl, "glGetIntegerv"));
            procs.get_floatv = reinterpret_cast<GlGetFloatvFn>(GetProcAddress(gl, "glGetFloatv"));
            procs.get_booleanv = reinterpret_cast<GlGetBooleanvFn>(GetProcAddress(gl, "glGetBooleanv"));
            procs.is_enabled = reinterpret_cast<GlIsEnabledFn>(GetProcAddress(gl, "glIsEnabled"));
            procs.enable = reinterpret_cast<GlEnableFn>(GetProcAddress(gl, "glEnable"));
            procs.disable = reinterpret_cast<GlDisableFn>(GetProcAddress(gl, "glDisable"));
            procs.scissor = reinterpret_cast<GlScissorFn>(GetProcAddress(gl, "glScissor"));
            procs.viewport = reinterpret_cast<GlViewportFn>(GetProcAddress(gl, "glViewport"));
            procs.color_mask = reinterpret_cast<GlColorMaskFn>(GetProcAddress(gl, "glColorMask"));
            procs.clear_color = reinterpret_cast<GlClearColorFn>(GetProcAddress(gl, "glClearColor"));
            procs.clear = reinterpret_cast<GlClearFn>(GetProcAddress(gl, "glClear"));
            procs.draw_buffer = reinterpret_cast<GlDrawBufferFn>(GetProcAddress(gl, "glDrawBuffer"));
            procs.resolved = (procs.current_context && procs.get_integerv && procs.get_floatv
                    && procs.get_booleanv && procs.is_enabled && procs.enable && procs.disable
                    && procs.scissor && procs.color_mask && procs.clear_color && procs.clear);
        }
    }
    return procs;
}

void draw_rect_core(const GlProcs& gl, int x, int y, int w, int h) {
    if (w <= 0 || h <= 0) return;
    gl.scissor(x, y, w, h);
    gl.clear(0x00004000U /* GL_COLOR_BUFFER_BIT */);
}

void draw_native_hud_reticle(std::uint32_t flags) {
    auto& gl = resolve_gl_procs();
    if (!gl.resolved || gl.current_context() == nullptr) return;
    int vp[4]{};
    gl.get_integerv(0x0BA2 /* GL_VIEWPORT */, vp);
    if (vp[2] <= 32 || vp[3] <= 32) return;

    const unsigned char scissor_was_enabled = gl.is_enabled(0x0C11 /* GL_SCISSOR_TEST */);
    int prev_scissor[4]{};
    float prev_clear[4]{};
    unsigned char prev_mask[4]{1, 1, 1, 1};
    gl.get_integerv(0x0C10 /* GL_SCISSOR_BOX */, prev_scissor);
    gl.get_floatv(0x0C22 /* GL_COLOR_CLEAR_VALUE */, prev_clear);
    gl.get_booleanv(0x0C23 /* GL_COLOR_WRITEMASK */, prev_mask);

    const int cx = vp[0] + vp[2] / 2;
    const int cy = vp[1] + vp[3] / 2;
    gl.enable(0x0C11 /* GL_SCISSOR_TEST */);
    gl.color_mask(1, 1, 1, 1);
    if ((flags & 4U) != 0U) {
        gl.clear_color(1.0F, 0.25F, 0.45F, 1.0F);
    } else if ((flags & 2U) != 0U) {
        gl.clear_color(0.95F, 0.72F, 0.20F, 1.0F);
    } else {
        gl.clear_color(0.75F, 0.45F, 1.0F, 1.0F);
    }
    constexpr int kInner = 7;
    constexpr int kLen = 6;
    constexpr int kThick = 2;
    draw_rect_core(gl, cx - kInner - kLen, cy - kThick / 2, kLen, kThick);
    draw_rect_core(gl, cx + kInner, cy - kThick / 2, kLen, kThick);
    draw_rect_core(gl, cx - kThick / 2, cy - kInner - kLen, kThick, kLen);
    draw_rect_core(gl, cx - kThick / 2, cy + kInner, kThick, kLen);

    gl.clear_color(prev_clear[0], prev_clear[1], prev_clear[2], prev_clear[3]);
    gl.color_mask(prev_mask[0], prev_mask[1], prev_mask[2], prev_mask[3]);
    gl.scissor(prev_scissor[0], prev_scissor[1], prev_scissor[2], prev_scissor[3]);
    if (scissor_was_enabled == 0U) {
        gl.disable(0x0C11 /* GL_SCISSOR_TEST */);
    }
}

void enforce_active_gl_state_locked(std::uint32_t flags, HDC hdc, bool enforce_fbo = true) {
    if ((flags & 2U) == 0U) return;
    auto& gl = resolve_gl_procs();
    if (!gl.resolved || gl.current_context() == nullptr) return;
    HWND dc_hwnd = hdc != nullptr ? WindowFromDC(hdc) : nullptr;
    HWND main_hwnd = tracked_hwnd;
    const bool main_window_dc = (main_hwnd == nullptr || dc_hwnd == nullptr || dc_hwnd == main_hwnd);
    if (enforce_fbo && main_window_dc && gl.bind_framebuffer != nullptr) {
        int draw_fbo = 0;
        gl.get_integerv(0x8CA6 /* GL_DRAW_FRAMEBUFFER_BINDING */, &draw_fbo);
        if (draw_fbo != 0) {
            gl.bind_framebuffer(0x8CA9 /* GL_DRAW_FRAMEBUFFER */, 0);
            iat_heals.fetch_add(1, std::memory_order_relaxed);
        }
    }
    if (main_window_dc && gl.viewport != nullptr && main_hwnd != nullptr && IsWindow(main_hwnd)) {
        if (!IsWindowVisible(main_hwnd) && !IsIconic(main_hwnd)) {
            ShowWindowAsync(main_hwnd, SW_SHOWNA);
            iat_heals.fetch_add(1, std::memory_order_relaxed);
        }
        const LONG_PTR ex_style = GetWindowLongPtrW(main_hwnd, GWL_EXSTYLE);
        if ((ex_style & WS_EX_LAYERED) != 0) {
            COLORREF cr = 0;
            BYTE alpha = 255;
            DWORD lwa = 0;
            if (GetLayeredWindowAttributes(main_hwnd, &cr, &alpha, &lwa)
                    && (lwa & LWA_ALPHA) != 0 && alpha < 16) {
                SetLayeredWindowAttributes(main_hwnd, cr, 255, lwa);
                iat_heals.fetch_add(1, std::memory_order_relaxed);
            }
        }
        int vp[4]{};
        RECT rc{};
        gl.get_integerv(0x0BA2 /* GL_VIEWPORT */, vp);
        if (GetClientRect(main_hwnd, &rc)
                && (rc.right - rc.left) > 32 && (rc.bottom - rc.top) > 32
                && (vp[2] <= 4 || vp[3] <= 4)) {
            gl.viewport(0, 0, rc.right - rc.left, rc.bottom - rc.top);
            iat_heals.fetch_add(1, std::memory_order_relaxed);
        }
    }
    unsigned char mask[4]{1, 1, 1, 1};
    gl.get_booleanv(0x0C23 /* GL_COLOR_WRITEMASK */, mask);
    if (mask[0] == 0U && mask[1] == 0U && mask[2] == 0U) {
        gl.color_mask(1, 1, 1, 1);
        iat_heals.fetch_add(1, std::memory_order_relaxed);
    }
    if (gl.is_enabled(0x0C11 /* GL_SCISSOR_TEST */) != 0U) {
        int scissor_box[4]{};
        gl.get_integerv(0x0C10 /* GL_SCISSOR_BOX */, scissor_box);
        if (scissor_box[2] <= 0 || scissor_box[3] <= 0) {
            gl.disable(0x0C11 /* GL_SCISSOR_TEST */);
            iat_heals.fetch_add(1, std::memory_order_relaxed);
        }
    }
    if (gl.draw_buffer != nullptr) {
        int draw_buf = 0x0405;
        gl.get_integerv(0x0C01 /* GL_DRAW_BUFFER */, &draw_buf);
        if (draw_buf == 0 /* GL_NONE */) {
            gl.draw_buffer(0x0405 /* GL_BACK */);
            iat_heals.fetch_add(1, std::memory_order_relaxed);
        }
    }
}

bool iequals(const char* a, const char* b) {
    if (a == nullptr || b == nullptr) return false;
    return _stricmp(a, b) == 0;
}

bool is_readable_exec_span(const void* addr, std::size_t size) {
    if (addr == nullptr || size == 0) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(addr, &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
    if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) return false;
    const DWORD p = mbi.Protect & 0xFFU;
    if (p != PAGE_EXECUTE_READ && p != PAGE_EXECUTE_READWRITE
            && p != PAGE_EXECUTE_WRITECOPY && p != PAGE_EXECUTE
            && p != PAGE_READONLY && p != PAGE_READWRITE) {
        return false;
    }
    const auto start = reinterpret_cast<std::uintptr_t>(addr);
    const auto end = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    return start + size <= end;
}

bool is_system_dll_addr(std::uintptr_t target) {
    if (target < 0x10000ULL) return false;
    HMODULE mod = nullptr;
    if (!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(target), &mod) || mod == nullptr) {
        return false;
    }
    wchar_t path[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(mod, path, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return false;
    for (DWORD i = 0; i < len; ++i) {
        if (path[i] >= L'A' && path[i] <= L'Z') {
            path[i] = static_cast<wchar_t>(path[i] + 32);
        }
    }
    return std::wcsstr(path, L"\\windows\\system32\\") != nullptr
            || std::wcsstr(path, L"\\windows\\syswow64\\") != nullptr;
}

bool is_clean_swap_prologue(const unsigned char* code, std::uintptr_t mod_start, std::uintptr_t mod_end) {
    if (code == nullptr) return false;
    auto target_outside = [&](std::uintptr_t target) -> bool {
        return target < mod_start || target >= mod_end;
    };
    if (code[0] == 0xCC) {
        return false;
    }
    if (code[0] == 0xE9 || code[0] == 0xE8) {
        std::int32_t rel = 0;
        std::memcpy(&rel, code + 1, sizeof(rel));
        if (target_outside(reinterpret_cast<std::uintptr_t>(code) + 5 + rel)) return false;
    }
    if (((code[0] == 0x48 && (code[1] == 0xB8 || code[1] == 0xBA) && code[10] == 0xFF
                    && (code[11] == 0xE0 || code[11] == 0xE2))
            || (code[0] == 0x49 && (code[1] == 0xBA || code[1] == 0xBB) && code[10] == 0x41
                    && code[11] == 0xFF && (code[12] == 0xE2 || code[12] == 0xE3)))) {
        std::uintptr_t target = 0;
        std::memcpy(&target, code + 2, sizeof(target));
        if (target_outside(target)) return false;
    }
    if (code[0] == 0x68 && code[5] == 0xC7 && code[6] == 0x44 && code[7] == 0x24
            && code[8] == 0x04 && code[13] == 0xC3) {
        std::uint32_t lo = 0;
        std::uint32_t hi = 0;
        std::memcpy(&lo, code + 1, sizeof(lo));
        std::memcpy(&hi, code + 9, sizeof(hi));
        const std::uintptr_t target = static_cast<std::uintptr_t>(lo)
                | (static_cast<std::uintptr_t>(hi) << 32);
        if (target_outside(target)) return false;
    }
    if (code[0] == 0xFF && code[1] == 0x25) {
        std::int32_t rel = 0;
        std::memcpy(&rel, code + 2, sizeof(rel));
        const auto slot = reinterpret_cast<std::uintptr_t>(code) + 6 + rel;
        std::uintptr_t target = 0;
        if (!is_readable_exec_span(reinterpret_cast<const void*>(slot), sizeof(target))) {
            return false;
        }
        std::memcpy(&target, reinterpret_cast<const void*>(slot), sizeof(target));
        if (target_outside(target) && !is_system_dll_addr(target)) {
            return false;
        }
    }
    return true;
}

void snapshot_prologue_addr_locked(void* fn, HMODULE mod_hint, int depth = 0) {
    if (fn == nullptr || depth > 2 || detour::is_detoured_target(fn)) return;
    for (const auto& existing : swap_baselines) {
        if (existing.addr == fn) return;
    }
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(fn, &mbi, sizeof(mbi)) != sizeof(mbi) || mbi.State != MEM_COMMIT) return;
    HMODULE mod = mod_hint != nullptr ? mod_hint : reinterpret_cast<HMODULE>(mbi.AllocationBase);
    if (mod == nullptr) return;
    const auto base = reinterpret_cast<std::uintptr_t>(mod);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.SizeOfImage == 0) return;
    const std::uintptr_t mod_end = base + nt->OptionalHeader.SizeOfImage;
    const auto* code = reinterpret_cast<const unsigned char*>(fn);
    if (!is_clean_swap_prologue(code, base, mod_end)) return;
    SwapPrologueBaseline entry{};
    entry.addr = fn;
    entry.mod_start = base;
    entry.mod_end = mod_end;
    std::memcpy(entry.bytes, code, sizeof(entry.bytes));
    swap_baselines.push_back(entry);

    if (depth < 2 && code[0] == 0xFF && code[1] == 0x25) {
        std::int32_t rel = 0;
        std::memcpy(&rel, code + 2, sizeof(rel));
        const auto slot = reinterpret_cast<std::uintptr_t>(code) + 6 + rel;
        std::uintptr_t target = 0;
        if (is_readable_exec_span(reinterpret_cast<const void*>(slot), sizeof(target))) {
            std::memcpy(&target, reinterpret_cast<const void*>(slot), sizeof(target));
            if ((target < base || target >= mod_end) && is_system_dll_addr(target)) {
                snapshot_prologue_addr_locked(reinterpret_cast<void*>(target), nullptr, depth + 1);
            }
        }
    }
}

void snapshot_swap_prologue_locked(const char* dll_name, const char* fn_name) {
    HMODULE mod = GetModuleHandleA(dll_name);
    if (mod == nullptr) return;
    void* fn = reinterpret_cast<void*>(GetProcAddress(mod, fn_name));
    snapshot_prologue_addr_locked(fn, mod);
}

std::atomic<bool> icd_procs_sampled{false};

void sample_icd_gl_prologues_locked() {
    if (icd_procs_sampled.load(std::memory_order_acquire)) {
        return;
    }
    auto& gl = resolve_gl_procs();
    if (gl.current_context == nullptr || gl.current_context() == nullptr || gl.get_proc_address == nullptr) {
        return;
    }
    for (const char* proc_name : kGuardedIcdProcs) {
        PROC proc = gl.get_proc_address(proc_name);
        const auto addr = reinterpret_cast<std::uintptr_t>(proc);
        if (addr > 4ULL && addr != static_cast<std::uintptr_t>(-1)) {
            if (gl.bind_framebuffer == nullptr && std::strcmp(proc_name, "glBindFramebuffer") == 0) {
                gl.bind_framebuffer = reinterpret_cast<GlBindFramebufferFn>(proc);
            }
            snapshot_prologue_addr_locked(reinterpret_cast<void*>(proc), nullptr);
        }
    }
    icd_procs_sampled.store(true, std::memory_order_release);
}

void repair_patched_slots_locked() {
    for (const auto& entry : patched_slots) {
        if (entry.slot != nullptr && is_readable_exec_span(entry.slot, sizeof(void*))
                && *entry.slot != entry.hook) {
            ScopedSelfProtect self_protect;
            DWORD old_prot = 0;
            if (VirtualProtect(entry.slot, sizeof(void*), PAGE_READWRITE, &old_prot)) {
                *entry.slot = entry.hook;
                VirtualProtect(entry.slot, sizeof(void*), old_prot, &old_prot);
                iat_heals.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }
    detour::InlineDetour* gl_detours[] = {
        &detour_show_cursor,
        &detour_clip_cursor,
        &detour_set_cursor,
        &detour_gdi_swap_buffers,
        &detour_wgl_swap_buffers,
        &detour_wgl_swap_layer_buffers,
        &detour_bit_blt,
        &detour_stretch_blt,
        &detour_alpha_blend,
        &detour_gdi_alpha_blend,
        &detour_update_layered_window,
        &detour_update_layered_window_indirect,
        &detour_dcomp_create_device,
        &detour_dcomp_create_device2,
        &detour_dcomp_create_device3,
        &detour_dxgi_create_factory,
        &detour_dxgi_create_factory1,
        &detour_dxgi_create_factory2,
        &detour_d3d11_create_device,
        &detour_d3d11_create_device_and_swap_chain,
    };
    for (auto* d : gl_detours) {
        if (detour::verify_and_heal_detour(d)) {
            iat_heals.fetch_add(1, std::memory_order_relaxed);
        }
    }
    for (const auto& base : swap_baselines) {
        if (base.addr == nullptr || detour::is_detoured_target(base.addr)
                || !is_readable_exec_span(base.addr, sizeof(base.bytes))) continue;
        const auto* live = reinterpret_cast<const unsigned char*>(base.addr);
        if (std::memcmp(live, base.bytes, sizeof(base.bytes)) != 0
                && !is_clean_swap_prologue(live, base.mod_start, base.mod_end)) {
            ScopedSelfProtect self_protect;
            DWORD old_prot = 0;
            if (VirtualProtect(base.addr, sizeof(base.bytes), PAGE_EXECUTE_READWRITE, &old_prot)) {
                std::memcpy(base.addr, base.bytes, sizeof(base.bytes));
                FlushInstructionCache(GetCurrentProcess(), base.addr, sizeof(base.bytes));
                VirtualProtect(base.addr, sizeof(base.bytes), old_prot, &old_prot);
                iat_heals.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }
    if (tracked_hwnd != nullptr && baseline_wndproc != 0 && IsWindow(tracked_hwnd)) {
        const LONG_PTR live_wp = GetWindowLongPtrW(tracked_hwnd, GWLP_WNDPROC);
        if (live_wp != 0 && live_wp != baseline_wndproc) {
            SetWindowLongPtrW(tracked_hwnd, GWLP_WNDPROC, baseline_wndproc);
            iat_heals.fetch_add(1, std::memory_order_relaxed);
            wndproc_restores.fetch_add(1, std::memory_order_relaxed);
        }
    }
}

bool is_trusted_wndproc_addr(LONG_PTR wp) {
    if (wp == 0) return false;
    HMODULE owner_mod = nullptr;
    if (!GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCSTR>(wp), &owner_mod) || owner_mod == nullptr) {
        return false;
    }
    char mod_name[MAX_PATH]{};
    const DWORD nlen = GetModuleFileNameA(owner_mod, mod_name, MAX_PATH);
    if (nlen == 0) return false;
    for (DWORD i = 0; i < nlen; ++i) {
        if (mod_name[i] >= 'A' && mod_name[i] <= 'Z') {
            mod_name[i] = static_cast<char>(mod_name[i] + 32);
        }
    }
    return std::strstr(mod_name, "glfw") != nullptr
            || std::strstr(mod_name, "lwjgl") != nullptr
            || std::strstr(mod_name, "user32.dll") != nullptr
            || std::strstr(mod_name, "opengl32.dll") != nullptr;
}

void track_window_hwnd_locked(HWND hwnd) {
    if (hwnd == nullptr || !IsWindow(hwnd)) return;
    if (tracked_hwnd == hwnd && baseline_wndproc != 0) return;
    const LONG_PTR wp = GetWindowLongPtrW(hwnd, GWLP_WNDPROC);
    if (is_trusted_wndproc_addr(wp)) {
        tracked_hwnd = hwnd;
        baseline_wndproc = wp;
    }
}

void track_window_wndproc(HDC hdc) {
    if (hdc == nullptr) return;
    HWND hwnd = WindowFromDC(hdc);
    if (hwnd == nullptr || !IsWindow(hwnd)) return;
    if (tracked_hwnd == hwnd && baseline_wndproc != 0) return;
    const LONG_PTR wp = GetWindowLongPtrW(hwnd, GWLP_WNDPROC);
    if (is_trusted_wndproc_addr(wp)) {
        std::lock_guard<std::mutex> lock(overlay_mutex);
        tracked_hwnd = hwnd;
        baseline_wndproc = wp;
    }
}

bool should_lock_cursor_now() {
    if (!overlay_enabled.load(std::memory_order_acquire) || overlay_shutting_down.load(std::memory_order_acquire)) {
        return false;
    }
    const std::uint32_t flags = current_state_flags.load(std::memory_order_acquire);
    return (flags & 9U) == 9U;  // bit 0 = holding, bit 3 = active world play (no GUI screen)
}

int WINAPI hooked_show_cursor(BOOL bShow) {
    auto orig = reinterpret_cast<ShowCursorFn>(inline_orig_show_cursor.load(std::memory_order_acquire));
    if (orig == nullptr) orig = real_show_cursor.load(std::memory_order_acquire);
    if (orig == nullptr) {
        HMODULE u32 = GetModuleHandleA("user32.dll");
        void* raw = u32 != nullptr ? reinterpret_cast<void*>(GetProcAddress(u32, "ShowCursor")) : nullptr;
        if (raw != nullptr && !detour::is_detoured_target(raw)) orig = reinterpret_cast<ShowCursorFn>(raw);
    }
    if (bShow != FALSE && should_lock_cursor_now()) {
        if (orig != nullptr) {
            const int cur = orig(FALSE);
            if (cur < -1) {
                orig(TRUE);
            }
        }
        return 0;
    }
    return orig != nullptr ? orig(bShow) : -1;
}

BOOL WINAPI hooked_clip_cursor(const RECT* lpRect) {
    auto orig = reinterpret_cast<ClipCursorFn>(inline_orig_clip_cursor.load(std::memory_order_acquire));
    if (orig == nullptr) orig = real_clip_cursor.load(std::memory_order_acquire);
    if (orig == nullptr) {
        HMODULE u32 = GetModuleHandleA("user32.dll");
        void* raw = u32 != nullptr ? reinterpret_cast<void*>(GetProcAddress(u32, "ClipCursor")) : nullptr;
        if (raw != nullptr && !detour::is_detoured_target(raw)) orig = reinterpret_cast<ClipCursorFn>(raw);
    }
    if (orig == nullptr) return FALSE;
    if (lpRect == nullptr && should_lock_cursor_now()) {
        HWND hwnd = tracked_hwnd;
        if (hwnd != nullptr && IsWindow(hwnd) && GetForegroundWindow() == hwnd) {
            RECT rc{};
            if (GetClientRect(hwnd, &rc) && MapWindowPoints(hwnd, nullptr, reinterpret_cast<LPPOINT>(&rc), 2) != 0) {
                return orig(&rc);
            }
        }
    }
    return orig(lpRect);
}

HCURSOR WINAPI hooked_set_cursor(HCURSOR hCursor) {
    auto orig = reinterpret_cast<SetCursorFn>(inline_orig_set_cursor.load(std::memory_order_acquire));
    if (orig == nullptr) orig = real_set_cursor.load(std::memory_order_acquire);
    if (orig == nullptr) {
        HMODULE u32 = GetModuleHandleA("user32.dll");
        void* raw = u32 != nullptr ? reinterpret_cast<void*>(GetProcAddress(u32, "SetCursor")) : nullptr;
        if (raw != nullptr && !detour::is_detoured_target(raw)) orig = reinterpret_cast<SetCursorFn>(raw);
    }
    if (hCursor != nullptr && should_lock_cursor_now()) {
        HWND hwnd = tracked_hwnd;
        if (hwnd != nullptr && IsWindow(hwnd) && GetForegroundWindow() == hwnd) {
            return orig != nullptr ? orig(nullptr) : nullptr;
        }
    }
    return orig != nullptr ? orig(hCursor) : nullptr;
}

bool is_system_helper_window_class(HWND hwnd);

bool has_drive_root_prefix(const char* path, std::size_t len, const char* suffix) {
    if (path == nullptr || suffix == nullptr) return false;
    const std::size_t slen = std::strlen(suffix);
    return len >= 2 + slen && path[1] == ':' && std::strncmp(path + 2, suffix, slen) == 0;
}

bool is_trusted_system_caller(void* ret_addr) {
    if (ret_addr == nullptr) return false;
    HMODULE owner_mod = nullptr;
    if (!GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCSTR>(ret_addr), &owner_mod) || owner_mod == nullptr) {
        return false;
    }
    char mod_name[MAX_PATH]{};
    const DWORD nlen = GetModuleFileNameA(owner_mod, mod_name, MAX_PATH);
    if (nlen == 0) return false;
    for (DWORD i = 0; i < nlen; ++i) {
        if (mod_name[i] >= 'A' && mod_name[i] <= 'Z') {
            mod_name[i] = static_cast<char>(mod_name[i] + 32);
        } else if (mod_name[i] == '/') {
            mod_name[i] = '\\';
        }
    }
    if (has_drive_root_prefix(mod_name, nlen, "\\windows\\system32\\")
            || has_drive_root_prefix(mod_name, nlen, "\\windows\\syswow64\\")) {
        return true;
    }
    const char* base = std::strrchr(mod_name, '\\');
    base = (base != nullptr) ? (base + 1) : mod_name;
    return std::strcmp(base, "glfw.dll") == 0 || std::strcmp(base, "glfw3.dll") == 0;
}

bool should_filter_screen_blit(HDC hdc_dest, void* ret_addr) {
    if (!overlay_enabled.load(std::memory_order_acquire)
            || overlay_shutting_down.load(std::memory_order_acquire)
            || (current_state_flags.load(std::memory_order_acquire) & 2U) == 0U) {
        return false;
    }
    if (hdc_dest == nullptr) {
        return false;
    }
    using GetObjectTypeFn = DWORD(WINAPI*)(HGDIOBJ);
    static GetObjectTypeFn s_get_obj_type = []() -> GetObjectTypeFn {
        HMODULE gdi = GetModuleHandleA("gdi32.dll");
        return gdi != nullptr ? reinterpret_cast<GetObjectTypeFn>(GetProcAddress(gdi, "GetObjectType")) : nullptr;
    }();
    if (s_get_obj_type == nullptr || s_get_obj_type(hdc_dest) != OBJ_DC) {
        return false;
    }
    HWND target_hwnd = WindowFromDC(hdc_dest);
    const bool is_desktop_dc = (target_hwnd == nullptr || target_hwnd == GetDesktopWindow());
    const bool is_main_dc = (tracked_hwnd != nullptr && target_hwnd == tracked_hwnd);
    if (!is_desktop_dc && !is_main_dc) {
        return false;
    }
    return !is_trusted_system_caller(ret_addr);
}

bool should_filter_layered_update(HWND hwnd, void* ret_addr) {
    if (!overlay_enabled.load(std::memory_order_acquire)
            || overlay_shutting_down.load(std::memory_order_acquire)
            || (current_state_flags.load(std::memory_order_acquire) & 2U) == 0U) {
        return false;
    }
    if (hwnd == nullptr || hwnd == tracked_hwnd || !IsWindow(hwnd)) {
        return false;
    }
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != GetCurrentProcessId()) {
        return false;
    }
    if (is_system_helper_window_class(hwnd) || is_trusted_system_caller(ret_addr)) {
        return false;
    }
    return true;
}

BOOL WINAPI hooked_bit_blt(HDC hdcDest, int x, int y, int cx, int cy,
        HDC hdcSrc, int x1, int y1, DWORD rop) {
    if (should_filter_screen_blit(hdcDest, __builtin_return_address(0))) {
        rogue_windows_hidden.fetch_add(1, std::memory_order_relaxed);
        return TRUE;
    }
    auto orig = reinterpret_cast<BitBltFn>(inline_orig_bit_blt.load(std::memory_order_acquire));
    if (orig == nullptr) {
        HMODULE gdi = GetModuleHandleA("gdi32.dll");
        void* raw = gdi != nullptr ? reinterpret_cast<void*>(GetProcAddress(gdi, "BitBlt")) : nullptr;
        if (raw != nullptr && !detour::is_detoured_target(raw)) orig = reinterpret_cast<BitBltFn>(raw);
    }
    return orig != nullptr ? orig(hdcDest, x, y, cx, cy, hdcSrc, x1, y1, rop) : FALSE;
}

BOOL WINAPI hooked_stretch_blt(HDC hdcDest, int xDest, int yDest, int wDest, int hDest,
        HDC hdcSrc, int xSrc, int ySrc, int wSrc, int hSrc, DWORD rop) {
    if (should_filter_screen_blit(hdcDest, __builtin_return_address(0))) {
        rogue_windows_hidden.fetch_add(1, std::memory_order_relaxed);
        return TRUE;
    }
    auto orig = reinterpret_cast<StretchBltFn>(inline_orig_stretch_blt.load(std::memory_order_acquire));
    if (orig == nullptr) {
        HMODULE gdi = GetModuleHandleA("gdi32.dll");
        void* raw = gdi != nullptr ? reinterpret_cast<void*>(GetProcAddress(gdi, "StretchBlt")) : nullptr;
        if (raw != nullptr && !detour::is_detoured_target(raw)) orig = reinterpret_cast<StretchBltFn>(raw);
    }
    return orig != nullptr
            ? orig(hdcDest, xDest, yDest, wDest, hDest, hdcSrc, xSrc, ySrc, wSrc, hSrc, rop)
            : FALSE;
}

BOOL WINAPI hooked_alpha_blend(HDC hdcDest, int xoriginDest, int yoriginDest, int wDest, int hDest,
        HDC hdcSrc, int xoriginSrc, int yoriginSrc, int wSrc, int hSrc, BLENDFUNCTION ftn) {
    if (should_filter_screen_blit(hdcDest, __builtin_return_address(0))) {
        rogue_windows_hidden.fetch_add(1, std::memory_order_relaxed);
        return TRUE;
    }
    auto orig = reinterpret_cast<AlphaBlendFn>(inline_orig_alpha_blend.load(std::memory_order_acquire));
    if (orig == nullptr) {
        HMODULE msimg = GetModuleHandleA("msimg32.dll");
        void* raw = msimg != nullptr ? reinterpret_cast<void*>(GetProcAddress(msimg, "AlphaBlend")) : nullptr;
        if (raw != nullptr && !detour::is_detoured_target(raw)) orig = reinterpret_cast<AlphaBlendFn>(raw);
    }
    return orig != nullptr
            ? orig(hdcDest, xoriginDest, yoriginDest, wDest, hDest, hdcSrc, xoriginSrc, yoriginSrc, wSrc, hSrc, ftn)
            : FALSE;
}

BOOL WINAPI hooked_update_layered_window(HWND hWnd, HDC hdcDst, POINT* pptDst, SIZE* psize,
        HDC hdcSrc, POINT* pptSrc, COLORREF crKey, BLENDFUNCTION* pblend, DWORD dwFlags) {
    if (should_filter_layered_update(hWnd, __builtin_return_address(0))) {
        ShowWindowAsync(hWnd, SW_HIDE);
        rogue_windows_hidden.fetch_add(1, std::memory_order_relaxed);
        return TRUE;
    }
    auto orig = reinterpret_cast<UpdateLayeredWindowFn>(
            inline_orig_update_layered_window.load(std::memory_order_acquire));
    if (orig == nullptr) {
        HMODULE u32 = GetModuleHandleA("user32.dll");
        void* raw = u32 != nullptr ? reinterpret_cast<void*>(GetProcAddress(u32, "UpdateLayeredWindow")) : nullptr;
        if (raw != nullptr && !detour::is_detoured_target(raw)) orig = reinterpret_cast<UpdateLayeredWindowFn>(raw);
    }
    return orig != nullptr
            ? orig(hWnd, hdcDst, pptDst, psize, hdcSrc, pptSrc, crKey, pblend, dwFlags)
            : FALSE;
}

BOOL WINAPI hooked_gdi_alpha_blend(HDC hdcDest, int xoriginDest, int yoriginDest, int wDest, int hDest,
        HDC hdcSrc, int xoriginSrc, int yoriginSrc, int wSrc, int hSrc, BLENDFUNCTION ftn) {
    if (should_filter_screen_blit(hdcDest, __builtin_return_address(0))) {
        rogue_windows_hidden.fetch_add(1, std::memory_order_relaxed);
        return TRUE;
    }
    auto orig = reinterpret_cast<AlphaBlendFn>(inline_orig_gdi_alpha_blend.load(std::memory_order_acquire));
    if (orig == nullptr) {
        HMODULE gdi = GetModuleHandleA("gdi32.dll");
        void* raw = gdi != nullptr ? reinterpret_cast<void*>(GetProcAddress(gdi, "GdiAlphaBlend")) : nullptr;
        if (raw != nullptr && !detour::is_detoured_target(raw)) orig = reinterpret_cast<AlphaBlendFn>(raw);
    }
    return orig != nullptr
            ? orig(hdcDest, xoriginDest, yoriginDest, wDest, hDest, hdcSrc, xoriginSrc, yoriginSrc, wSrc, hSrc, ftn)
            : FALSE;
}

BOOL WINAPI hooked_update_layered_window_indirect(HWND hWnd, const void* pULWInfo) {
    if (should_filter_layered_update(hWnd, __builtin_return_address(0))) {
        ShowWindowAsync(hWnd, SW_HIDE);
        rogue_windows_hidden.fetch_add(1, std::memory_order_relaxed);
        return TRUE;
    }
    auto orig = reinterpret_cast<UpdateLayeredWindowIndirectFn>(
            inline_orig_update_layered_window_indirect.load(std::memory_order_acquire));
    if (orig == nullptr) {
        HMODULE u32 = GetModuleHandleA("user32.dll");
        void* raw = u32 != nullptr
                ? reinterpret_cast<void*>(GetProcAddress(u32, "UpdateLayeredWindowIndirect")) : nullptr;
        if (raw != nullptr && !detour::is_detoured_target(raw)) {
            orig = reinterpret_cast<UpdateLayeredWindowIndirectFn>(raw);
        }
    }
    return orig != nullptr ? orig(hWnd, pULWInfo) : FALSE;
}

bool is_trusted_graphics_caller(void* ret_addr) {
    if (is_trusted_system_caller(ret_addr)) {
        return true;
    }
    if (ret_addr == nullptr) return false;
    HMODULE owner_mod = nullptr;
    if (!GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCSTR>(ret_addr), &owner_mod) || owner_mod == nullptr) {
        return false;
    }
    char mod_name[MAX_PATH]{};
    const DWORD nlen = GetModuleFileNameA(owner_mod, mod_name, MAX_PATH);
    if (nlen == 0) return false;
    for (DWORD i = 0; i < nlen; ++i) {
        if (mod_name[i] >= 'A' && mod_name[i] <= 'Z') {
            mod_name[i] = static_cast<char>(mod_name[i] + 32);
        } else if (mod_name[i] == '/') {
            mod_name[i] = '\\';
        }
    }
    if (has_drive_root_prefix(mod_name, nlen, "\\windows\\winsxs\\")) {
        return true;
    }
    const bool in_system_or_pf = has_drive_root_prefix(mod_name, nlen, "\\windows\\")
            || has_drive_root_prefix(mod_name, nlen, "\\program files\\")
            || has_drive_root_prefix(mod_name, nlen, "\\program files (x86)\\");
    if (!in_system_or_pf) {
        return false;
    }
    static constexpr const char* kTrustedGpuTokens[] = {
            "nvoglv", "nvwgf2um", "nvd3dum", "nvapi",
            "ig9icd", "ig11icd", "ig12icd", "igc", "igd10", "igd11", "igd12",
            "atio6axx", "amdxx", "aticfx", "atidxx", "atig6",
            "vulkan-1.dll", "opengl32.dll", "d3d", "dxgi", "dcomp", "dwmapi",
    };
    for (const char* token : kTrustedGpuTokens) {
        if (std::strstr(mod_name, token) != nullptr) {
            return true;
        }
    }
    return false;
}

bool should_filter_hw_composition_call(void* ret_addr) {
    if (!overlay_enabled.load(std::memory_order_acquire)
            || overlay_shutting_down.load(std::memory_order_acquire)) {
        return false;
    }
    if ((current_state_flags.load(std::memory_order_acquire) & 3U) == 0U) {
        return false;
    }
    return !is_trusted_graphics_caller(ret_addr);
}

void* resolve_hw_orig(std::atomic<void*>& orig_atom, const char* dll_name, const char* proc_name) {
    void* fn = orig_atom.load(std::memory_order_acquire);
    if (fn != nullptr) return fn;
    HMODULE mod = GetModuleHandleA(dll_name);
    void* raw = mod != nullptr ? reinterpret_cast<void*>(GetProcAddress(mod, proc_name)) : nullptr;
    if (raw != nullptr && !detour::is_detoured_target(raw)) {
        return raw;
    }
    return nullptr;
}

HRESULT WINAPI hooked_dcomp_create_device(void* dxgiDevice, const void* iid, void** dcompositionDevice) {
    if (should_filter_hw_composition_call(__builtin_return_address(0))) {
        if (dcompositionDevice != nullptr) *dcompositionDevice = nullptr;
        hw_overlays_blocked.fetch_add(1, std::memory_order_relaxed);
        rogue_windows_hidden.fetch_add(1, std::memory_order_relaxed);
        return static_cast<HRESULT>(0x80070005L);
    }
    auto orig = reinterpret_cast<DCompCreateDeviceFn>(
            resolve_hw_orig(inline_orig_dcomp_create_device, "dcomp.dll", "DCompositionCreateDevice"));
    return orig != nullptr ? orig(dxgiDevice, iid, dcompositionDevice) : static_cast<HRESULT>(0x80070005L);
}

HRESULT WINAPI hooked_dcomp_create_device2(void* renderingDevice, const void* iid, void** dcompositionDevice) {
    if (should_filter_hw_composition_call(__builtin_return_address(0))) {
        if (dcompositionDevice != nullptr) *dcompositionDevice = nullptr;
        hw_overlays_blocked.fetch_add(1, std::memory_order_relaxed);
        rogue_windows_hidden.fetch_add(1, std::memory_order_relaxed);
        return static_cast<HRESULT>(0x80070005L);
    }
    auto orig = reinterpret_cast<DCompCreateDeviceFn>(
            resolve_hw_orig(inline_orig_dcomp_create_device2, "dcomp.dll", "DCompositionCreateDevice2"));
    return orig != nullptr ? orig(renderingDevice, iid, dcompositionDevice) : static_cast<HRESULT>(0x80070005L);
}

HRESULT WINAPI hooked_dcomp_create_device3(void* renderingDevice, const void* iid, void** dcompositionDevice) {
    if (should_filter_hw_composition_call(__builtin_return_address(0))) {
        if (dcompositionDevice != nullptr) *dcompositionDevice = nullptr;
        hw_overlays_blocked.fetch_add(1, std::memory_order_relaxed);
        rogue_windows_hidden.fetch_add(1, std::memory_order_relaxed);
        return static_cast<HRESULT>(0x80070005L);
    }
    auto orig = reinterpret_cast<DCompCreateDeviceFn>(
            resolve_hw_orig(inline_orig_dcomp_create_device3, "dcomp.dll", "DCompositionCreateDevice3"));
    return orig != nullptr ? orig(renderingDevice, iid, dcompositionDevice) : static_cast<HRESULT>(0x80070005L);
}

HRESULT WINAPI hooked_dxgi_create_factory(const void* riid, void** ppFactory) {
    if (should_filter_hw_composition_call(__builtin_return_address(0))) {
        if (ppFactory != nullptr) *ppFactory = nullptr;
        hw_overlays_blocked.fetch_add(1, std::memory_order_relaxed);
        rogue_windows_hidden.fetch_add(1, std::memory_order_relaxed);
        return static_cast<HRESULT>(0x80070005L);
    }
    auto orig = reinterpret_cast<CreateDxgiFactoryFn>(
            resolve_hw_orig(inline_orig_dxgi_create_factory, "dxgi.dll", "CreateDXGIFactory"));
    return orig != nullptr ? orig(riid, ppFactory) : static_cast<HRESULT>(0x80070005L);
}

HRESULT WINAPI hooked_dxgi_create_factory1(const void* riid, void** ppFactory) {
    if (should_filter_hw_composition_call(__builtin_return_address(0))) {
        if (ppFactory != nullptr) *ppFactory = nullptr;
        hw_overlays_blocked.fetch_add(1, std::memory_order_relaxed);
        rogue_windows_hidden.fetch_add(1, std::memory_order_relaxed);
        return static_cast<HRESULT>(0x80070005L);
    }
    auto orig = reinterpret_cast<CreateDxgiFactoryFn>(
            resolve_hw_orig(inline_orig_dxgi_create_factory1, "dxgi.dll", "CreateDXGIFactory1"));
    return orig != nullptr ? orig(riid, ppFactory) : static_cast<HRESULT>(0x80070005L);
}

HRESULT WINAPI hooked_dxgi_create_factory2(UINT Flags, const void* riid, void** ppFactory) {
    if (should_filter_hw_composition_call(__builtin_return_address(0))) {
        if (ppFactory != nullptr) *ppFactory = nullptr;
        hw_overlays_blocked.fetch_add(1, std::memory_order_relaxed);
        rogue_windows_hidden.fetch_add(1, std::memory_order_relaxed);
        return static_cast<HRESULT>(0x80070005L);
    }
    auto orig = reinterpret_cast<CreateDxgiFactory2Fn>(
            resolve_hw_orig(inline_orig_dxgi_create_factory2, "dxgi.dll", "CreateDXGIFactory2"));
    return orig != nullptr ? orig(Flags, riid, ppFactory) : static_cast<HRESULT>(0x80070005L);
}

HRESULT WINAPI hooked_d3d11_create_device(void* pAdapter, UINT DriverType, HMODULE Software, UINT Flags,
        const UINT* pFeatureLevels, UINT FeatureLevels, UINT SDKVersion,
        void** ppDevice, UINT* pFeatureLevel, void** ppImmediateContext) {
    if (should_filter_hw_composition_call(__builtin_return_address(0))) {
        if (ppDevice != nullptr) *ppDevice = nullptr;
        if (ppImmediateContext != nullptr) *ppImmediateContext = nullptr;
        hw_overlays_blocked.fetch_add(1, std::memory_order_relaxed);
        rogue_windows_hidden.fetch_add(1, std::memory_order_relaxed);
        return static_cast<HRESULT>(0x80070005L);
    }
    auto orig = reinterpret_cast<D3D11CreateDeviceFn>(
            resolve_hw_orig(inline_orig_d3d11_create_device, "d3d11.dll", "D3D11CreateDevice"));
    return orig != nullptr
            ? orig(pAdapter, DriverType, Software, Flags, pFeatureLevels, FeatureLevels, SDKVersion,
                    ppDevice, pFeatureLevel, ppImmediateContext)
            : static_cast<HRESULT>(0x80070005L);
}

HRESULT WINAPI hooked_d3d11_create_device_and_swap_chain(void* pAdapter, UINT DriverType, HMODULE Software, UINT Flags,
        const UINT* pFeatureLevels, UINT FeatureLevels, UINT SDKVersion, const void* pSwapChainDesc,
        void** ppSwapChain, void** ppDevice, UINT* pFeatureLevel, void** ppImmediateContext) {
    if (should_filter_hw_composition_call(__builtin_return_address(0))) {
        if (ppSwapChain != nullptr) *ppSwapChain = nullptr;
        if (ppDevice != nullptr) *ppDevice = nullptr;
        if (ppImmediateContext != nullptr) *ppImmediateContext = nullptr;
        hw_overlays_blocked.fetch_add(1, std::memory_order_relaxed);
        rogue_windows_hidden.fetch_add(1, std::memory_order_relaxed);
        return static_cast<HRESULT>(0x80070005L);
    }
    auto orig = reinterpret_cast<D3D11CreateDeviceAndSwapChainFn>(resolve_hw_orig(
            inline_orig_d3d11_create_device_and_swap_chain, "d3d11.dll", "D3D11CreateDeviceAndSwapChain"));
    return orig != nullptr
            ? orig(pAdapter, DriverType, Software, Flags, pFeatureLevels, FeatureLevels, SDKVersion,
                    pSwapChainDesc, ppSwapChain, ppDevice, pFeatureLevel, ppImmediateContext)
            : static_cast<HRESULT>(0x80070005L);
}

BOOL WINAPI hooked_wgl_make_current(HDC hdc, HGLRC hglrc) {
    WglMakeCurrentFn orig = real_wgl_make_current.load(std::memory_order_acquire);
    if (orig == nullptr) {
        HMODULE gl = GetModuleHandleA("opengl32.dll");
        orig = gl != nullptr ? reinterpret_cast<WglMakeCurrentFn>(GetProcAddress(gl, "wglMakeCurrent")) : nullptr;
    }
    const BOOL ok = orig != nullptr ? orig(hdc, hglrc) : FALSE;
    if (ok && hglrc != nullptr) {
        HGLRC prev = tracked_hglrc.exchange(hglrc, std::memory_order_acq_rel);
        if (prev != hglrc) {
            icd_procs_sampled.store(false, std::memory_order_release);
        }
    }
    return ok;
}

void WINAPI hooked_gl_draw_arrays(unsigned int mode, int first, int count) {
    if (is_gl_suppress_scope_active()) {
        gl_draws_suppressed.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    GlDrawArraysFn orig = real_gl_draw_arrays.load(std::memory_order_acquire);
    if (orig == nullptr) {
        HMODULE gl = GetModuleHandleA("opengl32.dll");
        orig = gl != nullptr ? reinterpret_cast<GlDrawArraysFn>(GetProcAddress(gl, "glDrawArrays")) : nullptr;
    }
    if (orig != nullptr) orig(mode, first, count);
}

void WINAPI hooked_gl_draw_elements(unsigned int mode, int count, unsigned int type, const void* indices) {
    if (is_gl_suppress_scope_active()) {
        gl_draws_suppressed.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    GlDrawElementsFn orig = real_gl_draw_elements.load(std::memory_order_acquire);
    if (orig == nullptr) {
        HMODULE gl = GetModuleHandleA("opengl32.dll");
        orig = gl != nullptr ? reinterpret_cast<GlDrawElementsFn>(GetProcAddress(gl, "glDrawElements")) : nullptr;
    }
    if (orig != nullptr) orig(mode, count, type, indices);
}

void WINAPI hooked_gl_draw_arrays_instanced(unsigned int mode, int first, int count, int instancecount) {
    if (is_gl_suppress_scope_active()) {
        gl_draws_suppressed.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    GlDrawArraysInstancedFn orig = real_gl_draw_arrays_instanced.load(std::memory_order_acquire);
    if (orig != nullptr) orig(mode, first, count, instancecount);
}

void WINAPI hooked_gl_draw_elements_instanced(
        unsigned int mode, int count, unsigned int type, const void* indices, int instancecount) {
    if (is_gl_suppress_scope_active()) {
        gl_draws_suppressed.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    GlDrawElementsInstancedFn orig = real_gl_draw_elements_instanced.load(std::memory_order_acquire);
    if (orig != nullptr) orig(mode, count, type, indices, instancecount);
}

void after_bind_framebuffer(unsigned int target, unsigned int framebuffer) {
    if (target == 0x8D40U /* GL_FRAMEBUFFER */ || target == 0x8CA9U /* GL_DRAW_FRAMEBUFFER */) {
        write_tls_val(g_draw_fbo_tls, static_cast<std::intptr_t>(framebuffer));
        if (framebuffer == 0U && overlay_enabled.load(std::memory_order_acquire)
                && !overlay_shutting_down.load(std::memory_order_acquire)) {
            const std::uint32_t flags = current_state_flags.load(std::memory_order_acquire);
            if ((flags & 2U) != 0U) {
                enforce_active_gl_state_locked(flags, nullptr, false);
            }
        }
    }
}

void WINAPI hooked_gl_bind_framebuffer(unsigned int target, unsigned int framebuffer) {
    GlBindFramebufferFn orig = real_gl_bind_framebuffer.load(std::memory_order_acquire);
    if (orig != nullptr) orig(target, framebuffer);
    after_bind_framebuffer(target, framebuffer);
}

void WINAPI hooked_gl_bind_framebuffer_ext(unsigned int target, unsigned int framebuffer) {
    GlBindFramebufferFn orig = real_gl_bind_framebuffer_ext.load(std::memory_order_acquire);
    if (orig != nullptr) orig(target, framebuffer);
    after_bind_framebuffer(target, framebuffer);
}

void run_gl_blit_framebuffer(GlBlitFramebufferFn orig, int src_x0, int src_y0, int src_x1, int src_y1,
        int dst_x0, int dst_y0, int dst_x1, int dst_y1, unsigned int mask, unsigned int filter) {
    if (is_gl_suppress_scope_active() && (mask & 0x00004000U /* GL_COLOR_BUFFER_BIT */) != 0U) {
        gl_draws_suppressed.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (orig != nullptr) {
        orig(src_x0, src_y0, src_x1, src_y1, dst_x0, dst_y0, dst_x1, dst_y1, mask, filter);
    }
}

void WINAPI hooked_gl_blit_framebuffer(int src_x0, int src_y0, int src_x1, int src_y1,
        int dst_x0, int dst_y0, int dst_x1, int dst_y1, unsigned int mask, unsigned int filter) {
    run_gl_blit_framebuffer(real_gl_blit_framebuffer.load(std::memory_order_acquire),
            src_x0, src_y0, src_x1, src_y1, dst_x0, dst_y0, dst_x1, dst_y1, mask, filter);
}

void WINAPI hooked_gl_blit_framebuffer_ext(int src_x0, int src_y0, int src_x1, int src_y1,
        int dst_x0, int dst_y0, int dst_x1, int dst_y1, unsigned int mask, unsigned int filter) {
    run_gl_blit_framebuffer(real_gl_blit_framebuffer_ext.load(std::memory_order_acquire),
            src_x0, src_y0, src_x1, src_y1, dst_x0, dst_y0, dst_x1, dst_y1, mask, filter);
}

PROC WINAPI hooked_wgl_get_proc_address(LPCSTR proc_name) {
    WglGetProcAddressFn orig = real_wgl_get_proc_address.load(std::memory_order_acquire);
    if (orig == nullptr) {
        HMODULE gl = GetModuleHandleA("opengl32.dll");
        orig = gl != nullptr ? reinterpret_cast<WglGetProcAddressFn>(GetProcAddress(gl, "wglGetProcAddress")) : nullptr;
    }
    PROC proc = orig != nullptr ? orig(proc_name) : nullptr;
    const auto addr = reinterpret_cast<std::uintptr_t>(proc);
    if (addr > 4ULL && addr != static_cast<std::uintptr_t>(-1)
            && is_guarded_icd_proc_name(proc_name)
            && overlay_enabled.load(std::memory_order_acquire)
            && !overlay_shutting_down.load(std::memory_order_acquire)) {
        std::unique_lock<std::mutex> lock(overlay_mutex, std::try_to_lock);
        if (lock.owns_lock()) {
            snapshot_prologue_addr_locked(reinterpret_cast<void*>(proc), nullptr);
        }
    }
    if (proc_name != nullptr && addr > 4ULL && addr != static_cast<std::uintptr_t>(-1)
            && !overlay_shutting_down.load(std::memory_order_acquire)) {
        if (overlay_enabled.load(std::memory_order_acquire) || gl_render_gate_enabled.load(std::memory_order_acquire)) {
            if (std::strcmp(proc_name, "glBindFramebuffer") == 0
                    && reinterpret_cast<void*>(proc) != reinterpret_cast<void*>(&hooked_gl_bind_framebuffer)) {
                real_gl_bind_framebuffer.store(reinterpret_cast<GlBindFramebufferFn>(proc),
                        std::memory_order_release);
                swap_stages_mask.fetch_or(0x08U, std::memory_order_release);
                return reinterpret_cast<PROC>(&hooked_gl_bind_framebuffer);
            }
            if (std::strcmp(proc_name, "glBindFramebufferEXT") == 0
                    && reinterpret_cast<void*>(proc) != reinterpret_cast<void*>(&hooked_gl_bind_framebuffer_ext)) {
                real_gl_bind_framebuffer_ext.store(reinterpret_cast<GlBindFramebufferFn>(proc),
                        std::memory_order_release);
                swap_stages_mask.fetch_or(0x08U, std::memory_order_release);
                return reinterpret_cast<PROC>(&hooked_gl_bind_framebuffer_ext);
            }
            if (std::strcmp(proc_name, "glBlitFramebuffer") == 0
                    && reinterpret_cast<void*>(proc) != reinterpret_cast<void*>(&hooked_gl_blit_framebuffer)) {
                real_gl_blit_framebuffer.store(reinterpret_cast<GlBlitFramebufferFn>(proc),
                        std::memory_order_release);
                swap_stages_mask.fetch_or(0x10U, std::memory_order_release);
                return reinterpret_cast<PROC>(&hooked_gl_blit_framebuffer);
            }
            if (std::strcmp(proc_name, "glBlitFramebufferEXT") == 0
                    && reinterpret_cast<void*>(proc) != reinterpret_cast<void*>(&hooked_gl_blit_framebuffer_ext)) {
                real_gl_blit_framebuffer_ext.store(reinterpret_cast<GlBlitFramebufferFn>(proc),
                        std::memory_order_release);
                swap_stages_mask.fetch_or(0x10U, std::memory_order_release);
                return reinterpret_cast<PROC>(&hooked_gl_blit_framebuffer_ext);
            }
        }
        if (gl_render_gate_enabled.load(std::memory_order_acquire)) {
            if (std::strcmp(proc_name, "glDrawArraysInstanced") == 0
                    && reinterpret_cast<void*>(proc) != reinterpret_cast<void*>(&hooked_gl_draw_arrays_instanced)) {
                real_gl_draw_arrays_instanced.store(reinterpret_cast<GlDrawArraysInstancedFn>(proc),
                        std::memory_order_release);
                return reinterpret_cast<PROC>(&hooked_gl_draw_arrays_instanced);
            }
            if (std::strcmp(proc_name, "glDrawElementsInstanced") == 0
                    && reinterpret_cast<void*>(proc) != reinterpret_cast<void*>(&hooked_gl_draw_elements_instanced)) {
                real_gl_draw_elements_instanced.store(reinterpret_cast<GlDrawElementsInstancedFn>(proc),
                        std::memory_order_release);
                return reinterpret_cast<PROC>(&hooked_gl_draw_elements_instanced);
            }
        }
    }
    return proc;
}

void on_outermost_swap_begin(HDC hdc) {
    const std::uint64_t drawn = frames_drawn.fetch_add(1, std::memory_order_relaxed) + 1ULL;
    if (hdc != nullptr && (drawn == 1ULL || (drawn % 300ULL) == 0ULL)) {
        track_window_wndproc(hdc);
    }
    const std::uint32_t flags = current_state_flags.load(std::memory_order_acquire);
    if (overlay_enabled.load(std::memory_order_acquire) && (flags & 2U) != 0U) {
        enforce_active_gl_state_locked(flags, hdc);
    }
    if (overlay_enabled.load(std::memory_order_acquire) && (flags & 1U) != 0U) {
        draw_native_hud_reticle(flags);
    }
    if (!icd_procs_sampled.load(std::memory_order_acquire)
            || (flags & 2U) != 0U || (drawn % 180ULL) == 0ULL) {
        std::unique_lock<std::mutex> lock(overlay_mutex, std::try_to_lock);
        if (lock.owns_lock() && overlay_enabled.load(std::memory_order_acquire)
                && !overlay_shutting_down.load(std::memory_order_acquire)) {
            sample_icd_gl_prologues_locked();
            repair_patched_slots_locked();
        }
    }
}

BOOL WINAPI hooked_gdi_swap_buffers_inline(HDC hdc) {
    ScopedSwapDepth depth_guard;
    if (depth_guard.outermost()) {
        on_outermost_swap_begin(hdc);
    }
    auto orig = reinterpret_cast<SwapBuffersFn>(inline_orig_gdi_swap_buffers.load(std::memory_order_acquire));
    if (orig == nullptr) orig = real_swap_buffers.load(std::memory_order_acquire);
    if (orig == nullptr) {
        HMODULE gdi = GetModuleHandleA("gdi32.dll");
        void* raw = gdi != nullptr ? reinterpret_cast<void*>(GetProcAddress(gdi, "SwapBuffers")) : nullptr;
        if (raw != nullptr && !detour::is_detoured_target(raw)) orig = reinterpret_cast<SwapBuffersFn>(raw);
    }
    return orig != nullptr ? orig(hdc) : FALSE;
}

BOOL WINAPI hooked_wgl_swap_buffers_inline(HDC hdc) {
    ScopedSwapDepth depth_guard;
    if (depth_guard.outermost()) {
        on_outermost_swap_begin(hdc);
    }
    auto orig = reinterpret_cast<SwapBuffersFn>(inline_orig_wgl_swap_buffers.load(std::memory_order_acquire));
    if (orig == nullptr) orig = real_wgl_swap_buffers.load(std::memory_order_acquire);
    if (orig == nullptr) {
        HMODULE gl = GetModuleHandleA("opengl32.dll");
        void* raw = gl != nullptr ? reinterpret_cast<void*>(GetProcAddress(gl, "wglSwapBuffers")) : nullptr;
        if (raw != nullptr && !detour::is_detoured_target(raw)) orig = reinterpret_cast<SwapBuffersFn>(raw);
    }
    return orig != nullptr ? orig(hdc) : FALSE;
}

BOOL WINAPI hooked_wgl_swap_layer_buffers(HDC hdc, UINT planes) {
    ScopedSwapDepth depth_guard;
    if (depth_guard.outermost()) {
        on_outermost_swap_begin(hdc);
    }
    auto orig = reinterpret_cast<WglSwapLayerBuffersFn>(
            inline_orig_wgl_swap_layer_buffers.load(std::memory_order_acquire));
    if (orig == nullptr) orig = real_wgl_swap_layer_buffers.load(std::memory_order_acquire);
    if (orig == nullptr) {
        HMODULE gl = GetModuleHandleA("opengl32.dll");
        void* raw = gl != nullptr ? reinterpret_cast<void*>(GetProcAddress(gl, "wglSwapLayerBuffers")) : nullptr;
        if (raw != nullptr && !detour::is_detoured_target(raw)) {
            orig = reinterpret_cast<WglSwapLayerBuffersFn>(raw);
        }
    }
    return orig != nullptr ? orig(hdc, planes) : FALSE;
}

void __cdecl hooked_glfw_swap_buffers(void* window) {
    ScopedSwapDepth depth_guard;
    if (depth_guard.outermost()) {
        on_outermost_swap_begin(nullptr);
    }
    GlfwSwapBuffersFn orig = real_glfw_swap_buffers.load(std::memory_order_acquire);
    if (orig == nullptr) {
        for (const char* dll : {"glfw.dll", "glfw3.dll"}) {
            HMODULE mod = GetModuleHandleA(dll);
            if (mod != nullptr) {
                orig = reinterpret_cast<GlfwSwapBuffersFn>(GetProcAddress(mod, "glfwSwapBuffers"));
                if (orig != nullptr) break;
            }
        }
    }
    if (orig != nullptr) orig(window);
}

void patch_module_iat(HMODULE mod) {
    if (mod == nullptr) return;
    const auto base = reinterpret_cast<std::uintptr_t>(mod);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0 || dir.Size < sizeof(IMAGE_IMPORT_DESCRIPTOR)) return;

    auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress);
    for (; desc->Name != 0; ++desc) {
        const char* dll_name = reinterpret_cast<const char*>(base + desc->Name);
        const bool is_gl_or_gdi = iequals(dll_name, "GDI32.dll") || iequals(dll_name, "opengl32.dll");
        const bool is_user32 = iequals(dll_name, "USER32.dll");
        const bool is_glfw = iequals(dll_name, "glfw.dll") || iequals(dll_name, "glfw3.dll");
        if (!is_gl_or_gdi && !is_user32 && !is_glfw) {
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
            std::uint32_t stage_bit = 0;
            if (is_gl_or_gdi && std::strcmp(fn_name, "SwapBuffers") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_gdi_swap_buffers_inline);
                stage_bit = 0x01U;
            } else if (is_gl_or_gdi && std::strcmp(fn_name, "wglSwapBuffers") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_wgl_swap_buffers_inline);
                stage_bit = 0x01U;
            } else if (is_glfw && std::strcmp(fn_name, "glfwSwapBuffers") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_glfw_swap_buffers);
                stage_bit = 0x02U;
            } else if (is_gl_or_gdi && std::strcmp(fn_name, "wglSwapLayerBuffers") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_wgl_swap_layer_buffers);
                stage_bit = 0x04U;
            } else if (is_gl_or_gdi && std::strcmp(fn_name, "wglMakeCurrent") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_wgl_make_current);
            } else if (is_gl_or_gdi && std::strcmp(fn_name, "wglGetProcAddress") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_wgl_get_proc_address);
            } else if (is_gl_or_gdi && std::strcmp(fn_name, "glDrawArrays") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_gl_draw_arrays);
            } else if (is_gl_or_gdi && std::strcmp(fn_name, "glDrawElements") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_gl_draw_elements);
            } else if (is_user32 && std::strcmp(fn_name, "ShowCursor") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_show_cursor);
            } else if (is_user32 && std::strcmp(fn_name, "ClipCursor") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_clip_cursor);
            } else if (is_user32 && std::strcmp(fn_name, "SetCursor") == 0) {
                hook_ptr = reinterpret_cast<void*>(&hooked_set_cursor);
            }
            if (hook_ptr == nullptr) {
                continue;
            }
            void** slot = reinterpret_cast<void**>(&iat_thunk->u1.Function);
            bool already = false;
            for (const auto& entry : patched_slots) {
                if (entry.slot == slot) {
                    already = true;
                    break;
                }
            }
            if (already || *slot == hook_ptr) continue;
            ScopedSelfProtect self_protect;
            DWORD old_prot = 0;
            if (VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old_prot)) {
                void* orig_fn = *slot;
                if (std::strcmp(fn_name, "SwapBuffers") == 0) {
                    SwapBuffersFn exp = nullptr;
                    real_swap_buffers.compare_exchange_strong(exp, reinterpret_cast<SwapBuffersFn>(orig_fn));
                } else if (std::strcmp(fn_name, "wglSwapBuffers") == 0) {
                    SwapBuffersFn exp = nullptr;
                    real_wgl_swap_buffers.compare_exchange_strong(exp, reinterpret_cast<SwapBuffersFn>(orig_fn));
                } else if (std::strcmp(fn_name, "glfwSwapBuffers") == 0) {
                    GlfwSwapBuffersFn exp = nullptr;
                    real_glfw_swap_buffers.compare_exchange_strong(exp, reinterpret_cast<GlfwSwapBuffersFn>(orig_fn));
                } else if (std::strcmp(fn_name, "wglSwapLayerBuffers") == 0) {
                    WglSwapLayerBuffersFn exp = nullptr;
                    real_wgl_swap_layer_buffers.compare_exchange_strong(
                            exp, reinterpret_cast<WglSwapLayerBuffersFn>(orig_fn));
                } else if (std::strcmp(fn_name, "wglMakeCurrent") == 0) {
                    WglMakeCurrentFn exp = nullptr;
                    real_wgl_make_current.compare_exchange_strong(exp, reinterpret_cast<WglMakeCurrentFn>(orig_fn));
                } else if (std::strcmp(fn_name, "wglGetProcAddress") == 0) {
                    WglGetProcAddressFn exp = nullptr;
                    real_wgl_get_proc_address.compare_exchange_strong(
                            exp, reinterpret_cast<WglGetProcAddressFn>(orig_fn));
                } else if (std::strcmp(fn_name, "glDrawArrays") == 0) {
                    GlDrawArraysFn exp = nullptr;
                    real_gl_draw_arrays.compare_exchange_strong(
                            exp, reinterpret_cast<GlDrawArraysFn>(orig_fn));
                } else if (std::strcmp(fn_name, "glDrawElements") == 0) {
                    GlDrawElementsFn exp = nullptr;
                    real_gl_draw_elements.compare_exchange_strong(
                            exp, reinterpret_cast<GlDrawElementsFn>(orig_fn));
                } else if (std::strcmp(fn_name, "ShowCursor") == 0) {
                    ShowCursorFn exp = nullptr;
                    real_show_cursor.compare_exchange_strong(exp, reinterpret_cast<ShowCursorFn>(orig_fn));
                } else if (std::strcmp(fn_name, "ClipCursor") == 0) {
                    ClipCursorFn exp = nullptr;
                    real_clip_cursor.compare_exchange_strong(exp, reinterpret_cast<ClipCursorFn>(orig_fn));
                } else if (std::strcmp(fn_name, "SetCursor") == 0) {
                    SetCursorFn exp = nullptr;
                    real_set_cursor.compare_exchange_strong(exp, reinterpret_cast<SetCursorFn>(orig_fn));
                }
                *slot = hook_ptr;
                VirtualProtect(slot, sizeof(void*), old_prot, &old_prot);
                const std::uint64_t token = register_guarded_region("gl_iat_slot", slot, sizeof(void*));
                patched_slots.push_back({slot, orig_fn, hook_ptr, token});
                if (stage_bit != 0U) {
                    swap_stages_mask.fetch_or(stage_bit, std::memory_order_release);
                }
            }
        }
    }
}

void install_hw_overlay_inline_detours_locked() {
    if (HMODULE dcomp = GetModuleHandleA("dcomp.dll")) {
        if (!detour_dcomp_create_device.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(dcomp, "DCompositionCreateDevice"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_dcomp_create_device),
                    &detour_dcomp_create_device, true, &inline_orig_dcomp_create_device);
        }
        if (!detour_dcomp_create_device2.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(dcomp, "DCompositionCreateDevice2"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_dcomp_create_device2),
                    &detour_dcomp_create_device2, true, &inline_orig_dcomp_create_device2);
        }
        if (!detour_dcomp_create_device3.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(dcomp, "DCompositionCreateDevice3"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_dcomp_create_device3),
                    &detour_dcomp_create_device3, true, &inline_orig_dcomp_create_device3);
        }
    }
    if (HMODULE dxgi = GetModuleHandleA("dxgi.dll")) {
        if (!detour_dxgi_create_factory.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(dxgi, "CreateDXGIFactory"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_dxgi_create_factory),
                    &detour_dxgi_create_factory, true, &inline_orig_dxgi_create_factory);
        }
        if (!detour_dxgi_create_factory1.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(dxgi, "CreateDXGIFactory1"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_dxgi_create_factory1),
                    &detour_dxgi_create_factory1, true, &inline_orig_dxgi_create_factory1);
        }
        if (!detour_dxgi_create_factory2.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(dxgi, "CreateDXGIFactory2"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_dxgi_create_factory2),
                    &detour_dxgi_create_factory2, true, &inline_orig_dxgi_create_factory2);
        }
    }
    if (HMODULE d3d11 = GetModuleHandleA("d3d11.dll")) {
        if (!detour_d3d11_create_device.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(d3d11, "D3D11CreateDevice"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_d3d11_create_device),
                    &detour_d3d11_create_device, true, &inline_orig_d3d11_create_device);
        }
        if (!detour_d3d11_create_device_and_swap_chain.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(d3d11, "D3D11CreateDeviceAndSwapChain"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_d3d11_create_device_and_swap_chain),
                    &detour_d3d11_create_device_and_swap_chain, true, &inline_orig_d3d11_create_device_and_swap_chain);
        }
    }
}

void install_gl_cursor_inline_detours_locked() {
    install_hw_overlay_inline_detours_locked();
    if (HMODULE u32 = GetModuleHandleA("user32.dll")) {
        if (!detour_show_cursor.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(u32, "ShowCursor"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_show_cursor),
                    &detour_show_cursor, true, &inline_orig_show_cursor);
        }
        if (!detour_clip_cursor.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(u32, "ClipCursor"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_clip_cursor),
                    &detour_clip_cursor, true, &inline_orig_clip_cursor);
        }
        if (!detour_set_cursor.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(u32, "SetCursor"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_set_cursor),
                    &detour_set_cursor, true, &inline_orig_set_cursor);
        }
        if (!detour_update_layered_window.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(u32, "UpdateLayeredWindow"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_update_layered_window),
                    &detour_update_layered_window, true, &inline_orig_update_layered_window);
        }
        if (!detour_update_layered_window_indirect.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(u32, "UpdateLayeredWindowIndirect"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_update_layered_window_indirect),
                    &detour_update_layered_window_indirect, true, &inline_orig_update_layered_window_indirect);
        }
    }
    if (HMODULE gdi = GetModuleHandleA("gdi32.dll")) {
        if (!detour_gdi_swap_buffers.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(gdi, "SwapBuffers"));
            if (detour::install_detour(fn, reinterpret_cast<void*>(&hooked_gdi_swap_buffers_inline),
                    &detour_gdi_swap_buffers, true, &inline_orig_gdi_swap_buffers)) {
                swap_stages_mask.fetch_or(0x01U, std::memory_order_release);
            }
        }
        if (!detour_bit_blt.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(gdi, "BitBlt"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_bit_blt),
                    &detour_bit_blt, true, &inline_orig_bit_blt);
        }
        if (!detour_stretch_blt.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(gdi, "StretchBlt"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_stretch_blt),
                    &detour_stretch_blt, true, &inline_orig_stretch_blt);
        }
        if (!detour_gdi_alpha_blend.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(gdi, "GdiAlphaBlend"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_gdi_alpha_blend),
                    &detour_gdi_alpha_blend, true, &inline_orig_gdi_alpha_blend);
        }
    }
    if (HMODULE msimg = GetModuleHandleA("msimg32.dll")) {
        if (!detour_alpha_blend.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(msimg, "AlphaBlend"));
            detour::install_detour(fn, reinterpret_cast<void*>(&hooked_alpha_blend),
                    &detour_alpha_blend, true, &inline_orig_alpha_blend);
        }
    }
    if (HMODULE gl = GetModuleHandleA("opengl32.dll")) {
        if (!detour_wgl_swap_buffers.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(gl, "wglSwapBuffers"));
            if (detour::install_detour(fn, reinterpret_cast<void*>(&hooked_wgl_swap_buffers_inline),
                    &detour_wgl_swap_buffers, true, &inline_orig_wgl_swap_buffers)) {
                swap_stages_mask.fetch_or(0x01U, std::memory_order_release);
            }
        }
        if (!detour_wgl_swap_layer_buffers.patched) {
            void* fn = reinterpret_cast<void*>(GetProcAddress(gl, "wglSwapLayerBuffers"));
            if (detour::install_detour(fn, reinterpret_cast<void*>(&hooked_wgl_swap_layer_buffers),
                    &detour_wgl_swap_layer_buffers, true, &inline_orig_wgl_swap_layer_buffers)) {
                swap_stages_mask.fetch_or(0x04U, std::memory_order_release);
            }
        }
    }
}

void install_if_loaded_locked() {
    if (!overlay_enabled.load(std::memory_order_acquire) || overlay_shutting_down.load(std::memory_order_acquire)) {
        return;
    }
    install_gl_cursor_inline_detours_locked();
    static constexpr const char* kClientModules[] = {"glfw.dll", "glfw3.dll", "lwjgl.dll", "lwjgl_opengl.dll",
            "lwjgl_glfw.dll"};
    for (const char* name : kClientModules) {
        HMODULE mod = GetModuleHandleA(name);
        if (mod != nullptr) {
            patch_module_iat(mod);
        }
    }
    snapshot_swap_prologue_locked("gdi32.dll", "SwapBuffers");
    snapshot_swap_prologue_locked("gdi32full.dll", "SwapBuffers");
    snapshot_swap_prologue_locked("win32u.dll", "NtGdiSwapBuffers");
    if (HMODULE w32u = GetModuleHandleA("win32u.dll")) {
        void* ntgdi_swap = reinterpret_cast<void*>(GetProcAddress(w32u, "NtGdiSwapBuffers"));
        for (const auto& b : swap_baselines) {
            if (b.addr == ntgdi_swap) {
                swap_stages_mask.fetch_or(0x20U, std::memory_order_release);
                break;
            }
        }
    }
    snapshot_swap_prologue_locked("gdi32.dll", "BitBlt");
    snapshot_swap_prologue_locked("gdi32.dll", "StretchBlt");
    snapshot_swap_prologue_locked("gdi32.dll", "PatBlt");
    snapshot_swap_prologue_locked("gdi32.dll", "SetPixel");
    snapshot_swap_prologue_locked("win32u.dll", "NtGdiDdDDIPresent");
    snapshot_swap_prologue_locked("win32u.dll", "NtUserShowWindow");
    snapshot_swap_prologue_locked("win32u.dll", "NtUserSetWindowPos");
    snapshot_swap_prologue_locked("win32u.dll", "NtUserSetLayeredWindowAttributes");
    snapshot_swap_prologue_locked("opengl32.dll", "wglSwapBuffers");
    snapshot_swap_prologue_locked("opengl32.dll", "wglSwapLayerBuffers");
    snapshot_swap_prologue_locked("opengl32.dll", "wglMakeCurrent");
    snapshot_swap_prologue_locked("opengl32.dll", "wglGetCurrentContext");
    snapshot_swap_prologue_locked("opengl32.dll", "wglGetProcAddress");
    snapshot_swap_prologue_locked("opengl32.dll", "glDrawElements");
    snapshot_swap_prologue_locked("opengl32.dll", "glDrawArrays");
    snapshot_swap_prologue_locked("opengl32.dll", "glDrawBuffer");
    snapshot_swap_prologue_locked("opengl32.dll", "glColorMask");
    snapshot_swap_prologue_locked("opengl32.dll", "glDepthMask");
    snapshot_swap_prologue_locked("opengl32.dll", "glDepthFunc");
    snapshot_swap_prologue_locked("opengl32.dll", "glCullFace");
    snapshot_swap_prologue_locked("opengl32.dll", "glFrontFace");
    snapshot_swap_prologue_locked("opengl32.dll", "glEnable");
    snapshot_swap_prologue_locked("opengl32.dll", "glDisable");
    snapshot_swap_prologue_locked("opengl32.dll", "glScissor");
    snapshot_swap_prologue_locked("opengl32.dll", "glViewport");
    snapshot_swap_prologue_locked("opengl32.dll", "glFlush");
    snapshot_swap_prologue_locked("opengl32.dll", "glClear");
    snapshot_swap_prologue_locked("user32.dll", "ShowCursor");
    snapshot_swap_prologue_locked("user32.dll", "ClipCursor");
    snapshot_swap_prologue_locked("user32.dll", "SetCursor");
    snapshot_swap_prologue_locked("user32.dll", "EnableWindow");
    snapshot_swap_prologue_locked("user32.dll", "FillRect");
    snapshot_swap_prologue_locked("user32.dll", "ShowWindow");
    snapshot_swap_prologue_locked("user32.dll", "SetWindowPos");
    snapshot_swap_prologue_locked("user32.dll", "SetLayeredWindowAttributes");
    snapshot_swap_prologue_locked("user32.dll", "CallWindowProcW");
    snapshot_swap_prologue_locked("user32.dll", "GetDC");
    snapshot_swap_prologue_locked("user32.dll", "ReleaseDC");
    snapshot_swap_prologue_locked("user32.dll", "SetWindowLongPtrA");
    snapshot_swap_prologue_locked("user32.dll", "SetWindowLongPtrW");
    snapshot_swap_prologue_locked("user32.dll", "UpdateLayeredWindow");
    snapshot_swap_prologue_locked("user32.dll", "UpdateLayeredWindowIndirect");
    snapshot_swap_prologue_locked("user32.dll", "LockWindowUpdate");
    snapshot_swap_prologue_locked("gdi32.dll", "GdiAlphaBlend");
    snapshot_swap_prologue_locked("msimg32.dll", "AlphaBlend");
    snapshot_swap_prologue_locked("dcomp.dll", "DCompositionCreateDevice");
    snapshot_swap_prologue_locked("dcomp.dll", "DCompositionCreateDevice2");
    snapshot_swap_prologue_locked("dcomp.dll", "DCompositionCreateDevice3");
    snapshot_swap_prologue_locked("dxgi.dll", "CreateDXGIFactory");
    snapshot_swap_prologue_locked("dxgi.dll", "CreateDXGIFactory1");
    snapshot_swap_prologue_locked("dxgi.dll", "CreateDXGIFactory2");
    snapshot_swap_prologue_locked("d3d11.dll", "D3D11CreateDevice");
    snapshot_swap_prologue_locked("d3d11.dll", "D3D11CreateDeviceAndSwapChain");
    snapshot_swap_prologue_locked("dwmapi.dll", "DwmExtendFrameIntoClientArea");
    snapshot_swap_prologue_locked("dwmapi.dll", "DwmEnableBlurBehindWindow");
    snapshot_swap_prologue_locked("dwmapi.dll", "DwmSetWindowAttribute");
    static constexpr const char* kGlfwDlls[] = {"glfw.dll", "glfw3.dll"};
    static constexpr const char* kGlfwProcs[] = {
            "glfwCreateWindow",
            "glfwSwapBuffers",
            "glfwHideWindow",
            "glfwShowWindow",
            "glfwSetWindowShouldClose",
            "glfwDestroyWindow",
            "glfwIconifyWindow",
            "glfwPollEvents",
    };
    for (const char* dll : kGlfwDlls) {
        if (GetModuleHandleA(dll) == nullptr) continue;
        for (const char* fn : kGlfwProcs) {
            snapshot_swap_prologue_locked(dll, fn);
        }
    }
    if (detour_guard_tokens.empty()) {
        const struct { const char* name; void* fn; } kDetours[] = {
            {"hooked_gdi_swap_buffers_inline", reinterpret_cast<void*>(&hooked_gdi_swap_buffers_inline)},
            {"hooked_wgl_swap_buffers_inline", reinterpret_cast<void*>(&hooked_wgl_swap_buffers_inline)},
            {"hooked_wgl_swap_layer_buffers", reinterpret_cast<void*>(&hooked_wgl_swap_layer_buffers)},
            {"hooked_glfw_swap_buffers", reinterpret_cast<void*>(&hooked_glfw_swap_buffers)},
            {"hooked_wgl_get_proc_address", reinterpret_cast<void*>(&hooked_wgl_get_proc_address)},
            {"hooked_gl_draw_arrays", reinterpret_cast<void*>(&hooked_gl_draw_arrays)},
            {"hooked_gl_draw_elements", reinterpret_cast<void*>(&hooked_gl_draw_elements)},
            {"hooked_gl_bind_framebuffer", reinterpret_cast<void*>(&hooked_gl_bind_framebuffer)},
            {"hooked_gl_blit_framebuffer", reinterpret_cast<void*>(&hooked_gl_blit_framebuffer)},
            {"hooked_show_cursor", reinterpret_cast<void*>(&hooked_show_cursor)},
            {"hooked_clip_cursor", reinterpret_cast<void*>(&hooked_clip_cursor)},
            {"hooked_set_cursor", reinterpret_cast<void*>(&hooked_set_cursor)},
            {"hooked_bit_blt", reinterpret_cast<void*>(&hooked_bit_blt)},
            {"hooked_stretch_blt", reinterpret_cast<void*>(&hooked_stretch_blt)},
            {"hooked_alpha_blend", reinterpret_cast<void*>(&hooked_alpha_blend)},
            {"hooked_gdi_alpha_blend", reinterpret_cast<void*>(&hooked_gdi_alpha_blend)},
            {"hooked_update_layered_window", reinterpret_cast<void*>(&hooked_update_layered_window)},
            {"hooked_update_layered_window_indirect", reinterpret_cast<void*>(&hooked_update_layered_window_indirect)},
            {"hooked_dcomp_create_device", reinterpret_cast<void*>(&hooked_dcomp_create_device)},
            {"hooked_dcomp_create_device2", reinterpret_cast<void*>(&hooked_dcomp_create_device2)},
            {"hooked_dcomp_create_device3", reinterpret_cast<void*>(&hooked_dcomp_create_device3)},
            {"hooked_dxgi_create_factory", reinterpret_cast<void*>(&hooked_dxgi_create_factory)},
            {"hooked_dxgi_create_factory1", reinterpret_cast<void*>(&hooked_dxgi_create_factory1)},
            {"hooked_dxgi_create_factory2", reinterpret_cast<void*>(&hooked_dxgi_create_factory2)},
            {"hooked_d3d11_create_device", reinterpret_cast<void*>(&hooked_d3d11_create_device)},
            {"hooked_d3d11_create_device_and_swap_chain", reinterpret_cast<void*>(&hooked_d3d11_create_device_and_swap_chain)},
        };
        for (const auto& d : kDetours) {
            const std::uint64_t tok = register_guarded_region(d.name, d.fn, 16);
            if (tok != 0) detour_guard_tokens.push_back(tok);
        }
    }
}

}  // namespace

void init_gl_overlay(bool enabled) {
    std::lock_guard<std::mutex> lock(overlay_mutex);
    overlay_enabled.store(enabled, std::memory_order_release);
    overlay_shutting_down.store(false, std::memory_order_release);
    if (enabled) {
        install_if_loaded_locked();
    }
}

void audit_gl_overlay() {
    std::lock_guard<std::mutex> lock(overlay_mutex);
    if (!overlay_enabled.load(std::memory_order_acquire) || overlay_shutting_down.load(std::memory_order_acquire)) {
        return;
    }
    install_if_loaded_locked();
    repair_patched_slots_locked();
}

int set_gl_overlay_state(int flags) {
    current_state_flags.store(static_cast<std::uint32_t>(flags), std::memory_order_release);
    if (!overlay_enabled.load(std::memory_order_acquire)) {
        return 0;
    }
    int hooked_count = 0;
    if (!hooks_installed.load(std::memory_order_acquire)) {
        if (GetModuleHandleA("glfw.dll") == nullptr && GetModuleHandleA("opengl32.dll") == nullptr) {
            return 0;
        }
        std::lock_guard<std::mutex> lock(overlay_mutex);
        install_if_loaded_locked();
        hooked_count = static_cast<int>(patched_slots.size());
        if (hooked_count > 0) {
            hooks_installed.store(true, std::memory_order_release);
        }
    } else {
        std::lock_guard<std::mutex> lock(overlay_mutex);
        if ((flags & 2) != 0) {
            repair_patched_slots_locked();
        }
        hooked_count = static_cast<int>(patched_slots.size());
    }
    return hooked_count;
}

void shutdown_gl_overlay() {
    std::lock_guard<std::mutex> lock(overlay_mutex);
    overlay_shutting_down.store(true, std::memory_order_release);
    current_state_flags.store(0U, std::memory_order_release);
    gl_render_gate_armed.store(false, std::memory_order_release);
    swap_stages_mask.store(0U, std::memory_order_release);
    for (const std::uint64_t tok : detour_guard_tokens) {
        unregister_guarded_region(tok);
    }
    detour_guard_tokens.clear();
    for (const auto& entry : patched_slots) {
        unregister_guarded_region(entry.guard_token);
        if (entry.slot != nullptr && *entry.slot == entry.hook) {
            ScopedSelfProtect self_protect;
            DWORD old_prot = 0;
            if (VirtualProtect(entry.slot, sizeof(void*), PAGE_READWRITE, &old_prot)) {
                *entry.slot = entry.original;
                VirtualProtect(entry.slot, sizeof(void*), old_prot, &old_prot);
            }
        }
    }
    patched_slots.clear();
    detour::remove_detour(&detour_show_cursor);
    inline_orig_show_cursor.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_clip_cursor);
    inline_orig_clip_cursor.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_set_cursor);
    inline_orig_set_cursor.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_gdi_swap_buffers);
    inline_orig_gdi_swap_buffers.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_wgl_swap_buffers);
    inline_orig_wgl_swap_buffers.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_wgl_swap_layer_buffers);
    inline_orig_wgl_swap_layer_buffers.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_bit_blt);
    inline_orig_bit_blt.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_stretch_blt);
    inline_orig_stretch_blt.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_alpha_blend);
    inline_orig_alpha_blend.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_gdi_alpha_blend);
    inline_orig_gdi_alpha_blend.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_update_layered_window);
    inline_orig_update_layered_window.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_update_layered_window_indirect);
    inline_orig_update_layered_window_indirect.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_dcomp_create_device);
    inline_orig_dcomp_create_device.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_dcomp_create_device2);
    inline_orig_dcomp_create_device2.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_dcomp_create_device3);
    inline_orig_dcomp_create_device3.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_dxgi_create_factory);
    inline_orig_dxgi_create_factory.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_dxgi_create_factory1);
    inline_orig_dxgi_create_factory1.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_dxgi_create_factory2);
    inline_orig_dxgi_create_factory2.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_d3d11_create_device);
    inline_orig_d3d11_create_device.store(nullptr, std::memory_order_release);
    detour::remove_detour(&detour_d3d11_create_device_and_swap_chain);
    inline_orig_d3d11_create_device_and_swap_chain.store(nullptr, std::memory_order_release);
}

GlOverlayMetrics snapshot_gl_metrics() {
    std::lock_guard<std::mutex> lock(overlay_mutex);
    const std::uint32_t hw_hooks =
            (detour_dcomp_create_device.patched ? 1U : 0U)
            + (detour_dcomp_create_device2.patched ? 1U : 0U)
            + (detour_dcomp_create_device3.patched ? 1U : 0U)
            + (detour_dxgi_create_factory.patched ? 1U : 0U)
            + (detour_dxgi_create_factory1.patched ? 1U : 0U)
            + (detour_dxgi_create_factory2.patched ? 1U : 0U)
            + (detour_d3d11_create_device.patched ? 1U : 0U)
            + (detour_d3d11_create_device_and_swap_chain.patched ? 1U : 0U);
    return {
        overlay_enabled.load(std::memory_order_acquire),
        !patched_slots.empty(),
        static_cast<std::uint32_t>(patched_slots.size()),
        iat_heals.load(std::memory_order_relaxed),
        current_state_flags.load(std::memory_order_acquire),
        swap_stages_mask.load(std::memory_order_acquire),
        frames_drawn.load(std::memory_order_relaxed),
        wndproc_restores.load(std::memory_order_relaxed),
        rogue_windows_hidden.load(std::memory_order_relaxed),
        hw_hooks,
        hw_overlays_blocked.load(std::memory_order_relaxed),
    };
}

void init_gl_render_gate(bool enabled) {
    gl_render_gate_enabled.store(enabled, std::memory_order_release);
    if (!enabled) {
        gl_render_gate_armed.store(false, std::memory_order_release);
    }
}

void set_gl_render_gate_armed(bool armed) {
    if (!gl_render_gate_enabled.load(std::memory_order_acquire)) {
        gl_render_gate_armed.store(false, std::memory_order_release);
        return;
    }
    gl_render_gate_armed.store(armed, std::memory_order_release);
}

bool is_gl_render_gate_armed() {
    return gl_render_gate_enabled.load(std::memory_order_acquire)
            && !overlay_shutting_down.load(std::memory_order_acquire)
            && gl_render_gate_armed.load(std::memory_order_acquire);
}

void push_gl_suppress_scope() {
    write_gl_suppress_depth(read_gl_suppress_depth() + 1);
}

void pop_gl_suppress_scope() {
    write_gl_suppress_depth(read_gl_suppress_depth() - 1);
}

bool is_gl_suppress_scope_active() {
    return gl_render_gate_enabled.load(std::memory_order_acquire)
            && !overlay_shutting_down.load(std::memory_order_acquire)
            && read_gl_suppress_depth() > 0;
}

void record_gl_draw_wrapped() {
    gl_draws_wrapped.fetch_add(1, std::memory_order_relaxed);
}

void record_gl_draw_suppressed() {
    gl_draws_suppressed.fetch_add(1, std::memory_order_relaxed);
}

std::uint64_t gl_render_gate_stats() {
    const std::uint64_t wrapped = gl_draws_wrapped.load(std::memory_order_relaxed) & 0xFFFFULL;
    const std::uint64_t suppressed = gl_draws_suppressed.load(std::memory_order_relaxed) & 0xFFFFFFFFFFFFULL;
    return (wrapped << 48) | suppressed;
}

std::uint32_t gl_swap_stages_mask() {
    return swap_stages_mask.load(std::memory_order_acquire);
}

namespace {

using GlfwGetWin32WindowFn = HWND(__cdecl*)(void*);

HWND resolve_main_hwnd_hint(void* hint_ptr) {
    if (hint_ptr != nullptr) {
        HWND as_hwnd = reinterpret_cast<HWND>(hint_ptr);
        if (IsWindow(as_hwnd)) {
            return as_hwnd;
        }
        static constexpr const char* kGlfwDlls[] = {"glfw.dll", "glfw3.dll"};
        for (const char* dll : kGlfwDlls) {
            HMODULE mod = GetModuleHandleA(dll);
            if (mod == nullptr) continue;
            auto fn = reinterpret_cast<GlfwGetWin32WindowFn>(GetProcAddress(mod, "glfwGetWin32Window"));
            if (fn != nullptr) {
                HWND resolved = fn(hint_ptr);
                if (resolved != nullptr && IsWindow(resolved)) {
                    return resolved;
                }
            }
        }
    }
    return tracked_hwnd;
}

bool is_system_helper_window_class(HWND hwnd) {
    wchar_t cls[128]{};
    const int n = GetClassNameW(hwnd, cls, 127);
    if (n <= 0) return true;
    return std::wcscmp(cls, L"IME") == 0
            || std::wcscmp(cls, L"MSCTFIME UI") == 0
            || std::wcscmp(cls, L"ConsoleWindowClass") == 0
            || std::wcscmp(cls, L"GDI+ Hook Window Class") == 0
            || std::wcscmp(cls, L"OleMainThreadWndClass") == 0
            || std::wcscmp(cls, L"tooltips_class32") == 0
            || std::wcscmp(cls, L"WorkerW") == 0
            || std::wcscmp(cls, L"Static") == 0
            || std::wcsncmp(cls, L"#32", 3) == 0;
}

struct RogueSweepContext {
    DWORD pid{0};
    HWND main_hwnd{nullptr};
    std::uint32_t hidden_count{0};
};

BOOL CALLBACK enum_rogue_windows_proc(HWND hwnd, LPARAM lparam) {
    auto* ctx = reinterpret_cast<RogueSweepContext*>(lparam);
    if (ctx == nullptr || hwnd == nullptr || hwnd == ctx->main_hwnd || !IsWindow(hwnd)) {
        return TRUE;
    }
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != ctx->pid) {
        return TRUE;
    }
    if (!IsWindowVisible(hwnd) || is_system_helper_window_class(hwnd)) {
        return TRUE;
    }
    RECT rc{};
    if (!GetWindowRect(hwnd, &rc) || (rc.right - rc.left) < 16 || (rc.bottom - rc.top) < 16) {
        return TRUE;
    }
    constexpr LONG_PTR kWsExNoRedirectionBitmap = 0x00200000L;
    const LONG_PTR ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    if ((ex_style & kWsExNoRedirectionBitmap) == 0) {
        if ((ex_style & WS_EX_LAYERED) == 0) {
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, ex_style | WS_EX_LAYERED);
        }
        SetLayeredWindowAttributes(hwnd, 0, 0, LWA_ALPHA);
    }
    SetWindowPos(hwnd, HWND_BOTTOM, -32000, -32000, 0, 0,
            SWP_NOACTIVATE | SWP_HIDEWINDOW | SWP_NOOWNERZORDER
            | SWP_ASYNCWINDOWPOS | SWP_NOSENDCHANGING);
    ShowWindowAsync(hwnd, SW_HIDE);
    ++ctx->hidden_count;
    return TRUE;
}

}  // namespace

std::uint64_t sweep_rogue_process_windows(void* main_hwnd_or_glfw) {
    if (overlay_shutting_down.load(std::memory_order_acquire)) {
        return 0;
    }
    HWND main_hwnd = resolve_main_hwnd_hint(main_hwnd_or_glfw);
    const std::uint32_t before_wp = wndproc_restores.load(std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lock(overlay_mutex);
        install_if_loaded_locked();
        if (main_hwnd != nullptr) {
            track_window_hwnd_locked(main_hwnd);
        }
        repair_patched_slots_locked();
        if (main_hwnd == nullptr) {
            main_hwnd = tracked_hwnd;
        }
    }
    const std::uint32_t wp_delta = wndproc_restores.load(std::memory_order_relaxed) - before_wp;
    std::uint32_t hidden = 0;
    if (main_hwnd != nullptr && IsWindow(main_hwnd)) {
        if (!IsWindowEnabled(main_hwnd)) {
            EnableWindow(main_hwnd, TRUE);
            iat_heals.fetch_add(1, std::memory_order_relaxed);
        }
        LockWindowUpdate(nullptr);
        RogueSweepContext ctx{GetCurrentProcessId(), main_hwnd, 0};
        EnumWindows(enum_rogue_windows_proc, reinterpret_cast<LPARAM>(&ctx));
        hidden = ctx.hidden_count;
        if (hidden > 0) {
            rogue_windows_hidden.fetch_add(hidden, std::memory_order_relaxed);
        }
    }
    return (static_cast<std::uint64_t>(wp_delta) << 32) | static_cast<std::uint64_t>(hidden);
}

std::uint32_t audit_render_prologues_now() {
    std::lock_guard<std::mutex> lock(overlay_mutex);
    if (!overlay_enabled.load(std::memory_order_acquire)
            || overlay_shutting_down.load(std::memory_order_acquire)) {
        return 0;
    }
    const std::uint32_t before = iat_heals.load(std::memory_order_relaxed);
    install_if_loaded_locked();
    repair_patched_slots_locked();
    return iat_heals.load(std::memory_order_relaxed) - before;
}

bool release_native_cursor_lock() {
    current_state_flags.fetch_and(~8U, std::memory_order_acq_rel);
    auto orig = reinterpret_cast<ClipCursorFn>(inline_orig_clip_cursor.load(std::memory_order_acquire));
    if (orig == nullptr) orig = real_clip_cursor.load(std::memory_order_acquire);
    if (orig != nullptr) {
        orig(nullptr);
    } else {
        ::ClipCursor(nullptr);
    }
    ::ReleaseCapture();
    return true;
}

}  // namespace noc::platform

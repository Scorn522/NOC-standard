#pragma once

#include <cstddef>
#include <cstdint>

namespace noc::platform::hde64 {

inline constexpr std::uint32_t F_MODRM         = 0x00000001U;
inline constexpr std::uint32_t F_SIB           = 0x00000002U;
inline constexpr std::uint32_t F_IMM8          = 0x00000004U;
inline constexpr std::uint32_t F_IMM16         = 0x00000008U;
inline constexpr std::uint32_t F_IMM32         = 0x00000010U;
inline constexpr std::uint32_t F_IMM64         = 0x00000020U;
inline constexpr std::uint32_t F_DISP8         = 0x00000040U;
inline constexpr std::uint32_t F_DISP16        = 0x00000080U;
inline constexpr std::uint32_t F_DISP32        = 0x00000100U;
inline constexpr std::uint32_t F_RELATIVE      = 0x00000200U;
inline constexpr std::uint32_t F_ERROR         = 0x00001000U;
inline constexpr std::uint32_t F_ERROR_OPCODE  = 0x00002000U;
inline constexpr std::uint32_t F_ERROR_LENGTH  = 0x00004000U;
inline constexpr std::uint32_t F_ERROR_LOCK    = 0x00008000U;
inline constexpr std::uint32_t F_ERROR_OPERAND = 0x00010000U;
inline constexpr std::uint32_t F_PREFIX_REPNZ  = 0x01000000U;
inline constexpr std::uint32_t F_PREFIX_REPX   = 0x02000000U;
inline constexpr std::uint32_t F_PREFIX_REP    = 0x03000000U;
inline constexpr std::uint32_t F_PREFIX_66     = 0x04000000U;
inline constexpr std::uint32_t F_PREFIX_67     = 0x08000000U;
inline constexpr std::uint32_t F_PREFIX_LOCK   = 0x10000000U;
inline constexpr std::uint32_t F_PREFIX_SEG    = 0x20000000U;
inline constexpr std::uint32_t F_PREFIX_REX    = 0x40000000U;
inline constexpr std::uint32_t F_PREFIX_ANY    = 0x7f000000U;

struct Hde64s {
    std::uint8_t len{0};
    std::uint8_t p_rep{0};
    std::uint8_t p_lock{0};
    std::uint8_t p_seg{0};
    std::uint8_t p_66{0};
    std::uint8_t p_67{0};
    std::uint8_t rex{0};
    std::uint8_t rex_w{0};
    std::uint8_t rex_r{0};
    std::uint8_t rex_x{0};
    std::uint8_t rex_b{0};
    std::uint8_t opcode{0};
    std::uint8_t opcode2{0};
    std::uint8_t modrm{0};
    std::uint8_t modrm_mod{0};
    std::uint8_t modrm_reg{0};
    std::uint8_t modrm_rm{0};
    std::uint8_t sib{0};
    std::uint8_t sib_scale{0};
    std::uint8_t sib_index{0};
    std::uint8_t sib_base{0};
    union {
        std::uint8_t imm8;
        std::uint16_t imm16;
        std::uint32_t imm32;
        std::uint64_t imm64;
    } imm{};
    union {
        std::uint8_t disp8;
        std::uint16_t disp16;
        std::uint32_t disp32;
    } disp{};
    std::uint32_t flags{0};
};

std::uint32_t disasm(const void* code, Hde64s* hs) noexcept;

std::size_t measure_prologue_span(const void* code, std::size_t min_bytes,
        std::size_t max_bytes, bool allow_terminal_jump) noexcept;

}  // namespace noc::platform::hde64

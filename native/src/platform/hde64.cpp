#include "noc/hde64.hpp"

#include <cstring>

namespace noc::platform::hde64 {
namespace {

inline constexpr std::uint8_t C_NONE    = 0x00U;
inline constexpr std::uint8_t C_MODRM   = 0x01U;
inline constexpr std::uint8_t C_IMM8    = 0x02U;
inline constexpr std::uint8_t C_IMM16   = 0x04U;
inline constexpr std::uint8_t C_IMM_P66 = 0x10U;
inline constexpr std::uint8_t C_REL8    = 0x20U;
inline constexpr std::uint8_t C_REL32   = 0x40U;
inline constexpr std::uint8_t C_GROUP   = 0x80U;
inline constexpr std::uint8_t C_ERROR   = 0xffU;

inline constexpr std::uint8_t PRE_ANY  = 0x00U;
inline constexpr std::uint8_t PRE_NONE = 0x01U;
inline constexpr std::uint8_t PRE_F2   = 0x02U;
inline constexpr std::uint8_t PRE_F3   = 0x04U;
inline constexpr std::uint8_t PRE_66   = 0x08U;
inline constexpr std::uint8_t PRE_67   = 0x10U;
inline constexpr std::uint8_t PRE_LOCK = 0x20U;
inline constexpr std::uint8_t PRE_SEG  = 0x40U;
inline constexpr std::uint8_t PRE_ALL  = 0xffU;

inline constexpr std::size_t DELTA_OPCODES      = 0x4aU;
inline constexpr std::size_t DELTA_FPU_REG      = 0xfdU;
inline constexpr std::size_t DELTA_FPU_MODRM    = 0x104U;
inline constexpr std::size_t DELTA_PREFIXES     = 0x13cU;
inline constexpr std::size_t DELTA_OP_LOCK_OK   = 0x1aeU;
inline constexpr std::size_t DELTA_OP2_LOCK_OK  = 0x1c6U;
inline constexpr std::size_t DELTA_OP_ONLY_MEM  = 0x1d8U;
inline constexpr std::size_t DELTA_OP2_ONLY_MEM = 0x1e7U;

inline constexpr std::uint8_t kHde64Table[] = {
    0xa5, 0xaa, 0xa5, 0xb8, 0xa5, 0xaa, 0xa5, 0xaa, 0xa5, 0xb8, 0xa5, 0xb8, 0xa5, 0xb8, 0xa5,
    0xb8, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xc0, 0xac, 0xc0, 0xcc, 0xc0, 0xa1, 0xa1,
    0xa1, 0xa1, 0xb1, 0xa5, 0xa5, 0xa6, 0xc0, 0xc0, 0xd7, 0xda, 0xe0, 0xc0, 0xe4, 0xc0, 0xea,
    0xea, 0xe0, 0xe0, 0x98, 0xc8, 0xee, 0xf1, 0xa5, 0xd3, 0xa5, 0xa5, 0xa1, 0xea, 0x9e, 0xc0,
    0xc0, 0xc2, 0xc0, 0xe6, 0x03, 0x7f, 0x11, 0x7f, 0x01, 0x7f, 0x01, 0x3f, 0x01, 0x01, 0xab,
    0x8b, 0x90, 0x64, 0x5b, 0x5b, 0x5b, 0x5b, 0x5b, 0x92, 0x5b, 0x5b, 0x76, 0x90, 0x92, 0x92,
    0x5b, 0x5b, 0x5b, 0x5b, 0x5b, 0x5b, 0x5b, 0x5b, 0x5b, 0x5b, 0x5b, 0x5b, 0x6a, 0x73, 0x90,
    0x5b, 0x52, 0x52, 0x52, 0x52, 0x5b, 0x5b, 0x5b, 0x5b, 0x77, 0x7c, 0x77, 0x85, 0x5b, 0x5b,
    0x70, 0x5b, 0x7a, 0xaf, 0x76, 0x76, 0x5b, 0x5b, 0x5b, 0x5b, 0x5b, 0x5b, 0x5b, 0x5b, 0x5b,
    0x5b, 0x5b, 0x86, 0x01, 0x03, 0x01, 0x04, 0x03, 0xd5, 0x03, 0xd5, 0x03, 0xcc, 0x01, 0xbc,
    0x03, 0xf0, 0x03, 0x03, 0x04, 0x00, 0x50, 0x50, 0x50, 0x50, 0xff, 0x20, 0x20, 0x20, 0x20,
    0x01, 0x01, 0x01, 0x01, 0xc4, 0x02, 0x10, 0xff, 0xff, 0xff, 0x01, 0x00, 0x03, 0x11, 0xff,
    0x03, 0xc4, 0xc6, 0xc8, 0x02, 0x10, 0x00, 0xff, 0xcc, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x01, 0x03, 0x01, 0xff, 0xff, 0xc0, 0xc2, 0x10, 0x11, 0x02, 0x03, 0x01, 0x01,
    0x01, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x10,
    0x10, 0x10, 0x10, 0x02, 0x10, 0x00, 0x00, 0xc6, 0xc8, 0x02, 0x02, 0x02, 0x02, 0x06, 0x00,
    0x04, 0x00, 0x02, 0xff, 0x00, 0xc0, 0xc2, 0x01, 0x01, 0x03, 0x03, 0x03, 0xca, 0x40, 0x00,
    0x0a, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x7f, 0x00, 0x33, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xff, 0xbf, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0xff, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
    0x00, 0x00, 0x00, 0xbf, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7f, 0x00, 0x00,
    0xff, 0x40, 0x40, 0x40, 0x40, 0x41, 0x49, 0x40, 0x40, 0x40, 0x40, 0x4c, 0x42, 0x40, 0x40,
    0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x4f, 0x44, 0x53, 0x40, 0x40, 0x40, 0x44, 0x57, 0x43,
    0x5c, 0x40, 0x60, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40,
    0x40, 0x40, 0x64, 0x66, 0x6e, 0x6b, 0x40, 0x40, 0x6a, 0x46, 0x40, 0x40, 0x44, 0x46, 0x40,
    0x40, 0x5b, 0x44, 0x40, 0x40, 0x00, 0x00, 0x00, 0x00, 0x06, 0x06, 0x06, 0x06, 0x01, 0x06,
    0x06, 0x02, 0x06, 0x06, 0x00, 0x06, 0x00, 0x0a, 0x0a, 0x00, 0x00, 0x00, 0x02, 0x07, 0x07,
    0x06, 0x02, 0x0d, 0x06, 0x06, 0x06, 0x0e, 0x05, 0x05, 0x02, 0x02, 0x00, 0x00, 0x04, 0x04,
    0x04, 0x04, 0x05, 0x06, 0x06, 0x06, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x08, 0x00, 0x10,
    0x00, 0x18, 0x00, 0x20, 0x00, 0x28, 0x00, 0x30, 0x00, 0x80, 0x01, 0x82, 0x01, 0x86, 0x00,
    0xf6, 0xcf, 0xfe, 0x3f, 0xab, 0x00, 0xb0, 0x00, 0xb1, 0x00, 0xb3, 0x00, 0xba, 0xf8, 0xbb,
    0x00, 0xc0, 0x00, 0xc1, 0x00, 0xc7, 0xbf, 0x62, 0xff, 0x00, 0x8d, 0xff, 0x00, 0xc4, 0xff,
    0x00, 0xc5, 0xff, 0x00, 0xff, 0xff, 0xeb, 0x01, 0xff, 0x0e, 0x12, 0x08, 0x00, 0x13, 0x09,
    0x00, 0x16, 0x08, 0x00, 0x17, 0x09, 0x00, 0x2b, 0x09, 0x00, 0xae, 0xff, 0x07, 0xb2, 0xff,
    0x00, 0xb4, 0xff, 0x00, 0xb5, 0xff, 0x00, 0xc3, 0x01, 0x00, 0xc7, 0xff, 0xbf, 0xe7, 0x08,
    0x00, 0xf0, 0x02, 0x00
};

inline std::uint16_t read_u16(const std::uint8_t* p) noexcept {
    std::uint16_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline std::uint32_t read_u32(const std::uint8_t* p) noexcept {
    std::uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline std::uint64_t read_u64(const std::uint8_t* p) noexcept {
    std::uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

}  // namespace

std::uint32_t disasm(const void* code, Hde64s* hs) noexcept {
    if (hs == nullptr) return 0U;
    std::memset(hs, 0, sizeof(*hs));
    if (code == nullptr) {
        hs->flags = F_ERROR | F_ERROR_LENGTH;
        return 0U;
    }

    const auto* start = static_cast<const std::uint8_t*>(code);
    const std::uint8_t* p = start;
    std::uint8_t c = 0;
    std::uint8_t cflags = 0;
    std::uint8_t opcode = 0;
    std::uint8_t pref = 0;
    std::size_t ht_idx = 0;
    std::uint8_t m_mod = 0;
    std::uint8_t m_reg = 0;
    std::uint8_t m_rm = 0;
    std::uint8_t disp_size = 0;
    int op64 = 0;

    for (std::uint32_t x = 16; x != 0U; --x) {
        c = *p++;
        switch (c) {
            case 0xf3:
                hs->p_rep = c;
                pref |= PRE_F3;
                break;
            case 0xf2:
                hs->p_rep = c;
                pref |= PRE_F2;
                break;
            case 0xf0:
                hs->p_lock = c;
                pref |= PRE_LOCK;
                break;
            case 0x26:
            case 0x2e:
            case 0x36:
            case 0x3e:
            case 0x64:
            case 0x65:
                hs->p_seg = c;
                pref |= PRE_SEG;
                break;
            case 0x66:
                hs->p_66 = c;
                pref |= PRE_66;
                break;
            case 0x67:
                hs->p_67 = c;
                pref |= PRE_67;
                break;
            default:
                --p;
                goto pref_done;
        }
    }

pref_done:
    hs->flags = static_cast<std::uint32_t>(pref) << 23U;
    if (pref == 0U) {
        pref |= PRE_NONE;
    }

    c = *p++;
    if ((c & 0xf0U) == 0x40U) {
        hs->flags |= F_PREFIX_REX;
        hs->rex = c;
        hs->rex_w = (c & 0x0fU) >> 3U;
        if (hs->rex_w != 0U && (*p & 0xf8U) == 0xb8U) {
            ++op64;
        }
        hs->rex_r = (c & 7U) >> 2U;
        hs->rex_x = (c & 3U) >> 1U;
        hs->rex_b = c & 1U;
        c = *p++;
        if ((c & 0xf0U) == 0x40U) {
            hs->opcode = c;
            hs->flags |= F_ERROR | F_ERROR_OPCODE;
            cflags = 0U;
            if ((c & 0xfdU) == 0x24U) {
                ++cflags;
            }
            goto finish_disasm;
        }
    }

    hs->opcode = c;
    if (c == 0x0fU) {
        c = *p++;
        hs->opcode2 = c;
        ht_idx = DELTA_OPCODES;
    } else if (c >= 0xa0U && c <= 0xa3U) {
        ++op64;
        if ((pref & PRE_67) != 0U) {
            pref |= PRE_66;
        } else {
            pref = static_cast<std::uint8_t>(pref & ~PRE_66);
        }
    }

    opcode = c;
    cflags = kHde64Table[ht_idx + kHde64Table[ht_idx + (opcode / 4U)] + (opcode % 4U)];
    if (cflags == C_ERROR) {
        hs->flags |= F_ERROR | F_ERROR_OPCODE;
        cflags = 0U;
        if ((opcode & 0xfdU) == 0x24U) {
            ++cflags;
        }
    }

    {
        std::uint8_t x = 0;
        if ((cflags & C_GROUP) != 0U) {
            const std::size_t t_idx = ht_idx + (cflags & 0x7fU);
            const std::uint16_t t = static_cast<std::uint16_t>(kHde64Table[t_idx])
                    | static_cast<std::uint16_t>(static_cast<std::uint16_t>(kHde64Table[t_idx + 1U]) << 8U);
            cflags = static_cast<std::uint8_t>(t & 0xffU);
            x = static_cast<std::uint8_t>((t >> 8U) & 0xffU);
        }

        if (hs->opcode2 != 0U) {
            const std::size_t pre_idx = DELTA_PREFIXES;
            if ((kHde64Table[pre_idx + kHde64Table[pre_idx + (opcode / 4U)] + (opcode % 4U)] & pref) != 0U) {
                hs->flags |= F_ERROR | F_ERROR_OPCODE;
            }
        }

        if ((cflags & C_MODRM) != 0U) {
            hs->flags |= F_MODRM;
            c = *p++;
            hs->modrm = c;
            m_mod = c >> 6U;
            m_rm = c & 7U;
            m_reg = (c & 0x3fU) >> 3U;
            hs->modrm_mod = m_mod;
            hs->modrm_rm = m_rm;
            hs->modrm_reg = m_reg;

            if (x != 0U && (((static_cast<std::uint32_t>(x) << m_reg) & 0x80U) != 0U)) {
                hs->flags |= F_ERROR | F_ERROR_OPCODE;
            }
            if (hs->opcode2 == 0U && opcode >= 0xd9U && opcode <= 0xdfU) {
                const std::size_t t = opcode - 0xd9U;
                std::uint32_t fpu_val = 0;
                if (m_mod == 3U) {
                    fpu_val = static_cast<std::uint32_t>(kHde64Table[DELTA_FPU_MODRM + t * 8U + m_reg]) << m_rm;
                } else {
                    fpu_val = static_cast<std::uint32_t>(kHde64Table[DELTA_FPU_REG + t]) << m_reg;
                }
                if ((fpu_val & 0x80U) != 0U) {
                    hs->flags |= F_ERROR | F_ERROR_OPCODE;
                }
            }
            if ((pref & PRE_LOCK) != 0U) {
                if (m_mod == 3U) {
                    hs->flags |= F_ERROR | F_ERROR_LOCK;
                } else {
                    std::size_t lock_idx = 0;
                    std::size_t lock_end = 0;
                    std::uint8_t op = opcode;
                    if (hs->opcode2 != 0U) {
                        lock_idx = DELTA_OP2_LOCK_OK;
                        lock_end = DELTA_OP_ONLY_MEM;
                    } else {
                        lock_idx = DELTA_OP_LOCK_OK;
                        lock_end = DELTA_OP2_LOCK_OK;
                        op = static_cast<std::uint8_t>(op & 0xfeU);
                    }
                    bool lock_ok = false;
                    while (lock_idx < lock_end) {
                        if (kHde64Table[lock_idx++] == op) {
                            if (((static_cast<std::uint32_t>(kHde64Table[lock_idx]) << m_reg) & 0x80U) == 0U) {
                                lock_ok = true;
                            }
                            break;
                        }
                        ++lock_idx;
                    }
                    if (!lock_ok) {
                        hs->flags |= F_ERROR | F_ERROR_LOCK;
                    }
                }
            }

            bool operand_error = false;
            if (hs->opcode2 != 0U) {
                if (opcode == 0x20U || opcode == 0x22U) {
                    if (m_reg > 4U || m_reg == 1U) {
                        operand_error = true;
                    }
                } else if (opcode == 0x21U || opcode == 0x23U) {
                    if (m_reg == 4U || m_reg == 5U) {
                        operand_error = true;
                    }
                }
            } else {
                if (opcode == 0x8cU) {
                    if (m_reg > 5U) {
                        operand_error = true;
                    }
                } else if (opcode == 0x8eU) {
                    if (m_reg == 1U || m_reg > 5U) {
                        operand_error = true;
                    }
                }
            }

            if (!operand_error) {
                if (m_mod == 3U) {
                    std::size_t mem_idx = 0;
                    std::size_t mem_end = 0;
                    if (hs->opcode2 != 0U) {
                        mem_idx = DELTA_OP2_ONLY_MEM;
                        mem_end = sizeof(kHde64Table);
                    } else {
                        mem_idx = DELTA_OP_ONLY_MEM;
                        mem_end = DELTA_OP2_ONLY_MEM;
                    }
                    while (mem_idx < mem_end) {
                        if (kHde64Table[mem_idx++] == opcode) {
                            if ((kHde64Table[mem_idx++] & pref) != 0U
                                    && ((static_cast<std::uint32_t>(kHde64Table[mem_idx]) << m_reg) & 0x80U) == 0U) {
                                operand_error = true;
                            }
                            break;
                        }
                        mem_idx += 2U;
                    }
                } else if (hs->opcode2 != 0U) {
                    switch (opcode) {
                        case 0x50U:
                        case 0xd7U:
                        case 0xf7U:
                            if ((pref & (PRE_NONE | PRE_66)) != 0U) {
                                operand_error = true;
                            }
                            break;
                        case 0xd6U:
                            if ((pref & (PRE_F2 | PRE_F3)) != 0U) {
                                operand_error = true;
                            }
                            break;
                        case 0xc5U:
                            operand_error = true;
                            break;
                        default:
                            break;
                    }
                }
            }

            if (operand_error) {
                hs->flags |= F_ERROR | F_ERROR_OPERAND;
            }
            if (m_reg <= 1U) {
                if (opcode == 0xf6U) {
                    cflags |= C_IMM8;
                } else if (opcode == 0xf7U) {
                    cflags |= C_IMM_P66;
                }
            }

            switch (m_mod) {
                case 0U:
                    if ((pref & PRE_67) != 0U) {
                        if (m_rm == 6U) {
                            disp_size = 2U;
                        }
                    } else {
                        if (m_rm == 5U) {
                            disp_size = 4U;
                        }
                    }
                    break;
                case 1U:
                    disp_size = 1U;
                    break;
                case 2U:
                    disp_size = 2U;
                    if ((pref & PRE_67) == 0U) {
                        disp_size = 4U;
                    }
                    break;
                default:
                    break;
            }

            if (m_mod != 3U && m_rm == 4U) {
                hs->flags |= F_SIB;
                c = *p++;
                hs->sib = c;
                hs->sib_scale = c >> 6U;
                hs->sib_index = (c & 0x3fU) >> 3U;
                hs->sib_base = c & 7U;
                if (hs->sib_base == 5U && (m_mod & 1U) == 0U) {
                    disp_size = 4U;
                }
            }

            switch (disp_size) {
                case 1U:
                    hs->flags |= F_DISP8;
                    hs->disp.disp8 = *p++;
                    break;
                case 2U:
                    hs->flags |= F_DISP16;
                    hs->disp.disp16 = read_u16(p);
                    p += 2;
                    break;
                case 4U:
                    hs->flags |= F_DISP32;
                    hs->disp.disp32 = read_u32(p);
                    p += 4;
                    break;
                default:
                    break;
            }
        } else if ((pref & PRE_LOCK) != 0U) {
            hs->flags |= F_ERROR | F_ERROR_LOCK;
        }
    }

finish_disasm:
    if ((cflags & C_IMM_P66) != 0U) {
        if ((cflags & C_REL32) != 0U) {
            if ((pref & PRE_66) != 0U) {
                hs->flags |= F_IMM16 | F_RELATIVE;
                hs->imm.imm16 = read_u16(p);
                p += 2;
                goto finalize_len;
            }
            hs->flags |= F_IMM32 | F_RELATIVE;
            hs->imm.imm32 = read_u32(p);
            p += 4;
            goto finalize_len;
        }
        if (op64 != 0) {
            hs->flags |= F_IMM64;
            hs->imm.imm64 = read_u64(p);
            p += 8;
        } else if ((pref & PRE_66) == 0U) {
            hs->flags |= F_IMM32;
            hs->imm.imm32 = read_u32(p);
            p += 4;
        } else {
            hs->flags |= F_IMM16;
            hs->imm.imm16 = read_u16(p);
            p += 2;
        }
    }
    if ((cflags & C_IMM16) != 0U) {
        hs->flags |= F_IMM16;
        hs->imm.imm16 = read_u16(p);
        p += 2;
    }
    if ((cflags & C_IMM8) != 0U) {
        hs->flags |= F_IMM8;
        hs->imm.imm8 = *p++;
    }
    if ((cflags & C_REL32) != 0U) {
        hs->flags |= F_IMM32 | F_RELATIVE;
        hs->imm.imm32 = read_u32(p);
        p += 4;
    } else if ((cflags & C_REL8) != 0U) {
        hs->flags |= F_IMM8 | F_RELATIVE;
        hs->imm.imm8 = *p++;
    }

finalize_len:
    std::ptrdiff_t raw_len = p - start;
    if (raw_len < 0) {
        raw_len = 0;
    }
    if (raw_len > 15) {
        hs->flags |= F_ERROR | F_ERROR_LENGTH;
        raw_len = 15;
    }
    hs->len = static_cast<std::uint8_t>(raw_len);
    return hs->len;
}

std::size_t measure_prologue_span(const void* code, std::size_t min_bytes,
        std::size_t max_bytes, bool allow_terminal_jump) noexcept {
    if (code == nullptr || min_bytes == 0 || max_bytes < min_bytes) {
        return 0;
    }
    const auto* cursor = static_cast<const std::uint8_t*>(code);
    std::size_t total = 0;
    while (total < min_bytes) {
        Hde64s hs{};
        const std::uint32_t ilen = disasm(cursor + total, &hs);
        if (ilen == 0U || (hs.flags & F_ERROR) != 0U) {
            return 0;
        }
        if (total + ilen > max_bytes) {
            return 0;
        }
        const bool is_two_byte = (hs.opcode == 0x0fU);
        const bool is_ret = !is_two_byte
                && (hs.opcode == 0xc3U || hs.opcode == 0xc2U || hs.opcode == 0xcbU || hs.opcode == 0xcaU);
        const bool is_int3 = !is_two_byte && hs.opcode == 0xccU;
        const bool is_ud2 = is_two_byte && hs.opcode2 == 0x0bU;
        if (is_ret || is_int3 || is_ud2) {
            return 0;
        }

        total += ilen;

        const bool is_jmp_rel = !is_two_byte && (hs.opcode == 0xe9U || hs.opcode == 0xebU);
        const bool is_jmp_ind = !is_two_byte && hs.opcode == 0xffU
                && (hs.modrm_reg == 4U || hs.modrm_reg == 5U);
        const bool is_jmp_far = !is_two_byte && hs.opcode == 0xeaU;
        if (is_jmp_rel || is_jmp_ind || is_jmp_far) {
            if (allow_terminal_jump && total >= min_bytes) {
                return total;
            }
            return 0;
        }
    }
    return total;
}

}  // namespace noc::platform::hde64

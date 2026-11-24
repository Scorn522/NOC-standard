#include "noc/class_scanner.hpp"
#include "noc/bridge_state.hpp"

#include <algorithm>
#include <cstring>
#include <string_view>

namespace noc::detail {
namespace {

bool read_u2(const unsigned char* data, jint length, jint& offset, uint16_t& out) {
    if (offset + 2 > length) return false;
    out = (static_cast<uint16_t>(data[offset]) << 8) | static_cast<uint16_t>(data[offset + 1]);
    offset += 2;
    return true;
}

bool read_u4(const unsigned char* data, jint length, jint& offset, uint32_t& out) {
    if (offset + 4 > length) return false;
    out = (static_cast<uint32_t>(data[offset]) << 24)
            | (static_cast<uint32_t>(data[offset + 1]) << 16)
            | (static_cast<uint32_t>(data[offset + 2]) << 8)
            | static_cast<uint32_t>(data[offset + 3]);
    offset += 4;
    return true;
}

bool is_guarded_entity_method(std::string_view method_name, std::string_view desc) {
    if (desc == "()V") {
        return method_name == "tick" || method_name == "m_8119_"
                || method_name == "baseTick" || method_name == "m_6075_"
                || method_name == "aiStep" || method_name == "m_8107_"
                || method_name == "unsetRemoved" || method_name == "m_146912_"
                || method_name == "onRemovedFromWorld";
    }
    if (desc == "()Z") {
        return method_name == "isRemoved" || method_name == "m_213877_"
                || method_name == "isAlive" || method_name == "m_6084_";
    }
    if (desc == "(Lnet/minecraft/world/entity/Entity$RemovalReason;)V") {
        return method_name == "setRemoved" || method_name == "m_142467_"
                || method_name == "remove" || method_name == "m_142687_";
    }
    if (desc == "(F)V") {
        return method_name == "setHealth" || method_name == "m_21153_";
    }
    return false;
}

struct ClassHeader {
    uint16_t cp_count = 0;
    uint16_t access_flags = 0;
    uint16_t this_class = 0;
    uint16_t super_class = 0;
    uint16_t ifaces = 0;
    jint after_ifaces_offset = 0;
    std::vector<std::string_view> utf8;
    std::vector<uint16_t> class_name_idx;
};

bool parse_class_header(const unsigned char* data, jint length, ClassHeader& out) {
    if (data == nullptr || length < 16) return false;
    if (data[0] != 0xca || data[1] != 0xfe || data[2] != 0xba || data[3] != 0xbe) return false;
    jint offset = 8;
    if (!read_u2(data, length, offset, out.cp_count) || out.cp_count == 0) return false;
    out.utf8.resize(out.cp_count);
    out.class_name_idx.assign(out.cp_count, 0);
    for (uint16_t i = 1; i < out.cp_count; ++i) {
        if (offset >= length) return false;
        const uint8_t tag = data[offset++];
        switch (tag) {
            case 1: {
                uint16_t len = 0;
                if (!read_u2(data, length, offset, len) || offset + len > length) return false;
                out.utf8[i] = std::string_view(reinterpret_cast<const char*>(data + offset), len);
                offset += len;
                break;
            }
            case 3: case 4: case 9: case 10: case 11: case 12: case 17: case 18:
                if (offset + 4 > length) return false;
                offset += 4;
                break;
            case 5: case 6:
                if (offset + 8 > length) return false;
                offset += 8;
                ++i;
                break;
            case 7:
                if (!read_u2(data, length, offset, out.class_name_idx[i])) return false;
                break;
            case 8: case 16: case 19: case 20:
                if (offset + 2 > length) return false;
                offset += 2;
                break;
            case 15:
                if (offset + 3 > length) return false;
                offset += 3;
                break;
            default:
                return false;
        }
    }
    if (!read_u2(data, length, offset, out.access_flags) || !read_u2(data, length, offset, out.this_class)
            || !read_u2(data, length, offset, out.super_class) || !read_u2(data, length, offset, out.ifaces)) {
        return false;
    }
    if (offset + static_cast<jint>(out.ifaces) * 2 > length) return false;
    out.after_ifaces_offset = offset + static_cast<jint>(out.ifaces) * 2;
    return true;
}

}  // namespace

bool in_rewrite_scope(const char* name) {
    return std::strcmp(name, client_name) == 0 || std::strcmp(name, integrity_name) == 0;
}

bool is_transform_target(const char* name) {
    return std::find(transform_targets.begin(), transform_targets.end(), name) != transform_targets.end();
}

bool should_skip_class(const char* name) {
    if (name == nullptr || *name == '\0') return true;
    return std::strncmp(name, "java/", 5) == 0 || std::strncmp(name, "javax/", 6) == 0
            || std::strncmp(name, "sun/", 4) == 0 || std::strncmp(name, "jdk/", 4) == 0
            || std::strncmp(name, "scorn/noc/", 10) == 0
            || std::strncmp(name, "org/objectweb/asm/", 18) == 0
            || std::strncmp(name, "org/spongepowered/", 18) == 0;
}

std::string extract_internal_class_name(jint length, const unsigned char* data) {
    ClassHeader header;
    if (!parse_class_header(data, length, header)) return {};
    if (header.this_class == 0 || header.this_class >= header.cp_count) return {};
    const uint16_t utf_idx = header.class_name_idx[header.this_class];
    if (utf_idx == 0 || utf_idx >= header.cp_count) return {};
    return std::string(header.utf8[utf_idx]);
}

bool inspect_entity_subclass(const char* name, jint length, const unsigned char* data) {
    if (should_skip_class(name) || data == nullptr || length < 16) return false;
    ClassHeader header;
    if (!parse_class_header(data, length, header)) return false;
    if ((header.access_flags & 0x0200) != 0) return false;
    jint offset = header.after_ifaces_offset;
    if (header.super_class == 0 || header.super_class >= header.cp_count) return false;
    const uint16_t super_utf_idx = header.class_name_idx[header.super_class];
    if (super_utf_idx == 0 || super_utf_idx >= header.cp_count) return false;
    const std::string super_name(header.utf8[super_utf_idx]);

    bool is_entity = false;
    {
        std::lock_guard<std::mutex> guard(entity_mutex);
        if (entity_subclasses.count(super_name) != 0 || entity_subclasses.count(name) != 0) {
            is_entity = true;
            std::vector<std::string> stack{std::string(name)};
            while (!stack.empty()) {
                std::string cur = std::move(stack.back());
                stack.pop_back();
                if (entity_subclasses.insert(cur).second) {
                    auto it = pending_entity_children.find(cur);
                    if (it != pending_entity_children.end()) {
                        for (auto& child : it->second) stack.push_back(std::move(child));
                        pending_entity_children.erase(it);
                    }
                }
            }
        } else if (super_name != "java/lang/Object") {
            auto& children = pending_entity_children[super_name];
            if (std::find(children.begin(), children.end(), name) == children.end()) {
                children.emplace_back(name);
            }
        }
    }
    bool has_mc = false, has_screen_cls = false, has_screen_field = false;
    for (const auto& entry : header.utf8) {
        if (entry == "net/minecraft/client/Minecraft") has_mc = true;
        else if (entry == "net/minecraft/client/gui/screens/Screen") has_screen_cls = true;
        else if (entry == "f_91080_" || entry == "screen") has_screen_field = true;
    }
    if (has_mc && has_screen_cls && has_screen_field && !is_transform_target(name)) {
        std::lock_guard<std::mutex> guard(entity_mutex);
        guarded_screen_classes.emplace(name);
        return true;
    }
    if (!is_entity || is_transform_target(name)) return false;

    auto skip_members = [&](uint16_t count, bool check_methods) -> bool {
        for (uint16_t m = 0; m < count; ++m) {
            uint16_t m_acc = 0, m_name = 0, m_desc = 0, attr_count = 0;
            if (!read_u2(data, length, offset, m_acc) || !read_u2(data, length, offset, m_name)
                    || !read_u2(data, length, offset, m_desc) || !read_u2(data, length, offset, attr_count)) {
                return false;
            }
            if (check_methods && (m_acc & 0x0500) == 0 && m_name < header.cp_count && m_desc < header.cp_count) {
                if (is_guarded_entity_method(header.utf8[m_name], header.utf8[m_desc])) {
                    std::lock_guard<std::mutex> guard(entity_mutex);
                    guarded_entity_subclasses.emplace(name);
                    return true;
                }
            }
            for (uint16_t a = 0; a < attr_count; ++a) {
                uint16_t a_name = 0;
                uint32_t a_len = 0;
                if (!read_u2(data, length, offset, a_name) || !read_u4(data, length, offset, a_len)) return false;
                if (a_len > static_cast<uint32_t>(length - offset)) return false;
                offset += static_cast<jint>(a_len);
            }
        }
        return false;
    };

    uint16_t fields_count = 0;
    if (!read_u2(data, length, offset, fields_count)) return false;
    if (skip_members(fields_count, false)) return false;
    uint16_t methods_count = 0;
    if (!read_u2(data, length, offset, methods_count)) return false;
    return skip_members(methods_count, true);
}

bool is_guarded_entity_class(const char* name) {
    std::lock_guard<std::mutex> guard(entity_mutex);
    return guarded_entity_subclasses.count(name) != 0;
}

bool is_guarded_screen_class(const char* name) {
    std::lock_guard<std::mutex> guard(entity_mutex);
    return guarded_screen_classes.count(name) != 0;
}

}  // namespace noc::detail

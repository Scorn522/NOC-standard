#include "hotspot_structs_internal.hpp"
#include "noc/direct_syscall.hpp"
#include "noc/win_guard.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <utility>
#include <vector>
#include <windows.h>

namespace noc::hotspot {

using noc::hotspot::internal::atomic_cpcache_heals;
using noc::hotspot::internal::atomic_vtable_heals;
using noc::hotspot::internal::inside_jvm;
using noc::hotspot::internal::is_readable_range;
using noc::hotspot::internal::is_writable_range;
using noc::hotspot::internal::is_zgc_active;
using noc::hotspot::internal::metrics;
using noc::hotspot::internal::read_param_size;
using noc::hotspot::internal::read_safe;
using noc::hotspot::internal::resolve_instance_klass_for_jclass;
using noc::hotspot::internal::resolve_instance_klass_from_method;
using noc::hotspot::internal::resolve_method_ptr;
using noc::hotspot::internal::state_mutex;

std::vector<jobject> retained_donor_classes;
std::vector<std::uintptr_t> consumed_donor_cps;

void retain_donor_class_locked(JNIEnv* jni, jclass cls) {
    if (jni == nullptr || cls == nullptr || retained_donor_classes.size() >= 128) return;
    for (jobject existing : retained_donor_classes) {
        if (existing != nullptr && jni->IsSameObject(existing, cls) == JNI_TRUE) {
            return;
        }
    }
    jobject global = jni->NewGlobalRef(cls);
    if (global != nullptr) {
        retained_donor_classes.push_back(global);
    }
    if (jni->ExceptionCheck()) jni->ExceptionClear();
}

int return_type_family(const char* sig) {
    if (sig == nullptr) return 0;
    const char* rp = std::strchr(sig, ')');
    if (rp == nullptr || rp[1] == '\0') return 0;
    switch (rp[1]) {
        case 'V': return 1;
        case 'J': return 2;
        case 'F': return 3;
        case 'D': return 4;
        case 'L':
        case '[': return 5;
        case 'Z':
        case 'B':
        case 'C':
        case 'S':
        case 'I': return 6;
        default: return 0;
    }
}

bool is_isolated_donor_class(JNIEnv* jni, jvmtiEnv* env, jclass donor_cls, std::uintptr_t donor_ik) {
    if (jni == nullptr || env == nullptr || donor_cls == nullptr || donor_ik < 0x10000) return false;
    if (metrics.klass_access_flags_offset >= 0) {
        const std::uintptr_t af_addr = donor_ik
                + static_cast<std::uintptr_t>(metrics.klass_access_flags_offset)
                + static_cast<std::uintptr_t>(metrics.af_flags_offset >= 0 ? metrics.af_flags_offset : 0);
        std::uint32_t kflags = 0;
        if (read_safe(af_addr, &kflags) && (kflags & 0x04000000u) != 0u) {
            return true;
        }
    }
    jmethodID* mids = nullptr;
    jint cnt = 0;
    if (env->GetClassMethods(donor_cls, &cnt, &mids) != JVMTI_ERROR_NONE || mids == nullptr) {
        return false;
    }
    int declared_non_ctor = 0;
    for (jint i = 0; i < cnt; ++i) {
        jclass decl = nullptr;
        if (env->GetMethodDeclaringClass(mids[i], &decl) != JVMTI_ERROR_NONE || decl == nullptr) continue;
        const bool same = jni->IsSameObject(decl, donor_cls) == JNI_TRUE;
        jni->DeleteLocalRef(decl);
        if (!same) continue;
        char* mname = nullptr;
        if (env->GetMethodName(mids[i], &mname, nullptr, nullptr) == JVMTI_ERROR_NONE && mname != nullptr) {
            if (std::strcmp(mname, "<init>") != 0 && std::strcmp(mname, "<clinit>") != 0) {
                ++declared_non_ctor;
            }
            env->Deallocate(reinterpret_cast<unsigned char*>(mname));
        }
    }
    env->Deallocate(reinterpret_cast<unsigned char*>(mids));
    if (jni->ExceptionCheck()) jni->ExceptionClear();
    return declared_non_ctor <= 1;
}

int cascade_vtable_slot_replace(std::uintptr_t root_ik, std::int32_t vtable_idx,
        std::uintptr_t target_m, std::uintptr_t stub_m, bool overwrite_overrides) {
    if (root_ik < 0x10000 || vtable_idx < 0 || stub_m < 0x10000
            || metrics.instance_klass_size == 0 || metrics.klass_vtable_len_offset < 0
            || metrics.klass_subklass_offset < 0 || metrics.klass_next_sibling_offset < 0) {
        return 0;
    }
    const std::uint16_t expected_params = read_param_size(stub_m);
    if (expected_params == 0xffff) {
        return 0;
    }
    std::uintptr_t first_sub = 0;
    if (!read_safe(root_ik + static_cast<std::uintptr_t>(metrics.klass_subklass_offset), &first_sub)
            || first_sub < 0x10000) {
        return 0;
    }
    std::vector<std::uintptr_t> queue;
    std::vector<std::uintptr_t> visited;
    queue.reserve(32);
    visited.reserve(32);
    queue.push_back(first_sub);

    int cascaded = 0;
    while (!queue.empty() && visited.size() < 256) {
        const std::uintptr_t sub_ik = queue.back();
        queue.pop_back();
        if (sub_ik < 0x10000 || !is_readable_range(sub_ik, metrics.instance_klass_size)) {
            continue;
        }
        bool seen = false;
        for (std::uintptr_t v : visited) {
            if (v == sub_ik) {
                seen = true;
                break;
            }
        }
        if (seen) continue;
        visited.push_back(sub_ik);

        std::uintptr_t sib = 0;
        if (read_safe(sub_ik + static_cast<std::uintptr_t>(metrics.klass_next_sibling_offset), &sib)
                && sib >= 0x10000) {
            queue.push_back(sib);
        }
        std::uintptr_t child = 0;
        if (read_safe(sub_ik + static_cast<std::uintptr_t>(metrics.klass_subklass_offset), &child)
                && child >= 0x10000) {
            queue.push_back(child);
        }

        std::int32_t sub_vtable_len = 0;
        if (!read_safe(sub_ik + static_cast<std::uintptr_t>(metrics.klass_vtable_len_offset), &sub_vtable_len)
                || sub_vtable_len <= vtable_idx || sub_vtable_len > 4096) {
            continue;
        }
        const std::uintptr_t slot_addr = sub_ik + static_cast<std::uintptr_t>(metrics.instance_klass_size)
                + static_cast<std::uintptr_t>(vtable_idx) * sizeof(void*);
        std::uintptr_t cur_m = 0;
        if (!read_safe(slot_addr, &cur_m) || cur_m < 0x10000 || cur_m == stub_m) {
            continue;
        }
        if (cur_m == target_m || (overwrite_overrides && read_param_size(cur_m) == expected_params)) {
            if (is_writable_range(slot_addr, sizeof(stub_m))) {
                InterlockedExchangePointer(
                        reinterpret_cast<PVOID volatile*>(slot_addr), reinterpret_cast<PVOID>(stub_m));
                ++cascaded;
            }
        }
    }
    return cascaded;
}

int redirect_target_methods(JNIEnv* jni, jvmtiEnv* env, jclass target_cls, jclass template_cls) {
    if (jni == nullptr || env == nullptr || target_cls == nullptr || template_cls == nullptr) return 0;
    if (metrics.instance_klass_size == 0 || metrics.klass_vtable_len_offset < 0
            || metrics.method_vtable_index_offset < 0 || metrics.method_code_offset < 0
            || metrics.method_i2i_offset < 0 || metrics.method_compiled_offset < 0
            || metrics.method_interpreted_offset < 0) {
        return 0;
    }

    struct Mapping {
        const char* official;
        const char* srg;
        const char* desc;
        const char* stub_name;
    };
    static constexpr Mapping kMappings[] = {
        {"tick", "m_8119_", "()V", "stubVoid"},
        {"baseTick", "m_6075_", "()V", "stubVoid"},
        {"aiStep", "m_8107_", "()V", "stubVoid"},
        {"serverAiStep", "m_8024_", "()V", "stubVoid"},
        {"onAddedToWorld", "onAddedToWorld", "()V", "stubVoid"},
        {"isAlive", "m_6084_", "()Z", "stubFalse"},
        {"isRemoved", "m_213877_", "()Z", "stubTrue"},
        {"isDeadOrDying", "m_21224_", "()Z", "stubTrue"},
        {"getHealth", "m_21223_", "()F", "stubZero"},
    };

    const std::uintptr_t ik = resolve_instance_klass_for_jclass(jni, env, target_cls);
    if (ik == 0) return 0;
    std::int32_t vtable_len = 0;
    if (!read_safe(ik + static_cast<std::uintptr_t>(metrics.klass_vtable_len_offset), &vtable_len)
            || vtable_len <= 0 || vtable_len > 4096) {
        return 0;
    }
    const std::uintptr_t vtable_base = ik + static_cast<std::uintptr_t>(metrics.instance_klass_size);
    if (!is_writable_range(vtable_base, static_cast<std::size_t>(vtable_len) * sizeof(void*))) {
        return 0;
    }

    int patched = 0;
    jmethodID* raw_methods = nullptr;
    jint method_count = 0;
    if (env->GetClassMethods(target_cls, &method_count, &raw_methods) != JVMTI_ERROR_NONE || raw_methods == nullptr) {
        return 0;
    }

    bool vtable_verified = false;
    std::lock_guard<std::mutex> lock(state_mutex);
    for (jint i = 0; i < method_count; ++i) {
        jmethodID mid = raw_methods[i];
        jclass decl = nullptr;
        if (env->GetMethodDeclaringClass(mid, &decl) != JVMTI_ERROR_NONE || decl == nullptr) continue;
        const bool declared_here = jni->IsSameObject(decl, target_cls) == JNI_TRUE;
        jni->DeleteLocalRef(decl);
        if (!declared_here) continue;

        char* mname = nullptr;
        char* mdesc = nullptr;
        if (env->GetMethodName(mid, &mname, &mdesc, nullptr) != JVMTI_ERROR_NONE || mname == nullptr || mdesc == nullptr) {
            if (mname) env->Deallocate(reinterpret_cast<unsigned char*>(mname));
            if (mdesc) env->Deallocate(reinterpret_cast<unsigned char*>(mdesc));
            continue;
        }
        const Mapping* matched = nullptr;
        for (const auto& entry : kMappings) {
            if (std::strcmp(mdesc, entry.desc) == 0
                    && (std::strcmp(mname, entry.official) == 0 || std::strcmp(mname, entry.srg) == 0)) {
                matched = &entry;
                break;
            }
        }
        env->Deallocate(reinterpret_cast<unsigned char*>(mname));
        env->Deallocate(reinterpret_cast<unsigned char*>(mdesc));
        if (matched == nullptr) continue;

        jmethodID stub_mid = jni->GetMethodID(template_cls, matched->stub_name, matched->desc);
        if (stub_mid == nullptr || jni->ExceptionCheck()) {
            if (jni->ExceptionCheck()) jni->ExceptionClear();
            continue;
        }

        const std::uintptr_t target_m = resolve_method_ptr(mid);
        const std::uintptr_t stub_m = resolve_method_ptr(stub_mid);
        if (target_m == 0 || stub_m == 0 || target_m == stub_m) continue;
        const std::uint16_t p_target = read_param_size(target_m);
        const std::uint16_t p_stub = read_param_size(stub_m);
        if (p_target == 0xffff || p_target != p_stub) continue;

        std::int32_t vtable_idx = -1;
        if (read_safe(target_m + static_cast<std::uintptr_t>(metrics.method_vtable_index_offset), &vtable_idx)
                && vtable_idx >= 0 && vtable_idx < vtable_len) {
            std::uintptr_t slot_val = 0;
            const std::uintptr_t slot_addr = vtable_base + static_cast<std::uintptr_t>(vtable_idx) * sizeof(void*);
            if (read_safe(slot_addr, &slot_val)) {
                if (slot_val == target_m || vtable_verified) {
                    vtable_verified = true;
                    std::memcpy(reinterpret_cast<void*>(slot_addr), &stub_m, sizeof(stub_m));
                    ++metrics.vtable_redirects;
                    ++patched;
                    const int cascaded = cascade_vtable_slot_replace(ik, vtable_idx, target_m, stub_m, true);
                    metrics.vtable_redirects += static_cast<std::uint32_t>(cascaded);
                    patched += cascaded;
                }
            }
        }
        // Also swap Method* interpreter/compiled entries + safely de-enter any compiled nmethod
        // so final/non-virtual methods and cached callers also route through stub_m cleanly.
        std::uintptr_t old_code = 0;
        if (metrics.method_code_offset >= 0 && is_writable_range(target_m + metrics.method_code_offset, sizeof(void*))) {
            old_code = reinterpret_cast<std::uintptr_t>(InterlockedExchangePointer(
                    reinterpret_cast<PVOID volatile*>(target_m + metrics.method_code_offset), nullptr));
        }
        if (old_code >= 0x10000 && metrics.nm_state_offset >= 0
                && is_writable_range(old_code + metrics.nm_state_offset, 1)) {
            volatile char* st = reinterpret_cast<volatile char*>(old_code + metrics.nm_state_offset);
            const char cur_st = *st;
            if (cur_st == 0 || cur_st == 1) {
                *st = 2;  // nmethod::not_entrant
            }
        }
        auto swap_entry = [&](std::int64_t off) {
            if (off < 0) return false;
            std::uintptr_t entry_val = 0;
            if (!read_safe(stub_m + static_cast<std::uintptr_t>(off), &entry_val) || entry_val < 0x10000) return false;
            const auto slot_ptr = target_m + static_cast<std::uintptr_t>(off);
            if (!is_writable_range(slot_ptr, sizeof(void*))) return false;
            InterlockedExchangePointer(reinterpret_cast<PVOID volatile*>(slot_ptr),
                    reinterpret_cast<PVOID>(entry_val));
            return true;
        };
        if (swap_entry(metrics.method_i2i_offset)
                | swap_entry(metrics.method_interpreted_offset)
                | swap_entry(metrics.method_compiled_offset)) {
            ++metrics.method_entry_redirects;
            ++patched;
        }
    }
    if (patched > 0) {
        retain_donor_class_locked(jni, template_cls);
    }
    env->Deallocate(reinterpret_cast<unsigned char*>(raw_methods));
    return patched;
}

namespace {

struct PinnedNMethod {
    jmethodID mid{nullptr};
    std::uintptr_t owner_ik{0};
    std::uintptr_t method_ptr{0};
    std::uintptr_t expected_const{0};
    std::uintptr_t expected_i2i{0};
    std::uintptr_t expected_from_interp{0};
    std::uintptr_t expected_code{0};
    std::uintptr_t expected_from_compiled{0};
    std::uintptr_t expected_vep{0};
    std::array<std::uint8_t, 32> expected_vep_bytes{};
    std::uint64_t expected_bc_hash{0};
    std::array<std::uint8_t, 16> expected_bc_head{};
    std::uint16_t expected_bc_size{0};
    std::size_t expected_bc_head_len{0};
    bool has_compiled{false};
    bool stale_after_retransform{false};
};

std::mutex pin_mutex;
std::atomic<int> pin_heal_paused{0};
std::vector<PinnedNMethod> pinned_nmethods;
std::vector<std::uintptr_t> guarded_interp_entries;
std::atomic<std::uint32_t> hidden_method_sweeps{0};
std::atomic<std::uint32_t> pinned_nmethod_heals{0};

std::uintptr_t read_method_const_ptr(std::uintptr_t method_ptr) {
    if (method_ptr < 0x10000 || metrics.method_const_offset < 0) return 0;
    std::uintptr_t cm = 0;
    return read_safe(method_ptr + static_cast<std::uintptr_t>(metrics.method_const_offset), &cm)
            && cm >= 0x10000 ? cm : 0;
}

std::uintptr_t read_const_holder_ptr(std::uintptr_t const_method_ptr) {
    if (const_method_ptr < 0x10000 || metrics.const_constants_offset < 0
            || metrics.cp_pool_holder_offset < 0) {
        return 0;
    }
    std::uintptr_t cp = 0;
    if (!read_safe(const_method_ptr + static_cast<std::uintptr_t>(metrics.const_constants_offset), &cp)
            || cp < 0x10000) {
        return 0;
    }
    std::uintptr_t holder = 0;
    return read_safe(cp + static_cast<std::uintptr_t>(metrics.cp_pool_holder_offset), &holder)
            && holder >= 0x10000 ? holder : 0;
}

bool inside_code_cache(std::uintptr_t addr) {
    if (addr < 0x10000) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0) return false;
    if (mbi.State != MEM_COMMIT) return false;
    return (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

std::mutex code_heap_mutex;
std::vector<std::pair<std::uintptr_t, std::uintptr_t>> code_heap_ranges;

bool is_hotspot_code_heap_addr(std::uintptr_t addr) {
    if (addr < 0x10000) return false;
    {
        std::lock_guard<std::mutex> lock(code_heap_mutex);
        for (const auto& r : code_heap_ranges) {
            if (addr >= r.first && addr < r.second) {
                return inside_code_cache(addr);
            }
        }
    }
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0) return false;
    if (mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE || mbi.AllocationBase == nullptr) return false;
    if ((mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) == 0) {
        return false;
    }
    const std::uintptr_t alloc_base = reinterpret_cast<std::uintptr_t>(mbi.AllocationBase);
    std::uintptr_t cursor = alloc_base;
    std::uintptr_t alloc_end = alloc_base;
    for (int step = 0; step < 64; ++step) {
        MEMORY_BASIC_INFORMATION cur{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(cursor), &cur, sizeof(cur)) == 0) break;
        if (cur.AllocationBase != mbi.AllocationBase || cur.RegionSize == 0) break;
        const std::uintptr_t next = reinterpret_cast<std::uintptr_t>(cur.BaseAddress) + cur.RegionSize;
        if (next <= alloc_end) break;
        alloc_end = next;
        cursor = next;
    }
    if (alloc_end <= alloc_base || (alloc_end - alloc_base) < 512ULL * 1024ULL) {
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(code_heap_mutex);
        bool duplicate = false;
        for (const auto& r : code_heap_ranges) {
            if (r.first == alloc_base && r.second == alloc_end) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate && code_heap_ranges.size() < 16) {
            code_heap_ranges.emplace_back(alloc_base, alloc_end);
        }
    }
    return true;
}

bool is_direct_trampoline_bytes(const std::uint8_t* b, std::size_t len) {
    if (b == nullptr || len == 0) return true;
    if (b[0] == 0xCC) return true;
    if (len >= 6 && b[0] == 0xFF && b[1] == 0x25) return true;
    if (len >= 12 && b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0) return true;
    if (len >= 13 && b[0] == 0x49 && b[1] == 0xBB && b[10] == 0x41 && b[11] == 0xFF && b[12] == 0xE3) return true;
    if (len >= 6 && b[0] == 0x68 && b[5] == 0xC3) return true;
    return false;
}

bool is_foreign_detour_prologue(std::uintptr_t addr, const std::uint8_t* b, std::size_t len) {
    if (b == nullptr || len == 0) return true;
    if (is_direct_trampoline_bytes(b, len)) return true;
    if (b[0] == 0xE9) {
        if (len < 5 || addr < 0x10000) return true;
        std::int32_t rel = 0;
        std::memcpy(&rel, b + 1, sizeof(rel));
        const std::uintptr_t target = static_cast<std::uintptr_t>(static_cast<std::intptr_t>(addr + 5) + rel);
        if (target < 0x10000 || (!is_hotspot_code_heap_addr(target) && !inside_jvm(target))) {
            return true;
        }
        std::uint8_t tb[16]{};
        if (!read_mem_safe(target, tb, sizeof(tb))) {
            return true;
        }
        if (is_direct_trampoline_bytes(tb, sizeof(tb))) {
            return true;
        }
        if (tb[0] == 0xE9) {
            std::int32_t rel2 = 0;
            std::memcpy(&rel2, tb + 1, sizeof(rel2));
            const std::uintptr_t target2 = static_cast<std::uintptr_t>(
                    static_cast<std::intptr_t>(target + 5) + rel2);
            if (target2 < 0x10000 || (!is_hotspot_code_heap_addr(target2) && !inside_jvm(target2))) {
                return true;
            }
        }
    }
    return false;
}

std::uintptr_t resolve_detour_target(std::uintptr_t addr) {
    if (addr < 0x10000 || !inside_code_cache(addr)) return 0;
    std::uint8_t b[16]{};
    if (!read_mem_safe(addr, b, sizeof(b))) return 0;
    if (b[0] == 0xE9) {
        std::int32_t rel = 0;
        std::memcpy(&rel, b + 1, sizeof(rel));
        return static_cast<std::uintptr_t>(static_cast<std::intptr_t>(addr + 5) + rel);
    }
    if (b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0) {
        std::uintptr_t target = 0;
        std::memcpy(&target, b + 2, sizeof(target));
        return target;
    }
    if (b[0] == 0x49 && b[1] == 0xBB && b[10] == 0x41 && b[11] == 0xFF && b[12] == 0xE3) {
        std::uintptr_t target = 0;
        std::memcpy(&target, b + 2, sizeof(target));
        return target;
    }
    if (b[0] == 0xFF && b[1] == 0x25) {
        std::int32_t rel = 0;
        std::memcpy(&rel, b + 2, sizeof(rel));
        const std::uintptr_t slot = static_cast<std::uintptr_t>(static_cast<std::intptr_t>(addr + 6) + rel);
        std::uintptr_t target = 0;
        if (slot >= 0x10000 && read_safe(slot, &target)) {
            return target;
        }
    }
    if (b[0] == 0x68 && b[5] == 0xC3) {
        std::uint32_t target32 = 0;
        std::memcpy(&target32, b + 1, sizeof(target32));
        return static_cast<std::uintptr_t>(target32);
    }
    return 0;
}

bool is_guarded_interp_entry(std::uintptr_t addr) {
    if (addr < 0x10000) return false;
    std::lock_guard<std::mutex> lock(pin_mutex);
    for (std::uintptr_t base : guarded_interp_entries) {
        if (addr >= base && addr < base + 32) {
            return true;
        }
    }
    return false;
}

void guard_interpreter_entry_once(std::uintptr_t addr) {
    if (addr < 0x10000 || !inside_code_cache(addr)) return;
    {
        std::lock_guard<std::mutex> lock(pin_mutex);
        if (guarded_interp_entries.size() >= 32) return;
        for (std::uintptr_t base : guarded_interp_entries) {
            if (base == addr) return;
        }
        std::uint8_t buf[32]{};
        if (!read_mem_safe(addr, buf, sizeof(buf)) || is_foreign_detour_prologue(addr, buf, sizeof(buf))) {
            return;
        }
        guarded_interp_entries.push_back(addr);
    }
    platform::register_guarded_region("interp_entry", reinterpret_cast<void*>(addr), 32);
}

bool hash_const_method_bytecode(std::uintptr_t cm, std::uint64_t* out_hash,
        std::uint16_t* out_size, std::uint8_t* out_head, std::size_t* out_head_len) {
    if (cm < 0x10000 || metrics.const_code_size_offset < 0 || metrics.const_size_offset < 0
            || metrics.const_method_size == 0) {
        return false;
    }
    std::uint16_t code_size = 0;
    std::uint16_t cm_words = 0;
    if (!read_safe(cm + static_cast<std::uintptr_t>(metrics.const_code_size_offset), &code_size)
            || !read_safe(cm + static_cast<std::uintptr_t>(metrics.const_size_offset), &cm_words)
            || code_size == 0 || code_size > 65535
            || metrics.const_method_size + code_size > static_cast<std::size_t>(cm_words) * 8ULL) {
        return false;
    }
    const std::uintptr_t bc_addr = cm + metrics.const_method_size;
    std::uint64_t h = 0xcbf29ce484222325ULL;
    std::uint8_t chunk[256]{};
    std::size_t remaining = code_size;
    std::size_t off = 0;
    std::size_t head_copied = 0;
    while (remaining > 0) {
        const std::size_t take = std::min<std::size_t>(remaining, sizeof(chunk));
        if (!read_mem_safe(bc_addr + off, chunk, take)) {
            return false;
        }
        if (out_head != nullptr && head_copied < 16) {
            const std::size_t htake = std::min<std::size_t>(16 - head_copied, take);
            std::memcpy(out_head + head_copied, chunk, htake);
            head_copied += htake;
        }
        for (std::size_t i = 0; i < take; ++i) {
            h ^= static_cast<std::uint64_t>(chunk[i]);
            h *= 0x100000001b3ULL;
        }
        off += take;
        remaining -= take;
    }
    if (out_hash != nullptr) *out_hash = h;
    if (out_size != nullptr) *out_size = code_size;
    if (out_head_len != nullptr) *out_head_len = head_copied;
    return true;
}

bool patch_foreign_trampoline_to_stub(std::uintptr_t addr, std::uintptr_t stub) {
    if (addr < 0x10000 || stub < 0x10000 || addr == stub || inside_jvm(addr) || is_guarded_interp_entry(addr)) {
        return false;
    }
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0) return false;
    if (mbi.State != MEM_COMMIT) return false;
    if ((mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) == 0) {
        return false;
    }
    unsigned char jmp_code[12]{};
    jmp_code[0] = 0x48;
    jmp_code[1] = 0xB8;
    std::memcpy(jmp_code + 2, &stub, sizeof(stub));
    jmp_code[10] = 0xFF;
    jmp_code[11] = 0xE0;

    PVOID base = reinterpret_cast<PVOID>(addr);
    SIZE_T region = sizeof(jmp_code);
    ULONG old_prot = 0;
    if (direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &base, &region,
                PAGE_EXECUTE_READWRITE, &old_prot) == 0) {
        std::memcpy(reinterpret_cast<void*>(addr), jmp_code, sizeof(jmp_code));
        ULONG dummy = 0;
        base = reinterpret_cast<PVOID>(addr);
        region = sizeof(jmp_code);
        direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &base, &region, old_prot, &dummy);
        FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(addr), sizeof(jmp_code));
        return true;
    }
    DWORD win_old = 0;
    if (!VirtualProtect(reinterpret_cast<LPVOID>(addr), sizeof(jmp_code), PAGE_EXECUTE_READWRITE, &win_old)) {
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(addr), jmp_code, sizeof(jmp_code));
    DWORD dummy = 0;
    VirtualProtect(reinterpret_cast<LPVOID>(addr), sizeof(jmp_code), win_old, &dummy);
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(addr), sizeof(jmp_code));
    return true;
}

std::uintptr_t pick_leaf_stub_for_sig(const char* sig, bool return_true_for_bool = false) {
    char ret = 'V';
    if (sig != nullptr) {
        const char* rp = std::strchr(sig, ')');
        if (rp != nullptr && rp[1] != '\0') ret = rp[1];
    }
    switch (ret) {
        case 'V':
            return direct_syscall::acquire_leaf_void_stub();
        case 'F':
        case 'D':
            return direct_syscall::acquire_leaf_float_zero_stub();
        case 'Z':
            return return_true_for_bool ? direct_syscall::acquire_leaf_int_stub(1)
                                        : direct_syscall::acquire_leaf_int_stub(0);
        default:
            return direct_syscall::acquire_leaf_int_stub(0);
    }
}

bool patch_vep_to_stub(std::uintptr_t vep, std::uintptr_t stub) {
    if (vep < 0x10000 || stub < 0x10000 || !inside_code_cache(vep)) return false;
    unsigned char jmp_code[12]{};
    jmp_code[0] = 0x48;
    jmp_code[1] = 0xB8;  // mov rax, imm64
    std::memcpy(jmp_code + 2, &stub, sizeof(stub));
    jmp_code[10] = 0xFF;
    jmp_code[11] = 0xE0;  // jmp rax

    PVOID base = reinterpret_cast<PVOID>(vep);
    SIZE_T region = sizeof(jmp_code);
    ULONG old_prot = 0;
    if (direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &base, &region,
                PAGE_EXECUTE_READWRITE, &old_prot) != 0) {
        DWORD win_old = 0;
        if (!VirtualProtect(reinterpret_cast<LPVOID>(vep), sizeof(jmp_code), PAGE_EXECUTE_READWRITE, &win_old)) {
            return false;
        }
        std::memcpy(reinterpret_cast<void*>(vep), jmp_code, sizeof(jmp_code));
        DWORD dummy = 0;
        VirtualProtect(reinterpret_cast<LPVOID>(vep), sizeof(jmp_code), win_old, &dummy);
    } else {
        std::memcpy(reinterpret_cast<void*>(vep), jmp_code, sizeof(jmp_code));
        ULONG dummy = 0;
        base = reinterpret_cast<PVOID>(vep);
        region = sizeof(jmp_code);
        direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &base, &region, old_prot, &dummy);
    }
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(vep), sizeof(jmp_code));
    return true;
}

bool write_exec_bytes(std::uintptr_t addr, const std::uint8_t* data, std::size_t len) {
    if (addr < 0x10000 || data == nullptr || len == 0 || !inside_code_cache(addr)) return false;
    PVOID base = reinterpret_cast<PVOID>(addr);
    SIZE_T region = len;
    ULONG old_prot = 0;
    if (direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &base, &region,
                PAGE_EXECUTE_READWRITE, &old_prot) == 0) {
        std::memcpy(reinterpret_cast<void*>(addr), data, len);
        ULONG dummy = 0;
        base = reinterpret_cast<PVOID>(addr);
        region = len;
        direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &base, &region, old_prot, &dummy);
        FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(addr), len);
        return true;
    }
    DWORD win_old = 0;
    if (!VirtualProtect(reinterpret_cast<LPVOID>(addr), len, PAGE_EXECUTE_READWRITE, &win_old)) {
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(addr), data, len);
    DWORD dummy = 0;
    VirtualProtect(reinterpret_cast<LPVOID>(addr), len, win_old, &dummy);
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(addr), len);
    return true;
}

void mark_nmethod_not_entrant_and_patch(std::uintptr_t code, std::uintptr_t orig_from_compiled,
        std::uintptr_t fallback_stub) {
    if (code < 0x10000) return;
    if (metrics.nm_state_offset >= 0 && is_writable_range(code + static_cast<std::uintptr_t>(metrics.nm_state_offset), 1)) {
        volatile char* st = reinterpret_cast<volatile char*>(code + static_cast<std::uintptr_t>(metrics.nm_state_offset));
        const char cur = *st;
        if (cur == 0 || cur == 1) {
            *st = 2;  // nmethod::not_entrant
        }
    }
    if (fallback_stub < 0x10000) return;
    std::uintptr_t vep = 0;
    if (metrics.cm_verified_entry_offset >= 0) {
        read_safe(code + static_cast<std::uintptr_t>(metrics.cm_verified_entry_offset), &vep);
    }
    if (vep < 0x10000 && orig_from_compiled >= code && orig_from_compiled < code + 0x10000
            && inside_code_cache(orig_from_compiled)) {
        vep = orig_from_compiled;
    }
    if (vep >= 0x10000) {
        patch_vep_to_stub(vep, fallback_stub);
    }
}

bool swap_method_entries_safe(std::uintptr_t target_m, std::uintptr_t stub_m, const char* sig) {
    if (target_m == 0 || stub_m == 0 || target_m == stub_m) return false;
    if (!is_readable_range(target_m, 88) || !is_readable_range(stub_m, 88)) return false;
    const std::uint16_t p_target = read_param_size(target_m);
    const std::uint16_t p_stub = read_param_size(stub_m);
    if (p_target == 0xffff || p_target != p_stub) return false;

    std::uintptr_t orig_from_compiled = 0;
    if (metrics.method_compiled_offset >= 0) {
        read_safe(target_m + static_cast<std::uintptr_t>(metrics.method_compiled_offset), &orig_from_compiled);
    }
    std::uintptr_t old_code = 0;
    if (metrics.method_code_offset >= 0
            && is_writable_range(target_m + static_cast<std::uintptr_t>(metrics.method_code_offset), sizeof(void*))) {
        old_code = reinterpret_cast<std::uintptr_t>(InterlockedExchangePointer(
                reinterpret_cast<PVOID volatile*>(target_m + static_cast<std::uintptr_t>(metrics.method_code_offset)),
                nullptr));
    }

    bool swapped = false;
    auto copy_entry = [&](std::int64_t off) {
        if (off < 0) return false;
        std::uintptr_t val = 0;
        if (!read_safe(stub_m + static_cast<std::uintptr_t>(off), &val) || val < 0x10000) return false;
        const auto dst = target_m + static_cast<std::uintptr_t>(off);
        if (!is_writable_range(dst, sizeof(val))) return false;
        InterlockedExchangePointer(reinterpret_cast<PVOID volatile*>(dst), reinterpret_cast<PVOID>(val));
        return true;
    };
    swapped |= copy_entry(metrics.method_i2i_offset);
    swapped |= copy_entry(metrics.method_interpreted_offset);
    swapped |= copy_entry(metrics.method_compiled_offset);

    if (old_code >= 0x10000) {
        mark_nmethod_not_entrant_and_patch(old_code, orig_from_compiled, pick_leaf_stub_for_sig(sig));
        swapped = true;
    }
    int vtable_patched = 0;
    if (metrics.method_vtable_index_offset >= 0 && metrics.klass_vtable_len_offset >= 0
            && metrics.instance_klass_size > 0) {
        std::int32_t vtable_idx = -1;
        if (read_safe(target_m + static_cast<std::uintptr_t>(metrics.method_vtable_index_offset), &vtable_idx)
                && vtable_idx >= 0) {
            std::uintptr_t owner_ik = read_const_holder_ptr(read_method_const_ptr(target_m));
            if (owner_ik == 0) {
                owner_ik = resolve_instance_klass_from_method(target_m);
            }
            if (owner_ik >= 0x10000) {
                std::int32_t vlen = 0;
                if (read_safe(owner_ik + static_cast<std::uintptr_t>(metrics.klass_vtable_len_offset), &vlen)
                        && vtable_idx < vlen && vlen <= 4096) {
                    const std::uintptr_t slot_addr = owner_ik
                            + static_cast<std::uintptr_t>(metrics.instance_klass_size)
                            + static_cast<std::uintptr_t>(vtable_idx) * sizeof(void*);
                    std::uintptr_t cur_slot = 0;
                    if (read_safe(slot_addr, &cur_slot) && cur_slot == target_m
                            && is_writable_range(slot_addr, sizeof(stub_m))) {
                        InterlockedExchangePointer(
                                reinterpret_cast<PVOID volatile*>(slot_addr), reinterpret_cast<PVOID>(stub_m));
                        ++vtable_patched;
                        vtable_patched += cascade_vtable_slot_replace(owner_ik, vtable_idx, target_m, stub_m, true);
                        swapped = true;
                    }
                }
            }
        }
    }
    if (swapped || vtable_patched > 0) {
        std::lock_guard<std::mutex> lock(state_mutex);
        if (swapped) {
            ++metrics.method_entry_redirects;
        }
        metrics.vtable_redirects += static_cast<std::uint32_t>(vtable_patched);
    }
    return swapped;
}

bool neutralize_method_ptr(std::uintptr_t m, const char* sig, bool return_true_for_bool = false) {
    if (m == 0 || !is_readable_range(m, 88)) return false;
    bool touched = false;

    // 1. Safely detach any active nmethod and transition its _state -> not_entrant before touching entries,
    //    and follow/neutralize any external inline-detour trampoline installed on method entry points.
    const std::uintptr_t stub = pick_leaf_stub_for_sig(sig, return_true_for_bool);
    auto sweep_trampoline_hops = [&](std::uintptr_t start_addr) {
        std::uintptr_t cur = start_addr;
        for (int hop = 0; hop < 2 && cur >= 0x10000; ++hop) {
            const std::uintptr_t next = resolve_detour_target(cur);
            if (next < 0x10000 || next == stub || inside_jvm(next) || is_guarded_interp_entry(next)) {
                break;
            }
            if (patch_foreign_trampoline_to_stub(next, stub)) {
                touched = true;
            }
            cur = next;
        }
    };
    if (stub != 0 && metrics.method_i2i_offset >= 0) {
        std::uintptr_t i2i_entry = 0;
        if (read_safe(m + static_cast<std::uintptr_t>(metrics.method_i2i_offset), &i2i_entry)) {
            sweep_trampoline_hops(i2i_entry);
        }
    }
    if (stub != 0 && metrics.method_interpreted_offset >= 0) {
        std::uintptr_t interp_entry = 0;
        if (read_safe(m + static_cast<std::uintptr_t>(metrics.method_interpreted_offset), &interp_entry)) {
            sweep_trampoline_hops(interp_entry);
        }
    }
    if (metrics.method_compiled_offset >= 0) {
        const std::uintptr_t comp_slot = m + static_cast<std::uintptr_t>(metrics.method_compiled_offset);
        std::uintptr_t orig_from_compiled = 0;
        read_safe(comp_slot, &orig_from_compiled);
        if (stub != 0) {
            sweep_trampoline_hops(orig_from_compiled);
        }
        std::uintptr_t old_code = 0;
        if (metrics.method_code_offset >= 0
                && is_writable_range(m + static_cast<std::uintptr_t>(metrics.method_code_offset), sizeof(void*))) {
            old_code = reinterpret_cast<std::uintptr_t>(InterlockedExchangePointer(
                    reinterpret_cast<PVOID volatile*>(m + static_cast<std::uintptr_t>(metrics.method_code_offset)),
                    nullptr));
        }
        if (old_code >= 0x10000) {
            if (stub != 0 && metrics.cm_verified_entry_offset >= 0) {
                std::uintptr_t vep_addr = 0;
                if (read_safe(old_code + static_cast<std::uintptr_t>(metrics.cm_verified_entry_offset), &vep_addr)) {
                    sweep_trampoline_hops(vep_addr);
                }
            }
            mark_nmethod_not_entrant_and_patch(old_code, orig_from_compiled, stub);
            touched = true;
        }
        if (stub != 0 && is_writable_range(comp_slot, sizeof(stub))) {
            InterlockedExchangePointer(reinterpret_cast<PVOID volatile*>(comp_slot),
                    reinterpret_cast<PVOID>(stub));
            touched = true;
        }
    }

    // 2. Patch ConstMethod bytecode return at entry cleanly (only for non-stub native fallback).
    if (metrics.method_const_offset >= 0 && metrics.const_code_size_offset >= 0
            && metrics.const_size_offset >= 0 && metrics.const_method_size > 0) {
        std::uintptr_t cm = 0;
        if (read_safe(m + static_cast<std::uintptr_t>(metrics.method_const_offset), &cm) && cm >= 0x10000) {
            std::uint16_t code_size = 0;
            std::uint16_t cm_words = 0;
            if (read_safe(cm + static_cast<std::uintptr_t>(metrics.const_code_size_offset), &code_size)
                    && read_safe(cm + static_cast<std::uintptr_t>(metrics.const_size_offset), &cm_words)
                    && code_size > 0 && code_size <= 65535
                    && metrics.const_method_size + code_size <= static_cast<std::size_t>(cm_words) * 8ULL) {
                const std::uintptr_t bc_addr = cm + metrics.const_method_size;
                char ret = 'V';
                if (sig != nullptr) {
                    const char* rp = std::strchr(sig, ')');
                    if (rp != nullptr && rp[1] != '\0') ret = rp[1];
                }
                std::uint8_t bc_patch[2]{};
                std::size_t bc_len = 0;
                if (ret == 'V') {
                    bc_patch[0] = 0xB1;  // return
                    bc_len = 1;
                } else if (code_size >= 2) {
                    if (ret == 'J') {
                        bc_patch[0] = 0x09; bc_patch[1] = 0xAD;  // lconst_0; lreturn
                    } else if (ret == 'F') {
                        bc_patch[0] = 0x0B; bc_patch[1] = 0xAE;  // fconst_0; freturn
                    } else if (ret == 'D') {
                        bc_patch[0] = 0x0E; bc_patch[1] = 0xAF;  // dconst_0; dreturn
                    } else if (ret == 'L' || ret == '[') {
                        bc_patch[0] = 0x01; bc_patch[1] = 0xB0;  // aconst_null; areturn
                    } else if (ret == 'Z' && return_true_for_bool) {
                        bc_patch[0] = 0x04; bc_patch[1] = 0xAC;  // iconst_1; ireturn
                    } else {
                        bc_patch[0] = 0x03; bc_patch[1] = 0xAC;  // iconst_0; ireturn
                    }
                    bc_len = 2;
                }
                if (bc_len > 0) {
                    if (is_writable_range(bc_addr, bc_len)) {
                        std::memcpy(reinterpret_cast<void*>(bc_addr), bc_patch, bc_len);
                        touched = true;
                    } else if (is_readable_range(bc_addr, bc_len)) {
                        PVOID prot_base = reinterpret_cast<PVOID>(bc_addr);
                        SIZE_T prot_sz = bc_len;
                        ULONG old_prot = 0;
                        if (direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(),
                                &prot_base, &prot_sz, PAGE_READWRITE, &old_prot) >= 0) {
                            std::memcpy(reinterpret_cast<void*>(bc_addr), bc_patch, bc_len);
                            PVOID restore_base = prot_base;
                            SIZE_T restore_sz = prot_sz;
                            ULONG dummy_prot = 0;
                            direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(),
                                    &restore_base, &restore_sz, old_prot, &dummy_prot);
                            touched = true;
                        }
                    }
                }
            }
        }
    }
    return touched;
}

}  // namespace

int direct_neutralize_klass_methods(JNIEnv* jni, jvmtiEnv* env, jclass target_cls, jboolean include_ctor) {
    if (jni == nullptr || env == nullptr || target_cls == nullptr) return 0;
    const std::uintptr_t ik = resolve_instance_klass_for_jclass(jni, env, target_cls);
    if (ik == 0) return 0;

    struct MethodMeta {
        std::uintptr_t m_ptr;
        std::string sig;
        bool skip;
    };
    std::vector<MethodMeta> metas;

    jmethodID* raw_methods = nullptr;
    jint count = 0;
    if (env->GetClassMethods(target_cls, &count, &raw_methods) == JVMTI_ERROR_NONE && raw_methods != nullptr) {
        for (jint i = 0; i < count; ++i) {
            const std::uintptr_t m = resolve_method_ptr(raw_methods[i]);
            if (m == 0) continue;
            char* mname = nullptr;
            char* msig = nullptr;
            jint mods = 0;
            env->GetMethodModifiers(raw_methods[i], &mods);
            std::string sig_str = "()V";
            bool skip = (mods & 0x0500) != 0;  // ACC_NATIVE | ACC_ABSTRACT
            if (env->GetMethodName(raw_methods[i], &mname, &msig, nullptr) == JVMTI_ERROR_NONE) {
                if (mname != nullptr) {
                    const bool is_preserved = (!include_ctor
                                && (std::strcmp(mname, "<init>") == 0 || std::strcmp(mname, "<clinit>") == 0))
                            || std::strcmp(mname, "equals") == 0 || std::strcmp(mname, "hashCode") == 0
                            || std::strcmp(mname, "toString") == 0 || std::strcmp(mname, "clone") == 0
                            || std::strcmp(mname, "finalize") == 0
                            || std::strcmp(mname, "getId") == 0 || std::strcmp(mname, "m_19879_") == 0
                            || std::strcmp(mname, "getUUID") == 0 || std::strcmp(mname, "m_20148_") == 0
                            || std::strcmp(mname, "getStringUUID") == 0 || std::strcmp(mname, "m_20149_") == 0
                            || std::strcmp(mname, "level") == 0 || std::strcmp(mname, "m_9236_") == 0
                            || std::strcmp(mname, "getLevel") == 0
                            || std::strcmp(mname, "getType") == 0 || std::strcmp(mname, "m_6095_") == 0
                            || std::strcmp(mname, "getRemovalReason") == 0 || std::strcmp(mname, "m_146911_") == 0
                            || std::strcmp(mname, "position") == 0 || std::strcmp(mname, "m_20182_") == 0
                            || std::strcmp(mname, "blockPosition") == 0 || std::strcmp(mname, "m_20183_") == 0
                            || std::strcmp(mname, "chunkPosition") == 0 || std::strcmp(mname, "m_146902_") == 0
                            || std::strcmp(mname, "getX") == 0 || std::strcmp(mname, "m_20185_") == 0
                            || std::strcmp(mname, "getY") == 0 || std::strcmp(mname, "m_20186_") == 0
                            || std::strcmp(mname, "getZ") == 0 || std::strcmp(mname, "m_20189_") == 0
                            || std::strcmp(mname, "getBoundingBox") == 0 || std::strcmp(mname, "m_20191_") == 0
                            || std::strcmp(mname, "getBoundingBoxForCulling") == 0 || std::strcmp(mname, "m_6921_") == 0
                            || std::strcmp(mname, "getDeltaMovement") == 0 || std::strcmp(mname, "m_20184_") == 0
                            || std::strcmp(mname, "getEntityData") == 0 || std::strcmp(mname, "m_20088_") == 0
                            || std::strcmp(mname, "getPose") == 0 || std::strcmp(mname, "m_20089_") == 0
                            || std::strcmp(mname, "getName") == 0 || std::strcmp(mname, "m_7755_") == 0
                            || std::strcmp(mname, "getDisplayName") == 0 || std::strcmp(mname, "m_5446_") == 0
                            || std::strcmp(mname, "getPassengers") == 0 || std::strcmp(mname, "m_20197_") == 0
                            || std::strcmp(mname, "getRootVehicle") == 0 || std::strcmp(mname, "m_20201_") == 0
                            || std::strcmp(mname, "getVehicle") == 0 || std::strcmp(mname, "m_20202_") == 0
                            || std::strcmp(mname, "getDimensions") == 0 || std::strcmp(mname, "m_6972_") == 0
                            || std::strcmp(mname, "getEyePosition") == 0 || std::strcmp(mname, "m_146892_") == 0
                            || std::strcmp(mname, "getEyeHeight") == 0 || std::strcmp(mname, "m_20192_") == 0
                            || std::strcmp(mname, "getBbWidth") == 0 || std::strcmp(mname, "m_20205_") == 0
                            || std::strcmp(mname, "getBbHeight") == 0 || std::strcmp(mname, "m_20206_") == 0
                            || std::strcmp(mname, "getNavigation") == 0 || std::strcmp(mname, "m_21573_") == 0;
                    if (is_preserved) {
                        skip = true;
                    }
                }
                if (msig != nullptr) sig_str = msig;
                if (mname != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mname));
                if (msig != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(msig));
            }
            metas.push_back({m, sig_str, skip});
        }
        env->Deallocate(reinterpret_cast<unsigned char*>(raw_methods));
    }

    int patched = 0;
    std::vector<std::uintptr_t> seen;
    seen.reserve(metas.size() + 8);

    // Direct walk of InstanceKlass::_methods (Array<Method*>: int32 _length at +0, Method* _data[] at +8).
    if (metrics.klass_methods_offset >= 0) {
        std::uintptr_t methods_arr = 0;
        std::int32_t arr_len = 0;
        if (read_safe(ik + static_cast<std::uintptr_t>(metrics.klass_methods_offset), &methods_arr)
                && methods_arr >= 0x10000
                && read_safe(methods_arr, &arr_len) && arr_len > 0 && arr_len <= 4096) {
            const std::uintptr_t data_base = methods_arr + sizeof(void*);
            if (is_readable_range(data_base, static_cast<std::size_t>(arr_len) * sizeof(void*))) {
                for (std::int32_t i = 0; i < arr_len; ++i) {
                    std::uintptr_t m = 0;
                    if (!read_safe(data_base + static_cast<std::size_t>(i) * sizeof(void*), &m) || m == 0) {
                        continue;
                    }
                    if (resolve_instance_klass_from_method(m) != ik) continue;
                    seen.push_back(m);
                    const char* sig = nullptr;
                    bool skip = false;
                    for (const auto& mm : metas) {
                        if (mm.m_ptr == m) {
                            sig = mm.sig.c_str();
                            skip = mm.skip;
                            break;
                        }
                    }
                    if (skip) continue;
                    if (neutralize_method_ptr(m, sig)) {
                        ++patched;
                    }
                }
            }
        }
    }

    for (const auto& mm : metas) {
        if (mm.skip) continue;
        if (std::find(seen.begin(), seen.end(), mm.m_ptr) != seen.end()) continue;
        if (neutralize_method_ptr(mm.m_ptr, mm.sig.c_str())) {
            ++patched;
        }
    }

    if (patched > 0) {
        hidden_method_sweeps.fetch_add(1, std::memory_order_relaxed);
    }
    return patched;
}

bool direct_neutralize_single_method(JNIEnv*, jvmtiEnv* env, jmethodID mid, const char* sig,
        bool return_true_for_bool) {
    if (mid == nullptr) return false;
    const std::uintptr_t m = resolve_method_ptr(mid);
    if (m == 0) return false;
    std::string resolved_sig;
    const char* use_sig = sig;
    if (use_sig == nullptr && env != nullptr) {
        char* mname = nullptr;
        char* msig = nullptr;
        if (env->GetMethodName(mid, &mname, &msig, nullptr) == JVMTI_ERROR_NONE) {
            if (msig != nullptr) resolved_sig = msig;
            if (mname != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mname));
            if (msig != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(msig));
        }
        if (!resolved_sig.empty()) use_sig = resolved_sig.c_str();
    }
    const bool ok = neutralize_method_ptr(m, use_sig, return_true_for_bool);
    if (ok) hidden_method_sweeps.fetch_add(1, std::memory_order_relaxed);
    return ok;
}

bool swap_method_with_stub(JNIEnv* jni, jvmtiEnv* env, jobject target_method, jobject stub_method) {
    if (jni == nullptr || target_method == nullptr || stub_method == nullptr) return false;
    jmethodID target_mid = jni->FromReflectedMethod(target_method);
    jmethodID stub_mid = jni->FromReflectedMethod(stub_method);
    if (jni->ExceptionCheck()) jni->ExceptionClear();
    const std::uintptr_t target_m = resolve_method_ptr(target_mid);
    const std::uintptr_t stub_m = resolve_method_ptr(stub_mid);
    if (target_m == 0 || stub_m == 0) return false;
    std::string resolved_sig;
    if (env != nullptr) {
        jint target_mod = 0;
        jint stub_mod = 0;
        if (env->GetMethodModifiers(target_mid, &target_mod) == JVMTI_ERROR_NONE
                && env->GetMethodModifiers(stub_mid, &stub_mod) == JVMTI_ERROR_NONE
                && ((target_mod & 0x0008) != 0) != ((stub_mod & 0x0008) != 0)) {
            return false;
        }
        char* mname = nullptr;
        char* msig = nullptr;
        if (env->GetMethodName(target_mid, &mname, &msig, nullptr) == JVMTI_ERROR_NONE) {
            if (msig != nullptr) resolved_sig = msig;
            if (mname != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mname));
            if (msig != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(msig));
        }
        std::string stub_sig;
        char* sname = nullptr;
        char* ssig = nullptr;
        if (env->GetMethodName(stub_mid, &sname, &ssig, nullptr) == JVMTI_ERROR_NONE) {
            if (ssig != nullptr) stub_sig = ssig;
            if (sname != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(sname));
            if (ssig != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(ssig));
        }
        const int rf_target = return_type_family(resolved_sig.c_str());
        const int rf_stub = return_type_family(stub_sig.c_str());
        if (rf_target == 0 || rf_target != rf_stub) {
            return false;
        }
        jclass stub_cls = nullptr;
        if (env->GetMethodDeclaringClass(stub_mid, &stub_cls) == JVMTI_ERROR_NONE && stub_cls != nullptr) {
            {
                std::lock_guard<std::mutex> lock(state_mutex);
                retain_donor_class_locked(jni, stub_cls);
            }
            jni->DeleteLocalRef(stub_cls);
        }
    }
    const bool ok = swap_method_entries_safe(target_m, stub_m,
            resolved_sig.empty() ? nullptr : resolved_sig.c_str());
    if (ok) hidden_method_sweeps.fetch_add(1, std::memory_order_relaxed);
    return ok;
}

bool replace_method_with_isolated_donor(JNIEnv* jni, jvmtiEnv* env,
        jobject target_method, jobject isolated_donor_method) {
    if (jni == nullptr || env == nullptr || target_method == nullptr || isolated_donor_method == nullptr) {
        return false;
    }
    if (metrics.method_const_offset < 0 || metrics.const_constants_offset < 0
            || metrics.cp_pool_holder_offset < 0) {
        return false;
    }
    jmethodID target_mid = jni->FromReflectedMethod(target_method);
    jmethodID donor_mid = jni->FromReflectedMethod(isolated_donor_method);
    if (jni->ExceptionCheck()) jni->ExceptionClear();
    const std::uintptr_t target_m = resolve_method_ptr(target_mid);
    const std::uintptr_t donor_m = resolve_method_ptr(donor_mid);
    if (target_m == 0 || donor_m == 0 || target_m == donor_m) return false;
    if (!is_readable_range(target_m, 88) || !is_readable_range(donor_m, 88)) return false;

    jint target_mod = 0;
    jint donor_mod = 0;
    if (env->GetMethodModifiers(target_mid, &target_mod) != JVMTI_ERROR_NONE
            || env->GetMethodModifiers(donor_mid, &donor_mod) != JVMTI_ERROR_NONE
            || ((target_mod & 0x0008) != 0) != ((donor_mod & 0x0008) != 0)) {
        return false;
    }

    const std::uint16_t p_target = read_param_size(target_m);
    const std::uint16_t p_donor = read_param_size(donor_m);
    if (p_target == 0xffff || p_target != p_donor) return false;

    std::string resolved_sig;
    std::string donor_sig;
    {
        char* mname = nullptr;
        char* msig = nullptr;
        if (env->GetMethodName(target_mid, &mname, &msig, nullptr) == JVMTI_ERROR_NONE) {
            if (msig != nullptr) resolved_sig = msig;
            if (mname != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mname));
            if (msig != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(msig));
        }
        char* dname = nullptr;
        char* dsig = nullptr;
        if (env->GetMethodName(donor_mid, &dname, &dsig, nullptr) == JVMTI_ERROR_NONE) {
            if (dsig != nullptr) donor_sig = dsig;
            if (dname != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(dname));
            if (dsig != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(dsig));
        }
    }
    const int rf_target = return_type_family(resolved_sig.c_str());
    const int rf_donor = return_type_family(donor_sig.c_str());
    if (rf_target == 0 || rf_target != rf_donor) {
        return false;
    }

    const std::uintptr_t target_cm = read_method_const_ptr(target_m);
    const std::uintptr_t donor_cm = read_method_const_ptr(donor_m);
    if (target_cm == 0 || donor_cm == 0 || target_cm == donor_cm) return false;

    const std::uintptr_t target_ik = read_const_holder_ptr(target_cm);
    const std::uintptr_t donor_ik = read_const_holder_ptr(donor_cm);
    if (target_ik == 0 || donor_ik == 0 || target_ik == donor_ik) return false;

    jclass donor_cls = nullptr;
    if (env->GetMethodDeclaringClass(donor_mid, &donor_cls) != JVMTI_ERROR_NONE || donor_cls == nullptr) {
        return false;
    }
    const bool isolated = is_isolated_donor_class(jni, env, donor_cls, donor_ik);
    if (!isolated) {
        jni->DeleteLocalRef(donor_cls);
        return false;
    }

    std::uintptr_t donor_cp = 0;
    if (!read_safe(donor_cm + static_cast<std::uintptr_t>(metrics.const_constants_offset), &donor_cp)
            || donor_cp < 0x10000) {
        jni->DeleteLocalRef(donor_cls);
        return false;
    }
    const std::uintptr_t holder_slot = donor_cp + static_cast<std::uintptr_t>(metrics.cp_pool_holder_offset);
    const std::uintptr_t cm_slot = target_m + static_cast<std::uintptr_t>(metrics.method_const_offset);
    if (!is_writable_range(holder_slot, sizeof(target_ik)) || !is_writable_range(cm_slot, sizeof(donor_cm))) {
        jni->DeleteLocalRef(donor_cls);
        return false;
    }

    bool cp_claimed = false;
    {
        std::lock_guard<std::mutex> lock(state_mutex);
        if (consumed_donor_cps.size() < 256) {
            bool already = false;
            for (std::uintptr_t cp : consumed_donor_cps) {
                if (cp == donor_cp) {
                    already = true;
                    break;
                }
            }
            if (!already) {
                consumed_donor_cps.push_back(donor_cp);
                retain_donor_class_locked(jni, donor_cls);
                cp_claimed = true;
            }
        }
    }
    jni->DeleteLocalRef(donor_cls);
    if (!cp_claimed) {
        return false;
    }

    if (metrics.const_method_idnum_offset >= 0) {
        const auto id_off = static_cast<std::uintptr_t>(metrics.const_method_idnum_offset);
        std::uint16_t orig_idnum = 0;
        if (read_safe(target_cm + id_off, &orig_idnum) && is_writable_range(donor_cm + id_off, sizeof(orig_idnum))) {
            write_mem_safe(donor_cm + id_off, &orig_idnum, sizeof(orig_idnum));
        }
    }
    InterlockedExchangePointer(
            reinterpret_cast<PVOID volatile*>(holder_slot), reinterpret_cast<PVOID>(target_ik));
    InterlockedExchangePointer(
            reinterpret_cast<PVOID volatile*>(cm_slot), reinterpret_cast<PVOID>(donor_cm));

    const bool ok = swap_method_entries_safe(target_m, donor_m, resolved_sig.c_str());
    if (ok) {
        hidden_method_sweeps.fetch_add(1, std::memory_order_relaxed);
    }
    return ok;
}

int pin_compiled_method(JNIEnv*, jmethodID mid) {
    if (mid == nullptr || metrics.method_code_offset < 0 || metrics.method_compiled_offset < 0) {
        return -1;
    }
    const std::uintptr_t m = resolve_method_ptr(mid);
    if (m == 0 || !is_readable_range(m, 88)) return -2;

    std::uintptr_t const_ptr = 0;
    std::uintptr_t i2i = 0;
    std::uintptr_t from_interp = 0;
    if (metrics.method_const_offset >= 0) {
        read_safe(m + static_cast<std::uintptr_t>(metrics.method_const_offset), &const_ptr);
    }
    if (metrics.method_i2i_offset >= 0) {
        read_safe(m + static_cast<std::uintptr_t>(metrics.method_i2i_offset), &i2i);
    }
    if (metrics.method_interpreted_offset >= 0) {
        read_safe(m + static_cast<std::uintptr_t>(metrics.method_interpreted_offset), &from_interp);
    }

    guard_interpreter_entry_once(i2i);
    guard_interpreter_entry_once(from_interp);

    std::uint64_t bc_hash = 0;
    std::uint16_t bc_size = 0;
    std::array<std::uint8_t, 16> bc_head{};
    std::size_t bc_head_len = 0;
    if (const_ptr >= 0x10000) {
        hash_const_method_bytecode(const_ptr, &bc_hash, &bc_size, bc_head.data(), &bc_head_len);
    }

    std::uintptr_t code = 0;
    std::uintptr_t from_compiled = 0;
    std::uintptr_t vep = 0;
    std::array<std::uint8_t, 32> bytes{};
    bool has_compiled = false;
    if (read_safe(m + static_cast<std::uintptr_t>(metrics.method_code_offset), &code) && code >= 0x10000
            && read_safe(m + static_cast<std::uintptr_t>(metrics.method_compiled_offset), &from_compiled)
            && from_compiled >= 0x10000) {
        if (metrics.cm_verified_entry_offset >= 0) {
            read_safe(code + static_cast<std::uintptr_t>(metrics.cm_verified_entry_offset), &vep);
        }
        if ((vep < 0x10000 || !inside_code_cache(vep))
                && from_compiled >= code && from_compiled < code + 0x10000
                && inside_code_cache(from_compiled)) {
            vep = from_compiled;
        }
        if (vep >= 0x10000 && inside_code_cache(vep)
                && read_mem_safe(vep, bytes.data(), bytes.size())
                && !is_foreign_detour_prologue(vep, bytes.data(), bytes.size())) {
            has_compiled = true;
        }
    }

    if (const_ptr < 0x10000 && i2i < 0x10000 && !has_compiled) {
        return -3;
    }

    std::uintptr_t owner_ik = read_const_holder_ptr(const_ptr);
    if (owner_ik == 0) {
        owner_ik = resolve_instance_klass_from_method(m);
    }

    std::lock_guard<std::mutex> lock(pin_mutex);
    for (auto& entry : pinned_nmethods) {
        if (entry.method_ptr == m) {
            entry.mid = mid;
            if (owner_ik >= 0x10000) entry.owner_ik = owner_ik;
            entry.stale_after_retransform = false;
            if (const_ptr >= 0x10000) entry.expected_const = const_ptr;
            if (i2i >= 0x10000) entry.expected_i2i = i2i;
            if (from_interp >= 0x10000) entry.expected_from_interp = from_interp;
            if (bc_hash != 0) {
                entry.expected_bc_hash = bc_hash;
                entry.expected_bc_size = bc_size;
                entry.expected_bc_head = bc_head;
                entry.expected_bc_head_len = bc_head_len;
            }
            if (has_compiled) {
                entry.expected_code = code;
                entry.expected_from_compiled = from_compiled;
                entry.expected_vep = vep;
                entry.expected_vep_bytes = bytes;
                entry.has_compiled = true;
            }
            return has_compiled ? 2 : 1;
        }
    }
    if (pinned_nmethods.size() >= 256) return -8;
    PinnedNMethod rec{};
    rec.mid = mid;
    rec.owner_ik = owner_ik;
    rec.method_ptr = m;
    rec.expected_const = const_ptr;
    rec.expected_i2i = i2i;
    rec.expected_from_interp = from_interp;
    rec.expected_code = code;
    rec.expected_from_compiled = from_compiled;
    rec.expected_vep = vep;
    rec.expected_vep_bytes = bytes;
    rec.expected_bc_hash = bc_hash;
    rec.expected_bc_head = bc_head;
    rec.expected_bc_size = bc_size;
    rec.expected_bc_head_len = bc_head_len;
    rec.has_compiled = has_compiled;
    rec.stale_after_retransform = false;
    pinned_nmethods.push_back(rec);
    return has_compiled ? 2 : 1;
}

int verify_and_heal_pinned_methods(bool restore_cleared_code) {
    if (pin_heal_paused.load(std::memory_order_acquire) > 0) return 0;
    std::lock_guard<std::mutex> lock(pin_mutex);
    int healed = 0;
    for (auto& entry : pinned_nmethods) {
        if (entry.stale_after_retransform || !is_readable_range(entry.method_ptr, 88)) continue;
        bool changed_here = false;

        std::uintptr_t cur_const = 0;
        if (metrics.method_const_offset >= 0
                && read_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_const_offset), &cur_const)
                && entry.expected_const >= 0x10000 && cur_const != entry.expected_const) {
            if (cur_const >= 0x10000 && entry.owner_ik >= 0x10000
                    && read_const_holder_ptr(cur_const) == entry.owner_ik) {
                entry.expected_const = cur_const;
                std::uint64_t new_bc_hash = 0;
                std::uint16_t new_bc_size = 0;
                std::array<std::uint8_t, 16> new_bc_head{};
                std::size_t new_bc_head_len = 0;
                if (hash_const_method_bytecode(cur_const, &new_bc_hash, &new_bc_size,
                            new_bc_head.data(), &new_bc_head_len)) {
                    entry.expected_bc_hash = new_bc_hash;
                    entry.expected_bc_size = new_bc_size;
                    entry.expected_bc_head = new_bc_head;
                    entry.expected_bc_head_len = new_bc_head_len;
                }
                entry.has_compiled = false;
                entry.expected_code = 0;
                entry.expected_from_compiled = 0;
                entry.expected_vep = 0;
                continue;
            }
            if ((cur_const == 0 || read_const_holder_ptr(cur_const) != entry.owner_ik)
                    && read_const_holder_ptr(entry.expected_const) == entry.owner_ik
                    && write_mem_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_const_offset),
                        &entry.expected_const, sizeof(entry.expected_const))) {
                changed_here = true;
            }
        }

        bool bc_intact = true;
        if (entry.expected_bc_hash != 0 && entry.expected_const >= 0x10000
                && (cur_const == entry.expected_const || cur_const == 0)) {
            std::uint64_t cur_bc_hash = 0;
            std::uint16_t cur_bc_size = 0;
            std::array<std::uint8_t, 16> cur_bc_head{};
            std::size_t cur_bc_head_len = 0;
            if (hash_const_method_bytecode(entry.expected_const, &cur_bc_hash, &cur_bc_size,
                        cur_bc_head.data(), &cur_bc_head_len)) {
                if (cur_bc_size != entry.expected_bc_size || cur_bc_hash != entry.expected_bc_hash) {
                    bc_intact = false;
                    if (entry.expected_bc_head_len > 0 && cur_bc_head_len >= entry.expected_bc_head_len
                            && std::memcmp(cur_bc_head.data(), entry.expected_bc_head.data(),
                                entry.expected_bc_head_len) != 0
                            && metrics.const_method_size > 0) {
                        const std::uintptr_t bc_addr = entry.expected_const + metrics.const_method_size;
                        if (write_mem_safe(bc_addr, entry.expected_bc_head.data(), entry.expected_bc_head_len)) {
                            changed_here = true;
                        } else if (is_readable_range(bc_addr, entry.expected_bc_head_len)) {
                            PVOID prot_base = reinterpret_cast<PVOID>(bc_addr);
                            SIZE_T prot_sz = entry.expected_bc_head_len;
                            ULONG old_prot = 0;
                            if (direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(),
                                    &prot_base, &prot_sz, PAGE_READWRITE, &old_prot) >= 0) {
                                std::memcpy(reinterpret_cast<void*>(bc_addr), entry.expected_bc_head.data(),
                                        entry.expected_bc_head_len);
                                PVOID restore_base = prot_base;
                                SIZE_T restore_sz = prot_sz;
                                ULONG dummy_prot = 0;
                                direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(),
                                        &restore_base, &restore_sz, old_prot, &dummy_prot);
                                changed_here = true;
                            }
                        }
                    }
                }
            }
        }

        std::uintptr_t cur_i2i = 0;
        if (metrics.method_i2i_offset >= 0 && entry.expected_i2i >= 0x10000
                && read_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_i2i_offset), &cur_i2i)
                && cur_i2i != entry.expected_i2i && inside_code_cache(entry.expected_i2i)) {
            if (write_mem_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_i2i_offset),
                        &entry.expected_i2i, sizeof(entry.expected_i2i))) {
                changed_here = true;
            }
        }
        std::uintptr_t cur_from_interp = 0;
        if (metrics.method_interpreted_offset >= 0 && entry.expected_from_interp >= 0x10000
                && read_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_interpreted_offset),
                        &cur_from_interp)
                && cur_from_interp != entry.expected_from_interp) {
            std::uint8_t cur_fi_bytes[16]{};
            const bool cur_fi_valid = cur_from_interp >= 0x10000
                    && (is_hotspot_code_heap_addr(cur_from_interp) || inside_jvm(cur_from_interp))
                    && read_mem_safe(cur_from_interp, cur_fi_bytes, sizeof(cur_fi_bytes))
                    && !is_foreign_detour_prologue(cur_from_interp, cur_fi_bytes, sizeof(cur_fi_bytes));
            if (cur_fi_valid) {
                // HotSpot legitimately transitions _from_interpreted_entry between i2i_entry and i2c_entry on JIT tiering/deopt.
                entry.expected_from_interp = cur_from_interp;
            } else if (inside_code_cache(entry.expected_from_interp)) {
                if (write_mem_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_interpreted_offset),
                            &entry.expected_from_interp, sizeof(entry.expected_from_interp))) {
                    changed_here = true;
                }
            }
        }

        std::uintptr_t cur_code = 0;
        std::uintptr_t cur_from = 0;
        if (!read_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_code_offset), &cur_code)) {
            if (changed_here) ++healed;
            continue;
        }
        read_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_compiled_offset), &cur_from);

        // Attach newly compiled nmethod cleanly (only if ConstMethod and its bytecodes were not tampered).
        const bool const_intact = (entry.expected_const < 0x10000 || cur_const == entry.expected_const) && bc_intact;
        if (cur_code >= 0x10000 && cur_code != entry.expected_code && const_intact) {
            std::uintptr_t new_vep = 0;
            if (metrics.cm_verified_entry_offset >= 0) {
                read_safe(cur_code + static_cast<std::uintptr_t>(metrics.cm_verified_entry_offset), &new_vep);
            }
            if ((new_vep < 0x10000 || !inside_code_cache(new_vep))
                    && cur_from >= cur_code && cur_from < cur_code + 0x10000
                    && inside_code_cache(cur_from)) {
                new_vep = cur_from;
            }
            std::array<std::uint8_t, 32> new_bytes{};
            if (new_vep >= 0x10000 && inside_code_cache(new_vep)
                    && read_mem_safe(new_vep, new_bytes.data(), new_bytes.size())
                    && !is_foreign_detour_prologue(new_vep, new_bytes.data(), new_bytes.size())) {
                entry.expected_code = cur_code;
                entry.expected_from_compiled = cur_from;
                entry.expected_vep = new_vep;
                entry.expected_vep_bytes = new_bytes;
                entry.has_compiled = true;
            }
            if (changed_here) ++healed;
            continue;
        }

        if (!entry.has_compiled || (cur_code == 0 && !restore_cleared_code && const_intact)) {
            if (changed_here) ++healed;
            continue;
        }
        if (entry.expected_code < 0x10000 || !is_readable_range(entry.expected_code, 128)) {
            entry.has_compiled = false;
            entry.expected_code = 0;
            entry.expected_from_compiled = 0;
            entry.expected_vep = 0;
            if (changed_here) ++healed;
            continue;
        }
        if (metrics.nm_state_offset >= 0) {
            signed char nm_state = 0;
            if (!read_safe(entry.expected_code + static_cast<std::uintptr_t>(metrics.nm_state_offset), &nm_state)
                    || nm_state != 0) {
                entry.has_compiled = false;
                entry.expected_code = 0;
                entry.expected_from_compiled = 0;
                entry.expected_vep = 0;
                if (changed_here) ++healed;
                continue;
            }
        }
        if (!inside_code_cache(entry.expected_vep)) {
            if (changed_here) ++healed;
            continue;
        }
        std::array<std::uint8_t, 32> cur_vep_bytes{};
        if (!read_mem_safe(entry.expected_vep, cur_vep_bytes.data(), cur_vep_bytes.size())) {
            if (changed_here) ++healed;
            continue;
        }
        // Safety invariant: tail bytes [16..31] must match verbatim so we never heal into a swept/reused CodeCache block,
        // while restoring [0..15] covers 5B E9, 6B/14B FF25, 12B 48B8..FFE0, and 13B 49BB..41FFE3 inline detours.
        if (std::memcmp(cur_vep_bytes.data() + 16, entry.expected_vep_bytes.data() + 16, 16) != 0) {
            if (changed_here) ++healed;
            continue;
        }
        if (std::memcmp(cur_vep_bytes.data(), entry.expected_vep_bytes.data(), 16) != 0) {
            if (cur_code == entry.expected_code
                    && is_foreign_detour_prologue(entry.expected_vep, cur_vep_bytes.data(), 16)) {
                if (write_exec_bytes(entry.expected_vep, entry.expected_vep_bytes.data(), 16)) {
                    changed_here = true;
                }
            } else if (cur_vep_bytes[0] == 0xE9) {
                // Legitimate HotSpot not-entrant VEP jump inside CodeCache: detach stale pin cleanly.
                entry.has_compiled = false;
                entry.expected_code = 0;
                entry.expected_from_compiled = 0;
                entry.expected_vep = 0;
                if (changed_here) ++healed;
                continue;
            }
        }
        if (cur_code == 0 && (restore_cleared_code || !const_intact)) {
            if (write_mem_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_code_offset),
                        &entry.expected_code, sizeof(entry.expected_code))) {
                changed_here = true;
            }
        }
        if (cur_from != entry.expected_from_compiled
                && (cur_code == entry.expected_code || (cur_code == 0 && (restore_cleared_code || !const_intact)))) {
            if (write_mem_safe(entry.method_ptr + static_cast<std::uintptr_t>(metrics.method_compiled_offset),
                        &entry.expected_from_compiled, sizeof(entry.expected_from_compiled))) {
                changed_here = true;
            }
        }
        if (changed_here) ++healed;
    }
    if (healed > 0) {
        pinned_nmethod_heals.fetch_add(static_cast<std::uint32_t>(healed), std::memory_order_relaxed);
    }
    return healed;
}

namespace {

struct PinnedVtableSlot {
    std::uintptr_t slot_addr{0};
    std::uintptr_t expected_method{0};
    std::uintptr_t expected_const{0};
    std::uintptr_t expected_holder{0};
};

struct PinnedVtable {
    std::uintptr_t ik{0};
    std::vector<PinnedVtableSlot> slots;
};

struct PinnedCpCache {
    std::uintptr_t ik{0};
    std::uintptr_t cpc{0};
    std::vector<PinnedVtableSlot> slots;
};

std::vector<PinnedVtable> pinned_vtables;
std::vector<PinnedCpCache> pinned_cpcaches;

bool is_pinned_method_live(const PinnedVtableSlot& slot) {
    if (!is_readable_range(slot.expected_method, 64)) return false;
    if (metrics.method_access_flags_offset >= 0) {
        const std::int64_t af_off = metrics.method_access_flags_offset
                + (metrics.af_flags_offset > 0 ? metrics.af_flags_offset : 0);
        std::uint32_t flags = 0;
        if (!read_safe(slot.expected_method + static_cast<std::uintptr_t>(af_off), &flags)
                || (flags & 0x00070000U) != 0) {
            return false;
        }
    }
    if (metrics.method_const_offset >= 0 && slot.expected_const >= 0x10000) {
        if (read_method_const_ptr(slot.expected_method) != slot.expected_const) {
            return false;
        }
        if (metrics.const_constants_offset >= 0 && metrics.cp_pool_holder_offset >= 0
                && slot.expected_holder >= 0x10000
                && read_const_holder_ptr(slot.expected_const) != slot.expected_holder) {
            return false;
        }
    }
    return true;
}

}  // namespace

int pin_klass_vtable(JNIEnv* jni, jvmtiEnv* env, jclass cls) {
    if (jni == nullptr || env == nullptr || cls == nullptr) return 0;
    if (metrics.instance_klass_size == 0 || metrics.klass_vtable_len_offset < 0) return 0;
    const std::uintptr_t ik = resolve_instance_klass_for_jclass(jni, env, cls);
    if (ik == 0) return 0;
    std::int32_t vtable_len = 0;
    if (!read_safe(ik + static_cast<std::uintptr_t>(metrics.klass_vtable_len_offset), &vtable_len)
            || vtable_len <= 0 || vtable_len > 4096) {
        return 0;
    }
    const std::uintptr_t vtable_base = ik + static_cast<std::uintptr_t>(metrics.instance_klass_size);
    if (!is_readable_range(vtable_base, static_cast<std::size_t>(vtable_len) * sizeof(void*))) {
        return 0;
    }

    std::vector<PinnedVtableSlot> slots;
    slots.reserve(static_cast<std::size_t>(vtable_len));
    for (std::int32_t i = 0; i < vtable_len; ++i) {
        const std::uintptr_t slot_addr = vtable_base + static_cast<std::uintptr_t>(i) * sizeof(void*);
        std::uintptr_t method_ptr = 0;
        if (read_safe(slot_addr, &method_ptr) && method_ptr >= 0x10000
                && is_readable_range(method_ptr, 64)) {
            const std::uintptr_t expected_const = read_method_const_ptr(method_ptr);
            const std::uintptr_t expected_holder = read_const_holder_ptr(expected_const);
            slots.push_back({slot_addr, method_ptr, expected_const, expected_holder});
        }
    }
    if (slots.empty()) return 0;

    std::lock_guard<std::mutex> lock(pin_mutex);
    for (auto& existing : pinned_vtables) {
        if (existing.ik == ik) {
            existing.slots = std::move(slots);
            return static_cast<int>(existing.slots.size());
        }
    }
    pinned_vtables.push_back({ik, std::move(slots)});
    return static_cast<int>(pinned_vtables.back().slots.size());
}

int verify_and_heal_pinned_vtables() {
    if (pin_heal_paused.load(std::memory_order_acquire) > 0) return 0;
    std::lock_guard<std::mutex> lock(pin_mutex);
    int healed = 0;
    for (const auto& pv : pinned_vtables) {
        if (!is_readable_range(pv.ik, 64)) continue;
        for (const auto& slot : pv.slots) {
            std::uintptr_t cur = 0;
            if (!read_safe(slot.slot_addr, &cur) || cur == slot.expected_method) continue;
            if (!is_pinned_method_live(slot)
                    || !is_writable_range(slot.slot_addr, sizeof(void*))) {
                continue;
            }
            InterlockedExchangePointer(reinterpret_cast<PVOID volatile*>(slot.slot_addr),
                    reinterpret_cast<PVOID>(slot.expected_method));
            ++healed;
        }
    }
    if (healed > 0) {
        atomic_vtable_heals.fetch_add(static_cast<std::uint64_t>(healed), std::memory_order_relaxed);
    }
    return healed;
}

int pin_klass_cpcache(JNIEnv* jni, jvmtiEnv* env, jclass cls) {
    if (jni == nullptr || env == nullptr || cls == nullptr) return 0;
    if (metrics.klass_constants_offset < 0 || metrics.cp_cache_offset < 0
            || metrics.cpc_length_offset < 0 || metrics.cpc_entry_indices_offset < 0
            || metrics.cpc_entry_f1_offset < 0 || metrics.cpc_entry_f2_offset < 0
            || metrics.cp_cache_size == 0 || metrics.cp_cache_entry_size == 0) {
        return 0;
    }
    const std::uintptr_t ik = resolve_instance_klass_for_jclass(jni, env, cls);
    if (ik == 0) return 0;
    std::uintptr_t cp = 0;
    std::uintptr_t cpc = 0;
    if (!read_safe(ik + static_cast<std::uintptr_t>(metrics.klass_constants_offset), &cp) || cp < 0x10000) return 0;
    if (!read_safe(cp + static_cast<std::uintptr_t>(metrics.cp_cache_offset), &cpc) || cpc < 0x10000) return 0;
    std::int32_t len = 0;
    if (!read_safe(cpc + static_cast<std::uintptr_t>(metrics.cpc_length_offset), &len)
            || len <= 0 || len > 16384) {
        return 0;
    }
    const std::uintptr_t base = cpc + static_cast<std::uintptr_t>(metrics.cp_cache_size);
    const std::size_t bytes_span = static_cast<std::size_t>(len) * metrics.cp_cache_entry_size;
    if (!is_readable_range(base, bytes_span)) return 0;

    auto is_invoke_bc = [](std::uint8_t bc) -> bool {
        return bc == 0xB6 || bc == 0xB7 || bc == 0xB8 || bc == 0xB9;
    };
    std::vector<PinnedVtableSlot> slots;
    slots.reserve(static_cast<std::size_t>(len));
    auto maybe_record_slot = [&](std::uintptr_t slot_addr) {
        std::uintptr_t method_ptr = 0;
        if (!read_safe(slot_addr, &method_ptr) || method_ptr < 0x10000
                || !is_readable_range(method_ptr, 64)) {
            return;
        }
        const std::uintptr_t expected_const = read_method_const_ptr(method_ptr);
        const std::uintptr_t expected_holder = read_const_holder_ptr(expected_const);
        if (expected_const < 0x10000 || expected_holder < 0x10000) {
            return;
        }
        slots.push_back({slot_addr, method_ptr, expected_const, expected_holder});
    };
    for (std::int32_t i = 0; i < len; ++i) {
        const std::uintptr_t entry = base + static_cast<std::uintptr_t>(i) * metrics.cp_cache_entry_size;
        std::uintptr_t indices = 0;
        if (!read_safe(entry + static_cast<std::uintptr_t>(metrics.cpc_entry_indices_offset), &indices)) {
            continue;
        }
        const std::uint8_t bc1 = static_cast<std::uint8_t>((indices >> 16) & 0xFFU);
        const std::uint8_t bc2 = static_cast<std::uint8_t>((indices >> 24) & 0xFFU);
        if (!is_invoke_bc(bc1) && !is_invoke_bc(bc2)) {
            continue;
        }
        if (bc1 == 0xB7 || bc1 == 0xB8 || bc2 == 0xB7 || bc2 == 0xB8) {
            maybe_record_slot(entry + static_cast<std::uintptr_t>(metrics.cpc_entry_f1_offset));
        }
    }
    if (slots.empty()) return 0;

    std::lock_guard<std::mutex> lock(pin_mutex);
    for (auto& existing : pinned_cpcaches) {
        if (existing.ik == ik) {
            if (existing.cpc != cpc) {
                existing.cpc = cpc;
                existing.slots = std::move(slots);
                return static_cast<int>(existing.slots.size());
            }
            for (const auto& candidate : slots) {
                bool found = false;
                for (const auto& cur : existing.slots) {
                    if (cur.slot_addr == candidate.slot_addr) {
                        found = true;
                        break;
                    }
                }
                if (!found && existing.slots.size() < 4096) {
                    existing.slots.push_back(candidate);
                }
            }
            return static_cast<int>(existing.slots.size());
        }
    }
    if (pinned_cpcaches.size() >= 64) return 0;
    pinned_cpcaches.push_back({ik, cpc, std::move(slots)});
    return static_cast<int>(pinned_cpcaches.back().slots.size());
}

int verify_and_heal_pinned_cpcaches() {
    if (pin_heal_paused.load(std::memory_order_acquire) > 0) return 0;
    std::lock_guard<std::mutex> lock(pin_mutex);
    int healed = 0;
    for (const auto& pc : pinned_cpcaches) {
        if (!is_readable_range(pc.ik, 64) || !is_readable_range(pc.cpc, 16)) continue;
        std::uintptr_t cur_cp = 0;
        std::uintptr_t cur_cpc = 0;
        if (metrics.klass_constants_offset < 0 || metrics.cp_cache_offset < 0
                || !read_safe(pc.ik + static_cast<std::uintptr_t>(metrics.klass_constants_offset), &cur_cp)
                || cur_cp < 0x10000
                || !read_safe(cur_cp + static_cast<std::uintptr_t>(metrics.cp_cache_offset), &cur_cpc)
                || cur_cpc != pc.cpc) {
            continue;
        }
        for (const auto& slot : pc.slots) {
            std::uintptr_t cur = 0;
            if (!read_safe(slot.slot_addr, &cur) || cur == slot.expected_method) continue;
            if (cur > 0 && cur < 0x10000) continue;
            if (!is_pinned_method_live(slot)
                    || !is_writable_range(slot.slot_addr, sizeof(void*))) {
                continue;
            }
            InterlockedExchangePointer(reinterpret_cast<PVOID volatile*>(slot.slot_addr),
                    reinterpret_cast<PVOID>(slot.expected_method));
            ++healed;
        }
    }
    if (healed > 0) {
        atomic_cpcache_heals.fetch_add(static_cast<std::uint64_t>(healed), std::memory_order_relaxed);
    }
    return healed;
}

std::uintptr_t resolve_oop_field_addr(JNIEnv*, jobject obj, jfieldID fid) {
    if (is_zgc_active() || obj == nullptr || fid == nullptr) return 0;
    std::uintptr_t oop = 0;
    if (!read_safe(reinterpret_cast<std::uintptr_t>(obj), &oop) || oop < 0x10000) return 0;
    if (!is_readable_range(oop, 16)) return 0;
    // HotSpot jfieldID encodes (byte_offset << 2) | 2 for instance fields.
    const std::uintptr_t offset = reinterpret_cast<std::uintptr_t>(fid) >> 2;
    if (offset < 8 || offset > 4096) return 0;
    return oop + offset;
}

void snapshot_pin_and_sweep_metrics(std::uint32_t* hidden_sweeps_out, std::uint32_t* pinned_count_out,
        std::uint32_t* pinned_heals_out) {
    if (hidden_sweeps_out != nullptr) *hidden_sweeps_out = hidden_method_sweeps.load(std::memory_order_relaxed);
    if (pinned_heals_out != nullptr) *pinned_heals_out = pinned_nmethod_heals.load(std::memory_order_relaxed);
    if (pinned_count_out != nullptr) {
        std::lock_guard<std::mutex> lock(pin_mutex);
        *pinned_count_out = static_cast<std::uint32_t>(pinned_nmethods.size());
    }
}

namespace {

std::vector<std::uintptr_t> collect_target_iks(JNIEnv* jni, jvmtiEnv* env, const jclass* classes, jint count) {
    std::vector<std::uintptr_t> iks;
    if (jni == nullptr || env == nullptr || classes == nullptr || count <= 0) return iks;
    iks.reserve(static_cast<std::size_t>(count));
    for (jint i = 0; i < count; ++i) {
        if (classes[i] == nullptr) continue;
        const std::uintptr_t ik = resolve_instance_klass_for_jclass(jni, env, classes[i]);
        if (ik >= 0x10000 && std::find(iks.begin(), iks.end(), ik) == iks.end()) {
            iks.push_back(ik);
        }
    }
    return iks;
}

bool contains_ik(const std::vector<std::uintptr_t>& iks, std::uintptr_t ik) {
    return ik >= 0x10000 && std::find(iks.begin(), iks.end(), ik) != iks.end();
}

}  // namespace

void begin_owned_retransform(JNIEnv* jni, jvmtiEnv* env, const jclass* classes, jint count) {
    pin_heal_paused.fetch_add(1, std::memory_order_acq_rel);
    const std::vector<std::uintptr_t> iks = collect_target_iks(jni, env, classes, count);
    std::lock_guard<std::mutex> lock(pin_mutex);
    if (iks.empty()) return;

    pinned_vtables.erase(
            std::remove_if(pinned_vtables.begin(), pinned_vtables.end(),
                    [&](const PinnedVtable& pv) { return contains_ik(iks, pv.ik); }),
            pinned_vtables.end());
    for (auto& pv : pinned_vtables) {
        pv.slots.erase(
                std::remove_if(pv.slots.begin(), pv.slots.end(),
                        [&](const PinnedVtableSlot& s) { return contains_ik(iks, s.expected_holder); }),
                pv.slots.end());
    }

    pinned_cpcaches.erase(
            std::remove_if(pinned_cpcaches.begin(), pinned_cpcaches.end(),
                    [&](const PinnedCpCache& pc) { return contains_ik(iks, pc.ik); }),
            pinned_cpcaches.end());
    for (auto& pc : pinned_cpcaches) {
        pc.slots.erase(
                std::remove_if(pc.slots.begin(), pc.slots.end(),
                        [&](const PinnedVtableSlot& s) { return contains_ik(iks, s.expected_holder); }),
                pc.slots.end());
    }

    for (auto& entry : pinned_nmethods) {
        if (contains_ik(iks, entry.owner_ik)) {
            entry.stale_after_retransform = true;
            entry.has_compiled = false;
            entry.expected_code = 0;
            entry.expected_from_compiled = 0;
            entry.expected_vep = 0;
        }
    }
}

void end_owned_retransform(JNIEnv* jni, jvmtiEnv* env, const jclass* classes, jint count, bool re_pin) {
    const std::vector<std::uintptr_t> iks = collect_target_iks(jni, env, classes, count);
    if (re_pin && !iks.empty()) {
        {
            std::lock_guard<std::mutex> lock(pin_mutex);
            for (auto& entry : pinned_nmethods) {
                if (!entry.stale_after_retransform || !contains_ik(iks, entry.owner_ik)) continue;
                const std::uintptr_t m = entry.mid != nullptr ? resolve_method_ptr(entry.mid) : 0;
                if (m == 0 || !is_readable_range(m, 88)) continue;
                std::uintptr_t const_ptr = read_method_const_ptr(m);
                std::uintptr_t i2i = 0;
                std::uintptr_t from_interp = 0;
                if (metrics.method_i2i_offset >= 0) {
                    read_safe(m + static_cast<std::uintptr_t>(metrics.method_i2i_offset), &i2i);
                }
                if (metrics.method_interpreted_offset >= 0) {
                    read_safe(m + static_cast<std::uintptr_t>(metrics.method_interpreted_offset), &from_interp);
                }
                entry.method_ptr = m;
                if (const_ptr >= 0x10000) {
                    entry.expected_const = const_ptr;
                    std::uint64_t new_bc_hash = 0;
                    std::uint16_t new_bc_size = 0;
                    std::array<std::uint8_t, 16> new_bc_head{};
                    std::size_t new_bc_head_len = 0;
                    if (hash_const_method_bytecode(const_ptr, &new_bc_hash, &new_bc_size,
                                new_bc_head.data(), &new_bc_head_len)) {
                        entry.expected_bc_hash = new_bc_hash;
                        entry.expected_bc_size = new_bc_size;
                        entry.expected_bc_head = new_bc_head;
                        entry.expected_bc_head_len = new_bc_head_len;
                    }
                }
                if (i2i >= 0x10000) entry.expected_i2i = i2i;
                if (from_interp >= 0x10000) entry.expected_from_interp = from_interp;
                entry.has_compiled = false;
                entry.expected_code = 0;
                entry.expected_from_compiled = 0;
                entry.expected_vep = 0;
                entry.stale_after_retransform = false;
            }
        }
        for (jint i = 0; i < count; ++i) {
            if (classes[i] == nullptr) continue;
            pin_klass_vtable(jni, env, classes[i]);
            pin_klass_cpcache(jni, env, classes[i]);
        }
    } else if (!re_pin && !iks.empty()) {
        std::lock_guard<std::mutex> lock(pin_mutex);
        pinned_nmethods.erase(
                std::remove_if(pinned_nmethods.begin(), pinned_nmethods.end(),
                        [&](const PinnedNMethod& entry) {
                            return entry.stale_after_retransform && contains_ik(iks, entry.owner_ik);
                        }),
                pinned_nmethods.end());
    }
    pin_heal_paused.fetch_sub(1, std::memory_order_acq_rel);
}

bool lock_method_metaspace(jmethodID mid, bool lock) {
    if (mid == nullptr || metrics.method_const_offset < 0
            || metrics.const_code_size_offset < 0 || metrics.const_method_size == 0) {
        return false;
    }
    const std::uintptr_t m = resolve_method_ptr(mid);
    if (m == 0) return false;
    std::uintptr_t cm = 0;
    if (!read_safe(m + static_cast<std::uintptr_t>(metrics.method_const_offset), &cm) || cm < 0x10000) {
        return false;
    }
    std::uint16_t code_size = 0;
    if (!read_safe(cm + static_cast<std::uintptr_t>(metrics.const_code_size_offset), &code_size) || code_size == 0) {
        return false;
    }
    const std::uintptr_t bc_addr = cm + metrics.const_method_size;
    return platform::lock_metaspace_range(bc_addr, code_size, lock);
}

}  // namespace noc::hotspot

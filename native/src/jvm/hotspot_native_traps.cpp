#include "hotspot_structs_internal.hpp"
#include "noc/direct_syscall.hpp"
#include "noc/win_guard.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <mutex>
#include <vector>
#include <windows.h>

namespace noc::hotspot {

using noc::hotspot::internal::inside_jvm;
using noc::hotspot::internal::is_readable_range;
using noc::hotspot::internal::is_writable_range;
using noc::hotspot::internal::metrics;
using noc::hotspot::internal::read_safe;
using noc::hotspot::internal::resolve_instance_klass_for_jclass;
using noc::hotspot::internal::resolve_method_ptr;
namespace {

struct RecordedNativeBind {
    jmethodID mid{nullptr};
    std::uintptr_t method_ptr{0};
    std::uintptr_t address{0};
    char decl_internal[192]{};
};

struct TrappedKlassEntry {
    jclass cls_ref{nullptr};
};

struct TrappedMethodEntry {
    jclass decl_cls_ref{nullptr};
    jmethodID mid{nullptr};
    std::string sig;
};

std::mutex native_bind_mutex;
std::vector<RecordedNativeBind> recorded_native_binds;
std::vector<TrappedKlassEntry> trapped_klasses;
std::vector<TrappedMethodEntry> trapped_methods;

void ascii_lower_copy(const char* src, char* dst, std::size_t cap) {
    if (cap == 0) return;
    std::size_t i = 0;
    if (src != nullptr) {
        for (; src[i] != '\0' && i + 1 < cap; ++i) {
            char c = src[i];
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
            dst[i] = c;
        }
    }
    dst[i] = '\0';
}

bool contains_ascii_ci(const char* hay, const char* needle) {
    if (hay == nullptr || needle == nullptr) return false;
    char low[256]{};
    ascii_lower_copy(hay, low, sizeof(low));
    return std::strstr(low, needle) != nullptr;
}

bool is_benign_native_address(std::uintptr_t addr) {
    if (addr < 0x10000 || inside_jvm(addr)) return true;
    const auto wg = platform::snapshot_metrics();
    if (wg.core_base != 0 && addr >= wg.core_base && addr < wg.core_base + wg.core_size) {
        return true;
    }
    HMODULE mod = nullptr;
    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCSTR>(addr), &mod) || mod == nullptr) {
        return false;  // Anonymous executable memory (manual-mapped / hidden native).
    }
    char path[MAX_PATH]{};
    const DWORD len = GetModuleFileNameA(mod, path, MAX_PATH);
    if (len == 0) return false;
    char low[MAX_PATH]{};
    ascii_lower_copy(path, low, sizeof(low));
    static constexpr const char* kAllowSubstrings[] = {
        "\\windows\\system32\\", "\\windows\\syswow64\\", "\\windows\\winsxs\\",
        "\\java.dll", "\\net.dll", "\\nio.dll", "\\zip.dll", "\\verify.dll",
        "\\jimage.dll", "\\management", "\\sunmscapi.dll", "\\awt.dll",
        "\\fontmanager.dll", "\\freetype.dll", "\\lcms.dll", "\\jsound.dll",
        "\\extnet.dll", "\\instrument.dll", "\\attach.dll", "\\prefs.dll",
        "\\glfw.dll", "\\lwjgl", "\\openal", "\\jemalloc.dll", "\\stb.dll",
        "\\tinyfd.dll", "\\shaderc", "\\sapi.dll", "\\opengl32.dll",
        "\\nvoglv", "\\atio6axx", "\\ig", "\\vulkan",
    };
    for (const char* sub : kAllowSubstrings) {
        if (std::strstr(low, sub) != nullptr) return true;
    }
    return false;
}

std::uintptr_t acquire_stub_for_desc(const char* sig) {
    if (sig == nullptr) return direct_syscall::acquire_leaf_void_stub();
    const char* rp = std::strrchr(sig, ')');
    if (rp == nullptr || rp[1] == '\0') return direct_syscall::acquire_leaf_void_stub();
    const char ret = rp[1];
    if (ret == 'V') return direct_syscall::acquire_leaf_void_stub();
    if (ret == 'F' || ret == 'D') return direct_syscall::acquire_leaf_float_zero_stub();
    return direct_syscall::acquire_leaf_int_stub(0);
}

bool patch_native_method_slot(jvmtiEnv* env, jmethodID mid, std::uintptr_t known_fn_addr,
        std::uintptr_t stub_addr) {
    if (mid == nullptr || stub_addr == 0) return false;
    const std::uintptr_t m = resolve_method_ptr(mid);
    if (m == 0 || !is_readable_range(m, 160)) return false;

    bool patched = false;
    if (known_fn_addr >= 0x10000) {
        for (std::size_t off = 0; off + sizeof(void*) <= 192; off += sizeof(void*)) {
            std::uintptr_t val = 0;
            if (read_safe(m + off, &val) && val == known_fn_addr) {
                if (write_mem_safe(m + off, &stub_addr, sizeof(stub_addr))) {
                    patched = true;
                }
            }
        }
    }
    if (metrics.method_compiled_offset >= 0) {
        if (write_mem_safe(m + static_cast<std::uintptr_t>(metrics.method_compiled_offset),
                    &stub_addr, sizeof(stub_addr))) {
            patched = true;
        }
    }
    if (patched) {
        char* mname = nullptr;
        char* mdesc = nullptr;
        if (env != nullptr && env->GetMethodName(mid, &mname, &mdesc, nullptr) == JVMTI_ERROR_NONE) {
            direct_neutralize_single_method(nullptr, env, mid, mdesc);
        }
        if (mname != nullptr && env != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mname));
        if (mdesc != nullptr && env != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mdesc));
    }
    return patched;
}

}  // namespace

void on_native_method_bind(JNIEnv* jni, jvmtiEnv* env, jmethodID mid, void* address,
        void** new_address_ptr, bool package_already_muted) {
    if (jni == nullptr || env == nullptr || mid == nullptr || address == nullptr) return;
    const auto addr = reinterpret_cast<std::uintptr_t>(address);
    if (is_benign_native_address(addr)) return;

    jclass decl = nullptr;
    if (env->GetMethodDeclaringClass(mid, &decl) != JVMTI_ERROR_NONE || decl == nullptr) return;
    char* sig = nullptr;
    const bool got_sig = env->GetClassSignature(decl, &sig, nullptr) == JVMTI_ERROR_NONE && sig != nullptr;
    jni->DeleteLocalRef(decl);

    char internal[192]{};
    if (got_sig) {
        const std::size_t len = std::strlen(sig);
        if (len > 2 && sig[0] == 'L' && sig[len - 1] == ';') {
            const std::size_t copy_len = std::min<std::size_t>(len - 2, sizeof(internal) - 1);
            std::memcpy(internal, sig + 1, copy_len);
            internal[copy_len] = '\0';
        }
        env->Deallocate(reinterpret_cast<unsigned char*>(sig));
    }

    if (package_already_muted && new_address_ptr != nullptr) {
        char* mdesc = nullptr;
        env->GetMethodName(mid, nullptr, &mdesc, nullptr);
        const std::uintptr_t stub = acquire_stub_for_desc(mdesc);
        if (mdesc != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mdesc));
        if (stub != 0) {
            *new_address_ptr = reinterpret_cast<void*>(stub);
            platform::freeze_foreign_module_threads(addr);
        }
        return;
    }

    std::lock_guard<std::mutex> lock(native_bind_mutex);
    for (auto& existing : recorded_native_binds) {
        if (existing.mid == mid) {
            existing.address = addr;
            existing.method_ptr = resolve_method_ptr(mid);
            return;
        }
    }
    if (recorded_native_binds.size() < 512) {
        RecordedNativeBind rec{};
        rec.mid = mid;
        rec.method_ptr = resolve_method_ptr(mid);
        rec.address = addr;
        std::memcpy(rec.decl_internal, internal, sizeof(rec.decl_internal));
        recorded_native_binds.push_back(rec);
    }
}

int neutralize_foreign_native_methods(JNIEnv* jni, jvmtiEnv* env, jclass target_cls, const char* pkg_prefix) {
    if (jni == nullptr || env == nullptr) return 0;
    char internal_prefix[192]{};
    if (pkg_prefix != nullptr && *pkg_prefix != '\0') {
        std::size_t i = 0;
        for (; pkg_prefix[i] != '\0' && i + 1 < sizeof(internal_prefix); ++i) {
            internal_prefix[i] = (pkg_prefix[i] == '.') ? '/' : pkg_prefix[i];
        }
        internal_prefix[i] = '\0';
    }

    int count = 0;
    std::vector<RecordedNativeBind> matched;
    {
        std::lock_guard<std::mutex> lock(native_bind_mutex);
        for (const auto& rec : recorded_native_binds) {
            if (is_benign_native_address(rec.address)) continue;
            bool hit = (internal_prefix[0] != '\0' && std::strncmp(rec.decl_internal, internal_prefix, std::strlen(internal_prefix)) == 0);
            if (!hit && target_cls != nullptr && rec.mid != nullptr) {
                jclass decl = nullptr;
                if (env->GetMethodDeclaringClass(rec.mid, &decl) == JVMTI_ERROR_NONE && decl != nullptr) {
                    hit = (jni->IsSameObject(decl, target_cls) == JNI_TRUE);
                    jni->DeleteLocalRef(decl);
                }
            }
            if (hit) matched.push_back(rec);
        }
    }
    for (const auto& rec : matched) {
        char* mdesc = nullptr;
        env->GetMethodName(rec.mid, nullptr, &mdesc, nullptr);
        const std::uintptr_t stub = acquire_stub_for_desc(mdesc);
        if (mdesc != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mdesc));
        if (patch_native_method_slot(env, rec.mid, rec.address, stub)) {
            ++count;
            platform::freeze_foreign_module_threads(rec.address);
        }
    }
    if (target_cls != nullptr) {
        jmethodID* methods = nullptr;
        jint mcnt = 0;
        if (env->GetClassMethods(target_cls, &mcnt, &methods) == JVMTI_ERROR_NONE && methods != nullptr) {
            for (jint i = 0; i < mcnt; ++i) {
                jint mods = 0;
                if (env->GetMethodModifiers(methods[i], &mods) != JVMTI_ERROR_NONE || (mods & 0x0100 /*ACC_NATIVE*/) == 0) {
                    continue;
                }
                char* mdesc = nullptr;
                env->GetMethodName(methods[i], nullptr, &mdesc, nullptr);
                const std::uintptr_t stub = acquire_stub_for_desc(mdesc);
                if (mdesc != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mdesc));
                if (patch_native_method_slot(env, methods[i], 0, stub)) {
                    ++count;
                }
            }
            env->Deallocate(reinterpret_cast<unsigned char*>(methods));
        }
    }
    return count;
}

int scrub_native_fields_via_vmstructs(JNIEnv* jni, jvmtiEnv* env, jobject target_obj) {
    if (jni == nullptr || env == nullptr || target_obj == nullptr) return 0;
    std::uintptr_t oop = 0;
    if (!read_safe(reinterpret_cast<std::uintptr_t>(target_obj), &oop) || oop < 0x10000
            || !is_readable_range(oop, 16)) {
        return 0;
    }
    int scrubbed = 0;
    jclass cur = jni->GetObjectClass(target_obj);
    while (cur != nullptr) {
        char* csig = nullptr;
        bool engine_pkg = false;
        if (env->GetClassSignature(cur, &csig, nullptr) == JVMTI_ERROR_NONE && csig != nullptr) {
            engine_pkg = (std::strncmp(csig, "Ljava/", 6) == 0
                    || std::strncmp(csig, "Lnet/minecraft/", 15) == 0
                    || std::strncmp(csig, "Lnet/minecraftforge/", 20) == 0
                    || std::strncmp(csig, "Lscorn/noc/", 11) == 0);
            env->Deallocate(reinterpret_cast<unsigned char*>(csig));
        }
        if (engine_pkg) {
            jni->DeleteLocalRef(cur);
            break;
        }
        jfieldID* fids = nullptr;
        jint fcnt = 0;
        if (env->GetClassFields(cur, &fcnt, &fids) == JVMTI_ERROR_NONE && fids != nullptr) {
            for (jint i = 0; i < fcnt; ++i) {
                jint fmods = 0;
                if (env->GetFieldModifiers(cur, fids[i], &fmods) != JVMTI_ERROR_NONE || (fmods & 0x0008 /*ACC_STATIC*/) != 0) {
                    continue;
                }
                char* fname = nullptr;
                char* fsig = nullptr;
                if (env->GetFieldName(cur, fids[i], &fname, &fsig, nullptr) == JVMTI_ERROR_NONE
                        && fname != nullptr && fsig != nullptr) {
                    const std::uintptr_t faddr = resolve_oop_field_addr(jni, target_obj, fids[i]);
                    if (faddr != 0) {
                        if (fsig[0] == 'F' && (contains_ascii_ci(fname, "health") || contains_ascii_ci(fname, "hp")
                                || contains_ascii_ci(fname, "shield") || contains_ascii_ci(fname, "barrier"))) {
                            float z = 0.0F;
                            if (write_mem_safe(faddr, &z, sizeof(z))) ++scrubbed;
                        } else if (fsig[0] == 'D' && (contains_ascii_ci(fname, "health") || contains_ascii_ci(fname, "hp")
                                || contains_ascii_ci(fname, "shield") || contains_ascii_ci(fname, "barrier"))) {
                            double z = 0.0;
                            if (write_mem_safe(faddr, &z, sizeof(z))) ++scrubbed;
                        } else if (fsig[0] == 'Z' && (contains_ascii_ci(fname, "dead") || contains_ascii_ci(fname, "killed")
                                || contains_ascii_ci(fname, "removed"))) {
                            std::uint8_t t = 1;
                            if (write_mem_safe(faddr, &t, sizeof(t))) ++scrubbed;
                        } else if (fsig[0] == 'Z' && (contains_ascii_ci(fname, "alive") || contains_ascii_ci(fname, "immortal")
                                || contains_ascii_ci(fname, "invul") || contains_ascii_ci(fname, "god")
                                || contains_ascii_ci(fname, "protect"))) {
                            std::uint8_t fval = 0;
                            if (write_mem_safe(faddr, &fval, sizeof(fval))) ++scrubbed;
                        } else if (fsig[0] == 'I' && (contains_ascii_ci(fname, "shield") || contains_ascii_ci(fname, "immortal")
                                || contains_ascii_ci(fname, "revive"))) {
                            std::int32_t z = 0;
                            if (write_mem_safe(faddr, &z, sizeof(z))) ++scrubbed;
                        }
                    }
                }
                if (fname != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(fname));
                if (fsig != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(fsig));
            }
            env->Deallocate(reinterpret_cast<unsigned char*>(fids));
        }
        jclass super_cls = jni->GetSuperclass(cur);
        jni->DeleteLocalRef(cur);
        cur = super_cls;
    }
    return scrubbed;
}

bool arm_oop_klass_trap(JNIEnv* jni, jvmtiEnv* env, jclass target_cls, bool enable) {
    if (jni == nullptr || env == nullptr || target_cls == nullptr) return false;
    std::lock_guard<std::mutex> lock(native_bind_mutex);
    if (!enable) {
        for (auto it = trapped_klasses.begin(); it != trapped_klasses.end();) {
            if (jni->IsSameObject(it->cls_ref, target_cls) == JNI_TRUE) {
                jni->DeleteGlobalRef(it->cls_ref);
                it = trapped_klasses.erase(it);
            } else {
                ++it;
            }
        }
        return true;
    }
    for (const auto& entry : trapped_klasses) {
        if (jni->IsSameObject(entry.cls_ref, target_cls) == JNI_TRUE) {
            return true;
        }
    }
    if (trapped_klasses.size() < 64) {
        auto gref = static_cast<jclass>(jni->NewGlobalRef(target_cls));
        if (gref != nullptr) {
            trapped_klasses.push_back({gref});
            direct_neutralize_klass_methods(jni, env, target_cls, JNI_FALSE);
            return true;
        }
    }
    return false;
}

void reinforce_trapped_klasses(JNIEnv* jni, jvmtiEnv* active) {
    if (jni == nullptr || active == nullptr) return;
    std::vector<jclass> locals;
    struct PendingMethodTrap {
        jclass cls{nullptr};
        jmethodID mid{nullptr};
        std::string sig;
    };
    std::vector<PendingMethodTrap> method_locals;
    {
        std::lock_guard<std::mutex> lock(native_bind_mutex);
        if (trapped_klasses.empty() && trapped_methods.empty()) return;
        for (const auto& entry : trapped_klasses) {
            if (entry.cls_ref != nullptr) {
                locals.push_back(static_cast<jclass>(jni->NewLocalRef(entry.cls_ref)));
            }
        }
        for (const auto& m_entry : trapped_methods) {
            if (m_entry.decl_cls_ref != nullptr && m_entry.mid != nullptr) {
                auto cref = static_cast<jclass>(jni->NewLocalRef(m_entry.decl_cls_ref));
                if (cref != nullptr) {
                    method_locals.push_back({cref, m_entry.mid, m_entry.sig});
                }
            }
        }
    }
    for (jclass c : locals) {
        if (c != nullptr) {
            direct_neutralize_klass_methods(jni, active, c, JNI_FALSE);
            jni->DeleteLocalRef(c);
        }
    }
    for (const auto& pm : method_locals) {
        direct_neutralize_single_method(jni, active, pm.mid, pm.sig.empty() ? nullptr : pm.sig.c_str());
        jni->DeleteLocalRef(pm.cls);
    }
}

bool arm_method_trap(JNIEnv* jni, jvmtiEnv* env, jclass decl_cls, jmethodID mid, const char* sig) {
    if (jni == nullptr || env == nullptr || decl_cls == nullptr || mid == nullptr) return false;
    {
        std::lock_guard<std::mutex> lock(native_bind_mutex);
        for (const auto& existing : trapped_methods) {
            if (existing.mid == mid) {
                return true;
            }
        }
        if (trapped_methods.size() >= 128) return false;
        auto gref = static_cast<jclass>(jni->NewGlobalRef(decl_cls));
        if (gref == nullptr) return false;
        trapped_methods.push_back({gref, mid, sig != nullptr && *sig != '\0' ? std::string(sig) : std::string("()V")});
    }
    direct_neutralize_single_method(jni, env, mid, sig);
    lock_method_metaspace(mid, true);
    return true;
}

void clear_method_traps(JNIEnv* jni) {
    std::lock_guard<std::mutex> lock(native_bind_mutex);
    if (jni != nullptr) {
        for (auto& entry : trapped_methods) {
            if (entry.decl_cls_ref != nullptr) {
                jni->DeleteGlobalRef(entry.decl_cls_ref);
            }
        }
    }
    trapped_methods.clear();
}

void clear_klass_traps(JNIEnv* jni) {
    std::lock_guard<std::mutex> lock(native_bind_mutex);
    if (jni != nullptr) {
        for (auto& entry : trapped_klasses) {
            if (entry.cls_ref != nullptr) {
                jni->DeleteGlobalRef(entry.cls_ref);
            }
        }
    }
    trapped_klasses.clear();
}

bool verify_and_sweep_offheap_instance(JNIEnv* jni, jvmtiEnv* env, jobject candidate) {
    if (jni == nullptr || env == nullptr || candidate == nullptr) return false;
    std::uintptr_t oop = 0;
    if (!read_safe(reinterpret_cast<std::uintptr_t>(candidate), &oop) || oop < 0x10000) return false;

    bool off_heap = false;
    if (metrics.heap_start != 0 && metrics.heap_end > metrics.heap_start) {
        if (oop < metrics.heap_start || oop >= metrics.heap_end) {
            off_heap = true;
        }
    } else {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(oop), &mbi, sizeof(mbi)) != sizeof(mbi)
                || mbi.State != MEM_COMMIT || mbi.Type == MEM_IMAGE) {
            off_heap = true;
        }
    }
    if (!off_heap) return false;

    jclass cls = jni->GetObjectClass(candidate);
    if (cls != nullptr) {
        direct_neutralize_klass_methods(jni, env, cls, JNI_TRUE);
        jni->DeleteLocalRef(cls);
    }
    return true;
}

}  // namespace noc::hotspot

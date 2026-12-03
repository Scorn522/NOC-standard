#include "noc/hotspot_stealth.hpp"
#include "noc/bridge_state.hpp"
#include "noc/direct_syscall.hpp"
#include "noc/gl_overlay.hpp"
#include "noc/heap_sweep.hpp"
#include "noc/hotspot_structs.hpp"
#include "noc/jvmti_guard.hpp"
#include "noc/win_guard.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>
#include <windows.h>

namespace noc::stealth {
namespace {

struct alignas(64) SharedTelemetryBlock {
    std::uint64_t magic;            // +0:  0x4E4F4354454C4D31ULL ("NOCTELM1")
    std::uint64_t seq;              // +8:  monotonic snapshot counter
    std::uint32_t version;          // +16: 1
    std::uint32_t flags;            // +20: bit0=vmStructsReady, bit1=directSyscallReady, bit2=vehArmed, bit3=watchdogOn, bit4=tacticalActive
    std::uint64_t dr_hits;          // +24
    std::uint64_t blocked_tamper;   // +32
    std::uint64_t tactical_hits;    // +40
    std::uint32_t env_count;        // +48
    std::uint32_t muted_envs;       // +52
    std::uint32_t stripped_envs;    // +56
    std::uint32_t klass_swaps;      // +60
    std::uint32_t klass_restores;   // +64
    std::uint32_t vtable_redirects; // +68
    std::uint32_t cp_cache_patches; // +72
    std::uint32_t jit_stub_binds;   // +76
    std::uint32_t jplis_scrubs;     // +80
    std::uint32_t reserved0;        // +84
    std::uint64_t watchdog_ticks;   // +88
    std::uint64_t holder_dr_saves;  // +96
    std::uint64_t gc_epoch;         // +104
    std::uint32_t hidden_sweeps;    // +112
    std::uint32_t pinned_methods;   // +116
    std::uint32_t pinned_heals;     // +120
    std::uint32_t frozen_threads;   // +124
};

constexpr std::size_t kMaxMirroredExecutedUuids = 4096;
constexpr std::size_t kMaxMirroredDisarmedPrefixes = 256;
std::mutex state_mirror_mutex;
std::vector<std::string> mirrored_executed_uuids;
std::vector<std::string> mirrored_disarmed_prefixes;

std::uint64_t fnv1a_64_str(const std::string& s) {
    std::uint64_t h = 0xcbf29ce484222325ULL;
    for (unsigned char c : s) {
        h ^= static_cast<std::uint64_t>(c);
        h *= 0x100000001b3ULL;
    }
    return h;
}

void clear_exc_local(JNIEnv* jni) {
    if (jni != nullptr && jni->ExceptionCheck()) {
        jni->ExceptionClear();
    }
}

jobjectArray copy_string_vector(JNIEnv* jni, const std::vector<std::string>& src) {
    if (jni == nullptr) return nullptr;
    jclass str_cls = jni->FindClass("java/lang/String");
    if (str_cls == nullptr || jni->ExceptionCheck()) {
        clear_exc_local(jni);
        if (str_cls != nullptr) jni->DeleteLocalRef(str_cls);
        return nullptr;
    }
    jobjectArray arr = jni->NewObjectArray(static_cast<jsize>(src.size()), str_cls, nullptr);
    if (arr != nullptr && !jni->ExceptionCheck()) {
        for (jsize i = 0; i < static_cast<jsize>(src.size()); ++i) {
            jstring s = jni->NewStringUTF(src[static_cast<std::size_t>(i)].c_str());
            if (s != nullptr && !jni->ExceptionCheck()) {
                jni->SetObjectArrayElement(arr, i, s);
            }
            if (s != nullptr) jni->DeleteLocalRef(s);
            clear_exc_local(jni);
        }
    }
    jni->DeleteLocalRef(str_cls);
    clear_exc_local(jni);
    return arr;
}

struct HolderWatchState {
    jobject target_ref{nullptr};
    jobject field_cls_ref{nullptr};
    jfieldID field_id{nullptr};
    jlong field_offset{0};
    jlong expected_raw{0};
    jobject expected_obj_ref{nullptr};
    std::uint8_t width{4};
    bool is_ref_field{false};
    bool active{false};
    std::uint64_t armed_gc_epoch{0};
};

struct HolderMirrorEntry {
    jobject player_ref{nullptr};
    jobject inventory_ref{nullptr};
    jobject entity_data_ref{nullptr};
    jint authorized_slot{-1};
};

struct CpCacheBackup {
    std::uintptr_t slot_addr{0};
    std::uintptr_t original_val{0};
};

std::mutex stealth_mutex;
std::mutex telemetry_mutex;
SharedTelemetryBlock* shared_telemetry = nullptr;
std::uint32_t* watch_test_cell = nullptr;
std::vector<CpCacheBackup> cp_cache_backups;
HolderWatchState holder_watch{};
std::vector<HolderMirrorEntry> holder_mirrors;
std::atomic<std::uint32_t> cp_cache_patch_count{0};
std::atomic<std::uint32_t> jit_stub_bind_count{0};
std::atomic<std::uint32_t> jplis_scrub_count{0};
std::atomic<std::uint32_t> frozen_thread_count{0};

void clear_exc(JNIEnv* jni) {
    if (jni != nullptr && jni->ExceptionCheck()) jni->ExceptionClear();
}

SharedTelemetryBlock* ensure_telemetry_block() {
    std::lock_guard<std::mutex> lock(stealth_mutex);
    if (shared_telemetry == nullptr) {
        void* p = VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (p != nullptr) {
            std::memset(p, 0, 4096);
            shared_telemetry = reinterpret_cast<SharedTelemetryBlock*>(p);
            shared_telemetry->magic = 0x4E4F4354454C4D31ULL;
            shared_telemetry->version = 1U;
        }
    }
    return shared_telemetry;
}

std::uint32_t* ensure_watch_cell() {
    std::lock_guard<std::mutex> lock(stealth_mutex);
    if (watch_test_cell == nullptr) {
        void* p = VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (p != nullptr) {
            std::memset(p, 0, 4096);
            watch_test_cell = reinterpret_cast<std::uint32_t*>(p);
        }
    }
    return watch_test_cell;
}

jobject extract_impl_lookup(JNIEnv* jni) {
    if (jni == nullptr) return nullptr;
    jclass lookup_cls = jni->FindClass("java/lang/invoke/MethodHandles$Lookup");
    if (lookup_cls == nullptr || jni->ExceptionCheck()) {
        clear_exc(jni);
        return nullptr;
    }
    jfieldID fid = jni->GetStaticFieldID(lookup_cls, "IMPL_LOOKUP", "Ljava/lang/invoke/MethodHandles$Lookup;");
    jobject val = (fid != nullptr && !jni->ExceptionCheck())
            ? jni->GetStaticObjectField(lookup_cls, fid) : nullptr;
    jni->DeleteLocalRef(lookup_cls);
    clear_exc(jni);
    return val;
}

jobject extract_internal_unsafe(JNIEnv* jni) {
    if (jni == nullptr) return nullptr;
    jclass unsafe_cls = jni->FindClass("jdk/internal/misc/Unsafe");
    if (unsafe_cls == nullptr || jni->ExceptionCheck()) {
        clear_exc(jni);
        unsafe_cls = jni->FindClass("sun/misc/Unsafe");
    }
    if (unsafe_cls == nullptr || jni->ExceptionCheck()) {
        clear_exc(jni);
        return nullptr;
    }
    jfieldID fid = jni->GetStaticFieldID(unsafe_cls, "theUnsafe", "Ljdk/internal/misc/Unsafe;");
    if (fid == nullptr || jni->ExceptionCheck()) {
        clear_exc(jni);
        fid = jni->GetStaticFieldID(unsafe_cls, "theUnsafe", "Lsun/misc/Unsafe;");
    }
    jobject val = (fid != nullptr && !jni->ExceptionCheck())
            ? jni->GetStaticObjectField(unsafe_cls, fid) : nullptr;
    jni->DeleteLocalRef(unsafe_cls);
    clear_exc(jni);
    return val;
}

jobjectArray list_loaded_classes(JNIEnv* jni, jvmtiEnv* runtime, jobject prefix_obj, jlong max_count) {
    if (jni == nullptr || runtime == nullptr) return nullptr;
    jclass* classes = nullptr;
    jint count = 0;
    if (runtime->GetLoadedClasses(&count, &classes) != JVMTI_ERROR_NONE || classes == nullptr) {
        return nullptr;
    }
    std::string prefix;
    if (prefix_obj != nullptr) {
        const char* raw = jni->GetStringUTFChars(static_cast<jstring>(prefix_obj), nullptr);
        if (raw != nullptr) {
            prefix.assign(raw);
            jni->ReleaseStringUTFChars(static_cast<jstring>(prefix_obj), raw);
        }
        clear_exc(jni);
    }
    const jint limit = (max_count > 0 && max_count < 4096) ? static_cast<jint>(max_count) : 512;
    if (jni->EnsureLocalCapacity(limit + 32) < 0) {
        clear_exc(jni);
        for (jint i = 0; i < count; ++i) {
            if (classes[i] != nullptr) jni->DeleteLocalRef(classes[i]);
        }
        runtime->Deallocate(reinterpret_cast<unsigned char*>(classes));
        return nullptr;
    }
    clear_exc(jni);
    std::vector<jclass> matched;
    matched.reserve(std::min<jint>(count, limit));
    for (jint i = 0; i < count; ++i) {
        if (static_cast<jint>(matched.size()) >= limit) {
            jni->DeleteLocalRef(classes[i]);
            continue;
        }
        if (!prefix.empty()) {
            char* sig = nullptr;
            if (runtime->GetClassSignature(classes[i], &sig, nullptr) == JVMTI_ERROR_NONE && sig != nullptr) {
                const bool ok = (sig[0] == 'L' && std::strncmp(sig + 1, prefix.c_str(), prefix.size()) == 0);
                runtime->Deallocate(reinterpret_cast<unsigned char*>(sig));
                if (!ok) {
                    jni->DeleteLocalRef(classes[i]);
                    continue;
                }
            } else {
                jni->DeleteLocalRef(classes[i]);
                continue;
            }
        }
        matched.push_back(classes[i]);
    }
    jclass class_cls = jni->FindClass("java/lang/Class");
    jobjectArray arr = (class_cls != nullptr)
            ? jni->NewObjectArray(static_cast<jsize>(matched.size()), class_cls, nullptr) : nullptr;
    if (arr != nullptr && !jni->ExceptionCheck()) {
        for (jsize i = 0; i < static_cast<jsize>(matched.size()); ++i) {
            jni->SetObjectArrayElement(arr, i, matched[i]);
        }
    }
    for (jclass c : matched) {
        jni->DeleteLocalRef(c);
    }
    if (class_cls != nullptr) jni->DeleteLocalRef(class_cls);
    runtime->Deallocate(reinterpret_cast<unsigned char*>(classes));
    clear_exc(jni);
    return arr;
}

jbyteArray read_method_bytecode_live(JNIEnv* jni, jvmtiEnv* runtime, jobject executable) {
    if (jni == nullptr || runtime == nullptr || executable == nullptr) return nullptr;
    jmethodID mid = jni->FromReflectedMethod(executable);
    clear_exc(jni);
    if (mid == nullptr) return nullptr;
    jint bc_len = 0;
    unsigned char* bc = nullptr;
    if (runtime->GetBytecodes(mid, &bc_len, &bc) != JVMTI_ERROR_NONE || bc == nullptr || bc_len <= 0) {
        return nullptr;
    }
    jbyteArray out = jni->NewByteArray(bc_len);
    if (out != nullptr && !jni->ExceptionCheck()) {
        jni->SetByteArrayRegion(out, 0, bc_len, reinterpret_cast<const jbyte*>(bc));
    }
    runtime->Deallocate(bc);
    clear_exc(jni);
    return out;
}

jlongArray inspect_method_structs(JNIEnv* jni, jobject executable) {
    if (jni == nullptr || executable == nullptr) return nullptr;
    jmethodID mid = jni->FromReflectedMethod(executable);
    clear_exc(jni);
    if (mid == nullptr) return nullptr;
    const auto hs = hotspot::snapshot_metrics();
    const std::uintptr_t m = hotspot::resolve_method_ptr_from_id(mid);
    if (m == 0) return nullptr;

    std::uintptr_t cm = 0, code = 0, from_compiled = 0, from_interp = 0, verified_ep = 0;
    std::uint16_t code_sz = 0;
    std::int32_t vt_idx = -1;
    if (hs.method_const_offset >= 0) hotspot::read_mem_safe(m + hs.method_const_offset, &cm, sizeof(cm));
    if (cm >= 0x10000 && hs.const_code_size_offset >= 0) {
        hotspot::read_mem_safe(cm + hs.const_code_size_offset, &code_sz, sizeof(code_sz));
    }
    if (hs.method_code_offset >= 0) hotspot::read_mem_safe(m + hs.method_code_offset, &code, sizeof(code));
    if (code >= 0x10000 && hs.cm_verified_entry_offset >= 0) {
        hotspot::read_mem_safe(code + hs.cm_verified_entry_offset, &verified_ep, sizeof(verified_ep));
    }
    if (hs.method_compiled_offset >= 0) {
        hotspot::read_mem_safe(m + hs.method_compiled_offset, &from_compiled, sizeof(from_compiled));
    }
    if (hs.method_interpreted_offset >= 0) {
        hotspot::read_mem_safe(m + hs.method_interpreted_offset, &from_interp, sizeof(from_interp));
    }
    if (hs.method_vtable_index_offset >= 0) {
        hotspot::read_mem_safe(m + hs.method_vtable_index_offset, &vt_idx, sizeof(vt_idx));
    }

    jlong vals[8] = {
        static_cast<jlong>(m),
        static_cast<jlong>(cm),
        static_cast<jlong>(code_sz),
        static_cast<jlong>(code),
        static_cast<jlong>(verified_ep),
        static_cast<jlong>(from_compiled),
        static_cast<jlong>(from_interp),
        static_cast<jlong>(vt_idx)
    };
    jlongArray out = jni->NewLongArray(8);
    if (out != nullptr && !jni->ExceptionCheck()) {
        jni->SetLongArrayRegion(out, 0, 8, vals);
    }
    clear_exc(jni);
    return out;
}

jlongArray inspect_java_thread(JNIEnv* jni, jobject thread_obj) {
    if (jni == nullptr || thread_obj == nullptr) return nullptr;
    jclass thr_cls = jni->FindClass("java/lang/Thread");
    if (thr_cls == nullptr || jni->ExceptionCheck()) {
        clear_exc(jni);
        return nullptr;
    }
    jfieldID eetop_fid = jni->GetFieldID(thr_cls, "eetop", "J");
    const bool is_thread = jni->IsInstanceOf(thread_obj, thr_cls) == JNI_TRUE;
    jni->DeleteLocalRef(thr_cls);
    clear_exc(jni);
    if (!is_thread || eetop_fid == nullptr) return nullptr;

    const jlong eetop = jni->GetLongField(thread_obj, eetop_fid);
    clear_exc(jni);
    const auto jt = static_cast<std::uintptr_t>(eetop);
    if (jt < 0x10000) return nullptr;

    const auto hs = hotspot::snapshot_metrics();
    std::int32_t state = -1;
    std::uintptr_t osthread = 0;
    std::uint32_t os_tid = 0;
    std::uintptr_t pending_exc = 0;
    if (hs.jt_thread_state_offset >= 0) hotspot::read_mem_safe(jt + hs.jt_thread_state_offset, &state, sizeof(state));
    if (hs.jt_osthread_offset >= 0) hotspot::read_mem_safe(jt + hs.jt_osthread_offset, &osthread, sizeof(osthread));
    if (osthread >= 0x10000 && hs.os_thread_id_offset >= 0) {
        hotspot::read_mem_safe(osthread + hs.os_thread_id_offset, &os_tid, sizeof(os_tid));
    }
    if (hs.ts_pending_exc_offset >= 0) hotspot::read_mem_safe(jt + hs.ts_pending_exc_offset, &pending_exc, sizeof(pending_exc));

    jlong vals[5] = {
        eetop,
        static_cast<jlong>(state),
        static_cast<jlong>(osthread),
        static_cast<jlong>(os_tid),
        static_cast<jlong>(pending_exc)
    };
    jlongArray out = jni->NewLongArray(5);
    if (out != nullptr && !jni->ExceptionCheck()) {
        jni->SetLongArrayRegion(out, 0, 5, vals);
    }
    clear_exc(jni);
    return out;
}

jlongArray inspect_klass_info(JNIEnv* jni, jvmtiEnv* runtime, jobject obj_or_cls) {
    if (jni == nullptr || runtime == nullptr || obj_or_cls == nullptr) return nullptr;
    jclass cls_cls = jni->FindClass("java/lang/Class");
    const bool is_class = cls_cls != nullptr && jni->IsInstanceOf(obj_or_cls, cls_cls) == JNI_TRUE;
    if (cls_cls != nullptr) jni->DeleteLocalRef(cls_cls);
    clear_exc(jni);

    jclass cls = is_class ? static_cast<jclass>(jni->NewLocalRef(obj_or_cls)) : jni->GetObjectClass(obj_or_cls);
    if (cls == nullptr) return nullptr;
    const std::uint32_t ck = !is_class ? hotspot::read_compressed_klass(jni, obj_or_cls) : 0U;
    const std::uintptr_t ik = hotspot::resolve_instance_klass(jni, runtime, cls);
    jni->DeleteLocalRef(cls);
    if (ik == 0) return nullptr;

    const auto hs = hotspot::snapshot_metrics();
    std::int32_t lh = 0, fs = 0, oms = 0, vt = 0, cpc_len = 0;
    std::uintptr_t cp = 0, cpc = 0;
    if (hs.klass_layout_helper_offset >= 0) hotspot::read_mem_safe(ik + hs.klass_layout_helper_offset, &lh, sizeof(lh));
    if (hs.ik_nonstatic_field_size_offset >= 0) hotspot::read_mem_safe(ik + hs.ik_nonstatic_field_size_offset, &fs, sizeof(fs));
    if (hs.ik_nonstatic_oop_map_size_offset >= 0) hotspot::read_mem_safe(ik + hs.ik_nonstatic_oop_map_size_offset, &oms, sizeof(oms));
    if (hs.klass_vtable_len_offset >= 0) hotspot::read_mem_safe(ik + hs.klass_vtable_len_offset, &vt, sizeof(vt));
    if (hs.klass_constants_offset >= 0 && hotspot::read_mem_safe(ik + hs.klass_constants_offset, &cp, sizeof(cp)) && cp >= 0x10000) {
        if (hs.cp_cache_offset >= 0 && hotspot::read_mem_safe(cp + hs.cp_cache_offset, &cpc, sizeof(cpc)) && cpc >= 0x10000) {
            if (hs.cpc_length_offset >= 0) hotspot::read_mem_safe(cpc + hs.cpc_length_offset, &cpc_len, sizeof(cpc_len));
        }
    }

    jlong vals[8] = {
        static_cast<jlong>(ck),
        static_cast<jlong>(ik),
        static_cast<jlong>(lh),
        static_cast<jlong>(fs),
        static_cast<jlong>(oms),
        static_cast<jlong>(vt),
        static_cast<jlong>(cpc),
        static_cast<jlong>(cpc_len)
    };
    jlongArray out = jni->NewLongArray(8);
    if (out != nullptr && !jni->ExceptionCheck()) {
        jni->SetLongArrayRegion(out, 0, 8, vals);
    }
    clear_exc(jni);
    return out;
}

jlong patch_cpcache_callsite(JNIEnv* jni, jvmtiEnv* runtime, jclass caller_cls,
        jobject target_exec, jobject replacement_exec, bool restore) {
    if (jni == nullptr || runtime == nullptr || caller_cls == nullptr || target_exec == nullptr) return 0;
    const auto hs = hotspot::snapshot_metrics();
    if (hs.klass_constants_offset < 0 || hs.cp_cache_offset < 0 || hs.cpc_length_offset < 0
            || hs.cpc_entry_f1_offset < 0 || hs.cpc_entry_f2_offset < 0 || hs.cpc_entry_flags_offset < 0
            || hs.cp_cache_size == 0 || hs.cp_cache_entry_size == 0) {
        return 0;
    }

    const std::uintptr_t ik = hotspot::resolve_instance_klass(jni, runtime, caller_cls);
    if (ik == 0) return 0;
    std::uintptr_t cp = 0, cpc = 0;
    if (!hotspot::read_mem_safe(ik + hs.klass_constants_offset, &cp, sizeof(cp)) || cp < 0x10000) return 0;
    if (!hotspot::read_mem_safe(cp + hs.cp_cache_offset, &cpc, sizeof(cpc)) || cpc < 0x10000) return 0;
    std::int32_t len = 0;
    if (!hotspot::read_mem_safe(cpc + hs.cpc_length_offset, &len, sizeof(len)) || len <= 0 || len > 16384) return 0;

    jmethodID target_mid = jni->FromReflectedMethod(target_exec);
    clear_exc(jni);
    const std::uintptr_t target_m = hotspot::resolve_method_ptr_from_id(target_mid);
    if (target_m == 0) return 0;

    std::uintptr_t repl_m = 0;
    if (!restore) {
        if (replacement_exec == nullptr) return 0;
        jmethodID repl_mid = jni->FromReflectedMethod(replacement_exec);
        clear_exc(jni);
        repl_m = hotspot::resolve_method_ptr_from_id(repl_mid);
        if (repl_m == 0 || repl_m == target_m) return 0;
        if (hs.method_const_offset >= 0 && hs.const_params_size_offset >= 0) {
            std::uintptr_t cm_a = 0, cm_b = 0;
            std::uint16_t ps_a = 0xffff, ps_b = 0xffff;
            if (hotspot::read_mem_safe(target_m + hs.method_const_offset, &cm_a, sizeof(cm_a))
                    && hotspot::read_mem_safe(repl_m + hs.method_const_offset, &cm_b, sizeof(cm_b))
                    && cm_a >= 0x10000 && cm_b >= 0x10000
                    && hotspot::read_mem_safe(cm_a + hs.const_params_size_offset, &ps_a, sizeof(ps_a))
                    && hotspot::read_mem_safe(cm_b + hs.const_params_size_offset, &ps_b, sizeof(ps_b))
                    && ps_a != ps_b) {
                return 0;
            }
        }
    }

    const std::uintptr_t base = cpc + static_cast<std::uintptr_t>(hs.cp_cache_size);
    std::lock_guard<std::mutex> lock(stealth_mutex);
    if (restore) {
        jlong restored = 0;
        const std::uintptr_t end = base + static_cast<std::uintptr_t>(len) * hs.cp_cache_entry_size;
        for (auto it = cp_cache_backups.begin(); it != cp_cache_backups.end();) {
            if (it->slot_addr >= base && it->slot_addr < end) {
                if (hotspot::write_mem_safe(it->slot_addr, &it->original_val, sizeof(it->original_val))) {
                    ++restored;
                }
                it = cp_cache_backups.erase(it);
            } else {
                ++it;
            }
        }
        return restored;
    }

    jlong patched = 0;
    for (std::int32_t i = 0; i < len; ++i) {
        const std::uintptr_t entry = base + static_cast<std::uintptr_t>(i) * hs.cp_cache_entry_size;
        std::uintptr_t f1 = 0, f2 = 0, flags = 0;
        if (!hotspot::read_mem_safe(entry + hs.cpc_entry_f1_offset, &f1, sizeof(f1))
                || !hotspot::read_mem_safe(entry + hs.cpc_entry_f2_offset, &f2, sizeof(f2))
                || !hotspot::read_mem_safe(entry + hs.cpc_entry_flags_offset, &flags, sizeof(flags))) {
            continue;
        }
        // In HotSpot CPCacheEntry, _f1 holds Method* for direct calls (invokestatic/invokespecial),
        // and _f2 holds Method* (>= 0x10000) directly for vfinal virtual calls (vs small vtable index).
        if (f1 == target_m) {
            const std::uintptr_t slot = entry + hs.cpc_entry_f1_offset;
            if (hotspot::write_mem_safe(slot, &repl_m, sizeof(repl_m))) {
                cp_cache_backups.push_back({slot, target_m});
                ++patched;
            }
        }
        if (f2 == target_m) {
            const std::uintptr_t slot = entry + hs.cpc_entry_f2_offset;
            if (hotspot::write_mem_safe(slot, &repl_m, sizeof(repl_m))) {
                cp_cache_backups.push_back({slot, target_m});
                ++patched;
            }
        }
    }
    if (patched > 0) cp_cache_patch_count.fetch_add(static_cast<std::uint32_t>(patched), std::memory_order_relaxed);
    return patched;
}

jlong bind_jit_leaf_stub(JNIEnv* jni, jobject method_obj, jint ret_val, jlong mode) {
    if (jni == nullptr || method_obj == nullptr) return 0;
    jmethodID mid = jni->FromReflectedMethod(method_obj);
    clear_exc(jni);
    const std::uintptr_t m = hotspot::resolve_method_ptr_from_id(mid);
    const auto hs = hotspot::snapshot_metrics();
    if (m == 0 || hs.method_compiled_offset < 0) return 0;

    std::uintptr_t stub = 0;
    if (mode == 1) stub = direct_syscall::acquire_leaf_void_stub();
    else if (mode == 2) stub = direct_syscall::acquire_leaf_float_zero_stub();
    else stub = direct_syscall::acquire_leaf_int_stub(ret_val);
    if (stub == 0) return 0;

    // 1. Detach any active compiled nmethod and transition its _state to not_entrant before patching entries.
    std::uintptr_t orig_from_compiled = 0;
    hotspot::read_mem_safe(m + hs.method_compiled_offset, &orig_from_compiled, sizeof(orig_from_compiled));
    std::uintptr_t code = 0, vep = 0, code_end = 0;
    if (hs.method_code_offset >= 0) {
        if (hotspot::read_mem_safe(m + hs.method_code_offset, &code, sizeof(code)) && code >= 0x10000) {
            if (hs.cm_verified_entry_offset >= 0) {
                hotspot::read_mem_safe(code + hs.cm_verified_entry_offset, &vep, sizeof(vep));
            }
            if (vep < 0x10000 && orig_from_compiled >= code && orig_from_compiled < code + 0x10000) {
                vep = orig_from_compiled;
            }
            if (hs.nm_state_offset >= 0) {
                const char not_entrant = 2;
                char cur_state = 0;
                if (hotspot::read_mem_safe(code + hs.nm_state_offset, &cur_state, 1)
                        && (cur_state == 0 || cur_state == 1)) {
                    hotspot::write_mem_safe(code + hs.nm_state_offset, &not_entrant, 1);
                }
            }
            std::uintptr_t null_code = 0;
            hotspot::write_mem_safe(m + hs.method_code_offset, &null_code, sizeof(null_code));
        }
    }
    if (!hotspot::write_mem_safe(m + hs.method_compiled_offset, &stub, sizeof(stub))) {
        return 0;
    }

    // 2. Patch old nmethod::_verified_entry_point prologue as backup for in-flight inline-cache callers.
    if (vep >= 0x10000) {
        const bool end_ok = hs.cb_code_end_offset < 0
                || (hotspot::read_mem_safe(code + hs.cb_code_end_offset, &code_end, sizeof(code_end))
                        && code_end >= vep + 12);
        if (end_ok) {
            unsigned char jmp_stub[12]{};
            jmp_stub[0] = 0x48;  // mov rax, imm64
            jmp_stub[1] = 0xB8;
            std::memcpy(jmp_stub + 2, &stub, sizeof(stub));
            jmp_stub[10] = 0xFF;  // jmp rax
            jmp_stub[11] = 0xE0;

            platform::ScopedSelfProtect auth;
            PVOID prot_base = reinterpret_cast<PVOID>(vep);
            SIZE_T prot_sz = sizeof(jmp_stub);
            ULONG old_prot = 0;
            if (direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz,
                    PAGE_EXECUTE_READWRITE, &old_prot) >= 0) {
                std::memcpy(reinterpret_cast<void*>(vep), jmp_stub, sizeof(jmp_stub));
                FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(vep), sizeof(jmp_stub));
                prot_base = reinterpret_cast<PVOID>(vep);
                prot_sz = sizeof(jmp_stub);
                ULONG dummy = 0;
                direct_syscall::nt_protect_virtual_memory(GetCurrentProcess(), &prot_base, &prot_sz,
                        old_prot, &dummy);
            }
        }
    }

    jit_stub_bind_count.fetch_add(1, std::memory_order_relaxed);
    return static_cast<jlong>(stub);
}

jlong intervene_java_thread(JNIEnv* jni, jvmtiEnv* runtime, jobject thread_obj, jlong action) {
    if (jni == nullptr || runtime == nullptr || thread_obj == nullptr) return -1;
    jvmtiThreadInfo info{};
    bool protected_thread = false;
    if (runtime->GetThreadInfo(static_cast<jthread>(thread_obj), &info) == JVMTI_ERROR_NONE) {
        if (info.name != nullptr) {
            const char* n = info.name;
            protected_thread = (std::strcmp(n, "main") == 0
                    || std::strcmp(n, "Render thread") == 0
                    || std::strcmp(n, "Server thread") == 0
                    || std::strcmp(n, "Attach Listener") == 0
                    || std::strcmp(n, "DestroyJavaVM") == 0
                    || std::strcmp(n, "Notification Thread") == 0
                    || std::strcmp(n, "Common-Cleaner") == 0
                    || std::strcmp(n, "Sound engine") == 0
                    || std::strncmp(n, "Worker-", 7) == 0
                    || std::strncmp(n, "Netty ", 6) == 0
                    || std::strncmp(n, "IO-Worker", 9) == 0
                    || std::strncmp(n, "ForkJoinPool", 12) == 0
                    || std::strncmp(n, "Reference", 9) == 0
                    || std::strncmp(n, "Finalizer", 9) == 0
                    || std::strncmp(n, "Signal", 6) == 0
                    || std::strncmp(n, "Cleaner", 7) == 0
                    || std::strncmp(n, "Log4j", 5) == 0
                    || std::strncmp(n, "AsyncAppender", 13) == 0
                    || std::strncmp(n, "Timer", 5) == 0
                    || std::strncmp(n, "modloading-worker", 17) == 0
                    || std::strncmp(n, "Worldgen-", 9) == 0
                    || std::strncmp(n, "C1 ", 3) == 0
                    || std::strncmp(n, "C2 ", 3) == 0
                    || std::strncmp(n, "GC ", 3) == 0
                    || std::strncmp(n, "G1 ", 3) == 0
                    || std::strncmp(n, "VM ", 3) == 0
                    || std::strncmp(n, "Service ", 8) == 0
                    || std::strncmp(n, "Monitor ", 8) == 0
                    || std::strncmp(n, "Sweeper", 7) == 0
                    || std::strncmp(n, "JFR", 3) == 0);
            runtime->Deallocate(reinterpret_cast<unsigned char*>(info.name));
        }
        if (info.thread_group != nullptr) jni->DeleteLocalRef(info.thread_group);
        if (info.context_class_loader != nullptr) jni->DeleteLocalRef(info.context_class_loader);
    }
    if (protected_thread) return -2;

    if (action == 1 || action == 4) {
        jclass exc_cls = jni->FindClass("java/lang/ThreadDeath");
        if (exc_cls == nullptr) {
            clear_exc(jni);
            exc_cls = jni->FindClass("java/lang/RuntimeException");
        }
        jobject exc = exc_cls != nullptr ? jni->AllocObject(exc_cls) : nullptr;
        if (exc_cls != nullptr) jni->DeleteLocalRef(exc_cls);
        clear_exc(jni);
        if (exc == nullptr) return -3;
        const jvmtiError err = runtime->StopThread(static_cast<jthread>(thread_obj), exc);
        jni->DeleteLocalRef(exc);
        if (err == JVMTI_ERROR_NONE) {
            frozen_thread_count.fetch_add(1, std::memory_order_relaxed);
            return 1;
        }
        return -100LL - err;
    }

    if (action == 2 || action == 3 || action == 5) {
        jvmtiCapabilities cur_caps{};
        const bool has_can_suspend = (runtime->GetCapabilities(&cur_caps) == JVMTI_ERROR_NONE && cur_caps.can_suspend);
        if (action == 2 || action == 3) {
            if (!has_can_suspend) return -7;
            const jvmtiError err = (action == 2)
                    ? runtime->SuspendThread(static_cast<jthread>(thread_obj))
                    : runtime->ResumeThread(static_cast<jthread>(thread_obj));
            return err == JVMTI_ERROR_NONE ? 1 : -100LL - err;
        }
        jclass thr_cls = jni->FindClass("java/lang/Thread");
        jfieldID eetop_fid = thr_cls != nullptr ? jni->GetFieldID(thr_cls, "eetop", "J") : nullptr;
        if (thr_cls != nullptr) jni->DeleteLocalRef(thr_cls);
        clear_exc(jni);
        if (eetop_fid == nullptr) return -4;
        const auto jt = static_cast<std::uintptr_t>(jni->GetLongField(thread_obj, eetop_fid));
        clear_exc(jni);
        const auto hs = hotspot::snapshot_metrics();
        std::uintptr_t osthread = 0;
        std::uint32_t os_tid = 0;
        if (jt < 0x10000 || hs.jt_osthread_offset < 0 || hs.os_thread_id_offset < 0
                || !hotspot::read_mem_safe(jt + hs.jt_osthread_offset, &osthread, sizeof(osthread))
                || osthread < 0x10000
                || !hotspot::read_mem_safe(osthread + hs.os_thread_id_offset, &os_tid, sizeof(os_tid))
                || os_tid == 0 || os_tid == GetCurrentThreadId()) {
            return -5;
        }
        auto read_state = [&]() -> std::int32_t {
            std::int32_t st_val = -1;
            if (hs.jt_thread_state_offset >= 0) {
                hotspot::read_mem_safe(jt + hs.jt_thread_state_offset, &st_val, sizeof(st_val));
            }
            return st_val;
        };
        if (action == 5) {
            const std::uintptr_t sandbox_stub = direct_syscall::acquire_sandbox_sleep_stub();
            if (sandbox_stub == 0) return -8;
            bool suspend_only = false;
            HANDLE h_thr = static_cast<HANDLE>(platform::open_thread_with_dacl_recovery(
                    os_tid, THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME,
                    true, &suspend_only));
            if (h_thr == nullptr) return -6;
            bool hijacked = false;
            for (int attempt = 0; attempt < 5; ++attempt) {
                ULONG prev = 0;
                const LONG s_st = direct_syscall::nt_suspend_thread(h_thr, &prev);
                if (s_st < 0) {
                    CloseHandle(h_thr);
                    return -7;
                }
                if (suspend_only) {
                    hijacked = true;
                    break;
                }
                const std::int32_t st_after = read_state();
                if (st_after == 4 || st_after == 10) {
                    CONTEXT ctx{};
                    ctx.ContextFlags = CONTEXT_CONTROL;
                    if (direct_syscall::nt_get_context_thread(h_thr, &ctx) >= 0 && ctx.Rip != 0) {
                        ctx.Rip = static_cast<DWORD64>(sandbox_stub);
                        if (direct_syscall::nt_set_context_thread(h_thr, &ctx) >= 0) {
                            FlushInstructionCache(GetCurrentProcess(),
                                    reinterpret_cast<LPCVOID>(sandbox_stub), 32);
                            hijacked = true;
                        }
                    }
                    if (prev == 0) {
                        ULONG r_prev = 0;
                        direct_syscall::nt_resume_thread(h_thr, &r_prev);
                    }
                    break;
                }
                if (prev == 0) {
                    ULONG r_prev = 0;
                    direct_syscall::nt_resume_thread(h_thr, &r_prev);
                }
                if (hijacked) break;
                Sleep(2);
            }
            CloseHandle(h_thr);
            if (hijacked) {
                frozen_thread_count.fetch_add(1, std::memory_order_relaxed);
                return static_cast<jlong>(os_tid);
            }
            return -7;
        }
    }
    return 0;
}

jlong audit_and_scrub_jplis(JNIEnv* jni, jvmtiEnv* tag_env, bool scrub) {
    if (jni == nullptr || tag_env == nullptr) return 0;
    jclass inst_cls = jni->FindClass("sun/instrument/InstrumentationImpl");
    if (inst_cls == nullptr || jni->ExceptionCheck()) {
        clear_exc(jni);
        return 0;
    }

    jfieldID agent_fid = jni->GetFieldID(inst_cls, "mNativeAgent", "J");
    jfieldID normal_mgr_fid = jni->GetFieldID(inst_cls, "mTransformerManager", "Lsun/instrument/TransformerManager;");
    jfieldID retx_mgr_fid = jni->GetFieldID(inst_cls, "mRetransfomableTransformerManager", "Lsun/instrument/TransformerManager;");
    jmethodID set_tx_mid = jni->GetMethodID(inst_cls, "setHasTransformers", "(JZ)V");
    jmethodID set_rtx_mid = jni->GetMethodID(inst_cls, "setHasRetransformableTransformers", "(JZ)V");
    clear_exc(jni);

    jclass tm_cls = jni->FindClass("sun/instrument/TransformerManager");
    jfieldID list_fid = tm_cls != nullptr
            ? jni->GetFieldID(tm_cls, "mTransformerList", "[Lsun/instrument/TransformerManager$TransformerInfo;")
            : nullptr;
    if (tm_cls != nullptr) jni->DeleteLocalRef(tm_cls);
    clear_exc(jni);

    constexpr jlong kInstTag = 0x4E4F434A504C4953LL;
    jvmtiHeapCallbacks hc{};
    hc.heap_iteration_callback = [](jlong, jlong, jlong* tag_ptr, jint, void*) -> jint {
        *tag_ptr = kInstTag;
        return JVMTI_VISIT_OBJECTS;
    };
    std::int64_t found_impls = 0;
    std::int64_t verified_envs = 0;
    std::int64_t cleared_entries = 0;
    if (tag_env->IterateThroughHeap(0, inst_cls, &hc, nullptr) == JVMTI_ERROR_NONE) {
        jint cnt = 0;
        jobject* objs = nullptr;
        jlong* tags = nullptr;
        if (tag_env->GetObjectsWithTags(1, &kInstTag, &cnt, &objs, &tags) == JVMTI_ERROR_NONE && objs != nullptr) {
            for (jint i = 0; i < cnt; ++i) {
                jobject impl = objs[i];
                tag_env->SetTag(impl, 0);
                ++found_impls;
                jlong jplis_ptr = agent_fid != nullptr ? jni->GetLongField(impl, agent_fid) : 0;
                clear_exc(jni);
                if (jplis_ptr > 0x10000) {
                    // First field of JPLISAgent (mNormalEnvironment.mJVMTIEnv) points to its jvmtiEnv*.
                    std::uintptr_t embedded_env = 0;
                    if (hotspot::read_mem_safe(static_cast<std::uintptr_t>(jplis_ptr), &embedded_env, sizeof(embedded_env))
                            && embedded_env > 0x10000) {
                        std::uintptr_t fn_tbl = 0;
                        if (hotspot::read_mem_safe(embedded_env, &fn_tbl, sizeof(fn_tbl)) && fn_tbl > 0x10000) {
                            ++verified_envs;
                        }
                    }
                }
                if (scrub) {
                    auto scrub_mgr = [&](jfieldID mgr_fid) -> jlong {
                        if (mgr_fid == nullptr || list_fid == nullptr) return 0;
                        jobject mgr = jni->GetObjectField(impl, mgr_fid);
                        if (mgr == nullptr || jni->ExceptionCheck()) {
                            if (mgr != nullptr) jni->DeleteLocalRef(mgr);
                            clear_exc(jni);
                            return 0;
                        }
                        jlong hits = 0;
                        jobject arr_obj = jni->GetObjectField(mgr, list_fid);
                        if (arr_obj != nullptr && !jni->ExceptionCheck()) {
                            auto arr = static_cast<jobjectArray>(arr_obj);
                            const jsize n = jni->GetArrayLength(arr);
                            for (jsize idx = 0; idx < n; ++idx) {
                                jni->SetObjectArrayElement(arr, idx, nullptr);
                                ++hits;
                            }
                        }
                        if (arr_obj != nullptr) jni->DeleteLocalRef(arr_obj);
                        jni->DeleteLocalRef(mgr);
                        clear_exc(jni);
                        return hits;
                    };
                    const jlong c1 = scrub_mgr(normal_mgr_fid);
                    const jlong c2 = scrub_mgr(retx_mgr_fid);
                    cleared_entries += c1 + c2;
                    if (c1 > 0 && set_tx_mid != nullptr && jplis_ptr > 0) {
                        jni->CallVoidMethod(impl, set_tx_mid, jplis_ptr, JNI_FALSE);
                    }
                    if (c2 > 0 && set_rtx_mid != nullptr && jplis_ptr > 0) {
                        jni->CallVoidMethod(impl, set_rtx_mid, jplis_ptr, JNI_FALSE);
                    }
                    clear_exc(jni);
                }
                jni->DeleteLocalRef(impl);
            }
            tag_env->Deallocate(reinterpret_cast<unsigned char*>(objs));
            if (tags != nullptr) tag_env->Deallocate(reinterpret_cast<unsigned char*>(tags));
        }
    }
    jni->DeleteLocalRef(inst_cls);
    clear_exc(jni);
    if (cleared_entries > 0) {
        jplis_scrub_count.fetch_add(static_cast<std::uint32_t>(cleared_entries), std::memory_order_relaxed);
    }
    return ((found_impls & 0xffffLL) << 32) | ((verified_envs & 0xffffLL) << 16) | (cleared_entries & 0xffffLL);
}

jlong redefine_class_bytes(JNIEnv* jni, jvmtiEnv* runtime, jvmtiEnv* late_guard, jclass target_cls, jbyteArray bytes) {
    jvmtiEnv* env = runtime;
    if (late_guard != nullptr) {
        jvmtiCapabilities caps{};
        if (late_guard->GetCapabilities(&caps) == JVMTI_ERROR_NONE && caps.can_redefine_classes) {
            env = late_guard;
        }
    }
    if (env == nullptr) env = late_guard;
    if (jni == nullptr || env == nullptr || target_cls == nullptr || bytes == nullptr) return -1;
    jboolean modifiable = JNI_FALSE;
    if (env->IsModifiableClass(target_cls, &modifiable) != JVMTI_ERROR_NONE || modifiable != JNI_TRUE) {
        return -2;
    }
    const jint len = jni->GetArrayLength(bytes);
    if (len < 16 || len > 4 * 1024 * 1024) return -3;
    std::vector<unsigned char> buf(static_cast<std::size_t>(len));
    jni->GetByteArrayRegion(bytes, 0, len, reinterpret_cast<jbyte*>(buf.data()));
    clear_exc(jni);
    jvmtiClassDefinition def{target_cls, len, buf.data()};
    const jvmtiError err = env->RedefineClasses(1, &def);
    clear_exc(jni);
    return err == JVMTI_ERROR_NONE ? 0 : -100LL - err;
}

void clear_holder_watch_refs_locked(JNIEnv* jni) {
    if (jni != nullptr) {
        if (holder_watch.target_ref != nullptr) jni->DeleteGlobalRef(holder_watch.target_ref);
        if (holder_watch.field_cls_ref != nullptr) jni->DeleteGlobalRef(holder_watch.field_cls_ref);
        if (holder_watch.expected_obj_ref != nullptr) jni->DeleteGlobalRef(holder_watch.expected_obj_ref);
    }
    holder_watch = HolderWatchState{};
}

jlong resolve_watch_word_and_addr(JNIEnv* jni, jobject target_ref, jfieldID fid, jlong field_offset,
        bool is_ref, jobject expected_obj, jlong expected_raw,
        std::uintptr_t* out_addr, std::uint64_t* out_word) {
    std::uintptr_t oop = 0;
    if (!hotspot::read_mem_safe(reinterpret_cast<std::uintptr_t>(target_ref), &oop, sizeof(oop))
            || oop < 0x10000) {
        return -2;
    }
    const std::uintptr_t addr = oop + static_cast<std::uintptr_t>(field_offset);
    std::uint64_t exp_word = static_cast<std::uint64_t>(expected_raw);
    if (is_ref) {
        if (expected_obj != nullptr && fid != nullptr) {
            jobject cur = jni->GetObjectField(target_ref, fid);
            if (cur == nullptr || jni->IsSameObject(cur, expected_obj) != JNI_TRUE) {
                jni->SetObjectField(target_ref, fid, expected_obj);
            }
            if (cur != nullptr) jni->DeleteLocalRef(cur);
            clear_exc(jni);
            std::uint32_t coop = 0;
            if (!hotspot::read_mem_safe(addr, &coop, sizeof(coop)) || coop == 0) return -3;
            exp_word = coop;
        } else {
            exp_word = 0;
        }
    }
    *out_addr = addr;
    *out_word = exp_word;
    return 0;
}

jlong arm_or_refresh_holder_field_watch(JNIEnv* jni, jobject target_obj, jobject field_obj,
        jobject expected_obj, jlong field_offset, jlong expected_raw) {
    if (jni == nullptr) return -1;
    // Disarm path
    if (field_offset == 0 && target_obj == nullptr) {
        {
            std::lock_guard<std::mutex> lock(stealth_mutex);
            clear_holder_watch_refs_locked(jni);
        }
        platform::disarm_holder_watchpoint();
        return 0;
    }

    // GC-refresh path
    if (target_obj == nullptr && field_offset < 0) {
        for (int attempt = 0; attempt < 3; ++attempt) {
            std::uintptr_t addr = 0;
            std::uint64_t exp_word = 0;
            std::uint8_t width = 4;
            std::uint64_t cur_epoch = 0;
            {
                std::lock_guard<std::mutex> lock(stealth_mutex);
                if (!holder_watch.active || holder_watch.target_ref == nullptr) return 0;
                cur_epoch = platform::get_gc_epoch();
                if (!platform::holder_watchpoint_needs_rearm() && cur_epoch == holder_watch.armed_gc_epoch) {
                    return 2;
                }
                if (platform::is_gc_in_progress()) return 3;
                const jlong rc = resolve_watch_word_and_addr(jni, holder_watch.target_ref, holder_watch.field_id,
                        holder_watch.field_offset, holder_watch.is_ref_field, holder_watch.expected_obj_ref,
                        holder_watch.expected_raw, &addr, &exp_word);
                if (rc != 0) return rc;
                width = holder_watch.width;
            }
            if (platform::arm_holder_watchpoint(addr, exp_word, width, cur_epoch)) {
                std::lock_guard<std::mutex> lock(stealth_mutex);
                if (holder_watch.active) {
                    holder_watch.armed_gc_epoch = cur_epoch;
                }
                return platform::is_gc_in_progress() ? 3 : 1;
            }
        }
        return -4;
    }

    if (target_obj == nullptr || field_offset < 8 || field_offset > 4096) return -1;

    jobject target_gref = jni->NewGlobalRef(target_obj);
    if (target_gref == nullptr) {
        clear_exc(jni);
        return -5;
    }
    jobject exp_gref = expected_obj != nullptr ? jni->NewGlobalRef(expected_obj) : nullptr;
    if (expected_obj != nullptr && exp_gref == nullptr) {
        jni->DeleteGlobalRef(target_gref);
        clear_exc(jni);
        return -5;
    }

    jfieldID fid = nullptr;
    jobject decl_cls_gref = nullptr;
    if (field_obj != nullptr) {
        fid = jni->FromReflectedField(field_obj);
        jclass obj_cls = jni->GetObjectClass(target_obj);
        if (obj_cls != nullptr) {
            decl_cls_gref = jni->NewGlobalRef(obj_cls);
            jni->DeleteLocalRef(obj_cls);
        }
        clear_exc(jni);
    }

    const bool is_ref = (exp_gref != nullptr) || (fid != nullptr && expected_raw == -1LL);
    std::uint64_t armed_epoch = 0;
    bool armed = false;
    jlong last_rc = 0;
    for (int attempt = 0; attempt < 3; ++attempt) {
        const std::uint64_t cur_epoch = platform::get_gc_epoch();
        if (platform::is_gc_in_progress()) {
            last_rc = -6;
            break;
        }
        std::uintptr_t addr = 0;
        std::uint64_t exp_word = 0;
        last_rc = resolve_watch_word_and_addr(jni, target_gref, fid, field_offset,
                is_ref, exp_gref, expected_raw, &addr, &exp_word);
        if (last_rc != 0) break;
        if (platform::arm_holder_watchpoint(addr, exp_word, 4, cur_epoch)) {
            armed_epoch = cur_epoch;
            armed = true;
            break;
        }
        last_rc = -6;
    }
    if (!armed) {
        jni->DeleteGlobalRef(target_gref);
        if (exp_gref != nullptr) jni->DeleteGlobalRef(exp_gref);
        if (decl_cls_gref != nullptr) jni->DeleteGlobalRef(decl_cls_gref);
        return last_rc != 0 ? last_rc : -6;
    }

    {
        std::lock_guard<std::mutex> lock(stealth_mutex);
        clear_holder_watch_refs_locked(jni);
        holder_watch.target_ref = target_gref;
        holder_watch.field_cls_ref = decl_cls_gref;
        holder_watch.field_id = fid;
        holder_watch.field_offset = field_offset;
        holder_watch.expected_raw = expected_raw;
        holder_watch.expected_obj_ref = exp_gref;
        holder_watch.width = 4;
        holder_watch.is_ref_field = is_ref;
        holder_watch.armed_gc_epoch = armed_epoch;
        holder_watch.active = true;
    }
    return 1;
}

bool is_protected_purge_sig(const char* sig) {
    if (sig == nullptr || *sig == '\0') return true;
    if (std::strcmp(sig, "Ljava/lang/ThreadLocal$ThreadLocalMap$Entry;") == 0) return false;
    static constexpr const char* kProtected[] = {
        "Ljava/lang/", "Ljava/util/", "Ljava/nio/", "Ljava/io/", "Ljava/net/",
        "Ljavax/", "Lsun/", "Ljdk/", "Lcom/sun/",
        "Lit/unimi/", "Lcom/google/",
        "Lnet/minecraft/", "Lnet/minecraftforge/", "Lcom/mojang/", "Lcpw/mods/", "Lnet/minecrell/",
        "Lorg/apache/", "Lorg/slf4j/", "Lorg/spongepowered/", "Lorg/lwjgl/", "Lorg/objectweb/", "Lorg/junit/",
        "Lio/netty/", "Lscorn/noc/"
    };
    for (const char* k : kProtected) {
        if (std::strncmp(sig, k, std::strlen(k)) == 0) return true;
    }
    return false;
}

bool is_safe_purge_array_sig(const char* sig) {
    if (sig == nullptr || sig[0] != '[' || sig[1] != 'L') return false;
    // Never null-punch [Ljava/lang/Object; (ArrayList/FastUtil backing arrays) or engine/library arrays.
    return !is_protected_purge_sig(sig + 1);
}

bool is_purge_snapshot_sig(const char* sig) {
    if (sig == nullptr) return false;
    static constexpr const char* kSigs[] = {
        "Lnet/minecraft/world/entity/Entity;",
        "Lnet/minecraft/world/entity/EntityType;",
        "Lnet/minecraft/world/level/Level;",
        "Lnet/minecraft/server/level/ServerLevel;",
        "Lnet/minecraft/client/multiplayer/ClientLevel;",
        "Lnet/minecraft/nbt/CompoundTag;",
        "Lnet/minecraft/world/phys/Vec3;",
        "Lorg/joml/Vector3f;",
        "Ljava/util/UUID;",
        "Ljava/lang/String;",
        "[J",
        "[I"
    };
    for (const char* s : kSigs) {
        if (std::strcmp(sig, s) == 0) return true;
    }
    return false;
}

jlong purge_oop_references(JNIEnv* jni, jvmtiEnv* tag_env, jobject target) {
    if (jni == nullptr || tag_env == nullptr || target == nullptr) return 0;
    static std::mutex purge_mutex;
    std::lock_guard<std::mutex> purge_lock(purge_mutex);
    constexpr jlong kPurgeTargetTag = 0x4E4F435055524731LL;
    constexpr jlong kPurgeRefTag = 0x4E4F435055524732LL;
    constexpr jlong kPurgeThreadTag = 0x4E4F435055524733LL;
    jlong prev_target_tag = 0;
    const jvmtiError get_tag_err = tag_env->GetTag(target, &prev_target_tag);
    if (get_tag_err != JVMTI_ERROR_NONE) return -1;
    if (tag_env->SetTag(target, kPurgeTargetTag) != JVMTI_ERROR_NONE) return -1;

    jvmtiHeapCallbacks hc{};
    hc.heap_reference_callback = [](jvmtiHeapReferenceKind ref_kind, const jvmtiHeapReferenceInfo*,
            jlong, jlong, jlong, jlong* tag_ptr, jlong* referrer_tag_ptr, jint, void*) -> jint {
        if (tag_ptr != nullptr && *tag_ptr == kPurgeTargetTag
                && referrer_tag_ptr != nullptr && *referrer_tag_ptr == 0) {
            if (ref_kind == JVMTI_HEAP_REFERENCE_FIELD
                    || ref_kind == JVMTI_HEAP_REFERENCE_STATIC_FIELD
                    || ref_kind == JVMTI_HEAP_REFERENCE_ARRAY_ELEMENT) {
                *referrer_tag_ptr = kPurgeRefTag;
            } else if (ref_kind == JVMTI_HEAP_REFERENCE_STACK_LOCAL
                    || ref_kind == JVMTI_HEAP_REFERENCE_JNI_LOCAL
                    || ref_kind == JVMTI_HEAP_REFERENCE_THREAD) {
                *referrer_tag_ptr = kPurgeThreadTag;
            }
        }
        return JVMTI_VISIT_OBJECTS;
    };
    const jvmtiError fr_err = tag_env->FollowReferences(0, nullptr, nullptr, &hc, nullptr);
    tag_env->SetTag(target, prev_target_tag);
    if (fr_err != JVMTI_ERROR_NONE) return -2;

    {
        jint tcnt = 0;
        jobject* tobjs = nullptr;
        const jlong qtt = kPurgeThreadTag;
        if (tag_env->GetObjectsWithTags(1, &qtt, &tcnt, &tobjs, nullptr) == JVMTI_ERROR_NONE && tobjs != nullptr) {
            jclass thr_cls = jni->FindClass("java/lang/Thread");
            jmethodID get_name = thr_cls != nullptr
                    ? jni->GetMethodID(thr_cls, "getName", "()Ljava/lang/String;") : nullptr;
            clear_exc(jni);
            for (jint ti = 0; ti < tcnt; ++ti) {
                jobject tobj = tobjs[ti];
                if (tobj == nullptr) continue;
                tag_env->SetTag(tobj, 0);
                if (thr_cls != nullptr && get_name != nullptr && jni->IsInstanceOf(tobj, thr_cls) == JNI_TRUE) {
                    auto jname = static_cast<jstring>(jni->CallObjectMethod(tobj, get_name));
                    bool prot = true;
                    if (!jni->ExceptionCheck() && jname != nullptr) {
                        const char* cname = jni->GetStringUTFChars(jname, nullptr);
                        if (cname != nullptr) {
                            prot = std::strcmp(cname, "main") == 0 || std::strcmp(cname, "Render thread") == 0
                                    || std::strcmp(cname, "Server thread") == 0
                                    || std::strcmp(cname, "Attach Listener") == 0
                                    || std::strcmp(cname, "DestroyJavaVM") == 0
                                    || std::strcmp(cname, "Notification Thread") == 0
                                    || std::strcmp(cname, "Common-Cleaner") == 0
                                    || std::strcmp(cname, "Sound engine") == 0
                                    || std::strncmp(cname, "Worker-", 7) == 0
                                    || std::strncmp(cname, "Netty ", 6) == 0
                                    || std::strncmp(cname, "IO-Worker", 9) == 0
                                    || std::strncmp(cname, "ForkJoinPool", 12) == 0
                                    || std::strncmp(cname, "Reference", 9) == 0
                                    || std::strncmp(cname, "Finalizer", 9) == 0
                                    || std::strncmp(cname, "Signal", 6) == 0
                                    || std::strncmp(cname, "Cleaner", 7) == 0
                                    || std::strncmp(cname, "Log4j", 5) == 0
                                    || std::strncmp(cname, "AsyncAppender", 13) == 0
                                    || std::strncmp(cname, "Timer", 5) == 0
                                    || std::strncmp(cname, "modloading-worker", 17) == 0
                                    || std::strncmp(cname, "Worldgen-", 9) == 0
                                    || std::strncmp(cname, "C1 ", 3) == 0
                                    || std::strncmp(cname, "C2 ", 3) == 0
                                    || std::strncmp(cname, "GC ", 3) == 0
                                    || std::strncmp(cname, "G1 ", 3) == 0
                                    || std::strncmp(cname, "VM ", 3) == 0
                                    || std::strncmp(cname, "Service ", 8) == 0
                                    || std::strncmp(cname, "Monitor ", 8) == 0
                                    || std::strncmp(cname, "Sweeper", 7) == 0
                                    || std::strncmp(cname, "JFR", 3) == 0;
                            jni->ReleaseStringUTFChars(jname, cname);
                        }
                        jni->DeleteLocalRef(jname);
                    }
                    clear_exc(jni);
                    if (!prot) {
                        detail::record_rogue_thread_candidate(jni, tobj);
                    }
                }
                jni->DeleteLocalRef(tobj);
            }
            if (thr_cls != nullptr) jni->DeleteLocalRef(thr_cls);
            tag_env->Deallocate(reinterpret_cast<unsigned char*>(tobjs));
        }
    }

    jint cnt = 0;
    jobject* objs = nullptr;
    jlong* tags = nullptr;
    if (tag_env->GetObjectsWithTags(1, &kPurgeRefTag, &cnt, &objs, &tags) != JVMTI_ERROR_NONE
            || objs == nullptr) {
        return 0;
    }

    jclass target_cls = jni->GetObjectClass(target);
    clear_exc(jni);
    std::string target_sig;
    std::string target_pkg_sig;
    bool track_holders = false;
    if (target_cls != nullptr) {
        char* raw_tsig = nullptr;
        if (tag_env->GetClassSignature(target_cls, &raw_tsig, nullptr) == JVMTI_ERROR_NONE && raw_tsig != nullptr) {
            target_sig = raw_tsig;
            tag_env->Deallocate(reinterpret_cast<unsigned char*>(raw_tsig));
            track_holders = !is_protected_purge_sig(target_sig.c_str());
            if (track_holders) {
                const std::size_t s1 = target_sig.find('/');
                if (s1 != std::string::npos) {
                    const std::size_t s2 = target_sig.find('/', s1 + 1);
                    if (s2 != std::string::npos) {
                        target_pkg_sig = target_sig.substr(0, s2 + 1);
                    }
                }
            }
        }
    }

    std::vector<jclass> discovered_holders;
    auto add_discovered_holder = [&](jclass holder_cls) {
        if (!track_holders || holder_cls == nullptr || target_cls == nullptr) return;
        if (discovered_holders.size() >= 32) return;
        if (jni->IsSameObject(holder_cls, target_cls) == JNI_TRUE) return;
        for (jclass existing : discovered_holders) {
            if (jni->IsSameObject(existing, holder_cls) == JNI_TRUE) return;
        }
        auto ref = static_cast<jclass>(jni->NewLocalRef(holder_cls));
        if (ref != nullptr) {
            discovered_holders.push_back(ref);
        }
    };

    jclass class_cls = jni->FindClass("java/lang/Class");
    clear_exc(jni);
    jlong cleared = 0;
    for (jint i = 0; i < cnt; ++i) {
        jobject ref_obj = objs[i];
        tag_env->SetTag(ref_obj, 0);
        if (i >= 512 || class_cls == nullptr) {
            jni->DeleteLocalRef(ref_obj);
            continue;
        }

        if (jni->IsInstanceOf(ref_obj, class_cls) == JNI_TRUE) {
            auto static_cls = static_cast<jclass>(ref_obj);
            char* cls_sig = nullptr;
            if (tag_env->GetClassSignature(static_cls, &cls_sig, nullptr) == JVMTI_ERROR_NONE && cls_sig != nullptr) {
                const bool prot = is_protected_purge_sig(cls_sig);
                tag_env->Deallocate(reinterpret_cast<unsigned char*>(cls_sig));
                if (!prot) {
                    jint fcnt = 0;
                    jfieldID* fids = nullptr;
                    jlong static_cleared = 0;
                    if (tag_env->GetClassFields(static_cls, &fcnt, &fids) == JVMTI_ERROR_NONE && fids != nullptr) {
                        for (jint fi = 0; fi < fcnt; ++fi) {
                            jint mods = 0;
                            char* fname = nullptr;
                            char* fsig = nullptr;
                            if (tag_env->GetFieldModifiers(static_cls, fids[fi], &mods) == JVMTI_ERROR_NONE
                                    && (mods & 0x0008) != 0
                                    && tag_env->GetFieldName(static_cls, fids[fi], &fname, &fsig, nullptr) == JVMTI_ERROR_NONE) {
                                if (fsig != nullptr && (fsig[0] == 'L' || fsig[0] == '[')) {
                                    jobject val = jni->GetStaticObjectField(static_cls, fids[fi]);
                                    if (!jni->ExceptionCheck() && val != nullptr && jni->IsSameObject(val, target) == JNI_TRUE) {
                                        jni->SetStaticObjectField(static_cls, fids[fi], nullptr);
                                        if (!jni->ExceptionCheck()) {
                                            ++cleared;
                                            ++static_cleared;
                                        }
                                    }
                                    if (val != nullptr) jni->DeleteLocalRef(val);
                                    clear_exc(jni);
                                }
                            }
                            if (fname != nullptr) tag_env->Deallocate(reinterpret_cast<unsigned char*>(fname));
                            if (fsig != nullptr) tag_env->Deallocate(reinterpret_cast<unsigned char*>(fsig));
                        }
                        tag_env->Deallocate(reinterpret_cast<unsigned char*>(fids));
                    }
                    if (static_cleared > 0) {
                        add_discovered_holder(static_cls);
                    }
                }
            }
            jni->DeleteLocalRef(ref_obj);
            continue;
        }

        jclass obj_cls = jni->GetObjectClass(ref_obj);
        if (obj_cls == nullptr || jni->ExceptionCheck()) {
            clear_exc(jni);
            if (obj_cls != nullptr) jni->DeleteLocalRef(obj_cls);
            jni->DeleteLocalRef(ref_obj);
            continue;
        }
        char* obj_sig = nullptr;
        if (tag_env->GetClassSignature(obj_cls, &obj_sig, nullptr) == JVMTI_ERROR_NONE && obj_sig != nullptr) {
            if (is_safe_purge_array_sig(obj_sig)) {
                auto arr = static_cast<jobjectArray>(ref_obj);
                const jsize len = jni->GetArrayLength(arr);
                const jsize limit = std::min<jsize>(len, 8192);
                for (jsize idx = 0; idx < limit; ++idx) {
                    jobject elem = jni->GetObjectArrayElement(arr, idx);
                    if (!jni->ExceptionCheck() && elem != nullptr && jni->IsSameObject(elem, target) == JNI_TRUE) {
                        jni->SetObjectArrayElement(arr, idx, nullptr);
                        if (!jni->ExceptionCheck()) ++cleared;
                    }
                    if (elem != nullptr) jni->DeleteLocalRef(elem);
                    clear_exc(jni);
                }
            } else if (std::strcmp(obj_sig, "Ljava/util/concurrent/atomic/AtomicReference;") == 0) {
                jmethodID mid_get = jni->GetMethodID(obj_cls, "get", "()Ljava/lang/Object;");
                jmethodID mid_cas = jni->GetMethodID(obj_cls, "compareAndSet", "(Ljava/lang/Object;Ljava/lang/Object;)Z");
                clear_exc(jni);
                if (mid_get != nullptr && mid_cas != nullptr) {
                    jobject val = jni->CallObjectMethod(ref_obj, mid_get);
                    if (!jni->ExceptionCheck() && val != nullptr && jni->IsSameObject(val, target) == JNI_TRUE) {
                        if (jni->CallBooleanMethod(ref_obj, mid_cas, val, nullptr) == JNI_TRUE && !jni->ExceptionCheck()) {
                            ++cleared;
                        }
                    }
                    if (val != nullptr) jni->DeleteLocalRef(val);
                    clear_exc(jni);
                }
            } else if (std::strcmp(obj_sig, "Ljava/util/concurrent/atomic/AtomicReferenceArray;") == 0) {
                jmethodID mid_len = jni->GetMethodID(obj_cls, "length", "()I");
                jmethodID mid_get = jni->GetMethodID(obj_cls, "get", "(I)Ljava/lang/Object;");
                jmethodID mid_cas = jni->GetMethodID(obj_cls, "compareAndSet", "(ILjava/lang/Object;Ljava/lang/Object;)Z");
                clear_exc(jni);
                if (mid_len != nullptr && mid_get != nullptr && mid_cas != nullptr) {
                    const jint len = jni->CallIntMethod(ref_obj, mid_len);
                    if (!jni->ExceptionCheck() && len > 0) {
                        const jint limit = std::min<jint>(len, 8192);
                        for (jint idx = 0; idx < limit; ++idx) {
                            jobject elem = jni->CallObjectMethod(ref_obj, mid_get, idx);
                            if (!jni->ExceptionCheck() && elem != nullptr && jni->IsSameObject(elem, target) == JNI_TRUE) {
                                if (jni->CallBooleanMethod(ref_obj, mid_cas, idx, elem, nullptr) == JNI_TRUE
                                        && !jni->ExceptionCheck()) {
                                    ++cleared;
                                }
                            }
                            if (elem != nullptr) jni->DeleteLocalRef(elem);
                            clear_exc(jni);
                        }
                    }
                    clear_exc(jni);
                }
            } else if (std::strcmp(obj_sig, "Ljava/lang/ref/WeakReference;") == 0
                    || std::strcmp(obj_sig, "Ljava/lang/ref/SoftReference;") == 0) {
                jmethodID mid_get = jni->GetMethodID(obj_cls, "get", "()Ljava/lang/Object;");
                jmethodID mid_clear = jni->GetMethodID(obj_cls, "clear", "()V");
                clear_exc(jni);
                if (mid_get != nullptr && mid_clear != nullptr) {
                    jobject val = jni->CallObjectMethod(ref_obj, mid_get);
                    if (!jni->ExceptionCheck() && val != nullptr && jni->IsSameObject(val, target) == JNI_TRUE) {
                        jni->CallVoidMethod(ref_obj, mid_clear);
                        if (!jni->ExceptionCheck()) ++cleared;
                    }
                    if (val != nullptr) jni->DeleteLocalRef(val);
                    clear_exc(jni);
                }
            } else if (track_holders && (std::strcmp(obj_sig, "Ljava/util/HashMap$Node;") == 0
                    || std::strcmp(obj_sig, "Ljava/util/LinkedHashMap$Entry;") == 0
                    || std::strcmp(obj_sig, "Ljava/util/concurrent/ConcurrentHashMap$Node;") == 0)) {
                const char* val_field_name =
                        std::strcmp(obj_sig, "Ljava/util/concurrent/ConcurrentHashMap$Node;") == 0
                        ? "val" : "value";
                jfieldID fid_val = jni->GetFieldID(obj_cls, val_field_name, "Ljava/lang/Object;");
                clear_exc(jni);
                if (fid_val != nullptr) {
                    jobject val = jni->GetObjectField(ref_obj, fid_val);
                    if (!jni->ExceptionCheck() && val != nullptr && jni->IsSameObject(val, target) == JNI_TRUE) {
                        jni->SetObjectField(ref_obj, fid_val, nullptr);
                        if (!jni->ExceptionCheck()) ++cleared;
                    }
                    if (val != nullptr) jni->DeleteLocalRef(val);
                    clear_exc(jni);
                }
            } else if (!is_protected_purge_sig(obj_sig)) {
                jclass walk_cls = static_cast<jclass>(jni->NewLocalRef(obj_cls));
                bool any_inst_cleared = false;
                for (int depth = 0; depth < 6 && walk_cls != nullptr; ++depth) {
                    char* walk_sig = nullptr;
                    bool stop_walk = true;
                    if (tag_env->GetClassSignature(walk_cls, &walk_sig, nullptr) == JVMTI_ERROR_NONE && walk_sig != nullptr) {
                        stop_walk = is_protected_purge_sig(walk_sig);
                        tag_env->Deallocate(reinterpret_cast<unsigned char*>(walk_sig));
                    }
                    if (stop_walk) {
                        jni->DeleteLocalRef(walk_cls);
                        break;
                    }
                    jint fcnt = 0;
                    jfieldID* fids = nullptr;
                    jlong local_cleared = 0;
                    if (tag_env->GetClassFields(walk_cls, &fcnt, &fids) == JVMTI_ERROR_NONE && fids != nullptr) {
                        for (jint fi = 0; fi < fcnt; ++fi) {
                            jint mods = 0;
                            char* fname = nullptr;
                            char* fsig = nullptr;
                            if (tag_env->GetFieldModifiers(walk_cls, fids[fi], &mods) == JVMTI_ERROR_NONE
                                    && (mods & 0x0008) == 0
                                    && tag_env->GetFieldName(walk_cls, fids[fi], &fname, &fsig, nullptr) == JVMTI_ERROR_NONE) {
                                if (fsig != nullptr && (fsig[0] == 'L' || fsig[0] == '[')) {
                                    jobject val = jni->GetObjectField(ref_obj, fids[fi]);
                                    if (!jni->ExceptionCheck() && val != nullptr && jni->IsSameObject(val, target) == JNI_TRUE) {
                                        jni->SetObjectField(ref_obj, fids[fi], nullptr);
                                        if (!jni->ExceptionCheck()) {
                                            ++cleared;
                                            ++local_cleared;
                                        }
                                    }
                                    if (val != nullptr) jni->DeleteLocalRef(val);
                                    clear_exc(jni);
                                }
                            }
                            if (fname != nullptr) tag_env->Deallocate(reinterpret_cast<unsigned char*>(fname));
                            if (fsig != nullptr) tag_env->Deallocate(reinterpret_cast<unsigned char*>(fsig));
                        }
                        if (local_cleared > 0) {
                            any_inst_cleared = true;
                            for (jint fi = 0; fi < fcnt; ++fi) {
                                jint mods = 0;
                                char* fsig = nullptr;
                                if (tag_env->GetFieldModifiers(walk_cls, fids[fi], &mods) == JVMTI_ERROR_NONE
                                        && (mods & 0x0008) == 0
                                        && tag_env->GetFieldName(walk_cls, fids[fi], nullptr, &fsig, nullptr) == JVMTI_ERROR_NONE) {
                                    if (fsig != nullptr && is_purge_snapshot_sig(fsig)) {
                                        jni->SetObjectField(ref_obj, fids[fi], nullptr);
                                        clear_exc(jni);
                                    }
                                }
                                if (fsig != nullptr) tag_env->Deallocate(reinterpret_cast<unsigned char*>(fsig));
                            }
                        }
                        tag_env->Deallocate(reinterpret_cast<unsigned char*>(fids));
                    }
                    jclass super_cls = jni->GetSuperclass(walk_cls);
                    jni->DeleteLocalRef(walk_cls);
                    walk_cls = super_cls;
                    if (jni->ExceptionCheck()) {
                        clear_exc(jni);
                        if (walk_cls != nullptr) jni->DeleteLocalRef(walk_cls);
                        walk_cls = nullptr;
                    }
                }
                if (any_inst_cleared) {
                    add_discovered_holder(obj_cls);
                }
            }
            tag_env->Deallocate(reinterpret_cast<unsigned char*>(obj_sig));
        }
        jni->DeleteLocalRef(obj_cls);
        jni->DeleteLocalRef(ref_obj);
    }
    if (class_cls != nullptr) jni->DeleteLocalRef(class_cls);
    tag_env->Deallocate(reinterpret_cast<unsigned char*>(objs));
    if (tags != nullptr) tag_env->Deallocate(reinterpret_cast<unsigned char*>(tags));

    // Dynamic discovery: neutralize companion entity getters/factories and bound custom renderers on discovered holders.
    if (track_holders && !discovered_holders.empty()) {
        jclass entity_renderer_cls = jni->FindClass("net/minecraft/client/renderer/entity/EntityRenderer");
        clear_exc(jni);
        for (jclass holder_cls : discovered_holders) {
            char* hsig = nullptr;
            std::string holder_sig;
            if (tag_env->GetClassSignature(holder_cls, &hsig, nullptr) == JVMTI_ERROR_NONE && hsig != nullptr) {
                holder_sig = hsig;
                tag_env->Deallocate(reinterpret_cast<unsigned char*>(hsig));
            }
            if (!holder_sig.empty() && !is_protected_purge_sig(holder_sig.c_str())) {
                const bool same_pkg = !target_pkg_sig.empty()
                        && holder_sig.compare(0, target_pkg_sig.size(), target_pkg_sig) == 0;
                const bool is_renderer = entity_renderer_cls != nullptr
                        && jni->IsAssignableFrom(holder_cls, entity_renderer_cls) == JNI_TRUE;
                jint mcnt = 0;
                jmethodID* mids = nullptr;
                if (tag_env->GetClassMethods(holder_cls, &mcnt, &mids) == JVMTI_ERROR_NONE && mids != nullptr) {
                    for (jint mi = 0; mi < mcnt; ++mi) {
                        jint mmods = 0;
                        if (tag_env->GetMethodModifiers(mids[mi], &mmods) != JVMTI_ERROR_NONE
                                || (mmods & 0x0500) != 0) {
                            continue;
                        }
                        char* mname = nullptr;
                        char* msig = nullptr;
                        if (tag_env->GetMethodName(mids[mi], &mname, &msig, nullptr) == JVMTI_ERROR_NONE) {
                            const bool safe_name = mname == nullptr
                                    || std::strcmp(mname, "<init>") == 0 || std::strcmp(mname, "<clinit>") == 0
                                    || std::strcmp(mname, "equals") == 0 || std::strcmp(mname, "hashCode") == 0
                                    || std::strcmp(mname, "toString") == 0 || std::strcmp(mname, "getVehicle") == 0
                                    || std::strcmp(mname, "m_20202_") == 0 || std::strcmp(mname, "getRootVehicle") == 0
                                    || std::strcmp(mname, "m_20201_") == 0 || std::strcmp(mname, "level") == 0
                                    || std::strcmp(mname, "m_9236_") == 0;
                            if (!safe_name && msig != nullptr) {
                                const char* rp = std::strchr(msig, ')');
                                const char* ret_sig = rp != nullptr ? rp + 1 : nullptr;
                                bool should_neutralize = false;
                                if (ret_sig != nullptr && !target_sig.empty()
                                        && std::strcmp(ret_sig, target_sig.c_str()) == 0) {
                                    should_neutralize = true;
                                } else if (same_pkg && ret_sig != nullptr
                                        && (std::strcmp(ret_sig, "Lnet/minecraft/world/entity/Entity;") == 0
                                                || std::strcmp(ret_sig, "Lnet/minecraft/world/entity/LivingEntity;") == 0
                                                || std::strcmp(ret_sig, "Lnet/minecraft/world/entity/Mob;") == 0)) {
                                    should_neutralize = true;
                                } else if (ret_sig != nullptr && std::strcmp(ret_sig, "V") == 0) {
                                    if (is_renderer
                                            || std::strstr(msig, "RenderLevelStageEvent;") != nullptr
                                            || std::strstr(msig, "RenderLivingEvent") != nullptr
                                            || (std::strstr(msig, "PoseStack;") != nullptr
                                                    && std::strstr(msig, "MultiBufferSource;") != nullptr)) {
                                        should_neutralize = true;
                                    }
                                }
                                if (should_neutralize
                                        && hotspot::direct_neutralize_single_method(jni, tag_env, mids[mi], msig)) {
                                    hotspot::arm_method_trap(jni, tag_env, holder_cls, mids[mi], msig);
                                    ++cleared;
                                }
                            }
                            if (mname != nullptr) tag_env->Deallocate(reinterpret_cast<unsigned char*>(mname));
                            if (msig != nullptr) tag_env->Deallocate(reinterpret_cast<unsigned char*>(msig));
                        }
                    }
                    tag_env->Deallocate(reinterpret_cast<unsigned char*>(mids));
                }
            }
            jni->DeleteLocalRef(holder_cls);
        }
        if (entity_renderer_cls != nullptr) jni->DeleteLocalRef(entity_renderer_cls);
    } else {
        for (jclass holder_cls : discovered_holders) {
            jni->DeleteLocalRef(holder_cls);
        }
    }
    if (target_cls != nullptr) jni->DeleteLocalRef(target_cls);
    clear_exc(jni);
    return cleared;
}

}  // namespace

void refresh_holder_watch_if_needed(JNIEnv* jni) {
    if (jni == nullptr) return;
    if (!platform::holder_watchpoint_needs_rearm()) return;
    arm_or_refresh_holder_field_watch(jni, nullptr, nullptr, nullptr, -1, 0);
}

void sync_shared_telemetry_snapshot() {
    std::lock_guard<std::mutex> lock(telemetry_mutex);
    SharedTelemetryBlock* blk = ensure_telemetry_block();
    if (blk == nullptr) return;
    const auto hs = hotspot::snapshot_metrics();
    const auto wg = platform::snapshot_metrics();
    std::uint32_t flags = 0;
    if (hs.vm_structs_ready) flags |= 1U;
    if (wg.direct_syscalls_ready) flags |= 2U;
    if (wg.veh_armed) flags |= 4U;
    if (wg.watchdog_active) flags |= 8U;
    if (wg.tactical_active) flags |= 16U;
    if (wg.holder_watch_active) flags |= 32U;
    std::uint32_t sweeps = 0, pinned = 0, heals = 0;
    hotspot::snapshot_pin_and_sweep_metrics(&sweeps, &pinned, &heals);
    ++blk->seq;  // odd = update in progress
    std::atomic_thread_fence(std::memory_order_release);
    blk->flags = flags;
    blk->dr_hits = wg.dr_hits;
    blk->blocked_tamper = wg.blocked_tamper;
    blk->tactical_hits = wg.tactical_hits;
    blk->env_count = hs.env_count;
    blk->muted_envs = hs.muted_envs;
    blk->stripped_envs = hs.stripped_envs;
    blk->klass_swaps = hs.klass_swaps;
    blk->klass_restores = hs.klass_restores;
    blk->vtable_redirects = hs.vtable_redirects;
    blk->cp_cache_patches = cp_cache_patch_count.load(std::memory_order_relaxed);
    blk->jit_stub_binds = jit_stub_bind_count.load(std::memory_order_relaxed);
    blk->jplis_scrubs = jplis_scrub_count.load(std::memory_order_relaxed);
    blk->watchdog_ticks = wg.watchdog_ticks;
    blk->holder_dr_saves = wg.holder_dr_saves;
    blk->gc_epoch = wg.gc_epoch;
    blk->hidden_sweeps = sweeps;
    blk->pinned_methods = pinned;
    blk->pinned_heals = heals;
    blk->frozen_threads = frozen_thread_count.load(std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_release);
    ++blk->seq;  // even = consistent snapshot
}

jfieldID resolve_dual_cached_fid(JNIEnv* jni, std::atomic<jfieldID>& cache, jclass cls,
        const char* srg, const char* off, const char* sig) {
    jfieldID fid = cache.load(std::memory_order_acquire);
    if (fid != nullptr) return fid;
    if (jni == nullptr || cls == nullptr) return nullptr;
    fid = jni->GetFieldID(cls, srg, sig);
    if (fid == nullptr || jni->ExceptionCheck()) {
        if (jni->ExceptionCheck()) jni->ExceptionClear();
        fid = jni->GetFieldID(cls, off, sig);
        if (jni->ExceptionCheck()) jni->ExceptionClear();
    }
    if (fid != nullptr) cache.store(fid, std::memory_order_release);
    return fid;
}

void pre_resolve_holder_fids(JNIEnv* jni, jobject player, jobject entity_data) {
    if (jni == nullptr) return;
    if (player != nullptr) {
        jclass p_cls = jni->GetObjectClass(player);
        if (p_cls != nullptr) {
            resolve_dual_cached_fid(jni, detail::cached_removal_reason_fid, p_cls,
                    "f_146795_", "removalReason", "Lnet/minecraft/world/entity/Entity$RemovalReason;");
            resolve_dual_cached_fid(jni, detail::cached_entity_data_fid, p_cls,
                    "f_19804_", "entityData", "Lnet/minecraft/network/syncher/SynchedEntityData;");
            resolve_dual_cached_fid(jni, detail::cached_level_callback_fid, p_cls,
                    "f_146801_", "levelCallback", "Lnet/minecraft/world/level/entity/EntityInLevelCallback;");
            jni->DeleteLocalRef(p_cls);
        }
    }
    if (entity_data != nullptr) {
        jclass ed_cls = jni->GetObjectClass(entity_data);
        if (ed_cls != nullptr) {
            resolve_dual_cached_fid(jni, detail::cached_items_by_id_fid, ed_cls,
                    "f_135345_", "itemsById", "Lit/unimi/dsi/fastutil/ints/Int2ObjectMap;");
            jni->DeleteLocalRef(ed_cls);
        }
    }
    if (jni->ExceptionCheck()) jni->ExceptionClear();
}

void clear_holder_tag_if_owned(jvmtiEnv* tag_env, jobject ref) {
    if (tag_env == nullptr || ref == nullptr) return;
    jlong cur = 0;
    if (tag_env->GetTag(ref, &cur) == JVMTI_ERROR_NONE && cur == detail::protected_holder_tag) {
        tag_env->SetTag(ref, 0);
    }
}

jobject handle_inspect(JNIEnv* jni, jvmtiEnv* runtime, jvmtiEnv* tag_env, jint op,
        jobject a, jobject b, jobject, jlong d, jlong) {
    (void)tag_env;
    switch (op) {
        case kInspectImplLookup:
            return extract_impl_lookup(jni);
        case kInspectInternalUnsafe:
            return extract_internal_unsafe(jni);
        case kInspectLoadedClasses:
            return list_loaded_classes(jni, runtime, a, d);
        case kInspectMethodBytecode:
            return read_method_bytecode_live(jni, runtime, a);
        case kInspectMethodStructs:
            return inspect_method_structs(jni, a);
        case kInspectJavaThread:
            return inspect_java_thread(jni, a);
        case kInspectSharedTelemetry: {
            SharedTelemetryBlock* blk = ensure_telemetry_block();
            if (blk == nullptr || jni == nullptr) return nullptr;
            sync_shared_telemetry_snapshot();
            return jni->NewDirectByteBuffer(blk, sizeof(SharedTelemetryBlock));
        }
        case kInspectKlassInfo:
            return inspect_klass_info(jni, runtime, a);
        case kInspectAllocWatchCell: {
            std::uint32_t* cell = ensure_watch_cell();
            return (cell != nullptr && jni != nullptr)
                    ? jni->NewDirectByteBuffer(cell, 64) : nullptr;
        }
        case kInspectFindHeapEntities:
            return detail::find_heap_entities(jni, static_cast<jclass>(a), b, static_cast<jint>(d));
        case kInspectStateMirror: {
            std::vector<std::string> copy;
            {
                std::lock_guard<std::mutex> lock(state_mirror_mutex);
                if (d == 1) {
                    copy = mirrored_executed_uuids;
                } else if (d == 2) {
                    copy = mirrored_disarmed_prefixes;
                } else {
                    return nullptr;
                }
            }
            return copy_string_vector(jni, copy);
        }
        case kInspectAllocRespawns:
            return detail::drain_caught_respawns(jni, a);
        default:
            return nullptr;
    }
}

jlong handle_operate(JNIEnv* jni, jvmtiEnv* runtime, jvmtiEnv* tag_env, jvmtiEnv* late_guard,
        jint op, jobject a, jobject b, jobject c, jlong d, jlong e) {
    switch (op) {
        case kOpRedefineClassBytes:
            return redefine_class_bytes(jni, runtime, late_guard, static_cast<jclass>(a), static_cast<jbyteArray>(b));
        case kOpPatchCpCacheCallsite:
            return patch_cpcache_callsite(jni, runtime, static_cast<jclass>(a), b, c, d != 0);
        case kOpBindJitLeafStub:
            return bind_jit_leaf_stub(jni, a, static_cast<jint>(d), e);
        case kOpProbeDirectSyscall: {
            if (!direct_syscall::ready() && !direct_syscall::init()) return -1;
            const auto ssn = direct_syscall::ssn_of(direct_syscall::SyscallId::NtQuerySystemInformation);
            const LONG st = direct_syscall::probe_query_basic_info();
            return (static_cast<jlong>(ssn) << 32) | (static_cast<jlong>(st) & 0xffffffffLL);
        }
        case kOpInterveneJavaThread:
            return intervene_java_thread(jni, runtime, a, d);
        case kOpAuditScrubJplis:
            return audit_and_scrub_jplis(jni, tag_env, d != 0);
        case kOpSwapInstanceKlass:
            return hotspot::swap_exact_layout_klass(jni, a, static_cast<jclass>(b)) ? 1 : 0;
        case kOpArmTacticalWatchpoint: {
            // Pack flags in b (java.lang.Long/Number) or fallback c/defaults:
            // Actually extract mode/width/ttl from packed Number in `a` (`d` = addr, `e` = expectedValue),
            // or if `a == null`, disarm.
            if (d == 0) {
                return platform::arm_tactical_watchpoint(0, 0, 4, 0, 0) ? 1 : 0;
            }
            jlong packed = 1 | (4 << 8) | (2000 << 16);
            if (a != nullptr && jni != nullptr) {
                jclass num_cls = jni->FindClass("java/lang/Number");
                if (num_cls != nullptr && jni->IsInstanceOf(a, num_cls)) {
                    jmethodID lv = jni->GetMethodID(num_cls, "longValue", "()J");
                    if (lv != nullptr) packed = jni->CallLongMethod(a, lv);
                }
                if (num_cls != nullptr) jni->DeleteLocalRef(num_cls);
                clear_exc(jni);
            }
            const auto mode = static_cast<std::uint8_t>(packed & 0xff);
            const auto width = static_cast<std::uint8_t>((packed >> 8) & 0xff);
            const auto ttl_ms = static_cast<std::uint32_t>((packed >> 16) & 0xffffffffULL);
            return platform::arm_tactical_watchpoint(static_cast<std::uintptr_t>(d),
                    static_cast<std::uint64_t>(e), width, mode, ttl_ms) ? 1 : 0;
        }
        case kOpSyncSharedTelemetry: {
            sync_shared_telemetry_snapshot();
            SharedTelemetryBlock* blk = ensure_telemetry_block();
            return blk != nullptr ? static_cast<jlong>(blk->seq) : 0;
        }
        case kOpReadTacticalStats: {
            const auto wg = platform::snapshot_metrics();
            return ((wg.tactical_active ? 1LL : 0LL) << 63)
                    | static_cast<jlong>(wg.tactical_hits & 0x7fffffffffffffffULL);
        }
        case kOpTouchWatchCell: {
            std::uint32_t* cell = ensure_watch_cell();
            if (cell == nullptr) return -1;
            if (e != 0) return reinterpret_cast<jlong>(cell);
            volatile std::uint32_t* vcell = cell;
            *vcell = static_cast<std::uint32_t>(d);
            return static_cast<jlong>(*vcell);
        }
        case kOpNeutralizeHiddenMethods:
            if (d == 3 && jni != nullptr && a != nullptr && b != nullptr) {
                return hotspot::swap_method_with_stub(jni, runtime, a, b) ? 1 : 0;
            }
            if (d == 2 && jni != nullptr && a != nullptr) {
                jmethodID mid = jni->FromReflectedMethod(a);
                clear_exc(jni);
                return (mid != nullptr && hotspot::direct_neutralize_single_method(jni, runtime, mid, nullptr)) ? 1 : 0;
            }
            return static_cast<jlong>(hotspot::direct_neutralize_klass_methods(
                    jni, runtime, static_cast<jclass>(a), d != 0 ? JNI_TRUE : JNI_FALSE));
        case kOpPinCompiledMethod: {
            if (jni == nullptr || a == nullptr) return -1;
            jmethodID mid = jni->FromReflectedMethod(a);
            clear_exc(jni);
            return mid != nullptr ? static_cast<jlong>(hotspot::pin_compiled_method(jni, mid)) : -9;
        }
        case kOpHealPinnedMethods:
            return static_cast<jlong>(hotspot::verify_and_heal_pinned_methods(d != 0)
                    + hotspot::verify_and_heal_pinned_cpcaches());
        case kOpArmHolderFieldWatch:
            return arm_or_refresh_holder_field_watch(jni, a, b, c, d, e);
        case kOpManageCflhMute: {
            if (d == 0) {
                detail::clear_cflh_mute_prefixes();
                return 0;
            }
            if (jni == nullptr || a == nullptr) return -1;
            const char* raw = jni->GetStringUTFChars(static_cast<jstring>(a), nullptr);
            jlong res = raw != nullptr ? detail::register_cflh_mute_prefix(raw) : -1;
            if (raw != nullptr) jni->ReleaseStringUTFChars(static_cast<jstring>(a), raw);
            clear_exc(jni);
            return res;
        }
        case kOpPurgeOopRefs:
            return purge_oop_references(jni, tag_env, a);
        case kOpLockMetaspaceMethod: {
            if (jni == nullptr || a == nullptr) return -1;
            jmethodID mid = jni->FromReflectedMethod(a);
            clear_exc(jni);
            return (mid != nullptr && hotspot::lock_method_metaspace(mid, d != 0)) ? 1 : 0;
        }
        case kOpFreezeRogueThreads: {
            jobjectArray thrs = detail::drain_rogue_thread_candidates(jni);
            if (thrs == nullptr) return 0;
            const jsize cnt = jni->GetArrayLength(thrs);
            jlong frozen = 0;
            for (jsize i = 0; i < cnt; ++i) {
                jobject thr = jni->GetObjectArrayElement(thrs, i);
                if (thr != nullptr) {
                    if (intervene_java_thread(jni, runtime, thr, 1) > 0) {
                        ++frozen;
                    }
                    jni->DeleteLocalRef(thr);
                }
                clear_exc(jni);
            }
            jni->DeleteLocalRef(thrs);
            return frozen;
        }
        case kOpLockAnchorDr3: {
            if (jni == nullptr || a == nullptr || d < 8 || d > 4096) return 0;
            std::uintptr_t addr = 0;
            std::uint64_t word = 0;
            if (resolve_watch_word_and_addr(jni, a, nullptr, d, false, nullptr, e, &addr, &word) != 0
                    || addr == 0) {
                return 0;
            }
            return platform::arm_tactical_watchpoint(addr, word, 4, 1, 2000) ? 1 : 0;
        }
        case kOpHealNativeHooksNow: {
            hotspot::audit_hotspot_state(runtime, nullptr, tag_env, late_guard, jni, false);
            platform::audit_win_guard();
            platform::audit_gl_overlay();
            return 1;
        }
        case kOpNeutralizeForeignNatives: {
            if (jni == nullptr || runtime == nullptr) return 0;
            const char* raw_prefix = nullptr;
            jstring jprefix = static_cast<jstring>(b);
            if (jprefix != nullptr) {
                raw_prefix = jni->GetStringUTFChars(jprefix, nullptr);
            }
            const int res = hotspot::neutralize_foreign_native_methods(
                    jni, runtime, static_cast<jclass>(a), raw_prefix);
            if (jprefix != nullptr && raw_prefix != nullptr) {
                jni->ReleaseStringUTFChars(jprefix, raw_prefix);
            }
            clear_exc(jni);
            return static_cast<jlong>(res);
        }
        case kOpScrubNativeFields: {
            if (jni == nullptr || runtime == nullptr || a == nullptr) return 0;
            const int res = hotspot::scrub_native_fields_via_vmstructs(jni, runtime, a);
            clear_exc(jni);
            return static_cast<jlong>(res);
        }
        case kOpArmOopKlassTrap: {
            if (jni == nullptr || runtime == nullptr || a == nullptr) return 0;
            const bool ok = hotspot::arm_oop_klass_trap(jni, runtime, static_cast<jclass>(a), d != 0);
            clear_exc(jni);
            return ok ? 1 : 0;
        }
        case kOpVerifyOffHeapInstance: {
            if (jni == nullptr || runtime == nullptr || a == nullptr) return 0;
            const bool swept = hotspot::verify_and_sweep_offheap_instance(jni, runtime, a);
            clear_exc(jni);
            return swept ? 1 : 0;
        }
        case kOpSyncHolderMirror: {
            if (jni == nullptr) return 0;
            if (d == 2) {
                std::lock_guard<std::mutex> lock(stealth_mutex);
                for (auto& entry : holder_mirrors) {
                    clear_holder_tag_if_owned(tag_env, entry.player_ref);
                    clear_holder_tag_if_owned(tag_env, entry.entity_data_ref);
                    if (entry.player_ref != nullptr) jni->DeleteGlobalRef(entry.player_ref);
                    if (entry.inventory_ref != nullptr) jni->DeleteGlobalRef(entry.inventory_ref);
                    if (entry.entity_data_ref != nullptr) jni->DeleteGlobalRef(entry.entity_data_ref);
                }
                holder_mirrors.clear();
                detail::has_protected_holder.store(false, std::memory_order_release);
                clear_exc(jni);
                return 1;
            }
            if (a == nullptr) return 0;
            if (d == 3) {
                std::lock_guard<std::mutex> lock(stealth_mutex);
                for (const auto& entry : holder_mirrors) {
                    if (entry.player_ref != nullptr && jni->IsSameObject(entry.player_ref, a) == JNI_TRUE) {
                        clear_exc(jni);
                        return 1;
                    }
                }
                clear_exc(jni);
                return 0;
            }
            if (d == 0) {
                std::lock_guard<std::mutex> lock(stealth_mutex);
                for (auto it = holder_mirrors.begin(); it != holder_mirrors.end(); ++it) {
                    if (it->player_ref != nullptr && jni->IsSameObject(it->player_ref, a) == JNI_TRUE) {
                        clear_holder_tag_if_owned(tag_env, it->player_ref);
                        clear_holder_tag_if_owned(tag_env, it->entity_data_ref);
                        if (it->player_ref != nullptr) jni->DeleteGlobalRef(it->player_ref);
                        if (it->inventory_ref != nullptr) jni->DeleteGlobalRef(it->inventory_ref);
                        if (it->entity_data_ref != nullptr) jni->DeleteGlobalRef(it->entity_data_ref);
                        holder_mirrors.erase(it);
                        if (holder_mirrors.empty()) {
                            detail::has_protected_holder.store(false, std::memory_order_release);
                        }
                        clear_exc(jni);
                        return 1;
                    }
                }
                clear_exc(jni);
                return 0;
            }
            std::lock_guard<std::mutex> lock(stealth_mutex);
            HolderMirrorEntry* target_entry = nullptr;
            for (auto& entry : holder_mirrors) {
                if (entry.player_ref != nullptr && jni->IsSameObject(entry.player_ref, a) == JNI_TRUE) {
                    target_entry = &entry;
                    break;
                }
            }
            if (target_entry == nullptr) {
                if (holder_mirrors.size() >= 16) {
                    clear_exc(jni);
                    return 0;
                }
                HolderMirrorEntry fresh{};
                fresh.player_ref = jni->NewGlobalRef(a);
                if (fresh.player_ref == nullptr) {
                    clear_exc(jni);
                    return 0;
                }
                holder_mirrors.push_back(fresh);
                target_entry = &holder_mirrors.back();
            }
            pre_resolve_holder_fids(jni, a, c);
            if (tag_env != nullptr) {
                tag_env->SetTag(a, detail::protected_holder_tag);
                if (c != nullptr) {
                    tag_env->SetTag(c, detail::protected_holder_tag);
                }
            }
            detail::has_protected_holder.store(true, std::memory_order_release);
            if (b != nullptr && (target_entry->inventory_ref == nullptr
                    || jni->IsSameObject(target_entry->inventory_ref, b) != JNI_TRUE)) {
                jobject g_inv = jni->NewGlobalRef(b);
                if (g_inv != nullptr) {
                    if (target_entry->inventory_ref != nullptr) jni->DeleteGlobalRef(target_entry->inventory_ref);
                    target_entry->inventory_ref = g_inv;
                }
            }
            if (c != nullptr && (target_entry->entity_data_ref == nullptr
                    || jni->IsSameObject(target_entry->entity_data_ref, c) != JNI_TRUE)) {
                jobject g_ed = jni->NewGlobalRef(c);
                if (g_ed != nullptr) {
                    if (target_entry->entity_data_ref != nullptr) jni->DeleteGlobalRef(target_entry->entity_data_ref);
                    target_entry->entity_data_ref = g_ed;
                }
            }
            if (e >= 0 && e < 45) {
                target_entry->authorized_slot = static_cast<jint>(e);
            }
            clear_exc(jni);
            return 1;
        }
        case kOpRescueHolderMirror: {
            if (jni == nullptr || a == nullptr) return 0;
            jobject backup_inv = nullptr;
            jobject backup_ed = nullptr;
            jint auth_slot = -1;
            {
                std::lock_guard<std::mutex> lock(stealth_mutex);
                for (const auto& entry : holder_mirrors) {
                    if (entry.player_ref != nullptr && jni->IsSameObject(entry.player_ref, a) == JNI_TRUE) {
                        if (entry.inventory_ref != nullptr) backup_inv = jni->NewLocalRef(entry.inventory_ref);
                        if (entry.entity_data_ref != nullptr) backup_ed = jni->NewLocalRef(entry.entity_data_ref);
                        auth_slot = entry.authorized_slot;
                        break;
                    }
                }
            }
            if (backup_inv == nullptr && backup_ed == nullptr) {
                clear_exc(jni);
                return 0;
            }
            auto resolve_dual = [&](std::atomic<jfieldID>& cache, jclass cls, const char* srg, const char* off,
                    const char* sig) -> jfieldID {
                jfieldID fid = cache.load(std::memory_order_acquire);
                if (fid != nullptr) return fid;
                if (cls == nullptr) return nullptr;
                fid = jni->GetFieldID(cls, srg, sig);
                if (fid == nullptr || jni->ExceptionCheck()) {
                    clear_exc(jni);
                    fid = jni->GetFieldID(cls, off, sig);
                    clear_exc(jni);
                }
                if (fid != nullptr) cache.store(fid, std::memory_order_release);
                return fid;
            };
            jlong healed = 0;
            detail::ScopedNocSelfJni self_jni;
            jclass p_cls = jni->GetObjectClass(a);
            if (p_cls != nullptr) {
                static std::atomic<jfieldID> inv_fid{nullptr};
                static std::atomic<jfieldID> ed_fid{nullptr};
                static std::atomic<jfieldID> rm_fid{nullptr};
                static std::atomic<jfieldID> dead_fid{nullptr};
                static std::atomic<jfieldID> death_t_fid{nullptr};
                static std::atomic<jfieldID> hurt_t_fid{nullptr};
                static std::atomic<jfieldID> hurt_d_fid{nullptr};
                static std::atomic<jfieldID> hurt_m_fid{nullptr};
                if (backup_inv != nullptr) {
                    jfieldID fid = resolve_dual(inv_fid, p_cls, "f_36093_", "inventory",
                            "Lnet/minecraft/world/entity/player/Inventory;");
                    if (fid != nullptr) {
                        jobject cur = jni->GetObjectField(a, fid);
                        if (cur == nullptr || jni->IsSameObject(cur, backup_inv) != JNI_TRUE) {
                            jni->SetObjectField(a, fid, backup_inv);
                            ++healed;
                        }
                        if (cur != nullptr) jni->DeleteLocalRef(cur);
                    }
                }
                if (backup_ed != nullptr) {
                    jfieldID fid = resolve_dual(ed_fid, p_cls, "f_19804_", "entityData",
                            "Lnet/minecraft/network/syncher/SynchedEntityData;");
                    if (fid != nullptr) {
                        jobject cur = jni->GetObjectField(a, fid);
                        if (cur == nullptr || jni->IsSameObject(cur, backup_ed) != JNI_TRUE) {
                            jni->SetObjectField(a, fid, backup_ed);
                            ++healed;
                        }
                        if (cur != nullptr) jni->DeleteLocalRef(cur);
                    }
                }
                if (jfieldID fid = resolve_dual(rm_fid, p_cls, "f_146795_", "removalReason",
                        "Lnet/minecraft/world/entity/Entity$RemovalReason;")) {
                    jobject cur = jni->GetObjectField(a, fid);
                    if (cur != nullptr) {
                        jni->SetObjectField(a, fid, nullptr);
                        jni->DeleteLocalRef(cur);
                        ++healed;
                    }
                }
                if (jfieldID fid = resolve_dual(dead_fid, p_cls, "f_20890_", "dead", "Z")) {
                    if (jni->GetBooleanField(a, fid) != JNI_FALSE) {
                        jni->SetBooleanField(a, fid, JNI_FALSE);
                        ++healed;
                    }
                }
                if (jfieldID fid = resolve_dual(death_t_fid, p_cls, "f_20919_", "deathTime", "I")) {
                    if (jni->GetIntField(a, fid) != 0) jni->SetIntField(a, fid, 0);
                }
                if (jfieldID fid = resolve_dual(hurt_t_fid, p_cls, "f_20916_", "hurtTime", "I")) {
                    if (jni->GetIntField(a, fid) != 0) jni->SetIntField(a, fid, 0);
                }
                if (jfieldID fid = resolve_dual(hurt_d_fid, p_cls, "f_20917_", "hurtDuration", "I")) {
                    if (jni->GetIntField(a, fid) != 0) jni->SetIntField(a, fid, 0);
                }
                if (jfieldID fid = resolve_dual(hurt_m_fid, p_cls, "f_19864_", "hurtMarked", "Z")) {
                    if (jni->GetBooleanField(a, fid) != JNI_FALSE) jni->SetBooleanField(a, fid, JNI_FALSE);
                }
                jni->DeleteLocalRef(p_cls);
            }
            if (backup_inv != nullptr) jni->DeleteLocalRef(backup_inv);
            if (backup_ed != nullptr) jni->DeleteLocalRef(backup_ed);
            clear_exc(jni);
            return healed;
        }
        case kOpRetransformCoreClasses:
            return detail::retransform_core_classes(jni, static_cast<jclass>(a), static_cast<jobjectArray>(b));
        case kOpStateMirrorAndCanary: {
            if (d == 1) {
                const bool table_ok = platform::audit_jvmti_table_now();
                const bool cflh_ok = detail::verify_cflh_canary_now(jni);
                return (table_ok && cflh_ok) ? 1 : 0;
            }
            if (d == 2 || d == 3) {
                if (jni == nullptr || a == nullptr) return 0;
                const char* raw = jni->GetStringUTFChars(static_cast<jstring>(a), nullptr);
                std::string val = raw != nullptr ? raw : "";
                if (raw != nullptr) jni->ReleaseStringUTFChars(static_cast<jstring>(a), raw);
                clear_exc(jni);
                if (val.empty()) return 0;
                std::lock_guard<std::mutex> lock(state_mirror_mutex);
                auto& target_vec = (d == 2) ? mirrored_executed_uuids : mirrored_disarmed_prefixes;
                const std::size_t cap = (d == 2) ? kMaxMirroredExecutedUuids : kMaxMirroredDisarmedPrefixes;
                if (std::find(target_vec.begin(), target_vec.end(), val) == target_vec.end()
                        && target_vec.size() < cap) {
                    target_vec.push_back(std::move(val));
                }
                return static_cast<jlong>(target_vec.size());
            }
            if (d == 4) {
                std::lock_guard<std::mutex> lock(state_mirror_mutex);
                return (static_cast<jlong>(mirrored_executed_uuids.size()) << 32)
                        | (static_cast<jlong>(mirrored_disarmed_prefixes.size()) & 0xffffffffLL);
            }
            if (d == 5) {
                std::lock_guard<std::mutex> lock(state_mirror_mutex);
                mirrored_executed_uuids.clear();
                mirrored_disarmed_prefixes.clear();
                return 1;
            }
            if (d == 6 || d == 7) {
                std::lock_guard<std::mutex> lock(state_mirror_mutex);
                const auto& src = (d == 6) ? mirrored_executed_uuids : mirrored_disarmed_prefixes;
                std::uint64_t digest = 0;
                for (const auto& entry : src) {
                    digest ^= fnv1a_64_str(entry);
                }
                return static_cast<jlong>(digest);
            }
            return 0;
        }
        case kOpGlRenderGate: {
            if (d == 1) {
                platform::set_gl_render_gate_armed(e != 0);
                return platform::is_gl_render_gate_armed() ? 1 : 0;
            }
            if (d == 2) {
                platform::push_gl_suppress_scope();
                return 1;
            }
            if (d == 3) {
                platform::pop_gl_suppress_scope();
                return 1;
            }
            if (d == 4) {
                return static_cast<jlong>(platform::gl_render_gate_stats());
            }
            if (d == 5) {
                return platform::is_gl_render_gate_armed() ? 1 : 0;
            }
            return 0;
        }
        case kOpObjectTagAndAllocWatch: {
            if (d == 1) {
                return detail::tag_executed_entity_class(jni, static_cast<jclass>(a)) ? 1 : 0;
            }
            if (d == 2) {
                return detail::is_executed_entity_class_tagged(static_cast<jclass>(a)) ? 1 : 0;
            }
            if (d == 3) {
                return detail::clear_executed_entity_class_tags(jni);
            }
            if (d == 4) {
                return detail::alloc_watch_stats();
            }
            return 0;
        }
        case kOpJniTableGuard: {
            if (d == 1) {
                return detail::install_or_reassert_jni_table_guard(jni) ? 1 : 0;
            }
            if (d == 2) {
                return detail::jni_table_guard_stats();
            }
            return 0;
        }
        case kOpFieldWatch: {
            if (d == 1 || d == 2 || d == 3) {
                return detail::arm_field_watch(jni, a, b, c, static_cast<jint>(d - 1), e) ? 1 : 0;
            }
            if (d == 4) {
                detail::clear_all_field_watches(jni);
                return 1;
            }
            if (d == 5) {
                return detail::audit_field_watches(jni);
            }
            if (d == 6) {
                return detail::field_watch_stats();
            }
            if (d == 7) {
                return detail::disarm_field_watches_for_target(jni, a);
            }
            return 0;
        }
        case kOpGuardedRegions: {
            if (d == 1) {
                return static_cast<jlong>(platform::guarded_region_stats());
            }
            if (d == 2) {
                return static_cast<jlong>(platform::gl_swap_stages_mask());
            }
            return 0;
        }
        case kOpPinKlassCpCache: {
            if (d == 1) {
                return static_cast<jlong>(hotspot::pin_klass_cpcache(jni, runtime, static_cast<jclass>(a)));
            }
            if (d == 2) {
                return static_cast<jlong>(hotspot::verify_and_heal_pinned_cpcaches());
            }
            return 0;
        }
        default:
            return -1;
    }
}

}  // namespace noc::stealth

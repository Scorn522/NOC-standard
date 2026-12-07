#include "hotspot_stealth_internal.hpp"
#include "hotspot_structs_internal.hpp"
#include "noc/bridge_state.hpp"
#include "noc/direct_syscall.hpp"
#include "noc/hotspot_structs.hpp"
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

using noc::stealth::internal::clear_exc;
using noc::stealth::internal::cp_cache_patch_count;
using noc::stealth::internal::frozen_thread_count;
using noc::stealth::internal::jit_stub_bind_count;
using noc::stealth::internal::jplis_scrub_count;
using noc::stealth::internal::stealth_mutex;

struct CpCacheBackup {
    std::uintptr_t slot_addr{0};
    std::uintptr_t original_val{0};
};

std::vector<CpCacheBackup> cp_cache_backups;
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
                    const auto base = static_cast<std::uintptr_t>(jplis_ptr);
                    std::uintptr_t seen_envs[4]{};
                    int seen_count = 0;
                    auto audit_jplis_env_slot = [&](std::uintptr_t slot_off, bool require_agent_backlink) {
                        std::uintptr_t embedded_env = 0;
                        if (!hotspot::read_mem_safe(base + slot_off, &embedded_env, sizeof(embedded_env))
                                || embedded_env <= 0x10000) {
                            return;
                        }
                        if (require_agent_backlink) {
                            std::uintptr_t backlink = 0;
                            if (!hotspot::read_mem_safe(base + slot_off + sizeof(void*), &backlink, sizeof(backlink))
                                    || backlink != base) {
                                return;
                            }
                        }
                        for (int si = 0; si < seen_count; ++si) {
                            if (seen_envs[si] == embedded_env) return;
                        }
                        if (seen_count < 4) seen_envs[seen_count++] = embedded_env;

                        auto* env_ptr = reinterpret_cast<jvmtiEnv*>(embedded_env);
                        if (hotspot::internal::is_tracked_owned_env(env_ptr)) {
                            return;
                        }
                        std::uintptr_t fn_tbl = 0;
                        if (!hotspot::read_mem_safe(embedded_env, &fn_tbl, sizeof(fn_tbl)) || fn_tbl <= 0x10000) {
                            return;
                        }
                        const bool already_shadowed = hotspot::internal::is_shadow_jvmti_table_ptr(fn_tbl);
                        if (!hotspot::internal::inside_jvm(fn_tbl) && !already_shadowed) {
                            return;
                        }
                        ++verified_envs;
                        if (scrub && !already_shadowed) {
                            std::uint32_t muted = 0;
                            std::uint32_t stripped = 0;
                            std::uint32_t shadowed = 0;
                            hotspot::internal::mute_and_shadow_foreign_env(
                                    env_ptr, fn_tbl, true, &muted, &stripped, &shadowed);
                            cleared_entries += static_cast<jlong>(muted)
                                    + static_cast<jlong>(stripped)
                                    + static_cast<jlong>(shadowed);
                        }
                    };
                    // mNormalEnvironment sits at offset 0 (backlink at +8).
                    audit_jplis_env_slot(0, false);
                    // Probe aligned slots for mRetransformEnvironment (identified by mAgent == jplis_ptr at +8).
                    for (std::uintptr_t off = 16; off <= 48; off += 8) {
                        audit_jplis_env_slot(off, true);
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

std::int64_t resolve_thread_eetop_offset(JNIEnv* jni, jclass thr_cls, jfieldID eetop_fid) {
    static std::atomic<std::int64_t> cached_eetop_offset{-1};
    const std::int64_t existing = cached_eetop_offset.load(std::memory_order_acquire);
    if (existing >= 16) {
        return existing;
    }
    if (jni == nullptr || thr_cls == nullptr || eetop_fid == nullptr) {
        return -1;
    }
    jmethodID cur_mid = jni->GetStaticMethodID(thr_cls, "currentThread", "()Ljava/lang/Thread;");
    clear_exc(jni);
    if (cur_mid == nullptr) {
        return -1;
    }
    jobject self_thr = jni->CallStaticObjectMethod(thr_cls, cur_mid);
    if (self_thr == nullptr || jni->ExceptionCheck()) {
        if (self_thr != nullptr) jni->DeleteLocalRef(self_thr);
        clear_exc(jni);
        return -1;
    }
    const jlong self_eetop = jni->GetLongField(self_thr, eetop_fid);
    clear_exc(jni);
    std::uintptr_t self_oop = 0;
    const auto handle_ptr = reinterpret_cast<std::uintptr_t>(self_thr) & ~static_cast<std::uintptr_t>(3ULL);
    if (self_eetop > 0x10000
            && hotspot::read_mem_safe(handle_ptr, &self_oop, sizeof(self_oop))
            && self_oop >= 0x10000) {
        std::int64_t matched_off = -1;
        int match_count = 0;
        for (std::int64_t off = 16; off <= 128; off += 8) {
            jlong cand = 0;
            if (hotspot::read_mem_safe(self_oop + static_cast<std::uintptr_t>(off), &cand, sizeof(cand))
                    && cand == self_eetop) {
                matched_off = off;
                ++match_count;
            }
        }
        if (match_count == 1) {
            cached_eetop_offset.store(matched_off, std::memory_order_release);
            jni->DeleteLocalRef(self_thr);
            return matched_off;
        }
    }
    jni->DeleteLocalRef(self_thr);
    return -1;
}

jlong reconcile_hidden_eetop_threads(JNIEnv* jni, jvmtiEnv* runtime, jvmtiEnv* tag_env, bool intervene) {
    if (jni == nullptr || tag_env == nullptr || hotspot::internal::is_zgc_active()) return 0;
    const auto hs = hotspot::snapshot_metrics();
    std::vector<hotspot::SmrJavaThreadEntry> live_jts(512);
    const std::size_t initial_cnt = hotspot::snapshot_smr_java_threads(live_jts.data(), live_jts.size());
    if (initial_cnt == 0) return 0;

    jclass thr_cls = jni->FindClass("java/lang/Thread");
    if (thr_cls == nullptr || jni->ExceptionCheck()) {
        clear_exc(jni);
        return 0;
    }
    jfieldID eetop_fid = jni->GetFieldID(thr_cls, "eetop", "J");
    jfieldID status_fid = jni->GetFieldID(thr_cls, "threadStatus", "I");
    clear_exc(jni);
    if (eetop_fid == nullptr || status_fid == nullptr) {
        jni->DeleteLocalRef(thr_cls);
        return 0;
    }

    const DWORD self_tid = GetCurrentThreadId();
    const std::int64_t eetop_off = resolve_thread_eetop_offset(jni, thr_cls, eetop_fid);
    if (eetop_off >= 16) {
        bool any_suspect = false;
        for (std::size_t i = 0; i < initial_cnt; ++i) {
            const auto& rec = live_jts[i];
            if (rec.os_tid == self_tid) continue;
            std::uintptr_t obj_oop = 0;
            if (!hotspot::read_mem_safe(rec.oop_slot, &obj_oop, sizeof(obj_oop)) || obj_oop < 0x10000) {
                continue;
            }
            if (hs.heap_start != 0 && hs.heap_end > hs.heap_start
                    && (obj_oop < hs.heap_start || obj_oop >= hs.heap_end)) {
                continue;
            }
            jlong raw_eetop = -1;
            if (hotspot::read_mem_safe(obj_oop + static_cast<std::uintptr_t>(eetop_off), &raw_eetop, sizeof(raw_eetop))
                    && raw_eetop == 0LL) {
                any_suspect = true;
                break;
            }
        }
        if (!any_suspect) {
            jni->DeleteLocalRef(thr_cls);
            return 0;
        }
    }

    constexpr jlong kEetopTag = 0x4E4F434545544F50LL;
    jvmtiHeapCallbacks hc{};
    hc.heap_iteration_callback = [](jlong, jlong, jlong* tag_ptr, jint, void*) -> jint {
        *tag_ptr = kEetopTag;
        return JVMTI_VISIT_OBJECTS;
    };
    jlong reconciled = 0;
    jlong intervened = 0;
    if (tag_env->IterateThroughHeap(0, thr_cls, &hc, nullptr) == JVMTI_ERROR_NONE) {
        jint cnt = 0;
        jobject* objs = nullptr;
        jlong* tags = nullptr;
        if (tag_env->GetObjectsWithTags(1, &kEetopTag, &cnt, &objs, &tags) == JVMTI_ERROR_NONE && objs != nullptr) {
            live_jts.assign(512, hotspot::SmrJavaThreadEntry{});
            const std::size_t fresh_cnt = hotspot::snapshot_smr_java_threads(live_jts.data(), live_jts.size());
            live_jts.resize(fresh_cnt);
            for (jint i = 0; i < cnt; ++i) {
                jobject thr = objs[i];
                tag_env->SetTag(thr, 0);
                const jlong eetop = jni->GetLongField(thr, eetop_fid);
                const jint status = jni->GetIntField(thr, status_fid);
                clear_exc(jni);
                if (eetop == 0LL && (status & 0x0001) != 0 && (status & 0x0002) == 0) {
                    std::uintptr_t thr_oop = 0;
                    const auto thr_handle = reinterpret_cast<std::uintptr_t>(thr)
                            & ~static_cast<std::uintptr_t>(3ULL);
                    if (hotspot::read_mem_safe(thr_handle, &thr_oop, sizeof(thr_oop))
                            && thr_oop >= 0x10000) {
                        for (const auto& rec : live_jts) {
                            if (rec.os_tid == self_tid) continue;
                            std::uintptr_t slot_oop = 0;
                            if (!hotspot::read_mem_safe(rec.oop_slot, &slot_oop, sizeof(slot_oop))
                                    || slot_oop != thr_oop) {
                                continue;
                            }
                            if (hs.jt_terminated_offset >= 0) {
                                std::int32_t term_now = 0;
                                if (!hotspot::read_mem_safe(
                                            rec.java_thread + static_cast<std::uintptr_t>(hs.jt_terminated_offset),
                                            &term_now, sizeof(term_now))
                                        || term_now != 0) {
                                    break;
                                }
                            }
                            jni->SetLongField(thr, eetop_fid, static_cast<jlong>(rec.java_thread));
                            clear_exc(jni);
                            ++reconciled;
                            if (intervene && runtime != nullptr) {
                                jlong res = intervene_java_thread(jni, runtime, thr, 1);
                                if (res < 0 && res != -2) {
                                    res = intervene_java_thread(jni, runtime, thr, 5);
                                }
                                if (res > 0) {
                                    ++intervened;
                                }
                            }
                            break;
                        }
                    }
                }
                jni->DeleteLocalRef(thr);
            }
            tag_env->Deallocate(reinterpret_cast<unsigned char*>(objs));
            if (tags != nullptr) tag_env->Deallocate(reinterpret_cast<unsigned char*>(tags));
        }
    }
    jni->DeleteLocalRef(thr_cls);
    clear_exc(jni);
    return ((reconciled & 0xffffffffLL) << 32) | (intervened & 0xffffffffLL);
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
}  // namespace

namespace internal {

jobject extract_impl_lookup(JNIEnv* jni) {
    return noc::stealth::extract_impl_lookup(jni);
}

jobject extract_internal_unsafe(JNIEnv* jni) {
    return noc::stealth::extract_internal_unsafe(jni);
}

jobjectArray list_loaded_classes(JNIEnv* jni, jvmtiEnv* runtime, jobject prefix_obj, jlong max_count) {
    return noc::stealth::list_loaded_classes(jni, runtime, prefix_obj, max_count);
}

jbyteArray read_method_bytecode_live(JNIEnv* jni, jvmtiEnv* runtime, jobject executable) {
    return noc::stealth::read_method_bytecode_live(jni, runtime, executable);
}

jlongArray inspect_method_structs(JNIEnv* jni, jobject executable) {
    return noc::stealth::inspect_method_structs(jni, executable);
}

jlongArray inspect_java_thread(JNIEnv* jni, jobject thread_obj) {
    return noc::stealth::inspect_java_thread(jni, thread_obj);
}

jlongArray inspect_klass_info(JNIEnv* jni, jvmtiEnv* runtime, jobject obj_or_cls) {
    return noc::stealth::inspect_klass_info(jni, runtime, obj_or_cls);
}

jlong patch_cpcache_callsite(JNIEnv* jni, jvmtiEnv* runtime, jclass caller_cls,
        jobject target_exec, jobject replacement_exec, bool restore) {
    return noc::stealth::patch_cpcache_callsite(jni, runtime, caller_cls, target_exec, replacement_exec, restore);
}

jlong bind_jit_leaf_stub(JNIEnv* jni, jobject method_obj, jint ret_val, jlong mode) {
    return noc::stealth::bind_jit_leaf_stub(jni, method_obj, ret_val, mode);
}

jlong intervene_java_thread(JNIEnv* jni, jvmtiEnv* runtime, jobject thread_obj, jlong action) {
    return noc::stealth::intervene_java_thread(jni, runtime, thread_obj, action);
}

jlong audit_and_scrub_jplis(JNIEnv* jni, jvmtiEnv* tag_env, bool scrub) {
    return noc::stealth::audit_and_scrub_jplis(jni, tag_env, scrub);
}

jlong reconcile_hidden_eetop_threads(JNIEnv* jni, jvmtiEnv* runtime, jvmtiEnv* tag_env, bool intervene) {
    return noc::stealth::reconcile_hidden_eetop_threads(jni, runtime, tag_env, intervene);
}

jlong redefine_class_bytes(JNIEnv* jni, jvmtiEnv* runtime, jvmtiEnv* late_guard,
        jclass target_cls, jbyteArray bytes) {
    return noc::stealth::redefine_class_bytes(jni, runtime, late_guard, target_cls, bytes);
}

}  // namespace internal
}  // namespace noc::stealth

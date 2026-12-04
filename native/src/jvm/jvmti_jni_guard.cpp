#include "jvmti_guard_internal.hpp"
#include "noc/jvmti_guard.hpp"
#include "noc/bridge_state.hpp"
#include "noc/class_scanner.hpp"
#include "noc/hotspot_structs.hpp"
#include "noc/jvm_recovery.hpp"

#include <atomic>
#include <cmath>
#include <cstring>
#include <mutex>
#include <string>
#include <windows.h>

namespace noc::detail {
namespace {

using noc::detail::internal::is_cflh_muted_class;
using noc::detail::internal::is_wrapped_lwjgl_draw_method;
using noc::detail::internal::read_bool_prop;

bool is_readable_memory(const void* ptr, size_t bytes) {
    if (ptr == nullptr || reinterpret_cast<uintptr_t>(ptr) < 0x10000ULL) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(ptr, &mbi, sizeof(mbi)) == 0 || mbi.State != MEM_COMMIT) return false;
    const DWORD prot = mbi.Protect & 0xffU;
    const bool readable = (prot == PAGE_READONLY || prot == PAGE_READWRITE
            || prot == PAGE_WRITECOPY || prot == PAGE_EXECUTE_READ
            || prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY);
    if (!readable || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) return false;
    const uintptr_t start = reinterpret_cast<uintptr_t>(ptr);
    const uintptr_t end = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    return start <= end && (end - start) >= bytes;
}

bool is_valid_native_agent(jlong native_agent) {
    if (native_agent <= 0) return false;
    const auto* words = reinterpret_cast<const void* const*>(static_cast<uintptr_t>(native_agent));
    if (!is_readable_memory(words, sizeof(void*) * 2)) return false;
    return is_readable_memory(words[0], sizeof(void*)) && is_readable_memory(words[1], sizeof(void*));
}

template <typename Fn>
Fn resolve_instrument_proc(const char* symbol) {
    HMODULE mod = GetModuleHandleW(L"instrument.dll");
    if (mod == nullptr) return nullptr;
    return reinterpret_cast<Fn>(GetProcAddress(mod, symbol));
}

jobjectArray empty_class_array(JNIEnv* jni) {
    jclass cls = jni->FindClass("java/lang/Class");
    if (cls == nullptr) return nullptr;
    jobjectArray arr = jni->NewObjectArray(0, cls, nullptr);
    jni->DeleteLocalRef(cls);
    return arr;
}

void throw_named_exception(JNIEnv* jni, const char* class_name, const char* message) {
    jclass cls = jni->FindClass(class_name);
    if (cls != nullptr) {
        jni->ThrowNew(cls, message);
        jni->DeleteLocalRef(cls);
    }
}

jboolean JNICALL guarded_is_modifiable_class0(JNIEnv* jni, jobject self, jlong agent, jclass target) {
    using Fn = jboolean(JNICALL*)(JNIEnv*, jobject, jlong, jclass);
    if (is_valid_native_agent(agent)) {
        if (auto fn = resolve_instrument_proc<Fn>("Java_sun_instrument_InstrumentationImpl_isModifiableClass0")) {
            return fn(jni, self, agent, target);
        }
    }
    return JNI_FALSE;
}

jboolean JNICALL guarded_is_retransform_supported0(JNIEnv* jni, jobject self, jlong agent) {
    using Fn = jboolean(JNICALL*)(JNIEnv*, jobject, jlong);
    if (is_valid_native_agent(agent)) {
        if (auto fn = resolve_instrument_proc<Fn>("Java_sun_instrument_InstrumentationImpl_isRetransformClassesSupported0")) {
            return fn(jni, self, agent);
        }
    }
    return JNI_FALSE;
}

void JNICALL guarded_set_has_transformers(JNIEnv* jni, jobject self, jlong agent, jboolean has) {
    using Fn = void(JNICALL*)(JNIEnv*, jobject, jlong, jboolean);
    if (is_valid_native_agent(agent)) {
        if (auto fn = resolve_instrument_proc<Fn>("Java_sun_instrument_InstrumentationImpl_setHasTransformers")) {
            fn(jni, self, agent, has);
        }
    }
}

void JNICALL guarded_set_has_retransform_transformers(JNIEnv* jni, jobject self, jlong agent, jboolean has) {
    using Fn = void(JNICALL*)(JNIEnv*, jobject, jlong, jboolean);
    if (is_valid_native_agent(agent)) {
        if (auto fn = resolve_instrument_proc<Fn>("Java_sun_instrument_InstrumentationImpl_setHasRetransformableTransformers")) {
            fn(jni, self, agent, has);
        }
    }
}

void JNICALL guarded_retransform_classes0(JNIEnv* jni, jobject self, jlong agent, jobjectArray classes) {
    using Fn = void(JNICALL*)(JNIEnv*, jobject, jlong, jobjectArray);
    if (is_valid_native_agent(agent)) {
        if (auto fn = resolve_instrument_proc<Fn>("Java_sun_instrument_InstrumentationImpl_retransformClasses0")) {
            fn(jni, self, agent, classes);
            return;
        }
    }
    throw_named_exception(jni, "java/lang/UnsupportedOperationException", "Blocked invalid Instrumentation agent");
}

void JNICALL guarded_redefine_classes0(JNIEnv* jni, jobject self, jlong agent, jobjectArray defs) {
    using Fn = void(JNICALL*)(JNIEnv*, jobject, jlong, jobjectArray);
    if (is_valid_native_agent(agent)) {
        if (auto fn = resolve_instrument_proc<Fn>("Java_sun_instrument_InstrumentationImpl_redefineClasses0")) {
            fn(jni, self, agent, defs);
            return;
        }
    }
    throw_named_exception(jni, "java/lang/UnsupportedOperationException", "Blocked invalid Instrumentation agent");
}

jobjectArray JNICALL guarded_get_all_loaded_classes0(JNIEnv* jni, jobject self, jlong agent) {
    using Fn = jobjectArray(JNICALL*)(JNIEnv*, jobject, jlong);
    if (is_valid_native_agent(agent)) {
        if (auto fn = resolve_instrument_proc<Fn>("Java_sun_instrument_InstrumentationImpl_getAllLoadedClasses0")) {
            return fn(jni, self, agent);
        }
    }
    return empty_class_array(jni);
}

jobjectArray JNICALL guarded_get_initiated_classes0(JNIEnv* jni, jobject self, jlong agent, jobject loader) {
    using Fn = jobjectArray(JNICALL*)(JNIEnv*, jobject, jlong, jobject);
    if (is_valid_native_agent(agent)) {
        if (auto fn = resolve_instrument_proc<Fn>("Java_sun_instrument_InstrumentationImpl_getInitiatedClasses0")) {
            return fn(jni, self, agent, loader);
        }
    }
    return empty_class_array(jni);
}

jlong JNICALL guarded_get_object_size0(JNIEnv* jni, jobject self, jlong agent, jobject obj) {
    using Fn = jlong(JNICALL*)(JNIEnv*, jobject, jlong, jobject);
    if (is_valid_native_agent(agent)) {
        if (auto fn = resolve_instrument_proc<Fn>("Java_sun_instrument_InstrumentationImpl_getObjectSize0")) {
            return fn(jni, self, agent, obj);
        }
    }
    return 0;
}

void JNICALL guarded_append_class_loader_search0(JNIEnv* jni, jobject self, jlong agent, jstring path, jboolean boot) {
    using Fn = void(JNICALL*)(JNIEnv*, jobject, jlong, jstring, jboolean);
    if (is_valid_native_agent(agent)) {
        if (auto fn = resolve_instrument_proc<Fn>("Java_sun_instrument_InstrumentationImpl_appendToClassLoaderSearch0")) {
            fn(jni, self, agent, path, boot);
        }
    }
}

void JNICALL guarded_set_native_method_prefixes(JNIEnv* jni, jobject self, jlong agent,
        jobjectArray prefixes, jboolean retransformable) {
    using Fn = void(JNICALL*)(JNIEnv*, jobject, jlong, jobjectArray, jboolean);
    if (is_valid_native_agent(agent)) {
        if (auto fn = resolve_instrument_proc<Fn>("Java_sun_instrument_InstrumentationImpl_setNativeMethodPrefixes")) {
            fn(jni, self, agent, prefixes, retransformable);
        }
    }
}

void JNICALL guarded_load_agent0(JNIEnv* jni, jclass, jstring) {
    throw_named_exception(jni, "java/lang/SecurityException", "Blocked dynamic agent attach");
}

void register_instrumentation_guards(JNIEnv* jni, jclass inst_cls) {
    if (jni == nullptr || inst_cls == nullptr || !read_bool_prop("noc.blockAttach", true)) return;
    static const JNINativeMethod kMethods[] = {
            {const_cast<char*>("isModifiableClass0"), const_cast<char*>("(JLjava/lang/Class;)Z"),
                    reinterpret_cast<void*>(&guarded_is_modifiable_class0)},
            {const_cast<char*>("isRetransformClassesSupported0"), const_cast<char*>("(J)Z"),
                    reinterpret_cast<void*>(&guarded_is_retransform_supported0)},
            {const_cast<char*>("setHasTransformers"), const_cast<char*>("(JZ)V"),
                    reinterpret_cast<void*>(&guarded_set_has_transformers)},
            {const_cast<char*>("setHasRetransformableTransformers"), const_cast<char*>("(JZ)V"),
                    reinterpret_cast<void*>(&guarded_set_has_retransform_transformers)},
            {const_cast<char*>("retransformClasses0"), const_cast<char*>("(J[Ljava/lang/Class;)V"),
                    reinterpret_cast<void*>(&guarded_retransform_classes0)},
            {const_cast<char*>("redefineClasses0"), const_cast<char*>("(J[Ljava/lang/instrument/ClassDefinition;)V"),
                    reinterpret_cast<void*>(&guarded_redefine_classes0)},
            {const_cast<char*>("getAllLoadedClasses0"), const_cast<char*>("(J)[Ljava/lang/Class;"),
                    reinterpret_cast<void*>(&guarded_get_all_loaded_classes0)},
            {const_cast<char*>("getInitiatedClasses0"), const_cast<char*>("(JLjava/lang/ClassLoader;)[Ljava/lang/Class;"),
                    reinterpret_cast<void*>(&guarded_get_initiated_classes0)},
            {const_cast<char*>("getObjectSize0"), const_cast<char*>("(JLjava/lang/Object;)J"),
                    reinterpret_cast<void*>(&guarded_get_object_size0)},
            {const_cast<char*>("appendToClassLoaderSearch0"), const_cast<char*>("(JLjava/lang/String;Z)V"),
                    reinterpret_cast<void*>(&guarded_append_class_loader_search0)},
            {const_cast<char*>("setNativeMethodPrefixes"), const_cast<char*>("(J[Ljava/lang/String;Z)V"),
                    reinterpret_cast<void*>(&guarded_set_native_method_prefixes)},
            {const_cast<char*>("loadAgent0"), const_cast<char*>("(Ljava/lang/String;)V"),
                    reinterpret_cast<void*>(&guarded_load_agent0)},
    };
    jni->RegisterNatives(inst_cls, kMethods, static_cast<jint>(sizeof(kMethods) / sizeof(kMethods[0])));
    clear_jni_exception(jni);
}

std::atomic<bool> jni_table_guard_active{false};
std::mutex jni_table_guard_mutex;
jniNativeInterface orig_jni_table{};
jniNativeInterface guarded_jni_table{};
bool jni_table_captured = false;
std::atomic<std::uint64_t> jni_define_blocked{0};
std::atomic<std::uint64_t> jni_register_blocked{0};
std::atomic<std::uint64_t> jni_field_blocked{0};

DWORD noc_self_jni_tls_slot() {
    static std::atomic<DWORD> slot{TLS_OUT_OF_INDEXES};
    DWORD current = slot.load(std::memory_order_acquire);
    if (current != TLS_OUT_OF_INDEXES) return current;
    DWORD allocated = TlsAlloc();
    if (allocated == TLS_OUT_OF_INDEXES) return TLS_OUT_OF_INDEXES;
    DWORD expected = TLS_OUT_OF_INDEXES;
    if (!slot.compare_exchange_strong(expected, allocated, std::memory_order_acq_rel)) {
        TlsFree(allocated);
        return expected;
    }
    return allocated;
}

bool is_noc_self_jni() {
    const DWORD slot = noc_self_jni_tls_slot();
    return slot != TLS_OUT_OF_INDEXES
            && reinterpret_cast<std::intptr_t>(TlsGetValue(slot)) > 0;
}

jclass JNICALL guarded_jni_define_class(JNIEnv* env, const char* name, jobject loader,
        const jbyte* buf, jsize len) {
    if (jni_table_guard_active.load(std::memory_order_relaxed)
            && !is_noc_self_jni() && name != nullptr) {
        if (is_cflh_muted_class(name)
                || (std::strncmp(name, "scorn/noc/", 10) == 0
                        && !is_game_or_child_loader(env, loader))) {
            jni_define_blocked.fetch_add(1, std::memory_order_relaxed);
            return nullptr;
        }
    }
    return orig_jni_table.DefineClass != nullptr
            ? orig_jni_table.DefineClass(env, name, loader, buf, len) : nullptr;
}

jint JNICALL guarded_jni_register_natives(JNIEnv* env, jclass clazz,
        const JNINativeMethod* methods, jint nMethods) {
    if (jni_table_guard_active.load(std::memory_order_relaxed)
            && !is_noc_self_jni() && clazz != nullptr && runtime != nullptr) {
        bool block = false;
        JvmtiBuffer<char> sig;
        if (runtime->GetClassSignature(clazz, &sig.bytes, nullptr) == JVMTI_ERROR_NONE && sig.bytes != nullptr) {
            if (std::strncmp(sig.bytes, "Lscorn/noc/", 11) == 0
                    || std::strncmp(sig.bytes, "Lcpw/mods/earlyext/", 19) == 0
                    || std::strcmp(sig.bytes, "Lsun/instrument/InstrumentationImpl;") == 0) {
                block = true;
            } else if ((std::strcmp(sig.bytes, "Lorg/lwjgl/opengl/GL11C;") == 0
                            || std::strcmp(sig.bytes, "Lorg/lwjgl/opengl/GL12C;") == 0
                            || std::strcmp(sig.bytes, "Lorg/lwjgl/opengl/GL14C;") == 0
                            || std::strcmp(sig.bytes, "Lorg/lwjgl/opengl/GL31C;") == 0
                            || std::strcmp(sig.bytes, "Lorg/lwjgl/opengl/GL32C;") == 0)
                    && methods != nullptr && nMethods > 0) {
                for (jint i = 0; i < nMethods; ++i) {
                    const char* mn = methods[i].name;
                    if (mn == nullptr) continue;
                    if (is_wrapped_lwjgl_draw_method(mn)) {
                        block = true;
                        break;
                    }
                }
            } else {
                const std::size_t slen = std::strlen(sig.bytes);
                if (slen > 2 && sig.bytes[0] == 'L' && sig.bytes[slen - 1] == ';') {
                    std::string internal(sig.bytes + 1, slen - 2);
                    if (is_cflh_muted_class(internal.c_str())) {
                        block = true;
                    }
                }
            }
        }
        if (block) {
            jni_register_blocked.fetch_add(1, std::memory_order_relaxed);
            return JNI_OK;
        }
    }
    return orig_jni_table.RegisterNatives != nullptr
            ? orig_jni_table.RegisterNatives(env, clazz, methods, nMethods) : JNI_ERR;
}

void JNICALL guarded_jni_set_float_field(JNIEnv* env, jobject obj, jfieldID fieldID, jfloat val) {
    if (obj != nullptr
            && jni_table_guard_active.load(std::memory_order_relaxed)
            && has_protected_holder.load(std::memory_order_relaxed)
            && !is_noc_self_jni()
            && tag_env != nullptr
            && (val <= 0.0F || std::isnan(val))) {
        jlong t = 0;
        if (tag_env->GetTag(obj, &t) == JVMTI_ERROR_NONE && t == protected_holder_tag) {
            jni_field_blocked.fetch_add(1, std::memory_order_relaxed);
            return;
        }
    }
    if (orig_jni_table.SetFloatField != nullptr) {
        orig_jni_table.SetFloatField(env, obj, fieldID, val);
    }
}

void JNICALL guarded_jni_set_object_field(JNIEnv* env, jobject obj, jfieldID fieldID, jobject val) {
    if (obj != nullptr
            && jni_table_guard_active.load(std::memory_order_relaxed)
            && has_protected_holder.load(std::memory_order_relaxed)
            && !is_noc_self_jni()
            && tag_env != nullptr) {
        const jfieldID rr = cached_removal_reason_fid.load(std::memory_order_relaxed);
        const jfieldID ed = cached_entity_data_fid.load(std::memory_order_relaxed);
        const jfieldID cb = cached_level_callback_fid.load(std::memory_order_relaxed);
        const jfieldID items = cached_items_by_id_fid.load(std::memory_order_relaxed);
        const bool dangerous = (rr != nullptr && fieldID == rr && val != nullptr)
                || (ed != nullptr && fieldID == ed && val == nullptr)
                || (cb != nullptr && fieldID == cb && val != nullptr)
                || (items != nullptr && fieldID == items && val == nullptr);
        if (dangerous) {
            jlong t = 0;
            if (tag_env->GetTag(obj, &t) == JVMTI_ERROR_NONE && t == protected_holder_tag) {
                jni_field_blocked.fetch_add(1, std::memory_order_relaxed);
                return;
            }
        }
    }
    if (orig_jni_table.SetObjectField != nullptr) {
        orig_jni_table.SetObjectField(env, obj, fieldID, val);
    }
}

}  // namespace

ScopedNocSelfJni::ScopedNocSelfJni() {
    const DWORD slot = noc_self_jni_tls_slot();
    if (slot != TLS_OUT_OF_INDEXES) {
        const auto depth = reinterpret_cast<std::intptr_t>(TlsGetValue(slot));
        TlsSetValue(slot, reinterpret_cast<void*>(depth + 1));
    }
}

ScopedNocSelfJni::~ScopedNocSelfJni() {
    const DWORD slot = noc_self_jni_tls_slot();
    if (slot != TLS_OUT_OF_INDEXES) {
        const auto depth = reinterpret_cast<std::intptr_t>(TlsGetValue(slot));
        TlsSetValue(slot, reinterpret_cast<void*>(depth > 1 ? depth - 1 : 0));
    }
}

bool install_or_reassert_jni_table_guard(JNIEnv* jni) {
    if (runtime == nullptr) return false;
    std::lock_guard<std::mutex> lock(jni_table_guard_mutex);
    if (!jni_table_captured) {
        jniNativeInterface* raw_tbl = nullptr;
        if (runtime->GetJNIFunctionTable(&raw_tbl) != JVMTI_ERROR_NONE || raw_tbl == nullptr) {
            return false;
        }
        orig_jni_table = *raw_tbl;
        guarded_jni_table = *raw_tbl;
        runtime->Deallocate(reinterpret_cast<unsigned char*>(raw_tbl));
        guarded_jni_table.DefineClass = guarded_jni_define_class;
        guarded_jni_table.RegisterNatives = guarded_jni_register_natives;
        guarded_jni_table.SetFloatField = guarded_jni_set_float_field;
        guarded_jni_table.SetObjectField = guarded_jni_set_object_field;
        jni_table_captured = true;
    }
    if (runtime->SetJNIFunctionTable(&guarded_jni_table) != JVMTI_ERROR_NONE) {
        return false;
    }
    jni_table_guard_active.store(true, std::memory_order_release);
    hotspot::refresh_jni_table_baseline(jni, &guarded_jni_table);
    return true;
}

void shutdown_jni_table_guard(JNIEnv* jni) {
    std::lock_guard<std::mutex> lock(jni_table_guard_mutex);
    jni_table_guard_active.store(false, std::memory_order_release);
    if (runtime != nullptr && jni_table_captured) {
        runtime->SetJNIFunctionTable(nullptr);
        hotspot::refresh_jni_table_baseline(jni, &orig_jni_table);
    }
}

jlong jni_table_guard_stats() {
    const std::uint64_t active_bit = jni_table_guard_active.load(std::memory_order_acquire) ? (1ULL << 63) : 0ULL;
    const std::uint64_t def_blk = (jni_define_blocked.load(std::memory_order_relaxed) & 0xFFFFULL) << 32;
    const std::uint64_t reg_blk = (jni_register_blocked.load(std::memory_order_relaxed) & 0xFFFFULL) << 16;
    const std::uint64_t fld_blk = jni_field_blocked.load(std::memory_order_relaxed) & 0xFFFFULL;
    return static_cast<jlong>(active_bit | def_blk | reg_blk | fld_blk);
}

namespace internal {

void register_instrumentation_guards(JNIEnv* jni, jclass inst_cls) {
    noc::detail::register_instrumentation_guards(jni, inst_cls);
}

bool is_noc_self_jni() {
    return noc::detail::is_noc_self_jni();
}

}  // namespace internal
}  // namespace noc::detail

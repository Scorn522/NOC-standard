#include "noc/jvmti_guard.hpp"
#include "noc/bridge_state.hpp"
#include "noc/class_scanner.hpp"
#include "noc/game_ports.hpp"
#include "noc/gl_overlay.hpp"
#include "noc/heap_sweep.hpp"
#include "noc/hotspot_stealth.hpp"
#include "noc/hotspot_structs.hpp"
#include "noc/jvm_recovery.hpp"
#include "noc/win_guard.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <new>
#include <unordered_set>
#include <vector>
#include <windows.h>

namespace noc::detail {
namespace {

std::mutex baseline_mutex;
std::mutex client_snapshot_mutex;
std::mutex late_guard_mutex;
std::atomic<bool> game_baselines_ready{false};
std::atomic<bool> in_heartbeat_probe{false};
std::atomic<std::uint64_t> cflh_heartbeat_ticks{0};

enum class BpAction : std::uint8_t { VoidReturn = 0, FalseReturn = 1, TrueReturn = 2, ZeroFloatReturn = 3 };

struct BpRule {
    jmethodID method;
    BpAction action;
};

std::mutex bp_mutex;
jvmtiEnv* bp_env = nullptr;
std::vector<BpRule> bp_rules;
constexpr std::size_t kMaxBreakpoints = 64;

std::mutex cflh_mute_mutex;
std::vector<std::string> cflh_muted_prefixes;
std::atomic<std::uint64_t> cflh_mute_epoch{1};
std::atomic<std::uint64_t> class_tag_epoch{1};
jmethodID neutralize_loaded_method = nullptr;
constexpr std::size_t kMaxCflhMutedPrefixes = 64;

std::atomic<bool> alloc_watch_enabled{true};
std::atomic<bool> alloc_watch_armed{false};
std::atomic<std::uint64_t> alloc_respawns_caught{0};
std::mutex alloc_watch_mutex;
std::vector<jclass> tagged_executed_classes;
struct CaughtRespawn {
    jobject gref;
    ULONGLONG captured_ms;
};
std::vector<CaughtRespawn> caught_respawns;
constexpr std::size_t kMaxTaggedExecutedClasses = 128;
constexpr std::size_t kMaxCaughtRespawns = 128;
constexpr ULONGLONG kCaughtRespawnTtlMs = 2000ULL;

bool is_protected_cflh_prefix(const char* p) {
    if (p == nullptr || *p == '\0') return true;
    static constexpr const char* kProtected[] = {
        "java/", "javax/", "jdk/", "sun/", "net/minecraft/", "net/minecraftforge/",
        "com/mojang/", "cpw/mods/", "org/apache/", "org/slf4j/", "io/netty/",
        "org/lwjgl/", "com/google/", "org/spongepowered/", "scorn/noc/"
    };
    for (const char* k : kProtected) {
        if (std::strncmp(p, k, std::strlen(k)) == 0) return true;
    }
    return false;
}

bool is_cflh_muted_class(const char* name) {
    if (is_protected_cflh_prefix(name)) return false;
    std::lock_guard<std::mutex> lock(cflh_mute_mutex);
    for (const auto& prefix : cflh_muted_prefixes) {
        if (std::strncmp(name, prefix.c_str(), prefix.size()) == 0) return true;
    }
    return false;
}

bool is_protected_alloc_sig(const char* sig) {
    if (sig == nullptr || sig[0] != 'L') return true;
    const std::size_t len = std::strlen(sig);
    if (len < 3 || sig[len - 1] != ';') return true;
    static constexpr const char* kProtectedSigs[] = {
        "Ljava/", "Ljavax/", "Ljakarta/", "Ljdk/", "Lsun/", "Lcom/sun/",
        "Lnet/minecraft/", "Lcom/mojang/", "Lnet/minecraftforge/",
        "Lcpw/mods/", "Lscorn/noc/", "Lit/unimi/", "Lcom/google/",
        "Lorg/apache/", "Lorg/spongepowered/", "Lorg/lwjgl/",
        "Lorg/objectweb/", "Lorg/slf4j/", "Lio/netty/"
    };
    for (const char* p : kProtectedSigs) {
        if (std::strncmp(sig, p, std::strlen(p)) == 0) return true;
    }
    return false;
}

std::uint64_t current_provenance_epoch() {
    return cflh_mute_epoch.load(std::memory_order_acquire)
            ^ (class_tag_epoch.load(std::memory_order_acquire) << 32);
}

void JNICALL on_object_alloc(jvmtiEnv*, JNIEnv* jni, jthread, jobject object,
        jclass object_klass, jlong) {
    if (!alloc_watch_armed.load(std::memory_order_relaxed)
            || tag_env == nullptr || object == nullptr || object_klass == nullptr) {
        return;
    }
    jlong cls_tag = 0;
    if (tag_env->GetTag(object_klass, &cls_tag) != JVMTI_ERROR_NONE
            || cls_tag != executed_entity_class_tag) {
        return;
    }
    tag_env->SetTag(object, retired_tag);
    alloc_respawns_caught.fetch_add(1, std::memory_order_relaxed);
    if (jni == nullptr || jni->ExceptionCheck()) {
        return;
    }
    std::unique_lock<std::mutex> lock(alloc_watch_mutex, std::try_to_lock);
    if (!lock.owns_lock() || caught_respawns.size() >= kMaxCaughtRespawns) {
        return;
    }
    jobject gref = jni->NewGlobalRef(object);
    if (gref != nullptr) {
        caught_respawns.push_back({gref, GetTickCount64()});
    }
    clear_jni_exception(jni);
}

DWORD in_draw_check_tls_slot() {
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

bool is_in_draw_check() {
    const DWORD slot = in_draw_check_tls_slot();
    return slot != TLS_OUT_OF_INDEXES && TlsGetValue(slot) != nullptr;
}

void set_in_draw_check(bool active) {
    const DWORD slot = in_draw_check_tls_slot();
    if (slot != TLS_OUT_OF_INDEXES) {
        TlsSetValue(slot, active ? reinterpret_cast<void*>(1) : nullptr);
    }
}

struct DrawMethodCacheEntry {
    jmethodID mid{nullptr};
    std::uint64_t epoch{0};
    std::uint8_t state{0};  // 0 = empty, 1 = safe, 2 = disarmed/executed
};

constexpr std::size_t kDrawMethodCacheSize = 1024;
SRWLOCK draw_method_cache_lock = SRWLOCK_INIT;
DrawMethodCacheEntry draw_method_cache[kDrawMethodCacheSize]{};

std::size_t draw_cache_index(jmethodID mid) {
    const auto v = reinterpret_cast<std::uintptr_t>(mid);
    return ((v >> 4) ^ (v >> 13)) & (kDrawMethodCacheSize - 1);
}

bool should_suppress_lwjgl_draw(JNIEnv* jni) {
    if (platform::is_gl_suppress_scope_active()) {
        platform::record_gl_draw_suppressed();
        return true;
    }
    if (!platform::is_gl_render_gate_armed() || runtime == nullptr || jni == nullptr
            || jni->ExceptionCheck() || is_in_draw_check()) {
        return false;
    }
    set_in_draw_check(true);
    bool suppress = false;
    jvmtiFrameInfo frames[12]{};
    jint frame_count = 0;
    if (runtime->GetStackTrace(nullptr, 0, 12, frames, &frame_count) == JVMTI_ERROR_NONE && frame_count > 0) {
        const std::uint64_t cur_epoch = current_provenance_epoch();
        for (jint i = 0; i < frame_count; ++i) {
            jmethodID mid = frames[i].method;
            if (mid == nullptr) continue;
            const std::size_t idx = draw_cache_index(mid);
            std::uint8_t state = 0;
            AcquireSRWLockShared(&draw_method_cache_lock);
            const DrawMethodCacheEntry cached = draw_method_cache[idx];
            ReleaseSRWLockShared(&draw_method_cache_lock);
            if (cached.mid == mid && cached.epoch == cur_epoch && cached.state != 0) {
                state = cached.state;
            } else {
                state = 1;
                jclass decl = nullptr;
                if (runtime->GetMethodDeclaringClass(mid, &decl) == JVMTI_ERROR_NONE && decl != nullptr) {
                    if (tag_env != nullptr) {
                        jlong tag = 0;
                        if (tag_env->GetTag(decl, &tag) == JVMTI_ERROR_NONE
                                && tag == executed_entity_class_tag) {
                            state = 2;
                        }
                    }
                    if (state == 1) {
                        JvmtiBuffer<char> sig;
                        if (runtime->GetClassSignature(decl, &sig.bytes, nullptr) == JVMTI_ERROR_NONE
                                && sig.bytes != nullptr) {
                            const std::size_t slen = std::strlen(sig.bytes);
                            if (slen > 2 && sig.bytes[0] == 'L' && sig.bytes[slen - 1] == ';') {
                                std::string internal(sig.bytes + 1, slen - 2);
                                if (is_cflh_muted_class(internal.c_str())) {
                                    state = 2;
                                }
                            }
                        }
                    }
                    jni->DeleteLocalRef(decl);
                }
                clear_jni_exception(jni);
                AcquireSRWLockExclusive(&draw_method_cache_lock);
                draw_method_cache[idx] = {mid, cur_epoch, state};
                ReleaseSRWLockExclusive(&draw_method_cache_lock);
            }
            if (state == 2) {
                suppress = true;
                break;
            }
        }
    }
    set_in_draw_check(false);
    if (suppress) {
        platform::record_gl_draw_suppressed();
    }
    return suppress;
}

using LwjGlDrawArraysFn = void (JNICALL*)(JNIEnv*, jclass, jint, jint, jint);
using LwjNglDrawElementsFn = void (JNICALL*)(JNIEnv*, jclass, jint, jint, jint, jlong);
using LwjNglDrawRangeElementsFn = void (JNICALL*)(JNIEnv*, jclass, jint, jint, jint, jint, jint, jlong);
using LwjGlDrawArraysInstancedFn = void (JNICALL*)(JNIEnv*, jclass, jint, jint, jint, jint);
using LwjNglDrawElementsInstancedFn = void (JNICALL*)(JNIEnv*, jclass, jint, jint, jint, jlong, jint);
using LwjNglDrawElementsBaseVertexFn = void (JNICALL*)(JNIEnv*, jclass, jint, jint, jint, jlong, jint);
using LwjNglDrawElementsInstancedBaseVertexFn =
        void (JNICALL*)(JNIEnv*, jclass, jint, jint, jint, jlong, jint, jint);
using LwjNglMultiDrawArraysFn = void (JNICALL*)(JNIEnv*, jclass, jint, jlong, jlong, jint);
using LwjNglMultiDrawElementsFn = void (JNICALL*)(JNIEnv*, jclass, jint, jlong, jint, jlong, jint);

std::atomic<LwjGlDrawArraysFn> real_lwjgl_glDrawArrays{nullptr};
std::atomic<LwjNglDrawElementsFn> real_lwjgl_nglDrawElements{nullptr};
std::atomic<LwjNglDrawRangeElementsFn> real_lwjgl_nglDrawRangeElements{nullptr};
std::atomic<LwjGlDrawArraysInstancedFn> real_lwjgl_glDrawArraysInstanced{nullptr};
std::atomic<LwjNglDrawElementsInstancedFn> real_lwjgl_nglDrawElementsInstanced{nullptr};
std::atomic<LwjNglDrawElementsBaseVertexFn> real_lwjgl_nglDrawElementsBaseVertex{nullptr};
std::atomic<LwjNglDrawElementsInstancedBaseVertexFn> real_lwjgl_nglDrawElementsInstancedBaseVertex{nullptr};
std::atomic<LwjNglMultiDrawArraysFn> real_lwjgl_nglMultiDrawArrays{nullptr};
std::atomic<LwjNglMultiDrawElementsFn> real_lwjgl_nglMultiDrawElements{nullptr};

void JNICALL wrapped_lwjgl_glDrawArrays(JNIEnv* jni, jclass cls, jint mode, jint first, jint count) {
    if (should_suppress_lwjgl_draw(jni)) return;
    if (auto orig = real_lwjgl_glDrawArrays.load(std::memory_order_acquire)) {
        orig(jni, cls, mode, first, count);
    }
}

void JNICALL wrapped_lwjgl_nglDrawElements(
        JNIEnv* jni, jclass cls, jint mode, jint count, jint type, jlong indices) {
    if (should_suppress_lwjgl_draw(jni)) return;
    if (auto orig = real_lwjgl_nglDrawElements.load(std::memory_order_acquire)) {
        orig(jni, cls, mode, count, type, indices);
    }
}

void JNICALL wrapped_lwjgl_nglDrawRangeElements(
        JNIEnv* jni, jclass cls, jint mode, jint start, jint end, jint count, jint type, jlong indices) {
    if (should_suppress_lwjgl_draw(jni)) return;
    if (auto orig = real_lwjgl_nglDrawRangeElements.load(std::memory_order_acquire)) {
        orig(jni, cls, mode, start, end, count, type, indices);
    }
}

void JNICALL wrapped_lwjgl_glDrawArraysInstanced(
        JNIEnv* jni, jclass cls, jint mode, jint first, jint count, jint primcount) {
    if (should_suppress_lwjgl_draw(jni)) return;
    if (auto orig = real_lwjgl_glDrawArraysInstanced.load(std::memory_order_acquire)) {
        orig(jni, cls, mode, first, count, primcount);
    }
}

void JNICALL wrapped_lwjgl_nglDrawElementsInstanced(
        JNIEnv* jni, jclass cls, jint mode, jint count, jint type, jlong indices, jint primcount) {
    if (should_suppress_lwjgl_draw(jni)) return;
    if (auto orig = real_lwjgl_nglDrawElementsInstanced.load(std::memory_order_acquire)) {
        orig(jni, cls, mode, count, type, indices, primcount);
    }
}

void JNICALL wrapped_lwjgl_nglDrawElementsBaseVertex(
        JNIEnv* jni, jclass cls, jint mode, jint count, jint type, jlong indices, jint basevertex) {
    if (should_suppress_lwjgl_draw(jni)) return;
    if (auto orig = real_lwjgl_nglDrawElementsBaseVertex.load(std::memory_order_acquire)) {
        orig(jni, cls, mode, count, type, indices, basevertex);
    }
}

void JNICALL wrapped_lwjgl_nglDrawElementsInstancedBaseVertex(JNIEnv* jni, jclass cls,
        jint mode, jint count, jint type, jlong indices, jint primcount, jint basevertex) {
    if (should_suppress_lwjgl_draw(jni)) return;
    if (auto orig = real_lwjgl_nglDrawElementsInstancedBaseVertex.load(std::memory_order_acquire)) {
        orig(jni, cls, mode, count, type, indices, primcount, basevertex);
    }
}

void JNICALL wrapped_lwjgl_nglMultiDrawArrays(
        JNIEnv* jni, jclass cls, jint mode, jlong first, jlong count, jint drawcount) {
    if (should_suppress_lwjgl_draw(jni)) return;
    if (auto orig = real_lwjgl_nglMultiDrawArrays.load(std::memory_order_acquire)) {
        orig(jni, cls, mode, first, count, drawcount);
    }
}

void JNICALL wrapped_lwjgl_nglMultiDrawElements(
        JNIEnv* jni, jclass cls, jint mode, jlong count, jint type, jlong indices, jint drawcount) {
    if (should_suppress_lwjgl_draw(jni)) return;
    if (auto orig = real_lwjgl_nglMultiDrawElements.load(std::memory_order_acquire)) {
        orig(jni, cls, mode, count, type, indices, drawcount);
    }
}

template <typename Fn>
bool bind_lwjgl_draw_slot(std::atomic<Fn>& real_slot, Fn wrapper, void* address, void** new_address_ptr) {
    if (new_address_ptr == nullptr || address == reinterpret_cast<void*>(wrapper)) {
        return false;
    }
    Fn expected = nullptr;
    if (real_slot.compare_exchange_strong(expected, reinterpret_cast<Fn>(address),
            std::memory_order_acq_rel, std::memory_order_acquire)) {
        platform::record_gl_draw_wrapped();
    }
    *new_address_ptr = reinterpret_cast<void*>(wrapper);
    return true;
}

bool try_wrap_lwjgl_draw_bind(jvmtiEnv* env, const char* class_sig, jmethodID method,
        void* address, void** new_address_ptr) {
    if (class_sig == nullptr || new_address_ptr == nullptr
            || std::strncmp(class_sig, "Lorg/lwjgl/opengl/GL", 20) != 0) {
        return false;
    }
    JvmtiBuffer<char> mname;
    JvmtiBuffer<char> mdesc;
    if (env->GetMethodName(method, &mname.bytes, &mdesc.bytes, nullptr) != JVMTI_ERROR_NONE
            || mname.bytes == nullptr || mdesc.bytes == nullptr) {
        return false;
    }
    if (std::strcmp(class_sig, "Lorg/lwjgl/opengl/GL11C;") == 0) {
        if (std::strcmp(mname.bytes, "glDrawArrays") == 0 && std::strcmp(mdesc.bytes, "(III)V") == 0) {
            return bind_lwjgl_draw_slot(real_lwjgl_glDrawArrays, wrapped_lwjgl_glDrawArrays, address, new_address_ptr);
        }
        if (std::strcmp(mname.bytes, "nglDrawElements") == 0 && std::strcmp(mdesc.bytes, "(IIIJ)V") == 0) {
            return bind_lwjgl_draw_slot(real_lwjgl_nglDrawElements, wrapped_lwjgl_nglDrawElements, address, new_address_ptr);
        }
    } else if (std::strcmp(class_sig, "Lorg/lwjgl/opengl/GL12C;") == 0) {
        if (std::strcmp(mname.bytes, "nglDrawRangeElements") == 0 && std::strcmp(mdesc.bytes, "(IIIIIJ)V") == 0) {
            return bind_lwjgl_draw_slot(real_lwjgl_nglDrawRangeElements, wrapped_lwjgl_nglDrawRangeElements,
                    address, new_address_ptr);
        }
    } else if (std::strcmp(class_sig, "Lorg/lwjgl/opengl/GL14C;") == 0) {
        if (std::strcmp(mname.bytes, "nglMultiDrawArrays") == 0 && std::strcmp(mdesc.bytes, "(IJJI)V") == 0) {
            return bind_lwjgl_draw_slot(real_lwjgl_nglMultiDrawArrays, wrapped_lwjgl_nglMultiDrawArrays,
                    address, new_address_ptr);
        }
        if (std::strcmp(mname.bytes, "nglMultiDrawElements") == 0 && std::strcmp(mdesc.bytes, "(IJIJI)V") == 0) {
            return bind_lwjgl_draw_slot(real_lwjgl_nglMultiDrawElements, wrapped_lwjgl_nglMultiDrawElements,
                    address, new_address_ptr);
        }
    } else if (std::strcmp(class_sig, "Lorg/lwjgl/opengl/GL31C;") == 0) {
        if (std::strcmp(mname.bytes, "glDrawArraysInstanced") == 0 && std::strcmp(mdesc.bytes, "(IIII)V") == 0) {
            return bind_lwjgl_draw_slot(real_lwjgl_glDrawArraysInstanced, wrapped_lwjgl_glDrawArraysInstanced,
                    address, new_address_ptr);
        }
        if (std::strcmp(mname.bytes, "nglDrawElementsInstanced") == 0 && std::strcmp(mdesc.bytes, "(IIIJI)V") == 0) {
            return bind_lwjgl_draw_slot(real_lwjgl_nglDrawElementsInstanced, wrapped_lwjgl_nglDrawElementsInstanced,
                    address, new_address_ptr);
        }
    } else if (std::strcmp(class_sig, "Lorg/lwjgl/opengl/GL32C;") == 0) {
        if (std::strcmp(mname.bytes, "nglDrawElementsBaseVertex") == 0 && std::strcmp(mdesc.bytes, "(IIIJI)V") == 0) {
            return bind_lwjgl_draw_slot(real_lwjgl_nglDrawElementsBaseVertex, wrapped_lwjgl_nglDrawElementsBaseVertex,
                    address, new_address_ptr);
        }
        if (std::strcmp(mname.bytes, "nglDrawElementsInstancedBaseVertex") == 0
                && std::strcmp(mdesc.bytes, "(IIIJII)V") == 0) {
            return bind_lwjgl_draw_slot(real_lwjgl_nglDrawElementsInstancedBaseVertex,
                    wrapped_lwjgl_nglDrawElementsInstancedBaseVertex, address, new_address_ptr);
        }
    }
    return false;
}

// Explicit Win32 TLS avoids compiler .tls slots that manually mapped PEs do not allocate.
DWORD in_class_hook_tls_slot() {
    static std::atomic<DWORD> slot{TLS_OUT_OF_INDEXES};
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

bool is_in_class_hook() {
    DWORD slot = in_class_hook_tls_slot();
    return slot != TLS_OUT_OF_INDEXES && TlsGetValue(slot) != nullptr;
}

void set_in_class_hook(bool active) {
    DWORD slot = in_class_hook_tls_slot();
    if (slot != TLS_OUT_OF_INDEXES) {
        TlsSetValue(slot, active ? reinterpret_cast<void*>(1) : nullptr);
    }
}

struct ClassHookScope {
    JNIEnv* jni;
    explicit ClassHookScope(JNIEnv* jni) : jni(jni) { set_in_class_hook(true); }
    ~ClassHookScope() {
        if (jni->ExceptionCheck()) {
            jni->ExceptionDescribe();
            clear_jni_exception(jni);
        }
        set_in_class_hook(false);
    }
};

bool replace_baseline(jvmtiEnv* env, jint length, const unsigned char* bytes,
        jint baseline_length, const unsigned char* baseline, jint* output_length, unsigned char** output) {
    // Chaining passes the previous environment's bytes as input, owned by the VM.
    // Never release that input or replace an already-populated output slot.
    if (*output != nullptr || baseline == nullptr || baseline_length <= 0) return false;
    if (length == baseline_length && std::memcmp(bytes, baseline, length) == 0) return false;
    unsigned char* restored = nullptr;
    if (env->Allocate(baseline_length, &restored) != JVMTI_ERROR_NONE) return false;
    std::memcpy(restored, baseline, baseline_length);
    *output_length = baseline_length;
    *output = restored;
    return true;
}

bool can_enter_class_hook(JNIEnv* jni, jobject loader, const char* name,
        jint length, const unsigned char* bytes, jint* output_length, unsigned char** output,
        std::string* resolved_name = nullptr) {
    if (is_in_class_hook() || jni == nullptr || loader == nullptr || length <= 0 || bytes == nullptr
            || output_length == nullptr || output == nullptr || *output != nullptr || jni->ExceptionCheck()) {
        return false;
    }
    if (name != nullptr && *name != '\0') return true;
    if (length <= 16) return false;
    std::string extracted = extract_internal_class_name(length, bytes);
    if (extracted.empty() || should_skip_class(extracted.c_str())) return false;
    if (resolved_name != nullptr) *resolved_name = std::move(extracted);
    return true;
}

void apply_game_transform(jvmtiEnv* env, JNIEnv* jni, bool rewriting, jobject loader,
        const char* name, jint length, const unsigned char* bytes,
        jint* output_length, unsigned char** output) {
    if (*output != nullptr || jni->ExceptionCheck() || !is_game_or_child_loader(jni, loader)
            || jni->PushLocalFrame(5) != JNI_OK) return;

    jstring class_name = jni->NewStringUTF(name);
    if (class_name != nullptr) {
        jbyteArray input = jni->NewByteArray(length);
        if (input != nullptr) {
            jni->SetByteArrayRegion(input, 0, length, reinterpret_cast<const jbyte*>(bytes));
            jbyteArray baseline = nullptr;
            if (!jni->ExceptionCheck() && rewriting && std::strcmp(name, client_name) == 0) {
                std::vector<unsigned char> first_load_copy;
                {
                    std::lock_guard<std::mutex> lock(client_snapshot_mutex);
                    first_load_copy = client_first_load;
                }
                if (!first_load_copy.empty()) {
                    baseline = jni->NewByteArray(static_cast<jsize>(first_load_copy.size()));
                    if (baseline != nullptr) {
                        jni->SetByteArrayRegion(baseline, 0,
                                static_cast<jsize>(first_load_copy.size()),
                                reinterpret_cast<const jbyte*>(first_load_copy.data()));
                    }
                }
            }
            if (!jni->ExceptionCheck()) {
                auto changed = static_cast<jbyteArray>(
                        jni->CallStaticObjectMethod(transform_host, transform_method, class_name, input,
                                static_cast<jboolean>(rewriting), baseline));
                if (changed != nullptr && !jni->ExceptionCheck()) {
                    const jint size = jni->GetArrayLength(changed);
                    unsigned char* replacement = nullptr;
                    if (size > 0 && env->Allocate(size, &replacement) == JVMTI_ERROR_NONE) {
                        jni->GetByteArrayRegion(changed, 0, size, reinterpret_cast<jbyte*>(replacement));
                        if (jni->ExceptionCheck()) env->Deallocate(replacement);
                        else {
                            *output_length = size;
                            *output = replacement;
                        }
                    }
                }
            }
        }
    }
    jni->PopLocalFrame(nullptr);
}

bool read_bool_prop(const char* name, bool default_value) {
    if (runtime == nullptr) return default_value;
    char* val = nullptr;
    bool result = default_value;
    if (runtime->GetSystemProperty(name, &val) == JVMTI_ERROR_NONE && val != nullptr) {
        result = std::strcmp(val, "false") != 0;
        runtime->Deallocate(reinterpret_cast<unsigned char*>(val));
    }
    return result;
}

bool read_java_bool_prop(JNIEnv* jni, const char* name, bool default_value) {
    if (jni != nullptr && name != nullptr && !jni->ExceptionCheck()) {
        jclass sys_cls = jni->FindClass("java/lang/System");
        if (sys_cls != nullptr) {
            jmethodID mid = jni->GetStaticMethodID(sys_cls, "getProperty",
                    "(Ljava/lang/String;)Ljava/lang/String;");
            if (mid != nullptr) {
                jstring key = jni->NewStringUTF(name);
                if (key != nullptr) {
                    auto jval = static_cast<jstring>(jni->CallStaticObjectMethod(sys_cls, mid, key));
                    jni->DeleteLocalRef(key);
                    if (jval != nullptr && !jni->ExceptionCheck()) {
                        const char* raw = jni->GetStringUTFChars(jval, nullptr);
                        if (raw != nullptr) {
                            const bool res = default_value
                                    ? (std::strcmp(raw, "false") != 0)
                                    : (std::strcmp(raw, "true") == 0);
                            jni->ReleaseStringUTFChars(jval, raw);
                            jni->DeleteLocalRef(jval);
                            jni->DeleteLocalRef(sys_cls);
                            clear_jni_exception(jni);
                            return res;
                        }
                        jni->DeleteLocalRef(jval);
                    }
                }
            }
            jni->DeleteLocalRef(sys_cls);
        }
        clear_jni_exception(jni);
    }
    return read_bool_prop(name, default_value);
}

bool is_jdk_guard_target(const char* name) {
    return name != nullptr && (std::strcmp(name, "java/lang/Runtime") == 0
            || std::strcmp(name, "java/lang/Shutdown") == 0
            || std::strcmp(name, "java/lang/Thread") == 0
            || std::strcmp(name, "java/lang/ProcessImpl") == 0
            || std::strcmp(name, "sun/instrument/InstrumentationImpl") == 0
            || std::strcmp(name, "com/sun/tools/attach/VirtualMachine") == 0
            || std::strcmp(name, "sun/tools/attach/AttachProviderImpl") == 0
            || std::strcmp(name, "sun/tools/attach/HotSpotAttachProvider") == 0
            || std::strcmp(name, "sun/tools/attach/HotSpotVirtualMachine") == 0
            || std::strcmp(name, "jdk/internal/loader/NativeLibraries") == 0);
}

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

void apply_jdk_guard(jvmtiEnv* env, JNIEnv* jni, const char* name, jint length,
        const unsigned char* bytes, jint* output_length, unsigned char** output) {
    if (jni->PushLocalFrame(6) != JNI_OK) return;
    jstring jname = jni->NewStringUTF(name);
    jbyteArray input = jname != nullptr ? jni->NewByteArray(length) : nullptr;
    if (jname != nullptr && input != nullptr && !jni->ExceptionCheck()) {
        jni->SetByteArrayRegion(input, 0, length, reinterpret_cast<const jbyte*>(bytes));
        const jboolean guard_exit = read_bool_prop("noc.guardExit", true) ? JNI_TRUE : JNI_FALSE;
        const jboolean block_attach = read_bool_prop("noc.blockAttach", true) ? JNI_TRUE : JNI_FALSE;
        auto changed = static_cast<jbyteArray>(jni->CallStaticObjectMethod(
                transform_host, jdk_guard_method, jname, input, guard_exit, block_attach));
        if (changed != nullptr && !jni->ExceptionCheck()) {
            const jint size = jni->GetArrayLength(changed);
            unsigned char* replacement = nullptr;
            if (size > 0 && env->Allocate(size, &replacement) == JVMTI_ERROR_NONE) {
                jni->GetByteArrayRegion(changed, 0, size, reinterpret_cast<jbyte*>(replacement));
                if (jni->ExceptionCheck()) {
                    env->Deallocate(replacement);
                } else {
                    *output_length = size;
                    *output = replacement;
                }
            }
        }
    }
    clear_jni_exception(jni);
    jni->PopLocalFrame(nullptr);
}

void JNICALL class_file_load(jvmtiEnv* env, JNIEnv* jni, jclass redefining, jobject loader,
        const char* name, jobject, jint length, const unsigned char* bytes,
        jint* output_length, unsigned char** output) {
    if (in_heartbeat_probe.load(std::memory_order_acquire)
            && name != nullptr && std::strcmp(name, "java/lang/Object") == 0) {
        cflh_heartbeat_ticks.fetch_add(1, std::memory_order_release);
        return;
    }
    if (!is_in_class_hook() && env == runtime && name != nullptr
            && (loader == nullptr || std::strstr(name, "tools/attach/") != nullptr)
            && jdk_guard_method != nullptr && transform_host != nullptr
            && length > 0 && bytes != nullptr && output_length != nullptr && output != nullptr && *output == nullptr
            && !jni->ExceptionCheck() && is_jdk_guard_target(name)) {
        ClassHookScope scope(jni);
        apply_jdk_guard(env, jni, name, length, bytes, output_length, output);
        return;
    }
    std::string parsed_name;
    if (!can_enter_class_hook(jni, loader, name, length, bytes, output_length, output, &parsed_name)) return;
    if (name == nullptr || *name == '\0') name = parsed_name.c_str();
    ClassHookScope scope(jni);
    auto* last = late_guard.load();
    if (last != nullptr && last != env) return;
    if (jni->IsSameObject(loader, owner_loader)) {
        for (const auto& baseline : service_baselines) {
            if (baseline.name != name) continue;
            const bool endpoint = baseline.name == endpoint_name;
            if (endpoint) {
                if (redefining == nullptr) ++loads;
                else ++retransforms;
            }
            if (replace_baseline(env, length, bytes, static_cast<jint>(baseline.bytes.size()), baseline.bytes.data(),
                    output_length, output)) {
                ++service_replacements;
                if (endpoint) ++replacements;
            }
            return;
        }
    }
    if (!game_hooks_ready.load() || jni->ExceptionCheck()) return;

    auto ensure_game_loader = [&]() -> bool {
        jobject registered = game_loader.load();
        if (registered != nullptr) return jni->IsSameObject(loader, registered);
        if (!is_game_loader(jni, loader)) return false;
        jobject candidate = jni->NewGlobalRef(loader);
        if (candidate == nullptr) return false;
        if (!game_loader.compare_exchange_strong(registered, candidate)) {
            jni->DeleteGlobalRef(candidate);
            return jni->IsSameObject(loader, registered);
        }
        return true;
    };

    if (std::strcmp(name, game_bridge_name) == 0) {
        if (ensure_game_loader()
                && replace_baseline(env, length, bytes, game_bridge_length, game_bridge_bytes.get(),
                        output_length, output)) ++game_bridge_replacements;
        return;
    }
    if (std::strncmp(name, "scorn/noc/", 10) == 0 && !in_rewrite_scope(name)) {
        if (game_baselines_ready.load(std::memory_order_acquire) && ensure_game_loader()) {
            std::lock_guard<std::mutex> lock(baseline_mutex);
            for (const auto& baseline : game_baselines) {
                const bool exact = baseline.name == name;
                const bool hidden_kernel = baseline.name == "scorn/noc/CombatKernel"
                        && std::strncmp(name, "scorn/noc/CombatKernel", 22) == 0
                        && (name[22] == '\0' || name[22] == '/' || name[22] == '+' || name[22] == '.');
                if (!exact && !hidden_kernel) continue;
                if (replace_baseline(env, length, bytes, static_cast<jint>(baseline.bytes.size()),
                        baseline.bytes.data(), output_length, output)) {
                    ++game_bridge_replacements;
                }
                return;
            }
        }
        return;
    }

    const bool rewrite_scope = in_rewrite_scope(name);
    const bool late_weave = last != nullptr && env == last && !rewrite_scope
            && (is_transform_target(name) || is_guarded_entity_class(name) || is_guarded_screen_class(name)
                    || (redefining == nullptr && is_game_or_child_loader(jni, loader)
                            && inspect_entity_subclass(name, length, bytes)));
    if (!rewrite_scope && !late_weave) return;

    const bool client = std::strcmp(name, client_name) == 0;
    if (client) {
        if (redefining == nullptr) ++client_loads;
        else ++client_rewrites;
    }
    apply_game_transform(env, jni, redefining != nullptr, loader, name, length, bytes, output_length, output);
    if (client && *output != nullptr) ++client_weaves;
    if (client && redefining == nullptr && *output != nullptr) {
        try {
            std::lock_guard<std::mutex> lock(client_snapshot_mutex);
            client_first_load.assign(*output, *output + *output_length);
        } catch (const std::bad_alloc&) {
            guard_error.store(JVMTI_ERROR_OUT_OF_MEMORY);
        }
    }
}

void JNICALL weave_game_class(jvmtiEnv* env, JNIEnv* jni, jclass redefining, jobject loader,
        const char* name, jobject, jint length, const unsigned char* bytes,
        jint* output_length, unsigned char** output) {
    std::string parsed_name;
    if (!game_hooks_ready.load() || redefining != nullptr
            || !can_enter_class_hook(jni, loader, name, length, bytes, output_length, output, &parsed_name)) return;
    if (name == nullptr || *name == '\0') name = parsed_name.c_str();
    if (in_rewrite_scope(name)) return;
    ClassHookScope scope(jni);
    if (is_cflh_muted_class(name) && neutralize_loaded_method != nullptr && transform_host != nullptr
            && jni->PushLocalFrame(4) == JNI_OK) {
        jbyteArray input = jni->NewByteArray(length);
        if (input != nullptr && !jni->ExceptionCheck()) {
            jni->SetByteArrayRegion(input, 0, length, reinterpret_cast<const jbyte*>(bytes));
            auto changed = static_cast<jbyteArray>(jni->CallStaticObjectMethod(
                    transform_host, neutralize_loaded_method, input));
            if (changed != nullptr && !jni->ExceptionCheck()) {
                const jint out_len = jni->GetArrayLength(changed);
                unsigned char* out_buf = nullptr;
                if (out_len > 0 && env->Allocate(out_len, &out_buf) == JVMTI_ERROR_NONE && out_buf != nullptr) {
                    jni->GetByteArrayRegion(changed, 0, out_len, reinterpret_cast<jbyte*>(out_buf));
                    *output_length = out_len;
                    *output = out_buf;
                }
            }
        }
        clear_jni_exception(jni);
        jni->PopLocalFrame(nullptr);
        return;
    }
    if (!is_transform_target(name) && (!is_game_or_child_loader(jni, loader) || !inspect_entity_subclass(name, length, bytes))) {
        return;
    }
    apply_game_transform(env, jni, false, loader, name, length, bytes, output_length, output);
}

jvmtiError install_late_guard(bool refresh = false) {
    std::lock_guard<std::mutex> lock(late_guard_mutex);
    jvmtiEnv* existing = late_guard.load();
    if (existing != nullptr) {
        if (!refresh) return JVMTI_ERROR_NONE;
        jvmtiCapabilities cur_caps{};
        jvmtiEventCallbacks cbs{};
        cbs.ClassFileLoadHook = class_file_load;
        if (existing->GetCapabilities(&cur_caps) == JVMTI_ERROR_NONE
                && cur_caps.can_retransform_classes
                && existing->SetEventCallbacks(&cbs, sizeof(cbs)) == JVMTI_ERROR_NONE
                && existing->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr) == JVMTI_ERROR_NONE) {
            return JVMTI_ERROR_NONE;
        }
    }
    jvmtiEnv* candidate = nullptr;
    if (java_vm->GetEnv(reinterpret_cast<void**>(&candidate), JVMTI_VERSION_1_2) != JNI_OK) {
        return JVMTI_ERROR_INTERNAL;
    }
    jvmtiCapabilities capabilities{};
    capabilities.can_retransform_classes = 1;
    jvmtiError error = candidate->AddCapabilities(&capabilities);
    jvmtiEventCallbacks callbacks{};
    callbacks.ClassFileLoadHook = class_file_load;
    if (error == JVMTI_ERROR_NONE) error = candidate->SetEventCallbacks(&callbacks, sizeof(callbacks));
    if (error == JVMTI_ERROR_NONE) {
        error = candidate->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    }
    if (error != JVMTI_ERROR_NONE) {
        candidate->DisposeEnvironment();
        return error;
    }
    late_guard.store(candidate);
    if (existing != nullptr) {
        existing->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
        static std::vector<jvmtiEnv*> retired_late_envs;
        retired_late_envs.push_back(existing);
        if (retired_late_envs.size() > 8) {
            jvmtiEnv* oldest = retired_late_envs.front();
            retired_late_envs.erase(retired_late_envs.begin());
            if (oldest != nullptr) {
                oldest->DisposeEnvironment();
            }
        }
    }
    return JVMTI_ERROR_NONE;
}

std::atomic<bool> runtime_hooks_refreshed{false};
std::atomic<bool> runtime_hooks_refreshing{false};
std::atomic<jvmtiEnv*> weaver_guard{nullptr};

jvmtiError restore_services() {
    // Fixed owned baselines only. No bytecode dump or lock is held across a safepoint.
    for (const auto& baseline : service_baselines) {
        jint status = 0;
        jvmtiError error = runtime->GetClassStatus(baseline.host, &status);
        if (error != JVMTI_ERROR_NONE) return error;
        if ((status & JVMTI_CLASS_STATUS_PREPARED) == 0) continue;
        jvmtiClassDefinition definition{baseline.host, static_cast<jint>(baseline.bytes.size()), baseline.bytes.data()};
        error = runtime->RedefineClasses(1, &definition);
        if (error != JVMTI_ERROR_NONE) return error;
    }
    return JVMTI_ERROR_NONE;
}

std::mutex protected_game_mutex;
std::vector<jclass> protected_game_classes;

bool is_tracked_game_sig(const char* sig) {
    if (sig == nullptr) return false;
    const std::size_t len = std::strlen(sig);
    if (len < 3 || sig[0] != 'L' || sig[len - 1] != ';') return false;
    if (std::strstr(sig, "$$Lambda") != nullptr) return false;
    if (std::strncmp(sig, "Lscorn/noc/", 11) == 0) return true;
    std::string internal(sig + 1, len - 2);
    for (const auto& t : transform_targets) {
        if (t == internal) return true;
    }
    return false;
}

void record_protected_game_class(JNIEnv* jni, jclass host, const char* sig) {
    if (jni == nullptr || host == nullptr || runtime == nullptr || !is_tracked_game_sig(sig)) return;
    jboolean modifiable = JNI_FALSE;
    if (runtime->IsModifiableClass(host, &modifiable) != JVMTI_ERROR_NONE || modifiable != JNI_TRUE) {
        return;
    }
    std::lock_guard<std::mutex> lock(protected_game_mutex);
    for (jclass existing : protected_game_classes) {
        if (jni->IsSameObject(existing, host) == JNI_TRUE) return;
    }
    auto ref = reinterpret_cast<jclass>(jni->NewGlobalRef(host));
    if (ref != nullptr) protected_game_classes.push_back(ref);
}

void JNICALL on_gc_start(jvmtiEnv*) {
    platform::set_gc_in_progress(true);
}

void JNICALL on_gc_finish(jvmtiEnv*) {
    platform::set_gc_in_progress(false);
}

void JNICALL on_native_method_bind(jvmtiEnv* env, JNIEnv* jni, jthread, jmethodID method,
        void* address, void** new_address_ptr) {
    if (env == nullptr || jni == nullptr || method == nullptr || address == nullptr) return;
    bool muted = false;
    bool wrapped_lwjgl = false;
    jclass decl = nullptr;
    if (env->GetMethodDeclaringClass(method, &decl) == JVMTI_ERROR_NONE && decl != nullptr) {
        JvmtiBuffer<char> sig;
        if (env->GetClassSignature(decl, &sig.bytes, nullptr) == JVMTI_ERROR_NONE && sig.bytes != nullptr) {
            wrapped_lwjgl = try_wrap_lwjgl_draw_bind(env, sig.bytes, method, address, new_address_ptr);
            if (!wrapped_lwjgl) {
                const std::size_t slen = std::strlen(sig.bytes);
                if (slen > 2 && sig.bytes[0] == 'L' && sig.bytes[slen - 1] == ';') {
                    std::string internal(sig.bytes + 1, slen - 2);
                    muted = is_cflh_muted_class(internal.c_str());
                }
            }
        }
        jni->DeleteLocalRef(decl);
    }
    if (wrapped_lwjgl) {
        return;
    }
    hotspot::on_native_method_bind(jni, env, method, address, new_address_ptr, muted);
}

void JNICALL prepare_game_bridge(jvmtiEnv* env, JNIEnv* jni, jthread thread, jclass host);
void JNICALL on_thread_start(jvmtiEnv* jvmti, JNIEnv* jni, jthread thread);
void JNICALL on_vm_death(jvmtiEnv*, JNIEnv*);

jvmtiEventCallbacks build_runtime_callbacks() {
    jvmtiEventCallbacks cbs{};
    cbs.ClassFileLoadHook = class_file_load;
    cbs.ClassPrepare = prepare_game_bridge;
    cbs.ThreadStart = on_thread_start;
    cbs.GarbageCollectionStart = on_gc_start;
    cbs.GarbageCollectionFinish = on_gc_finish;
    cbs.NativeMethodBind = on_native_method_bind;
    cbs.VMDeath = on_vm_death;
    cbs.VMObjectAlloc = on_object_alloc;
    cbs.SampledObjectAlloc = on_object_alloc;
    return cbs;
}

void sync_alloc_watch_events_on_runtime() {
    if (runtime == nullptr) return;
    if (alloc_watch_enabled.load(std::memory_order_acquire)
            && alloc_watch_armed.load(std::memory_order_acquire)) {
        runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_VM_OBJECT_ALLOC, nullptr);
        runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_SAMPLED_OBJECT_ALLOC, nullptr);
    }
}

void check_and_recover_cflh_heartbeat(JNIEnv* jni) {
    if (jni == nullptr || runtime == nullptr || jni->ExceptionCheck()) return;
    static std::atomic<jclass> obj_cls_ref{nullptr};
    jclass obj_cls = obj_cls_ref.load(std::memory_order_acquire);
    if (obj_cls == nullptr) {
        jclass local = jni->FindClass("java/lang/Object");
        clear_jni_exception(jni);
        if (local == nullptr) return;
        auto global = static_cast<jclass>(jni->NewGlobalRef(local));
        jni->DeleteLocalRef(local);
        if (global == nullptr) return;
        jclass expected = nullptr;
        if (!obj_cls_ref.compare_exchange_strong(expected, global, std::memory_order_acq_rel)) {
            jni->DeleteGlobalRef(global);
            obj_cls = expected;
        } else {
            obj_cls = global;
        }
    }
    jvmtiEnv* probe_env = late_guard.load(std::memory_order_acquire);
    if (probe_env == nullptr) probe_env = runtime;

    const std::uint64_t before = cflh_heartbeat_ticks.load(std::memory_order_acquire);
    in_heartbeat_probe.store(true, std::memory_order_release);
    const jvmtiError err = probe_env->RetransformClasses(1, &obj_cls);
    in_heartbeat_probe.store(false, std::memory_order_release);
    clear_jni_exception(jni);

    if (err == JVMTI_ERROR_NONE && cflh_heartbeat_ticks.load(std::memory_order_acquire) != before) {
        return;
    }

    hotspot::recover_jvm_dispatch_from_disk(java_vm, runtime, true);
    auto rearm_cflh = [&](jvmtiEnv* target_env, jvmtiEventCallbacks* cbs) {
        if (target_env == nullptr) return;
        hotspot::recover_jvm_dispatch_from_disk(java_vm, target_env, true);
        target_env->SetEventCallbacks(cbs, sizeof(*cbs));
        target_env->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    };
    jvmtiEventCallbacks rcbs = build_runtime_callbacks();
    rearm_cflh(runtime, &rcbs);
    runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_NATIVE_METHOD_BIND, nullptr);
    sync_alloc_watch_events_on_runtime();

    if (game_hooks_ready.load(std::memory_order_acquire)) {
        if (jvmtiEnv* weaver = weaver_guard.load(std::memory_order_acquire)) {
            jvmtiEventCallbacks wcbs{};
            wcbs.ClassFileLoadHook = weave_game_class;
            rearm_cflh(weaver, &wcbs);
        }
    }
    if (jvmtiEnv* late = late_guard.load(std::memory_order_acquire)) {
        jvmtiEventCallbacks lcbs{};
        lcbs.ClassFileLoadHook = class_file_load;
        rearm_cflh(late, &lcbs);
    }
    if (tag_env != nullptr) {
        hotspot::recover_jvm_dispatch_from_disk(java_vm, tag_env, true);
    }
    if (bp_env != nullptr) {
        hotspot::recover_jvm_dispatch_from_disk(java_vm, bp_env, true);
    }
    hotspot::adopt_delayed_foreign_envs();
}

jvmtiError repair_loaded_game_hooks(JNIEnv* jni) {
    std::vector<jclass> targets;
    auto maybe_add = [&](jclass host) {
        if (host == nullptr) return;
        for (jclass existing : targets) {
            if (jni->IsSameObject(existing, host) == JNI_TRUE) return;
        }
        jboolean modifiable = JNI_FALSE;
        if (runtime->IsModifiableClass(host, &modifiable) != JVMTI_ERROR_NONE || modifiable != JNI_TRUE) {
            return;
        }
        jobject loader = nullptr;
        if (runtime->GetClassLoader(host, &loader) == JVMTI_ERROR_NONE) {
            if (jni->IsSameObject(loader, game_loader.load()) == JNI_TRUE) {
                targets.push_back(host);
            }
            if (loader != nullptr) jni->DeleteLocalRef(loader);
        }
    };
    maybe_add(prepared_client.load());
    maybe_add(prepared_integrity.load());
    {
        std::lock_guard<std::mutex> lock(protected_game_mutex);
        for (jclass cls : protected_game_classes) {
            maybe_add(cls);
        }
    }
    if (targets.empty()) return JVMTI_ERROR_NONE;

    auto ensure_repair_callbacks = [&]() {
        jvmtiEventCallbacks cbs = build_runtime_callbacks();
        runtime->SetEventCallbacks(&cbs, sizeof(cbs));
        runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
        runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_NATIVE_METHOD_BIND, nullptr);
        sync_alloc_watch_events_on_runtime();

        if (game_hooks_ready.load(std::memory_order_acquire)) {
            if (jvmtiEnv* weaver = weaver_guard.load(std::memory_order_acquire)) {
                jvmtiEventCallbacks wcbs{};
                wcbs.ClassFileLoadHook = weave_game_class;
                weaver->SetEventCallbacks(&wcbs, sizeof(wcbs));
                weaver->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
            }
        }
        if (jvmtiEnv* late = late_guard.load(std::memory_order_acquire)) {
            jvmtiEventCallbacks lcbs{};
            lcbs.ClassFileLoadHook = class_file_load;
            late->SetEventCallbacks(&lcbs, sizeof(lcbs));
            late->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
        }
        hotspot::audit_hotspot_state(runtime, weaver_guard.load(std::memory_order_acquire),
                tag_env, late_guard.load(std::memory_order_acquire), jni, false);
    };

    if (!targets.empty()) {
        check_and_recover_cflh_heartbeat(jni);
    }
    auto refresh_vtable_pins = [&]() {
        for (jclass cls : targets) {
            hotspot::pin_klass_vtable(jni, runtime, cls);
            hotspot::pin_klass_cpcache(jni, runtime, cls);
        }
    };
    jvmtiError err = JVMTI_ERROR_NONE;
    for (int attempt = 0; attempt < 3; ++attempt) {
        ensure_repair_callbacks();
        err = runtime->RetransformClasses(static_cast<jint>(targets.size()), targets.data());
        if (err == JVMTI_ERROR_NONE) {
            refresh_vtable_pins();
            return JVMTI_ERROR_NONE;
        }
        Sleep(1);
    }
    if (jvmtiEnv* late = late_guard.load(std::memory_order_acquire)) {
        ensure_repair_callbacks();
        const jvmtiError late_err = late->RetransformClasses(static_cast<jint>(targets.size()), targets.data());
        if (late_err == JVMTI_ERROR_NONE) {
            refresh_vtable_pins();
            return JVMTI_ERROR_NONE;
        }
    }
    return err;
}

bool publish_game_ports(JNIEnv* jni, jclass host) {
    jmethodID bind = jni->GetStaticMethodID(host, "bindPorts",
            "([Ljava/lang/invoke/MethodHandle;Ljava/lang/String;)V");
    const bool verified = payload_digest_verified.load() && entry_contract_verified.load();
    jstring report = jni->NewStringUTF(verified
            ? "VERIFIED game=true kernel=package-covered nativePayload=true entryContract=true"
            : "FAILED native payload/entry contract");
    if (bind != nullptr && report != nullptr) jni->CallStaticVoidMethod(host, bind, game_ports, report);
    if (report != nullptr) jni->DeleteLocalRef(report);
    const bool ok = bind != nullptr && !jni->ExceptionCheck();
    clear_jni_exception(jni);
    return ok;
}

void JNICALL prepare_game_bridge(jvmtiEnv*, JNIEnv* jni, jthread, jclass host) {
    if (jni->ExceptionCheck()) return;
    JvmtiBuffer<char> signature;
    if (runtime->GetClassSignature(host, &signature.bytes, nullptr) != JVMTI_ERROR_NONE) return;
    if (std::strcmp(signature.bytes, "Lsun/instrument/InstrumentationImpl;") == 0) {
        register_instrumentation_guards(jni, host);
        return;
    }
    std::atomic<jclass>* prepared = nullptr;
    if (std::strcmp(signature.bytes, "Lnet/minecraft/client/Minecraft;") == 0) prepared = &prepared_client;
    if (std::strcmp(signature.bytes, "Lscorn/noc/CoreIntegrity;") == 0) prepared = &prepared_integrity;
    const bool mod_entry = std::strcmp(signature.bytes, "Lscorn/noc/NocturneMod;") == 0;
    const bool bridge = std::strcmp(signature.bytes, game_bridge_signature) == 0;
    const bool tracked = is_tracked_game_sig(signature.bytes);
    if (prepared == nullptr && !bridge && !mod_entry && !tracked) return;
    jobject actual_loader = nullptr;
    if (runtime->GetClassLoader(host, &actual_loader) != JVMTI_ERROR_NONE) return;
    const bool owner = is_game_loader(jni, actual_loader);
    if (actual_loader != nullptr) jni->DeleteLocalRef(actual_loader);
    if (!owner) return;
    if (tracked) {
        record_protected_game_class(jni, host, signature.bytes);
    }
    if (prepared == nullptr && !bridge && !mod_entry) return;
    if (mod_entry) {
        install_late_guard();
        return;
    }
    if (prepared != nullptr) {
        auto anchor = static_cast<jclass>(jni->NewGlobalRef(host));
        if (anchor == nullptr) return;
        jclass empty = nullptr;
        if (!prepared->compare_exchange_strong(empty, anchor)) jni->DeleteGlobalRef(anchor);
        return;
    }
    if (game_bridge_bound.load()) return;

    jvmtiError error = install_late_guard();
    if (error == JVMTI_ERROR_NONE) error = restore_services();
    if (error == JVMTI_ERROR_NONE) {
        jvmtiClassDefinition definition{host, game_bridge_length, game_bridge_bytes.get()};
        error = runtime->RedefineClasses(1, &definition);
    }
    guard_error.store(error);
    if (error != JVMTI_ERROR_NONE) {
        std::fprintf(stderr, "Nocturne late guard prepare failed status=%d\n", error);
        return;
    }
    if (publish_game_ports(jni, host)) game_bridge_bound.store(true);
}

bool verify_methods(jclass host) {
    JvmtiBuffer<jmethodID> methods;
    jint count = 0;
    if (runtime->GetClassMethods(host, &count, &methods.bytes)
            != JVMTI_ERROR_NONE) return false;
    unsigned int matches = 0;
    auto* entries = methods.bytes;
    for (jint index = 0; index < count; ++index) {
        jmethodID method = entries[index];
        JvmtiBuffer<char> name;
        JvmtiBuffer<char> signature;
        if (runtime->GetMethodName(method, &name.bytes,
                &signature.bytes, nullptr) != JVMTI_ERROR_NONE) return false;
        auto* method_name = name.bytes;
        auto* descriptor = signature.bytes;
        jint modifiers = 0;
        if (runtime->GetMethodModifiers(method, &modifiers) != JVMTI_ERROR_NONE) return false;
        if (std::strcmp(descriptor, "(Ljava/lang/Object;)Z") == 0 && (modifiers & native_flag) != 0) {
            if (std::strcmp(method_name, "retire") == 0) matches |= 1;
            if (std::strcmp(method_name, "isRetired") == 0) matches |= 2;
        }
        if (std::strcmp(method_name, "bodyProbe") == 0 && std::strcmp(descriptor, "(I)I") == 0
                && (modifiers & native_flag) == 0) {
            JvmtiBuffer<unsigned char> code;
            jint size = 0;
            if (runtime->GetBytecodes(method, &size, &code.bytes) == JVMTI_ERROR_NONE
                    && size == sizeof(probe_code) && std::memcmp(code.bytes, probe_code, size) == 0) {
                matches |= 4;
            }
        }
        if (std::strcmp(method_name, "status") == 0 && std::strcmp(descriptor, "()J") == 0
                && (modifiers & native_flag) != 0) matches |= 8;
        if (std::strcmp(method_name, "forceEntityRemoved") == 0
                && std::strcmp(descriptor, "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)Z") == 0
                && (modifiers & native_flag) != 0) matches |= 16;
        if (std::strcmp(method_name, "detachSlotsNative") == 0
                && std::strcmp(descriptor, "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;ILjava/lang/Object;)I") == 0
                && (modifiers & native_flag) != 0) matches |= 32;
        if (std::strcmp(method_name, "installKernel") == 0
                && std::strcmp(descriptor, "(Ljava/lang/ClassLoader;[B)Z") == 0
                && (modifiers & native_flag) != 0) matches |= 64;
        if (std::strcmp(method_name, "sweepHeapRefs") == 0
                && std::strcmp(descriptor, "(Ljava/lang/Object;Ljava/lang/Object;)I") == 0
                && (modifiers & native_flag) != 0) matches |= 128;
        if (std::strcmp(method_name, "neutralizeTarget") == 0
                && std::strcmp(descriptor, "(Ljava/lang/Object;Ljava/lang/Class;I)I") == 0
                && (modifiers & native_flag) != 0) matches |= 256;
        if (std::strcmp(method_name, "repairHolderNative") == 0
                && std::strcmp(descriptor, "(Ljava/lang/Object;Ljava/lang/Object;JF)J") == 0
                && (modifiers & native_flag) != 0) matches |= 512;
        if (std::strcmp(method_name, "setOverlayState") == 0
                && std::strcmp(descriptor, "(I)I") == 0
                && (modifiers & native_flag) != 0) matches |= 1024;
        if (std::strcmp(method_name, "bridgeInspect") == 0
                && std::strcmp(descriptor, "(ILjava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;JJ)Ljava/lang/Object;") == 0
                && (modifiers & native_flag) != 0) matches |= 2048;
        if (std::strcmp(method_name, "bridgeOperate") == 0
                && std::strcmp(descriptor, "(ILjava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;JJ)J") == 0
                && (modifiers & native_flag) != 0) matches |= 4096;
    }
    return matches == 8191;
}

bool should_mute_foreign_envs() {
    char* mute_prop = nullptr;
    bool mute_foreign = true;
    if (runtime != nullptr
            && runtime->GetSystemProperty("noc.jvmtiMuteForeign", &mute_prop) == JVMTI_ERROR_NONE
            && mute_prop != nullptr) {
        mute_foreign = std::strcmp(mute_prop, "false") != 0;
        runtime->Deallocate(reinterpret_cast<unsigned char*>(mute_prop));
    }
    return mute_foreign;
}

jlong JNICALL game_status(JNIEnv* jni, jclass host) {
    if (!verify_methods(host)) guard_error.store(JVMTI_ERROR_INVALID_METHODID);
    verify_and_heal_java_ports(jni);
    hotspot::audit_hotspot_state(runtime, weaver_guard.load(), tag_env, late_guard.load(),
            jni, should_mute_foreign_envs());
    platform::audit_win_guard();
    const auto wg_check = platform::snapshot_metrics();
    const auto hs_check = hotspot::snapshot_metrics();
    if ((wg_check.text_baseline_ready && !wg_check.text_intact)
            || !hs_check.dispatch_intact) {
        guard_error.store(JVMTI_ERROR_INTERNAL);
    }
    if (!game_audited.exchange(true)) {
        jvmtiError error = repair_loaded_game_hooks(jni);
        if (error != JVMTI_ERROR_NONE) guard_error.store(error);
        {
            std::lock_guard<std::mutex> lock(protected_game_mutex);
            for (jclass cls : protected_game_classes) {
                hotspot::pin_klass_vtable(jni, runtime, cls);
                hotspot::pin_klass_cpcache(jni, runtime, cls);
            }
        }
        hotspot::pin_klass_vtable(jni, runtime, host);
        hotspot::pin_klass_cpcache(jni, runtime, host);
        const auto gl = platform::snapshot_gl_metrics();
        const auto hs_after_pin = hotspot::snapshot_metrics();
        std::fprintf(stdout,
                "Nocturne late guard SERVICE=%zu baselineWrites=%u repairStatus=%d hiddenJNI=3/3"
                " vmStructs=%u/%u dispatch=%s inline=%u(healed=%u) envs=%u muted=%u stripped=%u attach=%u portHeals=%u"
                " diskRec=%u shadowHeals=%u hiddenUnflags=%u envRepairs=%u ownedHeals=%u"
                " klassRestores=%u klassSwaps=%u vtable=%u vtHeals=%u bpHits=%u glHooks=%u(heals=%u)"
                " text=%s ntdll=%s directSyscall=%u cloneStubs=%u(heals=%u) privPE=%u envAudit=0x%x/0x%x tacticalHits=%llu drHits=%llu blocked=%llu armedThreads=%u watchdog=%s\n",
                service_baselines.size(), service_replacements.load(), guard_error.load(),
                hs_after_pin.resolved_fields, hs_after_pin.vm_struct_count,
                hs_after_pin.dispatch_intact ? "intact" : "tampered",
                hs_after_pin.inline_probes, hs_after_pin.inline_healed_count,
                hs_after_pin.env_count, hs_after_pin.muted_envs, hs_after_pin.stripped_envs,
                hs_after_pin.attach_detected ? 1U : 0U, port_field_heals.load(),
                hs_after_pin.disk_recoveries, hs_after_pin.shadow_table_heals, hs_after_pin.hidden_unflags,
                hs_after_pin.env_chain_repairs, hs_after_pin.owned_env_heals,
                hs_after_pin.klass_restores, hs_after_pin.klass_swaps,
                hs_after_pin.vtable_redirects, hs_after_pin.vtable_heals, hs_after_pin.bp_hits,
                gl.module_hooks, gl.iat_heals,
                wg_check.text_intact ? "intact" : "tampered",
                wg_check.ntdll_intact ? "intact" : "tampered",
                wg_check.direct_syscalls_ready ? 1U : 0U,
                wg_check.clone_stub_count, wg_check.clone_stub_heals, wg_check.private_pe_clone_count,
                wg_check.direct_env_var_mask, wg_check.direct_env_suspect_mask,
                static_cast<unsigned long long>(wg_check.tactical_hits),
                static_cast<unsigned long long>(wg_check.dr_hits),
                static_cast<unsigned long long>(wg_check.blocked_tamper),
                wg_check.armed_threads,
                wg_check.watchdog_active ? "on" : "off");
        std::fflush(stdout);
    } else {
        refresh_runtime_query_hooks(jni);
    }
    if (guard_error.load() != 0) {
        auto exception = jni->FindClass("java/lang/IllegalStateException");
        if (exception != nullptr) jni->ThrowNew(exception, "Nocturne late guard recovery failed; see repairStatus");
        return 0;
    }
    return (static_cast<jlong>(client_loads.load() & 0xffff) << 48)
            | (static_cast<jlong>(client_rewrites.load() & 0xffff) << 32)
            | (static_cast<jlong>(client_weaves.load() & 0xffff) << 16)
            | static_cast<jlong>(game_bridge_replacements.load() & 0xffff);
}

void JNICALL on_thread_start(jvmtiEnv* jvmti, JNIEnv* jni, jthread thread) {
    platform::arm_current_thread();
    if (jvmti == nullptr || thread == nullptr) return;
    jvmtiThreadInfo info{};
    if (jvmti->GetThreadInfo(thread, &info) == JVMTI_ERROR_NONE) {
        if (info.name != nullptr) {
            if (std::strcmp(info.name, "main") == 0
                    || std::strcmp(info.name, "Render thread") == 0
                    || std::strcmp(info.name, "Server thread") == 0) {
                platform::register_protected_thread();
            } else if (std::strcmp(info.name, "Attach Listener") == 0
                    && read_bool_prop("noc.blockAttach", true)) {
                hotspot::mark_attach_detected();
                if (jni != nullptr && !jni->ExceptionCheck()) {
                    hotspot::audit_hotspot_state(runtime, weaver_guard.load(), tag_env,
                            late_guard.load(), jni, should_mute_foreign_envs());
                }
            }
            jvmti->Deallocate(reinterpret_cast<unsigned char*>(info.name));
        }
        if (jni != nullptr) {
            if (info.thread_group != nullptr) jni->DeleteLocalRef(info.thread_group);
            if (info.context_class_loader != nullptr) jni->DeleteLocalRef(info.context_class_loader);
        }
    }
}

void set_field_watch_enabled(bool enabled);
void disable_field_watch_on_vm_death();

void JNICALL on_vm_death(jvmtiEnv*, JNIEnv*) {
    alloc_watch_armed.store(false, std::memory_order_release);
    disable_field_watch_on_vm_death();
    if (runtime != nullptr) {
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_VM_OBJECT_ALLOC, nullptr);
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_SAMPLED_OBJECT_ALLOC, nullptr);
    }
    shutdown_jni_table_guard();
    platform::shutdown_gl_overlay();
    platform::shutdown_win_guard();
}

}  // namespace

void verify_and_heal_java_ports(JNIEnv* jni) {
    if (jni == nullptr || jni->ExceptionCheck()) return;
    auto check_and_restore = [&](std::atomic<jclass>& cls_ref, std::atomic<jfieldID>& fid_ref,
            std::atomic<jobject>& expected_ref) {
        jclass cls = cls_ref.load(std::memory_order_acquire);
        jfieldID fid = fid_ref.load(std::memory_order_acquire);
        jobject expected = expected_ref.load(std::memory_order_acquire);
        if (cls == nullptr || fid == nullptr || expected == nullptr) return;
        jobject current = jni->GetStaticObjectField(cls, fid);
        if (jni->ExceptionCheck()) {
            clear_jni_exception(jni);
            return;
        }
        const bool intact = current != nullptr && jni->IsSameObject(current, expected);
        if (current != nullptr) jni->DeleteLocalRef(current);
        if (!intact) {
            jni->SetStaticObjectField(cls, fid, expected);
            clear_jni_exception(jni);
            port_field_heals.fetch_add(1, std::memory_order_relaxed);
        }
    };
    check_and_restore(pinned_early_bridge_cls, pinned_endpoint_fid, pinned_endpoint);
    check_and_restore(pinned_native_bridge_cls, pinned_nb_port_fid, pinned_port_access);
    check_and_restore(pinned_kernel_cls, pinned_kernel_port_fid, pinned_port_access);
    if (hotspot::snapshot_metrics().foreign_env_detected && should_mute_foreign_envs()) {
        static std::atomic<ULONGLONG> last_foreign_audit_ms{0};
        const ULONGLONG now = GetTickCount64();
        ULONGLONG prev = last_foreign_audit_ms.load(std::memory_order_acquire);
        if (now - prev >= 500ULL && last_foreign_audit_ms.compare_exchange_strong(prev, now, std::memory_order_acq_rel)) {
            hotspot::audit_hotspot_state(runtime, weaver_guard.load(), tag_env, late_guard.load(), jni, true);
        }
    }
    if (game_hooks_ready.load(std::memory_order_acquire)) {
        static std::atomic<ULONGLONG> last_heartbeat_ms{0};
        const ULONGLONG now = GetTickCount64();
        ULONGLONG prev = last_heartbeat_ms.load(std::memory_order_acquire);
        if (now - prev >= 5000ULL && last_heartbeat_ms.compare_exchange_strong(prev, now, std::memory_order_acq_rel)) {
            check_and_recover_cflh_heartbeat(jni);
        }
    }
}

void refresh_runtime_query_hooks(JNIEnv* jni) {
    if (runtime_hooks_refreshed.load()) return;
    jobject loader = game_loader.load();
    if (loader == nullptr || jni == nullptr || jni->ExceptionCheck()) return;
    jclass loader_cls = jni->FindClass("java/lang/ClassLoader");
    jmethodID find_mid = loader_cls == nullptr ? nullptr
            : jni->GetMethodID(loader_cls, "findLoadedClass", "(Ljava/lang/String;)Ljava/lang/Class;");
    if (find_mid == nullptr) {
        if (loader_cls != nullptr) jni->DeleteLocalRef(loader_cls);
        clear_jni_exception(jni);
        return;
    }
    auto find_loaded = [&](const char* binary_name) -> jclass {
        jstring str = jni->NewStringUTF(binary_name);
        if (str == nullptr) {
            clear_jni_exception(jni);
            return nullptr;
        }
        auto cls = static_cast<jclass>(jni->CallNonvirtualObjectMethod(loader, loader_cls, find_mid, str));
        jni->DeleteLocalRef(str);
        if (jni->ExceptionCheck()) {
            clear_jni_exception(jni);
            return nullptr;
        }
        return cls;
    };
    jclass server_level_cls = find_loaded("net.minecraft.server.level.ServerLevel");
    jclass getter_cls = find_loaded("net.minecraft.world.level.entity.LevelEntityGetterAdapter");
    if (server_level_cls == nullptr || getter_cls == nullptr) {
        if (server_level_cls != nullptr) jni->DeleteLocalRef(server_level_cls);
        if (getter_cls != nullptr) jni->DeleteLocalRef(getter_cls);
        jni->DeleteLocalRef(loader_cls);
        return;
    }
    bool expected_refreshing = false;
    if (!runtime_hooks_refreshing.compare_exchange_strong(expected_refreshing, true)) {
        jni->DeleteLocalRef(server_level_cls);
        jni->DeleteLocalRef(getter_cls);
        jni->DeleteLocalRef(loader_cls);
        return;
    }
    bool committed = false;
    if (install_late_guard(true) == JVMTI_ERROR_NONE && late_guard.load() != nullptr) {
        std::vector<jclass> classes{server_level_cls, getter_cls};
        const char* extra_names[] = {
            "net.minecraft.server.MinecraftServer",
            "net.minecraft.world.level.Level",
            "net.minecraft.world.level.entity.EntityLookup",
            "net.minecraft.world.level.entity.EntitySection",
            "net.minecraft.world.level.entity.PersistentEntitySectionManager",
            "net.minecraft.world.level.entity.EntityTickList",
            "net.minecraft.world.entity.LivingEntity",
            "net.minecraft.world.entity.player.Player",
            "net.minecraft.server.level.ServerPlayer",
            "net.minecraft.world.entity.player.Inventory",
            "net.minecraft.server.level.ChunkMap",
            "net.minecraft.client.player.LocalPlayer"
        };
        for (const char* name : extra_names) {
            jclass cls = find_loaded(name);
            if (cls != nullptr) {
                jboolean mod = JNI_FALSE;
                if (late_guard.load()->IsModifiableClass(cls, &mod) == JVMTI_ERROR_NONE && mod == JNI_TRUE) {
                    classes.push_back(cls);
                } else {
                    jni->DeleteLocalRef(cls);
                }
            }
        }
        jvmtiEnv* lg = late_guard.load();
        jvmtiError err = lg->RetransformClasses(static_cast<jint>(classes.size()), classes.data());
        clear_jni_exception(jni);
        if (err == JVMTI_ERROR_NONE) {
            committed = true;
        } else {
            bool core_ok = true;
            for (size_t i = 0; i < classes.size(); ++i) {
                jvmtiError single_err = lg->RetransformClasses(1, &classes[i]);
                clear_jni_exception(jni);
                if (i < 2 && single_err != JVMTI_ERROR_NONE) {
                    core_ok = false;
                }
            }
            committed = core_ok;
        }
        for (size_t i = 2; i < classes.size(); ++i) {
            jni->DeleteLocalRef(classes[i]);
        }
    }
    if (committed) {
        runtime_hooks_refreshed.store(true);
    }
    runtime_hooks_refreshing.store(false);
    jni->DeleteLocalRef(server_level_cls);
    jni->DeleteLocalRef(getter_cls);
    jni->DeleteLocalRef(loader_cls);
}

jint JNICALL install_guard(JNIEnv* jni, jclass, jbyteArray canonical, jobjectArray hosts, jobjectArray baselines) {
    if (canonical == nullptr || reference_bytes) return -1;
    if (hosts == nullptr || baselines == nullptr) return -1;
    const jsize count = jni->GetArrayLength(hosts);
    if (count == 0 || count != jni->GetArrayLength(baselines)) return -1;
    // The fixed set is copied before any later transformation service initializes.
    try {
        service_baselines.reserve(count);
        for (jsize index = 0; index < count; ++index) {
            auto host = static_cast<jclass>(jni->GetObjectArrayElement(hosts, index));
            auto image = static_cast<jbyteArray>(jni->GetObjectArrayElement(baselines, index));
            if (host == nullptr || image == nullptr || jni->ExceptionCheck()) return -6;
            JvmtiBuffer<char> signature;
            if (runtime->GetClassSignature(host, &signature.bytes, nullptr) != JVMTI_ERROR_NONE) return -6;
            std::string name(signature.bytes);
            if ((name.rfind("Lscorn/noc/launch/", 0) != 0 && name.rfind("Lcpw/mods/earlyext/", 0) != 0)
                    || name.back() != ';') return -6;
            const jsize size = jni->GetArrayLength(image);
            if (size < 8) return -6;
            std::vector<unsigned char> content(size);
            jni->GetByteArrayRegion(image, 0, size, reinterpret_cast<jbyte*>(content.data()));
            auto anchor = static_cast<jclass>(jni->NewGlobalRef(host));
            if (anchor == nullptr || jni->ExceptionCheck()) return -6;
            service_baselines.push_back({name.substr(1, name.size() - 2), std::move(content), anchor});
            jni->DeleteLocalRef(image);
            jni->DeleteLocalRef(host);
        }
    } catch (const std::bad_alloc&) {
        return -3;
    }
    const jint length = jni->GetArrayLength(canonical);
    if (length < 8) return -2;
    auto copy = std::unique_ptr<unsigned char[]>(new (std::nothrow) unsigned char[length]);
    if (!copy) return -3;
    jni->GetByteArrayRegion(canonical, 0, length, reinterpret_cast<jbyte*>(copy.get()));
    if (jni->ExceptionCheck()) return -4;
    constexpr unsigned char magic[] = {0xca, 0xfe, 0xba, 0xbe};
    if (std::memcmp(copy.get(), magic, sizeof(magic)) != 0) return -5;

    jvmtiEventCallbacks callbacks = build_runtime_callbacks();
    auto error = runtime->SetEventCallbacks(&callbacks, sizeof(callbacks));
    if (error != JVMTI_ERROR_NONE) return error;
    reference_length = length;
    reference_bytes = std::move(copy);
    error = runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    if (error != JVMTI_ERROR_NONE) {
        reference_bytes.reset();
        reference_length = 0;
        return error;
    }
    // Re-verify already-loaded service classes immediately so any pre-guard tampering is scrubbed on spot.
    std::vector<jclass> loaded_service_classes;
    loaded_service_classes.reserve(service_baselines.size());
    for (const auto& entry : service_baselines) {
        if (entry.host == nullptr) continue;
        jboolean modifiable = JNI_FALSE;
        if (runtime->IsModifiableClass(entry.host, &modifiable) == JVMTI_ERROR_NONE && modifiable == JNI_TRUE) {
            loaded_service_classes.push_back(entry.host);
        }
    }
    if (!loaded_service_classes.empty()) {
        const jvmtiError retransform_error = runtime->RetransformClasses(
                static_cast<jint>(loaded_service_classes.size()), loaded_service_classes.data());
        clear_jni_exception(jni);
        if (retransform_error != JVMTI_ERROR_NONE) {
            guard_error.store(retransform_error);
        }
    }
    const auto hs = hotspot::snapshot_metrics();
    auto bg_audit_cb = []() {
        hotspot::audit_hotspot_background();
        hotspot::verify_and_heal_pinned_methods();
        stealth::sync_shared_telemetry_snapshot();
    };
    platform::set_win_guard_deferred(read_java_bool_prop(jni, "noc.deferWinGuard", false));
    platform::init_win_guard(runtime, reinterpret_cast<void*>(&install_guard),
            hs.jvm_base, hs.jvm_size, bg_audit_cb);
    platform::init_gl_overlay(read_bool_prop("noc.glOverlay", true));
    platform::init_gl_render_gate(read_bool_prop("noc.glRenderGate", true));
    alloc_watch_enabled.store(read_bool_prop("noc.allocWatch", true), std::memory_order_release);
    set_field_watch_enabled(read_bool_prop("noc.fieldWatch", true));
    if (read_bool_prop("noc.jniGuard", true)) {
        install_or_reassert_jni_table_guard(jni);
    }
    platform::register_protected_thread();
    runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_THREAD_START, nullptr);
    runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_GARBAGE_COLLECTION_START, nullptr);
    runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_GARBAGE_COLLECTION_FINISH, nullptr);
    runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_NATIVE_METHOD_BIND, nullptr);
    runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_VM_DEATH, nullptr);
    hotspot::audit_hotspot_state(runtime, weaver_guard.load(), tag_env, late_guard.load(),
            jni, should_mute_foreign_envs());
    platform::audit_win_guard();
    return error;
}

jint JNICALL startup_anomaly_flags(JNIEnv*, jclass) {
    const auto hs = hotspot::snapshot_metrics();
    const auto wg = platform::snapshot_metrics();
    jint flags = 0;
    if (hs.muted_envs > 0 || hs.stripped_envs > 0 || hs.attach_detected
            || hs.env_chain_repairs > 0 || hs.owned_env_heals > 0) {
        flags |= 1;
    }
    if (hs.inline_healed_count > 0 || hs.inline_tamper_count > 0 || !hs.inline_intact) flags |= 2;
    if (wg.ntdll_healed_count > 0 || wg.ntdll_tamper_count > 0 || !wg.ntdll_intact
            || wg.clone_stub_count > 0 || wg.private_pe_clone_count > 0) {
        flags |= 4;
    }
    if (!hs.dispatch_intact || hs.jvmti_tamper_count > 0 || hs.jni_tamper_count > 0) flags |= 8;
    if (wg.direct_env_suspect_mask != 0) flags |= 16;
    return flags;
}

void JNICALL shutdown_guard_for_relaunch(JNIEnv* jni, jclass) {
    alloc_watch_armed.store(false, std::memory_order_release);
    clear_all_field_watches(jni);
    hotspot::disable_owned_env_healing();
    shutdown_jni_table_guard(jni);
    platform::shutdown_gl_overlay();
    platform::shutdown_win_guard();
    {
        std::lock_guard<std::mutex> lock(bp_mutex);
        if (bp_env != nullptr) {
            bp_env->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_BREAKPOINT, nullptr);
            bp_rules.clear();
        }
    }
    if (runtime != nullptr) {
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_VM_OBJECT_ALLOC, nullptr);
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_SAMPLED_OBJECT_ALLOC, nullptr);
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_THREAD_START, nullptr);
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_GARBAGE_COLLECTION_START, nullptr);
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_GARBAGE_COLLECTION_FINISH, nullptr);
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_CLASS_PREPARE, nullptr);
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_VM_DEATH, nullptr);
    }
    if (jvmtiEnv* weaver = weaver_guard.load(std::memory_order_acquire)) {
        weaver->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    }
    if (jvmtiEnv* late = late_guard.load(std::memory_order_acquire)) {
        late->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    }
}

void JNICALL release_deferred_win_guard(JNIEnv*, jclass) {
    platform::set_win_guard_deferred(false);
    platform::audit_win_guard();
}

jint JNICALL install_game_hooks(JNIEnv* jni, jclass, jobjectArray targets, jbyteArray game_bridge,
        jclass transformer, jobjectArray ports) {
    if (targets == nullptr || game_bridge == nullptr || transform_host != nullptr) return -1;
    if (transformer == nullptr || ports == nullptr || jni->GetArrayLength(ports) != 12) return -1;
    const jsize count = jni->GetArrayLength(targets);
    const jint bridge_length = jni->GetArrayLength(game_bridge);
    if (count == 0 || bridge_length < 8) return -2;
    auto bridge = std::unique_ptr<unsigned char[]>(new (std::nothrow) unsigned char[bridge_length]);
    if (!bridge) return -3;
    jni->GetByteArrayRegion(game_bridge, 0, bridge_length, reinterpret_cast<jbyte*>(bridge.get()));
    if (jni->ExceptionCheck()) return -4;
    std::vector<std::string> names;
    try {
        names.reserve(count);
        for (jsize index = 0; index < count; ++index) {
            auto value = static_cast<jstring>(jni->GetObjectArrayElement(targets, index));
            if (value == nullptr) return -3;
            const char* name = jni->GetStringUTFChars(value, nullptr);
            if (name == nullptr) {
                jni->DeleteLocalRef(value);
                return -4;
            }
            try {
                names.emplace_back(name);
            } catch (const std::bad_alloc&) {
                jni->ReleaseStringUTFChars(value, name);
                jni->DeleteLocalRef(value);
                return -5;
            }
            jni->ReleaseStringUTFChars(value, name);
            jni->DeleteLocalRef(value);
        }
    } catch (const std::bad_alloc&) {
        return -5;
    }

    jmethodID method = jni->GetStaticMethodID(transformer, "transform", "(Ljava/lang/String;[BZ[B)[B");
    if (method == nullptr) return -6;
    jmethodID jdk_method = jni->GetStaticMethodID(transformer, "guardJdkClass", "(Ljava/lang/String;[BZZ)[B");
    if (jdk_method == nullptr) return -6;
    jmethodID neut_method = jni->GetStaticMethodID(transformer, "neutralizeLoadedClass", "([B)[B");
    clear_jni_exception(jni);
    auto host = static_cast<jclass>(jni->NewGlobalRef(transformer));
    if (host == nullptr) return -7;
    game_ports = jni->NewGlobalRef(ports);
    if (game_ports == nullptr) {
        jni->DeleteGlobalRef(host);
        return -7;
    }

    // Structural hooks stay in a retransformation-incapable environment. HotSpot
    // reuses their first-load output. The two body-only targets use the capable guard.
    jvmtiEnv* weaver = nullptr;
    if (java_vm->GetEnv(reinterpret_cast<void**>(&weaver), JVMTI_VERSION_1_2) != JNI_OK) {
        jni->DeleteGlobalRef(game_ports);
        game_ports = nullptr;
        jni->DeleteGlobalRef(host);
        return -8;
    }
    transform_targets = std::move(names);
    transform_host = host;
    transform_method = method;
    jdk_guard_method = jdk_method;
    neutralize_loaded_method = neut_method;
    game_bridge_bytes = std::move(bridge);
    game_bridge_length = bridge_length;
    weaver_guard.store(weaver, std::memory_order_release);

    jvmtiEventCallbacks callbacks{};
    callbacks.ClassFileLoadHook = weave_game_class;
    jvmtiError error = weaver->SetEventCallbacks(&callbacks, sizeof(callbacks));
    if (error == JVMTI_ERROR_NONE) {
        game_hooks_ready.store(true, std::memory_order_release);
        error = weaver->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    }
    if (error == JVMTI_ERROR_NONE) {
        error = runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_PREPARE, nullptr);
    }
    if (error == JVMTI_ERROR_NONE) {
        if (read_bool_prop("noc.guardExit", true) || read_bool_prop("noc.blockAttach", true)) {
            jint loaded_count = 0;
            JvmtiBuffer<jclass> loaded_classes;
            if (runtime->GetLoadedClasses(&loaded_count, &loaded_classes.bytes) == JVMTI_ERROR_NONE
                    && loaded_classes.bytes != nullptr) {
                std::vector<jclass> jdk_targets;
                jclass instrumentation_cls = nullptr;
                for (jint i = 0; i < loaded_count; ++i) {
                    jclass cls = loaded_classes.bytes[i];
                    JvmtiBuffer<char> sig;
                    if (runtime->GetClassSignature(cls, &sig.bytes, nullptr) != JVMTI_ERROR_NONE
                            || sig.bytes == nullptr) continue;
                    const char* s = sig.bytes;
                    const size_t slen = std::strlen(s);
                    if (slen > 2 && s[0] == 'L' && s[slen - 1] == ';') {
                        std::string internal(s + 1, slen - 2);
                        if (std::strcmp(internal.c_str(), "sun/instrument/InstrumentationImpl") == 0) {
                            instrumentation_cls = cls;
                        }
                        if (is_jdk_guard_target(internal.c_str())) {
                            jboolean mod = JNI_FALSE;
                            if (runtime->IsModifiableClass(cls, &mod) == JVMTI_ERROR_NONE && mod == JNI_TRUE) {
                                jdk_targets.push_back(cls);
                            }
                        }
                    }
                }
                for (jclass cls : jdk_targets) {
                    runtime->RetransformClasses(1, &cls);
                    clear_jni_exception(jni);
                }
                if (instrumentation_cls != nullptr) {
                    register_instrumentation_guards(jni, instrumentation_cls);
                }
            }
        }
        return 0;
    }
    game_hooks_ready.store(false, std::memory_order_release);
    weaver_guard.store(nullptr, std::memory_order_release);
    transform_targets.clear();
    transform_host = nullptr;
    transform_method = nullptr;
    jdk_guard_method = nullptr;
    neutralize_loaded_method = nullptr;
    game_bridge_bytes.reset();
    game_bridge_length = 0;
    weaver->DisposeEnvironment();
    jni->DeleteGlobalRef(game_ports);
    game_ports = nullptr;
    jni->DeleteGlobalRef(host);
    return error;
}

jint JNICALL install_game_baselines(JNIEnv* jni, jclass, jobjectArray names, jobjectArray baselines) {
    if (names == nullptr || baselines == nullptr) return -1;
    const jsize count = jni->GetArrayLength(names);
    if (count != jni->GetArrayLength(baselines)) return -1;
    try {
        std::vector<GameBaseline> loaded;
        loaded.reserve(count);
        for (jsize i = 0; i < count; ++i) {
            auto jname = static_cast<jstring>(jni->GetObjectArrayElement(names, i));
            auto jbytes = static_cast<jbyteArray>(jni->GetObjectArrayElement(baselines, i));
            if (jname == nullptr || jbytes == nullptr || jni->ExceptionCheck()) {
                clear_jni_exception(jni);
                return -2;
            }
            const char* cname = jni->GetStringUTFChars(jname, nullptr);
            if (cname == nullptr) {
                jni->DeleteLocalRef(jname);
                jni->DeleteLocalRef(jbytes);
                return -3;
            }
            std::string cpp_name(cname);
            jni->ReleaseStringUTFChars(jname, cname);
            const jsize len = jni->GetArrayLength(jbytes);
            std::vector<unsigned char> content(len);
            if (len > 0) {
                jni->GetByteArrayRegion(jbytes, 0, len, reinterpret_cast<jbyte*>(content.data()));
            }
            jni->DeleteLocalRef(jname);
            jni->DeleteLocalRef(jbytes);
            if (jni->ExceptionCheck()) {
                clear_jni_exception(jni);
                return -4;
            }
            loaded.push_back({std::move(cpp_name), std::move(content)});
        }
        {
            std::lock_guard<std::mutex> lock(baseline_mutex);
            game_baselines = std::move(loaded);
            game_baselines_ready.store(true, std::memory_order_release);
        }
    } catch (const std::bad_alloc&) {
        return -5;
    }
    return 0;
}

jint JNICALL bind_natives(JNIEnv* jni, jclass, jclass host) {
    if (!owned_endpoint(jni, host) || !verify_methods(host)) return -1;
    ScopedNocSelfJni self_jni;
    JNINativeMethod methods[] = {
        {const_cast<char*>("retire"), const_cast<char*>("(Ljava/lang/Object;)Z"), reinterpret_cast<void*>(retire)},
        {const_cast<char*>("isRetired"), const_cast<char*>("(Ljava/lang/Object;)Z"), reinterpret_cast<void*>(is_retired)},
        {const_cast<char*>("status"), const_cast<char*>("()J"), reinterpret_cast<void*>(game_status)},
        {const_cast<char*>("forceEntityRemoved"), const_cast<char*>("(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)Z"), reinterpret_cast<void*>(force_entity_removed)},
        {const_cast<char*>("detachSlotsNative"), const_cast<char*>("(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;ILjava/lang/Object;)I"), reinterpret_cast<void*>(detach_slots_native)},
        {const_cast<char*>("installKernel"), const_cast<char*>("(Ljava/lang/ClassLoader;[B)Z"), reinterpret_cast<void*>(install_kernel)},
        {const_cast<char*>("sweepHeapRefs"), const_cast<char*>("(Ljava/lang/Object;Ljava/lang/Object;)I"), reinterpret_cast<void*>(sweep_heap_refs)},
        {const_cast<char*>("neutralizeTarget"), const_cast<char*>("(Ljava/lang/Object;Ljava/lang/Class;I)I"), reinterpret_cast<void*>(neutralize_target)},
        {const_cast<char*>("repairHolderNative"), const_cast<char*>("(Ljava/lang/Object;Ljava/lang/Object;JF)J"), reinterpret_cast<void*>(repair_holder_native)},
        {const_cast<char*>("setOverlayState"), const_cast<char*>("(I)I"), reinterpret_cast<void*>(set_overlay_state)},
        {const_cast<char*>("bridgeInspect"), const_cast<char*>("(ILjava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;JJ)Ljava/lang/Object;"), reinterpret_cast<void*>(bridge_inspect)},
        {const_cast<char*>("bridgeOperate"), const_cast<char*>("(ILjava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;JJ)J"), reinterpret_cast<void*>(bridge_operate)},
    };
    const jint bound = jni->RegisterNatives(host, methods, 12);
    entry_contract_verified.store(bound == JNI_OK);
    return bound;
}

jobjectArray JNICALL export_game_ports(JNIEnv* jni, jclass, jclass caller) {
    if (caller == nullptr || !game_hooks_ready.load() || game_ports == nullptr) return nullptr;
    JvmtiBuffer<char> signature;
    if (runtime->GetClassSignature(caller, &signature.bytes, nullptr) != JVMTI_ERROR_NONE
            || std::strcmp(signature.bytes, game_bridge_signature) != 0) {
        return nullptr;
    }
    jobject actual_loader = nullptr;
    if (runtime->GetClassLoader(caller, &actual_loader) != JVMTI_ERROR_NONE) return nullptr;
    const bool owner = is_game_loader(jni, actual_loader);
    if (owner) {
        jobject registered = game_loader.load();
        if (registered == nullptr) {
            jobject candidate = jni->NewGlobalRef(actual_loader);
            if (candidate != nullptr && !game_loader.compare_exchange_strong(registered, candidate)) {
                jni->DeleteGlobalRef(candidate);
            }
        }
    }
    if (actual_loader != nullptr) jni->DeleteLocalRef(actual_loader);
    if (!owner) return nullptr;
    if (late_guard.load() == nullptr) install_late_guard();
    jclass eb_cls = pinned_early_bridge_cls.load(std::memory_order_acquire);
    jfieldID ep_fid = pinned_endpoint_fid.load(std::memory_order_acquire);
    if (eb_cls != nullptr && ep_fid != nullptr && pinned_endpoint.load(std::memory_order_acquire) == nullptr) {
        jobject live_ep = jni->GetStaticObjectField(eb_cls, ep_fid);
        clear_jni_exception(jni);
        if (live_ep != nullptr) {
            jobject ep_global = jni->NewGlobalRef(live_ep);
            jni->DeleteLocalRef(live_ep);
            if (ep_global != nullptr) {
                jobject expected_ep = nullptr;
                if (!pinned_endpoint.compare_exchange_strong(expected_ep, ep_global, std::memory_order_acq_rel)) {
                    jni->DeleteGlobalRef(ep_global);
                }
            }
        }
    }
    if (!publish_game_ports(jni, caller)) return nullptr;
    verify_and_heal_java_ports(jni);
    return static_cast<jobjectArray>(game_ports);
}

bool read_bool_setting(const char* name, bool default_value) {
    return read_bool_prop(name, default_value);
}

namespace {

void JNICALL on_target_breakpoint(jvmtiEnv* env, JNIEnv* jni, jthread thread, jmethodID method, jlocation) {
    if (env == nullptr || jni == nullptr || thread == nullptr || method == nullptr || tag_env == nullptr) return;
    BpAction action = BpAction::VoidReturn;
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(bp_mutex);
        for (const auto& rule : bp_rules) {
            if (rule.method == method) {
                action = rule.action;
                found = true;
                break;
            }
        }
    }
    if (!found) return;
    jobject self = nullptr;
    const jvmtiError local_err = env->GetLocalObject(thread, 0, 0, &self);
    if (local_err != JVMTI_ERROR_NONE || self == nullptr) {
        static std::atomic<bool> logged_local_err{false};
        if (!logged_local_err.exchange(true)) {
            std::fprintf(stderr, "Nocturne bp GetLocalObject err=%d self=%p\n", local_err, self);
        }
        return;
    }
    jlong tag = 0;
    const bool retired = tag_env->GetTag(self, &tag) == JVMTI_ERROR_NONE && tag == retired_tag;
    jni->DeleteLocalRef(self);
    if (!retired) return;

    hotspot::record_bp_hit();
    if (action == BpAction::VoidReturn) {
        env->ForceEarlyReturnVoid(thread);
    } else if (action == BpAction::FalseReturn) {
        env->ForceEarlyReturnInt(thread, 0);
    } else if (action == BpAction::ZeroFloatReturn) {
        env->ForceEarlyReturnFloat(thread, 0.0F);
    } else {
        env->ForceEarlyReturnInt(thread, 1);
    }
}

bool ensure_bp_env_locked() {
    static std::atomic<bool> bp_unavailable{false};
    if (bp_env != nullptr) return true;
    if (bp_unavailable.load(std::memory_order_acquire) || java_vm == nullptr) return false;
    jvmtiEnv* env = nullptr;
    if (java_vm->GetEnv(reinterpret_cast<void**>(&env), JVMTI_VERSION_1_2) != JNI_OK || env == nullptr) {
        return false;
    }
    jvmtiCapabilities avail{};
    env->GetPotentialCapabilities(&avail);
    jvmtiCapabilities caps{};
    caps.can_generate_breakpoint_events = avail.can_generate_breakpoint_events;
    caps.can_force_early_return = avail.can_force_early_return;
    caps.can_access_local_variables = avail.can_access_local_variables;
    if (!caps.can_generate_breakpoint_events || !caps.can_force_early_return
            || !caps.can_access_local_variables) {
        bp_unavailable.store(true, std::memory_order_release);
        env->DisposeEnvironment();
        return false;
    }
    const jvmtiError cap_err = env->AddCapabilities(&caps);
    if (cap_err != JVMTI_ERROR_NONE) {
        bp_unavailable.store(true, std::memory_order_release);
        env->DisposeEnvironment();
        return false;
    }
    jvmtiEventCallbacks cbs{};
    cbs.Breakpoint = on_target_breakpoint;
    if (env->SetEventCallbacks(&cbs, sizeof(cbs)) != JVMTI_ERROR_NONE
            || env->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_BREAKPOINT, nullptr) != JVMTI_ERROR_NONE) {
        env->DisposeEnvironment();
        return false;
    }
    bp_env = env;
    hotspot::register_owned_env(env);
    return true;
}

}  // namespace

jint arm_target_breakpoints(JNIEnv* jni, jclass target_cls) {
    if (jni == nullptr || target_cls == nullptr || runtime == nullptr) return 0;
    std::lock_guard<std::mutex> lock(bp_mutex);
    if (bp_rules.size() >= kMaxBreakpoints || !ensure_bp_env_locked()) return 0;

    jmethodID* methods = nullptr;
    jint count = 0;
    if (runtime->GetClassMethods(target_cls, &count, &methods) != JVMTI_ERROR_NONE || methods == nullptr) {
        return 0;
    }
    struct TargetSig { const char* official; const char* srg; const char* desc; BpAction action; };
    static constexpr TargetSig kTargets[] = {
        {"tick", "m_8119_", "()V", BpAction::VoidReturn},
        {"baseTick", "m_6075_", "()V", BpAction::VoidReturn},
        {"aiStep", "m_8107_", "()V", BpAction::VoidReturn},
        {"isAlive", "m_6084_", "()Z", BpAction::FalseReturn},
        {"isRemoved", "m_213877_", "()Z", BpAction::TrueReturn},
        {"isDeadOrDying", "m_21224_", "()Z", BpAction::TrueReturn},
        {"getHealth", "m_21223_", "()F", BpAction::ZeroFloatReturn},
    };
    jint added = 0;
    for (jint i = 0; i < count && bp_rules.size() < kMaxBreakpoints; ++i) {
        jmethodID mid = methods[i];
        jclass decl = nullptr;
        if (runtime->GetMethodDeclaringClass(mid, &decl) != JVMTI_ERROR_NONE || decl == nullptr) continue;
        const bool declared_here = jni->IsSameObject(decl, target_cls) == JNI_TRUE;
        jni->DeleteLocalRef(decl);
        if (!declared_here) continue;
        bool already = false;
        for (const auto& existing : bp_rules) {
            if (existing.method == mid) { already = true; break; }
        }
        if (already) continue;

        JvmtiBuffer<char> name;
        JvmtiBuffer<char> desc;
        if (runtime->GetMethodName(mid, &name.bytes, &desc.bytes, nullptr) != JVMTI_ERROR_NONE) continue;
        for (const auto& t : kTargets) {
            if (std::strcmp(desc.bytes, t.desc) == 0
                    && (std::strcmp(name.bytes, t.official) == 0 || std::strcmp(name.bytes, t.srg) == 0)) {
                if (bp_env->SetBreakpoint(mid, 0) == JVMTI_ERROR_NONE) {
                    bp_rules.push_back({mid, t.action});
                    ++added;
                }
                break;
            }
        }
    }
    runtime->Deallocate(reinterpret_cast<unsigned char*>(methods));
    return added;
}

bool retransform_class_safe(JNIEnv* jni, jclass target_cls) {
    if (jni == nullptr || target_cls == nullptr || runtime == nullptr) return false;
    if (install_late_guard() != JVMTI_ERROR_NONE || late_guard.load() == nullptr) return false;
    hotspot::HiddenClassRetransformScope hidden_scope(jni, runtime, target_cls);
    jboolean modifiable = JNI_FALSE;
    if (runtime->IsModifiableClass(target_cls, &modifiable) != JVMTI_ERROR_NONE || modifiable != JNI_TRUE) {
        return false;
    }
    JvmtiBuffer<char> sig;
    if (runtime->GetClassSignature(target_cls, &sig.bytes, nullptr) == JVMTI_ERROR_NONE && sig.bytes != nullptr) {
        const size_t slen = std::strlen(sig.bytes);
        if (slen > 2 && sig.bytes[0] == 'L' && sig.bytes[slen - 1] == ';') {
            std::lock_guard<std::mutex> lock(entity_mutex);
            guarded_entity_subclasses.emplace(sig.bytes + 1, slen - 2);
        }
    }
    const jvmtiError err = late_guard.load()->RetransformClasses(1, &target_cls);
    clear_jni_exception(jni);
    return err == JVMTI_ERROR_NONE;
}

void audit_game_hooks_now(JNIEnv* jni) {
    runtime_hooks_refreshed.store(false);
    refresh_runtime_query_hooks(jni);
}

jlong retransform_core_classes(JNIEnv* jni, jclass single_cls, jobjectArray class_array) {
    if (jni == nullptr || runtime == nullptr) return 0;
    if (install_late_guard() != JVMTI_ERROR_NONE) return 0;
    jvmtiEnv* lg = late_guard.load(std::memory_order_acquire);
    if (lg == nullptr) return 0;
    std::vector<jclass> batch;
    auto push_if_modifiable = [&](jclass cls) {
        if (cls == nullptr) return;
        jboolean modifiable = JNI_FALSE;
        if (runtime->IsModifiableClass(cls, &modifiable) == JVMTI_ERROR_NONE && modifiable == JNI_TRUE) {
            batch.push_back(cls);
        }
    };
    if (single_cls != nullptr) {
        push_if_modifiable(single_cls);
    }
    if (class_array != nullptr) {
        const jsize len = jni->GetArrayLength(class_array);
        for (jsize i = 0; i < len && batch.size() < 64; ++i) {
            jobject elem = jni->GetObjectArrayElement(class_array, i);
            if (jni->ExceptionCheck()) {
                clear_jni_exception(jni);
                break;
            }
            if (elem != nullptr) {
                push_if_modifiable(static_cast<jclass>(elem));
            }
        }
    }
    if (batch.empty()) return 0;
    jlong healed = 0;
    if (lg->RetransformClasses(static_cast<jint>(batch.size()), batch.data()) == JVMTI_ERROR_NONE) {
        healed = static_cast<jlong>(batch.size());
    } else {
        clear_jni_exception(jni);
        for (jclass cls : batch) {
            if (lg->RetransformClasses(1, &cls) == JVMTI_ERROR_NONE) {
                ++healed;
            } else {
                clear_jni_exception(jni);
            }
        }
    }
    for (size_t i = (single_cls != nullptr ? 1 : 0); i < batch.size(); ++i) {
        jni->DeleteLocalRef(batch[i]);
    }
    clear_jni_exception(jni);
    return healed;
}

jlong JNICALL audit_endpoint(JNIEnv* jni, jclass, jclass host, jboolean retransform) {
    if (!owned_endpoint(jni, host) || !verify_methods(host)) return -1;
    if (retransform) {
        auto previous = retransforms.load();
        const jvmtiError error = runtime->RetransformClasses(1, &host);
        if (error != JVMTI_ERROR_NONE) return -100 - error;
        if (loads.load() == 0 || retransforms.load() == previous) return -2;
        if (!verify_methods(host)) return -3;
    }
    return (static_cast<jlong>(loads.load() & 0xffff) << 32)
            | (static_cast<jlong>(retransforms.load() & 0xffff) << 16)
            | static_cast<jlong>(replacements.load() & 0xffff);
}

jlong register_cflh_mute_prefix(const char* internal_prefix) {
    if (internal_prefix == nullptr || *internal_prefix == '\0') return 0;
    std::string normalized(internal_prefix);
    std::replace(normalized.begin(), normalized.end(), '.', '/');
    if (is_protected_cflh_prefix(normalized.c_str())) return -1;
    std::lock_guard<std::mutex> lock(cflh_mute_mutex);
    for (const auto& existing : cflh_muted_prefixes) {
        if (existing == normalized) return 1;
    }
    if (cflh_muted_prefixes.size() >= kMaxCflhMutedPrefixes) return 0;
    cflh_muted_prefixes.push_back(std::move(normalized));
    cflh_mute_epoch.fetch_add(1, std::memory_order_release);
    return 1;
}

void clear_cflh_mute_prefixes() {
    std::lock_guard<std::mutex> lock(cflh_mute_mutex);
    cflh_muted_prefixes.clear();
    cflh_mute_epoch.fetch_add(1, std::memory_order_release);
}

bool verify_cflh_canary_now(JNIEnv* jni) {
    if (jni == nullptr || runtime == nullptr) return false;
    const std::uint64_t before = cflh_heartbeat_ticks.load(std::memory_order_acquire);
    check_and_recover_cflh_heartbeat(jni);
    if (cflh_heartbeat_ticks.load(std::memory_order_acquire) != before) {
        return true;
    }
    check_and_recover_cflh_heartbeat(jni);
    return cflh_heartbeat_ticks.load(std::memory_order_acquire) != before;
}

bool tag_executed_entity_class(JNIEnv* jni, jclass cls) {
    if (jni == nullptr || cls == nullptr || tag_env == nullptr || runtime == nullptr) {
        return false;
    }
    JvmtiBuffer<char> sig;
    if (runtime->GetClassSignature(cls, &sig.bytes, nullptr) != JVMTI_ERROR_NONE
            || is_protected_alloc_sig(sig.bytes)) {
        return false;
    }
    bool newly_tagged = false;
    bool should_arm = false;
    {
        std::lock_guard<std::mutex> lock(alloc_watch_mutex);
        jlong cur = 0;
        if (tag_env->GetTag(cls, &cur) == JVMTI_ERROR_NONE && cur == executed_entity_class_tag) {
            should_arm = alloc_watch_enabled.load(std::memory_order_acquire)
                    && !alloc_watch_armed.load(std::memory_order_acquire);
        } else {
            if (tagged_executed_classes.size() >= kMaxTaggedExecutedClasses) {
                return false;
            }
            if (tag_env->SetTag(cls, executed_entity_class_tag) != JVMTI_ERROR_NONE) {
                return false;
            }
            jclass gref = static_cast<jclass>(jni->NewGlobalRef(cls));
            clear_jni_exception(jni);
            if (gref != nullptr) {
                tagged_executed_classes.push_back(gref);
            }
            newly_tagged = true;
            should_arm = alloc_watch_enabled.load(std::memory_order_acquire)
                    && !alloc_watch_armed.load(std::memory_order_acquire);
        }
    }
    if (newly_tagged) {
        class_tag_epoch.fetch_add(1, std::memory_order_release);
    }
    if (should_arm && !alloc_watch_armed.exchange(true, std::memory_order_acq_rel)) {
        runtime->SetHeapSamplingInterval(4096);
        runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_VM_OBJECT_ALLOC, nullptr);
        runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_SAMPLED_OBJECT_ALLOC, nullptr);
    }
    return true;
}

bool is_executed_entity_class_tagged(jclass cls) {
    if (cls == nullptr || tag_env == nullptr) return false;
    jlong cur = 0;
    return tag_env->GetTag(cls, &cur) == JVMTI_ERROR_NONE && cur == executed_entity_class_tag;
}

jlong clear_executed_entity_class_tags(JNIEnv* jni) {
    alloc_watch_armed.store(false, std::memory_order_release);
    if (runtime != nullptr) {
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_VM_OBJECT_ALLOC, nullptr);
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_SAMPLED_OBJECT_ALLOC, nullptr);
    }
    std::lock_guard<std::mutex> lock(alloc_watch_mutex);
    const jlong cleared = static_cast<jlong>(tagged_executed_classes.size());
    for (jclass cls : tagged_executed_classes) {
        if (cls != nullptr && tag_env != nullptr) {
            jlong cur = 0;
            if (tag_env->GetTag(cls, &cur) == JVMTI_ERROR_NONE && cur == executed_entity_class_tag) {
                tag_env->SetTag(cls, 0);
            }
        }
        if (jni != nullptr && cls != nullptr) {
            jni->DeleteGlobalRef(cls);
        }
    }
    tagged_executed_classes.clear();
    for (const auto& entry : caught_respawns) {
        if (jni != nullptr && entry.gref != nullptr) {
            jni->DeleteGlobalRef(entry.gref);
        }
    }
    caught_respawns.clear();
    hotspot::clear_method_traps(jni);
    hotspot::clear_klass_traps(jni);
    if (cleared > 0) {
        class_tag_epoch.fetch_add(1, std::memory_order_release);
    }
    return cleared;
}

jlong alloc_watch_stats() {
    std::size_t tagged_count = 0;
    {
        std::lock_guard<std::mutex> lock(alloc_watch_mutex);
        tagged_count = tagged_executed_classes.size();
    }
    const std::uint64_t armed_bit = alloc_watch_armed.load(std::memory_order_acquire) ? (1ULL << 63) : 0ULL;
    const std::uint64_t tagged_bits = (static_cast<std::uint64_t>(tagged_count) & 0xFFFFULL) << 40;
    const std::uint64_t caught_bits = alloc_respawns_caught.load(std::memory_order_relaxed) & 0xFFFFFFFFFFULL;
    return static_cast<jlong>(armed_bit | tagged_bits | caught_bits);
}

jobjectArray drain_caught_respawns(JNIEnv* jni, jobject target_level) {
    if (jni == nullptr || jni->ExceptionCheck()) return nullptr;
    std::vector<CaughtRespawn> pending;
    {
        std::lock_guard<std::mutex> lock(alloc_watch_mutex);
        if (caught_respawns.empty()) return nullptr;
        pending.swap(caught_respawns);
    }
    const ULONGLONG now_ms = GetTickCount64();
    jclass entity_cls = nullptr;
    jmethodID level_mid = nullptr;
    if (target_level != nullptr) {
        entity_cls = cached_entity_cls.load(std::memory_order_acquire);
        if (entity_cls == nullptr) {
            jclass local_e = jni->FindClass("net/minecraft/world/entity/Entity");
            clear_jni_exception(jni);
            if (local_e != nullptr) {
                auto global_e = static_cast<jclass>(jni->NewGlobalRef(local_e));
                jni->DeleteLocalRef(local_e);
                if (global_e != nullptr) {
                    jclass expected_e = nullptr;
                    if (!cached_entity_cls.compare_exchange_strong(expected_e, global_e)) {
                        jni->DeleteGlobalRef(global_e);
                        entity_cls = expected_e;
                    } else {
                        entity_cls = global_e;
                    }
                }
            }
        }
        if (entity_cls != nullptr) {
            level_mid = jni->GetMethodID(entity_cls, "m_9236_", "()Lnet/minecraft/world/level/Level;");
            if (level_mid == nullptr || jni->ExceptionCheck()) {
                clear_jni_exception(jni);
                level_mid = jni->GetMethodID(entity_cls, "level", "()Lnet/minecraft/world/level/Level;");
                clear_jni_exception(jni);
            }
        }
    }

    std::vector<jobject> matched;
    std::vector<CaughtRespawn> requeue;
    matched.reserve(pending.size());
    for (const auto& item : pending) {
        if (item.gref == nullptr) continue;
        const bool expired = (now_ms >= item.captured_ms) && (now_ms - item.captured_ms > kCaughtRespawnTtlMs);
        if (target_level == nullptr) {
            if (expired) {
                jni->DeleteGlobalRef(item.gref);
            } else {
                matched.push_back(item.gref);
            }
            continue;
        }
        bool belongs_here = false;
        if (level_mid != nullptr && entity_cls != nullptr && jni->IsInstanceOf(item.gref, entity_cls) == JNI_TRUE) {
            jobject elvl = jni->CallObjectMethod(item.gref, level_mid);
            if (!jni->ExceptionCheck() && elvl != nullptr) {
                belongs_here = (jni->IsSameObject(elvl, target_level) == JNI_TRUE);
                jni->DeleteLocalRef(elvl);
            }
            clear_jni_exception(jni);
        }
        if (belongs_here) {
            matched.push_back(item.gref);
        } else if (expired) {
            jni->DeleteGlobalRef(item.gref);
        } else {
            requeue.push_back(item);
        }
    }
    if (!requeue.empty()) {
        std::lock_guard<std::mutex> lock(alloc_watch_mutex);
        for (const auto& item : requeue) {
            if (caught_respawns.size() < kMaxCaughtRespawns) {
                caught_respawns.push_back(item);
            } else {
                jni->DeleteGlobalRef(item.gref);
            }
        }
    }
    if (matched.empty()) return nullptr;
    jclass obj_cls = jni->FindClass("java/lang/Object");
    if (obj_cls == nullptr || jni->ExceptionCheck()) {
        clear_jni_exception(jni);
        for (jobject g : matched) jni->DeleteGlobalRef(g);
        return nullptr;
    }
    jobjectArray arr = jni->NewObjectArray(static_cast<jsize>(matched.size()), obj_cls, nullptr);
    jni->DeleteLocalRef(obj_cls);
    if (arr == nullptr || jni->ExceptionCheck()) {
        clear_jni_exception(jni);
        for (jobject g : matched) jni->DeleteGlobalRef(g);
        return nullptr;
    }
    for (jsize i = 0; i < static_cast<jsize>(matched.size()); ++i) {
        jni->SetObjectArrayElement(arr, i, matched[i]);
        jni->DeleteGlobalRef(matched[i]);
    }
    clear_jni_exception(jni);
    return arr;
}

namespace {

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
                    if ((std::strcmp(mn, "glDrawArrays") == 0
                                    && real_lwjgl_glDrawArrays.load(std::memory_order_acquire) != nullptr)
                            || (std::strcmp(mn, "nglDrawElements") == 0
                                    && real_lwjgl_nglDrawElements.load(std::memory_order_acquire) != nullptr)
                            || (std::strcmp(mn, "nglDrawRangeElements") == 0
                                    && real_lwjgl_nglDrawRangeElements.load(std::memory_order_acquire) != nullptr)
                            || (std::strcmp(mn, "nglMultiDrawArrays") == 0
                                    && real_lwjgl_nglMultiDrawArrays.load(std::memory_order_acquire) != nullptr)
                            || (std::strcmp(mn, "nglMultiDrawElements") == 0
                                    && real_lwjgl_nglMultiDrawElements.load(std::memory_order_acquire) != nullptr)
                            || (std::strcmp(mn, "glDrawArraysInstanced") == 0
                                    && real_lwjgl_glDrawArraysInstanced.load(std::memory_order_acquire) != nullptr)
                            || (std::strcmp(mn, "nglDrawElementsInstanced") == 0
                                    && real_lwjgl_nglDrawElementsInstanced.load(std::memory_order_acquire) != nullptr)
                            || (std::strcmp(mn, "nglDrawElementsBaseVertex") == 0
                                    && real_lwjgl_nglDrawElementsBaseVertex.load(std::memory_order_acquire) != nullptr)
                            || (std::strcmp(mn, "nglDrawElementsInstancedBaseVertex") == 0
                                    && real_lwjgl_nglDrawElementsInstancedBaseVertex.load(std::memory_order_acquire) != nullptr)) {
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

namespace {

constexpr std::size_t kMaxFieldWatches = 16;

struct FieldWatchEntry {
    jclass decl_cls{nullptr};
    jfieldID fid{nullptr};
    char sig_type{0};
    jobject target_obj{nullptr};
    jobject expected_obj{nullptr};
    jint mode{0};
    jlong expected_raw{0};
};

std::mutex field_watch_mutex;
jvmtiEnv* field_watch_env = nullptr;
bool field_watch_can_early_return = false;
std::atomic<bool> field_watch_enabled{true};
std::atomic<bool> field_watch_event_on{false};
std::atomic<bool> field_watch_snapback_needed{false};
std::atomic<std::uint32_t> field_watch_hits{0};
std::atomic<std::uint32_t> field_watch_rollbacks{0};
std::vector<FieldWatchEntry> field_watch_entries;
std::atomic<DWORD> g_field_watch_cb_tls{TLS_OUT_OF_INDEXES};

bool read_field_watch_cb_tls() {
    const DWORD slot = g_field_watch_cb_tls.load(std::memory_order_acquire);
    return slot != TLS_OUT_OF_INDEXES && TlsGetValue(slot) != nullptr;
}

void write_field_watch_cb_tls(bool active) {
    DWORD slot = g_field_watch_cb_tls.load(std::memory_order_acquire);
    if (slot == TLS_OUT_OF_INDEXES) {
        DWORD fresh = TlsAlloc();
        if (fresh == TLS_OUT_OF_INDEXES) return;
        DWORD expected = TLS_OUT_OF_INDEXES;
        if (!g_field_watch_cb_tls.compare_exchange_strong(expected, fresh, std::memory_order_acq_rel)) {
            TlsFree(fresh);
            slot = expected;
        } else {
            slot = fresh;
        }
    }
    TlsSetValue(slot, active ? reinterpret_cast<LPVOID>(static_cast<std::uintptr_t>(1)) : nullptr);
}

struct ScopedFieldWatchCb {
    bool entered{false};
    ScopedFieldWatchCb() {
        if (!read_field_watch_cb_tls()) {
            write_field_watch_cb_tls(true);
            entered = true;
        }
    }
    ~ScopedFieldWatchCb() {
        if (entered) {
            write_field_watch_cb_tls(false);
        }
    }
    ScopedFieldWatchCb(const ScopedFieldWatchCb&) = delete;
    ScopedFieldWatchCb& operator=(const ScopedFieldWatchCb&) = delete;
};

float raw_bits_to_float(jlong raw) {
    const std::uint32_t bits = static_cast<std::uint32_t>(static_cast<std::uint64_t>(raw) & 0xFFFFFFFFULL);
    float out = 0.0F;
    std::memcpy(&out, &bits, sizeof(out));
    return out;
}

bool is_field_value_violated(JNIEnv* jni, char sig_type, jint mode, jobject expected_obj,
        jlong expected_raw, const jvalue& val) {
    if (sig_type == 'L' || sig_type == '[') {
        if (mode == 1) {
            return val.l == nullptr;
        }
        if (expected_obj == nullptr) {
            return val.l != nullptr;
        }
        return jni->IsSameObject(val.l, expected_obj) != JNI_TRUE;
    }
    if (sig_type == 'F') {
        const float exp_f = raw_bits_to_float(expected_raw);
        if (mode == 2) {
            return std::isnan(val.f) || val.f <= 0.0F;
        }
        return std::isnan(val.f) || val.f != exp_f;
    }
    if (sig_type == 'I') {
        return val.i != static_cast<jint>(expected_raw);
    }
    if (sig_type == 'Z') {
        const jboolean exp_b = (expected_raw != 0) ? JNI_TRUE : JNI_FALSE;
        return val.z != exp_b;
    }
    if (sig_type == 'J') {
        return val.j != expected_raw;
    }
    return false;
}

bool try_force_early_return_method(jvmtiEnv* env, jthread thread, jmethodID method) {
    if (env == nullptr || thread == nullptr || method == nullptr) return false;
    jboolean is_native = JNI_FALSE;
    if (env->IsMethodNative(method, &is_native) == JVMTI_ERROR_NONE && is_native == JNI_TRUE) {
        return false;
    }
    char* mname = nullptr;
    char* msig = nullptr;
    const jvmtiError nerr = env->GetMethodName(method, &mname, &msig, nullptr);
    if (nerr != JVMTI_ERROR_NONE) {
        if (mname != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mname));
        if (msig != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(msig));
        return false;
    }
    bool ok = false;
    const bool is_ctor = mname != nullptr
            && (std::strcmp(mname, "<init>") == 0 || std::strcmp(mname, "<clinit>") == 0);
    if (!is_ctor && msig != nullptr) {
        const char* rp = std::strchr(msig, ')');
        if (rp != nullptr && rp[1] != '\0') {
            jvmtiError err = JVMTI_ERROR_INTERNAL;
            switch (rp[1]) {
                case 'V':
                    err = env->ForceEarlyReturnVoid(thread);
                    break;
                case 'Z':
                case 'B':
                case 'C':
                case 'S':
                case 'I':
                    err = env->ForceEarlyReturnInt(thread, 0);
                    break;
                case 'J':
                    err = env->ForceEarlyReturnLong(thread, 0L);
                    break;
                case 'F':
                    err = env->ForceEarlyReturnFloat(thread, 0.0F);
                    break;
                case 'D':
                    err = env->ForceEarlyReturnDouble(thread, 0.0);
                    break;
                case 'L':
                case '[':
                    err = env->ForceEarlyReturnObject(thread, nullptr);
                    break;
                default:
                    break;
            }
            ok = (err == JVMTI_ERROR_NONE);
        }
    }
    if (mname != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(mname));
    if (msig != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(msig));
    return ok;
}

bool is_noc_caller_method(jvmtiEnv* env, JNIEnv* jni, jmethodID method) {
    if (env == nullptr || jni == nullptr || method == nullptr) return false;
    jclass mcls = nullptr;
    if (env->GetMethodDeclaringClass(method, &mcls) != JVMTI_ERROR_NONE || mcls == nullptr) {
        return false;
    }
    char* sig = nullptr;
    const bool is_noc = env->GetClassSignature(mcls, &sig, nullptr) == JVMTI_ERROR_NONE
            && sig != nullptr && std::strncmp(sig, "Lscorn/noc/", 11) == 0;
    if (sig != nullptr) env->Deallocate(reinterpret_cast<unsigned char*>(sig));
    jni->DeleteLocalRef(mcls);
    return is_noc;
}

void JNICALL on_watched_field_modification(jvmtiEnv* env, JNIEnv* jni, jthread thread,
        jmethodID method, jlocation, jclass, jobject object, jfieldID field,
        char signature_type, jvalue new_value) {
    if (!field_watch_enabled.load(std::memory_order_relaxed)
            || env == nullptr || jni == nullptr || field == nullptr
            || is_noc_self_jni() || read_field_watch_cb_tls()) {
        return;
    }
    ScopedFieldWatchCb cb_guard;
    if (!cb_guard.entered) return;

    if (is_noc_caller_method(env, jni, method)) {
        return;
    }

    struct LocalMatch {
        char sig_type{0};
        jint mode{0};
        jobject target_ref{nullptr};
        jobject expected_ref{nullptr};
        jlong expected_raw{0};
    };
    LocalMatch matches[kMaxFieldWatches]{};
    std::size_t match_count = 0;
    bool can_early = false;
    {
        std::lock_guard<std::mutex> lock(field_watch_mutex);
        can_early = field_watch_can_early_return;
        for (const auto& entry : field_watch_entries) {
            if (entry.fid != field || match_count >= kMaxFieldWatches) continue;
            LocalMatch m{};
            m.sig_type = entry.sig_type != 0 ? entry.sig_type : signature_type;
            m.mode = entry.mode;
            m.expected_raw = entry.expected_raw;
            m.target_ref = entry.target_obj != nullptr ? jni->NewLocalRef(entry.target_obj) : nullptr;
            m.expected_ref = entry.expected_obj != nullptr ? jni->NewLocalRef(entry.expected_obj) : nullptr;
            if ((entry.target_obj == nullptr || m.target_ref != nullptr)
                    && (entry.expected_obj == nullptr || m.expected_ref != nullptr)) {
                matches[match_count++] = m;
            } else {
                if (m.target_ref != nullptr) jni->DeleteLocalRef(m.target_ref);
                if (m.expected_ref != nullptr) jni->DeleteLocalRef(m.expected_ref);
            }
        }
    }

    bool violated = false;
    for (std::size_t i = 0; i < match_count; ++i) {
        const LocalMatch& m = matches[i];
        const bool same_target = (m.target_ref == nullptr)
                ? (object == nullptr)
                : (object != nullptr && jni->IsSameObject(object, m.target_ref) == JNI_TRUE);
        if (!same_target) continue;
        if (is_field_value_violated(jni, m.sig_type, m.mode, m.expected_ref, m.expected_raw, new_value)) {
            violated = true;
            break;
        }
    }
    for (std::size_t i = 0; i < match_count; ++i) {
        if (matches[i].target_ref != nullptr) jni->DeleteLocalRef(matches[i].target_ref);
        if (matches[i].expected_ref != nullptr) jni->DeleteLocalRef(matches[i].expected_ref);
    }

    if (violated) {
        field_watch_hits.fetch_add(1, std::memory_order_relaxed);
        bool rolled_back = false;
        if (can_early && method != nullptr && thread != nullptr) {
            rolled_back = try_force_early_return_method(env, thread, method);
        }
        if (rolled_back) {
            field_watch_rollbacks.fetch_add(1, std::memory_order_relaxed);
        } else {
            field_watch_snapback_needed.store(true, std::memory_order_release);
        }
    }
    if (jni->ExceptionCheck()) {
        jni->ExceptionClear();
    }
}

bool ensure_field_watch_env_locked() {
    static std::atomic<bool> fw_unavailable{false};
    if (field_watch_env != nullptr) return true;
    if (fw_unavailable.load(std::memory_order_acquire) || java_vm == nullptr) return false;
    jvmtiEnv* env = nullptr;
    if (java_vm->GetEnv(reinterpret_cast<void**>(&env), JVMTI_VERSION_1_2) != JNI_OK || env == nullptr) {
        return false;
    }
    jvmtiCapabilities avail{};
    env->GetPotentialCapabilities(&avail);
    jvmtiCapabilities caps{};
    caps.can_generate_field_modification_events = avail.can_generate_field_modification_events;
    caps.can_force_early_return = avail.can_force_early_return;
    if (!caps.can_generate_field_modification_events) {
        fw_unavailable.store(true, std::memory_order_release);
        env->DisposeEnvironment();
        return false;
    }
    if (env->AddCapabilities(&caps) != JVMTI_ERROR_NONE) {
        fw_unavailable.store(true, std::memory_order_release);
        env->DisposeEnvironment();
        return false;
    }
    jvmtiEventCallbacks cbs{};
    cbs.FieldModification = on_watched_field_modification;
    if (env->SetEventCallbacks(&cbs, sizeof(cbs)) != JVMTI_ERROR_NONE) {
        env->DisposeEnvironment();
        return false;
    }
    field_watch_env = env;
    field_watch_can_early_return = (caps.can_force_early_return != 0);
    hotspot::register_owned_env(env);
    return true;
}

bool same_global_ref(JNIEnv* jni, jobject a, jobject b) {
    if (a == nullptr && b == nullptr) return true;
    if (a == nullptr || b == nullptr) return false;
    return jni->IsSameObject(a, b) == JNI_TRUE;
}

jint count_field_refs_locked(JNIEnv* jni, jclass decl_cls, jfieldID fid) {
    jint count = 0;
    for (const auto& entry : field_watch_entries) {
        if (entry.fid == fid && same_global_ref(jni, entry.decl_cls, decl_cls)) {
            ++count;
        }
    }
    return count;
}

jclass resolve_declaring_class_local(JNIEnv* jni, jobject target_obj, jobject field_obj, jfieldID fid) {
    if (runtime != nullptr && target_obj != nullptr && fid != nullptr) {
        jclass obj_cls = jni->GetObjectClass(target_obj);
        if (obj_cls != nullptr) {
            jclass decl_cls = nullptr;
            const jvmtiError err = runtime->GetFieldDeclaringClass(obj_cls, fid, &decl_cls);
            jni->DeleteLocalRef(obj_cls);
            if (err == JVMTI_ERROR_NONE && decl_cls != nullptr) {
                return decl_cls;
            }
        }
    }
    jclass reflect_field_cls = jni->FindClass("java/lang/reflect/Field");
    jclass decl_cls = nullptr;
    if (reflect_field_cls != nullptr) {
        jmethodID mid = jni->GetMethodID(reflect_field_cls, "getDeclaringClass", "()Ljava/lang/Class;");
        if (mid != nullptr) {
            decl_cls = static_cast<jclass>(jni->CallObjectMethod(field_obj, mid));
        }
        jni->DeleteLocalRef(reflect_field_cls);
    }
    clear_jni_exception(jni);
    return decl_cls;
}

void set_field_watch_enabled(bool enabled) {
    field_watch_enabled.store(enabled, std::memory_order_release);
}

void disable_field_watch_on_vm_death() {
    field_watch_enabled.store(false, std::memory_order_release);
    field_watch_event_on.store(false, std::memory_order_release);
    if (field_watch_env != nullptr) {
        field_watch_env->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_FIELD_MODIFICATION, nullptr);
    }
}

}  // namespace

bool arm_field_watch(JNIEnv* jni, jobject target_obj, jobject field_obj, jobject expected_obj,
        jint mode, jlong expected_raw) {
    if (!field_watch_enabled.load(std::memory_order_acquire) || jni == nullptr || field_obj == nullptr) {
        return false;
    }
    jfieldID fid = jni->FromReflectedField(field_obj);
    clear_jni_exception(jni);
    if (fid == nullptr) return false;

    jclass local_decl = resolve_declaring_class_local(jni, target_obj, field_obj, fid);
    if (local_decl == nullptr) return false;

    char* fsig = nullptr;
    char sig_type = 0;
    if (runtime != nullptr && runtime->GetFieldName(local_decl, fid, nullptr, &fsig, nullptr) == JVMTI_ERROR_NONE
            && fsig != nullptr && fsig[0] != '\0') {
        sig_type = fsig[0];
    }
    if (fsig != nullptr && runtime != nullptr) {
        runtime->Deallocate(reinterpret_cast<unsigned char*>(fsig));
    }
    if (sig_type == 0) {
        jni->DeleteLocalRef(local_decl);
        return false;
    }

    std::lock_guard<std::mutex> lock(field_watch_mutex);
    if (!ensure_field_watch_env_locked()) {
        jni->DeleteLocalRef(local_decl);
        return false;
    }

    for (auto& existing : field_watch_entries) {
        if (existing.fid == fid && same_global_ref(jni, existing.decl_cls, local_decl)
                && same_global_ref(jni, existing.target_obj, target_obj)) {
            jobject new_exp = expected_obj != nullptr ? jni->NewGlobalRef(expected_obj) : nullptr;
            clear_jni_exception(jni);
            if (expected_obj != nullptr && new_exp == nullptr) {
                jni->DeleteLocalRef(local_decl);
                return false;
            }
            if (existing.expected_obj != nullptr) jni->DeleteGlobalRef(existing.expected_obj);
            existing.expected_obj = new_exp;
            existing.mode = mode;
            existing.expected_raw = expected_raw;
            existing.sig_type = sig_type;
            jni->DeleteLocalRef(local_decl);
            return true;
        }
    }

    if (field_watch_entries.size() >= kMaxFieldWatches) {
        jni->DeleteLocalRef(local_decl);
        return false;
    }

    const bool already_watched = count_field_refs_locked(jni, local_decl, fid) > 0;
    if (!already_watched) {
        const jvmtiError watch_err = field_watch_env->SetFieldModificationWatch(local_decl, fid);
        if (watch_err != JVMTI_ERROR_NONE && watch_err != JVMTI_ERROR_DUPLICATE) {
            jni->DeleteLocalRef(local_decl);
            return false;
        }
    }

    jclass cls_gref = static_cast<jclass>(jni->NewGlobalRef(local_decl));
    jobject target_gref = target_obj != nullptr ? jni->NewGlobalRef(target_obj) : nullptr;
    jobject exp_gref = expected_obj != nullptr ? jni->NewGlobalRef(expected_obj) : nullptr;
    clear_jni_exception(jni);
    if (cls_gref == nullptr || (target_obj != nullptr && target_gref == nullptr)
            || (expected_obj != nullptr && exp_gref == nullptr)) {
        if (!already_watched) {
            field_watch_env->ClearFieldModificationWatch(local_decl, fid);
        }
        jni->DeleteLocalRef(local_decl);
        if (cls_gref != nullptr) jni->DeleteGlobalRef(cls_gref);
        if (target_gref != nullptr) jni->DeleteGlobalRef(target_gref);
        if (exp_gref != nullptr) jni->DeleteGlobalRef(exp_gref);
        return false;
    }
    jni->DeleteLocalRef(local_decl);

    field_watch_entries.push_back({cls_gref, fid, sig_type, target_gref, exp_gref, mode, expected_raw});
    if (!field_watch_event_on.load(std::memory_order_acquire)) {
        if (field_watch_env->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_FIELD_MODIFICATION, nullptr)
                == JVMTI_ERROR_NONE) {
            field_watch_event_on.store(true, std::memory_order_release);
        }
    }
    return true;
}

jint disarm_field_watches_for_target(JNIEnv* jni, jobject target_obj) {
    if (jni == nullptr) return 0;
    std::lock_guard<std::mutex> lock(field_watch_mutex);
    jint removed = 0;
    for (std::size_t i = field_watch_entries.size(); i > 0; --i) {
        auto& entry = field_watch_entries[i - 1];
        if (!same_global_ref(jni, entry.target_obj, target_obj)) continue;
        jclass decl_cls = entry.decl_cls;
        jfieldID fid = entry.fid;
        jobject old_target = entry.target_obj;
        jobject old_exp = entry.expected_obj;
        field_watch_entries.erase(field_watch_entries.begin() + static_cast<std::ptrdiff_t>(i - 1));
        if (count_field_refs_locked(jni, decl_cls, fid) == 0 && field_watch_env != nullptr) {
            field_watch_env->ClearFieldModificationWatch(decl_cls, fid);
        }
        if (decl_cls != nullptr) jni->DeleteGlobalRef(decl_cls);
        if (old_target != nullptr) jni->DeleteGlobalRef(old_target);
        if (old_exp != nullptr) jni->DeleteGlobalRef(old_exp);
        ++removed;
    }
    if (field_watch_entries.empty()) {
        field_watch_snapback_needed.store(false, std::memory_order_release);
        if (field_watch_env != nullptr && field_watch_event_on.exchange(false, std::memory_order_acq_rel)) {
            field_watch_env->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_FIELD_MODIFICATION, nullptr);
        }
    }
    clear_jni_exception(jni);
    return removed;
}

void clear_all_field_watches(JNIEnv* jni) {
    std::lock_guard<std::mutex> lock(field_watch_mutex);
    if (jni != nullptr) {
        for (std::size_t i = field_watch_entries.size(); i > 0; --i) {
            auto entry = field_watch_entries[i - 1];
            field_watch_entries.pop_back();
            if (count_field_refs_locked(jni, entry.decl_cls, entry.fid) == 0 && field_watch_env != nullptr) {
                field_watch_env->ClearFieldModificationWatch(entry.decl_cls, entry.fid);
            }
            if (entry.decl_cls != nullptr) jni->DeleteGlobalRef(entry.decl_cls);
            if (entry.target_obj != nullptr) jni->DeleteGlobalRef(entry.target_obj);
            if (entry.expected_obj != nullptr) jni->DeleteGlobalRef(entry.expected_obj);
        }
        clear_jni_exception(jni);
    } else {
        field_watch_entries.clear();
    }
    field_watch_snapback_needed.store(false, std::memory_order_release);
    if (field_watch_env != nullptr && field_watch_event_on.exchange(false, std::memory_order_acq_rel)) {
        field_watch_env->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_FIELD_MODIFICATION, nullptr);
    }
}

jint audit_field_watches(JNIEnv* jni) {
    if (jni == nullptr || !field_watch_enabled.load(std::memory_order_acquire)) return 0;
    if (!field_watch_snapback_needed.exchange(false, std::memory_order_acq_rel)) {
        return 0;
    }
    struct SnapItem {
        jclass cls_ref{nullptr};
        jobject target_ref{nullptr};
        jobject exp_ref{nullptr};
        jfieldID fid{nullptr};
        char sig_type{0};
        jint mode{0};
        jlong expected_raw{0};
    };
    SnapItem items[kMaxFieldWatches]{};
    std::size_t count = 0;
    {
        std::lock_guard<std::mutex> lock(field_watch_mutex);
        for (const auto& entry : field_watch_entries) {
            if (count >= kMaxFieldWatches || entry.target_obj == nullptr) continue;
            SnapItem item{};
            item.cls_ref = static_cast<jclass>(jni->NewLocalRef(entry.decl_cls));
            item.target_ref = jni->NewLocalRef(entry.target_obj);
            item.exp_ref = entry.expected_obj != nullptr ? jni->NewLocalRef(entry.expected_obj) : nullptr;
            item.fid = entry.fid;
            item.sig_type = entry.sig_type;
            item.mode = entry.mode;
            item.expected_raw = entry.expected_raw;
            if (item.cls_ref != nullptr && item.target_ref != nullptr
                    && (entry.expected_obj == nullptr || item.exp_ref != nullptr)) {
                items[count++] = item;
            } else {
                if (item.cls_ref != nullptr) jni->DeleteLocalRef(item.cls_ref);
                if (item.target_ref != nullptr) jni->DeleteLocalRef(item.target_ref);
                if (item.exp_ref != nullptr) jni->DeleteLocalRef(item.exp_ref);
            }
        }
    }
    clear_jni_exception(jni);

    ScopedNocSelfJni self_jni;
    jint restored = 0;
    for (std::size_t i = 0; i < count; ++i) {
        const SnapItem& it = items[i];
        jvalue cur{};
        bool check = true;
        if (it.sig_type == 'L' || it.sig_type == '[') {
            cur.l = jni->GetObjectField(it.target_ref, it.fid);
            if (!jni->ExceptionCheck()
                    && is_field_value_violated(jni, it.sig_type, it.mode, it.exp_ref, it.expected_raw, cur)) {
                if (it.exp_ref != nullptr || it.mode == 0) {
                    jni->SetObjectField(it.target_ref, it.fid, it.exp_ref);
                    ++restored;
                }
            }
            if (cur.l != nullptr) jni->DeleteLocalRef(cur.l);
        } else if (it.sig_type == 'F') {
            cur.f = jni->GetFloatField(it.target_ref, it.fid);
            if (!jni->ExceptionCheck()
                    && is_field_value_violated(jni, it.sig_type, it.mode, it.exp_ref, it.expected_raw, cur)) {
                const float exp_f = raw_bits_to_float(it.expected_raw);
                jni->SetFloatField(it.target_ref, it.fid, (it.mode == 2 && !(exp_f > 0.0F)) ? 20.0F : exp_f);
                ++restored;
            }
        } else if (it.sig_type == 'I') {
            cur.i = jni->GetIntField(it.target_ref, it.fid);
            if (!jni->ExceptionCheck()
                    && is_field_value_violated(jni, it.sig_type, it.mode, it.exp_ref, it.expected_raw, cur)) {
                jni->SetIntField(it.target_ref, it.fid, static_cast<jint>(it.expected_raw));
                ++restored;
            }
        } else if (it.sig_type == 'Z') {
            cur.z = jni->GetBooleanField(it.target_ref, it.fid);
            if (!jni->ExceptionCheck()
                    && is_field_value_violated(jni, it.sig_type, it.mode, it.exp_ref, it.expected_raw, cur)) {
                jni->SetBooleanField(it.target_ref, it.fid, (it.expected_raw != 0) ? JNI_TRUE : JNI_FALSE);
                ++restored;
            }
        } else if (it.sig_type == 'J') {
            cur.j = jni->GetLongField(it.target_ref, it.fid);
            if (!jni->ExceptionCheck()
                    && is_field_value_violated(jni, it.sig_type, it.mode, it.exp_ref, it.expected_raw, cur)) {
                jni->SetLongField(it.target_ref, it.fid, it.expected_raw);
                ++restored;
            }
        } else {
            check = false;
        }
        (void) check;
        clear_jni_exception(jni);
        if (it.cls_ref != nullptr) jni->DeleteLocalRef(it.cls_ref);
        if (it.target_ref != nullptr) jni->DeleteLocalRef(it.target_ref);
        if (it.exp_ref != nullptr) jni->DeleteLocalRef(it.exp_ref);
    }
    if (restored > 0) {
        field_watch_rollbacks.fetch_add(static_cast<std::uint32_t>(restored), std::memory_order_relaxed);
    }
    return restored;
}

jlong field_watch_stats() {
    std::size_t active = 0;
    {
        std::lock_guard<std::mutex> lock(field_watch_mutex);
        active = field_watch_entries.size();
    }
    const std::uint64_t enabled_bit = field_watch_enabled.load(std::memory_order_acquire) ? (1ULL << 63) : 0ULL;
    const std::uint64_t active_bits = (static_cast<std::uint64_t>(active) & 0x7FFFULL) << 48;
    const std::uint64_t rb_bits = (static_cast<std::uint64_t>(field_watch_rollbacks.load(std::memory_order_relaxed))
            & 0xFFFFFFULL) << 24;
    const std::uint64_t hit_bits = static_cast<std::uint64_t>(field_watch_hits.load(std::memory_order_relaxed))
            & 0xFFFFFFULL;
    return static_cast<jlong>(enabled_bit | active_bits | rb_bits | hit_bits);
}

}  // namespace noc::detail

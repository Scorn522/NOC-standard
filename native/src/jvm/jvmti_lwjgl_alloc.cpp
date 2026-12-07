#include "jvmti_guard_internal.hpp"
#include "noc/jvmti_guard.hpp"
#include "noc/bridge_state.hpp"
#include "noc/class_scanner.hpp"
#include "noc/gl_overlay.hpp"
#include "noc/hotspot_structs.hpp"

#include <atomic>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>
#include <windows.h>

namespace noc::detail {

namespace internal {
std::atomic<std::uint64_t> class_tag_epoch{1};
}  // namespace internal

namespace {

using noc::detail::internal::cflh_mute_epoch;
using noc::detail::internal::class_tag_epoch;
using noc::detail::internal::is_cflh_muted_class;
std::atomic<bool> alloc_watch_enabled{true};
std::atomic<bool> alloc_watch_armed{false};
std::atomic<std::uint64_t> alloc_respawns_caught{0};
std::mutex alloc_watch_mutex;
std::vector<jclass> tagged_executed_classes;
std::vector<jclass> tagged_zero_health_clone_classes;
struct CaughtRespawn {
    jobject gref;
    ULONGLONG captured_ms;
};
std::vector<CaughtRespawn> caught_respawns;
std::vector<CaughtRespawn> caught_zero_health_clones;
constexpr std::size_t kMaxTaggedExecutedClasses = 128;
constexpr std::size_t kMaxTaggedZeroHealthClasses = 32;
constexpr std::size_t kMaxCaughtRespawns = 128;
constexpr std::size_t kMaxCaughtZeroHealthClones = 64;
constexpr ULONGLONG kCaughtRespawnTtlMs = 2000ULL;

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
    if (tag_env->GetTag(object_klass, &cls_tag) != JVMTI_ERROR_NONE) {
        return;
    }
    const bool is_retired_cls = (cls_tag == executed_entity_class_tag);
    const bool is_zero_clone_cls = (cls_tag == zero_health_clone_class_tag);
    if (!is_retired_cls && !is_zero_clone_cls) {
        return;
    }
    tag_env->SetTag(object, is_retired_cls ? retired_tag : zero_health_tag);
    alloc_respawns_caught.fetch_add(1, std::memory_order_relaxed);
    if (jni == nullptr || jni->ExceptionCheck()) {
        return;
    }
    std::unique_lock<std::mutex> lock(alloc_watch_mutex, std::try_to_lock);
    if (!lock.owns_lock()) {
        return;
    }
    auto& queue = is_retired_cls ? caught_respawns : caught_zero_health_clones;
    const std::size_t cap = is_retired_cls ? kMaxCaughtRespawns : kMaxCaughtZeroHealthClones;
    if (queue.size() >= cap) {
        return;
    }
    jobject gref = jni->NewGlobalRef(object);
    if (gref != nullptr) {
        queue.push_back({gref, GetTickCount64()});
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
}  // namespace

namespace internal {

void JNICALL on_object_alloc(jvmtiEnv* env, JNIEnv* jni, jthread thread, jobject object,
        jclass object_klass, jlong size) {
    noc::detail::on_object_alloc(env, jni, thread, object, object_klass, size);
}

bool try_wrap_lwjgl_draw_bind(jvmtiEnv* env, const char* class_sig, jmethodID method,
        void* address, void** new_address_ptr) {
    return noc::detail::try_wrap_lwjgl_draw_bind(env, class_sig, method, address, new_address_ptr);
}

bool is_wrapped_lwjgl_draw_method(const char* mn) {
    if (mn == nullptr) return false;
    return (std::strcmp(mn, "glDrawArrays") == 0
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
                    && real_lwjgl_nglDrawElementsInstancedBaseVertex.load(std::memory_order_acquire) != nullptr);
}

void set_alloc_watch_enabled(bool enabled) {
    alloc_watch_enabled.store(enabled, std::memory_order_release);
}

void disarm_alloc_watch() {
    alloc_watch_armed.store(false, std::memory_order_release);
}

void sync_alloc_watch_events_on_runtime() {
    if (runtime == nullptr) return;
    if (alloc_watch_enabled.load(std::memory_order_acquire)
            && alloc_watch_armed.load(std::memory_order_acquire)) {
        runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_VM_OBJECT_ALLOC, nullptr);
        runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_SAMPLED_OBJECT_ALLOC, nullptr);
    }
}

}  // namespace internal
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
    for (jclass zcls : tagged_zero_health_clone_classes) {
        if (zcls != nullptr && tag_env != nullptr) {
            jlong cur = 0;
            if (tag_env->GetTag(zcls, &cur) == JVMTI_ERROR_NONE && cur == zero_health_clone_class_tag) {
                tag_env->SetTag(zcls, 0);
            }
        }
        if (jni != nullptr && zcls != nullptr) {
            jni->DeleteGlobalRef(zcls);
        }
    }
    tagged_zero_health_clone_classes.clear();
    for (const auto& entry : caught_zero_health_clones) {
        if (jni != nullptr && entry.gref != nullptr) {
            jni->DeleteGlobalRef(entry.gref);
        }
    }
    caught_zero_health_clones.clear();
    hotspot::clear_method_traps(jni);
    hotspot::clear_klass_traps(jni);
    if (cleared > 0) {
        class_tag_epoch.fetch_add(1, std::memory_order_release);
    }
    return cleared;
}

bool tag_zero_health_clone_class(JNIEnv* jni, jclass cls) {
    if (jni == nullptr || cls == nullptr || tag_env == nullptr || runtime == nullptr) {
        return false;
    }
    JvmtiBuffer<char> sig;
    if (runtime->GetClassSignature(cls, &sig.bytes, nullptr) != JVMTI_ERROR_NONE
            || is_protected_alloc_sig(sig.bytes)) {
        return false;
    }
    bool should_arm = false;
    {
        std::lock_guard<std::mutex> lock(alloc_watch_mutex);
        jlong cur = 0;
        if (tag_env->GetTag(cls, &cur) == JVMTI_ERROR_NONE) {
            if (cur == executed_entity_class_tag) {
                return true;
            }
            if (cur == zero_health_clone_class_tag) {
                should_arm = alloc_watch_enabled.load(std::memory_order_acquire)
                        && !alloc_watch_armed.load(std::memory_order_acquire);
            } else {
                if (tagged_zero_health_clone_classes.size() >= kMaxTaggedZeroHealthClasses) {
                    jclass oldest = tagged_zero_health_clone_classes.front();
                    tagged_zero_health_clone_classes.erase(tagged_zero_health_clone_classes.begin());
                    if (oldest != nullptr) {
                        jlong otag = 0;
                        if (tag_env->GetTag(oldest, &otag) == JVMTI_ERROR_NONE
                                && otag == zero_health_clone_class_tag) {
                            tag_env->SetTag(oldest, 0);
                        }
                        jni->DeleteGlobalRef(oldest);
                    }
                }
                if (tag_env->SetTag(cls, zero_health_clone_class_tag) != JVMTI_ERROR_NONE) {
                    return false;
                }
                jclass gref = static_cast<jclass>(jni->NewGlobalRef(cls));
                clear_jni_exception(jni);
                if (gref != nullptr) {
                    tagged_zero_health_clone_classes.push_back(gref);
                }
                should_arm = alloc_watch_enabled.load(std::memory_order_acquire)
                        && !alloc_watch_armed.load(std::memory_order_acquire);
            }
        }
    }
    if (should_arm && !alloc_watch_armed.exchange(true, std::memory_order_acq_rel)) {
        runtime->SetHeapSamplingInterval(4096);
        runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_VM_OBJECT_ALLOC, nullptr);
        runtime->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_SAMPLED_OBJECT_ALLOC, nullptr);
    }
    return true;
}

bool untag_zero_health_clone_class(JNIEnv* jni, jclass cls) {
    if (jni == nullptr || cls == nullptr) return false;
    bool found = false;
    bool disable_watch = false;
    {
        std::lock_guard<std::mutex> lock(alloc_watch_mutex);
        for (std::size_t i = tagged_zero_health_clone_classes.size(); i > 0; --i) {
            jclass cur_cls = tagged_zero_health_clone_classes[i - 1];
            if (cur_cls != nullptr && jni->IsSameObject(cur_cls, cls) == JNI_TRUE) {
                if (tag_env != nullptr) {
                    jlong cur = 0;
                    if (tag_env->GetTag(cur_cls, &cur) == JVMTI_ERROR_NONE
                            && cur == zero_health_clone_class_tag) {
                        tag_env->SetTag(cur_cls, 0);
                    }
                }
                jni->DeleteGlobalRef(cur_cls);
                tagged_zero_health_clone_classes.erase(
                        tagged_zero_health_clone_classes.begin() + static_cast<std::ptrdiff_t>(i - 1));
                found = true;
            }
        }
        disable_watch = tagged_executed_classes.empty() && tagged_zero_health_clone_classes.empty();
    }
    clear_jni_exception(jni);
    if (disable_watch && runtime != nullptr && alloc_watch_armed.exchange(false, std::memory_order_acq_rel)) {
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_VM_OBJECT_ALLOC, nullptr);
        runtime->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_SAMPLED_OBJECT_ALLOC, nullptr);
    }
    return found;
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

jobjectArray drain_alloc_queue(JNIEnv* jni, jobject target_level, std::vector<CaughtRespawn>& queue_ref,
        std::size_t max_cap) {
    if (jni == nullptr || jni->ExceptionCheck()) return nullptr;
    std::vector<CaughtRespawn> pending;
    {
        std::lock_guard<std::mutex> lock(alloc_watch_mutex);
        if (queue_ref.empty()) return nullptr;
        pending.swap(queue_ref);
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
            if (queue_ref.size() < max_cap) {
                queue_ref.push_back(item);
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

jobjectArray drain_caught_respawns(JNIEnv* jni, jobject target_level) {
    return drain_alloc_queue(jni, target_level, caught_respawns, kMaxCaughtRespawns);
}

jobjectArray drain_caught_zero_health_clones(JNIEnv* jni, jobject target_level) {
    return drain_alloc_queue(jni, target_level, caught_zero_health_clones, kMaxCaughtZeroHealthClones);
}

}  // namespace noc::detail

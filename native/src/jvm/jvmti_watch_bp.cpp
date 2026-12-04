#include "jvmti_guard_internal.hpp"
#include "noc/jvmti_guard.hpp"
#include "noc/bridge_state.hpp"
#include "noc/hotspot_structs.hpp"

#include <array>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <vector>
#include <windows.h>

namespace noc::detail {
namespace {

using noc::detail::internal::is_noc_self_jni;

enum class BpAction : std::uint8_t { VoidReturn = 0, FalseReturn = 1, TrueReturn = 2, ZeroFloatReturn = 3 };

struct BpRule {
    jmethodID method;
    BpAction action;
};

std::mutex bp_mutex;
jvmtiEnv* bp_env = nullptr;
std::vector<BpRule> bp_rules;
constexpr std::size_t kMaxBreakpoints = 64;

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

namespace internal {

jvmtiEnv* get_bp_env() {
    std::lock_guard<std::mutex> lock(bp_mutex);
    return bp_env;
}

void shutdown_bp_env() {
    std::lock_guard<std::mutex> lock(bp_mutex);
    if (bp_env != nullptr) {
        bp_env->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_BREAKPOINT, nullptr);
        bp_rules.clear();
    }
}

void set_field_watch_enabled(bool enabled) {
    noc::detail::set_field_watch_enabled(enabled);
}

void disable_field_watch_on_vm_death() {
    noc::detail::disable_field_watch_on_vm_death();
}

}  // namespace internal
}  // namespace noc::detail

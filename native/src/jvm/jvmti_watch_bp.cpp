#include "jvmti_guard_internal.hpp"
#include "noc/jvmti_guard.hpp"
#include "noc/bridge_state.hpp"
#include "noc/hotspot_structs.hpp"

#include <array>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>
#include <windows.h>

namespace noc::detail {
namespace {

using noc::detail::internal::is_noc_self_jni;

enum class BpAction : std::uint8_t { VoidReturn = 0, FalseReturn = 1, TrueReturn = 2, ZeroFloatReturn = 3 };

struct BpRule {
    jmethodID method;
    BpAction action;
    jint arg_slot;
    bool match_zero_health;
};

std::mutex bp_op_mutex;
std::mutex bp_mutex;
std::atomic<jvmtiEnv*> bp_env{nullptr};
std::vector<BpRule> bp_rules;
constexpr std::size_t kMaxBreakpoints = 128;

bool is_protected_watch_sig(const char* sig) {
    if (sig == nullptr || sig[0] != 'L') return true;
    static constexpr const char* kProtected[] = {
        "Ljava/", "Ljavax/", "Ljakarta/", "Ljdk/", "Lsun/", "Lcom/sun/",
        "Lnet/minecraft/", "Lnet/minecraftforge/", "Lcom/mojang/", "Lscorn/noc/",
        "Lit/unimi/", "Lcom/google/", "Lorg/apache/", "Lorg/spongepowered/",
        "Lorg/lwjgl/", "Lorg/objectweb/", "Lorg/slf4j/", "Lio/netty/", "Lcpw/mods/"
    };
    for (const char* p : kProtected) {
        if (std::strncmp(sig, p, std::strlen(p)) == 0) return true;
    }
    return false;
}

void JNICALL on_target_breakpoint(jvmtiEnv* env, JNIEnv* jni, jthread thread, jmethodID method, jlocation) {
    if (env == nullptr || jni == nullptr || thread == nullptr || method == nullptr || tag_env == nullptr) return;
    BpAction action = BpAction::VoidReturn;
    jint arg_slot = 0;
    bool match_zero_health = false;
    bool found = false;
    {
        std::unique_lock<std::mutex> lock(bp_mutex, std::try_to_lock);
        if (!lock.owns_lock()) return;
        for (const auto& rule : bp_rules) {
            if (rule.method == method) {
                action = rule.action;
                arg_slot = rule.arg_slot;
                match_zero_health = rule.match_zero_health;
                found = true;
                break;
            }
        }
    }
    if (!found) return;
    jobject self = nullptr;
    const jvmtiError local_err = env->GetLocalObject(thread, 0, arg_slot, &self);
    if (local_err != JVMTI_ERROR_NONE || self == nullptr) {
        static std::atomic<bool> logged_local_err{false};
        if (!logged_local_err.exchange(true)) {
            std::fprintf(stderr, "Nocturne bp GetLocalObject err=%d self=%p\n", local_err, self);
        }
        return;
    }
    jlong tag = 0;
    const jvmtiError tag_err = tag_env->GetTag(self, &tag);
    jni->DeleteLocalRef(self);
    const bool matched = tag_err == JVMTI_ERROR_NONE
            && (tag == retired_tag || (match_zero_health && tag == zero_health_tag));
    if (!matched) return;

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

bool ensure_bp_env_op_locked() {
    static std::atomic<bool> bp_unavailable{false};
    if (bp_env.load(std::memory_order_acquire) != nullptr) return true;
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
    hotspot::register_owned_env(env);
    bp_env.store(env, std::memory_order_release);
    return true;
}

}  // namespace

jint arm_target_breakpoints(JNIEnv* jni, jclass target_cls) {
    if (jni == nullptr || target_cls == nullptr || runtime == nullptr) return 0;
    std::lock_guard<std::mutex> op_lock(bp_op_mutex);
    if (!ensure_bp_env_op_locked()) return 0;
    jvmtiEnv* b_env = bp_env.load(std::memory_order_acquire);
    if (b_env == nullptr) return 0;
    {
        std::lock_guard<std::mutex> lock(bp_mutex);
        if (bp_rules.size() >= kMaxBreakpoints) return 0;
    }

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
    for (jint i = 0; i < count; ++i) {
        {
            std::lock_guard<std::mutex> lock(bp_mutex);
            if (bp_rules.size() >= kMaxBreakpoints) break;
        }
        jmethodID mid = methods[i];
        jclass decl = nullptr;
        if (runtime->GetMethodDeclaringClass(mid, &decl) != JVMTI_ERROR_NONE || decl == nullptr) continue;
        const bool declared_here = jni->IsSameObject(decl, target_cls) == JNI_TRUE;
        jni->DeleteLocalRef(decl);
        if (!declared_here) continue;
        bool already = false;
        {
            std::lock_guard<std::mutex> lock(bp_mutex);
            for (const auto& existing : bp_rules) {
                if (existing.method == mid) { already = true; break; }
            }
        }
        if (already) continue;

        JvmtiBuffer<char> name;
        JvmtiBuffer<char> desc;
        if (runtime->GetMethodName(mid, &name.bytes, &desc.bytes, nullptr) != JVMTI_ERROR_NONE) continue;
        for (const auto& t : kTargets) {
            if (std::strcmp(desc.bytes, t.desc) == 0
                    && (std::strcmp(name.bytes, t.official) == 0 || std::strcmp(name.bytes, t.srg) == 0)) {
                if (b_env->SetBreakpoint(mid, 0) == JVMTI_ERROR_NONE) {
                    std::lock_guard<std::mutex> lock(bp_mutex);
                    if (bp_rules.size() < kMaxBreakpoints) {
                        bp_rules.push_back({mid, t.action, 0, false});
                        ++added;
                    }
                }
                break;
            }
        }
    }
    runtime->Deallocate(reinterpret_cast<unsigned char*>(methods));
    return added;
}

jint arm_zero_health_breakpoints(JNIEnv* jni, jobject target_entity, jobjectArray hierarchy_classes,
        jobjectArray helper_specs) {
    if (jni == nullptr || runtime == nullptr || tag_env == nullptr) return 0;
    if (target_entity != nullptr) {
        jlong cur_tag = 0;
        if (tag_env->GetTag(target_entity, &cur_tag) == JVMTI_ERROR_NONE && cur_tag == 0) {
            tag_env->SetTag(target_entity, zero_health_tag);
        }
    }

    std::lock_guard<std::mutex> op_lock(bp_op_mutex);
    if (!ensure_bp_env_op_locked()) return 0;
    jvmtiEnv* b_env = bp_env.load(std::memory_order_acquire);
    if (b_env == nullptr) return 0;

    auto arm_or_upgrade = [&](jmethodID mid, BpAction action, jint arg_slot) -> bool {
        if (mid == nullptr) return false;
        {
            std::lock_guard<std::mutex> lock(bp_mutex);
            for (auto& existing : bp_rules) {
                if (existing.method == mid) {
                    existing.match_zero_health = true;
                    return true;
                }
            }
            if (bp_rules.size() >= kMaxBreakpoints) return false;
        }
        if (b_env->SetBreakpoint(mid, 0) == JVMTI_ERROR_NONE) {
            std::lock_guard<std::mutex> lock(bp_mutex);
            if (bp_rules.size() < kMaxBreakpoints) {
                bp_rules.push_back({mid, action, arg_slot, true});
                return true;
            }
        }
        return false;
    };

    struct ZeroSig { const char* official; const char* srg; const char* desc; BpAction action; };
    static constexpr ZeroSig kZeroSigs[] = {
        {"getHealth", "m_21223_", "()F", BpAction::ZeroFloatReturn},
        {"isAlive", "m_6084_", "()Z", BpAction::FalseReturn},
        {"isDeadOrDying", "m_21224_", "()Z", BpAction::TrueReturn},
    };

    jint armed = 0;
    if (hierarchy_classes != nullptr) {
        const jsize hlen = jni->GetArrayLength(hierarchy_classes);
        for (jsize ci = 0; ci < hlen; ++ci) {
            jobject elem = jni->GetObjectArrayElement(hierarchy_classes, ci);
            clear_jni_exception(jni);
            if (elem == nullptr) continue;
            jclass hcls = static_cast<jclass>(elem);
            JvmtiBuffer<char> csig;
            if (runtime->GetClassSignature(hcls, &csig.bytes, nullptr) != JVMTI_ERROR_NONE
                    || is_protected_watch_sig(csig.bytes)) {
                jni->DeleteLocalRef(hcls);
                continue;
            }
            jmethodID* methods = nullptr;
            jint count = 0;
            if (runtime->GetClassMethods(hcls, &count, &methods) == JVMTI_ERROR_NONE && methods != nullptr) {
                for (jint i = 0; i < count; ++i) {
                    jmethodID mid = methods[i];
                    jclass decl = nullptr;
                    if (runtime->GetMethodDeclaringClass(mid, &decl) != JVMTI_ERROR_NONE || decl == nullptr) continue;
                    const bool declared_here = jni->IsSameObject(decl, hcls) == JNI_TRUE;
                    jni->DeleteLocalRef(decl);
                    if (!declared_here) continue;
                    JvmtiBuffer<char> name;
                    JvmtiBuffer<char> desc;
                    if (runtime->GetMethodName(mid, &name.bytes, &desc.bytes, nullptr) != JVMTI_ERROR_NONE) continue;
                    for (const auto& t : kZeroSigs) {
                        if (std::strcmp(desc.bytes, t.desc) == 0
                                && (std::strcmp(name.bytes, t.official) == 0
                                        || std::strcmp(name.bytes, t.srg) == 0)) {
                            if (arm_or_upgrade(mid, t.action, 0)) {
                                ++armed;
                            }
                            break;
                        }
                    }
                }
                runtime->Deallocate(reinterpret_cast<unsigned char*>(methods));
            }
            jni->DeleteLocalRef(hcls);
        }
    }

    if (helper_specs != nullptr) {
        const jsize slen = jni->GetArrayLength(helper_specs);
        if (slen > 0) {
            jclass* loaded = nullptr;
            jint loaded_count = 0;
            if (runtime->GetLoadedClasses(&loaded_count, &loaded) == JVMTI_ERROR_NONE && loaded != nullptr) {
                struct ParsedHelper {
                    std::string owner_sig;
                    std::string method_name;
                    std::string method_desc;
                    BpAction action{BpAction::ZeroFloatReturn};
                    jint arg_slot{0};
                };
                std::vector<ParsedHelper> parsed;
                parsed.reserve(static_cast<std::size_t>(slen));
                for (jsize si = 0; si < slen; ++si) {
                    jobject raw = jni->GetObjectArrayElement(helper_specs, si);
                    clear_jni_exception(jni);
                    if (raw == nullptr) continue;
                    const char* utf = jni->GetStringUTFChars(static_cast<jstring>(raw), nullptr);
                    std::string spec = utf != nullptr ? utf : "";
                    if (utf != nullptr) jni->ReleaseStringUTFChars(static_cast<jstring>(raw), utf);
                    jni->DeleteLocalRef(raw);
                    if (spec.empty()) continue;

                    const std::size_t p1 = spec.find('|');
                    const std::size_t p2 = p1 == std::string::npos ? std::string::npos : spec.find('|', p1 + 1);
                    const std::size_t p3 = p2 == std::string::npos ? std::string::npos : spec.find('|', p2 + 1);
                    const std::size_t p4 = p3 == std::string::npos ? std::string::npos : spec.find('|', p3 + 1);
                    if (p4 == std::string::npos) continue;
                    std::string owner = spec.substr(0, p1);
                    std::string mname = spec.substr(p1 + 1, p2 - p1 - 1);
                    std::string mdesc = spec.substr(p2 + 1, p3 - p2 - 1);
                    std::string kind = spec.substr(p3 + 1, p4 - p3 - 1);
                    int slot = std::atoi(spec.substr(p4 + 1).c_str());
                    if (owner.empty() || mname.empty() || mdesc.empty() || slot < 0) continue;
                    std::string sig = "L" + owner + ";";
                    if (is_protected_watch_sig(sig.c_str())) continue;

                    BpAction act = BpAction::ZeroFloatReturn;
                    if (kind == "ZERO_F") act = BpAction::ZeroFloatReturn;
                    else if (kind == "FALSE_Z") act = BpAction::FalseReturn;
                    else if (kind == "TRUE_Z") act = BpAction::TrueReturn;
                    else continue;
                    parsed.push_back({std::move(sig), std::move(mname), std::move(mdesc), act, static_cast<jint>(slot)});
                }

                for (jint li = 0; li < loaded_count; ++li) {
                    jclass lcls = loaded[li];
                    if (lcls == nullptr) continue;
                    if (!parsed.empty()) {
                        JvmtiBuffer<char> csig;
                        if (runtime->GetClassSignature(lcls, &csig.bytes, nullptr) == JVMTI_ERROR_NONE
                                && csig.bytes != nullptr) {
                            bool need_cls = false;
                            for (const auto& ph : parsed) {
                                if (ph.owner_sig == csig.bytes) {
                                    need_cls = true;
                                    break;
                                }
                            }
                            if (need_cls) {
                                jmethodID* methods = nullptr;
                                jint mcount = 0;
                                if (runtime->GetClassMethods(lcls, &mcount, &methods) == JVMTI_ERROR_NONE
                                        && methods != nullptr) {
                                    for (jint mi = 0; mi < mcount; ++mi) {
                                        jmethodID mid = methods[mi];
                                        JvmtiBuffer<char> mn;
                                        JvmtiBuffer<char> md;
                                        if (runtime->GetMethodName(mid, &mn.bytes, &md.bytes, nullptr)
                                                != JVMTI_ERROR_NONE) {
                                            continue;
                                        }
                                        for (const auto& ph : parsed) {
                                            if (ph.owner_sig == csig.bytes
                                                    && ph.method_name == mn.bytes
                                                    && ph.method_desc == md.bytes) {
                                                if (arm_or_upgrade(mid, ph.action, ph.arg_slot)) {
                                                    ++armed;
                                                }
                                            }
                                        }
                                    }
                                    runtime->Deallocate(reinterpret_cast<unsigned char*>(methods));
                                }
                            }
                        }
                    }
                    jni->DeleteLocalRef(lcls);
                }
                runtime->Deallocate(reinterpret_cast<unsigned char*>(loaded));
            }
        }
    }
    return armed;
}

jint disarm_zero_health_target_tag(JNIEnv* jni, jobject target_entity) {
    if (jni == nullptr || target_entity == nullptr || tag_env == nullptr) return 0;
    jlong cur = 0;
    if (tag_env->GetTag(target_entity, &cur) == JVMTI_ERROR_NONE && cur == zero_health_tag) {
        return tag_env->SetTag(target_entity, 0) == JVMTI_ERROR_NONE ? 1 : 0;
    }
    return 0;
}

namespace {

constexpr std::size_t kMaxDefensiveFieldWatches = 16;
constexpr std::size_t kMaxOffensiveFieldWatches = 32;
constexpr std::size_t kMaxFieldWatches = kMaxDefensiveFieldWatches + kMaxOffensiveFieldWatches;

struct FieldWatchEntry {
    jclass decl_cls{nullptr};
    jfieldID fid{nullptr};
    char sig_type{0};
    jobject target_obj{nullptr};
    jobject expected_obj{nullptr};
    jint mode{0};
    jlong expected_raw{0};
    bool offensive{false};
};

std::mutex field_watch_op_mutex;
std::mutex field_watch_mutex;
std::atomic<jvmtiEnv*> field_watch_env{nullptr};
std::atomic<bool> field_watch_can_early_return{false};
std::atomic<bool> field_watch_enabled{true};
std::atomic<bool> field_watch_event_on{false};
std::atomic<bool> field_watch_snapback_needed{false};
std::atomic<std::size_t> field_watch_active_count{0};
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

double raw_bits_to_double(jlong raw) {
    const std::uint64_t bits = static_cast<std::uint64_t>(raw);
    double out = 0.0;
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
        if (mode == 3) {
            return std::isnan(val.f) || val.f > 0.0F;
        }
        const float exp_f = raw_bits_to_float(expected_raw);
        if (mode == 2) {
            return std::isnan(val.f) || val.f <= 0.0F;
        }
        return std::isnan(val.f) || val.f != exp_f;
    }
    if (sig_type == 'D') {
        if (mode == 3) {
            return std::isnan(val.d) || val.d > 0.0;
        }
        const double exp_d = raw_bits_to_double(expected_raw);
        if (mode == 2) {
            return std::isnan(val.d) || val.d <= 0.0;
        }
        return std::isnan(val.d) || val.d != exp_d;
    }
    if (sig_type == 'I') {
        if (mode == 3) {
            return val.i > 0;
        }
        return val.i != static_cast<jint>(expected_raw);
    }
    if (sig_type == 'Z') {
        const jboolean exp_b = (expected_raw != 0) ? JNI_TRUE : JNI_FALSE;
        return val.z != exp_b;
    }
    if (sig_type == 'J') {
        if (mode == 3) {
            return val.j > 0;
        }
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
        std::unique_lock<std::mutex> lock(field_watch_mutex, std::try_to_lock);
        if (!lock.owns_lock()) {
            field_watch_snapback_needed.store(true, std::memory_order_release);
            return;
        }
        can_early = field_watch_can_early_return.load(std::memory_order_acquire);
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

bool ensure_field_watch_env_op_locked() {
    static std::atomic<bool> fw_unavailable{false};
    if (field_watch_env.load(std::memory_order_acquire) != nullptr) return true;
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
    hotspot::register_owned_env(env);
    field_watch_can_early_return.store((caps.can_force_early_return != 0), std::memory_order_release);
    field_watch_env.store(env, std::memory_order_release);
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
    jvmtiEnv* fw_env = field_watch_env.load(std::memory_order_acquire);
    if (fw_env != nullptr) {
        fw_env->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_FIELD_MODIFICATION, nullptr);
    }
}

struct RemovedWatch {
    jclass decl_cls{nullptr};
    jfieldID fid{nullptr};
    jobject target_obj{nullptr};
    jobject expected_obj{nullptr};
    bool need_clear{false};
};

}  // namespace

bool arm_field_watch_internal(JNIEnv* jni, jobject target_obj, jobject field_obj, jobject expected_obj,
        jint mode, jlong expected_raw, bool offensive) {
    if (!field_watch_enabled.load(std::memory_order_acquire) || jni == nullptr || field_obj == nullptr) {
        return false;
    }
    jfieldID fid = jni->FromReflectedField(field_obj);
    clear_jni_exception(jni);
    if (fid == nullptr) return false;

    jclass local_decl = resolve_declaring_class_local(jni, target_obj, field_obj, fid);
    if (local_decl == nullptr) return false;

    if (offensive && runtime != nullptr) {
        JvmtiBuffer<char> decl_sig;
        if (runtime->GetClassSignature(local_decl, &decl_sig.bytes, nullptr) != JVMTI_ERROR_NONE
                || is_protected_watch_sig(decl_sig.bytes)) {
            jni->DeleteLocalRef(local_decl);
            return false;
        }
    }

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

    std::lock_guard<std::mutex> op_lock(field_watch_op_mutex);
    if (!ensure_field_watch_env_op_locked()) {
        jni->DeleteLocalRef(local_decl);
        return false;
    }
    jvmtiEnv* fw_env = field_watch_env.load(std::memory_order_acquire);
    if (fw_env == nullptr) {
        jni->DeleteLocalRef(local_decl);
        return false;
    }

    std::size_t existing_idx = static_cast<std::size_t>(-1);
    {
        std::lock_guard<std::mutex> lock(field_watch_mutex);
        for (std::size_t i = 0; i < field_watch_entries.size(); ++i) {
            const auto& existing = field_watch_entries[i];
            if (existing.fid == fid && same_global_ref(jni, existing.decl_cls, local_decl)
                    && same_global_ref(jni, existing.target_obj, target_obj)) {
                existing_idx = i;
                break;
            }
        }
    }
    if (existing_idx != static_cast<std::size_t>(-1)) {
        jobject new_exp = expected_obj != nullptr ? jni->NewGlobalRef(expected_obj) : nullptr;
        clear_jni_exception(jni);
        if (expected_obj != nullptr && new_exp == nullptr) {
            jni->DeleteLocalRef(local_decl);
            return false;
        }
        jobject old_exp = nullptr;
        {
            std::lock_guard<std::mutex> lock(field_watch_mutex);
            auto& existing = field_watch_entries[existing_idx];
            old_exp = existing.expected_obj;
            existing.expected_obj = new_exp;
            existing.mode = mode;
            existing.expected_raw = expected_raw;
            existing.sig_type = sig_type;
            existing.offensive = existing.offensive || offensive;
        }
        if (old_exp != nullptr) jni->DeleteGlobalRef(old_exp);
        jni->DeleteLocalRef(local_decl);
        return true;
    }

    bool has_evicted = false;
    RemovedWatch evicted{};
    bool already_watched = false;
    {
        std::lock_guard<std::mutex> lock(field_watch_mutex);
        std::size_t off_count = 0;
        std::size_t def_count = 0;
        for (const auto& e : field_watch_entries) {
            if (e.offensive) ++off_count;
            else ++def_count;
        }
        if (!offensive && def_count >= kMaxDefensiveFieldWatches) {
            jni->DeleteLocalRef(local_decl);
            return false;
        }
        if (offensive && off_count >= kMaxOffensiveFieldWatches) {
            for (std::size_t i = 0; i < field_watch_entries.size(); ++i) {
                if (!field_watch_entries[i].offensive) continue;
                auto& target = field_watch_entries[i];
                evicted.decl_cls = target.decl_cls;
                evicted.fid = target.fid;
                evicted.target_obj = target.target_obj;
                evicted.expected_obj = target.expected_obj;
                field_watch_entries.erase(field_watch_entries.begin() + static_cast<std::ptrdiff_t>(i));
                evicted.need_clear = (count_field_refs_locked(jni, evicted.decl_cls, evicted.fid) == 0);
                has_evicted = true;
                field_watch_active_count.store(field_watch_entries.size(), std::memory_order_release);
                break;
            }
        }
        already_watched = count_field_refs_locked(jni, local_decl, fid) > 0;
    }

    if (has_evicted) {
        if (evicted.need_clear) {
            fw_env->ClearFieldModificationWatch(evicted.decl_cls, evicted.fid);
        }
        if (evicted.decl_cls != nullptr) jni->DeleteGlobalRef(evicted.decl_cls);
        if (evicted.target_obj != nullptr) jni->DeleteGlobalRef(evicted.target_obj);
        if (evicted.expected_obj != nullptr) jni->DeleteGlobalRef(evicted.expected_obj);
    }

    if (!already_watched) {
        const jvmtiError watch_err = fw_env->SetFieldModificationWatch(local_decl, fid);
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
            fw_env->ClearFieldModificationWatch(local_decl, fid);
        }
        jni->DeleteLocalRef(local_decl);
        if (cls_gref != nullptr) jni->DeleteGlobalRef(cls_gref);
        if (target_gref != nullptr) jni->DeleteGlobalRef(target_gref);
        if (exp_gref != nullptr) jni->DeleteGlobalRef(exp_gref);
        return false;
    }
    jni->DeleteLocalRef(local_decl);

    {
        std::lock_guard<std::mutex> lock(field_watch_mutex);
        field_watch_entries.push_back({cls_gref, fid, sig_type, target_gref, exp_gref, mode, expected_raw, offensive});
        field_watch_active_count.store(field_watch_entries.size(), std::memory_order_release);
    }
    if (!field_watch_event_on.load(std::memory_order_acquire)) {
        if (fw_env->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_FIELD_MODIFICATION, nullptr)
                == JVMTI_ERROR_NONE) {
            field_watch_event_on.store(true, std::memory_order_release);
        }
    }
    return true;
}

bool arm_field_watch(JNIEnv* jni, jobject target_obj, jobject field_obj, jobject expected_obj,
        jint mode, jlong expected_raw) {
    return arm_field_watch_internal(jni, target_obj, field_obj, expected_obj, mode, expected_raw, false);
}

bool arm_offensive_field_watch(JNIEnv* jni, jobject target_obj, jobject field_obj, jobject expected_obj,
        jint mode, jlong expected_raw) {
    return arm_field_watch_internal(jni, target_obj, field_obj, expected_obj, mode, expected_raw, true);
}

jint disarm_field_watches_for_target(JNIEnv* jni, jobject target_obj) {
    if (jni == nullptr) return 0;
    std::lock_guard<std::mutex> op_lock(field_watch_op_mutex);
    std::vector<RemovedWatch> removed_list;
    bool became_empty = false;
    {
        std::lock_guard<std::mutex> lock(field_watch_mutex);
        for (std::size_t i = field_watch_entries.size(); i > 0; --i) {
            auto& entry = field_watch_entries[i - 1];
            if (!same_global_ref(jni, entry.target_obj, target_obj)) continue;
            RemovedWatch rw{};
            rw.decl_cls = entry.decl_cls;
            rw.fid = entry.fid;
            rw.target_obj = entry.target_obj;
            rw.expected_obj = entry.expected_obj;
            field_watch_entries.erase(field_watch_entries.begin() + static_cast<std::ptrdiff_t>(i - 1));
            rw.need_clear = (count_field_refs_locked(jni, rw.decl_cls, rw.fid) == 0);
            removed_list.push_back(rw);
        }
        field_watch_active_count.store(field_watch_entries.size(), std::memory_order_release);
        became_empty = field_watch_entries.empty();
    }

    jvmtiEnv* fw_env = field_watch_env.load(std::memory_order_acquire);
    for (const auto& rw : removed_list) {
        if (rw.need_clear && fw_env != nullptr) {
            fw_env->ClearFieldModificationWatch(rw.decl_cls, rw.fid);
        }
        if (rw.decl_cls != nullptr) jni->DeleteGlobalRef(rw.decl_cls);
        if (rw.target_obj != nullptr) jni->DeleteGlobalRef(rw.target_obj);
        if (rw.expected_obj != nullptr) jni->DeleteGlobalRef(rw.expected_obj);
    }
    if (became_empty) {
        field_watch_snapback_needed.store(false, std::memory_order_release);
        if (fw_env != nullptr && field_watch_event_on.exchange(false, std::memory_order_acq_rel)) {
            fw_env->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_FIELD_MODIFICATION, nullptr);
        }
    }
    clear_jni_exception(jni);
    return static_cast<jint>(removed_list.size());
}

void clear_all_field_watches(JNIEnv* jni) {
    std::lock_guard<std::mutex> op_lock(field_watch_op_mutex);
    std::vector<RemovedWatch> removed_list;
    {
        std::lock_guard<std::mutex> lock(field_watch_mutex);
        if (jni != nullptr) {
            removed_list.reserve(field_watch_entries.size());
            for (std::size_t i = field_watch_entries.size(); i > 0; --i) {
                auto entry = field_watch_entries[i - 1];
                field_watch_entries.pop_back();
                RemovedWatch rw{};
                rw.decl_cls = entry.decl_cls;
                rw.fid = entry.fid;
                rw.target_obj = entry.target_obj;
                rw.expected_obj = entry.expected_obj;
                rw.need_clear = (count_field_refs_locked(jni, rw.decl_cls, rw.fid) == 0);
                removed_list.push_back(rw);
            }
        } else {
            field_watch_entries.clear();
        }
        field_watch_active_count.store(0, std::memory_order_release);
    }

    jvmtiEnv* fw_env = field_watch_env.load(std::memory_order_acquire);
    if (jni != nullptr) {
        for (const auto& rw : removed_list) {
            if (rw.need_clear && fw_env != nullptr) {
                fw_env->ClearFieldModificationWatch(rw.decl_cls, rw.fid);
            }
            if (rw.decl_cls != nullptr) jni->DeleteGlobalRef(rw.decl_cls);
            if (rw.target_obj != nullptr) jni->DeleteGlobalRef(rw.target_obj);
            if (rw.expected_obj != nullptr) jni->DeleteGlobalRef(rw.expected_obj);
        }
        clear_jni_exception(jni);
    }
    field_watch_snapback_needed.store(false, std::memory_order_release);
    if (fw_env != nullptr && field_watch_event_on.exchange(false, std::memory_order_acq_rel)) {
        fw_env->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_FIELD_MODIFICATION, nullptr);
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
        std::unique_lock<std::mutex> lock(field_watch_mutex, std::try_to_lock);
        if (!lock.owns_lock()) {
            field_watch_snapback_needed.store(true, std::memory_order_release);
            return 0;
        }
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
                const float exp_f = (it.mode == 3) ? 0.0F : raw_bits_to_float(it.expected_raw);
                jni->SetFloatField(it.target_ref, it.fid, (it.mode == 2 && !(exp_f > 0.0F)) ? 20.0F : exp_f);
                ++restored;
            }
        } else if (it.sig_type == 'D') {
            cur.d = jni->GetDoubleField(it.target_ref, it.fid);
            if (!jni->ExceptionCheck()
                    && is_field_value_violated(jni, it.sig_type, it.mode, it.exp_ref, it.expected_raw, cur)) {
                const double exp_d = (it.mode == 3) ? 0.0 : raw_bits_to_double(it.expected_raw);
                jni->SetDoubleField(it.target_ref, it.fid, (it.mode == 2 && !(exp_d > 0.0)) ? 20.0 : exp_d);
                ++restored;
            }
        } else if (it.sig_type == 'I') {
            cur.i = jni->GetIntField(it.target_ref, it.fid);
            if (!jni->ExceptionCheck()
                    && is_field_value_violated(jni, it.sig_type, it.mode, it.exp_ref, it.expected_raw, cur)) {
                jni->SetIntField(it.target_ref, it.fid, (it.mode == 3) ? 0 : static_cast<jint>(it.expected_raw));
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
                jni->SetLongField(it.target_ref, it.fid, (it.mode == 3) ? 0L : it.expected_raw);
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
    const std::size_t active = field_watch_active_count.load(std::memory_order_acquire);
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
    return bp_env.load(std::memory_order_acquire);
}

void shutdown_bp_env() {
    std::lock_guard<std::mutex> op_lock(bp_op_mutex);
    jvmtiEnv* b_env = bp_env.load(std::memory_order_acquire);
    if (b_env != nullptr) {
        b_env->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_BREAKPOINT, nullptr);
    }
    std::lock_guard<std::mutex> lock(bp_mutex);
    bp_rules.clear();
}

void set_field_watch_enabled(bool enabled) {
    noc::detail::set_field_watch_enabled(enabled);
}

void disable_field_watch_on_vm_death() {
    noc::detail::disable_field_watch_on_vm_death();
}

}  // namespace internal
}  // namespace noc::detail

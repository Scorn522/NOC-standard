#include "hotspot_stealth_internal.hpp"
#include "noc/bridge_state.hpp"
#include "noc/direct_syscall.hpp"
#include "noc/dual_section.hpp"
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

namespace internal {

std::mutex stealth_mutex;
std::atomic<std::uint32_t> cp_cache_patch_count{0};
std::atomic<std::uint32_t> jit_stub_bind_count{0};
std::atomic<std::uint32_t> jplis_scrub_count{0};
std::atomic<std::uint32_t> frozen_thread_count{0};
std::atomic<std::uint32_t> ghost_threads_detected{0};
std::atomic<std::uint32_t> ghost_threads_reaped{0};
std::atomic<std::uint32_t> monitor_deadlocks_broken{0};

}  // namespace internal

namespace {

using noc::stealth::internal::clear_exc;
using noc::stealth::internal::cp_cache_patch_count;
using noc::stealth::internal::frozen_thread_count;
using noc::stealth::internal::ghost_threads_detected;
using noc::stealth::internal::ghost_threads_reaped;
using noc::stealth::internal::monitor_deadlocks_broken;
using noc::stealth::internal::jit_stub_bind_count;
using noc::stealth::internal::jplis_scrub_count;
using noc::stealth::internal::stealth_mutex;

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

std::mutex telemetry_mutex;
platform::DualSection telemetry_section{};
SharedTelemetryBlock* shared_telemetry_fallback = nullptr;
std::uint32_t* watch_test_cell = nullptr;

void init_telemetry_section_locked() {
    if (telemetry_section.active || shared_telemetry_fallback != nullptr) {
        return;
    }
    if (platform::allocate_dual_section(4096, platform::DualPublicAccess::ReadOnly, &telemetry_section)) {
        void* rw = platform::dual_section_rw(telemetry_section);
        std::memset(rw, 0, 4096);
        auto* blk = reinterpret_cast<SharedTelemetryBlock*>(rw);
        blk->magic = 0x4E4F4354454C4D31ULL;
        blk->version = 1U;
        return;
    }
    void* p = VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (p != nullptr) {
        std::memset(p, 0, 4096);
        shared_telemetry_fallback = reinterpret_cast<SharedTelemetryBlock*>(p);
        shared_telemetry_fallback->magic = 0x4E4F4354454C4D31ULL;
        shared_telemetry_fallback->version = 1U;
    }
}

SharedTelemetryBlock* ensure_telemetry_block_rw() {
    std::lock_guard<std::mutex> lock(stealth_mutex);
    init_telemetry_section_locked();
    if (telemetry_section.active) {
        return reinterpret_cast<SharedTelemetryBlock*>(platform::dual_section_rw(telemetry_section));
    }
    return shared_telemetry_fallback;
}

SharedTelemetryBlock* ensure_telemetry_block_ro() {
    std::lock_guard<std::mutex> lock(stealth_mutex);
    init_telemetry_section_locked();
    if (telemetry_section.active) {
        return reinterpret_cast<SharedTelemetryBlock*>(platform::dual_section_public(telemetry_section));
    }
    return shared_telemetry_fallback;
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

}  // namespace


void sync_shared_telemetry_snapshot() {
    std::lock_guard<std::mutex> lock(telemetry_mutex);
    SharedTelemetryBlock* blk = ensure_telemetry_block_rw();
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
    blk->reserved0 = ((ghost_threads_detected.load(std::memory_order_relaxed) & 0xFFFFU) << 16)
            | (ghost_threads_reaped.load(std::memory_order_relaxed) & 0xFFFFU);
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

void audit_ghost_eetop_threads_periodic(JNIEnv* jni, jvmtiEnv* runtime, jvmtiEnv* tag_env, bool intervene) {
    static std::atomic<ULONGLONG> last_audit_ms{0};
    const ULONGLONG now = GetTickCount64();
    ULONGLONG prev = last_audit_ms.load(std::memory_order_acquire);
    if (now - prev < 500ULL || !last_audit_ms.compare_exchange_strong(prev, now, std::memory_order_acq_rel)) {
        return;
    }
    internal::reconcile_hidden_eetop_threads(jni, runtime, tag_env, intervene, false);
}

void snapshot_stealth_counters(std::uint32_t* cp_patches_out, std::uint32_t* ghosts_detected_out,
        std::uint32_t* ghosts_reaped_out, std::uint32_t* monitor_unlocks_out) {
    if (cp_patches_out != nullptr) {
        *cp_patches_out = cp_cache_patch_count.load(std::memory_order_relaxed);
    }
    if (ghosts_detected_out != nullptr) {
        *ghosts_detected_out = ghost_threads_detected.load(std::memory_order_relaxed);
    }
    if (ghosts_reaped_out != nullptr) {
        *ghosts_reaped_out = ghost_threads_reaped.load(std::memory_order_relaxed);
    }
    if (monitor_unlocks_out != nullptr) {
        *monitor_unlocks_out = monitor_deadlocks_broken.load(std::memory_order_relaxed);
    }
}

jobject handle_inspect(JNIEnv* jni, jvmtiEnv* runtime, jvmtiEnv* tag_env, jint op,
        jobject a, jobject b, jobject, jlong d, jlong) {
    (void)tag_env;
    switch (op) {
        case kInspectImplLookup:
            return internal::extract_impl_lookup(jni);
        case kInspectInternalUnsafe:
            return internal::extract_internal_unsafe(jni);
        case kInspectLoadedClasses:
            return internal::list_loaded_classes(jni, runtime, a, d);
        case kInspectMethodBytecode:
            return internal::read_method_bytecode_live(jni, runtime, a);
        case kInspectMethodStructs:
            return internal::inspect_method_structs(jni, a);
        case kInspectJavaThread:
            return internal::inspect_java_thread(jni, a);
        case kInspectSharedTelemetry: {
            sync_shared_telemetry_snapshot();
            SharedTelemetryBlock* blk_ro = ensure_telemetry_block_ro();
            if (blk_ro == nullptr || jni == nullptr) return nullptr;
            return jni->NewDirectByteBuffer(blk_ro, sizeof(SharedTelemetryBlock));
        }
        case kInspectKlassInfo:
            return internal::inspect_klass_info(jni, runtime, a);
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
            return d == 1
                    ? detail::drain_caught_zero_health_clones(jni, a)
                    : detail::drain_caught_respawns(jni, a);
        case kInspectPageGuardAttribution: {
            if (jni == nullptr) return nullptr;
            std::uintptr_t last_rip = 0;
            std::uint32_t hits = 0;
            if (!platform::read_page_guard_watch_event(static_cast<std::int32_t>(d), &last_rip, &hits)) {
                return nullptr;
            }
            std::string cls_name;
            std::string m_name;
            std::uintptr_t m_ptr = 0;
            if (last_rip != 0) {
                hotspot::resolve_method_at_pc(jni, runtime, last_rip, &cls_name, &m_name, &m_ptr);
            }
            char buf[512]{};
            if (!cls_name.empty()) {
                std::snprintf(buf, sizeof(buf), "hits=%u;rip=0x%llx;method=%s#%s;mptr=0x%llx",
                        hits, static_cast<unsigned long long>(last_rip),
                        cls_name.c_str(), m_name.c_str(), static_cast<unsigned long long>(m_ptr));
            } else {
                std::snprintf(buf, sizeof(buf), "hits=%u;rip=0x%llx;method=unknown",
                        hits, static_cast<unsigned long long>(last_rip));
            }
            jstring out = jni->NewStringUTF(buf);
            clear_exc_local(jni);
            return out;
        }
        default:
            return nullptr;
    }
}


jlong handle_operate(JNIEnv* jni, jvmtiEnv* runtime, jvmtiEnv* tag_env, jvmtiEnv* late_guard,
        jint op, jobject a, jobject b, jobject c, jlong d, jlong e) {
    switch (op) {
        case kOpRedefineClassBytes:
            return internal::redefine_class_bytes(jni, runtime, late_guard, static_cast<jclass>(a), static_cast<jbyteArray>(b));
        case kOpPatchCpCacheCallsite:
            return internal::patch_cpcache_callsite(jni, runtime, static_cast<jclass>(a), b, c, d != 0,
                    static_cast<jint>(e));
        case kOpPatchCpCacheField:
            return internal::patch_cpcache_field(jni, runtime, static_cast<jclass>(a), b, c, d != 0,
                    static_cast<jint>(e));
        case kOpBindJitLeafStub:
            return internal::bind_jit_leaf_stub(jni, a, static_cast<jint>(d), e);
        case kOpProbeDirectSyscall: {
            if (!direct_syscall::ready() && !direct_syscall::init()) return -1;
            if (d == 1) {
                std::uintptr_t slab_base = 0;
                std::size_t slab_size = 0;
                MEMORY_BASIC_INFORMATION mbi_slab{};
                bool slab_rx = direct_syscall::stub_slab_range(&slab_base, &slab_size)
                        && slab_base != 0
                        && VirtualQuery(reinterpret_cast<LPCVOID>(slab_base), &mbi_slab, sizeof(mbi_slab))
                                == sizeof(mbi_slab)
                        && mbi_slab.Protect == PAGE_EXECUTE_READ;
                SharedTelemetryBlock* blk_ro = ensure_telemetry_block_ro();
                MEMORY_BASIC_INFORMATION mbi_tel{};
                bool tel_ro = blk_ro != nullptr
                        && VirtualQuery(reinterpret_cast<LPCVOID>(blk_ro), &mbi_tel, sizeof(mbi_tel))
                                == sizeof(mbi_tel)
                        && mbi_tel.Protect == PAGE_READONLY;
                jlong flags = 0;
                if (direct_syscall::is_dual_mapped()) flags |= 1LL;
                if (slab_rx) flags |= 2LL;
                if (telemetry_section.active) flags |= 4LL;
                if (tel_ro) flags |= 8LL;
                flags |= static_cast<jlong>(platform::active_dual_section_count()) << 16;
                return flags;
            }
            const auto ssn = direct_syscall::ssn_of(direct_syscall::SyscallId::NtQuerySystemInformation);
            const LONG st = direct_syscall::probe_query_basic_info();
            return (static_cast<jlong>(ssn) << 32) | (static_cast<jlong>(st) & 0xffffffffLL);
        }
        case kOpInterveneJavaThread:
            return internal::intervene_java_thread(jni, runtime, a, d);
        case kOpAuditScrubJplis:
            return internal::audit_and_scrub_jplis(jni, tag_env, d != 0);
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
            SharedTelemetryBlock* blk = ensure_telemetry_block_rw();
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
            if (d == 5 && jni != nullptr && a != nullptr && b != nullptr) {
                return hotspot::replace_method_with_isolated_donor(jni, runtime, a, b) ? 1 : 0;
            }
            if (d == 4 && jni != nullptr && a != nullptr) {
                jmethodID mid = jni->FromReflectedMethod(a);
                clear_exc(jni);
                return (mid != nullptr && hotspot::direct_neutralize_single_method(jni, runtime, mid, nullptr, true))
                        ? 1 : 0;
            }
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
            return internal::arm_or_refresh_holder_field_watch(jni, a, b, c, d, e);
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
            return internal::purge_oop_references(jni, tag_env, a);
        case kOpLockMetaspaceMethod: {
            if (jni == nullptr || a == nullptr) return -1;
            jmethodID mid = jni->FromReflectedMethod(a);
            clear_exc(jni);
            return (mid != nullptr && hotspot::lock_method_metaspace(mid, d != 0)) ? 1 : 0;
        }
        case kOpFreezeRogueThreads: {
            if (d == 1 || d == 2) {
                return internal::reconcile_hidden_eetop_threads(jni, runtime, tag_env, d == 2, true);
            }
            jlong frozen = 0;
            jobjectArray thrs = detail::drain_rogue_thread_candidates(jni);
            if (thrs != nullptr) {
                const jsize cnt = jni->GetArrayLength(thrs);
                for (jsize i = 0; i < cnt; ++i) {
                    jobject thr = jni->GetObjectArrayElement(thrs, i);
                    if (thr != nullptr) {
                        if (internal::intervene_java_thread(jni, runtime, thr, 1) > 0) {
                            ++frozen;
                        }
                        jni->DeleteLocalRef(thr);
                    }
                    clear_exc(jni);
                }
                jni->DeleteLocalRef(thrs);
            }
            const jlong rec = internal::reconcile_hidden_eetop_threads(jni, runtime, tag_env, true, true);
            frozen += (rec & 0xffffffffLL);
            return frozen;
        }
        case kOpLockAnchorDr3: {
            if (jni == nullptr || a == nullptr || d < 8 || d > 4096) return 0;
            std::uintptr_t addr = 0;
            std::uint64_t word = 0;
            if (internal::resolve_watch_word_and_addr(jni, a, nullptr, d, false, nullptr, e, &addr, &word) != 0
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
        case kOpSyncHolderMirror:
            return internal::handle_sync_holder_mirror(jni, tag_env, a, b, c, d, e);
        case kOpRescueHolderMirror:
            return internal::handle_rescue_holder_mirror(jni, a);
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
            if (d == 6) {
                return static_cast<jlong>(platform::sweep_rogue_process_windows(
                        reinterpret_cast<void*>(static_cast<std::uintptr_t>(e))));
            }
            if (d == 7) {
                return static_cast<jlong>(platform::audit_render_prologues_now());
            }
            if (d == 8) {
                return platform::release_native_cursor_lock() ? 1 : 0;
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
            if (d == 5) {
                return detail::tag_zero_health_clone_class(jni, static_cast<jclass>(a)) ? 1 : 0;
            }
            if (d == 6) {
                return detail::untag_zero_health_clone_class(jni, static_cast<jclass>(a)) ? 1 : 0;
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
            if (d == 8 || d == 9) {
                const jint mode = (d == 9) ? 3 : 0;
                return detail::arm_offensive_field_watch(jni, a, b, c, mode, e) ? 1 : 0;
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
        case kOpPurgeHiddenAndLifecycleState: {
            return internal::purge_hidden_and_lifecycle_state(jni, runtime, a, b, c, d);
        }
        case kOpPlantHoneypotField: {
            return internal::plant_honeypot_field(jni, a, b, c, d);
        }
        case kOpZeroExternalHealthMaps: {
            return internal::zero_external_health_maps(jni, runtime, a, b, c, d);
        }
        case kOpDetachZeroHealthHost: {
            return internal::detach_zero_health_host(jni, runtime, tag_env, a, b, d != 0);
        }
        case kOpArmZeroHealthBreakpoints: {
            if (d == 1) {
                return static_cast<jlong>(detail::disarm_zero_health_target_tag(jni, a));
            }
            return static_cast<jlong>(detail::arm_zero_health_breakpoints(
                    jni, a, static_cast<jobjectArray>(b), static_cast<jobjectArray>(c)));
        }
        case kOpAuditObjectMonitor:
            return internal::audit_object_monitor_lockout(jni, runtime, a, d);
        case kOpPageGuardWatch: {
            if (a == nullptr && e == -1) {
                return platform::disarm_page_guard_watch(static_cast<std::int32_t>(d)) ? 1 : 0;
            }
            jlong packed = 4 | 0x100;  // default width=4, snapback=true
            if (a != nullptr && jni != nullptr) {
                jclass num_cls = jni->FindClass("java/lang/Number");
                if (num_cls != nullptr && jni->IsInstanceOf(a, num_cls)) {
                    jmethodID lv = jni->GetMethodID(num_cls, "longValue", "()J");
                    if (lv != nullptr) packed = jni->CallLongMethod(a, lv);
                }
                if (num_cls != nullptr) jni->DeleteLocalRef(num_cls);
                clear_exc(jni);
            }
            const auto width = static_cast<std::uint8_t>(packed & 0xff);
            const bool snap = (packed & 0x100) != 0;
            return static_cast<jlong>(platform::arm_page_guard_watch(
                    static_cast<std::uintptr_t>(d), static_cast<std::uint64_t>(e), width, snap));
        }
        default:
            return -1;
    }
}

}  // namespace noc::stealth

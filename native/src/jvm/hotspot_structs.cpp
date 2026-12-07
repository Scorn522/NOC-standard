#include "hotspot_structs_internal.hpp"
#include "noc/direct_syscall.hpp"
#include "noc/jvm_recovery.hpp"
#include "noc/win_guard.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <mutex>
#include <utility>
#include <vector>
#include <windows.h>

namespace noc::hotspot {

namespace internal {

std::mutex state_mutex;
HotSpotMetrics metrics;
std::atomic<std::uint64_t> atomic_vtable_heals{0};
std::atomic<std::uint64_t> atomic_cpcache_heals{0};

}  // namespace internal

using noc::hotspot::internal::atomic_cpcache_heals;
using noc::hotspot::internal::atomic_vtable_heals;
using noc::hotspot::internal::metrics;
using noc::hotspot::internal::read_safe;
using noc::hotspot::internal::state_mutex;

namespace {

struct PrologueBaseline {
    std::uintptr_t address{0};
    std::array<unsigned char, 16> bytes{};
};

jvmtiEnv* tracked_primary_env = nullptr;
std::uintptr_t env_head_slot = 0;
const void* const* baseline_jvmti_table = nullptr;
const void* const* baseline_jni_table = nullptr;
const void* const* baseline_vm_table = nullptr;
std::vector<std::uintptr_t> baseline_jvmti_slots;
std::vector<std::uintptr_t> baseline_jni_slots;
std::vector<std::uintptr_t> baseline_vm_slots;
std::vector<PrologueBaseline> baseline_prologues;
struct JvmDataPtrBaseline {
    std::uintptr_t slot{0};
    std::uintptr_t expected{0};
};
struct JvmDataSpan {
    std::uintptr_t start{0};
    std::uintptr_t end{0};
};
std::vector<JvmDataPtrBaseline> baseline_jvm_data_ptrs;
std::vector<JvmDataSpan> baseline_jvm_data_spans;
std::atomic<bool> heal_inline_hooks{true};
std::atomic<bool> owned_env_healing_active{true};
std::atomic<jvmtiEnv*> extra_owned_env{nullptr};
std::atomic<jvmtiEnv*> tracked_weaver_env{nullptr};
std::atomic<jvmtiEnv*> tracked_tag_env{nullptr};
std::atomic<jvmtiEnv*> tracked_late_env{nullptr};

bool is_tracked_owned_env(jvmtiEnv* candidate) {
    return candidate != nullptr && (candidate == tracked_primary_env
            || candidate == extra_owned_env.load(std::memory_order_acquire)
            || candidate == tracked_weaver_env.load(std::memory_order_acquire)
            || candidate == tracked_tag_env.load(std::memory_order_acquire)
            || candidate == tracked_late_env.load(std::memory_order_acquire));
}

struct OwnedEnvExpectation {
    jvmtiEnv* env{nullptr};
    bool expect_cflh{false};
    bool expect_retx{false};
    bool expect_redef{false};
};
std::vector<OwnedEnvExpectation> owned_env_expectations;

bool is_readable_range(std::uintptr_t address, std::size_t size);
bool is_writable_range(std::uintptr_t address, std::size_t size);


namespace {

struct CachedMemSpan {
    std::atomic<std::uint64_t> seq{0};
    std::atomic<std::uintptr_t> base{0};
    std::atomic<std::uintptr_t> end{0};
    std::atomic<std::uint64_t> gc_epoch{0};
    std::atomic<std::uint64_t> tick_bucket{0};
};

std::array<CachedMemSpan, 128> span_cache{};

std::size_t span_hash_index(std::uintptr_t address) {
    // Index by 256KB block so unrelated metadata queries do not evict live heap/handle spans.
    const std::uintptr_t blk = address >> 18;
    return static_cast<std::size_t>((blk ^ (blk >> 7)) & 127ULL);
}

bool check_committed_range_cached(std::uintptr_t address, std::size_t size, bool require_write) {
    if (address < 0x10000 || size == 0 || address + size < address) return false;
    const std::uintptr_t req_end = address + size;
    const std::uint64_t epoch = platform::get_gc_epoch();
    const bool gc_busy = platform::is_gc_in_progress();
    const std::uint64_t tick_bucket = GetTickCount64() >> 11; // ~2048ms TTL, still invalidated immediately on gc_epoch
    auto& slot = span_cache[span_hash_index(address)];
    if (!gc_busy) {
        const std::uint64_t s0 = slot.seq.load(std::memory_order_acquire);
        if ((s0 & 1ULL) == 0) {
            const std::uintptr_t b = slot.base.load(std::memory_order_relaxed);
            const std::uintptr_t e = slot.end.load(std::memory_order_relaxed);
            const std::uint64_t ge = slot.gc_epoch.load(std::memory_order_relaxed);
            const std::uint64_t tb = slot.tick_bucket.load(std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_acquire);
            if (slot.seq.load(std::memory_order_relaxed) == s0
                    && b != 0 && ge == epoch && tb == tick_bucket && address >= b && req_end <= e) {
                return true;
            }
        }
    }

    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == 0) {
        return false;
    }
    if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) return false;
    const DWORD protect = mbi.Protect & 0xff;
    const bool writable = protect == PAGE_READWRITE || protect == PAGE_WRITECOPY
            || protect == PAGE_EXECUTE_READWRITE || protect == PAGE_EXECUTE_WRITECOPY;
    const bool readable = writable || protect == PAGE_READONLY || protect == PAGE_EXECUTE_READ;
    if (!(require_write ? writable : readable)) return false;
    const auto region_base = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
    const auto region_end = region_base + mbi.RegionSize;
    if (req_end > region_end) return false;

    // Only cache private committed read-write spans (e.g. G1 heap / JNIHandleBlock); never cache code/readonly pages.
    if (!gc_busy && writable && mbi.Type == MEM_PRIVATE && mbi.RegionSize >= 0x1000) {
        std::uint64_t s0 = slot.seq.load(std::memory_order_acquire);
        if ((s0 & 1ULL) == 0 && slot.seq.compare_exchange_strong(s0, s0 + 1ULL, std::memory_order_acq_rel)) {
            slot.base.store(region_base, std::memory_order_relaxed);
            slot.end.store(region_end, std::memory_order_relaxed);
            slot.gc_epoch.store(epoch, std::memory_order_relaxed);
            slot.tick_bucket.store(tick_bucket, std::memory_order_relaxed);
            slot.seq.store(s0 + 2ULL, std::memory_order_release);
        }
    }
    return true;
}

}  // namespace

bool is_readable_range(std::uintptr_t address, std::size_t size) {
    return check_committed_range_cached(address, size, false);
}


bool read_cstr_safe(std::uintptr_t pointer_address, std::array<char, 128>* out) {
    std::uintptr_t str_addr = 0;
    if (!read_safe(pointer_address, &str_addr) || str_addr < 0x10000) return false;
    for (std::size_t i = 0; i < out->size(); ++i) {
        char ch = 0;
        if (!read_safe(str_addr + i, &ch)) return false;
        (*out)[i] = ch;
        if (ch == '\0') return true;
    }
    (*out)[out->size() - 1] = '\0';
    return true;
}

std::uint64_t read_u64_export(HMODULE module, const char* name) {
    auto sym = reinterpret_cast<std::uintptr_t>(GetProcAddress(module, name));
    std::uint64_t value = 0;
    return read_safe(sym, &value) ? value : 0;
}

std::uint64_t fnv1a_slots(const std::vector<std::uintptr_t>& slots) {
    std::uint64_t hash = 0xcbf29ce484222325ULL;
    for (std::uintptr_t ptr : slots) {
        for (int b = 0; b < 8; ++b) {
            hash ^= (ptr >> (b * 8)) & 0xffU;
            hash *= 0x100000001b3ULL;
        }
    }
    return hash;
}

bool inside_jvm(std::uintptr_t ptr) {
    return ptr >= metrics.jvm_base && ptr < metrics.jvm_base + metrics.jvm_size;
}

void resolve_jvm_bounds() {
    HMODULE jvm = GetModuleHandleA("jvm.dll");
    if (jvm == nullptr) return;
    auto base = reinterpret_cast<std::uintptr_t>(jvm);
    IMAGE_DOS_HEADER dos{};
    if (!read_safe(base, &dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) return;
    IMAGE_NT_HEADERS64 nt{};
    if (!read_safe(base + static_cast<std::uintptr_t>(dos.e_lfanew), &nt)
            || nt.Signature != IMAGE_NT_SIGNATURE) {
        return;
    }
    metrics.jvm_base = base;
    metrics.jvm_size = nt.OptionalHeader.SizeOfImage;
}

void resolve_vm_structs(HMODULE jvm) {
    if (jvm == nullptr) return;
    const auto struct_base = static_cast<std::uintptr_t>(read_u64_export(jvm, "gHotSpotVMStructs"));
    const std::uint64_t stride = read_u64_export(jvm, "gHotSpotVMStructEntryArrayStride");
    const std::uint64_t off_type = read_u64_export(jvm, "gHotSpotVMStructEntryTypeNameOffset");
    const std::uint64_t off_field = read_u64_export(jvm, "gHotSpotVMStructEntryFieldNameOffset");
    const std::uint64_t off_static = read_u64_export(jvm, "gHotSpotVMStructEntryIsStaticOffset");
    const std::uint64_t off_offset = read_u64_export(jvm, "gHotSpotVMStructEntryOffsetOffset");
    const std::uint64_t off_address = read_u64_export(jvm, "gHotSpotVMStructEntryAddressOffset");
    if (struct_base == 0 || stride == 0 || stride > 256) return;

    std::uintptr_t universe_heap_static_addr = 0;
    std::int64_t ch_reserved_offset = -1;
    std::int64_t mr_start_offset = -1;
    std::int64_t mr_word_size_offset = -1;

    struct Binding {
        const char* type;
        const char* field;
        std::int64_t* target;
    } bindings[] = {
        {"oopDesc", "_mark", &metrics.oop_mark_offset},
        {"oopDesc", "_metadata._klass", &metrics.oop_klass_offset},
        {"InstanceKlass", "_methods", &metrics.klass_methods_offset},
        {"InstanceKlass", "_constants", &metrics.klass_constants_offset},
        {"InstanceKlass", "_fields", &metrics.klass_fields_offset},
        {"InstanceKlass", "_misc_flags", &metrics.klass_misc_flags_offset},
        {"InstanceKlass", "_init_state", &metrics.klass_init_state_offset},
        {"InstanceKlass", "_nonstatic_field_size", &metrics.ik_nonstatic_field_size_offset},
        {"InstanceKlass", "_nonstatic_oop_map_size", &metrics.ik_nonstatic_oop_map_size_offset},
        {"InstanceKlass", "_itable_len", &metrics.klass_itable_len_offset},
        {"Klass", "_vtable_len", &metrics.klass_vtable_len_offset},
        {"Klass", "_layout_helper", &metrics.klass_layout_helper_offset},
        {"Klass", "_access_flags", &metrics.klass_access_flags_offset},
        {"Klass", "_subklass", &metrics.klass_subklass_offset},
        {"Klass", "_next_sibling", &metrics.klass_next_sibling_offset},
        {"AccessFlags", "_flags", &metrics.af_flags_offset},
        {"Method", "_constMethod", &metrics.method_const_offset},
        {"Method", "_access_flags", &metrics.method_access_flags_offset},
        {"Method", "_vtable_index", &metrics.method_vtable_index_offset},
        {"Method", "_code", &metrics.method_code_offset},
        {"Method", "_i2i_entry", &metrics.method_i2i_offset},
        {"Method", "_from_compiled_entry", &metrics.method_compiled_offset},
        {"Method", "_from_interpreted_entry", &metrics.method_interpreted_offset},
        {"ConstMethod", "_constants", &metrics.const_constants_offset},
        {"ConstMethod", "_size_of_parameters", &metrics.const_params_size_offset},
        {"ConstMethod", "_method_idnum", &metrics.const_method_idnum_offset},
        {"ConstMethod", "_code_size", &metrics.const_code_size_offset},
        {"ConstMethod", "_constMethod_size", &metrics.const_size_offset},
        {"ConstantPool", "_pool_holder", &metrics.cp_pool_holder_offset},
        {"ConstantPool", "_cache", &metrics.cp_cache_offset},
        {"ConstantPool", "_length", &metrics.cp_length_offset},
        {"ConstantPoolCache", "_length", &metrics.cpc_length_offset},
        {"ConstantPoolCacheEntry", "_indices", &metrics.cpc_entry_indices_offset},
        {"ConstantPoolCacheEntry", "_f1", &metrics.cpc_entry_f1_offset},
        {"ConstantPoolCacheEntry", "_f2", &metrics.cpc_entry_f2_offset},
        {"ConstantPoolCacheEntry", "_flags", &metrics.cpc_entry_flags_offset},
        {"JavaThread", "_osthread", &metrics.jt_osthread_offset},
        {"Thread", "_osthread", &metrics.jt_osthread_offset},
        {"JavaThread", "_threadObj", &metrics.jt_thread_obj_offset},
        {"JavaThread", "_thread_state", &metrics.jt_thread_state_offset},
        {"JavaThread", "_terminated", &metrics.jt_terminated_offset},
        {"ThreadsList", "_length", &metrics.tl_length_offset},
        {"ThreadsList", "_threads", &metrics.tl_threads_offset},
        {"OopHandle", "_obj", &metrics.oop_handle_obj_offset},
        {"ThreadShadow", "_pending_exception", &metrics.ts_pending_exc_offset},
        {"OSThread", "_thread_id", &metrics.os_thread_id_offset},
        {"CompiledMethod", "_verified_entry_point", &metrics.cm_verified_entry_offset},
        {"CompiledMethod", "_method", &metrics.cm_method_offset},
        {"nmethod", "_method", &metrics.cm_method_offset},
        {"CompiledMethod", "_state", &metrics.nm_state_offset},
        {"nmethod", "_state", &metrics.nm_state_offset},
        {"CodeBlob", "_code_begin", &metrics.cb_code_begin_offset},
        {"CodeBlob", "_code_end", &metrics.cb_code_end_offset},
        {"CollectedHeap", "_reserved", &ch_reserved_offset},
        {"MemRegion", "_start", &mr_start_offset},
        {"MemRegion", "_word_size", &mr_word_size_offset},
    };

    std::array<char, 128> type_buf{};
    std::array<char, 128> field_buf{};
    std::uint32_t count = 0;
    for (std::uint32_t i = 0; i < 4096; ++i) {
        const std::uintptr_t entry = struct_base + i * static_cast<std::uintptr_t>(stride);
        if (!read_cstr_safe(entry + off_field, &field_buf) || field_buf[0] == '\0') break;
        if (!read_cstr_safe(entry + off_type, &type_buf)) break;
        ++count;
        std::int32_t is_static = 0;
        std::int64_t offset = -1;
        if (!read_safe(entry + off_static, &is_static)) continue;
        if (is_static != 0) {
            if (off_address != 0 && std::strcmp(type_buf.data(), "Universe") == 0
                    && std::strcmp(field_buf.data(), "_collectedHeap") == 0) {
                read_safe(entry + off_address, &universe_heap_static_addr);
            } else if (off_address != 0 && std::strcmp(type_buf.data(), "java_lang_Class") == 0
                    && std::strcmp(field_buf.data(), "_klass_offset") == 0) {
                std::int32_t koff = -1;
                if (read_safe(entry + off_address, &koff) && koff >= 0) {
                    metrics.mirror_klass_offset = koff;
                }
            } else if (off_address != 0 && std::strcmp(type_buf.data(), "ThreadsSMRSupport") == 0
                    && std::strcmp(field_buf.data(), "_java_thread_list") == 0) {
                std::uintptr_t addr = 0;
                if (read_safe(entry + off_address, &addr) && addr >= 0x10000) {
                    metrics.smr_java_thread_list_addr = addr;
                }
            }
            continue;
        }
        if (!read_safe(entry + off_offset, &offset)) continue;
        for (const auto& binding : bindings) {
            if (std::strcmp(type_buf.data(), binding.type) == 0
                    && std::strcmp(field_buf.data(), binding.field) == 0) {
                if (*binding.target < 0) {
                    *binding.target = offset;
                    if (binding.target != &ch_reserved_offset
                            && binding.target != &mr_start_offset
                            && binding.target != &mr_word_size_offset) {
                        ++metrics.resolved_fields;
                    }
                }
            }
        }
    }
    metrics.vm_struct_count = count;
    metrics.vm_structs_ready = count > 0 && metrics.resolved_fields >= 10;

    if (universe_heap_static_addr != 0 && ch_reserved_offset >= 0
            && mr_start_offset >= 0 && mr_word_size_offset >= 0) {
        std::uintptr_t heap_obj = 0;
        if (read_safe(universe_heap_static_addr, &heap_obj) && heap_obj >= 0x10000) {
            const std::uintptr_t region_addr = heap_obj + static_cast<std::uintptr_t>(ch_reserved_offset);
            std::uintptr_t start_ptr = 0;
            std::size_t words = 0;
            if (read_safe(region_addr + static_cast<std::uintptr_t>(mr_start_offset), &start_ptr)
                    && read_safe(region_addr + static_cast<std::uintptr_t>(mr_word_size_offset), &words)
                    && start_ptr >= 0x10000 && words > 0 && words < (1ULL << 40)) {
                metrics.heap_start = static_cast<std::uint64_t>(start_ptr);
                metrics.heap_end = static_cast<std::uint64_t>(start_ptr) + static_cast<std::uint64_t>(words) * sizeof(void*);
            }
        }
    }

    const auto type_base = static_cast<std::uintptr_t>(read_u64_export(jvm, "gHotSpotVMTypes"));
    const std::uint64_t type_stride = read_u64_export(jvm, "gHotSpotVMTypeEntryArrayStride");
    const std::uint64_t toff_name = read_u64_export(jvm, "gHotSpotVMTypeEntryTypeNameOffset");
    const std::uint64_t toff_size = read_u64_export(jvm, "gHotSpotVMTypeEntrySizeOffset");
    if (type_base != 0 && type_stride > 0 && type_stride <= 256) {
        std::array<char, 128> tname{};
        for (std::uint32_t i = 0; i < 4096; ++i) {
            const std::uintptr_t entry = type_base + i * static_cast<std::uintptr_t>(type_stride);
            if (!read_cstr_safe(entry + toff_name, &tname) || tname[0] == '\0') break;
            std::uint64_t sz = 0;
            if (!read_safe(entry + toff_size, &sz) || sz == 0 || sz >= 4096) continue;
            if (std::strcmp(tname.data(), "InstanceKlass") == 0 && sz >= 256) {
                metrics.instance_klass_size = (sz + sizeof(void*) - 1) & ~(sizeof(void*) - 1);
            } else if (std::strcmp(tname.data(), "ConstMethod") == 0) {
                metrics.const_method_size = (sz + sizeof(void*) - 1) & ~(sizeof(void*) - 1);
            } else if (std::strcmp(tname.data(), "ConstantPoolCache") == 0) {
                metrics.cp_cache_size = (sz + sizeof(void*) - 1) & ~(sizeof(void*) - 1);
            } else if (std::strcmp(tname.data(), "ConstantPoolCacheEntry") == 0) {
                metrics.cp_cache_entry_size = sz;
            }
        }
    }
}

void record_prologue(std::uintptr_t fn_addr) {
    if (!inside_jvm(fn_addr) || !is_readable_range(fn_addr, 16)) return;
    for (const auto& existing : baseline_prologues) {
        if (existing.address == fn_addr) return;
    }
    PrologueBaseline entry{};
    entry.address = fn_addr;
    std::memcpy(entry.bytes.data(), reinterpret_cast<const void*>(fn_addr), entry.bytes.size());
    baseline_prologues.push_back(entry);

    // Also snapshot direct rel32 JMP thunk target inside jvm.dll if present.
    if (entry.bytes[0] == 0xE9) {
        std::int32_t rel = 0;
        std::memcpy(&rel, entry.bytes.data() + 1, sizeof(rel));
        const std::uintptr_t target = static_cast<std::uintptr_t>(
                static_cast<std::intptr_t>(fn_addr) + 5 + rel);
        if (inside_jvm(target) && is_readable_range(target, 16)) {
            for (const auto& existing : baseline_prologues) {
                if (existing.address == target) return;
            }
            PrologueBaseline resolved{};
            resolved.address = target;
            std::memcpy(resolved.bytes.data(), reinterpret_cast<const void*>(target), resolved.bytes.size());
            baseline_prologues.push_back(resolved);
        }
    }
}

void snapshot_dispatch_tables(JavaVM* vm, jvmtiEnv* primary_env, JNIEnv* jni) {
    if (primary_env == nullptr || jni == nullptr || metrics.jvm_base == 0) return;
    constexpr std::size_t jvmti_slots = sizeof(jvmtiInterface_1_) / sizeof(void*);
    constexpr std::size_t jni_slots = sizeof(JNINativeInterface_) / sizeof(void*);

    const auto* jvmti_tbl = reinterpret_cast<const void* const*>(primary_env->functions);
    const auto* jni_tbl = reinterpret_cast<const void* const*>(jni->functions);
    if (!is_readable_range(reinterpret_cast<std::uintptr_t>(jvmti_tbl), jvmti_slots * sizeof(void*))
            || !is_readable_range(reinterpret_cast<std::uintptr_t>(jni_tbl), jni_slots * sizeof(void*))) {
        return;
    }

    tracked_primary_env = primary_env;
    baseline_jvmti_table = jvmti_tbl;
    baseline_jni_table = jni_tbl;
    baseline_jvmti_slots.resize(jvmti_slots);
    baseline_jni_slots.resize(jni_slots);
    for (std::size_t i = 0; i < jvmti_slots; ++i) {
        baseline_jvmti_slots[i] = reinterpret_cast<std::uintptr_t>(jvmti_tbl[i]);
    }
    for (std::size_t i = 0; i < jni_slots; ++i) {
        baseline_jni_slots[i] = reinterpret_cast<std::uintptr_t>(jni_tbl[i]);
    }
    metrics.jvmti_table_hash = fnv1a_slots(baseline_jvmti_slots);
    metrics.jni_table_hash = fnv1a_slots(baseline_jni_slots);

    // Snapshot prologue bytes of critical JVMTI / JNI / JavaVM functions in jvm.dll.
    const auto* jvmti_fns = primary_env->functions;
    const void* critical_jvmti[] = {
        reinterpret_cast<const void*>(jvmti_fns->SetTag),
        reinterpret_cast<const void*>(jvmti_fns->GetTag),
        reinterpret_cast<const void*>(jvmti_fns->FollowReferences),
        reinterpret_cast<const void*>(jvmti_fns->GetObjectsWithTags),
        reinterpret_cast<const void*>(jvmti_fns->RetransformClasses),
        reinterpret_cast<const void*>(jvmti_fns->RedefineClasses),
        reinterpret_cast<const void*>(jvmti_fns->GetLoadedClasses),
        reinterpret_cast<const void*>(jvmti_fns->GetClassSignature),
        reinterpret_cast<const void*>(jvmti_fns->GetClassMethods),
        reinterpret_cast<const void*>(jvmti_fns->GetClassFields),
        reinterpret_cast<const void*>(jvmti_fns->GetClassLoader),
        reinterpret_cast<const void*>(jvmti_fns->GetBytecodes),
        reinterpret_cast<const void*>(jvmti_fns->SetEventCallbacks),
        reinterpret_cast<const void*>(jvmti_fns->SetEventNotificationMode),
        reinterpret_cast<const void*>(jvmti_fns->AddCapabilities),
        reinterpret_cast<const void*>(jvmti_fns->DisposeEnvironment),
    };
    for (const void* fn : critical_jvmti) {
        record_prologue(reinterpret_cast<std::uintptr_t>(fn));
    }

    const auto* jni_fns = jni->functions;
    const void* critical_jni[] = {
        reinterpret_cast<const void*>(jni_fns->FindClass),
        reinterpret_cast<const void*>(jni_fns->DefineClass),
        reinterpret_cast<const void*>(jni_fns->GetMethodID),
        reinterpret_cast<const void*>(jni_fns->GetStaticMethodID),
        reinterpret_cast<const void*>(jni_fns->GetFieldID),
        reinterpret_cast<const void*>(jni_fns->SetObjectField),
        reinterpret_cast<const void*>(jni_fns->SetStaticObjectField),
        reinterpret_cast<const void*>(jni_fns->RegisterNatives),
    };
    for (const void* fn : critical_jni) {
        record_prologue(reinterpret_cast<std::uintptr_t>(fn));
    }

    if (vm != nullptr && vm->functions != nullptr) {
        constexpr std::size_t vm_slots = sizeof(JNIInvokeInterface_) / sizeof(void*);
        const auto* vm_tbl = reinterpret_cast<const void* const*>(vm->functions);
        if (is_readable_range(reinterpret_cast<std::uintptr_t>(vm_tbl), vm_slots * sizeof(void*))) {
            baseline_vm_table = vm_tbl;
            baseline_vm_slots.resize(vm_slots);
            for (std::size_t i = 0; i < vm_slots; ++i) {
                baseline_vm_slots[i] = reinterpret_cast<std::uintptr_t>(vm_tbl[i]);
            }
            record_prologue(reinterpret_cast<std::uintptr_t>(vm->functions->GetEnv));
        }
    }

    // Snapshot pointer-aligned slots in jvm.dll writable sections (.data) that currently target jvm.dll executable code.
    baseline_jvm_data_ptrs.clear();
    baseline_jvm_data_spans.clear();
    if (metrics.jvm_base != 0) {
        IMAGE_DOS_HEADER dos{};
        IMAGE_NT_HEADERS64 nt{};
        if (read_safe(metrics.jvm_base, &dos) && dos.e_magic == IMAGE_DOS_SIGNATURE
                && dos.e_lfanew >= 0 && dos.e_lfanew < 0x1000
                && read_safe(metrics.jvm_base + static_cast<std::uintptr_t>(dos.e_lfanew), &nt)
                && nt.Signature == IMAGE_NT_SIGNATURE) {
            const WORD num_sec = std::min<WORD>(nt.FileHeader.NumberOfSections, 32);
            const std::uintptr_t sec_hdr_addr = metrics.jvm_base
                    + static_cast<std::uintptr_t>(dos.e_lfanew)
                    + offsetof(IMAGE_NT_HEADERS64, OptionalHeader)
                    + nt.FileHeader.SizeOfOptionalHeader;
            struct ExecSpan {
                std::uintptr_t start;
                std::uintptr_t end;
            };
            std::vector<ExecSpan> jvm_exec_spans;
            std::vector<ExecSpan> jvm_data_spans;
            for (WORD i = 0; i < num_sec; ++i) {
                IMAGE_SECTION_HEADER sec{};
                if (!read_safe(sec_hdr_addr + i * sizeof(IMAGE_SECTION_HEADER), &sec)) break;
                const std::uintptr_t s_start = metrics.jvm_base + sec.VirtualAddress;
                const std::uintptr_t s_size = sec.Misc.VirtualSize;
                if (s_size == 0 || s_start + s_size > metrics.jvm_base + metrics.jvm_size) continue;
                if ((sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
                    jvm_exec_spans.push_back({s_start, s_start + s_size});
                } else if ((sec.Characteristics & IMAGE_SCN_MEM_READ) != 0
                        && (sec.Characteristics & IMAGE_SCN_MEM_WRITE) != 0
                        && (sec.Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0) {
                    char sec_name[9]{};
                    std::memcpy(sec_name, sec.Name, 8);
                    if (std::strcmp(sec_name, ".rsrc") != 0
                            && std::strcmp(sec_name, ".reloc") != 0
                            && std::strcmp(sec_name, ".pdata") != 0) {
                        jvm_data_spans.push_back({s_start, s_start + s_size});
                    }
                }
            }
            auto in_jvm_exec = [&](std::uintptr_t p) {
                for (const auto& sp : jvm_exec_spans) {
                    if (p >= sp.start && p < sp.end) return true;
                }
                return false;
            };
            const auto jvmti_lo = reinterpret_cast<std::uintptr_t>(baseline_jvmti_table);
            const auto jvmti_hi = jvmti_lo + baseline_jvmti_slots.size() * sizeof(void*);
            const auto jni_lo = reinterpret_cast<std::uintptr_t>(baseline_jni_table);
            const auto jni_hi = jni_lo + baseline_jni_slots.size() * sizeof(void*);
            const auto vm_lo = reinterpret_cast<std::uintptr_t>(baseline_vm_table);
            const auto vm_hi = vm_lo + baseline_vm_slots.size() * sizeof(void*);
            for (const auto& ds : jvm_data_spans) {
                const std::uintptr_t end = (ds.end - ds.start > (16ULL * 1024 * 1024))
                        ? (ds.start + 16ULL * 1024 * 1024) : ds.end;
                if (is_readable_range(ds.start, end - ds.start)) {
                    baseline_jvm_data_spans.push_back({ds.start, end});
                }
                for (std::uintptr_t slot = ds.start; slot + sizeof(void*) <= end; slot += sizeof(void*)) {
                    if ((slot >= jvmti_lo && slot < jvmti_hi)
                            || (slot >= jni_lo && slot < jni_hi)
                            || (slot >= vm_lo && slot < vm_hi)) {
                        continue;
                    }
                    std::uintptr_t val = 0;
                    if (!read_safe(slot, &val)) continue;
                    if (in_jvm_exec(val)) {
                        baseline_jvm_data_ptrs.push_back({slot, val});
                    }
                }
            }
        }
    }

    metrics.inline_probes = static_cast<std::uint32_t>(baseline_prologues.size());
    metrics.dispatch_ready = true;
    internal::init_shadow_jvmti_table(baseline_jvmti_table);
}


void probe_env_bit(jvmtiEnv* env, std::int32_t* out_off, std::uint64_t* out_mask,
        bool use_cap, bool retransform, bool redefine) {
    constexpr std::int32_t probe_bytes = 256;
    const auto addr = reinterpret_cast<std::uintptr_t>(env);
    if (!is_readable_range(addr, probe_bytes)) return;
    std::array<std::uint64_t, probe_bytes / 8> before{};
    std::array<std::uint64_t, probe_bytes / 8> after{};
    std::memcpy(before.data(), reinterpret_cast<const void*>(addr), probe_bytes);
    jvmtiCapabilities cap{};
    if (retransform) cap.can_retransform_classes = 1;
    if (redefine) cap.can_redefine_classes = 1;
    const jvmtiError err = use_cap
            ? env->AddCapabilities(&cap)
            : env->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    if (err != JVMTI_ERROR_NONE) return;
    std::memcpy(after.data(), reinterpret_cast<const void*>(addr), probe_bytes);
    if (use_cap) {
        env->RelinquishCapabilities(&cap);
    } else {
        env->SetEventNotificationMode(JVMTI_DISABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    }
    std::int32_t matched_off = -1;
    std::uint64_t matched_mask = 0;
    for (std::size_t idx = 0; idx < before.size(); ++idx) {
        const std::uint64_t diff = before[idx] ^ after[idx];
        const std::uint64_t set_bits = after[idx] & diff;
        if (diff != 0 && set_bits == diff && (diff & (diff - 1)) == 0) {
            matched_off = static_cast<std::int32_t>(idx * 8);
            matched_mask = diff;
            break;
        }
    }
    if (matched_off >= 0 && matched_mask != 0) {
        *out_off = matched_off;
        *out_mask = matched_mask;
    }
}

bool valid_env_ptr(jvmtiEnv* candidate) {
    if (candidate == nullptr || baseline_jvmti_table == nullptr) return false;
    const auto addr = reinterpret_cast<std::uintptr_t>(candidate);
    if (addr < 0x10000 || !is_readable_range(addr, sizeof(void*))) return false;
    std::uintptr_t fn_tbl = 0;
    return read_safe(addr, &fn_tbl)
            && (fn_tbl == reinterpret_cast<std::uintptr_t>(baseline_jvmti_table)
                    || internal::is_shadow_jvmti_table_ptr(fn_tbl));
}

std::uintptr_t discover_env_head_slot(jvmtiEnv* primary_env, jvmtiEnv* probe_a, jvmtiEnv* probe_b) {
    if (metrics.jvm_base == 0 || metrics.env_next_offset < 0 || baseline_jvmti_table == nullptr) return 0;
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    if (!read_safe(metrics.jvm_base, &dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const auto nt_addr = metrics.jvm_base + static_cast<std::uintptr_t>(dos.e_lfanew);
    if (!read_safe(nt_addr, &nt) || nt.Signature != IMAGE_NT_SIGNATURE) return 0;
    const std::uintptr_t sec_base = nt_addr + offsetof(IMAGE_NT_HEADERS64, OptionalHeader)
            + nt.FileHeader.SizeOfOptionalHeader;
    std::uintptr_t best_slot = 0;
    std::uint32_t best_len = 0;
    for (WORD s = 0; s < nt.FileHeader.NumberOfSections; ++s) {
        IMAGE_SECTION_HEADER sec{};
        if (!read_safe(sec_base + static_cast<std::uintptr_t>(s) * sizeof(sec), &sec)) break;
        const DWORD rw_mask = IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
        if ((sec.Characteristics & rw_mask) != rw_mask || (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
            continue;
        }
        const std::size_t vsize = sec.Misc.VirtualSize != 0 ? sec.Misc.VirtualSize : sec.SizeOfRawData;
        if (vsize < sizeof(void*) || vsize > (16ULL << 20)) continue;
        const std::uintptr_t start = metrics.jvm_base + sec.VirtualAddress;
        const std::uintptr_t end = start + (vsize & ~(sizeof(void*) - 1));
        for (std::uintptr_t region = start; region < end; ) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(region), &mbi, sizeof(mbi)) == 0 || mbi.RegionSize == 0) {
                break;
            }
            const auto mbi_end = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
            const std::uintptr_t chunk_end = std::min(end, mbi_end) & ~(sizeof(void*) - 1);
            const DWORD p = mbi.Protect & 0xff;
            const bool rw = mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0
                    && (p == PAGE_READWRITE || p == PAGE_WRITECOPY);
            if (rw && region < chunk_end) {
                for (std::uintptr_t slot = region; slot + sizeof(void*) <= chunk_end; slot += sizeof(void*)) {
                    std::uintptr_t raw = 0;
                    std::memcpy(&raw, reinterpret_cast<const void*>(slot), sizeof(raw));
                    if (raw < 0x10000 || inside_jvm(raw)) continue;
                    auto* cur = reinterpret_cast<jvmtiEnv*>(raw + static_cast<std::uintptr_t>(metrics.env_external_offset));
                    if (!valid_env_ptr(cur)) continue;
                    std::vector<jvmtiEnv*> seen;
                    bool saw_primary = false;
                    bool saw_a = false;
                    bool saw_b = false;
                    for (int step = 0; step < 64 && valid_env_ptr(cur); ++step) {
                        if (std::find(seen.begin(), seen.end(), cur) != seen.end()) break;
                        seen.push_back(cur);
                        if (cur == primary_env) saw_primary = true;
                        if (cur == probe_a) saw_a = true;
                        if (cur == probe_b) saw_b = true;
                        std::uintptr_t next_raw = 0;
                        const auto nf = static_cast<std::uintptr_t>(
                                static_cast<std::intptr_t>(reinterpret_cast<std::uintptr_t>(cur)) + metrics.env_next_offset);
                        if (!read_safe(nf, &next_raw) || next_raw == 0) break;
                        cur = reinterpret_cast<jvmtiEnv*>(next_raw + static_cast<std::uintptr_t>(metrics.env_external_offset));
                    }
                    if (saw_primary && saw_a && saw_b && seen.size() > best_len) {
                        best_len = static_cast<std::uint32_t>(seen.size());
                        best_slot = slot;
                    }
                }
            }
            region = mbi_end > region ? mbi_end : region + 4096;
        }
    }
    return best_slot;
}

void probe_env_layout(JavaVM* vm, jvmtiEnv* primary_env) {
    if (vm == nullptr) return;
    jvmtiEnv* probe_a = nullptr;
    jvmtiEnv* probe_b = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&probe_a), JVMTI_VERSION_1_2) != JNI_OK || probe_a == nullptr) {
        return;
    }
    if (vm->GetEnv(reinterpret_cast<void**>(&probe_b), JVMTI_VERSION_1_2) != JNI_OK || probe_b == nullptr) {
        probe_a->DisposeEnvironment();
        return;
    }

    const auto addr_a = reinterpret_cast<std::uintptr_t>(probe_a);
    const auto addr_b = reinterpret_cast<std::uintptr_t>(probe_b);
    for (std::int32_t ext_off : {0, 8, 16}) {
        for (std::int32_t off = -32; off <= 192; off += 8) {
            std::uintptr_t ptr_ab = 0;
            if (read_safe(static_cast<std::uintptr_t>(static_cast<std::intptr_t>(addr_a) + off), &ptr_ab)
                    && ptr_ab + static_cast<std::uintptr_t>(ext_off) == addr_b) {
                metrics.env_next_offset = off;
                metrics.env_external_offset = ext_off;
                break;
            }
            std::uintptr_t ptr_ba = 0;
            if (read_safe(static_cast<std::uintptr_t>(static_cast<std::intptr_t>(addr_b) + off), &ptr_ba)
                    && ptr_ba + static_cast<std::uintptr_t>(ext_off) == addr_a) {
                metrics.env_next_offset = off;
                metrics.env_external_offset = ext_off;
                break;
            }
        }
        if (metrics.env_next_offset >= 0) break;
    }

    probe_env_bit(probe_a, &metrics.env_cflh_offset, &metrics.env_cflh_mask, false, false, false);
    probe_env_bit(probe_a, &metrics.env_retx_offset, &metrics.env_retx_mask, true, true, false);
    probe_env_bit(probe_a, &metrics.env_redef_offset, &metrics.env_redef_mask, true, false, true);
    env_head_slot = discover_env_head_slot(primary_env, probe_a, probe_b);

    probe_b->DisposeEnvironment();
    probe_a->DisposeEnvironment();
    metrics.env_chain_ready = metrics.env_next_offset >= 0;
}

bool is_owned_env(jvmtiEnv* candidate, jvmtiEnv* primary_env, jvmtiEnv* weaver_env,
        jvmtiEnv* tag_env, jvmtiEnv* late_env) {
    return candidate == primary_env || candidate == weaver_env
            || candidate == tag_env || candidate == late_env
            || (candidate != nullptr && candidate == extra_owned_env.load(std::memory_order_acquire))
            || (candidate != nullptr && candidate == tracked_weaver_env.load(std::memory_order_acquire))
            || (candidate != nullptr && candidate == tracked_tag_env.load(std::memory_order_acquire))
            || (candidate != nullptr && candidate == tracked_late_env.load(std::memory_order_acquire));
}

bool has_env_bit(std::uintptr_t env_addr, std::int32_t off, std::uint64_t mask) {
    if (off < 0 || mask == 0) return false;
    const auto word_addr = static_cast<std::uintptr_t>(static_cast<std::intptr_t>(env_addr) + off);
    std::uint64_t bits = 0;
    return read_safe(word_addr, &bits) && (bits & mask) != 0;
}

bool set_env_bit_locked(std::uintptr_t env_addr, std::int32_t off, std::uint64_t mask) {
    if (off < 0 || mask == 0) return false;
    const auto word_addr = static_cast<std::uintptr_t>(static_cast<std::intptr_t>(env_addr) + off);
    std::uint64_t bits = 0;
    if (!read_safe(word_addr, &bits)) return false;
    if ((bits & mask) != 0) return true;
    if ((word_addr & (sizeof(std::uint64_t) - 1U)) == 0 && is_writable_range(word_addr, sizeof(std::uint64_t))) {
        InterlockedOr64(reinterpret_cast<LONGLONG volatile*>(word_addr), static_cast<LONGLONG>(mask));
        return true;
    }
    const std::uint64_t updated = bits | mask;
    return write_mem_safe(word_addr, &updated, sizeof(updated));
}

void ensure_owned_envs_integrity_locked(jvmtiEnv* primary_env, jvmtiEnv* weaver_env,
        jvmtiEnv* tag_env, jvmtiEnv* late_env, bool allow_heal) {
    if (!metrics.dispatch_ready || baseline_jvmti_table == nullptr) return;
    std::vector<jvmtiEnv*> owned;
    auto push_env = [&](jvmtiEnv* env) {
        if (env == nullptr) return;
        if (std::find(owned.begin(), owned.end(), env) == owned.end()) {
            owned.push_back(env);
        }
    };
    push_env(primary_env);
    push_env(tracked_primary_env);
    push_env(weaver_env);
    push_env(tracked_weaver_env.load(std::memory_order_acquire));
    push_env(tag_env);
    push_env(tracked_tag_env.load(std::memory_order_acquire));
    push_env(late_env);
    push_env(tracked_late_env.load(std::memory_order_acquire));
    push_env(extra_owned_env.load(std::memory_order_acquire));

    const bool heal_bits = allow_heal && owned_env_healing_active.load(std::memory_order_acquire);
    for (jvmtiEnv* env : owned) {
        const auto addr = reinterpret_cast<std::uintptr_t>(env);
        if (addr < 0x10000 || !is_readable_range(addr, sizeof(void*))) continue;

        std::uintptr_t fn_tbl = 0;
        if (read_safe(addr, &fn_tbl)
                && fn_tbl != reinterpret_cast<std::uintptr_t>(baseline_jvmti_table)) {
            ++metrics.jvmti_tamper_count;
            if (allow_heal && is_writable_range(addr, sizeof(void*))) {
                InterlockedExchangePointer(
                        reinterpret_cast<PVOID volatile*>(env),
                        const_cast<void*>(reinterpret_cast<const void*>(baseline_jvmti_table)));
                if (reinterpret_cast<const void* const*>(env->functions) == baseline_jvmti_table) {
                    ++metrics.owned_env_heals;
                }
            }
        }

        if (!metrics.env_chain_ready) continue;
        OwnedEnvExpectation* exp = nullptr;
        for (auto& slot : owned_env_expectations) {
            if (slot.env == env) {
                exp = &slot;
                break;
            }
        }
        if (exp == nullptr && owned_env_expectations.size() < 16) {
            owned_env_expectations.push_back({env, false, false, false});
            exp = &owned_env_expectations.back();
        }
        if (exp == nullptr) continue;

        const bool has_cflh = has_env_bit(addr, metrics.env_cflh_offset, metrics.env_cflh_mask);
        const bool has_retx = has_env_bit(addr, metrics.env_retx_offset, metrics.env_retx_mask);
        const bool has_redef = has_env_bit(addr, metrics.env_redef_offset, metrics.env_redef_mask);
        exp->expect_cflh = exp->expect_cflh || has_cflh;
        exp->expect_retx = exp->expect_retx || has_retx;
        exp->expect_redef = exp->expect_redef || has_redef;

        if (!heal_bits) continue;
        if (exp->expect_cflh && !has_cflh
                && set_env_bit_locked(addr, metrics.env_cflh_offset, metrics.env_cflh_mask)) {
            ++metrics.owned_env_heals;
            ++metrics.jvmti_tamper_count;
        }
        if (exp->expect_retx && !has_retx
                && set_env_bit_locked(addr, metrics.env_retx_offset, metrics.env_retx_mask)) {
            ++metrics.owned_env_heals;
            ++metrics.jvmti_tamper_count;
        }
        if (exp->expect_redef && !has_redef
                && set_env_bit_locked(addr, metrics.env_redef_offset, metrics.env_redef_mask)) {
            ++metrics.owned_env_heals;
            ++metrics.jvmti_tamper_count;
        }
    }
}

jvmtiEnv* resolve_head_env(jvmtiEnv* fallback) {
    if (env_head_slot != 0) {
        std::uintptr_t raw = 0;
        if (read_safe(env_head_slot, &raw) && raw >= 0x10000) {
            auto* head = reinterpret_cast<jvmtiEnv*>(raw + static_cast<std::uintptr_t>(metrics.env_external_offset));
            if (valid_env_ptr(head)) return head;
        }
    }
    return fallback;
}

std::uint32_t walk_env_chain(jvmtiEnv* start, jvmtiEnv* primary_env, jvmtiEnv* weaver_env,
        jvmtiEnv* tag_env, jvmtiEnv* late_env, bool mute_foreign,
        std::uint32_t* muted_out, std::uint32_t* stripped_out, std::uint32_t* foreign_out = nullptr,
        std::uint32_t* shadowed_out = nullptr) {
    if (start == nullptr || metrics.env_next_offset < 0) return 0;
    std::vector<jvmtiEnv*> seen;
    jvmtiEnv* cursor = start;
    std::uint32_t count = 0;
    for (int step = 0; step < 64 && cursor != nullptr; ++step) {
        if (std::find(seen.begin(), seen.end(), cursor) != seen.end()) break;
        const auto cur_addr = reinterpret_cast<std::uintptr_t>(cursor);
        if (!is_readable_range(cur_addr, sizeof(void*))) break;
        std::uintptr_t fn_tbl = 0;
        if (!read_safe(cur_addr, &fn_tbl) || (!inside_jvm(fn_tbl) && !internal::is_shadow_jvmti_table_ptr(fn_tbl))) break;
        seen.push_back(cursor);
        ++count;

        const bool is_foreign = !is_owned_env(cursor, primary_env, weaver_env, tag_env, late_env);
        if (is_foreign && foreign_out != nullptr) ++(*foreign_out);

        if (mute_foreign && is_foreign) {
            const bool has_cflh = has_env_bit(cur_addr, metrics.env_cflh_offset, metrics.env_cflh_mask);
            internal::mute_and_shadow_foreign_env(cursor, fn_tbl, has_cflh,
                    muted_out, stripped_out, shadowed_out);
        }

        std::uintptr_t next_raw = 0;
        const auto next_field = static_cast<std::uintptr_t>(
                static_cast<std::intptr_t>(cur_addr) + metrics.env_next_offset);
        if (!read_safe(next_field, &next_raw) || next_raw == 0) break;
        cursor = reinterpret_cast<jvmtiEnv*>(next_raw + static_cast<std::uintptr_t>(metrics.env_external_offset));
    }
    return count;
}

std::uintptr_t env_to_internal(jvmtiEnv* env) {
    if (env == nullptr) return 0;
    return static_cast<std::uintptr_t>(
            static_cast<std::intptr_t>(reinterpret_cast<std::uintptr_t>(env))
            - static_cast<std::intptr_t>(metrics.env_external_offset));
}

jvmtiEnv* internal_to_env(std::uintptr_t raw) {
    if (raw < 0x10000) return nullptr;
    return reinterpret_cast<jvmtiEnv*>(
            static_cast<std::uintptr_t>(
                    static_cast<std::intptr_t>(raw)
                    + static_cast<std::intptr_t>(metrics.env_external_offset)));
}

std::uintptr_t env_next_field_addr(jvmtiEnv* env) {
    return static_cast<std::uintptr_t>(
            static_cast<std::intptr_t>(reinterpret_cast<std::uintptr_t>(env))
            + static_cast<std::intptr_t>(metrics.env_next_offset));
}

bool write_env_link(std::uintptr_t slot_addr, std::uintptr_t internal_ptr) {
    if ((slot_addr & (sizeof(void*) - 1U)) == 0 && is_writable_range(slot_addr, sizeof(void*))) {
        InterlockedExchangePointer(
                reinterpret_cast<PVOID volatile*>(slot_addr),
                reinterpret_cast<PVOID>(internal_ptr));
        return true;
    }
    return write_mem_safe(slot_addr, &internal_ptr, sizeof(internal_ptr));
}

std::uint32_t repair_env_chain_locked(jvmtiEnv* primary_env, jvmtiEnv* weaver_env,
        jvmtiEnv* tag_env, jvmtiEnv* late_env) {
    if (!metrics.env_chain_ready || env_head_slot == 0 || metrics.env_next_offset < 0) return 0;

    std::vector<jvmtiEnv*> owned;
    auto push_owned = [&](jvmtiEnv* candidate) {
        if (candidate == nullptr || !valid_env_ptr(candidate)) return;
        if (!is_readable_range(env_next_field_addr(candidate), sizeof(std::uintptr_t))) return;
        if (std::find(owned.begin(), owned.end(), candidate) == owned.end()) {
            owned.push_back(candidate);
        }
    };
    push_owned(primary_env);
    push_owned(tracked_primary_env);
    push_owned(weaver_env);
    push_owned(tag_env);
    push_owned(late_env);
    push_owned(extra_owned_env.load(std::memory_order_acquire));
    if (owned.empty()) return 0;

    std::uint32_t repairs = 0;
    std::uintptr_t head_raw = 0;
    const bool head_readable = read_safe(env_head_slot, &head_raw);
    jvmtiEnv* head = head_readable ? internal_to_env(head_raw) : nullptr;
    if (!head_readable || !valid_env_ptr(head)) {
        jvmtiEnv* seed = owned.front();
        std::uintptr_t seed_next_raw = 0;
        if (read_safe(env_next_field_addr(seed), &seed_next_raw) && seed_next_raw != 0) {
            jvmtiEnv* seed_next = internal_to_env(seed_next_raw);
            if (!valid_env_ptr(seed_next) || seed_next == seed) {
                write_env_link(env_next_field_addr(seed), 0);
            }
        }
        if (write_env_link(env_head_slot, env_to_internal(seed))) {
            head = seed;
            ++repairs;
        } else {
            return repairs;
        }
    }

    std::vector<jvmtiEnv*> visited;
    jvmtiEnv* tail = nullptr;
    jvmtiEnv* cursor = head;
    for (int step = 0; step < 64 && cursor != nullptr; ++step) {
        if (!valid_env_ptr(cursor)) break;
        if (std::find(visited.begin(), visited.end(), cursor) != visited.end()) break;
        visited.push_back(cursor);
        tail = cursor;

        std::uintptr_t next_raw = 0;
        const std::uintptr_t next_addr = env_next_field_addr(cursor);
        if (!read_safe(next_addr, &next_raw) || next_raw == 0) break;
        jvmtiEnv* next_env = internal_to_env(next_raw);
        if (!valid_env_ptr(next_env)
                || std::find(visited.begin(), visited.end(), next_env) != visited.end()) {
            // Break corrupted or cyclic _next links cleanly before appending missing owned envs.
            if (write_env_link(next_addr, 0)) {
                ++repairs;
            }
            break;
        }
        cursor = next_env;
    }

    if (tail == nullptr) return repairs;
    for (jvmtiEnv* env : owned) {
        if (std::find(visited.begin(), visited.end(), env) != visited.end()) continue;
        // Terminate node before linking at tail so concurrent readers never observe stale edges.
        write_env_link(env_next_field_addr(env), 0);
        if (write_env_link(env_next_field_addr(tail), env_to_internal(env))) {
            tail = env;
            visited.push_back(env);
            ++repairs;
        }
    }
    return repairs;
}

void verify_and_heal_table(const void* const* table, const std::vector<std::uintptr_t>& baseline,
        std::size_t start_idx, bool check_non_jvm, bool should_heal,
        std::uint32_t* tamper_out, std::uint32_t* unhealed_out) {
    if (table == nullptr || baseline.empty()
            || !is_readable_range(reinterpret_cast<std::uintptr_t>(table), baseline.size() * sizeof(void*))) {
        return;
    }
    for (std::size_t i = start_idx; i < baseline.size(); ++i) {
        const auto cur = reinterpret_cast<std::uintptr_t>(table[i]);
        const bool bad_target = check_non_jvm
                ? (cur != 0 && !inside_jvm(cur))
                : (inside_jvm(baseline[i]) && !inside_jvm(cur));
        if (cur == baseline[i] && !bad_target) continue;
        ++(*tamper_out);
        bool healed = false;
        if (should_heal && baseline[i] != 0) {
            noc::platform::ScopedSelfProtect auth;
            const void** writable = const_cast<const void**>(table) + i;
            DWORD old_protect = 0;
            if (VirtualProtect(writable, sizeof(void*), PAGE_READWRITE, &old_protect)) {
                *writable = reinterpret_cast<const void*>(baseline[i]);
                VirtualProtect(writable, sizeof(void*), old_protect, &old_protect);
                healed = (reinterpret_cast<std::uintptr_t>(table[i]) == baseline[i]);
            }
            if (cur >= 0x10000 && !inside_jvm(cur)) {
                noc::platform::freeze_foreign_module_threads(cur);
            }
        }
        if (!healed) ++(*unhealed_out);
    }
}

void verify_dispatch_and_prologues(jvmtiEnv* primary_env, JNIEnv* jni) {
    std::uint32_t jvmti_tamper = 0;
    std::uint32_t jni_tamper = 0;
    std::uint32_t unhealed_dispatch = 0;
    std::uint32_t inline_tamper = 0;

    if (metrics.dispatch_ready) {
        const bool should_heal = heal_inline_hooks.load(std::memory_order_acquire);
        if (primary_env != nullptr) {
            const auto* current_jvmti = reinterpret_cast<const void* const*>(primary_env->functions);
            if (current_jvmti != baseline_jvmti_table) {
                ++jvmti_tamper;
                bool restored = false;
                if (should_heal && is_readable_range(reinterpret_cast<std::uintptr_t>(baseline_jvmti_table), sizeof(void*))) {
                    *reinterpret_cast<const void* const**>(primary_env) = baseline_jvmti_table;
                    restored = (reinterpret_cast<const void* const*>(primary_env->functions) == baseline_jvmti_table);
                }
                if (!restored) ++unhealed_dispatch;
            }
        }
        verify_and_heal_table(baseline_jvmti_table, baseline_jvmti_slots, 0, true, should_heal,
                &jvmti_tamper, &unhealed_dispatch);

        if (jni != nullptr) {
            const auto* current_jni = reinterpret_cast<const void* const*>(jni->functions);
            const std::size_t table_bytes = baseline_jni_slots.size() * sizeof(void*);
            if (current_jni == nullptr
                    || (!baseline_jni_slots.empty()
                            && !is_readable_range(reinterpret_cast<std::uintptr_t>(current_jni), table_bytes))) {
                ++jni_tamper;
                bool restored = false;
                if (should_heal && is_readable_range(reinterpret_cast<std::uintptr_t>(baseline_jni_table), sizeof(void*))) {
                    *reinterpret_cast<const void* const**>(jni) = baseline_jni_table;
                    restored = (reinterpret_cast<const void* const*>(jni->functions) == baseline_jni_table);
                }
                if (!restored) ++unhealed_dispatch;
            } else if (current_jni != baseline_jni_table) {
                // Preserve per-thread JNIEnv clones (e.g. LWJGL ThreadLocalUtil reserved0..reserved3);
                // verify and heal only real JNI dispatch slots at indices 4+.
                verify_and_heal_table(current_jni, baseline_jni_slots, 4, false, should_heal,
                        &jni_tamper, &unhealed_dispatch);
            }
        }
        // Skip reserved0..reserved3 (indices 0..3); HotSpot may also bind fast array stubs in CodeCache at boot.
        verify_and_heal_table(baseline_jni_table, baseline_jni_slots, 4, false, should_heal,
                &jni_tamper, &unhealed_dispatch);
        verify_and_heal_table(baseline_vm_table, baseline_vm_slots, 0, true, should_heal,
                &jvmti_tamper, &unhealed_dispatch);

        internal::verify_and_heal_shadow_table(should_heal, &jvmti_tamper, &unhealed_dispatch);

        for (const auto& entry : baseline_prologues) {
            if (!is_readable_range(entry.address, entry.bytes.size())) {
                ++inline_tamper;
                continue;
            }
            if (std::memcmp(reinterpret_cast<const void*>(entry.address),
                    entry.bytes.data(), entry.bytes.size()) != 0) {
                ++inline_tamper;
                if (should_heal) {
                    noc::platform::ScopedSelfProtect auth;
                    DWORD old_protect = 0;
                    if (VirtualProtect(reinterpret_cast<LPVOID>(entry.address), entry.bytes.size(),
                            PAGE_EXECUTE_READWRITE, &old_protect)) {
                        std::memcpy(reinterpret_cast<void*>(entry.address),
                                entry.bytes.data(), entry.bytes.size());
                        FlushInstructionCache(GetCurrentProcess(),
                                reinterpret_cast<LPCVOID>(entry.address), entry.bytes.size());
                        VirtualProtect(reinterpret_cast<LPVOID>(entry.address), entry.bytes.size(),
                                old_protect, &old_protect);
                        ++metrics.inline_healed_count;
                    }
                }
            }
        }

        // Heal jvm.dll .data code pointers (such as internal redef/retransform slots) hijacked to foreign exec targets.
        const auto wg_snap = noc::platform::snapshot_metrics();
        auto is_foreign_exec = [&](std::uintptr_t ptr) -> bool {
            if (ptr < 0x10000 || inside_jvm(ptr)) return false;
            if (wg_snap.core_base != 0 && ptr >= wg_snap.core_base && ptr < wg_snap.core_base + wg_snap.core_size) {
                return false;
            }
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(ptr), &mbi, sizeof(mbi)) != sizeof(mbi)
                    || mbi.State != MEM_COMMIT) {
                return false;
            }
            const DWORD prot = mbi.Protect & 0xFFU;
            const bool exec = prot == PAGE_EXECUTE || prot == PAGE_EXECUTE_READ
                    || prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY;
            if (!exec) return false;
            return mbi.Type == MEM_IMAGE || mbi.RegionSize < (4ULL * 1024 * 1024);
        };
        std::array<std::uintptr_t, 8> frozen_bases{};
        std::size_t frozen_base_count = 0;
        std::array<bool, 8> span_ok{};
        for (std::size_t si = 0; si < baseline_jvm_data_spans.size() && si < span_ok.size(); ++si) {
            const auto& sp = baseline_jvm_data_spans[si];
            span_ok[si] = is_readable_range(sp.start, sp.end - sp.start);
        }
        auto slot_fast_readable = [&](std::uintptr_t slot) -> bool {
            for (std::size_t si = 0; si < baseline_jvm_data_spans.size() && si < span_ok.size(); ++si) {
                const auto& sp = baseline_jvm_data_spans[si];
                if (slot >= sp.start && slot + sizeof(void*) <= sp.end) {
                    return span_ok[si];
                }
            }
            return is_readable_range(slot, sizeof(void*));
        };
        for (const auto& entry : baseline_jvm_data_ptrs) {
            if (!slot_fast_readable(entry.slot)) continue;
            std::uintptr_t cur = 0;
            std::memcpy(&cur, reinterpret_cast<const void*>(entry.slot), sizeof(cur));
            if (cur == entry.expected) continue;
            if (!is_foreign_exec(cur)) continue;
            ++jvmti_tamper;
            if (should_heal) {
                noc::platform::ScopedSelfProtect auth;
                DWORD old_protect = 0;
                if (VirtualProtect(reinterpret_cast<LPVOID>(entry.slot), sizeof(void*), PAGE_READWRITE, &old_protect)) {
                    *reinterpret_cast<std::uintptr_t*>(entry.slot) = entry.expected;
                    VirtualProtect(reinterpret_cast<LPVOID>(entry.slot), sizeof(void*), old_protect, &old_protect);
                    ++metrics.inline_healed_count;
                } else {
                    ++unhealed_dispatch;
                }
                MEMORY_BASIC_INFORMATION target_mbi{};
                if (VirtualQuery(reinterpret_cast<LPCVOID>(cur), &target_mbi, sizeof(target_mbi)) == sizeof(target_mbi)) {
                    const auto ab = reinterpret_cast<std::uintptr_t>(target_mbi.AllocationBase);
                    bool seen = false;
                    for (std::size_t i = 0; i < frozen_base_count; ++i) {
                        if (frozen_bases[i] == ab) { seen = true; break; }
                    }
                    if (!seen && frozen_base_count < frozen_bases.size()) {
                        frozen_bases[frozen_base_count++] = ab;
                        const auto fz = noc::platform::freeze_foreign_module_threads(cur);
                        std::fprintf(stderr, "NocDiag: data_heal slot=%p cur=%p exp=%p frozen=%u\n",
                                reinterpret_cast<void*>(entry.slot), reinterpret_cast<void*>(cur),
                                reinterpret_cast<void*>(entry.expected), fz);
                    }
                }
            }
        }
    }

    metrics.jvmti_tamper_count += jvmti_tamper;
    metrics.jni_tamper_count += jni_tamper;
    metrics.dispatch_intact = (unhealed_dispatch == 0);
    metrics.inline_tamper_count += inline_tamper;
    metrics.inline_intact = (inline_tamper == 0);
}

std::atomic<int> klass_probe_state{0}; // 0=untested, 1=verified, -1=unsupported

bool is_writable_range(std::uintptr_t address, std::size_t size) {
    return check_committed_range_cached(address, size, true);
}

std::uint32_t read_raw_compressed_klass(jobject obj) {
    if (obj == nullptr || metrics.oop_klass_offset < 0) return 0;
    std::uintptr_t oop = 0;
    if (!read_safe(reinterpret_cast<std::uintptr_t>(obj), &oop) || oop < 0x10000) return 0;
    const auto klass_field = static_cast<std::uintptr_t>(static_cast<std::intptr_t>(oop) + metrics.oop_klass_offset);
    if (!is_writable_range(klass_field, sizeof(std::uint32_t))) return 0;
    std::uint32_t word = 0;
    std::memcpy(&word, reinterpret_cast<const void*>(klass_field), sizeof(word));
    return word;
}

bool ensure_klass_probe(JNIEnv* jni) {
    const int cur = klass_probe_state.load(std::memory_order_acquire);
    if (cur != 0) return cur > 0;
    if (jni == nullptr || metrics.oop_klass_offset < 0 || metrics.oop_klass_offset >= 16) {
        klass_probe_state.store(-1, std::memory_order_release);
        return false;
    }
    if (jni->PushLocalFrame(8) != JNI_OK) {
        if (jni->ExceptionCheck()) jni->ExceptionClear();
        return false;
    }
    bool verified = false;
    jclass obj_cls = jni->FindClass("java/lang/Object");
    jmethodID ctor = obj_cls != nullptr ? jni->GetMethodID(obj_cls, "<init>", "()V") : nullptr;
    if (obj_cls != nullptr && ctor != nullptr && !jni->ExceptionCheck()) {
        jobject a = jni->NewObject(obj_cls, ctor);
        jobject b = jni->NewObject(obj_cls, ctor);
        jintArray arr = jni->NewIntArray(0);
        if (a != nullptr && b != nullptr && arr != nullptr && !jni->ExceptionCheck()) {
            const std::uint32_t ka = read_raw_compressed_klass(a);
            const std::uint32_t kb = read_raw_compressed_klass(b);
            const std::uint32_t karr = read_raw_compressed_klass(arr);
            verified = ka != 0 && ka == kb && karr != 0 && ka != karr;
        }
    }
    if (jni->ExceptionCheck()) jni->ExceptionClear();
    jni->PopLocalFrame(nullptr);
    klass_probe_state.store(verified ? 1 : -1, std::memory_order_release);
    return verified;
}

std::uintptr_t resolve_method_ptr(jmethodID mid) {
    if (mid == nullptr) return 0;
    std::uintptr_t m = 0;
    if (!read_safe(reinterpret_cast<std::uintptr_t>(mid), &m) || m < 0x10000) return 0;
    if (!is_readable_range(m, 88)) return 0;
    return m;
}

std::uintptr_t resolve_instance_klass_from_method(std::uintptr_t method_ptr) {
    if (method_ptr == 0 || metrics.method_const_offset < 0
            || metrics.const_constants_offset < 0 || metrics.cp_pool_holder_offset < 0) {
        return 0;
    }
    std::uintptr_t cm = 0;
    if (!read_safe(method_ptr + static_cast<std::uintptr_t>(metrics.method_const_offset), &cm) || cm < 0x10000) {
        return 0;
    }
    std::uintptr_t cp = 0;
    if (!read_safe(cm + static_cast<std::uintptr_t>(metrics.const_constants_offset), &cp) || cp < 0x10000) {
        return 0;
    }
    std::uintptr_t ik = 0;
    if (!read_safe(cp + static_cast<std::uintptr_t>(metrics.cp_pool_holder_offset), &ik) || ik < 0x10000) {
        return 0;
    }
    if (!is_readable_range(ik, metrics.instance_klass_size > 0 ? metrics.instance_klass_size : 456)) {
        return 0;
    }
    return ik;
}

std::uintptr_t resolve_instance_klass_for_jclass(JNIEnv* jni, jvmtiEnv* env, jclass cls) {
    if (jni == nullptr || env == nullptr || cls == nullptr) return 0;
    jmethodID* methods = nullptr;
    jint count = 0;
    if (env->GetClassMethods(cls, &count, &methods) != JVMTI_ERROR_NONE || methods == nullptr) return 0;
    std::uintptr_t ik = 0;
    for (jint i = 0; i < count; ++i) {
        jclass decl = nullptr;
        if (env->GetMethodDeclaringClass(methods[i], &decl) == JVMTI_ERROR_NONE && decl != nullptr) {
            const bool exact = jni->IsSameObject(decl, cls) == JNI_TRUE;
            jni->DeleteLocalRef(decl);
            if (exact) {
                ik = resolve_instance_klass_from_method(resolve_method_ptr(methods[i]));
                if (ik != 0) break;
            }
        }
    }
    env->Deallocate(reinterpret_cast<unsigned char*>(methods));
    return ik;
}

std::uint16_t read_param_size(std::uintptr_t method_ptr) {
    if (method_ptr == 0 || metrics.method_const_offset < 0 || metrics.const_params_size_offset < 0) return 0xffff;
    std::uintptr_t cm = 0;
    if (!read_safe(method_ptr + static_cast<std::uintptr_t>(metrics.method_const_offset), &cm) || cm < 0x10000) {
        return 0xffff;
    }
    std::uint16_t sz = 0xffff;
    return read_safe(cm + static_cast<std::uintptr_t>(metrics.const_params_size_offset), &sz) ? sz : 0xffff;
}

}  // namespace

namespace internal {

bool is_tracked_owned_env(jvmtiEnv* env) {
    return noc::hotspot::is_tracked_owned_env(env);
}

bool inside_jvm(std::uintptr_t address) {
    return noc::hotspot::inside_jvm(address);
}

bool is_readable_range(std::uintptr_t address, std::size_t size) {
    return noc::hotspot::is_readable_range(address, size);
}

bool is_writable_range(std::uintptr_t address, std::size_t size) {
    return noc::hotspot::is_writable_range(address, size);
}

std::uintptr_t resolve_method_ptr(jmethodID mid) {
    return noc::hotspot::resolve_method_ptr(mid);
}

std::uintptr_t resolve_instance_klass_from_method(std::uintptr_t method_ptr) {
    return noc::hotspot::resolve_instance_klass_from_method(method_ptr);
}

std::uintptr_t resolve_instance_klass_for_jclass(JNIEnv* jni, jvmtiEnv* env, jclass cls) {
    return noc::hotspot::resolve_instance_klass_for_jclass(jni, env, cls);
}

std::uint16_t read_param_size(std::uintptr_t method_ptr) {
    return noc::hotspot::read_param_size(method_ptr);
}

}  // namespace internal

bool is_zgc_active();

namespace internal {
bool is_zgc_active() {
    return noc::hotspot::is_zgc_active();
}
}  // namespace internal

void init_hotspot_structs(JavaVM* vm, jvmtiEnv* primary_env, JNIEnv* jni) {
    std::lock_guard<std::mutex> lock(state_mutex);
    if (metrics.jvm_base == 0) {
        resolve_jvm_bounds();
        resolve_vm_structs(GetModuleHandleA("jvm.dll"));
    }
    if (primary_env != nullptr) {
        char* heal_prop = nullptr;
        if (primary_env->GetSystemProperty("noc.healInlineHooks", &heal_prop) == JVMTI_ERROR_NONE
                && heal_prop != nullptr) {
            heal_inline_hooks.store(std::strcmp(heal_prop, "false") != 0, std::memory_order_release);
            primary_env->Deallocate(reinterpret_cast<unsigned char*>(heal_prop));
        }
    }
    {
        std::uint32_t disk_repairs = 0;
        if (recover_jvm_dispatch_from_disk(vm, primary_env, true, &disk_repairs) && disk_repairs > 0) {
            metrics.disk_recoveries += disk_repairs;
        }
    }
    if (!metrics.dispatch_ready) {
        snapshot_dispatch_tables(vm, primary_env, jni);
    }
    if (!metrics.env_chain_ready) {
        probe_env_layout(vm, primary_env);
    }
}

void mark_attach_detected() {
    std::lock_guard<std::mutex> lock(state_mutex);
    metrics.attach_detected = true;
    metrics.foreign_env_detected = true;
}

void reinforce_trapped_klasses(JNIEnv* jni, jvmtiEnv* active);

void audit_hotspot_state(jvmtiEnv* primary_env, jvmtiEnv* weaver_env, jvmtiEnv* tag_env,
        jvmtiEnv* late_env, JNIEnv* jni, bool mute_foreign_cflh) {
    if (weaver_env != nullptr) tracked_weaver_env.store(weaver_env, std::memory_order_release);
    if (tag_env != nullptr) tracked_tag_env.store(tag_env, std::memory_order_release);
    if (late_env != nullptr) tracked_late_env.store(late_env, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(state_mutex);
        verify_dispatch_and_prologues(primary_env, jni);
        const bool heal_owned = heal_inline_hooks.load(std::memory_order_acquire);
        ensure_owned_envs_integrity_locked(primary_env, weaver_env, tag_env, late_env, heal_owned);

        if (metrics.env_chain_ready) {
            const std::uint32_t chain_repairs = repair_env_chain_locked(
                    primary_env, weaver_env, tag_env, late_env);
            metrics.env_chain_repairs += chain_repairs;
            std::uint32_t muted = 0;
            std::uint32_t stripped = 0;
            std::uint32_t foreign = 0;
            std::uint32_t shadowed = 0;
            jvmtiEnv* head = resolve_head_env(late_env != nullptr ? late_env : primary_env);
            std::uint32_t from_head = resolve_head_env(head) == nullptr ? 0
                    : walk_env_chain(head, primary_env, weaver_env, tag_env,
                            late_env, mute_foreign_cflh, &muted, &stripped, &foreign, &shadowed);
            std::uint32_t from_primary = head == primary_env ? 0
                    : walk_env_chain(primary_env, primary_env, weaver_env, tag_env,
                            late_env, mute_foreign_cflh, &muted, &stripped, &foreign, &shadowed);
            metrics.env_count = std::max(from_head, from_primary);
            metrics.muted_envs += muted;
            metrics.stripped_envs += stripped;
            metrics.shadowed_envs += shadowed;
            metrics.foreign_env_detected = (foreign > 0) || metrics.attach_detected;
        }
    }
    if (jni != nullptr) {
        jvmtiEnv* active = late_env != nullptr ? late_env : primary_env;
        if (active != nullptr) {
            reinforce_trapped_klasses(jni, active);
        }
    }
    verify_and_heal_pinned_vtables();
    verify_and_heal_pinned_cpcaches();
}

void audit_hotspot_background() {
    {
        std::lock_guard<std::mutex> lock(state_mutex);
        verify_dispatch_and_prologues(tracked_primary_env, nullptr);
        jvmtiEnv* w_env = tracked_weaver_env.load(std::memory_order_acquire);
        jvmtiEnv* t_env = tracked_tag_env.load(std::memory_order_acquire);
        jvmtiEnv* l_env = tracked_late_env.load(std::memory_order_acquire);
        const bool heal_owned = heal_inline_hooks.load(std::memory_order_acquire);
        ensure_owned_envs_integrity_locked(tracked_primary_env, w_env, t_env, l_env, heal_owned);
        if (metrics.env_chain_ready && tracked_primary_env != nullptr) {
            const std::uint32_t chain_repairs = repair_env_chain_locked(
                    tracked_primary_env, w_env, t_env, l_env);
            metrics.env_chain_repairs += chain_repairs;
            std::uint32_t foreign = 0;
            std::uint32_t muted = 0;
            std::uint32_t stripped = 0;
            std::uint32_t shadowed = 0;
            jvmtiEnv* head = resolve_head_env(tracked_primary_env);
            const std::uint32_t expected_envs = extra_owned_env.load(std::memory_order_acquire) != nullptr ? 5U : 4U;
            const std::uint32_t probe_count = walk_env_chain(head, tracked_primary_env,
                    w_env, t_env, l_env, false, nullptr, nullptr, &foreign);
            if (probe_count > metrics.env_count) {
                metrics.env_count = probe_count;
            }
            if (probe_count > expected_envs || (foreign > 0 && l_env != nullptr)) {
                metrics.foreign_env_detected = true;
                if (l_env != nullptr) {
                    walk_env_chain(head, tracked_primary_env, w_env, t_env, l_env,
                            true, &muted, &stripped, &foreign, &shadowed);
                    metrics.muted_envs += muted;
                    metrics.stripped_envs += stripped;
                    metrics.shadowed_envs += shadowed;
                }
            }
        }
    }
    verify_and_heal_pinned_methods(false);
    verify_and_heal_pinned_vtables();
    verify_and_heal_pinned_cpcaches();
}


std::atomic<std::uint64_t> atomic_klass_restores{0};
HotSpotMetrics snapshot_metrics() {
    std::lock_guard<std::mutex> lock(state_mutex);
    HotSpotMetrics copy = metrics;
    copy.klass_restores += static_cast<std::uint32_t>(atomic_klass_restores.load(std::memory_order_relaxed));
    copy.vtable_heals += static_cast<std::uint32_t>(
            atomic_vtable_heals.load(std::memory_order_relaxed)
            + atomic_cpcache_heals.load(std::memory_order_relaxed));
    return copy;
}

bool is_zgc_active() {
    static const bool cached = []() -> bool {
        const wchar_t* cmd = GetCommandLineW();
        if (cmd == nullptr) return false;
        for (const wchar_t* p = cmd; *p != L'\0'; ++p) {
            if (_wcsnicmp(p, L"-XX:+UseZGC", 11) == 0) {
                return true;
            }
        }
        return false;
    }();
    return cached;
}

std::uint32_t read_compressed_klass(JNIEnv* jni, jobject obj) {
    if (is_zgc_active() || !ensure_klass_probe(jni)) return 0;
    return read_raw_compressed_klass(obj);
}

bool restore_compressed_klass(JNIEnv* jni, jobject obj, std::uint32_t expected_klass) {
    if (is_zgc_active() || expected_klass == 0 || !ensure_klass_probe(jni) || obj == nullptr) return false;
    std::uintptr_t oop = 0;
    if (!read_safe(reinterpret_cast<std::uintptr_t>(obj), &oop) || oop < 0x10000) return false;
    const auto klass_field = static_cast<std::uintptr_t>(static_cast<std::intptr_t>(oop) + metrics.oop_klass_offset);
    if (!is_writable_range(klass_field, sizeof(std::uint32_t))) return false;
    std::uint32_t current = 0;
    std::memcpy(&current, reinterpret_cast<const void*>(klass_field), sizeof(current));
    if (current == expected_klass) return false;
    std::memcpy(reinterpret_cast<void*>(klass_field), &expected_klass, sizeof(expected_klass));
    atomic_klass_restores.fetch_add(1, std::memory_order_relaxed);
    return true;
}

bool swap_exact_layout_klass(JNIEnv* jni, jobject target_obj, jclass replacement_cls) {
    if (!ensure_klass_probe(jni) || target_obj == nullptr || replacement_cls == nullptr) return false;
    if (metrics.klass_layout_helper_offset < 0 || metrics.ik_nonstatic_field_size_offset < 0
            || metrics.ik_nonstatic_oop_map_size_offset < 0 || tracked_primary_env == nullptr) {
        return false;
    }
    if (jni->PushLocalFrame(8) != JNI_OK) {
        if (jni->ExceptionCheck()) jni->ExceptionClear();
        return false;
    }
    bool swapped = false;
    jclass current_cls = jni->GetObjectClass(target_obj);
    jobject probe_repl = jni->AllocObject(replacement_cls);
    if (current_cls != nullptr && probe_repl != nullptr && !jni->ExceptionCheck()) {
        const std::uintptr_t ik_cur = resolve_instance_klass_for_jclass(jni, tracked_primary_env, current_cls);
        const std::uintptr_t ik_new = resolve_instance_klass_for_jclass(jni, tracked_primary_env, replacement_cls);
        const std::uint32_t new_word = read_raw_compressed_klass(probe_repl);
        if (ik_cur != 0 && ik_new != 0 && new_word != 0) {
            std::int32_t lh_a = 0, lh_b = -1, fs_a = -1, fs_b = -2, oms_a = -1, oms_b = -2;
            const bool read_ok = read_safe(ik_cur + metrics.klass_layout_helper_offset, &lh_a)
                    && read_safe(ik_new + metrics.klass_layout_helper_offset, &lh_b)
                    && read_safe(ik_cur + metrics.ik_nonstatic_field_size_offset, &fs_a)
                    && read_safe(ik_new + metrics.ik_nonstatic_field_size_offset, &fs_b)
                    && read_safe(ik_cur + metrics.ik_nonstatic_oop_map_size_offset, &oms_a)
                    && read_safe(ik_new + metrics.ik_nonstatic_oop_map_size_offset, &oms_b);
            if (read_ok && lh_a == lh_b && fs_a == fs_b && oms_a == oms_b) {
                bool oop_map_ok = (oms_a == 0) || (jni->IsAssignableFrom(replacement_cls, current_cls) == JNI_TRUE);
                if (!oop_map_ok && oms_a > 0 && oms_a <= 64 && metrics.instance_klass_size > 0
                        && metrics.klass_vtable_len_offset >= 0 && metrics.klass_itable_len_offset >= 0) {
                    std::int32_t vt_a = 0, it_a = 0, vt_b = 0, it_b = 0;
                    if (read_safe(ik_cur + metrics.klass_vtable_len_offset, &vt_a)
                            && read_safe(ik_cur + metrics.klass_itable_len_offset, &it_a)
                            && read_safe(ik_new + metrics.klass_vtable_len_offset, &vt_b)
                            && read_safe(ik_new + metrics.klass_itable_len_offset, &it_b)
                            && vt_a >= 0 && it_a >= 0 && vt_b >= 0 && it_b >= 0) {
                        const std::uintptr_t om_a = ik_cur + metrics.instance_klass_size
                                + static_cast<std::uintptr_t>(vt_a + it_a) * sizeof(void*);
                        const std::uintptr_t om_b = ik_new + metrics.instance_klass_size
                                + static_cast<std::uintptr_t>(vt_b + it_b) * sizeof(void*);
                        const std::size_t om_bytes = static_cast<std::size_t>(oms_a) * sizeof(void*);
                        if (is_readable_range(om_a, om_bytes) && is_readable_range(om_b, om_bytes)
                                && std::memcmp(reinterpret_cast<const void*>(om_a),
                                        reinterpret_cast<const void*>(om_b), om_bytes) == 0) {
                            oop_map_ok = true;
                        }
                    }
                }
                std::uintptr_t target_oop = 0;
                if (oop_map_ok && read_safe(reinterpret_cast<std::uintptr_t>(target_obj), &target_oop)
                        && target_oop >= 0x10000) {
                    const auto field_addr = target_oop + static_cast<std::uintptr_t>(metrics.oop_klass_offset);
                    if (is_writable_range(field_addr, sizeof(std::uint32_t))) {
                        std::memcpy(reinterpret_cast<void*>(field_addr), &new_word, sizeof(new_word));
                        swapped = true;
                        std::lock_guard<std::mutex> lock(state_mutex);
                        ++metrics.klass_swaps;
                    }
                }
            }
        }
    }
    if (jni->ExceptionCheck()) jni->ExceptionClear();
    jni->PopLocalFrame(nullptr);
    return swapped;
}

void record_bp_hit() {
    std::lock_guard<std::mutex> lock(state_mutex);
    ++metrics.bp_hits;
}

void register_owned_env(jvmtiEnv* env) {
    extra_owned_env.store(env, std::memory_order_release);
}

void disable_owned_env_healing() {
    owned_env_healing_active.store(false, std::memory_order_release);
}

std::uintptr_t resolve_method_ptr_from_id(jmethodID mid) {
    return resolve_method_ptr(mid);
}

std::uintptr_t resolve_instance_klass(JNIEnv* jni, jvmtiEnv* env, jclass cls) {
    return resolve_instance_klass_for_jclass(jni, env, cls);
}

jvmtiEnv* get_tracked_primary_env() {
    std::lock_guard<std::mutex> lock(state_mutex);
    return tracked_primary_env;
}

bool read_mem_safe(std::uintptr_t address, void* out, std::size_t size) {
    if (out == nullptr || !is_readable_range(address, size)) return false;
    std::memcpy(out, reinterpret_cast<const void*>(address), size);
    return true;
}

bool write_mem_safe(std::uintptr_t address, const void* in, std::size_t size) {
    if (in == nullptr || !is_writable_range(address, size)) return false;
    std::memcpy(reinterpret_cast<void*>(address), in, size);
    return true;
}

void adopt_delayed_foreign_envs() {
    std::lock_guard<std::mutex> lock(state_mutex);
    if (!metrics.env_chain_ready || tracked_primary_env == nullptr) return;
    jvmtiEnv* w_env = tracked_weaver_env.load(std::memory_order_acquire);
    jvmtiEnv* t_env = tracked_tag_env.load(std::memory_order_acquire);
    jvmtiEnv* l_env = tracked_late_env.load(std::memory_order_acquire);
    jvmtiEnv* head = resolve_head_env(l_env != nullptr ? l_env : tracked_primary_env);
    std::uint32_t muted = 0;
    std::uint32_t stripped = 0;
    std::uint32_t foreign = 0;
    std::uint32_t shadowed = 0;
    const std::uint32_t count = walk_env_chain(head, tracked_primary_env, w_env, t_env, l_env,
            true, &muted, &stripped, &foreign, &shadowed);
    if (count > metrics.env_count) metrics.env_count = count;
    metrics.muted_envs += muted;
    metrics.stripped_envs += stripped;
    metrics.shadowed_envs += shadowed;
    metrics.foreign_env_detected = (foreign > 0) || metrics.attach_detected;
}

HiddenClassRetransformScope::HiddenClassRetransformScope(JNIEnv* jni, jvmtiEnv* env, jclass target_cls) {
    if (jni == nullptr || target_cls == nullptr || metrics.klass_access_flags_offset < 0) return;
    std::uintptr_t ik = 0;
    if (metrics.mirror_klass_offset >= 0) {
        std::uintptr_t oop = 0;
        if (read_safe(reinterpret_cast<std::uintptr_t>(target_cls), &oop) && oop >= 0x10000) {
            read_safe(oop + static_cast<std::uintptr_t>(metrics.mirror_klass_offset), &ik);
        }
    }
    if (ik < 0x10000 && env != nullptr) {
        ik = resolve_instance_klass_for_jclass(jni, env, target_cls);
    }
    if (ik < 0x10000) return;

    const std::uintptr_t af_off = static_cast<std::uintptr_t>(metrics.klass_access_flags_offset)
            + static_cast<std::uintptr_t>(metrics.af_flags_offset >= 0 ? metrics.af_flags_offset : 0);
    const std::uintptr_t addr = ik + af_off;
    std::int32_t flags = 0;
    if (!read_safe(addr, &flags)) return;
    constexpr std::uint32_t kJvmAccIsHiddenClass = 0x04000000u;
    if ((static_cast<std::uint32_t>(flags) & kJvmAccIsHiddenClass) == 0u) return;

    const std::int32_t cleared = static_cast<std::int32_t>(static_cast<std::uint32_t>(flags) & ~kJvmAccIsHiddenClass);
    noc::platform::ScopedSelfProtect auth;
    if (write_mem_safe(addr, &cleared, sizeof(cleared))) {
        flags_addr_ = addr;
        original_flags_ = flags;
        restored_flag_ = true;
        std::lock_guard<std::mutex> lock(state_mutex);
        ++metrics.hidden_unflags;
    } else {
        DWORD old_prot = 0;
        if (VirtualProtect(reinterpret_cast<LPVOID>(addr), sizeof(cleared), PAGE_READWRITE, &old_prot)) {
            std::memcpy(reinterpret_cast<void*>(addr), &cleared, sizeof(cleared));
            VirtualProtect(reinterpret_cast<LPVOID>(addr), sizeof(cleared), old_prot, &old_prot);
            flags_addr_ = addr;
            original_flags_ = flags;
            restored_flag_ = true;
            std::lock_guard<std::mutex> lock(state_mutex);
            ++metrics.hidden_unflags;
        }
    }
}

HiddenClassRetransformScope::~HiddenClassRetransformScope() {
    if (!restored_flag_ || flags_addr_ == 0) return;
    noc::platform::ScopedSelfProtect auth;
    if (!write_mem_safe(flags_addr_, &original_flags_, sizeof(original_flags_))) {
        DWORD old_prot = 0;
        if (VirtualProtect(reinterpret_cast<LPVOID>(flags_addr_), sizeof(original_flags_), PAGE_READWRITE, &old_prot)) {
            std::memcpy(reinterpret_cast<void*>(flags_addr_), &original_flags_, sizeof(original_flags_));
            VirtualProtect(reinterpret_cast<LPVOID>(flags_addr_), sizeof(original_flags_), old_prot, &old_prot);
        }
    }
}

void refresh_jni_table_baseline(JNIEnv* jni, const jniNativeInterface* active_table) {
    if (active_table == nullptr) return;
    constexpr std::size_t jni_slots = sizeof(JNINativeInterface_) / sizeof(void*);
    std::lock_guard<std::mutex> lock(state_mutex);
    if (baseline_jni_slots.size() != jni_slots) return;
    const auto* tbl = reinterpret_cast<const void* const*>(active_table);
    for (std::size_t i = 4; i < jni_slots; ++i) {
        baseline_jni_slots[i] = reinterpret_cast<std::uintptr_t>(tbl[i]);
    }
    if (jni != nullptr
            && is_readable_range(reinterpret_cast<std::uintptr_t>(jni->functions), jni_slots * sizeof(void*))) {
        baseline_jni_table = reinterpret_cast<const void* const*>(jni->functions);
    }
    metrics.jni_table_hash = fnv1a_slots(baseline_jni_slots);
}

std::size_t snapshot_smr_java_threads(SmrJavaThreadEntry* out, std::size_t max_count) {
    if (out == nullptr || max_count == 0) return 0;
    const HotSpotMetrics hs = snapshot_metrics();
    if (hs.smr_java_thread_list_addr < 0x10000
            || hs.tl_length_offset < 0 || hs.tl_threads_offset < 0
            || hs.jt_osthread_offset < 0 || hs.jt_thread_obj_offset < 0
            || hs.os_thread_id_offset < 0) {
        return 0;
    }
    std::uintptr_t list_ptr = 0;
    if (!read_safe(hs.smr_java_thread_list_addr, &list_ptr) || list_ptr < 0x10000) {
        return 0;
    }
    std::uint32_t len = 0;
    std::uintptr_t arr = 0;
    if (!read_safe(list_ptr + static_cast<std::uintptr_t>(hs.tl_length_offset), &len)
            || !read_safe(list_ptr + static_cast<std::uintptr_t>(hs.tl_threads_offset), &arr)
            || len == 0 || arr < 0x10000) {
        return 0;
    }
    const std::uint32_t capped = len > 4096U ? 4096U : len;
    const std::int64_t oop_obj_off = hs.oop_handle_obj_offset >= 0 ? hs.oop_handle_obj_offset : 0;
    std::size_t emitted = 0;
    for (std::uint32_t i = 0; i < capped && emitted < max_count; ++i) {
        std::uintptr_t jt = 0;
        if (!read_safe(arr + static_cast<std::uintptr_t>(i) * sizeof(void*), &jt) || jt < 0x10000) {
            continue;
        }
        std::int32_t terminated = 0;
        if (hs.jt_terminated_offset >= 0) {
            if (!read_safe(jt + static_cast<std::uintptr_t>(hs.jt_terminated_offset), &terminated)) {
                continue;
            }
            // HotSpot JavaThread::TerminatedTypes: _not_terminated = 0xDEAD - 2 (57003).
            if (terminated != 0 && terminated != (0xDEAD - 2)) {
                continue;
            }
            terminated = 0;
        }
        std::uintptr_t osthread = 0;
        std::uint32_t os_tid = 0;
        if (!read_safe(jt + static_cast<std::uintptr_t>(hs.jt_osthread_offset), &osthread)
                || osthread < 0x10000
                || !read_safe(osthread + static_cast<std::uintptr_t>(hs.os_thread_id_offset), &os_tid)
                || os_tid == 0) {
            continue;
        }
        std::int32_t state = 0;
        if (hs.jt_thread_state_offset >= 0) {
            read_safe(jt + static_cast<std::uintptr_t>(hs.jt_thread_state_offset), &state);
        }
        const std::uintptr_t handle_addr = jt + static_cast<std::uintptr_t>(hs.jt_thread_obj_offset)
                + static_cast<std::uintptr_t>(oop_obj_off);
        std::uintptr_t oop_slot = 0;
        std::uintptr_t oop_val = 0;
        if (!read_safe(handle_addr, &oop_slot) || oop_slot < 0x10000
                || !read_safe(oop_slot, &oop_val) || oop_val < 0x10000) {
            continue;
        }
        if (hs.heap_start != 0 && hs.heap_end > hs.heap_start
                && (oop_val < hs.heap_start || oop_val >= hs.heap_end)) {
            continue;
        }
        SmrJavaThreadEntry entry{};
        entry.java_thread = jt;
        entry.oop_slot = oop_slot;
        entry.os_tid = os_tid;
        entry.thread_state = state;
        entry.terminated = terminated;
        out[emitted++] = entry;
    }
    return emitted;
}

bool resolve_method_at_pc(JNIEnv* jni, jvmtiEnv* runtime, std::uintptr_t pc,
        std::string* owner_class_out, std::string* method_name_out, std::uintptr_t* method_ptr_out) {
    if (pc < 0x10000 || jni == nullptr || runtime == nullptr) {
        return false;
    }
    const auto hs = snapshot_metrics();
    if (hs.method_code_offset < 0 || hs.cb_code_begin_offset < 0 || hs.cb_code_end_offset < 0) {
        return false;
    }
    jint cls_count = 0;
    jclass* classes = nullptr;
    if (runtime->GetLoadedClasses(&cls_count, &classes) != JVMTI_ERROR_NONE || classes == nullptr) {
        return false;
    }
    bool found = false;
    for (int pass = 0; pass < 2 && !found; ++pass) {
        for (jint i = 0; i < cls_count && !found; ++i) {
            jclass cls = classes[i];
            if (cls == nullptr) continue;
            char* sig = nullptr;
            if (runtime->GetClassSignature(cls, &sig, nullptr) != JVMTI_ERROR_NONE || sig == nullptr) {
                continue;
            }
            const bool is_sys = (std::strncmp(sig, "Ljava/", 6) == 0
                    || std::strncmp(sig, "Ljdk/", 5) == 0
                    || std::strncmp(sig, "Lsun/", 5) == 0
                    || std::strncmp(sig, "Lscorn/noc/", 11) == 0);
            std::string cls_sig(sig);
            runtime->Deallocate(reinterpret_cast<unsigned char*>(sig));
            if (pass == 0 && is_sys) continue;
            if (pass == 1 && !is_sys) continue;

            jint m_count = 0;
            jmethodID* mids = nullptr;
            if (runtime->GetClassMethods(cls, &m_count, &mids) != JVMTI_ERROR_NONE || mids == nullptr) {
                continue;
            }
            for (jint j = 0; j < m_count; ++j) {
                const std::uintptr_t m_ptr = resolve_method_ptr_from_id(mids[j]);
                if (m_ptr == 0) continue;
                std::uintptr_t code = 0;
                if (!read_safe(m_ptr + static_cast<std::uintptr_t>(hs.method_code_offset), &code)
                        || code < 0x10000) {
                    continue;
                }
                std::uintptr_t cb_begin = 0;
                std::uintptr_t cb_end = 0;
                if (!read_safe(code + static_cast<std::uintptr_t>(hs.cb_code_begin_offset), &cb_begin)
                        || !read_safe(code + static_cast<std::uintptr_t>(hs.cb_code_end_offset), &cb_end)) {
                    continue;
                }
                if (cb_begin >= 0x10000 && cb_end > cb_begin && pc >= cb_begin && pc < cb_end) {
                    char* mname = nullptr;
                    char* msig = nullptr;
                    std::string m_out = "?";
                    if (runtime->GetMethodName(mids[j], &mname, &msig, nullptr) == JVMTI_ERROR_NONE) {
                        if (mname != nullptr) {
                            m_out = mname;
                            runtime->Deallocate(reinterpret_cast<unsigned char*>(mname));
                        }
                        if (msig != nullptr) {
                            runtime->Deallocate(reinterpret_cast<unsigned char*>(msig));
                        }
                    }
                    if (owner_class_out != nullptr) {
                        if (cls_sig.size() >= 2 && cls_sig.front() == 'L' && cls_sig.back() == ';') {
                            std::string clean = cls_sig.substr(1, cls_sig.size() - 2);
                            for (char& ch : clean) {
                                if (ch == '/') ch = '.';
                            }
                            *owner_class_out = std::move(clean);
                        } else {
                            *owner_class_out = std::move(cls_sig);
                        }
                    }
                    if (method_name_out != nullptr) *method_name_out = std::move(m_out);
                    if (method_ptr_out != nullptr) *method_ptr_out = m_ptr;
                    found = true;
                    break;
                }
            }
            runtime->Deallocate(reinterpret_cast<unsigned char*>(mids));
        }
    }
    for (jint i = 0; i < cls_count; ++i) {
        if (classes[i] != nullptr) jni->DeleteLocalRef(classes[i]);
    }
    runtime->Deallocate(reinterpret_cast<unsigned char*>(classes));
    return found;
}

}  // namespace noc::hotspot

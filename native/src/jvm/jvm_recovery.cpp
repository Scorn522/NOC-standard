#include "noc/jvm_recovery.hpp"
#include "noc/win_guard.hpp"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <vector>

namespace noc::hotspot {
namespace {

class CleanJvmImage {
public:
    bool load() {
        module_ = GetModuleHandleW(L"jvm.dll");
        if (module_ == nullptr) return false;

        std::array<wchar_t, MAX_PATH * 4> path{};
        const DWORD length = GetModuleFileNameW(module_, path.data(), static_cast<DWORD>(path.size()));
        if (length == 0 || length >= path.size()) return false;

        HANDLE file = CreateFileW(path.data(), GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) return false;

        LARGE_INTEGER size{};
        DWORD read = 0;
        bool ok = GetFileSizeEx(file, &size) != FALSE
                && size.QuadPart > static_cast<LONGLONG>(sizeof(IMAGE_DOS_HEADER))
                && static_cast<ULONGLONG>(size.QuadPart) <= std::numeric_limits<DWORD>::max();
        if (ok) {
            bytes_.resize(static_cast<std::size_t>(size.QuadPart));
            ok = ReadFile(file, bytes_.data(), static_cast<DWORD>(bytes_.size()), &read, nullptr) != FALSE
                    && static_cast<std::size_t>(read) == bytes_.size();
        }
        CloseHandle(file);
        if (!ok) return false;

        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes_.data());
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0
                || static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > bytes_.size()) {
            return false;
        }
        nt_ = reinterpret_cast<const IMAGE_NT_HEADERS64*>(bytes_.data() + dos->e_lfanew);
        if (nt_->Signature != IMAGE_NT_SIGNATURE
                || nt_->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            return false;
        }
        image_base_ = nt_->OptionalHeader.ImageBase;
        image_size_ = nt_->OptionalHeader.SizeOfImage;
        return image_size_ > 0;
    }

    HMODULE module() const { return module_; }
    unsigned char* live_base() const { return reinterpret_cast<unsigned char*>(module_); }
    ULONGLONG image_base() const { return image_base_; }
    DWORD image_size() const { return image_size_; }

    const unsigned char* raw_rva(DWORD rva, std::size_t size = 1) const {
        if (rva < nt_->OptionalHeader.SizeOfHeaders) {
            return static_cast<std::size_t>(rva) + size <= bytes_.size() ? bytes_.data() + rva : nullptr;
        }
        const IMAGE_SECTION_HEADER* section = IMAGE_FIRST_SECTION(nt_);
        for (WORD i = 0; i < nt_->FileHeader.NumberOfSections; ++i) {
            const DWORD section_size = std::max(section[i].Misc.VirtualSize, section[i].SizeOfRawData);
            if (rva < section[i].VirtualAddress || rva - section[i].VirtualAddress >= section_size) continue;
            const DWORD offset = section[i].PointerToRawData + (rva - section[i].VirtualAddress);
            if (offset < section[i].PointerToRawData || rva - section[i].VirtualAddress >= section[i].SizeOfRawData) {
                return nullptr;
            }
            return static_cast<std::size_t>(offset) + size <= bytes_.size()
                    ? bytes_.data() + offset : nullptr;
        }
        return nullptr;
    }

    bool in_image(const void* address) const {
        const auto value = reinterpret_cast<std::uintptr_t>(address);
        const auto begin = reinterpret_cast<std::uintptr_t>(live_base());
        return value >= begin && value < begin + image_size_;
    }

    bool executable_rva(DWORD rva) const {
        const IMAGE_SECTION_HEADER* section = IMAGE_FIRST_SECTION(nt_);
        for (WORD i = 0; i < nt_->FileHeader.NumberOfSections; ++i) {
            const DWORD section_size = std::max(section[i].Misc.VirtualSize, section[i].SizeOfRawData);
            if (rva >= section[i].VirtualAddress && rva - section[i].VirtualAddress < section_size) {
                return (section[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
            }
        }
        return false;
    }

    bool pointer_table_valid(DWORD rva, std::size_t slots, const std::vector<std::size_t>& required,
            std::size_t min_executable, std::size_t leading_zeroes) const {
        const unsigned char* source = raw_rva(rva, slots * sizeof(std::uint64_t));
        if (source == nullptr) return false;
        std::size_t executable = 0;
        for (std::size_t i = 0; i < slots; ++i) {
            std::uint64_t preferred = 0;
            std::memcpy(&preferred, source + i * sizeof(preferred), sizeof(preferred));
            if (i < leading_zeroes && preferred != 0) return false;
            if (preferred == 0) continue;
            if (preferred < image_base_ || preferred >= image_base_ + image_size_) return false;
            if (!executable_rva(static_cast<DWORD>(preferred - image_base_))) return false;
            ++executable;
        }
        if (executable < min_executable) return false;
        for (std::size_t idx : required) {
            if (idx >= slots) return false;
            std::uint64_t preferred = 0;
            std::memcpy(&preferred, source + idx * sizeof(preferred), sizeof(preferred));
            if (preferred < image_base_ || preferred >= image_base_ + image_size_
                    || !executable_rva(static_cast<DWORD>(preferred - image_base_))) {
                return false;
            }
        }
        return true;
    }

    DWORD find_pointer_table(std::size_t slots, const std::vector<std::size_t>& required,
            std::size_t min_executable, std::size_t leading_zeroes) const {
        const std::size_t table_size = slots * sizeof(std::uint64_t);
        const IMAGE_SECTION_HEADER* section = IMAGE_FIRST_SECTION(nt_);
        for (WORD i = 0; i < nt_->FileHeader.NumberOfSections; ++i) {
            if ((section[i].Characteristics & IMAGE_SCN_MEM_READ) == 0
                    || (section[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0
                    || section[i].SizeOfRawData < table_size) {
                continue;
            }
            for (DWORD offset = 0; offset + table_size <= section[i].SizeOfRawData; offset += sizeof(void*)) {
                const DWORD rva = section[i].VirtualAddress + offset;
                if (pointer_table_valid(rva, slots, required, min_executable, leading_zeroes)) {
                    return rva;
                }
            }
        }
        return 0;
    }

    DWORD export_rva(const char* wanted) const {
        const auto& directory = nt_->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (directory.VirtualAddress == 0 || directory.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) return 0;
        const auto* export_directory = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(
                raw_rva(directory.VirtualAddress, sizeof(IMAGE_EXPORT_DIRECTORY)));
        if (export_directory == nullptr) return 0;
        const auto* names = reinterpret_cast<const DWORD*>(
                raw_rva(export_directory->AddressOfNames, export_directory->NumberOfNames * sizeof(DWORD)));
        const auto* ordinals = reinterpret_cast<const WORD*>(
                raw_rva(export_directory->AddressOfNameOrdinals, export_directory->NumberOfNames * sizeof(WORD)));
        const auto* functions = reinterpret_cast<const DWORD*>(
                raw_rva(export_directory->AddressOfFunctions, export_directory->NumberOfFunctions * sizeof(DWORD)));
        if (names == nullptr || ordinals == nullptr || functions == nullptr) return 0;
        for (DWORD i = 0; i < export_directory->NumberOfNames; ++i) {
            const char* name = reinterpret_cast<const char*>(raw_rva(names[i]));
            if (name != nullptr && std::strcmp(name, wanted) == 0) {
                const WORD ordinal = ordinals[i];
                return ordinal < export_directory->NumberOfFunctions ? functions[ordinal] : 0;
            }
        }
        return 0;
    }

    bool preferred_to_live(std::uint64_t preferred, void*& live) const {
        if (preferred < image_base_ || preferred >= image_base_ + image_size_) return false;
        const DWORD rva = static_cast<DWORD>(preferred - image_base_);
        live = live_base() + rva;
        return true;
    }

    bool write_live(void* address, const void* data, std::size_t size) const {
        if (address == nullptr || data == nullptr || size == 0) return false;
        noc::platform::ScopedSelfProtect auth;
        DWORD old_protection = 0;
        if (!VirtualProtect(address, size, PAGE_EXECUTE_READWRITE, &old_protection)) return false;
        std::memcpy(address, data, size);
        FlushInstructionCache(GetCurrentProcess(), address, size);
        DWORD ignored = 0;
        VirtualProtect(address, size, old_protection, &ignored);
        return true;
    }

    bool restore_function(DWORD rva, void* live_address, bool* changed_out = nullptr) const {
        if (changed_out != nullptr) *changed_out = false;
        if (rva == 0 || live_address == nullptr) return false;
        DWORD end = rva + 64;
        const auto& directory = nt_->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        const auto* entries = reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(
                raw_rva(directory.VirtualAddress, directory.Size));
        const std::size_t count = directory.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
        if (entries != nullptr) {
            for (std::size_t i = 0; i < count; ++i) {
                if (rva >= entries[i].BeginAddress && rva < entries[i].EndAddress) {
                    end = entries[i].EndAddress;
                    break;
                }
            }
        }
        if (end <= rva || end - rva > 0x10000) return false;
        const unsigned char* source = raw_rva(rva, end - rva);
        if (source == nullptr) return false;

        std::vector<unsigned char> restored(source, source + (end - rva));
        apply_relocations(rva, restored.data(), restored.size());
        if (std::memcmp(live_address, restored.data(), restored.size()) == 0) {
            return true;
        }
        const bool ok = write_live(live_address, restored.data(), restored.size());
        if (ok && changed_out != nullptr) *changed_out = true;
        return ok;
    }

private:
    void apply_relocations(DWORD rva, unsigned char* data, std::size_t size) const {
        const auto& directory = nt_->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (directory.VirtualAddress == 0 || directory.Size < sizeof(IMAGE_BASE_RELOCATION)) return;
        const IMAGE_SECTION_HEADER* section = IMAGE_FIRST_SECTION(nt_);
        DWORD max_raw_avail = 0;
        for (WORD i = 0; i < nt_->FileHeader.NumberOfSections; ++i) {
            const DWORD section_size = std::max(section[i].Misc.VirtualSize, section[i].SizeOfRawData);
            if (directory.VirtualAddress >= section[i].VirtualAddress
                    && directory.VirtualAddress - section[i].VirtualAddress < section_size) {
                const DWORD rel_off = directory.VirtualAddress - section[i].VirtualAddress;
                if (rel_off < section[i].SizeOfRawData) {
                    max_raw_avail = section[i].SizeOfRawData - rel_off;
                }
                break;
            }
        }
        const std::size_t reloc_span = std::min<std::size_t>(directory.Size, max_raw_avail);
        if (reloc_span < sizeof(IMAGE_BASE_RELOCATION)) return;
        const auto* block = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(
                raw_rva(directory.VirtualAddress, reloc_span));
        if (block == nullptr) return;
        const std::intptr_t delta = static_cast<std::intptr_t>(
                reinterpret_cast<std::uintptr_t>(live_base()) - image_base_);
        std::size_t consumed = 0;
        while (consumed + sizeof(IMAGE_BASE_RELOCATION) <= reloc_span
                && block->SizeOfBlock >= sizeof(IMAGE_BASE_RELOCATION)
                && consumed + block->SizeOfBlock <= reloc_span) {
            const std::size_t entries = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
            const auto* types = reinterpret_cast<const WORD*>(block + 1);
            for (std::size_t i = 0; i < entries; ++i) {
                const WORD type = types[i] >> 12;
                const DWORD offset = types[i] & 0x0FFF;
                const DWORD target = block->VirtualAddress + offset;
                if (type == IMAGE_REL_BASED_DIR64 && target >= rva && target + sizeof(std::uint64_t) <= rva + size) {
                    auto* value = reinterpret_cast<std::uint64_t*>(data + (target - rva));
                    *value = static_cast<std::uint64_t>(static_cast<std::int64_t>(*value) + delta);
                }
            }
            consumed += block->SizeOfBlock;
            block = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(
                    reinterpret_cast<const unsigned char*>(block) + block->SizeOfBlock);
        }
    }

    HMODULE module_{nullptr};
    std::vector<unsigned char> bytes_;
    const IMAGE_NT_HEADERS64* nt_{nullptr};
    ULONGLONG image_base_{0};
    DWORD image_size_{0};
};

bool restore_pointer_table(const CleanJvmImage& image, DWORD table_rva, void** live_table,
        std::size_t slots, std::uint32_t* repairs_out) {
    if (live_table == nullptr || !image.in_image(live_table) || table_rva == 0) return false;
    const unsigned char* source = image.raw_rva(table_rva, slots * sizeof(void*));
    if (source == nullptr) return false;
    std::vector<void*> restored(slots, nullptr);
    for (std::size_t i = 0; i < slots; ++i) {
        std::uint64_t preferred = 0;
        std::memcpy(&preferred, source + i * sizeof(preferred), sizeof(preferred));
        if (preferred != 0 && !image.preferred_to_live(preferred, restored[i])) {
            return false;
        }
    }
    if (std::memcmp(live_table, restored.data(), restored.size() * sizeof(void*)) == 0) {
        return true;
    }
    const bool written = image.write_live(live_table, restored.data(), restored.size() * sizeof(void*));
    if (written && repairs_out != nullptr) ++(*repairs_out);
    return written;
}

bool restore_table_functions(const CleanJvmImage& image, DWORD table_rva,
        const std::vector<std::size_t>& indexes, std::uint32_t* repairs_out) {
    bool success = true;
    for (std::size_t index : indexes) {
        const unsigned char* source = image.raw_rva(
                table_rva + static_cast<DWORD>(index * sizeof(std::uint64_t)), sizeof(std::uint64_t));
        if (source == nullptr) return false;
        std::uint64_t preferred = 0;
        std::memcpy(&preferred, source, sizeof(preferred));
        void* live = nullptr;
        if (!image.preferred_to_live(preferred, live)) {
            success = false;
            continue;
        }
        const DWORD fn_rva = static_cast<DWORD>(preferred - image.image_base());
        bool changed = false;
        const bool ok = image.restore_function(fn_rva, live, &changed);
        if (changed && repairs_out != nullptr) ++(*repairs_out);
        success = ok && success;
    }
    return success;
}

bool quick_dispatch_looks_intact(const CleanJvmImage& image, JavaVM* vm, jvmtiEnv* env) {
    if (vm != nullptr) {
        if (vm->functions == nullptr || !image.in_image(vm->functions)) return false;
        const auto* vfns = reinterpret_cast<const void* const*>(vm->functions);
        for (std::size_t i = 3; i < 8; ++i) {
            if (!image.in_image(vfns[i])) return false;
        }
    }
    if (env != nullptr) {
        if (env->functions == nullptr || !image.in_image(env->functions)) return false;
        constexpr std::size_t kSlots = sizeof(jvmtiInterface_1_) / sizeof(void*);
        const auto* tfns = reinterpret_cast<const void* const*>(env->functions);
        for (std::size_t i = 0; i < kSlots; ++i) {
            if (tfns[i] != nullptr && !image.in_image(tfns[i])) return false;
        }
    }
    return true;
}

}  // namespace

bool recover_jvm_dispatch_from_disk(JavaVM* vm, jvmtiEnv* env, bool force_functions,
        std::uint32_t* repairs_out) {
    if (vm == nullptr && env == nullptr) return false;
    CleanJvmImage image;
    if (!image.load()) return false;

    std::uint32_t local_repairs = 0;
    bool ok = true;

    const DWORD get_vms_rva = image.export_rva("JNI_GetCreatedJavaVMs");
    auto get_vms_live = reinterpret_cast<void*>(GetProcAddress(image.module(), "JNI_GetCreatedJavaVMs"));
    if (get_vms_rva != 0 && get_vms_live != nullptr) {
        bool ch = false;
        if (!image.restore_function(get_vms_rva, get_vms_live, &ch)) ok = false;
        if (ch) ++local_repairs;
    }

    const bool quick_ok = !force_functions && quick_dispatch_looks_intact(image, vm, env);
    if (vm != nullptr) {
        constexpr std::size_t kVmSlots = sizeof(JNIInvokeInterface_) / sizeof(void*);
        const std::vector<std::size_t> vm_req{3, 4, 5, 6, 7};
        auto* table = const_cast<JNIInvokeInterface_*>(vm->functions);
        DWORD table_rva = image.in_image(table)
                ? static_cast<DWORD>(reinterpret_cast<unsigned char*>(table) - image.live_base()) : 0;
        if (table_rva == 0 || !image.pointer_table_valid(table_rva, kVmSlots, vm_req, 5, 3)) {
            table_rva = image.find_pointer_table(kVmSlots, vm_req, 5, 3);
            if (table_rva != 0) {
                table = reinterpret_cast<JNIInvokeInterface_*>(image.live_base() + table_rva);
                const JNIInvokeInterface_* replacement = table;
                if (image.write_live(&vm->functions, &replacement, sizeof(replacement))) {
                    ++local_repairs;
                } else {
                    ok = false;
                }
            } else {
                ok = false;
            }
        }
        if (table_rva != 0 && image.in_image(table)) {
            ok &= restore_pointer_table(image, table_rva, reinterpret_cast<void**>(table), kVmSlots, &local_repairs);
            if (!quick_ok || force_functions) {
                ok &= restore_table_functions(image, table_rva, vm_req, &local_repairs);
            }
        }
    }

    if (env != nullptr) {
        constexpr std::size_t kJvmtiSlots = sizeof(jvmtiInterface_1_) / sizeof(void*);
        const std::vector<std::size_t> jvmti_req{
            offsetof(jvmtiInterface_1_, SetEventNotificationMode) / sizeof(void*),
            offsetof(jvmtiInterface_1_, Allocate) / sizeof(void*),
            offsetof(jvmtiInterface_1_, Deallocate) / sizeof(void*),
            offsetof(jvmtiInterface_1_, SetBreakpoint) / sizeof(void*),
            offsetof(jvmtiInterface_1_, DisposeEnvironment) / sizeof(void*),
            offsetof(jvmtiInterface_1_, SetEventCallbacks) / sizeof(void*),
            offsetof(jvmtiInterface_1_, GetPhase) / sizeof(void*),
            offsetof(jvmtiInterface_1_, GetCapabilities) / sizeof(void*),
            offsetof(jvmtiInterface_1_, AddCapabilities) / sizeof(void*),
            offsetof(jvmtiInterface_1_, RelinquishCapabilities) / sizeof(void*),
            offsetof(jvmtiInterface_1_, RetransformClasses) / sizeof(void*),
            offsetof(jvmtiInterface_1_, RedefineClasses) / sizeof(void*),
            offsetof(jvmtiInterface_1_, GetLoadedClasses) / sizeof(void*),
            offsetof(jvmtiInterface_1_, GetClassMethods) / sizeof(void*),
            offsetof(jvmtiInterface_1_, GetMethodName) / sizeof(void*),
            offsetof(jvmtiInterface_1_, GetClassSignature) / sizeof(void*),
        };
        auto* table = const_cast<jvmtiInterface_1_*>(env->functions);
        DWORD table_rva = image.in_image(table)
                ? static_cast<DWORD>(reinterpret_cast<unsigned char*>(table) - image.live_base()) : 0;
        if (table_rva == 0 || !image.pointer_table_valid(table_rva, kJvmtiSlots, jvmti_req, 140, 1)) {
            table_rva = image.find_pointer_table(kJvmtiSlots, jvmti_req, 140, 1);
            if (table_rva != 0) {
                table = reinterpret_cast<jvmtiInterface_1_*>(image.live_base() + table_rva);
                const jvmtiInterface_1_* replacement = table;
                if (image.write_live(&env->functions, &replacement, sizeof(replacement))) {
                    ++local_repairs;
                } else {
                    ok = false;
                }
            } else {
                ok = false;
            }
        }
        if (table_rva != 0 && image.in_image(table)) {
            ok &= restore_pointer_table(image, table_rva, reinterpret_cast<void**>(table), kJvmtiSlots, &local_repairs);
            if (!quick_ok || force_functions) {
                ok &= restore_table_functions(image, table_rva, jvmti_req, &local_repairs);
            }
        }
    }

    if (repairs_out != nullptr) *repairs_out += local_repairs;
    return ok;
}

}  // namespace noc::hotspot

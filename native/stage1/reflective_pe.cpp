#include "noc/reflective_pe.hpp"

#include <cstring>
#include <vector>

namespace noc::loader {
namespace {

DWORD section_protection(DWORD characteristics) {
    const bool exec = (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
    const bool read = (characteristics & IMAGE_SCN_MEM_READ) != 0;
    const bool write = (characteristics & IMAGE_SCN_MEM_WRITE) != 0;
    if (exec) {
        if (write) return PAGE_EXECUTE_READWRITE;
        if (read) return PAGE_EXECUTE_READ;
        return PAGE_EXECUTE;
    }
    if (write) return PAGE_READWRITE;
    if (read) return PAGE_READONLY;
    return PAGE_NOACCESS;
}

void wipe_range(unsigned char* addr, std::size_t len) {
    if (addr == nullptr || len == 0) return;
    DWORD old_protect = 0;
    if (VirtualProtect(addr, len, PAGE_READWRITE, &old_protect)) {
        SecureZeroMemory(addr, len);
        DWORD ignored = 0;
        VirtualProtect(addr, len, old_protect, &ignored);
    }
}

bool apply_relocations(unsigned char* base, const IMAGE_NT_HEADERS64* nt) {
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    const auto delta = reinterpret_cast<std::int64_t>(base)
            - static_cast<std::int64_t>(nt->OptionalHeader.ImageBase);
    if (delta == 0 || dir.Size == 0) return true;
    if (dir.VirtualAddress >= nt->OptionalHeader.SizeOfImage
            || dir.Size > nt->OptionalHeader.SizeOfImage - dir.VirtualAddress) {
        return false;
    }

    std::size_t offset = 0;
    while (offset < dir.Size) {
        if (dir.Size - offset < sizeof(IMAGE_BASE_RELOCATION)) return false;
        const auto* block = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(base + dir.VirtualAddress + offset);
        if (block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || block->SizeOfBlock > dir.Size - offset) {
            return false;
        }
        const std::size_t count = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(std::uint16_t);
        const auto* entries = reinterpret_cast<const std::uint16_t*>(block + 1);
        for (std::size_t i = 0; i < count; ++i) {
            const std::uint16_t type = entries[i] >> 12;
            const std::uint16_t rva_off = entries[i] & 0x0FFFu;
            const std::size_t target_rva = static_cast<std::size_t>(block->VirtualAddress) + rva_off;
            if (type == IMAGE_REL_BASED_ABSOLUTE) continue;
            if (type == IMAGE_REL_BASED_DIR64) {
                if (target_rva + sizeof(std::uint64_t) > nt->OptionalHeader.SizeOfImage) return false;
                auto* slot = reinterpret_cast<std::uint64_t*>(base + target_rva);
                *slot = static_cast<std::uint64_t>(static_cast<std::int64_t>(*slot) + delta);
            } else if (type == IMAGE_REL_BASED_HIGHLOW) {
                if (target_rva + sizeof(std::uint32_t) > nt->OptionalHeader.SizeOfImage) return false;
                auto* slot = reinterpret_cast<std::uint32_t*>(base + target_rva);
                *slot = static_cast<std::uint32_t>(static_cast<std::int32_t>(*slot) + static_cast<std::int32_t>(delta));
            }
        }
        offset += block->SizeOfBlock;
    }
    return true;
}

bool bounded_cstr(const unsigned char* base, std::size_t image_size, std::size_t rva, const char** out) {
    if (rva >= image_size) return false;
    const auto* start = reinterpret_cast<const char*>(base + rva);
    const std::size_t limit = image_size - rva;
    for (std::size_t i = 0; i < limit; ++i) {
        if (start[i] == '\0') {
            *out = start;
            return true;
        }
    }
    return false;
}

bool resolve_imports(unsigned char* base, const IMAGE_NT_HEADERS64* nt, std::vector<HMODULE>& out_loaded) {
    const std::size_t image_size = nt->OptionalHeader.SizeOfImage;
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.Size == 0) return true;
    if (dir.VirtualAddress >= image_size || dir.Size > image_size - dir.VirtualAddress) return false;

    std::vector<HMODULE> newly_loaded;
    auto free_opened = [&]() {
        for (HMODULE h : newly_loaded) FreeLibrary(h);
    };

    const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress);
    const auto* desc_end = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(
            base + dir.VirtualAddress + dir.Size);
    while (desc + 1 <= desc_end && desc->Name != 0) {
        const char* mod_name = nullptr;
        if (!bounded_cstr(base, image_size, desc->Name, &mod_name)) {
            free_opened();
            return false;
        }
        HMODULE mod = GetModuleHandleA(mod_name);
        if (mod == nullptr) {
            mod = LoadLibraryA(mod_name);
            if (mod == nullptr) {
                free_opened();
                return false;
            }
            newly_loaded.push_back(mod);
        }

        const DWORD lookup_rva = desc->OriginalFirstThunk != 0 ? desc->OriginalFirstThunk : desc->FirstThunk;
        if (lookup_rva + sizeof(IMAGE_THUNK_DATA64) > image_size
                || desc->FirstThunk + sizeof(IMAGE_THUNK_DATA64) > image_size) {
            free_opened();
            return false;
        }
        std::size_t off = 0;
        while (lookup_rva + off + sizeof(IMAGE_THUNK_DATA64) <= image_size
                && desc->FirstThunk + off + sizeof(IMAGE_THUNK_DATA64) <= image_size) {
            const auto* lookup = reinterpret_cast<const IMAGE_THUNK_DATA64*>(base + lookup_rva + off);
            if (lookup->u1.AddressOfData == 0) break;
            auto* iat = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + desc->FirstThunk + off);
            FARPROC resolved = nullptr;
            if (IMAGE_SNAP_BY_ORDINAL64(lookup->u1.Ordinal)) {
                resolved = GetProcAddress(mod, MAKEINTRESOURCEA(IMAGE_ORDINAL64(lookup->u1.Ordinal)));
            } else {
                const auto name_rva = static_cast<std::size_t>(lookup->u1.AddressOfData);
                const char* sym_name = nullptr;
                if (name_rva + sizeof(WORD) >= image_size
                        || !bounded_cstr(base, image_size, name_rva + sizeof(WORD), &sym_name)) {
                    free_opened();
                    return false;
                }
                resolved = GetProcAddress(mod, sym_name);
            }
            if (resolved == nullptr) {
                free_opened();
                return false;
            }
            iat->u1.Function = reinterpret_cast<ULONGLONG>(resolved);
            off += sizeof(IMAGE_THUNK_DATA64);
        }
        ++desc;
    }
    out_loaded = std::move(newly_loaded);
    return true;
}

struct SectionSpan {
    DWORD rva;
    DWORD size;
    DWORD protect;
};

}  // namespace

bool map_pe_image(const unsigned char* raw_bytes, std::size_t raw_size, MappedImage& out) {
    out = {};
    if (raw_bytes == nullptr || raw_size < sizeof(IMAGE_DOS_HEADER)) return false;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw_bytes);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0
            || static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > raw_size) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw_bytes + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE
            || nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64
            || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }
    const std::size_t image_size = nt->OptionalHeader.SizeOfImage;
    const std::size_t headers_size = nt->OptionalHeader.SizeOfHeaders;
    const std::size_t sec_table_offset = static_cast<std::size_t>(dos->e_lfanew)
            + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + nt->FileHeader.SizeOfOptionalHeader;
    const std::size_t sec_table_bytes =
            static_cast<std::size_t>(nt->FileHeader.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER);
    if (sec_table_offset > raw_size || sec_table_bytes > raw_size - sec_table_offset
            || image_size < headers_size || headers_size > raw_size) {
        return false;
    }

    auto* base = static_cast<unsigned char*>(
            VirtualAlloc(nullptr, image_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (base == nullptr) return false;

    out.base = base;
    out.size = image_size;
    out.headers_size = headers_size;
    std::memcpy(base, raw_bytes, headers_size);

    const auto* sec = reinterpret_cast<const IMAGE_SECTION_HEADER*>(raw_bytes + sec_table_offset);
    std::vector<SectionSpan> spans;
    spans.reserve(nt->FileHeader.NumberOfSections);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const auto& s = sec[i];
        if (s.SizeOfRawData > 0) {
            if (static_cast<std::size_t>(s.PointerToRawData) + s.SizeOfRawData > raw_size
                    || static_cast<std::size_t>(s.VirtualAddress) + s.SizeOfRawData > image_size) {
                unmap_pe_image(out);
                return false;
            }
            std::memcpy(base + s.VirtualAddress, raw_bytes + s.PointerToRawData, s.SizeOfRawData);
        }
        const DWORD span_size = s.Misc.VirtualSize != 0 ? s.Misc.VirtualSize : s.SizeOfRawData;
        if (span_size > 0 && (s.Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0) {
            if (static_cast<std::size_t>(s.VirtualAddress) + span_size > image_size) {
                unmap_pe_image(out);
                return false;
            }
            spans.push_back({s.VirtualAddress, span_size, section_protection(s.Characteristics)});
        }
    }

    const auto* mapped_nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    out.export_rva = mapped_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    out.export_size = mapped_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;

    if (!apply_relocations(base, mapped_nt) || !resolve_imports(base, mapped_nt, out.loaded_modules)) {
        unmap_pe_image(out);
        return false;
    }

    const auto& exc_dir = mapped_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (exc_dir.Size >= sizeof(RUNTIME_FUNCTION) && exc_dir.VirtualAddress + exc_dir.Size <= image_size) {
        auto* funcs = reinterpret_cast<PRUNTIME_FUNCTION>(base + exc_dir.VirtualAddress);
        const DWORD count = exc_dir.Size / sizeof(RUNTIME_FUNCTION);
        if (RtlAddFunctionTable(funcs, count, reinterpret_cast<DWORD64>(base))) {
            out.runtime_functions = funcs;
        }
    }

    for (const auto& span : spans) {
        DWORD old_protect = 0;
        if (!VirtualProtect(base + span.rva, span.size, span.protect, &old_protect)) {
            unmap_pe_image(out);
            return false;
        }
    }
    FlushInstructionCache(GetCurrentProcess(), base, image_size);

    const auto& tls_dir = mapped_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (tls_dir.Size >= sizeof(IMAGE_TLS_DIRECTORY64) && tls_dir.VirtualAddress + tls_dir.Size <= image_size) {
        const auto* tls = reinterpret_cast<const IMAGE_TLS_DIRECTORY64*>(base + tls_dir.VirtualAddress);
        const auto img_begin = reinterpret_cast<std::uintptr_t>(base);
        const auto img_end = img_begin + image_size;
        if (tls->AddressOfCallBacks != 0
                && tls->AddressOfCallBacks >= img_begin
                && tls->AddressOfCallBacks + sizeof(PIMAGE_TLS_CALLBACK) <= img_end) {
            const auto* callbacks = reinterpret_cast<const PIMAGE_TLS_CALLBACK*>(tls->AddressOfCallBacks);
            while (reinterpret_cast<std::uintptr_t>(callbacks) + sizeof(PIMAGE_TLS_CALLBACK) <= img_end
                    && *callbacks != nullptr) {
                const auto cb_addr = reinterpret_cast<std::uintptr_t>(*callbacks);
                if (cb_addr < img_begin || cb_addr >= img_end) {
                    unmap_pe_image(out);
                    return false;
                }
                (*callbacks)(base, DLL_PROCESS_ATTACH, nullptr);
                ++callbacks;
            }
        }
    }

    if (mapped_nt->OptionalHeader.AddressOfEntryPoint != 0) {
        if (mapped_nt->OptionalHeader.AddressOfEntryPoint >= image_size) {
            unmap_pe_image(out);
            return false;
        }
        out.entry_point = base + mapped_nt->OptionalHeader.AddressOfEntryPoint;
        using DllMainFn = BOOL(WINAPI*)(HINSTANCE, DWORD, LPVOID);
        auto dll_main = reinterpret_cast<DllMainFn>(out.entry_point);
        if (!dll_main(reinterpret_cast<HINSTANCE>(base), DLL_PROCESS_ATTACH, nullptr)) {
            unmap_pe_image(out);
            return false;
        }
    }
    return true;
}

void* resolve_mapped_export(const MappedImage& image, const char* symbol_name) {
    if (image.base == nullptr || symbol_name == nullptr || image.export_size < sizeof(IMAGE_EXPORT_DIRECTORY)
            || image.export_rva >= image.size || image.export_size > image.size - image.export_rva) {
        return nullptr;
    }
    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(image.base + image.export_rva);
    if (exp->AddressOfNames >= image.size || exp->AddressOfNameOrdinals >= image.size
            || exp->AddressOfFunctions >= image.size) {
        return nullptr;
    }
    if (static_cast<std::size_t>(exp->NumberOfNames) * sizeof(DWORD) > image.size - exp->AddressOfNames
            || static_cast<std::size_t>(exp->NumberOfNames) * sizeof(WORD) > image.size - exp->AddressOfNameOrdinals
            || static_cast<std::size_t>(exp->NumberOfFunctions) * sizeof(DWORD) > image.size - exp->AddressOfFunctions) {
        return nullptr;
    }
    const auto* names = reinterpret_cast<const DWORD*>(image.base + exp->AddressOfNames);
    const auto* ordinals = reinterpret_cast<const WORD*>(image.base + exp->AddressOfNameOrdinals);
    const auto* functions = reinterpret_cast<const DWORD*>(image.base + exp->AddressOfFunctions);
    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        const char* candidate = nullptr;
        if (!bounded_cstr(image.base, image.size, names[i], &candidate)) continue;
        if (std::strcmp(candidate, symbol_name) == 0) {
            const WORD ord = ordinals[i];
            if (ord >= exp->NumberOfFunctions) return nullptr;
            const DWORD rva = functions[ord];
            if (rva >= image.export_rva && rva < image.export_rva + image.export_size) return nullptr;
            if (rva < image.size) return image.base + rva;
            return nullptr;
        }
    }
    return nullptr;
}

void scrub_pe_metadata(const MappedImage& image) {
    if (image.base == nullptr) return;
    auto bounded_cstr_size = [](const unsigned char* s, std::size_t max_len) -> std::size_t {
        std::size_t len = 0;
        while (len < max_len && s[len] != '\0') {
            ++len;
        }
        return (len < max_len) ? (len + 1) : max_len;
    };
    if (image.export_size >= sizeof(IMAGE_EXPORT_DIRECTORY)
            && image.export_rva + image.export_size <= image.size) {
        auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(image.base + image.export_rva);
        const DWORD num_names = exp->NumberOfNames;
        if (exp->Name != 0 && exp->Name < image.size) {
            auto* dll_name = image.base + exp->Name;
            wipe_range(dll_name, bounded_cstr_size(dll_name, image.size - exp->Name));
        }
        if (exp->AddressOfNames < image.size
                && static_cast<std::size_t>(num_names) <= (image.size - exp->AddressOfNames) / sizeof(DWORD)) {
            const auto* names = reinterpret_cast<const DWORD*>(image.base + exp->AddressOfNames);
            for (DWORD i = 0; i < num_names; ++i) {
                const DWORD name_rva = names[i];
                if (name_rva != 0 && name_rva < image.size) {
                    auto* sym = image.base + name_rva;
                    wipe_range(sym, bounded_cstr_size(sym, image.size - name_rva));
                }
            }
        }
        wipe_range(image.base + image.export_rva, image.export_size);
    }
    wipe_range(image.base, image.headers_size);
}

void unmap_pe_image(MappedImage& image) {
    if (image.runtime_functions != nullptr) {
        RtlDeleteFunctionTable(image.runtime_functions);
        image.runtime_functions = nullptr;
    }
    for (auto it = image.loaded_modules.rbegin(); it != image.loaded_modules.rend(); ++it) {
        if (*it != nullptr) FreeLibrary(*it);
    }
    image.loaded_modules.clear();
    if (image.base != nullptr) {
        VirtualFree(image.base, 0, MEM_RELEASE);
        image.base = nullptr;
    }
    image.size = 0;
    image.headers_size = 0;
    image.export_rva = 0;
    image.export_size = 0;
    image.entry_point = nullptr;
}

}  // namespace noc::loader

#pragma once

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace noc::loader {

struct MappedImage {
    unsigned char* base = nullptr;
    std::size_t size = 0;
    std::size_t headers_size = 0;
    std::uint32_t export_rva = 0;
    std::uint32_t export_size = 0;
    PRUNTIME_FUNCTION runtime_functions = nullptr;
    void* entry_point = nullptr;
    std::vector<HMODULE> loaded_modules;
};

bool map_pe_image(const unsigned char* raw_bytes, std::size_t raw_size, MappedImage& out);
void* resolve_mapped_export(const MappedImage& image, const char* symbol_name);
void scrub_pe_metadata(const MappedImage& image);
void unmap_pe_image(MappedImage& image);

}  // namespace noc::loader

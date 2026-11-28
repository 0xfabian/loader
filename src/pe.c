#define _GNU_SOURCE

#include <sys/mman.h>
#include <inttypes.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>

#include "pe_internal.h"

#define PE_DOS_HEADER_MIN 64u
#define PE_COFF_HEADER_SIZE 20u
#define PE_SECTION_HEADER_SIZE 40u
#define PE_DIRECTORY_COUNT 16u
#define PE_IMPORT_DIRECTORY 1u
#define PE_DELAY_IMPORT_DIRECTORY 13u
#define PE_MAX_IMPORTS 2000000u

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8);
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p)
{
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static bool range_ok(uint64_t offset, uint64_t length, uint64_t total)
{
    /* Subtraction avoids overflow in offset + length. */
    return offset <= total && length <= total - offset;
}

static bool file_slice(const struct pe_file *pe,
                       uint64_t offset,
                       size_t length,
                       const uint8_t **out,
                       struct tiny_err *err)
{
    if (!range_ok(offset, length, pe->file_size)) {
        tiny_err_set(err, "file range [0x%" PRIx64 ", +0x%zx) exceeds file size 0x%zx", offset, length, pe->file_size);
        return false;
    }

    *out = pe->bytes + (size_t)offset;

    return true;
}

static char *copy_c_string(const uint8_t *p, size_t available, struct tiny_err *err)
{
    const uint8_t *end = memchr(p, 0, available);

    if (end == NULL) {
        tiny_err_set(err, "unterminated string in PE data");
        return NULL;
    }

    size_t length = (size_t)(end - p);
    char *copy = malloc(length + 1);

    if (copy == NULL) {
        tiny_err_set(err, "out of memory copying PE string");
        return NULL;
    }

    memcpy(copy, p, length);
    copy[length] = '\0';

    return copy;
}

static bool pe_file_rva_view_impl(const struct pe_file *pe,
                                  uint32_t rva,
                                  size_t requested,
                                  struct pe_rva_view *view,
                                  struct tiny_err *err)
{
    memset(view, 0, sizeof(*view));

    if (rva >= pe->info.image_size) {
        tiny_err_set(err, "RVA 0x%08" PRIx32 " is outside image size 0x%08" PRIx32, rva, pe->info.image_size);
        return false;
    }

    if (rva < pe->info.headers_size) {
        uint64_t available = (uint64_t)pe->info.headers_size - rva;

        if (available > pe->file_size - (rva < pe->file_size ? rva : pe->file_size))
            available = pe->file_size > rva ? pe->file_size - rva : 0;

        if (requested > available) {
            tiny_err_set(err, "RVA 0x%08" PRIx32 " header range is truncated", rva);
            return false;
        }

        view->ptr = pe->bytes + rva;
        view->available = (size_t)available;
        view->file_backed = true;
        view->section_name = "<headers>";
        return true;
    }

    for (size_t i = 0; i < pe->section_count; ++i) {
        const struct pe_section *section = &pe->sections[i];

        /*
         * Raw data can be larger than VirtualSize because of file alignment;
         * conversely, VirtualSize can include loader-created zero-fill.
         */
        uint64_t span = section->virtual_size;

        if (span < section->raw_size)
            span = section->raw_size;

        uint64_t begin = section->virtual_address;
        uint64_t end = begin + span;

        if ((uint64_t)rva < begin || (uint64_t)rva >= end)
            continue;

        uint64_t delta = (uint64_t)rva - begin;
        uint64_t virtual_available = span - delta;

        if (delta >= section->raw_size) {
            if (requested > virtual_available) {
                tiny_err_set(err, "RVA 0x%08" PRIx32 " points into zero-fill; requested bytes exceed section", rva);
                return false;
            }

            view->available = (size_t)virtual_available;
            view->file_backed = false;
            view->section_name = section->name;
            return true;
        }

        uint64_t raw_available = (uint64_t)section->raw_size - delta;
        uint64_t file_offset = (uint64_t)section->raw_offset + delta;

        if (file_offset >= pe->file_size)
            raw_available = 0;
        else if (raw_available > pe->file_size - file_offset)
            raw_available = pe->file_size - file_offset;

        if (requested > raw_available) {
            tiny_err_set(err, "RVA 0x%08" PRIx32 " file-backed range is truncated", rva);
            return false;
        }

        view->ptr = pe->bytes + (size_t)file_offset;
        view->available = (size_t)raw_available;
        view->file_backed = true;
        view->section_name = section->name;
        return true;
    }

    tiny_err_set(err, "RVA 0x%08" PRIx32 " is not covered by headers or a section", rva);

    return false;
}

int pe_file_rva_view(const struct pe_file *pe,
                     uint32_t rva,
                     size_t requested,
                     struct pe_rva_view *view,
                     struct tiny_err *err)
{
    if (pe == NULL || view == NULL) {
        tiny_err_set(err, "PE object and RVA view output are required");
        return -1;
    }

    return pe_file_rva_view_impl(pe, rva, requested, view, err) ? 0 : -1;
}

int pe_file_rva_to_file_offset(const struct pe_file *pe, uint32_t rva, uint64_t *offset, struct tiny_err *err)
{
    if (pe == NULL || offset == NULL) {
        tiny_err_set(err, "PE object and file-offset output are required");
        return -1;
    }

    if (rva < pe->info.headers_size && rva < pe->file_size) {
        *offset = rva;
        return 0;
    }

    for (size_t i = 0; i < pe->section_count; ++i) {
        const struct pe_section *section = &pe->sections[i];
        uint64_t delta = (uint64_t)rva - section->virtual_address;

        if (rva >= section->virtual_address && delta < section->raw_size) {
            uint64_t result = (uint64_t)section->raw_offset + delta;

            if (!range_ok(result, 1, pe->file_size))
                break;

            *offset = result;
            return 0;
        }
    }

    tiny_err_set(err, "RVA 0x%08" PRIx32 " has no corresponding file byte", rva);

    return -1;
}

static bool read_rva(const struct pe_file *pe, uint32_t rva, size_t size, const uint8_t **out, struct tiny_err *err)
{
    struct pe_rva_view view;

    if (!pe_file_rva_view_impl(pe, rva, size, &view, err))
        return false;

    if (!view.file_backed || view.ptr == NULL) {
        tiny_err_set(err, "RVA 0x%08" PRIx32 " is virtual zero-fill, not file data", rva);
        return false;
    }

    *out = view.ptr;

    return true;
}

uint32_t pe_file_export_rva(const struct pe_file *pe, const char *name, size_t size)
{
    struct pe_directory dir = pe_file_directory(pe, 0);
    const uint8_t *header, *functions, *names, *ordinals;

    if (name == NULL || size == 0 || dir.rva == 0 || dir.size < 40 || !read_rva(pe, dir.rva, 40, &header, NULL))
        return 0;

    size_t function_count = rd32(header + 20);
    size_t name_count = rd32(header + 24);
    size_t name_size = strlen(name) + 1;

    if (!read_rva(pe, rd32(header + 28), function_count * 4, &functions, NULL) ||
        !read_rva(pe, rd32(header + 32), name_count * 4, &names, NULL) ||
        !read_rva(pe, rd32(header + 36), name_count * 2, &ordinals, NULL))
        return 0;

    for (size_t i = 0; i < name_count; ++i) {
        const uint8_t *candidate;

        if (!read_rva(pe, rd32(names + i * 4), name_size, &candidate, NULL) || memcmp(candidate, name, name_size) != 0)
            continue;

        uint16_t index = rd16(ordinals + i * 2);

        if (index >= function_count)
            return 0;

        uint32_t rva = rd32(functions + index * 4);
        struct pe_rva_view view;

        /* An address inside the export directory names a forwarded export. */
        if (rva == 0 || (rva >= dir.rva && rva - dir.rva < dir.size))
            return 0;

        return pe_file_rva_view(pe, rva, size, &view, NULL) == 0 ? rva : 0;
    }

    return 0;
}

static char *string_at_rva(const struct pe_file *pe, uint32_t rva, struct tiny_err *err)
{
    struct pe_rva_view view;

    if (!pe_file_rva_view_impl(pe, rva, 1, &view, err))
        return NULL;

    if (!view.file_backed || view.ptr == NULL) {
        tiny_err_set(err, "string RVA 0x%08" PRIx32 " is not file-backed", rva);
        return NULL;
    }

    return copy_c_string(view.ptr, view.available, err);
}

static bool append_import(struct pe_file *pe, struct pe_import_owned *item, struct tiny_err *err)
{
    if (pe->import_count >= PE_MAX_IMPORTS) {
        tiny_err_set(err, "import count exceeds safety limit (%u)", PE_MAX_IMPORTS);
        return false;
    }

    if (pe->import_count == pe->import_capacity) {
        size_t new_capacity = pe->import_capacity ? pe->import_capacity * 2 : 64;

        if (new_capacity < pe->import_capacity || new_capacity > PE_MAX_IMPORTS)
            new_capacity = PE_MAX_IMPORTS;

        if (new_capacity > SIZE_MAX / sizeof(*pe->imports)) {
            tiny_err_set(err, "import table allocation size overflows size_t");
            return false;
        }

        struct pe_import_owned *next = realloc(pe->imports, new_capacity * sizeof(*pe->imports));

        if (next == NULL) {
            tiny_err_set(err, "out of memory growing import table");
            return false;
        }

        pe->imports = next;
        pe->import_capacity = new_capacity;
    }

    pe->imports[pe->import_count++] = *item;
    memset(item, 0, sizeof(*item));

    return true;
}

static bool parse_thunks(struct pe_file *pe,
                         const char *dll_name,
                         uint32_t lookup_rva,
                         uint32_t iat_rva,
                         bool lookup_from_iat,
                         bool delay_loaded,
                         struct tiny_err *err)
{
    if (lookup_rva == 0 || iat_rva == 0) {
        tiny_err_set(err, "import descriptor has a zero lookup or IAT RVA");
        return false;
    }

    const uint64_t ordinal_flag = UINT64_C(1) << 63;
    uint64_t count = 0;

    for (;;) {
        if (++count > PE_MAX_IMPORTS) {
            tiny_err_set(err, "thunk table exceeded safety limit");
            return false;
        }

        uint64_t lookup_pos = (uint64_t)lookup_rva + (count - 1) * 8;
        uint64_t iat_pos = (uint64_t)iat_rva + (count - 1) * 8;

        if (lookup_pos > UINT32_MAX || iat_pos > UINT32_MAX) {
            tiny_err_set(err, "thunk table RVA overflow");
            return false;
        }

        if (iat_pos > pe->info.image_size || 8 > pe->info.image_size - iat_pos) {
            tiny_err_set(err, "IAT slot RVA 0x%llx exceeds SizeOfImage", (unsigned long long)iat_pos);
            return false;
        }

        struct pe_rva_view iat_view;

        if (!pe_file_rva_view_impl(pe, (uint32_t)iat_pos, 8, &iat_view, err))
            return false;

        const uint8_t *lookup;

        if (!read_rva(pe, (uint32_t)lookup_pos, 8, &lookup, err))
            return false;

        uint64_t thunk = rd64(lookup);

        if (thunk == 0)
            return true;

        struct pe_import_owned item = {0};

        item.dll_name = strdup(dll_name);
        item.iat_rva = (uint32_t)iat_pos;
        item.delay_loaded = delay_loaded;

        if (item.dll_name == NULL) {
            tiny_err_set(err, "out of memory copying import DLL name");
            return false;
        }

        if ((thunk & ordinal_flag) != 0) {
            item.by_ordinal = true;
            item.ordinal = (uint16_t)(thunk & 0xffff);
        } else {
            if (thunk > UINT32_MAX) {
                free(item.dll_name);

                if (lookup_from_iat)
                    tiny_err_set(err, "bound IAT has no OriginalFirstThunk; raw import names cannot be recovered safely");
                else
                    tiny_err_set(err, "import-by-name RVA exceeds PE32+ RVA range");

                return false;
            }

            const uint8_t *hint_name;

            if (!read_rva(pe, (uint32_t)thunk, 2, &hint_name, err)) {
                free(item.dll_name);
                return false;
            }

            item.hint = rd16(hint_name);

            uint64_t name_rva64 = thunk + 2;

            if (name_rva64 > UINT32_MAX) {
                free(item.dll_name);
                tiny_err_set(err, "import name RVA overflow");
                return false;
            }

            item.symbol_name = string_at_rva(pe, (uint32_t)name_rva64, err);

            if (item.symbol_name == NULL) {
                free(item.dll_name);
                return false;
            }
        }

        if (!append_import(pe, &item, err)) {
            free(item.dll_name);
            free(item.symbol_name);
            return false;
        }
    }
}

static bool parse_import_directory(struct pe_file *pe, bool delay_loaded, struct tiny_err *err)
{
    size_t dir_index = delay_loaded ? PE_DELAY_IMPORT_DIRECTORY : PE_IMPORT_DIRECTORY;
    struct pe_directory dir = pe->directories[dir_index];

    if (dir.rva == 0 || dir.size == 0)
        return true;

    size_t descriptor_size = delay_loaded ? 32 : 20;
    uint64_t max_descriptors = dir.size / descriptor_size;

    if (max_descriptors > PE_MAX_IMPORTS)
        max_descriptors = PE_MAX_IMPORTS;

    bool saw_terminator = false;

    for (uint64_t i = 0; i < max_descriptors; ++i) {
        uint64_t rva64 = (uint64_t)dir.rva + i * descriptor_size;

        if (rva64 > UINT32_MAX) {
            tiny_err_set(err, "import descriptor RVA overflow");
            return false;
        }

        const uint8_t *p;

        if (!read_rva(pe, (uint32_t)rva64, descriptor_size, &p, err))
            return false;

        uint32_t lookup_rva, name_rva, iat_rva;

        if (!delay_loaded) {
            lookup_rva = rd32(p);
            name_rva = rd32(p + 12);
            iat_rva = rd32(p + 16);

            if (lookup_rva == 0 && name_rva == 0 && iat_rva == 0) {
                saw_terminator = true;
                break;
            }
        } else {
            uint32_t attrs = rd32(p);

            name_rva = rd32(p + 4);
            iat_rva = rd32(p + 12);
            lookup_rva = rd32(p + 16);

            if (attrs == 0 && name_rva == 0 && iat_rva == 0 && lookup_rva == 0) {
                saw_terminator = true;
                break;
            }

            /*
             * Delay descriptors with dlattrRva clear store VAs, not RVAs.
             * Normalize once here so the rest of the parser only handles RVAs.
             */

            if ((attrs & 1u) == 0) {
                uint64_t name_va = name_rva;
                uint64_t iat_va = iat_rva;
                uint64_t lookup_va = lookup_rva;

                if (name_va < pe->info.image_base || iat_va < pe->info.image_base || lookup_va < pe->info.image_base || name_va - pe->info.image_base > UINT32_MAX || iat_va - pe->info.image_base > UINT32_MAX || lookup_va - pe->info.image_base > UINT32_MAX) {
                    tiny_err_set(err, "delay import VA cannot be represented as image RVA");
                    return false;
                }

                name_rva = (uint32_t)(name_va - pe->info.image_base);
                iat_rva = (uint32_t)(iat_va - pe->info.image_base);
                lookup_rva = (uint32_t)(lookup_va - pe->info.image_base);
            }
        }

        char *dll_name = string_at_rva(pe, name_rva, err);

        if (dll_name == NULL)
            return false;

        bool lookup_from_iat = lookup_rva == 0;
        uint32_t lookup_table_rva = lookup_from_iat ? iat_rva : lookup_rva;
        bool ok = parse_thunks(pe, dll_name, lookup_table_rva, iat_rva, lookup_from_iat, delay_loaded, err);

        free(dll_name);

        if (!ok)
            return false;
    }

    if (!saw_terminator) {
        tiny_err_set(err, "%s import directory has no terminator within declared size", delay_loaded ? "delay" : "normal");
        return false;
    }

    return true;
}

static bool parse_imports(struct pe_file *pe, struct tiny_err *err)
{
    if (!parse_import_directory(pe, false, err))
        return false;

    return parse_import_directory(pe, true, err);
}

static bool parse_headers(struct pe_file *pe, struct tiny_err *err)
{
    const uint8_t *dos;

    if (!file_slice(pe, 0, PE_DOS_HEADER_MIN, &dos, err))
        return false;

    if (rd16(dos) != 0x5a4d) {
        tiny_err_set(err, "missing MZ DOS signature");
        return false;
    }

    uint32_t pe_offset = rd32(dos + 0x3c);

    if (pe_offset < PE_DOS_HEADER_MIN) {
        tiny_err_set(err, "e_lfanew 0x%08" PRIx32 " points inside DOS header", pe_offset);
        return false;
    }

    const uint8_t *sig;

    if (!file_slice(pe, pe_offset, 4 + PE_COFF_HEADER_SIZE, &sig, err))
        return false;

    if (rd32(sig) != 0x00004550) {
        tiny_err_set(err, "missing PE signature at file offset 0x%08" PRIx32, pe_offset);
        return false;
    }

    const uint8_t *coff = sig + 4;

    uint16_t number_of_sections = rd16(coff + 2);
    uint16_t optional_size = rd16(coff + 16);

    pe->info.machine = rd16(coff);
    pe->info.timestamp = rd32(coff + 4);

    pe->info.characteristics = rd16(coff + 18);

    if (number_of_sections == 0 || number_of_sections > 4096) {
        tiny_err_set(err, "implausible section count %u", number_of_sections);
        return false;
    }

    uint64_t optional_offset = (uint64_t)pe_offset + 4 + PE_COFF_HEADER_SIZE;
    const uint8_t *opt;

    if (!file_slice(pe, optional_offset, optional_size, &opt, err))
        return false;

    if (optional_size < 112) {
        tiny_err_set(err, "optional header is too small (%u bytes)", optional_size);
        return false;
    }

    pe->info.optional_magic = rd16(opt);

    if (pe->info.optional_magic != 0x20b) {
        tiny_err_set(err, "expected PE32+ optional header (magic 0x20b), found 0x%04x", pe->info.optional_magic);
        return false;
    }

    pe->info.entry_rva = rd32(opt + 16);
    pe->info.image_base = rd64(opt + 24);
    pe->info.section_alignment = rd32(opt + 32);
    pe->info.file_alignment = rd32(opt + 36);
    pe->info.image_size = rd32(opt + 56);
    pe->info.headers_size = rd32(opt + 60);
    pe->info.checksum = rd32(opt + 64);
    pe->info.subsystem = rd16(opt + 68);
    pe->info.dll_characteristics = rd16(opt + 70);
    pe->info.number_of_rva_and_sizes = rd32(opt + 108);

    if (pe->info.image_size == 0 || pe->info.headers_size == 0 || pe->info.headers_size > pe->file_size || pe->info.headers_size > pe->info.image_size) {
        tiny_err_set(err, "invalid SizeOfImage or SizeOfHeaders");
        return false;
    }

    if (pe->info.image_base > UINT64_MAX - pe->info.image_size) {
        tiny_err_set(err, "preferred image base plus SizeOfImage overflows 64-bit VA space");
        return false;
    }

    if (pe->info.section_alignment == 0 || pe->info.file_alignment == 0) {
        tiny_err_set(err, "zero section/file alignment is invalid");
        return false;
    }

    if (pe->info.entry_rva >= pe->info.image_size) {
        tiny_err_set(err, "entry RVA 0x%08" PRIx32 " lies outside image", pe->info.entry_rva);
        return false;
    }

    uint32_t directory_count = pe->info.number_of_rva_and_sizes;

    if (directory_count > PE_DIRECTORY_COUNT)
        directory_count = PE_DIRECTORY_COUNT;

    uint64_t directory_bytes = (uint64_t)directory_count * 8;

    if (112 + directory_bytes > optional_size) {
        tiny_err_set(err, "data directory array exceeds optional header size");
        return false;
    }

    for (uint32_t i = 0; i < directory_count; ++i) {
        pe->directories[i].rva = rd32(opt + 112 + i * 8);
        pe->directories[i].size = rd32(opt + 116 + i * 8);

        if ((pe->directories[i].rva == 0) != (pe->directories[i].size == 0)) {
            tiny_err_set(err, "%s directory has only one of RVA/size set", pe_directory_name(i));
            return false;
        }

        /* IMAGE_DIRECTORY_ENTRY_SECURITY uses a file offset, not an RVA. */

        if (i != 4 && pe->directories[i].rva != 0 && (uint64_t)pe->directories[i].rva + pe->directories[i].size > pe->info.image_size) {
            tiny_err_set(err, "%s directory exceeds SizeOfImage", pe_directory_name(i));
            return false;
        }

        if (i == 4 && pe->directories[i].rva != 0 && !range_ok(pe->directories[i].rva, pe->directories[i].size, pe->file_size)) {
            tiny_err_set(err, "security/certificate directory exceeds file size");
            return false;
        }
    }

    uint64_t section_table_offset = optional_offset + optional_size;
    uint64_t table_size = (uint64_t)number_of_sections * PE_SECTION_HEADER_SIZE;
    const uint8_t *table;

    if (!file_slice(pe, section_table_offset, (size_t)table_size, &table, err))
        return false;

    pe->sections = calloc(number_of_sections, sizeof(*pe->sections));

    if (pe->sections == NULL) {
        tiny_err_set(err, "out of memory allocating section table");
        return false;
    }

    pe->section_count = number_of_sections;
    for (size_t i = 0; i < pe->section_count; ++i) {
        const uint8_t *sh = table + i * PE_SECTION_HEADER_SIZE;
        struct pe_section *section = &pe->sections[i];

        memcpy(section->name, sh, 8);
        section->name[8] = '\0';
        section->virtual_size = rd32(sh + 8);
        section->virtual_address = rd32(sh + 12);
        section->raw_size = rd32(sh + 16);
        section->raw_offset = rd32(sh + 20);
        section->characteristics = rd32(sh + 36);

        uint64_t mapped_span = section->virtual_size;

        if (mapped_span < section->raw_size)
            mapped_span = section->raw_size;

        if ((uint64_t)section->virtual_address + mapped_span > pe->info.image_size) {
            tiny_err_set(err, "section %s extends beyond SizeOfImage", section->name);
            return false;
        }

        if (!range_ok(section->raw_offset, section->raw_size, pe->file_size)) {
            tiny_err_set(err, "section %s raw range exceeds file size", section->name);
            return false;
        }

        if (mapped_span && section->virtual_address < pe->info.headers_size) {
            tiny_err_set(err, "section %s overlaps the mapped headers", section->name);
            return false;
        }
    }

    /*
     * Overlapping virtual sections make an RVA resolve to multiple file
     * ranges. Reject that ambiguity instead of silently preferring table order.
     */
    for (size_t i = 0; i < pe->section_count; ++i) {
        const struct pe_section *left = &pe->sections[i];
        uint64_t left_span = left->virtual_size > left->raw_size ? left->virtual_size : left->raw_size;
        uint64_t left_end = (uint64_t)left->virtual_address + left_span;

        for (size_t j = i + 1; j < pe->section_count; ++j) {
            const struct pe_section *right = &pe->sections[j];
            uint64_t right_span = right->virtual_size > right->raw_size ? right->virtual_size : right->raw_size;
            uint64_t right_end = (uint64_t)right->virtual_address + right_span;

            if (left_span && right_span && left->virtual_address < right_end && right->virtual_address < left_end) {
                tiny_err_set(err, "sections %s and %s overlap in virtual address space", left->name, right->name);
                return false;
            }
        }
    }

    return true;
}

int pe_file_open(struct pe_file **out, const char *path, struct tiny_err *err)
{
    if (out != NULL)
        *out = NULL;

    if (out == NULL || path == NULL) {
        tiny_err_set(err, "output object and input path are required");
        return -1;
    }
    struct pe_file *pe = calloc(1, sizeof(*pe));

    if (pe == NULL) {
        tiny_err_set(err, "out of memory allocating parser state");
        return -1;
    }

    pe->fd = open(path, O_RDONLY | O_CLOEXEC);

    if (pe->fd < 0) {
        tiny_err_set(err, "cannot open '%s': %s", path, strerror(errno));
        pe_file_close(pe);
        return -1;
    }

    struct stat st;

    if (fstat(pe->fd, &st) != 0) {
        tiny_err_set(err, "cannot stat '%s': %s", path, strerror(errno));
        pe_file_close(pe);
        return -1;
    }

    if (st.st_size <= 0) {
        tiny_err_set(err, "file '%s' is empty", path);
        pe_file_close(pe);
        return -1;
    }

    if ((uintmax_t)st.st_size > SIZE_MAX) {
        tiny_err_set(err, "file is too large for this process to map");
        pe_file_close(pe);
        return -1;
    }

    pe->file_size = (size_t)st.st_size;
    void *mapping = mmap(NULL, pe->file_size, PROT_READ, MAP_PRIVATE, pe->fd, 0);

    if (mapping == MAP_FAILED) {
        tiny_err_set(err, "cannot map '%s' read-only: %s", path, strerror(errno));
        pe_file_close(pe);
        return -1;
    }

    pe->bytes = mapping;
    pe->path = strdup(path);

    if (pe->path == NULL) {
        tiny_err_set(err, "out of memory copying input path");
        pe_file_close(pe);
        return -1;
    }

    if (!parse_headers(pe, err) || !parse_imports(pe, err)) {
        pe_file_close(pe);
        return -1;
    }

    *out = pe;

    return 0;
}

void pe_file_close(struct pe_file *pe)
{
    if (pe == NULL)
        return;

    for (size_t i = 0; i < pe->import_count; ++i) {
        free(pe->imports[i].dll_name);
        free(pe->imports[i].symbol_name);
    }

    free(pe->imports);
    free(pe->sections);
    free(pe->path);

    if (pe->bytes != NULL && pe->bytes != MAP_FAILED)
        (void)munmap((void *)pe->bytes, pe->file_size);

    if (pe->fd >= 0)
        (void)close(pe->fd);

    free(pe);
}

const char *pe_file_path(const struct pe_file *pe)
{
    return pe != NULL ? pe->path : NULL;
}

const struct pe_image_info *pe_file_info(const struct pe_file *pe)
{
    return pe != NULL ? &pe->info : NULL;
}

size_t pe_file_section_count(const struct pe_file *pe)
{
    return pe ? pe->section_count : 0;
}

int pe_file_section(const struct pe_file *pe, size_t index, struct pe_section *out)
{
    if (pe == NULL || out == NULL || index >= pe->section_count)
        return -1;

    *out = pe->sections[index];

    return 0;
}

struct pe_directory pe_file_directory(const struct pe_file *pe, size_t index)
{
    struct pe_directory empty = {0};

    if (pe == NULL || index >= PE_DIRECTORY_COUNT)
        return empty;

    return pe->directories[index];
}

size_t pe_file_import_count(const struct pe_file *pe)
{
    return pe ? pe->import_count : 0;
}

int pe_file_import(const struct pe_file *pe, size_t index, struct pe_import *out)
{
    if (pe == NULL || out == NULL || index >= pe->import_count)
        return -1;

    const struct pe_import_owned *item = &pe->imports[index];

    out->dll_name = item->dll_name;
    out->symbol_name = item->symbol_name;
    out->hint = item->hint;
    out->ordinal = item->ordinal;
    out->iat_rva = item->iat_rva;
    out->by_ordinal = item->by_ordinal;
    out->delay_loaded = item->delay_loaded;

    return 0;
}

int pe_file_copy_headers(const struct pe_file *pe, void *dst, size_t dst_size, struct tiny_err *err)
{
    if (pe == NULL || dst == NULL || dst_size < pe->info.headers_size) {
        tiny_err_set(err, "header destination is smaller than SizeOfHeaders");
        return -1;
    }

    memcpy(dst, pe->bytes, pe->info.headers_size);

    return 0;
}

int pe_file_copy_section_raw(const struct pe_file *pe,
                             size_t section_index,
                             void *dst,
                             size_t dst_size,
                             struct tiny_err *err)
{
    if (pe == NULL || section_index >= pe->section_count || dst == NULL) {
        tiny_err_set(err, "invalid section copy request");
        return -1;
    }

    const struct pe_section *section = &pe->sections[section_index];

    if (dst_size < section->raw_size) {
        tiny_err_set(err, "destination is too small for section %s raw data", section->name);
        return -1;
    }

    memcpy(dst, pe->bytes + section->raw_offset, section->raw_size);

    return 0;
}

const char *pe_machine_name(uint16_t machine)
{
    switch (machine) {
    case 0x8664:
        return "AMD64/x86-64";
    case 0xaa64:
        return "ARM64";
    case 0x14c:
        return "i386";
    default:
        return "unknown";
    }
}

const char *pe_subsystem_name(uint16_t subsystem)
{
    switch (subsystem) {
    case 1:
        return "Native";
    case 2:
        return "Windows GUI";
    case 3:
        return "Windows CUI";
    case 10:
        return "EFI application";
    case 14:
        return "Xbox";
    default:
        return "unknown";
    }
}

const char *pe_directory_name(size_t index)
{
    static const char *const names[PE_DIRECTORY_COUNT] = {
        "export", "import", "resource", "exception", "security", "base-reloc", "debug", "architecture",
        "globalptr", "tls", "load-config", "bound-import", "iat", "delay-import", "clr", "reserved"};

    return index < PE_DIRECTORY_COUNT ? names[index] : "unknown";
}

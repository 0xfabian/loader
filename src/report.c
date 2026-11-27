#include <inttypes.h>
#include <stdio.h>

#include "report.h"
#include "image.h"
#include "misc.h"

static const char *color(bool enabled, const char *sequence)
{
    return enabled ? sequence : "";
}

static void section_flags(uint32_t flags, char out[5])
{
    out[0] = (flags & 0x40000000u) ? 'R' : '-';
    out[1] = (flags & 0x80000000u) ? 'W' : '-';
    out[2] = (flags & 0x20000000u) ? 'X' : '-';
    out[3] = (flags & 0x00000020u) ? 'C' : '-';
    out[4] = '\0';
}

int report_pe_summary(const struct pe_file *pe, const struct report_options *options, struct tiny_error *error)
{
    if (pe == NULL) {
        tiny_error_set(error, "cannot report a NULL PE object");
        return -1;
    }

    const struct report_options plain = {.color = false, .import_limit = 200};

    if (options == NULL)
        options = &plain;

    const struct pe_image_info *info = pe_file_info(pe);

    if (info == NULL) {
        tiny_error_set(error, "parsed PE object has no image metadata");
        return -1;
    }

    uint64_t entry_offset;
    struct tiny_error map_error = {{0}};
    bool entry_has_file_byte = pe_file_rva_to_file_offset(pe, info->entry_rva, &entry_offset, &map_error) == 0;
    uint64_t entry_va = info->image_base + info->entry_rva;

    printf("%sPE image%s  %s\n", color(options->color, "\033[1;36m"), color(options->color, "\033[0m"), pe_file_path(pe));
    printf("  Format:              PE32+ (0x%04x)\n", info->optional_magic);
    printf("  Machine:             %s (0x%04x)\n", pe_machine_name(info->machine), info->machine);
    printf("  Subsystem:           %s (%u)\n", pe_subsystem_name(info->subsystem), info->subsystem);
    printf("  Timestamp:           0x%08" PRIx32 "\n", info->timestamp);
    printf("  Image base:          0x%016" PRIx64 "\n", info->image_base);
    printf("  Entry point:         RVA 0x%08" PRIx32 "  VA 0x%016" PRIx64, info->entry_rva, entry_va);

    if (entry_has_file_byte)
        printf("  file offset 0x%08" PRIx64 "\n", entry_offset);
    else
        printf("  file offset unavailable (%s)\n", tiny_error_message(&map_error));

    printf("  SizeOfImage:         0x%08" PRIx32 " (%" PRIu32 " bytes)\n", info->image_size, info->image_size);
    printf("  SizeOfHeaders:       0x%08" PRIx32 "\n", info->headers_size);
    printf("  Section alignment:   0x%08" PRIx32 "\n", info->section_alignment);
    printf("  File alignment:      0x%08" PRIx32 "\n", info->file_alignment);
    printf("  DLL characteristics: 0x%04x\n", info->dll_characteristics);

    printf("\n%sSections%s: %zu\n", color(options->color, "\033[1;36m"), color(options->color, "\033[0m"), pe_file_section_count(pe));

    for (size_t i = 0; i < pe_file_section_count(pe); ++i) {
        struct pe_section section;

        if (pe_file_section(pe, i, &section) != 0) {
            tiny_error_set(error, "section table changed during summary");
            return -1;
        }

        uint64_t content_end = (uint64_t)section.virtual_address + section.virtual_size;
        uint64_t raw_end = (uint64_t)section.virtual_address + section.raw_size;
        uint64_t span_end = content_end > raw_end ? content_end : raw_end;
        uint64_t mapped_end;
        struct tiny_error alignment_error = {{0}};

        if (align_up_u64(span_end, info->section_alignment, &mapped_end, &alignment_error) != 0) {
            tiny_error_set(error, "cannot compute mapped extent of section %s: %s", section.name, tiny_error_message(&alignment_error));
            return -1;
        }

        uint64_t va_start = info->image_base + section.virtual_address;
        uint64_t va_content_end = info->image_base + content_end;
        uint64_t va_mapped_end = info->image_base + mapped_end;
        uint64_t raw_file_end = (uint64_t)section.raw_offset + section.raw_size;
        char flags[5];

        section_flags(section.characteristics, flags);

        printf("  %-8s RVA [0x%08" PRIx32 ",0x%08" PRIx64 ")  ", section.name, section.virtual_address, content_end);
        printf("VA [0x%016" PRIx64 ",0x%016" PRIx64 ")\n", va_start, va_content_end);
        printf("           mapped through RVA 0x%08" PRIx64 " / VA 0x%016" PRIx64 "  ", mapped_end, va_mapped_end);
        printf("file [0x%08" PRIx32 ",0x%08" PRIx64 ")  ", section.raw_offset, raw_file_end);
        printf("VirtualSize 0x%08" PRIx32 "  RawSize 0x%08" PRIx32 "  %s\n", section.virtual_size, section.raw_size, flags);
    }

    size_t present = 0;

    printf("\n%sData directories%s\n", color(options->color, "\033[1;36m"), color(options->color, "\033[0m"));

    for (size_t i = 0; i < 16; ++i) {
        struct pe_directory directory = pe_file_directory(pe, i);

        if (directory.rva == 0 && directory.size == 0)
            continue;

        ++present;

        if (i == 4) {
            /* The certificate table lives in the file, outside mapped RVAs. */
            printf("  %-14s file offset 0x%08" PRIx32 "  size 0x%08" PRIx32 "\n", pe_directory_name(i), directory.rva, directory.size);
        } else {
            printf("  %-14s RVA 0x%08" PRIx32 "  size 0x%08" PRIx32 "\n", pe_directory_name(i), directory.rva, directory.size);
        }
    }

    if (present == 0)
        puts("  (none)");

    if (ferror(stdout) != 0) {
        tiny_error_set(error, "failed writing PE summary to stdout");
        return -1;
    }

    return 0;
}

int report_pe_imports(const struct pe_file *pe, const struct report_options *options, struct tiny_error *error)
{
    if (pe == NULL) {
        tiny_error_set(error, "cannot report imports from a NULL PE object");
        return -1;
    }

    const struct report_options plain = {.color = false, .import_limit = 200};

    if (options == NULL)
        options = &plain;

    size_t import_count = pe_file_import_count(pe);
    size_t displayed = import_count < options->import_limit ? import_count : options->import_limit;

    printf("%sImports%s: %zu total (normal and delay-loaded)\n", color(options->color, "\033[1;36m"), color(options->color, "\033[0m"), import_count);

    for (size_t i = 0; i < displayed; ++i) {
        struct pe_import item;

        if (pe_file_import(pe, i, &item) != 0) {
            tiny_error_set(error, "import table changed while printing row %zu", i);
            return -1;
        }

        const char *kind = item.delay_loaded ? "delay" : "normal";

        if (item.by_ordinal) {
            printf("  [%s] %-28s ordinal #%u  IAT RVA 0x%08" PRIx32 "\n", kind, item.dll_name, item.ordinal, item.iat_rva);
        } else {
            printf("  [%s] %-28s %-40s IAT RVA 0x%08" PRIx32 "  hint %u\n", kind, item.dll_name, item.symbol_name, item.iat_rva, item.hint);
        }
    }

    if (displayed < import_count)
        printf("  ... %zu imports omitted (adjust --limit)\n", import_count - displayed);

    if (ferror(stdout) != 0) {
        tiny_error_set(error, "failed writing import report to stdout");
        return -1;
    }

    return 0;
}

int report_pe_map_check(const struct pe_file *pe, const struct report_options *options, struct tiny_error *error)
{
    if (pe == NULL) {
        tiny_error_set(error, "cannot map-check a NULL PE object");
        return -1;
    }

    const struct report_options plain = {.color = false, .import_limit = 200};

    if (options == NULL)
        options = &plain;

    struct pe_mapped_image *image = NULL;

    if (pe_image_map(pe, &image, error) != 0)
        return -1;

    const struct pe_image_info *info = pe_file_info(pe);
    uint64_t mapped_base = pe_image_base_va(image);
    size_t mapped_size = pe_image_size(image);
    uint64_t mapped_end = mapped_base + mapped_size;
    uint64_t entry_va = mapped_base + info->entry_rva;

    printf("%s[MAP]%s parent: reserved and populated [0x%016" PRIx64 ",0x%016" PRIx64 ") at preferred base\n", color(options->color, "\033[1;32m"), color(options->color, "\033[0m"), mapped_base, mapped_end);
    printf("      image size 0x%zx; entry RVA 0x%08" PRIx32 " -> VA 0x%016" PRIx64 "; PE code was not executed\n", mapped_size, info->entry_rva, entry_va);

    pe_image_unmap(image);

    if (ferror(stdout) != 0) {
        tiny_error_set(error, "failed writing mapper report to stdout");
        return -1;
    }

    return 0;
}

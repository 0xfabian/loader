#define _GNU_SOURCE

#include <sys/mman.h>
#include <unistd.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include "image.h"
#include "misc.h"

struct pe_mapped_image {
    uint8_t *base;
    size_t size;
    uint64_t preferred_base;
};

struct section_map_range {
    uint64_t start;
    uint64_t end;
};

static int section_protection(uint32_t characteristics)
{
    int protection = PROT_NONE;

    if ((characteristics & 0x40000000u) != 0)
        protection |= PROT_READ;

    if ((characteristics & 0x80000000u) != 0)
        protection |= PROT_WRITE;

    if ((characteristics & 0x20000000u) != 0)
        protection |= PROT_EXEC;

    return protection;
}

static int protect_range(uint8_t *base, uint64_t start, uint64_t end, int protection, struct tiny_error *error)
{
    if (end <= start)
        return 0;

    if (mprotect(base + start, (size_t)(end - start), protection) != 0) {
        tiny_error_set(error, "mprotect RVA range [0x%llx,0x%llx) failed: %s", (unsigned long long)start, (unsigned long long)end, strerror(errno));
        return -1;
    }

    return 0;
}

static int prepare_section_ranges(const struct pe_file *pe,
                                  size_t page_size,
                                  struct section_map_range *ranges,
                                  uint64_t headers_end,
                                  struct tiny_error *error)
{
    const struct pe_image_info *info = pe_file_info(pe);

    for (size_t i = 0; i < pe_file_section_count(pe); ++i) {
        struct pe_section section;

        if (pe_file_section(pe, i, &section) != 0) {
            tiny_error_set(error, "could not read section %zu from parsed PE", i);
            return -1;
        }

        uint64_t span = section.virtual_size > section.raw_size ? section.virtual_size : section.raw_size;

        ranges[i].start = section.virtual_address;
        ranges[i].end = ranges[i].start;

        if (span == 0)
            continue;

        if (ranges[i].start % page_size != 0) {
            tiny_error_set(error, "section %s RVA is not page-aligned; page protections cannot represent it", section.name);
            return -1;
        }

        uint64_t content_end = ranges[i].start + span;

        if (align_up_u64(content_end, page_size, &ranges[i].end, error) != 0)
            return -1;

        if (ranges[i].end > info->image_size) {
            tiny_error_set(error, "page-rounded section %s exceeds SizeOfImage", section.name);
            return -1;
        }

        if (ranges[i].start < headers_end) {
            tiny_error_set(error, "page-rounded section %s overlaps mapped PE headers", section.name);
            return -1;
        }

        /*
         * mprotect works at host-page granularity; even non-overlapping PE
         * byte ranges cannot share a host page if their final rights differ.
         */
        for (size_t j = 0; j < i; ++j) {
            if (ranges[j].start == ranges[j].end)
                continue;

            if (ranges[i].start < ranges[j].end && ranges[j].start < ranges[i].end) {
                tiny_error_set(error, "page mappings for sections %s and an earlier section overlap", section.name);
                return -1;
            }
        }
    }

    return 0;
}

int pe_image_map(const struct pe_file *pe, struct pe_mapped_image **out, struct tiny_error *error)
{
    if (out != NULL)
        *out = NULL;

    if (out == NULL || pe == NULL) {
        tiny_error_set(error, "parsed PE and output mapping pointer are required");
        return -1;
    }

    const struct pe_image_info *info = pe_file_info(pe);

    if (info == NULL || info->machine != 0x8664 || info->optional_magic != 0x20b) {
        tiny_error_set(error, "image mapper currently supports x86-64 PE32+ only");
        return -1;
    }

    long system_page_size = sysconf(_SC_PAGESIZE);

    if (system_page_size <= 0) {
        tiny_error_set(error, "could not determine host page size");
        return -1;
    }

    size_t page_size = (size_t)system_page_size;

    if ((page_size & (page_size - 1)) != 0 || info->section_alignment < page_size || info->section_alignment % page_size != 0) {
        tiny_error_set(error, "PE section alignment 0x%x is incompatible with host page size 0x%zx", info->section_alignment, page_size);
        return -1;
    }

    if (info->image_base > UINTPTR_MAX || info->image_base % page_size != 0 || info->image_size % page_size != 0) {
        tiny_error_set(error, "preferred image base or SizeOfImage is not host-page aligned/representable");
        return -1;
    }

    uint64_t headers_end;

    if (align_up_u64(info->headers_size, page_size, &headers_end, error) != 0)
        return -1;

    size_t section_count = pe_file_section_count(pe);
    struct section_map_range *ranges = calloc(section_count, sizeof(*ranges));

    if (ranges == NULL) {
        tiny_error_set(error, "out of memory validating section mapping ranges");
        return -1;
    }

    if (prepare_section_ranges(pe, page_size, ranges, headers_end, error) != 0) {
        free(ranges);
        return -1;
    }

    struct pe_mapped_image *image = calloc(1, sizeof(*image));

    if (image == NULL) {
        free(ranges);
        tiny_error_set(error, "out of memory allocating mapped-image state");
        return -1;
    }

    void *requested_base = (void *)(uintptr_t)info->image_base;
    void *mapping = mmap(requested_base, info->image_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);

    if (mapping == MAP_FAILED) {
        tiny_error_set(error, "cannot reserve preferred image range [0x%llx,0x%llx): %s", (unsigned long long)info->image_base, (unsigned long long)(info->image_base + info->image_size), strerror(errno));
        free(ranges);
        free(image);
        return -1;
    }

    if (mapping != requested_base) {
        /*
         * Old kernels may ignore MAP_FIXED_NOREPLACE. Never accept a substitute
         * address because the image has no relocation pass.
         */
        (void)munmap(mapping, info->image_size);
        tiny_error_set(error, "kernel did not honor MAP_FIXED_NOREPLACE at preferred base");
        free(ranges);
        free(image);
        return -1;
    }

    image->base = mapping;
    image->size = info->image_size;
    image->preferred_base = info->image_base;

    if (protect_range(image->base, 0, headers_end, PROT_READ | PROT_WRITE, error) != 0)
        goto fail;

    if (pe_file_copy_headers(pe, image->base, info->headers_size, error) != 0)
        goto fail;

    if (protect_range(image->base, 0, headers_end, PROT_READ, error) != 0)
        goto fail;

    for (size_t i = 0; i < section_count; ++i) {
        struct pe_section section;

        if (pe_file_section(pe, i, &section) != 0) {
            tiny_error_set(error, "could not read section %zu while mapping image", i);
            goto fail;
        }

        if (ranges[i].start == ranges[i].end)
            continue;

        if (protect_range(image->base, ranges[i].start, ranges[i].end, PROT_READ | PROT_WRITE, error) != 0)
            goto fail;

        if (section.raw_size != 0 && pe_file_copy_section_raw(pe, i, image->base + ranges[i].start, (size_t)(ranges[i].end - ranges[i].start), error) != 0)
            goto fail;

        if (protect_range(image->base, ranges[i].start, ranges[i].end, section_protection(section.characteristics), error) != 0)
            goto fail;
    }

    free(ranges);
    *out = image;

    return 0;

fail:
    (void)munmap(image->base, image->size);
    free(image);
    free(ranges);

    return -1;
}

void pe_image_unmap(struct pe_mapped_image *image)
{
    if (image == NULL)
        return;

    /*
     * This is a destructor; a failed munmap is an internal cleanup fault and
     * must not replace the primary load/report result with a process abort.
     */
    (void)munmap(image->base, image->size);
    free(image);
}

uint64_t pe_image_base_va(const struct pe_mapped_image *image)
{
    return image != NULL ? image->preferred_base : 0;
}

size_t pe_image_size(const struct pe_mapped_image *image)
{
    return image != NULL ? image->size : 0;
}

void *pe_image_rva_ptr(struct pe_mapped_image *image, uint32_t rva, size_t length)
{
    if (image == NULL || rva > image->size || length > image->size - rva)
        return NULL;

    return image->base + rva;
}

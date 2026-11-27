#define _GNU_SOURCE

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <unistd.h>

#include "terminal.h"
#include "image.h"
#include "misc.h"
#include "iat.h"
#include "log.h"

/*
 * The IAT owns the import-slot inventory and all run-time binding state.
 * Coverage only needs heap-backed metadata. Execution moves slots into shared
 * memory, emits one counted trampoline per installed patch, and writes those
 * trampoline addresses into the mapped PE's actual IAT cells.
 */
enum {
    IAT_STUB_SIZE = 32,
};

static const char *slot_api_name(const struct iat_slot *slot)
{
    return slot->api_name;
}

static const char *slot_status_name(const struct iat_slot *slot)
{
    if (slot->patch == NULL)
        return "unimplemented";

    switch (slot->patch->level) {
    case IAT_PATCH_ERROR_STUB:
        return "error stub";
    case IAT_PATCH_STUB:
        return "stub";
    case IAT_PATCH_PARTIAL:
        return "partial";
    case IAT_PATCH_FULL:
        return "full";
    }

    return "invalid";
}

static const char *slot_status_color(bool enabled, const struct iat_slot *slot)
{
    return terminal_status_color(enabled, slot_status_name(slot));
}

static bool dll_seen_before(const struct iat *iat, size_t index);
static uint64_t slot_call_count(const struct iat_slot *slot);

static void print_padding(size_t count)
{
    for (size_t i = 0; i < count; ++i)
        putchar(' ');
}

static size_t max_dll_name_width(const struct iat *iat)
{
    size_t width = 0;

    for (size_t i = 0; i < iat->slot_count; ++i) {
        if (!dll_seen_before(iat, i)) {
            size_t name_width = strlen(iat->slots[i].dll_name);

            if (name_width > width)
                width = name_width;
        }
    }

    return width;
}

static size_t max_api_name_width(const struct iat *iat, const char *dll_name, bool called_only)
{
    size_t width = 0;

    for (size_t i = 0; i < iat->slot_count; ++i) {
        const struct iat_slot *slot = &iat->slots[i];

        if (dll_name != NULL && strcasecmp(slot->dll_name, dll_name) != 0)
            continue;

        if (called_only && slot_call_count(slot) == 0)
            continue;

        size_t name_width = strlen(slot_api_name(slot));

        if (name_width > width)
            width = name_width;
    }

    return width;
}

static size_t max_status_name_width(const struct iat *iat, const char *dll_name)
{
    size_t width = 0;

    for (size_t i = 0; i < iat->slot_count; ++i) {
        const struct iat_slot *slot = &iat->slots[i];

        if (dll_name != NULL && strcasecmp(slot->dll_name, dll_name) != 0)
            continue;

        size_t name_width = strlen(slot_status_name(slot));

        if (name_width > width)
            width = name_width;
    }

    return width;
}

static size_t decimal_width(size_t value)
{
    size_t width = 1;

    while (value >= 10) {
        value /= 10;
        ++width;
    }

    return width;
}

static size_t decimal_width_u64(uint64_t value)
{
    size_t width = 1;

    while (value >= 10) {
        value /= 10;
        ++width;
    }

    return width;
}

static size_t print_component(FILE *stream, const char *text, size_t width, const char *color_code, bool color)
{
    size_t text_width = strlen(text);

    fputs(color_code, stream);

    if (text_width <= width) {
        fputs(text, stream);
        fputs(terminal_color_reset(color), stream);
        return text_width;
    }

    if (width >= 3) {
        fwrite(text, 1, width - 3, stream);
        fputs("...", stream);
    } else {
        for (size_t i = 0; i < width; ++i)
            fputc('.', stream);
    }

    fputs(terminal_color_reset(color), stream);

    return width;
}

static void print_api_column(const char *api_name, size_t width, bool color)
{
    size_t printed_width = print_component(stdout, api_name, width, terminal_api_color(color), color);

    print_padding(width - printed_width + 2);
}

static void print_import_column(const struct iat_slot *slot, size_t width, bool color)
{
    size_t api_width = strlen(slot_api_name(slot));
    size_t dll_width = strlen(slot->dll_name);
    size_t visible_api_width;
    size_t visible_dll_width;

    if (width == 0)
        return;

    if (width == 1) {
        (void)print_component(stdout, slot_api_name(slot), 1, terminal_api_color(color), color);
        return;
    }

    if (api_width + 1 + dll_width <= width) {
        visible_api_width = print_component(stdout, slot_api_name(slot), api_width, terminal_api_color(color), color);
        fputc('@', stdout);
        visible_dll_width = print_component(stdout, slot->dll_name, dll_width, terminal_dll_color(color), color);
    } else if (dll_width + 4 <= width) {
        size_t api_limit = width - dll_width - 1;

        visible_api_width = print_component(stdout, slot_api_name(slot), api_limit, terminal_api_color(color), color);
        fputc('@', stdout);
        visible_dll_width = print_component(stdout, slot->dll_name, dll_width, terminal_dll_color(color), color);
    } else {
        size_t api_limit = width > 4 ? 3 : 1;
        size_t dll_limit = width - api_limit - 1;

        if (dll_limit == 0) {
            api_limit = 0;
            dll_limit = width - 1;
        }

        visible_api_width = print_component(stdout, slot_api_name(slot), api_limit, terminal_api_color(color), color);
        fputc('@', stdout);
        visible_dll_width = print_component(stdout, slot->dll_name, dll_limit, terminal_dll_color(color), color);
    }

    print_padding(width - visible_api_width - 1 - visible_dll_width + 2);
}

static size_t print_name_column(const char *name, size_t width, const char *name_color, bool color)
{
    size_t visible_width = print_component(stdout, name, width, name_color, color);

    print_padding(width - visible_width + 2);

    return visible_width;
}

static size_t coverage_row_width(size_t name_width, size_t ratio_width)
{
    return name_width + 2 + ratio_width;
}

static void print_coverage_row(const char *name, size_t name_width, size_t ratio_width, size_t patched, size_t total, bool color, bool color_name)
{
    char ratio[64];

    if (color_name)
        print_name_column(name, name_width, terminal_dll_color(color), color);
    else
        print_name_column(name, name_width, "", false);

    (void)snprintf(ratio, sizeof(ratio), "%zu/%zu", patched, total);
    fputs(ratio, stdout);
    print_padding(ratio_width - strlen(ratio));
    putchar('\n');
}

static size_t max_import_name_width(const struct iat *iat, bool called_only)
{
    size_t width = 0;

    for (size_t i = 0; i < iat->slot_count; ++i) {
        const struct iat_slot *slot = &iat->slots[i];

        if (called_only && slot_call_count(slot) == 0)
            continue;

        size_t name_width = strlen(slot_api_name(slot)) + 1 + strlen(slot->dll_name);

        if (name_width > width)
            width = name_width;
    }

    return width;
}

static size_t max_call_count_width(const struct iat *iat, const char *dll_name, bool called_only)
{
    size_t width = 0;

    for (size_t i = 0; i < iat->slot_count; ++i) {
        const struct iat_slot *slot = &iat->slots[i];
        uint64_t calls = slot_call_count(slot);

        if (dll_name != NULL && strcasecmp(slot->dll_name, dll_name) != 0)
            continue;

        if (called_only && calls == 0)
            continue;

        size_t value_width = decimal_width_u64(calls);

        if (value_width > width)
            width = value_width;
    }

    return width;
}

static bool dll_seen_before(const struct iat *iat, size_t index)
{
    const char *dll_name = iat->slots[index].dll_name;

    for (size_t i = 0; i < index; ++i) {
        if (strcasecmp(iat->slots[i].dll_name, dll_name) == 0)
            return true;
    }

    return false;
}

static uint64_t slot_call_count(const struct iat_slot *slot)
{
    return atomic_load_explicit(&slot->num_calls, memory_order_relaxed);
}

static uint64_t count_dll_calls(const struct iat *iat, const char *dll_name)
{
    uint64_t calls = 0;

    for (size_t i = 0; i < iat->slot_count; ++i) {
        if (strcasecmp(iat->slots[i].dll_name, dll_name) == 0)
            calls += slot_call_count(&iat->slots[i]);
    }

    return calls;
}

static int iat_slots_make_shared(struct iat *iat, struct tiny_err *err)
{
    if (iat->slots_shared)
        return 0;

    if (iat->slot_count == 0) {
        iat->slots_shared = true;
        return 0;
    }

    if (iat->slot_count > SIZE_MAX / sizeof(*iat->slots)) {
        tiny_err_set(err, "shared IAT slot table size overflows host size_t");
        return -1;
    }

    long page_size = sysconf(_SC_PAGESIZE);

    if (page_size <= 0) {
        tiny_err_set(err, "could not determine host page size for shared IAT slots");
        return -1;
    }

    uint64_t mapping_size = align_up_u64(iat->slot_count * sizeof(*iat->slots), (uint64_t)page_size);

    if (mapping_size > SIZE_MAX) {
        tiny_err_set(err, "shared IAT slot mapping exceeds host size_t");
        return -1;
    }

    struct iat_slot *shared_slots = mmap(NULL, (size_t)mapping_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);

    if (shared_slots == MAP_FAILED) {
        tiny_err_set(err, "cannot allocate shared IAT slot table: %s", strerror(errno));
        return -1;
    }

    for (size_t i = 0; i < iat->slot_count; ++i) {
        const struct iat_slot *source = &iat->slots[i];
        struct iat_slot *destination = &shared_slots[i];

        destination->dll_name = source->dll_name;
        memcpy(destination->ordinal_name, source->ordinal_name, sizeof(destination->ordinal_name));
        destination->api_name = source->ordinal_name[0] == '\0' ? source->api_name : destination->ordinal_name;
        destination->rva = source->rva;
        destination->delay_loaded = source->delay_loaded;
        destination->patch = source->patch;
        destination->assembly_stub = NULL;
        atomic_init(&destination->num_calls, 0);
    }

    free(iat->slots);
    iat->slots = shared_slots;
    iat->slots_mapping_size = (size_t)mapping_size;
    iat->slots_shared = true;

    return 0;
}

static void emit_counted_stub(uint8_t *stub, uintptr_t counter_address, uintptr_t target_address)
{
    uint64_t immediate = counter_address;
    size_t offset = 0;

    memset(stub, 0x90, IAT_STUB_SIZE);

    /*
     * This is a 27-byte x86-64 Microsoft-ABI tail trampoline. The immediate
     * addresses are encoded little-endian, as required by x86-64.
     *
     *   +00  49 BB <counter:u64>  mov r11, counter_address
     *       49 BB is REX.W+B plus opcode B8+rd: load a 64-bit immediate into
     *       register 11. The following eight bytes are the counter pointer.
     *
     *   +10  F0 49 FF 03          lock inc qword ptr [r11]
     *       F0 makes the read-modify-write atomic across threads/processors.
     *       49 selects a 64-bit operand and extends the ModRM base register
     *       from rbx to r11; FF /0 is INC and ModRM 03 addresses [r11].
     *       This increments exactly this IAT slot's 64-bit call counter.
     *
     *   +14  49 BB <target:u64>   mov r11, target_address
     *       Replace the temporary counter pointer with the patch function
     *       address. The immediate is again stored little-endian.
     *
     *   +24  41 FF E3             jmp r11
     *       REX.B extends the indirect-jump register from rbx to r11; FF /4
     *       performs the jump. This is a tail jump, not a call: the original
     *       return address remains on the stack for the patch to return to.
     *
     * Microsoft x64 marks r11 and arithmetic flags volatile, so the patch
     * cannot rely on their incoming values. The stub does not change argument
     * registers, XMM argument registers, stack alignment, shadow space, or the
     * return address. The patch therefore sees the call state it would see
     * from a direct IAT call, except for the permitted r11/flags clobbers.
     * The remaining five bytes of the 32-byte slot stay NOP-filled and are
     * never reached because the final instruction jumps away.
     */
    stub[offset++] = 0x49;
    stub[offset++] = 0xbb;
    memcpy(stub + offset, &immediate, sizeof(immediate));
    offset += sizeof(immediate);
    stub[offset++] = 0xf0;
    stub[offset++] = 0x49;
    stub[offset++] = 0xff;
    stub[offset++] = 0x03;

    stub[offset++] = 0x49;
    stub[offset++] = 0xbb;
    immediate = target_address;
    memcpy(stub + offset, &immediate, sizeof(immediate));
    offset += sizeof(immediate);
    stub[offset++] = 0x41;
    stub[offset++] = 0xff;
    stub[offset++] = 0xe3;
}

int iat_init_from_pe(struct iat *iat, const struct pe_file *pe, struct tiny_err *err)
{
    if (iat != NULL)
        *iat = (struct iat){0};

    if (iat == NULL || pe == NULL) {
        tiny_err_set(err, "IAT output and parsed PE are required");
        return -1;
    }

    const struct pe_image_info *info = pe_file_info(pe);
    struct pe_directory iat_directory = pe_file_directory(pe, PE_DIRECTORY_IAT);
    size_t slot_count = pe_file_import_count(pe);
    struct iat_slot *slots = calloc(slot_count, sizeof(*slots));

    if (slot_count != 0 && slots == NULL) {
        tiny_err_set(err, "out of memory allocating %zu IAT slot records", slot_count);
        return -1;
    }

    for (size_t i = 0; i < slot_count; ++i) {
        struct pe_import import;

        if (pe_file_import(pe, i, &import) != 0) {
            free(slots);
            tiny_err_set(err, "could not read PE import %zu while building IAT", i);
            return -1;
        }

        atomic_init(&slots[i].num_calls, 0);
        slots[i].dll_name = import.dll_name;
        slots[i].rva = import.iat_rva;
        slots[i].delay_loaded = import.delay_loaded;

        if (import.by_ordinal) {
            (void)snprintf(slots[i].ordinal_name, sizeof(slots[i].ordinal_name), "#%u", import.ordinal);
            slots[i].api_name = slots[i].ordinal_name;
        } else {
            slots[i].api_name = import.symbol_name;
        }
    }

    iat->rva = iat_directory.rva;
    iat->size = iat_directory.size;
    iat->slots = slots;
    iat->slot_count = slot_count;
    iat->image_base = info->image_base;

    return 0;
}

int iat_match_patches(struct iat *iat, const struct iat_patch_registry *registry, struct tiny_err *err)
{
    if (iat == NULL || registry == NULL || (iat->slot_count != 0 && iat->slots == NULL)) {
        tiny_err_set(err, "initialized IAT and patch registry are required");
        return -1;
    }

    for (size_t i = 0; i < iat->slot_count; ++i) {
        struct iat_slot *slot = &iat->slots[i];
        slot->patch = iat_patch_registry_find_by_name(registry, slot->dll_name, slot_api_name(slot));
    }

    for (size_t i = 0; i < registry->export_count; ++i) {
        const struct iat_patch_export *export = iat_patch_registry_find_by_index(registry, i);
        bool used = false;

        for (size_t j = 0; j < iat->slot_count; ++j) {
            if (iat->slots[j].patch == export) {
                used = true;
                break;
            }
        }

        if (!used) {
            bool use_color = terminal_color_enabled(stderr);

            log_warn("patch export is not used by this PE: %s%s%s@%s%s%s from %s", terminal_api_color(use_color), export->api_name, terminal_color_reset(use_color), terminal_dll_color(use_color), export->dll_name, terminal_color_reset(use_color), export->source_file != NULL ? export->source_file : "unknown source");
        }
    }

    return 0;
}

int iat_sync_from_image(struct iat *iat, struct pe_mapped_image *image, struct tiny_err *err)
{
    if (iat == NULL || image == NULL) {
        tiny_err_set(err, "IAT and mapped PE image are required");
        return -1;
    }

    uint8_t *directory_address = iat->size == 0 ? NULL : pe_image_rva_ptr(image, iat->rva, iat->size);

    if (iat->size != 0 && directory_address == NULL) {
        tiny_err_set(err, "IAT directory RVA 0x%08x is outside the mapped PE image", iat->rva);
        return -1;
    }

    for (size_t i = 0; i < iat->slot_count; ++i) {
        if (pe_image_rva_ptr(image, iat->slots[i].rva, sizeof(uintptr_t)) == NULL) {
            tiny_err_set(err, "IAT slot RVA 0x%08x is outside the mapped PE image", iat->slots[i].rva);
            return -1;
        }
    }

    iat->address = (uintptr_t)directory_address;

    return 0;
}

int iat_sync_to_image(struct iat *iat, struct pe_mapped_image *image, struct tiny_err *err)
{
    if (iat == NULL || image == NULL || (iat->slot_count != 0 && iat->slots == NULL)) {
        tiny_err_set(err, "IAT and mapped PE image are required");
        return -1;
    }

    for (size_t i = 0; i < iat->slot_count; ++i) {
        struct iat_slot *slot = &iat->slots[i];
        uintptr_t value;

        if (slot->patch != NULL) {
            if (slot->assembly_stub == NULL) {
                tiny_err_set(err, "matched IAT patch %s@%s has no generated stub", slot_api_name(slot), slot->dll_name);
                return -1;
            }

            value = (uintptr_t)slot->assembly_stub;
        } else {
            value = (uintptr_t)iat->sentinel_mapping + i * sizeof(uintptr_t);
        }

        if (pe_image_write(image, slot->rva, &value, sizeof(value), err) != 0)
            return -1;
    }

    return 0;
}

int iat_install_run_targets(struct iat *iat, struct pe_mapped_image *image, struct tiny_err *err)
{
    if (iat == NULL || image == NULL || (iat->slot_count != 0 && iat->slots == NULL) || iat->slots_shared || iat->sentinel_mapping != NULL) {
        tiny_err_set(err, "unprepared IAT, mapped PE, and unshared slots are required");
        return -1;
    }

    long page_size = sysconf(_SC_PAGESIZE);

    if (page_size <= 0) {
        tiny_err_set(err, "could not determine host page size for IAT sentinels");
        return -1;
    }

    size_t sentinel_slots = iat->slot_count == 0 ? 1 : iat->slot_count;

    if (sentinel_slots > SIZE_MAX / sizeof(uintptr_t)) {
        tiny_err_set(err, "IAT sentinel mapping size overflows host size_t");
        return -1;
    }

    uint64_t sentinel_size = align_up_u64(sentinel_slots * sizeof(uintptr_t), (uint64_t)page_size);

    if (sentinel_size > SIZE_MAX) {
        tiny_err_set(err, "IAT sentinel mapping exceeds host size_t");
        return -1;
    }

    iat->sentinel_mapping_size = (size_t)sentinel_size;
    iat->sentinel_mapping = mmap(NULL, iat->sentinel_mapping_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (iat->sentinel_mapping == MAP_FAILED) {
        iat->sentinel_mapping = NULL;
        tiny_err_set(err, "cannot allocate IAT sentinel mapping: %s", strerror(errno));
        return -1;
    }

    if (iat_slots_make_shared(iat, err) != 0)
        return -1;

    if (iat_sync_from_image(iat, image, err) != 0)
        return -1;

    size_t patched_count = 0;

    for (size_t i = 0; i < iat->slot_count; ++i) {
        if (iat->slots[i].patch != NULL)
            ++patched_count;
    }

    if (patched_count != 0) {
        if (patched_count > SIZE_MAX / IAT_STUB_SIZE) {
            tiny_err_set(err, "IAT stub mapping size overflows host size_t");
            return -1;
        }

        uint64_t mapping_size = align_up_u64(patched_count * IAT_STUB_SIZE, (uint64_t)page_size);

        if (mapping_size > SIZE_MAX) {
            tiny_err_set(err, "IAT stub mapping exceeds host size_t");
            return -1;
        }

        iat->stub_code_size = (size_t)mapping_size;
        iat->stub_code = mmap(NULL, iat->stub_code_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

        if (iat->stub_code == MAP_FAILED) {
            iat->stub_code = NULL;
            tiny_err_set(err, "cannot allocate writable IAT stub mapping: %s", strerror(errno));
            return -1;
        }
    }

    size_t stub_index = 0;

    for (size_t i = 0; i < iat->slot_count; ++i) {
        struct iat_slot *slot = &iat->slots[i];
        if (slot->patch != NULL) {
            slot->assembly_stub = iat->stub_code + stub_index * IAT_STUB_SIZE;
            emit_counted_stub(slot->assembly_stub, (uintptr_t)&slot->num_calls, (uintptr_t)slot->patch->target);
            ++stub_index;
        }
    }

    if (iat->stub_code != NULL) {
        __builtin___clear_cache((char *)iat->stub_code, (char *)iat->stub_code + iat->stub_code_size);

        if (mprotect(iat->stub_code, iat->stub_code_size, PROT_READ | PROT_EXEC) != 0) {
            tiny_err_set(err, "cannot seal IAT stubs read/execute: %s", strerror(errno));
            return -1;
        }
    }

    if (iat_sync_to_image(iat, image, err) != 0)
        return -1;

    return 0;
}

struct iat_slot *iat_find_sentinel(struct iat *iat, uintptr_t instruction_address)
{
    if (iat == NULL || iat->sentinel_mapping == NULL || instruction_address < (uintptr_t)iat->sentinel_mapping)
        return NULL;

    uintptr_t offset = instruction_address - (uintptr_t)iat->sentinel_mapping;

    if (offset % sizeof(uintptr_t) != 0)
        return NULL;

    size_t index = offset / sizeof(uintptr_t);

    if (index >= iat->slot_count)
        return NULL;

    return &iat->slots[index];
}

void iat_destroy(struct iat *iat)
{
    if (iat == NULL)
        return;

    if (iat->slots_shared && iat->slots != NULL)
        (void)munmap(iat->slots, iat->slots_mapping_size);
    else if (!iat->slots_shared)
        free(iat->slots);

    if (iat->stub_code != NULL)
        (void)munmap(iat->stub_code, iat->stub_code_size);

    if (iat->sentinel_mapping != NULL)
        (void)munmap(iat->sentinel_mapping, iat->sentinel_mapping_size);

    *iat = (struct iat){0};
}

int iat_print_coverage(const struct iat *iat, bool color, bool verbose, struct tiny_err *err)
{
    if (iat == NULL || (iat->slot_count != 0 && iat->slots == NULL)) {
        tiny_err_set(err, "initialized IAT is required for coverage output");
        return -1;
    }

    size_t patched_count = 0;
    size_t dll_name_width = max_dll_name_width(iat);
    size_t columns = terminal_columns(stdout);
    size_t ratio_width = 2 * decimal_width(iat->slot_count) + 1;
    size_t dll_name_limit = columns > ratio_width + 2 ? columns - ratio_width - 2 : 1;

    if (dll_name_width > dll_name_limit)
        dll_name_width = dll_name_limit;

    if (dll_name_width < strlen("total") && dll_name_limit >= strlen("total"))
        dll_name_width = strlen("total");

    size_t table_width = coverage_row_width(dll_name_width, ratio_width);

    for (size_t i = 0; i < iat->slot_count; ++i) {
        if (iat->slots[i].patch != NULL)
            ++patched_count;
    }

    for (size_t i = 0; i < iat->slot_count; ++i) {
        if (dll_seen_before(iat, i))
            continue;

        const char *dll_name = iat->slots[i].dll_name;
        size_t dll_total = 0;
        size_t dll_patched = 0;

        for (size_t j = 0; j < iat->slot_count; ++j) {
            if (strcasecmp(iat->slots[j].dll_name, dll_name) != 0)
                continue;

            ++dll_total;

            if (iat->slots[j].patch != NULL)
                ++dll_patched;
        }

        print_coverage_row(dll_name, dll_name_width, ratio_width, dll_patched, dll_total, color, true);

        if (!verbose)
            continue;

        size_t api_name_width = max_api_name_width(iat, dll_name, false);
        size_t status_name_width = max_status_name_width(iat, dll_name);
        size_t api_limit = columns > 6 + status_name_width ? columns - 6 - status_name_width : 1;

        if (api_name_width > api_limit)
            api_name_width = api_limit;

        if (api_name_width == 0)
            api_name_width = 1;

        for (size_t j = 0; j < iat->slot_count; ++j) {
            const struct iat_slot *slot = &iat->slots[j];

            if (strcasecmp(slot->dll_name, dll_name) != 0)
                continue;

            size_t line_width = 6 + api_name_width + status_name_width;

            if (line_width > table_width)
                table_width = line_width;

            printf("  - ");
            print_api_column(slot_api_name(slot), api_name_width, color);
            printf("%s%s%s", slot_status_color(color, slot), slot_status_name(slot), terminal_color_reset(color));
            putchar('\n');
        }
    }

    if (iat->slot_count == 0)
        puts("(no imports)");
    else {
        fputs(terminal_divider_color(color), stdout);

        for (size_t i = 0; i < table_width; ++i)
            putchar('-');

        fputs(terminal_color_reset(color), stdout);
        putchar('\n');
        print_coverage_row("total", dll_name_width, ratio_width, patched_count, iat->slot_count, color, false);
    }

    if (ferror(stdout) != 0) {
        tiny_err_set(err, "failed writing IAT coverage report to stdout");
        return -1;
    }

    return 0;
}

int iat_print_stats(const struct iat *iat, bool color, bool verbose, struct tiny_err *err)
{
    if (iat == NULL || (iat->slot_count != 0 && iat->slots == NULL)) {
        tiny_err_set(err, "initialized IAT is required for call statistics");
        return -1;
    }

    putchar('\n');
    puts("Functions called:");

    size_t import_name_width = max_import_name_width(iat, true);
    size_t global_call_width = max_call_count_width(iat, NULL, true);

    if (iat->slot_count == 0) {
        puts("(no imports)");

        if (ferror(stdout) != 0) {
            tiny_err_set(err, "failed writing IAT call report to stdout");
            return -1;
        }

        return 0;
    }

    if (!verbose && global_call_width == 0) {
        puts("(no API calls observed)");

        if (ferror(stdout) != 0) {
            tiny_err_set(err, "failed writing IAT call report to stdout");
            return -1;
        }

        return 0;
    }

    size_t columns = terminal_columns(stdout);

    if (!verbose) {
        size_t name_limit = columns > global_call_width + 8 ? columns - global_call_width - 8 : 1;

        if (import_name_width > name_limit)
            import_name_width = name_limit;
    }

    for (size_t i = 0; i < iat->slot_count; ++i) {
        if (dll_seen_before(iat, i))
            continue;

        const char *dll_name = iat->slots[i].dll_name;
        uint64_t dll_calls = count_dll_calls(iat, dll_name);

        if (dll_calls == 0 && !verbose)
            continue;

        if (verbose) {
            terminal_print_dll(stdout, dll_name, color);
            putchar(':');
            putchar('\n');
        }

        size_t api_name_width = max_api_name_width(iat, dll_name, !verbose);
        size_t status_name_width = max_status_name_width(iat, dll_name);
        size_t call_width = max_call_count_width(iat, dll_name, !verbose);

        if (verbose) {
            size_t fixed_width = 12 + status_name_width + call_width;
            size_t api_limit = columns > fixed_width ? columns - fixed_width : 1;

            if (api_name_width > api_limit)
                api_name_width = api_limit;
        }

        for (size_t j = 0; j < iat->slot_count; ++j) {
            const struct iat_slot *slot = &iat->slots[j];
            uint64_t calls = slot_call_count(slot);

            if (strcasecmp(slot->dll_name, dll_name) != 0 || (calls == 0 && !verbose))
                continue;

            if (verbose) {
                putchar(' ');
                print_api_column(slot_api_name(slot), api_name_width, color);
                printf("%s%s%s", slot_status_color(color, slot), slot_status_name(slot), terminal_color_reset(color));
                print_padding(status_name_width - strlen(slot_status_name(slot)) + 2);
                print_padding(call_width - decimal_width_u64(calls));
                printf("%" PRIu64 " call%s\n", calls, calls == 1 ? "" : "s");
            } else {
                putchar(' ');
                print_import_column(slot, import_name_width, color);
                print_padding(global_call_width - decimal_width_u64(calls));
                printf("%" PRIu64 " call%s\n", calls, calls == 1 ? "" : "s");
            }
        }
    }

    if (ferror(stdout) != 0) {
        tiny_err_set(err, "failed writing IAT call report to stdout");
        return -1;
    }

    return 0;
}

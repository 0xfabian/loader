#define _GNU_SOURCE

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <unistd.h>

#include "iat.h"
#include "image.h"
#include "log.h"
#include "misc.h"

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
        return "UNIMPLEMENTED";

    switch (slot->patch->level) {
    case IAT_PATCH_ERROR_STUB:
        return "ERROR_STUB";
    case IAT_PATCH_STUB:
        return "STUB";
    case IAT_PATCH_PARTIAL:
        return "PARTIAL";
    case IAT_PATCH_FULL:
        return "FULL";
    }

    return "INVALID";
}

static const char *slot_status_color(bool enabled, const struct iat_slot *slot)
{
    if (!enabled)
        return "";

    if (slot->patch == NULL)
        return "\033[2;37m";

    switch (slot->patch->level) {
    case IAT_PATCH_ERROR_STUB:
        return "\033[1;31m";
    case IAT_PATCH_STUB:
        return "\033[1;36m";
    case IAT_PATCH_PARTIAL:
        return "\033[1;33m";
    case IAT_PATCH_FULL:
        return "\033[1;32m";
    }

    return "";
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

static size_t count_status(const struct iat *iat, const char *dll_name, const char *status)
{
    size_t count = 0;

    for (size_t i = 0; i < iat->slot_count; ++i) {
        const struct iat_slot *slot = &iat->slots[i];

        if (strcasecmp(slot->dll_name, dll_name) == 0 && strcmp(slot_status_name(slot), status) == 0)
            ++count;
    }

    return count;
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

        if (slot->patch != NULL)
            log_info("matched IAT patch %s!%s %s at RVA 0x%08x", slot->dll_name, slot_api_name(slot), slot_status_name(slot), slot->rva);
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

        if (!used)
            log_warn("patch export is not used by this PE: %s!%s from %s", export->dll_name, export->api_name, export->source_file != NULL ? export->source_file : "unknown source");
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
                tiny_err_set(err, "matched IAT patch %s!%s has no generated stub", slot->dll_name, slot_api_name(slot));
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

    size_t dll_count = 0;
    size_t patched_count = 0;
    size_t full_count = 0;
    size_t partial_count = 0;
    size_t stub_count = 0;
    size_t error_stub_count = 0;
    size_t unimplemented_count = 0;

    for (size_t i = 0; i < iat->slot_count; ++i) {
        const struct iat_slot *slot = &iat->slots[i];

        if (!dll_seen_before(iat, i))
            ++dll_count;

        if (slot->patch == NULL) {
            ++unimplemented_count;
            continue;
        }

        ++patched_count;

        switch (slot->patch->level) {
        case IAT_PATCH_FULL:
            ++full_count;
            break;
        case IAT_PATCH_PARTIAL:
            ++partial_count;
            break;
        case IAT_PATCH_STUB:
            ++stub_count;
            break;
        case IAT_PATCH_ERROR_STUB:
            ++error_stub_count;
            break;
        }
    }

    double percent = iat->slot_count == 0 ? 0.0 : (double)patched_count * 100.0 / (double)iat->slot_count;
    printf("IAT patch coverage: %zu/%zu APIs (%.1f%%) across %zu DLLs\n", patched_count, iat->slot_count, percent, dll_count);
    printf("  FULL %zu  PARTIAL %zu  STUB %zu  ERROR_STUB %zu  UNIMPLEMENTED %zu\n", full_count, partial_count, stub_count, error_stub_count, unimplemented_count);
    puts("Coverage reflects matched patch exports; it does not execute the PE.");

    for (size_t i = 0; i < iat->slot_count; ++i) {
        if (dll_seen_before(iat, i))
            continue;

        const char *dll_name = iat->slots[i].dll_name;
        size_t dll_unimplemented = count_status(iat, dll_name, "UNIMPLEMENTED");
        size_t dll_error_stub = count_status(iat, dll_name, "ERROR_STUB");
        size_t dll_stub = count_status(iat, dll_name, "STUB");
        size_t dll_partial = count_status(iat, dll_name, "PARTIAL");
        size_t dll_full = count_status(iat, dll_name, "FULL");
        size_t dll_total = dll_unimplemented + dll_error_stub + dll_stub + dll_partial + dll_full;
        size_t dll_patched = dll_error_stub + dll_stub + dll_partial + dll_full;
        double dll_percent = dll_total == 0 ? 0.0 : (double)dll_patched * 100.0 / (double)dll_total;

        printf("\n%s: %zu/%zu (%.1f%%); FULL %zu, PARTIAL %zu, STUB %zu, ERROR_STUB %zu, UNIMPLEMENTED %zu\n", dll_name, dll_patched, dll_total, dll_percent, dll_full, dll_partial, dll_stub, dll_error_stub, dll_unimplemented);

        if (!verbose)
            continue;

        for (size_t j = 0; j < iat->slot_count; ++j) {
            const struct iat_slot *slot = &iat->slots[j];

            if (strcasecmp(slot->dll_name, dll_name) != 0)
                continue;

            printf("  %s%-14s%s %-32s IAT RVA 0x%08x / VA 0x%016" PRIx64,
                   slot_status_color(color, slot), slot_status_name(slot), color ? "\033[0m" : "", slot_api_name(slot), slot->rva, iat->image_base + slot->rva);

            if (slot->patch != NULL)
                printf("  source %s", slot->patch->source_file != NULL ? slot->patch->source_file : "unknown");
            else
                printf("  no matching patch module");

            if (slot->delay_loaded)
                printf("  delay");

            putchar('\n');
        }
    }

    if (iat->slot_count == 0)
        puts("  (no imports)");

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

    size_t called_apis = 0;
    uint64_t total_calls = 0;

    for (size_t i = 0; i < iat->slot_count; ++i) {
        uint64_t calls = slot_call_count(&iat->slots[i]);
        total_calls += calls;

        if (calls != 0)
            ++called_apis;
    }

    printf("IAT calls: %" PRIu64 " across %zu imported APIs\n", total_calls, called_apis);

    for (size_t i = 0; i < iat->slot_count; ++i) {
        if (dll_seen_before(iat, i))
            continue;

        const char *dll_name = iat->slots[i].dll_name;
        uint64_t dll_calls = count_dll_calls(iat, dll_name);

        if (dll_calls == 0 && !verbose)
            continue;

        printf("\n%s: %" PRIu64 " call%s\n", dll_name, dll_calls, dll_calls == 1 ? "" : "s");

        for (size_t j = 0; j < iat->slot_count; ++j) {
            const struct iat_slot *slot = &iat->slots[j];
            uint64_t calls = slot_call_count(slot);

            if (strcasecmp(slot->dll_name, dll_name) != 0 || (calls == 0 && !verbose))
                continue;

            printf("  %s%-14s%s %-32s x%-8" PRIu64,
                   slot_status_color(color, slot), slot_status_name(slot), color ? "\033[0m" : "", slot_api_name(slot), calls);

            if (verbose && slot->patch != NULL)
                printf(" source %s", slot->patch->source_file != NULL ? slot->patch->source_file : "unknown");
            else if (verbose)
                printf(" no matching patch module");

            putchar('\n');
        }
    }

    if (total_calls == 0)
        puts("  No imported API calls were observed.");

    if (ferror(stdout) != 0) {
        tiny_err_set(err, "failed writing IAT call report to stdout");
        return -1;
    }

    return 0;
}

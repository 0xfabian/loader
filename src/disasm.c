#define _GNU_SOURCE

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "disasm.h"
#include "log.h"
#include "terminal.h"

enum {
    RUNTIME_FUNCTION_SIZE = 12,
    CONTEXT_INSTRUCTIONS = 20,
};

struct disassembly_line {
    uint64_t address;
    char *text;
};

static uint32_t read_u32_le(const uint8_t *bytes)
{
    return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) | ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
}

static bool read_runtime_function(const uint8_t *bytes, size_t index, uint32_t *begin_rva, uint32_t *end_rva)
{
    const uint8_t *entry = bytes + index * RUNTIME_FUNCTION_SIZE;

    *begin_rva = read_u32_le(entry);
    *end_rva = read_u32_le(entry + sizeof(uint32_t));

    return *begin_rva < *end_rva;
}

static bool find_runtime_function(const struct pe_file *pe, uint64_t target_va, uint32_t *begin_rva, uint32_t *end_rva)
{
    const struct pe_image_info *info = pe_file_info(pe);
    struct pe_directory directory = pe_file_directory(pe, PE_DIRECTORY_EXCEPTION);
    struct pe_rva_view view;

    if (info == NULL || directory.rva == 0 || directory.size < RUNTIME_FUNCTION_SIZE || directory.size % RUNTIME_FUNCTION_SIZE != 0 || target_va < info->image_base)
        return false;

    uint64_t target_rva_64 = target_va - info->image_base;

    if (target_rva_64 >= info->image_size || target_rva_64 > UINT32_MAX)
        return false;

    if (pe_file_rva_view(pe, directory.rva, directory.size, &view, NULL) != 0 || view.ptr == NULL || !view.file_backed || view.available < directory.size)
        return false;

    size_t function_count = directory.size / RUNTIME_FUNCTION_SIZE;
    size_t low = 0;
    size_t high = function_count;

    while (low < high) {
        size_t middle = low + (high - low) / 2;
        uint32_t candidate_begin;
        uint32_t candidate_end;

        if (!read_runtime_function(view.ptr, middle, &candidate_begin, &candidate_end))
            return false;

        if (candidate_begin <= (uint32_t)target_rva_64)
            low = middle + 1;
        else
            high = middle;
    }

    if (low == 0 || !read_runtime_function(view.ptr, low - 1, begin_rva, end_rva))
        return false;

    return *begin_rva <= target_rva_64 && target_rva_64 < *end_rva;
}

static char *shell_quote(const char *value)
{
    size_t length = 2;

    for (const char *cursor = value; *cursor != '\0'; ++cursor) {
        size_t addition = *cursor == '\'' ? 4 : 1;

        if (length > SIZE_MAX - addition - 1)
            return NULL;

        length += addition;
    }

    char *quoted = malloc(length + 1);

    if (quoted == NULL)
        return NULL;

    char *output = quoted;
    *output++ = '\'';

    for (const char *cursor = value; *cursor != '\0'; ++cursor) {
        if (*cursor == '\'') {
            memcpy(output, "'\\''", 4);
            output += 4;
        } else {
            *output++ = *cursor;
        }
    }

    *output++ = '\'';
    *output = '\0';

    return quoted;
}

static char *make_objdump_command(const char *path, uint64_t begin_va, uint64_t end_va)
{
    char *quoted_path = shell_quote(path);

    if (quoted_path == NULL)
        return NULL;

    size_t command_size = strlen(quoted_path) + 160;
    char *command = malloc(command_size);

    if (command == NULL) {
        free(quoted_path);
        return NULL;
    }

    int written = snprintf(command, command_size, "objdump -d -M intel --no-show-raw-insn --start-address=0x%" PRIx64 " --stop-address=0x%" PRIx64 " -- %s", begin_va, end_va, quoted_path);
    free(quoted_path);

    if (written < 0 || (size_t)written >= command_size) {
        free(command);
        return NULL;
    }

    return command;
}

static bool parse_instruction_line(char *line, struct disassembly_line *instruction)
{
    char *cursor = line;

    while (isspace((unsigned char)*cursor))
        ++cursor;

    if (!isxdigit((unsigned char)*cursor))
        return false;

    errno = 0;
    char *end = NULL;
    unsigned long long address = strtoull(cursor, &end, 16);

    if (errno != 0 || end == cursor || *end != ':')
        return false;

    cursor = end + 1;

    while (*cursor == ' ' || *cursor == '\t')
        ++cursor;

    size_t length = strcspn(cursor, "\r\n");

    if (length == 0)
        return false;

    cursor[length] = '\0';
    instruction->address = address;
    instruction->text = cursor;

    return true;
}

static bool instruction_is_call(const char *text)
{
    const char *end = text;

    while (*end != '\0' && !isspace((unsigned char)*end))
        ++end;

    return (size_t)(end - text) >= 4 && strncasecmp(text, "call", 4) == 0 && (end - text == 4 || isspace((unsigned char)text[4]));
}

static void print_instruction(const struct disassembly_line *instruction, bool faulting, bool color)
{
    if (faulting)
        fprintf(stderr, "  %s-> %016" PRIx64 "  %s%s\n", terminal_fault_color(color), instruction->address, instruction->text, terminal_color_reset(color));
    else
        fprintf(stderr, "     %016" PRIx64 "  %s\n", instruction->address, instruction->text);
}

static bool ring_push(struct disassembly_line *ring, size_t *count, size_t *next, const struct disassembly_line *instruction)
{
    char *text = strdup(instruction->text);

    if (text == NULL)
        return false;

    size_t index;

    if (*count < CONTEXT_INSTRUCTIONS) {
        index = (*next + *count) % CONTEXT_INSTRUCTIONS;
        ++*count;
    } else {
        index = *next;
        free(ring[index].text);
        *next = (*next + 1) % CONTEXT_INSTRUCTIONS;
    }

    ring[index].address = instruction->address;
    ring[index].text = text;

    return true;
}

static void print_ring(const struct disassembly_line *ring, size_t count, size_t next, bool omit_last, bool color)
{
    size_t displayed_count = count - (omit_last && count != 0 ? 1 : 0);

    for (size_t index = 0; index < displayed_count; ++index)
        print_instruction(&ring[(next + index) % CONTEXT_INSTRUCTIONS], false, color);
}

static void free_ring(struct disassembly_line *ring, size_t count, size_t next)
{
    for (size_t index = 0; index < count; ++index)
        free(ring[(next + index) % CONTEXT_INSTRUCTIONS].text);
}

static bool print_objdump_context(const char *path, uint64_t begin_va, uint64_t end_va, uint64_t target_va, bool target_is_call_return)
{
    char *command = make_objdump_command(path, begin_va, end_va);

    if (command == NULL) {
        log_warn("cannot allocate objdump command for instruction context");
        return false;
    }

    FILE *stream = popen(command, "r");
    free(command);

    if (stream == NULL) {
        log_warn("cannot start objdump: %s", strerror(errno));
        return false;
    }

    struct disassembly_line ring[CONTEXT_INSTRUCTIONS] = {0};
    size_t ring_count = 0;
    size_t ring_next = 0;
    char *line = NULL;
    size_t line_capacity = 0;
    bool context_found = false;
    size_t following_count = 0;
    bool color = terminal_color_enabled(stderr);

    while (getline(&line, &line_capacity, stream) >= 0) {
        struct disassembly_line instruction;

        if (!parse_instruction_line(line, &instruction))
            continue;

        if (!context_found && !target_is_call_return && instruction.address == target_va) {
            fputs("\n\n  Disassembly:\n", stderr);
            print_ring(ring, ring_count, ring_next, false, color);
            print_instruction(&instruction, true, color);
            context_found = true;
            continue;
        }

        if (!context_found && target_is_call_return && instruction.address == target_va && ring_count != 0) {
            size_t last_index = (ring_next + ring_count - 1) % CONTEXT_INSTRUCTIONS;
            const struct disassembly_line *call_instruction = &ring[last_index];

            if (instruction_is_call(call_instruction->text)) {
                fputs("\n\n  Disassembly:\n", stderr);
                print_ring(ring, ring_count, ring_next, true, color);
                print_instruction(call_instruction, true, color);
                context_found = true;
            }
        }

        if (context_found) {
            print_instruction(&instruction, false, color);
            ++following_count;

            if (following_count == CONTEXT_INSTRUCTIONS)
                break;

            continue;
        }

        if (!ring_push(ring, &ring_count, &ring_next, &instruction)) {
            log_warn("cannot retain objdump instruction context");
            break;
        }
    }

    bool read_failed = ferror(stream) != 0;
    free(line);
    free_ring(ring, ring_count, ring_next);
    int status = pclose(stream);

    if (read_failed)
        log_warn("failed while reading objdump output");
    else if (!context_found)
        log_warn("objdump did not contain the target instruction at 0x%" PRIx64, target_va);
    else if (status == -1)
        log_warn("failed waiting for objdump to finish: %s", strerror(errno));

    return context_found && !read_failed;
}

void disasm_print_exception_context(const struct pe_file *pe, const struct runtime_exception *exception)
{
    if (pe == NULL || exception == NULL || !exception->has_registers)
        return;

    bool callsite = exception->missing_slot != NULL;
    uint64_t target_va;

    if (callsite) {
        if (!exception->has_return_address || exception->return_address == 0)
            return;

        target_va = exception->return_address;
    } else {
        target_va = exception->registers.rip;

        /* x86 reports RIP just after INT3; point the marker at the trap byte. */
        if (exception->signal_number == SIGTRAP && (exception->signal_code == TRAP_BRKPT || exception->signal_code == SI_KERNEL) && target_va != 0)
            --target_va;
    }

    uint64_t lookup_va = callsite ? target_va - 1 : target_va;
    uint32_t begin_rva;
    uint32_t end_rva;

    if (!find_runtime_function(pe, lookup_va, &begin_rva, &end_rva)) {
        const struct pe_image_info *info = pe_file_info(pe);

        if (info == NULL || lookup_va < info->image_base || lookup_va - info->image_base >= info->image_size) {
            log_warn("no .pdata function range for instruction context at 0x%" PRIx64, lookup_va);
            return;
        }

        log_warn("no .pdata function range for instruction context at 0x%" PRIx64 "; showing nearby instructions", lookup_va);

        uint64_t image_end = info->image_base + info->image_size;
        uint64_t begin_va = lookup_va > info->image_base + 64 ? lookup_va - 64 : info->image_base;
        uint64_t end_va = lookup_va <= UINT64_MAX - 64 ? lookup_va + 64 : UINT64_MAX;

        if (end_va > image_end)
            end_va = image_end;

        (void)print_objdump_context(pe_file_path(pe), begin_va, end_va, target_va, callsite);
        return;
    }

    const struct pe_image_info *info = pe_file_info(pe);
    uint64_t begin_va = info->image_base + begin_rva;
    uint64_t end_va = info->image_base + end_rva;

    (void)print_objdump_context(pe_file_path(pe), begin_va, end_va, target_va, callsite);
}

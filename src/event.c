#define _GNU_SOURCE

#include <inttypes.h>
#include <signal.h>
#include <stdio.h>

#include "terminal.h"
#include "event.h"
#include "iat.h"
#include "log.h"

static const char *fault_cause(int signal_number, int signal_code)
{
    switch (signal_number) {
    case SIGSEGV:
        if (signal_code == SEGV_MAPERR)
            return "unmapped address";

        if (signal_code == SEGV_ACCERR)
            return "page permissions violated";

        break;
    case SIGBUS:
        if (signal_code == BUS_ADRALN)
            return "invalid address alignment";

        if (signal_code == BUS_ADRERR)
            return "invalid physical address";

        break;
    case SIGILL:
        if (signal_code == ILL_ILLOPC || signal_code == ILL_ILLOPN)
            return "illegal instruction or operand";

        if (signal_code == ILL_PRVOPC)
            return "privileged instruction";

        break;
    case SIGFPE:
        if (signal_code == FPE_INTDIV)
            return "integer divide error";

        if (signal_code == FPE_INTOVF)
            return "integer overflow";

        break;
    case SIGTRAP:
        if (signal_code == TRAP_BRKPT)
            return "breakpoint";

        if (signal_code == SI_KERNEL)
            return "software breakpoint or kernel trap";

        if (signal_code == TRAP_TRACE)
            return "single-step trap";

        break;
    }

    return signal_code == SI_KERNEL ? "kernel-reported trap" : "see signal code";
}

static void print_register_pair(const char *first_name, uint64_t first_value, const char *second_name, uint64_t second_value, bool color)
{
    fprintf(stderr, "  %s%-8s%s %s0x%016" PRIx64 "%s    %s%-8s%s %s0x%016" PRIx64 "%s\n", terminal_register_name_color(color), first_name, terminal_color_reset(color), terminal_register_value_color(color), first_value, terminal_color_reset(color), terminal_register_name_color(color), second_name, terminal_color_reset(color), terminal_register_value_color(color), second_value, terminal_color_reset(color));
}

static void print_selector_pair(const char *first_name, uint64_t first_value, const char *second_name, uint64_t second_value, bool color)
{
    fprintf(stderr, "  %s%-8s%s %s0x%04" PRIx64 "%s                %s%-8s%s %s0x%04" PRIx64 "%s\n", terminal_register_name_color(color), first_name, terminal_color_reset(color), terminal_register_value_color(color), first_value, terminal_color_reset(color), terminal_register_name_color(color), second_name, terminal_color_reset(color), terminal_register_value_color(color), second_value, terminal_color_reset(color));
}

static void print_stack_dump(const struct runtime_exception *exception, bool color)
{
    if (exception->stack_bytes_count == 0)
        return;

    fputs("  Stack bytes:\n", stderr);

    for (size_t offset = 0; offset < exception->stack_bytes_count; offset += 16) {
        size_t line_size = exception->stack_bytes_count - offset;

        if (line_size > 16)
            line_size = 16;

        uintptr_t address = (uintptr_t)exception->registers.rsp + offset;
        bool stack_pointer_line = offset == 0;

        if (stack_pointer_line)
            fprintf(stderr, "  %s-> 0x%016" PRIxPTR "  ", terminal_fault_color(color), address);
        else
            fprintf(stderr, "     0x%016" PRIxPTR "  ", address);

        for (size_t index = 0; index < 16; ++index) {
            if (index < line_size)
                fprintf(stderr, "%02x ", exception->stack_bytes[offset + index]);
            else
                fputs("   ", stderr);

            if (index == 7)
                fputc(' ', stderr);
        }

        fputs(" |", stderr);

        for (size_t index = 0; index < line_size; ++index) {
            uint8_t byte = exception->stack_bytes[offset + index];
            fputc(byte >= 0x20 && byte <= 0x7e ? byte : '.', stderr);
        }

        for (size_t index = line_size; index < 16; ++index)
            fputc(' ', stderr);

        if (stack_pointer_line)
            fprintf(stderr, "|%s\n", terminal_color_reset(color));
        else
            fputs("|\n", stderr);
    }
}

static void print_exception(const struct runtime_exception *exception)
{
    const struct iat_slot *slot = exception->missing_slot;
    bool color = terminal_color_enabled(stderr);

    log_info("guest thread stopped: tid=%s%ld%s", terminal_thread_id_color(color), (long)exception->tid, terminal_color_reset(color));

    if (slot != NULL) {
        fprintf(stderr, "%s[STOP]%s program gracefully stopped due to unimplemented IAT entry ", terminal_label_color(color), terminal_color_reset(color));
        terminal_print_import(stderr, slot->api_name, slot->dll_name, color);
        fputc('\n', stderr);
    } else {
        fprintf(stderr, "%s[STOP]%s program stopped: %s",
                terminal_label_color(color),
                terminal_color_reset(color),
                fault_cause(exception->signal_number, exception->signal_code));
    }

    if (!exception->has_registers) {
        log_warn("register snapshot unavailable for guest thread %ld", (long)exception->tid);
        return;
    }

    const struct user_regs_struct *registers = &exception->registers;

    if (exception->has_fault_address)
        fprintf(stderr, "  Fault address: 0x%016" PRIxPTR "\n", exception->fault_address);

    print_stack_dump(exception, color);

    fputc('\n', stderr);
    print_register_pair("RAX", registers->rax, "RBX", registers->rbx, color);
    print_register_pair("RCX", registers->rcx, "RDX", registers->rdx, color);
    print_register_pair("RSI", registers->rsi, "RDI", registers->rdi, color);
    print_register_pair("RBP", registers->rbp, "RSP", registers->rsp, color);
    print_register_pair("R8", registers->r8, "R9", registers->r9, color);
    print_register_pair("R10", registers->r10, "R11", registers->r11, color);
    print_register_pair("R12", registers->r12, "R13", registers->r13, color);
    print_register_pair("R14", registers->r14, "R15", registers->r15, color);

    fputc('\n', stderr);
    print_register_pair("RIP", registers->rip, "RFLAGS", registers->eflags, color);
    print_selector_pair("CS", registers->cs, "SS", registers->ss, color);
    print_selector_pair("DS", registers->ds, "ES", registers->es, color);
    print_selector_pair("FS", registers->fs, "GS", registers->gs, color);
    print_register_pair("FS_BASE", registers->fs_base, "GS_BASE", registers->gs_base, color);
}

void event_print(const struct event *event)
{
    switch (event->kind) {
    case EVENT_ENTRY_STARTED:
        log_err("internal error: attempted to print the PE-entry notification");
        break;
    case EVENT_SETUP_ERROR:
        log_err("child setup failed: %s", event->data.setup_error);
        break;
    case EVENT_RUNTIME_EXCEPTION:
        print_exception(&event->data.exception);
        break;
    case EVENT_PROCESS_EXIT:
        log_info("process %ld exited with status %d", (long)event->data.process_exit.pid, event->data.process_exit.status);
        break;
    }
}

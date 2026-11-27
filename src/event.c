#define _GNU_SOURCE

#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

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

        if (signal_code == TRAP_TRACE)
            return "single-step trap";

        break;
    }

    return signal_code == SI_KERNEL ? "kernel-reported trap" : "see signal code";
}

static void print_exception(const struct runtime_exception *exception)
{
    const char *signal_name = sigabbrev_np(exception->signal_number);
    const struct iat_slot *slot = exception->missing_slot;

    if (slot != NULL)
        log_err("execution stopped at unresolved IAT API %s!%s (RVA 0x%08x)", slot->dll_name, slot->api_name, slot->rva);

    if (!exception->has_registers) {
        log_err("process %ld terminated by signal %d (%s)", (long)exception->pid, exception->signal_number, strsignal(exception->signal_number));
        return;
    }

    const struct user_regs_struct *registers = &exception->registers;

    log_err("process %ld stopped on SIG%s (signal %d, si_code %d): %s", (long)exception->pid, signal_name != NULL ? signal_name : "?", exception->signal_number, exception->signal_code, fault_cause(exception->signal_number, exception->signal_code));

    if (exception->has_fault_address)
        fprintf(stderr, "  si_addr %016" PRIxPTR "\n", exception->fault_address);

    if (exception->has_return_address)
        log_info("stack return candidate: 0x%016" PRIxPTR, exception->return_address);

    fprintf(stderr, "  rip %016llx  rsp %016llx  rbp %016llx  rflags %016llx\n", registers->rip, registers->rsp, registers->rbp, registers->eflags);
    fprintf(stderr, "  rax %016llx  rbx %016llx  rcx %016llx  rdx    %016llx\n", registers->rax, registers->rbx, registers->rcx, registers->rdx);
    fprintf(stderr, "  rsi %016llx  rdi %016llx  r8  %016llx  r9     %016llx\n", registers->rsi, registers->rdi, registers->r8, registers->r9);
    fprintf(stderr, "  r10 %016llx  r11 %016llx  r12 %016llx  r13    %016llx\n", registers->r10, registers->r11, registers->r12, registers->r13);
    fprintf(stderr, "  r14 %016llx  r15 %016llx\n", registers->r14, registers->r15);
    fprintf(stderr, "  cs %04llx  ss %04llx  ds %04llx  es %04llx  fs %04llx  gs %04llx\n", registers->cs, registers->ss, registers->ds, registers->es, registers->fs, registers->gs);
    fprintf(stderr, "  fs_base %016llx  gs_base %016llx\n", registers->fs_base, registers->gs_base);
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

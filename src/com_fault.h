#ifndef LOADER_COM_FAULT_H
#define LOADER_COM_FAULT_H

/* Include from a _GNU_SOURCE translation unit on Linux. */
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/uio.h>

#include "event.h"
#include "log.h"

/* Call while the guest process is still alive and stopped. */
static void report_com_fault(pid_t child_pid, const struct event *event)
{
    if (event->kind != EVENT_RUNTIME_EXCEPTION)
        return;

    const struct runtime_exception *ex = &event->data.exception;
    if (ex->signal_number != SIGSEGV || ex->signal_code != SEGV_ACCERR ||
        !ex->has_registers || !ex->has_fault_address ||
        ex->fault_address != ex->registers.rip)
        return;

    char path[64];
    snprintf(path, sizeof(path), "/proc/%ld/maps", (long)child_pid);
    FILE *maps = fopen(path, "r");
    if (maps == NULL)
        return;

    char line[1024];
    while (fgets(line, sizeof(line), maps) != NULL) {
        unsigned long start, end, object, vtable;
        char perms[5], interface[40];

        if (sscanf(line, "%lx-%lx %4s %*s %*s %*s /memfd:com:%39[^:]:%lx:%lx",
                   &start, &end, perms, interface, &object, &vtable) != 6)
            continue;

        unsigned long rip = (unsigned long)ex->registers.rip;
        if (rip < start || rip >= end || perms[0] != '-' ||
            perms[1] != '-' || perms[2] != '-')
            continue;

        unsigned long offset = rip - start;
        if (offset >= 512UL * 8 || offset % 8 != 0)
            continue;

        log_err("Unimplemented COM method: interface=%s object=0x%lx "
                "vtable=0x%lx slot=%lu offset=0x%lx",
                interface, object, vtable, offset / 8, offset);

        /* A CALL leaves its return address at the guest stack pointer. */
        uint64_t return_address = 0;
        struct iovec local = {&return_address, sizeof(return_address)};
        struct iovec remote = {(void *)(uintptr_t)ex->registers.rsp,
                               sizeof(return_address)};
        if (process_vm_readv(child_pid, &local, 1, &remote, 1, 0) ==
            (ssize_t)sizeof(return_address))
            log_err("COM method stack return address: 0x%llx",
                    (unsigned long long)return_address);
        break;
    }
    fclose(maps);
}

#endif

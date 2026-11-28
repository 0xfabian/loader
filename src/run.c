#define _GNU_SOURCE

#include <sys/syscall.h>
#include <sys/ptrace.h>
#include <sys/mman.h>
#include <asm/prctl.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

#include "pe_abi.h"
#include "image.h"
#include "misc.h"
#include "iat.h"
#include "log.h"
#include "pe.h"
#include "run.h"
#include "event.h"
#include "channel.h"
#include "disasm.h"

static int enter_pe(const struct pe_file *pe, struct pe_mapped_image *image, size_t page_size, int channel_fd, struct tiny_err *err)
{
    const struct pe_image_info *info = pe_file_info(pe);
    void *teb_page = MAP_FAILED;
    unsigned long previous_gs = 0;
    bool gs_changed = false;

    if (pe_image_enable_execution(image, err) != 0)
        return -1;

    teb_page = mmap(NULL, page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (teb_page == MAP_FAILED) {
        tiny_err_set(err, "cannot allocate initial zeroed TEB page: %s", strerror(errno));
        goto fail;
    }

    if (syscall(SYS_arch_prctl, ARCH_GET_GS, &previous_gs) != 0) {
        tiny_err_set(err, "cannot read current GS base: %s", strerror(errno));
        goto fail;
    }

    if (syscall(SYS_arch_prctl, ARCH_SET_GS, teb_page) != 0) {
        tiny_err_set(err, "cannot install initial TEB page as GS: %s", strerror(errno));
        goto fail;
    }

    gs_changed = true;

    /* TODO: Populate real TEB fields and invoke PE TLS callbacks before entry. */
    struct timespec entry_time;

    if (clock_gettime(CLOCK_MONOTONIC, &entry_time) != 0) {
        tiny_err_set(err, "cannot read monotonic clock before PE entry: %s", strerror(errno));
        goto fail;
    }

    if (channel_send_entry_started(channel_fd, &entry_time) != 0) {
        tiny_err_set(err, "cannot send PE-entry timestamp to parent: %s", strerror(errno));
        goto fail;
    }

    pe_entry_point_fn entry = (pe_entry_point_fn)(uintptr_t)(info->image_base + info->entry_rva);
    entry();

    if (syscall(SYS_arch_prctl, ARCH_SET_GS, previous_gs) != 0) {
        tiny_err_set(err, "cannot restore original GS base: %s", strerror(errno));
        goto fail;
    }

    gs_changed = false;
    (void)munmap(teb_page, page_size);

    return 0;

fail:
    if (gs_changed)
        (void)syscall(SYS_arch_prctl, ARCH_SET_GS, previous_gs);

    if (teb_page != MAP_FAILED)
        (void)munmap(teb_page, page_size);

    return -1;
}

static _Noreturn void start_child(struct comm_channel *channel, const struct pe_file *pe, struct pe_mapped_image *image, size_t page_size)
{
    struct tiny_err err = {0};

    channel_child_setup(channel);

    if (sigprocmask(SIG_SETMASK, &channel->original_mask, NULL) != 0)
        tiny_err_set(&err, "restore child signal mask: %s", strerror(errno));
    else if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0)
        tiny_err_set(&err, "PTRACE_TRACEME: %s", strerror(errno));
    else if (raise(SIGSTOP) != 0)
        tiny_err_set(&err, "initial stop: %s", strerror(errno));
    else if (enter_pe(pe, image, page_size, channel->pipe_write_fd, &err) == 0)
        _exit(0);

    _exit(channel_send_error(channel->pipe_write_fd, tiny_err_get(&err)) == 0 ? EXIT_FAILURE : 125);
}

/*
 * The child has stopped when this runs. A missing IAT call faults on the
 * instruction fetch itself, with both RIP and si_addr at the slot sentinel.
 */
static void record_missing_call(struct iat *iat, struct event *event)
{
    if (event->kind != EVENT_RUNTIME_EXCEPTION)
        return;

    struct runtime_exception *exception = &event->data.exception;

    if (exception->signal_number != SIGSEGV || exception->signal_code != SEGV_ACCERR || !exception->has_registers || !exception->has_fault_address)
        return;

    if (exception->fault_address != exception->registers.rip)
        return;

    struct iat_slot *slot = iat_find_sentinel(iat, exception->fault_address);

    if (slot != NULL && slot->patch == NULL) {
        atomic_fetch_add_explicit(&slot->num_calls, 1, memory_order_relaxed);
        exception->missing_slot = slot;
    }
}

static void print_elapsed(const struct timespec *entry_time)
{
    struct timespec end_time;

    if (clock_gettime(CLOCK_MONOTONIC, &end_time) != 0)
        return;

    time_t elapsed_seconds = end_time.tv_sec - entry_time->tv_sec;
    long elapsed_nanoseconds = end_time.tv_nsec - entry_time->tv_nsec;

    if (elapsed_nanoseconds < 0) {
        --elapsed_seconds;
        elapsed_nanoseconds += 1000000000L;
    }

    double seconds = (double)elapsed_seconds + (double)elapsed_nanoseconds / 1000000000.0;

    if (elapsed_seconds == 0)
        log_info("program ran for %.3f ms", seconds * 1000.0);
    else if (elapsed_seconds < 60)
        log_info("program ran for %.3f s", seconds);
    else if (elapsed_seconds < 3600)
        log_info("program ran for %jd min %.1f s", (intmax_t)elapsed_seconds / 60, elapsed_seconds % 60 + (double)elapsed_nanoseconds / 1000000000.0);
    else
        log_info("program ran for %jd h %jd min", (intmax_t)elapsed_seconds / 3600, (intmax_t)elapsed_seconds / 60 % 60);
}

int run_pe(const struct pe_file *pe, struct iat *iat, struct tiny_err *err)
{
    struct pe_mapped_image *image = NULL;
    long host_page_size = sysconf(_SC_PAGESIZE);
    struct comm_channel channel;
    struct event event = {0};
    int result = -1;

    if (pe == NULL || iat == NULL) {
        tiny_err_set(err, "parsed PE and IAT are required");
        return -1;
    }

    if (host_page_size <= 0) {
        tiny_err_set(err, "could not determine host page size");
        return -1;
    }

    size_t page_size = (size_t)host_page_size;

    if (pe_image_map_readonly(pe, &image, err) != 0)
        goto release_image;

    /* The parent installs all IAT mappings before the child inherits the image. */
    if (iat_install_run_targets(iat, image, err) != 0)
        goto release_image;

    if (channel_create(&channel, err) != 0)
        goto release_image;

    pid_t child_pid = fork();

    if (child_pid == 0)
        start_child(&channel, pe, image, page_size);

    if (child_pid < 0) {
        tiny_err_set(err, "fork: %s", strerror(errno));
        goto close_channel;
    }

    channel_parent_setup(&channel);
    bool has_entry_time = false;
    struct timespec entry_time = {0};

    for (;;) {
        result = channel_recv(&channel, child_pid, &event, err);

        if (result != 0)
            break;

        if (event.kind == EVENT_ENTRY_STARTED) {
            entry_time = event.data.entry_time;
            has_entry_time = true;
            continue;
        }

        if (has_entry_time)
            print_elapsed(&entry_time);

        record_missing_call(iat, &event);
        event_print(&event);

        if (event.kind == EVENT_RUNTIME_EXCEPTION)
            disasm_print_exception_context(pe, &event.data.exception);

        break;
    }

close_channel:
    if (channel_destroy(&channel, result == 0 ? err : NULL) != 0)
        result = -1;

release_image:
    pe_image_unmap(image);

    return result;
}

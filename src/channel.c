#define _GNU_SOURCE

#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "channel.h"
#include "log.h"
#include "terminal.h"
#include "com_fault.h"

enum channel_source {
    CHANNEL_SOURCE_PIPE = 1,
    CHANNEL_SOURCE_SIGNAL,
};

struct channel_tracee {
    pid_t tid;
    bool awaiting_initial_stop;
    bool exited;
    bool faulted;
};

static void close_fd(int *fd)
{
    if (*fd >= 0) {
        (void)close(*fd);
        *fd = -1;
    }
}

static int add_event_source(int epoll_fd, int fd, uint32_t tag, struct tiny_err *err)
{
    struct epoll_event event = {
        .events = EPOLLIN | EPOLLHUP | EPOLLERR,
        .data.u32 = tag,
    };

    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &event) != 0) {
        tiny_err_set(err, "epoll_ctl: %s", strerror(errno));
        return -1;
    }

    return 0;
}

int channel_create(struct comm_channel *channel, struct tiny_err *err)
{
    if (channel == NULL) {
        tiny_err_set(err, "communication channel output is required");
        return -1;
    }

    *channel = (struct comm_channel){
        .pipe_read_fd = -1,
        .pipe_write_fd = -1,
        .signal_fd = -1,
        .epoll_fd = -1,
    };

    const char *isolate = getenv("LOADER_ISOLATE_THREAD_FAULTS");
    channel->isolate_thread_faults = isolate != NULL && strcmp(isolate, "1") == 0;

    sigset_t watched_signals;

    sigemptyset(&watched_signals);
    sigaddset(&watched_signals, SIGCHLD);

    if (sigprocmask(SIG_BLOCK, &watched_signals, &channel->original_mask) != 0) {
        tiny_err_set(err, "block SIGCHLD for signalfd: %s", strerror(errno));
        return -1;
    }

    channel->signal_mask_blocked = true;

    int pipe_fds[2];

    if (pipe2(pipe_fds, O_CLOEXEC | O_NONBLOCK) != 0) {
        tiny_err_set(err, "diagnostic pipe: %s", strerror(errno));
        (void)channel_destroy(channel, NULL);
        return -1;
    }

    channel->pipe_read_fd = pipe_fds[0];
    channel->pipe_write_fd = pipe_fds[1];
    channel->signal_fd = signalfd(-1, &watched_signals, SFD_CLOEXEC | SFD_NONBLOCK);

    if (channel->signal_fd < 0) {
        tiny_err_set(err, "signalfd: %s", strerror(errno));
        (void)channel_destroy(channel, NULL);
        return -1;
    }

    channel->epoll_fd = epoll_create1(EPOLL_CLOEXEC);

    if (channel->epoll_fd < 0) {
        tiny_err_set(err, "epoll_create1: %s", strerror(errno));
        (void)channel_destroy(channel, NULL);
        return -1;
    }

    if (add_event_source(channel->epoll_fd, channel->pipe_read_fd, CHANNEL_SOURCE_PIPE, err) != 0 ||
        add_event_source(channel->epoll_fd, channel->signal_fd, CHANNEL_SOURCE_SIGNAL, err) != 0) {
        (void)channel_destroy(channel, NULL);
        return -1;
    }

    return 0;
}

void channel_child_setup(struct comm_channel *channel)
{
    if (channel == NULL)
        return;

    close_fd(&channel->pipe_read_fd);
    close_fd(&channel->signal_fd);
    close_fd(&channel->epoll_fd);
}

void channel_parent_setup(struct comm_channel *channel)
{
    if (channel == NULL)
        return;

    close_fd(&channel->pipe_write_fd);
}

static int read_child_event(struct comm_channel *channel, struct event *event, struct tiny_err *err)
{
    struct event received_event;
    ssize_t count;

    do {
        count = read(channel->pipe_read_fd, &received_event, sizeof(received_event));
    } while (count < 0 && errno == EINTR);

    if (count == 0) {
        close_fd(&channel->pipe_read_fd);
        return 0;
    }

    if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        return 0;

    if (count < 0) {
        tiny_err_set(err, "read child setup error: %s", strerror(errno));
        return -1;
    }

    if ((size_t)count != sizeof(received_event)) {
        tiny_err_set(err, "incomplete child event record");
        return -1;
    }

    if (received_event.kind == EVENT_ENTRY_STARTED) {
        *event = received_event;
        return 1;
    }

    if (received_event.kind != EVENT_SETUP_ERROR) {
        tiny_err_set(err, "child sent an invalid event kind");
        return -1;
    }

    *event = received_event;

    return 1;
}

static int drain_signal_events(int fd, struct tiny_err *err)
{
    struct signalfd_siginfo info;

    for (;;) {
        ssize_t count = read(fd, &info, sizeof(info));

        if (count == sizeof(info))
            continue;

        if (count < 0 && errno == EINTR)
            continue;

        if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return 0;

        tiny_err_set(err, "read signalfd: %s", count < 0 ? strerror(errno) : "incomplete signal event");
        return -1;
    }
}

/*
 * The pipe has one writer and carries at most one bounded diagnostic. Closing
 * the writer simply means there will be no further text. waitpid supplies the
 * child's actual exit status.
 */
static int wait_for_activity(struct comm_channel *channel, struct tiny_err *err)
{
    struct epoll_event ready;
    int count;

    do {
        count = epoll_wait(channel->epoll_fd, &ready, 1, -1);
    } while (count < 0 && errno == EINTR);

    if (count < 0) {
        tiny_err_set(err, "epoll_wait: %s", strerror(errno));
        return -1;
    }

    if (ready.events & EPOLLERR) {
        tiny_err_set(err, "epoll reported an error on the child channel");
        return -1;
    }

    if (ready.data.u32 == CHANNEL_SOURCE_SIGNAL)
        return drain_signal_events(channel->signal_fd, err);

    return 0;
}

int channel_send_error(int fd, const char *message)
{
    static const char fallback[] = "child setup failed without a diagnostic";
    struct event event = {.kind = EVENT_SETUP_ERROR};

    if (message == NULL)
        message = fallback;

    (void)snprintf(event.data.setup_error, sizeof(event.data.setup_error), "%s", message);

    ssize_t written;

    do {
        written = write(fd, &event, sizeof(event));
    } while (written < 0 && errno == EINTR);

    return written == (ssize_t)sizeof(event) ? 0 : -1;
}

int channel_send_entry_started(int fd, const struct timespec *entry_time)
{
    if (entry_time == NULL)
        return -1;

    struct event event = {
        .kind = EVENT_ENTRY_STARTED,
        .data.entry_time = *entry_time,
    };
    ssize_t written;

    do {
        written = write(fd, &event, sizeof(event));
    } while (written < 0 && errno == EINTR);

    return written == (ssize_t)sizeof(event) ? 0 : -1;
}

int channel_destroy(struct comm_channel *channel, struct tiny_err *err)
{
    if (channel == NULL)
        return 0;

    close_fd(&channel->pipe_read_fd);
    close_fd(&channel->pipe_write_fd);
    close_fd(&channel->signal_fd);
    close_fd(&channel->epoll_fd);

    if (channel->signal_mask_blocked && sigprocmask(SIG_SETMASK, &channel->original_mask, NULL) != 0) {
        tiny_err_set(err, "restore signal mask: %s", strerror(errno));
        return -1;
    }

    free(channel->tracees);

    *channel = (struct comm_channel){
        .pipe_read_fd = -1,
        .pipe_write_fd = -1,
        .signal_fd = -1,
        .epoll_fd = -1,
    };

    return 0;
}

static struct channel_tracee *find_tracee(struct comm_channel *channel, pid_t tid)
{
    for (size_t index = 0; index < channel->tracee_count; ++index) {
        if (channel->tracees[index].tid == tid)
            return &channel->tracees[index];
    }

    return NULL;
}

static int add_tracee(struct comm_channel *channel, pid_t tid, bool awaiting_initial_stop, struct tiny_err *err)
{
    if (find_tracee(channel, tid) != NULL)
        return 0;

    if (channel->tracee_count == channel->tracee_capacity) {
        size_t next_capacity = channel->tracee_capacity == 0 ? 16 : channel->tracee_capacity * 2;

        if (next_capacity < channel->tracee_capacity || next_capacity > SIZE_MAX / sizeof(*channel->tracees)) {
            tiny_err_set(err, "ptrace tracee list is too large");
            return -1;
        }

        struct channel_tracee *tracees = realloc(channel->tracees, next_capacity * sizeof(*tracees));

        if (tracees == NULL) {
            tiny_err_set(err, "cannot grow ptrace tracee list");
            return -1;
        }

        channel->tracees = tracees;
        channel->tracee_capacity = next_capacity;
    }

    channel->tracees[channel->tracee_count++] = (struct channel_tracee){
        .tid = tid,
        .awaiting_initial_stop = awaiting_initial_stop,
    };

    return 0;
}

static size_t active_tracee_count(const struct comm_channel *channel)
{
    size_t active = 0;

    for (size_t index = 0; index < channel->tracee_count; ++index) {
        if (!channel->tracees[index].exited)
            ++active;
    }

    return active;
}

/* Counts tracees that have not exited or been deliberately parked. A thread
 * blocked in a syscall still counts; this is not a scheduler-runnable count. */
static size_t nonfaulted_tracee_count(const struct comm_channel *channel)
{
    size_t count = 0;

    for (size_t index = 0; index < channel->tracee_count; ++index) {
        const struct channel_tracee *tracee = &channel->tracees[index];
        if (!tracee->exited && !tracee->faulted)
            ++count;
    }

    return count;
}

static bool is_fault_signal(int signal_number);

static void log_additional_fault(pid_t tid, int status, size_t *reported)
{
    enum { MAX_REPORTED_SECONDARY_FAULTS = 8 };

    if ((unsigned int)status >> 16 != 0 || !WIFSTOPPED(status) || !is_fault_signal(WSTOPSIG(status)))
        return;

    siginfo_t info;

    if (ptrace(PTRACE_GETSIGINFO, tid, NULL, &info) < 0 || info.si_code <= 0)
        return;

    bool color = terminal_color_enabled(stderr);

    if (*reported < MAX_REPORTED_SECONDARY_FAULTS) {
        struct user_regs_struct registers;

        if (ptrace(PTRACE_GETREGS, tid, NULL, &registers) == 0) {
            log_warn("additional guest fault: tid=%s%ld%s signal=%d code=%d RIP=0x%016" PRIx64 " address=0x%016" PRIxPTR,
                     terminal_thread_id_color(color), (long)tid, terminal_color_reset(color), info.si_signo, info.si_code,
                     (uint64_t)registers.rip, (uintptr_t)info.si_addr);
        } else {
            log_warn("additional guest fault: tid=%s%ld%s signal=%d code=%d (registers unavailable)",
                     terminal_thread_id_color(color), (long)tid, terminal_color_reset(color), info.si_signo, info.si_code);
        }

        ++*reported;
    }
}

static void terminate_child(pid_t child_pid)
{
    size_t reported_secondary_faults = 0;

    (void)kill(child_pid, SIGKILL);

    for (;;) {
        int status;
        pid_t waited = waitpid(-1, &status, __WALL);

        if (waited < 0) {
            if (errno == EINTR)
                continue;

            return;
        }

        if (WIFSTOPPED(status)) {
            log_additional_fault(waited, status, &reported_secondary_faults);
            (void)ptrace(PTRACE_CONT, waited, NULL, SIGKILL);
        }
    }
}

static bool is_fault_signal(int signal_number)
{
    return signal_number == SIGSEGV || signal_number == SIGBUS || signal_number == SIGILL || signal_number == SIGFPE || signal_number == SIGTRAP;
}

static int capture_exception(pid_t child_pid, pid_t tid, const siginfo_t *info, struct event *event, struct tiny_err *err)
{
    struct runtime_exception *exception;

    *event = (struct event){.kind = EVENT_RUNTIME_EXCEPTION};
    exception = &event->data.exception;
    exception->pid = child_pid;
    exception->tid = tid;
    exception->signal_number = info->si_signo;
    exception->signal_code = info->si_code;
    exception->has_fault_address = info->si_code != SI_KERNEL;

    if (exception->has_fault_address)
        exception->fault_address = (uintptr_t)info->si_addr;

    if (ptrace(PTRACE_GETREGS, tid, NULL, &exception->registers) < 0) {
        if (errno == ESRCH)
            return 0;

        tiny_err_set(err, "PTRACE_GETREGS for tid %ld: %s", (long)tid, strerror(errno));
        return -1;
    }

    exception->has_registers = true;

    /* Stack bytes add context, but a bad stack must not discard the registers. */
    for (size_t offset = 0; offset < sizeof(exception->stack_bytes); offset += sizeof(long)) {
        uintptr_t address = (uintptr_t)exception->registers.rsp;

        if (address > UINTPTR_MAX - offset)
            break;

        errno = 0;
        long value = ptrace(PTRACE_PEEKDATA, tid, (void *)(address + offset), NULL);

        if (value == -1 && errno != 0)
            break;

        size_t bytes_to_copy = sizeof(value);

        if (bytes_to_copy > sizeof(exception->stack_bytes) - offset)
            bytes_to_copy = sizeof(exception->stack_bytes) - offset;

        memcpy(exception->stack_bytes + offset, &value, bytes_to_copy);
        exception->stack_bytes_count += bytes_to_copy;

        if (offset == 0) {
            exception->has_return_address = true;
            exception->return_address = (uintptr_t)(unsigned long)value;
        }
    }

    return 0;
}

static int finish_exit(pid_t pid, int status, struct event *event)
{
    if (WIFEXITED(status)) {
        *event = (struct event){.kind = EVENT_PROCESS_EXIT};
        event->data.process_exit.pid = pid;
        event->data.process_exit.status = WEXITSTATUS(status);
    } else {
        *event = (struct event){.kind = EVENT_RUNTIME_EXCEPTION};
        event->data.exception.pid = pid;
        event->data.exception.tid = pid;
        event->data.exception.signal_number = WTERMSIG(status);
    }

    return 0;
}

/*
 * SIGCHLD is a standard signal and may coalesce multiple ptrace state changes.
 * Drain every currently waitable tracee status after each wakeup so no stopped
 * thread is left behind waiting for a notification that was already consumed.
 */
static int drain_tracee_statuses(struct comm_channel *channel, pid_t child_pid, struct event *event, struct tiny_err *err)
{
    for (;;) {
        int status;
        pid_t tid = waitpid(-1, &status, WNOHANG | WUNTRACED | __WALL);

        if (tid == 0) {
            /* The final isolated fault has already been delivered to run_pe.
             * Only reap after all pending wait statuses have been drained. */
            if (channel->isolate_thread_faults && active_tracee_count(channel) != 0 &&
                nonfaulted_tracee_count(channel) == 0) {
                log_info("all remaining tracees are faulted; terminating guest process");
                terminate_child(child_pid);
                return finish_exit(child_pid, SIGKILL, event) == 0 ? 1 : -1;
            }
            return 0;
        }

        if (tid < 0) {
            if (errno == EINTR)
                continue;

            if (errno == ECHILD) {
                if (active_tracee_count(channel) == 0 && channel->child_status_valid)
                    return finish_exit(child_pid, channel->child_status, event) == 0 ? 1 : -1;

                tiny_err_set(err, "waitpid reported no tracees while %zu guest threads remain active", active_tracee_count(channel));
                return -1;
            }

            tiny_err_set(err, "waitpid for traced guest threads: %s", strerror(errno));
            return -1;
        }

        struct channel_tracee *tracee = find_tracee(channel, tid);

        if (tracee == NULL) {
            /*
             * The initial stop of an automatically attached thread may
             * be observed before its parent's PTRACE_EVENT_CLONE.
             */
            bool awaiting_initial_stop = tid != child_pid;

            if (add_tracee(channel, tid, awaiting_initial_stop, err) != 0)
                return -1;

            tracee = find_tracee(channel, tid);
        }

        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            tracee->exited = true;

            if (tid == child_pid) {
                channel->child_status = status;
                channel->child_status_valid = true;
            }

            if (active_tracee_count(channel) == 0) {
                int exit_status = channel->child_status_valid ? channel->child_status : status;
                return finish_exit(child_pid, exit_status, event) == 0 ? 1 : -1;
            }

            continue;
        }

        if (!WIFSTOPPED(status))
            continue;

        int signal_number = WSTOPSIG(status);
        unsigned int ptrace_event = (unsigned int)status >> 16;

        log_dbg("ptrace stop: tid=%ld signal=%d event=%u awaiting=%d", (long)tid, signal_number, ptrace_event, tracee->awaiting_initial_stop);

        if (!channel->child_started && tid == child_pid && signal_number == SIGSTOP) {
            long options = PTRACE_O_EXITKILL | PTRACE_O_TRACECLONE;

            if (ptrace(PTRACE_SETOPTIONS, tid, NULL, (void *)(uintptr_t)options) < 0) {
                tiny_err_set(err, "PTRACE_SETOPTIONS for tid %ld: %s", (long)tid, strerror(errno));
                return -1;
            }

            channel->child_started = true;

            if (ptrace(PTRACE_CONT, tid, NULL, NULL) < 0) {
                tiny_err_set(err, "PTRACE_CONT for initial thread %ld: %s", (long)tid, strerror(errno));
                return -1;
            }

            continue;
        }

        if (ptrace_event == PTRACE_EVENT_CLONE) {
            unsigned long new_tid;

            if (ptrace(PTRACE_GETEVENTMSG, tid, NULL, &new_tid) < 0) {
                tiny_err_set(err, "PTRACE_GETEVENTMSG for clone from tid %ld: %s", (long)tid, strerror(errno));
                return -1;
            }

            if (new_tid == 0 || new_tid > INT_MAX) {
                tiny_err_set(err, "clone event returned an invalid guest thread ID");
                return -1;
            }

            /*
             * The new thread may already be registered and its initial
             * stop may already have been consumed.
             */
            if (find_tracee(channel, (pid_t)new_tid) == NULL) {
                if (add_tracee(channel, (pid_t)new_tid, true, err) != 0)
                    return -1;
            }

            if (ptrace(PTRACE_CONT, tid, NULL, NULL) < 0) {
                tiny_err_set(err, "PTRACE_CONT after clone event for tid %ld: %s", (long)tid, strerror(errno));
                return -1;
            }

            continue;
        }

        if (tracee->awaiting_initial_stop && signal_number == SIGSTOP) {
            tracee->awaiting_initial_stop = false;

            if (ptrace(PTRACE_CONT, tid, NULL, NULL) < 0) {
                tiny_err_set(err, "PTRACE_CONT for new thread %ld: %s", (long)tid, strerror(errno));
                return -1;
            }

            continue;
        }

        siginfo_t signal_info;

        if (ptrace(PTRACE_GETSIGINFO, tid, NULL, &signal_info) < 0) {
            if (errno == EINVAL) {
                tiny_err_set(err, "tracee tid %ld entered an unsupported group stop (signal %d)", (long)tid, signal_number);
            } else {
                tiny_err_set(err, "cannot inspect stop for tid %ld signal %d: %s", (long)tid, signal_number, strerror(errno));
            }

            return -1;
        }

        if (is_fault_signal(signal_number) && signal_info.si_code > 0) {
            int result = capture_exception(child_pid, tid, &signal_info, event, err);

            if (result != 0)
                return -1; /* channel_recv performs fatal-error cleanup. */

            report_com_fault(child_pid, event);

            if (channel->isolate_thread_faults) {
                tracee->faulted = true;
                event->data.exception.thread_isolated = true;
                event->data.exception.remaining_tracees = nonfaulted_tracee_count(channel);
                /* Do not inject the fatal signal and do not PTRACE_CONT.
                 * Other tracees continue while the parent prints this event. */
                return 1;
            }

            terminate_child(child_pid);
            return 1;
        }

        if (ptrace(PTRACE_CONT, tid, NULL, (void *)(intptr_t)signal_number) < 0) {
            tiny_err_set(err, "PTRACE_CONT for tid %ld: %s", (long)tid, strerror(errno));
            return -1;
        }
    }
}

int channel_recv(struct comm_channel *channel, pid_t child_pid, struct event *event, struct tiny_err *err)
{
    if (channel == NULL || event == NULL || child_pid <= 0) {
        tiny_err_set(err, "communication channel and run event output are required");
        return -1;
    }

    if (add_tracee(channel, child_pid, false, err) != 0)
        return -1;

    for (;;) {
        /* Check pending pipe and waitpid events before sleeping. A previous
         * channel_recv may have consumed the shared SIGCHLD notification
         * but returned after reporting just one of several pending stops. */
        if (channel->pipe_read_fd >= 0) {
            int received = read_child_event(channel, event, err);

            if (received < 0)
                break;

            if (received == 1) {
                if (event->kind == EVENT_SETUP_ERROR)
                    terminate_child(child_pid);

                return 0;
            }
        }

        int result = drain_tracee_statuses(channel, child_pid, event, err);

        if (result > 0)
            return 0;

        if (result < 0)
            break;

        if (wait_for_activity(channel, err) != 0)
            break;
    }

    terminate_child(child_pid);

    return -1;
}

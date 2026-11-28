#define _GNU_SOURCE

#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "channel.h"

enum channel_source {
    CHANNEL_SOURCE_PIPE = 1,
    CHANNEL_SOURCE_SIGNAL,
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

    *channel = (struct comm_channel){
        .pipe_read_fd = -1,
        .pipe_write_fd = -1,
        .signal_fd = -1,
        .epoll_fd = -1,
    };

    return 0;
}

static pid_t wait_child(pid_t pid, int *status, int options)
{
    pid_t waited;

    do {
        waited = waitpid(pid, status, options);
    } while (waited < 0 && errno == EINTR);

    return waited;
}

static void terminate_child(pid_t pid)
{
    int status;

    if (kill(pid, SIGKILL) == 0) {
        while (wait_child(pid, &status, 0) == pid && WIFSTOPPED(status))
            (void)ptrace(PTRACE_CONT, pid, NULL, SIGKILL);
    }
}

static bool is_fault_signal(int signal_number)
{
    return signal_number == SIGSEGV || signal_number == SIGBUS || signal_number == SIGILL || signal_number == SIGFPE || signal_number == SIGTRAP;
}

static int capture_exception(pid_t pid, const siginfo_t *info, struct event *event, struct tiny_err *err)
{
    struct runtime_exception *exception = &event->data.exception;

    *event = (struct event){.kind = EVENT_RUNTIME_EXCEPTION};

    if (ptrace(PTRACE_GETREGS, pid, NULL, &exception->registers) < 0) {
        tiny_err_set(err, "PTRACE_GETREGS: %s", strerror(errno));
        return -1;
    }

    exception->pid = pid;
    exception->signal_number = info->si_signo;
    exception->signal_code = info->si_code;
    exception->has_registers = true;
    exception->has_fault_address = info->si_code != SI_KERNEL;

    if (exception->has_fault_address)
        exception->fault_address = (uintptr_t)info->si_addr;

    /* Stack bytes add context, but a bad stack must not discard the registers. */
    for (size_t offset = 0; offset < sizeof(exception->stack_bytes); offset += sizeof(long)) {
        uintptr_t address = (uintptr_t)exception->registers.rsp;

        if (address > UINTPTR_MAX - offset)
            break;

        errno = 0;
        long value = ptrace(PTRACE_PEEKDATA, pid, (void *)(address + offset), NULL);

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
        event->data.exception.signal_number = WTERMSIG(status);
    }

    return 0;
}

int channel_recv(struct comm_channel *channel, pid_t child_pid, struct event *event, struct tiny_err *err)
{
    if (channel == NULL || event == NULL || child_pid <= 0) {
        tiny_err_set(err, "communication channel and run event output are required");
        return -1;
    }

    int deliver_signal = 0;
    for (;;) {
        if (wait_for_activity(channel, err) != 0)
            break;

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

        int status;
        pid_t waited = wait_child(child_pid, &status, WNOHANG | WUNTRACED);

        if (waited < 0) {
            int wait_error = errno;

            tiny_err_set(err, "waitpid: %s", strerror(wait_error));

            if (wait_error != ECHILD)
                terminate_child(child_pid);

            return -1;
        }

        if (waited == 0)
            continue;

        if (WIFEXITED(status) || WIFSIGNALED(status))
            return finish_exit(child_pid, status, event);

        int signal_number = WSTOPSIG(status);

        if (!channel->child_started && signal_number == SIGSTOP) {
            if (ptrace(PTRACE_SETOPTIONS, child_pid, NULL, PTRACE_O_EXITKILL) < 0) {
                tiny_err_set(err, "PTRACE_SETOPTIONS: %s", strerror(errno));
                break;
            }

            channel->child_started = true;
            deliver_signal = 0;
        } else {
            siginfo_t signal_info;

            if (ptrace(PTRACE_GETSIGINFO, child_pid, NULL, &signal_info) < 0) {
                if (errno == EINVAL)
                    tiny_err_set(err, "child entered an unsupported group stop (signal %d)", signal_number);
                else
                    tiny_err_set(err, "cannot inspect stop for signal %d: %s", signal_number, strerror(errno));

                break;
            }

            if (is_fault_signal(signal_number) && signal_info.si_code > 0) {
                int result = capture_exception(child_pid, &signal_info, event, err);

                terminate_child(child_pid);
                return result;
            }

            deliver_signal = signal_number;
        }

        if (ptrace(PTRACE_CONT, child_pid, NULL, deliver_signal) < 0) {
            tiny_err_set(err, "PTRACE_CONT: %s", strerror(errno));
            break;
        }
    }

    terminate_child(child_pid);

    return -1;
}

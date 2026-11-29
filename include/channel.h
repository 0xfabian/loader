#ifndef __LOADER_CHANNEL_H__
#define __LOADER_CHANNEL_H__

#include <signal.h>
#include <stddef.h>

#include "event.h"
#include "tiny_err.h"

struct channel_tracee;

struct comm_channel {
    int pipe_read_fd;
    int pipe_write_fd;
    int signal_fd;
    int epoll_fd;
    sigset_t original_mask;
    bool signal_mask_blocked;
    bool child_started;
    bool isolate_thread_faults;
    struct channel_tracee *tracees;
    size_t tracee_count;
    size_t tracee_capacity;
    int child_status;
    bool child_status_valid;
};

/**
 * @brief Create the pipe, SIGCHLD descriptor, and epoll set.
 *
 * @param channel Receives initialized channel state.
 * @param err Receives setup failure details.
 *
 * @return Zero on success; nonzero on system setup failure.
 */
int channel_create(struct comm_channel *channel, struct tiny_err *err);

/**
 * @brief Close parent-only channel descriptors in the child after fork.
 *
 * @param channel Channel inherited across fork.
 */
void channel_child_setup(struct comm_channel *channel);

/**
 * @brief Close the child's pipe writer in the parent after fork.
 *
 * @param channel Parent channel.
 */
void channel_parent_setup(struct comm_channel *channel);

/**
 * @brief Receive one entry-start, setup-error, runtime-exception, or process-exit event.
 *
 * @param channel Initialized parent channel.
 * @param child_pid Child process to supervise and reap.
 * @param event Receives the next event; an isolated fault is nonterminal.
 * @param err Receives channel or ptrace failure details.
 *
 * @return Zero when an event is received; nonzero on failure.
 */
int channel_recv(struct comm_channel *channel, pid_t child_pid, struct event *event, struct tiny_err *err);

/**
 * @brief Send one bounded setup-error string from the child to the parent.
 *
 * @param fd Child pipe writer.
 * @param message Setup error string, or NULL for a generic message.
 *
 * @return Zero when sent; nonzero on write failure.
 */
int channel_send_error(int fd, const char *message);

/**
 * @brief Send the child's PE-entry timestamp as an event.
 *
 * @param fd Child pipe writer.
 * @param entry_time Monotonic timestamp captured immediately before entry.
 *
 * @return Zero when sent; nonzero on write failure.
 */
int channel_send_entry_started(int fd, const struct timespec *entry_time);

/**
 * @brief Close channel descriptors and restore the parent's signal mask.
 *
 * @param channel Channel to release.
 * @param err Receives signal-mask restoration failure details.
 *
 * @return Zero on success; nonzero if restoration fails.
 */
int channel_destroy(struct comm_channel *channel, struct tiny_err *err);

#endif /* __LOADER_CHANNEL_H__ */

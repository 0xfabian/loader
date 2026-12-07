#ifndef __LOADER_EVENT_H__
#define __LOADER_EVENT_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/user.h>
#include <time.h>

#include "tiny_err.h"

struct iat_slot;

enum event_kind {
    EVENT_ENTRY_STARTED,
    EVENT_SETUP_ERROR,
    EVENT_RUNTIME_EXCEPTION,
    EVENT_PROCESS_EXIT,
};

struct runtime_exception {
    pid_t pid; /* Child process ID. */
    pid_t tid; /* Guest thread ID whose ptrace stop produced this event. */
    int signal_number;
    int signal_code;
    bool has_registers;
    bool has_fault_address;
    uintptr_t fault_address;
    bool has_return_address;
    uintptr_t return_address;
    uint8_t stack_bytes[64];
    size_t stack_bytes_count;
    struct user_regs_struct registers;
    const struct iat_slot *missing_slot;
    bool thread_isolated;     /* Nonterminal: tracee remains in its fault stop. */
    size_t remaining_tracees; /* Live tracees not isolated, including host threads. */
};

struct event {
    enum event_kind kind;
    union {
        struct timespec entry_time;
        char setup_error[TINY_ERR_BUFFER_SIZE];
        struct runtime_exception exception;
        struct {
            pid_t pid;
            int status;
        } process_exit;
    } data;
};

/**
 * @brief Print a run event.
 *
 * @param event Setup error, runtime exception, or process exit.
 */
void event_print(const struct event *event);

#endif /* __LOADER_EVENT_H__ */

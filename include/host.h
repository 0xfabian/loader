#ifndef __LOADER_HOST_H__
#define __LOADER_HOST_H__

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/**
 * @brief Borrow a named export from the currently executing guest image.
 *
 * @param name Case-sensitive export name.
 * @param size Required contiguous byte count at the exported address.
 *
 * @return Guest address valid during guest execution, or NULL if unavailable.
 */
void *host_guest_export(const char *name, size_t size);

/** @brief Borrow a checked guest-image address at an RVA. */
void *host_guest_rva(uint32_t rva, size_t size);

/* Host callbacks use the native System V ABI. */
typedef void (*host_callback_fn)(void *userdata);

/*
 * Execute a callback on the host main thread.
 *
 * If wait is true, block until the callback completes.
 * If already on the main thread, execute immediately.
 *
 * For asynchronous requests, userdata must remain valid
 * until execution or shutdown.
 */
bool host_main_thread_invoke(
    host_callback_fn callback,
    void *userdata,
    bool wait
);

/* Check whether the calling thread is the host main thread. */
bool host_main_thread_is_current(void);

/*
 * Register a periodic main-thread callback.
 * The callback must be nonblocking.
 */
bool host_main_thread_register(
    host_callback_fn callback,
    void *userdata
);

#endif /* __LOADER_HOST_H__ */

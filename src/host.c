#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <time.h>

#include "host_internal.h"

struct host_request {
    host_callback_fn callback;
    void *userdata;
    struct host_request *next;
    bool synchronous;
    bool finished;
    bool executed;
};

struct host_pump {
    host_callback_fn callback;
    void *userdata;
    struct host_pump *next;
};

static pthread_mutex_t host_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t host_cond = PTHREAD_COND_INITIALIZER;

static pthread_t host_owner;
static bool host_active;
static bool host_stopping;

static struct host_request *request_head;
static struct host_request *request_tail;
static struct host_pump *pump_head;

bool host_main_thread_is_current(void)
{
    pthread_mutex_lock(&host_mutex);

    bool current = host_active &&
                   pthread_equal(pthread_self(), host_owner);

    pthread_mutex_unlock(&host_mutex);

    return current;
}

bool host_main_thread_invoke(host_callback_fn callback,
                             void *userdata, bool wait)
{
    if (callback == NULL)
        return false;

    pthread_mutex_lock(&host_mutex);

    if (!host_active || host_stopping) {
        pthread_mutex_unlock(&host_mutex);
        return false;
    }

    /* Avoid deadlocking when invoked from the main thread. */
    if (pthread_equal(pthread_self(), host_owner)) {
        pthread_mutex_unlock(&host_mutex);
        callback(userdata);
        return true;
    }

    struct host_request *request = calloc(1, sizeof(*request));

    if (request == NULL) {
        pthread_mutex_unlock(&host_mutex);
        return false;
    }

    request->callback = callback;
    request->userdata = userdata;
    request->synchronous = wait;

    /*
     * Prevent cancellation from abandoning a synchronous
     * request whose userdata may reside on the caller's stack.
     */
    int previous_cancel_state = PTHREAD_CANCEL_ENABLE;

    if (wait)
        pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,
                               &previous_cancel_state);

    if (request_tail != NULL)
        request_tail->next = request;
    else
        request_head = request;

    request_tail = request;

    pthread_cond_broadcast(&host_cond);

    if (!wait) {
        pthread_mutex_unlock(&host_mutex);
        return true;
    }

    while (!request->finished)
        pthread_cond_wait(&host_cond, &host_mutex);

    bool executed = request->executed;

    free(request);

    pthread_mutex_unlock(&host_mutex);

    pthread_setcancelstate(previous_cancel_state, NULL);

    return executed;
}

bool host_main_thread_register(host_callback_fn callback,
                               void *userdata)
{
    if (callback == NULL)
        return false;

    pthread_mutex_lock(&host_mutex);

    if (!host_active || host_stopping) {
        pthread_mutex_unlock(&host_mutex);
        return false;
    }

    struct host_pump *pump = malloc(sizeof(*pump));

    if (pump == NULL) {
        pthread_mutex_unlock(&host_mutex);
        return false;
    }

    *pump = (struct host_pump){
        .callback = callback,
        .userdata = userdata,
        .next = pump_head,
    };

    pump_head = pump;

    pthread_cond_broadcast(&host_cond);
    pthread_mutex_unlock(&host_mutex);

    return true;
}

struct host_entry {
    host_callback_fn callback;
    void *userdata;
};

static void host_entry_finished(void *userdata)
{
    (void)userdata;

    pthread_mutex_lock(&host_mutex);

    host_stopping = true;

    pthread_cond_broadcast(&host_cond);
    pthread_mutex_unlock(&host_mutex);
}

static void *host_entry_start(void *userdata)
{
    struct host_entry *entry = userdata;

    pthread_cleanup_push(host_entry_finished, NULL);

    entry->callback(entry->userdata);

    pthread_cleanup_pop(1);

    return NULL;
}

/* Caller must hold host_mutex. */
static void complete_request(struct host_request *request,
                             bool executed)
{
    if (request->synchronous) {
        request->executed = executed;
        request->finished = true;

        pthread_cond_broadcast(&host_cond);
    } else {
        free(request);
    }
}

/* Sleep for up to 10 ms between periodic callbacks. */
static void wait_for_pump(void)
{
    struct timespec deadline;

    if (clock_gettime(CLOCK_REALTIME, &deadline) != 0)
        return;

    deadline.tv_nsec += 10 * 1000 * 1000;

    if (deadline.tv_nsec >= 1000 * 1000 * 1000) {
        ++deadline.tv_sec;
        deadline.tv_nsec -= 1000 * 1000 * 1000;
    }

    (void)pthread_cond_timedwait(&host_cond,
                                 &host_mutex,
                                 &deadline);
}

int host_run(host_callback_fn entry, void *userdata)
{
    if (entry == NULL)
        return EINVAL;

    pthread_mutex_lock(&host_mutex);

    if (host_active) {
        pthread_mutex_unlock(&host_mutex);
        return EBUSY;
    }

    host_owner = pthread_self();
    host_active = true;
    host_stopping = false;

    pthread_mutex_unlock(&host_mutex);

    struct host_entry context = {
        .callback = entry,
        .userdata = userdata,
    };

    pthread_t guest;

    int error = pthread_create(&guest, NULL,
                               host_entry_start, &context);

    pthread_mutex_lock(&host_mutex);

    if (error != 0)
        host_stopping = true;

    while (!host_stopping) {
        /*
         * Process one queued request per iteration, then
         * execute periodic callbacks.
         */
        struct host_request *request = request_head;

        if (request != NULL) {
            request_head = request->next;

            if (request_head == NULL)
                request_tail = NULL;

            pthread_mutex_unlock(&host_mutex);

            request->callback(request->userdata);

            pthread_mutex_lock(&host_mutex);

            complete_request(request, true);
        }

        if (host_stopping)
            break;

        /*
         * Registered pump nodes remain immutable until
         * shutdown, allowing traversal without the lock.
         */
        struct host_pump *pumps = pump_head;

        pthread_mutex_unlock(&host_mutex);

        for (struct host_pump *pump = pumps;
             pump != NULL;
             pump = pump->next) {
            pump->callback(pump->userdata);
        }

        pthread_mutex_lock(&host_mutex);

        if (!host_stopping && request_head == NULL) {
            if (pump_head != NULL)
                wait_for_pump();
            else
                pthread_cond_wait(&host_cond, &host_mutex);
        }
    }

    /* Reject pending requests and wake synchronous callers. */
    while (request_head != NULL) {
        struct host_request *request = request_head;

        request_head = request->next;

        complete_request(request, false);
    }

    request_tail = NULL;

    while (pump_head != NULL) {
        struct host_pump *pump = pump_head;

        pump_head = pump->next;

        free(pump);
    }

    host_active = false;

    pthread_mutex_unlock(&host_mutex);

    if (error != 0)
        return error;

    return pthread_join(guest, NULL);
}

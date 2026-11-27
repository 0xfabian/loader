#ifndef __LOADER_TINY_ERR_H__
#define __LOADER_TINY_ERR_H__

#include <stdarg.h>

#define TINY_ERR_BUFFER_SIZE 256

/**
 * @brief Small caller-owned storage for a human-readable failure diagnostic.
 *
 * Keeping error state on the caller's stack avoids global mutable error state
 * and lets independent PE parsing or loader operations run concurrently.
 * Zero-initialize it when an initial empty message is desired; successful
 * operations do not clear or otherwise modify an existing message.
 */
struct tiny_err {
    char message[TINY_ERR_BUFFER_SIZE];
};

/**
 * @brief Store a bounded printf-style diagnostic.
 *
 * @param err Caller-owned error storage; NULL declines diagnostic text.
 * @param format Non-NULL printf-style format string.
 * @param ... Values matching format conversions.
 */
void tiny_err_set(struct tiny_err *err, const char *format, ...);

/**
 * @brief Store a bounded diagnostic from an existing variadic argument list.
 *
 * @param err Caller-owned error storage; NULL declines diagnostic text.
 * @param format Non-NULL printf-style format string.
 * @param args Initialized argument list matching format conversions.
 */
void tiny_err_vset(struct tiny_err *err, const char *format, va_list args);

/**
 * @brief Read the current diagnostic.
 *
 * @param err Error storage; NULL is accepted.
 *
 * @return Borrowed message string, or "unspecified error" when empty/NULL.
 */
const char *tiny_err_get(const struct tiny_err *err);

#endif /* __LOADER_TINY_ERR_H__ */

#ifndef __LOADER_LOG_H__
#define __LOADER_LOG_H__

/**
 * @brief Print an error-level message.
 *
 * @param format Non-NULL printf-style message format.
 * @param ... Values matching format conversions.
 */
void log_err(const char *format, ...);

/**
 * @brief Print a warning-level message.
 *
 * @param format Non-NULL printf-style message format.
 * @param ... Values matching format conversions.
 */
void log_warn(const char *format, ...);

/**
 * @brief Print an informational message.
 *
 * @param format Non-NULL printf-style message format.
 * @param ... Values matching format conversions.
 */
void log_info(const char *format, ...);

/**
 * @brief Print a debug message.
 *
 * @param format Non-NULL printf-style message format.
 * @param ... Values matching format conversions.
 */
void log_dbg(const char *format, ...);

#endif /* __LOADER_LOG_H__ */

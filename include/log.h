#ifndef __LOADER_LOG_H__
#define __LOADER_LOG_H__

#ifndef LOG_MODULE
#define LOG_MODULE NULL
#endif /* LOG_MODULE */

enum log_level {
    LOG_LEVEL_STOP,
    LOG_LEVEL_ERROR,
    LOG_LEVEL_WARN,
    LOG_LEVEL_INFO,
    LOG_LEVEL_DEBUG,
};

__attribute__((format(printf, 3, 4))) void log_write(enum log_level level, const char *module, const char *format, ...);

#define log_stop(...) \
    log_write(LOG_LEVEL_STOP, LOG_MODULE, __VA_ARGS__)

#define log_err(...) \
    log_write(LOG_LEVEL_ERROR, LOG_MODULE, __VA_ARGS__)

#define log_warn(...) \
    log_write(LOG_LEVEL_WARN, LOG_MODULE, __VA_ARGS__)

#ifdef LOG_VERBOSE

#define log_info(...) \
    log_write(LOG_LEVEL_INFO, LOG_MODULE, __VA_ARGS__)

#define log_dbg(...) \
    log_write(LOG_LEVEL_DEBUG, LOG_MODULE, __VA_ARGS__)

#else

#define log_info(...)                                           \
    do {                                                        \
        if (0)                                                  \
            log_write(LOG_LEVEL_INFO, LOG_MODULE, __VA_ARGS__); \
    } while (0)

#define log_dbg(...)                                             \
    do {                                                         \
        if (0)                                                   \
            log_write(LOG_LEVEL_DEBUG, LOG_MODULE, __VA_ARGS__); \
    } while (0)

#endif /* LOG_VERBOSE */

#endif /* __LOADER_LOG_H__ */

#ifndef __LOADER_TERMINAL_H__
#define __LOADER_TERMINAL_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

/**
 * @brief Check whether a stream is attached to a terminal.
 *
 * @param stream Stream to inspect.
 *
 * @return True when the stream is a terminal.
 */
bool terminal_color_enabled(FILE *stream);

/**
 * @brief Set the process-wide color decision selected by the CLI.
 *
 * This keeps stdout reports, stderr events, and log labels consistent.
 *
 * @param enabled Whether this invocation should emit ANSI colors.
 */
void terminal_set_color(bool enabled);

/**
 * @brief Return the stream's visible terminal width.
 *
 * Non-terminal streams use a 100-column fallback.
 *
 * @param stream Stream whose terminal width is requested.
 *
 * @return Visible columns, or the fallback width when unavailable.
 */
size_t terminal_columns(FILE *stream);

/**
 * @brief Return the ANSI color for an API name when color is enabled.
 *
 * @param enabled Whether terminal colors should be emitted.
 */
const char *terminal_api_color(bool enabled);

/**
 * @brief Return the ANSI color for a DLL name when color is enabled.
 *
 * @param enabled Whether terminal colors should be emitted.
 */
const char *terminal_dll_color(bool enabled);

/**
 * @brief Return the ANSI reset sequence when color is enabled.
 *
 * @param enabled Whether terminal colors should be emitted.
 */
const char *terminal_color_reset(bool enabled);

/**
 * @brief Return the color used for a guest thread ID.
 *
 * @param enabled Whether terminal colors should be emitted.
 */
const char *terminal_thread_id_color(bool enabled);

/**
 * @brief Return the color used for executable addresses.
 *
 * @param enabled Whether terminal colors should be emitted.
 */
const char *terminal_address_color(bool enabled);

/**
 * @brief Return the color used for guest thread parameter pointers.
 *
 * @param enabled Whether terminal colors should be emitted.
 */
const char *terminal_parameter_color(bool enabled);

/**
 * @brief Return the shared color for diagnostic and register labels.
 *
 * @param enabled Whether terminal colors should be emitted.
 */
const char *terminal_label_color(bool enabled);

/**
 * @brief Return the standard red color for a faulting instruction line.
 *
 * @param enabled Enable ANSI color when true.
 *
 * @return ANSI color sequence, or an empty string when disabled.
 */
const char *terminal_fault_color(bool enabled);

/**
 * @brief Return the color for register names.
 *
 * @param enabled Whether terminal colors should be emitted.
 */
const char *terminal_register_name_color(bool enabled);

/**
 * @brief Return the color for register values.
 *
 * @param enabled Whether terminal colors should be emitted.
 */
const char *terminal_register_value_color(bool enabled);

/**
 * @brief Return the shared color for register and address values.
 *
 * @param enabled Whether terminal colors should be emitted.
 */
const char *terminal_value_color(bool enabled);

/**
 * @brief Return the subdued color used for report separators.
 *
 * @param enabled Whether terminal colors should be emitted.
 */
const char *terminal_divider_color(bool enabled);

/**
 * @brief Return the shared color for a lowercase patch implementation level.
 *
 * @param enabled Whether terminal colors should be emitted.
 * @param level Lowercase level such as `full` or `error stub`.
 */
const char *terminal_status_color(bool enabled, const char *level);

/**
 * @brief Print an API name in the standard API color.
 *
 * @param stream Destination stream.
 * @param api_name API symbol or normalized ordinal such as `#42`.
 * @param color Enable ANSI colors.
 */
void terminal_print_api(FILE *stream, const char *api_name, bool color);

/**
 * @brief Print a DLL name in the standard DLL color.
 *
 * @param stream Destination stream.
 * @param dll_name DLL name.
 * @param color Enable ANSI colors.
 */
void terminal_print_dll(FILE *stream, const char *dll_name, bool color);

/**
 * @brief Print an import as `api_name@dll_name` with consistent colors.
 *
 * Ordinal imports use their normalized API text, such as `#42@kernel32.dll`.
 * The `@` separator is always uncolored.
 *
 * @param stream Destination stream.
 * @param api_name API symbol or normalized ordinal.
 * @param dll_name DLL name.
 * @param color Enable ANSI colors.
 */
void terminal_print_import(FILE *stream, const char *api_name, const char *dll_name, bool color);

#endif /* __LOADER_TERMINAL_H__ */

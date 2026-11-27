#ifndef __LOADER_CLI_OPTIONS_H__
#define __LOADER_CLI_OPTIONS_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

#include "tiny_error.h"

/**
 * @brief Top-level operation selected by the command name.
 *
 * Inspect reports validated headers and sections. Imports lists the normal
 * and delay-loaded imports. Map checks preferred-base reservation and section
 * setup, then releases the mapping without executing the PE.
 */
enum cli_command {
    CLI_COMMAND_INSPECT,
    CLI_COMMAND_IMPORTS,
    CLI_COMMAND_MAP,
};

enum cli_color_mode {
    CLI_COLOR_AUTO,
    CLI_COLOR_ALWAYS,
    CLI_COLOR_NEVER,
};

/**
 * @brief Parsed command-line state consumed by the CLI dispatcher.
 *
 * input_path borrows argv storage and remains valid until the process exits.
 */
struct cli_options {
    enum cli_command command;
    enum cli_color_mode color_mode;
    const char *input_path;
    size_t import_limit;
    bool include_imports;
    bool show_help;
};

/**
 * @brief Parse CLI arguments without performing the requested operation.
 *
 * Keeping argument policy separate from dispatch makes options independently
 * reviewable and allows the CLI to add execution modes without mixing parsing
 * state changes with PE loading.
 *
 * @param argc Argument count from main.
 * @param argv Argument vector from main.
 * @param options Receives normalized options; input_path borrows argv memory.
 * @param error Optional diagnostic, populated on invalid input and untouched
 *              on success; NULL disables diagnostic text.
 *
 * @return 0 on success, nonzero for invalid arguments. Help is successful and
 *         is reported through options->show_help.
 */
int cli_options_parse(int argc, char **argv, struct cli_options *options, struct tiny_error *error);

/**
 * @brief Decide whether ANSI colors should be used for the parsed options.
 *
 * @param options Parsed options; NULL selects automatic terminal detection.
 *
 * @return true when color is enabled, false otherwise.
 */
bool cli_options_color_enabled(const struct cli_options *options);

/**
 * @brief Print command usage to a selected stream.
 *
 * @param stream Destination, normally stdout for help or stderr for errors.
 *
 * @note A NULL stream is ignored.
 */
void cli_options_print_usage(FILE *stream);

#endif /* __LOADER_CLI_OPTIONS_H__ */

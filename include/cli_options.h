#ifndef __LOADER_CLI_OPTIONS_H__
#define __LOADER_CLI_OPTIONS_H__

#include <stdbool.h>
#include <stdio.h>

#include "tiny_err.h"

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
    enum cli_color_mode color_mode;
    bool use_color;
    const char *input_path;
    const char *program_arguments;
    const char *patch_directory;
    bool show_coverage;
    bool verbose;
    bool show_help;
    bool show_stats;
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
 * @param err Optional diagnostic, populated on invalid input and untouched
 *              on success; NULL disables diagnostic text.
 *
 * @return 0 on success, nonzero for invalid arguments. Help is successful and
 *         is reported through options->show_help.
 */
int cli_options_parse(int argc, char **argv, struct cli_options *options, struct tiny_err *err);

/**
 * @brief Print command usage to a selected stream.
 *
 * @param stream Destination, normally stdout for help or stderr for errors.
 *
 * @note A NULL stream is ignored.
 */
void cli_options_print_usage(FILE *stream);

#endif /* __LOADER_CLI_OPTIONS_H__ */

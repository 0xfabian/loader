#include <string.h>
#include <unistd.h>

#include "cli_options.h"

int cli_options_parse(int argc, char **argv, struct cli_options *options, struct tiny_err *err)
{
    if (options == NULL || argv == NULL || argc < 1) {
        tiny_err_set(err, "argument vector and options output are required");
        return -1;
    }

    *options = (struct cli_options){
        .color_mode = CLI_COLOR_AUTO,
        .patch_directory = "../patches/lib",
    };

    for (int index = 1; index < argc; ++index) {
        const char *argument = argv[index];

        if (strcmp(argument, "--help") == 0) {
            options->show_help = true;
            return 0;
        }

        if (strcmp(argument, "--coverage") == 0) {
            options->show_coverage = true;
            continue;
        }

        if (strcmp(argument, "--stats") == 0) {
            options->show_stats = true;
            continue;
        }

        if (strcmp(argument, "--verbose") == 0) {
            options->verbose = true;
            continue;
        }

        if (strcmp(argument, "--args") == 0) {
            if (index + 1 >= argc) {
                tiny_err_set(err, "--args requires a command-line string");
                return -1;
            }

            options->program_arguments = argv[++index];
            continue;
        }

        if (strncmp(argument, "--args=", 7) == 0) {
            options->program_arguments = argument + 7;
            continue;
        }

        if (strncmp(argument, "--color=", 8) == 0) {
            const char *value = argument + 8;

            if (strcmp(value, "auto") == 0)
                options->color_mode = CLI_COLOR_AUTO;
            else if (strcmp(value, "always") == 0)
                options->color_mode = CLI_COLOR_ALWAYS;
            else if (strcmp(value, "never") == 0)
                options->color_mode = CLI_COLOR_NEVER;
            else {
                tiny_err_set(err, "invalid color mode '%s'", value);
                return -1;
            }

            continue;
        }

        if (strncmp(argument, "--patch-dir=", 12) == 0) {
            if (argument[12] == '\0') {
                tiny_err_set(err, "--patch-dir requires a nonempty directory path");
                return -1;
            }

            options->patch_directory = argument + 12;
            continue;
        }

        if (argument[0] == '-') {
            tiny_err_set(err, "unknown option '%s'", argument);
            return -1;
        }

        if (options->input_path != NULL) {
            tiny_err_set(err, "only one PE input path is allowed");
            return -1;
        }

        options->input_path = argument;
    }

    if (options->show_help)
        return 0;

    if (options->input_path == NULL) {
        tiny_err_set(err, "missing PE input path");
        return -1;
    }

    if (options->verbose && !options->show_coverage) {
        tiny_err_set(err, "--verbose requires --coverage");
        return -1;
    }

    if (options->show_coverage && options->show_stats) {
        tiny_err_set(err, "--stats applies to execution; use it without --coverage");
        return -1;
    }

    options->use_color = options->color_mode == CLI_COLOR_ALWAYS || (options->color_mode == CLI_COLOR_AUTO && isatty(STDOUT_FILENO) != 0);

    return 0;
}

void cli_options_print_usage(FILE *stream)
{
    if (stream == NULL)
        return;

    fputs("Usage: loader <pe-file> [options]\n"
          "\n"
          "Parse the PE, load matching patch modules, and run its entry point.\n"
          "\n"
          "Options:\n"
          "  --coverage        Show patched and total API counts instead of running.\n"
          "  --verbose         List each API and its patch level in coverage.\n"
          "  --stats           Show elapsed time and per-import call counts after a run.\n"
          "  --args STRING     Pass STRING as the PE command-line arguments after argv[0].\n"
          "  --patch-dir=DIR   Search DIR recursively for patch modules (default ../patches).\n"
          "  --color=MODE      MODE is auto, always, or never.\n"
          "  --help            Show this message.\n",
          stream);
}

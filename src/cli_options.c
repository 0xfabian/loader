#include <unistd.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>

#include "cli_options.h"

static int parse_import_limit(const char *text, size_t *limit, struct tiny_error *error)
{
    if (text == NULL || *text < '0' || *text > '9') {
        tiny_error_set(error, "--limit requires a non-negative decimal number");
        return -1;
    }

    char *end = NULL;
    unsigned long long parsed;

    errno = 0;
    parsed = strtoull(text, &end, 10);

    if (errno == ERANGE || end == NULL || *end != '\0' || parsed > SIZE_MAX) {
        tiny_error_set(error, "invalid import limit '%s'", text);
        return -1;
    }

    *limit = (size_t)parsed;

    return 0;
}

int cli_options_parse(int argc, char **argv, struct cli_options *options, struct tiny_error *error)
{
    if (options == NULL || argv == NULL || argc < 1) {
        tiny_error_set(error, "argument vector and options output are required");
        return -1;
    }

    *options = (struct cli_options){
        .command = CLI_COMMAND_INSPECT,
        .color_mode = CLI_COLOR_AUTO,
        .import_limit = 200,
    };

    int index = 1;

    if (index < argc && strcmp(argv[index], "--help") == 0) {
        options->show_help = true;
        return 0;
    }

    if (index < argc && strcmp(argv[index], "inspect") == 0) {
        options->command = CLI_COMMAND_INSPECT;
        ++index;
    } else if (index < argc && strcmp(argv[index], "imports") == 0) {
        options->command = CLI_COMMAND_IMPORTS;
        options->include_imports = true;
        ++index;
    } else if (index < argc && strcmp(argv[index], "map") == 0) {
        options->command = CLI_COMMAND_MAP;
        ++index;
    }

    if (index >= argc) {
        tiny_error_set(error, "missing PE input path");
        return -1;
    }

    options->input_path = argv[index++];

    for (; index < argc; ++index) {
        const char *argument = argv[index];

        if (strcmp(argument, "--help") == 0) {
            options->show_help = true;
            return 0;
        }

        if (strcmp(argument, "--imports") == 0) {
            options->include_imports = true;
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
                tiny_error_set(error, "invalid color mode '%s'", value);
                return -1;
            }

            continue;
        }

        if (strncmp(argument, "--limit=", 8) == 0) {
            if (parse_import_limit(argument + 8, &options->import_limit, error) != 0)
                return -1;

            continue;
        }

        tiny_error_set(error, "unknown option '%s'", argument);
        return -1;
    }

    return 0;
}

bool cli_options_color_enabled(const struct cli_options *options)
{
    if (options == NULL || options->color_mode == CLI_COLOR_AUTO)
        return isatty(STDOUT_FILENO) != 0;

    return options->color_mode == CLI_COLOR_ALWAYS;
}

void cli_options_print_usage(FILE *stream)
{
    if (stream == NULL)
        return;

    fputs("Usage:\n"
          "  loader [inspect] <pe-file> [options]\n"
          "  loader imports <pe-file> [options]\n"
          "  loader map <pe-file> [options]\n"
          "\n"
          "Commands:\n"
          "  inspect   Show validated PE headers, sections, and directories.\n"
          "  imports   List normal and delay-loaded DLL/API imports.\n"
          "  map       Map at the preferred base, then release without execution.\n"
          "\n"
          "Options:\n"
          "  --imports       Include imports in an inspect report.\n"
          "  --limit=N       Maximum import rows to print (default 200).\n"
          "  --color=MODE    MODE is auto, always, or never.\n"
          "  --help          Show this message.\n"
          "\n"
          "The map command releases the image before executing any PE code.\n",
          stream);
}

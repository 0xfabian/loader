#include <stdio.h>

#include "cli_options.h"
#include "tiny_error.h"
#include "report.h"
#include "cli.h"
#include "log.h"
#include "pe.h"

int loader_cli_main(int argc, char **argv)
{
    struct cli_options options;
    struct tiny_error error = {{0}};

    if (cli_options_parse(argc, argv, &options, &error) != 0) {
        log_err("parent: %s", tiny_error_message(&error));
        cli_options_print_usage(stderr);
        return 2;
    }

    if (options.show_help) {
        cli_options_print_usage(stdout);
        return 0;
    }

    struct report_options report = {
        .color = cli_options_color_enabled(&options),
        .import_limit = options.import_limit,
    };
    struct pe_file *pe = NULL;

    if (pe_file_open(&pe, options.input_path, &error) != 0) {
        log_err("parent: %s", tiny_error_message(&error));
        return 1;
    }

    int result;

    if (options.command == CLI_COMMAND_MAP) {
        result = report_pe_map_check(pe, &report, &error);
    } else if (options.command == CLI_COMMAND_IMPORTS) {
        result = report_pe_imports(pe, &report, &error);
    } else {
        result = report_pe_summary(pe, &report, &error);

        if (result == 0 && options.include_imports)
            result = report_pe_imports(pe, &report, &error);
    }

    if (result != 0)
        log_err("parent: %s", tiny_error_message(&error));

    pe_file_close(pe);

    return result == 0 ? 0 : 1;
}

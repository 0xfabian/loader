#define _GNU_SOURCE
#include <stdio.h>

#include "iat_patch_registry.h"
#include "cli_options.h"
#include "tiny_err.h"
#include "terminal.h"
#include "run.h"
#include "iat.h"
#include "log.h"
#include "pe.h"

int main(int argc, char **argv)
{
    struct cli_options options;
    struct tiny_err err = {0};
    struct pe_file *pe = NULL;
    struct iat iat = {0};
    struct iat_patch_registry patches;
    int result = 1;

    if (cli_options_parse(argc, argv, &options, &err) != 0) {
        log_err("cli_options_parse: %s", tiny_err_get(&err));
        cli_options_print_usage(stderr);
        return 2;
    }

    terminal_set_color(options.use_color);

    if (options.show_help) {
        cli_options_print_usage(stdout);
        return 0;
    }

    iat_patch_registry_init(&patches);

    if (pe_file_open(&pe, options.input_path, &err) != 0) {
        log_err("pe_file_open: %s", tiny_err_get(&err));
        goto cleanup;
    }

    /* Build the IAT inventory before matching the independently loaded patches. */
    if (iat_init_from_pe(&iat, pe, &err) != 0) {
        log_err("iat_init_from_pe: %s", tiny_err_get(&err));
        goto cleanup;
    }

    if (iat_patch_registry_load_from_directory(&patches, options.patch_directory, &err) != 0) {
        log_err("iat_patch_registry_load_from_directory: %s", tiny_err_get(&err));
        goto cleanup;
    }

    if (iat_match_patches(&iat, &patches, &err) != 0) {
        log_err("iat_match_patches: %s", tiny_err_get(&err));
        goto cleanup;
    }

    /* Coverage needs the PE imports and patch matches but does not start a child. */
    if (options.show_coverage) {
        result = iat_print_coverage(&iat, options.use_color, options.verbose, &err);

        if (result != 0)
            log_err("iat_print_coverage: %s", tiny_err_get(&err));
    } else {
        struct pe_run_options run_options = {
            .argv0 = options.input_path,
            .arguments = options.program_arguments == NULL ? "" : options.program_arguments,
            .patches = &patches,
        };

        result = run_pe(pe, &iat, &run_options, &err);

        if (result != 0) {
            log_err("run_pe: %s", tiny_err_get(&err));
        } else if (options.show_stats) {
            result = iat_print_stats(&iat, options.use_color, &err);

            if (result != 0)
                log_err("iat_print_stats: %s", tiny_err_get(&err));
        }
    }

cleanup:
    iat_destroy(&iat);
    iat_patch_registry_destroy(&patches);
    pe_file_close(pe);

    return result == 0 ? 0 : 1;
}

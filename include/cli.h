#ifndef __LOADER_CLI_H__
#define __LOADER_CLI_H__

/**
 * @brief Parse CLI arguments and dispatch a read-only PE inspection command.
 *
 * The input path remains caller-owned; this function opens and releases the PE
 * parser object before returning. It never executes the inspected image.
 *
 * @param argc Argument count passed to the process entry point.
 * @param argv Argument vector passed to the process entry point.
 *
 * @return Process status: 0 for a completed command, 1 for file/report failure,
 *         or 2 for invalid arguments.
 *
 * @note `--color=auto` only enables ANSI output when stdout is a terminal.
 */
int loader_cli_main(int argc, char **argv);

#endif /* __LOADER_CLI_H__ */

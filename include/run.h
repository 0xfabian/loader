#ifndef __LOADER_RUN_H__
#define __LOADER_RUN_H__

struct pe_file;
struct iat;
struct tiny_err;
struct iat_patch_registry;

/** Parameters used to initialize the PE process command line. */
struct pe_run_options {
    const char *argv0;
    const char *arguments;
    /* Optional module registry, retained for the duration of run_pe(). */
    const struct iat_patch_registry *patches;
};

/**
 * @brief Run the PE in a child, wait for its first event, print it, and clean up.
 *
 * @param pe Parsed executable.
 * @param iat Matched IAT inventory updated with run call counts.
 * @param options PE argv[0] and the raw Windows-style argument string.
 * @param err Receives loader or channel failures.
 *
 * @return Zero when an event is received; nonzero on runner failure.
 */
int run_pe(const struct pe_file *pe, struct iat *iat, const struct pe_run_options *options, struct tiny_err *err);

#endif /* __LOADER_RUN_H__ */

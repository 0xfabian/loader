#ifndef __LOADER_RUN_H__
#define __LOADER_RUN_H__

struct pe_file;
struct iat;
struct tiny_err;

/**
 * @brief Run the PE in a child, wait for its first event, print it, and clean up.
 *
 * @param pe Parsed executable.
 * @param iat Matched IAT inventory updated with run call counts.
 * @param err Receives loader or channel failures.
 *
 * @return Zero when an event is received; nonzero on runner failure.
 */
int run_pe(const struct pe_file *pe, struct iat *iat, struct tiny_err *err);

#endif /* __LOADER_RUN_H__ */

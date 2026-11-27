#ifndef __LOADER_REPORT_H__
#define __LOADER_REPORT_H__

#include <stdbool.h>
#include <stddef.h>

#include "tiny_error.h"
#include "pe.h"

/**
 * @brief Presentation settings shared by PE inspection reports.
 *
 * import_limit applies to rows printed by report_pe_imports; zero suppresses
 * every import row while preserving the total count.
 */
struct report_options {
    bool color;
    size_t import_limit;
};

/**
 * @brief Print PE headers, section ranges, and populated data directories.
 *
 * Virtual content and page-mapped extents are shown separately because file
 * alignment padding is not equivalent to meaningful virtual bytes. Output is
 * written to stdout.
 *
 * @param pe Parsed PE object; it must remain alive for the duration of the call.
 * @param options Formatting policy. NULL disables color and selects defaults;
 *                import_limit is not used by this summary report.
 * @param error Optional diagnostic, populated on failure and untouched on
 *              success; NULL disables diagnostic text.
 *
 * @return 0 when the report was written; nonzero on failure.
 */
int report_pe_summary(const struct pe_file *pe, const struct report_options *options, struct tiny_error *error);

/**
 * @brief Print imported DLL/API names and their IAT RVAs.
 *
 * Names come directly from the PE import tables, before any Ghidra demangling.
 * Ordinal imports remain explicit as ordinals. Output is written to stdout.
 *
 * @param pe Parsed PE object; it must remain alive for the duration of the call.
 * @param options Formatting policy and maximum printed rows. NULL disables
 *                color and uses a 200-row limit.
 * @param error Optional diagnostic, populated on failure and untouched on
 *              success; NULL disables diagnostic text.
 *
 * @return 0 when the report was written; nonzero on failure.
 */
int report_pe_imports(const struct pe_file *pe, const struct report_options *options, struct tiny_error *error);

/**
 * @brief Verify that the PE can be mapped at its preferred base.
 *
 * This maps and immediately unmaps the image in the current process. It checks
 * reservation and section setup only; no PE instruction or callback executes.
 *
 * @param pe Parsed source image, alive for the duration of the call.
 * @param options Color policy; import_limit is unused.
 * @param error Optional diagnostic, populated on failure and untouched on
 *              success; NULL disables diagnostic text.
 *
 * @return 0 when mapping succeeded, nonzero when reservation or section setup
 *         failed.
 *
 * @note Actual execution will use the same mapper in the tracee process so the
 *       supervisor's address space stays separate from the PE image.
 */
int report_pe_map_check(const struct pe_file *pe, const struct report_options *options, struct tiny_error *error);

#endif /* __LOADER_REPORT_H__ */

#ifndef __LOADER_DISASM_H__
#define __LOADER_DISASM_H__

#include "event.h"
#include "pe.h"

/**
 * @brief Print Intel-syntax instructions around a runtime exception.
 *
 * Normal faults highlight the instruction at RIP. Unresolved IAT faults use
 * the saved stack return address to find and highlight the preceding call.
 * The function containing the target is resolved through the PE exception
 * directory so objdump starts on an instruction boundary.
 *
 * @param pe Parsed PE containing the exception directory.
 * @param exception Captured runtime exception with registers and stack data.
 *
 * @note Missing .pdata coverage or an unavailable objdump command only
 *       suppresses this additional context; it does not change the run result.
 */
void disasm_print_exception_context(const struct pe_file *pe, const struct runtime_exception *exception);

#endif /* __LOADER_DISASM_H__ */

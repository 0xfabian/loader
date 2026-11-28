#ifndef __LOADER_PE_ABI_H__
#define __LOADER_PE_ABI_H__

#include <stdint.h>

#if !defined(__x86_64__) || (!defined(__GNUC__) && !defined(__clang__))
#err "PE calls require an x86-64 compiler with Microsoft ABI support"
#endif

/* Apply this to every function called by PE code through an IAT slot. */
#define PE_MS_ABI __attribute__((ms_abi))

typedef int32_t(PE_MS_ABI *pe_entry_point_fn)(void);

#endif /* __LOADER_PE_ABI_H__ */

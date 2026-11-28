# Loader

**All new and modified C code under `loader/` must follow these conventions.**
Use `.clang-format` for mechanical formatting. Review spacing, ownership,
error paths, and header contracts by hand before finishing a change.

## Writing C

- **Layout.** Indent with four spaces. Put function braces on their own lines.
  Open control blocks on the condition line and write `} else {` on one line.
  Start the body immediately after the opening brace. A single-statement guard
  may omit braces. Its body goes on the next line.
- **Spacing.** Declare locals near first use. Group related declarations, then
  leave one blank line before executable statements. Leave a blank line between
  sibling guards and after a completed branch before the next operation or
  return. Keep a diagnostic and its immediate failure return together.
- **Wrapping.** Keep calls, conditions, and signatures on one line by default.
  For a genuinely long signature, keep the first parameter after `(` and align
  each remaining parameter beneath it, one whole parameter per line.
- **Names and types.** Use snake_case for functions, variables, and type tags.
  Spell out `struct pe_file` and `enum event_kind`. Use uppercase enum
  constants and macros such as `EVENT_RUNTIME_EXCEPTION` and `PE_DIRECTORY_COUNT`.
  Use pointer-right spacing for variables, returns, and casts: `int *value`,
  `char *find_name(void)`, `(int *)address`.
- **PE ABI.** PE entry points and every function installed into an IAT must use
  the Microsoft x64 calling convention via `PE_MS_ABI`; the Linux host ABI is
  different.
- **Conditions.** Test booleans directly, compare numbers with zero, and use
  explicit NULL checks in compound or negated pointer conditions. A simple
  positive `if (ptr)` is fine when clearer. Check system calls against their
  actual failure value, such as `MAP_FAILED` for `mmap`.

## Headers and module boundaries

- Use matching guards, e.g. `#ifndef __LOADER_RUN_H__` through
  `#endif /* __LOADER_RUN_H__ */`. Leave one blank line after the guard
  definition. Put system includes first, a blank line, then project includes.
  Sort each group by path length, longest first.
- Give public functions module names such as `pe_file_open` and `comm_channel_wait`.
  Mark file-local helpers `static`. For opaque handles, forward-declare the
  struct in the public header and keep its fields private. See `include/pe.h`
  and `include/pe_internal.h`.
- Name address fields by what they hold. Follow `entry_rva`, `iat_rva`, and
  `raw_offset`. Use fixed-width integers for PE fields, `size_t` for host
  buffer sizes, and `uintptr_t` for integer representations of host pointers.

## Results, ownership, and diagnostics

- Public fallible operations return `int`: zero on success, nonzero on failure.
  Use direct values for getters and `bool` for predicates. Document caller
  preconditions and reserve assertions for internal invariants.
- When an API accepts `struct tiny_err *err`, put it last. On failure set
  the diagnostic or propagate one already set by a callee. Success leaves it
  untouched. Passing NULL suppresses the message and preserves the status.
- For owned outputs, follow `pe_image_map_readonly`: initialize a supplied output slot
  to NULL, release partial state on failure, and publish the handle on success.
  Use a shared `fail:` path when several branches need the same cleanup.
  Document the release function. For borrowed data, document its lifetime.
- Keep observations in result structs. For example, `comm_channel_wait` returns
  success when it captures a fault and records `EVENT_RUNTIME_EXCEPTION` in the result.
  The CLI and report functions present results. Application messages use
  `log_err`, `log_warn`, `log_info`, or `log_dbg` on stderr. Use the shared
  terminal helpers for colored output: API names are cyan, `@` stays plain,
  and DLL names are blue. Implementation levels use the same status colors in
  coverage reports. Respect the CLI's global color setting.

## Comments

- Document each public function at its declaration with `/** ... */`. Order
  the blocks as `@brief`, optional context, all `@param` entries together,
  `@return` for non-void functions, then any useful `@note` or `@todo`.
  Separate blocks with blank lines. Specify units, NULL handling, ownership,
  and failure behavior where they affect the caller.
- Use multiline block comments above structs and for implementation rationale.
  Put the delimiters on their own lines and prefix each text line with ` *`.
  A short `/* ... */` beside a field or statement is fine.
- Add `TODO:` comments in implementation files for concrete work that is
  intentionally deferred or not needed yet. State what remains or why it is
  deferred; keep the note near the relevant code and remove it when resolved.
- Avoid vague TODOs that only say to improve or finish something without
  describing the missing behavior.

## Files and build

- Keep C implementations in `src/` and headers in `include/`. Put reusable checked helpers in `misc.c` and
  `misc.h`.
- Run `make format` and `make format-check` after editing loader C code. In
  `loader/`, `make` builds `./loader` and places objects in `build/`.
- Patch implementations are separate modules in the sibling `../patches/`
  directory. Sources live in `../patches/src/`; its Makefile builds one `.so`
  in `../patches/` for each source. Patch sources include the public API
  from `loader/include/iat_patch.h`; keep their implementation code outside
  this loader project.
- Patch modules may include `<log.h>` and use `log_err`, `log_warn`, `log_info`,
  and `log_dbg` for consistent terminal-aware messages. `<terminal.h>` exposes
  shared color helpers for selected message fields. The loader exports these
  logger and color helpers for dynamically loaded modules; use them instead of
  hard-coded ANSI sequences so `--color` stays consistent.
- `make clean` in `loader/` removes the loader and its `build/` directory.
  `make clean` in `../patches/` removes the generated patch libraries.

## CLI and IAT architecture

**Current CLI.** `./loader <exe>` opens the PE, builds an IAT inventory, loads
patch exports independently, and matches them to IAT slots. `--coverage` prints
patch coverage and exits before allocating run-time counters or executable
stubs. `--coverage` lists patched/total counts per DLL; `--coverage --verbose`
adds imports and lowercase implementation levels, shortening long API names to
fit the terminal. Normal execution installs
counted stubs and sentinels, starts a child, and reports the first exit or
captured exception. `--stats` prints only called slots. `--verbose` applies to
coverage reports only. `--patch-dir=DIR` overrides the recursive module search
path `../patches/`, relative to the loader's working directory.

**IAT model.** `struct iat_patch_export` records one DLL/API replacement, its
`PE_MS_ABI` target, and implementation level. `struct iat_patch_registry`
loads every export from patch modules without consulting the PE. Ordinal API
names use the normalized form `#<decimal number>`, such as `#42`, so registry
matching always uses DLL name plus API name. Use `find_by_name` for matching
and `find_by_index` to enumerate exports.

`struct iat` represents the PE's IAT directory and owns a list of
`struct iat_slot` records. Each slot has its own RVA because entries need not
form one contiguous array. A slot points to its matched patch, owns its
run-time `num_calls` counter, and stores its generated `assembly_stub` pointer
when patched. The IAT owns the page-rounded RW-then-RX mmap backing those stub
pointers. Unmatched slots point directly to their inaccessible sentinel; a
faulting RIP identifies the slot by its index in the sentinel range. The patch
level is read from the matched export; a slot without one is UNIMPLEMENTED.

**Run lifecycle.** Coverage uses ordinary metadata slots and creates no
counters or executable stubs. For a run, the parent maps the PE, moves the IAT
slots into `MAP_SHARED` memory and initializes run-only call counters so child
increments remain visible, emits one stub per patched slot, and writes each stub or sentinel address to
the actual IAT cell using that slot's RVA. Each stub atomically increments its
slot's `num_calls` then tail-jumps to the patch target. The child applies PE
section permissions, creates the current placeholder GS/TEB page, and enters
the PE entry point. The runtime declarations live in `include/run.h`.
`src/channel.c` combines pipe and signal notifications and returns one completed
event. `src/run.c` owns the child lifecycle and accounts for unresolved IAT
calls. `src/event.c` prints the event. The
Linux GS/TEB setup is incomplete, and PE TLS callbacks are not yet invoked.

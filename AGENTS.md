# Loader

## C conventions

- **Braces and indentation.** Use four spaces. Put function braces on their own
  lines and control braces on the condition line. Start each body immediately
  after the opening brace.
- **Blank lines.** Separate declarations from statements, sibling guards from
  each other, and a completed conditional from the next operation or return.
  Keep each guard together with its body.
- **Line breaks.** Keep statements on one line regardless of width. If a
  function signature needs wrapping, put one complete parameter per line.
- **Names and pointers.** Use snake_case for variables, functions, and type
  tags. Write `struct pe_file` explicitly. Follow clang-format for pointers,
  including `int *value`, `char *find_name(void)`, and `(int *)address`.
- **Conditions.** Use booleans directly and compare numbers explicitly with
  zero. Prefer explicit NULL comparisons in compound or negated checks. A simple
  `if (ptr)` is fine.
- **Headers.** Use matching guards such as `__LOADER_PE_H__` and
  `#endif /* __LOADER_PE_H__ */`. Leave a blank line after the guard definition.
  Group system includes first, then project includes, with a blank line between
  groups. Sort each group by path length, longest first.

## API contracts and documentation

- Fallible public operations return `0` on success and nonzero on failure. A
  supplied `struct tiny_error *` receives the diagnostic on failure and stays
  untouched on success. Use direct returns for simple getters and assertions for
  private invariants.
- Parser and mapper functions pass diagnostics to callers. The CLI logs through
  `log_err`, `log_warn`, `log_info`, and `log_dbg`. All four write to stderr.
  Color only the `[LABEL]` when stderr is a terminal.
- Document public functions in their headers. Order Doxygen blocks as `@brief`,
  optional rationale, grouped `@param` entries, `@return` for non-void
  functions, then optional `@note` or `@todo`. Separate blocks with blank lines.
  Specify ownership, lifetime, units, and failure behavior where relevant.
- Explain non-obvious decisions with multiline `/* ... */` comments, with the
  delimiters on their own lines and each text line starting with ` *`. Reserve
  single-line comments for short field or statement notes.

## Files and build

- Keep C implementations in `src/`, public headers in `include/`, and private
  headers in `include/internal/`. Put reusable checked helpers in `misc.c` and
  `misc.h`.
- Run `make format` and `make format-check` after editing C code. `make`
  produces `./loader` and puts objects in `build/`. `make clean` removes only
  those two outputs. Run artifacts belong in `runs/`.

## CLI and implementation order

**Current CLI.** A bare input path defaults to inspection. The temporary
`inspect`, `imports`, and `map` commands check the parser and mapper. The map
check releases the image without executing it.

**Planned CLI.** `./loader <exe>` runs the PE in a child and reports its exit,
first unresolved import, or fault. Detailed logs, run statistics, and import
implementation coverage are optional. Flag names are provisional.

1. Parse PE bounds and inventory imports. Map sections at the preferred base
   with `MAP_FIXED_NOREPLACE` and apply PE protections.
2. Bind IAT slots and identify unresolved imports explicitly. An unresolved call
   must stop execution.
3. Add child execution, pipe events, and `ptrace` stop reports. Use Ghidra to
   identify the caller at a stop.
4. Track shim implementation status separately from per-run call counts and
   report coverage.

# rea-rs

A dependency-free Rust reader for the import tables of PE, ELF and Mach-O
binaries. It prints JSON evidence: each result carries its coverage, the
issues it hit, and what it did not examine.

`rea-rs` is a Rust port of the import-inspection core of
[morluto/rea](https://github.com/morluto/rea) (MIT). It is a small, verified
slice of that project, not a full port. See [Scope](#scope).

## Build

```bash
cargo build --release
```

Requires a stable Rust toolchain. There are no crate dependencies.

## Usage

```bash
rea-rs inspect-imports <path> [--max-file-bytes N] [--max-dlls N] [--max-functions N] [--max-imports N]
rea-rs inspect-pe-imports <path> [same flags]
```

`inspect-imports` detects the format from the file's magic bytes. Output is a
single JSON object on stdout. Errors go to stderr with exit code 2.

```bash
rea-rs inspect-imports fixtures/synthetic-elf32-shared.so
```

```json
{"target":"synthetic-elf32-shared.so","format":"ELF32","file_type":"shared","machine":"i386","interpreter":null,"needed":["libfoo.so.1"],"coverage":{"status":"complete","imports":2,"issues":0},"imports":[{"name":"bar","binding":"global","type":"function","version":{"status":"unversioned"}},{"name":"baz","binding":"weak","type":"object","version":{"status":"unversioned"}}],"issues":[],"facts":[...]}
```

Every report has `coverage` (`complete` or `partial`), `issues` (rows that
could not be read), and `facts`. Each fact is an `observation`, a
`derivation`, an `inference` or an `unknown`. `unknown` facts state what was
not examined.

### Limits

Budgets fail closed: exceeding one is an error, not a truncated result.

| Flag | Default | Applies to |
|---|---|---|
| `--max-file-bytes` | 64 MiB | all formats |
| `--max-dlls` | 256 | PE import and delay-load descriptors |
| `--max-functions` | 8192 | PE function rows |
| `--max-imports` | 65536 | ELF and Mach-O import rows |

## Formats

| Format | Reads | Does not read |
|---|---|---|
| PE32 / PE32+ | Standard and delay-load imports (named and ordinal), image base | Bound imports, the loaded IAT, export forwarding, imphash |
| ELF32 / ELF64, little-endian | `PT_INTERP`, `DT_NEEDED`, undefined dynamic symbols with binding, type and GLIBC version | Big-endian files, files without a section table, GNU and SysV hash tables |
| Mach-O 32 / 64-bit, thin | Dylib load commands, undefined external symbols with two-level library ordinals | Bind and chained-fixup records; imports resolved only at load time may be missing |

Rejected as unsupported: fat (universal) Mach-O and big-endian ELF or Mach-O.

## Verification

- **PE:** the `notepad.exe` import list on Windows 11 matches REA's own
  `inspect_pe_imports` output: the same 335 named imports, including delay-load
  names, and the same 5 ordinal imports.
- **ELF:** the 45 rows of a real x86-64 Linux `/bin/true` match REA on name,
  binding, type and version. REA's `DT_NEEDED` and import count for `ls` also
  match. These files are not in this repository; see
  [Real-binary tests](#real-binary-tests).
- **Mach-O:** tested only against spec-built fixtures in `fixtures/`. REA could
  not check Mach-O import rows here because its Mach-O inspection needs macOS.
- `fixtures/synthetic-elf32-shared.so` is checked by REA's
  `inspect_elf_dependencies`, and matches.

The per-check details are in [REVIEW.md](REVIEW.md).

## Testing

```bash
cargo test                  # unit and CLI integration tests
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

### Real-binary tests

One ELF test reads a real binary and is ignored by default, so the repository
ships no system binaries:

```bash
REA_RS_ELF_SAMPLE=/bin/true cargo test -- --ignored reads_versioned_imports_from_real_x86_64_binary
```

The test expects an x86-64 Linux ELF with the same 45 imports as `/bin/true`
from the environment the reference numbers were taken on; other distributions
may differ.

### Regenerating synthetic fixtures

```bash
cargo test -- --ignored write_synthetic_fixtures
```

## Scope

Not included from REA: the MCP server, analysis sessions, Evidence
persistence, decompilation and every other provider (Ghidra, Hopper, IDA,
Frida, and more), imphash, and format coverage beyond the table above.

## License

MIT. See [LICENSE](LICENSE).

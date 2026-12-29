# Review of morluto/rea (v7.1.0) and scope of the Rust port

## What was reviewed

Shallow clone of `https://github.com/morluto/rea` at its default branch, read through
`README.md`, `AGENTS.md`, `CONTRIBUTING.md`, `package.json`, the `src/` layout,
`src/native/pe/PeImportParser.ts`, and the lint and check scripts. Nothing was built or
tested in the TypeScript project.

## Shape of the project (measured)

- About 1.01 M lines of non-test TypeScript across 4,145 source files; about 0.81 M lines
  of test code under `src/`, with 2,169 `*.test.ts` files there and 3,084 more under `tests/`.
- 226 non-test source files exceed the 800-line ceiling its own rules set (`wc -l`).
- 44 CI workflows, plus `knip`, Stryker mutation configs, `oxlint`, `oxfmt`, a
  module-boundary verifier and a source-comment ban enforced by a lint script.
- Dependencies point inward: domain and contracts, then provider adapters, then
  application workflows, then the CLI and MCP adapters.

## Strengths

- Evidence model with explicit provenance and limitations on every result. Coverage is
  reported as `complete` or `partial`, and budgets fail closed. This is the right
  behaviour for a tool that agents will trust.
- Clear rules about what a result may claim (for example, an import row does not show
  that the import is reachable at runtime).
- Typed error algebra and `Result` at boundaries; a PE parser that reads with bounds
  checks throughout.
- Tests cover lifecycle, cleanup and budget edge cases, not only happy paths.

## Concerns

1. **Scale and maintenance cost.** Roughly 1 M lines and 226 files over the ceiling make
   the codebase hard to hold in one head. Many files are deliberately large (for example
   `pefileOrdinalNames.ts` is 713 lines of data), but the parser and provider files are
   not all of that kind.
2. **Governance is heavier than the code it governs.** The comment ban, module-layer
   baselines, architecture guards and the doc-sync rules add review friction for each
   change. Several rules depend on scripts that the contributor has to run locally.
3. **Provider breadth.** Hopper, Ghidra, IDA, Binary Ninja, Cutter, JEB, Kuna, Frida, GDB,
   Rizin, ADB and more are each wrapped. Each is an external dependency with its own
   failure modes, so the surface to test and maintain grows with every provider.
4. **Documentation duplication.** The same rules appear in `AGENTS.md`, `CONTRIBUTING.md`
   and `docs/development/*`. These can drift.
5. **Not verified here.** The TypeScript test and lint suites were not run, so claims about
   their pass state are not made.

## Rust port: what is covered

This is a deliberately small, verified core. It is not a full port of 7.1.0.

| Area | Status |
|---|---|
| PE32 and PE32+ header parsing, bounded reads | Ported, tested |
| Standard import directory (named and ordinal) | Ported, tested |
| Delay-load import directory (RVA and VA based) | Ported, tested |
| `max_file_bytes`, `max_dlls`, `max_functions` budgets, fail closed | Ported, tested |
| Partial coverage for unreadable names | Ported, tested |
| JSON output with observation, derivation and unknown facts | Ported, tested |
| CLI `inspect-pe-imports` | Ported |
| Imphash (MD5 over normalised import names) | Not ported |
| MCP server, all other providers, analysis sessions, Evidence persistence | Not ported |

## Verification

- `cargo test` with the GNU toolchain: 11 tests pass (MSVC linking failed in this
  environment, see below).
- `cargo clippy --all-targets -- -D warnings`: clean.
- `cargo build --release`: succeeded.
- Cross-check against REA's own `inspect_pe_imports` on `C:\Windows\System32\notepad.exe`
  (PE32+, complete coverage):
  - 335 named import rows (including delay-load names): identical name list to REA's output.
  - 5 ordinal rows: same count as REA.
  - 56 descriptors reported by the Rust CLI for 340 rows in total.

## Environment note

`cargo test` with the default MSVC toolchain failed at link time (`LNK1104: cannot open
file 'msvcrt.lib'`) even though `msvcrt.lib` exists under the Visual Studio install. The
GNU toolchain (`stable-x86_64-pc-windows-gnu`) built and passed the tests. The MSVC
linker environment on this machine should be checked separately.

## Update: ELF and Mach-O

`rea-rs inspect-imports <path>` detects PE, ELF or Mach-O from the magic bytes.

| Area | Status | Verified against REA |
|---|---|---|
| ELF32 and ELF64, little-endian: header, program and section tables | Ported, tested | Yes: `true` and `ls` (ELF64, real files from WSL), synthetic ELF32 |
| ELF DT_NEEDED, interpreter, undefined dynsym imports with binding, type and GLIBC version | Ported, tested | Yes: all 45 `true` rows (name, binding, type, version, hidden flag), `ls` DT_NEEDED and import count (120) |
| ELF big-endian | Rejected as unsupported | Not applicable here |
| Mach-O thin 32- and 64-bit: load commands, dylib list, undefined external symbols with two-level library ordinals | Ported, tested | Format and CPU identity only: REA reports `mach-o`, `x86_64`. REA's Mach-O import inspection needs macOS, so import rows are unverified on this host |
| Mach-O fat/universal and big-endian | Rejected as unsupported | Not applicable here |
| Mach-O bind and chained-fixup records | Not decoded; reported as unknown in the output | No |
| ELF GNU hash and SysV hash symbol counts | Not used; the SHT_DYNSYM section defines the table, and its absence is reported as a partial issue | No |

Shared code: `error.rs` (FormatError), `bytes.rs` (bounds-checked readers and `region`).

Synthetic fixtures (`fixtures/synthetic-*`) come from `src/test_fixtures.rs`. Regenerate them with `cargo test -- --ignored write_synthetic_fixtures`.

Verification: 20 unit tests pass; clippy with `-D warnings` is clean; release build succeeds.

### Mach-O verification status

The Mach-O parser is tested only against spec-built fixtures (`fixtures/synthetic-macho64-*.bin`, generated from `src/test_fixtures.rs`), not against a real Mach-O binary. REA could not check its import or dylib rows on this Windows host: `inspect_macho` requires macOS, and no other available provider reads Mach-O here. REA did confirm the format (`mach-o`) and CPU (`x86_64`) of the two-level fixture.

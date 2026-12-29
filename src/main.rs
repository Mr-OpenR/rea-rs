use rea_rs::evidence::{Fact, Kind};
use rea_rs::json::Json;
use rea_rs::{elf, macho, pe};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage: rea-rs inspect-imports <path> [--max-file-bytes N] [--max-dlls N] [--max-functions N] [--max-imports N]\n       rea-rs inspect-pe-imports <path> [same flags]";

struct Options {
    pe: pe::Limits,
    elf: elf::Limits,
    macho: macho::Limits,
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match run(&arguments) {
        Ok(report) => {
            println!("{report}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("rea-rs: {message}");
            ExitCode::from(2)
        }
    }
}

fn run(arguments: &[String]) -> Result<String, String> {
    let (command, rest) = arguments.split_first().ok_or(USAGE)?;
    let (path, flags) = rest.split_first().ok_or(USAGE)?;
    let options = parse_options(flags)?;
    if !matches!(command.as_str(), "inspect-imports" | "inspect-pe-imports") {
        return Err(format!("unknown command `{command}`. {USAGE}"));
    }
    let bytes = read_capped(path, options.pe.max_file_bytes)?;
    if command == "inspect-pe-imports" {
        return pe_report(path, &bytes, &options);
    }
    match detect(&bytes) {
        Some(Format::Pe) => pe_report(path, &bytes, &options),
        Some(Format::Elf) => elf_report(path, &bytes, &options),
        Some(Format::MachO) => macho_report(path, &bytes, &options),
        None => Err("unrecognized file format (expected PE, ELF or Mach-O)".to_string()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Pe,
    Elf,
    MachO,
}

fn detect(bytes: &[u8]) -> Option<Format> {
    if bytes.get(0..2) == Some(&b"MZ"[..]) {
        return Some(Format::Pe);
    }
    if bytes.get(0..4) == Some(&b"\x7fELF"[..]) {
        return Some(Format::Elf);
    }
    let word: [u8; 4] = bytes.get(0..4)?.try_into().ok()?;
    let macho_magics = [0xfeed_face, 0xfeed_facf, 0xcafe_babe];
    let as_big = u32::from_be_bytes(word);
    let as_little = u32::from_le_bytes(word);
    (macho_magics.contains(&as_big) || macho_magics.contains(&as_little)).then_some(Format::MachO)
}

fn read_capped(path: &str, max_file_bytes: usize) -> Result<Vec<u8>, String> {
    let metadata =
        std::fs::metadata(path).map_err(|error| format!("cannot read {path}: {error}"))?;
    if metadata.len() > max_file_bytes as u64 {
        return Err(format!(
            "file has {} bytes, over the max_file_bytes allowance of {max_file_bytes}",
            metadata.len()
        ));
    }
    std::fs::read(path).map_err(|error| format!("cannot read {path}: {error}"))
}

fn parse_options(flags: &[String]) -> Result<Options, String> {
    let mut options = Options {
        pe: pe::Limits::default(),
        elf: elf::Limits::default(),
        macho: macho::Limits::default(),
    };
    let mut iter = flags.iter();
    while let Some(flag) = iter.next() {
        let value = iter
            .next()
            .ok_or_else(|| format!("{flag} requires a value"))?;
        let parsed: usize = value
            .parse()
            .map_err(|_| format!("{flag} expects a non-negative integer, got `{value}`"))?;
        match flag.as_str() {
            "--max-file-bytes" => {
                options.pe.max_file_bytes = parsed;
                options.elf.max_file_bytes = parsed;
                options.macho.max_file_bytes = parsed;
            }
            "--max-dlls" => options.pe.max_dlls = parsed,
            "--max-functions" => options.pe.max_functions = parsed,
            "--max-imports" => {
                options.elf.max_imports = parsed;
                options.macho.max_imports = parsed;
            }
            other => return Err(format!("unknown flag `{other}`. {USAGE}")),
        }
    }
    Ok(options)
}

fn pe_report(path: &str, bytes: &[u8], options: &Options) -> Result<String, String> {
    let imports = pe::inspect_imports(bytes, options.pe).map_err(|error| error.to_string())?;
    Ok(pe_json(path, &imports).render())
}

fn elf_report(path: &str, bytes: &[u8], options: &Options) -> Result<String, String> {
    let elf = elf::inspect(bytes, options.elf).map_err(|error| error.to_string())?;
    Ok(elf_json(path, &elf).render())
}

fn macho_report(path: &str, bytes: &[u8], options: &Options) -> Result<String, String> {
    let macho = macho::inspect(bytes, options.macho).map_err(|error| error.to_string())?;
    Ok(macho_json(path, &macho).render())
}

fn status(issues: &[String]) -> &'static str {
    if issues.is_empty() {
        "complete"
    } else {
        "partial"
    }
}

fn pe_json(path: &str, imports: &pe::Imports) -> Json {
    let format = if imports.pe_plus { "PE32+" } else { "PE32" };
    let rows = imports.rows.iter().map(|row| {
        let (function, ordinal) = match &row.function {
            pe::Function::Name(name) => (Json::Str(name.clone()), Json::Null),
            pe::Function::Ordinal(value) => (Json::Null, Json::Number(u64::from(*value))),
        };
        Json::Object(vec![
            ("dll", Json::Str(row.dll.clone())),
            ("function", function),
            ("ordinal", ordinal),
            ("delay", Json::Bool(row.delay)),
        ])
    });
    let facts = vec![
        Fact::new(
            Kind::Observation,
            format!(
                "optional header is {format} with image base 0x{:x}",
                imports.image_base
            ),
            "optional header",
        ),
        Fact::new(
            Kind::Observation,
            format!(
                "{} import or delay-load descriptor(s) yielded {} function row(s)",
                imports.descriptors,
                imports.rows.len()
            ),
            "import and delay-load directories",
        ),
        scope_fact(
            "bound import snapshots, the loaded IAT and export forwarding were not examined",
        ),
    ];
    Json::Object(vec![
        ("target", Json::Str(display_name(path))),
        ("format", Json::Str(format.to_string())),
        (
            "image_base",
            Json::Str(format!("0x{:x}", imports.image_base)),
        ),
        (
            "coverage",
            Json::Object(vec![
                ("status", Json::Str(status(&imports.issues).to_string())),
                ("descriptors", Json::Number(imports.descriptors as u64)),
                ("imports", Json::Number(imports.rows.len() as u64)),
                ("issues", Json::Number(imports.issues.len() as u64)),
            ]),
        ),
        ("rows", Json::Array(rows.collect())),
        ("issues", string_array(&imports.issues)),
        ("facts", facts_json(&facts)),
    ])
}

fn elf_json(path: &str, elf: &elf::Elf) -> Json {
    let format = format!("ELF{}", elf.bits);
    let imports = elf.imports.iter().map(|import| {
        Json::Object(vec![
            ("name", Json::Str(import.name.clone())),
            ("binding", Json::Str(import.binding.to_string())),
            ("type", Json::Str(import.symbol_type.to_string())),
            ("version", elf_version_json(&import.version)),
        ])
    });
    let facts = vec![
        Fact::new(
            Kind::Observation,
            format!(
                "{format} {} for {} with {} DT_NEEDED librar{}",
                elf_file_type_name(elf.file_type),
                elf_machine_name(elf.machine),
                elf.needed.len(),
                if elf.needed.len() == 1 { "y" } else { "ies" }
            ),
            "ELF header and dynamic section",
        ),
        Fact::new(
            Kind::Observation,
            format!("{} undefined dynamic symbol import(s) were read", elf.imports.len()),
            "dynamic symbol table",
        ),
        scope_fact("DT_NEEDED paths were not resolved, $ORIGIN was not expanded, and the loader was not invoked"),
    ];
    Json::Object(vec![
        ("target", Json::Str(display_name(path))),
        ("format", Json::Str(format)),
        (
            "file_type",
            Json::Str(elf_file_type_name(elf.file_type).to_string()),
        ),
        (
            "machine",
            Json::Str(elf_machine_name(elf.machine).to_string()),
        ),
        (
            "interpreter",
            elf.interpreter.clone().map_or(Json::Null, Json::Str),
        ),
        ("needed", string_array(&elf.needed)),
        (
            "coverage",
            Json::Object(vec![
                ("status", Json::Str(status(&elf.issues).to_string())),
                ("imports", Json::Number(elf.imports.len() as u64)),
                ("issues", Json::Number(elf.issues.len() as u64)),
            ]),
        ),
        ("imports", Json::Array(imports.collect())),
        ("issues", string_array(&elf.issues)),
        ("facts", facts_json(&facts)),
    ])
}

fn elf_version_json(version: &elf::Version) -> Json {
    match version {
        elf::Version::Unversioned => {
            Json::Object(vec![("status", Json::Str("unversioned".into()))])
        }
        elf::Version::Resolved { file, name, hidden } => Json::Object(vec![
            ("status", Json::Str("resolved".into())),
            ("file", Json::Str(file.clone())),
            ("name", Json::Str(name.clone())),
            ("hidden", Json::Bool(*hidden)),
        ]),
        elf::Version::Unresolved { index, hidden } => Json::Object(vec![
            ("status", Json::Str("unresolved".into())),
            ("index", Json::Number(u64::from(*index))),
            ("hidden", Json::Bool(*hidden)),
        ]),
    }
}

fn macho_json(path: &str, macho: &macho::MachO) -> Json {
    let format = format!("Mach-O {}-bit", macho.bits);
    let imports = macho.imports.iter().map(|import| {
        let (library, ordinal) = match &import.library {
            macho::Library::Dylib(name) => (Json::Str(name.clone()), Json::Null),
            macho::Library::Special(name) => (Json::Str((*name).to_string()), Json::Null),
            macho::Library::Unresolved(number) => (Json::Null, Json::Number(u64::from(*number))),
            macho::Library::Flat => (Json::Null, Json::Null),
        };
        Json::Object(vec![
            ("name", Json::Str(import.name.clone())),
            ("library", library),
            ("library_ordinal", ordinal),
        ])
    });
    let facts = vec![
        Fact::new(
            Kind::Observation,
            format!(
                "{format} {} for {} with {} dylib load command(s)",
                macho_file_type_name(macho.file_type),
                macho_cpu_name(macho.cpu_type),
                macho.dylibs.len()
            ),
            "Mach-O header and load commands",
        ),
        Fact::new(
            Kind::Observation,
            format!("{} undefined external symbol(s) were read", macho.imports.len()),
            "LC_SYMTAB symbol table",
        ),
        scope_fact("bind and chained-fixup records were not decoded, so imports resolved only at load time may be missing"),
    ];
    Json::Object(vec![
        ("target", Json::Str(display_name(path))),
        ("format", Json::Str(format)),
        (
            "cpu_type",
            Json::Str(macho_cpu_name(macho.cpu_type).to_string()),
        ),
        (
            "file_type",
            Json::Str(macho_file_type_name(macho.file_type).to_string()),
        ),
        ("two_level_namespace", Json::Bool(macho.flags & 0x80 != 0)),
        ("dylibs", string_array(&macho.dylibs)),
        (
            "coverage",
            Json::Object(vec![
                ("status", Json::Str(status(&macho.issues).to_string())),
                ("imports", Json::Number(macho.imports.len() as u64)),
                ("issues", Json::Number(macho.issues.len() as u64)),
            ]),
        ),
        ("imports", Json::Array(imports.collect())),
        ("issues", string_array(&macho.issues)),
        ("facts", facts_json(&facts)),
    ])
}

fn scope_fact(claim: &str) -> Fact {
    Fact::new(Kind::Unknown, claim, "scope")
}

fn string_array(values: &[String]) -> Json {
    Json::Array(values.iter().cloned().map(Json::Str).collect())
}

fn facts_json(facts: &[Fact]) -> Json {
    Json::Array(
        facts
            .iter()
            .map(|fact| {
                Json::Object(vec![
                    ("kind", Json::Str(fact.kind.as_str().to_string())),
                    ("claim", Json::Str(fact.claim.clone())),
                    ("source", Json::Str(fact.source.clone())),
                ])
            })
            .collect(),
    )
}

fn display_name(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string())
}

fn elf_file_type_name(file_type: u16) -> &'static str {
    match file_type {
        1 => "relocatable",
        2 => "executable",
        3 => "shared",
        4 => "core",
        _ => "other",
    }
}

fn elf_machine_name(machine: u16) -> String {
    match machine {
        3 => "i386".to_string(),
        40 => "arm".to_string(),
        62 => "x86_64".to_string(),
        183 => "aarch64".to_string(),
        other => format!("machine-0x{other:x}"),
    }
}

fn macho_file_type_name(file_type: u32) -> &'static str {
    match file_type {
        1 => "object",
        2 => "executable",
        6 => "dylib",
        7 => "dylinker",
        8 => "bundle",
        _ => "other",
    }
}

fn macho_cpu_name(cpu_type: u32) -> String {
    match cpu_type {
        7 => "i386".to_string(),
        12 => "arm".to_string(),
        0x0100_0007 => "x86_64".to_string(),
        0x0100_000c => "arm64".to_string(),
        other => format!("cpu-0x{other:x}"),
    }
}

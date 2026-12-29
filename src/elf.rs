use crate::bytes::{read_c_string, read_u16, read_u32, read_u64, read_u8, region};
use crate::error::{malformed, FormatError};

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const EI_CLASS: usize = 4;
const EI_DATA: usize = 5;
const ELFDATA2LSB: u8 = 1;
const PT_INTERP: u32 = 3;
const SHT_STRTAB: u32 = 3;
const SHT_DYNAMIC: u32 = 6;
const SHT_DYNSYM: u32 = 11;
const SHT_GNU_VERSYM: u32 = 0x6fff_ffff;
const SHT_GNU_VERNEED: u32 = 0x6fff_fffe;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const SHN_UNDEF: u16 = 0;
const VERSION_LOCAL: u16 = 0;
const VERSION_GLOBAL: u16 = 1;
const VERSION_HIDDEN: u16 = 0x8000;
const VERSION_INDEX_MASK: u16 = 0x7fff;
const MAX_STRING_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_file_bytes: usize,
    pub max_imports: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_file_bytes: 64 * 1024 * 1024,
            max_imports: 65536,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Version {
    Unversioned,
    Resolved {
        file: String,
        name: String,
        hidden: bool,
    },
    Unresolved {
        index: u16,
        hidden: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    pub name: String,
    pub binding: &'static str,
    pub symbol_type: &'static str,
    pub version: Version,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Elf {
    pub bits: u8,
    pub file_type: u16,
    pub machine: u16,
    pub interpreter: Option<String>,
    pub needed: Vec<String>,
    pub imports: Vec<Import>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Width {
    Narrow,
    Wide,
}

impl Width {
    fn from_class(class: u8) -> Result<Self, FormatError> {
        match class {
            1 => Ok(Width::Narrow),
            2 => Ok(Width::Wide),
            other => Err(malformed(format!("unknown ELF class {other}"))),
        }
    }

    fn bits(self) -> u8 {
        match self {
            Width::Narrow => 32,
            Width::Wide => 64,
        }
    }

    fn header_bytes(self) -> u64 {
        match self {
            Width::Narrow => 52,
            Width::Wide => 64,
        }
    }

    fn program_bytes(self) -> u64 {
        match self {
            Width::Narrow => 32,
            Width::Wide => 56,
        }
    }

    fn section_bytes(self) -> u64 {
        match self {
            Width::Narrow => 40,
            Width::Wide => 64,
        }
    }

    fn symbol_bytes(self) -> u64 {
        match self {
            Width::Narrow => 16,
            Width::Wide => 24,
        }
    }

    fn dynamic_bytes(self) -> u64 {
        match self {
            Width::Narrow => 8,
            Width::Wide => 16,
        }
    }
}

struct Header {
    file_type: u16,
    machine: u16,
    phoff: u64,
    phentsize: u16,
    phnum: u16,
    shoff: u64,
    shentsize: u16,
    shnum: u16,
}

struct Program {
    kind: u32,
    offset: u64,
    size: u64,
}

struct Section {
    kind: u32,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
}

struct VersionName {
    index: u16,
    file: String,
    name: String,
}

pub fn inspect(bytes: &[u8], limits: Limits) -> Result<Elf, FormatError> {
    if bytes.len() > limits.max_file_bytes {
        return Err(FormatError::Budget {
            limit: "max_file_bytes",
            max: limits.max_file_bytes,
        });
    }
    if bytes.get(0..4) != Some(&ELF_MAGIC[..]) {
        return Err(malformed("missing ELF magic"));
    }
    let width = Width::from_class(read_u8(bytes, EI_CLASS)?)?;
    if read_u8(bytes, EI_DATA)? != ELFDATA2LSB {
        return Err(FormatError::Unsupported(
            "big-endian ELF is not supported".to_string(),
        ));
    }
    let header = read_header(bytes, width)?;
    let programs = read_programs(bytes, width, &header)?;
    let sections = read_sections(bytes, width, &header)?;
    let mut issues = Vec::new();
    let imports = read_imports(bytes, width, &sections, limits, &mut issues)?;
    Ok(Elf {
        bits: width.bits(),
        file_type: header.file_type,
        machine: header.machine,
        interpreter: read_interpreter(bytes, &programs)?,
        needed: read_needed(bytes, width, &sections)?,
        imports,
        issues,
    })
}

fn read_header(bytes: &[u8], width: Width) -> Result<Header, FormatError> {
    if bytes.len() < width.header_bytes() as usize {
        return Err(malformed("file is shorter than the ELF header"));
    }
    let file_type = read_u16(bytes, 16)?;
    let machine = read_u16(bytes, 18)?;
    Ok(match width {
        Width::Wide => Header {
            file_type,
            machine,
            phoff: read_u64(bytes, 32)?,
            shoff: read_u64(bytes, 40)?,
            phentsize: read_u16(bytes, 54)?,
            phnum: read_u16(bytes, 56)?,
            shentsize: read_u16(bytes, 58)?,
            shnum: read_u16(bytes, 60)?,
        },
        Width::Narrow => Header {
            file_type,
            machine,
            phoff: u64::from(read_u32(bytes, 28)?),
            shoff: u64::from(read_u32(bytes, 32)?),
            phentsize: read_u16(bytes, 42)?,
            phnum: read_u16(bytes, 44)?,
            shentsize: read_u16(bytes, 46)?,
            shnum: read_u16(bytes, 48)?,
        },
    })
}

fn read_programs(bytes: &[u8], width: Width, header: &Header) -> Result<Vec<Program>, FormatError> {
    if header.phnum == 0 {
        return Ok(Vec::new());
    }
    if u64::from(header.phentsize) != width.program_bytes() {
        return Err(malformed(format!(
            "program header entry size {} is not {}",
            header.phentsize,
            width.program_bytes()
        )));
    }
    let table = region(
        bytes,
        header.phoff,
        u64::from(header.phentsize) * u64::from(header.phnum),
        "program header table",
    )?;
    table
        .chunks_exact(width.program_bytes() as usize)
        .map(|entry| read_program(entry, width))
        .collect()
}

fn read_program(entry: &[u8], width: Width) -> Result<Program, FormatError> {
    Ok(match width {
        Width::Wide => Program {
            kind: read_u32(entry, 0)?,
            offset: read_u64(entry, 8)?,
            size: read_u64(entry, 32)?,
        },
        Width::Narrow => Program {
            kind: read_u32(entry, 0)?,
            offset: u64::from(read_u32(entry, 4)?),
            size: u64::from(read_u32(entry, 16)?),
        },
    })
}

fn read_sections(bytes: &[u8], width: Width, header: &Header) -> Result<Vec<Section>, FormatError> {
    if header.shnum == 0 {
        return Ok(Vec::new());
    }
    if u64::from(header.shentsize) != width.section_bytes() {
        return Err(malformed(format!(
            "section header entry size {} is not {}",
            header.shentsize,
            width.section_bytes()
        )));
    }
    let table = region(
        bytes,
        header.shoff,
        u64::from(header.shentsize) * u64::from(header.shnum),
        "section header table",
    )?;
    table
        .chunks_exact(width.section_bytes() as usize)
        .map(|entry| read_section(entry, width))
        .collect()
}

fn read_section(entry: &[u8], width: Width) -> Result<Section, FormatError> {
    Ok(match width {
        Width::Wide => Section {
            kind: read_u32(entry, 4)?,
            offset: read_u64(entry, 24)?,
            size: read_u64(entry, 32)?,
            link: read_u32(entry, 40)?,
            info: read_u32(entry, 44)?,
        },
        Width::Narrow => Section {
            kind: read_u32(entry, 4)?,
            offset: u64::from(read_u32(entry, 16)?),
            size: u64::from(read_u32(entry, 20)?),
            link: read_u32(entry, 24)?,
            info: read_u32(entry, 28)?,
        },
    })
}

fn section_strings<'a>(
    bytes: &'a [u8],
    sections: &[Section],
    link: u32,
) -> Result<&'a [u8], FormatError> {
    let section = sections.get(link as usize).ok_or_else(|| {
        malformed(format!(
            "string table index {link} is outside the section table"
        ))
    })?;
    if section.kind != SHT_STRTAB {
        return Err(malformed(format!(
            "section {link} linked as a string table has type {}",
            section.kind
        )));
    }
    region(bytes, section.offset, section.size, "string table")
}

fn read_interpreter(bytes: &[u8], programs: &[Program]) -> Result<Option<String>, FormatError> {
    let Some(program) = programs.iter().find(|program| program.kind == PT_INTERP) else {
        return Ok(None);
    };
    let data = region(bytes, program.offset, program.size, "PT_INTERP")?;
    read_c_string(data, 0, MAX_STRING_BYTES)
        .map(Some)
        .map_err(malformed)
}

fn read_word(entry: &[u8], at: usize, width: Width) -> Result<u64, FormatError> {
    match width {
        Width::Wide => read_u64(entry, at),
        Width::Narrow => Ok(u64::from(read_u32(entry, at)?)),
    }
}

fn read_needed(
    bytes: &[u8],
    width: Width,
    sections: &[Section],
) -> Result<Vec<String>, FormatError> {
    let Some(dynamic) = sections.iter().find(|section| section.kind == SHT_DYNAMIC) else {
        return Ok(Vec::new());
    };
    let table = region(bytes, dynamic.offset, dynamic.size, "dynamic section")?;
    let entry_bytes = width.dynamic_bytes() as usize;
    if !table.len().is_multiple_of(entry_bytes) {
        return Err(malformed(
            "dynamic section size is not a whole number of entries",
        ));
    }
    let strings = section_strings(bytes, sections, dynamic.link)?;
    let half = entry_bytes / 2;
    let mut needed = Vec::new();
    for entry in table.chunks_exact(entry_bytes) {
        match read_word(entry, 0, width)? {
            DT_NULL => break,
            DT_NEEDED => {
                let offset = read_word(entry, half, width)?;
                let at = usize::try_from(offset)
                    .map_err(|_| malformed("DT_NEEDED offset does not fit in memory"))?;
                needed.push(read_c_string(strings, at, MAX_STRING_BYTES).map_err(malformed)?);
            }
            _ => {}
        }
    }
    Ok(needed)
}

fn read_version_names(bytes: &[u8], sections: &[Section]) -> Result<Vec<VersionName>, FormatError> {
    let Some(section) = sections
        .iter()
        .find(|section| section.kind == SHT_GNU_VERNEED)
    else {
        return Ok(Vec::new());
    };
    let table = region(bytes, section.offset, section.size, "version needs table")?;
    let strings = section_strings(bytes, sections, section.link)?;
    let mut names = Vec::new();
    let mut cursor = 0usize;
    for _ in 0..section.info {
        let count = read_u16(table, cursor + 2)?;
        let file = read_c_string(
            strings,
            read_u32(table, cursor + 4)? as usize,
            MAX_STRING_BYTES,
        )
        .map_err(malformed)?;
        let mut auxiliary = cursor + read_u32(table, cursor + 8)? as usize;
        for _ in 0..count {
            names.push(VersionName {
                index: read_u16(table, auxiliary + 6)?,
                file: file.clone(),
                name: read_c_string(
                    strings,
                    read_u32(table, auxiliary + 8)? as usize,
                    MAX_STRING_BYTES,
                )
                .map_err(malformed)?,
            });
            let next = read_u32(table, auxiliary + 12)? as usize;
            if next == 0 {
                break;
            }
            auxiliary += next;
        }
        let next = read_u32(table, cursor + 12)? as usize;
        if next == 0 {
            break;
        }
        cursor += next;
    }
    Ok(names)
}

fn read_imports(
    bytes: &[u8],
    width: Width,
    sections: &[Section],
    limits: Limits,
    issues: &mut Vec<String>,
) -> Result<Vec<Import>, FormatError> {
    let Some(dynsym) = sections.iter().find(|section| section.kind == SHT_DYNSYM) else {
        issues
            .push("no SHT_DYNSYM section; the dynamic symbol table was not enumerated".to_string());
        return Ok(Vec::new());
    };
    let table = region(bytes, dynsym.offset, dynsym.size, "dynamic symbol table")?;
    let symbol_bytes = width.symbol_bytes() as usize;
    if !table.len().is_multiple_of(symbol_bytes) {
        return Err(malformed(
            "dynamic symbol table size is not a whole number of entries",
        ));
    }
    let strings = section_strings(bytes, sections, dynsym.link)?;
    let versions = read_version_names(bytes, sections)?;
    let versym = sections
        .iter()
        .find(|section| section.kind == SHT_GNU_VERSYM)
        .map(|section| region(bytes, section.offset, section.size, "version symbol table"))
        .transpose()?;
    let mut imports = Vec::new();
    for (index, entry) in table.chunks_exact(symbol_bytes).enumerate().skip(1) {
        let (name_offset, info, section_index) = read_symbol(entry, width)?;
        if section_index != SHN_UNDEF || name_offset == 0 {
            continue;
        }
        let name = match read_c_string(strings, name_offset as usize, MAX_STRING_BYTES) {
            Ok(name) => name,
            Err(reason) => {
                issues.push(reason);
                continue;
            }
        };
        if imports.len() == limits.max_imports {
            return Err(FormatError::Budget {
                limit: "max_imports",
                max: limits.max_imports,
            });
        }
        imports.push(Import {
            name,
            binding: binding_name(info >> 4),
            symbol_type: symbol_type_name(info & 0x0f),
            version: version_of(index, versym, &versions)?,
        });
    }
    Ok(imports)
}

fn read_symbol(entry: &[u8], width: Width) -> Result<(u32, u8, u16), FormatError> {
    Ok(match width {
        Width::Wide => (read_u32(entry, 0)?, read_u8(entry, 4)?, read_u16(entry, 6)?),
        Width::Narrow => (
            read_u32(entry, 0)?,
            read_u8(entry, 12)?,
            read_u16(entry, 14)?,
        ),
    })
}

fn version_of(
    index: usize,
    versym: Option<&[u8]>,
    versions: &[VersionName],
) -> Result<Version, FormatError> {
    let Some(table) = versym else {
        return Ok(Version::Unversioned);
    };
    let raw = read_u16(table, index * 2)?;
    let hidden = raw & VERSION_HIDDEN != 0;
    let number = raw & VERSION_INDEX_MASK;
    if number == VERSION_LOCAL || number == VERSION_GLOBAL {
        return Ok(Version::Unversioned);
    }
    Ok(
        match versions.iter().find(|version| version.index == number) {
            Some(version) => Version::Resolved {
                file: version.file.clone(),
                name: version.name.clone(),
                hidden,
            },
            None => Version::Unresolved {
                index: number,
                hidden,
            },
        },
    )
}

fn binding_name(binding: u8) -> &'static str {
    match binding {
        0 => "local",
        1 => "global",
        2 => "weak",
        _ => "other",
    }
}

fn symbol_type_name(symbol_type: u8) -> &'static str {
    match symbol_type {
        1 => "object",
        2 => "function",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::elf32_shared;

    fn unversioned(name: &str, binding: &'static str, symbol_type: &'static str) -> Import {
        Import {
            name: name.to_string(),
            binding,
            symbol_type,
            version: Version::Unversioned,
        }
    }

    #[test]
    fn reads_elf32_imports_and_skips_defined_symbols() {
        let elf = inspect(&elf32_shared(), Limits::default()).expect("valid ELF32 fixture");

        assert_eq!(elf.bits, 32);
        assert_eq!(elf.needed, vec!["libfoo.so.1".to_string()]);
        assert_eq!(
            elf.imports,
            vec![
                unversioned("bar", "global", "function"),
                unversioned("baz", "weak", "object"),
            ]
        );
        assert!(elf.issues.is_empty());
    }

    #[test]
    #[ignore = "set REA_RS_ELF_SAMPLE to an x86-64 Linux ELF such as /bin/true"]
    fn reads_versioned_imports_from_real_x86_64_binary() {
        let path =
            std::env::var("REA_RS_ELF_SAMPLE").expect("REA_RS_ELF_SAMPLE is set for ignored tests");
        let bytes = std::fs::read(path).expect("readable ELF sample");

        let elf = inspect(&bytes, Limits::default()).expect("valid ELF64 binary");

        assert_eq!(elf.bits, 64);
        assert_eq!(elf.needed, vec!["libc.so.6".to_string()]);
        assert_eq!(elf.imports.len(), 45);
        assert_eq!(
            elf.imports[1],
            Import {
                name: "__libc_start_main".to_string(),
                binding: "global",
                symbol_type: "function",
                version: Version::Resolved {
                    file: "libc.so.6".to_string(),
                    name: "GLIBC_2.34".to_string(),
                    hidden: false,
                },
            }
        );
        assert_eq!(
            elf.imports[5],
            unversioned("_ITM_deregisterTMCloneTable", "weak", "other")
        );
    }

    #[test]
    fn rejects_big_endian_elf() {
        let mut file = elf32_shared();
        file[5] = 2;

        let error = inspect(&file, Limits::default()).expect_err("big-endian ELF");

        assert!(matches!(error, FormatError::Unsupported(_)));
    }

    #[test]
    fn rejects_input_without_elf_magic() {
        let error = inspect(&[0u8; 64], Limits::default()).expect_err("no ELF magic");

        assert!(matches!(error, FormatError::Malformed(_)));
    }

    #[test]
    fn fails_when_import_count_exceeds_max_imports() {
        let limits = Limits {
            max_imports: 1,
            ..Limits::default()
        };

        let error = inspect(&elf32_shared(), limits).expect_err("two imports over a limit of one");

        assert_eq!(
            error,
            FormatError::Budget {
                limit: "max_imports",
                max: 1
            }
        );
    }
}

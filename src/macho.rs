use crate::bytes::{read_c_string, read_u16, read_u32, read_u32_be, read_u64, read_u8, region};
use crate::error::{malformed, FormatError};

const MH_MAGIC: u32 = 0xfeed_face;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const FAT_MAGIC_BE: u32 = 0xcafe_babe;
const MH_TWOLEVEL: u32 = 0x80;
const LC_SYMTAB: u32 = 0x2;
const LC_LOAD_DYLIB: u32 = 0xc;
const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
const LC_REQ_DYLD: u32 = 0x8000_0000;
const LC_LOAD_WEAK_DYLIB: u32 = LC_REQ_DYLD | 0x18;
const LC_REEXPORT_DYLIB: u32 = LC_REQ_DYLD | 0x1f;
const LC_LOAD_UPWARD_DYLIB: u32 = LC_REQ_DYLD | 0x23;
const N_TYPE_MASK: u8 = 0x0e;
const N_UNDF: u8 = 0x00;
const N_EXT: u8 = 0x01;
const SELF_ORDINAL: u8 = 0x00;
const DYNAMIC_LOOKUP_ORDINAL: u8 = 0xfe;
const EXECUTABLE_ORDINAL: u8 = 0xff;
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
pub enum Library {
    Dylib(String),
    Special(&'static str),
    Unresolved(u8),
    Flat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    pub name: String,
    pub library: Library,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachO {
    pub bits: u8,
    pub cpu_type: u32,
    pub file_type: u32,
    pub flags: u32,
    pub dylibs: Vec<String>,
    pub imports: Vec<Import>,
    pub issues: Vec<String>,
}

struct SymbolTable {
    offset: u32,
    count: u32,
    string_offset: u32,
    string_size: u32,
}

pub fn inspect(bytes: &[u8], limits: Limits) -> Result<MachO, FormatError> {
    if bytes.len() > limits.max_file_bytes {
        return Err(FormatError::Budget {
            limit: "max_file_bytes",
            max: limits.max_file_bytes,
        });
    }
    let big_endian = read_u32_be(bytes, 0)?;
    if big_endian == FAT_MAGIC_BE {
        return Err(FormatError::Unsupported(
            "fat (universal) Mach-O is not supported; extract a thin slice first".to_string(),
        ));
    }
    if big_endian == MH_MAGIC || big_endian == MH_MAGIC_64 {
        return Err(FormatError::Unsupported(
            "big-endian Mach-O is not supported".to_string(),
        ));
    }
    let (bits, header_bytes) = match read_u32(bytes, 0)? {
        MH_MAGIC_64 => (64u8, 32usize),
        MH_MAGIC => (32u8, 28usize),
        other => return Err(malformed(format!("unknown Mach-O magic 0x{other:08x}"))),
    };
    let cpu_type = read_u32(bytes, 4)?;
    let file_type = read_u32(bytes, 12)?;
    let command_count = read_u32(bytes, 16)?;
    let commands_size = read_u32(bytes, 20)? as usize;
    let flags = read_u32(bytes, 24)?;
    let (dylibs, symbols) = read_commands(bytes, header_bytes, command_count, commands_size)?;
    let mut issues = Vec::new();
    let imports = match symbols {
        Some(table) => read_imports(bytes, bits, flags, &dylibs, &table, limits, &mut issues)?,
        None => {
            issues.push("no LC_SYMTAB load command; symbols were not enumerated".to_string());
            Vec::new()
        }
    };
    Ok(MachO {
        bits,
        cpu_type,
        file_type,
        flags,
        dylibs,
        imports,
        issues,
    })
}

fn read_commands(
    bytes: &[u8],
    header_bytes: usize,
    command_count: u32,
    commands_size: usize,
) -> Result<(Vec<String>, Option<SymbolTable>), FormatError> {
    let end = header_bytes
        .checked_add(commands_size)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| malformed("load commands extend beyond the file"))?;
    let mut dylibs = Vec::new();
    let mut symbols = None;
    let mut at = header_bytes;
    for _ in 0..command_count {
        let command = read_u32(bytes, at)?;
        let size = read_u32(bytes, at + 4)? as usize;
        if size < 8 || at + size > end {
            return Err(malformed(format!(
                "load command at offset 0x{at:x} has invalid size {size}"
            )));
        }
        let body = &bytes[at..at + size];
        match command {
            LC_LOAD_DYLIB | LC_LAZY_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB
            | LC_LOAD_UPWARD_DYLIB => {
                let name_at = read_u32(body, 8)? as usize;
                dylibs.push(read_c_string(body, name_at, MAX_STRING_BYTES).map_err(malformed)?);
            }
            LC_SYMTAB => {
                symbols = Some(SymbolTable {
                    offset: read_u32(body, 8)?,
                    count: read_u32(body, 12)?,
                    string_offset: read_u32(body, 16)?,
                    string_size: read_u32(body, 20)?,
                });
            }
            _ => {}
        }
        at += size;
    }
    Ok((dylibs, symbols))
}

fn read_imports(
    bytes: &[u8],
    bits: u8,
    flags: u32,
    dylibs: &[String],
    table: &SymbolTable,
    limits: Limits,
    issues: &mut Vec<String>,
) -> Result<Vec<Import>, FormatError> {
    let entry_bytes: usize = if bits == 64 { 16 } else { 12 };
    let symbols = region(
        bytes,
        u64::from(table.offset),
        u64::from(table.count) * entry_bytes as u64,
        "symbol table",
    )?;
    let strings = region(
        bytes,
        u64::from(table.string_offset),
        u64::from(table.string_size),
        "string table",
    )?;
    let two_level = flags & MH_TWOLEVEL != 0;
    let mut imports = Vec::new();
    for entry in symbols.chunks_exact(entry_bytes) {
        let name_offset = read_u32(entry, 0)?;
        let kind = read_u8(entry, 4)?;
        let description = read_u16(entry, 6)?;
        let value = if bits == 64 {
            read_u64(entry, 8)?
        } else {
            u64::from(read_u32(entry, 8)?)
        };
        if kind & N_TYPE_MASK != N_UNDF || kind & N_EXT == 0 || value != 0 || name_offset == 0 {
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
        let library = if two_level {
            library_for(((description >> 8) & 0xff) as u8, dylibs)
        } else {
            Library::Flat
        };
        imports.push(Import { name, library });
    }
    Ok(imports)
}

fn library_for(ordinal: u8, dylibs: &[String]) -> Library {
    match ordinal {
        SELF_ORDINAL => Library::Special("self"),
        DYNAMIC_LOOKUP_ORDINAL => Library::Special("dynamic_lookup"),
        EXECUTABLE_ORDINAL => Library::Special("executable"),
        number => dylibs
            .get(usize::from(number) - 1)
            .cloned()
            .map(Library::Dylib)
            .unwrap_or(Library::Unresolved(number)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{macho64_executable, MACHO_DYLIBS};

    fn import(name: &str, library: Library) -> Import {
        Import {
            name: name.to_string(),
            library,
        }
    }

    #[test]
    fn resolves_two_level_library_ordinals() {
        let macho =
            inspect(&macho64_executable(true), Limits::default()).expect("valid Mach-O fixture");

        assert_eq!(macho.bits, 64);
        assert_eq!(
            macho.dylibs,
            MACHO_DYLIBS
                .iter()
                .map(|path| path.to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            macho.imports,
            vec![
                import("_printf", Library::Dylib(MACHO_DYLIBS[0].to_string())),
                import("_inflate", Library::Dylib(MACHO_DYLIBS[1].to_string())),
                import("_dyld_stub", Library::Special("dynamic_lookup")),
            ]
        );
        assert!(macho.issues.is_empty());
    }

    #[test]
    fn flat_namespace_images_report_no_library() {
        let macho =
            inspect(&macho64_executable(false), Limits::default()).expect("valid Mach-O fixture");

        assert_eq!(macho.imports.len(), 3);
        assert!(macho
            .imports
            .iter()
            .all(|import| import.library == Library::Flat));
    }

    #[test]
    fn rejects_fat_binaries_explicitly() {
        let error = inspect(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2], Limits::default())
            .expect_err("fat header");

        assert!(matches!(error, FormatError::Unsupported(_)));
    }

    #[test]
    fn rejects_unknown_magic() {
        let error = inspect(&[1u8; 40], Limits::default()).expect_err("unknown magic");

        assert!(matches!(error, FormatError::Malformed(_)));
    }
}

use crate::bytes::{read_u16, read_u32, read_u64};
use crate::error::{malformed, FormatError};

const IMPORT_DIRECTORY: usize = 1;
const DELAY_IMPORT_DIRECTORY: usize = 13;
const DIRECTORY_SLOTS: usize = 16;
const IMPORT_DESCRIPTOR_BYTES: u32 = 20;
const DELAY_DESCRIPTOR_BYTES: u32 = 32;
const SECTION_HEADER_BYTES: usize = 40;
const MAX_NAME_BYTES: usize = 4096;
const PE32_MAGIC: u16 = 0x010b;
const PE32_PLUS_MAGIC: u16 = 0x020b;
const DELAY_ATTRIBUTE_RVA_BASED: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_file_bytes: usize,
    pub max_dlls: usize,
    pub max_functions: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_file_bytes: 64 * 1024 * 1024,
            max_dlls: 256,
            max_functions: 8192,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Function {
    Name(String),
    Ordinal(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportRow {
    pub dll: String,
    pub function: Function,
    pub delay: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imports {
    pub pe_plus: bool,
    pub image_base: u64,
    pub descriptors: usize,
    pub rows: Vec<ImportRow>,
    pub issues: Vec<String>,
}

pub fn inspect_imports(bytes: &[u8], limits: Limits) -> Result<Imports, FormatError> {
    if bytes.len() > limits.max_file_bytes {
        return Err(FormatError::Budget {
            limit: "max_file_bytes",
            max: limits.max_file_bytes,
        });
    }
    let image = Image::parse(bytes)?;
    let mut accumulator = Accumulator {
        limits,
        rows: Vec::new(),
        issues: Vec::new(),
        descriptors: 0,
    };
    image.walk_standard(&mut accumulator)?;
    image.walk_delay(&mut accumulator)?;
    Ok(Imports {
        pe_plus: image.pe_plus,
        image_base: image.image_base,
        descriptors: accumulator.descriptors,
        rows: accumulator.rows,
        issues: accumulator.issues,
    })
}

struct Accumulator {
    limits: Limits,
    rows: Vec<ImportRow>,
    issues: Vec<String>,
    descriptors: usize,
}

impl Accumulator {
    fn count_descriptor(&mut self) -> Result<(), FormatError> {
        if self.descriptors == self.limits.max_dlls {
            return Err(FormatError::Budget {
                limit: "max_dlls",
                max: self.limits.max_dlls,
            });
        }
        self.descriptors += 1;
        Ok(())
    }

    fn push_row(&mut self, row: ImportRow) -> Result<(), FormatError> {
        if self.rows.len() == self.limits.max_functions {
            return Err(FormatError::Budget {
                limit: "max_functions",
                max: self.limits.max_functions,
            });
        }
        self.rows.push(row);
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Section {
    virtual_address: u32,
    raw_size: u32,
    raw_pointer: u32,
}

struct Image<'a> {
    bytes: &'a [u8],
    pe_plus: bool,
    image_base: u64,
    directories: Vec<(u32, u32)>,
    sections: Vec<Section>,
}

impl<'a> Image<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, FormatError> {
        if bytes.get(0..2) != Some(&b"MZ"[..]) {
            return Err(malformed("missing MZ signature"));
        }
        let header = read_u32(bytes, 0x3c)? as usize;
        if bytes.get(header..header.saturating_add(4)) != Some(&b"PE\0\0"[..]) {
            return Err(malformed("missing PE signature at e_lfanew"));
        }
        let coff = header + 4;
        let section_count = read_u16(bytes, coff + 2)? as usize;
        let optional_size = read_u16(bytes, coff + 16)? as usize;
        let optional = coff + 20;
        let (pe_plus, base_at, count_at, directories_at) = match read_u16(bytes, optional)? {
            PE32_PLUS_MAGIC => (true, optional + 24, optional + 108, optional + 112),
            PE32_MAGIC => (false, optional + 28, optional + 92, optional + 96),
            magic => {
                return Err(malformed(format!(
                    "unknown optional header magic 0x{magic:04x}"
                )))
            }
        };
        let image_base = if pe_plus {
            read_u64(bytes, base_at)?
        } else {
            u64::from(read_u32(bytes, base_at)?)
        };
        let declared = (read_u32(bytes, count_at)? as usize).min(DIRECTORY_SLOTS);
        let directories = (0..declared)
            .map(|index| -> Result<(u32, u32), FormatError> {
                let at = directories_at + index * 8;
                Ok((read_u32(bytes, at)?, read_u32(bytes, at + 4)?))
            })
            .collect::<Result<Vec<_>, FormatError>>()?;
        let table = optional + optional_size;
        let sections = (0..section_count)
            .map(|index| -> Result<Section, FormatError> {
                let at = table + index * SECTION_HEADER_BYTES;
                Ok(Section {
                    virtual_address: read_u32(bytes, at + 12)?,
                    raw_size: read_u32(bytes, at + 16)?,
                    raw_pointer: read_u32(bytes, at + 20)?,
                })
            })
            .collect::<Result<Vec<_>, FormatError>>()?;
        Ok(Self {
            bytes,
            pe_plus,
            image_base,
            directories,
            sections,
        })
    }

    fn directory(&self, index: usize) -> Option<u32> {
        self.directories
            .get(index)
            .copied()
            .filter(|(address, _)| *address != 0)
            .map(|(address, _)| address)
    }

    fn offset_of(&self, rva: u32, length: u32) -> Option<usize> {
        self.sections.iter().find_map(|section| {
            let delta = rva.checked_sub(section.virtual_address)?;
            if delta >= section.raw_size || length > section.raw_size - delta {
                return None;
            }
            let offset = section.raw_pointer as usize + delta as usize;
            let end = offset.checked_add(length as usize)?;
            (end <= self.bytes.len()).then_some(offset)
        })
    }

    fn name_at(&self, rva: u32) -> Result<String, String> {
        let start = self
            .offset_of(rva, 1)
            .ok_or_else(|| format!("name at RVA 0x{rva:x} is outside section data"))?;
        let window = &self.bytes[start..];
        let length = window
            .iter()
            .take(MAX_NAME_BYTES)
            .position(|&byte| byte == 0)
            .ok_or_else(|| {
                format!("name at RVA 0x{rva:x} has no terminator within {MAX_NAME_BYTES} bytes")
            })?;
        String::from_utf8(window[..length].to_vec())
            .map_err(|_| format!("name at RVA 0x{rva:x} is not valid UTF-8"))
    }

    fn walk_standard(&self, accumulator: &mut Accumulator) -> Result<(), FormatError> {
        let Some(mut rva) = self.directory(IMPORT_DIRECTORY) else {
            return Ok(());
        };
        loop {
            let at = self
                .offset_of(rva, IMPORT_DESCRIPTOR_BYTES)
                .ok_or_else(|| {
                    malformed(format!(
                        "import descriptor at RVA 0x{rva:x} is outside section data"
                    ))
                })?;
            let original_first_thunk = read_u32(self.bytes, at)?;
            let name = read_u32(self.bytes, at + 12)?;
            let first_thunk = read_u32(self.bytes, at + 16)?;
            if original_first_thunk == 0 && name == 0 && first_thunk == 0 {
                return Ok(());
            }
            accumulator.count_descriptor()?;
            let thunk = if original_first_thunk != 0 {
                original_first_thunk
            } else {
                first_thunk
            };
            match self.name_at(name) {
                Ok(dll) => self.walk_thunks(thunk, &dll, false, accumulator)?,
                Err(reason) => accumulator.issues.push(reason),
            }
            rva = rva
                .checked_add(IMPORT_DESCRIPTOR_BYTES)
                .ok_or_else(|| malformed("import descriptor table overflows the RVA space"))?;
        }
    }

    fn walk_delay(&self, accumulator: &mut Accumulator) -> Result<(), FormatError> {
        let Some(mut rva) = self.directory(DELAY_IMPORT_DIRECTORY) else {
            return Ok(());
        };
        loop {
            let at = self.offset_of(rva, DELAY_DESCRIPTOR_BYTES).ok_or_else(|| {
                malformed(format!(
                    "delay-load descriptor at RVA 0x{rva:x} is outside section data"
                ))
            })?;
            let attributes = read_u32(self.bytes, at)?;
            let name = read_u32(self.bytes, at + 4)?;
            let import_address = read_u32(self.bytes, at + 12)?;
            let import_names = read_u32(self.bytes, at + 16)?;
            if [attributes, name, import_address, import_names]
                .iter()
                .all(|&value| value == 0)
            {
                return Ok(());
            }
            accumulator.count_descriptor()?;
            match self.delay_rva(attributes, name) {
                Some(name_rva) => match self.name_at(name_rva) {
                    Ok(dll) => match self.delay_rva(attributes, import_names) {
                        Some(thunk) => self.walk_thunks(thunk, &dll, true, accumulator)?,
                        None => accumulator.issues.push(format!(
                            "delay-load name table for {dll} lies below the image base"
                        )),
                    },
                    Err(reason) => accumulator.issues.push(reason),
                },
                None => accumulator
                    .issues
                    .push("delay-load DLL name lies below the image base".to_string()),
            }
            rva = rva
                .checked_add(DELAY_DESCRIPTOR_BYTES)
                .ok_or_else(|| malformed("delay-load descriptor table overflows the RVA space"))?;
        }
    }

    fn delay_rva(&self, attributes: u32, value: u32) -> Option<u32> {
        if attributes & DELAY_ATTRIBUTE_RVA_BASED != 0 {
            Some(value)
        } else {
            u64::from(value)
                .checked_sub(self.image_base)
                .and_then(|rva| u32::try_from(rva).ok())
        }
    }

    fn walk_thunks(
        &self,
        mut rva: u32,
        dll: &str,
        delay: bool,
        accumulator: &mut Accumulator,
    ) -> Result<(), FormatError> {
        let width: u32 = if self.pe_plus { 8 } else { 4 };
        let ordinal_flag = 1u64 << (width * 8 - 1);
        loop {
            let Some(at) = self.offset_of(rva, width) else {
                accumulator.issues.push(format!(
                    "thunk table for {dll} at RVA 0x{rva:x} is outside section data"
                ));
                return Ok(());
            };
            let value = if self.pe_plus {
                read_u64(self.bytes, at)?
            } else {
                u64::from(read_u32(self.bytes, at)?)
            };
            if value == 0 {
                return Ok(());
            }
            let function = if value & ordinal_flag != 0 {
                Ok(Function::Ordinal((value & 0xffff) as u16))
            } else {
                let hint_name_rva = (value & 0x7fff_ffff) as u32;
                hint_name_rva
                    .checked_add(2)
                    .ok_or_else(|| format!("import name RVA 0x{hint_name_rva:x} overflows"))
                    .and_then(|name_rva| self.name_at(name_rva))
                    .map(Function::Name)
            };
            match function {
                Ok(function) => accumulator.push_row(ImportRow {
                    dll: dll.to_string(),
                    function,
                    delay,
                })?,
                Err(reason) => accumulator.issues.push(format!("{dll}: {reason}")),
            }
            rva = rva
                .checked_add(width)
                .ok_or_else(|| malformed("thunk table overflows the RVA space"))?;
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    pub(crate) const SECTION_RVA: u32 = 0x1000;
    const RAW_POINTER: usize = 0x200;
    const IMAGE_BASE_32: u32 = 0x0040_0000;
    const IMAGE_BASE_64: u64 = 0x0000_0001_4000_0000;

    #[derive(Clone)]
    pub(crate) enum Entry {
        Name(&'static str),
        Ordinal(u16),
    }

    pub(crate) struct Dll {
        pub(crate) name: &'static str,
        pub(crate) entries: Vec<Entry>,
    }

    pub(crate) fn build(pe_plus: bool, imports: &[Dll], delay: &[Dll]) -> Vec<u8> {
        let width: usize = if pe_plus { 8 } else { 4 };
        let mut data: Vec<u8> = vec![0; (imports.len() + 1) * 20];
        let delay_at = data.len();
        data.resize(delay_at + (delay.len() + 1) * 32, 0);
        let import_rva = SECTION_RVA;
        let delay_rva = SECTION_RVA + delay_at as u32;

        let import_descriptors = write_dlls(&mut data, imports, width);
        for (index, (name_rva, thunk_rva)) in import_descriptors.iter().enumerate() {
            let at = index * 20;
            put_u32(&mut data, at, *thunk_rva);
            put_u32(&mut data, at + 12, *name_rva);
            put_u32(&mut data, at + 16, *thunk_rva);
        }
        let delay_descriptors = write_dlls(&mut data, delay, width);
        for (index, (name_rva, thunk_rva)) in delay_descriptors.iter().enumerate() {
            let at = delay_at + index * 32;
            put_u32(&mut data, at, 1);
            put_u32(&mut data, at + 4, *name_rva);
            put_u32(&mut data, at + 12, *thunk_rva);
            put_u32(&mut data, at + 16, *thunk_rva);
        }

        let optional_size: usize = if pe_plus { 240 } else { 224 };
        let optional = 0x98;
        let raw_size = data.len().div_ceil(0x200) * 0x200;
        let mut file = vec![0u8; RAW_POINTER + raw_size];
        file[0..2].copy_from_slice(b"MZ");
        put_u32(&mut file, 0x3c, 0x80);
        file[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        file[coff..coff + 2]
            .copy_from_slice(&(if pe_plus { 0x8664u16 } else { 0x014c }).to_le_bytes());
        file[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        file[coff + 16..coff + 18].copy_from_slice(&(optional_size as u16).to_le_bytes());
        if pe_plus {
            file[optional..optional + 2].copy_from_slice(&0x020bu16.to_le_bytes());
            file[optional + 24..optional + 32].copy_from_slice(&IMAGE_BASE_64.to_le_bytes());
            put_u32(&mut file, optional + 108, 16);
            set_directory(
                &mut file,
                optional + 112,
                IMPORT_INDEX,
                import_rva,
                (imports.len() + 1) * 20,
            );
            set_directory(
                &mut file,
                optional + 112,
                DELAY_INDEX,
                delay_rva,
                (delay.len() + 1) * 32,
            );
        } else {
            file[optional..optional + 2].copy_from_slice(&0x010bu16.to_le_bytes());
            put_u32(&mut file, optional + 28, IMAGE_BASE_32);
            put_u32(&mut file, optional + 92, 16);
            set_directory(
                &mut file,
                optional + 96,
                IMPORT_INDEX,
                import_rva,
                (imports.len() + 1) * 20,
            );
            set_directory(
                &mut file,
                optional + 96,
                DELAY_INDEX,
                delay_rva,
                (delay.len() + 1) * 32,
            );
        }
        let section = optional + optional_size;
        file[section..section + 6].copy_from_slice(b".idata");
        put_u32(&mut file, section + 8, data.len() as u32);
        put_u32(&mut file, section + 12, SECTION_RVA);
        put_u32(&mut file, section + 16, raw_size as u32);
        put_u32(&mut file, section + 20, RAW_POINTER as u32);
        file[RAW_POINTER..RAW_POINTER + data.len()].copy_from_slice(&data);
        file
    }

    const IMPORT_INDEX: usize = 1;
    const DELAY_INDEX: usize = 13;

    fn set_directory(file: &mut [u8], directories: usize, index: usize, rva: u32, size: usize) {
        put_u32(file, directories + index * 8, rva);
        put_u32(file, directories + index * 8 + 4, size as u32);
    }

    fn write_dlls(data: &mut Vec<u8>, dlls: &[Dll], width: usize) -> Vec<(u32, u32)> {
        dlls.iter()
            .map(|dll| {
                let name_rva = append_rva(data, dll.name.as_bytes(), &[0]);
                let mut thunks = Vec::new();
                for entry in &dll.entries {
                    let value = match entry {
                        Entry::Name(name) => {
                            let mut record = vec![0u8, 0u8];
                            record.extend_from_slice(name.as_bytes());
                            record.push(0);
                            if record.len() % 2 == 1 {
                                record.push(0);
                            }
                            u64::from(append_rva(data, &record, &[]))
                        }
                        Entry::Ordinal(ordinal) => (1u64 << (width * 8 - 1)) | u64::from(*ordinal),
                    };
                    thunks.push(value);
                }
                thunks.push(0);
                let thunk_rva = SECTION_RVA + data.len() as u32;
                for value in thunks {
                    if width == 8 {
                        data.extend_from_slice(&value.to_le_bytes());
                    } else {
                        data.extend_from_slice(&(value as u32).to_le_bytes());
                    }
                }
                (name_rva, thunk_rva)
            })
            .collect()
    }

    fn append_rva(data: &mut Vec<u8>, head: &[u8], tail: &[u8]) -> u32 {
        let rva = SECTION_RVA + data.len() as u32;
        data.extend_from_slice(head);
        data.extend_from_slice(tail);
        rva
    }

    fn put_u32(file: &mut [u8], at: usize, value: u32) {
        file[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{build, Dll, Entry};
    use super::*;

    fn dll(name: &'static str, entries: Vec<Entry>) -> Dll {
        Dll { name, entries }
    }

    fn row(dll: &str, function: Function, delay: bool) -> ImportRow {
        ImportRow {
            dll: dll.to_string(),
            function,
            delay,
        }
    }

    #[test]
    fn reads_named_ordinal_and_delay_imports_from_pe32_plus() {
        let file = build(
            true,
            &[
                dll(
                    "kernel32.dll",
                    vec![Entry::Name("CreateFileW"), Entry::Ordinal(7)],
                ),
                dll("user32.dll", vec![Entry::Name("MessageBoxW")]),
            ],
            &[dll("ole32.dll", vec![Entry::Name("CoInitialize")])],
        );

        let imports = inspect_imports(&file, Limits::default()).expect("valid PE32+ fixture");

        assert!(imports.pe_plus);
        assert_eq!(imports.image_base, 0x0000_0001_4000_0000);
        assert_eq!(imports.descriptors, 3);
        assert!(imports.issues.is_empty());
        assert_eq!(
            imports.rows,
            vec![
                row("kernel32.dll", Function::Name("CreateFileW".into()), false),
                row("kernel32.dll", Function::Ordinal(7), false),
                row("user32.dll", Function::Name("MessageBoxW".into()), false),
                row("ole32.dll", Function::Name("CoInitialize".into()), true),
            ]
        );
    }

    #[test]
    fn reads_four_byte_thunks_from_pe32() {
        let file = build(
            false,
            &[dll(
                "advapi32.dll",
                vec![Entry::Name("RegOpenKeyExW"), Entry::Ordinal(0x1234)],
            )],
            &[],
        );

        let imports = inspect_imports(&file, Limits::default()).expect("valid PE32 fixture");

        assert!(!imports.pe_plus);
        assert_eq!(imports.image_base, 0x0040_0000);
        assert_eq!(
            imports.rows,
            vec![
                row(
                    "advapi32.dll",
                    Function::Name("RegOpenKeyExW".into()),
                    false
                ),
                row("advapi32.dll", Function::Ordinal(0x1234), false),
            ]
        );
    }

    #[test]
    fn rejects_input_without_mz_signature() {
        let error = inspect_imports(&[0u8; 0x100], Limits::default()).expect_err("no MZ header");

        assert!(matches!(error, FormatError::Malformed(_)));
    }

    #[test]
    fn rejects_input_truncated_before_section_table() {
        let mut file = build(true, &[dll("a.dll", vec![Entry::Ordinal(1)])], &[]);
        file.truncate(0x100);

        let error = inspect_imports(&file, Limits::default()).expect_err("truncated headers");

        assert!(matches!(error, FormatError::Malformed(_)));
    }

    #[test]
    fn fails_when_descriptor_count_exceeds_max_dlls() {
        let file = build(
            true,
            &[
                dll("a.dll", vec![Entry::Ordinal(1)]),
                dll("b.dll", vec![Entry::Ordinal(2)]),
                dll("c.dll", vec![Entry::Ordinal(3)]),
            ],
            &[],
        );
        let limits = Limits {
            max_dlls: 2,
            ..Limits::default()
        };

        let error =
            inspect_imports(&file, limits).expect_err("three descriptors over a limit of two");

        assert_eq!(
            error,
            FormatError::Budget {
                limit: "max_dlls",
                max: 2
            }
        );
    }

    #[test]
    fn fails_when_function_count_exceeds_max_functions() {
        let file = build(
            true,
            &[dll("a.dll", vec![Entry::Ordinal(1), Entry::Ordinal(2)])],
            &[],
        );
        let limits = Limits {
            max_functions: 1,
            ..Limits::default()
        };

        let error = inspect_imports(&file, limits).expect_err("two functions over a limit of one");

        assert_eq!(
            error,
            FormatError::Budget {
                limit: "max_functions",
                max: 1
            }
        );
    }

    #[test]
    fn fails_when_file_exceeds_max_file_bytes() {
        let file = build(true, &[], &[]);
        let limits = Limits {
            max_file_bytes: 16,
            ..Limits::default()
        };

        let error = inspect_imports(&file, limits).expect_err("file over byte budget");

        assert_eq!(
            error,
            FormatError::Budget {
                limit: "max_file_bytes",
                max: 16
            }
        );
    }

    #[test]
    fn records_unreadable_dll_name_as_issue_and_keeps_peers() {
        let mut file = build(
            true,
            &[
                dll("bad.dll", vec![Entry::Ordinal(1)]),
                dll("good.dll", vec![Entry::Ordinal(2)]),
            ],
            &[],
        );
        let first_descriptor_name = 0x200 + 12;
        file[first_descriptor_name..first_descriptor_name + 4]
            .copy_from_slice(&0xffff_0000u32.to_le_bytes());

        let imports = inspect_imports(&file, Limits::default()).expect("descriptor still parses");

        assert_eq!(
            imports.rows,
            vec![row("good.dll", Function::Ordinal(2), false)]
        );
        assert_eq!(imports.issues.len(), 1);
        assert!(imports.issues[0].contains("outside section data"));
    }

    #[test]
    fn file_without_import_directory_has_no_rows() {
        let file = build(false, &[], &[]);

        let imports = inspect_imports(&file, Limits::default()).expect("empty directories");

        assert_eq!(imports.descriptors, 0);
        assert!(imports.rows.is_empty());
    }
}

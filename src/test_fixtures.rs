use std::path::PathBuf;

const ELF32_HEADER_BYTES: usize = 52;
const SECTION_BYTES: usize = 40;
const PROGRAM_HEADER_BYTES: usize = 32;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const SYMBOL32_BYTES: usize = 16;
const NLIST64_BYTES: usize = 16;
const LC_SYMTAB: u32 = 0x2;
const LC_LOAD_DYLIB: u32 = 0xc;
const MACHO_HEADER_BYTES: usize = 32;

fn u16le(value: u16) -> [u8; 2] {
    value.to_le_bytes()
}

fn u32le(value: u32) -> [u8; 4] {
    value.to_le_bytes()
}

fn u64le(value: u64) -> [u8; 8] {
    value.to_le_bytes()
}

fn align(file: &mut Vec<u8>, to: usize) {
    while !file.len().is_multiple_of(to) {
        file.push(0);
    }
}

fn place(file: &mut Vec<u8>, blob: &[u8]) -> u32 {
    align(file, 4);
    let at = file.len();
    file.extend_from_slice(blob);
    u32::try_from(at).expect("fixture offset fits in 32 bits")
}

fn push_string(table: &mut Vec<u8>, value: &str) -> u32 {
    let at = table.len();
    table.extend_from_slice(value.as_bytes());
    table.push(0);
    u32::try_from(at).expect("fixture string offset fits in 32 bits")
}

fn symbol32(name: u32, info: u8, section: u16) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(SYMBOL32_BYTES);
    bytes.extend_from_slice(&u32le(name));
    bytes.extend_from_slice(&u32le(0));
    bytes.extend_from_slice(&u32le(0));
    bytes.push(info);
    bytes.push(0);
    bytes.extend_from_slice(&u16le(section));
    bytes
}

fn dynamic32(tag: u32, value: u32) -> Vec<u8> {
    [u32le(tag), u32le(value)].concat()
}

fn section32(kind: u32, offset: u32, size: u32, link: u32, info: u32, entsize: u32) -> Vec<u8> {
    [
        u32le(0),
        u32le(kind),
        u32le(0),
        u32le(0),
        u32le(offset),
        u32le(size),
        u32le(link),
        u32le(info),
        u32le(4),
        u32le(entsize),
    ]
    .concat()
}

pub(crate) fn elf32_shared() -> Vec<u8> {
    let mut dynstr = vec![0u8];
    let needed = push_string(&mut dynstr, "libfoo.so.1");
    let bar = push_string(&mut dynstr, "bar");
    let baz = push_string(&mut dynstr, "baz");
    let local = push_string(&mut dynstr, "local_helper");

    let mut dynsym = vec![0u8; SYMBOL32_BYTES];
    dynsym.extend(symbol32(bar, 0x12, 0));
    dynsym.extend(symbol32(baz, 0x21, 0));
    dynsym.extend(symbol32(local, 0x12, 1));

    let dynamic = [dynamic32(1, needed), dynamic32(0, 0)].concat();

    let mut file = vec![0u8; ELF32_HEADER_BYTES + 2 * PROGRAM_HEADER_BYTES];
    let dynstr_at = place(&mut file, &dynstr);
    let dynsym_at = place(&mut file, &dynsym);
    let dynamic_at = place(&mut file, &dynamic);
    let sections = [
        vec![0u8; SECTION_BYTES],
        section32(
            11,
            dynsym_at,
            dynsym.len() as u32,
            2,
            1,
            SYMBOL32_BYTES as u32,
        ),
        section32(3, dynstr_at, dynstr.len() as u32, 0, 0, 0),
        section32(6, dynamic_at, dynamic.len() as u32, 2, 0, 8),
    ]
    .concat();
    let sections_at = place(&mut file, &sections);

    let load = program32(PT_LOAD, 0, 0, file.len() as u32, PF_R | PF_W);
    let dynamic_header = program32(
        PT_DYNAMIC,
        dynamic_at,
        dynamic_at,
        dynamic.len() as u32,
        PF_R | PF_W,
    );
    file[ELF32_HEADER_BYTES..ELF32_HEADER_BYTES + PROGRAM_HEADER_BYTES].copy_from_slice(&load);
    file[ELF32_HEADER_BYTES + PROGRAM_HEADER_BYTES..ELF32_HEADER_BYTES + 2 * PROGRAM_HEADER_BYTES]
        .copy_from_slice(&dynamic_header);

    file[0..4].copy_from_slice(b"\x7fELF");
    file[4] = 1;
    file[5] = 1;
    file[6] = 1;
    file[16..18].copy_from_slice(&u16le(3));
    file[18..20].copy_from_slice(&u16le(3));
    file[20..24].copy_from_slice(&u32le(1));
    file[28..32].copy_from_slice(&u32le(ELF32_HEADER_BYTES as u32));
    file[32..36].copy_from_slice(&u32le(sections_at));
    file[40..42].copy_from_slice(&u16le(ELF32_HEADER_BYTES as u16));
    file[42..44].copy_from_slice(&u16le(PROGRAM_HEADER_BYTES as u16));
    file[44..46].copy_from_slice(&u16le(2));
    file[46..48].copy_from_slice(&u16le(SECTION_BYTES as u16));
    file[48..50].copy_from_slice(&u16le(4));
    file
}

fn program32(kind: u32, offset: u32, vaddr: u32, size: u32, flags: u32) -> Vec<u8> {
    [
        u32le(kind),
        u32le(offset),
        u32le(vaddr),
        u32le(vaddr),
        u32le(size),
        u32le(size),
        u32le(flags),
        u32le(4),
    ]
    .concat()
}

pub(crate) const MACHO_DYLIBS: [&str; 2] = ["/usr/lib/libSystem.B.dylib", "/usr/lib/libz.dylib"];

fn dylib_command(path: &str) -> Vec<u8> {
    let length = (24 + path.len() + 1).next_multiple_of(8);
    let mut command = Vec::with_capacity(length);
    command.extend_from_slice(&u32le(LC_LOAD_DYLIB));
    command.extend_from_slice(&u32le(length as u32));
    command.extend_from_slice(&u32le(24));
    command.extend_from_slice(&[0u8; 12]);
    command.extend_from_slice(path.as_bytes());
    command.resize(length, 0);
    command
}

fn nlist64(name: u32, kind: u8, section: u8, description: u16, value: u64) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(NLIST64_BYTES);
    bytes.extend_from_slice(&u32le(name));
    bytes.push(kind);
    bytes.push(section);
    bytes.extend_from_slice(&u16le(description));
    bytes.extend_from_slice(&u64le(value));
    bytes
}

pub(crate) fn macho64_executable(two_level: bool) -> Vec<u8> {
    let dylib_commands: Vec<Vec<u8>> = MACHO_DYLIBS
        .iter()
        .map(|path| dylib_command(path))
        .collect();
    let dylib_bytes: usize = dylib_commands.iter().map(Vec::len).sum();
    let commands_size = dylib_bytes + 24;
    let symbols_at = MACHO_HEADER_BYTES + commands_size;

    let mut strings = vec![0u8];
    let printf = push_string(&mut strings, "_printf");
    let inflate = push_string(&mut strings, "_inflate");
    let stub = push_string(&mut strings, "_dyld_stub");
    let local = push_string(&mut strings, "_local");
    let common = push_string(&mut strings, "_common");
    let symbols = [
        nlist64(printf, 0x01, 0, 1 << 8, 0),
        nlist64(inflate, 0x01, 0, 2 << 8, 0),
        nlist64(stub, 0x01, 0, 0xfe << 8, 0),
        nlist64(local, 0x0f, 1, 0, 0x1000),
        nlist64(common, 0x01, 0, 0, 16),
    ]
    .concat();
    let strings_at = symbols_at + symbols.len();

    let mut symtab = Vec::with_capacity(24);
    symtab.extend_from_slice(&u32le(LC_SYMTAB));
    symtab.extend_from_slice(&u32le(24));
    symtab.extend_from_slice(&u32le(symbols_at as u32));
    symtab.extend_from_slice(&u32le(5));
    symtab.extend_from_slice(&u32le(strings_at as u32));
    symtab.extend_from_slice(&u32le(strings.len() as u32));

    let mut file = Vec::new();
    file.extend_from_slice(&u32le(0xfeed_facf));
    file.extend_from_slice(&u32le(0x0100_0007));
    file.extend_from_slice(&u32le(3));
    file.extend_from_slice(&u32le(2));
    file.extend_from_slice(&u32le(3));
    file.extend_from_slice(&u32le(commands_size as u32));
    file.extend_from_slice(&u32le(if two_level { 0x80 } else { 0 }));
    file.extend_from_slice(&u32le(0));
    for command in &dylib_commands {
        file.extend_from_slice(command);
    }
    file.extend_from_slice(&symtab);
    file.extend_from_slice(&symbols);
    file.extend_from_slice(&strings);
    file
}

pub(crate) fn write_fixture(name: &str, bytes: &[u8]) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name);
    std::fs::write(&path, bytes).expect("write synthetic fixture");
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "writes synthetic fixtures for cross-checking with REA"]
    fn write_synthetic_fixtures() {
        write_fixture("synthetic-elf32-shared.so", &elf32_shared());
        write_fixture("synthetic-macho64-two-level.bin", &macho64_executable(true));
        write_fixture("synthetic-macho64-flat.bin", &macho64_executable(false));
    }
}

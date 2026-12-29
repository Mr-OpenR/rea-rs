use crate::error::{malformed, FormatError};

pub(crate) fn read_array<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N], FormatError> {
    let end = at
        .checked_add(N)
        .ok_or_else(|| malformed("read offset overflows"))?;
    let slice = bytes.get(at..end).ok_or_else(|| {
        malformed(format!(
            "read of {N} bytes at offset 0x{at:x} is outside the file"
        ))
    })?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}

pub(crate) fn read_u8(bytes: &[u8], at: usize) -> Result<u8, FormatError> {
    Ok(read_array::<1>(bytes, at)?[0])
}

pub(crate) fn read_u16(bytes: &[u8], at: usize) -> Result<u16, FormatError> {
    Ok(u16::from_le_bytes(read_array(bytes, at)?))
}

pub(crate) fn read_u32(bytes: &[u8], at: usize) -> Result<u32, FormatError> {
    Ok(u32::from_le_bytes(read_array(bytes, at)?))
}

pub(crate) fn read_u64(bytes: &[u8], at: usize) -> Result<u64, FormatError> {
    Ok(u64::from_le_bytes(read_array(bytes, at)?))
}

pub(crate) fn read_u32_be(bytes: &[u8], at: usize) -> Result<u32, FormatError> {
    Ok(u32::from_be_bytes(read_array(bytes, at)?))
}

pub(crate) fn read_c_string(bytes: &[u8], at: usize, max_bytes: usize) -> Result<String, String> {
    let window = bytes
        .get(at..)
        .ok_or_else(|| format!("string at offset 0x{at:x} is outside the file"))?;
    let length = window
        .iter()
        .take(max_bytes)
        .position(|&byte| byte == 0)
        .ok_or_else(|| {
            format!("string at offset 0x{at:x} has no terminator within {max_bytes} bytes")
        })?;
    String::from_utf8(window[..length].to_vec())
        .map_err(|_| format!("string at offset 0x{at:x} is not valid UTF-8"))
}

pub(crate) fn region<'a>(
    bytes: &'a [u8],
    offset: u64,
    size: u64,
    what: &str,
) -> Result<&'a [u8], FormatError> {
    let outside = || {
        malformed(format!(
            "{what} at offset 0x{offset:x} size 0x{size:x} is outside the file"
        ))
    };
    let start = usize::try_from(offset).map_err(|_| outside())?;
    let length = usize::try_from(size).map_err(|_| outside())?;
    let end = start.checked_add(length).ok_or_else(outside)?;
    bytes.get(start..end).ok_or_else(outside)
}

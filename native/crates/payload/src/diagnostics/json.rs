// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

use core::fmt::Write;

/// Writes raw bytes as a complete JSON string.
pub fn json_bytes(out: &mut impl Write, bytes: &[u8]) -> core::fmt::Result {
    out.write_char('"')?;
    for &byte in bytes {
        match byte {
            b'\"' => out.write_str("\\\"")?,
            b'\\' => out.write_str("\\\\")?,
            b'\n' => out.write_str("\\n")?,
            b'\r' => out.write_str("\\r")?,
            b'\t' => out.write_str("\\t")?,
            0x20..=0x7e => out.write_char(byte as char)?,
            _ => write!(out, "\\u{byte:04x}")?,
        }
    }
    out.write_char('"')
}

/// Writes UTF-16 as a complete JSON string, replacing unpaired surrogates.
pub fn json_wide(out: &mut impl Write, units: &[u16]) -> core::fmt::Result {
    out.write_char('"')?;
    let mut index = 0;
    while index < units.len() {
        let unit = units[index];
        let scalar = if (0xd800..0xdc00).contains(&unit) {
            if index + 1 < units.len() && (0xdc00..0xe000).contains(&units[index + 1]) {
                let high = u32::from(unit) - 0xd800;
                let low = u32::from(units[index + 1]) - 0xdc00;
                index += 1;
                0x10000 + (high << 10) + low
            } else {
                0xfffd
            }
        } else if (0xdc00..0xe000).contains(&unit) {
            0xfffd
        } else {
            u32::from(unit)
        };
        index += 1;
        match scalar {
            0x22 => out.write_str("\\\"")?,
            0x5c => out.write_str("\\\\")?,
            0x0a => out.write_str("\\n")?,
            0x0d => out.write_str("\\r")?,
            0x09 => out.write_str("\\t")?,
            0x20..=0x7e => out.write_char(char::from(scalar as u8))?,
            0x00..=0x1f | 0x7f..=0xffff => write!(out, "\\u{scalar:04x}")?,
            _ => {
                let mut buffer = [0u8; 4];
                out.write_str(
                    char::from_u32(scalar)
                        .unwrap_or('\u{fffd}')
                        .encode_utf8(&mut buffer),
                )?
            }
        }
    }
    out.write_char('"')
}

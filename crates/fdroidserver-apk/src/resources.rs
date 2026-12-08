//! Minimal `resources.arsc` parser for resolving `@0x...` references.
use crate::manifest::parse_string_pool;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ResourceError {
    #[error("invalid resources.arsc: {0}")]
    Invalid(String),
}

#[derive(Clone, Copy)]
struct Value {
    data_type: u8,
    data: u32,
    rank: u8,
}

pub struct ResourceTable {
    strings: Vec<String>,
    values: std::collections::BTreeMap<(u8, u8, u16), Value>,
}

impl ResourceTable {
    pub fn parse(bytes: &[u8]) -> Result<Self, ResourceError> {
        if u16_at(bytes, 0)? != 0x0002 {
            return Err(ResourceError::Invalid("not a resource table".to_owned()));
        }
        let header = u16_at(bytes, 2)? as usize;
        let size = u32_at(bytes, 4)? as usize;
        if size > bytes.len() {
            return Err(ResourceError::Invalid("truncated table".to_owned()));
        }
        let mut strings = Vec::new();
        let mut values = std::collections::BTreeMap::new();
        let mut position = header;
        while position + 8 <= size {
            let kind = u16_at(bytes, position)?;
            let chunk_header = u16_at(bytes, position + 2)? as usize;
            let chunk_size = u32_at(bytes, position + 4)? as usize;
            if chunk_size < chunk_header || position + chunk_size > size {
                return Err(ResourceError::Invalid("truncated chunk".to_owned()));
            }
            match kind {
                0x0001 if strings.is_empty() => {
                    strings = parse_string_pool(&bytes[position..position + chunk_size])
                        .map_err(|error| ResourceError::Invalid(error.to_string()))?;
                }
                0x0200 => parse_package(
                    &bytes[position..position + chunk_size],
                    &mut strings,
                    &mut values,
                )?,
                _ => {}
            }
            position += chunk_size;
        }
        Ok(Self { strings, values })
    }

    pub fn resolve(&self, id: u32) -> Option<String> {
        self.resolve_inner(id, 0)
    }

    fn resolve_inner(&self, id: u32, depth: usize) -> Option<String> {
        if depth > 8 {
            return None;
        }
        let key = (
            (id >> 24) as u8,
            ((id >> 16) & 0xff) as u8,
            (id & 0xffff) as u16,
        );
        let value = self.values.get(&key)?;
        match value.data_type {
            0x03 => self.strings.get(value.data as usize).cloned(),
            0x01 => self.resolve_inner(value.data, depth + 1),
            _ => None,
        }
    }

    pub fn string(&self, index: u32) -> Option<&str> {
        self.strings.get(index as usize).map(String::as_str)
    }
}

fn parse_package(
    package: &[u8],
    _strings: &mut Vec<String>,
    values: &mut std::collections::BTreeMap<(u8, u8, u16), Value>,
) -> Result<(), ResourceError> {
    let header = u16_at(package, 2)? as usize;
    let package_id = u32_at(package, 8)? as u8;
    let mut position = header;
    while position + 8 <= package.len() {
        let kind = u16_at(package, position)?;
        let chunk_header = u16_at(package, position + 2)? as usize;
        let chunk_size = u32_at(package, position + 4)? as usize;
        if chunk_size < chunk_header || position + chunk_size > package.len() {
            return Err(ResourceError::Invalid("truncated package chunk".to_owned()));
        }
        if kind == 0x0201 {
            parse_type(
                &package[position..position + chunk_size],
                package_id,
                values,
            )?;
        }
        position += chunk_size;
    }
    Ok(())
}

fn parse_type(
    chunk: &[u8],
    package_id: u8,
    values: &mut std::collections::BTreeMap<(u8, u8, u16), Value>,
) -> Result<(), ResourceError> {
    if chunk.len() < 24 {
        return Err(ResourceError::Invalid("truncated type".to_owned()));
    }
    let type_id = chunk[8];
    let entry_count = u32_at(chunk, 12)? as usize;
    let entries_start = u32_at(chunk, 16)? as usize;
    let config_size = u32_at(chunk, 20)? as usize;
    if config_size < 4 {
        return Err(ResourceError::Invalid("invalid config".to_owned()));
    }
    let offsets = 20 + config_size;
    let rank = if chunk[24..20 + config_size].iter().all(|byte| *byte == 0) {
        0
    } else {
        1
    };
    for index in 0..entry_count {
        let offset_position = offsets + index * 4;
        let offset = u32_at(chunk, offset_position)?;
        if offset == u32::MAX {
            continue;
        }
        let entry = entries_start + offset as usize;
        if entry + 8 > chunk.len() {
            return Err(ResourceError::Invalid("truncated entry".to_owned()));
        }
        let size = u16_at(chunk, entry)? as usize;
        let flags = u16_at(chunk, entry + 2)?;
        if flags & 1 != 0 {
            continue;
        }
        let value_position = entry + size;
        if value_position + 8 > chunk.len() {
            return Err(ResourceError::Invalid("truncated value".to_owned()));
        }
        let data_type = chunk[value_position + 3];
        let data = u32_at(chunk, value_position + 4)?;
        let key = (package_id, type_id, index as u16);
        let replace = values.get(&key).is_none_or(|existing| rank < existing.rank);
        if replace {
            values.insert(
                key,
                Value {
                    data_type,
                    data,
                    rank,
                },
            );
        }
    }
    Ok(())
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, ResourceError> {
    bytes
        .get(offset..offset + 2)
        .map(|value| u16::from_le_bytes([value[0], value[1]]))
        .ok_or_else(|| ResourceError::Invalid("truncated".to_owned()))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, ResourceError> {
    bytes
        .get(offset..offset + 4)
        .map(|value| u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
        .ok_or_else(|| ResourceError::Invalid("truncated".to_owned()))
}

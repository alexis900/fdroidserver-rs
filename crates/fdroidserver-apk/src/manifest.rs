//! Minimal binary AndroidManifest.xml parser.
//!
//! It extracts the fields needed by the verifier without executing `aapt2`:
//! package, version, SDK levels, permissions and features.

use std::collections::BTreeSet;
use std::fmt;
use std::io::Read;

use thiserror::Error;

const RES_XML_TYPE: u16 = 0x0003;
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const TYPE_STRING: u8 = 0x03;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("invalid AndroidManifest.xml: {0}")]
    Invalid(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestPermission {
    pub name: String,
    pub max_sdk_version: Option<i32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManifestInfo {
    pub package_name: String,
    pub version_code: i64,
    pub version_name: String,
    pub min_sdk: i32,
    pub target_sdk: i32,
    pub max_sdk: Option<i32>,
    pub permissions: Vec<ManifestPermission>,
    pub permissions_sdk_23: Vec<ManifestPermission>,
    pub features: Vec<String>,
    pub native_code: Vec<String>,
    pub label: Option<String>,
    pub icon: Option<String>,
    pub label_reference: Option<u32>,
    pub icon_reference: Option<u32>,
}

pub fn parse_apk(path: &std::path::Path) -> Result<ManifestInfo, ManifestError> {
    let mut archive = zip::ZipArchive::new(std::fs::File::open(path)?)?;
    let mut manifest = Vec::new();
    archive
        .by_name("AndroidManifest.xml")
        .map_err(|_| ManifestError::Invalid("AndroidManifest.xml is missing".to_owned()))?
        .read_to_end(&mut manifest)?;
    let mut info = parse_manifest(&manifest)?;
    if let Ok(mut resources) = archive.by_name("resources.arsc") {
        let mut table = Vec::new();
        resources.read_to_end(&mut table)?;
        if let Ok(resources) = crate::resources::ResourceTable::parse(&table) {
            if let Some(reference) = info.label_reference {
                info.label = resources.resolve(reference);
            }
            if let Some(reference) = info.icon_reference {
                info.icon = resources.resolve(reference);
            }
        }
    }
    let mut abis = BTreeSet::new();
    for index in 0..archive.len() {
        let item = archive.by_index_raw(index)?;
        let name = item.name()?;
        if let Some(rest) = name.strip_prefix("lib/")
            && let Some((abi, _)) = rest.split_once('/')
        {
            abis.insert(abi.to_owned());
        }
    }
    info.native_code = abis.into_iter().collect();
    Ok(info)
}

pub fn parse_manifest(bytes: &[u8]) -> Result<ManifestInfo, ManifestError> {
    if chunk_type(bytes, 0)? != RES_XML_TYPE {
        return Err(ManifestError::Invalid(
            "not a binary XML document".to_owned(),
        ));
    }
    let mut strings = Vec::new();
    let mut info = ManifestInfo {
        min_sdk: 1,
        ..ManifestInfo::default()
    };
    let mut position = chunk_header_size(bytes, 0)?;
    while position + 8 <= bytes.len() {
        let kind = chunk_type(bytes, position)?;
        let header = chunk_header_size(bytes, position)?;
        let size = chunk_size(bytes, position)?;
        if size < header || position + size > bytes.len() {
            return Err(ManifestError::Invalid("truncated XML chunk".to_owned()));
        }
        match kind {
            RES_STRING_POOL_TYPE => strings = parse_string_pool(&bytes[position..position + size])?,
            RES_XML_START_ELEMENT_TYPE => {
                parse_start_element(bytes, position, header, size, &strings, &mut info)?;
            }
            _ => {}
        }
        position += size;
    }
    if info.package_name.is_empty() {
        return Err(ManifestError::Invalid("manifest has no package".to_owned()));
    }
    if info.version_name.is_empty() {
        info.version_name = info.version_code.to_string();
    }
    if info.target_sdk == 0 {
        info.target_sdk = info.min_sdk;
    }
    Ok(info)
}

fn parse_start_element(
    bytes: &[u8],
    position: usize,
    header: usize,
    size: usize,
    strings: &[String],
    info: &mut ManifestInfo,
) -> Result<(), ManifestError> {
    let ext = position + header;
    if ext + 20 > position + size {
        return Err(ManifestError::Invalid("truncated element".to_owned()));
    }
    let name_index = u32_at(bytes, ext + 4)? as usize;
    let name = string(strings, name_index)?.to_owned();
    let attribute_start = u16_at(bytes, ext + 8)? as usize;
    let attribute_size = u16_at(bytes, ext + 10)? as usize;
    let attribute_count = u16_at(bytes, ext + 12)? as usize;
    if attribute_size < 20 {
        return Err(ManifestError::Invalid("invalid attribute size".to_owned()));
    }
    let mut attributes = Vec::new();
    for index in 0..attribute_count {
        let offset = ext + attribute_start + index * attribute_size;
        if offset + 20 > position + size {
            return Err(ManifestError::Invalid("truncated attribute".to_owned()));
        }
        let attr_name = string(strings, u32_at(bytes, offset + 4)? as usize)?.to_owned();
        let raw = u32_at(bytes, offset + 8)?;
        let data_type = *bytes
            .get(offset + 15)
            .ok_or_else(|| ManifestError::Invalid("truncated typed value".to_owned()))?;
        let data = u32_at(bytes, offset + 16)?;
        let value = match data_type {
            TYPE_STRING => {
                let index = if raw != u32::MAX { raw } else { data };
                AttributeValue::Text(string(strings, index as usize)?.to_owned())
            }
            TYPE_INT_DEC | TYPE_INT_HEX => AttributeValue::Int(i64::from(data as i32)),
            TYPE_INT_BOOLEAN => AttributeValue::Bool(data != 0),
            0x01 => AttributeValue::Reference(data),
            _ => AttributeValue::Unknown,
        };
        attributes.push((attr_name, value));
    }
    match name.as_str() {
        "application" => {
            for (name, value) in &attributes {
                match name.as_str() {
                    "label" => match value {
                        AttributeValue::Reference(id) => info.label_reference = Some(*id),
                        AttributeValue::Text(text) if !text.is_empty() => {
                            info.label = Some(text.clone())
                        }
                        _ => {}
                    },
                    "icon" => match value {
                        AttributeValue::Reference(id) => info.icon_reference = Some(*id),
                        AttributeValue::Text(text) if !text.is_empty() => {
                            info.icon = Some(text.clone())
                        }
                        _ => {}
                    },
                    _ => {}
                }
            }
        }
        "manifest" => {
            for (name, value) in &attributes {
                match name.as_str() {
                    "package" => info.package_name = value.text(),
                    "versionCode" => info.version_code = value.int().unwrap_or_default(),
                    "versionName" => info.version_name = value.text(),
                    _ => {}
                }
            }
        }
        "uses-sdk" => {
            for (name, value) in &attributes {
                match name.as_str() {
                    "minSdkVersion" => info.min_sdk = value.int().unwrap_or(1) as i32,
                    "targetSdkVersion" => info.target_sdk = value.int().unwrap_or_default() as i32,
                    "maxSdkVersion" => info.max_sdk = value.int().map(|value| value as i32),
                    _ => {}
                }
            }
        }
        "uses-permission" | "uses-permission-sdk-23" => {
            let mut permission = ManifestPermission {
                name: String::new(),
                max_sdk_version: None,
            };
            for (name, value) in &attributes {
                match name.as_str() {
                    "name" => permission.name = value.text(),
                    "maxSdkVersion" => {
                        permission.max_sdk_version = value.int().map(|value| value as i32)
                    }
                    _ => {}
                }
            }
            if !permission.name.is_empty() {
                if name == "uses-permission" {
                    info.permissions.push(permission);
                } else {
                    info.permissions_sdk_23.push(permission);
                }
            }
        }
        "uses-feature" => {
            for (name, value) in &attributes {
                if name == "name" && !value.text().is_empty() {
                    info.features.push(value.text());
                }
            }
        }
        _ => {}
    }
    Ok(())
}

enum AttributeValue {
    Text(String),
    Int(i64),
    Bool(bool),
    Reference(u32),
    Unknown,
}

impl AttributeValue {
    fn text(&self) -> String {
        match self {
            Self::Text(value) => value.clone(),
            Self::Int(value) => value.to_string(),
            Self::Bool(value) => value.to_string(),
            Self::Reference(_) | Self::Unknown => String::new(),
        }
    }

    fn int(&self) -> Option<i64> {
        match self {
            Self::Int(value) => Some(*value),
            Self::Text(value) => value.parse().ok(),
            _ => None,
        }
    }
}

pub(crate) fn parse_string_pool(chunk: &[u8]) -> Result<Vec<String>, ManifestError> {
    if chunk.len() < 28 {
        return Err(ManifestError::Invalid("truncated string pool".to_owned()));
    }
    let count = u32_at(chunk, 8)? as usize;
    let flags = u32_at(chunk, 16)?;
    let strings_start = u32_at(chunk, 20)? as usize;
    let offsets_start = 28;
    if offsets_start + count * 4 > chunk.len() || strings_start > chunk.len() {
        return Err(ManifestError::Invalid("invalid string pool".to_owned()));
    }
    let utf8 = flags & 0x100 != 0;
    let mut strings = Vec::with_capacity(count);
    for index in 0..count {
        let offset = u32_at(chunk, offsets_start + index * 4)? as usize;
        let position = strings_start + offset;
        if position >= chunk.len() {
            return Err(ManifestError::Invalid(
                "string offset out of range".to_owned(),
            ));
        }
        strings.push(if utf8 {
            parse_utf8_string(chunk, position)?
        } else {
            parse_utf16_string(chunk, position)?
        });
    }
    Ok(strings)
}

fn parse_utf8_string(chunk: &[u8], position: usize) -> Result<String, ManifestError> {
    let (_, mut cursor) = utf8_len(chunk, position)?;
    let (length, next) = utf8_len(chunk, cursor)?;
    cursor = next;
    let end = cursor
        .checked_add(length)
        .filter(|end| *end <= chunk.len())
        .ok_or_else(|| ManifestError::Invalid("truncated UTF-8 string".to_owned()))?;
    Ok(String::from_utf8_lossy(&chunk[cursor..end]).into_owned())
}

fn utf8_len(chunk: &[u8], position: usize) -> Result<(usize, usize), ManifestError> {
    let first = *chunk
        .get(position)
        .ok_or_else(|| ManifestError::Invalid("truncated UTF-8 length".to_owned()))?;
    if first & 0x80 != 0 {
        let second = *chunk
            .get(position + 1)
            .ok_or_else(|| ManifestError::Invalid("truncated UTF-8 length".to_owned()))?;
        Ok((
            ((first as usize & 0x7f) << 8) | second as usize,
            position + 2,
        ))
    } else {
        Ok((first as usize, position + 1))
    }
}

fn parse_utf16_string(chunk: &[u8], position: usize) -> Result<String, ManifestError> {
    let (length, cursor) = utf16_len(chunk, position)?;
    let end = cursor
        .checked_add(length * 2)
        .filter(|end| *end <= chunk.len())
        .ok_or_else(|| ManifestError::Invalid("truncated UTF-16 string".to_owned()))?;
    let units: Vec<u16> = chunk[cursor..end]
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    Ok(String::from_utf16_lossy(&units))
}

fn utf16_len(chunk: &[u8], position: usize) -> Result<(usize, usize), ManifestError> {
    let first = u16_at(chunk, position)?;
    if first & 0x8000 != 0 {
        let second = u16_at(chunk, position + 2)?;
        Ok((
            ((first as usize & 0x7fff) << 16) | second as usize,
            position + 4,
        ))
    } else {
        Ok((first as usize, position + 2))
    }
}

fn string(strings: &[String], index: usize) -> Result<&str, ManifestError> {
    strings
        .get(index)
        .map(String::as_str)
        .ok_or_else(|| ManifestError::Invalid("string index out of range".to_owned()))
}

fn chunk_type(bytes: &[u8], offset: usize) -> Result<u16, ManifestError> {
    u16_at(bytes, offset)
}

fn chunk_header_size(bytes: &[u8], offset: usize) -> Result<usize, ManifestError> {
    Ok(u16_at(bytes, offset + 2)? as usize)
}

fn chunk_size(bytes: &[u8], offset: usize) -> Result<usize, ManifestError> {
    Ok(u32_at(bytes, offset + 4)? as usize)
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, ManifestError> {
    bytes
        .get(offset..offset + 2)
        .map(|value| u16::from_le_bytes([value[0], value[1]]))
        .ok_or_else(|| ManifestError::Invalid("truncated binary XML".to_owned()))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, ManifestError> {
    bytes
        .get(offset..offset + 4)
        .map(|value| u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
        .ok_or_else(|| ManifestError::Invalid("truncated binary XML".to_owned()))
}

impl fmt::Display for ManifestInfo {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", self.package_name, self.version_code)
    }
}

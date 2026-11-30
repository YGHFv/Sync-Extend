//! Explicit source-platform path descriptions used only by authenticated migration.
//! These lexical values never authorize filesystem access on the audit host.
use crate::{ModelError, Result, deployment::DeploymentPlatform};
use std::path::Path;

pub struct ArchivedAbsolutePath<'a> {
    original: &'a str,
    root: String,
    parts: Vec<&'a str>,
    windows: bool,
}

impl<'a> ArchivedAbsolutePath<'a> {
    pub fn parse(platform: DeploymentPlatform, path: &'a Path) -> Result<Self> {
        let value = path.to_str().ok_or(ModelError::InvalidConfig("archived root must be UTF8"))?;
        if value.is_empty() || value.len() > 32_768 || value.contains('\0') {
            return Err(ModelError::InvalidConfig("bounded archived absolute root"));
        }
        let windows = platform == DeploymentPlatform::Windows;
        let (root, tail, separator) = if windows {
            let tail = value.strip_prefix(r"\\?\").unwrap_or(value);
            if tail.len() >= 3 && tail.as_bytes()[0].is_ascii_alphabetic()
                && tail.as_bytes()[1] == b':' && matches!(tail.as_bytes()[2], b'\\' | b'/') {
                if tail[3..].contains(':') { return Err(ModelError::InvalidConfig("archived Windows alternate stream refused")); }
                (tail[..2].to_ascii_uppercase(), &tail[3..], '\\')
            } else if let Some(guid) = tail.strip_prefix("Volume{") {
                let end = guid.find('}').ok_or(ModelError::InvalidConfig("archived volume GUID"))?;
                let id = &guid[..end];
                if !value.starts_with(r"\\?\") || id.len() != 36
                    || !id.bytes().enumerate().all(|(i,b)| if [8,13,18,23].contains(&i) { b==b'-' } else { b.is_ascii_hexdigit() })
                    || guid.as_bytes().get(end+1) != Some(&b'\\') {
                    return Err(ModelError::InvalidConfig("archived volume GUID"));
                }
                (format!("Volume{{{}}}", id.to_ascii_uppercase()), &guid[end+2..], '\\')
            } else {
                return Err(ModelError::InvalidConfig("archived fixed Windows volume root"));
            }
        } else {
            let tail = value.strip_prefix('/').ok_or(ModelError::InvalidConfig("archived Unix absolute root"))?;
            ("/".to_owned(), tail, '/')
        };
        let parts = if tail.is_empty() { Vec::new() } else {
            tail.split(|c| c == separator || windows && c == '/').map(|part| {
                if part.is_empty() || matches!(part, "." | "..") || windows && part.contains(':') {
                    return Err(ModelError::InvalidConfig("normalized archived root components"));
                }
                Ok(part)
            }).collect::<Result<Vec<_>>>()?
        };
        Ok(Self { original: value, root, parts, windows })
    }

    pub fn original(&self) -> &str { self.original }

    /// Equality of immutable original descriptions, never native file identity.
    pub fn same_description(&self, other: &Self) -> bool {
        self.windows == other.windows && self.root == other.root && self.parts == other.parts
    }

    /// Conservative overlap refusal. Case folding never grants access.
    pub fn overlaps(&self, other: &Self) -> bool {
        if self.windows != other.windows || self.root != other.root { return false; }
        self.parts.iter().zip(&other.parts).all(|(a,b)| {
            if self.windows { a.trim_end_matches([' ', '.']).to_uppercase() == b.trim_end_matches([' ', '.']).to_uppercase() }
            else { a == b }
        })
    }
}

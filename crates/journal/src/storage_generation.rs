//! Bounded stored generation description. This value never owns native resources.
use crate::{JournalError, Result};
use serde::{Deserialize, Serialize};
use sync_extend_core_model::ContentId;

pub const STORAGE_DEPLOYMENT_GENERATION_KEY: &str = "storage_deployment_generation_v3";

/// A rejection-only SQL codec. This function issues no generation or native
/// capability; request insertion still requires its separate one-shot gate.
pub(crate) fn register_validator(connection: &rusqlite::Connection) -> Result<()> {
    connection.create_scalar_function(
        "sync_storage_generation_valid",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC
            | rusqlite::functions::FunctionFlags::SQLITE_INNOCUOUS,
        |context| {
            Ok(match context.get_raw(0) {
                rusqlite::types::ValueRef::Text(value) if value.len() <= 4096 => {
                    std::str::from_utf8(value).ok().is_some_and(|value| {
                        StorageDeploymentGeneration::decode_original(value).is_ok()
                    })
                }
                _ => false,
            })
        },
    )?;
    Ok(())
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageDeploymentGeneration {
    pub version: u32,
    pub graph: ContentId,
    pub bundle: ContentId,
    pub number: u64,
    pub nonce: [u8; 32],
    pub ready_to_close: bool,
}
impl StorageDeploymentGeneration {
    pub fn decode_original(value: &str) -> Result<Self> {
        if value.is_empty() || value.len() > 4096 {
            return Err(JournalError::Invariant(
                "bounded stored storage generation required",
            ));
        }
        let generation: Self = serde_json::from_str(value)?;
        generation.validate()?;
        Ok(generation)
    }
    pub fn validate(&self) -> Result<()> {
        if self.version != 1 || self.number > 1_000_000 || self.nonce == [0; 32] {
            return Err(JournalError::Invariant(
                "stored storage generation fields differ",
            ));
        }
        Ok(())
    }
}

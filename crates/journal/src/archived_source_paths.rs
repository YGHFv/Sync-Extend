//! Lexical descriptions from the existing Windows-only remote receipt producers.
//! No source description authorizes filesystem access or a projection proof.
use crate::{JournalError, Result};
use rusqlite::Connection;
use std::path::Path;
use sync_extend_core_model::{ArchivedAbsolutePath, PortablePath, deployment::DeploymentPlatform};

pub(crate) fn windows_absolute(value: &str) -> Result<()> {
    let archived = ArchivedAbsolutePath::parse(DeploymentPlatform::Windows, Path::new(value))?;
    // Keep the frozen producer grammar stricter than the general description.
    crate::archived_windows_path::ArchivedWindowsPath::parse(archived.original())?;
    Ok(())
}

pub(crate) fn parent_ancestors(root: &str, child: &PortablePath) -> Result<Vec<String>> {
    windows_absolute(root)?;
    let root_path = crate::archived_windows_path::ArchivedWindowsPath::parse(root)?;
    if root_path.ancestor_count() > 256 {
        return Err(JournalError::Invariant("bounded archived remote ancestor chain"));
    }
    let parent = if let Some(parent) = child.parent() {
        let length = root.len().checked_add(usize::from(!root.ends_with('\\')))
            .and_then(|length| length.checked_add(parent.as_str().len()))
            .ok_or(JournalError::Invariant("archived remote path length overflow"))?;
        if length > 32_768 {
            return Err(JournalError::Invariant("bounded archived remote parent path"));
        }
        root_path.join_portable(parent.as_str())?
    } else { root_path };
    parent.ancestors()
}

pub(crate) fn with_readonly<T>(connection: &Connection, inspect: impl FnOnce() -> Result<T>) -> Result<T> {
    crate::backup_image::inspection_deadline::check()?;
    if connection.is_autocommit()
        || connection.pragma_query_value(None, "query_only", |row| row.get::<_, i64>(0))? != 1
    {
        return Err(JournalError::Invariant("archived remote audit requires readonly transaction"));
    }
    let changes = connection.total_changes();
    let output = inspect()?;
    if connection.is_autocommit() || connection.total_changes() != changes
        || connection.pragma_query_value(None, "query_only", |row| row.get::<_, i64>(0))? != 1
    {
        return Err(JournalError::Invariant("archived remote audit changed its source"));
    }
    crate::backup_image::inspection_deadline::check()?;
    Ok(output)
}

use crate::{JournalError, MAX_OPERATION_BYTES, Result, SCHEMA_VERSION};
use rusqlite::{Connection, types::ValueRef};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use sync_extend_core_model::ContentId;

use super::{
    JournalStorageColumn, JournalStorageColumnValue, JournalStoredRow, JournalStoredTable,
};

#[derive(Clone, Copy)]
pub(crate) enum ColumnKind {
    Text(usize),
    Utf8 { min: usize, max: usize },
    Integer,
    Blob { min: usize, max: usize },
}
pub(crate) struct ColumnSpec {
    pub name: &'static str,
    pub kind: ColumnKind,
    pub primary_key: usize,
    pub not_null: bool,
    pub default: Option<&'static str>,
}
#[derive(Clone, Copy)]
pub(crate) struct TableSpec {
    pub name: &'static str,
    pub columns: &'static [ColumnSpec],
}

#[derive(Clone, Copy)]
pub(crate) enum Namespace {
    All,
    TreeRestore,
    TreeNative,
    NativeHistory,
}
impl Namespace {
    fn predicate(self) -> &'static str {
        match self {
            Self::All => "lower(substr(name,1,7))!='sqlite_'",
            Self::TreeRestore => "lower(substr(name,1,13))='tree_restore_'",
            Self::TreeNative => "lower(substr(name,1,12))='tree_native_'",
            Self::NativeHistory => "lower(substr(name,1,15))='native_history_'",
        }
    }
}

pub(crate) fn invalid(message: &'static str) -> JournalError {
    JournalError::Invariant(message)
}
pub(crate) fn add(left: u64, right: u64) -> Result<u64> {
    left.checked_add(right)
        .ok_or(invalid("storage inventory arithmetic overflow"))
}
pub(crate) fn hash<T: Serialize>(value: &T) -> Result<ContentId> {
    struct HashWriter(blake3::Hasher);
    impl std::io::Write for HashWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            for part in bytes.chunks(64 * 1024) {
                crate::backup_image::inspection_deadline::check().map_err(std::io::Error::other)?;
                self.0.update(part);
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    crate::backup_image::inspection_deadline::check()?;
    // Bytes(Vec<u8>) preserves its exact JSON numeric sequence. Coalesce its
    // tiny comma/integer writes before the existing bounded hash/check loop;
    // no complete encoded value is allocated and no audit is skipped.
    let mut buffered = std::io::BufWriter::with_capacity(
        64 * 1024,
        HashWriter(blake3::Hasher::new()),
    );
    let encoded = (|| -> Result<()> {
        serde_json::to_writer(&mut buffered, value)?;
        // Writer failures remain serialization errors, as with to_writer's
        // direct writes before buffering; the terminal check stays separate.
        std::io::Write::flush(&mut buffered).map_err(serde_json::Error::io)?;
        crate::backup_image::inspection_deadline::check()?;
        Ok(())
    })();
    // into_parts never flushes: a serialization/flush/deadline error discards
    // any pending bytes instead of attempting an unchecked Drop-time flush.
    let (writer, _) = buffered.into_parts();
    encoded?;
    Ok(ContentId::from_hasher(&writer.0))
}

// Every query names main explicitly; TEMP objects must not shadow typed audits.
pub(crate) fn validate_schema(
    connection: &Connection,
    tables: &[TableSpec],
    namespace: Namespace,
) -> Result<()> {
    let version: u32 = connection.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version != SCHEMA_VERSION {
        return Err(invalid("storage inventory schema version"));
    }
    let mut list = connection.prepare_cached(&format!(
        "SELECT name,type,ncol,wr,strict FROM pragma_table_list
         WHERE schema='main' AND {} ORDER BY name",
        namespace.predicate()
    ))?;
    let mut rows = list.query([])?;
    let mut seen = BTreeSet::new();
    while let Some(row) = rows.next()? {
        crate::backup_image::inspection_deadline::check()?;
        let name: String = row.get(0)?;
        let spec = tables
            .iter()
            .find(|table| table.name == name)
            .ok_or(invalid("storage inventory unknown table"))?;
        if !seen.insert(name)
            || row.get::<_, String>(1)? != "table"
            || row.get::<_, i64>(2)? != spec.columns.len() as i64
            || row.get::<_, i64>(3)? != 0
            || row.get::<_, i64>(4)? != 1
        {
            return Err(invalid("storage inventory table layout"));
        }
        let mut info = connection.prepare_cached(
            "SELECT cid,name,type,\"notnull\",dflt_value,pk,hidden
             FROM pragma_table_xinfo(?1,'main') ORDER BY cid",
        )?;
        let mut columns = info.query([spec.name])?;
        for (index, expected) in spec.columns.iter().enumerate() {
            crate::backup_image::inspection_deadline::check()?;
            let actual = columns
                .next()?
                .ok_or(invalid("storage inventory missing column"))?;
            let declared = match expected.kind {
                ColumnKind::Text(_) | ColumnKind::Utf8 { .. } => "TEXT",
                ColumnKind::Integer => "INTEGER",
                ColumnKind::Blob { .. } => "BLOB",
            };
            if actual.get::<_, i64>(0)? != index as i64
                || actual.get::<_, String>(1)? != expected.name
                || actual.get::<_, String>(2)? != declared
                || actual.get::<_, bool>(3)? != expected.not_null
                || actual.get::<_, Option<String>>(4)?.as_deref() != expected.default
                || actual.get::<_, i64>(5)? != expected.primary_key as i64
                || actual.get::<_, i64>(6)? != 0
            {
                return Err(invalid("storage inventory column layout"));
            }
        }
        if columns.next()?.is_some() {
            return Err(invalid("storage inventory extra column"));
        }
    }
    if seen.len() != tables.len() {
        return Err(invalid("storage inventory missing table"));
    }
    let shadow: bool = connection.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema
             WHERE type IN ('table','view') AND {})",
            namespace.predicate()
        ),
        [],
        |r| r.get(0),
    )?;
    if shadow {
        return Err(invalid("storage inventory shadowed table"));
    }
    Ok(())
}

fn validity(column: &ColumnSpec) -> String {
    let name = column.name;
    match column.kind {
        ColumnKind::Text(n) if n == MAX_OPERATION_BYTES => format!(
            "typeof(\"{name}\")='text' AND length(CAST(\"{name}\" AS BLOB)) BETWEEN 1 AND {n}"
        ),
        ColumnKind::Text(n) => format!(
            "typeof(\"{name}\")='text' AND length(CAST(\"{name}\" AS BLOB))={n}
             AND \"{name}\" NOT GLOB '*[^0-9a-f]*'"
        ),
        ColumnKind::Utf8 { min, max } => format!(
            "typeof(\"{name}\")='text' AND length(CAST(\"{name}\" AS BLOB)) BETWEEN {min} AND {max}"
        ),
        ColumnKind::Integer => format!("typeof(\"{name}\")='integer' AND \"{name}\">=0"),
        ColumnKind::Blob { min, max } => format!(
            "typeof(\"{name}\")='blob' AND length(\"{name}\") BETWEEN {min} AND {max}"
        ),
    }
}
fn nullable(column: &ColumnSpec) -> bool {
    // An INTEGER PRIMARY KEY aliases rowid despite PRAGMA notnull reporting 0.
    !column.not_null && column.primary_key == 0
}

// Length/type/count checks precede any JSON or large value copied into Rust.
pub(crate) fn preflight(
    connection: &Connection,
    specs: &[TableSpec],
    max_rows: usize,
    max_bytes: u64,
) -> Result<Vec<JournalStoredTable>> {
    let mut total_rows = 0;
    let mut total_bytes = 0;
    let mut tables = Vec::new();
    for table in specs {
        crate::backup_image::inspection_deadline::check()?;
        let remaining = max_rows as u64 - total_rows;
        // Count and validate in the SAME bounded scalar scan. The previous
        // count query traversed every table again before this identical scan,
        // multiplying native VFS callbacks in each complete nested audit.
        // At most remaining+1 rows are evaluated; crossing the original row
        // ceiling fails before any JSON/blob value is copied into Rust.
        let scan_limit = i64::try_from(remaining)
            .ok().and_then(|value| value.checked_add(1))
            .ok_or(invalid("storage inventory row count"))?;
        let expressions: Vec<String> = table
            .columns
            .iter()
            .map(|c| {
                let bytes = match c.kind {
                    ColumnKind::Text(_) | ColumnKind::Utf8 { .. } => {
                        format!("length(CAST(\"{}\" AS BLOB))", c.name)
                    }
                    ColumnKind::Integer => "8".into(),
                    ColumnKind::Blob { .. } => format!("length(\"{}\")", c.name),
                };
                let null = if nullable(c) {
                    format!("WHEN \"{}\" IS NULL THEN 0 ", c.name)
                } else {
                    String::new()
                };
                format!("CASE {null}WHEN {} THEN {bytes} ELSE -1 END", validity(c))
            })
            .collect();
        let mut statement = connection.prepare_cached(&format!(
            "SELECT {} FROM main.{} LIMIT ?1",
            expressions.join(","),
            table.name
        ))?;
        let mut rows = statement.query([scan_limit])?;
        let mut actual_rows = 0;
        let mut bytes = 0;
        while let Some(row) = rows.next()? {
            crate::backup_image::inspection_deadline::check()?;
            actual_rows = add(actual_rows, 1)?;
            total_rows = add(total_rows, 1)?;
            if total_rows > max_rows as u64 {
                return Err(invalid("storage inventory row limit"));
            }
            for index in 0..table.columns.len() {
                crate::backup_image::inspection_deadline::check()?;
                let size = u64::try_from(row.get::<_, i64>(index)?)
                    .map_err(|_| invalid("storage inventory physical value type or bounds"))?;
                bytes = add(bytes, size)?;
                total_bytes = add(total_bytes, size)?;
                if total_bytes > max_bytes {
                    return Err(invalid("storage inventory byte limit"));
                }
            }
        }
        tables.push(JournalStoredTable {
            table: table.name,
            columns: table.columns.len(),
            rows: actual_rows,
            logical_bytes: bytes,
        });
    }
    Ok(tables)
}

fn validate_text(raw: &[u8], kind: ColumnKind) -> Result<&str> {
    let text = std::str::from_utf8(raw).map_err(|_| invalid("storage inventory text encoding"))?;
    let valid = match kind {
        ColumnKind::Text(n) if n == MAX_OPERATION_BYTES => !raw.is_empty() && raw.len() <= n,
        ColumnKind::Text(n) => {
            raw.len() == n
                && raw
                    .iter()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        }
        ColumnKind::Utf8 { min, max } => (min..=max).contains(&raw.len()),
        ColumnKind::Integer => false,
        ColumnKind::Blob { .. } => false,
    };
    if !valid {
        return Err(invalid("storage inventory text value bounds"));
    }
    Ok(text)
}

// These helpers change encoding work, never the v1 fingerprint bytes. All
// columns below still come from the actual complete typed row read. There is
// no row, source, snapshot, connection or cross-transaction cache.
const ROW_FINGERPRINT_DOMAIN: &str = "sync-extend.actual-journal-row-values.v1";

const fn fingerprint_decimal_bytes() -> [([u8; 4], usize); 256] {
    let mut values = [([0; 4], 0); 256];
    let mut value = 0;
    while value < 256 {
        let mut text = [b',', 0, 0, 0];
        let length;
        if value >= 100 {
            text[1] = b'0' + (value / 100) as u8;
            text[2] = b'0' + ((value / 10) % 10) as u8;
            text[3] = b'0' + (value % 10) as u8;
            length = 4;
        } else if value >= 10 {
            text[1] = b'0' + (value / 10) as u8;
            text[2] = b'0' + (value % 10) as u8;
            length = 3;
        } else {
            text[1] = b'0' + value as u8;
            length = 2;
        }
        values[value] = (text, length);
        value += 1;
    }
    values
}

const FINGERPRINT_DECIMAL_BYTES: [([u8; 4], usize); 256] = fingerprint_decimal_bytes();

struct RowFingerprintOutput<'a>(&'a mut blake3::Hasher);
impl Write for RowFingerprintOutput<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        // This sink has no buffered bytes or fallible underlying IO. Dropping
        // it cannot hide a pending BufWriter flush or a native resource close.
        Ok(())
    }
}

fn write_fingerprint_bytes(output: &mut impl Write, bytes: &[u8]) -> Result<()> {
    output.write_all(b"[")?;
    let mut first = true;
    // Each byte occupies at most a comma and three decimal digits. The fixed
    // buffer never grows with the original BLOB or its expanded JSON spelling.
    let mut encoded = [0; 16_384];
    for chunk in bytes.chunks(4096) {
        crate::OriginalStorageControlBudget::check_enclosing()?;
        let mut used = 0;
        for byte in chunk {
            let (digits, length) = &FINGERPRINT_DECIMAL_BYTES[usize::from(*byte)];
            let digits = &digits[usize::from(first)..*length];
            encoded[used..used + digits.len()].copy_from_slice(digits);
            used += digits.len();
            first = false;
        }
        output.write_all(&encoded[..used])?;
    }
    output.write_all(b"]")?;
    Ok(())
}

fn row_values_fingerprint(
    table: &str,
    primary_key: &[String],
    columns: &[JournalStorageColumn],
) -> Result<ContentId> {
    if !columns.iter().any(|column| matches!(&column.value, JournalStorageColumnValue::Bytes(_))) {
        return hash(&(ROW_FINGERPRINT_DOMAIN, table, primary_key, columns));
    }
    crate::OriginalStorageControlBudget::check_enclosing()?;
    let mut hash = blake3::Hasher::new();
    {
        let mut output = RowFingerprintOutput(&mut hash);
        output.write_all(b"[")?;
        serde_json::to_writer(&mut output, ROW_FINGERPRINT_DOMAIN)?;
        output.write_all(b",")?;
        serde_json::to_writer(&mut output, table)?;
        output.write_all(b",")?;
        serde_json::to_writer(&mut output, primary_key)?;
        output.write_all(b",[")?;
        for (index, column) in columns.iter().enumerate() {
            if index != 0 {
                output.write_all(b",")?;
            }
            if let JournalStorageColumnValue::Bytes(bytes) = &column.value {
                // Match JournalStorageColumn's declared field order and the
                // adjacently tagged snake_case Bytes variant exactly. Every
                // string and every non-BLOB value keeps the derived serializer.
                output.write_all(b"{\"name\":")?;
                serde_json::to_writer(&mut output, &column.name)?;
                output.write_all(b",\"value\":{\"type\":\"bytes\",\"value\":")?;
                write_fingerprint_bytes(&mut output, bytes)?;
                output.write_all(b"}}")?;
            } else {
                serde_json::to_writer(&mut output, column)?;
            }
        }
        output.write_all(b"]]")?;
        output.flush()?;
    }
    crate::OriginalStorageControlBudget::check_enclosing()?;
    Ok(ContentId::from_hasher(&hash))
}

fn read_row(table: &TableSpec, row: &rusqlite::Row<'_>) -> Result<JournalStoredRow> {
    let mut columns = Vec::new();
    let mut key = BTreeMap::new();
    let mut bytes = 0;
    for (index, spec) in table.columns.iter().enumerate() {
        crate::backup_image::inspection_deadline::check()?;
        let (value, size, key_value) = match (spec.kind, row.get_ref(index)?) {
            (ColumnKind::Text(_) | ColumnKind::Utf8 { .. }, ValueRef::Text(raw)) => {
                let text = validate_text(raw, spec.kind)?.to_owned();
                let key_value = (spec.primary_key != 0).then(|| text.clone());
                (
                    JournalStorageColumnValue::Text(text),
                    raw.len() as u64,
                    key_value,
                )
            }
            (ColumnKind::Integer, ValueRef::Integer(n)) if n >= 0 => (
                JournalStorageColumnValue::Integer(n as u64),
                8,
                (spec.primary_key != 0).then(|| n.to_string()),
            ),
            (ColumnKind::Blob { min, max }, ValueRef::Blob(bytes))
                if (min..=max).contains(&bytes.len()) =>
            {
                (
                    JournalStorageColumnValue::Bytes(bytes.to_vec()),
                    bytes.len() as u64,
                    None,
                )
            }
            (_, ValueRef::Null) if nullable(spec) => (JournalStorageColumnValue::Null, 0, None),
            _ => return Err(invalid("storage inventory value changed")),
        };
        if let Some(value) = key_value {
            key.insert(spec.primary_key, value);
        }
        bytes = add(bytes, size)?;
        columns.push(JournalStorageColumn {
            name: spec.name.into(),
            value,
        });
    }
    let primary_key: Vec<String> = key.into_values().collect();
    if primary_key.is_empty() {
        return Err(invalid("storage inventory primary key missing"));
    }
    let fingerprint = row_values_fingerprint(table.name, &primary_key, &columns)?;
    Ok(JournalStoredRow {
        table: table.name,
        primary_key,
        columns,
        logical_bytes: bytes,
        fingerprint,
    })
}

pub(crate) fn read_table(
    connection: &Connection,
    table: &TableSpec,
    expected: &JournalStoredTable,
) -> Result<Vec<JournalStoredRow>> {
    let selected = table
        .columns
        .iter()
        .map(|c| format!("\"{}\"", c.name))
        .collect::<Vec<_>>()
        .join(",");
    let mut key_columns: Vec<_> = table
        .columns
        .iter()
        .filter(|c| c.primary_key != 0)
        .collect();
    key_columns.sort_by_key(|c| c.primary_key);
    let order = key_columns
        .iter()
        .map(|c| format!("\"{}\"", c.name))
        .collect::<Vec<_>>()
        .join(",");
    let mut statement = connection.prepare_cached(&format!(
        "SELECT {selected} FROM main.{} ORDER BY {order}",
        table.name
    ))?;
    let mut rows = statement.query([])?;
    let mut result = Vec::new();
    let mut keys = BTreeSet::new();
    let mut bytes = 0;
    while let Some(row) = rows.next()? {
        crate::backup_image::inspection_deadline::check()?;
        if result.len() as u64 >= expected.rows {
            return Err(invalid("storage inventory extra row"));
        }
        let row = read_row(table, row)?;
        if !keys.insert(row.primary_key.clone()) {
            return Err(invalid("storage inventory duplicate row"));
        }
        bytes = add(bytes, row.logical_bytes)?;
        if bytes > expected.logical_bytes {
            return Err(invalid("storage inventory extra bytes"));
        }
        result.push(row);
    }
    if result.len() as u64 != expected.rows || bytes != expected.logical_bytes {
        return Err(invalid("storage inventory projection mismatch"));
    }
    Ok(result)
}

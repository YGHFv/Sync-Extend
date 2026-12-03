//! Schema77-only extension. Schema69–76 array contents and order stay frozen.
use super::*;
use std::sync::OnceLock;
fn table_rules()->Vec<NativeHistoryTableRule>{
    crate::native_history_retirement::schema::TABLES.iter().map(|table|{
        let columns=table.columns.iter().map(|c|NativeHistoryColumnSpec{name:c.name,kind:match c.kind{
            ColumnKind::Text(n)=>NativeHistoryColumnKind::HexText(n),ColumnKind::Integer=>NativeHistoryColumnKind::NonnegativeInteger,
            ColumnKind::Utf8{min,max}=>NativeHistoryColumnKind::Utf8{min,max},ColumnKind::Blob{min,max}=>NativeHistoryColumnKind::BoundedBlob{min,max}},
            primary_key:c.primary_key,not_null:c.not_null,default:c.default}).collect::<Vec<_>>();
        NativeHistoryTableRule{table:table.name,family:"original_native_maintenance",slice:28,columns:Box::leak(columns.into_boxed_slice()),
            clock_columns:&[],signature_columns:&[],native_identity_columns:&[],root_bound_columns:&[],owner:NativeHistoryOwnerRelation::Anchor,
            direct_reference:NativeHistoryDirectReference::None,audited_embedded_columns:&[],portable_state:false}
    }).collect()
}
pub(super) fn tables()->&'static [NativeHistoryTableRule]{static V:OnceLock<Vec<NativeHistoryTableRule>>=OnceLock::new();V.get_or_init(||{let mut v=current::tables().to_vec();v.extend(table_rules());v})}
pub(super) fn families()->&'static [&'static str]{static V:OnceLock<Vec<&'static str>>=OnceLock::new();V.get_or_init(||{let mut v=current::families().to_vec();v.push("original_native_maintenance");v})}
pub(super) fn slices()->&'static [NativeHistorySliceSpec]{static V:OnceLock<Vec<NativeHistorySliceSpec>>=OnceLock::new();V.get_or_init(||{let mut v=current::slices().to_vec();v.push(NativeHistorySliceSpec{source:"migration-077.sql",tables:&["native_history_hold_retirements","unix_original_maintenance_steps","unix_original_cas_disposals"]});v})}

//! Complete current retirement inventory; old source registries never include it.
use crate::storage_inventory::reader::{ColumnKind,ColumnSpec,TableSpec};
const fn column(name:&'static str,kind:ColumnKind,primary_key:usize)->ColumnSpec {
    ColumnSpec{name,kind,primary_key,not_null:true,default:None}
}
pub(crate) const TABLES:&[TableSpec]=&[
    TableSpec{name:"native_history_hold_retirements",columns:&[
        column("source_digest",ColumnKind::Text(64),1),
        column("hold_ordinal",ColumnKind::Integer,2),
        column("record_hash",ColumnKind::Text(64),0),
        column("record_json",ColumnKind::Utf8{min:1,max:268_435_456},0),
    ]},
    TableSpec{name:"unix_original_maintenance_steps",columns:&[
        column("revision",ColumnKind::Integer,1),
        column("record_hash",ColumnKind::Text(64),0),
        column("record_json",ColumnKind::Utf8{min:1,max:268_435_456},0),
    ]},
    TableSpec{name:"unix_original_cas_disposals",columns:&[
        column("retirement_hash",ColumnKind::Text(64),1),
        column("content_id",ColumnKind::Text(64),2),
        column("stage",ColumnKind::Utf8{min:6,max:8},3),
        column("record_hash",ColumnKind::Text(64),0),
        column("record_json",ColumnKind::Utf8{min:1,max:268_435_456},0),
    ]},
];

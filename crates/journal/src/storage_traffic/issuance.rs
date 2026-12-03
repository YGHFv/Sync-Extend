//! Exact one-use insertion permits shared by native acquisition and immutable projection.
use super::*;
use rusqlite::Connection;
pub(super) type TrafficGate = Arc<Mutex<Option<TrafficPermit>>>;
pub(super) type PageGate = Arc<Mutex<Option<(String,String,u64)>>>;
pub(super) fn install(connection:&Connection)->Result<(TrafficGate,PageGate)>{
        let gate = Arc::new(Mutex::new(None::<(String, String, String, u64, u64)>));
        let function = gate.clone();
        connection.create_scalar_function(
            "sync_storage_traffic_issue",
            5,
            rusqlite::functions::FunctionFlags::SQLITE_UTF8
                | rusqlite::functions::FunctionFlags::SQLITE_INNOCUOUS,
            move |context| {
                let mut held = function.lock().map_err(|_| rusqlite::Error::InvalidQuery)?;
                let actual = (
                    context.get::<String>(0)?,
                    context.get::<String>(1)?,
                    context.get::<String>(2)?,
                    sql_nonnegative(context.get::<i64>(3)?, 3)?,
                    sql_nonnegative(context.get::<i64>(4)?, 4)?,
                );
                if held.as_ref() == Some(&actual) {
                    *held = None;
                    Ok(true)
                } else {
                    Ok(false)
                }
            },
        )?;
        let page_gate = Arc::new(Mutex::new(None::<(String, String, u64)>));
        let function = page_gate.clone();
        connection.create_scalar_function(
            "sync_storage_page_issue",
            3,
            rusqlite::functions::FunctionFlags::SQLITE_UTF8
                | rusqlite::functions::FunctionFlags::SQLITE_INNOCUOUS,
            move |context| {
                let mut held = function.lock().map_err(|_| rusqlite::Error::InvalidQuery)?;
                let actual = (
                    context.get::<String>(0)?,
                    context.get::<String>(1)?,
                    sql_nonnegative(context.get::<i64>(2)?, 2)?,
                );
                if held.as_ref() == Some(&actual) {
                    *held = None;
                    Ok(true)
                } else {
                    Ok(false)
                }
            },
        )?;
    Ok((gate,page_gate))
}

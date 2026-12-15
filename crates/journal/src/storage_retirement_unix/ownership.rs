//! Same-original owning retirement invocation. No implicit SQL/native terminal.
use super::*;
use std::{fmt, thread::ThreadId};
use sync_extend_platform_fs::{LinuxStorageCloseBudget, LinuxStorageRetirementCustodyFailure};

#[derive(Debug, Default)]
pub struct SqlFacts { pub begin_attempts: u32, pub commit_attempts: u32, pub rollback_attempts: u32,
    pub terminal: &'static str, pub idle_observed: Option<bool>, pub later: Vec<JournalError> }
#[derive(Default)]
pub(crate) struct Custody {
    pub coordination: Option<crate::CasAccessGuard>,
    pub inspection: Option<sync_extend_platform_fs::LinuxStorageCasRetirementInspection>,
    pub boundary: Option<sync_extend_platform_fs::LinuxStorageRetirementBoundary>,
    pub closed: Option<sync_extend_platform_fs::LinuxStorageRetirementClosedBoundary>,
    pub directory: Option<sync_extend_platform_fs::LinuxStorageCasDirectoryGuard>,
    pub platform: Vec<LinuxStorageRetirementCustodyFailure>,
    pub auxiliary:Option<LinuxStorageRetirementCustodyFailure>,
    pub file_failure: Option<sync_extend_platform_fs::LinuxStorageCasFileCloseFailure>,
    pub guard_failure: Option<crate::LinuxCasAccessCloseFailure>,
    pub directory_failure: Option<sync_extend_platform_fs::LinuxStorageCasDirectoryCloseFailure>,
}
pub(crate) struct Root<C: 'static> {
    pub journal: Journal, pub context: C, pub custody: Custody, pub sql: SqlFacts,
    pub thread: ThreadId, pub budget: LinuxStorageCloseBudget,
}
#[must_use="retain the actual root or explicitly close its children"]
pub struct OwnedUnixRetirement<C: 'static> { pub(crate) root: Option<Box<Root<C>>> }
#[must_use="failed original custody must remain owned"]
pub struct UnixRetirementFailure<C: 'static,E: 'static> {
    pub(crate) root: Option<Box<Root<C>>>, pub(crate) first: Option<E>, pub(crate) later: Vec<JournalError>,
}
impl<C: 'static> Drop for OwnedUnixRetirement<C> {
    fn drop(&mut self) { if let Some(root)=self.root.take(){let _=Box::leak(root);} }
}
impl<C: 'static,E:'static> Drop for UnixRetirementFailure<C,E> {
    fn drop(&mut self) { if let Some(root)=self.root.take(){let _=Box::leak(Box::new((root,self.first.take(),std::mem::take(&mut self.later))));} }
}
impl<C:'static,E:'static> UnixRetirementFailure<C,E> {
    pub fn context(&self)->&C {&self.root.as_ref().expect("actual root").context}
    pub fn first_error(&self)->&E {self.first.as_ref().expect("actual first error")}
    pub fn map_error<F:'static>(mut self,map:impl FnOnce(E)->F)->UnixRetirementFailure<C,F>{
        let first=map(self.first.take().expect("actual first error"));
        UnixRetirementFailure{root:self.root.take(),first:Some(first),later:std::mem::take(&mut self.later)}
    }
    pub fn later_errors(&self)->&[JournalError] {&self.later}
    pub fn auxiliary_later_errors(&self)->Vec<std::sync::Arc<std::io::Error>> {self.root.as_ref().expect("actual root").custody.auxiliary.as_ref().map_or_else(Vec::new,|a|a.auxiliary_later_sources())}
    pub fn auxiliary_closed_prefix(&self)->Vec<(&'static str,std::os::fd::RawFd,u64,u64)> {self.root.as_ref().expect("actual root").custody.auxiliary.as_ref().map_or_else(Vec::new,|a|a.auxiliary_closed_prefix())}
    pub fn sql_facts(&self)->&SqlFacts {&self.root.as_ref().expect("actual root").sql}
}
impl<C:'static,E:fmt::Debug+'static> fmt::Debug for UnixRetirementFailure<C,E>{fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{
 f.debug_struct("UnixRetirementFailure").field("first",&self.first).field("later",&self.later).field("root_retained",&self.root.is_some()).finish()}}
impl<C:'static,E:fmt::Display+'static> fmt::Display for UnixRetirementFailure<C,E>{fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{fmt::Display::fmt(self.first_error(),f)}}
impl<C:'static,E:std::error::Error+'static> std::error::Error for UnixRetirementFailure<C,E>{fn source(&self)->Option<&(dyn std::error::Error+'static)>{Some(self.first_error())}}

impl Journal {
 pub fn into_owned_unix_retirement<C:'static>(self, context:C, budget:LinuxStorageCloseBudget)->OwnedUnixRetirement<C>{
  OwnedUnixRetirement{root:Some(Box::new(Root{journal:self,context,custody:Custody{auxiliary:Some(LinuxStorageRetirementCustodyFailure::auxiliary_custody()),..Default::default()},sql:SqlFacts::default(),thread:std::thread::current().id(),budget}))}
 }
}
impl<C:'static> OwnedUnixRetirement<C> {
 pub fn refuse<E:'static>(self,first:E)->UnixRetirementFailure<C,E>{self.fail(first)}
 pub(crate) fn fail<E:'static>(mut self, first:E)->UnixRetirementFailure<C,E>{let later=self.root.as_mut().map(|r|std::mem::take(&mut r.sql.later)).unwrap_or_default();UnixRetirementFailure{root:self.root.take(),first:Some(first),later}}
 pub fn install_acquiring_auxiliary<E:From<std::io::Error>>(&mut self,mut original:LinuxStorageRetirementCustodyFailure,verified:std::result::Result<(),E>)->std::result::Result<(),E>{
  let r=self.root.as_mut().expect("actual root");
  match r.custody.auxiliary.as_mut().expect("actual auxiliary").auxiliary_take_from(&mut original){
   Ok(())=>verified,
   Err(later)=>{r.custody.platform.push(original);match verified{Err(first)=>{r.sql.later.push(later.into());Err(first)},Ok(())=>Err(later.into())}}
  }
 }
 pub fn auxiliary_handle(&self)->LinuxStorageRetirementCustodyFailure{self.root.as_ref().expect("actual root").custody.auxiliary.as_ref().expect("actual auxiliary").auxiliary_handle()}
 pub fn context(&self)->&C{&self.root.as_ref().expect("original root").context}
 pub fn sql_facts(&self)->&SqlFacts{&self.root.as_ref().expect("original root").sql}
 pub fn admit_intent<E:From<JournalError>+'static>(self,intent:&UnixStorageRetirementIntent, config:&StorageNodeConfig,device:&DeviceId,
  now:impl Fn()->std::result::Result<u64,E>,inspect:impl FnOnce(&C,&sync_extend_platform_fs::LinuxStorageCasExclusiveCoordination<'_>,&mut Vec<LinuxStorageRetirementCustodyFailure>)->std::result::Result<sync_extend_platform_fs::LinuxStorageCasRetirementInspection,E>)
  ->std::result::Result<(Self,UnixStorageRetirementAdmission),UnixRetirementFailure<C,E>> {self.admit(FreshInput::Intent(intent),config,device,now,inspect)}
 pub fn admit_request<E:From<JournalError>+'static>(self,request:&UnixStorageRetirementRequest, config:&StorageNodeConfig,device:&DeviceId,
  now:impl Fn()->std::result::Result<u64,E>,inspect:impl FnOnce(&C,&sync_extend_platform_fs::LinuxStorageCasExclusiveCoordination<'_>,&mut Vec<LinuxStorageRetirementCustodyFailure>)->std::result::Result<sync_extend_platform_fs::LinuxStorageCasRetirementInspection,E>)
  ->std::result::Result<(Self,UnixStorageRetirementAdmission),UnixRetirementFailure<C,E>> {self.admit(FreshInput::Request(request),config,device,now,inspect)}
 fn admit<E:From<JournalError>+'static>(mut self,input:FreshInput<'_>,config:&StorageNodeConfig,device:&DeviceId,now:impl Fn()->std::result::Result<u64,E>,
  inspect:impl FnOnce(&C,&sync_extend_platform_fs::LinuxStorageCasExclusiveCoordination<'_>,&mut Vec<LinuxStorageRetirementCustodyFailure>)->std::result::Result<sync_extend_platform_fs::LinuxStorageCasRetirementInspection,E>)
  ->std::result::Result<(Self,UnixStorageRetirementAdmission),UnixRetirementFailure<C,E>> {
  let r=self.root.as_mut().expect("original root");
  if r.thread!=std::thread::current().id() || r.budget.remaining().is_zero(){return Err(self.fail(JournalError::Invariant("same retirement acquiring thread and deadline required").into()));}
  if r.sql.begin_attempts!=0 || r.custody.coordination.is_some() || r.custody.inspection.is_some() || !r.custody.platform.is_empty(){return Err(self.fail(JournalError::Invariant("owning retirement admission is one invocation").into()));}
  let mut platform=Vec::new();
  let auxiliary=r.custody.auxiliary.as_ref().expect("actual auxiliary").auxiliary_handle();
  let result=match auxiliary.with_auxiliary(r.budget,||r.journal.owned_unix_retirement_input(input,config,device,&mut r.custody,&mut r.sql,r.budget,now,|exclusive|inspect(&r.context,exclusive,&mut platform))){
    Err(first)=>Err(E::from(JournalError::from(first))),Ok((Err(first),_))=>Err(first),Ok((Ok(_),Some(first)))=>Err(E::from(JournalError::from(first))),Ok((Ok(value),None))=>Ok(value)};
  r.custody.platform.append(&mut platform);
  match result{Ok((_,admission))=>Ok((self,admission)),Err(error)=>Err(self.fail(error))}
 }
 pub fn close_admission_children_retaining(mut self,parent:LinuxStorageCloseBudget)
  ->std::result::Result<(Journal,C),UnixRetirementFailure<C,JournalError>> {
  let r=self.root.as_mut().expect("original root");r.budget=r.budget.tighten(parent);
  let auxiliary=r.custody.auxiliary.as_ref().expect("actual auxiliary").auxiliary_handle();
  let result=auxiliary.with_auxiliary(r.budget,||->Result<()>{
   if r.thread!=std::thread::current().id() || r.budget.remaining().is_zero() || !r.journal.connection.is_autocommit() || r.sql.terminal!="Committed" {return Err(JournalError::Invariant("unconfirmed retirement SQL cannot release its root"));}
   if r.custody.boundary.is_some() || r.custody.closed.is_some() || !r.custody.platform.is_empty() || r.custody.file_failure.is_some() || r.custody.guard_failure.is_some() || r.custody.directory_failure.is_some(){return Err(JournalError::Invariant("unresolved retirement child custody"));}
   if let Some(original)=r.custody.inspection.take(){match original.close_file_retaining(r.budget){Ok(d)=>r.custody.directory=Some(d),Err(f)=>{let(e,f)=f.into_error_pair();r.custody.file_failure=Some(f);return Err(e.into());}}}
   if let Some(guard)=r.custody.coordination.take(){match guard.close_linux_storage_original_retaining(){Ok(())=>{},Err(f)=>{let(e,f)=f.into_error_pair();r.custody.guard_failure=Some(f);return Err(e);}}}
   if let Some(d)=r.custody.directory.take(){match d.close_retaining_with_budget(r.budget){Ok(())=>{},Err(f)=>{let(e,f)=f.into_error_pair();r.custody.directory_failure=Some(f);return Err(e.into());}}}
   Ok(())
  });
  match result{
   Err(e)=>Err(self.fail(e.into())),
   Ok((Err(e),_))=>Err(self.fail(e)),
   Ok((Ok(()),Some(e)))=>Err(self.fail(e.into())),
   Ok((Ok(()),None))=>{if let Some(e)=auxiliary.auxiliary_take_first_later(){return Err(self.fail(e.into()));}let r=*self.root.take().expect("same root");Ok((r.journal,r.context))}
  }
 }
}

pub(crate) fn sql_attempt<T,E:From<JournalError>>(connection:&Connection,behavior:TransactionBehavior,facts:&mut SqlFacts,budget:LinuxStorageCloseBudget,
 body:impl FnOnce(&Transaction<'_>)->std::result::Result<T,E>)->std::result::Result<T,E>{
 if budget.remaining().is_zero(){return Err(JournalError::Invariant("original retirement SQL deadline before BEGIN").into());}
 if !connection.is_autocommit(){return Err(JournalError::Invariant("retirement requires original idle SQL boundary").into());}
 if facts.begin_attempts!=0 && facts.terminal!="Committed"{return Err(JournalError::Invariant("previous retirement SQL refusal cannot retry").into());}
 facts.begin_attempts+=1;facts.terminal="BeginAttempted";
 let mut tx=Transaction::new_unchecked(connection,behavior).map_err(JournalError::from)?;
 tx.set_drop_behavior(rusqlite::DropBehavior::Ignore);
 match body(&tx){
  Err(first)=>{facts.terminal="BodyRefusedOpen";if !budget.remaining().is_zero(){facts.rollback_attempts+=1;
    match tx.execute_batch("ROLLBACK"){Ok(())=>{facts.idle_observed=Some(connection.is_autocommit());facts.terminal=if connection.is_autocommit(){"RolledBack"}else{"RollbackUnknown"};},Err(later)=>{facts.later.push(JournalError::from(later));facts.terminal="RollbackUnknown";facts.idle_observed=Some(connection.is_autocommit());}}
   }Err(first)},
  Ok(value)=>{if budget.remaining().is_zero(){facts.terminal="DeadlineOpen";return Err(JournalError::Invariant("original retirement SQL deadline").into());}
   facts.commit_attempts+=1;facts.terminal="CommitAttempted";
   match tx.execute_batch("COMMIT"){Err(e)=>{facts.idle_observed=Some(connection.is_autocommit());facts.terminal="CommitFailedUnknown";Err(JournalError::from(e).into())},Ok(())=>{facts.idle_observed=Some(connection.is_autocommit());if !connection.is_autocommit(){facts.terminal="CommitUnknown";Err(invalid().into())}else{facts.terminal="Committed";Ok(value)}}}
  }
 }
}
pub(crate) fn issuance_rows_exact(before:&CapacitySnapshot,after:&CapacitySnapshot,request:&UnixStorageRetirementRequest,config:&StorageNodeConfig,device:&DeviceId,time:u64,old_clock:Option<u64>)->Result<()>{
 let expected_values=values(request,config,device,time)?;
 issuance_rows_expected(&before.rows,&after.rows,request.request_id.as_str(),&expected_values,time,old_clock)
}
fn issuance_rows_expected(before:&[crate::JournalStoredRow],after:&[crate::JournalStoredRow],request_id:&str,values:&[Value],time:u64,old_clock:Option<u64>)->Result<()>{
 use crate::storage_inventory::{JournalStorageColumnValue as V,JournalStoredRow};
 let key=|row:&JournalStoredRow|(row.table().to_owned(),row.primary_key().to_vec());
 let mut expected=std::collections::BTreeMap::new();for row in before{if expected.insert(key(row),row).is_some(){return Err(invalid());}}
 let mut actual=std::collections::BTreeMap::new();for row in after{if actual.insert(key(row),row).is_some(){return Err(invalid());}}
 let names=["request_id","space_id","storage_id","owner_id","device_id","policy_hash","content_id","metadata_hash","binding_hash","request_hash","requested_at_ms","grace_until_ms","expires_at_ms","admitted_at_ms","request","config"];
 if values.len()!=16{return Err(invalid());}
 let row=actual.remove(&("unix_storage_retirement_v1_requests".to_owned(),vec![request_id.to_owned()])).ok_or_else(invalid)?;
 if expected.contains_key(&key(row)) || row.columns().len()!=16{return Err(invalid());}
 for ((column,name),value) in row.columns().iter().zip(names).zip(values){
  let value=match value{Value::Text(s)=>V::Text(s.clone()),Value::Integer(n)=>V::Integer(u64::try_from(*n).map_err(|_|invalid())?),_=>return Err(invalid())};
  if column.name!=name || column.value!=value{return Err(invalid());}
 }
 let k=("unix_storage_retirement_v1_clock".to_owned(),vec!["1".to_owned()]);
 let clock=actual.remove(&k).ok_or_else(invalid)?;let previous=expected.remove(&k);
 if previous.is_some()!=old_clock.is_some() || clock.logical_bytes()!=16 || clock.columns().len()!=2 || clock.columns()[0].name!="singleton" || clock.columns()[0].value!=V::Integer(1) || clock.columns()[1].name!="observed_at_ms" || clock.columns()[1].value!=V::Integer(time){return Err(invalid());}
 if let(Some(previous),Some(old))=(previous,old_clock){
  if previous.logical_bytes()!=16 || previous.columns().len()!=2 || previous.columns()[0].name!="singleton" || previous.columns()[0].value!=V::Integer(1) || previous.columns()[1].name!="observed_at_ms" || previous.columns()[1].value!=V::Integer(old){return Err(invalid());}
 }
 let width=values.iter().try_fold(0u64,|sum,value|add(sum,match value{Value::Text(text)=>text.len() as u64,Value::Integer(_)=>8,_=>return Err(invalid())}))?;
 let fingerprint=crate::storage_inventory::reader::hash(&("sync-extend.actual-journal-row-values.v1",row.table(),row.primary_key(),row.columns()))?;
 if row.logical_bytes()!=width || row.fingerprint()!=&fingerprint{return Err(invalid());}
 if actual!=expected{return Err(invalid());}Ok(())
}

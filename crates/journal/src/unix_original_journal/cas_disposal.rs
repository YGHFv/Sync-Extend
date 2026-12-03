//! Same-original maintenance writer and actual descriptor-relative CAS disposal.
use super::*;
use crate::native_history_retirement::{self as evidence, MaintenanceStep, RetirementRecord, DisposalRecord, RowTransition};
use crate::unix_recovered_retention::{self as records,RetentionRows as Rows};
use crate::{JournalStorageColumn as Column,JournalStorageColumnValue as Value};
use rusqlite::params;
use sync_extend_core_model::ContentId;
fn invalid(message:&'static str)->JournalError{JournalError::Invariant(message)}
fn row_map(rows:&[JournalStoredRow])->Rows{rows.iter().map(|r|((r.table().to_string(),r.primary_key().to_vec()),r.columns().to_vec())).collect()}
pub(super) fn materialize(rows:&Rows)->Result<Vec<JournalStoredRow>>{
    let commitments=records::row_commitments(rows)?;let specs=crate::storage_inventory::tables();
    commitments.into_iter().map(|(key,fingerprint)|{
        let spec=specs.iter().find(|spec|spec.name==key.0).ok_or(invalid("maintenance exact table absent"))?;
        let columns=rows.get(&key).ok_or(invalid("maintenance exact columns absent"))?.clone();
        let bytes=columns.iter().try_fold(0u64,|n,c|n.checked_add(match &c.value{Value::Null=>0,Value::Integer(_)=>8,Value::Text(v)=>v.len() as u64,Value::Bytes(v)=>v.len() as u64}).ok_or(invalid("maintenance logical byte overflow")))?;
        JournalStoredRow::from_persisted(spec.name,key.1,columns,bytes,fingerprint)
    }).collect()
}
fn maintenance_sql(context:AuthContext<'_>)->Authorization{
    match context.action{
        AuthAction::Insert{table_name:"native_history_hold_retirements"|"unix_original_maintenance_steps"|"unix_original_cas_disposals"}
            if context.database_name==Some("main")&&context.accessor.is_none()=>Authorization::Allow,
        _=>restricted(context),
    }
}
#[derive(Clone)]
pub(super) struct PreparedMaintenanceWrite {
    record:RetirementRecord,step:MaintenanceStep,effects:Rows,before:Vec<JournalStoredRow>,predicted_rows:Vec<JournalStoredRow>,
}
impl OriginalUnixRestoredJournal<'_>{
    /// The only caller supplies a live opaque terminal and its original meter.
    /// All effect values are predicted before this method performs SQL/native
    /// effects; unchanged immutable source accounting remains part of baseline.
    pub(super) fn append_original_maintenance(&mut self,record:&RetirementRecord,action:&str,effects:Rows,
        pruning_before:Option<&[JournalStoredRow]>,budget:&crate::OriginalStorageControlBudget)->Result<()> {
        let prepared=self.prepare_original_maintenance(record,action,effects,pruning_before,budget)?;
        self.write_original_maintenance(prepared,budget)
    }
    fn prepare_original_maintenance(&mut self,record:&RetirementRecord,action:&str,effects:Rows,
        pruning_before:Option<&[JournalStoredRow]>,budget:&crate::OriginalStorageControlBudget)->Result<PreparedMaintenanceWrite>{
        budget.check()?;self.verify_rows()?;
        for columns in effects.values(){for column in columns{if let Value::Integer(value)=&column.value{crate::sql_integer(*value)?;}}}
        let before=self.expected.clone();let mut predicted=row_map(&before);
        for(key,columns)in &effects{if predicted.insert(key.clone(),columns.clone()).is_some(){return Err(invalid("duplicate actual maintenance effect"));}}
        let effect_rows=materialize(&predicted)?;
        let connection=&self.journal.as_ref().ok_or(invalid("maintenance Journal absent"))?.connection;
        let (revision,previous):(u32,Option<String>)=connection.query_row("SELECT coalesce(max(revision),0)+1,(SELECT record_hash FROM main.unix_original_maintenance_steps ORDER BY revision DESC LIMIT 1) FROM main.unix_original_maintenance_steps",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
        if revision==0||revision as usize>evidence::MAX_STEPS{return Err(invalid("original maintenance revision exhausted"));}
        let step_key=("unix_original_maintenance_steps".into(),vec![revision.to_string()]);
        let mut positioned=predicted.clone();positioned.insert(step_key.clone(),vec![Column{name:"revision".into(),value:Value::Integer(u64::from(revision))},Column{name:"record_hash".into(),value:Value::Text("0".repeat(64))},Column{name:"record_json".into(),value:Value::Text("{}".into())}]);
        let position=records::row_commitments(&positioned)?.iter().position(|(key,_)|key==&step_key).ok_or(invalid("maintenance insertion position absent"))?;
        let step=MaintenanceStep{version:1,revision,previous:previous.map(|v|v.parse()).transpose()?,action:action.into(),retirement:record.digest()?,
            generation:record.mapping.generation,generation_record:record.mapping.generation_record.clone(),
            transition:RowTransition::capture(pruning_before.unwrap_or(&before),&effect_rows)?,step_position:u32::try_from(position).map_err(|_|invalid("maintenance position overflow"))?};
        let encoded=serde_json::to_vec(&step)?;
        if encoded.len()>evidence::MAX_RECORD_BYTES{return Err(invalid("maintenance witness bytes exceed bound"));}
        predicted.insert(step_key,step.columns()?);let predicted_rows=materialize(&predicted)?;
        if step.after_rows()?!=local_commit::rows_digest(&predicted_rows){return Err(invalid("maintenance noncircular after witness differs"));}
        let mut added=Vec::new();let mut count=0u64;let mut bytes=0u64;
        for row in &predicted_rows{if !before.iter().any(|old|old.table()==row.table()&&old.primary_key()==row.primary_key()){
            count=count.checked_add(1).ok_or(invalid("maintenance projected row count overflow"))?;
            bytes=bytes.checked_add(row.logical_bytes()).ok_or(invalid("maintenance projected logical bytes overflow"))?;added.push(row.clone());}}
        self.require_maintenance_physical(&added)?;
        let call=OriginalInspectionCall::begin(&mut self.journal.as_mut().ok_or(invalid("maintenance admission Journal absent"))?.connection,self.bounds)?;
        let admission=(||->Result<()>{let tx=Transaction::new_unchecked(&call.connection,TransactionBehavior::Deferred)?;
            let phase=crate::backup_image::snapshot_phase::SnapshotReadPhase::begin(&tx)?;
            let actual=JournalReadView{connection:&call.connection,dav_read_charge_cache:None}.audit_original_provenance_capacity(&self.space,self.bounds.max_entries,self.bounds.capacity)?;
            if actual.rows!=before{return Err(invalid("maintenance admission complete baseline differs"));}
            let used=actual.report.accounted_total();let limits=actual.report.limits();
            if used.rows.checked_add(count).is_none_or(|n|n>limits.max_rows)||used.logical_bytes.checked_add(bytes).is_none_or(|n|n>limits.max_logical_bytes){return Err(invalid("maintenance projected capacity exhausted"));}
            crate::check_storage_metadata_limit(&call.connection,self.bounds.max_entries,count,bytes)?;
            phase.finish()?;
            tx.rollback()?;
            Ok(())})();
        call.finish(admission)?;budget.check()?;
        Ok(PreparedMaintenanceWrite{record:record.clone(),step,effects,before,predicted_rows})
    }
    fn write_original_maintenance(&mut self,prepared:PreparedMaintenanceWrite,budget:&crate::OriginalStorageControlBudget)->Result<()> {
        let PreparedMaintenanceWrite{record,step,effects,before,predicted_rows}=prepared;
        self.poisoned=true;let bounds=self.bounds;let space=self.space.clone();let mut committed=false;
        let call=local_commit::LocalCall::begin(self.journal.as_mut().ok_or(invalid("maintenance actual Journal absent"))?,bounds)?;
        let write=(||->Result<Vec<JournalStoredRow>>{
            call.journal.connection.authorizer(Some(maintenance_sql))?;let connection=&call.journal.connection;
            let tx=Transaction::new_unchecked(connection,TransactionBehavior::Immediate)?;
            let view=JournalReadView{connection,dav_read_charge_cache:None};
            if view.audit_original_provenance_capacity(&space,bounds.max_entries,bounds.capacity)?.rows!=before{return Err(invalid("maintenance IMMEDIATE complete baseline differs"));}
            // Recheck the same exact stored source/mapping/pruning before write.
            record.verify(connection)?;
            for ((table,_),columns)in &effects{
                let names=columns.iter().map(|c|c.name.as_str()).collect::<Vec<_>>().join(",");
                let placeholders=(1..=columns.len()).map(|n|format!("?{n}")).collect::<Vec<_>>().join(",");
                let values=columns.iter().map(|c|match &c.value{Value::Null=>rusqlite::types::Value::Null,Value::Integer(v)=>rusqlite::types::Value::Integer(*v as i64),Value::Text(v)=>rusqlite::types::Value::Text(v.clone()),Value::Bytes(v)=>rusqlite::types::Value::Blob(v.clone())}).collect::<Vec<_>>();
                // table/columns come only from the exact private typed producer;
                // this interface is not exported as an SQL callback.
                connection.execute(&format!("INSERT INTO main.{table}({names}) VALUES({placeholders})"),rusqlite::params_from_iter(values))?;
            }
            connection.execute("INSERT INTO main.unix_original_maintenance_steps(revision,record_hash,record_json) VALUES(?1,?2,?3)",params![step.revision,step.digest()?.as_str(),serde_json::to_string(&step)?])?;
            evidence::audit(connection)?;
            let actual=view.audit_original_provenance_capacity(&space,bounds.max_entries,bounds.capacity)?.rows;
            if actual!=predicted_rows{return Err(invalid("maintenance exact complete row transition differs"));}
            budget.check()?;tx.commit()?;committed=true;Ok(actual)
        })();
        let actual=write.as_ref().ok().cloned();let result=call.finish(write);
        if committed{self.expected=actual.expect("actual committed maintenance rows retained");}
        if result.is_ok(){self.poisoned=false;}result.map(|_|())
    }
}


struct PendingDisposal { intent:DisposalRecord, completion:Option<PreparedMaintenanceWrite>, complete:bool }
/// A collection failure keeps the same retired terminal, its original meter,
/// exact preadmitted SQL continuation and native Unattempted/Unlinked prefix.
pub struct OriginalUnixCasCollectionFailure<'n>{
    pub error:JournalError,pub later_errors:Vec<JournalError>,owner:Option<CollectedOriginalUnixSnapshot<'n>>,
    close:Option<super::snapshot_pruning::OriginalUnixSnapshotPruningFailure<'n>>,actual_closed_descriptors:usize,
}
impl std::fmt::Debug for OriginalUnixCasCollectionFailure<'_>{fn fmt(&self,out:&mut std::fmt::Formatter<'_>)->std::fmt::Result{out.debug_struct("OriginalUnixCasCollectionFailure").field("error",&self.error).field("later_errors",&self.later_errors).field("retained",&self.has_retained_originals()).finish()}}
impl OriginalUnixCasCollectionFailure<'_>{
    pub fn into_error_pair(mut self)->(JournalError,Self){
        let first=std::mem::replace(&mut self.error,invalid("shared original CAS collection error retained"));let later=std::mem::take(&mut self.later_errors);
        let error=std::sync::Arc::new(if later.is_empty(){first}else{JournalError::Terminal{first:Box::new(first),later}});
        self.error=JournalError::SharedOriginal(std::sync::Arc::clone(&error));(JournalError::SharedOriginal(error),self)
    }
    pub fn actual_closed_descriptors(&self)->usize{self.actual_closed_descriptors+self.close.as_ref().map_or(0,super::snapshot_pruning::OriginalUnixSnapshotPruningFailure::actual_closed_descriptors)}
    pub fn has_retained_originals(&self)->bool{self.owner.is_some()||self.close.as_ref().is_some_and(super::snapshot_pruning::OriginalUnixSnapshotPruningFailure::has_retained_originals)}
    pub fn retry_remaining(mut self)->Self{if let Some(owner)=self.owner.as_mut(){if let Err(error)=owner.collect_remaining(){self.later_errors.push(error);}}self}
    pub fn close_remaining(mut self)->Self{
        if let Some(mut owner)=self.owner.take(){if let Some(retired)=owner.retired.take(){match retired.close_retaining(){Ok(closed)=>self.actual_closed_descriptors+=closed.actual_closed_descriptors(),Err(failure)=>self.close=Some(failure)}}}
        else if let Some(close)=self.close.take(){self.close=Some(close.close_remaining());}self
    }
}
impl Drop for OriginalUnixCasCollectionFailure<'_>{fn drop(&mut self){if let Some(owner)=self.owner.take(){let _=Box::leak(Box::new(owner));}if let Some(close)=self.close.take(){let _=Box::leak(Box::new(close));}}}
/// Success still owns the same live Journal/token and original descriptors.
/// The completed CID set is not exposed as a native issuer.
pub struct CollectedOriginalUnixSnapshot<'n>{
    pub(super) retired:Option<super::source_retirement::RetiredOriginalUnixSnapshot<'n>>,
    pending:std::collections::BTreeMap<ContentId,PendingDisposal>,
}
impl<'n> super::source_retirement::RetiredOriginalUnixSnapshot<'n>{
    pub fn collect_unprotected_original_cas(self)->std::result::Result<CollectedOriginalUnixSnapshot<'n>,OriginalUnixCasCollectionFailure<'n>>{
        let mut owner=CollectedOriginalUnixSnapshot{retired:Some(self),pending:std::collections::BTreeMap::new()};
        match owner.collect_remaining(){Ok(())=>Ok(owner),Err(error)=>Err(OriginalUnixCasCollectionFailure{error,later_errors:Vec::new(),owner:Some(owner),close:None,actual_closed_descriptors:0})}
    }
}
fn protected(connection:&rusqlite::Connection,content:&ContentId)->Result<bool>{
    let view=JournalReadView{connection,dav_read_charge_cache:None};
    view.require_cas_access(content)?;
    if view.gc_protected(content)?{return Ok(true);}
    let fenced:bool=connection.query_row("SELECT EXISTS(SELECT 1 FROM main.gc_marks m LEFT JOIN main.gc_invalidations i USING(mark_id) LEFT JOIN main.gc_cancellations c USING(mark_id) WHERE m.content_id=?1 AND i.mark_id IS NULL AND c.mark_id IS NULL) OR EXISTS(SELECT 1 FROM main.gc_executions WHERE content_id=?1)",[content.as_str()],|r|r.get(0))?;
    Ok(fenced)
}
impl<'n> CollectedOriginalUnixSnapshot<'n>{
    fn collect_remaining(&mut self)->Result<()>{
        let retired=self.retired.as_mut().ok_or(invalid("same actual retired owner absent"))?;
        let record=retired.record.clone();
        let prepared=retired.prepared.as_mut().ok_or(invalid("same actual source preparation absent"))?;
        let budget=prepared.budget.as_ref().ok_or(invalid("original CAS disposal meter absent"))?;
        let pruning=prepared.pruning.as_mut().ok_or(invalid("same actual pruning terminal absent"))?;
        let original=pruning.original.as_mut().ok_or(invalid("same actual disposal Journal absent"))?;
        let history=pruning.history.as_mut().ok_or(invalid("same actual disposal member graph absent"))?;
        let source=prepared.exact.as_ref().ok_or(invalid("same exact source audit absent"))?;
        let ids=source.source.owners()[source.ordinal].objects().iter().filter(|object|object.kind().is_cas_object()).map(|object|object.content_id().clone()).collect::<std::collections::BTreeSet<_>>();
        budget.with_scope(||->Result<()>{
            for content in ids{
                budget.check()?;
                if self.pending.get(&content).is_some_and(|p|p.complete){continue;}
                if let Some(completion) = original.recovery.as_ref().and_then(|prefix| prefix.completed.get(&content)) {
                    if completion.retirement != record.digest()? || protected(&original.journal.as_ref().ok_or(invalid("actual disposal Journal closed"))?.connection, &content)? { return Err(invalid("recovered completed CAS protection differs")); }
                    let mut intent = completion.clone();
                    intent.stage = "intent".into();
                    self.pending.insert(content, PendingDisposal { intent, completion: None, complete: true });
                    continue;
                }
                if !self.pending.contains_key(&content){
                    original.verify_rows()?;
                    let connection=&original.journal.as_ref().ok_or(invalid("actual disposal Journal closed"))?.connection;
                    if protected(connection,&content)?{continue;}
                    let member=history.disposal_members_mut().get(&content).ok_or(invalid("actual original CAS capability absent"))?;
                    let key=member.original_key()?;let parent=member.parent_key()?;
                    let intent=DisposalRecord{version:1,retirement:record.digest()?,content:content.clone(),bytes:u32::try_from(member.original_bytes()?).map_err(|_|invalid("original CAS length overflow"))?,
                        original:(key.device,key.inode,key.uid),parent:(parent.device,parent.inode,parent.uid),stage:"intent".into()};
                    let key = vec![intent.retirement.to_string(), content.to_string(), "intent".into()];
                    let columns = evidence::disposal_columns(&intent)?;
                    if let Some(prior) = original.expected.iter().find(|row| {
                        row.table() == "unix_original_cas_disposals" && row.primary_key() == key
                    }) {
                        // The live member must match every persisted field, including both inode keys.
                        // The reopened Journal already audited the step and the exact retirement request.
                        if prior.columns() != columns || original.recovery.is_none() {
                            return Err(invalid("prior CAS intent differs from recovered original"));
                        }
                    } else {
                        let mut effects = Rows::new();
                        effects.insert(("unix_original_cas_disposals".into(), key), columns);
                        original.append_original_maintenance(&record, "gc_intent", effects, None, budget)?;
                    }
                    self.pending.insert(content.clone(),PendingDisposal{intent,completion:None,complete:false});
                }
                let pending=self.pending.get_mut(&content).expect("same pending original effect");
                if pending.completion.is_none(){let mut completion=pending.intent.clone();completion.stage="complete".into();
                    let mut effects=Rows::new();effects.insert(("unix_original_cas_disposals".into(),vec![completion.retirement.to_string(),content.to_string(),"complete".into()]),evidence::disposal_columns(&completion)?);
                    // Both logical rows and actual table/index/WAL/SHM extents
                    // are admitted before any native unlink is attempted.
                    pending.completion=Some(original.prepare_original_maintenance(&record,"gc_complete",effects,None,budget)?);
                }
                let member=history.disposal_members_mut().get_mut(&content).ok_or(invalid("same original CAS capability absent"))?;
                let loan=original.io.as_ref().ok_or(invalid("same original disposal IO absent"))?.session_loan()?;
                let bounds=original.bounds;let space=original.space.clone();let baseline=original.expected.clone();
                let call=local_commit::LocalCall::begin(original.journal.as_mut().ok_or(invalid("same actual disposal Journal absent"))?,bounds)?;
                let native=(||->Result<()>{let connection=&call.journal.connection;
                    let tx=Transaction::new_unchecked(connection,TransactionBehavior::Immediate)?;
                    let view=JournalReadView{connection,dav_read_charge_cache:None};
                    if view.audit_original_provenance_capacity(&space,bounds.max_entries,bounds.capacity)?.rows!=baseline || protected(connection,&content)?{return Err(invalid("CAS disposal complete protection changed before native effect"));}
                    budget.check()?;
                    if member.original_was_unlinked(){member.finish_unlinked(&loan)?;}else if member.unlink_was_attempted(){return Err(invalid("uncertain original unlink cannot target a later slot"));}else{member.unlink_original(&loan)?;}
                    if !member.parent_was_synced(){return Err(invalid("actual original CAS parent sync absent"));}
                    budget.check()?;tx.commit()?;Ok(())})();
                let native=call.finish(native);drop(loan);
                // Even post-unlink failure retains the actual still-open FD;
                // never write a fictitious completion or repeat the unlink.
                native?;
                let completion=pending.completion.as_ref().expect("preadmitted exact completion retained").clone();
                let result=original.write_original_maintenance(completion.clone(),budget);
                // A post-commit cleanup error cannot lose the same prepared
                // transition or claim a fresh budget on its retry.
                if original.expected==completion.predicted_rows{pending.complete=true;pending.completion=None;}
                result?;
                if !pending.complete{return Err(invalid("actual complete disposal prefix was not committed"));}
            }Ok(())
        })
    }
    pub fn completed_content_ids(&self)->Vec<ContentId>{self.pending.iter().filter(|(_,p)|p.complete).map(|(id,_)|id.clone()).collect()}
    pub fn close_retaining(mut self)->std::result::Result<super::snapshot_pruning::ClosedOriginalUnixSnapshotPruning,super::snapshot_pruning::OriginalUnixSnapshotPruningFailure<'n>>{
        self.retired.take().expect("same actual retired owner").close_retaining()
    }
    pub fn into_same_original(mut self)->(OriginalUnixRestoredJournal<'n>,OriginalUnixHistoryRetention<'n>,Vec<ContentId>,crate::OriginalStorageControlBudget){
        let completed=self.completed_content_ids();let mut retired=self.retired.take().expect("same actual retired owner");
        let mut prepared=retired.prepared.take().expect("same actual preparation");let mut pruning=prepared.pruning.take().expect("same actual pruning");
        let mut original=pruning.original.take().expect("same actual Journal");
        original.recovery=None;
        (original,pruning.history.take().expect("same actual token"),completed,prepared.budget.take().expect("same original maintenance budget"))
    }
}
impl Drop for CollectedOriginalUnixSnapshot<'_>{fn drop(&mut self){if let Some(retired)=self.retired.take(){let _=Box::leak(Box::new(retired));}}}


impl OriginalUnixRestoredJournal<'_>{
    pub fn original_maintenance_boundary(&mut self)->Result<evidence::OriginalUnixMaintenanceBoundary>{
        self.check_execution()?;
        if !self.expected.iter().any(|row| matches!(row.table(), "unix_original_maintenance_steps" | "native_history_hold_retirements" | "unix_original_cas_disposals")) {
            return Ok(evidence::OriginalUnixMaintenanceBoundary::default());
        }
        evidence::boundary(&self.journal.as_ref().ok_or(invalid("maintenance actual Journal absent"))?.connection)
    }
    pub fn original_maintenance_first_rows(&mut self,from:u32,to:u32)->Result<ContentId>{
        self.verify_rows()?;let steps=evidence::steps(&self.journal.as_ref().ok_or(invalid("maintenance actual Journal absent"))?.connection,from,to)?;
        Ok(steps[0].transition.before_rows.clone())
    }
    pub fn verify_original_maintenance_lineage(&mut self,previous:&evidence::OriginalUnixMaintenanceBoundary,current:&evidence::OriginalUnixMaintenanceBoundary,
        previous_rows:&ContentId,current_rows:&ContentId,owner_generation:u32,owner_record:&ContentId)->Result<()>{
        self.verify_rows()?;let connection=&self.journal.as_ref().ok_or(invalid("maintenance actual Journal absent"))?.connection;
        evidence::audit(connection)?;let steps=evidence::steps(connection,previous.revision,current.revision)?;
        let mut endpoint=previous_rows.clone();let mut head=previous.head.clone();
        for step in steps{if step.previous!=head || step.transition.before_rows!=endpoint || step.generation!=owner_generation || &step.generation_record!=owner_record{return Err(invalid("maintenance exact native-generation lineage differs"));}
            endpoint=step.after_rows()?;head=Some(step.digest()?);}
        if &endpoint!=current_rows||head!=current.head{return Err(invalid("maintenance full-row native-generation endpoint differs"));}Ok(())
    }
    pub fn verify_original_completed_disposal(&mut self,content:&ContentId,bytes:u64,original:(u64,u64,u32),parent:(u64,u64,u32),generation:u32,owner_record:&ContentId,from:u32,to:u32)->Result<()>{
        self.verify_rows()?;let connection=&self.journal.as_ref().ok_or(invalid("completed disposal actual Journal absent"))?.connection;evidence::audit(connection)?;
        let steps=evidence::steps(connection,from,to)?;let mut matches=0usize;
        let mut q=connection.prepare("SELECT record_json FROM main.unix_original_cas_disposals WHERE content_id=?1 AND stage='complete' ORDER BY retirement_hash LIMIT 513")?;
        for value in q.query_map([content.as_str()],|r|r.get::<_,String>(0))?{let record:DisposalRecord=serde_json::from_str(&value?)?;
            if record.original==original&&record.parent==parent&&u64::from(record.bytes)==bytes&&steps.iter().any(|step|step.action=="gc_complete"&&step.retirement==record.retirement&&step.generation==generation&&&step.generation_record==owner_record){matches+=1;}}
        if matches!=1{return Err(invalid("exact original predecessor CAS disposal evidence absent"));}Ok(())
    }
}

//! Dedicated v6 recovery. Decoded descriptions only select candidate graphs;
//! both original writer locks and CAS ownership precede actual inode selection.
use super::*;

pub(in crate::unix_node_archive::reacquire) struct CompactPlanOnly {
    pub(super) plan: Plan,
    pub(super) bytes: Vec<u8>,
}
pub(in crate::unix_node_archive::reacquire) struct PendingCompactDescription {
    plan: Plan,
    plan_bytes: Vec<u8>,
    ready: Vec<u8>,
    completed: usize,
    native_index: usize,
}

impl<'a,'n> ReacquiredOriginalUnixNode<'a,'n> {
    pub(in crate::unix_node_archive::reacquire) fn has_original_compact_plan(&self) -> Result<bool> {
        Ok(self.root(true).observed_child_names(budget::MAX_OBJECTS)?.contains(
            &group_slot(self.record.generation,self.record.turns,"plan").parts.join("/")))
    }

    pub(in crate::unix_node_archive::reacquire) fn load_pending_compact(&mut self, request:&ContentId,
        limits:&sync_extend_core_model::limits::LocalLimits) -> Result<()> {
        limits.validate()?;
        let slot=group_slot(self.record.generation,self.record.turns,"plan");
        let file=self.root(true).observe_file(slot.name(),Kind::Plan.maximum_bytes(),true)?;
        self.observed.insert(slot.clone(),file);
        let bytes=read_observed(&self.observed[&slot],self.execution_deadline)?;
        let p=plan(self.archive,&bytes)?;
        if p.request!=*request || p.predecessor!=self.record_digest || !equal(&p.before,&self.record)?
            || p.bounds!=caller_bounds(self.inspection,self.bounds,limits)?
            || self.record.pending_forwarded.is_some() || self.pending_forwarded.is_some() {
            return Err(ReconcileError::Invariant("compact pending exact signed predecessor/request/caller"));
        }
        let offered=p.additional.iter().filter(|o|o.role=="work_file").try_fold(0u64,|n,o|n.checked_add(o.bytes))
            .ok_or(ReconcileError::ResourceLimit("compact pending offered bytes overflow"))?;
        self.reserve_compact_group(&p,&bytes,&p.sql,offered,limits)?;
        let ready_slot=group_slot(p.before.generation,p.before.turns,"ready");
        let file=match self.root(true).observe_file(ready_slot.name(),Kind::Ready.maximum_bytes(),true) {
            Ok(file)=>file,
            Err(error) if error.kind()==std::io::ErrorKind::NotFound=>{
                self.record.objects.push(description_object(&slot,"original_compact_plan",&self.observed[&slot],&bytes)?);
                self.original_compact_plan_only=Some(CompactPlanOnly{plan:p,bytes});return Ok(());
            },
            Err(error)=>return Err(error.into()),
        };
        self.observed.insert(ready_slot.clone(),file);
        let ready_bytes=read_observed(&self.observed[&ready_slot],self.execution_deadline)?;
        let recipe=ready(self.archive,&p,&bytes,&ready_bytes,||self.check_execution())?;
        self.record=recipe.frontier(0,||self.check_execution())?.0;
        self.record.objects.push(description_object(&ready_slot,"original_compact_ready",&self.observed[&ready_slot],&ready_bytes)?);
        self.original_compact=Some(PendingCompactDescription{plan:p,plan_bytes:bytes,ready:ready_bytes,completed:0,native_index:0});
        Ok(())
    }

    pub(in crate::unix_node_archive::reacquire) fn select_pending_compact_graph(&mut self) -> Result<()> {
        if let Some(saved)=self.original_compact_plan_only.as_ref() {
            let mut expected=saved.plan.listings.clone();
            let root=expected.iter_mut().find(|l|l.data && l.parent.is_empty()).unwrap();
            root.children.push(group_slot(saved.plan.before.generation,saved.plan.before.turns,"plan").name().into());
            root.children.sort();
            if expected!=self.durable_original_listings()? {
                return Err(ReconcileError::Invariant("compact plan-only requires all original before inventory/absences; raw staging unsupported"));
            }
        }
        let Some(mut pending)=self.original_compact.take() else {return Ok(());};
        let result=(|| -> Result<()> {
            let p=&pending.plan;let g=p.before.generation;let first=p.before.turns;
            let recipe=ready(self.archive,p,&pending.plan_bytes,&pending.ready,||self.check_execution())?;
            let ready_slot=group_slot(g,first,"ready");
            let ready_object=description_object(&ready_slot,"original_compact_ready",&self.observed[&ready_slot],&pending.ready)?;
            let mut metadata=vec![ready_object.clone()];let mut incomplete=None;
            for i in 0..p.sql.operations() {
                self.check_execution()?;
                let mut found=[false;4];
                for (part,(suffix,role,maximum)) in [("native","original_compact_native",8192),
                    ("intent","original_compact_intent",4096),("ordered","ordered_receipt",65536),
                    ("progress","original_compact_progress",8192)].into_iter().enumerate() {
                    let path=step_slot(g,first+i as u32,suffix);
                    let file=match self.root(true).observe_file(path.name(),maximum,true) {
                        Ok(file)=>file,Err(error) if error.kind()==std::io::ErrorKind::NotFound=>continue,
                        Err(error)=>return Err(error.into()),
                    };
                    self.observed.insert(path.clone(),file);found[part]=true;
                    let bytes=read_observed(&self.observed[&path],self.execution_deadline)?;
                    if suffix=="native" {
                        let n:NativeMetadata=decode(self.archive,Kind::Native,&bytes)?.metadata()?;
                        let (graph,_)=recipe.frontier(i+1,||self.check_execution())?;
                        if n.domain!=Kind::Native.domain() || n.request!=p.request || n.plan!=ContentId::hash(&pending.plan_bytes)
                            || n.ready!=ContentId::hash(&pending.ready) || n.index!=i as u32 || n.before!=*p.sql.rows(i)?
                            || n.after!=*p.sql.rows(i+1)? || n.graph!=digest(&graph)?
                            || n.ready_member!=member_identity(&ready_object)? {
                            return Err(ReconcileError::Invariant("compact pending exact native/ready actual inode evidence"));
                        }
                    }
                    if suffix=="ordered" {
                        let receipt:sync_extend_journal::OriginalUnixTransitionRecord=serde_json::from_slice(&bytes)?;
                        if incomplete.is_some() || !found[0] || !found[1] || receipt.turn!=p.sql.first_turn()+i as u32
                            || receipt.before!=*p.sql.rows(i)? || receipt.after!=*p.sql.rows(i+1)?
                            || receipt.keys.as_slice()!=p.sql.keys().as_slice() {
                            return Err(ReconcileError::Invariant("compact pending occupied/noncontiguous ordered prefix"));
                        }
                    }
                    if suffix=="progress" {
                        let progress:ProgressMetadata=decode(self.archive,Kind::Progress,&bytes)?.metadata()?;
                        let receipt_slot=step_slot(g,first+i as u32,"ordered");
                        let receipt_bytes=self.held_metadata_bytes(&receipt_slot,65536)?;
                        let receipt=self.prefix_metadata_object(&receipt_slot,"ordered_receipt",&receipt_bytes)?;
                        let native=self.held_metadata_bytes(&step_slot(g,first+i as u32,"native"),8192)?;
                        if !found[2] || progress.domain!=Kind::Progress.domain() || progress.request!=p.request
                            || progress.plan!=ContentId::hash(&pending.plan_bytes) || progress.ready!=ContentId::hash(&pending.ready)
                            || progress.native!=ContentId::hash(&native) || progress.index!=i as u32
                            || progress.receipt!=member_identity(&receipt)? {
                            return Err(ReconcileError::Invariant("compact progress requires exact signed original ordered creator ACK"));
                        }
                    }
                    metadata.push(description_object(&path,role,&self.observed[&path],&bytes)?);
                }
                if found[2]!=found[3] {
                    return Err(ReconcileError::Invariant("compact occupied ordered/progress gap unsupported; bytes cannot confer creator"));
                }
                if !found[2] {
                    if incomplete.is_none() {incomplete=Some(i);}
                    else if found[0] || found[1] {return Err(ReconcileError::Invariant("compact future native/intent before predecessor ACK"));}
                    if found[1] && !found[0] {return Err(ReconcileError::Invariant("compact intent without native completion"));}
                }
            }
            let k=incomplete.ok_or(ReconcileError::Invariant("compact all ordered without final closed generation unsupported"))?;
            let actual_listings=self.durable_original_listings()?;let mut candidates=Vec::new();
            let graphs=[recipe.frontier(k,||self.check_execution())?.0,recipe.frontier(k+1,||self.check_execution())?.0];
            for graph_index in [k,k+1] {
                let graph=&graphs[graph_index-k];
                let (_,mut expected)=recipe.frontier(graph_index,||self.check_execution())?;
                let root=expected.iter_mut().find(|l|l.data && l.parent.is_empty()).unwrap();
                root.children.extend(metadata.iter().map(|o|o.path.clone()));root.children.sort();
                if expected!=actual_listings {continue;}
                let mut same=true;
                for object in graph.objects.iter().filter(|o|!o.role.ends_with("_directory") && !o.role.ends_with("_lock")) {
                    self.check_execution()?;let path=slot(object)?;
                    if !self.observed.contains_key(&path) {
                        let maximum=graphs.iter().flat_map(|g|&g.objects).filter(|o|slot(o).ok().as_ref()==Some(&path))
                            .map(|o|o.bytes).max().unwrap_or(0);
                        let maximum=usize::try_from(maximum).map_err(|_|ReconcileError::ResourceLimit("compact finite actual observed bytes"))?.max(1);
                        let file=if path.parts.len()==1 {self.root(path.data).observe_file(path.name(),maximum,path.data)?}
                            else {self.directories[&path.parent()].observe_file(path.name(),maximum,path.data)?};
                        self.observed.insert(path.clone(),file);
                    }
                    let file=&self.observed[&path];let content=read_observed(file,self.execution_deadline)?;
                    let captured=crate::filesystem::portable_metadata_from_capture(file.metadata()?)?;
                    if file.key()?!=object.original.described() || file.parent_key()?!=object.parent.described()
                        || file.bytes()?!=object.bytes || object.digest.as_ref()!=Some(&ContentId::hash(&content))
                        || object.projected_metadata.as_ref().is_some_and(|m|!m.matches_observed(&captured)) {same=false;}
                }
                if same {candidates.push(graph_index);}
            }
            if candidates.len()!=1 {return Err(ReconcileError::Invariant("compact unique complete actual G[k]/G[k+1] required"));}
            let native_index=candidates[0];
            if native_index==k && self.observed.contains_key(&step_slot(g,first+k as u32,"native")) {
                return Err(ReconcileError::Invariant("compact completion cannot match actual before graph"));
            }
            self.record=graphs[native_index-k].clone();self.record.objects.extend(metadata);
            pending.completed=k;pending.native_index=native_index;Ok(())
        })();
        self.original_compact=Some(pending);result
    }

    pub(in crate::unix_node_archive::reacquire) fn compact_recovery_description(&self)
        -> Result<(OriginalUnixCompactPrefixDescription,usize)> {
        let p=self.original_compact.as_ref().ok_or(ReconcileError::Invariant("compact pending description absent"))?;
        Ok((OriginalUnixCompactPrefixDescription::decode(decode(self.archive,Kind::Plan,&p.plan_bytes)?.sql())?,p.completed))
    }

    pub(in crate::unix_node_archive::reacquire) fn verify_pending_compact_base(&mut self) -> Result<()> {
        self.verify_original_graph()?;
        require_current_generation(self.root(true),self.record.generation,self.execution_deadline)?;
        let pending=self.original_compact.as_ref().ok_or(ReconcileError::Invariant("compact pending actual group absent"))?;
        let p=&pending.plan;let recipe=ready(self.archive,p,&pending.plan_bytes,&pending.ready,||self.check_execution())?;
        self.verify_compact_listings(p,&recipe,pending.native_index)?;
        if !equal(&native_graph(&self.record,p),&recipe.frontier(pending.native_index,||self.check_execution())?.0)? {
            return Err(ReconcileError::Invariant("compact pending complete actual graph differs"));
        }
        let device=self.original_compact_journal.as_mut().ok_or(ReconcileError::Invariant("compact pending actual SQL owner absent"))?.device()?;
        if self.original_compact_journal.as_mut().unwrap().is_after()?
            && (pending.native_index!=pending.completed+1 || !self.observed.contains_key(&step_slot(
                p.before.generation,p.before.turns+pending.completed as u32,"native"))) {
            return Err(ReconcileError::Invariant("compact SQLafter requires signed native completion and actual whole after graph"));
        }
        self.require_held_original_approvals(p.sql.envelope(),&device)?;
        if let Some(source)=&self.record.source {
            let image=super::super::super::super::super::plan::hash_until(self.archive.journal_bytes()?,self.execution_deadline)?;
            self.original_compact_journal.as_mut().unwrap().verify_archive_source(source,&image)?;
        } else {self.verify_adopted_baseline(self.inspection)?;}
        let inputs=super::super::super::super::metadata::ordered_inputs(self.archive,&p.before,
            &|slot,maximum|self.held_metadata_bytes(slot,maximum),self.execution_deadline)?;
        for (record,intent) in inputs {self.original_compact_journal.as_mut().unwrap().verify_transition_input(&record,&intent)?;}
        for i in 0..pending.completed {
            let turn=p.before.turns+i as u32;
            let bytes=self.held_metadata_bytes(&step_slot(p.before.generation,turn,"ordered"),65536)?;
            let receipt=serde_json::from_slice(&bytes)?;
            verify_compact_lineage(self.archive,&self.record,&p.before,&self.record_digest,&receipt,turn,
                &|slot,maximum|self.held_metadata_bytes(slot,maximum),&||self.check_execution())?;
            let intent=self.held_metadata_bytes(&step_slot(p.before.generation,turn,"intent"),4096)?;
            self.original_compact_journal.as_mut().unwrap().verify_transition_input(&receipt,&intent)?;
        }
        self.manifest=p.sql.manifest(pending.native_index)?;
        self.observe_forwarded_native()?;self.original_compact_journal.as_mut().unwrap().verify()?;self.check_execution()
    }

    pub(in crate::unix_node_archive::reacquire) fn resume_pending_compact(mut self,
        limits:&sync_extend_core_model::limits::LocalLimits)
        -> std::result::Result<super::super::super::super::original::ClosedOriginalUnixPage,UnixGenerationReacquireFailure<'a,'n>> {
        let resumed=(|| -> Result<_> {
            self.verify_pending_compact_base()?;
            let mut pending=self.original_compact.take().ok_or(ReconcileError::Invariant("compact same pending group absent"))?;
            let result=(|| -> Result<_> {
                let p=&pending.plan;let i=pending.completed;let first=p.before.turns;let g=p.before.generation;
                let recipe=ready(self.archive,p,&pending.plan_bytes,&pending.ready,||self.check_execution())?;
                let stage=slot_checked(&p.members[i].staging)?;let target=slot_checked(&p.members[i].target)?;
                let plan_slot=group_slot(g,first,"plan");let ready_slot=group_slot(g,first,"ready");
                let native_slot=step_slot(g,first+i as u32,"native");let intent_slot=step_slot(g,first+i as u32,"intent");
                let receipt_slot=step_slot(g,first+i as u32,"ordered");self.poisoned=true;
                if pending.native_index==i {
                    self.original_compact_journal.as_mut().unwrap().require_before_native()?;
                    if p.members[i].replacing {self.exchange_ready_observed(&target,&stage)?;}
                    else {self.relocate_held(&stage,&target)?;}
                    let metadata:Vec<_>=self.record.objects.iter().filter(|o|p.additional.iter().any(|f|
                        f.role==o.role && f.path==o.path && matches!(o.role.as_str(),"original_compact_ready"|"original_compact_native"
                        |"original_compact_intent"|"original_compact_progress"|"ordered_receipt"))).cloned().collect();
                    self.record=recipe.frontier(i+1,||self.check_execution())?.0;self.record.objects.extend(metadata);
                    pending.native_index=i+1;
                    crate::fault::checkpoint_indexed("unix_original_compact_effect_before_completion",i);
                }
                let deadline=self.execution_deadline.ok_or(ReconcileError::Invariant("compact bounded recovery deadline absent"))?;
                self.sync_compact_member(&target)?;
                if p.members[i].replacing {self.sync_compact_member(&stage)?;}
                self.directories[&stage.parent()].sync_original_until(deadline)?;
                self.sync_compact_member(&ready_slot)?;
                self.manifest=p.sql.manifest(i+1)?;
                self.verify_original_graph()?;self.verify_compact_listings(p,&recipe,i+1)?;self.observe_forwarded_native()?;
                if !self.observed.contains_key(&native_slot) {
                    let n=NativeMetadata{domain:Kind::Native.domain().into(),request:p.request.clone(),plan:ContentId::hash(&pending.plan_bytes),
                        ready:ContentId::hash(&pending.ready),index:i as u32,before:p.sql.rows(i)?.clone(),after:p.sql.rows(i+1)?.clone(),
                        graph:digest(&recipe.frontier(i+1,||self.check_execution())?.0)?,
                        ready_member:member_identity(&self.prefix_metadata_object(&ready_slot,"original_compact_ready",&pending.ready)?)?};
                    let bytes=sign(self.archive,Kind::Native,&n,&[],&[])?;self.create(&native_slot,&bytes)?;
                    self.record.objects.push(self.describe_created(&native_slot,"original_compact_native",&bytes)?);
                }
                let native=self.held_metadata_bytes(&native_slot,8192)?;
                let intent=self.original_compact_journal.as_ref().unwrap().intent_bytes(&p.predecessor,&p.bounds,
                    &pending.plan_bytes,&pending.ready,&native)?;
                if self.observed.contains_key(&intent_slot) {
                    if self.held_metadata_bytes(&intent_slot,4096)?!=intent {return Err(ReconcileError::Invariant("compact exact existing intent required"));}
                } else {self.create(&intent_slot,&intent)?;
                    self.record.objects.push(self.describe_created(&intent_slot,"original_compact_intent",&intent)?);}
                require_current_generation(self.root(true),g,self.execution_deadline)?;self.verify_original_graph()?;
                let device=self.original_compact_journal.as_mut().unwrap().device()?;
                self.require_held_original_approvals(p.sql.envelope(),&device)?;
                let mut journal=self.original_compact_journal.take().unwrap();
                let committed=(|| -> Result<_> {
                    let phase=journal.finish_witnessed_step(self.root(true),&p.predecessor,&p.bounds,
                        self.prefix_actual_member(&plan_slot)?,&pending.plan_bytes,self.prefix_actual_member(&ready_slot)?,&pending.ready,
                        self.prefix_actual_member(&native_slot)?,&native,self.prefix_actual_member(&intent_slot)?,limits.max_storage_entries)?;
                    crate::fault::checkpoint_indexed("unix_original_compact_sqlafter_before_ordered",i);
                    let receipt=phase.receipt_bytes()?.to_vec();self.create(&receipt_slot,&receipt)?;
                    self.record.objects.push(self.describe_created(&receipt_slot,"ordered_receipt",&receipt)?);
                    self.observe_forwarded_native()?;phase.finish(&self.created[&receipt_slot]).map_err(Into::into)
                })();
                let actual=match committed {Ok(value)=>value,Err(error)=>{self.original_compact_journal=Some(journal);return Err(error);}};
                self.record.rows=actual.rows;self.record.root=actual.root;self.record.turns=first+i as u32+1;
                let (journal,prefix)=match journal.into_completed() {Ok(value)=>value,
                    Err((error,journal))=>{self.original_compact_journal=Some(journal);return Err(error.into());}};
                self.journal=Some(journal);
                crate::fault::checkpoint_indexed("unix_original_compact_ordered_before_progress",i);
                self.publish_compact_progress(&prefix,p,&pending.plan_bytes,&pending.ready,&recipe,i,&native)?;
                crate::fault::checkpoint_indexed("unix_original_compact_progress_before_next",i);
                Ok((prefix,i+1))
            })();
            match result {Ok((prefix,next))=>Ok((prefix,pending.plan_bytes,pending.ready,next)),
                Err(error)=>{self.original_compact=Some(pending);Err(error)}}
        })();
        match resumed {Ok((prefix,plan,ready,next))=>PreparedCompactNative{node:Some(self),prefix,plan,ready,limits:limits.clone(),next}.apply(),
            Err(error)=>Err(UnixGenerationReacquireFailure{error,original:Some(self),original_close:None})}
    }
}

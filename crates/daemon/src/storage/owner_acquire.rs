//! Pre-service failures own the actual graph before any executor or listener.
use std::{fmt,sync::Arc};
use sync_extend_platform_fs::LinuxStorageCloseBudget;
use sync_extend_reconcile::{StorageNode,LinuxStorageOwner,LinuxStorageNodeAcquireFailure,
    LinuxStorageNodeCloseFailure,LinuxStorageOwnerFinishFailure,ClosedLinuxStorageNodeLoan,LinuxStorageOwnerTerminal};
#[derive(Debug)]
enum Order{Operation(usize),Acquisition,Node,Owner}
pub(crate) struct RetainedPreServiceStorage{
    order:Vec<Order>,errors:Vec<Box<dyn std::error::Error>>,
    node:Option<StorageNode>,acquisition:Option<LinuxStorageNodeAcquireFailure>,
    node_failure:Option<LinuxStorageNodeCloseFailure>,owner:Option<Arc<LinuxStorageOwner>>,
    owner_failure:Option<LinuxStorageOwnerFinishFailure>,node_closed:Option<ClosedLinuxStorageNodeLoan>,
    owner_closed:Option<LinuxStorageOwnerTerminal>,acquiring_thread:std::thread::ThreadId,
    budget:LinuxStorageCloseBudget,
}
impl RetainedPreServiceStorage{
    fn new(owner:Arc<LinuxStorageOwner>,budget:LinuxStorageCloseBudget)->Self{Self{
        order:Vec::new(),errors:Vec::new(),node:None,acquisition:None,node_failure:None,owner:Some(owner),
        owner_failure:None,node_closed:None,owner_closed:None,acquiring_thread:std::thread::current().id(),budget,
    }}
    pub(crate) fn owner_refused(error:Box<dyn std::error::Error>,owner:LinuxStorageOwner,budget:LinuxStorageCloseBudget)->Self{
        let mut failure=Self::new(Arc::new(owner),budget);failure.note(error);failure
    }
    pub(crate) fn node_refused(acquisition:LinuxStorageNodeAcquireFailure,owner:Arc<LinuxStorageOwner>,budget:LinuxStorageCloseBudget)->Self{
        let mut failure=Self::new(owner,budget);failure.order.push(Order::Acquisition);failure.acquisition=Some(acquisition);failure
    }
    pub(crate) fn runtime_refused(error:std::io::Error,node:StorageNode,owner:Arc<LinuxStorageOwner>,budget:LinuxStorageCloseBudget)->Self{
        let mut failure=Self::new(owner,budget);failure.node=Some(node);failure.note(error.into());failure
    }
    /// Normal operator actions use the same original graph and parent deadline
    /// as service acquisition. An operation error always precedes close errors.
    pub(crate) fn finish_operation<T>(result:Result<T,Box<dyn std::error::Error>>,node:StorageNode,
        owner:Arc<LinuxStorageOwner>,budget:LinuxStorageCloseBudget)->Result<(T,ClosedLinuxStorageNodeLoan,LinuxStorageOwnerTerminal),Self>{
        let mut terminal=Self::new(owner,budget);terminal.node=Some(node);
        let value=match result{Ok(value)=>Some(value),Err(error)=>{terminal.note(error);None}};
        terminal=terminal.close_remaining(budget);
        if terminal.order.is_empty() && !terminal.has_retained_originals(){
            if let (Some(value),Some(node),Some(owner))=(value,terminal.node_closed.take(),terminal.owner_closed.take()){
                return Ok((value,node,owner));
            }
            terminal.note("actual operator node and owner terminals absent".into());
        }
        Err(terminal)
    }
    pub(crate) fn note(&mut self,error:Box<dyn std::error::Error>){self.order.push(Order::Operation(self.errors.len()));self.errors.push(error)}
    pub(crate) fn first_error(&self)->&(dyn std::error::Error+'static){match self.order.first().expect("pre-service first failure"){
        Order::Operation(index)=>self.errors[*index].as_ref(),
        Order::Acquisition=>self.acquisition.as_ref().expect("same partial acquisition").first_error(),
        Order::Node=>self.node_failure.as_ref().expect("same node failure").first_error(),
        Order::Owner=>self.owner_failure.as_ref().expect("same owner failure").first_error(),
    }}
    pub(crate) fn has_retained_originals(&self)->bool{self.node.is_some()||self.owner.is_some()
        ||self.acquisition.as_ref().is_some_and(LinuxStorageNodeAcquireFailure::has_retained_originals)
        ||self.node_failure.as_ref().is_some_and(LinuxStorageNodeCloseFailure::has_retained_originals)
        ||self.owner_failure.as_ref().is_some_and(LinuxStorageOwnerFinishFailure::has_retained_originals)}
    pub(crate) fn close_budget(&self)->LinuxStorageCloseBudget{self.budget}
    pub(crate) fn owner_failure(&self)->Option<&LinuxStorageOwnerFinishFailure>{self.owner_failure.as_ref()}
    pub(crate) fn acquisition_failure(&self)->Option<&LinuxStorageNodeAcquireFailure>{self.acquisition.as_ref()}
    pub(crate) fn close_remaining(mut self,parent:LinuxStorageCloseBudget)->Self{
        self.budget=self.budget.tighten(parent);
        if std::thread::current().id()!=self.acquiring_thread{
            self.note("pre-service Storage close must use actual acquiring thread".into());return self;
        }
        if let Some(failure)=self.acquisition.take(){self.acquisition=Some(failure.close_remaining_with_budget(self.budget));}
        if self.acquisition.as_ref().is_some_and(LinuxStorageNodeAcquireFailure::has_retained_originals){return self}
        if self.budget.remaining().is_zero() && self.node.is_some(){
            self.note("original pre-service close budget exhausted with actual node retained".into());return self;
        }
        if let Some(failure)=self.node_failure.take(){self.node_failure=Some(failure.close_remaining_with_budget(self.budget));}
        else if let Some(node)=self.node.take(){match node.close_linux_storage_owner_loan_retaining_with_budget(self.budget){
            Ok(closed)=>self.node_closed=Some(closed),Err(failure)=>{self.order.push(Order::Node);self.node_failure=Some(failure)}
        }}
        if self.node_failure.as_ref().is_some_and(LinuxStorageNodeCloseFailure::has_retained_originals){return self}
        if let Some(failure)=self.owner_failure.take(){self.owner_failure=Some(failure.close_remaining_with_budget(self.budget));}
        else if let Some(owner)=self.owner.take(){
            let owner=match Arc::try_unwrap(owner){Ok(owner)=>owner,Err(owner)=>{
                self.owner=Some(owner);self.note("same acquired pre-service owner still has original child loans".into());return self;
            }};
            match owner.finish_terminal_retaining(self.budget){Ok(closed)=>self.owner_closed=Some(closed),Err(failure)=>{self.order.push(Order::Owner);self.owner_failure=Some(failure)}}
        }
        self
    }
    fn ordered_errors(&self)->Vec<String>{
        let mut errors=Vec::new();
        for stage in &self.order{
            let (first,later):(&(dyn std::error::Error+'static),&[sync_extend_reconcile::ReconcileError])=match stage{
                Order::Operation(index)=>(self.errors[*index].as_ref(),&[]),
                Order::Acquisition=>{let failure=self.acquisition.as_ref().expect("same acquisition");(failure.first_error(),failure.later_errors())},
                Order::Node=>{let failure=self.node_failure.as_ref().expect("same node");(failure.first_error(),failure.later_errors())},
                Order::Owner=>{let failure=self.owner_failure.as_ref().expect("same owner");(failure.first_error(),failure.later_errors())},
            };
            errors.push(first.to_string().chars().take(1024).collect());
            for error in later.iter().take(64){errors.push(error.to_string().chars().take(1024).collect());}
            if errors.len()>=64{errors.truncate(64);break;}
        }
        errors
    }
    pub(crate) fn report(&self)->serde_json::Value{serde_json::json!({
        "acquired_storage_service":"pre_service_failed","first_error":self.first_error().to_string().chars().take(1024).collect::<String>(),
        "ordered_errors":self.ordered_errors(),
        "ordered_failure_stages":self.order.iter().take(64).map(|stage|match stage{Order::Operation(_)=>"operation",Order::Acquisition=>"node_acquisition",Order::Node=>"node",Order::Owner=>"owner"}).collect::<Vec<_>>(),
        "same_original_graph_retained":self.has_retained_originals(),"actual_acquiring_thread":format!("{:?}",self.acquiring_thread),
        "actual_node_control_closed_prefix":self.node_closed.is_some()||self.node_failure.as_ref().is_some_and(|failure|!failure.has_retained_originals()&&failure.actual_control_prefix_recorded()),
        "actual_outer_owner_closed_prefix":self.owner_closed.is_some()||self.owner_failure.as_ref().is_some_and(LinuxStorageOwnerFinishFailure::actual_all_original_resources_closed),
        "partial_acquisition_stage":self.acquisition.as_ref().map(LinuxStorageNodeAcquireFailure::stage),
        "executor_created":false,"listener_created":false,"successful_terminal":false,"sealed_install_authority":false,
    })}
}
impl fmt::Debug for RetainedPreServiceStorage{fn fmt(&self,out:&mut fmt::Formatter<'_>)->fmt::Result{out.debug_struct("RetainedPreServiceStorage")
    .field("order",&self.order).field("errors",&self.errors).field("acquisition",&self.acquisition)
    .field("node_failure",&self.node_failure).field("owner_failure",&self.owner_failure).field("retained",&self.has_retained_originals()).finish()}}
impl fmt::Display for RetainedPreServiceStorage{fn fmt(&self,out:&mut fmt::Formatter<'_>)->fmt::Result{fmt::Display::fmt(self.first_error(),out)}}
impl std::error::Error for RetainedPreServiceStorage{fn source(&self)->Option<&(dyn std::error::Error+'static)>{Some(self.first_error())}}
impl Drop for RetainedPreServiceStorage{fn drop(&mut self){if self.has_retained_originals(){
    let _=Box::leak(Box::new((self.node.take(),self.acquisition.take(),self.node_failure.take(),self.owner.take(),self.owner_failure.take())));
}}}

/// Output refusal keeps both actual successful native terminals.
pub(crate) struct ClosedOwnerActionOutputFailure{
    error:Box<dyn std::error::Error>,_node:ClosedLinuxStorageNodeLoan,owner:LinuxStorageOwnerTerminal,
}
impl ClosedOwnerActionOutputFailure{
    pub(crate) fn new(error:Box<dyn std::error::Error>,node:ClosedLinuxStorageNodeLoan,owner:LinuxStorageOwnerTerminal)->Self{
        Self{error,_node:node,owner}
    }
    pub(crate) fn report(&self)->serde_json::Value{serde_json::json!({
        "storage_owner_action":"output_failed","first_error":self.error.to_string(),
        "actual_node_control_closed_prefix":true,"actual_outer_owner_closed_prefix":self.owner.observation(),
        "same_original_graph_retained":false,"successful_terminal":false,
    })}
}
impl fmt::Debug for ClosedOwnerActionOutputFailure{fn fmt(&self,out:&mut fmt::Formatter<'_>)->fmt::Result{
    out.debug_struct("ClosedOwnerActionOutputFailure").field("error",&self.error).finish()
}}
impl fmt::Display for ClosedOwnerActionOutputFailure{fn fmt(&self,out:&mut fmt::Formatter<'_>)->fmt::Result{fmt::Display::fmt(&self.error,out)}}
impl std::error::Error for ClosedOwnerActionOutputFailure{fn source(&self)->Option<&(dyn std::error::Error+'static)>{Some(self.error.as_ref())}}

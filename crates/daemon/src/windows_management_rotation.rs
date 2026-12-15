//! Stopped same-owner management token rotation. The management JSON replace
//! alone commits; the new private token and a prepared evidence file precede it.
use super::*;
use sync_extend_platform_fs::{WindowsProtectedArtifactParent, WindowsProtectedArtifactCreator,
    SealedWindowsProtectedArtifact, WindowsPrivateConfigReplacement};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenRequest { format_version: u32, action: String, binding: Binding }
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RotationProof {
    format_version: u32,
    scope: String,
    binding: Binding,
    before_management: Vec<u8>,
    after_management: Vec<u8>,
    token_key: [String; 2],
    token_parent_key: [String; 2],
    token_ciphertext_digest: ContentId,
}
fn scope(selected: &Selected) -> Result<()> {
    // The completed relocation receipt pins both credential paths and digests.
    if selected.relocation_terminal.is_some() {
        return Err("credential rotation would invalidate the completed configuration relocation receipt".into());
    }
    if selected.document.listener.exports.len() != 1 || selected.document.spaces.len() != 1 {
        return Err("management rotation currently requires one managed WebDAV export/root".into());
    }
    let management = &selected.files[4]; let token = &selected.files[5];
    if !same_path(management.path().parent().ok_or("management parent required")?,
        token.path().parent().ok_or("token parent required")?) {
        return Err("management and token require one existing private directory".into());
    }
    let document: ManagementConfig = decode_deployment_document(management.bytes(),65536)?;
    if document.token_protection != TokenProtection::WindowsUser ||
        !document.control.as_ref().is_some_and(|policy| policy.status && policy.stop) {
        return Err("retain current-user status and stop authority".into());
    }
    Ok(())
}
fn proof_path(token: &Path) -> Result<PathBuf> {
    let component = token.file_name().and_then(|value| value.to_str()).ok_or("exact rotated token component required")?;
    let suffix = component.strip_prefix("management-token-").and_then(|value| value.strip_suffix(".bin"))
        .ok_or("current token has no prepared rotation proof")?;
    if suffix.len() != 32 || !suffix.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) {
        return Err("exact rotated token component required".into());
    }
    Ok(token.with_file_name(format!("{component}.rotation.json")))
}
pub fn context(root:&Path, deployment:&Path, generation:&str) -> Result<Value> {
    // Strict historical management digest: one rotation per stopped generation.
    let selected=Selected::open(root,deployment,generation,None)?; scope(&selected)?;
    let value=json!({"format_version":1,"scope":"stopped_current_user_management_token_rotation",
        "request":TokenRequest{format_version:1,action:"rotate-management-token".into(),binding:selected.binding()?},
        "owner_stopped":true,"configuration_changed":false,"service_started":false,
        "requires_explicit_restart":true,"plaintext_displayed":false,
        "existing_control_policy_preserved":true,"runtime_authentication_tested":false});
    selected.verify(false)?;
    if serde_json::to_vec(&value)?.len()>32768{return Err("bounded token context exceeded".into());}
    selected.finish(value,false)
}

pub fn apply(root:&Path, deployment:&Path, generation:&str, request:&Path) -> Result<Value> {
    let input=WindowsPrivateConfig::open_under(request,Some(root))?;
    let operation=apply_bytes(root,deployment,generation,input.bytes());
    let input_closed=close_native(input.close_retaining()); let mut value=operation?;
    if !input_closed {
        value["original_resources_closed"]=json!(false);value["original_close_uncertain"]=json!(true);
        value["update_confirmed"]=json!(false);value["requires_configuration_review"]=json!(true);
        if value["management_published"]==true{value["may_have_committed"]=json!(true);}
        if value["first_error"].is_null(){value["first_error"]=json!("request_original_close_uncertain");}
    }
    Ok(value)
}
fn apply_bytes(root:&Path,deployment:&Path,generation:&str,bytes:&[u8])->Result<Value>{
    let request:TokenRequest=serde_json::from_value(decode_deployment_document::<Value>(bytes,32768)?)?;
    if request.format_version!=1 || request.action!="rotate-management-token"{return Err("explicit token rotation request required".into());}
    let selected=Selected::open(root,deployment,generation,None)?;scope(&selected)?;
    if request.binding!=selected.binding()?{return Err("management rotation context is stale".into());}
    let management=&selected.files[4];let old_token=&selected.files[5];
    let before:ManagementConfig=decode_deployment_document(management.bytes(),65536)?;
    let component=format!("management-token-{}.bin",sync_extend_core_model::EntryId::random()?);
    let parent_path=management.path().parent().ok_or("management parent required")?;
    let new_path=parent_path.join(&component);let proof_path=proof_path(&new_path)?;
    let proof_component=proof_path.file_name().and_then(|value|value.to_str()).ok_or("proof component required")?;
    let mut next:Value=decode_deployment_document(management.bytes(),65536)?;
    next["token_file"]=serde_json::to_value(&new_path)?;
    let mut replacement=serde_json::to_vec_pretty(&next)?;replacement.push(b'\n');
    let after:ManagementConfig=decode_deployment_document(&replacement,65536)?;after.validate()?;
    let encrypted=crate::management_credentials::rotated_ciphertext(&before,&after,old_token.bytes())?;
    if encrypted.is_empty() || encrypted.len()>4096{return Err("bounded protected management token required".into());}
    let parent=WindowsProtectedArtifactParent::open_private(parent_path)?;
    let mut token_creator:Option<WindowsProtectedArtifactCreator>=None;
    let mut token_sealed:Option<SealedWindowsProtectedArtifact>=None;
    let mut proof_creator:Option<WindowsProtectedArtifactCreator>=None;
    let mut proof_sealed:Option<SealedWindowsProtectedArtifact>=None;
    let mut publisher:Option<WindowsPrivateConfigReplacement>=None;
    let mut proof_bytes=Vec::new();
    let mut value=json!({"format_version":1,"scope":"stopped_current_user_management_token_rotation",
        "action":"rotate-management-token","owner_stopped":true,"service_started":false,
        "requires_explicit_restart":true,"runtime_authentication_tested":false,"plaintext_displayed":false,
        "configuration_changed":false,"management_replace_attempted":false,"management_published":false,
        "may_have_committed":false,"update_confirmed":false,"new_token_created":false,"new_token":null,
        "new_token_identity":null,"new_token_original_closed":null,"prepared_proof_created":false,
        "prepared_proof":null,"prepared_proof_identity":null,"prepared_proof_original_closed":null,
        "backup":null,"management_stage_custody":null,"management_backup_custody":null,
        "original_close_uncertain":false,"requires_configuration_review":false,"first_error":null,
        "automatic_rollback":false,"webdav_accounts_changed":false,"control_policy_changed":false});
    let mut phase="precreate_verification_failed";
    let operation=(||->Result<()>{
        selected.verify(false)?;parent.verify_original()?;parent.require_absent(&component)?;parent.require_absent(proof_component)?;
        phase="private_token_create_failed";
        token_creator=Some(match parent.create_new(&component){Ok(created)=>created,Err(failure)=>{
            if let Some(partial)=failure.original_created{
                value["new_token_created"]=json!(true);value["new_token"]=json!(new_path);
                value["new_token_identity"]=json!(partial.observed_key().ok().map(identity));
                let terminal=close_native(partial.close_retaining());value["new_token_original_closed"]=json!(terminal);
                if !terminal{value["original_close_uncertain"]=json!(true);}
            }return Err("private token CREATE refused".into());}});
        value["new_token_created"]=json!(true);value["new_token"]=json!(new_path);
        value["new_token_identity"]=json!(identity(token_creator.as_ref().expect("token creator").key()));
        phase="private_token_write_sync_readback_failed";token_creator.as_mut().expect("token creator").write_and_sync(&encrypted)?;
        phase="private_token_seal_failed";
        token_sealed=Some(match token_creator.take().expect("token creator").seal(&encrypted){Ok(sealed)=>sealed,Err(failure)=>{
            token_creator=Some(failure.original_creator);return Err("private token seal refused".into());}});
        phase="private_token_reopen_verification_failed";
        let current=config(&new_path)?;
        let checked=current.bytes()==encrypted && !current.inherited_private_acl() &&
            current.key()==token_sealed.as_ref().expect("sealed token").key() &&
            current.parent_key().ok().zip(parent.key().ok()).is_some_and(|(left,right)|left==right) &&
            crate::management_credentials::verify_rotated_ciphertext(&before,&after,old_token.bytes(),current.bytes()).is_ok();
        let terminal=current.close();if !terminal{value["original_close_uncertain"]=json!(true);}
        if !checked || !terminal{return Err("new token original reopen refused".into());}
        let proof=RotationProof{format_version:1,scope:"prepared_management_rotation_not_commit_receipt".into(),
            binding:selected.binding()?,before_management:management.bytes().into(),after_management:replacement.clone(),
            token_key:identity(token_sealed.as_ref().expect("sealed token").key()),token_parent_key:identity(parent.key()?),
            token_ciphertext_digest:ContentId::hash(&encrypted)};
        proof_bytes=serde_json::to_vec(&proof)?;
        if proof_bytes.len()>32768{return Err("bounded prepared token proof exceeded".into());}
        phase="private_prepared_proof_create_failed";
        proof_creator=Some(match parent.create_new(proof_component){Ok(created)=>created,Err(failure)=>{
            if let Some(partial)=failure.original_created{
                value["prepared_proof_created"]=json!(true);value["prepared_proof"]=json!(proof_path);
                value["prepared_proof_identity"]=json!(partial.observed_key().ok().map(identity));
                let terminal=close_native(partial.close_retaining());value["prepared_proof_original_closed"]=json!(terminal);
                if !terminal{value["original_close_uncertain"]=json!(true);}
            }return Err("private prepared proof CREATE refused".into());}});
        value["prepared_proof_created"]=json!(true);value["prepared_proof"]=json!(proof_path);
        value["prepared_proof_identity"]=json!(identity(proof_creator.as_ref().expect("proof creator").key()));
        phase="private_prepared_proof_write_seal_failed";proof_creator.as_mut().expect("proof creator").write_and_sync(&proof_bytes)?;
        proof_sealed=Some(match proof_creator.take().expect("proof creator").seal(&proof_bytes){Ok(sealed)=>sealed,Err(failure)=>{
            proof_creator=Some(failure.original_creator);return Err("private prepared proof seal refused".into());}});
        selected.verify(false)?;token_sealed.as_ref().expect("sealed token").verify_original(&encrypted)?;
        proof_sealed.as_ref().expect("sealed proof").verify_original(&proof_bytes)?;
        phase="management_pointer_publication_failed";value["management_replace_attempted"]=json!(true);
        publisher=Some(match management.replace(management.bytes(),&replacement){Ok(published)=>published,Err(failure)=>{
            value["may_have_committed"]=json!(failure.may_have_committed);
            if failure.may_have_committed{value["configuration_changed"]=Value::Null;}
            value["original_close_uncertain"]=json!(failure.original_close_uncertain);value["backup"]=json!(failure.backup);
            value["management_stage_custody"]=failure.staged_custody.map_or(Value::Null,|artifact|json!({
                "created_at":artifact.created_at,"identity":artifact.original_key.map(identity),"current_slot_claimed":false,"path_deletion_authorized":false}));
            value["management_backup_custody"]=failure.backup_custody.map_or(Value::Null,|artifact|json!({
                "created_at":artifact.created_at,"identity":artifact.original_key.map(identity),"current_slot_claimed":false,"path_deletion_authorized":false}));
            return Err("single management publication refused".into());}});
        value["management_published"]=json!(true);value["configuration_changed"]=json!(true);value["may_have_committed"]=json!(true);
        let published=publisher.as_ref().expect("publisher");value["backup"]=json!(published.backup());
        let published_key=published.published_key();let backup_key=published.backup_key();
        phase="published_management_verification_failed";
        selected.verify_management_published()?;published.verify()?;
        token_sealed.as_ref().expect("sealed token").verify_original(&encrypted)?;proof_sealed.as_ref().expect("sealed proof").verify_original(&proof_bytes)?;
        if !close_native(publisher.take().expect("publisher").close_retaining()){
            value["original_close_uncertain"]=json!(true);return Err("publisher original close uncertain".into());}
        let current=config(management.path())?;
        let checked=current.bytes()==replacement && current.key()==published_key && !current.inherited_private_acl();
        let terminal=current.close();if !terminal{value["original_close_uncertain"]=json!(true);}
        let backup=config(Path::new(value["backup"].as_str().ok_or("backup path required")?))?;
        let backup_checked=backup.bytes()==management.bytes() && backup.key()==backup_key && !backup.inherited_private_acl();
        let backup_terminal=backup.close();if !backup_terminal{value["original_close_uncertain"]=json!(true);}
        if !checked || !terminal || !backup_checked || !backup_terminal{return Err("published management original reopen refused".into());}
        crate::management_credentials::verify_rotated_ciphertext(&before,&after,old_token.bytes(),&encrypted)?;
        selected.verify_management_published()?;token_sealed.as_ref().expect("sealed token").verify_original(&encrypted)?;
        proof_sealed.as_ref().expect("sealed proof").verify_original(&proof_bytes)?;
        value["update_confirmed"]=json!(true);value["may_have_committed"]=json!(false);Ok(())
    })();
    if operation.is_err(){value["first_error"]=json!(phase);value["requires_configuration_review"]=json!(true);}
    let mut closed=true;
    if let Some(publisher)=publisher{closed &= close_native(publisher.close_retaining());}
    if let Some(creator)=token_creator{let terminal=close_native(creator.close_retaining());closed &= terminal;value["new_token_original_closed"]=json!(terminal);}
    if let Some(sealed)=token_sealed{let terminal=close_native(sealed.close_retaining());closed &= terminal;value["new_token_original_closed"]=json!(terminal);}
    if let Some(creator)=proof_creator{let terminal=close_native(creator.close_retaining());closed &= terminal;value["prepared_proof_original_closed"]=json!(terminal);}
    if let Some(sealed)=proof_sealed{let terminal=close_native(sealed.close_retaining());closed &= terminal;value["prepared_proof_original_closed"]=json!(terminal);}
    closed &= close_native(parent.close_retaining());
    let Selected{lock,files,program,space,original,..}=selected;
    closed &= space.close();closed &= original.close();closed &= program.close();for file in files{closed &= file.close();}closed &= lock.close();
    closed &= value["original_close_uncertain"]!=true;value["original_resources_closed"]=json!(closed);
    if !closed{value["original_close_uncertain"]=json!(true);value["update_confirmed"]=json!(false);value["requires_configuration_review"]=json!(true);
        if value["management_published"]==true{value["may_have_committed"]=json!(true);}
        if value["first_error"].is_null(){value["first_error"]=json!("original_resource_close_uncertain");}}
    Ok(value)
}

fn same_other_inputs(before:&Binding,current:&Binding)->bool{
    before.owner_generation==current.owner_generation && before.program_identity==current.program_identity &&
    before.metadata_directories==current.metadata_directories && before.original_directories==current.original_directories &&
    before.export_digest==current.export_digest && before.grants_digest==current.grants_digest &&
    before.inputs.len()==8 && current.inputs.len()==8 && before.inputs.iter().zip(&current.inputs).enumerate()
        .all(|(index,(left,right))|matches!(index,4|5) || left==right)
}
/// Fresh readonly bridge for explicit resume. A prepared proof is insufficient
/// unless current management/token and the original stopped resources all bind.
pub fn resume_context(root:&Path,deployment:&Path,generation:&str)->Result<Value>{
    // A refused or precommit apply may have left the historical selector
    // unchanged. This is a NEW strict owner/config read, not a rollback.
    if let Ok(selected)=Selected::open(root,deployment,generation,None){
        scope(&selected)?;selected.verify(false)?;
        let management:ManagementConfig=decode_deployment_document(selected.files[4].bytes(),65536)?;
        let digest=sha256(selected.files[4].bytes());
        let inputs=selected.files.iter().map(|input|json!({"path":input.path(),"sha256":sha256(input.bytes())})).collect::<Vec<_>>();
        let value=json!({"format_version":1,"scope":"fresh_stopped_management_rotation_resume_binding",
            "owner_stopped":true,"resume_binding_verified":true,"service_started":false,"requires_explicit_restart":true,
            "owner_generation":generation,"historical_management_sha256":digest,"current_management_sha256":digest,
            "management":selected.files[4].path(),"token_file":management.token_file,"inputs":inputs,
            "current_gateway_sha256":sha256(selected.files[selected.gateway_index].bytes()),
            "rotation_effect":"CURRENT_MATCHES_HISTORICAL_NO_ROTATION_REQUIRED","plaintext_displayed":false,
            "runtime_authentication_tested":false,"configuration_changed":false});
        return selected.finish(value,false);
    }
    let deployment_input=config(deployment)?;
    let deployment_document:DeploymentConfig=decode_deployment_document(deployment_input.bytes(),65536)?;
    deployment_document.validate()?;
    let path=deployment_document.management.as_ref().ok_or("managed control config required")?;
    let management_input=config(path)?;let after:ManagementConfig=decode_deployment_document(management_input.bytes(),65536)?;after.validate()?;
    let proof_file=config(&proof_path(&after.token_file)?)?;
    let proof:RotationProof=serde_json::from_value(decode_deployment_document::<Value>(proof_file.bytes(),32768)?)?;
    let before:ManagementConfig=decode_deployment_document(&proof.before_management,65536)?;before.validate()?;
    if proof.format_version!=1 || proof.scope!="prepared_management_rotation_not_commit_receipt" ||
        proof.after_management!=management_input.bytes() || ContentId::hash(&proof.before_management)!=proof.binding.inputs.get(4).ok_or("proof original management binding required")?.0 {
        return Err("prepared rotation proof does not bind current management".into());}
    let expected_old=sha256(&proof.before_management);let expected_new=sha256(&proof.after_management);
    let selected=Selected::open_with_management(root,deployment,generation,None,Some((&expected_old,&expected_new)))?;scope(&selected)?;
    let old_token=config(&before.token_file)?;
    let operation=(||->Result<Value>{
        if !same_other_inputs(&proof.binding,&selected.binding()?) || selected.files[4].bytes()!=proof.after_management ||
            identity(selected.files[5].key())!=proof.token_key || identity(selected.files[5].parent_key()?)!=proof.token_parent_key ||
            ContentId::hash(selected.files[5].bytes())!=proof.token_ciphertext_digest ||
            ContentId::hash(old_token.bytes())!=proof.binding.inputs[5].0 || identity(old_token.key())!=proof.binding.inputs[5].1 ||
            identity(old_token.parent_key()?)!=proof.binding.inputs[5].2 || !same_path(selected.files[4].path(),path) {
            return Err("current rotation and original stopped binding differ".into());}
        crate::management_credentials::verify_rotated_ciphertext(&before,&after,old_token.bytes(),selected.files[5].bytes())?;
        let mut normalized:Value=decode_deployment_document(&proof.before_management,65536)?;
        normalized["token_file"]=serde_json::to_value(&after.token_file)?;
        if normalized!=decode_deployment_document::<Value>(&proof.after_management,65536)?{return Err("rotation altered other management fields".into());}
        selected.verify(false)?;old_token.verify()?;deployment_input.verify()?;management_input.verify()?;proof_file.verify()?;
        let mut inputs=selected.files.iter().map(|input|json!({"path":input.path(),"sha256":sha256(input.bytes())})).collect::<Vec<_>>();
        inputs.push(json!({"path":proof_file.path(),"sha256":sha256(proof_file.bytes())}));
        inputs.push(json!({"path":old_token.path(),"sha256":sha256(old_token.bytes())}));
        Ok(json!({"format_version":1,"scope":"fresh_stopped_management_rotation_resume_binding",
            "owner_stopped":true,"resume_binding_verified":true,"service_started":false,"requires_explicit_restart":true,
            "owner_generation":generation,"historical_management_sha256":expected_old,"current_management_sha256":expected_new,
            "management":path,"token_file":after.token_file,"inputs":inputs,"plaintext_displayed":false,
            "current_gateway_sha256":sha256(selected.files[selected.gateway_index].bytes()),
            "runtime_authentication_tested":false,"configuration_changed":false}))
    })();
    let closed=old_token.close() & proof_file.close() & management_input.close() & deployment_input.close();
    let mut value=match operation{Ok(value)=>value,Err(error)=>{let _=selected.finish(json!({}),false);return Err(error);}};
    if !closed{return Err("original resume proof resources did not close".into());}
    value=selected.finish(value,false)?;Ok(value)
}

//! Fixed bounded parent handshake; no configuration or credentials on stdin.
use serde_json::json;
use std::{io::{self, Read, Write}, path::Path, sync::mpsc, time::{Duration, Instant}};
use sync_extend_platform_fs::WindowsPrivateProfile;

pub fn run(profile: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    // The only variable stdout field is an ordinary validated path. Refuse it
    // before CREATE so both fixed JSON lines remain below the bridge's 8KiB cap.
    if profile.to_str().is_none_or(|path| path.len() > 4096) {
        return Err("bounded Unicode private profile path required".into());
    }
    let guard = WindowsPrivateProfile::create(profile).map_err(|failure| failure.retain_and_report())?;
    let operation = (|| -> Result<(), Box<dyn std::error::Error>> {
        let key = guard.key()?;
        let ready = json!({"format_version":1,"state":"private_profile_ready","profile":profile,
            "profile_identity":[key.volume.to_string(),key.id.to_string()],
            "created_directories":guard.created_directories(),"directory_handles_retained":true,
            "finish_deadline_secs":300});
        let mut output = io::stdout().lock();
        serde_json::to_writer(&mut output, &ready)?; output.write_all(b"\n")?;output.flush()?;
        drop(output);
        let (send, receive) = mpsc::sync_channel(1);
        // The input thread never owns native directory resources. A parent EOF,
        // extra byte or deadline cannot publish a successful configuration.
        std::thread::spawn(move || {
            let mut bytes = Vec::with_capacity(8);
            let read = io::stdin().lock().take(8).read_to_end(&mut bytes);
            let _ = send.send(read.is_ok() && bytes == b"finish\n");
        });
        let remaining = Duration::from_secs(300).checked_sub(started.elapsed()).ok_or("profile initialization deadline expired")?;
        if receive.recv_timeout(remaining) != Ok(true) { return Err("profile initialization finish refused or expired".into()); }
        guard.verify()?;
        Ok(())
    })();
    let closed = guard.close_retaining().map_err(|original| original.retain_and_report());
    let closed = closed?;
    operation?;
    let complete = json!({"format_version":1,"state":"private_profile_complete","profile":profile,
        "original_resources_closed":true,"actual_closed_handles":closed.actual_closed_handles(),
        "initialization_completed":true});
    let mut output=io::stdout().lock();
    serde_json::to_writer(&mut output,&complete)?;output.write_all(b"\n")?;output.flush()?;
    Ok(())
}

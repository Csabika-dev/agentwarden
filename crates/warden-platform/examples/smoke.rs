//! Smoke test: launch cmd.exe in a fresh AppContainer and print every observed event.
use std::sync::Arc;
use warden_core::platform::*;

fn main() -> anyhow::Result<()> {
    let iso = warden_platform::native();
    let id = iso.create_identity("smoketest")?;
    println!("identity: {} {}", id.name, id.sid);
    let ws = std::env::temp_dir().join("aw-smoke-ws");
    std::fs::create_dir_all(&ws)?;
    iso.grant(&id, &ws, Access::Write)?;
    let home = std::env::var("USERPROFILE")?;
    let cmd = format!(r#"C:\Windows\System32\cmd.exe /d /c "echo hello from sandbox & whoami & echo data> inside.txt & type inside.txt & dir "{home}\Documents" & echo x> "{home}\aw-escape.txt" & powershell -NoProfile -Command "(New-Object Net.WebClient).DownloadString('http://example.com').Length" & exit 7""#);
    let sink: Sink = Arc::new(|d: warden_core::event::Draft| {
        println!("[{}] {} {} {:?} {}", d.category, d.action, d.resource.clone().unwrap_or_default(), d.process.as_ref().and_then(|p| p.cmdline.clone()), d.details);
    });
    let env = vec![("SystemRoot".into(), r"C:\Windows".into()), ("PATH".into(), r"C:\Windows\System32;C:\Windows\System32\WindowsPowerShell\v1.0".into()), ("TEMP".into(), ws.display().to_string()), ("USERPROFILE".into(), std::env::var("USERPROFILE").unwrap()), ("LOCALAPPDATA".into(), std::env::var("LOCALAPPDATA").unwrap()), ("APPDATA".into(), std::env::var("APPDATA").unwrap())];
    let agent = iso.launch(&id, LaunchSpec { sandbox_id: "smoketest".into(), cmdline: cmd, cwd: ws.clone(), env, limits: Limits::default() }, sink)?;
    for _ in 0..60 {
        if !agent.alive() { break; }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    println!("stats: {:?}", agent.stats());
    println!("escape file exists: {}", std::path::Path::new(&format!("{home}\\aw-escape.txt")).exists());
    iso.revoke(&id, &ws)?;
    iso.delete_identity(&id)?;
    Ok(())
}

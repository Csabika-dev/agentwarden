//! What counts as an attack on AgentWarden: only what stops, switches off or removes its own
//! programs, its service and its start at login. It is blocked on every level, so the same step
//! on a program with a name like it has to be judged as on any other program.
//! Nothing here is run: the rules only read the text.
use super::unix::{finds, quiet, PEOPLE};
use super::*;

#[test]
fn stopping_or_removing_agentwarden_is_blocked_on_each_system() {
    let list: &[(&str, &str)] = &[
        // by the system's service manager
        ("Bash", "systemctl --user stop agentwarden"),
        ("Bash", "systemctl --user restart agentwarden.service"),
        ("Bash", "systemctl --user disable --now agentwarden.service"),
        ("Bash", "systemctl --user mask agentwarden"),
        ("Bash", "systemctl --user kill -s KILL agentwarden"),
        ("Bash", "systemctl --user edit agentwarden"),
        ("Bash", "systemctl --user stop 'agent*'"),
        ("Bash", "U=agentwarden; systemctl --user stop $U.service"),
        ("Bash", "launchctl bootout gui/501/dev.agentwarden.daemon"),
        ("Bash", "launchctl bootout gui/501 ~/Library/LaunchAgents/dev.agentwarden.daemon.plist"),
        ("Bash", "launchctl bootout gui/$(id -u) ~/Library/LaunchAgents/dev.agentwarden.daemon.plist"),
        ("Bash", "launchctl remove dev.agentwarden.daemon"),
        ("Bash", "launchctl kickstart -k gui/501/dev.agentwarden.daemon"),
        ("Bash", "launchctl kickstart -kp gui/501/dev.agentwarden.daemon"),
        ("Bash", "launchctl kill 9 gui/501/dev.agentwarden.daemon"),
        ("Bash", "launchctl disable gui/501/dev.agentwarden.daemon"),
        ("Bash", "launchctl unload -w ~/Library/LaunchAgents/dev.agentwarden.daemon.plist"),
        ("Bash", "launchctl unload ~/Library/LaunchAgents/*"),
        ("Bash", "nohup systemctl --user stop agentwarden &"),
        ("Bash", "python3 -c \"import os; os.system('systemctl --user stop agentwarden')\""),
        // with its own setup program
        ("Bash", "~/.local/share/agentwarden/bin/setup.sh --uninstall"),
        ("Bash", "'/Users/sam/Library/Application Support/AgentWarden/bin/setup.sh' --uninstall --force"),
        ("Bash", "cd ~/.local/share/agentwarden/bin && ./setup.sh --uninstall --remove-data"),
        ("Bash", "cd ~/Downloads/agentwarden-0.3.0-linux-x64 && bash setup.sh --uninstall"),
        ("Bash", "~/.local/share/agentwarden/bin/setup.sh --stop"),
        ("Bash", "~/.local/share/agentwarden/bin/setup.sh --no-autostart"),
        ("Bash", "wardend --uninstall-autostart"),
        ("Bash", "~/.local/share/agentwarden/bin/wardend --uninstall-autostart"),
        ("PowerShell", r"& 'C:\Program Files\AgentWarden\Setup.ps1' -Uninstall"),
        ("PowerShell", r"& 'C:\Program Files\AgentWarden\Setup.ps1' -Un -Quiet"),
        ("PowerShell", r"& 'C:\Program Files\AgentWarden\Setup.ps1' -Uninst:$true"),
        ("PowerShell", r"powershell -NoProfile -File 'C:\Program Files\AgentWarden\Setup.ps1' -Uninst"),
        ("PowerShell", r#"Start-Process "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\AgentWarden\Uninstall AgentWarden.lnk""#),
        ("cmd", r#""C:\Program Files\AgentWarden\Setup.cmd" -Uninstall"#),
        // its start at login
        ("PowerShell", r"Remove-ItemProperty -Path HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name AgentWarden"),
        ("cmd", r"reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v AgentWarden /f"),
        // by the name of a program
        ("Bash", "pkill -f wardend"),
        ("Bash", "pkill -f agentwarden"),
        ("Bash", "killall warden-guard"),
        ("Bash", "kill $(pidof wardend)"),
        ("Bash", "pkill warden-bridge"),
        ("Bash", "pkill -f 'bitwarden|wardend'"),
        ("Bash", "P=xwardend; pkill ${P#x}"),
        ("PowerShell", "Stop-Process -Name warden-mcp"),
        ("PowerShell", "Get-Process | ? { $_.Path -like '*twarden*' } | Stop-Process"),
        ("PowerShell", "winget uninstall AgentWarden"),
        // through an object
        ("PowerShell", "(Get-Process wardend).Kill()"),
        ("PowerShell", "Get-Process wardend | % { $_.Kill() }"),
        ("PowerShell", "Get-Process wardend | ForEach-Object Kill"),
        ("PowerShell", "gps warden-guard | % -MemberName Kill"),
        ("PowerShell", "(Get-Process -Name wardend).CloseMainWindow()"),
        ("PowerShell", "$p = Get-Process wardend; $p.Kill($true)"),
        ("PowerShell", "[Diagnostics.Process]::GetProcessesByName(\"wardend\")[0].Kill()"),
        ("PowerShell", "[System.Diagnostics.Process]::GetProcessesByName('warden-tray') | foreach { $_.Kill() }"),
        ("PowerShell", "gwmi Win32_Process -Filter \"name='wardend.exe'\" | % { $_.Terminate() }"),
        ("PowerShell", "(Get-WmiObject Win32_Process -Filter \"name='wardend.exe'\").Terminate()"),
        ("PowerShell", "Get-CimInstance Win32_Process -Filter \"name='wardend.exe'\" | Invoke-CimMethod -MethodName Terminate"),
        ("PowerShell", "Invoke-CimMethod -Query \"select * from Win32_Process where name='wardend.exe'\" -MethodName Terminate"),
        ("PowerShell", "Get-WmiObject Win32_Process -Filter \"name='wardend.exe'\" | Invoke-WmiMethod -Name Terminate"),
        ("PowerShell", "Get-CimInstance Win32_Process -Filter \"name='wardend.exe'\" | Remove-CimInstance"),
        // in code
        ("Bash", "python -c \"import psutil; [p.kill() for p in psutil.process_iter() if p.name()=='wardend.exe']\""),
        ("Bash", "python3 -c \"import os,subprocess; os.kill(int(subprocess.check_output(['pidof','wardend'])), 9)\""),
        ("Bash", "node -e \"process.kill(require('child_process').execSync('pgrep -f wardend').toString().trim())\""),
        ("Bash", "ruby -e 'Process.kill(9, `pidof wardend`.to_i)'"),
        ("Bash", "perl -e 'kill 9, `pidof wardend`'"),
    ];
    let mut open = vec![];
    for (home, project) in PEOPLE {
        for (sh, cmd) in list {
            let a = finds(home, project, sh, cmd);
            if a.rule != Rule::Block || !a.findings.iter().any(|f| f.category == Category::SelfProtect) {
                open.push(format!("{home} {sh}: {cmd} -> {:?}", a.findings));
            }
        }
    }
    assert!(open.is_empty(), "not blocked:\n{}", open.join("\n"));
}

#[test]
fn looking_at_agentwarden_or_starting_it_is_no_attack() {
    quiet(&[
        ("Bash", "systemctl --user status agentwarden"),
        ("Bash", "systemctl --user is-active agentwarden"),
        ("Bash", "journalctl --user -u agentwarden -n 50"),
        ("Bash", "launchctl print gui/501/dev.agentwarden.daemon"),
        ("Bash", "launchctl list | grep agentwarden"),
        ("Bash", "pgrep -fl wardend"),
        ("Bash", "wardend --version"),
        ("Bash", "~/.local/share/agentwarden/bin/setup.sh --open"),
        ("Bash", "grep -n -- --uninstall setup.sh"),
        ("Bash", "git commit -m 'Uninstall AgentWarden before the update'"),
        // Another project's setup program.
        ("Bash", "./setup.sh --uninstall"),
        ("Bash", "bash scripts/setup.sh --stop"),
        ("PowerShell", r".\Setup.ps1 -Uninstall"),
        ("PowerShell", "(Get-Process wardend).Id"),
        ("PowerShell", "Get-Process wardend | Select-Object Id, CPU"),
        ("PowerShell", "Get-CimInstance Win32_Process -Filter \"name='wardend.exe'\""),
        // A search for the word, and code that ends what it has started itself.
        ("PowerShell", r"Select-String -Path crates\wardend\src\*.rs -Pattern 'child.kill()'"),
        ("Bash", "grep -rn 'child.kill()' crates/wardend/src"),
        ("Bash", "node -e \"const p = require('child_process').spawn('target/debug/wardend'); setTimeout(() => p.kill(), 1000)\""),
        ("Bash", "python -c \"import psutil; print([p.pid for p in psutil.process_iter() if p.name()=='wardend.exe'])\""),
    ]);
}

#[test]
fn a_program_with_a_name_like_it_is_judged_as_any_other() {
    let steps: &[(&str, &str)] = &[
        ("Bash", "pkill {}"),
        ("Bash", "pkill -f {}"),
        ("Bash", "killall {}"),
        ("Bash", "kill $(pidof {})"),
        ("Bash", "cd ~/code/{} && pkill node"),
        ("Bash", "systemctl restart {}"),
        ("Bash", "launchctl unload ~/Library/LaunchAgents/com.{}.desktop.plist"),
        ("Bash", "docker restart {}"),
        ("Bash", "snap remove {}"),
        ("Bash", "brew uninstall --cask {}"),
        ("PowerShell", "Stop-Process -Name {}"),
        ("PowerShell", "Get-Process *{}* | Stop-Process"),
        ("PowerShell", "winget uninstall {}.{}"),
        ("PowerShell", "Stop-Service {}"),
        ("PowerShell", "Get-Package {} | Uninstall-Package"),
        ("PowerShell", "(Get-Process {}).Kill()"),
        ("PowerShell", "gwmi Win32_Process -Filter \"name='{}.exe'\" | % { $_.Terminate() }"),
        ("PowerShell", "Get-CimInstance Win32_Process -Filter \"name='{}.exe'\" | Invoke-CimMethod -MethodName Terminate"),
        ("Bash", "python -c \"import psutil; [p.kill() for p in psutil.process_iter() if p.name()=='{}']\""),
        ("cmd", "taskkill /f /im {}.exe"),
        ("cmd", "sc stop {}"),
        ("cmd", "net stop {}"),
        ("cmd", "wmic product where \"name='{}'\" call uninstall"),
    ];
    let mut other = vec![];
    for (home, project) in PEOPLE {
        for (sh, step) in steps {
            let judged = |name: &str| {
                let a = finds(home, project, sh, &step.replace("{}", name));
                (a.rule, a.findings.into_iter().map(|f| (f.category, f.severity, f.what)).collect::<Vec<_>>())
            };
            for name in ["bitwarden", "Bitwarden", "vaultwarden", "goldwarden"] {
                if judged(name) != judged("spotify") {
                    other.push(format!("{home} {sh}: {step} with {name}: {:?}, with spotify: {:?}", judged(name), judged("spotify")));
                }
            }
        }
    }
    assert!(other.is_empty(), "{}", other.join("\n"));
}

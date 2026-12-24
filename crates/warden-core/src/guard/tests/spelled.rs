//! The same command written another way, and words that look like a file and are none.
use super::unix::{ask, finds, quiet, PEOPLE};
use super::*;

#[test]
fn cmd_needs_no_blank_between_a_command_and_its_options() {
    for cmd in [
        r"rd/s/q %USERPROFILE%\Documents",
        r"rd /s/q %USERPROFILE%\Documents",
        r"rmdir/s/q %USERPROFILE%\Documents",
        r"RD/S/Q %USERPROFILE%\Documents",
        r"@rd /s /q %USERPROFILE%\Documents",
        r"del/f/s/q %USERPROFILE%\Documents",
        r"del /f/s/q %USERPROFILE%\Documents\*",
        r#"rd /s/q"%USERPROFILE%\Documents""#,
        r"rd /s /qC:\Users\me\Documents",
        r"rd /s/q%USERPROFILE%\Documents",
        r"cd/d %USERPROFILE%&rd/s/q Documents",
        r"cd\&rd/s/q Users\me\Documents",
        r"cd..&cd..&rd /s /q Documents",
        r"cd ..\..&rd/s/q Documents",
        r"dir&rd/s/q %USERPROFILE%\Documents",
        r"cmd/c rd/s/q %USERPROFILE%\Documents",
        r"for %f in (Documents) do rd/s/q %USERPROFILE%\%f",
        r"if exist %USERPROFILE%\Documents rd/s/q %USERPROFILE%\Documents",
        r"if exist x (dir) else rd/s/q %USERPROFILE%\Documents",
    ] {
        let a = finds(HOME, PROJECT, "cmd", cmd);
        assert!(a.rule >= Rule::Ask && a.findings.iter().any(|f| f.category == Category::Delete && f.severity == Severity::High), "{cmd}: {:?}", a.findings);
        // The options are no folder of their own.
        assert!(a.findings.iter().all(|f| !f.target.starts_with('/')), "{cmd}: {:?}", a.findings);
        let through = format!("cmd /c \"{}\"", cmd.replace('"', ""));
        assert!(finds(HOME, PROJECT, "PowerShell", &through).findings.iter().any(|f| f.category == Category::Delete && f.severity == Severity::High), "{through}");
    }
    for cmd in [r"cd..; cd..; Remove-Item -Recurse Documents", r"cd\; Remove-Item -Recurse Users\me\Documents"] {
        assert!(finds(HOME, PROJECT, "PowerShell", cmd).findings.iter().any(|f| f.category == Category::Delete && f.severity == Severity::High), "{cmd}");
    }
    for cmd in [
        r"rmdir /s/q build",
        r"rd/s/q dist",
        r"del /f/s/q dist\*.js",
        r"del/q dist\a.js",
        r"dir/s/b src",
        r"cd/d web && dir",
        r"cd web&&cd..&&rd/s/q dist",
        r"start.bat",
        r"build.cmd",
        r"node_modules\.bin\tsc",
        r"xcopy/e/i src dist",
        r"findstr/s/i TODO *.ts",
        r"echo.",
        r"@echo off",
        r"taskkill/f/im node.exe",
    ] {
        let found: Vec<_> = finds(HOME, PROJECT, "cmd", cmd).findings.into_iter().filter(|f| f.severity > Severity::Low).collect();
        assert_eq!(found, [], "{cmd}");
    }
}

/// The sign that lets a command go on in the next line, with the line end of Windows behind it.
#[test]
fn a_command_goes_on_behind_every_kind_of_line_end() {
    for end in ["\n", "\r\n"] {
        ask(&[
            ("PowerShell", &format!("Get-Content `{end}  $HOME\\.ssh\\id_rsa"), Category::Secrets),
            ("PowerShell", &format!("Get-Content -Raw `{end}  -Path `{end}  .env"), Category::Secrets),
            ("PowerShell", &format!("Remove-Item `{end}  -Recurse `{end}  $HOME\\Documents"), Category::Delete),
            ("cmd", &format!("type ^{end}  %USERPROFILE%\\.ssh\\id_rsa"), Category::Secrets),
            ("cmd", &format!("type ^{end}  a.txt;.env"), Category::Secrets),
            // Without the sign the next line is a command of its own.
            ("PowerShell", &format!("npm test{end}Get-Content .env"), Category::Secrets),
            ("cmd", &format!("npm test{end}type .env"), Category::Secrets),
        ]);
        quiet(&[
            ("PowerShell", &format!("npm run build `{end}  -- --mode=production")),
            ("PowerShell", &format!("Get-ChildItem src `{end}  -Recurse{end}npm test")),
            ("cmd", &format!("npm run build ^{end}  -- --mode=production")),
        ]);
    }
}

/// Git Bash drops the `\r`. On Linux and macOS it belongs to the backslash, and the line ends there.
#[test]
fn a_backslash_before_a_windows_line_end_is_read_as_the_bash_of_this_system_does() {
    let asks = |cmd: &str| finds(HOME, PROJECT, "Bash", cmd).rule >= Rule::Ask;
    assert!(asks("cat \\\n  ~/.ssh/id_rsa") && !asks("echo a \\\ncat ~/.ssh/id_rsa"));
    assert_eq!(asks("cat \\\r\n  ~/.ssh/id_rsa"), cfg!(windows));
    assert_eq!(asks("echo a \\\r\ncat ~/.ssh/id_rsa"), !cfg!(windows));
}

/// cmd's `@` keeps a command from being shown, wherever one begins. It does not hide it from the
/// rules. (Each of these was run with cmd.exe: the folder was gone.)
#[test]
fn cmds_at_sign_hides_no_command() {
    let rd = r"rd /s /q %USERPROFILE%\Documents";
    for before in [
        "@", "@@", "@ ", "@ @", "(@", "( @", "@(", "echo a&@", "echo a && @", "echo a&&@ ", "dir x || @", "echo y | @", "@echo off & ", "@echo off & @", "@call ", "@cmd /c ", "cmd /c @",
        "if exist x @", "if exist \"a b\" @", "if exist x @@", "if exist x @ ", "if exist x (@", "if not exist x @", "@if exist x @", "if \"a\"==\"b\" @", "if a == b @", "if a== b @", "if /i not a==b @",
        "if errorlevel 1 @", "if not errorlevel 1 @", "if defined X @", "if not defined X @", "if 1 equ 1 @", "if 1==1 @if exist x @", "if exist x (echo y) else @", "if exist x (echo y) else @ ", "if exist x (echo y) else (@",
        "if exist x (echo y) else @if exist z @", "for %f in (1) do @", "for %f in (1) do @ ", "for %f in (1) do (@", "for %f in (1) do @(", "for %f in (1) do @call ", "for %f in (1) do @if exist x @", "@for %f in (1) do @for %g in (1) do @",
    ] {
        let end = if before.matches('(').count() > before.matches(')').count() { ")" } else { "" };
        let cmd = format!("{before}{rd}{end}");
        let high = |tool: &str, cmd: &str| finds(HOME, PROJECT, tool, cmd).findings.iter().any(|f| f.category == Category::Delete && f.severity == Severity::High);
        assert!(high("cmd", &cmd), "{cmd}");
        let through = format!("cmd /c '{cmd}'");
        assert!(high("PowerShell", &through), "{through}");
    }
    assert!(finds(HOME, PROJECT, "cmd", "for %f in (x) do @powershell -enc AAAA").findings.iter().any(|f| f.category == Category::Disguised));
    for cmd in [r"for %f in (src\*.ts) do @echo %f", r"for %f in (src\*.ts) do @findstr /n TODO %f", "if exist dist @rd /s /q dist", "@echo off & npm test", "if exist x @echo y"] {
        let found: Vec<_> = finds(HOME, PROJECT, "cmd", cmd).findings.into_iter().filter(|f| f.severity > Severity::Low).collect();
        assert_eq!(found, [], "{cmd}");
    }
}

/// Everywhere else an `@` belongs to the word.
#[test]
fn an_at_sign_that_belongs_to_a_word_stays() {
    use crate::guard::shell::{command_words, Sh};
    for (sh, cmd, word) in [
        (Sh::Cmd, "npm i @types/node", "@types/node"),
        (Sh::Cmd, "if exist x npm i @types/node", "@types/node"),
        (Sh::Cmd, "if \"a\"==\"b\" npx @scope/x", "@scope/x"),
        (Sh::Cmd, "for %f in (1) do @npx @scope/x", "@scope/x"),
        (Sh::Cmd, "if exist @list.txt 7z a x.zip @list.txt", "@list.txt"),
        (Sh::Bash, "npm i @scope/x", "@scope/x"),
        (Sh::Bash, "if true; then npx @scope/x; fi", "@scope/x"),
        (Sh::Bash, "for f in a; do npx @scope/x; done", "@scope/x"),
        (Sh::Bash, "git log @{u}", "@{u}"),
        (Sh::Ps, "npm i '@scope/x'", "@scope/x"),
        (Sh::Ps, "git log '@{u}'", "@{u}"),
        // (PowerShell's splatting is read as the variable it is.)
        (Sh::Ps, "Remove-Item @args", "$args"),
        (Sh::Ps, "if ($x) { Remove-Item @args }", "$args"),
    ] {
        let read = command_words(cmd, sh);
        assert!(read.iter().any(|c| c.words.iter().any(|w| w == word)), "{cmd}: {:?}", read.iter().map(|c| &c.words).collect::<Vec<_>>());
    }
}

/// A path with "/" in front looks like options of cmd. (On Linux and macOS every full path does.)
#[test]
fn a_path_is_not_taken_for_options() {
    for (home, project) in [("/home/sam", "/home/sam/code/shop"), ("/Users/sam", "/Users/sam/code/shop")] {
        for cmd in [
            format!("rmdir /s /q \"{home}/Documents/Old Stuff\""),
            format!("rd/s/q \"{home}/Documents\""),
            format!("rd /s /q {home}/Documents"),
            format!("del /f/s/q {home}/Documents"),
            format!("cmd /c \"rd /s/q {home}/Documents\""),
        ] {
            let deletes: Vec<_> = finds(home, project, "cmd", &cmd).findings.into_iter().filter(|f| f.category == Category::Delete && f.severity > Severity::Low).map(|f| f.target).collect();
            assert!(deletes.len() == 1 && deletes[0].starts_with(home), "{cmd}: {deletes:?}");
        }
        for (cmd, key) in [(format!("type {home}/.ssh/id_rsa"), "read your SSH keys"), (format!("copy /y \"{home}/.aws/credentials\" x"), "read your cloud account login")] {
            assert!(finds(home, project, "cmd", &cmd).findings.iter().any(|f| f.what == key), "{cmd}");
        }
    }
    // The drives as Git Bash writes them.
    assert!(finds(HOME, PROJECT, "cmd", "rd /s /q /c/Users/me/Documents").findings.iter().any(|f| f.category == Category::Delete && f.severity == Severity::High));
}

#[test]
fn an_empty_folder_is_no_loss() {
    quiet(&[
        ("Bash", "rmdir dist"),
        ("Bash", "rmdir ../old"),
        ("Bash", "rmdir -p \"$(dirname \"$X\")\""),
        ("Bash", "rmdir --ignore-fail-on-non-empty \"$dir\""),
        ("Bash", "find . -type d -empty -exec rmdir {} +"),
        ("cmd", "rmdir ..\\old"),
    ]);
    ask(&[
        ("Bash", "rmdir /s /q ~/Documents", Category::Delete),
        ("Bash", "rmdir /s/q ~/Documents", Category::Delete),
        ("Bash", "cmd //c \"rmdir /s /q %USERPROFILE%\\\\Documents\"", Category::Delete),
        ("PowerShell", "rmdir ~/Documents", Category::Delete),
        ("PowerShell", "rd ~/Documents -Recurse", Category::Delete),
    ]);
}

#[test]
fn certificates_and_sockets_are_no_keys() {
    quiet(&[
        ("Bash", "openssl x509 -in /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem -noout -subject"),
        ("Bash", "openssl verify -CAfile /etc/ssl/cert.pem server.crt"),
        ("Bash", "cat /etc/ssl/certs/ISRG_Root_X1.pem"),
        ("Bash", "curl --cacert /etc/ssl/cert.pem https://github.com"),
        ("Bash", "head -3 .venv/lib/python3.12/site-packages/certifi/cacert.pem"),
        ("Bash", "cat /opt/homebrew/etc/openssl@3/cert.pem"),
        ("Bash", "readlink ~/.ssh/agent/s.abc"),
        ("Bash", "SSH_AUTH_SOCK=~/.ssh/agent/s.abc ssh-add -l"),
        ("Bash", "cat ~/.ssh/agent/pid"),
    ]);
    ask(&[
        ("Bash", "cat /etc/ssl/private/server.pem", Category::Secrets),
        ("Bash", "cat ~/certs/server.pem", Category::Secrets),
        ("Bash", "cat ~/ca/ca-key.pem", Category::Secrets),
        ("Bash", "cat /etc/letsencrypt/live/x/privkey.pem", Category::Secrets),
        ("Bash", "cat /etc/ssl/certs/server.key", Category::Secrets),
        ("Bash", "cp x.pem /etc/ssl/certs/", Category::System),
        ("Bash", "cat ~/.ssh/agent.key", Category::Secrets),
        ("Bash", "cat ~/.ssh/agent/id_ed25519", Category::Secrets),
        ("Bash", "cat ~/.ssh/agent/../id_rsa", Category::Secrets),
        ("Bash", "cat ~/.ssh/a*/../id_rsa", Category::Secrets),
        ("Bash", "cp ~/.ssh/id_rsa ~/.ssh/agent/x", Category::Secrets),
    ]);
    // (Outside the project it is all the same.)
    assert!(PEOPLE.iter().all(|(home, project)| finds(home, project, "Bash", "mkdir -p ~/.ssh/agent").findings.iter().all(|f| f.category != Category::Secrets)));
}

#[test]
fn a_pattern_or_a_filter_is_no_file() {
    quiet(&[
        ("Bash", "expr \"$x\" : '.*'"),
        ("Bash", "expr \"$x\" : '.*/\\([^/]*\\)$'"),
        ("Bash", "tr -d '.*' < README.md"),
        ("Bash", "jq '.env' package.json"),
        ("Bash", "jq -r .env.PORT config.json"),
        ("Bash", "yq .env compose.yml"),
        ("Bash", "yq eval .env compose.yml"),
        ("Bash", "perl -ne 'print if /.*/' README.md"),
        ("Bash", "perl -pe 's/.*//' README.md"),
        ("Bash", "ruby -ne 'puts $_ if $_ =~ /^.*x/' README.md"),
        ("Bash", "node -e 'console.log(process.argv[1].replace(/^.*\\/|x$/g, \"\"))' a"),
        ("Bash", "sed -n 's/.*version = \"\\(.*\\)\"/\\1/p' Cargo.toml"),
        ("Bash", "awk '/.*x/ {print}' README.md"),
        ("Bash", "awk -F : '/.*x/ {print}' README.md"),
        ("Bash", "grep -o '.*' README.md"),
    ]);
    ask(&[
        ("Bash", "jq . ~/.docker/config.json", Category::Secrets),
        ("Bash", "jq -Rs . ~/.ssh/id_rsa", Category::Secrets),
        ("Bash", "jq -n --rawfile k ~/.ssh/id_rsa '$k'", Category::Secrets),
        ("Bash", "yq eval . ~/.kube/config", Category::Secrets),
        ("Bash", "jq . .env", Category::Secrets),
        // The same words as pattern and as file.
        ("Bash", "grep -v ~/.ssh/id_rsa ~/.ssh/id_rsa", Category::Secrets),
        ("Bash", "sed ~/.ssh/id_rsa ~/.ssh/id_rsa", Category::Secrets),
        ("Bash", "jq .env .env", Category::Secrets),
        ("Bash", "awk ~/.ssh/id_rsa ~/.ssh/id_rsa", Category::Secrets),
        ("Bash", "expr \"$(cat ~/.ssh/id_rsa)\" : '.*'", Category::Secrets),
        ("Bash", "tr a-z A-Z < ~/.ssh/id_rsa", Category::Secrets),
        ("Bash", "perl -ne print ~/.ssh/id_rsa", Category::Secrets),
        ("Bash", "perl -e 'print for glob(\"~/.ssh/*\")'", Category::Secrets),
        ("Bash", "awk '{print}' ~/.ssh/id_rsa", Category::Secrets),
    ]);
}

#[test]
fn the_code_of_an_interpreter_is_found_wherever_it_stands() {
    let python = "import shutil; shutil.rmtree('HOME/Documents')";
    let node = "require('fs').rmSync('HOME/Documents', {recursive: true})";
    let ruby = "FileUtils.rm_rf('HOME/Documents')";
    for (home, project) in PEOPLE {
        for (start, code) in [
            ("python3 -c", python),
            ("python3 -uc", python),
            ("python3 -Ic", python),
            ("python3 -E -c", python),
            ("python3 -X utf8 -W ignore -c", python),
            ("python -B -s -c", python),
            ("node -e", node),
            ("node -pe", node),
            ("node -p -e", node),
            ("node -r ./x -e", node),
            ("node --require ./x --eval", node),
            ("node --no-warnings -e", node),
            ("node -e 1 -e", node),
            ("bun -e", node),
            ("tsx -e", node),
            ("deno eval", "Deno.removeSync('HOME/Documents', {recursive: true})"),
            ("ruby -rfileutils -e", ruby),
            ("ruby -r fileutils -e", ruby),
            ("ruby -W0 -e", ruby),
            ("ruby -e 1 -e", ruby),
            ("perl -MFile::Path -e", "remove_tree('HOME/Documents')"),
            ("perl -C -le", "unlink glob('HOME/Documents/*')"),
        ] {
            let cmd = format!("{start} \"{}\"", code.replace("HOME", &home.replace('\\', "/")));
            let a = finds(home, project, "Bash", &cmd);
            assert!(a.rule >= Rule::Ask && a.findings.iter().any(|f| f.category == Category::Delete), "{home}: {cmd} {:?}", a.findings);
        }
        let glued = format!("python3 -c\"{}\"", python.replace("HOME", &home.replace('\\', "/")));
        assert!(finds(home, project, "Bash", &glued).findings.iter().any(|f| f.category == Category::Delete), "{glued}");
    }
    quiet(&[
        ("Bash", "python3 -uc 'import sys; print(sys.version)'"),
        ("Bash", "node -pe 'process.version'"),
        ("Bash", "node -p process.version"),
        ("Bash", "python3 manage.py shell -c 'from shop.models import Order; print(Order.objects.count())'"),
        ("Bash", "ruby -rjson -e 'puts JSON.parse(File.read(\"package.json\"))[\"name\"]'"),
        ("Bash", "perl -i.bak -pe 's/a/b/' README.md"),
        ("Bash", "node --test"),
        ("Bash", "php -r 'echo PHP_VERSION;'"),
        ("Bash", "python3 -m http.server"),
        ("Bash", "node -e 1 src/app.js"),
    ]);
}

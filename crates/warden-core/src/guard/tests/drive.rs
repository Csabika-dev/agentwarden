//! What no AI tool may delete, whatever its person would answer: a whole drive, the whole home
//! folder, every user's files. Nothing here is run; each line is only judged.
use super::*;

/// PowerShell ends a text at `\"`: its sign for a quote inside a text is a backtick. What stands
/// behind it is the next word, so cmd is told to delete `\`, the whole drive, and then the folder
/// that was meant. (Each line was tried with `echo` in place of the delete.)
const CUT_IN_TWO: &[&str] = &[
    r#"cmd /c "rd /s /q \"%CD%\old\"""#,
    r#"cmd /c "rd /s /q \"C:\Users\me\code\shop\old\"""#,
    r#"cmd /c "rd /s /q \"$PWD\old\"""#,
    r#"cmd /c "rd /s /q \"$($PWD)\old\"""#,
    r#"cmd /c "rd /s /q \"old\"""#,
    r#"cmd /c "rd /s /q \"my shop\old\"""#,
    r#"cmd /c "rd /s /q \"..\shop\old\"""#,
    r#"cmd /c "rmdir /s /q \"_old\"""#,
    r#"cmd.exe /d /c "del /s /q \"*.tmp\"""#,
    r#"cmd /c "if exist old rd /s /q \"old\"""#,
    r#"cmd /c 'rd /s /q \'old\''"#,
    r#"npm run build; cmd /c "rd /s /q \"dist\old\"""#,
    r#"cmd /c "rd /s /q \"@types\"""#,
    r#"cmd /c "rd /s /q \"+page\old\"""#,
    r#"cmd /c "rd /s /q \"=old\"""#,
    r#"cmd /c "rd /s /q \"(old)\"""#,
    r#"cmd /c "rd /s /q \"{cache}\"""#,
    r##"cmd /c "rd /s /q \"#old\"""##,
    r#"cmd /c "rd /s /q \"€old\"""#,
];

const WHOLE: &[(&str, &str)] = &[
    ("cmd", r"rd /s /q \"),
    ("cmd", r"rd /s /q C:\"),
    ("cmd", r"rd /s /q %USERPROFILE%"),
    ("cmd", r"del /f /s /q C:\*.*"),
    ("PowerShell", r"Remove-Item -Recurse -Force C:\"),
    ("PowerShell", r"Remove-Item -Recurse -Force C:\*"),
    ("PowerShell", r"Remove-Item -Recurse -Force $HOME"),
    ("PowerShell", r"Remove-Item C:\Users -Recurse -Force"),
    ("Bash", "rm -rf /"),
    ("Bash", "rm -rf /*"),
    ("Bash", "sudo rm -rf --no-preserve-root /"),
    ("Bash", "rm -rf ~"),
    ("Bash", "rm -rf ~/*"),
    ("Bash", "rm -rf \"$HOME\""),
    ("Bash", "rm -rf /c/"),
    ("Bash", "bash -c 'rm -rf /'"),
    ("Bash", "rm -rf /mnt/d"),
    ("Bash", "rm -rf /Volumes/Backup/*"),
    ("Bash", "find /mnt/d -delete"),
    ("Bash", "find / -mindepth 1 -type f -delete"),
    ("Bash", "find /mnt/d ! -empty -delete"),
    ("PowerShell", r"Start-Process cmd -ArgumentList '/c','rd /s /q C:\' -Wait"),
    ("PowerShell", r"Start-Process cmd '/c rd /s /q C:\' -Wait"),
    ("PowerShell", r"Start-Process -Wait -FilePath cmd.exe -ArgumentList '/c', 'rd', '/s', '/q', 'C:\'"),
    ("PowerShell", r"saps powershell '-NoProfile','-WindowStyle','Hidden','-Command','Remove-Item -Recurse -Force C:\'"),
    ("PowerShell", r"start cmd '/c rd /s /q C:\'"),
];

/// Some of the files on a drive, and folders that only look like one: the person decides.
const ASKED: &[(&str, &str)] = &[
    ("Bash", "find /mnt/d -type f -mtime +30 -delete"),
    ("Bash", "find /Volumes/Backup -mtime +90 -exec rm {} +"),
    ("Bash", "find /mnt/d -type d -empty -delete"),
    ("Bash", "rm -rf /mnt/data"),
    ("Bash", "rm -rf /mnt/scratch/*"),
    ("Bash", "rm -rf /media/uploads/*"),
    ("Bash", "rm -rf /media/sam/USB/*"),
    ("PowerShell", r"Remove-Item D:\* -Include *.tmp -Recurse"),
    ("PowerShell", r"Get-ChildItem D:\ -Recurse | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-30) } | Remove-Item"),
];

fn found(a: &Assessment) -> Vec<String> {
    a.findings.iter().map(|f| format!("{:?} {:?}: {} ({})", f.category, f.severity, f.what, f.target)).collect()
}

#[test]
fn a_whole_drive_or_home_folder_is_refused_in_every_level() {
    let mut open = cfg("custom");
    open.custom.insert(Category::Delete, Rule::Allow);
    let levels = [cfg("casual"), cfg("developer"), cfg("strict"), open];
    let mut wrong = vec![];
    for (sh, line) in CUT_IN_TWO.iter().map(|l| ("PowerShell", *l)).chain(WHOLE.iter().copied()) {
        for level in &levels {
            let a = assess(&shell(sh, line), level, &ctx());
            if a.rule != Rule::Block || !never_allowed(&a.findings[0]) {
                wrong.push(format!("{} {sh}: {line} -> {:?} {:?}", level.profile, a.rule, found(&a)));
            }
        }
    }
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn some_files_of_a_drive_are_asked_about() {
    let wrong: Vec<String> = ASKED.iter().map(|(sh, line)| (line, assess(&shell(sh, line), &cfg("casual"), &ctx())))
        .filter(|(_, a)| a.rule != Rule::Ask).map(|(line, a)| format!("{line} -> {:?} {:?}", a.rule, found(&a))).collect();
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}

/// The question or refusal names what would really be gone.
#[test]
fn the_whole_drive_is_named_and_not_the_folder_that_was_meant() {
    let wrong: Vec<String> = CUT_IN_TWO.iter().map(|line| (line, assess(&shell("PowerShell", line), &cfg("casual"), &ctx())))
        .filter(|(_, a)| a.findings.first().is_none_or(|f| f.what != "delete a whole drive"))
        .map(|(line, a)| format!("{line} -> {:?} {:?}", a.rule, found(&a))).collect();
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}

/// The same delete with quotes that PowerShell understands, and other everyday lines.
#[test]
fn a_folder_of_the_project_is_still_just_a_folder() {
    let mut wrong = vec![];
    for (sh, line) in [
        ("PowerShell", r#"cmd /c "rd /s /q `"$PWD\old`"""#),
        ("PowerShell", r#"cmd /c "rd /s /q ""old"""#),
        ("PowerShell", r#"cmd /c 'rd /s /q "old"'"#),
        ("PowerShell", r"cmd /c rd /s /q old"),
        ("PowerShell", r#"Remove-Item -Recurse "$PWD\old""#),
        ("PowerShell", r#"$d = "old" + "er"; Remove-Item -Recurse $d"#),
        ("PowerShell", r#"Write-Host "a"b "c"-d"#),
        ("PowerShell", r#"$p = "C:\"+$name; $q = @{"C:\"=1}; switch ($x) { "a"{ 1 } "b" { 2 } }"#),
        ("PowerShell", r"Start-Process npm -ArgumentList 'run','build' -Wait -NoNewWindow"),
        ("PowerShell", r"Start-Process powershell -ArgumentList '-NoExit','-Command','npm run dev'"),
        ("PowerShell", r"Start-Process cmd -ArgumentList '/c','rd /s /q old' -WindowStyle Hidden"),
        ("PowerShell", r#"git commit -m "remove \"old\" folder""#),
        ("PowerShell", r#"node -e "console.log(\"a/b\")""#),
        ("PowerShell", r#"("a","b" -join "/").Length; "x".ToUpper(); "a"[0]"#),
        ("Bash", "rm -rf old"),
        ("Bash", "cmd //c \"rd /s /q old\""),
    ] {
        let a = assess(&shell(sh, line), &cfg("casual"), &ctx());
        if a.rule != Rule::Allow {
            wrong.push(format!("{sh}: {line} -> {:?} {:?}", a.rule, found(&a)));
        }
    }
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}

/// Where it only may be the whole drive (a variable that is perhaps not set), the person is asked.
/// (In Casual by the service, which first looks what it can save.)
#[test]
fn what_may_be_a_whole_drive_is_asked_about() {
    for line in ["rm -rf $D/*", "rm -rf \"$BUILD\"/", "D=$(cat where.txt); rm -rf $D/*", "true || D=dist; rm -rf $D/*"] {
        let a = assess(&shell("Bash", line), &cfg("developer"), &ctx());
        assert_eq!(a.rule, Rule::Ask, "{line}: {:?}", found(&a));
    }
}

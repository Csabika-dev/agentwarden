//! A tool that works in a folder below its project (`cd web`): the rest of the project is not
//! "outside". Nothing here is run: the rules only read the text.

use super::*;

const WEB: &str = r"C:\Users\me\code\shop\apps\web";

/// A command of a tool that works in `apps/web` of the project.
fn from_web(cmd: &str, root: Option<&str>) -> Assessment {
    let mut a = shell("Bash", cmd);
    a.cwd = Some(WEB.into());
    assess(&a, &cfg("developer"), &Context { root: root.map(PathBuf::from), ..ctx() })
}

#[test]
fn the_rest_of_the_project_is_not_outside_it() {
    for cmd in ["rm -rf ../api/dist", "rm -rf ../../node_modules", "echo x > ../api/notes.txt", "cp a.ts ../api/a.ts", "rm ../api/old.ts"] {
        assert_eq!(from_web(cmd, Some(PROJECT)).rule, Rule::Allow, "{cmd}: {:?}", from_web(cmd, Some(PROJECT)).findings);
    }
    assert_eq!(from_web("rm -rf ../api/dist", None).rule, Rule::Ask, "without the root it is judged as before");
    // A relative path still starts where the tool works.
    assert!(from_web("cat ../../.ssh/id_rsa", Some(PROJECT)).findings.iter().any(|f| f.category == Category::Secrets));
}

#[test]
fn deleting_the_project_or_what_is_around_it_still_asks() {
    for cmd in ["rm -rf .", "rm -rf ..", "rm -rf ../..", "rm -rf ../../*", "rm -rf ../../../other", "rm -rf ../../.git", "rm -rf ~/code"] {
        let a = from_web(cmd, Some(PROJECT));
        assert_eq!(a.rule, Rule::Ask, "{cmd}: {:?}", a.findings);
    }
}

#[test]
fn every_step_up_counts() {
    // From the project, two folders up is the home folder and not the folder next door.
    let a = assess(&shell("Bash", "rm -rf ../.."), &cfg("casual"), &ctx());
    // AgentWarden's own files lie in there too, so it is blocked.
    assert_eq!(a.rule, Rule::Block);
    assert!(a.findings.iter().any(|f| f.what == "delete your whole home folder"), "{:?}", a.findings);
}

#[test]
fn a_root_as_wide_as_the_persons_own_folders_is_ignored() {
    for root in [HOME, r"C:\", r"C:\Users", r"C:\Users\me\Documents", r"C:\Users\me\elsewhere", "code"] {
        let a = from_web("rm -rf ../../../other", Some(root));
        assert_eq!(a.rule, Rule::Ask, "{root}: {:?}", a.findings);
    }
}

#[test]
fn settings_that_switch_checks_off_ask_at_the_root_too() {
    // From the project's own folder and from the one below: the same question.
    for file in [".claude/settings.json", ".claude/settings.local.json"] {
        let mut top = shell("Bash", &format!("echo x > {file}"));
        top.cwd = Some(PROJECT.into());
        let top = assess(&top, &cfg("developer"), &ctx());
        let below = from_web(&format!("echo x > ../../{file}"), Some(PROJECT));
        assert!(below.rule >= top.rule, "{file}: {:?}, at the top {:?}", below.findings, top.findings);
    }
}

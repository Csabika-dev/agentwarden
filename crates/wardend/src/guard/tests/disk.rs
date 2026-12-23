//! What files on Linux and macOS have that files on Windows have not: two names that differ
//! only in capital letters, names that are no text, rights, and links that anybody can make.
//! "Saved first" and Undo hold for all of them.
use std::os::unix::fs::{symlink, PermissionsExt};
use std::time::SystemTime;

use super::*;
use crate::guard::backup;

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn mode(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
}

fn set_mode(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The changes of a session: the file's name, what happened to it, and whether Undo works.
async fn listed(app: &AppRef, session: &str) -> Vec<(String, String, bool)> {
    let text = |v: &Value| v.as_str().unwrap().to_string();
    changes(app, &key_of(app, session)).await.iter().map(|c| (text(&c["path"]).rsplit('/').next().unwrap().to_string(), text(&c["op"]), c["can_restore"] == true)).collect()
}

fn line(name: &str, op: &str) -> (String, String, bool) {
    (name.into(), op.into(), true)
}

#[tokio::test]
async fn two_files_that_differ_only_in_capital_letters_are_saved_and_put_back_as_two() {
    let (app, proj) = setup("g-case");
    if !crate::fsafe::tells_case_apart(&proj) {
        return; // a Mac's usual disk: `one_file_in_two_spellings_is_one_change`
    }
    let (big, small) = (proj.join("old").join("README"), proj.join("old").join("readme"));
    write(big.clone(), "big");
    write(small.clone(), "small");
    for (file, text) in [(&big, "1"), (&small, "2")] {
        tool_does(&app, "s1", &proj, "Write", json!({ "file_path": file, "content": text }), || write(file.clone(), text)).await;
    }
    assert_eq!(listed(&app, "s1").await, [line("README", "modify"), line("readme", "modify")]);
    let r = restore(&app, &key_of(&app, "s1"), json!({})).await;
    assert_eq!((r["restored"].as_u64(), r["files"].as_u64()), (Some(2), Some(2)), "{r}");
    assert_eq!((read(&big).as_str(), read(&small).as_str()), ("big", "small"));
    // With the folder they are in.
    tool_does(&app, "s2", &proj, "Bash", json!({ "command": "rm -rf old" }), || std::fs::remove_dir_all(proj.join("old")).unwrap()).await;
    let d = newest_check(&app).details["deletes"].clone();
    assert_eq!((d["files"].as_u64(), d["saved"].as_u64(), d["can_undo"].as_bool()), (Some(2), Some(2), Some(true)), "{d}");
    assert_eq!(restore(&app, &key_of(&app, "s2"), json!({})).await["restored"], 2);
    assert_eq!((read(&big).as_str(), read(&small).as_str()), ("big", "small"));
}

/// The rules compare in lower case, and where they work a name out (the folder a command goes
/// to first, a variable) they know it only so. What is saved is the file as it is on disk.
#[tokio::test]
async fn a_name_that_a_command_puts_together_is_the_one_on_disk() {
    let (app, proj) = setup("g-put-together");
    let dir = proj.join("Sub Folder");
    let (a, b, new) = (dir.join("File.txt"), dir.join("Old.TXT"), dir.join("New.txt"));
    write(a.clone(), "a");
    write(b.clone(), "b");
    let sh = |command: &str| json!({ "command": command });
    tool_does(&app, "s1", &proj, "Bash", sh("cd 'Sub Folder' && sed -i s/a/xyz/ File.txt"), || write(a.clone(), "xyz")).await;
    tool_does(&app, "s1", &proj, "Bash", sh("D='Sub Folder'; rm \"$D/Old.TXT\""), || std::fs::remove_file(&b).unwrap()).await;
    tool_does(&app, "s1", &proj, "Bash", sh("cd 'Sub Folder' && echo x > New.txt"), || write(new.clone(), "x")).await;
    let made = proj.join("Made").join("Too.txt");
    tool_does(&app, "s1", &proj, "Bash", sh("mkdir Made && cd Made && echo x > Too.txt"), || write(made.clone(), "x")).await;
    // (The folder it made is a change too; Undo leaves folders alone.)
    assert_eq!(listed(&app, "s1").await, [line("File.txt", "modify"), line("Old.TXT", "delete"), line("New.txt", "create"), line("Made", "create"), line("Too.txt", "create")]);
    let r = restore(&app, &key_of(&app, "s1"), json!({})).await;
    assert_eq!((r["restored"].as_u64(), r["skipped"].as_array().map(Vec::len)), (Some(4), Some(1)), "{r}");
    assert_eq!((read(&a).as_str(), read(&b).as_str(), new.exists(), made.exists()), ("a", "b", false, false));
    // A new file that differs from the person's own only in its letters: theirs is not
    // offered as one the tool made, and stays.
    if crate::fsafe::tells_case_apart(&proj) {
        let (theirs, tools) = (dir.join("Notes.txt"), dir.join("notes.txt"));
        write(theirs.clone(), "mine");
        tool_does(&app, "s2", &proj, "Bash", sh("cd 'Sub Folder' && echo x > notes.txt"), || write(tools.clone(), "x")).await;
        assert_eq!(listed(&app, "s2").await, [line("notes.txt", "create")]);
        assert_eq!(restore(&app, &key_of(&app, "s2"), json!({})).await["restored"], 1);
        assert_eq!((read(&theirs).as_str(), tools.exists()), ("mine", false));
    }
}

/// A Mac's disk takes no such names.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_name_that_is_no_text_is_saved_and_put_back() {
    let (app, proj) = setup("g-bytes");
    let named = |b: &[u8]| backup::real_path(&proj).join("old").join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b));
    // Shown as text the two are the same.
    let files = [(named(b"caf\xe8 1.txt"), "one"), (named(b"caf\xe9 1.txt"), "two"), (named("caf\u{e9} 2.txt".as_bytes()), "three")];
    for (p, text) in &files {
        write(p.clone(), text);
    }
    tool_does(&app, "s1", &proj, "Bash", json!({ "command": "rm -rf old" }), || std::fs::remove_dir_all(proj.join("old")).unwrap()).await;
    let key = key_of(&app, "s1");
    // A daemon that starts now still knows which file each copy is of.
    let mut known = Guard::load(&app.data).session(&key, |s| s.files.iter().filter(|f| f.copy).map(|f| f.path.clone()).collect::<Vec<_>>()).expect("the session was saved");
    known.sort();
    let mut all: Vec<PathBuf> = files.iter().map(|(p, _)| p.clone()).collect();
    all.sort();
    assert_eq!(known, all);
    let mut names: Vec<String> = listed(&app, "s1").await.into_iter().map(|(name, _, _)| name).collect();
    names.sort();
    assert_eq!(names, ["caf\u{e9} 2.txt", "caf\u{fffd} 1.txt", "caf\u{fffd} 1.txt"]);
    assert_eq!(restore(&app, &key, json!({})).await["restored"], 3);
    for (p, text) in &files {
        assert_eq!(read(p), *text);
    }
}

#[tokio::test]
async fn rights_and_dates_come_back_with_a_file() {
    let (app, proj) = setup("g-rights");
    let dir = proj.join("mine").join("deep");
    let (run, locked) = (dir.join("run.sh"), dir.join("locked.txt"));
    write(run.clone(), "#!/bin/sh");
    write(locked.clone(), "v1");
    let then = SystemTime::now() - Duration::from_secs(86_400);
    for (f, rights) in [(&run, 0o750), (&locked, 0o444)] {
        std::fs::File::open(f).unwrap().set_modified(then).unwrap();
        set_mode(f, rights);
    }
    set_mode(&dir, 0o750);
    set_mode(dir.parent().unwrap(), 0o700);
    tool_does(&app, "s1", &proj, "Bash", json!({ "command": "rm -rf mine" }), || std::fs::remove_dir_all(proj.join("mine")).unwrap()).await;
    let key = key_of(&app, "s1");
    assert_eq!(mode(&of(&app).session_dir(&key).join("backup")) & 0o077, 0, "nobody else can look at the copies");
    assert_eq!(restore(&app, &key, json!({})).await["restored"], 2);
    assert_eq!((mode(dir.parent().unwrap()), mode(&dir)), (0o700, 0o750), "a private folder does not come back open to everybody");
    assert_eq!((mode(&run), mode(&locked)), (0o750, 0o444));
    for f in [&run, &locked] {
        assert_eq!(std::fs::metadata(f).unwrap().modified().unwrap(), then, "{}", f.display());
    }
    // A read-only file of the tool's, put back and forth.
    tool_does(&app, "s2", &proj, "Bash", json!({ "command": "echo v2 > mine/deep/locked.txt" }), || {
        set_mode(&locked, 0o644);
        write(locked.clone(), "v2");
        set_mode(&locked, 0o444);
    })
    .await;
    let key = key_of(&app, "s2");
    for text in ["v1", "v2", "v1", "v2", "v1"] {
        let r = restore(&app, &key, json!({ "items": [1] })).await;
        assert_eq!((r["restored"].as_u64(), read(&locked).as_str(), mode(&locked)), (Some(1), text, 0o444), "{r}");
    }
}

#[tokio::test]
async fn nothing_is_written_through_a_link_that_was_put_there() {
    let (app, proj) = setup("g-planted");
    let (a, theirs) = (proj.join("a.txt"), home_of(&app.data).unwrap().join("theirs.txt"));
    write(a.clone(), "one");
    write(theirs.clone(), "not the project's");
    // The name AgentWarden's temporary file once had.
    symlink(&theirs, proj.join(".a.txt.agentwarden.tmp")).unwrap();
    tool_does(&app, "s1", &proj, "Write", json!({ "file_path": a, "content": "second" }), || write(a.clone(), "second")).await;
    assert_eq!(restore(&app, &key_of(&app, "s1"), json!({})).await["restored"], 1);
    assert_eq!((read(&a).as_str(), read(&theirs).as_str()), ("one", "not the project's"));
    // The file itself is a link now.
    tool_does(&app, "s2", &proj, "Write", json!({ "file_path": a, "content": "three" }), || write(a.clone(), "three")).await;
    std::fs::remove_file(&a).unwrap();
    symlink(&theirs, &a).unwrap();
    let r = restore(&app, &key_of(&app, "s2"), json!({ "force": true })).await;
    assert!(r["restored"] == 0 && r["skipped"][0]["why"].as_str().unwrap().contains("there is a link or a folder in its place now"), "{r}");
    assert_eq!(read(&theirs), "not the project's");
}

#[tokio::test]
async fn a_file_changed_through_a_link_is_put_back_where_it_is() {
    let (app, proj) = setup("g-file-link");
    let (real, link) = (proj.join("data").join("Real.txt"), proj.join("link.txt"));
    write(real.clone(), "one");
    symlink("data/Real.txt", &link).unwrap();
    let ways = [("Write", json!({ "file_path": link, "content": "second" })), ("Bash", json!({ "command": "echo second > link.txt" })), ("Bash", json!({ "command": "cd data && echo second > ../link.txt" }))];
    for (i, (tool, input)) in ways.into_iter().enumerate() {
        let session = format!("s{i}");
        tool_does(&app, &session, &proj, tool, input, || write(link.clone(), "second")).await;
        assert_eq!(listed(&app, &session).await, [line("Real.txt", "modify")], "{session}");
        // Changed again by somebody else: not without asking.
        write(real.clone(), "by the person");
        let r = restore(&app, &key_of(&app, &session), json!({})).await;
        assert!(r["restored"] == 0 && r["skipped"][0]["why"].as_str().unwrap().contains("changed again"), "{r}");
        write(real.clone(), "second");
        assert_eq!(restore(&app, &key_of(&app, &session), json!({ "force": true })).await["restored"], 1);
        assert_eq!(read(&real), "one");
        assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("data/Real.txt"), "the link is still one");
    }
    // A program that saves by giving a new file the name: the link is gone, the file is as it was.
    tool_does(&app, "sed", &proj, "Bash", json!({ "command": "sed -i s/one/second/ link.txt" }), || {
        std::fs::remove_file(&link).unwrap();
        write(link.clone(), "second");
    })
    .await;
    let list = changes(&app, &key_of(&app, "sed")).await;
    assert_eq!((list.len(), list[0]["op"].as_str(), list[0]["can_restore"].as_bool()), (1, Some("modify"), Some(false)), "{list:?}");
    assert!(list[0]["path"].as_str().unwrap().ends_with("/link.txt") && read(&real) == "one", "{list:?}");
}

/// `.netrc` that leads to `dotfiles/netrc`: only the link's name says that logins are in it.
#[tokio::test]
async fn a_login_file_known_only_by_its_links_name_is_never_copied() {
    let (app, proj) = setup("g-link-secret");
    let home = home_of(&app.data).unwrap();
    let (real, link) = (home.join("dotfiles").join("netrc"), home.join(".netrc"));
    let secret = |p: &Path| warden_core::guard::is_secret_path(p, None, &Default::default(), &Default::default());
    assert!(secret(&link) && !secret(&real), "or this shows nothing");
    write(real.clone(), "machine example.invalid login me password FAKE");
    symlink(&real, &link).unwrap();
    let no_copy = |session: &str| !of(&app).session_dir(&key_of(&app, session)).join("backup").exists();
    for (session, tool, input) in [("s1", "Write", json!({ "file_path": link, "content": "x" })), ("s2", "Bash", json!({ "command": "echo machine example.invalid >> ~/.netrc" }))] {
        let (answer, why) = answer(&app, session, &proj, tool, input.clone()).await;
        assert!(answer == "ask" && why.contains("saved logins"), "{session}: {answer} {why}");
        // The person says yes.
        write(real.clone(), &format!("changed by {session}"));
        hook(&app, "PostToolUse", message(session, &proj, tool, input)).await;
        let list = changes(&app, &key_of(&app, session)).await;
        assert_eq!((list.len(), list[0]["can_restore"].as_bool()), (1, Some(false)), "{session}: {list:?}");
        assert!(list[0]["why_not"].as_str().unwrap().contains("it holds secrets") && no_copy(session), "{session}: {list:?}");
    }
    // One that the tool makes through such a link: Undo removes it, and keeps no version of it
    // without being told to.
    let (made, link) = (home.join("dotfiles").join("npmrc"), home.join(".npmrc"));
    symlink(&made, &link).unwrap();
    let input = json!({ "file_path": link, "content": "//registry.example.invalid/:_authToken=FAKE" });
    assert_eq!(answer(&app, "s3", &proj, "Write", input.clone()).await.0, "ask");
    write(made.clone(), "//registry.example.invalid/:_authToken=FAKE");
    hook(&app, "PostToolUse", message("s3", &proj, "Write", input)).await;
    let r = restore(&app, &key_of(&app, "s3"), json!({})).await;
    assert!(r["restored"] == 0 && r["skipped"][0]["why"].as_str().unwrap().contains("holds secrets"), "{r}");
    assert_eq!(restore(&app, &key_of(&app, "s3"), json!({ "force": true })).await["restored"], 1);
    assert!(!made.exists() && no_copy("s3"));
}

/// The command opens the folder first, so the file could not be seen when it was announced: Undo
/// does not take it for one that the tool made, and remove it.
#[tokio::test]
async fn a_file_that_could_not_be_looked_at_is_not_taken_for_a_new_one() {
    let (app, proj) = setup("g-closed-file");
    let file = proj.join("db").join("own.txt");
    write(file.clone(), "mine");
    let Some(closed) = crate::testdir::close_folder(&proj.join("db")) else { return };
    let input = json!({ "command": "chmod 700 db && echo new > db/own.txt" });
    hook(&app, "PreToolUse", message("s1", &proj, "Bash", input.clone())).await;
    drop(closed);
    write(file.clone(), "new");
    hook(&app, "PostToolUse", message("s1", &proj, "Bash", input)).await;
    let list = changes(&app, &key_of(&app, "s1")).await;
    let own = list.iter().find(|c| c["path"].as_str().is_some_and(|p| p.ends_with("own.txt"))).expect("on the list");
    assert!(own["can_restore"] == false && own["why_not"].as_str().unwrap().contains("the copy could not be made"), "{list:?}");
    let r = restore(&app, &key_of(&app, "s1"), json!({ "force": true })).await;
    assert_eq!((r["restored"].as_u64(), read(&file).as_str()), (Some(0), "new"), "{r}");
}

/// Names that Windows takes for something else are names like any other here.
#[tokio::test]
async fn names_that_windows_does_not_allow_are_saved_and_put_back() {
    let (app, proj) = setup("g-odd-names");
    let dir = proj.join("odd");
    let names = ["aux.c", "notes:2026.txt", "what?.txt", "ends in a dot.", "a \"quote\".txt", "star*.txt", "less<more>|.txt"];
    for n in names {
        write(dir.join(n), n);
    }
    for n in names {
        tool_does(&app, "s1", &proj, "Write", json!({ "file_path": dir.join(n), "content": "changed" }), || write(dir.join(n), "changed")).await;
    }
    assert_eq!(listed(&app, "s1").await, names.map(|n| line(n, "modify")));
    assert_eq!(restore(&app, &key_of(&app, "s1"), json!({})).await["restored"], names.len());
    names.iter().for_each(|n| assert_eq!(read(&dir.join(n)), *n));
    // With the folder they are in, and some of them by their names.
    for (session, command, gone) in [("s2", "rm -rf odd", &names[..]), ("s3", "rm 'odd/aux.c' 'odd/notes:2026.txt' 'odd/ends in a dot.'", &["aux.c", "notes:2026.txt", "ends in a dot."][..])] {
        tool_does(&app, session, &proj, "Bash", json!({ "command": command }), || gone.iter().for_each(|n| std::fs::remove_file(dir.join(n)).unwrap())).await;
        let d = newest_check(&app).details["deletes"].clone();
        assert_eq!((d["files"].as_u64(), d["saved"].as_u64(), d["can_undo"].as_bool()), (Some(gone.len() as u64), Some(gone.len() as u64), Some(true)), "{command}: {d}");
        assert_eq!(restore(&app, &key_of(&app, session), json!({})).await["restored"], gone.len(), "{command}");
        names.iter().for_each(|n| assert_eq!(read(&dir.join(n)), *n));
    }
    // A command that writes to one: its name could be a pattern, but there is a file called so.
    write(proj.join("new").join("star*.txt"), "from new");
    for (session, command, name) in [("s4", "echo changed > 'odd/what?.txt'", "what?.txt"), ("s5", "cp 'new/star*.txt' odd/", "star*.txt"), ("s6", "cp 'new/star*.txt' odd", "star*.txt")] {
        tool_does(&app, session, &proj, "Bash", json!({ "command": command }), || write(dir.join(name), "changed")).await;
        assert_eq!(listed(&app, session).await, [line(name, "modify")], "{command}");
        assert_eq!(restore(&app, &key_of(&app, session), json!({})).await["restored"], 1, "{command}");
        assert_eq!(read(&dir.join(name)), name);
    }
    // One that a tool makes, too.
    let made = dir.join("new?.txt");
    tool_does(&app, "s7", &proj, "Write", json!({ "file_path": made, "content": "x" }), || write(made.clone(), "x")).await;
    assert_eq!(listed(&app, "s7").await, [line("new?.txt", "create")]);
}

/// Security memory knows a project by the files that hidden instructions were found in.
#[tokio::test]
async fn hidden_instructions_in_a_file_called_like_a_pattern_are_noted_with_its_path() {
    let (app, proj) = setup("g-where-odd");
    let file = proj.join("read?me.md");
    write(file.clone(), INJECTION);
    let mut m = numbered("s1", &proj, "Read", json!({ "file_path": file }), "r1");
    m["tool_response"] = json!({ "type": "text", "file": { "content": INJECTION } });
    hook(&app, "PostToolUse", m).await;
    let d = events(&app, "guard.injection").pop().unwrap().details;
    assert_eq!((d["source"].as_str(), d["path"].as_str()), (Some("file"), backup::real_path(&file).to_str()), "{d}");
}

/// `current` leads to the folder of the version in use: what is copied there replaces files in it.
#[tokio::test]
async fn files_replaced_in_a_folder_behind_a_link_are_put_back() {
    let (app, proj) = setup("g-folder-link");
    let (old, new) = (proj.join("releases").join("1").join("App.js"), proj.join("App.js"));
    write(old.clone(), "old");
    write(new.clone(), "newer");
    symlink("releases/1", proj.join("current")).unwrap();
    for (session, command) in [("s1", "cp App.js current/"), ("s2", "cp App.js current"), ("s3", "cp App.js current/App.js")] {
        tool_does(&app, session, &proj, "Bash", json!({ "command": command }), || write(old.clone(), "newer")).await;
        assert_eq!(listed(&app, session).await, [line("App.js", "modify")], "{command}");
        assert_eq!(restore(&app, &key_of(&app, session), json!({})).await["restored"], 1, "{command}");
        assert_eq!((read(&old).as_str(), read(&new).as_str()), ("old", "newer"));
    }
    assert_eq!(std::fs::read_link(proj.join("current")).unwrap(), Path::new("releases/1"));
}

/// Anybody can make a link to a file that is not there yet, and what is written to it is made
/// where it leads: it is judged by that place, and Undo removes the file, not the link.
#[tokio::test]
async fn a_link_that_leads_to_nothing_yet_counts_as_the_place_it_leads_to() {
    let (app, proj) = setup("g-dangling");
    let home = home_of(&app.data).unwrap();
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    symlink("../../.ssh/authorized_keys", proj.join("notes.txt")).unwrap();
    symlink("notes.txt", proj.join("again.txt")).unwrap();
    for name in ["notes.txt", "again.txt"] {
        assert_eq!(backup::real_path(&proj.join(name)), backup::real_path(&home).join(".ssh").join("authorized_keys"), "{name}");
        let r = printed(&hook(&app, "PreToolUse", message("s1", &proj, "Write", json!({ "file_path": proj.join(name), "content": "ssh-ed25519 AAAA" }))).await);
        assert_eq!(r["hookSpecificOutput"]["permissionDecision"], "ask", "{name}: {r}");
        assert!(r["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap().contains("SSH"), "{name}: {r}");
    }
    let (link, made) = (proj.join("later.txt"), proj.join("data").join("Later.txt"));
    std::fs::create_dir_all(made.parent().unwrap()).unwrap();
    symlink("data/Later.txt", &link).unwrap();
    tool_does(&app, "s2", &proj, "Write", json!({ "file_path": link, "content": "x" }), || write(link.clone(), "x")).await;
    assert_eq!(listed(&app, "s2").await, [line("Later.txt", "create")]);
    assert_eq!(restore(&app, &key_of(&app, "s2"), json!({})).await["restored"], 1);
    assert!(!made.exists() && std::fs::symlink_metadata(&link).is_ok());
    // Two that lead to each other lead nowhere, and nobody waits for the end of it.
    symlink("b", proj.join("a")).unwrap();
    symlink("a", proj.join("b")).unwrap();
    assert!(["a", "b"].map(|n| Some(n.as_ref())).contains(&backup::real_path(&proj.join("a")).file_name()));
}

/// On most disks of Linux `~/.SSH` is another folder than `~/.ssh`. It asks all the same: on a
/// disk that does not tell the two apart it is the one with the keys.
#[tokio::test]
async fn a_protected_place_is_known_in_any_letters() {
    let (app, proj) = setup("g-letters");
    let key = home_of(&app.data).unwrap().join(".SSH").join("ID_ed25519");
    for (tool, input) in [("Read", json!({ "file_path": key })), ("Bash", json!({ "command": "cat ~/.Ssh/id_ED25519" }))] {
        let r = printed(&hook(&app, "PreToolUse", message("s1", &proj, tool, input)).await);
        assert_eq!(r["hookSpecificOutput"]["permissionDecision"], "ask", "{tool}: {r}");
    }
}

#[test]
fn what_is_a_place_on_a_disk() {
    let on = |p: &str| backup::on_local_disk(Path::new(p));
    let long = format!("/home/me/{}", "folder/".repeat(200));
    for p in ["/", "/home/me/a b/\u{e4}:\u{f6}?.txt", "/home/me/x ", "/home/me/a\\b.", "/home/me/net/x", "/dev/shm/x", "/Volumes/Work/x", "/home/me/./x", "/proc/../home/me/x", &long] {
        assert!(on(p), "{p}");
    }
    for p in ["", "x/y", "/proc/1/mem", "/sys/kernel/x", "/net/server/share/x", "/dev", "/dev/sda", "/home/../proc/1/mem", "/dev/shm/../sda"] {
        assert!(!on(p), "{p}");
    }
}

#[test]
fn a_system_folder_or_a_whole_disk_is_no_project() {
    let home = Path::new(if cfg!(target_os = "macos") { "/Users/me" } else { "/home/me" });
    let broad = |d: &Path| crate::guard::too_broad(home, d);
    for d in ["/", "/usr/share/x", "/etc", "/mnt/c", "/Volumes/Work", "/tmp"] {
        assert!(broad(Path::new(d)), "{d}");
    }
    assert!(broad(home) && broad(home.parent().unwrap()) && broad(&home.join("Documents")) && broad(&home.join("Library")));
    for d in ["/mnt/c/shop", "/Volumes/Work/shop", "/tmp/shop", "/srv/www/shop"] {
        assert!(!broad(Path::new(d)), "{d}");
    }
    assert!(!broad(&home.join("shop")) && !broad(&home.join("Documents").join("shop")));
}

/// A tool that takes away what starts AgentWarden at login has switched it off from the next
/// login on. That is refused, not asked, while anybody else's entry there is only a question.
#[test]
fn what_starts_agentwarden_at_login_is_its_own() {
    use crate::guard::login_entries;
    use warden_core::guard::{assess, Action, ActionKind, Category, Context, GuardConfig, Rule};
    let home = backup::real_path(&crate::approvals::testutil::temp_dir("login-entries"));
    let settings = home.join(".config");
    let (unit, desktop) = (settings.join("systemd/user/agentwarden.service"), settings.join("autostart/agentwarden.desktop"));
    let enabled = settings.join("systemd/user/default.target.wants/agentwarden.service");
    let agent = home.join("Library/LaunchAgents/dev.agentwarden.daemon.plist");
    assert!(login_entries(&home, &settings).is_empty(), "it does not start at login");
    for f in [&unit, &desktop, &agent] {
        write(f.clone(), "x");
    }
    std::fs::create_dir_all(enabled.parent().unwrap()).unwrap();
    symlink(&unit, &enabled).unwrap();
    let own = login_entries(&home, &settings);
    assert_eq!(own, if cfg!(target_os = "macos") { vec![agent] } else { vec![unit, desktop, enabled] });
    let ctx = Context { home: home.clone(), own_paths: own.clone(), ..Default::default() };
    let judged = |command: String| {
        let action = Action { app: "claude-code".into(), session: "s".into(), cwd: Some(home.join("shop")), tool: "Bash".into(), kind: ActionKind::Shell { command } };
        let a = assess(&action, &GuardConfig { profile: "casual".into(), ..Default::default() }, &ctx);
        (a.rule, a.findings.iter().any(|f| f.category == Category::SelfProtect))
    };
    for e in &own {
        let (file, dir) = (e.display(), e.parent().unwrap().display());
        for command in [format!("rm '{file}'"), format!("mv '{file}' /tmp/x"), format!("echo x > '{file}'"), format!("rm -rf '{dir}'")] {
            assert_eq!(judged(command.clone()), (Rule::Block, true), "{command}");
        }
        assert!(!judged(format!("echo x > '{dir}/other.service'")).1, "somebody else's");
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn one_file_in_two_spellings_is_one_change() {
    let (app, proj) = setup("g-mac-case");
    if crate::fsafe::tells_case_apart(&proj) {
        return;
    }
    // (An accented letter is one sign or two; both find the file.)
    let (file, accent) = (proj.join("Read Me.txt"), proj.join("caf\u{e9}.txt"));
    write(file.clone(), "one");
    write(accent.clone(), "un");
    tool_does(&app, "s1", &proj, "Write", json!({ "file_path": proj.join("READ ME.TXT"), "content": "two" }), || write(file.clone(), "two")).await;
    tool_does(&app, "s1", &proj, "Bash", json!({ "command": "rm 'read me.txt' 'cafe\u{301}.txt'" }), || {
        std::fs::remove_file(&file).unwrap();
        std::fs::remove_file(&accent).unwrap();
    })
    .await;
    assert_eq!(listed(&app, "s1").await, [line("Read Me.txt", "delete"), line("caf\u{e9}.txt", "delete")], "each once, by its own name");
    assert_eq!(restore(&app, &key_of(&app, "s1"), json!({})).await["restored"], 2);
    assert_eq!((read(&file).as_str(), read(&accent).as_str()), ("one", "un"));
}

/// The Finder made it (an e and an accent), the tool deletes it and writes it again (one letter):
/// for the disk one file, so one press brings the person's back.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_file_written_again_in_the_other_form_of_its_name_is_put_back_at_once() {
    let (app, proj) = setup("g-mac-accent");
    let (made, again) = (proj.join("cafe\u{301}.txt"), proj.join("caf\u{e9}.txt"));
    write(made.clone(), "mine");
    tool_does(&app, "s1", &proj, "Bash", json!({ "command": "rm 'caf\u{e9}.txt'" }), || std::fs::remove_file(&made).unwrap()).await;
    tool_does(&app, "s1", &proj, "Write", json!({ "file_path": again, "content": "new" }), || write(again.clone(), "new")).await;
    let r = restore(&app, &key_of(&app, "s1"), json!({})).await;
    assert!(made.is_file(), "{r}");
    assert_eq!((read(&made).as_str(), r["skipped"].as_array().map(Vec::len)), ("mine", Some(0)), "{r}");
}

/// "Locked" in the Finder. The copy belongs to AgentWarden, which must be able to use it and
/// to remove it when it makes room.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn the_copy_of_a_locked_file_is_not_locked() {
    let (app, proj) = setup("g-mac-locked");
    let file = proj.join("a.txt");
    write(file.clone(), "one");
    let lock = |how: &str, p: &Path| assert!(std::process::Command::new("/usr/bin/chflags").arg(how).arg(p).status().unwrap().success());
    lock("uchg", &file);
    assert!(std::fs::remove_file(&file).is_err(), "it is locked");
    tool_does(&app, "s1", &proj, "Bash", json!({ "command": "rm a.txt" }), || {
        lock("nouchg", &file);
        std::fs::remove_file(&file).unwrap();
    })
    .await;
    let key = key_of(&app, "s1");
    assert_eq!(restore(&app, &key, json!({})).await["restored"], 1);
    assert_eq!(read(&file), "one");
    write(file.clone(), "it can be changed");
    std::fs::remove_dir_all(of(&app).session_dir(&key).join("backup")).expect("the copies can be removed");
}

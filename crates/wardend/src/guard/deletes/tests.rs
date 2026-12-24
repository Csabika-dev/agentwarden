//! Working out on disk what a delete hits: paths, patterns, folders, quoting in the three
//! shells, the folders a command rebuilds, git commands that throw work away, and the time
//! limit, entry cap and copy caps, each hit and said. Every file is in a temporary folder.
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use warden_core::deletes::{Stop, Why};
use warden_core::guard::{Action, ActionKind, Context, GuardConfig};

use super::*;

/// A home folder with a project in it, removed again at the end.
struct World {
    home: PathBuf,
    project: PathBuf,
}

impl World {
    fn new(tag: &str) -> World {
        let home = crate::approvals::testutil::temp_dir(&format!("del-{tag}"));
        let project = home.join("code").join("shop");
        std::fs::create_dir_all(&project).unwrap();
        World { home, project }
    }

    fn put(&self, rel: &str, bytes: usize) -> PathBuf {
        let p = self.project.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, vec![b'x'; bytes]).unwrap();
        p
    }

    fn ctx(&self) -> Context {
        // As `guard::context_in` makes it.
        let real = super::backup::real_path;
        Context { home: real(&self.home), ..Default::default() }.also_named(&self.home, real(&self.home)).also_named(&self.project, real(&self.project))
    }

    fn action(&self, shell: &str, command: &str) -> Action {
        Action { app: "claude-code".into(), session: "s".into(), cwd: Some(super::backup::real_path(&self.project)), tool: shell.into(), kind: ActionKind::Shell { command: command.into() } }
    }

    fn look_with(&self, shell: &str, command: &str, facts: &Facts, limits: Limits) -> Found {
        look(&self.action(shell, command), &GuardConfig::default(), &self.ctx(), facts, limits).expect("a delete")
    }

    fn look(&self, shell: &str, command: &str) -> Found {
        self.look_with(shell, command, &Facts::default(), LIMITS)
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn names(f: &Found) -> Vec<String> {
    let mut v: Vec<String> = f.save.iter().map(|p| p.file_name().unwrap().to_string_lossy().to_lowercase()).collect();
    v.sort();
    v
}

#[test]
fn a_folder_is_counted_and_saved_whole() {
    let w = World::new("folder");
    w.put("old/a.txt", 10);
    w.put("old/b.txt", 20);
    w.put("old/deep/c.txt", 30);
    let f = w.look("Bash", "rm -rf old");
    assert_eq!((f.scope.files, f.scope.bytes, f.scope.saved), (3, 60, 3));
    assert_eq!(names(&f), vec!["a.txt", "b.txt", "c.txt"]);
    assert!(f.scope.can_undo() && !f.scope.asks());
    assert_eq!(f.scope.place, "in this project");
    assert_eq!(f.scope.line().unwrap(), "It deletes 3 files (60 bytes) in this project. AgentWarden saves them first, so Undo can put them back.");
    // Without -r a folder is not deleted at all.
    assert_eq!(w.look("Bash", "rm old").scope.files, 0);
    // A file that is not there loses nothing.
    assert_eq!(w.look("Bash", "rm missing.txt").scope.line(), None);
}

#[test]
fn patterns_and_names_found_in_every_folder_below() {
    let w = World::new("patterns");
    w.put("a.log", 1);
    w.put("b.LOG", 1);
    w.put("c.txt", 1);
    w.put("sub/d.log", 1);
    w.put("sub/deeper/e.log", 1);
    assert_eq!(names(&w.look("Bash", "rm -f *.log")), vec!["a.log", "b.log"], "a pattern matches in its own folder only");
    assert_eq!(names(&w.look("Bash", "find . -name '*.log' -delete")), vec!["a.log", "b.log", "d.log", "e.log"]);
    assert_eq!(names(&w.look("cmd", "del /s /q *.log")), vec!["a.log", "b.log", "d.log", "e.log"]);
    assert_eq!(names(&w.look("PowerShell", "Get-ChildItem -Recurse -Filter *.log | Remove-Item")), vec!["a.log", "b.log", "d.log", "e.log"]);
    assert_eq!(names(&w.look("Bash", "rm sub/*/*.log")), vec!["e.log"], "a pattern in the middle of a path");
    // `del folder` empties it; `del /s folder` takes everything below it.
    assert_eq!(names(&w.look("cmd", "del /q sub")), vec!["d.log"]);
    assert_eq!(names(&w.look("cmd", "del /s /q sub")), vec!["d.log", "e.log"]);
    // Tests besides the name: at most this many.
    let f = w.look("Bash", "find . -name '*.log' -mtime +30 -delete");
    assert!(f.scope.at_most && f.scope.line().unwrap().starts_with("It deletes up to 4 files"), "{:?}", f.scope.line());
}

#[test]
fn quoting_in_three_shells_leads_to_the_same_files() {
    let w = World::new("quoting");
    w.put("Old Stuff/one.txt", 5);
    w.put("Old Stuff/two [1].txt", 5);
    for (sh, cmd) in [
        ("Bash", "rm -rf \"Old Stuff\""),
        ("Bash", "rm -rf 'Old Stuff'"),
        ("Bash", "rm -rf Old\\ Stuff"),
        ("PowerShell", "Remove-Item -Recurse -Force 'Old Stuff'"),
        ("PowerShell", "Remove-Item -LiteralPath \"Old Stuff\" -Recurse"),
        ("cmd", "rd /s /q \"Old Stuff\""),
        ("Bash", "cmd /c \"rd /s /q \\\"Old Stuff\\\"\""),
    ] {
        let f = w.look(sh, cmd);
        assert_eq!(names(&f), vec!["one.txt", "two [1].txt"], "{sh}: {cmd}");
    }
    // A full path written in each shell's own way.
    let full = super::backup::real_path(&w.project).join("Old Stuff");
    let win = full.to_string_lossy().to_string();
    for (sh, cmd) in [("PowerShell", format!("Remove-Item -Recurse '{win}'")), ("cmd", format!("rmdir /s /q \"{win}\"")), ("Bash", format!("rm -rf '{}'", win.replace('\\', "/")))] {
        assert_eq!(w.look(sh, &cmd).scope.files, 2, "{sh}: {cmd}");
    }
}

#[test]
fn rebuilt_folders_are_left_out() {
    let w = World::new("rebuilt");
    for i in 0..50 {
        w.put(&format!("app/node_modules/pkg/f{i}.js"), 100);
    }
    w.put("app/target/debug/big.bin", 1000);
    w.put("app/src/main.rs", 12);
    let f = w.look("Bash", "rm -rf app");
    assert_eq!((f.scope.files, names(&f)), (1, vec!["main.rs".to_string()]));
    assert_eq!(f.scope.rebuilt, vec!["node_modules".to_string(), "target".to_string()]);
    assert!(f.scope.line().unwrap().contains("(node_modules and target are left out: a command can rebuild them)"), "{:?}", f.scope.line());
    // Outside a project only names nobody gives a folder of their own count as rebuilt.
    let other = w.home.join("old").join("target");
    std::fs::create_dir_all(other.join("node_modules")).unwrap();
    std::fs::write(other.join("notes.txt"), "mine").unwrap();
    std::fs::write(other.join("node_modules").join("x.js"), "x").unwrap();
    let f = w.look("Bash", &format!("rm -rf '{}'", w.home.join("old").display()));
    assert_eq!((f.scope.files, f.scope.rebuilt.clone()), (1, vec!["node_modules".to_string()]));
}

#[test]
fn what_cannot_be_saved_makes_it_ask() {
    let w = World::new("lost");
    w.put("media/clip.txt", 10);
    let big = w.project.join("media").join("film.mp4");
    std::fs::File::create(&big).unwrap().set_len(super::backup::MAX_FILE + 1).unwrap();
    w.put("media/.env", 10);
    let f = w.look("Bash", "rm -rf media");
    assert!(f.scope.asks() && !f.scope.can_undo());
    assert_eq!(names(&f), vec!["clip.txt"]);
    let mut lost: Vec<(String, Why)> = f.lost.iter().map(|(p, w)| (p.file_name().unwrap().to_string_lossy().into_owned(), *w)).collect();
    lost.sort();
    assert_eq!(lost, vec![(".env".to_string(), Why::Secret), ("film.mp4".to_string(), Why::TooBig)]);
    let line = f.scope.line().unwrap();
    assert!(line.contains("AgentWarden cannot undo this: 1 file is larger than 20 MB and 1 file holds secrets, which are never copied. It saves the other 1 first."), "{line}");
    // The session's room: what the copies would take on top of what it holds.
    let full = Facts { used: super::backup::MAX_SESSION - 5, ..Default::default() };
    let f = w.look_with("Bash", "rm -rf media/clip.txt", &full, LIMITS);
    assert_eq!(f.scope.lost.iter().map(|l| l.why).collect::<Vec<_>>(), vec![Why::SessionFull]);
    assert!(f.scope.line().unwrap().contains("this session's copies would pass 500 MB"));
    // The disk's room.
    let f = w.look_with("Bash", "rm -rf media/clip.txt", &Facts { free: Some(1024), ..Default::default() }, LIMITS);
    assert_eq!(f.scope.lost.iter().map(|l| l.why).collect::<Vec<_>>(), vec![Why::DiskFull]);
    assert!(f.save.is_empty() && f.scope.line().unwrap().contains("there is not enough free disk space for the copies"));
    // A file the session already holds a copy of, or made itself, loses nothing.
    let known = Facts { known: [(id_of(&super::backup::real_path(&w.project.join("media").join("clip.txt"))), true)].into_iter().collect(), ..Default::default() };
    let f = w.look_with("Bash", "rm media/clip.txt", &known, LIMITS);
    assert_eq!((f.scope.files, f.scope.saved, f.save.len()), (1, 1, 0));
    assert!(f.scope.can_undo());
    // Copies turned off: said, not asked.
    let off = look(&w.action("Bash", "rm -rf media"), &GuardConfig { backups: false, ..Default::default() }, &w.ctx(), &Facts::default(), LIMITS).unwrap();
    assert!(!off.scope.asks() && off.save.is_empty() && off.scope.line().unwrap().contains("copies are turned off"));
}

#[test]
fn a_folder_that_takes_no_copies_is_noticed_before_anything_is_promised() {
    let w = World::new("nofolder");
    w.put("one.txt", 5);
    let copies = w.home.join("data").join("backup");
    let facts = Facts { copies: Some(copies.clone()), ..Default::default() };
    let f = w.look_with("Bash", "rm one.txt", &facts, LIMITS);
    assert!(f.scope.can_undo() && !f.scope.asks());
    assert_eq!(std::fs::read_dir(&copies).unwrap().count(), 0, "nothing is left of the try");
    // A file in the folder's place: nothing can be written there.
    std::fs::remove_dir(&copies).unwrap();
    std::fs::write(&copies, "in the way").unwrap();
    let f = w.look_with("Bash", "rm one.txt", &facts, LIMITS);
    assert!(f.scope.asks() && f.save.is_empty());
    assert_eq!(f.lost[0].1, Why::NoFolder);
    assert_eq!(f.scope.line().unwrap(), "It deletes 1 file (5 bytes) in this project, and AgentWarden cannot undo this: the folder it keeps copies in cannot be written.");
    // The person turned copies off: that is said instead, and is no reason to ask.
    let f = look(&w.action("Bash", "rm one.txt"), &GuardConfig { backups: false, ..Default::default() }, &w.ctx(), &facts, LIMITS).unwrap();
    assert!(!f.scope.asks());
    // A file whose copy failed earlier in the session has none now either.
    let known = Facts { known: [(id_of(&super::backup::real_path(&w.project.join("one.txt"))), false)].into_iter().collect(), ..Default::default() };
    let f = w.look_with("Bash", "rm one.txt", &known, LIMITS);
    assert!(f.scope.asks());
    assert_eq!(f.scope.line().unwrap(), "It deletes 1 file (5 bytes) in this project, and AgentWarden cannot undo this: 1 file could not be copied.");
}

#[test]
fn the_time_limit_the_entry_cap_and_the_copy_cap_are_hit_and_said() {
    let w = World::new("limits");
    for i in 0..60 {
        w.put(&format!("many/f{i:02}.txt"), 1);
    }
    // The entry cap.
    let few = Limits { entries: 10, ..LIMITS };
    let f = w.look_with("Bash", "rm -rf many", &Facts::default(), few);
    assert_eq!(f.scope.stopped, Some(Stop::Entries));
    assert!(f.scope.files <= 10 && f.scope.asks());
    let line = f.scope.line().unwrap();
    assert!(line.starts_with(&format!("It deletes at least {} files", f.scope.files)) && line.contains("AgentWarden cannot undo this: it stopped counting after 10 files and folders"), "{line}");
    // The time limit.
    let now = Limits { time: Duration::ZERO, ..LIMITS };
    let f = w.look_with("Bash", "rm -rf many", &Facts::default(), now);
    assert_eq!(f.scope.stopped, Some(Stop::Time));
    assert!(f.scope.asks() && f.scope.line().unwrap().contains("it stopped counting after 0 ms"), "{:?}", f.scope.line());
    // The copy cap.
    let five = Limits { save: 5, ..LIMITS };
    let f = w.look_with("Bash", "rm -rf many", &Facts::default(), five);
    assert_eq!((f.scope.files, f.save.len(), f.scope.stopped), (60, 5, None));
    assert_eq!(f.scope.lost, vec![warden_core::deletes::Lost { why: Why::TooMany, files: 55, bytes: 55 }]);
    assert!(f.scope.line().unwrap().contains("it saves at most 5 files for one command. It saves the other 5 first."), "{:?}", f.scope.line());
    assert_eq!(f.lost.len(), MAX_LOST_LISTED.min(55), "the first ones are listed by name");
    // Within all limits nothing is said about them.
    assert!(w.look("Bash", "rm -rf many").scope.can_undo());
}

/// Another user's folder (a database's), or on a Mac one that the person closed to AgentWarden.
#[test]
fn a_folder_that_cannot_be_looked_into_is_lost_not_empty() {
    let w = World::new("closed");
    w.put("db/own.txt", 5);
    w.put("db/inner/a.txt", 5);
    w.put("note.tmp", 5);
    let Some(_closed) = crate::testdir::close_folder(&w.project.join("db").join("inner")) else { return };
    let closed = vec![Lost { why: Why::Closed, files: 1, bytes: 0 }];
    for cmd in ["rm -rf db", "sudo rm -rf db", "find db -delete"] {
        let f = w.look("Bash", cmd);
        assert_eq!((f.scope.files, names(&f), &f.scope.lost), (1, vec!["own.txt".to_string()], &closed), "{cmd}");
        assert!(f.scope.asks() && !f.scope.can_undo(), "{cmd}");
        assert!(f.scope.line().unwrap().contains("cannot undo this: 1 folder could not be looked into. It saves the other 1 first."), "{cmd}: {:?}", f.scope.line());
    }
    // The command names the folder itself.
    for cmd in ["rm db/inner/*.txt", "rm -rf db/inner", "rm -rf db/inner/*"] {
        let f = w.look("Bash", cmd);
        assert_eq!((f.scope.files, f.scope.missing, &f.scope.lost), (0, 0, &closed), "{cmd}");
        assert!(f.scope.asks(), "{cmd}");
    }
    // One file in it. (Windows still finds that by its name.)
    #[cfg(unix)]
    for cmd in ["rm db/inner/a.txt", "sudo rm db/inner/not-there.txt", "cd db/inner && rm a.txt"] {
        let f = w.look("Bash", cmd);
        assert_eq!((f.scope.files, f.scope.missing, &f.scope.lost), (0, 0, &closed), "{cmd}");
    }
    // A search comes past it, and the command that searches may not look there either.
    for cmd in ["find . -name '*.tmp' -delete".to_string(), any_depth("rm -f **/*.tmp")] {
        let f = w.look("Bash", &cmd);
        assert_eq!(names(&f), ["note.tmp"], "{cmd}");
        assert!(f.scope.can_undo() && !f.scope.asks(), "{cmd}: {:?}", f.scope);
    }
    let git = w.look("Bash", "git checkout .");
    assert!(git.scope.lost.is_empty() && !git.scope.asks(), "{:?}", git.scope);
    // git in the closed folder itself, or with other rights.
    for cmd in ["cd db/inner && git checkout .", "sudo git checkout ."] {
        let f = w.look("Bash", cmd);
        assert!(f.scope.lost == closed && f.scope.asks(), "{cmd}: {:?}", f.scope);
    }
    // Windows finds a file there by its name, and so knows that there is none.
    #[cfg(windows)]
    {
        assert_eq!(names(&w.look("Bash", "rm db/inner/a.txt")), ["a.txt"]);
        let f = w.look("Bash", "rm db/inner/not-there.txt");
        assert_eq!((f.scope.files, f.scope.missing, f.scope.lost.len()), (0, 1, 0));
    }
    // One with other rights may, or one that changes them first.
    for cmd in ["sudo find . -name '*.tmp' -delete".to_string(), any_depth("sudo -n rm -f **/*.tmp"), "chmod -R u+rwX db; find . -name '*.tmp' -delete".into()] {
        let f = w.look("Bash", &cmd);
        assert!(f.scope.lost == closed && f.scope.asks(), "{cmd}: {:?}", f.scope);
    }
}

/// `rm **/*.txt` as the shell of this system reads it, or on Windows one that was told to: any
/// depth, the folder itself included.
fn any_depth(command: &str) -> String {
    if cfg!(windows) { format!("shopt -s globstar; {command}") } else { command.to_string() }
}

#[test]
fn two_stars_in_the_middle_of_a_path_are_any_depth() {
    let w = World::new("any-depth");
    for (file, bytes) in [("top.txt", 1), ("a/one.txt", 2), ("a/b/two.txt", 4), ("node_modules/x/three.txt", 8), ("a/b/notes.md", 16), ("cache/c1", 1), ("a/cache/c2", 1), ("a/b/cache/deep/c3", 1), (".hidden/four.txt", 1), ("a/.hidden/five.txt", 1)] {
        w.put(file, bytes);
    }
    let look = |command: &str| w.look("Bash", &any_depth(command));
    // Git Bash on Windows: one folder, as it always was.
    #[cfg(windows)]
    {
        let f = w.look("Bash", "rm **/*.txt");
        assert!(names(&f).contains(&"one.txt".to_string()) && !names(&f).contains(&"two.txt".to_string()) && !f.scope.at_most, "{:?}", f.save);
    }
    let f = look("rm **/*.txt");
    assert_eq!(names(&f), ["one.txt", "top.txt", "two.txt"]);
    assert_eq!(f.scope.line().unwrap(), "It deletes up to 3 files (7 bytes) in this project (node_modules is left out: a command can rebuild it). AgentWarden saves them first, so Undo can put them back.");
    assert_eq!(names(&look("rm a/**/two.txt")), ["two.txt"]);
    assert_eq!(names(&look("rm -rf **/cache")), ["c1", "c2", "c3"]);
    // At the end of a path: the files at any depth, too.
    assert_eq!(names(&look("rm a/b/**")), ["c3", "notes.md", "two.txt"]);
    // What a link leads to is not looked behind.
    let elsewhere = w.home.join("precious");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("p.txt"), "p").unwrap();
    crate::testdir::link_folder(&w.project.join("a").join("link"), &elsewhere);
    assert_eq!(names(&look("rm **/*.txt")), ["one.txt", "top.txt", "two.txt"]);
    crate::testdir::remove_link(&w.project.join("a").join("link"));
    // More than is looked at: said, and never "all of it".
    for i in 0..30 {
        w.put(&format!("many/{i}.dat"), 1);
    }
    for cmd in ["rm **/*.txt", "rm -rf **/cache", "rm -f **/cache/c1"] {
        let f = w.look_with("Bash", &any_depth(cmd), &Facts::default(), Limits { entries: 20, ..LIMITS });
        assert_eq!(f.scope.stopped, Some(Stop::Entries), "{cmd}");
        assert!(f.scope.asks() && f.scope.line().unwrap().contains("it stopped counting after 20 files and folders"), "{cmd}: {:?}", f.scope.line());
    }
}

/// The shells themselves say what a pattern takes: nothing that was not counted.
#[cfg(unix)]
#[test]
fn no_shell_takes_more_than_is_counted() {
    let w = World::new("shells");
    for f in ["top.txt", "a/one.txt", "a/b/two.txt", "a/b/c/d/three.txt", "a/b/notes.md", ".hidden/four.txt", "a/.hidden/five.txt", "caf\u{e9} 1.txt", "cafe\u{301} 2.txt", "cafe 3.txt", "\u{dc}bung.md", "a/U\u{308}bung.md"] {
        w.put(f, 1);
    }
    let globstar: &[&str] = if cfg!(target_os = "macos") { &["-c"] } else { &["-O", "globstar", "-c"] };
    let shells: Vec<(&str, &[&str])> = [("/bin/zsh", &["-fc"][..]), ("/usr/bin/zsh", &["-fc"][..]), ("/bin/bash", globstar)].into_iter().filter(|(shell, _)| Path::new(shell).exists()).collect();
    let mut taken = vec![];
    for pattern in ["**/*.txt", "a/**/two.txt", "a/b/**", "**", "*/*.txt", "**/\u{dc}bung.*", "**/U\u{308}bung.*", r"caf?\ ?.txt", "caf\u{e9}*.txt", "cafe\u{301}*.txt", "cafe*.txt", r"[cd]af*\ [12].txt"] {
        let counted: Vec<String> = w.look("Bash", &format!("rm -f {pattern}")).save.iter().map(|p| id_of(p)).collect();
        for (shell, args) in &shells {
            let list = format!("for f in {pattern}; do [ -f \"$f\" ] && printf '%s\\n' \"$f\"; done");
            let out = std::process::Command::new(shell).args(*args).arg(list).env("LC_ALL", if cfg!(target_os = "macos") { "en_US.UTF-8" } else { "C.UTF-8" }).current_dir(&w.project).output().unwrap();
            let files: Vec<String> = String::from_utf8(out.stdout).unwrap().lines().map(|l| id_of(&super::backup::real_path(&w.project.join(l)))).collect();
            assert!(files.iter().all(|f| counted.contains(f)), "{shell} {pattern}: takes {files:?}, counted {counted:?}");
            taken.push((*shell, pattern, files.len()));
        }
    }
    // Or this shows nothing: the files at every depth were taken, and on a Mac those with an
    // accent in the other form.
    let took = |pattern: &str| taken.iter().filter(|t| t.1 == pattern).map(|t| t.2).max();
    assert_eq!((took("**/*.txt"), took("a/**/two.txt"), took("a/b/**")), (Some(7), Some(1), Some(if cfg!(target_os = "macos") { 2 } else { 3 })), "{taken:?}");
    let both = if cfg!(target_os = "macos") { 2 } else { 1 };
    assert_eq!((took("**/\u{dc}bung.*"), took("caf\u{e9}*.txt"), took(r"caf?\ ?.txt")), (Some(both), Some(both), Some(both + 1)), "{taken:?}");
}

#[test]
fn the_place_is_named_the_way_a_person_knows_it() {
    let w = World::new("place");
    let docs = w.home.join("Documents").join("old");
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::write(docs.join("letter.txt"), "dear").unwrap();
    let f = w.look("Bash", "rm -rf ~/Documents/old");
    assert_eq!((f.scope.files, f.scope.place.as_str()), (1, "in Documents"));
    let notes = w.home.join("old-notes");
    std::fs::create_dir_all(&notes).unwrap();
    std::fs::write(notes.join("n.txt"), "n").unwrap();
    assert_eq!(w.look("PowerShell", "Remove-Item -Recurse $env:USERPROFILE\\old-notes").scope.place, "in your home folder");
    // Somewhere else: the folder as it is written on disk.
    let other = crate::approvals::testutil::temp_dir("del-elsewhere");
    std::fs::write(other.join("x.txt"), "x").unwrap();
    let f = w.look("Bash", &format!("rm -rf '{}'", other.display()));
    assert_eq!(f.scope.place, format!("in {}", super::backup::pretty(&super::backup::real_path(&other)).display()));
    let _ = std::fs::remove_dir_all(other);
}

#[test]
fn what_cannot_be_worked_out_is_said() {
    let w = World::new("unclear");
    w.put("out/a.txt", 1);
    let f = w.look("Bash", "rm -rf $BUILD_DIR/out");
    assert_eq!((f.scope.files, f.scope.unclear.len()), (0, 1));
    assert!(!f.scope.asks());
    assert_eq!(f.scope.line().unwrap(), "AgentWarden could not work out what this deletes: \"$BUILD_DIR/out\" is only known when the command runs, so nothing of it is counted or saved.");
    // A network share is never opened.
    let f = w.look("Bash", "rm -rf //fileserver/share/team");
    // Linux and macOS have no such paths: this is the local folder /fileserver, not there.
    if !cfg!(windows) {
        assert!(f.scope.lost.is_empty() && !f.scope.asks() && f.scope.missing == 1, "{:?}", f.scope);
        return;
    }
    assert_eq!(f.scope.lost.iter().map(|l| l.why).collect::<Vec<_>>(), vec![Why::NotLocal]);
    assert!(f.scope.asks() && f.scope.line().unwrap().contains("is not on this PC's own disk"));
}

#[cfg(unix)]
#[test]
fn a_link_is_never_followed() {
    let w = World::new("link");
    let elsewhere = w.home.join("precious");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("p.txt"), "p").unwrap();
    w.put("dir/own.txt", 1);
    std::os::unix::fs::symlink(&elsewhere, w.project.join("dir").join("link")).unwrap();
    let f = w.look("Bash", "rm -rf dir");
    assert_eq!(names(&f), vec!["own.txt"], "nothing behind the link is counted");
    assert_eq!(f.lost.iter().map(|(_, w)| *w).collect::<Vec<_>>(), vec![Why::Link]);
}

/// What lies there is no file on a disk of this computer. `/net/<name>` is another computer,
/// which even looking would contact.
#[cfg(unix)]
#[test]
fn another_computers_files_and_the_kernels_are_never_opened() {
    let w = World::new("no-disk");
    for p in ["/net/fileserver/share/team", "/proc/1/root/x", "/dev/disk2"] {
        let f = w.look("Bash", &format!("rm -rf {p}"));
        assert_eq!(f.scope.lost.iter().map(|l| l.why).collect::<Vec<_>>(), vec![Why::NotLocal], "{p}");
        assert!(f.scope.asks() && f.save.is_empty(), "{p}");
    }
}

/// The rules compare in lower case, and know a name only so where they worked it out (the
/// folder a command goes to first, a variable). On disk it is found as it is called there.
#[cfg(unix)]
#[test]
fn a_name_that_was_worked_out_is_found_as_it_is_on_disk() {
    let w = World::new("own-case");
    w.put("Sub/File.txt", 5);
    w.put("Sub/Deep/Other.TXT", 7);
    for (cmd, file) in [
        ("cd Sub && rm File.txt", "Sub/File.txt"),
        ("D=Sub; rm $D/File.txt", "Sub/File.txt"),
        ("cd Sub && rm -rf Deep", "Sub/Deep/Other.TXT"),
        ("cd Sub/Deep && rm *.TXT", "Sub/Deep/Other.TXT"),
        ("cd Sub && find Deep -name '*.TXT' -delete", "Sub/Deep/Other.TXT"),
    ] {
        let f = w.look("Bash", cmd);
        assert!(f.scope.can_undo() && f.save.len() == 1 && f.save[0].ends_with(file), "{cmd}: {:?} {:?}", f.save, f.scope);
    }
    // What the look took in full is known by the folder's own name.
    let f = w.look("Bash", "rm -rf Sub/*");
    assert!(f.covered.contains(&id_of(&super::backup::real_path(&w.project.join("Sub")))), "{:?}", f.covered);
}

/// Linux, and a Mac's disk that was made so. (Elsewhere the second name is the same file.)
#[cfg(unix)]
#[test]
fn two_names_that_differ_only_in_capital_letters_are_two_files() {
    let w = World::new("two-cases");
    if !fsafe::tells_case_apart(&w.project) {
        return;
    }
    w.put("old/README", 3);
    w.put("old/readme", 4);
    let f = w.look("Bash", "rm -rf old");
    assert_eq!((f.scope.files, f.scope.bytes, f.save.len()), (2, 7, 2));
    // By its name, only the one that is meant; where the name was worked out, both.
    assert_eq!(w.look("Bash", "rm old/README").scope.bytes, 3);
    assert_eq!(w.look("Bash", "cd old && rm README").save.len(), 2);
    // A copy of one is no copy of the other.
    let one = Facts { known: [(id_of(&super::backup::real_path(&w.project.join("old/README"))), true)].into_iter().collect(), ..Default::default() };
    let f = w.look_with("Bash", "rm -rf old", &one, LIMITS);
    assert!(f.scope.can_undo() && f.save.len() == 1 && f.save[0].ends_with("old/readme"), "{:?}", f.save);
}

#[cfg(windows)]
#[test]
fn a_junction_is_never_followed() {
    use std::os::windows::process::CommandExt;
    let w = World::new("junction");
    let elsewhere = w.home.join("precious");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("p.txt"), "p").unwrap();
    w.put("dir/own.txt", 1);
    let link = w.project.join("dir").join("link");
    let made = std::process::Command::new("cmd").raw_arg(format!("/c mklink /J \"{}\" \"{}\"", link.display(), elsewhere.display())).output().is_ok_and(|o| o.status.success());
    if !made {
        eprintln!("skipped: no junction could be made here");
        return;
    }
    let f = w.look("Bash", "rm -rf dir");
    assert_eq!(names(&f), vec!["own.txt"], "nothing behind the junction is counted");
    assert_eq!(f.lost.iter().map(|(_, w)| *w).collect::<Vec<_>>(), vec![Why::Link]);
    // A target reached through the junction is not looked behind either.
    let f = w.look("Bash", "rm -rf dir/link/p.txt");
    assert!(f.save.is_empty() && f.lost.iter().any(|(_, w)| *w == Why::Link), "{:?}", f.lost);
    let _ = std::fs::remove_dir(&link);
}

/// Windows marks a folder in OneDrive the way it marks a link. It is none, and on many PCs all of
/// Documents and the desktop is in there.
#[cfg(windows)]
#[test]
fn a_project_in_onedrive_is_saved_like_any_other() {
    let mut w = World::new("onedrive");
    w.project = w.home.join("OneDrive").join("Documents").join("shop");
    w.put("old/a.txt", 10);
    w.put("old/deep/b.txt", 20);
    w.put("notes.txt", 5);
    let there = w.put("film.bin", 20_000);
    let Some(_kept) = fsafe::cloud::Kept::new(&w.home.join("OneDrive"), &[&there]) else { return };
    for (shell, command, files) in [("Bash", "rm -rf old", 2), ("PowerShell", "Remove-Item -Recurse old", 2), ("Bash", "rm notes.txt", 1), ("Bash", "rm old/deep/*.txt", 1)] {
        let f = w.look(shell, command);
        assert_eq!((f.scope.files, f.scope.saved, f.lost.len()), (files, files, 0), "{command}: {:?}", f.lost);
        assert!(f.scope.can_undo() && !f.scope.asks(), "{command}");
    }
    // A file that is only in the cloud cannot be copied without fetching it.
    let f = w.look("Bash", "rm film.bin");
    assert_eq!(f.lost.iter().map(|(_, w)| *w).collect::<Vec<_>>(), vec![Why::Cloud]);
}

/// Sets a file's time of change.
fn age(p: &Path, t: SystemTime) {
    std::fs::OpenOptions::new().write(true).open(p).unwrap().set_modified(t).unwrap();
}

#[test]
fn git_commands_save_what_changed_since_the_session_started() {
    let w = World::new("git");
    std::fs::create_dir_all(w.project.join(".git").join("objects")).unwrap();
    std::fs::write(w.project.join(".git").join("index"), "x").unwrap();
    let long_ago = SystemTime::now() - Duration::from_secs(86_400);
    for f in ["README.md", "src/old.rs", "src/lib/keep.rs"] {
        age(&w.put(f, 10), long_ago);
    }
    w.put("src/changed.rs", 20);
    w.put("src/lib/new.rs", 30);
    w.put("node_modules/x/index.js", 5);
    let started = Facts { started: Some(SystemTime::now() - Duration::from_secs(60)), ..Default::default() };
    // From a folder inside the repository: reset --hard reaches all of it.
    let f = w.look_with("Bash", "git -C src reset --hard", &started, LIMITS);
    assert_eq!(names(&f), vec!["changed.rs", "new.rs"]);
    assert!(f.scope.git && !f.scope.can_undo() && !f.scope.asks(), "work from before the session is not saved");
    assert_eq!(f.scope.line().unwrap(), "It throws away work git has not committed. 2 files (50 bytes) changed since this session started in this project (node_modules is left out: a command can rebuild it): AgentWarden saves them first, so Undo can put them back. Changes from before this session that were never committed cannot be saved.");
    // `clean` and `checkout .` reach the folder they run in.
    assert_eq!(names(&w.look_with("Bash", "cd src/lib && git clean -fd", &started, LIMITS)), vec!["new.rs"]);
    assert_eq!(names(&w.look_with("Bash", "git checkout .", &started, LIMITS)), vec!["changed.rs", "new.rs"]);
    // A file named on its own loses its changes whenever they were made.
    assert_eq!(names(&w.look_with("Bash", "git checkout -- README.md", &started, LIMITS)), vec!["readme.md"]);
    // Nothing changed since the start: said plainly.
    let calm = Facts { started: Some(SystemTime::now() + Duration::from_secs(60)), ..Default::default() };
    let f = w.look_with("Bash", "git reset --hard", &calm, LIMITS);
    assert!(f.save.is_empty() && f.scope.line().unwrap().contains("No file here changed since this session started"));
    // A big repository is not a reason to ask about every checkout.
    let f = w.look_with("Bash", "git reset --hard", &started, Limits { entries: 3, ..LIMITS });
    assert!(f.scope.stopped.is_some() && !f.scope.asks());
}

#[test]
fn only_deletes_the_rules_found_are_looked_at() {
    use warden_core::event::Severity;
    use warden_core::guard::{Assessment, Category, Finding, Rule};
    let shell = |c: &str| Action { kind: ActionKind::Shell { command: c.into() }, ..Default::default() };
    let found = |rule, category| Assessment { rule, findings: vec![Finding { category, severity: Severity::Low, what: "x".into(), target: "x".into() }] };
    assert!(wanted(&shell("rm x"), &found(Rule::Allow, Category::Delete)));
    assert!(!wanted(&shell("rm x"), &found(Rule::Block, Category::Delete)), "what is blocked runs nowhere");
    assert!(!wanted(&shell("curl x"), &found(Rule::Ask, Category::Upload)));
    assert!(!wanted(&Action { kind: ActionKind::Write { paths: vec!["a".into()] }, ..Default::default() }, &found(Rule::Allow, Category::Delete)));
}

#[test]
fn the_name_is_looked_up_as_the_command_wrote_it() {
    let w = World::new("case");
    w.put("Reports/Q1.txt", 4);
    w.put("Reports/Old/x.txt", 1);
    // The letter case of the command reaches the look on disk (on Linux the only name opened).
    let plan = warden_core::deletes::plan(&w.action("Bash", "rm -rf Reports/Old"), &GuardConfig::default(), &w.ctx());
    assert!(plan.targets[0].named.ends_with("/Reports/Old"), "{:?}", plan.targets);
    assert_eq!(names(&w.look("Bash", "rm -rf Reports/Old")), vec!["x.txt"]);
    assert_eq!(names(&w.look("Bash", "rm Reports/Q1.txt")), vec!["q1.txt"]);
    #[cfg(not(target_os = "linux"))]
    assert_eq!(names(&w.look("Bash", "rm reports/q1.txt")), vec!["q1.txt"], "Windows and macOS do not tell case apart");
    #[cfg(target_os = "linux")]
    assert_eq!(w.look("Bash", "rm reports/q1.txt").scope.files, 0, "on Linux another case is another file");
}

#[test]
fn a_folder_change_that_can_fail_still_counts_and_saves_the_project() {
    let w = World::new("cd-fails");
    w.put("media/f0.txt", 1);
    w.put("media/sub/deep.txt", 1);
    w.put("keep.txt", 1);
    for (sh, cmd) in [("Bash", "cd nowhere; rm -rf *"), ("Bash", "cd nowhere 2>/dev/null; rm -rf *"), ("Bash", "cd - ; rm -rf *"), ("Bash", "cd keep.txt; rm -rf *"), ("Bash", "cd x || rm -rf *")] {
        let f = w.look(sh, cmd);
        assert_eq!(names(&f), vec!["deep.txt", "f0.txt", "keep.txt"], "{sh}: {cmd}");
        assert!(f.scope.at_most && f.scope.line().unwrap().starts_with("It deletes up to 3 files"), "{cmd}: {:?}", f.scope.line());
    }
    assert_eq!(names(&w.look("PowerShell", "Set-Location nowhere; Remove-Item media -Recurse")), vec!["deep.txt", "f0.txt"]);
    // `&&`: only the new folder.
    assert_eq!(w.look("Bash", "cd nowhere && rm -rf *").scope.files, 0);
    // Push-Location is a change of folder: the files in Documents are counted, and the place said.
    let taxes = w.home.join("Documents").join("taxes");
    std::fs::create_dir_all(&taxes).unwrap();
    std::fs::write(taxes.join("2025.txt"), "owed").unwrap();
    let docs = super::backup::real_path(&w.home.join("Documents"));
    let f = w.look("PowerShell", &format!("Push-Location '{}'; Remove-Item * -Recurse; Pop-Location", docs.display()));
    assert!(names(&f).contains(&"2025.txt".to_string()), "{:?}", names(&f));
    assert!(!f.scope.line().unwrap().contains("in this project"), "{:?}", f.scope.line());
}

#[test]
fn every_short_form_of_recurse_is_counted() {
    let w = World::new("short-recurse");
    w.put("media/f0.txt", 1);
    w.put("media/f1.txt", 1);
    w.put("media/sub/deep.txt", 1);
    for cmd in ["ri media -r -fo", "Remove-Item media -Re -Fo", "$p=@{Recurse=$true}; Remove-Item media @p"] {
        assert_eq!(w.look("PowerShell", cmd).scope.files, 3, "{cmd}");
    }
    // What the look took in full is what the backup step does not walk again; a folder it
    // did not take in full (`rm` without `-r`) is still walked there.
    let f = w.look("PowerShell", "ri media -r -fo");
    assert!(f.covered.contains(&id_of(&super::backup::real_path(&w.project.join("media")))), "{:?}", f.covered);
    assert!(!w.look("Bash", "rm media").covered.contains(&id_of(&super::backup::real_path(&w.project.join("media")))));
}

#[test]
fn a_gradle_folder_outside_a_project_is_counted() {
    let w = World::new("gradle");
    let gradle = w.home.join(".gradle").join("init.d");
    std::fs::create_dir_all(&gradle).unwrap();
    std::fs::write(gradle.join("company.gradle"), "repo").unwrap();
    let f = w.look("Bash", &format!("rm -rf '{}'", super::backup::real_path(&w.home.join(".gradle")).display()));
    assert_eq!((f.scope.files, names(&f)), (1, vec!["company.gradle".to_string()]));
    assert!(f.scope.rebuilt.is_empty());
}

#[test]
fn words_the_shell_expands_are_counted() {
    let w = World::new("expand");
    w.put("media/f0.txt", 1);
    w.put("media/sub/deep.txt", 1);
    w.put("keep.txt", 1);
    assert_eq!(w.look("Bash", "rm -rf me{d..d}ia").scope.files, 2);
    assert_eq!(w.look("Bash", "rm -rf ~+/media").scope.files, 2);
    assert_eq!(w.look("PowerShell", "Remove-Item -Path media,keep.txt -Recurse").scope.files, 3);
    // A target named but not there is on the record as such.
    let f = w.look("Bash", "rm -rf gone");
    assert_eq!((f.scope.files, f.scope.missing), (0, 1));
}

#[test]
fn cmd_cd_with_a_drive_switch_is_a_folder_on_this_pc() {
    let w = World::new("cd-d");
    w.put("media/f0.txt", 1);
    w.put("media/f1.txt", 1);
    let proj = super::backup::real_path(&w.project);
    let f = w.look("PowerShell", &format!("cmd /c \"cd /d {} & rmdir /s /q media\"", proj.display()));
    assert!(f.scope.lost.is_empty() && !f.scope.asks(), "{:?}", f.scope);
    assert_eq!(f.scope.files, 2);
    let f = w.look("PowerShell", &format!("cmd /c \"cd /d {}\\media & del /q *\"", proj.display()));
    assert!(f.scope.lost.is_empty() && !f.scope.asks(), "{:?}", f.scope);
    assert_eq!(f.scope.files, 2);
    // A drive that is not there holds nothing: no "not on this PC's own disk".
    #[cfg(windows)]
    {
        let free = (b'D'..=b'Z').rev().find(|l| !Path::new(&format!("{}:\\", *l as char)).exists()).map(|l| l as char);
        if let Some(l) = free {
            let f = w.look("Bash", &format!("rm -rf {l}:/old"));
            assert!(f.scope.lost.is_empty(), "{:?}", f.scope);
        }
    }
}

#[test]
fn can_undo_is_false_for_what_was_not_worked_out_and_for_git() {
    let w = World::new("can-undo");
    w.put("media/f0.txt", 1);
    // Set in the same line, a variable is worked out. Set somewhere else, it is not.
    let known = w.look("Bash", "x=media; rm -rf $x");
    assert!(known.scope.can_undo() && known.scope.files == 1, "{:?}", known.scope);
    assert!(!w.look("Bash", "rm -rf $x").scope.can_undo());
    assert!(!summary(&w.look("Bash", "rm -rf $x"))["can_undo"].as_bool().unwrap());
    std::fs::create_dir_all(w.project.join(".git")).unwrap();
    assert!(!w.look("Bash", "git clean -fdx").scope.can_undo());
}

#[test]
fn a_delete_through_a_link_says_what_lies_behind_it() {
    let w = World::new("link-behind");
    let victim = w.home.join("victim");
    std::fs::create_dir_all(&victim).unwrap();
    std::fs::write(victim.join("thesis.txt"), "years of work").unwrap();
    let link = w.project.join("media");
    crate::testdir::link_folder(&link, &victim);
    let f = w.look("Bash", "rm -rf media/");
    let line = f.scope.line().unwrap();
    assert_eq!((f.scope.files, f.scope.links), (0, 1));
    assert!(f.scope.asks() && !f.scope.can_undo());
    assert!(!line.contains("0 bytes"), "{line}");
    assert!(line.contains("What lies behind it (in your home folder) may be deleted too; it is not counted or saved."), "{line}");
    crate::testdir::remove_link(&link);
}

/// A folder below a link that is neither the project nor the home folder stays unlooked at;
/// the operating system's own links at the top of the disk are followed (macOS: `/var`).
#[cfg(target_os = "macos")]
#[test]
fn the_systems_own_links_are_followed() {
    let w = World::new("system-link");
    let other = crate::approvals::testutil::temp_dir("del-system-link");
    std::fs::write(other.join("x.txt"), "x").unwrap();
    let through = super::backup::real_path(&other).to_string_lossy().replacen("/private/", "/", 1);
    let f = w.look("Bash", &format!("rm -rf '{through}'"));
    assert_eq!((f.scope.files, f.save.len(), f.scope.links), (1, 1, 0), "{:?}", f.scope);
    let _ = std::fs::remove_dir_all(other);
}

/// A link that is a way to the project (a junction such as `D:\work`), though the tool names
/// the project by its real folder: what is deleted through it is counted and saved.
#[test]
fn a_link_that_leads_to_the_project_is_a_way_to_it() {
    let w = World::new("way");
    w.put("old/a.txt", 3);
    let way = w.home.join("way");
    #[cfg(windows)]
    let made = {
        use std::os::windows::process::CommandExt;
        std::process::Command::new("cmd").raw_arg(format!("/c mklink /J \"{}\" \"{}\"", way.display(), w.home.join("code").display())).output().is_ok_and(|o| o.status.success())
    };
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(w.home.join("code"), &way).is_ok();
    if !made {
        eprintln!("skipped: no link could be made here");
        return;
    }
    let f = w.look("Bash", &format!("rm -rf '{}'", way.join("shop").join("old").display()));
    assert_eq!((f.scope.files, f.save.len(), f.scope.links, f.scope.place.as_str()), (1, 1, 0, "in this project"), "{:?}", f.scope);
    assert!(f.covered.contains(&id_of(&super::backup::real_path(&w.project.join("old")))));
    // The link itself, deleted: it goes, and what lies behind it is only said.
    let f = w.look("Bash", &format!("rm -rf '{}/'", way.display()));
    assert_eq!((f.scope.files, f.scope.links), (0, 1));
    assert!(f.scope.asks(), "{:?}", f.scope);
    #[cfg(windows)]
    let _ = std::fs::remove_dir(&way);
    #[cfg(unix)]
    let _ = std::fs::remove_file(&way);
}

/// `find` lists files of every folder, and `xargs -I{}` puts them where the `{}` is. An answer that
/// can be undone has all of them.
#[test]
fn names_from_a_pipe_are_all_found_or_it_cannot_be_undone() {
    let w = World::new("piped");
    for rel in ["a/b/one.tmpl", "a/two.tmpl", "top.tmpl", "my docs/x/three.tmpl", "keep.txt"] {
        w.put(rel, 5);
    }
    let every = ["one.tmpl", "three.tmpl", "top.tmpl", "two.tmpl"];
    for cmd in [
        "find . -name '*.tmpl' | xargs -I{} rm {}",
        "find . -name '*.tmpl' -print0 | xargs -0 -I{} rm -f \"{}\"",
        "find . -name '*.tmpl' | xargs -I % rm %",
        "find . -name '*.tmpl' | xargs -I{} sh -c 'rm -f \"{}\"'",
        "find . -name '*.tmpl' | grep -v keep | xargs -I{} rm -f {}",
    ] {
        let f = w.look("Bash", cmd);
        assert_eq!(names(&f), every, "{cmd}: {:?}", f.scope);
        assert!(f.scope.can_undo(), "{cmd}: {:?}", f.scope);
    }
    let f = w.look("Bash", "find 'my docs' -name '*.tmpl' | xargs -I{} rm {}");
    assert_eq!((names(&f), f.scope.can_undo()), (vec!["three.tmpl".to_string()], true));
    // One folder only.
    let f = w.look("Bash", "ls a/*.tmpl | xargs -I{} rm {}");
    assert_eq!((names(&f), f.scope.can_undo()), (vec!["two.tmpl".to_string()], true));
    // Nobody knows them, or no file is found for what was read.
    for cmd in ["git ls-files '*.tmpl' | xargs -I{} rm {}", "cat list.txt | xargs -I{} rm ./{}", "ls *.md | xargs rm", "find . -name '*.md' | xargs -I{} rm {}"] {
        let f = w.look("Bash", cmd);
        assert!(!f.scope.can_undo(), "{cmd}: {:?}", f.scope);
    }
    // A pipe behind it says nothing about its files.
    w.put("old.txt", 5);
    assert!(w.look("Bash", "rm -f old.txt | tail -1").scope.can_undo());
}

/// A shell without a language set compares bytes, so `??.txt` takes `ñ.txt`; with one it is `?.txt`.
#[test]
fn a_letter_with_an_accent_is_one_sign_or_its_bytes() {
    let w = World::new("bytes");
    for rel in ["1.txt", "ab.txt", "abc.txt", "ñ.txt"] {
        w.put(rel, 5);
    }
    for (cmd, all) in [("rm ??.txt", ["ab.txt", "ñ.txt"]), ("rm ?.txt", ["1.txt", "ñ.txt"])] {
        let f = w.look("Bash", cmd);
        assert_eq!((names(&f), f.scope.can_undo()), (all.map(String::from).to_vec(), true), "{cmd}");
    }
}

/// `[!a-z]*` leaves out what begins with a small letter, and takes `README.md`.
#[test]
fn a_class_leaves_out_letters_as_it_is_written() {
    let w = World::new("left-out");
    for rel in ["README.md", "Makefile", "notes.md", "1.txt"] {
        w.put(rel, 5);
    }
    for (cmd, all) in [("rm [!a-z]*", vec!["1.txt", "makefile", "readme.md"]), ("rm [^a-z]*", vec!["1.txt", "makefile", "readme.md"]), ("rm [!A-Z]*", vec!["1.txt", "notes.md"]), ("find . -name '[!a-z]*.md' -delete", vec!["readme.md"])] {
        let f = w.look("Bash", cmd);
        assert_eq!((names(&f), f.scope.can_undo()), (all.into_iter().map(String::from).collect::<Vec<_>>(), true), "{cmd}");
    }
}

/// Each of these was run for real: what is gone afterwards has to be counted and saved before.
#[test]
fn what_a_bracket_a_filter_or_a_listing_takes_is_saved() {
    let w = World::new("brackets");
    for rel in ["[id].tsx", "i.tsx", "!x.txt", "a.txt", "1.txt", "notes.md", "sub/[id].tsx", "sub/deep/e.tsx"] {
        w.put(rel, 5);
    }
    let all = ["[id].tsx", "[id].tsx", "e.tsx", "i.tsx"];
    for (tool, cmd, gone) in [
        ("PowerShell", "Remove-Item [!a-z]*.txt", &["!x.txt", "a.txt"][..]),
        ("PowerShell", "Remove-Item [^a-z]*.*", &["a.txt", "i.tsx", "notes.md"]),
        ("PowerShell", "Get-ChildItem -File [!n]*.md | Remove-Item", &["notes.md"]),
        ("PowerShell", "Get-ChildItem -Filter '[id]*' | Remove-Item", &["[id].tsx"]),
        ("PowerShell", "ls -Recurse *.tsx | rm", &all),
        ("PowerShell", "gci -rec -Filter *.tsx | ri", &all),
        ("PowerShell", "gci -s -Filter *.tsx | ri", &all),
        ("PowerShell", "gci -Depth 3 -Filter *.tsx | ri", &all),
        ("cmd", "del [id]*", &["[id].tsx"]),
        ("cmd", "del /s /q [id]*", &["[id].tsx", "[id].tsx"]),
        ("Bash", "rm '[id]'*", &["[id].tsx"]),
        ("Bash", "rm \\[id\\]*", &["[id].tsx"]),
        ("Bash", "find . -name '\\[id\\]*' -delete", &["[id].tsx", "[id].tsx"]),
    ] {
        let f = w.look(tool, cmd);
        let mut found = names(&f);
        for name in gone {
            let at = found.iter().position(|n| n == name);
            assert!(at.is_some(), "{cmd}: {name} is not among {:?}", names(&f));
            found.remove(at.unwrap());
        }
        assert!(f.scope.can_undo(), "{cmd}: {:?}", f.scope);
    }
    for cmd in ["rm ^keep.txt", "rm *~keep.txt", "rm img<1-5>.png"] {
        assert!(!w.look("Bash", cmd).scope.can_undo(), "{cmd}");
    }
}

/// Folders that begin with a dot are left out by `**`, unless the command says otherwise.
/// What Undo is promised for must be all that goes. Every line was run with the real shells first.
#[test]
fn a_list_is_only_believed_where_its_names_lead_to_the_files() {
    let w = World::new("lists");
    for f in ["a.txt", "c.txt", "notes.txt", "my notes.txt", "my", "keep.md", "sub/a.txt", "sub/z.txt", "sub/keep.md", "sub/deep/a.txt", "old1/k.txt"] {
        w.put(f, 10);
    }
    // The names come without their folder, are cut at a blank, or something else becomes of them.
    let not_known = [
        ("Bash", "ls sub | xargs rm -f"),
        ("Bash", "ls -1 sub | xargs -I{} rm -f {}"),
        ("Bash", "rm -f $(ls sub)"),
        ("Bash", "for f in $(ls sub); do rm -f \"$f\"; done"),
        ("Bash", "ls sub | while read -r f; do rm -f \"$f\"; done"),
        ("Bash", "ls sub old1 | xargs rm -f"),
        ("Bash", "ls s* | xargs rm -f"),
        ("Bash", "ls -l *.md | xargs rm -f"),
        ("Bash", "find sub -type f -printf '%f\\n' | xargs rm -f"),
        ("Bash", "find sub -name '*.txt' -exec basename {} \\; | xargs rm -f"),
        ("Bash", "rm -f $(find sub -name '*.txt' -exec basename {} \\;)"),
        ("Bash", "find . -name '*.txt' | grep -o '[a-z]*.txt' | xargs rm -f"),
        ("Bash", "ls | head -c 5 | xargs rm -f"),
        ("Bash", "ls | sed 's/a/c/' | xargs rm -f"),
        ("Bash", "rm -f $(ls | sed 's/a/c/')"),
        ("Bash", "ls my* | xargs rm -f"),
        ("Bash", "find . -name 'my*' | xargs rm -f"),
        ("Bash", "for f in my*; do rm -f $f; done"),
        ("Bash", "find . -name 'my*' | while read -r a b; do rm -f \"$a\"; done"),
        ("Bash", "xargs rm -f <<< 'a.txt keep.md'"),
        ("PowerShell", "gci sub -Name | ri"),
        ("PowerShell", "gci sub -r -Name | ri"),
        ("PowerShell", "gci sub -File | select -ExpandProperty Name | ri"),
        ("PowerShell", "gci sub -File | % { ri $_ }"),
        ("PowerShell", "gci sub -File | % { ri $_.Name }"),
        ("PowerShell", "gci sub -File | % Name | ri"),
        ("PowerShell", "foreach ($f in gci sub -File) { ri $f }"),
        ("PowerShell", "$f = gci sub -File; ri $f"),
        ("PowerShell", "ri (gci sub -File)"),
        ("PowerShell", "ri (gci sub -File).Name"),
        ("PowerShell", "gci -r -Filter *.md | % { ri $_ }"),
        ("PowerShell", "gci sub -File | % { [IO.File]::Delete($_) }"),
        ("PowerShell", "gci sub -File | % { cmd /c del $_ }"),
        ("PowerShell", "gci sub -File | ? { $_.Length -gt 1 } | % { ri $_ }"),
        ("PowerShell", "gci sub -File | ? { $_.Length -gt 1 } | select -ExpandProperty Name | ri"),
        ("PowerShell", "gci sub -File | sort { $_.Length } -Descending | select -Skip 1 | ri"),
    ];
    for (shell, cmd) in not_known {
        let f = w.look(shell, cmd);
        assert!(!f.scope.can_undo() && !f.scope.unclear.is_empty(), "{cmd}: {:?}", f.scope);
        assert!(!f.scope.asks(), "that is said, and by itself no reason to ask: {cmd}");
    }
    // The right files are saved, though the line leaves it open which they are.
    let counted: [(&str, &str, &[&str]); 7] = [
        ("Bash", "for f in $(ls sub); do rm -f \"sub/$f\"; done", &["a.txt", "keep.md", "z.txt"]),
        ("Bash", "find sub -name '*.md' | while read -r f; do rm -f \"$f\"; done", &["keep.md"]),
        ("PowerShell", "gci sub -File | % { ri $_.FullName }", &["a.txt", "keep.md", "z.txt"]),
        ("PowerShell", "gci sub -File | % { ri \"sub/$_\" }", &["a.txt", "keep.md", "z.txt"]),
        ("PowerShell", "gci -r -Include *.md | % { ri $_ }", &["keep.md", "keep.md"]),
        // Here the names of all files below are those of files here as well.
        ("PowerShell", "gci old1, . -File | select -ExpandProperty Name | ri", &["a.txt", "c.txt", "k.txt", "keep.md", "my", "my notes.txt", "notes.txt"]),
        ("PowerShell", "gci sub -File | ? { $_.Length -gt 1 } | % { ri $_.FullName }", &["a.txt", "keep.md", "z.txt"]),
    ];
    for (shell, cmd, files) in counted {
        assert_eq!(names(&w.look(shell, cmd)), files, "{cmd}");
    }
    let known: [(&str, &str, &[&str]); 35] = [
        ("Bash", "ls sub/*.md | xargs rm -f", &["keep.md"]),
        ("Bash", "ls c* | grep '^c' | xargs rm -f", &["c.txt"]),
        ("Bash", "ls c.txt keep.md | xargs rm -f", &["c.txt", "keep.md"]),
        ("Bash", "ls -t *.md | tail -n +1 | xargs rm -f", &["keep.md"]),
        ("Bash", "ls -d old* | xargs rm -rf", &["k.txt"]),
        ("Bash", "ls my* | xargs -d '\\n' rm -f", &["my", "my notes.txt"]),
        ("Bash", "find . -name 'my*' -print0 | xargs -0 rm -f", &["my", "my notes.txt"]),
        ("Bash", "for f in sub/*.md; do rm -f $f; done", &["keep.md"]),
        ("Bash", "for f in my*; do rm -f \"$f\"; done", &["my", "my notes.txt"]),
        ("Bash", "ls sub | xargs -I{} rm -f sub/{}", &["a.txt", "keep.md", "z.txt"]),
        ("Bash", "ls sub && rm -rf sub/*", &["a.txt", "a.txt", "keep.md", "z.txt"]),
        ("Bash", "bash -c 'ls old1; rm -f old1/*'", &["k.txt"]),
        ("Bash", "ls sub; find sub -name '*.md' -delete", &["keep.md"]),
        ("Bash", "find a.txt -delete", &["a.txt"]),
        ("Bash", "find a.txt keep.md -type f -delete", &["a.txt", "keep.md"]),
        ("Bash", "find [ac].txt -delete", &["a.txt", "c.txt"]),
        ("Bash", "find sub -print0 -name '*.md' | xargs -0 rm -r", &["a.txt", "a.txt", "keep.md", "z.txt"]),
        ("Bash", "find sub -type f -delete -name '*.md'", &["a.txt", "a.txt", "keep.md", "z.txt"]),
        ("Bash", "find sub -name keep.md -o -type f -delete", &["a.txt", "a.txt", "keep.md", "z.txt"]),
        ("Bash", "find sub ! \\( -name '*.md' -o -name z.txt \\) -type f -delete", &["a.txt", "a.txt", "keep.md", "z.txt"]),
        ("Bash", "rm -f *.md; find . -name '*.md' -delete", &["keep.md", "keep.md"]),
        ("Bash", "rimraf --glob 'sub/**/a.txt'", &["a.txt", "a.txt"]),
        ("PowerShell", "gci sub -File | ri", &["a.txt", "keep.md", "z.txt"]),
        ("PowerShell", "gci sub -File | select -ExpandProperty FullName | ri", &["a.txt", "keep.md", "z.txt"]),
        ("PowerShell", "gci old1 -File | % { $_.Delete() }", &["k.txt"]),
        ("PowerShell", "(gci keep.md).Delete()", &["keep.md"]),
        ("PowerShell", "gci keep.md | % { $_.Delete() }", &["keep.md"]),
        ("PowerShell", "gci keep.md | ri", &["keep.md"]),
        ("PowerShell", "gci -r z.txt | ri", &["z.txt"]),
        ("PowerShell", "gci -r a.txt | ri", &["a.txt", "a.txt", "a.txt"]),
        // A block picks some of them: all are saved.
        ("PowerShell", "gci sub -r | where { $_.Extension -eq '.md' -and $_.Name -notlike 'x*' } | ri", &["a.txt", "a.txt", "keep.md", "z.txt"]),
        ("PowerShell", "gci sub -File | ? { $_.LastWriteTime -lt (Get-Date).AddDays(-1) } | ri -Force", &["a.txt", "keep.md", "z.txt"]),
        ("PowerShell", "gci sub -File | sort { $_.Length } | select -Skip 1 | ri", &["a.txt", "keep.md", "z.txt"]),
        ("PowerShell", "gci sub -r | ? { $_.Name -match 'k' } | ? { !$_.PSIsContainer } | ri", &["a.txt", "a.txt", "keep.md", "z.txt"]),
        ("PowerShell", "gci old1 | ? { $_.Length } | % { $_.Delete() }", &["k.txt"]),
    ];
    for (shell, cmd, files) in known {
        let f = w.look(shell, cmd);
        assert!(names(&f) == files && f.scope.can_undo(), "{cmd}: {:?} {:?}", names(&f), f.scope);
        assert!(!cmd.contains("$_.") || !cmd.ends_with("ri") || f.scope.at_most, "{cmd}: {:?}", f.scope);
    }
    // What comes behind the next command has nothing to do with the block.
    let f = w.look("PowerShell", "gci sub -File | ? { $_.Length } ; gci old1 -File | ri");
    assert!(names(&f) == ["k.txt"] && f.scope.can_undo(), "{:?} {:?}", names(&f), f.scope);
    // Nothing is there: nothing to put back, and no promise.
    let f = w.look("Bash", "rm -f nothing.txt");
    assert!(!f.scope.can_undo() && !f.scope.asks() && f.scope.missing == 1);
}

/// cmd's patterns and `-Filter` are those of Windows' file system, PowerShell's own are not.
#[test]
fn a_pattern_takes_what_the_program_that_reads_it_takes() {
    let w = World::new("dos");
    for f in ["index.html", "page.htm", "a.txt", "ab.txt", "abc.txt", "my notes.txt", "notes", "notes.md", "sub/start.html"] {
        w.put(f, 10);
    }
    // (cmd leaves what lies in a folder that a pattern fits. It is counted all the same.)
    let every = ["a.txt", "ab.txt", "abc.txt", "index.html", "my notes.txt", "notes", "notes.md", "page.htm", "start.html"];
    let lines: [(&str, &str, &[&str]); 12] = [
        ("cmd", "del /q *.htm", &["index.html", "page.htm"]),
        ("cmd", "del /s /q *.htm", &["index.html", "page.htm", "start.html"]),
        ("cmd", "del /q ??.txt", &["a.txt", "ab.txt"]),
        ("cmd", "del /q notes.*", &["notes", "notes.md"]),
        ("cmd", "del /q *~1.txt", &["my notes.txt"]),
        ("cmd", "del /q *.*", &every),
        ("PowerShell", "cmd /c \"del /q *.htm\"", &["index.html", "page.htm"]),
        ("PowerShell", "gci -Filter *.htm | ri", &["index.html", "page.htm"]),
        ("PowerShell", "gci -r -Filter *.htm | ri", &["index.html", "page.htm", "start.html"]),
        ("PowerShell", "ri *.htm", &["page.htm"]),
        ("PowerShell", "gci -r -Include *.htm | ri", &["page.htm"]),
        ("Bash", "rm -f *.htm ??.txt", &["ab.txt", "page.htm"]),
    ];
    for (shell, cmd, files) in lines {
        let f = w.look(shell, cmd);
        assert!(names(&f) == files && f.scope.can_undo(), "{cmd}: {:?} {:?}", names(&f), f.scope);
    }
}

/// The project lies in `my shop`, and beside that is a folder `my`: `rm -rf $(pwd)/old` takes it.
#[test]
fn a_folder_that_goes_because_of_a_blank_is_asked_about_by_name() {
    let mut w = World::new("blank");
    w.project = w.home.join("code/my shop/p");
    w.put("old/a.txt", 10);
    w.put("dist/b.js", 10);
    let ask = |cmd: &str| look(&w.action("Bash", cmd), &GuardConfig::default(), &w.ctx(), &Facts::default(), LIMITS).expect("a delete").scope;
    // Nothing is beside it: as with quotes.
    for (cmd, quoted) in [("rm -rf $(pwd)/old", "rm -rf \"$(pwd)/old\""), ("bash -c 'rm -rf $PWD/old'", "bash -c 'rm -rf \"$PWD/old\"'"), ("rm -rf $(pwd)/dist", "rm -rf \"$(pwd)/dist\"")] {
        let (one, other) = (ask(cmd), ask(quoted));
        assert_eq!(one, other, "{cmd}");
        assert!(!one.asks() && one.apart.is_empty(), "{cmd}: {one:?}");
    }
    let my = w.home.join("code/my");
    std::fs::create_dir_all(&my).unwrap();
    assert!(!ask("rm -rf $(pwd)/old").asks(), "an empty folder is no loss");
    std::fs::write(my.join("x.txt"), "mine").unwrap();
    let shown = super::backup::pretty(&super::backup::real_path(&my)).to_string_lossy().into_owned();
    for cmd in ["rm -rf $(pwd)/old", "bash -c 'rm -rf $PWD/old'", "rm -rf $(pwd)/dist", "d=$(pwd); rm -rf $d/old", "find \"$PWD\" -name '*.txt' | xargs rm -rf"] {
        let s = ask(cmd);
        assert!(s.asks() && s.apart == [shown.clone()] && s.can_undo() == !cmd.contains("xargs"), "{cmd}: {s:?}");
        assert!(s.line().unwrap().starts_with("This also deletes "), "{cmd}: {:?}", s.line());
    }
    let s = ask("rm -rf $(pwd)/old");
    assert!((s.files, s.saved, s.at_most) == (2, 2, true), "{s:?}");
    let away = |cmd: &str| look(&w.action("Bash", cmd), &GuardConfig::default(), &w.ctx(), &Facts::default(), LIMITS).map(|f| f.scope);
    assert_eq!(away("mv $(pwd)/old kept"), None, "two names go into no file: it moves nothing");
    std::fs::create_dir_all(w.project.join("kept")).unwrap();
    let s = away("mv $(pwd)/old kept").expect("the folder is there");
    assert!(s.asks() && s.moved == [shown.clone()] && s.files == 0 && s.apart.is_empty(), "{s:?}");
    // `rm` without `-r` leaves a folder where it is.
    assert!(!ask("rm $(pwd)/old/a.txt").asks());
    let s = ask("find $(pwd) -name '*.txt' -delete");
    assert!(s.apart == [std::path::Path::new(&shown).join("*.txt").to_string_lossy()], "{s:?}");
    for quiet in ["rm -rf \"$(pwd)/old\"", "rm -rf \"$PWD\"/old", "cd $(pwd); rm -rf old", "zsh -c 'rm -rf $PWD/old'"] {
        assert!(!ask(quiet).asks(), "{quiet}: {:?}", ask(quiet));
    }
}

/// PowerShell's delete reads a path that it gets as a text as a pattern: `a[1].txt` takes a1.txt.
/// (Tried with Windows PowerShell 5.1.) The files themselves come as they are.
#[test]
fn a_path_that_powershell_gets_as_a_text_is_a_pattern() {
    let w = World::new("texts");
    for f in ["a[1].txt", "a1.txt", "b.txt", "sub/[id]/page.tsx", "sub/i/page.tsx"] {
        w.put(f, 10);
    }
    for cmd in [
        "gci a*1].txt | select -ExpandProperty FullName | ri",
        "gci a*1].txt | select -Exp Name | ri",
        "gci a*1].txt | ? { $_.Length } | select -Exp FullName | ri",
        "gci a*1].txt -Name | ri",
        "gci -LiteralPath 'a[1].txt' | select -Exp FullName | ri",
        "gci -LiteralPath sub/[id] -File | select -Exp FullName | ri",
        "gci sub -r -File | select -Exp FullName | ri",
        "ri (gci a*1].txt).FullName",
    ] {
        let f = w.look("PowerShell", cmd);
        assert!(!f.scope.can_undo() && !f.scope.unclear.is_empty() && !f.scope.asks(), "{cmd}: {:?} {:?}", names(&f), f.scope);
    }
    let known: [(&str, &[&str]); 5] = [
        ("gci a*1].txt | ri", &["a[1].txt"]),
        ("gci a*1].txt | select -First 1 | ri", &["a[1].txt"]),
        ("gci b* | select -Exp FullName | ri", &["b.txt"]),
        ("gci sub/i -File | select -Exp FullName | ri", &["page.tsx"]),
        ("(gci a*1].txt).Delete()", &["a[1].txt"]),
    ];
    for (cmd, files) in known {
        let f = w.look("PowerShell", cmd);
        assert!(names(&f) == files && f.scope.can_undo(), "{cmd}: {:?} {:?}", names(&f), f.scope);
    }
}

/// On Linux and macOS a line break can be a part of a name. What reads line by line cuts it there.
#[cfg(unix)]
#[test]
fn a_name_with_a_line_break_is_cut_there() {
    let w = World::new("breaks");
    w.put("a\nb.txt", 10);
    w.put("b.txt", 10);
    for cmd in ["ls a* | xargs -d '\\n' rm -f", "ls a* | xargs -I{} rm -f {}", "find . -name 'a*' | xargs rm -f", "rm -f $(ls a*)", "f=$(ls a*); rm -f $f"] {
        let f = w.look("Bash", cmd);
        assert!(!f.scope.can_undo() && !f.scope.unclear.is_empty(), "{cmd}: {:?} {:?}", names(&f), f.scope);
    }
    let f = w.look("Bash", "find . -name 'a*' -print0 | xargs -0 rm -f");
    assert!(names(&f) == ["a\nb.txt"] && f.scope.can_undo(), "{:?} {:?}", names(&f), f.scope);
}

/// A list that starts at a link, or goes through the links it comes to, takes files that are not saved.
#[cfg(windows)]
#[test]
fn a_list_that_goes_behind_a_link_says_so() {
    let w = World::new("listlink");
    w.put("sub/b.txt", 10);
    std::fs::create_dir_all(w.home.join("photos")).unwrap();
    std::fs::write(w.home.join("photos/o.txt"), "o").unwrap();
    let junction = |name: &str, to: &Path| {
        let link = w.project.join(name);
        std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(to).output().unwrap();
        link
    };
    let links = [junction("link", &w.home.join("photos")), junction("inside", &w.project.join("sub"))];
    for (shell, cmd) in [
        ("Bash", "find link/ -name '*.txt' -delete"),
        ("Bash", "find -L . -name '*.txt' -delete"),
        ("Bash", "find -L . -name '*.txt' | xargs rm -f"),
        ("PowerShell", "gci link -File | ri"),
        ("PowerShell", "gci -r link -File | ri"),
        ("PowerShell", "gci -r -Include *.txt | ri"),
        ("PowerShell", "gci -r *.txt | ri"),
        ("cmd", "del /s /q link\\*.txt"),
    ] {
        let f = w.look(shell, cmd);
        assert!(!f.scope.can_undo() && f.scope.asks() && !f.scope.behind.is_empty(), "{cmd}: {:?}", f.scope);
    }
    for (shell, cmd) in [("Bash", "find . -name '*.txt' -delete"), ("Bash", "find ./ -name '*.txt' -delete"), ("PowerShell", "gci -r -Filter *.txt | ri"), ("PowerShell", "gci -r -File | ? Extension -eq .txt | ri"), ("Bash", "find -L sub -name '*.txt' -delete")] {
        let f = w.look(shell, cmd);
        assert!(f.scope.behind.is_empty() && f.scope.files == 1, "{cmd}: {:?}", f.scope);
    }
    links.iter().for_each(|l| std::fs::remove_dir(l).unwrap());
    // Behind it lies what is counted anyway.
    let link = junction("inside", &w.project.join("sub"));
    let f = w.look("PowerShell", "gci -r -Include *.txt | ri");
    assert!(f.scope.can_undo() && names(&f) == ["b.txt"], "{:?}", f.scope);
    std::fs::remove_dir(link).unwrap();
}

#[test]
fn two_stars_go_into_dot_folders_where_the_command_says_so() {
    let w = World::new("dots");
    for rel in [".dot/x.txt", "old/.dot/y.txt", "old/z.txt", "top.txt"] {
        w.put(rel, 5);
    }
    assert_eq!(names(&w.look("Bash", "shopt -s globstar; rm -f **/*.txt")), ["top.txt", "z.txt"]);
    for cmd in ["shopt -s globstar dotglob; rm -f **/*.txt", "shopt -s dotglob globstar\nrm -f **/*.txt", "# globstar\nsetopt globdots; rm -f **/*.txt", "# globstar\nsetopt GLOB_DOTS && rm -f **/*.txt", "# globstar\nrm -f **/*.txt(D)"] {
        assert_eq!(names(&w.look("Bash", cmd)), ["top.txt", "x.txt", "y.txt", "z.txt"], "{cmd}");
    }
}

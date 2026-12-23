//! Lists in braces: Bash makes several words of one (`{a,{b,c}}`), and every one of them counts.
//! Inside quotes there is no list: there, braces are code, JSON or a pattern of the program's own.
use super::super::shell::{braces, Room};
use super::*;

fn judged(command: &str) -> Assessment {
    assess(&act(ActionKind::Shell { command: command.into() }), &cfg("casual"), &ctx())
}

#[test]
fn a_word_with_lists_becomes_the_words_bash_makes_of_it() {
    let made = |w: &str, quoted: &[(usize, usize)], sh: Sh| braces(w, quoted, sh, &mut Room::default());
    let words = |w: &str| made(w, &[], Sh::Bash);
    let cases: &[(&str, &[&str])] = &[
        ("a{,.bak}", &["a", "a.bak"]),
        ("a/{b,c}/d", &["a/b/d", "a/c/d"]),
        ("{x,{y,z}}", &["x", "y", "z"]),
        ("{x,{y,z}w}v", &["xv", "ywv", "zwv"]),
        ("{a,b}{1..3}", &["a1", "a2", "a3", "b1", "b2", "b3"]),
        ("{src,docs}/{a,b}", &["src/a", "src/b", "docs/a", "docs/b"]),
        // What is no list stays, and a list after it or in it still counts.
        ("x{a}y{b,c}", &["x{a}yb", "x{a}yc"]),
        ("{a{b,c}", &["{ab", "{ac"]),
        ("{a,b", &["{a,b"]),
        ("a}{b,c}", &["a}b", "a}c"]),
        ("a${x}{b,c}", &["a${x}b", "a${x}c"]),
        ("{a,${x,y}}", &["a", "${x,y}"]),
        ("$x/{b,c}", &["$x/b", "$x/c"]),
        ("${x}/{b,c}", &["${x}/b", "${x}/c"]),
        ("me@{b,c}", &["me@b", "me@c"]),
        ("{}", &["{}"]),
        ("a", &["a"]),
    ];
    for (word, made) in cases {
        assert_eq!(words(word), *made, "{word}");
    }
    // What stood in quotes is only text, in front of a list, behind one and in one.
    let quoted = |w: &str, parts: &[(usize, usize)]| made(w, parts, Sh::Bash);
    assert_eq!(quoted("{a,b}{c,d}", &[(0, 5)]), ["{a,b}c", "{a,b}d"]);
    assert_eq!(quoted("{a,b}{c,d}", &[(5, 10)]), ["a{c,d}", "b{c,d}"]);
    assert_eq!(quoted("{a,b}", &[(0, 5)]), ["{a,b}"]);
    assert_eq!(quoted("{a,b,c}", &[(1, 4)]), ["a,b", "c"]);
    assert_eq!(quoted("{x,{y,z}}", &[(3, 8)]), ["x", "{y,z}"]);
    assert_eq!(quoted("{\u{e9},b}", &[(1, 3)]), ["\u{e9}", "b"]);
    // A part can end behind the word's end, or in the middle of a letter: nothing falls over.
    assert_eq!(quoted("a{b,c}", &[(0, 1), (5, 40)]), ["a{b,c}"]);
    assert_eq!(quoted("a\u{e9}{b,c}", &[(0, 2), (30, 40)]), ["a\u{e9}b", "a\u{e9}c"]);
    // PowerShell's table is no list.
    assert_eq!(made("[ordered]@{a,b}", &[], Sh::Ps), ["[ordered]@{a,b}"]);
}

#[test]
fn every_word_of_a_list_is_judged() {
    for reads in [
        "cat {a,.env}",
        "cat {x,{y,.env}}",
        "cat {x,y,{z,{w,.env}}}",
        "cat a{1,2}/{x,.env}",
        "cat {.e,x}nv",
        "cat .en{v,}",
        "cat ./{.env,\"x y\"}",
        "bash -c \"cat {a,.env}\"",
        "bash -c 'cat {a,{b,.env}}'",
        // Code in quotes is one word: all of it is looked at, not only what is in front of a comma.
        "node -e '{ fs.writeFileSync(\"copy.txt\", fs.readFileSync(\".env\")) }'",
        "node -e \"{fs.writeFileSync('copy.txt',fs.readFileSync('.env'))}\"",
        "python -c 'x = {1, 2}; print(x, open(\".env\").read())'",
    ] {
        let a = judged(reads);
        assert!(a.rule == Rule::Ask && a.findings[0].category == Category::Secrets, "{reads}: {a:?}");
    }
    let a = judged("rm -rf {x,{y,~/Documents}}");
    assert!(a.rule == Rule::Ask && a.findings[0].target == "~/Documents", "{a:?}");
    let targets: Vec<String> = judged("rm -rf {src,docs}/{a,b}").findings.into_iter().map(|f| f.target).collect();
    assert_eq!(targets, ["src/a", "src/b", "docs/a", "docs/b"]);

    for quiet in [
        // The name of one odd file, a program of awk's, JSON, and words of a person.
        "cat '{a,.env}'",
        "awk '{print $1, $2}' notes.txt",
        "curl -s -X POST -H 'Content-Type: application/json' -d '{\"a\":1,\"b\":2}' http://localhost:3000/x",
        "git commit -m \"feat: {a, b}\"",
        "cp notes.md{,.bak}",
        "mkdir -p src/{a,b}/{c,d}",
    ] {
        assert_eq!(judged(quiet).rule, Rule::Allow, "{quiet}: {:?}", judged(quiet));
    }
}

/// A line can stand for more words than anybody could look at: it is not judged by a part of them.
#[test]
fn a_huge_list_is_read_in_time() {
    let too_long = |a: &Assessment| a.findings.iter().any(|f| f.category == Category::Disguised && f.what.contains("too long to check"));
    let began = std::time::Instant::now();
    for line in [
        format!("cat {}", "{1..30}".repeat(5)),
        format!("cat {}", "{1..30}".repeat(14_000)),
        format!("cat {}", "{a,b}".repeat(19_000)),
        format!("cat {{{}.env}}", "a,".repeat(45_000)),
        format!("cat {{{}.env}}{}", "a,".repeat(1_500), "x".repeat(90_000)),
        format!("cat {}.env{}", "{a,".repeat(24_000), "}".repeat(24_000)),
        format!("cat {}", "{{{1..9}}}{1..1}".repeat(6_000)),
        "cat {1..30}{1..30}{x,.env} ".repeat(3_000),
    ] {
        let a = judged(&line);
        assert!(a.rule == Rule::Ask && too_long(&a), "{}: {:?}", &line[..40], a.findings.first());
    }
    for line in [format!("cat {}", "{".repeat(90_000)), format!("cat {}a{}", "{".repeat(45_000), "}".repeat(45_000)), format!("cat {{{}", ",".repeat(90_000))] {
        assert!(!too_long(&judged(&line)), "{}", &line[..40]);
    }
    assert!(began.elapsed().as_secs() < 60, "{:?}", began.elapsed());

    // One that is not worked out is no name on disk either: nobody knows what this deletes.
    let a = judged(&format!("rm -rf {}", "{1..30}".repeat(5)));
    assert!(a.rule == Rule::Ask && a.findings.iter().any(|f| f.what == "delete files that are only known when the command runs"), "{a:?}");
    // Long, but still read: a list of two thousand files.
    let files: Vec<String> = (0..2_000).map(|n| format!("page-{n}.html")).collect();
    assert_eq!(judged(&format!("cat out/{{{}}}", files.join(","))).rule, Rule::Allow);
    assert_eq!(judged(&format!("cat {{{},.env}}", files.join(","))).findings[0].category, Category::Secrets);
}

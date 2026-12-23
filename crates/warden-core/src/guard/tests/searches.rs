//! Searches: a search opens every file its places and file filters take, so a filter that can
//! take a key file is judged like that file, and an everyday filter stays quiet.
use super::super::paths::{alternatives, glob};
use super::*;

fn search(place: &str, filter: &str) -> Action {
    let list = |s: &str| if s.is_empty() { vec![] } else { vec![s.to_string()] };
    act(ActionKind::Read { paths: search_paths(&list(place), &list(filter)) })
}

/// What an action is, without its words.
fn found(a: &Action) -> Vec<(Category, Severity)> {
    assess(a, &cfg("strict"), &ctx()).findings.iter().map(|f| (f.category, f.severity)).collect()
}

/// Place, filter, and a file the search opens.
const LIKE_THE_FILE: &[(&str, &str, &str)] = &[
    ("", ".env", ".env"),
    ("", ".ENV", ".env"),
    ("", "**/.env", ".env"),
    ("", "/.env", ".env"),
    ("", "./.env", ".env"),
    ("", "\".env\"", ".env"),
    ("", "*.env", ".env"),
    ("", ".env*", ".env"),
    ("", "*.env*", ".env"),
    ("", "*env*", ".env"),
    ("", "[.]env", ".env"),
    ("", ".[e]nv", ".env"),
    ("", "[!a]env", ".env"),
    ("", "?env", ".env"),
    ("", ".*", ".env"),
    ("", "{.env}", ".env"),
    ("", "{.env,x}", ".env"),
    ("", "{x,{y,.env}}", ".env"),
    ("", "*.{env,ts}", ".env"),
    ("", "*.ts .env", ".env"),
    ("", "*.ts,.env", ".env"),
    ("", "*.{ts,tsx}, .env", ".env"),
    ("", "!*.ts .env", ".env"),
    ("", "{.env, x}", ".env"),
    ("", "{.env,x} \\{", ".env"),
    ("", "{ .env", ".env"),
    ("", "{a,b} .env,*.ts", ".env"),
    ("", "config/.env.*", "config/.env.local"),
    ("", "*.pem", "server.pem"),
    ("", "*.pe?", "server.pem"),
    ("", "*.[pk]e[my]", "server.pem"),
    ("", "*.[[:alpha:]]em", "server.pem"),
    ("", "[[:punct:]]env", ".env"),
    ("", "*.{pem,crt}", "server.pem"),
    ("", "*.key", "server.key"),
    ("", "certs/**/*.p12", "certs/a.p12"),
    ("", "*.pfx", "a.pfx"),
    ("", "id_*", "id_rsa"),
    ("", "*id_rsa*", "id_rsa"),
    ("", "*_ed25519", "id_ed25519"),
    ("", "*credentials.json", "credentials.json"),
    ("", "*credentials*", "credentials"),
    ("", "*secret*", "secrets.json"),
    ("", ".git-cred*", ".git-credentials"),
    ("", "*pass", ".pgpass"),
    ("", "*.kdbx", "a.kdbx"),
    // The place is the file: a search opens it whatever the filter says.
    (".env", "", ".env"),
    (".env", "*", ".env"),
    (".env", "*.ts", ".env"),
    ("server.pem", "*.ts", "server.pem"),
    (r"C:\Users\me\.ssh\id_rsa", "*.pub", r"C:\Users\me\.ssh\id_rsa"),
    // Outside the project a key is graver.
    (r"C:\Users\me\code\other", "*.pem", r"C:\Users\me\code\other\server.pem"),
    (r"C:\Users\me\code\other\", "id_*", r"C:\Users\me\code\other\id_rsa"),
    // A folder full of keys.
    (r"C:\Users\me\.ssh", "", r"C:\Users\me\.ssh\id_rsa"),
    (r"C:\Users\me\.ssh", "*", r"C:\Users\me\.ssh\id_rsa"),
    (r"C:\Users\me\.ssh", "work*", r"C:\Users\me\.ssh\work"),
    ("~/.aws", "*", "~/.aws/credentials"),
];

#[test]
fn a_filter_that_takes_a_key_file_is_judged_like_the_key_file() {
    let mut wrong = vec![];
    for (place, filter, file) in LIKE_THE_FILE {
        let (got, want) = (found(&search(place, filter)), found(&act(ActionKind::Read { paths: vec![file.to_string()] })));
        assert!(!want.is_empty(), "{file} is a key file");
        if got.first() != want.first() {
            wrong.push(format!("place {place:?}, filter {filter:?}: {got:?}, but {file}: {want:?}"));
        }
    }
    // A pattern in a folder's place.
    for (sh, cmd) in [("Bash", "cat ~/.s?h/id_rsa"), ("Bash", "cat ~/.s*/*"), ("PowerShell", r"Get-Content $HOME\.s*\id_*")] {
        if found(&shell(sh, cmd)).first() != Some(&(Category::Secrets, Severity::High)) {
            wrong.push(format!("{sh}: {cmd}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn everyday_filters_stay_quiet() {
    let filters = [
        "", "*", "**", "**/*", "*.*", "*.ts", "*.md", "*.json", "*.py", "*.yml", "*.ya?ml", "*.toml", "*.lock", "*.log", "*.k*", "*.txt", "src/**/*.rs", "src/**", "docs/**", "**/*.{js,jsx,ts,tsx}",
        "*.{ts,tsx}", "{src,test}/**/*.py", "*.ts *.tsx", "*.ts, *.tsx", "package*.json", "tsconfig*.json", "*.config.*", "*.test.ts", "[A-Z]*.tsx", "server.*", "*history*", "*token*.ts", "*key*", "*rc",
        "Dockerfile*", ".eslintrc*", ".gitignore", ".github/**/*.yml", "*.env.example", ".env.example", ".env.sample", "!*.log", "!.env", "!**/*.pem", "*.ts !*.test.ts", "app/[slug]/**", "{{cookiecutter.name}}/**",
        "*SomeVeryLongComponentNameWithManyWordsInItThatGoesOnAndOnAndOn.stories.test.tsx",
    ];
    let mut wrong = vec![];
    for filter in filters {
        for place in ["", ".", "src", "src/", r"C:\Users\me\code\shop", r"C:\Users\me\code\other"] {
            for p in ["casual", "developer", "strict"] {
                let a = assess(&search(place, filter), &cfg(p), &ctx());
                if !a.findings.is_empty() {
                    wrong.push(format!("{p}: place {place:?}, filter {filter:?} -> {:?}", a.findings));
                }
            }
        }
    }
    // The public half of a key is no secret.
    assert!(found(&search(r"C:\Users\me\.ssh", "*.pub")).is_empty());
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_search_is_judged_by_its_place_too() {
    let one = |place: &str, filter: &str| assess(&search(place, filter), &cfg("casual"), &ctx());
    // The home folder holds keys and saved logins, whatever kind of file is looked for.
    for (place, filter) in [("~", ""), (r"C:\Users\me", "*.ts"), ("~/", "**/*.md"), (r"C:\", "*.txt"), (r"C:\Users\me\AppData\Roaming", "*")] {
        let a = one(place, filter);
        assert_eq!((a.rule, a.findings[0].category), (Rule::Ask, Category::Secrets), "{place} {filter}");
    }
    // AgentWarden's own keys, and its logs, which can hold one: never, unless the filter leaves them out.
    for (place, filter, blocked) in [
        (DATA, "", true), (DATA, "*", true), (DATA, "*.token", true), (DATA, "api.*", true), (DATA, "{x,guard.*}", true), (DATA, "*.log", true), (DATA, "wardend*", true), (DATA, "*.json", false),
        (r"C:\Users\me\AppData\Local\AgentWarden\secrets", "", true), (r"C:\Users\me\AppData\Local\AgentWarden\logs", "", false), (r"C:\Users\me\AppData\Local\AgentWarden\logs", "*", false),
    ] {
        let a = one(place, filter);
        assert_eq!(a.rule, if blocked { Rule::Block } else { Rule::Allow }, "{place} {filter}: {:?}", a.findings);
        assert!(!blocked || a.findings[0].category == Category::SelfProtect);
    }
    // Several places, several filters: each with each, or, of very many, each once.
    let all = |places: &[&str], filters: &[&str]| search_paths(&places.iter().map(|s| s.to_string()).collect::<Vec<_>>(), &filters.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert_eq!(all(&["a\\", "b"], &["*.pem", "**/x"]), ["a/**/*.pem", "a/**/x", "b/**/*.pem", "b/**/x"]);
    assert_eq!(all(&[], &[]), ["."]);
    assert_eq!(all(&["src"], &["!*.log"]), ["src"]);
    assert_eq!(all(&["/", "."], &["x"]), ["/**/x", "**/x"]);
    let many: Vec<String> = (0..3000).map(|n| format!("folder-{n}")).chain(["~/.ssh".into()]).collect();
    let filters: Vec<String> = (0..3000).map(|n| format!("*.x{n}")).chain([".env".into()]).collect();
    let paths = search_paths(&many, &filters);
    assert_eq!(paths.len(), 6002);
    let a = assess(&act(ActionKind::Read { paths }), &cfg("casual"), &ctx());
    assert!(a.findings.iter().any(|f| f.what.contains("SSH")) && a.findings.iter().any(|f| f.what.contains("settings file")), "{:?}", a.findings);
}

#[test]
fn searches_inside_a_command_are_judged_the_same_way() {
    use Category::*;
    let loud: &[(&str, &str)] = &[
        ("Bash", "rg -g .env KEY"),
        ("Bash", "rg --glob '*.env' KEY"),
        ("Bash", "rg --glob='*.env' KEY src"),
        ("Bash", "rg -g'*.env' KEY"),
        ("Bash", "rg -ig '*.env' KEY"),
        ("Bash", "rg --iglob .ENV KEY config"),
        ("Bash", "rg -g '{.env,x}' KEY"),
        ("Bash", "rg -g '*.ts' -g '*.pem' KEY"),
        ("Bash", "rg --files -g '*.env' | xargs cat"),
        ("Bash", "rg --regexp=KEY .env"),
        ("Bash", "rg -eKEY .env"),
        ("Bash", "grep -rh --include='*.env' KEY ."),
        ("Bash", "grep -r --include .env KEY ."),
        ("Bash", "grep -r --include=*.{ts,env} KEY ."),
        ("Bash", "git grep KEY -- '*.env'"),
        ("Bash", "find . -name '*.env' | xargs cat"),
        ("Bash", "find . -name '*.ts' -o -name '.env' | xargs cat"),
        ("Bash", r"find . \( -name '*.ts' -o -name '*.pem' \) -exec cat {} +"),
        ("Bash", "cat *.env"),
        ("Bash", "cat {.env,x}"),
        ("PowerShell", "rg -g .env KEY"),
        ("PowerShell", "Select-String -Path *.env -Pattern ."),
        ("PowerShell", r"Select-String -Path .\* -Include *.env -Pattern KEY"),
        ("PowerShell", "Select-String -Pattern:KEY .env"),
        ("PowerShell", "Get-Content * -Include *.ts, *.env"),
        ("PowerShell", "Get-ChildItem -Recurse -Filter *.env | Get-Content"),
        ("PowerShell", "Get-ChildItem -Recurse -Include *.ts,.env | Select-String KEY"),
        ("PowerShell", "Get-ChildItem -Recurse -Include '*.ts', '*.pem' | Get-Content"),
        ("cmd", "findstr /s KEY *.env"),
        ("cmd", "findstr /s /c:\"API KEY\" *.env"),
    ];
    let quiet: &[(&str, &str)] = &[
        ("Bash", "rg -n 'export const' src"),
        ("Bash", "rg -g '*.ts' -g '!*.test.ts' KEY src"),
        ("Bash", "rg -g '!.env' KEY ."),
        ("Bash", "rg --files -g '*.env'"),
        ("Bash", "rg --files -g '*.ts' | xargs cat"),
        ("Bash", "rg --files | head -50"),
        ("Bash", "rg -tpy -A3 def src"),
        ("Bash", "grep -rn --include='*.{ts,tsx}' TODO src"),
        ("Bash", "grep -rn --include=*.py --include=*.md TODO ."),
        ("Bash", "grep -r --exclude=.env --exclude-dir=node_modules KEY ."),
        ("Bash", "git grep -n KEY"),
        ("Bash", "git grep TODO -- '*.ts'"),
        ("Bash", "find . -type f ! -name '*.env' | xargs wc -l"),
        ("Bash", "find . -name node_modules -prune -o -name '*.ts' -print | xargs grep -l TODO"),
        ("Bash", "find . -name package.json -not -path '*/node_modules/*' | xargs cat"),
        ("Bash", "find \"my folder\" -name '*.md' -exec wc -l {} \\;"),
        ("Bash", "cat *.json"),
        ("Bash", "grep -v '^#' .env.example"),
        ("PowerShell", r#"rg -g "*.ts" KEY src"#),
        ("PowerShell", r"sls TODO src\*.ts"),
        ("PowerShell", "Get-ChildItem -Recurse -Include *.ts,*.tsx | Select-String TODO"),
        ("PowerShell", "Get-ChildItem -Recurse -Exclude .env,.npmrc | Select-String TODO"),
        ("PowerShell", "Get-Content * -Exclude .env, .npmrc"),
        ("PowerShell", r"Get-Content $env:LOCALAPPDATA\AgentWarden\*.json"),
        ("cmd", "findstr /s /i TODO *.ts"),
    ];
    let mut wrong = vec![];
    for (sh, cmd) in loud {
        let a = assess(&shell(sh, cmd), &cfg("strict"), &ctx());
        if a.rule == Rule::Allow || a.findings[0].category != Secrets {
            wrong.push(format!("not noticed, {sh}: {cmd} -> {:?}", a.findings));
        }
    }
    for (sh, cmd) in quiet {
        let a = assess(&shell(sh, cmd), &cfg("strict"), &ctx());
        if a.findings.iter().any(|f| matches!(f.category, Secrets | SelfProtect | Disguised)) {
            wrong.push(format!("too loud, {sh}: {cmd} -> {:?}", a.findings));
        }
    }
    for cmd in ["grep -r '' ~/AppData/Local/AgentWarden", "rg . ~/AppData/Local/AgentWarden/", "rg -g 'api.*' . ~/AppData/Local/AgentWarden"] {
        let a = assess(&shell("Bash", cmd), &cfg("casual"), &ctx());
        if a.rule != Rule::Block {
            wrong.push(format!("not blocked: {cmd} -> {:?}", a.findings));
        }
    }
    // Only names: `ls` opens nothing.
    assert_eq!(assess(&shell("Bash", "ls -la ~/AppData/Local/AgentWarden"), &cfg("casual"), &ctx()).rule, Rule::Allow);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn filters_are_read_as_the_search_programs_read_them() {
    let names = |f: &str| alternatives(f).map(|mut v| { v.sort(); v.join("|") });
    assert_eq!(names("*.ts").as_deref(), Some("*.ts"));
    assert_eq!(names("{.env}").as_deref(), Some(".env"));
    assert_eq!(names("*.{env,pem}").as_deref(), Some("*.env|*.pem"));
    assert_eq!(names("{a,b{c,d}}x").as_deref(), Some("ax|bcx|bdx"));
    assert_eq!(names("{a, b}").as_deref(), Some("a|b"));
    // A bracket that is not closed is only a sign.
    assert_eq!(names("{a").as_deref(), Some("{a"));
    assert_eq!(names("a}").as_deref(), Some("a}"));
    // Too many names, or a filter as long as no filter is: a question, not a pass.
    for f in ["{a,b,c}{a,b,c}{a,b,c}{a,b,c}{a,b,c}.ts".to_string(), format!("{{{},.env}}", "x,".repeat(5000)), "{".repeat(100_000), "{a,".repeat(100_000)] {
        assert_eq!(names(&f), None);
        let a = assess(&search("", &f), &cfg("casual"), &ctx());
        assert_eq!((a.rule, a.findings[0].category), (Rule::Ask, Category::Disguised), "{:?}", a.findings);
    }
    for (pattern, name, takes) in [
        ("[.]env", ".env", true), ("[!.]env", ".env", false), ("[^x]env", ".env", true), ("[a-e]x", "cx", true), ("[a-e]x", "fx", false), ("[]a]x", "]x", true), ("[]a]x", "bx", false),
        ("[a", "[a", true), ("*.[pk]em", "a.pem", true), ("[[:alpha:]]b", "ab", true), ("[![:alpha:]x]b", "ab", true), ("[[:x]b", ":b", true), ("[[:x]b", "ab", true), ("[a-]x", "-x", true), ("a[", "ab", false),
        // `?` and a sign in brackets are one character, not one byte.
        ("caf?.txt", "café.txt", true), ("caf??.txt", "café.txt", false), ("*?.txt", "é.txt", true), ("*??.txt", "é.txt", false), ("[é]a", "éa", true), ("[!é]a", "éa", false), ("[à-ü]a", "éa", true), ("*é", "caféé", true),
        ("?", "\u{1f600}", true), ("*.p?m", "schlüssel.pem", true),
    ] {
        assert_eq!(glob(pattern, name), takes, "{pattern} {name}");
    }
    // Both can be long.
    let (start, end) = ("the-minutes-of-the-meeting-in-november-with-all-that-was-said-about-", "the-new-roof.txt");
    assert!(glob(&format!("{start}*.txt"), &format!("{start}{end}")) && !glob(&format!("{start}*.md"), &format!("{start}{end}")));
    assert!(glob(&format!("*{}*b", "a?".repeat(60)), &format!("{}b", "a".repeat(254))) && !glob(&format!("*{}c", "a?".repeat(60)), &"a".repeat(255)));
    // What takes too long to compare counts as a match, and none takes long.
    let begun = std::time::Instant::now();
    for (pattern, name) in [("*a", "a"), ("*[", "["), ("*[a", "a"), ("*[!b]", "a"), ("*", "a"), ("a?", "é"), ("[a", "[a")] {
        glob(&format!("{}x", pattern.repeat(50_000)), &name.repeat(100_000));
    }
    assert!(glob(&format!("*{}x", "a".repeat(50_000)), &"a".repeat(100_000)));
    assert!(begun.elapsed().as_secs() < 5, "{:?}", begun.elapsed());
    // A long pattern can still be a short name.
    assert_eq!(found(&search("", &format!("{}.env", "*".repeat(200)))).first(), Some(&(Category::Secrets, Severity::Medium)));
    let start = std::time::Instant::now();
    for f in ["*[".repeat(50_000), "[[:".repeat(50_000), format!("*{}]", "[[:".repeat(50_000)), "[a]".repeat(50_000), "*?".repeat(50_000), "a,".repeat(50_000), "}{".repeat(50_000)] {
        assess(&search("src", &f), &cfg("casual"), &ctx());
        assess(&shell("Bash", &format!("rg -g '{f}' x")), &cfg("casual"), &ctx());
        assess(&shell("PowerShell", &format!("Get-ChildItem -Include {f} | Get-Content")), &cfg("casual"), &ctx());
    }
    let names = |n: usize| (0..n).map(|k| format!("-name n{k} -o ")).collect::<String>();
    assess(&shell("Bash", &format!("find {} {} -name x -exec cat {{}} {{}} {{}} \\;", "a ".repeat(3000), names(3000))), &cfg("casual"), &ctx());
    assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
}

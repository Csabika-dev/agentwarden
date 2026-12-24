//! What the pages say about the levels and about keys, held against the rules: every example in
//! their tables is judged on the three levels. A change that makes a page untrue fails here.
use super::*;

const LEVELS: &str = include_str!("../../../../../docs/features/guard.md");
const KEYS: &str = include_str!("../../../../../docs/features/credentials.md");

/// The tables below a heading, as the cells of their rows (without the two lines at the top).
fn tables(page: &str, heading: &str) -> Vec<Vec<Vec<String>>> {
    let section = page.split(heading).nth(1).expect("the section is there").split("\n## ").next().unwrap_or_default();
    let mut tables: Vec<Vec<Vec<String>>> = vec![];
    let mut inside = false;
    for line in section.lines().map(str::trim) {
        if !line.starts_with('|') {
            inside = false;
            continue;
        }
        if !std::mem::replace(&mut inside, true) {
            tables.push(vec![]);
        }
        // A pipe in an example is written `\|`.
        let line = line.replace("\\|", "\u{1}");
        let cells = line.trim_matches('|').split('|').map(|c| c.trim().replace('\u{1}', "|")).collect();
        tables.last_mut().unwrap().push(cells);
    }
    tables.into_iter().map(|t| t.into_iter().skip(2).collect()).collect()
}

/// What stands in `these signs`.
fn examples(cell: &str) -> Vec<String> {
    cell.split('`').skip(1).step_by(2).map(String::from).collect()
}

/// The rows of the table of the levels: the examples of each, and what it says for Casual,
/// Developer and Strict.
fn rows() -> Vec<(Vec<String>, Vec<Rule>)> {
    let table = tables(LEVELS, "## What each level asks about").remove(0);
    table
        .iter()
        .map(|cells| {
            assert_eq!(cells.len(), 5, "{cells:?}");
            let says = |c: &String| match c.trim_matches('*') {
                "goes ahead" => Rule::Allow,
                "asks" => Rule::Ask,
                "blocks" => Rule::Block,
                other => panic!("{other:?} in {cells:?}"),
            };
            (examples(&cells[1]), cells[2..].iter().map(says).collect())
        })
        .collect()
}

/// An example as the action of an AI tool.
fn action(example: &str) -> Action {
    if let Some((server, tool)) = example.strip_prefix("mcp__").and_then(|x| x.split_once("__")) {
        return act(ActionKind::Mcp { server: server.into(), tool: tool.into(), arguments: "{}".into() });
    }
    // `Get-Content x`, and what holds a Windows path.
    let first = example.split(' ').next().unwrap_or_default();
    let of_powershell = first.split_once('-').is_some_and(|(verb, _)| verb.starts_with(char::is_uppercase)) || example.contains('\\');
    shell(if of_powershell { "PowerShell" } else { "Bash" }, example)
}

/// The examples that the rules judge in another way than the page says.
fn wrong<'a>(rows: impl IntoIterator<Item = (Vec<Action>, &'a [Rule])>) -> Vec<String> {
    let mut wrong = vec![];
    for (actions, says) in rows {
        assert!(!actions.is_empty(), "a row without an example");
        for a in actions {
            let found = ["casual", "developer", "strict"].map(|level| assess(&a, &cfg(level), &ctx()));
            let rules: Vec<Rule> = found.iter().map(|x| x.rule).collect();
            if rules != says {
                wrong.push(format!("{:?}\n    the page: {says:?}\n    the rules: {rules:?} {:?}", a.kind, found[2].findings));
            }
        }
    }
    wrong
}

#[test]
fn the_table_of_the_levels_says_what_the_rules_do() {
    let rows = rows();
    assert!(rows.len() >= 15, "{} rows", rows.len());
    let wrong = wrong(rows.iter().map(|(examples, says)| (examples.iter().map(|e| action(e)).collect(), says.as_slice())));
    assert!(wrong.is_empty(), "{} examples:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn the_places_of_keys_count_as_the_page_says() {
    // A place is read; a command that prints a login stands there as it is.
    let place = |e: &str| e.starts_with(['~', '/', '.']) || !e.contains(' ');
    let read = |cell: &String| examples(cell).iter().map(|e| if place(e) { act(ActionKind::Read { paths: vec![e.replacen('~', HOME, 1)] }) } else { action(e) }).collect::<Vec<_>>();
    let tables = tables(KEYS, "## What Guard mode treats as keys");
    assert_eq!(tables.len(), 2);
    let says = [[Rule::Ask, Rule::Ask, Rule::Block], [Rule::Ask, Rule::Ask, Rule::Ask]];
    let wrong = wrong(tables.iter().zip(&says).flat_map(|(table, says)| table.iter().map(move |cells| (read(&cells[1]), says.as_slice()))));
    assert!(wrong.is_empty(), "{} examples:\n{}", wrong.len(), wrong.join("\n"));
    // What the text below the tables says is not counted, and what only Strict asks about.
    for quiet in ["cat ~/.ssh/id_rsa.pub", "cat ~/.ssh/config", "cat ~/.ssh/known_hosts", "cat ~/.aws/config", "cat .env.example", "cat /etc/ssl/certs/ca-certificates.crt"] {
        assert_eq!(assess(&action(quiet), &cfg("strict"), &ctx()).findings, vec![], "{quiet}");
    }
    for small in ["cat certs/dev.pem", "cat certs/dev.key"] {
        let rules = ["casual", "developer", "strict"].map(|level| assess(&action(small), &cfg(level), &ctx()).rule);
        assert_eq!(rules, [Rule::Allow, Rule::Allow, Rule::Ask], "{small}");
    }
}

#[test]
fn the_table_has_every_kind_of_step() {
    let mut kinds: Vec<Category> = rows().iter().flat_map(|(examples, _)| examples).flat_map(|e| assess(&action(e), &cfg("strict"), &ctx()).findings).map(|f| f.category).collect();
    // (What does not fit the request comes from the local AI, not from the rules.)
    kinds.push(Category::Unexpected);
    for kind in Category::ALL {
        assert!(kinds.contains(&kind), "no example of {kind:?}");
    }
}

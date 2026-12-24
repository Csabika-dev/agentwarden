//! The packages everybody knows (npm, PyPI, crates.io), and names that only look like one of them.
//!
//! An AI tool sometimes makes up the name of a package or gets it almost right, and people
//! publish harmful packages under exactly such names. AgentWarden cannot look into a package.
//! What it can say, without asking anybody: this name is one that real projects install every
//! day, this one it does not know, and this one is a slip away from a famous one.
//!
//! - **The lists** (`packages/npm.txt`, `pypi.txt`, `crates.txt`) hold names people install by
//!   name. Each was looked up at its registry: it is there, and it had at least the downloads
//!   that stand at the top of its list. `tests/packages-check.mjs` looks all of them up again.
//! - **A known name is no promise.** A famous package can be taken over as well. It only means
//!   that the name is neither a slip nor an invention.
//! - **Almost a known name** is worked out from the letters alone. The rules for it were measured
//!   with real packages that are less known (`packages/lesser.txt`, see the tests).
//!
//! No I/O here, so the service, the hook program and the browser version know the same names.
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

pub mod place;

/// Where a package comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Registry {
    Npm,
    Pypi,
    Crates,
}

/// The well-known names of one registry, ready to be compared.
struct List {
    /// The name as the registry compares it, and as it is written.
    names: HashMap<String, &'static str>,
    /// Without what separates its parts (`crossenv`).
    bare: HashMap<String, &'static str>,
    /// Its parts in the order of the alphabet (`dom react`).
    parts: HashMap<String, &'static str>,
    /// Without the words that only say which language it is for (`node-`, `python-`).
    stems: HashMap<String, &'static str>,
    /// The npm scopes these packages are in: `@types`.
    scopes: HashSet<&'static str>,
}

/// Two names are compared letter by letter when the longer one has at least this many letters:
/// `ws`, `vue` and `d3` have too many neighbours.
const COMPARED: usize = 5;
/// No registry takes a longer name.
const LONGEST: usize = 214;
/// Programs people start with `npx` that come with a package of another name (`rsbuild` with
/// `@rsbuild/core`), and look like a known one by chance. No slips, and not known either:
/// nobody says what a package of this name would hold.
const PROGRAMS: &[&str] = &["dotenvx", "openapi", "rsbuild", "vue-cli-service"];

impl Registry {
    fn text(self) -> &'static str {
        match self {
            Registry::Npm => include_str!("packages/npm.txt"),
            Registry::Pypi => include_str!("packages/pypi.txt"),
            Registry::Crates => include_str!("packages/crates.txt"),
        }
    }

    fn list(self) -> &'static List {
        static LISTS: [OnceLock<List>; 3] = [const { OnceLock::new() }; 3];
        LISTS[self as usize].get_or_init(|| {
            let mut l = List { names: HashMap::new(), bare: HashMap::new(), parts: HashMap::new(), stems: HashMap::new(), scopes: HashSet::new() };
            for name in self.text().lines().map(str::trim).filter(|n| !n.is_empty() && !n.starts_with('#')) {
                let n = self.normal(name);
                l.bare.entry(bare(&n)).or_insert(name);
                if let Some(p) = in_order(&n) {
                    l.parts.entry(p).or_insert(name);
                }
                for s in self.stems(&n) {
                    l.stems.entry(s).or_insert(name);
                }
                l.scopes.extend(name.split_once('/').map(|(scope, _)| scope).filter(|s| s.starts_with('@')));
                l.names.insert(n, name);
            }
            l
        })
    }

    /// The name in the form the registry compares: PyPI does not tell `Flask_Login` from
    /// `flask-login`, crates.io not `serde_json` from `serde-json`. npm takes it as it is.
    fn normal(self, name: &str) -> String {
        match self {
            Registry::Npm => name.to_string(),
            Registry::Pypi => name.to_ascii_lowercase().split(['-', '_', '.']).filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-"),
            Registry::Crates => name.to_ascii_lowercase().replace('_', "-"),
        }
    }

    /// The name without a word that only says which language it is for: `python-requests` and
    /// `requests-py` for `requests`.
    fn stems(self, name: &str) -> Vec<String> {
        let (before, after): (&[&str], &[&str]) = match self {
            Registry::Npm => (&["node-", "js-", "npm-"], &[".js", "-js", "js", "-node", "-npm"]),
            Registry::Pypi => (&["python-", "python3-", "py-", "py"], &["-python", "-python3", "-py", "py"]),
            Registry::Crates => (&["rust-"], &["-rs", "-rust"]),
        };
        let cut = before.iter().filter_map(|b| name.strip_prefix(b)).chain(after.iter().filter_map(|a| name.strip_suffix(a)));
        cut.filter(|s| bare(s).len() >= COMPARED).map(str::to_string).collect()
    }
}

/// Whether this is a well-known package, by its exact name (as its registry compares names), or
/// one of the same maker: an npm scope belongs to one account, and nobody else can put a package
/// there (`@radix-ui/react-anything` is Radix's own, or does not exist).
pub fn known(registry: Registry, name: &str) -> bool {
    let l = registry.list();
    let of_its_maker = |(scope, rest): (&str, &str)| l.scopes.contains(scope) && rest.starts_with(|c: char| c.is_ascii_alphanumeric()) && rest.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    l.names.contains_key(&registry.normal(name)) || name.split_once('/').is_some_and(of_its_maker)
}

/// The well-known package this name could be mistaken for, or the scope (`@radix-ui`) when only
/// that is almost a known one. None for a name that is well known itself, and for one that looks
/// like none of them.
pub fn looks_like(registry: Registry, name: &str) -> Option<&'static str> {
    let l = registry.list();
    // npm takes no new name with a capital letter: `Lodash` is a slip like any other.
    let n = registry.normal(name).to_ascii_lowercase();
    let letters = bare(&n);
    if name.len() > LONGEST || letters.len() + 1 < COMPARED || known(registry, name) || (registry == Registry::Npm && PROGRAMS.contains(&name)) {
        return None;
    }
    if let Some(same) = l.names.get(&n) {
        return Some(same);
    }
    // A sign left out or added: `crossenv`, `types-node`. A digit that looks like a letter.
    if let Some(same) = l.bare.get(&letters).or_else(|| l.bare.get(&look(&letters))) {
        return Some(same);
    }
    // One letter missing, added or changed, or two next to each other swapped. The same first
    // letter comes first: that is where people slip the least.
    let near = |a: &str, all: &mut dyn Iterator<Item = (&str, &'static str)>| {
        let slip = all.filter(|(k, _)| one_slip(a, k) && bare(a).len().max(bare(k).len()) >= COMPARED).map(|(_, name)| name);
        slip.min_by_key(|k| (k.chars().next() != a.chars().next(), k.len(), *k))
    };
    if let Some(k) = near(&n, &mut l.names.iter().map(|(k, name)| (k.as_str(), *name))) {
        return Some(k);
    }
    // The same words in another order: `form-hook-react`.
    if let Some(same) = in_order(&n).and_then(|p| l.parts.get(&p)) {
        return Some(same);
    }
    // For another language, or for the same one said twice: `python-requests`, `node-express`.
    let mut stems = registry.stems(&n);
    stems.push(n.clone());
    if let Some(same) = stems.iter().find_map(|s| l.names.get(s).or_else(|| l.stems.get(s))) {
        return Some(same);
    }
    // Any package of a maker with nearly the same name as a known one: `@radix_ui/x`.
    let scope = n.split_once('/').map(|(scope, _)| scope).filter(|s| s.starts_with('@'))?;
    let same = l.scopes.iter().filter(|s| bare(s) == bare(scope)).min().copied();
    same.or_else(|| near(scope, &mut l.scopes.iter().map(|s| (*s, *s))))
}

/// Only its letters and digits.
fn bare(name: &str) -> String {
    name.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect()
}

/// With letters for the digits (and pairs of letters) that look like them: `l0dash`, `nurnpy`.
fn look(bare: &str) -> String {
    let digits: String = bare.chars().map(|c| match c { '0' => 'o', '1' => 'l', '3' => 'e', '4' => 'a', '5' => 's', '7' => 't', c => c }).collect();
    digits.replace("rn", "m").replace("vv", "w")
}

/// Its parts in the order of the alphabet. None: it has only one.
fn in_order(name: &str) -> Option<String> {
    let mut parts: Vec<&str> = name.split(['@', '/', '-', '_', '.']).filter(|p| !p.is_empty()).collect();
    parts.sort_unstable();
    (parts.len() > 1).then(|| parts.join(" "))
}

/// Whether one letter more, less or changed, or two swapped, makes `b` of `a`.
fn one_slip(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a == b || a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    let same = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (a, b) = (&a[same..], &b[same..]);
    match a.len().cmp(&b.len()) {
        std::cmp::Ordering::Equal => a[1..] == b[1..] || (a.len() > 1 && a[0] == b[1] && a[1] == b[0] && a[2..] == b[2..]),
        std::cmp::Ordering::Greater => a[1..] == *b,
        std::cmp::Ordering::Less => *a == b[1..],
    }
}

// ---------------------------------------------------------------- the names in a command

/// A package a command names, without its version.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Named {
    pub registry: Registry,
    pub name: String,
}

impl Named {
    /// The same for every way its registry lets one write the name: `pypi:flask-login`.
    pub fn id(&self) -> String {
        let registry = match self.registry {
            Registry::Npm => "npm",
            Registry::Pypi => "pypi",
            Registry::Crates => "crates",
        };
        format!("{registry}:{}", self.registry.normal(&self.name))
    }
}

/// What the words after a package manager's command are.
#[derive(Clone, Copy, PartialEq)]
enum Words {
    /// Packages, all of them: `npm install a b`.
    Packages,
    /// The first is a package that is run, the others are for it: `npx a b`.
    Tool,
    /// The same, and the package is called `create-a`: `npm create a`.
    Creates,
    /// A command that is there already: only options name packages (`uv run --with a b.py`).
    Runs,
}

/// The options of each program that take the next word as their value: that word is no package.
/// (`--features=derive` is one word anyway.) The word after an option that is not in here is looked
/// at as a package, rather one name too many than one too few. Short ones by their letter case:
/// `npm i -f x` forces, `pnpm -F x` filters. `-p` of `npx` and `--with` of `uvx` name a package, see
/// [`Registry::names_one`].
const VALUES: &[(&str, &[&str])] = &[
    ("npm", &[
        "-C", "-w", "-c", "--prefix", "--workspace", "--registry", "--tag", "--scope", "--cache", "--userconfig", "--globalconfig", "--loglevel", "--omit", "--include", "--save-prefix", "--node-options", "--script-shell",
        "--install-strategy", "--before", "--min-release-age", "--cpu", "--os", "--libc", "--access", "--auth-type", "--otp", "--proxy", "--https-proxy", "--noproxy", "--ca", "--cafile", "--cert", "--key", "--maxsockets",
        "--fetch-retries", "--fetch-retry-factor", "--fetch-retry-mintimeout", "--fetch-retry-maxtimeout", "--fetch-timeout", "--local-address", "--logs-dir", "--logs-max", "--lockfile-version", "--audit-level",
        "--replace-registry-host", "--call", "--shell",
    ]),
    ("pnpm", &[
        "-C", "-F", "-c", "--dir", "--filter", "--filter-prod", "--registry", "--tag", "--scope", "--store-dir", "--virtual-store-dir", "--modules-dir", "--lockfile-dir", "--global-dir", "--global-bin-dir", "--cache-dir", "--state-dir",
        "--reporter", "--loglevel", "--workspace-concurrency", "--network-concurrency", "--child-concurrency", "--package-import-method", "--node-linker", "--hoist-pattern", "--public-hoist-pattern", "--resolution-mode", "--save-prefix",
        "--save-catalog-name", "--allow-build", "--cpu", "--os", "--libc", "--userconfig", "--node-options", "--script-shell", "--use-node-version", "--minimum-release-age", "--minimum-release-age-exclude", "--otp", "--access",
        "--proxy", "--https-proxy", "--noproxy", "--ca", "--cafile", "--cert", "--key", "--fetch-retries", "--fetch-retry-factor", "--fetch-retry-mintimeout", "--fetch-retry-maxtimeout", "--fetch-timeout",
    ]),
    ("yarn", &[
        "-j", "--cwd", "--registry", "--tag", "--modules-folder", "--cache-folder", "--preferred-cache-folder", "--global-folder", "--link-folder", "--prefix", "--use-yarnrc", "--mutex", "--network-concurrency", "--network-timeout",
        "--proxy", "--https-proxy", "--otp", "--access", "--mode", "--include", "--exclude", "--from", "--jobs", "--script-shell",
    ]),
    ("bun", &[
        "-c", "-F", "--cwd", "--config", "--filter", "--registry", "--cache-dir", "--backend", "--concurrent-scripts", "--network-concurrency", "--omit", "--linker", "--ca", "--cafile", "--env-file", "--minimum-release-age", "--cpu", "--os",
    ]),
    ("pip", &[
        "-r", "-c", "-e", "-t", "-d", "-i", "-f", "-C", "--requirement", "--constraint", "--build-constraint", "--editable", "--target", "--dest", "--index-url", "--pypi-url", "--extra-index-url", "--find-links", "--prefix", "--root", "--src",
        "--python", "--python-version", "--platform", "--implementation", "--abi", "--no-binary", "--only-binary", "--upgrade-strategy", "--config-settings", "--config-setting", "--global-option", "--install-option", "--progress-bar",
        "--root-user-action", "--report", "--group", "--requirements-from-script", "--log", "--log-file", "--proxy", "--retries", "--resume-retries", "--timeout", "--default-timeout", "--exists-action", "--trusted-host", "--cert",
        "--client-cert", "--cache-dir", "--use-feature", "--use-deprecated", "--keyring-provider", "--uploaded-prior-to",
    ]),
    ("uv", &[
        "-r", "-c", "-b", "-e", "-m", "-i", "-f", "-C", "-t", "-p", "-P", "--requirements", "--requirement", "--constraints", "--constraint", "--build-constraints", "--build-constraint", "--overrides", "--override", "--excludes", "--editable",
        "--marker", "--module", "--optional", "--group", "--no-group", "--only-group", "--extra", "--no-extra", "--bounds", "--rev", "--tag", "--branch", "--script", "--package", "--upgrade-package", "--upgrade-group", "--reinstall-package",
        "--refresh-package", "--no-install-package", "--no-sources-package", "--no-build-isolation-package", "--no-build-package", "--no-binary-package", "--no-binary", "--only-binary", "--index", "--default-index", "--index-url",
        "--extra-index-url", "--find-links", "--index-strategy", "--keyring-provider", "--allow-insecure-host", "--resolution", "--prerelease", "--fork-strategy", "--exclude-newer", "--exclude-newer-package", "--link-mode",
        "--config-setting", "--config-settings", "--config-settings-package", "--target", "--prefix", "--python", "--python-version", "--python-platform", "--torch-backend", "--cache-dir", "--config-file", "--directory", "--project",
        "--env-file", "--with-requirements", "--with-editable", "--color",
    ]),
    ("poetry", &["-G", "-E", "-P", "-C", "--group", "--extras", "--python", "--platform", "--markers", "--source", "--project", "--directory", "--without", "--only"]),
    ("pdm", &["-G", "-p", "-L", "-S", "-C", "-e", "-c", "--group", "--project", "--lockfile", "--strategy", "--platform", "--python", "--implementation", "--config-setting", "--override", "--editable", "--venv", "--config", "--exclude-newer"]),
    ("rye", &["--features", "--git", "--url", "--path", "--tag", "--rev", "--branch", "--optional", "--pin", "--pyproject"]),
    ("pipenv", &["-r", "-i", "-e", "--requirements", "--requirementstxt", "--index", "--pypi-mirror", "--extra-index-url", "--python", "--categories", "--editable", "--extra-pip-args"]),
    ("pipx", &["-i", "--python", "--index-url", "--pip-args", "--suffix", "--backend"]),
    ("conda", &["-n", "-p", "-c", "--name", "--prefix", "--channel", "--file", "--revision", "--solver", "--platform", "--subdir", "--repodata-fn", "--experimental"]),
    ("cargo", &[
        "-F", "-p", "-Z", "-C", "-j", "--features", "--rename", "--path", "--base", "--git", "--branch", "--tag", "--rev", "--registry", "--index", "--target", "--target-dir", "--manifest-path", "--lockfile-path", "--package", "--config", "--color",
        "--version", "--vers", "--root", "--roots", "--profile", "--bin", "--example", "--jobs", "--message-format", "--targets", "--pkg-fmt", "--pkg-url", "--bin-dir", "--install-path", "--strategies", "--disable-strategies", "--rate-limit",
        "--github-token", "--min-tls-version", "--log-level", "--settings",
    ]),
    ("go", &["-C", "-mod", "-modfile", "-tags", "-ldflags", "-gcflags", "-asmflags", "-gccgoflags", "-o", "-p", "-overlay", "-pgo", "-pkgdir", "-toolexec", "-exec", "-buildmode", "-compiler", "-installsuffix", "-covermode", "-coverpkg"]),
    ("composer", &["-d", "--working-dir", "--prefer-install", "--ignore-platform-req", "--apcu-autoloader-prefix", "--format"]),
];

/// Whether the word after this option is its value. `program`: its plain name in small letters.
pub(crate) fn takes_value(program: &str, option: &str) -> bool {
    let of = match program {
        "npx" => "npm",
        "pnpx" => "pnpm",
        "bunx" => "bun",
        "uvx" => "uv",
        "mamba" => "conda",
        p if versioned(p, "pip") => "pip",
        p => p,
    };
    let Some((_, all)) = VALUES.iter().find(|(p, _)| *p == of) else { return false };
    let short = |c: char| all.iter().any(|o| o.len() == 2 && o.ends_with(c));
    // Short options in one word: `-Dw web`. When another than the last one takes a value, the rest
    // of the word is it: `-Fderive`.
    let joined = option.strip_prefix('-').filter(|l| l.len() > 1 && l.chars().all(|c| c.is_ascii_alphabetic()));
    all.contains(&option) || joined.is_some_and(|l| l.chars().position(short) == Some(l.len() - 1))
}

/// An option without its value, and the value where it stands in the same word: `--with=a`, `-wa`,
/// `-egit+https://…`.
pub(crate) fn option_of<'a>(registry: Registry, program: &str, word: &'a str) -> (String, Option<&'a str>) {
    let (name, value) = word.split_once('=').map_or((word, None), |(o, v)| (o, Some(v)));
    let letters = word.strip_prefix('-').filter(|l| !l.starts_with('-') && !VALUES.iter().any(|(_, all)| all.contains(&name)));
    let takes = |c: char| takes_value(program, &format!("-{c}")) || registry.names_one(&format!("-{c}"));
    match letters.and_then(|l| l.char_indices().find(|(_, c)| takes(*c)).map(|(at, c)| (c, &l[at + c.len_utf8()..]))) {
        Some((c, rest)) => (format!("-{c}"), Some(rest.strip_prefix('=').unwrap_or(rest)).filter(|r| !r.is_empty())),
        None => (name.to_string(), value),
    }
}

/// npm takes its own slips and any beginning of a command: `npm isntall`, `npm in`.
pub(crate) const NPM_INSTALLS: &[&str] = &["install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "add", "install-test", "it"];
/// And of what brings in exactly what the lock file names (the last four then run the tests).
pub(crate) const NPM_CLEAN: &[&str] = &["ci", "clean-install", "ic", "install-clean", "isntall-clean", "install-ci-test", "clean-install-test", "cit", "sit"];
/// And of what runs a package that is not there yet.
pub(crate) const NPM_RUNS: &[&str] = &["exec", "exe", "x", "dlx"];
/// And of what runs `create-x` for `x`.
pub(crate) const NPM_CREATES: &[&str] = &["create", "creat", "crea", "cre", "init", "innit"];

impl Registry {
    /// Whether the value of this option is a package: `npx -p a b`, `uvx --from a b`,
    /// `uv run --with a,b c.py`.
    fn names_one(self, option: &str) -> bool {
        matches!((self, option), (Registry::Pypi, "--from" | "--with" | "--spec" | "-w") | (Registry::Npm, "-p" | "--package"))
    }

    /// The name in a word like `lodash@^4`, `requests[socks]>=2` or `serde@1`, and what comes
    /// after it. None: an address, a path, a variable, anything that is no name in a registry.
    fn name_in(self, word: &str) -> Option<(&str, &str)> {
        // `short@npm:real@1` brings in `real`.
        let w = word.rsplit_once("npm:").filter(|_| self == Registry::Npm).map_or(word, |(_, real)| real);
        // The registry's own file of a package: `https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz`.
        let file = ["https://registry.npmjs.org/", "https://registry.yarnpkg.com/"].iter().find_map(|r| w.strip_prefix(r)).and_then(|p| p.split_once("/-/"));
        let w = file.filter(|_| self == Registry::Npm).map_or(w, |(name, _)| name);
        if w.contains("://") || w.contains("git+") {
            return None;
        }
        let end = match self {
            // The first sign belongs to a scope.
            Registry::Npm => w.char_indices().skip(1).find(|(_, c)| *c == '@').map(|(i, _)| i),
            Registry::Pypi => w.find(['[', '=', '<', '>', '~', '!', ';', '@', ' ', '^']),
            Registry::Crates => w.find('@'),
        };
        let (name, version) = w.split_at(end.unwrap_or(w.len()));
        let plain = |p: &str| p.starts_with(|c: char| c.is_ascii_alphanumeric()) && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '~'));
        let whole = match name.strip_prefix('@').and_then(|n| n.split_once('/')) {
            Some((scope, rest)) if self == Registry::Npm => plain(scope) && plain(rest),
            _ => plain(name),
        };
        let file = [".tgz", ".gz", ".tar", ".whl", ".zip", ".txt", ".toml", ".py", ".json"].iter().any(|e| name.to_ascii_lowercase().ends_with(e));
        (whole && !file && name.len() <= LONGEST).then_some((name, version))
    }

    /// The name in a word that is nothing but a name and perhaps a version or extras:
    /// `next@latest`, `@types/node@^22.1`, `uvicorn[standard]==0.34.0`. For decisions that let
    /// something pass: another package behind the name (`x@npm:y`), an address or a folder is None.
    pub fn plain_name(self, word: &str) -> Option<&str> {
        if word.contains(':') {
            return None;
        }
        let (name, rest) = self.name_in(word)?;
        let version = |v: &str| v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_' | '^' | '~' | '<' | '>' | '=' | '!' | '*' | ','));
        let ok = match self {
            Registry::Npm | Registry::Crates => rest.is_empty() || rest.strip_prefix('@').is_some_and(|v| !v.is_empty() && version(v)),
            Registry::Pypi => match rest.strip_prefix('[') {
                Some(r) => r.split_once(']').is_some_and(|(extras, v)| extras.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ',' | '-' | '_' | '.')) && version(v)),
                None => version(rest.strip_prefix('@').unwrap_or(rest)),
            },
        };
        ok.then_some(name)
    }
}

/// Whether the packages of this program have names without a "/": such a word is a folder.
pub(crate) fn has_no_slash(program: &str) -> bool {
    versioned(program, "pip") || matches!(program, "uv" | "poetry" | "pdm" | "rye" | "pipenv" | "pipx" | "cargo")
}

/// The first of these commands in the words, and what comes after it. What stands before it can
/// only be options with their values: `npm run add x` runs something of the project's own.
fn command<'a>(args: &[&'a str], commands: &[&str]) -> Option<(String, Vec<&'a str>)> {
    let mut value = false;
    for (k, w) in args.iter().enumerate() {
        if w.starts_with(['-', '+']) {
            value = w.starts_with('-') && !w.contains('=');
            continue;
        }
        let l = w.to_ascii_lowercase();
        if commands.contains(&l.as_str()) {
            return Some((l, args[k + 1..].to_vec()));
        }
        if !std::mem::take(&mut value) || matches!(l.as_str(), "run" | "run-script" | "test" | "start") {
            return None;
        }
    }
    None
}

/// `pip3.12` for `pip`, `python3` for `python`.
pub(crate) fn versioned(program: &str, of: &str) -> bool {
    program.strip_prefix(of).is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

/// What a command asks a package manager for.
struct Asks<'a> {
    registry: Registry,
    words: Words,
    /// Whose options these are: `pip` for `python -m pip`.
    program: String,
    /// The words after its command.
    rest: Vec<&'a str>,
}

/// The options of a command whose other words are no packages to bring in: parts of the project, or
/// what it lists already. (An address stays: it is the value of an option.)
fn no_names(rest: Vec<&str>) -> Vec<&str> {
    rest.into_iter().filter(|w| w.starts_with("--") || w.contains("://")).collect()
}

/// What a command of a package manager names, and how. `program`: its plain name in small letters.
fn asks<'a>(program: &str, args: &[&'a str]) -> Option<Asks<'a>> {
    use Words::*;
    let of = |registry: Registry, words: Words, rest: Vec<&'a str>| Some(Asks { registry, words, program: program.to_string(), rest });
    let (npm, py) = (Registry::Npm, Registry::Pypi);
    match program {
        "npx" | "bunx" | "pnpx" => of(npm, Tool, args.to_vec()),
        p if installs_alone(p, args) => of(npm, Packages, args.to_vec()),
        "npm" | "pnpm" | "yarn" | "bun" => {
            let (c, rest) = command(args, &[NPM_INSTALLS, NPM_CLEAN, NPM_RUNS, NPM_CREATES, &["global", "workspace", "workspaces", "a", "c", "link", "ln"]].concat())?;
            match c.as_str() {
                // This takes a package that lies on this PC, and fetches one that does not.
                "link" | "ln" => {
                    let fetched = |w: &&str| !w.starts_with('-') && (place::of_the_web(program, w) || npm.name_in(w).is_some_and(|(name, _)| looks_like(npm, name).is_some()));
                    Some(rest.into_iter().filter(fetched).collect::<Vec<_>>()).filter(|r| !r.is_empty()).and_then(|r| of(npm, Packages, r))
                }
                c if NPM_CLEAN.contains(&c) => of(npm, Packages, rest),
                // `yarn global add x`, `yarn workspace web add x`.
                "global" => asks(program, &rest),
                "workspace" => asks(program, rest.get(1..)?),
                // `yarn workspaces focus web` brings in what these parts of the project list,
                // `yarn workspaces foreach -A add x` adds `x` to each.
                "workspaces" => match command(&rest, &["focus", "foreach"]).filter(|_| program == "yarn")? {
                    (c, rest) if c == "focus" => of(npm, Packages, no_names(rest)),
                    (_, rest) => asks(program, &rest),
                },
                "a" | "c" if program != "bun" => None,
                "a" => of(npm, Packages, rest),
                "c" => of(npm, Creates, rest),
                c if NPM_INSTALLS.contains(&c) => of(npm, Packages, rest),
                c if NPM_RUNS.contains(&c) => of(npm, Tool, rest),
                _ => of(npm, Creates, rest),
            }
        }
        "uvx" => of(py, Tool, args.to_vec()),
        "uv" => {
            let (c, rest) = command(args, &["add", "pip", "tool", "run"])?;
            match c.as_str() {
                "add" => of(py, Packages, rest),
                "run" => of(py, Runs, rest),
                "pip" => command(&rest, &["install"]).and_then(|(_, rest)| of(py, Packages, rest)),
                _ => command(&rest, &["install", "run"]).and_then(|(c, rest)| of(py, if c == "run" { Tool } else { Packages }, rest)),
            }
        }
        "poetry" | "pdm" | "rye" | "pipenv" | "conda" | "mamba" => {
            let (c, rest) = command(args, &["add", "install", "i", "self", "tools", "run", "update", "sync"])?;
            match c.as_str() {
                "run" => of(py, Runs, rest),
                // What the project lists.
                "update" | "sync" | "install" if matches!(program, "poetry" | "pdm") || (program == "pipenv" && c != "install") => of(py, Packages, no_names(rest)),
                "update" | "sync" => None,
                "self" | "tools" => command(&rest, &["add", "install"]).and_then(|(_, rest)| of(py, Packages, rest)),
                // `poetry install x` brings in the project's list, `conda install x` is another registry.
                "add" => of(py, Packages, rest),
                _ if matches!(program, "pipenv" | "rye") => of(py, Packages, rest),
                _ => None,
            }
        }
        "pipx" => {
            let (c, rest) = command(args, &["install", "run", "inject"])?;
            of(py, if c == "run" { Tool } else { Packages }, rest)
        }
        // (Without a name it brings in what the project lists, which its lock file pins.)
        "deno" => command(args, &["add", "install", "i"]).filter(|(_, rest)| rest.iter().any(|w| !w.starts_with('-') && w.contains(':'))).and_then(|(_, rest)| of(npm, Packages, rest)),
        "cargo" => command(args, &["add", "install", "binstall"]).and_then(|(_, rest)| of(Registry::Crates, Packages, rest)),
        p if versioned(p, "pip") => command(args, &["install", "download"]).and_then(|(_, rest)| of(py, Packages, rest)),
        // `python -m pip install x`, `py -3.12 -m pip install x`.
        p if versioned(p, "python") || p == "py" => {
            let m = args.iter().take(4).position(|a| *a == "-m")?;
            let module = args.get(m + 1).filter(|m| matches!(**m, "pip" | "pipx" | "uv" | "poetry" | "pdm" | "pipenv"))?;
            asks(module, &args[m + 2..])
        }
        _ => None,
    }
}

/// The packages a command would bring in by name. `program`: its plain name in small letters.
///
/// This is for a look at the names, so it takes too many rather than too few: the word after an
/// option it does not know may be a name. An address, a path or a variable is none.
pub fn named<S: AsRef<str>>(program: &str, args: &[S]) -> Vec<Named> {
    let mut out = vec![];
    collect(program, &args.iter().map(AsRef::as_ref).collect::<Vec<_>>(), 0, &mut out);
    out
}

/// The names go to `out`. Returns the first word that is no option, whether a name or not.
fn collect(program: &str, args: &[&str], depth: usize, out: &mut Vec<Named>) -> Option<String> {
    let Asks { registry, words, program, rest } = asks(program, args)?;
    let mut first = None;
    // `cargo add x --git …`: `x` is what lies at the address, not what the registry has.
    if registry == Registry::Crates && rest.iter().any(|w| matches!(w.split('=').next(), Some("--git" | "--path"))) {
        return first;
    }
    let add = |word: &str, out: &mut Vec<Named>| {
        for (name, _) in word.split(',').filter_map(|w| registry.name_in(w)) {
            let n = Named { registry, name: name.to_string() };
            if !out.contains(&n) {
                out.push(n);
            }
        }
    };
    let (mut k, mut told) = (0, false);
    // `pnpm --package=a dlx b`: also in front of the command.
    let front = &args[..args.len().saturating_sub(rest.len())];
    for (k, w) in front.iter().enumerate().filter(|(_, w)| words == Words::Tool && w.starts_with('-')) {
        let (option, joined) = option_of(registry, &program, w);
        if registry.names_one(&option) {
            joined.or(front.get(k + 1).copied()).into_iter().for_each(|v| add(v, out));
            told = true;
        }
    }
    while let Some(w) = rest.get(k) {
        k += 1;
        if w.starts_with('-') && w.len() > 1 {
            let (option, joined) = option_of(registry, &program, w);
            let (option, value) = (option.as_str(), joined.or(rest.get(k).copied()));
            // `npx -p a b` runs `b` of the package `a`, `uvx --with a b` brings in both.
            if words != Words::Packages && registry.names_one(option) {
                value.into_iter().for_each(|v| add(v, out));
                told |= !matches!(option, "--with" | "-w");
                k += usize::from(joined.is_none());
            } else if joined.is_none() && takes_value(&program, option) {
                k += 1;
            }
            continue;
        }
        first.get_or_insert_with(|| w.to_string());
        match words {
            Words::Packages => {
                add(w, out);
                continue;
            }
            Words::Tool if !told => add(w, out),
            Words::Creates if !told => add(&created(w), out),
            _ => {}
        }
        // What is run can be a package manager itself: `uv run pip install x`.
        if depth < 3 && words != Words::Creates {
            collect(&plain_program(w), &rest[k..], depth + 1, out);
        }
        break;
    }
    first
}

/// What a command does with packages.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Does {
    /// Brings these in, as they are named. None: what the project lists.
    Installs(Vec<String>),
    /// Runs this, and downloads it first if it is not there.
    Runs(String),
}

/// What a command does with packages, for the forms the rules have no line of their own for
/// (`npm in x`, `npm create x`, `pnpm --filter web add x`, `pdm add x`, `python3.12 -m pip install x`).
pub(crate) fn does<S: AsRef<str>>(program: &str, args: &[S]) -> Option<Does> {
    let args: Vec<&str> = args.iter().map(AsRef::as_ref).collect();
    if program == "go" {
        return go_runs(&args).map(|tool| Does::Runs(tool.to_string()));
    }
    let Asks { words, rest, .. } = asks(program, &args)?;
    let mut names = vec![];
    let first = collect(program, &args, 0, &mut names);
    let names: Vec<String> = names.into_iter().map(|n| n.name).collect();
    match words {
        // With an address among them, all words: the address is what matters.
        Words::Packages if names.is_empty() || rest.iter().any(|w| w.contains(':')) => Some(Does::Installs(rest.iter().map(|w| w.to_string()).collect())),
        Words::Packages => Some(Does::Installs(names)),
        // (`uv run --index https://… a.py`: whatever the project lists comes from there.)
        Words::Runs => (!names.is_empty() || place::places(program, &args).iter().any(|p| matches!(p, place::Place::Web(_)))).then_some(Does::Installs(names)),
        Words::Tool | Words::Creates => names.into_iter().next().or(first).map(Does::Runs),
    }
}

/// `go run example.com/tool@latest` downloads that first, as npx does. (`go run ./cmd/x` is the
/// project's own, and `go run example.com/tool` without a version is one that it lists.)
fn go_runs<'a>(args: &[&'a str]) -> Option<&'a str> {
    let mut words = args.strip_prefix(&["run"])?.iter();
    while let Some(w) = words.next() {
        if !w.starts_with('-') {
            return Some(*w).filter(|w| w.contains('/') && w.contains('@') && !w.starts_with(['.', '/']));
        }
        if matches!(*w, "-C" | "-exec" | "-tags" | "-mod" | "-modfile" | "-overlay" | "-p" | "-ldflags" | "-gcflags" | "-asmflags") {
            words.next();
        }
    }
    None
}

/// `yarn` with nothing but options brings in what the project lists.
pub(crate) fn installs_alone(program: &str, args: &[&str]) -> bool {
    let mut value = false;
    program == "yarn" && args.iter().all(|w| {
        let is_value = std::mem::replace(&mut value, w.starts_with('-') && !w.contains('=') && takes_value(program, w));
        is_value || (w.starts_with('-') && !matches!(*w, "-v" | "-V" | "--version" | "-h" | "--help"))
    })
}

/// `pnpm@9`, as corepack is told a version, and the other name of yarn.
pub(crate) fn unversioned(program: &str) -> &str {
    match program.split_once('@') {
        Some((p @ ("npm" | "npx" | "pnpm" | "pnpx" | "yarn"), _)) => p,
        _ if program == "yarnpkg" => "yarn",
        _ => program,
    }
}

/// The package `npm create x` runs: `create-x`, for a scope `@scope/create` or `@scope/create-x`.
pub(crate) fn created(word: &str) -> String {
    match word.strip_prefix('@') {
        Some(scoped) => match scoped.split_once('/') {
            Some((scope, name)) => format!("@{scope}/create-{name}"),
            None => format!("@{}/create", scoped.split('@').next().unwrap_or_default()),
        },
        None => format!("create-{word}"),
    }
}

/// `C:\Tools\npm.CMD` and `.venv/bin/pip` by their plain names.
fn plain_program(word: &str) -> String {
    let l = word.to_ascii_lowercase().replace('\\', "/");
    let name = l.rsplit('/').next().unwrap_or_default();
    unversioned([".exe", ".cmd", ".bat"].iter().find_map(|e| name.strip_suffix(e)).unwrap_or(name)).to_string()
}

/// [`named`] for a command as a finding names it: its words with single spaces, perhaps behind
/// `sudo` or `NAME=value`, and shortened with an "…". The word that was cut off is left out.
pub fn named_in(command: &str) -> Vec<Named> {
    let mut words: Vec<&str> = command.split_whitespace().collect();
    if words.last().is_some_and(|w| w.ends_with('…')) {
        words.pop();
    }
    (0..words.len().min(8)).map(|k| named(&plain_program(words[k]), &words[k + 1..])).find(|n| !n.is_empty()).unwrap_or_default()
}

/// The names in a command that are almost those of well-known packages: as it was written, and
/// the well-known one.
pub fn slips<S: AsRef<str>>(program: &str, args: &[S]) -> Vec<(String, &'static str)> {
    let mut all = named(program, args);
    // (Bash takes the sign away: `lo\dahs`.)
    if args.iter().any(|a| a.as_ref().contains('\\')) {
        let plain: Vec<String> = args.iter().map(|a| a.as_ref().replace('\\', "")).collect();
        all.extend(named(program, &plain).into_iter().filter(|n| !named(program, args).contains(n)));
    }
    all.into_iter().filter_map(|n| looks_like(n.registry, &n.name).map(|real| (n.name, real))).collect()
}

/// Names in a sentence are cut after this many letters.
const NAMED: usize = 60;

fn quoted(name: &str) -> String {
    if name.chars().count() > NAMED { format!("\"{}…\"", name.chars().take(NAMED).collect::<String>()) } else { format!("\"{name}\"") }
}

/// What a question says of packages that are not well known: a name an AI tool made up looks like
/// any other. `alone`: the question names this one and no other already.
pub fn unknown_words(names: &[Named], alone: bool) -> String {
    // (Where the command itself has such a name, the rules say it.)
    let slip = names.iter().filter(|_| !alone).find_map(|n| Some((n, looks_like(n.registry, &n.name)?)));
    match (names, slip) {
        ([], _) => String::new(),
        ([_], _) if alone => "AgentWarden does not know this package. Check the name before you say yes.".into(),
        ([one], Some((_, real))) => format!("AgentWarden does not know {}: it is {}. Check the name before you say yes.", quoted(&one.name), almost(real)),
        ([one], None) => format!("AgentWarden does not know {}. Check the name before you say yes.", quoted(&one.name)),
        ([rest @ .., last], slip) => {
            let slip = slip.map(|(n, real)| format!(" {} is {}.", quoted(&n.name), almost(real))).unwrap_or_default();
            format!("AgentWarden does not know {} and {}.{slip} Check the names before you say yes.", rest.iter().map(|n| quoted(&n.name)).collect::<Vec<_>>().join(", "), quoted(&last.name))
        }
    }
}

/// `real`: what [`looks_like`] found.
fn almost(real: &str) -> String {
    match real.starts_with('@') && !real.contains('/') {
        true => format!("almost the name of the well-known packages of \"{real}\""),
        false => format!("almost the name of the well-known package \"{real}\""),
    }
}

/// What a question says of a list that brings in names which are almost those of well-known packages.
/// `names`: only such ones. Goes behind "package.json was changed in this session and now names".
pub fn slips_named(names: &[Named]) -> String {
    let all: Vec<String> = names.iter().filter_map(|n| Some(format!("{}, {}", quoted(&n.name), almost(looks_like(n.registry, &n.name)?)))).collect();
    let more = if all.len() > SLIPS { format!(" (and {} more like them)", all.len() - SLIPS) } else { String::new() };
    format!("{}{more}. Fake packages use such names.", all[..all.len().min(SLIPS)].join(", and "))
}

/// More of them do not help to decide.
const SLIPS: usize = 2;

/// [`unknown_words`] for a command as a finding names it.
pub fn unknown_in(command: &str) -> String {
    let all = named_in(command);
    let unknown: Vec<Named> = all.iter().filter(|n| !known(n.registry, &n.name)).cloned().collect();
    unknown_words(&unknown, all.len() == 1)
}

/// What a question says of them. Completes "Claude Code wants to …".
pub fn install_of(slips: &[(String, &'static str)]) -> String {
    let short = |n: &str| if n.chars().count() > 60 { format!("{}…", n.chars().take(60).collect::<String>()) } else { n.to_string() };
    match slips {
        [] => String::new(),
        [(name, maker)] if maker.starts_with('@') && !maker.contains('/') => format!("install \"{}\"{ALMOST} of the well-known packages of \"{maker}\"", short(name)),
        [(name, real)] => format!("install \"{}\"{ALMOST} of the well-known package \"{real}\"", short(name)),
        [(a, real_a), (b, real_b), rest @ ..] => {
            let more = if rest.is_empty() { String::new() } else { format!(" (and {} more like them)", rest.len()) };
            format!("install \"{}\" and \"{}\"{ALMOST}s of the well-known packages \"{real_a}\" and \"{real_b}\"{more}", short(a), short(b))
        }
    }
}

/// How [`install_of`] says it.
const ALMOST: &str = ", almost the name";

/// Whether a finding is about such a name ([`install_of`]).
pub fn is_slip(what: &str) -> bool {
    what.contains(ALMOST)
}

#[cfg(test)]
mod tests {
    use super::Registry::*;
    use super::*;

    /// Real packages with fewer downloads than the lists ask for, looked up on the same day.
    const LESSER: &str = include_str!("packages/lesser.txt");
    const ALL: [Registry; 3] = [Npm, Pypi, Crates];

    fn names(r: Registry) -> Vec<&'static str> {
        r.text().lines().filter(|l| !l.is_empty() && !l.starts_with('#')).collect()
    }

    #[test]
    fn the_lists_are_in_order_and_say_what_they_hold() {
        for (r, least) in [(Npm, 500), (Pypi, 400), (Crates, 80)] {
            let (n, head) = (names(r), r.text().lines().take_while(|l| l.starts_with('#')).collect::<Vec<_>>());
            assert!(n.len() >= least, "{r:?}: {}", n.len());
            assert!(n.is_sorted() && n.windows(2).all(|w| w[0] != w[1]), "{r:?} is not in order");
            assert!(head.iter().any(|l| l.starts_with("# floor: ")) && head.iter().any(|l| l.starts_with("# checked: 20")), "{r:?}: {head:?}");
            for name in n {
                assert!(known(r, name) && looks_like(r, name).is_none(), "{r:?}: {name}");
                assert_eq!(r.plain_name(name), Some(name), "{r:?}");
            }
        }
    }

    #[test]
    fn a_name_is_known_as_its_registry_compares_it() {
        for (r, name) in [(Npm, "react"), (Npm, "next-themes"), (Pypi, "requests"), (Pypi, "Flask_Login"), (Pypi, "PyYAML"), (Pypi, "ruamel.yaml"), (Crates, "serde_json"), (Crates, "serde-json"), (Crates, "tokio")] {
            assert!(known(r, name), "{r:?}: {name}");
        }
        // Another registry's package, another spelling, a made-up name. And two that `npx` would
        // download in place of a tool everybody means: `tsc` is not TypeScript, `biome` not Biome.
        for (r, name) in [(Pypi, "react"), (Npm, "React"), (Npm, "next_themes"), (Crates, "requests"), (Npm, "react-super-table-magic"), (Npm, ""), (Npm, "tsc"), (Npm, "biome")] {
            assert!(!known(r, name), "{r:?}: {name}");
        }
        // The scope of a known maker: nobody else can use it. It is npm's alone, and a whole one.
        for name in ["@types/nodes", "@radix-ui/react-something.new", "@types/a_b"] {
            assert!(known(Npm, name) && !LESSER.contains(name), "{name}");
        }
        for name in ["@types", "@types/", "@types/../x", "@types/a/b", "@type/node", "@radix_ui/x", "types/node", "@types/-x"] {
            assert!(!known(Npm, name), "{name}");
        }
        assert!(!known(Pypi, "@types/node") && !known(Crates, "@types/node"));
    }

    #[test]
    fn a_slip_away_from_a_known_name() {
        for (r, name, real) in [
            // One letter: missing, added, changed, two swapped.
            (Npm, "lodahs", "lodash"), (Npm, "expres", "express"), (Npm, "expresss", "express"), (Npm, "axois", "axios"), (Npm, "tailwindcs", "tailwindcss"), (Npm, "eslint-plugin-raect", "eslint-plugin-react"),
            (Crates, "clapp", "clap"), (Npm, "reac", "react"), (Pypi, "reqeusts", "requests"), (Pypi, "urlib3", "urllib3"), (Pypi, "colourama", "colorama"), (Pypi, "python3-dateutil", "python-dateutil"), (Pypi, "beautifulsoup", "beautifulsoup4"), (Pypi, "djagno", "django"),
            (Crates, "serde_jsn", "serde_json"), (Crates, "reqwst", "reqwest"),
            // A sign left out or added, a scope written as a word.
            (Npm, "crossenv", "cross-env"), (Npm, "cross_env", "cross-env"), (Npm, "types-node", "@types/node"), (Crates, "rustdecimal", "rust_decimal"), (Crates, "lazystatic", "lazy_static"), (Pypi, "scikitlearn", "scikit-learn"),
            // What looks the same.
            (Npm, "l0dash", "lodash"), (Npm, "Lodash", "lodash"), (Pypi, "nurnpy", "numpy"), (Pypi, "pand4s", "pandas"),
            // Other people's scope with nearly the same name.
            (Npm, "@type/node", "@types/node"), (Npm, "@radix_ui/react-dialog", "@radix-ui/react-dialog"), (Npm, "@radix_ui/x", "@radix-ui"), (Npm, "@type/anything-else", "@types"), (Npm, "@tanstak/x", "@tanstack"),
            // The words in another order, and the language said once more.
            (Npm, "form-hook-react", "react-hook-form"), (Pypi, "dateutil-python", "python-dateutil"), (Pypi, "python-requests", "requests"), (Npm, "node-express", "express"), (Npm, "jquery.js", "jquery"),
        ] {
            assert_eq!(looks_like(r, name), Some(real), "{r:?}: {name}");
        }
        for (r, name) in [
            // Known themselves, however near they are to each other.
            (Npm, "preact"), (Npm, "react"), (Npm, "mysql2"), (Pypi, "boto"), (Pypi, "psycopg"), (Crates, "sha1"), (Crates, "dotenvy"),
            // Too short to say, nothing near, and nothing at all.
            (Npm, "vu"), (Npm, "nxt"), (Npm, "react-super-table-magic"), (Pypi, ""), (Npm, "-"),
        ] {
            assert_eq!(looks_like(r, name), None, "{r:?}: {name}");
        }
        assert_eq!(looks_like(Npm, &"lodash".repeat(100)), None);
    }

    /// How often a real package that is only less known is called a lookalike.
    #[test]
    fn less_known_packages_are_seldom_taken_for_a_slip() {
        for r in ALL {
            let id = format!("{r:?}").to_lowercase();
            let all: Vec<&str> = LESSER.lines().filter_map(|l| l.strip_prefix(&format!("{id} "))).collect();
            let wrong: Vec<(&str, &str)> = all.iter().filter_map(|n| Some((*n, looks_like(r, n)?))).collect();
            println!("{id}: {} of {} real, less known packages look like a slip: {wrong:?}", wrong.len(), all.len());
            assert!(all.len() >= 300, "{id}: {}", all.len());
            assert!(all.iter().all(|n| !known(r, n)), "{id}: a known one is among them");
            assert!(wrong.len() * 100 < all.len() * 2, "{id}: {} of {}: {wrong:?}", wrong.len(), all.len());
        }
    }

    /// `npx` is mostly given the name of a program, and that is often not the name of the package
    /// it is in. The usual ones must not be taken for a slip.
    #[test]
    fn the_programs_of_usual_tools_are_no_slips() {
        const NPX: &str = "tsc ng nx nest nuxi tauri cap ionic eas ncu cz sb cdk cdktf sls lhci wdio stencil swc babel sass rspack rsbuild craco react-scripts vue-cli-service svelte-kit react-router remix astro gatsby \
            changeset manypkg lerna turbo syncpack commitlint lint-staged simple-git-hooks lefthook semantic-release release-it standard-version auto np yarn-deduplicate patch-package pod-install uri-scheme react-native \
            markdownlint markdownlint-cli2 textlint remark write-good alex cspell eslint_d biome oxlint stylelint prettier standard ts-standard xo solhint publint attw madge unimported ts-prune type-coverage \
            graphql-codegen openapi openapi-typescript openapi-generator-cli orval redocly swagger-cli spectral typedoc jsdoc apidoc api-extractor docusaurus eleventy vuepress vitepress hexo electron-forge electron-builder \
            sequelize typeorm mikro-orm knex drizzle-kit prisma sanity strapi payload medusa supabase convex firebase netlify vercel wrangler amplify hardhat truffle trigger inngest-cli \
            playwright cypress vitest jest mocha ava tap karma codecept nightwatch testcafe detox appium percy chromatic c8 nyc stryker size-limit bundlesize source-map-explorer webpack-bundle-analyzer lighthouse pa11y \
            tsx ts-node vite-node jiti esno zx tsup tsdown unbuild rollup rolldown webpack esbuild parcel microbundle ncc pkg run-s run-p npm-run-all concurrently wait-on start-server-and-test nodemon pm2 forever \
            shx copyfiles cpx ncp rimraf del mkdirp dotenv dotenvx env-cmd cross-env json-server http-server serve live-server browser-sync ngrok lt localtunnel degit tiged giget cowsay fkill svgo favicons workbox \
            license-checker sv shadcn husky knip depcheck npm-check npm-check-updates kill-port kill-port-process playwright-core create-next-app create-vite tailwind tailwindcss postcss swagger claude codex gemini";
        const UVX: &str = "ruff black isort mypy pyright pytest flake8 pylint bandit vulture codespell yamllint sqlfluff djlint autoflake pyupgrade docformatter httpie pip-audit pip-compile pre-commit poetry pdm hatch nox tox \
            jupyter jupyterlab notebook marimo streamlit mkdocs sphinx-build cookiecutter copier twine flit build maturin datasette yt-dlp youtube-dl rich cowsay pycowsay pipx uv zensical ty basedpyright refurb \
            semgrep checkov ansible ansible-lint aider aider-chat llm markitdown playwright alembic django-admin fastapi uvicorn gunicorn celery dbt locust interrogate radon xenon deptry creosote pydeps";
        for (r, all) in [(Npm, NPX), (Pypi, UVX)] {
            let wrong: Vec<_> = all.split_whitespace().filter_map(|n| Some((n, looks_like(r, n)?))).collect();
            assert!(wrong.is_empty(), "{r:?}: {wrong:?}");
        }
    }

    #[test]
    fn the_names_in_a_command() {
        let of = |c: &str| named_in(c).into_iter().map(|n| n.name).collect::<Vec<_>>().join(" ");
        for (c, names) in [
            ("npm install lodash", "lodash"), ("npm i -D @types/node@22 vitest@^4.1.0", "@types/node vitest"), ("npm.cmd add react@latest react-dom", "react react-dom"), ("npm isntall a-b", "a-b"), ("npm in left-pad", "left-pad"),
            ("npm --prefix web install zod", "zod"), ("npm i -f zod", "zod"), ("npm i --save-exact zod", "zod"), ("npm i --unknown zod", "zod"), ("npm install short@npm:real@1", "real"),
            ("pnpm add -w zod", "zod"), ("pnpm -F web add zod", "zod"), ("yarn add --dev jest", "jest"), ("yarn global add serve", "serve"), ("yarn workspace web add zod", "zod"), ("bun a hono", "hono"),
            ("npx shadcn@latest add button", "shadcn"), ("npx -y -p typescript tsc --init", "typescript"), ("npx --package=typescript tsc", "typescript"), ("pnpm dlx create-vite app", "create-vite"), ("npm exec -- eslint .", "eslint"),
            ("npm create vite@latest app -- --template react", "create-vite"), ("npm init vite", "create-vite"), ("npm create @scope/app x", "@scope/create-app"), ("yarn create @scope", "@scope/create"), ("bun c hono", "create-hono"),
            ("pip install requests==2.32.3 'uvicorn[standard]>=0.34'", "requests"), ("pip3.12 install -U Flask_Login", "Flask_Login"), ("python -m pip install --upgrade pip", "pip"), ("py -3.12 -m pip install rich", "rich"),
            ("pip install -r requirements.txt rich", "rich"), ("pip install -i https://x.example/simple thing", "thing"), (".venv/bin/pip install rich", "rich"), (r".\.venv\Scripts\python.exe -m pip install rich", "rich"),
            ("uv add httpx --group dev", "httpx"), ("uv pip install rich", "rich"), ("uvx ruff check .", "ruff"), ("uvx --from httpie http GET x", "httpie"), ("uv tool run black .", "black"), ("uv tool install ruff", "ruff"),
            ("uv run --with rich,httpx app.py", "rich httpx"), ("uv run pip install rich", "rich"), ("poetry run pip install rich", "rich"), ("pipx run cowsay hi", "cowsay"), ("pipx install black", "black"),
            ("poetry add httpx --group dev", "httpx"), ("poetry add httpx@^0.28", "httpx"), ("pdm add -G test pytest", "pytest"), ("pipenv install --dev pytest", "pytest"), ("rye add rich", "rich"),
            ("cargo add serde --features derive", "serde"), ("cargo +nightly add tokio@1 -F full", "tokio"), ("cargo install --locked cargo-nextest", "cargo-nextest"), ("sudo npm i -g pnpm", "pnpm"), ("CI=1 npm i zod", "zod"),
            // Nothing with a name in the registry.
            ("npm install", ""), ("npm ci", ""), ("npm run add thing", ""), ("npm test", ""), ("npm init -y", ""), ("npm install ./local", ""), ("npm install stranger/tool", ""), ("npm install https://x.example/p.tgz", ""),
            ("npm install p.tgz", ""), ("npm i $NAME", ""), ("pip install -r requirements.txt", ""), ("pip install -e .", ""), ("pip install .", ""), ("pip install git+https://x.example/y", ""), ("pip install ./x.whl", ""),
            ("poetry install", ""), ("uv sync", ""), ("uv run pytest", ""), ("cargo add x --git https://x.example/y", ""), ("cargo build", ""), ("conda install thing", ""), ("gem install rails", ""), ("echo npm", ""),
        ] {
            assert_eq!(of(c), names, "{c}");
        }
        // What was cut off is not guessed at.
        assert_eq!(of("npm install react react-dom next-the…"), "react react-dom");
        assert_eq!(slips("npm", &["i", "react", "lodahs"]), [("lodahs".to_string(), "lodash")]);
        assert_eq!(install_of(&slips("npm", &["i", "lodahs"])), "install \"lodahs\", almost the name of the well-known package \"lodash\"");
        assert_eq!(install_of(&slips("npm", &["i", "lodahs", "axois", "expresss"])), "install \"lodahs\" and \"axois\", almost the names of the well-known packages \"lodash\" and \"axios\" (and 1 more like them)");
        assert_eq!(install_of(&slips("npm", &["i", "@radix_ui/x"])), "install \"@radix_ui/x\", almost the name of the well-known packages of \"@radix-ui\"");
        assert!(is_slip(&install_of(&slips("npm", &["i", "lodahs"]))) && !is_slip("install a new package (lodahs)"));
    }

    /// Every option in the table of a program, in front of a package and behind it, with its value
    /// as the next word and after a "=": the value is never read as a package, and the package
    /// always is. `none`: usual options that take no value.
    fn options_of(program: &str, forms: &[&str], none: &[&str]) {
        let all = VALUES.iter().find(|(p, _)| *p == program).unwrap().1;
        let of = |c: &str| named_in(c).into_iter().map(|n| n.name).collect::<Vec<_>>();
        for form in forms {
            // What lies at an address or in a folder is not the registry's package of that name.
            for o in all.iter().filter(|o| program != "cargo" || !matches!(**o, "--git" | "--path")) {
                for option in [format!("{o} some-value"), format!("{o}=some-value")] {
                    for words in [format!("{option} some-package"), format!("some-package {option}")] {
                        let c = form.replace("{}", &words);
                        assert_eq!(of(&c), ["some-package"], "{c}");
                    }
                }
            }
            for o in none {
                for words in [format!("{o} some-package"), format!("some-package {o}")] {
                    let c = form.replace("{}", &words);
                    assert!(!takes_value(program, o) && of(&c) == ["some-package"], "{c}");
                }
            }
        }
    }

    #[test]
    fn options_of_npm_and_npx() {
        options_of("npm", &["npm install {}", "npm i {}", "npm add {}"], &["-D", "-S", "-O", "-P", "-E", "-B", "-f", "-g", "--save-dev", "--save-exact", "--save-optional", "--no-save", "--force", "--legacy-peer-deps", "--no-audit", "--ignore-scripts", "--package-lock-only", "-DE", "-ws"]);
        options_of("npm", &["npx {}", "npm exec {}"], &["-y", "--yes", "-q", "--no", "--prefer-offline"]);
        assert_eq!(named_in("npm i -Dw web zod").len(), 1);
        assert_eq!(named_in("npx -p typescript -p ts-node tsc").len(), 2, "each -p names a package");
    }

    #[test]
    fn options_of_pnpm() {
        // `-w` is the root of the workspace here, and takes no value.
        options_of("pnpm", &["pnpm add {}", "pnpm install {}", "pnpm dlx {}"], &["-D", "-P", "-O", "-E", "-g", "-w", "-r", "-Dw", "--save-dev", "--save-peer", "--workspace-root", "--recursive", "--save-catalog", "--ignore-scripts", "--frozen-lockfile"]);
    }

    #[test]
    fn options_of_yarn() {
        options_of("yarn", &["yarn add {}", "yarn workspace web add {}", "yarn dlx {}"], &["-D", "-P", "-O", "-E", "-T", "-W", "--dev", "--peer", "--optional", "--exact", "--tilde", "--ignore-workspace-root-check", "--audit"]);
    }

    #[test]
    fn options_of_bun() {
        options_of("bun", &["bun add {}", "bun a {}", "bun install {}", "bunx {}"], &["-d", "-D", "-E", "-g", "-y", "--dev", "--optional", "--exact", "--production", "--no-save", "--trust", "--frozen-lockfile", "--ignore-scripts"]);
    }

    #[test]
    fn options_of_pip() {
        options_of("pip", &["pip install {}", "pip3.12 install {}", "python -m pip install {}"], &["-U", "-q", "-I", "--upgrade", "--user", "--pre", "--no-deps", "--no-cache-dir", "--no-index", "--force-reinstall", "--break-system-packages", "--require-hashes"]);
        assert_eq!(named_in("pip install -Ur wishes some-package").len(), 1);
    }

    #[test]
    fn options_of_uv() {
        options_of("uv", &["uv add {}", "uv pip install {}", "uv tool install {}", "uvx {}", "uv tool run {}"], &["-U", "-n", "-q", "--dev", "--upgrade", "--frozen", "--locked", "--no-sync", "--raw", "--isolated", "--offline", "--no-deps", "--user"]);
        options_of("uv", &["uv run --with {} app.py"].map(|_| "uv add {} --dev"), &[]);
        assert_eq!(named_in("uvx -w rich -w httpx some-tool").len(), 3, "each -w names a package");
    }

    #[test]
    fn options_of_poetry_and_the_like() {
        options_of("poetry", &["poetry add {}", "poetry self add {}"], &["-D", "-e", "-n", "--dev", "--editable", "--allow-prereleases", "--dry-run", "--lock", "--optional"]);
        options_of("pdm", &["pdm add {}"], &["-d", "-u", "--dev", "--no-sync", "--no-lock", "--save-exact", "--prerelease"]);
        options_of("rye", &["rye add {}"], &["-d", "--dev", "--sync", "--pre", "--excluded", "--absolute"]);
        options_of("pipenv", &["pipenv install {}"], &["-d", "--dev", "--deploy", "--skip-lock", "--pre", "--system"]);
        options_of("pipx", &["pipx install {}", "pipx run {}"], &["-f", "-e", "--force", "--include-deps", "--system-site-packages", "--no-cache"]);
    }

    #[test]
    fn options_of_cargo() {
        options_of("cargo", &["cargo add {}", "cargo +nightly add {}"], &["--dev", "--build", "--optional", "--no-optional", "--no-default-features", "--default-features", "--public", "--dry-run", "-n", "-q", "-v", "--locked", "--offline"]);
        options_of("cargo", &["cargo install {}", "cargo binstall {}"], &["-f", "--force", "--locked", "--frozen", "--all-features", "--no-default-features", "--bins", "--examples", "--debug", "--no-track", "--list", "-y"]);
    }

    #[test]
    fn a_name_with_a_version_and_nothing_else() {
        for (r, w, name) in [
            (Npm, "react@latest", "react"), (Npm, "@types/node@^22.1.0", "@types/node"), (Npm, "zod", "zod"), (Pypi, "uvicorn[standard]==0.34.0", "uvicorn"), (Pypi, "httpx>=0.28,<1", "httpx"), (Pypi, "httpx@^0.28", "httpx"),
            (Crates, "tokio@1.4", "tokio"),
        ] {
            assert_eq!(r.plain_name(w), Some(name), "{w}");
        }
        for (r, w) in [
            (Npm, "lodash@npm:evil"), (Npm, "lodash@stranger/x"), (Npm, "lodash@file:../x"), (Npm, "stranger/lodash"), (Npm, "./lodash"), (Npm, "lodash@"), (Npm, "lodash@$V"), (Npm, "{lodash,evil}"), (Npm, "@types"),
            (Pypi, "requests@https://x.example/r.whl"), (Pypi, "requests[x"), (Pypi, "requests;x"), (Pypi, "~/requests"), (Crates, "serde@1/x"), (Npm, ""), (Pypi, "-r"),
        ] {
            assert_eq!(r.plain_name(w), None, "{w}");
        }
    }
}

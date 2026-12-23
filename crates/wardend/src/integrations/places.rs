//! Where the AI tools and their settings are on this computer. Everything is looked up by the
//! names the tools' installers use: no tool, no package manager and no shell is ever started.
use std::path::{Path, PathBuf};

use super::Env;

/// This computer, in a sentence for the person.
#[cfg(target_os = "macos")]
macro_rules! this_pc {
    () => {
        "this Mac"
    };
}
#[cfg(not(target_os = "macos"))]
macro_rules! this_pc {
    () => {
        "this PC"
    };
}
pub(super) use this_pc;

/// Folders outside the home folder that programs for every user are installed into, each with a
/// `bin` and a `lib` below it: the administrator's own (and Homebrew's on older Macs), the
/// system's, and Homebrew's on newer Macs and on Linux.
pub(super) fn shared_prefixes() -> Vec<PathBuf> {
    if cfg!(windows) {
        return vec![];
    }
    ["/usr/local", "/usr", "/opt/homebrew", "/home/linuxbrew/.linuxbrew"].map(PathBuf::from).to_vec()
}

/// Where a Mac keeps its apps: for everybody, and for this person alone.
pub(super) fn app_folders(home: &Path) -> Vec<PathBuf> {
    if cfg!(target_os = "macos") { vec![PathBuf::from("/Applications"), home.join("Applications")] } else { vec![] }
}

/// `<folder>/<name of each thing in it>/<rest>`: for programs that keep one folder per version.
fn in_each(folder: PathBuf, rest: &str) -> Vec<PathBuf> {
    std::fs::read_dir(folder).into_iter().flatten().flatten().map(|e| e.path().join(rest)).collect()
}

/// The folder a person told npm to install programs into (`prefix = ~/.npm-packages` in
/// `~/.npmrc`), which is how npm's own guide avoids `sudo`. Nothing else of the file is looked
/// at: it can hold keys.
fn npm_prefix(home: &Path) -> Option<PathBuf> {
    let text = super::read(&home.join(".npmrc")).ok()??;
    let value = text.lines().filter_map(|l| l.split_once('=')).filter(|(name, _)| name.trim() == "prefix").map(|(_, value)| value.trim().trim_matches(['"', '\''])).next_back()?;
    let below = ["~/", "${HOME}/", "$HOME/"].iter().find_map(|start| value.strip_prefix(start));
    let folder = below.map_or_else(|| PathBuf::from(value), |rest| home.join(rest));
    folder.is_absolute().then_some(folder)
}

/// The folders npm puts programs' packages into. Not all of them exist.
fn node_modules(env: &Env) -> Vec<PathBuf> {
    let home = &env.home;
    let lib = |prefix: PathBuf| prefix.join("lib").join("node_modules");
    // One for each version of Node.js that nvm installed.
    let nvm = |folder: PathBuf| in_each(folder.join("versions").join("node"), "lib/node_modules");
    let mut out = vec![env.appdata.join("npm").join("node_modules"), lib(home.join(".npm-global"))];
    out.extend(env.prefixes.iter().cloned().map(lib));
    out.extend(nvm(home.join(".nvm")));
    if cfg!(windows) {
        return out;
    }
    out.extend(npm_prefix(home).map(lib));
    // `~/n` is where the program "n" installs Node.js.
    out.extend([lib(home.join(".local")), lib(home.join("n"))]);
    out.extend(nvm(env.appdata.join("nvm")));
    // Other programs that install Node.js, each version in a folder of its own.
    for (folder, rest) in [
        (env.local_appdata.join("fnm").join("node-versions"), "installation/lib/node_modules"),
        (home.join(".fnm").join("node-versions"), "installation/lib/node_modules"),
        (home.join(".local").join("share").join("mise").join("installs").join("node"), "lib/node_modules"),
        (home.join(".asdf").join("installs").join("nodejs"), "lib/node_modules"),
        (home.join(".nodenv").join("versions"), "lib/node_modules"),
        // Not npm, but the same packages: pnpm on Linux and on macOS.
        (home.join(".local").join("share").join("pnpm").join("global"), "node_modules"),
        (home.join("Library").join("pnpm").join("global"), "node_modules"),
    ] {
        out.extend(in_each(folder, rest));
    }
    // Bun and Yarn.
    out.push(home.join(".bun").join("install").join("global").join("node_modules"));
    out.push(home.join(".config").join("yarn").join("global").join("node_modules"));
    out
}

/// Every copy of an npm package that is installed as a program: the folders with its
/// `package.json`.
pub(super) fn npm_packages(env: &Env, name: &str) -> Vec<PathBuf> {
    let name: PathBuf = name.split('/').collect(); // the person reads this path
    let mut out: Vec<PathBuf> = node_modules(env).into_iter().map(|folder| folder.join(&name)).collect();
    if !cfg!(windows) {
        // Volta gives every program a folder of its own.
        out.push(env.home.join(".volta").join("tools").join("image").join("packages").join(&name).join("lib").join("node_modules").join(&name));
    }
    out.retain(|package| package.join("package.json").is_file());
    out
}

/// The version in a package's `package.json`.
pub(super) fn npm_version(package: &Path) -> Option<String> {
    Some(super::settings(&package.join("package.json"))?.get("version")?.as_str()?.to_string())
}

/// What the installers of a tool leave behind on Linux and macOS. (On Windows each tool's file
/// says it where it is used.) Only names that no other program has: a tool that is not there must
/// not be offered for protection.
#[derive(Default)]
pub(super) struct Traces {
    /// Its package at npm.
    pub npm: &'static str,
    /// Its folder below Homebrew's: `Caskroom/<name>` or `Cellar/<name>`.
    pub homebrew: &'static [&'static str],
    /// Its program, in the folders that the tools' own installers and the system's packages use.
    pub programs: &'static [&'static str],
    /// Its app in a Mac's Applications folder.
    pub apps: &'static [&'static str],
}

pub(super) fn found(env: &Env, traces: &Traces) -> bool {
    if cfg!(windows) {
        return false;
    }
    let folders: Vec<PathBuf> = [env.home.join(".local").join("bin"), env.home.join("bin")].into_iter().chain(env.prefixes.iter().map(|p| p.join("bin"))).collect();
    traces.programs.iter().any(|name| folders.iter().any(|f| f.join(name).is_file()))
        || traces.homebrew.iter().any(|name| !homebrew(env, name).is_empty())
        || traces.apps.iter().any(|name| app(env, name))
        || (!traces.npm.is_empty() && !npm_packages(env, traces.npm).is_empty())
}

/// The folders of a program that Homebrew installed, with a folder for each version in them.
pub(super) fn homebrew(env: &Env, name: &str) -> Vec<PathBuf> {
    env.prefixes.iter().map(|p| p.join(name)).filter(|p| p.is_dir()).collect()
}

/// Whether an app is in a Mac's Applications folder.
pub(super) fn app(env: &Env, name: &str) -> bool {
    env.apps.iter().any(|folder| folder.join(format!("{name}.app")).is_dir())
}

#[cfg(test)]
mod tests {
    use super::super::tests::{scratch, Scratch};
    use super::super::tools;
    use super::*;

    /// Puts a file there, with the folders above it.
    fn put(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn installed(s: &Scratch) -> Vec<&'static str> {
        tools().into_iter().filter(|t| t.installed(&s.env)).map(|t| t.id()).collect()
    }

    /// Where npm and its relatives put a package, each place alone. On Windows the first four.
    #[test]
    fn a_package_is_found_wherever_npm_put_it() {
        const NAME: &str = "@anthropic-ai/claude-code";
        let s = scratch("places-npm");
        let home = &s.env.home;
        let (config, data) = (&s.env.appdata, &s.env.local_appdata);
        put(&home.join(".npmrc"), "//registry.npmjs.org/:_authToken=npm_not-a-real-one\nprefix = \"${HOME}/.npm-packages\"\n");
        let places = [
            config.join("npm/node_modules"),
            home.join(".npm-global/lib/node_modules"),
            home.join(".nvm/versions/node/v22.11.0/lib/node_modules"),
            s.env.prefixes[0].join("lib/node_modules"),
            config.join("nvm/versions/node/v24.0.0/lib/node_modules"),
            home.join(".npm-packages/lib/node_modules"),
            home.join(".local/lib/node_modules"),
            home.join("n/lib/node_modules"),
            data.join("fnm/node-versions/v22.1.0/installation/lib/node_modules"),
            home.join(".fnm/node-versions/v22.1.0/installation/lib/node_modules"),
            home.join(".local/share/mise/installs/node/22.1.0/lib/node_modules"),
            home.join(".asdf/installs/nodejs/22.1.0/lib/node_modules"),
            home.join(".nodenv/versions/22.1.0/lib/node_modules"),
            home.join(".volta/tools/image/packages").join(NAME).join("lib/node_modules"),
            home.join(".local/share/pnpm/global/5/node_modules"),
            home.join("Library/pnpm/global/5/node_modules"),
            home.join(".bun/install/global/node_modules"),
            home.join(".config/yarn/global/node_modules"),
        ];
        for (n, place) in places.iter().enumerate() {
            let package = place.join(NAME);
            std::fs::create_dir_all(&package).unwrap();
            assert!(npm_packages(&s.env, NAME).is_empty(), "an empty folder is no install: {}", package.display());
            put(&package.join("package.json"), r#"{ "name": "x", "version": "2.1.340" }"#);
            let found = npm_packages(&s.env, NAME);
            if cfg!(windows) && n > 3 {
                assert!(found.is_empty(), "{}", package.display());
            } else {
                assert_eq!(found, [package.clone()]);
                assert_eq!(npm_version(&package).as_deref(), Some("2.1.340"));
                assert_eq!(installed(&s), ["claude-code"], "{}", package.display());
            }
            std::fs::remove_dir_all(&package).unwrap();
        }
    }

    #[test]
    fn the_folder_a_person_gave_npm_is_read_from_its_settings() {
        let s = scratch("places-npmrc");
        let home = &s.env.home;
        assert_eq!(npm_prefix(home), None);
        let elsewhere = if cfg!(windows) { r"D:\npm" } else { "/srv/npm" };
        for (text, expected) in [
            ("", None),
            ("registry=https://registry.npmjs.org/\n", None),
            ("prefix=~/.npm-packages\n", Some(home.join(".npm-packages"))),
            ("prefix = '$HOME/x y'\n", Some(home.join("x y"))),
            ("prefix=\nprefix=relative/folder\n", None),
            // npm goes by the last one.
            (&format!("prefix=~/first\n; prefix=~/no\nprefix={elsewhere}\n"), Some(PathBuf::from(elsewhere))),
        ] {
            put(&home.join(".npmrc"), text);
            assert_eq!(npm_prefix(home), expected, "{text}");
        }
    }

    /// Every installer's traces, each alone, and beside them what only looks like one.
    #[cfg(unix)]
    #[test]
    fn a_tool_is_found_by_what_its_installers_leave_and_by_nothing_else() {
        let s = scratch("places-tools");
        assert!(installed(&s).is_empty());
        let (home, usr, apps) = (&s.env.home, &s.env.prefixes[0], &s.env.apps[0]);
        let (file, folder) = (true, false);
        for (id, path, is_file) in [
            ("claude-code", home.join(".claude"), folder),
            ("claude-code", home.join(".local/bin/claude"), file),
            ("claude-code", usr.join("bin/claude"), file),
            ("claude-code", usr.join("Caskroom/claude-code"), folder),
            ("claude-code", usr.join("Caskroom/claude-code@latest"), folder),
            ("codex", home.join(".codex"), folder),
            ("codex", home.join("bin/codex"), file),
            ("codex", usr.join("Caskroom/codex"), folder),
            ("codex", usr.join("lib/node_modules/@openai/codex/package.json"), file),
            ("codex", apps.join("Codex.app"), folder),
            ("copilot", home.join(".copilot"), folder),
            ("copilot", home.join(".local/bin/copilot"), file),
            ("copilot", usr.join("Caskroom/copilot-cli"), folder),
            ("copilot", usr.join("lib/node_modules/@github/copilot/package.json"), file),
            ("copilot", s.env.appdata.join("Code/User"), folder),
            ("gemini", home.join(".gemini/settings.json"), file),
            ("gemini", usr.join("Cellar/gemini-cli"), folder),
            ("gemini", home.join(".nvm/versions/node/v22.1.0/lib/node_modules/@google/gemini-cli/package.json"), file),
            ("cursor", home.join(".cursor"), folder),
            ("cursor", home.join(".local/bin/cursor-agent"), file),
            ("cursor", usr.join("bin/cursor"), file),
            ("cursor", s.env.appdata.join("Cursor"), folder),
            ("cursor", apps.join("Cursor.app"), folder),
            ("cursor", apps.join("Grok Build.app"), folder),
            ("antigravity", home.join(".gemini/config"), folder),
            ("antigravity", home.join(".local/bin/agy"), file),
            ("antigravity", s.env.appdata.join("Antigravity"), folder),
            ("antigravity", apps.join("Antigravity.app"), folder),
            ("grok", home.join(".grok"), folder),
            // Amazon's Copilot, other programs called "gemini" and "grok", leftovers, a project of
            // the person's own.
            ("", usr.join("bin/copilot"), file),
            ("", usr.join("Cellar/copilot-cli"), folder),
            ("", usr.join("bin/gemini"), file),
            ("", usr.join("bin/grok"), file),
            ("", usr.join("bin/codex"), folder),
            ("", home.join(".gemini"), folder),
            ("", home.join("claude"), folder),
            ("", home.join("node_modules/@openai/codex/package.json"), file),
            ("", s.env.appdata.join("Code"), folder),
            ("", apps.join("Claude.app"), folder),
        ] {
            if is_file {
                put(&path, "{}");
            } else {
                std::fs::create_dir_all(&path).unwrap();
            }
            assert_eq!(installed(&s), if id.is_empty() { vec![] } else { vec![id] }, "{}", path.display());
            // Everything goes again, so that the next one stands alone.
            for top in [home, usr, apps] {
                let _ = std::fs::remove_dir_all(top);
            }
        }
    }

    #[test]
    fn the_folders_for_everybody_are_the_usual_ones() {
        let (shared, apps) = (shared_prefixes(), app_folders(Path::new("/Users/me")));
        assert_eq!(shared.is_empty(), cfg!(windows));
        if cfg!(unix) {
            for p in ["/usr/local", "/usr", "/opt/homebrew"] {
                assert!(shared.iter().any(|s| s == Path::new(p)), "{p}");
            }
        }
        assert_eq!(apps, if cfg!(target_os = "macos") { vec![PathBuf::from("/Applications"), PathBuf::from("/Users/me/Applications")] } else { vec![] });
    }
}

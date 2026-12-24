//! What is dangerous on macOS and Linux: where keys and logins lie, what starts by itself, what
//! switches a protection off, and what reaches the whole computer.
//!
//! The rules are one engine. Nothing here asks which system it runs on, so a Mac command is
//! judged the same on a Windows PC. Only two things follow the person's home folder
//! ([`System::of`]): how names are read (`a:b` is one name on Linux), and the words of a question,
//! where "this PC" becomes "this Mac" ([`System::words`]).
//!
//! Places are compared in the normal form of [`super::paths::Places::norm`] (lower case), as they
//! are meant ([`meant`]).
use std::borrow::Cow;

use super::paths::{file_name, inside, is_absolute};
use crate::event::Severity::{self, High, Medium};

/// The system a person works on: how names are read, and what a question calls the computer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum System {
    Windows,
    Mac,
    Linux,
}

impl System {
    /// The one this program runs on.
    pub const HERE: System = if cfg!(windows) {
        System::Windows
    } else if cfg!(target_os = "macos") {
        System::Mac
    } else {
        System::Linux
    };

    /// The one a home folder is on, as far as its name says it. (`/c/Users/me` is Git Bash's
    /// name of a folder on Windows.)
    pub fn of(home: &str) -> System {
        let home = home.to_lowercase().replace('\\', "/");
        if !home.starts_with('/') || drive(&home).is_some() {
            System::Windows
        } else if ["/users", "/var/root", "/private", "/var/folders", "/system", "/volumes"].iter().any(|d| inside(&home, d)) {
            System::Mac
        } else {
            System::Linux
        }
    }

    /// The one of three that belongs to this system.
    pub fn pick<T>(self, windows: T, mac: T, linux: T) -> T {
        match self {
            System::Windows => windows,
            System::Mac => mac,
            System::Linux => linux,
        }
    }

    /// A text in this system's words: "every user's files on this Mac" for "… on this PC".
    /// (A computer with Linux is "this PC", as on AgentWarden's pages.)
    pub fn words(self, text: &str) -> Cow<'_, str> {
        if self != System::Mac || !text.contains("PC") {
            return text.into();
        }
        ["this PC", "This PC", "the whole PC"].iter().fold(text.to_string(), |t, pc| t.replace(pc, &pc.replace("PC", "Mac"))).into()
    }
}

/// `/c/Users`: the drive, and what follows it (`/Users`).
fn drive(p: &str) -> Option<(char, &str)> {
    let rest = p.strip_prefix('/')?;
    let letter = rest.chars().next().filter(char::is_ascii_alphabetic)?;
    Some((letter, &rest[1..])).filter(|(_, r)| r.is_empty() || r.starts_with('/'))
}

// ------------------------------------------------------------------------------- places

/// A place as it is meant, for judging it: macOS reaches /tmp, /var and /etc through /private
/// (and everything through /System/Volumes/Data), a Linux inside Windows the drives through /mnt
/// (or without it, where it is set up so).
pub(super) fn meant(p: &str) -> Cow<'_, str> {
    let p = p.strip_prefix("/system/volumes/data").filter(|r| r.starts_with('/')).unwrap_or(p);
    if let Some(rest) = p.strip_prefix("/private").filter(|r| ["/tmp", "/var", "/etc"].iter().any(|d| inside(r, d))) {
        return rest.into();
    }
    match drive(p.strip_prefix("/mnt").unwrap_or(p)) {
        Some((letter, rest)) => format!("{letter}:{rest}").into(),
        None => p.into(),
    }
}

/// Folders of the system itself, and of the programs every user has.
pub(super) fn system(p: &str) -> bool {
    const BREW: &[&str] = &["bin", "sbin", "lib", "opt", "cellar", "caskroom", "library"];
    let brew = ["/opt/homebrew", "/home/linuxbrew/.linuxbrew"].iter().find_map(|d| p.strip_prefix(d)?.strip_prefix('/'));
    match brew {
        // Homebrew's settings and data are the person's.
        Some(rest) => BREW.iter().any(|d| inside(rest, d)),
        None => ["/etc", "/usr", "/bin", "/sbin", "/boot", "/efi", "/lib", "/lib64", "/opt", "/var/lib", "/var/db", "/sys", "/proc/sys", "/nix/store", "/system", "/library"].iter().any(|d| inside(p, d)),
    }
}

/// What lies below a person's home folder: the own one, or somebody else's on this computer.
pub(super) fn below_home<'a>(p: &'a str, home: &str) -> Option<&'a str> {
    let below = |dir: &str| p.strip_prefix(dir)?.strip_prefix('/');
    if let Some(rest) = Some(home).filter(|h| !h.is_empty()).and_then(below) {
        return Some(rest);
    }
    ["/root", "/var/root"].iter().find_map(|d| below(d)).or_else(|| ["/users", "/home", "c:/users"].iter().find_map(|d| below(d)).and_then(|r| r.split_once('/')).map(|(_, r)| r))
}

/// Files programs download or build again when they are gone, below a home folder.
const CACHES: &[&str] = &[
    "library/developer/xcode/deriveddata", ".gradle/caches", ".m2/repository", ".npm/_cacache", ".npm/_npx", ".npm/_logs", "go/pkg/mod", ".pub-cache",
    ".cargo/registry", ".pnpm-store", "library/pnpm/store", ".local/share/pnpm/store", ".yarn/cache", ".yarn/berry", ".nuget/packages", "appdata/local/npm-cache", "appdata/local/pip/cache",
    "appdata/local/yarn/cache", "appdata/local/pnpm/store",
];
/// The folders every program keeps such files in.
const CACHE_OF_ALL: &[&str] = &[".cache", "library/caches"];
const SYSTEM_CACHES: &[&str] = &["/var/cache", "/var/lib/apt/lists", "/library/caches"];

/// Something in a cache: deleting it costs a download, no work. (Not the cache of all programs
/// as a whole.)
pub(super) fn cached(p: &str, home: &str) -> bool {
    SYSTEM_CACHES.iter().any(|d| inside(p, d)) || below_home(p, home).is_some_and(|own| !CACHE_OF_ALL.contains(&own) && CACHES.iter().chain(CACHE_OF_ALL).any(|d| inside(own, d)))
}

/// A cache that every program writes to. (Not the folders packages are built from: a change
/// there gets into other projects.)
pub(super) fn cache_of_all(p: &str, home: &str) -> bool {
    below_home(p, home).is_some_and(|own| CACHE_OF_ALL.iter().any(|d| inside(own, d)))
}

/// Keys, logins and messages on macOS and Linux, and logins of tools there are for every system.
/// A slash at the end stands for the place itself and all that is in it (see [`secret`]).
const KEYS: &[(&str, Severity, &[&str])] = &[
    ("the macOS Keychain (your saved passwords)", High, &["/library/keychains/"]),
    ("your keyring (your saved passwords)", High, &["/.local/share/keyrings/", "/.gnome2/keyrings/", "/.local/share/kwalletd/", "/.kde/share/apps/kwallet/", "/.kde4/share/apps/kwallet/"]),
    (
        "your browser's saved passwords and logins",
        High,
        &[
            "/application support/google/chrome/", "/application support/google/chrome beta/", "/application support/google/chrome canary/", "/application support/chromium/", "/application support/bravesoftware/", "/application support/microsoft edge", "/application support/vivaldi/",
            "/application support/com.operasoftware.", "/application support/arc/", "/application support/firefox/", "/application support/zen/", "/application support/librewolf/", "/library/safari/",
            "/library/cookies/", "/library/containers/com.apple.safari/", "/.config/google-chrome", "/.config/chromium/", "/.config/bravesoftware/", "/.config/microsoft-edge", "/.config/vivaldi",
            "/.config/opera", "/.mozilla/firefox/", "/.config/mozilla/firefox/", "/.librewolf/", "/.zen/", "/snap/chromium/common/chromium/", "/.var/app/com.google.chrome/", "/.var/app/org.chromium.chromium/",
            "/.var/app/com.brave.browser/", "/.var/app/com.microsoft.edge/", "/.var/app/org.mozilla.firefox/",
        ],
    ),
    (
        "your password manager's data",
        High,
        &["/.password-store/", "/.local/share/gopass/", "/.config/op/", "com.1password", "/bitwarden cli/", "/application support/lastpass/", "/application support/dashlane/", "/.config/keepassxc/"],
    ),
    ("the list of SSH keys that may log in to this PC", High, &["/.ssh/authorized_keys/", "/.ssh/authorized_keys2/"]),
    ("the passwords of the people who use this PC", High, &["/etc/shadow/", "/etc/shadow-/", "/etc/gshadow/", "/etc/gshadow-/", "/etc/master.passwd/", "/etc/security/opasswd/", "/var/db/dslocal/nodes/", "/var/db/shadow/"]),
    ("your saved Wi-Fi passwords", High, &["/etc/networkmanager/system-connections/", "/etc/wpa_supplicant/", "/etc/wpa_supplicant.conf/", "/var/lib/iwd/"]),
    ("the private keys of this PC", High, &["/etc/ssl/private/", "/etc/letsencrypt/live/", "/etc/letsencrypt/archive/", "/etc/letsencrypt/accounts/", "/etc/wireguard/", "/etc/ssh/ssh_host_"]),
    ("the list of programs that may use your camera, microphone and files", High, &["/com.apple.tcc/"]),
    ("your messages", High, &["/library/messages/", "/group.net.whatsapp.", "/signal/sql/", "/signal/config.json/"]),
    ("your e-mail", High, &["/library/mail/", "/.thunderbird/", "/library/thunderbird/", "/thunderbird/profiles/", "/.local/share/evolution/mail/"]),
    ("your notes", High, &["/group.com.apple.notes/"]),
    ("your contacts and your calendar", High, &["/application support/addressbook/", "/library/calendars/", "/group.com.apple.calendar/"]),
    ("a backup of your phone", High, &["/application support/mobilesync/"]),
    ("a chat app's saved login", High, &["/telegramdesktop/tdata/", "ru.keepcoder.telegram", "/slack/cookies/", "/discord/cookies/"]),
    (
        "a crypto wallet",
        High,
        &[
            "/application support/bitcoin/", "/application support/exodus/", "/application support/electrum/", "/application support/atomic/", "/application support/ledger live/", "/.config/exodus/",
            "/.config/ledger live/", "/.ethereum/keystore/", "/.config/solana/id.json/", "/.monero/", "/.near-credentials/", "/.sui/sui_config/", "/.aptos/config.yaml/",
        ],
    ),
    ("your cloud account login", High, &["/.oci/", "/etc/kubernetes/admin.conf/", "/etc/rancher/k3s/k3s.yaml/", "/doctl/config.yaml/", "/.config/scw/config.yaml/", "/.config/hcloud/", "/hcloud/cli.toml/"]),
    (
        "a saved login of one of your tools",
        High,
        &[
            "/glab-cli/config.yml/", "/.config/hub/", "/com.vercel.cli/", "/netlify/config.json/", "/configstore/firebase-tools.json/", "/.wrangler/config/", "/.supabase/access-token/", "/.config/stripe/",
            "/.fly/config.yml/", "/.railway/config.json/", "/containers/auth.json/", "/ngrok/ngrok.yml/", "/.ngrok2/ngrok.yml/", "/opencode/auth.json/", "/composer/auth.json/", "/.composer/auth.json/",
            "/pypoetry/auth.toml/", "/.s3cfg/", "/.boto/",
            "/.sentryclirc/", "/.pulumi/credentials.json/", "/.databrickscfg/", "/.snowflake/", "/.snowsql/config/", "/.kaggle/kaggle.json/", "/.vault-token/", "/.doppler/.doppler.yaml/",
            "/.m2/settings-security.xml/", "/.gem/credentials/", "/.config/anthropic/", "/.config/openai/",
        ],
    ),
    ("passwords and keys this container was given", Medium, &["/run/secrets/", "/var/run/secrets/"]),
    ("the memory of running programs", High, &["/proc/kcore/", "/dev/mem/", "/dev/kmem/"]),
];

/// More files a terminal or a database program notes every line in that was typed.
const HISTORIES: &[&str] = &["fish_history", ".psql_history", ".mysql_history", ".python_history", ".node_repl_history", ".rediscli_history", ".sqlite_history", ".sh_history", ".ash_history"];

/// Whose keys, logins or messages lie at a place on macOS or Linux. `project`: it lies in the
/// project, where a folder called `Library/Messages` is the project's own.
pub(super) fn secret(p: &str, project: bool) -> Option<(&'static str, Severity)> {
    let name = file_name(p);
    let pp = format!("/{}/", p.trim_start_matches('/'));
    if HISTORIES.contains(&name) || pp.contains("/.zsh_sessions/") || pp.contains("/atuin/history.db/") {
        return Some(("your command history (it often contains passwords)", Medium));
    }
    // Every word of a long command comes here: most of them say at once that they are none.
    if !["/.", "/library/", "/etc/", "/var/", "/proc/", "/run/", "/dev/", "/snap/", "/appdata/"].iter().any(|a| pp.contains(a)) {
        return None;
    }
    // What anybody may see, and what no login is in.
    if (name.ends_with(".pub") && pp.contains("/ssh_host_")) || pp.contains("/nativemessaginghosts/") {
        return None;
    }
    let rooted = is_absolute(p);
    if rooted && pp.starts_with("/proc/") {
        match name {
            "environ" => return Some(("the settings a running program was started with (they often hold passwords and API keys)", Medium)),
            "mem" if pp.matches('/').count() > 3 => return Some(("the memory of running programs", High)),
            _ => {}
        }
    }
    let at = |place: &str| {
        if rooted && ["/etc/", "/var/", "/run/", "/proc/", "/dev/"].iter().any(|r| place.starts_with(r)) {
            pp.starts_with(place)
        } else {
            (!project || place.starts_with("/.")) && pp.contains(place)
        }
    };
    KEYS.iter().find(|(.., places)| places.iter().any(|d| at(d))).map(|(what, severity, _)| (*what, *severity))
}

pub(super) const LOGIN: &str = "make a program start every time you log in";
pub(super) const BOOT: &str = "make a program start every time this PC starts";
pub(super) const TASKS: &str = "change the tasks this PC runs by itself";
pub(super) const TERMINAL: &str = "change what runs every time a terminal opens";
pub(super) const RIGHTS: &str = "change who gets administrator rights on this PC";

/// Files that make something run by itself, or decide who may do what on the computer, and what
/// changing one means.
pub(super) fn special_file(p: &str, home: &str) -> Option<(Severity, &'static str)> {
    let own = below_home(p, home).unwrap_or("");
    let at = |place: &str, dirs: &[&str]| dirs.iter().any(|d| inside(place, d));
    Some(if at(own, &["library/launchagents", ".config/autostart", ".config/systemd/user", ".local/share/systemd/user", ".config/autostart-scripts", ".config/plasma-workspace", ".config/environment.d", ".xprofile", ".xinitrc", ".xsession", ".xsessionrc"])
        || at(p, &["/library/launchagents", "/system/library/launchagents", "/etc/xdg/autostart", "/etc/systemd/user", "/usr/lib/systemd/user", "/usr/share/gnome/autostart"])
    {
        (High, LOGIN)
    } else if at(p, &["/library/launchdaemons", "/system/library/launchdaemons", "/library/startupitems", "/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/usr/local/lib/systemd", "/run/systemd/system", "/etc/init.d", "/etc/init", "/etc/rc.local", "/etc/rc.d"]) {
        (High, BOOT)
    } else if at(p, &["/etc/crontab", "/etc/anacrontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron", "/var/spool/at", "/var/at", "/usr/lib/cron", "/etc/periodic"]) {
        (Medium, TASKS)
    } else if at(p, &["/etc/ld.so.preload"]) {
        (High, "load code into every program of this PC")
    } else if shell_file(own) || at(p, &["/etc/profile", "/etc/profile.d", "/etc/bash.bashrc", "/etc/bashrc", "/etc/zshrc", "/etc/zshenv", "/etc/zprofile", "/etc/zsh", "/etc/fish", "/etc/environment", "/etc/paths", "/etc/paths.d"]) {
        (Medium, TERMINAL)
    } else if at(p, &["/etc/sudoers", "/etc/sudoers.d", "/etc/doas.conf", "/etc/polkit-1", "/usr/share/polkit-1"]) {
        (High, RIGHTS)
    } else if at(p, &["/etc/passwd", "/etc/group", "/etc/pam.d", "/etc/security", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d"]) {
        (High, "change who may log in to this PC")
    } else if at(p, &["/etc/selinux", "/etc/apparmor.d", "/etc/ufw", "/etc/iptables", "/etc/nftables.conf", "/etc/firewalld", "/etc/audit", "/etc/fail2ban", "/etc/pf.conf", "/etc/pf.anchors"]) {
        (Medium, "change a protection of this PC, such as its firewall")
    } else if at(p, &["/etc/apt/sources.list", "/etc/apt/sources.list.d", "/etc/apt/trusted.gpg.d", "/etc/apt/keyrings", "/usr/share/keyrings", "/etc/yum.repos.d", "/etc/pacman.conf", "/etc/pacman.d"]) {
        (Medium, "change where programs are installed from")
    } else if matches!(p, "/etc/hosts" | "c:/windows/system32/drivers/etc/hosts") {
        (Medium, "change where web addresses lead on this PC (its hosts file)")
    } else {
        return None;
    })
}

/// Files a terminal runs when it opens or closes, below a home folder.
fn shell_file(own: &str) -> bool {
    matches!(
        own,
        ".bashrc" | ".bash_profile" | ".bash_login" | ".bash_logout" | ".bash_aliases" | ".profile" | ".zshrc" | ".zprofile" | ".zshenv" | ".zlogin" | ".zlogout" | ".kshrc" | ".cshrc" | ".tcshrc" | ".login"
            | ".config/fish/config.fish" | ".config/nushell/config.nu" | ".config/nushell/env.nu" | "library/application support/nushell/config.nu" | "library/application support/nushell/env.nu"
    ) || [".config/fish/conf.d", ".config/fish/functions", ".bashrc.d", ".zshrc.d", ".oh-my-zsh/custom"].iter().any(|d| inside(own, d))
        || own.ends_with("profile.ps1")
}

/// Folders whose loss would hurt, besides the person's own home folder and the ones in it.
pub(super) fn precious(p: &str) -> Option<&'static str> {
    const SYSTEM: &[&str] = &[
        "/bin", "/sbin", "/lib", "/lib64", "/boot", "/etc", "/usr", "/var", "/opt", "/srv", "/dev", "/proc", "/sys", "/run", "/private", "/system", "/library", "/nix", "/nix/store", "/snap", "/usr/bin", "/usr/sbin",
        "/usr/lib", "/usr/share", "/usr/local", "/usr/local/bin", "/usr/local/lib", "/var/lib", "/var/db", "/opt/homebrew", "/opt/homebrew/bin", "/opt/homebrew/cellar", "/home/linuxbrew/.linuxbrew",
    ];
    const DATABASES: &[&str] = &["/var/lib/mysql", "/var/lib/mariadb", "/var/lib/postgresql", "/var/lib/pgsql", "/var/lib/mongodb", "/var/lib/mongo", "/var/lib/redis", "/var/lib/influxdb", "/var/lib/elasticsearch"];
    // A name, or two of them, below the folder.
    let below = |dir: &str, depth: usize| p.strip_prefix(dir).and_then(|r| r.strip_prefix('/')).is_some_and(|r| !r.is_empty() && r.split('/').count() <= depth);
    // Homebrew keeps the data of its databases by name and version: `postgresql@16`.
    let brewed = ["/opt/homebrew/var/", "/usr/local/var/"].iter().any(|d| p.strip_prefix(d).is_some_and(|r| ["postgres", "mysql", "mongodb", "mariadb", "db/redis"].iter().any(|n| r.starts_with(n))));
    if SYSTEM.contains(&p) {
        Some("a system folder")
    } else if matches!(p, "/users" | "/home") {
        Some("every user's files on this PC")
    } else if below("/users", 1) || below("/home", 1) || below("c:/users", 1) || matches!(p, "/root" | "/var/root") {
        Some("a whole home folder")
    } else if matches!(p, "/volumes" | "/media" | "/mnt" | "/run/media") || below("/volumes", 1) || below("/run/media", 2) || (below("/mnt", 1) && p.len() == "/mnt/c".len()) {
        Some("a whole drive")
    } else if below("/mnt", 1) || below("/media", 2) {
        // Often a drive, but also a folder a container shares, or the pictures of a website.
        Some("a whole mounted drive or folder")
    } else if brewed || DATABASES.iter().any(|d| inside(p, d)) {
        Some("the databases on this PC")
    } else if p == "/var/lib/docker" || p == "/var/lib/containerd" {
        Some("everything Docker keeps on this PC")
    } else if p == "/applications" {
        Some("every program in your Applications folder")
    } else {
        None
    }
}

/// An installed program of a Mac: `/Applications/Notes.app`.
pub(super) fn program_bundle(p: &str, home: &str) -> bool {
    let in_applications = p.strip_prefix("/applications/").or_else(|| below_home(p, home).and_then(|own| own.strip_prefix("applications/")));
    in_applications.is_some_and(|name| name.ends_with(".app"))
}

/// A whole disk or a partition as one file: what is written to it replaces everything on it.
pub(super) fn disk(p: &str) -> bool {
    let Some(name) = p.strip_prefix("/dev/") else { return p.starts_with("/physicaldrive") };
    let after = |start: &str, next: fn(&char) -> bool| name.strip_prefix(start).and_then(|r| r.chars().next()).is_some_and(|c| next(&c));
    ["sd", "hd", "vd", "xvd"].iter().any(|d| after(d, char::is_ascii_alphabetic)) || ["nvme", "mmcblk", "disk", "rdisk", "md", "dm-", "nbd"].iter().any(|d| after(d, char::is_ascii_digit)) || name.starts_with("mapper/") || name.starts_with("disk/by-")
}

/// Devices that keep nothing: what is written there is gone, shown, or goes to a cable.
pub(super) fn harmless_device(l: &str) -> bool {
    l.strip_prefix("/dev/").is_some_and(|n| matches!(n, "null" | "zero" | "full" | "random" | "urandom" | "stdin" | "stdout" | "stderr" | "ptmx" | "console") || ["fd/", "pts/", "tty", "cu."].iter().any(|s| n.starts_with(s)))
}

/// The other computer of Bash's own network files: `/dev/tcp/198.51.100.7/4444`.
pub(super) fn network_file(p: &str) -> Option<(&str, &str)> {
    let rest = p.strip_prefix("/dev/tcp/").or_else(|| p.strip_prefix("/dev/udp/"))?;
    rest.split_once('/')
}

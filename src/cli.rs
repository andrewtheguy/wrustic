use std::path::PathBuf;

use anyhow::{Result, bail};

use crate::repo::MergeOptions;

pub(crate) const DEFAULT_SERVER_PORT: u16 = 7834;

/// Localhost port for the snapshot SMB share. Fixed rather than ephemeral so a
/// mount command, an `/etc/fstab` line or a saved Windows drive mapping keeps
/// working across restarts of wrustic.
pub(crate) const DEFAULT_SMB_PORT: u16 = 4456;

/// Whether this build can serve the share on port 445 over a tun adapter.
/// Windows-only, and only when compiled with the `smb-tun` feature.
pub(crate) const SMB_TUN_SUPPORTED: bool = cfg!(all(windows, feature = "smb-tun"));

/// The address pair the tun transport uses when `--smb-tun-ip` is not given —
/// 169.254.255.x, inside the block RFC 3927 reserves, so no APIPA interface
/// can ever autoconfigure either address. The pair itself (and its
/// validation) lives in `smbanything_core`; this alias keeps the flag's name
/// for it.
pub(crate) use smbanything_core::smb::DEFAULT_TUN_ADDRS as DEFAULT_SMB_TUN_ADDRS;
pub(crate) use smbanything_core::smb::TunAddrs;

/// Parse the `--smb-tun-ip` override: the address clients mount, with the next
/// address up going on the adapter.
///
/// The validation — both derived addresses must be usable, so a mount address
/// that borders a reserved range is refused too — is `TunAddrs`' `FromStr`;
/// this only pins the offending flag onto its error.
fn parse_tun_ip(value: &str, flag: &str) -> Result<TunAddrs> {
    value
        .parse::<TunAddrs>()
        .map_err(|e| anyhow::anyhow!("{flag}: {e}"))
}

/// Everything that decides how the snapshot SMB share is exposed.
///
/// Grouped rather than threaded separately: these always travel together, and
/// passing them one by one pushed `run` and `App::boot` past a readable
/// argument count.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SmbOptions {
    /// Loopback port the share listens on. With `tun` set this becomes the
    /// private port behind the proxy and nothing external ever names it.
    pub(crate) port: u16,
    /// Serve on port 445 through the tun transport instead of a plain socket.
    pub(crate) tun: bool,
    /// Address pair the tun transport claims. Only meaningful with `tun`.
    pub(crate) tun_addrs: TunAddrs,
}

impl Default for SmbOptions {
    fn default() -> Self {
        Self {
            port: DEFAULT_SMB_PORT,
            tun: false,
            tun_addrs: DEFAULT_SMB_TUN_ADDRS,
        }
    }
}

pub(crate) const USAGE: &str = "\
Usage: wrustic [OPTIONS]
       wrustic env <PROFILE> [--json] [OPTIONS]
       wrustic profiles [--json] [OPTIONS]
       wrustic merge <PROFILE> <SNAPSHOT> <SNAPSHOT> [--path <PATH>] [OPTIONS]

Commands (headless, for scripts and scheduled tasks — no TUI is started):
  env <PROFILE>       Decrypt profile <PROFILE> and print the environment
                      variables restic needs (RESTIC_REPOSITORY,
                      RESTIC_PASSWORD, and for S3 backends AWS_ACCESS_KEY_ID,
                      AWS_SECRET_ACCESS_KEY, AWS_DEFAULT_REGION) as KEY=VALUE
                      lines, or as a JSON object with --json. The config
                      passphrase comes from the environment (see below),
                      otherwise from the OS keychain entry the TUI's \"save to
                      keychain\" option wrote; when none of them has it and
                      stdin is a terminal, a hidden prompt asks for it
                      instead. Without a terminal (scheduled task, cron) the
                      command fails rather than hangs. Read-only: safe to run
                      while the TUI is open.
  profiles            Print the profile names in the config, one per line, or
                      as a JSON array with --json. Needs no passphrase.
  merge <PROFILE> <SNAPSHOT> <SNAPSHOT>
                      Merge two snapshots of profile <PROFILE>'s repository
                      into one new snapshot — what 'M' does on the TUI's
                      snapshot list — and print the result as one JSON object
                      on stdout: \"snapshot_id\" (the new snapshot),
                      \"sources\" (the full ids of the two merged),
                      \"dropped_node_fields\" (file metadata the sources hold
                      and the merged snapshot does not; empty when nothing
                      was lost) and \"late_write_possible\" (true when a write
                      the server reported as failed may still be stored
                      later; see docs/locking.md before the next prune).
                      Each <SNAPSHOT> is a full snapshot id or its first 8
                      characters or more, as long as only one snapshot begins
                      with them. The source snapshots are kept. A failure is
                      a message on stderr and a non-zero exit, with nothing
                      on stdout.
                      Runs under restic's non-exclusive repository lock, so
                      it coexists with running backups and an open TUI.
                      Ctrl+C (or SIGTERM) stops it where that is safe: no new
                      write is begun, and the lock is released before it
                      exits. The passphrase is found as for `env`.

Options:
      --json                  With `env` or `profiles`: print JSON instead of
                              plain lines. `merge` prints JSON either way.
      --path <PATH>           With `merge`: record <PATH>, an absolute path,
                              as the merged snapshot's only path, as a backup
                              of <PATH> would, instead of the sources' paths.
                              Every source path must be <PATH> or lie inside
                              it, and every source must hold its files where
                              a backup of <PATH> puts them: all at their
                              absolute paths, or all relative to <PATH> (as
                              `cd <PATH> && restic backup <entry>` stores
                              them). A source of <PATH> itself must hold its
                              files at their absolute paths: its snapshot does
                              not say where restic ran. Otherwise nothing is
                              written.
      --tag <TAG>             With `merge`: give the merged snapshot <TAG> on
                              top of the tags it inherits (all the sources').
                              May be repeated; a comma separates several tags,
                              as with restic's --tag. Set this way, the tags
                              are there from the start and the snapshot keeps
                              its id, which a later `restic tag` would change.
      --remove-tag <TAG>      With `merge`: leave out <TAG> though a source
                              has it. Repeatable and comma-separated like
                              --tag; a tag cannot be both added and removed.
  -d, --config-dir <PATH>     Use <PATH> as the wrustic config directory instead
                              of the WRUSTIC_CONFIG_DIR environment variable or
                              the platform default (~/.config/wrustic on Linux).
                              A directory named here or in WRUSTIC_CONFIG_DIR
                              that does not exist yet is created only after
                              you confirm at a prompt; with no terminal to ask
                              on, wrustic exits instead. The platform default
                              is created on first run without asking.
  -p, --port <N>              Localhost port for the file-share dialog.
                              Default: 7834.
      --smb-port <N>          Localhost port for the snapshot SMB share ('m' on
                              the profile or snapshot list). Default: 4456.
                              Mounting needs a client that can be pointed at a
                              non-standard port: Linux (-o port=), macOS, and
                              Windows 11 24H2 or newer (/TCPPORT:). On Windows
                              a custom port mounts as a drive letter only,
                              since no UNC path can carry one; earlier builds
                              cannot reach it at all. --smb-tun answers both.
      --smb-tun               Serve the snapshot share on the standard SMB port
                              (445) over a private tun adapter, so it mounts as
                              a plain UNC path (\\\\169.254.255.1\\snap) and works
                              in Explorer, not only as a mapped drive — no UNC
                              path can carry a port, so this is the only way to
                              get one. It is also the only way in from Windows
                              builds before 11 24H2, which speak to no port but
                              445. Needs administrator rights to create the
                              adapter, and the wintun driver (wintun-amd64.dll)
                              next to the wrustic executable — the Windows
                              installer ships it there. The host's own file
                              sharing is left untouched. While the server is on,
                              two /32 host routes point at the tun — no subnet
                              is claimed. Windows only, and only in builds
                              compiled with --features smb-tun.
      --smb-tun-ip <IPv4>     Mount address for --smb-tun. Default 169.254.255.1
                              — link-local, in the block RFC 3927 keeps clear of
                              APIPA autoconfiguration, so it collides with
                              nothing. The address is deliberately assigned to
                              nothing; the next one up (.2) goes on the adapter,
                              and only those two /32s are claimed.
      --no-restic-cache       Turn off restic's on-disk cache: every restic call
                              runs --no-cache. On by default, restic keeps its
                              cache in a 'wrustic' directory under your
                              platform's per-user cache root, private to your
                              account: $XDG_CACHE_HOME or ~/.cache on Linux,
                              ~/Library/Caches on macOS, %LOCALAPPDATA% on
                              Windows. On a machine where no such root can be
                              determined, --no-cache is passed anyway rather
                              than falling back to restic's shared default
                              cache. Only affects the restic CLI commands
                              wrustic shells out for (prune-class); native
                              reads/writes never use a restic cache. The cache
                              speeds up repeated restic work against a remote
                              repository at the cost of disk space — it can
                              reach hundreds of megabytes for a large
                              repository. Cached calls also pass
                              --cleanup-cache, so restic itself drops the
                              per-repository subdirectories there that go 30
                              days unused. To clean it out by hand, point restic
                              at the same directory:
                              'restic --cache-dir <that path> cache --cleanup'.
      --mouse                 Capture the mouse: click selects a row,
                              double-click opens it. Off by default, because a
                              captured mouse takes text selection away from
                              the terminal; with it on, hold a key while
                              dragging to select anyway — Option in iTerm2, Fn
                              in macOS Terminal, Shift in most others. The
                              wheel scrolls lists either way in terminals that
                              support alternate scroll. Values worth copying
                              (snapshot IDs, share URLs, passwords, mount
                              commands) have copy keys, listed in each
                              screen's footer, that put them on the clipboard
                              without selecting anything.
      --no-keychain           Disable keychain integration even when the binary
                              was built with the 'keychain' feature.
  -V, --version               Print version and exit.
  -h, --help                  Print this help text.

Environment:
  WRUSTIC_PASSPHRASE        The config passphrase. Unlocks the TUI and the
                            headless commands alike, with no prompt and
                            without consulting the keychain.
  WRUSTIC_PASSPHRASE_FILE   Path to a file holding the config passphrase —
                            its contents minus one trailing line ending, so
                            leading and interior whitespace is part of the
                            secret. Read only when WRUSTIC_PASSPHRASE is
                            unset. Keeps the passphrase out of the process
                            environment, where a crash dump or another
                            process can read it; protect the file with its
                            permissions instead. A missing, unreadable, or
                            empty file is an error, not a quiet fall-through
                            to the keychain.
  WRUSTIC_CONFIG_DIR        Config directory, as -d/--config-dir. The flag
                            wins when both are given.
";

/// A headless subcommand — automation entry points that never start the TUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Command {
    Env {
        profile: String,
        json: bool,
    },
    Profiles {
        json: bool,
    },
    /// The two snapshots as given: full ids or prefixes, resolved later.
    /// `options` holds `--path`, `--tag` and `--remove-tag`
    /// (`repo::merge_snapshots`).
    Merge {
        profile: String,
        snapshots: [String; 2],
        options: MergeOptions,
    },
}

/// A developer harness, reached as `wrustic dev <name>`. Kept out of
/// [`Command`] because these are not automation: they exist only in a
/// `--features dev-harness` build, and `main` dispatches them before it
/// resolves a config directory they have no use for.
#[cfg(feature = "dev-harness")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DevCommand {
    SandboxConfig,
    SmbServe,
    #[cfg(all(windows, feature = "smb-tun"))]
    SmbTun,
}

pub(crate) struct Cli {
    pub(crate) config_dir: Option<PathBuf>,
    pub(crate) port: u16,
    pub(crate) smb: SmbOptions,
    pub(crate) restic_cache: bool,
    pub(crate) mouse: bool,
    pub(crate) no_keychain: bool,
    pub(crate) show_version: bool,
    pub(crate) show_help: bool,
    pub(crate) command: Option<Command>,
    #[cfg(feature = "dev-harness")]
    pub(crate) dev: Option<DevCommand>,
}

impl Default for Cli {
    fn default() -> Self {
        Self {
            config_dir: None,
            port: DEFAULT_SERVER_PORT,
            smb: SmbOptions::default(),
            restic_cache: true,
            mouse: false,
            no_keychain: false,
            show_version: false,
            show_help: false,
            command: None,
            #[cfg(feature = "dev-harness")]
            dev: None,
        }
    }
}

pub(crate) fn parse_cli() -> Result<Cli> {
    parse_args(std::env::args().skip(1))
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Cli> {
    let mut cli = Cli::default();
    // Positional words (the subcommand and its arguments) are collected and
    // interpreted after the flag loop, so flags may appear on either side of
    // the subcommand — scripts get to say `wrustic env foo --json` as well as
    // `wrustic --config-dir X env foo`.
    let mut positionals: Vec<String> = Vec::new();
    let mut json = false;
    let mut merge_options = MergeOptions::default();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => cli.show_help = true,
            "-V" | "--version" | "version" => cli.show_version = true,
            "--json" => json = true,
            // Rejected at parse time rather than ignored: silently falling back
            // to the loopback port would look like the tun came up and the
            // mount was at fault.
            "--smb-tun" => {
                if !SMB_TUN_SUPPORTED {
                    bail!(
                        "--smb-tun is unavailable in this build: it is Windows-only and \
requires compiling with `--features smb-tun`"
                    );
                }
                cli.smb.tun = true;
            }
            "--smb-tun-ip" => {
                let value = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("{arg} requires an IPv4 address"))?;
                cli.smb.tun_addrs = parse_tun_ip(&value, arg.as_str())?;
            }
            other if other.starts_with("--smb-tun-ip=") => {
                let value = &other["--smb-tun-ip=".len()..];
                cli.smb.tun_addrs = parse_tun_ip(value, "--smb-tun-ip=")?;
            }
            "--no-restic-cache" => cli.restic_cache = false,
            "--mouse" => cli.mouse = true,
            "--no-keychain" => cli.no_keychain = true,
            "-d" | "--config-dir" => {
                let value = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("{arg} requires a path argument"))?;
                if value.is_empty() {
                    bail!("{arg} requires a non-empty path");
                }
                cli.config_dir = Some(PathBuf::from(value));
            }
            other if other.starts_with("--config-dir=") => {
                let value = &other["--config-dir=".len()..];
                if value.is_empty() {
                    bail!("--config-dir= requires a non-empty path");
                }
                cli.config_dir = Some(PathBuf::from(value));
            }
            "-p" | "--port" => {
                let value = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("{arg} requires a port number"))?;
                cli.port = parse_port(&value, arg.as_str())?;
            }
            other if other.starts_with("--port=") => {
                let value = &other["--port=".len()..];
                cli.port = parse_port(value, "--port=")?;
            }
            "--smb-port" => {
                let value = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("{arg} requires a port number"))?;
                cli.smb.port = parse_port(&value, arg.as_str())?;
            }
            other if other.starts_with("--smb-port=") => {
                let value = &other["--smb-port=".len()..];
                cli.smb.port = parse_port(value, "--smb-port=")?;
            }
            "--path" => {
                let value = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("{arg} requires a path argument"))?;
                merge_options.path = Some(parse_merge_path(value, arg.as_str())?);
            }
            other if other.starts_with("--path=") => {
                let value = other["--path=".len()..].to_string();
                merge_options.path = Some(parse_merge_path(value, "--path=")?);
            }
            "--tag" | "--remove-tag" => {
                let value = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("{arg} requires a tag"))?;
                // Most likely a forgotten value before another option.
                if value.starts_with('-') {
                    bail!(
                        "{arg} requires a tag, got `{value}`; write `{arg}={value}` for that tag"
                    );
                }
                let tags = parse_tags(&value, arg.as_str())?;
                if arg == "--tag" {
                    merge_options.add_tags.extend(tags);
                } else {
                    merge_options.remove_tags.extend(tags);
                }
            }
            other if other.starts_with("--tag=") => {
                let tags = parse_tags(&other["--tag=".len()..], "--tag=")?;
                merge_options.add_tags.extend(tags);
            }
            other if other.starts_with("--remove-tag=") => {
                let tags = parse_tags(&other["--remove-tag=".len()..], "--remove-tag=")?;
                merge_options.remove_tags.extend(tags);
            }
            other if other.starts_with('-') => bail!("unknown argument: {other}"),
            other => positionals.push(other.to_string()),
        }
    }

    cli.command = match positionals.first().map(String::as_str) {
        None => None,
        Some("env") => {
            let [_, profile] = positionals.as_slice() else {
                bail!("usage: wrustic env <PROFILE> [--json]");
            };
            Some(Command::Env {
                profile: profile.clone(),
                json,
            })
        }
        Some("profiles") => {
            if positionals.len() > 1 {
                bail!("`profiles` takes no arguments");
            }
            Some(Command::Profiles { json })
        }
        // Its output is JSON whether or not `--json` is given: the flag is
        // taken as it is for the other commands, and changes nothing here.
        Some("merge") => {
            let [_, profile, first, second] = positionals.as_slice() else {
                bail!("usage: wrustic merge <PROFILE> <SNAPSHOT> <SNAPSHOT> [--path <PATH>]");
            };
            Some(Command::Merge {
                profile: profile.clone(),
                snapshots: [first.clone(), second.clone()],
                options: std::mem::take(&mut merge_options),
            })
        }
        // `dev` is not a [`Command`]: it is dispatched on its own, so this
        // arm records it and leaves the automation command unset.
        #[cfg(feature = "dev-harness")]
        Some("dev") => {
            cli.dev = Some(parse_dev(&positionals)?);
            None
        }
        Some(other) => bail!("unknown command: {other}"),
    };
    // A stray flag that silently does nothing would look like broken output
    // rather than a mistyped invocation — refuse it instead.
    if json && cli.command.is_none() {
        bail!("--json only applies to `env`, `profiles` and `merge`");
    }
    if merge_options != MergeOptions::default() {
        bail!("--path, --tag and --remove-tag only apply to `merge`");
    }
    if let Some(tag) = merge_options_conflict(&cli.command) {
        bail!("tag `{tag}` is both added (--tag) and removed (--remove-tag)");
    }
    Ok(cli)
}

/// The first tag a merge would both add and remove, if any.
fn merge_options_conflict(command: &Option<Command>) -> Option<String> {
    let Some(Command::Merge { options, .. }) = command else {
        return None;
    };
    options
        .add_tags
        .iter()
        .find(|tag| options.remove_tags.contains(tag))
        .cloned()
}

/// A `--tag` or `--remove-tag` value: one tag, or several separated by
/// commas, as restic reads its own `--tag`. An empty one is refused rather
/// than dropped.
fn parse_tags(value: &str, flag: &str) -> Result<Vec<String>> {
    value
        .split(',')
        .map(|tag| {
            if tag.is_empty() {
                bail!("{flag} requires non-empty tags, got `{value}`");
            }
            Ok(tag.to_string())
        })
        .collect()
}

/// A `--path` for `merge`: restic's form of a backed-up path, absolute — `/`
/// first on Unix, a volume or share on Windows. Whether the sources fit under
/// it is settled by the merge, which reads their trees.
///
/// It is recorded as given, and a later `restic backup` finds the merged
/// snapshot as its parent only if the path is spelled as restic records one
/// (cleaned): so a spelling restic would not record is refused rather than
/// rewritten.
fn parse_merge_path(value: String, flag: &str) -> Result<String> {
    let windows_volume = value.as_bytes().get(1) == Some(&b':')
        && value.as_bytes()[0].is_ascii_alphabetic()
        && matches!(value.as_bytes().get(2), Some(b'\\' | b'/'));
    if !(value.starts_with('/') || value.starts_with(r"\\") || windows_volume) {
        bail!("{flag} requires an absolute path, got `{value}`");
    }
    if !is_clean_path(&value) {
        bail!(
            "{flag} requires the path as restic records it — no trailing or doubled \
             separator, no `.` or `..`, and `\\` between the parts of a Windows path — \
             got `{value}`"
        );
    }
    Ok(value)
}

/// Whether an absolute path, as [`parse_merge_path`] admits one, is spelled as
/// restic records it: `/`, `C:\` and a share alone are whole, and below them
/// every part is a name.
fn is_clean_path(path: &str) -> bool {
    let (below, separator) = if let Some(below) = path.strip_prefix('/') {
        (below, '/')
    } else if path.contains('/') {
        return false;
    } else if let Some(below) = path.strip_prefix(r"\\") {
        // A share is `\\server\share`: a server alone is no root.
        if !below.contains('\\') {
            return false;
        }
        (below, '\\')
    } else {
        (&path[3..], '\\')
    };
    below.is_empty()
        || below
            .split(separator)
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

#[cfg(feature = "dev-harness")]
fn parse_dev(positionals: &[String]) -> Result<DevCommand> {
    let [_, name] = positionals else {
        bail!("usage: wrustic dev <{DEV_SUBCOMMANDS}>");
    };
    Ok(match name.as_str() {
        "sandbox-config" => DevCommand::SandboxConfig,
        "smb-serve" => DevCommand::SmbServe,
        #[cfg(all(windows, feature = "smb-tun"))]
        "smb-tun" => DevCommand::SmbTun,
        other => bail!("unknown dev harness: {other} (expected one of {DEV_SUBCOMMANDS})"),
    })
}

/// The harnesses this build actually has — `smb-tun` needs both Windows and
/// the `smb-tun` feature, so naming it unconditionally would advertise a
/// subcommand that cannot run.
#[cfg(feature = "dev-harness")]
const DEV_SUBCOMMANDS: &str = if cfg!(all(windows, feature = "smb-tun")) {
    "sandbox-config|smb-serve|smb-tun"
} else {
    "sandbox-config|smb-serve"
};

/// Help for the harnesses, appended to [`USAGE`] only where they exist.
#[cfg(feature = "dev-harness")]
const DEV_USAGE: &str = "\
Developer harnesses (this build only — `--features dev-harness`):
  dev sandbox-config  Write tmp/wrustic-sandbox: a config with one local
                      profile behind a known passphrase, plus that passphrase
                      in a file, for checking the passphrase sources by hand.
  dev smb-serve       Serve a real snapshot over SMB until a timer runs out, so
                      it can be mounted from another machine. Configured
                      entirely by environment variables, so no password reaches
                      argv: WRUSTIC_SMB_REPO, WRUSTIC_SMB_PASSWORD and
                      WRUSTIC_SMB_SNAPSHOT are required; WRUSTIC_SMB_PORT,
                      WRUSTIC_SMB_SHARE_PASSWORD, WRUSTIC_SMB_SECONDS,
                      WRUSTIC_SMB_BIND_ALL and WRUSTIC_SMB_LOG are optional.
";

/// The help text, plus the harness section where this build has one.
pub(crate) fn usage() -> String {
    #[cfg(feature = "dev-harness")]
    {
        format!("{USAGE}{DEV_USAGE}")
    }
    #[cfg(not(feature = "dev-harness"))]
    {
        String::from(USAGE)
    }
}

fn parse_port(value: &str, flag: &str) -> Result<u16> {
    let n: u16 = value
        .parse()
        .map_err(|_| anyhow::anyhow!("{flag} expects a port number 1-65535, got `{value}`"))?;
    if n == 0 {
        bail!("{flag} cannot be 0");
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The derivation is the contract the tun transport depends on: the given
    /// address is answered for by wrustic's own stack and must stay unassigned,
    /// the next one up goes on the adapter. Getting these the wrong way round
    /// silently reintroduces the srvnet port conflict the whole design exists
    /// to avoid.
    #[test]
    fn tun_ip_derives_the_adapter_address() {
        let a = parse_tun_ip("10.99.0.1", "--smb-tun-ip").expect("parses");
        assert_eq!(a.virtual_ip(), std::net::Ipv4Addr::new(10, 99, 0, 1));
        assert_eq!(a.adapter_ip(), std::net::Ipv4Addr::new(10, 99, 0, 2));
    }

    /// The default has to sit in 169.254.255.x: link-local, so it is never
    /// routed off the machine, and inside the block RFC 3927 reserves — APIPA
    /// self-assigns only from 169.254.1.0–169.254.254.255, so no interface
    /// waiting on DHCP can ever autoconfigure either of these addresses.
    #[test]
    fn default_addresses_sit_in_the_reserved_link_local_block() {
        let d = DEFAULT_SMB_TUN_ADDRS;
        for addr in [d.virtual_ip(), d.adapter_ip()] {
            assert!(addr.is_link_local(), "{addr}");
            assert_eq!(addr.octets()[2], 255, "{addr} is in APIPA's pick range");
        }
        assert_eq!(d.virtual_ip(), std::net::Ipv4Addr::new(169, 254, 255, 1));
        assert_eq!(d.adapter_ip(), std::net::Ipv4Addr::new(169, 254, 255, 2));
    }

    /// Both derived addresses have to be usable, including the adapter's — a
    /// mount address that borders a reserved range fails the pair.
    #[test]
    fn tun_ip_rejects_addresses_the_local_stack_reserves() {
        for bad in [
            "127.0.0.1",       // loopback
            "224.0.0.1",       // multicast
            "239.255.255.255", // last multicast address
            "0.0.0.0",         // unspecified
            "0.0.0.1",         // 0.0.0.0/8, "this network"
            "0.255.255.255",   // last of 0.0.0.0/8
            "240.0.0.0",       // first of class E
            "240.0.0.1",       // class E
            "255.255.255.255", // broadcast, and +1 overflows too
            "255.255.255.254", // class E, and the adapter address would be broadcast
            "223.255.255.255", // usable itself, but the adapter address would be multicast
        ] {
            assert!(
                parse_tun_ip(bad, "--smb-tun-ip").is_err(),
                "{bad} should be refused"
            );
        }
        // The edges just outside the reserved ranges still parse.
        for good in ["1.0.0.0", "223.255.255.254"] {
            assert!(
                parse_tun_ip(good, "--smb-tun-ip").is_ok(),
                "{good} should parse"
            );
        }
    }

    fn parse(args: &[&str]) -> Result<Cli> {
        parse_args(args.iter().map(|s| s.to_string()))
    }

    #[test]
    fn no_positionals_means_tui() {
        let cli = parse(&[]).expect("parses");
        assert_eq!(cli.command, None);
    }

    /// Scripts compose invocations both ways round; the subcommand must not
    /// care which side of it the flags land on.
    #[test]
    fn env_command_parses_with_flags_on_either_side() {
        for argv in [
            &["env", "myrepo", "--json", "--config-dir", "d"][..],
            &["--config-dir", "d", "--json", "env", "myrepo"][..],
            &["env", "myrepo", "--json", "-d", "d"][..],
            &["--config-dir=d", "--json", "env", "myrepo"][..],
        ] {
            let cli = parse(argv).expect("parses");
            assert_eq!(
                cli.command,
                Some(Command::Env {
                    profile: "myrepo".into(),
                    json: true
                })
            );
            assert_eq!(cli.config_dir.as_deref(), Some(std::path::Path::new("d")));
        }
    }

    #[test]
    fn env_requires_exactly_one_profile() {
        assert!(parse(&["env"]).is_err());
        assert!(parse(&["env", "a", "b"]).is_err());
    }

    #[test]
    fn profiles_command_parses() {
        assert_eq!(
            parse(&["profiles", "--json"]).expect("parses").command,
            Some(Command::Profiles { json: true })
        );
        assert!(parse(&["profiles", "extra"]).is_err());
    }

    /// A merge is one profile and exactly two snapshots, on either side of
    /// the flags; its output is JSON with or without `--json`.
    #[test]
    fn merge_command_takes_a_profile_and_exactly_two_snapshots() {
        for argv in [
            &["merge", "myrepo", "aaaa", "bbbb"][..],
            &["merge", "myrepo", "aaaa", "bbbb", "--json"][..],
            &["-d", "d", "merge", "myrepo", "aaaa", "bbbb"][..],
        ] {
            assert_eq!(
                parse(argv).expect("parses").command,
                Some(Command::Merge {
                    profile: "myrepo".into(),
                    snapshots: ["aaaa".into(), "bbbb".into()],
                    options: MergeOptions::default(),
                })
            );
        }
        assert!(parse(&["merge"]).is_err());
        assert!(parse(&["merge", "myrepo", "aaaa"]).is_err());
        assert!(parse(&["merge", "myrepo", "aaaa", "bbbb", "cccc"]).is_err());
    }

    /// `--path` names the merged snapshot's one path, in either spelling and
    /// on either side of the command; it must be absolute, and is refused
    /// anywhere but on `merge`.
    #[test]
    fn merge_path_is_an_absolute_path_for_merge_only() {
        for (argv, path) in [
            (
                &["merge", "r", "aaaa", "bbbb", "--path", "/srv/vms"][..],
                "/srv/vms",
            ),
            (
                &["--path=/srv/vms", "merge", "r", "aaaa", "bbbb"][..],
                "/srv/vms",
            ),
            (
                &["merge", "r", "aaaa", "bbbb", "--path", r"C:\VMs"][..],
                r"C:\VMs",
            ),
            (
                &["merge", "r", "aaaa", "bbbb", "--path", r"\\nas\share"][..],
                r"\\nas\share",
            ),
        ] {
            assert_eq!(
                parse(argv).expect("parses").command,
                Some(Command::Merge {
                    profile: "r".into(),
                    snapshots: ["aaaa".into(), "bbbb".into()],
                    options: MergeOptions {
                        path: Some(path.into()),
                        ..MergeOptions::default()
                    },
                })
            );
        }
        assert!(parse(&["merge", "r", "aaaa", "bbbb", "--path"]).is_err());
        assert!(parse(&["merge", "r", "aaaa", "bbbb", "--path", "vms"]).is_err());
        assert!(parse(&["merge", "r", "aaaa", "bbbb", "--path="]).is_err());
        assert!(parse(&["merge", "r", "aaaa", "bbbb", "--path", "C:"]).is_err());
        // Spelled other than restic records it, the path would not match a
        // later backup's, which then misses the merge as its parent.
        for unclean in [
            "/srv/vms/",
            "/srv//vms",
            "/srv/./vms",
            "/srv/x/../vms",
            r"C:\VMs\",
            "C:/VMs",
            r"\\nas\share\",
            r"\\nas",
            r"\\",
        ] {
            assert!(
                parse(&["merge", "r", "aaaa", "bbbb", "--path", unclean]).is_err(),
                "{unclean}"
            );
        }
        for root in ["/", r"C:\"] {
            assert!(parse(&["merge", "r", "aaaa", "bbbb", "--path", root]).is_ok());
        }
        assert!(parse(&["env", "r", "--path", "/srv"]).is_err());
        assert!(parse(&["--path", "/srv"]).is_err());
    }

    /// `--tag` and `--remove-tag` add tags to and drop inherited ones from
    /// the merged snapshot: repeatable, comma-separated as restic's `--tag`,
    /// never empty, never both for one tag, and for `merge` only.
    #[test]
    fn merge_tags_are_added_and_removed_for_merge_only() {
        let argv = [
            "merge",
            "r",
            "aaaa",
            "bbbb",
            "--tag",
            "vms,daily",
            "--tag=weekly",
            "--remove-tag",
            "vm-source",
            "--remove-tag=old,stale",
        ];
        assert_eq!(
            parse(&argv).expect("parses").command,
            Some(Command::Merge {
                profile: "r".into(),
                snapshots: ["aaaa".into(), "bbbb".into()],
                options: MergeOptions {
                    path: None,
                    add_tags: vec!["vms".into(), "daily".into(), "weekly".into()],
                    remove_tags: vec!["vm-source".into(), "old".into(), "stale".into()],
                },
            })
        );
        assert!(parse(&["merge", "r", "aaaa", "bbbb", "--tag"]).is_err());
        assert!(parse(&["merge", "r", "aaaa", "bbbb", "--tag", ""]).is_err());
        assert!(parse(&["merge", "r", "aaaa", "bbbb", "--tag", "a,,b"]).is_err());
        assert!(parse(&["merge", "r", "aaaa", "bbbb", "--remove-tag="]).is_err());
        // A missing value does not take the next option for one.
        assert!(parse(&["merge", "r", "aaaa", "bbbb", "--tag", "--help"]).is_err());
        assert!(
            parse(&[
                "merge",
                "r",
                "aaaa",
                "bbbb",
                "--remove-tag",
                "--no-keychain"
            ])
            .is_err()
        );
        let Some(Command::Merge { options, .. }) =
            parse(&["merge", "r", "aaaa", "bbbb", "--tag=-x", "--remove-tag=-y"])
                .expect("parses")
                .command
        else {
            panic!("a merge");
        };
        assert_eq!(
            (options.add_tags, options.remove_tags),
            (vec!["-x".into()], vec!["-y".into()])
        );
        assert!(
            parse(&[
                "merge",
                "r",
                "aaaa",
                "bbbb",
                "--tag",
                "a",
                "--remove-tag",
                "b,a"
            ])
            .is_err()
        );
        assert!(parse(&["env", "r", "--tag", "a"]).is_err());
        assert!(parse(&["profiles", "--remove-tag", "a"]).is_err());
    }

    /// A flag that silently does nothing would read as broken output; it must
    /// be refused up front instead.
    #[test]
    fn json_flag_is_refused_without_a_command() {
        assert!(parse(&["--json"]).is_err());
    }

    #[test]
    fn unknown_command_is_refused() {
        assert!(parse(&["frobnicate"]).is_err());
        assert!(parse(&["--nonsense"]).is_err());
    }

    #[test]
    fn tun_ip_rejects_malformed_input() {
        // A CIDR is malformed here on purpose: the transport claims two /32s
        // and there is no subnet size to configure.
        for bad in ["10.99.0.0/24", "169.254.255.1/32", "nonsense", ""] {
            assert!(
                parse_tun_ip(bad, "--smb-tun-ip").is_err(),
                "{bad} should be refused"
            );
        }
    }

    /// The flag has to be refused outright where it cannot work, rather than
    /// accepted and quietly ignored — a silent fallback to the loopback port
    /// looks like the tun came up and the mount was at fault.
    #[test]
    fn smb_tun_flag_matches_build_support() {
        assert_eq!(
            SMB_TUN_SUPPORTED,
            cfg!(all(windows, feature = "smb-tun")),
            "the advertised capability must track the actual build"
        );
    }
}

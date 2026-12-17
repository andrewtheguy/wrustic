mod app;
mod automation;
mod cli;
mod clipboard;
mod config;
mod crypto;
#[cfg(feature = "dev-harness")]
mod devharness;
#[cfg(feature = "keychain")]
mod keychain;
mod lock;
mod passphrase;
mod repo;
mod restic;
mod s3_backend;
mod share;
mod smb;
// In-process repository fixtures for the tests that must not depend on a
// restic binary being installed.
#[cfg(test)]
mod testrepo;
mod ui;

use anyhow::Result;
use ratatui::{
    DefaultTerminal,
    crossterm::{
        self,
        event::{
            self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste,
            EnableMouseCapture, Event, KeyCode, KeyEventKind, KeyModifiers,
        },
    },
};

use ratatui::widgets::TableState;

use crate::app::{App, BrowseFrame, Screen, UnlockReturn};
use crate::cli::{parse_cli, usage};
use crate::config::{ConfigLock, Paths};
use crate::repo::{
    ContentRow, delete_snapshot, diff_snapshots, edit_snapshot_tags, get_file_details, list_tree,
    load_snapshots, merge_snapshots, open_indexed, preview_snapshot_contents, snapshot_delete_info,
    snapshot_root_tree, unlock, verify_profile,
};
use crate::ui::render;

fn main() -> Result<()> {
    let cli = match parse_cli() {
        Ok(cli) => cli,
        Err(e) => {
            eprintln!("{e:#}");
            eprintln!("\n{}", usage());
            std::process::exit(2);
        }
    };
    if cli.show_version {
        println!("wrustic {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if cli.show_help {
        println!("{}", usage());
        return Ok(());
    }

    restic::set_cache_enabled(cli.restic_cache);

    // Dispatched before a config directory is resolved: a harness either writes
    // its own config or needs none at all.
    #[cfg(feature = "dev-harness")]
    if let Some(dev) = cli.dev {
        return devharness::run(dev);
    }

    // Headless subcommands never touch the terminal, and they read the config
    // without the exclusive directory lock — the TUI's atomic rename-on-save
    // means a concurrent reader only ever sees a complete config, so `env` in
    // a scheduled task keeps working while a TUI session is open.
    if let Some(command) = cli.command {
        let paths = config::paths(cli.config_dir)?;
        return automation::run(command, paths, cli.no_keychain);
    }

    #[cfg(feature = "keychain")]
    let no_keychain = cli.no_keychain || !keychain::init_store();
    #[cfg(not(feature = "keychain"))]
    let no_keychain = cli.no_keychain;

    // Take the config-directory lock before entering the alternate screen, so a
    // "second instance" refusal prints as plain text instead of flashing an
    // empty TUI first.
    let paths = config::paths(cli.config_dir)?;
    let setup = config::confirm_create(&paths, |question| {
        use std::io::{IsTerminal, Write};
        if !std::io::stdin().is_terminal() {
            anyhow::bail!(
                "config directory {} does not exist and there is no terminal to confirm \
                 creating it — create it first",
                paths.dir.display()
            );
        }
        eprint!("{question}");
        std::io::stderr().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        Ok(answer)
    });
    let setup = match setup {
        Ok(Some(setup)) => setup,
        Ok(None) => {
            eprintln!("{} was not created", paths.dir.display());
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("{e:#}");
            std::process::exit(1);
        }
    };
    let config_lock = match config::acquire_lock(&paths, setup) {
        Ok(lock) => lock,
        Err(e) => {
            eprintln!("{e:#}");
            std::process::exit(1);
        }
    };

    let mut terminal = ratatui::init();
    // `ratatui::init` installed its own panic hook just now — one that calls
    // `ratatui::restore()` unconditionally, any panic, any thread, before
    // chaining to whatever hook it found. Ours must go on *after* it, so ours
    // runs first and that restore happens only when we chain to it. Installed
    // the other way round, any background thread's panic would switch the
    // shell back to its own screen underneath the live TUI.
    install_panic_hook();
    enable_terminal_modes(cli.mouse);
    let result = run(
        &mut terminal,
        paths,
        config_lock,
        cli.port,
        cli.smb,
        no_keychain,
    );
    disable_terminal_modes();
    ratatui::restore();
    report_withheld_panics();
    result
}

/// The terminal modes wrustic sets on top of ratatui's raw mode and alternate
/// screen. Each is best effort: a terminal that does not know one ignores it.
///
/// * Bracketed paste, except on Windows. A paste arrives as one
///   [`Event::Paste`] instead of as typed keys, so pasted text can never
///   trigger a screen's hotkeys or submit a form at an embedded newline.
///   crossterm's Windows console reader cannot decode it, so it is not
///   requested there; [`Events`] reassembles pastes instead.
/// * Mouse capture only with `--mouse`. Capturing the mouse takes text
///   selection away from the terminal (getting it back takes a modifier that
///   differs per terminal), and everything here is reachable from the
///   keyboard, so the terminal keeps the mouse by default.
/// * Without capture, alternate-scroll mode instead: the terminal turns wheel
///   turns into Up/Down keys, so lists still scroll with the wheel while
///   selecting text stays native.
fn enable_terminal_modes(mouse: bool) {
    let mut out = std::io::stdout();
    if !cfg!(windows) {
        let _ = crossterm::execute!(out, EnableBracketedPaste);
    }
    let _ = if mouse {
        crossterm::execute!(out, EnableMouseCapture)
    } else {
        crossterm::execute!(out, AlternateScroll(true))
    };
}

/// Undo [`enable_terminal_modes`]. Unconditional, since the panic hook has no
/// record of what was set, and one command at a time: a batched `execute!`
/// stops at the first error, and on Windows turning off a mouse capture that
/// was never on is one ("Initial console modes not set").
fn disable_terminal_modes() {
    let mut out = std::io::stdout();
    let _ = crossterm::execute!(out, DisableMouseCapture);
    let _ = crossterm::execute!(out, AlternateScroll(false));
    if !cfg!(windows) {
        let _ = crossterm::execute!(out, DisableBracketedPaste);
    }
}

/// DECSET 1007, which crossterm has no command for.
struct AlternateScroll(bool);

impl crossterm::Command for AlternateScroll {
    fn write_ansi(&self, f: &mut impl std::fmt::Write) -> std::fmt::Result {
        f.write_str(if self.0 { "\x1b[?1007h" } else { "\x1b[?1007l" })
    }

    /// A legacy Windows console has no such mode; there is nothing to set.
    #[cfg(windows)]
    fn execute_winapi(&self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Reads terminal events, reassembling pastes on Windows. Every read in the
/// main loop goes through here, so an event held back below is never skipped.
///
/// crossterm's Windows console reader has no bracketed paste: a paste arrives
/// as one key event per character, Enter included, so a multi-line paste
/// would submit a form and pasted letters would fire hotkeys. What gives a
/// paste away is timing. The console queues it all at once, so when a key
/// wakes an idle reader and more text keys follow within [`PASTE_GAP`] —
/// faster than anyone types — the run comes back as one [`Event::Paste`].
///
/// Keys typed while the app was busy also arrive queued together, and they
/// must still act as typed: those are recognised by having been waiting
/// already when the read began, after the app spent [`BUSY`] or longer since
/// the previous one, and are delivered one at a time until the queue is empty.
///
/// A paste of a single character is a single key event like any other and
/// cannot be told apart from typing it.
#[derive(Default)]
struct Events {
    /// Read while collecting a run, but not part of it; returned next.
    held: Option<Event>,
    /// When the previous read returned.
    last_read: Option<std::time::Instant>,
    /// Delivering typed-ahead keys one at a time.
    draining: bool,
}

/// Longest gap between the keys of one pasted run.
const PASTE_GAP: std::time::Duration = std::time::Duration::from_millis(5);
/// Time between reads after which keys found waiting were typed ahead.
const BUSY: std::time::Duration = std::time::Duration::from_millis(100);

impl Events {
    fn poll(&self, timeout: std::time::Duration) -> std::io::Result<bool> {
        if self.held.is_some() {
            return Ok(true);
        }
        event::poll(timeout)
    }

    fn read(&mut self) -> std::io::Result<Event> {
        if let Some(event) = self.held.take() {
            return Ok(event);
        }
        if !cfg!(windows) {
            return event::read();
        }
        let waiting = event::poll(std::time::Duration::ZERO)?;
        self.draining = typed_ahead(waiting, self.last_read.map(|t| t.elapsed()), self.draining);
        let event = if self.draining {
            event::read()?
        } else {
            let first = event::read()?;
            let (event, held) = coalesce_paste(first, || {
                Ok(if event::poll(PASTE_GAP)? {
                    Some(event::read()?)
                } else {
                    None
                })
            })?;
            self.held = held;
            event
        };
        self.last_read = Some(std::time::Instant::now());
        Ok(event)
    }
}

/// Whether the keys `waiting` at the start of a read were typed ahead while
/// the app was busy, `since_last_read` after the previous read returned. Once
/// draining, it continues until nothing is waiting.
fn typed_ahead(
    waiting: bool,
    since_last_read: Option<std::time::Duration>,
    draining: bool,
) -> bool {
    waiting && (draining || since_last_read.is_some_and(|d| d >= BUSY))
}

/// Folds `first` and the text keys already waiting behind it (`ready` yields
/// them until none is) into one paste. A lone key comes back unchanged. The
/// first event that cannot be part of a paste ends the run and is handed back
/// to be returned next.
fn coalesce_paste(
    first: Event,
    mut ready: impl FnMut() -> std::io::Result<Option<Event>>,
) -> std::io::Result<(Event, Option<Event>)> {
    let Some(c) = paste_char(&first) else {
        return Ok((first, None));
    };
    let mut text = String::from(c);
    let mut held = None;
    while let Some(next) = ready()? {
        // The console reports key releases too; they carry no text.
        if matches!(&next, Event::Key(k) if k.kind == KeyEventKind::Release) {
            continue;
        }
        match paste_char(&next) {
            Some(c) => text.push(c),
            None => {
                held = Some(next);
                break;
            }
        }
    }
    Ok(if text.chars().count() > 1 {
        (Event::Paste(text), held)
    } else {
        (first, held)
    })
}

/// The text a key press contributes to a paste, if it can be part of one.
/// Ctrl or Alt alone makes it a shortcut (Ctrl+C must still quit); both
/// together is AltGr, which types characters on many keyboard layouts.
fn paste_char(event: &Event) -> Option<char> {
    let Event::Key(key) = event else {
        return None;
    };
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    let alt = key.modifiers.contains(KeyModifiers::ALT);
    if key.kind != KeyEventKind::Press || ctrl != alt {
        return None;
    }
    match key.code {
        KeyCode::Char(c) => Some(c),
        KeyCode::Enter => Some('\n'),
        KeyCode::Tab => Some('\t'),
        _ => None,
    }
}

/// Panic reports withheld from a live TUI, printed once the terminal is the
/// shell's again. Bounded because a pool that dies thread by thread produces
/// one apiece and they all say the same thing.
static WITHHELD_PANICS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
const MAX_WITHHELD_PANICS: usize = 4;

/// Keeps panics from writing over the alternate screen.
///
/// Nothing may be printed while the TUI owns the terminal: stderr goes to the
/// alternate screen in raw mode, where `\n` moves down a line without
/// returning to column 0, and the diff-based renderer only repaints cells
/// that changed — so a panic report staircases across the frame and stays
/// there. Whether the report is *wanted* is a separate question from whether
/// it can be shown, and the split is by thread:
///
/// * **The main thread.** The panic unwinds out of `main`, past the
///   `ratatui::restore()` at the end of it, so the terminal has to be handed
///   back here or the shell is left raw and on the alternate screen. The
///   process is going down; restore, then report as usual.
/// * **Any other thread.** The app survives, so the terminal must not be
///   touched — restoring it out from under a running TUI is precisely the
///   corruption this exists to prevent. Withhold the report until exit.
///
/// Must be installed after `ratatui::init()`: the hook taken here is then
/// ratatui's own — restore-then-report — and reaching it becomes this hook's
/// decision instead of the first thing that happens on every panic. The
/// explicit `restore()` before chaining is kept anyway, so handing the
/// terminal back does not silently hinge on what ratatui's hook happens to do.
fn install_panic_hook() {
    // Installed from `main`, so this is the main thread's id — unlike the
    // thread *name*, which any `thread::Builder` in any dependency can also
    // claim, an id compares equal only to the thread itself.
    let main_thread = std::thread::current().id();
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if std::thread::current().id() == main_thread {
            disable_terminal_modes();
            ratatui::restore();
            default_hook(info);
        } else {
            withhold_panic(info.to_string());
        }
    }));
}

fn withhold_panic(report: String) {
    let mut withheld = WITHHELD_PANICS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if withheld.len() < MAX_WITHHELD_PANICS {
        withheld.push(report);
    }
}

/// Reports what the hook could not print while the TUI was up. Called after
/// the terminal is restored, so a background thread's panic is still
/// diagnosable rather than merely silent.
fn report_withheld_panics() {
    let withheld = std::mem::take(
        &mut *WITHHELD_PANICS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    for report in withheld {
        eprintln!("{report}");
    }
}

fn run(
    terminal: &mut DefaultTerminal,
    paths: Paths,
    config_lock: ConfigLock,
    server_port: u16,
    smb: cli::SmbOptions,
    no_keychain: bool,
) -> Result<()> {
    let mut app = App::boot(paths, config_lock, server_port, smb, no_keychain)?;
    let mut events = Events::default();

    while !app.quit {
        // Every pass, not only the idle wakeup below: the busy screens (a
        // prune of another repository, say) `continue` before reaching it.
        app.poll_smb();
        terminal.draw(|f| render(f, &mut app))?;

        if matches!(app.screen, Screen::Loading) {
            let idx = app.loading_index;
            let Some((_, profile)) = app.config.profile_at(idx) else {
                app.screen = Screen::Error("Selected profile no longer exists.".into());
                continue;
            };
            match load_snapshots(profile) {
                Ok(list) => {
                    app.snapshots = list.rows;
                    app.snapshots_repository_id = Some(list.repository_id);
                    let visible = app.visible_snapshot_indices();
                    let len = visible.len();
                    // A snapshot to land on by id — the one a merge just
                    // created — wins over the remembered row; an active
                    // filter may hide it, and then the row is the fallback.
                    let by_id = app
                        .post_reload_select_id
                        .take()
                        .and_then(|id| visible.iter().position(|&abs| app.snapshots[abs].id == id));
                    if len > 0 {
                        let idx = by_id.unwrap_or_else(|| {
                            app.post_delete_select.map(|i| i.min(len - 1)).unwrap_or(0)
                        });
                        app.list_state.select(Some(idx));
                    } else {
                        app.list_state.select(None);
                    }
                    app.post_delete_select = None;
                    app.screen = Screen::Snapshots;
                }
                Err(e) => {
                    app.snapshots_repository_id = None;
                    app.post_reload_select_id = None;
                    app.screen = Screen::Error(format!("{e:#}"));
                }
            }
            continue;
        }

        // Drawn as "starting…" on the pass above: binding the tun transport
        // creates a network adapter, which takes a moment.
        if matches!(app.screen, Screen::SmbStarting) {
            app.start_smb_server();
            continue;
        }

        // Drawn as "sharing…" on the pass above; opening the repository reads
        // the full index, which is slow enough on a large remote repository to
        // look like a hang if the frame were not already on screen.
        if matches!(app.screen, Screen::SmbLoading) {
            app.load_pending_share();
            continue;
        }

        if matches!(app.screen, Screen::PassphraseDerivingKey) {
            app.derive_passphrase_key();
            continue;
        }

        if matches!(app.screen, Screen::Verifying) {
            let profile = app.build_profile();
            match verify_profile(&profile) {
                Ok(()) => app.commit_profile(),
                Err(e) => app.screen = Screen::VerifyFailed(format!("{e:#}")),
            }
            continue;
        }

        if matches!(app.screen, Screen::OpeningSnapshot) {
            let idx = app.loading_index;
            let Some((_, profile)) = app.config.profile_at(idx) else {
                app.screen = Screen::Error("Selected profile no longer exists.".into());
                continue;
            };
            let snap_id = app.browse_snapshot_id.clone();
            let refresh_path = app.pending_refresh_path.take();
            match open_and_walk(profile, &snap_id, refresh_path.as_deref()) {
                Ok((repo, stack)) => {
                    app.repo_session = Some(repo);
                    app.browse_stack = stack;
                    app.screen = Screen::SnapshotContents;
                }
                Err(e) => {
                    app.repo_session = None;
                    app.browse_stack.clear();
                    app.screen = Screen::Error(format!("{e:#}"));
                }
            }
            continue;
        }

        if matches!(app.screen, Screen::SnapshotDeleteLoading) {
            let Some(snap_id) = app.delete_target.clone() else {
                app.screen =
                    Screen::SnapshotDeleteError("No snapshot selected for deletion.".into());
                continue;
            };
            let idx = app.loading_index;
            let Some((_, profile)) = app.config.profile_at(idx) else {
                app.screen =
                    Screen::SnapshotDeleteError("Selected profile no longer exists.".into());
                continue;
            };
            let limit = app.delete_preview_limit;
            let need_details = app.delete_info.is_none();
            let result = (|| -> anyhow::Result<_> {
                let repo = open_indexed(profile)?;
                let info = if need_details {
                    Some(snapshot_delete_info(&repo, &snap_id)?)
                } else {
                    None
                };
                let preview = preview_snapshot_contents(&repo, &snap_id, limit)?;
                Ok((info, preview))
            })();
            match result {
                Ok((info, preview)) => {
                    let has_entries = !preview.entries.is_empty();
                    if let Some(info) = info {
                        app.delete_info = Some(info);
                    }
                    app.delete_root_listing = Some(preview);
                    app.delete_preview_state = TableState::default();
                    if has_entries {
                        app.delete_preview_state.select(Some(0));
                    }
                    app.screen = Screen::SnapshotDeleteConfirm;
                }
                Err(e) => {
                    app.screen = Screen::SnapshotDeleteError(format!("{e:#}"));
                }
            }
            continue;
        }

        if matches!(app.screen, Screen::SnapshotDeleting) {
            let Some(snapshot_id) = app.delete_target.take() else {
                app.screen =
                    Screen::SnapshotDeleteError("No snapshot selected for deletion.".into());
                continue;
            };
            let idx = app.loading_index;
            let Some((_, profile)) = app.config.profile_at(idx) else {
                app.screen =
                    Screen::SnapshotDeleteError("Selected profile no longer exists.".into());
                continue;
            };
            match delete_snapshot(profile, &snapshot_id) {
                Ok(()) => {
                    app.post_delete_select = app.list_state.selected();
                    app.snapshots.clear();
                    app.screen = Screen::Loading;
                }
                Err(e) => {
                    // Keep the target so an `unlock`-and-retry from the error
                    // screen lands back on the same snapshot.
                    app.delete_target = Some(snapshot_id);
                    app.screen = Screen::SnapshotDeleteError(format!("{e:#}"));
                }
            }
            continue;
        }

        if matches!(app.screen, Screen::SnapshotTagSaving) {
            let (Some(snapshot_id), Some(tags)) =
                (app.tag_edit_target.clone(), app.tag_edit_pending.clone())
            else {
                app.screen =
                    Screen::SnapshotTagError("No snapshot selected for tag editing.".into());
                continue;
            };
            let idx = app.loading_index;
            let Some((_, profile)) = app.config.profile_at(idx) else {
                app.screen = Screen::SnapshotTagError("Selected profile no longer exists.".into());
                continue;
            };
            match edit_snapshot_tags(profile, &snapshot_id, &tags) {
                // Unchanged: nothing was written, the list is still accurate.
                Ok(None) => {
                    app.clear_tag_edit_scratch();
                    app.screen = Screen::Snapshots;
                }
                // The retag minted a new snapshot id — reload the list, keeping
                // the cursor where it was (same mechanism as after a delete).
                Ok(Some(_new_id)) => {
                    app.clear_tag_edit_scratch();
                    app.post_delete_select = app.list_state.selected();
                    app.snapshots.clear();
                    app.screen = Screen::Loading;
                }
                // Keep target and tags so an `unlock`-and-retry from the error
                // screen redoes the same edit.
                Err(e) => {
                    app.screen = Screen::SnapshotTagError(format!("{e:#}"));
                }
            }
            continue;
        }

        // On a worker, like prune: a merge reads every directory of both
        // snapshots, and a write the server may still complete is retried
        // for as long as the lock holds, which can be many minutes. The
        // worker owns the repository lock from acquiring it to releasing it.
        if matches!(app.screen, Screen::SnapshotMerging) {
            if app.merge_rx.is_none() {
                let (Some(first), Some(second)) =
                    (app.merge_first_id.clone(), app.merge_second_id.clone())
                else {
                    app.screen =
                        Screen::SnapshotMergeError("No snapshots selected to merge.".into());
                    continue;
                };
                let idx = app.loading_index;
                let Some((_, profile)) = app.config.profile_at(idx) else {
                    app.screen =
                        Screen::SnapshotMergeError("Selected profile no longer exists.".into());
                    continue;
                };
                let profile = profile.clone();
                let (tx, rx) = std::sync::mpsc::channel();
                let retries = std::sync::Arc::new(lock::WriteRetries::default());
                let worker_retries = retries.clone();
                std::thread::spawn(move || {
                    let result = merge_snapshots(
                        &profile,
                        &[first, second],
                        &crate::repo::MergeOptions::default(),
                        &worker_retries,
                    );
                    // The receiver is gone only if the app quit; nothing to do.
                    let _ = tx.send(result.map_err(|e| format!("{e:#}")));
                });
                app.merge_rx = Some(rx);
                app.merge_retries = Some(retries);
                app.merge_stop_requested = false;
                app.merge_started = Some(std::time::Instant::now());
            }
            let rx = app.merge_rx.as_ref().expect("receiver set above");
            let finished = match rx.try_recv() {
                Ok(outcome) => Some(outcome),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    Some(Err("merge worker exited without reporting".to_string()))
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => None,
            };
            match finished {
                // Reload the list with the cursor on the new snapshot, and say
                // what happened to the two it came from.
                Some(Ok(outcome)) => {
                    app.clear_merge_worker();
                    let new_id = outcome.snapshot_id;
                    app.clear_merge_scratch();
                    app.notice = Some(merge_notice(
                        &new_id,
                        &outcome.dropped_node_fields,
                        outcome.attempt_still_open,
                    ));
                    app.post_delete_select = app.list_state.selected();
                    app.post_reload_select_id = Some(new_id);
                    app.snapshots.clear();
                    app.screen = Screen::Loading;
                }
                // Keep both ids so an `unlock`-and-retry from the error screen
                // redoes the same merge.
                Some(Err(msg)) => {
                    app.clear_merge_worker();
                    app.screen = Screen::SnapshotMergeError(msg);
                }
                // Wait briefly so the loop redraws the elapsed clock without
                // spinning. Ctrl+C stops the merge where that is safe: no
                // write is begun any more and none is tried again, while one
                // under way is waited for — the worker goes on to report.
                // Every other event is swallowed.
                None => {
                    if events.poll(std::time::Duration::from_millis(150))?
                        && let Event::Key(key) = events.read()?
                        && key.kind == KeyEventKind::Press
                        && key.modifiers.contains(KeyModifiers::CONTROL)
                        && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
                        && let Some(retries) = &app.merge_retries
                    {
                        retries.stop();
                        app.merge_stop_requested = true;
                    }
                }
            }
            continue;
        }

        if matches!(app.screen, Screen::Unlocking) {
            // Which flow asked for the unlock decides where its outcome goes:
            // the SMB share retries its operation (a lock conflict is why `u`
            // was offered), the delete flow re-enters its confirmation.
            let return_to = std::mem::take(&mut app.unlock_return);
            // The SMB retry is for the snapshot `s` captured, whose profile need
            // not be the list open now: the share screen is reachable from the
            // profile list too.
            let profile = match return_to {
                // `poll_smb` stopping the server on this pass drops the pending
                // share and records why; there is nothing left to retry.
                UnlockReturn::Smb if app.smb_pending.is_none() => {
                    app.screen = Screen::SmbShare;
                    continue;
                }
                UnlockReturn::Smb => app.smb_pending.as_ref().map(|p| p.profile.clone()),
                UnlockReturn::Delete | UnlockReturn::TagEdit | UnlockReturn::Merge => app
                    .config
                    .profile_at(app.loading_index)
                    .map(|(_, p)| p.clone()),
            };
            let Some(profile) = profile else {
                let msg = "Selected profile no longer exists.".to_string();
                app.screen = match return_to {
                    UnlockReturn::Smb => {
                        app.smb_error = Some(msg);
                        Screen::SmbShare
                    }
                    UnlockReturn::Delete => Screen::SnapshotDeleteError(msg),
                    UnlockReturn::TagEdit => Screen::SnapshotTagError(msg),
                    UnlockReturn::Merge => Screen::SnapshotMergeError(msg),
                };
                continue;
            };
            match unlock(&profile) {
                Ok(_removed) => {
                    app.screen = match return_to {
                        UnlockReturn::Smb => Screen::SmbLoading,
                        // Redo the same edit; target and tags survived the
                        // error screen.
                        UnlockReturn::TagEdit => Screen::SnapshotTagSaving,
                        // Likewise: both ids survived the error screen.
                        UnlockReturn::Merge => Screen::SnapshotMerging,
                        // Re-enter the delete flow so details/preview are
                        // rebuilt and the confirmation is asked again; without
                        // a pending target there is nothing to retry, so just
                        // refresh the list.
                        UnlockReturn::Delete => {
                            app.delete_info = None;
                            if app.delete_target.is_some() {
                                Screen::SnapshotDeleteLoading
                            } else {
                                Screen::Loading
                            }
                        }
                    };
                }
                Err(e) => {
                    let msg = format!("unlock failed: {e:#}");
                    app.screen = match return_to {
                        UnlockReturn::Smb => {
                            app.smb_error = Some(msg);
                            Screen::SmbShare
                        }
                        UnlockReturn::Delete => Screen::SnapshotDeleteError(msg),
                        UnlockReturn::TagEdit => Screen::SnapshotTagError(msg),
                        UnlockReturn::Merge => Screen::SnapshotMergeError(msg),
                    };
                }
            }
            continue;
        }

        if matches!(app.screen, Screen::SnapshotCompareLoading) {
            let first = app.compare_first_id.clone();
            let second = app.compare_second_id.clone();
            let idx = app.loading_index;
            let Some((_, profile)) = app.config.profile_at(idx) else {
                app.clear_compare_scratch();
                app.screen = Screen::Error("Selected profile no longer exists.".into());
                continue;
            };
            let (Some(first), Some(second)) = (first, second) else {
                app.clear_compare_scratch();
                app.screen = Screen::Error("Compare flow lost a snapshot id mid-flight.".into());
                continue;
            };
            let diff_result = (|| {
                let repo = open_indexed(profile)?;
                diff_snapshots(&repo, &first, &second)
            })();
            match diff_result {
                Ok((sum, changes)) => {
                    let has_rows = !changes.is_empty();
                    app.compare_results = Some((sum, changes));
                    app.compare_results_state = TableState::default();
                    if has_rows {
                        app.compare_results_state.select(Some(0));
                    }
                    app.screen = Screen::SnapshotCompareResults;
                }
                Err(e) => {
                    app.clear_compare_scratch();
                    app.screen = Screen::Error(format!("{e:#}"));
                }
            }
            continue;
        }

        if matches!(app.screen, Screen::LoadingDir) {
            let Some((tree_id, name)) = app.pending_descend.take() else {
                app.screen = Screen::SnapshotContents;
                continue;
            };
            let Some(repo) = app.repo_session.as_ref() else {
                app.screen = Screen::Error("Repository session was dropped.".into());
                continue;
            };
            match list_tree(repo, tree_id) {
                Ok(items) => {
                    let (items, table_state) = with_parent(items);
                    app.browse_stack.push(BrowseFrame {
                        name,
                        tree_id,
                        items,
                        table_state,
                    });
                    app.screen = Screen::SnapshotContents;
                }
                Err(e) => {
                    app.repo_session = None;
                    app.browse_stack.clear();
                    app.screen = Screen::Error(format!("{e:#}"));
                }
            }
            continue;
        }

        if matches!(app.screen, Screen::LoadingFileDetails) {
            let Some((tree_id, name, full_path)) = app.pending_file_lookup.take() else {
                app.screen = Screen::SnapshotContents;
                continue;
            };
            let Some(repo) = app.repo_session.as_ref() else {
                app.screen = Screen::Error("Repository session was dropped.".into());
                continue;
            };
            match get_file_details(repo, tree_id, &name, full_path) {
                Ok(details) => {
                    app.file_details = Some(details);
                    app.screen = Screen::FileDetails;
                }
                Err(e) => {
                    app.screen = Screen::Error(format!("{e:#}"));
                }
            }
            continue;
        }

        if matches!(app.screen, Screen::PruneRunning) {
            if app.prune_rx.is_none() {
                let idx = app.loading_index;
                let Some((_, profile)) = app.config.profile_at(idx) else {
                    app.screen = Screen::PruneError("Selected profile no longer exists.".into());
                    continue;
                };
                let profile = profile.clone();
                let (tx, rx) = std::sync::mpsc::channel();
                let tracker = std::sync::Arc::new(restic::ChildTracker::default());
                let progress = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
                let worker_tracker = tracker.clone();
                let worker_progress = progress.clone();
                std::thread::spawn(move || {
                    let result = (|| -> Result<Vec<u8>> {
                        if let Err(e) = restic::detect() {
                            return Err(anyhow::anyhow!(e.user_message()));
                        }
                        // No `--json`: restic 0.19 has no JSON output for
                        // prune (the flag is accepted and ignored). The
                        // report is displayed verbatim, never parsed.
                        restic::run_unsticking_locks_streaming(
                            &profile,
                            &["prune"],
                            &worker_tracker,
                            &worker_progress,
                        )
                    })();
                    // The receiver is gone only if the app quit; nothing to do.
                    let _ = tx.send(result.map_err(|e| format!("{e:#}")));
                });
                app.prune_rx = Some(rx);
                app.prune_tracker = Some(tracker);
                app.prune_progress = Some(progress);
                app.prune_cancel_requested = false;
                app.prune_started = Some(std::time::Instant::now());
            }
            let rx = app.prune_rx.as_ref().expect("receiver set above");
            match rx.try_recv() {
                Ok(outcome) => {
                    let cancelled = app.prune_cancel_requested;
                    app.prune_rx = None;
                    app.prune_tracker = None;
                    app.prune_progress = None;
                    app.prune_cancel_requested = false;
                    app.prune_started = None;
                    app.prune_scroll = 0;
                    app.screen = match outcome {
                        // A cancel that raced restic's own finish is still a
                        // finish — the report is real either way.
                        Ok(stdout) => {
                            let report = String::from_utf8_lossy(&stdout).into_owned();
                            Screen::PruneDone(if report.trim().is_empty() {
                                "prune finished (restic produced no output)".into()
                            } else {
                                report
                            })
                        }
                        Err(msg) if cancelled => Screen::PruneError(format!(
                            "Prune cancelled — restic was interrupted before finishing.\n\n\
                             The repository stays valid: restic never removes data still \
                             in use, and the next prune redoes the remaining work.\n\n\
                             restic said: {msg}"
                        )),
                        Err(msg) => Screen::PruneError(msg),
                    };
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    // Wait briefly so the loop redraws the elapsed clock and
                    // streamed progress without spinning. Ctrl+C interrupts
                    // the restic child (safe: restic never removes data still
                    // in use); every other event is swallowed, with resize
                    // picked up by the redraw. A press that lands before the
                    // child exists (detect / the unstick pre-check) is
                    // latched by the tracker, and the runner refuses to
                    // spawn restic after it — the cancel lands either way.
                    if events.poll(std::time::Duration::from_millis(150))?
                        && let Event::Key(key) = events.read()?
                        && key.kind == KeyEventKind::Press
                        && key.modifiers.contains(KeyModifiers::CONTROL)
                        && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
                        && let Some(tracker) = &app.prune_tracker
                    {
                        tracker.interrupt();
                        app.prune_cancel_requested = true;
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    app.prune_rx = None;
                    app.prune_tracker = None;
                    app.prune_progress = None;
                    app.prune_started = None;
                    app.screen = Screen::PruneError("prune worker exited without reporting".into());
                }
            }
            continue;
        }

        // The SMB server runs across screens, and what it shares holds a repo
        // lock that refreshes on a background thread; instead of blocking on
        // input indefinitely, wake once a second so `poll_smb` can act on
        // restic's refreshability rule — the share already stops serving a
        // snapshot whose lock went unrefreshed, and this releases the lock and
        // says so — and on the server's own stop conditions. Like the idle
        // loop below, it redraws only for input that can change the screen or
        // when `poll_smb` acted, not on every quiet wakeup.
        if app.smb_server.is_some() {
            loop {
                let mut redraw = false;
                if events.poll(std::time::Duration::from_secs(1))? {
                    redraw = match events.read()? {
                        Event::Key(key) if key.kind == KeyEventKind::Press => {
                            app.handle_key(key);
                            true
                        }
                        Event::Mouse(m) => {
                            app.handle_mouse(m);
                            true
                        }
                        Event::Paste(text) => {
                            app.handle_paste(&text);
                            true
                        }
                        Event::Resize(_, _) => true,
                        _ => false,
                    };
                }
                // After every wakeup, not just the timeout: a steady stream of
                // events (scrolling, focus churn) would otherwise starve the
                // poison check for as long as it kept arriving.
                if app.poll_smb() || redraw {
                    break;
                }
            }
            continue;
        }

        // Idle: block on events and only break out (to redraw) for ones
        // that can change what's on screen. Ignoring focus/mouse/key-release
        // events keeps the terminal quiet when the app has nothing to do.
        loop {
            match events.read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    app.handle_key(key);
                    break;
                }
                Event::Mouse(m) => {
                    app.handle_mouse(m);
                    break;
                }
                Event::Paste(text) => {
                    app.handle_paste(&text);
                    break;
                }
                Event::Resize(_, _) => break,
                _ => {}
            }
        }
    }
    Ok(())
}

fn open_and_walk(
    profile: &crate::config::Profile,
    snapshot_id: &str,
    refresh_path: Option<&[String]>,
) -> Result<(
    rustic_core::Repository<rustic_core::IndexedIdsStatus>,
    Vec<BrowseFrame>,
)> {
    let repo = open_indexed(profile)?;
    let root_tree = snapshot_root_tree(&repo, snapshot_id)?;
    let root_items = list_tree(&repo, root_tree)?;
    let (root_items, root_table_state) = with_parent(root_items);
    let mut stack = vec![BrowseFrame {
        name: String::new(),
        tree_id: root_tree,
        items: root_items,
        table_state: root_table_state,
    }];

    if let Some(path) = refresh_path {
        for name in path {
            let top = stack.last().expect("root frame present");
            let next = top
                .items
                .iter()
                .find(|row| row.name == *name && row.subtree.is_some())
                .map(|row| (row.subtree.unwrap(), row.name.clone()));
            match next {
                Some((tree_id, name)) => {
                    let items = list_tree(&repo, tree_id)?;
                    let (items, table_state) = with_parent(items);
                    stack.push(BrowseFrame {
                        name,
                        tree_id,
                        items,
                        table_state,
                    });
                }
                None => break,
            }
        }
    }

    Ok((repo, stack))
}

// The one-line notice after a merge. The merge keeps metadata as far as it
// can; where the sources held node fields it could not carry over
// (`MergeOutcome::dropped_node_fields`), they are named here. A merge that
// stored a file while another write of it may still arrive
// (`MergeOutcome::attempt_still_open`) says so, and where to read what that
// means. With both to say, the notice is worded to fit an 80-column bar with
// both on it, the late write first: it is the one to act on, and what a
// longer list of fields runs into is the edge, not the warning.
fn merge_notice(new_id: &str, dropped_node_fields: &[String], attempt_still_open: bool) -> String {
    let short = &new_id[..new_id.len().min(8)];
    let dropped = dropped_node_fields.join(", ");
    match (dropped_node_fields.is_empty(), attempt_still_open) {
        (true, false) => {
            format!("Merged into new snapshot {short} — both source snapshots were kept.")
        }
        (false, false) => format!("Merged into {short}, sources kept. Not carried over: {dropped}"),
        (true, true) => {
            format!("Merged into {short}, sources kept. A late write is possible: docs/locking.md")
        }
        (false, true) => {
            format!("Merged {short}. Late write possible: docs/locking.md. Lost {dropped}")
        }
    }
}

// Prepend a synthetic `..` row and pick a default selection: the first real
// entry if any, otherwise the `..` row itself.
fn with_parent(items: Vec<ContentRow>) -> (Vec<ContentRow>, TableState) {
    let mut out = Vec::with_capacity(items.len() + 1);
    out.push(ContentRow::parent());
    out.extend(items);
    let mut table_state = TableState::default();
    let initial = if out.len() > 1 { 1 } else { 0 };
    table_state.select(Some(initial));
    (out, table_state)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: KeyCode, modifiers: KeyModifiers, kind: KeyEventKind) -> Event {
        Event::Key(crossterm::event::KeyEvent::new_with_kind(
            code, modifiers, kind,
        ))
    }

    fn press(code: KeyCode) -> Event {
        key(code, KeyModifiers::NONE, KeyEventKind::Press)
    }

    #[test]
    fn merge_notice_names_the_metadata_that_was_not_carried_over() {
        let id = "0123456789abcdef";
        assert_eq!(
            merge_notice(id, &[], false),
            "Merged into new snapshot 01234567 — both source snapshots were kept."
        );
        let lossy = merge_notice(id, &["generic_attributes".to_string()], false);
        assert_eq!(
            lossy,
            "Merged into 01234567, sources kept. Not carried over: generic_attributes"
        );
        assert!(
            lossy.chars().count() <= 78,
            "must fit an 80-column bottom bar"
        );

        let open = merge_notice(id, &[], true);
        assert_eq!(
            open,
            "Merged into 01234567, sources kept. A late write is possible: docs/locking.md"
        );
        assert!(
            open.chars().count() <= 78,
            "must fit an 80-column bottom bar"
        );
        // Both at once still fit, the late write ahead of what a longer
        // list of fields would push past the edge.
        let both = merge_notice(id, &["generic_attributes".to_string()], true);
        assert_eq!(
            both,
            "Merged 01234567. Late write possible: docs/locking.md. Lost generic_attributes"
        );
        assert!(
            both.chars().count() <= 78,
            "must fit an 80-column bottom bar"
        );
    }

    fn coalesce(first: Event, queued: Vec<Event>) -> (Event, Option<Event>) {
        let mut queued = queued.into_iter();
        coalesce_paste(first, || Ok(queued.next())).expect("no I/O")
    }

    #[test]
    fn queued_text_keys_become_one_paste() {
        let (event, held) = coalesce(
            press(KeyCode::Char('a')),
            vec![
                key(
                    KeyCode::Char('a'),
                    KeyModifiers::NONE,
                    KeyEventKind::Release,
                ),
                press(KeyCode::Enter),
                key(KeyCode::Char('Q'), KeyModifiers::SHIFT, KeyEventKind::Press),
                key(
                    KeyCode::Char('@'),
                    KeyModifiers::CONTROL | KeyModifiers::ALT,
                    KeyEventKind::Press,
                ),
                press(KeyCode::Down),
                press(KeyCode::Char('z')),
            ],
        );
        assert_eq!(event, Event::Paste("a\nQ@".into()));
        assert_eq!(
            held,
            Some(press(KeyCode::Down)),
            "the run ends at the first non-text key"
        );
    }

    #[test]
    fn keys_waiting_after_busy_work_are_typed_ahead_until_drained() {
        let quick = Some(std::time::Duration::from_millis(5));
        let busy = Some(BUSY);
        // An idle reader woken by a key: candidate paste.
        assert!(!typed_ahead(false, busy, false));
        // Waiting after a quick redraw: the rest of a paste, not typing.
        assert!(!typed_ahead(true, quick, false));
        // Waiting after busy work, and on until the queue is empty.
        assert!(typed_ahead(true, busy, false));
        assert!(typed_ahead(true, quick, true));
        assert!(!typed_ahead(false, quick, true));
        assert!(!typed_ahead(true, None, false));
    }

    #[test]
    fn a_lone_or_shortcut_key_is_not_a_paste() {
        let a = press(KeyCode::Char('a'));
        assert_eq!(coalesce(a.clone(), vec![]), (a.clone(), None));
        // Only a release behind it: still one typed key.
        let release = key(
            KeyCode::Char('a'),
            KeyModifiers::NONE,
            KeyEventKind::Release,
        );
        assert_eq!(coalesce(a.clone(), vec![release]), (a.clone(), None));

        let ctrl_c = key(
            KeyCode::Char('c'),
            KeyModifiers::CONTROL,
            KeyEventKind::Press,
        );
        assert_eq!(coalesce(ctrl_c.clone(), vec![a.clone()]), (ctrl_c, None));
        // A shortcut behind typed text ends the run rather than joining it.
        let ctrl_c = key(
            KeyCode::Char('c'),
            KeyModifiers::CONTROL,
            KeyEventKind::Press,
        );
        assert_eq!(coalesce(a.clone(), vec![ctrl_c.clone()]), (a, Some(ctrl_c)));
    }

    // A dying thread pool withholds one report per worker and they all say
    // the same thing, so the buffer is capped rather than unbounded.
    #[test]
    fn withheld_reports_are_capped_and_drained_once() {
        WITHHELD_PANICS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();

        for i in 0..MAX_WITHHELD_PANICS * 3 {
            withhold_panic(format!("report {i}"));
        }
        assert_eq!(
            WITHHELD_PANICS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            MAX_WITHHELD_PANICS
        );

        report_withheld_panics();
        assert!(
            WITHHELD_PANICS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty(),
            "draining must empty the buffer, or a later call reprints it"
        );
    }
}

use std::time::{Duration, Instant};

use anyhow::Result;
use base64::Engine;
use ratatui::{
    crossterm::event::{
        Event, KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
    },
    layout::Rect,
    widgets::{ListState, TableState},
};
use rustic_core::{IndexedIdsStatus, Repository, TreeId};
use tui_input::Input;
use tui_input::backend::crossterm::EventHandler;

use crate::config::{self, BackendKind, Config, ConfigLock, PassphraseMeta, Paths, Profile};
use crate::crypto::Cipher;
use crate::passphrase::{self, PassphrasePhase};
use crate::repo::{
    ContentKind, ContentRow, ContentsPreview, DeleteSnapshotInfo, DiffChange, DiffSummary,
    FileDetails, SnapshotRow,
};
use crate::share::{self, SHARE_TTL, ShareHandle, ShareTarget};
use crate::smb;

pub(crate) const BACKEND_ORDER: [BackendKind; 3] =
    [BackendKind::Local, BackendKind::Rest, BackendKind::S3];

pub(crate) enum Screen {
    PassphraseInstancePrompt,
    AuthMethodChoice,
    PassphraseSetup,
    PassphraseUnlock,
    PassphraseDerivingKey,
    Home,
    Snapshots,
    SnapshotFilterDim,
    SnapshotFilterValue,
    SnapshotDeleteLoading,
    SnapshotDeleteConfirm,
    SnapshotDeleting,
    SnapshotDeleteError(String),
    SnapshotTagEdit,
    SnapshotTagSaving,
    SnapshotTagError(String),
    Unlocking,
    OpeningSnapshot,
    SnapshotContents,
    LoadingDir,
    LoadingFileDetails,
    FileDetails,
    ShareUrl,
    // The one place the SMB share is turned on and off, showing the server,
    // the shared snapshot and how to connect. Reached with `m` from the
    // profile list and the snapshot list.
    SmbShare,
    // Drawn once, then the main loop binds the server.
    SmbStarting,
    // Drawn once, then the main loop opens the repository for `smb_pending`.
    SmbLoading,
    SnapshotCompareSecond,
    SnapshotCompareLoading,
    SnapshotCompareResults,
    // The native merge (repo::merge_snapshots): pick the second snapshot,
    // confirm, then the main loop runs it on `SnapshotMerging`.
    SnapshotMergeSecond,
    SnapshotMergeConfirm,
    SnapshotMerging,
    SnapshotMergeError(String),
    PruneConfirm,
    PruneRunning,
    PruneDone(String),
    PruneError(String),
    CreateProfileName,
    BackendChoice,
    LocalPath,
    RestConfig,
    S3Location,
    S3Credentials,
    Password,
    ConfirmDelete,
    Loading,
    Verifying,
    VerifyFailed(String),
    Error(String),
}

/// Which flow entered the Unlocking screen; decides where its outcome is
/// routed. `Delete` is the default the field resets to when consumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum UnlockReturn {
    #[default]
    Delete,
    Smb,
    TagEdit,
    Merge,
}

/// Where Esc on the SMB share screen goes: back to the list it was opened from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SmbReturn {
    #[default]
    Home,
    Snapshots,
}

/// A snapshot waiting to be put into the SMB share. Captured by `s` on the
/// snapshot list and consumed by the main loop on `Screen::SmbLoading`; kept
/// after a lock failure so `u` can remove stale locks and retry it.
#[derive(Clone)]
pub(crate) struct PendingShare {
    pub(crate) profile_name: String,
    pub(crate) profile: Profile,
    pub(crate) snapshot_id: String,
    /// Show the share screen once it is shared, rather than returning to the
    /// snapshot list: set when sharing also turned the server on, since the
    /// password and mount commands are new then.
    pub(crate) show_share_screen: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FilterKind {
    Host,
    Tag,
    Path,
}

impl FilterKind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            FilterKind::Host => "host",
            FilterKind::Tag => "tag",
            FilterKind::Path => "path",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum SnapshotFilter {
    Host(String),
    Tag(String),
    Path(String),
}

impl SnapshotFilter {
    pub(crate) fn kind(&self) -> FilterKind {
        match self {
            SnapshotFilter::Host(_) => FilterKind::Host,
            SnapshotFilter::Tag(_) => FilterKind::Tag,
            SnapshotFilter::Path(_) => FilterKind::Path,
        }
    }

    pub(crate) fn value(&self) -> &str {
        match self {
            SnapshotFilter::Host(v) | SnapshotFilter::Tag(v) | SnapshotFilter::Path(v) => v,
        }
    }

    pub(crate) fn matches(&self, row: &SnapshotRow) -> bool {
        match self {
            SnapshotFilter::Host(h) => &row.host == h,
            SnapshotFilter::Tag(t) => row.tags.iter().any(|x| x == t),
            SnapshotFilter::Path(p) => row.paths.iter().any(|x| x == p),
        }
    }
}

const INSTANCE_ALPHABET: &[u8] = b"2345679abcdefghjkmnpqrstuvwxyz";

pub(crate) fn default_passphrase_instance() -> String {
    use rand::RngExt;
    let mut rng = rand::rng();
    let n = INSTANCE_ALPHABET.len();
    let suffix: String = (0..6)
        .map(|_| INSTANCE_ALPHABET[rng.random_range(0..n)] as char)
        .collect();
    format!("instance-{suffix}")
}

fn is_valid_instance(s: &str) -> bool {
    let len = s.len();
    if len == 0 || len > 32 {
        return false;
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    if len > 1 && !bytes[len - 1].is_ascii_lowercase() && !bytes[len - 1].is_ascii_digit() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

// Translate a left-click at `(row, col)` (terminal coordinates) into an
// index into the visible list. Returns None when the click misses the
// list's bordered interior, when the list is empty, or when the click
// lands past the last populated row. `offset` is the first-visible index
// from `ListState::offset()`.
fn click_to_index(
    list_area: Rect,
    offset: usize,
    len: usize,
    row: u16,
    col: u16,
    header_rows: u16,
) -> Option<usize> {
    if len == 0 {
        return None;
    }
    // Bordered interior: skip the top/left border and stop before the
    // bottom/right border.
    let inner_top = list_area.y.checked_add(1)?.checked_add(header_rows)?;
    let inner_left = list_area.x.checked_add(1)?;
    let inner_bottom = list_area
        .y
        .saturating_add(list_area.height.saturating_sub(1));
    let inner_right = list_area
        .x
        .saturating_add(list_area.width.saturating_sub(1));
    if row < inner_top || row >= inner_bottom {
        return None;
    }
    if col < inner_left || col >= inner_right {
        return None;
    }
    let row_in_list = (row - inner_top) as usize;
    let idx = row_in_list.checked_add(offset)?;
    (idx < len).then_some(idx)
}

pub(crate) trait Scrollable {
    fn select(&mut self, index: Option<usize>);
    fn offset(&self) -> usize;
    fn offset_mut(&mut self) -> &mut usize;
}

impl Scrollable for ListState {
    fn select(&mut self, index: Option<usize>) {
        ListState::select(self, index);
    }
    fn offset(&self) -> usize {
        ListState::offset(self)
    }
    fn offset_mut(&mut self) -> &mut usize {
        ListState::offset_mut(self)
    }
}

impl Scrollable for TableState {
    fn select(&mut self, index: Option<usize>) {
        TableState::select(self, index);
    }
    fn offset(&self) -> usize {
        TableState::offset(self)
    }
    fn offset_mut(&mut self) -> &mut usize {
        TableState::offset_mut(self)
    }
}

fn page_select(state: &mut impl Scrollable, len: usize, forward: bool, page_size: usize) {
    if len == 0 {
        state.select(None);
        return;
    }
    let page_size = page_size.max(1);
    let cur_offset = state.offset();
    if forward {
        let next_offset = cur_offset.saturating_add(page_size);
        if next_offset >= len {
            state.select(Some(len - 1));
        } else {
            *state.offset_mut() = next_offset;
            state.select(Some(next_offset));
        }
    } else {
        let prev_offset = cur_offset.saturating_sub(page_size);
        *state.offset_mut() = prev_offset;
        state.select(Some(prev_offset));
    }
}

pub(crate) struct BrowseFrame {
    pub(crate) name: String,
    pub(crate) tree_id: TreeId,
    pub(crate) items: Vec<ContentRow>,
    pub(crate) table_state: TableState,
}

enum ProfileRollback {
    Remove(String),
    Restore(String, Profile),
}

pub(crate) struct App {
    pub(crate) screen: Screen,

    pub(crate) paths: Paths,
    /// Held, never read: the exclusive lock on `paths.dir` lives exactly as
    /// long as the app does, so no second instance can race our saves.
    #[allow(dead_code)]
    config_lock: ConfigLock,
    pub(crate) config: Config,
    /// Active cipher backend. `None` only during the boot ceremony — once the
    /// app reaches Home, this is always `Some` (and every `config::save` call
    /// expects it to be).
    pub(crate) cipher: Option<Cipher>,
    pub(crate) server_port: u16,
    /// How the snapshot SMB share is exposed (`--smb-port`, `--smb-tun`,
    /// `--smb-tun-ip`).
    ///
    /// The tun fields are carried on every platform so `boot` has one signature
    /// everywhere; only a Windows build with the `smb-tun` feature has anything
    /// to read them with, and the flags are rejected at parse time elsewhere.
    pub(crate) smb: crate::cli::SmbOptions,
    pub(crate) passphrase_instance_input: Input,
    pub(crate) passphrase_input: Input,
    pub(crate) passphrase_confirm: Input,
    pub(crate) passphrase_error: Option<String>,
    pub(crate) passphrase_instance_value: String,
    pub(crate) passphrase_phase: Option<PassphrasePhase>,
    /// The environment variable the passphrase now in `passphrase_input` came
    /// from, so a failure can name it instead of reporting a bare "wrong
    /// passphrase" for something the user never typed. `None` once the
    /// passphrase is typed by hand.
    pub(crate) passphrase_env_source: Option<&'static str>,

    pub(crate) no_keychain: bool,
    pub(crate) save_to_keychain: bool,

    pub(crate) auth_method_list: ListState,
    pub(crate) backend_list: ListState,
    pub(crate) profile_list_state: TableState,
    pub(crate) list_state: TableState,

    pub(crate) new_profile_name: Input,
    pub(crate) backend_kind: BackendKind,
    pub(crate) local_path: Input,
    pub(crate) rest_url: Input,
    pub(crate) rest_user: Input,
    pub(crate) rest_password: Input,
    pub(crate) s3_endpoint: Input,
    pub(crate) s3_bucket: Input,
    pub(crate) s3_region: Input,
    pub(crate) s3_root: Input,
    pub(crate) s3_access_key: Input,
    pub(crate) s3_secret_key: Input,
    pub(crate) password: Input,

    pub(crate) loading_index: usize,
    pub(crate) pending_delete: Option<usize>,
    pub(crate) editing_original_name: Option<String>,
    pub(crate) field_focus: usize,

    pub(crate) snapshots: Vec<SnapshotRow>,
    // The id of the repository `snapshots` came from; see
    // `SnapshotList::repository_id`.
    pub(crate) snapshots_repository_id: Option<String>,
    pub(crate) snapshot_filter: Option<SnapshotFilter>,
    pub(crate) filter_picker_state: ListState,
    pub(crate) filter_values: Vec<String>,
    pub(crate) filter_pending_kind: Option<FilterKind>,
    pub(crate) active_profile_name: Option<String>,
    pub(crate) repo_session: Option<Repository<IndexedIdsStatus>>,
    pub(crate) browse_snapshot_id: String,
    pub(crate) browse_stack: Vec<BrowseFrame>,
    pub(crate) pending_descend: Option<(TreeId, String)>,
    pub(crate) pending_refresh_path: Option<Vec<String>>,
    pub(crate) pending_file_lookup: Option<(TreeId, String, String)>,
    pub(crate) file_details: Option<FileDetails>,
    pub(crate) file_details_scroll: u16,
    // What `Screen::ShareUrl` would serve if started. Captured at the moment
    // 'd' is pressed on FileDetails so we don't need to walk back into the
    // browse stack later.
    pub(crate) share_target: Option<ShareTarget>,
    pub(crate) share_handle: Option<ShareHandle>,
    // Last minted URL — kept around even after the server is stopped so the
    // user can still read/copy it; the URL stays cryptographically valid
    // until its embedded exp passes.
    pub(crate) share_url: Option<String>,
    pub(crate) share_short_url: Option<String>,
    pub(crate) share_exp_unix: Option<u64>,
    // Inline error for the Share screen (e.g. EADDRINUSE on start) — keeps
    // the user on the Share screen instead of jumping to the global Error.
    pub(crate) share_error: Option<String>,

    // The SMB share. The server is turned on and off on `Screen::SmbShare` and
    // keeps running across screens until it is turned off or wrustic quits;
    // `s` on the snapshot list puts one snapshot into it (or takes it out).
    // Dropping the server stops it and then releases the shared snapshot's
    // repository lock, so quitting, an early return or a panic unwind all
    // leave nothing behind. The password lives exactly as long as the server.
    pub(crate) smb_server: Option<smb::ShareServer>,
    pub(crate) smb_password: Option<String>,
    // Inline error for the share screen: a failed start or share, or why a
    // background check stopped the server.
    pub(crate) smb_error: Option<String>,
    // Why a background check took the shared snapshot out. Kept apart from
    // `smb_error`, which may meanwhile hold a pending share's failure and the
    // `u` that goes with it.
    pub(crate) smb_unshared: Option<String>,
    pub(crate) smb_pending: Option<PendingShare>,
    pub(crate) smb_return: SmbReturn,
    // First visible line of the share screen's connecting panel, and how far
    // it can scroll at the last draw (set by the renderer).
    pub(crate) smb_scroll: u16,
    pub(crate) smb_scroll_max: u16,
    // Which flow the Unlocking screen was entered from, so the main loop
    // routes the outcome back there: the SMB share retries its operation on
    // success, the delete flow re-enters its confirmation; failures render
    // inline in the owning flow. Consumed by the main loop.
    pub(crate) unlock_return: UnlockReturn,

    // Whether the `?` key overlay is showing. Screen-relative: it renders the
    // key list for whatever screen is underneath.
    pub(crate) help_overlay: bool,
    // Whether the `i` overlay on the snapshot list is showing: the selected
    // snapshot's full details, for when the table truncates them (long paths).
    pub(crate) snapshot_info_overlay: bool,
    pub(crate) error_is_fatal: bool,
    pub(crate) quit: bool,

    pub(crate) delete_target: Option<String>,
    pub(crate) delete_info: Option<DeleteSnapshotInfo>,
    pub(crate) delete_show_json: bool,
    pub(crate) delete_preview_state: TableState,
    pub(crate) delete_preview_limit: usize,
    pub(crate) post_delete_select: Option<usize>,
    pub(crate) delete_root_listing: Option<ContentsPreview>,

    // Native tag edit (repo::edit_snapshot_tags): the target snapshot id,
    // the text field the comma-separated tag list is typed into, and the
    // parsed list the worker consumes — target and list are kept while the
    // error screen is up so an unlock-and-retry redoes the same edit.
    pub(crate) tag_edit_target: Option<String>,
    pub(crate) tag_edit_input: Input,
    pub(crate) tag_edit_pending: Option<Vec<String>>,

    pub(crate) compare_first_id: Option<String>,
    pub(crate) compare_first_row_idx: Option<usize>,
    pub(crate) compare_second_id: Option<String>,
    pub(crate) compare_only_related: bool,
    pub(crate) compare_picker_state: TableState,
    pub(crate) compare_results: Option<(DiffSummary, Vec<DiffChange>)>,
    pub(crate) compare_results_state: TableState,

    // Native merge (repo::merge_snapshots): the snapshot `M` was pressed on,
    // the one picked to merge with it, and the picker's cursor. Both ids are
    // kept while the error screen is up so an unlock-and-retry redoes the
    // same merge.
    pub(crate) merge_first_id: Option<String>,
    pub(crate) merge_second_id: Option<String>,
    pub(crate) merge_picker_state: TableState,
    // A snapshot to put the cursor on once the list has been reloaded — the
    // one a merge just created. Takes precedence over `post_delete_select`.
    pub(crate) post_reload_select_id: Option<String>,

    // The merge runs on a worker thread too, for the same reason as prune
    // below. `merge_rx` is the completion channel, Some while a merge is in
    // flight; `merge_retries` is what the worker shares about the writes it
    // is retrying, and how Ctrl+C on the merging screen stops them
    // (`merge_stop_requested` remembers that it was pressed).
    pub(crate) merge_rx:
        Option<std::sync::mpsc::Receiver<Result<crate::repo::MergeOutcome, String>>>,
    pub(crate) merge_retries: Option<std::sync::Arc<crate::lock::WriteRetries>>,
    pub(crate) merge_stop_requested: bool,
    pub(crate) merge_started: Option<Instant>,

    // Prune runs `restic prune` on a worker thread so the TUI stays alive
    // (redraws, elapsed clock) during an operation that can take minutes.
    // `prune_rx` is the completion channel: Some while a prune is in flight
    // (restic's stdout on success, rendered error text on failure), and the
    // main loop spawns the worker exactly when it sees `PruneRunning` with
    // no receiver yet. `prune_started` feeds the elapsed display;
    // `prune_scroll` is the PruneDone report scroll offset.
    pub(crate) prune_rx: Option<std::sync::mpsc::Receiver<Result<Vec<u8>, String>>>,
    pub(crate) prune_started: Option<Instant>,
    pub(crate) prune_scroll: u16,
    // Handle to the running restic child (Ctrl+C on the running screen calls
    // `interrupt()`), the flag remembering that the user asked to cancel (so
    // the resulting restic error renders as "cancelled", not a failure), and
    // the live progress buffer the worker appends restic's stdout lines to.
    pub(crate) prune_tracker: Option<std::sync::Arc<crate::restic::ChildTracker>>,
    pub(crate) prune_cancel_requested: bool,
    pub(crate) prune_progress: Option<std::sync::Arc<std::sync::Mutex<String>>>,

    // Outer rect of the currently-rendered list/paragraph (bordered area).
    // Used by PageUp/PageDown to size the jump and by the mouse handler
    // to translate click coordinates into a row index. Set by the renderer
    // each frame; read by the key/mouse handler on the next event.
    pub(crate) list_area: Option<Rect>,
    pub(crate) list_header_rows: u16,

    // Last left-click on the Snapshots list: timestamp + clicked row index.
    // Used to detect a double-click for opening a snapshot.
    pub(crate) last_snapshot_click: Option<(Instant, usize)>,

    // Last left-click on the SnapshotContents list: timestamp + clicked row
    // index. Used to detect a double-click for activating a content item.
    pub(crate) last_content_click: Option<(Instant, usize)>,

    pub(crate) clipboard: crate::clipboard::Clipboard,
    /// One-line outcome of the last copy key, shown in place of the footer
    /// until the next key press.
    pub(crate) notice: Option<String>,
}

// Two clicks on the same row within this window count as a double-click.
const DOUBLE_CLICK: Duration = Duration::from_millis(400);

/// Render an SMB start failure for the share screen.
///
/// The port is fixed, so a clash is the one failure a user will hit routinely:
/// a second wrustic, or a manual test harness, is already on it. The bare bind
/// error says which address is taken but not what to do about it, and the flag
/// that fixes it is only settable at startup, which is worth spelling out.
fn smb_start_error(e: anyhow::Error, port: u16) -> String {
    let msg = format!("{e:#}");
    // `local_server::bind_one` produces this wording, and its tests pin it.
    if msg.contains("already in use") {
        format!(
            "{msg}\n\nSomething else is on port {port}. Quit wrustic and start it with \
             --smb-port <N> to use a different one."
        )
    } else {
        msg
    }
}

// However the app goes away — the main loop returning an error because the
// terminal is gone, a panic — a merge its worker is still running is not left
// to be killed by the process exiting: see `App::wind_down_merge`.
impl Drop for App {
    fn drop(&mut self) {
        self.wind_down_merge();
    }
}

impl App {
    pub(crate) fn boot(
        paths: Paths,
        config_lock: ConfigLock,
        server_port: u16,
        smb: crate::cli::SmbOptions,
        no_keychain: bool,
    ) -> Result<Self> {
        let mut auth_method_list = ListState::default();
        auth_method_list.select(Some(0));
        let mut backend_list = ListState::default();
        backend_list.select(Some(0));

        let mut app = Self {
            screen: Screen::Home,
            paths,
            config_lock,
            config: Config::default(),
            cipher: None,
            server_port,
            smb,
            passphrase_instance_input: Input::default(),
            passphrase_input: Input::default(),
            passphrase_confirm: Input::default(),
            passphrase_error: None,
            passphrase_env_source: None,
            passphrase_instance_value: String::new(),
            passphrase_phase: None,
            no_keychain,
            save_to_keychain: true,
            auth_method_list,
            backend_list,
            profile_list_state: TableState::default(),
            list_state: TableState::default(),
            new_profile_name: Input::default(),
            backend_kind: BackendKind::Local,
            local_path: Input::default(),
            rest_url: Input::default(),
            rest_user: Input::default(),
            rest_password: Input::default(),
            s3_endpoint: Input::default(),
            s3_bucket: Input::default(),
            s3_region: Input::default(),
            s3_root: Input::default(),
            s3_access_key: Input::default(),
            s3_secret_key: Input::default(),
            password: Input::default(),
            loading_index: 0,
            pending_delete: None,
            editing_original_name: None,
            field_focus: 0,
            snapshots: Vec::new(),
            snapshots_repository_id: None,
            snapshot_filter: None,
            filter_picker_state: ListState::default(),
            filter_values: Vec::new(),
            filter_pending_kind: None,
            active_profile_name: None,
            repo_session: None,
            browse_snapshot_id: String::new(),
            browse_stack: Vec::new(),
            pending_descend: None,
            pending_refresh_path: None,
            pending_file_lookup: None,
            file_details: None,
            file_details_scroll: 0,
            share_target: None,
            share_handle: None,
            share_url: None,
            share_short_url: None,
            share_exp_unix: None,
            share_error: None,
            smb_server: None,
            smb_password: None,
            smb_error: None,
            smb_unshared: None,
            smb_pending: None,
            smb_return: SmbReturn::default(),
            smb_scroll: 0,
            smb_scroll_max: 0,
            unlock_return: UnlockReturn::default(),
            help_overlay: false,
            snapshot_info_overlay: false,
            error_is_fatal: false,
            quit: false,
            tag_edit_target: None,
            tag_edit_input: Input::default(),
            tag_edit_pending: None,
            delete_target: None,
            delete_info: None,
            delete_show_json: false,
            delete_preview_state: TableState::default(),
            delete_preview_limit: 50,
            post_delete_select: None,
            delete_root_listing: None,
            compare_first_id: None,
            compare_first_row_idx: None,
            compare_second_id: None,
            compare_only_related: true,
            compare_picker_state: TableState::default(),
            compare_results: None,
            compare_results_state: TableState::default(),
            merge_first_id: None,
            merge_second_id: None,
            merge_picker_state: TableState::default(),
            post_reload_select_id: None,
            merge_rx: None,
            merge_retries: None,
            merge_stop_requested: false,
            merge_started: None,
            prune_rx: None,
            prune_started: None,
            prune_scroll: 0,
            prune_tracker: None,
            prune_cancel_requested: false,
            prune_progress: None,
            list_area: None,
            list_header_rows: 0,
            last_snapshot_click: None,
            last_content_click: None,
            clipboard: crate::clipboard::Clipboard::default(),
            notice: None,
        };

        app.start_passphrase_flow();
        Ok(app)
    }

    pub(crate) fn keychain_enabled(&self) -> bool {
        cfg!(feature = "keychain") && !self.no_keychain
    }

    fn load_config_or_set_fatal(&mut self) {
        let Some(cipher) = self.cipher.as_ref() else {
            self.error_is_fatal = true;
            self.screen =
                Screen::Error("internal: cipher not initialized before config load".into());
            return;
        };
        match config::load(&self.paths, cipher) {
            Ok(cfg) => {
                self.config = cfg;
                self.enter_home();
            }
            Err(e) => {
                self.error_is_fatal = true;
                self.screen = Screen::Error(format!("{e:#}"));
            }
        }
    }

    fn start_passphrase_flow(&mut self) {
        let peeked = match config::peek(&self.paths) {
            Ok(p) => p,
            Err(e) => {
                self.error_is_fatal = true;
                self.screen = Screen::Error(format!("reading config: {e:#}"));
                return;
            }
        };
        match peeked {
            None => {
                let default = default_passphrase_instance();
                self.passphrase_instance_input = Input::new(default);
                self.screen = Screen::PassphraseInstancePrompt;
            }
            Some(cfg) => {
                if cfg.cipher != config::CIPHER_MARKER_PASSPHRASE {
                    self.error_is_fatal = true;
                    self.screen = Screen::Error(format!(
                        "{} has unsupported cipher = \"{}\"; only \"{}\" is supported",
                        self.paths.config.display(),
                        cfg.cipher,
                        config::CIPHER_MARKER_PASSPHRASE,
                    ));
                    return;
                }
                match cfg.passphrase {
                    Some(meta) => {
                        self.passphrase_instance_value = meta.instance.clone();
                        self.config.passphrase = Some(meta);
                        self.passphrase_phase = Some(PassphrasePhase::Unlock);
                        if self.unlock_from_env() {
                            return;
                        }
                        if self.keychain_enabled() {
                            self.auth_method_list.select(Some(0));
                            self.screen = Screen::AuthMethodChoice;
                        } else {
                            self.enter_manual_passphrase(false);
                        }
                    }
                    None => {
                        self.error_is_fatal = true;
                        self.screen = Screen::Error(format!(
                            "{} is marked as passphrase but has no [passphrase] block — \
                             this config is broken; restore from backup or recreate",
                            self.paths.config.display()
                        ));
                    }
                }
            }
        }
    }

    /// `WRUSTIC_PASSPHRASE` / `WRUSTIC_PASSPHRASE_FILE` unlock the TUI too,
    /// on exactly the terms `wrustic env` reads them on: a passphrase set in
    /// the environment that the unlock screen ignored would be the surprise.
    /// It goes straight to key derivation, skipping both the unlock method
    /// choice and the prompt.
    ///
    /// Returns whether the screen was set. A wrong or unreadable one is not
    /// fatal here the way it is headless — there is a human at the terminal,
    /// so the failure is reported and the prompt takes over — but it is never
    /// swallowed: the message names the variable.
    fn unlock_from_env(&mut self) -> bool {
        match crate::automation::env_passphrase() {
            Ok(Some((source, pass))) => {
                self.passphrase_input = Input::new(pass);
                self.passphrase_error = None;
                self.passphrase_env_source = Some(source);
                // Nothing to save: the environment already has it, and the
                // user never chose to put it in the keychain.
                self.save_to_keychain = false;
                self.screen = Screen::PassphraseDerivingKey;
                true
            }
            Ok(None) => false,
            Err(e) => {
                self.enter_manual_passphrase(false);
                self.passphrase_error = Some(format!("{e:#}"));
                true
            }
        }
    }

    fn activate_auth_method(&mut self) {
        let enter_manually = self.auth_method_list.selected().unwrap_or(0) == 1;
        if enter_manually {
            self.enter_manual_passphrase(false);
            return;
        }
        #[cfg(feature = "keychain")]
        if self.keychain_enabled()
            && let Some(meta) = self.config.passphrase.as_ref()
            && let Some(pw) = crate::keychain::load_passphrase(&meta.instance)
        {
            self.passphrase_input = Input::new(pw);
            self.passphrase_error = None;
            self.screen = Screen::PassphraseDerivingKey;
            return;
        }
        self.enter_manual_passphrase(true);
    }

    fn enter_manual_passphrase(&mut self, save_to_keychain: bool) {
        self.field_focus = 0;
        self.passphrase_input = Input::default();
        self.passphrase_confirm = Input::default();
        self.passphrase_error = None;
        self.passphrase_env_source = None;
        self.save_to_keychain = save_to_keychain;
        self.screen = match self.passphrase_phase {
            Some(PassphrasePhase::Setup) => Screen::PassphraseSetup,
            _ => Screen::PassphraseUnlock,
        };
    }

    pub(crate) fn submit_passphrase_instance(&mut self) {
        let instance = self.passphrase_instance_input.value().trim().to_lowercase();
        if !is_valid_instance(&instance) {
            return;
        }
        self.passphrase_instance_value = instance;
        self.passphrase_phase = Some(PassphrasePhase::Setup);
        self.enter_manual_passphrase(true);
    }

    pub(crate) fn submit_passphrase_setup(&mut self) {
        let passphrase = self.passphrase_input.value().to_string();
        let confirm = self.passphrase_confirm.value().to_string();
        if let Some(err) = passphrase::passphrase_policy_error(&passphrase) {
            self.passphrase_error = Some(err.to_string());
            return;
        }
        if passphrase != confirm {
            self.passphrase_error = Some("Passphrases do not match.".to_string());
            return;
        }
        self.passphrase_error = None;
        self.screen = Screen::PassphraseDerivingKey;
    }

    pub(crate) fn submit_passphrase_unlock(&mut self) {
        if self.passphrase_input.value().is_empty() {
            return;
        }
        self.passphrase_error = None;
        self.screen = Screen::PassphraseDerivingKey;
    }

    pub(crate) fn derive_passphrase_key(&mut self) {
        let passphrase = self.passphrase_input.value().to_string();
        let is_setup = self.passphrase_phase == Some(PassphrasePhase::Setup);

        let salt: Vec<u8> = if is_setup {
            let s: [u8; 32] = rand::random();
            s.to_vec()
        } else {
            let meta = self
                .config
                .passphrase
                .as_ref()
                .expect("unlock requires meta");
            match base64::engine::general_purpose::STANDARD.decode(&meta.salt) {
                Ok(s) => s,
                Err(e) => {
                    self.error_is_fatal = true;
                    self.screen = Screen::Error(format!("bad salt in config: {e}"));
                    return;
                }
            }
        };

        let config_key = match passphrase::derive_config_key(&passphrase, &salt) {
            Ok(k) => k,
            Err(e) => {
                self.error_is_fatal = true;
                self.screen = Screen::Error(format!("key derivation: {e}"));
                return;
            }
        };

        if is_setup {
            let instance_sig =
                passphrase::compute_instance_sig(&self.passphrase_instance_value, &config_key);
            let meta = PassphraseMeta {
                instance: self.passphrase_instance_value.clone(),
                instance_sig: instance_sig.clone(),
                salt: base64::engine::general_purpose::STANDARD.encode(&salt),
            };
            self.cipher = Some(Cipher::new(
                config_key,
                self.passphrase_instance_value.clone(),
                &instance_sig,
            ));
            self.load_config_or_set_fatal();
            self.config.passphrase = Some(meta);
            if let Some(cipher) = self.cipher.as_ref()
                && let Err(e) = config::save(&self.config, &self.paths, cipher)
            {
                self.error_is_fatal = true;
                self.screen = Screen::Error(format!(
                    "Setup succeeded but writing {} failed: {e:#}.",
                    self.paths.config.display()
                ));
            }
            #[cfg(feature = "keychain")]
            if self.keychain_enabled()
                && self.save_to_keychain
                && let Err(e) =
                    crate::keychain::save_passphrase(&self.passphrase_instance_value, &passphrase)
            {
                self.screen = Screen::Error(format!(
                    "Keychain unavailable \u{2014} passphrase not saved: {e}"
                ));
            }
        } else {
            let meta = self
                .config
                .passphrase
                .as_ref()
                .expect("unlock requires meta");
            if !passphrase::verify_instance_sig(&meta.instance, &config_key, &meta.instance_sig) {
                let message = match self.passphrase_env_source {
                    Some(source) => format!("Wrong passphrase from {source} — type it instead."),
                    None => "Wrong passphrase (or config.toml was corrupted).".to_string(),
                };
                self.enter_manual_passphrase(self.save_to_keychain);
                self.passphrase_error = Some(message);
                return;
            }
            let instance = meta.instance.clone();
            let instance_sig = meta.instance_sig.clone();
            self.cipher = Some(Cipher::new(config_key, instance.clone(), &instance_sig));
            self.load_config_or_set_fatal();
            #[cfg(feature = "keychain")]
            if self.keychain_enabled()
                && self.save_to_keychain
                && let Err(e) = crate::keychain::save_passphrase(&instance, &passphrase)
            {
                self.screen = Screen::Error(format!(
                    "Keychain unavailable \u{2014} passphrase not saved: {e}"
                ));
            }
        }
        self.clear_passphrase_scratch();
    }

    fn clear_passphrase_scratch(&mut self) {
        self.passphrase_input = Input::default();
        self.passphrase_confirm = Input::default();
        self.passphrase_instance_input = Input::default();
        self.passphrase_instance_value.clear();
        self.passphrase_error = None;
        self.passphrase_env_source = None;
        self.passphrase_phase = None;
        self.save_to_keychain = true;
    }

    // Single writer for `Screen::Home`. Clears profile-creation scratch and
    // clamps `profile_list_state` so a stale selection (e.g. after deleting
    // the last row) doesn't highlight a phantom index on the next render.
    fn enter_home(&mut self) {
        self.clear_creation_scratch();
        self.active_profile_name = None;
        let len = self.config.profiles.len();
        if len == 0 {
            self.profile_list_state.select(None);
        } else {
            let cur = self.profile_list_state.selected().unwrap_or(0);
            self.profile_list_state.select(Some(cur.min(len - 1)));
        }
        self.screen = Screen::Home;
    }

    fn clear_creation_scratch(&mut self) {
        self.new_profile_name.reset();
        self.local_path.reset();
        self.rest_url.reset();
        self.rest_user.reset();
        self.rest_password.reset();
        self.s3_endpoint.reset();
        self.s3_bucket.reset();
        self.s3_region.reset();
        self.s3_root.reset();
        self.s3_access_key.reset();
        self.s3_secret_key.reset();
        self.password.reset();
        self.editing_original_name = None;
        self.field_focus = 0;
    }

    fn load_profile_into_scratch(&mut self, idx: usize) {
        let Some((name, p)) = self.config.profile_at(idx) else {
            return;
        };
        self.new_profile_name = Input::new(name.clone());
        self.password = Input::new(p.password().to_string());
        self.backend_kind = p.backend_kind();
        self.local_path.reset();
        self.rest_url.reset();
        self.rest_user.reset();
        self.rest_password.reset();
        self.s3_endpoint.reset();
        self.s3_bucket.reset();
        self.s3_region.reset();
        self.s3_root.reset();
        self.s3_access_key.reset();
        self.s3_secret_key.reset();
        match p {
            Profile::Local { local_path, .. } => {
                self.local_path = Input::new(local_path.clone());
            }
            Profile::Rest {
                rest_url,
                rest_user,
                rest_password,
                ..
            } => {
                self.rest_url = Input::new(rest_url.clone());
                self.rest_user = Input::new(rest_user.clone());
                self.rest_password = Input::new(rest_password.clone());
            }
            Profile::S3 {
                s3_endpoint,
                s3_bucket,
                s3_region,
                s3_root,
                s3_access_key,
                s3_secret_key,
                ..
            } => {
                self.s3_endpoint = Input::new(s3_endpoint.clone());
                self.s3_bucket = Input::new(s3_bucket.clone());
                self.s3_region = Input::new(s3_region.clone());
                self.s3_root = Input::new(s3_root.clone());
                self.s3_access_key = Input::new(s3_access_key.clone());
                self.s3_secret_key = Input::new(s3_secret_key.clone());
            }
        }
    }

    pub(crate) fn build_profile(&self) -> Profile {
        let password = self.password.value().to_string();
        match self.backend_kind {
            BackendKind::Local => Profile::Local {
                password,
                local_path: self.local_path.value().to_string(),
            },
            BackendKind::Rest => Profile::Rest {
                password,
                rest_url: self.rest_url.value().to_string(),
                rest_user: self.rest_user.value().to_string(),
                rest_password: self.rest_password.value().to_string(),
            },
            BackendKind::S3 => Profile::S3 {
                password,
                s3_endpoint: self.s3_endpoint.value().to_string(),
                s3_bucket: self.s3_bucket.value().to_string(),
                s3_region: if self.s3_region.value().is_empty() {
                    "us-east-1".into()
                } else {
                    self.s3_region.value().to_string()
                },
                s3_root: self.s3_root.value().to_string(),
                s3_access_key: self.s3_access_key.value().to_string(),
                s3_secret_key: self.s3_secret_key.value().to_string(),
            },
        }
    }

    fn cancel_from_first_backend_input(&mut self) {
        if self.editing_original_name.is_some() {
            self.enter_home();
        } else {
            self.screen = Screen::BackendChoice;
        }
    }

    pub(crate) fn commit_profile(&mut self) {
        let profile = self.build_profile();
        let name = self.new_profile_name.value().to_string();

        if self.editing_original_name.is_none() && self.config.has_profile(&name) {
            self.screen = Screen::Error(format!("A profile named '{name}' already exists."));
            return;
        }

        let restore = match self.editing_original_name.clone() {
            Some(original) => {
                // Rename during edit is not exposed in the current UI; the edit
                // flow skips the name screen. If a future screen lets the name
                // drift, this catches it before we silently drop the new value.
                debug_assert_eq!(
                    original, name,
                    "edit flow must not change the profile name; \
                     add rename handling (remove old key, collision-check, insert new) to commit_profile",
                );
                let old = self
                    .config
                    .profiles
                    .insert(original.clone(), profile)
                    .expect("editing target should exist");
                ProfileRollback::Restore(original, old)
            }
            None => {
                self.config.profiles.insert(name.clone(), profile);
                ProfileRollback::Remove(name)
            }
        };

        let Some(cipher) = self.cipher.as_ref() else {
            // Roll back the in-memory mutation so a missing cipher (which
            // shouldn't be reachable from Home) doesn't strand a profile.
            match restore {
                ProfileRollback::Restore(key, old) => {
                    self.config.profiles.insert(key, old);
                }
                ProfileRollback::Remove(key) => {
                    self.config.profiles.remove(&key);
                }
            }
            self.screen = Screen::Error("internal: no cipher available for save".into());
            return;
        };
        match config::save(&self.config, &self.paths, cipher) {
            Ok(()) => {
                self.enter_home();
            }
            Err(e) => {
                match restore {
                    ProfileRollback::Restore(key, old) => {
                        self.config.profiles.insert(key, old);
                    }
                    ProfileRollback::Remove(key) => {
                        self.config.profiles.remove(&key);
                    }
                }
                self.screen = Screen::Error(format!("Saving config failed: {e:#}"));
            }
        }
    }

    // Inner visible rows of the currently-rendered list/paragraph — one full
    // page's worth, used by PageDown/PageUp to advance the viewport.
    fn page_step(&self) -> usize {
        let h = self.list_area.map(|r| r.height).unwrap_or(0);
        // height - 2 borders - column header rows, with a floor of 1 row.
        h.saturating_sub(2)
            .saturating_sub(self.list_header_rows)
            .max(1) as usize
    }

    fn delete_preview_len(&self) -> usize {
        self.delete_root_listing
            .as_ref()
            .map(|p| p.entries.len() + usize::from(p.truncated))
            .unwrap_or(0)
    }

    // Indices into `self.snapshots` for rows that pass the current filter,
    // preserving the underlying time-desc order.
    pub(crate) fn visible_snapshot_indices(&self) -> Vec<usize> {
        match &self.snapshot_filter {
            None => (0..self.snapshots.len()).collect(),
            Some(f) => self
                .snapshots
                .iter()
                .enumerate()
                .filter(|(_, r)| f.matches(r))
                .map(|(i, _)| i)
                .collect(),
        }
    }

    fn enter_snapshots_from_filter(&mut self) {
        let visible = self.visible_snapshot_indices().len();
        self.list_state
            .select(if visible == 0 { None } else { Some(0) });
        self.screen = Screen::Snapshots;
    }

    fn open_filter_value_picker(&mut self, kind: FilterKind) {
        let values = distinct_values(&self.snapshots, kind);
        if values.is_empty() {
            return;
        }
        self.filter_values = values;
        self.filter_pending_kind = Some(kind);
        self.filter_picker_state = ListState::default();
        self.filter_picker_state.select(Some(0));
        self.screen = Screen::SnapshotFilterValue;
    }

    fn clear_delete_scratch(&mut self) {
        self.delete_target = None;
        self.delete_info = None;
        self.delete_show_json = false;
        self.delete_preview_state = TableState::default();
        self.delete_preview_limit = 50;
        self.delete_root_listing = None;
    }

    pub(crate) fn clear_tag_edit_scratch(&mut self) {
        self.tag_edit_target = None;
        self.tag_edit_pending = None;
        self.tag_edit_input = Input::default();
    }

    pub(crate) fn clear_compare_scratch(&mut self) {
        self.compare_first_id = None;
        self.compare_first_row_idx = None;
        self.compare_second_id = None;
        self.compare_only_related = true;
        self.compare_picker_state = TableState::default();
        self.compare_results = None;
        self.compare_results_state = TableState::default();
    }

    // Indices into `self.snapshots` for step 2 of the compare flow: start from
    // the active snapshot_filter, exclude the first-picked row, and (when
    // `compare_only_related` is true) restrict to rows sharing host + paths
    // with the first pick — restic's incremental parent chain is per
    // host+paths, so this is the practical "same lineage" proxy.
    pub(crate) fn compare_second_visible_indices(&self) -> Vec<usize> {
        let base = self.visible_snapshot_indices();
        let Some(first_idx) = self.compare_first_row_idx else {
            return base;
        };
        let Some(first) = self.snapshots.get(first_idx) else {
            return base;
        };
        let first_paths: std::collections::BTreeSet<&str> =
            first.paths.iter().map(String::as_str).collect();
        base.into_iter()
            .filter(|&i| i != first_idx)
            .filter(|&i| {
                if !self.compare_only_related {
                    return true;
                }
                let r = &self.snapshots[i];
                if r.host != first.host {
                    return false;
                }
                let other: std::collections::BTreeSet<&str> =
                    r.paths.iter().map(String::as_str).collect();
                other == first_paths
            })
            .collect()
    }

    // Stops a merge that is still running and waits for its worker: no write
    // is begun after the stop, one under way is waited for, and the worker
    // gives up its lock before it reports (`repo::merge_snapshots`).
    fn wind_down_merge(&mut self) {
        if let (Some(retries), Some(rx)) = (&self.merge_retries, &self.merge_rx) {
            retries.stop();
            // An error here is the worker gone without reporting.
            let _ = rx.recv();
        }
        self.clear_merge_worker();
    }

    // The merge worker has reported (or is gone).
    pub(crate) fn clear_merge_worker(&mut self) {
        self.merge_rx = None;
        self.merge_retries = None;
        self.merge_stop_requested = false;
        self.merge_started = None;
    }

    pub(crate) fn clear_merge_scratch(&mut self) {
        self.merge_first_id = None;
        self.merge_second_id = None;
        self.merge_picker_state = TableState::default();
    }

    // Indices into `self.snapshots` for step 2 of the merge flow: everything
    // the active filter shows except the snapshot `M` was pressed on. Unlike
    // the compare picker there is no "related only" narrowing — merging is
    // for snapshots of *different* paths as much as of the same one.
    pub(crate) fn merge_second_visible_indices(&self) -> Vec<usize> {
        let first = self.merge_first_id.as_deref();
        self.visible_snapshot_indices()
            .into_iter()
            .filter(|&i| Some(self.snapshots[i].id.as_str()) != first)
            .collect()
    }

    // The two snapshots of the pending merge, newer first, as the list knows
    // them. `self.snapshots` is sorted newest first, so the lower index is the
    // newer one — the one the merged snapshot takes its time and host from.
    pub(crate) fn merge_rows(&self) -> Option<(&SnapshotRow, &SnapshotRow)> {
        let index_of = |id: &Option<String>| {
            let id = id.as_deref()?;
            self.snapshots.iter().position(|s| s.id == id)
        };
        let (a, b) = (
            index_of(&self.merge_first_id)?,
            index_of(&self.merge_second_id)?,
        );
        Some((&self.snapshots[a.min(b)], &self.snapshots[a.max(b)]))
    }

    fn begin_delete_flow(&mut self, snapshot_id: String) {
        self.delete_target = Some(snapshot_id);
        self.delete_show_json = false;
        self.screen = Screen::SnapshotDeleteLoading;
    }

    fn go_up(&mut self) {
        // Any pending double-click pair belonged to the old frame; drop it.
        self.last_content_click = None;
        if self.browse_stack.len() > 1 {
            self.browse_stack.pop();
        } else {
            self.repo_session = None;
            self.browse_stack.clear();
            self.browse_snapshot_id.clear();
            self.pending_descend = None;
            self.pending_refresh_path = None;
            self.screen = Screen::Snapshots;
        }
    }

    // ──── Activation helpers ────────────────────────────────────────────
    // Each helper holds the body of one screen's "Enter" action so that the
    // keyboard handler and the mouse-click handler both go through the same
    // code path. The mouse handler updates the relevant selection first,
    // then calls the matching helper.

    fn activate_home_profile(&mut self) {
        if self.config.profiles.is_empty() {
            return;
        }
        let idx = self
            .profile_list_state
            .selected()
            .unwrap_or(0)
            .min(self.config.profiles.len() - 1);
        self.loading_index = idx;
        self.active_profile_name = self.config.name_at(idx).cloned();
        self.screen = Screen::Loading;
    }

    fn activate_selected_snapshot(&mut self) {
        let visible = self.visible_snapshot_indices();
        if let Some(pos) = self.list_state.selected()
            && let Some(&abs) = visible.get(pos)
            && let Some(s) = self.snapshots.get(abs)
        {
            self.browse_snapshot_id = s.id.clone();
            self.pending_refresh_path = None;
            self.screen = Screen::OpeningSnapshot;
        }
    }

    fn activate_compare_second(&mut self) {
        let visible = self.compare_second_visible_indices();
        if let Some(pos) = self.compare_picker_state.selected()
            && let Some(&abs) = visible.get(pos)
            && let Some(s) = self.snapshots.get(abs)
        {
            self.compare_second_id = Some(s.id.clone());
            self.screen = Screen::SnapshotCompareLoading;
        }
    }

    fn activate_merge_second(&mut self) {
        let visible = self.merge_second_visible_indices();
        if let Some(pos) = self.merge_picker_state.selected()
            && let Some(&abs) = visible.get(pos)
            && let Some(s) = self.snapshots.get(abs)
        {
            self.merge_second_id = Some(s.id.clone());
            self.screen = Screen::SnapshotMergeConfirm;
        }
    }

    fn activate_filter_dim(&mut self) {
        let entries = filter_dim_entries(self.snapshot_filter.is_some());
        let idx = self
            .filter_picker_state
            .selected()
            .unwrap_or(0)
            .min(entries.len().saturating_sub(1));
        match entries.get(idx) {
            Some(FilterDimEntry::Clear) => {
                self.snapshot_filter = None;
                self.enter_snapshots_from_filter();
            }
            Some(FilterDimEntry::Kind(k)) => {
                self.open_filter_value_picker(*k);
            }
            None => {}
        }
    }

    fn activate_filter_value(&mut self) {
        if let (Some(kind), Some(idx)) = (
            self.filter_pending_kind,
            self.filter_picker_state.selected(),
        ) && let Some(value) = self.filter_values.get(idx).cloned()
        {
            self.snapshot_filter = Some(match kind {
                FilterKind::Host => SnapshotFilter::Host(value),
                FilterKind::Tag => SnapshotFilter::Tag(value),
                FilterKind::Path => SnapshotFilter::Path(value),
            });
            self.filter_pending_kind = None;
            self.enter_snapshots_from_filter();
        }
    }

    fn activate_snapshot_content(&mut self) {
        let Some(f) = self.browse_stack.last() else {
            return;
        };
        let Some(idx) = f.table_state.selected() else {
            return;
        };
        let Some(row) = f.items.get(idx) else {
            return;
        };
        match row.kind {
            ContentKind::Parent => self.go_up(),
            ContentKind::Dir => {
                if let Some(subtree) = row.subtree {
                    // Descending — drop any pending double-click pair so the
                    // new frame can't inherit a stale match.
                    self.last_content_click = None;
                    self.pending_descend = Some((subtree, row.name.clone()));
                    self.screen = Screen::LoadingDir;
                }
            }
            // Enter on a file (or symlink/other) opens its details screen.
            ContentKind::File | ContentKind::Symlink | ContentKind::Other => {
                self.open_selected_file_details();
            }
        }
    }

    fn open_selected_file_details(&mut self) {
        let Some(f) = self.browse_stack.last() else {
            return;
        };
        let Some(idx) = f.table_state.selected() else {
            return;
        };
        let Some(row) = f.items.get(idx) else {
            return;
        };
        if !matches!(
            row.kind,
            ContentKind::File | ContentKind::Symlink | ContentKind::Other
        ) {
            return;
        }
        let dir_path = self
            .browse_stack
            .iter()
            .skip(1)
            .map(|fr| fr.name.as_str())
            .collect::<Vec<_>>()
            .join("/");
        let full_path = if dir_path.is_empty() {
            format!("/{}", row.name)
        } else {
            format!("/{}/{}", dir_path, row.name)
        };
        self.share_target = Some(ShareTarget {
            snap_id: self.browse_snapshot_id.clone(),
            tree_id: f.tree_id,
            name: row.name.clone(),
            display_path: full_path.clone(),
        });
        self.pending_file_lookup = Some((f.tree_id, row.name.clone(), full_path));
        self.file_details_scroll = 0;
        self.screen = Screen::LoadingFileDetails;
    }

    // Tear down any running share server and clear all share-related state.
    // Called when leaving FileDetails (back to SnapshotContents) and on app
    // exit — the share server is bound to the lifetime of viewing one file.
    pub(crate) fn stop_share(&mut self) {
        self.stop_share_keep_target();
        self.share_target = None;
    }

    // Stop the server and drop the minted URL but keep `share_target` so
    // re-entering the share dialog from FileDetails still has the file
    // info it needs. Used when leaving the share dialog back to file
    // details.
    fn stop_share_keep_target(&mut self) {
        if let Some(h) = self.share_handle.take() {
            h.stop();
        }
        self.share_url = None;
        self.share_short_url = None;
        self.share_exp_unix = None;
        self.share_error = None;
    }

    // Start the share server for the currently-loaded file. Called when
    // entering the Share screen via `d` on FileDetails. No-op if a server
    // is already running (shouldn't happen — we stop on every Esc — but
    // defensive). Surfaces start errors inline on the Share screen.
    fn start_share_server(&mut self) {
        if self.share_handle.is_some() {
            return;
        }
        let Some(target) = self.share_target.clone() else {
            self.share_error = Some("No file selected to share.".into());
            return;
        };
        let Some((_, profile)) = self.config.profile_at(self.loading_index) else {
            self.share_error = Some("Selected profile no longer exists.".into());
            return;
        };
        let profile = profile.clone();
        let key = match self.cipher.as_ref() {
            Some(c) => passphrase::derive_share_signing_key(c.key()),
            None => {
                self.share_error = Some("internal: cipher not available".into());
                return;
            }
        };
        let port = self.server_port;
        match share::start(port, profile, key, target, SHARE_TTL) {
            Ok(h) => {
                self.share_url = Some(h.url.clone());
                self.share_short_url = Some(h.short_url.clone());
                self.share_exp_unix = Some(h.exp_unix);
                self.share_error = None;
                self.share_handle = Some(h);
            }
            Err(e) => {
                self.share_error = Some(format!("{e:#}"));
            }
        }
    }

    // Open the share screen, remembering which list Esc goes back to.
    pub(crate) fn open_smb_screen(&mut self, from: SmbReturn) {
        self.smb_return = from;
        self.smb_scroll = 0;
        self.screen = Screen::SmbShare;
    }

    fn scroll_smb(&mut self, delta: i32) {
        let target = i64::from(self.smb_scroll) + i64::from(delta);
        self.smb_scroll = target.clamp(0, i64::from(self.smb_scroll_max)) as u16;
    }

    // Esc on the share screen. The server keeps running; only what the
    // screen was saying about the last attempt is dropped.
    fn leave_smb_screen(&mut self) {
        self.smb_error = None;
        self.smb_unshared = None;
        self.smb_pending = None;
        match self.smb_return {
            SmbReturn::Home => self.enter_home(),
            SmbReturn::Snapshots => self.screen = Screen::Snapshots,
        }
    }

    // Turn the server off: stop it, release the shared snapshot's lock, and
    // forget the password, which belonged to this run of the server.
    pub(crate) fn disable_smb_server(&mut self) {
        if let Some(server) = self.smb_server.take() {
            server.stop();
        }
        self.smb_password = None;
        self.smb_error = None;
        self.smb_unshared = None;
        self.smb_pending = None;
    }

    // Stop the server because a background check says it must, and say why —
    // on the share screen, and in the footer of whatever screen is up, since
    // the server runs while the user is elsewhere.
    fn stop_smb_server_with(&mut self, why: String) {
        if let Some(server) = self.smb_server.take() {
            server.stop();
        }
        self.smb_password = None;
        self.smb_pending = None;
        self.smb_error = Some(why);
        self.smb_unshared = None;
        self.notice = Some("The SMB server stopped — m for why.".into());
    }

    // The shared snapshot as the snapshot list knows it: which profile's list,
    // and the full id.
    pub(crate) fn smb_shared(&self) -> Option<&smb::SnapshotSummary> {
        self.smb_server.as_ref()?.shared()
    }

    // The shared snapshot, if it is in the repository whose list is open —
    // matched by repository id, so a renamed profile or a second profile for
    // the same repository still counts. Its lock is restic's non-exclusive
    // one, which every exclusive operation on that repository — delete, tag
    // edit, prune — would trip over.
    pub(crate) fn smb_shared_here(&self) -> Option<&smb::SnapshotSummary> {
        let here = self.snapshots_repository_id.as_deref()?;
        self.smb_shared().filter(|s| s.repository_id == here)
    }

    // What an exclusive operation on the open profile says instead of tripping
    // over the share's own lock. Worded to avoid restic's lock-error phrases:
    // `u` (remove stale locks) cannot help with a lock this process holds.
    fn smb_blocks(what: &str, short_id: &str) -> String {
        format!(
            "Snapshot {short_id} of this repository is shared over SMB, and while it is \
             shared wrustic holds restic's non-exclusive lock on the repository, which \
             {what} cannot run alongside.\n\nTake it out of the share first: s on that \
             snapshot, or x on the SMB share screen (m)."
        )
    }

    // `s` on the snapshot list: take the selected snapshot out of the share if
    // it is the one shared, otherwise put it in, replacing whatever was shared
    // — turning the server on first if it is off.
    fn toggle_selected_snapshot_share(&mut self) {
        let Some(id) = self.selected_snapshot_id() else {
            return;
        };
        if let Some(short) = self
            .smb_shared_here()
            .filter(|s| s.id == id)
            .map(|s| s.short_id.clone())
        {
            if let Some(server) = self.smb_server.as_mut() {
                server.unshare();
            }
            self.notice = Some(format!(
                "Took snapshot {short} out of the SMB share; the server keeps running."
            ));
            return;
        }
        let (Some(profile_name), Some((_, profile))) = (
            self.active_profile_name.clone(),
            self.config.profile_at(self.loading_index),
        ) else {
            return;
        };
        let starting = self.smb_server.is_none();
        self.smb_pending = Some(PendingShare {
            profile_name,
            profile: profile.clone(),
            snapshot_id: id,
            show_share_screen: starting,
        });
        self.smb_error = None;
        self.smb_return = SmbReturn::Snapshots;
        self.screen = if starting {
            Screen::SmbStarting
        } else {
            Screen::SmbLoading
        };
    }

    // Enforces the server's stop conditions wherever the user is: the server
    // runs across screens, so the main loop calls this on every pass and wakes
    // at least once a second while the server is on.
    //
    // - Too many refused logons: the server has already stopped accepting
    //   logons, so a share that silently refuses everyone is all that is left.
    // - The packet tunnel fronting it went away: nothing reaches it any more.
    // - restic's refreshability rule: a repository lock that went 22.5 minutes
    //   without a successful refresh may be removed as stale by any other
    //   process, after which a prune could delete data a mounted client is
    //   reading. Only the snapshot has to go for that; the README stays.
    /// Whether it changed anything on screen.
    pub(crate) fn poll_smb(&mut self) -> bool {
        let Some(server) = self.smb_server.as_mut() else {
            return false;
        };
        if server.logon_limit_reached() {
            let attempts = server.failed_logons();
            self.stop_smb_server_with(format!(
                "The server stopped: {attempts} logons were refused with no successful \
                 one in between. A client replaying a password saved from an earlier run \
                 looks exactly like this — the share password is new every time the \
                 server is turned on — so clear the saved credential (Windows: cmdkey \
                 /delete:<server>) before turning it on again with o."
            ));
            return true;
        }
        if let Some(reason) = server.tun_stopped() {
            self.stop_smb_server_with(format!(
                "The server stopped: the packet tunnel went away ({reason})."
            ));
            return true;
        }
        if server.lock_poisoned() {
            let short = server
                .shared()
                .map(|s| s.short_id.clone())
                .unwrap_or_default();
            server.unshare();
            self.smb_unshared = Some(format!(
                "Snapshot {short} was taken out of the share: the repository lock could \
                 not be refreshed for over 22 minutes (backend unreachable?), so other \
                 restic processes may treat it as stale and remove it. The server keeps \
                 running; share the snapshot again once the repository is reachable."
            ));
            self.notice = Some(format!(
                "Snapshot {short} was taken out of the SMB share — m for why."
            ));
            return true;
        }
        false
    }

    // Turn the server on. Called from the main loop once the "starting" screen
    // has been drawn: binding the tun transport creates a network adapter,
    // which takes long enough to want a frame on screen first. Continues into
    // sharing the pending snapshot, when `s` is what turned it on.
    //
    // Errors land inline on the share screen rather than the global Error
    // screen, so a port clash leaves the user somewhere they can retry from.
    pub(crate) fn start_smb_server(&mut self) {
        if self.smb_server.is_none() {
            let password = smb::random_password();
            let credentials = smb::Credentials {
                user: smb::DEFAULT_SHARE_USER.to_string(),
                password: password.clone(),
            };
            // A fixed port (--smb-port), not an ephemeral one: a mount, an
            // fstab line or a saved Windows drive mapping has to keep pointing
            // somewhere across runs. The cost is that a second wrustic, or a
            // manual test harness, collides here — which surfaces as an inline
            // "address already in use".
            let port = self.smb.port;
            // With --smb-tun the share is fronted by a private tun adapter on
            // port 445, and `port` becomes the ephemeral loopback socket behind
            // it — which nothing outside this process ever connects to.
            #[cfg(all(windows, feature = "smb-tun"))]
            let bind = if self.smb.tun {
                smb::Bind::Tun(smb::TunConfig {
                    port: smb::STANDARD_SMB_PORT,
                    addrs: self.smb.tun_addrs,
                })
            } else {
                smb::Bind::Loopback
            };
            #[cfg(not(all(windows, feature = "smb-tun")))]
            let bind = smb::Bind::Loopback;
            match smb::ShareServer::start(port, bind, credentials) {
                Ok(server) => {
                    self.smb_server = Some(server);
                    self.smb_password = Some(password);
                    self.smb_error = None;
                }
                Err(e) => {
                    self.smb_pending = None;
                    self.smb_error = Some(smb_start_error(e, port));
                    self.smb_scroll = 0;
                    self.screen = Screen::SmbShare;
                    return;
                }
            }
        }
        if self.smb_pending.is_some() {
            self.screen = Screen::SmbLoading;
        } else {
            self.smb_scroll = 0;
            self.screen = Screen::SmbShare;
        }
    }

    // Put `smb_pending` into the share. Called from the main loop once the
    // "loading" screen has been drawn, because opening the repository reads
    // the full index — seconds on a large remote repository — and doing that
    // inside the key handler would freeze the TUI with no explanation.
    //
    // On success the user goes back to the snapshot list, with the footer
    // saying what changed — or to the share screen, when sharing also turned
    // the server on and the password and mount commands are new. A failure
    // shows on the share screen, keeping the pending snapshot so a lock
    // failure can be unlocked and retried with `u`; whatever was shared before
    // stays shared.
    pub(crate) fn load_pending_share(&mut self) {
        let Some(pending) = self.smb_pending.clone() else {
            self.screen = Screen::SmbShare;
            return;
        };
        let Some(server) = self.smb_server.as_mut() else {
            self.smb_pending = None;
            self.smb_error =
                Some("The SMB server is off; turn it on with o and share again.".into());
            self.screen = Screen::SmbShare;
            return;
        };
        match server.share_snapshot(
            &pending.profile_name,
            &pending.profile,
            &pending.snapshot_id,
        ) {
            Ok(()) => {
                self.smb_pending = None;
                self.smb_error = None;
                self.smb_unshared = None;
                if pending.show_share_screen {
                    self.smb_scroll = 0;
                    self.screen = Screen::SmbShare;
                } else {
                    let short = server
                        .shared()
                        .map(|s| s.short_id.clone())
                        .unwrap_or_default();
                    self.notice = Some(format!(
                        "Sharing snapshot {short} in the SMB share, in folder {short} — m for details."
                    ));
                    self.screen = Screen::Snapshots;
                }
            }
            Err(e) => {
                self.smb_error = Some(format!("Sharing snapshot failed: {e:#}"));
                self.smb_scroll = 0;
                self.screen = Screen::SmbShare;
            }
        }
    }

    // The snapshot currently selected in the (possibly filtered) list.
    fn selected_snapshot_id(&self) -> Option<String> {
        Some(self.selected_snapshot()?.id.clone())
    }

    pub(crate) fn selected_snapshot(&self) -> Option<&crate::repo::SnapshotRow> {
        let visible = self.visible_snapshot_indices();
        let pos = self.list_state.selected()?;
        let abs = *visible.get(pos)?;
        self.snapshots.get(abs)
    }

    /// Put `text` on the clipboard and say so in the footer.
    fn copy(&mut self, what: &str, text: &str) {
        self.notice = Some(match self.clipboard.copy(text) {
            Ok(crate::clipboard::Copied::Native) => format!("copied {what} to the clipboard"),
            Ok(crate::clipboard::Copied::Terminal) => format!(
                "sent {what} to the terminal's clipboard (OSC 52) — only lands if the \
                 terminal allows clipboard access"
            ),
            Err(e) => format!("could not copy {what}: {e}"),
        });
    }

    /// The text field a key or paste goes to on the current screen, if any.
    /// Mirrors the field routing in [`Self::handle_key`].
    fn focused_input(&mut self) -> Option<&mut Input> {
        Some(match self.screen {
            Screen::PassphraseInstancePrompt => &mut self.passphrase_instance_input,
            Screen::PassphraseSetup => match self.field_focus {
                0 => &mut self.passphrase_input,
                1 => &mut self.passphrase_confirm,
                _ => return None,
            },
            Screen::PassphraseUnlock if self.keychain_enabled() && self.field_focus != 0 => {
                return None;
            }
            Screen::PassphraseUnlock => &mut self.passphrase_input,
            Screen::SnapshotTagEdit => &mut self.tag_edit_input,
            Screen::CreateProfileName => &mut self.new_profile_name,
            Screen::LocalPath => &mut self.local_path,
            Screen::RestConfig => match self.field_focus {
                0 => &mut self.rest_url,
                1 => &mut self.rest_user,
                _ => &mut self.rest_password,
            },
            Screen::S3Location => match self.field_focus {
                0 => &mut self.s3_endpoint,
                1 => &mut self.s3_bucket,
                2 => &mut self.s3_region,
                _ => &mut self.s3_root,
            },
            Screen::S3Credentials => match self.field_focus {
                0 => &mut self.s3_access_key,
                _ => &mut self.s3_secret_key,
            },
            Screen::Password => &mut self.password,
            _ => return None,
        })
    }

    /// A paste: the whole text arrives as one event instead of as keystrokes,
    /// so it can never fire a screen's hotkeys or submit a form with an
    /// embedded newline. It goes into the focused field at the cursor with
    /// control characters (line breaks, tabs) dropped — every field is a
    /// single line — and is ignored where no field has focus.
    pub(crate) fn handle_paste(&mut self, text: &str) {
        self.notice = None;
        if self.help_overlay || self.snapshot_info_overlay {
            return;
        }
        if let Some(input) = self.focused_input() {
            // One splice, not an InsertChar per character: each of those
            // rescans and shifts the whole value, so a large accidental paste
            // would stall the event loop for seconds.
            let pasted: String = text.chars().filter(|c| !c.is_control()).collect();
            let cursor = input.cursor();
            let value = input.value();
            let at = value
                .char_indices()
                .nth(cursor)
                .map_or(value.len(), |(i, _)| i);
            let spliced = format!("{}{pasted}{}", &value[..at], &value[at..]);
            *input = Input::new(spliced).with_cursor(cursor + pasted.chars().count());
        }
    }

    fn activate_backend(&mut self) {
        let idx = self
            .backend_list
            .selected()
            .unwrap_or(0)
            .min(BACKEND_ORDER.len() - 1);
        self.backend_kind = BACKEND_ORDER[idx];
        self.field_focus = 0;
        self.screen = match self.backend_kind {
            BackendKind::Local => Screen::LocalPath,
            BackendKind::Rest => Screen::RestConfig,
            BackendKind::S3 => Screen::S3Location,
        };
    }

    pub(crate) fn handle_key(&mut self, key: KeyEvent) {
        self.notice = None;
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }

        // The `?` overlay is modal: while it is up the next key only dismisses
        // it. Otherwise a key pressed to close the help would also act on the
        // screen behind it — `d` would open a delete confirmation the user
        // never asked for.
        if self.help_overlay {
            self.help_overlay = false;
            return;
        }
        // The `i` snapshot-details overlay is modal for the same reason.
        if self.snapshot_info_overlay {
            self.snapshot_info_overlay = false;
            return;
        }
        if key.code == KeyCode::Char('?') && crate::ui::help_rows(&self.screen).is_some() {
            self.help_overlay = true;
            return;
        }

        match &self.screen {
            Screen::PassphraseInstancePrompt => match key.code {
                KeyCode::Enter => self.submit_passphrase_instance(),
                KeyCode::Esc => {
                    self.quit = true;
                }
                _ => {
                    self.passphrase_instance_input
                        .handle_event(&Event::Key(key));
                }
            },

            Screen::PassphraseSetup => {
                let n: usize = if self.keychain_enabled() { 3 } else { 2 };
                match key.code {
                    KeyCode::Tab | KeyCode::Down => {
                        self.field_focus = (self.field_focus + 1) % n;
                    }
                    KeyCode::BackTab | KeyCode::Up => {
                        self.field_focus = (self.field_focus + n - 1) % n;
                    }
                    KeyCode::Char(' ') if self.keychain_enabled() && self.field_focus == 2 => {
                        self.save_to_keychain = !self.save_to_keychain;
                    }
                    KeyCode::Enter => {
                        if self.keychain_enabled() && self.field_focus == 2 {
                            self.save_to_keychain = !self.save_to_keychain;
                        } else {
                            self.submit_passphrase_setup();
                        }
                    }
                    KeyCode::Esc => {
                        self.passphrase_input = Input::default();
                        self.passphrase_confirm = Input::default();
                        self.passphrase_error = None;
                        self.field_focus = 0;
                        self.screen = Screen::PassphraseInstancePrompt;
                    }
                    _ => {
                        if self.field_focus < 2 {
                            let buf: &mut Input = match self.field_focus {
                                0 => &mut self.passphrase_input,
                                _ => &mut self.passphrase_confirm,
                            };
                            buf.handle_event(&Event::Key(key));
                        }
                    }
                }
            }

            Screen::PassphraseUnlock => {
                if self.keychain_enabled() {
                    let n: usize = 2;
                    match key.code {
                        KeyCode::Tab | KeyCode::Down => {
                            self.field_focus = (self.field_focus + 1) % n;
                        }
                        KeyCode::BackTab | KeyCode::Up => {
                            self.field_focus = (self.field_focus + n - 1) % n;
                        }
                        KeyCode::Char(' ') if self.field_focus == 1 => {
                            self.save_to_keychain = !self.save_to_keychain;
                        }
                        KeyCode::Enter => {
                            if self.field_focus == 1 {
                                self.save_to_keychain = !self.save_to_keychain;
                            } else {
                                self.submit_passphrase_unlock();
                            }
                        }
                        KeyCode::Esc => {
                            self.quit = true;
                        }
                        _ => {
                            if self.field_focus == 0 {
                                self.passphrase_input.handle_event(&Event::Key(key));
                            }
                        }
                    }
                } else {
                    match key.code {
                        KeyCode::Enter => self.submit_passphrase_unlock(),
                        KeyCode::Esc => {
                            self.quit = true;
                        }
                        _ => {
                            self.passphrase_input.handle_event(&Event::Key(key));
                        }
                    }
                }
            }

            Screen::PassphraseDerivingKey => {}

            Screen::AuthMethodChoice => match key.code {
                KeyCode::Down => self.auth_method_list.select_next(),
                KeyCode::Up => self.auth_method_list.select_previous(),
                KeyCode::Enter => self.activate_auth_method(),
                KeyCode::Esc => {
                    if self.passphrase_phase == Some(PassphrasePhase::Setup) {
                        self.screen = Screen::PassphraseInstancePrompt;
                    } else {
                        self.quit = true;
                    }
                }
                _ => {}
            },

            Screen::Home => match key.code {
                KeyCode::Down => self.profile_list_state.select_next(),
                KeyCode::Up => self.profile_list_state.select_previous(),
                KeyCode::PageDown => {
                    let step = self.page_step();
                    page_select(
                        &mut self.profile_list_state,
                        self.config.profiles.len(),
                        true,
                        step,
                    );
                }
                KeyCode::PageUp => {
                    let step = self.page_step();
                    page_select(
                        &mut self.profile_list_state,
                        self.config.profiles.len(),
                        false,
                        step,
                    );
                }
                KeyCode::Esc | KeyCode::Char('q') => self.quit = true,
                KeyCode::Char('n') => {
                    self.clear_creation_scratch();
                    self.screen = Screen::CreateProfileName;
                }
                KeyCode::Char('m') => self.open_smb_screen(SmbReturn::Home),
                KeyCode::Enter if !self.config.profiles.is_empty() => self.activate_home_profile(),
                KeyCode::Char('e') if !self.config.profiles.is_empty() => {
                    let idx = self
                        .profile_list_state
                        .selected()
                        .unwrap_or(0)
                        .min(self.config.profiles.len() - 1);
                    self.load_profile_into_scratch(idx);
                    self.editing_original_name = Some(self.new_profile_name.value().to_string());
                    self.field_focus = 0;
                    self.screen = match self.backend_kind {
                        BackendKind::Local => Screen::LocalPath,
                        BackendKind::Rest => Screen::RestConfig,
                        BackendKind::S3 => Screen::S3Location,
                    };
                }
                KeyCode::Char('d') if !self.config.profiles.is_empty() => {
                    let idx = self
                        .profile_list_state
                        .selected()
                        .unwrap_or(0)
                        .min(self.config.profiles.len() - 1);
                    self.pending_delete = Some(idx);
                    self.screen = Screen::ConfirmDelete;
                }
                _ => {}
            },

            Screen::Snapshots => match key.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    self.snapshots.clear();
                    self.snapshot_filter = None;
                    self.enter_home();
                }
                KeyCode::Down => self.list_state.select_next(),
                KeyCode::Up => self.list_state.select_previous(),
                KeyCode::Home | KeyCode::Char('g') => self.list_state.select(Some(0)),
                KeyCode::End | KeyCode::Char('G') => {
                    let visible = self.visible_snapshot_indices();
                    if !visible.is_empty() {
                        self.list_state.select(Some(visible.len() - 1));
                    }
                }
                KeyCode::PageDown => {
                    let step = self.page_step();
                    let len = self.visible_snapshot_indices().len();
                    page_select(&mut self.list_state, len, true, step);
                }
                KeyCode::PageUp => {
                    let step = self.page_step();
                    let len = self.visible_snapshot_indices().len();
                    page_select(&mut self.list_state, len, false, step);
                }
                KeyCode::Enter => self.activate_selected_snapshot(),
                KeyCode::Char('r') => {
                    self.snapshots.clear();
                    self.snapshot_filter = None;
                    self.screen = Screen::Loading;
                }
                KeyCode::Char('f') => {
                    self.filter_picker_state = ListState::default();
                    self.filter_picker_state.select(Some(0));
                    self.filter_pending_kind = None;
                    self.screen = Screen::SnapshotFilterDim;
                }
                // Delete, prune and tag edits all need restic's exclusive lock,
                // which this process's own SMB share would refuse them. Said up
                // front rather than as a lock error offering `u`, which cannot
                // remove a lock that is live.
                KeyCode::Char(c @ ('d' | 'p' | 't')) if self.smb_shared_here().is_some() => {
                    let short = self
                        .smb_shared_here()
                        .map(|s| s.short_id.clone())
                        .unwrap_or_default();
                    self.screen = match c {
                        'd' => Screen::SnapshotDeleteError(Self::smb_blocks(
                            "deleting a snapshot",
                            &short,
                        )),
                        'p' => Screen::PruneError(Self::smb_blocks("prune", &short)),
                        _ => Screen::SnapshotTagError(Self::smb_blocks("editing tags", &short)),
                    };
                }
                KeyCode::Char('d') => {
                    let visible = self.visible_snapshot_indices();
                    if let Some(pos) = self.list_state.selected()
                        && let Some(&abs) = visible.get(pos)
                        && let Some(s) = self.snapshots.get(abs)
                    {
                        let id = s.id.clone();
                        self.begin_delete_flow(id);
                    }
                }
                KeyCode::Char('p') => {
                    self.screen = Screen::PruneConfirm;
                }
                KeyCode::Char('t') => {
                    if let Some((id, tags)) = self
                        .selected_snapshot()
                        .map(|s| (s.id.clone(), s.tags.join(",")))
                    {
                        self.tag_edit_target = Some(id);
                        self.tag_edit_pending = None;
                        self.tag_edit_input = Input::new(tags);
                        self.screen = Screen::SnapshotTagEdit;
                    }
                }
                KeyCode::Char('i') => {
                    if self.selected_snapshot().is_some() {
                        self.snapshot_info_overlay = true;
                    }
                }
                KeyCode::Char('y') => {
                    if let Some(id) = self.selected_snapshot_id() {
                        self.copy("the snapshot ID", &id);
                    }
                }
                KeyCode::Char('s') => self.toggle_selected_snapshot_share(),
                KeyCode::Char('m') => self.open_smb_screen(SmbReturn::Snapshots),
                KeyCode::Char('c') => {
                    let visible = self.visible_snapshot_indices();
                    if visible.len() < 2 {
                        return;
                    }
                    self.clear_compare_scratch();
                    let pos = self
                        .list_state
                        .selected()
                        .unwrap_or(0)
                        .min(visible.len() - 1);
                    let abs = visible[pos];
                    let s = &self.snapshots[abs];
                    self.compare_first_id = Some(s.id.clone());
                    self.compare_first_row_idx = Some(abs);
                    self.compare_only_related = true;
                    self.compare_picker_state = TableState::default();
                    if !self.compare_second_visible_indices().is_empty() {
                        self.compare_picker_state.select(Some(0));
                    }
                    self.screen = Screen::SnapshotCompareSecond;
                }
                // No SMB-share guard, unlike d/t/p above: a merge only adds
                // files, so it takes restic's non-exclusive lock — the same
                // one the share holds.
                KeyCode::Char('M') => {
                    let Some(id) = self.selected_snapshot_id() else {
                        return;
                    };
                    self.clear_merge_scratch();
                    self.merge_first_id = Some(id);
                    if self.merge_second_visible_indices().is_empty() {
                        self.clear_merge_scratch();
                        return;
                    }
                    self.merge_picker_state.select(Some(0));
                    self.screen = Screen::SnapshotMergeSecond;
                }
                _ => {}
            },

            Screen::SnapshotMergeSecond => match key.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    self.clear_merge_scratch();
                    self.screen = Screen::Snapshots;
                }
                KeyCode::Down => self.merge_picker_state.select_next(),
                KeyCode::Up => self.merge_picker_state.select_previous(),
                KeyCode::Home | KeyCode::Char('g') => {
                    self.merge_picker_state.select(Some(0));
                }
                KeyCode::End | KeyCode::Char('G') => {
                    let visible = self.merge_second_visible_indices();
                    if !visible.is_empty() {
                        self.merge_picker_state.select(Some(visible.len() - 1));
                    }
                }
                KeyCode::PageDown => {
                    let step = self.page_step();
                    let len = self.merge_second_visible_indices().len();
                    page_select(&mut self.merge_picker_state, len, true, step);
                }
                KeyCode::PageUp => {
                    let step = self.page_step();
                    let len = self.merge_second_visible_indices().len();
                    page_select(&mut self.merge_picker_state, len, false, step);
                }
                KeyCode::Enter => self.activate_merge_second(),
                _ => {}
            },

            Screen::SnapshotMergeConfirm => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    self.screen = Screen::SnapshotMerging;
                }
                // Back to the picker, cursor where it was: the first snapshot
                // is still the one wanted, only the second was mispicked.
                KeyCode::Backspace => {
                    self.merge_second_id = None;
                    self.screen = Screen::SnapshotMergeSecond;
                }
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('n') | KeyCode::Char('N') => {
                    self.clear_merge_scratch();
                    self.screen = Screen::Snapshots;
                }
                _ => {}
            },

            Screen::SnapshotMergeError(msg) => {
                // Mirrors SnapshotTagError: `u` is only wired up for lock
                // failures; anything else just dismisses.
                let offer_unlock = crate::lock::is_lock_error(msg);
                if offer_unlock && matches!(key.code, KeyCode::Char('u') | KeyCode::Char('U')) {
                    self.unlock_return = UnlockReturn::Merge;
                    self.screen = Screen::Unlocking;
                } else {
                    self.clear_merge_scratch();
                    self.screen = Screen::Snapshots;
                }
            }

            Screen::SnapshotCompareSecond => match key.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    self.clear_compare_scratch();
                    self.screen = Screen::Snapshots;
                }
                KeyCode::Down => self.compare_picker_state.select_next(),
                KeyCode::Up => self.compare_picker_state.select_previous(),
                KeyCode::Home | KeyCode::Char('g') => {
                    self.compare_picker_state.select(Some(0));
                }
                KeyCode::End | KeyCode::Char('G') => {
                    let visible = self.compare_second_visible_indices();
                    if !visible.is_empty() {
                        self.compare_picker_state.select(Some(visible.len() - 1));
                    }
                }
                KeyCode::PageDown => {
                    let step = self.page_step();
                    let len = self.compare_second_visible_indices().len();
                    page_select(&mut self.compare_picker_state, len, true, step);
                }
                KeyCode::PageUp => {
                    let step = self.page_step();
                    let len = self.compare_second_visible_indices().len();
                    page_select(&mut self.compare_picker_state, len, false, step);
                }
                KeyCode::Char('a') => {
                    self.compare_only_related = !self.compare_only_related;
                    // Selection index meaning changes with the toggle; reset
                    // to the top to avoid pointing at a row that fell out of
                    // (or wasn't in) the new set.
                    let visible = self.compare_second_visible_indices();
                    self.compare_picker_state = TableState::default();
                    if !visible.is_empty() {
                        self.compare_picker_state.select(Some(0));
                    }
                }
                KeyCode::Enter => self.activate_compare_second(),
                _ => {}
            },

            Screen::SnapshotCompareResults => match key.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    self.clear_compare_scratch();
                    self.screen = Screen::Snapshots;
                }
                KeyCode::Down => self.compare_results_state.select_next(),
                KeyCode::Up => self.compare_results_state.select_previous(),
                KeyCode::Home | KeyCode::Char('g') => {
                    self.compare_results_state.select(Some(0));
                }
                KeyCode::End | KeyCode::Char('G') => {
                    if let Some((_, changes)) = &self.compare_results
                        && !changes.is_empty()
                    {
                        self.compare_results_state.select(Some(changes.len() - 1));
                    }
                }
                KeyCode::PageDown => {
                    let step = self.page_step();
                    let len = self
                        .compare_results
                        .as_ref()
                        .map(|(_, c)| c.len())
                        .unwrap_or(0);
                    page_select(&mut self.compare_results_state, len, true, step);
                }
                KeyCode::PageUp => {
                    let step = self.page_step();
                    let len = self
                        .compare_results
                        .as_ref()
                        .map(|(_, c)| c.len())
                        .unwrap_or(0);
                    page_select(&mut self.compare_results_state, len, false, step);
                }
                _ => {}
            },

            Screen::PruneConfirm => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    self.screen = Screen::PruneRunning;
                }
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('n') | KeyCode::Char('N') => {
                    self.screen = Screen::Snapshots;
                }
                _ => {}
            },

            // Keys on the running screen are handled by the main loop's event
            // drain, not here: Ctrl+C interrupts the restic child (safe —
            // restic never removes data still in use, and an interrupted
            // prune leaves the remaining work for the next run); everything
            // else is swallowed until the worker reports.
            Screen::PruneRunning => {}

            Screen::PruneDone(report) => match key.code {
                KeyCode::Down => self.prune_scroll = self.prune_scroll.saturating_add(1),
                KeyCode::Up => self.prune_scroll = self.prune_scroll.saturating_sub(1),
                KeyCode::PageDown => {
                    let step = self.page_step() as u16;
                    self.prune_scroll = self.prune_scroll.saturating_add(step.max(1));
                }
                KeyCode::PageUp => {
                    let step = self.page_step() as u16;
                    self.prune_scroll = self.prune_scroll.saturating_sub(step.max(1));
                }
                KeyCode::Home | KeyCode::Char('g') => self.prune_scroll = 0,
                KeyCode::End | KeyCode::Char('G') => {
                    self.prune_scroll = (report.lines().count() as u16).saturating_sub(1);
                }
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter => {
                    self.prune_scroll = 0;
                    self.screen = Screen::Snapshots;
                }
                _ => {}
            },

            // Unlike SnapshotDeleteError there is no `u` offer here: the
            // prune flow already ran restic's own stale-lock removal before
            // spawning (restic::run_unsticking_locks), so a surviving lock
            // error means a *live* holder that unlocking must not touch.
            Screen::PruneError(_) => {
                self.screen = Screen::Snapshots;
            }

            Screen::SnapshotFilterDim => match key.code {
                KeyCode::Down => self.filter_picker_state.select_next(),
                KeyCode::Up => self.filter_picker_state.select_previous(),
                KeyCode::PageDown => {
                    let step = self.page_step();
                    let len = filter_dim_entries(self.snapshot_filter.is_some()).len();
                    page_select(&mut self.filter_picker_state, len, true, step);
                }
                KeyCode::PageUp => {
                    let step = self.page_step();
                    let len = filter_dim_entries(self.snapshot_filter.is_some()).len();
                    page_select(&mut self.filter_picker_state, len, false, step);
                }
                KeyCode::Esc | KeyCode::Char('q') => self.screen = Screen::Snapshots,
                KeyCode::Enter => self.activate_filter_dim(),
                _ => {}
            },

            Screen::SnapshotFilterValue => match key.code {
                KeyCode::Down => self.filter_picker_state.select_next(),
                KeyCode::Up => self.filter_picker_state.select_previous(),
                KeyCode::Home | KeyCode::Char('g') => self.filter_picker_state.select(Some(0)),
                KeyCode::End | KeyCode::Char('G') => {
                    if !self.filter_values.is_empty() {
                        self.filter_picker_state
                            .select(Some(self.filter_values.len() - 1));
                    }
                }
                KeyCode::PageDown => {
                    let step = self.page_step();
                    let len = self.filter_values.len();
                    page_select(&mut self.filter_picker_state, len, true, step);
                }
                KeyCode::PageUp => {
                    let step = self.page_step();
                    let len = self.filter_values.len();
                    page_select(&mut self.filter_picker_state, len, false, step);
                }
                KeyCode::Esc | KeyCode::Char('q') => {
                    self.filter_pending_kind = None;
                    self.filter_picker_state = ListState::default();
                    self.filter_picker_state.select(Some(0));
                    self.screen = Screen::SnapshotFilterDim;
                }
                KeyCode::Enter => self.activate_filter_value(),
                _ => {}
            },

            Screen::SnapshotDeleteConfirm => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    self.screen = Screen::SnapshotDeleting;
                }
                KeyCode::Char('r') | KeyCode::Char('R') => {
                    self.delete_show_json = !self.delete_show_json;
                }
                KeyCode::Enter => {
                    if let Some(preview) = &self.delete_root_listing
                        && preview.truncated
                    {
                        let selected = self.delete_preview_state.selected().unwrap_or(0);
                        if selected == preview.entries.len() {
                            self.delete_preview_limit += 50;
                            self.screen = Screen::SnapshotDeleteLoading;
                        }
                    }
                }
                KeyCode::Down => {
                    self.delete_preview_state.select_next();
                }
                KeyCode::Up => {
                    self.delete_preview_state.select_previous();
                }
                KeyCode::Home | KeyCode::Char('g') => {
                    self.delete_preview_state.select(Some(0));
                }
                KeyCode::End | KeyCode::Char('G') => {
                    let len = self.delete_preview_len();
                    if len > 0 {
                        self.delete_preview_state.select(Some(len - 1));
                    }
                }
                KeyCode::PageDown => {
                    let step = self.page_step();
                    let len = self.delete_preview_len();
                    page_select(&mut self.delete_preview_state, len, true, step);
                }
                KeyCode::PageUp => {
                    let step = self.page_step();
                    let len = self.delete_preview_len();
                    page_select(&mut self.delete_preview_state, len, false, step);
                }
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('n') | KeyCode::Char('N') => {
                    self.clear_delete_scratch();
                    self.screen = Screen::Snapshots;
                }
                _ => {}
            },

            Screen::SnapshotDeleteError(msg) => {
                // `u` is only wired up for lock failures — for anything else
                // (restic missing, metadata mismatch) unlocking is no help, so
                // every key just dismisses.
                let offer_unlock = crate::lock::is_lock_error(msg);
                if offer_unlock && matches!(key.code, KeyCode::Char('u') | KeyCode::Char('U')) {
                    self.unlock_return = UnlockReturn::Delete;
                    self.screen = Screen::Unlocking;
                } else {
                    self.clear_delete_scratch();
                    self.screen = Screen::Snapshots;
                }
            }

            Screen::SnapshotTagEdit => match key.code {
                KeyCode::Enter => {
                    self.tag_edit_pending = Some(parse_tag_list(self.tag_edit_input.value()));
                    self.screen = Screen::SnapshotTagSaving;
                }
                KeyCode::Esc => {
                    self.clear_tag_edit_scratch();
                    self.screen = Screen::Snapshots;
                }
                _ => {
                    self.tag_edit_input.handle_event(&Event::Key(key));
                }
            },

            Screen::SnapshotTagError(msg) => {
                // Mirrors SnapshotDeleteError: `u` is only wired up for lock
                // failures; anything else just dismisses.
                let offer_unlock = crate::lock::is_lock_error(msg);
                if offer_unlock && matches!(key.code, KeyCode::Char('u') | KeyCode::Char('U')) {
                    self.unlock_return = UnlockReturn::TagEdit;
                    self.screen = Screen::Unlocking;
                } else {
                    self.clear_tag_edit_scratch();
                    self.screen = Screen::Snapshots;
                }
            }

            Screen::SnapshotContents => match key.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    self.repo_session = None;
                    self.browse_stack.clear();
                    self.browse_snapshot_id.clear();
                    self.pending_descend = None;
                    self.pending_refresh_path = None;
                    self.last_content_click = None;
                    self.screen = Screen::Snapshots;
                }
                KeyCode::Down => {
                    if let Some(f) = self.browse_stack.last_mut() {
                        f.table_state.select_next();
                    }
                }
                KeyCode::Up => {
                    if let Some(f) = self.browse_stack.last_mut() {
                        f.table_state.select_previous();
                    }
                }
                KeyCode::Home | KeyCode::Char('g') => {
                    if let Some(f) = self.browse_stack.last_mut() {
                        f.table_state.select(Some(0));
                    }
                }
                KeyCode::End | KeyCode::Char('G') => {
                    if let Some(f) = self.browse_stack.last_mut()
                        && !f.items.is_empty()
                    {
                        f.table_state.select(Some(f.items.len() - 1));
                    }
                }
                KeyCode::PageDown => {
                    let step = self.page_step();
                    if let Some(f) = self.browse_stack.last_mut() {
                        page_select(&mut f.table_state, f.items.len(), true, step);
                    }
                }
                KeyCode::PageUp => {
                    let step = self.page_step();
                    if let Some(f) = self.browse_stack.last_mut() {
                        page_select(&mut f.table_state, f.items.len(), false, step);
                    }
                }
                KeyCode::Enter => self.activate_snapshot_content(),
                KeyCode::Backspace => self.go_up(),
                KeyCode::Char('r') => {
                    let path: Vec<String> = self
                        .browse_stack
                        .iter()
                        .skip(1)
                        .map(|f| f.name.clone())
                        .collect();
                    self.pending_refresh_path = Some(path);
                    self.repo_session = None;
                    self.browse_stack.clear();
                    self.pending_descend = None;
                    self.last_content_click = None;
                    self.screen = Screen::OpeningSnapshot;
                }
                _ => {}
            },

            Screen::OpeningSnapshot
            | Screen::LoadingDir
            | Screen::LoadingFileDetails
            | Screen::SnapshotDeleting
            | Screen::SnapshotDeleteLoading
            | Screen::SnapshotTagSaving
            | Screen::SnapshotMerging
            | Screen::Unlocking
            | Screen::SnapshotCompareLoading => {}

            Screen::FileDetails => match key.code {
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Backspace => {
                    self.stop_share();
                    self.file_details = None;
                    self.file_details_scroll = 0;
                    self.screen = Screen::SnapshotContents;
                }
                KeyCode::Char('s') => {
                    let is_file = self
                        .file_details
                        .as_ref()
                        .map(|d| matches!(d.kind, ContentKind::File))
                        .unwrap_or(false);
                    if is_file && self.share_target.is_some() {
                        // Auto-start the server when entering the share
                        // screen. Errors stay inline on ShareUrl.
                        self.start_share_server();
                        self.screen = Screen::ShareUrl;
                    }
                }
                KeyCode::Down => {
                    self.file_details_scroll = self.file_details_scroll.saturating_add(1);
                }
                KeyCode::Up => {
                    self.file_details_scroll = self.file_details_scroll.saturating_sub(1);
                }
                KeyCode::Home | KeyCode::Char('g') => {
                    self.file_details_scroll = 0;
                }
                KeyCode::PageDown => {
                    let step = self.page_step() as u16;
                    self.file_details_scroll = self.file_details_scroll.saturating_add(step);
                }
                KeyCode::PageUp => {
                    let step = self.page_step() as u16;
                    self.file_details_scroll = self.file_details_scroll.saturating_sub(step);
                }
                _ => {}
            },

            Screen::ShareUrl => match key.code {
                KeyCode::Esc | KeyCode::Backspace | KeyCode::Char('q') => {
                    // Open ↔ server running: pressing `d` starts the
                    // server and opens this screen; any back key stops it
                    // and returns to FileDetails.
                    self.stop_share_keep_target();
                    self.screen = Screen::FileDetails;
                }
                KeyCode::Char('y') => {
                    if let Some(url) = self.share_short_url.clone() {
                        self.copy("the short URL", &url);
                    }
                }
                KeyCode::Char('l') => {
                    if let Some(url) = self.share_url.clone() {
                        self.copy("the long URL", &url);
                    }
                }
                _ => {}
            },

            // Drawn once, then the main loop binds the server or opens the
            // repository. No keys: both are blocking calls about to be made, so
            // there is nothing an input could affect.
            Screen::SmbStarting | Screen::SmbLoading => {}

            Screen::SmbShare => match key.code {
                KeyCode::Esc | KeyCode::Backspace | KeyCode::Char('q') => self.leave_smb_screen(),
                KeyCode::Char('o') => {
                    if self.smb_server.is_some() {
                        self.disable_smb_server();
                        self.notice = Some("The SMB server is off.".into());
                    } else {
                        self.smb_pending = None;
                        self.smb_error = None;
                        self.screen = Screen::SmbStarting;
                    }
                }
                KeyCode::Char('x') => {
                    if let Some(server) = self.smb_server.as_mut()
                        && let Some(short) = server.shared().map(|s| s.short_id.clone())
                    {
                        server.unshare();
                        self.notice = Some(format!("Took snapshot {short} out of the share."));
                    }
                }
                // Offered only when sharing a snapshot failed on a lock
                // conflict (its non-exclusive lock is blocked by an exclusive
                // one). Mirrors the delete flow's `u`: remove stale locks
                // natively, then retry; a live lock survives and fails the
                // retry with the holder's details.
                KeyCode::Char('u') | KeyCode::Char('U')
                    if self.smb_pending.is_some()
                        && self
                            .smb_error
                            .as_deref()
                            .is_some_and(crate::lock::is_lock_error) =>
                {
                    self.unlock_return = UnlockReturn::Smb;
                    self.screen = Screen::Unlocking;
                }
                KeyCode::Char('y') => {
                    if let Some(pw) = self.smb_password.clone() {
                        self.copy("the share password", &pw);
                    }
                }
                KeyCode::Char('m') => {
                    if let Some(cmd) = self
                        .smb_server
                        .as_ref()
                        .map(|s| s.mount_commands().for_this_os().to_string())
                    {
                        self.copy("the mount command", &cmd);
                    }
                }
                KeyCode::Down | KeyCode::Char('j') => self.scroll_smb(1),
                KeyCode::Up | KeyCode::Char('k') => self.scroll_smb(-1),
                KeyCode::PageDown => self.scroll_smb(10),
                KeyCode::PageUp => self.scroll_smb(-10),
                KeyCode::Char('g') | KeyCode::Home => self.scroll_smb(i32::MIN / 2),
                KeyCode::Char('G') | KeyCode::End => self.scroll_smb(i32::MAX / 2),
                _ => {}
            },

            Screen::CreateProfileName => match key.code {
                KeyCode::Enter => {
                    let name = self.new_profile_name.value().trim().to_string();
                    if name.is_empty() {
                        return;
                    }
                    if self.config.has_profile(&name) {
                        self.screen =
                            Screen::Error(format!("A profile named '{name}' already exists."));
                        return;
                    }
                    self.new_profile_name = Input::new(name);
                    self.backend_list.select(Some(0));
                    self.screen = Screen::BackendChoice;
                }
                KeyCode::Esc => self.enter_home(),
                _ => {
                    self.new_profile_name.handle_event(&Event::Key(key));
                }
            },

            Screen::BackendChoice => match key.code {
                KeyCode::Down => self.backend_list.select_next(),
                KeyCode::Up => self.backend_list.select_previous(),
                KeyCode::PageDown => {
                    let step = self.page_step();
                    page_select(&mut self.backend_list, BACKEND_ORDER.len(), true, step);
                }
                KeyCode::PageUp => {
                    let step = self.page_step();
                    page_select(&mut self.backend_list, BACKEND_ORDER.len(), false, step);
                }
                KeyCode::Enter => self.activate_backend(),
                KeyCode::Esc => self.screen = Screen::CreateProfileName,
                _ => {}
            },

            Screen::LocalPath => match key.code {
                KeyCode::Enter if !self.local_path.value().trim().is_empty() => {
                    let trimmed = self.local_path.value().trim().to_string();
                    self.local_path = Input::new(trimmed);
                    self.screen = Screen::Password;
                }
                KeyCode::Esc => self.cancel_from_first_backend_input(),
                _ => {
                    self.local_path.handle_event(&Event::Key(key));
                }
            },

            Screen::RestConfig => {
                const N: usize = 3;
                match key.code {
                    KeyCode::Tab | KeyCode::Down => {
                        self.field_focus = (self.field_focus + 1) % N;
                    }
                    KeyCode::BackTab | KeyCode::Up => {
                        self.field_focus = (self.field_focus + N - 1) % N;
                    }
                    KeyCode::Esc => self.cancel_from_first_backend_input(),
                    KeyCode::Enter => {
                        self.rest_url = Input::new(self.rest_url.value().trim().to_string());
                        self.rest_user = Input::new(self.rest_user.value().trim().to_string());
                        if !self.rest_url.value().is_empty() {
                            self.screen = Screen::Password;
                        }
                    }
                    _ => {
                        let buf: &mut Input = match self.field_focus {
                            0 => &mut self.rest_url,
                            1 => &mut self.rest_user,
                            _ => &mut self.rest_password,
                        };
                        buf.handle_event(&Event::Key(key));
                    }
                }
            }

            Screen::S3Location => {
                const N: usize = 4;
                match key.code {
                    KeyCode::Tab | KeyCode::Down => {
                        self.field_focus = (self.field_focus + 1) % N;
                    }
                    KeyCode::BackTab | KeyCode::Up => {
                        self.field_focus = (self.field_focus + N - 1) % N;
                    }
                    KeyCode::Esc => self.cancel_from_first_backend_input(),
                    KeyCode::Enter => {
                        self.s3_endpoint = Input::new(self.s3_endpoint.value().trim().to_string());
                        self.s3_bucket = Input::new(self.s3_bucket.value().trim().to_string());
                        self.s3_region = Input::new(self.s3_region.value().trim().to_string());
                        self.s3_root = Input::new(self.s3_root.value().trim().to_string());
                        if !self.s3_bucket.value().is_empty() {
                            self.field_focus = 0;
                            self.screen = Screen::S3Credentials;
                        }
                    }
                    _ => {
                        let buf: &mut Input = match self.field_focus {
                            0 => &mut self.s3_endpoint,
                            1 => &mut self.s3_bucket,
                            2 => &mut self.s3_region,
                            _ => &mut self.s3_root,
                        };
                        buf.handle_event(&Event::Key(key));
                    }
                }
            }

            Screen::S3Credentials => {
                const N: usize = 2;
                match key.code {
                    KeyCode::Tab | KeyCode::Down => {
                        self.field_focus = (self.field_focus + 1) % N;
                    }
                    KeyCode::BackTab | KeyCode::Up => {
                        self.field_focus = (self.field_focus + N - 1) % N;
                    }
                    KeyCode::Esc => {
                        self.field_focus = 0;
                        self.screen = Screen::S3Location;
                    }
                    KeyCode::Enter => {
                        self.s3_access_key =
                            Input::new(self.s3_access_key.value().trim().to_string());
                        self.s3_secret_key =
                            Input::new(self.s3_secret_key.value().trim().to_string());
                        if !self.s3_access_key.value().is_empty()
                            && !self.s3_secret_key.value().is_empty()
                        {
                            self.screen = Screen::Password;
                        }
                    }
                    _ => {
                        let buf: &mut Input = match self.field_focus {
                            0 => &mut self.s3_access_key,
                            _ => &mut self.s3_secret_key,
                        };
                        buf.handle_event(&Event::Key(key));
                    }
                }
            }

            Screen::Password => match key.code {
                KeyCode::Enter if !self.password.value().is_empty() => {
                    self.screen = Screen::Verifying;
                }
                KeyCode::Esc => {
                    self.password.reset();
                    self.field_focus = 0;
                    self.screen = match self.backend_kind {
                        BackendKind::Local => Screen::LocalPath,
                        BackendKind::Rest => Screen::RestConfig,
                        BackendKind::S3 => Screen::S3Credentials,
                    };
                }
                _ => {
                    self.password.handle_event(&Event::Key(key));
                }
            },

            Screen::ConfirmDelete => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    if let Some(idx) = self.pending_delete.take()
                        && let Some(name) = self.config.name_at(idx).cloned()
                    {
                        let removed = self
                            .config
                            .profiles
                            .remove(&name)
                            .expect("name_at hit must exist");
                        let Some(cipher) = self.cipher.as_ref() else {
                            self.config.profiles.insert(name, removed);
                            self.screen =
                                Screen::Error("internal: no cipher available for save".into());
                            return;
                        };
                        match config::save(&self.config, &self.paths, cipher) {
                            Ok(()) => self.enter_home(),
                            Err(e) => {
                                self.config.profiles.insert(name, removed);
                                self.screen = Screen::Error(format!("Saving config failed: {e:#}"));
                            }
                        }
                    } else {
                        self.enter_home();
                    }
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    self.pending_delete = None;
                    self.screen = Screen::Home;
                }
                _ => {}
            },

            Screen::Loading | Screen::Verifying => {}

            Screen::VerifyFailed(_) => match key.code {
                KeyCode::Char('r') | KeyCode::Char('R') => {
                    self.field_focus = 0;
                    self.screen = match self.backend_kind {
                        BackendKind::Local => Screen::LocalPath,
                        BackendKind::Rest => Screen::RestConfig,
                        BackendKind::S3 => Screen::S3Location,
                    };
                }
                KeyCode::Char('s') | KeyCode::Char('S') => {
                    self.commit_profile();
                }
                KeyCode::Esc => self.enter_home(),
                _ => {}
            },

            Screen::Error(_) => {
                if self.error_is_fatal {
                    self.quit = true;
                } else {
                    self.enter_home();
                }
            }
        }
    }

    pub(crate) fn handle_mouse(&mut self, m: MouseEvent) {
        // The `?` overlay is modal for the mouse too, for the same reason it is
        // for the keyboard: the overlay covers the list, so a click would select
        // a row the user cannot see. Dismiss and swallow the event.
        if self.help_overlay {
            self.help_overlay = false;
            return;
        }
        if self.snapshot_info_overlay {
            self.snapshot_info_overlay = false;
            return;
        }
        // Only left-click and the vertical scroll wheel are wired up;
        // right/middle/drag/motion are ignored.
        match m.kind {
            MouseEventKind::Down(MouseButton::Left) => self.handle_left_click(m.row, m.column),
            MouseEventKind::ScrollDown => self.handle_wheel(true),
            MouseEventKind::ScrollUp => self.handle_wheel(false),
            _ => {}
        }
    }

    fn handle_left_click(&mut self, row: u16, col: u16) {
        let Some(area) = self.list_area else {
            return;
        };
        let hdr = self.list_header_rows;
        match &self.screen {
            Screen::Home => {
                let len = self.config.profiles.len();
                if let Some(idx) =
                    click_to_index(area, self.profile_list_state.offset(), len, row, col, hdr)
                {
                    self.profile_list_state.select(Some(idx));
                    self.activate_home_profile();
                }
            }
            Screen::AuthMethodChoice => {
                if let Some(idx) =
                    click_to_index(area, self.auth_method_list.offset(), 2, row, col, 0)
                {
                    self.auth_method_list.select(Some(idx));
                    self.activate_auth_method();
                }
            }
            Screen::BackendChoice => {
                if let Some(idx) = click_to_index(
                    area,
                    self.backend_list.offset(),
                    BACKEND_ORDER.len(),
                    row,
                    col,
                    0,
                ) {
                    self.backend_list.select(Some(idx));
                    self.activate_backend();
                }
            }
            Screen::Snapshots => {
                let len = self.visible_snapshot_indices().len();
                if let Some(idx) =
                    click_to_index(area, self.list_state.offset(), len, row, col, hdr)
                {
                    self.list_state.select(Some(idx));
                    let now = Instant::now();
                    let is_double = self
                        .last_snapshot_click
                        .is_some_and(|(t, i)| i == idx && now.duration_since(t) < DOUBLE_CLICK);
                    if is_double {
                        self.last_snapshot_click = None;
                        self.activate_selected_snapshot();
                    } else {
                        self.last_snapshot_click = Some((now, idx));
                    }
                }
            }
            Screen::SnapshotCompareSecond => {
                let len = self.compare_second_visible_indices().len();
                if let Some(idx) =
                    click_to_index(area, self.compare_picker_state.offset(), len, row, col, hdr)
                {
                    self.compare_picker_state.select(Some(idx));
                    self.activate_compare_second();
                }
            }
            Screen::SnapshotMergeSecond => {
                let len = self.merge_second_visible_indices().len();
                if let Some(idx) =
                    click_to_index(area, self.merge_picker_state.offset(), len, row, col, hdr)
                {
                    self.merge_picker_state.select(Some(idx));
                    self.activate_merge_second();
                }
            }
            Screen::SnapshotCompareResults => {
                let len = self
                    .compare_results
                    .as_ref()
                    .map(|(_, c)| c.len())
                    .unwrap_or(0);
                if let Some(idx) = click_to_index(
                    area,
                    self.compare_results_state.offset(),
                    len,
                    row,
                    col,
                    hdr,
                ) {
                    self.compare_results_state.select(Some(idx));
                }
            }
            Screen::SnapshotFilterDim => {
                let len = filter_dim_entries(self.snapshot_filter.is_some()).len();
                if let Some(idx) =
                    click_to_index(area, self.filter_picker_state.offset(), len, row, col, 0)
                {
                    self.filter_picker_state.select(Some(idx));
                    self.activate_filter_dim();
                }
            }
            Screen::SnapshotFilterValue => {
                let len = self.filter_values.len();
                if let Some(idx) =
                    click_to_index(area, self.filter_picker_state.offset(), len, row, col, 0)
                {
                    self.filter_picker_state.select(Some(idx));
                    self.activate_filter_value();
                }
            }
            Screen::SnapshotContents => {
                let Some(f) = self.browse_stack.last_mut() else {
                    return;
                };
                let len = f.items.len();
                let offset = f.table_state.offset();
                if let Some(idx) = click_to_index(area, offset, len, row, col, hdr) {
                    f.table_state.select(Some(idx));
                    let now = Instant::now();
                    let is_double = self
                        .last_content_click
                        .is_some_and(|(t, i)| i == idx && now.duration_since(t) < DOUBLE_CLICK);
                    if is_double {
                        self.last_content_click = None;
                        self.activate_snapshot_content();
                    } else {
                        self.last_content_click = Some((now, idx));
                    }
                }
            }
            // FileDetails has no list; clicks are ignored.
            // All other screens (Loading/Verifying/inputs/confirm dialogs)
            // don't have a selectable list.
            _ => {}
        }
    }

    fn handle_wheel(&mut self, down: bool) {
        match &self.screen {
            Screen::SmbShare => self.scroll_smb(if down { 3 } else { -3 }),
            Screen::Home => {
                if down {
                    self.profile_list_state.select_next();
                } else {
                    self.profile_list_state.select_previous();
                }
            }
            Screen::AuthMethodChoice => {
                if down {
                    self.auth_method_list.select_next();
                } else {
                    self.auth_method_list.select_previous();
                }
            }
            Screen::BackendChoice => {
                if down {
                    self.backend_list.select_next();
                } else {
                    self.backend_list.select_previous();
                }
            }
            Screen::Snapshots => {
                if down {
                    self.list_state.select_next();
                } else {
                    self.list_state.select_previous();
                }
            }
            Screen::SnapshotCompareSecond => {
                if down {
                    self.compare_picker_state.select_next();
                } else {
                    self.compare_picker_state.select_previous();
                }
            }
            Screen::SnapshotMergeSecond => {
                if down {
                    self.merge_picker_state.select_next();
                } else {
                    self.merge_picker_state.select_previous();
                }
            }
            Screen::SnapshotCompareResults => {
                if down {
                    self.compare_results_state.select_next();
                } else {
                    self.compare_results_state.select_previous();
                }
            }
            Screen::SnapshotFilterDim | Screen::SnapshotFilterValue => {
                if down {
                    self.filter_picker_state.select_next();
                } else {
                    self.filter_picker_state.select_previous();
                }
            }
            Screen::SnapshotContents => {
                if let Some(f) = self.browse_stack.last_mut() {
                    if down {
                        f.table_state.select_next();
                    } else {
                        f.table_state.select_previous();
                    }
                }
            }
            Screen::FileDetails => {
                if down {
                    self.file_details_scroll = self.file_details_scroll.saturating_add(1);
                } else {
                    self.file_details_scroll = self.file_details_scroll.saturating_sub(1);
                }
            }
            _ => {}
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum FilterDimEntry {
    Kind(FilterKind),
    Clear,
}

impl FilterDimEntry {
    pub(crate) fn label(self) -> &'static str {
        match self {
            FilterDimEntry::Kind(FilterKind::Host) => "Host",
            FilterDimEntry::Kind(FilterKind::Tag) => "Tag",
            FilterDimEntry::Kind(FilterKind::Path) => "Path",
            FilterDimEntry::Clear => "Clear filter",
        }
    }
}

/// Comma-separated tag input → the tag list to store: entries trimmed,
/// empties dropped, duplicates removed keeping the first occurrence.
pub(crate) fn parse_tag_list(input: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tag in input.split(',') {
        let tag = tag.trim();
        if !tag.is_empty() && !out.iter().any(|t| t == tag) {
            out.push(tag.to_string());
        }
    }
    out
}

pub(crate) fn filter_dim_entries(has_active: bool) -> Vec<FilterDimEntry> {
    let mut v = vec![
        FilterDimEntry::Kind(FilterKind::Host),
        FilterDimEntry::Kind(FilterKind::Tag),
        FilterDimEntry::Kind(FilterKind::Path),
    ];
    if has_active {
        v.push(FilterDimEntry::Clear);
    }
    v
}

// Distinct values present in `rows` for the given dimension, sorted ascending.
// Tags and paths are flattened (a snapshot with multiple tags contributes each).
pub(crate) fn distinct_values(rows: &[SnapshotRow], kind: FilterKind) -> Vec<String> {
    use std::collections::BTreeSet;
    let mut set: BTreeSet<String> = BTreeSet::new();
    for r in rows {
        match kind {
            FilterKind::Host => {
                if !r.host.is_empty() {
                    set.insert(r.host.clone());
                }
            }
            FilterKind::Tag => {
                for t in &r.tags {
                    if !t.is_empty() {
                        set.insert(t.clone());
                    }
                }
            }
            FilterKind::Path => {
                for p in &r.paths {
                    if !p.is_empty() {
                        set.insert(p.clone());
                    }
                }
            }
        }
    }
    set.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(host: &str, tags: &[&str], paths: &[&str]) -> SnapshotRow {
        SnapshotRow {
            id: "0".into(),
            time: String::new(),
            host: host.into(),
            tags: tags.iter().map(|s| (*s).to_string()).collect(),
            size: None,
            paths: paths.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    #[test]
    fn valid_instance() {
        assert!(is_valid_instance("mysite"));
        assert!(is_valid_instance("a"));
        assert!(is_valid_instance("my-site"));
        assert!(is_valid_instance("a1b2"));
        assert!(is_valid_instance("a-b-c"));
        assert!(is_valid_instance("1abc"));
    }

    #[test]
    fn invalid_instance() {
        assert!(!is_valid_instance(""));
        assert!(!is_valid_instance("-start"));
        assert!(!is_valid_instance("end-"));
        assert!(!is_valid_instance("UPPER"));
        assert!(!is_valid_instance("has space"));
        assert!(!is_valid_instance("has.dot"));
        assert!(!is_valid_instance(&"a".repeat(33)));
    }

    #[test]
    fn distinct_values_dedupe_and_sort() {
        let rows = vec![
            row("laptop", &["weekly", "auto"], &["/home", "/etc"]),
            row("server", &["auto"], &["/etc"]),
            row("laptop", &[], &["/home"]),
        ];
        assert_eq!(
            distinct_values(&rows, FilterKind::Host),
            vec!["laptop", "server"]
        );
        assert_eq!(
            distinct_values(&rows, FilterKind::Tag),
            vec!["auto", "weekly"]
        );
        assert_eq!(
            distinct_values(&rows, FilterKind::Path),
            vec!["/etc", "/home"]
        );
    }

    #[test]
    fn filter_matches() {
        let r = row("laptop", &["weekly"], &["/home", "/etc"]);
        assert!(SnapshotFilter::Host("laptop".into()).matches(&r));
        assert!(!SnapshotFilter::Host("server".into()).matches(&r));
        assert!(SnapshotFilter::Tag("weekly".into()).matches(&r));
        assert!(!SnapshotFilter::Tag("daily".into()).matches(&r));
        assert!(SnapshotFilter::Path("/etc".into()).matches(&r));
        assert!(!SnapshotFilter::Path("/var".into()).matches(&r));
    }

    #[test]
    fn dim_entries_include_clear_only_when_active() {
        assert_eq!(filter_dim_entries(false).len(), 3);
        let entries = filter_dim_entries(true);
        assert_eq!(entries.len(), 4);
        assert!(matches!(entries.last(), Some(FilterDimEntry::Clear)));
    }

    /// A booted [`App`] and the throwaway config directory it holds the lock
    /// on. Derefs to the `App`, so a test uses it as if it were one.
    ///
    /// The directory is removed when the test ends, panic included — without
    /// this every run left one behind under tmp/.
    struct TestApp {
        // Only ever `None` inside `drop`, where the app has to go before the
        // directory does.
        app: Option<App>,
        dir: std::path::PathBuf,
    }

    impl std::ops::Deref for TestApp {
        type Target = App;

        fn deref(&self) -> &App {
            self.app
                .as_ref()
                .expect("app dropped before the test ended")
        }
    }

    impl std::ops::DerefMut for TestApp {
        fn deref_mut(&mut self) -> &mut App {
            self.app
                .as_mut()
                .expect("app dropped before the test ended")
        }
    }

    impl Drop for TestApp {
        fn drop(&mut self) {
            // The app owns the config lock, and Windows refuses to remove a
            // directory that still has an open file in it — so the app is
            // dropped first, not left to the field-drop that follows this.
            drop(self.app.take());
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn boot_app_with_snapshots(snaps: Vec<SnapshotRow>) -> TestApp {
        // Test workspaces live under the project's tmp/, not the system temp
        // dir (project convention — avoids permission surprises).
        let tmp = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tmp")
            .join(format!(
                "wrustic-app-test-{}-{}",
                std::process::id(),
                uniq()
            ));
        std::fs::create_dir_all(&tmp).expect("create test config dir");
        let paths = config::paths(Some(tmp.clone())).expect("paths");
        let lock = config::acquire_lock(&paths, config::DirSetup::UseExisting)
            .expect("lock fresh test config dir");
        let mut app =
            App::boot(paths, lock, 7834, crate::cli::SmbOptions::default(), false).expect("boot");
        app.snapshots = snaps;
        TestApp {
            app: Some(app),
            dir: tmp,
        }
    }

    // Cheap monotonic counter for unique config-dir names per test.
    fn uniq() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        N.fetch_add(1, Ordering::Relaxed)
    }

    #[test]
    fn compare_related_filter_matches_host_and_paths() {
        let mut app = boot_app_with_snapshots(vec![
            row("laptop", &[], &["/home"]), // 0 — picked as first
            row("laptop", &[], &["/home"]), // 1 — related
            row("laptop", &[], &["/etc"]),  // 2 — same host, different paths
            row("server", &[], &["/home"]), // 3 — different host
        ]);
        app.compare_first_row_idx = Some(0);
        app.compare_only_related = true;
        assert_eq!(app.compare_second_visible_indices(), vec![1]);
    }

    #[test]
    fn compare_related_filter_ignores_path_order() {
        let mut app = boot_app_with_snapshots(vec![
            row("laptop", &[], &["/home", "/etc"]),
            row("laptop", &[], &["/etc", "/home"]),
        ]);
        app.compare_first_row_idx = Some(0);
        app.compare_only_related = true;
        assert_eq!(app.compare_second_visible_indices(), vec![1]);
    }

    #[test]
    fn compare_show_all_includes_everything_except_first() {
        let mut app = boot_app_with_snapshots(vec![
            row("laptop", &[], &["/home"]),
            row("laptop", &[], &["/etc"]),
            row("server", &[], &["/home"]),
        ]);
        app.compare_first_row_idx = Some(0);
        app.compare_only_related = false;
        assert_eq!(app.compare_second_visible_indices(), vec![1, 2]);
    }

    #[test]
    fn compare_second_respects_active_snapshot_filter() {
        let mut app = boot_app_with_snapshots(vec![
            row("laptop", &[], &["/home"]),
            row("laptop", &[], &["/home"]),
            row("server", &[], &["/home"]),
        ]);
        app.snapshot_filter = Some(SnapshotFilter::Host("laptop".into()));
        app.compare_first_row_idx = Some(0);
        app.compare_only_related = false;
        // Even with related=off, the host filter narrows to laptop rows only.
        assert_eq!(app.compare_second_visible_indices(), vec![1]);
    }

    fn press(app: &mut App, code: KeyCode) {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    fn input_values(app: &App) -> Vec<String> {
        [
            &app.passphrase_instance_input,
            &app.passphrase_input,
            &app.passphrase_confirm,
            &app.new_profile_name,
            &app.local_path,
            &app.rest_url,
            &app.rest_user,
            &app.rest_password,
            &app.s3_endpoint,
            &app.s3_bucket,
            &app.s3_region,
            &app.s3_root,
            &app.s3_access_key,
            &app.s3_secret_key,
            &app.password,
            &app.tag_edit_input,
        ]
        .iter()
        .map(|i| i.value().to_string())
        .collect()
    }

    /// `focused_input` duplicates the field routing in `handle_key`; a paste
    /// must land exactly where typing would, on every screen and focus.
    #[test]
    fn paste_lands_where_typing_does() {
        type Case = (&'static str, fn() -> Screen);
        let screens: [Case; 12] = [
            ("PassphraseInstancePrompt", || {
                Screen::PassphraseInstancePrompt
            }),
            ("PassphraseSetup", || Screen::PassphraseSetup),
            ("PassphraseUnlock", || Screen::PassphraseUnlock),
            ("SnapshotTagEdit", || Screen::SnapshotTagEdit),
            ("CreateProfileName", || Screen::CreateProfileName),
            ("LocalPath", || Screen::LocalPath),
            ("RestConfig", || Screen::RestConfig),
            ("S3Location", || Screen::S3Location),
            ("S3Credentials", || Screen::S3Credentials),
            ("Password", || Screen::Password),
            ("Home", || Screen::Home),
            ("Snapshots", || Screen::Snapshots),
        ];
        for (screen, make) in screens {
            for focus in 0..4 {
                let fresh = || {
                    let mut app = boot_app_with_snapshots(vec![]);
                    app.screen = make();
                    app.field_focus = focus;
                    app
                };
                // What each field gained: boot fills the instance prompt with
                // a random default name, so whole values differ between apps.
                let gained = |before: Vec<String>, app: &App| -> Vec<String> {
                    before
                        .iter()
                        .zip(input_values(app))
                        .map(|(b, a)| a.strip_prefix(b.as_str()).unwrap_or(&a).to_string())
                        .collect()
                };
                let mut typed = fresh();
                let before = input_values(&typed);
                press(&mut typed, KeyCode::Char('x'));
                let typed_gain = gained(before, &typed);
                let mut pasted = fresh();
                let before = input_values(&pasted);
                pasted.handle_paste("x\r\n");
                assert_eq!(
                    gained(before, &pasted),
                    typed_gain,
                    "{screen} focus {focus}: paste and typing disagree"
                );
                if typed_gain.iter().any(|g| !g.is_empty()) {
                    assert_eq!(
                        std::mem::discriminant(&pasted.screen),
                        std::mem::discriminant(&make()),
                        "{screen}: a paste must not submit"
                    );
                }
            }
        }
    }

    #[test]
    fn paste_inserts_at_the_cursor_and_keeps_typing_there() {
        let mut app = boot_app_with_snapshots(vec![]);
        app.screen = Screen::CreateProfileName;
        app.new_profile_name = Input::new("héllo".into()).with_cursor(2);
        app.handle_paste("alpha\r\nq");
        assert!(
            matches!(app.screen, Screen::CreateProfileName),
            "a paste must not submit"
        );
        assert_eq!(app.new_profile_name.value(), "héalphaqllo");
        press(&mut app, KeyCode::Char('!'));
        assert_eq!(app.new_profile_name.value(), "héalphaq!llo");
    }

    #[test]
    fn paste_on_a_list_screen_fires_no_hotkeys() {
        let mut app = boot_app_with_snapshots(vec![row_with_id("aaa")]);
        app.screen = Screen::Snapshots;
        app.list_state.select(Some(0));
        app.handle_paste("dq");
        assert!(matches!(app.screen, Screen::Snapshots));
        assert_eq!(app.snapshots.len(), 1);
    }

    fn row_with_id(id: &str) -> SnapshotRow {
        let mut r = row("laptop", &[], &["/home"]);
        r.id = id.into();
        r
    }

    // A snapshot list open on profile "laptop", whose repository need not
    // exist: only the tests that actually share something give it one.
    fn boot_on_profile(snaps: Vec<SnapshotRow>, profile: Profile) -> TestApp {
        let mut app = boot_app_with_snapshots(snaps);
        app.config.profiles.insert("laptop".into(), profile);
        app.active_profile_name = Some("laptop".into());
        app.loading_index = 0;
        // Ephemeral, so tests that turn the server on never collide.
        app.smb.port = 0;
        app.screen = Screen::Snapshots;
        app
    }

    fn missing_repo() -> Profile {
        Profile::Local {
            password: "pw".into(),
            local_path: "tmp/wrustic-app-test-no-such-repo".into(),
        }
    }

    const LOCK_ERROR: &str = "unable to create lock in backend: repository is already locked \
                              exclusively by PID 1 on host by someone";

    #[test]
    fn s_with_the_server_off_turns_it_on_for_the_selected_snapshot() {
        let mut app = boot_on_profile(vec![row_with_id("aaa"), row_with_id("bbb")], missing_repo());
        app.list_state.select(Some(1));

        press(&mut app, KeyCode::Char('s'));

        // The key handler only captures the target; the main loop binds the
        // server and opens the repository, so neither happens here.
        assert!(matches!(app.screen, Screen::SmbStarting));
        let pending = app.smb_pending.as_ref().expect("pending share");
        assert_eq!(pending.snapshot_id, "bbb");
        assert_eq!(pending.profile_name, "laptop");
        assert!(pending.show_share_screen, "the password is new, so show it");
        assert!(app.smb_server.is_none());
        assert_eq!(app.smb_return, SmbReturn::Snapshots);
    }

    #[test]
    fn s_with_the_server_on_goes_straight_to_sharing() {
        let mut app = boot_on_profile(vec![row_with_id("aaa")], missing_repo());
        app.start_smb_server();
        assert!(app.smb_server.is_some(), "{:?}", app.smb_error);
        app.screen = Screen::Snapshots;
        app.list_state.select(Some(0));

        press(&mut app, KeyCode::Char('s'));

        assert!(matches!(app.screen, Screen::SmbLoading));
        let pending = app.smb_pending.as_ref().expect("pending share");
        assert!(
            !pending.show_share_screen,
            "the mount is unchanged; stay on the list"
        );
    }

    #[test]
    fn s_picks_from_the_filtered_view_not_the_raw_list() {
        let mut app = boot_on_profile(
            vec![
                row_with_id("aaa"),
                {
                    let mut r = row_with_id("bbb");
                    r.host = "server".into();
                    r
                },
                row_with_id("ccc"),
            ],
            missing_repo(),
        );
        // Hides row 1, so visible index 1 is the *third* snapshot.
        app.snapshot_filter = Some(SnapshotFilter::Host("laptop".into()));
        app.list_state.select(Some(1));

        press(&mut app, KeyCode::Char('s'));

        assert_eq!(
            app.smb_pending.as_ref().map(|p| p.snapshot_id.as_str()),
            Some("ccc")
        );
    }

    #[test]
    fn s_with_nothing_selected_does_nothing() {
        let mut app = boot_on_profile(vec![], missing_repo());
        app.list_state.select(None);

        press(&mut app, KeyCode::Char('s'));

        assert!(matches!(app.screen, Screen::Snapshots));
        assert!(app.smb_pending.is_none());
    }

    #[test]
    fn m_opens_the_share_screen_and_esc_returns_where_it_came_from() {
        let mut app = boot_on_profile(vec![row_with_id("aaa")], missing_repo());
        press(&mut app, KeyCode::Char('m'));
        assert!(matches!(app.screen, Screen::SmbShare));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.screen, Screen::Snapshots));

        app.screen = Screen::Home;
        press(&mut app, KeyCode::Char('m'));
        assert!(matches!(app.screen, Screen::SmbShare));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.screen, Screen::Home));
    }

    #[test]
    fn o_turns_the_server_on_and_off() {
        let mut app = boot_on_profile(vec![], missing_repo());
        app.open_smb_screen(SmbReturn::Home);

        press(&mut app, KeyCode::Char('o'));
        assert!(matches!(app.screen, Screen::SmbStarting));
        app.start_smb_server();
        assert!(matches!(app.screen, Screen::SmbShare));
        assert!(app.smb_server.is_some(), "{:?}", app.smb_error);
        assert!(app.smb_password.is_some());
        assert!(app.smb_shared().is_none(), "turning it on shares nothing");

        press(&mut app, KeyCode::Char('o'));
        assert!(matches!(app.screen, Screen::SmbShare));
        assert!(app.smb_server.is_none());
        assert!(
            app.smb_password.is_none(),
            "the password must not outlive the server"
        );
    }

    #[test]
    fn leaving_the_share_screen_keeps_the_server_running() {
        let mut app = boot_on_profile(vec![row_with_id("aaa")], missing_repo());
        app.open_smb_screen(SmbReturn::Snapshots);
        app.start_smb_server();
        app.smb_error = Some("boom".into());

        press(&mut app, KeyCode::Esc);

        assert!(matches!(app.screen, Screen::Snapshots));
        assert!(app.smb_server.is_some());
        assert!(app.smb_password.is_some());
        assert!(
            app.smb_error.is_none(),
            "the screen's message goes with the screen"
        );
    }

    #[test]
    fn a_port_clash_shows_on_the_share_screen() {
        let mut app = boot_on_profile(vec![row_with_id("aaa")], missing_repo());
        let taken = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        app.smb.port = taken.local_addr().expect("addr").port();
        app.list_state.select(Some(0));
        press(&mut app, KeyCode::Char('s'));

        app.start_smb_server();

        assert!(matches!(app.screen, Screen::SmbShare));
        assert!(app.smb_server.is_none());
        assert!(app.smb_pending.is_none(), "nothing to retry with `u`");
        let err = app.smb_error.as_deref().expect("error");
        assert!(err.contains("--smb-port"), "{err}");
    }

    #[test]
    fn a_failed_share_keeps_the_server_and_the_target() {
        let mut app = boot_on_profile(vec![row_with_id("aaa")], missing_repo());
        app.list_state.select(Some(0));
        press(&mut app, KeyCode::Char('s'));
        app.start_smb_server();
        assert!(matches!(app.screen, Screen::SmbLoading));

        app.load_pending_share();

        assert!(matches!(app.screen, Screen::SmbShare));
        assert!(
            app.smb_server.is_some(),
            "a bad repository must not stop the server"
        );
        assert!(app.smb_shared().is_none());
        assert!(app.smb_error.is_some());
        assert_eq!(
            app.smb_pending.as_ref().map(|p| p.snapshot_id.as_str()),
            Some("aaa"),
            "a retry after unlocking needs its target"
        );
    }

    #[test]
    fn u_on_an_smb_lock_error_enters_the_unlock_flow() {
        let mut app = boot_on_profile(vec![row_with_id("aaa")], missing_repo());
        app.list_state.select(Some(0));
        press(&mut app, KeyCode::Char('s'));
        app.screen = Screen::SmbShare;
        app.smb_error = Some(LOCK_ERROR.into());

        press(&mut app, KeyCode::Char('u'));

        assert!(matches!(app.screen, Screen::Unlocking));
        assert_eq!(
            app.unlock_return,
            UnlockReturn::Smb,
            "the main loop must route the outcome back to the SMB flow"
        );
        assert!(
            app.smb_pending.is_some(),
            "the retry after unlocking needs its target"
        );
    }

    #[test]
    fn u_on_a_non_lock_smb_error_does_nothing() {
        let mut app = boot_on_profile(vec![row_with_id("aaa")], missing_repo());
        app.list_state.select(Some(0));
        press(&mut app, KeyCode::Char('s'));
        app.screen = Screen::SmbShare;
        app.smb_error = Some("binding 127.0.0.1:445: address already in use".into());

        press(&mut app, KeyCode::Char('u'));

        assert!(
            matches!(app.screen, Screen::SmbShare),
            "unlocking cannot fix a port clash, so `u` must not be wired"
        );
        assert_eq!(app.unlock_return, UnlockReturn::default());
    }

    #[test]
    fn the_starting_and_loading_screens_ignore_keys() {
        let mut app = boot_on_profile(vec![row_with_id("aaa")], missing_repo());
        for screen in [Screen::SmbStarting, Screen::SmbLoading] {
            let loading = matches!(screen, Screen::SmbLoading);
            app.screen = screen;
            for code in [
                KeyCode::Esc,
                KeyCode::Char('q'),
                KeyCode::Enter,
                KeyCode::Char('o'),
            ] {
                press(&mut app, code);
                assert_eq!(matches!(app.screen, Screen::SmbLoading), loading);
                assert_eq!(matches!(app.screen, Screen::SmbStarting), !loading);
            }
        }
    }

    /// The whole loop against a real repository: `s` turns the server on and
    /// shares the snapshot, the exclusive operations on that repository are
    /// refused up front rather than tripping over the share's own lock, and
    /// `s` on the same snapshot takes it out again with the server left on.
    #[test]
    fn s_shares_the_snapshot_and_s_again_takes_it_out() {
        let _guard = crate::lock::test_acquire_guard();
        let fixture = crate::testrepo::TestRepo::init("app-share");
        let snap_id = fixture.backup(&[("a.txt", b"a\n")], &[]);
        let list = crate::repo::load_snapshots(fixture.profile()).expect("list snapshots");
        let mut app = boot_on_profile(list.rows, fixture.profile().clone());
        app.snapshots_repository_id = Some(list.repository_id.clone());
        app.list_state.select(Some(0));

        press(&mut app, KeyCode::Char('s'));
        app.start_smb_server();
        app.load_pending_share();

        assert!(
            matches!(app.screen, Screen::SmbShare),
            "{:?}",
            app.smb_error
        );
        let shared = app.smb_shared().expect("shared").clone();
        assert_eq!(shared.id, snap_id);
        assert_eq!(shared.profile, "laptop");
        assert!(app.smb_pending.is_none());

        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.screen, Screen::Snapshots));
        for (key, blocked) in [('d', "deleting"), ('t', "editing tags"), ('p', "prune")] {
            press(&mut app, KeyCode::Char(key));
            let msg = match &app.screen {
                Screen::SnapshotDeleteError(m)
                | Screen::SnapshotTagError(m)
                | Screen::PruneError(m) => m.clone(),
                _ => panic!("`{key}` must be refused while the snapshot is shared"),
            };
            assert!(
                msg.contains(blocked) && msg.contains(&shared.short_id),
                "{msg}"
            );
            assert!(
                !crate::lock::is_lock_error(&msg),
                "`u` cannot remove this process's own live lock, so it must not be offered: {msg}"
            );
            press(&mut app, KeyCode::Enter);
            assert!(matches!(app.screen, Screen::Snapshots));
        }

        // Matched by repository, not by profile: another repository's list,
        // whatever its profile is called, is not held up.
        app.snapshots_repository_id = Some("another repository".into());
        press(&mut app, KeyCode::Char('d'));
        assert!(matches!(app.screen, Screen::SnapshotDeleteLoading));
        app.screen = Screen::Snapshots;
        app.snapshots_repository_id = Some(list.repository_id);

        press(&mut app, KeyCode::Char('s'));
        assert!(matches!(app.screen, Screen::Snapshots));
        assert!(
            app.smb_server.is_some(),
            "taking the snapshot out leaves the server on"
        );
        assert!(app.smb_shared().is_none());
        assert!(
            app.notice
                .as_deref()
                .is_some_and(|n| n.contains("out of the SMB share")),
            "{:?}",
            app.notice
        );
    }

    #[test]
    fn t_opens_the_tag_editor_prefilled_with_current_tags() {
        let mut app = boot_app_with_snapshots(vec![
            {
                let mut r = row("laptop", &["old", "keep"], &["/home"]);
                r.id = "aaa".into();
                r
            },
            row_with_id("bbb"),
        ]);
        app.screen = Screen::Snapshots;
        app.list_state.select(Some(0));

        press(&mut app, KeyCode::Char('t'));

        // The key handler only captures the target and seeds the input; the
        // main loop does the rewrite, so the repository is never touched here.
        assert!(matches!(app.screen, Screen::SnapshotTagEdit));
        assert_eq!(app.tag_edit_target.as_deref(), Some("aaa"));
        assert_eq!(app.tag_edit_input.value(), "old,keep");
        assert!(app.tag_edit_pending.is_none());
    }

    #[test]
    fn t_with_nothing_selected_does_nothing() {
        let mut app = boot_app_with_snapshots(vec![]);
        app.screen = Screen::Snapshots;
        app.list_state.select(None);

        press(&mut app, KeyCode::Char('t'));

        assert!(matches!(app.screen, Screen::Snapshots));
        assert!(app.tag_edit_target.is_none());
    }

    #[test]
    fn tag_editor_enter_parses_the_input_and_hands_off_to_the_saver() {
        let mut app = boot_app_with_snapshots(vec![row_with_id("aaa")]);
        app.screen = Screen::SnapshotTagEdit;
        app.tag_edit_target = Some("aaa".into());
        app.tag_edit_input = Input::new(" new , keep ,, new ".into());

        press(&mut app, KeyCode::Enter);

        assert!(matches!(app.screen, Screen::SnapshotTagSaving));
        assert_eq!(
            app.tag_edit_pending.as_deref(),
            Some(&["new".to_string(), "keep".to_string()][..]),
            "trimmed, empties dropped, duplicates removed"
        );
    }

    #[test]
    fn tag_editor_esc_cancels_and_clears_the_scratch() {
        let mut app = boot_app_with_snapshots(vec![row_with_id("aaa")]);
        app.screen = Screen::SnapshotTagEdit;
        app.tag_edit_target = Some("aaa".into());
        app.tag_edit_input = Input::new("typed".into());

        press(&mut app, KeyCode::Esc);

        assert!(matches!(app.screen, Screen::Snapshots));
        assert!(app.tag_edit_target.is_none());
        assert!(app.tag_edit_pending.is_none());
        assert_eq!(app.tag_edit_input.value(), "");
    }

    #[test]
    fn u_on_a_tag_lock_error_retries_the_same_edit_after_unlocking() {
        let mut app = boot_app_with_snapshots(vec![row_with_id("aaa")]);
        app.screen = Screen::SnapshotTagError(
            "unable to create lock in backend: repository is already locked \
             exclusively by PID 1 on host by someone"
                .into(),
        );
        app.tag_edit_target = Some("aaa".into());
        app.tag_edit_pending = Some(vec!["new".into()]);

        press(&mut app, KeyCode::Char('u'));

        assert!(matches!(app.screen, Screen::Unlocking));
        assert_eq!(
            app.unlock_return,
            UnlockReturn::TagEdit,
            "the main loop must retry the tag edit after unlocking"
        );
        assert_eq!(app.tag_edit_target.as_deref(), Some("aaa"));
        assert_eq!(
            app.tag_edit_pending.as_deref(),
            Some(&["new".to_string()][..])
        );
    }

    #[test]
    fn non_lock_tag_error_dismisses_without_offering_unlock() {
        let mut app = boot_app_with_snapshots(vec![row_with_id("aaa")]);
        app.screen = Screen::SnapshotTagError("snapshot vanished".into());
        app.tag_edit_target = Some("aaa".into());
        app.tag_edit_pending = Some(vec!["new".into()]);

        press(&mut app, KeyCode::Char('u'));

        assert!(
            matches!(app.screen, Screen::Snapshots),
            "u must not unlock here"
        );
        assert!(app.tag_edit_target.is_none());
        assert!(app.tag_edit_pending.is_none());
    }

    fn three_snapshots() -> TestApp {
        let mut app = boot_app_with_snapshots(vec![
            row_with_id("aaa"),
            row_with_id("bbb"),
            row_with_id("ccc"),
        ]);
        app.screen = Screen::Snapshots;
        app.list_state.select(Some(1));
        app
    }

    #[test]
    fn shift_m_opens_a_picker_of_every_other_snapshot() {
        let mut app = three_snapshots();

        press(&mut app, KeyCode::Char('M'));

        assert!(matches!(app.screen, Screen::SnapshotMergeSecond));
        assert_eq!(app.merge_first_id.as_deref(), Some("bbb"));
        assert!(app.merge_second_id.is_none());
        // The snapshot M was pressed on is not offered as its own partner.
        assert_eq!(app.merge_second_visible_indices(), vec![0, 2]);
        assert_eq!(app.merge_picker_state.selected(), Some(0));

        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.screen, Screen::Snapshots));
        assert!(app.merge_first_id.is_none());
    }

    fn screen_text(app: &mut App, width: u16, height: u16) -> Vec<String> {
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(width, height))
                .expect("test terminal");
        terminal
            .draw(|frame| crate::ui::render(frame, app))
            .expect("draw");
        let buffer = terminal.backend().buffer();
        (0..height)
            .map(|y| (0..width).map(|x| buffer[(x, y)].symbol()).collect())
            .collect()
    }

    // The merging screen is up for as long as the worker runs, which can be
    // long: it says how to stop the merge, and that a stop was asked for.
    #[test]
    fn merging_screen_says_how_to_stop_and_that_it_is_stopping() {
        let mut app = boot_app_with_snapshots(vec![row("h", &[], &["/srv/data"])]);
        app.screen = Screen::SnapshotMerging;
        app.merge_started = Some(Instant::now());
        app.merge_retries = Some(Default::default());
        let text = screen_text(&mut app, 80, 24).join("\n");
        assert!(text.contains("Ctrl+C stops the merge"), "{text}");
        assert!(text.contains("merging — Ctrl+C stop"), "{text}");

        app.merge_stop_requested = true;
        let text = screen_text(&mut app, 80, 24).join("\n");
        assert!(text.contains("Stopping"), "{text}");
        assert!(!text.contains("Ctrl+C stops the merge"), "{text}");

        app.clear_merge_worker();
        assert!(app.merge_retries.is_none() && !app.merge_stop_requested);
    }

    // The loop that would have taken the worker's report can end first — an
    // error from the terminal, say. The merge must not be cut off by the
    // process exiting under it, its lock left behind and a write in flight:
    // the app going away stops it and waits for it.
    #[test]
    fn a_merge_still_running_is_stopped_and_waited_for_when_the_app_goes_away() {
        let mut app = boot_app_with_snapshots(vec![row("h", &[], &["/srv/data"])]);
        let retries = std::sync::Arc::new(crate::lock::WriteRetries::default());
        let (tx, rx) = std::sync::mpsc::channel();
        let wound_down = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker = {
            let (retries, wound_down) = (retries.clone(), wound_down.clone());
            std::thread::spawn(move || {
                while !retries.stopped() {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
                wound_down.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = tx.send(Err("stopped".to_string()));
            })
        };
        app.merge_rx = Some(rx);
        app.merge_retries = Some(retries);
        drop(app);
        assert!(
            wound_down.load(std::sync::atomic::Ordering::SeqCst),
            "not waited for"
        );
        worker.join().unwrap();
    }

    // The confirmation is the last thing read before a merge runs, so what it
    // says about the consequences has to be on the screen in full — on an
    // 80×24 terminal, and with snapshots that have far more to list than fits.
    #[test]
    fn merge_confirmation_shows_every_consequence_on_an_80x24_terminal() {
        let snapshot = |id: &str, host: &str, time: &str, tags: &[&str], paths: &[&str]| {
            let mut r = row(host, tags, paths);
            r.id = id.repeat(16);
            r.time = time.into();
            r
        };
        let many: Vec<String> = (0..40)
            .map(|i| format!("/srv/projects/department-{i:02}/shared-documents"))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let host = "fileserver-01.example.internal";
        for (case, older_host, older_paths, host_line) in [
            (
                "ordinary",
                host,
                vec!["/srv/data"],
                "host   fileserver-01.example.internal",
            ),
            (
                "forty long paths",
                host,
                many,
                "host   fileserver-01.example.internal",
            ),
            (
                "two hosts",
                "nas",
                vec!["/srv/data"],
                "host   fileserver-01.example.internal+nas  (two hosts: parent of neither)",
            ),
        ] {
            let mut app = boot_app_with_snapshots(vec![
                snapshot(
                    "abcd",
                    host,
                    "2026-11-20 06:50:55",
                    &["added", "weekly"],
                    &["/srv/data/extra"],
                ),
                snapshot(
                    "1234",
                    older_host,
                    "2026-11-19 22:05:10",
                    &["base", "nightly"],
                    &older_paths,
                ),
            ]);
            app.screen = Screen::Snapshots;
            app.list_state.select(Some(1));
            press(&mut app, KeyCode::Char('M'));
            press(&mut app, KeyCode::Enter);
            assert!(matches!(app.screen, Screen::SnapshotMergeConfirm));

            let lines = screen_text(&mut app, 80, 24);
            // Wrapped lines rejoined, without the borders between them.
            let text = lines
                .iter()
                .map(|line| line.trim_matches(|c: char| c == '│' || c.is_whitespace()))
                .collect::<Vec<_>>()
                .join(" ");
            for consequence in [
                "Entries are combined by path; where both hold one, the later-modified wins.",
                "Windows-only metadata (creation time, file attributes, security descriptors) \
                 is not carried into the new snapshot.",
                "Both snapshots are kept; delete them (d) once the merged one replaces them.",
                "Only directory listings are written, under restic's non-exclusive lock.",
            ] {
                assert!(
                    text.contains(consequence),
                    "{case}: `{consequence}` missing:\n{lines:#?}"
                );
            }
            for shown in [
                "abcdabcd",
                "12341234",
                host_line,
                "paths  /srv/",
                "tags   added, base, nightly, weekly",
                "y merge",
            ] {
                assert!(
                    text.contains(shown),
                    "{case}: `{shown}` missing:\n{lines:#?}"
                );
            }
            // `/srv/data/extra` is left out under `/srv/data`, which the
            // merge only does if the tree is laid out that way.
            assert_eq!(
                text.contains("/srv/data  (nested ones too, if backed up relative)"),
                case != "forty long paths",
                "{case}:\n{lines:#?}"
            );
        }
    }

    #[test]
    fn shift_m_needs_a_second_snapshot() {
        let mut app = boot_app_with_snapshots(vec![row_with_id("aaa")]);
        app.screen = Screen::Snapshots;
        app.list_state.select(Some(0));

        press(&mut app, KeyCode::Char('M'));

        assert!(matches!(app.screen, Screen::Snapshots));
        assert!(app.merge_first_id.is_none());
    }

    #[test]
    fn merge_is_confirmed_before_it_is_handed_to_the_main_loop() {
        let mut app = three_snapshots();
        press(&mut app, KeyCode::Char('M'));
        press(&mut app, KeyCode::Down);

        press(&mut app, KeyCode::Enter);

        // Picking only records the pair; nothing runs until `y`.
        assert!(matches!(app.screen, Screen::SnapshotMergeConfirm));
        assert_eq!(app.merge_first_id.as_deref(), Some("bbb"));
        assert_eq!(app.merge_second_id.as_deref(), Some("ccc"));
        // Newer first: the list is sorted newest first, so the lower row.
        let (newer, older) = app.merge_rows().expect("both rows are listed");
        assert_eq!((newer.id.as_str(), older.id.as_str()), ("bbb", "ccc"));

        // Backspace: the second pick was wrong, the first still stands.
        press(&mut app, KeyCode::Backspace);
        assert!(matches!(app.screen, Screen::SnapshotMergeSecond));
        assert_eq!(app.merge_first_id.as_deref(), Some("bbb"));
        assert!(app.merge_second_id.is_none());
        press(&mut app, KeyCode::Up);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.merge_second_id.as_deref(), Some("aaa"));
        let (newer, older) = app.merge_rows().expect("both rows are listed");
        assert_eq!((newer.id.as_str(), older.id.as_str()), ("aaa", "bbb"));

        press(&mut app, KeyCode::Char('y'));
        assert!(matches!(app.screen, Screen::SnapshotMerging));
        assert_eq!(app.merge_first_id.as_deref(), Some("bbb"));
        assert_eq!(app.merge_second_id.as_deref(), Some("aaa"));
    }

    #[test]
    fn merge_confirmation_esc_cancels_and_clears_the_scratch() {
        let mut app = three_snapshots();
        press(&mut app, KeyCode::Char('M'));
        press(&mut app, KeyCode::Enter);
        assert!(matches!(app.screen, Screen::SnapshotMergeConfirm));

        press(&mut app, KeyCode::Esc);

        assert!(matches!(app.screen, Screen::Snapshots));
        assert!(app.merge_first_id.is_none());
        assert!(app.merge_second_id.is_none());
    }

    #[test]
    fn u_on_a_merge_lock_error_retries_the_same_merge_after_unlocking() {
        let mut app = three_snapshots();
        app.screen = Screen::SnapshotMergeError(
            "unable to create lock in backend: repository is already locked \
             exclusively by PID 1 on host by someone"
                .into(),
        );
        app.merge_first_id = Some("aaa".into());
        app.merge_second_id = Some("bbb".into());

        press(&mut app, KeyCode::Char('u'));

        assert!(matches!(app.screen, Screen::Unlocking));
        assert_eq!(
            app.unlock_return,
            UnlockReturn::Merge,
            "the main loop must retry the merge after unlocking"
        );
        assert_eq!(app.merge_first_id.as_deref(), Some("aaa"));
        assert_eq!(app.merge_second_id.as_deref(), Some("bbb"));
    }

    #[test]
    fn non_lock_merge_error_dismisses_without_offering_unlock() {
        let mut app = three_snapshots();
        app.screen = Screen::SnapshotMergeError("these snapshots cannot be merged".into());
        app.merge_first_id = Some("aaa".into());
        app.merge_second_id = Some("bbb".into());

        press(&mut app, KeyCode::Char('u'));

        assert!(
            matches!(app.screen, Screen::Snapshots),
            "u must not unlock here"
        );
        assert!(app.merge_first_id.is_none());
        assert!(app.merge_second_id.is_none());
    }

    /// Unlike delete, tag edits and prune, a merge is not refused while a
    /// snapshot of the repository is shared over SMB: it only adds files, so
    /// it asks for the same non-exclusive lock the share holds. Proven against
    /// a real repository with the share's lock actually in place.
    #[test]
    fn a_merge_runs_while_a_snapshot_of_the_repository_is_shared() {
        let _guard = crate::lock::test_acquire_guard();
        let fixture = crate::testrepo::TestRepo::init("app-merge-share");
        fixture.backup(&[("a.txt", b"a\n")], &[]);
        std::fs::remove_file(fixture.source_path().join("a.txt")).unwrap();
        fixture.backup(&[("b.txt", b"b\n")], &[]);
        let list = crate::repo::load_snapshots(fixture.profile()).expect("list snapshots");
        let mut app = boot_on_profile(list.rows, fixture.profile().clone());
        app.snapshots_repository_id = Some(list.repository_id);
        app.list_state.select(Some(0));

        press(&mut app, KeyCode::Char('s'));
        app.start_smb_server();
        app.load_pending_share();
        assert!(
            matches!(app.screen, Screen::SmbShare),
            "{:?}",
            app.smb_error
        );
        assert!(app.smb_shared_here().is_some());
        press(&mut app, KeyCode::Esc);

        press(&mut app, KeyCode::Char('M'));
        assert!(
            matches!(app.screen, Screen::SnapshotMergeSecond),
            "M must not be refused"
        );
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('y'));
        assert!(matches!(app.screen, Screen::SnapshotMerging));

        // What the main loop does on this screen.
        let ids = [
            app.merge_first_id.clone().expect("first id"),
            app.merge_second_id.clone().expect("second id"),
        ];
        crate::repo::merge_snapshots(
            fixture.profile(),
            &ids,
            &Default::default(),
            &Default::default(),
        )
        .expect("the merge must run alongside the share's lock");
        assert_eq!(
            crate::repo::load_snapshots(fixture.profile())
                .expect("list snapshots")
                .rows
                .len(),
            3
        );
        assert!(app.smb_shared_here().is_some(), "the share is untouched");
    }

    #[test]
    fn parse_tag_list_normalizes() {
        assert_eq!(parse_tag_list(""), Vec::<String>::new());
        assert_eq!(parse_tag_list(" , ,"), Vec::<String>::new());
        assert_eq!(parse_tag_list("a"), vec!["a"]);
        assert_eq!(parse_tag_list(" a , b ,, a ,c "), vec!["a", "b", "c"]);
    }

    #[test]
    fn help_overlay_opens_and_the_next_key_only_closes_it() {
        let mut app = boot_app_with_snapshots(vec![row_with_id("aaa")]);
        app.screen = Screen::Snapshots;
        app.list_state.select(Some(0));

        press(&mut app, KeyCode::Char('?'));
        assert!(app.help_overlay);
        assert!(
            matches!(app.screen, Screen::Snapshots),
            "? must not navigate"
        );

        // `d` would normally open the delete flow. Dismissing the help must not
        // also act on the screen behind it.
        press(&mut app, KeyCode::Char('d'));
        assert!(!app.help_overlay);
        assert!(
            matches!(app.screen, Screen::Snapshots),
            "the key that closes the help must not also be handled",
        );
        assert!(app.delete_target.is_none());
    }

    #[test]
    fn info_overlay_opens_and_the_next_key_only_closes_it() {
        let mut app = boot_app_with_snapshots(vec![row_with_id("aaa")]);
        app.screen = Screen::Snapshots;
        app.list_state.select(Some(0));

        press(&mut app, KeyCode::Char('i'));
        assert!(app.snapshot_info_overlay);
        assert!(
            matches!(app.screen, Screen::Snapshots),
            "i must not navigate"
        );

        // `d` would normally open the delete flow. Dismissing the overlay must
        // not also act on the screen behind it.
        press(&mut app, KeyCode::Char('d'));
        assert!(!app.snapshot_info_overlay);
        assert!(
            matches!(app.screen, Screen::Snapshots),
            "the key that closes the overlay must not also be handled",
        );
        assert!(app.delete_target.is_none());
    }

    #[test]
    fn info_overlay_needs_a_selected_snapshot() {
        let mut app = boot_app_with_snapshots(vec![]);
        app.screen = Screen::Snapshots;

        press(&mut app, KeyCode::Char('i'));

        assert!(!app.snapshot_info_overlay);
        assert!(matches!(app.screen, Screen::Snapshots));
    }

    #[test]
    fn question_mark_is_inert_where_there_is_no_help() {
        let mut app = boot_app_with_snapshots(vec![]);
        app.screen = Screen::PruneConfirm;

        press(&mut app, KeyCode::Char('?'));

        assert!(!app.help_overlay);
        assert!(matches!(app.screen, Screen::PruneConfirm));
    }

    #[test]
    fn a_port_clash_explains_how_to_change_the_port() {
        let busy = smb_start_error(
            anyhow::anyhow!("localhost port 4456 is already in use on IPv4 (127.0.0.1:4456)"),
            4456,
        );
        assert!(busy.contains("--smb-port"), "{busy}");
        assert!(busy.contains("4456"), "{busy}");

        // Anything else is passed through untouched — a passphrase failure has
        // nothing to do with the port, and saying so would send the user off
        // chasing the wrong thing.
        let other = smb_start_error(anyhow::anyhow!("wrong password"), 4456);
        assert_eq!(other, "wrong password");
    }

    #[test]
    fn prune_flow_state_machine() {
        let mut app = boot_app_with_snapshots(vec![row("laptop", &[], &["/home"])]);
        app.screen = Screen::Snapshots;

        // p opens the confirmation, n backs out.
        press(&mut app, KeyCode::Char('p'));
        assert!(matches!(app.screen, Screen::PruneConfirm));
        press(&mut app, KeyCode::Char('n'));
        assert!(matches!(app.screen, Screen::Snapshots));

        // y hands off to the running screen (the worker is spawned by the
        // main loop, not the key handler), where keys are swallowed.
        press(&mut app, KeyCode::Char('p'));
        press(&mut app, KeyCode::Char('y'));
        assert!(matches!(app.screen, Screen::PruneRunning));
        press(&mut app, KeyCode::Char('q'));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.screen, Screen::PruneRunning));

        // The report screen scrolls and dismisses back to Snapshots with the
        // scroll offset reset for the next run.
        app.screen = Screen::PruneDone("line1\nline2\nline3".into());
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Down);
        assert_eq!(app.prune_scroll, 2);
        press(&mut app, KeyCode::Up);
        assert_eq!(app.prune_scroll, 1);
        press(&mut app, KeyCode::Char('G'));
        assert_eq!(app.prune_scroll, 2);
        press(&mut app, KeyCode::Char('g'));
        assert_eq!(app.prune_scroll, 0);
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.screen, Screen::Snapshots));
        assert_eq!(app.prune_scroll, 0);

        // A prune error dismisses on any key, back to the snapshot list —
        // including a lock conflict: the unstick pre-check already ran
        // restic's own stale-lock removal, so there is no `u` retry here.
        app.screen = Screen::PruneError("boom".into());
        press(&mut app, KeyCode::Char('x'));
        assert!(matches!(app.screen, Screen::Snapshots));
        app.screen = Screen::PruneError(
            "unable to create lock in backend: repository is already locked \
             exclusively by PID 1 on host by someone"
                .into(),
        );
        press(&mut app, KeyCode::Char('u'));
        assert!(matches!(app.screen, Screen::Snapshots));
    }

    #[test]
    fn click_to_index_maps_interior_rows_through_offset() {
        // A bordered 20×10 list at terminal (5, 2): borders consume row 2,
        // row 11, col 5 and col 24. Interior rows are 3..=10.
        let area = Rect {
            x: 5,
            y: 2,
            width: 20,
            height: 10,
        };
        // Clicking the first interior row (row=3) with offset=0 → idx 0.
        assert_eq!(click_to_index(area, 0, 100, 3, 10, 0), Some(0));
        // Last interior row (row=10) with offset=0 → idx 7.
        assert_eq!(click_to_index(area, 0, 100, 10, 10, 0), Some(7));
        // Same click with offset=4 → idx 11.
        assert_eq!(click_to_index(area, 4, 100, 10, 10, 0), Some(11));
    }

    #[test]
    fn click_to_index_rejects_borders_and_outside() {
        let area = Rect {
            x: 5,
            y: 2,
            width: 20,
            height: 10,
        };
        // Top border row.
        assert_eq!(click_to_index(area, 0, 100, 2, 10, 0), None);
        // Bottom border row.
        assert_eq!(click_to_index(area, 0, 100, 11, 10, 0), None);
        // Left border column.
        assert_eq!(click_to_index(area, 0, 100, 5, 5, 0), None);
        // Right border column.
        assert_eq!(click_to_index(area, 0, 100, 5, 24, 0), None);
        // Above and below the rect entirely.
        assert_eq!(click_to_index(area, 0, 100, 0, 10, 0), None);
        assert_eq!(click_to_index(area, 0, 100, 99, 10, 0), None);
    }

    #[test]
    fn click_to_index_clamps_to_list_length() {
        let area = Rect {
            x: 0,
            y: 0,
            width: 10,
            height: 10,
        };
        // Interior rows 1..=8, but only 3 items in the list.
        assert_eq!(click_to_index(area, 0, 3, 1, 5, 0), Some(0));
        assert_eq!(click_to_index(area, 0, 3, 3, 5, 0), Some(2));
        // Row 4 is the empty area past the last item.
        assert_eq!(click_to_index(area, 0, 3, 4, 5, 0), None);
        // Empty list rejects all clicks.
        assert_eq!(click_to_index(area, 0, 0, 1, 5, 0), None);
    }

    #[test]
    fn click_to_index_skips_header_rows() {
        let area = Rect {
            x: 5,
            y: 2,
            width: 20,
            height: 10,
        };
        // With 1 header row, first data row is row=4 (border + header).
        assert_eq!(click_to_index(area, 0, 100, 3, 10, 1), None);
        assert_eq!(click_to_index(area, 0, 100, 4, 10, 1), Some(0));
        assert_eq!(click_to_index(area, 0, 100, 10, 10, 1), Some(6));
    }

    fn list_state_at(offset: usize, selected: usize) -> ListState {
        ListState::default()
            .with_offset(offset)
            .with_selected(Some(selected))
    }

    #[test]
    fn page_select_forward_advances_viewport_and_selects_top() {
        // First PageDown from the top: viewport jumps from 0 to page_size,
        // cursor lands on the first item of the new page.
        let mut s = list_state_at(0, 0);
        page_select(&mut s, 25, true, 10);
        assert_eq!(s.offset(), 10);
        assert_eq!(s.selected(), Some(10));
        // Subsequent PageDown advances another full page.
        page_select(&mut s, 25, true, 10);
        assert_eq!(s.offset(), 20);
        assert_eq!(s.selected(), Some(20));
    }

    #[test]
    fn page_select_forward_clamps_to_last_item_on_last_page() {
        // Already on the last (partial) page — can't advance a full page,
        // so cursor moves to the last item.
        let mut s = list_state_at(20, 20);
        page_select(&mut s, 25, true, 10);
        assert_eq!(s.selected(), Some(24));
        // Pressing again is a no-op.
        page_select(&mut s, 25, true, 10);
        assert_eq!(s.selected(), Some(24));
    }

    #[test]
    fn page_select_forward_handles_list_shorter_than_page() {
        // Whole list fits on one page — first PageDown goes straight to last.
        let mut s = list_state_at(0, 0);
        page_select(&mut s, 5, true, 10);
        assert_eq!(s.selected(), Some(4));
    }

    #[test]
    fn page_select_backward_advances_viewport_and_selects_top() {
        // PageUp from a deep page rewinds the viewport by page_size and
        // selects the first item of the new viewport.
        let mut s = list_state_at(15, 24);
        page_select(&mut s, 25, false, 10);
        assert_eq!(s.offset(), 5);
        assert_eq!(s.selected(), Some(5));
        // Another PageUp clamps to offset 0, cursor on index 0.
        page_select(&mut s, 25, false, 10);
        assert_eq!(s.offset(), 0);
        assert_eq!(s.selected(), Some(0));
    }

    #[test]
    fn page_select_handles_empty_list() {
        let mut s = list_state_at(0, 0);
        page_select(&mut s, 0, true, 10);
        assert_eq!(s.selected(), None);
    }
}

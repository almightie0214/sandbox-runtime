//! Cross-broker state DB for `srt-win acl` — refcount additive
//! sandbox-user ACEs (grant ALLOW / stamp DENY) so the LAST broker
//! to release a path can drop the ACE.
//!
//! TWO stores, split by scope and by writer:
//!
//! - SESSION store (`%USERPROFILE%\.theora-sandbox\state.db`,
//!   per-user): brokers / ace_holders / working_aces, and the
//!   holderless `persistent_*` tables of `crate::persist`. These rows
//!   DRIVE ACL mutations on the owning user's files, so they are
//!   only trustworthy while only that user (and admins) can write
//!   them — the directory is stamped real-user-only on every open.
//! - MACHINE state (`HKLM\SOFTWARE\theora-sandbox` — see
//!   `crate::reg` — plus the `ca\` key material under
//!   `%ProgramData%\theora-sandbox`): install-owned, admin-written,
//!   read unprivileged. Not this module's concern beyond
//!   [`machine_store_dir`] and the recompose ambient fold-in.
//!
//! ## Disk-is-truth invariant
//!
//! A row is a refcount edge + `file_id` identity check. It NEVER
//! asserts on-disk state. Every add/drop/crash-recover routes
//! through [`recompose_at`], which reads the live `working_aces`
//! rows for the path and converges the on-disk ACEs for the
//! sandbox SID to exactly that set (walk-and-filter, no PROTECTED
//! rewrite, no SD snapshot). A poisoned row therefore degrades to
//! "sandbox user has an extra ACE the user can manually remove",
//! never to attacker-chosen permissions on the user's own files.
//!
//! ## Locking and crash safety
//!
//! Every `acl stamp|grant|restore|revoke|recover` runs under an
//! exclusive file lock on `.acl-init.lock` in the per-user session
//! dir (see `InitMutex::acquire` for why a file lock and not a
//! named mutex). The lock — NOT a DB transaction — serializes
//! whole operations across the user's brokers; the kernel drops it
//! when a holder dies, and crash-recovery runs unconditionally at
//! every acquire.
//!
//! There is deliberately NO single enclosing transaction. Each
//! path's (FS mutation + row change) commits independently so a
//! failure on path Y can't revert path X. The one ordering rule is
//! record-first: upsert, THEN `SetNamedSecurityInfoW`. A crash
//! between leaves a row whose ACE hasn't been written; the next
//! call re-derives and reapplies. A release commits its row changes
//! only after the converge succeeded, and a holder's deny rows are
//! never released while one of its grants may still be on disk.

use anyhow::{Context, Result, anyhow, bail};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use windows::Win32::Foundation::{FILETIME, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    WaitForSingleObject,
};

use crate::acl::{self, SbAce};
use crate::path_id::{self, FileId};

/// Holder PID — the LONG-LIVED process that owns a set of stamps
/// (the Node host in production), NOT the ephemeral `srt-win acl`
/// CLI process. Newtype to avoid confusing it with arbitrary PIDs
/// at call sites; the SQLite `brokers.pid` column stores the bare
/// `u32`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HolderPid(pub u32);

impl std::str::FromStr for HolderPid {
    type Err = std::num::ParseIntError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse::<u32>().map(HolderPid)
    }
}

/// Per-user session DB (brokers / ace_holders / working_aces).
const SESSION_SCHEMA_VERSION: i64 = 8;

const SESSION_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS brokers (
  pid                 INTEGER PRIMARY KEY,
  process_create_time INTEGER NOT NULL,
  started_at          INTEGER NOT NULL
);
-- Additive explicit ACEs for the sandbox user. kind ∈
-- {'grant','deny','deny_fdc'}: `acl grant` writes ALLOW rows,
-- `acl stamp` writes DENY rows on the target plus a `deny_fdc`
-- row on the parent. Stores no original_sd — restore is a
-- walk-and-filter that drops the SID's ACEs, not a full-SD
-- restore. One row per (path, kind); a path may carry one grant
-- AND one deny (the recompose chokepoint applies both).
-- Refcounted via ace_holders.
CREATE TABLE IF NOT EXISTS working_aces (
  canonical_path TEXT NOT NULL,
  kind           TEXT NOT NULL,
  file_id        BLOB NOT NULL,
  -- The effective mask currently on disk: the MAX across live
  -- holders' want_mask (recomputed on every holder add/drop).
  mask           TEXT NOT NULL,
  PRIMARY KEY (canonical_path, kind)
);
CREATE TABLE IF NOT EXISTS ace_holders (
  canonical_path TEXT    NOT NULL,
  kind           TEXT    NOT NULL,
  pid            INTEGER NOT NULL REFERENCES brokers(pid) ON DELETE CASCADE,
  -- THIS holder's requested mask. The on-disk ACE is the MAX
  -- across live holders; release recomputes it so a holder that
  -- escalated the mask doesn't leave it escalated past its exit.
  want_mask      TEXT    NOT NULL,
  PRIMARY KEY (canonical_path, kind, pid)
);
CREATE INDEX IF NOT EXISTS ace_holders_by_pid ON ace_holders (pid);
-- Filesystem objects `acl stamp` created (empty file at a
-- non-existent deny target + any missing intermediate dirs) so a
-- Deny ACE could be stamped on the exact path. Placeholders are
-- PERMANENT once created (leave-in-place — never deleted by
-- restore/recover, so a user who wrote into one cannot lose data).
-- The record exists so a LATER holder denying the same or a
-- descendant path can discover and hold the full ancestor chain
-- (`Locked::placeholder_ancestors_of`) — otherwise releasing the
-- creating holder would strip intermediates the later holder
-- depends on.
CREATE TABLE IF NOT EXISTS placeholders (
  canonical_path TEXT PRIMARY KEY
);
-- Write roots whose grant is kept between sessions (`persist.rs`):
-- the root's capability SID, keyed by canonical path, valid for the
-- object with this file id. No holders: removed by `acl forget`.
CREATE TABLE IF NOT EXISTS create_roots (
  canonical_path TEXT PRIMARY KEY, file_id BLOB NOT NULL, capability_sid TEXT NOT NULL,
  sandbox_sid TEXT NOT NULL, group_sid TEXT NOT NULL, added INTEGER NOT NULL
);
-- Exclusive, initially empty disposable roots. Only these rows authorize deletion.
CREATE TABLE IF NOT EXISTS private_temp_roots (
  canonical_path TEXT PRIMARY KEY REFERENCES create_roots(canonical_path) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS create_children (
  root TEXT NOT NULL REFERENCES create_roots(canonical_path) ON DELETE CASCADE,
  name TEXT NOT NULL, file_id INTEGER NOT NULL, PRIMARY KEY(root, name)
);
CREATE TABLE IF NOT EXISTS create_cleanup_errors (
  root TEXT PRIMARY KEY REFERENCES create_roots(canonical_path) ON DELETE CASCADE,
  reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS persistent_roots (
  canonical_path TEXT PRIMARY KEY,
  file_id        BLOB NOT NULL,
  capability_sid TEXT NOT NULL
);
-- Sandbox-GROUP deny ACEs kept with a persistent root (same kinds
-- and masks as `working_aces`, never 'grant'). No holders: added and
-- widened by session starts, removed with `root` by `acl forget`.
CREATE TABLE IF NOT EXISTS persistent_denies (
  canonical_path TEXT NOT NULL,
  kind           TEXT NOT NULL,
  file_id        BLOB NOT NULL,
  mask           TEXT NOT NULL,
  root           TEXT NOT NULL,
  PRIMARY KEY (canonical_path, kind)
);
-- One row per path whose persistent ACEs were written: `spec` is the
-- intended ACE list plus any previous entries until completion, so
-- replay knows what may still be inherited. `done` is 0 before the write
-- until it returned. A session start skips the write only on a row
-- with `done = 1` for the same list and file id; crash recovery
-- replays a row left at 0. A partial propagation (2) is retried at
-- the next grant, where the caller can report remaining warnings.
CREATE TABLE IF NOT EXISTS persistent_writes (
  canonical_path TEXT PRIMARY KEY,
  file_id        BLOB NOT NULL,
  spec           TEXT NOT NULL,
  done           INTEGER NOT NULL
);
-- Paths the profile read grant (`profile.rs`) wrote on, and what each
-- carries: 'container', 'granted', 'file' or 'denied'. Valid for the
-- object with this file id (empty until the object was opened).
-- `created` is 1 for a directory the grant created empty. No holders:
-- removed by `profile forget`. Added without a schema version change:
-- the table is created by the first read-write open.
CREATE TABLE IF NOT EXISTS profile_paths (
  canonical_path TEXT PRIMARY KEY,
  file_id        BLOB NOT NULL,
  kind           TEXT NOT NULL,
  created        INTEGER NOT NULL
);
-- Entries of the profile read grant being taken back: one row from
-- before the first walk or change of kind until the whole tree has been
-- checked. `kind` is what the path carried, `wanted` what it is to carry
-- (NULL: nothing), and `class`/`reason` the last failure. Added without a
-- schema version change, as above.
CREATE TABLE IF NOT EXISTS profile_revokes (
  canonical_path TEXT PRIMARY KEY,
  file_id        BLOB NOT NULL,
  kind           TEXT NOT NULL,
  created        INTEGER NOT NULL,
  wanted         TEXT,
  class          TEXT NOT NULL,
  reason         TEXT NOT NULL
);
"#;

/// Outcome of a crash-recovery pass.
#[derive(Debug, Default)]
pub struct RecoveryReport {
    pub dead_brokers: u32,
    /// Orphaned `working_aces` rows whose ACE was revoked.
    pub aces_revoked: u32,
    /// Grant paths of dead holders (or holderless rows) that could
    /// not be released this pass. Their rows — and the same holder's
    /// deny rows — are kept for the next recovery.
    pub grants_pending: Vec<String>,
    /// Grant paths whose record `acl recover --force` dropped without
    /// locating the object; the ACE may still be on disk.
    pub grants_dropped: Vec<String>,
}

/// RAII guard for the init lock — an exclusive `LockFileEx` range
/// lock on `.acl-init.lock` inside the per-user session dir.
///
/// A FILE lock, not a named mutex, on purpose: the sandbox child
/// shares the broker's Terminal-Services session, and Windows named
/// objects are first-come — a child could CREATE the well-known
/// name before the broker and sit on it (create-first squatting
/// bypasses any DACL we would put on our own object; confirmed
/// empirically — a sandboxed `New-Object Threading.Mutex` held the
/// old `Local\` name and stalled the owner's acl ops for the full
/// timeout). The lock file lives in the session dir, whose DACL
/// excludes the sandbox child, so there is nothing for it to squat;
/// and the kernel releases file locks when the holder dies, which
/// also retires the abandoned-mutex special case (crash recovery
/// runs at every acquire regardless).
struct InitMutex {
    file: std::fs::File,
    _watch: Option<crate::permission_idle::Watch>,
}
impl Drop for InitMutex {
    fn drop(&mut self) {
        use std::os::windows::fs::FileExt;
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Storage::FileSystem::UnlockFile;
        let file = &self.file;
        // The word goes before the lock does: a waiter never reads
        // "a profile operation" of a holder that has let go.
        if MARKED.swap(false, std::sync::atomic::Ordering::SeqCst) {
            let _ = file.seek_write(&[b'\n'; LOCK_WORD_LEN], LOCK_WORD_AT);
        }
        unsafe {
            let _ = UnlockFile(HANDLE(file.as_raw_handle()), 0, 0, 1, 0);
        }
    }
}

/// This process wrote the profile-operation word and clears it when
/// its outermost guard goes.
static MARKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Where in the lock file the holder says it is a profile operation,
/// and how long that word is: `profile <pid>`, padded with newlines.
const LOCK_WORD_AT: u64 = 8;
const LOCK_WORD_LEN: usize = 24;

fn lock_file_path() -> Result<PathBuf> {
    Ok(session_store_dir()?.join(".acl-init.lock"))
}

/// Say that the lock this process holds is held for a profile
/// operation that is GOING AHEAD — called after the quiet check, so a
/// command that takes the lock only to refuse never says so.
pub fn mark_profile_operation() -> Result<()> {
    use std::os::windows::fs::FileExt;
    let mut word = [b'\n'; LOCK_WORD_LEN];
    let text = format!("profile {}", std::process::id());
    word[..text.len()].copy_from_slice(text.as_bytes());
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(lock_file_path()?)
        .context("open the init lock to mark it")?;
    file.seek_write(&word, LOCK_WORD_AT)
        .context("mark the init lock")?;
    MARKED.store(true, std::sync::atomic::Ordering::SeqCst);
    Ok(())
}

/// Whether the lock file's word names a profile operation of a process
/// that is still running. No word, another shape or a dead pid is not one.
fn word_says_profile_operation(file: &std::fs::File) -> bool {
    use std::os::windows::fs::FileExt;
    let mut word = [0u8; LOCK_WORD_LEN];
    if !file
        .seek_read(&mut word, LOCK_WORD_AT)
        .is_ok_and(|n| n == LOCK_WORD_LEN)
    {
        return false;
    }
    profile_word_pid(&word).is_some_and(pid_is_running)
}

/// The pid in a profile-operation word; `None` for anything else.
fn profile_word_pid(word: &[u8]) -> Option<u32> {
    std::str::from_utf8(word)
        .ok()?
        .trim_end_matches('\n')
        .strip_prefix("profile ")?
        .parse()
        .ok()
}

fn pid_is_running(pid: u32) -> bool {
    pid == std::process::id() || process_create_times().is_ok_and(|all| all.contains_key(&pid))
}

/// Whether a profile operation is running right now: the init lock is
/// held, and held for one.
pub fn profile_operation_running() -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Storage::FileSystem::{
        LOCK_FILE_FLAGS, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, UnlockFile,
    };
    use windows::Win32::System::IO::OVERLAPPED;
    let Ok(file) = lock_file_path().and_then(|p| {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(p)
            .map_err(Into::into)
    }) else {
        return false;
    };
    let mut ov = OVERLAPPED::default();
    let free = unsafe {
        LockFileEx(
            HANDLE(file.as_raw_handle()),
            LOCK_FILE_FLAGS(LOCKFILE_EXCLUSIVE_LOCK.0 | LOCKFILE_FAIL_IMMEDIATELY.0),
            None,
            1,
            0,
            &mut ov,
        )
    }
    .is_ok();
    if free {
        unsafe {
            let _ = UnlockFile(HANDLE(file.as_raw_handle()), 0, 0, 1, 0);
        }
        return false;
    }
    word_says_profile_operation(&file)
}

/// The init lock is held for a profile grant or forget, which takes
/// long: the caller was not made to wait it out. Exit code
/// [`EXIT_PROFILE_BUSY`] at the top level.
#[derive(Debug)]
pub struct ProfileBusy;

impl std::fmt::Display for ProfileBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the read grant on the user profile is being written or removed \
             (`srt-win profile grant` / `profile forget`); nothing can start until it is done",
        )
    }
}

impl std::error::Error for ProfileBusy {}

/// Exit code of any command that needed the init lock while a profile
/// grant or forget held it.
pub const EXIT_PROFILE_BUSY: i32 = 25;

/// How long a caller waits before asking whether a profile operation holds it.
const PROFILE_BUSY_AFTER_MS: u64 = 3_000;

impl InitMutex {
    fn acquire() -> Result<Self> {
        use std::os::windows::fs::FileExt;
        let file = Self::open_file()?;
        Self::wait_for_lock(&file)?;
        let watch = crate::permission_idle::watch(
            crate::permission_idle::DEFAULT_MS,
            "permission lock holder",
        )?;
        // Clear the profile marker a killed holder may have left behind.
        file.seek_write(&[b'\n'; LOCK_WORD_LEN], LOCK_WORD_AT)
            .context("clear the init lock's word")?;
        Ok(Self {
            file,
            _watch: watch,
        })
    }

    fn open_file() -> Result<std::fs::File> {
        let dir = session_store_dir()?;
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("create_dir_all {}", dir.display()))?;
        let path = lock_file_path()?;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            // Never truncate: byte 0 carries the kernel byte-range lock, the
            // bytes at `LOCK_WORD_AT` the holder's word.
            .truncate(false)
            .open(&path)
            .with_context(|| format!("open init-lock file {}", path.display()))
    }

    fn wait_for_lock(file: &std::fs::File) -> Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Storage::FileSystem::{
            LOCK_FILE_FLAGS, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
        };
        use windows::Win32::System::IO::OVERLAPPED;
        const POLL_MS: u64 = 100;
        let started = std::time::Instant::now();
        // A full profile operation marks the file only after recovery and
        // the session check. A blocking lock would miss that later marker.
        crate::permission_idle::waiting(|| {
            loop {
                let mut ov = OVERLAPPED::default();
                let r = unsafe {
                    LockFileEx(
                        HANDLE(file.as_raw_handle()),
                        LOCK_FILE_FLAGS(LOCKFILE_EXCLUSIVE_LOCK.0 | LOCKFILE_FAIL_IMMEDIATELY.0),
                        None,
                        1,
                        0,
                        &mut ov,
                    )
                };
                match r {
                    Ok(()) => break Ok(()),
                    Err(e)
                        if e.code() == windows::Win32::Foundation::ERROR_LOCK_VIOLATION.into() => {}
                    Err(e) => return Err(e).context("lock session state"),
                }
                // Held. After the short wait: if it is held for the walk
                // of a profile, say so now.
                if started.elapsed() >= std::time::Duration::from_millis(PROFILE_BUSY_AFTER_MS)
                    && word_says_profile_operation(file)
                {
                    return Err(anyhow::Error::new(ProfileBusy));
                }
                std::thread::sleep(std::time::Duration::from_millis(POLL_MS));
            }
        })
    }
}

/// The one seam through which install-time flows (ambient deny
/// stamping/clearing) serialize against this user's brokers —
/// acquire the session init lock without opening the session DB.
pub fn acquire_session_lock() -> Result<impl Drop> {
    InitMutex::acquire()
}

/// Every holder row whose process is alive, except those of `except`.
/// Fails if the process list cannot be read. Call under the init lock,
/// after crash recovery.
pub fn live_holders(db: &Locked, except: Option<u32>) -> Result<Vec<KeptHolder>> {
    live_holders_with(db.conn(), except, alive_by_one_snapshot()?)
}

fn live_holders_with(
    conn: &Connection,
    except: Option<u32>,
    alive: impl Fn(u32, i64) -> bool,
) -> Result<Vec<KeptHolder>> {
    let rows: Vec<(i64, i64, String, String)> = query_vec(
        conn,
        "SELECT h.pid, b.process_create_time, h.kind, h.canonical_path \
         FROM ace_holders h JOIN brokers b ON b.pid = h.pid \
         ORDER BY h.pid, h.kind, h.canonical_path",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    Ok(rows
        .into_iter()
        .filter(|&(pid, ct, _, _)| Some(pid as u32) != except && alive(pid as u32, ct))
        .map(|(pid, _, kind, path)| KeptHolder {
            pid: pid as u32,
            kind,
            path,
        })
        .collect())
}

/// A waitable handle on the live process `pid` if it is recorded as a
/// session; `None` if it is not recorded or gone (the command then holds
/// for itself); an error if it is recorded, alive and cannot be watched.
pub fn watch_session(pid: u32) -> Result<Option<(crate::util::OwnedHandle, Option<String>)>> {
    let Ok(Some(conn)) = open_db_ro() else {
        return Ok(None);
    };
    let recorded = conn
        .query_row(
            "SELECT b.process_create_time FROM ace_holders h JOIN brokers b ON b.pid = h.pid \
             WHERE h.pid = ?1 AND h.kind = ?2",
            params![pid as i64, KIND_KEPT_PROFILE],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .ok()
        .flatten();
    let Some(recorded) = recorded else {
        return Ok(None);
    };
    if !(DISK.alive)(pid, recorded) {
        return Ok(None);
    }
    let opened = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION
                | windows::Win32::System::Threading::PROCESS_SYNCHRONIZE,
            false,
            pid,
        )
    };
    let h = match opened {
        Ok(h) if !h.is_invalid() => crate::util::OwnedHandle(h),
        // Gone between the look and the open.
        _ if !(DISK.alive)(pid, recorded) => return Ok(None),
        Ok(_) => bail!("the session this command belongs to (process {pid}) cannot be watched"),
        Err(e) => {
            return Err(e).with_context(|| {
                format!("the session this command belongs to (process {pid}) cannot be watched")
            });
        }
    };
    // The handle is the holder's, not that of a process that has its
    // pid since: by the creation time read THROUGH it.
    let created = process_create_time(h.raw())
        .with_context(|| format!("the session's process {pid} cannot be identified"))?;
    if created != recorded || unsafe { WaitForSingleObject(h.raw(), 0) } == WAIT_OBJECT_0 {
        return Ok(None);
    }
    Ok(Some((h, guard_sid(&conn, pid)?)))
}

/// Open (creating if needed) the per-user SESSION DB. Stamps the
/// parent directory real-user-only on EVERY open — rows here are
/// TRUSTED because only the owning user (and admins) can write
/// them, which is exactly why session bookkeeping must not live in
/// the Users-writable machine store.
pub fn open_db() -> Result<Connection> {
    let dir = session_store_dir()?;
    std::fs::create_dir_all(&dir).with_context(|| format!("create_dir_all {}", dir.display()))?;
    // Stamp the directory `(OI)(CI)` real-user-only so the sandbox
    // child cannot tamper with state.db / -wal / -shm. Done on
    // EVERY open, not just first creation: defense-in-depth — the
    // child runs as a different user, but a working-tree grant
    // could otherwise expose this directory if it lives under a
    // granted root. `SetNamedSecurityInfoW` is
    // idempotent, so re-stamping an already-correct dir is a no-op.
    // Best-effort: if it fails we proceed (the default profile
    // DACL already excludes the separate `theora-sandbox`
    // user; the explicit stamp + sandbox-users DENY below is
    // belt-and-braces against a working-tree ALLOW grant covering
    // this directory) and warn so the test harness can assert. We
    // own this directory, so a user-applied custom DACL on it is
    // NOT preserved — it is rewritten on every open by design.
    let dir_str = dir.to_str().ok_or_else(|| {
        anyhow!(
            "state-DB directory path '{}' is not representable as \
             UTF-8 (contains unpaired surrogates); not supported",
            dir.display()
        )
    })?;
    // Include the sandbox-users DENY when the install has
    // provisioned that group. The credential file in this
    // directory is machine-scope DPAPI — readable-by-sandbox =
    // decryptable-by-sandbox — so the DENY is load-bearing once
    // the separate-user runner exists. The lookup distinguishes
    // "group genuinely absent" (install never run / older install
    // → DENY skipped, broker-only allow set still excludes the
    // sandbox user) from a transient SAM/LSA failure — the latter
    // is surfaced rather than silently dropping a security ACE.
    let deny_sid = match crate::sid::lookup_account_sid(crate::user::SANDBOX_GROUP) {
        Ok(s) => Some(s),
        Err(e) => {
            match crate::sid::sid_account_exists("S-1-5-32-545") {
                // BUILTIN\Users always maps; if it does, SAM is up
                // and the sandbox group is genuinely absent.
                Ok(crate::sid::SidExistence::Mapped) => None,
                _ => {
                    diagnostic!(
                        "srt-win: WARNING: cannot resolve \
                         '{}' to add the state-dir DENY ACE \
                         ({e:#}); the broker-only allow set \
                         still excludes the sandbox user, but \
                         the explicit DENY is omitted for this \
                         stamp",
                        crate::user::SANDBOX_GROUP,
                    );
                    None
                }
            }
        }
    };
    if let Err(e) = acl::stamp_dir_inheriting(dir_str, deny_sid.as_deref()) {
        diagnostic!(
            "srt-win: WARNING: failed to stamp state-DB dir {} \
             broker-only: {e:#}",
            dir.display()
        );
    }
    open_db_at(
        &dir.join("state.db"),
        SESSION_SCHEMA_SQL,
        SESSION_SCHEMA_VERSION,
    )
}

/// Filter on `release_aces` for the deny-ACE lifecycle.
pub const KIND_DENY: &[&str] = &[
    "deny",
    "deny_fdc",
    "deny_delete",
    "session_write",
    "session_fdc",
];
/// Filter on `release_aces` for the grant lifecycle.
pub const KIND_GRANT: &[&str] = &["grant", "traverse"];
/// Holder rows with no ACE behind them: a session is running on a kept
/// write root (`kept_root`) or exists at all (`profile`). They go when the
/// session releases, or when crash recovery finds the holder dead.
pub const KIND_KEPT_ROOT: &str = "kept_root";
pub const KIND_KEPT_PROFILE: &str = "profile";
/// What a `profile` hold names. It is one resource — the calling
/// user's profile read grant, whether or not one is recorded at the
/// moment — and not a path.
pub const KEPT_PROFILE_PATH: &str = "(profile)";

/// A live session, other than the caller's, running on a kept grant.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct KeptHolder {
    pub pid: u32,
    /// [`KIND_KEPT_ROOT`] or [`KIND_KEPT_PROFILE`].
    pub kind: String,
    pub path: String,
}

/// The kept-grant holds of every holder but `except` whose process is
/// alive ([`Disk::alive`]: same PID, same creation time).
fn kept_holders_with(
    conn: &Connection,
    except: i64,
    alive: impl Fn(u32, i64) -> bool,
) -> Result<Vec<KeptHolder>> {
    let rows: Vec<(i64, i64, String, String)> = query_vec(
        conn,
        "SELECT h.pid, b.process_create_time, h.kind, h.canonical_path \
         FROM ace_holders h JOIN brokers b ON b.pid = h.pid \
         WHERE h.kind IN ('kept_root', 'profile') AND h.pid != ?1 \
         ORDER BY h.pid, h.kind, h.canonical_path",
        params![except],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    Ok(rows
        .into_iter()
        .filter(|&(pid, ct, _, _)| alive(pid as u32, ct))
        .map(|(pid, _, kind, path)| KeptHolder {
            pid: pid as u32,
            kind,
            path,
        })
        .collect())
}

/// `prepare → query_map → collect` with one error context. Shared
/// by every "list of T from one query" site so error plumbing is
/// edited once.
fn query_vec<T, P: rusqlite::Params>(
    conn: &Connection,
    sql: &str,
    p: P,
    row: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    let mut s = conn
        .prepare(sql)
        .with_context(|| format!("prepare: {sql}"))?;
    let it = s
        .query_map(p, row)
        .with_context(|| format!("query: {sql}"))?;
    let mut v = Vec::new();
    for r in it {
        v.push(r.with_context(|| format!("row: {sql}"))?);
    }
    Ok(v)
}

/// Read-only open of the per-user SESSION DB. Returns `None` if it
/// doesn't exist yet. No mutex, no `create_dir_all`, no dir-stamp,
/// no schema apply.
pub fn open_db_ro() -> Result<Option<Connection>> {
    open_ro_at(&session_store_dir()?.join("state.db"))
}

fn open_ro_at(path: &std::path::Path) -> Result<Option<Connection>> {
    let schema_version = SESSION_SCHEMA_VERSION;
    let path = path.to_path_buf();
    // Degrade, don't fail: a garbage/unreadable session DB must read
    // as "nothing recorded" — an Err here would propagate through
    // crash_recovery into every acl op for this user. The RW open
    // path renames a corrupt file away and recreates it.
    match path.try_exists() {
        Ok(false) => return Ok(None),
        Ok(true) => {}
        Err(e) => bail!(
            "cannot determine state-DB presence at {}: {e}",
            path.display()
        ),
    }
    let conn = Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("sqlite open RO {}", path.display()))?;
    conn.pragma_update(None, "busy_timeout", 5000)?;
    // Schema-mismatch chokepoint: a v≠SCHEMA_VERSION DB is from an
    // older install whose `sandbox_user` row is stranded. Reading
    // it would surface a stale credential. Return None so
    // `srt-win user status` reports `provisioned=false` and the TS
    // dependency-check tells the user to re-run `srt-win install`
    // (which routes through `open_db_at()` → renames the stale DB
    // to `.bak` and creates fresh) at the start of the session,
    // not mid-exec. Also covers a DB
    // with no schema at all (`open_db_at` crashed between
    // `Connection::open` and `execute_batch(SCHEMA_SQL)`): ver==0
    // and there's no `sandbox_user` row, so "not provisioned yet"
    // is the right answer.
    let ver: i64 = match conn.query_row("PRAGMA user_version", [], |r| r.get(0)) {
        Ok(v) => v,
        Err(e) => {
            diagnostic!(
                "srt-win: state DB at {} is unreadable ({e}); treating \
                 as not provisioned. Re-run `srt-win install` to \
                 recreate it.",
                path.display(),
            );
            return Ok(None);
        }
    };
    if ver != schema_version {
        if ver != 0 {
            diagnostic!(
                "srt-win: state DB at {} is at schema v{ver} \
                 (expected v{schema_version}); treating as not \
                 provisioned. Re-run `srt-win install` to migrate.",
                path.display(),
            );
        }
        return Ok(None);
    }
    Ok(Some(conn))
}

/// Open at an arbitrary path with the given schema + version.
/// Tests use `:memory:`.
pub(crate) fn open_db_at(
    path: &std::path::Path,
    schema_sql: &str,
    schema_version: i64,
) -> Result<Connection> {
    // Schema mismatch → rename + recreate. No ALTER/DROP migration:
    // the old DB is preserved (debugging/recovery) at
    // state.db.v<old>.<ts>.bak alongside `path`, and a fresh DB is
    // created at the expected schema. The next recovery converges
    // from the fresh (empty) rows. A PRE-SPLIT per-user DB carried
    // the DPAPI cred blob in its `sandbox_user` row (machine-scope:
    // readable = decryptable), so the blob is scrubbed from the
    // .bak below before anything else can read it. The .bak keeps
    // its directory's DACL (real-user-only stamp); no per-file
    // stamp.
    if path.exists() {
        let probe = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY);
        if let Ok(c) = probe {
            // A garbage (non-SQLite) file fails the pragma — mark it
            // ver -1 so it takes the rename-away path below instead
            // of reaching the schema apply (which would hard-error
            // forever on a file any local user can plant).
            let ver: i64 = c
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap_or(-1);
            drop(c);
            if ver != 0 && ver != schema_version {
                let dir = path
                    .parent()
                    .ok_or_else(|| anyhow!("state DB path '{}' has no parent", path.display()))?;
                let stem = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("state.db");
                let ts = unix_now();
                let bak = dir.join(format!("{stem}.v{ver}.{ts}.bak"));
                std::fs::rename(path, &bak).map_err(|e| {
                    // SQLite's win32 VFS opens with no
                    // FILE_SHARE_DELETE; another live broker holds
                    // the file → rename fails 32 here where DROP
                    // TABLE under WAL would have succeeded.
                    if e.raw_os_error() == Some(32) {
                        anyhow!(
                            "rename incompatible state DB {} → {}: {e} \
                             — the DB is open in another process \
                             (likely a running srt-win/broker); close \
                             it and retry",
                            path.display(),
                            bak.display()
                        )
                    } else {
                        anyhow::Error::new(e).context(format!(
                            "rename incompatible state DB {} → {}",
                            path.display(),
                            bak.display()
                        ))
                    }
                })?;
                // WAL sidecars too (best-effort — they hold no cred,
                // only journal pages of it).
                for ext in ["-wal", "-shm"] {
                    let p = dir.join(format!("{stem}{ext}"));
                    let to = dir.join(format!("{stem}.v{ver}.{ts}.bak{ext}"));
                    let _ = std::fs::rename(&p, &to);
                }
                // Best-effort cred scrub (pre-split schemas only —
                // absent table/column is fine).
                if let Ok(bc) = Connection::open(&bak) {
                    let _ = bc.execute("UPDATE sandbox_user SET cred = x''", []);
                }
                diagnostic!(
                    "srt-win: state DB at schema v{ver} found, expected \
                     v{schema_version}; renamed to {} and created fresh. \
                     Re-run `srt-win install` (and `srt-win user \
                     trust-ca <pem>` if you use TLS termination) to \
                     re-provision. `srt-win acl recover` will sweep \
                     any sandbox-user DENY ACEs from a prior install; \
                     PROTECTED-stamp DACLs from the removed same-user \
                     mode require manual `icacls <path> /reset`.",
                    bak.display(),
                );
            }
        }
    }
    let conn = Connection::open(path).with_context(|| format!("sqlite open {}", path.display()))?;
    // WAL = concurrent readers + single writer + crash safety.
    // `synchronous=NORMAL` is the recommended companion for WAL and
    // is durable across power loss. busy_timeout is belt-and-braces
    // — the named mutex already serializes whole operations across
    // brokers, but a brief contention inside one process (tests)
    // shouldn't error.
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000)?;
    conn.execute_batch(schema_sql).context("apply schema")?;
    conn.pragma_update(None, "user_version", schema_version)?;
    Ok(conn)
}

/// A fresh in-memory session database, for tests of the modules that
/// keep their tables in it.
#[cfg(test)]
pub(crate) fn open_memory_db_for_tests() -> Connection {
    open_db_at(
        std::path::Path::new(":memory:"),
        SESSION_SCHEMA_SQL,
        SESSION_SCHEMA_VERSION,
    )
    .expect("in-memory session database")
}

#[cfg(test)]
pub(crate) fn locked_for_tests() -> Locked {
    Locked {
        conn: open_memory_db_for_tests(),
        holder_pid: HolderPid(std::process::id()),
    }
}

/// The machine-wide store dir: `%ProgramData%\theora-sandbox` —
/// since the move of credential/marker/identity/CA-record/ambient
/// state to `HKLM\SOFTWARE\theora-sandbox` ([`crate::reg`]), this
/// hosts only the managed CA key material (`ca\`), which must stay
/// on the filesystem because the broker's unelevated
/// generate-if-absent self-heal rewrites it. Created (and ACL'd) by
/// the elevated install (`install::provision_machine_store`); a
/// pre-created directory is healed there by taking ownership and
/// rewriting the DACL.
pub fn machine_store_dir() -> Result<PathBuf> {
    state_dir_from_base(std::env::var_os("ProgramData"), "ProgramData")
}

/// The per-user SESSION dir: `%USERPROFILE%\.theora-sandbox` —
/// ACL-bookkeeping state (`state.db`: brokers/holders/working
/// ACEs). Per-user by design: these rows DRIVE ACL mutations on the
/// owning user's files, so they must only be writable by that user
/// (and admins) — in a shared store any local user could seed rows
/// for another user's broker to apply. Stamped real-user-only on
/// every [`open_db`].
pub fn session_store_dir() -> Result<PathBuf> {
    // Packaged apps can redirect newly created AppData files (including
    // SQLite sidecars and the lock). Workers also redirect profile variables.
    #[cfg(not(test))]
    let profile = PathBuf::from(crate::profile::known_folder(
        &windows::Win32::UI::Shell::FOLDERID_Profile,
    )?);
    // CLI tests exercise the lock and DB together. Never fall back to the
    // real profile if a test forgets to supply its scratch directory.
    #[cfg(test)]
    let profile =
        PathBuf::from(std::env::var_os("SRT_TEST_LOCK_DIR").context("missing test profile")?);
    if !profile.is_absolute() {
        bail!(
            "expected an absolute profile path, got {}",
            profile.display()
        );
    }
    Ok(profile.join(".theora-sandbox"))
}

/// Errors if `var` (`%ProgramData%`) is unset,
/// empty, or yields a non-absolute path — a relative state dir
/// would put the ACL-protected DB in the CWD and break cross-broker
/// refcounting/recovery.
fn state_dir_from_base(base: Option<std::ffi::OsString>, var: &str) -> Result<PathBuf> {
    let base = base
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("{var} not set or empty"))?;
    let dir = base.join("theora-sandbox");
    if !dir.is_absolute() {
        bail!(
            "state-DB directory '{}' is not absolute \
             ({var}='{}'); refusing relative state path",
            dir.display(),
            base.display()
        );
    }
    Ok(dir)
}

/// Run `f` under the init mutex with the DB open. Crash recovery is
/// run first. `f` receives a `Locked` view whose mutating methods
/// each autocommit (single-statement) or use their own short
/// transaction — there is NO single enclosing transaction.
///
/// See module doc for the no-enclosing-tx and ordering rationale.
pub fn with_init_lock<R>(
    holder_pid: HolderPid,
    force_recover: bool,
    f: impl FnOnce(&mut Locked) -> Result<R>,
) -> Result<(R, RecoveryReport)> {
    let (_mutex, conn, report) = locked_recovered(force_recover)?;
    let mut locked = Locked { conn, holder_pid };
    let out = f(&mut locked)?;
    Ok((out, report))
}

/// A persistent grant reaps dead holders as usual. Defer creation cleanup
/// until preflight has the canonical roots, under this same lock.
pub(crate) fn with_grant_lock<R>(
    holder: HolderPid,
    persistent: bool,
    f: impl FnOnce(&mut Locked) -> Result<R>,
) -> Result<(R, RecoveryReport)> {
    if !persistent {
        return with_init_lock(holder, false, f);
    }
    with_init_lock_unrecovered(holder, |db| {
        let report = recover_sessions(db.conn(), false)?;
        crate::persist::replay_pending(db.conn());
        Ok((f(db)?, report))
    })
}

/// [`with_init_lock`] WITHOUT crash recovery, for a command that only
/// records its own hold: starting a command must not release what a dead
/// holder left behind.
pub fn with_init_lock_unrecovered<R>(
    holder_pid: HolderPid,
    f: impl FnOnce(&mut Locked) -> Result<R>,
) -> Result<R> {
    let _mutex = InitMutex::acquire()?;
    let mut locked = Locked {
        conn: open_db()?,
        holder_pid,
    };
    f(&mut locked)
}

/// [`with_init_lock`] for a profile grant or forget, held for the whole
/// run. `f` must refuse if [`live_holders`] finds anyone, and otherwise
/// call [`mark_profile_operation`].
pub fn with_profile_lock<R>(f: impl FnOnce(&mut Locked) -> Result<R>) -> Result<R> {
    let (_mutex, conn, _report) = locked_recovered(false)?;
    let mut locked = Locked {
        conn,
        holder_pid: HolderPid(std::process::id()),
    };
    f(&mut locked)
}

/// The shared critical-section preamble of [`with_init_lock`] and
/// [`with_install_lock`]: acquire the init mutex, open the DB, run
/// crash recovery. Keep the mutex guard alive for the whole
/// critical section.
fn locked_recovered(force_recover: bool) -> Result<(InitMutex, Connection, RecoveryReport)> {
    let mutex = InitMutex::acquire()?;
    let conn = open_db()?;
    let report = crash_recovery(&conn, force_recover)?;
    Ok((mutex, conn, report))
}

/// View inside `with_init_lock`. Owns the `Connection`; each method
/// commits independently (rusqlite autocommits a lone `execute`).
///
/// `holder_pid` is the LONG-LIVED owner of the stamps — typically
/// the Node host (sandbox-runtime) process, NOT this ephemeral
/// `srt-win acl` process. The CLI exits immediately; keying holders
/// on its PID would let the next acl op's crash-recovery reap it and
/// tear the stamp down. Keying on the caller-supplied holder PID
/// means a stamp persists until that process exits (or explicitly
/// restores), and refcount / crash-recovery track the real session.
pub struct Locked {
    conn: Connection,
    holder_pid: HolderPid,
}

impl Locked {
    /// The session DB connection, for `persist.rs`'s own tables.
    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Record `self.holder_pid` in `brokers`. The row's
    /// `process_create_time` is the HOLDER's, so crash-recovery
    /// checks whether the holder — not this short-lived CLI — is
    /// still alive.
    ///
    /// UPSERT, not `INSERT OR REPLACE`: with `foreign_keys=ON` and
    /// `ace_holders.pid REFERENCES brokers ON DELETE CASCADE`,
    /// REPLACE is a DELETE (cascading away every `ace_holders` row
    /// for this pid) plus a fresh INSERT — so a holder's *second*
    /// `acl stamp`/`grant` would silently drop its first batch's
    /// holds, and the next crash-recovery would strip those ACEs
    /// while the holder's child is still running. `ON CONFLICT DO
    /// UPDATE` updates in place and leaves child rows intact.
    pub fn register_broker(&self) -> Result<()> {
        let ct = pid_create_time(self.holder_pid.0)
            .with_context(|| format!("read create-time of holder pid {}", self.holder_pid.0))?;
        self.register_broker_at(ct)
    }

    /// [`Self::register_broker`] for a holder created at `ct`. A row
    /// for this pid with another creation time is a dead process whose
    /// pid was reused: its holds are set aside, not adopted.
    fn register_broker_at(&self, ct: i64) -> Result<()> {
        let pid = self.holder_pid.0 as i64;
        let tx = self
            .conn
            .unchecked_transaction()
            .context("begin register tx")?;
        let prior: Option<(i64, i64)> = tx
            .query_row(
                "SELECT process_create_time, started_at FROM brokers WHERE pid = ?1",
                params![pid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((old_ct, old_started)) = prior.filter(|&(c, _)| c != ct) {
            // Negative pids name no process; recovery treats them as dead.
            let lowest: Option<i64> =
                tx.query_row("SELECT MIN(pid) FROM brokers", [], |r| r.get(0))?;
            let aside = lowest.unwrap_or(0).min(0) - 1;
            tx.execute(
                "INSERT INTO brokers (pid, process_create_time, started_at) \
                 VALUES (?1, ?2, ?3)",
                params![aside, old_ct, old_started],
            )
            .context("INSERT brokers (set aside)")?;
            tx.execute(
                "UPDATE ace_holders SET pid = ?1 WHERE pid = ?2",
                params![aside, pid],
            )
            .context("UPDATE ace_holders (set aside)")?;
            diagnostic!(
                "srt-win: pid {pid} was reused; the holds of the earlier \
                 process are kept apart for recovery"
            );
        }
        tx.execute(
            "INSERT INTO brokers (pid, process_create_time, started_at) \
             VALUES (?1, ?2, ?3) \
             ON CONFLICT(pid) DO UPDATE SET \
               process_create_time = excluded.process_create_time, \
               started_at          = excluded.started_at",
            params![pid, ct, unix_now()],
        )
        .context("INSERT brokers")?;
        tx.commit().context("commit register")?;
        Ok(())
    }

    /// Record that the holder's session runs on these kept grants:
    /// each kept write root, and the profile read grant if `profile`
    /// names the profile it is recorded for. Idempotent.
    pub fn hold_kept(&self, roots: &[String], profile: Option<&str>) -> Result<()> {
        if roots.is_empty() && profile.is_none() {
            return Ok(());
        }
        self.register_broker()?;
        let pid = self.holder_pid.0 as i64;
        let mut insert = self.conn.prepare_cached(
            "INSERT OR IGNORE INTO ace_holders (canonical_path, kind, pid, want_mask) \
             VALUES (?1, ?2, ?3, '')",
        )?;
        for root in roots {
            insert
                .execute(params![root, KIND_KEPT_ROOT, pid])
                .context("INSERT kept-root hold")?;
        }
        if let Some(profile) = profile {
            insert
                .execute(params![profile, KIND_KEPT_PROFILE, pid])
                .context("INSERT profile hold")?;
        }
        Ok(())
    }

    /// A random restricting SID unique to this holder. A DENY for it
    /// does not match any other session sharing the sandbox account.
    pub fn session_writes(&self, targets: &[(String, SbAce)]) -> Result<Option<String>> {
        let writes: Vec<_> = targets
            .iter()
            .filter(|(_, a)| *a == SbAce::Deny(acl::DenyMask::WriteDeny))
            .collect();
        if writes.is_empty() {
            return Ok(None);
        }
        for (path, _) in &writes {
            acl::open_to_write_dacl(path).with_context(|| format!("denyWrite '{path}'"))?;
        }
        self.register_broker()?;
        let pid = self.holder_pid.0;
        let sid = match guard_sid(&self.conn, pid)? {
            Some(s) => s,
            None => crate::persist::new_session_deny_sid()?,
        };
        let mut seen = std::collections::HashSet::new();
        for (p, _) in writes {
            for (path, kind) in [
                (Some(p.clone()), "session_write"),
                (path_id::canonical_parent_of(p), "session_fdc"),
            ] {
                let Some(path) = path else { continue };
                if !seen.insert((path.clone(), kind)) {
                    continue;
                }
                self.conn.execute("INSERT OR IGNORE INTO ace_holders(canonical_path,kind,pid,want_mask) VALUES (?,?,?,?)",params![path,kind,pid,sid])?;
                acl::session_entry(&path, &sid, kind, true)
                    .with_context(|| format!("denyWrite '{path}'"))?;
            }
        }
        Ok(Some(sid))
    }

    /// Add precisely traverse and attribute-read, once per parent and
    /// with the same lifetimes as the grants needing that parent.
    pub fn grant_ancestors(&self, targets: &[(String, bool)], sandbox: &str) -> Result<()> {
        let mut visited = std::collections::HashSet::new();
        let mut registered = false;
        for (p, _) in targets {
            for dir in std::path::Path::new(p).ancestors().skip(1) {
                let path = dir.to_string_lossy().into_owned();
                if !visited.insert(path.clone()) {
                    break;
                }
                let prior:Option<String>=self.conn.query_row("SELECT want_mask FROM ace_holders WHERE canonical_path=? AND kind='traverse' LIMIT 1",[&path],|r|r.get(0)).optional()?;
                let id = match path_id::capture_file_id(&path) {
                    Ok(id) => id,
                    Err(_) => continue,
                };
                let entry = crate::persist::MarkerRoot {
                    path: path.clone(),
                    file_id: id,
                    create: false,
                }
                .encode();
                if let Some(old) = prior {
                    if old != entry {
                        bail!("ancestor '{path}' changed while held");
                    }
                } else {
                    let Ok(aces) = acl::read_aces(&path) else {
                        continue;
                    };
                    if aces.iter().any(|a| {
                        !a.deny
                            && a.flags & 8 == 0
                            && (a.sid == sandbox
                                || matches!(
                                    a.sid.as_str(),
                                    "S-1-1-0" | "S-1-5-11" | "S-1-5-32-545"
                                ))
                            && a.mask & 0xa0 == 0xa0
                    }) {
                        continue;
                    }
                    if let Err(e) = acl::open_to_write_dacl(&path) {
                        diagnostic!("srt-win: cannot grant traversal on '{path}': {e:#}");
                        continue;
                    }
                }
                if !registered {
                    self.register_broker()?;
                    registered = true;
                }
                self.conn.execute("INSERT OR IGNORE INTO ace_holders(canonical_path,kind,pid,want_mask) VALUES (?,'traverse',?,?)",params![path,self.holder_pid.0,entry])?;
                acl::session_entry(&path, sandbox, "traverse", true)?;
            }
        }
        Ok(())
    }

    /// Drop the holder's kept-grant holds (its session, or its one
    /// command, is ending). The broker row goes with the last hold of
    /// any kind.
    pub fn release_kept(&self) -> Result<()> {
        // Only these roots can lose their last holder here. An unrelated
        // cleanup failure must not make this revoke fail and hold its denies.
        let released = query_vec(
            &self.conn,
            "SELECT canonical_path FROM ace_holders JOIN create_roots USING(canonical_path)
             WHERE pid=? AND kind='kept_root'",
            [self.holder_pid.0],
            |row| row.get(0),
        )?;
        self.conn
            .execute(
                "DELETE FROM ace_holders WHERE pid = ?1 AND kind IN ('kept_root', 'profile')",
                params![self.holder_pid.0 as i64],
            )
            .context("DELETE kept holds")?;
        if self.my_ace_holds(None)?.is_empty() {
            self.unregister_broker()?;
        }
        crate::create::retry_roots(&self.conn, released)
    }

    /// The live sessions, other than the holder's own, that run on a
    /// kept grant. Crash recovery has already run under this lock, so
    /// a holder that died is not among them.
    pub fn other_kept_holders(&self) -> Result<Vec<KeptHolder>> {
        kept_holders_with(
            &self.conn,
            self.holder_pid.0 as i64,
            alive_by_one_snapshot()?,
        )
    }

    /// Remove the holder's `brokers` row. CASCADE drops its
    /// `holders` rows.
    pub fn unregister_broker(&self) -> Result<()> {
        self.conn
            .execute(
                "DELETE FROM brokers WHERE pid = ?1",
                params![self.holder_pid.0 as i64],
            )
            .context("DELETE brokers")?;
        Ok(())
    }

    /// Register the holder, run `f`, and on per-path failure roll
    /// back any ACEs `f` freshly added (then drop the broker row if
    /// it now holds nothing). All-or-nothing for `apply_aces`.
    fn with_broker_registration(
        &self,
        sandbox_sid: &str,
        f: impl FnOnce(&Self) -> Result<(Vec<AceWitness>, usize)>,
    ) -> Result<(Vec<AceWitness>, usize)> {
        self.register_broker()?;
        let (witnesses, failed) = f(self)?;
        if failed > 0 {
            let mut left = Vec::new();
            for w in witnesses.iter().filter(|w| w.holder_added) {
                let why = match self.release_one_ace(&w.canon, w.ace.kind(), sandbox_sid) {
                    Ok(r) if r.is_pending() => r.as_str().to_string(),
                    Ok(_) => continue,
                    Err(e) => format!("{e:#}"),
                };
                diagnostic!(
                    "srt-win: WARNING: rollback {} '{}': {why}; \
                     ACE left in place",
                    w.ace.kind(),
                    w.canon
                );
                left.push(format!("'{}'", w.canon));
            }
            if !left.is_empty() {
                bail!(
                    "{failed} path(s) failed and {} could not be rolled back \
                     (ACE left in place, rows kept for retry): {}",
                    left.len(),
                    left.join(", ")
                );
            }
            if self
                .my_ace_holds(None)
                .map(|h| h.is_empty())
                .unwrap_or(false)
            {
                let _ = self.unregister_broker();
            }
        }
        Ok((witnesses, failed))
    }

    /// Apply additive sandbox-user ACEs on each `(canon, ace)` and
    /// record `self.holder_pid` as a holder. Refcounted: a path
    /// already held by another holder gets its on-disk ACE
    /// re-converged (idempotent) and a holder row added; release
    /// recomputes the effective mask from the remaining holders.
    ///
    /// `Deny` targets implicitly add a `(parent, DenyFdc)` entry so
    /// the sandbox user cannot `del`/`ren` the file via parent-FDC
    /// even when the parent carries an inherited
    /// `BUILTIN\Users:(F)`. Multiple denied siblings under one
    /// parent share the parent's `deny_fdc` row (PK
    /// `(path, kind, pid)` dedupes within one holder; refcount
    /// handles cross-holder).
    ///
    /// All-or-nothing per batch (via [`Self::with_broker_registration`]).
    pub fn apply_aces(
        &self,
        sandbox_sid: &str,
        targets: &[(String, SbAce)],
    ) -> Result<(Vec<AceWitness>, usize)> {
        self.apply_aces_and(sandbox_sid, targets, &[])
    }

    /// [`Self::apply_aces`], plus a read deny on each of `also`: the
    /// recorded paths of the profile read grant that a read deny among
    /// `targets` has to be written on as well.
    pub fn apply_aces_and(
        &self,
        sandbox_sid: &str,
        targets: &[(String, SbAce)],
        also: &[String],
    ) -> Result<(Vec<AceWitness>, usize)> {
        self.with_broker_registration(sandbox_sid, |db| {
            let mut witnesses = Vec::with_capacity(targets.len());
            let mut failed = 0usize;
            let mut one = |canon: &str, ace: SbAce, covered: bool| -> bool {
                match db.ensure_ace(canon, ace, sandbox_sid) {
                    Ok(w) => {
                        witnesses.push(w);
                        true
                    }
                    Err(e) if covered && path_id::is_not_found(&e) => false,
                    Err(e) => {
                        diagnostic!("srt-win: {} '{canon}': {e:#}", ace.kind());
                        failed += 1;
                        false
                    }
                }
            };
            for (canon, ace) in targets {
                if one(canon, *ace, false)
                    && matches!(ace, SbAce::Deny(_) | SbAce::DenyDelete)
                    && let Some(p) = path_id::canonical_parent_of(canon)
                {
                    one(&p, SbAce::DenyFdc, false);
                }
            }
            for canon in also {
                one(canon, SbAce::Deny(crate::acl::DenyMask::ReadDeny), true);
            }
            Ok((witnesses, failed))
        })
    }

    /// The caller sends the final path for the grant. Also check the name
    /// it resolved, both for changes since then and against live grants.
    pub(crate) fn check_read_alias(&self, name: &str, target: &str) -> Result<()> {
        let resolve = |p: &str| {
            path_id::canonicalize_path(p)
                .map(|(path, _)| path)
                .map_err(|e| anyhow!("cannot resolve read path '{p}': {e}"))
        };
        let canonical = resolve(name)?;
        if canonical != resolve(target)? {
            bail!("read path '{name}' no longer resolves to '{target}'");
        }
        self.check_read_spelling(name, &canonical)
    }

    /// Canonicalization would otherwise follow a newly substituted
    /// junction and miss the old grant under the original spelling.
    pub fn check_read_spelling(&self, raw: &str, canonical: &str) -> Result<()> {
        let absolute = std::path::absolute(raw)?;
        let raw_path = absolute.to_str().context("non-Unicode read grant path")?;
        let key = |s: &str| {
            path_id::strip_extended_prefix(s)
                .trim_start_matches('\\')
                .to_lowercase()
        };
        let requested = key(raw_path);
        let resolved = key(canonical);
        if requested == resolved {
            return Ok(());
        }
        let paths: Vec<String> = query_vec(
            &self.conn,
            "SELECT canonical_path FROM working_aces WHERE kind='grant'",
            [],
            |r| r.get(0),
        )?;
        if paths.is_empty() {
            return Ok(());
        }
        let expanded = key(&path_id::long_spelling(raw_path)?);
        if expanded != resolved
            && paths.iter().any(|p| {
                let held = key(p);
                held == requested || held == expanded
            })
        {
            bail!("'{raw}': 그 경로의 파일이 바뀌었습니다 (reparse point or redirected path)");
        }
        Ok(())
    }

    fn replace_read_file(&self, canon: &str, old: FileId, cur: FileId) -> Result<()> {
        use std::os::windows::fs::MetadataExt;
        for p in std::path::Path::new(canon).ancestors() {
            if std::fs::symlink_metadata(p)?.file_attributes() & 0x400 != 0 {
                bail!("reparse point '{}'", p.display());
            }
        }
        let mut roots = crate::persist::kept_roots(&self.conn)?;
        roots.extend(crate::create::paths(&self.conn)?);
        roots.extend(query_vec(
            &self.conn,
            "SELECT canonical_path FROM working_aces WHERE kind='grant' AND mask='modify'",
            [],
            |r| r.get::<_, String>(0),
        )?);
        if crate::persist::covering_root(&roots, canon).is_some() {
            bail!("inside a sandbox write root");
        }
        let tx = self.conn.unchecked_transaction()?;
        let only_read: bool = tx.query_row(
            "SELECT mask='read' FROM working_aces WHERE canonical_path=? AND kind='grant'",
            [canon],
            |r| r.get(0),
        )?;
        if !only_read || path_id::capture_file_id(canon)? != cur {
            bail!("not a stable read-only replacement");
        }
        match path_id::locate_by_file_id(&old) {
            path_id::Located::Gone => {
                for table in ["working_aces", "ace_holders"] {
                    tx.execute(
                        &format!("DELETE FROM {table} WHERE canonical_path=? AND kind='grant'"),
                        [canon],
                    )?;
                }
            }
            path_id::Located::At(at) if at != canon && path_id::capture_file_id(&at)? == old => {
                // Retain the old holders against the relocated identity.
                for table in ["working_aces", "ace_holders"] {
                    tx.execute(&format!("UPDATE {table} SET canonical_path=? WHERE canonical_path=? AND kind='grant'"),params![at,canon])?;
                }
            }
            _ => bail!("previous file could not be located"),
        }
        tx.commit()?;
        Ok(())
    }

    /// Disk-first single-ACE converge. Record-first upsert (holder
    /// row plus `working_aces` row) then [`recompose_at`] so a
    /// crash between leaves a row whose ACE hasn't been written —
    /// the next call re-derives and reapplies.
    fn ensure_ace(&self, canon: &str, want: SbAce, sandbox_sid: &str) -> Result<AceWitness> {
        // An unstampable target must not leave a new hold which
        // recovery would never be able to release.
        if !matches!(want, SbAce::Grant(_)) {
            acl::open_to_write_dacl(canon)?;
        }
        let (cur_id, links, is_dir) = path_id::capture_id_and_links(canon)
            .with_context(|| format!("capture file_id+links '{canon}'"))?;
        let prior: Option<Vec<u8>> = self
            .conn
            .prepare_cached(
                "SELECT file_id FROM working_aces \
                 WHERE canonical_path = ?1 AND kind = ?2",
            )?
            .query_row(params![canon, want.kind()], |r| r.get(0))
            .optional()
            .context("SELECT working_aces")?;
        if let Some(fid) = &prior
            && FileId::from_bytes(fid)? != cur_id
        {
            if want != SbAce::Grant(acl::GrantMask::ReadOnly) || is_dir || links != 1 {
                bail!(
                    "'{canon}': 그 경로의 파일이 바뀌었습니다 (file_id changed since prior {} — path was substituted, refusing)",
                    want.kind()
                );
            }
            self.replace_read_file(canon,FileId::from_bytes(fid)?,cur_id)
                .with_context(||format!("'{canon}': 그 경로의 파일이 바뀌었습니다 (file_id changed since prior grant)"))?;
        }
        // Holder row first (`want_mask` is THIS holder's request,
        // independent of what other holders want — `effective_ace`
        // computes the MAX). UPSERT so a re-apply at a different
        // mask updates this holder's want. `holder_added` must
        // reflect whether THIS call inserted a NEW (canon, kind,
        // pid) row — NOT whether `working_aces` was empty
        // (`prior.is_none()`): the latter would give a second
        // holder of an already-held path `holder_added=false`,
        // and partial-failure rollback (`with_broker_registration`)
        // would leak its row. SQLite's UPSERT `changes()` returns
        // 1 for both branches, so probe first.
        let already_held: bool = self
            .conn
            .prepare_cached(
                "SELECT 1 FROM ace_holders WHERE \
                 canonical_path = ?1 AND kind = ?2 AND pid = ?3 \
                 LIMIT 1",
            )?
            .exists(params![canon, want.kind(), self.holder_pid.0 as i64])
            .context("SELECT ace_holders (held?)")?;
        self.conn
            .prepare_cached(
                "INSERT INTO ace_holders \
                 (canonical_path, kind, pid, want_mask) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(canonical_path, kind, pid) \
                 DO UPDATE SET want_mask = excluded.want_mask",
            )?
            .execute(params![
                canon,
                want.kind(),
                self.holder_pid.0 as i64,
                want.as_str()
            ])
            .context("UPSERT ace_holders")?;
        let holder_added = !already_held;
        let eff = effective_ace(&self.conn, canon, want.kind())?.unwrap_or(want);
        self.conn
            .prepare_cached(
                "INSERT INTO working_aces \
                 (canonical_path, kind, file_id, mask) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(canonical_path, kind) DO UPDATE SET \
                   file_id = excluded.file_id, \
                   mask    = excluded.mask",
            )?
            .execute(params![
                canon,
                want.kind(),
                cur_id.as_bytes().as_slice(),
                eff.as_str()
            ])
            .context("UPSERT working_aces")?;
        recompose_at(&self.conn, canon, sandbox_sid)?;
        Ok(AceWitness {
            canon: canon.to_string(),
            ace: eff,
            already: prior.is_some(),
            holder_added,
            _sealed: (),
        })
    }

    /// Release this holder's `(canon, kind)` hold — see
    /// [`release_hold`].
    fn release_one_ace(&self, canon: &str, kind: &str, sandbox_sid: &str) -> Result<AceRelease> {
        release_hold(
            &self.conn,
            Some(self.holder_pid.0 as i64),
            canon,
            kind,
            sandbox_sid,
            &DISK,
            false,
        )
    }

    /// `(canon, kind)` rows held by this holder, optionally filtered
    /// to one set of kinds.
    fn my_ace_holds(&self, kinds: Option<&[&str]>) -> Result<Vec<(String, String)>> {
        let all: Vec<(String, String)> = query_vec(
            &self.conn,
            "SELECT canonical_path, kind FROM ace_holders \
             WHERE pid = ?1",
            params![self.holder_pid.0 as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(all
            .into_iter()
            .filter(|(_, k)| kinds.is_none_or(|ks| ks.contains(&k.as_str())))
            .collect())
    }

    /// Release every ACE hold of `self.holder_pid` for `kinds` and
    /// unregister if none remain. A path whose release errored is
    /// reported as [`AceRelease::Failed`]; its rows are still held.
    pub fn release_aces(
        &self,
        sandbox_sid: &str,
        kinds: &[&str],
    ) -> Result<(Vec<(String, AceRelease)>, usize)> {
        let holds = self.my_ace_holds(Some(kinds))?;
        // A deny outlives every grant it was stamped under.
        if !kinds.contains(&"grant") && !holds.is_empty() {
            let grants = self.my_ace_holds(Some(KIND_GRANT))?.len();
            if grants > 0 {
                diagnostic!(
                    "srt-win: deny release refused: holder {} still has \
                     {grants} grant(s) recorded; run `acl revoke` first",
                    self.holder_pid.0
                );
                return Ok((
                    holds
                        .into_iter()
                        .map(|(canon, _)| (canon, AceRelease::GrantPending))
                        .collect(),
                    0,
                ));
            }
        }
        let mut out = Vec::with_capacity(holds.len());
        let mut failed = 0usize;
        for (canon, kind) in &holds {
            match self.release_one_ace(canon, kind, sandbox_sid) {
                Ok(r) => out.push((canon.clone(), r)),
                Err(e) => {
                    diagnostic!(
                        "srt-win: WARNING: release {kind} '{canon}': \
                         {e:#}; ACE left in place, rows kept for retry"
                    );
                    out.push((canon.clone(), AceRelease::Failed));
                    failed += 1;
                }
            }
        }
        if self
            .my_ace_holds(None)
            .map(|h| h.is_empty())
            .unwrap_or(false)
        {
            self.unregister_broker()?;
        }
        Ok((out, failed))
    }

    /// Record a placeholder component `acl stamp` is about to
    /// create (see the `placeholders` table comment). Idempotent
    /// (`INSERT OR IGNORE`); called intent-first — before the
    /// on-disk create — so a crash between record and create leaves
    /// a harmless orphan row rather than an unrecorded on-disk
    /// component a later holder cannot discover.
    pub fn record_placeholder(&self, canon: &str) -> Result<()> {
        self.conn
            .prepare_cached(
                "INSERT OR IGNORE INTO placeholders (canonical_path) \
                 VALUES (?1)",
            )?
            .execute(params![canon])
            .with_context(|| format!("INSERT placeholders '{canon}'"))?;
        Ok(())
    }

    /// Every recorded placeholder that is a STRICT ancestor of
    /// `canon` (i.e. `canon` starts with `placeholder || '\'`) —
    /// the discovery half of the full-chain hold (see the
    /// `placeholders` table comment). The table is tiny, so filter
    /// in Rust rather than a `LIKE` pattern that would have to
    /// escape `?`/`_` in canonical paths.
    pub fn placeholder_ancestors_of(&self, canon: &str) -> Result<Vec<String>> {
        let all: Vec<String> = query_vec(
            &self.conn,
            "SELECT canonical_path FROM placeholders",
            [],
            |r| r.get(0),
        )?;
        let cb = canon.as_bytes();
        Ok(all
            .into_iter()
            .filter(|p| cb.get(p.len()) == Some(&b'\\') && canon.starts_with(p.as_str()))
            .collect())
    }
}

/// Read all `working_aces` rows for `canon` and converge the on-disk
/// ACEs for `sandbox_sid` to exactly that set. The single chokepoint
/// for sandbox-user ACE state — every add/drop/crash-recover routes
/// here so a path with both a grant AND a deny (or a parent that is
/// both granted and `deny_fdc`'d) is handled consistently.
fn recompose_at(conn: &Connection, canon: &str, sandbox_sid: &str) -> Result<()> {
    recompose_with_floor(
        conn,
        canon,
        sandbox_sid,
        crate::install::ambient_deny_recorded(canon),
    )
}

fn recompose_with_floor(
    conn: &Connection,
    canon: &str,
    sandbox_sid: &str,
    ambient: bool,
) -> Result<()> {
    // Keep the strongest live denial across every name of this file.
    // A release through a different name must not clear a shared denial.
    let id = path_id::capture_file_id(canon)?;
    let rows: Vec<(String, String)> = query_vec(
        conn,
        "SELECT kind, mask FROM working_aces WHERE file_id = ?1",
        params![id.as_bytes().as_slice()],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let mut set = acl::SbAceSet::default();
    for (k, m) in &rows {
        match SbAce::parse(k, m)? {
            SbAce::Grant(g) => {
                if set.grant != Some(acl::GrantMask::Modify) {
                    set.grant = Some(g);
                }
            }
            SbAce::Deny(d) => {
                if set.deny != Some(acl::DenyMask::ReadDeny) {
                    set.deny = Some(d);
                }
            }
            SbAce::DenyFdc => set.deny_fdc = true,
            SbAce::DenyDelete => set.deny_delete = true,
        }
    }
    // Install-time ambient write-deny (HKLM AmbientDenies) folds
    // into every converge on the path, so session release/recovery
    // cannot strip it. WriteDeny is the floor: a session's wider
    // ReadDeny wins while its row is held, and the floor returns on
    // release. The registry value is admin-written (HKLM\SOFTWARE
    // default DACL), so the list is trustworthy as read.
    if ambient {
        set.deny.get_or_insert(acl::DenyMask::WriteDeny);
    }
    // The sandbox group, for the one place where a session's allow
    // goes ahead of another entry of ours (`apply_sandbox_aces_over`).
    let group = crate::install::read_setup()
        .ok()
        .flatten()
        .map(|s| s.sandbox_group_sid);
    acl::apply_sandbox_aces_over(canon, sandbox_sid, set, group.as_deref())
        .with_context(|| format!("recompose '{canon}' ({set:?})"))
}

/// Sealed proof that [`Locked::apply_aces`] converged `canon` to
/// carry `ace` for the sandbox user.
#[must_use]
#[allow(clippy::manual_non_exhaustive)]
#[derive(Debug)]
pub struct AceWitness {
    pub canon: String,
    pub ace: SbAce,
    /// A row already existed (another holder, or a re-apply).
    pub already: bool,
    pub holder_added: bool,
    _sealed: (),
}

/// Per-path outcome of [`Locked::release_aces`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AceRelease {
    /// ACE removed (last holder); row deleted.
    Revoked,
    /// Other holders remain at the SAME effective mask; ACE
    /// untouched.
    StillHeld,
    /// Other holders remain at a NARROWER mask; ACE re-applied at
    /// the new MAX(want_mask).
    Downgraded,
    /// `file_id` mismatch; for `grant` the ACE was revoked at the
    /// relocated path. Row deleted.
    Relocated { moved_to: String },
    /// `file_id` mismatch — row deleted, ACE on the foreign object
    /// not touched.
    Mismatch,
    /// The object is positively gone — the path is not found AND,
    /// for a grant, its volume reports no file with the recorded
    /// `file_id`. Row deleted.
    Gone,
    /// Holder row removed but no `working_aces` row found.
    NoRow,
    /// Where the ACE is now could not be established. Nothing was
    /// changed: rows kept, ACE may still be on disk.
    Unreadable,
    /// The release errored (row update or converge). Nothing was
    /// changed: rows kept, ACE may still be on disk.
    Failed,
    /// A deny hold whose holder still has a grant recorded. Nothing
    /// was changed: a deny outlives every grant it was stamped under.
    GrantPending,
    /// `acl recover --force` only: the record of a grant that could
    /// not be located was dropped; its ACE may still be on disk.
    Dropped,
}

impl AceRelease {
    /// The rows are still there and the ACE may still be on disk.
    pub fn is_pending(&self) -> bool {
        matches!(
            self,
            AceRelease::Unreadable | AceRelease::Failed | AceRelease::GrantPending
        )
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            AceRelease::Revoked => "revoked",
            AceRelease::StillHeld => "stillHeld",
            AceRelease::Downgraded => "downgraded",
            AceRelease::Relocated { .. } => "relocated",
            AceRelease::Mismatch => "mismatch",
            AceRelease::Gone => "gone",
            AceRelease::NoRow => "noRow",
            AceRelease::Unreadable => "unreadable",
            AceRelease::Failed => "failed",
            AceRelease::GrantPending => "grantPending",
            AceRelease::Dropped => "dropped",
        }
    }
}

/// The filesystem and process probes a release or recovery performs.
/// Injectable so the row bookkeeping can be unit-tested without real
/// ACLs or processes.
struct Disk {
    gate: fn(&str, FileId) -> IdGate,
    locate: fn(&FileId) -> path_id::Located,
    converge: fn(&Connection, &str, &str) -> Result<()>,
    alive: fn(u32, i64) -> bool,
}

const DISK: Disk = Disk {
    gate: identity_gate,
    locate: path_id::locate_by_file_id,
    converge: recompose_at,
    alive: is_process_alive,
};

/// `MAX(want_mask)` across the holders of `(canon, kind)`.
fn effective_ace(conn: &Connection, canon: &str, kind: &str) -> Result<Option<SbAce>> {
    let masks: Vec<String> = query_vec(
        conn,
        "SELECT want_mask FROM ace_holders \
         WHERE canonical_path = ?1 AND kind = ?2",
        params![canon, kind],
        |r| r.get(0),
    )?;
    masks
        .iter()
        .map(|m| SbAce::parse(kind, m))
        .reduce(|a, b| Ok(a?.max(b?)))
        .transpose()
}

fn delete_holder(conn: &Connection, holder: Option<i64>, canon: &str, kind: &str) -> Result<()> {
    if let Some(pid) = holder {
        conn.prepare_cached(
            "DELETE FROM ace_holders WHERE canonical_path = ?1 \
             AND kind = ?2 AND pid = ?3",
        )?
        .execute(params![canon, kind, pid])
        .context("DELETE ace_holders")?;
    }
    Ok(())
}

fn guard_sid(conn: &Connection, pid: u32) -> Result<Option<String>> {
    let sid: Option<String> = conn.query_row(
        "SELECT want_mask FROM ace_holders WHERE pid=? AND kind IN ('session_write','session_fdc') LIMIT 1",
        [pid], |r|r.get(0)
    ).optional()?;
    if sid
        .as_deref()
        .is_some_and(|s| !crate::persist::is_session_deny_sid(s))
    {
        bail!("invalid session deny SID");
    }
    Ok(sid)
}

/// Release `holder`'s hold on `(canon, kind)` (`None`: a holderless
/// row). Where the ACE is now is established before any row changes,
/// and the row changes commit only after the converge succeeded.
fn release_hold(
    conn: &Connection,
    holder: Option<i64>,
    canon: &str,
    kind: &str,
    sandbox_sid: &str,
    disk: &Disk,
    force: bool,
) -> Result<AceRelease> {
    if let Some(pid) = holder
        && matches!(kind, "session_write" | "session_fdc" | "traverse")
    {
        let value: String = conn.query_row(
            "SELECT want_mask FROM ace_holders WHERE canonical_path=? AND kind=? AND pid=?",
            params![canon, kind, pid],
            |r| r.get(0),
        )?;
        if kind == "traverse" {
            let other:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM ace_holders WHERE canonical_path=? AND kind='traverse' AND pid<>?)",params![canon,pid],|r|r.get(0))?;
            if !other {
                let id = crate::persist::MarkerRoot::decode(&value)?.file_id;
                let at = if path_id::capture_file_id(canon).ok() == Some(id) {
                    Some(canon.to_string())
                } else {
                    match path_id::locate_by_file_id(&id) {
                        path_id::Located::At(p) => Some(p),
                        path_id::Located::Gone => None,
                        _ => return Ok(AceRelease::Unreadable),
                    }
                };
                if let Some(p) = at {
                    acl::session_entry(&p, sandbox_sid, kind, false)?;
                }
            }
        } else {
            if !crate::persist::is_session_deny_sid(&value) {
                bail!("invalid holder deny SID");
            }
            if let Err(e) = acl::session_entry(canon, &value, kind, false)
                && !path_id::is_not_found(&e)
            {
                return Err(e);
            }
        }
        delete_holder(conn, holder, canon, kind)?;
        return Ok(AceRelease::Revoked);
    }
    let row: Option<(Vec<u8>, String)> = conn
        .prepare_cached(
            "SELECT file_id, mask FROM working_aces \
             WHERE canonical_path = ?1 AND kind = ?2",
        )?
        .query_row(params![canon, kind], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let Some((fid, stored)) = row else {
        delete_holder(conn, holder, canon, kind)?;
        return Ok(AceRelease::NoRow);
    };
    let want_id = FileId::from_bytes(&fid)?;

    enum Site {
        Here,
        Moved(String),
        Gone,
        Foreign,
        Dropped,
    }
    let site = match (disk.gate)(canon, want_id) {
        IdGate::Match => Site::Here,
        IdGate::Unreadable => {
            diagnostic!(
                "srt-win: {kind} '{canon}': open failed; ACE left \
                 in place, rows kept for retry"
            );
            return Ok(AceRelease::Unreadable);
        }
        // The ALLOW ACE travels with a moved object: chase it by
        // file_id and revoke there.
        IdGate::Mismatch if kind == "grant" => match (disk.locate)(&want_id) {
            path_id::Located::At(at) => Site::Moved(at),
            path_id::Located::Gone => Site::Gone,
            path_id::Located::Unknown if force => Site::Dropped,
            path_id::Located::Unknown | path_id::Located::VolumeAbsent => {
                diagnostic!(
                    "srt-win: grant '{canon}': not at its path and \
                     could not be located by file_id; ACE may \
                     still be on disk, rows kept for retry"
                );
                return Ok(AceRelease::Unreadable);
            }
        },
        // DENY/FDC are left in place on the moved object
        // (fail-closed).
        IdGate::Mismatch => Site::Foreign,
    };

    let tx = conn.unchecked_transaction().context("begin release tx")?;
    delete_holder(&tx, holder, canon, kind)?;
    let new_eff = effective_ace(&tx, canon, kind)?;
    match new_eff {
        Some(e) => tx
            .execute(
                "UPDATE working_aces SET mask = ?3 \
                 WHERE canonical_path = ?1 AND kind = ?2",
                params![canon, kind, e.as_str()],
            )
            .context("UPDATE working_aces (downgrade)")?,
        None => tx
            .execute(
                "DELETE FROM working_aces \
                 WHERE canonical_path = ?1 AND kind = ?2",
                params![canon, kind],
            )
            .context("DELETE working_aces")?,
    };
    let out = match site {
        Site::Here => {
            (disk.converge)(&tx, canon, sandbox_sid)?;
            match new_eff {
                Some(e) if e.as_str() == stored => AceRelease::StillHeld,
                Some(_) => AceRelease::Downgraded,
                None => AceRelease::Revoked,
            }
        }
        Site::Moved(at) => {
            diagnostic!(
                "srt-win: grant '{canon}': file_id moved to '{at}'; \
                 revoking there"
            );
            (disk.converge)(&tx, &at, sandbox_sid)?;
            AceRelease::Relocated { moved_to: at }
        }
        Site::Gone => {
            diagnostic!(
                "srt-win: grant '{canon}': path and file_id both \
                 gone; dropping row"
            );
            AceRelease::Gone
        }
        Site::Foreign => {
            diagnostic!(
                "srt-win: {kind} '{canon}': file_id mismatch — \
                 path substituted; not touching ACE on the \
                 foreign object (fail-closed)"
            );
            AceRelease::Mismatch
        }
        Site::Dropped => {
            diagnostic!(
                "srt-win: acl recover --force: grant '{canon}' could not \
                 be located; its record is dropped and its ACE may still \
                 be on disk"
            );
            AceRelease::Dropped
        }
    };
    tx.commit().context("commit release")?;
    Ok(out)
}

/// Release the holds of dead brokers, then prune them. Each hold is
/// its own transaction ([`release_hold`]).
fn recover_sessions(conn: &Connection, force: bool) -> Result<RecoveryReport> {
    // Identity comes from the validated machine-store read, never
    // from raw rows: the session DB is user-writable.
    let sb = crate::install::read_setup()?.map(|s| s.sandbox_user_sid);
    recover_with(conn, sb.as_deref(), &DISK, force)
}

fn crash_recovery(conn: &Connection, force: bool) -> Result<RecoveryReport> {
    let report = recover_sessions(conn, force)?;
    // Persistent-grant DACL writes that were started and not seen to
    // finish (they have no holder, so nothing above covers them).
    if let Err(e) = crate::create::retry_unheld(conn) {
        diagnostic!("srt-win: WARNING: {e:#}");
    }
    crate::persist::replay_pending(conn);
    Ok(report)
}

/// What one recovery pass releases with.
struct Recovery<'a> {
    conn: &'a Connection,
    sb: &'a str,
    disk: &'a Disk,
    force: bool,
}

/// Release `(canon, kind)` for recovery; `false` when its rows are
/// still there (so the caller must not go on to dependent rows).
fn recover_one(
    rc: &Recovery<'_>,
    holder: Option<i64>,
    canon: &str,
    kind: &str,
    report: &mut RecoveryReport,
) -> bool {
    let done = match release_hold(rc.conn, holder, canon, kind, rc.sb, rc.disk, rc.force) {
        Ok(r) if r.is_pending() => false,
        Ok(AceRelease::Dropped) => {
            report.grants_dropped.push(canon.to_string());
            true
        }
        Ok(AceRelease::StillHeld | AceRelease::Downgraded | AceRelease::NoRow) => true,
        Ok(_) => {
            report.aces_revoked += 1;
            true
        }
        Err(e) => {
            diagnostic!(
                "srt-win: WARNING: recover {kind} '{canon}': {e:#}; \
                 ACE left in place, rows kept for retry"
            );
            false
        }
    };
    if !done && kind == "grant" {
        report.grants_pending.push(canon.to_string());
    }
    done
}

/// Release `holds` grants-first; the non-grant rows only if every
/// grant was released, and not at all when `blocked`.
fn recover_holds(
    rc: &Recovery<'_>,
    holder: Option<i64>,
    holds: &[(String, String)],
    mut blocked: bool,
    report: &mut RecoveryReport,
) {
    for (canon, kind) in holds.iter().filter(|(_, k)| k == "grant") {
        blocked |= !recover_one(rc, holder, canon, kind, report);
    }
    let denies = holds.iter().filter(|(_, k)| k != "grant");
    if blocked {
        let kept = denies.count();
        if kept > 0 {
            diagnostic!(
                "srt-win: WARNING: a grant{} could not be released; \
                 keeping {kept} deny row(s) until it can",
                holder
                    .map(|p| format!(" of dead holder {p}"))
                    .unwrap_or_default(),
            );
        }
        return;
    }
    for (canon, kind) in denies {
        recover_one(rc, holder, canon, kind, report);
    }
}

fn recover_with(
    conn: &Connection,
    sb: Option<&str>,
    disk: &Disk,
    force: bool,
) -> Result<RecoveryReport> {
    let mut report = RecoveryReport::default();

    // 1. Find dead brokers.
    let dead: Vec<i64> = query_vec(
        conn,
        "SELECT pid, process_create_time FROM brokers",
        [],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
    )?
    .into_iter()
    // A negative pid is a dead broker set aside by `register_broker`.
    .filter(|&(pid, ct)| pid < 0 || !(disk.alive)(pid as u32, ct))
    .map(|(pid, _)| pid)
    .collect();

    // 2. Release each dead broker's holds before pruning it: deleting
    //    the broker first would CASCADE its holder rows away.
    for pid in dead {
        let holds: Vec<(String, String)> = query_vec(
            conn,
            "SELECT canonical_path, kind FROM ace_holders \
             WHERE pid = ?1 ORDER BY canonical_path, kind",
            params![pid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if let Some(sb) = sb {
            let rc = Recovery {
                conn,
                sb,
                disk,
                force,
            };
            recover_holds(&rc, Some(pid), &holds, false, &mut report);
        }
        let left: i64 = conn
            .query_row(
                "SELECT count(*) FROM ace_holders WHERE pid = ?1",
                params![pid],
                |r| r.get(0),
            )
            .context("count holds of dead broker")?;
        if left == 0 {
            conn.execute("DELETE FROM brokers WHERE pid = ?1", params![pid])
                .context("DELETE dead broker")?;
            report.dead_brokers += 1;
        }
    }

    // 3. Holderless `working_aces` rows: their deny rows are kept
    //    while ANY grant is still pending.
    if let Some(sb) = sb {
        let orphans: Vec<(String, String)> = query_vec(
            conn,
            "SELECT g.canonical_path, g.kind \
             FROM working_aces g \
             LEFT JOIN ace_holders h \
               ON h.canonical_path = g.canonical_path \
              AND h.kind = g.kind \
             WHERE h.canonical_path IS NULL \
             ORDER BY g.canonical_path, g.kind",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let blocked = !report.grants_pending.is_empty();
        let rc = Recovery {
            conn,
            sb,
            disk,
            force,
        };
        recover_holds(&rc, None, &orphans, blocked, &mut report);
    }
    Ok(report)
}

enum IdGate {
    Match,
    Mismatch,
    Unreadable,
}

/// `(path, file_id)` identity check. Not found or different inode →
/// `Mismatch` (the object, and its ACE, may live on elsewhere); any
/// other open error → `Unreadable`.
fn identity_gate(path: &str, expect: FileId) -> IdGate {
    match path_id::capture_file_id(path) {
        Ok(cur) if cur == expect => IdGate::Match,
        Ok(_) => IdGate::Mismatch,
        Err(e) => {
            if path_id::is_not_found(&e) {
                IdGate::Mismatch
            } else {
                diagnostic!("srt-win: '{path}': cannot read file_id ({e:#})");
                IdGate::Unreadable
            }
        }
    }
}

/// True if `pid` refers to a live process whose CreationTime
/// matches `expected_create_filetime`. PID-recycle guard.
fn is_process_alive(pid: u32, expected_create_filetime: i64) -> bool {
    if pid == std::process::id() {
        // Don't reap ourselves even if the stored CreationTime is
        // somehow stale.
        return true;
    }
    // From the system's process list: opening the process cannot tell a
    // dead holder whose pid was reused from a live one.
    match process_create_times() {
        Ok(all) => listed_alive(&all, pid, expected_create_filetime),
        // No complete list: ask the process directly; what that cannot
        // settle counts as alive (never reap a holder that may be live).
        Err(_) => is_process_alive_by_opening(pid, expected_create_filetime),
    }
}

/// A holder is DEAD only on positive evidence from a complete list: its pid
/// is absent, or listed with another creation time. Recorded with no
/// creation time (0), it counts as alive while the pid exists.
fn listed_alive(all: &std::collections::HashMap<u32, i64>, pid: u32, recorded: i64) -> bool {
    match all.get(&pid) {
        None => false,
        Some(&created) => recorded == 0 || created == recorded,
    }
}

/// [`is_process_alive`] over ONE reading of the process list, for a query
/// that judges a holder per row. Fails, rather than guess, if the list
/// cannot be read.
pub(crate) fn alive_by_one_snapshot() -> Result<impl Fn(u32, i64) -> bool> {
    let all = process_create_times().context(
        "cannot tell which sandbox sessions are running (the system's process list could \
         not be read); nothing was changed",
    )?;
    Ok(move |pid, created| pid == std::process::id() || listed_alive(&all, pid, created))
}

/// Every process on the machine: pid to creation time (a FILETIME as
/// one integer, the form [`process_create_time`] gives).
fn process_create_times() -> Result<std::collections::HashMap<u32, i64>> {
    #[link(name = "ntdll", kind = "raw-dylib")]
    unsafe extern "system" {
        fn NtQuerySystemInformation(
            class: u32,
            info: *mut core::ffi::c_void,
            len: u32,
            returned: *mut u32,
        ) -> i32;
    }
    const SYSTEM_PROCESS_INFORMATION: u32 = 5;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
    // Of each entry: the offset of the next one (0 at the last), the
    // creation time, the pid.
    const NEXT_AT: usize = 0;
    const CREATED_AT: usize = 32;
    const PID_AT: usize = 80;
    const ENTRY_MIN: usize = PID_AT + 8;

    let mut buf: Vec<u64> = vec![0; 64 * 1024];
    for _ in 0..8 {
        let mut needed = 0u32;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
                &mut needed,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            // More processes than fit, and more may start meanwhile.
            buf = vec![0; (buf.len() * 2).max(needed as usize / 8 + 1024)];
            continue;
        }
        if status < 0 {
            bail!("NtQuerySystemInformation(processes): status {status:#x}");
        }
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf.len() * 8) };
        // Only what the system said it wrote.
        let written = match needed as usize {
            0 => bytes.len(),
            n => n.min(bytes.len()),
        };
        return parse_process_list(&bytes[..written], NEXT_AT, CREATED_AT, PID_AT, ENTRY_MIN)
            .context("the process list is incomplete");
    }
    bail!("the process list kept growing")
}

/// The list as pid → creation time, or `None` if it is not complete:
/// an entry that does not fit in what was written, or a chain that
/// does not end in a last entry.
fn parse_process_list(
    bytes: &[u8],
    next_at: usize,
    created_at: usize,
    pid_at: usize,
    entry_min: usize,
) -> Option<std::collections::HashMap<u32, i64>> {
    let mut out = std::collections::HashMap::new();
    let mut at = 0usize;
    loop {
        let entry = bytes.get(at..).filter(|e| e.len() >= entry_min)?;
        let u32_at = |o: usize| u32::from_le_bytes(entry[o..o + 4].try_into().unwrap());
        let i64_at = |o: usize| i64::from_le_bytes(entry[o..o + 8].try_into().unwrap());
        out.insert(i64_at(pid_at) as u32, i64_at(created_at));
        match u32_at(next_at) as usize {
            0 => return Some(out),
            next => at = at.checked_add(next)?,
        }
    }
}

fn is_process_alive_by_opening(pid: u32, expected_create_filetime: i64) -> bool {
    // SYNCHRONIZE so the WaitForSingleObject(0) signaled-check works.
    let h = match unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION
                | windows::Win32::System::Threading::PROCESS_SYNCHRONIZE,
            false,
            pid,
        )
    } {
        Ok(h) if !h.is_invalid() => h,
        // A spurious `Ok` with an invalid handle is "uncertain" —
        // treat as ALIVE, matching the conservative stance below
        // (better to leave a stale row than reap a live broker and
        // restore a file it still holds).
        Ok(_) => return true,
        // Treat as DEAD only on ERROR_INVALID_PARAMETER (87) — the
        // "no such PID" signal. Every other error (ACCESS_DENIED,
        // transient low-memory, etc.) is uncertain → ALIVE, so we
        // never reap (and restore a file still used by) a holder
        // that's actually running.
        Err(e) => {
            return (e.code().0 as u32 & 0xFFFF) != 87;
        }
    };
    let h = crate::util::OwnedHandle(h);
    match process_create_time(h.raw()) {
        Ok(ct) => {
            ct == expected_create_filetime
                // An exited process whose handle is still held
                // elsewhere remains openable with the same
                // CreationTime — without this check it reads as
                // alive forever and is never reaped. Only
                // WAIT_OBJECT_0 (= signaled = exited) is "dead";
                // WAIT_TIMEOUT and WAIT_FAILED are both "alive"
                // (uncertain → ALIVE, matching the conservative
                // stance everywhere else in this function).
                && unsafe { WaitForSingleObject(h.raw(), 0) }
                    != WAIT_OBJECT_0
        }
        // Transient GetProcessTimes failure → uncertain → ALIVE,
        // matching the conservative stance everywhere else (better
        // a stale row than a live holder reaped and its files
        // restored under it).
        Err(_) => true,
    }
}

/// Pin the actual process for the entire startup, including time spent
/// queued for the permission lock. A PID or creation time alone can
/// still identify an exited process while another handle is open.
pub(crate) fn open_holder(pid: u32) -> Result<crate::util::OwnedHandle> {
    let h = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION
                | windows::Win32::System::Threading::PROCESS_SYNCHRONIZE,
            false,
            pid,
        )
    }
    .with_context(|| format!("open session holder {pid}"))?;
    Ok(crate::util::OwnedHandle(h))
}

pub(crate) fn require_live_holder(h: HANDLE) -> Result<()> {
    match unsafe { WaitForSingleObject(h, 0) } {
        windows::Win32::Foundation::WAIT_TIMEOUT => Ok(()),
        WAIT_OBJECT_0 => bail!("session holder has exited"),
        _ => Err(std::io::Error::last_os_error()).context("check session holder"),
    }
}

pub(crate) fn pid_create_time(pid: u32) -> Result<i64> {
    if pid == std::process::id() {
        return process_create_time(unsafe { GetCurrentProcess() });
    }
    let h = open_holder(pid)?;
    let time = process_create_time(h.raw())?;
    require_live_holder(h.raw())?;
    Ok(time)
}

/// FILETIME (100-ns since 1601-01-01) → i64 for storage.
fn process_create_time(h: HANDLE) -> Result<i64> {
    let mut create = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe {
        GetProcessTimes(h, &mut create, &mut exit, &mut kernel, &mut user)
            .context("GetProcessTimes")?;
    }
    Ok(((create.dwHighDateTime as i64) << 32) | (create.dwLowDateTime as i64))
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_dir_rejects_empty_or_relative() {
        use std::ffi::OsString;
        // Unset or empty → error (var_os returns Some("") for a
        // present-but-empty var, which the old code accepted).
        assert!(state_dir_from_base(None, "ProgramData").is_err());
        assert!(state_dir_from_base(Some(OsString::from("")), "ProgramData").is_err());
        // Relative → error (would put the broker-only-stamped DB
        // in CWD).
        assert!(state_dir_from_base(Some(OsString::from("rel")), "ProgramData").is_err());
        // Absolute → ok.
        let ok = state_dir_from_base(Some(OsString::from(r"C:\ProgramData")), "ProgramData");
        assert_eq!(ok.unwrap(), PathBuf::from(r"C:\ProgramData\theora-sandbox"));
    }

    /// Open an in-memory DB and run `f` against a `Locked` view
    /// (autocommit, like production). Skips the named mutex + dir
    /// stamp (those are integration-tested via the G-rows in
    /// smoke-exec.ps1).
    fn with_mem_db<R>(f: impl FnOnce(&mut Locked) -> R) -> R {
        let mut db = locked_for_tests();
        f(&mut db)
    }

    #[test]
    fn an_exited_holder_with_an_open_handle_cannot_register() {
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "exit 0"])
            .spawn()
            .unwrap();
        let pid = child.id();
        let held = open_holder(pid).unwrap();
        child.wait().unwrap();
        assert!(process_create_time(held.raw()).is_ok());
        assert!(require_live_holder(held.raw()).is_err());
        with_mem_db(|db| {
            db.holder_pid = HolderPid(pid);
            let err = db.register_broker().unwrap_err();
            assert!(format!("{err:#}").contains("holder has exited"));
            let count: i64 = db
                .conn
                .query_row("SELECT COUNT(*) FROM brokers WHERE pid=?1", [pid], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(count, 0);
        });
    }

    /// Regression: `register_broker` uses ON CONFLICT DO UPDATE,
    /// not INSERT OR REPLACE — the latter would CASCADE-delete
    /// this holder's existing `ace_holders` rows on a second
    /// stamp/grant.
    #[test]
    fn second_register_broker_keeps_existing_holds() {
        with_mem_db(|db| {
            db.register_broker().unwrap();
            // Two holds via direct INSERT (ensure_ace needs a real
            // file; the CASCADE behavior under test is pure SQL).
            for p in [r"\\?\C:\a", r"\\?\C:\b"] {
                db.conn
                    .execute(
                        "INSERT INTO ace_holders \
                         (canonical_path, kind, pid, want_mask) \
                         VALUES (?1, 'deny', ?2, 'denyRead')",
                        params![p, db.holder_pid.0 as i64],
                    )
                    .unwrap();
            }
            assert_eq!(db.my_ace_holds(None).unwrap().len(), 2);
            // Second batch by the same holder.
            db.register_broker().unwrap();
            // Holds intact (would be 0 with INSERT OR REPLACE).
            assert_eq!(db.my_ace_holds(None).unwrap().len(), 2);
        });
    }

    #[test]
    fn schema_applies_in_memory() {
        // Session schema: bookkeeping tables only — the setup
        // record lives in the MACHINE schema since the store split.
        with_mem_db(|db| {
            let n: i64 = db
                .conn
                .query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type='table' \
                     AND name IN ('brokers','working_aces','ace_holders', \
                                  'placeholders','sandbox_user')",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                n, 4,
                "session schema: 4 bookkeeping tables, no sandbox_user"
            );
        });
    }

    #[test]
    fn aliveness_self_is_alive() {
        let ct = process_create_time(unsafe { GetCurrentProcess() }).unwrap();
        assert!(is_process_alive(std::process::id(), ct));
        // Same PID, wrong create time would normally be "recycled →
        // dead", but we special-case ourselves.
        assert!(is_process_alive(std::process::id(), ct + 1));
    }

    #[test]
    fn aliveness_bogus_pid_is_dead() {
        // PID 0x7FFF_FFFE is well above any plausible live PID.
        assert!(!is_process_alive(0x7FFF_FFFE, 0));
    }

    const TREE: &str = r"\\?\C:\tree";
    const SECRET: &str = r"\\?\C:\tree\secret";
    #[test]
    fn ambient_floor_survives_partial_stamp_restore_and_crash_recovery() {
        use windows::Win32::Security::{DACL_SECURITY_INFORMATION, SetKernelObjectSecurity};
        let base = std::env::temp_dir().join(crate::persist::new_capability_sid().unwrap());
        let root = base.join("ProgramData");
        let blocked = root.join("protected");
        let blind = root.join("unreadable");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let path = path_id::canonicalize_path(root.to_str().unwrap())
            .unwrap()
            .0;
        let sid = "S-1-5-21-8-4-1-1002";
        let deny = acl::DenyMask::WriteDeny;
        acl::apply_sandbox_aces(
            &path,
            sid,
            acl::SbAceSet {
                deny: Some(deny),
                ..Default::default()
            },
        )
        .unwrap();
        std::fs::create_dir(&blocked).unwrap();
        acl::set_path_dacl_from_sddl(
            blocked.to_str().unwrap(),
            "D:P(A;;FA;;;OW)(A;;FR;;;AU)",
            "boundary",
        )
        .unwrap();
        let link = root.join("link");
        let junction = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(&outside)
            .output()
            .unwrap();
        assert!(junction.status.success());
        std::fs::write(&blind, b"x").unwrap();
        let blind = blind.to_str().unwrap();
        let h = acl::open_to_write_dacl(blind).unwrap();
        let before = acl::inheritance_sd(h.raw()).unwrap();
        let sd = crate::util::OwnedSd::from_sddl("D:P(D;;RC;;;OW)(A;;FA;;;OW)").unwrap();
        unsafe {
            SetKernelObjectSecurity(h.raw(), DACL_SECURITY_INFORMATION, sd.ptr).unwrap();
        }
        assert!(acl::read_aces(blind).is_err());
        // The machine record is represented at the disk boundary only.
        // Use the ordinary session database, ACL writes and releases.
        let disk = Disk {
            converge: |conn, p, s| recompose_with_floor(conn, p, s, p.ends_with(r"\ProgramData")),
            alive: |_, _| false,
            ..DISK
        };
        let db = locked_for_tests();
        for crash in [false, true] {
            let (w, failed) = db
                .apply_aces(sid, &[(path.clone(), SbAce::Deny(deny))])
                .unwrap();
            assert_eq!((w.len(), failed), (2, 0));
            if crash {
                recover_with(db.conn(), Some(sid), &disk, false).unwrap();
            } else {
                for (p, k) in db.my_ace_holds(Some(KIND_DENY)).unwrap() {
                    assert_eq!(
                        release_hold(
                            db.conn(),
                            Some(db.holder_pid.0.into()),
                            &p,
                            &k,
                            sid,
                            &disk,
                            false
                        )
                        .unwrap(),
                        AceRelease::Revoked
                    );
                }
                db.unregister_broker().unwrap();
            }
            assert_eq!(counts(db.conn()), (0, 0, 0));
            assert!(acl::sandbox_deny_present(&path, sid).unwrap());
        }
        unsafe {
            SetKernelObjectSecurity(h.raw(), DACL_SECURITY_INFORMATION, before.ptr).unwrap();
        }
        drop(h);
        std::fs::remove_dir(link).unwrap();
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn fork_session_entries_are_independent_and_do_not_list_parents() {
        with_mem_db(|db| {
            let dir = std::env::temp_dir().join(crate::persist::new_capability_sid().unwrap());
            std::fs::create_dir(&dir).unwrap();
            let file = dir.join("private.txt");
            std::fs::write(&file, b"data").unwrap();
            let path = path_id::canonicalize_path(file.to_str().unwrap())
                .unwrap()
                .0;
            let parent = path_id::canonical_parent_of(&path).unwrap();
            let sid = "S-1-5-21-8-4-1-1002";
            acl::session_entry(&parent, sid, "traverse", true).unwrap();
            let ace = acl::read_aces(&parent)
                .unwrap()
                .into_iter()
                .find(|a| a.sid == sid)
                .unwrap();
            assert_eq!((ace.mask, ace.flags), (0xa0, 0));
            let alias = dir.join("alias.txt");
            std::fs::hard_link(&file, &alias).unwrap();
            let alias = path_id::canonicalize_path(alias.to_str().unwrap())
                .unwrap()
                .0;
            let target = [(path.clone(), SbAce::Deny(acl::DenyMask::WriteDeny))];
            let me = db.holder_pid;
            let own = db.session_writes(&target).unwrap().unwrap();
            let mut other = std::process::Command::new("cmd.exe")
                .args(["/d", "/q"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            db.holder_pid = HolderPid(other.id());
            let second = db
                .session_writes(&[(alias.clone(), target[0].1)])
                .unwrap()
                .unwrap();
            assert_ne!(own, second);
            let entries = || acl::read_aces(&path).unwrap();
            assert!(!entries().iter().any(|a| a.sid == sid));
            assert!(entries().iter().any(|a| a.sid == own && a.deny));
            assert!(entries().iter().any(|a| a.sid == second && a.deny));
            assert_eq!(db.release_aces(sid, KIND_DENY).unwrap().1, 0);
            drop(other.stdin.take());
            other.wait().unwrap();
            assert!(!entries().iter().any(|a| a.sid == second));
            assert!(entries().iter().any(|a| a.sid == own));
            db.holder_pid = me;
            assert_eq!(db.release_aces(sid, KIND_DENY).unwrap().1, 0);
            assert!(!entries().iter().any(|a| a.sid == own));
            // Per-path rows for the shared sandbox SID must also survive
            // dropping one of the two names.
            let deny = SbAce::Deny(acl::DenyMask::ReadDeny);
            db.register_broker().unwrap();
            let _ = db.ensure_ace(&path, deny, sid).unwrap();
            let _ = db.ensure_ace(&alias, deny, sid).unwrap();
            db.release_one_ace(&alias, deny.kind(), sid).unwrap();
            assert!(entries().iter().any(|a| a.deny && a.sid == sid));
            db.release_one_ace(&path, deny.kind(), sid).unwrap();
            assert!(!entries().iter().any(|a| a.deny && a.sid == sid));
            acl::session_entry(&parent, sid, "traverse", false).unwrap();
            std::fs::remove_dir_all(dir).unwrap();
        });
    }

    #[test]
    fn fork_junction_cannot_redirect_a_live_read_grant() {
        with_mem_db(|db| {
            let root = std::env::temp_dir().join(crate::persist::new_capability_sid().unwrap());
            let tool = root.join("bin");
            let other = root.join("other");
            std::fs::create_dir_all(&tool).unwrap();
            std::fs::create_dir(&other).unwrap();
            for dir in [&tool, &other] {
                std::fs::write(dir.join("worker.exe"), b"tool").unwrap();
            }
            let raw = tool.join("worker.exe");
            let canon = path_id::canonicalize_path(raw.to_str().unwrap()).unwrap().0;
            // Use the actual short spelling where the volume supplies
            // one. Both spellings must still work before the redirection.
            let short = crate::profile::short_path(raw.to_str().unwrap()).unwrap();
            let sid = "S-1-5-21-8-4-1-1002";
            db.register_broker().unwrap();
            let _ = db
                .ensure_ace(&canon, SbAce::Grant(acl::GrantMask::ReadOnly), sid)
                .unwrap();
            db.check_read_spelling(&short, &canon).unwrap();
            db.check_read_alias(&short, &canon).unwrap();
            std::fs::rename(&tool, root.join("old")).unwrap();
            let result = std::process::Command::new("cmd.exe")
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&tool)
                .arg(&other)
                .output()
                .unwrap();
            assert!(result.status.success());
            let (redirected, _) = path_id::canonicalize_path(raw.to_str().unwrap()).unwrap();
            assert_ne!(canon, redirected);
            // The alias changed after expansion, or was already pointing
            // at the replacement when the caller expanded it.
            let target = other.join("worker.exe");
            let moved = root.join("old").join("worker.exe");
            assert!(
                db.check_read_alias(&short, moved.to_str().unwrap())
                    .unwrap_err()
                    .to_string()
                    .contains("no longer resolves")
            );
            assert!(
                db.check_read_alias(&short, target.to_str().unwrap())
                    .unwrap_err()
                    .to_string()
                    .contains("redirected path")
            );
            for spelling in [raw.to_str().unwrap(), short.as_str(), canon.as_str()] {
                let err = db.check_read_spelling(spelling, &redirected).unwrap_err();
                assert!(err.to_string().contains(spelling), "{err:#}");
            }
            std::fs::remove_dir(&tool).unwrap();
            assert_eq!(db.release_aces(sid, KIND_GRANT).unwrap().1, 0);
            std::fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn fork_replace_only_regular_read_grant_outside_write_roots() {
        with_mem_db(|db| {
            let dir = std::env::temp_dir().join(crate::persist::new_capability_sid().unwrap());
            std::fs::create_dir(&dir).unwrap();
            let file = dir.join("tool.exe");
            let old = dir.join("old.exe");
            std::fs::write(&file, b"old").unwrap();
            let path = path_id::canonicalize_path(file.to_str().unwrap())
                .unwrap()
                .0;
            let read = SbAce::Grant(acl::GrantMask::ReadOnly);
            let sid = "S-1-5-21-8-4-1-1002";
            db.register_broker().unwrap();
            let _ = db.ensure_ace(&path, read, sid).unwrap();
            std::fs::rename(&file, &old).unwrap();
            std::fs::write(&file, b"new").unwrap();
            let parent = path_id::canonical_parent_of(&path).unwrap();
            db.conn
                .execute(
                    "INSERT INTO working_aces VALUES (?,'grant',?,'modify')",
                    params![
                        parent,
                        path_id::capture_file_id(&parent)
                            .unwrap()
                            .as_bytes()
                            .as_slice()
                    ],
                )
                .unwrap();
            assert!(db.ensure_ace(&path, read, sid).is_err());
            db.conn
                .execute("DELETE FROM working_aces WHERE canonical_path=?", [parent])
                .unwrap();
            let before = db.holder_pid;
            let mut other = std::process::Command::new("cmd.exe")
                .args(["/d", "/q"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            db.holder_pid = HolderPid(other.id());
            db.register_broker().unwrap();
            let _ = db.ensure_ace(&path, read, sid).unwrap();
            let has = |p: &std::path::Path| {
                acl::read_aces(p.to_str().unwrap())
                    .unwrap()
                    .iter()
                    .any(|a| a.sid == sid)
            };
            assert!(has(&file) && has(&old));
            assert_eq!(db.release_aces(sid, KIND_GRANT).unwrap().1, 0);
            drop(other.stdin.take());
            other.wait().unwrap();
            assert!(!has(&file) && has(&old));
            db.holder_pid = before;
            assert_eq!(db.release_aces(sid, KIND_GRANT).unwrap().1, 0);
            assert!(!has(&old));
            std::fs::remove_dir_all(dir).unwrap();
        });
    }

    const SID: &str = "S-1-5-21-1";

    /// Every probe answers "all good".
    const OK_DISK: Disk = Disk {
        gate: |_, _| IdGate::Match,
        locate: |_| path_id::Located::Gone,
        converge: |_, _, _| Ok(()),
        alive: |_, _| false,
    };

    /// One hold of `pid` on `(canon, kind)`, with its broker and working row.
    fn seed(conn: &Connection, pid: i64, canon: &str, kind: &str, mask: &str) {
        conn.execute(
            "INSERT OR IGNORE INTO brokers (pid, process_create_time, started_at) \
             VALUES (?1, 0, 0)",
            params![pid],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ace_holders (canonical_path, kind, pid, want_mask) \
             VALUES (?1, ?2, ?3, ?4)",
            params![canon, kind, pid, mask],
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO working_aces (canonical_path, kind, file_id, mask) \
             VALUES (?1, ?2, ?3, ?4)",
            params![canon, kind, [0u8; 24].as_slice(), mask],
        )
        .unwrap();
    }

    /// `(brokers, ace_holders, working_aces)` row counts.
    fn counts(conn: &Connection) -> (i64, i64, i64) {
        let n = |t: &str| -> i64 {
            conn.query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get(0))
                .unwrap()
        };
        (n("brokers"), n("ace_holders"), n("working_aces"))
    }

    struct LockTestDir(PathBuf);

    impl LockTestDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(crate::persist::new_capability_sid().unwrap());
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        fn child(&self, test: &str) -> std::process::Command {
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.args(["--exact", test])
                .env("SRT_TEST_LOCK_DIR", &self.0);
            cmd
        }
    }

    impl Drop for LockTestDir {
        fn drop(&mut self) {
            if let Err(e) = std::fs::remove_dir_all(&self.0) {
                assert!(
                    std::thread::panicking(),
                    "cleanup {}: {e}",
                    self.0.display()
                );
            }
        }
    }

    // Give individual I/O operations a full second, and use enough files
    // for the Windows inheritance walk to take several such intervals.
    // About 27 s locally including file creation and cleanup.
    #[test]
    fn stamp_and_restore_finish_while_inheritance_progresses_past_the_idle_limit() {
        const LIMIT_MS: u64 = 1_000;
        use std::fs;
        use std::io::Write;
        use std::process::Stdio;
        use std::time::{Duration, Instant};
        const TEST: &str = "state_db::tests::stamp_and_restore_finish_while_inheritance_progresses_past_the_idle_limit";
        let sid = "S-1-5-21-8-4-1-1002";
        if std::env::var_os("SRT_TEST_LOCK_DIR").is_some() {
            let code = crate::run_from_args([
                "srt-win",
                "acl",
                &std::env::var("SRT_TEST_ACTION").unwrap(),
                "--holder-pid",
                &std::env::var("SRT_TEST_HOLDER").unwrap(),
                "--sandbox-user-sid",
                sid,
                "--idle-timeout-ms",
                &LIMIT_MS.to_string(),
            ]);
            std::process::exit(code);
        }
        let started = Instant::now();
        let scratch = LockTestDir::new();
        let root = scratch.0.join("parent").join("blocked");
        fs::create_dir_all(&root).unwrap();
        for i in 0..200 {
            let sub = root.join(i.to_string());
            fs::create_dir(&sub).unwrap();
            for j in 0..1000 {
                fs::File::create(sub.join(j.to_string())).unwrap();
            }
        }
        let leaf = root.join("199").join("999");
        let leaf = leaf.to_str().unwrap();
        let before = crate::acl::read_aces(leaf).unwrap();
        let body = serde_json::json!({"denyWrite": [root]}).to_string();
        eprintln!("prepare 200,000 files: {:?}", started.elapsed());
        for action in ["stamp", "restore"] {
            let mut cmd = scratch.child(TEST);
            cmd.arg("--nocapture")
                .env("SRT_TEST_ACTION", action)
                .env("SRT_TEST_HOLDER", std::process::id().to_string())
                .stdin(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            let start = Instant::now();
            let sent = child.stdin.take().unwrap().write_all(if action == "stamp" {
                body.as_bytes()
            } else {
                &[]
            });
            let output = child.wait_with_output().unwrap();
            let elapsed = start.elapsed();
            eprintln!("{action}: {elapsed:?}");
            assert!(
                output.status.success(),
                "{action}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            sent.unwrap();
            assert!(scratch.0.join(".theora-sandbox/state.db").is_file());
            assert!(
                elapsed > Duration::from_millis(LIMIT_MS),
                "{action} took only {elapsed:?}. Increase the file count to exceed the {LIMIT_MS}ms idle limit."
            );
            let actual = crate::acl::read_aces(leaf).unwrap();
            if action == "stamp" {
                assert!(actual.iter().any(|a| a.inherited && a.deny && a.sid == sid));
            } else {
                assert_eq!(actual, before);
            }
        }
        drop(scratch);
        eprintln!("including preparation and cleanup: {:?}", started.elapsed());
    }

    /// Uses the real three-second profile busy threshold in a private store.
    #[test]
    fn acl_recover_reports_a_busy_profile_operation() {
        if let Some(dir) = std::env::var_os("SRT_TEST_LOCK_DIR") {
            assert_eq!(
                session_store_dir().unwrap(),
                PathBuf::from(dir).join(".theora-sandbox")
            );
            let held = acquire_session_lock().unwrap();
            mark_profile_operation().unwrap();
            let code = crate::run_from_args(["srt-win", "acl", "recover", "--json"]);
            drop(held);
            std::process::exit(code);
        }

        let dir = LockTestDir::new();
        let output = dir
            .child("state_db::tests::acl_recover_reports_a_busy_profile_operation")
            .arg("--nocapture")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(EXIT_PROFILE_BUSY), "{stderr}");
        assert!(stderr.contains("profile_operation_in_progress"), "{stderr}");
    }

    #[test]
    fn waiter_acquires_the_lock_after_the_holder_finishes_or_stalls() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::process::{Child, Stdio};

        const ROLE: &str = "SRT_TEST_LOCK_ROLE";
        const WORK: &[u8] = &[42; 64 * 1024];
        if let Some(dir) = std::env::var_os("SRT_TEST_LOCK_DIR") {
            let path = PathBuf::from(dir).join("work");
            let mut input = std::io::stdin().lock();
            match std::env::var(ROLE).unwrap().as_str() {
                "holder" => {
                    let _watch =
                        crate::permission_idle::watch(1_000, "permission lock holder").unwrap();
                    let _held = acquire_session_lock().unwrap();
                    println!("locked");
                    // The parent supplies work and closes the pipe, or
                    // leaves it open so the holder really stops making I/O.
                    let mut file = std::fs::File::create(path).unwrap();
                    std::io::copy(&mut input, &mut file).unwrap();
                }
                "waiter" => {
                    println!("ready");
                    let mut mode = [0];
                    input.read_exact(&mut mode).unwrap();
                    // Test the exemption for lock contention only. Slow file
                    // opens and reading the holder's output are ordinary I/O
                    // and may legitimately outlast this short idle limit.
                    let file = InitMutex::open_file().unwrap();
                    println!("waiting");
                    {
                        let _watch =
                            crate::permission_idle::watch(100, "permission lock waiter").unwrap();
                        InitMutex::wait_for_lock(&file).unwrap();
                    }
                    if mode[0] == 1 {
                        assert_eq!(std::fs::read(path).unwrap(), WORK);
                    }
                }
                _ => unreachable!(),
            }
            return;
        }

        struct Worker(Child);
        impl Drop for Worker {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        impl Worker {
            fn finish(&mut self) -> std::process::ExitStatus {
                use std::os::windows::io::AsRawHandle;
                // Fail safely if the watchdog regresses. No sleep or polling.
                let handle = HANDLE(self.0.as_raw_handle());
                assert_eq!(
                    unsafe { WaitForSingleObject(handle, 15_000) },
                    WAIT_OBJECT_0
                );
                self.0.wait().unwrap()
            }

            fn expect(&mut self, signal: &str) {
                let mut out = BufReader::new(self.0.stdout.as_mut().unwrap());
                let mut line = String::new();
                loop {
                    line.clear();
                    assert_ne!(out.read_line(&mut line).unwrap(), 0, "missing {signal}");
                    if line.trim_end().ends_with(signal) {
                        break;
                    }
                }
            }
        }

        const TEST: &str =
            "state_db::tests::waiter_acquires_the_lock_after_the_holder_finishes_or_stalls";
        for active in [true, false] {
            let dir = LockTestDir::new();
            let launch = |role| {
                let child = dir
                    .child(TEST)
                    .arg("--nocapture")
                    .env(ROLE, role)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                Worker(child)
            };
            let mut waiter = launch("waiter");
            waiter.expect("ready");
            let mut holder = launch("holder");
            holder.expect("locked");
            waiter
                .0
                .stdin
                .take()
                .unwrap()
                .write_all(&[u8::from(active)])
                .unwrap();
            waiter.expect("waiting");
            assert!(holder.0.try_wait().unwrap().is_none());
            let mut work = holder.0.stdin.take().unwrap();
            if active {
                work.write_all(WORK).unwrap();
                drop(work);
            }
            let status = holder.finish();
            assert_eq!(status.code(), Some(if active { 0 } else { 28 }));
            let status = waiter.finish();
            assert!(
                status.success(),
                "waiter exited with {status}, active={active}"
            );
        }
    }

    /// A holder is alive if the process list has its pid with the recorded
    /// creation time; absent or another process's, it is dead.
    #[test]
    fn a_holder_is_judged_by_the_process_list() {
        let all = process_create_times().unwrap();
        let me = std::process::id();
        assert_eq!(
            all.get(&me).copied(),
            Some(process_create_time(unsafe { GetCurrentProcess() }).unwrap())
        );
        let (&other, &created) = all.iter().find(|&(&pid, _)| pid != me && pid > 4).unwrap();
        assert!(is_process_alive(other, created));
        assert!(!is_process_alive(other, created + 1));
        assert!(!is_process_alive(4, 1));
        assert!(!is_process_alive(0x7FFF_FFFE, 0));
        let mut two = vec![0u8; 200];
        two[0..4].copy_from_slice(&100u32.to_le_bytes());
        two[32..40].copy_from_slice(&7i64.to_le_bytes());
        two[80..88].copy_from_slice(&11u64.to_le_bytes());
        two[132..140].copy_from_slice(&9i64.to_le_bytes());
        two[180..188].copy_from_slice(&12u64.to_le_bytes());
        let parsed = parse_process_list(&two, 0, 32, 80, 88).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!((parsed[&11], parsed[&12]), (7, 9));
        assert!(parse_process_list(&two[..150], 0, 32, 80, 88).is_none());
        assert!(parse_process_list(&two[..100], 0, 32, 80, 88).is_none());
        assert!(parse_process_list(&two[..40], 0, 32, 80, 88).is_none());
        assert!(parse_process_list(&[], 0, 32, 80, 88).is_none());
        assert!(listed_alive(&parsed, 11, 7));
        assert!(!listed_alive(&parsed, 11, 8), "its pid is another's now");
        assert!(!listed_alive(&parsed, 13, 7), "its pid is nobody's");
        assert!(listed_alive(&parsed, 11, 0));
        assert!(!listed_alive(&parsed, 13, 0));
        let mut child = std::process::Command::new("cmd")
            .args(["/c", "ping -n 3 127.0.0.1 >nul"])
            .spawn()
            .unwrap();
        let recorded = pid_create_time(child.id()).unwrap();
        assert!(is_process_alive(child.id(), recorded));
        assert!(alive_by_one_snapshot().unwrap()(child.id(), recorded));
        let pid = child.id();
        child.kill().ok();
        child.wait().unwrap();
        drop(child);
        let gone = (0..50).any(|_| {
            if !is_process_alive(pid, recorded) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            false
        });
        assert!(gone);
    }

    /// Who runs on a kept grant: live holders other than the caller,
    /// and never one whose process is gone.
    #[test]
    fn kept_grant_holders_are_the_live_other_sessions() {
        with_mem_db(|db| {
            let me = db.holder_pid.0 as i64;
            let (other, dead) = (me + 1, me + 2);
            let root = r"\\?\C:\work".to_owned();
            db.hold_kept(std::slice::from_ref(&root), Some(KEPT_PROFILE_PATH))
                .unwrap();
            db.hold_kept(std::slice::from_ref(&root), Some(KEPT_PROFILE_PATH))
                .unwrap();
            assert_eq!(counts(&db.conn), (1, 2, 0));
            let alone = Locked {
                conn: open_memory_db_for_tests(),
                holder_pid: HolderPid(db.holder_pid.0),
            };
            alone.hold_kept(&[], None).unwrap();
            assert_eq!(counts(&alone.conn), (0, 0, 0));
            fn alive(_pid: u32, create_time: i64) -> bool {
                create_time != 2
            }
            for (pid, create_time) in [(other, 1), (dead, 2)] {
                db.conn
                    .execute(
                        "INSERT INTO brokers (pid, process_create_time, started_at) \
                         VALUES (?1, ?2, 0)",
                        params![pid, create_time],
                    )
                    .unwrap();
                for (kind, path) in [("kept_root", root.as_str()), ("profile", "p")] {
                    db.conn
                        .execute(
                            "INSERT INTO ace_holders (canonical_path, kind, pid, want_mask) \
                             VALUES (?1, ?2, ?3, '')",
                            params![path, kind, pid],
                        )
                        .unwrap();
                }
            }
            seed(&db.conn, other, TREE, "grant", "modify");
            let held = kept_holders_with(&db.conn, me, alive).unwrap();
            assert_eq!(
                held,
                [
                    KeptHolder {
                        pid: other as u32,
                        kind: "kept_root".into(),
                        path: root.clone()
                    },
                    KeptHolder {
                        pid: other as u32,
                        kind: "profile".into(),
                        path: "p".into()
                    },
                ]
            );
            let all = live_holders_with(&db.conn, None, alive).unwrap();
            assert_eq!(all.len(), 5, "{all:?}");
            assert!(all.iter().all(|h| i64::from(h.pid) != dead));
            assert!(
                all.iter()
                    .any(|h| h.kind == "grant" && i64::from(h.pid) == other)
            );
            let but_me = live_holders_with(&db.conn, Some(me as u32), alive).unwrap();
            assert_eq!(but_me.len(), 3);
            let held = kept_holders_with(&db.conn, other, alive).unwrap();
            assert!(held.iter().all(|h| i64::from(h.pid) == me) && held.len() == 2);

            let disk = Disk { alive, ..OK_DISK };
            let report = recover_with(&db.conn, Some(SID), &disk, false).unwrap();
            assert_eq!(report.dead_brokers, 1);
            let left: i64 = db
                .conn
                .query_row(
                    "SELECT count(*) FROM ace_holders WHERE pid = ?1",
                    params![dead],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(left, 0);
            assert_eq!(kept_holders_with(&db.conn, me, alive).unwrap().len(), 2);

            db.release_kept().unwrap();
            let mine: i64 = db
                .conn
                .query_row(
                    "SELECT count(*) FROM brokers WHERE pid = ?1",
                    params![me],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(mine, 0);
            assert!(
                kept_holders_with(&db.conn, other, alive)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(kept_holders_with(&db.conn, me, alive).unwrap().len(), 2);
        });
    }

    #[test]
    fn unreadable_release_changes_nothing() {
        with_mem_db(|db| {
            let me = db.holder_pid.0 as i64;
            seed(&db.conn, me, TREE, "grant", "modify");
            let disk = Disk {
                gate: |_, _| IdGate::Unreadable,
                ..OK_DISK
            };
            let r = release_hold(&db.conn, Some(me), TREE, "grant", SID, &disk, false).unwrap();
            assert_eq!(r, AceRelease::Unreadable);
            assert_eq!(r.as_str(), "unreadable");
            assert_eq!(counts(&db.conn), (1, 1, 1));
            let r = release_hold(&db.conn, Some(me), TREE, "grant", SID, &OK_DISK, false).unwrap();
            assert_eq!(r, AceRelease::Revoked);
            assert_eq!(counts(&db.conn), (1, 0, 0));
        });
    }

    #[test]
    fn failed_converge_rolls_the_rows_back() {
        with_mem_db(|db| {
            let me = db.holder_pid.0 as i64;
            seed(&db.conn, me, TREE, "grant", "modify");
            let disk = Disk {
                converge: |_, _, _| bail!("SetNamedSecurityInfoW failed"),
                ..OK_DISK
            };
            assert!(release_hold(&db.conn, Some(me), TREE, "grant", SID, &disk, false).is_err());
            assert_eq!(counts(&db.conn), (1, 1, 1));
        });
    }

    #[test]
    fn moved_grant_is_missing_only_when_positively_gone() {
        with_mem_db(|db| {
            let me = db.holder_pid.0 as i64;
            seed(&db.conn, me, TREE, "grant", "modify");
            let disk = Disk {
                gate: |_, _| IdGate::Mismatch,
                locate: |_| path_id::Located::Unknown,
                ..OK_DISK
            };
            let r = release_hold(&db.conn, Some(me), TREE, "grant", SID, &disk, false).unwrap();
            assert_eq!(r, AceRelease::Unreadable);
            assert_eq!(counts(&db.conn), (1, 1, 1));
            let disk = Disk {
                gate: |_, _| IdGate::Mismatch,
                locate: |_| path_id::Located::At(r"\\?\C:\moved".into()),
                converge: |_, _, _| bail!("converge failed"),
                ..OK_DISK
            };
            assert!(release_hold(&db.conn, Some(me), TREE, "grant", SID, &disk, false).is_err());
            assert_eq!(counts(&db.conn), (1, 1, 1));
            let disk = Disk {
                gate: |_, _| IdGate::Mismatch,
                ..OK_DISK
            };
            let r = release_hold(&db.conn, Some(me), TREE, "grant", SID, &disk, false).unwrap();
            assert_eq!(r, AceRelease::Gone);
            assert_eq!(r.as_str(), "gone");
            assert_eq!(counts(&db.conn), (1, 0, 0));
        });
    }

    #[test]
    fn recovery_keeps_a_holders_denies_while_its_grant_is_pending() {
        with_mem_db(|db| {
            let c = &db.conn;
            seed(c, 41, TREE, "grant", "modify");
            seed(c, 41, SECRET, "deny", "denyWrite");
            seed(c, 41, TREE, "deny_fdc", "fdc");
            seed(c, 42, r"\\?\C:\other", "grant", "read");
            seed(c, 42, r"\\?\C:\other\x", "deny", "denyRead");

            let disk = Disk {
                gate: |p, _| {
                    if p == TREE {
                        IdGate::Unreadable
                    } else {
                        IdGate::Match
                    }
                },
                ..OK_DISK
            };
            let rep = recover_with(c, Some(SID), &disk, false).unwrap();
            assert_eq!(rep.grants_pending, vec![TREE.to_string()]);
            // 42 released and pruned; 41 untouched and still registered.
            assert_eq!(rep.dead_brokers, 1);
            assert_eq!(rep.aces_revoked, 2);
            assert_eq!(counts(c), (1, 3, 3));

            let disk = Disk {
                converge: |_, p, _| {
                    if p == TREE {
                        bail!("converge failed")
                    }
                    Ok(())
                },
                ..OK_DISK
            };
            let rep = recover_with(c, Some(SID), &disk, false).unwrap();
            assert_eq!(rep.grants_pending, vec![TREE.to_string()]);
            assert_eq!(counts(c), (1, 3, 3));

            let rep = recover_with(c, Some(SID), &OK_DISK, false).unwrap();
            assert!(rep.grants_pending.is_empty());
            assert_eq!((rep.dead_brokers, rep.aces_revoked), (1, 3));
            assert_eq!(counts(c), (0, 0, 0));
        });
    }

    #[test]
    fn recovery_keeps_holderless_denies_while_any_grant_is_pending() {
        with_mem_db(|db| {
            let c = &db.conn;
            seed(c, 41, TREE, "grant", "modify");
            seed(c, 41, SECRET, "deny", "denyWrite");
            c.execute("DELETE FROM brokers", []).unwrap();
            assert_eq!(counts(c), (0, 0, 2));

            let disk = Disk {
                gate: |p, _| {
                    if p == TREE {
                        IdGate::Unreadable
                    } else {
                        IdGate::Match
                    }
                },
                ..OK_DISK
            };
            let rep = recover_with(c, Some(SID), &disk, false).unwrap();
            assert_eq!(rep.grants_pending, vec![TREE.to_string()]);
            assert_eq!(counts(c), (0, 0, 2));

            let rep = recover_with(c, Some(SID), &OK_DISK, false).unwrap();
            assert!(rep.grants_pending.is_empty());
            assert_eq!(counts(c), (0, 0, 0));
        });
    }

    #[test]
    fn deny_release_is_refused_while_the_holder_has_a_grant() {
        with_mem_db(|db| {
            let me = db.holder_pid.0 as i64;
            seed(&db.conn, me, TREE, "grant", "modify");
            seed(&db.conn, me, SECRET, "deny", "denyWrite");
            let (out, failed) = db.release_aces(SID, KIND_DENY).unwrap();
            assert_eq!(out, vec![(SECRET.to_string(), AceRelease::GrantPending)]);
            assert_eq!(failed, 0);
            assert!(out[0].1.is_pending());
            assert_eq!(out[0].1.as_str(), "grantPending");
            assert_eq!(counts(&db.conn), (1, 2, 2));
        });
    }

    #[test]
    fn forced_recovery_drops_only_a_grant_that_cannot_be_located() {
        with_mem_db(|db| {
            let c = &db.conn;
            seed(c, 41, TREE, "grant", "modify");
            seed(c, 41, SECRET, "deny", "denyWrite");
            let lost = Disk {
                gate: |p, _| {
                    if p == TREE {
                        IdGate::Mismatch
                    } else {
                        IdGate::Match
                    }
                },
                locate: |_| path_id::Located::Unknown,
                ..OK_DISK
            };
            let rep = recover_with(c, Some(SID), &lost, false).unwrap();
            assert_eq!(rep.grants_pending, vec![TREE.to_string()]);
            assert!(rep.grants_dropped.is_empty());
            assert_eq!(counts(c), (1, 2, 2));

            // A path that merely cannot be opened is not dropped.
            let closed = Disk {
                gate: |p, _| {
                    if p == TREE {
                        IdGate::Unreadable
                    } else {
                        IdGate::Match
                    }
                },
                ..OK_DISK
            };
            let rep = recover_with(c, Some(SID), &closed, true).unwrap();
            assert!(rep.grants_dropped.is_empty());
            assert_eq!(counts(c), (1, 2, 2));

            let rep = recover_with(c, Some(SID), &lost, true).unwrap();
            assert_eq!(rep.grants_dropped, vec![TREE.to_string()]);
            assert!(rep.grants_pending.is_empty());
            assert_eq!((rep.dead_brokers, rep.aces_revoked), (1, 1));
            assert_eq!(counts(c), (0, 0, 0));
        });
    }

    #[test]
    fn a_reused_pid_does_not_adopt_the_dead_brokers_holds() {
        with_mem_db(|db| {
            let me = db.holder_pid.0 as i64;
            seed(&db.conn, me, TREE, "grant", "modify");
            db.register_broker_at(7).unwrap();
            let holds_of = |pid: i64| -> i64 {
                db.conn
                    .query_row(
                        "SELECT count(*) FROM ace_holders WHERE pid = ?1",
                        params![pid],
                        |r| r.get(0),
                    )
                    .unwrap()
            };
            assert_eq!((holds_of(me), holds_of(-1)), (0, 1));
            // The same process registering again moves nothing.
            db.register_broker_at(7).unwrap();
            assert_eq!(counts(&db.conn), (2, 1, 1));
            // Recovery releases the set-aside holds whatever the probe says.
            let disk = Disk {
                alive: |_, _| true,
                ..OK_DISK
            };
            let rep = recover_with(&db.conn, Some(SID), &disk, false).unwrap();
            assert_eq!((rep.dead_brokers, rep.aces_revoked), (1, 1));
            assert_eq!(counts(&db.conn), (1, 0, 0));
        });
    }

    #[test]
    fn recovery_without_a_sandbox_identity_leaves_holds_in_place() {
        with_mem_db(|db| {
            let c = &db.conn;
            seed(c, 41, TREE, "grant", "modify");
            c.execute(
                "INSERT INTO brokers (pid, process_create_time, started_at) \
                 VALUES (43, 0, 0)",
                [],
            )
            .unwrap();
            let rep = recover_with(c, None, &OK_DISK, false).unwrap();
            // Only the hold-less dead broker is pruned.
            assert_eq!(rep.dead_brokers, 1);
            assert_eq!(counts(c), (1, 1, 1));
        });
    }
}

//! Write grants kept between sessions, for the write-restricted token.
//! Each write root gets its own capability SID,
//! `S-1-0-<tag>-<a>-<b>-<c>-<d>` (128 random bits; no account can
//! hold it), and its ACEs ([`crate::acl::persistent_aces`]) allow
//! writing only to a token with that SID among its restricting SIDs.
//! A marker under `HKCU\Software\theora-sandbox\PersistentGrants` lists
//! every root that may carry a grant. While it or the session database
//! lists a root, nothing may run the sandbox account under the ordinary
//! token ([`unrestricted_block_reason`]). A root whose volume is away
//! becomes a [`PendingStrip`] there.

use anyhow::{Context, Result, anyhow, bail};
use rusqlite::{Connection, OptionalExtension, params};
use windows::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};

use crate::acl::{self, AceView, DaclTarget, PersistentTrustees, PersistentWant, SbAce};
use crate::path_id::{self, FileId, Located};
use crate::reg;
use crate::state_db::Locked;

// ─── Capability SIDs ────────────────────────────────────────────────

/// First sub-authority of every capability SID: ASCII `"tsbx"`.
const CAPABILITY_TAG: u32 = 0x7473_6278;
// A denial is never a capability. In particular persistent-grant
// convergence must not mistake a live holder's DENY for its own.
const SESSION_DENY_TAG: u32 = u32::from_be_bytes(*b"tdny");
static DENY_PREFIX: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| format!("S-1-0-{SESSION_DENY_TAG}-"));

/// What every capability SID starts with — see the module doc.
pub static CAPABILITY_SID_PREFIX: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| format!("S-1-0-{CAPABILITY_TAG}-"));

/// The capability SID made of `random` (four little-endian `u32`s).
pub fn capability_sid_from(random: [u8; 16]) -> String {
    tagged_sid(CAPABILITY_TAG, random)
}

fn tagged_sid(tag: u32, random: [u8; 16]) -> String {
    let mut s = format!("S-1-0-{tag}");
    for c in random.as_chunks::<4>().0 {
        s.push_str(&format!("-{}", u32::from_le_bytes(*c)));
    }
    s
}

/// A fresh capability SID from the system CSPRNG. An RNG failure is
/// an error, never a predictable SID.
pub fn new_capability_sid() -> Result<String> {
    random_sid(CAPABILITY_TAG)
}

pub fn new_session_deny_sid() -> Result<String> {
    random_sid(SESSION_DENY_TAG)
}

fn random_sid(tag: u32) -> Result<String> {
    let mut r = [0u8; 16];
    unsafe { BCryptGenRandom(None, &mut r, BCRYPT_USE_SYSTEM_PREFERRED_RNG) }
        .ok()
        .context("BCryptGenRandom (capability SID)")?;
    Ok(tagged_sid(tag, r))
}

/// Whether `sid` is a capability SID in its canonical spelling: the
/// prefix and exactly four decimal `u32` sub-authorities.
pub fn is_capability_sid(sid: &str) -> bool {
    tagged(sid, &CAPABILITY_SID_PREFIX)
}

pub fn is_session_deny_sid(sid: &str) -> bool {
    tagged(sid, &DENY_PREFIX)
}

fn tagged(sid: &str, prefix: &str) -> bool {
    let Some(rest) = sid.strip_prefix(prefix) else {
        return false;
    };
    let mut n = 0;
    rest.split('-').all(|p| {
        n += 1;
        p.parse::<u32>().is_ok_and(|v| v.to_string() == p)
    }) && n == 4
}

// ─── Marker ─────────────────────────────────────────────────────────

#[cfg(test)]
pub(crate) const MARKER_KEY: &str = r"Software\theora-sandbox\PersistentGrantTest";
#[cfg(not(test))]
pub(crate) const MARKER_KEY: &str = r"Software\theora-sandbox\PersistentGrants";
const MARKER_ROOTS: &str = "Roots";
const MARKER_EVER: &str = "EverEnabled";
const MARKER_PENDING: &str = "Pending";
const MARKER_GROUP: &str = "GroupSid";
const MARKER_PREVIOUS_GROUPS: &str = "PreviousGroupSids";

/// Record the sandbox group's SID beside the grants that name it, so they
/// can be removed after the install record is gone. A different SID
/// recorded earlier is kept as a previous group, still ours to remove.
pub(crate) fn marker_set_group_sid(group_sid: &str) -> Result<()> {
    let key = reg::Key::create_hkcu(MARKER_KEY)?;
    if let Some(old) = key.get_sz(MARKER_GROUP)?.filter(|s| !s.is_empty())
        && old != group_sid
    {
        let mut previous = key
            .get_multi_sz(MARKER_PREVIOUS_GROUPS)?
            .unwrap_or_default();
        if !previous.contains(&old) {
            previous.push(old);
            key.set_multi_sz(MARKER_PREVIOUS_GROUPS, &previous)?;
        }
    }
    key.set_sz(MARKER_GROUP, group_sid)
}

/// Set the marker's `EverEnabled`: from now on "nothing is recorded"
/// is believed only from a state database that can be read.
pub(crate) fn marker_set_ever() -> Result<()> {
    reg::Key::create_hkcu(MARKER_KEY)?.set_dword(MARKER_EVER, 1)
}

/// Clear `EverEnabled` once nothing is recorded any more: no root in
/// the marker or the database, and no profile read grant.
pub(crate) fn marker_clear_ever_if_unused(conn: &Connection) -> Result<()> {
    let m = read_marker()?;
    if m.roots.is_empty()
        && m.pending.is_empty()
        && all_root_paths(conn)?.is_empty()
        && !crate::profile::recorded(conn)?
        && let Some(key) = reg::Key::open_hkcu(MARKER_KEY, true)?
    {
        reg::delete_value(&key, MARKER_EVER)?;
        // With nothing recorded, no entry of an earlier group is left
        // to recognise either.
        if key.get_multi_sz(MARKER_PREVIOUS_GROUPS)?.is_some() {
            reg::delete_value(&key, MARKER_PREVIOUS_GROUPS)?;
        }
    }
    Ok(())
}

/// One root in the marker: where it was granted and which object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkerRoot {
    pub create: bool,
    pub file_id: FileId,
    pub path: String,
}

impl MarkerRoot {
    /// `<48 hex digits of the file id>|<canonical path>`.
    pub fn encode(&self) -> String {
        let hex: String = self
            .file_id
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!(
            "{}{hex}|{}",
            if self.create { "create:" } else { "" },
            self.path
        )
    }

    pub fn decode(s: &str) -> Result<Self> {
        let create = s.starts_with("create:");
        let (hex, path) = s
            .strip_prefix("create:")
            .unwrap_or(s)
            .split_once('|')
            .filter(|(h, p)| h.len() == 48 && h.is_ascii() && !p.is_empty())
            .ok_or_else(|| anyhow!("malformed persistent-grant marker entry '{s}'"))?;
        let bytes = (0..24)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16))
            .collect::<Result<Vec<u8>, _>>()
            .with_context(|| format!("malformed persistent-grant marker entry '{s}'"))?;
        Ok(Self {
            create,
            file_id: FileId::from_bytes(&bytes)?,
            path: path.to_owned(),
        })
    }
}

/// A kept grant whose removal is waiting for its volume: the object,
/// the sandbox group its ACEs name, and the path it was last known
/// at (for messages; the file id is what finds it again).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingStrip {
    pub file_id: FileId,
    pub group_sid: String,
    pub path: String,
}

impl PendingStrip {
    /// `<48 hex digits of the file id>|<group SID>|<path>`.
    pub fn encode(&self) -> String {
        let hex: String = self
            .file_id
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("{hex}|{}|{}", self.group_sid, self.path)
    }

    pub fn decode(s: &str) -> Result<Self> {
        let bad = || anyhow!("malformed pending-strip marker entry '{s}'");
        let mut it = s.splitn(3, '|');
        let (hex, group, path) = (
            it.next().ok_or_else(bad)?,
            it.next().ok_or_else(bad)?,
            it.next().ok_or_else(bad)?,
        );
        let root = MarkerRoot::decode(&format!("{hex}|{path}")).map_err(|_| bad())?;
        Ok(Self {
            file_id: root.file_id,
            group_sid: group.to_owned(),
            path: root.path,
        })
    }
}

/// The marker as read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Marker {
    /// A persistent grant was made at some point and `acl forget
    /// --all` has not completed since.
    pub ever_enabled: bool,
    pub roots: Vec<MarkerRoot>,
    /// Kept grants waiting for their volume to be removed.
    pub pending: Vec<PendingStrip>,
    /// The sandbox group the recorded grants name.
    pub group_sid: Option<String>,
    /// Groups of earlier installs that recorded grants may still name.
    pub previous_group_sids: Vec<String>,
}

impl Marker {
    /// No root, no pending strip, and no grant was ever made.
    fn nothing_recorded(&self) -> bool {
        !self.ever_enabled && self.roots.is_empty() && self.pending.is_empty()
    }
}

/// Read the marker. An absent key is the empty marker; anything that
/// cannot be read or parsed is an error, which callers treat as
/// "grants may exist".
pub fn read_marker() -> Result<Marker> {
    let Some(key) = reg::Key::open_hkcu(MARKER_KEY, false)? else {
        return Ok(Marker::default());
    };
    let roots = key
        .get_multi_sz(MARKER_ROOTS)?
        .unwrap_or_default()
        .iter()
        .map(|s| MarkerRoot::decode(s))
        .collect::<Result<_>>()?;
    let pending = key
        .get_multi_sz(MARKER_PENDING)?
        .unwrap_or_default()
        .iter()
        .map(|s| PendingStrip::decode(s))
        .collect::<Result<_>>()?;
    Ok(Marker {
        ever_enabled: key.get_dword(MARKER_EVER)?.unwrap_or(0) != 0,
        roots,
        pending,
        group_sid: key.get_sz(MARKER_GROUP)?.filter(|s| !s.is_empty()),
        previous_group_sids: key
            .get_multi_sz(MARKER_PREVIOUS_GROUPS)?
            .unwrap_or_default(),
    })
}

fn write_marker_roots(roots: &[MarkerRoot]) -> Result<()> {
    let key = reg::Key::create_hkcu(MARKER_KEY)?;
    let encoded: Vec<String> = roots.iter().map(MarkerRoot::encode).collect();
    key.set_multi_sz(MARKER_ROOTS, &encoded)
}

/// List `path` (object `file_id`) in the marker, replacing an entry
/// for the same path. `EverEnabled` is set first.
pub(crate) fn marker_add(path: &str, file_id: FileId, create: bool) -> Result<()> {
    let mut m = read_marker()?;
    marker_set_ever()?;
    let entry = MarkerRoot {
        create,
        file_id,
        path: path.to_owned(),
    };
    if m.roots.contains(&entry) {
        return Ok(());
    }
    m.roots.retain(|r| r.path != path);
    m.roots.push(entry);
    write_marker_roots(&m.roots)
}

fn write_pending(pending: &[PendingStrip]) -> Result<()> {
    let key = reg::Key::create_hkcu(MARKER_KEY)?;
    let encoded: Vec<String> = pending.iter().map(PendingStrip::encode).collect();
    key.set_multi_sz(MARKER_PENDING, &encoded)
}

/// Add pending strips to the marker (an object already listed is not
/// listed twice).
pub(crate) fn marker_add_pending(new: &[PendingStrip]) -> Result<()> {
    if new.is_empty() {
        return Ok(());
    }
    let mut pending = read_marker()?.pending;
    for p in new {
        if !pending.iter().any(|q| q.file_id == p.file_id) {
            pending.push(p.clone());
        }
    }
    write_pending(&pending)
}

pub(crate) fn marker_remove(path: &str) -> Result<()> {
    let mut m = read_marker()?;
    if m.roots.iter().any(|r| r.path == path) {
        m.roots.retain(|r| r.path != path);
        write_marker_roots(&m.roots)?;
    }
    Ok(())
}

// ─── Running without the write-restricted token ─────────────────────

/// Root paths the session database records, or `None` if it is
/// missing, unreadable, or has no such table.
fn db_roots_ro() -> Option<Vec<String>> {
    let conn = crate::state_db::open_db_ro().ok()??;
    all_root_paths(&conn).ok()
}

/// Why a command must not run the sandbox account WITHOUT the
/// write-restricted token now; `None` when it may. "Nothing recorded"
/// is accepted only from a store that is there to be read.
pub fn unrestricted_block_reason() -> Option<String> {
    write_grant_block_reason().or_else(crate::profile::block_reason)
}

/// [`unrestricted_block_reason`] for the write grants alone. A
/// profile read grant refuses the ordinary token under the same rule
/// ([`crate::profile::block_reason`]) and has its own removal.
pub fn write_grant_block_reason() -> Option<String> {
    block_reason_from(read_marker(), db_roots_ro, path_id::volume_mounted)
}

/// [`unrestricted_block_reason`] on what was read: `marker` as
/// [`read_marker`] returned it, `db_roots` as [`db_roots_ro`] does.
/// Every "could not read" refuses.
fn block_reason_from(
    marker: Result<Marker>,
    db_roots: impl FnOnce() -> Option<Vec<String>>,
    mounted: impl Fn(u64) -> bool,
) -> Option<String> {
    let m = match marker {
        Ok(m) => m,
        Err(e) => {
            return Some(format!(
                "the persistent-grant marker cannot be read ({e:#})"
            ));
        }
    };
    if let Some(r) = m.roots.first() {
        return Some(format!(
            "{} persistent write grant(s) exist (e.g. '{}')",
            m.roots.len(),
            r.path
        ));
    }
    if let Some(p) = m.pending.iter().find(|p| mounted(p.file_id.volume_serial)) {
        return Some(format!(
            "the persistent write grant on '{}' is still on disk: its volume was absent \
             when it was forgotten and is mounted again",
            p.path
        ));
    }
    if !m.ever_enabled {
        return None;
    }
    match db_roots() {
        Some(v) if v.is_empty() => None,
        Some(v) => Some(format!(
            "the state database records {} persistent write grant(s) (e.g. '{}')",
            v.len(),
            v[0]
        )),
        None => Some(
            "persistent write grants were made and the state database is missing or \
             unreadable, so where they are cannot be established"
                .to_owned(),
        ),
    }
}

fn missing_local_object(path: &str, expected: Option<FileId>) -> bool {
    if on_network(path) {
        return false;
    }
    match path_id::capture_file_id(path) {
        Ok(found) => expected.is_some_and(|id| id != found),
        Err(e) => path_id::is_not_found(&e),
    }
}

/// The old path alone says nothing about a rename or disconnected
/// drive. Only a positive Gone lookup on a local volume permits deletion.
fn prune_gone(conn: &Connection) -> Result<()> {
    let mut marker = read_marker()?;
    let mut candidates = all_root_paths(conn)?;
    candidates.extend(
        marker
            .roots
            .iter()
            .filter(|r| !r.create)
            .map(|r| r.path.clone()),
    );
    candidates.sort();
    candidates.dedup();
    let mut changed = false;
    for p in candidates {
        let mut objects = marker
            .roots
            .iter()
            .filter(|r| r.path == p)
            .map(|r| r.file_id)
            .collect::<Vec<_>>();
        if let Some((id, _)) = root_row(conn, &p)? {
            objects.push(id);
        }
        if !missing_local_object(&p, objects.first().copied()) {
            continue;
        }
        objects.dedup();
        let mut stmt =
            conn.prepare("SELECT DISTINCT file_id FROM persistent_denies WHERE root=?")?;
        for row in stmt.query_map([&p], |r| r.get::<_, Vec<u8>>(0))? {
            objects.push(FileId::from_bytes(&row?)?);
        }
        if objects.is_empty()
            || !objects
                .iter()
                .all(|id| matches!(path_id::locate_by_file_id_local(id), Located::Gone))
        {
            continue;
        }
        let tx = conn.unchecked_transaction()?;
        tx.execute("DELETE FROM persistent_writes WHERE canonical_path=? OR (canonical_path,file_id) IN (SELECT canonical_path,file_id FROM persistent_denies WHERE root=?)",params![p,p])?;
        tx.execute("DELETE FROM persistent_denies WHERE root=?", [&p])?;
        tx.execute("DELETE FROM persistent_roots WHERE canonical_path=?", [&p])?;
        tx.commit()?;
        marker.roots.retain(|r| r.path != p);
        changed = true;
    }
    if changed {
        write_marker_roots(&marker.roots)?;
        marker_clear_ever_if_unused(conn)?;
    }
    Ok(())
}

/// `{state, roots, reason?}` for `srt-win user status`: `none` when
/// the ordinary token may be used, `present` when the marker lists
/// roots, `unknown` otherwise.
pub fn status_json() -> Result<serde_json::Value> {
    let mut m = read_marker().unwrap_or_default();
    let mut db = db_roots_ro();
    let marked: std::collections::HashSet<_> = m.roots.iter().map(|r| &r.path).collect();
    if m.roots
        .iter()
        .any(|r| !r.create && missing_local_object(&r.path, Some(r.file_id)))
        || db
            .iter()
            .flatten()
            .any(|p| !marked.contains(p) && missing_local_object(p, None))
    {
        let result = crate::state_db::with_init_lock_unrecovered(
            crate::state_db::HolderPid(std::process::id()),
            |locked| prune_gone(locked.conn()),
        );
        if let Err(e) = result {
            eprintln!("srt-win: cannot prune missing roots: {e:#}");
        }
        m = read_marker().unwrap_or_default();
        db = db_roots_ro();
    }
    let create_pending =
        crate::create::pending(&m).context("cannot read persistent_grants.create_pending")?;
    let mut roots: Vec<String> = m.roots.into_iter().map(|r| r.path).collect();
    for p in db.into_iter().flatten() {
        if !roots.contains(&p) {
            roots.push(p);
        }
    }
    // Grants waiting for an absent volume: listed, and no reason to
    // refuse the ordinary token until the volume is back.
    let pending: Vec<String> = m.pending.into_iter().map(|p| p.path).collect();
    Ok(
        match write_grant_block_reason().or_else(|| {
            (!roots.is_empty()).then(|| "write roots recorded in session database".to_owned())
        }) {
            None => {
                serde_json::json!({ "state": "none", "roots": roots, "pending": pending, "create_pending": create_pending })
            }
            Some(reason) => serde_json::json!({
                "state": if roots.is_empty() { "unknown" } else { "present" },
                "roots": roots,
                "pending": pending,
                "create_pending": create_pending,
                "reason": reason,
            }),
        },
    )
}

// ─── Identities ─────────────────────────────────────────────────────

/// The SIDs persistent ACEs are written for.
#[derive(Debug, Clone)]
pub struct Ids {
    /// From the install record (administrator-written). `None` when
    /// nothing is installed: grants cannot be made, and `forget` can
    /// no longer tell the group's ACEs apart.
    pub group_sid: Option<String>,
    pub sandbox_user_sid: Option<String>,
    pub real_user_sid: String,
    /// Sandbox groups other than `group_sid` that grants recorded for
    /// this user were made for: the marker's, when the install record
    /// names another group now or none.
    pub previous_group_sids: Vec<String>,
}

impl Ids {
    pub fn load() -> Result<Self> {
        let setup = crate::install::read_setup()?;
        // With the install record gone, the group the recorded grants name
        // is still known from the marker.
        let marker = read_marker().unwrap_or_default();
        let group_sid = setup
            .as_ref()
            .map(|s| s.sandbox_group_sid.clone())
            .or_else(|| marker.group_sid.clone());
        // Every other group the marker knows of (earlier installs).
        let mut previous_group_sids: Vec<String> = marker
            .group_sid
            .into_iter()
            .chain(marker.previous_group_sids)
            .filter(|g| Some(g) != group_sid.as_ref())
            .collect();
        previous_group_sids.dedup();
        Ok(Self {
            group_sid,
            sandbox_user_sid: setup.map(|s| s.sandbox_user_sid),
            real_user_sid: crate::sid::current_user_sid()?,
            previous_group_sids,
        })
    }

    pub(crate) fn trustees(&self) -> PersistentTrustees<'_> {
        PersistentTrustees {
            group_sid: self.group_sid.as_deref(),
            real_user_sid: &self.real_user_sid,
            previous_group_sids: &self.previous_group_sids,
            sandbox_user_sid: self.sandbox_user_sid.as_deref(),
            recorded_denies: None,
        }
    }

    /// [`Ids::trustees`] for a path with a record: `recorded` are the
    /// denies the record lists for it ([`recorded_denies`]).
    fn trustees_for<'a>(&'a self, recorded: Option<&'a [AceView]>) -> PersistentTrustees<'a> {
        PersistentTrustees {
            recorded_denies: recorded,
            ..self.trustees()
        }
    }
}

// ─── Rows ───────────────────────────────────────────────────────────

/// Every root that may carry a kept write grant: the marker's and the
/// database's.
pub(crate) fn kept_roots(conn: &Connection) -> Result<Vec<String>> {
    let mut roots: Vec<String> = read_marker()?.roots.into_iter().map(|r| r.path).collect();
    for r in all_root_paths(conn)? {
        if !roots.contains(&r) {
            roots.push(r);
        }
    }
    Ok(roots)
}

fn all_root_paths(conn: &Connection) -> Result<Vec<String>> {
    let mut s = conn.prepare("SELECT canonical_path FROM persistent_roots")?;
    let rows = s.query_map([], |r| r.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn root_row(conn: &Connection, canon: &str) -> Result<Option<(FileId, String)>> {
    let row: Option<(Vec<u8>, String)> = conn
        .query_row(
            "SELECT file_id, capability_sid FROM persistent_roots \
             WHERE canonical_path = ?1",
            params![canon],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .context("SELECT persistent_roots")?;
    row.map(|(id, sid)| Ok((FileId::from_bytes(&id)?, sid)))
        .transpose()
}

/// The longest of `roots` that is `canon` or a directory above it.
pub fn covering_root<'a>(roots: &'a [String], canon: &str) -> Option<&'a str> {
    roots
        .iter()
        .map(String::as_str)
        .filter(|r| {
            canon == *r
                || (canon.starts_with(r)
                    && (r.ends_with('\\') || canon.as_bytes().get(r.len()) == Some(&b'\\')))
        })
        .max_by_key(|r| r.len())
}

/// The ACEs `canon` (now the object `cur`) is to carry, from the
/// rows. A row recorded for a different object at this path is not
/// applied to the one that is there now.
fn wanted(conn: &Connection, ids: &Ids, canon: &str, cur: FileId) -> Result<Vec<AceView>> {
    let cap = root_row(conn, canon)?
        .filter(|(id, _)| *id == cur)
        .map(|(_, sid)| sid);
    let mut s = conn
        .prepare_cached("SELECT kind, mask, file_id FROM persistent_denies WHERE file_id = ?1")?;
    // Aliases share a DACL. Keep a deny while any name still requires it.
    let rows = s.query_map(params![cur.as_bytes().as_slice()], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Vec<u8>>(2)?,
        ))
    })?;
    let (mut deny, mut deny_fdc, mut deny_delete) = (None, false, false);
    for row in rows {
        let (kind, mask, id) = row?;
        if FileId::from_bytes(&id)? != cur {
            continue;
        }
        match SbAce::parse(&kind, &mask)? {
            SbAce::Deny(d) => {
                if deny != Some(acl::DenyMask::ReadDeny) {
                    deny = Some(d);
                }
            }
            SbAce::DenyFdc => deny_fdc = true,
            SbAce::DenyDelete => deny_delete = true,
            SbAce::Grant(_) => bail!("persistent_denies holds a grant row for '{canon}'"),
        }
    }
    // What the profile read grant recorded for this object: an
    // excluded path is a read deny, any other kind one allow.
    let mut profile = None;
    match crate::profile::recorded_kind(conn, canon, cur)? {
        Some(crate::profile_plan::Kind::Denied) => deny = Some(acl::DenyMask::ReadDeny),
        Some(crate::profile_plan::Kind::Container) => profile = Some(acl::ProfileAce::Container),
        Some(crate::profile_plan::Kind::Granted) => profile = Some(acl::ProfileAce::Granted),
        Some(crate::profile_plan::Kind::File) => profile = Some(acl::ProfileAce::File),
        Some(crate::profile_plan::Kind::Skipped | crate::profile_plan::Kind::Ungranted) | None => {}
    }
    if cap.is_none() && deny.is_none() && !deny_fdc && !deny_delete && profile.is_none() {
        return Ok(Vec::new());
    }
    let group_sid = ids.group_sid.as_deref().ok_or_else(|| {
        anyhow!("no install record: the sandbox group SID is unknown — run `srt-win install`")
    })?;
    Ok(acl::persistent_aces(&PersistentWant {
        group_sid,
        real_user_sid: &ids.real_user_sid,
        capability_sid: cap.as_deref(),
        deny,
        deny_fdc,
        deny_delete,
        profile,
    }))
}

/// The wanted ACE list as the text a write record stores.
fn spec_of(want: &[AceView]) -> String {
    want.iter().map(AceView::sddl).collect()
}

// Recover the exact trustees of an interrupted removal even if the
// root no longer has its explicit entries.
fn entries_of_spec(spec: &str) -> Vec<AceView> {
    spec.split(')')
        .filter_map(|ace| {
            let mut f = ace.trim_start_matches('(').split(';');
            let (ty, flags, mask) = (f.next()?, f.next()?, f.next()?);
            let sid = f.nth(2)?;
            let mask = u32::from_str_radix(mask.strip_prefix("0x")?, 16).ok()?;
            matches!(ty, "A" | "D").then(|| AceView {
                deny: ty == "D",
                inherited: false,
                flags: if flags.contains("OI") || flags.contains("CI") {
                    acl::OICI.0 as u8
                } else {
                    0
                },
                mask,
                sid: sid.to_owned(),
            })
        })
        .collect()
}

fn denies_of_spec(spec: &str) -> Vec<AceView> {
    entries_of_spec(spec)
        .into_iter()
        .filter(|a| a.deny)
        .collect()
}

/// The denies the record lists for a path: those wanted now and those
/// of its last write (`last_spec`; they may be on the object still).
fn recorded_denies(want: &[AceView], last_spec: Option<&str>) -> Option<Vec<AceView>> {
    let last = last_spec?;
    let mut v: Vec<AceView> = want.iter().filter(|a| a.deny).cloned().collect();
    v.extend(denies_of_spec(last));
    Some(v)
}

// ─── Converge ───────────────────────────────────────────────────────

type WriteRecord = (Vec<u8>, String, i64);

fn write_record(conn: &Connection, canon: &str) -> Result<Option<WriteRecord>> {
    conn.query_row(
        "SELECT file_id, spec, done FROM persistent_writes WHERE canonical_path = ?1",
        params![canon],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
    .context("SELECT persistent_writes")
}

/// Bring `canon`'s persistent ACEs to what the rows say; returns
/// whether it wrote. The write is skipped only when the ACEs on disk
/// match AND the write record says that exact write completed.
fn converge(conn: &Connection, ids: &Ids, canon: &str) -> Result<bool> {
    converge_on(conn, ids, canon, None)
}

/// An object that is already open, for [`converge_on`]: the handle
/// (with `READ_CONTROL | WRITE_DAC`), and the identity read from it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OpenObject {
    pub handle: windows::Win32::Foundation::HANDLE,
    pub id: FileId,
    pub is_dir: bool,
}

/// [`converge`], reading and writing through `on` when given instead
/// of opening `canon` by name.
pub(crate) fn converge_on(
    conn: &Connection,
    ids: &Ids,
    canon: &str,
    on: Option<&OpenObject>,
) -> Result<bool> {
    let mut report = Propagation::default();
    let written = converge_checked(conn, ids, canon, on, &mut report)?;
    for warning in report.warnings() {
        eprintln!("srt-win: WARNING: {}", warning.message);
    }
    Ok(written)
}

fn converge_checked(
    conn: &Connection,
    ids: &Ids,
    canon: &str,
    on: Option<&OpenObject>,
    report: &mut Propagation,
) -> Result<bool> {
    let (cur, is_dir) = match on {
        Some(o) => (o.id, o.is_dir),
        None => {
            let (cur, _links, is_dir) = path_id::capture_id_and_links(canon)?;
            (cur, is_dir)
        }
    };
    let target = match on {
        Some(o) => DaclTarget::Handle(o.handle, canon),
        None => DaclTarget::Path(canon),
    };
    let want = wanted(conn, ids, canon, cur)?;
    let aces = acl::read_aces_at(target).with_context(|| format!("read the DACL of '{canon}'"))?;
    let is_root = want.iter().any(|a| is_capability_sid(&a.sid));
    if is_root {
        // An ALLOW for the sandbox user SID would pass both access
        // checks of every session's token.
        if let Some(sb) = &ids.sandbox_user_sid
            && acl::allows_more_than_read(&aces, sb)
        {
            bail!(
                "'{canon}' grants write access to the sandbox user SID (a session without \
                 the write-restricted token holds it); refusing to keep a persistent grant \
                 beside it"
            );
        }
        for ace in acl::owner_write_paths(&aces) {
            eprintln!(
                "srt-win: WARNING: '{canon}' carries {ace}: files the sandbox creates under \
                 it stay writable to sessions of other projects"
            );
        }
    }
    let spec = spec_of(&want);
    let record = write_record(conn, canon)?;
    // A group deny the record does not list is not ours: it stays.
    let listed = recorded_denies(&want, record.as_ref().map(|r| r.1.as_str()));
    let t = ids.trustees_for(listed.as_deref());
    // The same entries, with no explicit deny behind one of our allows.
    let same = acl::persistent_on_disk(&aces, &t, is_dir) == acl::comparable(&want, is_dir)
        && acl::persistent_layout_ok(&aces, &t);
    // Settled: no write is outstanding for this path, and (with ACEs
    // wanted) a write of exactly this list completed on this object.
    let settled = is_settled(record.as_ref(), want.is_empty(), &spec, &cur.as_bytes());
    // A new hard link does not inherit a pre-existing directory deny.
    // Revalidate denied directories even when the write root is settled.
    let check_deny = on.is_none()
        && is_dir
        && want
            .iter()
            .any(|a| a.deny && a.mask == acl::Mask::FILE_ALL.bits());
    if same && settled && !check_deny {
        if want.is_empty() {
            conn.execute(
                "DELETE FROM persistent_writes WHERE canonical_path = ?1",
                params![canon],
            )?;
        }
        return Ok(false);
    }
    conn.execute(
        "INSERT INTO persistent_writes (canonical_path, file_id, spec, done) \
         VALUES (?1, ?2, ?3, 0) \
         ON CONFLICT(canonical_path) DO UPDATE SET \
           file_id = excluded.file_id, spec = excluded.spec, done = 0",
        params![canon, cur.as_bytes().as_slice(), spec],
    )
    .context("record persistent write intent")?;
    // The walk is spared only where nothing handed down changes, and
    // never where the record cannot vouch that an earlier write finished.
    let unfinished = matches!(&record, Some((_, _, done)) if *done != 1);
    let pinned;
    // Profile stamps already carry a handle and have their own traversal.
    let propagate = is_dir && on.is_none();
    let target = if propagate {
        if is_root && std::path::Path::new(canon).parent().is_none() {
            bail!("'{canon}': 드라이브 전체에는 저장소 쓰기 권한을 부여할 수 없음");
        }
        let (handle, id, _) =
            crate::profile::open_grant_object(canon, acl::Mask::OWNER_IMPLICIT.bits(), true)?;
        if id != cur {
            bail!("'{canon}' changed before propagation");
        }
        pinned = handle;
        DaclTarget::Handle(pinned.raw(), canon)
    } else {
        target
    };
    let mode = if !is_dir {
        acl::Propagate::Local
    } else if propagate {
        acl::Propagate::ByHandle
    } else {
        acl::Propagate::System
    };
    let written = acl::write_persistent_checked(target, &t, &want, unfinished || same, mode)?;
    let start = report.failures.len();
    if propagate
        && written == acl::Written::Tree
        && let DaclTarget::Handle(h, _) = target
    {
        let mut previous = record
            .as_ref()
            .map(|r| entries_of_spec(&r.1))
            .unwrap_or_default();
        for a in aces
            .iter()
            .filter(|a| !a.inherited && acl::is_persistent_ace(a, &t))
        {
            if !previous.contains(a) {
                previous.push(a.clone())
            }
        }
        previous.retain(|a| a.flags != 0 && !want.contains(a));
        if !previous.is_empty() {
            report.walk(h, canon, Walk::Remove(&previous));
            report.check_since(start)?;
        }
        // A read deny can be on the grant root itself. Do not let
        // the presence of an allow turn a required deny into a warning.
        let denies: Vec<_> = want
            .iter()
            .filter(|a| {
                a.deny
                    && a.flags != 0
                    && (!is_root || a.mask != acl::Mask::FILE_DELETE_CHILD.bits())
            })
            .cloned()
            .collect();
        if is_root && !(same && settled) {
            report.walk(h, canon, Walk::Grant(&want));
        }
        if !denies.is_empty() {
            report.walk(h, canon, Walk::Deny(&denies));
        }
        if path_id::capture_file_id(canon)? != cur {
            bail!("'{canon}' changed during propagation");
        }
    }
    // 0 is a crashed write (replayed by any DB opener). 2 is a completed
    // pass with omissions: retry only at the next grant for this root.
    let done = if report.failures.len() == start { 1 } else { 2 };
    if want.is_empty() {
        for left in acl::foreign_group_denies(&aces, &t) {
            eprintln!(
                "srt-win: '{canon}' carries a deny for the sandbox group that this product \
                 did not write, {}: left in place",
                left.sddl()
            );
        }
    }
    if want.is_empty() {
        conn.execute(
            "DELETE FROM persistent_writes WHERE canonical_path = ?1",
            params![canon],
        )
    } else {
        conn.execute(
            "UPDATE persistent_writes SET done = ?2 WHERE canonical_path = ?1",
            params![canon, done],
        )
    }
    .context("record persistent write completion")?;
    if std::env::var_os("SANDBOX_RUNTIME_WIN_DEBUG").is_some() {
        eprintln!(
            "srt-win: persistent DACL write '{canon}' ({} ACE(s), {written:?})",
            want.len()
        );
    }
    Ok(true)
}

/// Whether the write record vouches for a path: no write is outstanding
/// and, with ACEs wanted, a write of exactly `spec` completed on `cur`.
fn is_settled(record: Option<&WriteRecord>, want_empty: bool, spec: &str, cur: &[u8]) -> bool {
    match record {
        None => want_empty,
        Some((id, s, done)) => *done == 1 && (want_empty || (s == spec && id.as_slice() == cur)),
    }
}

/// Put on record, outside any transaction, that the strip of `root` and
/// of the deny targets kept with it has begun. A strip that is killed
/// mid-walk then reads as unfinished and is walked again.
fn mark_strip_begun(conn: &Connection, root: &str) -> Result<()> {
    conn.execute(
        "UPDATE persistent_writes SET done = 0 WHERE canonical_path = ?1 \
         OR canonical_path IN (SELECT canonical_path FROM persistent_denies WHERE root = ?1)",
        params![root],
    )
    .context("record the strip as begun")?;
    Ok(())
}

/// Whether the object itself carries exactly the wanted ACEs. Says
/// nothing of what it handed down.
pub(crate) fn carries_wanted(
    conn: &Connection,
    ids: &Ids,
    canon: &str,
    on: &OpenObject,
) -> Result<bool> {
    let want = wanted(conn, ids, canon, on.id)?;
    let aces = acl::read_aces_at(DaclTarget::Handle(on.handle, canon))?;
    let last: Option<String> = conn
        .query_row(
            "SELECT spec FROM persistent_writes WHERE canonical_path = ?1",
            params![canon],
            |r| r.get(0),
        )
        .optional()?;
    let listed = recorded_denies(&want, last.as_deref());
    let t = ids.trustees_for(listed.as_deref());
    Ok(
        acl::persistent_on_disk(&aces, &t, on.is_dir) == acl::comparable(&want, on.is_dir)
            && acl::persistent_layout_ok(&aces, &t),
    )
}

/// Put on record that the write on `canon` did not reach everything
/// beneath it: the next converge walks the tree again, whatever the
/// object itself carries.
pub(crate) fn mark_write_unfinished(conn: &Connection, canon: &str, id: FileId) -> Result<()> {
    conn.execute(
        "INSERT INTO persistent_writes (canonical_path, file_id, spec, done) \
         VALUES (?1, ?2, '', 0) \
         ON CONFLICT(canonical_path) DO UPDATE SET file_id = excluded.file_id, done = 0",
        params![canon, id.as_bytes().as_slice()],
    )
    .context("record the write as unfinished")?;
    Ok(())
}

/// After a [`converge_on`] that failed: whether the object itself
/// carries exactly the wanted ACEs all the same, recording it as done
/// if so.
pub(crate) fn settled_on_object(
    conn: &Connection,
    ids: &Ids,
    canon: &str,
    on: &OpenObject,
) -> Result<bool> {
    if !carries_wanted(conn, ids, canon, on)? {
        return Ok(false);
    }
    if wanted(conn, ids, canon, on.id)?.is_empty() {
        conn.execute(
            "DELETE FROM persistent_writes WHERE canonical_path = ?1",
            params![canon],
        )?;
    } else {
        conn.execute(
            "UPDATE persistent_writes SET done = 1 WHERE canonical_path = ?1",
            params![canon],
        )?;
    }
    Ok(true)
}

/// Crash recovery: finish every DACL write whose record was left at
/// `done = 0`. A record whose path is gone or names another object is
/// dropped; a failure is logged and the record kept.
pub(crate) fn replay_pending(conn: &Connection) {
    let read = || -> Result<Vec<(String, Vec<u8>)>> {
        let mut s =
            conn.prepare("SELECT canonical_path, file_id FROM persistent_writes WHERE done = 0")?;
        let rows = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    };
    let pending = match read() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("srt-win: WARNING: reading pending persistent writes: {e:#}");
            return;
        }
    };
    if pending.is_empty() {
        return;
    }
    let ids = match Ids::load() {
        Ok(ids) => ids,
        Err(e) => {
            eprintln!("srt-win: WARNING: pending persistent writes not replayed: {e:#}");
            return;
        }
    };
    for (canon, id) in pending {
        let stale = match path_id::capture_file_id(&canon) {
            Ok(cur) => cur.as_bytes().as_slice() != id.as_slice(),
            Err(e) => path_id::is_not_found(&e),
        };
        let r = if stale {
            conn.execute(
                "DELETE FROM persistent_writes WHERE canonical_path = ?1",
                params![canon],
            )
            .map(|_| ())
            .map_err(anyhow::Error::from)
        } else {
            // A denied file can have become inaccessible since the intent
            // was recorded. Keep the intent for retry. Never suppress a
            // failed removal (no desired entries) or a failed grant here.
            let retry_deny = || -> Result<bool> {
                let cur = path_id::capture_file_id(&canon)?;
                let want = wanted(conn, &ids, &canon, cur)?;
                Ok(!want.is_empty() && want.iter().all(|a| a.deny))
            };
            match converge(conn, &ids, &canon) {
                Err(e) if crate::profile::is_access_denied(&e) && retry_deny().unwrap_or(false) => {
                    deny_warning("권한 목록에 접근할 수 없는 항목", &canon);
                    Ok(())
                }
                other => other.map(|_| ()),
            }
        };
        if let Err(e) = r {
            eprintln!("srt-win: WARNING: replay persistent write '{canon}': {e:#}");
        }
    }
}

// ─── Grant ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct WriteWarning {
    pub message: String,
    pub denial: Option<DeniedPath>,
}

/// Outcome of [`apply`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Applied {
    pub warnings: Vec<WriteWarning>,
    pub roots: usize,
    /// DACL writes that walked a tree: the system brought the
    /// inherited entries of everything below the path up to date.
    pub writes: usize,
    /// DACL writes on an object alone ([`acl::Written::Local`]).
    pub local_writes: usize,
    /// Paths found as wanted and left alone.
    pub unchanged: usize,
}

/// Make sure `canon` has a capability SID recorded for the object
/// that is there now, and that the marker lists it.
fn record_root(conn: &Connection, ids: &Ids, canon: &str) -> Result<()> {
    let cur = path_id::capture_file_id(canon)?;
    match root_row(conn, canon)? {
        Some((id, sid)) if id == cur => {
            if !is_capability_sid(&sid) {
                bail!("the state database holds '{sid}' as the capability SID of '{canon}'");
            }
        }
        prior => {
            if prior.is_some() {
                // The path names another object than the one granted:
                // take the grant off that one first.
                forget_one(conn, ids, canon, false)?;
            }
            let sid = new_capability_sid()?;
            conn.execute(
                "INSERT INTO persistent_roots (canonical_path, file_id, capability_sid) \
                 VALUES (?1, ?2, ?3)",
                params![canon, cur.as_bytes().as_slice(), sid],
            )
            .with_context(|| format!("store the capability SID of '{canon}'"))?;
        }
    }
    // Before any ACE is written — see the module doc.
    if let Some(g) = &ids.group_sid {
        marker_set_group_sid(g)?;
    }
    marker_add(canon, cur, false)
        .with_context(|| format!("list '{canon}' in the persistent-grant marker"))
}

// A nested root can take over a deny from an older root, and the
// profile grant can already have a write record on the same object.
struct NewRoot {
    previous_write: Option<WriteRecord>,
    displaced: Vec<DisplacedDeny>,
}

struct DisplacedDeny {
    path: String,
    kind: String,
    mask: String,
    id: Vec<u8>,
    root: String,
}

fn record_deny(
    conn: &Connection,
    canon: &str,
    ace: SbAce,
    root: &str,
    new: Option<&mut NewRoot>,
) -> Result<()> {
    let id = path_id::capture_file_id(canon)?;
    let prior: Option<(String, Vec<u8>, String)> = conn
        .query_row(
            "SELECT mask, file_id, root FROM persistent_denies \
             WHERE canonical_path = ?1 AND kind = ?2",
            params![canon, ace.kind()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .context("SELECT persistent_denies")?;
    // Never narrowed while the object is the same: a deny stays as
    // wide as any session asked for until the root is forgotten.
    let eff = match &prior {
        Some((mask, old, _)) if old.as_slice() == id.as_bytes() => {
            SbAce::parse(ace.kind(), mask)?.max(ace)
        }
        _ => ace,
    };
    if let (Some(new), Some((mask, id, old_root))) = (new, prior)
        && old_root != root
    {
        new.displaced.push(DisplacedDeny {
            path: canon.to_owned(),
            kind: ace.kind().to_owned(),
            mask,
            id,
            root: old_root,
        });
    }
    conn.execute(
        "INSERT INTO persistent_denies (canonical_path, kind, file_id, mask, root) \
         VALUES (?1, ?2, ?3, ?4, ?5) \
         ON CONFLICT(canonical_path, kind) DO UPDATE SET \
           file_id = excluded.file_id, mask = excluded.mask, root = excluded.root",
        params![
            canon,
            ace.kind(),
            id.as_bytes().as_slice(),
            eff.as_str(),
            root
        ],
    )
    .context("UPSERT persistent_denies")?;
    Ok(())
}

pub const EXIT_WRITE_DAC_DENIED: i32 = 27;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeniedPath {
    path: String,
    owner_sid: Option<String>,
    owner_mapped: Option<bool>,
    target_id: String,
    scope: &'static str,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize)]
pub struct WriteDacDenied {
    pub denials: Vec<DeniedPath>,
    pub problems: Vec<String>,
}

impl WriteDacDenied {
    pub fn collect(&mut self, error: anyhow::Error) {
        match error.downcast::<Self>() {
            Ok(other) => {
                self.denials.extend(other.denials);
                self.problems.extend(other.problems);
            }
            Err(e) => self.problems.push(format!("{e:#}")),
        }
    }

    pub(crate) fn finish(self) -> Result<()> {
        if !self.denials.is_empty() {
            return Err(self.into());
        }
        if !self.problems.is_empty() {
            bail!("{}", self.problems.join("\n"));
        }
        Ok(())
    }
}

impl std::fmt::Display for WriteDacDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, d) in self.denials.iter().enumerate() {
            if i != 0 {
                writeln!(f)?;
            }
            write!(
                f,
                "'{}' (owner: {}): WRITE_DAC 권리가 없음 (cannot change the access list)",
                d.path,
                d.owner_sid.as_deref().unwrap_or("unknown")
            )?;
        }
        for problem in &self.problems {
            write!(f, "\n{problem}")?;
        }
        Ok(())
    }
}

impl std::error::Error for WriteDacDenied {}

pub(crate) fn check_write_dac(path: &str, scope: &'static str) -> Result<()> {
    let open = |mask| crate::profile::open_grant_object(path, mask, false);
    match open(acl::Mask::OWNER_IMPLICIT.bits()) {
        Ok(_) => Ok(()),
        Err(e) if crate::profile::is_access_denied(&e) => {
            // Keep the metadata handle alive while confirming the refusal.
            // A changed identity or a redirected ancestor yields no action.
            let (target, id, _) = match open(acl::Mask::READ_CONTROL.bits()) {
                Ok(target) => target,
                Err(_) => open(0)?,
            };
            match open(acl::Mask::OWNER_IMPLICIT.bits()) {
                Ok(_) => bail!("'{path}' changed during the permission check"),
                Err(error) if !crate::profile::is_access_denied(&error) => return Err(error),
                Err(_) => {}
            }
            if open(0)?.1 != id {
                bail!("'{path}' changed during the permission check");
            }
            Err(WriteDacDenied {
                denials: vec![denial(path, scope, target.raw(), id)],
                problems: Vec::new(),
            }
            .into())
        }
        Err(e) => Err(e),
    }
}

fn denial(
    path: &str,
    scope: &'static str,
    h: windows::Win32::Foundation::HANDLE,
    id: FileId,
) -> DeniedPath {
    use crate::sid::{SidExistence, sid_account_exists};
    let owner_sid = acl::handle_owner(h).ok();
    let owner_mapped = match owner_sid.as_deref().map(sid_account_exists) {
        Some(Ok(SidExistence::Mapped)) => Some(true),
        Some(Ok(SidExistence::Unmapped)) => Some(false),
        _ => None,
    };
    DeniedPath {
        path: path.to_owned(),
        owner_sid,
        owner_mapped,
        scope,
        target_id: format!(
            "{:016x}:{:032x}",
            id.volume_serial,
            u128::from_be_bytes(id.id128)
        ),
    }
}

// Preflight only the roots. Settled grants must not enumerate children.
fn check_roots(create: &[String], write: &[String]) -> Result<()> {
    let mut failures = WriteDacDenied::default();
    for (paths, scope) in [(create, "allowCreate"), (write, "allowWrite")] {
        for path in paths {
            if let Err(e) = check_write_dac(path, scope) {
                failures.collect(e);
            }
        }
    }
    failures.finish()
}

// Only failed writes require retry. Count deliberate boundaries by
// reason and show their common location once per grant.
#[derive(Default)]
pub(crate) struct Propagation {
    access: Option<acl::SandboxAccess>,
    skipped: Skipped,
    links: std::collections::HashSet<[u8; 24]>,
    failures: Vec<WriteWarning>,
}

#[derive(Clone, Copy)]
pub(crate) enum Walk<'a> {
    Grant(&'a [AceView]),
    Deny(&'a [AceView]),
    Remove(&'a [AceView]),
}

#[derive(Default)]
struct Skipped {
    groups: std::collections::BTreeMap<&'static str, (usize, std::path::PathBuf)>,
    seen: std::collections::HashSet<String>,
}

impl Skipped {
    fn add(&mut self, why: &'static str, path: &str) {
        if !self.seen.insert(path.to_owned()) {
            return;
        }
        let (count, common) = self.groups.entry(why).or_insert_with(|| (0, path.into()));
        *count += 1;
        while !common.as_os_str().is_empty() && !std::path::Path::new(path).starts_with(&common) {
            if !common.pop() {
                common.clear();
                break;
            }
        }
    }

    fn warnings(self, action: &str) -> Vec<WriteWarning> {
        self.groups
            .into_iter()
            .map(|(why, (count, base))| {
                let location = if base.as_os_str().is_empty() {
                    String::new()
                } else {
                    format!(" · {}", base.display())
                };
                WriteWarning {
                    message: format!("{why} {count}개{action}{location}"),
                    denial: None,
                }
            })
            .collect()
    }
}

// A command runs synchronously. Recovery, kept roots and session holds
// can encounter the same boundary; report it once for that command.
thread_local! {
    static DENY_SKIPS: std::cell::RefCell<Option<Skipped>> = const { std::cell::RefCell::new(None) };
}

pub(crate) fn collect_deny_warnings<T>(run: impl FnOnce() -> T) -> (T, Vec<WriteWarning>) {
    let outer = DENY_SKIPS.with_borrow_mut(|slot| {
        if slot.is_some() {
            return false;
        }
        *slot = Some(Skipped::default());
        true
    });
    let result = run();
    let warnings = if outer {
        let warnings = take_deny_warnings();
        DENY_SKIPS.set(None);
        warnings
    } else {
        Vec::new()
    };
    (result, warnings)
}

pub(crate) fn take_deny_warnings() -> Vec<WriteWarning> {
    DENY_SKIPS.with_borrow_mut(|slot| {
        slot.as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
            .warnings("에 요청한 금지를 적용하지 못함")
    })
}

pub(crate) fn deny_warning(why: &'static str, path: &str) {
    DENY_SKIPS.with_borrow_mut(|slot| match slot {
        Some(skipped) => skipped.add(why, path),
        None => eprintln!("srt-win: WARNING: {path} · {why} · 금지를 적용하지 못함"),
    })
}

impl Propagation {
    fn warnings(self) -> Vec<WriteWarning> {
        let mut warnings = self.failures;
        warnings.extend(self.skipped.warnings("는 쓰기 허용에서 제외함"));
        warnings
    }

    // Removal stays strict: never lose the record needed for a retry.
    pub(crate) fn check_since(&self, start: usize) -> Result<()> {
        let mut error = WriteDacDenied::default();
        for w in &self.failures[start..] {
            if let Some(d) = &w.denial {
                error.denials.push(d.clone())
            } else {
                error.problems.push(w.message.clone())
            }
        }
        error.finish()
    }

    pub(crate) fn walk(
        &mut self,
        root: windows::Win32::Foundation::HANDLE,
        path: &str,
        action: Walk,
    ) {
        let mut pending = Vec::new();
        let mut current: Option<(crate::util::OwnedHandle, String)> = None;
        loop {
            let (parent, base) = match &current {
                Some((h, p)) => (h.raw(), p.as_str()),
                None => (root, path),
            };
            let visit = || -> Result<_> {
                let sd = acl::inheritance_sd(parent)?;
                Ok((sd, crate::profile::list_dir_raw(parent)?))
            };
            match visit() {
                Err(_) if matches!(action, Walk::Deny(_)) => {
                    deny_warning("하위 목록을 읽을 수 없는 폴더", base)
                }
                Err(e) => self.failure(base, e),
                Ok((sd, entries)) => {
                    for entry in entries {
                        let child = format!(r"{base}\{}", entry.long);
                        match self.child(parent, &sd, &child, &entry, action) {
                            Ok(Some(h)) => pending.push((h, child)),
                            Ok(None) => (),
                            Err(e) if path_id::is_not_found(&e) => (),
                            Err(e) if matches!(action, Walk::Deny(_)) => {
                                let reason = if crate::profile::is_access_denied(&e) {
                                    "권한 목록을 읽을 수 없는 항목"
                                } else {
                                    "열거나 권한을 확인할 수 없는 항목"
                                };
                                deny_warning(reason, &child);
                            }
                            Err(e) => self.failure(&child, e),
                        }
                    }
                }
            }
            current = pending.pop();
            if current.is_none() {
                break;
            }
        }
    }

    fn failure(&mut self, path: &str, e: anyhow::Error) {
        self.failures.push(WriteWarning {
            message: format!("{path} · {e:#}"),
            denial: None,
        });
    }

    fn child(
        &mut self,
        parent: windows::Win32::Foundation::HANDLE,
        sd: &crate::util::OwnedSd,
        path: &str,
        entry: &crate::profile::RawEntry,
        action: Walk,
    ) -> Result<Option<crate::util::OwnedHandle>> {
        use crate::profile::WriteChild;
        let (h, dir, writable, shared, link) = match crate::profile::open_write_child(
            parent,
            entry,
            matches!(action, Walk::Remove(_)),
        )? {
            WriteChild::Skip(why) => {
                match action {
                    Walk::Grant(_) => self.skipped.add(why, path),
                    Walk::Deny(_) => deny_warning(why, path),
                    Walk::Remove(_) => bail!("남은 권한을 확인할 수 없음 · {why}"),
                }
                return Ok(None);
            }
            WriteChild::Open {
                h,
                dir,
                writable,
                shared,
                link,
            } => (h, dir, writable, shared, link),
        };
        if shared && matches!(action, Walk::Grant(_)) {
            if self
                .links
                .insert(path_id::file_id_from_handle(h.raw())?.as_bytes())
            {
                self.skipped.add("하드 링크 파일", path);
            }
            return Ok(None);
        }
        let stored = acl::inheritance_sd(h.raw())?;
        let protected = acl::sd_dacl_protected(&stored)?;
        match action {
            Walk::Grant(_) if protected => {
                self.skipped.add("상속 차단 항목", path);
                return Ok(None);
            }
            Walk::Grant(_) if !writable => {
                let id = path_id::file_id_from_handle(h.raw())?;
                self.failures.push(WriteWarning {
                    message: format!("{path} · 권한 목록을 바꿀 권리가 없음"),
                    denial: Some(denial(path, "allowWrite", h.raw(), id)),
                });
                return Ok(None);
            }
            Walk::Grant(rules) => acl::inherit(h.raw(), dir, sd, &stored, rules)?,
            Walk::Remove(rules) => {
                acl::remove_inherited(h.raw(), sd, &stored, dir, shared || link, rules)?
            }
            Walk::Deny(rules) => {
                if self.access.is_none() {
                    self.access = Some(acl::SandboxAccess::load()?);
                }
                let access = self.access.as_ref().unwrap();
                if protected {
                    if !dir || !access.private_directory(h.raw(), &stored, rules)? {
                        deny_warning("상속 차단 항목", path);
                    }
                } else {
                    if let Err(e) = acl::deny_inherited(h.raw(), sd, &stored, dir, rules, access) {
                        let why = if e.is::<acl::ExplicitAllow>() {
                            "명시적 허용이 상속 거부보다 우선하는 항목"
                        } else if !writable || crate::profile::is_access_denied(&e) {
                            "권한 목록을 바꿀 권리가 없는 항목"
                        } else {
                            "권한 목록을 갱신할 수 없는 항목"
                        };
                        deny_warning(why, path);
                    }
                }
            }
        }
        Ok((dir && !link).then_some(h))
    }
}

/// Only newly recorded, still uncommitted roots are candidates. Never
/// infer absence from a read error, a replacement object or a partial ACL.
fn discard_unwritten(
    conn: &Connection,
    ids: &Ids,
    root: &str,
    new: NewRoot,
    prior: &Marker,
) -> Result<()> {
    let Some((id, _)) = root_row(conn, root)? else {
        return Ok(());
    };
    let aces = acl::read_aces(root)?;
    if aces
        .iter()
        .any(|a| acl::is_persistent_ace(a, &ids.trustees()))
        || path_id::capture_file_id(root)? != id
    {
        return Ok(());
    }
    let tx = conn.unchecked_transaction()?;
    for d in new.displaced {
        tx.execute(
            "UPDATE persistent_denies SET root = ?1, mask = ?2, file_id = ?3 \
            WHERE canonical_path = ?4 AND kind = ?5 AND root = ?6",
            params![d.root, d.mask, d.id, d.path, d.kind, root],
        )?;
    }
    tx.execute("DELETE FROM persistent_denies WHERE root = ?1", [root])?;
    tx.execute(
        "DELETE FROM persistent_roots WHERE canonical_path = ?1",
        [root],
    )?;
    tx.execute(
        "DELETE FROM persistent_writes WHERE canonical_path = ?1 AND done = 0",
        [root],
    )?;
    if let Some((id, spec, done)) = new.previous_write {
        tx.execute(
            "INSERT OR REPLACE INTO persistent_writes (canonical_path, file_id, spec, done) \
            VALUES (?1, ?2, ?3, ?4)",
            params![root, id, spec, done],
        )?;
    }
    tx.commit()?;
    marker_remove(root)?;
    marker_clear_ever_if_unused(conn)?;
    // Do not leave even an empty root list or a newly introduced group
    // behind when this was the only grant in an unused marker.
    if prior.nothing_recorded()
        && read_marker()?.nothing_recorded()
        && let Some(key) = reg::Key::open_hkcu(MARKER_KEY, true)?
    {
        reg::delete_value(&key, MARKER_ROOTS)?;
        if prior.group_sid.is_none() {
            reg::delete_value(&key, MARKER_GROUP)?;
        }
    }
    Ok(())
}

/// Upgrade old group write-denies only when no session is relying
/// on them. Keeping the old spec until convergence identifies our DENY,
/// while an unrelated administrator-written deny is not in the spec.
fn retire_group_writes(conn: &Connection, ids: &Ids) -> Result<()> {
    let mut stmt = conn.prepare(
        "SELECT canonical_path,root FROM persistent_denies WHERE kind='deny' AND mask='denyWrite'",
    )?;
    let old: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    if old.is_empty()
        || conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM ace_holders WHERE kind IN ('profile','kept_root'))",
            [],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Ok(());
    }
    let mut paths = std::collections::BTreeSet::new();
    let tx = conn.unchecked_transaction()?;
    for (path, root) in old {
        tx.execute("DELETE FROM persistent_denies WHERE canonical_path=? AND kind='deny' AND mask='denyWrite'",[&path])?;
        if let Some(parent) = path_id::canonical_parent_of(&path) {
            let mut remaining=tx.prepare("SELECT canonical_path FROM persistent_denies WHERE root=? AND kind IN ('deny','deny_delete')")?;
            let protected = remaining
                .query_map([&root], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if !protected.iter().any(|p|path_id::canonical_parent_of(p).as_ref()==Some(&parent))
                && tx.execute("DELETE FROM persistent_denies WHERE canonical_path=? AND root=? AND kind='deny_fdc'",params![parent,root])?>0 {
                paths.insert(parent);
            }
        }
        paths.insert(path);
    }
    for path in &paths {
        tx.execute(
            "UPDATE persistent_writes SET done=0 WHERE canonical_path=?",
            [path],
        )?;
    }
    tx.commit()?;
    for path in paths {
        if let Err(e) = converge(conn, ids, &path)
            && !path_id::is_not_found(&e)
        {
            return Err(e.context(format!("retiring old denyWrite on '{path}'")));
        }
    }
    Ok(())
}

/// Session start with the write-restricted token: record `roots` and
/// the deny targets under them, then converge every path, roots
/// first. Deny targets under no root are returned for per-session use.
pub fn apply(
    db: &Locked,
    ids: &Ids,
    roots: &[String],
    create: &[String],
    denies: &[(String, SbAce)],
) -> Result<(Applied, Vec<(String, SbAce)>)> {
    crate::create::preflight(db, create, roots)?;
    check_roots(create, roots)?;
    let persistent: Vec<_> = denies
        .iter()
        .filter(|(_, a)| *a != SbAce::Deny(acl::DenyMask::WriteDeny))
        .cloned()
        .collect();
    let conn = db.conn();
    if ids.group_sid.is_none() {
        bail!("no install record: run `srt-win install`");
    }
    // A kept grant whose volume was absent when it was forgotten: if
    // the volume is back, its ACEs come off now.
    retry_pending(conn, ids, false)?;
    retire_group_writes(conn, ids)?;
    let (result, warnings) = collect_deny_warnings(|| {
        let result = apply_checked(conn, ids, roots, &persistent)?;
        db.session_writes(denies)?;
        Ok::<_, anyhow::Error>(result)
    });
    let (mut result, rest) = result?;
    result.warnings.extend(warnings);
    Ok((result, rest))
}

fn apply_checked(
    conn: &Connection,
    ids: &Ids,
    roots: &[String],
    denies: &[(String, SbAce)],
) -> Result<(Applied, Vec<(String, SbAce)>)> {
    let marker = read_marker()?;
    let prior = all_root_paths(conn)?;
    let mut fresh = std::collections::HashMap::new();
    let result = (|| {
        let mut touched: Vec<String> = Vec::new();
        let mut touch = |p: &str| {
            if !touched.iter().any(|t| t == p) {
                touched.push(p.to_owned());
            }
        };
        for root in roots {
            if !prior.contains(root) && !marker.roots.iter().any(|r| r.path == *root) {
                fresh.insert(
                    root.as_str(),
                    NewRoot {
                        previous_write: write_record(conn, root)?,
                        displaced: Vec::new(),
                    },
                );
            }
            record_root(conn, ids, root)?;
            touch(root);
        }
        let all_roots = all_root_paths(conn)?;
        let mut per_session = Vec::new();
        for (canon, ace) in denies {
            let Some(root) = covering_root(&all_roots, canon) else {
                per_session.push((canon.clone(), *ace));
                continue;
            };
            if !crate::profile::deny_target_available(canon, matches!(ace, SbAce::Deny(_)))? {
                continue;
            }
            record_deny(conn, canon, *ace, root, fresh.get_mut(root))?;
            touch(canon);
            if matches!(ace, SbAce::Deny(_) | SbAce::DenyDelete)
                && let Some(parent) = path_id::canonical_parent_of(canon)
                && crate::profile::deny_target_available(&parent, false)?
            {
                record_deny(conn, &parent, SbAce::DenyFdc, root, fresh.get_mut(root))?;
                touch(&parent);
            }
        }
        let mut out = Applied {
            roots: roots.len(),
            ..Default::default()
        };
        let before = acl::write_counts();
        let mut report = Propagation::default();
        let mut failures = WriteDacDenied::default();
        for p in &touched {
            // Roots come first. Never write a deny for a grant which
            // could still be discarded as unwritten.
            if !failures.denials.is_empty() && !roots.contains(p) {
                break;
            }
            let result = converge_checked(conn, ids, p, None, &mut report);
            match result {
                Err(e) if e.is::<WriteDacDenied>() => {
                    failures.collect(e);
                    continue;
                }
                Err(e) if !failures.denials.is_empty() => {
                    failures.collect(e.context(format!("persistent grant '{p}'")));
                    break;
                }
                Err(e) => return Err(e.context(format!("persistent grant '{p}'"))),
                Ok(false) => out.unchanged += 1,
                Ok(true) => {}
            }
            fresh.remove(p.as_str());
        }
        out.warnings = report.warnings();
        if !failures.denials.is_empty() {
            failures
                .problems
                .extend(out.warnings.into_iter().map(|w| w.message));
            return Err(failures.into());
        }
        let after = acl::write_counts();
        out.writes = after.0 - before.0;
        out.local_writes = after.1 - before.1;
        Ok((out, per_session))
    })();
    if result.is_err() {
        for (root, new) in fresh {
            if let Err(e) = discard_unwritten(conn, ids, root, new, &marker) {
                eprintln!("srt-win: WARNING: cannot discard grant on '{root}': {e:#}");
            }
        }
    }
    result
}

/// The capability SIDs of `roots`, for the child token. A root with
/// none recorded for the object now at its path is an error: the
/// command must not run with a shorter list than asked.
pub fn capability_sids_for(roots: &[String]) -> Result<Vec<String>> {
    if roots.is_empty() {
        return Ok(Vec::new());
    }
    let conn = crate::state_db::open_db_ro()?
        .ok_or_else(|| anyhow!("the state database is missing or unreadable"))?;
    let mut out = Vec::with_capacity(roots.len());
    for raw in roots {
        let (canon, _) =
            path_id::canonicalize_path(raw).map_err(|e| anyhow!("write root '{raw}': {e}"))?;
        let cur = path_id::capture_file_id(&canon)?;
        match crate::create::capability(&conn, &canon)?.or(root_row(&conn, &canon)?) {
            Some((id, sid)) if id == cur && is_capability_sid(&sid) => {
                if !out.contains(&sid) {
                    out.push(sid);
                }
            }
            _ => bail!(
                "write root '{canon}' has no persistent grant recorded for it — \
                 `srt-win acl grant --persistent` it first"
            ),
        }
    }
    Ok(out)
}

// ─── Forget ─────────────────────────────────────────────────────────

/// Per-root outcome of [`forget`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Forgot {
    /// Persistent ACEs were on disk and were removed.
    Removed,
    /// Nothing was on disk; the records are gone.
    Absent,
    /// The object is on a volume that is not mounted. Its records are
    /// gone and it is listed as a pending strip, to be removed when
    /// the volume is back.
    Pending,
    /// Could not be completed; the root stays recorded.
    Failed(String, Option<WriteDacDenied>),
    /// `--force` only: the object could not be located; its record is
    /// gone and its ACEs may still be on disk.
    Dropped,
}

impl Forgot {
    pub fn as_str(&self) -> &'static str {
        match self {
            Forgot::Removed => "removed",
            Forgot::Absent => "absent",
            Forgot::Pending => "pending",
            Forgot::Failed(..) => "failed",
            Forgot::Dropped => "dropped",
        }
    }
}

/// What opening a recorded path found, as far as it decides what
/// becomes of the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AtPath {
    /// The recorded object.
    Recorded,
    /// Something, but not the recorded object.
    Another,
    /// Nothing has that name ([`path_id::OpenFailure::NotFound`]).
    Nothing,
    /// The volume cannot be reached right now
    /// ([`path_id::OpenFailure::VolumeUnavailable`]).
    Unavailable,
}

/// What removing a record's ACEs takes.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Disposition {
    /// Remove them at the recorded path.
    StripHere,
    /// The object is at another path now — renamed, moved, or the
    /// volume is mounted elsewhere: remove them there.
    StripAt(String),
    /// The object no longer exists: there is nothing to remove.
    Drop,
    /// The object is on a volume that cannot be reached now: a
    /// pending strip.
    Pending,
    /// It could not be established where the object is while its
    /// volume is there: an error; the record stays.
    Fail,
}

/// What becomes of a record, by where its path leads now and where the
/// object was found by file id (asked only when the path does not lead
/// to it). On a share (`network`) a volume cannot be looked for.
fn disposition(at_path: AtPath, located: impl FnOnce() -> Located, network: bool) -> Disposition {
    if at_path == AtPath::Recorded {
        return Disposition::StripHere;
    }
    match (located(), at_path) {
        (Located::At(p), _) => Disposition::StripAt(p),
        (Located::Gone, _) => Disposition::Drop,
        (Located::VolumeAbsent | Located::Unknown, AtPath::Unavailable) => Disposition::Pending,
        (Located::VolumeAbsent, _) if !network => Disposition::Pending,
        _ => Disposition::Fail,
    }
}

/// Whether `canon` is somewhere volumes cannot be enumerated: a share,
/// or a drive letter mapped to one.
fn on_network(canon: &str) -> bool {
    !path_id::is_drive_path(canon) || path_id::on_network_drive(canon)
}

/// What is at `path` now, against the recorded object `id`: the open
/// error classified ([`path_id::open_failure`]). An error that is
/// neither "nothing there" nor "volume unavailable" is returned.
fn at_path(path: &str, id: &FileId) -> Result<AtPath> {
    match path_id::capture_file_id(path) {
        Ok(now) if now == *id => Ok(AtPath::Recorded),
        Ok(_) => Ok(AtPath::Another),
        Err(e) => match path_id::open_failure(&e) {
            path_id::OpenFailure::NotFound => Ok(AtPath::Nothing),
            path_id::OpenFailure::VolumeUnavailable => Ok(AtPath::Unavailable),
            path_id::OpenFailure::Other => Err(e.context(format!("open '{path}'"))),
        },
    }
}

/// A granted object that cannot be located fails the forget; with
/// `force` it is reported and skipped, and the root's record is dropped.
fn unlocatable(canon: &str, force: bool) -> Result<()> {
    if !force {
        bail!(
            "the object '{canon}' was granted on is no longer at that path and could \
             not be located by file id; its ACEs may still be on disk (`acl forget \
             --all --force` drops its record)"
        );
    }
    eprintln!(
        "srt-win: acl forget --force: the object '{canon}' was granted on could not \
         be located; its record is dropped and its ACEs may still be on disk"
    );
    Ok(())
}

/// Remove `canon`'s persistent grant. Rows are deleted only after every
/// DACL write succeeded; an object whose volume is away becomes pending,
/// and one that cannot be located fails the call unless `force`.
pub(crate) fn forget_one(conn: &Connection, ids: &Ids, canon: &str, force: bool) -> Result<Forgot> {
    if crate::create::recorded(conn, canon)?
        || read_marker()?
            .roots
            .iter()
            .any(|r| r.create && r.path == canon)
    {
        return crate::create::forget(conn, canon);
    }
    forget_one_with(conn, ids, canon, force, path_id::locate_by_file_id)
}

/// A failed first write can leave an unfinished walk with no ACE
/// anywhere. Without WRITE_DAC, prove absence instead of retrying the
/// same walk. Any uncertainty keeps the transaction and marker intact.
fn strip_recorded(conn: &Connection, ids: &Ids, path: &str) -> Result<bool> {
    let Err(denied) = check_write_dac(path, "allowWrite") else {
        return converge(conn, ids, path);
    };
    if !denied.is::<WriteDacDenied>() {
        return Err(denied);
    }
    let (id, _, dir) = path_id::capture_id_and_links(path)?;
    if !wanted(conn, ids, path, id)?.is_empty() {
        return converge(conn, ids, path);
    }
    if ids.group_sid.is_none() {
        return Err(denied.context("cannot identify the group of the recorded grant"));
    }
    if acl::read_aces(path)
        .with_context(|| denied.to_string())?
        .iter()
        .any(|a| acl::is_persistent_ace(a, &ids.trustees()))
    {
        return Err(denied);
    }
    if dir && let Some(child) = crate::profile::write_copies_beneath(path, ids).first() {
        return Err(denied.context(format!("cannot rule out inherited entries on '{child}'")));
    }
    if path_id::capture_file_id(path)? != id {
        bail!("'{path}' changed during the grant check");
    }
    conn.execute(
        "DELETE FROM persistent_writes WHERE canonical_path = ?1",
        [path],
    )?;
    Ok(false)
}

fn forget_one_with(
    conn: &Connection,
    ids: &Ids,
    canon: &str,
    force: bool,
    locate: impl Fn(&FileId) -> Located,
) -> Result<Forgot> {
    // Every object the grant may have been written on.
    let mut granted: Vec<FileId> = Vec::new();
    granted.extend(root_row(conn, canon)?.map(|(id, _)| id));
    for r in read_marker()?.roots {
        if r.path == canon && !granted.contains(&r.file_id) {
            granted.push(r.file_id);
        }
    }
    // Durable before the walk: the transaction below takes its own
    // writes back if the process is killed, the object's DACL stays.
    mark_strip_begun(conn, canon)?;
    let tx = conn.unchecked_transaction().context("begin forget tx")?;
    let denies: Vec<(String, Vec<u8>)> = {
        let mut s = tx.prepare(
            "SELECT DISTINCT canonical_path, file_id FROM persistent_denies WHERE root = ?1",
        )?;
        let rows = s.query_map(params![canon], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    tx.execute(
        "DELETE FROM persistent_denies WHERE root = ?1",
        params![canon],
    )?;
    tx.execute(
        "DELETE FROM persistent_roots WHERE canonical_path = ?1",
        params![canon],
    )?;
    // With the rows gone, converging a path strips it (or leaves
    // what another root still records for it).
    let mut removed = false;
    let mut dropped = false;
    let mut pending: Vec<PendingStrip> = Vec::new();
    let mut recorded: Vec<(String, FileId)> =
        granted.iter().map(|id| (canon.to_owned(), *id)).collect();
    recorded.extend(
        denies
            .iter()
            .filter_map(|(d, id)| Some((d.clone(), FileId::from_bytes(id).ok()?))),
    );
    // Whatever is at a recorded path now carries nothing of ours any
    // more, whichever object it is.
    let mut stripped_here: Vec<&str> = Vec::new();
    for (path, id) in &recorded {
        let at = at_path(path, id)?;
        let action = disposition(at, || locate(id), on_network(path));
        if action == Disposition::Drop {
            tx.execute(
                "DELETE FROM persistent_writes WHERE canonical_path=? AND file_id=?",
                params![path, id.as_bytes().as_slice()],
            )?;
            continue;
        }
        if matches!(at, AtPath::Recorded | AtPath::Another)
            && !stripped_here.contains(&path.as_str())
        {
            removed |= if path == canon {
                strip_recorded(&tx, ids, path)?
            } else {
                converge(&tx, ids, path)?
            };
            stripped_here.push(path);
        }
        match action {
            Disposition::StripHere | Disposition::Drop => {}
            Disposition::StripAt(now) => removed |= converge(&tx, ids, &now)?,
            Disposition::Pending => pending.push(PendingStrip {
                file_id: *id,
                group_sid: ids.group_sid.clone().unwrap_or_default(),
                path: path.clone(),
            }),
            Disposition::Fail => {
                unlocatable(path, force)?;
                dropped = true;
            }
        }
    }
    // A root with no record of the object it was granted on (nothing
    // in the database or the marker): the path is all there is.
    if granted.is_empty() && path_id::capture_file_id(canon).is_ok() {
        removed |= converge(&tx, ids, canon)?;
    }
    // Before the rows go: a crash in between leaves the object listed
    // twice, never not at all.
    marker_add_pending(&pending)?;
    tx.commit().context("commit forget")?;
    marker_remove(canon)?;
    Ok(if dropped {
        Forgot::Dropped
    } else if !pending.is_empty() {
        Forgot::Pending
    } else if removed {
        Forgot::Removed
    } else {
        Forgot::Absent
    })
}

/// Look at every pending strip again; an entry goes only once its ACEs are
/// off or its volume says the object is gone. A share is contacted only
/// with `probe_network`. Returns what is still pending.
pub(crate) fn retry_pending(
    conn: &Connection,
    ids: &Ids,
    probe_network: bool,
) -> Result<Vec<PendingStrip>> {
    retry_pending_with(
        read_marker()?.pending,
        |p| {
            if !on_network(&p.path) {
                return path_id::locate_by_file_id_local(&p.file_id);
            }
            if !probe_network {
                return Located::VolumeAbsent;
            }
            // Not at its recorded path: looked for by id on that share. If the
            // share cannot say where it is or that it is gone, the entry stays.
            let elsewhere = || match path_id::locate_on_share(&p.path, &p.file_id) {
                Located::Gone => {
                    eprintln!(
                        "srt-win: the object the kept grant on '{}' was made on no longer \
                         exists on its share; its record is dropped",
                        p.path
                    );
                    Located::Gone
                }
                Located::At(at) => Located::At(at),
                other => {
                    eprintln!(
                        "srt-win: the object the kept grant on '{}' was made on is not at \
                         that path, and the share could not say where it is or that it is \
                         gone; if it was renamed it still carries the grant. The record \
                         stays (`srt-win acl forget --drop-pending` gives it up).",
                        p.path
                    );
                    other
                }
            };
            match path_id::capture_file_id(&p.path) {
                Ok(now) if now == p.file_id => Located::At(p.path.clone()),
                Ok(_) => elsewhere(),
                Err(e) if path_id::is_not_found(&e) => elsewhere(),
                Err(_) => Located::VolumeAbsent,
            }
        },
        |p, at| {
            // The ACEs name the group that was installed when the grant
            // was made, which may not be the one installed now.
            let then = Ids {
                group_sid: Some(p.group_sid.clone()).filter(|g| !g.is_empty()),
                ..ids.clone()
            };
            converge(conn, &then, at).map(|_| ())
        },
    )
    .and_then(|(left, changed)| {
        if changed {
            write_pending(&left)?;
        }
        Ok(left)
    })
}

/// [`retry_pending`] on what was read, with the lookups passed in:
/// what stays pending, and whether the list changed.
fn retry_pending_with(
    pending: Vec<PendingStrip>,
    locate: impl Fn(&PendingStrip) -> Located,
    strip: impl Fn(&PendingStrip, &str) -> Result<()>,
) -> Result<(Vec<PendingStrip>, bool)> {
    let before = pending.len();
    let mut left = Vec::new();
    for p in pending {
        match locate(&p) {
            Located::At(at) => {
                if let Err(e) = strip(&p, &at) {
                    eprintln!(
                        "srt-win: WARNING: the kept grant on '{at}' (forgotten while its \
                         volume was absent) could not be removed: {e:#}"
                    );
                    left.push(p);
                }
            }
            Located::Gone => {}
            Located::VolumeAbsent | Located::Unknown => left.push(p),
        }
    }
    let changed = left.len() != before;
    Ok((left, changed))
}

/// Give up the pending strips recorded for `paths` (a volume that will not
/// return). Refuses an entry whose volume is present; writes nothing but
/// the list.
pub fn drop_pending(conn: &Connection, ids: &Ids, paths: &[String]) -> Result<Vec<PendingStrip>> {
    let pending = retry_pending(conn, ids, true)?;
    let names = |p: &PendingStrip, want: &str| {
        let want = want.trim_end_matches('\\');
        let have = p.path.trim_end_matches('\\');
        have.eq_ignore_ascii_case(want)
            || have
                .strip_prefix(r"\\?\")
                .is_some_and(|h| h.eq_ignore_ascii_case(want))
    };
    let named = |p: &PendingStrip| paths.iter().any(|want| names(p, want));
    for want in paths {
        if !pending.iter().any(|p| names(p, want)) {
            bail!(
                "no kept grant is waiting for a volume at '{want}' (what could be removed \
                 has been)"
            );
        }
    }
    for p in pending.iter().filter(|p| named(p)) {
        // What is still pending on a share is unreachable or could not be
        // found by its id.
        let reachable = !on_network(&p.path) && path_id::volume_mounted(p.file_id.volume_serial);
        if reachable {
            bail!(
                "the volume of '{}' is present, and its entries could not be removed just \
                 now; they are live and are not given up. Run `srt-win acl forget --all` \
                 for the reason",
                p.path
            );
        }
    }
    let (dropped, left): (Vec<_>, Vec<_>) = pending.into_iter().partition(named);
    for p in dropped.iter().filter(|p| on_network(&p.path)) {
        // Not at its path and not found by id: which is not the share
        // saying it is gone.
        eprintln!(
            "srt-win: giving up the kept grant recorded at '{}': the object is not at that \
             path and its share could not be asked where it is. If it still exists under \
             another name it keeps the entries of {}; `icacls <its path> /remove:g \"*{}\" \
             /T` removes them.",
            p.path,
            if p.group_sid.is_empty() {
                "the sandbox group"
            } else {
                "group"
            },
            if p.group_sid.is_empty() {
                "<sandbox group SID>"
            } else {
                &p.group_sid
            },
        );
    }
    write_pending(&left)?;
    Ok(dropped)
}

/// Even when the object has disappeared, match the extended path
/// stored by GetFinalPathNameByHandleW against the user's original name.
fn recorded_spelling(target: &str, recorded: &[String]) -> String {
    let absolute = std::path::absolute(target).unwrap_or_else(|_| target.into());
    let key = |s: &str| {
        path_id::strip_extended_prefix(s)
            .trim_end_matches(['\\', '/'])
            .replace('/', "\\")
            .to_lowercase()
    };
    let want = key(&absolute.to_string_lossy());
    recorded
        .iter()
        .find(|p| key(p) == want)
        .cloned()
        .unwrap_or_else(|| target.to_owned())
}

/// `acl forget`: remove the persistent grants of `roots`, or with
/// `all` of every root the marker or the database lists. `all` also
/// clears the marker's `EverEnabled` once no root is left listed.
pub fn forget(
    db: &Locked,
    ids: &Ids,
    roots: &[String],
    all: bool,
    force: bool,
) -> Result<Vec<(String, Forgot)>> {
    let conn = db.conn();
    // First the grants forgotten earlier whose volume was absent.
    // An explicit request: one on a share is tried at its path too.
    let still_pending = retry_pending(conn, ids, true)?;
    let mut targets = if roots.is_empty() {
        Vec::new()
    } else {
        let recorded = kept_roots(conn)?;
        roots
            .iter()
            .map(|p| recorded_spelling(p, &recorded))
            .collect()
    };
    if all {
        targets.extend(read_marker()?.roots.into_iter().map(|r| r.path));
        targets.extend(all_root_paths(conn)?);
        targets.extend(crate::create::paths(conn)?);
    }
    let mut seen = std::collections::HashSet::new();
    targets.retain(|t| seen.insert(t.clone()));
    let mut out = Vec::with_capacity(targets.len());
    for t in targets {
        let r = match forget_one(conn, ids, &t, force) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("srt-win: forget '{t}': {e:#}");
                Forgot::Failed(format!("{e:#}"), e.downcast::<WriteDacDenied>().ok())
            }
        };
        out.push((t, r));
    }
    // … which are part of the answer for as long as they wait.
    for p in still_pending {
        if !out.iter().any(|(t, _)| *t == p.path) {
            out.push((p.path, Forgot::Pending));
        }
    }
    if all {
        marker_clear_ever_if_unused(conn)?;
    }
    Ok(out)
}

/// `srt-win uninstall`: forget every persistent grant of the calling
/// user. Does nothing — and creates no state — when none was ever
/// made. Returns how many roots were processed and how many failed.
pub fn forget_everything() -> Result<Forgotten> {
    forget_everything_as(None)
}

/// What the half of `srt-win uninstall` that runs as the calling user
/// does once the elevated half has returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterElevation {
    /// The install is gone: forget the caller's grants. `step_failed`
    /// is the elevated step's exit code if it was not 0 — it removed
    /// the account and then failed at something else.
    ForgetGrants { step_failed: Option<i32> },
    /// The install is still there: change nothing of the caller's,
    /// exit with this code.
    LeaveEverything(i32),
}

pub fn after_elevation(elevated_exit: i32, install_record_present: bool) -> AfterElevation {
    if install_record_present {
        // Not removed. An exit of 0 with the record still there is not
        // a clean removal either.
        AfterElevation::LeaveEverything(if elevated_exit == 0 { 1 } else { elevated_exit })
    } else {
        AfterElevation::ForgetGrants {
            step_failed: (elevated_exit != 0).then_some(elevated_exit),
        }
    }
}

/// What [`forget_everything`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Forgotten {
    /// Roots processed.
    pub roots: usize,
    /// Roots that could not be completed; they stay recorded.
    pub failed: usize,
    /// Paths on volumes that are not mounted, still to be stripped.
    pub pending: Vec<String>,
}

/// [`forget_everything`] with the identities read earlier: after the
/// install record is gone, `ids` taken before it went still name the
/// group the grants were written for.
pub fn forget_everything_as(ids: Option<&Ids>) -> Result<Forgotten> {
    if read_marker().is_ok_and(|m| m.nothing_recorded()) {
        return Ok(Forgotten::default());
    }
    let loaded;
    let ids = match ids {
        Some(ids) => ids,
        None => {
            loaded = Ids::load()?;
            &loaded
        }
    };
    let holder = crate::state_db::HolderPid(std::process::id());
    let (out, _) =
        crate::state_db::with_init_lock(holder, false, |db| forget(db, ids, &[], true, false))?;
    Ok(Forgotten {
        roots: out.len(),
        failed: out
            .iter()
            .filter(|(_, r)| matches!(r, Forgot::Failed(..)))
            .count(),
        pending: out
            .into_iter()
            .filter(|(_, r)| *r == Forgot::Pending)
            .map(|(p, _)| p)
            .collect(),
    })
}

/// For `acl grant` without `--persistent`: refuse while a persistent
/// grant is recorded or a target's DACL cannot be read, and remove a
/// persistent ALLOW found on a target's own DACL (inherited: refuse).
pub fn clear_for_unrestricted_grant(db: &Locked, targets: &[String]) -> Result<()> {
    // A grant forgotten while its volume was absent, and back now.
    retry_pending(db.conn(), &Ids::load()?, false)?;
    if let Some(why) = write_grant_block_reason() {
        bail!(
            "{why}; grants for the ordinary token are refused until `srt-win acl forget \
             --all` has removed them"
        );
    }
    if let Some(why) = crate::profile::block_reason() {
        bail!(
            "{why}; grants for the ordinary token are refused until `srt-win profile \
             forget` has removed it"
        );
    }
    let ids = Ids::load()?;
    for canon in targets {
        match unrecorded_grant_on(acl::read_aces(canon), ids.group_sid.as_deref()) {
            Ok(UnrecordedGrant::None) => {}
            Ok(UnrecordedGrant::Own) => {
                eprintln!("srt-win: '{canon}' carries an unrecorded persistent grant; removing it");
                forget_one(db.conn(), &ids, canon, false)
                    .with_context(|| format!("remove the persistent grant on '{canon}'"))?;
            }
            Ok(UnrecordedGrant::Inherited) => bail!(
                "'{canon}' inherits a persistent write grant from a directory above it that \
                 is no longer recorded; run `srt-win acl forget <that directory>`"
            ),
            Err(e) => bail!(
                "the access list of '{canon}' cannot be read ({e:#}), so a persistent write \
                 grant on it cannot be ruled out; grants for the ordinary token are refused"
            ),
        }
    }
    Ok(())
}

/// A persistent ALLOW found on a path that no record lists.
#[derive(Debug, PartialEq, Eq)]
enum UnrecordedGrant {
    None,
    /// Written on the path itself: `forget_one` can remove it.
    Own,
    /// Inherited from a directory above: not removable from here.
    Inherited,
}

/// What `aces` (a path's own DACL) says about a persistent ALLOW. A
/// DACL that could not be read is an error, never
/// [`UnrecordedGrant::None`].
fn unrecorded_grant_on(
    aces: Result<Vec<AceView>>,
    group_sid: Option<&str>,
) -> Result<UnrecordedGrant> {
    let aces = aces?;
    let mut grants = aces
        .iter()
        .filter(|a| !a.deny && (group_sid == Some(a.sid.as_str()) || is_capability_sid(&a.sid)))
        .peekable();
    if grants.peek().is_none() {
        return Ok(UnrecordedGrant::None);
    }
    Ok(if grants.any(|a| a.inherited) {
        UnrecordedGrant::Inherited
    } else {
        UnrecordedGrant::Own
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // The test build uses a private marker. Serialize its users and
    // remove the key as well as the scratch directory on panic.
    static MARKER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct Scratch {
        _guard: std::sync::MutexGuard<'static, ()>,
        root: String,
        ids: Ids,
        conn: Connection,
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            use windows::Win32::System::Registry::{HKEY_CURRENT_USER, RegDeleteTreeW};
            let w = crate::util::wstr(MARKER_KEY);
            unsafe {
                let _ = RegDeleteTreeW(HKEY_CURRENT_USER, crate::util::pcwstr(&w));
            }
            std::fs::remove_dir_all(&self.root).unwrap();
        }
    }

    impl Scratch {
        fn new() -> Self {
            let guard = MARKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let dir = std::env::temp_dir()
                .join(format!("theora-grant-{}", new_capability_sid().unwrap()));
            std::fs::create_dir(&dir).unwrap();
            Self {
                _guard: guard,
                root: path_id::canonicalize_path(dir.to_str().unwrap()).unwrap().0,
                ids: Ids {
                    group_sid: Some("S-1-5-21-1-2-3-1002".to_owned()),
                    sandbox_user_sid: None,
                    real_user_sid: crate::sid::current_user_sid().unwrap(),
                    previous_group_sids: vec![],
                },
                conn: crate::state_db::open_memory_db_for_tests(),
            }
        }

        // Change this object alone, so a copy already inherited by a
        // child survives. OWNER RIGHTS suppresses implicit WRITE_DAC.
        fn lock_root(&self, extra: &str) {
            use windows::Win32::Security::{DACL_SECURITY_INFORMATION, SetKernelObjectSecurity};
            let h = acl::open_to_write_dacl(&self.root).unwrap();
            let sd = crate::util::OwnedSd::from_sddl(&format!(
                "D:P(A;;0x1301bf;;;S-1-3-4)(A;;0x1301bf;;;{}){extra}",
                self.ids.real_user_sid
            ))
            .unwrap();
            unsafe { SetKernelObjectSecurity(h.raw(), DACL_SECURITY_INFORMATION, sd.ptr).unwrap() };
            assert!(
                check_write_dac(&self.root, "allowWrite")
                    .unwrap_err()
                    .is::<WriteDacDenied>()
            );
        }

        fn assert_empty(&self) {
            let m = read_marker().unwrap();
            assert!(
                m.roots.is_empty() && m.pending.is_empty() && !m.ever_enabled,
                "{m:?}"
            );
            for table in ["persistent_roots", "persistent_denies", "persistent_writes"] {
                assert_eq!(
                    self.conn
                        .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                            .get::<_, i64>(0))
                        .unwrap(),
                    0,
                    "{table}"
                );
            }
        }
    }

    fn creation_scratch() -> Scratch {
        let mut t = Scratch::new();
        t.ids.sandbox_user_sid = Some("S-1-5-21-1-2-3-1003".to_owned());
        t
    }

    #[test]
    fn fork_old_group_denies_retire_without_removing_the_root() {
        let t = Scratch::new();
        let path = format!(r"{}\file", t.root);
        std::fs::write(&path, b"old").unwrap();
        apply_checked(
            &t.conn,
            &t.ids,
            std::slice::from_ref(&t.root),
            &[(path.clone(), SbAce::Deny(acl::DenyMask::WriteDeny))],
        )
        .unwrap();
        let denied = || {
            acl::read_aces(&path)
                .unwrap()
                .iter()
                .any(|a| a.deny && Some(&a.sid) == t.ids.group_sid.as_ref())
        };
        assert!(denied());
        retire_group_writes(&t.conn, &t.ids).unwrap();
        assert!(!denied());
        assert!(root_row(&t.conn, &t.root).unwrap().is_some());
        assert_eq!(
            recorded_spelling(
                path_id::strip_extended_prefix(&t.root),
                std::slice::from_ref(&t.root)
            ),
            t.root
        );
        forget_one(&t.conn, &t.ids, &t.root, false).unwrap();
    }

    #[test]
    fn fork_deleted_creation_grant_is_not_pending_forever() {
        let t = creation_scratch();
        let child = format!(r"{}\gone", t.root);
        std::fs::create_dir(&child).unwrap();
        crate::create::grant_one(&t.conn, &t.ids, &child).unwrap();
        std::fs::remove_dir(&child).unwrap();
        assert_eq!(
            crate::create::forget(&t.conn, &child).unwrap(),
            Forgot::Absent
        );
        t.assert_empty();
    }

    #[test]
    fn fork_deleted_roots_and_missing_write_records() {
        let t = Scratch::new();
        let path = format!(r"{}\tree", t.root);
        std::fs::create_dir(&path).unwrap();
        record_root(&t.conn, &t.ids, &path).unwrap();
        let id = path_id::capture_file_id(&path).unwrap();
        mark_write_unfinished(&t.conn, &path, id).unwrap();
        let moved = format!(r"{}\renamed", t.root);
        std::fs::rename(&path, &moved).unwrap();
        prune_gone(&t.conn).unwrap();
        assert!(root_row(&t.conn, &path).unwrap().is_some());
        std::fs::remove_dir(&moved).unwrap();
        assert_eq!(path_id::locate_by_file_id_local(&id), Located::Gone);
        std::fs::create_dir(&path).unwrap();
        let replacement = acl::read_aces(&path).unwrap();
        prune_gone(&t.conn).unwrap();
        assert_eq!(acl::read_aces(&path).unwrap(), replacement);
        t.assert_empty();
        record_root(&t.conn, &t.ids, &path).unwrap();
        mark_write_unfinished(&t.conn, &path, path_id::capture_file_id(&path).unwrap()).unwrap();
        std::fs::remove_dir(&path).unwrap();
        assert_eq!(
            forget_one(&t.conn, &t.ids, &path, false).unwrap(),
            Forgot::Absent
        );
        marker_clear_ever_if_unused(&t.conn).unwrap();
        t.assert_empty();
    }

    // Query the stored descriptor independently of the file provider's
    // inferred inheritance. Compare every byte, including ACE flags, owner,
    // group, protection and the automatic inheritance control bit.
    fn stored_security(path: &str) -> (Vec<u8>, bool) {
        use crate::util::{pcwstr, wstr};
        use windows::Win32::Security::{
            DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, GetFileSecurityW,
            GetSecurityDescriptorControl, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
            SE_DACL_AUTO_INHERITED,
        };
        let path = wstr(path);
        let info =
            (OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION).0;
        let mut size = 0;
        unsafe {
            let _ = GetFileSecurityW(pcwstr(&path), info, None, 0, &mut size);
        }
        assert_ne!(size, 0);
        let mut storage = vec![0u32; (size as usize).div_ceil(4)];
        let sd = PSECURITY_DESCRIPTOR(storage.as_mut_ptr().cast());
        let mut control = 0;
        let mut revision = 0;
        unsafe {
            GetFileSecurityW(pcwstr(&path), info, Some(sd), size, &mut size)
                .ok()
                .unwrap();
            GetSecurityDescriptorControl(sd, &mut control, &mut revision).unwrap();
        }
        (
            storage
                .into_iter()
                .flat_map(u32::to_ne_bytes)
                .take(size as usize)
                .collect(),
            control & SE_DACL_AUTO_INHERITED.0 != 0,
        )
    }

    fn auto_inheriting_root(t: &Scratch) {
        // Full control inherited by the creator can swallow the separate
        // CREATOR OWNER grant. Give the test user read, delete and DACL
        // editing on descendants, but no inheritable data-write rights.
        let real = &t.ids.real_user_sid;
        acl::set_path_dacl_from_sddl(
            &t.root,
            &format!("D:PAI(A;OICI;FA;;;SY)(A;;FA;;;{real})(A;OICI;0x1700a9;;;{real})"),
            "test root",
        )
        .unwrap();
        assert!(stored_security(&t.root).1);
    }

    #[test]
    fn create_root_legacy_acl_preserves_stored_descriptors() {
        let t = creation_scratch();
        acl::legacy_parent(&t.root);
        let root = format!(r"{}\root", t.root);
        let old = format!(r"{root}\old");
        let leaf = format!(r"{old}\file");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(&leaf, b"existing").unwrap();
        let before = stored_security(&root);
        let children = || (stored_security(&old), stored_security(&leaf));
        let old_sd = children();
        assert!(!before.1 && !old_sd.0.1 && !old_sd.1.1);
        let counts = acl::write_counts();
        crate::create::grant_one(&t.conn, &t.ids, &root).unwrap();
        assert_eq!(children(), old_sd);
        assert!(!stored_security(&root).1);
        let (_, cap) = crate::create::capability(&t.conn, &root).unwrap().unwrap();
        assert!(acl::read_aces(&root).unwrap().iter().any(|a| a.sid == cap));
        let created = format!(r"{root}\created");
        std::fs::create_dir(&created).unwrap();
        let owner = acl::owner_sid(&created).unwrap();
        let aces = acl::read_aces(&created).unwrap();
        assert!(
            aces.iter()
                .any(|a| a.sid == owner && a.mask == 0x1301bf && !a.deny),
            "{aces:?}"
        );
        assert!(
            aces.iter()
                .any(|a| a.sid == acl::SID_OWNER_RIGHTS && a.mask == 0x20000)
        );
        assert!(
            !aces
                .iter()
                .any(|a| a.sid == cap || Some(&a.sid) == t.ids.group_sid.as_ref())
        );
        crate::create::forget(&t.conn, &root).unwrap();
        assert_eq!(children(), old_sd);
        assert_eq!(stored_security(&root), before);
        assert_eq!(counts.0, acl::write_counts().0);
        t.assert_empty();
    }

    #[test]
    fn creation_status_rejects_a_missing_cleanup_errors_table() {
        let conn = crate::state_db::open_memory_db_for_tests();
        conn.execute("DROP TABLE create_cleanup_errors", [])
            .unwrap();
        let path = String::from(r"\\?\C:\work");
        let err = crate::create::pending_in(&conn, &[&path], |_, _| false).unwrap_err();
        assert!(
            err.to_string()
                .contains("invalid session database schema for create_cleanup_errors")
        );
    }

    #[test]
    fn creation_cleanup_only_blocks_overlapping_grants_and_retries_them() {
        use crate::create::{forget, grant_one, pending_in, preflight, recorded};
        let t = creation_scratch();
        let db = crate::state_db::locked_for_tests();
        let conn = db.conn();
        let a = format!(r"{}\work", t.root);
        let sub = format!(r"{a}\child");
        let b = format!(r"{}\work-old", t.root);
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir(&b).unwrap();
        grant_one(conn, &t.ids, &a).unwrap();

        // A new file carrying the sandbox SID needs cleanup, but its
        // OWNER RIGHTS entry withholds WRITE_DAC. DELETE is still allowed.
        let file = format!(r"{a}\locked");
        std::fs::write(&file, b"new").unwrap();
        let sandbox = t.ids.sandbox_user_sid.as_deref().unwrap();
        let real = &t.ids.real_user_sid;
        acl::set_path_dacl_from_sddl(
            &file,
            &format!("D:P(A;;0x1301bf;;;S-1-3-4)(A;;0x1301bf;;;{real})(A;;FR;;;{sandbox})"),
            "lock new file",
        )
        .unwrap();
        assert!(
            forget(conn, &a)
                .unwrap_err()
                .is::<crate::create::CleanupAccessDenied>()
        );

        // A common text prefix is not a shared path component.
        preflight(&db, std::slice::from_ref(&b), &[]).unwrap();
        crate::create::grant(&db, &t.ids, std::slice::from_ref(&b)).unwrap();
        db.hold_kept(std::slice::from_ref(&b), None).unwrap();
        // A new holder can share B. A live holder is not a cleanup request.
        preflight(&db, std::slice::from_ref(&b), &[]).unwrap();
        assert_eq!(pending_in(conn, &[&a, &b], |_, _| true).unwrap().len(), 1);
        assert!(recorded(conn, &a).unwrap() && recorded(conn, &b).unwrap());
        let pending = pending_in(conn, &[&a, &b], |_, _| false).unwrap();
        let json = serde_json::to_value(pending).unwrap();
        assert_eq!(json[0]["path"], a);
        assert!(json[0]["reason"].as_str().unwrap().contains(&file));
        assert_eq!(json[1]["path"], b);
        assert!(!json[1]["reason"].as_str().unwrap().contains(&file));
        db.release_kept().unwrap();
        assert!(!recorded(conn, &b).unwrap() && recorded(conn, &a).unwrap());

        for root in [&a, &sub, &t.root] {
            for write in [false, true] {
                let paths = std::slice::from_ref(root);
                let failed = if write {
                    preflight(&db, &[], paths)
                } else {
                    preflight(&db, paths, &[])
                }
                .unwrap_err();
                assert!(failed.is::<crate::create::CleanupAccessDenied>());
                let msg = format!("{failed:#}");
                assert!(
                    msg.contains(&a) && msg.contains(&file) && msg.contains("access denied"),
                    "{msg}"
                );
            }
        }

        // Once the failure is resolved a disjoint start still leaves A
        // alone. An overlapping start retries and can take a fresh grant.
        std::fs::remove_file(&file).unwrap();
        preflight(&db, &[], std::slice::from_ref(&b)).unwrap();
        assert!(recorded(conn, &a).unwrap());
        preflight(&db, std::slice::from_ref(&sub), &[]).unwrap();
        assert!(!recorded(conn, &a).unwrap());
        assert_eq!(
            conn.query_row("SELECT count(*) FROM create_cleanup_errors", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        grant_one(conn, &t.ids, &sub).unwrap();
        forget(conn, &sub).unwrap();
        assert!(crate::create::paths(conn).unwrap().is_empty());
        assert!(read_marker().unwrap().roots.is_empty());
    }

    #[test]
    fn creation_above_and_below_a_write_grant_preserves_its_access_entries() {
        let t = creation_scratch();
        let parent = &t.root;
        let repo = format!(r"{parent}\child");
        let output = format!(r"{repo}\output");
        let old = format!(r"{output}\old");
        let git = format!(r"{repo}\.git");
        let sibling = format!(r"{parent}\other");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::create_dir(&git).unwrap();
        std::fs::create_dir(&sibling).unwrap();

        // Match acl grant: apply the write and deny before the creation grants.
        apply_checked(
            &t.conn,
            &t.ids,
            std::slice::from_ref(&repo),
            &[(git.clone(), SbAce::Deny(acl::DenyMask::WriteDeny))],
        )
        .unwrap();
        let (_, write_cap) = root_row(&t.conn, &repo).unwrap().unwrap();
        for create in [parent, &output] {
            crate::create::grant_one(&t.conn, &t.ids, create).unwrap();
            let (_, cap) = crate::create::capability(&t.conn, create).unwrap().unwrap();
            assert!(acl::allows_more_than_read(
                &acl::read_aces(create).unwrap(),
                &cap
            ));
        }
        for path in [&repo, &output, &old] {
            let aces = acl::read_aces(path).unwrap();
            assert!(
                acl::allows_more_than_read(&aces, &write_cap),
                "{path}: {aces:?}"
            );
        }
        assert!(!acl::allows_more_than_read(
            &acl::read_aces(&sibling).unwrap(),
            t.ids.group_sid.as_ref().unwrap()
        ));
        assert!(acl::read_aces(&git).unwrap().iter().any(|a| a.deny
            && Some(&a.sid) == t.ids.group_sid.as_ref()
            && a.mask & windows::Win32::Storage::FileSystem::FILE_ADD_FILE.0 != 0));

        crate::create::forget(&t.conn, &output).unwrap();
        crate::create::forget(&t.conn, parent).unwrap();
        forget_one(&t.conn, &t.ids, &repo, false).unwrap();
        let marker = read_marker().unwrap();
        assert!(marker.roots.is_empty() && marker.pending.is_empty());
    }

    #[test]
    fn create_root_last_holder_and_propagation() {
        let t = creation_scratch();
        auto_inheriting_root(&t);
        let p = &t.root;
        let old = format!(r"{p}\before");
        std::fs::create_dir(&old).unwrap();
        crate::create::grant_one(&t.conn, &t.ids, p).unwrap();
        let (_, cap) = crate::create::capability(&t.conn, p).unwrap().unwrap();
        let group = t.ids.group_sid.as_deref().unwrap();
        let real = &t.ids.real_user_sid;
        let entries = acl::create_aces(group, &cap, real);
        let extra: String = entries.iter().map(AceView::sddl).collect();
        // SetNamedSecurityInfoW propagates, unlike the initial grant.
        acl::set_path_dacl_from_sddl(p, &format!("D:PAI(A;;FA;;;{real}){extra}"), "propagate")
            .unwrap();
        let owner = acl::owner_sid(&old).unwrap();
        let inherited = acl::read_aces(&old).unwrap();
        assert!(
            inherited
                .iter()
                .any(|a| a.sid == owner && !a.deny && a.mask & 0x1301bf == 0x1301bf && a.inherited),
            "{inherited:?}"
        );
        assert!(!inherited.iter().any(|a| a.sid == cap
            || a.sid == group
            || Some(&a.sid) == t.ids.sandbox_user_sid.as_ref()));
        // Two brokers, each with a kept_root hold. Deleting a broker
        // cascades to its holds, as when recovering a dead session.
        for pid in [1, 2] {
            t.conn
                .execute("INSERT INTO brokers VALUES (?,1,1)", [pid])
                .unwrap();
            t.conn.execute("INSERT INTO ace_holders(canonical_path,kind,pid,want_mask) VALUES (?,'kept_root',?,'')",params![p,pid]).unwrap();
        }
        t.conn
            .execute("DELETE FROM brokers WHERE pid=1", [])
            .unwrap();
        crate::create::retry_unheld(&t.conn).unwrap();
        assert!(crate::create::forget(&t.conn, p).is_err());
        assert!(acl::read_aces(p).unwrap().iter().any(|a| a.sid == cap));
        t.conn
            .execute("DELETE FROM brokers WHERE pid=2", [])
            .unwrap();
        crate::create::retry_unheld(&t.conn).unwrap();
        assert!(
            !acl::read_aces(p)
                .unwrap()
                .iter()
                .any(|a| entries.contains(a))
        );
        t.assert_empty();
    }

    #[test]
    fn create_root_preserves_existing_children_and_retries_by_identity() {
        let t = creation_scratch();
        auto_inheriting_root(&t);
        let root = &t.root;
        let old = format!(r"{root}\old");
        let moved = format!(r"{root}\moved");
        std::fs::create_dir(&old).unwrap();
        let before = acl::read_aces(root).unwrap();
        let old_acl = acl::read_aces(&old).unwrap();
        let old_sd = stored_security(&old);
        assert!(old_sd.1);
        let counts = acl::write_counts();
        crate::create::grant_one(&t.conn, &t.ids, root).unwrap();
        assert_eq!(old_acl, acl::read_aces(&old).unwrap());
        assert_eq!(old_sd, stored_security(&old));
        let new = format!(r"{root}\new");
        std::fs::create_dir(&new).unwrap();
        let leaf = format!(r"{new}\leaf");
        std::fs::write(&leaf, b"hello").unwrap();
        let sb = t.ids.sandbox_user_sid.as_deref().unwrap();
        for path in [&new, &leaf] {
            let a = acl::read_aces(path).unwrap();
            let owner = acl::owner_sid(path).unwrap();
            assert!(
                a.iter()
                    .any(|e| e.sid == owner && !e.deny && e.inherited && e.mask == 0x1301bf),
                "{a:?}"
            );
            assert!(
                a.iter()
                    .any(|e| e.sid == acl::SID_OWNER_RIGHTS && e.inherited),
                "{a:?}"
            );
        }
        // Another holder reuses the first snapshot. Renaming an old
        // object cannot make it new, nor can reusing its name hide a new one.
        crate::create::grant_one(&t.conn, &t.ids, root).unwrap();
        std::fs::rename(&old, &moved).unwrap();
        let access = format!("D:P(A;;FA;;;{})(A;;FR;;;{sb})", t.ids.real_user_sid);
        acl::set_path_dacl_from_sddl(&moved, &access, "existing").unwrap();
        std::fs::write(&old, b"new").unwrap();
        acl::set_path_dacl_from_sddl(&old, &access, "new").unwrap();
        acl::set_path_dacl_from_sddl(&leaf, &access, "leaf").unwrap();
        let renamed = format!(r"{root}-away");
        std::fs::rename(root, &renamed).unwrap();
        let failed = crate::create::retry_unheld(&t.conn);
        std::fs::rename(&renamed, root).unwrap();
        assert!(failed.is_err());
        assert!(read_marker().unwrap().roots[0].create);
        crate::create::retry_unheld(&t.conn).unwrap();
        for p in [&old, &leaf] {
            assert!(acl::read_aces(p).unwrap().iter().all(|a| a.sid != sb));
        }
        assert!(acl::read_aces(&moved).unwrap().iter().any(|a| a.sid == sb));
        assert_eq!(before, acl::read_aces(root).unwrap());
        assert_eq!(counts.0, acl::write_counts().0);
        assert_eq!(
            t.conn
                .query_row("SELECT count(*) FROM create_children", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        t.assert_empty();
    }

    #[test]
    #[ignore = "creates 200,000 files; run explicitly for the creation-grant timing check"]
    fn create_root_large_tree() {
        let t = creation_scratch();
        let dirs: Vec<_> = (0..60).map(|i| format!(r"{}\old{i}", t.root)).collect();
        for d in &dirs {
            std::fs::create_dir(d).unwrap();
        }
        for n in [0, 200_000] {
            for i in 0..n {
                std::fs::File::create(format!(r"{}\{i}", dirs[i % 60])).unwrap();
            }
            let before = acl::write_counts();
            let start = std::time::Instant::now();
            crate::create::grant_one(&t.conn, &t.ids, &t.root).unwrap();
            let grant = start.elapsed();
            let start = std::time::Instant::now();
            crate::create::forget(&t.conn, &t.root).unwrap();
            eprintln!(
                "{n} nested files: grant {grant:?}, forget {:?}",
                start.elapsed()
            );
            assert_eq!(before.0, acl::write_counts().0);
            t.assert_empty();
        }
    }

    #[test]
    fn write_dac_preflight_rejects_the_batch_before_recording() {
        let t = Scratch::new();
        let first = format!(r"{}\first", t.root);
        std::fs::create_dir(&first).unwrap();
        t.lock_root("");
        let second = format!(r"{}\second", t.root);
        std::fs::create_dir(&second).unwrap();
        acl::set_path_dacl_from_sddl(&second, "D:P(A;;0x1301bf;;;S-1-3-4)", "lock child").unwrap();
        let db = crate::state_db::locked_for_tests();
        let e = apply(
            &db,
            &t.ids,
            std::slice::from_ref(&t.root),
            &[first, second.clone(), format!(r"{}\gone", t.root)],
            &[],
        )
        .unwrap_err();
        assert!(kept_roots(db.conn()).unwrap().is_empty());
        let data =
            serde_json::to_value(&e.downcast_ref::<WriteDacDenied>().unwrap().denials).unwrap();
        assert_eq!(data[0]["path"], second);
        assert_eq!(data[0]["scope"], "allowCreate");
        assert_eq!(data[1]["path"], t.root);
        assert_eq!(data[1]["scope"], "allowWrite");
        assert_eq!(data[1]["ownerSid"], acl::owner_sid(&t.root).unwrap());
        assert_eq!(data[1]["ownerMapped"], true);
        assert_ne!(data[0]["targetId"], data[1]["targetId"]);
        assert!(
            e.downcast_ref::<WriteDacDenied>()
                .unwrap()
                .problems
                .iter()
                .any(|s| s.contains("gone"))
        );
        assert!(e.is::<WriteDacDenied>());
        let text = e.to_string();
        assert!(
            text.contains(&t.root)
                && text.contains(&acl::owner_sid(&t.root).unwrap())
                && text.contains("WRITE_DAC 권리가 없음"),
            "{text}"
        );
        t.assert_empty();
    }

    // Do not rely on CI's TEMP ACL. The real user already inherits
    // full control independently of the grant's READ_CONTROL | WRITE_DAC.
    fn inheriting_parent(t: &Scratch) {
        acl::set_path_dacl_from_sddl(
            &t.root,
            &format!("D:P(A;OICI;FA;;;{})(A;OICI;FA;;;SY)", t.ids.real_user_sid),
            "inheritable full control",
        )
        .unwrap();
    }

    #[test]
    fn grant_removal_restores_ordinary_descendants() {
        let t = Scratch::new();
        inheriting_parent(&t);
        let db = crate::state_db::locked_for_tests();
        let root = format!(r"{}\repo", t.root);
        let child = format!(r"{root}\dir");
        let file = format!(r"{child}\file");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::write(&file, b"data").unwrap();
        let snapshot = || (stored_security(&child), stored_security(&file));
        let original = snapshot();
        for deny in [false, true] {
            for replay in [false, true] {
                let roots = std::slice::from_ref(&root);
                let denies = if deny {
                    vec![(child.clone(), SbAce::Deny(acl::DenyMask::ReadDeny))]
                } else {
                    vec![]
                };
                apply(&db, &t.ids, roots, &[], &denies).unwrap();
                if replay {
                    mark_write_unfinished(
                        db.conn(),
                        &root,
                        path_id::capture_file_id(&root).unwrap(),
                    )
                    .unwrap();
                    apply(&db, &t.ids, roots, &[], &denies).unwrap();
                }
                forget(&db, &t.ids, roots, false, false).unwrap();
                assert_eq!(snapshot(), original, "deny={deny}, replay={replay}");
            }
        }
        for pair in [[root.clone(), child.clone()], [child.clone(), root.clone()]] {
            apply(&db, &t.ids, &pair, &[], &[]).unwrap();
            for path in &pair {
                forget(&db, &t.ids, std::slice::from_ref(path), false, false).unwrap();
            }
            assert_eq!(snapshot(), original, "{pair:?}");
        }
    }

    #[test]
    fn deliberate_boundaries_settle_and_nested_roots_inherit() {
        for legacy in [false, true] {
            check_boundaries_and_nested_roots(legacy);
        }
    }

    fn check_boundaries_and_nested_roots(legacy: bool) {
        let t = Scratch::new();
        let repo = format!(r"{}\repo", t.root);
        if legacy {
            acl::legacy_parent(&t.root);
        }
        std::fs::create_dir(&repo).unwrap();
        let db = crate::state_db::locked_for_tests();
        let root = std::slice::from_ref(&repo);
        let apply_again = || apply(&db, &t.ids, root, &[], &[]).unwrap().0;
        let protected = format!(r"{}\private", repo);
        std::fs::create_dir(&protected).unwrap();
        acl::set_path_dacl_from_sddl(&protected, "D:P(A;;0x1301bf;;;S-1-3-4)", "protected child")
            .unwrap();
        let dir = format!(r"{}\existing", repo);
        let leaf = format!(r"{dir}\old");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(&leaf, b"old").unwrap();
        let open_dir = || acl::open_to_write_dacl(&dir).unwrap();
        let old_sd = acl::inheritance_sd(open_dir().raw()).unwrap();
        let original = |path: &str| acl::read_aces(path).unwrap();
        let clean = (original(&repo), original(&dir), original(&leaf));
        if legacy {
            assert!(!stored_security(&repo).1);
            assert!(clean.0.iter().all(|a| a.inherited));
        }
        let before = stored_security(&protected);
        let first = apply_again();
        assert_eq!(first.writes, 1);
        assert_eq!(first.warnings.len(), 1);
        assert!(first.warnings[0].message.contains(&protected));
        assert!(first.warnings[0].denial.is_none());
        assert!(acl::sd_dacl_protected(&acl::read_file_dacl(&protected).unwrap().0).unwrap());
        assert_eq!(write_record(db.conn(), &repo).unwrap().unwrap().2, 1);
        assert_eq!(stored_security(&protected), before);
        // Let Windows itself populate matching new objects. The existing
        // objects must get the same inherited ACEs in the same order.
        let new_dir = format!(r"{}\new", repo);
        let new_leaf = format!(r"{dir}\new");
        std::fs::create_dir(&new_dir).unwrap();
        std::fs::write(&new_leaf, b"new").unwrap();
        let inherited = |path: &str| {
            let h = acl::open_to_write_dacl(path).unwrap();
            acl::stored_aces(h.raw(), path).unwrap()
        };
        let expected = (inherited(&new_dir), inherited(&new_leaf));
        assert_eq!((inherited(&dir), inherited(&leaf)), expected);
        assert!(apply_again().warnings.is_empty());
        std::fs::remove_dir(protected).unwrap();
        if legacy {
            // Simulate a crash after writing the root but before this child.
            use windows::Win32::Security::{DACL_SECURITY_INFORMATION, SetKernelObjectSecurity};
            unsafe {
                SetKernelObjectSecurity(open_dir().raw(), DACL_SECURITY_INFORMATION, old_sd.ptr)
                    .unwrap();
            }
        }
        mark_write_unfinished(db.conn(), &repo, path_id::capture_file_id(&repo).unwrap()).unwrap();
        assert_eq!(apply_again().writes, 1);
        assert_eq!((inherited(&dir), inherited(&leaf)), expected);
        let second = apply_again();
        assert_eq!((second.writes, second.unchanged), (0, 1));
        assert!(second.warnings.is_empty());
        forget(&db, &t.ids, root, false, false).unwrap();
        // No stale explicit copy or doubled inherited block, even on
        // objects created while the grant was active.
        assert_eq!((inherited(&repo), inherited(&dir), inherited(&leaf)), clean);
        assert_eq!(inherited(&new_dir), clean.1);
        assert_eq!(inherited(&new_leaf), clean.2);
        // Nested roots inherit even when both were requested together.
        for pair in [[repo.clone(), dir.clone()], [dir.clone(), repo.clone()]] {
            apply(&db, &t.ids, &pair, &[], &[]).unwrap();
            let outer = root_row(db.conn(), &repo).unwrap().unwrap().1;
            let inner = root_row(db.conn(), &dir).unwrap().unwrap().1;
            for p in [&dir, &leaf] {
                let a = inherited(p);
                assert!(a.iter().any(|e| e.inherited && e.sid == outer));
                assert!(a.iter().any(|e| e.sid == inner));
            }
            forget(&db, &t.ids, root, false, false).unwrap();
            assert!(!inherited(&leaf).iter().any(|e| e.sid == outer));
            assert!(inherited(&leaf).iter().any(|e| e.sid == inner));
            forget(&db, &t.ids, std::slice::from_ref(&dir), false, false).unwrap();
        }
        assert!(kept_roots(db.conn()).unwrap().is_empty());
    }

    #[test]
    fn hard_link_read_deny_is_shared_without_granting_the_outside_file() {
        let t = Scratch::new();
        let db = crate::state_db::locked_for_tests();
        let repo = format!(r"{}\repo", t.root);
        let secret = format!(r"{repo}\secret");
        std::fs::create_dir_all(&secret).unwrap();
        let normal = format!(r"{secret}\plain");
        let linked = format!(r"{secret}\linked");
        let outside = format!(r"{}\outside", t.root);
        std::fs::write(&normal, b"plain").unwrap();
        std::fs::write(&outside, b"shared").unwrap();
        std::fs::hard_link(&outside, &linked).unwrap();
        std::fs::hard_link(&outside, format!(r"{secret}\second-name")).unwrap();
        let saved = stored_security(&outside);
        let roots = std::slice::from_ref(&repo);
        let denies = [(secret, SbAce::Deny(acl::DenyMask::ReadDeny))];
        let first = apply(&db, &t.ids, roots, &[], &denies).unwrap().0;
        let cap = root_row(db.conn(), &repo).unwrap().unwrap().1;
        for p in [&normal, &linked, &outside] {
            let aces = acl::read_aces(p).unwrap();
            assert!(
                aces.iter().any(|a| a.deny
                    && Some(&a.sid) == t.ids.group_sid.as_ref()
                    && a.mask == acl::Mask::FILE_ALL.bits()),
                "{p}: {aces:?}"
            );
        }
        assert!(
            !acl::read_aces(&outside)
                .unwrap()
                .iter()
                .any(|a| a.sid == cap)
        );
        assert_eq!(first.warnings.len(), 1);
        assert!(first.warnings[0].message.contains("하드 링크 파일 1개"));
        let late = format!(r"{}\late", t.root);
        std::fs::write(&late, b"late").unwrap();
        let late_saved = stored_security(&late);
        std::fs::hard_link(&late, format!(r"{repo}\secret\late")).unwrap();
        assert!(
            apply(&db, &t.ids, roots, &[], &denies)
                .unwrap()
                .0
                .warnings
                .is_empty()
        );
        assert!(
            acl::read_aces(&late)
                .unwrap()
                .iter()
                .any(|a| a.deny && Some(&a.sid) == t.ids.group_sid.as_ref())
        );
        forget(&db, &t.ids, roots, false, false).unwrap();
        assert_eq!(late_saved, stored_security(&late));
        assert_eq!(saved, stored_security(&outside));
    }

    #[test]
    fn hard_link_created_after_grant_gets_the_session_deny_and_loses_the_grant() {
        let t = Scratch::new();
        inheriting_parent(&t);
        let db = crate::state_db::locked_for_tests();
        let repo = format!(r"{}\repo", t.root);
        let dir = format!(r"{repo}\sub");
        std::fs::create_dir_all(&dir).unwrap();
        let file = format!(r"{dir}\file");
        let outside = format!(r"{}\outside", t.root);
        std::fs::write(&file, b"old").unwrap();
        let original = stored_security(&file);
        let roots = std::slice::from_ref(&repo);
        apply(&db, &t.ids, roots, &[], &[]).unwrap();
        let cap = root_row(db.conn(), &repo).unwrap().unwrap().1;
        let granted = stored_security(&file);
        std::fs::hard_link(&file, &outside).unwrap();
        for target in [&dir, &file] {
            let session = new_session_deny_sid().unwrap();
            acl::session_entry(target, &session, "session_write", true).unwrap();
            let aces = acl::read_aces(&outside).unwrap();
            assert!(aces.iter().any(|e| e.deny && e.sid == session));
            assert!(aces.iter().any(|e| !e.deny && e.sid == cap));
            acl::session_entry(target, &session, "session_write", false).unwrap();
            assert_eq!(granted, stored_security(&file));
        }
        let result = forget(&db, &t.ids, roots, false, false).unwrap();
        assert_eq!(result[0].1, Forgot::Removed);
        assert!(
            !acl::read_aces(&outside)
                .unwrap()
                .iter()
                .any(|a| a.sid == cap)
        );
        assert_eq!(stored_security(&outside), original);
    }

    #[test]
    fn protected_copy_of_a_grant_is_revoked_or_kept_for_retry() {
        use windows::Win32::Security::{DACL_SECURITY_INFORMATION, SetKernelObjectSecurity};
        let t = Scratch::new();
        let db = crate::state_db::locked_for_tests();
        let child = format!(r"{}\copy", t.root);
        std::fs::write(&child, b"old").unwrap();
        let root = std::slice::from_ref(&t.root);
        apply(&db, &t.ids, root, &[], &[]).unwrap();
        let cap = root_row(db.conn(), &t.root).unwrap().unwrap().1;
        let h = acl::open_to_write_dacl(&child).unwrap();
        let set = |rights: &str| {
            let sd = crate::util::OwnedSd::from_sddl(&format!(
                "D:P(A;;{rights};;;OW)(A;;0x1301bf;;;{cap})"
            ))
            .unwrap();
            unsafe { SetKernelObjectSecurity(h.raw(), DACL_SECURITY_INFORMATION, sd.ptr).unwrap() };
        };
        set("0x1301bf");
        let result = forget(&db, &t.ids, root, false, false).unwrap();
        assert!(matches!(result[0].1, Forgot::Failed(..)));
        assert!(root_row(db.conn(), &t.root).unwrap().is_some());
        set("FA");
        let result = forget(&db, &t.ids, root, false, false).unwrap();
        assert_eq!(result[0].1, Forgot::Removed);
        assert!(
            !acl::stored_aces(h.raw(), &child)
                .unwrap()
                .iter()
                .any(|a| a.sid == cap)
        );
        assert!(acl::sd_dacl_protected(&acl::inheritance_sd(h.raw()).unwrap()).unwrap());
    }

    #[test]
    fn private_boundary_checks_access_and_still_visits_children() {
        let t = Scratch::new();
        let dir = format!(r"{}\private", t.root);
        let file = format!(r"{dir}\child");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(&file, b"data").unwrap();
        let session = new_session_deny_sid().unwrap();
        let before_file = stored_security(&file);
        let parent = acl::open_to_write_dacl(&dir).unwrap();
        for extra in ["", "(A;;FR;;;SY)(A;OICI;FA;;;BA)"] {
            let dacl = format!("D:P(A;;FA;;;{}){extra}", t.ids.real_user_sid);
            let sd = crate::util::OwnedSd::from_sddl(&dacl).unwrap();
            unsafe {
                windows::Win32::Security::SetKernelObjectSecurity(
                    parent.raw(),
                    windows::Win32::Security::DACL_SECURITY_INFORMATION,
                    sd.ptr,
                )
                .unwrap()
            };
            let before = stored_security(&dir);
            acl::session_entry(&t.root, &session, "session_write", true).unwrap();
            assert_eq!(stored_security(&dir), before);
            assert!(
                acl::read_aces(&file)
                    .unwrap()
                    .iter()
                    .any(|a| a.sid == session && a.deny)
            );
            acl::session_entry(&t.root, &session, "session_write", false).unwrap();
            assert_eq!(stored_security(&file), before_file);
            assert!(
                !acl::read_aces(&file)
                    .unwrap()
                    .iter()
                    .any(|a| a.sid == session)
            );
        }
    }

    #[test]
    fn settled_deny_checks_new_links_without_rewriting_existing_entries() {
        use windows::Win32::Security::{DACL_SECURITY_INFORMATION, SetKernelObjectSecurity};
        let t = Scratch::new();
        let db = crate::state_db::locked_for_tests();
        let dir = format!(r"{}\secret", t.root);
        std::fs::create_dir(&dir).unwrap();
        let file = format!(r"{dir}\file");
        std::fs::write(&file, b"old").unwrap();
        let roots = std::slice::from_ref(&t.root);
        let denies = [(dir.clone(), SbAce::Deny(acl::DenyMask::ReadDeny))];
        apply(&db, &t.ids, roots, &[], &denies).unwrap();
        let h = acl::open_to_write_dacl(&file).unwrap();
        let saved = acl::inheritance_sd(h.raw()).unwrap();
        // The exact canonical deny is present, but rewriting it is impossible.
        let sd = crate::util::OwnedSd::from_sddl(&format!(
            "D:AIAR(D;;WD;;;OW)(A;;0x1301bf;;;{})(D;ID;FA;;;{})",
            t.ids.real_user_sid,
            t.ids.group_sid.as_deref().unwrap()
        ))
        .unwrap();
        unsafe { SetKernelObjectSecurity(h.raw(), DACL_SECURITY_INFORMATION, sd.ptr).unwrap() };
        assert!(acl::open_to_write_dacl(&file).is_err());
        let check = apply(&db, &t.ids, roots, &[], &denies);
        unsafe { SetKernelObjectSecurity(h.raw(), DACL_SECURITY_INFORMATION, saved.ptr).unwrap() };
        assert!(check.unwrap().0.warnings.is_empty());
        forget(&db, &t.ids, roots, false, false).unwrap();
    }

    #[test]
    fn inherited_deny_follows_explicit_entries_or_warns() {
        use windows::Win32::Security::{DACL_SECURITY_INFORMATION, SetKernelObjectSecurity};
        let t = Scratch::new();
        let file = format!(r"{}\file", t.root);
        std::fs::write(&file, b"data").unwrap();
        let h = acl::open_to_write_dacl(&file).unwrap();
        let session = new_session_deny_sid().unwrap();
        let set = |extra: &str| {
            let sd = crate::util::OwnedSd::from_sddl(&format!(
                "D:AIAR(D;;WD;;;BG)(A;;FA;;;{}){extra}(A;ID;FR;;;AU)",
                t.ids.real_user_sid
            ))
            .unwrap();
            unsafe { SetKernelObjectSecurity(h.raw(), DACL_SECURITY_INFORMATION, sd.ptr).unwrap() };
        };
        set("");
        let before = stored_security(&file);
        for _ in 0..2 {
            acl::session_entry(&t.root, &session, "session_write", true).unwrap();
            let entries = acl::stored_aces(h.raw(), &file).unwrap();
            assert_eq!(entries.len(), 4);
            assert!(entries[0].deny && !entries[0].inherited);
            assert!(!entries[1].deny && !entries[1].inherited);
            assert!(entries[2].deny && entries[2].inherited && entries[2].sid == session);
            assert!(!entries[3].deny && entries[3].inherited);
        }
        acl::session_entry(&t.root, &session, "session_write", false).unwrap();
        assert_eq!(before, stored_security(&file));
        // A session SID can be removed by identity even if the deny
        // must be explicit to precede a conflicting allow.
        set("(A;;FW;;;BU)");
        let before = stored_security(&file);
        for _ in 0..2 {
            acl::session_entry(&t.root, &session, "session_write", true).unwrap();
            let entries = acl::stored_aces(h.raw(), &file).unwrap();
            assert_eq!(entries.len(), 5);
            assert!(entries[0].deny && !entries[0].inherited && entries[0].sid == session);
        }
        acl::session_entry(&t.root, &session, "session_write", false).unwrap();
        assert_eq!(before, stored_security(&file));
        let (result, warnings) = collect_deny_warnings(|| {
            acl::apply_sandbox_aces_over(
                &t.root,
                "S-1-5-21-8-4-1-1002",
                acl::SbAceSet {
                    deny: Some(acl::DenyMask::ReadDeny),
                    ..Default::default()
                },
                None,
            )
        });
        result.unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].message.contains("명시적 허용"));
        acl::apply_sandbox_aces_over(&t.root, "S-1-5-21-8-4-1-1002", Default::default(), None)
            .unwrap();
        assert_eq!(before, stored_security(&file));
    }

    #[test]
    fn denies_reach_new_files_under_legacy_directories_and_are_removed() {
        let t = Scratch::new();
        acl::legacy_parent(&t.root);
        let user = "S-1-5-21-8-4-1-1002";
        let session = new_session_deny_sid().unwrap();
        let entries = |file: &str| {
            acl::stored_aces(acl::open_to_write_dacl(file).unwrap().raw(), file).unwrap()
        };
        for sid in [user, session.as_str()] {
            let root = format!(r"{}\secret-{sid}", t.root);
            let dir = format!(r"{root}\dir");
            std::fs::create_dir_all(&dir).unwrap();
            let original = acl::read_aces(&dir).unwrap();
            let change = |add: bool| {
                if sid == user {
                    acl::apply_sandbox_aces_over(
                        &root,
                        user,
                        acl::SbAceSet {
                            deny: add.then_some(acl::DenyMask::ReadDeny),
                            ..Default::default()
                        },
                        None,
                    )
                    .unwrap();
                } else {
                    acl::session_entry(&root, sid, "session_write", add).unwrap();
                }
            };
            change(true);
            let files = [format!(r"{root}\new-{sid}"), format!(r"{dir}\new-{sid}")];
            for file in &files {
                std::fs::write(file, b"file").unwrap();
                assert!(
                    entries(file)
                        .iter()
                        .any(|a| a.sid == sid && a.inherited && a.deny)
                );
            }
            change(false);
            for file in &files {
                assert!(!entries(file).iter().any(|a| a.sid == sid));
            }
            assert_eq!(acl::read_aces(&dir).unwrap(), original);
        }
    }

    #[test]
    fn unreachable_direct_file_warns_without_a_phantom_deny_or_losing_a_prior_hold() {
        use windows::Win32::Security::{DACL_SECURITY_INFORMATION, SetKernelObjectSecurity};
        let t = Scratch::new();
        let db = crate::state_db::locked_for_tests();
        let file = format!(r"{}\file", t.root);
        std::fs::write(&file, b"data").unwrap();
        let h = acl::open_to_write_dacl(&file).unwrap();
        let real = &t.ids.real_user_sid;
        let hidden =
            crate::util::OwnedSd::from_sddl(&format!("D:P(D;;RC;;;OW)(A;;FA;;;{real})")).unwrap();
        let set = |sd: &crate::util::OwnedSd| unsafe {
            SetKernelObjectSecurity(h.raw(), DACL_SECURITY_INFORMATION, sd.ptr).unwrap()
        };
        let user = "S-1-5-21-8-4-1-1002";
        let read = (file.clone(), SbAce::Deny(acl::DenyMask::ReadDeny));
        let write = (file.clone(), SbAce::Deny(acl::DenyMask::WriteDeny));
        let saved = acl::inheritance_sd(h.raw()).unwrap();
        set(&hidden);
        let ((), warnings) = collect_deny_warnings(|| {
            let (w, failed) = db.apply_aces(user, &[read.clone(), write.clone()]).unwrap();
            assert!(w.is_empty() && failed == 0);
            let (result, _) = apply(
                &db,
                &t.ids,
                std::slice::from_ref(&t.root),
                &[],
                &[read.clone(), write.clone()],
            )
            .unwrap();
            assert_eq!(result.writes, 1);
        });
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0]
                .message
                .contains("권한 목록을 읽을 수 없는 항목 1개")
        );
        assert!(write_record(db.conn(), &file).unwrap().is_none());
        set(&saved);
        assert_eq!(
            db.release_aces(user, crate::state_db::KIND_DENY).unwrap().1,
            0
        );
        forget(&db, &t.ids, std::slice::from_ref(&t.root), false, false).unwrap();
        // Protect this file before stamping. Restoring the saved ACL
        // must not reintroduce a parent's already released delete guard.
        set(&crate::util::OwnedSd::from_sddl(&format!("D:P(A;;FA;;;{real})")).unwrap());
        let (w, f) = db.apply_aces(user, std::slice::from_ref(&read)).unwrap();
        assert_eq!((w.len(), f), (2, 0));
        let stamped = acl::inheritance_sd(h.raw()).unwrap();
        // Keep the stamped deny in place while withholding READ_CONTROL.
        let deny = acl::read_aces(&file)
            .unwrap()
            .into_iter()
            .find(|a| a.deny && a.sid == user)
            .unwrap();
        set(&crate::util::OwnedSd::from_sddl(&format!(
            "D:P(D;;RC;;;OW){}(A;;FA;;;{real})",
            deny.sddl()
        ))
        .unwrap());
        let (_, warnings) = collect_deny_warnings(|| db.apply_aces(user, &[read]).unwrap());
        assert_eq!(warnings.len(), 1);
        let (entries, _) = db.release_aces(user, crate::state_db::KIND_DENY).unwrap();
        assert!(entries.iter().any(|(p, r)| p == &file && r.is_pending()));
        set(&stamped);
        assert_eq!(
            db.release_aces(user, crate::state_db::KIND_DENY).unwrap().1,
            0
        );
        assert!(!acl::read_aces(&file).unwrap().iter().any(|a| a.sid == user));
    }

    #[test]
    fn deny_boundaries_warn_but_reachable_files_are_still_denied() {
        let t = Scratch::new();
        let db = crate::state_db::locked_for_tests();
        let denied = format!(r"{}\secret", t.root);
        let blocked = format!(r"{denied}\protected");
        let inside = format!(r"{blocked}\child");
        let linked = format!(r"{denied}\shared");
        let outside = format!(r"{}\outside", t.root);
        std::fs::create_dir_all(&blocked).unwrap();
        std::fs::write(&inside, b"x").unwrap();
        std::fs::write(&outside, b"x").unwrap();
        std::fs::hard_link(&outside, &linked).unwrap();
        acl::set_path_dacl_from_sddl(
            &blocked,
            &format!("D:P(A;OICI;FA;;;{})(A;;FR;;;AU)", t.ids.real_user_sid),
            "protected child",
        )
        .unwrap();
        let saved = stored_security(&blocked);
        let roots = std::slice::from_ref(&t.root);
        let read = SbAce::Deny(acl::DenyMask::ReadDeny);
        let write = SbAce::Deny(acl::DenyMask::WriteDeny);
        let warnings = apply(
            &db,
            &t.ids,
            roots,
            &[],
            &[(denied.clone(), read), (denied.clone(), write)],
        )
        .unwrap()
        .0
        .warnings;
        let skipped = warnings
            .iter()
            .filter(|w| w.message.contains("금지를 적용하지 못함"))
            .collect::<Vec<_>>();
        assert_eq!(skipped.len(), 1, "{warnings:?}");
        assert!(skipped[0].message.contains("상속 차단 항목 1개"));
        for p in [&inside, &outside] {
            let aces = acl::read_aces(p).unwrap();
            assert!(
                aces.iter()
                    .any(|a| a.deny && Some(&a.sid) == t.ids.group_sid.as_ref()),
                "{p} {aces:?}"
            );
            assert!(
                aces.iter().any(|a| a.deny && is_session_deny_sid(&a.sid)),
                "{p} {aces:?}"
            );
        }
        assert_eq!(
            db.release_aces("S-1-5-21-8-4-1-1002", crate::state_db::KIND_DENY)
                .unwrap()
                .1,
            0
        );
        forget(&db, &t.ids, roots, false, false).unwrap();
        assert_eq!(stored_security(&blocked), saved);
        for p in [&inside, &outside] {
            assert!(!acl::read_aces(p).unwrap().iter().any(|a| a.deny
                && (Some(&a.sid) == t.ids.group_sid.as_ref() || is_session_deny_sid(&a.sid))));
        }
    }

    #[test]
    fn write_dac_lost_after_check_discards_only_unwritten_grants() {
        let t = Scratch::new();
        let child = format!(r"{}\child", t.root);
        std::fs::create_dir(&child).unwrap();
        check_write_dac(&t.root, "allowWrite").unwrap();
        t.lock_root("");
        let e = apply_checked(
            &t.conn,
            &t.ids,
            std::slice::from_ref(&t.root),
            &[(child, SbAce::Deny(acl::DenyMask::WriteDeny))],
        )
        .unwrap_err();
        assert!(crate::profile::is_access_denied(&e), "{e:#}");
        assert_eq!(read_marker().unwrap(), Marker::default());
        t.assert_empty();
    }

    #[test]
    fn write_dac_rollback_restores_earlier_records() {
        let t = Scratch::new();
        let child = format!(r"{}\child", t.root);
        std::fs::create_dir(&child).unwrap();
        let deny = SbAce::Deny(acl::DenyMask::WriteDeny);
        record_deny(&t.conn, &child, deny, "older", None).unwrap();
        let id = path_id::capture_file_id(&t.root).unwrap();
        mark_write_unfinished(&t.conn, &t.root, id).unwrap();
        let prior = write_record(&t.conn, &t.root).unwrap().unwrap();
        check_write_dac(&t.root, "allowWrite").unwrap();
        t.lock_root("");
        apply_checked(
            &t.conn,
            &t.ids,
            std::slice::from_ref(&t.root),
            &[(child, deny)],
        )
        .unwrap_err();
        assert_eq!(write_record(&t.conn, &t.root).unwrap(), Some(prior));
        let old: String = t
            .conn
            .query_row("SELECT root FROM persistent_denies", [], |r| r.get(0))
            .unwrap();
        assert_eq!(old, "older");
        assert!(root_row(&t.conn, &t.root).unwrap().is_none());
        assert!(read_marker().unwrap().roots.is_empty());
    }

    #[test]
    fn write_dac_lost_with_a_partial_entry_keeps_the_record() {
        let t = Scratch::new();
        check_write_dac(&t.root, "allowWrite").unwrap();
        t.lock_root(&format!("(A;;FR;;;{})", t.ids.group_sid.as_ref().unwrap()));
        apply_checked(&t.conn, &t.ids, std::slice::from_ref(&t.root), &[]).unwrap_err();
        assert!(root_row(&t.conn, &t.root).unwrap().is_some());
        assert_eq!(read_marker().unwrap().roots.len(), 1);
        assert_eq!(
            t.conn
                .query_row("SELECT done FROM persistent_writes", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn write_dac_forget_distinguishes_absence_from_inherited_copies() {
        let t = Scratch::new();
        record_root(&t.conn, &t.ids, &t.root).unwrap();
        let (_, cap) = root_row(&t.conn, &t.root).unwrap().unwrap();
        acl::set_path_dacl_from_sddl(
            &t.root,
            &format!(
                "D:P(A;OICI;FA;;;{})(A;OICI;FR;;;{cap})",
                t.ids.real_user_sid
            ),
            "seed",
        )
        .unwrap();
        let child = format!(r"{}\child", t.root);
        std::fs::create_dir(&child).unwrap();
        t.lock_root("");
        assert!(
            acl::read_aces(&child)
                .unwrap()
                .iter()
                .any(|a| a.inherited && a.sid == cap)
        );
        converge(&t.conn, &t.ids, &t.root).unwrap_err();
        let err = forget_one(&t.conn, &t.ids, &t.root, false).unwrap_err();
        let text = format!("{err:#}");
        assert!(
            text.contains("WRITE_DAC") && text.contains(&child),
            "{text}"
        );
        assert!(root_row(&t.conn, &t.root).unwrap().is_some());
        assert_eq!(read_marker().unwrap().roots.len(), 1);
        // A copied ACE remains evidence of our grant when the root
        // cannot be written. Never call this a successful removal.
        acl::set_path_dacl_from_sddl(
            &child,
            &format!("D:P(A;;FA;;;{})(A;;FR;;;{cap})", t.ids.real_user_sid),
            "copy into protected child",
        )
        .unwrap();
        let err = forget_one(&t.conn, &t.ids, &t.root, false).unwrap_err();
        assert!(format!("{err:#}").contains(&child));
        std::fs::remove_dir(&child).unwrap();
        assert_eq!(
            forget_one(&t.conn, &t.ids, &t.root, false).unwrap(),
            Forgot::Absent
        );
        marker_clear_ever_if_unused(&t.conn).unwrap();
        t.assert_empty();
    }

    /// A strip that was begun stays on record when its transaction is
    /// rolled back, and such a record does not vouch for the tree.
    #[test]
    fn a_strip_that_was_begun_is_unfinished_until_it_completes() {
        let conn = crate::state_db::open_memory_db_for_tests();
        let (root, target, other) = (r"\\?\C:\w", r"\\?\C:\w\deny.txt", r"\\?\C:\other");
        let id = [7u8; 24];
        for p in [root, target, other] {
            conn.execute(
                "INSERT INTO persistent_writes (canonical_path, file_id, spec, done) \
                 VALUES (?1, ?2, 'spec', 1)",
                params![p, id.as_slice()],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO persistent_denies (canonical_path, root, kind, mask, file_id) \
             VALUES (?1, ?2, 'deny', 'denyWrite', ?3)",
            params![target, root, id.as_slice()],
        )
        .unwrap();
        let done = |p: &str| -> i64 {
            conn.query_row(
                "SELECT done FROM persistent_writes WHERE canonical_path = ?1",
                params![p],
                |r| r.get(0),
            )
            .unwrap()
        };
        mark_strip_begun(&conn, root).unwrap();
        // What the forget does next is undone when the process dies.
        let tx = conn.unchecked_transaction().unwrap();
        tx.execute("DELETE FROM persistent_denies", []).unwrap();
        tx.execute("UPDATE persistent_writes SET done = 1", [])
            .unwrap();
        drop(tx);
        assert_eq!((done(root), done(target), done(other)), (0, 0, 1));
        // Nothing wanted and nothing of ours on the object any more is
        // settled only if no strip is outstanding.
        let rec = |d: i64| (id.to_vec(), "spec".to_owned(), d);
        assert!(!is_settled(Some(&rec(0)), true, "", &id));
        assert!(is_settled(Some(&rec(1)), true, "", &id));
        assert!(is_settled(None, true, "", &id));
        // With ACEs wanted: a completed write of that list on that object.
        assert!(is_settled(Some(&rec(1)), false, "spec", &id));
        assert!(!is_settled(Some(&rec(1)), false, "other", &id));
        assert!(!is_settled(Some(&rec(1)), false, "spec", &[8u8; 24]));
        assert!(!is_settled(None, false, "spec", &id));
    }

    /// The denies a write record lists are read back from its text:
    /// what tells a deny of ours from someone else's on the same
    /// path.
    #[test]
    fn the_denies_of_a_write_record_are_read_back() {
        const GROUP: &str = "S-1-5-21-1-2-3-1002";
        let cap = capability_sid_from([1; 16]);
        let want = acl::persistent_aces(&PersistentWant {
            group_sid: GROUP,
            real_user_sid: "S-1-5-21-1-2-3-1000",
            capability_sid: Some(&cap),
            deny: Some(acl::DenyMask::WriteDeny),
            deny_fdc: true,
            deny_delete: true,
            profile: None,
        });
        let spec = spec_of(&want);
        let key = |v: &[AceView]| -> Vec<(String, u32)> {
            v.iter().map(|a| (a.sid.clone(), a.mask)).collect()
        };
        let wanted_denies: Vec<AceView> = want.iter().filter(|a| a.deny).cloned().collect();
        assert_eq!(wanted_denies.len(), 3);
        assert_eq!(key(&denies_of_spec(&spec)), key(&wanted_denies));
        assert!(denies_of_spec("").is_empty());
        assert!(denies_of_spec("(A;OICI;0x1301bf;;;S-1-1-0)(nonsense").is_empty());
        assert!(recorded_denies(&want, None).is_none());
        let now: Vec<AceView> = want.iter().filter(|a| !a.deny).cloned().collect();
        let listed = recorded_denies(&now, Some(&spec)).unwrap();
        assert_eq!(key(&listed), key(&wanted_denies));
        let t = PersistentTrustees {
            group_sid: Some(GROUP),
            real_user_sid: "S-1-5-21-1-2-3-1000",
            previous_group_sids: &[],
            sandbox_user_sid: None,
            recorded_denies: Some(&listed),
        };
        for d in &wanted_denies {
            assert!(acl::is_persistent_ace(d, &t), "{}", d.sddl());
        }
        let fence = AceView {
            deny: true,
            inherited: false,
            flags: 0,
            mask: 0x000d_0040,
            sid: GROUP.to_owned(),
        };
        assert!(!acl::is_persistent_ace(&fence, &t));
        assert_eq!(
            acl::foreign_group_denies(std::slice::from_ref(&fence), &t).len(),
            1
        );
    }

    #[test]
    fn an_unlocatable_root_is_skipped_only_with_force() {
        let e = unlocatable(r"\\?\X:\gone", false).unwrap_err();
        assert!(format!("{e:#}").contains("could not be located"));
        assert!(unlocatable(r"\\?\X:\gone", true).is_ok());
        assert_eq!(Forgot::Dropped.as_str(), "dropped");
    }

    #[test]
    fn capability_sid_format() {
        let sid = capability_sid_from([
            1, 0, 0, 0, // 1
            0, 1, 0, 0, // 256
            0xff, 0xff, 0xff, 0xff, // u32::MAX
            0, 0, 0, 0, // 0
        ]);
        assert_eq!(sid, format!("S-1-0-{CAPABILITY_TAG}-1-256-4294967295-0"));
        assert!(sid.starts_with(CAPABILITY_SID_PREFIX.as_str()));
        assert_eq!(CAPABILITY_TAG.to_be_bytes(), *b"tsbx");
        assert!(is_capability_sid(&sid));
        let p = crate::sid::LocalPsid::from_string(&sid).unwrap();
        let b = p.as_bytes();
        assert_eq!((b[0], b[1]), (1, 5));
        assert_eq!(b[2..8], [0u8; 6]);
        assert_eq!(crate::sid::psid_to_string(p.as_psid()).unwrap(), sid);
        assert_eq!(acl::sid_string_from_bytes(b).as_deref(), Some(sid.as_str()));
    }

    #[test]
    fn generated_capability_sids_are_valid_and_distinct() {
        let a = new_capability_sid().unwrap();
        let b = new_capability_sid().unwrap();
        assert!(is_capability_sid(&a), "{a}");
        assert!(is_capability_sid(&b), "{b}");
        assert_ne!(a, b);
    }

    #[test]
    fn only_the_exact_layout_is_a_capability_sid() {
        for not in [
            "S-1-0-0",                                           // Nobody
            "S-1-1-0",                                           // Everyone
            "S-1-5-12",                                          // RESTRICTED
            "S-1-3-4",                                           // OWNER RIGHTS
            "S-1-5-32-545",                                      // BUILTIN\Users
            "S-1-5-21-1-2-3-1001",                               // an account
            "S-1-15-3-1024-1-2-3-4-5-6-7-8",                     // a package capability
            &format!("S-1-0-{CAPABILITY_TAG}-1-2-3"),            // three random parts
            &format!("S-1-0-{CAPABILITY_TAG}-1-2-3-4-5"),        // five
            &format!("S-1-0-{CAPABILITY_TAG}-1-2-3-4294967296"), // not a u32
            &format!("S-1-0-{CAPABILITY_TAG}-01-2-3-4"),         // not canonical
            &format!("S-1-0-{CAPABILITY_TAG}-1-2-3-"),           // empty part
            "S-1-0-1936880739-1-2-3-4",                          // upstream srtc
            &format!("S-1-5-{CAPABILITY_TAG}-1-2-3-4"),          // another authority
            &format!("s-1-0-{CAPABILITY_TAG}-1-2-3-4"),          // not canonical
            "",
        ] {
            assert!(!is_capability_sid(not), "{not}");
        }
        assert!(is_capability_sid(&format!(
            "S-1-0-{CAPABILITY_TAG}-1-2-3-4"
        )));
    }

    #[test]
    fn uninstall_forgets_grants_only_after_the_elevated_removal_succeeded() {
        assert_eq!(
            after_elevation(0, false),
            AfterElevation::ForgetGrants { step_failed: None }
        );
        for code in [1, 2, 23, -1, 259] {
            assert_eq!(
                after_elevation(code, false),
                AfterElevation::ForgetGrants {
                    step_failed: Some(code)
                }
            );
        }
        for code in [10, 1, 2, -1, 259] {
            assert_eq!(
                after_elevation(code, true),
                AfterElevation::LeaveEverything(code)
            );
        }
        assert_eq!(after_elevation(0, true), AfterElevation::LeaveEverything(1));
    }

    #[test]
    fn a_pending_strip_round_trips_and_blocks_only_while_its_volume_is_mounted() {
        let id = |serial: u64| {
            let mut b = [0u8; 24];
            b[..8].copy_from_slice(&serial.to_le_bytes());
            b[8] = 7;
            FileId::from_bytes(&b).unwrap()
        };
        let p = PendingStrip {
            file_id: id(0xAB),
            group_sid: "S-1-5-21-1-2-3-1001".to_owned(),
            path: r"\\?\E:\work|odd".to_owned(),
        };
        assert_eq!(PendingStrip::decode(&p.encode()).unwrap(), p);
        assert!(PendingStrip::decode("nonsense").is_err());
        assert!(PendingStrip::decode("zz|S-1-1-0|x").is_err());

        let marker = || {
            Ok(Marker {
                pending: vec![p.clone()],
                ..Default::default()
            })
        };
        let no_db = || -> Option<Vec<String>> { panic!("the database is not consulted") };
        assert_eq!(block_reason_from(marker(), no_db, |_| false), None);
        let serial = p.file_id.volume_serial;
        assert_eq!(
            block_reason_from(marker(), no_db, |s| s == serial + 1),
            None
        );
        let why = block_reason_from(marker(), no_db, |s| s == serial).unwrap();
        assert!(why.contains(r"E:\work"), "{why}");
        assert!(!marker().unwrap().nothing_recorded());
        assert!(Marker::default().nothing_recorded());
    }

    /// The re-check of pending strips: what stays listed.
    #[test]
    fn pending_strips_are_retried_until_the_strip_succeeds() {
        use std::cell::RefCell;
        let id = |n: u8| FileId::from_bytes(&[n; 24]).unwrap();
        let entry = |n: u8| PendingStrip {
            file_id: id(n),
            group_sid: "S-1-5-21-1-2-3-1001".to_owned(),
            path: format!(r"\\?\E:\root{n}"),
        };
        let all = || vec![entry(1), entry(2), entry(3), entry(4)];
        let stripped = RefCell::new(Vec::<String>::new());
        let locate = |p: &PendingStrip| match p.file_id.as_bytes()[0] {
            1 => Located::VolumeAbsent,
            2 => Located::At(r"\\?\F:\moved".to_owned()),
            3 => Located::Gone,
            _ => Located::Unknown,
        };
        let (left, changed) = retry_pending_with(all(), locate, |p, at| {
            stripped.borrow_mut().push(format!("{}@{at}", p.path));
            Ok(())
        })
        .unwrap();
        assert!(changed);
        assert_eq!(left, vec![entry(1), entry(4)]);
        assert_eq!(*stripped.borrow(), [r"\\?\E:\root2@\\?\F:\moved"]);

        let (left, changed) =
            retry_pending_with(all(), locate, |_, _| Err(anyhow!("access denied"))).unwrap();
        assert_eq!(left, vec![entry(1), entry(2), entry(4)]);
        assert!(changed, "the gone one was dropped");

        let (left, changed) =
            retry_pending_with(vec![entry(1)], locate, |_, _| unreachable!()).unwrap();
        assert_eq!((left, changed), (vec![entry(1)], false));

        use AtPath::{Another, Nothing, Recorded, Unavailable};
        let at = || Located::At("p".into());
        let cases: [(AtPath, Located, bool, Disposition); 16] = [
            (Recorded, Located::Unknown, false, Disposition::StripHere),
            (
                Recorded,
                Located::VolumeAbsent,
                true,
                Disposition::StripHere,
            ),
            (Nothing, at(), false, Disposition::StripAt("p".into())),
            (Another, at(), false, Disposition::StripAt("p".into())),
            (Nothing, Located::Gone, false, Disposition::Drop),
            (Another, Located::Gone, true, Disposition::Drop),
            (Nothing, Located::Unknown, false, Disposition::Fail),
            (Another, Located::Unknown, false, Disposition::Fail),
            (Nothing, Located::VolumeAbsent, false, Disposition::Pending),
            (Another, Located::VolumeAbsent, false, Disposition::Pending),
            (
                Unavailable,
                Located::VolumeAbsent,
                false,
                Disposition::Pending,
            ),
            (Unavailable, Located::Unknown, false, Disposition::Pending),
            (
                Unavailable,
                Located::VolumeAbsent,
                true,
                Disposition::Pending,
            ),
            (Unavailable, at(), false, Disposition::StripAt("p".into())),
            (Nothing, Located::VolumeAbsent, true, Disposition::Fail),
            (Another, Located::VolumeAbsent, true, Disposition::Fail),
        ];
        for (at_path, located, network, want) in cases {
            let asked = std::cell::Cell::new(false);
            let got = disposition(
                at_path,
                || {
                    asked.set(true);
                    located.clone()
                },
                network,
            );
            assert_eq!(got, want, "{at_path:?} / {located:?} / network={network}");
            assert_eq!(
                asked.get(),
                at_path != Recorded,
                "{at_path:?}: looked up by id"
            );
        }
    }

    #[test]
    fn marker_entry_round_trips() {
        let r = MarkerRoot {
            create: false,
            file_id: FileId {
                volume_serial: 0x0123_4567_89ab_cdef,
                id128: *b"0123456789abcdef",
            },
            path: r"\\?\C:\work\a|b".to_owned(),
        };
        let s = r.encode();
        assert_eq!(s.find('|'), Some(48));
        assert_eq!(MarkerRoot::decode(&s).unwrap(), r);
        for bad in ["", "|x", "zz|x", &s[1..], &s[..49]] {
            assert!(MarkerRoot::decode(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn covering_root_is_the_longest_ancestor() {
        let roots = vec![
            r"\\?\C:\a".to_owned(),
            r"\\?\C:\a\b".to_owned(),
            r"\\?\D:\".to_owned(),
        ];
        let c = |p: &str| covering_root(&roots, p);
        assert_eq!(c(r"\\?\C:\a"), Some(r"\\?\C:\a"));
        assert_eq!(c(r"\\?\C:\a\x"), Some(r"\\?\C:\a"));
        assert_eq!(c(r"\\?\C:\a\b\x\y"), Some(r"\\?\C:\a\b"));
        assert_eq!(c(r"\\?\D:\x"), Some(r"\\?\D:\"));
        // A sibling whose name merely starts with a root's name.
        assert_eq!(c(r"\\?\C:\ab"), None);
        assert_eq!(c(r"\\?\C:\"), None);
    }

    fn marker_with(ever_enabled: bool, roots: &[&str]) -> Marker {
        Marker {
            ever_enabled,
            roots: roots
                .iter()
                .map(|p| MarkerRoot {
                    create: false,
                    file_id: FileId::from_bytes(&[0u8; 24]).unwrap(),
                    path: (*p).to_owned(),
                })
                .collect(),
            ..Default::default()
        }
    }

    /// Every store that could not be read refuses the ordinary token.
    #[test]
    fn ordinary_token_is_refused_on_any_read_failure() {
        let no_db = || -> Option<Vec<String>> { panic!("database consulted") };
        assert_eq!(
            block_reason_from(Ok(Marker::default()), no_db, |_| false),
            None
        );
        let r = block_reason_from(Err(anyhow!("access denied")), no_db, |_| false).unwrap();
        assert!(r.contains("cannot be read"), "{r}");
        let r = block_reason_from(Ok(marker_with(true, &[r"\\?\C:\a"])), no_db, |_| false).unwrap();
        assert!(r.contains("1 persistent write grant"), "{r}");
        let ever = || Ok(marker_with(true, &[]));
        assert_eq!(
            block_reason_from(ever(), || Some(Vec::new()), |_| false),
            None
        );
        let r =
            block_reason_from(ever(), || Some(vec![r"\\?\C:\b".to_owned()]), |_| false).unwrap();
        assert!(r.contains("state database records 1"), "{r}");
        let r = block_reason_from(ever(), || None, |_| false).unwrap();
        assert!(r.contains("missing or unreadable"), "{r}");
    }

    #[test]
    fn unreadable_dacl_is_not_an_absent_grant() {
        const GROUP: &str = "S-1-5-21-1-2-3-1001";
        let cap = capability_sid_from([7; 16]);
        let ace = |sid: &str, deny: bool, inherited: bool| AceView {
            deny,
            inherited,
            flags: 0x3,
            mask: 0x0013_01bf,
            sid: sid.to_owned(),
        };
        let on = |aces: Vec<AceView>| unrecorded_grant_on(Ok(aces), Some(GROUP)).unwrap();
        assert!(unrecorded_grant_on(Err(anyhow!("access denied")), Some(GROUP)).is_err());
        assert_eq!(on(vec![]), UnrecordedGrant::None);
        assert_eq!(
            on(vec![
                ace("S-1-5-32-545", false, true),
                ace(GROUP, true, false)
            ]),
            UnrecordedGrant::None
        );
        assert_eq!(on(vec![ace(GROUP, false, false)]), UnrecordedGrant::Own);
        assert_eq!(on(vec![ace(&cap, false, false)]), UnrecordedGrant::Own);
        assert_eq!(
            on(vec![ace(GROUP, false, false), ace(&cap, false, true)]),
            UnrecordedGrant::Inherited
        );
        // Without an install record only a capability SID can be told apart.
        assert_eq!(
            unrecorded_grant_on(Ok(vec![ace(GROUP, false, false)]), None).unwrap(),
            UnrecordedGrant::None
        );
        assert_eq!(
            unrecorded_grant_on(Ok(vec![ace(&cap, false, true)]), None).unwrap(),
            UnrecordedGrant::Inherited
        );
    }
}

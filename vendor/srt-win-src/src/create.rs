//! A creation grant lasts until the last holder leaves. Its baseline
//! belongs to the first grant, never to a second holder or a retry.
use crate::acl::{self, DaclTarget, Mask};
use crate::path_id::{self, FileId};
use crate::persist::{self, Forgot, Ids};
use crate::{profile, state_db};
use anyhow::{Context, Result, anyhow, bail};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashSet;
use std::os::windows::fs::MetadataExt;
use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
use windows::Win32::Storage::FileSystem::WRITE_OWNER;

const EDIT: u32 = Mask::OWNER_IMPLICIT.bits();

struct Root {
    id: FileId,
    cap: String,
    sandbox: String,
    group: String,
    // Which of create_aces we added, excluding pre-existing entries.
    added: u32,
}

fn load(conn: &Connection, path: &str) -> Result<Option<Root>> {
    let mut stmt = conn.prepare("SELECT file_id, capability_sid, sandbox_sid, group_sid, added FROM create_roots WHERE canonical_path=?")?;
    let mut rows = stmt.query([path])?;
    let Some(r) = rows.next()? else {
        return Ok(None);
    };
    Ok(Some(Root {
        id: FileId::from_bytes(&r.get::<_, Vec<u8>>(0)?)?,
        cap: r.get(1)?,
        sandbox: r.get(2)?,
        group: r.get(3)?,
        added: r.get(4)?,
    }))
}

pub(crate) fn paths(conn: &Connection) -> Result<Vec<String>> {
    let mut stmt =
        conn.prepare("SELECT canonical_path FROM create_roots ORDER BY canonical_path")?;
    Ok(stmt
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

pub(crate) fn recorded(conn: &Connection, path: &str) -> Result<bool> {
    Ok(load(conn, path)?.is_some())
}

pub(crate) fn capability(conn: &Connection, path: &str) -> Result<Option<(FileId, String)>> {
    // A read-only open can precede the first schema extension on upgrade.
    if !conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='create_roots')",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(None);
    }
    Ok(load(conn, path)?.map(|r| (r.id, r.cap)))
}

fn held(conn: &Connection, path: &str) -> Result<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM ace_holders WHERE kind='kept_root' AND canonical_path=? LIMIT 1",
            [path],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct Pending {
    pub path: String,
    pub reason: String,
}

/// Report dead holders even before another command reaps their rows.
/// Status reads the current schema without performing cleanup.
pub(crate) fn pending(marker: &persist::Marker) -> Result<Vec<Pending>> {
    let roots: Vec<_> = marker
        .roots
        .iter()
        .filter(|r| r.create)
        .map(|r| &r.path)
        .collect();
    if roots.is_empty() {
        return Ok(Vec::new());
    }
    let conn = state_db::open_db_ro()?.context("missing session database")?;
    pending_in(&conn, &roots, state_db::alive_by_one_snapshot()?)
}

pub(crate) fn pending_in(
    conn: &Connection,
    roots: &[&String],
    alive: impl Fn(u32, i64) -> bool,
) -> Result<Vec<Pending>> {
    let mut stmt = conn.prepare("SELECT canonical_path,pid,process_create_time FROM ace_holders JOIN brokers USING(pid) WHERE kind='kept_root'")?;
    let mut rows = stmt.query([])?;
    let mut live = HashSet::<String>::new();
    while let Some(r) = rows.next()? {
        let pid: i64 = r.get(1)?;
        if pid > 0 && alive(pid as u32, r.get(2)?) {
            live.insert(r.get(0)?);
        }
    }
    let mut failure = conn
        .prepare("SELECT reason FROM create_cleanup_errors WHERE root=?")
        .context("invalid session database schema for create_cleanup_errors")?;
    let mut out = Vec::new();
    for &path in roots {
        if live.contains(path) {
            continue;
        }
        let reason = if !recorded(conn, path)? {
            "missing allowCreate snapshot; will not walk existing children".to_owned()
        } else {
            failure
                .query_row([path], |r| r.get(0))
                .optional()?
                .unwrap_or_else(|| "no live holder; cleanup has not completed".to_owned())
        };
        out.push(Pending {
            path: path.clone(),
            reason,
        });
    }
    Ok(out)
}

pub fn canonical_roots(paths: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for path in paths {
        let (p, dir) =
            path_id::canonicalize_path(path).map_err(|e| anyhow!("allowCreate '{path}': {e}"))?;
        if !dir {
            bail!("allowCreate requires a directory: '{p}'");
        }
        if !out.contains(&p) {
            out.push(p);
        }
    }
    Ok(out)
}

/// Only a session that actually holds this disposable root may request
/// its capability. A path alone must not be enough to adopt a live grant.
pub(crate) fn check_holder(conn: &Connection, path: &str, holder: Option<u32>) -> Result<()> {
    // A read-only lookup may precede the first upgrade of the session DB.
    if !conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='private_temp_roots')",
        [],
        |r| r.get::<_, bool>(0),
    )? || !is_private(conn, path)?
    {
        return Ok(());
    }
    let pid = holder.context("allowPrivateTemp requires --held-by")?;
    let birth: Option<i64> = conn
        .query_row(
            "SELECT process_create_time FROM brokers JOIN ace_holders USING(pid)
         WHERE pid=? AND kind='kept_root' AND canonical_path=?",
            params![pid, path],
            |r| r.get(0),
        )
        .optional()?;
    if birth != Some(state_db::pid_create_time(pid)?) {
        bail!("session does not hold allowPrivateTemp '{path}'");
    }
    Ok(())
}

pub fn private_roots(paths: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for path in paths {
        let (p, dir) = path_id::canonicalize_path(path)
            .map_err(|e| anyhow!("allowPrivateTemp '{path}': {e}"))?;
        if !dir
            || !path_id::is_drive_path(&p)
            || path_id::on_network_drive(&p)
            || std::fs::symlink_metadata(path)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0
                != 0
        {
            bail!(
                "allowPrivateTemp requires an existing local directory without redirection: '{path}'"
            );
        }
        out.push(p);
    }
    Ok(out)
}

fn overlaps(a: &str, b: &str) -> bool {
    use std::path::Path;
    let (a, b) = (a.to_lowercase(), b.to_lowercase());
    Path::new(&a).starts_with(&b) || Path::new(&b).starts_with(&a)
}

fn is_private(conn: &Connection, path: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM private_temp_roots WHERE canonical_path=?)",
        [path],
        |r| r.get(0),
    )?)
}

pub fn check_private(
    db: &state_db::Locked,
    temps: &[String],
    create: &[String],
    write: &[String],
    denies: &[(String, acl::SbAce)],
) -> Result<()> {
    let conn = db.conn();
    let mut stmt = conn.prepare("SELECT canonical_path FROM private_temp_roots")?;
    for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
        let p = row?;
        if create
            .iter()
            .chain(write)
            .chain(temps)
            .any(|other| overlaps(&p, other))
        {
            bail!("allowPrivateTemp '{p}' is still recorded; release or forget it first");
        }
    }
    if temps.is_empty() {
        return Ok(());
    }
    let mut taken = persist::kept_roots(conn)?;
    taken.extend(paths(conn)?);
    for (i, p) in temps.iter().enumerate() {
        if create
            .iter()
            .chain(write)
            .chain(&temps[..i])
            .chain(&taken)
            .any(|other| overlaps(p, other))
            || denies.iter().any(|(other, _)| overlaps(p, other))
        {
            bail!("allowPrivateTemp must be separate from other roots and denies: '{p}'");
        }
        persist::check_write_dac(p, "allowPrivateTemp")?;
        let (h, _) = profile::open_create_object(p, EDIT, true)?;
        if !profile::create_listing(h.raw())?.is_empty() {
            bail!("allowPrivateTemp requires an empty directory: '{p}'");
        }
    }
    Ok(())
}

pub fn grant_private(db: &state_db::Locked, ids: &Ids, paths: &[String]) -> Result<()> {
    for path in paths {
        let conn = db.conn();
        let group = ids.group_sid.as_deref().context("missing sandbox group")?;
        let sandbox = ids
            .sandbox_user_sid
            .as_deref()
            .context("missing sandbox account")?;
        let (h, id) = profile::open_temp_root(path)?;
        if !crate::private_temp::host_owned(h.raw(), &ids.real_user_sid)?
            || !profile::create_listing(h.raw())?.is_empty()
        {
            bail!("allowPrivateTemp requires an empty host-owned directory: '{path}'");
        }
        let cap = persist::new_capability_sid()?;
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO create_roots(canonical_path,file_id,capability_sid,sandbox_sid,group_sid,added)
             VALUES (?,?,?,?,?,0)",
            params![path, id.as_bytes().as_slice(), cap, sandbox, group],
        )?;
        tx.execute("INSERT INTO private_temp_roots VALUES (?)", [path])?;
        tx.commit()?;
        persist::marker_set_group_sid(group)?;
        persist::marker_add(path, id, true)?;
        acl::set_temp_root(h.raw(), &ids.real_user_sid, Some((group, &cap)))?;
    }
    Ok(())
}

pub fn preflight(db: &state_db::Locked, create: &[String], write: &[String]) -> Result<()> {
    use std::path::Path;
    let conn = db.conn();
    let marker = persist::read_marker()?;
    // Canonical names include the volume. Compare path components so
    // C:\work and C:\work-old remain independent.
    let requested: Vec<_> = create
        .iter()
        .chain(write)
        .map(|p| p.to_lowercase())
        .collect();
    let mut pending = paths(conn)?;
    for r in marker.roots.iter().filter(|r| r.create) {
        // A lost snapshot must still block an overlapping grant.
        if !pending.contains(&r.path) {
            pending.push(r.path.clone());
        }
    }
    pending.retain(|root| {
        let key = root.to_lowercase();
        requested
            .iter()
            .any(|p| Path::new(p).starts_with(&key) || Path::new(&key).starts_with(p))
    });
    retry_roots(conn, pending)?;
    for p in write {
        if create.contains(p) || recorded(conn, p)? {
            bail!("allowCreate and allowWrite cannot share '{p}'");
        }
    }
    for p in create {
        if marker.roots.iter().any(|r| !r.create && r.path == *p)
            || conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM persistent_roots WHERE canonical_path=?)",
                [p],
                |r| r.get::<_, bool>(0),
            )?
        {
            bail!("allowWrite is still recorded on '{p}': forget it before allowCreate");
        }
    }
    Ok(())
}

pub fn grant(db: &state_db::Locked, ids: &Ids, paths: &[String]) -> Result<()> {
    for path in paths {
        grant_one(db.conn(), ids, path).with_context(|| format!("allowCreate '{path}'"))?;
    }
    Ok(())
}

pub(crate) fn grant_one(conn: &Connection, ids: &Ids, path: &str) -> Result<()> {
    let group = ids.group_sid.as_deref().context("missing sandbox group")?;
    let sandbox = ids
        .sandbox_user_sid
        .as_deref()
        .context("missing sandbox account")?;
    let (h, id) = profile::open_create_object(path, EDIT, true)?;
    let aces = acl::stored_aces(h.raw(), path)?;
    if let Some(root) = load(conn, path)? {
        if root.id != id
            || root.group != group
            || root.sandbox != sandbox
            || !acl::create_aces(group, &root.cap, &ids.real_user_sid)
                .iter()
                .all(|a| aces.contains(a))
        {
            bail!("grant changed while held");
        }
        return Ok(());
    }
    if acl::allows_more_than_read(&aces, sandbox) {
        bail!("sandbox account already has write access");
    }
    let cap = persist::new_capability_sid()?;
    let entries = acl::create_aces(group, &cap, &ids.real_user_sid);
    let mut added = 0u32;
    let mut new = Vec::new();
    for (i, a) in entries.into_iter().enumerate() {
        if !aces.contains(&a) {
            added |= 1 << i;
            new.push(a);
        }
    }
    let children = profile::create_listing(h.raw())?;
    let tx = conn.unchecked_transaction()?;
    tx.execute("INSERT INTO create_roots(canonical_path,file_id,capability_sid,sandbox_sid,group_sid,added) VALUES (?,?,?,?,?,?)",
        params![path,id.as_bytes().as_slice(),cap,sandbox,group,added])?;
    {
        let mut insert =
            tx.prepare("INSERT INTO create_children(root,name,file_id) VALUES (?,?,?)")?;
        for (name, file, _) in children {
            insert.execute(params![path, name, file])?;
        }
    }
    tx.commit()?;
    persist::marker_set_group_sid(group)?;
    persist::marker_add(path, id, true)?;
    acl::edit_create_root(h.raw(), path, &new, true)
}

fn clean_new(conn: &Connection, path: &str, root: &Root, real: &str) -> Result<()> {
    let (h, id) = profile::open_create_object(path, EDIT, true).or_else(|e| {
        if profile::is_access_denied(&e) {
            persist::check_write_dac(path, "allowCreate")?;
        }
        Err(e)
    })?;
    if id != root.id {
        bail!("directory identity changed");
    }
    let mut stmt = conn.prepare("SELECT file_id FROM create_children WHERE root=?")?;
    let old: HashSet<i64> = stmt
        .query_map([path], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut work = Vec::new();
    let mut enqueue = |dir: &str, handle| -> Result<()> {
        for (name, file, directory) in profile::create_listing(handle)? {
            if !old.contains(&file) {
                work.push((
                    format!(r"{}\{}", dir.trim_end_matches('\\'), name),
                    file,
                    directory,
                ));
            }
        }
        Ok(())
    };
    enqueue(path, h.raw())?;
    while let Some((p, file, dir)) = work.pop() {
        let mut clean = || -> Result<()> {
            let (obj, cur) = profile::open_create_object(&p, Mask::READ_CONTROL.bits(), dir)?;
            if cur.volume_serial != id.volume_serial || cur.id128[..8] != file.to_le_bytes() {
                bail!("object changed during cleanup");
            }
            if dir {
                for (name, f, d) in profile::create_listing(obj.raw())? {
                    if !old.contains(&f) {
                        work.push((format!(r"{p}\{name}"), f, d));
                    }
                }
            }
            let owner = acl::handle_owner(obj.raw())?;
            let ours = owner == root.sandbox;
            if !ours
                && !acl::read_aces_at(DaclTarget::Handle(obj.raw(), &p))?
                    .iter()
                    .any(|a| a.sid == root.sandbox)
            {
                return Ok(());
            }
            let (write, check) = profile::open_create_object(
                &p,
                EDIT | if ours { WRITE_OWNER.0 } else { 0 },
                false,
            )?;
            if cur != check {
                bail!("object changed before ownership transfer");
            }
            acl::clean_created(write.raw(), &p, &root.sandbox, real)
        };
        clean().with_context(|| format!("remaining path '{p}'"))?;
    }
    let added: Vec<_> = acl::create_aces(&root.group, &root.cap, real)
        .into_iter()
        .enumerate()
        .filter_map(|(i, a)| (root.added & (1 << i) != 0).then_some(a))
        .collect();
    acl::edit_create_root(h.raw(), path, &added, false)
}

pub(crate) fn forget(conn: &Connection, path: &str) -> Result<Forgot> {
    if held(conn, path)? {
        let scope = if is_private(conn, path)? {
            "allowPrivateTemp"
        } else {
            "allowCreate"
        };
        bail!("{scope} '{path}' still has a holder");
    }
    let result = forget_unheld(conn, path);
    if let Err(e) = &result {
        // Keep the original error (including its exit code) if recording
        // the diagnostic fails. A successful retry deletes it by cascade.
        if let Err(save) = conn.execute(
            "INSERT OR REPLACE INTO create_cleanup_errors(root,reason)
             SELECT canonical_path, ? FROM create_roots WHERE canonical_path=?",
            params![format!("{e:#}"), path],
        ) {
            diagnostic!("srt-win: cannot record cleanup failure for '{path}': {save}");
        }
    }
    result
}

#[derive(Debug)]
pub(crate) struct CleanupAccessDenied(&'static str);

impl std::fmt::Display for CleanupAccessDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "access denied during {} cleanup", self.0)
    }
}

fn forget_unheld(conn: &Connection, path: &str) -> Result<Forgot> {
    let root = load(conn, path)?
        .context("missing allowCreate snapshot; will not walk existing children")?;
    // A removed directory cannot leave an entry on its old object.
    // A rename, an unreadable object or an offline disk is not proof.
    let gone = path_id::is_drive_path(path)
        && !path_id::on_network_drive(path)
        && path_id::capture_file_id(path).is_err_and(|e| path_id::is_not_found(&e))
        && matches!(
            path_id::locate_by_file_id_local(&root.id),
            path_id::Located::Gone
        );
    if !gone {
        let real = crate::sid::current_user_sid()?;
        let private = is_private(conn, path)?;
        let scope = if private {
            "allowPrivateTemp"
        } else {
            "allowCreate"
        };
        if private {
            crate::private_temp::clean(path, root.id, &root.cap, &root.sandbox, &real)
        } else {
            clean_new(conn, path, &root, &real)
        }
        .map_err(|e| {
            if profile::is_access_denied(&e) {
                e.context(CleanupAccessDenied(scope))
            } else {
                e
            }
        })
        .with_context(|| format!("{scope} cleanup '{path}'"))?;
    }
    persist::marker_remove(path)?;
    conn.execute("DELETE FROM create_roots WHERE canonical_path=?", [path])?;
    persist::marker_clear_ever_if_unused(conn)?;
    Ok(if gone {
        Forgot::Absent
    } else {
        Forgot::Removed
    })
}

pub(crate) fn retry_unheld(conn: &Connection) -> Result<()> {
    retry_roots(conn, paths(conn)?)
}

pub(crate) fn retry_roots(conn: &Connection, roots: Vec<String>) -> Result<()> {
    let mut failures = Vec::new();
    let mut report = persist::WriteDacDenied::default();
    let mut access_denied = None;
    let mut scope = "allowCreate";
    for p in roots {
        if !held(conn, &p)?
            && let Err(e) = forget(conn, &p)
        {
            if is_private(conn, &p)? {
                scope = "allowPrivateTemp";
            }
            failures.push(format!("'{p}': {e:#}"));
            if let Some(denial) = e.downcast_ref::<CleanupAccessDenied>() {
                access_denied = Some(denial.0);
            }
            report.collect(e);
        }
    }
    if !failures.is_empty() {
        let error = anyhow!("{scope} cleanup pending: {}", failures.join(", "));
        if !report.denials.is_empty() {
            return Err(error.context(report));
        }
        if let Some(scope) = access_denied {
            return Err(error.context(CleanupAccessDenied(scope)));
        }
        return Err(error);
    }
    Ok(())
}

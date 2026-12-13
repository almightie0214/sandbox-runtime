//! A creation grant lasts until the last holder leaves. Its baseline
//! belongs to the first grant, never to a second holder or a retry.
use crate::acl::{self, DaclTarget, Mask};
use crate::path_id::{self, FileId};
use crate::persist::{self, Forgot, Ids};
use crate::{profile, state_db};
use anyhow::{Context, Result, anyhow, bail};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashSet;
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

/// Report dead holders even before another command has reaped their rows.
pub(crate) fn pending(marker: &persist::Marker) -> Vec<String> {
    let roots: Vec<_> = marker
        .roots
        .iter()
        .filter(|r| r.create)
        .map(|r| r.path.clone())
        .collect();
    if roots.is_empty() {
        return roots;
    }
    let active = || -> Result<HashSet<String>> {
        let conn = state_db::open_db_ro()?.context("missing session database")?;
        let alive = state_db::alive_by_one_snapshot()?;
        let mut stmt = conn.prepare("SELECT canonical_path,pid,process_create_time FROM ace_holders JOIN brokers USING(pid) WHERE kind='kept_root'")?;
        let mut rows = stmt.query([])?;
        let mut live = HashSet::new();
        while let Some(r) = rows.next()? {
            let pid: i64 = r.get(1)?;
            if pid > 0 && alive(pid as u32, r.get(2)?) {
                live.insert(r.get(0)?);
            }
        }
        Ok(live)
    };
    let live = active().unwrap_or_default();
    roots.into_iter().filter(|p| !live.contains(p)).collect()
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

pub fn preflight(db: &state_db::Locked, create: &[String], write: &[String]) -> Result<()> {
    let conn = db.conn();
    let marker = persist::read_marker()?;
    for r in marker.roots.iter().filter(|r| r.create) {
        if !held(conn, &r.path)? {
            bail!(
                "allowCreate cleanup pending on '{}': retry acl forget --all",
                r.path
            );
        }
    }
    for p in write {
        if create.contains(p) || recorded(conn, p)? {
            bail!("allowCreate and allowWrite cannot share '{p}'");
        }
    }
    for p in create {
        persist::check_write_dac(p)?;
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
    let aces = acl::read_aces_at(DaclTarget::Handle(h.raw(), path))?;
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
    let (h, id) = profile::open_create_object(path, EDIT, true)?;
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
        bail!("allowCreate '{path}' still has a holder");
    }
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
        clean_new(conn, path, &root, &crate::sid::current_user_sid()?)
            .with_context(|| format!("allowCreate cleanup '{path}'"))?;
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
    let mut failures = Vec::new();
    for p in paths(conn)? {
        if !held(conn, &p)?
            && let Err(e) = forget(conn, &p)
        {
            failures.push(format!("'{p}': {e:#}"));
        }
    }
    if !failures.is_empty() {
        bail!("allowCreate cleanup pending: {}", failures.join(", "));
    }
    Ok(())
}

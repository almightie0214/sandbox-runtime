//! Cleanup is authorized by the private ledger row and the original
//! host-owned root object. Never resolve a descendant by absolute name.
use crate::{
    acl::{self, Mask},
    install,
    path_id::FileId,
    profile, sid, token,
    util::{OwnedHandle, OwnedSd, pcwstr, scrub_wstr, wstr},
};
use anyhow::{Context, Result, bail};
use windows::Win32::{Foundation::HANDLE, Security::*, Storage::FileSystem::*};

struct Revert;
impl Drop for Revert {
    fn drop(&mut self) {
        if unsafe { RevertToSelf() }.is_err() {
            std::process::abort();
        }
    }
}

// Use the already provisioned account only on this thread and only
// for relative file operations. Never run a command as this token.
fn as_owner(sandbox: &str) -> Result<Revert> {
    let cred = install::read_cred()?;
    let mut pw = wstr(&cred.pw);
    let mut h = HANDLE::default();
    let result = unsafe {
        LogonUserW(
            pcwstr(&wstr(&cred.user)),
            pcwstr(&wstr(".")),
            pcwstr(&pw),
            LOGON32_LOGON_INTERACTIVE,
            LOGON32_PROVIDER_DEFAULT,
            &mut h,
        )
    };
    scrub_wstr(&mut pw);
    result.context("log on for private directory cleanup")?;
    let token = OwnedHandle(h);
    if token::token_user_sid(token.raw())? != sandbox {
        bail!("sandbox account changed");
    }
    unsafe { ImpersonateLoggedOnUser(token.raw()) }?;
    Ok(Revert)
}

// An elevated token can default to Administrators. Group membership alone
// never authorizes a root owned by that group.
fn is_host_owner(owner: &str, real: &str, token_owner: &str) -> bool {
    owner == real || owner == token_owner
}

pub(crate) fn host_owned(root: HANDLE, real: &str) -> Result<bool> {
    let owner = acl::handle_owner(root)?;
    Ok(is_host_owner(&owner, real, &sid::current_owner_sid()?))
}

pub(crate) fn clean(
    path: &str,
    expected: FileId,
    cap: &str,
    sandbox: &str,
    real: &str,
) -> Result<()> {
    let (root, id) = profile::open_temp_root(path)?;
    if id != expected || !host_owned(root.raw(), real)? {
        bail!("temporary root identity or owner changed");
    }
    let entries = profile::create_listing(root.raw())?;
    if !acl::stored_aces(root.raw(), path)?
        .iter()
        .any(|a| a.sid == cap && !a.inherited && !a.deny)
    {
        // Crash before grant or after removal. Never delete on a missing witness.
        if !entries.is_empty() {
            bail!("temporary grant missing on nonempty root");
        }
        return Ok(());
    }
    if !entries.is_empty() {
        let _guard = as_owner(sandbox)?;
        let sd = OwnedSd::from_sddl(&format!("D:P(A;;FA;;;{sandbox})"))?;
        // Retain every ancestor handle until postorder removal, without
        // recursion on the process stack or FILE_SHARE_DELETE on children.
        let mut stack = vec![(root.raw(), None, entries.into_iter())];
        while let Some((parent, _, children)) = stack.last_mut() {
            if let Some((name, file, dir)) = children.next() {
                let (child, descend) = open_child(*parent, &name, file, dir, sandbox, &sd)
                    .with_context(|| format!("temporary entry '{name}'"))?;
                let next = if descend {
                    profile::create_listing(child.raw())?
                } else {
                    vec![]
                };
                stack.push((child.raw(), Some(child), next.into_iter()));
            } else if let Some((_, Some(child), _)) = stack.pop() {
                let disposition = FILE_DISPOSITION_INFO_EX {
                    Flags: FILE_DISPOSITION_INFO_EX_FLAGS(
                        FILE_DISPOSITION_FLAG_DELETE.0
                            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0
                            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE.0,
                    ),
                };
                unsafe {
                    SetFileInformationByHandle(
                        child.raw(),
                        FileDispositionInfoEx,
                        (&disposition as *const FILE_DISPOSITION_INFO_EX).cast(),
                        size_of_val(&disposition) as u32,
                    )
                }
                .context("delete temporary entry")?;
            }
        }
    }
    if !profile::create_listing(root.raw())?.is_empty() {
        bail!("temporary directory changed during cleanup");
    }
    acl::set_temp_root(root.raw(), real, None)
}

fn open_child(
    parent: HANDLE,
    name: &str,
    file: i64,
    dir: bool,
    sandbox: &str,
    sd: &OwnedSd,
) -> Result<(OwnedHandle, bool)> {
    let access = DELETE.0 | FILE_READ_ATTRIBUTES.0 | if dir { FILE_LIST_DIRECTORY.0 } else { 0 };
    let open = || profile::open_temp_child(parent, name, access, false);
    let child = match open() {
        Ok(h) => h,
        Err(e) if profile::is_access_denied(&e) => {
            // An owner can usually repair even an empty protected ACL.
            // Never change permissions on a shared file or reparse target.
            let h = profile::open_temp_child(parent, name, Mask::OWNER_IMPLICIT.bits(), true)?;
            // FileStandardInfo needs no FILE_READ_ATTRIBUTES, which
            // the very DACL being repaired may withhold. The handle
            // pins this link and was opened with OPEN_REPARSE_POINT.
            let mut info = FILE_STANDARD_INFO::default();
            unsafe {
                GetFileInformationByHandleEx(
                    h.raw(),
                    FileStandardInfo,
                    (&mut info as *mut FILE_STANDARD_INFO).cast(),
                    size_of_val(&info) as u32,
                )
            }
            .context("check link count")?;
            if info.NumberOfLinks != 1 || acl::handle_owner(h.raw())? != sandbox {
                bail!("refusing to repair a shared or foreign object");
            }
            unsafe { SetKernelObjectSecurity(h.raw(), DACL_SECURITY_INFORMATION, sd.ptr) }
                .context("repair temporary DACL")?;
            drop(h);
            open()?
        }
        Err(e) => return Err(e),
    };
    let attrs = inspect(child.raw(), file)?.dwFileAttributes;
    let descend =
        attrs & FILE_ATTRIBUTE_DIRECTORY.0 != 0 && attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0;
    Ok((child, descend))
}

fn inspect(h: HANDLE, file: i64) -> Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(h, &mut info) }?;
    if ((info.nFileIndexHigh as u64) << 32 | info.nFileIndexLow as u64) != file as u64 {
        bail!("temporary object changed");
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::is_host_owner;
    use crate::acl::{SID_BUILTIN_ADMINS, SID_SYSTEM};

    const REAL: &str = "S-1-5-21-1-2-3-1001";
    const SANDBOX: &str = "S-1-5-21-1-2-3-1002";
    const FOREIGN: &str = "S-1-5-21-1-2-3-1003";

    #[test]
    fn unelevated_host_owner_is_only_the_user() {
        assert!(is_host_owner(REAL, REAL, REAL));
        for owner in [SID_BUILTIN_ADMINS, SID_SYSTEM, SANDBOX, FOREIGN] {
            assert!(!is_host_owner(owner, REAL, REAL), "{owner}");
        }
    }

    #[test]
    fn elevated_host_owner_accepts_the_user_and_token_owner() {
        assert!(is_host_owner(REAL, REAL, SID_BUILTIN_ADMINS));
        assert!(is_host_owner(SID_BUILTIN_ADMINS, REAL, SID_BUILTIN_ADMINS));
        for owner in [SID_SYSTEM, SANDBOX, FOREIGN] {
            assert!(!is_host_owner(owner, REAL, SID_BUILTIN_ADMINS), "{owner}");
        }
    }
}

//! Run explicitly with SRT_PRIVATE_TEMP_PYTHON pointing to a sandbox-readable
//! Python 3.12.16. Uses the installed account, never provisions it.
#![cfg(windows)]

use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

#[test]
#[ignore = "requires an installed Windows sandbox and SRT_PRIVATE_TEMP_PYTHON"]
fn private_temp_python_and_crash_recovery() {
    let py = std::env::var_os("SRT_PRIVATE_TEMP_PYTHON").unwrap();
    let exe = std::env::var_os("SRT_PRIVATE_TEMP_EXE")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_srt-win").into());
    let get = |args: &[&str]| -> Value {
        let out = Command::new(&exe).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let user = get(&["user", "status"]);
    let sid = user["marker_user_sid"].as_str().unwrap();
    let loopback = get(&["wfp", "status"])["allow_loopback"].as_bool().unwrap();
    let base = std::env::temp_dir().join(srt_win::persist::new_capability_sid().unwrap());
    let [a, b, w, outside] = ["a", "b", "write", "outside"].map(|s| base.join(s));
    fs::create_dir(&base).unwrap();
    for d in [&a, &b, &w, &outside] {
        fs::create_dir(d).unwrap();
    }
    fs::write(outside.join("keep"), b"safe").unwrap();
    let first = std::process::id().to_string();
    let mut other = Command::new(&py)
        .args(["-I", "-B", "-c", "import sys; sys.stdin.read()"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let second = other.id().to_string();
    let acl = |op: &str, pid: &str| {
        let mut cmd = Command::new(&exe);
        cmd.args(["acl", op, "--holder-pid", pid, "--sandbox-user-sid", sid]);
        cmd
    };
    for (pid, grant) in [
        (&first, json!({"privateTemp":[a],"write":[w]})),
        (&second, json!({"privateTemp":[b]})),
    ] {
        let mut child = acl("grant", pid)
            .arg("--persistent")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(grant.to_string().as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }
    let run = |pid: &str, root: &PathBuf, code: &str| {
        let mut cmd = Command::new(&exe);
        cmd.args([
            "exec",
            "--write-restricted-token",
            "--held-by",
            pid,
            "--write-root",
        ])
        .arg(root);
        if loopback {
            cmd.arg("--allow-loopback");
        }
        cmd.arg("--")
            .arg(&py)
            .args(["-I", "-B", "-c", code])
            .args([&a, &b, &w, &outside])
            .status()
            .unwrap()
            .code()
    };
    let preamble = r#"
import ctypes as c, os, pathlib, sys, tempfile, subprocess
assert sys.version_info[:3] == (3,12,16)
a,b,w,outside=map(pathlib.Path,sys.argv[1:])
def denied(fn):
    try: fn()
    except PermissionError: return
    raise AssertionError('unexpected access')
def denied_open(path,mask=0x40000):
    k=c.windll.kernel32
    assert k.CreateFileW(str(path),mask,7,None,3,0x02000000,None)==-1
    assert k.GetLastError()==5
"#;
    let test = |pid: &str, root: &PathBuf, code: &str, expected| {
        assert_eq!(
            run(pid, root, &format!("{preamble}\n{code}")),
            Some(expected)
        );
    };
    test(
        &first,
        &w,
        r#"
denied(lambda:os.mkdir(w/'private',0o700))
(w/'ordinary').mkdir()
denied_open(w/'ordinary')
"#,
        0,
    );
    test(
        &first,
        &a,
        r#"
denied_open(a)
p=a/'created'
os.mkdir(p,0o700)
(p/'file').write_bytes(b'x')
(p/'file').unlink()
p.rmdir()
with tempfile.TemporaryDirectory(dir=a) as tmp:
    (pathlib.Path(tmp)/'file').write_bytes(b'x')
assert not os.path.exists(tmp)
(a/'normal').write_bytes(b'x')
os.mkdir(a/'left',0o700)
(a/'left'/'file').write_bytes(b'x')
(a/'changed').mkdir()
(a/'changed'/'file').write_bytes(b'x')
sd=c.c_void_p()
api=c.windll.advapi32
assert api.ConvertStringSecurityDescriptorToSecurityDescriptorW('D:P(A;;FA;;;SY)',1,c.byref(sd),None)
for path in (a/'changed'/'file',a/'changed'):
    assert api.SetFileSecurityW(str(path),0x80000004,sd)
subprocess.run([os.environ['SystemRoot']+r'\System32\cmd.exe','/d','/c','mklink','/j',a/'junction',outside],check=True)
assert os.path.isjunction(a/'junction')
c.windll.kernel32.TerminateProcess(c.c_void_p(-1),42)
raise AssertionError('termination failed')
"#,
        42,
    );
    // Python's Windows 0o700 grants Administrators full access. Leave the
    // child intact for the second session when that group is enabled.
    let admins = srt_win::sid::LocalPsid::from_string(srt_win::acl::SID_BUILTIN_ADMINS).unwrap();
    let mut is_admin = windows::core::BOOL::default();
    unsafe {
        windows::Win32::Security::CheckTokenMembership(None, admins.as_psid(), &mut is_admin)
            .unwrap();
    }
    if is_admin.as_bool() {
        assert_eq!(fs::read(a.join("left/file")).unwrap(), b"x");
    } else {
        assert_eq!(
            fs::remove_dir_all(a.join("left")).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }
    assert_ne!(run(&second, &a, "pass"), Some(0));
    test(
        &second,
        &b,
        r#"
denied_open(a,0x80000000) # GENERIC_READ
denied_open(a,0x20000) # READ_CONTROL
denied(lambda:os.listdir(a))
denied(lambda:os.mkdir(a/'intruder'))
denied(lambda:(a/'normal').write_bytes(b'y'))
# Shared account + traverse bypass: a known protected child is NOT isolated.
assert (a/'left'/'file').read_bytes()==b'x'
(a/'left'/'file').write_bytes(b'y')
os.mkdir(b/'abandoned',0o700)
(b/'abandoned'/'file').write_bytes(b'x')
"#,
        0,
    );
    assert!(acl("release", &first).status().unwrap().success());
    fs::remove_dir(&a).unwrap();
    assert_eq!(fs::read(outside.join("keep")).unwrap(), b"safe");
    // A sharing violation must retain the ledger, even for a dead holder.
    use std::os::windows::fs::OpenOptionsExt;
    let locked = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(0)
        .open(b.join("locked"))
        .unwrap();
    other.kill().unwrap();
    other.wait().unwrap();
    assert!(
        !Command::new(&exe)
            .args(["acl", "forget"])
            .arg(&b)
            .status()
            .unwrap()
            .success()
    );
    let pending = get(&["user", "status"]);
    assert!(
        pending["persistent_grants"]["create_pending"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["path"].as_str().unwrap().ends_with(b.to_str().unwrap()))
    );
    drop(locked);
    assert!(
        Command::new(&exe)
            .args(["acl", "forget"])
            .args([&b, &w])
            .status()
            .unwrap()
            .success()
    );
    fs::remove_dir(&b).unwrap();
    fs::remove_dir_all(base).unwrap();
}

#![cfg(windows)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use std::{fs, io::Write, path::PathBuf};

#[test]
fn an_acl_command_waiting_for_input_stops_without_progress() {
    // Leave stdin open. No ACL or session store is touched before EOF.
    let mut child = Command::new(env!("CARGO_BIN_EXE_srt-win"))
        .args([
            "acl",
            "stamp",
            "--holder-pid",
            "1",
            "--sandbox-user-sid",
            "S-1-5-32-546",
            "--idle-timeout-ms",
            "100",
        ])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(5) {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("idle permission command did not stop");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let result = child.wait_with_output().unwrap();
    let error = String::from_utf8_lossy(&result.stderr);
    assert_eq!(result.status.code(), Some(28), "{error}");
    assert!(
        error.contains("no permission I/O progress for 100ms"),
        "{error}"
    );
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn propagation_and_a_waiting_command_outlive_the_idle_limit() {
    let scratch =
        Scratch(std::env::temp_dir().join(srt_win::persist::new_capability_sid().unwrap()));
    let root = scratch.0.join("parent").join("blocked");
    fs::create_dir_all(&root).unwrap();
    for i in 0..20 {
        let sub = root.join(i.to_string());
        fs::create_dir(&sub).unwrap();
        for j in 0..1000 {
            fs::File::create(sub.join(j.to_string())).unwrap();
        }
    }
    let command = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_srt-win"));
        cmd.env("LOCALAPPDATA", &scratch.0).arg("acl");
        cmd
    };
    let sid = "S-1-5-21-8-4-1-1002";
    let leaf = root.join("19").join("999");
    let before = srt_win::acl::read_aces(leaf.to_str().unwrap()).unwrap();
    for action in ["stamp", "restore"] {
        let start = Instant::now();
        let mut child = command()
            .args([
                action,
                "--holder-pid",
                &std::process::id().to_string(),
                "--sandbox-user-sid",
                sid,
                "--idle-timeout-ms",
                "120",
            ])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        if action == "stamp" {
            let body = serde_json::json!({"denyWrite": [root]});
            child
                .stdin
                .take()
                .unwrap()
                .write_all(body.to_string().as_bytes())
                .unwrap();
        }
        // Observe propagation without assuming the root is written first.
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::Threading::{GetProcessIoCounters, IO_COUNTERS};
        while child.try_wait().unwrap().is_none() {
            let mut io = IO_COUNTERS::default();
            unsafe { GetProcessIoCounters(HANDLE(child.as_raw_handle()), &mut io) }.unwrap();
            if io.OtherOperationCount > 10_000 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let waiting = Instant::now();
        let mut waiter = command()
            .args(["recover", "--idle-timeout-ms", "100"])
            .spawn()
            .unwrap();
        assert!(child.wait().unwrap().success());
        let elapsed = start.elapsed();
        assert!(waiter.wait().unwrap().success());
        let waited = waiting.elapsed();
        eprintln!("{action}: {elapsed:?}, waiter {waited:?}");
        assert!(elapsed > Duration::from_millis(120));
        assert!(waited > Duration::from_millis(100));
        let actual = srt_win::acl::read_aces(leaf.to_str().unwrap()).unwrap();
        if action == "stamp" {
            assert!(actual.iter().any(|a| a.inherited && a.deny && a.sid == sid));
        } else {
            assert_eq!(actual, before);
        }
    }
}

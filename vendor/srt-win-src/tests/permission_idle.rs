#![cfg(windows)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use std::{fs, io::Write, path::PathBuf};

fn stalled_command(close_stderr: bool) -> std::process::Output {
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
    if close_stderr {
        drop(child.stderr.take());
    }
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(5) {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("idle permission command did not stop");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

#[test]
fn a_closed_diagnostic_pipe_cannot_prevent_idle_shutdown() {
    let result = stalled_command(true);
    assert_eq!(result.status.code(), Some(28));
}

#[test]
fn an_acl_command_waiting_for_input_stops_without_progress() {
    let result = stalled_command(false);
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
        if let Err(e) = fs::remove_dir_all(&self.0) {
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
    let started = Instant::now();
    let scratch =
        Scratch(std::env::temp_dir().join(srt_win::persist::new_capability_sid().unwrap()));
    let root = scratch.0.join("parent").join("blocked");
    fs::create_dir_all(&root).unwrap();
    for i in 0..200 {
        let sub = root.join(i.to_string());
        fs::create_dir(&sub).unwrap();
        for j in 0..1000 {
            fs::File::create(sub.join(j.to_string())).unwrap();
        }
    }
    let sid = "S-1-5-21-8-4-1-1002";
    let leaf = root.join("199").join("999");
    let leaf = leaf.to_str().unwrap();
    let before = srt_win::acl::read_aces(leaf).unwrap();
    let body = serde_json::json!({"denyWrite": [root]}).to_string();
    eprintln!("prepare 200,000 files: {:?}", started.elapsed());
    for action in ["stamp", "restore"] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_srt-win"));
        cmd.env("LOCALAPPDATA", &scratch.0)
            .args([
                "acl",
                action,
                "--holder-pid",
                &std::process::id().to_string(),
                "--sandbox-user-sid",
                sid,
                "--idle-timeout-ms",
                &LIMIT_MS.to_string(),
            ])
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
        assert!(
            elapsed > Duration::from_millis(LIMIT_MS),
            "{action} took only {elapsed:?}. Increase the file count to exceed the {LIMIT_MS}ms idle limit."
        );
        let actual = srt_win::acl::read_aces(leaf).unwrap();
        if action == "stamp" {
            assert!(actual.iter().any(|a| a.inherited && a.deny && a.sid == sid));
        } else {
            assert_eq!(actual, before);
        }
    }
    drop(scratch);
    eprintln!("including preparation and cleanup: {:?}", started.elapsed());
}

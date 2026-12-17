#![cfg(windows)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

// This integration test links the production library. Resolve only the
// path, without opening the user's database or acquiring its lock.
#[test]
fn session_store_uses_the_known_profile_even_with_redirected_variables() {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{FOLDERID_Profile, KF_FLAG_DEFAULT, SHGetKnownFolderPath};

    const TEST: &str = "session_store_uses_the_known_profile_even_with_redirected_variables";
    if let Some(expected) = std::env::var_os("SRT_TEST_EXPECTED_STORE") {
        assert_eq!(
            srt_win::state_db::session_store_dir().unwrap(),
            std::path::PathBuf::from(expected)
        );
        return;
    }
    let p = unsafe { SHGetKnownFolderPath(&FOLDERID_Profile, KF_FLAG_DEFAULT, None) }.unwrap();
    let profile = unsafe { p.to_string() }.unwrap();
    unsafe { CoTaskMemFree(Some(p.0.cast())) };
    let scratch = std::env::temp_dir();
    assert!(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST])
            .env(
                "SRT_TEST_EXPECTED_STORE",
                std::path::Path::new(&profile).join(".theora-sandbox")
            )
            .env("USERPROFILE", &scratch)
            .env("LOCALAPPDATA", &scratch)
            .env("SRT_TEST_LOCK_DIR", &scratch)
            .status()
            .unwrap()
            .success()
    );
}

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

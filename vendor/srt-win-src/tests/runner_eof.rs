#![cfg(windows)]

use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn runner_exits_when_the_broker_disappears_before_handoff() {
    for (input, reason) in [
        (&[][..], "length prefix"),
        (&[7, 0, 0, 0, b'{'][..], "body"),
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_srt-win"))
            .arg("runner")
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let result = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains(&format!("runner: read spec {reason}")),
            "{stderr}"
        );
    }
}

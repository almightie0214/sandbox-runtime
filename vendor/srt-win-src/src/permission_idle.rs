//! Progress inside a single Windows inheritance call is silent. Its
//! security and directory operations advance OtherOperationCount.
use anyhow::{Context, Result};
use std::cell::RefCell;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, OwnedHandle};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessIoCounters, IO_COUNTERS};

pub(crate) const DEFAULT_MS: u64 = 20 * 60_000;

fn operations(process: HANDLE) -> Result<[u64; 3]> {
    let mut io = IO_COUNTERS::default();
    unsafe { GetProcessIoCounters(process, &mut io) }
        .context("reading permission command I/O counters")?;
    Ok([
        io.ReadOperationCount,
        io.WriteOperationCount,
        io.OtherOperationCount,
    ])
}

enum Event {
    Stage(&'static str),
    Waiting(bool),
    Runner(OwnedHandle),
    Logon,
}

// A command and its nested permission locks share one monitor. The
// channel also wakes the monitor when a short wait spans a deadline.
thread_local! {
    static ACTIVE: RefCell<Option<Sender<Event>>> = const { RefCell::new(None) };
}

pub(crate) struct Watch;

impl Drop for Watch {
    fn drop(&mut self) {
        ACTIVE.take();
    }
}

fn notify(event: Event) {
    ACTIVE.with_borrow(|tx| {
        if let Some(tx) = tx {
            let _ = tx.send(event);
        }
    });
}

pub(crate) fn stage(name: &'static str) {
    notify(Event::Stage(name));
}

/// Only the host's decision and contention for the permission lock
/// suspend monitoring. Entering a new stage is itself progress.
pub(crate) fn waiting<T>(f: impl FnOnce() -> T) -> T {
    notify(Event::Waiting(true));
    let result = f();
    notify(Event::Waiting(false));
    result
}

/// Keep monitoring the broker until a runner handle exists.
pub(crate) fn logon() {
    notify(Event::Logon);
}

/// The broker can be silent while Windows runs the probe under the
/// sandbox account. Own a duplicate so sampling cannot race handle reuse.
pub(crate) fn runner(process: HANDLE) -> Result<()> {
    if ACTIVE.with_borrow(Option::is_some) {
        // SAFETY: The caller owns the process handle through this call.
        let handle = unsafe { BorrowedHandle::borrow_raw(process.0) };
        notify(Event::Runner(
            handle.try_clone_to_owned().context("monitor runner")?,
        ));
    }
    Ok(())
}

fn counts(runner: Option<&OwnedHandle>) -> Result<([u64; 3], Option<[u64; 3]>)> {
    Ok((
        operations(unsafe { GetCurrentProcess() })?,
        runner
            .map(|p| operations(HANDLE(p.as_raw_handle())))
            .transpose()?,
    ))
}

pub(crate) fn watch(ms: u64, mut stage: &'static str) -> Result<Option<Watch>> {
    if ACTIVE.with_borrow(Option::is_some) {
        return Ok(None);
    }
    let limit = Duration::from_millis(ms);
    let mut previous = counts(None)?;
    let mut last_change = Instant::now();
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("permission-idle".into())
        .spawn(move || {
            let mut runner = None;
            let mut paused = false;
            let mut logging_on = false;
            loop {
                let remaining = limit.saturating_sub(last_change.elapsed());
                let event = if paused {
                    rx.recv().map_err(|_| RecvTimeoutError::Disconnected)
                } else {
                    rx.recv_timeout(remaining.min(Duration::from_secs(1)))
                };
                let changed = event.is_ok();
                match event {
                    Err(RecvTimeoutError::Disconnected) => return,
                    Ok(Event::Stage(name)) => {
                        stage = name;
                        logging_on = false;
                    }
                    Ok(Event::Waiting(waiting)) => paused = waiting,
                    Ok(Event::Logon) => logging_on = true,
                    Ok(Event::Runner(handle)) => {
                        logging_on = false;
                        runner = Some(handle);
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                }
                let current = counts(runner.as_ref()).unwrap_or_else(|e| {
                    diagnostic!("srt-win: {stage}: {e:#}");
                    std::process::exit(1)
                });
                if changed || previous != current {
                    previous = current;
                    last_change = Instant::now();
                } else if last_change.elapsed() >= limit {
                    let operation = if logging_on {
                        " (CreateProcessWithLogonW)"
                    } else {
                        ""
                    };
                    diagnostic!(
                        "srt-win: {stage}{operation}: no permission I/O progress for {ms}ms"
                    );
                    std::process::exit(28)
                }
            }
        })?;
    ACTIVE.set(Some(tx));
    Ok(Some(Watch))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn runner_progress_keeps_the_broker_alive_until_verification_stalls() {
        const ROLE: &str = "SRT_TEST_IDLE_ROLE";
        let child = |role: &str| {
            let mut cmd = Command::new(std::env::current_exe().unwrap());
            cmd.args([
                "--exact",
                "permission_idle::tests::runner_progress_keeps_the_broker_alive_until_verification_stalls",
                "--nocapture",
            ])
            .env(ROLE, role);
            cmd
        };
        match std::env::var(ROLE).as_deref() {
            Ok("runner") => {
                for _ in 0..20 {
                    println!("working");
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            Ok("broker") => {
                let _watch = watch(300, "start: user status").unwrap();
                // Waiting for the host to decide can outlast the idle limit.
                waiting(|| std::thread::sleep(Duration::from_millis(500)));
                stage("start: wfp verify");
                let mut probe = child("runner").stdout(Stdio::piped()).spawn().unwrap();
                runner(HANDLE(probe.as_raw_handle())).unwrap();
                // The broker does no I/O while the runner alone is working.
                assert!(probe.wait().unwrap().success());
                eprintln!("runner finished");
                std::thread::sleep(Duration::from_secs(3));
                panic!("a stalled broker was not stopped");
            }
            _ => {
                let result = child("broker").output().unwrap();
                let stderr = String::from_utf8_lossy(&result.stderr);
                assert_eq!(result.status.code(), Some(28), "{stderr}");
                assert!(stderr.contains("runner finished"), "{stderr}");
                assert!(
                    stderr.contains("start: wfp verify: no permission I/O progress for 300ms"),
                    "{stderr}"
                );
            }
        }
    }
}

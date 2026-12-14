//! Progress inside a single Windows inheritance call is silent. Its
//! security and directory operations advance OtherOperationCount.
use anyhow::{Context, Result};
use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessIoCounters, IO_COUNTERS};

pub(crate) const DEFAULT_MS: u64 = 20 * 60_000;

fn operations() -> Result<[u64; 3]> {
    let mut io = IO_COUNTERS::default();
    unsafe { GetProcessIoCounters(GetCurrentProcess(), &mut io) }
        .context("reading permission command I/O counters")?;
    Ok([
        io.ReadOperationCount,
        io.WriteOperationCount,
        io.OtherOperationCount,
    ])
}

thread_local! {
    static ACTIVE: Cell<bool> = const { Cell::new(false) };
    static WAITING: Arc<AtomicBool> = Arc::default();
}

pub(crate) struct Watch(Sender<()>);

impl Drop for Watch {
    fn drop(&mut self) {
        let _ = self.0.send(());
        ACTIVE.set(false);
    }
}

/// Suspend the idle check while waiting for the lock.
pub(crate) fn waiting<T>(f: impl FnOnce() -> T) -> T {
    WAITING.with(|w| {
        w.store(true, Ordering::Release);
        let result = f();
        w.store(false, Ordering::Release);
        result
    })
}

/// An ACL/profile command already has a watcher. Installation and exec
/// need one only while they hold the same permission lock.
pub(crate) fn watch(ms: u64) -> Result<Option<Watch>> {
    if ACTIVE.get() {
        return Ok(None);
    }
    let waiting = WAITING.with(Arc::clone);
    let limit = Duration::from_millis(ms);
    let mut counts = operations()?;
    let mut last_change = Instant::now();
    let (stop, done) = mpsc::channel();
    std::thread::Builder::new()
        .name("permission-idle".into())
        .spawn(move || {
            let mut remaining = limit;
            while let Err(RecvTimeoutError::Timeout) =
                done.recv_timeout(remaining.min(Duration::from_secs(1)))
            {
                if waiting.load(Ordering::Acquire) {
                    last_change = Instant::now();
                    remaining = limit;
                    continue;
                }
                let current = operations().unwrap_or_else(|e| {
                    eprintln!("srt-win: {e:#}");
                    std::process::exit(1)
                });
                let now = Instant::now();
                if counts != current {
                    last_change = now;
                    counts = current;
                }
                let idle = now.duration_since(last_change);
                if idle >= limit {
                    eprintln!("srt-win: no permission I/O progress for {ms}ms");
                    std::process::exit(28)
                }
                remaining = limit - idle;
            }
        })?;
    ACTIVE.set(true);
    Ok(Some(Watch(stop)))
}

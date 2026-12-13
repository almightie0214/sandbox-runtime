//! Windows assigns ephemeral listeners from the current TCP dynamic range.
//! A WFP permit there could expose an unrelated local service to the sandbox.
use anyhow::{Context, Result, bail, ensure};
use std::os::windows::{ffi::OsStringExt, process::CommandExt};
use std::process::Command;
use windows::Win32::System::{SystemInformation::GetSystemDirectoryW, Threading::CREATE_NO_WINDOW};

type Range = (u16, u16);

fn netsh(show: &str, protocol: &str) -> Result<Vec<u8>> {
    // Install can be elevated. Never resolve netsh via the caller's PATH or cwd.
    let mut buf = [0; 260];
    let n = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    ensure!(n > 0 && n < buf.len(), "cannot locate System32");
    let dir = std::path::PathBuf::from(std::ffi::OsString::from_wide(&buf[..n]));
    let out = Command::new(dir.join("netsh.exe"))
        .current_dir(dir)
        .args(["int", "ipv4", "show", show, protocol])
        .creation_flags(CREATE_NO_WINDOW.0)
        .output()
        .context("run netsh.exe")?;
    ensure!(
        out.status.success(),
        "netsh int ipv4 show {show} {protocol} failed: {}",
        out.status
    );
    Ok(out.stdout)
}

// Only the numbers are stable across display languages and OEM code pages.
fn numbers(bytes: &[u8]) -> Result<Vec<u16>> {
    bytes
        .split(|c| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .map(|s| Ok(std::str::from_utf8(s)?.parse()?))
        .collect()
}

fn parse_dynamic(out: &[u8]) -> Result<Range> {
    let [start, count] = numbers(out)?[..] else {
        bail!("expected TCP start and count");
    };
    ensure!(start != 0 && count != 0, "invalid TCP start or count");
    Ok((
        start,
        start.checked_add(count - 1).context("TCP port overflow")?,
    ))
}

pub(crate) fn dynamic() -> Result<Range> {
    parse_dynamic(&netsh("dynamicport", "tcp")?)
        .context("cannot read the Windows dynamic TCP range (netsh int ipv4 show dynamicport tcp)")
}

fn exclusions(out: &[u8]) -> Result<Vec<Range>> {
    let mut ranges = Vec::new();
    for line in out.split(|&b| b == b'\n') {
        match numbers(line)?[..] {
            [] => (),
            [lo, hi] if lo <= hi => ranges.push((lo, hi)),
            _ => bail!("invalid netsh TCP port exclusion"),
        }
    }
    Ok(ranges)
}

fn overlaps((lo, hi): Range, (a, b): Range) -> bool {
    lo <= b && a <= hi
}

fn choose(request: Option<Range>, dynamic: Range, excluded: &[Range]) -> Result<Range> {
    if let Some(range) = request {
        ensure!(
            !overlaps(range, dynamic),
            "--proxy-port-range {}-{} overlaps the Windows dynamic TCP range {}-{}; omit it or choose a disjoint range",
            range.0,
            range.1,
            dynamic.0,
            dynamic.1
        );
        return Ok(range);
    }
    let (preferred, end) = crate::wfp::DEFAULT_PROXY_PORT_RANGE;
    let span = end - preferred;
    // Prefer the high ports below the usual dynamic pool. Check both sides
    // on customized systems, including gaps not aligned on 256 ports.
    for lo in (1024..=preferred)
        .rev()
        .chain(preferred + 1..=u16::MAX - span)
    {
        let candidate = (lo, lo + span);
        if !overlaps(candidate, dynamic) && !excluded.iter().any(|&r| overlaps(candidate, r)) {
            return Ok(candidate);
        }
    }
    bail!(
        "no free block of {} ports outside the Windows dynamic TCP range {}-{} and exclusions; specify a narrower --proxy-port-range",
        span + 1,
        dynamic.0,
        dynamic.1
    )
}

pub(crate) fn for_install(request: Option<Range>) -> Result<Range> {
    let dynamic = dynamic()?;
    let excluded = if request.is_none() {
        exclusions(&netsh("excludedportrange", "protocol=tcp")?)?
    } else {
        Vec::new()
    };
    choose(request, dynamic, &excluded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn localized_output_and_invalid_ranges() {
        assert_eq!(
            parse_dynamic("시작 포트 : 49152\r\n포트 수 : 16384".as_bytes()).unwrap(),
            (49152, 65535)
        );
        for bad in ["", "49152", "1 2 3", "0 3", "5 0", "65530 7", "65536 1"] {
            assert!(parse_dynamic(bad.as_bytes()).is_err());
        }
        assert_eq!(
            exclusions(b"Start End\r\n5357 5357\r\n50000 50059 *\n* - Administered").unwrap(),
            [(5357, 5357), (50000, 50059)]
        );
        assert!(exclusions(b"50000").is_err());
    }

    #[test]
    fn defaults_avoid_dynamic_and_excluded_ports() {
        assert_eq!(choose(None, (49152, 65535), &[]).unwrap(), (48896, 49151));
        assert_eq!(
            choose(None, (49000, 65535), &[(48900, 48999)]).unwrap(),
            (48644, 48899)
        );
        assert_eq!(choose(None, (1024, 60000), &[]).unwrap(), (60001, 60256));
        assert!(choose(None, (1024, 65535), &[]).is_err());
    }

    #[test]
    fn explicit_overlap_including_endpoints_is_rejected() {
        let pick = |r| choose(Some(r), (45000, 55000), &[]);
        for r in [(44999, 45000), (55000, 55001), (1, 65535), (48000, 48000)] {
            assert!(pick(r).unwrap_err().to_string().contains("45000-55000"));
        }
        assert_eq!(pick((55001, 55002)).unwrap(), (55001, 55002));
    }

    #[test]
    fn read_local_tcp_settings_without_elevation() {
        let selected = for_install(None).unwrap();
        let pool = dynamic().unwrap();
        eprintln!("Windows TCP dynamic {pool:?}, selected {selected:?}");
        assert!(!overlaps(selected, pool));
    }
}

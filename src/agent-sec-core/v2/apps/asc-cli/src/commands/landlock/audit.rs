//! Read only kernel-originated audit multicast records. Never register as
//! auditd, modify global audit rules, or parse the target's output.

#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::process::ExitStatusExt as _;
use std::process::Child;
use std::time::{Duration, Instant};

use asc_landlock::Report;
use nix::errno::Errno;
use nix::sys::socket::{
    AddressFamily, NetlinkAddr, SockFlag, SockProtocol, SockType, bind, recvfrom, socket,
};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{DumpableBehavior, set_dumpable_behavior};

// linux/audit.h
const LANDLOCK_ACCESS: u16 = 1423;
const LANDLOCK_DOMAIN: u16 = 1424;
const AUDIT_NLGRP_READLOG: u32 = 1;

pub(super) struct Listener(OwnedFd);

impl Listener {
    pub(super) fn open() -> io::Result<Self> {
        // Domain records use initial-namespace PIDs. Never match a container
        // PID against an unrelated host process (PROC_PID_INIT_INO).
        if rustix::fs::stat("/proc/self/ns/pid")?.st_ino != 4_026_531_836 {
            return Err(io::Error::other(
                "Landlock audit requires the host PID namespace",
            ));
        }
        set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
        let fd = socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
            SockProtocol::NetlinkAudit,
        )?;
        bind(fd.as_raw_fd(), &NetlinkAddr::new(0, AUDIT_NLGRP_READLOG))
            .map_err(|error| io::Error::other(format!(
                "Landlock audit subscription failed ({error}). Check CAP_AUDIT_READ or use --explain."
            )))?;
        Ok(Self(fd))
    }

    pub(super) fn wait(
        self,
        mut child: Child,
        report: &Report,
        pipe: Option<&File>,
    ) -> io::Result<u8> {
        let mut records = Records::default();
        let mut buffer = [0_u8; 16384];
        let mut deadline = None;
        let mut status = None;
        // Audit delivery may lag exit. Bound the drain even on a busy host.
        loop {
            if status.is_none() {
                status = child.try_wait()?;
                if status.is_some() {
                    deadline = Some(Instant::now() + Duration::from_millis(100));
                }
            }
            if deadline.is_some_and(|end| Instant::now() >= end) {
                break;
            }
            let timeout = Timespec {
                tv_sec: 0,
                tv_nsec: 25_000_000,
            };
            match poll(&mut [PollFd::new(&self.0, PollFlags::IN)], Some(&timeout)) {
                Ok(0) | Err(rustix::io::Errno::INTR) => continue,
                Err(error) => {
                    eprintln!("[Landlock] Audit monitoring stopped: {error}");
                    break;
                }
                Ok(_) => {}
            }
            let result = match recvfrom::<NetlinkAddr>(self.0.as_raw_fd(), &mut buffer) {
                Ok((size, Some(sender))) if sender.pid() == 0 => {
                    records.accept(&buffer[..size], |event| event.emit(report, pipe))
                }
                Ok(_) | Err(Errno::EAGAIN | Errno::EINTR) => continue,
                Err(error) => Err(error.into()),
            };
            if let Err(error) = result {
                // The target may have performed side effects. Preserve its exit status.
                eprintln!("[Landlock] Audit diagnostics incomplete: {error}");
                break;
            }
        }
        let status = match status {
            Some(status) => status,
            None => child.wait()?,
        };
        Ok(u8::try_from(
            status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)),
        )
        .unwrap_or(255))
    }
}

#[derive(Default)]
struct Records {
    domain: Option<u64>,
    // The first access precedes the domain allocation record. Interleaved
    // events from other domains must never reach stdout, stderr or the pipe.
    pending: VecDeque<Event>,
}

struct Event {
    domain: u64,
    blockers: String,
    path: String,
}

impl Records {
    fn accept(
        &mut self,
        packet: &[u8],
        mut emit: impl FnMut(Event) -> io::Result<()>,
    ) -> io::Result<()> {
        let Some((kind, fields)) = payload(packet) else {
            return Ok(());
        };
        let Some(domain) = field(fields, "domain=").and_then(|id| u64::from_str_radix(id, 16).ok())
        else {
            return Ok(());
        };
        if kind == LANDLOCK_DOMAIN
            && self.domain.is_none()
            && field(fields, "status=") == Some("allocated")
            && field(fields, "mode=") == Some("enforcing")
            && field(fields, "pid=").and_then(|pid| pid.parse().ok()) == Some(std::process::id())
        {
            self.domain = Some(domain);
            for event in self
                .pending
                .drain(..)
                .filter(|event| event.domain == domain)
            {
                emit(event)?;
            }
        } else if kind == LANDLOCK_ACCESS
            && self.domain.is_none_or(|own| own == domain)
            && let Some(blockers) = field(fields, "blockers=")
            && let Some(path) = field(fields, "path=").and_then(decode_path)
        {
            let event = Event {
                domain,
                blockers: blockers.to_string(),
                path,
            };
            if self.domain.is_some() {
                emit(event)?;
            } else {
                if self.pending.len() == 32 {
                    self.pending.pop_front();
                }
                self.pending.push_back(event);
            }
        }
        Ok(())
    }
}

fn payload(packet: &[u8]) -> Option<(u16, &str)> {
    // Audit multicasts one nlmsghdr and its text payload per datagram.
    let length = u32::from_ne_bytes(packet.get(..4)?.try_into().ok()?) as usize;
    let kind = u16::from_ne_bytes(packet.get(4..6)?.try_into().ok()?);
    if !matches!(kind, LANDLOCK_ACCESS | LANDLOCK_DOMAIN) {
        return None;
    }
    let text = std::str::from_utf8(packet.get(16..length)?).ok()?;
    Some((kind, text.trim_end_matches('\0')))
}

fn field<'a>(fields: &'a str, prefix: &str) -> Option<&'a str> {
    fields
        .split_ascii_whitespace()
        .find_map(|field| field.strip_prefix(prefix))
}

fn decode_path(value: &str) -> Option<String> {
    if let Some(path) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        return Some(path.into());
    }
    // Linux audit hex-encodes untrusted strings containing spaces or quotes.
    if !value.len().is_multiple_of(2) || !value.is_ascii() {
        return None;
    }
    let bytes = (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).ok())
        .collect::<Option<Vec<_>>>()?;
    String::from_utf8(bytes).ok()
}

impl Event {
    fn emit(&self, report: &Report, pipe: Option<&File>) -> io::Result<()> {
        for access in self
            .blockers
            .split(',')
            .filter_map(|v| v.strip_prefix("fs."))
        {
            let Ok(mut explanation) = report.explain(access, &self.path) else {
                continue;
            };
            explanation.evidence = "kernel_audit";
            if explanation.reason == "granted" || explanation.reason == "unhandled" {
                explanation.reason = "object_mismatch";
                explanation.message =
                    "The kernel denied this object despite the path-based projection.";
                explanation.suggestion = "Check mount aliases and changes to the resolved object.";
            }
            writeln!(io::stderr().lock(), "Access denied. {explanation}")?;
            if let Some(pipe) = pipe {
                super::write_status_report(
                    pipe,
                    &serde_json::json!({
                        "version": 1, "operation": "runtime", "decision": "reject",
                        "domain": format!("{:x}", self.domain), "explanation": explanation,
                    }),
                )?;
            }
        }
        Ok(())
    }
}

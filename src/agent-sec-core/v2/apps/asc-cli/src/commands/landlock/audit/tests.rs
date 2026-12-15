use std::io::{Read as _, Write as _};

use super::*;

fn packet(kind: u16, fields: &str) -> Vec<u8> {
    let mut data = vec![0; 16];
    data[4..6].copy_from_slice(&kind.to_ne_bytes());
    write!(data, "audit(123.001:66): {fields}").unwrap();
    let size = u32::try_from(data.len()).unwrap();
    data[..4].copy_from_slice(&size.to_ne_bytes());
    data
}

#[test]
fn only_the_launchers_domain_can_report_denials() {
    let mut records = Records::default();
    let mut events = Vec::new();
    let mut collect = |event| {
        events.push(event);
        Ok(())
    };
    let allocation = format!(
        "domain=fe status=allocated mode=enforcing pid={} uid=1000",
        std::process::id()
    );
    for data in [
        vec![1, 2],
        packet(1320, "domain=fe"),
        packet(
            LANDLOCK_ACCESS,
            "domain=fe blockers=fs.read_file path=not-hex",
        ),
        packet(LANDLOCK_ACCESS, "domain=fe blockers=fs.read_file path=0"),
        packet(
            LANDLOCK_ACCESS,
            "domain=fe blockers=fs.read_file path=2F612062",
        ),
        packet(
            LANDLOCK_DOMAIN,
            "domain=aa status=allocated mode=enforcing pid=1",
        ),
        packet(
            LANDLOCK_ACCESS,
            "domain=aa blockers=fs.execute path=\"/other\"",
        ),
        packet(LANDLOCK_DOMAIN, &allocation),
        packet(
            LANDLOCK_ACCESS,
            "domain=aa blockers=fs.write_file path=\"/other\"",
        ),
        packet(
            LANDLOCK_ACCESS,
            "domain=fe blockers=fs.make_reg,fs.refer path=\"/work\"",
        ),
    ] {
        records.accept(&data, &mut collect).unwrap();
    }
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].path, "/a b");
    assert_eq!(events[1].path, "/work");
    assert_eq!(events[1].blockers, "fs.make_reg,fs.refer");
}

#[test]
fn runtime_records_use_installed_grants_and_preserve_target_status() {
    if std::env::var_os("ASC_TASK_LANDLOCK_INTEGRATION").is_none() {
        return;
    }
    let mut policy = tempfile::NamedTempFile::new().unwrap();
    write!(
        policy,
        r#"permit(principal, action == SecCore::Action::"file.read", resource is SecCore::File);"#
    )
    .unwrap();
    let executable = std::ffi::OsStr::new("/bin/true");
    let report = std::thread::spawn(move || {
        asc_landlock::Launch {
            policy_path: policy.path(),
            program: executable,
            args: &[],
            mode: asc_landlock::Mode::BestEffort,
        }
        .check()
    })
    .join()
    .unwrap();
    let (read, write) = rustix::pipe::pipe().unwrap();
    let event = Event {
        domain: 0xfe,
        blockers: "fs.make_reg,fs.refer,fs.read_file".into(),
        path: "/work".into(),
    };
    event.emit(&report, Some(&File::from(write))).unwrap();
    let mut out = String::new();
    File::from(read).read_to_string(&mut out).unwrap();
    let lines: Vec<serde_json::Value> = out
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["explanation"]["evidence"], "kernel_audit");
    assert_eq!(lines[0]["explanation"]["access"], "make_reg");
    assert_eq!(lines[1]["explanation"]["access"], "refer");
    assert_eq!(lines[2]["explanation"]["reason"], "object_mismatch");
    assert_eq!(lines[2]["domain"], "fe");

    let (reader, _writer) = rustix::pipe::pipe().unwrap();
    let child = std::process::Command::new("/bin/sh")
        .args(["-c", "exit 42"])
        .spawn()
        .unwrap();
    assert_eq!(Listener(reader).wait(child, &report, None).unwrap(), 42);
}

//! The binary: subcommands, configuration errors and shutdown.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BINARY: &str = env!("CARGO_BIN_EXE_relay-node-rs");

fn run(args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let output = Command::new(BINARY)
        .args(args)
        .env_clear()
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn usage_and_configuration_errors() {
    for args in [
        &[][..],
        &["serve"][..],
        &["node", "extra"][..],
        &["registry"][..],
    ] {
        let (code, _, stderr) = run(args, &[]);
        assert_eq!(code, 2, "{args:?}");
        assert!(stderr.starts_with("Usage: relay-node-rs"));
    }
    let (code, _, stderr) = run(&["node"], &[("GAIUS_BRIDGE_PORT", "0")]);
    assert_eq!(
        (code, stderr.trim()),
        (
            1,
            "Error: GAIUS_BRIDGE_PORT must be an integer between 1 and 65535"
        )
    );
    let (code, _, stderr) = run(
        &["node"],
        &[("GAIUS_RELAY_REGISTRY_URL", "https://registry.example/")],
    );
    assert_eq!(
        (code, stderr.trim()),
        (
            1,
            "Error: GAIUS_RELAY_REGISTRY_URL is not supported by the Rust relay; unset it or run the Node relay"
        )
    );
    let (code, stdout, _) = run(&["profiles"], &[]);
    assert_eq!(code, 0);
    let profiles: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(profiles[0]["protocolVersion"], 767);
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start(env: &[(&str, &str)]) -> (Child, Vec<String>) {
    let port = free_port().to_string();
    let mut child = Command::new(BINARY)
        .arg("node")
        .env_clear()
        .env("GAIUS_BRIDGE_PORT", &port)
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = Vec::new();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    for _ in 0..2 {
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        lines.push(line.trim_end().to_string());
    }
    (child, lines)
}

fn wait(child: &mut Child) -> (i32, Duration) {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return (status.code().unwrap_or(-1), started.elapsed());
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "relay did not exit"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn startup_logs_and_shutdown_triggers() {
    let (mut child, lines) = start(&[]);
    assert!(lines[0].starts_with("Gaius translator node listening on http://127.0.0.1:"));
    assert_eq!(lines[1], "Allowed Minecraft hosts: *");
    let stdin = child.stdin.as_mut().unwrap();
    writeln!(stdin, "graceful-shutdown").unwrap();
    // A second trigger is ignored.
    let _ = writeln!(stdin, "graceful-shutdown");
    let (code, elapsed) = wait(&mut child);
    assert_eq!(code, 0);
    assert!(elapsed < Duration::from_secs(3));
    let mut stderr = String::new();
    std::io::Read::read_to_string(child.stderr.as_mut().unwrap(), &mut stderr).unwrap();
    assert!(
        stderr.contains(
            "GAIUS_BRIDGE_TOKEN is unset; this is acceptable only for local development."
        )
    );

    for (signal, expected) in [("INT", 130), ("TERM", 143)] {
        let (mut child, _) = start(&[("GAIUS_BRIDGE_TOKEN", "t")]);
        let status = Command::new("kill")
            .arg(format!("-{signal}"))
            .arg(child.id().to_string())
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(wait(&mut child).0, expected, "SIG{signal}");
    }
}

#[test]
fn open_relay_warning() {
    let (mut child, _) = start(&[("GAIUS_ALLOWED_ORIGINS", "*"), ("GAIUS_BRIDGE_TOKEN", "t")]);
    writeln!(child.stdin.as_mut().unwrap(), "graceful-shutdown").unwrap();
    wait(&mut child);
    let mut stderr = String::new();
    std::io::Read::read_to_string(child.stderr.as_mut().unwrap(), &mut stderr).unwrap();
    assert_eq!(
        stderr.trim(),
        "Open relay settings: GAIUS_ALLOWED_ORIGINS=* (any page, and clients that send no Origin); \
         GAIUS_ALLOWED_HOSTS=* (any destination host); GAIUS_ALLOWED_PORTS=<unset> (any destination port); \
         GAIUS_ALLOW_PRIVATE_TARGETS (private and loopback destinations)."
    );
}

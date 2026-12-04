//! The binary logs at INFO when the environment names no filter: an operator
//! who starts the pod without `RUST_LOG` still sees the setup URL and the
//! listening address.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn a_start_without_rust_log_logs_the_setup_url_and_the_listening_address() {
    let mut pod = Command::new(env!("CARGO_BIN_EXE_quadpod"))
        .args([
            "--owner-webid",
            "https://alice.example/card#me",
            "--listen",
            "127.0.0.1:0",
        ])
        .env_remove("RUST_LOG")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary starts");
    let stdout = pod.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });

    let deadline = Instant::now() + Duration::from_secs(20);
    let (mut setup, mut listening) = (false, false);
    while !(setup && listening) {
        let left = deadline.saturating_duration_since(Instant::now());
        let Ok(line) = rx.recv_timeout(left) else {
            break;
        };
        setup |= line.contains("/.account/setup?token=");
        listening |= line.contains("quadpod listening on");
    }
    pod.kill().ok();
    pod.wait().ok();
    assert!(setup, "no setup URL in the log");
    assert!(listening, "no listening line in the log");
}

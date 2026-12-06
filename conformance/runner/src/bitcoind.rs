//! A regtest `bitcoind` started by the runner (interop suite): process management and a minimal
//! JSON-RPC client (HTTP/1.1 with the cookie credentials).

use crate::process::{self, Group};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static RESERVED: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());

/// Keep these ports out of other workers' hands between the probe and bitcoind binding them.
pub struct Ports(Vec<u16>);

impl std::ops::Deref for Ports {
    type Target = [u16];

    fn deref(&self) -> &[u16] {
        &self.0
    }
}

impl Drop for Ports {
    fn drop(&mut self) {
        let mut reserved = RESERVED.lock().unwrap();
        for port in &self.0 {
            reserved.remove(port);
        }
    }
}

/// Picks `count` distinct TCP ports in `range` that nothing listens on (127.0.0.1), starting at
/// an offset derived from the process id so concurrent runs rarely collide. Hold the reservation
/// until the node has started.
pub fn free_ports(range: (u16, u16), count: usize, avoid: &[u16]) -> Result<Ports, String> {
    let mut reserved = RESERVED.lock().unwrap();
    let (lo, hi) = range;
    let mut ports = Vec::new();
    for port in port_order(range, std::process::id()) {
        if avoid.contains(&port) || reserved.contains(&port) {
            continue;
        }
        if TcpListener::bind(("127.0.0.1", port)).is_ok()
            && TcpStream::connect(("127.0.0.1", port)).is_err()
        {
            ports.push(port);
            if ports.len() == count {
                reserved.extend(ports.iter().copied());
                return Ok(Ports(ports));
            }
        }
    }
    Err(format!("no {count} free ports in {lo}-{hi}"))
}

/// Every port of `range` once, in the order [`free_ports`] tries them: from an offset derived
/// from `seed`, in strides of about 7 so that runs with adjacent process ids try different ports
/// first. The stride must be coprime to the range's size, or the walk cycles through only a
/// fraction of the range.
fn port_order((lo, hi): (u16, u16), seed: u32) -> impl Iterator<Item = u16> {
    let span = (hi - lo) as u32 + 1;
    let start = seed % span;
    let step = (7..)
        .find(|&s| gcd(s, span) == 1)
        .expect("a stride coprime to the span");
    (0..span).map(move |i| lo + ((start + i * step) % span) as u16)
}

fn gcd(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// The Bitcoin Core release the corpus was recorded from, `core.version` in
/// conformance/recorder/pins.json.
pub fn pinned_version() -> String {
    let pins: Value =
        serde_json::from_str(include_str!("../../recorder/pins.json")).expect("pins.json is JSON");
    pins["core"]["version"]
        .as_str()
        .expect("pins.json has core.version")
        .to_string()
}

/// Checks that `binary -version` is the pinned release. The suites take its verdicts as the
/// expected ones, and another release can differ from the one the corpus was recorded from.
pub fn check_version(binary: &Path) -> Result<(), String> {
    let pinned = pinned_version();
    // An empty data directory, so that no bitcoin.conf of the user's is read. It is removed
    // afterwards, so it must be one this call created: `create_dir` fails if it already exists.
    let datadir = std::env::temp_dir().join(format!("bcs-version-{}", std::process::id()));
    std::fs::create_dir(&datadir)
        .map_err(|e| format!("cannot create {}: {e}", datadir.display()))?;
    let out = Command::new(binary)
        .arg("-version")
        .arg(format!("-datadir={}", datadir.display()))
        .stdin(Stdio::null())
        .output();
    let _ = std::fs::remove_dir_all(&datadir);
    let out = out.map_err(|e| format!("cannot run {} -version: {e}", binary.display()))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.lines().next().unwrap_or("").trim();
    if version_matches(first, &pinned) {
        Ok(())
    } else {
        Err(format!(
            "--bitcoind {} is not Bitcoin Core {pinned}, the release the corpus was recorded from: its -version says {:?}",
            binary.display(),
            shorten_line(first)
        ))
    }
}

/// Whether the first line of `bitcoind -version` names release `pinned` ("v32.1"). A release
/// build says "v32.1.0", a build at the tag "v32.1"; a release candidate or a build of another
/// commit says more, and does not match.
fn version_matches(line: &str, pinned: &str) -> bool {
    line.starts_with("Bitcoin Core")
        && line
            .split_whitespace()
            .any(|t| t == pinned || t == format!("{pinned}.0"))
}

fn shorten_line(s: &str) -> String {
    s.chars().take(120).collect()
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Reads one HTTP response from `reader`. Returns `(status_code, body, keep_alive)`.
fn read_http_response(
    reader: &mut BufReader<TcpStream>,
    method: &str,
) -> Result<(String, Vec<u8>, bool), String> {
    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .map_err(|e| format!("{method}: {e}"))?;
    if n == 0 {
        return Err(format!("{method}: connection closed"));
    }
    let http10 = status_line.starts_with("HTTP/1.0");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .to_string();
    let mut content_length: Option<usize> = None;
    let mut keep_alive = !http10;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("{method}: {e}"))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.trim().parse::<usize>().ok();
            } else if name.eq_ignore_ascii_case("connection") {
                let lower = val.to_ascii_lowercase();
                if lower.contains("close") {
                    keep_alive = false;
                } else if lower.contains("keep-alive") {
                    keep_alive = true;
                }
            }
        }
    }
    let payload = if let Some(len) = content_length {
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("{method}: {e}"))?;
        buf
    } else {
        keep_alive = false;
        let mut buf = Vec::new();
        reader
            .read_to_end(&mut buf)
            .map_err(|e| format!("{method}: {e}"))?;
        buf
    };
    Ok((status, payload, keep_alive))
}

pub struct Bitcoind {
    /// Registered with [`process::spawn`], so a signal that ends the runner ends bitcoind too.
    child: Option<Group>,
    pub p2p_port: u16,
    pub rpc_port: u16,
    auth: String,
    /// Persistent HTTP/1.1 keep-alive connection for JSON-RPC calls.
    conn: Mutex<Option<BufReader<TcpStream>>>,
}

impl Bitcoind {
    /// Starts `bitcoind -regtest` with an empty data directory and waits for its RPC server.
    /// `v2transport` is bitcoind's `-v2transport`: with it, inbound peers may use BIP324 version 2
    /// or version 1; without it, only version 1.
    pub fn start(
        binary: &Path,
        datadir: &Path,
        p2p_port: u16,
        rpc_port: u16,
        v2transport: bool,
        extra: &[String],
    ) -> Result<Bitcoind, String> {
        std::fs::create_dir_all(datadir)
            .map_err(|e| format!("cannot create {}: {e}", datadir.display()))?;
        let mut args: Vec<String> = vec![
            "-regtest".into(),
            format!("-datadir={}", datadir.display()),
            format!("-port={p2p_port}"),
            format!("-rpcport={rpc_port}"),
            "-bind=127.0.0.1".into(),
            "-rpcbind=127.0.0.1".into(),
            "-rpcallowip=127.0.0.1".into(),
            "-listen=1".into(),
            // No whitelist: a peer with `noban` is never disconnected for misbehaviour, which would
            // hide it. `-debug=net` makes bitcoind log every `Misbehaving` call.
            "-debug=net".into(),
            "-server=1".into(),
            "-connect=0".into(),
            "-dnsseed=0".into(),
            "-fixedseeds=0".into(),
            "-listenonion=0".into(),
            "-discover=0".into(),
            "-natpmp=0".into(),
            format!("-v2transport={}", u8::from(v2transport)),
            "-printtoconsole=0".into(),
            "-daemon=0".into(),
        ];
        args.extend_from_slice(extra);
        let stderr_path = datadir.join("stderr.log");
        let stderr = std::fs::File::create(&stderr_path)
            .map_err(|e| format!("cannot create {}: {e}", stderr_path.display()))?;
        let child = process::spawn(
            Command::new(binary)
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(stderr),
        )
        .map_err(|e| format!("cannot start {}: {e}", binary.display()))?;
        let mut node = Bitcoind {
            child: Some(child),
            p2p_port,
            rpc_port,
            auth: String::new(),
            conn: Mutex::new(None),
        };
        let deadline = Instant::now() + Duration::from_secs(120);
        let cookie = datadir.join("regtest/.cookie");
        loop {
            if let Some(child) = node.child.as_mut() {
                if let Ok(Some(status)) = child.try_wait() {
                    let err = std::fs::read_to_string(&stderr_path).unwrap_or_default();
                    process::end(child);
                    node.child = None;
                    return Err(format!(
                        "bitcoind exited at startup ({status}): {}",
                        err.trim()
                    ));
                }
            }
            if node.auth.is_empty() {
                if let Ok(c) = std::fs::read_to_string(&cookie) {
                    node.auth = base64(c.trim().as_bytes());
                }
            }
            if !node.auth.is_empty() {
                match node.rpc("getblockchaininfo", json!([])) {
                    Ok(_) => return Ok(node),
                    Err(e) if Instant::now() > deadline => {
                        return Err(format!("bitcoind RPC not ready: {e}"))
                    }
                    Err(_) => {}
                }
            } else if Instant::now() > deadline {
                return Err("bitcoind did not create its RPC cookie".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// One JSON-RPC call over a persistent HTTP/1.1 keep-alive connection. Returns the `result`,
    /// or the error message.
    pub fn rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        let body =
            json!({"jsonrpc": "1.0", "id": 1, "method": method, "params": params}).to_string();
        let request = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Basic {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
            self.rpc_port,
            self.auth,
            body.len()
        );
        let mut cached = self.conn.lock().unwrap().take();
        loop {
            // Core may have executed the request before the connection broke. Retry only
            // reads on a reused connection, so a lost reply never mines a second batch.
            let retry = cached.is_some()
                && matches!(
                    method,
                    "getblockchaininfo"
                        | "getblocktemplate"
                        | "getbestblockhash"
                        | "getblockcount"
                        | "gettxoutsetinfo"
                );
            let mut reader = match cached.take() {
                Some(r) => r,
                None => {
                    let stream = TcpStream::connect(("127.0.0.1", self.rpc_port))
                        .map_err(|e| format!("{method}: {e}"))?;
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1800)))
                        .ok();
                    BufReader::new(stream)
                }
            };
            let response = reader
                .get_mut()
                .write_all(request.as_bytes())
                .map_err(|e| format!("{method}: {e}"))
                .and_then(|()| read_http_response(&mut reader, method));
            let (status, payload, keep_alive) = match response {
                Err(_) if retry => continue,
                other => other?,
            };
            if keep_alive {
                *self.conn.lock().unwrap() = Some(reader);
            }
            let payload_text = String::from_utf8_lossy(&payload);
            let v: Value = serde_json::from_str(payload_text.trim()).map_err(|_| {
                format!(
                    "{method}: HTTP {status}: {}",
                    payload_text.trim().chars().take(200).collect::<String>()
                )
            })?;
            if !v["error"].is_null() {
                return Err(format!(
                    "{method}: {}",
                    v["error"]["message"]
                        .as_str()
                        .unwrap_or(&v["error"].to_string())
                ));
            }
            return Ok(v["result"].clone());
        }
    }

    /// Stops the node: RPC `stop`, then [`process::end`] if it still runs 60 seconds later.
    pub fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        // The RPC connection may have gone idle while the peer synchronized.
        self.conn.get_mut().unwrap().take();
        let _ = self.rpc("stop", json!([]));
        self.conn.get_mut().unwrap().take();
        let deadline = Instant::now() + Duration::from_secs(60);
        while matches!(child.try_wait(), Ok(None)) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        // Also when it exited: this is what unregisters the group.
        process::end(&mut child);
    }
}

impl Drop for Bitcoind {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Counts requests on each connection and simulates a lost reply to two RPCs.
    const FAKE_BITCOIND: &str = r#"#!/usr/bin/env python3
import json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
args = dict(a[1:].split("=", 1) for a in sys.argv[1:] if "=" in a)
class Rpc(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    calls = 0
    def do_POST(self):
        method = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["method"]
        self.calls += 1
        if method == "generatetodescriptor":
            self.server.generated += 1
        if method in ("getblockcount", "generatetodescriptor") and method not in self.server.lost:
            self.server.lost.add(method)
            self.close_connection = True
            return
        result = [self.calls, self.server.generated]
        body = json.dumps({"result": result, "error": None, "id": 1}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        if method == "stop":
            os._exit(0)
    def log_message(self, *a):
        pass
server = HTTPServer(("127.0.0.1", int(args["rpcport"])), Rpc)
server.lost = set()
server.generated = 0
os.makedirs(os.path.join(args["datadir"], "regtest"), exist_ok=True)
with open(os.path.join(args["datadir"], "regtest", ".cookie"), "w") as f:
    f.write("__cookie__:test")
server.serve_forever()
"#;

    #[test]
    fn reserved_ports_are_unavailable_until_dropped() {
        let reservation = free_ports((31200, 31300), 1, &[]).unwrap();
        let port = reservation[0];
        let range = (port, port);
        assert!(
            std::thread::spawn(move || free_ports(range, 1, &[]).is_err())
                .join()
                .unwrap()
        );
        drop(reservation);
        // Another process can bind the port as soon as it becomes available.
        assert!(!RESERVED.lock().unwrap().contains(&port));
    }

    /// The walk visits every port of the range exactly once, also when the range's size is a
    /// multiple of 7 (32200-32206 used to yield one port only).
    #[test]
    fn port_order_visits_every_port_once() {
        let mut ranges: Vec<(u16, u16)> = (0..=100).map(|n| (32200, 32200 + n)).collect();
        ranges.extend([(65529, 65535), (65535, 65535), (0, 30029), (0, 65535)]);
        for range in ranges {
            for seed in [0, 1, 6, 7, 12345, u32::MAX] {
                let mut seen: Vec<u16> = port_order(range, seed).collect();
                seen.sort_unstable();
                let all: Vec<u16> = (range.0..=range.1).collect();
                assert!(seen == all, "{range:?} from seed {seed}");
            }
        }
    }

    /// Adjacent process ids do not try the same ports first.
    #[test]
    fn port_order_spreads_adjacent_seeds() {
        for range in [(29000, 29999), (32200, 32269)] {
            let a: Vec<u16> = port_order(range, 0).take(2).collect();
            let b: Vec<u16> = port_order(range, 1).take(2).collect();
            assert!(a.iter().all(|p| !b.contains(p)), "{range:?}: {a:?} {b:?}");
        }
    }

    /// A fresh directory for one test, holding `script` as the executable `bitcoind`.
    fn fake(name: &str, script: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("bcs-bitcoind-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let binary = dir.join("bitcoind");
        std::fs::write(&binary, script).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        dir
    }

    fn with_fake_node(name: &str, check: impl FnOnce(&mut Bitcoind)) {
        if !Command::new("python3")
            .args(["-c", ""])
            .status()
            .is_ok_and(|s| s.success())
        {
            eprintln!("skipped: no python3");
            return;
        }
        let dir = fake(name, FAKE_BITCOIND);
        let ports = free_ports((29000, 29999), 2, &[]).unwrap();
        let mut node = Bitcoind::start(
            &dir.join("bitcoind"),
            &dir.join("data"),
            ports[0],
            ports[1],
            false,
            &[],
        )
        .unwrap();
        check(&mut node);
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// bitcoind runs in a process group of its own that is registered while it runs, so a signal
    /// to the runner ends it, and that is unregistered once it stopped.
    #[test]
    fn bitcoind_runs_in_a_registered_group() {
        with_fake_node("registered", |node| {
            let pid = node.child.as_ref().unwrap().id() as i32;
            // SAFETY: getpgid only reads the process's group.
            assert_eq!(unsafe { libc::getpgid(pid) }, pid);
            assert!(process::registered(pid));
            node.stop();
            assert!(!process::registered(pid));
            // SAFETY: signal 0 only checks that the process exists.
            assert_ne!(unsafe { libc::kill(pid, 0) }, 0, "bitcoind left");
        });
    }

    #[test]
    fn rpc_reuses_connections_and_retries_only_reads_after_a_lost_reply() {
        with_fake_node("keepalive", |node| {
            // Startup already made one request on this connection.
            assert_eq!(
                node.rpc("getbestblockhash", json!([])).unwrap(),
                json!([2, 0])
            );
            assert_eq!(node.rpc("getblockcount", json!([])).unwrap(), json!([1, 0]));
            assert_eq!(
                node.rpc("getbestblockhash", json!([])).unwrap(),
                json!([2, 0])
            );
            assert!(node
                .rpc("generatetodescriptor", json!([1, "raw(51)"]))
                .is_err());
            assert_eq!(
                node.rpc("getbestblockhash", json!([])).unwrap(),
                json!([1, 1])
            );
        });
    }

    /// A bitcoind that exits at startup is reported with its standard error and leaves no group
    /// registered.
    #[test]
    fn bitcoind_that_exits_at_startup_is_unregistered() {
        let dir = fake(
            "exits",
            "#!/bin/sh\necho $$ > \"$0.pid\"\necho 'cannot obtain a lock' >&2\nexit 3\n",
        );
        let e = Bitcoind::start(&dir.join("bitcoind"), &dir.join("data"), 1, 2, false, &[])
            .err()
            .unwrap();
        assert!(e.starts_with("bitcoind exited at startup"), "{e}");
        assert!(e.ends_with(": cannot obtain a lock"), "{e}");
        let pid: i32 = std::fs::read_to_string(dir.join("bitcoind.pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(!process::registered(pid));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn version_line() {
        assert_eq!(pinned_version(), "v32.1");
        assert!(version_matches(
            "Bitcoin Core daemon version v32.1.0",
            "v32.1"
        ));
        assert!(version_matches(
            "Bitcoin Core daemon version v32.1.0 bitcoind",
            "v32.1"
        ));
        assert!(version_matches("Bitcoin Core version v32.1", "v32.1"));
        assert!(!version_matches(
            "Bitcoin Core daemon version v32.0.0",
            "v32.1"
        ));
        assert!(!version_matches(
            "Bitcoin Core daemon version v32.1.0rc1",
            "v32.1"
        ));
        assert!(!version_matches(
            "Bitcoin Core daemon version v32.10.0",
            "v32.1"
        ));
        assert!(!version_matches(
            "Bitcoin Core daemon version v32.99.0-abc123",
            "v32.1"
        ));
        assert!(!version_matches("", "v32.1"));
    }

    /// A binary that prints another release is refused, with what it printed.
    #[test]
    fn another_release_is_refused() {
        let dir = fake(
            "version",
            "#!/bin/sh\necho 'Bitcoin Core daemon version v31.0.0'\n",
        );
        let e = check_version(&dir.join("bitcoind")).unwrap_err();
        assert!(e.contains("is not Bitcoin Core v32.1"), "{e}");
        assert!(e.contains("v31.0.0"), "{e}");
        std::fs::write(
            dir.join("bitcoind"),
            "#!/bin/sh\necho 'Bitcoin Core daemon version v32.1.0'\n",
        )
        .unwrap();
        check_version(&dir.join("bitcoind")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn base64_matches_rfc4648() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }
}

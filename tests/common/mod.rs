// A real sidecar process driven over its stdin/stdout protocol, for the
// integration tests that need more than one line of conversation with it.

#![allow(dead_code)] // each test binary uses its own part of this

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

// Generous on purpose: a slow CI runner should pass, and the failure these
// guard against is "never", not "late".
pub const READY_TIMEOUT: Duration = Duration::from_secs(60);
pub const RPC_TIMEOUT: Duration = Duration::from_secs(45);
pub const MESH_TIMEOUT: Duration = Duration::from_secs(90);
pub const DELIVERY_TIMEOUT: Duration = Duration::from_secs(60);

pub struct Sidecar {
    pub name: &'static str,
    pub endpoint_id: String,
    pub ticket: String,
    // What was read while waiting for something else.
    pub backlog: Vec<Value>,
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<Value>,
    next_id: u64,
    dir: PathBuf,
}

impl Sidecar {
    // Spawn one and wait for its `ready` event.
    pub fn spawn(name: &'static str) -> Self {
        let dir = std::env::temp_dir().join(format!("p2p-sidecar-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir); // stale state from a crashed prior run
        std::fs::create_dir_all(&dir).expect("create temp data dir");
        // The sidecar's own log goes to a file and is printed only when the
        // test fails (see Drop).
        let log = std::fs::File::create(dir.join("stderr.log")).expect("create stderr log");

        let mut child = Command::new(env!("CARGO_BIN_EXE_p2p-sidecar"))
            .arg("--data-dir")
            .arg(&dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(log))
            .spawn()
            .expect("spawn sidecar");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("piped stdout");

        // One JSON value per line is the protocol. A line that is not JSON,
        // or that holds a raw U+2028/U+2029 (where the real parent, Node's
        // readline, would cut it in two), is passed on as a marker that
        // next_line() turns into a failure.
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                let value = if line.contains(['\u{2028}', '\u{2029}']) {
                    json!({ "brokenLine": "raw line separator", "line": line })
                } else {
                    serde_json::from_str(&line)
                        .unwrap_or_else(|e| json!({ "brokenLine": e.to_string(), "line": line }))
                };
                if tx.send(value).is_err() { break; }
            }
        });

        let mut sidecar = Sidecar {
            name,
            endpoint_id: String::new(),
            ticket: String::new(),
            backlog: Vec::new(),
            child,
            stdin,
            lines,
            next_id: 0,
            dir,
        };
        let ready = sidecar.wait_for("ready", READY_TIMEOUT, |v| is_event(v, "ready"));
        sidecar.endpoint_id = ready["endpointId"].as_str().expect("endpointId").to_string();
        sidecar.ticket = ready["ticket"].as_str().expect("ticket").to_string();
        sidecar
    }

    fn next_line(&mut self, what: &str, deadline: Instant) -> Option<Value> {
        let left = deadline.saturating_duration_since(Instant::now());
        match self.lines.recv_timeout(left) {
            Ok(v) => {
                assert!(v.get("brokenLine").is_none(), "{}: a stdout line the parent could not read: {v}", self.name);
                Some(v)
            }
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => panic!("{}: stdout closed while waiting for {what}", self.name),
        }
    }

    // The next message that `want` accepts — from the backlog first.
    // Everything else read on the way is kept for later calls.
    pub fn wait_for(&mut self, what: &str, timeout: Duration, want: impl Fn(&Value) -> bool) -> Value {
        if let Some(i) = self.backlog.iter().position(&want) {
            return self.backlog.remove(i);
        }
        let deadline = Instant::now() + timeout;
        loop {
            match self.next_line(what, deadline) {
                Some(v) if want(&v) => return v,
                Some(v) => self.backlog.push(v),
                None => panic!(
                    "{}: timed out after {timeout:?} waiting for {what}; read meanwhile: {:?}",
                    self.name, self.backlog
                ),
            }
        }
    }

    // Read whatever arrives within `window` into the backlog.
    pub fn drain(&mut self, window: Duration) {
        let deadline = Instant::now() + window;
        while let Some(v) = self.next_line("anything", deadline) {
            self.backlog.push(v);
        }
    }

    // Nothing that `unwanted` accepts has arrived, or arrives within `window`.
    pub fn expect_none(&mut self, what: &str, window: Duration, unwanted: impl Fn(&Value) -> bool) {
        self.drain(window);
        if let Some(v) = self.backlog.iter().find(|v| unwanted(v)) {
            panic!("{}: got {what}: {v}", self.name);
        }
    }

    pub fn rpc(&mut self, mut req: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        req["id"] = json!(id);
        let stdin = self.stdin.as_mut().expect("stdin is open");
        writeln!(stdin, "{req}").expect("write request");
        stdin.flush().expect("flush request");
        self.wait_for(&format!("the answer to {req}"), RPC_TIMEOUT, |v| v["id"] == json!(id))
    }

    // A request that must succeed.
    pub fn ok(&mut self, req: Value) -> Value {
        let res = self.rpc(req.clone());
        assert_eq!(res["ok"], json!(true), "{}: {req} failed: {res}", self.name);
        res
    }

    // `status`, asked again until `done` accepts the answer.
    pub fn status_when(&mut self, what: &str, timeout: Duration, done: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + timeout;
        loop {
            let status = self.ok(json!({ "cmd": "status" }));
            if done(&status) { return status; }
            assert!(Instant::now() < deadline, "{}: timed out waiting for {what}; last status: {status}", self.name);
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    // Close stdin — the "parent died" signal — and expect a clean exit.
    pub fn shut_down(mut self) {
        drop(self.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                assert!(status.success(), "{} exited abnormally: {status}", self.name);
                return;
            }
            assert!(Instant::now() < deadline, "{} still alive 30 s after stdin EOF", self.name);
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    pub fn stderr_log(&self) -> String {
        std::fs::read_to_string(self.dir.join("stderr.log")).unwrap_or_default()
    }
}

impl Drop for Sidecar {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!("──── sidecar {} stderr ────\n{}", self.name, self.stderr_log());
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn is_event(v: &Value, name: &str) -> bool {
    v["event"] == json!(name)
}

pub fn is_plays_neighbor(v: &Value, up: bool, id: &str) -> bool {
    is_event(v, "playsNeighbor") && v["up"] == json!(up) && v["id"] == json!(id)
}

// A `play` event whose payload carries this `id`.
pub fn is_play(v: &Value, id: &str) -> bool {
    is_event(v, "play") && v["payload"]["id"] == json!(id)
}

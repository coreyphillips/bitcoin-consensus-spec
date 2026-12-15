//! A `custom` row must expect a level 1 field of its operation. A row whose `expect` is empty, or
//! holds only `script_error` or `reason`, passed on any successful answer. These run
//! `bcs-conformance --suite custom` with a stub harness and assert the exit status and verdict.

use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;

/// Answers `tx_check` with an invalid transaction, and `network_params` for `main` with a port and
/// a null challenge, or for any other network with a port alone.
const STUB: &str = r#"while IFS= read -r line; do
  id=${line#*'"id":'}; id=${id%%[,\}]*}
  case "$line" in
    *'"op":"info"'*) printf '{"id":%s,"ok":true,"name":"stub","version":"0","spec_version":"0","ops":["info","tx_check","network_params"]}\n' "$id";;
    *'"op":"tx_check"'*) printf '{"id":%s,"ok":true,"valid":false,"reason":"bad-txns-vin-empty"}\n' "$id";;
    *'"network":"main"'*) printf '{"id":%s,"ok":true,"default_port":8333,"signet_challenge":null}\n' "$id";;
    *) printf '{"id":%s,"ok":true,"default_port":18444}\n' "$id";;
  esac
done"#;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir =
            std::env::temp_dir().join(format!("bcs-custom-expect-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("custom")).unwrap();
        std::fs::write(dir.join("stub.sh"), STUB).unwrap();
        Dir(dir)
    }

    /// Writes `custom/<name>` with one row per expectation, the request first.
    fn file(&self, name: &str, rows: &[(Value, Value)]) -> PathBuf {
        let path = self.0.join("custom").join(name);
        let text: String = rows
            .iter()
            .map(|(request, expect)| json!({"name": "n", "request": request, "expect": expect}))
            .map(|row| format!("{row}\n"))
            .collect();
        std::fs::write(&path, text).unwrap();
        path
    }

    /// Runs the custom suite over every file written, and returns the exit code and stdout.
    fn run(&self, level2: bool, known: Option<&str>) -> (i32, String) {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_bcs-conformance"));
        cmd.args(["--suite", "custom", "--verbose", "--vectors"])
            .arg(&self.0)
            .arg("--impl")
            .arg(format!("sh '{}'", self.0.join("stub.sh").display()));
        if level2 {
            cmd.arg("--fail-on-level2");
        }
        if let Some(list) = known {
            let path = self.0.join("known.txt");
            std::fs::write(&path, list).unwrap();
            cmd.arg("--known-failures").arg(path);
        }
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        (out.status.code().expect("exited"), stdout)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tx_check() -> Value {
    json!({"op": "tx_check", "tx": "00"})
}

fn params(network: &str) -> Value {
    json!({"op": "network_params", "network": network})
}

fn verdict(stdout: &str) -> &str {
    stdout
        .lines()
        .find(|l| l.starts_with("RESULT: "))
        .unwrap_or_else(|| panic!("no RESULT line in:\n{stdout}"))
}

/// The cases and passed columns of the suite's row in the table.
fn counts(stdout: &str) -> (u64, u64) {
    let row: Vec<&str> = stdout
        .lines()
        .find(|l| l.starts_with("custom "))
        .unwrap_or_else(|| panic!("no custom row in:\n{stdout}"))
        .split_whitespace()
        .collect();
    (row[2].parse().unwrap(), row[3].parse().unwrap())
}

#[test]
fn a_row_without_a_level1_expectation_fails_the_run() {
    // Each would pass on the stub's answer: the reason matches it.
    let cases = [
        (json!({}), "expect is empty"),
        (
            json!({"reason": "bad-txns-vin-empty"}),
            "expect has no level 1 field of tx_check (it has reason)",
        ),
    ];
    for (expect, error) in cases {
        let dir = Dir::new("refused");
        let file = dir.file(
            "mixed.jsonl",
            &[
                (tx_check(), json!({"valid": false})),
                (tx_check(), expect.clone()),
                (params("main"), json!({"default_port": 8333})),
            ],
        );
        let defect = format!("{} line 2: {error}", file.display());
        for level2 in [false, true] {
            for known in [None, Some("custom mixed.jsonl line 2\n")] {
                let (code, out) = dir.run(level2, known);
                let what = format!("{expect} level2 {level2} known {known:?}:\n{out}");
                assert_eq!(code, 1, "{what}");
                assert_eq!(verdict(&out), "RESULT: FAIL", "{what}");
                assert!(out.contains(&defect), "{what}");
                assert!(
                    out.contains("add the expected value of at least one of valid"),
                    "{what}"
                );
            }
        }
    }
}

#[test]
fn partial_expectations_pass() {
    let dir = Dir::new("partial");
    dir.file(
        "partial.jsonl",
        &[
            (
                tx_check(),
                json!({"valid": false, "reason": "bad-txns-vin-empty"}),
            ),
            (params("main"), json!({"default_port": 8333})),
            (params("main"), json!({"signet_challenge": null})),
        ],
    );
    for level2 in [false, true] {
        let (code, out) = dir.run(level2, None);
        assert_eq!(code, 0, "level2 {level2}:\n{out}");
        assert_eq!(verdict(&out), "RESULT: PASS", "{out}");
        assert_eq!(counts(&out), (3, 3), "{out}");
    }
}

#[test]
fn a_missing_field_is_not_an_expected_null() {
    let dir = Dir::new("missing");
    // The stub leaves signet_challenge out of every network but main.
    dir.file(
        "missing.jsonl",
        &[(params("regtest"), json!({"signet_challenge": null}))],
    );
    for level2 in [false, true] {
        let (code, out) = dir.run(level2, None);
        assert_eq!(code, 1, "level2 {level2}:\n{out}");
        assert_eq!(verdict(&out), "RESULT: FAIL", "{out}");
        assert!(
            out.contains("signet_challenge: expected null, got no such field"),
            "{out}"
        );
    }
}

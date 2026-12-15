//! A corpus file must reach its checks from its own reset. One harness replays many files in turn
//! (each worker of `--jobs` keeps its own), so a check reached without that reset would read the
//! chain the previous file left. These run `bcs-conformance corpus` with a stub harness that keeps
//! its chain across files, as a real one does, and assert the exit status and the verdict. The
//! same holds for a file with a malformed event, which fails whatever the stub answers.

use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Keeps a height across requests: `chain_reset` sets it to 0, each block adds one, and
/// `chain_tip` answers `t<height>`. Before the first `chain_reset` every chain op fails, and a
/// `chain_reset` whose options carry `"refuse":true` fails and leaves the chain as it was.
const STUB: &str = r#"h=
while IFS= read -r line; do
  id=${line#*'"id":'}; id=${id%%[,\}]*}
  case "$line" in
    *'"op":"info"'*) printf '{"id":%s,"ok":true,"name":"stub","version":"0","spec_version":"0","ops":["info","chain_reset","chain_process_block","chain_process_headers","chain_invalidate","chain_tip"]}\n' "$id";;
    *'"refuse":true'*) printf '{"id":%s,"ok":false,"error":"bad_request","message":"refused"}\n' "$id";;
    *'"op":"chain_reset"'*) h=0; printf '{"id":%s,"ok":true}\n' "$id";;
    *) if [ -z "$h" ]; then
         printf '{"id":%s,"ok":false,"error":"bad_request","message":"chain_reset first"}\n' "$id"
       else
         case "$line" in
           *'"op":"chain_process_block"'*) h=$((h+1)); printf '{"id":%s,"ok":true,"result":"valid"}\n' "$id";;
           *'"op":"chain_tip"'*) printf '{"id":%s,"ok":true,"tip":"t%s","height":%s}\n' "$id" "$h" "$h";;
           *) printf '{"id":%s,"ok":false,"error":"internal","message":"stub"}\n' "$id";;
         esac
       fi;;
  esac
done"#;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir =
            std::env::temp_dir().join(format!("bcs-corpus-reset-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("stub.sh"), STUB).unwrap();
        Dir(dir)
    }

    /// Writes corpus file `<name>.jsonl.gz` with a meta event without counts, then `events`.
    fn corpus(&self, name: &str, events: &[Value]) -> PathBuf {
        let path = self.0.join(format!("{name}.jsonl.gz"));
        let mut gz = flate2::write::GzEncoder::new(
            std::fs::File::create(&path).unwrap(),
            flate2::Compression::fast(),
        );
        let meta = json!({"type": "meta", "format": "bcs-block-corpus", "format_version": 1,
                          "scenario": name});
        for row in std::iter::once(&meta).chain(events) {
            writeln!(gz, "{row}").unwrap();
        }
        gz.finish().unwrap();
        path
    }

    /// Runs the corpus suite over `files` in order, with both strict flags, and returns the exit
    /// code and stdout.
    fn run(&self, jobs: usize, files: &[&Path], known: Option<&str>) -> (i32, String) {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_bcs-conformance"));
        cmd.args(["corpus", "--impl"])
            .arg(format!("sh '{}'", self.0.join("stub.sh").display()))
            .args(["--fail-on-level2", "--fail-on-tips", "--jobs"])
            .arg(jobs.to_string());
        for f in files {
            cmd.arg("--corpus").arg(f);
        }
        if let Some(list) = known {
            let path = self.0.join("known.txt");
            std::fs::write(&path, list).unwrap();
            cmd.arg("--known-failures").arg(path);
        }
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let code = out.status.code().expect("exited");
        (code, stdout)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn reset(options: Value) -> Value {
    json!({"type": "reset", "network": "regtest", "options": options})
}

fn block() -> Value {
    json!({"type": "block", "hex": "00".repeat(80), "now": 1, "via": "rpc"})
}

fn check(n: u64, height: u64) -> Value {
    json!({"type": "check", "n": n, "tip": format!("t{height}"), "height": height})
}

fn verdict(stdout: &str) -> &str {
    stdout
        .lines()
        .find(|l| l.starts_with("RESULT: "))
        .unwrap_or_else(|| panic!("no RESULT line in:\n{stdout}"))
}

#[test]
fn a_file_without_a_reset_fails_whatever_ran_before_it() {
    let dir = Dir::new("absent");
    let a = dir.corpus("a", &[reset(json!({})), block(), check(1, 1)]);
    // Checks the tip `a` leaves, which a replay reading that chain would pass.
    let b = dir.corpus("b", &[check(1, 1)]);
    let defect = format!(
        "error: {}: event 0 (line 2) is a \"check\" event, not the reset a file starts with",
        b.display()
    );
    let mut runs: Vec<(usize, Vec<&Path>)> = vec![(1, vec![&b])];
    for jobs in [1, 2] {
        runs.push((jobs, vec![&a, &b]));
        runs.push((jobs, vec![&b, &a]));
    }
    // Entries for what the replay of `b` would fail with: the error at its check, and the check.
    let waiver = "corpus b errors from event 0\ncorpus b check 1\n";
    for (jobs, files) in runs {
        for known in [None, Some(waiver)] {
            let (code, out) = dir.run(jobs, &files, known);
            let what = format!("--jobs {jobs} {files:?} known {known:?}:\n{out}");
            assert_eq!(code, 1, "{what}");
            assert_eq!(verdict(&out), "RESULT: FAIL", "{what}");
            assert!(out.contains(&defect), "{what}");
        }
    }
}

#[test]
fn a_failed_reset_does_not_read_the_previous_chain() {
    let dir = Dir::new("refused");
    let a = dir.corpus("a", &[reset(json!({})), block(), check(1, 1)]);
    // The stub refuses this reset and keeps the chain of `a`, whose tip the check expects.
    let c = dir.corpus("c", &[reset(json!({"refuse": true})), check(1, 1)]);
    let waiver = "corpus c errors from event 0\n";
    let (code, out) = dir.run(1, &[&a, &c], Some(waiver));
    assert_eq!(code, 1, "{out}");
    assert_eq!(verdict(&out), "RESULT: FAIL", "{out}");
    assert!(
        out.contains("error: event 0 chain_reset: bad_request: refused"),
        "{out}"
    );
    assert!(
        out.contains(
            "error: the chain_reset of event 0 failed, replay stopped at event 1: \
             1 checks not replayed"
        ),
        "{out}"
    );
    // The refused reset is the harness's error and the list may waive it, unlike a file that
    // does not start with a reset; the check it left unreplayed still fails.
    assert!(!out.contains("not the reset a file starts with"), "{out}");
}

#[test]
fn files_that_start_with_a_reset_share_a_harness() {
    let dir = Dir::new("valid");
    let a = dir.corpus("a", &[reset(json!({})), block(), check(1, 1)]);
    let a2 = dir.corpus(
        "a2",
        &[
            reset(json!({})),
            check(1, 0),
            block(),
            block(),
            check(2, 2),
            json!({"type": "restart", "options": {}}),
            check(3, 2),
        ],
    );
    for jobs in [1, 2] {
        for files in [[&a, &a2], [&a2, &a]] {
            let (code, out) = dir.run(jobs, &files.map(PathBuf::as_path), None);
            assert_eq!(code, 0, "--jobs {jobs} {files:?}:\n{out}");
            assert_eq!(verdict(&out), "RESULT: PASS", "{out}");
        }
    }
}

#[test]
fn a_malformed_event_fails_whatever_the_list_waives() {
    let dir = Dir::new("malformed");
    let headers = json!({"type": "headers", "headers": ["0011"], "now": 1, "via": "rpc"});
    let mut delivery = block();
    delivery["via"] = json!("rppc");
    let mut work = check(1, 0);
    work["chainwork"] = json!(0);
    // The stub fails the headers request and accepts the rest. Before these fields were checked,
    // an entry for that error, or no entry, passed each file.
    let cases = [
        (
            "badheader",
            headers,
            "event 1 headers: headers[0] is 2 bytes, not 80",
        ),
        (
            "delivery",
            delivery,
            "event 1 block: via is \"rppc\", not \"p2p\" or \"rpc\"",
        ),
        (
            "wrongwork",
            work,
            "event 1 check: chainwork is 0, not 64 hex digits",
        ),
    ];
    for (name, event, error) in cases {
        let file = dir.corpus(name, &[reset(json!({})), event]);
        let waiver = format!("corpus {name} errors from event 1\n");
        for known in [None, Some(waiver.as_str())] {
            let (code, out) = dir.run(1, &[&file], known);
            let what = format!("{name} known {known:?}:\n{out}");
            assert_eq!(code, 1, "{what}");
            assert_eq!(verdict(&out), "RESULT: FAIL", "{what}");
            // The file's row, then its error.
            let lines: Vec<&str> = out.lines().collect();
            let at = lines
                .iter()
                .position(|l| l.trim() == format!("error: {error}"));
            assert!(
                at.is_some_and(|i| lines[i - 1].starts_with(&format!("{name} "))),
                "{what}"
            );
        }
    }
}

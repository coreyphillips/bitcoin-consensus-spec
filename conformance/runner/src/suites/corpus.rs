//! The `corpus` suite: replays the block scenarios of conformance/CORPUS.md.
//!
//! A file whose first event is not a `reset` is refused before anything is sent: a harness replays
//! many files in turn, and a check reached before the file's own reset would read the chain of the
//! one before it. So is a file with a malformed field (a header that is not 80 bytes of hex, a
//! `via` other than `p2p` or `rpc`, a `requested` that is not a boolean, a check `chainwork` that
//! is not 64 hex digits): the checks after an event the replay could not send would read a chain
//! the file does not describe. An optional field that is absent is no defect. Each other
//! `*.jsonl.gz` file is replayed exactly as CORPUS.md section 4 says:
//!
//! - `reset` becomes `chain_reset` (the returned genesis must equal the event's `genesis`);
//! - `block`, `headers` and `invalidate` become `chain_process_block` (with `now`, `via` and
//!   `requested` when present), `chain_process_headers` (with `now` and `via`) and
//!   `chain_invalidate` (with `hash` and `now`);
//! - `restart` becomes `chain_reset` with the new options followed by every `block`, `headers` and
//!   `invalidate` request sent since the last `reset`, again (responses not scored). With
//!   `--restart-shortcut`, a restart whose options equal the ones in force sends nothing;
//! - `check` becomes `chain_tip` (level 0, which compares `chainwork` too when the check carries
//!   it), `chain_tips` when the check carries `tips` (level 1),
//!   and `utxo_hash` when it carries `utxo` (level 2). A harness that does not list `chain_tips`,
//!   or `utxo_hash` (an implementation that keeps no UTXO set, PROTOCOL.md section 4.13), is not
//!   asked; each such check counts at its level as not compared, and so as failed. A call that
//!   fails is an error and fails the comparison too.
//!
//! Level 0 at normative checks is required, and so is level 1 with `--fail-on-tips`. Non-normative
//! level 0 checks, level 1 without that flag and level 2 are reported separately. A harness error
//! (`ok: false`, a crash) or a corrupt file is a failure. A file's replay stops after more than
//! `MAX_ERRORS` errors, or after a `reset` whose `chain_reset` fails (the harness's chain is then
//! unknown, and may be the previous file's), and each check it leaves fails at every level it
//! carries, as a failed call would. `--known-failures` names a level 0 failure as
//! `<file> check <n>`, a tip set that differs as `<file> check <n> tips` and a file's errors as
//! `<file> errors from event <n>`, `<n>` being the event whose replay recorded the first one. No
//! entry waives the errors of a file with a defect: the file or a block sidecar cannot be read,
//! the file does not start with a reset or has a malformed field, or an event cannot be replayed
//! as it stands. The events a stopped replay leaves are still read for defects, though not sent.

use crate::check::{short_hash, shorten, Ctx};
use crate::hex;
use crate::tx::sha256d;
use flate2::read::MultiGzDecoder;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub const FORMAT: &str = "bcs-block-corpus";
pub const FORMAT_VERSION: u64 = 1;

/// How many events before a diverging check are shown with `--verbose`.
const DIAGNOSTIC_EVENTS: usize = 40;
/// How many further mismatches per file and level are printed with `--verbose`.
const MAX_MISMATCH_LINES: usize = 20;
/// A file's replay stops once it has recorded more errors than this.
const MAX_ERRORS: usize = 20;
/// How many of a file's errors the details list, besides the one saying the replay stopped.
const SHOWN_ERRORS: usize = 5;

/// Every `*.jsonl.gz` file in the given directories (sorted by name) and every file given
/// directly. Two files with the same name (`file_name`) are refused, the same file selected twice
/// too: failures and `--known-failures` entries name a file by that name alone.
pub fn corpus_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    for p in paths {
        if p.is_dir() {
            let mut found: Vec<PathBuf> = std::fs::read_dir(p)
                .map_err(|e| format!("cannot read {}: {e}", p.display()))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|f| f.to_string_lossy().ends_with(".jsonl.gz"))
                .collect();
            found.sort();
            files.extend(found);
        } else if p.is_file() {
            files.push(p.clone());
        } else {
            return Err(format!("{} does not exist", p.display()));
        }
    }
    let mut seen: BTreeMap<String, &PathBuf> = BTreeMap::new();
    for f in &files {
        let name = file_name(f);
        if let Some(first) = seen.insert(name.clone(), f) {
            return Err(format!(
                "{} and {} are both named {name}: failures and --known-failures entries \
                 name a corpus file by its name alone",
                first.display(),
                f.display()
            ));
        }
    }
    Ok(files)
}

/// The name a corpus file's failures and `--known-failures` entries use: its file name without
/// `.jsonl.gz`.
pub fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_default()
        .trim_end_matches(".jsonl.gz")
        .to_string()
}

/// Whether `--known-failures` corpus entry `entry` names a check or the errors of file `file`.
fn names_file(file: &str, entry: &str) -> bool {
    entry
        .strip_prefix(file)
        .and_then(|rest| rest.strip_prefix(' '))
        .is_some_and(|rest| {
            rest.starts_with("check ") || rest == "errors" || rest.starts_with("errors from event ")
        })
}

/// Reads one corpus file: the `meta` event and every following event.
pub fn read_events(path: &Path) -> Result<(Value, Vec<Value>), String> {
    let file =
        std::fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let reader = BufReader::new(MultiGzDecoder::new(file));
    let mut lines = reader.lines();
    let first = lines
        .next()
        .ok_or_else(|| format!("{}: empty file", path.display()))?
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let meta: Value =
        serde_json::from_str(&first).map_err(|e| format!("{}: line 1: {e}", path.display()))?;
    if meta["type"] != "meta" {
        return Err(format!(
            "{}: the first line is not a meta event",
            path.display()
        ));
    }
    if meta["format"] != FORMAT || meta["format_version"].as_u64() != Some(FORMAT_VERSION) {
        return Err(format!(
            "{}: unsupported format {} version {} (this runner reads {FORMAT} version {FORMAT_VERSION})",
            path.display(),
            meta["format"],
            meta["format_version"]
        ));
    }
    let mut events = Vec::new();
    for (i, line) in lines.enumerate() {
        let line = line.map_err(|e| format!("{}: {e}", path.display()))?;
        if line.trim().is_empty() {
            continue;
        }
        events.push(
            serde_json::from_str(&line)
                .map_err(|e| format!("{}: line {}: {e}", path.display(), i + 2))?,
        );
    }
    check_counts(&meta, &events).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((meta, events))
}

/// Compares the meta event's `counts` with the events read. A file cut short at a line boundary
/// still decompresses and parses; only the counts written when it was recorded show that events
/// are missing. A file without `counts` is not checked (CORPUS.md does not require it).
fn check_counts(meta: &Value, events: &[Value]) -> Result<(), String> {
    let Some(counts) = meta.get("counts") else {
        return Ok(());
    };
    let counts = counts.as_object().ok_or("meta counts is not an object")?;
    let of_type = |t: &str| events.iter().filter(|e| e["type"] == t).count();
    let mut wrong = Vec::new();
    for (key, want) in counts {
        let got = match key.as_str() {
            "events" => events.len(),
            "blocks" => of_type("block"),
            "headers" => of_type("headers"),
            "invalidate" => of_type("invalidate"),
            "restart" => of_type("restart"),
            "checks" => of_type("check"),
            "normative_checks" => events
                .iter()
                .filter(|e| e["type"] == "check" && e["normative"].as_bool().unwrap_or(true))
                .count(),
            _ => continue,
        };
        let want = want
            .as_u64()
            .ok_or_else(|| format!("meta counts.{key} is not a count"))?;
        if got as u64 != want {
            wrong.push(format!("{got} {key}, meta says {want}"));
        }
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "the file does not hold the events it was recorded with: {}",
            wrong.join("; ")
        ))
    }
}

/// Refuses events that do not start with a `reset` (CORPUS.md section 2.2: always the second line).
/// Not part of `read_events`: interop and peer-sync read a file for its final chain and never
/// replay it into a harness that holds an earlier file's chain.
fn starts_with_reset(events: &[Value]) -> Result<(), String> {
    let Some(first) = events.first() else {
        return Err("no event after the meta event, so no reset (CORPUS.md section 2.2)".into());
    };
    if first["type"] == "reset" {
        return Ok(());
    }
    let reset = match events.iter().position(|e| e["type"] == "reset") {
        Some(i) => format!("the first reset is event {i}"),
        None => "the file has no reset".into(),
    };
    Err(format!(
        "event 0 (line 2) is a {} event, not the reset a file starts with \
         (CORPUS.md section 2.2); {reset}",
        first["type"]
    ))
}

/// The serialized block of a `block` event: its `hex`, or the bytes of its blob (checked against
/// `sha256` and `size`). The block hash is checked against `hash`.
pub fn block_bytes(ev: &Value, base: &Path) -> Result<Vec<u8>, String> {
    let bytes = if let Some(h) = ev["hex"].as_str() {
        hex::decode(h)?
    } else if let Some(blob) = ev["blob"].as_str() {
        let path = base.join(blob);
        let file = std::fs::File::open(&path)
            .map_err(|e| format!("cannot open blob {}: {e}", path.display()))?;
        let mut bytes = Vec::new();
        MultiGzDecoder::new(file)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("cannot read blob {}: {e}", path.display()))?;
        if let Some(size) = ev["size"].as_u64() {
            if bytes.len() as u64 != size {
                return Err(format!(
                    "blob {blob} has {} bytes, the event says {size}",
                    bytes.len()
                ));
            }
        }
        if let Some(sha) = ev["sha256"].as_str() {
            if hex::encode(&Sha256::digest(&bytes)) != sha {
                return Err(format!("blob {blob} does not match its sha256"));
            }
        }
        bytes
    } else {
        return Err("block event without hex or blob".into());
    };
    if bytes.len() < 80 {
        return Err("block shorter than a header".into());
    }
    if let Some(hash) = ev["hash"].as_str() {
        let got = hex::encode_reversed(&sha256d(&bytes[..80]));
        if got != hash {
            return Err(format!("block hash is {got}, the event says {hash}"));
        }
    }
    Ok(bytes)
}

/// Request fields (without braces) of a map.
fn body(fields: Map<String, Value>) -> String {
    let s = Value::Object(fields).to_string();
    s[1..s.len() - 1].to_string()
}

/// The `via` of a `block` or `headers` event, if it has one. A value other than `"p2p"` or `"rpc"`
/// is an error, `null` too: a harness would read it as absent and deliver the default way.
fn event_via(ev: &Value) -> Result<Option<&Value>, String> {
    match ev.get("via") {
        None => Ok(None),
        Some(v) if matches!(v.as_str(), Some("p2p" | "rpc")) => Ok(Some(v)),
        Some(v) => Err(format!("via is {v}, not \"p2p\" or \"rpc\"")),
    }
}

/// The `requested` of a `block` event, if it has one: a boolean.
fn event_requested(ev: &Value) -> Result<Option<&Value>, String> {
    match ev.get("requested") {
        None => Ok(None),
        Some(r @ Value::Bool(_)) => Ok(Some(r)),
        Some(r) => Err(format!("requested is {r}, not a boolean")),
    }
}

/// The headers of a `headers` event, each 80 bytes of hex, as lowercase hex (as a block's hex is
/// sent).
fn event_headers(ev: &Value) -> Result<Vec<Value>, String> {
    let headers = ev["headers"]
        .as_array()
        .ok_or("headers event without headers")?;
    let mut sent = Vec::with_capacity(headers.len());
    for (i, h) in headers.iter().enumerate() {
        let bytes = h
            .as_str()
            .ok_or_else(|| format!("headers[{i}] is {h}, not a hex string"))
            .and_then(|s| hex::decode(s).map_err(|e| format!("headers[{i}]: {e}")))?;
        if bytes.len() != 80 {
            return Err(format!("headers[{i}] is {} bytes, not 80", bytes.len()));
        }
        sent.push(json!(hex::encode(&bytes)));
    }
    Ok(sent)
}

/// The `chainwork` a check expects, if it carries one: 64 hex digits (CORPUS.md section 2.7).
fn check_chainwork(ev: &Value) -> Result<Option<&str>, String> {
    let Some(w) = ev.get("chainwork") else {
        return Ok(None);
    };
    match w.as_str() {
        Some(s) if s.len() == 64 && hex::decode(s).is_ok() => Ok(Some(s)),
        _ => Err(format!("chainwork is {w}, not 64 hex digits")),
    }
}

/// Every malformed header, `via`, `requested` and check `chainwork` of a file, each as the error
/// the file is refused with. These are checked before anything is sent: once the replay skipped
/// an event it could not send, every check after it would read a chain the file does not
/// describe, and fail against an implementation that is right.
fn malformed_fields(events: &[Value]) -> Vec<String> {
    let mut found = Vec::new();
    for (i, ev) in events.iter().enumerate() {
        let checked = match ev["type"].as_str() {
            Some("block") => event_via(ev).and(event_requested(ev)).map(drop),
            Some("headers") => event_headers(ev).and(event_via(ev)).map(drop),
            Some("check") => check_chainwork(ev).map(drop),
            _ => Ok(()),
        };
        if let Err(e) = checked {
            found.push(format!(
                "event {i} {}: {e}",
                ev["type"].as_str().unwrap_or("")
            ));
        }
    }
    found
}

/// The protocol request of a `block`, `headers` or `invalidate` event: (op, fields). A field the
/// request carries is checked here, so that a malformed one is the file's error, not the
/// harness's. A header's proof of work and a block's contents are left to the harness.
pub fn event_request(ev: &Value, base: &Path) -> Result<(&'static str, String), String> {
    let mut f = Map::new();
    let now = ev["now"].as_i64().ok_or("event without integer now")?;
    match ev["type"].as_str() {
        Some("block") => {
            f.insert("block".into(), json!(hex::encode(&block_bytes(ev, base)?)));
            f.insert("now".into(), json!(now));
            if let Some(via) = event_via(ev)? {
                f.insert("via".into(), via.clone());
            }
            if let Some(requested) = event_requested(ev)? {
                f.insert("requested".into(), requested.clone());
            }
            Ok(("chain_process_block", body(f)))
        }
        Some("headers") => {
            f.insert("headers".into(), Value::Array(event_headers(ev)?));
            f.insert("now".into(), json!(now));
            if let Some(via) = event_via(ev)? {
                f.insert("via".into(), via.clone());
            }
            Ok(("chain_process_headers", body(f)))
        }
        Some("invalidate") => {
            f.insert("hash".into(), ev["hash"].clone());
            f.insert("now".into(), json!(now));
            Ok(("chain_invalidate", body(f)))
        }
        other => Err(format!("not a chain event: {other:?}")),
    }
}

/// Results of one file.
#[derive(Default)]
pub struct FileResult {
    pub name: String,
    pub events: u64,
    /// Every check of the file, the ones after a stop on too many errors too (`*_skipped`).
    pub checks: u64,
    pub normative: u64,
    /// Normative checks that compare the chain work too.
    pub chainwork: u64,
    pub l0_fail: u64,
    /// Normative checks that failed as `--known-failures` says (not in `l0_fail`).
    pub l0_known: u64,
    /// Normative checks after the replay stopped (also counted in `normative`, and in `l0_fail`
    /// or `l0_known`).
    pub l0_skipped: u64,
    pub l0_other: u64,
    pub l0_other_fail: u64,
    /// Non-normative checks after the replay stopped (also counted in `l0_other` and
    /// `l0_other_fail`).
    pub l0_other_skipped: u64,
    /// Level 1 checks. A `chain_tips` call that failed is an error and a tip set that differs.
    pub l1: u64,
    pub l1_fail: u64,
    /// Tip sets that differ as `--known-failures` says (not in `l1_fail`).
    pub l1_known: u64,
    /// Level 1 checks not compared because the harness does not list `chain_tips` (also counted
    /// in `l1_fail`).
    pub l1_uncompared: u64,
    /// Level 1 checks after the replay stopped (also counted in `l1`, and in `l1_fail` or
    /// `l1_known`).
    pub l1_skipped: u64,
    /// Level 2 checks. A `utxo_hash` call that failed is an error and a mismatch.
    pub l2: u64,
    pub l2_fail: u64,
    /// Level 2 checks not compared because the harness does not list `utxo_hash` (also counted
    /// in `l2_fail`).
    pub l2_uncompared: u64,
    /// Level 2 checks after the replay stopped (also counted in `l2` and `l2_fail`).
    pub l2_skipped: u64,
    pub restarts: u64,
    pub restarts_skipped: u64,
    pub redelivered: u64,
    /// The last one says so when the replay stopped.
    pub errors: Vec<String>,
    /// The 0-based index of the first event the replay did not reach after it stopped on too many
    /// errors or a failed reset.
    pub stopped_at: Option<usize>,
    /// The 0-based index of the event whose replay recorded the first error; none for a file
    /// that could not be read.
    pub first_error_event: Option<usize>,
    /// The index in `errors` of the first error the file caused rather than the harness: the
    /// file or a block sidecar cannot be read, the file does not start with a reset, or an event
    /// cannot be replayed as it stands.
    pub defect: Option<usize>,
    pub outcomes: BTreeMap<String, u64>,
    pub seconds: f64,
}

impl FileResult {
    /// Records `idx` as the event of the first error when this is the first time there is one.
    /// Called once each event's replay is over.
    fn note_first_error(&mut self, idx: usize) {
        if self.first_error_event.is_none() && !self.errors.is_empty() {
            self.first_error_event = Some(idx);
        }
    }

    /// How `--known-failures` names this file's errors.
    pub fn errors_location(&self) -> String {
        match self.first_error_event {
            Some(idx) => format!("{} errors from event {idx}", self.name),
            None => format!("{} errors", self.name),
        }
    }

    /// Records error `e`, which the file caused rather than the harness.
    fn push_defect(&mut self, e: String) {
        self.defect.get_or_insert(self.errors.len());
        self.errors.push(e);
    }

    /// Whether `--known-failures` waives this file's errors, given `take` for the corpus suite:
    /// an entry names them by the event of the first one, or as `<file> errors` wherever they
    /// start. An entry is for the harness's errors, so none waives a file with a defect, which
    /// may also have kept the harness from the event the entry names.
    pub fn errors_waived(&self, take: &mut dyn FnMut(&str) -> bool) -> bool {
        self.defect.is_none()
            && (take(&self.errors_location()) || take(&format!("{} errors", self.name)))
    }
}

fn tip_text(v: &Value) -> String {
    match (v["tip"].as_str(), v["height"].as_i64()) {
        (Some(t), Some(h)) => format!("{} height {h}", short_hash(t)),
        _ => "(no tip)".to_string(),
    }
}

/// One line describing an event and the harness's answer, for divergence reports.
fn describe_event(idx: usize, ev: &Value, answer: &Result<Map<String, Value>, String>) -> String {
    let t = ev["type"].as_str().unwrap_or("?");
    let mut s = format!("event {idx} (line {}) {t}", idx + 2);
    match t {
        "block" => {
            s.push_str(&format!(
                " {}",
                short_hash(ev["hash"].as_str().unwrap_or("?"))
            ));
            if let Some(via) = ev["via"].as_str() {
                s.push_str(&format!(" via {via}"));
            }
            if let Some(r) = ev["requested"].as_bool() {
                s.push_str(&format!(" requested={r}"));
            }
        }
        "headers" => {
            let n = ev["headers"].as_array().map_or(0, |a| a.len());
            s.push_str(&format!(" ({n} headers)"));
            if let Some(via) = ev["via"].as_str() {
                s.push_str(&format!(" via {via}"));
            }
        }
        "invalidate" => s.push_str(&format!(
            " {}",
            short_hash(ev["hash"].as_str().unwrap_or("?"))
        )),
        _ => {}
    }
    if let Some(now) = ev["now"].as_i64() {
        s.push_str(&format!(" now {now}"));
    }
    match answer {
        Err(e) => s.push_str(&format!(" -> ERROR {e}")),
        Ok(a) => {
            let a = Value::Object(a.clone());
            if let Some(r) = a["result"].as_str() {
                s.push_str(&format!(" -> {r}"));
            } else {
                s.push_str(" ->");
            }
            if let Some(reason) = a["reason"].as_str() {
                s.push_str(&format!(" ({reason})"));
            }
            if let Some(i) = a["index"].as_i64() {
                s.push_str(&format!(" at index {i}"));
            }
            if a.get("tip").is_some() {
                s.push_str(&format!(", tip {}", tip_text(&a)));
            }
            if let Some(b) = a["best_header"].as_str() {
                s.push_str(&format!(", best header {}", short_hash(b)));
            }
        }
    }
    s
}

type Triple = (String, i64, String);

fn tips_set(v: &Value) -> BTreeSet<Triple> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|t| {
                    (
                        t["hash"].as_str().unwrap_or("").to_string(),
                        t["height"].as_i64().unwrap_or(-1),
                        t["status"].as_str().unwrap_or("").to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Where a check is, after its name: `(event <idx>, line <line>, <label>)`.
fn check_at(idx: usize, ev: &Value) -> String {
    let label = ev["label"].as_str().unwrap_or("");
    format!(
        "(event {idx}, line {}{}{})",
        idx + 2,
        if label.is_empty() { "" } else { ", " },
        label
    )
}

/// Counts check `ev` (event `idx`), which a stopped replay did not reach, as failed at every level
/// it carries, unless `--known-failures` names it at that level.
fn skip_check(
    ctx: &Ctx,
    r: &mut FileResult,
    idx: usize,
    ev: &Value,
    fail_on_tips: bool,
    printed: &mut [usize; 3],
) {
    let n = ev["n"].as_i64().unwrap_or(-1);
    let at = check_at(idx, ev);
    r.checks += 1;
    if ev["normative"].as_bool().unwrap_or(true) {
        r.normative += 1;
        r.chainwork += u64::from(ev.get("chainwork").is_some());
        r.l0_skipped += 1;
        let known = crate::known::take("corpus", &format!("{} check {n}", r.name));
        if known {
            r.l0_known += 1;
        } else {
            r.l0_fail += 1;
        }
        if ctx.verbose && (known || printed[0] < MAX_MISMATCH_LINES) {
            let tag = if known { "KNOWN" } else { "FAIL" };
            println!("{tag:<8} [corpus] {} check {n} {at}: not replayed", r.name);
        }
        printed[0] += usize::from(!known);
    } else {
        r.l0_other += 1;
        r.l0_other_fail += 1;
        r.l0_other_skipped += 1;
    }
    if ev.get("tips").is_some() {
        r.l1 += 1;
        r.l1_skipped += 1;
        let known = crate::known::take("corpus", &format!("{} check {n} tips", r.name));
        if known {
            r.l1_known += 1;
        } else {
            r.l1_fail += 1;
        }
        if ctx.verbose && (known || printed[1] < MAX_MISMATCH_LINES) {
            let tag = match (known, fail_on_tips) {
                (true, _) => "KNOWN",
                (false, true) => "FAIL",
                (false, false) => "LEVEL1",
            };
            println!(
                "{tag:<8} [corpus] {} check {n} tips {at}: not replayed",
                r.name
            );
        }
        printed[1] += usize::from(!known);
    }
    if ev.get("utxo").is_some() {
        r.l2 += 1;
        r.l2_fail += 1;
        r.l2_skipped += 1;
    }
}

/// Replays one file through the harness. `fail_on_tips` only changes how a tip set that differs
/// is printed; `run` decides whether it fails.
pub fn replay_file(
    ctx: &mut Ctx,
    path: &Path,
    restart_shortcut: bool,
    fail_on_tips: bool,
) -> FileResult {
    let started = Instant::now();
    let name = file_name(path);
    let mut r = FileResult {
        name: name.clone(),
        ..Default::default()
    };
    let base = path.parent().unwrap_or(Path::new(".")).to_path_buf();
    let (_meta, events) = match read_events(path) {
        Ok(x) => x,
        Err(e) => {
            // The error fails the run. The entries naming this file may still be needed once
            // it is restored, so they are not reported stale.
            crate::known::unreached("corpus", |entry| names_file(&name, entry));
            r.push_defect(e);
            return r;
        }
    };
    r.events = events.len() as u64;
    if let Err(e) = starts_with_reset(&events) {
        crate::known::unreached("corpus", |entry| names_file(&name, entry));
        r.push_defect(format!("{}: {e}", path.display()));
        return r;
    }
    let malformed = malformed_fields(&events);
    if !malformed.is_empty() {
        crate::known::unreached("corpus", |entry| names_file(&name, entry));
        for e in malformed {
            r.push_defect(e);
        }
        return r;
    }

    let mut network = Value::Null;
    let mut options = Value::Object(Map::new());
    // The event of a reset whose chain_reset failed: the harness may still hold the chain of an
    // earlier file, so nothing after it is sent.
    let mut failed_reset: Option<usize> = None;
    let mut prefix: Vec<&Value> = Vec::new();
    let mut recent: Vec<String> = Vec::new();
    let mut diverged = false;
    let mut printed = [0usize; 3];

    let call = |ctx: &mut Ctx, op: &str, fields: &str| -> Result<Map<String, Value>, String> {
        ctx.harness.call(op, fields).map_err(|e| e.to_string())
    };

    for (idx, ev) in events.iter().enumerate() {
        // Here and not after the match: its arms can `continue`.
        if let Some(prev) = idx.checked_sub(1) {
            r.note_first_error(prev);
        }
        let stop = match failed_reset {
            Some(at) => Some(format!("the chain_reset of event {at} failed")),
            None if r.errors.len() > MAX_ERRORS => Some("too many errors".to_string()),
            None => None,
        };
        if let Some(why) = stop {
            // Every check left is counted at each of its levels and fails there, as a failed call
            // would: an entry waiving the file's errors must not pass the checks the stop leaves
            // unchecked. Each takes the entry that would waive it had it been replayed.
            // Every chain event left is still built, though not sent, so that a defect past the
            // stop, such as a missing sidecar, fails the file whatever the list waives.
            let reached = r.checks;
            for (i, ev) in events.iter().enumerate().skip(idx) {
                match ev["type"].as_str().unwrap_or("") {
                    "check" => skip_check(ctx, &mut r, i, ev, fail_on_tips, &mut printed),
                    kind @ ("block" | "headers" | "invalidate") => {
                        if let Err(e) = event_request(ev, &base) {
                            r.push_defect(format!("event {i} {kind}: {e}"));
                        }
                    }
                    "reset" | "restart" => {}
                    "meta" => r.push_defect(format!("event {i}: a second meta event")),
                    other => r.push_defect(format!("event {i}: unknown event type {other:?}")),
                }
            }
            r.stopped_at = Some(idx);
            r.errors.push(format!(
                "{why}, replay stopped at event {idx}: {} checks not replayed \
                 ({} normative, {} with a tip set, {} with a UTXO hash)",
                r.checks - reached,
                r.l0_skipped,
                r.l1_skipped,
                r.l2_skipped
            ));
            break;
        }
        let kind = ev["type"].as_str().unwrap_or("");
        match kind {
            "reset" => {
                let opts = ev.get("options").cloned().unwrap_or_else(|| json!({}));
                let mut f = Map::new();
                f.insert("network".into(), ev["network"].clone());
                f.insert("options".into(), opts.clone());
                match call(ctx, "chain_reset", &body(f)) {
                    Ok(a) => {
                        if let Some(want) = ev["genesis"].as_str() {
                            match a.get("genesis").and_then(Value::as_str) {
                                Some(got) if got == want => {}
                                Some(got) => {
                                    r.errors.push(format!(
                                        "event {idx}: chain_reset returned genesis {got}, expected {want}"
                                    ));
                                    failed_reset = Some(idx);
                                }
                                None => {
                                    r.errors.push(format!(
                                        "event {idx}: chain_reset returned no genesis, expected {want}"
                                    ));
                                    failed_reset = Some(idx);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        r.errors.push(format!("event {idx} chain_reset: {e}"));
                        failed_reset = Some(idx);
                    }
                }
                network = ev["network"].clone();
                options = opts;
                prefix.clear();
                recent.clear();
            }
            "restart" => {
                r.restarts += 1;
                let new_options = ev.get("options").cloned().unwrap_or_else(|| json!({}));
                if restart_shortcut && new_options == options {
                    r.restarts_skipped += 1;
                    if ctx.verbose {
                        recent.push(format!(
                            "event {idx} restart (same options, skipped by the shortcut)"
                        ));
                    }
                    continue;
                }
                options = new_options;
                let mut f = Map::new();
                f.insert("network".into(), network.clone());
                f.insert("options".into(), options.clone());
                if let Err(e) = call(ctx, "chain_reset", &body(f)) {
                    r.errors
                        .push(format!("event {idx} restart chain_reset: {e}"));
                    continue;
                }
                for pev in &prefix {
                    r.redelivered += 1;
                    match event_request(pev, &base) {
                        Ok((op, fields)) => {
                            if let Err(e) = call(ctx, op, &fields) {
                                r.errors
                                    .push(format!("event {idx} (re-delivery after restart): {e}"));
                            }
                        }
                        Err(e) => {
                            r.push_defect(format!("event {idx} (re-delivery after restart): {e}"))
                        }
                    }
                }
                if ctx.verbose {
                    let tip = call(ctx, "chain_tip", "")
                        .map(|a| tip_text(&Value::Object(a)))
                        .unwrap_or_else(|e| e);
                    recent.push(format!(
                        "event {idx} restart with options {options} ({} events re-delivered), tip after: {tip}",
                        prefix.len()
                    ));
                }
            }
            "block" | "headers" | "invalidate" => {
                let answer = match event_request(ev, &base) {
                    Ok((op, fields)) => {
                        let answer = call(ctx, op, &fields);
                        if let Err(e) = &answer {
                            r.errors.push(format!("event {idx} {kind}: {e}"));
                        }
                        answer
                    }
                    Err(e) => {
                        r.push_defect(format!("event {idx} {kind}: {e}"));
                        Err(e)
                    }
                };
                if let Ok(a) = &answer {
                    let outcome = a.get("result").and_then(Value::as_str).unwrap_or("ok");
                    *r.outcomes.entry(format!("{kind}:{outcome}")).or_default() += 1;
                }
                if ctx.verbose {
                    recent.push(describe_event(idx, ev, &answer));
                    if recent.len() > DIAGNOSTIC_EVENTS {
                        recent.remove(0);
                    }
                }
                prefix.push(ev);
            }
            "check" => {
                r.checks += 1;
                let normative = ev["normative"].as_bool().unwrap_or(true);
                let n = ev["n"].as_i64().unwrap_or(-1);
                let want = format!(
                    "{} height {}",
                    short_hash(ev["tip"].as_str().unwrap_or("?")),
                    ev["height"]
                );
                let at = check_at(idx, ev);
                let loc = format!("{name} check {n} {at}");
                // Level 0, with the chain work when the check carries it (`malformed_fields`
                // refused the file if that is not 64 hex digits).
                let want_work = ev.get("chainwork").and_then(Value::as_str);
                let got = call(ctx, "chain_tip", "");
                let got_work = got
                    .as_ref()
                    .ok()
                    .and_then(|a| a.get("chainwork"))
                    .and_then(Value::as_str);
                let matched = match &got {
                    Ok(a) => {
                        a.get("tip").and_then(Value::as_str) == ev["tip"].as_str()
                            && a.get("height").and_then(Value::as_i64) == ev["height"].as_i64()
                            && want_work
                                .is_none_or(|w| got_work.is_some_and(|g| g.eq_ignore_ascii_case(w)))
                    }
                    Err(_) => false,
                };
                if let Err(e) = &got {
                    r.errors.push(format!("{loc}: chain_tip: {e}"));
                }
                let mut got_text = match &got {
                    Ok(a) => tip_text(&Value::Object(a.clone())),
                    Err(e) => format!("error: {e}"),
                };
                if let (Some(w), Ok(_)) = (want_work, &got) {
                    // After the tips, so that the line keeps the form mutation/run.py reads.
                    got_text += &format!(
                        "; chainwork expected {w}, got {}",
                        got_work.unwrap_or("(none)")
                    );
                }
                if normative {
                    r.normative += 1;
                    r.chainwork += u64::from(want_work.is_some());
                    if !matched && crate::known::take("corpus", &format!("{name} check {n}")) {
                        r.l0_known += 1;
                        if ctx.verbose {
                            println!(
                                "KNOWN    [corpus] {loc}: expected tip {want}, got {got_text}"
                            );
                        }
                    } else if !matched {
                        r.l0_fail += 1;
                        if ctx.verbose && !diverged {
                            println!(
                                "DIVERGE  [corpus] {loc}: expected tip {want}, got {got_text}"
                            );
                            if recent.is_empty() {
                                println!("         (no event since the previous check)");
                            } else {
                                println!("         events since the previous check (last {DIAGNOSTIC_EVENTS} at most):");
                                for line in &recent {
                                    println!("           {line}");
                                }
                            }
                        } else if ctx.verbose {
                            if printed[0] < MAX_MISMATCH_LINES {
                                println!(
                                    "FAIL     [corpus] {loc}: expected tip {want}, got {got_text}"
                                );
                            }
                            printed[0] += 1;
                        }
                        diverged = true;
                    }
                } else {
                    r.l0_other += 1;
                    if !matched {
                        r.l0_other_fail += 1;
                        if ctx.verbose {
                            let why = ev["why"].as_str().unwrap_or("");
                            println!("NONNORM  [corpus] {loc}: expected tip {want}, got {got_text} (not normative: {why})");
                        }
                    }
                }
                // Level 1.
                if ev.get("tips").is_some() {
                    r.l1 += 1;
                    if !ctx.supports("chain_tips") {
                        // Level 1 is optional (CORPUS.md section 4).
                        r.l1_fail += 1;
                        r.l1_uncompared += 1;
                    } else {
                        let want = tips_set(&ev["tips"]);
                        let got = call(ctx, "chain_tips", "")
                            .map(|a| tips_set(a.get("tips").unwrap_or(&Value::Null)));
                        if let Err(e) = &got {
                            r.errors.push(format!("{loc}: chain_tips: {e}"));
                        }
                        if got.as_ref() != Ok(&want) {
                            // Taken without --fail-on-tips too, so one list serves runs
                            // with and without it.
                            let known =
                                crate::known::take("corpus", &format!("{name} check {n} tips"));
                            let tag = if known {
                                r.l1_known += 1;
                                "KNOWN"
                            } else {
                                r.l1_fail += 1;
                                if fail_on_tips {
                                    "FAIL"
                                } else {
                                    "LEVEL1"
                                }
                            };
                            if ctx.verbose && (known || printed[1] < MAX_MISMATCH_LINES) {
                                if !known {
                                    printed[1] += 1;
                                }
                                let what = match &got {
                                    Ok(got) => {
                                        let missing: Vec<_> =
                                            want.difference(got).take(4).collect();
                                        let extra: Vec<_> = got.difference(&want).take(4).collect();
                                        format!(
                                            "chain tips differ ({} expected, {} got); missing {:?}, unexpected {:?}",
                                            want.len(),
                                            got.len(),
                                            missing,
                                            extra
                                        )
                                    }
                                    Err(e) => format!("chain_tips failed: {e}"),
                                };
                                println!("{tag:<8} [corpus] {name} check {n} tips {at}: {what}");
                            }
                        }
                    }
                }
                // Level 2.
                if let Some(utxo) = ev.get("utxo") {
                    r.l2 += 1;
                    if !ctx.supports("utxo_hash") {
                        // PROTOCOL.md section 4.13: optional for an implementation that keeps no
                        // UTXO set.
                        r.l2_fail += 1;
                        r.l2_uncompared += 1;
                    } else {
                        match call(ctx, "utxo_hash", "") {
                            Ok(a) => {
                                let ok = a.get("hash_serialized_3")
                                    == utxo.get("hash_serialized_3")
                                    && a.get("txouts").and_then(Value::as_i64)
                                        == utxo["txouts"].as_i64();
                                if !ok {
                                    r.l2_fail += 1;
                                    if ctx.verbose && printed[2] < MAX_MISMATCH_LINES {
                                        printed[2] += 1;
                                        println!(
                                        "LEVEL2   [corpus] {loc}: expected utxo {} ({} txouts), got {} ({} txouts)",
                                        utxo["hash_serialized_3"].as_str().unwrap_or("?"),
                                        utxo["txouts"],
                                        a.get("hash_serialized_3").and_then(Value::as_str).unwrap_or("?"),
                                        a.get("txouts").unwrap_or(&Value::Null)
                                    );
                                    }
                                }
                            }
                            Err(e) => {
                                // A mismatch too: with --fail-on-level2, an entry waiving the
                                // file's errors must not leave the hash unchecked.
                                r.l2_fail += 1;
                                r.errors.push(format!("{loc}: utxo_hash: {e}"));
                            }
                        }
                    }
                }
                recent.clear();
            }
            "meta" => r.push_defect(format!("event {idx}: a second meta event")),
            other => r.push_defect(format!("event {idx}: unknown event type {other:?}")),
        }
    }
    if let Some(last) = events.len().checked_sub(1) {
        r.note_first_error(last);
    }
    if r.defect.is_some() {
        // The defect fails the run. The checks after it did not see the scenario the entries
        // were written against, so the entries naming this file are not reported stale.
        crate::known::unreached("corpus", |entry| names_file(&name, entry));
    }
    if ctx.verbose && printed[0] > MAX_MISMATCH_LINES {
        println!(
            "         [corpus] {name}: {} more level 0 failures not shown",
            printed[0] - MAX_MISMATCH_LINES
        );
    }
    r.seconds = started.elapsed().as_secs_f64();
    r
}

/// Runs the suite over every corpus file. With `fail_on_tips`, every tip set compared is a check.
#[cfg(test)]
pub fn run(
    ctx: &mut Ctx,
    paths: &[PathBuf],
    restart_shortcut: bool,
    fail_on_tips: bool,
) -> Result<(), String> {
    run_parallel(ctx, paths, restart_shortcut, fail_on_tips, 1).map(|_| ())
}

/// Runs the suite over every corpus file, sharding files across up to `jobs` harness processes.
/// Returns the number of restarts across the extra worker harnesses.
pub fn run_parallel(
    ctx: &mut Ctx,
    paths: &[PathBuf],
    restart_shortcut: bool,
    fail_on_tips: bool,
    jobs: usize,
) -> Result<u32, String> {
    let files = corpus_files(paths)?;
    if files.is_empty() {
        let where_ = paths
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!("no corpus files (*.jsonl.gz) in {where_}"));
    }
    let ops = [
        "chain_reset",
        "chain_process_block",
        "chain_process_headers",
        "chain_invalidate",
        "chain_tip",
    ];
    let missing: Vec<&str> = ops.iter().copied().filter(|op| !ctx.supports(op)).collect();
    if !missing.is_empty() {
        return Err(format!("the harness does not list {}", missing.join(", ")));
    }
    let workers = jobs.min(files.len()).max(1);
    let mut extra_restarts = 0u32;
    let file_results: Vec<FileResult> = if workers <= 1 {
        files
            .iter()
            .map(|file| replay_file(ctx, file, restart_shortcut, fail_on_tips))
            .collect()
    } else {
        let mut extra = Vec::with_capacity(workers - 1);
        for _ in 1..workers {
            extra.push(ctx.harness.worker()?);
        }
        let slots: Vec<std::sync::Mutex<Option<FileResult>>> = (0..files.len())
            .map(|_| std::sync::Mutex::new(None))
            .collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let verbose = ctx.verbose;
        let files_ref = files.as_slice();
        let slots_ref = slots.as_slice();
        std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(extra.len());
            for mut h in extra {
                let next = &next;
                handles.push(s.spawn(move || {
                    let mut wctx = Ctx::new(&mut h, "corpus", verbose);
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if i >= files_ref.len() {
                            break;
                        }
                        let fr =
                            replay_file(&mut wctx, &files_ref[i], restart_shortcut, fail_on_tips);
                        *slots_ref[i].lock().unwrap() = Some(fr);
                    }
                    h.restarts()
                }));
            }
            loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= files_ref.len() {
                    break;
                }
                let fr = replay_file(ctx, &files_ref[i], restart_shortcut, fail_on_tips);
                *slots_ref[i].lock().unwrap() = Some(fr);
            }
            for handle in handles {
                extra_restarts += handle.join().expect("corpus worker panicked");
            }
        });
        slots
            .into_iter()
            .map(|m| m.into_inner().unwrap().expect("corpus slot populated"))
            .collect()
    };
    ctx.stats.details.push(format!(
        "{:<44} {:>7} {:>11} {:>11} {:>9} {:>9} {:>6} {:>8}",
        "corpus file", "checks", "L0 normat.", "L0 other", "L1 tips", "L2 utxo", "errors", "time"
    ));
    let mut totals = FileResult::default();
    let mut summary = Vec::new();
    for (file, fr) in files.iter().zip(file_results) {
        // The directory says which kind of scenario a file is (blocks/ holds the recorded runs).
        let dir = file
            .parent()
            .and_then(Path::file_name)
            .map(|d| d.to_string_lossy().into_owned());
        summary.push(json!({
            "name": fr.name,
            "dir": dir,
            "events": fr.events,
            "checks": fr.checks,
            "normative": fr.normative,
            "normative_failed": fr.l0_fail,
            "normative_known": fr.l0_known,
            "normative_skipped": fr.l0_skipped,
            "chainwork": fr.chainwork,
            "other": fr.l0_other,
            "other_failed": fr.l0_other_fail,
            "tips": fr.l1,
            "tips_failed": fr.l1_fail,
            "tips_known": fr.l1_known,
            "utxo": fr.l2,
            "utxo_failed": fr.l2_fail,
            "restarts": fr.restarts,
            "restarts_skipped": fr.restarts_skipped,
            "redelivered": fr.redelivered,
            "errors": fr.errors.len(),
        }));
        let frac = |pass: u64, all: u64| format!("{}/{}", pass, all);
        ctx.stats.details.push(format!(
            "{:<44} {:>7} {:>11} {:>11} {:>9} {:>9} {:>6} {:>7.1}s",
            shorten(&fr.name, 44),
            fr.checks,
            frac(fr.normative - fr.l0_fail - fr.l0_known, fr.normative),
            frac(fr.l0_other - fr.l0_other_fail, fr.l0_other),
            frac(fr.l1 - fr.l1_fail - fr.l1_known, fr.l1),
            frac(fr.l2 - fr.l2_fail, fr.l2),
            fr.errors.len(),
            fr.seconds
        ));
        // The stop comes last, past the errors shown, and says which checks never ran.
        let stop = fr
            .stopped_at
            .and(fr.errors.last())
            .filter(|_| fr.errors.len() > SHOWN_ERRORS);
        // So is the first defect, which fails the file whatever the list says.
        let defect = fr
            .defect
            .filter(|&i| i >= SHOWN_ERRORS)
            .map(|i| &fr.errors[i]);
        for e in fr
            .errors
            .iter()
            .take(SHOWN_ERRORS)
            .chain(defect)
            .chain(stop)
        {
            ctx.stats.details.push(format!("    error: {e}"));
            if ctx.verbose {
                println!("ERROR    [corpus] {}: {e}", fr.name);
            }
        }
        // Scoring: every normative check is a case; an error fails the file once.
        ctx.stats.cases += fr.normative;
        ctx.stats.passed += fr.normative - fr.l0_fail - fr.l0_known;
        ctx.stats.failed += fr.l0_fail;
        ctx.stats.known += fr.l0_known;
        if fail_on_tips {
            ctx.stats.cases += fr.l1;
            ctx.stats.passed += fr.l1 - fr.l1_fail - fr.l1_known;
            ctx.stats.failed += fr.l1_fail;
            ctx.stats.known += fr.l1_known;
        }
        if !fr.errors.is_empty() {
            ctx.stats.cases += 1;
            let loc = fr.errors_location();
            let known = fr.errors_waived(&mut |name| crate::known::take("corpus", name));
            if known {
                ctx.stats.known += 1;
            } else {
                ctx.stats.failed += 1;
            }
            if ctx.verbose {
                let which = match fr.defect {
                    Some(i) => format!(
                        "among them a corpus defect, which no entry waives: {}",
                        fr.errors[i]
                    ),
                    None => format!("the first: {}", fr.errors[0]),
                };
                println!(
                    "{:<8} [corpus] {loc}: {} errors, {which}",
                    if known { "KNOWN" } else { "FAIL" },
                    fr.errors.len()
                );
            }
        }
        ctx.stats.l2_checked += fr.l2;
        ctx.stats.l2_mismatches += fr.l2_fail;
        totals.checks += fr.checks;
        totals.normative += fr.normative;
        totals.l0_fail += fr.l0_fail;
        totals.l0_known += fr.l0_known;
        totals.l0_skipped += fr.l0_skipped;
        totals.l0_other += fr.l0_other;
        totals.l0_other_fail += fr.l0_other_fail;
        totals.l0_other_skipped += fr.l0_other_skipped;
        totals.l1 += fr.l1;
        totals.l1_fail += fr.l1_fail;
        totals.l1_known += fr.l1_known;
        totals.l1_uncompared += fr.l1_uncompared;
        totals.l1_skipped += fr.l1_skipped;
        totals.l2 += fr.l2;
        totals.l2_fail += fr.l2_fail;
        totals.l2_uncompared += fr.l2_uncompared;
        totals.l2_skipped += fr.l2_skipped;
        totals.restarts += fr.restarts;
        totals.restarts_skipped += fr.restarts_skipped;
        totals.redelivered += fr.redelivered;
        totals.events += fr.events;
        for (k, v) in fr.outcomes {
            *totals.outcomes.entry(k).or_default() += v;
        }
    }
    ctx.stats
        .summary
        .insert("files".into(), Value::Array(summary));
    ctx.stats.details.push(format!(
        "{:<44} {:>7} {:>11} {:>11} {:>9} {:>9}",
        format!("total ({} files, {} events)", files.len(), totals.events),
        totals.checks,
        format!(
            "{}/{}",
            totals.normative - totals.l0_fail - totals.l0_known,
            totals.normative
        ),
        format!(
            "{}/{}",
            totals.l0_other - totals.l0_other_fail,
            totals.l0_other
        ),
        format!(
            "{}/{}",
            totals.l1 - totals.l1_fail - totals.l1_known,
            totals.l1
        ),
        format!("{}/{}", totals.l2 - totals.l2_fail, totals.l2),
    ));
    ctx.stats.details.push(format!(
        "restarts: {} ({} skipped by the shortcut, {} events re-delivered); harness outcomes (diagnostic): {}",
        totals.restarts,
        totals.restarts_skipped,
        totals.redelivered,
        totals.outcomes.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", ")
    ));
    let stopped = "a replay stopped before them";
    if totals.l0_skipped > 0 {
        ctx.stats.details.push(format!(
            "level 0: {} normative checks not replayed ({stopped})",
            totals.l0_skipped
        ));
    }
    if totals.l0_other_skipped > 0 {
        ctx.stats.details.push(format!(
            "level 0: {} non-normative checks not replayed ({stopped})",
            totals.l0_other_skipped
        ));
    }
    if totals.l1_uncompared > 0 {
        ctx.stats.details.push(format!(
            "level 1: {} chain tip sets not compared (the harness does not list chain_tips)",
            totals.l1_uncompared
        ));
    }
    if totals.l1_skipped > 0 {
        ctx.stats.details.push(format!(
            "level 1: {} chain tip sets not compared ({stopped})",
            totals.l1_skipped
        ));
    }
    if totals.l2_uncompared > 0 {
        ctx.stats.details.push(format!(
            "level 2: {} UTXO set hashes not compared (the harness does not list utxo_hash, PROTOCOL.md section 4.13)",
            totals.l2_uncompared
        ));
    }
    if totals.l2_skipped > 0 {
        ctx.stats.details.push(format!(
            "level 2: {} UTXO set hashes not compared ({stopped})",
            totals.l2_skipped
        ));
    }
    if totals.l0_other_fail > 0 {
        ctx.stats
            .details
            .push("non-normative level 0 checks are reported only; they never fail the run".into());
    }
    if !fail_on_tips && totals.l1_fail > 0 {
        ctx.stats.details.push(
            "level 1 (chain tips) is reported only; it fails the run with --fail-on-tips".into(),
        );
    }
    Ok(extra_restarts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::Harness;
    use std::io::Write;
    use std::time::Duration;

    /// A harness that refuses a `chain_reset` whose options carry `"refuse":true`, answers
    /// `chain_tip` with tip `t` at height 0 with chain work 2 and `chain_tips` with that tip alone,
    /// and fails every other chain op (`utxo_hash` too) as internal.
    const STUB: &str = r#"while IFS= read -r line; do
  id=${line#*'"id":'}; id=${id%%[,\}]*}
  case "$line" in
    *'"op":"info"'*) printf '{"id":%s,"ok":true,"name":"stub","version":"0","spec_version":"0","ops":["info","chain_reset","chain_process_block","chain_process_headers","chain_invalidate","chain_tip","chain_tips","utxo_hash"]}\n' "$id";;
    *'"refuse":true'*) printf '{"id":%s,"ok":false,"error":"bad_request","message":"refused"}\n' "$id";;
    *'"op":"chain_reset"'*) printf '{"id":%s,"ok":true}\n' "$id";;
    *'"op":"chain_tip"'*) printf '{"id":%s,"ok":true,"tip":"t","height":0,"chainwork":"0000000000000000000000000000000000000000000000000000000000000002"}\n' "$id";;
    *'"op":"chain_tips"'*) printf '{"id":%s,"ok":true,"tips":[{"hash":"t","height":0,"status":"active"}]}\n' "$id";;
    *) printf '{"id":%s,"ok":false,"error":"internal","message":"stub"}\n' "$id";;
  esac
done"#;

    fn replay(name: &str, events: &[Value]) -> FileResult {
        with_file(name, events, |ctx, path| {
            replay_file(ctx, path, false, false)
        })
    }

    /// Writes `events` as corpus file `name` and calls `f` with the stub harness and the file.
    fn with_file<T>(name: &str, events: &[Value], f: impl FnOnce(&mut Ctx, &Path) -> T) -> T {
        with_stub(name, events, STUB, f)
    }

    /// `STUB` with `from` replaced by `to`, which must change it.
    fn stub_with(from: &str, to: &str) -> String {
        assert!(STUB.contains(from), "{from}");
        STUB.replace(from, to)
    }

    /// As `with_file`, with the harness script `script`.
    fn with_stub<T>(
        name: &str,
        events: &[Value],
        script: &str,
        f: impl FnOnce(&mut Ctx, &Path) -> T,
    ) -> T {
        // One directory per call: tests run in parallel and each removes its own at the end.
        let dir =
            std::env::temp_dir().join(format!("bcs-corpus-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let stub = dir.join(format!("{name}.sh"));
        std::fs::write(&stub, script).unwrap();
        let path = dir.join(format!("{name}.jsonl.gz"));
        write_events(&path, events);
        let mut harness =
            Harness::start(&format!("sh '{}'", stub.display()), Duration::from_secs(10)).unwrap();
        let mut ctx = Ctx::new(&mut harness, "corpus", false);
        let r = f(&mut ctx, &path);
        let _ = std::fs::remove_dir_all(&dir);
        r
    }

    fn write_events(path: &Path, events: &[Value]) {
        let mut gz = flate2::write::GzEncoder::new(
            std::fs::File::create(path).unwrap(),
            flate2::Compression::fast(),
        );
        writeln!(
            gz,
            "{}",
            json!({"type": "meta", "format": FORMAT, "format_version": FORMAT_VERSION})
        )
        .unwrap();
        for ev in events {
            writeln!(gz, "{ev}").unwrap();
        }
        gz.finish().unwrap();
    }

    /// `STUB` that also appends every request to file `log`.
    fn logging_stub(script: &str, log: &Path) -> String {
        let from = "while IFS= read -r line; do\n";
        assert!(script.starts_with(from));
        script.replacen(
            from,
            &format!("{from}  printf '%s\\n' \"$line\" >> '{}'\n", log.display()),
            1,
        )
    }

    /// The ops of the requests in `log`, in order, without the `info` the harness starts with.
    fn logged_ops(log: &Path) -> Vec<String> {
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap()["op"].to_string())
            .map(|op| op.trim_matches('"').to_string())
            .filter(|op| op != "info")
            .collect()
    }

    #[test]
    fn a_file_must_start_with_a_reset() {
        let reset = json!({"type": "reset", "network": "regtest"});
        let check = json!({"type": "check", "n": 1, "tip": "t", "height": 0});
        let restart = json!({"type": "restart", "options": {}});
        let cases: [(&str, Vec<Value>, &str); 4] = [
            (
                "reset-absent",
                vec![check.clone()],
                "event 0 (line 2) is a \"check\" event, not the reset a file starts with \
                 (CORPUS.md section 2.2); the file has no reset",
            ),
            (
                "reset-late",
                vec![check.clone(), reset.clone(), check.clone()],
                "event 0 (line 2) is a \"check\" event, not the reset a file starts with \
                 (CORPUS.md section 2.2); the first reset is event 1",
            ),
            (
                "restart-first",
                vec![restart.clone(), reset, restart],
                "event 0 (line 2) is a \"restart\" event, not the reset a file starts with \
                 (CORPUS.md section 2.2); the first reset is event 1",
            ),
            (
                "no-events",
                vec![],
                "no event after the meta event, so no reset (CORPUS.md section 2.2)",
            ),
        ];
        for (name, events, want) in cases {
            let dir = std::env::temp_dir()
                .join(format!("bcs-corpus-test-{}-{name}-log", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let log = dir.join("requests");
            let (r, path) = with_stub(name, &events, &logging_stub(STUB, &log), |ctx, path| {
                (replay_file(ctx, path, true, false), path.to_path_buf())
            });
            assert_eq!(r.errors, [format!("{}: {want}", path.display())]);
            assert_eq!((r.defect, r.checks, r.restarts), (Some(0), 0, 0));
            // Nothing is sent, so nothing can read the chain an earlier file left.
            assert_eq!(logged_ops(&log), Vec::<String>::new(), "{name}");
            assert!(!waived(&r, &format!("corpus {name} errors")));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_failed_reset_stops_the_replay() {
        let events = [
            json!({"type": "reset", "network": "regtest", "options": {"refuse": true}}),
            json!({"type": "invalidate", "hash": "ab", "now": 7}),
            json!({"type": "check", "n": 1, "tip": "t", "height": 0}),
            json!({"type": "restart", "options": {}}),
            json!({"type": "check", "n": 2, "tip": "t", "height": 0,
                   "tips": [{"hash": "t", "height": 0, "status": "active"}]}),
        ];
        let dir = std::env::temp_dir().join(format!(
            "bcs-corpus-test-{}-failed-reset-log",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("requests");
        let r = with_stub(
            "failed-reset",
            &events,
            &logging_stub(STUB, &log),
            |ctx, path| replay_file(ctx, path, false, false),
        );
        // The stub answers chain_tip with the tip both checks expect: only a replay that went on
        // after the refused reset would pass them.
        assert_eq!(logged_ops(&log), ["chain_reset"]);
        assert_eq!(
            r.errors,
            [
                "event 0 chain_reset: bad_request: refused",
                "the chain_reset of event 0 failed, replay stopped at event 1: 2 checks not \
                 replayed (2 normative, 1 with a tip set, 0 with a UTXO hash)"
            ]
        );
        assert_eq!(r.stopped_at, Some(1));
        assert_eq!((r.normative, r.l0_fail, r.l0_skipped), (2, 2, 2));
        assert_eq!((r.l1, r.l1_fail), (1, 1));
        // The harness's error, not the file's: an entry still waives the errors, though not the
        // checks the stop left.
        assert_eq!(r.defect, None);
        assert!(waived(&r, "corpus failed-reset errors from event 0"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parallel_replay_keeps_file_order_and_counts() {
        let events = [
            json!({"type": "reset", "network": "regtest"}),
            json!({"type": "check", "n": 1, "tip": "t", "height": 0}),
            json!({"type": "check", "n": 2, "tip": "t", "height": 1}),
        ];
        with_file("parallel-z", &events, |ctx, path| {
            let second = path.with_file_name("parallel-a.jsonl.gz");
            write_events(&second, &events[..2]);
            let paths = [path.to_path_buf(), second];
            let mut replay = |jobs| {
                let restarts = run_parallel(ctx, &paths, true, true, jobs).unwrap();
                assert_eq!(restarts, 0);
                let stats = std::mem::take(&mut ctx.stats);
                assert_eq!(
                    (stats.cases, stats.passed, stats.failed, stats.known),
                    (3, 2, 1, 0)
                );
                assert!(stats.details[1].starts_with("parallel-z "));
                assert!(stats.details[2].starts_with("parallel-a "));
                stats.summary
            };
            let serial = replay(1);
            assert_eq!(replay(2), serial);
            let files = serial["files"].as_array().unwrap();
            assert_eq!(files.len(), 2);
            assert_eq!(files[0]["name"], "parallel-z");
            assert_eq!(files[0]["checks"], 2);
            assert_eq!(files[0]["normative_failed"], 1);
            assert_eq!(files[1]["name"], "parallel-a");
            assert_eq!(files[1]["checks"], 1);
            assert_eq!(files[1]["normative_failed"], 0);
        });
    }

    #[test]
    fn tip_sets_are_checks_only_with_fail_on_tips() {
        let tips = |status: &str| json!([{"hash": "t", "height": 0, "status": status}]);
        let events = [
            json!({"type": "reset", "network": "regtest"}),
            json!({"type": "check", "n": 1, "tip": "t", "height": 0, "tips": tips("active")}),
            json!({"type": "check", "n": 2, "tip": "t", "height": 0, "tips": tips("invalid")}),
        ];
        let stats = |name: &str, fail_on_tips: bool| {
            with_file(name, &events, |ctx, path| {
                run(ctx, &[path.to_path_buf()], false, fail_on_tips).unwrap();
                std::mem::take(&mut ctx.stats)
            })
        };

        let reported = stats("tips-reported", false);
        assert_eq!(
            (reported.cases, reported.passed, reported.failed),
            (2, 2, 0)
        );
        assert!(
            reported.details.iter().any(|d| d.contains("1/2")),
            "{:?}",
            reported.details
        );
        assert!(reported
            .details
            .iter()
            .any(|d| d.contains("--fail-on-tips")));

        let enforced = stats("tips-enforced", true);
        assert_eq!(
            (enforced.cases, enforced.passed, enforced.failed),
            (4, 3, 1)
        );
        assert!(!enforced
            .details
            .iter()
            .any(|d| d.contains("--fail-on-tips")));
    }

    #[test]
    fn files_that_share_a_name_are_refused() {
        let dir =
            std::env::temp_dir().join(format!("bcs-corpus-test-{}-names", std::process::id()));
        for sub in ["one", "two", "three"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        for f in [
            "one/shared.jsonl.gz",
            "two/shared.jsonl.gz",
            "three/other.jsonl.gz",
        ] {
            std::fs::write(dir.join(f), b"").unwrap();
        }
        let files =
            |paths: &[&str]| corpus_files(&paths.iter().map(|p| dir.join(p)).collect::<Vec<_>>());
        // An entry `corpus shared check 1` would waive check 1 of whichever file failed it.
        let e = files(&["one", "two"]).unwrap_err();
        assert!(e.contains("are both named shared"), "{e}");
        assert!(
            e.contains(&dir.join("one/shared.jsonl.gz").display().to_string()),
            "{e}"
        );
        assert!(
            e.contains(&dir.join("two/shared.jsonl.gz").display().to_string()),
            "{e}"
        );
        assert!(files(&["one/shared.jsonl.gz", "two"]).is_err());
        // The same file selected twice would leave its second replay unwaived.
        assert!(files(&["one", "one/shared.jsonl.gz"]).is_err());
        assert_eq!(files(&["one", "three"]).unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A check of the stub's tip, with `chainwork` set to `work` unless it is `None`.
    fn work_check(work: Option<Value>) -> Value {
        let mut c = json!({"type": "check", "n": 1, "tip": "t", "height": 0});
        if let Some(w) = work {
            c["chainwork"] = w;
        }
        c
    }

    #[test]
    fn a_check_with_chainwork_needs_that_work() {
        let reset = json!({"type": "reset", "network": "regtest"});
        let work = |last: &str| Some(json!(format!("{}{last}", "0".repeat(62))));
        let fails = |name: &str, work: Option<Value>| {
            let r = replay(name, &[reset.clone(), work_check(work)]);
            assert!(r.errors.is_empty(), "{:?}", r.errors);
            r.l0_fail
        };
        assert_eq!(fails("work-absent", None), 0);
        assert_eq!(fails("work-same", work("02")), 0);
        assert_eq!(fails("work-differs", work("04")), 1);
    }

    #[test]
    fn a_malformed_chainwork_is_a_defect_not_an_absent_one() {
        let reset = json!({"type": "reset", "network": "regtest"});
        // The stub's chain_tip matches the tip of each check: only the work can fail it.
        for (name, work) in [
            ("work-number", json!(0)),
            ("work-null", Value::Null),
            ("work-short", json!("02")),
            ("work-long", json!("0".repeat(66))),
            ("work-not-hex", json!("g".repeat(64))),
        ] {
            let r = replay(name, &[reset.clone(), work_check(Some(work.clone()))]);
            assert_eq!(
                r.errors,
                [format!(
                    "event 1 check: chainwork is {work}, not 64 hex digits"
                )],
                "{name}"
            );
            // Refused before the replay, so the check is not counted.
            assert_eq!((r.defect, r.checks), (Some(0), 0), "{name}");
            assert!(!waived(&r, &format!("corpus {name} errors from event 1")));
        }
    }

    #[test]
    fn a_tip_that_is_not_hex_fails_its_check() {
        // 64 bytes, with a two-byte character across byte 8.
        let tip = format!("{}é{}", "a".repeat(7), "a".repeat(55));
        assert_eq!(tip.len(), 64);
        let script = stub_with(
            r#""tip":"t","height""#,
            &format!(r#""tip":"{tip}","height""#),
        );
        let events = [
            json!({"type": "reset", "network": "regtest"}),
            json!({"type": "check", "n": 1, "tip": "t", "height": 0}),
        ];
        let r = with_stub("tip-not-hex", &events, &script, |ctx, path| {
            replay_file(ctx, path, false, false)
        });
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!(r.l0_fail, 1);
    }

    #[test]
    fn chain_reset_must_return_the_events_genesis() {
        let events = [
            json!({"type": "reset", "network": "regtest", "genesis": "g"}),
            json!({"type": "check", "n": 1, "tip": "t", "height": 0}),
        ];
        let replay = |name: &str, answer: Option<&str>| {
            let script = match answer {
                None => STUB.to_string(),
                Some(g) => stub_with(
                    r#""op":"chain_reset"'*) printf '{"id":%s,"ok":true}"#,
                    &format!(
                        r#""op":"chain_reset"'*) printf '{{"id":%s,"ok":true,"genesis":"{g}"}}"#
                    ),
                ),
            };
            with_stub(name, &events, &script, |ctx, path| {
                replay_file(ctx, path, false, false)
            })
        };
        assert!(replay("genesis-same", Some("g")).errors.is_empty());
        for (name, answer, returned) in [
            ("genesis-differs", Some("h"), "genesis h"),
            ("genesis-absent", None, "no genesis"),
        ] {
            let r = replay(name, answer);
            assert_eq!(
                r.errors[0],
                format!("event 0: chain_reset returned {returned}, expected g")
            );
            assert_eq!((r.stopped_at, r.l0_fail, r.l0_skipped), (Some(1), 1, 1));
            assert!(waived(&r, &format!("corpus {name} errors from event 0")));
        }
    }

    #[test]
    fn errors_are_named_from_the_first_event_that_recorded_one() {
        let reset = json!({"type": "reset", "network": "regtest"});
        let check = |n: u64| json!({"type": "check", "n": n, "tip": "t", "height": 0});
        let refused_restart = json!({"type": "restart", "options": {"refuse": true}});
        let invalidate = json!({"type": "invalidate", "hash": "ab", "now": 7});

        let clean = replay("clean", &[reset.clone(), check(1)]);
        assert!(clean.errors.is_empty());
        assert_eq!(clean.first_error_event, None);

        // A restart whose chain_reset is refused ends its event with `continue`.
        let r = replay(
            "late",
            &[reset.clone(), check(1), refused_restart.clone(), check(2)],
        );
        assert_eq!(r.first_error_event, Some(2), "{:?}", r.errors);
        assert_eq!(r.errors_location(), "late errors from event 2");
        assert!(waived(&r, "corpus late errors"));
        assert!(waived(&r, "corpus late errors from event 2"));
        assert!(!waived(&r, "corpus late errors from event 1"));
        assert!(!waived(&r, "corpus late"));

        // An error before the refused restart moves the location, so an entry for the
        // restart no longer covers the file.
        let r = replay(
            "early",
            &[reset, invalidate, check(1), refused_restart, check(2)],
        );
        assert_eq!(r.first_error_event, Some(1), "{:?}", r.errors);
        assert_eq!(r.errors.len(), 2);
        assert!(!waived(&r, "corpus early errors from event 3"));
        assert!(waived(&r, "corpus early errors"));

        // The last event recording the first error.
        let r = replay(
            "last",
            &[json!({"type": "reset", "network": "regtest", "options": {"refuse": true}})],
        );
        assert_eq!(r.errors_location(), "last errors from event 0");
    }

    /// The regtest genesis block, and a block event that reads it from `blobs/genesis.gz`.
    fn genesis_blob_event() -> (Vec<u8>, Value) {
        let raw = hex::decode(GENESIS).unwrap();
        let block = json!({"type": "block", "hash": GENESIS_HASH, "blob": "blobs/genesis.gz",
                           "sha256": hex::encode(&Sha256::digest(&raw)), "size": raw.len(),
                           "now": 1});
        (raw, block)
    }

    /// Writes `blob` as the sidecar of `genesis_blob_event`, gzipped, then replays the file and
    /// runs the suite over it.
    fn with_blob(
        name: &str,
        events: &[Value],
        blob: Option<&[u8]>,
    ) -> (FileResult, crate::check::Stats) {
        with_file(name, events, |ctx, path| {
            let dir = path.parent().unwrap().join("blobs");
            std::fs::create_dir_all(&dir).unwrap();
            if let Some(bytes) = blob {
                let file = std::fs::File::create(dir.join("genesis.gz")).unwrap();
                let mut gz = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
                gz.write_all(bytes).unwrap();
                gz.finish().unwrap();
            }
            let r = replay_file(ctx, path, false, false);
            run(ctx, &[path.to_path_buf()], false, false).unwrap();
            (r, std::mem::take(&mut ctx.stats))
        })
    }

    /// Whether `--known-failures` list `list` waives the errors of `r`.
    fn waived(r: &FileResult, list: &str) -> bool {
        let mut k = crate::known::Known::parse(Path::new("k"), list, &["corpus"]).unwrap();
        r.errors_waived(&mut |name| k.take("corpus", name))
    }

    #[test]
    fn no_entry_waives_errors_the_file_caused() {
        let (raw, block) = genesis_blob_event();
        let reset = json!({"type": "reset", "network": "regtest"});
        let check = json!({"type": "check", "n": 1, "tip": "t", "height": 0});
        let events = [reset.clone(), block, check.clone()];

        // The stub fails chain_process_block: with the sidecar there, the error is the harness's.
        let (r, _) = with_blob("sidecar-intact", &events, Some(&raw));
        assert_eq!(r.errors, ["event 1 block: internal: stub"]);
        assert_eq!(r.defect, None);
        assert!(waived(&r, "corpus sidecar-intact errors from event 1"));

        // Without it, the harness never gets the block the entry was written for.
        let (r, _) = with_blob("sidecar-missing", &events, None);
        assert!(
            r.errors[0].starts_with("event 1 block: cannot open blob"),
            "{:?}",
            r.errors
        );
        assert_eq!((r.errors.len(), r.defect), (1, Some(0)));
        assert_eq!(r.errors_location(), "sidecar-missing errors from event 1");
        assert!(!waived(&r, "corpus sidecar-missing errors from event 1"));
        assert!(!waived(&r, "corpus sidecar-missing errors"));

        let (r, _) = with_blob("sidecar-short", &events, Some(&raw[..80]));
        assert!(r.errors[0].contains("has 80 bytes"), "{:?}", r.errors);
        assert_eq!(r.defect, Some(0));

        // A defect after harness errors still fails the file, and is shown past the ones listed.
        let invalidate = json!({"type": "invalidate", "hash": "ab", "now": 7});
        let mut events = vec![reset.clone()];
        events.extend((0..=SHOWN_ERRORS).map(|_| invalidate.clone()));
        events.extend([json!({"type": "nosuch"}), check]);
        let (r, stats) = with_blob("late-defect", &events, None);
        assert_eq!(r.defect, Some(SHOWN_ERRORS + 1), "{:?}", r.errors);
        assert_eq!(r.errors_location(), "late-defect errors from event 1");
        assert!(!waived(&r, "corpus late-defect errors from event 1"));
        let shown = format!(
            "    error: event {}: unknown event type \"nosuch\"",
            SHOWN_ERRORS + 2
        );
        assert!(stats.details.contains(&shown), "{:?}", stats.details);
    }

    #[test]
    fn a_defect_past_a_stop_on_too_many_errors_fails_the_file() {
        let (raw, block) = genesis_blob_event();
        // The stub fails every invalidate, so the replay stops at the block after them.
        let mut events = vec![
            json!({"type": "reset", "network": "regtest"}),
            json!({"type": "check", "n": 1, "tip": "t", "height": 0}),
        ];
        events.extend(
            (0..=MAX_ERRORS).map(|_| json!({"type": "invalidate", "hash": "ab", "now": 7})),
        );
        let block_at = events.len();
        events.extend([block, json!({"type": "nosuch"})]);

        // With the sidecar there, the stop leaves only harness errors.
        let (r, _) = with_blob("stop-intact", &events[..=block_at], Some(&raw));
        assert_eq!(r.stopped_at, Some(block_at));
        assert_eq!((r.errors.len(), r.defect), (MAX_ERRORS + 2, None));
        assert!(waived(&r, "corpus stop-intact errors from event 2"));

        let (r, stats) = with_blob("stop-missing", &events, None);
        assert_eq!(r.stopped_at, Some(block_at));
        assert_eq!(r.defect, Some(MAX_ERRORS + 1), "{:?}", r.errors);
        let missing = format!("event {block_at} block: cannot open blob");
        assert!(
            r.errors[MAX_ERRORS + 1].starts_with(&missing),
            "{:?}",
            r.errors
        );
        assert_eq!(
            r.errors[MAX_ERRORS + 2],
            format!("event {}: unknown event type \"nosuch\"", block_at + 1)
        );
        // The stop still comes last, where the details look for it.
        assert!(r.errors.last().unwrap().starts_with("too many errors"));
        assert_eq!(r.errors_location(), "stop-missing errors from event 2");
        assert!(!waived(&r, "corpus stop-missing errors from event 2"));
        assert!(
            stats
                .details
                .iter()
                .any(|d| d.starts_with(&format!("    error: {missing}"))),
            "{:?}",
            stats.details
        );
    }

    /// A reset and one normative check with a tip set (that the stub's `chain_tips` matches) and a
    /// UTXO hash.
    fn tips_and_utxo_check() -> [Value; 2] {
        [
            json!({"type": "reset", "network": "regtest"}),
            json!({"type": "check", "n": 1, "tip": "t", "height": 0,
                   "tips": [{"hash": "t", "height": 0, "status": "active"}],
                   "utxo": {"hash_serialized_3": "ab", "txouts": 1}}),
        ]
    }

    #[test]
    fn a_failed_chain_tips_or_utxo_hash_call_fails_its_level() {
        // The stub fails utxo_hash already; this makes chain_tips fail too.
        let script = stub_with(r#"*'"op":"chain_tips"'*)"#, r#"*'"op":"no_such_op"'*)"#);
        let (r, stats) = with_stub(
            "failed-calls",
            &tips_and_utxo_check(),
            &script,
            |ctx, path| {
                let r = replay_file(ctx, path, false, false);
                run(ctx, &[path.to_path_buf()], false, false).unwrap();
                (r, std::mem::take(&mut ctx.stats))
            },
        );
        assert_eq!(r.errors.len(), 2, "{:?}", r.errors);
        assert_eq!((r.l1, r.l1_fail, r.l1_uncompared), (1, 1, 0));
        assert_eq!((r.l2, r.l2_fail, r.l2_uncompared), (1, 1, 0));
        // So --fail-on-level2 fails the run even when an entry waives the file's errors.
        assert_eq!((stats.l2_checked, stats.l2_mismatches), (1, 1));
        // The file's row: name, checks, L0 normative, L0 other, L1, L2, errors, time.
        let row = stats
            .details
            .iter()
            .find(|d| d.starts_with("failed-calls"))
            .unwrap();
        let cols: Vec<&str> = row.split_whitespace().collect();
        assert_eq!(cols[4..7], ["0/1", "0/1", "2"], "{row}");
    }

    #[test]
    fn utxo_checks_after_a_stop_on_too_many_errors_are_mismatches() {
        // chain_tips fails, so every check records one error; utxo_hash matches.
        let script = stub_with(
            r#"*'"op":"chain_tips"'*)"#,
            r#"*'"op":"utxo_hash"'*) printf '{"id":%s,"ok":true,"hash_serialized_3":"ab","txouts":1}\n' "$id";;
    *'"op":"no_such_op"'*)"#,
        );
        let [reset, check] = tips_and_utxo_check();
        let mut events = vec![reset];
        events.extend((0..MAX_ERRORS + 4).map(|_| check.clone()));
        // A check without a UTXO hash is not replayed either, but is no level 2 check.
        events.push(json!({"type": "check", "n": 2, "tip": "t", "height": 0}));
        let (r, stats) = with_stub("stopped", &events, &script, |ctx, path| {
            let r = replay_file(ctx, path, false, false);
            run(ctx, &[path.to_path_buf()], false, false).unwrap();
            (r, std::mem::take(&mut ctx.stats))
        });
        // The check at event MAX_ERRORS + 1 recorded the last error before the stop.
        let stopped_at = MAX_ERRORS + 2;
        assert_eq!(r.stopped_at, Some(stopped_at));
        assert_eq!(r.checks, MAX_ERRORS as u64 + 5);
        assert_eq!(
            (r.l2, r.l2_fail, r.l2_skipped),
            (MAX_ERRORS as u64 + 4, 3, 3)
        );
        // So --fail-on-level2 fails the run even when an entry waives the file's errors.
        assert_eq!(stats.l2_mismatches, 3);
        let stop = format!(
            "    error: too many errors, replay stopped at event {stopped_at}: \
             4 checks not replayed (4 normative, 3 with a tip set, 3 with a UTXO hash)"
        );
        assert!(stats.details.contains(&stop), "{:?}", stats.details);
        assert!(stats
            .details
            .iter()
            .any(|d| d.starts_with("level 2: 3 UTXO set hashes not compared")));
        let row = stats
            .details
            .iter()
            .find(|d| d.starts_with("stopped"))
            .unwrap();
        let cols: Vec<&str> = row.split_whitespace().collect();
        assert_eq!(
            cols[5],
            format!("{}/{}", MAX_ERRORS + 1, MAX_ERRORS + 4),
            "{row}"
        );
    }

    #[test]
    fn checks_after_a_stop_on_too_many_errors_fail_at_their_levels() {
        // chain_tips fails, so every check with a tip set records one error; chain_tip matches.
        let script = stub_with(r#"*'"op":"chain_tips"'*)"#, r#"*'"op":"no_such_op"'*)"#);
        let tips = json!([{"hash": "t", "height": 0, "status": "active"}]);
        let check =
            |n: usize| json!({"type": "check", "n": n, "tip": "t", "height": 0, "tips": tips});
        let mut events = vec![json!({"type": "reset", "network": "regtest"})];
        events.extend((1..=MAX_ERRORS + 1).map(check));
        // Left by the stop: two normative checks with a tip set, one without, one non-normative.
        events.extend([check(MAX_ERRORS + 2), check(MAX_ERRORS + 3)]);
        let mut plain = json!({"type": "check", "n": MAX_ERRORS + 4, "tip": "t", "height": 0});
        events.push(plain.clone());
        plain["n"] = json!(MAX_ERRORS + 5);
        plain["normative"] = json!(false);
        events.push(plain);
        let reached = MAX_ERRORS as u64 + 1;
        let stats = |name: &str, fail_on_tips: bool| {
            with_stub(name, &events, &script, |ctx, path| {
                let r = replay_file(ctx, path, false, fail_on_tips);
                run(ctx, &[path.to_path_buf()], false, fail_on_tips).unwrap();
                (r, std::mem::take(&mut ctx.stats))
            })
        };

        let (r, reported) = stats("skipped-reported", false);
        assert_eq!(r.checks, reached + 4);
        assert_eq!((r.normative, r.l0_fail, r.l0_skipped), (reached + 3, 3, 3));
        assert_eq!((r.l0_other, r.l0_other_fail, r.l0_other_skipped), (1, 1, 1));
        assert_eq!(
            (r.l1, r.l1_fail, r.l1_skipped),
            (reached + 2, reached + 2, 2)
        );
        // Each unreplayed normative check fails on its own, so an entry waiving the file's
        // errors cannot pass the file; the non-normative one does not count.
        assert_eq!(
            (reported.cases, reported.passed, reported.failed),
            (reached + 4, reached, 4)
        );
        let row = reported
            .details
            .iter()
            .find(|d| d.starts_with("skipped-reported"))
            .unwrap();
        let cols: Vec<&str> = row.split_whitespace().collect();
        assert_eq!(
            cols[1..5],
            [
                (reached + 4).to_string(),
                format!("{reached}/{}", reached + 3),
                "0/1".to_string(),
                format!("0/{}", reached + 2)
            ],
            "{row}"
        );
        for line in [
            "level 0: 3 normative checks not replayed",
            "level 0: 1 non-normative checks not replayed",
            "level 1: 2 chain tip sets not compared (a replay stopped",
        ] {
            assert!(
                reported.details.iter().any(|d| d.starts_with(line)),
                "{line}: {:?}",
                reported.details
            );
        }

        // With --fail-on-tips, every tip set is a check, the two left by the stop too.
        let (_, enforced) = stats("skipped-enforced", true);
        assert_eq!(
            (enforced.cases, enforced.passed, enforced.failed),
            (2 * reached + 6, reached, reached + 6)
        );
    }

    #[test]
    fn a_harness_without_chain_tips_or_utxo_hash_is_not_asked() {
        // The stub still answers both, so a call made regardless would pass its level.
        let script = stub_with(r#","chain_tips","utxo_hash"]"#, "]");
        let events = tips_and_utxo_check();
        let r = with_stub("unlisted", &events, &script, |ctx, path| {
            replay_file(ctx, path, false, false)
        });
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!((r.l0_fail, r.normative), (0, 1));
        assert_eq!((r.l1, r.l1_fail, r.l1_uncompared), (1, 1, 1));
        assert_eq!((r.l2, r.l2_fail, r.l2_uncompared), (1, 1, 1));

        let stats = |name: &str, fail_on_tips: bool| {
            with_stub(name, &events, &script, |ctx, path| {
                run(ctx, &[path.to_path_buf()], false, fail_on_tips).unwrap();
                std::mem::take(&mut ctx.stats)
            })
        };
        // Level 1 is reported only, so the file passes.
        let reported = stats("unlisted-reported", false);
        assert_eq!(
            (reported.cases, reported.passed, reported.failed),
            (1, 1, 0)
        );
        assert!(
            reported
                .details
                .iter()
                .any(|d| d.starts_with("level 1: 1 chain tip sets not compared")),
            "{:?}",
            reported.details
        );
        // Tip sets that cannot be compared cannot pass when they are enforced.
        let enforced = stats("unlisted-enforced", true);
        assert_eq!(
            (enforced.cases, enforced.passed, enforced.failed),
            (2, 1, 1)
        );
    }

    #[test]
    fn a_file_cut_short_fails_its_meta_counts() {
        let meta = |counts: Value| json!({"type": "meta", "counts": counts});
        let events = [
            json!({"type": "reset"}),
            json!({"type": "block"}),
            json!({"type": "check", "normative": true}),
            json!({"type": "check", "normative": false}),
        ];
        let full = json!({"events": 4, "blocks": 1, "headers": 0, "invalidate": 0,
                          "restart": 0, "checks": 2, "normative_checks": 1});
        assert_eq!(check_counts(&meta(full.clone()), &events), Ok(()));
        // Recorded before CORPUS.md listed counts, or written by hand.
        assert_eq!(check_counts(&json!({"type": "meta"}), &events), Ok(()));

        let e = check_counts(&meta(full.clone()), &events[..1]).unwrap_err();
        assert!(e.contains("1 events, meta says 4"), "{e}");
        assert!(e.contains("0 checks, meta says 2"), "{e}");
        assert!(check_counts(&meta(full), &[]).is_err());
        assert!(check_counts(&meta(json!({"events": "4"})), &events).is_err());
        assert!(check_counts(&meta(json!([4])), &events).is_err());
    }

    #[test]
    fn the_entries_of_a_file_name_its_checks_and_errors() {
        for entry in [
            "genesis check 2",
            "genesis check 2 tips",
            "genesis errors",
            "genesis errors from event 4",
        ] {
            assert!(names_file("genesis", entry), "{entry}");
        }
        for entry in [
            "genesis2 check 2",
            "genesis.node0 check 2",
            "genesis errors2",
            "gen check 2",
        ] {
            assert!(!names_file("genesis", entry), "{entry}");
        }
        // A file name may hold a space.
        assert!(names_file("a b", "a b check 1"));
        assert!(!names_file("a", "a b check 1"));
    }

    /// The regtest genesis block and its hash.
    const GENESIS: &str = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4adae5494dffff7f20020000000101000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000";
    const GENESIS_HASH: &str = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";

    #[test]
    fn event_requests() {
        let ev = json!({"type": "block", "hash": GENESIS_HASH,
                        "hex": GENESIS, "now": 5, "via": "p2p", "requested": false});
        let (op, body) = event_request(&ev, Path::new(".")).unwrap();
        assert_eq!(op, "chain_process_block");
        let v: Value = serde_json::from_str(&format!("{{{body}}}")).unwrap();
        assert_eq!(
            v,
            json!({"block": GENESIS, "now": 5, "via": "p2p", "requested": false})
        );
        // A wrong hash is a corrupt file.
        let mut bad = ev.clone();
        bad["hash"] = json!("00".repeat(32));
        assert!(event_request(&bad, Path::new(".")).is_err());
        let ev = json!({"type": "invalidate", "hash": "ab", "now": 7});
        assert_eq!(
            event_request(&ev, Path::new(".")).unwrap(),
            ("chain_invalidate", r#""hash":"ab","now":7"#.to_string())
        );
    }

    /// The request fields `event_request` builds for `ev`, or its error.
    fn request_fields(ev: &Value) -> Result<Value, String> {
        event_request(ev, Path::new("."))
            .map(|(_, body)| serde_json::from_str(&format!("{{{body}}}")).unwrap())
    }

    #[test]
    fn malformed_delivery_fields_are_refused() {
        let block = json!({"type": "block", "hash": GENESIS_HASH, "hex": GENESIS, "now": 5});
        let with = |field: &str, value: Value| {
            let mut ev = block.clone();
            ev[field] = value;
            request_fields(&ev)
        };
        // Omitted, the harness's defaults apply (PROTOCOL.md section 4.9).
        assert_eq!(
            request_fields(&block).unwrap(),
            json!({"block": GENESIS, "now": 5})
        );
        assert_eq!(with("via", json!("rpc")).unwrap()["via"], "rpc");
        assert_eq!(with("requested", json!(true)).unwrap()["requested"], true);
        for (field, value, want) in [
            ("via", json!("rppc"), r#"via is "rppc", not "p2p" or "rpc""#),
            ("via", json!("P2P"), r#"via is "P2P", not "p2p" or "rpc""#),
            ("via", json!(1), r#"via is 1, not "p2p" or "rpc""#),
            ("via", Value::Null, r#"via is null, not "p2p" or "rpc""#),
            (
                "requested",
                json!("false"),
                r#"requested is "false", not a boolean"#,
            ),
            ("requested", json!(0), "requested is 0, not a boolean"),
            ("requested", Value::Null, "requested is null, not a boolean"),
        ] {
            assert_eq!(with(field, value), Err(want.to_string()));
        }

        let headers = |h: Value| json!({"type": "headers", "headers": h, "now": 5, "via": "p2p"});
        let mut bad_via = headers(json!([]));
        bad_via["via"] = json!("peer");
        assert_eq!(
            request_fields(&bad_via),
            Err(r#"via is "peer", not "p2p" or "rpc""#.to_string())
        );
        let header = &GENESIS[..160];
        for (h, want) in [
            (json!(["0011"]), "headers[0] is 2 bytes, not 80".to_string()),
            (
                json!([header, &GENESIS[..162]]),
                "headers[1] is 81 bytes, not 80".to_string(),
            ),
            (
                json!([format!("{}zz", &header[..158])]),
                format!(
                    "headers[0]: invalid hex digit 'z' in \"{}zz\"",
                    &header[..158]
                ),
            ),
            (
                json!([&header[..159]]),
                format!("headers[0]: odd-length hex string {:?}", &header[..159]),
            ),
            (
                json!([80]),
                "headers[0] is 80, not a hex string".to_string(),
            ),
        ] {
            assert_eq!(request_fields(&headers(h)), Err(want));
        }
    }

    #[test]
    fn well_formed_negative_events_reach_the_harness() {
        // A header whose proof of work fails, and one in uppercase, which is sent lowercase.
        let no_work = "00".repeat(80);
        let upper = GENESIS[..160].to_uppercase();
        let ev = json!({"type": "headers", "headers": [no_work, upper], "now": 5, "via": "rpc"});
        assert_eq!(
            request_fields(&ev).unwrap(),
            json!({"headers": [no_work, &GENESIS[..160]], "now": 5, "via": "rpc"})
        );
        // A block whose transactions are cut short, and one with bytes after them: the header,
        // and so the hash, is the event's.
        for hex in [GENESIS[..200].to_string(), format!("{GENESIS}00")] {
            let ev = json!({"type": "block", "hash": GENESIS_HASH, "hex": hex, "now": 5,
                            "via": "p2p", "requested": false});
            assert_eq!(request_fields(&ev).unwrap()["block"], json!(hex));
        }
    }

    #[test]
    fn a_malformed_event_past_a_stop_on_too_many_errors_fails_the_file() {
        // The stub fails every invalidate, so a replay would stop before the malformed events.
        let mut events = vec![json!({"type": "reset", "network": "regtest"})];
        events.extend(
            (0..=MAX_ERRORS).map(|_| json!({"type": "invalidate", "hash": "ab", "now": 7})),
        );
        let stop_at = events.len();
        let headers = json!({"type": "headers", "headers": ["0011"], "now": 7});
        let block = json!({"type": "block", "hash": GENESIS_HASH, "hex": GENESIS, "now": 7,
                           "via": "rppc"});
        let check = work_check(Some(json!(0)));
        events.extend([headers, block, check]);
        let r = replay("malformed-past-stop", &events);
        // They are found before anything is sent: no invalidate error, no stop, no check.
        assert_eq!(
            r.errors,
            [
                format!("event {stop_at} headers: headers[0] is 2 bytes, not 80"),
                format!(
                    "event {} block: via is \"rppc\", not \"p2p\" or \"rpc\"",
                    stop_at + 1
                ),
                format!(
                    "event {} check: chainwork is 0, not 64 hex digits",
                    stop_at + 2
                ),
            ]
        );
        assert_eq!((r.defect, r.stopped_at, r.checks), (Some(0), None, 0));
        assert!(!waived(
            &r,
            "corpus malformed-past-stop errors from event 1"
        ));
    }
}

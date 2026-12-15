//! The `custom` suite: targeted cases in `conformance/vectors/custom/*.jsonl`. The `pow`, `signet`
//! and `params` suites run `conformance/vectors/<suite>/*.jsonl` the same way, and `block-connect`
//! runs `conformance/vectors/block-connect/*.jsonl.gz` (whole blocks, so compressed).
//!
//! Each line is `{"name": ..., "request": <a PROTOCOL.md request without id>, "expect": <response
//! fields>}`. The request is sent as it is. Every expected field must match the response:
//! `script_error` and `reason` at level 2, every other field (`valid`, `sighash`, ...) at level 1.
//! A valid `script_verify` answer without `script_error` counts as `OK`. `expect` must hold at
//! least one level 1 field of the operation, or the row would pass on any successful answer.

use crate::check::{shorten, Ctx};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

/// The expected fields compared at level 2 only.
const LEVEL2: [&str; 2] = ["script_error", "reason"];

/// The response fields of each operation of PROTOCOL.md section 4 that are compared at level 1.
fn level1_fields(op: &str) -> Option<&'static [&'static str]> {
    Some(match op {
        "info" => &["name", "version", "spec_version", "ops", "extensions"],
        "script_verify"
        | "tx_check"
        | "taproot_commitment_verify"
        | "schnorr_verify"
        | "pow_check"
        | "signet_check"
        | "block_connect" => &["valid"],
        "sighash_legacy" => &["sighash"],
        "sighash_taproot" => &["valid", "sighash"],
        "chain_reset" => &["genesis"],
        "chain_process_block" => &["result", "tip", "height"],
        "chain_process_headers" => &["result", "index", "best_header"],
        "chain_invalidate" => &["tip", "height"],
        "chain_tip" => &["tip", "height", "chainwork"],
        "chain_tips" => &["tips"],
        "utxo_hash" => &["hash_serialized_3", "txouts"],
        "pow_compact" => &["target", "negative", "overflow", "compact", "work"],
        "pow_next_work" => &["bits"],
        "network_params" => &[
            "genesis_hash",
            "subsidy_halving_interval",
            "bip34_height",
            "bip65_height",
            "bip66_height",
            "csv_height",
            "segwit_height",
            "bip34_hash",
            "pow_limit",
            "pow_target_timespan",
            "pow_target_spacing",
            "pow_allow_min_difficulty_blocks",
            "pow_no_retargeting",
            "enforce_bip94",
            "script_flag_exceptions",
            "signet_challenge",
            "message_start",
            "default_port",
        ],
        _ => return None,
    })
}

/// Refuses an `expect` that names no level 1 field of `op`. A field expected to be `null` counts:
/// the response must then hold that field as `null`.
fn check_expect(op: &str, expect: &Map<String, Value>) -> Result<(), String> {
    let fields = level1_fields(op)
        .ok_or_else(|| format!("op {op} is not an operation of PROTOCOL.md section 4"))?;
    if fields.iter().any(|f| expect.contains_key(*f)) {
        return Ok(());
    }
    let what = if expect.is_empty() {
        "expect is empty".to_string()
    } else {
        let keys: Vec<&str> = expect.keys().map(String::as_str).collect();
        format!(
            "expect has no level 1 field of {op} (it has {})",
            keys.join(", ")
        )
    };
    let note = if expect.keys().any(|k| LEVEL2.contains(&k.as_str())) {
        ", since script_error and reason are compared at level 2 only"
    } else {
        ""
    };
    Err(format!(
        "{what}; add the expected value of at least one of {}{note}",
        fields.join(", ")
    ))
}

/// The files of `dir` whose name ends in `.<ext>`. `vectors/signet` holds `*.jsonl` cases and a
/// `*.jsonl.gz` corpus scenario, so one extension never matches the other.
pub fn files(dir: &Path, ext: &str) -> Result<Vec<PathBuf>, String> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let suffix = format!(".{ext}");
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().ends_with(&suffix))
        })
        .collect();
    out.sort();
    Ok(out)
}

struct Case {
    /// `<file> line <n>`: the name `--known-failures` uses, which `loc` extends with the case's.
    name: String,
    loc: String,
    op: String,
    body: String,
    expect: Map<String, Value>,
}

fn load(path: &Path) -> Result<Vec<Case>, String> {
    let cannot = |e: std::io::Error| format!("cannot read {}: {e}", path.display());
    let text = if path.extension().is_some_and(|x| x == "gz") {
        let mut text = String::new();
        let file = std::fs::File::open(path).map_err(cannot)?;
        std::io::Read::read_to_string(&mut flate2::read::MultiGzDecoder::new(file), &mut text)
            .map_err(cannot)?;
        text
    } else {
        std::fs::read_to_string(path).map_err(cannot)?
    };
    let file = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let mut cases = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let bad = |m: &str| format!("{} line {}: {m}", path.display(), i + 1);
        let v: Value = serde_json::from_str(line).map_err(|e| bad(&e.to_string()))?;
        let name = v["name"].as_str().unwrap_or("").to_string();
        let mut request = v["request"]
            .as_object()
            .cloned()
            .ok_or_else(|| bad("request is not an object"))?;
        let op = request
            .remove("op")
            .and_then(|o| o.as_str().map(str::to_string))
            .ok_or_else(|| bad("request has no op"))?;
        if request.contains_key("id") {
            return Err(bad("request must not have an id"));
        }
        let expect = v["expect"]
            .as_object()
            .cloned()
            .ok_or_else(|| bad("expect is not an object"))?;
        check_expect(&op, &expect).map_err(|e| bad(&e))?;
        let s = Value::Object(request).to_string();
        let check = format!("{file} line {}", i + 1);
        cases.push(Case {
            loc: format!("{check} ({name})"),
            name: check,
            op,
            body: s[1..s.len() - 1].to_string(),
            expect,
        });
    }
    Ok(cases)
}

pub fn run(ctx: &mut Ctx, vectors: &Path, subdir: &str) -> Result<(), String> {
    let ext = if subdir == "block-connect" {
        "jsonl.gz"
    } else {
        "jsonl"
    };
    let dir = vectors.join(subdir);
    let paths = files(&dir, ext)?;
    if paths.is_empty() {
        return Err(format!("no *.{ext} files in {}", dir.display()));
    }
    let mut cases = Vec::new();
    for p in &paths {
        cases.extend(load(p)?);
    }
    if !cases.iter().any(|c| ctx.supports(&c.op)) {
        return Err("the harness supports none of this suite's operations".into());
    }
    for case in &cases {
        if !ctx.supports(&case.op) {
            ctx.unsupported(1);
            continue;
        }
        let got = match ctx.harness.call(&case.op, &case.body) {
            Ok(g) => g,
            Err(e) => {
                ctx.call_failed_as(&case.name, &case.loc, &e);
                continue;
            }
        };
        let field = |k: &str| -> Value {
            match (k, got.get(k)) {
                ("script_error", None) if got.get("valid") == Some(&Value::Bool(true)) => {
                    Value::String("OK".into())
                }
                (_, Some(v)) => v.clone(),
                (_, None) => Value::Null,
            }
        };
        let level1: Vec<String> = case
            .expect
            .iter()
            .filter(|(k, _)| !LEVEL2.contains(&k.as_str()))
            // A missing field fails even where null is expected (`signet_challenge`).
            .filter(|(k, v)| !got.contains_key(*k) || field(k) != **v)
            .map(|(k, v)| match got.get(k) {
                Some(g) => format!("{k}: expected {v}, got {g}"),
                None => format!("{k}: expected {v}, got no such field"),
            })
            .collect();
        if !level1.is_empty() {
            ctx.fail_as(&case.name, &case.loc, &shorten(&level1.join("; "), 400));
            continue;
        }
        let level2: Vec<(&String, &Value)> = case
            .expect
            .iter()
            .filter(|(k, _)| LEVEL2.contains(&k.as_str()))
            .collect();
        if level2.is_empty() {
            ctx.pass();
        } else {
            let want: Vec<String> = level2
                .iter()
                .map(|(k, v)| format!("{k} {}", v.as_str().unwrap_or("?")))
                .collect();
            let have: Vec<String> = level2
                .iter()
                .map(|(k, _)| format!("{k} {}", field(k).as_str().unwrap_or("(none)")))
                .collect();
            ctx.pass_l2(&case.loc, &want.join(", "), &have.join(", "));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Loads `rows` as the lines of a file named `file` in a directory of its own.
    fn load_rows(test: &str, file: &str, rows: &[&str]) -> Result<Vec<Case>, String> {
        let dir = std::env::temp_dir().join(format!("bcs-custom-{test}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(file);
        std::fs::write(&path, rows.join("\n") + "\n").unwrap();
        let loaded = load(&path).map_err(|e| e.replace(&path.display().to_string(), file));
        std::fs::remove_dir_all(&dir).unwrap();
        loaded
    }

    #[test]
    fn a_case_is_named_by_its_whole_file_name() {
        let case = r#"{"name":"x: (y)","request":{"op":"tx_check"},"expect":{"valid":true}}"#;
        let cases = load_rows("name", "variant (A).jsonl", &[case]).unwrap();
        assert_eq!(cases[0].name, "variant (A).jsonl line 1");
        assert_eq!(cases[0].loc, "variant (A).jsonl line 1 (x: (y))");
    }

    #[test]
    fn an_expectation_without_a_level1_field_is_refused() {
        let cases = [
            (
                r#"{"request": {"op": "tx_check"}, "expect": {}}"#,
                "expect is empty; add the expected value of at least one of valid",
            ),
            (
                r#"{"request": {"op": "tx_check"}, "expect": {"reason": "tx-decode"}}"#,
                "expect has no level 1 field of tx_check (it has reason); add the expected value \
                 of at least one of valid, since script_error and reason are compared at level 2 \
                 only",
            ),
            (
                r#"{"request": {"op": "script_verify"}, "expect": {"script_error": "EVAL_FALSE"}}"#,
                "expect has no level 1 field of script_verify (it has script_error)",
            ),
            (
                r#"{"request": {"op": "pow_next_work"}, "expect": {"valid": true}}"#,
                "expect has no level 1 field of pow_next_work (it has valid); add the expected \
                 value of at least one of bits",
            ),
            (
                r#"{"request": {"op": "x_core_script_verify"}, "expect": {"valid": true}}"#,
                "op x_core_script_verify is not an operation of PROTOCOL.md section 4",
            ),
        ];
        for (row, error) in cases {
            let e = load_rows("refused", "a.jsonl", &[row]).err().unwrap();
            assert!(e.starts_with("a.jsonl line 1: "), "{e}");
            assert!(e.contains(error), "{row}: {e}");
        }
    }

    #[test]
    fn a_partial_expectation_is_kept_as_written() {
        let rows = [
            r#"{"request": {"op": "network_params"}, "expect": {"bip34_height": 227931}}"#,
            r#"{"request": {"op": "network_params"}, "expect": {"signet_challenge": null}}"#,
            r#"{"request": {"op": "sighash_taproot"}, "expect": {"sighash": "00"}}"#,
            r#"{"request": {"op": "tx_check"}, "expect": {"valid": false, "reason": "tx-decode"}}"#,
        ];
        let cases = load_rows("partial", "a.jsonl", &rows).unwrap();
        assert_eq!(cases.len(), 4);
        assert_eq!(cases[1].expect.get("signet_challenge"), Some(&Value::Null));
        assert_eq!(cases[2].expect.len(), 1);
    }

    #[test]
    fn one_bad_row_refuses_its_file() {
        let good = r#"{"request": {"op": "tx_check"}, "expect": {"valid": true}}"#;
        let bad = r#"{"request": {"op": "tx_check"}, "expect": {}}"#;
        let e = load_rows("mixed", "mixed.jsonl", &[good, "", bad, good])
            .err()
            .unwrap();
        assert!(e.starts_with("mixed.jsonl line 3: expect is empty"), "{e}");
    }
}

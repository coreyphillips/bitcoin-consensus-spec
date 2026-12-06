//! The `interop` suite (conformance/PROTOCOL.md section 5): the implementation runs as a live node
//! and synchronizes from a regtest Bitcoin Core node over the version 1 peer-to-peer protocol, or
//! with `--v2transport` over BIP324 version 2 if the node chooses to.
//!
//! For each chain the runner starts a fresh `bitcoind -regtest` (temporary data directory, free
//! ports, `-debug=net`, no whitelist, `-listen=1`, `-v2transport=0`, or `-v2transport=1` with
//! `--v2transport`), loads the chain, runs the node command with `{network}`, `{datadir}`, `{peer}`
//! and `{stop_at}` substituted, waits for its `stopped` line and compares tip and height with
//! `bitcoind` (`getbestblockhash`, `getblockcount`). `hash_serialized_3` is compared with
//! `gettxoutsetinfo` when the node reports it; a node that keeps no UTXO set may leave it out,
//! which is counted at level 2 (it fails the run only with `--fail-on-level2`). Chains:
//!
//! - `generate-300`: 300 blocks from `generatetodescriptor 300 "raw(51)"`;
//! - `generate-300-stop-at-100`: the same 300 blocks, with `{stop_at}` block 100 instead of the tip,
//!   compared with what `bitcoind` reported when block 100 was its tip;
//! - one per corpus scenario: the blocks of the scenario's final active chain (the tip of its last
//!   check), submitted in height order with `submitblock`, with `bitcoind` started with
//!   `-testactivationheight=name@height` and `-test=bip94` from the scenario's `reset` options.
//!   When a block hash has several recorded byte variants (mutated copies), they are tried in
//!   file order until `bitcoind` accepts one.
//!
//! `{options}` in the node command (PROTOCOL.md section 5) becomes the scenario's `reset` options as
//! a single shell-quoted JSON object (the `options` of `chain_reset`). A `Misbehaving` line in
//! bitcoind's debug log fails the chain, and so does a log in which the node never completed a
//! version handshake. The transport of the node's connections, from the same log, is shown with
//! each chain.

use crate::bitcoind::{free_ports, Bitcoind};
use crate::check::Stats;
use crate::hex;
use crate::p2p::unix_now;
use crate::suites::corpus;
use crate::tx::sha256d;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const RULE_FUTURE_BLOCKS: &str =
    "scenario's final chain has blocks dated more than 2 hours after the current time (a live node uses its real clock)";
pub const RULE_NEEDS_OPTIONS: &str =
    "scenario needs consensus options (its reset options) and the node command has no {options} placeholder";

pub struct Config {
    pub bitcoind: PathBuf,
    pub node: String,
    pub corpus: Vec<PathBuf>,
    pub port_range: (u16, u16),
    pub node_timeout: Duration,
    pub keep_temp: bool,
    pub v2transport: bool,
    pub jobs: usize,
}

enum Load {
    /// `blocks` blocks up to the target, then `beyond` more past it.
    Generate {
        blocks: u32,
        beyond: u32,
    },
    Corpus {
        file: PathBuf,
    },
}

struct Chain {
    name: String,
    options: Value,
    load: Load,
}

/// The blocks of a scenario's final active chain, in height order, each with its byte variants
/// in file order; plus the scenario's reset options and final tip.
struct FinalChain {
    tip: String,
    blocks: Vec<Vec<Vec<u8>>>,
    max_time: i64,
}

fn final_chain(file: &Path) -> Result<FinalChain, String> {
    let (_meta, events) = corpus::read_events(file)?;
    let base = file.parent().unwrap_or(Path::new(".")).to_path_buf();
    let mut genesis = String::new();
    let mut tip = String::new();
    let mut variants: HashMap<String, Vec<Vec<u8>>> = HashMap::new();
    for ev in &events {
        match ev["type"].as_str() {
            Some("reset") => genesis = ev["genesis"].as_str().unwrap_or("").to_string(),
            Some("block") => {
                let bytes = corpus::block_bytes(ev, &base)?;
                let hash = hex::encode_reversed(&sha256d(&bytes[..80]));
                let list = variants.entry(hash).or_default();
                if !list.contains(&bytes) {
                    list.push(bytes);
                }
            }
            Some("check") => tip = ev["tip"].as_str().unwrap_or("").to_string(),
            _ => {}
        }
    }
    if tip.is_empty() {
        return Err("the scenario has no check".into());
    }
    let mut chain = Vec::new();
    let mut max_time = 0i64;
    let mut cursor = tip.clone();
    while cursor != genesis {
        let list = variants
            .get(&cursor)
            .ok_or_else(|| format!("block {cursor} of the final chain is not in the file"))?;
        let header = &list[0][..80];
        max_time = max_time.max(u32::from_le_bytes(header[68..72].try_into().unwrap()) as i64);
        cursor = hex::encode_reversed(&header[4..36]);
        chain.push(list.clone());
        if chain.len() > 10_000_000 {
            return Err("final chain does not reach genesis".into());
        }
    }
    chain.reverse();
    Ok(FinalChain {
        tip,
        blocks: chain,
        max_time,
    })
}

pub fn bitcoind_args(options: &Value) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let Some(obj) = options.as_object() else {
        return Err("options is not an object".into());
    };
    for (key, value) in obj {
        match key.as_str() {
            "testactivationheight" => {
                for (name, height) in value
                    .as_object()
                    .ok_or("testactivationheight is not an object")?
                {
                    let h = height
                        .as_i64()
                        .ok_or("activation height is not an integer")?;
                    args.push(format!("-testactivationheight={name}@{h}"));
                }
            }
            "test" => {
                for t in value.as_array().ok_or("test is not an array")? {
                    args.push(format!(
                        "-test={}",
                        t.as_str().ok_or("test option is not a string")?
                    ));
                }
            }
            other => return Err(format!("option {other} has no bitcoind equivalent here")),
        }
    }
    Ok(args)
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// What the node reported.
struct NodeOutcome {
    stopped: Option<Value>,
    last_progress: Option<Value>,
    problems: Vec<String>,
    exit: Option<std::process::ExitStatus>,
}

fn run_node(command: &str, stderr_path: &Path, timeout: Duration) -> Result<NodeOutcome, String> {
    let stderr = std::fs::File::create(stderr_path)
        .map_err(|e| format!("cannot create {}: {e}", stderr_path.display()))?;
    let mut child = crate::process::spawn(
        crate::process::shell(command)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(stderr),
    )
    .map_err(|e| format!("cannot start the node: {e}"))?;
    let stdout = child.stdout.take().expect("piped stdout");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in crate::process::output_lines(stdout) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut out = NodeOutcome {
        stopped: None,
        last_progress: None,
        problems: Vec::new(),
        exit: None,
    };
    let deadline = Instant::now() + timeout;
    let mut stop_check = Instant::now();
    let mut output_closed = false;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            out.problems.push(if output_closed {
                format!(
                    "the node closed its output without a stopped line and did not exit within {} s",
                    timeout.as_secs()
                )
            } else {
                format!("no stopped line within {} s", timeout.as_secs())
            });
            break;
        }
        if stop_check.elapsed() >= crate::process::STOP_CHECK {
            stop_check = Instant::now();
            if let Some(stop) = crate::process::stopped(&child) {
                out.problems.push(format!("the node command {stop}"));
                break;
            }
        }
        match rx.recv_timeout(left.min(Duration::from_millis(500))) {
            Ok(Ok(line)) => {
                if !line.starts_with('{') {
                    continue;
                }
                match serde_json::from_str::<Value>(&line) {
                    Ok(v) => match v["event"].as_str() {
                        Some("stopped") => {
                            out.stopped = Some(v);
                            break;
                        }
                        Some("tip") => out.last_progress = Some(v),
                        // PROTOCOL.md section 5: `x_` events are implementation extensions.
                        Some(event) if event.starts_with("x_") => {}
                        Some("error") => out.problems.push(format!(
                            "node reported an error: {}",
                            crate::check::shorten(&line, 200)
                        )),
                        _ => out.problems.push(format!(
                            "unexpected line: {}",
                            crate::check::shorten(&line, 200)
                        )),
                    },
                    Err(_) => out.problems.push(format!(
                        "line starting with {{ is not JSON: {}",
                        crate::check::shorten(&line, 200)
                    )),
                }
            }
            Ok(Err(e)) => {
                out.problems
                    .push(format!("cannot read the node's output: {e}"));
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Ok(Some(status)) = child.try_wait() {
                    // Drain what is left until the output goes quiet, then stop waiting. A process
                    // the command left running can keep writing to the output it inherited, so
                    // the drain too ends at the deadline.
                    const QUIET: Duration = Duration::from_millis(200);
                    let mut timed_out = false;
                    while out.stopped.is_none() {
                        let left = deadline.saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            timed_out = true;
                            break;
                        }
                        let line = match rx.recv_timeout(left.min(QUIET)) {
                            Ok(Ok(line)) => line,
                            // A wait the deadline cut short did not see the output go quiet.
                            Err(mpsc::RecvTimeoutError::Timeout) => {
                                timed_out = left < QUIET;
                                break;
                            }
                            _ => break,
                        };
                        if !line.starts_with('{') {
                            continue;
                        }
                        if let Ok(v) = serde_json::from_str::<Value>(&line) {
                            if v["event"] == "stopped" {
                                out.stopped = Some(v);
                            }
                        }
                    }
                    out.exit = Some(status);
                    if timed_out {
                        out.problems.push(format!(
                            "the node exited ({status}) without a stopped line and its output \
                             did not go quiet within {} s",
                            timeout.as_secs()
                        ));
                    } else if out.stopped.is_none() {
                        out.problems
                            .push(format!("the node exited ({status}) without a stopped line"));
                    }
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                // A node can close its output and run on, so it still has only until the deadline
                // to exit, and is ended below like one that timed out.
                output_closed = true;
                match child.try_wait() {
                    Ok(None) => std::thread::sleep(left.min(Duration::from_millis(100))),
                    exited => {
                        let status = exited.ok().flatten();
                        out.exit = status;
                        out.problems.push(format!(
                            "the node closed its output without a stopped line{}",
                            status.map(|s| format!(" ({s})")).unwrap_or_default()
                        ));
                        break;
                    }
                }
            }
        }
    }
    // After `stopped` the node must exit with status 0.
    if out.exit.is_none() {
        let grace =
            Instant::now() + Duration::from_secs(if out.stopped.is_some() { 30 } else { 0 });
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    out.exit = Some(status);
                    break;
                }
                _ if Instant::now() >= grace => {
                    crate::process::end(&mut child);
                    if out.stopped.is_some() {
                        out.problems
                            .push("the node did not exit after its stopped line".into());
                    }
                    break;
                }
                _ => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    }
    // Whatever the node command left running.
    crate::process::end(&mut child);
    if out.stopped.is_some() {
        if let Some(status) = out.exit {
            if !status.success() {
                out.problems.push(format!(
                    "the node exited with {status} after its stopped line"
                ));
            }
        }
    }
    Ok(out)
}

fn stderr_tail(path: &Path) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(5)..].join(" | ")
}

/// How a chain ended.
enum ChainOutcome {
    /// A stated rule excludes the chain.
    Excluded(&'static str),
    /// The node ran; no problem means it matched `bitcoind`. `utxo_reported` is `Some(false)` when
    /// the node stopped without `hash_serialized_3` (level 2), `None` when it never stopped.
    Done {
        problems: Vec<String>,
        utxo_reported: Option<bool>,
    },
}

fn run_chain(
    cfg: &Config,
    chain: &Chain,
    root: &Path,
    details: &mut Vec<String>,
) -> Result<ChainOutcome, String> {
    let started = Instant::now();
    let mut final_chain = None;
    if chain.options.as_object().is_some_and(|o| !o.is_empty()) && !cfg.node.contains("{options}") {
        return Ok(ChainOutcome::Excluded(RULE_NEEDS_OPTIONS));
    }
    if let Load::Corpus { file } = &chain.load {
        let fc = final_chain_checked(file)?;
        if fc.max_time > unix_now() + 7200 {
            return Ok(ChainOutcome::Excluded(RULE_FUTURE_BLOCKS));
        }
        final_chain = Some(fc);
    }
    let extra = bitcoind_args(&chain.options)?;
    let ports = free_ports(cfg.port_range, 2, &[])?;
    let core_dir = root.join("bitcoind");
    let node_dir = root.join("node");
    std::fs::create_dir_all(&node_dir)
        .map_err(|e| format!("cannot create {}: {e}", node_dir.display()))?;
    let mut core = Bitcoind::start(
        &cfg.bitcoind,
        &core_dir,
        ports[0],
        ports[1],
        cfg.v2transport,
        &extra,
    )?;

    match &chain.load {
        Load::Generate { blocks, .. } => {
            core.rpc("generatetodescriptor", json!([blocks, "raw(51)"]))?;
        }
        Load::Corpus { .. } => {
            let fc = final_chain.as_ref().unwrap();
            for (height, variants) in fc.blocks.iter().enumerate() {
                let mut accepted = false;
                let mut last = String::new();
                for bytes in variants {
                    match core.rpc("submitblock", json!([hex::encode(bytes)])) {
                        Ok(Value::Null) => {
                            accepted = true;
                            break;
                        }
                        Ok(Value::String(s)) if s == "duplicate" => {
                            accepted = true;
                            break;
                        }
                        Ok(other) => last = other.to_string(),
                        Err(e) => last = e,
                    }
                }
                if !accepted {
                    return Err(format!(
                        "bitcoind rejected block {} of the final chain: {last}",
                        height + 1
                    ));
                }
            }
            let best = core.rpc("getbestblockhash", json!([]))?;
            if best.as_str() != Some(fc.tip.as_str()) {
                return Err(format!(
                    "bitcoind's tip is {best} after loading, the scenario's final tip is {}",
                    fc.tip
                ));
            }
        }
    }
    let tip = core
        .rpc("getbestblockhash", json!([]))?
        .as_str()
        .unwrap_or("")
        .to_string();
    let height = core.rpc("getblockcount", json!([]))?.as_i64().unwrap_or(-1);
    let utxo = core.rpc("gettxoutsetinfo", json!(["hash_serialized_3"]))?;
    let utxo_hash = utxo["hash_serialized_3"].as_str().unwrap_or("").to_string();
    // Blocks past the target, so that the peer offers more than the node must take.
    if let Load::Generate { beyond, .. } = chain.load {
        if beyond > 0 {
            core.rpc("generatetodescriptor", json!([beyond, "raw(51)"]))?;
        }
    }

    let command = cfg
        .node
        .replace("{network}", "regtest")
        .replace("{datadir}", &node_dir.display().to_string())
        .replace("{peer}", &format!("127.0.0.1:{}", core.p2p_port))
        .replace("{stop_at}", &tip)
        .replace("{options}", &shell_quote(&chain.options.to_string()));
    let stderr_path = root.join("node-stderr.log");
    let outcome = run_node(&command, &stderr_path, cfg.node_timeout)?;
    core.stop();

    let mut problems = outcome.problems.clone();
    let debug_log = core_dir.join("regtest/debug.log");
    let log = match std::fs::read_to_string(&debug_log) {
        Ok(log) => {
            problems.extend(log_problems(&log));
            log
        }
        Err(e) => {
            problems.push(format!(
                "cannot read bitcoind's debug log {}: {e}",
                debug_log.display()
            ));
            String::new()
        }
    };
    let transport = transports(&log);
    let mut utxo_reported = None;
    match &outcome.stopped {
        Some(v) => {
            if v["tip"].as_str() != Some(tip.as_str()) {
                problems.push(format!("node tip {}, bitcoind {tip}", v["tip"]));
            }
            if v["height"].as_i64() != Some(height) {
                problems.push(format!("node height {}, bitcoind {height}", v["height"]));
            }
            match v.get("hash_serialized_3") {
                // PROTOCOL.md section 5: optional for a node that keeps no UTXO set.
                None | Some(Value::Null) => utxo_reported = Some(false),
                Some(h) => {
                    utxo_reported = Some(true);
                    if h.as_str() != Some(utxo_hash.as_str()) {
                        problems.push(format!("node hash_serialized_3 {h}, bitcoind {utxo_hash}"));
                    }
                }
            }
        }
        None => {
            if let Some(p) = &outcome.last_progress {
                problems.push(format!("last progress line: {p}"));
            }
            let tail = stderr_tail(&stderr_path);
            if !tail.is_empty() {
                problems.push(format!("node stderr: {tail}"));
            }
        }
    }
    details.push(format!(
        "{:<44} {:>7} {:>8} {:>7.1}s  {}",
        crate::check::shorten(&chain.name, 44),
        height,
        if problems.is_empty() {
            "match"
        } else {
            "MISMATCH"
        },
        started.elapsed().as_secs_f64(),
        if problems.is_empty() {
            format!(
                "tip {}, transport {transport}{}",
                &tip[..16],
                if utxo_reported == Some(false) {
                    ", UTXO hash not reported (level 2)"
                } else {
                    ""
                }
            )
        } else {
            format!("{} (transport {transport})", problems.join("; "))
        }
    ));
    Ok(ChainOutcome::Done {
        problems,
        utxo_reported,
    })
}

/// What bitcoind's debug log holds against the node. Any misbehaviour bitcoind saw fails the chain,
/// even if the sync completed. So does a node that never completed a handshake with bitcoind: it
/// cannot have synchronized from it, whatever its stopped line says, and `{stop_at}` hands it the
/// expected tip.
fn log_problems(log: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let misbehaving: Vec<&str> = log.lines().filter(|l| l.contains("Misbehaving")).collect();
    if !misbehaving.is_empty() {
        problems.push(format!(
            "bitcoind logged {} Misbehaving line(s), first: {}",
            misbehaving.len(),
            misbehaving[0].trim()
        ));
    }
    if transports(log) == "none" {
        problems.push(
            "the node completed no handshake with bitcoind (no `peer connected` line in its \
             debug log)"
                .into(),
        );
    }
    problems
}

/// The transports of the node's connections, from bitcoind's `-debug=net` lines
/// `New inbound peer connected: transport: v2, ...`, joined with `+`; `none` without a connection.
/// bitcoind logs that line when it receives the node's `verack`, so a connection that never
/// completed the version handshake does not count.
fn transports(log: &str) -> String {
    let seen: BTreeSet<&str> = log
        .lines()
        .filter_map(|l| l.split("peer connected: transport: ").nth(1))
        .map(|rest| rest.split(',').next().unwrap_or("").trim())
        .collect();
    if seen.is_empty() {
        "none".into()
    } else {
        seen.into_iter().collect::<Vec<_>>().join("+")
    }
}

fn final_chain_checked(file: &Path) -> Result<FinalChain, String> {
    final_chain(file).map_err(|e| format!("{}: {e}", file.display()))
}

/// The generated chains, then one chain per corpus file.
fn chains(corpus: &[PathBuf]) -> Result<Vec<Chain>, String> {
    let mut chains = vec![
        Chain {
            name: "generate-300".into(),
            options: json!({}),
            load: Load::Generate {
                blocks: 300,
                beyond: 0,
            },
        },
        Chain {
            name: "generate-300-stop-at-100".into(),
            options: json!({}),
            load: Load::Generate {
                blocks: 100,
                beyond: 200,
            },
        },
    ];
    // `corpus_files` refuses two files with one name; a file must not take a generated chain's
    // name either.
    for file in corpus::corpus_files(corpus)? {
        let name = corpus::file_name(&file);
        if chains.iter().any(|c| c.name == name) {
            return Err(format!(
                "{} is named {name} like a generated chain: failures and --known-failures \
                 entries name an interop chain by its name alone",
                file.display()
            ));
        }
        let (_meta, events) = corpus::read_events(&file)?;
        let options = events
            .iter()
            .find(|e| e["type"] == "reset")
            .and_then(|e| e.get("options").cloned())
            .unwrap_or_else(|| json!({}));
        chains.push(Chain {
            name,
            options,
            load: Load::Corpus { file },
        });
    }
    Ok(chains)
}

pub fn run(stats: &mut Stats, verbose: bool, cfg: &Config) -> Result<(), String> {
    const SUITE: &str = "interop";
    if !cfg.bitcoind.is_file() {
        return Err(format!(
            "--bitcoind {} is not a file",
            cfg.bitcoind.display()
        ));
    }
    crate::bitcoind::check_version(&cfg.bitcoind)?;
    let chains = chains(&cfg.corpus)?;
    if chains
        .iter()
        .all(|c| matches!(c.load, Load::Generate { .. }))
    {
        stats
            .details
            .push("interop: no corpus files, only the generated chains are used".into());
    }
    stats.details.push(format!(
        "{:<44} {:>7} {:>8} {:>8}  {}",
        "interop chain", "height", "result", "time", "detail"
    ));
    let base = std::env::temp_dir().join(format!("bcs-interop-{}", std::process::id()));
    let workers = cfg.jobs.min(chains.len()).max(1);
    let run_one = |i: usize, chain: &Chain| -> (Result<ChainOutcome, String>, Vec<String>, PathBuf) {
        let root = base.join(format!("{i:03}-{}", chain.name));
        let _ = std::fs::remove_dir_all(&root);
        eprintln!("interop: {} ({} of {})", chain.name, i + 1, chains.len());
        let mut chain_details = Vec::new();
        let outcome = run_chain(cfg, chain, &root, &mut chain_details);
        (outcome, chain_details, root)
    };
    let outcomes: Vec<(Result<ChainOutcome, String>, Vec<String>, PathBuf)> = if workers <= 1 {
        chains
            .iter()
            .enumerate()
            .map(|(i, chain)| run_one(i, chain))
            .collect()
    } else {
        let slots: Vec<std::sync::Mutex<Option<(Result<ChainOutcome, String>, Vec<String>, PathBuf)>>> =
            (0..chains.len())
                .map(|_| std::sync::Mutex::new(None))
                .collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let chains_ref = chains.as_slice();
        let slots_ref = slots.as_slice();
        let run_one_ref = &run_one;
        std::thread::scope(|s| {
            for _ in 0..workers {
                let next = &next;
                s.spawn(move || loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= chains_ref.len() {
                        break;
                    }
                    let res = run_one_ref(i, &chains_ref[i]);
                    *slots_ref[i].lock().unwrap() = Some(res);
                });
            }
        });
        slots
            .into_iter()
            .map(|m| m.into_inner().unwrap().expect("interop slot populated"))
            .collect()
    };
    for (chain, (outcome, chain_details, root)) in chains.iter().zip(outcomes) {
        let loc = format!("chain {}", chain.name);
        stats.details.extend(chain_details);
        match outcome {
            Ok(ChainOutcome::Excluded(rule)) => {
                stats.rule(rule, 1);
                stats.details.push(format!(
                    "{:<44} {:>7} {:>8} {:>8}  {}",
                    crate::check::shorten(&chain.name, 44),
                    "-",
                    "excluded",
                    "",
                    if chain.options.as_object().is_some_and(|o| !o.is_empty()) {
                        format!("options {}", chain.options)
                    } else {
                        String::new()
                    }
                ));
                let _ = std::fs::remove_dir_all(&root);
            }
            Ok(ChainOutcome::Done {
                problems,
                utxo_reported,
            }) if problems.is_empty() => {
                stats.pass();
                // As in `Ctx::pass_l2`, level 2 is judged only on a chain that passed: a wrong
                // hash is one of a failed chain's problems, and a waiver covers those.
                if let Some(reported) = utxo_reported {
                    stats.l2_checked += 1;
                    if !reported {
                        stats.l2_mismatches += 1;
                    }
                }
                if !cfg.keep_temp {
                    let _ = std::fs::remove_dir_all(&root);
                }
            }
            Ok(ChainOutcome::Done { problems, .. }) => {
                stats.fail(
                    SUITE,
                    verbose,
                    &loc,
                    &format!("{} (files kept in {})", problems.join("; "), root.display()),
                );
            }
            Err(e) => {
                stats.details.push(format!(
                    "{:<44} {:>7} {:>8}  {e}",
                    crate::check::shorten(&chain.name, 44),
                    "-",
                    "ERROR"
                ));
                stats.fail(
                    SUITE,
                    verbose,
                    &loc,
                    &format!("{e} (files kept in {})", root.display()),
                );
            }
        }
    }
    let _ = std::fs::remove_dir(&base);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transports_come_from_bitcoind_connection_lines() {
        let log = "2026-11-09T03:09:33Z [net] New inbound peer connected: transport: v2, version: 70016, peer=0\n\
                   2026-11-09T03:09:34Z [net] New inbound peer connected: transport: v1, version: 70016, peer=1\n\
                   2026-11-09T03:09:34Z [net] New inbound peer connected: transport: v2, version: 70016, peer=2\n";
        assert_eq!(transports(log), "v1+v2");
        assert_eq!(transports("no connections\n"), "none");
    }

    /// A node that never completed a handshake with bitcoind fails, even with a stopped line that
    /// matches: `{stop_at}` is the expected tip.
    #[test]
    fn a_node_without_a_handshake_fails() {
        let connected = "2026-11-09T03:09:33Z [net] Added connection peer=0\n\
                         2026-11-09T03:09:33Z [net] New inbound peer connected: transport: v1, version: 70016, peer=0\n";
        assert!(log_problems(connected).is_empty());

        // Connected, but sent no version and verack.
        let no_handshake = "2026-11-09T03:09:33Z [net] Added connection peer=0\n\
                            2026-11-09T03:09:35Z [net] disconnecting peer=0\n";
        for log in ["", no_handshake] {
            assert_eq!(
                log_problems(log),
                ["the node completed no handshake with bitcoind (no `peer connected` line in its debug log)"]
            );
        }

        let misbehaving = format!(
            "{connected}2026-11-09T03:09:34Z [net] Misbehaving: peer=0: invalid header received\n"
        );
        let problems = log_problems(&misbehaving);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(
            problems[0].starts_with("bitcoind logged 1 Misbehaving line(s), first: "),
            "{}",
            problems[0]
        );
    }

    #[test]
    fn options_become_bitcoind_arguments() {
        let args = bitcoind_args(
            &json!({"testactivationheight": {"segwit": 165, "csv": 432}, "test": ["bip94"]}),
        )
        .unwrap();
        // Object keys come in sorted order.
        assert_eq!(
            args,
            vec![
                "-test=bip94",
                "-testactivationheight=csv@432",
                "-testactivationheight=segwit@165"
            ]
        );
        assert!(bitcoind_args(&json!({})).unwrap().is_empty());
        assert!(bitcoind_args(&json!({"signetchallenge": "51"})).is_err());
    }

    #[test]
    fn a_corpus_file_cannot_take_a_generated_chain_name() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("bcs-interop-names-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str| {
            let path = dir.join(format!("{name}.jsonl.gz"));
            let mut gz = flate2::write::GzEncoder::new(
                std::fs::File::create(&path).unwrap(),
                flate2::Compression::fast(),
            );
            let meta = json!({"type": "meta", "format": corpus::FORMAT,
                              "format_version": corpus::FORMAT_VERSION});
            writeln!(gz, "{meta}").unwrap();
            gz.finish().unwrap();
            path
        };
        // `interop chain generate-300` would waive whichever of the two failed.
        for name in ["generate-300", "generate-300-stop-at-100"] {
            let e = chains(&[file(name)]).err().unwrap();
            assert!(
                e.contains(&format!("is named {name} like a generated chain")),
                "{e}"
            );
        }
        let names: Vec<String> = chains(&[file("generate-300-mutated")])
            .unwrap()
            .into_iter()
            .map(|c| c.name)
            .collect();
        assert_eq!(
            names,
            [
                "generate-300",
                "generate-300-stop-at-100",
                "generate-300-mutated"
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_quoting() {
        assert_eq!(shell_quote(r#"{"a":1}"#), r#"'{"a":1}'"#);
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
    }

    /// A node command that is stopped fails at once, not after the node timeout.
    #[test]
    fn a_stopped_node_fails_at_once() {
        let path = std::env::temp_dir().join(format!("bcs-interop-stop-{}", std::process::id()));
        let started = Instant::now();
        let out = run_node("kill -STOP $$", &path, Duration::from_secs(60)).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(out.stopped.is_none());
        assert_eq!(out.problems.len(), 1, "{:?}", out.problems);
        assert!(
            out.problems[0].starts_with("the node command was stopped (process "),
            "{}",
            out.problems[0]
        );
    }

    /// A line that is not UTF-8 does not end the node's output: the stopped line after it is read.
    #[test]
    fn a_line_that_is_not_utf8_is_skipped() {
        let path = std::env::temp_dir().join(format!("bcs-interop-utf8-{}", std::process::id()));
        let out = run_node(
            r#"printf '\377 not UTF-8\n{"event":"stopped","tip":"00","height":0}\n'"#,
            &path,
            Duration::from_secs(60),
        )
        .unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(out.problems.is_empty(), "{:?}", out.problems);
        assert_eq!(out.stopped.unwrap()["tip"], "00");
        assert!(out.exit.unwrap().success());
    }

    /// A stopped line that is not UTF-8 fails the chain instead of passing with its fields lost.
    #[test]
    fn a_stopped_line_that_is_not_utf8_fails() {
        let path =
            std::env::temp_dir().join(format!("bcs-interop-utf8-msg-{}", std::process::id()));
        let out = run_node(
            r#"printf '{"event":"stopped","tip":"00","height":0,"hash_serialized_3\377":"00"}\n'"#,
            &path,
            Duration::from_secs(60),
        )
        .unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(out.stopped.is_none());
        assert_eq!(out.problems.len(), 1, "{:?}", out.problems);
        assert!(
            out.problems[0]
                .starts_with("cannot read the node's output: a line starting with { is not UTF-8"),
            "{}",
            out.problems[0]
        );
    }

    /// A node that closes its output and runs on is ended at the node timeout, and one that
    /// closes it and exits is reported with its exit status.
    #[test]
    fn a_node_that_closed_its_output_is_held_to_the_timeout() {
        let path = std::env::temp_dir().join(format!("bcs-interop-closed-{}", std::process::id()));
        let started = Instant::now();
        let out = run_node("exec >&-; sleep 60", &path, Duration::from_secs(2)).unwrap();
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(out.exit.is_none());
        assert_eq!(
            out.problems,
            ["the node closed its output without a stopped line and did not exit within 2 s"]
        );

        let out = run_node("exec >&-; exit 3", &path, Duration::from_secs(60)).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(out.exit.and_then(|s| s.code()), Some(3));
        assert_eq!(out.problems.len(), 1, "{:?}", out.problems);
        assert!(
            out.problems[0].starts_with("the node closed its output without a stopped line ("),
            "{}",
            out.problems[0]
        );
    }

    /// A wrapper that exits while a process it started keeps writing to its output is held to the
    /// node timeout, and that process is ended.
    #[test]
    fn output_after_the_node_exited_is_held_to_the_timeout() {
        let path = std::env::temp_dir().join(format!("bcs-interop-writer-{}", std::process::id()));
        let pid_file =
            std::env::temp_dir().join(format!("bcs-interop-writer-{}.pid", std::process::id()));
        // The writer starts once the runner has waited 500 ms for a line and seen the exit, and
        // then writes for 20 s with gaps shorter than the drain waits for.
        let command = format!(
            "sh -c 'echo $$ > {pid}; sleep 0.6; i=0; \
             while [ $i -lt 400 ]; do echo x; sleep 0.05; i=$((i+1)); done' & exit 3",
            pid = pid_file.display()
        );
        let started = Instant::now();
        let out = run_node(&command, &path, Duration::from_secs(1)).unwrap();
        let elapsed = started.elapsed();
        let _ = std::fs::remove_file(&path);
        let writer: i32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let _ = std::fs::remove_file(&pid_file);
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
        assert!(out.stopped.is_none());
        assert_eq!(out.exit.and_then(|s| s.code()), Some(3));
        assert_eq!(out.problems.len(), 1, "{:?}", out.problems);
        assert!(
            out.problems[0].starts_with("the node exited (")
                && out.problems[0].ends_with(
                    ") without a stopped line and its output did not go quiet within 1 s"
                ),
            "{}",
            out.problems[0]
        );
        // Ended with the group. Elsewhere than Linux process 1 reaps it a moment later.
        let deadline = Instant::now() + Duration::from_secs(5);
        // SAFETY: signal 0 only checks that the process exists.
        while unsafe { libc::kill(writer, 0) } == 0 {
            assert!(Instant::now() < deadline, "the writer was left running");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

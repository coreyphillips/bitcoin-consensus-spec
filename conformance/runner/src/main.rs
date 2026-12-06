//! `bcs-conformance`: runs the bitcoin-consensus-spec conformance suites against any harness that
//! speaks conformance/PROTOCOL.md, and derives the flag-complete expectations of Core's script
//! vectors from the Bitcoin Core oracle.
//!
//! The runner deliberately does not depend on the reference implementation it is used to test.

mod amount;
mod bitcoind;
mod check;
mod derived;
mod flags;
mod harness;
mod hex;
mod known;
mod listen;
mod p2p;
mod process;
mod script;
mod suites;
mod taproot;
mod tx;
mod work;

use check::{Ctx, Stats};
use harness::Harness;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};
use suites::{Mode, Paths, SUITES};

const USAGE: &str = "\
bcs-conformance: conformance runner for the bitcoin-consensus-spec

USAGE:
  bcs-conformance [run] --impl \"<harness command>\" [OPTIONS]
  bcs-conformance <suite> [OPTIONS]                 (same as --suite <suite>)
  bcs-conformance derive --oracle \"<oracle-core-harness command>\" [--out DIR] [OPTIONS]
  bcs-conformance suites

RUN OPTIONS:
  --impl CMD          Shell command that starts the harness (run through sh -c)
  --suite LIST        Comma separated suites to run (default: every suite marked default in
                      `bcs-conformance suites`; headers-live, interop and peer-sync only run
                      when named)
  --exclude LIST      Suites to leave out of the run
  --raw               Check only the expectations the original vector files state for
                      consensus-only flags, instead of the derived expectations
  --verbose           Print every failure and level 2 mismatch with its row, flags and values
  --fail-on-level2    Also exit non-zero when error identifiers or corpus UTXO hashes differ
  --known-failures FILE
                      Checks the implementation is known to fail, one \"<suite> <location>\" per
                      line (# starts a comment line). A failure the file names is counted as
                      known, not failed; an entry that names no failure, in a suite that ran
                      without an error, fails the run
  --vectors DIR       Vector directory (default: conformance/vectors)
  --derived DIR       Derived vector directory (default: <vectors>/derived)
  --timeout SECS      Seconds to wait for each harness response (default: 120)
  --jobs N, -j N      Parallel workers for script suites, corpus, interop and peer-sync (default: 1)
  --json FILE         Also write the counts of the table to FILE as JSON, with each corpus file's
                      counts (.github/check_doc_numbers.py compares them with the documents)

CORPUS OPTIONS:
  --corpus PATH       Corpus file or directory, repeatable (default: <vectors>/blocks, and for
                      the corpus suite also <vectors>/chainwork, <vectors>/signet and
                      <vectors>/mtp); no two files may share a name, nor for interop a
                      generated chain's
  --restart-shortcut  Skip restart events whose options equal the ones in force (CORPUS.md 4)
  --fail-on-tips      Count each chain tip set (level 1) as a check, so one that differs fails
                      the run; --known-failures names it \"<file> check <n> tips\"

HEADERS-LIVE OPTIONS:
  --peer HOST[:PORT]  Peer to download headers from; a name may resolve to several addresses
  --network NAME      main, testnet3, testnet4, signet or regtest (default: main)
  --peer-timeout SECS Seconds to wait for each headers message (default: 120)

INTEROP OPTIONS:
  --bitcoind PATH     The bitcoind binary to run next to the node
  --node CMD          Node command template with {network} {datadir} {peer} {stop_at}
                      (and the extension {options}, see conformance/README.md)
  --port-range LO-HI  Ports for bitcoind (default: 29000-29999; ports in use are skipped)
  --node-timeout SECS Seconds to wait for the node's stopped line (default: 600)
  --keep-temp         Keep the temporary data directories of passing chains too
  --v2transport       Start bitcoind with -v2transport=1, so the node may use BIP324 version 2
                      (bitcoind still accepts version 1); the default is -v2transport=0

PEER-SYNC OPTIONS:
  --bitcoind PATH     The bitcoind binary that classifies the corpus blocks
  --sync-node CMD     Node command template with {network} {datadir} {peer} {options}; the node
                      answers tip requests on its standard input (conformance/PROTOCOL.md 5.1)
  --node-timeout SECS Seconds to wait for the node to connect, answer a ping or a tip request
  --ibd-limit N|all   Rejected blocks per scenario that the ibd mode checks, each with a fresh
                      node (default 32, evenly spaced; the follow mode checks every one)
  --port-range, --keep-temp, --corpus as above

DERIVE OPTIONS:
  --oracle CMD        Shell command that starts oracle-core-harness
  --out DIR           Output directory (default: <vectors>/derived)
  --suite LIST        Script suites to derive (default: all four)
  --vectors DIR, --timeout SECS as above (cross-check failures are always printed)

Exit status: 0 when every check passed at level 1 (level 0 for the corpus), 1 otherwise,
2 for usage errors. Checks that need an operation the harness does not list are failures unless
their suite is excluded. A selected suite that runs no check fails.
";

struct Options {
    command: String,
    harness: Option<String>,
    out: Option<PathBuf>,
    suites: Option<Vec<String>>,
    exclude: Vec<String>,
    raw: bool,
    verbose: bool,
    fail_on_level2: bool,
    fail_on_tips: bool,
    known_failures: Option<PathBuf>,
    json: Option<PathBuf>,
    vectors: Option<PathBuf>,
    derived: Option<PathBuf>,
    timeout: Duration,
    jobs: usize,
    corpus: Vec<PathBuf>,
    restart_shortcut: bool,
    peer: Option<String>,
    network: String,
    peer_timeout: Duration,
    bitcoind: Option<PathBuf>,
    node: Option<String>,
    sync_node: Option<String>,
    ibd_limit: Option<usize>,
    port_range: (u16, u16),
    node_timeout: Duration,
    keep_temp: bool,
    v2transport: bool,
}

fn usage_error(msg: &str) -> ExitCode {
    eprintln!("bcs-conformance: {msg}\n\n{USAGE}");
    ExitCode::from(2)
}

fn list(value: &str) -> impl Iterator<Item = String> + '_ {
    value
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut o = Options {
        command: "run".into(),
        harness: None,
        out: None,
        suites: None,
        exclude: Vec::new(),
        raw: false,
        verbose: false,
        fail_on_level2: false,
        fail_on_tips: false,
        known_failures: None,
        json: None,
        vectors: None,
        derived: None,
        timeout: Duration::from_secs(120),
        jobs: 1,
        corpus: Vec::new(),
        restart_shortcut: false,
        peer: None,
        network: "main".into(),
        peer_timeout: Duration::from_secs(120),
        bitcoind: None,
        node: None,
        sync_node: None,
        ibd_limit: Some(32),
        port_range: (29000, 29999),
        node_timeout: Duration::from_secs(600),
        keep_temp: false,
        v2transport: false,
    };
    let mut i = 0;
    if let Some(first) = args.first() {
        if !first.starts_with('-') {
            if suites::suite(first).is_some() {
                o.suites = Some(vec![first.clone()]);
            } else {
                o.command = first.clone();
            }
            i = 1;
        }
    }
    let value = |i: &mut usize, name: &str| -> Result<String, String> {
        *i += 1;
        args.get(*i)
            .cloned()
            .ok_or_else(|| format!("{name} needs a value"))
    };
    let secs = |v: String, name: &str| -> Result<Duration, String> {
        let n: u64 = v
            .parse()
            .map_err(|_| format!("{name} takes whole seconds"))?;
        Ok(Duration::from_secs(n.max(1)))
    };
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--impl" | "--oracle" => o.harness = Some(value(&mut i, a)?),
            "--out" => o.out = Some(PathBuf::from(value(&mut i, a)?)),
            "--suite" | "--suites" => {
                let v = value(&mut i, a)?;
                o.suites.get_or_insert_with(Vec::new).extend(list(&v));
            }
            "--exclude" => {
                let v = value(&mut i, a)?;
                o.exclude.extend(list(&v));
            }
            "--raw" => o.raw = true,
            "--verbose" | "-v" => o.verbose = true,
            "--fail-on-level2" => o.fail_on_level2 = true,
            "--fail-on-tips" => o.fail_on_tips = true,
            "--known-failures" => o.known_failures = Some(PathBuf::from(value(&mut i, a)?)),
            "--json" => o.json = Some(PathBuf::from(value(&mut i, a)?)),
            "--vectors" => o.vectors = Some(PathBuf::from(value(&mut i, a)?)),
            "--derived" => o.derived = Some(PathBuf::from(value(&mut i, a)?)),
            "--timeout" => o.timeout = secs(value(&mut i, a)?, a)?,
            "--jobs" | "-j" => {
                let v = value(&mut i, a)?;
                let n: usize = v
                    .parse()
                    .map_err(|_| format!("{a} takes a positive integer"))?;
                if n == 0 {
                    return Err(format!("{a} must be at least 1"));
                }
                o.jobs = n;
            }
            "--corpus" => o.corpus.push(PathBuf::from(value(&mut i, a)?)),
            "--restart-shortcut" => o.restart_shortcut = true,
            "--peer" => o.peer = Some(value(&mut i, a)?),
            "--network" => o.network = value(&mut i, a)?,
            "--peer-timeout" => o.peer_timeout = secs(value(&mut i, a)?, a)?,
            "--bitcoind" => o.bitcoind = Some(PathBuf::from(value(&mut i, a)?)),
            "--node" => o.node = Some(value(&mut i, a)?),
            "--sync-node" => o.sync_node = Some(value(&mut i, a)?),
            "--ibd-limit" => {
                let v = value(&mut i, a)?;
                o.ibd_limit = if v == "all" {
                    None
                } else {
                    Some(v.parse().map_err(|_| "--ibd-limit takes a number or all")?)
                };
            }
            "--port-range" => {
                let v = value(&mut i, a)?;
                let (lo, hi) = v.split_once('-').ok_or("--port-range takes LO-HI")?;
                let lo: u16 = lo.parse().map_err(|_| "bad --port-range")?;
                let hi: u16 = hi.parse().map_err(|_| "bad --port-range")?;
                if lo == 0 || hi < lo {
                    return Err("bad --port-range".into());
                }
                o.port_range = (lo, hi);
            }
            "--node-timeout" => o.node_timeout = secs(value(&mut i, a)?, a)?,
            "--keep-temp" => o.keep_temp = true,
            "--v2transport" => o.v2transport = true,
            "--help" | "-h" => o.command = "help".into(),
            other => return Err(format!("unknown argument {other}")),
        }
        i += 1;
    }
    Ok(o)
}

fn default_vectors() -> PathBuf {
    let candidates = [
        PathBuf::from("conformance/vectors"),
        PathBuf::from("vectors"),
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors"),
    ];
    for c in &candidates {
        if c.join("core/script_tests.json").is_file() {
            return c.clone();
        }
    }
    candidates[0].clone()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match parse_args(&args) {
        Ok(o) => o,
        Err(e) => return usage_error(&e),
    };
    match opts.command.as_str() {
        "help" => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        "suites" => {
            for s in SUITES {
                println!(
                    "{:<14} {:<8} {}",
                    s.name,
                    if s.default { "default" } else { "named" },
                    s.what
                );
            }
            ExitCode::SUCCESS
        }
        "run" => cmd_run(&opts),
        "derive" => cmd_derive(&opts),
        other => usage_error(&format!("unknown command {other}")),
    }
}

fn paths(opts: &Options) -> Paths {
    let vectors = opts.vectors.clone().unwrap_or_else(default_vectors);
    let derived = opts
        .derived
        .clone()
        .unwrap_or_else(|| vectors.join("derived"));
    Paths { vectors, derived }
}

/// The suites to run: `--suite` (or every default suite), minus `--exclude`.
fn selected_suites(
    opts: &Options,
    allowed: &[&'static str],
    defaults: &[&'static str],
) -> Result<Vec<&'static str>, String> {
    let check = |s: &String| -> Result<&'static str, String> {
        allowed
            .iter()
            .find(|a| **a == s.as_str())
            .copied()
            .ok_or_else(|| format!("unknown suite {s} (expected one of {})", allowed.join(", ")))
    };
    let mut chosen: Vec<&'static str> = match &opts.suites {
        None => defaults.to_vec(),
        Some(list) => list.iter().map(check).collect::<Result<_, _>>()?,
    };
    for e in &opts.exclude {
        let e = check(e)?;
        chosen.retain(|s| *s != e);
    }
    let mut seen = Vec::new();
    chosen.retain(|s| {
        let new = !seen.contains(s);
        seen.push(s);
        new
    });
    Ok(chosen)
}

fn start(cmd: &str, timeout: Duration) -> Result<Harness, String> {
    let h = Harness::start(cmd, timeout)?;
    println!(
        "harness: {} {} (spec {}), ops: {}",
        h.info.name,
        h.info.version,
        h.info.spec_version,
        h.info.ops.join(", ")
    );
    Ok(h)
}

fn suite_ops(suite: &str) -> &'static [&'static str] {
    match suite {
        "script-tests" | "script-assets" => &["script_verify"],
        "tx-valid" | "tx-invalid" => &["script_verify", "tx_check"],
        "sighash" => &["sighash_legacy", "tx_check"],
        "bip341" => &[
            "sighash_taproot",
            "script_verify",
            "taproot_commitment_verify",
        ],
        "bip340" => &["schnorr_verify"],
        "custom" => &[
            "script_verify",
            "tx_check",
            "sighash_legacy",
            "sighash_taproot",
            "taproot_commitment_verify",
            "schnorr_verify",
        ],
        "pow" => &["pow_compact", "pow_check", "pow_next_work"],
        "signet" => &["signet_check"],
        "params" => &["network_params"],
        "block-connect" => &["block_connect"],
        "corpus" => &[
            "chain_reset",
            "chain_process_block",
            "chain_process_headers",
            "chain_invalidate",
            "chain_tip",
        ],
        "headers-live" => &["chain_reset", "chain_process_headers"],
        _ => &[],
    }
}

/// The corpus files of the interop and peer-sync suites, which run regtest nodes.
fn corpus_paths(opts: &Options, paths: &Paths) -> Vec<PathBuf> {
    if opts.corpus.is_empty() {
        vec![paths.vectors.join("blocks")]
    } else {
        opts.corpus.clone()
    }
}

/// The corpus suite also replays three directories of mined scenarios by default, for what no
/// recorded scenario has: `<vectors>/chainwork`, where the chain with most work is not the longest,
/// the `*.jsonl.gz` files of `<vectors>/signet`, where blocks without a valid solution are
/// rejected, and `<vectors>/mtp`, where blocks near genesis are decided by the upper median of an
/// even number of timestamps.
fn corpus_suite_paths(opts: &Options, paths: &Paths) -> Vec<PathBuf> {
    let mut v = corpus_paths(opts, paths);
    if opts.corpus.is_empty() {
        v.push(paths.vectors.join("chainwork"));
        v.push(paths.vectors.join("signet"));
        v.push(paths.vectors.join("mtp"));
    }
    v
}

fn cmd_run(opts: &Options) -> ExitCode {
    let all: Vec<&'static str> = SUITES.iter().map(|s| s.name).collect();
    let defaults: Vec<&'static str> = SUITES
        .iter()
        .filter(|s| s.default)
        .map(|s| s.name)
        .collect();
    let selected = match selected_suites(opts, &all, &defaults) {
        Ok(s) => s,
        Err(e) => return usage_error(&e),
    };
    if selected.is_empty() {
        return usage_error("no suite selected");
    }
    if let Some(path) = &opts.known_failures {
        if let Err(e) = known::load(path, &all) {
            return usage_error(&e);
        }
    }
    if selected.contains(&"headers-live") && opts.peer.is_none() {
        return usage_error("headers-live needs --peer HOST[:PORT]");
    }
    if selected.contains(&"interop") && (opts.bitcoind.is_none() || opts.node.is_none()) {
        return usage_error("interop needs --bitcoind PATH and --node \"<command template>\"");
    }
    if selected.contains(&"peer-sync") && (opts.bitcoind.is_none() || opts.sync_node.is_none()) {
        return usage_error(
            "peer-sync needs --bitcoind PATH and --sync-node \"<command template>\"",
        );
    }
    let needs_harness = selected
        .iter()
        .any(|s| suites::suite(s).is_some_and(|i| i.needs_harness));
    let mut harness = match (needs_harness, opts.harness.as_deref()) {
        (false, _) => None,
        (true, None) => return usage_error("--impl is required"),
        (true, Some(cmd)) => match start(cmd, opts.timeout) {
            Ok(h) => Some(h),
            Err(e) => {
                eprintln!("bcs-conformance: {e}");
                return ExitCode::FAILURE;
            }
        },
    };
    let paths = paths(opts);
    let mode = if opts.raw { Mode::Raw } else { Mode::Derived };
    if selected.iter().any(|s| suites::script_source(s).is_some()) {
        println!(
            "mode: {}  vectors: {}{}",
            if opts.raw {
                "raw (original vector expectations, consensus flags only)"
            } else {
                "derived (all 64 consensus flag combinations)"
            },
            paths.vectors.display(),
            if opts.raw {
                String::new()
            } else {
                format!("  derived: {}", paths.derived.display())
            }
        );
    }
    let mut results: Vec<(&str, Stats, Duration)> = Vec::new();
    let mut extra_restarts = 0u32;
    for suite in selected {
        let started = Instant::now();
        if suite == "interop" {
            let cfg = suites::interop::Config {
                bitcoind: opts.bitcoind.clone().unwrap(),
                node: opts.node.clone().unwrap(),
                corpus: corpus_paths(opts, &paths),
                port_range: opts.port_range,
                node_timeout: opts.node_timeout,
                keep_temp: opts.keep_temp,
                v2transport: opts.v2transport,
                jobs: opts.jobs,
            };
            let mut stats = Stats::default();
            if let Err(e) = suites::interop::run(&mut stats, opts.verbose, &cfg) {
                stats.error = Some(e);
            }
            results.push((suite, stats, started.elapsed()));
            continue;
        }
        if suite == "peer-sync" {
            let cfg = suites::peer_sync::Config {
                bitcoind: opts.bitcoind.clone().unwrap(),
                node: opts.sync_node.clone().unwrap(),
                corpus: corpus_paths(opts, &paths),
                port_range: opts.port_range,
                node_timeout: opts.node_timeout,
                keep_temp: opts.keep_temp,
                ibd_limit: opts.ibd_limit,
                jobs: opts.jobs,
            };
            let mut stats = Stats::default();
            if let Err(e) = suites::peer_sync::run(&mut stats, opts.verbose, &cfg) {
                stats.error = Some(e);
            }
            results.push((suite, stats, started.elapsed()));
            continue;
        }
        let harness = harness.as_mut().expect("started above");
        let ops = suite_ops(suite);
        if !ops.iter().any(|op| harness.supports(op)) {
            let stats = Stats {
                error: Some(format!("not supported (needs {})", ops.join(" or "))),
                ..Default::default()
            };
            results.push((suite, stats, started.elapsed()));
            continue;
        }
        let mut ctx = Ctx::new(harness, suite, opts.verbose);
        let outcome = match suite {
            "sighash" => suites::sighash::run(&mut ctx, &paths.vectors),
            "bip341" => suites::bip341::run(&mut ctx, &paths.vectors),
            "bip340" => suites::bip340::run(&mut ctx, &paths.vectors),
            "custom" => suites::custom::run(&mut ctx, &paths.vectors, "custom"),
            "pow" => suites::custom::run(&mut ctx, &paths.vectors, "pow"),
            "signet" => suites::custom::run(&mut ctx, &paths.vectors, "signet"),
            "params" => suites::custom::run(&mut ctx, &paths.vectors, "params"),
            "block-connect" => suites::custom::run(&mut ctx, &paths.vectors, "block-connect"),
            "corpus" => suites::corpus::run_parallel(
                &mut ctx,
                &corpus_suite_paths(opts, &paths),
                opts.restart_shortcut,
                opts.fail_on_tips,
                opts.jobs,
            )
            .map(|r| extra_restarts += r),
            "headers-live" => {
                let cfg = suites::headers_live::Config {
                    peer: opts.peer.clone().unwrap(),
                    network: opts.network.clone(),
                    response_timeout: opts.peer_timeout,
                    max_reconnects: 8,
                };
                suites::headers_live::run(&mut ctx, &cfg)
            }
            _ => suites::run_script_suite_parallel(&mut ctx, &paths, mode, opts.jobs)
                .map(|r| extra_restarts += r),
        };
        let mut stats = ctx.stats;
        if let Err(e) = outcome {
            stats.error = Some(e);
        }
        results.push((suite, stats, started.elapsed()));
    }
    let restarts = harness.as_ref().map_or(0, |h| h.restarts()) + extra_restarts;
    drop(harness);
    let mode_name = if opts.raw { "raw" } else { "derived" };
    let failed = print_report(&results, mode_name, opts.fail_on_level2, &[]);
    if restarts > 0 {
        println!("note: the harness died and was restarted {restarts} time(s)");
    }
    if let Some(path) = &opts.json {
        let text = summary(&results, mode_name, opts.fail_on_level2, failed).to_string() + "\n";
        if let Err(e) = std::fs::write(path, text) {
            eprintln!("bcs-conformance: cannot write {}: {e}", path.display());
            return ExitCode::FAILURE;
        }
    }
    if failed {
        if !opts.verbose {
            println!("run with --verbose to see every failure");
        }
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Prints the per-suite table, each suite's detail lines and the `RESULT:` line. Returns true
/// when any suite failed at level 1 (level 0 for the corpus), could not run, ran no check, has
/// checks the harness does not support, when a `--known-failures` entry of a suite that ran
/// without an error named no failure, or when `fail_on_level2` is set and any level 2 check
/// differed. A suite in `checked_elsewhere` ran a check in another report of the same command and
/// is not failed for running none here.
fn print_report(
    results: &[(&str, Stats, Duration)],
    mode: &str,
    fail_on_level2: bool,
    checked_elsewhere: &[&str],
) -> bool {
    println!();
    println!(
        "{:<14} {:<8} {:>9} {:>9} {:>8} {:>8} {:>11} {:>8} {:>8}",
        "suite", "mode", "cases", "passed", "failed", "level2", "l2-checked", "unsupp.", "time"
    );
    let mut any_failure = false;
    for (suite, s, t) in results {
        let mode = if matches!(
            *suite,
            "script-tests" | "tx-valid" | "tx-invalid" | "script-assets"
        ) || mode == "core"
        {
            mode
        } else {
            "-"
        };
        let error = suite_error(
            s,
            ran_uncounted(suite, s, fail_on_level2, checked_elsewhere),
        );
        if let (Some(e), 0) = (error, s.cases) {
            println!("{suite:<14} {mode:<8} {e}");
            any_failure = true;
            continue;
        }
        println!(
            "{:<14} {:<8} {:>9} {:>9} {:>8} {:>8} {:>11} {:>8} {:>7.1}s",
            suite,
            mode,
            s.cases,
            s.passed,
            s.failed,
            s.l2_mismatches,
            s.l2_checked,
            s.unsupported,
            t.as_secs_f64()
        );
        if let Some(e) = error {
            println!("{:<14} error: {e}", "");
            any_failure = true;
        }
        if s.failed > 0 || s.unsupported > 0 {
            any_failure = true;
        }
    }
    let rules: Vec<_> = results.iter().filter(|r| !r.1.rules.is_empty()).collect();
    if !rules.is_empty() {
        println!();
        println!("rows without a check in this mode (stated rules, counted):");
        for (suite, s, _) in rules {
            for (rule, n) in &s.rules {
                println!("  {suite}: {n} x {rule}");
            }
        }
    }
    for (_, s, _) in results {
        if !s.details.is_empty() {
            println!();
            for line in &s.details {
                println!("{line}");
            }
        }
    }
    if let Some((path, stale)) = known::stale(&finished(results, fail_on_level2, checked_elsewhere))
    {
        let counts: Vec<String> = results
            .iter()
            .filter(|r| r.1.known > 0)
            .map(|r| format!("{} {}", r.0, r.1.known))
            .collect();
        println!();
        println!(
            "known failures ({}): {}",
            path.display(),
            if counts.is_empty() {
                "none failed".to_string()
            } else {
                format!("{} (counted in cases, not in failed)", counts.join(", "))
            }
        );
        for s in &stale {
            let advice = match &s.hint {
                Some(name) => format!(
                    "an entry names one check by its whole name, such as \"{name}\", which failed"
                ),
                None => "remove it".to_string(),
            };
            println!(
                "STALE    [{}] {}: {}:{} names no failure of this run; {advice}",
                s.suite,
                s.location,
                path.display(),
                s.line
            );
        }
        if !stale.is_empty() {
            any_failure = true;
        }
    }
    let l2 = results.iter().map(|r| r.1.l2_mismatches).sum();
    let (line, failed) = outcome(any_failure, l2, fail_on_level2);
    println!();
    println!("{line}");
    failed
}

/// The `--json` summary of a run: the report table's counts and error for each suite, under the
/// suite's name, with the suite's own `summary` fields.
fn summary(
    results: &[(&str, Stats, Duration)],
    mode: &str,
    fail_on_level2: bool,
    failed: bool,
) -> Value {
    let mut suites = serde_json::Map::new();
    for (suite, s, t) in results {
        let mut entry = s.summary.clone();
        let error = suite_error(s, ran_uncounted(suite, s, fail_on_level2, &[]));
        for (key, value) in [
            ("cases", json!(s.cases)),
            ("passed", json!(s.passed)),
            ("failed", json!(s.failed)),
            ("known", json!(s.known)),
            ("level2", json!(s.l2_mismatches)),
            ("l2_checked", json!(s.l2_checked)),
            ("unsupported", json!(s.unsupported)),
            ("error", json!(error)),
            ("seconds", json!(t.as_secs_f64())),
        ] {
            entry.insert(key.into(), value);
        }
        suites.insert(suite.to_string(), Value::Object(entry));
    }
    json!({
        "result": if failed { "FAIL" } else { "PASS" },
        "mode": mode,
        "suites": suites,
    })
}

/// The suites whose unused `--known-failures` entries are stale: those `suite_error` passes. A
/// suite that stopped on an error may not have reached the check an entry names, and one that ran
/// no enforced check may have read a vector file cut short. Either already fails the run.
fn finished<'a>(
    results: &[(&'a str, Stats, Duration)],
    fail_on_level2: bool,
    checked_elsewhere: &[&str],
) -> Vec<&'a str> {
    results
        .iter()
        .filter(|(suite, s, _)| {
            let ran = ran_uncounted(suite, s, fail_on_level2, checked_elsewhere);
            suite_error(s, ran).is_none()
        })
        .map(|r| r.0)
        .collect()
}

/// Whether a suite ran a check that `s.cases` does not count: one in another report of the same
/// command, or an enforced level 2 comparison. A corpus may hash its UTXO set only at
/// non-normative checks.
fn ran_uncounted(suite: &str, s: &Stats, fail_on_level2: bool, checked_elsewhere: &[&str]) -> bool {
    checked_elsewhere.contains(&suite) || (fail_on_level2 && s.l2_checked > 0)
}

/// Why a suite failed to run, if it did. A selected suite that ran no check fails: a wrong
/// `--vectors` or `--corpus` path, or a vector file emptied by mistake, must not end in a pass.
/// Checks the harness does not support already fail the run and keep their counts in the table.
/// `ran_uncounted` says the suite ran a check that `s.cases` does not count. A failure waived by
/// `--known-failures` is not a check: a corpus file that errors before its first checkpoint would
/// otherwise pass on its waiver alone.
fn suite_error(s: &Stats, ran_uncounted: bool) -> Option<&str> {
    match &s.error {
        Some(e) => Some(e),
        None if s.cases == s.known && s.unsupported == 0 && !ran_uncounted => {
            Some("ran no enforced check")
        }
        None => None,
    }
}

/// The report's last line and whether the run failed. When level 2 alone fails the run, the line
/// says so: the table shows the level 2 counts but not that they are what failed it.
fn outcome(level1_failed: bool, l2_mismatches: u64, fail_on_level2: bool) -> (String, bool) {
    if level1_failed {
        ("RESULT: FAIL".to_string(), true)
    } else if fail_on_level2 && l2_mismatches > 0 {
        let noun = if l2_mismatches == 1 {
            "mismatch"
        } else {
            "mismatches"
        };
        (
            format!("RESULT: FAIL (level 2: {l2_mismatches} {noun})"),
            true,
        )
    } else {
        ("RESULT: PASS".to_string(), false)
    }
}

fn cmd_derive(opts: &Options) -> ExitCode {
    let script_suites: Vec<&'static str> = suites::SCRIPT_SOURCES.iter().map(|s| s.0).collect();
    let selected = match selected_suites(opts, &script_suites, &script_suites) {
        Ok(s) => s,
        Err(e) => return usage_error(&e),
    };
    let Some(cmd) = opts.harness.as_deref() else {
        return usage_error("--oracle is required");
    };
    let mut oracle = match start(cmd, opts.timeout) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("bcs-conformance: {e}");
            return ExitCode::FAILURE;
        }
    };
    let paths = paths(opts);
    let out = opts.out.clone().unwrap_or_else(|| paths.derived.clone());
    let info = Value::Object(oracle.info.raw.clone());
    let provenance = json!({
        "core_version": info.get("core_version").cloned().unwrap_or(Value::Null),
        "core_commit": info.get("core_commit").cloned().unwrap_or(Value::Null),
        "oracle": info,
        "generator": format!("bcs-conformance {} derive", env!("CARGO_PKG_VERSION")),
    });
    let mut files = Vec::new();
    let mut results = Vec::new();
    let mut generated = Vec::new();
    for &suite in &selected {
        let started = Instant::now();
        eprintln!("deriving {suite} ...");
        // Cross-check failures are runner or oracle bugs: always print them.
        let mut ctx = Ctx::new(&mut oracle, suite, true);
        let outcome = suites::derive_suite(&mut ctx, &paths, &provenance);
        let mut stats = ctx.stats;
        match outcome {
            Ok(file) => {
                eprintln!(
                    "  {} queries x 64 combinations, cross-check {} passed / {} failed / {} level 2 mismatches",
                    file.script_count(),
                    stats.passed,
                    stats.failed,
                    stats.l2_mismatches
                );
                if file.script_count() > 0 {
                    generated.push(suite);
                }
                files.push((suites::script_source(suite).unwrap().1, file));
            }
            Err(e) => stats.error = Some(e),
        }
        results.push((suite, stats, started.elapsed()));
    }

    // Replay of Core's own unit tests with their original flags, when the oracle offers the
    // extension that accepts policy flags. It proves that the runner builds every row exactly as
    // Core's tests do, including rows whose expectations need policy flags.
    let has_replay = oracle
        .info
        .raw
        .get("extensions")
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|e| e.as_str() == Some(suites::CORE_REPLAY_OP)));
    let mut replay = Vec::new();
    if has_replay {
        for suite in selected.iter().copied().filter(|s| *s != "script-assets") {
            let started = Instant::now();
            eprintln!("replaying Core's {suite} unit test with its original flags ...");
            let mut ctx = Ctx::new(&mut oracle, suite, true);
            let outcome = suites::replay_core(&mut ctx, &paths);
            let mut stats = ctx.stats;
            if let Err(e) = outcome {
                stats.error = Some(e);
            }
            replay.push((suite, stats, started.elapsed()));
        }
    } else {
        eprintln!(
            "note: the oracle does not offer {}; Core's unit tests were not replayed with policy flags",
            suites::CORE_REPLAY_OP
        );
    }
    drop(oracle);
    // A suite checked by either phase ran: policy rows have no cross-check case, and tx-invalid's
    // BADTX rows have no replay case. So did a suite whose derived file has an entry: each of its
    // oracle answers was checked for validity agreeing with its error.
    let checked: Vec<&str> = results
        .iter()
        .chain(&replay)
        .filter(|r| r.1.cases > 0)
        .map(|r| r.0)
        .chain(generated)
        .collect();
    println!("\ncross-check of the oracle's answers against the original vector expectations:");
    // Level 2 always fails the cross-check: like a level 1 failure, it is a runner or oracle bug.
    let mut failed = print_report(&results, "raw", true, &checked);
    if !replay.is_empty() {
        println!(
            "\nreplay of Core's unit tests with the rows' original flags (policy flags included):"
        );
        failed |= print_report(&replay, "core", true, &checked);
    }
    if failed {
        eprintln!("bcs-conformance: the cross-check failed; no derived file was written");
        return ExitCode::FAILURE;
    }
    if let Err(e) = std::fs::create_dir_all(&out) {
        eprintln!("bcs-conformance: cannot create {}: {e}", out.display());
        return ExitCode::FAILURE;
    }
    for (name, file) in files {
        let path = out.join(name);
        let text = match file.to_text() {
            Ok(t) => t,
            Err(e) => {
                eprintln!("bcs-conformance: {name}: {e}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(e) = std::fs::write(&path, &text) {
            eprintln!("bcs-conformance: cannot write {}: {e}", path.display());
            return ExitCode::FAILURE;
        }
        println!(
            "wrote {} ({} bytes, {} entries)",
            path.display(),
            text.len(),
            file.script_count()
        );
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::{finished, outcome, print_report, suite_error, summary};
    use crate::check::Stats;
    use serde_json::json;
    use std::time::Duration;

    #[test]
    fn jobs_defaults_to_one_and_accepts_only_positive_counts() {
        assert_eq!(super::parse_args(&[]).unwrap().jobs, 1);
        for flag in ["--jobs", "-j"] {
            assert_eq!(
                super::parse_args(&[flag.into(), "3".into()]).unwrap().jobs,
                3
            );
            assert!(super::parse_args(&[flag.into()]).is_err());
            for bad in ["0", "-1", "1.5", "all"] {
                assert!(super::parse_args(&[flag.into(), bad.into()]).is_err());
            }
        }
    }

    #[test]
    fn the_json_summary_has_the_table_and_the_suites_own_fields() {
        let mut ran = Stats::default();
        ran.pass();
        ran.pass();
        ran.summary.insert("files".into(), json!([{"name": "a"}]));
        let results = [
            ("corpus", ran, Duration::from_secs(2)),
            ("custom", Stats::default(), Duration::ZERO),
        ];
        let v = summary(&results, "derived", false, true);
        assert_eq!(v["result"], "FAIL");
        assert_eq!(v["mode"], "derived");
        let corpus = &v["suites"]["corpus"];
        assert_eq!(corpus["cases"], 2);
        assert_eq!(corpus["passed"], 2);
        assert_eq!(corpus["failed"], 0);
        assert_eq!(corpus["error"], serde_json::Value::Null);
        assert_eq!(corpus["seconds"], 2.0);
        assert_eq!(corpus["files"][0]["name"], "a");
        assert_eq!(v["suites"]["custom"]["error"], "ran no enforced check");
    }

    #[test]
    fn only_a_suite_that_ran_without_an_error_has_stale_entries() {
        let mut ran = Stats::default();
        ran.pass();
        let mut stopped = Stats::default();
        stopped.pass();
        stopped.error = Some("lost the harness".into());
        let results = [
            ("bip340", ran, Duration::ZERO),
            (
                "interop",
                Stats {
                    error: Some("--corpus missing-corpus does not exist".into()),
                    ..Default::default()
                },
                Duration::ZERO,
            ),
            ("corpus", stopped, Duration::ZERO),
            ("custom", Stats::default(), Duration::ZERO),
        ];
        assert_eq!(finished(&results, false, &[]), ["bip340"]);
    }

    #[test]
    fn a_suite_that_ran_no_enforced_check_has_no_stale_entries() {
        let mut ran = Stats::default();
        ran.pass();
        let waived = Stats {
            cases: 1,
            known: 1,
            ..Default::default()
        };
        let results = [
            // A header-only vector file.
            ("bip340", Stats::default(), Duration::ZERO),
            ("custom", ran, Duration::ZERO),
            ("tx-invalid", waived, Duration::ZERO),
        ];
        assert_eq!(finished(&results, false, &[]), ["custom"]);

        // A check that `cases` does not count is still a check.
        assert_eq!(finished(&results, false, &["bip340"]), ["bip340", "custom"]);
        let l2_only = [(
            "corpus",
            Stats {
                l2_checked: 1,
                ..Default::default()
            },
            Duration::ZERO,
        )];
        assert!(finished(&l2_only, false, &[]).is_empty());
        assert_eq!(finished(&l2_only, true, &[]), ["corpus"]);
    }

    #[test]
    fn a_suite_that_ran_no_check_fails() {
        let empty = Stats::default();
        assert_eq!(suite_error(&empty, false), Some("ran no enforced check"));
        assert!(print_report(
            &[("custom", empty, Duration::ZERO)],
            "derived",
            false,
            &[]
        ));

        // A waived failure is not a check.
        let waived = Stats {
            cases: 1,
            known: 1,
            ..Default::default()
        };
        assert_eq!(suite_error(&waived, false), Some("ran no enforced check"));
        assert!(print_report(
            &[("corpus", waived, Duration::ZERO)],
            "derived",
            false,
            &[]
        ));

        // Rows counted under a stated rule are not checks.
        let mut only_rules = Stats::default();
        only_rules.rule("needs options", 3);
        assert!(print_report(
            &[("peer-sync", only_rules, Duration::ZERO)],
            "derived",
            false,
            &[]
        ));

        // In derive, a suite checked only by the other phase ran.
        assert!(!print_report(
            &[("tx-invalid", Stats::default(), Duration::ZERO)],
            "core",
            true,
            &["tx-invalid"]
        ));

        // Level 2 comparisons are checks when they are enforced.
        let l2_only = || Stats {
            l2_checked: 1,
            ..Default::default()
        };
        assert!(print_report(
            &[("corpus", l2_only(), Duration::ZERO)],
            "derived",
            false,
            &[]
        ));
        assert!(!print_report(
            &[("corpus", l2_only(), Duration::ZERO)],
            "derived",
            true,
            &[]
        ));

        let mut ran = Stats::default();
        ran.pass();
        assert_eq!(suite_error(&ran, false), None);
        assert!(!print_report(
            &[("custom", ran, Duration::ZERO)],
            "derived",
            false,
            &[]
        ));

        // Unsupported checks fail on their own and keep their counts in the table.
        let unsupported = Stats {
            unsupported: 4,
            ..Default::default()
        };
        assert_eq!(suite_error(&unsupported, false), None);
        assert!(print_report(
            &[("bip340", unsupported, Duration::ZERO)],
            "derived",
            false,
            &[]
        ));
    }

    #[test]
    fn level2_fails_only_with_the_flag_and_then_says_so() {
        assert_eq!(outcome(false, 0, true), ("RESULT: PASS".into(), false));
        assert_eq!(outcome(false, 3, false), ("RESULT: PASS".into(), false));
        assert_eq!(
            outcome(false, 3, true),
            ("RESULT: FAIL (level 2: 3 mismatches)".into(), true)
        );
        assert_eq!(
            outcome(false, 1, true),
            ("RESULT: FAIL (level 2: 1 mismatch)".into(), true)
        );
        assert_eq!(outcome(true, 3, true), ("RESULT: FAIL".into(), true));
        assert_eq!(outcome(true, 0, false), ("RESULT: FAIL".into(), true));
    }
}

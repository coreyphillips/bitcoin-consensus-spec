//! Conformance harness for the executable reference (conformance/PROTOCOL.md).
//!
//! This file is tooling, not specification: it parses JSON requests, calls the functions defined in
//! spec/*.md, and prints JSON responses. It has no dependencies beyond the standard library.

use bcs::*;
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

#[path = "../tooling.rs"]
mod tooling;
use tooling::*;

// ---------------------------------------------------------------------------------------------
// Request helpers

type Fields = BTreeMap<String, Json>;

struct BadRequest(String);

fn field<'a>(req: &'a Fields, name: &str) -> Result<&'a Json, BadRequest> {
    req.get(name)
        .ok_or_else(|| BadRequest(format!("missing field {name}")))
}

fn get_str<'a>(req: &'a Fields, name: &str) -> Result<&'a str, BadRequest> {
    match field(req, name)? {
        Json::Str(s) => Ok(s),
        _ => Err(BadRequest(format!("{name} must be a string"))),
    }
}

/// PROTOCOL.md section 3: bytes are lowercase hexadecimal.
fn lowercase_hex(text: &str) -> Option<Vec<u8>> {
    if text.bytes().any(|c| c.is_ascii_uppercase()) {
        return None;
    }
    hex_decode(text)
}

fn get_hex(req: &Fields, name: &str) -> Result<Vec<u8>, BadRequest> {
    lowercase_hex(get_str(req, name)?)
        .ok_or_else(|| BadRequest(format!("{name} is not lowercase hex")))
}

fn get_int(req: &Fields, name: &str) -> Result<i128, BadRequest> {
    match field(req, name)? {
        Json::Int(i) => Ok(*i),
        _ => Err(BadRequest(format!("{name} must be an integer"))),
    }
}

fn get_u32(req: &Fields, name: &str) -> Result<u32, BadRequest> {
    u32::try_from(get_int(req, name)?)
        .map_err(|_| BadRequest(format!("{name} must be an unsigned 32-bit integer")))
}

fn get_i64(req: &Fields, name: &str) -> Result<i64, BadRequest> {
    i64::try_from(get_int(req, name)?)
        .map_err(|_| BadRequest(format!("{name} must be a signed 64-bit integer")))
}

/// An input index; range against the transaction is checked by the caller.
fn get_index(req: &Fields) -> Result<usize, BadRequest> {
    usize::try_from(get_int(req, "index")?).map_err(|_| BadRequest("index out of range".into()))
}

/// `via` of `chain_process_block` and `chain_process_headers` (PROTOCOL.md section 4.9): whether the
/// peer-to-peer checks apply. Absent means `p2p`; any value but `p2p` or `rpc` is refused, so that
/// a misspelt `rpc` is not delivered as a peer's block.
fn get_via_p2p(req: &Fields) -> Result<bool, BadRequest> {
    match req.get("via") {
        None => Ok(true),
        Some(Json::Str(v)) if v == "p2p" => Ok(true),
        Some(Json::Str(v)) if v == "rpc" => Ok(false),
        Some(_) => Err(BadRequest("via must be \"p2p\" or \"rpc\"".into())),
    }
}

/// `requested` of `chain_process_block`; absent means true.
fn get_requested(req: &Fields) -> Result<bool, BadRequest> {
    match req.get("requested") {
        None => Ok(true),
        Some(Json::Bool(b)) => Ok(*b),
        Some(_) => Err(BadRequest("requested must be a boolean".into())),
    }
}

fn get_consensus(req: &Fields) -> Result<ConsensusParams, BadRequest> {
    let network = parse_network(get_str(req, "network")?).map_err(BadRequest)?;
    Ok(network_params(network, &NetworkOptions::default())
        .map_err(BadRequest)?
        .consensus)
}

/// The `chain` runs of `pow_next_work`, expanded to headers. Fields other than `time` and `bits`
/// are zero: chapter 09 reads nothing else.
fn get_pow_chain(req: &Fields) -> Result<Vec<BlockHeader>, BadRequest> {
    let runs = match field(req, "chain")? {
        Json::Arr(items) => items,
        _ => return Err(BadRequest("chain must be an array".into())),
    };
    let bad = || BadRequest("chain entries must be [count, time, step, bits] integers".into());
    let mut headers = Vec::new();
    for run in runs {
        let (count, time, step, bits) = match run {
            Json::Arr(v) => match v.as_slice() {
                [Json::Int(c), Json::Int(t), Json::Int(s), Json::Int(b)] => (*c, *t, *s, *b),
                _ => return Err(bad()),
            },
            _ => return Err(bad()),
        };
        let bits = u32::try_from(bits).map_err(|_| bad())?;
        if count < 1 || count > 100_000 - headers.len() as i128 {
            return Err(BadRequest("chain must hold 1 to 100000 headers".into()));
        }
        for i in 0..count {
            let time = u32::try_from(time + i * step)
                .map_err(|_| BadRequest("chain time out of range".into()))?;
            headers.push(BlockHeader {
                version: 0,
                prev_block: [0; 32],
                merkle_root: [0; 32],
                time,
                bits,
                nonce: 0,
            });
        }
    }
    Ok(headers)
}

fn opt_hex(req: &Fields, name: &str) -> Result<Option<Vec<u8>>, BadRequest> {
    match req.get(name) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Str(s)) => lowercase_hex(s)
            .map(Some)
            .ok_or_else(|| BadRequest(format!("{name} is not lowercase hex"))),
        _ => Err(BadRequest(format!("{name} must be a hex string"))),
    }
}

fn get_tx(req: &Fields, name: &str) -> Result<Transaction, BadRequest> {
    let bytes = get_hex(req, name)?;
    deserialize_transaction(&bytes)
        .map_err(|e| BadRequest(format!("{name} does not decode: {}", e.0)))
}

fn get_spent_outputs(req: &Fields) -> Result<Vec<TxOut>, BadRequest> {
    let items = match field(req, "spent_outputs")? {
        Json::Arr(items) => items,
        _ => return Err(BadRequest("spent_outputs must be an array".into())),
    };
    let mut out = Vec::new();
    for item in items {
        let obj = match item {
            Json::Obj(o) => o,
            _ => return Err(BadRequest("spent output must be an object".into())),
        };
        let value = get_i64(obj, "amount")?;
        let script_pubkey = get_hex(obj, "script_pubkey")?;
        out.push(TxOut {
            value,
            script_pubkey,
        });
    }
    Ok(out)
}

fn get_flags(req: &Fields) -> Result<ScriptFlags, BadRequest> {
    let items = match field(req, "flags")? {
        Json::Arr(items) => items,
        _ => return Err(BadRequest("flags must be an array".into())),
    };
    let mut flags = 0;
    for item in items {
        let name = match item {
            Json::Str(s) => s,
            _ => return Err(BadRequest("flag must be a string".into())),
        };
        match FLAG_NAMES.iter().find(|(n, _)| n == name) {
            Some((_, bit)) => flags |= bit,
            None => return Err(BadRequest(format!("unknown flag {name}"))),
        }
    }
    if flags & VERIFY_WITNESS != 0 && flags & VERIFY_P2SH == 0 {
        return Err(BadRequest("WITNESS requires P2SH".into()));
    }
    Ok(flags)
}

fn get_array<'a>(req: &'a Fields, name: &str) -> Result<Vec<&'a Fields>, BadRequest> {
    match field(req, name)? {
        Json::Arr(items) => items
            .iter()
            .map(|item| match item {
                Json::Obj(o) => Ok(o),
                _ => Err(BadRequest(format!("{name} entries must be objects"))),
            })
            .collect(),
        _ => Err(BadRequest(format!("{name} must be an array"))),
    }
}

fn get_hash(req: &Fields, name: &str) -> Result<Hash256, BadRequest> {
    hash_from_display(get_str(req, name)?)
        .ok_or_else(|| BadRequest(format!("{name} is not a 32-byte hash")))
}

/// The block entry and the chain `block_connect` describes. The ancestors are linked to each other
/// directly, skipping the heights the request leaves out: `BlockTree::ancestor` then finds every
/// listed height and no other.
fn get_connect_chain(req: &Fields, block: &Block) -> Result<(BlockEntry, BlockTree), BadRequest> {
    let height = i32::try_from(get_int(req, "height")?)
        .ok()
        .filter(|h| *h >= 1)
        .ok_or_else(|| BadRequest("height must be from 1 to 2^31 - 1".into()))?;
    let mut ancestors = Vec::new();
    for item in get_array(req, "ancestors")? {
        let h = i32::try_from(get_int(item, "height")?)
            .map_err(|_| BadRequest("ancestor height out of range".into()))?;
        let mtp = i64::try_from(get_int(item, "median_time_past")?)
            .map_err(|_| BadRequest("median_time_past out of range".into()))?;
        ancestors.push((h, get_hash(item, "hash")?, mtp));
    }
    ancestors.sort_by_key(|a| std::cmp::Reverse(a.0));
    if ancestors.first().map(|a| (a.0, a.1)) != Some((height - 1, block.header.prev_block)) {
        return Err(BadRequest(
            "ancestors must include the parent, at height - 1 with the hash the header names"
                .into(),
        ));
    }
    if ancestors.windows(2).any(|w| w[0].0 == w[1].0) || ancestors.last().is_some_and(|a| a.0 < 0) {
        return Err(BadRequest(
            "ancestor heights must be distinct and not negative".into(),
        ));
    }
    let blank = BlockHeader {
        version: 0,
        prev_block: ZERO_HASH,
        merkle_root: ZERO_HASH,
        time: 0,
        bits: 0,
        nonce: 0,
    };
    let entry = |hash, header, height, parent, median_time_past| BlockEntry {
        hash,
        header,
        height,
        parent,
        chain_work: U256::ZERO,
        median_time_past,
        block: None,
        undo: None,
        sequence_id: 0,
        failed: false,
        connected_once: false,
        header_order: 0,
    };
    let this = entry(
        block.hash(),
        block.header,
        height,
        Some(block.header.prev_block),
        0,
    );
    let mut tree = BlockTree {
        entries: std::collections::HashMap::new(),
        active: Vec::new(),
    };
    tree.entries.insert(this.hash, this.clone());
    for (i, (h, hash, mtp)) in ancestors.iter().enumerate() {
        let parent = ancestors.get(i + 1).map(|a| a.1);
        if tree
            .entries
            .insert(*hash, entry(*hash, blank, *h, parent, *mtp))
            .is_some()
        {
            return Err(BadRequest(
                "the block and its ancestors must have distinct hashes".into(),
            ));
        }
    }
    Ok((this, tree))
}

fn get_coins(req: &Fields) -> Result<UtxoSet, BadRequest> {
    let mut utxo = UtxoSet::new();
    for item in get_array(req, "coins")? {
        let outpoint = OutPoint {
            txid: get_hash(item, "txid")?,
            vout: get_u32(item, "vout")?,
        };
        let height = i32::try_from(get_int(item, "height")?)
            .map_err(|_| BadRequest("coin height out of range".into()))?;
        let is_coinbase = match field(item, "coinbase")? {
            Json::Bool(b) => *b,
            _ => return Err(BadRequest("coinbase must be a boolean".into())),
        };
        let output = TxOut {
            value: get_i64(item, "amount")?,
            script_pubkey: get_hex(item, "script_pubkey")?,
        };
        if utxo
            .insert(
                outpoint,
                Coin {
                    output,
                    height,
                    is_coinbase,
                },
            )
            .is_some()
        {
            return Err(BadRequest("coins must have distinct outpoints".into()));
        }
    }
    Ok(utxo)
}

fn obj(pairs: Vec<(&str, Json)>) -> Fields {
    pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

// ---------------------------------------------------------------------------------------------
// Operations

const OPS: &[&str] = &[
    "info",
    "script_verify",
    "tx_check",
    "sighash_legacy",
    "sighash_taproot",
    "taproot_commitment_verify",
    "schnorr_verify",
    "pow_compact",
    "pow_check",
    "pow_next_work",
    "signet_check",
    "network_params",
    "block_connect",
    "chain_reset",
    "chain_process_block",
    "chain_process_headers",
    "chain_invalidate",
    "chain_tip",
    "chain_tips",
    "utxo_hash",
];

fn handle(
    op: &str,
    req: &Fields,
    chain: &mut Option<ChainState>,
) -> Result<Option<Fields>, BadRequest> {
    let result = match op {
        "info" => obj(vec![
            ("name", Json::Str("bitcoin-consensus-spec reference".into())),
            ("version", Json::Str(env!("CARGO_PKG_VERSION").into())),
            ("spec_version", Json::Str(SPEC_VERSION.into())),
            (
                "ops",
                Json::Arr(OPS.iter().map(|s| Json::Str(s.to_string())).collect()),
            ),
        ]),
        "script_verify" => {
            let tx = get_tx(req, "tx")?;
            let index = get_index(req)?;
            let spent = get_spent_outputs(req)?;
            let flags = get_flags(req)?;
            if index >= tx.inputs.len() || spent.len() != tx.inputs.len() {
                return Err(BadRequest(
                    "index or spent_outputs do not match the transaction".into(),
                ));
            }
            let pre = PrecomputedTx::new(&tx, &spent);
            match verify_input(&tx, index, &spent, &pre, flags) {
                Ok(()) => obj(vec![
                    ("valid", Json::Bool(true)),
                    ("script_error", Json::Str("OK".into())),
                ]),
                Err(e) => obj(vec![
                    ("valid", Json::Bool(false)),
                    ("script_error", Json::Str(e.name().into())),
                ]),
            }
        }
        "tx_check" => {
            let bytes = get_hex(req, "tx")?;
            match deserialize_transaction(&bytes) {
                Err(_) => obj(vec![
                    ("valid", Json::Bool(false)),
                    ("reason", Json::Str("tx-decode".into())),
                ]),
                Ok(tx) => match check_transaction(&tx) {
                    Ok(()) => obj(vec![("valid", Json::Bool(true))]),
                    Err(reason) => obj(vec![
                        ("valid", Json::Bool(false)),
                        ("reason", Json::Str(reason.into())),
                    ]),
                },
            }
        }
        "sighash_legacy" => {
            let tx = get_tx(req, "tx")?;
            let script_code = get_hex(req, "script_code")?;
            let index = get_index(req)?;
            let hash_type = get_int(req, "hash_type")?;
            if hash_type < i32::MIN as i128 || hash_type > i32::MAX as i128 {
                return Err(BadRequest(
                    "hash_type must be a signed 32-bit integer".into(),
                ));
            }
            let hash_type = hash_type as i32;
            if index >= tx.inputs.len() {
                return Err(BadRequest("index out of range".into()));
            }
            let pre = PrecomputedTx::new(&tx, &[]);
            let hash = signature_hash(
                &script_code,
                &tx,
                index,
                hash_type,
                0,
                SigVersion::Base,
                &pre,
            );
            obj(vec![("sighash", Json::Str(hex_encode(&hash)))])
        }
        "sighash_taproot" => {
            let tx = get_tx(req, "tx")?;
            let index = get_index(req)?;
            let spent = get_spent_outputs(req)?;
            let hash_type = get_int(req, "hash_type")?;
            if index >= tx.inputs.len()
                || spent.len() != tx.inputs.len()
                || !(0..=255).contains(&hash_type)
            {
                return Err(BadRequest("bad index, spent_outputs or hash_type".into()));
            }
            let mut execdata = ExecData {
                codeseparator_pos: 0xffff_ffff,
                ..ExecData::default()
            };
            if let Some(annex) = opt_hex(req, "annex")? {
                let mut serialized = Vec::new();
                write_var_bytes(&mut serialized, &annex);
                execdata.annex_hash = Some(sha256(&serialized));
            }
            let mut sigversion = SigVersion::Taproot;
            if let Some(leaf) = opt_hex(req, "leaf_hash")? {
                if leaf.len() != 32 {
                    return Err(BadRequest("leaf_hash must be 32 bytes".into()));
                }
                let mut h = [0u8; 32];
                h.copy_from_slice(&leaf);
                execdata.tapleaf_hash = Some(h);
                sigversion = SigVersion::Tapscript;
            }
            match req.get("codesep_pos") {
                None | Some(Json::Null) => {}
                Some(Json::Int(pos)) if (0..=u32::MAX as i128).contains(pos) => {
                    execdata.codeseparator_pos = *pos as u32
                }
                _ => {
                    return Err(BadRequest(
                        "codesep_pos must be an unsigned 32-bit integer".into(),
                    ))
                }
            }
            let pre = PrecomputedTx::new(&tx, &spent);
            match signature_hash_schnorr(
                &execdata,
                &tx,
                index,
                hash_type as u8,
                sigversion,
                &spent,
                &pre,
            ) {
                Some(hash) => obj(vec![
                    ("valid", Json::Bool(true)),
                    ("sighash", Json::Str(hex_encode(&hash))),
                ]),
                None => obj(vec![("valid", Json::Bool(false))]),
            }
        }
        "taproot_commitment_verify" => {
            let control = get_hex(req, "control_block")?;
            let script = get_hex(req, "script")?;
            let output_key = get_hex(req, "output_key")?;
            if output_key.len() != 32 {
                return Err(BadRequest("output_key must be 32 bytes".into()));
            }
            let valid = control_block_size_valid(&control) && {
                let leaf = tapleaf_hash(control[0] & TAPROOT_LEAF_MASK, &script);
                verify_taproot_commitment(&control, &output_key, &leaf)
            };
            obj(vec![("valid", Json::Bool(valid))])
        }
        "schnorr_verify" => {
            let pubkey = get_hex(req, "pubkey")?;
            let msg = get_hex(req, "msg")?;
            let sig = get_hex(req, "sig")?;
            if pubkey.len() != 32 || sig.len() != 64 {
                return Err(BadRequest(
                    "pubkey must be 32 bytes and sig 64 bytes".into(),
                ));
            }
            obj(vec![(
                "valid",
                Json::Bool(schnorr_verify(&pubkey, &msg, &sig)),
            )])
        }
        "pow_compact" => {
            let bits = get_u32(req, "bits")?;
            let (target, negative, overflow) = compact_to_target(bits);
            obj(vec![
                ("target", Json::Str(hex_encode(&target.to_be_bytes()))),
                ("negative", Json::Bool(negative)),
                ("overflow", Json::Bool(overflow)),
                ("compact", Json::Int(target_to_compact(target) as i128)),
                (
                    "work",
                    Json::Str(hex_encode(&block_proof(bits).to_be_bytes())),
                ),
            ])
        }
        "pow_check" => {
            let consensus = get_consensus(req)?;
            let hash = Some(get_hex(req, "hash")?)
                .filter(|b| b.len() == 32)
                .and_then(|b| hash_from_display(&hex_encode(&b)))
                .ok_or_else(|| BadRequest("hash must be 32 bytes".into()))?;
            let bits = get_u32(req, "bits")?;
            obj(vec![(
                "valid",
                Json::Bool(check_proof_of_work(&hash, bits, consensus.pow_limit)),
            )])
        }
        "pow_next_work" => {
            let consensus = get_consensus(req)?;
            let parent_height = get_int(req, "parent_height")?;
            let time = get_u32(req, "time")?;
            let headers = get_pow_chain(req)?;
            let interval = consensus.difficulty_adjustment_interval() as i128;
            if !(0..=i32::MAX as i128).contains(&parent_height)
                || headers.len() as i128 != parent_height % interval + 1
            {
                return Err(BadRequest("chain must run from the first block of the parent's difficulty period to the parent".into()));
            }
            let first = parent_height as i32 - (headers.len() as i32 - 1);
            let ancestor = |h: i32| headers[(h - first) as usize];
            let parent = headers[headers.len() - 1];
            let bits =
                next_work_required(&consensus, parent_height as i32, &parent, &ancestor, time);
            obj(vec![("bits", Json::Int(bits as i128))])
        }
        "network_params" => {
            let network = parse_network(get_str(req, "network")?).map_err(BadRequest)?;
            let params = network_params(network, &NetworkOptions::default()).map_err(BadRequest)?;
            let c = &params.consensus;
            let hash = |h: &Hash256| Json::Str(hash_to_display(h));
            let int = |n: i64| Json::Int(n as i128);
            let mut exceptions: Vec<(String, ScriptFlags)> = c
                .script_flag_exceptions
                .iter()
                .map(|(h, f)| (hash_to_display(h), *f))
                .collect();
            exceptions.sort();
            let exceptions = exceptions
                .into_iter()
                .map(|(h, flags)| {
                    let names = FLAG_NAMES
                        .iter()
                        .filter(|(_, bit)| flags & bit != 0)
                        .map(|(n, _)| Json::Str(n.to_string()))
                        .collect();
                    Json::Arr(vec![Json::Str(h), Json::Arr(names)])
                })
                .collect();
            obj(vec![
                ("genesis_hash", hash(&c.genesis_hash)),
                (
                    "subsidy_halving_interval",
                    int(c.subsidy_halving_interval.into()),
                ),
                ("bip34_height", int(c.bip34_height.into())),
                ("bip34_hash", hash(&c.bip34_hash)),
                ("bip65_height", int(c.bip65_height.into())),
                ("bip66_height", int(c.bip66_height.into())),
                ("csv_height", int(c.csv_height.into())),
                ("segwit_height", int(c.segwit_height.into())),
                (
                    "pow_limit",
                    Json::Str(hex_encode(&c.pow_limit.to_be_bytes())),
                ),
                ("pow_target_timespan", int(c.pow_target_timespan)),
                ("pow_target_spacing", int(c.pow_target_spacing)),
                (
                    "pow_allow_min_difficulty_blocks",
                    Json::Bool(c.pow_allow_min_difficulty_blocks),
                ),
                ("pow_no_retargeting", Json::Bool(c.pow_no_retargeting)),
                ("enforce_bip94", Json::Bool(c.enforce_bip94)),
                ("script_flag_exceptions", Json::Arr(exceptions)),
                (
                    "signet_challenge",
                    c.signet_challenge
                        .as_ref()
                        .map_or(Json::Null, |s| Json::Str(hex_encode(s))),
                ),
                ("message_start", Json::Str(hex_encode(&params.magic))),
                ("default_port", int(params.default_port.into())),
            ])
        }
        "block_connect" => {
            let consensus = get_consensus(req)?;
            let block = deserialize_block(&get_hex(req, "block")?)
                .map_err(|e| BadRequest(format!("block does not decode: {}", e.0)))?;
            if block.transactions.is_empty() {
                return Err(BadRequest("block has no transactions".into()));
            }
            let (entry, tree) = get_connect_chain(req, &block)?;
            // Without it connect_block enforces BIP30, so a fixture error would read as a verdict.
            if entry.height > consensus.bip34_height
                && tree
                    .ancestor(&block.header.prev_block, consensus.bip34_height)
                    .is_none()
            {
                return Err(BadRequest(
                    "ancestors must include the block at the BIP34 height".into(),
                ));
            }
            let utxo = get_coins(req)?;
            match connect_block(&block, &entry, &tree, &utxo, &consensus) {
                Ok(_) => obj(vec![("valid", Json::Bool(true))]),
                Err(f) => obj(vec![
                    ("valid", Json::Bool(false)),
                    ("reason", Json::Str(f.reason)),
                ]),
            }
        }
        "signet_check" => {
            let bytes = get_hex(req, "block")?;
            // Whole bytes only, as the oracle reads them: chain_process_block ignores trailing
            // bytes, but a case here must name exactly one block.
            let mut reader = Reader::new(&bytes);
            let block = (|| -> Result<Block, DecodeError> {
                let header = read_block_header(&mut reader)?;
                let count = reader.read_compact_size()?;
                let mut transactions = Vec::new();
                for _ in 0..count {
                    transactions.push(read_transaction(&mut reader)?);
                }
                Ok(Block {
                    header,
                    transactions,
                })
            })()
            .ok()
            .filter(|_| reader.remaining() == 0)
            .ok_or_else(|| BadRequest("block does not deserialize or has trailing bytes".into()))?;
            let options = NetworkOptions {
                signet_challenge: Some(get_hex(req, "challenge")?),
                ..NetworkOptions::default()
            };
            let consensus = network_params(Network::Signet, &options)
                .map_err(BadRequest)?
                .consensus;
            obj(vec![(
                "valid",
                Json::Bool(check_signet_block_solution(&block, &consensus)),
            )])
        }
        "chain_reset" => {
            let network = parse_network(get_str(req, "network")?).map_err(BadRequest)?;
            let options = parse_network_options(req.get("options")).map_err(BadRequest)?;
            let params = network_params(network, &options).map_err(BadRequest)?;
            let genesis = hash_to_display(&params.consensus.genesis_hash);
            *chain = Some(ChainState::new(params));
            obj(vec![("genesis", Json::Str(genesis))])
        }
        "chain_process_block"
        | "chain_process_headers"
        | "chain_invalidate"
        | "chain_tip"
        | "chain_tips"
        | "utxo_hash" => {
            let state = chain
                .as_mut()
                .ok_or_else(|| BadRequest("chain_reset first".into()))?;
            match op {
                "chain_process_block" => {
                    let bytes = get_hex(req, "block")?;
                    let now = get_i64(req, "now")?;
                    let via_p2p = get_via_p2p(req)?;
                    let requested = get_requested(req)?;
                    let (result, reason) = match deserialize_block(&bytes) {
                        Err(e) => ("mutated", e.0.to_string()),
                        Ok(block) => {
                            let parent_height =
                                state.tree.get(&block.header.prev_block).map(|p| p.height);
                            let segwit = parent_height
                                .map(|h| h + 1 >= state.params.consensus.segwit_height);
                            if via_p2p
                                && segwit.is_some()
                                && is_block_mutated(&block, segwit.unwrap())
                            {
                                ("mutated", "block-mutated".to_string())
                            } else if via_p2p && !p2p_block_work_acceptable(state, &block.header) {
                                let failure = p2p_low_work_failure(state, &block, now);
                                (
                                    match failure.kind {
                                        FailureKind::Invalid => "invalid",
                                        FailureKind::Mutated => "mutated",
                                        FailureKind::Temporary => "temporary",
                                    },
                                    failure.reason,
                                )
                            } else {
                                let had_data = state
                                    .tree
                                    .get(&block.hash())
                                    .is_some_and(|e| e.block.is_some());
                                let hash = block.hash();
                                match state.process_block(block, now, requested) {
                                    BlockOutcome::Accepted
                                        if !had_data
                                            && state
                                                .tree
                                                .get(&hash)
                                                .is_some_and(|e| e.block.is_none()) =>
                                    {
                                        ("accepted", "unrequested-header-only".to_string())
                                    }
                                    BlockOutcome::Accepted => ("accepted", String::new()),
                                    BlockOutcome::Duplicate => ("duplicate", String::new()),
                                    BlockOutcome::Orphan => {
                                        ("orphan", "prev-blk-not-found".to_string())
                                    }
                                    BlockOutcome::Rejected(f) => (
                                        match f.kind {
                                            FailureKind::Invalid => "invalid",
                                            FailureKind::Mutated => "mutated",
                                            FailureKind::Temporary => "temporary",
                                        },
                                        f.reason,
                                    ),
                                }
                            }
                        }
                    };
                    let tip = state.tip();
                    let mut fields = obj(vec![
                        ("result", Json::Str(result.into())),
                        ("tip", Json::Str(hash_to_display(&tip.hash))),
                        ("height", Json::Int(tip.height as i128)),
                    ]);
                    if !reason.is_empty() {
                        fields.insert("reason".into(), Json::Str(reason));
                    }
                    fields
                }
                "chain_process_headers" => {
                    let now = get_i64(req, "now")?;
                    let via_p2p = get_via_p2p(req)?;
                    let items = match field(req, "headers")? {
                        Json::Arr(items) => items.clone(),
                        _ => return Err(BadRequest("headers must be an array".into())),
                    };
                    let mut headers = Vec::new();
                    for item in &items {
                        let bytes = match item {
                            Json::Str(h) => lowercase_hex(h)
                                .ok_or_else(|| BadRequest("header is not lowercase hex".into()))?,
                            _ => return Err(BadRequest("header must be hex".into())),
                        };
                        if bytes.len() != 80 {
                            return Err(BadRequest("header must be 80 bytes".into()));
                        }
                        headers.push(
                            read_block_header(&mut Reader::new(&bytes))
                                .map_err(|_| BadRequest("bad header".into()))?,
                        );
                    }
                    if via_p2p && !headers_message_acceptable(state, &headers) {
                        let mut fields = obj(vec![
                            ("result", Json::Str("invalid".into())),
                            ("reason", Json::Str("headers-message-rejected".into())),
                        ]);
                        fields.insert(
                            "best_header".into(),
                            Json::Str(hash_to_display(&state.best_header().hash)),
                        );
                        return Ok(Some(fields));
                    }
                    let mut fields = match state.process_headers(&headers, now) {
                        Ok(()) => obj(vec![("result", Json::Str("accepted".into()))]),
                        Err((index, HeaderError::Orphan)) => obj(vec![
                            ("result", Json::Str("orphan".into())),
                            ("reason", Json::Str("prev-blk-not-found".into())),
                            ("index", Json::Int(index as i128)),
                        ]),
                        Err((index, HeaderError::Failed(f))) => obj(vec![
                            (
                                "result",
                                Json::Str(
                                    if f.kind == FailureKind::Temporary {
                                        "temporary"
                                    } else {
                                        "invalid"
                                    }
                                    .into(),
                                ),
                            ),
                            ("reason", Json::Str(f.reason)),
                            ("index", Json::Int(index as i128)),
                        ]),
                    };
                    fields.insert(
                        "best_header".into(),
                        Json::Str(hash_to_display(&state.best_header().hash)),
                    );
                    fields
                }
                "chain_invalidate" => {
                    // Core's invalidateblock RPC refuses an unknown hash before InvalidateBlock runs.
                    let hash = get_hash(req, "hash")?;
                    if state.tree.get(&hash).is_none() {
                        return Err(BadRequest("hash is not a known block".into()));
                    }
                    state.invalidate_block(&hash);
                    let tip = state.tip();
                    obj(vec![
                        ("tip", Json::Str(hash_to_display(&tip.hash))),
                        ("height", Json::Int(tip.height as i128)),
                    ])
                }
                "chain_tip" => {
                    let tip = state.tip();
                    obj(vec![
                        ("tip", Json::Str(hash_to_display(&tip.hash))),
                        ("height", Json::Int(tip.height as i128)),
                        (
                            "chainwork",
                            Json::Str(hex_encode(&tip.chain_work.to_be_bytes())),
                        ),
                    ])
                }
                "chain_tips" => {
                    let tips = state
                        .chain_tips()
                        .into_iter()
                        .map(|(hash, height, status)| {
                            Json::Obj(obj(vec![
                                ("hash", Json::Str(hash_to_display(&hash))),
                                ("height", Json::Int(height as i128)),
                                ("status", Json::Str(status.into())),
                            ]))
                        })
                        .collect();
                    obj(vec![("tips", Json::Arr(tips))])
                }
                _ => {
                    let (hash, count) = utxo_hash_serialized_3(&state.utxo);
                    obj(vec![
                        ("hash_serialized_3", Json::Str(hash_to_display(&hash))),
                        ("txouts", Json::Int(count as i128)),
                    ])
                }
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(result))
}

/// The response to one request line.
fn respond(line: &[u8], chain: &mut Option<ChainState>) -> Fields {
    let req = match std::str::from_utf8(line)
        .map_err(|_| "not UTF-8".to_string())
        .and_then(parse_json)
    {
        Ok(Json::Obj(req)) => req,
        Ok(_) => {
            return failure(
                Json::Null,
                "bad_request",
                "request is not a JSON object".into(),
            )
        }
        Err(e) => {
            return failure(
                Json::Null,
                "bad_request",
                format!("request is not a JSON object: {e}"),
            )
        }
    };
    // Checked before anything runs, so that a request without a usable id cannot change the chain.
    let id = match get_i64(&req, "id") {
        Ok(id) => Json::Int(id.into()),
        Err(BadRequest(message)) => return failure(Json::Null, "bad_request", message),
    };
    let op = match get_str(&req, "op") {
        Ok(op) => op,
        Err(BadRequest(message)) => return failure(id, "bad_request", message),
    };
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle(op, &req, chain))) {
        Ok(Ok(Some(fields))) => {
            let mut response = obj(vec![("id", id), ("ok", Json::Bool(true))]);
            response.extend(fields);
            response
        }
        Ok(Ok(None)) => failure(
            id,
            "unsupported_op",
            format!("operation {op} is not supported"),
        ),
        Ok(Err(BadRequest(message))) => failure(id, "bad_request", message),
        Err(_) => failure(id, "internal", "panic in reference".into()),
    }
}

fn failure(id: Json, error: &str, message: String) -> Fields {
    obj(vec![
        ("id", id),
        ("ok", Json::Bool(false)),
        ("error", Json::Str(error.into())),
        ("message", Json::Str(message)),
    ])
}

fn main() {
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    let mut chain: Option<ChainState> = None;
    // Bytes, not `lines()`: a line that is not UTF-8 gets a response instead of ending the loop.
    let mut line = Vec::new();
    loop {
        line.clear();
        match input.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let mut text = String::new();
        write_json(&Json::Obj(respond(&line, &mut chain)), &mut text);
        text.push('\n');
        if out.write_all(text.as_bytes()).is_err() || out.flush().is_err() {
            break;
        }
    }
}

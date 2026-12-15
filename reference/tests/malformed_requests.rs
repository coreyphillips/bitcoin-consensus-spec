//! Malformed requests get a `bad_request` response (PROTOCOL.md section 2) and the harness keeps
//! answering. The runner never sends these, so only this test covers them.

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};

#[allow(dead_code)]
#[path = "../src/tooling.rs"]
mod tooling;
use tooling::{parse_json, Json};

/// One input and one output, an empty scriptSig: valid against an `OP_1` output.
fn tx() -> String {
    format!(
        "01000000 01 {} 00000000 00 ffffffff 01 0000000000000000 00 00000000",
        "00".repeat(32)
    )
    .replace(' ', "")
}

fn script_verify(id: u32, index: &str, amount: &str) -> Vec<u8> {
    let spent = format!(r#"[{{"amount":{amount},"script_pubkey":"51"}}]"#);
    format!(r#"{{"id":{id},"op":"script_verify","tx":"{}","index":{index},"spent_outputs":{spent},"flags":[]}}"#, tx()).into_bytes()
}

#[test]
fn malformed_requests_get_bad_request() {
    const TWO_POW_64: &str = "18446744073709551616";
    let unknown = "11".repeat(32);
    // (request line, expected id, expected `error`, or None for a successful response)
    let cases: Vec<(Vec<u8>, Json, Option<&str>)> = vec![
        (br#"{"id":1}"#.to_vec(), Json::Int(1), Some("bad_request")),
        (br#"{"id":2,"op":7}"#.to_vec(), Json::Int(2), Some("bad_request")),
        (br#"{"id":3,"op":"x_unknown"}"#.to_vec(), Json::Int(3), Some("unsupported_op")),
        (
            br#"{"id":4,"op":"chain_reset","network":"regtest","options":{"testactivationheight":{"taproot":5}}}"#.to_vec(),
            Json::Int(4),
            Some("bad_request"),
        ),
        (
            br#"{"id":5,"op":"chain_reset","network":"main","options":{"testactivationheight":{"segwit":5}}}"#.to_vec(),
            Json::Int(5),
            Some("bad_request"),
        ),
        (br#"{"id":6,"op":"chain_reset","network":"regtest"}"#.to_vec(), Json::Int(6), None),
        (format!(r#"{{"id":7,"op":"chain_invalidate","hash":"{unknown}","now":0}}"#).into_bytes(), Json::Int(7), Some("bad_request")),
        (br#"{"id":8,"op":"chain_process_headers","headers":[],"now":18446744073709551616}"#.to_vec(), Json::Int(8), Some("bad_request")),
        (script_verify(9, "0", "0"), Json::Int(9), None),
        (script_verify(10, TWO_POW_64, "0"), Json::Int(10), Some("bad_request")),
        (script_verify(11, "0", TWO_POW_64), Json::Int(11), Some("bad_request")),
        (b"{\"id\":12,\"op\":\"info\",\"x\":\"\xff\"}".to_vec(), Json::Null, Some("bad_request")),
        (vec![b'['; 400_000], Json::Null, Some("bad_request")),
        (br#"{"id":14,"op":"info"}"#.to_vec(), Json::Int(14), None),
        // Without an integer id nothing runs: the regtest chain from id 6 must survive these resets.
        (br#"{"op":"chain_reset","network":"main"}"#.to_vec(), Json::Null, Some("bad_request")),
        (br#"{"id":null,"op":"chain_reset","network":"main"}"#.to_vec(), Json::Null, Some("bad_request")),
        (br#"{"id":"15","op":"chain_reset","network":"main"}"#.to_vec(), Json::Null, Some("bad_request")),
        (br#"{"id":15.5,"op":"chain_reset","network":"main"}"#.to_vec(), Json::Null, Some("bad_request")),
        (br#"{"id":9223372036854775808,"op":"chain_reset","network":"main"}"#.to_vec(), Json::Null, Some("bad_request")),
        (br#"{"id":1e400,"op":"info"}"#.to_vec(), Json::Null, Some("bad_request")),
        (br#"{"id":01,"op":"chain_reset","network":"main"}"#.to_vec(), Json::Null, Some("bad_request")),
        (br#"{"id":+1,"op":"chain_reset","network":"main"}"#.to_vec(), Json::Null, Some("bad_request")),
        (br#"{"id":1.,"id":2,"op":"chain_reset","network":"main"}"#.to_vec(), Json::Null, Some("bad_request")),
        (br#"{"id":-16,"op":"chain_tip"}"#.to_vec(), Json::Int(-16), None),
    ];

    let mut child = Command::new(env!("CARGO_BIN_EXE_reference-harness"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start reference-harness");
    let mut stdin = child.stdin.take().unwrap();
    // A harness that exits early closes the pipe; the response count below reports that.
    let _ = cases
        .iter()
        .try_for_each(|(line, _, _)| stdin.write_all(line).and_then(|_| stdin.write_all(b"\n")));
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "harness exited with {}",
        output.status
    );

    let text = String::from_utf8(output.stdout).unwrap();
    let responses: Vec<&str> = text.lines().collect();
    assert_eq!(
        responses.len(),
        cases.len(),
        "one response per request:\n{text}"
    );
    let mut by_id = std::collections::BTreeMap::new();
    for ((_, id, error), response) in cases.iter().zip(responses) {
        let fields = match parse_json(response) {
            Ok(Json::Obj(fields)) => fields,
            other => panic!("not a JSON object: {response} ({other:?})"),
        };
        assert_eq!(fields.get("id"), Some(id), "{response}");
        assert_eq!(
            fields.get("ok"),
            Some(&Json::Bool(error.is_none())),
            "{response}"
        );
        if let Some(error) = error {
            assert_eq!(
                fields.get("error"),
                Some(&Json::Str(error.to_string())),
                "{response}"
            );
        }
        if let Json::Int(id) = id {
            by_id.insert(*id, fields);
        }
    }
    assert_eq!(
        by_id[&-16].get("tip"),
        by_id[&6].get("genesis"),
        "the chain changed after the regtest reset"
    );
}

/// Sends `lines` to a fresh harness and returns its responses, one per line.
fn exchange(lines: &[String]) -> Vec<BTreeMap<String, Json>> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_reference-harness"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start reference-harness");
    let mut stdin = child.stdin.take().unwrap();
    for line in lines {
        let _ = writeln!(stdin, "{line}");
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let responses: Vec<_> = text
        .lines()
        .map(|r| match parse_json(r) {
            Ok(Json::Obj(fields)) => fields,
            other => panic!("not a JSON object: {r} ({other:?})"),
        })
        .collect();
    assert_eq!(
        responses.len(),
        lines.len(),
        "one response per request:\n{text}"
    );
    responses
}

/// Regtest block 1: a coinbase alone on the regtest genesis block, with proof of work.
fn regtest_block_1() -> Vec<u8> {
    let genesis = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";
    let mut prev = bcs::hex_decode(genesis).unwrap();
    prev.reverse();
    // Version 1, the null prevout, scriptSig OP_1 OP_0 (BIP34 height 1), one OP_1 output of 0.
    let coinbase = bcs::hex_decode(
        &format!(
            "01000000 01 {} ffffffff 02 5100 ffffffff 01 0000000000000000 01 51 00000000",
            "00".repeat(32)
        )
        .replace(' ', ""),
    )
    .unwrap();
    let mut header = Vec::new();
    header.extend(0x2000_0000u32.to_le_bytes());
    header.extend(&prev);
    header.extend(bcs::sha256d(&coinbase));
    header.extend(1_296_688_603u32.to_le_bytes());
    header.extend(0x207f_ffffu32.to_le_bytes());
    // Half of all hashes meet the regtest target; this keeps those below 0x7f00..00.
    let nonce = (0u32..).find(|n| {
        let mut h = header.clone();
        h.extend(n.to_le_bytes());
        bcs::sha256d(&h)[31] < 0x7f
    });
    header.extend(nonce.unwrap().to_le_bytes());
    [header, vec![1], coinbase].concat()
}

#[test]
fn bad_activation_heights_are_refused_before_the_chain_changes() {
    let block = bcs::hex_encode(&regtest_block_1());
    let reset = |id: u32, network: &str, heights: &str| {
        format!(
            r#"{{"id":{id},"op":"chain_reset","network":"{network}","options":{{"testactivationheight":{heights}}}}}"#
        )
    };
    // (request, expected words in the message)
    let refused = [
        (
            reset(3, "regtest", r#"{"segwit":-1}"#),
            "activation height -1 for segwit is out of range",
        ),
        (
            reset(4, "regtest", r#"{"segwit":2147483647}"#),
            "activation height 2147483647 for segwit is out of range",
        ),
        (
            reset(5, "regtest", r#"{"bip34":-2147483649}"#),
            "activation height -2147483649 for bip34 is out of range",
        ),
        // These two would wrap to 0 and 5 if narrowed to 32 bits before the check.
        (
            reset(6, "regtest", r#"{"csv":4294967296}"#),
            "activation height 4294967296 for csv is out of range",
        ),
        (
            reset(7, "regtest", r#"{"cltv":4294967301}"#),
            "activation height 4294967301 for cltv is out of range",
        ),
        (
            reset(
                8,
                "regtest",
                r#"{"dersig":170141183460469231731687303715884105728}"#,
            ),
            "must be an integer",
        ),
        (
            reset(9, "regtest", r#"{"segwit":"5"}"#),
            "must be an integer",
        ),
        (
            reset(10, "regtest", r#"{"taproot":-1}"#),
            "activation height -1 for taproot is out of range",
        ),
        (
            reset(11, "regtest", r#"{"taproot":5}"#),
            "unknown deployment taproot",
        ),
        (
            reset(12, "main", r#"{"segwit":-1}"#),
            "not allowed on mainnet",
        ),
    ];
    let mut lines = vec![
        r#"{"id":1,"op":"chain_reset","network":"regtest"}"#.to_string(),
        format!(r#"{{"id":2,"op":"chain_process_block","block":"{block}","now":1296688603}}"#),
    ];
    lines.extend(refused.iter().map(|(request, _)| request.clone()));
    lines.push(r#"{"id":13,"op":"chain_tip"}"#.into());
    lines.push(reset(14, "regtest", r#"{"segwit":0}"#));
    lines.push(reset(
        15,
        "testnet4",
        r#"{"bip34":2147483646,"dersig":0,"cltv":0,"csv":0,"segwit":2147483646}"#,
    ));
    lines.push(r#"{"id":16,"op":"chain_tip"}"#.into());
    let responses = exchange(&lines);

    assert_eq!(
        responses[1].get("height"),
        Some(&Json::Int(1)),
        "{:?}",
        responses[1]
    );
    for ((request, message), response) in refused.iter().zip(&responses[2..]) {
        assert_eq!(
            response.get("error"),
            Some(&Json::Str("bad_request".into())),
            "{request}"
        );
        let text = match response.get("message") {
            Some(Json::Str(text)) => text.as_str(),
            other => panic!("{request}: message {other:?}"),
        };
        assert!(text.contains(message), "{request}: {text}");
    }
    let tip = &responses[2 + refused.len()];
    assert_eq!(
        tip.get("height"),
        Some(&Json::Int(1)),
        "a refused reset replaced the chain: {tip:?}"
    );
    assert_eq!(tip.get("tip"), responses[1].get("tip"));
    let accepted = &responses[3 + refused.len()..];
    assert_eq!(
        accepted[0].get("genesis"),
        responses[0].get("genesis"),
        "{:?}",
        accepted[0]
    );
    let testnet4 = "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043";
    assert_eq!(
        accepted[1].get("genesis"),
        Some(&Json::Str(testnet4.into())),
        "{:?}",
        accepted[1]
    );
    assert_eq!(
        accepted[2].get("tip"),
        Some(&Json::Str(testnet4.into())),
        "{:?}",
        accepted[2]
    );
}

#[test]
fn bad_delivery_options_are_refused_before_the_chain_changes() {
    let block = bcs::hex_encode(&regtest_block_1());
    let header = &block[..160];
    let now = 1_296_688_603;
    let process = |id: u32, extra: &str| {
        format!(r#"{{"id":{id},"op":"chain_process_block","block":"{block}","now":{now}{extra}}}"#)
    };
    let headers = |id: u32, extra: &str| {
        format!(
            r#"{{"id":{id},"op":"chain_process_headers","headers":["{header}"],"now":{now}{extra}}}"#
        )
    };
    let refused = [
        process(2, r#","via":"rppc""#),
        process(3, r#","via":"RPC""#),
        process(4, r#","via":1"#),
        process(5, r#","via":null"#),
        process(6, r#","requested":"false""#),
        process(7, r#","requested":0"#),
        process(8, r#","requested":null"#),
        process(9, r#","via":"rpc","requested":"true""#),
        headers(10, r#","via":"rppc""#),
        headers(11, r#","via":null"#),
    ];
    let mut lines = vec![r#"{"id":1,"op":"chain_reset","network":"regtest"}"#.to_string()];
    lines.extend(refused.iter().cloned());
    lines.push(r#"{"id":12,"op":"chain_tips"}"#.into());
    // The same header and block with the options omitted (p2p, requested) change the chain.
    lines.push(headers(13, ""));
    lines.push(process(14, ""));
    let responses = exchange(&lines);

    let genesis = responses[0]["genesis"].clone();
    for (request, response) in refused.iter().zip(&responses[1..]) {
        assert_eq!(response.get("ok"), Some(&Json::Bool(false)), "{request}");
        assert_eq!(
            response.get("error"),
            Some(&Json::Str("bad_request".into())),
            "{request}"
        );
    }
    let tips = match &responses[11]["tips"] {
        Json::Arr(tips) => tips.clone(),
        other => panic!("chain_tips: {other:?}"),
    };
    let only_genesis = match tips.as_slice() {
        [Json::Obj(tip)] => tip["hash"] == genesis,
        _ => false,
    };
    assert!(
        only_genesis,
        "a refused request changed the chain: {tips:?}"
    );
    let mut hash = bcs::sha256d(&bcs::hex_decode(header).unwrap());
    hash.reverse();
    let hash = Json::Str(bcs::hex_encode(&hash));
    assert_eq!(
        responses[12].get("result"),
        Some(&Json::Str("accepted".into())),
        "{:?}",
        responses[12]
    );
    assert_eq!(responses[12].get("best_header"), Some(&hash));
    assert_eq!(
        responses[13].get("result"),
        Some(&Json::Str("accepted".into())),
        "{:?}",
        responses[13]
    );
    assert_eq!(responses[13].get("tip"), Some(&hash));
    assert_eq!(responses[13].get("height"), Some(&Json::Int(1)));
}

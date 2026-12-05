# 14. Peer-to-peer protocol

Nodes exchange headers and blocks over TCP. Nothing in this chapter affects which blocks are valid, but a node that cannot talk to Bitcoin Core cannot follow the chain, and a node that misbehaves gets disconnected. This chapter specifies the subset of the protocol a validating node needs to *download* headers and blocks from Bitcoin Core v32.1 and stay in sync with it, over the **version 1** (unencrypted) transport, and to answer the requests Bitcoin Core sends to its peers. Serving blocks to other nodes, the encrypted version 2 transport (BIP324), transaction relay, compact blocks (BIP152), address relay and block filters are outside this specification.

The reference implements the protocol in this chapter's code, and the conformance suite's interop test runs its download path against a real Bitcoin Core node. Bitcoin Core never asks the reference for headers, because the reference neither advertises `NODE_NETWORK` nor announces blocks. The answer to `getheaders` is therefore checked only by the tests of section 14.7.

## 14.1 Message framing

Every message is a 24-byte header followed by a payload:

```text
magic:4 | command:12 | length:u32 | checksum:4 | payload:length
```

- `magic` is the network's message start (chapter 12). A message with the wrong magic means the peer is on another network; disconnect.
- `command` is an ASCII name, padded with zero bytes to 12 bytes. Bitcoin Core drops a message whose command field is malformed and keeps the connection. A field is malformed if a byte before the first zero byte is outside 0x20 to 0x7E, or if a non-zero byte follows a zero byte. Core checks this when the payload has arrived, together with the checksum (Core: `CMessageHeader::IsMessageTypeValid`, `src/protocol.cpp`).
- `checksum` is the first 4 bytes of `sha256d(payload)`. Bitcoin Core drops a message with a wrong checksum and keeps the connection.
- `length` must not exceed 4,000,000 (Core: `MAX_PROTOCOL_MESSAGE_LENGTH`). Bitcoin Core checks the magic and the length as soon as the 24-byte header has arrived, before reading any payload, and disconnects a peer that sends the wrong magic or an oversized length. A receiver MUST do the same, or a peer can make it buffer gigabytes.

Payload fields use the serializations of chapter 03. Bitcoin Core ignores unknown commands, and ignores bytes left over after the fields it reads (except in a `feature` message, section 14.2).

```rust
/// Core: `MAX_PROTOCOL_MESSAGE_LENGTH`, `src/net.h`.
pub const MAX_PROTOCOL_MESSAGE_LENGTH: usize = 4_000_000;

/// One decoded message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub command: String,
    pub payload: Vec<u8>,
}

/// Frames a message. Core: `V1Transport`, `src/net.cpp`.
pub fn encode_message(magic: [u8; 4], command: &str, payload: &[u8]) -> Vec<u8> {
    assert!(command.len() <= 12);
    let mut out = Vec::with_capacity(24 + payload.len());
    out.extend_from_slice(&magic);
    let mut name = [0u8; 12];
    name[..command.len()].copy_from_slice(command.as_bytes());
    out.extend_from_slice(&name);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&sha256d(payload)[..4]);
    out.extend_from_slice(payload);
    out
}

/// Checks a 24-byte message header as soon as it has arrived, before the payload is read.
/// Returns the command and the payload length. The command field is checked later, by
/// `decode_frame`. Core: `V1Transport::ProcessReceivedHeaderBytes`.
pub fn check_frame_header(header: &[u8], magic: [u8; 4]) -> std::io::Result<(String, usize)> {
    use std::io::{Error, ErrorKind};
    assert!(header.len() >= 24);
    if header[..4] != magic {
        return Err(Error::new(ErrorKind::InvalidData, "wrong network magic"));
    }
    let length = u32::from_le_bytes([header[16], header[17], header[18], header[19]]) as usize;
    if length > MAX_PROTOCOL_MESSAGE_LENGTH {
        return Err(Error::new(ErrorKind::InvalidData, "message too large"));
    }
    let name_end = header[4..16].iter().position(|&b| b == 0).unwrap_or(12);
    Ok((String::from_utf8_lossy(&header[4..4 + name_end]).to_string(), length))
}

/// Whether a 12-byte command field is well formed: printable ASCII up to the first zero byte, and
/// only zero bytes after it. Core: `CMessageHeader::IsMessageTypeValid`.
pub fn command_field_valid(field: &[u8]) -> bool {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    field[..end].iter().all(|b| (0x20..=0x7e).contains(b)) && field[end..].iter().all(|&b| b == 0)
}

/// Decodes one complete frame. `Ok(None)` means the checksum or the command field was wrong and the
/// message must be dropped (the connection stays open). Core: `V1Transport::GetReceivedMessage`.
pub fn decode_frame(frame: &[u8], magic: [u8; 4]) -> std::io::Result<Option<Message>> {
    let (command, length) = check_frame_header(frame, magic)?;
    let payload = &frame[24..24 + length];
    if sha256d(payload)[..4] != frame[20..24] || !command_field_valid(&frame[4..16]) {
        return Ok(None);
    }
    Ok(Some(Message { command, payload: payload.to_vec() }))
}
```

## 14.2 Handshake

The connecting side sends `version` first. Each side answers the other's `version` with its own (if it has not sent one yet) and then `verack`; the connection is established when both have received `verack`. Bitcoin Core's order when it receives a `version` from a peer that connected to it is: its own `version`, `wtxidrelay` (if the common version is at least 70016), `sendaddrv2` (likewise), possibly `sendtxrcncl`, then `verack`; after the handshake it typically sends `sendcmpct`, `ping` and `feefilter`.

Rules Bitcoin Core v32.1 enforces (Core: `PeerManagerImpl::ProcessMessage`, `src/net_processing.cpp`; `CConnman`, `src/net.cpp`):

- The first bytes on a connection decide the transport: Bitcoin Core treats a connection whose first message is not a version 1 `version` message as a version 2 (BIP324) handshake. The first message MUST be `version`.
- The peer's protocol version must be at least 31800, and its nonce must not equal one Bitcoin Core sent (that would be a connection to itself).
- A message received before the peer's `version` is ignored, `verack` included, and so is a second `version`.
- Before `verack`, only `version`, `verack`, `wtxidrelay`, `sendaddrv2`, `sendtxrcncl`, `feature`, `sendheaders` and `sendcmpct` are processed; anything else is ignored.
- `wtxidrelay`, `sendaddrv2` and `feature` received **after** `verack` cause a disconnect. A node that sends them must send them between its `version` and its `verack`.
- A `feature` message (protocol version 70017) from a peer whose negotiated version is below 70017, or with a malformed payload, causes a disconnect. A node that advertises 70016 MUST NOT send `feature`.
- The handshake must complete within 60 seconds. A connection on which nothing has been sent or received for 20 minutes is closed.
- `ping` must be answered with `pong` echoing the 8-byte nonce. Bitcoin Core pings every two minutes and disconnects a peer that has not answered for 20 minutes.
- *Misbehaviour* (for example a `headers` message with more than 2,000 headers, an `inv` or `getdata` with more than 50,000 entries, or headers with invalid proof of work) makes Bitcoin Core disconnect the peer and *discourage* its address (lower priority for future connections). Peers with the `noban` permission are only logged; peers on the local machine are disconnected but not discouraged.
- A `getheaders` or `getblocks` whose locator has more than 101 hashes is not misbehaviour. Bitcoin Core disconnects the peer, even one with `noban`, and does not discourage its address.

The `version` payload is:

| Field | Encoding | Value to send |
|---|---|---|
| version | i32 | 70016. (Bitcoin Core v32.1 speaks 70017, which adds `feature` messages; advertising 70016 avoids them.) |
| services | u64 | Service bits offered. A node that does not serve blocks sends `NODE_WITNESS` (8); a node that serves all blocks adds `NODE_NETWORK` (1). |
| timestamp | i64 | Current Unix time |
| receiver | services:u64, IPv6 address:16, port:u16 **big-endian** | The peer's address, IPv4 mapped as `::ffff:a.b.c.d`; zeros are accepted |
| sender | the same 26 bytes | Ignored by Bitcoin Core; zeros |
| nonce | u64 | A value unlikely to repeat (random), used to detect connecting to oneself. The reference derives it from the clock. |
| user agent | var_bytes, at most 256 bytes | For example `/bitcoin-consensus-spec:0.1/` |
| start height | i32 | Height of the active tip |
| relay | u8 (0 or 1) | 0 to receive no transaction announcements |

The peer's service bits say which blocks it can serve. `NODE_NETWORK` (bit 0) means every block. `NODE_NETWORK_LIMITED` (bit 10) means the last 288 blocks of its active chain (BIP159). Bitcoin Core v32.1 always sets bit 10 and adds bit 0 unless it is pruned (or still validating the blocks below an assumeutxo snapshot). A peer that sets bit 10 without bit 0 is therefore a *pruned* peer, and section 14.4 limits what may be asked of it. Bitcoin Core neither starts a headers synchronization with a peer that sets neither bit nor schedules block downloads from it, though it may still fetch new blocks from it directly (section 14.4; Core: `CanServeBlocks`, `IsLimitedPeer`, `src/net_processing.cpp`).

```rust
pub const PROTOCOL_VERSION: i32 = 70016;
/// Core: `MIN_PEER_PROTO_VERSION`.
pub const MIN_PEER_PROTO_VERSION: i32 = 31800;
pub const NODE_NETWORK: u64 = 1;
pub const NODE_WITNESS: u64 = 1 << 3;
pub const NODE_NETWORK_LIMITED: u64 = 1 << 10;
/// Core: `NODE_NETWORK_LIMITED_MIN_BLOCKS`. How many blocks below its tip a pruned peer serves.
pub const NODE_NETWORK_LIMITED_MIN_BLOCKS: i32 = 288;

/// Whether a peer offering `services` is pruned: it serves only its last 288 blocks.
/// Core: `IsLimitedPeer`.
pub fn is_limited_peer(services: u64) -> bool {
    services & NODE_NETWORK == 0 && services & NODE_NETWORK_LIMITED != 0
}

/// Core: `MAX_INV_SZ`. More entries in one `inv` or `getdata` is misbehaviour.
pub const MAX_INV_SZ: usize = 50_000;

/// The fields of a `version` message that a node acts on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionMessage {
    pub version: i32,
    pub services: u64,
    pub timestamp: i64,
    pub nonce: u64,
    pub user_agent: Vec<u8>,
    pub start_height: i32,
    pub relay: bool,
}

pub fn encode_version(message: &VersionMessage) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&message.version.to_le_bytes());
    out.extend_from_slice(&message.services.to_le_bytes());
    out.extend_from_slice(&message.timestamp.to_le_bytes());
    out.extend_from_slice(&[0u8; 26]); // receiver: services, address, port
    out.extend_from_slice(&[0u8; 26]); // sender
    out.extend_from_slice(&message.nonce.to_le_bytes());
    write_var_bytes(&mut out, &message.user_agent);
    out.extend_from_slice(&message.start_height.to_le_bytes());
    out.push(message.relay as u8);
    out
}

/// Decodes a `version` payload the way Bitcoin Core does: fields after the timestamp and receiver are
/// optional, and trailing bytes are ignored.
pub fn decode_version(payload: &[u8]) -> Result<VersionMessage, DecodeError> {
    let mut reader = Reader::new(payload);
    let version = reader.read_i32()?;
    let services = reader.read_u64()?;
    let timestamp = reader.read_i64()?;
    reader.read_bytes(26)?;
    let mut message = VersionMessage { version, services, timestamp, nonce: 1, user_agent: Vec::new(), start_height: -1, relay: true };
    if reader.remaining() > 0 {
        reader.read_bytes(26)?;
        message.nonce = reader.read_u64()?;
    }
    if reader.remaining() > 0 {
        message.user_agent = reader.read_var_bytes()?;
    }
    if reader.remaining() > 0 {
        message.start_height = reader.read_i32()?;
    }
    if reader.remaining() > 0 {
        message.relay = reader.read_u8()? != 0;
    }
    Ok(message)
}
```

## 14.3 Headers synchronization

A node learns the header chain with `getheaders` and `headers`:

- `getheaders` payload: `version:u32` (ignored by Bitcoin Core), a CompactSize count and that many 32-byte hashes (the *locator*, at most 101 entries), and a 32-byte stop hash (zero for "as many as possible").
- `headers` payload: a CompactSize count (at most 2,000) and, for each header, the 80 header bytes followed by a CompactSize transaction count, which Bitcoin Core ignores and senders set to 0.

How Bitcoin Core answers `getheaders` (Core: the `GETHEADERS` case of `ProcessMessage`, `Chainstate::FindForkInGlobalIndex`, `src/validation.cpp`):

- A locator of more than 101 hashes gets no answer: the peer is disconnected (section 14.2).
- While it is importing blocks from files (`-loadblock`) or reindexing, it sends **nothing at all** (Core: `BlockManager::LoadingBlocks`). It ignores `headers` and `block` messages then too.
- While its own active chain has less work than its minimum chain work, it answers with an empty `headers` message, unless the requester has the `download` permission (for example through `-whitelist`). A node synchronizing from a Bitcoin Core node that is itself still synchronizing therefore gets headers only up to that node's active tip, or none at all.
- With an **empty locator**, it sends exactly one header, the stop hash's, if it knows that block and is willing to serve it (on its active chain, or a recent valid fork); otherwise it sends **nothing at all**.
- Otherwise it takes the first locator hash that it knows and that is on its active chain, or that is a descendant of its active tip (then it uses the tip); hashes it does not know, and hashes on side branches, are skipped; if none qualifies it uses genesis. It then sends the headers of its active chain after that block, up to 2,000, stopping early after the stop hash.

A node keeps sending `getheaders`, with a locator starting from the last header received, until a `headers` message has fewer than 2,000 entries or is not processed in full. The locator starts there even when that header is already known or has less work than the best header. A locator built from the best header would not move in either case, and the peer would send the same headers again. (Core: `ProcessHeadersMessage`, `GetLocator(pindexLast)`.) A received `headers` message is first checked as a whole (`headers_message_acceptable` below), and then processed with `process_headers` (chapter 11) in order, stopping at the first header that fails.

What Bitcoin Core does with a `headers` message that is not processed in full (Core: `ProcessHeadersMessage`, `HandleUnconnectingHeaders`, `MaybePunishNodeForBlock`):

- A header with invalid proof of work, or headers that do not form a chain (`headers_pow_and_chain_valid`), make the peer misbehaving. Core checks this before anything else.
- If the first header's parent is unknown, the message is not an answer to `getheaders`. It is usually the announcement of a block whose parent the node has not seen yet. Core sends `getheaders` with a locator from its best header at once, unless a `getheaders` it sent that peer less than 2 minutes ago is still unanswered. This is not misbehaviour (Core: `MaybeSendGetHeaders`, `HEADERS_RESPONSE_TIME`). Every other `headers` message, an empty one included, counts as the answer.
- A header that `process_headers` rejects makes the peer misbehaving, except for `time-too-new` (a `Temporary` failure, which can pass later). The headers before it stay accepted. Core punishes `duplicate-invalid` only from a peer it connected to, not from one that connected to it.
- A message dropped for too little work is not misbehaviour.

The locator is the hashes of a block and its ancestors at decreasing heights: the first 12 entries are consecutive heights, after which the step doubles at each entry; the list always ends with genesis. Bitcoin Core builds the first locator of a headers synchronization from its best header's parent (or from genesis), so that a peer that is up to date still answers with at least one header. It builds the locator after an `inv` for an unknown block from its best header, and the one after a full batch from the last header received. (Core: `LocatorEntries`, `src/chain.cpp`; `SendMessages` and the `INV` case of `ProcessMessage`, `src/net_processing.cpp`.)

```rust
/// Core: `MAX_HEADERS_RESULTS`.
pub const MAX_HEADERS_RESULTS: usize = 2000;
/// Core: `MAX_LOCATOR_SZ`.
pub const MAX_LOCATOR_SZ: usize = 101;

/// Core: `LocatorEntries`.
pub fn block_locator(tree: &BlockTree, from: &Hash256) -> Vec<Hash256> {
    let mut have = Vec::new();
    let mut step = 1;
    let mut entry = tree.get(from);
    while let Some(current) = entry {
        have.push(current.hash);
        if current.height == 0 {
            break;
        }
        let height = (current.height - step).max(0);
        entry = tree.ancestor(&current.hash, height);
        if have.len() > 10 {
            step *= 2;
        }
    }
    have
}

pub fn encode_getheaders(locator: &[Hash256], stop: &Hash256) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(PROTOCOL_VERSION as u32).to_le_bytes());
    write_compact_size(&mut out, locator.len() as u64);
    for hash in locator {
        out.extend_from_slice(hash);
    }
    out.extend_from_slice(stop);
    out
}

pub fn decode_getheaders(payload: &[u8]) -> Result<(Vec<Hash256>, Hash256), DecodeError> {
    let mut reader = Reader::new(payload);
    reader.read_u32()?;
    let count = reader.read_compact_size()?;
    let mut locator = Vec::new();
    for _ in 0..count {
        locator.push(reader.read_hash()?);
    }
    Ok((locator, reader.read_hash()?))
}

pub fn encode_headers(headers: &[BlockHeader]) -> Vec<u8> {
    let mut out = Vec::new();
    write_compact_size(&mut out, headers.len() as u64);
    for header in headers {
        out.extend_from_slice(&header.serialize());
        out.push(0);
    }
    out
}

pub fn decode_headers(payload: &[u8]) -> Result<Vec<BlockHeader>, DecodeError> {
    let mut reader = Reader::new(payload);
    let count = reader.read_compact_size()? as usize;
    if count > MAX_HEADERS_RESULTS {
        return Err(DecodeError("too many headers"));
    }
    let mut headers = Vec::with_capacity(count);
    for _ in 0..count {
        headers.push(read_block_header(&mut reader)?);
        reader.read_compact_size()?;
    }
    Ok(headers)
}

/// Whether every header has valid proof of work and follows the one before it. A peer whose
/// `headers` message fails this is misbehaving. Core: `CheckHeadersPoW`.
pub fn headers_pow_and_chain_valid(params: &ConsensusParams, headers: &[BlockHeader]) -> bool {
    headers.iter().all(|header| check_proof_of_work(&header.hash(), header.bits, params.pow_limit))
        && headers.windows(2).all(|pair| pair[1].prev_block == pair[0].hash())
}

/// Whether a received `headers` message is processed at all. Bitcoin Core drops the whole message,
/// processing none of it:
/// - if it fails `headers_pow_and_chain_valid` (the peer is misbehaving);
/// - if the first header's parent is unknown (Core asks the peer for headers again);
/// - if the chain's claimed work (the parent's chain work plus each header's proof) is below
///   `anti_dos_work_threshold`, unless the last header is already known and is an ancestor of the
///   best header or on the active chain. Core then ignores a message of fewer than 2,000 headers and
///   starts a *low-work headers synchronization* for a full one: it downloads the peer's headers
///   once without storing them, and only if they reach the threshold downloads them again and
///   stores them. The reference does not implement that synchronization; for a peer near the tip,
///   or whose chain has enough work, the stored result is the same. Core skips this check for peers
///   with the `noban` permission.
/// Core: `PeerManagerImpl::ProcessHeadersMessage`, `CheckHeadersPoW`, `TryLowWorkHeadersSync`,
/// `IsAncestorOfBestHeaderOrTip`.
pub fn headers_message_acceptable(state: &ChainState, headers: &[BlockHeader]) -> bool {
    if headers.is_empty() {
        return true;
    }
    if !headers_pow_and_chain_valid(&state.params.consensus, headers) {
        return false;
    }
    let parent = match state.tree.get(&headers[0].prev_block) {
        Some(parent) => parent,
        None => return false,
    };
    let last = headers.last().expect("not empty").hash();
    let last_already_on_best = state.tree.get(&last).map_or(false, |entry| {
        state.tree.ancestor(&state.best_header().hash, entry.height).map(|a| a.hash) == Some(last) || state.tree.is_active(entry)
    });
    if last_already_on_best {
        return true;
    }
    let claimed_work = headers.iter().fold(parent.chain_work, |work, header| work.wrapping_add(block_proof(header.bits)));
    claimed_work >= anti_dos_work_threshold(state)
}

/// The answer to `getheaders`, or `None` for no answer at all. The reference serves only blocks on its
/// active chain. Core: the `GETHEADERS` case of `ProcessMessage`, `FindForkInGlobalIndex`.
pub fn answer_getheaders(tree: &BlockTree, locator: &[Hash256], stop: &Hash256) -> Option<Vec<BlockHeader>> {
    if locator.is_empty() {
        let entry = tree.get(stop)?;
        if !tree.is_active(entry) {
            return None;
        }
        return Some(vec![entry.header]);
    }
    let tip_height = tree.active.len() as i32 - 1;
    let tip_hash = *tree.active.last().expect("chain has genesis");
    let mut fork_height = 0;
    for hash in locator {
        if let Some(entry) = tree.get(hash) {
            if tree.is_active(entry) {
                fork_height = entry.height;
                break;
            }
            if tree.ancestor(hash, tip_height).map(|a| a.hash) == Some(tip_hash) {
                fork_height = tip_height;
                break;
            }
        }
    }
    let mut headers = Vec::new();
    for height in fork_height + 1..=tip_height {
        let entry = &tree.entries[&tree.active[height as usize]];
        headers.push(entry.header);
        if headers.len() >= MAX_HEADERS_RESULTS || entry.hash == *stop {
            break;
        }
    }
    Some(headers)
}
```

## 14.4 Block download

Blocks are requested with `getdata`, whose payload is a CompactSize count (at most 50,000) followed by inventory entries `type:u32 | hash:32`. To receive witness data a node MUST request blocks with the type `MSG_WITNESS_BLOCK` (`0x40000002`). A plain `MSG_BLOCK` (2) request returns the block without witnesses; for a block that has witness data, that copy fails validation after segwit activation (the witness commitment check of chapter 10, a `Mutated` failure).

Bitcoin Core answers a block request with a `block` message, or **not at all**: it never sends `notfound` for blocks. It stays silent for a block it does not know, does not have the data for, or will not serve (an old block on a side branch). Once its upload target (`-maxuploadtarget`), less a reserve of one maximum-size block for every 10 minutes left in the 24-hour cycle, is reached, it disconnects a peer that asks for a block more than a week older than its best header, unless that peer has the `download` permission. A pruned Bitcoin Core node also disconnects, without answering, a peer that asks for a block more than 290 blocks below its active tip (288, plus 2 for blocks found meanwhile), unless that peer has the `noban` permission (Core: `ProcessGetBlockData`). A requester MUST therefore time out every block request and ask another peer. Bitcoin Core times only the oldest block in flight from a peer, and only from when it became the oldest: its request, or the arrival of the block that was the oldest before it. Core disconnects the peer once that block has waited 10 minutes, plus 5 minutes for each other peer it is downloading blocks from (Core: `BLOCK_DOWNLOAD_TIMEOUT_BASE`, `BLOCK_DOWNLOAD_TIMEOUT_PER_PEER`, `m_downloading_since`). A peer that delivers slowly but steadily is never cut off this way. Core also disconnects a peer for stalling, much sooner, but only when a block in flight from that peer stops the 1,024-block download window from moving while another peer has nothing in flight and could be given work. The stalling peer then has 2 seconds to deliver a block. The limit doubles, up to 64 seconds, each time a peer is disconnected for stalling, and shrinks back as blocks connect (Core: `BLOCK_DOWNLOAD_WINDOW`, `BLOCK_STALLING_TIMEOUT_DEFAULT`, `BLOCK_STALLING_TIMEOUT_MAX`). With a single peer the stalling rule never applies.

Blocks are requested along the best header chain, oldest first. Bitcoin Core itself keeps at most 16 blocks in flight per peer; a node downloading from Bitcoin Core should do the same, because Bitcoin Core answers `getdata` requests one at a time and large batches only delay other messages. For the same reason a node SHOULD finish synchronizing headers with a peer before requesting blocks from it: a peer busy serving blocks answers `getheaders` slowly.

A node MUST NOT ask a pruned peer (section 14.2) for a block it cannot serve. Bitcoin Core never asks a pruned peer for a block 286 or more blocks below the best block it knows the peer has (288, less 2 for blocks found meanwhile; `limited_peer_serves`). During initial block download it does not download blocks from pruned peers at all. These limits apply to the downloads Core schedules. When a `headers` message ends at a header with at least the work of its active tip, and that tip is less than 20 block intervals old, Core also asks the sending peer at once for up to 16 of the missing blocks, whatever its service bits and even during initial block download (Core: `HeadersDirectFetchBlocks`, `CanDirectFetch`). It also drops an automatic outbound connection to a pruned peer unless its own best block is less than 144 block intervals (about a day) old (Core: `FindNextBlocks`, `GetDesirableServiceFlags`, `NODE_NETWORK_LIMITED_ALLOW_CONN_BLOCKS`).

Bitcoin Core announces new blocks with `inv` entries of type `MSG_BLOCK`, or with `headers` messages if the peer sent `sendheaders` (empty payload; Bitcoin Core accepts it before or after `verack`). On an `inv` for an unknown block, send `getheaders`; on new headers, request the blocks.

A block received from a peer is first checked with `is_block_mutated` (chapter 11) when its parent is known; a mutated block is dropped and the peer is misbehaving. Then, if the block's header is new and its parent is known, Bitcoin Core drops the block (reason `too-little-chainwork`, nothing stored) when the parent's chain work plus the block's own proof is below an anti-denial-of-service threshold: the active tip's work minus 144 blocks of work at the tip's difficulty, but at least the minimum chain work (`p2p_block_work_acceptable`). Core reports this only after the context-free block checks and the header checks have passed (`p2p_low_work_failure` gives the reason Core reports); nothing is stored in either case. Blocks the node requested always have known headers, so the check matters only for unrequested blocks. Finally the block goes to `process_block`, as *requested* if the node had asked for it and as unrequested otherwise. A peer that sends a block that fails validation is misbehaving (section 14.2).

```rust
pub const MSG_TX: u32 = 1;
pub const MSG_BLOCK: u32 = 2;
pub const MSG_WITNESS_FLAG: u32 = 1 << 30;
pub const MSG_WITNESS_BLOCK: u32 = MSG_BLOCK | MSG_WITNESS_FLAG;
/// Core: `MAX_BLOCKS_IN_TRANSIT_PER_PEER`.
pub const MAX_BLOCKS_IN_TRANSIT_PER_PEER: usize = 16;
/// How long the oldest block requested from a peer may wait before the reference gives up on the
/// peer. Core: `BLOCK_DOWNLOAD_TIMEOUT_BASE` times the 10-minute block interval, with no other peer
/// downloading.
pub const BLOCK_DOWNLOAD_TIMEOUT_SECS: u64 = 600;

/// Whether a pruned peer whose best block is at `peer_height` may be asked for the block at
/// `height`. Core: `FindNextBlocks`.
pub fn limited_peer_serves(peer_height: i32, height: i32) -> bool {
    peer_height - height < NODE_NETWORK_LIMITED_MIN_BLOCKS - 2
}

/// The blocks requested from one peer, oldest first. Only the oldest is timed, from when it became
/// the oldest: its request, or the arrival of the block that was the oldest before it. Timing each
/// request from when it was sent would give up on a peer that delivers 16 blocks steadily but
/// slowly. Core: `CNodeState::vBlocksInFlight`, `m_downloading_since`.
#[derive(Clone, Debug, Default)]
pub struct BlocksInFlight {
    hashes: Vec<Hash256>,
    /// When the oldest request started its wait; `None` while nothing is in flight.
    since: Option<std::time::Instant>,
}

impl BlocksInFlight {
    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    pub fn contains(&self, hash: &Hash256) -> bool {
        self.hashes.contains(hash)
    }

    /// Records a request sent at `now`.
    pub fn request(&mut self, hash: Hash256, now: std::time::Instant) {
        if self.hashes.is_empty() {
            self.since = Some(now);
        }
        self.hashes.push(hash);
    }

    /// Records a block that arrived at `now`, and returns whether it was in flight.
    pub fn receive(&mut self, hash: &Hash256, now: std::time::Instant) -> bool {
        let Some(position) = self.hashes.iter().position(|h| h == hash) else {
            return false;
        };
        self.hashes.remove(position);
        if self.hashes.is_empty() {
            self.since = None;
        } else if position == 0 {
            self.since = Some(now);
        }
        true
    }

    /// Whether the oldest request has waited `BLOCK_DOWNLOAD_TIMEOUT_SECS` at `now`.
    pub fn timed_out(&self, now: std::time::Instant) -> bool {
        self.since.map_or(false, |since| now.saturating_duration_since(since).as_secs() >= BLOCK_DOWNLOAD_TIMEOUT_SECS)
    }
}

/// Core: `PeerManagerImpl::GetAntiDoSWorkThreshold`. Multiplication wraps, as in Core.
pub fn anti_dos_work_threshold(state: &ChainState) -> U256 {
    let tip = state.tip();
    let buffer = block_proof(tip.header.bits).wrapping_mul(U256::from_u64(144));
    let near_tip = if buffer > tip.chain_work { U256::from_u64(0) } else { tip.chain_work.wrapping_sub(buffer) };
    std::cmp::max(near_tip, state.minimum_chain_work)
}

/// Whether a block that arrived in a `block` message may be processed. Core: the `BLOCK` case of
/// `ProcessMessage` (`min_pow_checked`) and `AcceptBlockHeader` (`too-little-chainwork`).
pub fn p2p_block_work_acceptable(state: &ChainState, header: &BlockHeader) -> bool {
    if state.tree.get(&header.hash()).is_some() {
        return true;
    }
    match state.tree.get(&header.prev_block) {
        // An orphan; `process_block` discards it.
        None => true,
        Some(parent) => parent.chain_work.wrapping_add(block_proof(header.bits)) >= anti_dos_work_threshold(state),
    }
}

/// The failure Bitcoin Core reports for a block that `p2p_block_work_acceptable` rejects. Core runs
/// the context-free block checks and the header checks first and reports `too-little-chainwork` only
/// if they pass; nothing is stored either way, so only the reason depends on the order. Core:
/// `ProcessNewBlock` (`CheckBlock`), `AcceptBlockHeader`.
pub fn p2p_low_work_failure(state: &ChainState, block: &Block, now: i64) -> Failure {
    if let Err(failure) = check_block(block, &state.params.consensus) {
        return failure;
    }
    let parent = state.tree.get(&block.header.prev_block).expect("the work check needs a known parent");
    if parent.failed {
        return invalid("bad-prevblk");
    }
    if let Err(failure) = contextual_check_block_header(&block.header, parent, &state.tree, &state.params.consensus, now) {
        return failure;
    }
    invalid("too-little-chainwork")
}

pub fn encode_inv(items: &[(u32, Hash256)]) -> Vec<u8> {
    let mut out = Vec::new();
    write_compact_size(&mut out, items.len() as u64);
    for (kind, hash) in items {
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(hash);
    }
    out
}

pub fn decode_inv(payload: &[u8]) -> Result<Vec<(u32, Hash256)>, DecodeError> {
    let mut reader = Reader::new(payload);
    let count = reader.read_compact_size()?;
    let mut items = Vec::new();
    for _ in 0..count {
        items.push((reader.read_u32()?, reader.read_hash()?));
    }
    Ok(items)
}
```

## 14.5 A minimal synchronizing peer

The function below connects to one peer, performs the handshake, downloads headers and blocks until the active tip equals `stop_at` (in headers-only mode, until the header `stop_at` is known), and answers `ping` and `getheaders` along the way. Without `stop_at`, it stops when the peer has no more headers (headers-only mode) or when nothing has happened for `idle_limit` seconds. Synchronization starts only after the node has accepted the peer's `version`, answered it with `verack` and received the peer's `verack`. Until then it ignores every other message, including a `verack` that arrives before the peer's `version`, and it ignores a second `version` at any time. A target the node already has is reached only when the handshake completes. The node then sends `ping` instead of `getheaders`, and returns at the `pong` that echoes its nonce. Until that `pong` it answers `ping` and ignores everything else. Returning at once could close the connection before the peer has processed the node's `verack`, and Bitcoin Core drops the unprocessed messages of a peer that has disconnected. It fails with an error if the handshake has not completed 60 seconds after the connection opened. Nothing the peer sends can move that deadline. It also fails with an error when it makes no progress for `idle_limit` seconds with a target still unreached, a `getheaders` request still unanswered or that `ping` still unanswered, when the peer stops reading for `idle_limit` seconds, when the oldest block it has requested does not arrive within `BLOCK_DOWNLOAD_TIMEOUT_SECS` (10 minutes) of becoming the oldest, when the peer sends a block that cannot be decoded or that fails validation, when the peer sends a header that fails validation (other than one too far in the future), when the peer is pruned and the next block the node needs is older than it serves, and when the peer breaks the framing rules. It takes the peer's best block to be the start height from its `version`, or the last header the peer has sent if that is higher. The idle limit counts from the handshake, whether or not the peer has sent its last headers, so no peer can keep the node waiting forever. After a full batch of headers that was processed in full, the node asks for more with a locator starting from the batch's last header. If its previous such request already started from that header, with no request from the best header in between, it does not send it again. A batch that is dropped, or that stops at a header too far in the future, is not followed up. Headers whose first parent is unknown are not an answer. The node then asks from its best header, unless its last `getheaders` is still unanswered. While a target is unknown it asks for headers again every 10 seconds, because a peer that is itself still synchronizing does not announce new blocks. The target may be below the peer's tip. Once its header is known, only it and its ancestors are requested, and the target is checked after every message, so the blocks it asked for never carry the tip past the target. It is deliberately simple: one peer, one connection, blocking input and output. It is the reference behaviour the conformance suite's interop test exercises against Bitcoin Core; a production node adds multiple peers, peer discovery, retries elsewhere and persistence.

```rust
/// Outcome of a successful synchronization run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncEnd {
    /// The active tip reached the requested block.
    ReachedTarget,
    /// No target was given and the peer had nothing more to offer.
    Idle,
}

fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Synchronizes `state` from the peer at `address` (host:port). With `download_blocks` false, only
/// headers are synchronized. `idle_limit` is in seconds; zero counts as one.
pub fn sync_from_peer(state: &mut ChainState, address: &str, stop_at: Option<Hash256>, idle_limit: u64, download_blocks: bool) -> std::io::Result<SyncEnd> {
    use std::io::{Error, ErrorKind, Write};
    use std::time::{Duration, Instant};
    let idle_limit = idle_limit.max(1);
    let magic = state.params.magic;
    let mut stream = std::net::TcpStream::connect(address)?;
    let handshake_deadline = Instant::now() + Duration::from_secs(60);
    stream.set_read_timeout(Some(Duration::from_millis(200)))?;
    stream.set_write_timeout(Some(Duration::from_secs(idle_limit)))?;
    let send = |stream: &mut std::net::TcpStream, command: &str, payload: &[u8]| -> std::io::Result<()> {
        stream.write_all(&encode_message(magic, command, payload)).map_err(|e| match e.kind() {
            ErrorKind::WouldBlock | ErrorKind::TimedOut => Error::new(ErrorKind::TimedOut, "peer stopped reading"),
            _ => e,
        })
    };
    // A write timeout is relative, so it is set again before each write that precedes `verack`.
    let bound_by_deadline = |stream: &std::net::TcpStream| -> std::io::Result<()> {
        let remaining = handshake_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(ErrorKind::TimedOut, "handshake did not complete"));
        }
        stream.set_write_timeout(Some(remaining))
    };
    // `write_all` reuses one timeout for every partial write, so writes before `verack` go piece by
    // piece, each bounded by the time left.
    let send_by_deadline = |stream: &mut std::net::TcpStream, command: &str, payload: &[u8]| -> std::io::Result<()> {
        let bytes = encode_message(magic, command, payload);
        let mut written = 0;
        while written < bytes.len() {
            bound_by_deadline(stream)?;
            match stream.write(&bytes[written..]) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(n) => written += n,
                // The next pass fails once the deadline has passed.
                Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    };

    let nonce = sha256(&unix_now().to_le_bytes());
    let version = VersionMessage {
        version: PROTOCOL_VERSION,
        services: NODE_WITNESS,
        timestamp: unix_now(),
        nonce: u64::from_le_bytes(nonce[..8].try_into().unwrap()),
        user_agent: b"/bitcoin-consensus-spec:0.1/".to_vec(),
        start_height: state.tip().height,
        relay: false,
    };
    send_by_deadline(&mut stream, "version", &encode_version(&version))?;

    let mut buffer: Vec<u8> = Vec::new();
    // The peer's `version` passed its check and the node answered it with `verack`.
    let mut version_accepted = false;
    let mut peer_limited = false;
    // The best block the peer is known to have: the start height from its `version`, raised by
    // the headers it sends.
    let mut peer_height = 0;
    let mut handshake_done = false;
    // A getheaders request is outstanding.
    let mut requested_headers = false;
    // The peer answered getheaders with fewer than the maximum number of headers.
    let mut headers_synced = false;
    let mut last_headers_request = Instant::now();
    let mut in_flight = BlocksInFlight::default();
    // Last time the best header or the active tip changed.
    let mut last_progress = Instant::now();
    // Where the locator of the last request after a full batch started. A request from the best
    // header clears it, because its answer can end at that same header and still need following.
    let mut continued_from: Option<Hash256> = None;
    let request_headers = |state: &ChainState, stream: &mut std::net::TcpStream, from: &Hash256| -> std::io::Result<()> {
        send(stream, "getheaders", &encode_getheaders(&block_locator(&state.tree, from), &ZERO_HASH))
    };

    let reached = |state: &ChainState| match stop_at {
        Some(target) if download_blocks => state.tip().hash == target,
        Some(target) => state.tree.get(&target).is_some(),
        None => false,
    };
    // Set when the handshake completes with the target already reached. The node then waits for the
    // `pong` to its `ping`: closing at once can beat the peer to the node's `verack`, and Bitcoin Core
    // drops the messages it has not yet processed from a peer that has disconnected.
    let mut awaiting_pong = false;
    let ping_nonce = &nonce[8..16];

    loop {
        let progress_before = (state.best_header().hash, state.tip().hash);
        // Read what is available; check each frame header as soon as it is complete.
        let mut chunk = [0u8; 65536];
        match std::io::Read::read(&mut stream, &mut chunk) {
            Ok(0) => return Err(Error::new(ErrorKind::UnexpectedEof, "peer closed the connection")),
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {}
            Err(e) => return Err(e),
        }
        let mut messages = Vec::new();
        while buffer.len() >= 24 {
            let (_, length) = check_frame_header(&buffer[..24], magic)?;
            if buffer.len() < 24 + length {
                break;
            }
            let frame: Vec<u8> = buffer.drain(..24 + length).collect();
            if let Some(message) = decode_frame(&frame, magic)? {
                messages.push(message);
            }
        }

        for message in messages {
            // A read or an earlier reply can end past the deadline, so check it before each message.
            if !handshake_done {
                bound_by_deadline(&stream)?;
            }
            match message.command.as_str() {
                // A repeated `version` is ignored (14.2).
                "version" if !version_accepted => {
                    let theirs = decode_version(&message.payload).map_err(|e| Error::new(ErrorKind::InvalidData, e.0))?;
                    if theirs.version < MIN_PEER_PROTO_VERSION {
                        return Err(Error::new(ErrorKind::InvalidData, "peer version too old"));
                    }
                    peer_limited = is_limited_peer(theirs.services);
                    peer_height = theirs.start_height;
                    send_by_deadline(&mut stream, "sendheaders", &[])?;
                    send_by_deadline(&mut stream, "verack", &[])?;
                    version_accepted = true;
                }
                // A `verack` before the peer's `version` is ignored (14.2). So is a repeated one, so it
                // cannot restart the idle clock.
                "verack" if version_accepted && !handshake_done => {
                    handshake_done = true;
                    stream.set_write_timeout(Some(Duration::from_secs(idle_limit)))?;
                    // The idle limit counts from here.
                    last_progress = Instant::now();
                    if reached(state) {
                        send(&mut stream, "ping", ping_nonce)?;
                        awaiting_pong = true;
                    } else {
                        request_headers(state, &mut stream, &state.best_header().hash)?;
                        requested_headers = true;
                        last_headers_request = Instant::now();
                    }
                }
                // Anything else before `verack` is ignored (14.2).
                _ if !handshake_done => {}
                "pong" if awaiting_pong && message.payload.get(..8) == Some(ping_nonce) => return Ok(SyncEnd::ReachedTarget),
                "ping" => {
                    if let Some(nonce) = message.payload.get(..8) {
                        send(&mut stream, "pong", nonce)?;
                    }
                }
                // Nothing may move the tip off the target while the node waits for its `pong`.
                _ if awaiting_pong => {}
                "getheaders" => {
                    if let Ok((locator, stop)) = decode_getheaders(&message.payload) {
                        if let Some(headers) = answer_getheaders(&state.tree, &locator, &stop) {
                            send(&mut stream, "headers", &encode_headers(&headers))?;
                        }
                    }
                }
                "headers" => {
                    let headers = decode_headers(&message.payload).map_err(|e| Error::new(ErrorKind::InvalidData, e.0))?;
                    if !headers_pow_and_chain_valid(&state.params.consensus, &headers) {
                        return Err(Error::new(ErrorKind::InvalidData, "peer sent headers with invalid proof of work or not in a chain"));
                    }
                    // Not an answer: the peer announced a block whose parent the node lacks (14.3).
                    if headers.first().map_or(false, |first| state.tree.get(&first.prev_block).is_none()) {
                        if !requested_headers {
                            request_headers(state, &mut stream, &state.best_header().hash)?;
                            continued_from = None;
                            requested_headers = true;
                            last_headers_request = Instant::now();
                        }
                        continue;
                    }
                    requested_headers = false;
                    if let Some(first) = headers.first() {
                        peer_height = peer_height.max(state.tree.entries[&first.prev_block].height + headers.len() as i32);
                    }
                    let full_batch = headers.len() == MAX_HEADERS_RESULTS;
                    let processed = headers_message_acceptable(state, &headers)
                        && match state.process_headers(&headers, unix_now()) {
                            Ok(()) => true,
                            // The header may be valid once the clock has caught up, so the peer is not to blame.
                            Err((_, HeaderError::Failed(failure))) if failure.kind == FailureKind::Temporary => false,
                            Err((index, error)) => {
                                let reason = match error {
                                    HeaderError::Failed(failure) => failure.reason,
                                    HeaderError::Orphan => "prev-blk-not-found".to_string(),
                                };
                                let hash = hash_to_display(&headers[index].hash());
                                return Err(Error::new(ErrorKind::InvalidData, format!("peer sent an invalid header {hash}: {reason}")));
                            }
                        };
                    if !full_batch {
                        headers_synced = true;
                    } else if processed {
                        // Not from the best header: it stays put while the batch is already known or
                        // on a branch with less work, so the peer would send the same batch again.
                        let last = headers[MAX_HEADERS_RESULTS - 1].hash();
                        // Asking from `last` twice in a row would repeat the request.
                        if continued_from != Some(last) {
                            request_headers(state, &mut stream, &last)?;
                            continued_from = Some(last);
                            requested_headers = true;
                            last_headers_request = Instant::now();
                        }
                    }
                }
                "inv" => {
                    if let Ok(items) = decode_inv(&message.payload) {
                        // `!` on an integer is bitwise NOT: this clears the witness flag.
                        if items.iter().any(|(kind, hash)| (*kind & !MSG_WITNESS_FLAG) == MSG_BLOCK && state.tree.get(hash).is_none()) {
                            request_headers(state, &mut stream, &state.best_header().hash)?;
                            continued_from = None;
                            requested_headers = true;
                            last_headers_request = Instant::now();
                        }
                    }
                }
                "block" => {
                    let block = deserialize_block(&message.payload).map_err(|e| Error::new(ErrorKind::InvalidData, format!("undecodable block: {}", e.0)))?;
                    let hash = block.hash();
                    let was_requested = in_flight.receive(&hash, Instant::now());
                    let segwit_active = state.tree.get(&block.header.prev_block).map(|p| p.height + 1 >= state.params.consensus.segwit_height);
                    let failure = if segwit_active.map_or(false, |active| is_block_mutated(&block, active)) {
                        Some("mutated block".to_string())
                    } else if !p2p_block_work_acceptable(state, &block.header) {
                        None
                    } else {
                        match state.process_block(block, unix_now(), was_requested) {
                            BlockOutcome::Rejected(failure) => Some(failure.reason),
                            _ => None,
                        }
                    };
                    // Bitcoin Core disconnects a peer that sends an invalid block; so does the reference.
                    if let Some(reason) = failure {
                        return Err(Error::new(ErrorKind::InvalidData, format!("peer sent an invalid block {}: {reason}", hash_to_display(&hash))));
                    }
                }
                _ => {}
            }
            // One read can complete several messages. Stop before a later one moves the tip past the target.
            if handshake_done && !awaiting_pong && reached(state) {
                return Ok(SyncEnd::ReachedTarget);
            }
        }

        if (state.best_header().hash, state.tip().hash) != progress_before {
            last_progress = Instant::now();
        }
        if !handshake_done {
            if Instant::now() >= handshake_deadline {
                return Err(Error::new(ErrorKind::TimedOut, "handshake did not complete"));
            }
            continue;
        }
        // Headers-only mode without a target ends once the peer has no more headers.
        if !download_blocks && headers_synced && !requested_headers && stop_at.is_none() {
            return Ok(SyncEnd::Idle);
        }
        // While the target is unknown, ask again from time to time.
        if let Some(target) = stop_at {
            if headers_synced && !requested_headers && state.tree.get(&target).is_none() && last_headers_request.elapsed().as_secs() >= 10 {
                request_headers(state, &mut stream, &state.best_header().hash)?;
                continued_from = None;
                requested_headers = true;
                last_headers_request = Instant::now();
            }
        }
        // Give up on a peer that does not deliver a requested block.
        if in_flight.timed_out(Instant::now()) {
            return Err(Error::new(ErrorKind::TimedOut, "requested block not delivered"));
        }
        // Request missing blocks, oldest first, along the chain to the target once its header is
        // known and along the best header chain before that. A block past the target that arrived
        // before it would be connected in the same activation, carrying the tip past the target.
        if download_blocks && in_flight.len() < MAX_BLOCKS_IN_TRANSIT_PER_PEER {
            let goal = match stop_at {
                Some(target) if state.tree.get(&target).is_some() => target,
                _ => state.best_header().hash,
            };
            let goal_height = state.tree.entries[&goal].height;
            let start = state.tree.entries[&state.find_fork(&goal)].height + 1;
            let mut wanted = Vec::new();
            for height in start..=goal_height {
                if in_flight.len() + wanted.len() >= MAX_BLOCKS_IN_TRANSIT_PER_PEER {
                    break;
                }
                let entry = state.tree.ancestor(&goal, height).unwrap();
                if entry.block.is_none() && !entry.failed && !in_flight.contains(&entry.hash) {
                    // A pruned peer disconnects a node that asks for an older block (14.4), and there
                    // is no other peer to ask.
                    if peer_limited && !limited_peer_serves(peer_height, height) {
                        return Err(Error::new(ErrorKind::Other, format!("peer is pruned and cannot serve the block at height {height}")));
                    }
                    wanted.push(entry.hash);
                }
            }
            if !wanted.is_empty() {
                let items: Vec<(u32, Hash256)> = wanted.iter().map(|h| (MSG_WITNESS_BLOCK, *h)).collect();
                send(&mut stream, "getdata", &encode_inv(&items))?;
                let now = Instant::now();
                for hash in wanted {
                    in_flight.request(hash, now);
                }
            }
        }
        // No block in flight and no progress for `idle_limit` seconds: done without a target, stuck
        // with one. This holds whether or not the headers are synchronized, so a peer that never
        // answers `getheaders` cannot keep the node waiting.
        if in_flight.is_empty() && last_progress.elapsed().as_secs() >= idle_limit {
            return match stop_at {
                None if !requested_headers => Ok(SyncEnd::Idle),
                None => Err(Error::new(ErrorKind::TimedOut, "getheaders not answered")),
                Some(_) if awaiting_pong => Err(Error::new(ErrorKind::TimedOut, "ping not answered")),
                Some(_) => Err(Error::new(ErrorKind::TimedOut, "no progress towards the target block")),
            };
        }
    }
}
```

## 14.6 DNS seeds and ports

To find peers, Bitcoin Core v32.1 queries these DNS seeds (Core: `vSeeds`, `src/kernel/chainparams.cpp`):

| Network | Seeds |
|---|---|
| main | `dnsseed.bluematt.me`, `seed.bitcoin.jonasschnelli.ch`, `seed.btc.petertodd.net`, `seed.bitcoin.sprovoost.nl`, `dnsseed.emzy.de`, `seed.bitcoin.wiz.biz`, `seed.mainnet.achownodes.xyz` |
| testnet3 | `testnet-seed.bitcoin.jonasschnelli.ch`, `seed.tbtc.petertodd.net`, `testnet-seed.bluematt.me`, `seed.testnet.achownodes.xyz` |
| testnet4 | `seed.testnet4.bitcoin.sprovoost.nl`, `seed.testnet4.wiz.biz` |
| signet (default challenge) | `seed.signet.bitcoin.sprovoost.nl`, `seed.signet.achownodes.xyz` |

Default ports are in chapter 12. Peer discovery is not part of consensus; any source of honest peers works, and a node SHOULD connect to several, because a single peer can withhold the best chain.

## 14.7 Tests

Three tests play a peer that never lets the synchronization finish on its own: one that never answers `getheaders`, one that answers every `getheaders` with the same 2,000 headers, and one that stops reading. `sync_from_peer` must return once its idle limit has passed. One gives the node its starting tip, genesis, as the target, in both modes. The node must complete the handshake, send `ping` and ask for nothing else, and it must stop at the `pong`, or fail at the idle limit when no `pong` comes. One plays an honest peer whose chain forks 2,100 headers below the node's best header and has more work: the node must end with the peer's tip as its best header. Another plays a peer that extends its chain after the node has asked from that chain's last header, then announces it with an `inv`: the node must follow the batch that again ends at that header. Two more play a peer that sends a header before the handshake completes: one sends it before its `verack`, the other sends `verack` and the header before its `version`. The node must take neither header. One checks the command field rule of section 14.1: `decode_frame` drops each kind of malformed field, and a node whose peer answers `getheaders` with a header in a frame whose command field is `headers`, four zero bytes and `x` must not take it. One times blocks in flight on a simulated clock: 16 blocks requested together, each delivered just inside `BLOCK_DOWNLOAD_TIMEOUT_SECS` after the one before, must never time out, while a block that waits the whole limit from its request must, even when a block requested after it has arrived. One plays a peer that answers `getheaders` with a header that fails validation. The node must fail for a `time-too-old` header, keeping the header before it, and for a header with invalid proof of work, but not for a header too far in the future. One plays a peer that announces a header whose parent the node lacks: the node must ask again from its best header and end with the announced header. When such a header is the only answer to `getheaders`, the node must not ask a second time. One plays a pruned peer with 300 headers: the node must fail without asking it for a block. It then plays a pruned peer whose best block is at height 5, while the node has 700 headers: the node must ask it for the blocks up to 5. The last two serve headers from a chain of 2,001 connected blocks, with a side branch and two headers past the active tip. One calls `answer_getheaders` for each rule of section 14.3. The other plays a peer that sends `getheaders` to the node, including one that gets no answer and one that cannot be decoded, and checks the bytes of every `headers` message the node sends back.

```rust
#[cfg(test)]
mod sync_tests {
    use super::*;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc};
    use std::time::{Duration, Instant};

    fn regtest() -> ChainState {
        ChainState::new(network_params(Network::Regtest, &NetworkOptions::default()).unwrap())
    }

    /// The peer's `version`, then `before_verack`, then its `verack`.
    fn handshake(before_verack: &[u8]) -> Vec<u8> {
        handshake_with(NODE_NETWORK | NODE_WITNESS, 0, before_verack)
    }

    /// `handshake` from a peer offering `services` with its best block at `start_height`.
    fn handshake_with(services: u64, start_height: i32, before_verack: &[u8]) -> Vec<u8> {
        let magic = regtest().params.magic;
        let version = VersionMessage {
            version: PROTOCOL_VERSION,
            services,
            timestamp: 0,
            nonce: 1,
            user_agent: Vec::new(),
            start_height,
            relay: false,
        };
        [encode_message(magic, "version", &encode_version(&version)), before_verack.to_vec(), encode_message(magic, "verack", &[])].concat()
    }

    /// `count` regtest headers extending `parent`. Every merkle root is `tag` repeated, so chains with
    /// different tags fork at `parent`.
    fn headers_on(parent: &BlockHeader, count: usize, tag: u8) -> Vec<BlockHeader> {
        let pow_limit = regtest().params.consensus.pow_limit;
        let mut headers: Vec<BlockHeader> = Vec::with_capacity(count);
        for _ in 0..count {
            let parent = headers.last().unwrap_or(parent);
            let mut header = BlockHeader { version: 0x2000_0000, prev_block: parent.hash(), merkle_root: [tag; 32], time: parent.time + 600, bits: parent.bits, nonce: 0 };
            while !check_proof_of_work(&header.hash(), header.bits, pow_limit) {
                header.nonce += 1;
            }
            headers.push(header);
        }
        headers
    }

    /// A regtest header extending genesis.
    fn header_on_genesis() -> BlockHeader {
        headers_on(&regtest().params.genesis.header, 1, 0)[0]
    }

    /// Plays the peer on a free local port: answers the node's `version` with `reply`, then hands
    /// every later message to `script`. Returns the address to connect to.
    fn scripted_peer(reply: Vec<u8>, mut script: impl FnMut(&mut TcpStream, &Message) + Send + 'static) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let magic = regtest().params.magic;
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            loop {
                let mut frame = vec![0u8; 24];
                if stream.read_exact(&mut frame).is_err() {
                    return;
                }
                let (_, length) = check_frame_header(&frame, magic).unwrap();
                frame.resize(24 + length, 0);
                if stream.read_exact(&mut frame[24..]).is_err() {
                    return;
                }
                let message = decode_frame(&frame, magic).unwrap().unwrap();
                if message.command == "version" {
                    let _ = stream.write_all(&reply);
                } else {
                    script(&mut stream, &message);
                }
            }
        });
        address
    }

    /// Runs `sync_from_peer` on a fresh regtest state. Fails the test if it is still running after 30 seconds.
    fn sync(address: String, stop_at: Option<Hash256>, idle_limit: u64, download_blocks: bool) -> (std::io::Result<SyncEnd>, ChainState) {
        sync_from(regtest(), address, stop_at, idle_limit, download_blocks)
    }

    /// Runs `sync_from_peer` on `state`. Fails the test if it is still running after 30 seconds.
    fn sync_from(mut state: ChainState, address: String, stop_at: Option<Hash256>, idle_limit: u64, download_blocks: bool) -> (std::io::Result<SyncEnd>, ChainState) {
        let (done, result) = mpsc::channel();
        std::thread::spawn(move || {
            let end = sync_from_peer(&mut state, &address, stop_at, idle_limit, download_blocks);
            let _ = done.send((end, state));
        });
        result.recv_timeout(Duration::from_secs(30)).expect("sync_from_peer is still waiting")
    }

    #[test]
    fn unanswered_getheaders_ends_at_the_idle_limit() {
        for stop_at in [None, Some([1u8; 32])] {
            let (end, _) = sync(scripted_peer(handshake(&[]), |_, _| {}), stop_at, 1, true);
            assert_eq!(end.unwrap_err().kind(), ErrorKind::TimedOut);
        }
    }

    #[test]
    fn a_target_at_the_starting_tip_is_reached_after_the_handshake() {
        let params = regtest().params;
        let (magic, genesis) = (params.magic, params.genesis.header.hash());
        for (answers_ping, download_blocks) in [(true, true), (true, false), (false, true)] {
            let (sender, received) = mpsc::channel();
            let address = scripted_peer(handshake(&[]), move |stream, message| {
                let _ = sender.send(message.command.clone());
                if answers_ping && message.command == "ping" {
                    let _ = stream.write_all(&encode_message(magic, "pong", &message.payload));
                }
            });
            let (end, state) = sync(address, Some(genesis), 1, download_blocks);
            if answers_ping {
                assert_eq!(end.unwrap(), SyncEnd::ReachedTarget);
            } else {
                let error = end.unwrap_err();
                assert_eq!((error.kind(), error.to_string()), (ErrorKind::TimedOut, "ping not answered".to_string()));
            }
            assert_eq!(state.tip().hash, genesis);
            // The node completes the handshake, asks for nothing, and stops at the `pong`.
            assert_eq!(received.try_iter().collect::<Vec<_>>(), ["sendheaders", "verack", "ping"]);
        }
    }

    #[test]
    fn a_repeated_full_batch_is_not_requested_again() {
        let params = regtest().params;
        let headers = headers_on(&params.genesis.header, MAX_HEADERS_RESULTS, 0);
        let last = headers.last().unwrap().hash();
        let reply = encode_message(params.magic, "headers", &encode_headers(&headers));
        for stop_at in [None, Some([1u8; 32])] {
            let requests = Arc::new(AtomicUsize::new(0));
            let counter = requests.clone();
            let reply = reply.clone();
            let address = scripted_peer(handshake(&[]), move |stream, message| {
                if message.command == "getheaders" {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let _ = stream.write_all(&reply);
                }
            });
            let (end, state) = sync(address, stop_at, 1, false);
            match stop_at {
                None => assert_eq!(end.unwrap(), SyncEnd::Idle),
                Some(_) => assert_eq!(end.unwrap_err().kind(), ErrorKind::TimedOut),
            }
            assert_eq!(state.best_header().hash, last);
            assert_eq!(requests.load(Ordering::SeqCst), 2);
        }
    }

    #[test]
    fn a_branch_forking_far_below_the_best_header_is_followed() {
        let params = regtest().params;
        let shared = headers_on(&params.genesis.header, 2100, 0);
        let ours = headers_on(shared.last().unwrap(), 2100, 1);
        let theirs = headers_on(shared.last().unwrap(), 2200, 2);
        let mut state = regtest();
        state.process_headers(&[shared.clone(), ours].concat(), unix_now()).unwrap();
        // The peer's chain, indexed by height, and an honest answer to `getheaders` from it.
        let chain = [vec![params.genesis.header], shared, theirs].concat();
        let hashes: Vec<Hash256> = chain.iter().map(|header| header.hash()).collect();
        let tip = *hashes.last().unwrap();
        let magic = params.magic;
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        let address = scripted_peer(handshake(&[]), move |stream, message| {
            if message.command == "getheaders" {
                counter.fetch_add(1, Ordering::SeqCst);
                let (locator, _) = decode_getheaders(&message.payload).unwrap();
                let fork = locator.iter().find_map(|hash| hashes.iter().position(|h| h == hash)).unwrap_or(0);
                let batch: Vec<BlockHeader> = chain[fork + 1..].iter().take(MAX_HEADERS_RESULTS).copied().collect();
                let _ = stream.write_all(&encode_message(magic, "headers", &encode_headers(&batch)));
            }
        });
        let (end, state) = sync_from(state, address, None, 5, false);
        assert_eq!(end.unwrap(), SyncEnd::Idle);
        assert_eq!(state.best_header().hash, tip);
        // The locator from the best header at 4,200 reaches the peer's chain only at height 96, so the
        // first answer is all known headers. The second (2,097 to 4,096) has less work than the best
        // header, and the third (to 4,300) is short.
        assert_eq!(requests.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn a_batch_ending_where_an_earlier_request_started_is_followed_after_an_inv() {
        let params = regtest().params;
        let ours = headers_on(&params.genesis.header, 2001, 1);
        let theirs = headers_on(&params.genesis.header, 2002, 2);
        let tip = theirs.last().unwrap().hash();
        let mut state = regtest();
        state.process_headers(&ours, unix_now()).unwrap();
        // The peer has 2,000 headers until it has sent an empty batch, then 2,002 and an `inv` for its tip.
        let magic = params.magic;
        let mut chain = [vec![params.genesis.header], theirs[..2000].to_vec()].concat();
        let mut hashes: Vec<Hash256> = chain.iter().map(|header| header.hash()).collect();
        let address = scripted_peer(handshake(&[]), move |stream, message| {
            if message.command == "getheaders" {
                let (locator, _) = decode_getheaders(&message.payload).unwrap();
                let fork = locator.iter().find_map(|hash| hashes.iter().position(|h| h == hash)).unwrap_or(0);
                let batch: Vec<BlockHeader> = chain[fork + 1..].iter().take(MAX_HEADERS_RESULTS).copied().collect();
                let _ = stream.write_all(&encode_message(magic, "headers", &encode_headers(&batch)));
                if batch.is_empty() && chain.len() == 2001 {
                    chain.extend_from_slice(&theirs[2000..]);
                    hashes.extend(theirs[2000..].iter().map(|header| header.hash()));
                    let _ = stream.write_all(&encode_message(magic, "inv", &encode_inv(&[(MSG_BLOCK, tip)])));
                }
            }
        });
        let (end, state) = sync_from(state, address, Some(tip), 5, false);
        assert_eq!(end.unwrap(), SyncEnd::ReachedTarget);
        assert_eq!(state.best_header().hash, tip);
    }

    #[test]
    fn headers_before_verack_are_ignored() {
        let magic = regtest().params.magic;
        let early = encode_message(magic, "headers", &encode_headers(&[header_on_genesis()]));
        let empty = encode_message(magic, "headers", &encode_headers(&[]));
        let address = scripted_peer(handshake(&early), move |stream, message| {
            if message.command == "getheaders" {
                let _ = stream.write_all(&empty);
            }
        });
        let (end, state) = sync(address, None, 1, false);
        assert_eq!(end.unwrap(), SyncEnd::Idle);
        assert_eq!(state.best_header().hash, regtest().params.genesis.header.hash());
    }

    #[test]
    fn a_malformed_command_field_is_dropped() {
        let magic = regtest().params.magic;
        let with_field = |field: &[u8; 12], payload: &[u8]| {
            let mut frame = encode_message(magic, "", payload);
            frame[4..16].copy_from_slice(field);
            frame
        };
        for field in [b"headers\0\0\0\0\0", b"abcdefghijkl", b"a b~\0\0\0\0\0\0\0\0"] {
            let command = String::from_utf8(field.iter().copied().take_while(|&b| b != 0).collect()).unwrap();
            assert_eq!(decode_frame(&with_field(field, &[]), magic).unwrap(), Some(Message { command, payload: Vec::new() }));
        }
        for field in [b"headers\0\0\0\0x", b"\0headers\0\0\0\0", b"head\x1fers\0\0\0\0", b"headers\x7f\0\0\0\0", b"headers\x80\0\0\0\0"] {
            assert_eq!(decode_frame(&with_field(field, &[]), magic).unwrap(), None);
        }
        // The node must not take a header that arrives under a malformed command.
        let dropped = with_field(b"headers\0\0\0\0x", &encode_headers(&[header_on_genesis()]));
        let answer = [dropped, encode_message(magic, "headers", &encode_headers(&[]))].concat();
        let address = scripted_peer(handshake(&[]), move |stream, message| {
            if message.command == "getheaders" {
                let _ = stream.write_all(&answer);
            }
        });
        let (end, state) = sync(address, None, 1, false);
        assert_eq!(end.unwrap(), SyncEnd::Idle);
        assert_eq!(state.best_header().hash, regtest().params.genesis.header.hash());
    }

    #[test]
    fn a_verack_before_version_does_not_start_synchronization() {
        let magic = regtest().params.magic;
        let early = [encode_message(magic, "verack", &[]), encode_message(magic, "headers", &encode_headers(&[header_on_genesis()]))].concat();
        let empty = encode_message(magic, "headers", &encode_headers(&[]));
        let address = scripted_peer([early, handshake(&[])].concat(), move |stream, message| {
            if message.command == "getheaders" {
                let _ = stream.write_all(&empty);
            }
        });
        let (end, state) = sync(address, None, 1, false);
        assert_eq!(end.unwrap(), SyncEnd::Idle);
        assert_eq!(state.best_header().hash, regtest().params.genesis.header.hash());
    }

    #[test]
    fn a_peer_that_stops_reading_ends_at_the_write_timeout() {
        let magic = regtest().params.magic;
        let pings: Vec<u8> = (0..4096u64).flat_map(|nonce| encode_message(magic, "ping", &nonce.to_le_bytes())).collect();
        // From the first getheaders on, the peer only sends pings, so the node's pongs pile up.
        let address = scripted_peer(handshake(&[]), move |stream, message| {
            if message.command == "getheaders" {
                while stream.write_all(&pings).is_ok() {}
            }
        });
        let (end, _) = sync(address, None, 5, true);
        let error = end.unwrap_err();
        assert_eq!((error.kind(), error.to_string()), (ErrorKind::TimedOut, "peer stopped reading".to_string()));
    }

    #[test]
    fn a_header_failing_validation_ends_the_sync() {
        let params = regtest().params;
        let (magic, genesis, pow_limit) = (params.magic, params.genesis.header, params.consensus.pow_limit);
        let mine = |mut header: BlockHeader| {
            while !check_proof_of_work(&header.hash(), header.bits, pow_limit) {
                header.nonce += 1;
            }
            header
        };
        let good = header_on_genesis();
        // No later than the median time past of its parent.
        let too_old = mine(BlockHeader { prev_block: good.hash(), time: genesis.time, ..good });
        let mut high_hash = good;
        while check_proof_of_work(&high_hash.hash(), high_hash.bits, pow_limit) {
            high_hash.nonce += 1;
        }
        let future = mine(BlockHeader { time: (unix_now() + 3 * 60 * 60) as u32, ..good });
        let answering = |batch: Vec<BlockHeader>| {
            let reply = encode_message(magic, "headers", &encode_headers(&batch));
            scripted_peer(handshake(&[]), move |stream, message| {
                if message.command == "getheaders" {
                    let _ = stream.write_all(&reply);
                }
            })
        };
        let (end, state) = sync(answering(vec![good, too_old]), None, 1, false);
        let error = end.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert!(error.to_string().ends_with("time-too-old"), "{error}");
        assert_eq!(state.best_header().hash, good.hash());
        let (end, _) = sync(answering(vec![high_hash]), None, 1, false);
        assert_eq!(end.unwrap_err().kind(), ErrorKind::InvalidData);
        // A header too far in the future is dropped, but the peer is not to blame.
        let (end, state) = sync(answering(vec![future]), None, 1, false);
        assert_eq!(end.unwrap(), SyncEnd::Idle);
        assert_eq!(state.best_header().hash, genesis.hash());
    }

    #[test]
    fn headers_that_do_not_connect_are_followed_from_the_best_header() {
        let params = regtest().params;
        let magic = params.magic;
        let chain = headers_on(&params.genesis.header, 3, 0);
        let tip = chain[2].hash();
        let headers = move |range: &[BlockHeader]| encode_message(magic, "headers", &encode_headers(range));
        // The first answer is the first header, followed by an announcement of the third. The
        // second request must start from the first header.
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        let peer_chain = chain.clone();
        let address = scripted_peer(handshake(&[]), move |stream, message| {
            if message.command == "getheaders" {
                let (locator, _) = decode_getheaders(&message.payload).unwrap();
                let reply = match counter.fetch_add(1, Ordering::SeqCst) {
                    0 => [headers(&peer_chain[..1]), headers(&peer_chain[2..])].concat(),
                    _ if locator[0] == peer_chain[0].hash() => headers(&peer_chain[1..]),
                    _ => Vec::new(),
                };
                let _ = stream.write_all(&reply);
            }
        });
        let (end, state) = sync(address, Some(tip), 5, false);
        assert_eq!(end.unwrap(), SyncEnd::ReachedTarget);
        assert_eq!(state.best_header().hash, tip);
        assert_eq!(requests.load(Ordering::SeqCst), 2);

        // Headers that do not connect are not the answer, and while a request is unanswered the node
        // does not send another.
        let announcement = headers(&chain[2..]);
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        let address = scripted_peer(handshake(&[]), move |stream, message| {
            if message.command == "getheaders" {
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(&announcement);
            }
        });
        let (end, state) = sync(address, None, 1, false);
        let error = end.unwrap_err();
        assert_eq!((error.kind(), error.to_string()), (ErrorKind::TimedOut, "getheaders not answered".to_string()));
        assert_eq!(state.best_header().hash, params.genesis.header.hash());
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_pruned_peer_is_not_asked_for_old_blocks() {
        assert!(is_limited_peer(NODE_NETWORK_LIMITED | NODE_WITNESS));
        assert!(!is_limited_peer(NODE_NETWORK | NODE_NETWORK_LIMITED | NODE_WITNESS));
        assert!(!is_limited_peer(NODE_WITNESS));
        assert!(limited_peer_serves(300, 15) && !limited_peer_serves(300, 14));
        let params = regtest().params;
        let magic = params.magic;
        let reply = encode_message(magic, "headers", &encode_headers(&headers_on(&params.genesis.header, 300, 0)));
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        let address = scripted_peer(handshake_with(NODE_NETWORK_LIMITED | NODE_WITNESS, 0, &[]), move |stream, message| match message.command.as_str() {
            "getheaders" => {
                let _ = stream.write_all(&reply);
            }
            "getdata" => {
                counter.fetch_add(1, Ordering::SeqCst);
            }
            _ => {}
        });
        let (end, state) = sync(address, None, 5, true);
        assert_eq!(end.unwrap_err().to_string(), "peer is pruned and cannot serve the block at height 1");
        assert_eq!(state.best_header().height, 300);
        assert_eq!(requests.load(Ordering::SeqCst), 0);

        // What the peer serves depends on its best block, here at 5, not on the node's best header.
        let chain = headers_on(&params.genesis.header, 700, 0);
        let mut state = regtest();
        state.process_headers(&chain, unix_now()).unwrap();
        let address = scripted_peer(handshake_with(NODE_NETWORK_LIMITED | NODE_WITNESS, 5, &[]), |stream, message| {
            if message.command == "getdata" {
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        });
        let (end, _) = sync_from(state, address, Some(chain[4].hash()), 5, true);
        assert_eq!(end.unwrap_err().to_string(), "peer closed the connection");
    }

    #[test]
    fn only_the_oldest_block_in_flight_is_timed() {
        let limit = Duration::from_secs(BLOCK_DOWNLOAD_TIMEOUT_SECS);
        let step = limit - Duration::from_secs(1);
        let start = Instant::now();
        let mut in_flight = BlocksInFlight::default();
        for i in 0..MAX_BLOCKS_IN_TRANSIT_PER_PEER as u8 {
            in_flight.request([i; 32], start);
        }
        // Each block arrives just inside the limit after the one before it, so the last one arrives
        // almost 16 limits after its request.
        let mut now = start;
        for i in 0..MAX_BLOCKS_IN_TRANSIT_PER_PEER as u8 {
            now += step;
            assert!(!in_flight.timed_out(now));
            assert!(in_flight.receive(&[i; 32], now));
        }
        assert!(in_flight.is_empty() && !in_flight.timed_out(now + limit));
        assert!(!in_flight.receive(&[0; 32], now));

        // With nothing in flight, the clock starts at the request. A block arriving out of order
        // does not restart it.
        in_flight.request([1; 32], now);
        in_flight.request([2; 32], now);
        assert!(in_flight.receive(&[2; 32], now + step));
        assert!(!in_flight.timed_out(now + step));
        assert!(in_flight.timed_out(now + limit));
    }

    /// The headers of the chain `serving_state` builds.
    struct Served {
        /// The active chain, indexed by height.
        active: Vec<BlockHeader>,
        /// Two headers forking from the active chain at height 2.
        side: Vec<BlockHeader>,
        /// Two headers extending the active tip.
        ahead: Vec<BlockHeader>,
    }

    /// A regtest state whose active chain is 2,001 blocks holding only a coinbase. It also has the
    /// headers, but not the blocks, of a side branch and of two descendants of its tip.
    fn serving_state() -> (ChainState, Served) {
        let mut state = regtest();
        let pow_limit = state.params.consensus.pow_limit;
        let mut active = vec![state.params.genesis.header];
        for height in 1..=2001 {
            let parent = active[height - 1];
            let coinbase = Transaction {
                version: 1,
                inputs: vec![TxIn { prevout: OutPoint::null(), script_sig: [push_int(height as i64), vec![0, 0]].concat(), sequence: 0xffff_ffff, witness: Vec::new() }],
                outputs: vec![TxOut { value: 0, script_pubkey: vec![OP_1] }],
                lock_time: 0,
            };
            let mut header = BlockHeader { version: 0x2000_0000, prev_block: parent.hash(), merkle_root: coinbase.txid(), time: parent.time + 600, bits: parent.bits, nonce: 0 };
            while !check_proof_of_work(&header.hash(), header.bits, pow_limit) {
                header.nonce += 1;
            }
            assert_eq!(state.process_block(Block { header, transactions: vec![coinbase] }, unix_now(), true), BlockOutcome::Accepted);
            active.push(header);
        }
        let side = headers_on(&active[2], 2, 1);
        let ahead = headers_on(&active[2001], 2, 1);
        state.process_headers(&side, unix_now()).unwrap();
        state.process_headers(&ahead, unix_now()).unwrap();
        assert_eq!(state.tip().hash, active[2001].hash());
        (state, Served { active, side, ahead })
    }

    #[test]
    fn getheaders_is_answered_from_the_active_chain() {
        let (state, served) = serving_state();
        let (tree, active) = (&state.tree, &served.active);
        let unknown = [7u8; 32];
        // An empty locator gets the stop hash's header if it is on the active chain, and no answer otherwise.
        assert_eq!(answer_getheaders(tree, &[], &active[3].hash()), Some(vec![active[3]]));
        for stop in [served.side[0].hash(), served.ahead[0].hash(), unknown] {
            assert_eq!(answer_getheaders(tree, &[], &stop), None);
        }
        // Unknown and side-branch hashes are skipped, and the answer ends at the stop hash.
        let locator = [unknown, served.side[1].hash(), active[2].hash(), active[0].hash()];
        assert_eq!(answer_getheaders(tree, &locator, &active[5].hash()), Some(active[3..=5].to_vec()));
        // With no usable hash the answer starts after genesis, and it holds at most 2,000 headers.
        assert_eq!(answer_getheaders(tree, &[unknown, served.side[1].hash()], &ZERO_HASH), Some(active[1..=2000].to_vec()));
        // A stop hash off the active chain does not end the answer early.
        assert_eq!(answer_getheaders(tree, &[active[1998].hash()], &served.side[0].hash()), Some(active[1999..].to_vec()));
        // A header past the active tip stands for the tip, so a peer that is ahead gets nothing.
        assert_eq!(answer_getheaders(tree, &[served.ahead[1].hash(), active[0].hash()], &ZERO_HASH), Some(Vec::new()));
    }

    #[test]
    fn a_peer_asking_for_headers_gets_them_from_the_active_chain() {
        let (state, served) = serving_state();
        let magic = state.params.magic;
        let active = served.active.clone();
        let requests = [
            encode_message(magic, "getheaders", &encode_getheaders(&[active[2].hash()], &active[5].hash())),
            // Neither of the next two gets an answer.
            encode_message(magic, "getheaders", &encode_getheaders(&[], &served.side[0].hash())),
            encode_message(magic, "getheaders", &[0u8; 5]),
            encode_message(magic, "getheaders", &encode_getheaders(&[], &active[4].hash())),
            encode_message(magic, "ping", &7u64.to_le_bytes()),
        ]
        .concat();
        let empty = encode_message(magic, "headers", &[0]);
        let (sender, received) = mpsc::channel();
        // The node's own `getheaders` is answered only after the `pong`, which ends its run.
        let address = scripted_peer(handshake(&[]), move |stream, message| match message.command.as_str() {
            "getheaders" => {
                let _ = stream.write_all(&requests);
            }
            "headers" | "pong" => {
                let _ = sender.send((message.command.clone(), message.payload.clone()));
                if message.command == "pong" {
                    let _ = stream.write_all(&empty);
                }
            }
            _ => {}
        });
        let (end, _) = sync_from(state, address, None, 5, false);
        assert_eq!(end.unwrap(), SyncEnd::Idle);
        // A `headers` payload as Bitcoin Core sends it: the count, then each header and a zero transaction count.
        let wire = |headers: &[BlockHeader]| -> Vec<u8> {
            let mut out = vec![headers.len() as u8];
            for header in headers {
                out.extend_from_slice(&header.serialize());
                out.push(0);
            }
            out
        };
        let expected = vec![
            ("headers".to_string(), wire(&active[3..=5])),
            ("headers".to_string(), wire(&active[4..=4])),
            ("pong".to_string(), 7u64.to_le_bytes().to_vec()),
        ];
        assert_eq!(received.try_iter().collect::<Vec<_>>(), expected);
    }
}
```

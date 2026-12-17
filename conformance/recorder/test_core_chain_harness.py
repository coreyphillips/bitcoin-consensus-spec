"""The request loop and headers handling of core_chain_harness.py, with a stub in place of
bitcoind. The tests marked live run a real bitcoind and are skipped unless BCS_BITCOIND names one.

Run: python3 -m unittest discover -s conformance/recorder
"""

import gzip
import io
import json
import os
import struct
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import blocklib  # noqa: E402
import core_chain_harness as harness  # noqa: E402

REGTEST_BITS = 0x207FFFFF
GENESIS_TIME = 1296688602  # regtest, kernel/chainparams.cpp
NOW = GENESIS_TIME + 86400
MAX_FUTURE = 2 * 60 * 60
REJECTED = {"result": "invalid", "reason": "headers-message-rejected"}
SIGNET = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vectors", "signet", "signet-blocks.jsonl.gz")


def signet_rows():
    """Row 1 is the reset; rows 7 and 11 are the accepted blocks at heights 1 and 2."""
    with gzip.open(SIGNET) as f:
        return [json.loads(line) for line in f]


class StubNode:
    """Answers the RPCs chain_reset and chain_tip make, with a genesis named after the network."""

    def __init__(self, network, options):
        self.genesis = "genesis-" + network

    def call(self, method, *params):
        if method == "getblockhash":
            return self.genesis
        if method == "getblockchaininfo":
            return {"bestblockhash": self.genesis, "blocks": 0, "chainwork": "00"}
        raise AssertionError("unexpected RPC %s" % method)

    def tip(self):
        return self.call("getblockchaininfo")

    def stop(self):
        pass


def reject_constant(name):
    raise ValueError("%s is not JSON" % name)


def run(lines):
    stdin = io.TextIOWrapper(io.BytesIO(b"".join(line + b"\n" for line in lines)))
    stdout = io.StringIO()
    with mock.patch.object(harness, "Node", StubNode), mock.patch.object(sys, "stdin", stdin), \
            mock.patch.object(sys, "stdout", stdout), mock.patch.object(harness, "log"):
        try:
            harness.main()
        except SystemExit as e:
            assert e.code == 0, e.code
    return [json.loads(line, parse_constant=reject_constant) for line in stdout.getvalue().splitlines()]


class RequestIdTest(unittest.TestCase):
    def test_requests_without_an_integer_id_do_not_run(self):
        signet = b'"op":"chain_reset","network":"signet","options":{"signetchallenge":"51"}'
        cases = [
            (b'{"id":1,"op":"chain_reset","network":"regtest"}', 1),
            (b"{" + signet + b"}", None),
            (b'{"id":null,' + signet + b"}", None),
            (b'{"id":"2",' + signet + b"}", None),
            (b'{"id":true,' + signet + b"}", None),
            (b'{"id":2.0,' + signet + b"}", None),
            (b'{"id":2.5,' + signet + b"}", None),
            (b'{"id":9223372036854775808,' + signet + b"}", None),
            (b'{"id":NaN,' + signet + b"}", None),
            (b'{"id":NaN,"id":2,' + signet + b"}", None),
            (b'{"id":1e400,"op":"chain_tip"}', None),
            (b'{"id":3,"op":"chain_tip","x":"\xff"}', None),
            (b"[1]", None),
            (b"[" * 100000, None),
            (b"not json", None),
            (b'{"id":-9223372036854775808,"op":"chain_tip"}', -9223372036854775808),
        ]
        responses = run([line for line, _ in cases])
        self.assertEqual(len(responses), len(cases))
        for (line, rid), resp in zip(cases, responses):
            self.assertEqual(resp["id"], rid, line)
            if rid is None:
                self.assertIs(resp["ok"], False, line)
                self.assertEqual(resp["error"], "bad_request", line)
            else:
                self.assertIs(resp["ok"], True, resp)
        self.assertEqual(responses[-1]["tip"], "genesis-regtest", "the chain changed after the regtest reset")

    def test_blank_lines_get_no_response(self):
        responses = run([b"", b"  ", b'{"id":1,"op":"chain_reset","network":"regtest"}', b""])
        self.assertEqual([r["id"] for r in responses], [1])


def mine(prev, time, pow_ok=True):
    """A regtest header on `prev` (hex, display order) whose proof of work passes or fails as asked."""
    for nonce in range(1 << 32):
        raw = struct.pack("<i32s32sIII", 0x20000000, blocklib.hex_to_hash(prev), bytes(32), time, REGTEST_BITS, nonce)
        if blocklib.check_proof_of_work(blocklib.sha256d(raw), REGTEST_BITS) == pow_ok:
            return blocklib.Header(raw)
    raise AssertionError("no nonce found")


def signet_headers():
    """The fixture's headers at heights 1 and 2, and a child of the first whose proof of work is
    valid only under regtest's limit."""
    rows = signet_rows()
    one, two = (blocklib.Header(bytes.fromhex(rows[i]["hex"])[:80]) for i in (7, 11))
    return one, two, mine(one.hash_hex(), one.time + 1)


def headers_request(hdrs, via="p2p", now=NOW):
    return {"op": "chain_process_headers", "headers": [hd.raw.hex() for hd in hdrs], "now": now, "via": via}


class FakeCore:
    """The RPCs process_headers and best_header make, over an in-memory header tree whose active
    chain is `length` blocks of regtest work. submitheader refuses an unknown parent and a time
    too far ahead as Core does, and records every header it is given."""

    def __init__(self, length=1, genesis="%064x" % 1):
        self.entries = {}
        prev = None
        for height in range(length):
            h = "%064x" % (height + 1) if height else genesis
            self.entries[h] = {"prev": prev, "height": height, "work": 2 * (height + 1), "active": True}
            prev = h
        self.genesis, self.tip = genesis, prev
        self.now = None
        self.submitted = []

    def call(self, method, *params):
        if method == "setmocktime":
            self.now = params[0]
            return None
        if method == "getblockheader":
            e = self.entries.get(params[0])
            if e is None:
                raise harness.RPCError(-5, "Block not found")
            return {"height": e["height"], "chainwork": "%064x" % e["work"], "bits": "%08x" % REGTEST_BITS,
                    "confirmations": self.entries[self.tip]["height"] - e["height"] + 1 if e["active"] else -1}
        if method == "getblockchaininfo":
            t = self.entries[self.tip]
            return {"bestblockhash": self.tip, "blocks": t["height"], "chainwork": "%064x" % t["work"],
                    "headers": max(e["height"] for e in self.entries.values())}
        if method == "getchaintips":
            parents = {e["prev"] for e in self.entries.values()}
            return [{"hash": h, "height": e["height"], "status": "active" if e["active"] else "headers-only"}
                    for h, e in self.entries.items() if h not in parents]
        if method == "submitheader":
            hd = blocklib.Header(bytes.fromhex(params[0]))
            self.submitted.append(hd.hash_hex())
            parent = self.entries.get(hd.prev_hex())
            if parent is None:
                raise harness.RPCError(-25, "Must submit previous header (%s) first" % hd.prev_hex())
            if hd.time > self.now + MAX_FUTURE:
                raise harness.RPCError(-25, "time-too-new, block timestamp too far in the future")
            self.entries.setdefault(hd.hash_hex(), {"prev": hd.prev_hex(), "height": parent["height"] + 1,
                                                    "work": parent["work"] + 2, "active": False})
            return None
        raise AssertionError("unexpected RPC %s" % method)


class HeadersMessageTest(unittest.TestCase):
    """A via p2p headers message that Core drops as a whole gets one answer and reaches no RPC
    that stores headers; a message Core processes, and every via rpc request, keep the answer
    of the header that failed."""

    def harness_on(self, core, network="regtest"):
        node = harness.Node.__new__(harness.Node)
        node.network, node.mocktime, node.call = network, None, core.call
        h = harness.Harness()
        h.node = node
        return h

    def assert_dropped(self, core, hdrs, best_header, network="regtest", now=NOW):
        h = self.harness_on(core, network)
        before = sorted(core.entries)
        self.assertEqual(h.handle(headers_request(hdrs, now=now)), dict(REJECTED, best_header=best_header))
        self.assertEqual(core.submitted, [])
        self.assertEqual(sorted(core.entries), before)

    def test_unknown_parent(self):
        core = FakeCore()
        self.assert_dropped(core, [mine("%064x" % 99, NOW)], core.genesis)

    def test_invalid_proof_of_work(self):
        core = FakeCore()
        a = mine(core.genesis, NOW)
        self.assert_dropped(core, [mine(core.genesis, NOW, pow_ok=False)], core.genesis)
        self.assert_dropped(core, [a, mine(a.hash_hex(), NOW, pow_ok=False)], core.genesis)

    def test_signet_target_above_the_limit(self):
        one, two, easy = signet_headers()
        core = FakeCore(genesis=one.prev_hex())
        core.now = two.time
        self.assert_dropped(core, [one, easy], core.genesis, "signet", easy.time)
        self.assert_dropped(core, [mine(core.genesis, one.time)], core.genesis, "signet", one.time)
        # Targets equal to the limit are within it.
        self.assertEqual(self.harness_on(core, "signet").handle(headers_request([one, two], now=two.time)),
                         {"result": "accepted", "best_header": two.hash_hex()})

    def test_discontinuous(self):
        core = FakeCore()
        self.assert_dropped(core, [mine(core.genesis, NOW), mine(core.genesis, NOW + 1)], core.genesis)

    def test_insufficient_work(self):
        # Tip work 400; the threshold is 144 blocks of work below it, 112, and the message has 6.
        core = FakeCore(200)
        a = mine(core.genesis, NOW)
        self.assert_dropped(core, [a, mine(a.hash_hex(), NOW)], core.tip)

    def test_low_work_message_ending_on_the_active_chain_is_processed(self):
        core = FakeCore(200)
        h = self.harness_on(core)
        known = mine(core.genesis, NOW)
        core.entries[known.hash_hex()] = dict(core.entries["%064x" % 2])
        self.assertEqual(h.handle(headers_request([known])), {"result": "accepted", "best_header": core.tip})
        self.assertEqual(core.submitted, [known.hash_hex()])

    def test_rpc_keeps_the_per_header_answer(self):
        core = FakeCore()
        orphan = mine("%064x" % 99, NOW)
        self.assertEqual(self.harness_on(core).handle(headers_request([orphan], via="rpc")),
                         {"result": "orphan", "reason": "prev-blk-not-found", "index": 0, "best_header": core.genesis})
        self.assertEqual(core.submitted, [orphan.hash_hex()])

    def test_accepted_message_keeps_the_per_header_answer(self):
        core = FakeCore()
        a = mine(core.genesis, NOW)
        late = mine(a.hash_hex(), NOW + MAX_FUTURE + 1)
        self.assertEqual(self.harness_on(core).handle(headers_request([a, late])),
                         {"result": "temporary", "reason": "time-too-new", "index": 1, "best_header": a.hash_hex()})
        self.assertEqual(core.submitted, [a.hash_hex(), late.hash_hex()])

    def test_other_via_is_a_bad_request(self):
        with self.assertRaises(harness.BadRequest):
            self.harness_on(FakeCore()).handle(dict(headers_request([]), via="headers"))


@unittest.skipUnless(os.path.isfile(harness.BITCOIND), "no bitcoind at %s; set BCS_BITCOIND" % harness.BITCOIND)
class LiveHeadersMessageTest(unittest.TestCase):
    """The cases of HeadersMessageTest against Bitcoin Core v32.1."""

    def setUp(self):
        self.h = harness.Harness()
        self.addCleanup(lambda: self.h.node and self.h.node.stop())
        self.genesis = self.h.handle({"op": "chain_reset", "network": "regtest"})["genesis"]

    def tips(self):
        return self.h.handle({"op": "chain_tips"})["tips"]

    def assert_dropped(self, hdrs, best_header, now=NOW):
        before = self.tips()
        self.assertEqual(self.h.handle(headers_request(hdrs, now=now)), dict(REJECTED, best_header=best_header))
        for hd in hdrs:
            self.assertIsNone(self.h.node.header(hd.hash_hex()), "header %s was stored" % hd.hash_hex())
        self.assertEqual(self.tips(), before)

    def test_dropped_messages(self):
        a = mine(self.genesis, NOW - 1000)
        cases = {
            "unknown parent": [mine("%064x" % 99, NOW - 1000)],
            "invalid proof of work": [mine(self.genesis, NOW - 1000, pow_ok=False)],
            "invalid proof of work after a valid header": [a, mine(a.hash_hex(), NOW - 900, pow_ok=False)],
            "discontinuous": [a, mine(self.genesis, NOW - 900)],
        }
        for name, hdrs in cases.items():
            with self.subTest(name):
                self.assert_dropped(hdrs, self.genesis)

    def test_signet_target_above_the_limit(self):
        genesis = self.h.handle(dict(signet_rows()[1], op="chain_reset"))["genesis"]
        one, two, easy = signet_headers()
        self.assert_dropped([one, easy], genesis, easy.time)
        # An operator's submission still gets Core's own answer for the header that failed.
        self.assertEqual(self.h.handle(headers_request([mine(genesis, one.time)], "rpc", one.time)),
                         {"result": "invalid", "reason": "high-hash", "index": 0, "best_header": genesis})
        self.assertEqual(self.h.handle(headers_request([one, two], now=two.time)),
                         {"result": "accepted", "best_header": two.hash_hex()})

    def test_insufficient_work(self):
        self.h.node.set_now(NOW)
        hashes = self.h.node.call("generatetodescriptor", 150, "raw(51)")
        a = mine(self.genesis, NOW - 1000)
        self.assert_dropped([a, mine(a.hash_hex(), NOW - 900)], hashes[-1])
        # A message whose last header is on the active chain is processed whatever its work.
        first = blocklib.Header(bytes.fromhex(self.h.node.call("getblockheader", hashes[0], False)))
        self.assertEqual(self.h.handle(headers_request([first])), {"result": "accepted", "best_header": hashes[-1]})

    def test_rpc_keeps_the_per_header_answer(self):
        orphan = mine("%064x" % 99, NOW - 1000)
        self.assertEqual(self.h.handle(headers_request([orphan], via="rpc")),
                         {"result": "orphan", "reason": "prev-blk-not-found", "index": 0, "best_header": self.genesis})

    def test_accepted_message_keeps_the_per_header_answer(self):
        a = mine(self.genesis, NOW - 1000)
        late = mine(a.hash_hex(), NOW + MAX_FUTURE + 1)
        self.assertEqual(self.h.handle(headers_request([a, late])),
                         {"result": "temporary", "reason": "time-too-new", "index": 1, "best_header": a.hash_hex()})
        self.assertIsNone(self.h.node.header(late.hash_hex()))


def header_at(time, prev=bytes(32)):
    return blocklib.Header(struct.pack("<i32s32sIII", 0x20000000, prev, bytes(32), time, REGTEST_BITS, 0))


class SignetClockTest(unittest.TestCase):
    """A custom signet node restarts with -mocktime only when its clock would judge a header of
    the event differently from `now`, and refuses before stopping when Core could not follow."""

    def node(self, mocktime=None, known=(), tip_time=0):
        node = harness.Node.__new__(harness.Node)
        node.network, node.mocktime, node.tiebreak_lost = "signet", mocktime, False
        node.header = lambda h: {"time": tip_time} if h in known else None
        node.tip = lambda: {"bestblockhash": "tip"}
        node.restarts = []
        return node

    def restarts(self, node, now, hdrs):
        with mock.patch.object(node, "restart_at", node.restarts.append, create=True):
            node.set_now(now, hdrs)
        return node.restarts

    def test_real_clock(self):
        past = 1598918500
        self.assertEqual(self.restarts(self.node(), past - MAX_FUTURE, [header_at(past)]), [])
        self.assertEqual(self.restarts(self.node(), past - MAX_FUTURE - 1, [header_at(past)]), [past - MAX_FUTURE - 1])
        # Within the margin the real clock may cross the boundary before Core reads it.
        near = int(harness.time.time()) + MAX_FUTURE + harness.REAL_CLOCK_MARGIN // 2
        self.assertEqual(self.restarts(self.node(), near, [header_at(near)]), [near])

    def test_mock_clock_in_both_directions(self):
        t = 1598918500
        for clock, now, restart in [(t - MAX_FUTURE, t - MAX_FUTURE - 1, True), (t - MAX_FUTURE - 1, t - MAX_FUTURE, True),
                                    (t - MAX_FUTURE - 1, t - 10 ** 6, False), (t, t - MAX_FUTURE, False)]:
            with self.subTest(clock=clock, now=now):
                self.assertEqual(self.restarts(self.node(clock), now, [header_at(t)]), [now] if restart else [])

    def test_known_header_is_not_judged(self):
        hd = header_at(1598918500)
        self.assertEqual(self.restarts(self.node(1598918500, known=[hd.hash_hex()]), 1, [hd]), [])

    def test_refusals_come_before_the_node_stops(self):
        node = self.node(tip_time=1598918500, known=["tip"])
        node.shutdown = mock.Mock()
        for now in [1598918500 - MAX_FUTURE - 1, harness.MAX_MOCKTIME + 1]:
            with self.subTest(now=now), self.assertRaises(harness.BadRequest):
                node.restart_at(now)
        node.shutdown.assert_not_called()

    def test_invalidation_after_a_lost_tiebreak_is_refused(self):
        h = harness.Harness()
        h.node = self.node()
        h.node.tiebreak_lost = True
        h.node.call = mock.Mock()
        with self.assertRaises(harness.BadRequest):
            h.handle({"op": "chain_invalidate", "hash": "00" * 32, "now": 1})
        h.node.call.assert_not_called()


class RegtestClockTest(unittest.TestCase):
    def test_setmocktime_in_both_directions(self):
        core = FakeCore()
        node = HeadersMessageTest.harness_on(None, core).node
        for now in [NOW, NOW + 10, NOW - 10]:
            node.set_now(now)
            self.assertEqual(core.now, now)


@unittest.skipUnless(os.path.isfile(harness.BITCOIND), "no bitcoind at %s; set BCS_BITCOIND" % harness.BITCOIND)
class LiveClockTest(unittest.TestCase):
    """The event clock against Bitcoin Core v32.1 on both networks."""

    def setUp(self):
        self.h = harness.Harness()
        self.addCleanup(lambda: self.h.node and self.h.node.stop())

    def block(self, raw, now):
        return self.h.handle({"op": "chain_process_block", "via": "rpc", "block": raw.hex(), "now": now})

    def headers(self, hdrs, now, via="rpc"):
        return self.h.handle({"op": "chain_process_headers", "via": via, "headers": [hd.raw.hex() for hd in hdrs], "now": now})

    def tips(self):
        return self.h.handle({"op": "chain_tips"})["tips"]

    def test_signet(self):
        rows = signet_rows()
        unsigned, one, two = (bytes.fromhex(rows[i]["hex"]) for i in (3, 7, 11))
        t1, t2 = (blocklib.Header(b[:80]).time for b in (one, two))
        genesis = self.h.handle(dict(rows[1], op="chain_reset"))["genesis"]
        at_genesis = {"tip": genesis, "height": 0}
        early, ok = t1 - MAX_FUTURE - 1, t1 - MAX_FUTURE
        start = self.tips()
        # 7,201 seconds early: rejected for now, every time, and nothing is stored.
        for _ in range(2):
            self.assertEqual(self.block(one, early), dict(at_genesis, result="temporary", reason="time-too-new"))
            self.assertEqual(self.tips(), start)
        self.assertEqual(self.headers([blocklib.Header(one[:80])], early),
                         {"result": "temporary", "reason": "time-too-new", "index": 0, "best_header": genesis})
        # Checks Core runs before the clock keep their answers.
        self.assertEqual(self.block(unsigned, early), dict(at_genesis, result="invalid", reason="bad-signet-blksig"))
        self.assertEqual(self.block(two, t2 - MAX_FUTURE - 1), dict(at_genesis, result="orphan", reason="prev-blk-not-found"))
        self.assertEqual(self.tips(), start)
        # 7,200 seconds early: the first acceptance, then a duplicate at either clock.
        at_one = {"tip": blocklib.Header(one[:80]).hash_hex(), "height": 1}
        self.assertEqual(self.block(one, ok), dict(at_one, result="accepted"))
        self.assertEqual(self.block(one, ok), dict(at_one, result="duplicate"))
        self.assertEqual(self.block(one, early), dict(at_one, result="duplicate"))
        early_batch = [blocklib.Header(one[:80]), mine(at_one["tip"], t1)]
        self.assertEqual(self.headers(early_batch, early, via="p2p"), dict(REJECTED, best_header=at_one["tip"]))
        self.assertEqual(self.headers([blocklib.Header(one[:80])], early), {"result": "accepted", "best_header": at_one["tip"]})
        self.assertEqual(self.block(two, t2 - MAX_FUTURE - 1), dict(at_one, result="temporary", reason="time-too-new"))
        self.assertEqual(self.block(two, t2 - MAX_FUTURE), dict(at_one, result="accepted", tip=blocklib.Header(two[:80]).hash_hex(), height=2))
        # Core will not start with a tip dated more than 2 hours after its clock.
        before = self.tips()
        with self.assertRaises(harness.BadRequest):
            self.headers([blocklib.Header(bytes.fromhex(rows[9]["hex"])[:80])], t1 - MAX_FUTURE - 100)
        self.assertEqual(self.tips(), before)

    def test_regtest_in_both_directions(self):
        genesis = self.h.handle({"op": "chain_reset", "network": "regtest"})["genesis"]
        a = mine(genesis, NOW + MAX_FUTURE + 1)
        self.assertEqual(self.headers([a], NOW)["result"], "temporary")
        self.assertEqual(self.headers([a], NOW + 1)["result"], "accepted")
        b = mine(a.hash_hex(), NOW + MAX_FUTURE + 2)
        self.assertEqual(self.headers([b], NOW)["result"], "temporary")
        self.assertEqual(self.headers([b], NOW + 2)["result"], "accepted")


if __name__ == "__main__":
    unittest.main()

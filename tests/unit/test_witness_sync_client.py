"""`SyncWitnessClient` must survive more than one call.

WHY THIS TEST USES A REAL SOCKET
--------------------------------
The defect it guards is a *connection-pool-to-event-loop binding* bug: the wrapper held
one `httpx.AsyncClient` across N separate `asyncio.run()` calls, so the pooled keep-alive
socket stayed registered with the FIRST loop and the second call died in the transport's
close callback with `RuntimeError: Event loop is closed`.

A mocked transport (respx, `MockTransport`) would make this test green against the broken
code, because a mock holds no socket and therefore has nothing bound to a loop. The check
would assert the shape of the call and tell you nothing about the property it exists for.
So the stub here is a real `http.server` on a real port — the cheapest thing that still
has a socket in it.

The bug was reachable from published copy: the "Concepts: seals" page at
https://synpareia.com/concepts/seals/ calls `get_witness_info()`, then `timestamp_seal()`,
then `close()`, which is three calls and therefore raised on the second for every reader
who copied it. It shipped in 0.6.0 because the sync wrapper had no test at all.
"""

from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from synpareia.witness import SyncWitnessClient

PUBLIC_KEY_HEX = "aa" * 32
BLOCK_HASH_HEX = "cc" * 32
SEAL_SIG = b"\xbb" * 64
SEAL_SIG_B64 = base64.b64encode(SEAL_SIG).decode()


class _StubWitness(BaseHTTPRequestHandler):
    #: THE STUB MUST SPEAK HTTP/1.1. `BaseHTTPRequestHandler` defaults to HTTP/1.0, under
    #: which httpx closes the socket after every response and pools nothing — so the
    #: loop-bound connection that IS the defect never exists, and these tests pass against
    #: the broken client. The first draft of this file did exactly that: two of its four
    #: cases went green on code that raises on its second call. Not a weak assertion — an
    #: absent subject. A test of behaviour-under-X must first make X actually happen;
    #: `test_the_stub_keeps_the_connection_alive` below asserts it did.
    protocol_version = "HTTP/1.1"

    def _send(self, payload: dict[str, object]) -> None:
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        # Keep-alive is the point: it is what leaves a pooled socket bound to the loop
        # that first used it. Without it the bug does not reproduce.
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._send(
            {
                "witness_id": "stub-witness",
                "public_key_hex": PUBLIC_KEY_HEX,
                "public_key_b64": "",
                "version": "test",
            }
        )

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        self._send(
            {
                "witness_id": "stub-witness",
                "witness_signature_b64": SEAL_SIG_B64,
                "seal_type": "timestamp",
                "sealed_at": "2026-01-01T00:00:00+00:00",
                "target_block_hash": BLOCK_HASH_HEX,
            }
        )

    def log_message(self, *args: object) -> None:
        """Silence the stub's stderr access log."""


class _CountingServer(ThreadingHTTPServer):
    """Counts accepted TCP connections, so a test can prove keep-alive really happened.

    THREADED, and that is load-bearing rather than incidental — it was a plain `HTTPServer`
    until #401. A single-threaded server handles one connection at a time, and this file
    deliberately switches on HTTP/1.1 keep-alive, so a client that dies mid-test leaves its
    connection open and the handler thread parked inside it. `shutdown()` then blocks
    forever waiting for a serve_forever loop that will never come back round, and the
    fixture's teardown converts *any* failure in these tests into an infinite hang — no
    traceback, no failure line, just a run that never ends.

    That is the worst available failure mode: it destroys the signal of the very test it is
    teardown for. The identical hazard is documented in the sibling
    `tests/integration/test_profile_client_sync_loop.py`, whose `_Server` has been threaded
    from the start; the lesson simply was not carried across when this file was written.

    Counting is unaffected by the change: `process_request` still fires once per accepted
    connection, so the keep-alive control below still reads 1 for 3 requests.
    """

    daemon_threads = True
    allow_reuse_address = True
    connections = 0

    def process_request(self, request, client_address):  # type: ignore[no-untyped-def]
        type(self).connections += 1
        super().process_request(request, client_address)


@pytest.fixture
def witness():
    _CountingServer.connections = 0
    server = _CountingServer(("127.0.0.1", 0), _StubWitness)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        # Bounded. A join with no timeout is the same unbounded wait one layer out.
        thread.join(timeout=5)


@pytest.fixture
def witness_url(witness):
    return f"http://127.0.0.1:{witness.server_port}"


def test_the_stub_keeps_the_connection_alive(witness, witness_url):
    """POSITIVE CONTROL for every other test in this file.

    The defect only exists when a socket is pooled across calls. If the stub ever stops
    doing keep-alive — an HTTP/1.0 regression, a `Connection: close` — the rest of this
    file silently stops testing anything. This asserts the precondition directly: three
    requests, one TCP connection.
    """
    with SyncWitnessClient(witness_url) as client:
        for _ in range(3):
            client.get_witness_info()
    assert _CountingServer.connections == 1, (
        f"stub opened {_CountingServer.connections} connections for 3 requests — "
        "nothing is being pooled, so these tests cannot see the bug they exist for"
    )


def test_two_calls_on_one_client_do_not_close_the_loop(witness_url):
    """The published `seals.md` sequence: info, then seal, then close."""
    client = SyncWitnessClient(witness_url)
    try:
        info = client.get_witness_info()
        seal = client.timestamp_seal(bytes.fromhex(BLOCK_HASH_HEX))
    finally:
        client.close()

    assert info.public_key == bytes.fromhex(PUBLIC_KEY_HEX)
    assert seal.witness_signature == SEAL_SIG
    assert seal.target_block_hash == bytes.fromhex(BLOCK_HASH_HEX)


def test_many_calls_reuse_the_client(witness_url):
    """One call working and two failing is the exact shape of the original bug."""
    client = SyncWitnessClient(witness_url)
    try:
        ids = [client.get_witness_info().witness_id for _ in range(5)]
    finally:
        client.close()
    assert ids == ["stub-witness"] * 5


def test_close_is_idempotent(witness_url):
    client = SyncWitnessClient(witness_url)
    client.get_witness_info()
    client.close()
    client.close()  # a second close must not raise on an already-closed loop


def test_context_manager_closes(witness_url):
    with SyncWitnessClient(witness_url) as client:
        client.get_witness_info()
        client.timestamp_seal(bytes.fromhex(BLOCK_HASH_HEX))

"""`SyncProfileClient` against a REAL keep-alive socket.

Every other `SyncProfileClient` test drives `httpx.ASGITransport`, which calls the app in
process and opens no socket. That is fine for asserting request shape and it is structurally
incapable of catching the defect this file exists for: with no socket there is no pooled
connection, and with no pooled connection nothing is registered against an event loop, so the
loop can be created and destroyed per call forever without complaint.

The defect: until 0.7.0 each `SyncProfileClient` method wrapped its coroutine in its own
`asyncio.run()`, while the `httpx.AsyncClient` and its keep-alive pool were built once in
`__init__`. The pooled socket stayed bound to the first loop, so the *second* call raised
`RuntimeError: Event loop is closed` in the transport's close callback. Deterministic against
any HTTP/1.1 server — which is to say against the real directory — and green in CI.

`SyncWitnessClient` had the identical bug and was fixed in this same release;
`tests/unit/test_witness_sync_client.py` warns about the ASGITransport hazard *in prose*. The
warning was not carried across to the sibling class, and the sibling shipped two new methods
in the release that fixed the original. So these tests use `http.server` on a loopback port
with `protocol_version = "HTTP/1.1"` — the one thing that makes the pool real.
"""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
from typing import TYPE_CHECKING, Any

import pytest

from synpareia.identity import generate
from synpareia.profile import SyncProfileClient

if TYPE_CHECKING:
    from collections.abc import Iterator


class _Handler(http.server.BaseHTTPRequestHandler):
    # THE line that makes this file worth more than its length. HTTP/1.0 (the default)
    # closes the connection after every response, so nothing is pooled and the test
    # degrades silently into the ASGITransport case it was written to escape.
    protocol_version = "HTTP/1.1"

    def _reply(self, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler's interface
        self._reply({"did": "x", "exists": True, "version": 1})

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler's interface
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self._reply({"event_hash": "h" * 64, "idempotent": False, "channels_applied": 1})

    def log_message(self, *args: Any) -> None:
        """Silence the per-request stderr line; it is noise under pytest."""


class _Server(socketserver.ThreadingTCPServer):
    """Threaded, and that is load-bearing rather than incidental.

    A plain `TCPServer` handles one connection at a time. Combined with `HTTP/1.1`
    keep-alive — which this file switches on deliberately — the first client's connection
    stays open, so a *second* client blocks until it times out. The last test below opens
    two clients at once and read-timed-out against a single-threaded server: a harness
    deadlock that looks exactly like a client defect.
    """

    daemon_threads = True
    allow_reuse_address = True


@pytest.fixture
def live_url() -> Iterator[str]:
    server = _Server(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture
def did() -> str:
    return generate().id


def test_a_second_call_on_the_same_instance_succeeds(live_url: str, did: str) -> None:
    """THE regression. Before the fix this raised `RuntimeError: Event loop is closed`."""
    client = SyncProfileClient(live_url)
    try:
        first = client.get_existence(did=did)
        second = client.get_existence(did=did)
    finally:
        client.close()

    assert first["exists"] is True
    assert second["exists"] is True


def test_many_sequential_calls_stay_on_one_loop(live_url: str, did: str) -> None:
    """Two calls prove the pool survives one loop teardown; ten prove it is not a fluke
    of connection timing, and would catch a regression that re-creates the loop every
    Nth call rather than every call."""
    client = SyncProfileClient(live_url)
    try:
        for _ in range(10):
            assert client.get_existence(did=did)["exists"] is True
    finally:
        client.close()


def test_the_documented_context_manager_block_completes(live_url: str, did: str) -> None:
    """The `with` form is what the class docstring tells readers to write.

    It is a harsher test than it looks: `close()` is itself a call, so under the old
    per-call `asyncio.run` the documented block failed after a *single* operation — the
    exception surfaced from `__exit__`, where a reader would least expect it.
    """
    with SyncProfileClient(live_url) as client:
        client.get_existence(did=did)
        client.get_existence(did=did)


def test_close_is_idempotent(live_url: str) -> None:
    """`__exit__` calls `close()`, so any caller who also calls it explicitly — the
    pattern the docstring's `try/finally` alternative encourages — closes twice."""
    client = SyncProfileClient(live_url)
    client.close()
    client.close()


def test_using_a_closed_client_refuses_instead_of_raising_from_the_transport(
    live_url: str, did: str
) -> None:
    """A closed client must fail with a sentence naming the cause.

    Without the explicit guard the failure still happens, but it arrives as
    `RuntimeError: Event loop is closed` from deep in the transport — the same opaque
    message as the bug this file is about, which would make a genuine use-after-close
    look like a regression of it.
    """
    client = SyncProfileClient(live_url)
    client.get_existence(did=did)
    client.close()

    with pytest.raises(RuntimeError, match="SyncProfileClient is closed"):
        client.get_existence(did=did)


def test_two_independent_clients_do_not_share_a_loop(live_url: str, did: str) -> None:
    """Each instance owns its loop, so closing one must not disturb another.

    The fix moves loop ownership from the call to the instance; this pins that it did not
    move all the way to the module, where a shared loop would make close() a global
    side effect.
    """
    a = SyncProfileClient(live_url)
    b = SyncProfileClient(live_url)
    try:
        a.get_existence(did=did)
        b.get_existence(did=did)
        a.close()
        assert b.get_existence(did=did)["exists"] is True
    finally:
        b.close()
        a.close()

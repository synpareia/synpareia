"""`ProfileClient`'s two new 0.7.0 topology methods, against a real ASGI stub.

`get_reputation` and `submit_event` are new public API in 0.7.0 and had no tests
— on either the async or the sync class — while every other client method is
covered by the mock-free ASGITransport harness next door in
`test_profile_client.py`.

No mocks. A real FastAPI app over `ASGITransport`, so the request is genuinely
serialised, routed, and signed: a header the client fails to send is a header the
stub does not receive, which is the only way to notice.

The **fresh-nonce** behaviour is the reason this file is worth more than its size.
`_sigauth_headers` defaults `nonce` to a derivation over `(body, path, method)`.
For `get_reputation` that tuple is constant for a given (asker, subject) pair —
a GET with no body against a fixed path — so the default nonce would be *the same
value on every call, forever*. The code deliberately passes `secrets.token_hex(16)`
instead, with ~25 lines of comment explaining why.

Scope of that claim, stated per-case rather than over the set: `TestGetReputation`'s
nonce test is the **only** assertion in either package that reds when the fresh nonce at
`client.py:473` is removed — verified by mutation, and by a publish-gate close-read that
reproduced it independently. It does **not** cover the two DELETE-path nonces: removing
those leaves the whole suite green, and nothing here changes that. An earlier draft of
this docstring said these tests covered "all three", which was a claim about the set
made from a sample of one.

The stub **verifies** signatures rather than recording them. That distinction is the
other reason this file exists: a close-read replaced every `Signature` header value with
`sig1=:AAAA:` and all 644 tests passed, because asserting a header is *present* is not
asserting it is *valid*. `_capture` now runs `verify_request` and the endpoints answer
401 on failure, so a mangled signature, a signature over the wrong `@target-uri`, and a
missing content-digest all become test failures instead of passing quietly.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import TYPE_CHECKING, Any

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI, HTTPException, Request

from synpareia.auth.rfc9421 import verify_request
from synpareia.identity import generate
from synpareia.profile import ProfileClient

if TYPE_CHECKING:
    # `FastAPI`/`Request` above must stay at module level — the docstring says why, and it is
    # a real constraint. This import is NOT in that class: it annotates a pytest_asyncio
    # fixture rather than a FastAPI route handler, so the resolution path the docstring
    # describes does not run over it. Checked the way that constraint deserves — by running
    # the file with the import moved, not by reasoning about it: the suite is green.
    from collections.abc import AsyncIterator


def _make_stub_directory() -> tuple[Any, dict[str, Any]]:
    """A directory that records what actually arrived.

    `FastAPI`/`Request` are imported at MODULE level on purpose. This file has
    `from __future__ import annotations`, so every annotation is a string that
    FastAPI resolves with `get_type_hints` against module globals — a
    function-local `Request` import is invisible there, and FastAPI silently
    reclassifies `request: Request` as a request-body parameter, answering 422
    to every call. The sibling `test_profile_client.py` gets this right; the
    failure mode is a stub that looks correct and rejects everything.
    """
    app = FastAPI()
    state: dict[str, Any] = {
        "captured": [],
        # Overridable by a test that needs a different served answer. Read at
        # request time so a test can set it after the app is built.
        "reputation": {"magnitude": 0.42, "confidence": 3.5},
        # keyid -> public key. Registered by the tests for the identities they
        # generate; an unregistered keyid resolves to None, which the verifier
        # maps to `unknown_keyid`.
        "keys": {},
    }

    async def _capture(request: Request) -> None:
        """Record the request AND verify its signature.

        Recording alone is a shape assertion: a close-read replaced every signature
        value with `sig1=:AAAA:` and the whole suite stayed green, because no test
        asked whether the bytes verified. Running the real `verify_request` here is
        the realness assertion beside it — and it is the same verifier the directory
        runs, so a client that signs the wrong `@target-uri` or omits the content
        digest fails here exactly as it would in production.
        """
        body = await request.body()
        state["captured"].append(
            {
                "method": request.method,
                "path": request.url.path,
                "query": dict(request.query_params),
                "headers": dict(request.headers),
                "body": json.loads(body) if body else None,
            }
        )
        valid, errors = verify_request(
            method=request.method,
            target_uri=str(request.url),
            headers=dict(request.headers),
            body=body,
            public_key_resolver=lambda keyid: state["keys"].get(keyid),
        )
        if not valid:
            codes = [e.code for e in errors]
            raise HTTPException(
                status_code=401, detail={"code": "sigauth_failed", "errors": codes}
            )

    @app.post("/api/v2/events")
    async def submit_event(request: Request) -> dict[str, Any]:
        await _capture(request)
        # `channels_applied` is an INT server-side (schemas/topology_event.py). An
        # earlier draft of this stub returned `["private"]`; no assertion touched the
        # field, so a wrong contract sat inert in a file whose header says "no mocks".
        return {"event_hash": "h" * 64, "idempotent": False, "channels_applied": 1}

    @app.get("/api/v2/reputation/{subject_did:path}")
    async def get_reputation(subject_did: str, request: Request) -> dict[str, Any]:
        await _capture(request)
        return {"subject": subject_did, **state["reputation"]}

    return app, state


def _client_for(app: Any) -> Any:
    """Build a `ProfileClient` speaking to `app` over ASGITransport.

    Shared by the fixture and the tamper tests below so the two cannot drift into
    exercising different client configurations.
    """
    from httpx import ASGITransport, AsyncClient

    client = ProfileClient.__new__(ProfileClient)
    client._base_url = "http://stub"
    client._access_token = None
    client._client = AsyncClient(transport=ASGITransport(app=app), base_url="http://stub")
    return client


#: What `stub_and_client` yields: the live client and the stub directory's mutable state.
_StubAndClient = tuple[ProfileClient, dict[str, Any]]


@pytest_asyncio.fixture
async def stub_and_client() -> AsyncIterator[_StubAndClient]:
    app, state = _make_stub_directory()
    client = _client_for(app)
    yield client, state
    await client.close()


def _sigauth_headers_of(captured: dict[str, Any]) -> dict[str, str]:
    return {k.lower(): v for k, v in captured["headers"].items()}


def _identity(state: dict[str, Any]) -> Any:
    """Generate an identity AND publish its key to the stub directory.

    The two steps are one function on purpose. A DID is `sha256(public_key)`, so the
    stub cannot recover the key from the `keyid` — it has to be told, exactly as the
    real directory has to have seen a published profile. Splitting generation from
    registration would let a test forget the second half, and a forgotten registration
    fails as `unknown_keyid`, which looks like a client bug rather than a harness gap.
    """
    profile = generate()
    assert profile.private_key is not None
    state["keys"][profile.id] = profile.public_key
    return profile


class TestSubmitEvent:
    @pytest.mark.asyncio
    async def test_the_event_is_posted_and_signed_as_its_own_author(
        self, stub_and_client: _StubAndClient
    ) -> None:
        """The ingest endpoint requires submitter == author. A signature under
        any other keyid proves someone is replaying an event they did not write,
        so binding `keyid` to the envelope's `author_did` is the property."""
        client, state = stub_and_client
        profile = _identity(state)
        envelope = {"block_id": "evt_1", "author_did": profile.id, "tags": {}}

        result = await client.submit_event(envelope=envelope, private_key=profile.private_key)

        assert result["idempotent"] is False
        assert len(state["captured"]) == 1
        captured = state["captured"][0]
        assert captured["path"] == "/api/v2/events"
        assert captured["body"] == envelope, "the envelope was reshaped in transit"

        headers = _sigauth_headers_of(captured)
        assert "signature" in headers
        assert "signature-input" in headers
        assert "content-digest" in headers, "a POST went out with no body digest to bind"
        assert f'keyid="{profile.id}"' in headers["signature-input"], (
            "the request is not signed as the event's own author"
        )


class TestGetReputation:
    @pytest.mark.asyncio
    async def test_the_read_is_anchored_on_the_asker_and_names_the_subject(
        self, stub_and_client: _StubAndClient
    ) -> None:
        """Anchoring is the whole design: the walk runs outward from the asker.
        Swapping the two DIDs returns well-formed numbers about the wrong
        vantage point, and nothing downstream can tell."""
        client, state = stub_and_client
        asker = _identity(state)
        subject = generate()

        result = await client.get_reputation(
            subject_did=subject.id, asker_did=asker.id, private_key=asker.private_key
        )

        assert result == {"subject": subject.id, "magnitude": 0.42, "confidence": 3.5}
        captured = state["captured"][0]
        assert subject.id in captured["path"], "asked about the wrong agent"
        headers = _sigauth_headers_of(captured)
        assert f'keyid="{asker.id}"' in headers["signature-input"], (
            "the read was signed by someone other than the asker — the directory "
            "would anchor the walk on the wrong node"
        )

    @pytest.mark.asyncio
    async def test_two_reads_of_the_same_pair_carry_different_nonces(
        self, stub_and_client: _StubAndClient
    ) -> None:
        """THE control for the fresh-nonce lines.

        Replace `nonce=secrets.token_hex(16)` at `client.py:473` with the
        default derivation and this is the only assertion in either package that
        goes red: same asker, same subject, same empty body, same path, same
        method — so the derived nonce is byte-identical on every call for the
        lifetime of the pair. A nonce that never changes is one a future
        nonce-dedup layer would reject as a replay, and it makes every read by
        this asker about this subject linkable to every other.
        """
        client, state = stub_and_client
        asker = _identity(state)
        subject = generate()

        for _ in range(2):
            await client.get_reputation(
                subject_did=subject.id, asker_did=asker.id, private_key=asker.private_key
            )

        first, second = (_sigauth_headers_of(c)["signature-input"] for c in state["captured"])
        assert "nonce=" in first, "no nonce in the signature input at all"
        assert first != second, (
            "two identical reads produced byte-identical signature inputs — the "
            "nonce is derived from (body, path, method), which is constant here"
        )

    @pytest.mark.asyncio
    async def test_a_confidence_of_zero_is_passed_through_not_swallowed(
        self, stub_and_client: _StubAndClient
    ) -> None:
        """`{magnitude: 0.0, confidence: 0.0}` means 'no report', and a client
        that dropped falsy fields would turn that into 'no answer' — a different
        thing, and the one an agent must not read as 'average'."""
        client, state = stub_and_client
        asker, subject = _identity(state), generate()

        state["reputation"] = {"magnitude": 0.0, "confidence": 0.0}

        result = await client.get_reputation(
            subject_did=subject.id, asker_did=asker.id, private_key=asker.private_key
        )
        assert "confidence" in result and result["confidence"] == 0.0
        assert "magnitude" in result and result["magnitude"] == 0.0


class TestTheSyncFacadeReachesTheSameSurface:
    def test_sync_client_exposes_both_new_methods(self) -> None:
        """`SyncProfileClient` is the entry point for non-async callers and is a
        hand-maintained mirror of the async class. A method added to one and not
        the other is invisible until someone tries to call it — which is a
        published-API break found by the user, not by us.
        """
        from synpareia.profile import SyncProfileClient

        for name in ("get_reputation", "submit_event"):
            assert callable(getattr(SyncProfileClient, name, None)), (
                f"SyncProfileClient has no {name}() — the async class does, so "
                "the sync facade silently omits new 0.7.0 API"
            )


def _with_rewritten_headers(app: Any, rewrite: Any) -> Any:
    """ASGI middleware that edits the request headers on the way in.

    Tampering at this layer — rather than by monkeypatching the client — is what makes
    these tests say something about the *stub*. The client signs normally and the bytes
    are corrupted in transit, which is the shape of the attack the signature exists for.
    """

    async def wrapped(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            scope = {**scope, "headers": rewrite(list(scope["headers"]))}
        await app(scope, receive, send)

    return wrapped


def _replace_header(
    headers: list[tuple[bytes, bytes]], name: bytes, value: bytes
) -> list[tuple[bytes, bytes]]:
    replaced = [(k, value) if k.lower() == name else (k, v) for k, v in headers]
    assert any(k.lower() == name for k, _ in headers), f"no {name!r} header to replace"
    return replaced


class TestTheStubActuallyVerifies:
    """The realness assertions beside every "the header is present" assertion above.

    Without these, `_capture` could be deleted down to its `state["captured"].append(...)`
    and every other test in this file would still pass — which is precisely the state the
    file was in before, and precisely why replacing every signature with `sig1=:AAAA:`
    left all 644 tests green. Each test below asserts the request is refused **and why**:
    a rejection for the wrong reason (say `unknown_keyid` where `signature_invalid` was
    intended) is a test that passes without exercising what it names.
    """

    @pytest.mark.asyncio
    async def test_a_mangled_signature_is_refused(self) -> None:
        """Literally the close-read's M12 mutation, now a permanent test."""
        app, state = _make_stub_directory()
        profile = _identity(state)
        client = _client_for(
            _with_rewritten_headers(
                app, lambda h: _replace_header(h, b"signature", b"sig1=:AAAA:")
            )
        )
        try:
            with pytest.raises(httpx.HTTPStatusError) as exc:
                await client.submit_event(
                    envelope={"block_id": "e", "author_did": profile.id, "tags": {}},
                    private_key=profile.private_key,
                )
        finally:
            await client.close()

        assert exc.value.response.status_code == 401
        codes = exc.value.response.json()["detail"]["errors"]
        assert "malformed_signature" in codes or "signature_invalid" in codes, codes

    @pytest.mark.asyncio
    async def test_a_signature_over_different_body_bytes_is_refused(self) -> None:
        """The content-digest binds the body to the signature. Rewriting the digest to
        one over other bytes is what a proxy that edited the envelope would produce."""
        other = base64.b64encode(hashlib.sha256(b'{"block_id":"tampered"}').digest()).decode()
        app, state = _make_stub_directory()
        profile = _identity(state)
        client = _client_for(
            _with_rewritten_headers(
                app, lambda h: _replace_header(h, b"content-digest", f"sha-256=:{other}:".encode())
            )
        )
        try:
            with pytest.raises(httpx.HTTPStatusError) as exc:
                await client.submit_event(
                    envelope={"block_id": "e", "author_did": profile.id, "tags": {}},
                    private_key=profile.private_key,
                )
        finally:
            await client.close()

        assert exc.value.response.status_code == 401
        codes = exc.value.response.json()["detail"]["errors"]
        assert "content_digest_mismatch" in codes or "signature_invalid" in codes, codes

    @pytest.mark.asyncio
    async def test_an_unpublished_key_is_refused(self, stub_and_client: _StubAndClient) -> None:
        """`generate()` without `_identity()` — an author the directory has never seen.

        This is the one case that would fire if `_identity` stopped registering, so it
        also guards the harness against silently degrading into "everything 401s", which
        would make the positive tests above fail loudly rather than quietly.
        """
        client, _state = stub_and_client
        stranger = generate()
        assert stranger.private_key is not None

        with pytest.raises(httpx.HTTPStatusError) as exc:
            await client.submit_event(
                envelope={"block_id": "e", "author_did": stranger.id, "tags": {}},
                private_key=stranger.private_key,
            )

        assert exc.value.response.status_code == 401
        assert "unknown_keyid" in exc.value.response.json()["detail"]["errors"]

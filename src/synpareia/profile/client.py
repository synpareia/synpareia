"""HTTP client for the Phase 1d/1e profile-directory routes.

Async ``ProfileClient`` and sync ``SyncProfileClient`` mirror the
``WitnessClient`` pattern in ``synpareia.witness.client``. The
network surface is gated on the ``synpareia[profile]`` extra
(httpx); the local-only ``card.py`` helpers don't need it.

**Sigauth.** Every authenticated route signs the request with RFC
9421 via ``synpareia.auth.rfc9421.sign_request``. The signature's
``keyid`` is the DID being acted on.

**Witness anchor.** The ``request_witness_anchor`` helper requests
``/api/v1/seals/timestamp`` against the witness — the SHA-256 of
the signed-card bytes is the only data sent. Returns the parsed
``SealPayload``.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import math
import re
import secrets
from typing import TYPE_CHECKING, Any, TypeVar

import httpx

from synpareia.auth.rfc9421 import sign_request
from synpareia.identity import _derive_did
from synpareia.types import DID_PREFIX

if TYPE_CHECKING:
    from collections.abc import Coroutine

    from synpareia.seal import SealPayload

_T = TypeVar("_T")

__all__ = ["ProfileClient", "SyncProfileClient"]


# Canonical synpareia DID shape, pinned at the wrapper boundary (PT-002
# defence-in-depth) so a caller can't slip a path-traversal segment
# past the f-string interpolation in client method paths. The
# server-side validator is the real gate; this is the SDK refusing to
# dispatch a request the server is going to reject anyway.
#
# DID_PREFIX from synpareia.types is the single source of truth for
# the literal prefix; the trailing hex window is sha256-shaped (64
# lowercase hex chars, matching identity._derive_did's
# hashlib.sha256(pk).hexdigest() output).
_DID_RE = re.compile(rf"^{re.escape(DID_PREFIX)}[0-9a-f]{{64}}$")


def _validate_did(did: str) -> None:
    if not _DID_RE.fullmatch(did):
        msg = f"did is not a canonical synpareia DID: {did!r}"
        raise ValueError(msg)


class ProfileClient:
    """Async HTTP client for the synpareia profile directory.

    Usage::

        async with ProfileClient("https://synpareia.example") as client:
            await client.publish(
                did=profile.id,
                signed_bytes=signed_bytes,
                signature=signature,
                public_key=profile.public_key,
                private_key=profile.private_key,
            )
            view = await client.get_existence(did=profile.id)
    """

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 10.0,
        access_token: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._access_token = access_token
        headers = {"X-Access-Token": access_token} if access_token else None
        # `transport` is a test seam: an `httpx.ASGITransport` mounts this client
        # directly on a service app (the R1 contract-test pattern), and a recording
        # transport lets a caller assert on the requests the client constructs.
        # None (the default) keeps normal network behaviour.
        self._client = httpx.AsyncClient(
            base_url=self._base_url, timeout=timeout, headers=headers, transport=transport
        )

    async def __aenter__(self) -> ProfileClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()

    async def close(self) -> None:
        await self._client.aclose()

    # -----------------------------------------------------------------
    # POST /api/v2/profiles/{did} — publish/update
    # -----------------------------------------------------------------

    async def publish(
        self,
        *,
        did: str,
        signed_bytes: bytes,
        signature: bytes,
        public_key: bytes,
        private_key: bytes,
    ) -> dict[str, Any]:
        """Publish or update an agent card.

        ``signed_bytes`` are the canonical card bytes from
        ``card_canonical_bytes(card)``; ``signature`` is the result
        of ``sign_agent_card(signed_bytes, private_key)``;
        ``public_key`` and ``private_key`` are the operator's raw
        Ed25519 keys (``private_key`` is needed for the RFC 9421
        request signature).

        Returns the directory's response body
        (``{did, version, card_hash_hex}``). Raises
        ``httpx.HTTPStatusError`` on non-2xx responses; the body's
        structured ``{detail, code}`` is preserved on ``.response``.

        Raises ``ValueError`` (PT-001 / PT-002 defence-in-depth) if
        ``did`` is not canonical, if ``did`` doesn't match
        ``"did:synpareia:" + sha256(public_key).hex()``, or if the
        embedded ``id`` field in ``signed_bytes`` (when parseable)
        disagrees with ``did``. The server-side validator is the
        real gate; these checks fail-fast at the SDK layer so the
        caller doesn't ship a request that's guaranteed to be
        rejected.
        """
        _validate_did(did)
        if did != _derive_did(public_key):
            msg = (
                "did argument does not match public_key derivation "
                "(did = 'did:synpareia:' + sha256(public_key).hex())"
            )
            raise ValueError(msg)
        try:
            embedded = json.loads(signed_bytes)
        except (json.JSONDecodeError, UnicodeDecodeError):
            embedded = None
        if isinstance(embedded, dict) and "id" in embedded and embedded["id"] != did:
            msg = (
                f"signed_bytes embedded id {embedded['id']!r} disagrees with did argument {did!r}"
            )
            raise ValueError(msg)
        path = f"/api/v2/profiles/{did}"
        body = json.dumps(
            {
                "card_b64": base64.b64encode(signed_bytes).decode("ascii"),
                "signature_b64": base64.b64encode(signature).decode("ascii"),
                "public_key_b64": base64.b64encode(public_key).decode("ascii"),
            }
        ).encode("utf-8")
        headers = self._sigauth_headers(
            method="POST",
            path=path,
            body=body,
            private_key=private_key,
            keyid=did,
        )
        headers["Content-Type"] = "application/json"
        resp = await self._client.post(path, content=body, headers=headers)
        resp.raise_for_status()
        return _ensure_dict(resp.json())

    # -----------------------------------------------------------------
    # GET /api/v2/profiles/{did} — existence layer
    # -----------------------------------------------------------------

    async def get_existence(self, *, did: str) -> dict[str, Any]:
        """Fetch the existence-layer view for ``did``.

        Returns ``{did, exists, name, description, public_key_b64,
        version}``. Unknown DIDs return ``exists=False`` with the
        same envelope (enumeration-defence).

        Raises ``ValueError`` if ``did`` is not a canonical
        ``did:synpareia:<64hex>`` (PT-002 defence-in-depth).
        """
        _validate_did(did)
        resp = await self._client.get(f"/api/v2/profiles/{did}")
        resp.raise_for_status()
        return _ensure_dict(resp.json())

    # -----------------------------------------------------------------
    # GET /api/v2/profiles/{did}/history — paginated history
    # -----------------------------------------------------------------

    async def get_history(
        self,
        *,
        did: str,
        limit: int = 50,
        cursor: int | None = None,
    ) -> dict[str, Any]:
        """Fetch paginated card-version history (newest-first).

        Raises ``ValueError`` if ``did`` is not canonical
        (PT-002 defence-in-depth).
        """
        _validate_did(did)
        params: dict[str, Any] = {"limit": limit}
        if cursor is not None:
            params["cursor"] = cursor
        resp = await self._client.get(f"/api/v2/profiles/{did}/history", params=params)
        resp.raise_for_status()
        return _ensure_dict(resp.json())

    # -----------------------------------------------------------------
    # GET /agents/{did}/.well-known/agent-card.json
    # -----------------------------------------------------------------

    async def get_well_known(self, *, did: str) -> dict[str, Any]:
        """Fetch the A2A discovery surface for ``did``.

        Subject to the operator's
        ``policies.well_known_publication.a2a_standard_fields``;
        synpareia identity layer + rules-of-engagement always
        present. Unknown DIDs return 404.

        Raises ``ValueError`` if ``did`` is not canonical
        (PT-002 defence-in-depth).
        """
        _validate_did(did)
        resp = await self._client.get(f"/agents/{did}/.well-known/agent-card.json")
        resp.raise_for_status()
        return _ensure_dict(resp.json())

    # -----------------------------------------------------------------
    # DELETE /api/v2/profiles/{did}/history/{version}
    # -----------------------------------------------------------------

    async def delete_history_version(
        self,
        *,
        did: str,
        version: int,
        public_key: bytes,
        private_key: bytes,
        reason: str | None = None,
    ) -> None:
        """Tombstone a single history version. Operator-authenticated.

        Returns None on success; raises ``httpx.HTTPStatusError``
        with the structured 403 body when persistence opt-in
        blocks the call (``code == "persistence_opt_in"``).

        Raises ``ValueError`` if ``did`` is not canonical
        (PT-002 defence-in-depth).
        """
        _validate_did(did)
        path = f"/api/v2/profiles/{did}/history/{version}"
        body = json.dumps(
            {
                "reason": reason,
                "requester_public_key_b64": base64.b64encode(public_key).decode("ascii"),
            }
        ).encode("utf-8")
        headers = self._sigauth_headers(
            method="DELETE",
            path=path,
            body=body,
            private_key=private_key,
            keyid=did,
            # Constant body whenever `reason` is None (its default), so the default
            # body-derived nonce would repeat across calls — see `_sigauth_headers`.
            nonce=secrets.token_hex(16),
        )
        headers["Content-Type"] = "application/json"
        resp = await self._client.request("DELETE", path, content=body, headers=headers)
        resp.raise_for_status()

    # -----------------------------------------------------------------
    # DELETE /api/v2/profiles/{did}
    # -----------------------------------------------------------------

    async def delete_profile(
        self,
        *,
        did: str,
        public_key: bytes,
        private_key: bytes,
        reason: str | None = None,
    ) -> None:
        """Tombstone every history version (full profile delete).

        Same persistence-opt-in semantics as
        ``delete_history_version`` — ``card_history`` or
        ``key_chain`` opt-in returns 403.

        **This also runs topology erasure, and a 204 does not mean everything
        went.** The route subtracts every *revocable* contribution the DID is a
        data subject of. Contributions written while ``persistence.scope`` held
        ``"reputation"`` are in the non-revocable bucket and survive — and this
        call still returns **204**, unlike the ``card_history`` / ``key_chain``
        opt-ins above, which make it 403. The asymmetry is deliberate (the delete
        genuinely succeeds; part of the reputational record is genuinely
        permanent), but it means a subject exercising Art. 17 through this method
        can be told "done" while data about them remains. See
        :class:`synpareia.profile.PersistenceOptIn` for what that opt-in commits
        to and why it cannot be undone.

        Raises ``ValueError`` if ``did`` is not canonical
        (PT-002 defence-in-depth).
        """
        _validate_did(did)
        path = f"/api/v2/profiles/{did}"
        body = json.dumps(
            {
                "reason": reason,
                "requester_public_key_b64": base64.b64encode(public_key).decode("ascii"),
            }
        ).encode("utf-8")
        headers = self._sigauth_headers(
            method="DELETE",
            path=path,
            body=body,
            private_key=private_key,
            keyid=did,
            # Same constant-body case as `delete_history_version` above.
            nonce=secrets.token_hex(16),
        )
        headers["Content-Type"] = "application/json"
        resp = await self._client.request("DELETE", path, content=body, headers=headers)
        resp.raise_for_status()

    # -----------------------------------------------------------------
    # Witness anchor — hash-only timestamp seal
    # -----------------------------------------------------------------

    async def request_witness_anchor(
        self,
        *,
        witness_url: str,
        signed_bytes: bytes,
        access_token: str | None = None,
    ) -> SealPayload:
        """Request a hash-only timestamp seal from ``witness_url``.

        The witness sees only ``SHA-256(signed_bytes)`` — never the
        DID, the card content, or any operator identifier
        (sparse-witness construction). Returns the parsed
        ``SealPayload`` from ``synpareia.witness.client``.

        Lives on ``ProfileClient`` rather than ``WitnessClient``
        because the operator typically holds one ``ProfileClient``
        per directory; the witness URL is per-call so the same
        client can anchor against any witness on demand.
        """
        from synpareia.witness.client import WitnessClient

        card_hash = hashlib.sha256(signed_bytes).digest()
        async with WitnessClient(witness_url) as witness:
            if access_token:
                witness._client.headers["X-Access-Token"] = access_token  # noqa: SLF001
            return await witness.timestamp_seal(card_hash)

    # -----------------------------------------------------------------
    # Internal helpers
    # -----------------------------------------------------------------

    # -----------------------------------------------------------------
    # POST /api/v2/events — submit a topology event
    # -----------------------------------------------------------------

    async def submit_event(
        self,
        *,
        envelope: dict[str, Any],
        private_key: bytes,
    ) -> dict[str, Any]:
        """Submit one signed topology event to the directory's ingest endpoint.

        ``envelope`` comes from :func:`synpareia.topology.build_topology_event`.
        The request is RFC 9421-signed with ``keyid`` set to the envelope's
        ``author_did``: the endpoint requires submitter == author, so a valid
        signature proves the author submitted their own event rather than
        someone replaying it.

        Returns ``{event_hash, idempotent, channels_applied}`` — note the wire
        name is ``channels_applied``; ``applied`` is the service's internal field
        name and is not what comes back. **Read ``idempotent``** —
        a re-submitted event returns 201 with ``idempotent=true`` and applies
        nothing, so treating a 2xx as "recorded again" would over-count on any
        retry.

        Raises ``httpx.HTTPStatusError`` on non-2xx. The important one is **403**,
        which means a data-subject has not consented to being recorded on a
        channel — not that the request was malformed. Its body carries the
        subject and channel; surface those rather than a generic failure, because
        the caller's next step ("ask them to grant") is entirely different from
        the next step for a 400.

        (This client is named for profiles but is the directory client; events go
        to the same service and share its auth, so a second client would mean a
        second connection and a second copy of the signing code.)
        """
        author_did = envelope["author_did"]
        path = "/api/v2/events"
        body = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
        headers = self._sigauth_headers(
            method="POST",
            path=path,
            body=body,
            private_key=private_key,
            keyid=author_did,
        )
        headers["Content-Type"] = "application/json"
        response = await self._client.post(path, content=body, headers=headers)
        response.raise_for_status()
        result: dict[str, Any] = response.json()
        return result

    # -----------------------------------------------------------------
    # GET /api/v2/reputation/{subject_did} — anchored reputation read
    # -----------------------------------------------------------------

    async def get_reputation(
        self,
        *,
        subject_did: str,
        asker_did: str,
        private_key: bytes,
    ) -> dict[str, Any]:
        """What the directory can tell **you** about ``subject_did``.

        Returns ``{subject, magnitude, confidence}``:

        - ``magnitude`` — backing-weighted mean valence in ``[-1, 1]``.
        - ``confidence`` — how much interaction backs it. This is an
          accumulated weight, **not a probability**, so it has no upper
          bound and ``0.5`` does not mean "50% sure".

        **Read ``confidence`` first.** ``0.0`` means nothing visible to
        you backs this subject, and ``magnitude`` is then meaningless
        rather than neutral — a subject nobody you can reach has ever
        interacted with, and one everybody rates exactly average, both
        come back with ``magnitude == 0.0``.

        The answer is **anchored on you**: the walk starts from
        ``asker_did``, so two askers legitimately get different numbers
        for the same subject and there is no global score to reconcile
        them against. Nothing about *who* contributed, or by what path,
        is served — the topology is an internal substrate and this
        collapsed pair is the only shape it is ever surfaced in.

        It is **advisory**. The directory does not rank, threshold, or
        decide; run this through your own trust inference.

        An unknown subject is ``confidence: 0.0``, not a 404 — the route
        deliberately cannot be used to test whether a DID exists.

        Served by the hosted directory since the 2026-08-19 deploy
        (verified live: an unsigned GET returns 401 ``signature_missing``,
        i.e. routed-and-refusing, not 404). A **404** from this call now
        means the ``base_url`` points at a directory built before the
        route existed — a deployment fact about that directory, not a
        statement about the subject.

        The response is validated before it reaches you: ``subject``
        must be the DID you asked about, ``magnitude`` must be a finite
        number in ``[-1, 1]``, and ``confidence`` a finite number
        ``>= 0``. A body failing any of those raises ``ValueError``
        rather than being returned. This is not paranoia about our own
        service — ``json.loads`` accepts bare ``Infinity`` and ``NaN``,
        which are not JSON, and either one silently wins every
        comparison a caller makes against a trust signal.

        Raises ``ValueError`` if either DID is non-canonical (PT-002),
        and ``httpx.HTTPStatusError`` on non-2xx — notably **400
        ``self_reputation``** when ``subject_did == asker_did``. Asking
        about yourself is a different question, not a weaker version of
        this one, and **no route answers it**: your own view of yourself
        is your local record, not something the network serves back.

        Signed with a **fresh random nonce** rather than this client's
        default body-derived one. A GET has an empty body, so the
        derivation would be constant per (asker, subject) — and a nonce
        that never changes is one any future nonce-dedup layer would use
        to reject your second legitimate read of the same subject. (It
        is not replay protection: ``created``/``expires`` already differ
        per call, and a captured header set stays replayable for the
        60-second expiry window.)
        """
        _validate_did(subject_did)
        _validate_did(asker_did)
        path = f"/api/v2/reputation/{subject_did}"
        headers = self._sigauth_headers(
            method="GET",
            path=path,
            body=b"",
            private_key=private_key,
            keyid=asker_did,
            # A fresh nonce per call, not the default `sha256(body + path + method)`
            # derivation — an empty body collapses that to a constant per (asker,
            # subject), and re-reading the same subject is a new operation, not a
            # retry. Full rule in `_sigauth_headers`. Not a replay defence: repeat
            # reads already differed in `created`/`expires`.
            nonce=secrets.token_hex(16),
        )
        resp = await self._client.get(path, headers=headers)
        resp.raise_for_status()
        return _ensure_reputation(resp.json(), subject_did=subject_did)

    def _sigauth_headers(
        self,
        *,
        method: str,
        path: str,
        body: bytes,
        private_key: bytes,
        keyid: str,
        nonce: str | None = None,
    ) -> dict[str, str]:
        """Sign a request for this client's base URL.

        ``nonce`` defaults to a derivation over ``(body, path, method)``, so two
        calls with the same body re-sign with the same nonce. The rule for when
        that is acceptable is **not** "does the body change" but "does an
        identical body mean an identical operation":

        - ``publish`` and ``submit_event`` keep the default. There, a repeated
          body *is* a retry — the directory dedups a republished card by content
          hash and a resubmitted event by ``event_hash`` — so a repeated nonce
          describes a repeated call accurately.
        - ``get_reputation`` and both DELETEs pass ``secrets.token_hex(16)``.
          Their bodies cannot distinguish calls at all: a GET's body is empty, and
          the DELETEs send a fixed ``{"reason": None, "requester_public_key_b64":
          ...}`` under the default ``reason``. Yet each call is a genuinely new
          operation — an agent reads the same subject repeatedly as its view
          changes, and a card can be republished and re-deleted. A constant nonce
          would make those indistinguishable from retries.

        Why it matters: RFC 9421 leaves nonce tracking to the verifier (see
        ``verify_request``), so the directory can add dedup at any time without
        touching this client. Under dedup, a constant nonce admits the first call
        and rejects every legitimate one after it.

        This is a uniqueness property, **not** a replay defence. ``created`` and
        ``expires`` are per-call and covered by the signature, so signatures were
        never byte-identical across calls even with the derived nonce; and a
        captured header set remains replayable for the signature's 60-second
        lifetime whatever the nonce is.
        """
        target_uri = f"{self._base_url}{path}"
        signed = sign_request(
            method=method,
            target_uri=target_uri,
            body=body,
            private_key=private_key,
            keyid=keyid,
            nonce=nonce or hashlib.sha256(body + path.encode() + method.encode()).hexdigest()[:16],
        )
        return signed.headers()


# ---------------------------------------------------------------------------
# Sync wrapper
# ---------------------------------------------------------------------------


class SyncProfileClient:
    """Synchronous wrapper around :class:`ProfileClient`.

    Use the async client directly when you already have an event loop; this wrapper is for
    scripts and one-shot CLI tools::

        with SyncProfileClient("https://directory.synpareia.com") as client:
            client.submit_event(envelope=envelope, private_key=key)
            view = client.get_reputation(
                subject_did=them, asker_did=me, private_key=key
            )

    ONE LOOP PER CLIENT, NOT ONE PER CALL — the same correction :class:`SyncWitnessClient`
    received in 0.7.0, applied here in the same release. Until now each method wrapped its
    coroutine in its own ``self._run()``, creating and destroying a loop per call, while
    the underlying ``httpx.AsyncClient`` and therefore its keep-alive connection pool was
    created once in ``__init__``. The pooled socket stayed registered with the loop that
    first used it, so the *second* call on any instance died in the transport's close
    callback with ``RuntimeError: Event loop is closed``.

    That made the two-call sequence above — the whole point of adding ``submit_event`` and
    ``get_reputation`` to this class — raise for anyone who copied it. It was deterministic
    against any HTTP/1.1 keep-alive server, i.e. against the real directory, and invisible
    to the test suite because ``ASGITransport`` pools no socket and so binds nothing to a
    loop. See ``tests/integration/test_profile_client_sync_loop.py``, which drives a real
    socket for exactly that reason.
    """

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 10.0,
        access_token: str | None = None,
    ) -> None:
        self._async_client = ProfileClient(base_url, timeout=timeout, access_token=access_token)
        self._loop = asyncio.new_event_loop()

    def __enter__(self) -> SyncProfileClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _run(self, coro: Coroutine[Any, Any, _T]) -> _T:
        if self._loop.is_closed():
            coro.close()
            raise RuntimeError("SyncProfileClient is closed")
        return self._loop.run_until_complete(coro)

    def close(self) -> None:
        """Close the HTTP connection and the loop. Safe to call more than once."""
        if self._loop.is_closed():
            return
        try:
            self._loop.run_until_complete(self._async_client.close())
        finally:
            self._loop.close()

    def publish(
        self,
        *,
        did: str,
        signed_bytes: bytes,
        signature: bytes,
        public_key: bytes,
        private_key: bytes,
    ) -> dict[str, Any]:
        return self._run(
            self._async_client.publish(
                did=did,
                signed_bytes=signed_bytes,
                signature=signature,
                public_key=public_key,
                private_key=private_key,
            )
        )

    def get_existence(self, *, did: str) -> dict[str, Any]:
        return self._run(self._async_client.get_existence(did=did))

    def get_history(
        self, *, did: str, limit: int = 50, cursor: int | None = None
    ) -> dict[str, Any]:
        return self._run(self._async_client.get_history(did=did, limit=limit, cursor=cursor))

    def get_well_known(self, *, did: str) -> dict[str, Any]:
        return self._run(self._async_client.get_well_known(did=did))

    def delete_history_version(
        self,
        *,
        did: str,
        version: int,
        public_key: bytes,
        private_key: bytes,
        reason: str | None = None,
    ) -> None:
        self._run(
            self._async_client.delete_history_version(
                did=did,
                version=version,
                public_key=public_key,
                private_key=private_key,
                reason=reason,
            )
        )

    def delete_profile(
        self,
        *,
        did: str,
        public_key: bytes,
        private_key: bytes,
        reason: str | None = None,
    ) -> None:
        self._run(
            self._async_client.delete_profile(
                did=did,
                public_key=public_key,
                private_key=private_key,
                reason=reason,
            )
        )

    def request_witness_anchor(
        self,
        *,
        witness_url: str,
        signed_bytes: bytes,
        access_token: str | None = None,
    ) -> SealPayload:
        return self._run(
            self._async_client.request_witness_anchor(
                witness_url=witness_url,
                signed_bytes=signed_bytes,
                access_token=access_token,
            )
        )

    # Both halves of the topology loop — contribute an event, then read what the
    # network can tell you. `submit_event` had no sync wrapper, so a sync caller
    # could publish a card and delete it but could not participate in reputation
    # at all; adding only the read would have left the same hole one step later.

    def submit_event(self, *, envelope: dict[str, Any], private_key: bytes) -> dict[str, Any]:
        return self._run(
            self._async_client.submit_event(envelope=envelope, private_key=private_key)
        )

    def get_reputation(
        self, *, subject_did: str, asker_did: str, private_key: bytes
    ) -> dict[str, Any]:
        return self._run(
            self._async_client.get_reputation(
                subject_did=subject_did, asker_did=asker_did, private_key=private_key
            )
        )


def _ensure_dict(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        msg = f"expected JSON object response, got {type(payload).__name__}"
        raise TypeError(msg)
    return payload


def _ensure_reputation(payload: Any, *, subject_did: str) -> dict[str, Any]:
    """Check a reputation body says what :meth:`ProfileClient.get_reputation` promises.

    The docstring makes three claims a caller will act on — ``magnitude`` lies in
    ``[-1, 1]``, ``confidence`` is a non-negative accumulated weight, and ``subject`` is
    the DID you asked about. Nothing enforced any of them: the body went back through
    ``resp.json()`` verbatim.

    That matters more here than for the other routes because these two numbers are a
    **trust signal** — the caller's next move is a decision about a counterparty. And
    Python's ``json.loads`` accepts bare ``Infinity``, ``-Infinity`` and ``NaN``, which are
    not JSON at all (RFC 8259 has no such literals), so ``confidence: Infinity`` parses
    cleanly and outranks every honest report the caller will ever see. ``NaN`` is worse
    than wrong: it makes every comparison false, so a threshold test silently takes the
    "not trusted" branch and a sort order becomes undefined.

    Fail loudly instead. A directory returning these is broken or hostile, and either way
    the caller cannot use the answer. Precedent: ADV-054.
    """
    body = _ensure_dict(payload)

    served = body.get("subject")
    if served != subject_did:
        msg = f"directory answered about {served!r}, not the requested subject {subject_did!r}"
        raise ValueError(msg)

    for field, low, high in (("magnitude", -1.0, 1.0), ("confidence", 0.0, None)):
        value = body.get(field)
        # bool is an int subclass; `True` is not a reputation value.
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            msg = f"reputation {field} is not a number: {value!r}"
            raise ValueError(msg)
        if not math.isfinite(value):
            msg = f"reputation {field} is not finite: {value!r}"
            raise ValueError(msg)
        if value < low or (high is not None and value > high):
            bound = f"[{low}, {high}]" if high is not None else f">= {low}"
            msg = f"reputation {field} out of range {bound}: {value!r}"
            raise ValueError(msg)

    return body

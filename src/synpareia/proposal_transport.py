"""Wire format for passing a `BlockProposal` between parties (B1 slice 1).

`proposal.py` ships the multi-signer primitive and deliberately no transport
(`docs/explorations/chain-policy-primitive.md` §5.6.2). This module supplies the
missing half: a self-contained string a proposal can travel in, over any channel
the parties already have — mailbox, A2A payload, MCP tool result, email body.

The shape deliberately mirrors `encode_signed` in the Trust MCP: a version
prefix followed by base64url of a JCS-canonical JSON body. An agent that can
already pass a signed claim can pass a proposal with no new channel.

**Public keys ride inside the envelope, and that is safe** because synpareia
DIDs self-certify: `did:synpareia:<sha256(public_key)>`. `decode_proposal`
rehashes every key it is given and rejects any that does not match its DID, so
a receiver needs no directory, no network, and no trusted third party to know
that a key belongs to the DID claiming it. This is what keeps co-signing usable
offline (`docs/explorations/cosign-transport.md` §3).

**Naming, because two things here are called "envelope".** `BlockProposal.
envelope_bytes()` is the *signing* envelope — the canonical bytes every party
signs. The *transport* envelope is what this module encodes, and it carries the
signing envelope's inputs rather than the signing envelope itself. They are
different objects; `encode`/`decode` here never produce signable bytes.

What decoding guarantees, and what it does not. A decoded proposal is
structurally intact, every carried key provably belongs to its DID, and any
content that *does* arrive provably matches the `content_hash` the signatures
commit to. It does **not** mean the signatures are good — call
`verify_proposal`, which `decode_proposal` deliberately does not call for you,
so that "this parsed" and "this verified" stay separate answers.

**One thing it cannot tell you, and this is a real limitation rather than a
missing check.** The signing envelope covers `content_hash`; it does not cover
whether content is *present*. So an on-path party can strip `content_b64` from a
`FULL` proposal and the result is byte-identical, in everything a signature
protects, to a proposal genuinely started as `HASH_ONLY` — `verify_proposal`
still returns `True`. No decode-time check can separate the two, because the
distinguishing fact was never signed. A partial check (declare the mode in the
payload and cross-check) would catch only a careless stripper while reading like
protection, so it is deliberately absent.

The enforcement point is therefore the tool layer, which must refuse to co-sign
anything it cannot display (`cosign-transport.md` H2) — that turns a downgrade
into a refusal rather than a blind signature. `test_a_stripped_full_proposal_is
_indistinguishable_from_hash_only` pins this as current behaviour so that
closing it forces this paragraph to be rewritten. The sound fix, if it is
wanted, is to bind the mode where signatures already reach: `metadata` is
covered by `metadata_hash`, so a mode recorded there cannot be flipped without
breaking every signature. That changes what `start_proposal` writes and is
raised as an open question in the design note rather than decided here.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from synpareia.block import Block
from synpareia.hash import content_hash as compute_content_hash
from synpareia.hash import jcs_canonicalize
from synpareia.proposal import BlockProposal
from synpareia.types import DID_PREFIX

__all__ = [
    "PROPOSAL_V1_PREFIX",
    "DecodedProposal",
    "ProposalDecodeError",
    "decode_proposal",
    "encode_proposal",
]

PROPOSAL_V1_PREFIX = "synpareia-proposal:v1:"

# Bound on the encoded string. A proposal carries at most one block's content
# plus a handful of 32/64-byte keys and signatures; anything past this is not a
# proposal we produced, and decoding it costs the receiver memory before any
# structural check can reject it.
MAX_ENVELOPE_BYTES = 1_048_576


class ProposalDecodeError(ValueError):
    """Raised when a transport envelope cannot be decoded into a proposal.

    Subclasses `ValueError` so callers that already handle the proposal
    module's validation errors keep working unchanged.
    """


@dataclass(frozen=True)
class DecodedProposal:
    """A proposal recovered from the wire, with the keys that travelled with it.

    `public_keys` is exactly what `verify_proposal` and `assemble_block` take,
    so the usual next call is
    ``verify_proposal(decoded.proposal, decoded.public_keys)``.
    """

    proposal: BlockProposal
    public_keys: dict[str, bytes]


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _b64d(value: object, field: str) -> bytes:
    if not isinstance(value, str):
        msg = f"{field} must be a base64 string"
        raise ProposalDecodeError(msg)
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        msg = f"{field} is not valid base64"
        raise ProposalDecodeError(msg) from exc


def encode_proposal(proposal: BlockProposal, *, public_keys: dict[str, bytes]) -> str:
    """Encode `proposal` and its signers' public keys into one transport string.

    `public_keys` must cover every DID that has already signed — a receiver
    cannot verify a signature whose key it was not given, and shipping a
    proposal it structurally cannot check is the failure this refuses up front.
    Keys for signers who have not signed yet are permitted and simply travel
    along; that is how a proposer hands a cosigner the key set in advance.

    Raises `ValueError` if a signature has no matching key, or if a supplied key
    does not hash to the DID it is filed under (the same self-certification rule
    `decode_proposal` enforces, applied here so a malformed envelope is caught
    by its author rather than its recipient).
    """
    missing = proposal.signatures.keys() - public_keys.keys()
    if missing:
        msg = f"public_keys missing DIDs that have signed: {sorted(missing)}"
        raise ValueError(msg)

    for did, key in public_keys.items():
        expected = DID_PREFIX + hashlib.sha256(key).hexdigest()
        if did != expected:
            msg = f"public key filed under {did!r} does not hash to that DID"
            raise ValueError(msg)

    block = proposal.block
    payload: dict[str, Any] = {
        "v": 1,
        "block": {
            "id": block.id,
            "type": str(block.type),
            "author_id": block.author_id,
            "content_hash": block.content_hash.hex(),
            "created_at": block.created_at.isoformat(),
            # Null under any non-FULL content mode. A cosigner then cannot read
            # what they are being asked to sign — see cosign-transport.md H2;
            # the decision to refuse belongs to the tool layer, not here.
            "content_b64": _b64e(block.content) if block.content is not None else None,
            # Carried in full, not hashed: the signing envelope commits to
            # `metadata_hash` and `cosigners_hash`, so a receiver needs the
            # originals to recompute those hashes and check the signatures.
            "metadata": block.metadata,
            "cosigner_dids": [did for did, _ in block.co_signatures],
        },
        "proposer_did": proposal.proposer_did,
        "required_signers": sorted(proposal.required_signers),
        "signatures": {did: _b64e(sig) for did, sig in sorted(proposal.signatures.items())},
        "public_keys": {did: _b64e(key) for did, key in sorted(public_keys.items())},
    }
    body = jcs_canonicalize(payload)
    return PROPOSAL_V1_PREFIX + base64.urlsafe_b64encode(body).decode()


def decode_proposal(encoded: str) -> DecodedProposal:
    """Recover a proposal and its signers' keys from a transport string.

    Every carried public key is rehashed and must equal the DID it is filed
    under; a mismatch raises rather than returning a proposal whose keys cannot
    be trusted to belong to their claimed owners. Signature *validity* is not
    checked here — call `verify_proposal` on the result.

    Raises `ProposalDecodeError` for anything malformed.
    """
    if not isinstance(encoded, str):
        msg = "encoded must be a string"
        raise ProposalDecodeError(msg)
    if len(encoded.encode("utf-8")) > MAX_ENVELOPE_BYTES:
        msg = f"envelope too long (max {MAX_ENVELOPE_BYTES} bytes)"
        raise ProposalDecodeError(msg)
    if not encoded.startswith(PROPOSAL_V1_PREFIX):
        msg = f"not a proposal envelope (expected prefix {PROPOSAL_V1_PREFIX!r})"
        raise ProposalDecodeError(msg)

    raw = encoded[len(PROPOSAL_V1_PREFIX) :]
    try:
        body = base64.urlsafe_b64decode(raw)
    except (binascii.Error, ValueError) as exc:
        msg = "envelope body is not valid base64url"
        raise ProposalDecodeError(msg) from exc

    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        msg = "envelope body is not valid JSON"
        raise ProposalDecodeError(msg) from exc

    if not isinstance(payload, dict):
        msg = "envelope body must be a JSON object"
        raise ProposalDecodeError(msg)
    if payload.get("v") != 1:
        msg = f"unsupported envelope version: {payload.get('v')!r}"
        raise ProposalDecodeError(msg)

    block_data = payload.get("block")
    if not isinstance(block_data, dict):
        msg = "envelope is missing its block"
        raise ProposalDecodeError(msg)

    public_keys = _decode_key_map(payload.get("public_keys"), "public_keys")
    signatures = _decode_key_map(payload.get("signatures"), "signatures", check_did=False)

    for did, key in public_keys.items():
        expected = DID_PREFIX + hashlib.sha256(key).hexdigest()
        if did != expected:
            msg = f"public key filed under {did!r} does not hash to that DID"
            raise ProposalDecodeError(msg)

    unkeyed = signatures.keys() - public_keys.keys()
    if unkeyed:
        msg = f"envelope carries signatures with no public key: {sorted(unkeyed)}"
        raise ProposalDecodeError(msg)

    block = _rebuild_block(block_data)

    required = payload.get("required_signers")
    if not isinstance(required, list) or not all(isinstance(d, str) for d in required):
        msg = "required_signers must be a list of strings"
        raise ProposalDecodeError(msg)
    proposer = payload.get("proposer_did")
    if not isinstance(proposer, str):
        msg = "proposer_did must be a string"
        raise ProposalDecodeError(msg)

    try:
        proposal = BlockProposal(
            block=block,
            proposer_did=proposer,
            required_signers=frozenset(required),
            signatures=signatures,
        )
    except ValueError as exc:
        # BlockProposal.__post_init__ enforces proposer/author agreement and
        # the cosigner-set invariant; a wire envelope that violates either is
        # malformed input, not a programming error in the caller.
        msg = f"envelope does not describe a valid proposal: {exc}"
        raise ProposalDecodeError(msg) from exc

    return DecodedProposal(proposal=proposal, public_keys=public_keys)


def _decode_key_map(
    value: object,
    field: str,
    *,
    check_did: bool = True,
) -> dict[str, bytes]:
    """Decode a `{did: base64}` object into `{did: bytes}`."""
    if not isinstance(value, dict):
        msg = f"{field} must be a JSON object"
        raise ProposalDecodeError(msg)
    out: dict[str, bytes] = {}
    for did, encoded in value.items():
        if not isinstance(did, str):
            msg = f"{field} keys must be strings"
            raise ProposalDecodeError(msg)
        if check_did and not did.startswith(DID_PREFIX):
            msg = f"{field} key {did!r} is not a synpareia DID"
            raise ProposalDecodeError(msg)
        out[did] = _b64d(encoded, f"{field}[{did}]")
    return out


def _rebuild_block(data: dict[str, Any]) -> Block:
    """Rebuild the unsigned skeleton, including its placeholder co-signatures."""
    for field in ("id", "type", "author_id", "content_hash", "created_at"):
        if not isinstance(data.get(field), str):
            msg = f"block.{field} must be a string"
            raise ProposalDecodeError(msg)

    try:
        content_hash = bytes.fromhex(data["content_hash"])
    except ValueError as exc:
        msg = "block.content_hash is not valid hex"
        raise ProposalDecodeError(msg) from exc

    try:
        created_at = datetime.fromisoformat(data["created_at"])
    except ValueError as exc:
        msg = "block.created_at is not an ISO-8601 timestamp"
        raise ProposalDecodeError(msg) from exc

    content_b64 = data.get("content_b64")
    content = None if content_b64 is None else _b64d(content_b64, "block.content_b64")

    # Rebind content to its hash. THIS CHECK IS LOAD-BEARING, and its absence
    # was a live content-substitution hole found by the test below it.
    #
    # The signing envelope commits to `content_hash`, not to the content bytes.
    # In-process that distinction is invisible, because `start_proposal` derives
    # the hash from the content it was handed. Over the wire they arrive as two
    # independent fields, so an attacker can swap `content_b64` and leave
    # `content_hash` untouched: every signature still verifies, and the cosigner
    # reads attacker-chosen text while signing the hash of something else. That
    # is the "show A, sign B" attack the whole primitive exists to prevent,
    # walking in through the transport.
    if content is not None and compute_content_hash(content) != content_hash:
        msg = "block.content does not match block.content_hash"
        raise ProposalDecodeError(msg)

    metadata = data.get("metadata")
    if not isinstance(metadata, dict):
        msg = "block.metadata must be a JSON object"
        raise ProposalDecodeError(msg)

    cosigner_dids = data.get("cosigner_dids")
    if not isinstance(cosigner_dids, list) or not all(isinstance(d, str) for d in cosigner_dids):
        msg = "block.cosigner_dids must be a list of strings"
        raise ProposalDecodeError(msg)

    return Block(
        id=data["id"],
        type=data["type"],
        author_id=data["author_id"],
        content_hash=content_hash,
        created_at=created_at,
        content=content,
        signature=None,
        metadata=metadata,
        # Placeholders, exactly as `start_proposal` seeds them: the signing
        # envelope binds the cosigner set, so these must come back in the same
        # shape or every signature over the envelope fails.
        co_signatures=tuple((did, b"") for did in cosigner_dids),
    )

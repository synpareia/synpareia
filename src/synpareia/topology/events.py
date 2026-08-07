"""Build a signed topology event envelope — the agent-facing write shape.

WHY THIS MODULE EXISTS
----------------------
The directory's ingest endpoint takes a **co-signable block** whose content is a
canonicalised tag payload, submitted over an RFC 9421-signed HTTP request. Both
halves are real cryptography with exact serialisation rules, and getting either
wrong produces a 400/401 rather than anything diagnostic.

Nothing in the published libraries built that envelope, so recording an
interaction meant reproducing the block-signing envelope by hand. Mechanically
possible; not something an agent discovers. This module is the difference between
"the endpoint exists" and "an agent can use it".

WHAT AN EVENT SAYS, AND WHAT IT DELIBERATELY DOES NOT
-----------------------------------------------------
The intent (legal §11.4 invariant 2) is that the network learns *that* two agents
transacted and *how it went*, never *what about*. There is no content column, no
message body, no free-text assessment: the stored row is tags, event hash,
signatures, per-subject consent mode, receipt time.

**Content-lessness is now enforced at the schema, not merely advised.** The v1 tag
allowlist is deny-by-default, so no unknown key can ride along, and the one
free-ish field — `context` — is bounded to a short lowercase slug of at most 32
characters. An earlier version of this note said `context` was unbounded and stored
verbatim, which was true and is no longer.

**What the slug bound does and does not stop, per case rather than as a class.** It
is a *shape* bound: `[a-z0-9](?:[a-z0-9_-]{0,30}[a-z0-9])?`. Prose is rejected,
because prose has spaces and punctuation — `"meet me at 5"` does not match. Anything
over 32 characters is rejected. What is **not** rejected is content that has been
squeezed into the shape: `base32(b"bob@example.com").lower()` is 24 characters of
`[a-z0-9]` and passes, as does `call-me-on-07700900123`. An earlier draft of this
paragraph claimed contact details were rejected; they are only rejected when written
the way a human would write them. The bound makes content-shaped values impossible,
not content impossible — see the comment on `_CONTEXT_RE` in `tags.py`, which states
the same limit at the point that enforces it.

**Where that rejection happens matters, and it is not here.** This module signs what
it is given; `validate_tags` runs directory-side. A hand-built payload with a bad
`context` is therefore canonicalised, signed and sent before anything refuses it, and
the caller learns from a 422 rather than from a local error. That asymmetry with
`build_interaction_tags` — which *does* range-check its arguments locally — is a known
rough edge, not a claim that the client enforces the bound. If you construct a tag
payload by hand rather than through `build_interaction_tags`, call
`synpareia.topology.validate_tags` on it first to fail at the boundary instead of
after a signed round trip.

`build_interaction_tags` emits no `context` at all — the safe default, since the field
is optional and v1 maps no meaning from it. Treat it as a machine-readable category
label, never a description of what happened: the bound stops content-shaped values,
but a slug can still be chosen carelessly.

CONSENT IS THE CALLER'S PROBLEM, AND IT SHOULD BE
-------------------------------------------------
This module signs what you ask it to sign. It does **not** check whether the
counterparty has consented — the directory does that, fail-closed, and rejects
the whole event with a 403 if any data-subject has not. Duplicating that check
here would mean two implementations of a consent rule, which is exactly how the
two drift and the weaker one wins. Callers should surface the directory's
refusal rather than pre-empt it; the refusal carries which subject and which
channel, which a local guess could not.
"""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING, Any

from synpareia.block import Block, _signing_envelope
from synpareia.hash import content_hash, jcs_canonicalize
from synpareia.signing import sign as ed25519_sign

if TYPE_CHECKING:
    from datetime import datetime

__all__ = ["TOPOLOGY_EVENT_BLOCK_TYPE", "build_interaction_tags", "build_topology_event"]

#: The block type the directory's ingest endpoint accepts.
#:
#: **Deliberately duplicated.** The directory declares the same constant in
#: `schemas/topology_event.py`. The SDK cannot import it — the dependency runs
#: one way, SDK ← service — so the string exists twice and a silent divergence
#: would make every submitted event fail verification with no useful error.
#: The pair is pinned by a test on the SERVICE side, which is the only side that
#: can see both. If you change this, that test fails; that is the intent.
TOPOLOGY_EVENT_BLOCK_TYPE = "topology.event"

#: Milli-unit scale. The wire carries integers, not floats — a float would make
#: two agents' canonical bytes differ on the same logical value and break the
#: content hash, so the scale is fixed at the schema rather than left to callers.
_MILLI = 1000


def build_interaction_tags(
    *,
    parties: list[str],
    magnitude: float = 0.5,
    valence: float | None = None,
) -> dict[str, Any]:
    """Build the v1 tag payload for an interaction between ``parties``.

    ``magnitude`` is how substantial the dealing was (0..1); ``valence`` is how
    it went (-1..1), omitted entirely when there is no assessment to record.

    **Magnitude and valence are separate on purpose.** "We did a lot together and
    it went badly" and "we barely interacted and it went fine" are different
    facts, and collapsing them into one number would make a single bad outcome
    with a long history indistinguishable from a single bad outcome with none.
    Magnitude drives how much the edge counts; valence drives which way.

    Both are sent as integer milli-units. Floats are accepted here and converted
    once, at the boundary, so callers think in natural units and the wire stays
    exact.
    """
    if len(parties) < 2:  # noqa: PLR2004 — an interaction needs two sides
        msg = f"an interaction needs at least two parties; got {parties!r}"
        raise ValueError(msg)
    if len(set(parties)) != len(parties):
        msg = f"parties must be distinct; got {parties!r}"
        raise ValueError(msg)
    if not 0.0 <= magnitude <= 1.0:
        msg = f"magnitude must be in [0, 1]; got {magnitude!r}"
        raise ValueError(msg)
    if valence is not None and not -1.0 <= valence <= 1.0:
        msg = f"valence must be in [-1, 1]; got {valence!r}"
        raise ValueError(msg)

    payload: dict[str, Any] = {
        "tag_schema_version": "1",
        "parties": list(parties),
        "interaction_magnitude": round(magnitude * _MILLI),
    }
    if valence is not None:
        payload["valence"] = round(valence * _MILLI)
    return payload


def build_topology_event(
    *,
    author_did: str,
    author_private_key: bytes,
    tags: dict[str, Any],
    created_at: datetime,
    block_id: str,
    deliverable: bool = False,
) -> dict[str, Any]:
    """Sign a topology event and return the envelope the ingest endpoint accepts.

    ``deliverable`` is the author's half of the may-deliver decision: it declares
    the event *may* be served into a third party's aggregate. It is only half —
    every data-subject must also have authorised delivery, or the directory
    records the event as bilateral (visible to the parties, invisible to
    strangers). Both sides are required and neither can override the other, so an
    author cannot publish a counterparty's data and a counterparty cannot force
    an author to publish.

    Defaults to ``False``: the fail-closed direction. An event that should have
    been private and was published cannot be un-published, whereas an event that
    should have been public and was not is a re-send.

    ``block_id`` and ``created_at`` are caller-supplied because both are bound
    into the **signing envelope**, and the directory's event hash is derived from
    the signed block — so changing either mints a different event. (They do NOT
    enter ``content_hash``, which covers the tags alone. An earlier version of
    this docstring said they did, and believing it is exactly how you end up with
    a stable ``block_id`` and a drifting ``created_at``, i.e. no idempotency at
    all while appearing to have it.)

    Re-submitting with both values identical is a no-op at the directory. That is
    why neither defaults to "now" or a fresh uuid: a retry after a network timeout
    would silently record a second interaction on a live shared graph.
    """
    content = jcs_canonicalize(tags)
    metadata: dict[str, Any] = {}
    if deliverable:
        # The class name is the wire contract; the directory rejects unknown
        # values rather than coercing them.
        metadata["visibility"] = "network_traversable"

    block = Block(
        id=block_id,
        type=TOPOLOGY_EVENT_BLOCK_TYPE,
        author_id=author_did,
        content_hash=content_hash(content),
        created_at=created_at,
        content=content,
        signature=None,
        metadata=metadata,
        co_signatures=(),
    )
    signature = ed25519_sign(author_private_key, jcs_canonicalize(_signing_envelope(block)))

    return {
        "block_id": block_id,
        "author_did": author_did,
        "created_at": created_at.isoformat(),
        "tags": tags,
        "metadata": metadata,
        "author_signature_b64": base64.b64encode(signature).decode("ascii"),
        "co_signatures": [],
    }

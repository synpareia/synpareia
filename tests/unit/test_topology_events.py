"""Tests for the topology event builder — the client half of the write path.

WHY THIS FILE EXISTS AT ALL. A gate review found three defects in this surface
and noted the proximate cause: the module had no tests in its own package. The
only coverage lived in the private monorepo's service integration suite, so the
SDK's published CI was green while exercising none of it. A library whose tests
live in a repo its users cannot see is a library with no tests.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from synpareia.identity import generate
from synpareia.topology import (
    TOPOLOGY_EVENT_BLOCK_TYPE,
    build_interaction_tags,
    build_topology_event,
)

_AT = datetime(2026, 7, 30, 12, 0, 0, tzinfo=UTC)


class TestInteractionTags:
    def test_natural_units_convert_to_integer_milli_units(self) -> None:
        """The wire carries ints. A float would make two agents' canonical bytes
        differ on the same logical value and break the content hash."""
        tags = build_interaction_tags(
            parties=["did:ex:a", "did:ex:b"], magnitude=0.75, valence=-0.5
        )
        assert tags["interaction_magnitude"] == 750
        assert tags["valence"] == -500
        assert all(isinstance(v, int) for v in (tags["interaction_magnitude"], tags["valence"]))

    def test_omitted_valence_is_absent_not_zero(self) -> None:
        """ "We interacted" and "we interacted and it was neutral" are different
        statements. A zero valence is an assessment; no valence is none."""
        tags = build_interaction_tags(parties=["did:ex:a", "did:ex:b"])
        assert "valence" not in tags

        neutral = build_interaction_tags(parties=["did:ex:a", "did:ex:b"], valence=0.0)
        assert neutral["valence"] == 0

    def test_no_free_text_is_emitted(self) -> None:
        """The builder emits no `context`.

        `context` is now bounded at the schema — a short lowercase slug, enforced by
        `validate_tags` — so the allowlist no longer admits prose through an approved
        key. This builder's contribution is separate and still worth pinning: it never
        populates the field at all, so the safe path is the default path.

        Note what this test can and cannot see. It asserts the emitted key set, which
        holds regardless of how `context` is validated; the bound itself is covered in
        `test_topology_context_is_not_free_text.py`. Keeping the two separate is
        deliberate — a builder that started emitting `context` would be a change worth
        catching even if every value it emitted were legal.
        """
        tags = build_interaction_tags(parties=["did:ex:a", "did:ex:b"], valence=1.0)
        assert set(tags) == {"tag_schema_version", "parties", "interaction_magnitude", "valence"}

    @pytest.mark.parametrize(
        ("kwargs", "fragment"),
        [
            ({"parties": ["did:ex:a"]}, "at least two parties"),
            ({"parties": ["did:ex:a", "did:ex:a"]}, "distinct"),
            ({"parties": ["did:ex:a", "did:ex:b"], "magnitude": 1.5}, "magnitude"),
            ({"parties": ["did:ex:a", "did:ex:b"], "valence": -2.0}, "valence"),
        ],
    )
    def test_out_of_range_inputs_are_refused_locally(self, kwargs: dict, fragment: str) -> None:
        """Fail at the boundary, not after a signed round-trip.

        These are the caller's own mistakes and are knowable without the network;
        letting them through means an agent debugging a 400 from a remote service
        for something its own arguments made inevitable.
        """
        with pytest.raises(ValueError, match=fragment):
            build_interaction_tags(**kwargs)


class TestTopologyEvent:
    def _env(self, **over: object) -> dict:
        profile = generate()
        assert profile.private_key is not None
        kwargs: dict = {
            "author_did": profile.id,
            "author_private_key": profile.private_key,
            "tags": build_interaction_tags(parties=[profile.id, "did:ex:b"], valence=0.5),
            "created_at": _AT,
            "block_id": "blk_1",
        }
        kwargs.update(over)
        return build_topology_event(**kwargs)  # type: ignore[arg-type]

    def test_identical_inputs_produce_an_identical_envelope(self) -> None:
        """The property the whole idempotency story rests on.

        The directory dedups on a hash derived from the signed block. If two
        builds of the same logical event differed — a timestamp, a nonce, a dict
        ordering — a retry would record a SECOND interaction on a shared graph.
        Ed25519 is deterministic, so equality here is exact, not approximate.
        """
        profile = generate()
        assert profile.private_key is not None
        args: dict = {
            "author_did": profile.id,
            "author_private_key": profile.private_key,
            "tags": build_interaction_tags(parties=[profile.id, "did:ex:b"], valence=0.5),
            "created_at": _AT,
            "block_id": "blk_1",
        }
        assert build_topology_event(**args) == build_topology_event(**args)

    def test_a_different_timestamp_is_a_different_event(self) -> None:
        """The other half of the above, and the one that bit us.

        `created_at` binds into the signing envelope, so it changes the signature
        and therefore the event. This is correct behaviour — but it means any
        caller that stamps `now()` per attempt has no idempotency at all while
        appearing to, which is precisely the defect found in the MCP tool.
        """
        a = self._env(created_at=_AT)
        b = self._env(created_at=datetime(2026, 7, 30, 12, 0, 1, tzinfo=UTC))
        assert a["author_signature_b64"] != b["author_signature_b64"]

    def test_deliverable_declares_the_visibility_class_and_default_does_not(self) -> None:
        """Fail-closed default. Publishing an event that should have been private
        cannot be undone; not publishing one that should have been public is a
        re-send."""
        assert self._env()["metadata"] == {}
        assert self._env(deliverable=True)["metadata"] == {"visibility": "network_traversable"}

    def test_the_envelope_carries_no_private_key_material(self) -> None:
        """A signing helper that leaked the key into its own output would be a
        catastrophic and entirely plausible bug — the key is right there in
        scope. Asserted directly rather than assumed from reading."""
        profile = generate()
        assert profile.private_key is not None
        env = self._env(author_did=profile.id, author_private_key=profile.private_key)
        import base64
        import json

        blob = json.dumps(env)
        assert base64.b64encode(profile.private_key).decode() not in blob
        assert profile.private_key.hex() not in blob

    def test_the_block_type_is_the_wire_constant(self) -> None:
        """Pinned here as well as service-side: the SDK is where an agent reads
        it, and a local change would otherwise only fail in another repo."""
        assert TOPOLOGY_EVENT_BLOCK_TYPE == "topology.event"

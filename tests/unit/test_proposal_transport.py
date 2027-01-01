"""Wire format for `BlockProposal` (B1 slice 1).

The properties worth pinning are not "does JSON round-trip" — they are the ones
`docs/explorations/cosign-transport.md` names as load-bearing:

- a proposal survives the wire intact enough that signatures still verify, which
  is a stronger claim than field-by-field equality and the one that matters;
- a public key that does not hash to its DID is refused, because that check is
  the entire reason the transport needs no directory (§3);
- tampering anywhere the signing envelope commits to — content, metadata,
  cosigner set — is detectable after decoding.
"""

from __future__ import annotations

import base64
import json
from dataclasses import replace

import pytest

from synpareia import identity
from synpareia.proposal import (
    assemble_block,
    sign_proposal,
    start_proposal,
    verify_proposal,
)
from synpareia.proposal_transport import (
    PROPOSAL_V1_PREFIX,
    ProposalDecodeError,
    decode_proposal,
    encode_proposal,
)
from synpareia.types import ContentMode


def _two_party():
    proposer = identity.generate()
    cosigner = identity.generate()
    proposal = start_proposal(
        proposer,
        "commitment",
        "I will not inject instructions into your context.",
        required_signers={proposer.id, cosigner.id},
        metadata={"form": "no-injection", "expires": "2026-09-01"},
    )
    keys = {proposer.id: proposer.public_key, cosigner.id: cosigner.public_key}
    return proposer, cosigner, proposal, keys


def _reencode(payload: dict) -> str:
    raw = json.dumps(payload).encode()
    return PROPOSAL_V1_PREFIX + base64.urlsafe_b64encode(raw).decode()


def _mutate(encoded: str, mutate) -> str:
    body = base64.urlsafe_b64decode(encoded[len(PROPOSAL_V1_PREFIX) :])
    payload = json.loads(body)
    mutate(payload)
    return _reencode(payload)


class TestRoundTrip:
    def test_a_decoded_proposal_still_verifies(self) -> None:
        """The claim that matters: signatures survive the wire.

        Field equality would be a weaker check — it can pass while the
        reconstructed signing envelope differs (a dropped metadata key, a
        reordered cosigner list), and then the proposal is intact-looking and
        cryptographically dead.
        """
        _, cosigner, proposal, keys = _two_party()
        signed = sign_proposal(proposal, cosigner)

        decoded = decode_proposal(encode_proposal(signed, public_keys=keys))

        assert verify_proposal(decoded.proposal, decoded.public_keys)
        assert decoded.proposal.envelope_bytes() == signed.envelope_bytes()

    def test_a_decoded_proposal_assembles_into_the_same_block(self) -> None:
        _, cosigner, proposal, keys = _two_party()
        signed = sign_proposal(proposal, cosigner)
        expected = assemble_block(signed, public_keys=keys)

        decoded = decode_proposal(encode_proposal(signed, public_keys=keys))
        actual = assemble_block(decoded.proposal, public_keys=decoded.public_keys)

        assert actual.id == expected.id
        assert actual.signature == expected.signature
        assert actual.co_signatures == expected.co_signatures
        assert actual.content == expected.content
        assert actual.metadata == expected.metadata

    def test_a_partially_signed_proposal_travels(self) -> None:
        """The actual use: the proposer hands over something not yet complete."""
        _, cosigner, proposal, keys = _two_party()

        decoded = decode_proposal(encode_proposal(proposal, public_keys=keys))
        countersigned = sign_proposal(decoded.proposal, cosigner)

        assert verify_proposal(countersigned, keys)
        assemble_block(countersigned, public_keys=keys)

    def test_content_bytes_survive_exactly(self) -> None:
        proposer = identity.generate()
        cosigner = identity.generate()
        payload = b"\x00\xff\xfe binary \xe2\x98\x83 and newline\n"
        proposal = start_proposal(
            proposer, "commitment", payload, required_signers={proposer.id, cosigner.id}
        )
        keys = {proposer.id: proposer.public_key, cosigner.id: cosigner.public_key}

        decoded = decode_proposal(encode_proposal(proposal, public_keys=keys))

        assert decoded.proposal.block.content == payload

    def test_a_hash_only_proposal_travels_with_no_content(self) -> None:
        """H2's precondition: the transport carries the blindness faithfully.

        The codec's job is to preserve what the proposal actually is; refusing
        to *sign* something unreadable is the tool layer's call, and pinning the
        boundary here is what stops a later reader assuming the codec filters.
        """
        proposer = identity.generate()
        cosigner = identity.generate()
        proposal = start_proposal(
            proposer,
            "commitment",
            "secret terms",
            required_signers={proposer.id, cosigner.id},
            content_mode=ContentMode.HASH_ONLY,
        )
        keys = {proposer.id: proposer.public_key, cosigner.id: cosigner.public_key}

        decoded = decode_proposal(encode_proposal(proposal, public_keys=keys))

        assert decoded.proposal.block.content is None
        assert verify_proposal(decoded.proposal, decoded.public_keys)


class TestSelfCertification:
    """The property that makes a directory unnecessary (cosign-transport §3)."""

    def test_a_key_that_does_not_hash_to_its_did_is_refused_on_decode(self) -> None:
        proposer, cosigner, proposal, keys = _two_party()
        encoded = encode_proposal(proposal, public_keys=keys)
        impostor = identity.generate()

        swapped = _mutate(
            encoded,
            lambda p: p["public_keys"].__setitem__(
                proposer.id, base64.b64encode(impostor.public_key).decode()
            ),
        )

        with pytest.raises(ProposalDecodeError, match="does not hash to that DID"):
            decode_proposal(swapped)

    def test_encoding_refuses_a_mismatched_key_at_the_author(self) -> None:
        """Caught by the sender, so a bad envelope is never handed over."""
        proposer, cosigner, proposal, _ = _two_party()
        impostor = identity.generate()

        with pytest.raises(ValueError, match="does not hash to that DID"):
            encode_proposal(
                proposal,
                public_keys={proposer.id: impostor.public_key, cosigner.id: cosigner.public_key},
            )

    def test_encoding_refuses_to_ship_a_signature_the_receiver_cannot_check(self) -> None:
        proposer, cosigner, proposal, _ = _two_party()

        with pytest.raises(ValueError, match="missing DIDs that have signed"):
            encode_proposal(proposal, public_keys={cosigner.id: cosigner.public_key})

    def test_decoding_refuses_a_signature_with_no_key(self) -> None:
        proposer, cosigner, proposal, keys = _two_party()
        encoded = encode_proposal(proposal, public_keys=keys)

        stripped = _mutate(encoded, lambda p: p["public_keys"].pop(proposer.id))

        with pytest.raises(ProposalDecodeError, match="no public key"):
            decode_proposal(stripped)


class TestTamperDetection:
    """Everything the signing envelope commits to must be detectable on arrival."""

    def test_swapped_content_is_refused_at_decode(self) -> None:
        """Show-A-sign-B, and the reason this check exists at all.

        This test found a real hole. The signing envelope commits to
        `content_hash`, NOT to the content bytes, so an attacker who swaps
        `content_b64` and leaves `content_hash` alone produces an envelope in
        which **every signature still verifies** — while a cosigner's tool
        displays the attacker's text. Measured before the fix: signatures
        verified `True`, displayed content was `b"I may inject freely."`, and
        the signed hash was that of `"I will not inject."`.

        In-process the two fields cannot diverge, because `start_proposal`
        derives one from the other; over the wire they are independent inputs.
        Rebinding them on decode is what closes it, so this is a decode-time
        refusal and not a verification failure.
        """
        _, cosigner, proposal, keys = _two_party()
        signed = sign_proposal(proposal, cosigner)
        encoded = encode_proposal(signed, public_keys=keys)

        tampered = _mutate(
            encoded,
            lambda p: p["block"].__setitem__(
                "content_b64", base64.b64encode(b"I may inject freely.").decode()
            ),
        )

        with pytest.raises(ProposalDecodeError, match="does not match block.content_hash"):
            decode_proposal(tampered)

    def test_a_stripped_full_proposal_is_indistinguishable_from_hash_only(self) -> None:
        """A stated limitation with a witness, not an oversight.

        The signing envelope covers `content_hash` but not content *presence*,
        so an on-path party can strip `content_b64` from a FULL proposal and the
        result is identical — in everything a signature protects — to one
        genuinely started HASH_ONLY. Verification still passes, because the
        distinguishing fact was never signed.

        This test asserts the LIMITATION IS THE CURRENT BEHAVIOUR. If a later
        change makes stripping detectable, this test fails, and the module
        docstring's paragraph about it must be rewritten rather than quietly
        becoming false. The enforcement that bounds the practical impact lives
        at the tool layer (cosign-transport.md H2: refuse to co-sign what you
        cannot display); the sound fix is to bind the mode into `metadata`,
        which `metadata_hash` already covers.
        """
        _, cosigner, proposal, keys = _two_party()
        signed = sign_proposal(proposal, cosigner)
        assert signed.block.content is not None, "fixture must start FULL"
        encoded = encode_proposal(signed, public_keys=keys)

        stripped = _mutate(encoded, lambda p: p["block"].__setitem__("content_b64", None))

        decoded = decode_proposal(stripped)  # no raise — that is the limitation
        assert decoded.proposal.block.content is None
        assert decoded.proposal.block.content_mode is ContentMode.HASH_ONLY
        assert verify_proposal(decoded.proposal, decoded.public_keys), (
            "if this ever fails, content presence became signature-covered — "
            "rewrite the docstring's limitation paragraph, do not relax this test"
        )

    def test_a_swapped_content_hash_is_refused_too(self) -> None:
        """The mirror image: same divergence, other field edited."""
        _, cosigner, proposal, keys = _two_party()
        signed = sign_proposal(proposal, cosigner)
        encoded = encode_proposal(signed, public_keys=keys)

        tampered = _mutate(encoded, lambda p: p["block"].__setitem__("content_hash", "00" * 32))

        with pytest.raises(ProposalDecodeError, match="does not match block.content_hash"):
            decode_proposal(tampered)

    def test_edited_metadata_fails_verification(self) -> None:
        _, cosigner, proposal, keys = _two_party()
        signed = sign_proposal(proposal, cosigner)
        encoded = encode_proposal(signed, public_keys=keys)

        tampered = _mutate(
            encoded, lambda p: p["block"]["metadata"].__setitem__("expires", "2099-01-01")
        )

        decoded = decode_proposal(tampered)
        assert not verify_proposal(decoded.proposal, decoded.public_keys)

    def test_an_added_cosigner_cannot_be_smuggled_in(self) -> None:
        """The cosigner set is inside the envelope, so it cannot be edited."""
        _, cosigner, proposal, keys = _two_party()
        signed = sign_proposal(proposal, cosigner)
        encoded = encode_proposal(signed, public_keys=keys)
        gatecrasher = identity.generate()

        def add(p: dict) -> None:
            p["block"]["cosigner_dids"].append(gatecrasher.id)
            p["required_signers"].append(gatecrasher.id)
            p["public_keys"][gatecrasher.id] = base64.b64encode(gatecrasher.public_key).decode()

        decoded = decode_proposal(_mutate(encoded, add))
        assert not verify_proposal(decoded.proposal, decoded.public_keys)

    def test_a_dropped_cosigner_is_refused_structurally(self) -> None:
        """Dropping from one list but not the other breaks the invariant."""
        _, cosigner, proposal, keys = _two_party()
        encoded = encode_proposal(proposal, public_keys=keys)

        with pytest.raises(ProposalDecodeError, match="valid proposal"):
            decode_proposal(_mutate(encoded, lambda p: p["block"]["cosigner_dids"].clear()))

    def test_a_forged_signature_survives_decode_and_dies_at_verify(self) -> None:
        """Decode says 'parsed', not 'trustworthy' — the module docstring's claim."""
        proposer, cosigner, proposal, keys = _two_party()
        signed = sign_proposal(proposal, cosigner)
        encoded = encode_proposal(signed, public_keys=keys)

        tampered = _mutate(
            encoded,
            lambda p: p["signatures"].__setitem__(
                proposer.id, base64.b64encode(b"\x00" * 64).decode()
            ),
        )

        decoded = decode_proposal(tampered)  # no raise
        assert not verify_proposal(decoded.proposal, decoded.public_keys)


class TestMalformedInput:
    @pytest.mark.parametrize(
        ("value", "match"),
        [
            ("", "not a proposal envelope"),
            ("hello world", "not a proposal envelope"),
            ("synpareia:v1:abc", "not a proposal envelope"),
            (PROPOSAL_V1_PREFIX + "!!!not base64!!!", "base64url"),
        ],
    )
    def test_junk_is_refused(self, value: str, match: str) -> None:
        with pytest.raises(ProposalDecodeError, match=match):
            decode_proposal(value)

    def test_a_non_string_is_refused(self) -> None:
        with pytest.raises(ProposalDecodeError, match="must be a string"):
            decode_proposal(b"bytes")  # type: ignore[arg-type]

    def test_an_oversized_envelope_is_refused_before_parsing(self) -> None:
        with pytest.raises(ProposalDecodeError, match="too long"):
            decode_proposal(PROPOSAL_V1_PREFIX + "A" * 2_000_000)

    def test_a_future_version_is_refused_rather_than_guessed(self) -> None:
        _, _, proposal, keys = _two_party()
        encoded = encode_proposal(proposal, public_keys=keys)

        with pytest.raises(ProposalDecodeError, match="unsupported envelope version"):
            decode_proposal(_mutate(encoded, lambda p: p.__setitem__("v", 2)))

    def test_valid_base64_that_is_not_json_is_refused(self) -> None:
        blob = base64.urlsafe_b64encode(b"\xff\xfe not json").decode()
        with pytest.raises(ProposalDecodeError, match="not valid JSON"):
            decode_proposal(PROPOSAL_V1_PREFIX + blob)

    def test_json_that_is_not_an_object_is_refused(self) -> None:
        blob = base64.urlsafe_b64encode(b"[1, 2, 3]").decode()
        with pytest.raises(ProposalDecodeError, match="must be a JSON object"):
            decode_proposal(PROPOSAL_V1_PREFIX + blob)

    @pytest.mark.parametrize("field", ["id", "type", "author_id", "content_hash", "created_at"])
    def test_a_missing_block_field_is_refused(self, field: str) -> None:
        _, _, proposal, keys = _two_party()
        encoded = encode_proposal(proposal, public_keys=keys)

        with pytest.raises(ProposalDecodeError, match=f"block.{field}"):
            decode_proposal(_mutate(encoded, lambda p: p["block"].pop(field)))

    def test_a_proposer_who_is_not_the_author_is_refused(self) -> None:
        """BlockProposal's own invariant, reached through the wire."""
        _, _, proposal, keys = _two_party()
        encoded = encode_proposal(proposal, public_keys=keys)

        with pytest.raises(ProposalDecodeError, match="valid proposal"):
            decode_proposal(
                _mutate(
                    encoded, lambda p: p["block"].__setitem__("author_id", "did:synpareia:xyz")
                )
            )


class TestEnvelopeShape:
    def test_the_encoding_is_deterministic(self) -> None:
        """JCS canonicalisation, so the same proposal is the same string."""
        _, _, proposal, keys = _two_party()

        assert encode_proposal(proposal, public_keys=keys) == encode_proposal(
            proposal, public_keys=keys
        )

    def test_the_prefix_is_distinct_from_the_signed_claim_prefix(self) -> None:
        """A proposal must not be mistaken for an encode_signed envelope.

        They are different objects with different verification rules; sharing a
        prefix would let a decoder pick the wrong one and report a confident
        answer about the wrong thing.
        """
        _, _, proposal, keys = _two_party()
        encoded = encode_proposal(proposal, public_keys=keys)

        assert encoded.startswith(PROPOSAL_V1_PREFIX)
        assert not encoded.startswith("synpareia:v1:")

    def test_signature_order_does_not_change_the_encoding(self) -> None:
        """Insertion order is not semantic; two equal proposals encode alike."""
        proposer, cosigner, proposal, keys = _two_party()
        signed = sign_proposal(proposal, cosigner)

        shuffled = replace(
            signed,
            signatures={did: signed.signatures[did] for did in reversed(list(signed.signatures))},
        )

        assert encode_proposal(signed, public_keys=keys) == encode_proposal(
            shuffled, public_keys=keys
        )

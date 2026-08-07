"""`_ensure_reputation` — the guard on what `get_reputation` hands back.

Two numbers come off this route and a caller's next move is a decision about a counterparty.
Until 0.7.0 the body was returned straight from `resp.json()`, so every promise the docstring
makes about it was documentation rather than behaviour.

The non-finite cases are the ones worth having. `json.loads` accepts bare `Infinity`,
`-Infinity` and `NaN` — none of which are JSON (RFC 8259 defines no such literals) — so a
directory can emit `confidence: Infinity` and it parses cleanly. `Infinity` outranks every
honest report forever; `NaN` is worse, because every comparison against it is False, so a
`confidence > threshold` test quietly takes the untrusted branch and a sort order becomes
undefined. Neither looks like an error at the call site. Precedent: ADV-054.
"""

from __future__ import annotations

import json

import pytest

from synpareia.profile.client import _ensure_reputation

SUBJECT = "did:synpareia:" + "a" * 64
OTHER = "did:synpareia:" + "b" * 64


def ok(**overrides: object) -> dict[str, object]:
    body: dict[str, object] = {"subject": SUBJECT, "magnitude": 0.4, "confidence": 3.5}
    body.update(overrides)
    return body


def test_a_well_formed_body_passes_through_unchanged() -> None:
    """The negative control. Without it every test below could pass on a guard that
    rejects everything."""
    body = ok()
    assert _ensure_reputation(body, subject_did=SUBJECT) == body


def test_zero_confidence_is_allowed() -> None:
    """`confidence: 0.0` is the documented "nothing visible to you" answer, not an error.
    A guard that rejected falsy values would turn the route's most common honest reply
    into an exception."""
    assert _ensure_reputation(ok(magnitude=0.0, confidence=0.0), subject_did=SUBJECT)


@pytest.mark.parametrize("literal", ["Infinity", "-Infinity", "NaN"])
def test_json_really_does_parse_the_non_finite_literals(literal: str) -> None:
    """Establishes the premise the guard rests on, rather than asserting it in prose.

    If a future Python or a stricter parser stopped accepting these, the guard would be
    dead code and this test says so out loud instead of continuing to pass.
    """
    parsed = json.loads(f'{{"confidence": {literal}}}')
    assert isinstance(parsed["confidence"], float)


@pytest.mark.parametrize("literal", ["Infinity", "-Infinity", "NaN"])
@pytest.mark.parametrize("field", ["magnitude", "confidence"])
def test_a_non_finite_value_is_refused(field: str, literal: str) -> None:
    body = json.loads(f'{{"subject": "{SUBJECT}", "magnitude": 0.4, "confidence": 3.5}}')
    body[field] = json.loads(literal)
    with pytest.raises(ValueError, match=f"{field} is not finite"):
        _ensure_reputation(body, subject_did=SUBJECT)


@pytest.mark.parametrize("value", [1.0001, 2.0, -1.5, 1e308])
def test_magnitude_outside_the_documented_range_is_refused(value: float) -> None:
    with pytest.raises(ValueError, match="magnitude out of range"):
        _ensure_reputation(ok(magnitude=value), subject_did=SUBJECT)


@pytest.mark.parametrize("value", [-0.001, -5.0])
def test_negative_confidence_is_refused(value: float) -> None:
    """Confidence is an accumulated weight. It has no upper bound — hence no upper
    assertion here — but a negative one is not a weaker signal, it is a broken one."""
    with pytest.raises(ValueError, match="confidence out of range"):
        _ensure_reputation(ok(confidence=value), subject_did=SUBJECT)


def test_a_large_confidence_is_allowed() -> None:
    """The bound above must not become an accidental cap: confidence is explicitly
    documented as having no upper bound."""
    assert _ensure_reputation(ok(confidence=1e6), subject_did=SUBJECT)


def test_an_answer_about_a_different_subject_is_refused() -> None:
    """The caller asked about one DID and would otherwise act on numbers describing
    another, with nothing at the call site to reveal the swap."""
    with pytest.raises(ValueError, match="not the requested subject"):
        _ensure_reputation(ok(subject=OTHER), subject_did=SUBJECT)


def test_a_missing_subject_is_refused() -> None:
    body = ok()
    del body["subject"]
    with pytest.raises(ValueError, match="not the requested subject"):
        _ensure_reputation(body, subject_did=SUBJECT)


@pytest.mark.parametrize("field", ["magnitude", "confidence"])
def test_a_missing_numeric_field_is_refused(field: str) -> None:
    body = ok()
    del body[field]
    with pytest.raises(ValueError, match=f"{field} is not a number"):
        _ensure_reputation(body, subject_did=SUBJECT)


@pytest.mark.parametrize("value", ["0.5", None, [], {}])
def test_a_non_numeric_value_is_refused(value: object) -> None:
    with pytest.raises(ValueError, match="magnitude is not a number"):
        _ensure_reputation(ok(magnitude=value), subject_did=SUBJECT)


@pytest.mark.parametrize("value", [True, False])
def test_a_bool_is_not_a_reputation_value(value: bool) -> None:
    """`bool` subclasses `int`, so a bare `isinstance(v, (int, float))` accepts `True`
    and then compares it as `1` — inside the documented magnitude range, and therefore
    silently valid."""
    with pytest.raises(ValueError, match="magnitude is not a number"):
        _ensure_reputation(ok(magnitude=value), subject_did=SUBJECT)


def test_an_integer_is_accepted() -> None:
    """JSON `0` parses to `int`, not `float`. Rejecting it would refuse a legitimate
    body — and it is the exact body a subject with no reports produces."""
    assert _ensure_reputation(ok(magnitude=0, confidence=0), subject_did=SUBJECT)


def test_a_non_object_body_is_refused() -> None:
    with pytest.raises(TypeError, match="expected JSON object"):
        _ensure_reputation([1, 2, 3], subject_did=SUBJECT)


def test_unknown_extra_fields_are_left_alone() -> None:
    """The guard checks the contract, it does not enforce a closed schema — a directory
    adding a field must not break older clients."""
    body = ok(served_at="2026-08-06T00:00:00Z")
    assert _ensure_reputation(body, subject_did=SUBJECT)["served_at"]

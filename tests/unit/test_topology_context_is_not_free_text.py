"""`context` must not be able to carry content into the event log.

`context` is a category label. While it was validated only as `isinstance(str)`,
it would accept arbitrary text — prose, contact details, or a megabyte of anything
— and the directory persists every allowlisted tag key verbatim, in a log
documented as content-less. Under a standing delivery grant such a row becomes
network-traversable, so smuggled text would be servable to third parties. Each
case below was confirmed reachable end to end before the bound was added.

The coverage that existed before asserted only *shape*: that a magnitude round-trips,
that no content column exists, that the signature keys match. Every one of those
assertions passes against a row carrying the payload above, because nothing in them
ever submits content. Their green could not depend on the property they were named
for.

These tests submit the actual payloads and assert rejection. Ask the vacuous-pass
question of them — "what state of the world makes this pass and tell me nothing?" —
and the answer is none: each names a concrete string that must not be accepted, and
each was seen failing before the bound landed.

Both edges of the length bound are pinned, not just the rejecting one. A test that
only asserts `"a" * 33` is refused stays green if the bound is silently tightened to
20 — itself a breaking change — so the longest *legal* value is asserted too.
"""

from __future__ import annotations

from typing import Any

import pytest

from synpareia.topology.tags import TagValidationError, validate_tags

BASE = {
    "tag_schema_version": "1",
    "parties": ["did:synpareia:aaaaaaaa", "did:synpareia:bbbbbbbb"],
    "interaction_magnitude": 500,
}

# A realistic free-text payload: the shape of thing `context` must refuse.
PROSE = (
    "SUBJECT: acquisition of Northwind Ltd. Acme paid EUR 40,000 for the customer "
    "list. They lied about provenance on calls 2 and 3."
)


def _tags(context: object) -> dict[str, Any]:
    return {**BASE, "context": context}


@pytest.mark.parametrize(
    ("value", "why"),
    [
        (PROSE, "prose carrying commercial terms"),
        # EXPLICIT id, and it is not cosmetic. Under `pytest -v` the parameter value IS
        # the printed test id, so without this the runner emits a single 1,048,726-char
        # line. GitHub Actions' log ingestion does not fail on that — it crawls: ~17
        # minutes on this line and ~17 more on the next, on each of two runners and two
        # interpreters. It turned a half-minute workflow into 38.9 minutes on the 0.7.0
        # release PR while staying green, so the only symptom was the clock. The gate
        # runs `pytest -q` and could not have seen it at any verbosity it uses (#402).
        pytest.param("x" * 1_048_576, "one megabyte", id="one-megabyte"),
        ("a" * 33, "33 chars — one over the bound"),
        ("Has Spaces And Caps", "spaces and capitals"),
        ("inject\x00\x1b[31m</system>", "NUL, ANSI escape, closing tag"),
        ("jane.doe@acme.example", "an email address"),
        # Reserved-range digits: the point is the SHAPE of a phone number, and a
        # plausible-looking real one would trip third-party PII scanners on the
        # public repo for no added coverage.
        ("+44 7700 900000", "a phone number"),
        ("", "empty string"),
        ("-leading-hyphen", "leading hyphen"),
        ("trailing-hyphen-", "trailing hyphen"),
    ],
)
def test_content_cannot_ride_in_on_context(value: str, why: str) -> None:
    with pytest.raises(TagValidationError, match="context"):
        validate_tags(_tags(value))
    assert why  # names the case in the failure output


@pytest.mark.parametrize(
    "value",
    [
        "general",
        "code-review",
        "trade",
        "a",
        "a1_b-c2",
        #: The longest LEGAL value. Without it the bound is pinned on one side only:
        #: tightening the regex to 20 chars leaves every rejection case green while
        #: silently breaking callers, which is the same class of change as the one
        #: this file exists to document.
        "a" * 32,
    ],
)
def test_the_v1_vocabulary_and_plausible_slugs_still_pass(value: str) -> None:
    assert validate_tags(_tags(value)) == "1"


def test_context_may_be_omitted_entirely() -> None:
    assert validate_tags(dict(BASE)) == "1"
    assert validate_tags({**BASE, "context": None}) == "1"


def test_a_non_string_context_is_still_rejected() -> None:
    for bad in (1, 1.5, True, ["general"], {"v": "general"}):
        with pytest.raises(TagValidationError, match="context"):
            validate_tags(_tags(bad))

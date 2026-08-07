"""The `synpareia.profile` docstring's method list, asserted against the classes.

That list is a hand-maintained restatement of a set the code already owns, and it had
already drifted: 0.7.0 added `submit_event` and `get_reputation` to both clients and
neither appeared in the module docstring, so the published package's first paragraph
described a client two methods smaller than the one it shipped.

Fixing the list without fixing the mechanism would leave the next addition free to do
the same thing — a fact restated by hand in two places drifts. These tests are the
mechanism: the docstring is now checked against `dir()`, in both directions, so an
addition that skips the prose fails here rather than in a reader's expectations.
"""

from __future__ import annotations

import re

import synpareia.profile as profile_pkg
from synpareia.profile import ProfileClient, SyncProfileClient

#: `close()` is lifecycle, not directory surface, and the docstring's list is about
#: what the client can ask the directory for. Excluded deliberately and named here so
#: the exclusion is a decision rather than an oversight.
NOT_DIRECTORY_SURFACE = frozenset({"close"})


def _documented() -> set[str]:
    """The method names the module docstring advertises."""
    doc = profile_pkg.__doc__ or ""
    return set(re.findall(r"``ProfileClient\.(\w+)\(", doc))


def _public_methods(cls: type) -> set[str]:
    return {
        name for name, value in vars(cls).items() if not name.startswith("_") and callable(value)
    } - NOT_DIRECTORY_SURFACE


def test_the_docstring_lists_every_public_client_method() -> None:
    """The direction that actually failed: a method exists and the prose omits it."""
    missing = _public_methods(ProfileClient) - _documented()
    assert not missing, (
        f"{sorted(missing)} are public on ProfileClient but absent from the "
        "synpareia.profile module docstring — the list drifted again"
    )


def test_the_docstring_lists_no_method_that_does_not_exist() -> None:
    """The other direction. A renamed or removed method leaves the docstring
    advertising an AttributeError, which is worse than an omission: a reader has no
    reason to doubt it."""
    phantom = _documented() - _public_methods(ProfileClient)
    assert not phantom, f"{sorted(phantom)} are documented but not on ProfileClient"


def test_the_docstring_found_a_nonempty_list() -> None:
    """The negative control for the regex.

    Both tests above pass vacuously if `_documented()` returns an empty set — which is
    exactly what a reformatting of the docstring away from ``ProfileClient.x(...)``
    would produce. Then the "list" would be checked against nothing, in silence.
    """
    assert len(_documented()) >= 5, "the docstring scrape found almost nothing"


def test_the_sync_facade_exposes_the_same_set() -> None:
    """`SyncProfileClient` is a hand-written mirror. The docstring says it "exposes the
    same method set"; that sentence is the claim this test turns into a check."""
    assert _public_methods(SyncProfileClient) == _public_methods(ProfileClient)

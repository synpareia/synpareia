"""Pentest H-1: finite arguments must not be able to poison an accumulator cell — at
the write path and at the erasure path, which are the two places a cell is written.

`update_valence` and `record_co_interaction` validate `w` and `v` one at a time.
Neither validates the `w·v` product they are multiplied into, and neither can
validate the *sum* the cell reaches — that depends on prior state. So arguments
that pass every documented guard could reach `inf`, and `inf` is not a large number
here: it is an **unerasable** cell. `contribution-subtract` erasure computes
`inf - inf = nan`, `_is_negligible` never fires, and the served value is pinned
where no later honest event can move it.

Two paths, not one. The original fix guarded only `with_channel_event` (the write
path). `with_moment_subtracted` (the **erasure** path) computes a cell value too,
and reaches `inf` from a state where every individual write was accepted: events
`+1.7e308, -1.7e308, +1.7e308` give running sums `1.7e308, 0.0, 1.7e308` — all
finite — and erasing the middle one computes `1.7e308 - (-1.7e308) == inf`. The
`test_erasure_*` tests below cover that route; the tests above them cover the write
route and structurally cannot see it.

The two tests named `test_pentest_reproduction_*` are the pentest report's own
scripts, verbatim in their inputs, asserting a refusal where the report recorded a
silent accept.

**That both guards hold at every cell key is asserted, not claimed.** The two
`*_holds_on_every_cell_key_axis` tests at the end of this file are a parametrised
cross-product over every axis of `model._CellKey`. They exist because four
consecutive review rounds each wrote a sentence asserting the guard set was
complete, three of those sentences were false, and the enumeration behind them was
hand-maintained in four separate files with nothing to check it. Prose stating a
quantifier is not an oracle; a parametrisation is (CLAUDE.md §3).

**What this file does NOT cover, said here rather than left to be discovered.** The
guard is per *cell*. A value can also go non-finite by *summing* cells — `_bucket_moment`,
`served_moment` and `served_moment_visible` add cells through `Moment.__add__`, which
has no check, so two writes that each land in a different cell are both accepted while
their sum is not finite. The summed axes are **bucket and visibility only**: every read
filters to one channel and one direction first, so those two are never summed across.
No test here exercises it and no guard prevents it.

Nor is the symptom uniform — only one of the three cases is loud, and the quietest one
serves an ordinary-looking neutral. That is the *one* claim in this paragraph with a
test rather than prose behind it: `test_what_a_non_finite_cell_sum_actually_serves` at
the end of this file pins what each case serves. The four other files that describe
this behaviour used to enumerate the three cases in prose, were wrong about the same
case in all four, and now point here.

What is still uncovered is the *reaching* of those sums — no test here constructs two
same-channel, same-direction writes that differ in bucket or visibility and then reads
the total, and no guard prevents it. It is pre-existing behaviour rather than something
this release introduces, and it is not an erasability defect (the cells stay finite, so
contribution-subtract still works), but a reader should not take a green file as
meaning the class is closed. See `_is_finite` in `model.py`.

Registry ID: `PENTEST-H-1`.
"""

from __future__ import annotations

import math

import pytest

from synpareia.topology.model import (
    DEFAULT_VISIBILITY,
    INTERACTION_CHANNEL,
    VALENCE_CHANNEL,
    VISIBILITY_BILATERAL,
    VISIBILITY_NETWORK_TRAVERSABLE,
    EdgePair,
    Moment,
    is_symmetric,
)
from synpareia.topology.readtime import clamp_valence
from synpareia.topology.store import TopologyStore

A = "did:a"
B = "did:b"
# A third party, used only by the partway-abort test, which needs a second edge.
C = "did:c"


def test_pentest_reproduction_a_valence_product_overflow_is_refused() -> None:
    """Reproduction (a): one `w=1e308, v=1e308` call pinned served valence at +1.0
    forever, and ten maximally-negative honest events could not move it."""
    store = TopologyStore()

    with pytest.raises(ValueError, match="non-finite"):
        store.update_valence(A, B, w=1e308, v=1e308, at=1, event_hash="o")

    # The refusal has to leave the store untouched, not half-written: the edge must
    # not exist at all, or the ten honest events below would be accumulating onto a
    # poisoned cell that merely has not been read yet.
    assert store.get_edge(A, B) is None

    for i in range(10):
        store.update_valence(A, B, w=1.0, v=-1.0, at=2, event_hash=f"h{i}")

    edge = store.get_edge(A, B)
    assert edge is not None
    assert edge == (0.0, -1.0)
    assert store.get_served_edge(A, B) == (0.0, -1.0)


def test_pentest_reproduction_b_familiarity_accumulates_to_inf() -> None:
    """Reproduction (b): two finite `weight=1e308` co-interactions summed to `inf`,
    and `erase_contributions` then reported `2` erased while leaving familiarity
    at `inf` — the count a caller reads as proof of erasure.

    Note the first call is *accepted*: `1e308` is a finite weight and the guard is
    about the accumulator, not about plausibility. It is the second that overflows,
    which is why an argument-only check cannot close this.
    """
    store = TopologyStore()
    store.record_co_interaction(A, B, weight=1e308, at=1, event_hash="f1")

    with pytest.raises(ValueError, match="non-finite"):
        store.record_co_interaction(A, B, weight=1e308, at=2, event_hash="f2")

    assert store.erase_contributions(A) == 1
    assert store.get_edge(A, B) == (0.0, 0.0)


def test_the_refused_event_is_not_in_the_ledger() -> None:
    """A refusal must not consume the event hash either.

    `_record` returns early on a known hash (ingest idempotency). If a refused event
    had been ledgered, a corrected resubmission under the same hash — the natural
    thing for an ingest to do — would be silently dropped as a duplicate.
    """
    store = TopologyStore()
    with pytest.raises(ValueError, match="non-finite"):
        store.update_valence(A, B, w=1e308, v=1e308, at=1, event_hash="dup")

    store.update_valence(A, B, w=1.0, v=0.5, at=2, event_hash="dup")
    assert store.get_edge(A, B) == (0.0, 0.5)


@pytest.mark.parametrize(
    ("w", "v"),
    [
        # --- inf route: the product or the sum saturates ---
        (1e308, 1e308),  # product overflows on the first event
        (1e200, 1e200),  # smaller factors, same overflow
        (1e308, -1e308),  # negative pole — -inf is just as unerasable
    ],
)
def test_representative_overflowing_argument_pairs_are_refused(w: float, v: float) -> None:
    """Specific pairs, not a claim about every pair — and both non-finite routes.

    This test was called `test_no_valence_argument_pair_can_produce_a_non_finite_cell`
    — a universal over the whole `(w, v)` space, sitting beside a 3-case sample. Two
    reasons that name is gone. The quantifier was not derived — a universal in a test
    name is a claim about a set, and this one sat beside a three-case sample — and it
    was **false**: the erasure route reaches a non-finite cell from
    argument pairs each of which this guard accepts, which is what
    `test_erasure_refuses_rather_than_poisoning_the_cell` demonstrates.

    The replacement name says "representative" rather than "these three", because a count
    baked into a test name is a figure maintained by hand in the one place a rename is
    cheapest to forget — and `test_the_cell_guards_refuse_nan_not_only_inf` below is
    exactly the addition that would have falsified it.

    These are `inf` cases only, and that is a property of this entry point rather than a
    gap: `update_valence` rejects a NaN `w` or `v` at the ARGUMENT level, with a different
    message, so NaN cannot reach the cell guard from here. The cell guard's NaN half is
    reachable through `EdgePair` directly — which the directory service calls — and is
    tested there.
    """
    store = TopologyStore()
    with pytest.raises(ValueError, match="non-finite"):
        store.update_valence(A, B, w=w, v=v, at=1, event_hash="x")
    assert store.get_edge(A, B) is None


@pytest.mark.parametrize(
    ("w", "v"),
    [
        (0.0, math.inf),  # 0 · inf == nan
        (math.inf, 0.0),  # the same product from the other side
        (math.nan, 1.0),  # NaN straight in
    ],
)
def test_the_cell_guards_refuse_nan_not_only_inf(w: float, v: float) -> None:
    """`_is_finite` is `isfinite(sw) and isfinite(swv)` — it refuses NaN as well as inf,
    and until this test nothing asserted the NaN half.

    Why it matters: NaN is the *worse* outcome, not a lesser variant. `_is_negligible`
    never fires on it, `nan - nan` is `nan` so contribution-subtract cannot clear it, and
    `Moment(nan, nan).magnitude` is `0.0` — so a NaN cell serves a confident-looking
    neutral and never raises anywhere. It is the unerasable-cell outcome this whole file
    is about, arrived at by the quieter route.

    Why it is driven through `EdgePair` and not `TopologyStore`: the store's argument
    guards reject a non-finite `w` or `v` first, with their own message, so NaN cannot
    reach the cell guard from that entry point. `EdgePair.with_channel_event` is public
    and is what `synpareia_service.services.topology_directory` calls, so the cell guard
    is the only thing standing here.

    Why it was missing: every other test in this file drives `inf`, including the
    cross-product oracle at the end. A guard mutated to `not (isinf(sw) or isinf(swv))`
    — NaN silently accepted — was GREEN on the entire SDK suite. A check that has never been
    seen failing against a real defect is not evidence; that mutation is kept as a row in this
    project's mutation battery (`NAN-OK`) and it is RED now.
    """
    pair = EdgePair.new(A, B)
    with pytest.raises(ValueError, match="non-finite"):
        pair.with_channel_event(VALENCE_CHANNEL, A, B, w=w, v=v, at=0.0, revocable=True)
    assert pair.moments == {}


def test_the_erasure_guard_refuses_a_nan_result_too_not_only_an_inf_one() -> None:
    """`_is_finite` is `isfinite(sw) and isfinite(swv)`; both guards owe both halves.

    The write half is covered by the NaN parameters above. This is the erasure half, and it
    exists for the same reason: every other erasure test drives `inf`, so a guard narrowed
    to `isinf` alone passed the whole suite. Subtracting a NaN delta from a finite cell
    yields a NaN cell, which is unerasable in the strongest sense — `_is_negligible` never
    fires and a second subtraction of the same delta leaves it NaN forever.
    """
    pair = EdgePair.new(A, B)
    pair = pair.with_channel_event(VALENCE_CHANNEL, A, B, w=1.0, v=1.0, at=0.0, revocable=True)
    before = dict(pair.moments)

    with pytest.raises(ValueError, match="non-finite"):
        pair.with_moment_subtracted(
            VALENCE_CHANNEL, A, B, Moment(sw=math.nan, swv=0.0), revocable=True
        )

    assert dict(pair.moments) == before
    assert all(math.isfinite(m.sw) and math.isfinite(m.swv) for m in pair.moments.values())


def test_a_write_onto_an_existing_edge_is_checked_against_the_sum_not_the_delta() -> None:
    """The property is about the cell, not the event.

    Each of these two valence events is individually harmless — `w=1e308, v=1.0`
    gives a finite `Moment(sw=1e308, swv=1e308)`. It is the second one's *sum* that
    leaves the accumulator non-finite, so a guard that only inspected the incoming
    delta would pass both and this test would go red.
    """
    store = TopologyStore()
    store.update_valence(A, B, w=1e308, v=1.0, at=1, event_hash="e1")
    assert store.get_edge(A, B) == (0.0, 1.0)

    with pytest.raises(ValueError, match="non-finite"):
        store.update_valence(A, B, w=1e308, v=1.0, at=2, event_hash="e2")

    # Unchanged, and still erasable — the whole point of refusing.
    assert store.get_edge(A, B) == (0.0, 1.0)
    assert store.erase_contributions(B) == 1
    assert store.get_edge(A, B) == (0.0, 0.0)


def test_the_honest_range_is_untouched() -> None:
    """The negative control for the guard: it must reject only what overflows.

    What this adds that the refusal tests cannot: fifty ordinary alternating events plus a
    large-but-finite `1e150` write, all of which must land. A guard that over-refuses fails
    here on a write no test above makes.

    No claim is made here about what the other tests would or would not catch. Three drafts
    of this docstring made one — the last said a refuse-everything guard would leave "all
    five tests above" green and silent, and measurement showed four of the five go red. A
    sentence about the sensitivity of *other* tests has no oracle and cannot acquire one, so
    it is gone rather than corrected. The sensitivity itself is measured, by the mutation
    battery kept with this project's review evidence, which mutates the guard and reads the
    result rather than predicting it.
    """
    store = TopologyStore()
    for i in range(50):
        store.update_valence(
            A, B, w=1.0, v=(-1.0 if i % 2 else 1.0), at=float(i), event_hash=f"n{i}"
        )
        store.record_co_interaction(A, B, weight=1.0, at=float(i), event_hash=f"c{i}")

    familiarity, valence = store.get_edge(A, B)  # type: ignore[misc]
    assert math.isfinite(familiarity) and familiarity == 50.0
    assert valence == 0.0
    # Large-but-safe values still go through; the bound is finiteness, not taste.
    # Assert the resulting VALUES, not `is not None`: the edge already existed by this
    # point, so a not-None assertion would hold even if this write had been dropped.
    store.update_valence(A, B, w=1e150, v=1e150, at=99.0, event_hash="big")
    after = store.get_edge(A, B)
    assert after is not None
    fam_after, val_after = after
    assert math.isfinite(fam_after) and math.isfinite(val_after)
    assert fam_after == 50.0  # familiarity is the co-interaction channel, untouched
    assert val_after > 0.0  # the 1e150 event moved served valence off 0.0


# ---------------------------------------------------------------------------
# The ERASURE route. Everything above drives `with_channel_event`; nothing above
# can see a cell poisoned by `with_moment_subtracted`.
# ---------------------------------------------------------------------------


def _three_writes_that_cancel(
    store: TopologyStore,
    hashes: tuple[str, str, str],
    *,
    visibility: str = DEFAULT_VISIBILITY,
) -> None:
    """+1.7e308, -1.7e308, +1.7e308 under the given hashes. Every write is ACCEPTED:
    the running sums are 1.7e308, 0.0, 1.7e308, all finite.

    ``visibility`` is a parameter so that the two ``erase_contributions``-driven tests
    below exercise both classes through the store-level entry point, independently of the
    cross-product at the end of this file.

    It is no longer load-bearing against a narrowed guard, and an earlier version of this
    sentence said it was — that pinning it "would let a guard narrowed to ``bilateral``
    satisfy every assertion in this file". Measured, a bilateral-narrowed erasure guard
    fails ten tests, eight of them in the cross-product added in the same commit as that
    sentence; pinning the helper would remove two and leave eight. The claim was falsified
    by neighbouring code, which is why claims about what *other* tests would catch are not
    made in docstrings here. The mutation battery kept with this project's review evidence
    measures it instead."""
    big = 1.7e308
    for i, (h, v) in enumerate(zip(hashes, (big, -big, big), strict=True)):
        store.update_valence(
            A,
            B,
            w=1.0,
            v=v,
            at=float(i),
            event_hash=h,
            subject_did=B,
            visibility=visibility,
        )


# The visibility classes the two `erase_contributions`-driven tests below run under. The
# bucket axis is deliberately NOT crossed here: `erase_contributions` only walks the
# revocable bucket, so a non-revocable overflow is unreachable through the store-level
# entry point these tests use. `test_the_erasure_guard_holds_on_every_cell_key_axis`
# covers `revocable=False` by driving `with_moment_subtracted` directly.
#
# (This comment previously read "the two cell-key dimensions", a plural left over from
# when the helper below also took a `revocable` parameter. One dimension, two values.)
_VISIBILITIES = (VISIBILITY_BILATERAL, VISIBILITY_NETWORK_TRAVERSABLE)


@pytest.mark.parametrize("visibility", _VISIBILITIES)
def test_erasure_refuses_rather_than_poisoning_the_cell(visibility: str) -> None:
    """The C-1 route: every write accepted, then erasure overflows.

    Hashes are chosen so the erasure order (sorted by `event_hash`) puts the negative
    contribution FIRST — the order that overflows. With `a_neg` erased first the cell
    computes `1.7e308 - (-1.7e308) == inf`.

    Without the guard in `with_moment_subtracted`, `erase_contributions` removes the
    ledger entries, counts them, and returns a number the caller reads as proof of
    erasure, while the cell holds `inf` and `_is_negligible` can never drop it.

    Parametrised over visibility because that is part of the cell key: a guard written
    as `if visibility == VISIBILITY_BILATERAL and not _is_finite(...)` passes the
    unparametrised version of this test and leaves `network_traversable` — the class
    the ingest promotes to under may-deliver consent — completely unguarded.
    """
    store = TopologyStore()
    _three_writes_that_cancel(store, ("b_pos", "a_neg", "c_pos"), visibility=visibility)
    assert store.get_edge(A, B) is not None

    with pytest.raises(ValueError, match="non-finite"):
        store.erase_contributions(B)


@pytest.mark.parametrize("visibility", _VISIBILITIES)
def test_a_refusal_on_the_first_contribution_consumes_nothing(visibility: str) -> None:
    """When the refusal fires on the contribution that sorts FIRST, nothing has been
    subtracted yet, so the edge keeps its pre-erasure value and all three rows survive.

    The name says "on the first contribution" because that qualifier is the whole
    content of the test. The fixture picks hashes so that `a_neg` sorts first, which is
    the only arrangement in which a refusal is a clean no-op. An earlier name —
    "a refused erasure leaves the edge and the ledger intact" — asserted the general
    case, and the general case is false: see the test below, and
    `with_moment_subtracted`'s own docstring, which says plainly that it aborts partway.
    A test whose name overstates its fixture is how a known partial behaviour comes to
    read as a guarantee.
    """
    store = TopologyStore()
    _three_writes_that_cancel(store, ("b_pos", "a_neg", "c_pos"), visibility=visibility)
    before = store.get_edge(A, B)

    with pytest.raises(ValueError, match="non-finite"):
        store.erase_contributions(B)

    assert store.get_edge(A, B) == before
    # All three are still present and still erasable — nothing was consumed.
    still_there = {c.event_hash for c in store._ledger.revocable_contributions_of(B)}
    assert still_there == {"a_neg", "b_pos", "c_pos"}


def test_a_refusal_partway_through_aborts_and_strands_later_contributions() -> None:
    """The general case the test above does not cover, asserted rather than assumed.

    `erase_contributions` walks the subject's revocable contributions in sorted
    `event_hash` order and calls `with_moment_subtracted` on each. When the refusal
    fires on a contribution that is not the first, everything before it is **already
    subtracted and already removed from the ledger**, the exception propagates, the
    count is lost, and everything after it — *including contributions on a completely
    different edge* — is never reached. Because the order is sorted, a retry aborts at
    the same place, so the blockage does not clear by itself.

    This is a real cost of the refuse-loudly posture, not a bug in it: the alternative
    is `erase_contributions` reporting full success while leaving a pinned value. The
    trade is named in `TopologyStore.erase_contributions`' docstring and tracked as an
    open design question. This test exists so that the day someone changes the posture
    to collect-and-continue, a test fails and makes them update the prose with it.
    """
    store = TopologyStore()
    # Sorts before the overflowing trio: erased before the abort.
    store.update_valence(A, B, w=1.0, v=0.5, at=0.0, event_hash="a_first", subject_did=B)
    _three_writes_that_cancel(store, ("m_pos", "l_neg", "n_pos"))
    # Sorts after: on a DIFFERENT edge, and never reached. Written C→B because a
    # directional valence's sole data subject is its target, and B is the subject here.
    store.update_valence(C, B, w=1.0, v=0.25, at=9.0, event_hash="z_other", subject_did=B)

    with pytest.raises(ValueError, match="non-finite"):
        store.erase_contributions(B)

    remaining = {c.event_hash for c in store._ledger.revocable_contributions_of(B)}
    assert "a_first" not in remaining, "the pre-abort contribution was erased"
    assert "z_other" in remaining, "the unrelated edge was stranded by the abort"
    # And the unrelated edge still carries its value — it was not erased. Read C→B,
    # the direction the valence was written in; the B→C direction never had one.
    assert store.get_edge(C, B) == (0.0, 0.25)

    # Deterministic: retrying aborts at the same contribution, so it stays stranded.
    for _ in range(2):
        with pytest.raises(ValueError, match="non-finite"):
            store.erase_contributions(B)
    assert "z_other" in {c.event_hash for c in store._ledger.revocable_contributions_of(B)}


def test_the_erasure_order_is_sorted_not_set_order() -> None:
    """Determinism of the erasure index.

    `_by_subject` maps a subject to a `set` of hash strings, and `erase_contributions`
    subtracts in the order it receives. Set iteration order varies with
    `PYTHONHASHSEED`, so before the sort the *sequence of partial differences* differed
    between processes on identical data — and since order decides whether an
    intermediate result overflows, the same erasure could succeed on one run and raise
    on the next.

    Asserted in-process as "the order is sorted", which is the property that makes it
    reproducible; a cross-seed sweep cannot run inside one interpreter.

    **Sixteen contributions, not three, and that is load-bearing.** An earlier version
    used three. Against a mutant with the sort removed, three hashes come out of set
    iteration in sorted order roughly one run in six, so the mutation battery scored
    this test RED on one run and GREEN on the next with no code change — the test was
    as hash-seed-dependent as the defect. Sixteen distinct keys was the fix, and the
    justification is measured rather than combinatorial: against a mutant with the sort
    removed, this test came out RED on 40 of 40 `PYTHONHASHSEED` values (0–39). The
    earlier draft argued "~1/16!", which assumes set iteration is a uniform permutation
    over the inserted keys — CPython's is not, being a function of the hashes and the
    table's collision history — so the arithmetic was reassuring rather than true. The
    40-seed sweep is weaker as a bound and stronger as evidence. Insertion order is
    deliberately not sorted order.
    """
    store = TopologyStore()
    hashes = [f"{i:x}_{'zyxwvutsrqponmlk'[i]}" for i in range(16)]
    shuffled = hashes[7:] + hashes[:7]  # insertion order != sorted order
    for i, h in enumerate(shuffled):
        store.update_valence(A, B, w=1.0, v=0.01, at=float(i), event_hash=h, subject_did=B)

    order = [c.event_hash for c in store._ledger.revocable_contributions_of(B)]
    assert order == sorted(hashes)
    assert order != shuffled  # the index is not just echoing insertion order


def test_ordinary_erasure_still_works_and_still_drops_the_cell() -> None:
    """Negative control for the erasure guard.

    A guard that refused every subtraction would make erasure impossible, which is a
    worse GDPR outcome than the bug it fixes.

    No count of "the tests above" here, and that omission is deliberate. This docstring
    used to say "the three tests above ... and none of those tests would say so"; a
    fourth test was then added directly above it — the partway-abort one — which *does*
    catch a refuse-everything guard, because it asserts a contribution was successfully
    erased. The count and the claim beside it were both invalidated by the commit that
    introduced them. What this control still adds is the *ordinary* path: erasure of a
    perfectly normal edge, nowhere near an overflow, which no other test here drives.
    """
    store = TopologyStore()
    store.update_valence(A, B, w=1.0, v=0.5, at=1.0, event_hash="p1", subject_did=B)
    store.update_valence(A, B, w=1.0, v=0.3, at=2.0, event_hash="p2", subject_did=B)
    assert store.get_edge(A, B) is not None

    assert store.erase_contributions(B) == 2
    familiarity, valence = store.get_edge(A, B)  # type: ignore[misc]
    assert (familiarity, valence) == (0.0, 0.0)
    # Fully-cancelled cells are dropped, not left as machine-epsilon residue.
    lo, hi = sorted((A, B))
    pair = store._edges[(lo, hi)]
    assert pair.moments == {}


# ---------------------------------------------------------------------------
# The cell-key cross-product — the oracle for "the guard holds everywhere"
# ---------------------------------------------------------------------------

#: Every axis of `model._CellKey`, which is `(channel, direction, bucket, visibility)`.
#: `direction` is not passed as a parameter — it is derived from the DID order, so it is
#: driven by `forward` below.
#:
#: The id says `both_dirs` rather than a direction whenever the channel is symmetric,
#: because for those `forward` is inert: `with_channel_event` writes BOTH directions
#: either way, so the two cases are duplicates. They are kept (the duplication is
#: harmless and dropping them would mean special-casing the comprehension) but they are
#: not labelled with a direction they do not select — an id that names `high_to_low` on
#: a symmetric channel points a reader debugging a failure at the wrong cell.
_CELL_KEY_CROSS_PRODUCT = [
    pytest.param(
        channel,
        revocable,
        visibility,
        forward,
        id=f"{channel}-{'revocable' if revocable else 'non_revocable'}-{visibility}-"
        + (
            f"both_dirs_{'a' if forward else 'b'}"
            if is_symmetric(channel)
            else ("low_to_high" if forward else "high_to_low")
        ),
    )
    for channel in (INTERACTION_CHANNEL, VALENCE_CHANNEL)
    for revocable in (True, False)
    for visibility in (VISIBILITY_BILATERAL, VISIBILITY_NETWORK_TRAVERSABLE)
    for forward in (True, False)
]


@pytest.mark.parametrize(
    ("channel", "revocable", "visibility", "forward"), _CELL_KEY_CROSS_PRODUCT
)
def test_the_write_guard_holds_on_every_cell_key_axis(
    channel: str, revocable: bool, visibility: str, forward: bool
) -> None:
    """The write guard refuses on **every** cell key, and that quantifier is derived here
    rather than asserted in prose.

    This test exists because of a specific failure. Four consecutive review rounds each
    produced a sentence claiming the guard set was complete, and three of those sentences
    were false — the enumeration was maintained by hand, in four separate files, with
    nothing to check it. The fix for a completeness claim is not a more careful sentence,
    it is an oracle (CLAUDE.md §3, "Derive the quantifier or drop it").

    So: this parametrisation *is* the claim. `model._CellKey` is
    `(channel, direction, bucket, visibility)`, and the cross-product below is every
    value of every axis — 16 cases, and the count is a product of the tuples above rather
    than a number anyone typed. A guard narrowed to one value of any axis leaves at least
    one case unrefused and fails here. Before this test, a guard narrowed to
    `bucket == _REVOCABLE`, to `direction == _LOW_TO_HIGH`, or to
    `channel == VALENCE_CHANNEL` passed the entire SDK suite.

    Add an axis to `_CellKey` and this test keeps testing the old one — that is the
    residual gap, and it is the reason the axes are listed here beside the type they
    mirror rather than derived from it.
    """
    a, b = (A, B) if forward else (B, A)
    pair = EdgePair.new(A, B)

    # One write that lands (finite), then a second that would overflow the same cell.
    pair = pair.with_channel_event(
        channel, a, b, w=1e308, v=1.0, at=0.0, revocable=revocable, visibility=visibility
    )
    before = dict(pair.moments)

    with pytest.raises(ValueError, match="non-finite"):
        pair.with_channel_event(
            channel, a, b, w=1e308, v=1.0, at=1.0, revocable=revocable, visibility=visibility
        )

    # Belt and braces, and honest about which is which. `EdgePair` is frozen and
    # `with_channel_event` returns a new object, so these two cannot fail on the raise
    # path — that is the same reason mutation M-E4 (assign the poisoned cell into the
    # local dict, then raise) is a declared EQUIVALENT mutant rather than a hole. What is
    # load-bearing here is the `pytest.raises` above, and the FIRST write, which is
    # unwrapped: a guard that refused everything fails this test on that line, in all 16
    # cases. Keeping these two documents the frozen-dataclass property for a reader; they
    # are not the control.
    assert dict(pair.moments) == before
    assert all(math.isfinite(m.sw) and math.isfinite(m.swv) for m in pair.moments.values())


@pytest.mark.parametrize(
    ("channel", "revocable", "visibility", "forward"), _CELL_KEY_CROSS_PRODUCT
)
def test_the_erasure_guard_holds_on_every_cell_key_axis(
    channel: str, revocable: bool, visibility: str, forward: bool
) -> None:
    """The erasure guard refuses on every cell key too — same cross-product, other guard.

    Both guards need this, not just the write one. `with_moment_subtracted` is public on
    `EdgePair` and is called from the directory service as well as from
    `TopologyStore.erase_contributions`, so a bucket-narrowed erasure guard is reachable
    rather than theoretical.

    The overflow here is a subtraction rather than an accumulation: a cell at `+1.7e308`
    minus a delta of `-1.7e308` is `inf`. That is the round-3 reproduction, driven once
    per cell key.
    """
    a, b = (A, B) if forward else (B, A)
    pair = EdgePair.new(A, B)
    pair = pair.with_channel_event(
        channel, a, b, w=1.0, v=1.7e308, at=0.0, revocable=revocable, visibility=visibility
    )
    before = dict(pair.moments)

    with pytest.raises(ValueError, match="non-finite"):
        pair.with_moment_subtracted(
            channel,
            a,
            b,
            Moment(sw=0.0, swv=-1.7e308),
            revocable=revocable,
            visibility=visibility,
        )

    # Same note as the write twin above: these two cannot fail on the raise path (frozen
    # dataclass, new object returned). The `pytest.raises` is the control, and the
    # unwrapped `with_channel_event` that sets the cell up is the positive one.
    assert dict(pair.moments) == before
    assert all(math.isfinite(m.sw) and math.isfinite(m.swv) for m in pair.moments.values())


# What a non-finite *sum* serves. The cell guards above cannot see this: `Moment.__add__`
# has no check, so two individually-accepted cells differing in bucket or visibility can
# sum to a non-finite moment inside `_bucket_moment` / `served_moment` /
# `served_moment_visible`.
#
# This exists because the prose describing that behaviour was restated in five files and
# was incomplete in all five for one of the three cases — the same shape as the guard-set
# enumeration the `*_holds_on_every_cell_key_axis` tests above replaced. The set is
# indexed by "which of the two statistics overflowed", which is enumerable, so the claim
# belongs here and not in a docstring. Every one of those five copies now points at this
# test instead of restating it.
#
# Read the `serves` column as the observable a caller gets, not as a judgement:
# `magnitude` is `Σw·v / Σw`, `confidence` is `Σw`. `nan` reaches `clamp_valence` and
# raises; nothing else does.
_OVERFLOWED_SUMS = [
    pytest.param(math.inf, math.inf, "nan", math.inf, id="both--loud-via-clamp_valence"),
    pytest.param(2.0, math.inf, "inf", 2.0, id="swv_only--clamped-silently"),
    pytest.param(math.inf, 3.0, "0.0", math.inf, id="sw_only--reads-NEUTRAL-silently"),
]


@pytest.mark.parametrize(("sw", "swv", "want_magnitude", "want_confidence"), _OVERFLOWED_SUMS)
def test_what_a_non_finite_cell_sum_actually_serves(
    sw: float, swv: float, want_magnitude: str, want_confidence: float
) -> None:
    """Pin all three outcomes, because only one of them is loud.

    The case worth the parametrisation is the third. With ``Σw`` overflowed and ``Σw·v``
    finite, the ratio is ``finite / inf == 0.0``: the valence channel serves an ordinary
    **neutral** reading with maximal backing, never reaches ``clamp_valence``'s ``NaN``
    check, and looks like an answer. A reader who knows only "overflow is loud" — which
    four of the five prose copies implied — would not expect that.

    ``want_magnitude`` is a string so ``nan`` can be asserted by identity rather than by
    ``==``, which is false for NaN and would make this test pass on any value at all.
    """
    m = Moment(sw=sw, swv=swv)

    if want_magnitude == "nan":
        assert math.isnan(m.magnitude)
        with pytest.raises(ValueError, match="NaN"):
            clamp_valence(m.magnitude)
    else:
        assert not math.isnan(m.magnitude)
        assert m.magnitude == float(want_magnitude)
        # Not loud: no raise, and the read-time clamp accepts it.
        clamp_valence(m.magnitude)

    assert m.confidence == want_confidence

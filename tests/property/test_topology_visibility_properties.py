"""Property tests for the minimum-visibility control (§11.3 BI-3/BI-5).

THE PROPERTY, and why it is stated as an equivalence rather than an absence
--------------------------------------------------------------------------
BI-5 asks: *for any mixed-visibility graph, the aggregate served to A never
reflects an event not* ``may-deliver→A``.

The weak way to test that is to assert a withheld event does not appear in the
output — but the served aggregate is a collapsed ``(magnitude, confidence)``
pair, so there is nothing in it that an event could "appear in". Any assertion
of that shape degenerates into re-checking one number against another number
the same code produced.

The strong way, and the one used here, is **filtering ≡ deletion**: serving A
over the real store must be *indistinguishable* from serving A over a
counterfactual store in which every event A may not receive was never recorded
at all. That is the actual privacy claim. It is violated by any influence
channel, not only by the obvious one:

- an opinion that is filtered from the sum but whose backing still reaches A;
- a bilateral edge that A may not see but which A's walk still *traverses* to
  reach an author beyond it (the D-11 leak, closed in 0.7.0);
- a bilateral portion of a mixed edge that inflates a path weight, changing how
  much some visible author's opinion counts.

The third is worth naming: it changes no author's *presence*, only their
*weight*, so it is invisible to any reachability-set assertion. The equivalence
catches it because a weight change moves the served magnitude.

WHAT COUNTS AS ``may-deliver→A``
--------------------------------
The counterfactual mirrors the implementation's rule exactly, deliberately —
if it encoded an idealised rule instead, a failure would be ambiguous between
"the code leaks" and "I invented a policy nobody ratified":

- ``interaction`` (familiarity) events: kept when ``network_traversable``, OR
  when the edge is incident to A. Edges incident to the asker are read
  unfiltered because ``bilateral`` is a named audience class meaning *the two
  parties* — A is inside the authorised set by construction, and gating hop 1
  would drop A's own relationships out of A's own trust computation.
- ``valence`` events: kept when ``network_traversable``, OR when A is the
  author. A third party's *bilateral* opinion about A is NOT kept, even though
  A is the subject — the served read filters it, and this file pins what the
  code does rather than what it arguably should.

``subject != asker`` is enforced by ``ASKER_AND_SUBJECT``, which draws the two
as a ``unique=True`` pair rather than independently. A asking for a reputation
*of A* is not the served use case, and it is the one configuration where the
asker-exemption rules above interact; excluding it keeps this file testing one
property rather than silently ratifying an answer to a separate question.

(It was previously two independent draws plus an early ``return``, while this
docstring already claimed the strategy enforced it. Both true statements, but
not the same statement — and the version that was merely skipping threw away
36% of the example budget on runs that asserted nothing.)
"""

from __future__ import annotations

from typing import NamedTuple

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from synpareia.topology import (
    THIRD_PARTY_VISIBLE,
    VISIBILITY_BILATERAL,
    VISIBILITY_NETWORK_TRAVERSABLE,
    TopologyStore,
    aggregate_reputation,
    transitive_author_weights,
)

# A small fixed pool. Small graphs are the point: the interesting structure is
# mixed visibility on shared edges, which needs few nodes and many events, not
# many nodes. Sorted so `ordered_pair_key` behaviour is easy to reason about.
DIDS = ["did:ex:a", "did:ex:b", "did:ex:c", "did:ex:d", "did:ex:e"]

# Clean binary-representable weights. Float noise is not the subject here, and a
# spurious failure from summation order would teach nothing about visibility.
WEIGHTS = st.sampled_from([0.25, 0.5, 1.0, 2.0, 4.0])
VALUES = st.sampled_from([-1.0, -0.5, 0.0, 0.5, 1.0])
VISIBILITIES = st.sampled_from([VISIBILITY_BILATERAL, VISIBILITY_NETWORK_TRAVERSABLE])
# Drawn as a pair so every example is a usable one. Independent draws collide far
# more often than the naive 1-in-5 suggests — measured at 29.6% over 250 examples,
# because hypothesis deliberately oversamples repeated values looking for
# boundary bugs. A collision has to be skipped rather than asserted, so the naive
# estimate understates what the old shape was throwing away by roughly half.
ASKER_AND_SUBJECT = st.lists(st.sampled_from(DIDS), min_size=2, max_size=2, unique=True)


class Fam(NamedTuple):
    """A co-interaction (familiarity) event. Symmetric: endpoints are unordered."""

    a: str
    b: str
    weight: float
    visibility: str


class Val(NamedTuple):
    """A directional valence event: ``frm``'s opinion of ``to``."""

    frm: str
    to: str
    w: float
    v: float
    visibility: str


Event = Fam | Val

# Named tuples rather than positional ones, deliberately. The first draft used
# tagged plain tuples, which made the "publish everything" transform below read
# `(ev[0], *ev[1:-1], NET)` — index arithmetic over two different shapes, silently
# wrong the moment either gains a field. `_replace(visibility=...)` cannot drift.


@st.composite
def _events(draw: st.DrawFn) -> list[Event]:
    """A list of topology events over the fixed DID pool.

    Endpoints are drawn distinctly — self-edges are unsupported in v0 and would
    raise at record time, making the strategy generate errors rather than graphs.
    """
    n = draw(st.integers(min_value=1, max_value=12))
    out: list[Event] = []
    for _ in range(n):
        a, b = draw(st.lists(st.sampled_from(DIDS), min_size=2, max_size=2, unique=True))
        vis = draw(VISIBILITIES)
        if draw(st.booleans()):
            out.append(Fam(a, b, draw(WEIGHTS), vis))
        else:
            out.append(Val(a, b, draw(WEIGHTS), draw(VALUES), vis))
    return out


def _build(events: list[Event]) -> TopologyStore:
    store = TopologyStore()
    for i, ev in enumerate(events):
        # Distinct event hashes: the store is idempotent per hash, so replaying
        # identical events without them would silently collapse a 12-event graph
        # into far fewer and quietly shrink the search space.
        if isinstance(ev, Fam):
            store.record_co_interaction(
                ev.a,
                ev.b,
                weight=ev.weight,
                at=float(i),
                event_hash=f"h{i}",
                visibility=ev.visibility,
            )
        else:
            store.update_valence(
                ev.frm,
                ev.to,
                ev.w,
                ev.v,
                at=float(i),
                event_hash=f"h{i}",
                visibility=ev.visibility,
            )
    return store


def _may_deliver_to(events: list[Event], asker: str) -> list[Event]:
    """The sublist of events A is authorised to receive — see the module docstring."""
    kept: list[Event] = []
    for ev in events:
        if ev.visibility == VISIBILITY_NETWORK_TRAVERSABLE:
            kept.append(ev)
        elif isinstance(ev, Fam):
            if asker in (ev.a, ev.b):  # A is a party to their own edge
                kept.append(ev)
        elif ev.frm == asker:  # A's own opinion is A's to see
            kept.append(ev)
    return kept


_SETTINGS = settings(
    max_examples=250,
    deadline=None,  # graph size is bounded and tiny; CI jitter is not a finding
    suppress_health_check=[HealthCheck.too_slow],
)


@given(events=_events(), pair=ASKER_AND_SUBJECT)
@_SETTINGS
def test_withheld_events_have_no_influence_on_the_served_aggregate(
    events: list[Event], pair: list[str]
) -> None:
    """BI-5, the load-bearing property: filtering is indistinguishable from deletion.

    If this fails, some event A is not authorised to receive changed what A was
    served — through its value, its backing, or the path weights it altered.
    """
    asker, subject = pair

    served = aggregate_reputation(_build(events), asker, subject)
    counterfactual = aggregate_reputation(_build(_may_deliver_to(events, asker)), asker, subject)

    assert served.magnitude == pytest.approx(counterfactual.magnitude, abs=1e-12), (
        "an event outside A's may-deliver set moved the served MAGNITUDE — it "
        "influenced the aggregate without being deliverable to A"
    )
    assert served.confidence == pytest.approx(counterfactual.confidence, abs=1e-12), (
        "an event outside A's may-deliver set moved the served CONFIDENCE. Note "
        "confidence leaks are the subtler half: a magnitude can coincide by "
        "chance, but backing that only a withheld event supplies cannot."
    )


@given(events=_events(), asker=st.sampled_from(DIDS))
@_SETTINGS
def test_reachable_author_set_never_exceeds_the_may_deliver_graph(
    events: list[Event], asker: str
) -> None:
    """The reachability half of BI-3, stated as a set containment.

    Weaker than the equivalence above (it ignores weights) but it localises a
    failure: if both fail, the leak is structural — A is reaching authors the
    authorised graph cannot reach — rather than a value/backing arithmetic bug.
    """
    full = transitive_author_weights(_build(events), asker, visibilities=THIRD_PARTY_VISIBLE)
    authorised = transitive_author_weights(
        _build(_may_deliver_to(events, asker)), asker, visibilities=THIRD_PARTY_VISIBLE
    )

    extra = set(full) - set(authorised)
    assert not extra, (
        f"asker {asker} reached {sorted(extra)} through events it may not receive — "
        "a withheld edge was traversed, disclosing that the edge exists"
    )


@given(events=_events(), pair=ASKER_AND_SUBJECT)
@_SETTINGS
def test_promoting_an_event_to_traversable_never_hides_information(
    events: list[Event], pair: list[str]
) -> None:
    """Monotonicity of consent: publishing more must never withhold more.

    Publishing every event (all `network_traversable`) cannot REDUCE the served
    confidence — consent is permission, and granting more of it can only widen
    what A may be told. A filter that got the direction backwards somewhere, or
    that treated `network_traversable` as a restriction rather than a grant,
    fails here.

    NOT a non-vacuity control, despite an earlier version of this docstring
    saying so. That claim was checked and was false: the assertion is one-sided
    (`published >= served`), so an implementation that serves `(0, 0)` to
    everyone satisfies it as `0 >= 0` — the very case it claimed to exclude.
    Non-vacuity is pinned by
    :func:`test_the_aggregate_is_capable_of_serving_something_at_all` below,
    which a null implementation fails outright.
    """
    asker, subject = pair

    all_public: list[Event] = [
        ev._replace(visibility=VISIBILITY_NETWORK_TRAVERSABLE) for ev in events
    ]
    served = aggregate_reputation(_build(events), asker, subject)
    published = aggregate_reputation(_build(all_public), asker, subject)

    assert published.confidence >= served.confidence - 1e-12, (
        f"publishing every event LOWERED A's served confidence "
        f"({served.confidence} → {published.confidence}) — consent is permission, "
        "so granting more of it must not withhold more"
    )


def test_the_aggregate_is_capable_of_serving_something_at_all() -> None:
    """The actual non-vacuity anchor. Deterministic, not property-based.

    Every property in this file is an EQUIVALENCE or an INEQUALITY between two
    aggregate calls, and all three are satisfied by an implementation that
    returns `(0, 0)` unconditionally:

    - filtering ≡ deletion → `0 == 0`
    - reachable ⊆ authorised → `{} ⊆ {}`
    - publishing never lowers confidence → `0 >= 0`

    So the file could be green over a completely inert aggregate. A gate
    asserter reproduced exactly that with a serves-nothing mutant and all three
    passed — which is why this test exists and why the monotonicity docstring
    above no longer claims the role.

    One fully-authorised graph, one non-zero expected result. A null
    implementation fails on the first assertion.
    """
    a, b, x = DIDS[0], DIDS[1], DIDS[2]
    events: list[Event] = [
        Fam(a, b, 1.0, VISIBILITY_NETWORK_TRAVERSABLE),
        Val(b, x, 2.0, 1.0, VISIBILITY_NETWORK_TRAVERSABLE),
    ]
    served = aggregate_reputation(_build(events), a, x)

    assert served.confidence > 0.0, (
        "the aggregate served NOTHING over a graph where every event is "
        "network-traversable and B is a direct, visible neighbour of A. The "
        "other properties in this file are all satisfiable by an inert "
        "implementation; this is the one that is not."
    )
    assert served.magnitude == pytest.approx(1.0), (
        "B's only opinion of X is +1.0 and B is A's sole authorised author, so "
        f"the served magnitude must be +1.0; got {served.magnitude}"
    )
    # And the counterfactual is genuinely identical here — nothing was withheld,
    # so the equivalence property is comparing a real value against itself and
    # not two empty ones.
    assert _may_deliver_to(events, a) == events

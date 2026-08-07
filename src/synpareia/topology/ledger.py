"""Contribution ledger — the minimal-sufficient-set for surgical erasure.

Per docs/explorations/topology-erasure-design.md §4 (posture 1,
contribution-subtract): the edge accumulators are a materialized projection of
a list of per-event *deltas*. To erase a subject's contribution we don't need
the event content — only its ``(event_hash, subjects, delta, revocable)``.
This is *lighter* than retaining whole events (Art. 5(1)(c) minimisation) and
gives surgical, idempotent, locality-preserving erasure (Art. 17).

The ledger holds one entry per witnessed event that touched an edge. The
``event_hash`` is the idempotency key for BOTH ingest (don't double-count a
re-delivered event) and erasure (don't double-subtract on a replayed request).

A contribution can have **more than one data subject**: a valence delta is data
*about the target* (one subject), but a symmetric co-occurrence (familiarity) is
data about *both* parties (two subjects) — either party's Art. 17 request must be
able to remove the shared fact. ``subjects`` carries that set; ``remove`` drops
the entry from every subject's index so erasure stays idempotent across subjects
(once removed, a second subject's erasure finds nothing — no double-subtract).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .model import DEFAULT_VISIBILITY

if TYPE_CHECKING:
    from collections.abc import Iterable

    from .model import Moment

#: ``tag_schema_version`` for a contribution written by calling a primitive directly
#: rather than through tag-mapped ingest: no versioned tag payload produced it, so
#: there is no version to name. A sentinel, not a version — it keeps the field always
#: populated (a contribution can never fail to say where its numbers came from)
#: without pretending a schema applied.
DIRECT_WRITE_SCHEMA_VERSION = "direct"

#: ``tag_schema_version`` for a contribution whose producing event is already gone, so
#: the version cannot be recovered. Distinct from ``direct``: that one means "no mapping
#: applied", this one means "a mapping applied and we can no longer say which". Written
#: only when back-filling rows that predate this field; never by a live write path.
UNRECOVERABLE_SCHEMA_VERSION = "unknown"

#: Versions under which ``Contribution.raw_v`` is a trustworthy pre-transform value.
#: Outside this set the field holds whatever could be recovered, which may be the
#: POST-transform value — a recompute must check the version before using ``raw_v``.
#: This is the single definition; every other layer reads it rather than restating
#: the strings, so they cannot drift apart.
RAW_V_TRUSTWORTHY_VERSIONS = frozenset({"1", DIRECT_WRITE_SCHEMA_VERSION})


@dataclass(frozen=True)
class Contribution:
    """One event's moment-delta to an edge — the unit of erasure.

    ``channel`` is the characteristic this event touched (``"interaction"``,
    ``"valence"``, …). ``delta`` is the ``Moment`` (``Σw, Σw·v``) the event added;
    erasure subtracts exactly this from the channel's accumulator. Whether the
    subtraction is symmetric (both directions) or directional (``from→to`` only)
    is re-derived from the channel (``model.is_symmetric``), so the ledger entry
    stays channel-agnostic. ``subjects`` are the data subjects whose erasure may
    remove this contribution. ``visibility`` is the may-deliver class the event
    landed in (``bilateral`` / ``network_traversable``) — carried so erasure
    subtracts from the exact cell the event added to (the accumulator is keyed by
    visibility, ``model._CellKey``).

    ``tag_schema_version`` and ``raw_v`` are the contribution's **provenance**
    (erasure-design §9 rule 6): which tag-mapping version produced ``delta``, and the
    value before that version's transform. They are carried so a contribution stays
    interpretable without the event log — the two have independent lifecycles under
    contribution-granular erasure, so the log row may be gone while this one survives.

    Three vocabularies for ``tag_schema_version``, and they are not interchangeable:
    a real version (``"1"``); :data:`DIRECT_WRITE_SCHEMA_VERSION`, where no mapping was
    involved and ``raw_v`` is the value as passed; and
    :data:`UNRECOVERABLE_SCHEMA_VERSION`, set only on back-filled rows, where
    ``raw_v`` may be the POST-transform value. **Check the version against
    :data:`RAW_V_TRUSTWORTHY_VERSIONS` before using ``raw_v``** — it is not
    self-validating, and a recompute that skips the check will silently double-apply a
    transform on the recovered rows.
    """

    event_hash: str
    subjects: tuple[str, ...]
    from_did: str
    to_did: str
    channel: str
    delta: Moment
    revocable: bool
    at: float
    visibility: str = DEFAULT_VISIBILITY
    tag_schema_version: str = DIRECT_WRITE_SCHEMA_VERSION
    # No default: a contribution that silently records raw_v=0.0 is asserting the
    # author said "neutral", which is a false provenance claim and worse than the
    # absence this field replaced. Every construction site must state it.
    raw_v: float = field(kw_only=True)


class ContributionLedger:
    """Ledger of per-event deltas, indexed for erasure.

    Lifecycle is **add-then-remove-on-erase**, not append-only: a contribution
    is added on ingest (idempotent by ``event_hash``) and removed when its delta
    is subtracted during an Art. 17 erasure. Removal-on-erase is what keeps
    erasure idempotent — once a contribution is gone, a replayed erase request
    (or a second subject's erase of a shared contribution) finds nothing to
    subtract. (Note: at the substrate layer the witnessed *event log* is the
    durable append-only record; this in-memory ledger is the erasure index over
    the contributions currently projected into the accumulators.)

    Indices:
    - ``_entries`` — by ``event_hash``; ingest idempotency (a hash already
      present is a no-op).
    - ``_by_subject`` — erasure lookup: every contribution a subject can erase.
    """

    def __init__(self) -> None:
        self._entries: dict[str, Contribution] = {}  # event_hash -> Contribution
        self._by_subject: dict[str, set[str]] = {}  # subject_did -> {event_hash}

    def has(self, event_hash: str) -> bool:
        return event_hash in self._entries

    def add(self, contribution: Contribution) -> bool:
        """Record a contribution. Returns False (no-op) if its hash is already
        present — ingest idempotency. Returns True if newly added."""
        if contribution.event_hash in self._entries:
            return False
        self._entries[contribution.event_hash] = contribution
        for subject in contribution.subjects:
            self._by_subject.setdefault(subject, set()).add(contribution.event_hash)
        return True

    def revocable_contributions_of(self, subject_did: str) -> list[Contribution]:
        """All *revocable* contributions a subject may erase (Art. 17). The
        non-revocable bucket is deliberately excluded — it survives erasure.

        Returned in **sorted ``event_hash`` order**, not raw set order. ``_by_subject``
        maps to a ``set`` of hash strings, whose iteration order varies with
        ``PYTHONHASHSEED``, and the consumer (``TopologyStore.erase_contributions``)
        subtracts in the order it receives — so before this sort the *sequence of
        partial differences* differed between processes on identical data. That is not
        cosmetic: subtraction order decides whether an intermediate result overflows,
        so the same erasure request could succeed on one run and raise on the next.

        That last sentence is a measurement, not an intuition, and it is specific to one
        scenario — three revocable valence contributions on one edge under the hashes
        ``e1``/``e2``/``e3``, values ``+1.7e308, -1.7e308, +1.7e308``, erased by subject.
        With the sort below removed, that scenario came out clean on seeds 0 and 2–7 and
        refused on seed 1::

            for s in $(seq 0 7); do PYTHONHASHSEED=$s uv run python <the scenario>; done

        Do not read "1 in 8" as a rate: it is one scenario over eight seeds, the split
        depends entirely on those three hash strings, and CPython's set iteration is not
        a uniform permutation. The point is only that the outcome moved with the seed.
        The key is ``event_hash`` rather than ``at`` because only ``event_hash`` gives a
        *total* order: it is this ledger's dict key, so it is unique by construction,
        while ``at`` is a caller-supplied float that two events can share — and a sort
        with ties leaves the tied run back in set order, which is the whole defect. It
        is not chosen for meaning: hash order is arbitrary with respect to time, so this
        buys reproducibility, not a sensible erasure sequence. If a later slice needs
        both, sort on ``(at, event_hash)`` — but validate ``at`` first. It is unvalidated
        caller input today (``update_valence(at=float("nan"))`` is accepted and stored),
        and a NaN key makes ``sorted`` not a total order, which reintroduces exactly the
        nondeterminism this sort exists to remove. Note also that chronological order is
        not merely a different order but a *less overflow-prone* one on the canonical
        ``+big, -big, +big`` scenario, so the change is behavioural, not cosmetic. ``edges_for`` in
        ``store.py`` already sorts its neighbour keys for the same class of reason;
        this index was the remaining unsorted one, and it is the one where order
        changes the arithmetic rather than only the tie-break."""
        return sorted(
            (
                self._entries[h]
                for h in self._by_subject.get(subject_did, set())
                if self._entries[h].revocable
            ),
            key=lambda c: c.event_hash,
        )

    def revocable_for_pair(self, from_did: str, to_did: str) -> Iterable[Contribution]:
        """All revocable contributions touching the edge between two DIDs
        (either direction). Used by the posture-3 bucket-zero fallback so it
        doesn't reach into the ledger's internals."""
        pair = frozenset((from_did, to_did))
        return [
            c
            for c in self._entries.values()
            if c.revocable and frozenset((c.from_did, c.to_did)) == pair
        ]

    def remove(self, event_hash: str) -> None:
        """Drop a contribution from the ledger (after its delta is subtracted).
        Removes it from *every* subject's index, so a second subject's erasure
        of a shared contribution finds nothing (idempotent across subjects)."""
        entry = self._entries.pop(event_hash, None)
        if entry is not None:
            for subject in entry.subjects:
                idx = self._by_subject.get(subject)
                if idx is not None:
                    idx.discard(event_hash)
                    if not idx:
                        # drop now-empty subject keys so a long-lived store
                        # doesn't accrete empty sets over many erasures
                        del self._by_subject[subject]

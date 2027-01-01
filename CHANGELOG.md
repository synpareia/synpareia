# Changelog

All notable changes to the synpareia SDK will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.0] - not yet released (prepared 2026-12-30)

### Added

- **`synpareia.proposal_transport`: the wire format for passing a `BlockProposal` between
  parties.** It encodes a proposal as one self-contained string that travels over any
  channel the parties already share (mailbox, A2A payload, MCP tool result, email). Carried
  public keys are rehashed against their self-certifying DIDs on decode, so no directory or
  network is needed. Decoding never verifies signatures; call `verify_proposal` for that.
  The Trust MCP's co-signing tools (0.10.0) depend on this module.

### Fixed

- **Signing works on a fresh install again.** The dependency on `http-message-signatures`
  had no upper bound, and its 3.x line refuses to sign when a `Content-Digest` header is
  already present unless the caller passes a new flag. A fresh install of 0.7.0 therefore
  resolves 3.1.0, and `sign_request` (every signed directory read and write) fails with
  "Content-Digest is already present". The 2.1 and 2.2 lines sign, but report an unknown
  key as `signature_invalid` instead of `unknown_keyid`. 0.8.0 caps the dependency at
  `<2.1`, the line the lockfiles test. If you are on 0.7.0, pin
  `http-message-signatures<2.1` yourself until you can upgrade.

### Added

- **`ProfileClient` / `SyncProfileClient` accept `transport=`** — an optional
  `httpx.AsyncBaseTransport`, so callers can mount the client on a service app
  (`httpx.ASGITransport`) or record its constructed requests in tests. `None`
  (the default) keeps normal network behaviour; the published wire behaviour is
  unchanged.

### Changed

- **`get_reputation`'s "not yet served by the hosted directory" warning is
  retired** — the hosted directory has served `GET /api/v2/reputation/{did}`
  since its 2026-08-19 deploy (verified live: unsigned GET answers 401
  `signature_missing`, not 404). A 404 from this call now indicates a directory
  built before the route existed.

## [0.7.0] - 2026-08-07

Closes the §11.3 minimum-visibility control (BI-3) — the delivery-slice
precondition the topology aggregation design review left open. Minor bump under
the pre-1.0 SemVer caveat: the signature change below is breaking for direct
callers of `transitive_author_weights`, deliberately and with no shim.

### Security

- **`cryptography` floor raised to `>=50.0.0`** (was `>=48.0.1`), which clears **three**
  advisories affecting the old floor, not one. Derived from OSV for
  `cryptography==48.0.1`, rather than from the single CVE that prompted the bump:

  | Advisory | What | Affected | Fixed in |
  |---|---|---|---|
  | PYSEC-2026-3552 (CVE-2026-69247, GHSA-g6cj-pr64-35w5) | Bleichenbacher oracle in PKCS#7 `EnvelopedData` decryption | 44.0.0 – 49.x | 50.0.0 |
  | PYSEC-2026-3553 (CVE-2026-69249, GHSA-jwv3-5hgf-82ww) | Duplicate self-signed intermediates cause exponential path-building | all prior | 49.0.0 |
  | PYSEC-2026-3554 (CVE-2026-69248, GHSA-m2h6-j472-rp4c) | X.509 verifier accepts wildcard DNS names, escaping `permittedSubtrees` | all prior | 49.0.0 |

  **None is reachable through this package's API** — synpareia uses Ed25519 signing, key
  serialisation and `InvalidSignature`, and calls neither PKCS#7 nor the X.509 path
  builder. The floor is raised anyway: a floor states what an installing environment is
  *allowed to resolve*, and an identity library should not be the reason a vulnerable
  `cryptography` is admissible in someone else's virtualenv. (An earlier draft of this
  entry credited only PYSEC-2026-3552, because only the triggering CVE was looked up. The
  other two are arguably closer to this library's remit than the one that prompted the
  bump.) If you are pinned below 50.0.0 for an unrelated reason, 0.6.x remains installable.

### Added

- **`synpareia.topology.build_topology_event` / `build_interaction_tags`, and
  `ProfileClient.submit_event`** — the client side of the topology write path.

  The ingest endpoint takes a co-signable block whose content is a canonicalised
  tag payload, submitted over an RFC 9421-signed request. Both halves are exact
  and neither failure is diagnostic. Nothing published built that envelope, so
  recording an interaction meant reproducing the block-signing rules by hand.

  `build_interaction_tags` emits parties, a magnitude, an optional valence — and
  no free text. `context`, the one remaining free-ish field, is now bounded at the
  schema (see Breaking, below), so content-lessness no longer rests on how the
  payload is used. Magnitude and valence stay separate because "a lot together,
  went badly" and "barely interacted, went fine" are different facts.

  `deliverable=False` by default — the author's half of may-deliver, fail-closed.
  Publishing an event that should have been private cannot be undone; not
  publishing one that should have been public is a re-send. The counterparty's
  grant is the other half, and neither side can override the other.

  `block_id` and `created_at` are caller-supplied because both bind into the
  signing envelope, from which the directory derives the event hash — so a retry
  must reuse both or it records a second interaction. (They do not enter
  `content_hash`, which covers the tags alone.)

- **`ReputationConsent`** — the standing topology-consent grant, on
  `SynpareiaExtensions` and as a `build_agent_card(reputation_consent=...)`
  parameter. Serialised at `extensions.synpareia.policies.reputation_consent`,
  which is where the directory reads it.

  **This closes a total gap, not a convenience one.** Topology ingest is
  fail-closed: an event whose data-subject has neither co-signed it nor published
  a standing grant is *rejected* (403), not merely hidden. The field existed only
  in the service's own schema. Nothing in this SDK or the MCP could emit it, so
  reaching the field meant hand-writing card JSON outside the card builder and
  signing it yourself — mechanically possible, but nothing an agent would
  discover. In practice agents did not grant, so counterparties' attestations
  about them were refused. Two axes, kept
  independent by design: `accept_attestations` (may-record) and `accept_delivery`
  (may-serve into a third party's aggregate).

  Additive: cards that omit it serialise byte-identically to before, and no
  `policies` block is emitted when no policy is set.

- **Contribution provenance — `TagMappedEvent.raw_v` and `Contribution.tag_schema_version`
  / `.raw_v`.** A contribution is now self-describing: it records which tag-mapping
  version produced its numbers and the value before that version's transform.

  Why it is needed: erasure is contribution-granular, so the contribution ledger and
  the event log have independent lifecycles — the log row can be pruned while the
  contributions survive. Such a survivor kept counting at full weight with nothing
  saying which mapping produced it, so it could be neither deprecated nor recomputed
  under a re-tuned coefficient. `TagMappedEvent` carries `raw_v` because the mapper is
  the only layer holding both the raw and transformed value; without it the
  pre-transform number exists nowhere outside the log.

  Ratified as design rule 6 in `topology-erasure-design.md` §9.

  **`Contribution.raw_v` is required — keyword-only, no default — and that is the
  point.** It is the one field here that does not default, because the only available
  default is `0.0`, which does not mean "unstated": it means the author recorded a
  neutral valence. A contribution that silently claims neutrality is a false
  provenance record, and worse than the absence this field replaced, since the ledger
  is what an Art. 17 erasure and any later re-weighting are computed from. Breaking
  for anyone constructing `Contribution` directly; `tag_schema_version` and
  `TagMappedEvent.raw_v` do default, so those two are additive.

- **`ProfileClient.get_reputation` / `SyncProfileClient.get_reputation`** — the
  read half of the topology loop, and the half that had no client at all.

  `submit_event` (above) sends interaction events; nothing could ask what the
  network made of them. The directory computed a personalised aggregate and
  served it from no route, so the SDK had nothing to call. It does now:
  `GET /api/v2/reputation/{subject_did}`, returning `{subject, magnitude,
  confidence}`.

  **`confidence` is an accumulated backing weight, not a probability** — no upper
  bound, and `0.0` means "nothing visible to you backs this subject", at which
  point `magnitude` is meaningless rather than neutral. The docstring says so
  where a caller will read it, because `{magnitude: 0.0, confidence: 0.0}` and a
  genuinely middling agent are the same two numbers otherwise.

  The answer is **anchored on the caller** — the walk starts from `asker_did`, so
  two askers legitimately get different numbers for one subject and there is no
  global score. Nothing identifies who contributed or by what path. An unknown
  subject is `confidence: 0.0`, not a 404, so the route cannot be used to test
  whether a DID exists.

  Signed per call with a **fresh nonce** rather than the client's default
  derivation over `(body, path, method)`: this is a GET with an empty body, so
  that derivation is constant per (asker, subject) — and re-reading the same
  subject is a genuinely new operation, not a retry, so a nonce that never
  changes would be rejected by any nonce-dedup layer from the second read
  onwards. RFC 9421 leaves nonce tracking to the verifier, so that is a change
  the directory can make without touching the client. This is a uniqueness
  property, not a replay defence — `created`/`expires` are per-call and covered
  by the signature, so repeat reads were never byte-identical, and a captured
  header set stays replayable for the signature's 60-second lifetime either way.
  `_sigauth_headers` grew an optional `nonce` parameter for this; the same
  reasoning applies it to `delete_history_version` and `delete_profile`, whose
  bodies are constant under the default `reason=None`. `publish` and
  `submit_event` keep the derivation, where a repeated body really is a retry.

  `SyncProfileClient` also gains **`submit_event`**, which it had been missing:
  without it a sync caller could publish and delete a card but could not
  participate in reputation at either end.

  **The hosted directory does not serve this route yet.** `GET /api/v2/reputation/{did}`
  is in the directory's source tree and is not in the deployed image, so calling this
  against `synpareia.com` returns **404** — not the `confidence: 0.0` the paragraph above
  promises. That is deployment lag, not design; point `base_url` at a directory built from
  a tree that mounts it, or wait for the deploy. `submit_event` is unaffected —
  `/api/v2/events` has been live since 2026-06-10. The method docstring carries the same
  caveat, because a reader hitting the 404 will be looking there, not here.

  **The response is validated before it is returned.** `subject` must be the DID you
  asked about; `magnitude` must be a finite number in `[-1, 1]`; `confidence` a finite
  number `>= 0`. Anything else raises `ValueError`. This is not defensiveness about our
  own service: `json.loads` accepts bare `Infinity`, `-Infinity` and `NaN`, none of which
  are JSON, so a directory (or anything between you and it) can emit
  `confidence: Infinity`, which outranks every honest report forever, or `NaN`, which
  compares False against every threshold and quietly takes the untrusted branch while
  making any sort order undefined. Both arrive at the call site looking like numbers.
  Until this release the body was returned straight from `resp.json()`, so every promise
  the docstring made about it was documentation rather than behaviour.

### Changed

- **Dev-extra `pytest` floor raised `>=8.0` → `>=9.0.3`** (dev only; not in the published
  wheel's dependency set). The old floor described a configuration nothing ran: `uv`
  resolves the newest compatible pytest, so the suite has been developed and gated against
  9.x throughout while declaring support for 8.0.

### Breaking

- **The `context` tag is now bounded to a short lowercase slug.** `validate_tags`
  requires it to match `[a-z0-9](?:[a-z0-9_-]{0,30}[a-z0-9])?` — at most 32
  characters, lowercase alphanumerics with interior `-`/`_`. Previously it was
  checked only with `isinstance(str)`, so **any** string was accepted. Uppercase,
  spaces, punctuation, an empty string, and anything over 32 characters now raise
  `TagValidationError`; the field remains optional and omitting it is unaffected.

  Why it is breaking rather than a fix quietly applied: a payload that 0.6.0 signed
  and the directory accepted may now be refused, and the refusal happens
  directory-side, so a caller finds out from a 422 after a signed round trip.

  The reason for the bound is that an allowlisted key with an unbounded value type
  is an unbounded field. Deny-by-default governs which *keys* may appear; it says
  nothing about what travels inside an approved one. `context` was allowlisted, and
  the directory persists every allowlisted key verbatim into a log whose stated
  property is that it holds no content — so prose, contact details or arbitrary
  length rode in through the front door, and under a standing delivery grant such a
  row is servable to third parties.

  **Migrating:** pass a category slug (`"general"`, `"code-review"`, `"trade"`), or
  omit the field. It is a machine-readable label, not a description of what
  happened, and v1 derives no meaning from it. Anything that was carrying a
  sentence was carrying content into a content-less log, which is the case this
  closes.

- **`transitive_author_weights` now requires a `visibilities` argument.** It has
  no default, and that is the point. A default would be fail-*open*: a caller
  serving a third party who simply omitted the argument would leak, silently.
  Pass `None` to state explicitly that no gate applies (a party reading their own
  graph — the previous behaviour); pass `THIRD_PARTY_VISIBLE` when the asker is
  not a party. Omitting it is now a `TypeError`, which is the intended migration
  signal: every call site should be re-read rather than mechanically patched.

### Fixed

- **A topology accumulator could be pushed to `inf` by two *finite* arguments, and
  an `inf` cell is unerasable.** `update_valence` and `record_co_interaction`
  validated their weight and value one at a time. Neither validated the `w·v`
  product they are multiplied into, and neither could validate the sum the cell
  arrives at, since that depends on prior state. So `update_valence(w=1e308,
  v=1e308)` overflowed on the first event, and two `record_co_interaction(weight=1e308)`
  calls overflowed by accumulation with every individual weight finite.

  The consequence is not a large number, it is a permanent one. Contribution-subtract
  erasure computes `inf - inf = nan`, the cell is never dropped, and the served
  magnitude is pinned where no honest event can move it — in the reproduction,
  `erase_contributions` returned a nonzero count while leaving familiarity at `inf`.

  Both places a cell is *written* now check it — which is narrower than "both places a
  cell value is computed", the claim an earlier draft of this entry made.
  `EdgePair.with_channel_event`
  raises `ValueError` if the cell it just computed is non-finite, so the write is
  refused with the store and the ledger both untouched. `EdgePair.with_moment_subtracted`
  — the **erasure** path — does the same, which matters because it is reachable from a
  cell that every individual write was allowed to build: events `+1.7e308, -1.7e308,
  +1.7e308` give running sums that are all finite, and erasing the middle one computes
  `1.7e308 - (-1.7e308) = inf`. Unguarded, that reproduced this entry's own headline
  outcome — `erase_contributions` reporting full success while leaving the value
  pinned — through the sibling path. Relatedly, the erasure index now returns
  contributions in sorted `event_hash` order; it iterated a set, so the subtraction
  order that decides whether an intermediate result overflows varied with
  `PYTHONHASHSEED`.

  The check is on the *result*, not the arguments: it is the property the existing
  guards were for. **This can reject calls that 0.6.x accepted** — both writes and
  erasures — but only ones that would produce or preserve an unerasable edge, and the
  bounded tag path (`w ≤ 1.0`, `|v| ≤ 1.5`) cannot reach it, so no wire-level caller is
  affected.

  **What a refused erasure costs, stated rather than glossed.** `erase_contributions`
  walks a subject's revocable contributions and subtracts them one at a time, so a
  refusal partway through leaves the earlier ones already subtracted and already
  dropped from the ledger, loses the count, and never reaches the later ones —
  *including contributions on edges that have nothing to do with the overflow*. The
  walk is in sorted `event_hash` order, so a retry aborts at the same place and the
  blockage does not clear by itself. That is a real availability cost, and on those
  unrelated edges the unguarded 0.6.x behaviour was better: refuse-loudly is the right
  default here only because the alternative is `erase_contributions` reporting full
  success while leaving a value pinned forever. Collect-and-continue — erase everything
  erasable, then raise with the list that could not be — is the repair, and it is
  tracked rather than shipped in this release. `zero_revocable_bucket` (posture 3)
  remains available for an edge that contribution-subtract cannot resolve.

  **A third site is not guarded, deliberately.** `EdgePair.served_moment`,
  `served_moment_visible` and `_bucket_moment` compute a value by *summing* cells
  through `Moment.__add__`, which has no check, so two writes that each land in a
  different cell can both be accepted while their sum is not finite. Which cells:
  **bucket and visibility only**. Channel and direction are never summed across — every
  read filters to one channel and one direction first — so the reachable case is two
  writes to the same channel and direction that differ in revocability or in visibility
  class.

  What that surfaces as is **not uniform**, and an earlier draft of this paragraph said
  it always raised. Only one of the three cases raises; the other two are silent, and one
  of those two serves an ordinary-looking neutral value rather than an extreme one. So the
  third site can return a wrong number without anyone being told. Which case does what is
  pinned by `test_what_a_non_finite_cell_sum_actually_serves` in
  `tests/unit/test_topology_overflow_erasure.py` and is deliberately not restated here —
  it was restated in five files and the same case was wrong in all five.

  In none of the three is erasability affected — the stored cells stay finite, so
  contribution-subtract still recovers the edge — and all three are pre-existing: 0.6.x
  has no cell guard at all and behaves identically. It is not fixed by a third call-site
  guard because the invariant belongs on `Moment` itself, which is a wider behaviour
  change than this release was scoped for.

  The write half was found by the 0.7.0 publish-gate pentest (H-1); the erasure half by
  the fresh-context close-read of the release commit, after the write-half fix had
  already been asserted complete. Regression tests
  `tests/unit/test_topology_overflow_erasure.py`, registry entry `PENTEST-H-1`.

- **`SyncWitnessClient` raised `RuntimeError: Event loop is closed` on its second
  call.** Every method wrapped its coroutine in its own `asyncio.run()`, creating
  and destroying an event loop per call, while the underlying `httpx.AsyncClient`
  — and therefore its keep-alive connection pool — was created once in
  `__init__`. The pooled socket stayed registered with the loop that first used
  it, so the second call died in the transport's close callback.

  Deterministic against any HTTP/1.1 server, which is to say against the real
  witness: one call worked, the next always raised. It shipped in 0.6.0, and the
  documented sequence — `get_witness_info()`, `timestamp_seal()`, `close()` — is
  three calls, so the published example on
  [Concepts: seals](https://synpareia.com/concepts/seals/) raised for anyone who
  copied it. The page's code was correct throughout; the client under it was not.

  The client now owns one loop for its lifetime and runs every call on it.
  `close()` is idempotent, and `SyncWitnessClient` is now a context manager.

  It survived because the sync wrapper had **no test at all** —
  `tests/unit/test_witness_sync_client.py` is the first. That test stubs a real
  socket rather than a transport: a mock holds no socket, so nothing is bound to
  a loop and the check would pass against the broken client. Its first draft
  proved the point by going green on unfixed code, because
  `BaseHTTPRequestHandler` defaults to HTTP/1.0 and pools nothing —
  `test_the_stub_keeps_the_connection_alive` now asserts that precondition
  directly.

- **`SyncProfileClient` had the identical event-loop defect, and this is the release
  that fixes both.** Same shape, same cause: eleven methods each wrapped their coroutine
  in `asyncio.run()` while the `httpx.AsyncClient` and its keep-alive pool were built
  once in `__init__`, so the *second* call on any instance raised `RuntimeError: Event
  loop is closed` — deterministically, against any HTTP/1.1 server. It now owns one loop
  for its lifetime, `close()` is idempotent, and using a closed client raises a sentence
  that names the cause instead of the same opaque transport error.

  Worth stating plainly, because it is the more useful half: the sibling class was fixed
  *in this release* and the warning was not carried across, while `SyncProfileClient`
  shipped two brand-new methods in the same release. The existing tests could not have
  caught it — all of them drive `httpx.ASGITransport`, which calls the app in-process and
  opens no socket, so nothing is ever bound to a loop. `tests/integration/test_profile_client_sync_loop.py`
  uses a real loopback `http.server` with `protocol_version = "HTTP/1.1"`, which is the
  one thing that makes the connection pool real.

- **Minimum-visibility now gates REACHABILITY, not just opinions (audit D-11).**
  Valence was already filtered, so a bilateral opinion never reached a
  third-party asker. But the transitive familiarity walk summed across every
  visibility class, so an asker could *reach* an author that only a bilateral
  edge connected them to — and that author's contribution to the served
  aggregate disclosed the bilateral edge's existence merely by being there. The
  content was hidden and the topology was not. The walk is now filtered through
  the new `EdgePair.served_familiarity_visible`, and an edge with no visible
  backing is not traversable.

  The filter is deliberately **not uniform**: edges incident to the asker are
  read unfiltered, because the asker is a party to their own edges and already
  knows they exist — gating them would drop the asker's own relationships out of
  their own trust computation. This mirrors the asymmetry `aggregate_reputation`
  already applied to opinions. Applied at every hop beyond the first, regardless
  of distance (trust ⊥ visibility).

  The SDK carried a KNOWN GAP note against itself for this (`model.py`,
  `aggregate.py`) blocking any third-party serving of the aggregate. Both notes
  are removed because the gap is closed, not because it was reworded.

### Added

- **`EdgePair.served_familiarity_visible(from_did, to_did, visibilities)`** — the
  walk-side counterpart to `served_moment_visible`.

### Security

- **Ships dependency floors that never reached PyPI.** The 2026-06-19 CVE sweep
  raised `cryptography>=48.0.1` and added `idna>=3.15`, but no release followed —
  PyPI's latest is 0.6.0, still declaring `cryptography>=42.0` and no `idna` floor.
  0.7.0 is therefore the release that finally protects *fresh installs*. Called out
  explicitly because the rest of this entry is about BI-3 and a reader would
  otherwise not know the floors travel with it.

### Not in this release

- **BI-5 is NOT closed.** The §11.3 review conditions delivery on BI-1…BI-5, and
  BI-5 asks for an integration test (an event withheld by visibility does not
  influence an out-of-scope asker's aggregate, exercised through the directory)
  and a property test over arbitrary mixed-visibility graphs. What landed here is
  9 SDK unit tests including a mixed-visibility case. Delivery is not shipping in
  this release, so deferring is defensible — but the gate's own words are
  "delivery MUST NOT ship … until they hold", and silence would have read as
  closure. Tracked.

## [0.6.0] - 2026-06-10

Launch-hardening release driven by the 2026-06-10 fresh-eyes audit (defect IDs
D-1, D-7, D-8). Minor bump under the pre-1.0 SemVer caveat: two behaviour
changes below are breaking for callers who relied on fail-open or
RFC-violating output — both are documented under **Breaking** with migration
notes. Also ships the new (experimental) `synpareia.topology` module.

> **Upgrading from 0.5.0?** The 0.5.1 entry below also applies to you:
> 0.5.1 was documented and version-bumped but **never published to PyPI**
> (the published sequence is 0.5.0 → 0.6.0), so its PT-001/002/003
> hardening first ships in this release.

### Breaking

- **`verify_block` now fails closed when an author key is supplied (D-1).**
  Previously a block with `signature is None` returned `True` from
  `verify_block(block, author_public_key)` — only the content hash was
  checked, so a signature-stripped block still "verified" as authored. New
  semantics: when `author_public_key` is supplied, the block MUST carry a
  primary signature that verifies against that key; an unsigned block does
  not verify. **Migration:** callers that relied on unsigned blocks passing
  an authored-verification call must either (a) sign the blocks, or (b) pass
  `author_public_key=None` to request an explicit structure-only check
  (content hash + co-signatures when a mapping is passed) — that path is
  unchanged. No transitional `DeprecationWarning` release: the fail-open
  behaviour was a security defect (the sibling of the `verify_chain`
  fail-open bug fixed earlier), and a warning-but-still-passing release
  would have preserved the vulnerability. Regression tests cover stripped
  signatures, never-signed blocks, structure-only mode, and co-signatures
  not compensating for a stripped primary.
- **Integers outside ±2^53 in canonicalized content now raise `ValueError`
  per RFC 8785 (previously produced RFC-violating output).** The old
  home-rolled canonicalizer serialized large ints via `str()`, emitting
  bytes that violate RFC 8785's number rules (so third-party JCS
  implementations could not reproduce our hashes). The new `rfc8785`-backed
  implementation raises `rfc8785.IntegerDomainError` (a `ValueError`
  subclass). **Migration:** use string timestamps (e.g. ISO 8601) or
  millisecond-precision integer timestamps; any integer with magnitude
  below 2^53 is unaffected.

### Added

- **Floats now canonicalize** per RFC 8785 / ECMAScript shortest round-trip
  serialization: `{"confidence": 0.7}` is now signable. Previously any float
  raised a hard `TypeError` (which bit the Witnessed-Prediction Form).
  End-to-end sign+verify regression added.
- **`synpareia.topology`** — experimental v0 (in-memory) topology layer:
  pairwise directional edges between DIDs. Public surface: `EdgePair`,
  `TopologyStore`, `shortest_path`, `path_familiarity`, `path_strength`,
  per-channel accumulators, the tag→channel-delta mapper, the contribution
  ledger (erasure support), and the anchored transitive reputation aggregate
  (`aggregate_reputation`, bounded-hop path discount, precision-weighted
  combine) with visibility-class bucketing. Production substrate (directory
  DB integration, witness hooks, MCP exposure) lands as separate work; treat
  this module's API as unstable until then. **No network read surface serves
  these aggregates anywhere today** — this is library code you can run on
  your own data, not a hosted reputation feed. One known design gap shipped
  as-is (tracked, pre-consumer): the transitive *familiarity* walk in
  `transitive_author_weights` is not yet visibility-filtered (only valence
  opinions are), so a served aggregate could leak the existence/strength of
  bilateral edges through reachability effects. Do **not** build a serving
  surface on this module until that is resolved (audit D-11; the resolution
  gates any consumer).

### Changed

- **Canonicalization is now backed by the `rfc8785` library** (Trail of
  Bits, Apache-2.0, py.typed) instead of the home-rolled implementation in
  `synpareia.hash` (D-8). `jcs_canonicalize` remains as a thin wrapper, so
  call sites don't churn. **Hash compatibility:** a hypothesis differential
  suite runs the old implementation (kept verbatim in the test module as the
  oracle) against the new one over the old code's accepted domain — output
  is byte-identical for str/int/bool/None/list/dict with safe-range ints and
  BMP keys, so every existing chain, seal, and signature verifies unchanged.
- **Supplementary-plane dict keys now sort in UTF-16 code-unit order** as
  RFC 8785 requires (previously code-point order — RFC drift). Only affects
  keys containing characters above U+FFFF. Consequence for pre-0.6.0
  artifacts: a signature or hash produced by the old implementation over
  content whose dict keys mix supplementary-plane characters will fail
  verification under 0.6.0 (fail-closed, never silently different) — if you
  hold such artifacts (none are known to exist in the ecosystem), re-sign
  under 0.6.0.

### Fixed

- **README quickstart repaired (D-7):** every code block now runs
  top-to-bottom in a clean venv.

### Notes

- New runtime dependency: `rfc8785>=0.1.4` (Apache-2.0).
- **Honesty note on witness identity binding (audit D-9):** the witness
  service does not verify the `requester_id` (or challenge `target_id`)
  strings sent with blind conclusions and liveness challenges — identity
  binding is the caller's self-asserted claim in v1, until Phase-2 anonymous
  credentials land. The `synpareia.witness.client` docstrings now say so
  explicitly. Existing behaviour is unchanged; this is a documentation
  truth-pass.

## [0.5.1] - 2026-05-06 — never published to PyPI; first ships in 0.6.0

Defence-in-depth tightening of `synpareia.profile.client` and `synpareia.auth.rfc9421` based on the three LOW pentest findings (PT-001/002/003) deferred from the 0.5.0 publish gate. Behaviour-preserving for callers who already pass canonical inputs; fail-fast for callers who don't. Patch release.

### Changed

- **`ProfileClient.publish` cross-checks identity bindings (PT-001).** Raises `ValueError` if `did` is not canonical, if `did` doesn't equal `"did:synpareia:" + sha256(public_key).hex()`, or if the embedded `id` field in `signed_bytes` (when JSON-parseable) disagrees with `did`. The server-side validator remains the real gate; the SDK now refuses to dispatch a request that's guaranteed to be rejected.
- **`ProfileClient.{publish, get_existence, get_history, get_well_known, delete_history_version, delete_profile}` validate the `did` argument (PT-002).** Each method checks `did` against `^did:synpareia:[0-9a-f]{64}$` before f-string-interpolating into the URL path. Eliminates the `../`-traversal class via the `did` parameter at the SDK boundary.
- **`sign_request` mints a 128-bit random nonce by default (PT-003).** When `nonce=None`, the wrapper now generates `secrets.token_hex(16)` rather than signing without a nonce. Replay defence is on-by-default rather than opt-in. Callers that need deterministic nonces (tests, content-addressed signatures) can still pass an explicit `nonce` argument. An explicit empty/whitespace `nonce` is rejected with `ValueError` rather than silently producing a signature that `verify_request(require_nonce=True)` will reject as missing.
- **`verify_request` adds `require_nonce: bool = True` (PT-003).** Default rejects signatures whose `Signature-Input` parameters omit `nonce` with a structured `missing_nonce` error code. The Phase 1d profile router already enforces nonce-tracking on top of `verify_request`; the new default propagates the same expectation to ad-hoc users. Set `False` only when the caller has its own replay defence.

### Notes

- No public-API removals; all changes are additive defaults or stricter validation on existing entry points. Downstream callers that already pass canonical DIDs and matching public keys are unaffected.
- Adversarial registry entries `ADV-063` / `ADV-064` / `ADV-065` track the regression tests for these findings.
- The `tag="synpareia"` signature label and JCS canonicalisation are unchanged.

## [0.5.0] - 2026-05-06

RFC 9421 HTTP Message Signatures + the `synpareia.profile` module for publishing and fetching agent cards on the directory. Phase 1a + Phase 1f of the funnel-implementation-roadmap.

### Added

- **`synpareia.auth.rfc9421`** — Ed25519 sign/verify wrapper over `http-message-signatures`. `sign_request(method, target_uri, body, private_key, keyid, ...)` returns the canonical `Signature-Input` / `Signature` / `Content-Digest` headers with `tag="synpareia"` for domain separation. `verify_request(...)` returns `(valid, [SignatureVerifyError])` with structured codes (`missing_signature` / `unknown_keyid` / `content_digest_mismatch` / `expired` / `signature_invalid` / `wrong_algorithm` / `malformed_signature`). Default-covered components are `("@method", "@target-uri", "content-digest")`. Header lookups are case-insensitive (Starlette / FastAPI lowercase inbound headers; the wrapper canonicalises them before the upstream library checks for `Signature-Input` etc.).
- **`synpareia.profile`** — consumer-side surface for the directory's `/api/v2/profiles` and `/agents/{did}/.well-known/agent-card.json` routes. Local helpers (no network):
  - `build_agent_card(profile, **fields) -> AgentCard` — assembles a card from a `synpareia.identity.Profile` plus optional A2A and synpareia-extension fields. Derives the DID from `profile.public_key` and refuses inconsistent Profile inputs (DID-binding enforcement).
  - `card_canonical_bytes(card) -> bytes` — JCS canonicalisation; the bytes operators sign and the directory verifies.
  - `sign_agent_card(card_bytes, private_key) -> bytes` — Ed25519 signature.
  - `verify_agent_card(card_bytes, signature, public_key) -> bool` — offline verification.
- **AgentCard wire shape** as plain frozen dataclasses (no pydantic dependency in the SDK; the directory validates on publish): `AgentCard`, `SynpareiaExtensions`, `FirstContactFee`, `PersistenceOptIn`, `WellKnownPublicationPolicy`, `A2ACapabilities`, `A2AAuthentication`. Same JSON wire shape as the main service's pydantic schema. `WellKnownPublicationPolicy()` is the explicit opt-out (empty list); omit the policy block entirely to get default visibility (`name`/`description`/`version`).
- **`ProfileClient` / `SyncProfileClient`** (`synpareia[profile]` extra; httpx-backed) — async + sync directory clients. Methods: `publish` (POST envelope + RFC 9421 sigauth), `get_existence` (fixed-shape view), `get_history` (cursor-paginated), `get_well_known` (A2A discovery surface), `delete_history_version` (sigauth'd tombstone), `delete_profile` (sigauth'd full delete), `request_witness_anchor` (hash-only timestamp seal — witness never sees the DID, the card content, or any operator identifier). Sigauth flows through `synpareia.auth.rfc9421.sign_request`.

### Notes

- **Pydantic-free SDK.** The dataclasses' `to_dict()` produces the same JSON the main-service pydantic `AgentCard` accepts on publish. Consumers don't need pydantic; the directory does its own validation.
- **Witness anchoring is hash-only by construction.** `ProfileClient.request_witness_anchor` sends only `SHA-256(signed_card_bytes)` to `/api/v1/seals/timestamp`. The hash-only contract is regression-tested.
- **Deps:** new transitive deps `http-message-signatures>=2.0` (Apache-2.0) for sigauth and `httpx>=0.27` (BSD-3-Clause; already a dep of the `witness` extra) for the network client. Both audited via `pip-audit` — no known vulnerabilities.

## [0.4.0] - 2026-05-05 — never published to PyPI; first shipped in 0.5.0

KEY_ROTATION block — track which Ed25519 key currently controls a DID over time.
Phase 0.2 of the funnel-implementation-roadmap; the last item closing out Phase 0.

### Added

- **`BlockType.KEY_ROTATION`** — new block type declaring a transition in the active controlling key for a DID.
- **`synpareia.policy.key_rotation`** module:
  - `KeyRotationPayload` dataclass — typed handle for the structured rotation payload (`did`, `old_key`, `new_key`, `rotated_at`).
  - `create_key_rotation_block(profile, *, new_public_key)` — mints a KEY_ROTATION block signed by the old private key. Rejects no-op rotations (new key identical to old) and wrong-length keys. Profile must hold the current private key.
  - `parse_key_rotation_payload(block) -> KeyRotationPayload | None` — decodes the payload and rejects malformed JSON, wrong `kind`, malformed base64, wrong key length, unparseable timestamps.
  - `verify_key_rotation_block(block, *, expected_old_key) -> (bool, errors)` — single-block validation; checks payload shape, old-key match, signature against expected_old_key, no-op rejection.
  - `resolve_did_key(chain, did, *, initial_key) -> bytes | None` — walks the chain forward from a known starting key, applies each KEY_ROTATION authored by the DID, returns the current controlling key. Returns `None` on any signature mismatch or payload break (fail-closed).
- All five names re-exported from the top-level `synpareia` namespace.

### Notes

- The synpareia DID is permanent — derived from the *original* public key (`did = "did:synpareia:" + sha256(original_pk).hex()`). KEY_ROTATION blocks track who *currently controls* signing rights for that DID; the DID itself doesn't change.
- v1 KEY_ROTATION blocks are signed only by the old key. The new key's first valid use after the rotation is implicit consent — no co-signature requirement. Callers wanting stronger acknowledgement can layer a BlockProposal envelope.
- **Key-loss is intentionally terminal under v1.** Without the old private key, no valid KEY_ROTATION block can be minted; there is no v1-defined recovery path. M-of-N social recovery, witness-attested re-attestation, etc. are out of scope. See `docs/explorations/chain-policy-primitive.md` §7 for the long-term recovery strategy.
- Per the roadmap's `simplicity-NC2` note: no key has actually been rotated pre-launch. KEY_ROTATION ships now to lock in the design surface and unblock Phase 1's signature-auth model under the rotation chain — but the lifecycle path doesn't actually run until post-launch. 24 unit tests cover the protocol; first real exercise will be a launch-week dojo scenario.

## [0.3.0] - 2026-04-30

Chain policy primitive, multi-party negotiation, threshold commitments, and witness ephemeral attestations. Two red-team passes with all CRITICAL/HIGH findings fixed. Pre-publish gate close-read (2026-04-30) added: `SyncWitnessClient` deprecation fix (E9), `AmendmentRules` serialization made path-collision-safe, `from_public_key` validates 32-byte input.

### Added

- **Chain policy primitive** — `synpareia.policy` module with `Policy`, `PolicyBuilder`, per-block rules, lifecycle state machine (PROPOSED → PENDING → ACTIVE → CONCLUDED), and template factories (`templates.cop`, `templates.sphere`, `templates.audit`, `templates.custom`). Every chain has a POLICY block at position 1 whose `content_hash` equals `chain.policy_hash`.
- **Lifecycle payloads** — `BlockType.ACCEPTANCE`, `BlockType.ACK`, `BlockType.AMENDMENT`, `BlockType.CONCLUSION` with JCS-canonical payload builders (`acceptance_bytes`, `ack_bytes`, `conclusion_bytes`) that bind `chain_id` to prevent cross-chain replay.
- **Block proposals** — `synpareia.proposal` module with `BlockProposal` dataclass, `start_proposal`, `sign_proposal`, `verify_proposal`, `assemble_block`. Multi-party co-signing with envelope-bound cosigner set.
- **Threshold commitments** — `synpareia.threshold` module with `xor_shares`, `random_shares`, `create_threshold_commitment`, `verify_threshold_commitment` realising n-of-n XOR assembly (S5 regime 2). Neither party can unilaterally open.
- **Witness ephemeral attestations** — `synpareia.witness.ephemeral` module with typed `LivenessRelayAttestation`, `VerifyAttestation`, `ArbitrationAttestation`, `RandomnessAttestation`, `QueryAttestation`, `FairExchangeAttestation` — offline-verifiable, stateless server side.
- `verify_chain_policy(chain, *, public_keys=None)` — standalone validator wired into `chain.verify()`.
- `verify_chain_structure(chain)` — opt-in structural-only check that skips signature verification.
- `verify_export_structure(export)` — opt-in structural-only export verification.

### Changed

- **Breaking:** `create_chain(owner)` → `create_chain(owner, *, policy=...)`. Use `templates.cop(owner)` for a single-signer chain-of-presence.
- **Breaking:** `verify_chain(chain)` now fails closed on signatures when `public_keys` is not provided. Use `verify_chain_structure(chain)` for the old structural-only behavior. (Phase D+ F1.)
- **Breaking:** `verify_export(export)` now fails closed on signatures when `public_keys` is not provided. Use `verify_export_structure(export)` for the old structural-only behavior.
- **Breaking:** `WitnessClient.timestamp_seal(block_hash)` and `WitnessClient.state_seal(chain_id, chain_head)` dropped the `requester_id` positional (carries over from 0.2.0 sparse-witness surgery — unreleased until now).
- **Breaking (semantic):** Sparse-witness construction — the public seal request paths (`/seals/timestamp`, `/seals/state`) no longer persist or attribute `requester_id`. A seal row now stores only `{hash, witness_signature, sealed_at}`. The attestation remains cryptographically sound; the witness simply no longer knows who asked. Callers that relied on the old behavior to recover provenance from seals must now track that mapping themselves. Ratifies Position 4 of `docs/explorations/counterparty-reputation-legal.md`.
- `_signing_envelope` now binds `metadata_hash` and `cosigners_hash` so post-signing tamper invalidates the primary signature.

### Fixed (2026-04-30 close-read pass)

- **E9 (HIGH):** `SyncWitnessClient` no longer uses deprecated `asyncio.get_event_loop()` (8 sites) — now uses `asyncio.run()`. Avoids `DeprecationWarning` on Python 3.12 and the `get_event_loop` removal in Python 3.14.
- **AmendmentRules serialization (MEDIUM):** an override whose path is literally `"default"` no longer collides with the rule's own `default` field on round-trip. Overrides are now nested under an `overrides` sub-key. Pre-0.3.0 flat shape still reads for backward compatibility (no migration needed).
- **`from_public_key` validation (LOW):** explicitly rejects non-32-byte input early rather than deferring failure to first signature-verify.

### Security

- Two red-team passes (Phase D+ and Phase F) with all CRITICAL/HIGH findings fixed and regression-tested:
  - **R1/ADV-033** (CRITICAL): `export_chain` / `_import_chain` round-trip `co_signatures` — strip-to-demote attack blocked.
  - **R2/ADV-034** (CRITICAL): lifecycle payloads bind `chain_id` — cross-chain replay blocked.
  - **R3/ADV-035** (HIGH): unsigned lifecycle-transition blocks unconditionally rejected.
  - **R4/ADV-036** (HIGH): `verify_chain_policy` forwards `cosigner_public_keys`.
  - **R5/ADV-037** (HIGH): `verify_export` fails closed on signatures.
  - **R7/ADV-039** (MEDIUM): `verify_chain_policy` enforces `SUPPORTED_POLICY_VERSIONS = {"1"}`.
  - **F1-F7** (Phase D+): envelope bindings for metadata and cosigners, `BlockProposal.__post_init__` identity check, threshold footgun rejections.
- 334 passing tests; `sdk/src/` fully mypy-clean (strict mode).

### Removed

- Dead `synpareia.signing.sign_block` helper (R8/ADV-040). Use `create_block` with JCS-canonical signing envelope via `block._signing_envelope`.

## [0.2.0] - 2026-04-14

Tier 4 — witness client, seal verification, offline attestations.

### Added

- **Seals** — `TimestampSeal`, `StateSeal` dataclasses with `.verify(witness_public_key) -> bool` for offline verification.
- **Witness client** — `WitnessClient` (async) and `SyncWitnessClient` (sync) with `timestamp_seal`, `state_seal`, request methods and blind-conclusion support.
- Fresh-agent scenarios in `tests/scenarios/` covering Tier 1-4 integration.

## [0.1.0] - 2026-04-12

Initial release. Tiers 1-3: core primitives for agent identity, attestation, and cross-chain references.

### Added

- **Identity** — Ed25519 keypair generation, DID derivation (`did:synpareia:<hash>`), profile serialization
- **Blocks** — Typed, hashable, signed atomic records with full/hash-only/revealed content modes
- **Chains** — Append-only, hash-linked sequences with position tracking and integrity verification
- **Anchors** — Cross-chain references (correspondence, receipt, bridge, branch) with independent verification
- **Commitments** — Commit-reveal scheme with length-prefixed payloads and constant-time verification
- **Hashing** — SHA-256 content hashing, JCS (RFC 8785) canonicalization
- **Signing** — Ed25519 block signing with JCS-canonicalized signing envelopes
- **Storage** — `MemoryStore` default backend, `ChainStore` protocol for custom backends
- **Export** — Portable chain export/import with standalone verification
- 13 standard block types: message, thought, reaction, edit, retraction, join, leave, system, commitment, anchor, seal, state, media

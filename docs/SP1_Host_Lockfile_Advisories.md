# SP1 host lockfile advisories (zkvm/host RustSec record)

**Status:** `ASSESSMENT_VALID` for successor designation `mldsa65-withdrawal-d2` (its own record; zkvm/host tree
`bc82cbeb`, the lockfile host revision `mldsa65-withdrawal-d1-h1` of designation `mldsa65-withdrawal-d1` recorded),
and, separately, `NOT_DEPENDENCY_SAFE`: 2 vulnerabilities and 2 unsound crates remain
locked, none with a release SP1 6.3.1 admits, and none accepted. The guest and relation-test lockfiles lock no
vulnerability. h1's assessment is history, replayed where it was true. d1's own host lockfile (zkvm/host tree `30f72596`)
and its assessment under the **owner decision (2026-10-16)** `HOST_LOCKFILE_REMEDIATION = DEFER_TO_NEXT_PROGRAM_REBUILD`
are kept below, unchanged, as the record of that lockfile.

> An advisory record establishes what was assessed and why. It does not make a vulnerable dependency non-vulnerable.
> This is not a security waiver: every finding below is still locked in `zkvm/host/Cargo.lock`, and nothing here
> patches, updates or suppresses anything.

Research prototype. Not audited. Testnet/local only. Do not use real funds.

## Successor designation `mldsa65-withdrawal-d2`

Where a successor designation holds `HEAD`, the assessment the checkout calls for is the successor's own
(`successorAssessmentProfile` in `scripts/lib/sp1-host-advisories.ts`), and everything below this section is the
first designation's history, replayed at the commits that held its subjects
(`docs/SP1_Implementation_Pin_Designation_Registry.md`, "History under a successor designation").

d2 is the program rebuilt with the guest's and the relation tests' dependency fixes, on the host lockfile host
revision h1 already recorded. Its record is
`evidence/zk/sp1-impl/successors/mldsa65-withdrawal-d2/host-lockfile-advisories.json`, derived from its own
observation beside it (cargo-audit 0.22.2, advisory-db `c5d0516f`, measured by `scripts/measure-rustsec-live.ts` on
d2's own lockfiles) and its own reviewed claims:

| Lockfile | Vulnerabilities | Warnings |
| --- | ---: | --- |
| `zkvm/host/Cargo.lock` | 2 | 2 unsound, 7 unmaintained |
| `zkvm/guest/Cargo.lock` | 0 | 1 unmaintained |
| `zkvm/relation-tests/Cargo.lock` | 0 | 1 unmaintained |
| `zkvm/evidence-validator/Cargo.lock` | 0 | none |

- It inherits nothing. The 2026-10-16 deferral was decided for d1's lockfile and h1's decision for h1's subject;
  neither is read. The record states `riskAcceptance: NONE`, `inherited: NOTHING` and `realProving: BLOCKED`, every
  finding's disposition is `OPEN_IN_SUCCESSOR_NOT_ACCEPTED`, and a record that says otherwise is refused
  (`RECORD_DECISION_REWRITTEN`).
- RUSTSEC-2026-0387 (crypto-bigint 0.5.5) is recorded `REACHABLE` with no precondition claimed absent, so it is
  derived `MUST_FIX_BEFORE_REAL_PROVING`. elliptic-curve 0.13.8 requires `crypto-bigint ^0.5` and every fixed release
  is 0.7.x: there is no compatible fix, and the finding blocks real proving for d2 as it did for h1.
- RUSTSEC-2026-0344 (ruzstd 0.8.3) and the two lru 0.12.5 unsoundness advisories keep the claims d1's assessment made,
  with their evidence re-measured in d2's observation; object 0.37.3 and sp1-prover 6.3.1 block their fixes.
- The guest's and the relation tests' findings of d1 (ctutils 0.4.2; serde_json 1.0.150; the yanked serde, der and
  pin-project-lite releases; anyhow) are gone from d2's lockfiles. A claim for one of them would be refused as a claim
  without a finding.
- The assessment reads d2's own proving-availability record (`OWNER_DOWNLOAD_REQUIRED`: no archive record of its own,
  no local copy, no exercise), never d1's.

`npm run validate:sp1-host-advisories` judges this record in place and replays d1's and h1's records at their commits.

## Host revision `mldsa65-withdrawal-d1-h1` (the first designation's host subject)

`zkvm/host/Cargo.lock` is no longer designation d1's own lockfile. It is the lockfile of host revision
`mldsa65-withdrawal-d1-h1` ([`docs/SP1_Implementation_Pin_Designation_Registry.md`](SP1_Implementation_Pin_Designation_Registry.md),
"Host revisions"): the guest, the SP1 pins and every other host file are d1's, the canonical procedure run from the
revised subject reproduced d1's ELF and `PROGRAM_VKEY` on two hosts, and d1 is still the latest designation. A
revision is another lockfile, so it has its own observation, its own claims and its own record. It inherits nothing
from d1's assessment: not the deferral, not a claim it does not list, not an acceptance.

| | |
|---|---|
| Record (generated, never hand-edited) | [`evidence/zk/sp1-impl/host-revisions/mldsa65-withdrawal-d1-h1/host-lockfile-advisories.json`](../evidence/zk/sp1-impl/host-revisions/mldsa65-withdrawal-d1-h1/host-lockfile-advisories.json) |
| Observation (measured) | [`evidence/zk/sp1-impl/host-revisions/mldsa65-withdrawal-d1-h1/host-advisories-developer-workstation.raw.json`](../evidence/zk/sp1-impl/host-revisions/mldsa65-withdrawal-d1-h1/host-advisories-developer-workstation.raw.json), made by [`scripts/measure-rustsec-live.ts`](../scripts/measure-rustsec-live.ts) (the original measurement script is pinned by sha256 in d1's observation and is left as it is) |
| The revision | [`evidence/zk/sp1/host-revisions/mldsa65-withdrawal-d1-h1.json`](../evidence/zk/sp1/host-revisions/mldsa65-withdrawal-d1-h1.json) |
| Claims (reviewed judgment) | [`scripts/lib/sp1-host-advisories.ts`](../scripts/lib/sp1-host-advisories.ts) (`HOST_REVISION_REVIEWS`; `assessmentProfileOf` selects the assessment the checkout calls for) |
| Checks | the same two: `npm run validate:sp1-host-advisories` (blocking, offline) and the networked RustSec job, each against the revision's record |

### What the revision fixed, and what remains

Measured with cargo-audit 0.22.2 against advisory-db `c5d0516f` (2026-12-19), `--no-yanked`, yanked status read from
the crates.io index:

| `zkvm/host/Cargo.lock` | Vulnerabilities | Unsound | Unmaintained | Yanked |
|---|---:|---:|---:|---:|
| d1's own (`d3d07d2f`) | 22 | 5 | 7 | 2 |
| host revision h1 (`61b0f5a2`) | 2 | 2 | 7 | 0 |

The revision took every release that SP1 6.3.1's own requirements admit. **11 findings** remain in the host lockfile:
2 vulnerabilities and 9 warnings (2 unsound, 7 unmaintained). None of them has a lockfile-only fix (`OPEN_AFTER_HOST_REVISION_NOT_ACCEPTED` for all 11).

| Bucket (host) | Findings |
|---|---:|
| `MUST_FIX_BEFORE_REAL_PROVING` | 1 |
| `SHOULD_FIX_BEFORE_PRODUCTION` | 0 |
| `NOT_REACHABLE_OR_UPSTREAM_ONLY` | 10 |

| Lockfile | Finding | Kind | Compiled | Reachability | Bucket | Fix |
|---|---|---|---|---|---|---|
| host | `RUSTSEC-2026-0387 crypto-bigint@0.5.5` | vulnerability | yes | REACHABLE | MUST_FIX_BEFORE_REAL_PROVING | blocked: elliptic-curve v0.13.8 requires crypto-bigint = "^0.5" |
| host | `RUSTSEC-2026-0344 ruzstd@0.8.3` | vulnerability | yes | PRECONDITION_ABSENT | NOT_REACHABLE_OR_UPSTREAM_ONLY | blocked: object v0.37.3 requires ruzstd = "^0.8.1" |
| host | `RUSTSEC-2026-0002 lru@0.12.5` | unsound | yes | PRECONDITION_ABSENT | NOT_REACHABLE_OR_UPSTREAM_ONLY | blocked: sp1-prover v6.3.1 requires lru = "^0.12.4" |
| host | `RUSTSEC-2026-0253 lru@0.12.5` | unsound | yes | PRECONDITION_ABSENT | NOT_REACHABLE_OR_UPSTREAM_ONLY | blocked: sp1-prover v6.3.1 requires lru = "^0.12.4" |
| host | `RUSTSEC-2021-0139 ansi_term@0.12.1` | unmaintained | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | no patched release |
| host | `RUSTSEC-2025-0141 bincode@1.3.3` | unmaintained | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | no patched release |
| host | `RUSTSEC-2026-0543 chrono@0.4.45` | unmaintained | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | no patched release |
| host | `RUSTSEC-2025-0119 number_prefix@0.4.0` | unmaintained | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | no patched release |
| host | `RUSTSEC-2024-0436 paste@1.0.15` | unmaintained | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | no patched release |
| host | `RUSTSEC-2026-0173 proc-macro-error2@2.0.1` | unmaintained | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | no patched release |
| host | `RUSTSEC-2025-0134 rustls-pemfile@2.2.0` | unmaintained | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | no patched release |
| guest | `RUSTSEC-2026-0385 ctutils@0.4.2` | vulnerability | yes | REACHABLE | MUST_FIX_BEFORE_REAL_PROVING | lockfile-only → 0.4.9 |
| guest | `RUSTSEC-2026-0649 serde_json@1.0.150` | vulnerability | **no** | NOT_COMPILED | NOT_REACHABLE_OR_UPSTREAM_ONLY | lockfile-only → 1.0.157 |
| guest | `RUSTSEC-2026-0650 serde_json@1.0.150` | vulnerability | **no** | NOT_COMPILED | NOT_REACHABLE_OR_UPSTREAM_ONLY | lockfile-only → 1.0.157 |
| guest | `RUSTSEC-2026-0659 serde_json@1.0.150` | vulnerability | **no** | NOT_COMPILED | NOT_REACHABLE_OR_UPSTREAM_ONLY | lockfile-only → 1.0.157 |
| guest | `RUSTSEC-2026-0190 anyhow@1.0.102` | unsound | **no** | NOT_COMPILED | NOT_REACHABLE_OR_UPSTREAM_ONLY | lockfile-only → 1.0.105 |
| guest | `yanked der@0.8.0` | yanked | yes | NO_KNOWN_DEFECT | SHOULD_FIX_BEFORE_PRODUCTION | lockfile-only → 0.8.3 |
| guest | `yanked pin-project-lite@0.2.17` | yanked | yes | NO_KNOWN_DEFECT | SHOULD_FIX_BEFORE_PRODUCTION | lockfile-only → 0.2.19 |
| guest | `yanked serde@1.0.229` | yanked | yes | NO_KNOWN_DEFECT | SHOULD_FIX_BEFORE_PRODUCTION | lockfile-only → 1.0.230 |
| guest | `yanked serde_core@1.0.229` | yanked | yes | NO_KNOWN_DEFECT | SHOULD_FIX_BEFORE_PRODUCTION | lockfile-only → 1.0.230, with serde (which pins it exactly) |
| guest | `yanked serde_derive@1.0.229` | yanked | yes | NO_KNOWN_DEFECT | SHOULD_FIX_BEFORE_PRODUCTION | lockfile-only → 1.0.230, with serde and serde_core |
| guest | `RUSTSEC-2025-0141 bincode@1.3.3` | unmaintained | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | no patched release |
| relation-tests | `RUSTSEC-2026-0385 ctutils@0.4.2` | vulnerability | yes | REACHABLE | NOT_REACHABLE_OR_UPSTREAM_ONLY | lockfile-only → 0.4.9 |
| relation-tests | `RUSTSEC-2026-0649 serde_json@1.0.150` | vulnerability | yes | REACHABLE | NOT_REACHABLE_OR_UPSTREAM_ONLY | lockfile-only → 1.0.157 |
| relation-tests | `RUSTSEC-2026-0650 serde_json@1.0.150` | vulnerability | yes | REACHABLE | NOT_REACHABLE_OR_UPSTREAM_ONLY | lockfile-only → 1.0.157 |
| relation-tests | `RUSTSEC-2026-0659 serde_json@1.0.150` | vulnerability | yes | REACHABLE | NOT_REACHABLE_OR_UPSTREAM_ONLY | lockfile-only → 1.0.157 |
| relation-tests | `RUSTSEC-2026-0190 anyhow@1.0.102` | unsound | **no** | NOT_COMPILED | NOT_REACHABLE_OR_UPSTREAM_ONLY | lockfile-only → 1.0.105 |
| relation-tests | `yanked der@0.8.0` | yanked | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | lockfile-only → 0.8.3 |
| relation-tests | `yanked serde@1.0.229` | yanked | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | lockfile-only → 1.0.230 |
| relation-tests | `yanked serde_core@1.0.229` | yanked | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | lockfile-only → 1.0.230, with serde (which pins it exactly) |
| relation-tests | `yanked serde_derive@1.0.229` | yanked | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | lockfile-only → 1.0.230, with serde and serde_core |
| relation-tests | `RUSTSEC-2025-0141 bincode@1.3.3` | unmaintained | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | no patched release |

### What this record claims, and what it does not

- **No acceptance.** The record's decision block says `riskAcceptance: NONE`. The revision is the owner's direction
  (SECURITY-09, 2026-12-19) to fix what can be fixed without a program rebuild; it takes effect when the owner merges
  it, and it replaces `DEFER_TO_NEXT_PROGRAM_REBUILD` for the host lockfile only. What remains is open, not deferred.
- **crypto-bigint 0.5.5 (RUSTSEC-2026-0387) is recorded as reachable.** It is compiled through elliptic-curve 0.13.8,
  which k256 and p256 use for sp1-curves' point decompression and sp1-core-executor's ecrecover hooks. The catalog
  holds no measured fact that the affected arithmetic never runs on a secret, so no absent precondition is claimed and
  the finding is `MUST_FIX_BEFORE_REAL_PROVING`. Nothing in this repository authorizes a real proving run; this
  finding is one more reason. A reviewed claim with measured evidence may reclassify it later, by the same rules as
  every other claim.
- **ruzstd 0.8.3 and lru 0.12.5 keep d1's claims**, because the evidence those claims rest on was measured again for
  the revised lockfile and still holds (the object, backtrace and sp1-prover sources are the same crates).
- **The guest is untouched, so its findings stay.** ctutils 0.4.2 (RUSTSEC-2026-0385) is compiled into the ELF and is
  recorded as reachable for the same reason as crypto-bigint; the fix (0.4.4 or later) changes the guest lockfile and
  therefore the program: it needs a successor designation. serde_json 1.0.150 (RUSTSEC-2026-0649, 0650, 0659) is in
  the guest lockfile but compiled into neither guest program. The native relation tests are kept at the guest's
  versions, so they carry the same four advisories; that harness is never shipped and is on no proving path.

### Upstream blockers, as measured

Each is cargo's own refusal of the lowest patched release that is not yanked (`cargo update --precise`, dry run),
recorded in the observation:

| Crate | Locked | Patched | Refused because |
|---|---|---|---|
| crypto-bigint | 0.5.5 | 0.7.9 or later (0.7.6 to 0.7.8 were yanked) | elliptic-curve 0.13.8 requires `crypto-bigint = "^0.5"`; k256 0.13.4 and p256 0.13.2 require that elliptic-curve; sp1-curves 6.3.1 requires `k256 = "^0.13.4"`, `p256 = "^0.13.2"` and `elliptic-curve = "^0.13.8"`, and sp1-sdk 6.3.1 requires `k256 = "^0.13.4"` |
| ruzstd | 0.8.3 | 0.9.1 | object 0.37.3 requires `ruzstd = "^0.8.1"`; sp1-core-executor 6.3.1 requires `object = "^0.37.3"` with its default compression feature |
| lru | 0.12.5 | 0.16.3 (RUSTSEC-2026-0002), 0.18.2 (RUSTSEC-2026-0253) | sp1-prover 6.3.1 requires `lru = "^0.12.4"` |

### No host-only fix remains at SP1 6.3.1 (SECURITY-10, measured 2026-12-19)

After the revision, the question was whether any of the 11 remaining host findings can still be fixed by the host
lockfile alone, with the guest, the ELF and the SP1 release unchanged. It cannot. The measurements below are graph and
audit experiments in disposable copies of `zkvm/` (cargo 1.96.0, cargo-audit 0.22.2, advisory-db `c5d0516f`, the
crates.io index of that day); none is committed evidence and none changed a lockfile in this repository.

| Resolution of `zkvm/host` | Vulnerabilities | Unsound | Unmaintained |
|---|---:|---:|---:|
| host revision h1, as committed (`61b0f5a2`) | 2 | 2 | 7 |
| every package outside the SP1 family updated to its latest compatible release (192 packages move; the 19 `sp1-*` and 28 `slop-*` crates stay at 6.3.1) | 2 | 2 | 7 |
| SP1 6.10.0 pins (`sp1-sdk`, `sp1-build`), then a full update | 2 | 0 | 6 |

The second row is the widest update that holds SP1 at 6.3.1, and it leaves the same eleven findings (chrono moves to
0.4.46, which RustSec reports the same way): each is held by a requirement of an SP1 6.3.1 crate or of a crate only
SP1 uses. The third row is another SP1 release, not a host-only change: it fixes lru (0.18.5), stops compiling ruzstd
and drops rustls-pemfile, keeps crypto-bigint 0.5.5 (RUSTSEC-2026-0387) and adds curve25519-dalek 4.1.3
(RUSTSEC-2026-0620). Two vulnerabilities before, two after.

`sp1-sdk = "=6.3.1"` pins only `sp1-sdk` itself: sp1-sdk requires its sibling crates by caret (`sp1-prover = "^6.3.1"`),
so a bare `cargo update` in `zkvm/host` moves 17 `sp1-*` and 28 `slop-*` crates to 6.10.0 under an sp1-sdk that stays
6.3.1. That mixed resolution is no SP1 release; it is not a remediation path, and the host lockfile is only ever
updated package by package (`cargo update -p <crate>`).

What holds each remaining finding, and what would release it (requirements as the crates.io index publishes them):

| Finding | Held by | Lifted by an SP1 release? | Required resolution |
|---|---|---|---|
| crypto-bigint 0.5.5, RUSTSEC-2026-0387 | elliptic-curve 0.13.8 (`crypto-bigint = "^0.5"`), through k256 0.13.4 and p256 0.13.2, required by sp1-curves (`^0.13`) and sp1-sdk | no: sp1-curves 6.10.0 still requires k256 `^0.13.4`, p256 `^0.13.2`, elliptic-curve `^0.13.8` | SP1 on k256/p256 0.14 (elliptic-curve 0.14 requires `crypto-bigint = "^0.7.5"` or later), or a patched crypto-bigint 0.5.x; neither exists (0.5.5 is the last 0.5 release) |
| ruzstd 0.8.3, RUSTSEC-2026-0344 | object 0.37.3 (`ruzstd = "^0.8.1"`, optional), enabled by sp1-core-executor 6.3.1 (`object = "^0.37.3"`, default features) | yes, 6.10.0: sp1-core-executor takes object with `default-features = false`, so ruzstd is not compiled | SP1 6.10.0, or object 0.40 or later (`ruzstd = "^0.9.0"`) admitted by sp1-core-executor; no 0.8.x carries the fix |
| lru 0.12.5, RUSTSEC-2026-0002 and RUSTSEC-2026-0253 | sp1-prover 6.3.1 (`lru = "^0.12.4"`; unchanged through 6.9.0) | yes, 6.10.0: sp1-prover requires `lru = "^0.18.5"` | SP1 6.10.0; no 0.12.x carries either fix |
| rustls-pemfile 2.2.0, unmaintained | tonic 0.12.3 (optional `rustls-pemfile = "^2.0"`), required by sp1-prover, sp1-prover-types and sp1-sdk (`tonic = "^0.12.3"`) | yes, 6.10.0: tonic `^0.14.6`, which no longer uses it | SP1 6.10.0 |
| number_prefix 0.4.0, unmaintained | indicatif 0.17.11, required by sp1-prover (`indicatif = "^0.17.8"`) | no (sp1-prover 6.10.0 unchanged) | sp1-prover on indicatif 0.18 (which uses unit-prefix) |
| ansi_term 0.12.1, unmaintained | tracing-forest 0.1.6, required by slop-utils (`tracing-forest = "^0.1.6"`) | no | slop-utils without tracing-forest's `ansi` feature, or a tracing-forest whose `ansi` feature drops ansi_term (0.3.1 still uses it) |
| bincode 1.3.3, unmaintained | sp1-core-executor, sp1-prover, sp1-primitives, sp1-sdk and others (`bincode = "^1.3.3"`) | no | SP1 on bincode 2 or later, a serialization change upstream |
| chrono 0.4.45, unmaintained (RUSTSEC-2026-0543) | sp1-build and sp1-prover-types (`chrono = "^0.4.38"`) | no | none exists: the advisory names no patched release, and 0.4.46 is reported the same way |
| paste 1.0.15, unmaintained | rrs-succinct 0.2.0, required by sp1-core-executor | no | rrs-succinct without paste; 0.2.0 is its latest release |
| proc-macro-error2 2.0.1, unmaintained | dynasm 3.2.1 (procedural macro), through dynasmrt 3.2.1, required by sp1-jit (`dynasmrt = "^3.2.0"`) | no (sp1-jit 6.10.0 unchanged) | sp1-jit on dynasmrt 5.1 (dynasm 5.1.0 no longer uses it) |

So three kinds of change remain, and only the first kind is ever a host revision:

- **Host-only, program identity unchanged:** none available today. When an upstream release changes that (a patched
  0.5.x crypto-bigint, for instance), the networked job reports it as `FIX_DRIFT` and a further host revision records
  it.
- **Needs a successor designation (a guest change):** ctutils 0.4.2 (RUSTSEC-2026-0385) and the guest's yanked
  releases. The fix is in the guest lockfile, so in the ELF.
- **Blocked upstream or behind an SP1 release decision:** everything in the table above. Another SP1 release is
  another procedure, another guest (`sp1-zkvm` is pinned with the host), another ELF and another `PROGRAM_VKEY`; it
  needs its own decision, and 6.10.0 would trade the ruzstd vulnerability for RUSTSEC-2026-0620.

## Designation d1's own host lockfile (before the revision)

Everything from here on is d1's assessment as it was made: the record, the observation and the claims are unchanged,
and it describes the lockfile of zkvm/host tree `30f72596`, which the revision above replaced. It is no longer the
checkout's lockfile; `npm run validate:sp1-host-advisories` now judges the revision's record, and d1's is replayed
from the commit that held it (`test/helpers/sp1HistoricalD1.ts`).

| | |
|---|---|
| Record (generated, never hand-edited) | [`evidence/zk/sp1-impl/host-lockfile-advisories.json`](../evidence/zk/sp1-impl/host-lockfile-advisories.json) |
| Observation (measured) | [`evidence/zk/sp1-impl/observations/host-advisories-developer-workstation.raw.json`](../evidence/zk/sp1-impl/observations/host-advisories-developer-workstation.raw.json) |
| Claims (reviewed judgment) | [`scripts/lib/sp1-host-advisories.ts`](../scripts/lib/sp1-host-advisories.ts) (`CLAIMS`, `ASSUMPTIONS`, `FEATURE_FACTS`, `SOURCE_FACTS`) |
| Blocking, offline check | `npm run validate:sp1-host-advisories` in CI's `Build, lint & test` |
| Reporting, networked check | [`.github/workflows/rustsec-audit.yml`](../.github/workflows/rustsec-audit.yml): weekly, and on PRs touching Rust manifests, lockfiles or this record; **not** a required check |

## What was found

`cargo audit` (0.22.2, advisory-db `4b587f00`, `--no-yanked`, with yanked status read from the crates.io index) reports
**24 findings** in `zkvm/host/Cargo.lock`: 14 vulnerabilities and 10 warnings (3 unsound, 1 yanked, 6 unmaintained).

| Bucket | Findings | Meaning |
|---|---:|---|
| `MUST_FIX_BEFORE_REAL_PROVING` | 0 | none is reachable on the frozen proving path |
| `SHOULD_FIX_BEFORE_PRODUCTION` | 10 | compiled, and fixable by a lockfile-only update or reachable only on a path the frozen configuration excludes; deferred to the next program rebuild |
| `NOT_REACHABLE_OR_UPSTREAM_ONLY` | 14 | not compiled, a precondition measured absent with no compatible fix, or unmaintained (no fix exists) |

| Finding | Kind | Compiled | Reachability | Bucket | Fix |
|---|---|---|---|---|---|
| `RUSTSEC-2026-0204 crossbeam-epoch@0.9.18` | vulnerability | yes | PRECONDITION_ABSENT | SHOULD_FIX_BEFORE_PRODUCTION | lockfile-only → 0.9.21 |
| `RUSTSEC-2026-0258 h2@0.4.14` | vulnerability | yes | PRECONDITION_ABSENT | SHOULD_FIX_BEFORE_PRODUCTION | lockfile-only → 0.4.20 |
| `RUSTSEC-2026-0185 quinn-proto@0.11.14` | vulnerability | **no** | NOT_COMPILED | NOT_REACHABLE_OR_UPSTREAM_ONLY | lockfile-only → 0.11.19 |
| `RUSTSEC-2026-0338 quinn-proto@0.11.14` | vulnerability | **no** | NOT_COMPILED | NOT_REACHABLE_OR_UPSTREAM_ONLY | lockfile-only → 0.11.19 |
| `RUSTSEC-2026-0339 quinn-proto@0.11.14` | vulnerability | **no** | NOT_COMPILED | NOT_REACHABLE_OR_UPSTREAM_ONLY | lockfile-only → 0.11.19 |
| `RUSTSEC-2026-0340 quinn-proto@0.11.14` | vulnerability | **no** | NOT_COMPILED | NOT_REACHABLE_OR_UPSTREAM_ONLY | lockfile-only → 0.11.19 |
| `RUSTSEC-2026-0342 quinn-proto@0.11.14` | vulnerability | **no** | NOT_COMPILED | NOT_REACHABLE_OR_UPSTREAM_ONLY | lockfile-only → 0.11.19 |
| `RUSTSEC-2026-0285 rustls@0.23.40` | vulnerability | yes | CONDITIONAL | SHOULD_FIX_BEFORE_PRODUCTION | lockfile-only → 0.23.46 |
| `RUSTSEC-2026-0346 rustls@0.23.40` | vulnerability | yes | PRECONDITION_ABSENT | SHOULD_FIX_BEFORE_PRODUCTION | lockfile-only → 0.23.46 |
| `RUSTSEC-2026-0348 rustls@0.23.40` | vulnerability | yes | PRECONDITION_ABSENT | SHOULD_FIX_BEFORE_PRODUCTION | lockfile-only → 0.23.46 |
| `RUSTSEC-2026-0349 rustls@0.23.40` | vulnerability | yes | PRECONDITION_ABSENT | SHOULD_FIX_BEFORE_PRODUCTION | lockfile-only → 0.23.46 |
| `RUSTSEC-2026-0382 rustls-webpki@0.103.13` | vulnerability | yes | CONDITIONAL | SHOULD_FIX_BEFORE_PRODUCTION | lockfile-only → 0.103.16 |
| `RUSTSEC-2026-0344 ruzstd@0.8.3` | vulnerability | yes | PRECONDITION_ABSENT | NOT_REACHABLE_OR_UPSTREAM_ONLY | upstream-blocked (object v0.37.3 requires ruzstd = "^0.8.1") |
| `RUSTSEC-2026-0381 webpki-roots@1.0.7` | vulnerability | yes | CONDITIONAL | SHOULD_FIX_BEFORE_PRODUCTION | lockfile-only → 1.0.10 |
| `RUSTSEC-2026-0002 lru@0.12.5` | unsound | yes | PRECONDITION_ABSENT | NOT_REACHABLE_OR_UPSTREAM_ONLY | upstream-blocked (sp1-prover v6.3.1 requires lru = "^0.12.4") |
| `RUSTSEC-2026-0253 lru@0.12.5` | unsound | yes | PRECONDITION_ABSENT | NOT_REACHABLE_OR_UPSTREAM_ONLY | upstream-blocked (sp1-prover v6.3.1 requires lru = "^0.12.4") |
| `RUSTSEC-2026-0186 memmap2@0.9.10` | unsound | yes | PRECONDITION_ABSENT | SHOULD_FIX_BEFORE_PRODUCTION | lockfile-only → 0.9.11 |
| `yanked spin@0.9.8` | yanked | yes | NO_KNOWN_DEFECT | SHOULD_FIX_BEFORE_PRODUCTION | lockfile-only → 0.9.9 |
| `RUSTSEC-2021-0139 ansi_term@0.12.1` | unmaintained | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | no patched release |
| `RUSTSEC-2025-0141 bincode@1.3.3` | unmaintained | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | no patched release |
| `RUSTSEC-2025-0119 number_prefix@0.4.0` | unmaintained | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | no patched release |
| `RUSTSEC-2024-0436 paste@1.0.15` | unmaintained | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | no patched release |
| `RUSTSEC-2026-0173 proc-macro-error2@2.0.1` | unmaintained | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | no patched release |
| `RUSTSEC-2025-0134 rustls-pemfile@2.2.0` | unmaintained | yes | NO_KNOWN_DEFECT | NOT_REACHABLE_OR_UPSTREAM_ONLY | no patched release |

The record carries, per finding, the advisory as RustSec states it, the dependency edge (direct dependents, the first
path to `mldsa65-host`, whether it is a proc-macro), the exploit precondition, WalletWall's rationale, the evidence ids
it rests on, the measured fix facts and the disposition (`DEFERRED_TO_NEXT_PROGRAM_REBUILD` for all 24).

## A lockfile is not the build graph

`cargo audit` audits every package in `Cargo.lock`. Cargo records a package there when any feature combination could
need it, including an optional crate that a weak dependency feature names (`dep?/feature`) while nothing enables it.
reqwest's rustls feature names `quinn?/ring`; reqwest's `http3` feature, the only one that enables quinn, is off; so
`quinn-proto` (5 advisories) is locked but compiled for no target: `cargo tree --target all -e normal,build,dev -i
quinn-proto@0.11.14` prints nothing. The observation records that output for every finding, and `compiled` is read from
it, never typed.

## Why the compiled findings are not reachable today

Each `PRECONDITION_ABSENT` or `CONDITIONAL` claim names the evidence it rests on, and supports nothing unless every
item holds. Evidence is of three kinds:

- **Assumptions** over this repository's bytes, re-evaluated on every check: the host manifest's exact shape; sp1-sdk
  `=6.3.1` with features `["blocking"]` only (no `network`, `cuda` or `native-gnark`); no network-only, `aws-lc`,
  `brotli` or `sp1-cuda` crate in the lockfile; backtrace locked without ruzstd; `src/main.rs` proving only with
  `.groth16()`; proving availability either `OWNER_DOWNLOAD_REQUIRED` with no WalletWall archive record and no local
  copy, or (SP1-PA2B) `ARCHIVED_VERIFIED_UNEXERCISED` with exactly the one accepted archive record, or
  `SELF_HOSTED_PATH_EXERCISED` (SP1-PA3A's derivation, SP1-PA3B's evidence) with that archive record and
  proof-exercise records each derived from a run through the archive-only gate, every one on disk accepted and named
  by the availability record as an accepted exercise and a witness, and no other (SP1-PA3D0: SP1-PA3B's v1, and a v2
  beside it), never an unverified local copy where SP1 reads, and in every state the
  self-hosted path archive-only and exercised only as the committed proof-exercise records say.
- **Feature facts** from `cargo tree -e features`: sp1-sdk without `network`; reqwest without `http2`/`http3`; rustls
  without `brotli` and with the ring provider only; backtrace without `ruzstd`.
- **Source facts** from the pinned crates' own bytes, each read from the `.crate` whose sha256 is the lockfile
  checksum, over a declared file set (a fact over zero files proves nothing), and required to cover every locked
  dependent of the crate it is about.

What they establish, in short:

- **h2**: no HTTP/2 connection is ever made. reqwest is HTTP/1.1-only, and no tonic transport is constructed: sp1-prover
  uses tonic for error types and in-process worker channels, and sp1-sdk's gRPC client is in its `network` module,
  which is not compiled.
- **rustls (0285)**: CONDITIONAL. rustls runs only inside SP1's own circuit download (`install_circuit_artifacts`, at the
  Groth16/PLONK wrap stage, when the v6.1.0 circuit directory is absent). The frozen proving configuration installs the
  circuit from a hash-verified WalletWall archive first, so that download never runs; until that archive path exists
  no proving run is authorized. **Before any real proving run, the archive-only install (step 2) must be in place.**
- **rustls (0346, 0348, 0349)**: no custom session store anywhere rustls is configured; no brotli; ring offers only
  X25519/P-256/P-384, so there is no hybrid post-quantum group to downgrade from.
- **webpki-roots (0381) and rustls-webpki (0382)**: CONDITIONAL, on the same download as rustls 0285. They are one
  incident (CVE-2026-111943): the private keys of distrusted emSign intermediates are public, webpki-roots 1.0.7 still
  bundles the root they chain to (`emSign ECC Root CA - G3`), and rustls-webpki 0.103.13 does not refuse their keys, so
  whoever holds such a key and can intercept a connection can impersonate its server. Both act only while rustls checks
  a certificate in a handshake: rustls validates certificate paths only in its verifiers, and the bundled roots enter a
  client configuration only through reqwest, whose only dependent is sp1-prover, whose one HTTP client is the circuit
  download. That download (sp1-prover 6.3.1, `src/build.rs`) fetches the circuit tarball with no checksum and extracts
  it with `tar -Pxzf`, which keeps absolute and `..` member names, so on it a forged certificate could hand the prover
  a tarball of the attacker's choosing: substituted circuit artifacts, or files written anywhere the prover's user can
  write. One more reason the archive-only install, which never lets that download run, comes before any proving run.
- **ruzstd**: its decoder is reached only through object's section decompression, which neither dependent of object
  calls (sp1-core-executor only writes ELF dumps; backtrace decompresses debug sections itself, its zstd path off).
- **lru**: sp1-prover never calls `iter_mut`, `pop`, or `catch_unwind`, and its cache keys have no `Drop`.
- **memmap2**: no dependent calls `advise_range`/`flush_range`/`flush_async_range`.
- **crossbeam-epoch**: no crate that can name `Atomic`/`Shared` formats one as a pointer.

The buckets are derived by one rule (`bucketOf`), never typed: a vulnerability or unsoundness `REACHABLE` on the frozen
proving path is MUST_FIX; a compiled finding that is `CONDITIONAL`, or a vulnerability, unsoundness or yanked release
with a lockfile-only fix, is SHOULD_FIX; everything else is NOT_REACHABLE_OR_UPSTREAM_ONLY.

## Why d1 is unchanged, and why the refresh waits

Any change to `zkvm/host/Cargo.lock` moves `HEAD:zkvm/host` away from d1's subject, which the designation tripwire
refuses: it needs a successor designation. A host-only change leaves the guest, its lockfile and the SP1 pins as they
are, so the ELF, the vkey and the identity stay d1's, and a successor whose identity equals an earlier one is refused
(the alias rule). There is no admissible designation for a host-only refresh, so the owner deferred it to the next
actual program rebuild, which changes the program identity anyway. Until then, the ten SHOULD_FIX findings stay
locked, none reachable on the frozen proving path.

## Two checks, two verdicts

- `npm run validate:sp1-host-advisories` (blocking, offline: no network, no cargo) passes on `ASSESSMENT_VALID` alone
  and prints the dependency status beside it. It fails with `REASSESSMENT_REQUIRED` when the subject or its evidence
  moved, and `RECORD_INVALID` when the record or the catalog is wrong as it stands.
- `.github/workflows/rustsec-audit.yml` (reporting, networked) re-measures all four lockfiles with the pinned
  cargo-audit against a fresh advisory-db checkout, and reconciles by exact advisory id, kind, crate, version and
  lockfile: exit 1 `SECURITY_DRIFT` (new or changed advisory, another version or lockfile, a changed graph, feature,
  source or fix fact), exit 2 `RECORD_CLEANUP_REQUIRED` (a recorded finding RustSec no longer reports), exit 3
  `AUDIT_UNAVAILABLE` (no usable measurement: the vulnerability inventory itself is unmeasured and nothing was
  reconciled; never read as clean), exit 4 `FIX_MEASUREMENT_INCOMPLETE` (the inventory was measured and every recorded
  finding reconciled with no drift, but Cargo could not measure whether a fix exists for the findings it names: a
  yanked candidate, or a yanked release a dependent pins exactly). The two are different facts and are never reported
  as one; neither is a `MATCH`, and the report states in so many words whether the inventory was measured and how many
  fix measurements are missing. Confirmed drift still exits 1 with each unmeasured fix listed beside it. A failed fetch
  step is infrastructure, not a finding.
  It is not a required check, so a RustSec, GitHub or crates.io outage never blocks an unrelated merge.
  For host revision `mldsa65-withdrawal-d1-h1` it reports `MATCH`: all 32 recorded findings matched and every fix
  measured. Until SECURITY-10 it reported `FIX_MEASUREMENT_INCOMPLETE` for five of them, and both causes were the
  collector's, not Cargo's limits. A precise probe aimed at the lower bound of RustSec's patched range, and for
  crypto-bigint that release (0.7.6) is yanked; the collector now reads the patched releases from the index and aims
  at the lowest one that is not yanked (0.7.9), which Cargo refuses cleanly on elliptic-curve's requirement. And a
  yanked serde_core and serde_derive, which Cargo will not update alone because serde pins them exactly, are measured
  through serde's own dry-run update, which moves the three together. A probe through a yanked candidate, or a pinned
  yanked release whose dependent's probe does not show it moving, is still `FIX_MEASUREMENT_INCOMPLETE`.

## Companion lockfiles

| Lockfile | Role | Findings |
|---|---|---|
| `zkvm/guest/Cargo.lock` | designated (d1's guest lockfile) | 0 vulnerabilities; `anyhow@1.0.102` unsound but not compiled; `der@0.8.0` yanked and compiled into the ELF (SHOULD_FIX, lockfile-only → 0.8.2, deferred with the program); `bincode@1.3.3` unmaintained |
| `zkvm/relation-tests/Cargo.lock` | CI test harness, never shipped | the same three warnings; never in a before-production bucket |
| `zkvm/evidence-validator/Cargo.lock` | offline tooling | clean |

"Clean" here means: no RustSec vulnerability, and no warning beyond the recorded ones. A changed companion lockfile is
the networked check's to judge; the offline check refuses only a recorded finding whose version is no longer locked.

## When today's assessment stops being valid

- zkvm/host's tree changes at HEAD or on disk (`Cargo.toml`, `Cargo.lock`, `build.rs`, `src/main.rs`), including a
  dependabot bump;
- a designation succeeds d1, or d1's bytes change (designations are immutable: supersede, never rewrite);
- an assumption stops holding: a new dependency, table or sp1-sdk feature; a network-only, aws-lc, brotli or cuda crate;
  another proof kind or prover in `src/main.rs`;
- proving availability changes (an archive, a local copy, an exercised self-hosted path);
- the networked check reports drift;
- the measurement script, the evidence catalog or the claims change.

## At the next program rebuild

1. Apply the compatible refresh (`remediation.compatibleRefresh`: crossbeam-epoch, h2, quinn-proto, rustls,
   rustls-webpki, webpki-roots, memmap2, spin) and any newer patched releases, and the guest's `der` update.
2. Re-audit every lockfile and re-measure this record's observation with the pinned cargo-audit.
3. Publish a successor designation for the rebuilt program.
4. Run the canonical two-host rebuild.
5. Re-measure the ELF and `PROGRAM_VKEY` outside the build and compare them.
6. Re-measure proving availability for the new lockfile and circuit.

The upstream-only findings (ruzstd, lru, the six unmaintained crates) remain until SP1 releases with newer
requirements; an SP1 upgrade is a new procedure and needs its own decision.

## Measurements

The lockfile has not changed since the first measurement; RustSec has. Each row is one observation, made by the
measurement script and then assessed, never typed.

| Measured | Advisory-db | Why | Host findings | Buckets (must / should / not) |
|---|---|---|---:|---|
| 2026-10-17 | `64f92cdc` | the first record (PR #220) | 22 | 0 / 8 / 14 |
| 2026-10-21 | `4b587f00` | the networked check reported `SECURITY_DRIFT`: RUSTSEC-2026-0381 and RUSTSEC-2026-0382 were published after the first measurement | 24 | 0 / 10 / 14 |

The owner's deferral was decided for no MUST_FIX finding, and that premise still holds; the two new findings join the
deferred SHOULD_FIX set under the same decision.

## Reproduce

```bash
npm run validate:sp1-host-advisories                    # offline
npx hardhat test mocha test/Sp1HostAdvisories.test.ts test/RustsecDrift.test.ts test/RustsecAuditWorkflow.test.ts
# re-measure (network: a clean advisory-db checkout, the crates.io index, cargo's index; nothing is written to zkvm/)
git clone --depth 1 https://github.com/rustsec/advisory-db.git /tmp/advisory-db
npm run sp1:measure-host-advisories -- --db /tmp/advisory-db
npm run sp1:host-advisories                             # regenerate the record from the new observation
npm run sp1:rustsec-drift -- --live <observation.json>  # reconcile a measurement with the committed record
```

## Limits

- Source facts are reviewed patterns over pinned sources: a reading of call sites, not a proof about every possible
  execution. They are re-measured by the networked check on every run.
- `compiled` uses `--target all`: compiled for some target, an over-approximation.
- The reachability judgments are WalletWall's; the advisories, their ranges and the yanked flags are upstream data as of
  the measurement.
- Nothing here vouches for SP1's soundness, the circuit artifacts' integrity (the archive-only install verifies those
  by hash) or proving availability.

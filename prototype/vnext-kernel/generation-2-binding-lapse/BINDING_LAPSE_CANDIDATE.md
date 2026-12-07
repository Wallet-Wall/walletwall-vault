# Generation-2 binding lapse: the record

> # EXPERIMENTAL · NOT AUDITED · NOT PRODUCTION · NO DEPLOYMENT · NOT ADMITTED
>
> This record describes one successor **candidate** and the evidence gathered on it. It is not an admission, it
> changes no verdict, and nothing was deployed. The asset in every test is a local mock. The repository's
> real-funds warnings are unchanged.

```text
GEN2_ADMISSION_BLOCKED            (unchanged: ../GEN2_ADMISSION.md)
PRODUCTION_BASE_USDC = NOT_ADMITTED
MAINNET_REAL_FUNDS = NOT_APPROVED
```

## 1. What this is

[`../GEN2_ADMISSION.md`](../GEN2_ADMISSION.md) leaves the Generation-2 candidate blocked on four decisions. One of
them, **OD-BINDING-LIFETIME**, holds three rows at FAIL on the candidate:

| Row | Tier | The registered statement | Measured on the candidate |
| --- | --- | --- | --- |
| K-12-VETO | T0 | A pending binding vetoes spending, rotation, recovery, containment and rebinding, so it carries a bound that lifts with no principal acting | No binding has a deadline, and nothing ever lifts one |
| K-13 | T0 | Egress is permissionless with no discretion: recipient from the binding, disposition full balance, entries independent, retry perpetual, an unsolicited or hostile asset vetoes nothing | An issuer blocklist of the bound destination traps the admitted asset |
| K-RETIRE | T1 | No minor principal can force the irreversible terminal state: it is reached by a completed migration or by the binding's own conjunction | `retire()` is permissionless after the delay, with no migration completed |

That record sets out two options and recommends **(B) Build**: a self-lifting lapse, in its own lane, on new bytes,
with the admission suite re-run on them. **This tree is the first half of (B): the build. The re-run is not done**, and
section 8 says exactly what was and was not run.

## 2. The lifecycle

A binding is in force on the half-open window `[boundAt, boundAt + BIND_DELAY + BIND_EXPIRY)`: 21 days with this
prototype's constants. It vetoes from `boundAt`. `egress` and `retire` open at `boundAt + BIND_DELAY`, day 7.

| From | To | What causes it | Who |
| --- | --- | --- | --- |
| NORMAL or CONTAINED | MIGRATION_ONLY, pending | `bindMigration` | The guardian quorum **and** the credential's floor, as on the candidate |
| pending | executable | The clock reaches `boundAt + BIND_DELAY` | Nobody |
| executable | executable | `egress` moves one holding's whole balance to the bound destination. It writes no state | Anybody. The destination and the window were fixed by the binding, and the amount is the full balance by rule |
| executable | RETIRED | `retire` | The guardian quorum **and** the credential's floor again, signing over this binding's destination, code hash and `boundAt` |
| pending or executable | NORMAL (lapsed) | The clock reaches `boundAt + BIND_DELAY + BIND_EXPIRY` and nobody retired | Nobody |
| lapsed | MIGRATION_ONLY, pending | A fresh `bindMigration`: new signatures over the next migration nonce | The guardian quorum **and** the credential's floor |

The lapse is a fact of the state interpretation, the idiom this kernel already uses for containment expiry
(`_effectiveState`) and recovery expiry (`_recoveryIsLive`). One predicate decides every question about a binding:

```solidity
function _bindingLive() internal view returns (bool) {
    return migration.bound && (safeState == SafeState.RETIRED || block.timestamp < migration.boundAt + BIND_DELAY + BIND_EXPIRY);
}
```

A lapsed binding leaves stale bytes: `migration().bound` still reads `true` and `safeState()` still reads
`MIGRATION_ONLY`. They carry no authority and block nothing, `effectiveSafeState()` reads `NORMAL`, and the next binding
overwrites them. **There is no cleanup call**, because none is needed and one would be an authority.

## 3. The declared delta

Enforced in `test/Gen2BindingLapseDerivation.test.ts`, which applies these edits to the candidate's executable
statements and requires the successor's to be the result exactly. Comments are not compared.

1. The contract's name, and the candidate's plane interface imported by path instead of copied.
2. `BIND_EXPIRY = 14 days`, and three constructor assertions (section 4).
3. `_effectiveState` reads `NORMAL` for a stored `MIGRATION_ONLY` whose binding is not live, and `_bindingLive` is added.
4. `bindMigration` refuses a **live** binding instead of any binding, and publishes the **effective** previous state,
   before it writes the binding.
5. `egress` refuses once the binding is not live. Nothing else in it changes: it writes no state, as on the candidate.
6. `retire()`, permissionless, is replaced by `retire(QuorumProof, nonce, deadline, ecdsaSig)`, and its action tag
   `RETIRE_MIGRATION` is added.

| | Candidate | Successor |
| --- | --- | --- |
| Runtime bytes | 18,914 | 19,601 (+687) |
| Headroom to `TARGET_KERNEL_CEILING` (21,976) | 3,062 | 2,375 |
| Headroom above the internal stop line | 2,462 | 1,775 |
| Selectors | `retire()` | `retire((address[],bool[],uint256[],bytes[]),uint256,uint64,bytes)` and `BIND_EXPIRY()`; every other selector identical |
| Errors and events | | identical |
| Storage layout | | identical, slot for slot: the lapse adds no state |

Nearly all of the 687 bytes are the signed `retire`. The earlier draft described in section 6, which had none, measured
89 in all. Gas was **not** measured on the successor.

## 4. The lifetime, and why it is that

`BIND_EXPIRY` is **set by analogy, not invented**. The architecture already fixes one lifetime for an approved, delayed
authority that anyone may then execute: a recovery request, which `initiateRecovery` makes executable on
`[initiated + RECOVERY_DELAY, initiated + RECOVERY_DELAY + RECOVERY_EXPIRY)`. A binding is the same kind of object, so it
is built the same way and gets the same window: `BIND_EXPIRY` is measured from the end of `BIND_DELAY`, and equals
`RECOVERY_EXPIRY`. The constructor pins three relations, so a constants change that breaks one makes the kernel
undeployable instead of silently unsound:

| Relation | Why |
| --- | --- |
| `BIND_EXPIRY > 0` | The lapse must come after the earliest legal egress, or no binding could ever execute |
| `BIND_EXPIRY == RECOVERY_EXPIRY` | The analogy above |
| `BIND_DELAY + BIND_EXPIRY >= CONTAINMENT_MAX` | A binding may replace a containment. The lapse returns the vault to NORMAL, so it must not come before that episode would have ended by itself (`I-MIGRATION-CLOCK-NEUTRAL`) |

`BIND_DELAY >= RECOVERY_DELAY` (`I-MIGRATION-SUBORDINATE-TO-RECOVERY`) is the candidate's. It is tested here and not
asserted in the constructor, as on the candidate.

**Whether the analogy is the right one is a decision this record does not make.** It bounds a binding's veto at 21 days.
A shorter window would lift a stuck binding sooner and leave less time to execute and retire an honest one. Like every
constant in this prototype the value is illustrative: production constants are an open decision
(`../GEN2_ADMISSION.md` 10.4), and a build with different constants is a different identity.

## 5. What was required, and where it is shown

The suites are `L` = `test/Gen2BindingLapse.test.ts`, `M` = `generation-2-binding-lapse/test/Gen2BindingLapseMutants.test.ts`,
`C` = `generation-2-binding-lapse/test/Gen2BindingLapseCampaign.test.ts`, `A` = `test/Gen2BindingLapseAuthority.test.ts`,
`D` = `test/Gen2BindingLapseDerivation.test.ts`.

| Requirement | Shown by |
| --- | --- |
| The lapse is a function of committed state, two protocol constants and the block's timestamp, and of nothing else | `D`: the predicate is the only reader of the flag; `C`: the model predicts every outcome from its own clock |
| The lapse is automatic: no call precedes it | `L`: a spend mined at exactly the lapse second settles, and one second earlier it is refused; `M-LAPSE-1`, `M-LAPSE-3` |
| No cleanup is needed to regain spending, rotation, verifier and policy governance, the guardians' roster, recovery from initiation to execution, both cancellations, containment, or a fresh binding | `L`: ten lapsed-vault tests over stale storage; `M-LAPSE-3R`, `M-LAPSE-3C`, `M-LAPSE-6`, `M-LAPSE-6D` |
| Egress is legal one second before the lapse, and refused at the lapse and after it | `L`: three tests, each mined at the named second; `M-LAPSE-2`, `M-LAPSE-EDGE`; `C`: 145 steps scheduled at those three seconds |
| A fresh binding is a whole new authorization | `L`: the lapsed binding's own calldata is refused `BadNonce`, a fresh one binds another destination and only that one is paid; `M-LAPSE-4` |
| No nonce moves backwards | `L`: all four domains read before the binding, after the lapse and after rebinding; `M-LAPSE-7`; `C`: the spend and migration nonces checked after every step |
| The destination controls nothing about the window | `L`: lifting the issuer's block revives nothing; `M-LAPSE-8`; `A`: no decision keys on the caller |
| A stranger controls nothing about the window, and nothing a stranger does is permanent | `L`: native value, an unsolicited token, the whole admitted balance and one unit of admitted dust each leave the binding to lapse on schedule; `M-LAPSE-5`, `M-DUST`; `C`: `boundAt` and the stored state checked after every step |
| A vault whose destination goes bad after a valid binding is released at the lapse | `L`: issuer block, code changed, native value refused, a transfer that returns true and moves nothing |
| The terminal state takes the binding's own conjunction, after the delay, over this binding, and consumes a nonce | `L`: eight tests; `M-RETIRE-1` to `M-RETIRE-9`, with one mutant per field of the retirement's digest (`-5`, `-5D`, `-5H`, `-5G`); `A`: the checker observes quorum and floor on `retire` with no manifest to lean on |
| No new principal along the routes the authority checker traces | `A`: no caller-keyed decision, no new address-holding storage, and the only new external calls are the signature checks of the signed `retire` |

## 6. Choices made here, and what each costs

**Permanence is a signed decision, never inferred from a movement.** An earlier draft of this successor retired the
vault on the first observed movement of the admitted asset, and removed `retire()` altogether. An independent review of
that draft found that one unit of the admitted asset is enough to cause such a movement: the destination, or a stranger,
could send it to an empty vault, take it back by `egress`, and so make a binding permanent that its makers meant to let
lapse. `M-DUST` reintroduces that rule and is killed. The successor instead does what architecture section 22 D2 says:
RETIRE takes "the same conjunction, after `bindDelay`", because it is "irreversible; needs the same bar as binding".

What that costs, stated:

- **687 bytes**, against 89 for that earlier draft. A third design, a kernel that never retires at all, would be
  smaller still and would have the smallest signing surface. It was not built or measured. It gives up the terminal
  state: after a migration the old credential and the old guardians would keep their authority over whatever arrives
  at the old address later.
- **A second signing by the same principals.** A migration whose makers never retire still moves everything it can
  inside the window. It then lapses, and the emptied vault is a live vault again under its old authority.
- **Egress to a destination is perpetual only from RETIRED.** A holding that could not move inside the window, for
  example native value the destination refuses, is not stranded behind a completed migration as on the candidate. It is
  the vault's again at the lapse, and leaves by a fresh binding. `I-EGRESS-RETRY-PERPETUAL`, as written, promises more
  than that for a binding nobody retired (section 7).

**Nothing stops a bound egress during its window.** The candidate's disclosed narrowing N-EGRESS-WINDOW stands. The
lapse answers a binding that cannot execute. It does not answer a binding its makers regret, or one made by whoever
holds the credential's ECDSA key and a guardian quorum: [`AUTHORITY_INVENTORY.md`](AUTHORITY_INVENTORY.md) section 3.

**A signed retirement cannot be taken back, except by its deadline.** While a binding is live its makers can do nothing
that consumes the migration nonce or moves a generation. A retirement they have signed is therefore presentable, by
anyone who holds it, from day 7 until its own signed deadline or the lapse, whichever comes first. `L` shows a stranger
relaying one, and one refused a second past its deadline. Signers who want a way back should sign a short deadline.

**A binding signed in advance for the next migration nonce becomes usable when the standing one lapses.** It is a
second authorization by the same principals, bounded by its own signed deadline, and `L` shows it. The binding's digest
does not name the binding it follows. A retirement and a binding signed for the same nonce exclude each other.

**RETIRED is as final as on the candidate.** It freezes recovery with everything else, and a destination whose code
changes afterwards strands whatever has not yet left. `retire` refuses a destination whose code has already changed.
It cannot see one that will.

**Observers must derive, as they already must for containment.** A reader of `safeState()` alone will see
`MIGRATION_ONLY` on a vault that is `NORMAL`, and a reader of `migration().bound` alone will see a binding that has
lapsed. `effectiveSafeState()` is the kernel's own answer, and whether a binding is in force is a pure function of
`migration()`, `safeState()`, `BIND_DELAY()`, `BIND_EXPIRY()` and the block.

## 7. Text that would have to move if this were adopted

Not changed by this lane. Listed so the gap between words and bytes is not rediscovered later.

- Architecture section 6's transition table reaches RETIRED by "Migration execution". Here, as in section 22 D2,
  execution retires nothing and the conjunction does. The two texts already disagree with each other.
- Section 6's transition `any -> MIGRATION_ONLY` is "Reversible: yes". Here it reverses by lapse only, never by a call.
- Section 13.2's `I-EGRESS-RETRY-PERPETUAL` covers every state. Here it holds from RETIRED, and for a binding nobody
  retired only until the lapse.
- `../GEN2_ADMISSION.md` N-LATTICE ("Recovery is refused in MIGRATION_ONLY") and `../AUTHORITY.md` describe the
  candidate, where MIGRATION_ONLY never ends.
- `../generation-2/authority/gen2-authority-manifest.json` declares `retire()` as permissionless.
  `test/Gen2BindingLapseAuthority.test.ts` holds the one entry that would replace it.

## 8. What was run, and what was not

| Suite | Result |
| --- | --- |
| `test/Gen2BindingLapseDerivation.test.ts` | 8 passing |
| `test/Gen2BindingLapse.test.ts` | 39 passing |
| `test/Gen2BindingLapseAuthority.test.ts` | 5 passing |
| `generation-2-binding-lapse/test/Gen2BindingLapseCampaign.test.ts` | 24 seeds, 814 transitions, 396 predicted refusals, 11 retirements, 9 lapses after an executed egress, 0 disagreements with the model |
| `generation-2-binding-lapse/test/Gen2BindingLapseMutants.test.ts` | 22 positive controls; 25 of 25 mutants of the delta killed, each by the outcome it is about |
| The candidate's own guards, unchanged: `EvidenceSubjectProvenance`, `Gen2Provenance`, `PublicationProvenance`, `Gen2CandidateDerivation`, `Gen2AuthorityCensus`, `Gen2AdmissionMatrix`, `Gen2Scanner` | passing: no evidence subject moved |

The campaign is seeded, so its figures reproduce exactly. Its model was written from the same rule as the kernel, so it
can find a place where the kernel does not implement the rule and cannot find a mistake in the rule itself.

**This is not an admission, and none of the following was done on these bytes:**

- The 61-row admission matrix was not registered again or re-adjudicated. K-12-VETO, K-13 and K-RETIRE are argued by
  the evidence above, not ruled on.
- The Generation-2 stateful campaign and its mutation catalogue were not re-run. The campaign and the mutants here cover
  the binding lifecycle alone.
- No Solidity-level scan covers this source: no Slither run and no scanner triage. The repository's CodeQL job covers
  TypeScript, which includes this tree's tooling and tests, and has no Solidity extractor.
- Reentrancy through `egress` was not re-tested. Its statements are the candidate's but for one guard that precedes
  every external call, and the candidate's own reentrancy suite was not re-run on these bytes.
- No receipt was generated, and no gas was measured.
- The successor has no factory and no generation number of its own. The suites deploy it behind the candidate's
  factory, under the candidate's generation: a test arrangement, not a deployment identity.
- The other three blocking decisions (OD-NONFUNGIBLE-EXIT, OD-RECOVERY-LOCALITY, OD-SECURITY-PROFILE) are untouched.
- No third party has reviewed this code. The independent review mentioned in section 6, and a second one of the
  signed `retire`, were automated passes with no sight of this record, not human or external ones.

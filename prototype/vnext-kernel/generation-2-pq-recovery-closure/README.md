# Generation 2: the post-quantum delayed recovery closure

> # EXPERIMENTAL · NOT AUDITED · NOT PRODUCTION · NO DEPLOYMENT · NOT A KERNEL CANDIDATE · NOT ADMITTED
>
> A research prototype on a local simulated EVM, against a local mock asset. Nothing was deployed. It changes no
> contract, no candidate, no admission row and no production gate, and it changes no verdict: Generation 2 stays
> `GEN2_NOT_ADMITTED`, its development program stays BLOCKED, and the requirement stays **Specified**.
>
> **It meets no requirement, and it selects no parameter.** The delay, the execution window and the cancellation
> limit are constructor arguments of a prototype. Row `G2-PQ-REFUSAL-BOUND` still reads FAIL, and its admitted
> cumulative bound is still nobody's decision but the owner's.

The guardian closure ([`../generation-2-pq-guardian-closure/`](../generation-2-pq-guardian-closure/)) recovers in one
call: a quorum takes the vault at once. That stays as the **immediate baseline**, unchanged. This closure is the same
guardian plane with recovery split into two stages and a delay between them, as on the kernels, and with the
cancellation of a recovery treated as what the requirement says it is: refusal authority, which is bounded when it
is classical.

## What it is

[`contracts/VaultPqDelayedRecoveryClosurePrototype.sol`](contracts/VaultPqDelayedRecoveryClosurePrototype.sol): one
credential, three guardian seats at a threshold of two, and six state-changing functions and no others.

| Act | Who must sign | ML-DSA-65 verifications |
| --- | --- | --- |
| `initiateRecovery` | two different guardian seats, each with ECDSA **and** ML-DSA-65, over a message naming the incoming credential | 2 |
| `executeRecovery` | the incoming credential, with ECDSA **and** ML-DSA-65, proving possession. Permissionless otherwise | 1 |
| `cancelRecovery` | the credential, **with its ECDSA key alone** | 0 |
| `cancelRecoveryByQuorum` | two different seats of the current roster, each with ECDSA **and** ML-DSA-65 | 2 |
| `rotateGuardians` | as in the guardian closure: two current seats and every incoming seat, each hybrid | 5 |
| `spend` | the credential, hybrid | 1 |

**Initiation** records a request and changes nobody's authority. **Execution** is the call in which the credential
changes, and it verifies a post-quantum signature in that call (PQR-1). Between them the request waits
`recoveryDelay`, and it stays executable for `recoveryExpiry` after that.

## The two cancellations, kept apart

| | `cancelRecovery` | `cancelRecoveryByQuorum` |
| --- | --- | --- |
| Who | the credential | the guardians, withdrawing their own request |
| Signatures | one ECDSA signature | two seats, both factors each |
| Classical refusal authority | **yes** | no |
| Counted | at most `challengeLimit` in an epoch | not counted, and neither spends nor refunds the credential's count |

On the kernels the credential's cancellation is bounded per episode and the quorum's is classical and "counted
against nothing", which is what `G2-PQ-REFUSAL-BOUND` records. Here the first keeps its bound and the second stops
being classical.

**The bound on the classical one is cumulative across requests, not per request.** The count returns to zero in one
place: inside `executeRecovery`, which takes post-quantum signatures. Expiry, the guardians' own cancellation, a
roster replacement and a new initiation all leave it standing. So within an epoch:

- classical cancellation can end at most `challengeLimit` requests;
- each of those is at most `recoveryDelay + recoveryExpiry` old when it is ended;
- so it can discard at most `challengeLimit × (recoveryDelay + recoveryExpiry)` seconds of pending recovery, which the
  contract reports as `classicalCancellationSecondsBound()` and accounts against in
  `classicalCancellationSecondsUsed`;
- after that a classical cancellation is refused, and a recovery the guardians initiate executes after its delay.

A party holding every ECDSA key in the vault and no ML-DSA-65 key can do exactly that much and nothing else. The
suite carries it out.

## Discarded pending time is not the total recovery delay

These are two quantities, and the contract bounds only the first.

| Quantity | What it is | Bounded by the contract |
| --- | --- | --- |
| **Discarded pending time** | For each classically cancelled request, the seconds between its initiation and its cancellation, summed over the epoch. `classicalCancellationSecondsUsed` | **Yes**: at most `classicalCancellationSecondsBound()` = `challengeLimit × (recoveryDelay + recoveryExpiry)` |
| **Total recovery delay** | The seconds from the guardians' first initiation to the call in which the credential actually changes | **No**, not on its own |

The total is the sum of four parts:

```
total recovery delay = discarded pending time            (classical cancellation: bounded, above)
                     + the guardians' re-initiation time  (after each cancellation: theirs, not bounded here)
                     + recoveryDelay                      (the last request's own wait: a parameter)
                     + the time until somebody executes   (after maturity, within recoveryExpiry)
```

So what classical cancellation can add to a recovery is bounded, and what it cannot do is hold a recovery off
indefinitely: once the count is spent, nothing classical stands between an initiation and its execution. But the
contract does not promise a recovery by any deadline. Guardians who take a week to sign again after each cancellation
add that week themselves, and nobody's classical key made them. With guardians who re-initiate at once and an
execution at the first allowed second, the total is at most `classicalCancellationSecondsBound() + recoveryDelay`,
and the suite shows both cases: a worst-case run that comes within a second per cancellation of the bound, and a run
where almost nothing is discarded and the total still exceeds that sum, because the guardians were slow.

The accounting is of elapsed time as the chain reports it. A cancellation one second after initiation discards one
second and still uses one of the count: the count, not the seconds, is what runs out.

## Kept from the kernels' recovery

| Guarantee | Here |
| --- | --- |
| A request cannot execute before its delay | `TooEarly`, shown at one second before |
| The window is half-open: `executableAt <= now < expiresAt` | executable in its last second, `RecoveryExpired` at the second it closes |
| A live request is never overwritten, and the refusal burns no nonce | `RecoveryLive` |
| An expired request blocks nothing and needs no sweeper | a fresh initiation is recorded over it |
| Possession is proved at execution | the incoming credential's two signatures, in the executing call |
| The credential's challenge is bounded, and its epoch resets only at execution | `challengeLimit`, one reset |
| An approved request survives a roster replacement | the request carries the generation that approved it. A quorum cannot veto its own request by rotating, nor by seating the request's incoming credential: a roster replacement refuses that while the request is live. The new roster can still withdraw it, with both factors |
| The credential keeps the vault until a recovery executes | spending is unaffected by a pending request |

## Conventions, stated

Each of these was an open question in the WalletWall Quantum Lab's stateful conformance 02, whose findings are
answered one by one in [`../generation-2-pq-coverage/QUANTUM_LAB_STATEFUL_02_DISPOSITION.md`](../generation-2-pq-coverage/QUANTUM_LAB_STATEFUL_02_DISPOSITION.md).

| Convention | Statement |
| --- | --- |
| Deadlines | **Inclusive.** Every act is accepted in the second of its deadline and refused one second later |
| Expiry | **Exclusive.** A request is live while `now < expiresAt`, and expires at `expiresAt` |
| The cancellation nonce | **Continuous.** It only ever rises. An executed recovery returns the count and the seconds to zero and leaves the nonce where it was, so the next credential does not start again at zero |
| The seconds accounted | For each classically cancelled request, the time **from its initiation to its cancellation**, any time after maturity included. A cancellation in the second of initiation accounts zero and still uses one of the count |
| The reported bound | **An upper bound, not an attainable figure.** The most one cancellation can account is one second less than `recoveryDelay + recoveryExpiry`, so the attainable maximum is the bound less one second per cancellation |
| A superseded credential or roster | **Holds no authority.** It can be appointed again only as any party can: by the current quorum, under the current generations, on its own fresh proof of possession. Nothing it signed before applies, and it returns under a new generation |
| A pending recovery and the roster | A roster replacement may not seat the incoming credential of a live request. After a cancellation or an expiry it may |
| One expired request | Answers `RecoveryExpired` to an execution and `NoRecovery` to either cancellation. It keeps its fields until another request is recorded over it; an executed one is deleted |
| What a caller with no key can learn | With the count spent, a classical cancellation is refused before its nonce or signature is read. That reveals the count is spent, which `challengesUsed` and `challengeLimit` already publish |
| Error arguments | `BadGuardianSignature` and `GuardianPqRejected` carry the roster seat of the approving guardian, not its position in the call. `BadIncomingSignature` and `IncomingPqRejected` carry the incoming seat in a roster replacement, and a constant 0 for the incoming credential at execution, which has no seat. So a 0 names incoming seat 0 when `rotateGuardians` answers, and the incoming credential when `executeRecovery` does |

## The parameters are experimental

| Parameter | What it is | In the suite |
| --- | --- | --- |
| `recoveryDelay` | seconds before a request can execute | the admission candidate's value, read from its source |
| `recoveryExpiry` | seconds a matured request stays executable | the candidate's, read from its source |
| `challengeLimit` | classical cancellations in one epoch | the candidate's, read from its source; also 0 and 5 |

- They are **immutable constructor arguments with no default**. The contract's code names no duration, and the suite
  checks that.
- The suite deploys with the candidate's own values so the comparison with the kernels is like for like. Those are a
  candidate's constants, **admitted nowhere**. Two other sets are deployed to show nothing depends on them.
- The requirement says the admitted cumulative bound "is a quantitative parameter that candidate research proposes
  and the admission evidence measures". This closure shows a **mechanism** that enforces a bound of that kind. It
  proposes no value and measures none on any network.

## The experimental design direction

Owner direction of 19 December 2026, for this experimental line. It is a direction for the prototype, not an admission
decision: it selects no number, and row `G2-PQ-REFUSAL-BOUND` is unchanged.

| Point | Direction | In the code |
| --- | --- | --- |
| The form of the bound | A cumulative **count** of classical cancellations is retained | `challengesUsed`, `challengeLimit` |
| Renewal | **No standalone renewal mechanism.** The count is not topped up by any act of its own, classical or post-quantum | no function writes `challengesUsed` downward but the one below |
| Reset | **Only upon a successful hybrid-authorized recovery** | one assignment, inside `executeRecovery`; the suite counts it |
| Elapsed time | Cumulative elapsed-time accounting is **preserved** beside the count | `classicalCancellationSecondsUsed`, reset with the count |
| Numbers | **Experimental**: constructor arguments, no default, none proposed | see above |

What follows from having no renewal: a credential holder facing a **hostile but genuine quorum** can refuse
`challengeLimit` times in an epoch and no more. The time that buys is for spending the vault out, which a pending
request does not prevent. That is the stated consequence of the direction, not an oversight.

## What it does not settle

| Open | Why it matters |
| --- | --- |
| What a quorum may choose | Any credential that proves possession and is not already in the vault. The kernels' `commitRecovery` question is not answered here |
| A replacement verifier inside a recovery | The kernels' recovery can name one, as the escape from a dead verifier. Verifier replacement is its own increment, and here a vault whose verifier breaks stays shut |
| Any emergency escape | Section 6a keeps the generation blocked without one |

## What the suite shows

[`test/Gen2PqRecoveryClosure.test.ts`](test/Gen2PqRecoveryClosure.test.ts), 41 tests, nine parties with real keys.

| Claim | How it is shown |
| --- | --- |
| Premature execution is rejected | With the complete valid proof: at once, half way, and at one second before the delay has passed |
| Authorized recovery succeeds after the delay | At the first allowed second: the credential is replaced, its generation advances, and the recovered credential spends |
| The window closes | Executable in its last second; refused at the second it closes; a fresh request is recorded over the expired one |
| Cancellation cannot block a valid recovery indefinitely | Every request cancelled in the last second it can be, `challengeLimit` times; the next cancellation, perfectly signed, is refused; the recovery executes. The seconds discarded come within one per cancellation of the derived bound |
| Discarded pending time is not the total recovery delay | With each request cancelled ten seconds in and guardians who take five thousand seconds to sign again, almost nothing is discarded and the total still exceeds the bound plus one delay; the total equals its four parts exactly |
| The count is what runs out | Two cancellations a second after initiation use two seconds of a six-thousand-second bound, and the whole count |
| A roster change cannot strand a pending recovery | A roster that would seat the live request's incoming credential is refused though fully signed, that credential's own proof included; the recovery then executes. After a cancellation, and at the second of expiry, the same roster is accepted |
| Superseded parties hold no authority, and reappointment is a new act | The superseded credential cannot spend and the superseded roster cannot initiate; the old roster cannot reappoint the old credential; the current roster can, on that credential's fresh proof, under a new generation |
| The conventions above | The nonce continuous across an executed recovery; the seconds at one second before maturity, at maturity and in the last live second; a cancellation in the same block as its request; deadlines at the second and one second after; a limit of zero; and the error arguments, read from the revert data: a guardian's seat at an initiation approved by seats 1 and 2, each incoming seat in a roster replacement, and 0 for the incoming credential at execution |
| Nothing classical resets the count | Expiry, a quorum cancellation and a roster replacement leave it exhausted. An executed recovery resets it, and the recovered credential has a count of its own |
| The limit is the deployment's | At zero, no classical cancellation is accepted; at five, the sixth is refused |
| ECDSA alone buys only the counted cancellations | With every ECDSA signature valid and no ML-DSA-65 signature: spend, initiation, execution, quorum cancellation and roster replacement are each refused by a post-quantum check |
| Only the credential cancels classically, and only one request | A guardian's, the incoming credential's and an outsider's signature are refused; a cancellation signed for one request does not cancel the next |
| Classical-only initiation, execution, quorum cancellation and roster replacement fail | Each refused by the check of the party whose ML-DSA-65 signature is missing; each party is hybrid |
| Superseded credentials lose authority | After execution the old credential's pre-signed and fresh spends are refused, and it can no longer cancel |
| Superseded rosters lose authority | After a replacement the old roster can neither initiate nor withdraw; beside the new seats' ECDSA signatures its ML-DSA-65 approvals are refused |
| An approved request survives a roster replacement | It executes after its delay under the generation that approved it; the new roster can withdraw it |
| A proof names one request | The proof made for a cancelled request does not execute the next one to the same credential |
| Spending is intact | Hybrid as before; the credential spends while a request is pending, and neither a guardian nor the incoming credential can |
| A verifier that reverts and one that answers false refuse alike | At initiation and at execution: a signature of the right length that does not verify (the verifier answers false) and one a byte short, a byte long or empty (it reverts) end in the same refusal, with nothing changed |
| The source states the lengths its encoder produces | Every message is measured: one 340-byte head under all seven, and no other length is stated |
| The refusals are the ML-DSA check's, and the delay is the contract's | Over a verifier that answers true to everything, a recovery initiates and executes on ECDSA alone, and still waits out the delay |

## Gas and limits, measured

[`MEASUREMENTS.json`](MEASUREMENTS.json), compared with a fresh measurement on every run. **Local simulated EVM. Not
a cost claim for any network. Base costs are not measured.**

| Act | ML-DSA-65 verifications | Gas used | Calldata |
| --- | --- | --- | --- |
| `initiateRecovery` | 2 | 3,925,937 | 7,428 bytes |
| `executeRecovery` | 1 | 1,847,094 | 3,556 bytes |
| `cancelRecovery` | 0 | 98,065 | 228 bytes |
| `cancelRecoveryByQuorum` | 2 | 3,628,637 | 7,268 bytes |
| `rotateGuardians` | 5 | 9,532,590 | 18,436 bytes |

The least gas limit the two stages complete under is 3,925,937 for initiation and 1,890,294 for execution; one below
the latter, sent for real, is refused and changes nothing. The largest act leaves 7,244,626 under the EIP-7825 cap of
16,777,216. Runtime code is 16,146 bytes, against the 24,576-byte limit.

Compared with the immediate baseline, where one call of 5,548,114 gas recovers: the two stages together cost
5,773,031, in two transactions of which neither is larger than initiation. **A classical cancellation costs about a
fortieth of the initiation it ends.** That asymmetry is the reason the count has to be small and has to be a decision:
refusing is cheap for whoever holds the credential's ECDSA key, and each refusal costs the guardians a fresh quorum of
post-quantum signatures.

Every transaction of the measured test is mined at a fixed time. The execution message carries the request's window, so
a wall-clock timestamp would change the message, the signature and the gas from run to run.

The figures depend on the addresses the suite's deployments land at, so they are a record of this suite.

## On the coverage matrix

The matrix carries this closure beside the other three, counted apart from every kernel. `spend`,
`initiateRecovery`, `executeRecovery` and `rotateGuardians` read `EXPERIMENTAL_PQ_CHECK_UNREVIEWED`.
`cancelRecoveryByQuorum` reads `REFUSAL_EXPERIMENTAL_PQ_CHECK_UNREVIEWED`. `cancelRecovery` reads
`CLASSICAL_REFUSAL`, and the matrix prints the bound it states: the derivation refuses a closure whose classical
refusal states none. Nothing is counted as verified, the sound register stays empty, and the kernels' count stays 0
of 59.

## What this rests on

The spend closure's trust model, unchanged, and **none of it established here**: the pinned verifier is unreviewed
(PQR-3, PQR-10); a published key's expansion is unchecked on chain, so possession means possession of a key this
verifier accepts (PQR-9); genesis is unsigned (`G2-PQ-GENESIS`); code identities are 256-bit hashes
(`G2-PQ-DEPLOYMENT-IDENTITY`). The delay and the count are the contract's own and do not depend on the verifier, which
the ablation shows; everything about who may initiate and execute does.

## Reproducing

```bash
npx hardhat --config prototype/vnext-kernel/generation-2-pq-recovery-closure/hardhat.config.ts test
```

Or with the other closures and the verifier spike they call:

```bash
npx tsx prototype/vnext-kernel/generation-2-pq-coverage/run-closure-suites.ts
```

This suite has its own isolated build. Whether a CI job runs it is read from the workflow file into this closure's
matrix entry; see [`../generation-2-pq-coverage/`](../generation-2-pq-coverage/).

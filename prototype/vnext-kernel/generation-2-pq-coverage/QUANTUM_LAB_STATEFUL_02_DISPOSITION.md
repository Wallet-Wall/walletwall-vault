# Disposition of the Quantum Lab's stateful conformance 02 findings

> **EXPERIMENTAL.** This answers research findings about research prototypes. It admits nothing and changes no
> verdict: Generation 2 stays `GEN2_NOT_ADMITTED`.

## What is being answered

The WalletWall Quantum Lab's Gen-2 stateful conformance 02 (walletwall-quantum-lab pull request 27, merged as
`ecbe074b300334b0cbaf77100be1f1146c814ce3`; evidence `evidence/gen2-stateful-conformance-02`, manifest SHA-512
`50aa477d488b06df…`) took the guardian closure at `9891c747` and the delayed-recovery closure at `829f7fa1` through
162 scripted calls and handed its findings to Vault engineering as information. Eight **M** rows report measured
behaviour that agrees with what the sources state. Nine **A** rows report an ambiguity: the sources are silent or can
be read two ways.

The lab's own caveats stand and are not relaxed here: this was behaviour observed on those calls. It is not verifier
conformance, not end-to-end authorization assurance, and it discharges no requirement.

## The measured rows

T-M1 to T-M8 are accepted as evidence that, on those calls, the two closures did what their sources say. Nothing is
changed on their account, and nothing is claimed from them beyond what the lab claims.

## The ambiguities, one by one

"Changed" means the contract's behaviour changed. "Stated" means the behaviour was intended, is unchanged, and is now
written down and pinned by a test. Every test named is in
[`../generation-2-pq-recovery-closure/test/Gen2PqRecoveryClosure.test.ts`](../generation-2-pq-recovery-closure/test/Gen2PqRecoveryClosure.test.ts)
unless it says otherwise.

| Id | The ambiguity | Disposition | What was done |
| --- | --- | --- | --- |
| **T-A7** | A roster replacement that seats the incoming credential of a recorded request is accepted, and the request then cannot be executed | **Changed. Not intended.** The sources said a quorum cannot veto its own request by rotating; this was a second way to do exactly that | `rotateGuardians` now refuses, as `PrincipalReused`, a roster in which any seat shares a key with the incoming credential of a **live** request. After a cancellation, or from the second of expiry, that credential may take a seat. The roster check at execution, which this makes unreachable, is removed. Tests: the refusal though fully signed, that credential's own proof included; the recovery then executing; the same roster accepted after a cancellation and at the second of expiry |
| **T-A8** | A superseded credential can be recorded as the incoming credential of a new request, and a superseded roster can be seated again | **Stated. Intended, with one sentence that was misleading.** "Superseded parties lose authority" is true and stays true. It never meant "can never be appointed again" | Superseded parties hold no authority. Either can be appointed again only as any party can: by the **current** quorum, under the current generations, on its own fresh proof of possession, and it returns under a new generation. Test: the superseded credential cannot spend and the superseded roster cannot initiate; the old roster cannot reappoint the old credential; the current roster can; nothing signed before applies. Whether reappointment should be forbidden outright is an owner decision, listed in [`VERIFIER_TRUST_BOUNDARIES.md`](VERIFIER_TRUST_BOUNDARIES.md) |
| **T-A1** | The cancellation nonce is not returned to zero at execution, although the count and the seconds are | **Stated. Intended.** Continuity is the safer of the two readings | The nonce only ever rises. The count and the seconds belong to an epoch and reset with it; a nonce is a replay counter and has no epoch. Test: after an executed recovery the count and seconds read zero and the nonce does not; the new credential's signature at nonce zero is refused |
| **T-A2** | The seconds accounted include time inside the request's executable window | **Stated. Intended.** The name was looser than the behaviour | The seconds are the time from a request's initiation to its cancellation, any time after maturity included. Test: one second before maturity, at the first executable second, and in the last live second |
| **T-A3** | The reported bound cannot be reached | **Stated. Intended as an upper bound** | `classicalCancellationSecondsBound()` is an upper bound, not an attainable figure. The attainable maximum is the bound less one second per cancellation, because a request is live only before `expiresAt`. The contract's comment and the README now say so. Test: the arithmetic, at three cancellations |
| **T-A4** | With the count spent, a classical cancellation is refused before its nonce or signature is read, so the spent count can be learned with no key | **Stated. Intended, and nothing is disclosed** | `challengesUsed` and `challengeLimit` are public. The order of checks reveals nothing they do not already publish. Test: the refusal with no key, a wrong nonce and no signature, beside the two public values |
| **T-A5** | Error arguments mean different things: a guardian refusal carries the roster seat, the incoming credential's refusal at execution a constant 0 | **Stated for the delayed-recovery and guardian closures; not repeated in later ones** | In those two closures the argument of `BadIncomingSignature` and `IncomingPqRejected` is the incoming **seat** in a roster replacement and a constant 0 for an incoming credential, which has no seat. The error names are part of what the lab pinned, so they are left as they are. The verifier-independent recovery closure, written later, gives those two errors no argument. **Corrected afterwards.** When this row was written the statement stood in the guardian closure's README only, and no test read an error's argument, although "stated" above means pinned by a test. The lab's stateful conformance 03 reported the first. The delayed-recovery README now carries the statement, the verifier-recovery README says where that closure differs, and a test in each of the three suites reads the arguments: see [`QUANTUM_LAB_VERIFIER_02_STATEFUL_03_DISPOSITION.md`](QUANTUM_LAB_VERIFIER_02_STATEFUL_03_DISPOSITION.md) |
| **T-A6** | One expired request answers three ways; a cancelled request keeps its fields and an executed one is deleted | **Stated. Intended** | An expired request answers `RecoveryExpired` to an execution and `NoRecovery` to either cancellation: each call is told why it, in particular, cannot proceed. Expiry needs no transaction, so nothing clears an expired request until another is recorded over it. Test: both answers from one expired request, and its fields still standing |
| **T-A9** | Deadlines are inclusive in all eight functions; neither README says so | **Stated. Intended** | Deadlines are inclusive and expiries are exclusive, and the READMEs of the guardian, delayed-recovery and verifier-independent recovery closures now say so. Test: a spend, an initiation and a cancellation each accepted in the second of their deadline and refused one second after |

## What the lab said it did not cover, and what is covered now

| Not covered by the study | Now |
| --- | --- |
| A classical cancellation in the second of its request's initiation | Covered: both transactions mined in one block; zero seconds accounted, one of the count used |
| Other parameters, a limit of zero included | A limit of zero is covered in the delayed-recovery closure and in the verifier-independent recovery closure; delay and window at other values in several tests. Still one roster size and one threshold |
| A party sharing one key with a seated one | Covered for the case T-A7 turned on. Not exhaustively |
| A spend to the zero address; an asset that misreports a transfer; a key blob or a verifier whose code changes; a wrong proof of possession of an incoming guardian; malformed cancellation signatures by the right key; other orders of the same acts; anything on a public network | **Not covered here either.** A verifier that stops answering, and one that answers again, are covered in the verifier-independent recovery closure, which the study did not read |

## What this changes for the lab's evidence

The delayed-recovery closure's source changed, so by the lab's own rule (R-41) its evidence describes the revision it
pinned, `829f7fa1`, and not this one. That revision is unchanged and stays fetchable from pull request 262's history.
The guardian closure's contract is not changed. The study has not been run on the revision in this change.

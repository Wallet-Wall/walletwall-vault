# Generation 2: the post-quantum verifier-independent recovery closure

> # EXPERIMENTAL · NOT AUDITED · NOT PRODUCTION · NO DEPLOYMENT · NOT A KERNEL CANDIDATE · NOT ADMITTED
>
> A research prototype on a local simulated EVM, against a local mock asset. Nothing was deployed. It changes no
> contract, no candidate, no admission row and no production gate, and it changes no verdict: Generation 2 stays
> `GEN2_NOT_ADMITTED`, its development program stays BLOCKED, and the requirement stays **Specified**.
>
> **It meets no requirement, selects no verifier and selects no parameter.** It is not the emergency recovery of
> section 6a.

The delayed-recovery closure ([`../generation-2-pq-recovery-closure/`](../generation-2-pq-recovery-closure/))
recovers the credential under a verifier that works. The verifier closure
([`../generation-2-pq-verifier-closure/`](../generation-2-pq-verifier-closure/)) replaces a verifier that works,
and showed what happens when it does not: a vault whose verifier has stopped answering can neither spend, nor
recover, nor replace. Both are unchanged. This closure is the delayed recovery with one more way in.

## What it is

[`contracts/VaultPqVerifierRecoveryClosurePrototype.sol`](contracts/VaultPqVerifierRecoveryClosurePrototype.sol): one
credential, three guardian seats at a threshold of two, and six state-changing functions and no others.

| Act | Who must sign | Checked by |
| --- | --- | --- |
| `initiateVerifierRecovery` | two different guardian seats, each with ECDSA **and** ML-DSA-65, over a message naming the incoming credential, the incoming verifier's address and code hash, and the next verifier generation | the **incoming** verifier |
| `initiateRecovery` | two guardian seats, each with both factors, as in the delayed-recovery closure | the verifier in place |
| `executeRecovery` | the incoming credential, with ECDSA **and** ML-DSA-65, proving possession. Permissionless otherwise | the verifier the request names |
| `cancelRecovery` | the credential, **with its ECDSA key alone**, counted | no verifier |
| `cancelRecoveryByQuorum` | two guardian seats, each with both factors | the verifier in place |
| `spend` | the credential, hybrid | the verifier in place |

Everything the delayed recovery had is kept: the delay, the half-open execution window, a live request never
overwritten, an expired one blocking nothing, possession proved at execution, the credential's classical cancellation
counted and reset only inside `executeRecovery`, and no standalone renewal. Roster replacement is not in this
closure; it is in two others.

**The credential and the verifier are installed atomically.** `executeRecovery` is the only function that writes
either after birth, and for a replacing request it writes both in the same call. A failed execution installs neither.

**No key is republished.** A handle names blobs, and any deployment of the pinned verifier's code reads them
wherever they were published. The suite checks that, so the guardians, the credential and the known-answer key keep
their handles across a replacement.

## The trust this path introduces, addressed

With the verifier in place dead, something still has to check the guardians' post-quantum signatures, and **the only
thing that can is the incoming verifier**. So on this path the incoming verifier validates its own installation. A
verifier that lied about signatures could approve the very request that installs it.

That cannot be removed without a second, independent verifier, which is the emergency-escape question the
requirement leaves open. What this closure does is narrow it, three ways, each read from the chain **before any
guardian signature is looked at**, and none of them from a signature:

| # | Narrowing | What it stops | What it does not |
| --- | --- | --- | --- |
| 1 | **Eligibility is established independently of the signers.** The incoming verifier's runtime code hash must be one of two fixed at the vault's birth. A replaced verifier is retired | Guardians, or anyone holding their keys, choosing a verifier. No signature widens the set | A bad hash named at birth. Genesis is unsigned |
| 2 | **The path opens only when the verifier in place fails its known answer.** One signature, committed at birth by hash, over a fixed message by a fixed key, is put to the current verifier. If it answers true, the call is refused | A weaker eligible verifier being swapped in under a healthy one. While the verifier works, this path does not exist | A verifier that passes its known answer and refuses everything else. That vault stays stranded |
| 3 | **The incoming verifier must pass two known answers.** It must answer true to the committed signature, and must **not** answer true to that signature with one bit changed | Dead code, and code that accepts everything, even where its hash was named at birth | Code that is wrong in any way those two questions do not reach |

**What is left, exactly.** An eligible verifier that passes both known answers and is wrong elsewhere validates its
own installation. For that to be exploitable, three things must all be true: the verifier in place is unavailable,
the weak code's hash was named at an unsigned genesis, and it passes two known answers. The closure checks the
first and the third. **Nothing checks the second.** The suite builds such a verifier and carries the attack out: a
holder of the guardians' ECDSA keys alone, with no ML-DSA-65 key of anybody's, takes a stranded vault after the delay.
The credential's counted cancellations delay it and do not stop it. The same weak verifier cannot be reached while
the verifier in place works.

Two known answers are a sanity check. They are not a proof of correctness, and this document does not treat them as
one.

### The probe cannot be starved

"Unavailable" has to be the verifier's doing and never the caller's. The probe of the verifier in place is given a
fixed allowance, `probeGas`, and the call is refused (`ProbeUnderfunded`) unless that much could actually have been
forwarded under the 63/64 rule. Otherwise a caller could give a working verifier too little gas, watch it fail, and
open the path. The suite sweeps gas limits against a healthy vault: at every one the call is refused and nothing
changes. The fixed allowance is also why a dead verifier that burns all the gas it is given can still be recovered
from.

`probeGas` is an experimental parameter. Set below the cost of one verification, a working verifier would look
unavailable, and narrowing 2 would be void. Nothing on chain checks that it was set sensibly.

## What an approval binds

A guardian's approval of a replacing recovery is over a message whose head names the **incoming verifier's address,
the code hash read from it, and the next verifier generation**, and which then names the verifier being replaced,
the outgoing credential, the **incoming credential**, the seat, the nonce, the deadline and the request's delay and
window. The suite shows an approval refused for another incoming credential, for another deployment of the very same
code, for another vault, and as an approval of the ordinary kind of recovery, in each case by the post-quantum check
once the ECDSA leg is signed for the act submitted.

Replay: every initiation consumes the guardian nonce; a request names its nonce in the possession message and in
both cancellation messages; an executed recovery advances the credential generation and, when it replaces, the
verifier generation, which every later message names.

## What it cannot do, stated

| Limit | Why |
| --- | --- |
| **A vault with no working eligible verifier stays shut** | The path needs an incoming verifier that passes both known answers. If every eligible implementation is broken, nothing here helps. That is the emergency escape, with a second assumption family, and the requirement keeps the generation blocked without it |
| **A verifier that answers its known answer and refuses everything else strands the vault** | Narrowing 2 reads it as available |
| **The guardians cannot withdraw a request while the verifier in place is dead** | Their withdrawal is checked by the verifier in place. The request expires instead. The credential's classical cancellation needs no verifier and still works |
| **The eligible set cannot shrink, and dead code stays eligible** | It is two immutables. A vault born over code that later died still lists that code; another deployment of it fails the known answers and is refused |
| **Availability is tested at initiation, not again at execution** | A request to replace executes after its delay whatever the old verifier is doing by then. The verifier's code is pinned by hash, so its behaviour should not change, but nothing re-tests it |
| **One key format** | Handles are portable only between verifiers that read the same blobs |

## The parameters are experimental

`recoveryDelay`, `recoveryExpiry`, `challengeLimit` and `probeGas` are immutable constructor arguments with no
default. The suite deploys with the admission candidate's own delay, window and limit, read from its source, and a
probe allowance of three million gas. None is proposed for any network, and none is the requirement's admitted
cumulative bound. The known answer and the eligible set are named at genesis, which is unsigned.

## What the suite shows

[`test/Gen2PqVerifierRecoveryClosure.test.ts`](test/Gen2PqVerifierRecoveryClosure.test.ts), 36 tests. Three
deployments of the pinned verifier, four stubs, one purpose-built weak verifier and one switchable one; seven parties
with real keys.

| Area | How it is shown |
| --- | --- |
| **An unavailable verifier** | A vault whose verifier reverts on everything can neither spend nor recover under it. Through the new path: two guardian seats with both factors each record a request that installs nothing; execution is refused at once and at one second before the delay has passed; at the first allowed second the incoming credential's proof installs the credential and the verifier in one transaction, and the vault spends again. The same from a dead verifier that burns all its gas |
| **Unauthorized replacements** | A working verifier cannot be replaced by this path whatever is signed. The probe cannot be starved, at any gas limit. A known answer other than the one committed is refused before any verifier is asked. A genuine build that was not named, an address with no code and the verifier in place are refused. Another deployment of dead code, and accept-everything code whose hash was named at birth, fail the known answers |
| **Classical-only fails** | Every ECDSA signature valid and no guardian ML-DSA-65 signature: refused by the incoming verifier's check. The incoming credential's ECDSA signature and no ML-DSA-65 signature: refused at execution. Each party is hybrid |
| **Stale approvals** | Refused while a request is live, after a cancellation, after an expiry, with the old ML-DSA-65 signatures beside fresh ECDSA ones, and once a recovery has executed and the verifier in place works again |
| **Cancellation** | The credential's classical cancellation works with the verifier dead and is counted; after `challengeLimit` of them, each in the last second it can be, the next is refused and the recovery executes; the count resets there |
| **Expiry** | The guardians' withdrawal is refused while the verifier is dead; the request is refused at the second its window closes, installs nothing and blocks nothing |
| **Failed transitions** | A wrong or missing proof at maturity installs neither the credential nor the verifier and leaves the request standing. An initiation and an execution one unit of gas below the least that completes change nothing |
| **A proof names one request** | The proof made for a cancelled request does not execute the next one |
| **With a working verifier** | Ordinary recovery replaces the credential after the delay and leaves the verifier where it was; spending and the guardians' withdrawal are as in the delayed recovery |
| **A verifier that reverts and one that answers false refuse alike** | At the incoming verifier, for a guardian's signature and for the incoming credential's |
| **The self-validation assumption, carried out** | The ablation described above, and its control |

## Recovery availability

What happens in each situation, verified by the suite, and what is assumed. The review this belongs to is
[`../generation-2-pq-coverage/VERIFIER_TRUST_BOUNDARIES.md`](../generation-2-pq-coverage/VERIFIER_TRUST_BOUNDARIES.md).
This closure's contract is unchanged by it and stands as the baseline.

| Situation | Behaviour |
| --- | --- |
| The verifier in place is unavailable | The replacing path opens. Shown above |
| **No eligible replacement is available** | The vault stays shut, whatever is signed: a working verifier that was not named is not eligible, and eligible code that is dead fails the known answers. Nothing here gets that vault out |
| A recovery is cancelled or expires | Shown above. With a limit of zero no classical cancellation is accepted, and the recovery executes after its delay |
| **The verifier answers again while a replacing request is pending** | The credential spends again; the guardians can withdraw the request, which they could not while it was dead; a second replacing initiation is refused as `VerifierAvailable`. **If nobody cancels, the request still executes after its delay and replaces a verifier that is answering.** Availability is tested at initiation and not again. Whether it should be re-tested at execution is an owner decision |
| Authority changes while a request is pending | It cannot: while a request is live no second request of either kind is accepted, and only an executed recovery changes the credential or the verifier. This closure has no roster replacement |

Conventions, as in the delayed-recovery closure: deadlines are inclusive and expiries exclusive; the cancellation
nonce is continuous across an executed recovery; a superseded credential holds no authority and can be appointed
again only by the current quorum on its own fresh proof.

Unresolved availability assumptions: that at least one eligible verifier works; that a verifier answering its known
answer is a working verifier; that availability at initiation still means something at execution; that `probeGas`
stays more than a verification costs, which a change in gas costs could undo; and that the guardians can withdraw a
request, which they can only while the verifier in place answers.

## Gas and limits, measured

[`MEASUREMENTS.json`](MEASUREMENTS.json), compared with a fresh measurement on every run. **Local simulated EVM. Not
a cost claim for any network. Base costs are not measured.**

| Act | ML-DSA-65 verifications | Gas used | Least limit that completes |
| --- | --- | --- | --- |
| `initiateVerifierRecovery`, from a verifier that reverts | 4 by the incoming verifier: the known answer, the damaged one, and two guardian approvals | 7,359,656 | 7,359,656 |
| `executeRecovery`, installing credential and verifier | 1 | 1,971,142 | 2,023,942 |
| `cancelRecovery` | 0 | 104,223 | |

An initiation leaves 9,417,560 under the EIP-7825 cap of 16,777,216, and its calldata is 10,852 bytes. Runtime code
is 17,249 bytes, against the 24,576-byte limit. Compared with the delayed recovery's ordinary initiation, the
replacing one costs two more verifications: the two known answers. That is the price of narrowing 3.

Every transaction of the measured test is mined at a fixed time, because the possession message carries the
request's window. The figures depend on the addresses the suite's deployments land at, so they are a record of this
suite.

## On the coverage matrix

The matrix carries this closure beside the other five, counted apart from every kernel. `spend`, `initiateRecovery`,
`initiateVerifierRecovery` and `executeRecovery` read `EXPERIMENTAL_PQ_CHECK_UNREVIEWED`; `cancelRecoveryByQuorum`
reads `REFUSAL_EXPERIMENTAL_PQ_CHECK_UNREVIEWED`; `cancelRecovery` reads `CLASSICAL_REFUSAL` with its stated bound.
The entry records what decides this closure's verifier, and notes in words what its columns cannot say: that on the
replacing path every check is made by the incoming verifier, which therefore validates its own installation.
Nothing is counted as verified, the sound register stays empty, and the kernels' count stays 0 of 59.

## What this rests on

The spend closure's trust model, unchanged, and **none of it established here**: every eligible verifier is
unreviewed (PQR-3, PQR-10); a published key's expansion is unchecked on chain (PQR-9); genesis, which names the
eligible set, the known answer and every parameter, is unsigned (`G2-PQ-GENESIS`); code identities are 256-bit hashes
(`G2-PQ-DEPLOYMENT-IDENTITY`); and the guardian quorum is trusted to recover to the right credential
(`G2-PQ-GUARDIAN`).

## Reproducing

```bash
npx hardhat --config prototype/vnext-kernel/generation-2-pq-verifier-recovery-closure/hardhat.config.ts test
```

Or with the other closures and the verifier spike they call:

```bash
npx tsx prototype/vnext-kernel/generation-2-pq-coverage/run-closure-suites.ts
```

This suite has its own isolated build. Whether a CI job runs it is read from the workflow file into this closure's
matrix entry; see [`../generation-2-pq-coverage/`](../generation-2-pq-coverage/).

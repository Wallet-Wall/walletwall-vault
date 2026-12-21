# Disposition of the Quantum Lab's verifier conformance 02 and stateful conformance 03 findings

> **EXPERIMENTAL.** This answers research findings about research prototypes. It admits nothing and changes no
> verdict: Generation 2 stays `GEN2_NOT_ADMITTED`, and every admission and proving blocker stands as it was.

## What is being answered

Two studies of the WalletWall Quantum Lab, each handed to Vault engineering as information:

| Study | Lab pull request, merged as | Evidence, manifest SHA-512 | Vault revision it read | Scripted calls |
| --- | --- | --- | --- | --- |
| Gen-2 verifier conformance 02 | 29, `36deb2e6c1dc7357202bb16a160a7c754373f712` | `evidence/gen2-verifier-conformance-02`, `1a77163165e87194…` | `24ec370dcb5476d4b91914c40389cc17166a779a` | 227 |
| Gen-2 stateful conformance 03 | 28, `fab454e035379f29292d403e7fe72d5a41e6f129` | `evidence/gen2-stateful-conformance-03`, `96208bf2f8599ec2…` | `0d4f53364e200eafa970dacf07418bf1f9ab1d23` | 199 |

The first hands over two sentences to look at (V-A1, V-A2), fifteen statements with what was measured of them, of
which one holds only with a condition (V-C13), and eight notes. The second classes the earlier disposition's answers
and records two parts of them as unresolved: one of T-A5 (its note U-N6), answered here, and one of T-A8 (its note
U-N5), which is an owner decision and stays one.

The lab's own caveats stand and are not relaxed here: this was behaviour observed on those calls. It is not verifier
conformance, not end-to-end authorization assurance, and it discharges no requirement.

## What this change is

Documentation and tests, and one descriptive sentence in the coverage derivation that reaches no output. **No
contract, fixture, verifier, parameter, message, vendored source or measurement record is changed**, and no dependency
or workflow. The coverage receipt and its table are byte-identical. Each finding below was first read against the
contract, and then pinned by a test that runs against the contract as it was.

The contracts' own comments are deliberately left alone, although three of them carry sentences corrected below. A
comment is part of the source the compiler's metadata covers, so editing one changes the runtime code hash, which
every message names and which the lab pinned.

## The findings, one by one

Every test named is in
[`../generation-2-pq-verifier-recovery-closure/test/Gen2PqVerifierRecoveryClosure.test.ts`](../generation-2-pq-verifier-recovery-closure/test/Gen2PqVerifierRecoveryClosure.test.ts)
unless it says otherwise. Lab steps are named by vault and label, as in the lab's result tables.

| Id | The finding | Read from the source | What the suites showed before | The lab's observation | Disposition, and what was done |
| --- | --- | --- | --- | --- | --- |
| **V-A1** | The verifier-recovery README listed in one sentence that, with the verifier answering again while a replacing request is pending, a second replacing initiation is refused as `VerifierAvailable`. Read as a statement about the pending request, that is not what happens | Both initiations begin in `_openRequest`, whose second check, after the deadline, is `if (recoveryIsLive()) revert RecoveryLive();`. The availability probe, the only place `VerifierAvailable` is raised, comes later, in `_requireUnavailableAndSane`. So a live request answers before the verifier is asked anything | One test tried the second initiation only after the guardians' withdrawal, and its title listed the two in the other order. Another showed `RecoveryLive` for both kinds of initiation, with the verifier dead. None tried it with the verifier answering again and the request still pending | Vault `ra`: `b4-second-replacing-initiation` refused as `RecoveryLive` with the verifier answering again; `b5`, the withdrawal, then `b5-replacing-initiation-after-the-withdrawal` refused as `VerifierAvailable` | **Corrected. The sentence was ambiguous, and one reading of it was wrong.** The README row and section 5 of [`VERIFIER_TRUST_BOUNDARIES.md`](VERIFIER_TRUST_BOUNDARIES.md) now give both answers and say when each applies. The older test's title now states its order. New test `V-A1`: in one vault, `RecoveryLive` while the request is live, with the verifier not answering and answering again, for both kinds of initiation, burning no nonce; then `VerifierAvailable` after the withdrawal; then, for a request left to expire, `RecoveryLive` in its last live second and `VerifierAvailable` in the second it expires |
| **V-A2** | The trust-boundaries document said that if the known answer is not a valid signature, the verifier in place always fails it "and the replacing path is open from birth" | `_requireUnavailableAndSane` puts the committed answer to two verifiers with opposite requirements. The verifier in place must **not** answer true to it, or the call is refused as `VerifierAvailable`. The incoming verifier **must** answer true to it, and must not to its damaged form, or the call is refused as `VerifierFailsKnownAnswers`. Before either, an answer whose hash is not the commitment is refused as `BadKnownAnswer`. A signature that is not valid passes the first for any correct verifier and fails the second for any correct verifier | No test built a vault that commits to a signature that is not valid | Vault `rk`: `k0-spend` accepted, so the verifier in place answers; `k0-replacing-initiation-with-the-committed-answer`, fully approved, to a working eligible verifier, refused as `VerifierFailsKnownAnswers`; `k0-replacing-initiation-with-the-valid-signature` refused as `BadKnownAnswer` | **Corrected. The sentence held of the availability test alone.** Section 1 now separates the two checks, and says what follows: no verifier that verifies correctly can be installed in that vault by this path, so once its own verifier stops it stays shut to every such verifier. It also says what is in fact open from birth, whether the verifier in place works or not: the path to eligible code that wrongly accepts that signature. Section 5 gains the situation and an eighth assumption, and the README says the same beside the probe allowance. Three new tests `V-A2`: the refusal under a verifier that works, with the same call refused as `VerifierAvailable` in a vault whose known answer is valid; a vault born over a dead verifier, where a fully approved initiation to each of two working eligible verifiers is refused and its twin with a valid known answer accepts the initiation; and the path that is left, to the suite's weak fixture, opened on ECDSA signatures alone under a verifier that works and under a dead one, where the guardians cannot withdraw it, and refused as `VerifierAvailable` in a twin with a valid known answer |
| **V-C13** | The trust-boundaries document said that when a request recorded during an outage is still pending and the verifier answers again, "the credential and the guardians each have a refusal that works by then". The README said the request executes "if nobody cancels". Neither said that the credential may have no cancellation left | `cancelRecovery` refuses as `ChallengeExhausted` when `challengesUsed >= challengeLimit`, before it reads a nonce or a signature. The count returns to zero only inside `executeRecovery`. `executeRecovery` checks the request, its window and the incoming credential's proof by the verifier the request names; for a replacing request it asks the verifier in place nothing | The suite showed the count exhausted with the verifier dead, a cancellation accepted with the verifier answering again and the count unspent, and an execution when nobody cancelled. It did not show the two together: the count spent **and** the verifier answering again. Its test of a limit of zero ran over a dead verifier only, though its title said "dead or not" | Vault `ra`: `b11a-classical-cancellation-with-the-count-spent` refused as `ChallengeExhausted`; `b11a-quorum-withdrawal` accepted in the same state; `b11a-execution-with-the-count-spent` accepted, replacing a verifier that was answering | **Qualified, in both documents and in the suite's own comment.** The credential's refusal is now stated with its condition: only while its count for the epoch is not spent, and never with a limit of zero. The guardians' withdrawal is named as the one refusal left in that case, and the absence of a re-test at execution is stated as what it is: the executing call asks nothing of the verifier in place. Two new tests `V-C13`. With the count spent and the verifier answering again, the cancellation is refused and the withdrawal accepted; then, the guardians not withdrawing, the request is executed in the block after the verifier in place answered a spend at maturity. And with a limit of zero and the verifier answering again, the cancellation is refused and the request is executed. The older test's title now says what it ran |
| **T-A5** | The earlier disposition said the error arguments were stated for the delayed-recovery and guardian closures. The lab found them in the guardian closure's README only | In the guardian and delayed-recovery closures, `_requireGuardian` reverts with the roster seat it was handed, and `_requireIncoming` with the incoming seat in `rotateGuardians` and a literal 0 for the incoming credential. The verifier-recovery closure declares `BadIncomingSignature()` and `IncomingPqRejected()` with no argument | Every suite read error names only. No test read an argument | Stateful conformance 03, note U-N6 and source row `S-A5-recovery`. Measured there, for an incoming seat: guardian closure `g4-roster-incoming-seat-proved-by-another` as `BadIncomingSignature(2)` and `g4-roster-incoming-seat-pq-by-another` as `IncomingPqRejected(2)`; delayed recovery `r16-roster-incoming-seat-proved-by-another` as `BadIncomingSignature(1)` and `r16-roster-incoming-seat-pq-by-another` as `IncomingPqRejected(1)`. For an incoming credential: `g4-possession-by-another` and `r6-execution-ecdsa-by-another` as `BadIncomingSignature(0)`, `r1-other-possession` as `IncomingPqRejected(0)` | **Completed.** The delayed-recovery README now states the convention in its table, with what a 0 means from each function. The verifier-recovery README states where it differs. The earlier disposition's row is corrected in place. One new test `T-A5` in each of the three suites reads the arguments from the revert data: a guardian's seat under approving seats 1 and 2, so that a seat is told apart from a position; each incoming seat in a roster replacement; 0 for the incoming credential; and, in the verifier-recovery closure, no argument, by the call and by the declaration |

## Adjacent statements, corrected

Each of these said more than the contract does, in the same way as a finding above. Only the wording is changed.

| Where | It said | Why that was not accurate | It now says |
| --- | --- | --- | --- |
| Verifier-recovery README, narrowing 2 | "While the verifier works, this path does not exist" | The check is made when a request is opened. A request opened while the verifier failed can be executed after its delay though the verifier answers again | That while the verifier in place passes its known answer no replacing request can be opened, and that a request opened earlier can still be executed |
| The same, "What is left, exactly" | That the verifier in place must be unavailable, and that the weak verifier "cannot be reached while the verifier in place works" | What is checked is that it fails its known answer at initiation | That it fails its known answer when the request is opened, and that a request to the weak verifier cannot be opened while it answers |
| The same, "What the suite shows" | "A working verifier cannot be replaced by this path whatever is signed" | The suite shows a replacing **initiation** refused. The same README shows a verifier that is answering replaced | That a replacing initiation is refused while the verifier in place answers its known answer |
| The same | "The probe cannot be starved, at any gas limit" | The suite tries a list of gas limits. The lab notes that the band just above the allowance was not tried (its V-C6) | That the probe is not starved at any gas limit the suite tries |
| The same, "What it cannot do" | "The verifier's code is pinned by hash, so its behaviour should not change" | Code that reads state answers differently under one code hash, as the suite's own switchable fixture does, and as section 5 of the trust-boundaries document already says | That the code is pinned, that code which reads state can answer differently later, and that nothing re-tests it |
| The same | "The credential's classical cancellation needs no verifier and still works" | Only while its count is not spent | The same, with the condition |
| The same, and assumption 6 of the trust-boundaries document | That under a dead verifier a request the guardians cannot withdraw "expires instead", or is "left to expire" | A replacing request is executed on the incoming credential's proof, which the incoming verifier checks. It expires only if nobody executes it | That a replacing request stands, can be executed after its delay on that proof, and expires if nobody executes it |
| Both documents, in several places | That a pending request "executes after its delay" | Execution needs the incoming credential's proof, inside the window, accepted by the verifier the request names | That it can be executed |
| Trust-boundaries document, section 1 | That if the known-answer key's blobs were malformed, "no verifier passes and the path never opens" | The same reasoning as V-A2: whether eligible code wrongly accepts need not turn on the key | That the same follows for every verifier that refuses such blobs, and that no suite runs that case |
| Trust-boundaries document, section 5 | A recovery is cancelled by the credential "counted" | The bound was not said | At most `challengeLimit` times in an epoch, and refused as `ChallengeExhausted` after |
| Titles and comments in the verifier-recovery suite | The sentences above, as the names of the tests that were cited for them; a second initiation listed before the withdrawal it follows; a limit of zero "with the verifier dead or not" | A title said more than its test runs | What each test runs. No assertion is changed by these |
| The coverage derivation, [`coverage.ts`](coverage.ts), on what decides this closure's verifier | That a recovery can replace the verifier "only while the verifier in place fails a known answer" | The test is made when the request is opened, not when it executes | That the request must have been opened while the verifier in place failed it, and that neither known answer is tested again at execution. The receipt and its table do not carry that sentence and are byte-identical |

## Read, and left as they are

| What | Why it is left |
| --- | --- |
| Three comments in `VaultPqVerifierRecoveryClosurePrototype.sol`: at its head, "a working verifier cannot be replaced by this path"; on `cancelRecovery`, "it works when the verifier is dead"; on `cancelRecoveryByQuorum`, "the request expires" | The same overstatements as above. Not edited: a comment changes the code hash. The READMEs carry the corrections. Whether to carry them into the comments is listed below |
| The section title "The probe cannot be starved" | It states what the guard is for, and the paragraph under it says what the suite does. What the suite shows is corrected above. Where the least allowance lies, and whether the probe is funded at every gas limit above it, is not measured here or by the lab (its open question `G2V2-U3`) |
| Trust-boundaries document, section 1: a bad hash in the eligible set "is a downgrade path that exists from birth" | In the verifier-recovery closure that path is also gated by narrowings 2 and 3. The sentence errs toward caution, and the verifier closure's ablation is what it cites |
| The verifier replacement closure's README | Read for the same class of statement. Its "no downgrade" is stated beside "admissible is not sound" and the ablation that carries it out. Nothing found to correct |
| The lab's measured statements V-C1 to V-C12, V-C14 and V-C15 | Accepted as evidence that, on those calls, the closures did what their sources say. Nothing is changed on their account, and nothing is claimed from them beyond what the lab claims |
| The lab's notes V-N1 to V-N8 | Notes, not requests. The two closures' different names for one rule (`VerifierNotAdmissible`, `VerifierNotEligible`) are part of what the lab pinned. The order of checks before any signature is the contract's, and the README still does not list all of it |
| Stateful conformance 03, note U-N5: whether a superseded party may be appointed again | An owner decision that section 6 of the trust-boundaries document already lists. Nothing here bears on it |

## Decisions that remain the owner's

Nothing here decides any of these, no new architectural one is raised, and no change to a contract is proposed. The
first three are decisions 1, 5 and 4 of section 6 of [`VERIFIER_TRUST_BOUNDARIES.md`](VERIFIER_TRUST_BOUNDARIES.md).
The fourth is the open genesis row that its sections 1 and 4 name. They are repeated because a finding above bears on
them. The fifth is housekeeping.

| # | Decision | What the findings add |
| --- | --- | --- |
| 1 | Should a replacing request be re-tested for availability at execution? | The baseline is now shown in the case the question turns on: with the credential's count spent, only the guardians' withdrawal can refuse a request recorded during an outage, and executing it replaces a verifier that is answering |
| 2 | Is a count the right form of the classical cancellation bound? | The count is one per epoch, shared by every request. Cancellations spent on earlier requests leave none for a later one |
| 3 | Should the guardians be able to withdraw a request while the verifier in place is dead? | Nothing new. With the count spent and the verifier dead, nobody can refuse a request: it is executed on the incoming credential's proof, or expires |
| 4 | The unsigned genesis, row `G2-PQ-GENESIS`, open | The known answer is one more genesis input whose error is silent: an invalid one refuses nothing at birth and shows only when a replacement is attempted |
| 5 | Should the three comment sentences in the contract be corrected? | It can only be done in a revision that changes the code hash, which makes every message differ and, by the lab's own rule, makes its evidence describe an earlier revision. Not done here |

## What this changes for the lab's evidence

Nothing the lab's harness executes is changed: every contract, fixture, build configuration, measurement record and
vendored source it pinned has the bytes it read. So its rule for a new study, a change to a closure's functions or
messages, to the verifier pin or to the vendored sources, is not met by this change.

Five documents it pinned are changed, which is the purpose: the READMEs of the guardian, delayed-recovery and
verifier-recovery closures, the trust-boundaries document and the earlier disposition. Its evidence describes those
documents as they stood at the revisions it read, and those revisions stay fetchable.

## What must not be said on the strength of this

- Not that either recovery closure is correct, safe or audited, or that any requirement is met. These are tests of
  research prototypes on a local simulated EVM.
- Not that the corrected sentences are now complete. They say what the contract does on the paths the suites and the
  lab reached.
- Not that anything untried is refused. The lab's list of what it did not cover stands, and this change covers none
  of it beyond the tests named above.

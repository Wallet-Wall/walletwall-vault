# Verifier trust boundaries in the experimental closures

> **EXPERIMENTAL.** A review of research prototypes: the verifier replacement closure and the verifier-independent
> recovery closure. It selects no verifier, no parameter and no governance model, and it admits nothing: Generation 2
> stays `GEN2_NOT_ADMITTED`. Where it says "would be necessary", it describes work that has not been done.

Both closures are kept as they were published, as the baseline this review is about. Nothing here changes either
contract.

Sections 1, 5 and 6 were corrected after the WalletWall Quantum Lab's verifier conformance 02. What was wrong, what
each now says and the test that pins it is in
[`QUANTUM_LAB_VERIFIER_02_STATEFUL_03_DISPOSITION.md`](QUANTUM_LAB_VERIFIER_02_STATEFUL_03_DISPOSITION.md).

## 1. What must be trusted at genesis

Genesis is the deployment call. It is unsigned: nothing on chain checks any of what it names, and whoever makes the
call names all of it.

| Named at genesis | In which closure | What trusting it means | What happens if it is wrong |
| --- | --- | --- | --- |
| The credential and, where there is one, the guardian roster | all | That these are the parties who should hold the vault | The wrong parties hold it from birth |
| The verifier in place | all | That this code verifies ML-DSA-65 correctly | Every post-quantum check in the vault is whatever that code says |
| The eligible set: two runtime code hashes, the first being the birth verifier's | verifier, verifier-recovery | That every implementation named is correct. The set is two immutables: it cannot grow and it cannot shrink | A bad hash in the set is a downgrade path that exists from birth and cannot be removed. The verifier closure's ablation carries this out |
| The known answer: a key, by handle and blob code, and the hash of one signature | verifier-recovery | That the signature really is a valid ML-DSA-65 signature by that key over the fixed message | If it is not a valid signature, the two checks that use it go opposite ways. A verifier in place that verifies correctly always "fails" it, working or not, so the availability test never refuses: from birth no replacing initiation is stopped as `VerifierAvailable`. But the incoming verifier is put the same answer and must accept it, so one that verifies correctly is refused as `VerifierFailsKnownAnswers`, and a valid signature offered instead is refused as `BadKnownAnswer`, because it is not the one committed. That vault can never move to a verifier that verifies correctly by this path. No other act uses the known answer, so while its own verifier answers the vault works as before; once that verifier stops, it stays shut to every such verifier. What is open from birth, whether the verifier in place works or not, is only the path to eligible code that wrongly accepts that signature and refuses it with one bit changed. If the key's blobs were malformed, the same follows for every verifier that refuses them: it answers true to the known answer in neither role, so the availability test never refuses and the qualification always does. No suite runs that case |
| `probeGas` | verifier-recovery | That it is more than one verification costs, and stays so | Too low: a working verifier looks unavailable, and the path is open under a healthy verifier. A later change to gas costs could do the same to a value that was right at birth |
| `recoveryDelay`, `recoveryExpiry`, `challengeLimit` | recovery closures | That they suit the vault | They are experimental inputs. None is proposed |
| The asset | all | That it is the token meant, and that it reports transfers honestly | Not examined by any suite |

Two things are **not** trusted at genesis and are read from the chain instead: the code hash of a verifier that is
offered later, and the code of the blobs a key handle names.

What would close the genesis line is a signed genesis, row `G2-PQ-GENESIS`, and nothing here supplies it.

## 2. Availability is not correctness

The closures test three different things about a verifier, and it matters which is which.

| Property | The question | How a closure tests it | What the test cannot tell |
| --- | --- | --- | --- |
| **Eligibility** | Is this the code that was named? | Its runtime code hash is in the set fixed at birth, and its address is not retired | Whether the code is right. Eligibility is identity |
| **Availability** | Does it answer? | The verifier in place is put the known answer, with a fixed gas allowance the caller provably supplied. It is available if it answers true | Whether it answers **correctly** to anything else. A verifier that answers the known answer and refuses every real signature is "available" and strands the vault. A verifier that answers true to everything is "available" too |
| **Sanity** | Does it tell one good signature from one bad one? | An incoming verifier must answer true to the known answer and must not answer true to it with one bit changed | Anything those two questions do not reach. The verifier-recovery closure's ablation builds a verifier that passes both and accepts forgeries |
| **Correctness** | Does it accept exactly the valid ML-DSA-65 signatures, for every key, message and context? | **Nothing in any closure tests this, and nothing on chain can** | |

So:

- An **unavailable** verifier can be perfectly correct. Unavailability is a liveness failure.
- An **available** verifier can be wrong. Availability says the code ran and said yes once.
- Replacing an unavailable verifier trades a liveness failure for a dependence on the incoming verifier's
  correctness, at the moment when nothing else can check it. That is why the incoming verifier is said to validate
  its own installation.

The Quantum Lab's verifier conformance studies measure the pinned verifier's behaviour on finite inputs. That is
evidence about correctness on those inputs. It is not a review and not a proof, and it says nothing about any other
code hash.

## 3. Governing eligibility and retirement

Today: the eligible set is fixed at an unsigned genesis and never changes; a replaced verifier is retired by address
and its code stays eligible; nobody governs either after birth. That is the most restrictive model that still allows
a replacement, and it is what makes "no downgrade" hold against the credential and the guardians. Its costs are
stated in both READMEs: a set that cannot shrink keeps an implementation found unsound eligible, and a set that
cannot grow cannot take in a fixed one.

How eligibility **should** be governed is not decided here. These are the shapes it could take, and what each would
need. Each is an owner decision.

| Model | Who can change the eligible set | What it buys | What it costs, and what it would need |
| --- | --- | --- | --- |
| **Fixed at genesis** (the baseline) | Nobody | No downgrade by any party, ever. Nothing to govern | Cannot remove an unsound implementation or add a repaired one. The only way out is a migration, which needs a decision on what a destination must be |
| **Shrink only** | A hybrid-authorized act may strike a code hash; none may add | An implementation found unsound can be retired without a migration | A strike is a refusal-like power that can also strand: striking the verifier in place, or the last eligible alternative, closes the vault. It would need a rule for who may strike, and for the last entry |
| **Grow under a provenance root** | A root the vault names at birth attests new code | The kernels' own model (`G-VERIFIER-ADMISSION-PROVENANCE`): eligibility follows a reviewed registry | The root becomes the trust anchor and a dependency. PQR-8 forbids a mandatory path that depends on WalletWall's continued operation, so the root could not be an organization's service. And in the coverage matrix the kernels' root creates only a classical attestation, so the root itself would have to be made sound first |
| **Grow by the vault's own authority** | The credential and a guardian quorum together, hybrid, with a delay | No external dependency | A set the vault's own parties can widen is a downgrade path for whoever holds their keys. It is the thing PQR-5 forbids unless the new code's profile is read from the code, which nothing on chain can do for correctness |

Retirement has the same question in a smaller form: today it is by address and automatic. Retiring by code hash is
"shrink only" above.

**A recommendation, not a decision:** keep the eligible set fixed at genesis for the experimental line, because it
is the only model here whose no-downgrade property needs no trusted party; treat "shrink only" as the first
governance mechanism worth prototyping, since retiring unsound code is the need the baseline cannot meet; and leave
any way to grow the set until there is a signed genesis and a reviewed class to anchor it.

## 4. What independent assurance would be necessary before production admission

None of it exists. The requirement lists it (PQR-10) and the order it must come in: review, then remediation with
the final verifier selection, then verification of the remediation, then the contract audit, then the production
admission review. For the verifier trust boundaries specifically, that means at least:

| Needed | Why the prototypes cannot stand in for it |
| --- | --- |
| **An independent cryptographic review of the verifier implementation**, findings closed and re-verified | The pinned verifier is third-party and unreviewed. The verifier spike records hostile and degenerate keys it accepts |
| **A review of the verifier's composition with the vault**: the message encodings, the contexts, the code-hash pinning, the gas forwarded to it, what a revert and a false each mean | The closures show these behave as their suites say. No one independent has examined whether they are the right things to do |
| **Agreement with at least two independent implementations**, on vectors that include malformed and adversarial inputs | The suites compare with one independent implementation on some paths, and the lab's conformance work is on finite inputs |
| **Provenance for every component**, with no component lacking source | The verifier's helper is deployed from bytecode held in the spike, and its address is part of the verifier's runtime code |
| **Key registration that refuses degenerate keys**, and a key identity that does not depend on a verifier's storage format | PQR-9 is open. Here "the same key" is "the same blob code" |
| **A signed genesis** | Section 1: everything else rests on what genesis names |
| **Code identities of the required strength** | 256-bit Keccak hashes give 128 bits of collision strength, where section 5b of the requirement asks for 384-bit commitments |
| **A stated failure model for the primary verifier, and an emergency path independent of it**, the cryptographic assumption family included | Section 6a. The verifier-independent recovery is not this: every eligible verifier here is one implementation of one scheme |
| **An adversarial suite with a positive control for every refusal, mutation adequacy, and CI that runs them** | The closures have suites and a hosted job. They have no mutation adequacy, and the job is regression coverage of prototypes |
| **Evidence on the networks the vault would run on** | Every gas figure here is from a local simulated EVM |

## 5. Recovery availability: what is verified, and what is assumed

Verified, by the suites named:

| Situation | Behaviour | Where |
| --- | --- | --- |
| The verifier in place is unavailable | The vault cannot spend, recover or replace under it. The replacing path opens; a request is recorded; after the delay the credential and the verifier are installed together | verifier-recovery |
| No eligible replacement is available | The vault stays shut, whatever is signed. Nothing is installed | verifier-recovery |
| A recovery is cancelled | By the credential, classically, with the verifier dead or not, at most `challengeLimit` times in an epoch: with that count spent, or a limit of zero, its cancellation is refused as `ChallengeExhausted`. By the guardians, only while the verifier in place answers | both recovery closures |
| A recovery expires | It is refused at the second its window closes, installs nothing and blocks nothing | both |
| The verifier answers again while a replacing request is pending | The credential spends again, and the guardians can withdraw the request. While the request is live, a second initiation of either kind is refused as `RecoveryLive`, whether the verifier answers or not: an initiation checks its own deadline first and a live request second. Once it has been withdrawn or cancelled, or has expired, an otherwise valid replacing initiation is refused as `VerifierAvailable` while the verifier in place passes its known answer. The credential can cancel the request only while its count is not spent. **Unless the guardians withdraw it, or the credential cancels it with a cancellation it still has, the request can be executed after its delay, on the incoming credential's proof, and that replaces a verifier that is answering** | verifier-recovery |
| The known answer committed at birth is not a valid signature | A replacing initiation to a verifier that works is refused as `VerifierFailsKnownAnswers`, under a verifier in place that works and under one that is dead: that vault cannot be moved to a working verifier. An initiation to the suite's weak fixture, eligible code that accepts that signature and every forgery, is accepted on ECDSA signatures alone, under a verifier in place that works and under one that is dead | verifier-recovery |
| Guardian authority changes while a recovery is pending | A roster replacement is accepted unless it would seat the request's incoming credential; the request survives it and executes | delayed recovery |
| Credential authority changes while a recovery is pending | Only an executed recovery changes the credential. While a request is live, no second request of either kind is accepted | both |

Unresolved availability assumptions, each stated because nothing here discharges it:

1. **At least one eligible verifier works.** If none does, the vault is closed for good. That is the emergency escape,
   and the requirement keeps the generation blocked without one.
2. **A verifier that answers its known answer is a working verifier.** One that answers it and refuses everything else
   is "available" and strands the vault.
3. **Availability at initiation still means something at execution.** It is tested once: executing a replacing request
   asks nothing of the verifier in place. A request recorded during an outage can be executed after the delay even if
   the verifier has recovered. By then the guardians' withdrawal works again, because the verifier that checks it
   answers. The credential's cancellation works only while its count for the epoch is not spent: with the count spent,
   or a limit of zero, it is refused as `ChallengeExhausted`, and the guardians' withdrawal is the one refusal left.
   Nothing makes either party use a refusal it has.
4. **`probeGas` stays more than a verification costs.** A repricing of the opcodes the verifier uses could make a
   working verifier fail the probe.
5. **A dead verifier stays dead in the way it was probed.** A verifier's code is pinned by hash, so its behaviour can
   change only through state it reads. The pinned verifier reads its helper and the key blobs.
6. **The guardians can withdraw a request.** Only while the verifier in place answers. Under a dead verifier a request
   they regret can only be cancelled by the credential, a counted number of times. Otherwise a replacing request
   stands: it can be executed after its delay on the incoming credential's proof, which the incoming verifier checks,
   and expires if nobody executes it.
7. **Block time is honest enough.** The delay and the window are read from the chain's clock.
8. **The known answer committed at birth is a valid signature.** Nothing on chain checks it. If it is not, no verifier
   that verifies correctly can be installed by the replacing path, so a vault whose verifier stops answering cannot be
   given a working one, and the availability test refuses nothing from birth (section 1).

## 6. Decisions that are the owner's

| # | Decision | The baseline today | Why it is a decision and not a fix |
| --- | --- | --- | --- |
| 1 | Should a replacing request be re-tested for availability at execution, and refused if the verifier in place answers again? | Tested at initiation only. After that a request can be refused by the guardians' withdrawal, or by the credential's cancellation while its count is not spent | Re-testing is stricter against downgrade and gives a verifier that can answer one question a way to block its own replacement for ever |
| 2 | How is the eligible set governed after birth? | Not at all | Section 3 |
| 3 | May a superseded credential or roster be appointed again? | Yes, by the current quorum on fresh proof | Forbidding it needs a permanent record of every retired key, and takes away a quorum's way back to a credential that was replaced by mistake |
| 4 | Should the guardians be able to withdraw a request while the verifier in place is dead? | No | It would need their signatures checked by a verifier other than the one in place, which is the self-validation question again |
| 5 | Is a count the right form of the classical cancellation bound? | A count, with elapsed time accounted beside it, by the direction of 19 December 2026 | Already directed for the experimental line. Listed because the admitted bound is still unselected |
| 6 | What failure model does the emergency escape answer to? | None stated | Nothing can be built until it is |

# Generation 2: the post-quantum verifier replacement closure

> # EXPERIMENTAL · NOT AUDITED · NOT PRODUCTION · NO DEPLOYMENT · NOT A KERNEL CANDIDATE · NOT ADMITTED
>
> A research prototype on a local simulated EVM, against a local mock asset. Nothing was deployed. It changes no
> contract, no candidate, no admission row and no production gate, and it changes no verdict: Generation 2 stays
> `GEN2_NOT_ADMITTED`, its development program stays BLOCKED, and the requirement stays **Specified**.
>
> **It meets no requirement.** It shows one more mechanism working, under the same stated and unestablished trust
> model as the spend closure, and it selects no verifier.

In the four closures beside this one the verifier is fixed at construction. Here it can be replaced. That is the most
dangerous authority a vault of this kind has: whoever chooses the verifier chooses what a post-quantum signature
is. The requirement names the path ("Verifier replacement and arming: replaces what checks the post-quantum factor")
and forbids the obvious abuse of it (PQR-5: no act, verifier replacement included, may remove the post-quantum
requirement or add a path of lower strength, and a profile is read from code, never from a signed label).

## What it is

[`contracts/VaultPqVerifierClosurePrototype.sol`](contracts/VaultPqVerifierClosurePrototype.sol): one credential, and
two state-changing functions and no others: `spend` and `replaceVerifier`.

A replacement must satisfy **all five**:

| # | Condition | How it is enforced |
| --- | --- | --- |
| 1 | **The credential authorizes it, with both factors, under the verifier in place** | Its ECDSA signature, and its ML-DSA-65 signature verified by the current verifier, over a message naming the incoming verifier, its code hash and the handle the key has there |
| 2 | **The incoming verifier is admissible, read from its code** | Its runtime code hash must be one of two fixed at this vault's birth. They are immutables: nothing writes them, and no signature can widen the set |
| 3 | **Continuity is proved under the incoming verifier** | The credential's ML-DSA-65 key must verify, by the incoming verifier, over a message naming it and the next verifier generation |
| 4 | **The key does not change** | The key published under the incoming verifier must be the same expanded key, by the code of its blobs |
| 5 | **No return** | A verifier that was replaced is never admissible again at that address |

Conditions 2, 4 and 5 are read from the chain **before any signature is looked at**. That is what makes them hold
against the credential itself: a verifier that answers true to everything is refused even when the credential fully
authorizes the move.

Every message names the verifier, its code hash and the verifier generation, so a replacement kills everything signed
under the superseded verifier.

Three signatures arrive: one ECDSA and two ML-DSA-65. The ECDSA key does not change in a replacement, so
it signs once, over the authorization. The ML-DSA-65 key signs twice because two different verifiers each have to say
yes.

Built under the kernel build constraints: solc 0.8.24, optimizer 200 runs, the legacy pipeline, no `DELEGATECALL`.

## What it cannot do, stated

| Limit | Why | What would lift it |
| --- | --- | --- |
| **A vault whose verifier is dead cannot replace it by this path** | Condition 1 needs the current verifier's yes. A verifier that reverts, or a hostile one that refuses, blocks its own replacement. The suite shows a vault born over a dead verifier: it can neither replace nor spend | On the kernels, a recovery that carries a replacement verifier (`I-NO-CIRCULAR-ESCAPE`). Not built here. The requirement's emergency escape (section 6a) is a further thing again, and nothing here supplies it |
| **The admissible set cannot shrink** | It is two immutables. A code hash found unsound stays admissible at any new address; only the replaced *address* is retired | A migration to a vault with another set. Whether a set should be revocable, and by whom, is a decision |
| **Admissible is not sound** | Admissibility here means "this code hash was named at birth". Genesis is unsigned, so whoever deploys the vault names the set. The ablation shows a vault born with an always-true verifier's hash in its set moves to it and then spends on ECDSA alone | A signed genesis (`G2-PQ-GENESIS`), and a reviewed class to name (PQR-3, PQR-10) |
| **Two implementations at most, of one key format** | Condition 4 compares blob code, so the incoming verifier must store an expanded key the same way. A second implementation with another key format could not be reached by this rule | A key identity that does not depend on a verifier's storage format (PQR-9) |
| **No delay and no second party** | A replacement takes effect at once on the credential's word. On the kernels it is hybrid as well, and admissibility comes from a provenance root | Whether a replacement should wait, or need the guardians, is a decision |

## What the suite shows

[`test/Gen2PqVerifierClosure.test.ts`](test/Gen2PqVerifierClosure.test.ts), 19 tests. Four deployments of the pinned
verifier and two stubs, two holders with real keys.

| Claim | How it is shown |
| --- | --- |
| A valid replacement succeeds | All three signatures: the verifier is replaced, its generation advances, the ECDSA key and the ML-DSA-65 key are the same, and the credential spends under the new verifier |
| Classical-only replacement fails | The ECDSA signature valid and no ML-DSA-65 signature under the verifier in place: refused by the post-quantum check. No signature under the incoming verifier: refused by the continuity check |
| The authorization is hybrid | Both ML-DSA-65 signatures valid and the ECDSA signature missing, or another holder's: refused |
| **No downgrade** | A verifier that answers true to everything, fully authorized by the credential with every signature it can make, is refused as not admissible, and is never asked. A dead verifier and an address with no code are refused too |
| The set is the vault's | The pinned verifier built over another helper has another code hash. It is refused by a vault that did not name it and accepted by one that did |
| The key does not change | Naming another holder's key at the incoming verifier is refused before any signature is read, even with that holder's own valid continuity signature |
| Continuity is the credential's, in its own context | The authorization offered as continuity, the right message under the other context, and another holder's signature are each refused |
| An authorization is for one verifier, one vault, one nonce | For another deployment of the very same code, with the ECDSA leg re-signed, the ML-DSA-65 signatures are refused at each verifier. The same across vaults |
| The superseded verifier's signatures are dead | A spend signed before the replacement is refused, by the post-quantum check once the ECDSA leg is fresh |
| No return | After a replacement, a fully authorized move back to the first verifier is refused, though another deployment of the same code is accepted |
| A dead verifier strands the vault | Born over a verifier that reverts on everything, with a working one named as admissible: the fully signed replacement is refused, and so is a spend |
| A verifier that reverts and one that answers false refuse alike | At the verifier in place and at the incoming one, with nothing changed |
| The source states the lengths its encoder produces | A 332-byte head, a 444-byte spend message, a 464-byte replacement message and a 424-byte continuity message |
| The admissible set is the whole defence | The ablation above |

## Gas and limits, measured

[`MEASUREMENTS.json`](MEASUREMENTS.json), compared with a fresh measurement on every run. **Local simulated EVM. Not
a cost claim for any network. Base costs are not measured.**

| Quantity | Value |
| --- | --- |
| Gas used by a replacement (two ML-DSA-65 verifications, one at each verifier) | 3,695,159 |
| Least gas limit under which it completes | 3,695,159. One less, sent for real, is refused and changes nothing |
| Calldata of a replacement | 7,204 bytes |
| Gas used by a spend under the new verifier | 1,869,455 |
| EIP-7825 per-transaction gas cap | 16,777,216. Headroom: 13,082,057 |
| Closure runtime code | 8,050 bytes, against the 24,576-byte limit |

No message here carries a block time, so the record does not depend on the clock. It does depend on the addresses the
suite's deployments land at, so it is a record of this suite.

## On the coverage matrix

The matrix carries this closure beside the other four, counted apart from every kernel. `spend` and
`replaceVerifier`, the matrix's verifier-replacement class, read `EXPERIMENTAL_PQ_CHECK_UNREVIEWED`. The entry records
that this closure's verifier is not fixed at construction and what decides which verifier it can have. The matrix
reads the check by the verifier in place; the continuity check by the incoming verifier is this suite's to show.
Nothing is counted as verified, the sound register stays empty, and the kernels' count stays 0 of 59.

## What this rests on

The spend closure's trust model, unchanged, and **none of it established here**. For this closure every line of it is
about the admissible set:

| Assumption | Why it matters here | Requirement left open |
| --- | --- | --- |
| Every admissible verifier is a correct ML-DSA-65 verifier | Unreviewed. A replacement moves the vault's whole security to the incoming code | PQR-3, PQR-10 |
| Genesis names the right set | Unsigned | `G2-PQ-GENESIS` |
| A code hash identifies an implementation strongly enough | 256-bit Keccak. The pinned verifier's helper address is part of its runtime code, so one source built over another helper is another hash | `G2-PQ-DEPLOYMENT-IDENTITY` |
| A published key is a well-formed expansion, and the same blob code means the same key | Nothing on chain checks the first. The second is read from code hashes | PQR-9, `G2-PQ-KEY` |

## Reproducing

```bash
npx hardhat --config prototype/vnext-kernel/generation-2-pq-verifier-closure/hardhat.config.ts test
```

Or with the other closures and the verifier spike they call:

```bash
npx tsx prototype/vnext-kernel/generation-2-pq-coverage/run-closure-suites.ts
```

This suite has its own isolated build. Whether a CI job runs it is read from the workflow file into this closure's
matrix entry; see [`../generation-2-pq-coverage/`](../generation-2-pq-coverage/).

# Generation 2: the post-quantum guardian closure

> # EXPERIMENTAL · NOT AUDITED · NOT PRODUCTION · NO DEPLOYMENT · NOT A KERNEL CANDIDATE · NOT ADMITTED
>
> A research prototype on a local simulated EVM, against a local mock asset. Nothing was deployed. It changes no
> contract, no candidate, no admission row and no production gate, and it changes no verdict: Generation 2 stays
> `GEN2_NOT_ADMITTED`, its development program stays BLOCKED, and the requirement stays **Specified**.
>
> **It meets no requirement.** It shows two more mechanisms working, under the same stated and unestablished trust
> model as the spend closure.

The spend closure put an actual post-quantum check on the smallest asset-moving path, and the credential closure on
the first authority-changing one. This is the guardian plane: **recovery**, which replaces the credential, and
**roster replacement**, which replaces who can recover. On no kernel in the coverage matrix does either verify a
post-quantum signature, and on the two kernels in this tree both were carried out on classical signatures. Here
neither can be.

## What it is

[`contracts/VaultPqGuardianClosurePrototype.sol`](contracts/VaultPqGuardianClosurePrototype.sol): one credential, a
roster of three guardian seats with a threshold of two, and three state-changing functions and no others: `spend`,
`recover` and `rotateGuardians`.

| Act | Who must sign, each with an ECDSA key **and** an ML-DSA-65 key | ML-DSA-65 verifications in the call |
| --- | --- | --- |
| `recover` | two different guardian seats, over a message naming the incoming credential; and the incoming credential, proving possession in its own role | 3 |
| `rotateGuardians` | two different seats of the current roster, over a message carrying the whole incoming roster; and **every** incoming seat, proving possession in its own role | 5 |
| `spend` | the credential | 1 |

- **Mandatory post-quantum authorization for every party.** A missing ML-DSA-65 signature from any one approving
  guardian, or from any one incoming party, refuses the act. Each party is hybrid: its ECDSA signature is required
  too.
- **Proof of possession.** A quorum cannot install a credential, or seat a guardian, whose keys nobody proved.
- **Invalidation of superseded authority.** Every message names both generations and the party that signs. A
  recovery advances the credential generation; a roster replacement advances the guardian generation.
- **A quorum is two different seats.** Seats are given in strictly increasing order, so one guardian cannot count
  twice.
- **One holder, one place.** No key may sit in two seats, or in a seat and the credential, at birth or after.
- **The planes are separate.** The credential cannot recover or replace the roster. A guardian cannot spend. A
  recovery does not touch the roster, and a roster replacement does not touch the credential.
- **Roles, acts and contexts are separate.** Five ML-DSA context strings and five message types: an approval of a
  recovery is not an approval of a roster replacement, and an approval is not a proof of possession.
- **Fails closed**, as the spend closure does.

Built under the kernel build constraints: solc 0.8.24, optimizer 200 runs, the legacy pipeline, no `DELEGATECALL`.
The verifier is the verifier spike's pinned ML-DSA-65 implementation, unchanged.

## What it deliberately does not have

Each of these is a decision that is not this prototype's to take, so it is left out and named, not guessed.

| Left out | Why |
| --- | --- |
| A recovery delay and a cancellation | The kernels give the credential a window to cancel a recovery. A cancellation is refusal authority, and the requirement (section 2) bounds classical refusal **cumulatively**, with a bound that no decision has yet admitted. A post-quantum-signed cancellation avoids the classical bound but lets a stolen credential refuse forever, which is its own decision. Without either, **a quorum of this roster takes the vault at once**. That is this closure's stated trust, and it is weaker protection against a hostile quorum than the kernels' delay gives |
| What a quorum may choose | Here a quorum may install any credential that proves possession and is not already in the vault. Whether a recovery must be to a credential committed earlier is the kernels' `commitRecovery` question and is not settled here |
| A roster size or threshold other than 3 and 2 | Fixed, to keep the arithmetic under the gas cap visible. The measured cost below is what a larger threshold has to fit |
| Credential rotation, verifier replacement, policy, migration | Their own closures. Rotation is in the credential closure |
| An emergency escape | A lost quorum is lost, and a vault whose verifier breaks stays shut. Section 6a keeps the generation blocked without an escape, and nothing here supplies one |

## What the suite shows

[`test/Gen2PqGuardianClosure.test.ts`](test/Gen2PqGuardianClosure.test.ts), 32 tests, nine parties with real keys.

| Claim | How it is shown |
| --- | --- |
| A valid recovery succeeds | Two seats with both factors each and the incoming credential's proof: the credential is replaced, its generation advances, the roster is untouched, and the recovered credential spends |
| The superseded credential is rejected | After the recovery its pre-signed spend and its freshly signed spend are refused. With the new credential's ECDSA signature beside its old ML-DSA-65 signature, the refusal is the post-quantum check's |
| A valid roster replacement succeeds | Two seats of the current roster and all three incoming proofs: the roster is replaced, its generation advances, the credential is untouched, and the new roster recovers |
| The superseded roster is rejected | After the replacement its pre-signed approvals and its fresh ones are refused. With the new seats' ECDSA signatures beside its old ML-DSA-65 approvals, the refusal is the post-quantum check's |
| Classical-only recovery fails | Every ECDSA signature valid and no guardian ML-DSA-65 signature, from both seats or from one: refused by the guardian check. No incoming ML-DSA-65 signature: refused by the incoming check |
| Classical-only roster replacement fails | The same, and for each of the three incoming seats in turn |
| Every party is hybrid | Every ML-DSA-65 signature valid and any one ECDSA signature missing: refused |
| A quorum is two different seats | One seat twice, seats out of order, a seat that does not exist, and one guardian's approval offered for two seats are refused |
| Only guardians approve | An outsider's and the credential's signatures in a seat are refused, by the ML-DSA-65 check when the ECDSA leg is the seat's own |
| Possession is proved, by the named keys | A proof by another holder, a proof made in the guardian role, a guardian's approval offered as the proof, and a proof made for another seat are refused |
| An approval is for one act | Approvals for one incoming credential, one incoming roster, one vault, or the other guardian act are refused for another, by the ML-DSA-65 check once the ECDSA legs are signed for the act submitted |
| A recovery is good once | Replayed, it is refused; under the next nonce its ML-DSA-65 approvals are refused, and a fresh recovery is accepted |
| One holder, one place | A vault cannot be born, and a roster cannot be seated, with a key in two places. A recovery cannot install the credential in place or a sitting guardian |
| A verifier that reverts and one that answers false refuse alike | For a guardian's signature, the incoming credential's and an incoming seat's: a signature of the right length that does not verify (the verifier answers false) and one a byte short, a byte long or empty (it reverts) end in the same refusal, with nothing changed |
| The source states the length its encoder produces | Every message is measured: one 340-byte head under all five, and no other length is stated |
| The refusals are the ML-DSA check's | The same contract over a verifier that answers true to everything recovers and replaces its roster on ECDSA signatures alone |
| Refusals change nothing | After every refusal: credential, roster, both generations, both nonces, balance and verifier are unchanged |
| The error arguments are as the conventions below state | Read from the revert data: a guardian's seat in a recovery approved by seats 1 and 2, each incoming seat in a roster replacement, and a constant 0 for the incoming credential |

## Gas and limits, measured

[`MEASUREMENTS.json`](MEASUREMENTS.json), compared with a fresh measurement on every run. **Local simulated EVM. Not
a cost claim for any network. Base costs are not measured.**

| Quantity | `recover` (3 verifications) | `rotateGuardians` (5 verifications) |
| --- | --- | --- |
| Gas used | 5,546,405 | 9,540,083 |
| Least gas limit under which it completes | 5,554,100 | 9,540,083 |
| Calldata | 10,980 bytes | 18,436 bytes |
| Headroom under the EIP-7825 cap of 16,777,216 | 11,223,116 | 7,237,133 |

One below the least limit, sent for real, is refused and changes nothing. The closure's runtime code is 11,752
bytes, against the 24,576-byte limit.

**What the arithmetic says.** A verification costs about 1.9 million gas here, so one transaction under the cap
holds about eight. A roster replacement at threshold k with n seats needs k + n. Three seats at threshold two fit
with room. Five seats at threshold three would need eight, which by this arithmetic is close to the cap and is not
measured here, and anything larger would not fit in one call with this verifier. That is a design constraint for
the next increments (PQR-11), not a result about any network.

The figures depend on the addresses the suite's deployments land at, so they are a record of this suite, compared
exactly on every run, and nothing more general.

## On the coverage matrix

The matrix carries this closure beside the other two, counted apart from every kernel. Its three paths read
`EXPERIMENTAL_PQ_CHECK_UNREVIEWED`: `spend`, `recover` (the matrix's recovery class) and `rotateGuardians` (its
roster-replacement class). None is counted as verified, the sound register stays empty, and the kernels' count
stays 0 of 59.

## What this rests on

The spend closure's trust model, unchanged, and **none of it established here**.

| Assumption | Why it matters here | Requirement left open |
| --- | --- | --- |
| A published key is a well-formed expansion of a real ML-DSA-65 public key | Nothing on chain checks it, for the credential or for any seat. "Possession" means possession of a key **this verifier accepts**. A seat whose key admits forgery would be a seat anyone can fill | PQR-9, `G2-PQ-KEY` |
| The pinned verifier is correct | Unreviewed. The ablation in the suite shows the closure is worth exactly what its verifier is | PQR-3, PQR-10 |
| Genesis names the right credential and roster | Unsigned | `G2-PQ-GENESIS` |
| Code identities are strong enough | 256-bit Keccak hashes | `G2-PQ-DEPLOYMENT-IDENTITY` |
| A guardian quorum is honest | It can take the vault in one call. See the first row of "What it deliberately does not have" | `G2-PQ-GUARDIAN`, `G2-PQ-REFUSAL-BOUND` |

## Conventions, stated

Answering the WalletWall Quantum Lab's stateful conformance 02, whose findings are taken one by one in
[`../generation-2-pq-coverage/QUANTUM_LAB_STATEFUL_02_DISPOSITION.md`](../generation-2-pq-coverage/QUANTUM_LAB_STATEFUL_02_DISPOSITION.md).
This closure's contract is unchanged.

- **Deadlines are inclusive.** Every act is accepted in the second of its deadline and refused one second later.
- **A superseded credential or roster holds no authority.** Either can be appointed again only as any party can: by
  the current quorum, under the current generations, on its own fresh proof of possession.
- **Error arguments.** `BadGuardianSignature` and `GuardianPqRejected` carry the roster seat. `BadIncomingSignature`
  and `IncomingPqRejected` carry the incoming seat in a roster replacement, and a constant 0 for an incoming
  credential, which has no seat.

## Reproducing

```bash
npx hardhat --config prototype/vnext-kernel/generation-2-pq-guardian-closure/hardhat.config.ts test
```

Or with the other closures and the verifier spike they call:

```bash
npx tsx prototype/vnext-kernel/generation-2-pq-coverage/run-closure-suites.ts
```

This suite has its own isolated build. Whether a CI job runs it is read from the workflow file into this closure's
matrix entry; see [`../generation-2-pq-coverage/`](../generation-2-pq-coverage/).

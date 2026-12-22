# Generation 2: the post-quantum credential closure

> # EXPERIMENTAL · NOT AUDITED · NOT PRODUCTION · NO DEPLOYMENT · NOT A KERNEL CANDIDATE · NOT ADMITTED
>
> A research prototype on a local simulated EVM, against a local mock asset. Nothing was deployed. It changes no
> contract, no candidate, no admission row and no production gate, and it changes no verdict: Generation 2 stays
> `GEN2_NOT_ADMITTED`, its development program stays BLOCKED, and the requirement stays **Specified**.
>
> **It meets no requirement.** It shows one more mechanism working, under the same stated and unestablished trust
> model as the spend closure.

The spend closure ([`../generation-2-pq-spend-closure/`](../generation-2-pq-spend-closure/)) put an actual
post-quantum check on the smallest asset-moving path. This is the next step in the order the coverage matrix gives:
the first **authority-changing** path under the same check, credential rotation.

## What it is

[`contracts/VaultPqCredentialClosurePrototype.sol`](contracts/VaultPqCredentialClosurePrototype.sol): the spend
closure with the credential moved from immutables into storage, and one more function. Two state-changing functions
and no others: `spend` and `rotateCredential`.

A rotation needs **four signatures over one act, in two roles that cannot stand in for each other**:

| Role | Signs | With |
| --- | --- | --- |
| The outgoing credential authorizes | the rotation message, which names the incoming credential | its ECDSA key and its ML-DSA-65 key |
| The incoming credential proves possession | the same act under the incoming role: a different message type and a different ML-DSA context | its ECDSA key and its ML-DSA-65 key |

- **Mandatory post-quantum authorization.** Without the outgoing ML-DSA-65 signature, or without the incoming one,
  the rotation is refused. Each role is hybrid: the ECDSA signature is required too.
- **Proof of possession of the replacement credential.** The outgoing credential cannot rotate the vault to keys
  nobody proved. The incoming credential's key identity is read from the chain when the rotation executes.
- **Invalidation of superseded authority.** Every message names the credential generation and the credential that
  signs. A rotation advances the first and replaces the second, so nothing the old credential signed, before or
  after, is good again.
- **Separate nonce domains** for spending and for the credential.
- **Fails closed**, as the spend closure does.

It is built under the kernel build constraints: solc 0.8.24, optimizer 200 runs, the legacy pipeline, no
`DELEGATECALL`. The verifier is the verifier spike's pinned ML-DSA-65 implementation, unchanged.

## What the suite shows

[`test/Gen2PqCredentialClosure.test.ts`](test/Gen2PqCredentialClosure.test.ts), 21 tests, three credentials with
real keys.

| Claim | How it is shown |
| --- | --- |
| A valid rotation succeeds | Both factors of the outgoing credential and both of the incoming one: the credential is replaced, the generation advances, and the new credential spends |
| Classical-only rotation fails | Both ECDSA signatures valid and no outgoing ML-DSA-65 signature: refused by the outgoing check. The outgoing credential fully valid and no incoming ML-DSA-65 signature: refused by the incoming check. A bit flipped in either: refused |
| Each role is hybrid | Both ML-DSA-65 signatures valid and either ECDSA signature missing: refused |
| Possession is proved, by the named keys | Naming one holder's keys with a proof by another holder's real keys is refused, for each factor |
| The roles are separate | The outgoing signature offered as the incoming proof, the reverse, the incoming key over the outgoing message, and the right message under the other role's context are each refused |
| A proof is for one act | A proof made for another vault, and an authorization made for a different incoming credential, are refused |
| Superseded authority is invalid | After a rotation the old credential's pre-signed spend, its freshly signed spend and its rotations are refused. With the new credential's ECDSA signature beside the old credential's ML-DSA-65 signature, the refusal is the post-quantum check's |
| Replay fails | A rotation's signatures replayed are refused, and under the next nonce the old signatures are refused by the generation they name |
| Refusals change nothing | After every refusal: credential, generation, both nonces, balance and verifier are unchanged |
| A revert and a false refuse alike | The pinned verifier answers false to a signature of the right length that does not verify, and reverts on any other length. Both are shown on the verifier itself. A spend is refused by `PqRejected` either way, and each leg of a rotation by its own check. A closure built over a verifier that itself reverts, answers false, or answers anything but exactly true refuses both functions. Nothing changes, and the same vault then accepts the honest rotation |
| The source states the lengths the encoder produces | The 332-byte head, the 444-byte spend message and the 496-byte rotation and possession messages are measured, and every length the source states is compared with them |

## Gas and limits, measured

[`MEASUREMENTS.json`](MEASUREMENTS.json), compared with a fresh measurement on every run. **Local simulated EVM. Not
a cost claim for any network. Base costs are not measured.**

| Quantity | Value |
| --- | --- |
| Gas used by a rotation (two ML-DSA-65 verifications) | 3,671,646 |
| Least gas limit under which it completes | 3,671,646. One less, sent for real, is refused and changes nothing |
| Calldata of a rotation | 7,364 bytes |
| EIP-7825 per-transaction gas cap | 16,777,216. Headroom: 13,105,570 |
| Closure runtime code | 7,254 bytes, against the 24,576-byte limit |

A guardian quorum of k signers, each with a post-quantum leg, would cost about k more verifications in one call.
That is the arithmetic the next increments have to fit under the cap, and it is not measured here.

The figures depend on the addresses the suite's deployments land at, so they are a record of this suite, compared
exactly on every run, and nothing more general.

## Independent conformance evidence for the verifier, and what it is not

The WalletWall Quantum Lab tested the verifier both closures call, as bytes, in its increment "Gen-2 verifier
conformance 01". It is pinned here by content, not by a moving reference:

| | |
| --- | --- |
| Repository | `Wallet-Wall/walletwall-quantum-lab`, draft pull request 24 (not merged when this was written) |
| Commit read | `f1fd6a7bd578b60c781a48d40281fce425ff2d20`; the evidence was produced from `076f7a9aa5f5dbed412d1a5ace5546c2b0e20db2` |
| Evidence package | `evidence/gen2-verifier-conformance-01`, identity (SHA-512) `34feefe6a5571b7cd3a03503211ff29dc78221226a92eea8c512b02e976669756f609d4ad6518f6ea63be627bce63f2585ea6ab74cc670577d96c4fc2bdb22e5` |
| Record and handoff | `research/GEN2-VERIFIER-CONFORMANCE-01.md`, `research/gen2-verifier-conformance-01-handoff.md` |
| Vault revisions it read | `477da34101af4e5b7ffe570359df9966053a1ba7` (the verifier spike and the spend closure) and `29d88794658906430fcc6ada92dd0da71976b982` (the credential closure), each file pinned by SHA-512 |

What that evidence reports, in its own terms: the lab rebuilt the verifier from this repository's vendored sources
and got the digests `../pq-verifier-spike/results/build.json` records; all 225 NIST ACVP and Wycheproof ML-DSA-65
cases gave the same answer on it as in the lab's earlier sealed study; 24 valid signatures over the messages these
closures compute were byte-identical from six implementations and a seventh library, and accepted by all; none of
195 invalid cases was accepted by anyone; and a signature of the wrong length makes the verifier revert where a
signature that merely fails makes it answer false.

**It is verifier conformance, on finite inputs. It is not end-to-end authorization assurance, and it is not a
review.** The lab executed no spend and no rotation and says so; it called only the view functions that return a
message. Whether the closure handles the verifier's answers correctly is shown by each folder's own suite, and
only for the cases that suite runs. Neither is the independent review PQR-3 and PQR-10 name. The first line of the
trust model in "What this rests on" stays an assumption: the evidence above is partial conformance evidence toward
it, and the matrix still reports this path as `EXPERIMENTAL_PQ_CHECK_UNREVIEWED`. No admission row, verdict or
maturity state changes.

The credential closure's source was changed after the lab read it, in comments only (the message lengths, corrected
to what the encoder produces). A comment changes the compiler's metadata and so the closure's code hash, which every
message names; the lab's pin of that one file therefore no longer matches, and its figures for the closure's
messages are of the revision it names.

## On the coverage matrix

The matrix carries this closure beside the spend closure, counted apart from every kernel. Both of its paths read
`EXPERIMENTAL_PQ_CHECK_UNREVIEWED`, the verifier reached through the one internal function that holds the call:
`spend`, and `rotateCredential`, the first authority-changing path with an actual post-quantum check on it. Neither
is counted as verified, the sound register stays empty, and the kernels' count stays 0 of 59.

## What this rests on

The spend closure's trust model, unchanged, and **none of it established here**. One line matters more for
rotation than for spending:

| Assumption | Why it matters here | Requirement left open |
| --- | --- | --- |
| A published key is a well-formed expansion of a real ML-DSA-65 public key | Nothing on chain checks it, at genesis or at rotation, and the verifier spike records hostile and degenerate keys this verifier accepts. So "possession" here means possession of a key **this verifier accepts**. A rotation to a key under which signatures can be forged without the secret key would pass | PQR-9, `G2-PQ-KEY`: registration that refuses degenerate keys |
| The pinned verifier is correct | Unreviewed | PQR-3, PQR-10 |
| Genesis names the right authority | Unsigned | `G2-PQ-GENESIS` |
| Code identities are strong enough | 256-bit Keccak hashes | `G2-PQ-DEPLOYMENT-IDENTITY` |

It also has **no recovery**: a credential that is lost is lost, and a vault whose verifier breaks stays shut. That
is the price of having no classical path, and it is why recovery and the emergency escape are separate increments
and not conveniences to add here.

## What comes after

In the order the coverage matrix gives, each needing the decisions named:

1. Guardian roster rotation and recovery: post-quantum guardian approvals, k verifications in a call, and the rule
   for what a quorum may choose.
2. Verifier replacement: what a replacement must be, read from its code, with no downgrade.
3. Policy changes: the same gate as a spend, on a different message type.
4. Migration: the binding under the same check, and a destination comparison, which needs a decision on what a
   destination must be.
5. The independent emergency escape: a second assumption family and a stated failure model. The requirement keeps
   the generation blocked without it.

## Reproducing

```bash
npx hardhat --config prototype/vnext-kernel/generation-2-pq-credential-closure/hardhat.config.ts test
```

Like the spend closure and the verifier spike, this suite has its own isolated build. The "Experimental PQ
Closures" job of the vNext Kernel workflow runs every closure suite and the spike through
`generation-2-pq-coverage/run-closure-suites.ts`.
That is regression coverage of an experimental prototype: not review, not assurance, and no admission row reads it.

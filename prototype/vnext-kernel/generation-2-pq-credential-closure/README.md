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

[`test/Gen2PqCredentialClosure.test.ts`](test/Gen2PqCredentialClosure.test.ts), 15 tests, three credentials with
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

## Gas and limits, measured

[`MEASUREMENTS.json`](MEASUREMENTS.json), compared with a fresh measurement on every run. **Local simulated EVM. Not
a cost claim for any network. Base costs are not measured.**

| Quantity | Value |
| --- | --- |
| Gas used by a rotation (two ML-DSA-65 verifications) | 3,669,934 |
| Least gas limit under which it completes | 3,669,934. One less, sent for real, is refused and changes nothing |
| Calldata of a rotation | 7,364 bytes |
| EIP-7825 per-transaction gas cap | 16,777,216. Headroom: 13,107,282 |
| Closure runtime code | 7,254 bytes, against the 24,576-byte limit |

A guardian quorum of k signers, each with a post-quantum leg, would cost about k more verifications in one call.
That is the arithmetic the next increments have to fit under the cap, and it is not measured here.

The figures depend on the addresses the suite's deployments land at, so they are a record of this suite, compared
exactly on every run, and nothing more general.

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

Like the spend closure and the verifier spike, this suite has its own isolated build and is **run by no CI job**.

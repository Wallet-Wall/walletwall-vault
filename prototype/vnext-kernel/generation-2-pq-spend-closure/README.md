# Generation 2: the post-quantum spend closure

> # EXPERIMENTAL · NOT AUDITED · NOT PRODUCTION · NO DEPLOYMENT · NOT A KERNEL CANDIDATE · NOT ADMITTED
>
> A research prototype on a local simulated EVM, against a local mock asset. Nothing was deployed. It changes no
> contract, no candidate, no admission row and no production gate, and it changes no verdict: Generation 2 stays
> `GEN2_NOT_ADMITTED`, its development program stays BLOCKED, and the requirement stays **Specified**. The
> repository's real-funds warnings are unchanged.
>
> **It meets no requirement.** It shows one mechanism working on one path, under a trust model that section "What
> this rests on" states and that nothing here establishes.

The coverage matrix ([`../generation-2-pq-coverage/`](../generation-2-pq-coverage/)) found a post-quantum signature
verified on 0 of 59 authority paths, for reasons it names. This folder takes the smallest asset-moving path, the
spend, and removes the reasons that are code: it is the first path in this repository on which a post-quantum
signature is actually verified, on chain, in the same call, before an asset moves.

## What it is

[`contracts/VaultPqSpendClosurePrototype.sol`](contracts/VaultPqSpendClosurePrototype.sol): one asset, one
credential, and exactly one state-changing function, `spend`.

- **It is a closure of one path, not a vault.** Nothing else can move the asset, and nothing can change who
  authorizes, because no other function exists. Every authority is an immutable. That is how the path set is closed
  here: by having one path. It has no rotation, recovery, migration or emergency escape, so it could not be a custody
  design, and is not offered as one.
- **`spend` is hybrid.** It takes effect only when the contract's own `ecrecover` matches the credential's secp256k1
  address **and** the pinned verifier accepts an ML-DSA-65 signature over the same message.
- **The post-quantum signature covers the message, not a digest.** The construction is pure ML-DSA (FIPS 204) with a
  context string, which section 5b of the requirement prefers. The verifier is handed the 372-byte message itself.
- **The message is fixed-width and fixed-order**: a message type, the chain id, this contract, the verifier and its
  code hash, the key handle and the code hashes of the key blobs, the credential, the asset, the recipient, the
  amount, the nonce and the deadline.
- **It fails closed.** If the verifier's code or a key blob is no longer what the message names, or the verifier
  reverts, runs out of gas or returns anything but `true`, the call reverts and the nonce is not consumed.

The verifier is the pinned third-party ML-DSA-65 verifier of [`../pq-verifier-spike/`](../pq-verifier-spike/),
compiled by that spike's own compiler path. This folder changes nothing there. The closure contract itself is built
under the kernel build constraints: solc 0.8.24, optimizer 200 runs, the legacy pipeline, no `DELEGATECALL`.

## What the suite shows

[`test/Gen2PqSpendClosure.test.ts`](test/Gen2PqSpendClosure.test.ts), 21 tests.

| Claim | How it is shown |
| --- | --- |
| Valid post-quantum authorization succeeds | ECDSA by the credential and an ML-DSA-65 signature over the whole message: the asset moves, once. An independent implementation agrees the signature is valid |
| Classical-only authorization fails | With the ECDSA leg valid and every unsigned input valid: no second signature, the ECDSA signature reused, a classical attestation, zero bytes of the right length, a hash of the message, and a valid ML-DSA signature by another key are each refused by the post-quantum check. Nothing moves and no nonce is consumed |
| The refusal is the ML-DSA check's | An ablation: the same contract built over a verifier that answers `true` to everything spends on ECDSA alone |
| The path is hybrid | A valid ML-DSA signature with no ECDSA signature, or one by another key, is refused by the floor |
| Each field is bound by the post-quantum signature | With the ECDSA leg re-signed for the changed act, the post-quantum signature for the original act is refused: recipient, amount, deadline, nonce, and another instance with the same keys |
| One construction | The right key over the right message under another context, the empty context, or as a signature over a digest of the message, is refused |
| It fails closed | An always-true contract placed at the verifier's address gives nothing; a verification starved of gas refuses and consumes no nonce |
| The message is canonical | An independent encoder produces the same 372 bytes |

Measured on the local simulated EVM: about 1.82 million gas for a spend. That is not a cost claim for any network.

## What this rests on

The trust model, stated. **None of these is established here.** Each is a requirement still open.

| Assumption | Why it is only an assumption | Requirement left open |
| --- | --- | --- |
| The pinned verifier is a correct ML-DSA-65 verifier | It is a third-party implementation, unreviewed. The spike's record is partial conformance evidence, and vectors passing is not soundness | PQR-3, PQR-10 |
| The key published under the handle is the honest expansion of the holder's public key | The expansion is done off chain and nothing on chain checks it. The spike records hostile and degenerate keys this verifier accepts | PQR-9, `G2-PQ-KEY` |
| Whoever deployed the instance named the right authority | Genesis is unsigned: the constructor takes what it is given | `G2-PQ-GENESIS` |
| The code identities in the message are strong enough | They are 256-bit Keccak code hashes, which give 128 bits of collision strength. Section 5b requires 384 bits at category 3 | `G2-PQ-DEPLOYMENT-IDENTITY` |
| The chain, its sequencer and the asset behave | Classical dependencies, as everywhere in this repository | PQR-12 |

The ablation test executes the first line: the closure is worth exactly what its named verifier is.

## Where it stands on the matrix

On the coverage matrix's own judgement, a path counts as verifying a post-quantum signature when four conditions
hold. On this path three now do: the verifier is reached, the second factor cannot be absent, and the verifier is
handed the message. The fourth does not: the verifier class is not registered as a sound post-quantum class, because
registration needs the review PQR-3 and PQR-10 name. The suite asserts exactly that, so **the matrix still does not
count this path as verified, and should not.** What is left is assurance, not code.

| Thing | State |
| --- | --- |
| The requirement | Specified |
| This closure | **Experimental**: code outside any admitted candidate |
| Post-quantum authorization in any kernel | not Implemented, not Enforced, not Assured, not Production-ready |

## What comes after

In the order the matrix gives, asset-moving first:

1. The other asset-moving path, the exit (`bindMigration` then `egress`), needs the same check on the binding and a
   destination comparison. It needs a decision this folder does not make: what a destination must be.
2. Then the authority-changing paths: rotation, which needs key registration that refuses malformed keys (PQR-9);
   recovery and the roster, which need post-quantum guardian approvals; and the emergency escape, which the
   requirement keeps the generation blocked without.
3. None of it fits in an existing kernel as built: the verifier interface there hands over 32 bytes.

## Reproducing

```bash
npx hardhat --config prototype/vnext-kernel/generation-2-pq-spend-closure/hardhat.config.ts test
```

This suite has its own isolated build and is **not run by any CI job**, like the verifier spike it depends on. It
needs solc 0.8.30 for the vendored verifier and solc 0.8.24 for the closure.

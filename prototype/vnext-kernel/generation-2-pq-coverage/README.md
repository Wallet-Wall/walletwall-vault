# Generation 2: post-quantum authority-path coverage

> # EXPERIMENTAL · NOT AUDITED · NOT PRODUCTION · NO DEPLOYMENT · NOT ADMITTED
>
> Evidence tooling over research prototypes, compiled in-test against a local mock asset. Nothing was deployed. This
> folder changes no contract, no candidate, no admission row and no production gate, and it changes no verdict:
> Generation 2 stays `GEN2_NOT_ADMITTED`, its development program stays BLOCKED, and the requirement stays
> **Specified**. The repository's real-funds warnings are unchanged.
>
> **Every result here is a failure of the requirement, recorded exactly.** Nothing in this folder verifies a
> post-quantum signature, and nothing in it says a path is safe.

[`docs/GEN2_POST_QUANTUM_REQUIREMENT.md`](../../../docs/GEN2_POST_QUANTUM_REQUIREMENT.md) requires a post-quantum
signature, verified on chain in the same call, on every independently sufficient path that can move protected assets
or change effective authority. The admission record already says the candidate fails that, row by row. What it did
not have is the other axis: **function by function, for every Generation-2 kernel, whether any post-quantum
verification can stand between a caller and the effect.** This folder derives that, and executes the consequences.

## The result

**Over the four Generation-2 kernels, a post-quantum signature is verified on 0 of 59 authority paths.**

| Kernel | Where | Authority paths | Reaching no verifier | Reaching a verifier that is a classical attestation | Classical refusals | Post-quantum signature verified |
| --- | --- | --- | --- | --- | --- | --- |
| Admission candidate | this tree | 14 | 6 | 5 | 3 | **0** |
| Binding-lapse successor | this tree | 14 | 6 | 5 | 3 | **0** |
| Committed-authority successor | pull request 252, pinned commit | 16 | 5 | 8 | 3 | **0** |
| Authority-closure successor | pull request 253, pinned commit | 15 | 3 | 10, and 1 refusal | 1 | **0** |

"Reaching no verifier" means no call in the function's own body and none in any internal function it reaches. It
counts genesis and the permissionless `egress`, which is exactly as covered as the binding that authorizes it.

**A missing call is not proof of missing enforcement, and the matrix does not treat it as one.** It keeps four things
apart, in four columns:

| Column | What it records | How it is known |
| --- | --- | --- |
| Verifier call | Whether the call is in the function's own body (direct), in an internal function it reaches, or nowhere | Two independent readings of the AST, required to agree. In all four kernels no entry point calls the verifier directly: every call is inside `_authorise` or `_requireIncomingPossession` |
| What answers | What a reached verifier is: a classical attestation, or a post-quantum signature check | The primitives the one admissible class's `verify` reaches. Every reached verifier is a classical attestation |
| Enforcement through state | Whether a function that reaches no verifier could still be bound by one, through state another function wrote under a check | Excluded **only by an executed test**. Where nothing was executed, the matrix reports that the source does not settle it |
| Coverage | Whether a post-quantum signature is verified on the path, and if not, which condition fails | `coverageOf`, with a positive control and four ablations |

On the two kernels in this tree, execution settles five of the six paths that reach no verifier: each was carried
out on classical signatures alone, on an armed vault. The sixth, the lapse successor's signed `retire`, was not
executed here and is reported as not settled. On the two pinned kernels nothing was executed, so every such path
that reads verifier-gated state is reported as not settled. The clearest case is the authority-closure kernel's
`bindMigration`: it calls no verifier, and it reads exit commitments that only the verifier-gated `commitExit`
writes. That is enforcement through state, and the matrix says the source does not exclude it. What it can say is
what would answer such a check: the same class, a classical attestation.

The whole matrix, one row per function, is [`PQ_AUTHORITY_COVERAGE_TABLE.md`](PQ_AUTHORITY_COVERAGE_TABLE.md),
and the same rows as data are [`PQ_AUTHORITY_COVERAGE.json`](PQ_AUTHORITY_COVERAGE.json). Both are generated, and a
test compares them byte for byte with a fresh derivation.

Three facts decide every row, and all three are read from source:

1. **What a kernel can hand a verifier is a `bytes32`.** The interface is `verify(bytes32,bytes,bytes)`. A 32-byte
   value cannot carry the authorization message, and cannot be a commitment of the 384 bits section 5b requires at
   category 3.
2. **The provenance root creates one class**, and that class's `verify` reaches `ecrecover` and nothing else. It checks
   an attestor's secp256k1 signature over a statement that a verification happened elsewhere. Section 6 of the
   requirement names that as never being evidence of post-quantum verification.
3. **Many paths never ask.** On the two kernels in this tree, `bindMigration`, `initiateRecovery`, `setGuardians`,
   `retire`, `egress` and `initialize` reach no verifier, and five of the six were then carried out on classical
   signatures alone. A sound verifier class would not by itself put a check on them.

## Experimental closures, counted apart

Sixteen paths outside every kernel now carry an actual post-quantum check: the `spend` of
[`../generation-2-pq-spend-closure/`](../generation-2-pq-spend-closure/); the `spend` and `rotateCredential` of
[`../generation-2-pq-credential-closure/`](../generation-2-pq-credential-closure/), the first authority-changing path
so gated; the `spend`, `recover` and `rotateGuardians` of
[`../generation-2-pq-guardian-closure/`](../generation-2-pq-guardian-closure/), where every guardian approval and
every incoming seat carries a post-quantum signature; and the `spend`, `initiateRecovery`, `executeRecovery` and
`rotateGuardians` of [`../generation-2-pq-recovery-closure/`](../generation-2-pq-recovery-closure/), where recovery
has two stages and a delay between them; and the `spend` and `replaceVerifier` of
[`../generation-2-pq-verifier-closure/`](../generation-2-pq-verifier-closure/), where the verifier itself can be
replaced, only to code named at birth; and the `spend`, `initiateRecovery`, `initiateVerifierRecovery` and
`executeRecovery` of [`../generation-2-pq-verifier-recovery-closure/`](../generation-2-pq-verifier-recovery-closure/),
where a delayed recovery can replace a verifier that has stopped answering. The matrix has a section for such
closures and a value for them, `EXPERIMENTAL_PQ_CHECK_UNREVIEWED`: every condition that is code holds, a real
ML-DSA-65 verification answers, and an executed test shows the path refusing classical-only authorization and
accepting a valid one. The verifier class is named in `EXPERIMENTAL_POST_QUANTUM_CLASSES`, which is not the sound
register: that one stays empty.

| What the matrix distinguishes | Where it stands |
| --- | --- |
| Verified by a sound, reviewed post-quantum class (`PQ_SIGNATURE_VERIFIED`) | no path anywhere |
| Implemented and executed, by an unreviewed post-quantum class (`EXPERIMENTAL_PQ_CHECK_UNREVIEWED`) | 16 paths in six closures: `spend` in each, `rotateCredential`, `recover`, `replaceVerifier`, `initiateVerifierRecovery`, `initiateRecovery` and `executeRecovery` in two, and `rotateGuardians` in two |
| A refusal that takes an unreviewed post-quantum check (`REFUSAL_EXPERIMENTAL_PQ_CHECK_UNREVIEWED`) | 2: `cancelRecoveryByQuorum` in the delayed-recovery and verifier-recovery closures. Not classical refusal authority |
| A classical refusal in a closure (`CLASSICAL_REFUSAL`), with the bound it states | 2: `cancelRecovery` in the delayed-recovery and verifier-recovery closures, counted per epoch by an experimental parameter. The derivation refuses a closure whose classical refusal states no bound |
| A verifier reached that is a classical attestation | every reached verifier in the four kernels |
| No verifier reached, and classical completion executed | five paths on each kernel in this tree |
| No verifier reached, not settled by the source, not executed | the rest |

The closures are not kernels and not candidates. Their paths are never added to the kernels' count. Each has its own
isolated build, so the prototype suite does not run it; [`run-closure-suites.ts`](run-closure-suites.ts) runs them
all, after the verifier spike they call. Whether a CI job runs them is **read from the workflow file** into each
matrix entry (`ciCoverage`), so the receipt cannot say one thing while the workflow does another. A green run of a
closure suite, in CI or out of it, is regression coverage of an experimental prototype. It is not review, not
assurance, and no admission row reads it.

## How it is derived

[`coverage.ts`](coverage.ts) runs the repository's own authority checker, unmodified
(`authority/trace.ts` through `generation-2/authority/census.ts`), on each kernel under the candidate's contract name.
For each state-changing function it takes the gate primitives reached before the first effect and the function's
external call edges. From the same compilation it takes the verifier interface, the provenance root and the class
that root creates.

The only thing declared is which row of the requirement's section 2 a function belongs to
([`path-classes.json`](path-classes.json)). The derivation refuses a function with no classification, and refuses a
classification no kernel uses.

The judgement is one pure function, `coverageOf`. A path reads `PQ_SIGNATURE_VERIFIED` only when **all four** hold:

- it reaches a verifier, in its own body or through an internal function;
- a vault of that kernel cannot be born without the second factor;
- the only class the root can create is registered as verifying a post-quantum signature itself. The register,
  `SOUND_POST_QUANTUM_CLASSES`, is empty, and adding to it needs the evidence PQR-3 and PQR-10 name;
- what the kernel hands the verifier can carry the message, or a commitment of at least 384 bits.

The two kernels in pull requests 252 and 253 are not in this tree. They are read from the object store at the exact
commit named in `coverage.ts`, and the receipt records the SHA-256 of the source read. Where those commits are absent,
as in a shallow checkout of `main`, their committed rows are carried and the suite says so in its output instead of
recomputing them. **Nothing here executes those two kernels.**

## What the suite shows

[`../test/Gen2PqAuthorityCoverage.test.ts`](../test/Gen2PqAuthorityCoverage.test.ts) runs with the prototype suite.

**The matrix (part A).**

| Claim | How it is shown |
| --- | --- |
| It is derived | The committed receipt and table equal a fresh derivation, byte for byte |
| It is complete | Removing one classification, or adding one function to a kernel, makes the derivation refuse and name it; a classification nothing uses is refused as stale |
| It can say yes | A positive control: with all four conditions met, the judgement returns `PQ_SIGNATURE_VERIFIED` |
| Each condition matters | Four ablations: removing any one condition alone denies it, for that reason and no other |
| It follows the source, not the names | A kernel with the verifier call cut from `_authorise` moves exactly `execute`, `setPolicy` and `setVerifier` to `NO_PQ_LEG` |
| It cannot disagree with the admission record | Every admission row a path cites is registered and reads FAIL on the candidate |

**Executed witnesses (part B)**, on both kernels in this tree, each on a vault born **armed** under the **real**
provenance root, which is the strongest configuration either kernel has:

| Path | What was carried out, on classical signatures alone |
| --- | --- |
| Asset exit: `bindMigration`, then `egress` | The guardian quorum and the credential's ECDSA key bind a destination. After the delay a stranger moves the whole token balance and the native balance there |
| Takeover: `initiateRecovery`, then `executeRecovery` | A party holding **only the guardian keys** creates its own verifier through the root, which is permissionless, proposes its own credential under it, and after the delay installs both. It then spends the whole balance. The floor still reads armed throughout |
| Roster replacement: `setGuardians` | The current quorum alone replaces the roster. The credential is not asked |

A control shows the vault really is armed: a spend on the credential's ECDSA key alone is refused. It also shows what
the second factor is. The statement that satisfies it carries one 65-byte ECDSA signature, and the same spend under a
statement by any other secp256k1 key is refused, so that key is what decides.

**The refusal bound, measured (part C).** `enterContainment` is gated by the guardian quorum alone. Per rolling
30-day window it holds the vault for at most 6 days, and a third episode in a window is refused. Across windows
nothing bounds the total: 8 episodes, 24 days contained, inside 96 days, and every further window buys 6 more. That is
a duty cycle of one fifth, without end, on classical signatures. Section 2 of the requirement says a rolling
per-window allowance is not by itself a cumulative bound, and row `G2-PQ-REFUSAL-BOUND` fails on it.

## Reconciliation with the requirement

Maturity states, kept apart (section 4 of the requirement):

| Thing | State |
| --- | --- |
| The requirement | **Specified** |
| On-chain ML-DSA-65 verification | **Experimental**: the pinned third-party verifier in [`../pq-verifier-spike/`](../pq-verifier-spike/), connected to no kernel |
| This folder | **Experimental** evidence tooling. It implements no requirement |
| Post-quantum authorization in any kernel | not Implemented, not Enforced, not Assured, not Production-ready |

Where post-quantum verification is absent, where classical dependencies remain, and which invariants nothing
establishes, by requirement:

| Requirement | What the four kernels have | What is absent |
| --- | --- | --- |
| PQR-1, mandatory authorization | A conditional call to an external verifier on some paths, always through an internal function | A post-quantum signature on any path. Six, six, five and three paths reach no verifier |
| PQR-2, hybrid | The kernel's own `ecrecover` floor on credential acts | The ML-DSA leg. Guardian approvals are ECDSA or an ERC-1271 answer |
| PQR-3, a sound check | One admissible class: a classical attestation | Any class that verifies a signature under FIPS 204, FIPS 205 or SP 800-208 |
| PQR-4, fail closed | With the verifier down, spending stops | The same effect completes classically: binding and egress, and recovery to a verifier the quorum names |
| PQR-5, no downgrade | A one-way `requirePq` flag | Recovery installs whatever verifier a classical quorum proposes. Nothing compares a migration destination's profile |
| PQR-6, one bound profile | Four flat floor fields | A profile fixed in code: scheme, parameter set, construction, category |
| PQR-7, emergency recovery | Guardian recovery under a classical quorum | An independent post-quantum escape, a stated failure model, a destination comparison. No emergency entry point exists in any kernel |
| PQR-9, keys and binding | `keccak256` of the key bytes, and a preimage check | Canonical encoding, derived key identity, expanded-key binding, refusal of degenerate keys |
| Section 5b, the message | An EIP-712 Keccak-256 digest binding the chain id and the vault's 160-bit address | The complete message; root, factory and implementation identity; any commitment of 384 bits; one construction per role |
| Section 2, refusal bound | A per-window containment budget; a per-epoch cap on the credential's veto | A cumulative bound, and renewal beyond it only under post-quantum authorization |

The authority-closure kernel is the furthest along **structurally**: every path that chooses an outcome reaches the
verifier, its record says a vault cannot be born unarmed, and the ECDSA key alone gates nothing. That is the shape the
requirement needs. It is still worth nothing against the adversary the requirement is about, because of facts 1 and 2
above, and its own record says so. Its quorum trigger (`bindMigration`), containment and genesis stay classical.

## The next implementation increment, evaluated

This is an evaluation. Nothing below is built here, and each item states what it needs first.

| Area | What the increment is | Depends on | Can start without a new owner decision |
| --- | --- | --- | --- |
| Key and deployment identity binding | The canonical authorization message of section 5b: fixed-order, length-prefixed, carrying chain, root, factory, implementation, vault, generation, authority, profile and the signing key identity, each at full width, with code identities as commitments of at least 384 bits | A verifier interface that takes the message, not a `bytes32`. The key-identity part depends on how expanded-key binding is done (PQR-9) | **Yes, as an isolated experimental encoder** with a second independent encoder and differential vectors. Not as kernel code |
| Domain separation and replay resistance | One context per role and act; nonce domain and deadline inside the signed message; negative controls for cross-chain, cross-deployment, cross-generation, cross-role and cross-implementation replay | The message above, and real ML-DSA signatures in the controls: a control counts only when the signature over the bound field refuses it, with every unsigned input set to pass | **Yes**, with the encoder |
| Credential and guardian rotation | Rotation that binds the incoming key identity and proves its possession under the profile's construction; a guardian approval that carries a post-quantum signature (`G2-PQ-GUARDIAN`) | The message and a sound verifier class. Guardian legs multiply verification cost by the threshold, which PQR-11 has to absorb | No: it changes a kernel, and needs the verifier choice |
| Recovery and migration | Recovery that cannot install a verifier outside the bound profile; a binding that compares the destination's profile, read from its code | A bound profile in code (PQR-6), and a destination identity of the required strength | No |
| Independent emergency escape | A post-quantum escape that does not share the primary verifier's failure domain, the assumption family included, to a destination at least as strong | A stated failure model, an evaluation of a second family (FIPS 205), and a decision on what the escape may do. The requirement selects none | No: this is the largest open design question, and the requirement keeps the generation blocked without it |
| Cumulative bound on classical refusal | A lifetime budget for classical containment and for classical cancellation, beyond which renewal takes post-quantum authorization | A quantitative parameter, which the requirement leaves to candidate research. Part C above measures what the absence costs: one fifth of all time | Partly: the parameter can be proposed and modelled now. Enforcing it changes a kernel |

**Recommended order.** First the message encoder with its differential and replay evidence, isolated from every
kernel. It is the one increment every other row depends on, it needs no decision the requirement has not already
made, and it removes fact 1. Then a verifier class that takes that message, with its key registration, which removes
fact 2 and needs the verifier and key-binding decisions. Kernel work follows those, and the emergency escape runs in
parallel as design, not code.

A kernel that takes on these increments has to stay inside the build constraints the merged repository already
enforces for kernels (one pinned compiler, the legacy pipeline, no `DELEGATECALL` in executable code) and inside the
admission record's size stop line, 600 bytes under the 21,976-byte ceiling. The authority-closure kernel's own
record puts it 59 bytes under that line before any of this is added, so message and key-identity code is unlikely to
fit beside what is there. That is a constraint for the candidate that attempts it to measure, and nothing here
relaxes it.

## Quantum Lab research, and what it is not

[`Wallet-Wall/walletwall-quantum-lab`](https://github.com/Wallet-Wall/walletwall-quantum-lab) is a separate public
research repository. Its own README says it is not audited and that no production service may depend on it. Its
results are inputs to the evaluation above. **None of them is evidence about this repository's code**, and none
moves a row here.

| Lab research | Bears on | What it can inform | What it does not establish here |
| --- | --- | --- | --- |
| Authorization message format 1 (proposed), three reference serializers | Section 5b | A candidate shape for a canonical encoding, with cross-language vectors | That any kernel here encodes or verifies it. It is a research profile, not adopted |
| Key admission 01 | PQR-9 | What conformance validation of an ML-DSA public key involves | Key admission on chain, or the refusal of degenerate keys by any contract here |
| EVM ML-DSA conformance 01 (two on-chain verifiers, NIST ACVP and Wycheproof cases) | PQR-3, PQR-10 | Whether published verifiers agree with the standard's cases on a simulated EVM | Verifier correctness, a review, or the selection of a verifier. Section 6: vectors passing and implementations agreeing are not soundness |
| Verifier economics 01, verifier regression 01 | PQR-11 | Gas and size of published verifiers; how to compare verifier builds | Costs under this repository's pinned compiler and kernels, or on Base |
| Diverse authorization 01, hash-based and stateful-hash feasibility and conformance | PQR-7, section 6a | What a second family costs and how two signatures compose | A selected emergency scheme, or independence of any escape path here |
| Security margins 01, crypto resilience 01 | Section 5, PQR-10 | Weakest-link reasoning about profiles; what external batteries can and cannot see | The achieved security of any vault |

The one Lab result this folder's own findings agree with directly is the weakest-link principle: a set of
alternative paths is only as strong as its weakest, which is PQR-5's wording and is what the takeover witness
executes.

## The SP1 and proving boundary

The SP1 withdrawal work (the `mldsa65-withdrawal` designations, the d2 successor in draft pull request 256, the
RustSec assessments and the proving gates) is a separate line with its own governance. This folder touches none of
it: no file under `zkvm/`, `evidence/zk/` or the SP1 scripts and tests changes.

Two things keep the lines apart, and both stand whatever that work concludes:

- A proof whose soundness rests on classical assumptions, such as a pairing-based SNARK, is never evidence of
  post-quantum verification (requirement section 6, stop condition ST-11). A proving route cannot move a row of this
  matrix.
- That pull request's own stated prerequisites remain open and are not waived or shortened by anything here: a d2
  owner decision, a d2-bound archive record, a qualified archive-only proving run, independent proof verification, a
  fresh receipt, and the advisory assessment. Its deferral for d1 does not apply to d2.

## Reproducing

```bash
npx hardhat --config prototype/vnext-kernel/hardhat.config.ts test prototype/vnext-kernel/test/Gen2PqAuthorityCoverage.test.ts
```

```bash
npx tsx prototype/vnext-kernel/generation-2-pq-coverage/coverage.ts --check
```

The experimental closures' isolated suites, and the verifier spike's:

```bash
npx tsx prototype/vnext-kernel/generation-2-pq-coverage/run-closure-suites.ts
```

To recompute the two pinned kernels, fetch their commits first:

```bash
git fetch origin refs/pull/252/head refs/pull/253/head
```

## What this does not establish

- That a path with a call to the verifier consults it in every state. The call is syntactic.
- That a path with no call to the verifier is unenforced. Only an executed test says so here, and only for the
  kernels in this tree.
- Anything about the two pinned kernels beyond their source at the named commits.
- That the classification of a function under section 2 is right. It is declared, and checked only for completeness.
- Verifier correctness, protocol assurance, an independent assessment, system-level security or any certification
  (requirement section 7).
- That any requirement is met. None is.

## Layout

```text
generation-2-pq-coverage/
  coverage.ts                        the derivation, and the generator of the two files below
  path-classes.json                  the declared part: which section 2 row each function belongs to
  PQ_AUTHORITY_COVERAGE.json         generated: every row, as data
  PQ_AUTHORITY_COVERAGE_TABLE.md     generated: the same rows, for reading
  README.md                          this file
```

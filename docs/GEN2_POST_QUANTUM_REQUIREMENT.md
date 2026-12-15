# Generation 2: the post-quantum authorization requirement

> ⚠️ **Research prototype. Not audited. Not production custody. Do not use real funds.**
> This document records a **requirement**. No contract, prototype, verifier or deployment in this repository meets
> it, and nothing here says otherwise. It authorises no deployment, no real value and no mainnet use.

This is the repository's own statement of what Generation 2 must guarantee before it can be called ready. It is
self-contained: every requirement below is stated here, and no requirement rests on a document outside this
repository. Where it changes an earlier statement in this repository, section 10 lists the change, and the earlier
text stays in place with a notice.

---

## 1. The direction (owner, 14 December 2026, verbatim)

```text
Generation-2 readiness requires mandatory post-quantum authorization across every independently sufficient path capable of moving protected assets or changing effective authority.
This requirement applies to both admission criteria and production gates.
Adopt the six distinct maturity states:

* Specified
* Experimental
* Implemented
* Enforced
* Assured
* Production-ready

The requirement does not establish that any existing implementation satisfies it.
```

It binds at both layers the repository has: the Generation-2 admission criteria
([`generation-2/ADMISSION_CRITERIA.json`](../prototype/vnext-kernel/generation-2/ADMISSION_CRITERIA.json), rows
`G2-PQ-*`) and the production gates ([BASE_MAINNET_PRODUCTION_GATES.md](BASE_MAINNET_PRODUCTION_GATES.md), PG-16 and
the amended PG-01, PG-04, PG-05 and PG-13).

## 2. Which paths

An **independently sufficient path** is any act, or sequence of acts by the same principals, that on its own can move
protected assets or change effective authority (who, or what, can authorise). For the vNext kernel family that is:

| Path | What it does |
| --- | --- |
| Spend (`execute`) | moves the admitted asset |
| Credential rotation | replaces who authorises |
| Recovery initiation and execution | replaces the credential, and names a verifier |
| Guardian roster replacement | replaces who can recover |
| Verifier replacement and arming | replaces what checks the post-quantum factor |
| Policy-plane change | changes what a spend must also satisfy |
| Migration binding and retirement, and the egress a binding authorises | moves everything, and ends the vault |
| Upgrade | the kernel has none (no proxy, no admin: gate ST-08); a new generation is reached only by migration, above |
| Any emergency escape | the way out when the primary verifier is unavailable or hostile (section 3, PQR-7) |

Acts that can only **refuse** (containment, the cancellation of a recovery) are not such paths. Any that stays
classical must be bounded in count or time and named in the admission criteria.

**Classical refusal authority** (owner decision, 15 December 2026). Classical-only refusal authority is strictly
bounded:

- The bound is on cumulative effect, not only on each episode or window: containment is judged by its cumulative
  duration, not only by its individual episodes.
- No sequence of classical-only acts (repeated renewals, rolling windows, guardian-quorum cancellation or any other
  classical-only mechanism) can delay a valid post-quantum-authorized recovery, or keep the vault contained, beyond
  the admitted cumulative bound, and none can prevent such a recovery indefinitely. A rolling per-window allowance is
  not by itself a cumulative bound.
- Any renewal mechanism capable of extending containment beyond the admitted bound requires post-quantum
  authorization.
- Spending containment stays a refusal, distinct from asset-moving authority: it never moves assets or changes
  effective authority, and nothing that moves assets counts as containment.
- This document selects no duration or count. The admitted bound is a quantitative parameter that candidate research
  proposes and the admission evidence measures.

For Generation 2 this narrows the architecture's `I-CONTAINMENT-BUDGET` and `I-VETO-BOUND`, whose statements are
unchanged: a rolling budget bounds each window, and on classical approvals alone it makes denial a duty cycle with no
end. Row `G2-PQ-REFUSAL-BOUND` records it.

## 3. The requirements

`PQR-n` numbers this document's requirements. They are not the relayer invariants `R-1`..`R-8`.

| Id | Requirement |
| --- | --- |
| **PQR-1** Mandatory post-quantum authorization | Every path of section 2 MUST, in the same call in which it takes effect, verify on chain a post-quantum signature over that act's complete, canonical, domain-separated authorization message, either directly or through an explicitly specified cryptographic construction that preserves the bound security profile (section 5b). _Corrected 14 December 2026: as first written, this requirement read "over that act's digest", which let a construction fall below the bound profile's strength._ |
| **PQR-2** Hybrid | Ordinary verifier-dependent authorization MUST be hybrid: the kernel's own ECDSA possession test (row K-5, `I-NO-SOLE-EXTERNAL-AUTHENTICATOR`) AND an ML-DSA signature, unless a later owner decision supersedes this. A configuration in which an external verifier is the sole authenticator (`PqOnly`) stays inadmissible while no kernel-resident post-quantum possession test exists (gate ST-04). |
| **PQR-3** Only a sound check counts | The post-quantum check MUST verify the signature itself, under a scheme standardised in FIPS 204, FIPS 205 or SP 800-208, at or above the generation's bound security category, under a domain-separation context distinct from other protocols. Section 6 lists what never counts. |
| **PQR-4** Fail closed | If a required post-quantum check cannot complete (no verifier, a verifier whose code is not the pinned identity, a revert, exhaustion of the gas reserved for it, a malformed or non-canonical key or signature), the act MUST be refused, MUST consume no nonce, and no other path MAY complete the same effect on classical signatures alone. |
| **PQR-5** No silent downgrade | No act, recovery, verifier replacement, migration binding or transition MAY remove the post-quantum requirement from any path, lower or reassign the bound security profile, or add an alternative path of lower strength: a set of alternative paths is only as strong as its weakest one. No implicit fallback. A migration binding MUST NOT name a destination whose bound profile is weaker or absent, and a destination's profile is read from its code, never from a signed label. |
| **PQR-6** One bound security profile per generation | See section 5. |
| **PQR-7** Emergency recovery | See section 6a. |
| **PQR-8** Operational independence | No mandatory authorization or emergency recovery path MAY depend on the availability, permission, signature or continued operation of WalletWall as an organization. WalletWall-operated services MAY provide optional assistance, and MUST NOT become indispensable authorization authorities. |
| **PQR-9** Keys and binding | A registered post-quantum key MUST be canonically encoded and bound by a derived key identity and by expanded-key binding, with the integrity of the effective verifier configuration checked. A degenerate key (one under which a signature can be forged without the secret key) MUST be refused at registration. Each signature MUST commit to the chain, the vault, the operation, its nonce domain and the credential and guardian generations. |
| **PQR-10** Assurance | Before PG-16 can pass: an independent cryptographic review of the verifier and of its composition with the kernel, findings closed and re-verified; the provenance of every component, with no component lacking source; an adversarial suite with a positive control for every refusal; agreement with at least two independent implementations; mutation adequacy for every `G2-PQ-*` row; CI jobs that run these suites. Order: review, then remediation with the final verifier selection, then verification of the remediation, then the contract audit (PG-08), then the production admission review. |
| **PQR-11** Liveness and cost | The heaviest authority act MUST fit the EIP-7825 per-transaction cap with a recorded margin under the pinned EVM. Repricing risk is assessed and stated, Base costs are measured, and the consequence of an unavailable verifier is stated and disclosed (PG-13). |
| **PQR-12** Claims | No document, interface or disclosure MAY call any generation "quantum-proof" or anything equivalent (ST-06). Claims are limited to the vault's own authorization and custody: the chain, its sequencer and the token issuer stay classical dependencies, and are disclosed. No claim of CNSA 2.0 compliance, NIST validation, an independent audit or production readiness is made without the evidence section 7 names. |

The architecture states the same requirements as named invariants (§4.3b of
[Vault_vNext_Architecture.md](Vault_vNext_Architecture.md)), and the admission criteria test them.

## 4. Maturity states

Each state has its own evidence, and none implies another.

| State | Meaning |
| --- | --- |
| **Specified** | normative text and pre-registered admission criteria exist |
| **Experimental** | code exists outside any admitted candidate |
| **Implemented** | it is in a candidate's bytes, and that candidate's rows pass by execution |
| **Enforced** | a deployed artifact, named by chain, address and code hash, refuses every non-conforming act; tests alone never set this |
| **Assured** | an independent cryptographic review and an audit of that artifact are complete, with findings closed and re-verified |
| **Production-ready** | recorded only in [BASE_MAINNET_PRODUCTION_GATES.md](BASE_MAINNET_PRODUCTION_GATES.md), by a signed-off PASS of every hard gate |

Where things stand on 14 December 2026:

| Capability | State |
| --- | --- |
| Generation-2 post-quantum authorization (this requirement) | **Specified.** Nothing implements it |
| On-chain ML-DSA-65 verification | **Experimental**: a pinned third-party verifier in [`pq-verifier-spike/`](../prototype/vnext-kernel/pq-verifier-spike/), unreviewed and connected to no kernel |
| A verifier class a Generation-2 kernel can admit that verifies a post-quantum signature itself | none |
| An emergency recovery mechanism meeting PQR-7 | none |
| Implemented, Enforced, Assured or Production-ready post-quantum authorization | none |

The owner's final decision of 14 December 2026 keeps four things apart:

| What | State |
| --- | --- |
| The existing candidate's admission verdict | `GEN2_NOT_ADMITTED` ([GEN2_ADMISSION.md](../prototype/vnext-kernel/GEN2_ADMISSION.md)) |
| The Generation-2 development program | BLOCKED, pending a compliant implementation, its verification and its assurance |
| This requirement's maturity | Specified |
| Production authorization | Not granted |

## 5. The security profile

- Each admitted generation binds exactly **one** security profile, fixed in its code and readable offline.
- The post-quantum leg's minimum target is **NIST security category 3**.
- **ML-DSA-65** (FIPS 204) is the initial research and engineering reference.
- **ML-DSA-87** and other category-5 alternatives are a higher-strength research direction. A verifier is never
  selected, or deployed, only because its algorithm has a higher parameter category.
- Algorithm agility happens through a controlled, authorised **migration** to a generation with its own bound
  profile, never by selecting an algorithm at run time. No silent downgrade, no implicit fallback, and no
  reassignment of a profile.
- The security category of an algorithm is not the achieved security of the vault. A category describes one
  scheme's parameters; the vault's security also rests on the verifier's correctness, the composition, the keys,
  every alternative path and the chain it runs on.
- For each signature scheme and authorization role, the profile binds exactly one signing construction, with its
  parameter set, encoding and domain, and the canonical encoding of the authorization message (section 5b). Different
  roles may use different approved schemes and constructions. There is no runtime negotiation, no implicit
  substitution, no cross-role signature reuse, no silent fallback and no security-profile downgrade. It does not
  select the final emergency verification scheme. _Interpreted by owner decision, 14 December 2026: as first written,
  the profile "names exactly one" signing construction, which means one per signature scheme and authorization role._

The architecture's `SecurityProfile` lattice (§12) stays unbuilt. A generation with one fixed profile has no
transition for it to judge.

## 5a. The existing candidate: transitional-classical

The Generation-2 candidate measured in [GEN2_ADMISSION.md](../prototype/vnext-kernel/GEN2_ADMISSION.md) verifies no
post-quantum signature in any configuration:

- With `requirePq` unset, every Hybrid-gated act runs on the ECDSA key alone.
- With it set, the only verifier class it can admit checks a classical attestation.
- Its migration, recovery and guardian paths are classical either way.

It is therefore classified **transitional-classical**. It does not qualify as Generation-2 ready.

- Its research, implementation history, tests and evidence are preserved as they are.
- Any future real-value deployment of a transitional-classical candidate requires its own explicit admission
  decision, a distinct generation or security-profile identity, and accurate disclosure.
- This classification authorises no real-value deployment.

## 5b. The authorization message and the signing construction

_Corrected 14 December 2026, by owner decision. PQR-1 first required a signature "over that act's digest", which
allowed a construction weaker than the bound profile. Section 10 records the change._

Every post-quantum signature PQR-1 requires covers the act's **authorization message**: the complete, canonical,
domain-separated encoding of everything that determines the act's effect. It is signed either directly, or through an
explicitly specified cryptographic construction that preserves the bound security profile. The authorization message
MUST have every property below.

| Property | Requirement |
| --- | --- |
| Unambiguous canonical encoding | Exactly one encoding per act, and no two acts with the same encoding: fixed-width or length-prefixed fields in a fixed order |
| Complete authorization-message binding | Every field that determines the act's effect is inside the signed message: the operation and all of its parameters, and the complete deployment identity (below) |
| Explicit domain separation | A context distinct from every other protocol, every other message type and every other use of the key (PQR-3) |
| Signature-mode and algorithm binding | The signature's identifier, its context or the message names the algorithm, the parameter set and the signing construction, so that a signature made under one is never accepted as another |
| Security-profile binding | The message names the bound security profile (section 5) |
| Generation and authority binding | The chain, the vault, the generation and the acting authority: the credential and guardian generations and the key identity (PQR-9) |
| Replay resistance | A one-time nonce domain and a deadline, so that one signature authorizes one act, once |
| Collision and second-preimage resistance | Wherever the message is hashed before it is signed, at least the bound profile's strength, by the rule below |

**The key identity** (interpreted 15 December 2026). The complete authorization message MUST bind the intended signing
key identity, directly or through an unambiguous, authenticated commitment that meets the applicable security-strength
requirement. The binding of the public key inside a signing construction (ML-DSA's tr inside μ, SLH-DSA's PK.seed and
PK.root inside H_msg) does not by itself put the key identity in the authorization message. A key identifier alone is
insufficient unless its binding to the actual verification key is independently established. The evidence MUST
evaluate key substitution, rotation, generation binding and cross-role replay.

**Deployment identity** (owner decision, 14 December 2026). The canonical authorization message binds the complete
deployment identity: the applicable chain, root, factory, implementation, vault, generation, authority and
security-profile identities.

- Each identifier keeps its complete native width, and no wider commitment is truncated. The vault's 160-bit address
  alone is never a sufficient deployment identity.
- Where a commitment stands for an identity the message binds, or for the action's parameters, its construction is
  explicitly specified and preserves the admitted security strength: at category 3, at least 192 bits of classical
  collision and second-preimage strength. This includes the deployment identities, and authority identities such as a
  post-quantum key identity or a guardian roster's commitment to its seats' keys. _Noted 15 December 2026:_ a 256-bit
  code hash, such as the EVM's keccak256 code hash, keeps its native width but gives only 128 bits of collision
  strength, so at category 3 a code identity rests on a commitment of at least 384 bits over the code itself.
- The bound identity of a root, factory or implementation determines its code and its creation-time effects, or the
  candidate establishes those effects another stated way, such as construction verified by a pinned deployer. A
  runtime code hash alone says what code an account runs, not what its creation did.
- A migration or an authorized implementation change leaves no earlier authorization valid, because the identity that
  authorization binds is no longer the deployment's.
- The evidence includes negative controls that refuse cross-chain, cross-deployment, cross-generation, cross-role and
  cross-implementation replay. _Interpreted 15 December 2026:_ a control counts only when its refusal comes from the
  signature over the bound field. It presents the replayed authorization with every unsigned input set to pass the
  candidate's non-cryptographic checks, a refusal by an unsigned echo of a signed field does not count, and a
  cross-role control between roles with different schemes signs for the other role with a key valid in the target
  slot.

**The signing constructions are distinct, and for each signature scheme and authorization role the bound profile
names exactly one** (section 5). They are not interchangeable: each signs a different input, and a verifier for one
MUST NOT accept a signature made under another, or one made for another role.

_Interpreted 15 December 2026:_ this sentence and the one-construction requirement apply to every reachable
authorization path, not necessarily to every entry point a general-purpose verifier contract exposes. A verifier that
exposes more than one construction is admissible only if the vault's authorization architecture demonstrably prevents
an unintended construction from being selected, substituted or accepted. The evidence MUST include attributable
negative controls demonstrating it: a signature made under each unintended construction is refused on every reachable
path, each refusal attributable to that prevention, and no input selects another entry point, verifier or construction.

**ML-DSA (FIPS 204).**

| Construction | What is signed | Rule |
| --- | --- | --- |
| **Pure ML-DSA** (FIPS 204 ML-DSA.Sign, with a context string) | the canonical authorization message itself | **Preferred where feasible.** FIPS 204 §5.4: "In general, the "pure" ML-DSA version is preferred." |
| **External message-representative computation** (FIPS 204 lets every signing step except the hedged variant's random value run outside the module that generates the signature) | the message representative of the canonical authorization message, computed exactly as FIPS 204 specifies for pure ML-DSA | Binds as pure ML-DSA does only when computed exactly as specified; the profile says so |
| **HashML-DSA** (FIPS 204 §5.4.1: a pre-hash, with a domain separator and the DER-encoded OID of the hash function or XOF) | the pre-hash of the canonical authorization message | The strength rule below |
| **Application-level digest signing** (the application hashes the message and signs the digest as the message) | an application digest of the canonical authorization message | The strength rule below, and never a generic 256-bit digest |

**The strength rule (FIPS 204, ML-DSA).** Where the message is hashed before it is signed, at the application level or
by HashML-DSA, FIPS 204 §5.4 requires an approved hash function or XOF (for example from FIPS 180 or FIPS 202) that provides at least
λ bits of classical security strength against both collision and second-preimage attacks, which takes a digest of at
least 2λ bits. For the category 3 minimum (ML-DSA-65, λ = 192):

- The external hash MUST provide **at least 192 bits of classical collision and second-preimage strength**, from a
  digest of **at least 384 bits**.
- **A generic 256-bit digest** (Keccak-256, SHA-256, SHA3-256 or any other) provides at most 128 bits of collision
  strength, and MUST NOT be the sole binding to the authorization message. The EVM's Keccak-256 is also not FIPS 202's
  SHA3-256, so it is not an approved function.
- **No authorization-message commitment MAY be truncated** below the length this rule requires.
- **SHA-512 MAY be evaluated** as an external hashing candidate. This specification does not select the final signing
  construction.
- **A hash establishes no post-quantum authorization by itself**, SHA-512 included. Only the verification of the
  post-quantum signature does (section 6).

**SLH-DSA (FIPS 205).** _Added by owner decision, 14 December 2026._ The eight properties apply equally to an SLH-DSA
leg, the emergency leg included. Its construction is stated in FIPS 205's own terms, not ML-DSA's.

| Construction | What is signed | Rule |
| --- | --- | --- |
| **Pure SLH-DSA** (FIPS 205 §10.2.1, `slh_sign` with a context string; domain separator zero) | the canonical authorization message itself | **Preferred where feasible.** FIPS 205 §10.2: "In general, the pure version is preferred." |
| **HashSLH-DSA** (FIPS 205 §10.2.2, `hash_slh_sign`; domain separator one and the DER-encoded OID of the hash function or XOF) | the pre-hash of the canonical authorization message | The FIPS 205 strength rule below |
| **Application-level pre-hashing** (the application hashes the message and signs the digest with SLH-DSA) | an application digest of the canonical authorization message | The FIPS 205 strength rule below, and never a generic 256-bit digest |

**The strength rule (FIPS 205, SLH-DSA).** Where the message is hashed before it is signed, at the application level or
by HashSLH-DSA, FIPS 205 §10.2 requires an approved hash function or XOF that provides at least 8n bits of classical
security strength against both collision and second-preimage attacks, which takes a digest of at least 2n bytes. The
category 3 parameter sets have n = 24:

- The external hash MUST provide **at least 192 bits** of classical collision and second-preimage strength, from a
  digest of **at least 48 bytes**, from an appropriate approved hash function or XOF.
- FIPS 205 says SHA-256 and SHAKE128 are only appropriate for category 1 parameter sets.
- **SLH-DSA's internal hash-function requirements are not its external message-binding requirements.** FIPS 205 says
  collisions on its internal functions are believed to have no adverse effect on its security, while collisions on
  the function that computes a digest of the content can result in forged messages. The rule above governs the
  external binding.
- The bullets of the FIPS 204 rule on generic 256-bit digests, truncation, SHA-512 and what a hash establishes apply
  to SLH-DSA as well.
- Stating these requirements does not select SLH-DSA as the final emergency scheme.

## 6. What is never evidence of post-quantum verification

| Not evidence | Why |
| --- | --- |
| A hash commitment of a key or a signature: Keccak-256, SHA-256, SHA-512 or any other digest | it shows that bytes are equal, not who signed them |
| An attestation signed with a classical key | the attestor's key falls to the adversary the requirement is about |
| A proof whose soundness rests on classical assumptions, such as a pairing-based SNARK | the adversary can forge the proof |
| A hash-preimage authorization (revealing a preimage of a committed value) | it is not signature verification; see 6a |
| Test vectors passing, or two implementations agreeing | conformance and agreement are not soundness, and not a review |

## 6a. Emergency recovery (the architectural direction)

The escape from a dead or hostile primary verifier is authorised by an **independently verifiable post-quantum
signature**. The mechanism MUST:

1. meet or exceed the admitted generation's post-quantum security target;
2. avoid any classical-only fallback;
3. avoid dependence on the primary verifier's availability or failure domain;
4. avoid any mandatory WalletWall-operated infrastructure;
5. preserve the destination, asset, authority, generation and replay binding;
6. remain recoverable under explicitly defined failure conditions;
7. lead only to a destination that preserves or exceeds the originating vault's admitted effective security profile.

**The failure domain (condition 3)** (owner decision, 15 December 2026). The failure-domain analysis includes the
cryptographic assumption family, and distinguishes five kinds of independence from the primary verifier:

| Kind | Independent when the emergency path does not share the primary's |
| --- | --- |
| Implementation independence | code that performs the check |
| Cryptographic assumption independence | hardness assumptions and primitives on which the scheme's security rests |
| Operational independence | people, processes and infrastructure that operate or serve the check |
| Execution-environment independence | runtime: contract, precompile, virtual machine or off-chain service |
| Key-management independence | generation, storage, custody and recovery of the authorizing keys |

- Independent implementations of ML-DSA may give useful implementation redundancy, but they do not by themselves
  establish cryptographic-family independence.
- The analysis names every primitive the emergency path shares with the primary, down to the underlying permutation
  or compression function. It counts every hash the emergency path relies on, not only the signature scheme's
  internals: its message, identity and destination commitments, and the digest of any classical leg.
- For example, ML-DSA uses SHAKE256 and SHAKE128 (FIPS 204), every function of SLH-DSA's SHAKE parameter sets is
  SHAKE256 (FIPS 205 §11.1), and SHAKE128 and SHAKE256 (defined in FIPS 202) and the EVM's keccak256 all rest on the
  Keccak-f[1600] permutation. An SLH-DSA leg on SHA-2 whose bindings are keccak256 or SHAKE commitments therefore
  still shares Keccak-f[1600] with ML-DSA.
- The candidate states its admitted primary-verifier failure model explicitly, and that model includes failure of the
  primary cryptographic assumption family. The emergency architecture demonstrates survivability under every failure
  the model admits, and the evidence states, for each of the five kinds, whether the emergency path is independent of
  the primary.
- SLH-DSA and other appropriate standards-backed alternatives are evaluated, without selecting an implementation
  prematurely. If no compliant mechanism is feasible, the production admission block stays (below).

**The emergency destination (condition 7)** (owner decision, 15 December 2026).

- The emergency destination preserves or exceeds the originating vault's admitted effective security profile.
- It is evaluated over its complete downstream custody and authorization boundary, not merely its signature
  algorithm: its authorization, key binding, replay resistance, operational independence and recovery guarantees are
  each equivalent or stronger.
- The comparison holds when the relocation executes, not only when the destination is committed: the relocation
  checks the committed destination identity, its code included, when it executes. A destination whose custody or
  authorization boundary can be weakened after commitment, by any authority including its own, does not qualify: for
  example an account whose EIP-7702 delegation or proxy implementation can be replaced, or whose roster can be
  replaced on weaker authority.
- The destination's own emergency path, followed as far as it goes, never leads back to the originating vault or to
  any vault whose emergency path leads to it: the chain of emergency destinations has no cycle.
- Emergency relocation never downgrades security implicitly.
- Any exception requires a separate explicit owner decision and supporting evidence.
- PQR-5 already bars a migration destination whose bound profile is weaker or absent. This extends the comparison to
  the emergency destination's whole boundary.

Rows `G2-PQ-EMERGENCY-FAILURE-DOMAIN` and `G2-PQ-EMERGENCY-DESTINATION` record both.

The following also apply:

- No recovery algorithm or implementation is selected here.
- SLH-DSA (FIPS 205) and other standards-backed approaches may be evaluated separately. A lower-category alternative
  does not qualify merely because it is post-quantum.
- For an SLH-DSA emergency leg, pure SLH-DSA is the preferred experimental baseline where feasible. Any alternative
  construction is explicitly identified, justified and independently evaluated, and the eight properties and the
  FIPS 205 strength rule of section 5b apply to it. Nothing here selects SLH-DSA as the final emergency scheme.
- A hash-preimage exit is a research candidate, not an admitted exception. Any future exception requires evidence
  and a separate owner decision.
- **If no compliant recovery architecture is available, the generation stays blocked from production admission.**
  The requirements are not weakened to make deployment possible.

## 7. Kinds of evidence, kept apart

| Kind | What it would show | Claimed here |
| --- | --- | --- |
| Standards alignment | the design uses standardised schemes and parameter sets | no more than this document |
| Algorithm validation | an implementation passes NIST's algorithm tests (CAVP/ACVP) | no |
| Verifier correctness | the on-chain verifier accepts exactly the valid signatures | no |
| Protocol assurance | the composition (kernel, verifier, keys, paths) has the properties above | no |
| Independent assessment | an independent party reviewed the above | no |
| System-level security | the deployed system resists the stated adversary end to end | no |
| Formal certification | FIPS 140 / CMVP validation, CNSA 2.0 compliance or similar | no |

## 8. Guardrails

**NIST.** These are the technical reference:

- FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) and SP 800-208 (LMS, XMSS).
- FIPS 204 §5.4 and §5.4.1, for what may be signed in place of a message: "pure" ML-DSA preferred, and the strength
  an external hash must keep (section 5b).
- NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* (final, October 2026). It deprecates
  quantum-vulnerable digital signatures, ECDSA included, after 2030 and disallows them after 2035 (§4, Table 2).
- It describes a hybrid ("dual") signature as one that verifies only if every component verifies (§3.2.2), as
  typically temporary, and as carrying the cost of independent security review (§3.2).

**NSA CNSA 2.0.** It governs National Security Systems, which this is not. It is used only as a higher-strength
benchmark, and no CNSA 2.0 compliance is claimed.

- nsa.gov states that CNSA 2.0 replaces CNSA 1.0 on a phased timeline running through 2031.
- NSA's published CNSA 2.0 guidance names ML-DSA-87, and LMS and XMSS for software and firmware signing, as its
  signature algorithms. It also says NSA does not require hybrid solutions, and that a hybrid or composite label
  does not by itself make a system quantum-resistant.
- *Verification note:* the guidance PDFs could not be retrieved by this lane's tools on 14 December 2026 (HTTP 403).
  These three points restate NSA's published guidance and were not re-read from the primary text here.

**Assurance methodology.** This follows publicly documented practice of independent security assessors:

- independent reconstruction of selected results from the normative text, never by re-running the author's tools;
- differential testing against independent implementations;
- adversarial catalogues with a positive control per refusal;
- mechanised or formal analysis where it applies;
- reports that name their reviewers;
- a staged sequence: review, remediation, re-verification, audit.

No engagement is implied.

## 9. Where it is recorded

| Place | What |
| --- | --- |
| [`generation-2/ADMISSION_CRITERIA.json`](../prototype/vnext-kernel/generation-2/ADMISSION_CRITERIA.json) | rows `G2-PQ-GENESIS`, `G2-PQ-SCOPE`, `G2-PQ-SOUND-CLASS`, `G2-PQ-FAIL-CLOSED`, `G2-PQ-NO-DOWNGRADE`, `G2-PQ-MIGRATION-FLOOR`, `G2-PQ-GUARDIAN`, `G2-PQ-EMERGENCY` (which narrows K-14), `G2-PQ-KEY`, `G2-PQ-PROFILE`, `G2-PQ-INDEPENDENCE`, and `G2-PQ-MESSAGE-BINDING` (which narrows `G2-PQ-SCOPE`, for section 5b), then `G2-PQ-DEPLOYMENT-IDENTITY` and `G2-PQ-CONSTRUCTION-PER-ROLE` (which narrow `G2-PQ-MESSAGE-BINDING`), then `G2-PQ-REFUSAL-BOUND` (which narrows `G2-PQ-SCOPE`, for section 2's classical refusal authority), `G2-PQ-EMERGENCY-DESTINATION` and `G2-PQ-EMERGENCY-FAILURE-DOMAIN` (which narrow `G2-PQ-EMERGENCY`, for section 6a); appended, none relaxing a registered row |
| [GEN2_ADMISSION.md](../prototype/vnext-kernel/GEN2_ADMISSION.md) | the rows FAIL on the candidate as implementation failures, which no owner decision answers, so they name none; the verdict is `GEN2_NOT_ADMITTED` |
| [Vault_vNext_Architecture.md](Vault_vNext_Architecture.md) §4.3b | the requirements as named invariants |
| [BASE_MAINNET_PRODUCTION_GATES.md](BASE_MAINNET_PRODUCTION_GATES.md) | PG-01, PG-04, PG-05 and PG-13 amended; new hard gate PG-16 and stop condition ST-11; every gate OPEN |
| [THREAT_MODEL.md](THREAT_MODEL.md), [SECURITY.md](../SECURITY.md), [ZK_PQ_Status_Matrix.md](ZK_PQ_Status_Matrix.md), [Security_Assumptions.md](Security_Assumptions.md) | the requirement, stated as not met |
| [`test/Gen2PostQuantumRequirement.test.ts`](../test/Gen2PostQuantumRequirement.test.ts) | guards that the requirement stays stated and is never described as met |

## 10. What this supersedes

Each earlier statement stays in place with a notice. History is not rewritten.

| Earlier statement | Now |
| --- | --- |
| Custody adjudication §7.2: the real-value generation ships with `requirePq = false`, and no "quantum" claim of any kind can attach to it | **Superseded for Generation 2.** §7.2's G5 independence requirement and its reasoning about operational dependencies stand, as PQR-8. Claims follow PQR-12, PG-05 and PG-13 |
| Custody adjudication §10 item 2, "Ship v1 with `requirePq = false`" (recommended yes) | **Superseded for Generation 2** |
| Custody adjudication §10 item 6 (a null verifier on a dormant floor) | Moot for Generation 2, which has no dormant floor. It applies only to a transitional-classical candidate |
| PG-01, PG-04, PG-05: the `requirePq = false` floor, "no verifier is on the spend path", "ECDSA-only floor, no PQ claim" | **Superseded**, by amendment of the gate text. Every gate stays OPEN |
| Architecture §4.3a: `EcdsaOnly` admissible and `Hybrid` "the default"; §12: hybrid "the default posture during transition" | For Generation 2, hybrid post-quantum authorization is **mandatory** (§4.3b). `EcdsaOnly` describes only the transitional-classical class |
| Architecture §24.2: its row "Silent crypto downgrade" reads "unreachable" | Corrected: no kernel built so far has the partial order. PQR-5 requires it |
| GEN2_ADMISSION.md 10.2 ("Yes, unchanged") and OD-SECURITY-PROFILE's recommendation (A), "defer again" | **Superseded:** 10.2 is answered no for Generation 2, and the profile is section 5 above |
| The verifier spike's README, resting the Generation-2 requirement on a record outside this repository | It now rests on this document |
| PQR-1, the invariant I-PQ-AUTHORIZATION-MANDATORY and row `G2-PQ-SCOPE` as first written: a post-quantum signature "over that act's digest" | **Corrected 14 December 2026:** over the act's complete, canonical, domain-separated authorization message (section 5b). PQR-1 and the invariant carry a correction notice; the appended row `G2-PQ-SCOPE` keeps its statement and is narrowed by `G2-PQ-MESSAGE-BINDING` |
| Sections 5 and 5b and row `G2-PQ-MESSAGE-BINDING`: the bound profile "names exactly one" signing construction, and the message binds "the chain, the vault, the generation and the acting authority" | **Interpreted 14 December 2026:** exactly one construction per signature scheme and authorization role, and the complete deployment identity at full native width, with strength-preserving commitments; SLH-DSA stated in FIPS 205 terms. Sections 5 and 5b carry the interpretation; the appended row `G2-PQ-MESSAGE-BINDING` keeps its statement and is narrowed by `G2-PQ-DEPLOYMENT-IDENTITY` and `G2-PQ-CONSTRUCTION-PER-ROLE` |
| Section 2: an act that can only refuse and stays classical is "bounded in count or time"; section 6a condition 3's "failure domain", not defined; section 6a, silent on the strength of the emergency destination | **Decided 15 December 2026:** classical-only refusal authority is bounded in its cumulative effect, and any renewal of containment beyond the admitted bound requires post-quantum authorization; the failure domain includes the cryptographic assumption family, with five kinds of independence distinguished; the emergency destination preserves or exceeds the originating vault's admitted effective profile over its whole boundary (condition 7). The appended rows `G2-PQ-SCOPE` and `G2-PQ-EMERGENCY` keep their statements and are narrowed by `G2-PQ-REFUSAL-BOUND`, `G2-PQ-EMERGENCY-DESTINATION` and `G2-PQ-EMERGENCY-FAILURE-DOMAIN`; for Generation 2 the architecture's `I-CONTAINMENT-BUDGET` and `I-VETO-BOUND` keep their statements and are narrowed by `I-PQ-REFUSAL-BOUND` |
| Section 5b: "negative controls that refuse" each kind of replay, without saying what must refuse it | **Interpreted 15 December 2026:** a control counts only when its refusal comes from the signature over the bound field, and a refusal by an unsigned echo of a signed field does not. The appended row `G2-PQ-DEPLOYMENT-IDENTITY` keeps its statement; section 5b and `I-PQ-DEPLOYMENT-IDENTITY` carry the interpretation |
| Section 5b: "the key identity (PQR-9)" in the generation and authority binding, and "a verifier for one MUST NOT accept a signature made under another" | **Interpreted 15 December 2026:** the complete authorization message must bind the intended signing key identity, directly or through an unambiguous, authenticated commitment of the required strength, and a construction's internal binding of the public key does not by itself do so; the one-construction rule applies to every reachable authorization path, and a verifier exposing more than one construction is admissible only where the vault demonstrably prevents an unintended one from being selected, substituted or accepted, and the evidence must include attributable negative controls demonstrating it. The appended rows `G2-PQ-MESSAGE-BINDING` and `G2-PQ-CONSTRUCTION-PER-ROLE` keep their statements; section 5b, `I-PQ-MESSAGE-BINDING` and `I-PQ-CONSTRUCTION-PER-ROLE` carry the interpretation |

## 11. What is not done

These are the remaining engineering dependencies, and none is started here:

- a verifier class, and a provenance root that creates it, that verifies the post-quantum signature itself (PQR-3), with its adapter;
- a signing construction and a canonical authorization-message encoding that meet section 5b, named by the bound profile;
- one construction per signature scheme and authorization role, and the deployment identity bound at full native width
  with strength-preserving commitments, with the replay negative controls section 5b requires;
- key registration that refuses degenerate keys and binds key identity (PQR-9);
- the emergency recovery mechanism (PQR-7), evaluated and selected separately, with its explicit primary-verifier
  failure model, the evidence for each of the five kinds of independence, and a destination at least as strong as the
  vault (section 6a);
- a cumulative bound on classical-only refusal authority, with renewal beyond it only under post-quantum authorization
  (section 2), its quantitative parameters proposed by candidate research;
- the bound security profile (section 5) in a kernel;
- post-quantum legs on every guardian approval that can change authority (PQR-1);
- measured costs under the cap and on Base (PQR-11);
- the assurance sequence (PQR-10) and CI jobs for the suites.

On 14 December 2026 the owner approved a separate candidate engineering effort for them (`OD-PQ-CANDIDATE`), for
architecture research, feasibility assessment, isolated prototyping and evidence generation only. It authorizes no
production implementation, real-value deployment, admission, or relaxation of any requirement in this document.

Until a candidate that does these things is built and measured, Generation 2 is **Specified** and nothing more, and its
development program is BLOCKED.

## 12. Specification freeze

After the convergence review of 15 December 2026 (owner decision), this specification is frozen. Only a material
security defect, an architectural contradiction or an independently demonstrated requirement deficiency reopens it.
Editorial preferences and unresolved implementation choices do not.

The specification defines the required security properties. Candidate research determines how those properties can be
achieved, including the quantitative parameters the specification leaves open, such as the bound on classical-only
refusal authority (section 2).

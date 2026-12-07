# Generation-2 committed authority: the record

> # EXPERIMENTAL · NOT AUDITED · NOT PRODUCTION · NO DEPLOYMENT · NOT ADMITTED
>
> A research prototype. A successor **candidate** to the binding-lapse successor, compiled in-test against a **local
> mock** asset. Nothing was deployed, no network configuration exists, and no real token or address appears anywhere in
> this tree. It changes no verdict: Generation 2 stays `GEN2_ADMISSION_BLOCKED`, `PRODUCTION_BASE_USDC = NOT_ADMITTED`
> and `MAINNET_REAL_FUNDS = NOT_APPROVED`. The repository's real-funds warnings are unchanged.
>
> **This is structure, not post-quantum enforcement.** No post-quantum signature is verified anywhere in this kernel.
> Section 9 says exactly what the structure is worth today, which against a quantum adversary is nothing.

## 1. What this is

The binding-lapse successor left two paths on which the guardian quorum, with no second factor, **chooses where the
balance or the credential goes**: `bindMigration` (the quorum and the credential's ECDSA key) chooses where the whole
balance goes, and `initiateRecovery` (the quorum alone) chooses who holds the vault next and under which verifier.
Requiring the second factor on those paths would close them, and would also break the property the exit exists for: a
vault whose verifier has died must still be able to leave (`I-EXIT-REACHABILITY`).

This candidate separates the two things those paths do.

- **Choosing** is done in advance, under the vault's whole active profile, as a **commitment**: up to two exit
  destinations (`commitExit`) and one backup credential (`commitRecovery`).
- **Triggering** stays where it was, on the quorum for a recovery and on the quorum and the floor for a migration, and
  consults no plane. While a commitment stands, a trigger pulled after it reaches what was committed and nothing else.

On an armed vault, while a commitment stands, a classical-only path can still pull a trigger, and can choose between
the at most two committed exits. It cannot name a new outcome, replace one or remove one.

Four limits on that sentence, each taken up below:

1. **A commitment does not undo a trigger already pulled** (sections 3 and 6). An adversary who acts before the holder
   commits is not stopped by the commitment.
2. **Commitments restrict the honest side too**, which creates states with no exit (section 7).
3. `setGuardians` still lets the quorum choose the roster (section 6).
4. The whole of it rests on a verifier that is classical today (section 9).

## 2. The declared delta

Against `../generation-2-binding-lapse/contracts/VaultKernelGen2LapsePrototype.sol`, statement for statement
(`test/Gen2CommittedAuthorityDerivation.test.ts` applies exactly these edits to that kernel and requires the result):

| # | Change | Where |
| --- | --- | --- |
| 1 | Three words of state, appended after every inherited one: `exitCommitments[2]`, `recoveryCommitment`, each with its public getter | slots 16 to 18 |
| 2 | `commitExit(slot, destination, …)`: the whole profile, in NORMAL; a zero vault revokes the slot | new |
| 3 | `commitRecovery(change, verifier, …)`: the whole profile, then the backup's own proof of possession and a verifier the vault would admit; a zero signer revokes | new |
| 4 | `bindMigration`: one guard, `CommitmentMismatch` unless no exit is committed or the destination is a committed one | 1 statement |
| 5 | `initiateRecovery`: one guard, `CommitmentMismatch` unless no backup is committed or the proposal is the committed one | 1 statement |
| 6 | `setVerifier`: on the edge that arms the second factor, every commitment is zeroed, and an event says so | 1 statement |
| 7 | `retire`: the credential's whole active profile where the floor alone stood; two more arguments, so a new selector | 1 statement, 1 signature |
| 8 | One error, three events, two action tags, six internal helpers, and the contract's name | |

Nothing else moves. In particular `executeRecovery` neither reads nor clears a commitment, the inherited storage layout
is unchanged slot for slot, and no inherited selector changes except `retire`'s.

**Cost.** Runtime 21,317 bytes, 1,716 more than the lapse successor. That is 659 bytes under the candidate's ceiling of
21,976 and **59 bytes under the admission record's own stop line** of 21,376. Any further delta of more than 59 bytes
crosses the stop line. Section 10 lists mitigations that were not built partly for that reason.

## 3. The rules

**Committed exits.** Slot 0 is the primary and slot 1 the fallback. Each holds
`keccak256(abi.encode(vault, codeHash, generation))` or zero. The slots carry no priority: a trigger may bind either.
Nothing about a destination is judged when it is committed, so a successor can be committed before it is deployed;
`bindMigration` judges it when it is bound, as it always has. With both slots zero the vault binds as the lapse
successor does.

**Committed recovery is an opt-in profile, and it changes what guardians are for.**

- What the holder gains: inside the profile, on an armed floor and while the commitment stands, a quorum acting
  without the credential's whole profile can start a recovery only to the committed backup, under its committed
  verifier.
- What the holder gives up: the guardians can no longer rescue a holder who has lost the credential and the backup,
  and they can no longer remove a credential whose holder, or whose thief, keeps the whole profile, because that
  credential decides the outcome.

A vault enters the profile only by an act of its own credential, and leaves it by another such act or by the arming
edge below. A vault that never commits a backup keeps the lapse successor's recovery semantics exactly.

**This departs from a recorded decision.** The architecture's section 22 D1 accepts a malicious quorum as a
catastrophic compromise and forbids any claim that the system protects against one. Inside the profile that premise no
longer holds as written, which is why the profile is opt-in, off by default, and listed in section 11 as text that
would have to be decided again.

**Possession is asked for at commitment.** On an armed floor the backup signs "I hold this credential, for this vault"
with both its factors, through the verifier it would be installed with. On an ECDSA-only floor only its ECDSA
statement and its key's preimage are checked, and the arming edge voids that commitment. The statement names neither
its purpose, nor the verifier, nor a time: it shows that the keys signed for this vault once, not that anybody holds
them today. Inside the profile a backup nobody holds is not a slip the next recovery corrects. It is the end of
recovery.

**Commitments are sticky.** Rotation, verifier replacement, containment, a roster change, a binding, its lapse and a
recovery all leave them where they were. Only an act that passes the whole profile replaces or revokes one, and until
a replacement is mined the outcome it replaces can still be triggered. Whoever holds a vault after a recovery inherits
what the previous credential committed and has to read it. The three words are public, and the three events that write
or erase them are enough to reconstruct them from the log.

**The arming edge voids them.** The one transition that turns the second factor on is taken with the ECDSA key alone.
Every commitment standing at that moment was made by that key alone, so the edge zeroes them and emits
`CommitmentsVoided`. A commitment standing on an armed floor was therefore written by an act that passed the second
factor. Zeroing leaves the vault where the lapse successor stands until its armed credential commits: no word is left
that nobody can satisfy, **and nothing is protected in between**. Both triggers choose again until the vault commits,
so arming and committing belong in one transaction.

**Nothing is read at execution, so a commitment does not undo a trigger already pulled.** A commitment made or changed
after a recovery was started neither blocks nor redirects that request, and a binding made before an exit was committed
runs its course. The credential's veto over an approved request is what it was: the two counted cancellations, and the
arming-edge residual the kernel already records. Section 6 measures what this costs.

## 4. Every state-changing function, and what a commitment is to it

"Whole profile" is the ECDSA key and, when the floor mandates it, the second factor through the vault's verifier.
"Floor" is the ECDSA key alone. "Quorum" is `k` guardian attestations, each ECDSA or ERC-1271.

| Function | What it takes | What a commitment is to it |
| --- | --- | --- |
| `initialize` | One-shot, in the transaction that creates the clone | A vault is born with no commitment |
| `receive` | Nothing | Nothing |
| `execute` | Whole profile, then the policy plane | Nothing. A vault that can spend can also re-commit |
| `rotateCredential` | Whole profile, and the incoming credential's possession | Leaves every word. A commitment signed and not yet mined is void under the new generation |
| `setVerifier` | Whole profile; the second factor can never be turned off | On the arming edge, zeroes all three words. Otherwise leaves them, and never changes the verifier a backup was committed with |
| `setPolicy` | Whole profile | Nothing |
| `setGuardians` | Quorum | Leaves every word: a new roster is as restricted as the old one. See roster capture, section 6 |
| `initiateRecovery` | Quorum | **Reads** the backup word: inside the profile, the committed proposal and no other |
| `cancelRecovery` | Floor, twice per epoch | Nothing |
| `cancelRecoveryByQuorum` | Quorum | Nothing |
| `executeRecovery` | The incoming credential's possession, after the delay; anyone may submit | Reads none, clears none |
| `enterContainment` | Quorum; 3 days at a time, 6 in 30 | While contained, no commitment can be made or changed |
| `commitExit` | Whole profile, in NORMAL | **Writes** one exit word |
| `commitRecovery` | Whole profile, then the backup's possession and an admissible verifier, in NORMAL | **Writes** the backup word |
| `bindMigration` | Quorum and floor | **Reads** the exit words: while either is set, a committed destination and no other |
| `retire` | Quorum and whole profile, after the delay | Nothing |
| `egress` | Nothing; no discretion over recipient or amount | Nothing: the recipient is the binding's |

`test/Gen2CommittedAuthorityAuthority.test.ts` runs the repository's own authority checker on these statements. The
checker itself observes the whole profile before the first write of `commitExit`, the whole profile and then possession
on `commitRecovery`, and the quorum and then the whole profile on `retire`.

## 5. The classical paths, before and after

The lapse successor's inventory lists the paths on an armed vault that need no post-quantum key. With **both** an exit
and a backup committed, **and no trigger pulled before they were**:

| # | Path | Before | Now |
| --- | --- | --- | --- |
| C-1 | `bindMigration`, `egress`, `retire` | The whole balance, to a contract of the adversary's choosing, and the vault retired toward it | The balance can be driven to a committed destination and nowhere else. The vault cannot be retired |
| C-2 | `initiateRecovery`, `executeRecovery` | The credential and the verifier replaced by the adversary's | A recovery to the committed backup can be started. It cannot be completed without the backup's second factor, and no other can be started |
| C-3 | `setGuardians` | The roster replaced | Unchanged. It no longer leads to C-1 or C-2, and it takes every trigger from the honest side |
| C-4 | `cancelRecovery` | Two cancellations per epoch | Unchanged |
| C-5 | `enterContainment` | Spending denied, 6 days in 30 | Unchanged, and commitments cannot change while it lasts |
| C-6 | `execute`, `rotateCredential`, `setVerifier`, `setPolicy` through the attestation verifier | Everything the credential can do | **Unchanged, and now also `commitExit`, `commitRecovery` and `retire`.** See section 9 |
| C-7 | `cancelRecoveryByQuorum` | A live request withdrawn | Unchanged |

**Both triggers have to be committed.** An exit alone leaves the recovery free to choose, and a backup alone leaves the
migration free to choose. Of the model's 432 states (section 7), the adversary of section 6 is refused in the 288 with
both committed and takes the vault in the other 144. The model's states have no trigger already pulled in them.

## 6. Forced triggers, pre-emption, denial and timing

An adversary holding the credential's ECDSA key and every guardian's key, and no second factor, can still pull both
triggers. `test/Gen2CommittedAuthority.test.ts` measures rows 1 to 6 in CA-5 and CA-5b, row 8 with the roles reversed
(the holder cancelling the adversary's request), and the commitment half of row 7 in CA-1. Row 7's budget is the lapse
successor's and was not re-measured, and "permanent" in row 6 is read from the code: no function lets the credential
change a roster.

| # | What it does | Effect | What bounds it | The holder's answer |
| --- | --- | --- | --- | --- |
| 1 | Binds a committed destination that works | Spending is refused for the binding's lifetime; from day 7 anyone can move the balance to that destination | Nothing counts repetitions | The balance is at the holder's own successor. That is the design's outcome, not a failure |
| 2 | Binds a committed destination that cannot take the asset | Spending and re-commitment are refused, and the exit moves nothing. At the lapse the adversary can bind again | One block per 21-day cycle in which the holder can act first | Win one such block and replace the exit under the whole profile. **Not otherwise bounded** |
| 3 | Starts a recovery to the committed backup | `bindMigration` is refused while the request lives, up to 21 days. Spending is unaffected | Two cancellations by the credential per epoch. Nothing counts initiations | Complete it, which ends that request and starts a new epoch. The quorum can start the same one again at once, so the exit reopens only when the honest side's binding is mined first. If the backup cannot be used the request can only be cancelled or waited out. **Not otherwise bounded** |
| 4 | **Pre-emption.** Starts a recovery to its own credential before the vault commits a backup, and spends the credential's two cancellations itself: they take only the ECDSA key | The commitment, made later under the whole profile, does not touch the request. At maturity the vault is the adversary's, and it revokes the commitments | The honest quorum's own cancellation, if the roster is still the honest one | The honest quorum withdraws the request; inside the profile no other can then be started |
| 5 | **Pre-emption with the roster captured first** (row 6, then row 4) | As row 4, and the honest guardians can no longer cancel | **Nothing in the kernel** | Spend the balance out under the whole profile before the request matures. Found by independent review, and reproduced |
| 6 | Replaces the guardian roster | The honest guardians hold no trigger any more | NORMAL only. **Permanent** | None in the kernel. With the verifier alive the holder spends as before; if it dies, every remaining path is a trigger the holder cannot pull |
| 7 | Contains the vault | Spending and commitment changes refused | 3 days at a time, 6 in 30 | Wait |
| 8 | Cancels an honest recovery | The quorum starts its delay again | Twice per epoch | The third request stands |

The same pre-emption exists on the exit: a binding to the adversary's destination made before any exit is committed
cannot be stopped in its window and cannot be committed over, since a commitment is made in NORMAL. That is the lapse
successor's C-1, unchanged.

**So commitments protect a vault from the moment they are made, and only if nothing is pending at that moment.** The
order that works is: commit both outcomes first, on a vault whose guardians' keys have never signed anything, before it
is funded. Under the threat model a key is exposed by its first published signature, so until the guardians sign, a
quorum cannot be forged and neither trigger can be pulled ahead of the holder. On a vault that already has history,
read `recovery()` and the safe state before relying on a commitment, and treat a live request to anything but the
committed backup as a compromise in progress.

What the adversary cannot do, on an armed vault with both outcomes committed before it pulled a trigger: name a
destination, name a credential or a verifier, revoke or replace a commitment, or retire the vault.

Nothing in this kernel counts triggers. Three denials follow from that, and this candidate bounds none of them: a
binding forced again at every lapse (rows 1 and 2), a recovery started again whenever the last one ends (row 3), and
roster capture (row 6). Section 10 records the mitigation considered for each, and for pre-emption, and why none was
built here.

## 7. The asset trap that commitments create

A commitment restricts the honest quorum exactly as it restricts a forged one. That creates a failure the lapse
successor did not have. [`model.ts`](model.ts) states it in six facts about a vault and two formulas, and
`generation-2-committed-authority/test/Gen2CommittedAuthorityModel.test.ts` drives the real kernel through the model's
states, with an honest solver in all 432 and with the adversary of section 6 in the 72 configurations its answer can
depend on, and requires the kernel's answers to be the model's.

**The trap, exactly.** The assets cannot leave when three things have failed at once:

1. **the whole profile**: the vault's verifier is dead, or the holder has lost one of the credential's two keys;
2. **the exit trigger**: the holder has lost the credential's ECDSA key, which the trigger takes, or at least one exit
   is committed and every committed one is a destination that cannot take the asset;
3. **the recovery trigger**: a backup is committed and is unusable, because nobody holds it or because its verifier is
   the vault's own and is dead.

**One lost key can be two of the three.** The credential's ECDSA key is half of the whole profile and it is the floor
the exit trigger takes. A holder who loses it, inside the profile, has only the backup, whatever exits are committed
and whether or not the verifier is alive.

| Of 432 states | Count |
| --- | --- |
| Reachable | 210 |
| Trapped with the profile not working and no quorum. The lapse successor is trapped there too | 180 |
| **Trapped by commitments: the three failures above, with the quorum available** | **42** |
| of which: every key held, the verifier dead, every committed exit bad, the backup unusable | 6 |
| of which: the second factor lost | 9 |
| of which: the credential's ECDSA key lost | 27 |

Each of the 42 is reachable on the lapse successor, where the quorum would install a new credential. In 39 of them the
adversary of section 6 is refused as well; in the other 3 no exit is committed, so it binds a destination of its own
with the ECDSA key the holder lost. That is the trade, stated: commitments take 288 states from that adversary and
cost the honest holder 42.

**This narrows two recorded invariants, and is not presented as preserving them.** `I-EXIT-REACHABILITY` asks every
reachable state for a withdrawal or a migration execution "available without consulting any plane", and
`I-MIGRATION-NONTRAP` (T0) forbids an asset state with no authorized exit. In the 42 states the migration trigger is
still plane-free, and it either cannot be pulled by the honest side or reaches only destinations that cannot take the
asset. The trigger was kept free of the plane; what it leads to was not kept. Row K-10 of the admission criteria
("every state has a plane-free exit") does not hold in them.

**Two mitigations, both built, both committed in advance.**

- **The verifier-diverse backup frees the vault in all 42.** A backup committed under a different verifier, held by
  somebody. It may be the holder's own keys. The quorum starts the recovery, the backup completes it, the vault leaves
  the dead verifier or the lost key behind, and the whole profile works again.
- **The fallback exit frees it in 15 of the 42**: the ones in which the holder still has the ECDSA key the trigger
  takes. A second committed destination with an independent failure mode.

Repairing any one of the three failures makes a trapped state reachable, and no repair ever traps a reachable one
(`test/Gen2CommittedAuthorityTrapModel.test.ts`).

**What remains.** A vault in which all three have failed is trapped, and so is any vault whose profile does not work
and whose quorum is unavailable, as before. **No classical path was added to escape either.** Where the adversary of
section 6 still gets in, in 63 of the 222 trapped states, a trigger was left free to choose because one of the two
outcomes was never committed, and it gets in exactly as it would on the lapse successor.

**Options examined and not built.**

- _Commitments that expire unless renewed._ In the trap nothing passes the whole profile, so nothing can renew them.
  They would lapse, and the quorum and the floor would choose again. That is a classical bypass reached by waiting.
- _A classical release after a long delay, with a veto under the whole profile._ The veto needs the profile, which is
  the thing that has failed. Same bypass.
- _More than two exit slots._ Each costs bytes the kernel no longer has (section 2), and none helps a holder who lost
  the ECDSA key.

**What the model leaves out.** Time, and an adversary racing the holder: a state is where the vault can end up, and
"reachable where the profile works" assumes the holder gets a block in NORMAL. History: no trigger is already pulled in
a state. The policy plane, containment, native value and unadmitted tokens. And cryptography: the model's adversary is
assumed unable to produce the second factor. Sections 6 and 9 take up the first, second and last of these.

## 8. Commitment strength, and what rests on Ethereum's own hashes

The project's security-margin constraints, SM-C1 to SM-C6, come from its Quantum Lab research line and are not in this
repository, so each is restated where it is applied. SM-C1 asks, for each goal, for the component that sets its floor,
in bits and as a category, in both settings, and forbids describing a profile by its signature's category alone.

| Goal | Component that sets the floor | Classical setting | Quantum setting | Category |
| --- | --- | --- | --- | --- |
| Only the holder chooses an outcome (`commitExit`, `commitRecovery`, `retire`) | The verifier's check of the second factor. **Under the one class the Generation-2 root creates this is an attestor's secp256k1 ECDSA signature** | About 128 bits: the discrete logarithm on a 256-bit curve | **0 bits.** A recovered attestor key passes the whole profile | None |
| A trigger pulled later reaches only a committed outcome | Second-preimage resistance of Keccak-256 over the committed preimage, and `EXTCODEHASH` equality at bind and at egress | 256 bits, generic | Generic quantum search: on the order of 2^128 Keccak-256 evaluations, in sequence | The generic bound of a 256-bit preimage search is that of category 5's reference problem. Keccak-256 is not a reference primitive |
| The same, where an adversary influenced what was committed | Collision resistance of Keccak-256 | 128 bits, generic | No more than a 256-bit hash allows | 2 at most, whatever signature scheme is used |
| The same, for a destination committed before it is deployed | Collision resistance of the 160-bit address | 80 bits, generic | Lower in the query model | **Below category 1** |
| Completing a recovery takes the backup's holder | The backup's verifier, as in the first row | As the first row | As the first row | None |

Reading the table:

- **SM-C1.** The first row sets the floor for everything. The second row holds against an adversary with every
  classical key, and it does not matter, because the first row lets that adversary re-commit.
- **SM-C2** (no digest shorter than twice the parameter set's strength is signed in place of a message; a 32-byte
  digest makes the profile category 2 for chosen content). Every signature in this kernel is over a 32-byte Keccak-256
  digest: EIP-712-framed for an action, a bare tagged hash for the two possession statements. A profile built on it is
  category 2 for chosen content at most, whatever parameter set stands behind the verifier. Keccak-256 is also not
  SHA3-256.
- **SM-C3** (commitments and key identities of at least 512 bits for a category 5 target, never truncated below twice
  the target strength) **is not met.** Commitments and the second factor's key identity are 256-bit words, and
  addresses are 160-bit truncations. A category 3 target wants 384-bit commitments and a category 5 target 512-bit
  ones. Meeting it needs a different commitment construction, and more storage and bytes than this kernel has left.
- **SM-C4** (exactly one profile version per authority at a time; no fallback, no negotiation). Each authority has one
  profile: choosing takes the whole profile, a recovery trigger takes the quorum, a migration trigger takes the quorum
  and the floor. No act accepts either of two. Whether the second factor is required is decided by the vault's state,
  never by the caller.
- **SM-C5** (each signature binds the message itself; a classical signature is never counted toward the post-quantum
  floor). Both legs of the whole profile bind the same action digest: the ECDSA leg signs it, and under the root's
  class the attestor signs an EIP-712 attestation that embeds it. Both are secp256k1 ECDSA, the same assumption family,
  so the second leg is not a hedge and counts for nothing toward a post-quantum floor. The quorum's and the floor's
  signatures are never counted toward one.
- **SM-C6** (a category is never written as bits of attack cost, and a quantum query count is never written as a cost
  without its omissions). The "bits" above are classical security strengths. The quantum entries are query counts or
  bounds on them: they omit circuit depth and width, error correction, and the fact that quantum search does not
  parallelise the way classical search does. None of them is a cost.

**Dependencies on Ethereum-native identities.**

- **A code hash identifies code, not state.** Two clones of one implementation with the same immutable arguments have
  the same hash and different storage. For a Generation-2 vault the generation, the verifier root and the asset are in
  code; the credential and the guardians are in storage.
- **So a destination committed before it exists carries the 160-bit bound.** An adversary who can influence which
  address the holder commits needs two deployments, one benign and one not, that land on the same address with the
  same code. Committing a destination that is already deployed, after reading its state, removes this for as long as
  that code cannot be destroyed.
- **Some changes to a destination are invisible to the kernel.** A storage-slot proxy's hash says nothing about its
  implementation, and replacing that implementation leaves the hash as it was. A change to the account's own code,
  a re-delegation included, changes the hash; the kernel compares it at bind and again at every egress, so such a
  destination is refused and the binding lapses.
- **A committed exit is only as closed as the vault it points to.** If the successor's own triggers are free to choose,
  the adversary forces the migration and then takes the successor. A successor should be committed-closed itself
  before it is named.

## 9. Structure is not post-quantum enforcement

`_authorise` is exactly as strong as the verifier it calls. The one verifier class the Generation-2 root creates
checks an **attestor's ECDSA signature** over a statement that a post-quantum signature was seen. Nothing on chain
verifies a post-quantum signature, and the attestor's public key is revealed by any attestation it has published.

Against the adversary of [`docs/THREAT_MODEL.md`](../../../docs/THREAT_MODEL.md) this means:

- the adversary recovers the attestor's key as it recovers every other secp256k1 key;
- it then passes the whole profile, and commits, replaces or revokes whatever it likes;
- every statement in this record that says "cannot" or "is refused" of an adversary is therefore false against that
  one **today**.

What this candidate establishes is narrower and still worth having: **which paths ask for the second factor**. If a
verifier whose check is itself sound against that adversary is ever admitted, the classical paths of section 5 are
already closed to the extent that table says, with no further change to the triggers. Until then this is an
authorization structure with a classical lock on it.

The tests cannot show otherwise and do not try. Their "second factor" is a second ECDSA key behind a stand-in verifier
that an ungated test authority admits.

## 10. Choices made here, and what each costs

| Choice | Cost | Alternative considered |
| --- | --- | --- |
| Committed recovery changes the guardians' role | Guardians cannot rescue a holder who lost the credential and the backup, nor remove a credential that keeps the whole profile. It departs from the architecture's D1 | Not offering the profile. It is opt-in per vault and off by default |
| Commitments are sticky across recovery | A new holder inherits the previous credential's commitments | Voiding them at `executeRecovery`. That opens a window between the recovery and the re-commitment in which the quorum and the floor choose again |
| The arming edge voids | A vault that arms must commit again, in the same transaction if it is to be protected throughout | Carrying them across. A commitment made by one classical key would then stand as if the armed profile had made it |
| `retire` takes the whole profile | A vault whose verifier is dead cannot reach RETIRED: it keeps no perpetual egress, and its binding lapses with its authority live | The floor, as on the lapse successor. Signers without the second factor could then make a forced binding permanent |
| Nothing is judged at commitment | A commitment to a destination that can never be bound stays in the way until replaced | Judging it. A successor could not then be committed before it is deployed |
| A commitment does not touch a request already live | Pre-emption, section 6 rows 4 and 5 | Decision 1 below |
| The possession statement is the rotation's | It is not bound to its purpose, to the verifier or to a time | A statement of its own. It costs bytes, and no authority follows from the reuse |

**Not built, and why. Each is a decision for the owner rather than an engineering default.**

1. **Displacing a live request when a backup is committed.** It would close pre-emption on the recovery side: the
   request to the adversary's credential would be cancelled by the commitment. Independent review measured it at 104
   bytes, which with the rest of this change is past the stop line. It is a veto by the credential over a
   quorum-approved request that no counter bounds, the defect this kernel's history records as SD-1 and that
   `I-VETO-BOUND` (T0) forbids, and a thief holding the whole profile could use it against a recovery to the holder's
   own backup. It does not close pre-emption on the exit side, which needs decision 2 as well.
2. **Cancelling a live binding under the whole profile.** It would end a forced binding at once, and a pre-emptive one,
   because the adversary has no second factor. It contradicts the lapse successor's rule that a live binding cannot be
   replaced or withdrawn by the principals who made it, on which that record's argument for three admission rows
   rests. It was not built, so its size is not measured; the signed `retire` cost 687 bytes on the lapse successor.
3. **Roster changes that also take the whole profile, inside the profile.** It would end roster capture. It removes
   the guardians' ability to repair their own roster when the holder is unavailable, which is the guardian trust model
   again.
4. **Letting a committed exit be bound while a recovery is live.** It would end the exit denial of section 6 row 3. It
   contradicts `I-MIGRATION-SUBORDINATE-TO-RECOVERY`, a T0 invariant.
5. **512-bit commitments** (section 8, SM-C3).

## 11. Text that would have to move if this were adopted

Nothing in this change edits these. If the candidate were taken forward, each would need a decision:

- The architecture's `I-EXIT-REACHABILITY` and `I-MIGRATION-NONTRAP`, and row K-10 of the admission criteria: section 7
  narrows them in 42 states.
- The architecture's section 22: D1 (the guardian trust model, and its rule about what may be claimed of a malicious
  quorum) for the recovery profile, and D2 (who selects a destination, and what retirement takes).
- `../GEN2_ADMISSION.md`: the rows for migration binding, retirement and recovery initiation, and the byte budget.
- `../generation-2-binding-lapse/AUTHORITY_INVENTORY.md`: the `retire` row of its section 2, and rows C-1, C-2 and
  C-6 of its section 3.
- `../generation-2-binding-lapse/BINDING_LAPSE_CANDIDATE.md`: what it says `retire` takes.
- The authority manifest, which has no outcome for a commitment. The successor's manifest in
  `test/Gen2CommittedAuthorityAuthority.test.ts` files the two new functions under the decisions they are half of.

## 12. What was run, and what was not

Run on these bytes, each suite on the files as they stand in this change:

| Suite | Result |
| --- | --- |
| `test/Gen2CommittedAuthorityDerivation.test.ts` | 8 passing: the successor is the lapse kernel plus the declared statements |
| `test/Gen2CommittedAuthority.test.ts` | 37 passing: commitment, restriction, stickiness, forced triggers, pre-emption, the trap and both mitigations |
| `test/Gen2CommittedAuthorityAuthority.test.ts` | 4 passing: the repository's authority checker, on the successor |
| `test/Gen2CommittedAuthorityTrapModel.test.ts` | 7 passing: the model's 432 states, counted |
| `generation-2-committed-authority/test/Gen2CommittedAuthorityModel.test.ts` | 2 passing: kernel against model, the honest solver in 432 states and the adversary in 72 configurations |
| `generation-2-committed-authority/test/Gen2CommittedAuthorityMutants.test.ts` | 21 of 21 mutants killed, each by the wrong outcome it is about, each alive |

Two independent automated reviews of an earlier draft were run, one adversarial on the kernel and one checking this
record against the code. The first reproduced the pre-emption of section 6 rows 4 and 5 and found the key-loss traps of
section 7; both are now measured and counted here. Neither is an audit.

Not run, and not claimed:

- **The Generation-2 admission matrix, its stateful campaign and its receipts.** They are the candidate's, on the
  candidate's bytes.
- **The lapse successor's campaign and mutants on these bytes.** The derivation suite shows the lapse statements are
  here unchanged. It does not re-run their evidence.
- **Any sequence of calls outside the ones the suites drive.** The model comparison tries the acts its solvers name.
- **Anything about a post-quantum signature.** There is none here to test.
- No audit, no formal verification, no fuzzing campaign, no deployment.

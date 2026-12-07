# Generation-2 authority closure: the record

> # EXPERIMENTAL · NOT AUDITED · NOT PRODUCTION · NO DEPLOYMENT · NOT ADMITTED
>
> A research prototype. A successor **candidate** to the committed-authority checkpoint, compiled in-test against a
> **local mock** asset. Nothing was deployed, no network configuration exists, and no real token or address appears
> anywhere in this tree. It changes no verdict: Generation 2 stays `GEN2_ADMISSION_BLOCKED`,
> `PRODUCTION_BASE_USDC = NOT_ADMITTED` and `MAINNET_REAL_FUNDS = NOT_APPROVED`. The repository's real-funds warnings
> are unchanged.
>
> **This is structure, not post-quantum enforcement.** No post-quantum signature is verified anywhere in this kernel.
> Section 11 says exactly what the structure is worth today, which against a quantum adversary is nothing.

## 1. What this is

The committed-authority checkpoint let a vault choose its exits and its backup in advance, and left three things open
that its own record lists: a trigger pulled **before** a commitment is not undone by it, commitments trap the honest
side in 42 modelled states, and nothing bounds a forged quorum's repeated triggers or its capture of the roster.

This candidate is a **different kernel for a different profile**, not more guards on the same one.

- **One profile per kernel.** This kernel implements the committed-authority profile and nothing else. The D1 profile,
  in which the guardian quorum is an accepted recovery trust root and the credential's veto is bounded, is the lapse
  successor, which this change does not touch. A vault is of one profile for life: the profile is which implementation
  its clone points at.
- **An order of authority**, highest first:

| | Authority | What it does |
| --- | --- | --- |
| **W** | The credential's whole profile: ECDSA key and second factor | Chooses every outcome: exits, backup, verifier, policy, and with the quorum the roster. Withdraws any pending trigger |
| **B** | The committed backup: a whole credential under its own verifier | Starts and completes a recovery to itself, with nobody's help. Only W can stop it |
| **Q** | The guardian quorum | Pulls the exit trigger toward a committed destination. Contains the vault for a bounded time. Chooses nothing and recovers nothing |
| **F** | The credential's ECDSA key alone | Nothing |

## 2. The declared delta

Against `../generation-2-committed-authority/contracts/VaultKernelGen2CommittedPrototype.sol`, statement for statement
(`test/Gen2AuthorityClosureDerivation.test.ts` applies exactly these edits and requires the result). Unlike its two
predecessors this delta **removes** things, and the suite lists each removal.

| # | Change |
| --- | --- |
| 1 | `initialize` refuses a floor that does not mandate the second factor |
| 2 | An empty exit slot admits nothing, where the checkpoint admitted any destination |
| 3 | `bindMigration` takes the quorum alone: the credential's ECDSA signature and its argument are **removed** |
| 4 | `bindMigration` refuses a destination whose last binding lapsed while a different destination is committed, for one binding lifetime after the lapse |
| 5 | `initiateRecovery` is the backup's own act, on a fresh statement by both its factors in its own nonce domain. The quorum's `initiateRecovery` is **removed** |
| 6 | `cancelRecovery` (the floor's) and `cancelRecoveryByQuorum` are **removed**, with their error, events and constant |
| 7 | `standDown`: W withdraws a live binding and a live recovery, and shuts every trigger for `TRIGGER_COOLDOWN` (7 days). Its statement names the binding and the request it withdraws |
| 8 | A recovery can be started and completed while the vault is bound |
| 9 | `setGuardians` takes the whole profile as well as the quorum, and moves to the credential's nonce domain |
| 10 | `commitRecovery` is refused while a recovery is live |
| 11 | `setVerifier` loses its declaring-edge guard and the voiding of commitments, with the eraser and its event: the edge cannot occur in a vault born armed |
| 12 | One word of state (`triggersClosedUntil`, slot 19), one struct, three constructor assertions |

**Size.** Runtime **21,317 bytes: the checkpoint's size, to the byte.** That is 659 bytes under the ceiling of 21,976
and 59 under the admission record's stop line of 21,376. What one profile per kernel gave back, the closure spent.
Section 9 has the rest.

## 3. The rules

**Closed when empty.** An empty exit slot is zero and no destination hashes to zero; an empty backup word is zero and
no proposal hashes to zero. So a trigger with nothing committed behind it is shut. A vault is born with nothing
committed, and until W commits, nothing but W can act on it.

**The quorum's trigger.** `bindMigration` takes the quorum and names a committed destination. It takes no signature of
the credential's. On the lapse successor that signature was half of a selection; here nothing is selected, and the
adversary this profile is about forges it with the rest. What it did add was a way to lose the exit: a holder without
that key could not be migrated.

**The backup's recovery.** The backup signs a fresh statement with both its factors, through its own verifier, in a
nonce domain no other principal consumes, and after `RECOVERY_DELAY` completes on a second such statement. No guardian
signs either. The bytes a `commitRecovery` published are a different statement and start nothing.

**W stands down.** One act of the whole profile ends a live binding, ends a live recovery, clears the turn-taking flag
below, and shuts both triggers for `TRIGGER_COOLDOWN`. It is allowed while contained and refused only in the terminal
state. Inside the cool-down W replaces what it committed, and nothing can be triggered toward the outcome it is
replacing.

- _The statement names what it withdraws_: the binding and the request standing when it is signed. One that was signed
  and never sent is void as soon as either has been replaced, so it cannot be kept and landed on a later one.
- _It does not end a containment._ A binding made inside a containment had replaced it, so withdrawing that binding
  returns the vault to the containment if it has not ended. Standing down with nothing bound does not lift one either.

**A lapsed destination yields, for one window.** If a binding ran its whole window and a different destination is
committed, the next binding has to be the other one, for one binding lifetime (21 days) after the lapse. After that the
lapsed destination can be bound again. Without that end, a working exit would be shut out for good by a second
commitment that can never be bound: a successor not yet deployed, or a code hash its address does not have.

- Destinations are compared as committed, by address, code hash and generation. The kernel checks the code hash
  against the destination and checks the generation against nothing. **A holder who commits one contract under two
  generations has committed one destination twice**, and the turn rule does nothing for them.
- One destination committed in both slots has nothing to yield to.
- W standing down resets whose turn it is.

**The roster is W's choice too.** A roster change takes the quorum and the whole profile, over the same digest, in the
credential's nonce domain. Every act in that sequence, a commitment, a rotation or a stand-down, voids one W signed and
did not send; a spend does not, because spends have a sequence of their own. The quorum cannot void one by spending a
nonce on a containment.

**Born armed.** A vault of this profile exists only on a floor that mandates the second factor. On an ECDSA-only floor
W would be the classical key, and every rule above would be closing a door with the key left in it.

## 4. Every state-changing function

"W" is the ECDSA key and the second factor through the vault's verifier. "Q" is `k` guardian attestations.

| Function | What it takes | Notes |
| --- | --- | --- |
| `initialize` | One-shot, in the transaction that creates the clone | Refuses a floor without the second factor. Commits nothing |
| `receive` | Nothing | |
| `execute` | W, then the policy plane | NORMAL only |
| `rotateCredential` | W, and the incoming credential's possession | Voids what the old credential signed and did not send, a roster change included, and the backup's unsent start |
| `setVerifier` | W; the second factor can never be turned off | Leaves every commitment |
| `setPolicy` | W | |
| `setGuardians` | Q **and** W, in W's nonce domain | The quorum cannot replace itself, and cannot void a change W signed |
| `initiateRecovery` | The committed backup's possession, fresh, in its own nonce domain | Shut during the cool-down and when no backup is committed. Open while bound |
| `standDown` | W, over a statement that names what it withdraws | Withdraws a live binding and a live recovery; shuts both triggers for 7 days. Ends no containment |
| `executeRecovery` | The backup's possession over the live request, after the delay; anyone may submit | Reads no commitment |
| `enterContainment` | Q; 3 days at a time, 6 in 30 | Unchanged |
| `commitExit` | W, in NORMAL | Writes one exit word |
| `commitRecovery` | W, then the backup's possession and an admissible verifier, in NORMAL | Refused while a recovery is live |
| `bindMigration` | Q | A committed destination, whose turn it is. Shut during the cool-down and while a recovery is live |
| `retire` | Q and W, after the delay | Unchanged from the checkpoint |
| `egress` | Nothing; no discretion over recipient or amount | Refused once W has stood the binding down |

`test/Gen2AuthorityClosureAuthority.test.ts` runs the repository's own authority checker on these statements. With no
manifest to lean on, the checker observes that the ECDSA floor gates **no** externally reachable function, that the
quorum gates exactly four (`bindMigration`, `enterContainment`, `retire`, `setGuardians`), and that a recovery is gated
at both ends by possession and by nothing else.

## 5. Pre-emption

**Closed by construction, not by sequencing.** In the checkpoint an empty commitment meant "the trigger may choose",
so an adversary could pull a trigger before the holder committed. Here an empty commitment means the trigger is shut.
There is no window between a vault's birth and its first commitment for anybody to act in, and no ordering the holder
has to win. `test/Gen2AuthorityClosure.test.ts` (AC-2) re-runs the history that takes a checkpoint vault and finds it
has no first step: the roster cannot be captured, a recovery cannot be started, and there is no cancellation to spend.

**Replacement races are closed by the cool-down.** A destination or a backup the holder is about to drop can be
triggered until the replacement is mined. W stands down, which ends the trigger and shuts both for 7 days, and
replaces inside that time. The adversary's binding has a 7-day delay of its own before anything moves, so W's answer
is due within days, not within a block.

**The time W is guaranteed for the replacement is 1 day, and the adversary places it.** A commitment is made in
NORMAL, and a forged quorum can contain the vault for 6 of the 7 days, which is its whole budget. The constructor
asserts the relation that leaves that day (`CONTAINMENT_BUDGET < TRIGGER_COOLDOWN`). Without it a forged quorum could
hold W contained until the trigger reopened on the outcome W was replacing.

**Atomic initialization, evaluated.** Carrying commitments in the genesis configuration was considered and is **not
needed for closure**: nothing can precede a commitment anyway. It would matter only for liveness, since a vault that
loses W before committing anything has no other path. That needs no kernel change: `commitExit` and `commitRecovery`
are authorised by signature, whoever submits them, so one transaction can create the vault and commit both. The
factory, the genesis configuration and the address derivation are therefore unchanged.

**Existing vaults.** A deployed clone's code is fixed, so a vault of another profile adopts this one by migrating to a
vault of this kernel, as it would adopt any successor. An in-place switch was evaluated for a kernel that carried both
profiles, and rejected in each form:

- by W alone, at once: a holder of W, a thief included, could then take any D1 vault out from under its guardians, and
  D1's bounded veto would be a promise the kernel could break;
- by W alone, after a delay: the delay is the pre-emption window again;
- by W and the quorum: a forged quorum that has already replaced the roster cannot be made to consent.

## 6. `I-VETO-ORDER`, in place of `I-VETO-BOUND`

The lapse successor's `I-VETO-BOUND` caps the credential's veto over a guardian recovery at two cancellations per
epoch, because there the quorum is a trust root that must be able to remove a credential. **That invariant is untouched
on the lapse successor, and it is not what this profile has.** This profile's rule is stated here and tested in AC-6:

> **`I-VETO-ORDER`.** A pending trigger can be withdrawn by an authority above the one that pulled it, and by no
> authority at or below it. W is above the backup and the quorum, so W withdraws anything. Nothing is above W.

What follows from it, each measured:

- The quorum and the floor withdraw nothing. They have no cancellation at all.
- The backup does not withdraw a binding. Recovered into W, it does.
- **No counter bounds W.** W withdraws the backup's recovery as often as it is started. What bounds it is its rate: one
  withdrawal per cool-down, since the backup cannot start again before the cool-down ends.

**The cost, stated.** Whoever holds W holds the vault, a thief included, and can keep the backup out for as long as it
holds W. No guardian act removes them. A thief with W can also spend the balance, on this kernel and on every other,
so what is given up is control of the vault afterwards, not the assets in it.

**Alternatives evaluated, and why W is on top.**

- _A counted veto for W._ After the count is spent the backup wins, so whoever steals a backup takes a vault whose
  holder is alive and objecting.
- _The backup above W._ The same, without the count.
- _Delay any change of backup unless the old backup consents._ It would bound a W-thief's power to shut the holder's
  backup out. It also delays an honest holder replacing a backup that has been stolen, by exactly the time the thief
  needs. It trades one theft for the other and was not built.

## 7. Denial resistance

What an adversary holding every classical key can still hold shut, on a vault with W alive:

| What it does | Effect | Bound |
| --- | --- | --- |
| Binds a committed destination | Spending refused until W stands down | One binding per cool-down, each ended by one act of W. Nothing moves before the 7-day delay |
| Binds the same useless destination at every lapse | Not while a different destination is committed: the lapsed one yields for one binding lifetime | The other committed destination is next, whoever binds. With one destination committed, or one contract committed twice, there is nothing to yield to |
| Starts, renews or cancels a recovery | It cannot: only the backup starts one and only W stops one | |
| Replaces the roster | It cannot: a roster change takes W | |
| Contains the vault in front of a roster change | The change is refused while contained, and the same bytes settle after | The containment. Its nonce is W's, which the quorum does not spend |
| Contains the vault in front of a binding the honest quorum signed | That binding is refused for the containment's duration, and the same bytes work after | The containment budget |
| Contains the vault | W spends and commits nothing; W can still stand down | 3 days at a time, 6 in 30, unchanged |

With W dead, the secure path that remains is the backup's recovery. A forged quorum can neither start one in front of
it nor cancel it, cannot bind once it has started, and cannot shut it out by keeping the vault bound, because a
recovery can be started and completed while bound.

**What it can do is go first.** The two delays are equal, so a binding made before the backup starts opens its egress
before that recovery can complete. The balance leaves to the destination W committed, and the backup recovers an empty
vault. With W dead it is the adversary, not the backup's holder, that picks between the two outcomes. Both are
outcomes W chose, and neither is the adversary's.

**What is not bounded.** A forced binding repeats once per cool-down for as long as the adversary cares to, and each
costs W one act. And containment still delays W by up to 6 days in 30.

## 8. Asset liveness

[`model.ts`](model.ts) asks the two questions of the checkpoint's model on this kernel, over the same 432 states, and
`generation-2-authority-closure/test/Gen2AuthorityClosureModel.test.ts` drives the real kernel through them.

| Over 432 states | D1 profile (lapse successor) | Checkpoint | **This kernel** |
| --- | --- | --- | --- |
| The adversary of section 7 takes the vault | 432 | 144 | **0** |
| The assets can leave | 252 | 210 | **263** |
| Trapped, of the 288 with an exit and a backup committed | 120 | 159 | **88** |
| Trapped, of the 60 with a good exit and a backup under an independent verifier | 25 | 25 | **0** |

A vault is reachable exactly when **W works, or a committed exit works and the quorum can pull it, or the committed
backup works.** Two changes did the work: the exit no longer asks for the credential's ECDSA key, and a recovery no
longer asks for the quorum.

**The model has no history, and the kernel has one piece of it.** A state says what is committed and what still
works, not the order things happened in. On the kernel a destination whose binding lapsed yields to the other
committed one for one binding lifetime. So a vault the model calls reachable through a good exit can wait up to 21 days
for it, when the other slot holds something that cannot be bound. It waits; it is not trapped. Every count in this
section, the 0 of 60 included, is a count of the model's states.

**Of the checkpoint's 42 commitment traps, 15 are freed and 27 are the floor.** The 15 are a holder who lost the
credential's ECDSA key with a good exit committed all along. The 27 have no working committed exit and no working
backup, and W has failed.

**The floor, and why it is one.** An asset can move only to a destination some authority chose. If W has failed,
nothing W chose works, and a classical authority is not allowed to choose, then nothing moves, on any kernel that
keeps that last rule. 104 states are of that kind. They are not a defect to be engineered out: they are what "no
classical choice" means when every prior choice has gone bad. What reduces them is choosing better in advance.

**What the profile costs.** 52 states are reachable under D1 and trapped here. In every one the quorum is available
and every committed outcome is dead, so what D1 would do is let the quorum choose. 24 belong to a vault that committed
both outcomes; 28 to one that left a trigger empty, which here is shut and under D1 was open. Against that, 63 states
are trapped under D1 and reachable here, all by the backup's own recovery with no quorum.

**Independence is the holder's to establish.** The fourth row is the one that matters, and the kernel cannot check its
condition. A backup is worth having only if it does not fail with W: other keys, held elsewhere, under a verifier
that does not share W's failure. **Two verifiers at two addresses can share an attestor, an implementation or an
assumption and fail on the same day.** The kernel sees an address. It does not require the address to differ, because
a holder with one verifier it trusts should not be pushed onto a second it trusts less.

**Options evaluated and not built.**

| Option | States it would free (of the 88) | Why not here |
| --- | --- | --- |
| The credential's ECDSA key alone pulls the exit, after a long delay | 25 | It is a second, slower trigger an adversary can use to occupy the vault ahead of the quorum's faster one |
| Anyone pulls the exit, after a long silence of W | 40, leaving the 48 that are the floor | A stranger could make the holder of a rarely used vault produce W on a schedule, or see it migrated |
| More than two exit slots | Fewer with each | Each helps only when the others failed independently |

Each moves the balance only to a destination W committed, so none is a classical choice. Each is a decision about who
may disturb a vault whose W is alive, which is why none is a default.

## 9. Size

| Kernel | Runtime | Under the ceiling (21,976) | Under the stop line (21,376) |
| --- | --- | --- | --- |
| Lapse successor (D1) | 19,601 | 2,375 | 1,775 |
| Committed-authority checkpoint | 21,317 | 659 | 59 |
| **This kernel** | **21,317** | **659** | **59** |

**The size policy is the admission record's, unrevised**: the EIP-170 deployment limit of 24,576, a ceiling 2,600 under
it, and a stop line 600 under that. This kernel is inside all three, with 59 bytes under the stop line, exactly as the
checkpoint has. No revision of the policy is proposed.

**One profile per kernel paid for the closure, and no more.** A kernel that carries one profile does not carry the
other's paths. Removing the quorum's recovery, both cancellations, the floor's leg of binding and the declaring edge
returned what the stand-down, the backup's start, the cool-down and the turn rule cost. Before independent review this
kernel was 164 bytes smaller than the checkpoint. The corrections that review led to (rows 4, 7, 9 and 12 of section
2) took those 164 bytes back.

**The next rule does not fit under the stop line as the kernel stands.** That is a finding about this architecture, and
not a number to write around: one code identity that holds the order of authority, both triggers, containment and the
spend plane is at the size the admission record chose to stop at.

**Where bytes can be had without moving a trust boundary, measured and not applied.** With the pinned compiler and
settings, on these bytes:

| What is no longer exposed by the kernel | Bytes |
| --- | --- |
| The nine time and length constants, as getters | 311 |
| The two containment-window views | 479 |
| The two possession-digest views | 139 |
| `genesisCommitments` | 88 |
| All four | 942 |

None of these gates anything. Each is a value a reader can compute from the vault's storage and the source's constants.
Each is also part of the interface the Generation-2 admission record observes the kernel through, and the digest views
are what a wallet may ask instead of computing a statement itself. So each removal is a decision about that interface,
and none was made here: these bytes are the reviewed ones.

**Evaluated and not used.**

- _Moving functions into a second contract reached by `DELEGATECALL`._ It would save bytes. It adds a second code
  identity that shares this vault's storage, and a boundary every authority argument would have to cross. Nothing here
  needs it.
- _Compiler settings._ Measured for information only, with the pinned compiler: an optimizer setting of 1 run saves
  under 200 bytes; the IR pipeline brings this kernel to about 17,500. The IR pipeline is a different build, and every
  measurement in the admission record would have to be taken again under it. It is a reserve, not a recommendation.

## 10. Margins, and what is kept open for convergence

The project's security-margin constraints (SM-C1 to SM-C6, from its Quantum Lab research line and restated in the
checkpoint's record, section 8) apply here as they do there, and this delta changes none of the answers:

- **SM-C1, SM-C5.** Every "W" above is as strong as the verifier `_authorise` calls. Under the one class the
  Generation-2 root creates, both of W's legs are secp256k1 ECDSA, so the second is not a hedge and counts for nothing
  toward a post-quantum floor. The same is true of the backup's possession.
- **SM-C2.** Every signature here, the backup's fresh statement included, is over a 32-byte Keccak-256 digest. A
  profile built on it is category 2 for chosen content at most.
- **SM-C3 is not met.** Commitments are 256-bit words and addresses are 160-bit truncations.
- **SM-C4.** Each act has exactly one authority, and this delta removes the two acts that had a second way in: there is
  no fallback from W to the floor or from the backup to the quorum anywhere.

**Kept open, not built.** Two objectives belong to a sound verifier and are not foreclosed by anything here:

- _512-bit commitments._ The three commitment words are written in two functions and compared in two. Widening each to
  two words changes those four places and the storage they occupy, and no rule above.
- _Authorization over the full message._ The kernel hands its verifier a 32-byte digest. A verifier that signs the
  message itself needs the action, the generations, the parameters, the nonce and the deadline, which are the
  arguments `_digest` already takes in one place. The order of authority does not depend on which is signed.

Neither is implemented, and no verifier, key store, factory or authorization protocol is added by this change.

**Public guidance consulted.** No quotation is used, and none of these organisations reviewed this work.

- NIST FIPS 204 and FIPS 205, and NIST's transition guidance for quantum-vulnerable signatures: why an authority that
  rests on a classical signature is given no choice to make, and why a digest is not a message (SM-C2).
- NSA's CNSA 2.0: the category 5 parameter sets and wider hashes behind the 512-bit objective above. It is a
  requirement on national security systems, not on this prototype.
- Trail of Bits' published guidance on token integration and on reducing reliance on single keys: a destination's
  behaviour cannot be assumed, which is the fallback slot and the turn rule; and a privileged act should be delayed
  and withdrawable, which is the trigger's delay and `standDown`.
- Symbolic Software's public writing on hybrid constructions: a classical component is defence in depth and is never
  counted as post-quantum strength (SM-C5).
- zkSecurity's published analyses of verifier implementation failures: nothing in this delta is a proof system. The
  one rule taken from that work is that the kernel infers nothing from what a verifier is called or where it lives,
  only from what it answers.

## 11. Structure is not post-quantum enforcement

`_authorise` is exactly as strong as the verifier it calls. The one verifier class the Generation-2 root creates
checks an **attestor's ECDSA signature** over a statement that a post-quantum signature was seen. Nothing on chain
verifies a post-quantum signature, and the attestor's public key is revealed by any attestation it has published.

Against the adversary of [`docs/THREAT_MODEL.md`](../../../docs/THREAT_MODEL.md) this means it recovers the attestor's
key as it recovers every other, passes for W, and does whatever W can. **Every statement in this record that says
"cannot" of an adversary is therefore false against that one today**, including the 0 in section 8.

What this candidate establishes is which authority each act takes, and that no act takes a classical one for a
choice. If a verifier whose check is itself sound against that adversary is ever admitted, the order of section 1
holds against it with no further change to the kernel's rules.

The tests cannot show otherwise and do not try. Their "second factor" is a second ECDSA key behind a stand-in verifier
that an ungated test authority admits.

## 12. What was run, what was not, and what would have to move

Run on these bytes, each suite on the files as they stand in this change:

| Suite | Result |
| --- | --- |
| `test/Gen2AuthorityClosureDerivation.test.ts` | 8 passing: the successor is the checkpoint with the declared additions and removals |
| `test/Gen2AuthorityClosure.test.ts` | 29 passing: the profile, pre-emption, authority closure, denial, liveness, and `I-VETO-ORDER` |
| `test/Gen2AuthorityClosureAuthority.test.ts` | 4 passing: the repository's authority checker, on the successor |
| `test/Gen2AuthorityClosureTrapModel.test.ts` | 9 passing: the model's 432 states, counted beside the two kernels before it |
| `generation-2-authority-closure/test/Gen2AuthorityClosureModel.test.ts` | 4 passing: kernel against model, the honest solver in 432 states, the adversary in 72 configurations, and the adversary's two positive controls |
| `generation-2-authority-closure/test/Gen2AuthorityClosureMutants.test.ts` | 22 of 22 mutants killed, each by the wrong outcome it is about, each alive |

**A second pass, and what it is.** These bytes were read by a second, independent automated reviewer that was given
the code and this record's claims and asked to break them. It is not an audit and not an external review. It found no
sequence of calls by which an adversary holding every classical key takes the balance, changes a word of authority or
makes a binding permanent. It found one liveness defect (a lapsed destination yielded for ever) and four lesser ones,
all corrected in these bytes, and gaps in the tests, closed above. What it found and could not be closed is stated
where it applies: the 1-day window of section 5, the order of section 7, the history of section 8.

**Known limits of the suites.**

- The code-hash part of the turn rule cannot be observed while a destination's code cannot change. Its mutant is killed
  through the generation part alone.
- The adversary tries the acts the suite names, in the order it names them. Agreement in 72 configurations is evidence
  about those acts.
- The list of refusals the solvers accept is one list for every probe, not one per probe.

Not run, and not claimed:

- **The Generation-2 admission matrix, its stateful campaign and its receipts**, and the checkpoint's and the lapse
  successor's own campaigns and mutants, on these bytes.
- **Any sequence of calls outside the ones the suites drive.**
- **Anything about a post-quantum signature.** There is none here to test.
- No audit, no formal verification, no fuzzing campaign, no deployment.

Nothing in this change edits these. If the candidate were taken forward, each would need a decision:

- The architecture's section 22: D1, which this profile does not amend but stands beside, and D2, which gives binding
  to the quorum and the credential together.
- `I-VETO-BOUND` and row K-9 of the admission criteria, which this profile replaces with `I-VETO-ORDER` for its own
  vaults; `I-EXIT-REACHABILITY`, `I-MIGRATION-NONTRAP` and row K-10, which hold here except on the floor of section 8.
- The recovery rows of `../GEN2_ADMISSION.md` (K-7 to K-9), written for a quorum that starts recoveries.
- The authority manifest, which has no outcome for a commitment or for a withdrawal.

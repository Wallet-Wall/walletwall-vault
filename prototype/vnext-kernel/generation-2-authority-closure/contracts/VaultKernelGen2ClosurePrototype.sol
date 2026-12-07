// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "@openzeppelin/contracts/proxy/Clones.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

import "../../generation-2/contracts/interfaces/IKernelPlanes.sol";

/**
 * EXPERIMENTAL PROTOTYPE — NOT PRODUCTION. NOT AUDITED. NO DEPLOYMENT.
 * SUCCESSOR CANDIDATE ONLY, NOT ADMITTED. This contract has no audit and no formal
 * verification, it is not a production specification, and it is not a production
 * Base-USDC contract: the admitted asset is a LOCAL MOCK ERC-20 in every test, and no
 * mainnet address appears anywhere in this tree.
 *
 * THE AUTHORITY-CLOSURE SUCCESSOR to the committed-authority successor
 * (prototype/vnext-kernel/generation-2-committed-authority/contracts/VaultKernelGen2CommittedPrototype.sol).
 * It is that kernel plus ONE declared delta, additions AND deletions, enforced statement by
 * statement in test/Gen2AuthorityClosureDerivation.test.ts.
 *
 * ONE PROFILE, AND NOT THE D1 ONE. This kernel implements the COMMITTED-AUTHORITY PROFILE and
 * nothing else. A vault of the D1 profile, in which the guardian quorum is an accepted
 * recovery trust root with a bounded credential veto, is a vault of the lapse successor,
 * which this change does not touch. A vault is of one profile for life: the profile is which
 * implementation its clone points at.
 *
 * THE ORDER OF AUTHORITY IN THIS PROFILE, highest first:
 *   W, the credential's WHOLE PROFILE (ECDSA key and second factor). It chooses every outcome:
 *      the exits, the backup, the verifier, the policy, and with the quorum the roster. It can
 *      withdraw every pending trigger (`standDown`).
 *   B, the COMMITTED BACKUP, itself a whole credential under its own verifier. It starts and
 *      completes a recovery to itself, with nobody's help, and only W can stop it.
 *   Q, the GUARDIAN QUORUM. It pulls the exit trigger, to a committed destination, and it can
 *      contain the vault for a bounded time. It chooses nothing and recovers nothing.
 *   F, the credential's ECDSA key alone. It does nothing by itself.
 *
 * WHAT THAT CLOSES.
 *   - PRE-EMPTION. A trigger with nothing committed behind it is SHUT, not open: an empty exit
 *     slot matches no destination and an empty backup word matches no proposal. So no trigger
 *     can be pulled before the outcome it leads to was chosen under W, and there is no window
 *     between a vault's birth and its first commitment for anybody to act in.
 *   - REPLACEMENT RACES. `standDown` withdraws a live binding and a live recovery and shuts
 *     every trigger for `TRIGGER_COOLDOWN`. Inside that time W replaces what it committed, and
 *     nothing can be triggered toward the outcome it is replacing.
 *   - RECOVERY BY A CLASSICAL AUTHORITY. Only the backup starts one, so the quorum can neither
 *     start, renew nor cancel a recovery.
 *   - ROSTER CAPTURE. A roster change takes the quorum AND W.
 *   - THE SAME BAD EXIT, FOREVER. A destination whose binding lapsed yields its turn to the
 *     other committed destination.
 *
 * WHAT IT COSTS, STATED AS THE RULE IT REPLACES. The lapse successor's `I-VETO-BOUND` caps the
 * credential's veto over a guardian recovery at two cancellations. THIS PROFILE HAS NO SUCH
 * CAP ON W, AND SAYS SO: `I-VETO-ORDER`, a pending trigger can be withdrawn by an authority
 * above the one that pulled it, without limit, and by no authority at or below it. Whoever
 * holds W therefore holds the vault, a thief included, and no guardian act removes them.
 *
 * THIS IS STRUCTURE, NOT POST-QUANTUM ENFORCEMENT, exactly as below. The committed-authority
 * successor's header follows unchanged; where it describes a rule this kernel deletes, the
 * derivation suite names the deletion.
 *
 * THE COMMITTED-AUTHORITY SUCCESSOR to the binding-lapse successor
 * (prototype/vnext-kernel/generation-2-binding-lapse/contracts/VaultKernelGen2LapsePrototype.sol).
 * It is that kernel plus ONE declared delta, enforced statement by statement in
 * test/Gen2CommittedAuthorityDerivation.test.ts.
 *
 * THE PRINCIPLE. WHERE value or authority goes is chosen under the vault's full active
 * authorization profile, in advance, as a COMMITMENT. The paths that need no verifier,
 * the guardian quorum and the ECDSA floor, may then only TRIGGER a committed outcome.
 * On a floor that mandates the second factor, and while a commitment stands, they can
 * choose between the two committed exits and can never name, replace or remove one.
 *   - `commitExit` records up to two exit destinations, a primary and a fallback. While
 *     either is set, `bindMigration` accepts those destinations and no other. Its gate is
 *     unchanged, so the TRIGGER still consults no plane. What it leads to is narrower:
 *     where every committed destination refuses the asset there is no exit, and
 *     `I-EXIT-REACHABILITY` holds there only for the trigger (the record, section 7);
 *   - `commitRecovery` records one backup credential, whose holder proves possession when
 *     it is committed. While it is set, `initiateRecovery` accepts that credential and no
 *     other. THIS IS AN OPT-IN PROFILE, AND IT CHANGES WHAT GUARDIANS ARE FOR: they can
 *     activate the holder's own backup and nothing else, so they can no longer rescue a
 *     holder who has lost the credential and the backup, and they can no longer remove a
 *     credential whose holder, or whose thief, keeps the full profile. A vault that never
 *     commits a backup keeps the lapse successor's recovery semantics exactly;
 *   - commitments are STICKY. No rotation, recovery, roster change, containment, binding
 *     or lapse clears one. Only an act that passes `_authorise` replaces or revokes one;
 *   - the edge that ARMS the second factor is taken with the ECDSA key alone, so it VOIDS
 *     every commitment made before it. A commitment standing on an armed floor was
 *     therefore written by an act that passed the second factor;
 *   - A COMMITMENT RESTRICTS TRIGGERS PULLED AFTER IT. It does not undo a binding made or
 *     a recovery started before it existed: nothing here is read when either executes;
 *   - `retire`, the only way into the terminal state, takes the full active profile and
 *     the quorum.
 *
 * THIS IS STRUCTURE, NOT POST-QUANTUM ENFORCEMENT. `_authorise` is only as strong as the
 * verifier it calls, and the one verifier class the Generation-2 root creates checks an
 * attestor's ECDSA signature. Nothing here verifies a post-quantum signature. The lapse
 * successor's header follows unchanged.
 *
 * THE BINDING-LAPSE SUCCESSOR to the Generation-2 admission candidate
 * (prototype/vnext-kernel/generation-2/contracts/VaultKernelGen2Prototype.sol). It is
 * that candidate plus ONE declared delta, enforced statement by statement in
 * test/Gen2BindingLapseDerivation.test.ts, and it answers the three rows the admission
 * record leaves FAILING on one decision (GEN2_ADMISSION.md section 14,
 * OD-BINDING-LIFETIME: K-12-VETO, K-13, K-RETIRE):
 *   - a migration binding has a BOUNDED LIFETIME. It is live on the half-open window
 *     `[boundAt, boundAt + BIND_DELAY + BIND_EXPIRY)` and, unless its own makers retired the
 *     vault inside it, it LAPSES there with no principal acting (`I-VETO-BOUND`). The lapse is a fact
 *     of the state interpretation, exactly like containment expiry and recovery
 *     expiry: `_effectiveState` reads NORMAL again, the stored bytes go stale, and
 *     stale bytes carry zero authority and block nothing. There is no cleanup call,
 *     because none is needed and one would be an authority;
 *   - NOTHING A CALLER CAN DO MAKES A BINDING PERMANENT. `egress` moves assets and
 *     writes no state, exactly as on the candidate, so executing a migration, in whole
 *     or by one unit somebody sent for the purpose, leaves the window where it was;
 *   - `retire` TAKES THE BINDING'S OWN CONJUNCTION. It was permissionless. It now needs
 *     the guardian quorum's and the credential's signatures, after the delay, over this
 *     binding and no other (architecture section 22 D2: "the same conjunction, after
 *     `bindDelay`. Irreversible; needs the same bar as binding"). It is the only writer
 *     of RETIRED, and RETIRED is the only thing that outlives the window;
 *   - `bindMigration` publishes the EFFECTIVE state it leaves, because the stored one
 *     can now be a lapsed binding's.
 * Nothing else moves: the authority to bind (guardian quorum AND credential floor), the
 * delay, the binding's digest, the nonce domains, the recipient rule and every other
 * function are the candidate's. NOTHING HERE STOPS A BOUND EGRESS DURING ITS WINDOW; the
 * candidate's disclosed narrowing N-EGRESS-WINDOW stands. The candidate's header follows
 * unchanged.
 *
 * vNext Assured Minimal Trust Kernel, GENERATION-2 ADMISSION CANDIDATE: the measured
 * admitted-asset ERC-20 spend plane (variant A of
 * prototype/vnext-kernel/erc20-spend-plane/, PR #237) carrying these
 * admission-driven changes, each RED on the measured kernel first
 * (prototype/vnext-kernel/GEN2_ADMISSION.md, test/Gen2AdmissionFindings.test.ts):
 *   - a FAILED balance query is no longer read as an observed zero: `_balanceOf` now
 *     refuses (`I-NO-FALSE-SETTLEMENT`). The measured read let a spend of exactly
 *     the vault's balance settle with nothing moved and the nonce consumed;
 *   - a native `egress` publishes what the vault's balance lost, not what it sent
 *     (`I-NO-FALSE-SETTLEMENT`). A destination could hand the value straight back;
 *   - `egress` waits out `BIND_DELAY` (`I-MIGRATION-SUBORDINATE-TO-RECOVERY`). The
 *     measured kernel applied the delay to `retire` alone, which gates nothing;
 *   - `bindMigration` refuses a binding it can see would strand the vault: a
 *     destination with no code, the vault itself, or a hash the destination's code
 *     does not have (`I-MIGRATION-NONTRAP`);
 *   - a binding's digest commits to the credential generation, the policy plane and
 *     the safe state it was signed under (H-10, architecture 13.1 Phase 1);
 *   - an ERC-1271 answer counts only if the whole returned word is the magic value
 *     (`I-ATTESTATION-IS-AFFIRMATIVE`).
 *
 * WHAT CHANGED FROM THE GENERATION-1 KERNEL
 * (prototype/vnext-kernel/contracts/VaultKernelPrototype.sol), and nothing else:
 *   - `execute` moves the ADMITTED ASSET — one ERC-20 whose address the factory
 *     binds into this clone's immutable args beside the generation and the
 *     verifier provenance root — and judges settlement on an EXACT OBSERVED
 *     BALANCE DECREASE (`I-NO-FALSE-SETTLEMENT`), never on "the call did not
 *     revert" and never on the token's boolean;
 *   - `admittedAsset()` reads that address back out of THIS CLONE'S OWN CODE, so
 *     "this vault spends only asset X" is a code-identity fact checkable offline
 *     from `eth_getCode`, not a storage value and not a registry claim;
 *   - native value is no longer spendable: it still arrives unsolicited
 *     (`receive()`, K-1) and leaves only through `egress(address(0))`.
 * Apart from the changes listed above, the authority model, nonce domains, recovery,
 * containment, migration, the floor and every signature digest are Generation 1's:
 * `execute` keeps its selector and its `(recipient, amount)` parameter hash, so the
 * only new behaviour on the spend path is WHICH ledger it settles on. The Generation-1
 * header follows, with its one claim AUTHORITY.md records as falsified corrected.
 *
 * vNext Assured Minimal Trust Kernel, prototype v0.
 *
 * WRITTEN FROM ZERO, not refactored from `contracts/WalletWallVault.sol`. Every
 * member below is admitted by a row of KERNEL_ADMISSION.md, which derives its
 * rows from PR #179 at 71aee6f3. The monolith was consulted for signature
 * encoding and compiler behaviour; it is NOT the structural template, and
 * nothing is here because the monolith has it.
 *
 * ONE CLONE IS ONE VAULT. There is deliberately no `mapping(owner => Vault)`
 * anywhere in this file. Vault identity is the CLONE ADDRESS (section 3.2 R1);
 * identity is therefore not a principal, which is what dissolves the guardian
 * rotation problem the monolith could not solve.
 *
 * CLONE-SAFE BY CONSTRUCTION:
 *   - no `immutable` state at all, so the implementation's runtime code is
 *     address-independent and one runtime hash identifies the generation
 *     (`I-PURE-CONSTRUCTOR`, section 15.1);
 *   - the EIP-712 domain is rebuilt per call from `block.chainid` and
 *     `address(this)`, so a signature for vault X is structurally invalid at
 *     vault Y (section 3.2 R4);
 *   - the constructor sets the replay guard, so the IMPLEMENTATION itself can
 *     never be initialised, and nothing can move what it is sent.
 */
contract VaultKernelGen2ClosurePrototype {
    using ECDSA for bytes32;

    // =====================================================================
    // K-10 — safe-state machine
    // =====================================================================

    enum SafeState {
        NORMAL,
        CONTAINED,
        RECOVERY_ONLY,
        MIGRATION_ONLY,
        RETIRED
    }

    // =====================================================================
    // K-3 — nonce domains, adjudicated in KERNEL_ADMISSION.md section 3
    // =====================================================================

    uint8 internal constant DOMAIN_SPEND = 0;
    uint8 internal constant DOMAIN_CREDENTIAL = 1;
    uint8 internal constant DOMAIN_GUARDIAN = 2;
    uint8 internal constant DOMAIN_MIGRATION = 3;
    /// @dev The backup's own nonce domain. No act of the credential or the quorum consumes it, so neither can
    ///      void a recovery the backup has signed for by spending a nonce.
    uint8 internal constant DOMAIN_BACKUP = 4;

    // =====================================================================
    // Storage. ONE clone == ONE vault: every slot below describes THIS vault.
    // =====================================================================

    /// @dev Initialization replay guard (K-2/D3). Packed with the state byte.
    bool private _initialized;
    /// @dev K-10. THE STORED STATE, WHICH GOES STALE: read `effectiveSafeState()` for what is enforced.
    ///      It can read CONTAINED after a containment has expired and MIGRATION_ONLY after a binding
    ///      has lapsed.
    SafeState public safeState;
    /// @dev K-4. The ECDSA credential — the kernel-evaluated possession root (K-5).
    address public ecdsaSigner;
    /// @dev K-11. Wall-clock expiry of CONTAINED. Never suspends, never extends. Every episode is
    ///      exactly `CONTAINMENT_MAX`, so `containedUntil - CONTAINMENT_MAX` is the MOST RECENT start
    ///      (0 = no episode yet).
    uint64 public containedUntil;
    /// @dev K-11. Start of the episode BEFORE the most recent one (0 = none). Together with
    ///      `containedUntil` this is the TWO-START representation of `I-CONTAINMENT-BUDGET` (SD-2
    ///      remediation): admission consults only this word, see `enterContainment`. Same slot, offset
    ///      and type as the former per-epoch origin `containmentWindowStart`, whose getter survives as
    ///      a view with its rolling meaning.
    uint64 private _previousContainmentStart;
    /// @dev K-11. Start of the episode before THAT (0 = none). Never consulted by admission; it exists
    ///      so `containmentUsedInWindow()` reports the trailing window EXACTLY — under the budget three
    ///      episodes can intersect one window, a fourth never can. Same slot, offset and type as the
    ///      former per-epoch counter `containmentUsedInWindow`, whose getter survives as a view.
    uint64 private _earlierContainmentStart;

    /// @dev K-4. Commitment to the PQ public key. The bytes live in calldata.
    bytes32 public pqPublicKeyHash;

    /**
     * @dev K-15 — the KERNEL-RECORDED cryptographic floor. AMENDED BY SD5-I.
     *
     *      ONE field is security authority in Generation 1:
     *
     *      `requirePq` decides whether the PQ conjunct is MANDATORY. It is
     *      deliberately NOT the caller's choice (see `_authorise`), and it is
     *      MONOTONE: true -> false is refused (`I-NO-SILENT-DOWNGRADE-G1`).
     *
     *      THE OTHER THREE ARE NOT SECURITY AUTHORITY, and the precise
     *      classification matters because two earlier and weaker labels were
     *      withdrawn on measurement. They are NOT "compatibility only" and NOT
     *      "inert": each is
     *
     *          SIGNED_METADATA                   — covered by the `setVerifier`
     *                                              action digest, so a signature
     *                                              over one floor cannot install
     *                                              another (SD5-A1R C2);
     *          IDENTITY_BOUND_METADATA           — hashed into `genesisSalt`, so
     *                                              each one changes the
     *                                              counterfactual CREATE2 address
     *                                              (SD5-A1R C1);
     *          NON_AUTHORITATIVE_SECURITY_METADATA;
     *          ABI_COMPATIBILITY.
     *
     *      And explicitly NOT: `AUTHORIZATION_INPUT`, NOT
     *      `RECOVERY_SATISFIABILITY_INPUT`, NOT `CRYPTOGRAPHIC_STRENGTH`.
     *
     *      CONSEQUENCE, STATED RATHER THAN GLOSSED: the vault's address remains
     *      committed to values the runtime kernel no longer treats as security
     *      authority. Two deployments differing only in this metadata land at
     *      DIFFERENT addresses, and anyone computing a counterfactual address must
     *      still supply the exact tuple. That is a documentation obligation, not a
     *      cryptographic property, and it must never be published as evidence that
     *      these fields still bind anything about the scheme.
     *
     *      `pqParamLevel` additionally reaches off-chain through
     *      `SecurityFloorChanged`, which events `(requirePq, pqParamLevel)` and
     *      NOT the two lengths — the widest surface of the three, and therefore
     *      the one most likely to propagate a false strength claim. It carries
     *      none: architecture section 12 withdrew the flat scalar it instantiates.
     */
    struct SecurityFloor {
        bool requirePq;
        uint16 pqParamLevel;
        uint32 pqPublicKeyLength;
        uint32 pqSignatureLength;
    }

    SecurityFloor public securityFloor;
    /// @dev K-4. Advances on every credential change; binds every signature.
    uint64 public credentialGeneration;
    /// @dev K-14. Verifier governance is KERNEL; the implementation is a PLANE.
    address public pqVerifier;
    /// @dev PLANE. Subtractive only. address(0) falls back to the kernel FLOOR.
    address public policyEngine;

    /// @dev K-6. G-B: commitment + threshold + generation. NOT the roster bytes.
    bytes32 public guardianCommitment;
    uint64 public guardianThreshold;
    uint64 public guardianGeneration;

    /// @dev K-3. One counter per authority domain.
    mapping(uint8 => uint256) public nonces;

    // ---- K-7 recovery request state -------------------------------------

    struct RecoveryRequest {
        address proposedSigner;
        bytes32 proposedPqKeyHash;
        /// @dev The replacement verifier this recovery installs (finding A).
        address proposedVerifier;
        uint64 executableAt;
        uint64 expiresAt;
        uint64 boundGuardianGeneration;
        /**
         * @dev UNUSED IN THIS KERNEL, and kept so the inherited layout does not move. There is no
         *      challenge here: the floor's cancellation is gone, and `initiateRecovery` writes zero.
         *      What follows describes the field as the lapse successor uses it.
         *
         *      THE CHALLENGE EPOCH — co-located in this struct, but with its OWN
         *      lifetime (`I-RECOVERY-CHALLENGE-EPOCH`, Recovery Amendment §2).
         *      It is the credential's bounded budget for challenging recovery,
         *      and it SURVIVES every request-lifetime event: a credential
         *      challenge, a guardian-quorum cancellation, expiry, a fresh
         *      initiation (which carries it forward) and ordinary rotation. It
         *      resets in exactly ONE place — the whole-struct `delete` in
         *      `executeRecovery`, the authority transition the outgoing
         *      credential could not have authorised. Never clear this struct on
         *      any other exit: a refund there is a veto manufactured by the very
         *      principal recovery exists to remove.
         */
        uint32 challengesUsed;
        /**
         * @dev Request AUTHORITY, not request liveness. Authority ends at
         *      `expiresAt` with no principal acting (`I-RECOVERY-TERMINATION`), so
         *      this byte may read true for a request that carries nothing; every
         *      decision consults `_recoveryIsLive()`, never this flag alone.
         */
        bool active;
    }

    RecoveryRequest public recovery;

    // ---- K-12 migration binding -----------------------------------------

    struct MigrationBinding {
        address destinationVault;
        bytes32 destinationVaultCodeHash;
        uint64 destinationGeneration;
        uint64 boundAt;
        bool bound;
    }

    /// @dev THE STORED BINDING, WHICH GOES STALE: `bound` stays true after a binding has lapsed. Whether
    ///      a binding is in force is `_bindingLive`, a function of these fields, `safeState`, two
    ///      constants and the block.
    MigrationBinding public migration;

    /**
     * @dev COMMITTED EXITS: slot 0 the primary, slot 1 the fallback. Each is
     *      `keccak256(abi.encode(vault, codeHash, generation))` of a destination, or zero.
     *      `bindMigration` accepts a destination only if it hashes to one of them, so with both
     *      zero it accepts none. Written by `commitExit` under `_authorise`, and by nothing else.
     *      Appended after every inherited word, so the inherited layout does not move.
     */
    bytes32[2] public exitCommitments;
    /**
     * @dev THE COMMITTED BACKUP CREDENTIAL: `keccak256(abi.encode(signer, pqKeyHash, verifier))`,
     *      or zero. `initiateRecovery` accepts that proposal and no other, so while it is zero
     *      this vault has no recovery. Written by `commitRecovery` under `_authorise`, and by
     *      nothing else. `executeRecovery` neither reads nor clears it; `commitRecovery` refuses
     *      while a request is live, so the word never changes under a pending recovery.
     */
    bytes32 public recoveryCommitment;
    /// @dev Until this second no trigger can be pulled: not the exit, and not the backup's recovery. Written
    ///      by `standDown` and by nothing else.
    uint64 public triggersClosedUntil;

    /**
     * @dev The guardian roster and its attestations, grouped so they cost ONE
     *      stack slot instead of four. Not cosmetic: without this the kernel
     *      hits "stack too deep" in `bindMigration`, and the alternative —
     *      enabling `viaIR` — would make every byte figure incomparable to the
     *      monolith's, which is measured without it.
     */
    struct QuorumProof {
        address[] members;
        bool[] isContract;
        uint256[] attestingIndices;
        bytes[] attestations;
    }

    /// @dev The migration destination, bound as a unit.
    struct Destination {
        address vault;
        bytes32 codeHash;
        uint64 generation;
    }

    /**
     * @dev An incoming credential and its POSSESSION PROOFS (finding D). The
     *      preimage `newPqKey` travels with the change because the kernel must
     *      verify possession against the INCOMING key, not the outgoing one.
     */
    /// @dev The whole profile's two legs, as one argument where a function has too many of its own.
    struct ProfileProof {
        bytes ecdsaSig;
        bytes pqSig;
        bytes pqKey;
    }

    struct CredentialChange {
        address newSigner;
        bytes32 newPqKeyHash;
        bytes newPqKey;
        bytes newEcdsaPop;
        bytes newPqPop;
    }

    /**
     * @dev The complete genesis authority of a vault. Every field here defines
     *      WHO controls the vault, so every field is bound into the CREATE2 salt
     *      (finding C) and validated by the kernel (genesis validation).
     */
    struct GenesisConfig {
        address signer;
        bytes32 pqKeyHash;
        address verifier;
        uint64 threshold;
        address[] guardians;
        bool[] guardianIsContract;
        SecurityFloor floor;
    }

    // =====================================================================
    // Constants. Illustrative values for a measurement prototype.
    // =====================================================================

    uint64 public constant RECOVERY_DELAY = 7 days;
    uint64 public constant RECOVERY_EXPIRY = 14 days;
    uint64 public constant BIND_DELAY = 7 days; // >= RECOVERY_DELAY (section 13.2)
    /**
     * @dev The EXECUTABLE WINDOW of a migration binding, measured from the end of `BIND_DELAY`
     *      exactly as `RECOVERY_EXPIRY` is measured from the end of `RECOVERY_DELAY`. A binding
     *      its makers did not retire lapses at `boundAt + BIND_DELAY + BIND_EXPIRY`.
     *
     *      SET BY ANALOGY, NOT INVENTED. The architecture already fixes one lifetime for an approved,
     *      delayed authority that anyone may then execute: a recovery request, which
     *      `initiateRecovery` makes executable on
     *      `[initiated + RECOVERY_DELAY, initiated + RECOVERY_DELAY + RECOVERY_EXPIRY)`. A binding
     *      is the same kind of object, so it gets the same construction and the same window:
     *      `BIND_EXPIRY == RECOVERY_EXPIRY`. The constructor pins that identity, and the two
     *      relations the lapse is unsound without. Like every constant here the value is
     *      illustrative; a production build is a new identity (GEN2_ADMISSION.md 10.4).
     */
    uint64 public constant BIND_EXPIRY = 14 days;
    uint64 public constant CONTAINMENT_MAX = 3 days;
    uint64 public constant CONTAINMENT_WINDOW = 30 days;
    uint64 public constant CONTAINMENT_BUDGET = 6 days; // B < W
    /**
     * @dev How long every trigger stays shut after W withdraws one. Long enough to replace what was
     *      committed with nothing able to be triggered meanwhile; short enough that a vault whose W dies
     *      just after standing down is not long without its exit. Illustrative, like every constant here.
     */
    uint64 public constant TRIGGER_COOLDOWN = 7 days;
    /**
     * @dev RETAINED FOR ABI COMPATIBILITY SINCE SD5-I. IT HAS NO READER.
     *
     *      It FORMERLY bounded the largest PQ key or signature shape a floor
     *      could declare. Under E-PRIME the two length fields are
     *      NON_AUTHORITATIVE_SECURITY_METADATA — no authorization, possession or
     *      satisfiability path reads them — so there is no shape left to bound.
     *      `_requireSaneFloor` states the same disposition at its own natspec,
     *      including the instruction this comment previously violated: this
     *      constant must NOT be documented as preventing unsatisfiable floors.
     *
     *      WHY A BOUND ONCE HAD TO EXIST, kept as record. The two length fields
     *      are `uint32`, so an unbounded floor could demand a 4,294,967,295-byte
     *      proof — calldata no block could ever carry, and therefore a floor no
     *      possession proof could ever satisfy. `I-FLOOR-SHAPE-IMMUTABLE` would
     *      then have made that unsatisfiability PERMANENT, which was the whole
     *      reason the bound shipped in the same change rather than as a separate
     *      tidy-up. SD5-I retired that invariant, which removed the operand.
     *
     *      WHERE THE BOUND SAT was a different question, answered on different
     *      grounds: 65,535 admits every standardised PQ shape, SPHINCS+-256f's
     *      49,856-byte signature included. It was NOT a claim that 65,536 bytes
     *      is unmineable — it plainly is not — only that no real scheme needs it.
     */
    uint32 public constant MAX_PQ_LENGTH = 65_535;

    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;
    uint256 private constant GUARDIAN_CALL_GAS = 30_000;

    // =====================================================================
    // Errors
    // =====================================================================

    error AlreadyInitialized();
    error NotInitialized();
    error ZeroAddress();
    error BadState();
    error BadSignature();
    error BadNonce();
    error Expired();
    error PolicyDenied();
    error VerifierDenied();
    error BadRoster();
    error QuorumNotMet();
    error NotOrdered();
    error NoRecovery();
    error TooEarly();
    error NotBound();
    error AlreadyBound();
    error DestinationMismatch();
    error TransferFailed();
    error ContainmentBudget();
    error Downgrade();
    /// @dev `G-VERIFIER-ADMISSION-PROVENANCE`: the candidate was not created by this vault's bound root.
    error InadmissibleVerifier();
    /// @dev A trigger named an outcome the vault's commitments do not admit.
    error CommitmentMismatch();

    // =====================================================================
    // Events — K-1..K-14 observability. OBSERVATORY reads these; it holds
    // no capability whatsoever (architecture section 10).
    // =====================================================================

    event Initialized(address indexed signer, bytes32 pqKeyHash, bytes32 guardianCommitment, uint64 threshold);
    event Executed(address indexed recipient, uint256 amount, uint256 nonce);
    event CredentialRotated(address indexed newSigner, uint64 credentialGeneration);
    event VerifierChanged(address indexed verifier);
    event SecurityFloorChanged(bool requirePq, uint16 pqParamLevel);
    event PolicyChanged(address indexed policy);
    /// @dev I-CONSTITUENCY-RECONSTRUCTIBLE: the FULL preimage, every write.
    event GuardianCommitmentSet(bytes32 indexed commitment, uint64 generation, uint64 threshold, bytes preimage);
    event RecoveryInitiated(address indexed proposedSigner, uint64 executableAt, uint64 guardianGeneration);
    /// @dev W withdrew every pending trigger, and none can be pulled before `closedUntil`.
    event StoodDown(uint64 closedUntil);
    event RecoveryExecuted(address indexed newSigner, uint64 credentialGeneration);
    event SafeStateChanged(SafeState indexed previous, SafeState indexed next);
    event MigrationBound(address indexed destinationVault, bytes32 codeHash, uint64 destinationGeneration);
    event Egressed(address indexed asset, address indexed destination, uint256 amount);
    event Retired();
    /// @dev The FULL preimage of the word written. A zero vault is a revocation.
    event ExitCommitted(uint256 indexed slot, address indexed vault, bytes32 codeHash, uint64 generation);
    /// @dev The FULL preimage. A zero signer is a revocation: the vault then has no recovery at all.
    event RecoveryCommitted(address indexed signer, bytes32 pqKeyHash, address indexed verifier);

    // =====================================================================
    // Construction and initialization (K-2, dissent D3)
    // =====================================================================

    /// @dev The implementation permanently initialises ITSELF, so it can never
    ///      be initialised by a caller and can never become a usable vault.
    constructor() {
        _initialized = true;
        // TWO-START REPRESENTATION PRECONDITIONS (SD-2 remediation). `enterContainment` enforces
        // `I-CONTAINMENT-BUDGET` by tracking two episode starts, which is exact only because the
        // budget is EXACTLY two indivisible episodes and both fit inside the window. Pinned here, at
        // the implementation's own deployment, so a constants change that breaks the identity makes
        // the kernel undeployable instead of silently over- or under-admitting.
        assert(CONTAINMENT_BUDGET == 2 * CONTAINMENT_MAX);
        assert(CONTAINMENT_BUDGET < CONTAINMENT_WINDOW);
        assert(CONTAINMENT_MAX < CONTAINMENT_WINDOW);
        // BINDING-LAPSE PRECONDITIONS, pinned the same way and for the same reason.
        //   - The lapse must come AFTER the earliest legal egress, or no binding could ever execute.
        //   - The executable window is a recovery request's (see `BIND_EXPIRY`).
        //   - A binding may be made while CONTAINED and replaces that state. The lapse returns the
        //     vault to NORMAL, so it must not come before the episode it replaced would have ended
        //     by itself, or binding would shorten a containment (`I-MIGRATION-CLOCK-NEUTRAL`).
        assert(BIND_EXPIRY > 0);
        assert(BIND_EXPIRY == RECOVERY_EXPIRY);
        assert(BIND_DELAY + BIND_EXPIRY >= CONTAINMENT_MAX);
        // AUTHORITY-CLOSURE PRECONDITIONS. W answers a trigger by standing down, and containment is the one
        // thing the quorum can do to delay any OTHER act of W. `standDown` is allowed while contained, so this
        // is margin and not necessity: every containment a quorum can impose inside one window still ends
        // before a trigger pulled at its start can take effect.
        assert(CONTAINMENT_BUDGET < BIND_DELAY);
        assert(CONTAINMENT_BUDGET < RECOVERY_DELAY);
        // THIS ONE IS NECESSITY. W replaces a commitment inside the cool-down, a commitment is made in NORMAL, and
        // the quorum can contain for the whole of its budget. The cool-down has to outlast that budget, or a
        // forged quorum could hold W contained until the trigger reopened on the outcome W was replacing.
        assert(CONTAINMENT_BUDGET < TRIGGER_COOLDOWN);
    }

    /**
     * @notice One-shot initialization. The factory calls this ATOMICALLY in the
     *         same transaction as the clone deployment, so an uninitialised
     *         clone never exists between transactions and cannot be claimed.
     */
    /**
     * @param pqKey The PQ public key witnessing `g.pqKeyHash`, required by
     *        `I-COMMITMENT-EXHIBITED-AT-ADMISSION` whenever that commitment is
     *        non-zero. It is a PARAMETER and deliberately NOT a member of
     *        `GenesisConfig`, because `genesisSalt` binds the genesis
     *        AUTHORITY and a preimage proof confers none: a witness inside the
     *        identity struct would change `predictVault`'s ABI and invite a
     *        later editor to add it to the salt's enumerated field list. Kept
     *        outside, the CONFIGURATION -> SALT function is unchanged: the same
     *        `GenesisConfig` yields the same salt as the parent build, pinned
     *        against a captured constant in `Sd67AdmissionInvariants.test.ts`.
     *
     *        THAT IS A CLAIM ABOUT THE SALT, NOT ABOUT ADDRESSES. A clone's
     *        address is `CREATE2(factory, salt, keccak256(initcode))` and the
     *        ERC-1167 initcode embeds the IMPLEMENTATION address, so every
     *        deployed address moves whenever the kernel's bytecode moves — as
     *        it does in every remediation in this stack, this one included. No
     *        change to this contract could have preserved addresses, and none
     *        is claimed.
     */
    function initialize(GenesisConfig calldata g, bytes calldata pqKey) external {
        if (_initialized) revert AlreadyInitialized();
        _initialized = true;

        // ---- GENESIS VALIDATION -----------------------------------------
        // The kernel validates its OWN genesis. It does not trust the factory
        // to have done so: the factory is a convenience, never an authority.

        // (3) of section 4.3a: the stored credential must be provably non-zero,
        // or a comparison against an uninitialised clone accidentally succeeds.
        if (g.signer == address(0) || g.verifier == address(0)) revert ZeroAddress();
        // A verifier with no code would STATICCALL into nothing.
        if (g.verifier.code.length == 0) revert ZeroAddress();
        // `G-VERIFIER-ADMISSION-PROVENANCE`, edge 1 of 3. Having code is not admissibility: the
        // verifier must have been CREATED by the Generation's root named in this clone's own code.
        _requireAdmissibleVerifier(g.verifier);
        // I-QUORUM-PRINCIPAL-DISTINCTNESS at admission: a vault can never be
        // created with a roster that could not reach an honest quorum.
        _requireCanonicalRoster(g.threshold, g.guardians, g.guardianIsContract);
        _requireSaneFloor(g.floor);
        // A mandatory PQ conjunct with no committed key is unsatisfiable, and
        // would brick spending from birth.
        // THIS PROFILE EXISTS ONLY ON A FLOOR THAT MANDATES THE SECOND FACTOR. On an ECDSA-only floor the whole
        // profile IS the classical key, and every rule below would be closing a door with the key left in it.
        if (!g.floor.requirePq) revert Downgrade();
        if (g.pqKeyHash == bytes32(0)) revert BadSignature();

        // `I-COMMITMENT-EXHIBITED-AT-ADMISSION`, the BASE CASE — the fix for
        // SD-7. The line above tests only ZERO-ness, so it catches the
        // degenerate unsatisfiable genesis and admits every other one. These two
        // give the induction an authenticated base: a stored commitment always
        // had a preimage exhibited to the kernel. (Before SD5-I that preimage
        // also had to carry the declared shape; the SD5-I note below records
        // the removal of that length conjunct.)
        //
        // NO VERIFIER IS CONSULTED HERE, for the same reason `setVerifier` does
        // not consult one on the declaring edge: the deployer CHOOSES
        // `g.verifier` in this same transaction, so anything that verifier
        // certified would be self-certification. The consequence is stated
        // rather than buried — an exhibit proves knowledge of a preimage, NOT
        // that the bytes are a well-formed key of any scheme, so a deployer
        // determined to build a dead vault still can. What is closed is the
        // structurally CONTRADICTORY genesis a well-intentioned deployer
        // reaches by accident.
        // SD5-I: the exhibit survives; its LENGTH conjunct does not. What the
        // exhibit proves is unchanged and deliberately narrow — a preimage of the
        // committed hash was known at admission — which is what makes the kernel's
        // later keccak measurement an INDUCTIVE invariant rather than an assumption
        // about genesis. It has never proven possession of a signing capability,
        // and SD-8 is untouched by this lane in either direction.
        if (g.pqKeyHash != bytes32(0) && keccak256(pqKey) != g.pqKeyHash) revert BadSignature();

        securityFloor = g.floor;
        ecdsaSigner = g.signer;
        pqPublicKeyHash = g.pqKeyHash;
        pqVerifier = g.verifier;
        bytes32 commitment = rosterCommitment(g.threshold, g.guardians, g.guardianIsContract);
        guardianCommitment = commitment;
        guardianThreshold = g.threshold;
        guardianGeneration = 1;
        credentialGeneration = 1;
        safeState = SafeState.NORMAL;

        emit Initialized(g.signer, g.pqKeyHash, commitment, g.threshold);
        // I-CONSTITUENCY-RECONSTRUCTIBLE from the very first block.
        emit GuardianCommitmentSet(
            commitment,
            1,
            g.threshold,
            abi.encode(g.threshold, g.guardians, g.guardianIsContract)
        );
    }

    /**
     * @dev VACUOUS SINCE SD5-I, AND KEPT DELIBERATELY RATHER THAN DELETED.
     *
     *      It formerly bounded the two structural lengths against 0 and
     *      `MAX_PQ_LENGTH`, on the reasoning that a floor demanding a PQ conjunct
     *      must declare SATISFIABLE shapes. Under E-PRIME the lengths are
     *      NON_AUTHORITATIVE_SECURITY_METADATA: no authorization, possession or
     *      satisfiability path reads them, so there is no shape left to render
     *      unsatisfiable and nothing for this bound to protect.
     *
     *      The function and its two call sites are retained because the accepted
     *      amendment is exactly the DE-AUTHORISATION transform that SD5-A1R
     *      measured (runtime 18,367 -> 17,695 B, ABI and storage byte-identical).
     *      Deleting the helper is a separate tidy, NOT part of the accepted
     *      amendment, and must be measured on its own before it is taken.
     *
     *      `MAX_PQ_LENGTH` consequently has no reader. It is retained for ABI
     *      compatibility — its selector is part of the measured byte-identical
     *      surface — and it must NOT be documented as preventing unsatisfiable
     *      floors, because those floors no longer participate in authorization.
     */
    function _requireSaneFloor(SecurityFloor calldata floor) internal pure {
        if (!floor.requirePq) return;
    }

    /**
     * @notice The CREATE2 salt this vault's identity is derived from.
     *
     * @dev `I-COUNTERFACTUAL-IDENTITY-BINDING` — the fix for finding C. The salt
     *      binds the COMPLETE genesis authority, so an actor lacking the
     *      intended configuration cannot instantiate the predicted identity: a
     *      different signer, guardian set, threshold, verifier or floor yields a
     *      DIFFERENT address. A front-runner submitting the IDENTICAL authorised
     *      configuration lands on the same address and produces the same state —
     *      harmless permissionless execution, not a takeover.
     */
    function genesisSalt(bytes32 userSalt, GenesisConfig calldata g) public pure returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    userSalt,
                    g.signer,
                    g.pqKeyHash,
                    g.verifier,
                    g.threshold,
                    g.guardians,
                    g.guardianIsContract,
                    g.floor
                )
            );
    }

    /// @notice The per-clone immutable arguments, read out of THIS CLONE'S OWN
    ///         runtime code — never from storage, never from the factory.
    function genesisCommitments() external view returns (bytes memory) {
        return Clones.fetchCloneArgs(address(this));
    }

    // =====================================================================
    // K-1 — custody. Unsolicited value is ACCEPTED, never refused: section
    // 13.0a proves an ingress gate cannot stop it, and I-MIGRATION-NONTRAP
    // clause (a) requires it not to veto anything.
    //
    // UNDER THE ADMITTED-ASSET PLANE native value is NOT spendable: it leaves only
    // through `egress(address(0))`. The admitted ERC-20 arrives by a plain token
    // `transfer` to this address — there is deliberately NO deposit entrypoint and
    // NO recorded balance — so the vault's spendable balance IS the token's own
    // `balanceOf(address(this))`, and a direct transfer can never strand value.
    // =====================================================================

    receive() external payable {}

    // =====================================================================
    // EIP-712 domain, rebuilt per call. No immutables, so the implementation's
    // runtime code is address-independent (I-PURE-CONSTRUCTOR).
    // =====================================================================

    bytes32 private constant TYPE_HASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 private constant HASHED_NAME = keccak256("WalletWallVaultKernel");
    bytes32 private constant HASHED_VERSION = keccak256("0-prototype");

    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(TYPE_HASH, HASHED_NAME, HASHED_VERSION, block.chainid, address(this)));
    }

    /**
     * @dev Every signed action binds, per section 179's domain-separation rule:
     *      chainId and vault address (via the domain separator), KERNEL
     *      GENERATION, ACTION TYPE, the exact parameters, the AUTHORITY
     *      GENERATION, a domain-scoped NONCE, and a DEADLINE.
     */
    function _digest(
        bytes32 actionType,
        uint64 authorityGeneration,
        bytes32 params,
        uint8 domain,
        uint256 nonce,
        uint64 deadline
    ) internal view returns (bytes32) {
        return
            MessageHashUtils.toTypedDataHash(
                domainSeparator(),
                keccak256(
                    abi.encode(actionType, kernelGeneration(), authorityGeneration, params, domain, nonce, deadline)
                )
            );
    }

    /// @dev The kernel generation, read from the clone's own immutable args if
    ///      present. Generation 1 when no args were supplied.
    function kernelGeneration() public view returns (uint64) {
        bytes memory args = Clones.fetchCloneArgs(address(this));
        if (args.length < 8) return 1;
        return uint64(bytes8(args));
    }

    /**
     * @dev `G-VERIFIER-ADMISSION-PROVENANCE` — a verifier may become ACTIVE only if (1) it belongs to
     *      a Generation-1-approved implementation class, (2) its accepting-relation configuration is
     *      immutable after deployment, (3) that fact is mechanically attributable rather than
     *      documentary, and (4) every path that can change the active verifier applies this check.
     *
     *      PROVENANCE BY CONSTRUCTION, NOT APPROVAL BY AN ADMINISTRATOR. The question goes to the root
     *      bound in THIS CLONE'S OWN runtime code (`_verifierAuthority`), never to the candidate: a
     *      verifier that vouches for itself proves nothing. The Generation-1 root
     *      (`ImmutableAttestationVerifierFactoryPrototype`) can create exactly one class,
     *      `ImmutableAttestationPQCVerifier`, whose attestor is immutable and whose runtime has no
     *      storage writer, and it records only what it created. So (1)-(3) are properties of that
     *      root's code and of the class's code, and (4) is the three call sites (`initialize`,
     *      `setVerifier`, `commitRecovery`): the only places whose value can later be written to
     *      `pqVerifier`. IN THIS KERNEL THE THIRD EDGE IS `commitRecovery`, not `initiateRecovery`:
     *      a recovery can only be started toward the committed triple, whose verifier was admitted
     *      when it was committed, and `executeRecovery` installs only what was started. Neither asks
     *      again. That is sound only because provenance cannot lapse in between: the root never
     *      clears a record and its class has no SELFDESTRUCT.
     *
     *      NOT CHECKED, stated so it is not over-read: which attestor a vault trusts (still an
     *      authorised admission decision) and key well-formedness (SD-8). Nor is this an EXTCODEHASH
     *      pin: a byte-identical copy deployed outside the root is refused.
     *
     *      FAIL CLOSED: with no root in the args the call goes to address(0), whose empty return data
     *      the ABI decoder rejects, so nothing is admitted.
     */
    function _requireAdmissibleVerifier(address verifier) internal view {
        if (!IKernelVerifierAuthority(_verifierAuthority()).isAdmissibleVerifier(verifier)) revert InadmissibleVerifier();
    }

    /// @dev The root the factory bound: bytes 8..28 of this clone's immutable args, after the 8-byte
    ///      generation. Read from CODE, so no transaction of this vault can move it.
    function _verifierAuthority() internal view returns (address) {
        bytes memory args = Clones.fetchCloneArgs(address(this));
        if (args.length < 28) return address(0);
        return address(uint160(uint256(bytes32(args)) >> 32));
    }

    /// @notice The ONE asset this vault's spend plane can move, read out of THIS
    ///         CLONE'S OWN runtime code: bytes 28..48 of the immutable args, after
    ///         the 8-byte generation and the 20-byte verifier provenance root. A
    ///         storage value would be an OBSERVATION of what the vault believes; a
    ///         code-bound value is a PROOF of what the vault can do (architecture
    ///         section 15.2), and no transaction of this vault can move it.
    function admittedAsset() external view returns (address) {
        return _admittedAsset();
    }

    /// @dev FAIL CLOSED: a clone whose args carry no asset reads address(0), whose
    ///      balance query returns no data, which `_balanceOf` refuses, so no spend of
    ///      any amount can ever settle against it.
    function _admittedAsset() internal view returns (address) {
        bytes memory args = Clones.fetchCloneArgs(address(this));
        if (args.length < 48) return address(0);
        bytes32 word;
        // The third field starts at byte 28 of the args, and a memory array's data
        // begins 32 bytes past its pointer, so the word at 0x20 + 28 = 0x3c.
        assembly ("memory-safe") {
            word := mload(add(args, 0x3c))
        }
        return address(bytes20(word));
    }

    bytes32 private constant POP_TAG = keccak256("INCOMING_CREDENTIAL_POSSESSION");
    bytes32 private constant ACTION_SPEND = keccak256("SPEND");
    bytes32 private constant ACTION_ROTATE = keccak256("ROTATE_CREDENTIAL");
    bytes32 private constant ACTION_SET_VERIFIER = keccak256("SET_VERIFIER");
    bytes32 private constant ACTION_SET_POLICY = keccak256("SET_POLICY");
    bytes32 private constant ACTION_SET_GUARDIANS = keccak256("SET_GUARDIANS");
    bytes32 private constant ACTION_RECOVER = keccak256("RECOVER");
    bytes32 private constant ACTION_BIND_MIGRATION = keccak256("BIND_MIGRATION");
    bytes32 private constant ACTION_RETIRE_MIGRATION = keccak256("RETIRE_MIGRATION");
    bytes32 private constant ACTION_COMMIT_EXIT = keccak256("COMMIT_EXIT");
    bytes32 private constant ACTION_COMMIT_RECOVERY = keccak256("COMMIT_RECOVERY");
    bytes32 private constant ACTION_STAND_DOWN = keccak256("STAND_DOWN");

    // =====================================================================
    // K-5 — the FLOOR. The kernel evaluates possession ITSELF, using only its
    // own code and the ecrecover precompile. I-NO-SOLE-EXTERNAL-AUTHENTICATOR.
    // =====================================================================

    /**
     * @dev The floor. Returns true only on a kernel-verified possession
     *      witness. `ECDSA.recover` reverts rather than returning address(0),
     *      and rejects malleable `s` — conditions (1) and (2) of section 4.3a.
     *      Condition (3) is met by `initialize` refusing a zero signer.
     */
    function _floorAuthorises(bytes32 digest, bytes calldata ecdsaSig) internal view returns (bool) {
        return digest.recover(ecdsaSig) == ecdsaSigner;
    }

    /**
     * @dev FLOOR **AND** PLANE. The PQ verifier is a conjunctive barrier: an
     *      always-true verifier collapses HYBRID to ECDSA security and never to
     *      unauthenticated authorization, because the floor is evaluated first
     *      and independently. An unavailable verifier yields DENIAL.
     *
     *      WHETHER THE PQ LEG IS REQUIRED IS THE KERNEL'S DECISION, NEVER THE
     *      CALLER'S. An earlier draft of this prototype engaged the PQ leg only
     *      when the caller supplied a non-empty signature — which let anyone
     *      holding the ECDSA key alone downgrade HYBRID to ECDSA-only simply by
     *      passing an empty blob. That is exactly the silent downgrade section
     *      12 forbids, reached through the argument list instead of through a
     *      state transition. It was found by the authority-closure pass, not by
     *      a test, and it is recorded rather than quietly fixed.
     */
    function _authorise(
        bytes32 digest,
        bytes calldata ecdsaSig,
        bytes calldata pqSig,
        bytes calldata pqKey
    ) internal view {
        if (!_floorAuthorises(digest, ecdsaSig)) revert BadSignature();

        SecurityFloor memory floor = securityFloor;
        if (!floor.requirePq) return;

        // SD5-I / E-PRIME. The structural length rejection that stood here is
        // REMOVED, and the justification it carried — "pure integer comparisons,
        // performed by the kernel, trusting no verifier" — was MEASURABLY FALSE
        // for the case it named: against an over-permissive verifier the equality
        // refused nothing, because a caller pads to the declared length and the
        // spend lands (SD5-D1 probe X1). It was SHAPE-scoped, never
        // strength-scoped: a verifier exposing a forgeable alternate relation AT
        // the declared length defeated it identically (SD5-A1R M6).
        //
        // Scheme-specific structural validity is the VERIFIER's duty. FIPS 204
        // 3.6.2 binds "an implementation of ML-DSA" to RETURN FALSE on inputs of
        // the wrong length; it places no duty on a scheme-agnostic caller, and
        // duplicating it here bound this kernel to one scheme's encoding while
        // proving nothing (SD5-A1 section 2, read first-hand).
        //
        // What survives is the kernel's OWN binding — the exact committed key
        // bytes — which is a possession-independent statement about identity, not
        // a claim about the scheme behind it. See `I-NO-SILENT-DOWNGRADE-G1` and
        // residual SD-11 for what Generation 1 does and does not claim.
        if (keccak256(pqKey) != pqPublicKeyHash) revert BadSignature();

        // PLANE: consulted only to impose an ADDITIONAL requirement.
        if (!IKernelPQVerifier(pqVerifier).verify(digest, pqKey, pqSig)) revert VerifierDenied();
    }

    /**
     * @dev `I-NO-SILENT-DOWNGRADE-G1`, NARROWED BY SD5-I to its one true clause:
     *      a MANDATORY PQ CONJUNCT MAY NOT BE SILENTLY DISABLED. Turning
     *      `requirePq` off is REFUSED outright rather than gated on a higher
     *      authority — no principal in this design is entitled to disable it.
     *      That is the whole of the Generation-1 claim; the body below records
     *      why it had to shrink.
     *
     *      THE OTHER TWO CLAUSES THIS NATSPEC ONCE CARRIED ARE GONE. The
     *      `pqParamLevel` ratchet is REMOVED, and so is the two-length freeze.
     *      A floor transition is therefore NOT constrained to be "neutral or
     *      strengthening": `pqPublicKeyLength`, `pqSignatureLength` and
     *      `pqParamLevel` are NON_AUTHORITATIVE_SECURITY_METADATA and are
     *      writable on every `setVerifier`.
     *
     *      `I-FLOOR-SHAPE-IMMUTABLE` — RETIRED BY SD5-I, recorded here as
     *      history because the reasoning it settled is still worth having.
     *      It WAS the third clause and the fix for SD-1: the two STRUCTURAL
     *      fields WERE FROZEN once a PQ conjunct was mandatory. They had
     *      previously been unconstrained, and `_requireIncomingPossession` THEN
     *      measured an ALREADY-QUORUM-APPROVED recovery against them LIVE, so the
     *      credential principal held a veto over guardian recovery that
     *      `CHALLENGE_LIMIT` never saw. The remedy was to REMOVE that state from
     *      the satisfiability condition — not to count the veto, and not to
     *      snapshot the floor into the request:
     *
     *        - counting fails because `challengesUsed` bounds `cancelRecovery`
     *          only by virtue of a cancellation being REVERSIBLE (the quorum
     *          re-initiates and the state returns). No guardian path writes
     *          `securityFloor` and `executeRecovery` never touches it, so a floor
     *          write is irreversible, and a counter bounds only how many times an
     *          attacker re-chooses which permanent state to inflict;
     *        - snapshotting fails because `_authorise` reads the SAME slot, so a
     *          floor poisoned BEFORE the quorum proposes is copied faithfully into
     *          the snapshot, and a recovery that did complete would install a
     *          credential the live floor could never use.
     *
     *      E-PRIME reaches the same SD-1 goal by a different route: the freeze
     *      made the state UNMOVABLE, and this makes it UNREAD. SD-1 stays
     *      remediated because nothing consumes what a floor write puts there.
     *
     *      `pqParamLevel` is neither frozen NOR ratcheted. It is NOT recorded
     *      cryptographic strength — it is NON_AUTHORITATIVE_SECURITY_METADATA,
     *      and neither `_authorise` nor `_requireIncomingPossession` reads it, so
     *      it cannot unsettle a pending recovery.
     *
     *      The guard reads `current.requirePq`, so a vault born ECDSA-only may
     *      still ARM the PQ conjunct once, on the `false -> true` edge. That edge
     *      retains ONE uncounted arming move against a pending recovery, and it
     *      is RECORDED in `stateful/defects.ts` rather than silently absorbed.
     *      The declared SHAPE is no longer one-shot and no longer bounded:
     *      `MAX_PQ_LENGTH` has no reader, and the lengths may be rewritten on any
     *      later `setVerifier` without effect on any authorization path.
     */
    function _requireNoDowngrade(SecurityFloor memory next) internal view {
        SecurityFloor memory current = securityFloor;
        // `I-NO-SILENT-DOWNGRADE-G1`, the narrowest TRUE form (SD5-A1 section 8):
        // a mandatory PQ conjunct may not be silently disabled. That is the whole
        // of the Generation-1 claim, and the two clauses SD5-I removed are why the
        // claim had to shrink.
        //
        // REMOVED — the pqParamLevel RATCHET. Architecture section 12 itself
        // WITHDREW the flat strength scalar as "a scalar asserts a total order
        // that does not exist", and this field is that withdrawn construct: it
        // carries no family, and section 12's R4 makes paramLevel meaningful
        // within-family and ONLY within-family. Ratcheting it asserted an ordering
        // the kernel cannot justify, while the encoding it named stayed frozen —
        // the LABEL of an upgrade without its SUBSTANCE.
        //
        // REMOVED — `I-FLOOR-SHAPE-IMMUTABLE`, the two-length freeze. It was
        // SD-1's remedy, and it worked by making the state UNMOVABLE. SD-5 showed
        // the cost: the shape chosen once became permanent against EVERY
        // principal, a guardian quorum included, on honest vaults as much as
        // captured ones. E-PRIME reaches SD-1's goal by making the state UNREAD
        // instead — measured as SD5-A1 S1a/S1b, where the SD-1 move is now
        // ADMITTED and the approved recovery still completes, because nothing
        // consumes what it wrote. The invariant is RETIRED, not weakened: with no
        // authoritative shape it has no operand.
        //
        // Generation 1 makes NO claim about which cryptographic relation the
        // admitted verifier implements (`GEN1_SCHEME_SEMANTICS = VERIFIER_DEFINED`,
        // residual SD-11), so "no silent downgrade" governs the requirePq conjunct
        // and NOT the strength of the relation behind it.
        if (current.requirePq && !next.requirePq) revert Downgrade();
    }

    /**
     * @dev `I-INCOMING-CREDENTIAL-POSSESSION`. Proves the party proposing a new
     *      credential actually holds it, BEFORE the kernel commits to it.
     *
     *      The digest binds the vault, the chain, the kernel generation and the
     *      exact incoming credential — and DELIBERATELY NOTHING THE OUTGOING
     *      CREDENTIAL CAN MOVE. Binding it to a spend nonce would hand the
     *      compromised credential a repeatable veto over recovery: every spend
     *      would invalidate a guardian's pre-signed possession proof. That is
     *      the lesson PR #178 paid for, and it is preserved here.
     */
    function credentialPossessionDigest(address newSigner, bytes32 newPqKeyHash) public view returns (bytes32) {
        return
            keccak256(abi.encode(POP_TAG, block.chainid, address(this), kernelGeneration(), newSigner, newPqKeyHash));
    }

    /**
     * @dev The recovery variant. Binds the ACTIVE REQUEST — which the outgoing
     *      credential can only cancel (a bounded act already counted), never
     *      silently move.
     */
    function recoveryPossessionDigest() public view returns (bytes32) {
        RecoveryRequest memory r = recovery;
        return
            keccak256(
                abi.encode(
                    POP_TAG,
                    block.chainid,
                    address(this),
                    kernelGeneration(),
                    r.proposedSigner,
                    r.proposedPqKeyHash,
                    r.proposedVerifier,
                    r.boundGuardianGeneration,
                    r.executableAt
                )
            );
    }

    /**
     * @dev Verify possession of BOTH incoming factors against `verifierToUse`.
     *      For a rotation that is the current verifier; for a recovery it is the
     *      INCOMING one, so a vault escaping a dead verifier proves possession
     *      against the replacement rather than against the corpse.
     */
    function _requireIncomingPossession(
        bytes32 popDigest,
        address expectedSigner,
        bytes32 expectedPqKeyHash,
        address verifierToUse,
        CredentialChange calldata c
    ) internal view {
        // Cross-check: the supplied change must be the one the kernel expects.
        // For a rotation this is trivially true; for a recovery it binds the
        // caller-supplied material to the guardian-approved request.
        if (c.newSigner != expectedSigner || c.newPqKeyHash != expectedPqKeyHash) revert BadSignature();
        if (popDigest.recover(c.newEcdsaPop) != expectedSigner) revert BadSignature();

        SecurityFloor memory floor = securityFloor;

        // `I-COMMITMENT-EXHIBITED-AT-ADMISSION`, dormant half — the fix for
        // SD-6. A NON-ZERO commitment is a CREDENTIAL and must be attested even
        // while nothing reads it; `bytes32(0)` is this kernel's representation
        // of "no PQ credential" and stays admissible, which is what preserves
        // the ECDSA-only rotation and the clear-then-rotate escape.
        //
        // THE ABSENCE OF A LENGTH COMPARISON HERE IS THE DESIGN, NOT AN
        // OVERSIGHT — and SD5-I GENERALISES that design to the armed path too.
        // The original reasoning, preserved because it is still the reason the
        // DORMANT branch reads no length: while `requirePq` is false the length
        // fields are unvalidated, so reading them would let one `false -> false`
        // `setVerifier` at cut 1 pin `pqPublicKeyLength = type(uint32).max` and
        // make every later credential install — `executeRecovery` INCLUDED —
        // undeliverable forever, with no guardian-reachable writer of
        // `securityFloor` to undo it.
        //
        // SD-5 then measured that the ARMED branch had the SAME defect in a
        // slower form: the shape chosen once on the declaring edge was frozen for
        // the life of the vault and measured LIVE here, so a captured shape made
        // every future credential — rotation and guardian recovery alike —
        // undeliverable. That was PERMANENT_PQ_AGILITY_LOSS, and it reached
        // HONEST vaults with no attacker at all (an ML-DSA-44 vault could never
        // move to ML-DSA-87). SD5-I removes the armed comparison for the same
        // reason the dormant one never existed.
        //
        // `I-RECOVERY-SATISFIABILITY-METADATA-INDEPENDENCE` is what this buys:
        // the three non-authoritative metadata fields can no longer change
        // whether an APPROVED recovery executes. `requirePq` is deliberately
        // OUTSIDE that invariant and remains the SD-4 declaring-edge residual.
        if (!floor.requirePq && expectedPqKeyHash != bytes32(0) && keccak256(c.newPqKey) != expectedPqKeyHash) {
            revert BadSignature();
        }
        if (!floor.requirePq) return;
        if (keccak256(c.newPqKey) != expectedPqKeyHash) revert BadSignature();
        if (!IKernelPQVerifier(verifierToUse).verify(popDigest, c.newPqKey, c.newPqPop)) revert BadSignature();
    }

    function _consume(uint8 domain, uint256 nonce, uint64 deadline) internal {
        if (nonces[domain] != nonce) revert BadNonce();
        if (block.timestamp > deadline) revert Expired();
        unchecked {
            nonces[domain] = nonce + 1;
        }
    }

    // =====================================================================
    // K-10 — the action matrix. Every gate is one of these two helpers, so the
    // matrix is auditable in one place rather than scattered across modifiers.
    // =====================================================================

    /**
     * @notice The state the kernel ACTUALLY enforces right now.
     *
     * @dev `safeState` is the STORED enum and goes stale: containment expires on
     *      wall clock with no transaction, so a vault can read CONTAINED while
     *      the kernel is already treating it as NORMAL, and a migration binding
     *      lapses the same way, so it can read MIGRATION_ONLY likewise. An
     *      observatory that published the stored value would be publishing a
     *      claim the kernel does not hold. This derived getter costs no storage write.
     */
    function effectiveSafeState() external view returns (SafeState) {
        return _effectiveState();
    }

    function _effectiveState() internal view returns (SafeState) {
        // Containment self-expires on WALL CLOCK with NO principal acting.
        if (safeState == SafeState.CONTAINED && block.timestamp >= containedUntil) return SafeState.NORMAL;
        // So does a binding its makers did not retire (`I-VETO-BOUND`).
        if (safeState == SafeState.MIGRATION_ONLY && !_bindingLive()) return SafeState.NORMAL;
        return safeState;
    }

    /**
     * @dev `I-VETO-BOUND`, for a migration binding. A binding is in force on the HALF-OPEN window
     *      `[boundAt, boundAt + BIND_DELAY + BIND_EXPIRY)`: it vetoes from `boundAt`, `egress` and
     *      `retire` open at `boundAt + BIND_DELAY`, and at the window's end it has already lapsed,
     *      the convention `_effectiveState` applies to `containedUntil` and `_recoveryIsLive` to
     *      `expiresAt`. The one thing that outlives the window is a retirement its own makers
     *      signed inside it; from then on the binding is a commitment and egress stays open
     *      (`I-EGRESS-RETRY-PERPETUAL`).
     *
     *      Lapsing requires no principal to act, so nothing clears the stored `bound` byte or the
     *      stored MIGRATION_ONLY: a lapsed binding leaves stale bytes that carry zero egress
     *      authority and zero blocking effect, and the next `bindMigration` overwrites them. Every
     *      decision about whether a binding is IN FORCE consults THIS predicate, never the raw flag.
     *      One reader of the raw flag exists in this kernel, `_exitAdmits`, and it asks a different
     *      question: whether the last binding lapsed, so that its destination yields the next turn.
     *
     *      NOTHING A PRINCIPAL CAN DO MOVES THE WINDOW. `boundAt` is written in exactly one place,
     *      by a `bindMigration` that carries the quorum's signatures over a fresh migration nonce,
     *      and the delay and the window are constants. The destination, a relayer and a stranger can
     *      therefore neither extend, shorten, refresh nor revive a binding. W can END one: `standDown`.
     *
     *      INTERNAL, for the reason `_recoveryIsLive` is: it is a pure function of `migration()`,
     *      `safeState()`, `BIND_DELAY()`, `BIND_EXPIRY()` and the block a reader is in.
     */
    function _bindingLive() internal view returns (bool) {
        return migration.bound && (safeState == SafeState.RETIRED || block.timestamp < migration.boundAt + BIND_DELAY + BIND_EXPIRY);
    }

    function _requireNormal() internal view {
        if (_effectiveState() != SafeState.NORMAL) revert BadState();
    }

    function _requireRecoveryOpen() internal view {
        SafeState s = _effectiveState();
        // THE BACKUP OUTRANKS THE QUORUM, so a binding the quorum pulled does not shut the backup out: a
        // recovery can be started and completed while the vault is bound. Only the terminal state refuses.
        if (s == SafeState.RETIRED) revert BadState();
    }

    /**
     * @dev `I-RECOVERY-EFFECTIVE-LIVENESS` (Recovery Amendment §3). A request
     *      holds authority on the HALF-OPEN window `[executableAt, expiresAt)`:
     *      at `expiresAt` it is already expired, the same convention
     *      `_effectiveState` applies to `containedUntil`. Expiry requires no
     *      principal to act (`I-RECOVERY-TERMINATION`), so nothing clears the
     *      stored `active` byte — an expired request leaves stale bytes that
     *      carry zero execution authority, zero cancellation-target authority
     *      and zero blocking effect. Every authority or blocking decision in this
     *      kernel consults THIS predicate, never the raw flag.
     *
     *      INTERNAL ON PURPOSE (Option E0): liveness is a pure function of two
     *      fields the `recovery()` getter already exposes and the block a reader
     *      is in, so an observatory derives it exactly as the stateful oracle
     *      already derives effective safe state. No selector is added for it.
     */
    function _recoveryIsLive() internal view returns (bool) {
        return recovery.active && block.timestamp < recovery.expiresAt;
    }

    // =====================================================================
    // K-2 — asset execution. EXACT TYPED. There is no execute(address,bytes)
    // anywhere in this kernel (architecture section 5, goal G3).
    // =====================================================================

    function execute(
        address recipient,
        uint256 amount,
        uint256 nonce,
        uint64 deadline,
        bytes calldata ecdsaSig,
        bytes calldata pqSig,
        bytes calldata pqKey
    ) external {
        _requireNormal();
        if (recipient == address(0)) revert ZeroAddress();

        // STACK REACH, A MEASURED CONSTRAINT RATHER THAN A STYLE CHOICE. With `viaIR` off (the
        // pinned build, so every byte figure stays comparable to Generation 1 and to the monolith)
        // the settlement below needs four locals on top of this function's ten parameter slots, and
        // the first draft of this body did not compile ("stack too deep" at `recipient` in the
        // transfer calldata). The digest and the policy plane are therefore scoped into blocks so
        // their words are freed before settlement — the idiom `bindMigration` already uses. The
        // alternative, enabling `viaIR`, would have made this measurement incomparable.
        {
            bytes32 digest = _digest(
                ACTION_SPEND,
                credentialGeneration,
                keccak256(abi.encode(recipient, amount)),
                DOMAIN_SPEND,
                nonce,
                deadline
            );
            _authorise(digest, ecdsaSig, pqSig, pqKey);
            _consume(DOMAIN_SPEND, nonce, deadline);
        }

        // PLANE, SUBTRACTIVE. address(0) falls back to the kernel FLOOR, never
        // to "no restriction" (section 4.3).
        // PLANE, SUBTRACTIVE, and now a NON-VIEW ADMISSION call (finding F). A
        // `view` boundary reaches the plane by STATICCALL, so a plane can never
        // persist consumption and a cumulative rule (daily spend, velocity) is
        // unrepresentable — two individually-valid spends both pass. Admission
        // lets the plane record what it admitted.
        //
        // REENTRANCY: the nonce is consumed BEFORE this call, so a reentrant
        // plane calling back into `execute` needs a signature for nonce+1 that
        // only the credential holder can produce. LIVENESS: a reverting plane
        // denies, which is the already-accepted denial cut of 1.
        {
            address plane = policyEngine;
            if (plane != address(0)) {
                if (!IKernelPolicy(plane).admit(address(this), recipient, amount)) revert PolicyDenied();
            }
        }

        emit Executed(recipient, amount, nonce);

        // THE ADMITTED-ASSET PLANE. The asset is read from THIS CLONE'S OWN CODE
        // (`_admittedAsset`), never from calldata and never from storage, so no
        // caller, relayer or principal chooses WHICH token moves. Settlement is
        // judged exactly as `egress` judges it (`I-NO-FALSE-SETTLEMENT`): on the
        // OBSERVED decrease of this vault's balance, never on "the call did not
        // revert" and never on the token's boolean. Here the decrease must EQUAL
        // `amount`: an under-settlement would publish a spend that did not happen
        // in full, and an over-debit would move value the credential never signed
        // for, so both are refused and the whole call — nonce included — reverts.
        // A balance query that FAILS is not an observation: `_balanceOf` refuses it,
        // before and after, whatever `amount` is.
        address asset = _admittedAsset();
        uint256 before = _balanceOf(asset);
        (bool ok, ) = asset.call(abi.encodeWithSelector(0xa9059cbb, recipient, amount));
        if (!ok) revert TransferFailed();
        uint256 remaining = _balanceOf(asset);
        if (remaining > before || before - remaining != amount) revert TransferFailed();
    }

    // =====================================================================
    // K-4 — credential rotation. K-14 — verifier governance, gated on the
    // ECDSA conjunct ALONE so the escape is never authenticated by the
    // component being escaped (I-NO-CIRCULAR-ESCAPE).
    // =====================================================================

    /**
     * @notice Rotate the spending credential.
     *
     * @dev **HYBRID-AUTHORISED, and that is the fix for finding A1.** An earlier
     *      draft gated this on `_floorAuthorises` — the ECDSA conjunct ALONE —
     *      so a single compromised root could rewrite BOTH factors and then
     *      spend. The published `min(2, k)` claim was false: the real cut was 1.
     *      Rotation now requires the full outgoing authorization.
     *
     *      It additionally requires POSSESSION of both INCOMING factors
     *      (finding D), so an approved-but-unheld credential can never be
     *      installed and strand the vault.
     */
    function rotateCredential(
        CredentialChange calldata c,
        uint256 nonce,
        uint64 deadline,
        bytes calldata ecdsaSig,
        bytes calldata pqSig,
        bytes calldata pqKey
    ) external {
        _requireNormal();
        if (c.newSigner == address(0)) revert ZeroAddress();
        bytes32 digest = _digest(
            ACTION_ROTATE,
            credentialGeneration,
            keccak256(abi.encode(c.newSigner, c.newPqKeyHash)),
            DOMAIN_CREDENTIAL,
            nonce,
            deadline
        );
        _authorise(digest, ecdsaSig, pqSig, pqKey);
        _requireIncomingPossession(
            credentialPossessionDigest(c.newSigner, c.newPqKeyHash),
            c.newSigner,
            c.newPqKeyHash,
            pqVerifier,
            c
        );
        _consume(DOMAIN_CREDENTIAL, nonce, deadline);
        _installCredential(c.newSigner, c.newPqKeyHash);
    }

    /**
     * @notice Replace the verifier and, in the same act, declare the floor the
     *         new verifier is trusted for. The two are inseparable: a verifier
     *         swap that left the `requirePq` conjunct behind would be a downgrade
     *         with no transition to refuse. Since SD5-I that conjunct is the ONLY
     *         part of the floor with authority — the three metadata fields travel
     *         with the swap but constrain nothing.
     *
     * @dev **HYBRID-AUTHORISED, and that is the fix for finding A2.** An earlier
     *      draft gated this on the ECDSA conjunct alone, reasoning that
     *      `I-NO-CIRCULAR-ESCAPE` demanded an escape that does not require the
     *      verifier to answer. That reasoning was right about the requirement
     *      and wrong about the remedy: a unilateral ECDSA verifier swap lets one
     *      root install an always-true verifier — keeping the recorded floor
     *      untouched, so no downgrade rule fires — and then spend using the
     *      PUBLIC PQ public key with a forged signature. Cut 1, again.
     *
     *      **The escape from a dead verifier is GUARDIAN RECOVERY, which carries
     *      a replacement verifier (see `initiateRecovery`).** That satisfies
     *      `I-NO-CIRCULAR-ESCAPE` without handing the surviving factor
     *      unilateral authority over the other factor's oracle.
     */
    function setVerifier(
        address verifier,
        SecurityFloor calldata floor,
        uint256 nonce,
        uint64 deadline,
        bytes calldata ecdsaSig,
        bytes calldata pqSig,
        bytes calldata pqKey
    ) external {
        _requireNormal();
        if (verifier == address(0)) revert ZeroAddress();
        if (verifier.code.length == 0) revert ZeroAddress();
        // `G-VERIFIER-ADMISSION-PROVENANCE`, edge 2 of 3. Checked BEFORE `_authorise`, like the
        // code-length rule it strengthens, so a refused artifact consumes nothing.
        _requireAdmissibleVerifier(verifier);
        bytes32 digest = _digest(
            ACTION_SET_VERIFIER,
            credentialGeneration,
            keccak256(abi.encode(verifier, floor)),
            DOMAIN_CREDENTIAL,
            nonce,
            deadline
        );
        _authorise(digest, ecdsaSig, pqSig, pqKey);
        _requireNoDowngrade(floor);
        _requireSaneFloor(floor);
        // NO DECLARING EDGE HERE. A vault of this profile is born with the second factor mandatory
        // (`initialize`) and `_requireNoDowngrade` never lets it be turned off, so the one transition the
        // inherited kernels guard at this point cannot occur, and neither can the voiding it carried.
        _consume(DOMAIN_CREDENTIAL, nonce, deadline);
        pqVerifier = verifier;
        securityFloor = floor;
        emit VerifierChanged(verifier);
        emit SecurityFloorChanged(floor.requirePq, floor.pqParamLevel);
    }

    /// @dev HYBRID-authorised for the same reason as the other two: a plane
    ///      pointer is governance, and governance is not a one-factor act.
    function setPolicy(
        address policy,
        uint256 nonce,
        uint64 deadline,
        bytes calldata ecdsaSig,
        bytes calldata pqSig,
        bytes calldata pqKey
    ) external {
        _requireNormal();
        bytes32 digest = _digest(
            ACTION_SET_POLICY,
            credentialGeneration,
            keccak256(abi.encode(policy)),
            DOMAIN_CREDENTIAL,
            nonce,
            deadline
        );
        _authorise(digest, ecdsaSig, pqSig, pqKey);
        _consume(DOMAIN_CREDENTIAL, nonce, deadline);
        policyEngine = policy;
        emit PolicyChanged(policy);
    }

    function _installCredential(address newSigner, bytes32 newPqKeyHash) internal {
        ecdsaSigner = newSigner;
        pqPublicKeyHash = newPqKeyHash;
        unchecked {
            credentialGeneration += 1;
        }
        emit CredentialRotated(newSigner, credentialGeneration);
    }

    // =====================================================================
    // K-6 — guardian AUTHORITY. G-B: the kernel holds a commitment, threshold
    // and generation; the roster arrives as UNTRUSTED CALLDATA and is validated
    // against a value the kernel wrote itself. Nobody pushes.
    // =====================================================================

    /**
     * @dev I-GUARDIAN-CONSTITUENCY-BINDING. The encoding is INJECTIVE: the
     *      threshold is INSIDE the preimage (so an attacker cannot supply it),
     *      and `abi.encode` length-prefixes the arrays, so two different
     *      rosters cannot collide the way a packed encoding permits.
     *      I-GUARDIAN-AUTH-MODE-IS-COMMITTED: `isContract` is part of the
     *      commitment, never inferred from `extcodesize`.
     */
    /**
     * @dev `I-QUORUM-PRINCIPAL-DISTINCTNESS` — the fix for finding B.
     *
     *      **Every counted quorum unit must map to a DISTINCT committed guardian
     *      PRINCIPAL; distinct array indices alone are insufficient.** The
     *      earlier kernel enforced strictly-ascending INDICES, which proves the
     *      same slot is not counted twice and proves nothing about addresses. A
     *      roster `[A, A, B]` with threshold 2 reached quorum on ONE principal
     *      signing twice, so the guardian cut was 1 rather than `k`.
     *
     *      Enforced by requiring the committed roster to be in STRICTLY
     *      ASCENDING ADDRESS ORDER. That makes duplicates unrepresentable rather
     *      than merely detected, costs one comparison per member, and — because
     *      the ordering is part of what the commitment covers — every later
     *      quorum evaluation inherits it for free.
     *
     *      **A principal is an ADDRESS, not an (address, mode) pair.** The same
     *      address committed once as an EOA seat and once as an ERC-1271 seat
     *      would be one principal wearing two hats; ascending order over
     *      addresses alone rejects it.
     */
    function _requireCanonicalRoster(
        uint64 threshold,
        address[] calldata members,
        bool[] calldata isContract
    ) internal pure {
        if (members.length != isContract.length) revert BadRoster();
        if (threshold == 0 || members.length < threshold) revert BadRoster();
        address previous = address(0);
        for (uint256 i; i < members.length; ++i) {
            // Strictly ascending: rejects duplicates AND the zero address.
            if (members[i] <= previous) revert NotOrdered();
            previous = members[i];
        }
    }

    function rosterCommitment(
        uint64 threshold,
        address[] calldata members,
        bool[] calldata isContract
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(threshold, members, isContract));
    }

    /**
     * @notice Replace the guardian constituency. Authorized by a quorum
     *         evaluated against the IMMEDIATELY PRECEDING commitment
     *         (I-GUARDIAN-AUTHORITY-CLOSURE).
     */
    function setGuardians(
        uint64 newThreshold,
        address[] calldata newMembers,
        bool[] calldata newIsContract,
        QuorumProof calldata proof,
        uint256 nonce,
        uint64 deadline,
        ProfileProof calldata profile
    ) external {
        _requireNormal();
        _requireCanonicalRoster(newThreshold, newMembers, newIsContract);

        bytes32 newCommitment = rosterCommitment(newThreshold, newMembers, newIsContract);
        bytes32 digest = _digest(
            ACTION_SET_GUARDIANS,
            guardianGeneration,
            newCommitment,
            // W'S NONCE DOMAIN, not the guardians'. A roster change is W's act as much as theirs, and in the
            // guardians' domain the quorum alone could void one by spending the nonce on a containment, while W
            // alone could never void one it had signed and not sent. Here every act in the credential's own
            // sequence does: a commitment, a rotation, a stand-down. A spend does not; spends have theirs.
            DOMAIN_CREDENTIAL,
            nonce,
            deadline
        );

        _requireQuorum(digest, proof);
        // WHO THE GUARDIANS ARE IS A CHOICE, so it is W's as well as theirs. The quorum alone could replace
        // itself, and a forged quorum could take every trigger from the honest one.
        _authorise(digest, profile.ecdsaSig, profile.pqSig, profile.pqKey);
        _consume(DOMAIN_CREDENTIAL, nonce, deadline);

        guardianCommitment = newCommitment;
        guardianThreshold = newThreshold;
        unchecked {
            guardianGeneration += 1;
        }
        // I-CONSTITUENCY-RECONSTRUCTIBLE: the FULL preimage, in this same tx.
        emit GuardianCommitmentSet(
            newCommitment,
            guardianGeneration,
            newThreshold,
            abi.encode(newThreshold, newMembers, newIsContract)
        );
    }

    /**
     * @dev Validates untrusted roster calldata against the kernel's own
     *      commitment, then counts STRICTLY ASCENDING distinct attesters
     *      (I-QUORUM-DISTINCTNESS). Reverts unless the threshold is met.
     */
    function _requireQuorum(bytes32 digest, QuorumProof calldata p) internal view {
        // I-QUORUM-PRINCIPAL-DISTINCTNESS, checked on the SUPPLIED preimage. A
        // vault whose genesis roster was not canonical can never reach quorum,
        // which is why the factory refuses to create one (see GenesisConfig).
        _requireCanonicalRoster(guardianThreshold, p.members, p.isContract);
        if (rosterCommitment(guardianThreshold, p.members, p.isContract) != guardianCommitment) revert BadRoster();
        if (p.attestingIndices.length != p.attestations.length) revert BadRoster();

        uint256 counted;
        uint256 previous = type(uint256).max;
        for (uint256 i; i < p.attestingIndices.length; ++i) {
            uint256 idx = p.attestingIndices[i];
            // Strictly ascending. The first iteration's sentinel makes any
            // index valid; every later one must exceed its predecessor, so no
            // index and therefore no address can be counted twice.
            if (previous != type(uint256).max && idx <= previous) revert NotOrdered();
            if (idx >= p.members.length) revert BadRoster();
            previous = idx;

            if (_attests(digest, p.members[idx], p.isContract[idx], p.attestations[i])) {
                unchecked {
                    ++counted;
                }
            }
        }
        if (counted < guardianThreshold) revert QuorumNotMet();
    }

    /**
     * @dev I-GUARDIAN-FAULT-ISOLATION + I-ATTESTATION-IS-AFFIRMATIVE. A
     *      contract guardian is consulted by STATICCALL under a gas cap with a
     *      bounded returndata copy, and NON-BUBBLING failure handling: revert,
     *      out-of-gas, unbounded returndata and attempted reentrancy all count
     *      as "did not attest" and change nothing for the other guardians.
     *      Only a 32-byte return equal to the ERC-1271 magic value counts.
     */
    function _attests(
        bytes32 digest,
        address guardian,
        bool isContract,
        bytes calldata signature
    ) internal view returns (bool) {
        if (!isContract) {
            // A malformed signature must not abort the whole quorum, so the
            // recovery is attempted in a way that cannot bubble.
            if (signature.length != 65) return false;
            (address recovered, ECDSA.RecoverError err, ) = ECDSA.tryRecover(digest, signature);
            return err == ECDSA.RecoverError.NoError && recovered == guardian && recovered != address(0);
        }

        bytes memory payload = abi.encodeWithSelector(IERC1271Guardian.isValidSignature.selector, digest, signature);
        bool ok;
        bytes32 answer;
        assembly ("memory-safe") {
            // Bounded returndata copy: exactly one word, into scratch space.
            let scratch := mload(0x40)
            ok := staticcall(GUARDIAN_CALL_GAS, guardian, add(payload, 0x20), mload(payload), scratch, 0x20)
            if ok {
                if eq(returndatasize(), 0x20) {
                    answer := mload(scratch)
                }
            }
        }
        // `I-ATTESTATION-IS-AFFIRMATIVE`: the returned WORD equals the magic value, not its first four bytes.
        return ok && answer == bytes32(ERC1271_MAGIC);
    }

    // =====================================================================
    // K-7 / K-8 / K-9 — recovery, AS THIS PROFILE HAS IT. It consults the clone's
    // own implementation, the ecrecover precompile, and the verifier the backup was
    // committed with, at its start and at its completion. NO GUARDIAN IS CONSULTED,
    // which `I-RECOVERY-LOCALITY-V2` and rows K-7 to K-9 of
    // generation-2/ADMISSION_CRITERIA.json, written for a quorum that starts
    // recoveries, do not describe. It also reads state the credential can write:
    // `recovery.active`, which `standDown` clears (`I-VETO-ORDER`).
    // =====================================================================

    /**
     * @notice The committed backup starts a recovery to itself. Nobody else can start one.
     *
     * @dev WHY THE BACKUP AND NOT THE QUORUM. Completing a recovery already takes the backup's own
     *      proof of possession, so the quorum's part in starting one was a trigger and nothing
     *      more, and a trigger a classical authority holds is a trigger a classical adversary can
     *      pull, renew and cancel. Here the backup signs for the start as it signs for the end. The
     *      quorum is not asked, so a vault whose guardians are gone can still be recovered, and a
     *      forged quorum can neither start a recovery nor stop one.
     *
     *      THE STATEMENT IS FRESH AND IS THE BACKUP'S ALONE. It is this vault's action digest over
     *      the committed triple, in a nonce domain no other principal consumes. The bytes a
     *      `commitRecovery` published are a different statement and start nothing.
     *
     *      CLOSED WHEN EMPTY. With no backup committed the word is zero and no proposal matches it.
     *
     *      ONLY W CAN STOP IT (`standDown`). That is `I-VETO-ORDER`: the backup is above the quorum
     *      and the floor, so neither withdraws its request, and below W, which may.
     */
    function initiateRecovery(CredentialChange calldata c, address verifier, uint256 nonce, uint64 deadline) external {
        _requireRecoveryOpen();
        if (_recoveryIsLive()) revert BadState();
        if (block.timestamp < triggersClosedUntil) revert TooEarly();
        bytes32 commitment = _recoveryCommitmentOf(c.newSigner, c.newPqKeyHash, verifier);
        if (commitment != recoveryCommitment) revert CommitmentMismatch();
        _requireIncomingPossession(
            _digest(ACTION_RECOVER, credentialGeneration, commitment, DOMAIN_BACKUP, nonce, deadline),
            c.newSigner,
            c.newPqKeyHash,
            verifier,
            c
        );
        _consume(DOMAIN_BACKUP, nonce, deadline);

        recovery = RecoveryRequest({
            proposedSigner: c.newSigner,
            proposedPqKeyHash: c.newPqKeyHash,
            proposedVerifier: verifier,
            executableAt: uint64(block.timestamp) + RECOVERY_DELAY,
            expiresAt: uint64(block.timestamp) + RECOVERY_DELAY + RECOVERY_EXPIRY,
            boundGuardianGeneration: guardianGeneration,
            challengesUsed: 0,
            active: true
        });
        emit RecoveryInitiated(c.newSigner, recovery.executableAt, guardianGeneration);
    }

    /**
     * @notice The whole profile withdraws every pending trigger, and shuts them all for
     *         `TRIGGER_COOLDOWN`.
     *
     * @dev THE ONE CANCELLATION IN THIS PROFILE, and it is W's. It ends a live binding, which
     *      returns the vault to NORMAL, or to the containment that binding had replaced if that has
     *      not ended, and it ends a live recovery. It replaces the lapse
     *      successor's two cancellations, the floor's counted one and the quorum's, both of which
     *      were acts of a classical authority over a recovery a classical authority had started.
     *
     *      `I-VETO-ORDER`, WHICH THIS PROFILE HAS IN PLACE OF `I-VETO-BOUND`. A pending trigger can
     *      be withdrawn by an authority ABOVE the one that pulled it, and by no other. W is above
     *      both the quorum and the backup, so W withdraws anything; nothing is above W, so nothing
     *      withdraws W's own acts. NO COUNTER BOUNDS THIS. A holder of W, a thief included, can
     *      stand down as often as there is something to stand down, and so can keep the backup out
     *      for as long as it holds W. The lapse successor bounds that veto because there the
     *      quorum is a trust root that must be able to remove a credential. Here it is not one.
     *
     *      THE COOL-DOWN IS WHAT MAKES A REPLACEMENT SAFE. With every trigger shut, W replaces an
     *      exit or a backup knowing that nothing can be triggered toward the one it is replacing.
     *      It is also the bound on a forced trigger: an adversary holding the quorum's keys gets
     *      one binding per cool-down, each ended by one act of W.
     *
     *      IT IS ALLOWED WHILE CONTAINED. Containment is how the quorum delays W, and a trigger
     *      pulled under cover of it must still be answerable. Only the terminal state refuses.
     */
    function standDown(
        uint256 nonce,
        uint64 deadline,
        bytes calldata ecdsaSig,
        bytes calldata pqSig,
        bytes calldata pqKey
    ) external {
        if (safeState == SafeState.RETIRED) revert BadState();
        // THE STATEMENT NAMES WHAT IT WITHDRAWS: the binding and the request standing when it was signed. One
        // signed and never sent is void as soon as either has been replaced, so it cannot be kept and landed on
        // a recovery the backup starts a year later.
        _requireCommitmentAuthorised(
            ACTION_STAND_DOWN,
            keccak256(abi.encode(migration.boundAt, recovery.executableAt)),
            nonce,
            deadline,
            ecdsaSig,
            pqSig,
            pqKey
        );
        _consume(DOMAIN_CREDENTIAL, nonce, deadline);
        if (_bindingLive()) {
            // A binding made while contained REPLACED that state. Withdrawing it puts the vault where it would be
            // had the binding never been made: contained, if that episode has not yet ended by itself. Otherwise
            // a binding followed by a withdrawal would be a way to cut a containment short.
            SafeState back = block.timestamp < containedUntil ? SafeState.CONTAINED : SafeState.NORMAL;
            safeState = back;
            emit SafeStateChanged(SafeState.MIGRATION_ONLY, back);
        }
        // `bound` is also what a later binding reads to make a LAPSED destination yield its turn. W clears it
        // whether or not a binding is live, so standing down is also how W resets whose turn it is.
        migration.bound = false;
        recovery.active = false;
        triggersClosedUntil = uint64(block.timestamp) + TRIGGER_COOLDOWN;
        emit StoodDown(triggersClosedUntil);
    }

    /**
     * @notice Permissionless once matured, but only on PROOF OF POSSESSION of
     *         both incoming factors (finding D). Without it a guardian quorum
     *         could install a credential nobody holds and strand the vault
     *         behind a second recovery.
     *
     * @dev Possession is proven against the INCOMING verifier, so a vault
     *      escaping a dead verifier proves against the replacement rather than
     *      against the corpse.
     *
     * @dev THE TWO GENERATIONS, and why only one of them is a question about
     *      this call (`I-APPROVED-REQUEST-PRESERVATION`: "Once a request reaches
     *      quorum, a guardian-set replacement cannot clear it"):
     *
     *      `r.boundGuardianGeneration` is the generation that APPROVED this
     *      request — provenance of an effect the kernel has ALREADY admitted. It
     *      is frozen at approval, never rewritten, and still bound into
     *      `recoveryPossessionDigest()`, which is why a possession proof signed
     *      before a rotation is still the right proof after one.
     *
     *      `guardianGeneration` is the generation holding CURRENT FRESH guardian
     *      authority. Every fresh guardian act — initiation, quorum
     *      cancellation, `setGuardians`, containment, migration binding — signs
     *      a digest over THIS value, so a superseded roster dies as
     *      `QuorumNotMet` before its nonce is even examined. A rotation
     *      therefore costs the old roster every seat it held; what survives it
     *      is one pre-committed effect, not a member.
     *
     *      Re-validating an already-admitted effect against the CURRENT
     *      generation conflated the two, and that was SD-10: it let the quorum
     *      destroy, merely by rotating, the request it had itself approved one
     *      block earlier — a veto manufactured by exactly the principal class
     *      recovery answers to, and one no principal could then clear before
     *      expiry. Reinstating that check is the permanent mutant
     *      `M-SD10-GENERATION-INVALIDATES-APPROVED-REQUEST`.
     *
     *      PRESERVATION IS NOT UNCONDITIONAL EXECUTION. Maturity, the half-open
     *      expiry window, the `active` flag and `_requireIncomingPossession`
     *      below all still stand, and each remains independently sufficient to
     *      refuse this call.
     */
    function executeRecovery(CredentialChange calldata c) external {
        _requireRecoveryOpen();
        RecoveryRequest memory r = recovery;
        if (!r.active) revert NoRecovery();
        if (block.timestamp < r.executableAt) revert TooEarly();
        // HALF-OPEN window: `expiresAt` itself is already expired, the kernel's
        // own convention for `containedUntil` and the reference model's for every
        // expiry (SD-9e closed here). Deadlines are inclusive; expiries are not.
        if (block.timestamp >= r.expiresAt) revert Expired();
        // NO GENERATION RE-CHECK HERE, DELIBERATELY: an already-admitted request
        // is never re-validated against the CURRENT roster. See this function's
        // `@dev` note on the two generations for why, and the permanent mutant
        // `M-SD10-GENERATION-INVALIDATES-APPROVED-REQUEST` for the guard.

        _requireIncomingPossession(
            recoveryPossessionDigest(),
            r.proposedSigner,
            r.proposedPqKeyHash,
            r.proposedVerifier,
            c
        );

        // THE CHALLENGE-EPOCH RESET BOUNDARY (`I-RECOVERY-CHALLENGE-EPOCH`). This
        // whole-struct delete is the ONLY place `challengesUsed` returns to zero,
        // and it is intentional: the credential this recovery replaces could not
        // authorise the transition, so the budget it spent belongs to a finished
        // episode and the incoming credential receives the full allowance. Every
        // other exit — credential challenge, quorum cancellation, expiry — clears
        // request authority only. A future "cleanup" that deletes elsewhere, or
        // that preserves the count here, breaks the epoch in one direction or the
        // other; both are covered by permanent mutants.
        delete recovery;
        pqVerifier = r.proposedVerifier;
        _installCredential(r.proposedSigner, r.proposedPqKeyHash);
        emit VerifierChanged(r.proposedVerifier);
        emit RecoveryExecuted(r.proposedSigner, credentialGeneration);
    }

    // =====================================================================
    // K-11 — emergency transition RULES. The trigger is an ADAPTER; the rules
    // below are the kernel's, and they bound it.
    // =====================================================================

    /**
     * @notice Enter containment. Re-entry while already contained is a NO-OP
     *         (`I-CONTAINMENT-NO-EXTENSION`), and total contained time in any
     *         rolling window is capped at `CONTAINMENT_BUDGET < CONTAINMENT_WINDOW`
     *         (`I-CONTAINMENT-BUDGET`), so denial is a duty cycle, not a state.
     */
    function enterContainment(QuorumProof calldata proof, uint256 nonce, uint64 deadline) external {
        SafeState current = _effectiveState();
        if (current != SafeState.NORMAL) revert BadState();

        bytes32 digest = _digest(
            ACTION_RECOVER,
            guardianGeneration,
            keccak256("CONTAIN"),
            DOMAIN_GUARDIAN,
            nonce,
            deadline
        );
        _requireQuorum(digest, proof);
        _consume(DOMAIN_GUARDIAN, nonce, deadline);

        // `I-CONTAINMENT-BUDGET`, ROLLING, in the two-start form (SD-2 remediation). Every episode is
        // exactly CONTAINMENT_MAX and CONTAINMENT_BUDGET == 2 * CONTAINMENT_MAX (pinned in the
        // constructor), so "at most B contained in any rolling W" is exactly: fewer than two prior
        // starts, or the second-most-recent start at least W old. The most recent start is
        // `containedUntil - CONTAINMENT_MAX`, and the effective-state gate above already placed it a
        // whole episode ago, so only the start before it can refuse. Half-open at the boundary: a
        // start exactly W old is legal, one second younger is not. The window keeps no origin in
        // storage — it is `block.timestamp - CONTAINMENT_WINDOW`, advanced by the clock alone and
        // movable by no principal; `containmentWindowStart()` reports exactly that.
        uint64 nowTs = uint64(block.timestamp);
        uint64 previous = _previousContainmentStart;
        uint64 until = containedUntil;
        if (previous != 0 && nowTs < previous + CONTAINMENT_WINDOW) revert ContainmentBudget();

        _earlierContainmentStart = previous;
        _previousContainmentStart = until == 0 ? 0 : until - CONTAINMENT_MAX;
        containedUntil = nowTs + CONTAINMENT_MAX;
        safeState = SafeState.CONTAINED;
        emit SafeStateChanged(SafeState.NORMAL, SafeState.CONTAINED);
    }

    /**
     * @notice The origin of the rolling containment window: exactly `CONTAINMENT_WINDOW` behind the
     *         block this is read in (0 while the chain is younger than one window). Under
     *         `I-CONTAINMENT-BUDGET` the window is ROLLING, so its origin lives in no storage word: it
     *         advances only by elapsed wall clock and can be moved by no principal. Same selector and
     *         return type as the former per-epoch origin getter (SD-2 remediation).
     */
    function containmentWindowStart() external view returns (uint64) {
        uint64 nowTs = uint64(block.timestamp);
        return nowTs > CONTAINMENT_WINDOW ? nowTs - CONTAINMENT_WINDOW : 0;
    }

    /**
     * @notice Contained seconds inside the current rolling window `[now - W, now)` — the quantity
     *         `I-CONTAINMENT-BUDGET` bounds by `CONTAINMENT_BUDGET`. EXACT: the three most recent
     *         starts are consulted, and under the budget a fourth episode can never intersect the
     *         window. A live episode counts its elapsed part only. Same selector and return type as
     *         the former per-epoch counter getter (SD-2 remediation).
     */
    function containmentUsedInWindow() external view returns (uint64) {
        uint64 nowTs = uint64(block.timestamp);
        uint64 from = nowTs > CONTAINMENT_WINDOW ? nowTs - CONTAINMENT_WINDOW : 0;
        uint64 until = containedUntil;
        uint64 total = until == 0 ? 0 : _containedWithin(until - CONTAINMENT_MAX, from, nowTs);
        total += _containedWithin(_previousContainmentStart, from, nowTs);
        total += _containedWithin(_earlierContainmentStart, from, nowTs);
        return total;
    }

    /// @dev Seconds of the episode `[start, start + CONTAINMENT_MAX)` (0 = no episode) inside `[from, to)`.
    function _containedWithin(uint64 start, uint64 from, uint64 to) private pure returns (uint64) {
        if (start == 0) return 0;
        uint64 end = start + CONTAINMENT_MAX;
        uint64 lo = start > from ? start : from;
        uint64 hi = end < to ? end : to;
        return hi > lo ? hi - lo : 0;
    }

    // =====================================================================
    // Committed outcomes. CHOSEN under `_authorise`, in advance. TRIGGERED by
    // the quorum (an exit) or by the backup itself (a recovery). Never chosen,
    // replaced or removed by either, and never triggered when nothing is chosen.
    // =====================================================================

    /**
     * @dev A commitment is an act of the credential, in the credential's nonce domain: the digest
     *      every credential act signs, checked against the WHOLE ACTIVE PROFILE. One helper for both
     *      commitments, so neither can be authorised more weakly than the other. It is a VIEW and
     *      does not consume the nonce, so the authority checker follows it to `_authorise` and each
     *      caller's own `_consume` is the first thing it writes.
     */
    function _requireCommitmentAuthorised(
        bytes32 action,
        bytes32 params,
        uint256 nonce,
        uint64 deadline,
        bytes calldata ecdsaSig,
        bytes calldata pqSig,
        bytes calldata pqKey
    ) internal view {
        _authorise(_digest(action, credentialGeneration, params, DOMAIN_CREDENTIAL, nonce, deadline), ecdsaSig, pqSig, pqKey);
    }

    /**
     * @notice Commit, replace or revoke one of the two exit destinations.
     *
     * @dev DESTINATION SELECTION, moved in time. Architecture section 22 D2 gives BIND to the
     *      quorum and the credential because "destination selection closes over everything". Here
     *      the selection is this act, under the whole active profile, and `bindMigration` is the
     *      quorum's TRIGGER for it. The quorum still signs the destination by name when it binds,
     *      so a commitment alone moves nothing.
     *
     *      A destination need not exist yet: a clone's address and code hash are fixed by its factory,
     *      its arguments and its genesis, so a successor may be committed before it is deployed.
     *      NOTHING ABOUT THE DESTINATION IS JUDGED HERE. `bindMigration` judges it when it is bound,
     *      as it always has: it must then have code, with the committed hash, and not be this vault.
     *      A commitment to a destination that can never pass that test admits nothing, and stays in
     *      the way of every other destination until the credential replaces it.
     *
     *      A ZERO VAULT REVOKES the slot. Revoking both leaves the vault with NO exit: nothing is
     *      bindable until one is committed again. A slot other than 0 or 1 is refused by the
     *      array's own bound. The two slots carry no priority, except that a destination whose
     *      binding lapsed yields its next turn to the other (`_exitAdmits`).
     *
     *      TO REPLACE A DESTINATION THAT MAY BE BOUND AT ANY MOMENT, STAND DOWN FIRST. Until a
     *      replacement is mined the destination it replaces can still be bound, and this act is
     *      refused while the vault is bound. `standDown` ends a live binding and shuts the trigger
     *      for `TRIGGER_COOLDOWN`, which is the time in which to replace.
     */
    function commitExit(
        uint256 slot,
        Destination calldata destination,
        uint256 nonce,
        uint64 deadline,
        bytes calldata ecdsaSig,
        bytes calldata pqSig,
        bytes calldata pqKey
    ) external {
        _requireNormal();
        _requireCommitmentAuthorised(
            ACTION_COMMIT_EXIT,
            keccak256(abi.encode(slot, destination.vault, destination.codeHash, destination.generation)),
            nonce,
            deadline,
            ecdsaSig,
            pqSig,
            pqKey
        );
        _consume(DOMAIN_CREDENTIAL, nonce, deadline);
        exitCommitments[slot] = destination.vault == address(0) ? bytes32(0) : _exitCommitmentOf(destination);
        emit ExitCommitted(slot, destination.vault, destination.codeHash, destination.generation);
    }

    function _exitCommitmentOf(Destination calldata destination) internal pure returns (bytes32) {
        return keccak256(abi.encode(destination.vault, destination.codeHash, destination.generation));
    }

    /**
     * @dev True when `destination` is one of the committed two and it is its turn.
     *
     *      CLOSED WHEN EMPTY. An empty slot is zero and no destination hashes to zero, so with nothing
     *      committed nothing is admitted.
     *
     *      THE LAPSED DESTINATION YIELDS. `migration.bound` outlives a lapse and is cleared when W
     *      withdraws a binding, so here it means "the last binding ran its whole window and nobody
     *      retired the vault toward it". If another destination is committed, that one is next. An
     *      adversary holding the quorum's keys therefore cannot bind the same useless destination at
     *      every lapse and keep the working one from ever having a turn. The lapsed destination is
     *      compared by its WHOLE identity, address, code hash and generation, so two commitments that
     *      share an address do not shut each other out.
     *
     *      IT YIELDS FOR ONE WINDOW, NOT FOR EVER. From its lapse the other destination has one whole
     *      binding lifetime in which only it can be bound. After that the lapsed one is bindable again.
     *      Without that end, a destination that worked would be shut out for good by a second
     *      commitment that can never be bound: a successor not yet deployed, or a hash its code does
     *      not have.
     */
    function _exitAdmits(Destination calldata destination) internal view returns (bool) {
        bytes32 primary = exitCommitments[0];
        bytes32 secondary = exitCommitments[1];
        bytes32 commitment = _exitCommitmentOf(destination);
        if (commitment != primary && commitment != secondary) return false;
        bytes32 other = commitment == primary ? secondary : primary;
        if (other == bytes32(0) || other == commitment) return true;
        return
            !(migration.bound &&
                block.timestamp < migration.boundAt + 2 * (BIND_DELAY + BIND_EXPIRY) &&
                migration.destinationVault == destination.vault &&
                migration.destinationVaultCodeHash == destination.codeHash &&
                migration.destinationGeneration == destination.generation);
    }

    /**
     * @notice Commit, replace or revoke the backup credential.
     *
     * @dev WHAT A BACKUP IS HERE. A whole credential of its own, ECDSA key and second factor, under
     *      a verifier named with it. It is the ONLY recovery this vault has: the backup starts a
     *      recovery to itself and completes it, and no guardian act stands in for either step. A
     *      vault with no backup committed has no recovery, and a holder who loses the credential
     *      and the backup has lost the vault unless a committed exit still works.
     *
     *      INDEPENDENCE IS THE HOLDER'S TO ESTABLISH, AND THE KERNEL CANNOT. A backup is only worth
     *      having if it does not fail with the credential: different keys, held elsewhere, under a
     *      verifier that does not share the credential's failure. The kernel sees an address. Two
     *      verifiers at two addresses can share an attestor, an implementation or an assumption,
     *      and fail on the same day. Nothing here checks that they do not, and nothing here
     *      requires the address to differ: a holder with one verifier it trusts is not pushed onto
     *      a second it trusts less.
     *
     *      POSSESSION IS ASKED FOR AT COMMITMENT, with both factors, through the verifier the backup
     *      would be installed with. The statement is `credentialPossessionDigest`, the one a
     *      rotation into this vault signs: "I hold this credential, for this vault". It names
     *      neither its purpose, nor the verifier, nor a time. So it shows that the keys signed for
     *      this vault ONCE, not that anybody holds them today, and the bytes published here would
     *      also serve a rotation to the same credential. No authority follows from that: both acts
     *      that accept the statement also take the credential's own authorization, and starting a
     *      recovery takes a different statement, fresh, in the backup's own nonce domain.
     *
     *      A ZERO SIGNER REVOKES. Nothing else in the argument is then judged or stored; the key
     *      hash and the verifier beside it are still part of what the credential signs.
     *
     *      NOTHING HERE IS READ AT EXECUTION, AND IT IS REFUSED WHILE A RECOVERY IS LIVE.
     *      `executeRecovery` completes the request the backup started, and the word that request
     *      was checked against cannot change under it.
     */
    function commitRecovery(
        CredentialChange calldata c,
        address verifier,
        uint256 nonce,
        uint64 deadline,
        bytes calldata ecdsaSig,
        bytes calldata pqSig,
        bytes calldata pqKey
    ) external {
        _requireNormal();
        // A LIVE RECOVERY IS WITHDRAWN FIRST, EXPLICITLY. Changing the backup under a pending request would leave
        // that request running toward a credential that is no longer the committed one. `standDown` ends it and
        // shuts the trigger; then the backup is replaced.
        if (_recoveryIsLive()) revert BadState();
        bytes32 commitment = _recoveryCommitmentOf(c.newSigner, c.newPqKeyHash, verifier);
        _requireCommitmentAuthorised(ACTION_COMMIT_RECOVERY, commitment, nonce, deadline, ecdsaSig, pqSig, pqKey);
        // Possession is asked for only once the credential has spoken, as a rotation asks for it: nobody else
        // can make this vault call a verifier of their choosing.
        _requireCommittableBackup(c, verifier);
        _consume(DOMAIN_CREDENTIAL, nonce, deadline);
        recoveryCommitment = c.newSigner == address(0) ? bytes32(0) : commitment;
        emit RecoveryCommitted(c.newSigner, c.newPqKeyHash, verifier);
    }

    function _recoveryCommitmentOf(address signer, bytes32 pqKeyHash, address verifier) internal pure returns (bytes32) {
        return keccak256(abi.encode(signer, pqKeyHash, verifier));
    }

    /// @dev A backup must be a proposal `initiateRecovery` would accept, signed for by its own keys as the
    ///      live floor would ask at execution. A revocation names no backup, so there is nothing to possess
    ///      and nothing to admit.
    function _requireCommittableBackup(CredentialChange calldata c, address verifier) internal view {
        if (c.newSigner == address(0)) return;
        if (verifier.code.length == 0) revert ZeroAddress();
        _requireAdmissibleVerifier(verifier);
        _requireIncomingPossession(
            credentialPossessionDigest(c.newSigner, c.newPqKeyHash),
            c.newSigner,
            c.newPqKeyHash,
            verifier,
            c
        );
    }

    // =====================================================================
    // K-12 / K-13 — migration. Binds the destination VAULT (never merely its
    // implementation), a disposition of FULL BALANCE (never an amount), and no
    // closed asset set.
    // =====================================================================

    function bindMigration(
        Destination calldata destination,
        QuorumProof calldata proof,
        uint256 nonce,
        uint64 deadline
    ) external {
        if (_effectiveState() == SafeState.RETIRED) revert BadState();
        // A LIVE binding cannot be replaced: not by a caller, and not by the principals who made it. A LAPSED one
        // blocks nothing, and binding again takes everything a first binding takes: this function's whole body, on a
        // migration nonce the lapsed binding already consumed, so nothing signed for it can be presented again.
        if (_bindingLive()) revert AlreadyBound();
        // W stood down. Until the cool-down ends no trigger is pulled, this one included.
        if (block.timestamp < triggersClosedUntil) revert TooEarly();
        if (destination.vault == address(0) || destination.codeHash == bytes32(0)) revert DestinationMismatch();
        // `I-MIGRATION-NONTRAP`. A binding is one-way and `egress` compares this same hash, so one the kernel can see
        // is wrong would never leave: every spend, recovery and rebind refused, and no exit. Architecture 13.5 re-checks
        // "at EXECUTION, not only at preparation"; these are the preparation half it presumes. An address with no code
        // passes a hash check once funded, and changes hash the moment something is deployed there. The vault itself
        // has the right hash, and its balance would never fall.
        if (destination.vault.code.length == 0 || destination.vault == address(this)) revert DestinationMismatch();
        if (destination.vault.codehash != destination.codeHash) revert DestinationMismatch();
        // COMMITTED EXITS. This trigger reaches a committed destination and no other, and with none committed it
        // reaches nothing. It is checked from the vault's own storage and consults no plane, so the TRIGGER stays
        // reachable with the verifier dead. The quorum, which is all this function asks for, can pick between
        // the committed destinations when both are due and can never name one. Where every committed
        // destination refuses the asset this trigger leads nowhere, and only the backup or W is left.
        if (!_exitAdmits(destination)) revert CommitmentMismatch();
        // A LIVE recovery blocks binding: migration must never front-run the
        // remedy (I-MIGRATION-SUBORDINATE-TO-RECOVERY). An EXPIRED request holds
        // no authority and blocks nothing — expiry requires no principal to act
        // (I-RECOVERY-TERMINATION), so no sweeper exists (SD-9b closed here).
        if (_recoveryIsLive()) revert NoRecovery();

        {
            bytes32 digest = _digest(
                ACTION_BIND_MIGRATION,
                guardianGeneration,
                // What the approval was given under (architecture 13.1 Phase 1, H-10): the guardian generation above,
                // and here the credential's, the plane and the safe state. A change to any of them voids the signatures.
                keccak256(abi.encode(destination.vault, destination.codeHash, destination.generation, credentialGeneration, policyEngine, _effectiveState())),
                DOMAIN_MIGRATION,
                nonce,
                deadline
            );
            // THE QUORUM ALONE. The lapse successor also took the credential's ECDSA key here, because there this
            // act SELECTED a destination (section 22 D2). Here it selects nothing, and the key added no closure:
            // the adversary this profile is about forges it with the rest. What it did add was a way to lose the
            // exit, since a holder without that key could not pull the trigger. W answers a binding it did not
            // want by standing down.
            _requireQuorum(digest, proof);
        }
        _consume(DOMAIN_MIGRATION, nonce, deadline);

        // Published BEFORE the binding is written, and as the EFFECTIVE state: the stored one may be a lapsed binding's
        // MIGRATION_ONLY or an expired containment's CONTAINED, and neither is the state this binding leaves.
        emit SafeStateChanged(_effectiveState(), SafeState.MIGRATION_ONLY);
        migration = MigrationBinding({
            destinationVault: destination.vault,
            destinationVaultCodeHash: destination.codeHash,
            destinationGeneration: destination.generation,
            boundAt: uint64(block.timestamp),
            bound: true
        });
        safeState = SafeState.MIGRATION_ONLY;
        emit MigrationBound(destination.vault, destination.codeHash, destination.generation);
    }

    /**
     * @notice Freeze authority, permanently. Terminal by AUTHORITY, never by activity
     *         (`I-TERMINALITY-IS-AUTHORITY`): from RETIRED, egress to the bound destination stays
     *         open forever (`I-EGRESS-RETRY-PERPETUAL`) and nothing else is ever possible again.
     *
     * @dev THE QUORUM AND THE CREDENTIAL'S WHOLE ACTIVE PROFILE, AFTER THE DELAY, AND NOBODY ELSE. On
     *      a floor that mandates the second factor that is a HIGHER bar than binding, which takes
     *      the quorum and the floor; the lapse successor asked for the binding's own conjunction
     *      (architecture section 22 D2: "Irreversible; needs the same bar as binding"; section 6:
     *      "no minor principal can force an irreversible terminal state"). The candidate's
     *      `retire()` was permissionless.
     *      Beside a lapse that would have been worse than redundant: a stranger could have called it
     *      on a binding whose destination the asset's issuer blocks, and made permanent the one veto
     *      the lapse exists to lift.
     *
     *      PERMANENCE IS A DECISION, SO IT IS NOT INFERRED FROM A MOVEMENT. An earlier draft of this
     *      successor retired the vault on the first observed movement of the admitted asset. Anyone
     *      holding one unit of that asset can cause such a movement, so the destination, or a
     *      stranger, could have made any binding on an empty vault permanent. A binding its makers do
     *      not retire therefore always lapses, whatever moved under it.
     *
     *      The signatures are over THIS binding: its destination, its code hash and its `boundAt`.
     *      `boundAt` is not known before the binding is mined, so a retirement cannot be signed in
     *      advance of the binding it retires, and one signed for a lapsed binding fits no later one.
     *      A destination whose code is no longer what was bound is refused here as it is at `egress`:
     *      the kernel does not make permanent a binding it can see cannot execute.
     *
     *      WHAT ITS SIGNERS CANNOT TAKE BACK. While a binding is live nothing its makers can do
     *      consumes the migration nonce or moves a generation, so a signed retirement stays
     *      presentable, by anyone who holds it, from the delay until its own `deadline` or the lapse,
     *      whichever comes first. ITS SIGNERS' ONLY REVOCATION IS THE DEADLINE; a verifier that stops
     *      answering, or whose own statement expires, also ends it. It shares the migration nonce
     *      domain with `bindMigration`: a retirement and a binding signed in advance for the same
     *      nonce exclude each other, and whichever is mined first voids the other.
     */
    function retire(
        QuorumProof calldata proof,
        uint256 nonce,
        uint64 deadline,
        bytes calldata ecdsaSig,
        bytes calldata pqSig,
        bytes calldata pqKey
    ) external {
        MigrationBinding memory b = migration;
        if (!_bindingLive()) revert NotBound();
        if (safeState == SafeState.RETIRED) revert BadState();
        if (block.timestamp < b.boundAt + BIND_DELAY) revert TooEarly();
        if (b.destinationVault.codehash != b.destinationVaultCodeHash) revert DestinationMismatch();

        {
            bytes32 digest = _digest(
                ACTION_RETIRE_MIGRATION,
                guardianGeneration,
                keccak256(abi.encode(b.destinationVault, b.destinationVaultCodeHash, b.boundAt, credentialGeneration)),
                DOMAIN_MIGRATION,
                nonce,
                deadline
            );
            // BOTH principals, and here the credential's WHOLE ACTIVE PROFILE. Retirement serves no exit: a vault
            // empties inside its window whether or not anyone retires it. It therefore has no reason to avoid the
            // plane, and it is the only way into the terminal state, so the floor alone is not enough for it.
            // With the verifier dead a vault cannot be retired: its binding lapses, its authority stays live, and
            // it keeps no perpetual egress.
            _requireQuorum(digest, proof);
            _authorise(digest, ecdsaSig, pqSig, pqKey);
        }
        _consume(DOMAIN_MIGRATION, nonce, deadline);

        safeState = SafeState.RETIRED;
        emit SafeStateChanged(SafeState.MIGRATION_ONLY, SafeState.RETIRED);
        emit Retired();
    }

    /**
     * @notice Move ONE asset class to the bound destination. PERMISSIONLESS,
     *         because it carries no discretion: the recipient comes from the
     *         binding and the disposition is the FULL BALANCE.
     *
     *         `asset == address(0)` means native value.
     *
     *         Entries are INDEPENDENT (`I-EGRESS-INDEPENDENCE`): this function
     *         moves exactly one asset and touches no other, so an unsolicited
     *         or hostile token can never veto a manifested one
     *         (`I-MIGRATION-NONTRAP` clause (a)). From RETIRED it NEVER closes
     *         (`I-EGRESS-RETRY-PERPETUAL`).
     *
     *         IT WRITES NO STATE, as on the candidate. A binding nobody retired is
     *         open to this function on `[boundAt + BIND_DELAY, boundAt + BIND_DELAY +
     *         BIND_EXPIRY)` and to nothing after it: once lapsed this function
     *         refuses, as it does for a vault that was never bound. What it moved
     *         stays moved, and what it could not move is the vault's again.
     */
    function egress(address asset) external {
        MigrationBinding memory b = migration;
        if (!_bindingLive()) revert NotBound();
        // `I-MIGRATION-SUBORDINATE-TO-RECOVERY`: for every coalition, completing a
        // migration takes at least as long as completing a recovery. The binding's
        // delay is enforced HERE, where the asset leaves, because that is the act it
        // has to delay. It buys time and visibility, and moves no cut. Clock-neutral:
        // `boundAt` is written by each binding once and read here.
        if (block.timestamp < b.boundAt + BIND_DELAY) revert TooEarly();
        // The destination's identity is re-checked AT EXECUTION, not merely at
        // binding, so a destination whose code changed is refused.
        if (b.destinationVault.codehash != b.destinationVaultCodeHash) revert DestinationMismatch();

        uint256 moved;
        if (asset == address(0)) {
            // The same rule as for a token: a destination's `receive` can hand the value straight back.
            uint256 before = address(this).balance;
            if (before != 0) {
                (bool ok, ) = payable(b.destinationVault).call{value: before}("");
                if (!ok) revert TransferFailed();
                uint256 remaining = address(this).balance;
                if (remaining >= before) revert TransferFailed();
                moved = before - remaining;
            }
        } else {
            // Settlement is judged on an OBSERVED balance decrease, never on
            // "the call did not revert" (`I-NO-FALSE-SETTLEMENT`).
            uint256 before = _balanceOf(asset);
            if (before != 0) {
                (bool ok, ) = asset.call(abi.encodeWithSelector(0xa9059cbb, b.destinationVault, before));
                if (!ok) revert TransferFailed();
                uint256 remaining = _balanceOf(asset);
                if (remaining >= before) revert TransferFailed();
                moved = before - remaining;
            }
        }
        emit Egressed(asset, b.destinationVault, moved);
    }

    /**
     * @dev `I-NO-FALSE-SETTLEMENT`: a balance is OBSERVED or the call is refused. A failed
     *      query must not read as zero, because a zero after the transfer is exactly what a
     *      full-balance movement looks like, so a token that moved nothing and then failed the
     *      query would settle. Refusing here also refuses a codeless or non-token address, whose
     *      query succeeds with no data, and a hostile unsolicited token's refusal stays confined
     *      to its own `egress` call (`I-EGRESS-INDEPENDENCE`).
     */
    function _balanceOf(address asset) internal view returns (uint256) {
        (bool ok, bytes memory data) = asset.staticcall(abi.encodeWithSelector(0x70a08231, address(this)));
        if (!ok || data.length < 32) revert TransferFailed();
        return abi.decode(data, (uint256));
    }
}

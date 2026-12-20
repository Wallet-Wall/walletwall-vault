// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/**
 * EXPERIMENTAL PROTOTYPE. NOT AUDITED. NOT PRODUCTION. NO DEPLOYMENT. NOT A KERNEL CANDIDATE. NOT ADMITTED.
 *
 * DELAYED RECOVERY UNDER A REAL POST-QUANTUM CHECK, WITH CLASSICAL CANCELLATION BOUNDED.
 *
 * The guardian closure beside this one recovers in a single call: a quorum takes the vault at once. That is kept
 * as the immediate baseline. Here recovery has two stages and a window between them, as in the kernels:
 *
 *   - `initiateRecovery`: THRESHOLD guardian seats, each with its ECDSA key AND its ML-DSA-65 key, over a message
 *     naming the incoming credential. Nothing changes hands. A request is recorded, executable after `recoveryDelay`
 *     and for `recoveryExpiry` after that.
 *   - `executeRecovery`: permissionless once matured, on the incoming credential's proof of possession with its
 *     ECDSA key AND its ML-DSA-65 key. This is the call in which the credential changes, and it verifies a
 *     post-quantum signature in that call.
 *
 * WHAT CAN REFUSE A PENDING RECOVERY, AND WHAT BOUNDS IT:
 *
 *   - `cancelRecovery`: the credential, ON ITS ECDSA SIGNATURE ALONE. This is CLASSICAL refusal authority, the
 *     kernels' bounded challenge. It is counted: at most `challengeLimit` times in an epoch, and an epoch ends only
 *     when a recovery EXECUTES, which takes post-quantum signatures. No classical act resets the count. So classical
 *     cancellation can cost a valid recovery at most `challengeLimit` requests, each at most `recoveryDelay +
 *     recoveryExpiry` long, and after that it cannot be cancelled classically at all.
 *   - `cancelRecoveryByQuorum`: the guardians withdraw their own request. On the kernels this is classical and
 *     counted against nothing. Here it takes THRESHOLD seats with BOTH factors each, so it is not classical refusal
 *     authority, and it neither spends nor refunds the credential's count.
 *
 * KEPT FROM THE KERNELS' RECOVERY: a live request is never overwritten, and an expired one blocks nothing; the
 * delay; the half-open execution window (`executableAt <= now < expiresAt`); possession proved at execution; the
 * challenge epoch, reset at execution and nowhere else; and that a request, once approved, SURVIVES a roster
 * replacement: the superseded roster loses every fresh authority, but cannot un-approve what it approved, so a
 * quorum cannot veto its own request by rotating, and neither can it by seating the request's incoming credential,
 * which a roster replacement refuses while the request is live.
 *
 * TIME: every deadline is INCLUSIVE (an act is accepted in the second of its deadline) and the execution window is
 * half-open (a request expires AT `expiresAt`). A SUPERSEDED credential or roster holds no authority; either can
 * be appointed again only as any party can, by the current quorum under the current generations and on its own
 * fresh proof of possession.
 *
 * THE THREE PARAMETERS ARE CONSTRUCTOR ARGUMENTS AND HAVE NO DEFAULT. `recoveryDelay`, `recoveryExpiry` and
 * `challengeLimit` are experimental inputs to this prototype. No value is proposed here for any network, and the
 * admitted cumulative bound of the requirement (section 2, row G2-PQ-REFUSAL-BOUND) is not selected by this code.
 *
 * NOT HERE: what a quorum may choose (the kernels' commitRecovery), a replacement verifier inside a recovery,
 * credential rotation, containment, any emergency escape.
 *
 * THE TRUST MODEL IS THE SPEND CLOSURE'S, UNCHANGED, and nothing here establishes it: the pinned third-party
 * verifier is unreviewed; nothing on chain checks that a published key is a well-formed expansion (PQR-9 stays
 * open, so "possession" is possession of a key the verifier accepts); genesis is unsigned; code identities are
 * 256-bit Keccak hashes. See README.md.
 */
contract VaultPqDelayedRecoveryClosurePrototype {
    bytes4 private constant VERIFY_WITH_CONTEXT = bytes4(keccak256("verify(bytes,bytes,bytes,bytes)"));

    uint256 public constant SEATS = 3;
    uint256 public constant THRESHOLD = 2;

    /// @notice ML-DSA context strings: one per act and role. A signature made under one is never good under another.
    bytes public constant CONTEXT_SPEND = "WalletWall/Gen2/recovery-closure/1/spend/ML-DSA-65/pure";
    bytes public constant CONTEXT_RECOVER = "WalletWall/Gen2/recovery-closure/1/recover/guardian/ML-DSA-65/pure";
    bytes public constant CONTEXT_RECOVER_POSSESSION =
        "WalletWall/Gen2/recovery-closure/1/recover/incoming-credential/ML-DSA-65/pure";
    bytes public constant CONTEXT_CANCEL_QUORUM =
        "WalletWall/Gen2/recovery-closure/1/cancel-recovery/guardian/ML-DSA-65/pure";
    bytes public constant CONTEXT_ROSTER = "WalletWall/Gen2/recovery-closure/1/roster/guardian/ML-DSA-65/pure";
    bytes public constant CONTEXT_ROSTER_POSSESSION =
        "WalletWall/Gen2/recovery-closure/1/roster/incoming-guardian/ML-DSA-65/pure";

    bytes32 public constant TYPE_SPEND = keccak256("WalletWall.Gen2.RecoveryClosure.Spend.v1");
    bytes32 public constant TYPE_RECOVER = keccak256("WalletWall.Gen2.RecoveryClosure.InitiateRecovery.v1");
    bytes32 public constant TYPE_RECOVER_POSSESSION =
        keccak256("WalletWall.Gen2.RecoveryClosure.ExecuteRecovery.IncomingPossession.v1");
    /// @dev The one message here that is signed with ECDSA alone.
    bytes32 public constant TYPE_CANCEL = keccak256("WalletWall.Gen2.RecoveryClosure.CancelRecovery.Classical.v1");
    bytes32 public constant TYPE_CANCEL_QUORUM = keccak256("WalletWall.Gen2.RecoveryClosure.CancelRecoveryByQuorum.v1");
    bytes32 public constant TYPE_ROSTER = keccak256("WalletWall.Gen2.RecoveryClosure.RotateGuardians.v1");
    bytes32 public constant TYPE_ROSTER_POSSESSION =
        keccak256("WalletWall.Gen2.RecoveryClosure.RotateGuardians.IncomingPossession.v1");

    bytes32 public constant ROLE_CREDENTIAL = keccak256("WalletWall.Gen2.Role.Credential");
    bytes32 public constant ROLE_GUARDIAN = keccak256("WalletWall.Gen2.Role.Guardian");
    bytes32 public constant ROLE_INCOMING_CREDENTIAL = keccak256("WalletWall.Gen2.Role.IncomingCredential");
    bytes32 public constant ROLE_INCOMING_GUARDIAN = keccak256("WalletWall.Gen2.Role.IncomingGuardian");

    bytes private constant ECDSA_LEG_TAG = "WalletWall/Gen2/recovery-closure/1/ECDSA-leg";
    uint256 private constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @notice One party's keys: a secp256k1 address and a published ML-DSA-65 key, named by handle and blob code.
    struct Principal {
        address ecdsaSigner;
        bytes20 pqKeyHandle0;
        bytes20 pqKeyHandle1;
        bytes32 pqKeyBlobHash0;
        bytes32 pqKeyBlobHash1;
    }

    /// @notice A recovery a quorum approved and nobody has executed yet.
    struct RecoveryRequest {
        Principal incoming;
        uint64 initiatedAt;
        uint64 executableAt;
        uint64 expiresAt;
        /// @dev The roster generation that approved it. Frozen: a later roster replacement does not rewrite it.
        uint64 boundGuardianGeneration;
        /// @dev The guardian nonce the approval consumed. It names the request in every later message about it.
        uint256 nonce;
        bool active;
    }

    address public immutable asset;
    address public immutable pqVerifier;
    bytes32 public immutable pqVerifierCodeHash;

    /// @notice EXPERIMENTAL PARAMETER, set at construction, no default. Seconds a request waits before it can execute.
    uint64 public immutable recoveryDelay;
    /// @notice EXPERIMENTAL PARAMETER, set at construction, no default. Seconds a matured request stays executable.
    uint64 public immutable recoveryExpiry;
    /// @notice EXPERIMENTAL PARAMETER, set at construction, no default. Classical cancellations allowed in one epoch.
    uint32 public immutable challengeLimit;

    Principal public credential;
    Principal[3] public guardians;
    /// @notice Advances on every executed recovery. Every message names it.
    uint64 public credentialGeneration;
    /// @notice Advances on every roster replacement. Every message names it.
    uint64 public guardianGeneration;
    uint256 public spendNonce;
    /// @notice One nonce domain for every guardian act: a quorum's approval is spent by whichever act uses it.
    uint256 public guardianNonce;
    /// @notice The credential's refusal domain, apart from its spending. It only ever rises: an executed recovery
    ///         returns the count and the seconds to zero and leaves this where it was.
    uint256 public cancelNonce;

    RecoveryRequest public recovery;
    /// @notice Classical cancellations used in this epoch. Returns to zero when a recovery executes, and only then.
    uint32 public challengesUsed;
    /// @notice Seconds of pending recovery that classical cancellation has discarded in this epoch: for each
    ///         cancelled request, the time from its initiation to its cancellation, any time after maturity included.
    uint64 public classicalCancellationSecondsUsed;

    event Spent(address indexed to, uint256 amount, uint256 nonce);
    event RecoveryInitiated(uint256 indexed requestNonce, address indexed ecdsaSigner, uint64 executableAt, uint64 expiresAt);
    event RecoveryCancelledClassically(uint256 indexed requestNonce, uint32 challengesUsed, uint64 secondsUsed);
    event RecoveryCancelledByQuorum(uint256 indexed requestNonce);
    event RecoveryExecuted(uint64 indexed credentialGeneration, address indexed ecdsaSigner, uint256 requestNonce);
    event GuardiansRotated(uint64 indexed guardianGeneration, uint256 nonce);

    error ZeroAddress();
    error NoCode();
    error BadHandle();
    error BadParameter();
    error Expired();
    error BadNonce();
    error BadSeats();
    error PrincipalReused();
    error SameCredential();
    error BadSignature();
    error PqRejected();
    error BadGuardianSignature(uint256 seat);
    error GuardianPqRejected(uint256 seat);
    error BadIncomingSignature(uint256 seat);
    error IncomingPqRejected(uint256 seat);
    error IdentityChanged();
    error RecoveryLive();
    error NoRecovery();
    error TooEarly();
    error RecoveryExpired();
    error ChallengeExhausted();
    error TransferFailed();

    constructor(
        address asset_,
        address pqVerifier_,
        address ecdsaSigner_,
        bytes memory pqKeyHandle_,
        address[3] memory guardianSigners_,
        bytes[3] memory guardianHandles_,
        uint64 recoveryDelay_,
        uint64 recoveryExpiry_,
        uint32 challengeLimit_
    ) {
        if (asset_ == address(0) || pqVerifier_ == address(0)) revert ZeroAddress();
        if (asset_.code.length == 0 || pqVerifier_.code.length == 0) revert NoCode();
        // A recovery with no delay is the guardian closure, and one with no window can never execute. A limit of
        // zero is allowed: it means no classical cancellation at all.
        if (recoveryDelay_ == 0 || recoveryExpiry_ == 0) revert BadParameter();
        asset = asset_;
        pqVerifier = pqVerifier_;
        pqVerifierCodeHash = pqVerifier_.codehash;
        recoveryDelay = recoveryDelay_;
        recoveryExpiry = recoveryExpiry_;
        challengeLimit = challengeLimit_;
        Principal memory first = _principalOf(ecdsaSigner_, pqKeyHandle_);
        Principal[3] memory roster = _rosterOf(guardianSigners_, guardianHandles_, first);
        credential = first;
        for (uint256 i = 0; i < SEATS; ++i) guardians[i] = roster[i];
    }

    // ------------------------------------------------------------------------------------------------------
    // Reading principals from the chain
    // ------------------------------------------------------------------------------------------------------

    /// @dev Reads a party's key identity from the chain: the handle's two blobs must exist, and are named by code.
    function _principalOf(address ecdsaSigner_, bytes memory handle) private view returns (Principal memory p) {
        if (ecdsaSigner_ == address(0)) revert ZeroAddress();
        if (handle.length != 40) revert BadHandle();
        bytes20 h0;
        bytes20 h1;
        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            h0 := mload(add(handle, 32))
            h1 := mload(add(handle, 52))
        }
        if (address(h0).code.length == 0 || address(h1).code.length == 0) revert NoCode();
        p = Principal(ecdsaSigner_, h0, h1, address(h0).codehash, address(h1).codehash);
    }

    /// @dev Two parties share a key when either factor is the same: one holder must not sit in two places.
    function _shareAKey(Principal memory a, Principal memory b) private pure returns (bool) {
        return
            a.ecdsaSigner == b.ecdsaSigner ||
            (a.pqKeyHandle0 == b.pqKeyHandle0 && a.pqKeyHandle1 == b.pqKeyHandle1) ||
            (a.pqKeyBlobHash0 == b.pqKeyBlobHash0 && a.pqKeyBlobHash1 == b.pqKeyBlobHash1);
    }

    /// @dev A roster: every seat read from the chain, no key in two seats, and none of them the credential's.
    function _rosterOf(
        address[3] memory signers,
        bytes[3] memory handles,
        Principal memory credential_
    ) private view returns (Principal[3] memory roster) {
        for (uint256 i = 0; i < SEATS; ++i) {
            roster[i] = _principalOf(signers[i], handles[i]);
            if (_shareAKey(roster[i], credential_)) revert PrincipalReused();
            for (uint256 j = 0; j < i; ++j) if (_shareAKey(roster[i], roster[j])) revert PrincipalReused();
        }
    }

    function _encode(Principal memory p) private pure returns (bytes memory) {
        return abi.encodePacked(p.ecdsaSigner, p.pqKeyHandle0, p.pqKeyHandle1, p.pqKeyBlobHash0, p.pqKeyBlobHash1);
    }

    function _encodeRoster(Principal[3] memory roster) private pure returns (bytes memory) {
        return bytes.concat(_encode(roster[0]), _encode(roster[1]), _encode(roster[2]));
    }

    /// @notice The principal a signer and a handle name right now, as the guardian acts read it.
    function principalOf(address ecdsaSigner_, bytes calldata handle) external view returns (Principal memory) {
        return _principalOf(ecdsaSigner_, handle);
    }

    /// @notice The roster in place.
    function guardianRoster() external view returns (Principal[3] memory) {
        return guardians;
    }

    /// @notice True while a request is active and its window has not closed. Expiry needs no transaction.
    function recoveryIsLive() public view returns (bool) {
        return recovery.active && block.timestamp < recovery.expiresAt;
    }

    /**
     * @notice The most pending-recovery time that classical cancellation can discard in one epoch, in seconds: each
     *         of `challengeLimit` cancellations ends a request that is at most `recoveryDelay + recoveryExpiry` old.
     *         AN UPPER BOUND, not an attainable figure: a request is live only before `expiresAt`, so the most one
     *         cancellation can account is one second less. Derived from the experimental parameters. It is not the
     *         requirement's admitted bound.
     */
    function classicalCancellationSecondsBound() public view returns (uint256) {
        return uint256(challengeLimit) * (uint256(recoveryDelay) + uint256(recoveryExpiry));
    }

    // ------------------------------------------------------------------------------------------------------
    // The messages. The verifier is handed each one whole.
    // ------------------------------------------------------------------------------------------------------

    /**
     * @dev The head of every message, 340 bytes: operation, role, chain, this contract and its code, the verifier and
     *      its code, the credential generation, a guardian generation, and the party that signs.
     */
    function _headAt(
        bytes32 messageType,
        bytes32 role,
        Principal memory signer_,
        uint64 guardianGeneration_
    ) private view returns (bytes memory) {
        return
            bytes.concat(
                abi.encodePacked(messageType, role, block.chainid, address(this), address(this).codehash),
                abi.encodePacked(pqVerifier, pqVerifierCodeHash, credentialGeneration, guardianGeneration_),
                _encode(signer_)
            );
    }

    function _head(bytes32 messageType, bytes32 role, Principal memory signer_) private view returns (bytes memory) {
        return _headAt(messageType, role, signer_, guardianGeneration);
    }

    /// @notice The complete authorization message for a spend.
    function spendMessage(
        address to,
        uint256 amount,
        uint256 nonce,
        uint64 deadline
    ) public view returns (bytes memory) {
        return
            bytes.concat(
                _head(TYPE_SPEND, ROLE_CREDENTIAL, credential),
                abi.encodePacked(asset, to, amount, nonce, deadline)
            );
    }

    /// @notice What the guardian in `seat` signs to approve the initiation of a recovery to `incoming`.
    function recoveryApprovalMessage(
        uint256 seat,
        Principal memory incoming,
        uint256 nonce,
        uint64 deadline
    ) public view returns (bytes memory) {
        return
            bytes.concat(
                _head(TYPE_RECOVER, ROLE_GUARDIAN, guardians[seat]),
                abi.encodePacked(uint8(seat)),
                _encode(credential),
                _encode(incoming),
                abi.encodePacked(nonce, deadline, recoveryDelay, recoveryExpiry)
            );
    }

    /**
     * @notice What the INCOMING credential signs to execute the recorded request. It names the request by its nonce
     *         and its window, and the roster generation that APPROVED it, not the one sitting now.
     */
    function recoveryPossessionMessage() public view returns (bytes memory) {
        RecoveryRequest memory r = recovery;
        return
            bytes.concat(
                _headAt(TYPE_RECOVER_POSSESSION, ROLE_INCOMING_CREDENTIAL, r.incoming, r.boundGuardianGeneration),
                _encode(credential),
                abi.encodePacked(r.nonce, r.executableAt, r.expiresAt)
            );
    }

    /// @notice What the credential signs, WITH ITS ECDSA KEY ONLY, to cancel the recorded request.
    function classicalCancelMessage(uint256 nonce, uint64 deadline) public view returns (bytes memory) {
        return
            bytes.concat(
                _head(TYPE_CANCEL, ROLE_CREDENTIAL, credential),
                abi.encodePacked(recovery.nonce, nonce, deadline)
            );
    }

    /// @notice What the guardian in `seat` signs, with both factors, to withdraw the recorded request.
    function quorumCancelMessage(uint256 seat, uint256 nonce, uint64 deadline) public view returns (bytes memory) {
        return
            bytes.concat(
                _head(TYPE_CANCEL_QUORUM, ROLE_GUARDIAN, guardians[seat]),
                abi.encodePacked(uint8(seat), recovery.nonce, nonce, deadline)
            );
    }

    /// @notice What the guardian in `seat` of the CURRENT roster signs to approve the whole `incoming` roster.
    function rosterApprovalMessage(
        uint256 seat,
        Principal[3] memory incoming,
        uint256 nonce,
        uint64 deadline
    ) public view returns (bytes memory) {
        return
            bytes.concat(
                _head(TYPE_ROSTER, ROLE_GUARDIAN, guardians[seat]),
                abi.encodePacked(uint8(seat)),
                _encodeRoster(incoming),
                abi.encodePacked(nonce, deadline)
            );
    }

    /// @notice What the guardian taking `seat` of the INCOMING roster signs to prove possession.
    function rosterPossessionMessage(
        uint256 seat,
        Principal[3] memory incoming,
        uint256 nonce,
        uint64 deadline
    ) public view returns (bytes memory) {
        return
            bytes.concat(
                _head(TYPE_ROSTER_POSSESSION, ROLE_INCOMING_GUARDIAN, incoming[seat]),
                abi.encodePacked(uint8(seat)),
                _encodeRoster(incoming),
                abi.encodePacked(nonce, deadline)
            );
    }

    function ecdsaLegDigest(bytes memory message) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(ECDSA_LEG_TAG, message));
    }

    // ------------------------------------------------------------------------------------------------------
    // Spending. Unchanged by a pending recovery: the credential keeps the vault until a recovery executes.
    // ------------------------------------------------------------------------------------------------------

    function spend(
        address to,
        uint256 amount,
        uint256 nonce,
        uint64 deadline,
        bytes calldata ecdsaSig,
        bytes calldata pqSig
    ) external {
        if (block.timestamp > deadline) revert Expired();
        if (nonce != spendNonce) revert BadNonce();
        if (to == address(0)) revert ZeroAddress();

        Principal memory c = credential;
        bytes memory message = spendMessage(to, amount, nonce, deadline);
        if (!_ecdsaBy(c.ecdsaSigner, ecdsaLegDigest(message), ecdsaSig)) revert BadSignature();
        if (!_pqBy(c, message, pqSig, CONTEXT_SPEND)) revert PqRejected();

        spendNonce = nonce + 1;

        uint256 beforeBalance = _balance();
        // solhint-disable-next-line avoid-low-level-calls
        (bool sent, bytes memory answer) = asset.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
        if (!sent || (answer.length != 0 && (answer.length != 32 || uint256(bytes32(answer)) != 1)))
            revert TransferFailed();
        if (beforeBalance - _balance() != amount) revert TransferFailed();
        emit Spent(to, amount, nonce);
    }

    // ------------------------------------------------------------------------------------------------------
    // Recovery, in two stages
    // ------------------------------------------------------------------------------------------------------

    /**
     * @notice Stage one. A guardian quorum records a recovery to `newEcdsaSigner` and `newPqKeyHandle`. Nothing
     *         changes hands: the request becomes executable after `recoveryDelay`.
     * @param seats The approving seats, strictly increasing: THRESHOLD different seats, never one seat twice.
     * @param sigs For each approving seat its ECDSA then its ML-DSA-65 signature.
     */
    function initiateRecovery(
        address newEcdsaSigner,
        bytes calldata newPqKeyHandle,
        uint256 nonce,
        uint64 deadline,
        uint8[2] calldata seats,
        bytes[4] calldata sigs
    ) external {
        if (block.timestamp > deadline) revert Expired();
        // A live request is never overwritten, and the refusal burns no nonce. An expired one blocks nothing.
        if (recoveryIsLive()) revert RecoveryLive();
        if (nonce != guardianNonce) revert BadNonce();
        _requireDistinctSeats(seats);

        Principal memory incoming = _principalOf(newEcdsaSigner, newPqKeyHandle);
        if (_shareAKey(incoming, credential)) revert SameCredential();
        for (uint256 i = 0; i < SEATS; ++i) if (_shareAKey(incoming, guardians[i])) revert PrincipalReused();

        for (uint256 i = 0; i < THRESHOLD; ++i) {
            _requireGuardian(
                seats[i],
                recoveryApprovalMessage(seats[i], incoming, nonce, deadline),
                sigs[2 * i],
                sigs[2 * i + 1],
                CONTEXT_RECOVER
            );
        }

        uint64 nowTime = uint64(block.timestamp);
        recovery = RecoveryRequest({
            incoming: incoming,
            initiatedAt: nowTime,
            executableAt: nowTime + recoveryDelay,
            expiresAt: nowTime + recoveryDelay + recoveryExpiry,
            boundGuardianGeneration: guardianGeneration,
            nonce: nonce,
            active: true
        });
        guardianNonce = nonce + 1;
        emit RecoveryInitiated(nonce, incoming.ecdsaSigner, recovery.executableAt, recovery.expiresAt);
    }

    /**
     * @notice Stage two. Permissionless once matured, on the incoming credential's proof of possession with both
     *         of its factors. The only function that replaces the credential.
     * @dev No re-check of the roster generation, deliberately, as on the kernels: an approved request is not
     *      re-validated against the roster sitting now. Maturity, the half-open window, the active flag and the
     *      possession proof each still refuse on their own.
     */
    function executeRecovery(bytes calldata ecdsaSig, bytes calldata pqSig) external {
        RecoveryRequest memory r = recovery;
        if (!r.active) revert NoRecovery();
        if (block.timestamp < r.executableAt) revert TooEarly();
        if (block.timestamp >= r.expiresAt) revert RecoveryExpired();
        // The incoming credential is nobody's seat: initiation refuses one that is, and while the request is live
        // rotateGuardians refuses a roster that would seat it. So there is nothing about the roster to re-check here.

        _requireIncoming(0, r.incoming, recoveryPossessionMessage(), ecdsaSig, pqSig, CONTEXT_RECOVER_POSSESSION);

        // THE EPOCH'S ONE RESET. The credential this replaces could not authorise the transition, so the count it
        // spent belongs to a finished epoch. Nothing classical reaches these three lines.
        delete recovery;
        challengesUsed = 0;
        classicalCancellationSecondsUsed = 0;

        credential = r.incoming;
        credentialGeneration += 1;
        emit RecoveryExecuted(credentialGeneration, r.incoming.ecdsaSigner, r.nonce);
    }

    /**
     * @notice CLASSICAL REFUSAL. The credential cancels the live request on its ECDSA signature alone, at most
     *         `challengeLimit` times in an epoch. It moves nothing and changes no authority.
     */
    function cancelRecovery(uint256 nonce, uint64 deadline, bytes calldata ecdsaSig) external {
        if (block.timestamp > deadline) revert Expired();
        if (!recoveryIsLive()) revert NoRecovery();
        if (challengesUsed >= challengeLimit) revert ChallengeExhausted();
        if (nonce != cancelNonce) revert BadNonce();
        bytes32 digest = ecdsaLegDigest(classicalCancelMessage(nonce, deadline));
        if (!_ecdsaBy(credential.ecdsaSigner, digest, ecdsaSig)) revert BadSignature();

        cancelNonce = nonce + 1;
        challengesUsed += 1;
        classicalCancellationSecondsUsed += uint64(block.timestamp) - recovery.initiatedAt;
        recovery.active = false;
        emit RecoveryCancelledClassically(recovery.nonce, challengesUsed, classicalCancellationSecondsUsed);
    }

    /**
     * @notice The guardians withdraw the live request: THRESHOLD seats of the CURRENT roster, each with both
     *         factors. Not classical, so not counted, and it neither spends nor refunds the credential's count.
     */
    function cancelRecoveryByQuorum(
        uint256 nonce,
        uint64 deadline,
        uint8[2] calldata seats,
        bytes[4] calldata sigs
    ) external {
        if (block.timestamp > deadline) revert Expired();
        if (!recoveryIsLive()) revert NoRecovery();
        if (nonce != guardianNonce) revert BadNonce();
        _requireDistinctSeats(seats);
        for (uint256 i = 0; i < THRESHOLD; ++i) {
            _requireGuardian(
                seats[i],
                quorumCancelMessage(seats[i], nonce, deadline),
                sigs[2 * i],
                sigs[2 * i + 1],
                CONTEXT_CANCEL_QUORUM
            );
        }
        guardianNonce = nonce + 1;
        recovery.active = false;
        emit RecoveryCancelledByQuorum(recovery.nonce);
    }

    // ------------------------------------------------------------------------------------------------------
    // Roster replacement, as in the guardian closure. It does not clear a request the old roster approved.
    // ------------------------------------------------------------------------------------------------------

    /**
     * @notice Replaces the whole guardian roster. The only function that does.
     * @param seats The approving seats of the CURRENT roster, strictly increasing.
     * @param sigs For each approving seat its ECDSA then its ML-DSA-65 signature (4), then for each incoming seat
     *             in order its ECDSA then its ML-DSA-65 signature (6).
     */
    function rotateGuardians(
        address[3] calldata newSigners,
        bytes[3] calldata newHandles,
        uint256 nonce,
        uint64 deadline,
        uint8[2] calldata seats,
        bytes[10] calldata sigs
    ) external {
        if (block.timestamp > deadline) revert Expired();
        if (nonce != guardianNonce) revert BadNonce();
        _requireDistinctSeats(seats);

        Principal[3] memory incoming = _rosterOf(newSigners, newHandles, credential);
        // A roster change must not be able to make a pending recovery unexecutable: that would be a veto by
        // rotation. So no seat may share a key with the incoming credential of a LIVE request. Once the request is
        // cancelled or has expired, that credential is free to take a seat.
        if (recoveryIsLive()) {
            for (uint256 i = 0; i < SEATS; ++i) if (_shareAKey(incoming[i], recovery.incoming)) revert PrincipalReused();
        }

        for (uint256 i = 0; i < THRESHOLD; ++i) {
            _requireGuardian(
                seats[i],
                rosterApprovalMessage(seats[i], incoming, nonce, deadline),
                sigs[2 * i],
                sigs[2 * i + 1],
                CONTEXT_ROSTER
            );
        }
        for (uint256 i = 0; i < SEATS; ++i) {
            _requireIncoming(
                i,
                incoming[i],
                rosterPossessionMessage(i, incoming, nonce, deadline),
                sigs[4 + 2 * i],
                sigs[5 + 2 * i],
                CONTEXT_ROSTER_POSSESSION
            );
        }

        for (uint256 i = 0; i < SEATS; ++i) guardians[i] = incoming[i];
        guardianGeneration += 1;
        guardianNonce = nonce + 1;
        emit GuardiansRotated(guardianGeneration, nonce);
    }

    // ------------------------------------------------------------------------------------------------------
    // The checks
    // ------------------------------------------------------------------------------------------------------

    function _requireDistinctSeats(uint8[2] calldata seats) private pure {
        if (seats[0] >= seats[1] || seats[1] >= SEATS) revert BadSeats();
    }

    function _requireGuardian(
        uint256 seat,
        bytes memory message,
        bytes calldata ecdsaSig,
        bytes calldata pqSig,
        bytes memory context
    ) private view {
        Principal memory g = guardians[seat];
        if (!_ecdsaBy(g.ecdsaSigner, ecdsaLegDigest(message), ecdsaSig)) revert BadGuardianSignature(seat);
        if (!_pqBy(g, message, pqSig, context)) revert GuardianPqRejected(seat);
    }

    function _requireIncoming(
        uint256 seat,
        Principal memory incoming,
        bytes memory message,
        bytes calldata ecdsaSig,
        bytes calldata pqSig,
        bytes memory context
    ) private view {
        if (!_ecdsaBy(incoming.ecdsaSigner, ecdsaLegDigest(message), ecdsaSig)) revert BadIncomingSignature(seat);
        if (!_pqBy(incoming, message, pqSig, context)) revert IncomingPqRejected(seat);
    }

    /// @dev The post-quantum leg. Anything but the pinned verifier, over unchanged key blobs, answering `true`, refuses.
    function _pqBy(
        Principal memory p,
        bytes memory message,
        bytes calldata pqSig,
        bytes memory context
    ) private view returns (bool) {
        if (
            pqVerifier.codehash != pqVerifierCodeHash ||
            address(p.pqKeyHandle0).codehash != p.pqKeyBlobHash0 ||
            address(p.pqKeyHandle1).codehash != p.pqKeyBlobHash1
        ) revert IdentityChanged();
        (bool ok, bytes memory ret) = pqVerifier.staticcall(
            abi.encodeWithSelector(
                VERIFY_WITH_CONTEXT,
                abi.encodePacked(p.pqKeyHandle0, p.pqKeyHandle1),
                message,
                pqSig,
                context
            )
        );
        return ok && ret.length == 32 && uint256(bytes32(ret)) == 1;
    }

    function _ecdsaBy(address signer_, bytes32 digest, bytes calldata sig) private pure returns (bool) {
        if (sig.length != 65) return false;
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if (uint256(s) > SECP256K1_HALF_N || (v != 27 && v != 28)) return false;
        address recovered = ecrecover(digest, v, r, s);
        return recovered != address(0) && recovered == signer_;
    }

    function _balance() private view returns (uint256 balance) {
        (bool ok, bytes memory ret) = asset.staticcall(abi.encodeWithSelector(0x70a08231, address(this)));
        if (!ok || ret.length != 32) revert TransferFailed();
        balance = uint256(bytes32(ret));
    }
}

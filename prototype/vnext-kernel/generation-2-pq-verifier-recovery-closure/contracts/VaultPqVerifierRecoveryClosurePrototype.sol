// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/**
 * EXPERIMENTAL PROTOTYPE. NOT AUDITED. NOT PRODUCTION. NO DEPLOYMENT. NOT A KERNEL CANDIDATE. NOT ADMITTED.
 *
 * VERIFIER-INDEPENDENT RECOVERY: DELAYED RECOVERY THAT CAN REPLACE AN UNAVAILABLE VERIFIER.
 *
 * The delayed-recovery closure beside this one recovers the credential under a verifier that works. The verifier
 * closure replaces a verifier that works. Neither helps a vault whose verifier has stopped answering: it cannot
 * spend, cannot recover and cannot replace. This closure is the delayed recovery with one more way in,
 * `initiateVerifierRecovery`, which installs a new credential AND a new verifier in one executed recovery.
 *
 * WHO CHECKS THE GUARDIANS WHEN THE VERIFIER IS DEAD? Only the INCOMING verifier can. So the incoming verifier
 * validates its own installation. That is the trust this path introduces, and it is narrowed in three ways, each
 * read from the chain and none from a signature:
 *
 *   1. ELIGIBILITY IS INDEPENDENT OF THE SIGNERS. The incoming verifier's runtime code hash must be one of two
 *      fixed at this vault's birth, checked before any signature is looked at. A replaced verifier is retired.
 *   2. THE PATH OPENS ONLY WHEN THE VERIFIER IN PLACE FAILS ITS KNOWN ANSWER. A signature committed at birth, over
 *      a fixed message by a fixed key, is put to the current verifier. If it still answers true, the call is
 *      refused: a working verifier cannot be replaced by this path, so a weaker eligible verifier cannot be swapped
 *      in under a healthy one. The probe is given a fixed amount of gas, and the call is refused if it could not
 *      have been given that much, so a caller cannot make a live verifier look dead by starving it.
 *   3. THE INCOMING VERIFIER MUST PASS TWO KNOWN ANSWERS. It must answer true to the committed signature and must
 *      NOT answer true to that signature with one bit changed. Code that accepts everything fails the second.
 *
 * WHAT IS LEFT, STATED: an eligible verifier that passes both known answers and is wrong elsewhere validates its
 * own installation. Two known answers are a sanity check, not a proof of correctness. The suite carries that out.
 *
 * EVERYTHING ELSE IS THE DELAYED RECOVERY'S, KEPT: two guardian seats with ECDSA AND ML-DSA-65 each; a request that
 * changes nobody's authority and waits `recoveryDelay`; a half-open execution window; execution on the incoming
 * credential's proof of possession with both factors; the credential's classical cancellation, counted, reset only
 * inside `executeRecovery`; the guardians' own cancellation with both factors. The credential and the verifier are
 * installed in the same call, or neither is.
 *
 * Published keys keep their handles across a replacement: a handle names blobs, and a deployment of the same
 * verifier code reads them wherever they were published.
 *
 * NOT HERE: roster replacement and credential rotation (their own closures); a way out when NO eligible verifier
 * works; any emergency escape (section 6a). THE TRUST MODEL IS THE SPEND CLOSURE'S, UNCHANGED: every eligible
 * verifier is unreviewed; key expansion is unchecked (PQR-9); genesis, which names the eligible set and the known
 * answer, is unsigned; code identities are 256-bit Keccak hashes. Every number is an experimental constructor
 * argument. See README.md.
 */
contract VaultPqVerifierRecoveryClosurePrototype {
    bytes4 private constant VERIFY_WITH_CONTEXT = bytes4(keccak256("verify(bytes,bytes,bytes,bytes)"));

    uint256 public constant SEATS = 3;
    uint256 public constant THRESHOLD = 2;

    /// @notice ML-DSA context strings: one per act and role. A signature made under one is never good under another.
    bytes public constant CONTEXT_SPEND = "WalletWall/Gen2/verifier-recovery-closure/1/spend/ML-DSA-65/pure";
    bytes public constant CONTEXT_RECOVER =
        "WalletWall/Gen2/verifier-recovery-closure/1/recover/guardian/ML-DSA-65/pure";
    bytes public constant CONTEXT_VERIFIER_RECOVER =
        "WalletWall/Gen2/verifier-recovery-closure/1/recover-with-verifier/guardian/ML-DSA-65/pure";
    bytes public constant CONTEXT_RECOVER_POSSESSION =
        "WalletWall/Gen2/verifier-recovery-closure/1/recover/incoming-credential/ML-DSA-65/pure";
    bytes public constant CONTEXT_CANCEL_QUORUM =
        "WalletWall/Gen2/verifier-recovery-closure/1/cancel-recovery/guardian/ML-DSA-65/pure";
    bytes public constant CONTEXT_KNOWN_ANSWER =
        "WalletWall/Gen2/verifier-recovery-closure/1/known-answer/ML-DSA-65/pure";

    /// @notice What the known-answer signature is over. It authorizes nothing and names no vault.
    bytes public constant KNOWN_ANSWER_MESSAGE = "WalletWall/Gen2/verifier-recovery-closure/1/known-answer/message";

    bytes32 public constant TYPE_SPEND = keccak256("WalletWall.Gen2.VerifierRecoveryClosure.Spend.v1");
    bytes32 public constant TYPE_RECOVER = keccak256("WalletWall.Gen2.VerifierRecoveryClosure.InitiateRecovery.v1");
    bytes32 public constant TYPE_VERIFIER_RECOVER =
        keccak256("WalletWall.Gen2.VerifierRecoveryClosure.InitiateVerifierRecovery.v1");
    bytes32 public constant TYPE_RECOVER_POSSESSION =
        keccak256("WalletWall.Gen2.VerifierRecoveryClosure.ExecuteRecovery.IncomingPossession.v1");
    /// @dev The one message here that is signed with ECDSA alone.
    bytes32 public constant TYPE_CANCEL =
        keccak256("WalletWall.Gen2.VerifierRecoveryClosure.CancelRecovery.Classical.v1");
    bytes32 public constant TYPE_CANCEL_QUORUM =
        keccak256("WalletWall.Gen2.VerifierRecoveryClosure.CancelRecoveryByQuorum.v1");

    bytes32 public constant ROLE_CREDENTIAL = keccak256("WalletWall.Gen2.Role.Credential");
    bytes32 public constant ROLE_GUARDIAN = keccak256("WalletWall.Gen2.Role.Guardian");
    bytes32 public constant ROLE_INCOMING_CREDENTIAL = keccak256("WalletWall.Gen2.Role.IncomingCredential");

    bytes private constant ECDSA_LEG_TAG = "WalletWall/Gen2/verifier-recovery-closure/1/ECDSA-leg";
    uint256 private constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @notice One party's keys: a secp256k1 address and a published ML-DSA-65 key, named by handle and blob code.
    struct Principal {
        address ecdsaSigner;
        bytes20 pqKeyHandle0;
        bytes20 pqKeyHandle1;
        bytes32 pqKeyBlobHash0;
        bytes32 pqKeyBlobHash1;
    }

    /// @dev A verifier to ask, by address and the code hash it must still have, and the context to ask it under.
    struct Via {
        address verifier;
        bytes32 codeHash;
        bytes context;
    }

    /// @notice A recovery a quorum approved and nobody has executed yet.
    struct RecoveryRequest {
        Principal incoming;
        /// @dev The verifier that checks possession at execution and is in place after it.
        address verifier;
        bytes32 verifierCodeHash;
        /// @dev True when executing this request replaces the verifier.
        bool replacesVerifier;
        uint64 initiatedAt;
        uint64 executableAt;
        uint64 expiresAt;
        /// @dev The guardian nonce the approval consumed. It names the request in every later message about it.
        uint256 nonce;
        bool active;
    }

    address public immutable asset;
    /// @notice The eligible verifier implementations, by runtime code hash. Fixed at birth; nothing writes them.
    bytes32 public immutable eligibleVerifierCodeHash0;
    /// @notice A second eligible implementation, or zero for none.
    bytes32 public immutable eligibleVerifierCodeHash1;

    /// @notice The known-answer key, by handle and blob code, and the hash of the one signature that is the answer.
    bytes20 public immutable knownAnswerHandle0;
    bytes20 public immutable knownAnswerHandle1;
    bytes32 public immutable knownAnswerBlobHash0;
    bytes32 public immutable knownAnswerBlobHash1;
    bytes32 public immutable knownAnswerCommitment;

    /// @notice EXPERIMENTAL PARAMETERS, set at construction, no default.
    uint64 public immutable recoveryDelay;
    uint64 public immutable recoveryExpiry;
    uint32 public immutable challengeLimit;
    /// @notice EXPERIMENTAL PARAMETER. Gas given to the probe of the verifier in place. More than one verification
    ///         costs, or a working verifier would look unavailable.
    uint32 public immutable probeGas;

    address public pqVerifier;
    bytes32 public pqVerifierCodeHash;
    /// @notice Advances when a recovery replaces the verifier. Every message names it.
    uint64 public verifierGeneration;
    /// @notice Verifiers this vault has replaced. None can be named again.
    mapping(address => bool) public retiredVerifier;

    Principal public credential;
    Principal[3] public guardians;
    /// @notice Advances on every executed recovery. Every message names it.
    uint64 public credentialGeneration;
    uint256 public spendNonce;
    uint256 public guardianNonce;
    uint256 public cancelNonce;

    RecoveryRequest public recovery;
    /// @notice Classical cancellations used in this epoch. Returns to zero when a recovery executes, and only then.
    uint32 public challengesUsed;
    /// @notice Seconds of pending recovery that classical cancellation has discarded in this epoch.
    uint64 public classicalCancellationSecondsUsed;

    event Spent(address indexed to, uint256 amount, uint256 nonce);
    event RecoveryInitiated(uint256 indexed requestNonce, address indexed ecdsaSigner, address verifier, bool replacesVerifier);
    event RecoveryCancelledClassically(uint256 indexed requestNonce, uint32 challengesUsed, uint64 secondsUsed);
    event RecoveryCancelledByQuorum(uint256 indexed requestNonce);
    event RecoveryExecuted(uint64 indexed credentialGeneration, address indexed ecdsaSigner, uint256 requestNonce);
    event VerifierReplaced(uint64 indexed verifierGeneration, address indexed incoming, bytes32 codeHash, address outgoing);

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
    error BadIncomingSignature();
    error IncomingPqRejected();
    error IdentityChanged();
    error RecoveryLive();
    error NoRecovery();
    error TooEarly();
    error RecoveryExpired();
    error ChallengeExhausted();
    error SameVerifier();
    error VerifierRetired();
    error VerifierNotEligible();
    error BadKnownAnswer();
    error ProbeUnderfunded();
    error VerifierAvailable();
    error VerifierFailsKnownAnswers();
    error TransferFailed();

    /// @param numbers recoveryDelay, recoveryExpiry, challengeLimit, probeGas: experimental, no default.
    constructor(
        address asset_,
        address pqVerifier_,
        bytes32 alternateVerifierCodeHash_,
        address ecdsaSigner_,
        bytes memory pqKeyHandle_,
        address[3] memory guardianSigners_,
        bytes[3] memory guardianHandles_,
        bytes memory knownAnswerHandle_,
        bytes32 knownAnswerCommitment_,
        uint64[4] memory numbers
    ) {
        if (asset_ == address(0) || pqVerifier_ == address(0)) revert ZeroAddress();
        if (asset_.code.length == 0 || pqVerifier_.code.length == 0) revert NoCode();
        if (alternateVerifierCodeHash_ == pqVerifier_.codehash) revert BadParameter();
        if (numbers[0] == 0 || numbers[1] == 0 || numbers[3] == 0 || numbers[2] > type(uint32).max) revert BadParameter();
        if (numbers[3] > type(uint32).max || knownAnswerCommitment_ == bytes32(0)) revert BadParameter();
        asset = asset_;
        eligibleVerifierCodeHash0 = pqVerifier_.codehash;
        eligibleVerifierCodeHash1 = alternateVerifierCodeHash_;
        pqVerifier = pqVerifier_;
        pqVerifierCodeHash = pqVerifier_.codehash;
        recoveryDelay = numbers[0];
        recoveryExpiry = numbers[1];
        challengeLimit = uint32(numbers[2]);
        probeGas = uint32(numbers[3]);

        Principal memory known = _principalOf(address(1), knownAnswerHandle_);
        knownAnswerHandle0 = known.pqKeyHandle0;
        knownAnswerHandle1 = known.pqKeyHandle1;
        knownAnswerBlobHash0 = known.pqKeyBlobHash0;
        knownAnswerBlobHash1 = known.pqKeyBlobHash1;
        knownAnswerCommitment = knownAnswerCommitment_;

        Principal memory first = _principalOf(ecdsaSigner_, pqKeyHandle_);
        credential = first;
        for (uint256 i = 0; i < SEATS; ++i) {
            Principal memory g = _principalOf(guardianSigners_[i], guardianHandles_[i]);
            if (_shareAKey(g, first)) revert PrincipalReused();
            for (uint256 j = 0; j < i; ++j) if (_shareAKey(g, guardians[j])) revert PrincipalReused();
            guardians[i] = g;
        }
    }

    // ------------------------------------------------------------------------------------------------------
    // Reading from the chain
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

    function _encode(Principal memory p) private pure returns (bytes memory) {
        return abi.encodePacked(p.ecdsaSigner, p.pqKeyHandle0, p.pqKeyHandle1, p.pqKeyBlobHash0, p.pqKeyBlobHash1);
    }

    function principalOf(address ecdsaSigner_, bytes calldata handle) external view returns (Principal memory) {
        return _principalOf(ecdsaSigner_, handle);
    }

    function guardianRoster() external view returns (Principal[3] memory) {
        return guardians;
    }

    /// @notice True when a runtime code hash is one of the two fixed at birth. Eligibility is identity, not soundness.
    function isEligibleCodeHash(bytes32 codeHash) public view returns (bool) {
        return codeHash != bytes32(0) && (codeHash == eligibleVerifierCodeHash0 || codeHash == eligibleVerifierCodeHash1);
    }

    /// @notice True while a request is active and its window has not closed. Expiry needs no transaction.
    function recoveryIsLive() public view returns (bool) {
        return recovery.active && block.timestamp < recovery.expiresAt;
    }

    /// @notice The most pending-recovery time classical cancellation can discard in one epoch, in seconds.
    function classicalCancellationSecondsBound() public view returns (uint256) {
        return uint256(challengeLimit) * (uint256(recoveryDelay) + uint256(recoveryExpiry));
    }

    // ------------------------------------------------------------------------------------------------------
    // The messages. A verifier is handed each one whole.
    // ------------------------------------------------------------------------------------------------------

    /**
     * @dev The head of every message, 340 bytes: operation, role, chain, this contract and its code, A verifier and
     *      its code, the credential generation, a verifier generation, and the party that signs.
     */
    function _headUnder(
        bytes32 messageType,
        bytes32 role,
        address verifier_,
        bytes32 verifierCodeHash_,
        uint64 verifierGeneration_,
        Principal memory signer_
    ) private view returns (bytes memory) {
        return
            bytes.concat(
                abi.encodePacked(messageType, role, block.chainid, address(this), address(this).codehash),
                abi.encodePacked(verifier_, verifierCodeHash_, credentialGeneration, verifierGeneration_),
                _encode(signer_)
            );
    }

    function _head(bytes32 messageType, bytes32 role, Principal memory signer_) private view returns (bytes memory) {
        return _headUnder(messageType, role, pqVerifier, pqVerifierCodeHash, verifierGeneration, signer_);
    }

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

    /// @dev What every recovery approval ends with: the seat, both credentials, and the request's terms.
    function _recoveryTail(
        uint256 seat,
        Principal memory incoming,
        uint256 nonce,
        uint64 deadline
    ) private view returns (bytes memory) {
        return
            bytes.concat(
                abi.encodePacked(uint8(seat)),
                _encode(credential),
                _encode(incoming),
                abi.encodePacked(nonce, deadline, recoveryDelay, recoveryExpiry)
            );
    }

    /// @notice What the guardian in `seat` signs to approve a recovery under the verifier IN PLACE.
    function recoveryApprovalMessage(
        uint256 seat,
        Principal memory incoming,
        uint256 nonce,
        uint64 deadline
    ) public view returns (bytes memory) {
        return
            bytes.concat(
                _head(TYPE_RECOVER, ROLE_GUARDIAN, guardians[seat]),
                _recoveryTail(seat, incoming, nonce, deadline)
            );
    }

    /**
     * @notice What the guardian in `seat` signs to approve a recovery that REPLACES the verifier. Its head names the
     *         incoming verifier, the code hash read from it, and the next verifier generation. It then names the
     *         verifier being replaced, the incoming credential, and the request's terms.
     */
    function verifierRecoveryApprovalMessage(
        uint256 seat,
        Principal memory incoming,
        address incomingVerifier,
        uint256 nonce,
        uint64 deadline
    ) public view returns (bytes memory) {
        return
            bytes.concat(
                _headUnder(
                    TYPE_VERIFIER_RECOVER,
                    ROLE_GUARDIAN,
                    incomingVerifier,
                    incomingVerifier.codehash,
                    verifierGeneration + 1,
                    guardians[seat]
                ),
                abi.encodePacked(pqVerifier, pqVerifierCodeHash),
                _recoveryTail(seat, incoming, nonce, deadline)
            );
    }

    /**
     * @notice What the INCOMING credential signs to execute the recorded request, for the verifier the request
     *         names. It names that verifier, the verifier in place, the request's nonce and its window.
     */
    function recoveryPossessionMessage() public view returns (bytes memory) {
        RecoveryRequest memory r = recovery;
        return
            bytes.concat(
                _headUnder(
                    TYPE_RECOVER_POSSESSION,
                    ROLE_INCOMING_CREDENTIAL,
                    r.verifier,
                    r.verifierCodeHash,
                    r.replacesVerifier ? verifierGeneration + 1 : verifierGeneration,
                    r.incoming
                ),
                _encode(credential),
                abi.encodePacked(pqVerifier, pqVerifierCodeHash, r.nonce, r.executableAt, r.expiresAt)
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

    function ecdsaLegDigest(bytes memory message) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(ECDSA_LEG_TAG, message));
    }

    // ------------------------------------------------------------------------------------------------------
    // Spending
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
        if (!_pqUnder(_inPlace(CONTEXT_SPEND), c, message, pqSig, gasleft())) revert PqRejected();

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
    // Recovery: two ways to initiate, one way to execute
    // ------------------------------------------------------------------------------------------------------

    /// @dev What both initiations check before any signature, and the incoming credential they read.
    function _openRequest(
        address newEcdsaSigner,
        bytes calldata newPqKeyHandle,
        uint256 nonce,
        uint64 deadline,
        uint8[2] calldata seats
    ) private view returns (Principal memory incoming) {
        if (block.timestamp > deadline) revert Expired();
        // A live request is never overwritten, and the refusal burns no nonce. An expired one blocks nothing.
        if (recoveryIsLive()) revert RecoveryLive();
        if (nonce != guardianNonce) revert BadNonce();
        if (seats[0] >= seats[1] || seats[1] >= SEATS) revert BadSeats();
        incoming = _principalOf(newEcdsaSigner, newPqKeyHandle);
        if (_shareAKey(incoming, credential)) revert SameCredential();
        for (uint256 i = 0; i < SEATS; ++i) if (_shareAKey(incoming, guardians[i])) revert PrincipalReused();
    }

    function _record(Principal memory incoming, Via memory via, bool replacesVerifier, uint256 nonce) private {
        uint64 nowTime = uint64(block.timestamp);
        recovery = RecoveryRequest({
            incoming: incoming,
            verifier: via.verifier,
            verifierCodeHash: via.codeHash,
            replacesVerifier: replacesVerifier,
            initiatedAt: nowTime,
            executableAt: nowTime + recoveryDelay,
            expiresAt: nowTime + recoveryDelay + recoveryExpiry,
            nonce: nonce,
            active: true
        });
        guardianNonce = nonce + 1;
        emit RecoveryInitiated(nonce, incoming.ecdsaSigner, via.verifier, replacesVerifier);
    }

    /**
     * @notice A recovery under the verifier IN PLACE, as in the delayed-recovery closure: two guardian seats, each
     *         with both factors. It changes nobody's authority and replaces no verifier.
     */
    function initiateRecovery(
        address newEcdsaSigner,
        bytes calldata newPqKeyHandle,
        uint256 nonce,
        uint64 deadline,
        uint8[2] calldata seats,
        bytes[4] calldata sigs
    ) external {
        Principal memory incoming = _openRequest(newEcdsaSigner, newPqKeyHandle, nonce, deadline, seats);
        Via memory via = _inPlace(CONTEXT_RECOVER);
        for (uint256 i = 0; i < THRESHOLD; ++i) {
            bytes memory message = recoveryApprovalMessage(seats[i], incoming, nonce, deadline);
            _requireGuardian(via, seats[i], message, sigs[2 * i], sigs[2 * i + 1]);
        }
        _record(incoming, via, false, nonce);
    }

    /**
     * @notice A recovery that REPLACES AN UNAVAILABLE VERIFIER. Two guardian seats, each with both factors, their
     *         ML-DSA-65 signatures checked by the INCOMING verifier. Nothing changes hands until it executes.
     * @param incomingVerifier The verifier to install. Its code must hash to one of the two fixed at birth.
     * @param knownAnswer The signature committed at birth. The verifier in place must fail it; the incoming one
     *                    must accept it and must not accept it with one bit changed.
     */
    function initiateVerifierRecovery(
        address newEcdsaSigner,
        bytes calldata newPqKeyHandle,
        address incomingVerifier,
        bytes calldata knownAnswer,
        uint256 nonce,
        uint64 deadline,
        uint8[2] calldata seats,
        bytes[4] calldata sigs
    ) external {
        Principal memory incoming = _openRequest(newEcdsaSigner, newPqKeyHandle, nonce, deadline, seats);

        // 1. What the incoming verifier IS, read from the chain. No signature below can change these answers.
        Via memory via = _eligible(incomingVerifier);

        // 2. The verifier in place must fail its known answer, given gas it provably had.
        // 3. The incoming verifier must accept that answer and refuse it with one bit changed.
        _requireUnavailableAndSane(via, knownAnswer);

        // The quorum authorizes: each approving seat with both factors, checked by the incoming verifier.
        for (uint256 i = 0; i < THRESHOLD; ++i) {
            bytes memory message = verifierRecoveryApprovalMessage(seats[i], incoming, via.verifier, nonce, deadline);
            _requireGuardian(via, seats[i], message, sigs[2 * i], sigs[2 * i + 1]);
        }
        _record(incoming, via, true, nonce);
    }

    /// @dev The verifier in place, to be asked under `context`.
    function _inPlace(bytes memory context) private view returns (Via memory) {
        return Via(pqVerifier, pqVerifierCodeHash, context);
    }

    /// @dev An incoming verifier that may be installed: not the one in place, not retired, and of eligible code.
    function _eligible(address incomingVerifier) private view returns (Via memory) {
        if (incomingVerifier == pqVerifier) revert SameVerifier();
        if (retiredVerifier[incomingVerifier]) revert VerifierRetired();
        if (incomingVerifier.code.length == 0) revert NoCode();
        bytes32 incomingCodeHash = incomingVerifier.codehash;
        if (!isEligibleCodeHash(incomingCodeHash)) revert VerifierNotEligible();
        return Via(incomingVerifier, incomingCodeHash, CONTEXT_VERIFIER_RECOVER);
    }

    function _requireUnavailableAndSane(Via memory incoming, bytes calldata knownAnswer) private view {
        if (keccak256(knownAnswer) != knownAnswerCommitment) revert BadKnownAnswer();
        Principal memory known = Principal(
            address(0),
            knownAnswerHandle0,
            knownAnswerHandle1,
            knownAnswerBlobHash0,
            knownAnswerBlobHash1
        );
        // EIP-150 forwards at most 63/64 of what is left. If that is less than the probe's allowance, a working
        // verifier could be starved into looking dead: refuse, so that "unavailable" is never the caller's doing.
        if (gasleft() - gasleft() / 64 < uint256(probeGas) + 50_000) revert ProbeUnderfunded();
        // A verifier whose code is no longer the code pinned is unavailable whatever now answers at its address.
        if (
            pqVerifier.codehash == pqVerifierCodeHash &&
            _pqUnder(_inPlace(CONTEXT_KNOWN_ANSWER), known, KNOWN_ANSWER_MESSAGE, knownAnswer, probeGas)
        ) revert VerifierAvailable();

        bytes memory damaged = knownAnswer;
        damaged[damaged.length / 2] ^= 0x01;
        Via memory asked = Via(incoming.verifier, incoming.codeHash, CONTEXT_KNOWN_ANSWER);
        if (
            !_pqUnder(asked, known, KNOWN_ANSWER_MESSAGE, knownAnswer, gasleft()) ||
            _pqUnder(asked, known, KNOWN_ANSWER_MESSAGE, damaged, gasleft())
        ) revert VerifierFailsKnownAnswers();
    }

    /**
     * @notice Permissionless once matured, on the incoming credential's proof of possession with both factors,
     *         checked by the verifier the request names. The only function that replaces the credential, and the
     *         only one that replaces the verifier. Both are installed here, or neither is.
     */
    function executeRecovery(bytes calldata ecdsaSig, bytes calldata pqSig) external {
        RecoveryRequest memory r = recovery;
        if (!r.active) revert NoRecovery();
        if (block.timestamp < r.executableAt) revert TooEarly();
        if (block.timestamp >= r.expiresAt) revert RecoveryExpired();

        bytes memory message = recoveryPossessionMessage();
        if (!_ecdsaBy(r.incoming.ecdsaSigner, ecdsaLegDigest(message), ecdsaSig)) revert BadIncomingSignature();
        Via memory via = Via(r.verifier, r.verifierCodeHash, CONTEXT_RECOVER_POSSESSION);
        if (!_pqUnder(via, r.incoming, message, pqSig, gasleft())) revert IncomingPqRejected();

        // THE EPOCH'S ONE RESET. Nothing classical reaches these lines.
        delete recovery;
        challengesUsed = 0;
        classicalCancellationSecondsUsed = 0;

        credential = r.incoming;
        credentialGeneration += 1;
        emit RecoveryExecuted(credentialGeneration, r.incoming.ecdsaSigner, r.nonce);

        if (r.replacesVerifier) {
            address outgoing = pqVerifier;
            retiredVerifier[outgoing] = true;
            pqVerifier = r.verifier;
            pqVerifierCodeHash = r.verifierCodeHash;
            verifierGeneration += 1;
            emit VerifierReplaced(verifierGeneration, r.verifier, r.verifierCodeHash, outgoing);
        }
    }

    /**
     * @notice CLASSICAL REFUSAL. The credential cancels the live request on its ECDSA signature alone, at most
     *         `challengeLimit` times in an epoch. It needs no verifier, so it works when the verifier is dead.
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
     * @notice The guardians withdraw the live request: two seats with both factors, checked by the verifier IN
     *         PLACE. Not classical and not counted. With a dead verifier it cannot succeed: the request expires.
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
        if (seats[0] >= seats[1] || seats[1] >= SEATS) revert BadSeats();
        Via memory via = _inPlace(CONTEXT_CANCEL_QUORUM);
        for (uint256 i = 0; i < THRESHOLD; ++i) {
            bytes memory message = quorumCancelMessage(seats[i], nonce, deadline);
            _requireGuardian(via, seats[i], message, sigs[2 * i], sigs[2 * i + 1]);
        }
        guardianNonce = nonce + 1;
        recovery.active = false;
        emit RecoveryCancelledByQuorum(recovery.nonce);
    }

    // ------------------------------------------------------------------------------------------------------
    // The checks
    // ------------------------------------------------------------------------------------------------------

    function _requireGuardian(
        Via memory via,
        uint256 seat,
        bytes memory message,
        bytes calldata ecdsaSig,
        bytes calldata pqSig
    ) private view {
        Principal memory g = guardians[seat];
        if (!_ecdsaBy(g.ecdsaSigner, ecdsaLegDigest(message), ecdsaSig)) revert BadGuardianSignature(seat);
        if (!_pqUnder(via, g, message, pqSig, gasleft())) revert GuardianPqRejected(seat);
    }

    /**
     * @dev The post-quantum leg, by a NAMED verifier: the one in place, or the incoming one whose eligibility the
     *      caller has already read from its code. Anything but that code, over unchanged key blobs, answering
     *      exactly `true`, is a refusal. A verifier whose code is not the hash named answers nothing.
     */
    function _pqUnder(
        Via memory via,
        Principal memory p,
        bytes memory message,
        bytes memory pqSig,
        uint256 gasAllowance
    ) private view returns (bool) {
        address verifier_ = via.verifier;
        if (
            verifier_.codehash != via.codeHash ||
            address(p.pqKeyHandle0).codehash != p.pqKeyBlobHash0 ||
            address(p.pqKeyHandle1).codehash != p.pqKeyBlobHash1
        ) revert IdentityChanged();
        (bool ok, bytes memory ret) = verifier_.staticcall{ gas: gasAllowance }(
            abi.encodeWithSelector(
                VERIFY_WITH_CONTEXT,
                abi.encodePacked(p.pqKeyHandle0, p.pqKeyHandle1),
                message,
                pqSig,
                via.context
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

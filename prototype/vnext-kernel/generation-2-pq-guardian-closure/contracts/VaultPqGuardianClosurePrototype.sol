// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/**
 * EXPERIMENTAL PROTOTYPE. NOT AUDITED. NOT PRODUCTION. NO DEPLOYMENT. NOT A KERNEL CANDIDATE. NOT ADMITTED.
 *
 * THE GUARDIAN PLANE UNDER A REAL POST-QUANTUM CHECK: RECOVERY AND ROSTER REPLACEMENT.
 *
 * Three state-changing functions and no others: `spend`, `recover` and `rotateGuardians`. Each takes effect only
 * when, in the same call, for every party whose authority it needs, this contract's own ecrecover matches that
 * party's secp256k1 address AND the pinned verifier accepts that party's ML-DSA-65 signature (FIPS 204, pure, with
 * a context string) over the act's complete authorization message.
 *
 *   - `recover` replaces the credential. It needs THRESHOLD guardian seats, each with both factors, over a message
 *     naming the incoming credential, AND the incoming credential's proof of possession with both of its factors.
 *     The outgoing credential signs nothing: recovery is what is left when it is lost.
 *   - `rotateGuardians` replaces the whole roster. It needs THRESHOLD seats of the CURRENT roster, each with both
 *     factors, over a message carrying the whole incoming roster, AND a proof of possession from EVERY incoming
 *     seat, each with both of its factors.
 *
 * Every message names both generations. A recovery advances the credential generation; a roster replacement
 * advances the guardian generation. So a recovery kills everything the superseded credential signed, and a roster
 * replacement kills every approval of the superseded roster.
 *
 * WHAT IT DELIBERATELY DOES NOT HAVE, each a decision that is not this prototype's to take: a recovery delay and
 * a cancellation (a classical cancellation is refusal authority, which the requirement bounds cumulatively, and no
 * bound is admitted); credential rotation and verifier replacement (their own closures); any emergency escape. A
 * quorum of this roster can therefore take the vault at once. That is the trust this closure states, not hides.
 *
 * THE TRUST MODEL IS THE SPEND CLOSURE'S, UNCHANGED, and nothing here establishes it: the pinned third-party
 * verifier is unreviewed; nothing on chain checks that a published key is a well-formed expansion (PQR-9 stays
 * open, so "possession" is possession of a key the verifier accepts); genesis is unsigned; code identities are
 * 256-bit Keccak hashes. See README.md.
 */
contract VaultPqGuardianClosurePrototype {
    bytes4 private constant VERIFY_WITH_CONTEXT = bytes4(keccak256("verify(bytes,bytes,bytes,bytes)"));

    uint256 public constant SEATS = 3;
    uint256 public constant THRESHOLD = 2;

    /// @notice ML-DSA context strings: one per act and role. A signature made under one is never good under another.
    bytes public constant CONTEXT_SPEND = "WalletWall/Gen2/guardian-closure/1/spend/ML-DSA-65/pure";
    bytes public constant CONTEXT_RECOVER = "WalletWall/Gen2/guardian-closure/1/recover/guardian/ML-DSA-65/pure";
    bytes public constant CONTEXT_RECOVER_POSSESSION =
        "WalletWall/Gen2/guardian-closure/1/recover/incoming-credential/ML-DSA-65/pure";
    bytes public constant CONTEXT_ROSTER = "WalletWall/Gen2/guardian-closure/1/roster/guardian/ML-DSA-65/pure";
    bytes public constant CONTEXT_ROSTER_POSSESSION =
        "WalletWall/Gen2/guardian-closure/1/roster/incoming-guardian/ML-DSA-65/pure";

    bytes32 public constant TYPE_SPEND = keccak256("WalletWall.Gen2.GuardianClosure.Spend.v1");
    bytes32 public constant TYPE_RECOVER = keccak256("WalletWall.Gen2.GuardianClosure.Recover.v1");
    bytes32 public constant TYPE_RECOVER_POSSESSION =
        keccak256("WalletWall.Gen2.GuardianClosure.Recover.IncomingPossession.v1");
    bytes32 public constant TYPE_ROSTER = keccak256("WalletWall.Gen2.GuardianClosure.RotateGuardians.v1");
    bytes32 public constant TYPE_ROSTER_POSSESSION =
        keccak256("WalletWall.Gen2.GuardianClosure.RotateGuardians.IncomingPossession.v1");

    bytes32 public constant ROLE_CREDENTIAL = keccak256("WalletWall.Gen2.Role.Credential");
    bytes32 public constant ROLE_GUARDIAN = keccak256("WalletWall.Gen2.Role.Guardian");
    bytes32 public constant ROLE_INCOMING_CREDENTIAL = keccak256("WalletWall.Gen2.Role.IncomingCredential");
    bytes32 public constant ROLE_INCOMING_GUARDIAN = keccak256("WalletWall.Gen2.Role.IncomingGuardian");

    bytes private constant ECDSA_LEG_TAG = "WalletWall/Gen2/guardian-closure/1/ECDSA-leg";
    uint256 private constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @notice One party's keys: a secp256k1 address and a published ML-DSA-65 key, named by handle and blob code.
    struct Principal {
        address ecdsaSigner;
        bytes20 pqKeyHandle0;
        bytes20 pqKeyHandle1;
        bytes32 pqKeyBlobHash0;
        bytes32 pqKeyBlobHash1;
    }

    address public immutable asset;
    address public immutable pqVerifier;
    bytes32 public immutable pqVerifierCodeHash;

    Principal public credential;
    Principal[3] public guardians;
    /// @notice Advances on every recovery. Every message names it.
    uint64 public credentialGeneration;
    /// @notice Advances on every roster replacement. Every message names it.
    uint64 public guardianGeneration;
    uint256 public spendNonce;
    /// @notice One nonce domain for both guardian acts: a quorum's approval is spent by whichever act uses it.
    uint256 public guardianNonce;

    event Spent(address indexed to, uint256 amount, uint256 nonce);
    event Recovered(uint64 indexed credentialGeneration, address indexed ecdsaSigner, uint256 nonce);
    event GuardiansRotated(uint64 indexed guardianGeneration, uint256 nonce);

    error ZeroAddress();
    error NoCode();
    error BadHandle();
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
    error TransferFailed();

    constructor(
        address asset_,
        address pqVerifier_,
        address ecdsaSigner_,
        bytes memory pqKeyHandle_,
        address[3] memory guardianSigners_,
        bytes[3] memory guardianHandles_
    ) {
        if (asset_ == address(0) || pqVerifier_ == address(0)) revert ZeroAddress();
        if (asset_.code.length == 0 || pqVerifier_.code.length == 0) revert NoCode();
        asset = asset_;
        pqVerifier = pqVerifier_;
        pqVerifierCodeHash = pqVerifier_.codehash;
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

    /// @notice The principal a signer and a handle name right now, as `recover` and `rotateGuardians` read it.
    function principalOf(address ecdsaSigner_, bytes calldata handle) external view returns (Principal memory) {
        return _principalOf(ecdsaSigner_, handle);
    }

    /// @notice The roster in place.
    function guardianRoster() external view returns (Principal[3] memory) {
        return guardians;
    }

    // ------------------------------------------------------------------------------------------------------
    // The messages. The verifier is handed each one whole.
    // ------------------------------------------------------------------------------------------------------

    /**
     * @dev The head of every message, 340 bytes: operation, role, chain, this contract and its code, the verifier and
     *      its code, BOTH generations, and the party that signs.
     */
    function _head(bytes32 messageType, bytes32 role, Principal memory signer_) private view returns (bytes memory) {
        return
            bytes.concat(
                abi.encodePacked(messageType, role, block.chainid, address(this), address(this).codehash),
                abi.encodePacked(pqVerifier, pqVerifierCodeHash, credentialGeneration, guardianGeneration),
                _encode(signer_)
            );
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

    /// @notice What the guardian in `seat` signs to approve a recovery to `incoming`.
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
                abi.encodePacked(nonce, deadline)
            );
    }

    /// @notice What the INCOMING credential signs to prove possession, for this recovery and no other act.
    function recoveryPossessionMessage(
        Principal memory incoming,
        uint256 nonce,
        uint64 deadline
    ) public view returns (bytes memory) {
        return
            bytes.concat(
                _head(TYPE_RECOVER_POSSESSION, ROLE_INCOMING_CREDENTIAL, incoming),
                _encode(credential),
                abi.encodePacked(nonce, deadline)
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
    // The three acts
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

    /**
     * @notice Replaces the credential on the approval of a guardian quorum. The only function that does.
     * @param seats The approving seats, strictly increasing: THRESHOLD different seats, never one seat twice.
     * @param sigs For each approving seat its ECDSA then its ML-DSA-65 signature, then the incoming credential's.
     */
    function recover(
        address newEcdsaSigner,
        bytes calldata newPqKeyHandle,
        uint256 nonce,
        uint64 deadline,
        uint8[2] calldata seats,
        bytes[6] calldata sigs
    ) external {
        if (block.timestamp > deadline) revert Expired();
        if (nonce != guardianNonce) revert BadNonce();
        _requireDistinctSeats(seats);

        Principal memory incoming = _principalOf(newEcdsaSigner, newPqKeyHandle);
        if (_shareAKey(incoming, credential)) revert SameCredential();
        for (uint256 i = 0; i < SEATS; ++i) if (_shareAKey(incoming, guardians[i])) revert PrincipalReused();

        // The quorum authorizes: each approving seat with both of its factors, over the act.
        for (uint256 i = 0; i < THRESHOLD; ++i) {
            _requireGuardian(
                seats[i],
                recoveryApprovalMessage(seats[i], incoming, nonce, deadline),
                sigs[2 * i],
                sigs[2 * i + 1],
                CONTEXT_RECOVER
            );
        }

        // The incoming credential proves possession: both of its factors, over the same act, in its own role.
        _requireIncoming(
            0,
            incoming,
            recoveryPossessionMessage(incoming, nonce, deadline),
            sigs[4],
            sigs[5],
            CONTEXT_RECOVER_POSSESSION
        );

        credential = incoming;
        credentialGeneration += 1;
        guardianNonce = nonce + 1;
        emit Recovered(credentialGeneration, incoming.ecdsaSigner, nonce);
    }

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

        // The current quorum authorizes: each approving seat with both of its factors, over the whole new roster.
        for (uint256 i = 0; i < THRESHOLD; ++i) {
            _requireGuardian(
                seats[i],
                rosterApprovalMessage(seats[i], incoming, nonce, deadline),
                sigs[2 * i],
                sigs[2 * i + 1],
                CONTEXT_ROSTER
            );
        }

        // Every incoming seat proves possession, in its own role.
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

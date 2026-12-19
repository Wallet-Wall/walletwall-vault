// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/**
 * EXPERIMENTAL PROTOTYPE. NOT AUDITED. NOT PRODUCTION. NO DEPLOYMENT. NOT A KERNEL CANDIDATE. NOT ADMITTED.
 *
 * VERIFIER REPLACEMENT UNDER HYBRID AUTHORIZATION, WITH NO DOWNGRADE.
 *
 * Two state-changing functions and no others: `spend` and `replaceVerifier`. In the closures beside this one the
 * verifier is immutable. Here it can be replaced, which is the most dangerous authority a vault of this kind has:
 * whoever chooses the verifier chooses what a post-quantum signature is. So a replacement must satisfy ALL of:
 *
 *   1. THE CREDENTIAL AUTHORIZES IT, WITH BOTH FACTORS, UNDER THE VERIFIER IN PLACE. Its ECDSA key, and its
 *      ML-DSA-65 key verified by the CURRENT verifier, over a message naming the incoming verifier, its code hash
 *      and the handle the credential's key is published under there.
 *   2. THE INCOMING VERIFIER IS ADMISSIBLE, READ FROM ITS CODE. Its runtime code hash must be one of the hashes
 *      fixed at this vault's birth. No signature can widen that set, the credential's included: a verifier that
 *      answers true to everything is refused even when the credential fully authorizes it (PQR-5).
 *   3. CONTINUITY IS PROVED UNDER THE INCOMING VERIFIER. The credential's ML-DSA-65 key must verify, BY THE INCOMING
 *      VERIFIER, over a message naming it. A vault cannot be moved to a verifier under which its own credential
 *      cannot sign.
 *   4. THE KEY DOES NOT CHANGE. The key published under the incoming verifier must be the same expanded key, by the
 *      code of its blobs. Changing the key is rotation's job, with its own ceremony, not a side effect of this one.
 *   5. NO RETURN. A verifier that was replaced is never admissible again at that address.
 *
 * Every message names the verifier, its code hash and the verifier generation, so a replacement kills everything
 * signed under the superseded verifier.
 *
 * WHAT IT CANNOT DO, STATED: a replacement needs the CURRENT verifier's yes. A vault whose verifier is dead, or
 * hostile and refusing, cannot replace it by this path. The kernels escape that through a recovery that carries a
 * replacement verifier; no such path is built here, and the requirement's emergency escape (section 6a) is not this.
 * And the admissible set cannot shrink: a code hash found unsound stays admissible at any new address. Retiring an
 * implementation takes a migration.
 *
 * THE TRUST MODEL IS THE SPEND CLOSURE'S, UNCHANGED, and nothing here establishes it: every admissible verifier is
 * unreviewed; nothing on chain checks that a published key is a well-formed expansion (PQR-9 stays open); genesis,
 * which fixes the admissible set, is unsigned; code identities are 256-bit Keccak hashes. See README.md.
 */
contract VaultPqVerifierClosurePrototype {
    bytes4 private constant VERIFY_WITH_CONTEXT = bytes4(keccak256("verify(bytes,bytes,bytes,bytes)"));

    /// @notice ML-DSA context strings: one per act and role. A signature made under one is never good under another.
    bytes public constant CONTEXT_SPEND = "WalletWall/Gen2/verifier-closure/1/spend/ML-DSA-65/pure";
    bytes public constant CONTEXT_REPLACE = "WalletWall/Gen2/verifier-closure/1/replace/outgoing-verifier/ML-DSA-65/pure";
    bytes public constant CONTEXT_CONTINUITY =
        "WalletWall/Gen2/verifier-closure/1/replace/incoming-verifier/ML-DSA-65/pure";

    bytes32 public constant TYPE_SPEND = keccak256("WalletWall.Gen2.VerifierClosure.Spend.v1");
    bytes32 public constant TYPE_REPLACE = keccak256("WalletWall.Gen2.VerifierClosure.ReplaceVerifier.v1");
    bytes32 public constant TYPE_CONTINUITY = keccak256("WalletWall.Gen2.VerifierClosure.ReplaceVerifier.Continuity.v1");

    bytes32 public constant ROLE_CREDENTIAL = keccak256("WalletWall.Gen2.Role.Credential");

    bytes private constant ECDSA_LEG_TAG = "WalletWall/Gen2/verifier-closure/1/ECDSA-leg";
    uint256 private constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @notice Who authorizes: one secp256k1 address and one published ML-DSA-65 key, named by handle and blob code.
    struct Credential {
        address ecdsaSigner;
        bytes20 pqKeyHandle0;
        bytes20 pqKeyHandle1;
        bytes32 pqKeyBlobHash0;
        bytes32 pqKeyBlobHash1;
    }

    address public immutable asset;
    /// @notice The admissible verifier implementations, by runtime code hash. Fixed at birth; nothing writes them.
    bytes32 public immutable admissibleVerifierCodeHash0;
    /// @notice A second admissible implementation, or zero for none.
    bytes32 public immutable admissibleVerifierCodeHash1;

    address public pqVerifier;
    bytes32 public pqVerifierCodeHash;
    /// @notice Advances on every replacement. Every message names it.
    uint64 public verifierGeneration;
    Credential public credential;
    uint256 public spendNonce;
    uint256 public verifierNonce;
    /// @notice Verifiers this vault has replaced. None can be named again.
    mapping(address => bool) public retiredVerifier;

    event Spent(address indexed to, uint256 amount, uint256 nonce);
    event VerifierReplaced(uint64 indexed verifierGeneration, address indexed incoming, bytes32 codeHash, address outgoing);

    error ZeroAddress();
    error NoCode();
    error BadHandle();
    error BadParameter();
    error Expired();
    error BadNonce();
    error BadSignature();
    error IdentityChanged();
    error PqRejected();
    error SameVerifier();
    error VerifierRetired();
    error VerifierNotAdmissible();
    error KeyChanged();
    error IncomingPqRejected();
    error TransferFailed();

    /**
     * @param pqVerifier_ The verifier at birth. Its code hash is the first admissible one.
     * @param alternateVerifierCodeHash_ A second admissible implementation's runtime code hash, or zero for none.
     */
    constructor(
        address asset_,
        address ecdsaSigner_,
        address pqVerifier_,
        bytes memory pqKeyHandle_,
        bytes32 alternateVerifierCodeHash_
    ) {
        if (asset_ == address(0) || pqVerifier_ == address(0)) revert ZeroAddress();
        if (asset_.code.length == 0 || pqVerifier_.code.length == 0) revert NoCode();
        if (alternateVerifierCodeHash_ == pqVerifier_.codehash) revert BadParameter();
        asset = asset_;
        admissibleVerifierCodeHash0 = pqVerifier_.codehash;
        admissibleVerifierCodeHash1 = alternateVerifierCodeHash_;
        pqVerifier = pqVerifier_;
        pqVerifierCodeHash = pqVerifier_.codehash;
        credential = _credentialOf(ecdsaSigner_, pqKeyHandle_);
    }

    /// @dev Reads a key identity from the chain: the handle's two blobs must exist, and are named by code.
    function _credentialOf(address ecdsaSigner_, bytes memory handle) private view returns (Credential memory c) {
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
        c = Credential(ecdsaSigner_, h0, h1, address(h0).codehash, address(h1).codehash);
    }

    function _encodeCredential(Credential memory c) private pure returns (bytes memory) {
        return abi.encodePacked(c.ecdsaSigner, c.pqKeyHandle0, c.pqKeyHandle1, c.pqKeyBlobHash0, c.pqKeyBlobHash1);
    }

    /// @notice True when a verifier's runtime code hash is one of the two fixed at birth.
    function isAdmissibleCodeHash(bytes32 codeHash) public view returns (bool) {
        return
            codeHash != bytes32(0) && (codeHash == admissibleVerifierCodeHash0 || codeHash == admissibleVerifierCodeHash1);
    }

    /// @notice The credential as it would stand under a handle, as a replacement reads it.
    function credentialOf(bytes calldata handle) external view returns (Credential memory) {
        return _credentialOf(credential.ecdsaSigner, handle);
    }

    // ------------------------------------------------------------------------------------------------------
    // The messages. A verifier is handed each one whole.
    // ------------------------------------------------------------------------------------------------------

    /**
     * @dev The head of every message, 332 bytes: operation, role, chain, this contract and its code, A verifier and
     *      its code, a verifier generation, and the credential that signs as it stands under that verifier.
     */
    function _headUnder(
        bytes32 messageType,
        address verifier_,
        bytes32 verifierCodeHash_,
        uint64 verifierGeneration_,
        Credential memory signer_
    ) private view returns (bytes memory) {
        return
            bytes.concat(
                abi.encodePacked(messageType, ROLE_CREDENTIAL, block.chainid, address(this), address(this).codehash),
                abi.encodePacked(verifier_, verifierCodeHash_, verifierGeneration_),
                _encodeCredential(signer_)
            );
    }

    function _head(bytes32 messageType) private view returns (bytes memory) {
        return _headUnder(messageType, pqVerifier, pqVerifierCodeHash, verifierGeneration, credential);
    }

    /// @notice The complete authorization message for a spend. 444 bytes.
    function spendMessage(
        address to,
        uint256 amount,
        uint256 nonce,
        uint64 deadline
    ) public view returns (bytes memory) {
        return bytes.concat(_head(TYPE_SPEND), abi.encodePacked(asset, to, amount, nonce, deadline));
    }

    /**
     * @notice What the credential signs, under the verifier IN PLACE, to replace it. 464 bytes. It names the incoming
     *         verifier, the code hash read from it, and the handle the same key is published under there.
     */
    function replacementMessage(
        address incomingVerifier,
        bytes calldata incomingHandle,
        uint256 nonce,
        uint64 deadline
    ) public view returns (bytes memory) {
        Credential memory next = _credentialOf(credential.ecdsaSigner, incomingHandle);
        return
            bytes.concat(
                _head(TYPE_REPLACE),
                abi.encodePacked(incomingVerifier, incomingVerifier.codehash, next.pqKeyHandle0, next.pqKeyHandle1),
                abi.encodePacked(nonce, deadline)
            );
    }

    /**
     * @notice What the credential's ML-DSA-65 key signs, to be verified BY THE INCOMING VERIFIER. 424 bytes. Its head
     *         names the incoming verifier and the next verifier generation; its tail names the verifier it replaces.
     */
    function continuityMessage(
        address incomingVerifier,
        bytes calldata incomingHandle,
        uint256 nonce,
        uint64 deadline
    ) public view returns (bytes memory) {
        Credential memory next = _credentialOf(credential.ecdsaSigner, incomingHandle);
        return
            bytes.concat(
                _headUnder(TYPE_CONTINUITY, incomingVerifier, incomingVerifier.codehash, verifierGeneration + 1, next),
                abi.encodePacked(pqVerifier, pqVerifierCodeHash),
                abi.encodePacked(nonce, deadline)
            );
    }

    function ecdsaLegDigest(bytes memory message) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(ECDSA_LEG_TAG, message));
    }

    // ------------------------------------------------------------------------------------------------------
    // The two acts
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

        Credential memory c = credential;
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
     * @notice Replaces the verifier. The only function that does.
     * @param incomingVerifier The verifier to move to. Its code must hash to one of the two fixed at birth.
     * @param incomingHandle The 40-byte handle the credential's SAME key is published under at the incoming verifier.
     * @param sigs The credential's ECDSA signature over the replacement message; its ML-DSA-65 signature over that
     *             message, for the verifier in place; and its ML-DSA-65 signature over the continuity message, for
     *             the incoming verifier.
     */
    function replaceVerifier(
        address incomingVerifier,
        bytes calldata incomingHandle,
        uint256 nonce,
        uint64 deadline,
        bytes[3] calldata sigs
    ) external {
        if (block.timestamp > deadline) revert Expired();
        if (nonce != verifierNonce) revert BadNonce();

        // What the incoming verifier IS, read from the chain. No signature below can change any of these answers.
        if (incomingVerifier == pqVerifier) revert SameVerifier();
        if (retiredVerifier[incomingVerifier]) revert VerifierRetired();
        if (incomingVerifier.code.length == 0) revert NoCode();
        bytes32 incomingCodeHash = incomingVerifier.codehash;
        if (!isAdmissibleCodeHash(incomingCodeHash)) revert VerifierNotAdmissible();

        Credential memory current = credential;
        Credential memory next = _credentialOf(current.ecdsaSigner, incomingHandle);
        if (next.pqKeyBlobHash0 != current.pqKeyBlobHash0 || next.pqKeyBlobHash1 != current.pqKeyBlobHash1)
            revert KeyChanged();

        // The credential authorizes, with both factors, under the verifier in place.
        bytes memory message = replacementMessage(incomingVerifier, incomingHandle, nonce, deadline);
        if (!_ecdsaBy(current.ecdsaSigner, ecdsaLegDigest(message), sigs[0])) revert BadSignature();
        if (!_pqBy(current, message, sigs[1], CONTEXT_REPLACE)) revert PqRejected();

        // Continuity: the same key verifies under the incoming verifier, over a message that names it.
        bytes memory continuity = continuityMessage(incomingVerifier, incomingHandle, nonce, deadline);
        if (!_pqUnderIncoming(incomingVerifier, incomingCodeHash, next, continuity, sigs[2])) revert IncomingPqRejected();

        address outgoing = pqVerifier;
        retiredVerifier[outgoing] = true;
        pqVerifier = incomingVerifier;
        pqVerifierCodeHash = incomingCodeHash;
        credential = next;
        verifierGeneration += 1;
        verifierNonce = nonce + 1;
        emit VerifierReplaced(verifierGeneration, incomingVerifier, incomingCodeHash, outgoing);
    }

    // ------------------------------------------------------------------------------------------------------
    // The checks
    // ------------------------------------------------------------------------------------------------------

    /// @dev The post-quantum leg, by the verifier IN PLACE. Anything but that verifier, unchanged, answering `true`, refuses.
    function _pqBy(
        Credential memory c,
        bytes memory message,
        bytes calldata pqSig,
        bytes memory context
    ) private view returns (bool) {
        if (
            pqVerifier.codehash != pqVerifierCodeHash ||
            address(c.pqKeyHandle0).codehash != c.pqKeyBlobHash0 ||
            address(c.pqKeyHandle1).codehash != c.pqKeyBlobHash1
        ) revert IdentityChanged();
        (bool ok, bytes memory ret) = pqVerifier.staticcall(
            abi.encodeWithSelector(
                VERIFY_WITH_CONTEXT,
                abi.encodePacked(c.pqKeyHandle0, c.pqKeyHandle1),
                message,
                pqSig,
                context
            )
        );
        return ok && ret.length == 32 && uint256(bytes32(ret)) == 1;
    }

    /// @dev The continuity leg, by the INCOMING verifier, whose admissibility the caller has already read from its code.
    function _pqUnderIncoming(
        address incomingVerifier,
        bytes32 incomingCodeHash,
        Credential memory next,
        bytes memory message,
        bytes calldata pqSig
    ) private view returns (bool) {
        if (incomingVerifier.codehash != incomingCodeHash) revert IdentityChanged();
        (bool ok, bytes memory ret) = incomingVerifier.staticcall(
            abi.encodeWithSelector(
                VERIFY_WITH_CONTEXT,
                abi.encodePacked(next.pqKeyHandle0, next.pqKeyHandle1),
                message,
                pqSig,
                CONTEXT_CONTINUITY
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

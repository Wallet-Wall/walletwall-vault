// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/**
 * EXPERIMENTAL PROTOTYPE. NOT AUDITED. NOT PRODUCTION. NO DEPLOYMENT. NOT A KERNEL CANDIDATE. NOT ADMITTED.
 *
 * THE SPEND CLOSURE, PLUS THE FIRST AUTHORITY-CHANGING PATH UNDER A REAL POST-QUANTUM CHECK: CREDENTIAL ROTATION.
 *
 * Two state-changing functions and no others: `spend` and `rotateCredential`. Each takes effect only when, in the
 * same call, this contract's own ecrecover matches the acting credential AND the pinned verifier accepts an
 * ML-DSA-65 signature (FIPS 204, pure, with a context string) over the act's complete authorization message.
 *
 * A rotation needs FOUR signatures over ONE act, in two roles that cannot stand in for each other:
 *
 *   - the OUTGOING credential authorizes it: its ECDSA key and its ML-DSA-65 key, over the rotation message;
 *   - the INCOMING credential proves possession: its ECDSA key and its ML-DSA-65 key, over the same act under the
 *     incoming role, a different message type and a different ML-DSA context.
 *
 * A rotation invalidates everything the superseded credential signed: every message names the credential
 * generation and the key that signs, and both change. The credential nonce and the spend nonce are separate.
 *
 * THE TRUST MODEL IS THE SPEND CLOSURE'S, UNCHANGED, and nothing here establishes it: the pinned third-party
 * verifier is unreviewed; nothing on chain checks that a published key is a well-formed expansion, at genesis or at
 * rotation (PQR-9 stays open, so "possession" here is possession of a key the verifier accepts, not of a key
 * shown to be sound); genesis is unsigned; code identities are 256-bit Keccak hashes. See README.md.
 */
contract VaultPqCredentialClosurePrototype {
    bytes4 private constant VERIFY_WITH_CONTEXT = bytes4(keccak256("verify(bytes,bytes,bytes,bytes)"));

    /// @notice ML-DSA context strings: one per act and role. A signature made under one is never good under another.
    bytes public constant CONTEXT_SPEND = "WalletWall/Gen2/credential-closure/1/spend/ML-DSA-65/pure";
    bytes public constant CONTEXT_ROTATE = "WalletWall/Gen2/credential-closure/1/rotate/outgoing/ML-DSA-65/pure";
    bytes public constant CONTEXT_POSSESSION = "WalletWall/Gen2/credential-closure/1/rotate/incoming/ML-DSA-65/pure";

    bytes32 public constant TYPE_SPEND = keccak256("WalletWall.Gen2.CredentialClosure.Spend.v1");
    bytes32 public constant TYPE_ROTATE = keccak256("WalletWall.Gen2.CredentialClosure.RotateCredential.v1");
    bytes32 public constant TYPE_POSSESSION = keccak256("WalletWall.Gen2.CredentialClosure.IncomingPossession.v1");

    bytes32 public constant ROLE_CREDENTIAL = keccak256("WalletWall.Gen2.Role.Credential");
    bytes32 public constant ROLE_INCOMING = keccak256("WalletWall.Gen2.Role.IncomingCredential");

    bytes private constant ECDSA_LEG_TAG = "WalletWall/Gen2/credential-closure/1/ECDSA-leg";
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
    address public immutable pqVerifier;
    bytes32 public immutable pqVerifierCodeHash;

    Credential public credential;
    /// @notice Advances on every rotation. Every message names it.
    uint64 public credentialGeneration;
    uint256 public spendNonce;
    uint256 public credentialNonce;

    event Spent(address indexed to, uint256 amount, uint256 nonce);
    event CredentialRotated(
        uint64 indexed generation,
        address indexed ecdsaSigner,
        bytes20 pqKeyHandle0,
        bytes20 pqKeyHandle1
    );

    error ZeroAddress();
    error NoCode();
    error BadHandle();
    error Expired();
    error BadNonce();
    error BadSignature();
    error IdentityChanged();
    error PqRejected();
    error BadIncomingSignature();
    error IncomingPqRejected();
    error SameCredential();
    error TransferFailed();

    constructor(address asset_, address ecdsaSigner_, address pqVerifier_, bytes memory pqKeyHandle_) {
        if (asset_ == address(0) || pqVerifier_ == address(0)) revert ZeroAddress();
        if (asset_.code.length == 0 || pqVerifier_.code.length == 0) revert NoCode();
        asset = asset_;
        pqVerifier = pqVerifier_;
        pqVerifierCodeHash = pqVerifier_.codehash;
        credential = _credentialOf(ecdsaSigner_, pqKeyHandle_);
    }

    /// @dev Reads a credential's key identity from the chain: the handle's two blobs must exist, and are named by code.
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

    /**
     * @dev The head of every message, 312 bytes: operation, role, chain, this contract and its code, the verifier and
     *      its code, the credential generation, and the credential that signs.
     */
    function _head(bytes32 messageType, bytes32 role, Credential memory signer_) private view returns (bytes memory) {
        return
            bytes.concat(
                abi.encodePacked(messageType, role, block.chainid, address(this), address(this).codehash),
                abi.encodePacked(pqVerifier, pqVerifierCodeHash, credentialGeneration),
                _encodeCredential(signer_)
            );
    }

    /// @notice The complete authorization message for a spend. 424 bytes.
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

    /// @notice What the OUTGOING credential signs to rotate to `incoming`. 476 bytes.
    function rotationMessage(
        Credential memory incoming,
        uint256 nonce,
        uint64 deadline
    ) public view returns (bytes memory) {
        return
            bytes.concat(
                _head(TYPE_ROTATE, ROLE_CREDENTIAL, credential),
                _encodeCredential(incoming),
                abi.encodePacked(nonce, deadline)
            );
    }

    /// @notice What the INCOMING credential signs to prove possession: the same act, under its own role. 476 bytes.
    function possessionMessage(
        Credential memory incoming,
        uint256 nonce,
        uint64 deadline
    ) public view returns (bytes memory) {
        return
            bytes.concat(
                _head(TYPE_POSSESSION, ROLE_INCOMING, incoming),
                _encodeCredential(credential),
                abi.encodePacked(nonce, deadline)
            );
    }

    function ecdsaLegDigest(bytes memory message) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(ECDSA_LEG_TAG, message));
    }

    /// @notice The credential a handle names right now, as a rotation would read it.
    function credentialOf(address ecdsaSigner_, bytes calldata handle) external view returns (Credential memory) {
        return _credentialOf(ecdsaSigner_, handle);
    }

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
     * @notice Replaces the credential. The only function that changes who authorizes.
     * @param newEcdsaSigner The incoming secp256k1 address.
     * @param newPqKeyHandle The 40-byte handle of the incoming ML-DSA-65 key, already published to the verifier.
     * @param sigs Four signatures: outgoing ECDSA, outgoing ML-DSA-65, incoming ECDSA, incoming ML-DSA-65.
     */
    function rotateCredential(
        address newEcdsaSigner,
        bytes calldata newPqKeyHandle,
        uint256 nonce,
        uint64 deadline,
        bytes[4] calldata sigs
    ) external {
        if (block.timestamp > deadline) revert Expired();
        if (nonce != credentialNonce) revert BadNonce();

        Credential memory outgoing = credential;
        Credential memory incoming = _credentialOf(newEcdsaSigner, newPqKeyHandle);
        if (keccak256(_encodeCredential(incoming)) == keccak256(_encodeCredential(outgoing))) revert SameCredential();

        // The outgoing credential authorizes: both of its factors, over the act.
        bytes memory message = rotationMessage(incoming, nonce, deadline);
        if (!_ecdsaBy(outgoing.ecdsaSigner, ecdsaLegDigest(message), sigs[0])) revert BadSignature();
        if (!_pqBy(outgoing, message, sigs[1], CONTEXT_ROTATE)) revert PqRejected();

        // The incoming credential proves possession: both of its factors, over the same act, in its own role.
        bytes memory possession = possessionMessage(incoming, nonce, deadline);
        if (!_ecdsaBy(incoming.ecdsaSigner, ecdsaLegDigest(possession), sigs[2])) revert BadIncomingSignature();
        if (!_pqBy(incoming, possession, sigs[3], CONTEXT_POSSESSION)) revert IncomingPqRejected();

        credential = incoming;
        credentialGeneration += 1;
        credentialNonce = nonce + 1;
        emit CredentialRotated(
            credentialGeneration,
            incoming.ecdsaSigner,
            incoming.pqKeyHandle0,
            incoming.pqKeyHandle1
        );
    }

    /// @dev The post-quantum leg. Anything but the pinned verifier, over unchanged key blobs, answering `true`, refuses.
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

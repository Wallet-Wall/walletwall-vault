// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/**
 * EXPERIMENTAL PROTOTYPE. NOT AUDITED. NOT PRODUCTION. NO DEPLOYMENT. NOT A KERNEL CANDIDATE. NOT ADMITTED.
 *
 * THE SMALLEST AUTHORITY-PATH CLOSURE WITH A REAL POST-QUANTUM CHECK ON IT.
 *
 * One asset, one credential, and exactly ONE state-changing function: `spend`. Nothing else can move the asset and
 * nothing can change who authorizes, because there is no other function. `spend` takes effect only when, in the
 * same call, BOTH hold over the same complete authorization message:
 *
 *   1. this contract's own ecrecover equals the credential's secp256k1 address (the possession floor), AND
 *   2. the pinned verifier accepts an ML-DSA-65 signature (FIPS 204, pure ML-DSA with a context string) over the
 *      message itself, not over a digest of it.
 *
 * If the second check cannot complete (the verifier's code is not the pinned code, it reverts, it runs out of gas,
 * it returns anything but `true`), the call reverts, the nonce is not consumed, and no other path exists.
 *
 * THE TRUST MODEL THIS RESTS ON, STATED. See README.md. In short: that the pinned third-party verifier is a correct
 * ML-DSA-65 verifier (it is unreviewed); that the expanded key published under the handle is the honest expansion
 * of the holder's public key (nothing on chain checks that); that whoever deployed this instance named the right
 * authority (genesis is unsigned). None of those is established here, and each is a requirement still open.
 */
contract VaultPqSpendClosurePrototype {
    /// @dev `verify(bytes pk, bytes m, bytes signature, bytes ctx) returns (bool)`: the verifier's FIPS 204 context entry point.
    bytes4 private constant VERIFY_WITH_CONTEXT = bytes4(keccak256("verify(bytes,bytes,bytes,bytes)"));

    /// @notice The FIPS 204 context string. It names the protocol, the act, the algorithm and the construction.
    bytes public constant PQ_CONTEXT = "WalletWall/Gen2/spend-closure/1/ML-DSA-65/pure";

    /// @notice First field of every authorization message: this message type and no other.
    bytes32 public constant MESSAGE_TYPE = keccak256("WalletWall.Gen2.SpendClosure.Spend.v1");

    /// @notice Second field: the authorization role that signs. This contract has one role, the credential.
    bytes32 public constant ROLE = keccak256("WalletWall.Gen2.Role.Credential");

    /// @dev Prefix of the ECDSA leg's digest, so the same bytes are never a digest of another protocol.
    bytes private constant ECDSA_LEG_TAG = "WalletWall/Gen2/spend-closure/1/ECDSA-leg";

    uint256 private constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    address public immutable asset;
    address public immutable ecdsaSigner;
    address public immutable pqVerifier;
    /// @notice The verifier's code hash at construction, checked on every spend.
    bytes32 public immutable pqVerifierCodeHash;
    /// @notice The two halves of the 40-byte handle under which the expanded ML-DSA-65 key is published.
    bytes20 public immutable pqKeyHandle0;
    bytes20 public immutable pqKeyHandle1;
    /// @notice The code hashes of the two key blobs at construction, checked on every spend.
    bytes32 public immutable pqKeyBlobHash0;
    bytes32 public immutable pqKeyBlobHash1;

    uint256 public spendNonce;

    event Spent(address indexed to, uint256 amount, uint256 nonce);

    error ZeroAddress();
    error NoCode();
    error BadHandle();
    error Expired();
    error BadNonce();
    error BadSignature();
    error IdentityChanged();
    error PqRejected();
    error TransferFailed();

    constructor(address asset_, address ecdsaSigner_, address pqVerifier_, bytes memory pqKeyHandle_) {
        if (asset_ == address(0) || ecdsaSigner_ == address(0) || pqVerifier_ == address(0)) revert ZeroAddress();
        if (pqKeyHandle_.length != 40) revert BadHandle();
        bytes20 h0;
        bytes20 h1;
        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            h0 := mload(add(pqKeyHandle_, 32))
            h1 := mload(add(pqKeyHandle_, 52))
        }
        if (asset_.code.length == 0 || pqVerifier_.code.length == 0) revert NoCode();
        if (address(h0).code.length == 0 || address(h1).code.length == 0) revert NoCode();
        asset = asset_;
        ecdsaSigner = ecdsaSigner_;
        pqVerifier = pqVerifier_;
        pqVerifierCodeHash = pqVerifier_.codehash;
        pqKeyHandle0 = h0;
        pqKeyHandle1 = h1;
        pqKeyBlobHash0 = address(h0).codehash;
        pqKeyBlobHash1 = address(h1).codehash;
    }

    /**
     * @notice The complete authorization message for one spend: every field at a fixed width, in a fixed order.
     * @dev 436 bytes. Nothing a spend's effect depends on is outside it, and both signatures cover exactly it.
     */
    function authorizationMessage(
        address to,
        uint256 amount,
        uint256 nonce,
        uint64 deadline
    ) public view returns (bytes memory) {
        // Two halves only because the legacy pipeline cannot hold fifteen fields on the stack at once.
        return bytes.concat(_identityBlock(), abi.encodePacked(ecdsaSigner, asset, to, amount, nonce, deadline));
    }

    /**
     * @dev The operation, the role, and the deployment and key identity: 304 bytes, the same for every spend of this
     *      instance. This contract is not a clone and has no factory or root: its implementation identity is its own
     *      code, bound here by its code hash beside its address.
     */
    function _identityBlock() private view returns (bytes memory) {
        return
            bytes.concat(
                abi.encodePacked(MESSAGE_TYPE, ROLE, block.chainid, address(this), address(this).codehash),
                abi.encodePacked(
                    pqVerifier,
                    pqVerifierCodeHash,
                    pqKeyHandle0,
                    pqKeyHandle1,
                    pqKeyBlobHash0,
                    pqKeyBlobHash1
                )
            );
    }

    /// @notice The digest the ECDSA leg signs: a tagged hash of the same message the ML-DSA leg signs whole.
    function ecdsaLegDigest(bytes memory message) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(ECDSA_LEG_TAG, message));
    }

    /**
     * @notice Moves `amount` of the asset to `to`. The only state-changing function.
     * @param ecdsaSig 65 bytes, r || s || v, low-s, by `ecdsaSigner` over `ecdsaLegDigest(message)`.
     * @param pqSig An ML-DSA-65 signature (3,309 bytes) over `message` under `PQ_CONTEXT`, by the published key.
     */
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

        bytes memory message = authorizationMessage(to, amount, nonce, deadline);

        // Leg 1: the possession floor, by this contract's own ecrecover.
        if (!_ecdsaAuthorises(ecdsaLegDigest(message), ecdsaSig)) revert BadSignature();

        // What the message names must still be what is there: a replaced verifier or key blob is not consulted.
        if (
            pqVerifier.codehash != pqVerifierCodeHash ||
            address(pqKeyHandle0).codehash != pqKeyBlobHash0 ||
            address(pqKeyHandle1).codehash != pqKeyBlobHash1
        ) revert IdentityChanged();

        // Leg 2: the post-quantum signature, over the message itself. Anything but a returned `true` refuses.
        (bool ok, bytes memory ret) = pqVerifier.staticcall(
            abi.encodeWithSelector(
                VERIFY_WITH_CONTEXT,
                abi.encodePacked(pqKeyHandle0, pqKeyHandle1),
                message,
                pqSig,
                PQ_CONTEXT
            )
        );
        if (!ok || ret.length != 32 || uint256(bytes32(ret)) != 1) revert PqRejected();

        spendNonce = nonce + 1;

        uint256 beforeBalance = _balance();
        // solhint-disable-next-line avoid-low-level-calls
        (bool sent, bytes memory answer) = asset.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
        if (!sent || (answer.length != 0 && (answer.length != 32 || uint256(bytes32(answer)) != 1)))
            revert TransferFailed();
        if (beforeBalance - _balance() != amount) revert TransferFailed();

        emit Spent(to, amount, nonce);
    }

    function _balance() private view returns (uint256 balance) {
        (bool ok, bytes memory ret) = asset.staticcall(abi.encodeWithSelector(0x70a08231, address(this)));
        if (!ok || ret.length != 32) revert TransferFailed();
        balance = uint256(bytes32(ret));
    }

    function _ecdsaAuthorises(bytes32 digest, bytes calldata sig) private view returns (bool) {
        if (sig.length != 65) return false;
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if (uint256(s) > SECP256K1_HALF_N || (v != 27 && v != 28)) return false;
        address recovered = ecrecover(digest, v, r, s);
        return recovered != address(0) && recovered == ecdsaSigner;
    }
}

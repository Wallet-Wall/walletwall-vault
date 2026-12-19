// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/**
 * TEST FIXTURE ONLY. NOT A VERIFIER. Not part of the closure.
 *
 * It answers true to every signature except one it was built to refuse. So it passes the closure's two known
 * answers, the committed signature (true) and that signature with one bit changed (refused), and accepts every
 * forgery. It exists to carry out the trust assumption the closure states: an eligible verifier that passes both
 * known answers and is wrong elsewhere validates its own installation.
 */
contract VerifierRecoveryClosureWeakVerifier {
    bytes32 public immutable refused;

    constructor(bytes32 refused_) {
        refused = refused_;
    }

    function verify(bytes calldata, bytes calldata, bytes calldata signature, bytes calldata) external view returns (bool) {
        return keccak256(signature) != refused;
    }
}

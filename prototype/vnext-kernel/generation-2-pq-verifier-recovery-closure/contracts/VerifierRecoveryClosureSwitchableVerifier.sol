// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/**
 * TEST FIXTURE ONLY. NOT A VERIFIER. Not part of the closure.
 *
 * It forwards every call to a real verifier while switched on, and reverts while switched off. Its code does not
 * change, so its code hash does not. It exists to show what the closure does when the verifier in place stops
 * answering and then answers again while a recovery is pending. Anyone can flip it: it models an outage, not an
 * authority.
 */
contract VerifierRecoveryClosureSwitchableVerifier {
    address public immutable inner;
    bool public available;

    constructor(address inner_) {
        inner = inner_;
    }

    function set(bool available_) external {
        available = available_;
    }

    // solhint-disable-next-line no-complex-fallback, payable-fallback
    fallback(bytes calldata data) external returns (bytes memory) {
        if (!available) revert("unavailable");
        (bool ok, bytes memory answer) = inner.staticcall(data);
        if (!ok) revert("inner reverted");
        return answer;
    }
}

/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE TOOLING — NOT PRODUCTION.
 *
 * THE SAME TWO QUESTIONS, ON THE AUTHORITY-CLOSURE KERNEL, over the same 432 states the committed-authority model
 * counts (../generation-2-committed-authority/model.ts, whose state space this file imports and does not redefine):
 *
 *   1. REACHABLE: can the vault's honest principals still move the admitted asset out of it?
 *   2. STEALABLE: can an adversary holding EVERY CLASSICAL KEY, and no second factor, direct the asset or the
 *      credential to itself?
 *
 * WHAT CHANGED IN THE FORMULAS, each for a reason in the kernel:
 *   - the exit trigger takes the quorum ALONE, so a holder who lost the credential's ECDSA key can still be migrated;
 *   - an exit with nothing committed is SHUT, where the committed-authority kernel left it open to any destination;
 *   - a recovery is the backup's own act, so it needs NO quorum, and with no backup committed there is none;
 *   - no trigger chooses and a roster change takes W, so the adversary takes the vault in no state at all.
 *
 * The comparison rows this file exports are the lapse kernel's (the D1 profile) and the committed-authority kernel's,
 * computed by their own formulas on the same states.
 *
 * WHAT IT LEAVES OUT is what the model it extends leaves out: time and races, history, the policy plane, containment,
 * native value, unadmitted tokens, and cryptography. STEALABLE assumes a second factor the adversary cannot produce.
 * Under the one verifier class the Generation-2 root creates that assumption is false, and every state is stealable.
 */
import {
  ALL_STATES,
  describeState,
  onTheLapseKernel,
  profileWorks,
  reachable as reachableOnTheCommittedKernel,
  stealable as stealableOnTheCommittedKernel,
  type VaultState,
} from "../generation-2-committed-authority/model.js";

export { ALL_STATES, describeState, profileWorks, type VaultState };

export const goodExitCommitted = (s: VaultState): boolean => s.exit0 === "good" || s.exit1 === "good";

/** The migration trigger: the quorum, toward a committed destination that takes the asset. */
export const exitWorks = (s: VaultState): boolean => s.quorumAvailable && goodExitCommitted(s);

/** The backup's own recovery: somebody holds it, and the verifier it was committed under answers. */
export const recoveryWorks = (s: VaultState): boolean =>
  s.backup === "other-verifier" || (s.backup === "same-verifier" && s.verifierAlive);

/** QUESTION 1. Any one of the three is enough, and there is no fourth. */
export const reachable = (s: VaultState): boolean => profileWorks(s) || exitWorks(s) || recoveryWorks(s);

/** QUESTION 2. Nothing a classical authority can do chooses an outcome, so there is nothing for it to take. */
export const stealable = (_: VaultState): boolean => false;

/** The same vault under the D1 profile, on the lapse kernel: the quorum installs a credential of its choosing. */
export const reachableOnD1 = (s: VaultState): boolean => reachableOnTheCommittedKernel(onTheLapseKernel(s));
export const stealableOnD1 = (s: VaultState): boolean => stealableOnTheCommittedKernel(onTheLapseKernel(s));

export { reachableOnTheCommittedKernel, stealableOnTheCommittedKernel };

/** At least one exit and a backup are committed: a vault that has used the profile it was born in. */
export const fullyCommitted = (s: VaultState): boolean =>
  (s.exit0 !== "none" || s.exit1 !== "none") && s.backup !== "none";

/**
 * THE FLOOR OF THIS DESIGN. Every committed outcome is dead and W has failed: no good exit, no usable backup. An
 * asset can only move to a destination some authority chose. W cannot choose, nothing it chose works, and a classical
 * authority is not allowed to choose. So nothing moves, on any kernel that keeps that last rule.
 */
export const everyCommittedOutcomeIsDead = (s: VaultState): boolean =>
  !profileWorks(s) && !goodExitCommitted(s) && !recoveryWorks(s);

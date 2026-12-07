/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE TOOLING — NOT PRODUCTION.
 *
 * A MODEL OF TWO QUESTIONS, AND NOTHING ELSE. For a vault of the committed-authority successor on an armed floor:
 *
 *   1. REACHABLE: can its honest principals still move the admitted asset out of it, by any sequence of acts?
 *   2. STEALABLE: can an adversary holding EVERY CLASSICAL KEY, and no second factor, direct the asset or the
 *      credential to itself?
 *
 * It is six facts about the vault and two formulas. It exists so the asset trap that commitments create is a counted
 * set of states rather than a paragraph, and so "this mitigation removes it" is a statement about that set.
 * test/Gen2CommittedAuthorityModel.test.ts drives the real kernel through every state and requires the kernel's
 * answer to both questions to be the model's.
 *
 * WHAT THE MODEL LEAVES OUT, DELIBERATELY.
 *   - TIME, AND AN ADVERSARY RACING THE HOLDER. A state is where the vault can END UP, not how long it takes. A
 *     forced binding or a renewed recovery that DELAYS an exit is measured in test/Gen2CommittedAuthority.test.ts.
 *   - HISTORY. A state has no trigger already pulled in it. A binding made, or a recovery started, BEFORE a
 *     commitment existed is not undone by the commitment, and STEALABLE says nothing about a vault that entered
 *     the profile with one pending. The same test file measures that as well.
 *   - The policy plane, containment, native value and unadmitted tokens: none opens or closes a path counted here.
 *   - CRYPTOGRAPHY. STEALABLE assumes the second factor is one the adversary cannot produce. Under the one verifier
 *     class the Generation-2 root creates, which checks an attestor's ECDSA signature, that assumption is false
 *     and every state is stealable.
 */

/** A committed exit slot: empty, a destination that works, or one that cannot take the asset. */
export type Exit = "none" | "good" | "bad";

/**
 * The committed backup credential:
 *   - `none`: the vault is outside the committed-recovery profile;
 *   - `same-verifier`: committed under the vault's own verifier, so it dies with it;
 *   - `other-verifier`: committed under an independent verifier that still answers;
 *   - `lost`: committed under an independent verifier, and nobody holds its keys any more.
 */
export type Backup = "none" | "same-verifier" | "other-verifier" | "lost";

/**
 * What the holder still holds of the ACTIVE credential:
 *   - `held`: both factors;
 *   - `second-factor-lost`: the ECDSA key only, so the floor still signs and the whole profile does not;
 *   - `floor-lost`: not the ECDSA key, so neither the floor nor the whole profile signs.
 */
export type Keys = "held" | "second-factor-lost" | "floor-lost";

export interface VaultState {
  readonly exit0: Exit;
  readonly exit1: Exit;
  readonly backup: Backup;
  readonly keys: Keys;
  /** The vault's verifier answers. */
  readonly verifierAlive: boolean;
  /** Enough honest guardians can sign. */
  readonly quorumAvailable: boolean;
}

const EXITS: Exit[] = ["none", "good", "bad"];
const BACKUPS: Backup[] = ["none", "same-verifier", "other-verifier", "lost"];
const KEYS: Keys[] = ["held", "second-factor-lost", "floor-lost"];

/** Every state: 3 x 3 x 4 x 3 x 2 x 2 = 432. */
export const ALL_STATES: VaultState[] = EXITS.flatMap((exit0) =>
  EXITS.flatMap((exit1) =>
    BACKUPS.flatMap((backup) =>
      KEYS.flatMap((keys) =>
        [true, false].flatMap((verifierAlive) =>
          [true, false].map((quorumAvailable) => ({ exit0, exit1, backup, keys, verifierAlive, quorumAvailable })),
        ),
      ),
    ),
  ),
);

export const anyExitCommitted = (s: VaultState): boolean => s.exit0 !== "none" || s.exit1 !== "none";

/** FAILURE CLASS 1 is its negation: the holder passes the whole profile, so it spends and can replace a commitment. */
export const profileWorks = (s: VaultState): boolean => s.verifierAlive && s.keys === "held";

/** A destination the migration trigger may bind can take the asset. */
export const exitOpen = (s: VaultState): boolean => !anyExitCommitted(s) || s.exit0 === "good" || s.exit1 === "good";

/** FAILURE CLASS 2 is its negation: the migration trigger takes the quorum AND the floor, and leads somewhere. */
export const exitWorks = (s: VaultState): boolean => s.quorumAvailable && s.keys !== "floor-lost" && exitOpen(s);

/** The recovery trigger can install a credential the holder controls, under a verifier that answers. */
export const recoveryOpen = (s: VaultState): boolean =>
  s.backup === "none" || s.backup === "other-verifier" || (s.backup === "same-verifier" && s.verifierAlive);

/** FAILURE CLASS 3 is its negation: the recovery trigger takes the quorum alone. */
export const recoveryWorks = (s: VaultState): boolean => s.quorumAvailable && recoveryOpen(s);

/** QUESTION 1. Any one of the three is enough. */
export const reachable = (s: VaultState): boolean => profileWorks(s) || exitWorks(s) || recoveryWorks(s);

/**
 * QUESTION 2. The adversary forges the credential's ECDSA signature and every guardian's. It can therefore pull both
 * triggers. A trigger that still CHOOSES, because nothing was committed for it, is the theft:
 *   - no exit committed: it binds its own destination;
 *   - no backup committed: it recovers the vault to its own credential, under a verifier that accepts its own keys.
 * It cannot commit, replace or revoke, and it cannot retire. Nothing the honest side has lost or kept changes any of
 * this: the adversary's keys are its own copies.
 */
export const stealable = (s: VaultState): boolean => !anyExitCommitted(s) || s.backup === "none";

/**
 * WHY A TRAPPED STATE IS TRAPPED.
 *   - `inherited`: the profile does not work and there is no quorum. The lapse kernel is trapped there too.
 *   - `committed`: the quorum is available, and the profile, the exit and the recovery have all failed. THIS KERNEL
 *     ADDS THESE: on the lapse kernel the quorum would simply install a new credential.
 */
export type Trap = "not-trapped" | "inherited" | "committed";

export const trap = (s: VaultState): Trap =>
  reachable(s) ? "not-trapped" : s.quorumAvailable ? "committed" : "inherited";

/** The same vault on the lapse kernel, which has no commitments: both triggers choose freely. */
export const onTheLapseKernel = (s: VaultState): VaultState => ({ ...s, exit0: "none", exit1: "none", backup: "none" });

export const describeState = (s: VaultState): string =>
  `exits ${s.exit0}/${s.exit1}, backup ${s.backup}, keys ${s.keys}, verifier ${
    s.verifierAlive ? "alive" : "dead"
  }, quorum ${s.quorumAvailable ? "available" : "unavailable"}`;

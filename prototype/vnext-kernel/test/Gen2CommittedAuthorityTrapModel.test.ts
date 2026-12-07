/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION.
 *
 * THE ASSET TRAP THAT COMMITMENTS CREATE, COUNTED. generation-2-committed-authority/model.ts states when a vault's
 * assets can still leave it and when an adversary holding every classical key can take them. This suite enumerates all
 * 432 states of that model and pins what follows: which states are trapped, which of those this kernel ADDS, what each
 * mitigation removes, and in which trapped states the model's adversary is refused as well.
 *
 * THE MODEL IS NOT TRUSTED HERE. generation-2-committed-authority/test/Gen2CommittedAuthorityModel.test.ts drives the
 * real kernel through every one of the 432 states and requires its answers to be the model's. This file is the
 * arithmetic on a model that suite has checked; CA-6 of test/Gen2CommittedAuthority.test.ts reproduces the trap and
 * both mitigations on the kernel in the prototype suite's own run.
 */
import { expect } from "chai";

import {
  ALL_STATES,
  anyExitCommitted,
  describeState,
  exitWorks,
  onTheLapseKernel,
  profileWorks,
  reachable,
  recoveryWorks,
  stealable,
  trap,
  type VaultState,
} from "../generation-2-committed-authority/model.js";

const key = (s: VaultState): string => describeState(s);
const where = (f: (s: VaultState) => boolean): VaultState[] => ALL_STATES.filter(f);
const committedTraps = (): VaultState[] => where((s) => trap(s) === "committed");

describe("Generation-2 committed authority — the asset trap, as a counted set of states", function () {
  it("the model has 432 states, and where the whole profile works every one of them is reachable", function () {
    expect(ALL_STATES).to.have.length(432);
    expect(new Set(ALL_STATES.map(key)).size, "all distinct").to.equal(432);
    expect(where(profileWorks)).to.have.length(72);
    expect(where((s) => profileWorks(s) && !reachable(s))).to.deep.equal([]);
  });

  it("222 states are trapped: 180 the lapse kernel has too, and exactly 42 that commitments add", function () {
    expect(where((s) => !reachable(s))).to.have.length(222);
    expect(where((s) => trap(s) === "inherited")).to.have.length(180);
    // The inherited ones are the whole of "the profile does not work and there is no quorum", whatever was committed.
    expect(where((s) => trap(s) === "inherited").map(key)).to.deep.equal(
      where((s) => !profileWorks(s) && !s.quorumAvailable).map(key),
    );
    expect(where((s) => !profileWorks(s) && !s.quorumAvailable && reachable(onTheLapseKernel(s)))).to.deep.equal([]);

    const added = committedTraps();
    expect(added).to.have.length(42);
    // Each of them is reachable on the lapse kernel, where the quorum installs a new credential. That is the price.
    for (const s of added) expect(reachable(onTheLapseKernel(s)), key(s)).to.equal(true);
  });

  it("a trap is THREE failures at once, of the profile, of the exit and of the recovery, and one lost key can be two of them", function () {
    const added = committedTraps();
    for (const s of added) {
      expect([profileWorks(s), exitWorks(s), recoveryWorks(s)], key(s)).to.deep.equal([false, false, false]);
    }
    // By what broke the profile and the exit. Where the holder still has every key, it is the verifier that died
    // and the committed exits that are bad: the six states the design was first measured against.
    const by = (verifierAlive: boolean, keys: VaultState["keys"]): number =>
      added.filter((s) => s.verifierAlive === verifierAlive && s.keys === keys).length;
    expect(by(false, "held"), "verifier dead, exits bad, backup unusable").to.equal(6);
    expect(by(false, "second-factor-lost")).to.equal(6);
    expect(by(true, "second-factor-lost"), "the verifier is alive and the second factor is gone").to.equal(3);
    // THE ECDSA KEY IS TWO FAILURES IN ONE. It is half of the profile and it is the floor the exit trigger takes, so
    // a holder who loses it needs the backup, whatever exits are committed and whether or not the verifier lives.
    expect(by(false, "floor-lost")).to.equal(18);
    expect(by(true, "floor-lost"), "the verifier alive, a good exit committed, and still no way out").to.equal(9);
    expect(by(true, "held"), "a holder with every key and a live verifier is never trapped").to.equal(0);
    expect(
      added
        .filter((s) => !s.verifierAlive && s.keys === "held")
        .map(key)
        .sort(),
    ).to.deep.equal(
      [
        "exits bad/none, backup same-verifier, keys held, verifier dead, quorum available",
        "exits bad/none, backup lost, keys held, verifier dead, quorum available",
        "exits none/bad, backup same-verifier, keys held, verifier dead, quorum available",
        "exits none/bad, backup lost, keys held, verifier dead, quorum available",
        "exits bad/bad, backup same-verifier, keys held, verifier dead, quorum available",
        "exits bad/bad, backup lost, keys held, verifier dead, quorum available",
      ].sort(),
    );
  });

  it("repairing any ONE of the three frees the vault, and a usable backup frees it in every trapped state", function () {
    const added = committedTraps();
    for (const s of added) {
      expect(reachable({ ...s, verifierAlive: true, keys: "held" }), "the profile works: " + key(s)).to.equal(true);
      // MITIGATION 2, a backup under a verifier that answers, held by somebody. It frees all 42.
      expect(reachable({ ...s, backup: "other-verifier" }), "a usable backup: " + key(s)).to.equal(true);
    }
    // MITIGATION 1, a good fallback exit. A slot holding a bad one is replaced by it here; in the kernel that
    // replacement needs the whole profile, which is why the fallback has to be committed IN ADVANCE. It frees the
    // vault only where the holder still has the ECDSA key the trigger takes: 15 of the 42.
    const freedByAFallback = added.filter((s) => reachable({ ...s, exit1: "good" }));
    expect(freedByAFallback).to.have.length(15);
    for (const s of added) {
      expect(reachable({ ...s, exit1: "good" }), key(s)).to.equal(s.keys !== "floor-lost");
    }
  });

  it("no repair ever traps: reachability is monotone in every fact the model has", function () {
    const better = (s: VaultState): VaultState[] => [
      { ...s, verifierAlive: true },
      { ...s, quorumAvailable: true },
      { ...s, keys: "held" },
      ...(s.exit0 === "bad" ? [{ ...s, exit0: "good" as const }] : []),
      ...(s.exit1 === "bad" ? [{ ...s, exit1: "good" as const }] : []),
      ...(s.backup === "same-verifier" || s.backup === "lost" ? [{ ...s, backup: "other-verifier" as const }] : []),
    ];
    let compared = 0;
    for (const s of where(reachable)) {
      for (const t of better(s)) {
        expect(reachable(t), `${key(s)} -> ${key(t)}`).to.equal(true);
        compared++;
      }
    }
    expect(compared, "POSITIVE CONTROL: the comparison ran").to.equal(844);
  });

  it("what the commitments buy: the model's adversary is refused exactly when BOTH triggers are committed", function () {
    for (const s of ALL_STATES) {
      expect(stealable(s), key(s)).to.equal(!(anyExitCommitted(s) && s.backup !== "none"));
      expect(stealable(onTheLapseKernel(s)), "the lapse kernel, always: " + key(s)).to.equal(true);
    }
    // An exit alone leaves the recovery to choose, and a backup alone leaves the migration to choose.
    expect(where((s) => anyExitCommitted(s) && s.backup === "none" && !stealable(s))).to.deep.equal([]);
    expect(where((s) => !anyExitCommitted(s) && s.backup !== "none" && !stealable(s))).to.deep.equal([]);
    expect(where((s) => !stealable(s))).to.have.length(288);
  });

  it("NO CLASSICAL BYPASS WAS ADDED: where the adversary still gets in, a trigger was left free to choose", function () {
    // The 288 states out of the adversary's reach, sorted by what became of the honest holder.
    const safe = where((s) => !stealable(s));
    expect(safe.filter(reachable)).to.have.length(129);
    expect(safe.filter((s) => trap(s) === "committed")).to.have.length(39);
    expect(safe.filter((s) => trap(s) === "inherited")).to.have.length(120);

    // 63 trapped states are NOT out of its reach. In each a trigger still chooses, so the adversary forges what the
    // honest side has lost and takes the vault, exactly as it would on the lapse kernel: 60 of them inherited, and
    // 3 of the 42, where no exit is committed and the holder lost the ECDSA key the adversary can still produce.
    const takenWhileTrapped = where((s) => !reachable(s) && stealable(s));
    expect(takenWhileTrapped).to.have.length(63);
    expect(takenWhileTrapped.filter((s) => trap(s) === "inherited")).to.have.length(60);
    const three = takenWhileTrapped.filter((s) => trap(s) === "committed");
    expect(three).to.have.length(3);
    for (const s of three) {
      expect([anyExitCommitted(s), s.keys], key(s)).to.deep.equal([false, "floor-lost"]);
    }
    for (const s of takenWhileTrapped) expect(stealable(onTheLapseKernel(s)), key(s)).to.equal(true);
  });
});

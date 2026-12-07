/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION.
 *
 * ASSET LIVENESS ON THE AUTHORITY-CLOSURE KERNEL, COUNTED, beside the two kernels before it.
 * generation-2-authority-closure/model.ts states when a vault's assets can still leave it and when an adversary
 * holding every classical key can take them, over the same 432 states the committed-authority model counts. This
 * suite pins what follows: how many states each kernel traps, which ones this kernel frees and which it does not, and
 * that the ones it does not free are the floor of any design in which a classical authority never chooses.
 *
 * THE MODEL IS NOT TRUSTED HERE. generation-2-authority-closure/test/Gen2AuthorityClosureModel.test.ts drives the real
 * kernel through every one of the 432 states and requires its answers to be the model's. This file is the arithmetic
 * on a model that suite has checked; AC-5 of test/Gen2AuthorityClosure.test.ts reproduces the floor and each path out
 * on the kernel in the prototype suite's own run.
 */
import { expect } from "chai";

import {
  ALL_STATES,
  describeState,
  everyCommittedOutcomeIsDead,
  exitWorks,
  fullyCommitted,
  goodExitCommitted,
  profileWorks,
  reachable,
  reachableOnD1,
  reachableOnTheCommittedKernel,
  recoveryWorks,
  stealable,
  stealableOnD1,
  stealableOnTheCommittedKernel,
  type VaultState,
} from "../generation-2-authority-closure/model.js";

const key = (s: VaultState): string => describeState(s);
const where = (f: (s: VaultState) => boolean): VaultState[] => ALL_STATES.filter(f);
const committedKernelTrap = (s: VaultState): boolean => !reachableOnTheCommittedKernel(s) && s.quorumAvailable;

describe("Generation-2 authority closure — asset liveness, as a counted set of states", function () {
  it("the adversary takes the vault in no state: 0 of 432, where the checkpoint gave it 144 and the D1 profile all of them", function () {
    expect(ALL_STATES).to.have.length(432);
    expect(where(stealable)).to.deep.equal([]);
    expect(where(stealableOnTheCommittedKernel)).to.have.length(144);
    expect(where(stealableOnD1)).to.have.length(432);
  });

  it("and the assets can leave in MORE states than on either kernel before it: 263, against 210 and 252", function () {
    expect(where(reachable)).to.have.length(263);
    expect(where(reachableOnTheCommittedKernel)).to.have.length(210);
    expect(where(reachableOnD1)).to.have.length(252);
  });

  it("a vault is reachable exactly when W works, or a committed exit works with the quorum, or the committed backup works", function () {
    // The formula is the model's own, so it is not re-asserted here: the kernel is held to it, state by state, in
    // generation-2-authority-closure/test/Gen2AuthorityClosureModel.test.ts. What each path is worth by itself:
    expect(where(profileWorks)).to.have.length(72);
    expect(where(recoveryWorks), "the backup's recovery asks for no quorum").to.have.length(162);
    expect(where((s) => recoveryWorks(s) && !s.quorumAvailable)).to.have.length(81);
    expect(where(exitWorks), "the exit asks for no key of the credential's").to.have.length(120);
    expect(where((s) => exitWorks(s) && s.keys === "floor-lost")).to.have.length(40);
  });

  it("of the 42 states the checkpoint's commitments trapped, 15 are freed and 27 are the floor", function () {
    const before = where(committedKernelTrap);
    expect(before).to.have.length(42);
    expect(before.filter(reachable)).to.have.length(15);
    const kept = before.filter((s) => !reachable(s));
    expect(kept).to.have.length(27);
    for (const s of kept) expect(everyCommittedOutcomeIsDead(s), key(s)).to.equal(true);
    // The 15: the holder had lost the credential's ECDSA key, and a good exit was committed all along.
    for (const s of before.filter(reachable)) {
      expect([s.keys, goodExitCommitted(s)], key(s)).to.deep.equal(["floor-lost", true]);
    }
  });

  it("THE FLOOR: every state this kernel traps has no working committed exit it can pull and no working backup, and W has failed", function () {
    const trapped = where((s) => !reachable(s));
    expect(trapped).to.have.length(169);
    // 104 of them are the floor proper: every committed outcome is dead, quorum or no quorum.
    expect(where(everyCommittedOutcomeIsDead)).to.have.length(104);
    for (const s of where(everyCommittedOutcomeIsDead)) expect(reachable(s), key(s)).to.equal(false);
    // The other 65 have a good exit committed and nobody to pull its trigger: the quorum is gone.
    const noOneToPull = trapped.filter((s) => !everyCommittedOutcomeIsDead(s));
    expect(noOneToPull).to.have.length(65);
    for (const s of noOneToPull) {
      expect([goodExitCommitted(s), s.quorumAvailable, recoveryWorks(s), profileWorks(s)], key(s)).to.deep.equal([
        true,
        false,
        false,
        false,
      ]);
    }
  });

  it("a vault that used its profile, one exit and a backup committed, is trapped in 88 of 288 states, against 159 and 120", function () {
    const full = where(fullyCommitted);
    expect(full).to.have.length(288);
    expect(full.filter((s) => !reachable(s))).to.have.length(88);
    expect(full.filter((s) => !reachableOnTheCommittedKernel(s))).to.have.length(159);
    expect(full.filter((s) => !reachableOnD1(s))).to.have.length(120);
    expect(
      full.filter((s) => !reachable(s) && s.quorumAvailable),
      "with the quorum available",
    ).to.have.length(24);
    expect(
      full.filter((s) => !reachable(s) && !s.quorumAvailable),
      "with it gone",
    ).to.have.length(64);
    // 56 of those 288 are reachable here and trapped under D1: no quorum, and a backup that works.
    expect(full.filter((s) => reachable(s) && !reachableOnD1(s))).to.have.length(56);
  });

  it("a WELL-FORMED vault, a good exit and a backup under a verifier that does not fail with W, is never trapped: 0 of 60, against 25 and 25", function () {
    const wellFormed = where((s) => goodExitCommitted(s) && s.backup === "other-verifier");
    expect(wellFormed).to.have.length(60);
    expect(wellFormed.filter((s) => !reachable(s))).to.deep.equal([]);
    expect(wellFormed.filter((s) => !reachableOnTheCommittedKernel(s))).to.have.length(25);
    expect(wellFormed.filter((s) => !reachableOnD1(s))).to.have.length(25);
  });

  it("WHAT THE PROFILE COSTS: 52 states are reachable under D1 and trapped here, and in every one a classical choice is what D1 would use", function () {
    const cost = where((s) => !reachable(s) && reachableOnD1(s));
    expect(cost).to.have.length(52);
    // Under D1 the quorum is available in each and would install a credential or name a destination of its choosing.
    for (const s of cost)
      expect([s.quorumAvailable, everyCommittedOutcomeIsDead(s)], key(s)).to.deep.equal([true, true]);
    // 24 of them belong to a vault that committed both outcomes; the other 28 to one that left a trigger empty,
    // which in this profile is shut and under D1 was open.
    expect(cost.filter(fullyCommitted)).to.have.length(24);
    expect(cost.filter((s) => !fullyCommitted(s))).to.have.length(28);
    // What it buys back: 63 states D1 traps and this kernel does not, by the backup's own recovery.
    const gain = where((s) => reachable(s) && !reachableOnD1(s));
    expect(gain).to.have.length(63);
    for (const s of gain) expect([s.quorumAvailable, recoveryWorks(s)], key(s)).to.deep.equal([false, true]);
  });

  it("no repair ever traps: reachability is monotone in every fact the model has", function () {
    const better = (s: VaultState): VaultState[] => [
      { ...s, verifierAlive: true },
      { ...s, quorumAvailable: true },
      { ...s, keys: "held" },
      ...(s.exit0 !== "good" ? [{ ...s, exit0: "good" as const }] : []),
      ...(s.exit1 !== "good" ? [{ ...s, exit1: "good" as const }] : []),
      ...(s.backup !== "other-verifier" ? [{ ...s, backup: "other-verifier" as const }] : []),
    ];
    let compared = 0;
    for (const s of where(reachable)) {
      for (const t of better(s)) {
        expect(reachable(t), `${key(s)} -> ${key(t)}`).to.equal(true);
        compared++;
      }
    }
    expect(compared, "POSITIVE CONTROL: the comparison ran").to.be.greaterThan(1_000);
  });
});

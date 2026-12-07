/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION.
 *
 * COMMITTED AUTHORITY CHANGES WHO CAN DO WHAT IN DECLARED PLACES, AND THE REPOSITORY'S OWN AUTHORITY CHECKER IS WHAT
 * SAYS SO. This suite hands the successor's statements to the real Generation-2 census
 * (generation-2/authority/census.ts, which runs authority/check.ts unmodified) in place of the candidate's, and
 * requires its findings to be the declared delta and nothing else:
 *
 *   - two functions are new, and the checker itself observes each behind the whole profile before its first write,
 *     and `commitRecovery` behind the backup's possession as well, in the order a rotation takes them;
 *   - `retire` is reached through the quorum and the whole profile, where the lapse kernel had the quorum and the
 *     floor;
 *   - `setVerifier` gains two state effects and one statement the tracer cannot place, declared as an exception.
 *
 * Against the candidate's manifest that is, correctly, NEW_AUTHORITY_SURFACE_REQUIRES_REVIEW: the census is doing its
 * job, and this pull request submits the new surface for that review. Against the successor's manifest the same checker passes
 * every function.
 *
 * WHAT IT DOES NOT ESTABLISH. The checker traces gates, state effects and external calls in source. It says a gate
 * named `_authorise` stands before the first write. It does not say what `_authorise` is worth: that depends on the
 * verifier it calls, and the one admitted verifier class checks an attestor's ECDSA signature. It does not judge when
 * a guard applies either: that a committed outcome restricts a trigger is argued by test/Gen2CommittedAuthority.test.ts
 * and the mutants. And it is not the Generation-2 census receipt, which stays the candidate's.
 */
import { expect } from "chai";
import fs from "node:fs";

import { runCheck } from "../authority/check.js";
import { GEN2_KERNEL } from "../generation-2/compile.js";
import {
  checkerManifest,
  compiledForChecker,
  loadGen2Manifest,
  runGen2Census,
  type Gen2Manifest,
} from "../generation-2/authority/census.js";
import { LAPSE_KERNEL, lapseSource } from "../generation-2-binding-lapse/compile.js";
import {
  COMMITTED_KERNEL,
  COMMITTED_ROOT,
  committedSource,
  committedUnit,
} from "../generation-2-committed-authority/compile.js";

const KERNEL_FILE = "VaultKernelGen2Prototype.sol";
const RETIRE_PERMISSIONLESS = `${GEN2_KERNEL}:a4874d77`;
const RETIRE = `${GEN2_KERNEL}:f4ebf39b`;
const COMMIT_EXIT = `${GEN2_KERNEL}:ced362bc`;
const COMMIT_RECOVERY = `${GEN2_KERNEL}:08d6aaab`;
const SET_VERIFIER = `${GEN2_KERNEL}:35fae3fb`;
const RETIRE_SIGNATURE = "retire(QuorumProof,uint256,uint64,bytes,bytes,bytes)";
const COMMIT_EXIT_SIGNATURE = "commitExit(uint256,Destination,uint256,uint64,bytes,bytes,bytes)";
const COMMIT_RECOVERY_SIGNATURE = "commitRecovery(CredentialChange,address,uint256,uint64,bytes,bytes,bytes)";
const SET_VERIFIER_SIGNATURE = "setVerifier(address,SecurityFloor,uint256,uint64,bytes,bytes,bytes)";

/** A successor under the candidate's contract name: the census and its factory key on that name. */
const asCandidate = (source: string, name: string): Record<string, string> => ({
  [KERNEL_FILE]: source.split(name).join(GEN2_KERNEL),
});
const committed = (): Record<string, string> => asCandidate(committedSource(), COMMITTED_KERNEL);
const lapse = (): Record<string, string> => asCandidate(lapseSource(), LAPSE_KERNEL);

/** The successor's manifest: the candidate's, with one function re-declared, two added and one exception declared. */
function successorManifest(): Gen2Manifest {
  const manifest = loadGen2Manifest();
  const entries = { ...manifest.entries };
  const setVerifier = entries[SET_VERIFIER]!;
  expect(setVerifier.signature, "the candidate declares setVerifier").to.equal(SET_VERIFIER_SIGNATURE);
  expect(setVerifier.orderingExceptionReason, "with no exception").to.equal(null);
  expect(entries[RETIRE_PERMISSIONLESS]?.signature, "and a permissionless retire()").to.equal("retire()");
  delete entries[RETIRE_PERMISSIONLESS];

  entries[RETIRE] = {
    signature: RETIRE_SIGNATURE,
    outcomes: ["CONTAINMENT_OR_SAFE_STATE_CHANGE"],
    expectedMechanisms: ["QUORUM", "HYBRID"],
    expectedCut:
      "k + min(2,k) on a floor that mandates PQ; k+1 on an ECDSA-only floor. A count of signing parties, not a strength",
    orderingExceptionReason: null,
    callerDiscretion:
      "whether and when to submit, inside the binding's window; the binding retired is signed by both principals",
    justification:
      "The binding's own conjunction after BIND_DELAY (architecture section 22 D2), with the credential's whole " +
      "active profile where the lapse successor took the floor. Retirement serves no exit, so it has no reason to " +
      "avoid the plane, and it is the only way into the terminal state. The only writer of RETIRED.",
  };
  entries[COMMIT_EXIT] = {
    signature: COMMIT_EXIT_SIGNATURE,
    outcomes: ["MIGRATION"],
    expectedMechanisms: ["HYBRID"],
    expectedCut: setVerifier.expectedCut,
    orderingExceptionReason: null,
    callerDiscretion: "whether and when to submit; the slot and the destination are signed",
    justification:
      "Destination selection (architecture section 22 D2), made in advance by the credential's whole active " +
      "profile. It moves nothing and binds nothing: bindMigration still takes the quorum and the floor, and while " +
      "any exit is committed it accepts a committed destination and no other. The taxonomy has no outcome for a " +
      "commitment; MIGRATION is the decision this act is half of.",
  };
  entries[COMMIT_RECOVERY] = {
    signature: COMMIT_RECOVERY_SIGNATURE,
    outcomes: ["RECOVERY_START"],
    expectedMechanisms: ["HYBRID", "POSSESSION_PROOF"],
    expectedCut: setVerifier.expectedCut,
    orderingExceptionReason: null,
    callerDiscretion: "whether and when to submit; the backup and its verifier are signed",
    justification:
      "Selection of the recovery outcome, made in advance by the credential's whole active profile, with possession " +
      "then asked of the backup as the live floor would ask it at execution. It starts nothing: initiateRecovery " +
      "still takes the quorum, and while a backup is committed it accepts that proposal and no other. The possession " +
      "gate is skipped for a revocation, which names no backup; the profile gate is not. The taxonomy has no outcome " +
      "for a commitment; RECOVERY_START is the decision this act restricts.",
  };
  entries[SET_VERIFIER] = {
    ...setVerifier,
    orderingExceptionReason:
      "`if (!securityFloor.requirePq && floor.requirePq) _voidCommitments();` holds an effect-bearing call, so the " +
      "tracer reports the statement UNRESOLVED. Verified: it stands after `_authorise` and after `_consume`, it " +
      "contains no gate and none is expected, and on the arming edge it zeroes the three commitment words and " +
      "emits CommitmentsVoided, and does nothing else.",
    justification:
      setVerifier.justification +
      " COMMITTED-AUTHORITY DELTA: on the arming edge, which is taken with the ECDSA key alone, it also zeroes " +
      "every commitment that key made. Mechanism and cut are unchanged.",
  };
  return { ...manifest, entries };
}

describe("Generation-2 committed authority — the authority delta, by the repository's own checker", function () {
  this.timeout(300_000);

  it("on the successor, against the candidate's manifest, the census reports exactly the declared delta", function () {
    const base = runGen2Census({ overrides: lapse() });
    const census = runGen2Census({ overrides: committed() });
    expect(census.derivedVerdict.verdict).to.equal("NEW_AUTHORITY_SURFACE_REQUIRES_REVIEW");

    const failed = census.checker.rows.filter(
      (r) => r.verdict !== "PASS" && r.verdict !== "PASS_WITH_DECLARED_EXCEPTION",
    );
    expect(failed.map((r) => [r.key, r.verdict]).sort()).to.deep.equal(
      [
        [COMMIT_EXIT, "UNCLASSIFIED_EXTERNAL_STATE_CHANGE"],
        [COMMIT_RECOVERY, "UNCLASSIFIED_EXTERNAL_STATE_CHANGE"],
        [RETIRE, "UNCLASSIFIED_EXTERNAL_STATE_CHANGE"],
        [RETIRE_PERMISSIONLESS, "STALE_MANIFEST_ENTRY"],
        [SET_VERIFIER, "UNRESOLVED_ORDERING_NO_EXCEPTION"],
      ].sort(),
    );

    // What the checker itself observes on each changed function, with no manifest to lean on.
    const row = (key: string) => census.checker.rows.find((r) => r.key === key)!;
    expect(row(COMMIT_EXIT).observedMechanisms, "commitExit: the whole profile").to.deep.equal(["HYBRID"]);
    expect(row(COMMIT_RECOVERY).observedMechanisms, "commitRecovery: the whole profile, then possession").to.deep.equal(
      ["HYBRID", "POSSESSION_PROOF"],
    );
    expect(row(RETIRE).observedMechanisms, "retire: the quorum, then the whole profile").to.deep.equal([
      "QUORUM",
      "HYBRID",
    ]);
    expect(row(SET_VERIFIER).observedMechanisms, "setVerifier: as before").to.deep.equal(["HYBRID"]);
    for (const key of [COMMIT_EXIT, COMMIT_RECOVERY, RETIRE]) {
      expect(row(key).observedUnresolved, `${key}: nothing the tracer could not place`).to.equal(false);
    }
    expect(row(SET_VERIFIER).observedUnresolved, "setVerifier: a statement the tracer cannot place").to.equal(true);

    // State effects: each new word has the writers the derivation suite names, and no other function gained one.
    const effects = (c: typeof census): Record<string, string[]> =>
      Object.fromEntries(
        c.comparisonWithGeneration1
          .filter((r) => r.signatureGen2 !== null)
          .map((r) => [r.signatureGen2!, r.stateEffectsGen2]),
      );
    const now = effects(census);
    const before = effects(base);
    expect(now[COMMIT_EXIT_SIGNATURE]).to.deep.equal(["exitCommitments", "nonces"]);
    expect(now[COMMIT_RECOVERY_SIGNATURE]).to.deep.equal(["nonces", "recoveryCommitment"]);
    expect(now[RETIRE_SIGNATURE]).to.deep.equal(["nonces", "safeState"]);
    expect(now[SET_VERIFIER_SIGNATURE]).to.deep.equal([
      "exitCommitments",
      "nonces",
      "pqVerifier",
      "recoveryCommitment",
      "securityFloor",
    ]);
    const untouched = Object.keys(now).filter(
      (s) => ![COMMIT_EXIT_SIGNATURE, COMMIT_RECOVERY_SIGNATURE, RETIRE_SIGNATURE, SET_VERIFIER_SIGNATURE].includes(s),
    );
    expect(untouched.length, "POSITIVE CONTROL: the comparison saw the rest of the kernel").to.be.greaterThan(10);
    for (const signature of untouched) {
      expect(now[signature], `${signature}: state effects as on the lapse kernel`).to.deep.equal(before[signature]);
    }

    // Every other function is gated exactly as on the lapse kernel.
    const mechanisms = (c: typeof census): Record<string, string[]> =>
      Object.fromEntries(
        c.comparisonWithGeneration1
          .filter((r) => r.signatureGen2 !== null && !r.signatureGen2.startsWith("retire("))
          .map((r) => [r.signatureGen2!, r.mechanismsGen2]),
      );
    const gated = mechanisms(census);
    delete gated[COMMIT_EXIT_SIGNATURE];
    delete gated[COMMIT_RECOVERY_SIGNATURE];
    expect(gated).to.deep.equal(mechanisms(base));

    // The new external edges are signature checks and the admissibility question, all of them static.
    const added = census.effectSurface.newEdges.added.filter((e) => !base.effectSurface.newEdges.added.includes(e));
    expect(added.sort()).to.deep.equal(
      [
        "commitExit -> interface.IKernelPQVerifier.verify",
        "commitExit -> precompile.ecrecover",
        "commitRecovery -> interface.IKernelPQVerifier.verify",
        "commitRecovery -> interface.IKernelVerifierAuthority.isAdmissibleVerifier",
        "commitRecovery -> precompile.ecrecover",
        "retire -> interface.IKernelPQVerifier.verify",
      ].sort(),
    );
    expect(census.effectSurface.newEdges.removed).to.deep.equal(base.effectSurface.newEdges.removed);

    // No new principal, by any route the census looks along: nothing keys on the caller, and no address is held.
    expect(census.principals.callerIdentityUsesKernel, "no decision keys on who is calling").to.deep.equal([]);
    expect(census.principals.addressHoldersGen2).to.deep.equal(base.principals.addressHoldersGen2);
    expect(census.viewSurface).to.deep.equal(base.viewSurface);
  });

  it("against the successor's manifest the checker passes every function, with setVerifier's exception declared", function () {
    const report = runCheck({
      compiled: compiledForChecker(committed()),
      manifest: checkerManifest(successorManifest()),
      skipProvenance: true,
    });
    expect(report.summary.failed).to.equal(0);
    expect(report.summary.total, "the lapse kernel's functions and two more").to.equal(20);
    expect(report.summary.byVerdict).to.deep.equal({ PASS: 17, PASS_WITH_DECLARED_EXCEPTION: 3 });

    // The checker's full rows: on each changed function every gate stands before the first effect, and the one
    // statement it cannot place is setVerifier's, which passes on its declared exception and on nothing else.
    const bySelector = (selector: string) => report.rows.find((r) => r.key.endsWith(":" + selector))!;
    for (const selector of ["ced362bc", "08d6aaab", "f4ebf39b", "35fae3fb"]) {
      expect(bySelector(selector).observedOrderOk, `${selector}: no gate after an effect`).to.equal(true);
    }
    for (const selector of ["ced362bc", "08d6aaab", "f4ebf39b"]) {
      expect(bySelector(selector).verdict, selector).to.equal("PASS");
    }
    expect(bySelector("35fae3fb").observedUnresolvedReasons, "setVerifier: the one statement").to.have.length(1);
    expect(bySelector("35fae3fb").verdict).to.equal("PASS_WITH_DECLARED_EXCEPTION");
  });

  it("NEGATIVE CONTROL: a manifest that understates any of the three gates does not pass", function () {
    const manifest = successorManifest();
    const understated: [string, Gen2Manifest["entries"][string]["expectedMechanisms"]][] = [
      [COMMIT_EXIT, []],
      [COMMIT_RECOVERY, ["HYBRID"]],
      [RETIRE, ["QUORUM", "FLOOR_ONLY"]],
    ];
    for (const [key, expectedMechanisms] of understated) {
      const lying = {
        ...manifest,
        entries: { ...manifest.entries, [key]: { ...manifest.entries[key]!, expectedMechanisms } },
      };
      const report = runCheck({
        compiled: compiledForChecker(committed()),
        manifest: checkerManifest(lying),
        skipProvenance: true,
      });
      expect(report.summary.failed, `${key} declared as ${JSON.stringify(expectedMechanisms)}`).to.be.greaterThan(0);
    }
    const undeclared = {
      ...manifest,
      entries: {
        ...manifest.entries,
        [SET_VERIFIER]: { ...manifest.entries[SET_VERIFIER]!, orderingExceptionReason: null },
      },
    };
    const noException = runCheck({
      compiled: compiledForChecker(committed()),
      manifest: checkerManifest(undeclared),
      skipProvenance: true,
    });
    expect(noException.summary.failed, "an undeclared unresolved statement is a failure").to.be.greaterThan(0);
  });

  it("the candidate record has one authority row for every state-changing function of the successor, and none for a function it lacks", function () {
    const abi = committedUnit().abi as { type: string; name?: string; stateMutability?: string }[];
    const changing = abi
      .filter((e) => e.type === "function" && (e.stateMutability === "nonpayable" || e.stateMutability === "payable"))
      .map((e) => e.name!);
    if (abi.some((e) => e.type === "receive")) changing.push("receive");
    expect(changing, "POSITIVE CONTROL: the list was read from a real ABI").to.include.members([
      "execute",
      "bindMigration",
      "commitExit",
      "commitRecovery",
      "retire",
    ]);

    const text = fs.readFileSync(`${COMMITTED_ROOT}/COMMITTED_AUTHORITY_CANDIDATE.md`, "utf8").split("\r\n").join("\n");
    const section = text.slice(text.indexOf("\n## 4. "), text.indexOf("\n## 5. "));
    expect(section.length, "section 4 was found").to.be.greaterThan(1_000);
    const rows = [...section.matchAll(/^\| `(\w+)`\s*\|/gm)].map((m) => m[1]!);
    expect([...rows].sort(), "one row per function").to.deep.equal([...changing].sort());
  });
});

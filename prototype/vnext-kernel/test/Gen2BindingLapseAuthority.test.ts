/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION.
 *
 * THE BINDING LAPSE CHANGES WHO CAN DO WHAT IN ONE DECLARED PLACE, AND THE REPOSITORY'S OWN AUTHORITY CHECKER IS
 * WHAT SAYS SO. This suite hands the successor's statements to the real Generation-2 census
 * (generation-2/authority/census.ts, which runs authority/check.ts unmodified) in place of the candidate's, and
 * requires its findings to be the declared delta and nothing else:
 *
 *   - the candidate's permissionless `retire()` is gone, so the candidate's manifest names a function that no longer
 *     exists;
 *   - a `retire` that takes the guardian quorum and the credential's floor is new, and no manifest classifies it yet.
 *
 * Against the candidate's manifest that is, correctly, NEW_AUTHORITY_SURFACE_REQUIRES_REVIEW: the census is doing its
 * job, and this pull request is the review it asks for. Against the successor's manifest, which is the candidate's
 * with that one function re-declared, the same checker passes every function.
 *
 * WHAT IT DOES NOT ESTABLISH. The checker traces gates, state effects and external calls in source. It does not
 * judge when a gate applies: that a lapsed binding stops refusing is argued by test/Gen2BindingLapse.test.ts and the
 * mutants. It checks no sentence of AUTHORITY_INVENTORY.md beyond the existence of a row per function. And it is not
 * the Generation-2 census receipt, which stays the candidate's.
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
import { LAPSE_KERNEL, LAPSE_ROOT, lapseSource, lapseUnit } from "../generation-2-binding-lapse/compile.js";

const KERNEL_FILE = "VaultKernelGen2Prototype.sol";
const RETIRE_PERMISSIONLESS = `${GEN2_KERNEL}:a4874d77`;
const RETIRE_SIGNED = `${GEN2_KERNEL}:99c120cf`;
const RETIRE_SIGNED_SIGNATURE = "retire(QuorumProof,uint256,uint64,bytes)";

/** The successor under the candidate's contract name: the census and its factory key on that name. */
const successorAsCandidate = (): Record<string, string> => ({
  [KERNEL_FILE]: lapseSource().split(LAPSE_KERNEL).join(GEN2_KERNEL),
});

/** The successor's manifest: the candidate's, with `retire` re-declared as what it now is. */
function successorManifest(): Gen2Manifest {
  const manifest = loadGen2Manifest();
  const entries = { ...manifest.entries };
  const bind = Object.values(entries).find((e) => e.signature.startsWith("bindMigration("))!;
  expect(entries[RETIRE_PERMISSIONLESS]?.signature, "the candidate declares retire()").to.equal("retire()");
  expect(entries[RETIRE_PERMISSIONLESS]?.expectedMechanisms, "as permissionless").to.deep.equal([]);
  delete entries[RETIRE_PERMISSIONLESS];
  entries[RETIRE_SIGNED] = {
    signature: RETIRE_SIGNED_SIGNATURE,
    outcomes: ["CONTAINMENT_OR_SAFE_STATE_CHANGE"],
    expectedMechanisms: bind.expectedMechanisms,
    expectedCut: bind.expectedCut,
    orderingExceptionReason: null,
    callerDiscretion:
      "whether and when to submit, inside the binding's window; the binding retired is signed by both principals",
    justification:
      "The binding's own conjunction, after BIND_DELAY, over this binding's destination, code hash and boundAt " +
      "(architecture section 22 D2). The only writer of RETIRED. Replaces the candidate's permissionless retire().",
  };
  return { ...manifest, entries };
}

describe("Generation-2 binding lapse — the authority delta, by the repository's own checker", function () {
  this.timeout(300_000);

  it("CONTROL: on the candidate the census reports no new privileged principal and no failure", function () {
    const census = runGen2Census();
    expect(census.derivedVerdict).to.deep.equal({ verdict: "NO_NEW_PRIVILEGED_PRINCIPAL", reasons: [] });
    expect(census.checker.summary.failed).to.equal(0);
  });

  it("on the successor, against the candidate's manifest, the census reports exactly the declared delta", function () {
    const base = runGen2Census();
    const census = runGen2Census({ overrides: successorAsCandidate() });
    expect(census.derivedVerdict.verdict).to.equal("NEW_AUTHORITY_SURFACE_REQUIRES_REVIEW");
    expect(census.derivedVerdict.reasons).to.deep.equal([
      "the authority checker reported 2 failure(s)",
      `mechanism changed on: ${RETIRE_SIGNED_SIGNATURE}`,
      `new state-changing selector(s): ${RETIRE_SIGNED_SIGNATURE}`,
      "removed state-changing selector(s): retire()",
      `state effects changed on: ${RETIRE_SIGNED_SIGNATURE}, a4874d77`,
      "unexpected external edge(s): retire -> precompile.ecrecover, retire -> yul.staticcall:_attests",
    ]);
    const failed = census.checker.rows.filter(
      (r) => r.verdict !== "PASS" && r.verdict !== "PASS_WITH_DECLARED_EXCEPTION",
    );
    expect(failed.map((r) => [r.key, r.verdict]).sort()).to.deep.equal(
      [
        [RETIRE_SIGNED, "UNCLASSIFIED_EXTERNAL_STATE_CHANGE"],
        [RETIRE_PERMISSIONLESS, "STALE_MANIFEST_ENTRY"],
      ].sort(),
    );

    // What the checker itself observes on the new function, with no manifest to lean on.
    const retire = census.checker.rows.find((r) => r.key === RETIRE_SIGNED)!;
    expect(retire.observedMechanisms, "gated by the quorum and the credential's floor").to.deep.equal([
      "QUORUM",
      "FLOOR_ONLY",
    ]);
    expect(retire.observedUnresolved, "with no statement the tracer could not place").to.equal(false);
    const retireRow = census.comparisonWithGeneration1.find((r) => r.signatureGen2 === RETIRE_SIGNED_SIGNATURE)!;
    expect(retireRow.stateEffectsGen2, "it writes the safe state and a nonce, and nothing else").to.deep.equal([
      "nonces",
      "safeState",
    ]);

    // egress is the candidate's again: no state effect, no mechanism, the same declared exception.
    const egressOf = (c: typeof census) =>
      c.comparisonWithGeneration1.find((r) => r.signatureGen2 === "egress(address)")!;
    expect(egressOf(census).stateEffectsGen2, "egress writes no state").to.deep.equal([]);
    expect(egressOf(census)).to.deep.equal(egressOf(base));

    // The new edges are the signature checks of the new signed act, the ones bindMigration already makes.
    const added = census.effectSurface.newEdges.added.filter((e) => !base.effectSurface.newEdges.added.includes(e));
    expect(added).to.deep.equal(["retire -> precompile.ecrecover", "retire -> yul.staticcall:_attests"]);
    expect(
      census.effectSurface.edgesGen2.filter((e) => e.startsWith("bindMigration -> ")),
      "bindMigration makes the same two",
    ).to.include.members(["bindMigration -> precompile.ecrecover", "bindMigration -> yul.staticcall:_attests"]);
    expect(census.effectSurface.newEdges.removed).to.deep.equal(base.effectSurface.newEdges.removed);

    // No new principal, by any route the census looks along.
    expect(census.principals.callerIdentityUsesKernel, "no decision keys on who is calling").to.deep.equal([]);
    expect(census.principals.addressHoldersGen2).to.deep.equal(base.principals.addressHoldersGen2);
    expect(census.viewSurface).to.deep.equal(base.viewSurface);

    // Every other function is gated exactly as on the candidate.
    const mechanisms = (c: typeof census): Record<string, string[]> =>
      Object.fromEntries(
        c.comparisonWithGeneration1
          .filter((r) => r.signatureGen2 !== null && !r.signatureGen2.startsWith("retire("))
          .map((r) => [r.signatureGen2!, r.mechanismsGen2]),
      );
    expect(mechanisms(census)).to.deep.equal(mechanisms(base));
  });

  it("against the successor's manifest, the candidate's with retire re-declared, the checker passes every function", function () {
    const report = runCheck({
      compiled: compiledForChecker(successorAsCandidate()),
      manifest: checkerManifest(successorManifest()),
      skipProvenance: true,
    });
    expect(report.summary.failed).to.equal(0);
    expect(report.summary.total, "as many functions as the candidate has").to.equal(18);
    expect(report.summary.byVerdict).to.deep.equal({ PASS: 16, PASS_WITH_DECLARED_EXCEPTION: 2 });
  });

  it("NEGATIVE CONTROL: declared as permissionless, the signed retire does not pass, and neither does an undeclared exception", function () {
    const manifest = successorManifest();
    const lying = {
      ...manifest,
      entries: {
        ...manifest.entries,
        [RETIRE_SIGNED]: { ...manifest.entries[RETIRE_SIGNED]!, expectedMechanisms: [] },
      },
    };
    const wrongMechanism = runCheck({
      compiled: compiledForChecker(successorAsCandidate()),
      manifest: checkerManifest(lying),
      skipProvenance: true,
    });
    expect(wrongMechanism.summary.failed, "a manifest that misstates the gate is a failure").to.be.greaterThan(0);

    const egressKey = `${GEN2_KERNEL}:3eabc4e4`;
    const undeclared = {
      ...manifest,
      entries: { ...manifest.entries, [egressKey]: { ...manifest.entries[egressKey]!, orderingExceptionReason: null } },
    };
    const noException = runCheck({
      compiled: compiledForChecker(successorAsCandidate()),
      manifest: checkerManifest(undeclared),
      skipProvenance: true,
    });
    expect(noException.summary.failed, "an undeclared unresolved statement is a failure").to.be.greaterThan(0);
  });

  it("AUTHORITY_INVENTORY.md has one row for every state-changing function of the successor, and no row for a function it lacks", function () {
    const abi = lapseUnit().abi as { type: string; name?: string; stateMutability?: string }[];
    const changing = abi
      .filter((e) => e.type === "function" && (e.stateMutability === "nonpayable" || e.stateMutability === "payable"))
      .map((e) => e.name!);
    if (abi.some((e) => e.type === "receive")) changing.push("receive");
    expect(changing, "POSITIVE CONTROL: the list was read from a real ABI").to.include.members([
      "execute",
      "bindMigration",
      "egress",
      "retire",
    ]);

    const text = fs.readFileSync(`${LAPSE_ROOT}/AUTHORITY_INVENTORY.md`, "utf8").split("\r\n").join("\n");
    const section = text.slice(text.indexOf("\n## 2. "), text.indexOf("\n## 3. "));
    expect(section.length, "section 2 was found").to.be.greaterThan(1_000);
    const rows = [...section.matchAll(/^\| (\*\([a-z ]+\)\* )?`(\w+)` \|/gm)].map((m) => ({
      outside: m[1] !== undefined,
      name: m[2]!,
    }));
    expect(
      rows
        .filter((r) => !r.outside)
        .map((r) => r.name)
        .sort(),
      "the kernel's rows",
    ).to.deep.equal([...changing].sort());
    expect(
      rows
        .filter((r) => r.outside)
        .map((r) => r.name)
        .sort(),
      "the factory's and the root's rows",
    ).to.deep.equal(["constructor", "deployVault", "deployVerifier"]);
  });
});

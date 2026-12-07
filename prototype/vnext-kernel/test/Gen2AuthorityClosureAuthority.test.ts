/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION.
 *
 * WHO CAN DO WHAT ON THE AUTHORITY-CLOSURE KERNEL, BY THE REPOSITORY'S OWN CHECKER. This suite hands the successor's
 * statements to the real Generation-2 census (generation-2/authority/census.ts, which runs authority/check.ts
 * unmodified) in place of the candidate's, and requires what the checker itself observes to be the profile's order
 * of authority:
 *
 *   - the quorum's trigger, `bindMigration`, is gated by the quorum and by nothing else;
 *   - a recovery is started and completed on the backup's possession, and the quorum gates neither;
 *   - a roster change is gated by the quorum and then by the whole profile;
 *   - `standDown`, both commitments and retirement are gated by the whole profile;
 *   - the ECDSA floor gates no externally reachable function at all.
 *
 * WHAT IT DOES NOT ESTABLISH. The checker traces gates, state effects and external calls in source. It says a gate
 * named `_authorise` stands before the first write. It does not say what `_authorise` is worth: that depends on the
 * verifier it calls, and the one class the Generation-2 root creates checks an attestor's ECDSA signature. It does not
 * judge when a guard applies: that a trigger is shut when nothing is committed is argued by
 * test/Gen2AuthorityClosure.test.ts and the mutants. And it is not the Generation-2 census receipt, which stays the
 * candidate's.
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
import { CLOSURE_KERNEL, CLOSURE_ROOT, closureSource, closureUnit } from "../generation-2-authority-closure/compile.js";

const KERNEL_FILE = "VaultKernelGen2Prototype.sol";
const closure = (): Record<string, string> => ({
  [KERNEL_FILE]: closureSource().split(CLOSURE_KERNEL).join(GEN2_KERNEL),
});

/** The selector of a function of the successor, read from the compiler and never typed in. */
function selectorOf(name: string): string {
  const matches = Object.entries(closureUnit().methodIdentifiers).filter(([signature]) =>
    signature.startsWith(name + "("),
  );
  if (matches.length !== 1) throw new Error("not exactly one function named " + name);
  return matches[0]![1];
}
const keyOf = (name: string): string => `${GEN2_KERNEL}:${selectorOf(name)}`;

/** What the profile says each changed function takes. The checker is asked to observe exactly this. */
const ORDER: Record<string, { mechanisms: string[]; outcomes: string[]; cut: string; why: string }> = {
  bindMigration: {
    mechanisms: ["QUORUM"],
    outcomes: ["MIGRATION"],
    cut: "k. A count of signing parties, not a strength",
    why: "The quorum's TRIGGER for an exit W committed. It selects nothing: with no exit committed it reaches none.",
  },
  initiateRecovery: {
    mechanisms: ["POSSESSION_PROOF"],
    outcomes: ["RECOVERY_START"],
    cut: "the committed backup's whole credential, under its own verifier",
    why: "The backup starts a recovery to itself, on a fresh statement by both its factors in its own nonce domain.",
  },
  setGuardians: {
    mechanisms: ["QUORUM", "HYBRID"],
    outcomes: ["GUARDIAN_CHANGE"],
    cut: "k + min(2,k). A count of signing parties, not a strength",
    why: "Who the guardians are is a choice, so it takes the whole profile as well as the quorum.",
  },
  standDown: {
    mechanisms: ["HYBRID"],
    outcomes: ["RECOVERY_CANCEL", "CONTAINMENT_OR_SAFE_STATE_CHANGE"],
    cut: "min(2,k)",
    why: "The whole profile withdraws every pending trigger and shuts them for TRIGGER_COOLDOWN (I-VETO-ORDER).",
  },
  commitExit: {
    mechanisms: ["HYBRID"],
    outcomes: ["MIGRATION"],
    cut: "min(2,k)",
    why: "Destination selection, made in advance by the whole profile. It moves nothing and binds nothing.",
  },
  commitRecovery: {
    mechanisms: ["HYBRID", "POSSESSION_PROOF"],
    outcomes: ["RECOVERY_START"],
    cut: "min(2,k)",
    why: "Selection of the recovery outcome by the whole profile, with possession then asked of the backup.",
  },
  retire: {
    mechanisms: ["QUORUM", "HYBRID"],
    outcomes: ["CONTAINMENT_OR_SAFE_STATE_CHANGE"],
    cut: "k + min(2,k). A count of signing parties, not a strength",
    why: "The only way into the terminal state: the quorum and the whole profile, after the delay.",
  },
};

/** The successor's manifest: the candidate's, with the removed functions gone and the profile's order declared. */
function successorManifest(): Gen2Manifest {
  const manifest = loadGen2Manifest();
  const entries = { ...manifest.entries };
  // Everything the candidate declared for a function this kernel removes or re-signs.
  for (const [key, entry] of Object.entries(entries)) {
    if (!key.startsWith(GEN2_KERNEL + ":")) continue;
    if (
      /^(retire|cancelRecovery|cancelRecoveryByQuorum|initiateRecovery|bindMigration|setGuardians)\(/.test(
        entry.signature,
      )
    ) {
      delete entries[key];
    }
  }
  const template = Object.values(manifest.entries).find((e) => e.signature.startsWith("setPolicy("))!;
  for (const [name, o] of Object.entries(ORDER)) {
    const signature = Object.keys(closureUnit().methodIdentifiers).find((s) => s.startsWith(name + "("))!;
    entries[keyOf(name)] = {
      ...template,
      signature,
      outcomes: o.outcomes,
      expectedMechanisms: o.mechanisms as Gen2Manifest["entries"][string]["expectedMechanisms"],
      expectedCut: o.cut,
      orderingExceptionReason:
        name === "standDown"
          ? "`if (_bindingLive()) { SafeState back = ...; safeState = back; emit SafeStateChanged(...); }` holds effect-bearing " +
            "statements, so the tracer reports it UNRESOLVED. Verified: it stands after `_authorise` (reached through " +
            "the view `_requireCommitmentAuthorised`) and after `_consume`, and it contains no gate and none is expected."
          : null,
      callerDiscretion: "whether and when to submit; everything the act names is signed",
      justification: o.why,
    };
  }
  const setVerifier = Object.entries(entries).find(([, e]) => e.signature.startsWith("setVerifier("))!;
  entries[setVerifier[0]] = {
    ...setVerifier[1],
    justification:
      "HYBRID-authorised, as on the candidate. AUTHORITY-CLOSURE DELTA: the declaring-edge guard is removed, because a " +
      "vault of this profile is born with the second factor mandatory and the edge cannot occur.",
  };
  return { ...manifest, entries };
}

describe("Generation-2 authority closure — the order of authority, by the repository's own checker", function () {
  this.timeout(300_000);

  it("the checker itself observes the profile's order on every changed function, with no manifest to lean on", function () {
    const census = runGen2Census({ overrides: closure() });
    expect(census.derivedVerdict.verdict, "new surface, correctly flagged for review").to.equal(
      "NEW_AUTHORITY_SURFACE_REQUIRES_REVIEW",
    );
    const row = (name: string) => census.checker.rows.find((r) => r.key === keyOf(name))!;
    for (const [name, o] of Object.entries(ORDER)) {
      expect(row(name).observedMechanisms, name).to.deep.equal(o.mechanisms);
    }
    for (const name of Object.keys(ORDER).filter((n) => n !== "standDown")) {
      expect(row(name).observedUnresolved, `${name}: nothing the tracer could not place`).to.equal(false);
    }
    expect(row("standDown").observedUnresolved, "standDown: the one nested statement").to.equal(true);
    expect(row("executeRecovery").observedMechanisms, "a recovery completes on possession").to.deep.equal([
      "POSSESSION_PROOF",
    ]);

    // THE FLOOR GATES NOTHING, and the quorum gates exactly the four acts the profile gives it a part in.
    const gatedBy = (mechanism: string): string[] =>
      census.checker.rows
        .filter((r) => (r.observedMechanisms ?? []).includes(mechanism as never))
        .map((r) => r.signature.slice(0, r.signature.indexOf("(")))
        .sort();
    expect(gatedBy("FLOOR_ONLY"), "no externally reachable function is gated by the ECDSA key alone").to.deep.equal([]);
    expect(gatedBy("QUORUM")).to.deep.equal(["bindMigration", "enterContainment", "retire", "setGuardians"]);
    expect(gatedBy("POSSESSION_PROOF")).to.deep.equal([
      "commitRecovery",
      "executeRecovery",
      "initiateRecovery",
      "rotateCredential",
    ]);

    // State effects of the new and the changed acts: what each writes, and nothing it should not.
    const effects: Record<string, string[]> = Object.fromEntries(
      census.comparisonWithGeneration1
        .filter((r) => r.signatureGen2 !== null)
        .map((r) => [r.signatureGen2!.slice(0, r.signatureGen2!.indexOf("(")), r.stateEffectsGen2]),
    );
    expect(effects.standDown).to.deep.equal(["migration", "nonces", "recovery", "safeState", "triggersClosedUntil"]);
    expect(effects.initiateRecovery).to.deep.equal(["nonces", "recovery"]);
    expect(effects.bindMigration).to.deep.equal(["migration", "nonces", "safeState"]);
    expect(effects.setVerifier, "setVerifier writes no commitment any more").to.deep.equal([
      "nonces",
      "pqVerifier",
      "securityFloor",
    ]);
    expect(
      effects.executeRecovery?.filter((e) => /Commitment/.test(e)),
      "and a recovery writes none",
    ).to.deep.equal([]);

    // No new principal: nothing keys on the caller, and no new address is held.
    expect(census.principals.callerIdentityUsesKernel).to.deep.equal([]);
    expect(census.principals.addressHoldersGen2).to.deep.equal(["ecdsaSigner", "policyEngine", "pqVerifier"]);
  });

  it("against the successor's manifest the checker passes every function, with standDown's exception declared", function () {
    const report = runCheck({
      compiled: compiledForChecker(closure()),
      manifest: checkerManifest(successorManifest()),
      skipProvenance: true,
    });
    expect(report.summary.failed).to.equal(0);
    expect(report.summary.total, "two functions fewer than the checkpoint, and one more").to.equal(19);
    expect(report.summary.byVerdict).to.deep.equal({ PASS: 16, PASS_WITH_DECLARED_EXCEPTION: 3 });
    const bySelector = (name: string) => report.rows.find((r) => r.key.endsWith(":" + selectorOf(name)))!;
    for (const name of Object.keys(ORDER)) {
      expect(bySelector(name).observedOrderOk, `${name}: no gate after an effect`).to.equal(true);
    }
    expect(bySelector("standDown").observedUnresolvedReasons).to.have.length(1);
  });

  it("NEGATIVE CONTROL: a manifest that understates any gate of the order does not pass", function () {
    const manifest = successorManifest();
    const understated: [string, string[]][] = [
      ["bindMigration", []],
      ["initiateRecovery", []],
      ["setGuardians", ["QUORUM"]],
      ["standDown", []],
      ["retire", ["QUORUM"]],
    ];
    for (const [name, expectedMechanisms] of understated) {
      const key = keyOf(name);
      const lying = {
        ...manifest,
        entries: {
          ...manifest.entries,
          [key]: {
            ...manifest.entries[key]!,
            expectedMechanisms: expectedMechanisms as Gen2Manifest["entries"][string]["expectedMechanisms"],
          },
        },
      };
      const report = runCheck({
        compiled: compiledForChecker(closure()),
        manifest: checkerManifest(lying),
        skipProvenance: true,
      });
      expect(report.summary.failed, `${name} declared as ${JSON.stringify(expectedMechanisms)}`).to.be.greaterThan(0);
    }
  });

  it("the candidate record has one authority row for every state-changing function of the successor, and none for a function it lacks", function () {
    const abi = closureUnit().abi as { type: string; name?: string; stateMutability?: string }[];
    const changing = abi
      .filter((e) => e.type === "function" && (e.stateMutability === "nonpayable" || e.stateMutability === "payable"))
      .map((e) => e.name!);
    if (abi.some((e) => e.type === "receive")) changing.push("receive");
    expect(changing, "POSITIVE CONTROL: the list was read from a real ABI").to.include.members([
      "execute",
      "bindMigration",
      "standDown",
      "initiateRecovery",
    ]);
    const text = fs.readFileSync(`${CLOSURE_ROOT}/AUTHORITY_CLOSURE_CANDIDATE.md`, "utf8").split("\r\n").join("\n");
    const section = text.slice(text.indexOf("\n## 4. "), text.indexOf("\n## 5. "));
    expect(section.length, "section 4 was found").to.be.greaterThan(1_000);
    const rows = [...section.matchAll(/^\| `(\w+)`\s*\|/gm)].map((m) => m[1]!);
    expect([...rows].sort(), "one row per function").to.deep.equal([...changing].sort());
  });
});

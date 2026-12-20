import { expect } from "chai";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import {
  LOCKFILES,
  SOURCE_FACTS,
  lockPathOf,
  parseCargoLock,
  measuredFindingsOf,
  treeFactsOf,
  sourceFactResult,
  specOf,
  dependencyStatusOf,
  type AdvisoryObservation,
} from "../scripts/lib/sp1-host-advisories";
import { readDesignations, subjectFreshnessErrors } from "../scripts/lib/sp1-designation";
import { provingArtifactsObservationErrors } from "../scripts/lib/sp1-proving-availability";

const dir = "evidence/zk/sp1-impl/advisories/mldsa65-withdrawal-d2/";
const digest = (path: string) => createHash("sha256").update(readFileSync(path)).digest("hex");
const read = (file: string) => JSON.parse(readFileSync(dir + file, "utf8"));
const review = read("assessment.json");
const obs: AdvisoryObservation = read("rustsec.raw.json");

describe("d2 review evidence, independent of d1 governance", function () {
  it("pins the reviewed bytes to the measured tree, four current locks and designation", function () {
    expect(digest(dir + "assessment.json")).to.equal(
      "b7e8db5d0222dac6b8a4416b0ce0ed93df02ee3fd94776177ffdffea1c817469",
    );
    for (const name of ["rustsec.raw.json", "proving-preflight.raw.json"])
      expect(digest(dir + name)).to.equal(review.observations[name]);
    expect(
      execFileSync("git", ["rev-parse", "aaeb84059011bfc1e4a444eee6caa4eaab0cc095^{tree}"], {
        encoding: "utf8",
      }).trim(),
    ).to.equal(review.measuredTree);
    expect(obs.database.lastCommit).to.equal(review.database);
    expect(obs.tool.script).to.equal("scripts/measure-rustsec-live.ts");
    // The review was measured by the collector as its measured commit holds it. main has since completed the
    // collector (the fix probes), so the bytes are read from that commit, never from the working tree.
    expect(
      createHash("sha256")
        .update(
          execFileSync("git", ["cat-file", "blob", `aaeb84059011bfc1e4a444eee6caa4eaab0cc095:${obs.tool.script}`]),
        )
        .digest("hex"),
    ).to.equal(obs.tool.scriptSha256);
    const ds = readDesignations(".");
    const d = ds.find((x) => x.id === review.designation)!;
    expect(d.identity).to.equal(review.identity);
    expect(d.programVKey).to.equal(review.programVKey);
    expect(d.subject).to.deep.equal(review.subject);
    expect(subjectFreshnessErrors(d)).to.deep.equal([]);
    expect(provingArtifactsObservationErrors(read("proving-preflight.raw.json"), ds, ".")).to.deep.equal([]);
  });
  it("replays the complete inventory without granting a deferral or a proof", function () {
    expect(obs.lockfiles.map((l) => l.id)).to.deep.equal(LOCKFILES.map((l) => l.id));
    const locks = LOCKFILES.map((spec, i) => {
      const path = lockPathOf(spec),
        lf = obs.lockfiles[i];
      expect(lf.path).to.equal(path);
      expect(lf.sha256).to.equal(digest(path));
      const findings = measuredFindingsOf(lf, parseCargoLock(readFileSync(path, "utf8")))
        .map((f) => {
          const key = specOf(f.crate, f.version);
          const t = lf.trees.find((x) => x.spec === key)!;
          return {
            id: f.id,
            kind: f.kind,
            spec: key,
            compiled: treeFactsOf(t.output, f.crate, f.version, spec.root).compiled,
          };
        })
        .sort((a, b) => String(a.id).localeCompare(String(b.id)));
      return { path, sha256: lf.sha256, findings };
    });
    expect(locks).to.deep.equal(review.locks);
    expect(dependencyStatusOf(locks.flatMap((l) => l.findings))).to.equal(review.dependencyStatus);
    expect(review.dependencyStatus).to.equal("NOT_DEPENDENCY_SAFE");
    expect(review.status).to.equal("BLOCKED");
    expect(review.ownerDecision).to.equal(null);
    expect(review.proofExercise).to.equal(null);
  });
  it("checks the source observations supporting the limited cache and decompression conclusions", function () {
    for (const id of [
      "SF_LRU_ONLY_IN_TWO_CACHES",
      "SF_PROVER_NO_ITER_MUT_OR_POP",
      "SF_LRU_KEYS_WITHOUT_DROP",
      "SF_OBJECT_DECOMPRESSION_UNUSED",
      "SF_EXECUTOR_WRITES_ELF_ONLY",
    ]) {
      const observed = obs.sourceFacts.find((x) => x.id === id)!;
      const result = sourceFactResult(
        SOURCE_FACTS.find((x) => x.id === id)!,
        observed,
      );
      expect(result.holds, id).to.equal(true);
      expect(result.membersRead).to.be.greaterThan(0);
    }
  });
});

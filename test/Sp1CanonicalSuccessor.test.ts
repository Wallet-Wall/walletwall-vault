/**
 * Designation-scoped canonical rebuild evidence (scripts/lib/sp1-canonical-successor.ts). The d2 evidence is the real,
 * committed d2 observation of the unmodified committed driver (developer-workstation-wsl2) with its raw records and
 * the recompute provenance; each fixture is a temporary git repository carrying the real driver, checker and workflow.
 *
 * The rules under test: a successor's observation is judged by the same re-derivation as d1's, plus its own designation,
 * its recompute provenance bound to the digest the workflow pins, a closed layout, committed files and an append-only
 * history; and d1's own observation is untouched and still judged where it is.
 */
import { expect } from "chai";
import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  CANONICAL_CHECKER_RELS,
  CANONICAL_DRIVER_REL,
  CANONICAL_REBUILD_OBSERVATION_REL,
  canonicalRebuildEvidenceErrors,
} from "../scripts/lib/sp1-canonical-build";
import {
  CANONICAL_WORKFLOW_REL,
  CARGO_PROVE_RELEASE,
  RECOMPUTE_PROVENANCE_FILE,
  canonicalSuccessorDirRel,
  canonicalSuccessorEvidence,
  canonicalSuccessorObservationRel,
  canonicalSuccessorState,
  recomputeProvenanceErrors,
  workflowPinnedCargoProveDigest,
} from "../scripts/lib/sp1-canonical-successor";
import { DESIGNATIONS_DIR, readDesignations } from "../scripts/lib/sp1-designation";
import { tempDirs } from "./helpers/circuit-tooling";

const REAL = resolve(fileURLToPath(new URL("..", import.meta.url)));
const D1 = "mldsa65-withdrawal-d1";
const D2 = "mldsa65-withdrawal-d2";
const HOST = "wsl2";
const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", ["-C", cwd, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

describe("SECURITY-08 — designation-scoped canonical rebuild evidence", function () {
  this.timeout(120_000);
  const dirs = tempDirs();
  after(() => dirs.cleanup());

  const obsRel = canonicalSuccessorObservationRel(D2, HOST);
  const dirRel = canonicalSuccessorDirRel(D2);
  const provRel = `${dirRel}/${HOST}/vkey-recompute/${RECOMPUTE_PROVENANCE_FILE}`;
  const read = (dir: string, rel: string) => readFileSync(join(dir, rel), "utf8");
  const writeRel = (dir: string, rel: string, text: string) => {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), text);
  };
  const commit = (dir: string, message = "evidence") => {
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", message);
  };

  /** A temporary repository holding the real tools, workflow, designations and (optionally) the real d2 evidence. */
  function repo(withEvidence = true): string {
    const dir = dirs.make("sp1-canonical-successor-");
    git(dir, "init", "-q");
    git(dir, "config", "user.email", "test@example.invalid");
    git(dir, "config", "user.name", "test");
    git(dir, "config", "core.autocrlf", "false");
    const copy = (rel: string) => {
      mkdirSync(dirname(join(dir, rel)), { recursive: true });
      cpSync(resolve(REAL, rel), join(dir, rel), { recursive: true });
    };
    for (const rel of [DESIGNATIONS_DIR, CANONICAL_WORKFLOW_REL, CANONICAL_DRIVER_REL, ...CANONICAL_CHECKER_RELS])
      copy(rel);
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", "base");
    if (withEvidence) {
      copy(dirRel);
      commit(dir);
    }
    return dir;
  }
  const judge = (dir: string) => {
    const e = canonicalSuccessorEvidence(dir, D2);
    return { e, state: canonicalSuccessorState(e), errors: e.errors.join("\n") };
  };

  describe("the designation", () => {
    it("is for a successor: the first designation's observation is d1's, judged where it is", () => {
      const e = canonicalSuccessorEvidence(repo(false), D1);
      expect(canonicalSuccessorState(e)).to.equal("REFUSED");
      expect(e.errors.join()).to.match(/first designation/);
    });

    it("is NO_RECORD while the successor's directory is absent", () => {
      const r = judge(repo(false));
      expect(r.state, r.errors).to.equal("NO_RECORD");
    });
  });

  describe("d1 is preserved", () => {
    it("d1's observation is judged by the unchanged check, and its recorded tools and records stand", () => {
      expect(canonicalRebuildEvidenceErrors(REAL, CANONICAL_REBUILD_OBSERVATION_REL)).to.deep.equal([]);
      const d1 = JSON.parse(readFileSync(resolve(REAL, CANONICAL_REBUILD_OBSERVATION_REL), "utf8"));
      expect(d1.designation).to.equal(D1);
      expect(d1.builds[0].hostId).to.equal("developer-workstation");
    });

    it("the successor's evidence lives beside, never inside, d1's path", () => {
      expect(dirRel.startsWith(`evidence/zk/sp1-impl/observations/canonical-rebuild-successors/`)).to.equal(true);
      expect(obsRel).to.not.equal(CANONICAL_REBUILD_OBSERVATION_REL);
    });
  });

  describe("the real d2 observation", () => {
    it("is ACCEPTED: reproduces d2 from its committed records with this tree's driver, checker and provenance", () => {
      const r = judge(repo());
      expect(r.state, r.errors).to.equal("ACCEPTED");
      expect(r.e.observations).to.deep.equal([obsRel]);
      const o = JSON.parse(read(REAL, obsRel));
      const d = readDesignations(REAL).find((x) => x.id === D2)!;
      expect(o.designation).to.equal(D2);
      expect(o.builds[0].programs["mldsa65-withdrawal"].elfSha256).to.equal(d.elf.sha256);
      expect(o.builds[0].programs["mldsa65-withdrawal"].vkey).to.equal(d.programVKey);
      expect(o.tools.driver.scriptSha256).to.equal(
        JSON.parse(read(REAL, CANONICAL_REBUILD_OBSERVATION_REL)).tools.driver.scriptSha256,
      );
    });

    it("its recompute tool is the one d1's committed recompute names, pinned by the workflow", () => {
      const d1 = JSON.parse(read(REAL, CANONICAL_REBUILD_OBSERVATION_REL));
      const d2 = JSON.parse(read(REAL, obsRel));
      expect(d2.vkeyRecompute.toolSha256).to.equal(d1.vkeyRecompute.toolSha256);
      expect(workflowPinnedCargoProveDigest(REAL)).to.equal(CARGO_PROVE_RELEASE.tarballSha256);
    });
  });

  describe("refusals (each can fail on its own)", () => {
    it("refuses a missing recompute provenance", () => {
      const dir = repo();
      rmSync(join(dir, provRel));
      commit(dir, "drop provenance");
      expect(judge(dir).errors).to.match(/has no recompute provenance/);
    });

    it("refuses a provenance whose tarball digest is not the pinned one", () => {
      const dir = repo(false);
      cpSync(resolve(REAL, dirRel), join(dir, dirRel), { recursive: true });
      const p = JSON.parse(read(dir, provRel));
      p.tarball.sha256 = "00".repeat(32);
      writeRel(dir, provRel, `${JSON.stringify(p, null, 2)}\n`);
      commit(dir);
      expect(judge(dir).errors).to.match(/tarball digest is not the pinned/);
    });

    it("refuses a binary digest that is not the recompute's", () => {
      const dir = repo(false);
      cpSync(resolve(REAL, dirRel), join(dir, dirRel), { recursive: true });
      const p = JSON.parse(read(dir, provRel));
      p.binary.sha256 = "11".repeat(32);
      writeRel(dir, provRel, `${JSON.stringify(p, null, 2)}\n`);
      commit(dir);
      expect(judge(dir).errors).to.match(/binary's digest is not the one the outside recompute names/);
    });

    it("refuses a workflow that pins another digest than the record names", () => {
      const dir = repo();
      const wf = read(dir, CANONICAL_WORKFLOW_REL).replace(CARGO_PROVE_RELEASE.tarballSha256, "22".repeat(32));
      writeRel(dir, CANONICAL_WORKFLOW_REL, wf);
      commit(dir, "change the pin");
      expect(judge(dir).errors).to.match(/the workflow pins/);
    });

    it("refuses a recorded signed URL", () => {
      const obs = JSON.parse(read(REAL, obsRel));
      const p = JSON.parse(read(REAL, provRel));
      p.download.redirectedTo = "https://example.invalid/x?sig=abc";
      expect(recomputeProvenanceErrors(p, obs, CARGO_PROVE_RELEASE.tarballSha256).join()).to.match(/signed URL/);
    });

    it("refuses an observation of another designation", () => {
      const dir = repo(false);
      cpSync(resolve(REAL, dirRel), join(dir, dirRel), { recursive: true });
      const o = JSON.parse(read(dir, obsRel));
      o.designation = D1;
      writeRel(dir, obsRel, `${JSON.stringify(o, null, 2)}\n`);
      commit(dir);
      const r = judge(dir);
      expect(r.state).to.equal("REFUSED");
      expect(r.errors).to.match(/is of designation mldsa65-withdrawal-d1, not mldsa65-withdrawal-d2/);
    });

    it("refuses a raw record that was altered after the observation was derived", () => {
      const dir = repo(false);
      cpSync(resolve(REAL, dirRel), join(dir, dirRel), { recursive: true });
      const rec = `${dirRel}/${HOST}/builds/${HOST}/host/elf-sha256.txt`;
      writeRel(dir, rec, read(dir, rec).replace(/^7b6cb4f2/, "00000000"));
      commit(dir);
      const r = judge(dir);
      expect(r.state).to.equal("REFUSED");
      expect(r.errors).to.match(/is not what this tree's checker derives|cannot be re-derived/);
    });

    it("refuses an observation made by another driver than this tree's", () => {
      const dir = repo();
      writeRel(dir, CANONICAL_DRIVER_REL, `${read(dir, CANONICAL_DRIVER_REL)}\n# changed\n`);
      commit(dir, "change the driver");
      expect(judge(dir).errors).to.match(/the driver .* is not this tree's/);
    });

    it("refuses a file the layout does not hold", () => {
      const dir = repo();
      writeRel(dir, `${dirRel}/notes.txt`, "not evidence\n");
      commit(dir, "stray");
      const r = judge(dir);
      expect(r.state).to.equal("REFUSED");
      expect(r.errors).to.match(/belongs to no observation/);
    });

    it("refuses uncommitted evidence", () => {
      const dir = repo(false);
      cpSync(resolve(REAL, dirRel), join(dir, dirRel), { recursive: true });
      const r = judge(dir);
      expect(r.state).to.equal("REFUSED");
      expect(r.errors).to.match(/not as committed: UNTRACKED/);
    });
  });

  describe("append-only history", () => {
    it("refuses a committed record that is later edited", () => {
      const dir = repo();
      const p = JSON.parse(read(dir, provRel));
      p.note = "edited";
      writeRel(dir, provRel, `${JSON.stringify(p, null, 2)}\n`);
      commit(dir, "edit the provenance");
      const r = judge(dir);
      expect(r.state).to.equal("REFUSED");
      expect(r.errors).to.match(/was changed; a published record is never edited/);
    });

    it("refuses a committed file that is later withdrawn", () => {
      const dir = repo();
      rmSync(join(dir, obsRel));
      commit(dir, "withdraw the observation");
      expect(judge(dir).errors).to.match(/was removed or renamed; a published record is never withdrawn/);
    });
  });
});

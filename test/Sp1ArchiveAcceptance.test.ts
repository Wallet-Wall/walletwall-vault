/**
 * Designation-scoped archive acceptance (scripts/lib/sp1-archive-acceptance.ts). The d2 observations used here are the
 * real, committed d1 observations re-bound to d2's anchor and to this lane's scripts, so the real census, the real
 * member set and the real validators run; each fixture is a temporary git repository.
 *
 * The rules under test: a successor is accepted only by its own record, derived from observations measured against
 * its own anchor; nothing of d1's (observation, record, script binding) carries over or is edited; the directory is
 * closed, committed and append-only; and the production anchor the gate reads still refuses the successor.
 */
import { expect } from "chai";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  ACCEPTANCE_ACQUISITION_SCRIPT_REL,
  ACCEPTANCE_MIRROR_SCRIPT_REL,
  ACCEPTANCE_RECORD_FILE,
  acceptanceAcquisitionRel,
  acceptanceAnchor,
  acceptanceDesignationError,
  acceptanceDirRel,
  acceptanceExpectations,
  acceptanceMirrorRel,
  acceptanceRecordRel,
  acceptanceState,
  archiveAcceptanceEvidence,
} from "../scripts/lib/sp1-archive-acceptance";
import {
  ACQUISITION_HOSTS,
  ACQUISITION_OBSERVATIONS_REL,
  ACQUISITION_SCRIPT_REL,
  CENSUS_OBSERVATIONS_REL,
  MIRROR_SCRIPT_REL,
  acquisitionExpectations,
  anchorFromDesignation,
  deriveArchiveRecord,
  mirrorObservationsIn,
  productionArchiveEvidence,
  productionRecordRel,
  serializeJson,
} from "../scripts/lib/sp1-circuit-acquisition";
import { pinnedGnarkImage, productionAnchor } from "../scripts/lib/sp1-circuit-tooling";
import { DESIGNATIONS_DIR, readDesignations } from "../scripts/lib/sp1-designation";
import { PROVING_AVAILABILITY_REL } from "../scripts/lib/sp1-proving-availability";
import { successorAvailabilityRel } from "../scripts/lib/sp1-successor-scope";
import { successorAnchor, successorAuthoritativeRecord } from "../scripts/lib/sp1-successor-circuit";
import { tempDirs } from "./helpers/circuit-tooling";

const REAL = resolve(fileURLToPath(new URL("..", import.meta.url)));
const D1 = "mldsa65-withdrawal-d1";
const D2 = "mldsa65-withdrawal-d2";
const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
const lf = (s: string) => s.replace(/\r\n/g, "\n");
const readReal = (rel: string) => lf(readFileSync(resolve(REAL, rel), "utf8"));

const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", ["-C", cwd, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

describe("SECURITY-08 — designation-scoped archive acceptance", function () {
  this.timeout(120_000);
  const dirs = tempDirs();
  after(() => dirs.cleanup());

  /** A temporary repository holding what the anchor, the census and this lane's scripts need, committed. */
  function repo(): string {
    const dir = dirs.make("sp1-acceptance-");
    git(dir, "init", "-q");
    git(dir, "config", "user.email", "test@example.invalid");
    git(dir, "config", "user.name", "test");
    git(dir, "config", "core.autocrlf", "false");
    const copy = (rel: string) => {
      mkdirSync(dirname(join(dir, rel)), { recursive: true });
      writeFileSync(join(dir, rel), readReal(rel));
    };
    cpSync(resolve(REAL, DESIGNATIONS_DIR), join(dir, DESIGNATIONS_DIR), { recursive: true });
    for (const f of [DESIGNATIONS_DIR + "/" + D1 + ".json", DESIGNATIONS_DIR + "/" + D2 + ".json"]) copy(f);
    for (const rel of [
      PROVING_AVAILABILITY_REL,
      successorAvailabilityRel(D2),
      CENSUS_OBSERVATIONS_REL[0],
      ACCEPTANCE_ACQUISITION_SCRIPT_REL,
      ACCEPTANCE_MIRROR_SCRIPT_REL,
    ]) {
      copy(rel);
    }
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", "base");
    return dir;
  }
  const commit = (dir: string, message = "acceptance") => {
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", message);
  };

  const scriptSha = (dir: string, rel: string) => sha256(lf(readFileSync(join(dir, rel), "utf8")));

  /** The committed d1 observations, re-bound to `dir`'s d2 anchor and this lane's scripts: name → text. */
  function d2Observations(dir: string): Map<string, string> {
    const anchor = acceptanceAnchor(dir, D2);
    const out = new Map<string, string>();
    for (const rel of ACQUISITION_OBSERVATIONS_REL) {
      const o = JSON.parse(readReal(rel));
      o.anchor = anchor;
      o.tool = {
        script: ACCEPTANCE_ACQUISITION_SCRIPT_REL,
        scriptSha256: scriptSha(dir, ACCEPTANCE_ACQUISITION_SCRIPT_REL),
      };
      out.set(acceptanceAcquisitionRel(D2, o.host), serializeJson(o));
    }
    for (const rel of mirrorObservationsIn(REAL)) {
      const m = JSON.parse(readReal(rel));
      m.tool = { script: ACCEPTANCE_MIRROR_SCRIPT_REL, scriptSha256: scriptSha(dir, ACCEPTANCE_MIRROR_SCRIPT_REL) };
      const provider = /circuit-archive-mirror-([a-z0-9]+)\.raw\.json$/.exec(rel)?.[1] as string;
      out.set(acceptanceMirrorRel(D2, provider), serializeJson(m));
    }
    return out;
  }
  const inputOf = (dir: string) => ({ anchor: acceptanceAnchor(dir, D2), gnarkImage: pinnedGnarkImage(dir) });
  function derived(dir: string, files: Map<string, string>): string {
    const parsed = (name: string) => JSON.parse(files.get(name) as string);
    const acq = ACQUISITION_HOSTS.map((h) => parsed(acceptanceAcquisitionRel(D2, h)));
    const mirrors = [...files.keys()]
      .filter((k) => k.includes("circuit-archive-mirror-"))
      .sort()
      .map(parsed);
    return serializeJson(deriveArchiveRecord(acq, mirrors, acceptanceExpectations(dir, inputOf(dir))));
  }
  function write(dir: string, files: Map<string, string>) {
    for (const [rel, text] of files) {
      mkdirSync(dirname(join(dir, rel)), { recursive: true });
      writeFileSync(join(dir, rel), text);
    }
  }
  /** A complete, committed acceptance: observations and the record they derive. */
  function accepted(): { dir: string; files: Map<string, string> } {
    const dir = repo();
    const files = d2Observations(dir);
    files.set(acceptanceRecordRel(D2), derived(dir, files));
    write(dir, files);
    commit(dir);
    return { dir, files };
  }
  const judge = (dir: string) => {
    const e = archiveAcceptanceEvidence(dir, D2, inputOf(dir));
    return { e, state: acceptanceState(e), errors: e.errors.join("\n") };
  };

  describe("the designation and its anchor", () => {
    it("is for a successor only: the first designation's record is the PA2B production record", () => {
      const set = readDesignations(REAL);
      expect(acceptanceDesignationError(set, D1)).to.match(/first designation/);
      expect(acceptanceDesignationError(set, "no-such-designation")).to.match(/not a committed designation/);
      expect(acceptanceDesignationError(set, "../escape")).to.match(/not a designation id/);
      expect(acceptanceDesignationError(set, D2)).to.equal(null);
      expect(() => acceptanceAnchor(repo(), D1)).to.throw(/first designation/);
    });

    it("anchors on the successor's own program key, verifier and verifying key", () => {
      const a = acceptanceAnchor(repo(), D2);
      const d = readDesignations(REAL).find((x) => x.id === D2)!;
      expect(a.designation).to.equal(D2);
      expect(a.programVKey).to.equal(d.programVKey);
      expect(a.verifier.verifierHash).to.equal(d.verifier.verifierHash);
      expect(a.verifyingKey.sha256).to.equal(d.verifier.verifierHash);
      const d1 = readDesignations(REAL).find((x) => x.id === D1)!;
      expect(a.programVKey).to.not.equal(d1.programVKey);
    });

    it("an anchor needs committed evidence", () => {
      const dir = repo();
      const rel = successorAvailabilityRel(D2);
      writeFileSync(join(dir, rel), readFileSync(join(dir, rel), "utf8") + " ");
      expect(() => acceptanceAnchor(dir, D2)).to.throw(/EVIDENCE_NOT_COMMITTED .*not as committed/);
    });

    it("reads the successor's own availability record, never the first designation's (SECURITY-12)", () => {
      const dir = repo();
      const before = acceptanceAnchor(dir, D2);
      // The first designation's record changed and committed: the successor's anchor does not move.
      const d1Record = JSON.parse(readFileSync(join(dir, PROVING_AVAILABILITY_REL), "utf8"));
      for (const m of d1Record.expectedArtifacts.members) if (m.file === "groth16_vk.bin") m.bytes = 1;
      writeFileSync(join(dir, PROVING_AVAILABILITY_REL), `${JSON.stringify(d1Record, null, 2)}\n`);
      commit(dir, "the first designation's record changed");
      expect(acceptanceAnchor(dir, D2)).to.deep.equal(before);
      expect(successorAnchor(dir, D2)).to.deep.equal(before);
      // The successor's own record, naming another designation as well: refused.
      const rel = successorAvailabilityRel(D2);
      const own = JSON.parse(readFileSync(join(dir, rel), "utf8"));
      own.designations = [D1, D2];
      writeFileSync(join(dir, rel), `${JSON.stringify(own, null, 2)}\n`);
      commit(dir, "the successor's record names another designation");
      expect(() => acceptanceAnchor(dir, D2)).to.throw(/RECORD_INVALID \(ANCHOR_UNAVAILABLE\)/);
    });

    it("an installation of the successor takes its accepted record, and nothing else", () => {
      const { dir } = accepted();
      const record = successorAuthoritativeRecord(dir, D2, join(dir, acceptanceRecordRel(D2)));
      expect(record.subject.designation).to.equal(D2);
      expect(record.subject.programVKey).to.equal(successorAnchor(dir, D2).programVKey);
      // A copy of the same record elsewhere is not the acceptance record.
      const elsewhere = join(dir, "evidence", "copy.json");
      writeFileSync(elsewhere, readFileSync(join(dir, acceptanceRecordRel(D2))));
      expect(() => successorAuthoritativeRecord(dir, D2, elsewhere)).to.throw(
        /RECORD_NOT_AUTHORITATIVE \(NOT_THE_ACCEPTANCE_RECORD\)/,
      );
      // Without an acceptance there is nothing to install from.
      const bare = repo();
      expect(() => successorAuthoritativeRecord(bare, D2, join(bare, acceptanceRecordRel(D2)))).to.throw(
        /RECORD_NOT_AUTHORITATIVE \(ABSENT\)/,
      );
      // An edited record at the right path is not accepted.
      const rec = JSON.parse(readFileSync(join(dir, acceptanceRecordRel(D2)), "utf8"));
      rec.archive.bytes += 1;
      writeFileSync(join(dir, acceptanceRecordRel(D2)), serializeJson(rec));
      commit(dir, "the record edited");
      expect(() => successorAuthoritativeRecord(dir, D2, join(dir, acceptanceRecordRel(D2)))).to.throw(
        /RECORD_NOT_AUTHORITATIVE \(NOT_ACCEPTED\)/,
      );
      // The first designation is never installed through the successor path.
      expect(() => successorAnchor(dir, D1)).to.throw(/RECORD_INVALID \(FIRST_DESIGNATION\)/);
    });

    it("does not widen the gate: the production anchor still refuses the successor", () => {
      expect(() => productionAnchor(REAL)).to.throw(/do not name one circuit and verifying key/);
    });
  });

  describe("d1 is preserved", () => {
    it("d1's committed record is still exactly what d1's own committed observations derive for d1's anchor", () => {
      const pa = JSON.parse(readReal(PROVING_AVAILABILITY_REL));
      const vk = pa.expectedArtifacts.members.find((m: { file: string }) => m.file === "groth16_vk.bin");
      const d1 = readDesignations(REAL).find((x) => x.id === D1)!;
      const anchor = anchorFromDesignation(d1, vk.bytes);
      const input = { anchor, gnarkImage: pinnedGnarkImage(REAL) };
      const e = productionArchiveEvidence(REAL, input);
      expect(e.errors).to.deep.equal([]);
      expect(e.records).to.deep.equal([productionRecordRel(anchor)]);
      expect(e.record?.subject.designation).to.equal(D1);
    });

    it("d1's observations stay bound to d1's own scripts, which this lane does not edit", () => {
      for (const rel of ACQUISITION_OBSERVATIONS_REL) {
        const o = JSON.parse(readReal(rel));
        expect(o.tool.script).to.equal(ACQUISITION_SCRIPT_REL);
        expect(o.tool.scriptSha256).to.equal(sha256(readReal(ACQUISITION_SCRIPT_REL)));
      }
      for (const rel of mirrorObservationsIn(REAL)) {
        const m = JSON.parse(readReal(rel));
        expect(m.tool.script).to.equal(MIRROR_SCRIPT_REL);
        expect(m.tool.scriptSha256).to.equal(sha256(readReal(MIRROR_SCRIPT_REL)));
      }
    });

    it("nothing d1 owns is read as, or counted for, the successor", () => {
      const dir = repo();
      expect(archiveAcceptanceEvidence(dir, D2, inputOf(dir)).files).to.deep.equal([]);
      expect(acceptanceExpectations(dir, inputOf(dir)).scriptRels).to.deep.equal({
        acquisition: ACCEPTANCE_ACQUISITION_SCRIPT_REL,
        mirror: ACCEPTANCE_MIRROR_SCRIPT_REL,
      });
      expect(acquisitionExpectations(dir, inputOf(dir)).scriptRels).to.equal(undefined);
    });
  });

  describe("the state the committed evidence derives", () => {
    it("NO_RECORD while the directory is absent, and while it holds only committed observations", () => {
      const dir = repo();
      expect(judge(dir).state).to.equal("NO_RECORD");
      write(dir, d2Observations(dir));
      commit(dir, "observations only");
      const r = judge(dir);
      expect(r.state, r.errors).to.equal("NO_RECORD");
      expect(r.e.observations).to.have.length(4);
    });

    it("ACCEPTED for a complete, committed, derived record, with d1's archive bytes and the successor's subject", () => {
      const { dir } = accepted();
      const r = judge(dir);
      expect(r.state, r.errors).to.equal("ACCEPTED");
      const rec = r.e.record!;
      expect(rec.subject.designation).to.equal(D2);
      expect(rec.subject.programVKey).to.equal(inputOf(dir).anchor.programVKey);
      const d1record = JSON.parse(readReal("evidence/zk/sp1-impl/proving-archives/v6.1.0-groth16.json"));
      expect(rec.archive.sha256).to.equal(d1record.archive.sha256);
      expect(rec.subject.designation).to.not.equal(d1record.subject.designation);
    });
  });

  describe("refusals (each can fail on its own, and none is read as no record)", () => {
    it("refuses d1's observations and record unchanged", () => {
      const dir = repo();
      const files = new Map<string, string>();
      for (const rel of ACQUISITION_OBSERVATIONS_REL) {
        const o = JSON.parse(readReal(rel));
        files.set(acceptanceAcquisitionRel(D2, o.host), readReal(rel));
      }
      for (const rel of mirrorObservationsIn(REAL)) {
        const provider = /circuit-archive-mirror-([a-z0-9]+)\.raw\.json$/.exec(rel)?.[1] as string;
        files.set(acceptanceMirrorRel(D2, provider), readReal(rel));
      }
      files.set(acceptanceRecordRel(D2), readReal("evidence/zk/sp1-impl/proving-archives/v6.1.0-groth16.json"));
      write(dir, files);
      commit(dir);
      const r = judge(dir);
      expect(r.state).to.equal("REFUSED");
      expect(r.errors).to.match(/ANCHOR_MISMATCH/);
      expect(r.errors).to.match(/TOOL_NOT_BOUND/);
    });

    it("refuses observations bound to PA2B's scripts rather than this lane's", () => {
      const dir = repo();
      const files = d2Observations(dir);
      for (const [rel, text] of files) {
        if (!rel.includes("circuit-acquisition-")) continue;
        const o = JSON.parse(text);
        o.tool = { script: ACQUISITION_SCRIPT_REL, scriptSha256: sha256(readReal(ACQUISITION_SCRIPT_REL)) };
        files.set(rel, serializeJson(o));
      }
      files.set(acceptanceRecordRel(D2), derived(dir, d2Observations(dir)));
      write(dir, files);
      commit(dir);
      expect(judge(dir).errors).to.match(/TOOL_NOT_BOUND/);
    });

    it("refuses a script that changed after the observations were made", () => {
      const { dir } = accepted();
      writeFileSync(
        join(dir, ACCEPTANCE_MIRROR_SCRIPT_REL),
        readFileSync(join(dir, ACCEPTANCE_MIRROR_SCRIPT_REL), "utf8") + "\n// edit\n",
      );
      commit(dir, "edit the script");
      const r = judge(dir);
      expect(r.state).to.equal("REFUSED");
      expect(r.errors).to.match(/TOOL_NOT_BOUND/);
    });

    it("refuses a hand-edited record", () => {
      const dir = repo();
      const files = d2Observations(dir);
      const text = derived(dir, files).replace(/"acquiredAtUtc": "[^"]+"/, '"acquiredAtUtc": "2026-01-01T00:00:00Z"');
      files.set(acceptanceRecordRel(D2), text);
      write(dir, files);
      commit(dir);
      const r = judge(dir);
      expect(r.state).to.equal("REFUSED");
      expect(r.errors).to.match(/is not the record the committed observations derive/);
    });

    it("refuses a record with a missing mirror", () => {
      const dir = repo();
      const files = d2Observations(dir);
      const record = derived(dir, files);
      files.delete(acceptanceMirrorRel(D2, "r2"));
      files.set(acceptanceRecordRel(D2), record);
      write(dir, files);
      rmSync(join(dir, acceptanceMirrorRel(D2, "r2")), { force: true });
      commit(dir);
      expect(judge(dir).errors).to.match(/MIRRORS_MISSING/);
    });

    it("refuses a record with a missing host", () => {
      const dir = repo();
      const files = d2Observations(dir);
      const record = derived(dir, files);
      files.delete(acceptanceAcquisitionRel(D2, "github-hosted-runner"));
      files.set(acceptanceRecordRel(D2), record);
      write(dir, files);
      commit(dir);
      expect(judge(dir).errors).to.match(
        /github-hosted-runner is missing|acquisition observation of github-hosted-runner is missing/,
      );
    });

    it("refuses uncommitted evidence", () => {
      const dir = repo();
      const files = d2Observations(dir);
      files.set(acceptanceRecordRel(D2), derived(dir, files));
      write(dir, files);
      const r = judge(dir);
      expect(r.state).to.equal("REFUSED");
      expect(r.errors).to.match(/not as committed: UNTRACKED/);
    });

    it("refuses a file under any other name, even beside a valid acceptance", () => {
      const { dir } = accepted();
      writeFileSync(join(dir, acceptanceDirRel(D2), "notes.txt"), "not evidence\n");
      commit(dir, "stray");
      const r = judge(dir);
      expect(r.state).to.equal("REFUSED");
      expect(r.errors).to.match(/no file an acceptance holds/);
    });

    it("refuses an anchor of another designation", () => {
      const dir = repo();
      const d1 = readDesignations(REAL).find((x) => x.id === D1)!;
      const pa = JSON.parse(readReal(PROVING_AVAILABILITY_REL));
      const vk = pa.expectedArtifacts.members.find((m: { file: string }) => m.file === "groth16_vk.bin");
      const e = archiveAcceptanceEvidence(dir, D2, {
        anchor: anchorFromDesignation(d1, vk.bytes),
        gnarkImage: pinnedGnarkImage(dir),
      });
      expect(acceptanceState(e)).to.equal("REFUSED");
      expect(e.errors.join()).to.match(/the anchor is mldsa65-withdrawal-d1's/);
    });
  });

  describe("append-only history", () => {
    it("refuses a committed observation that is later edited", () => {
      const { dir } = accepted();
      const rel = acceptanceMirrorRel(D2, "gcs");
      const o = JSON.parse(readFileSync(join(dir, rel), "utf8"));
      o.control = `${o.control} (edited)`;
      writeFileSync(join(dir, rel), serializeJson(o));
      commit(dir, "edit an observation");
      const r = judge(dir);
      expect(r.state).to.equal("REFUSED");
      expect(r.errors).to.match(/was changed; a published record is never edited/);
    });

    it("refuses a committed file that is later withdrawn", () => {
      const { dir } = accepted();
      rmSync(join(dir, acceptanceRecordRel(D2)));
      commit(dir, "withdraw the record");
      const r = judge(dir);
      expect(r.state).to.equal("REFUSED");
      expect(r.errors).to.match(/was removed or renamed; a published record is never withdrawn/);
    });

    it("the record's name is the one the generator writes", () => {
      expect(acceptanceRecordRel(D2)).to.equal(
        `evidence/zk/sp1-impl/archive-acceptances/${D2}/${ACCEPTANCE_RECORD_FILE}`,
      );
    });
  });
});

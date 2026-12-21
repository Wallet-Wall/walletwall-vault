/**
 * Historical SP1 subjects, and how their evidence is replayed once a successor designation holds HEAD (SECURITY-11;
 * docs/SP1_Implementation_Pin_Designation_Registry.md, "History under a successor designation").
 *
 * The proving-chain evidence at the repository's singleton paths (the proving-availability record, the circuit
 * tooling, the PA2B archive record, the proof exercises, the PA3D manifest and record, the SP1-TD1 receipt, the
 * implementation receipt, the first designation's advisory records) was measured for the first designation and, where
 * the host lockfile was revised, for its recorded host revision. A successor designation is another program: nothing
 * of that evidence is the successor's, and none of it is restamped for it. It stays where it is, byte for byte, as
 * history.
 *
 * History is judged where it was true. Each historical subject below names a commit of main whose HEAD held that
 * subject. Its evidence is replayed by the validators of the day, unchanged, against a detached checkout of that
 * commit (a private clone that shares this repository's objects), and the live checkout is held to carrying the same
 * bytes at the same paths. So every assertion the validators made before the successor existed is still made, about
 * the subject it was made for, and a rewritten historical file fails twice: against the pinned commit, and in the
 * replay.
 *
 * What this does not do: it never judges a successor by its predecessor's evidence (a successor has its own records,
 * scripts/lib/sp1-successor.ts), and it grants nothing. The archive-only prove gate and the installer keep reading the
 * production anchor (scripts/lib/sp1-circuit-tooling.ts), which refuses a latest designation the proving-availability
 * record does not name.
 *
 * Research prototype. Not audited. Testnet/local only. Do not use real funds.
 */
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { latestDesignation, readDesignations, type ProgramDesignation } from "./sp1-designation";

const MAIN_REF = "refs/remotes/origin/main";
const HEX40 = /^[0-9a-f]{40}$/;

export interface HistoricalSubject {
  /** The designation's id, or the host revision's. */
  id: string;
  designation: string;
  hostRevision: string | null;
  /** A commit of main whose HEAD:zkvm/guest and HEAD:zkvm/host are this subject's. */
  commit: string;
  what: string;
}

/**
 * The subjects main has held, oldest first, each at a commit of main that held it with its evidence as main last left
 * it: main may still re-measure a subject's evidence while that subject holds HEAD, and an entry then moves to the
 * commit that did. legacyEvidenceErrors holds the live checkout to that commit's bytes, so an entry that fell behind
 * fails rather than passing on older evidence. Once a successor is merged an entry is never edited, and `commit` must
 * stay an ancestor of HEAD (historicalSubjectErrors).
 */
export const HISTORICAL_SUBJECTS: readonly HistoricalSubject[] = [
  {
    id: "mldsa65-withdrawal-d1",
    designation: "mldsa65-withdrawal-d1",
    hostRevision: null,
    commit: "4e6dcf7e03d5e3001722817121634cdc840c9d4d",
    what: "main after PR 255: the last commit whose HEAD:zkvm/host is the first designation's own host tree",
  },
  {
    id: "mldsa65-withdrawal-d1-h1",
    designation: "mldsa65-withdrawal-d1",
    hostRevision: "mldsa65-withdrawal-d1-h1",
    commit: "893f590d57f0a18f0833e4ba346abcffe2423b09",
    what: "main at the merge of PR 263: the first designation under its first recorded host revision, with that revision's advisory record as main last re-measured it",
  },
];

export const historicalSubject = (id: string): HistoricalSubject => {
  const s = HISTORICAL_SUBJECTS.find((x) => x.id === id);
  if (!s) throw new Error(`${id} is no recorded historical subject`);
  return s;
};

/** The designation without a predecessor: the one the singleton-path proving evidence was measured for. */
export function firstDesignation(set: readonly ProgramDesignation[]): ProgramDesignation | undefined {
  return set.find((d) => d.predecessor === null);
}

export interface Supersession {
  first: ProgramDesignation;
  latest: ProgramDesignation;
  /** The newest historical subject of the first designation: the one whose commit the legacy evidence is replayed at. */
  history: HistoricalSubject;
}

/**
 * Whether a successor designation holds `repoRoot`: null while the first designation is the latest (its evidence is
 * then live and judged in place, as always), else the first designation, the latest, and the history to replay.
 */
export function supersessionOf(repoRoot = "."): Supersession | null {
  const set = readDesignations(repoRoot);
  const first = firstDesignation(set);
  const latest = latestDesignation(set);
  if (!first || !latest || first.id === latest.id) return null;
  const history = [...HISTORICAL_SUBJECTS].reverse().find((s) => s.designation === first.id);
  if (!history)
    throw new Error(`${first.id} is superseded by ${latest.id}, and no historical subject is recorded for it`);
  return { first, latest, history };
}

const git = (repoRoot: string, args: string[]) =>
  spawnSync("git", ["-C", repoRoot, "--no-optional-locks", ...args], {
    encoding: "utf8",
    shell: false,
    maxBuffer: 64 * 1024 * 1024,
  });

/**
 * Why `s` is not a subject this repository's history holds as recorded, or nothing: its commit must be an ancestor of
 * HEAD (a shallow clone fails here, closed), and at that commit the guest tree must be the designation's and the host
 * tree the designation's own or the named revision's, read from the records as the commit itself holds them.
 */
export function historicalSubjectErrors(repoRoot: string, s: HistoricalSubject): string[] {
  if (!HEX40.test(s.commit)) return [`${s.id}: ${s.commit} is not a full commit id`];
  if (git(repoRoot, ["merge-base", "--is-ancestor", s.commit, "HEAD"]).status !== 0) {
    return [
      `${s.id}: the historical commit ${s.commit} is not an ancestor of HEAD, or the history is unavailable (a shallow clone cannot replay history)`,
    ];
  }
  const errors: string[] = [];
  const blob = (rel: string): Record<string, any> | null => {
    const r = git(repoRoot, ["cat-file", "blob", `${s.commit}:${rel}`]);
    try {
      return r.status === 0 ? (JSON.parse(r.stdout) as Record<string, any>) : null;
    } catch {
      return null;
    }
  };
  const tree = (rel: string) => {
    const r = git(repoRoot, ["rev-parse", "--verify", "--quiet", `${s.commit}:${rel}`]);
    return r.status === 0 ? r.stdout.trim() : null;
  };
  const d = blob(`evidence/zk/sp1/designations/${s.designation}.json`);
  const rev = s.hostRevision === null ? null : blob(`evidence/zk/sp1/host-revisions/${s.hostRevision}.json`);
  if (d === null) return [`${s.id}: ${s.commit} holds no designation ${s.designation}`];
  if (s.hostRevision !== null && rev === null) return [`${s.id}: ${s.commit} holds no host revision ${s.hostRevision}`];
  const guest = d.subject?.zkvmGuestTree;
  const host = rev === null ? d.subject?.zkvmHostTree : rev.subject?.zkvmHostTree;
  if (tree("zkvm/guest") !== guest) {
    errors.push(
      `${s.id}: at ${s.commit} zkvm/guest is ${String(tree("zkvm/guest"))}, not the subject's ${String(guest)}`,
    );
  }
  if (tree("zkvm/host") !== host) {
    errors.push(`${s.id}: at ${s.commit} zkvm/host is ${String(tree("zkvm/host"))}, not the subject's ${String(host)}`);
  }
  return errors;
}

/**
 * Why `paths` (files or directories, repository-relative) are not, at HEAD and in the working tree, exactly what
 * `commit` holds, or nothing. A path the commit does not hold is an error too: history names only what existed.
 */
export function unchangedSinceErrors(repoRoot: string, commit: string, paths: readonly string[]): string[] {
  const errors: string[] = [];
  for (const p of paths) {
    if (git(repoRoot, ["rev-parse", "--verify", "--quiet", `${commit}:${p}`]).status !== 0) {
      errors.push(`${p} does not exist at ${commit}`);
    }
  }
  if (errors.length > 0) return errors;
  const diff = git(repoRoot, ["diff", "--name-status", "--no-renames", commit, "HEAD", "--", ...paths]);
  if (diff.status !== 0) return [`git could not compare ${commit} with HEAD`];
  for (const line of diff.stdout.split("\n").filter((l) => l.trim() !== "")) {
    errors.push(
      `historical evidence changed since ${commit}: ${line.trim().replace(/\s+/g, " ")} (history is superseded, never rewritten)`,
    );
  }
  const status = git(repoRoot, ["status", "--porcelain", "--untracked-files=all", "--", ...paths]);
  if (status.status !== 0) return [...errors, "git status failed"];
  for (const line of status.stdout.split("\n").filter((l) => l.trim() !== "")) {
    errors.push(`historical evidence is not as committed: ${line.trim()}`);
  }
  return errors;
}

/** Whether every path under `paths` is the same at `commit` and at HEAD (no working-tree check). */
export function sameAtCommit(repoRoot: string, commit: string, paths: readonly string[]): boolean {
  const diff = git(repoRoot, ["diff", "--quiet", commit, "HEAD", "--", ...paths]);
  return diff.status === 0;
}

const checkouts = new Map<string, string>();
let cleanupRegistered = false;

/** The build outputs a replay may borrow from the live checkout, each only while its sources are the commit's. */
const BORROWED_BUILD_OUTPUTS: readonly { dir: string; sources: readonly string[] }[] = [
  { dir: "artifacts", sources: ["contracts", "hardhat.config.ts"] },
];

/**
 * A detached checkout of `commit` in a temporary directory: a private clone that shares `repoRoot`'s objects, with
 * line endings left as committed and origin/main set to `repoRoot`'s. One per commit and process; removed at exit.
 *
 * The compiled contracts are not history: they are a build output. The replay borrows the live checkout's `artifacts`
 * only when the contract sources and the compiler configuration are byte for byte the commit's; otherwise the replay
 * has no compiled wrapper, and a validator that needs one fails (closed).
 */
export function historicalCheckout(repoRoot: string, commit: string): string {
  if (!HEX40.test(commit)) throw new Error(`${commit} is not a full commit id`);
  const root = resolve(repoRoot);
  const key = `${root}\0${commit}`;
  const have = checkouts.get(key);
  if (have !== undefined && existsSync(have)) return have;
  if (git(root, ["merge-base", "--is-ancestor", commit, "HEAD"]).status !== 0) {
    throw new Error(`the historical commit ${commit} is not an ancestor of HEAD, or the history is unavailable`);
  }
  const dir = mkdtempSync(join(tmpdir(), "vault-sp1-history-"));
  if (!cleanupRegistered) {
    cleanupRegistered = true;
    process.on("exit", () => {
      for (const d of checkouts.values()) rmSync(d, { recursive: true, force: true });
    });
  }
  checkouts.set(key, dir);
  const run = (cwd: string, args: string[]) => {
    const r = git(cwd, args);
    if (r.status !== 0) throw new Error(`git ${args.join(" ")} failed in the historical checkout: ${r.stderr.trim()}`);
    return r.stdout.trim();
  };
  const clone = spawnSync("git", ["clone", "--quiet", "--shared", "--no-checkout", root, dir], {
    encoding: "utf8",
    shell: false,
  });
  if (clone.status !== 0) throw new Error(`the historical checkout could not be cloned: ${clone.stderr.trim()}`);
  run(dir, ["-c", "core.autocrlf=false", "checkout", "--quiet", "--detach", commit]);
  run(dir, ["config", "core.autocrlf", "false"]);
  const main = git(root, ["rev-parse", "--verify", "--quiet", MAIN_REF]);
  if (main.status === 0) run(dir, ["update-ref", MAIN_REF, main.stdout.trim()]);
  for (const b of BORROWED_BUILD_OUTPUTS) {
    const from = join(root, b.dir);
    if (
      existsSync(from) &&
      sameAtCommit(root, commit, b.sources) &&
      git(root, ["status", "--porcelain", "--", ...b.sources]).stdout.trim() === ""
    ) {
      cpSync(from, join(dir, b.dir), { recursive: true });
    }
  }
  return dir;
}

/** The checkout of a recorded historical subject, after checking the subject is what the history holds. */
export function historicalSubjectCheckout(repoRoot: string, id: string): string {
  const s = historicalSubject(id);
  const errors = historicalSubjectErrors(repoRoot, s);
  if (errors.length > 0) throw new Error(errors.join("; "));
  return historicalCheckout(repoRoot, s.commit);
}

/**
 * Where the first designation's proving-chain evidence is judged: `repoRoot` itself while that designation is the
 * latest, else the checkout of its newest historical subject. Read-only: nothing is ever generated into history.
 */
export function legacyEvidenceRoot(repoRoot = "."): string {
  const s = supersessionOf(repoRoot);
  return s === null ? repoRoot : historicalSubjectCheckout(repoRoot, s.history.id);
}

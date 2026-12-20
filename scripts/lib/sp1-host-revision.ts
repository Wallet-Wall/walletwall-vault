/**
 * SP1 host revisions (SECURITY-09; docs/SP1_Implementation_Pin_Designation_Registry.md, "Host revisions").
 *
 * A designation binds a subject (the zkvm guest and host trees, their per-file manifest, the guest lockfile) to the
 * ELF that subject builds and to its vkey. A change to zkvm/host therefore needs a new designation, and a successor
 * designation needs a new program identity (the alias rule). A change that touches only zkvm/host/Cargo.lock builds the
 * same ELF, so it had no admissible record at all: the host's dependency findings could not be fixed without rebuilding
 * the program.
 *
 * A host revision is that record, and nothing more. It is NOT a designation: it has no identity of its own, it designates
 * no ELF and no vkey, and it changes nothing a consumer compares on chain. It says that one more subject builds an
 * existing designation's program, and it is admitted only when all of this holds:
 *
 *   - the guest tree and the guest lockfile are the designation's, byte for byte;
 *   - the only file that differs from the designation's subject is zkvm/host/Cargo.lock (REVISABLE_PATHS): the host's
 *     manifest, its build script and its source are the designation's, so the SP1 pins and the procedure are too;
 *   - the canonical procedure, run from the revised subject on two distinct hosts, reproduced the designation's ELF, its
 *     size, its in-build vkey and its ACVP program, and the vkey was recomputed outside every build: the committed
 *     observation is re-derived from its committed raw records by this tree's checker, and judged by the same rules a
 *     designation's own rebuild is judged by (canonicalBuildVerdict), with the subject the only thing that differs;
 *   - the host tree is neither the designation's nor an earlier revision's (one subject, one record).
 *
 * The record is generated from the observation and the designation, never typed, and validated by regenerating it. It
 * binds the revised host lockfile and each host's binary by sha256. What the revised lockfile's dependencies are, and
 * what RustSec says about them, is the advisory record's to state (scripts/lib/sp1-host-advisories.ts); a host revision
 * says nothing about whether a dependency is safe, and `soundness` is NOT_ESTABLISHED_BY_DESIGNATION as for every
 * designation. Evidence that names a designation's own host tree (a proof exercise, its manifest) stays bound to that
 * tree: a revision supersedes nothing and restamps nothing.
 *
 * This module imports no value from scripts/lib/sp1-designation.ts (which imports this one), and it does not touch the
 * canonical-build checker: it calls it.
 *
 * Research prototype. Not audited. Testnet/local only. Do not use real funds.
 */
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

import {
  canonicalBuildErrors,
  canonicalBuildVerdict,
  canonicalRebuildEvidenceErrors,
  type CanonicalBuildObservation,
} from "./sp1-canonical-build";
import type { FileDigest, ProgramDesignation } from "./sp1-designation";
import { sourceManifestDigest } from "./sp1-p1-stop-receipt";

export const HOST_REVISIONS_DIR = "evidence/zk/sp1/host-revisions";
/** Each revision's canonical rebuild: `<id>.raw.json`, its raw records under `<id>/` (the checker's layout). */
export const HOST_REVISION_OBSERVATIONS_DIR = "evidence/zk/sp1-impl/observations/host-revisions";
export const HOST_REVISION_SCHEMA = "walletwall.sp1-host-revision.v1";
export const HOST_LOCK_PATH = "zkvm/host/Cargo.lock";
const GUEST_LOCK_PATH = "zkvm/guest/Cargo.lock";
/** The only files a host revision may change. Anything else in zkvm/ is a program change: a designation's. */
export const REVISABLE_PATHS: readonly string[] = [HOST_LOCK_PATH];
/** A revision is admitted on the release rebuild's terms: two distinct hosts. */
export const HOST_REVISION_MINIMUM_HOSTS = 2;
const SOUNDNESS = "NOT_ESTABLISHED_BY_DESIGNATION";
export const HOST_REVISION_SCOPE =
  "One more subject that builds the designation's program: the guest tree and lockfile are the designation's, only " +
  "zkvm/host/Cargo.lock differs, and the canonical procedure run from this subject reproduced the designation's ELF " +
  "and vkey on two hosts. Not a designation: no identity, ELF or vkey of its own. It states nothing about the safety " +
  "of any dependency, and evidence bound to the designation's own host tree stays bound to that tree.";

export interface HostRevisionSubject {
  zkvmGuestTree: string;
  zkvmHostTree: string;
  sourceManifestSha256: string;
  guestCargoLockSha256: string;
  hostCargoLockSha256: string;
}

export interface HostRevision {
  schema: string;
  id: string;
  sequence: number;
  designation: { id: string; identity: string };
  /** The revision of the same designation this one follows; null for the first. */
  predecessor: string | null;
  reason: string;
  subject: HostRevisionSubject;
  /** Every file that differs from the designation's subject, with both digests. */
  changed: { path: string; designated: string; revised: string }[];
  /** The designation's program, as every host rebuilt it from this subject. */
  program: { elfSha256: string; elfBytes: number; programVKey: string };
  rebuild: {
    verdict: "REPRODUCED";
    minimumHosts: number;
    hosts: string[];
    sourceCommits: string[];
    hostBinaries: { hostId: string; sha256: string }[];
    vkeyRecomputed: { tool: string; toolSha256: string; agreeing: number; conflicting: number };
  };
  evidence: { observation: FileDigest };
  soundness: string;
  scope: string;
}

const sha256Hex = (data: string | Buffer) => createHash("sha256").update(data).digest("hex");
const isHex64 = (x: unknown): x is string => typeof x === "string" && /^[0-9a-f]{64}$/.test(x);
const isTree = (x: unknown): x is string => typeof x === "string" && /^[0-9a-f]{40}$/.test(x);
const uniq = <T>(xs: T[]) => [...new Set(xs)];

export const hostRevisionIdOf = (designationId: string, sequence: number) => `${designationId}-h${sequence}`;
export const hostRevisionObservationRel = (id: string) => `${HOST_REVISION_OBSERVATIONS_DIR}/${id}.raw.json`;

/** A revision as committed: fixed key order, trailing newline. */
export function serializeHostRevision(r: HostRevision): string {
  return `${JSON.stringify(r, null, 2)}\n`;
}

/** The files that differ between two per-file manifests (changed, added or removed), by path. */
export function manifestDifferences(
  designated: readonly FileDigest[],
  revised: readonly FileDigest[],
): { path: string; designated: string; revised: string }[] {
  const a = new Map(designated.map((e) => [e.path, e.sha256]));
  const b = new Map(revised.map((e) => [e.path, e.sha256]));
  return uniq([...a.keys(), ...b.keys()])
    .sort()
    .filter((path) => a.get(path) !== b.get(path))
    .map((path) => ({ path, designated: a.get(path) ?? "absent", revised: b.get(path) ?? "absent" }));
}

/**
 * The revision of `designation` that `observation` supports, after `earlier` (that designation's revisions, in order);
 * throws with every way the observation falls short. `designatedManifest` is the designation's own per-file manifest
 * (its digest is checked against the designation), and `observationRef` names the committed observation's bytes.
 */
export function deriveHostRevision(input: {
  designation: ProgramDesignation;
  designatedManifest: readonly FileDigest[];
  earlier: readonly HostRevision[];
  observation: CanonicalBuildObservation;
  observationRef: FileDigest;
  reason: string;
}): HostRevision {
  const { designation: d, observation: obs, earlier } = input;
  const problems: string[] = [];
  if (typeof input.reason !== "string" || input.reason.trim().length === 0) {
    problems.push("a host revision states the reason it was made");
  }
  if (sourceManifestDigest([...input.designatedManifest]) !== d.subject.sourceManifestSha256) {
    problems.push(`the manifest given for ${d.id} is not its subject's (${d.subject.sourceManifestSha256})`);
  }
  if (obs?.designation !== d.id) problems.push(`the observation is not of designation ${d.id}`);
  if (!isHex64(input.observationRef?.sha256)) problems.push("the observation is named by no sha256");

  const builds = Array.isArray(obs?.builds) ? obs.builds : [];
  const subjects = uniq(
    builds.map((b) =>
      JSON.stringify([
        b?.subject?.zkvmGuestTree,
        b?.subject?.zkvmHostTree,
        sourceManifestDigest(Array.isArray(b?.subject?.sourceManifest) ? b.subject.sourceManifest : []),
      ]),
    ),
  );
  if (builds.length === 0) problems.push("the observation holds no build");
  else if (subjects.length !== 1) problems.push("the hosts built different subjects: one revision is one subject");
  const first = builds[0]?.subject;
  const manifest: FileDigest[] = Array.isArray(first?.sourceManifest) ? first.sourceManifest : [];
  const lockOf = (path: string) => manifest.find((e) => e.path === path)?.sha256;
  const subject: HostRevisionSubject = {
    zkvmGuestTree: String(first?.zkvmGuestTree),
    zkvmHostTree: String(first?.zkvmHostTree),
    sourceManifestSha256: sourceManifestDigest(manifest),
    guestCargoLockSha256: String(lockOf(GUEST_LOCK_PATH)),
    hostCargoLockSha256: String(lockOf(HOST_LOCK_PATH)),
  };
  if (!isTree(subject.zkvmGuestTree) || !isTree(subject.zkvmHostTree) || manifest.length === 0) {
    problems.push("the builds recorded no subject (both trees and the per-file manifest)");
  }
  if (!isHex64(subject.guestCargoLockSha256) || !isHex64(subject.hostCargoLockSha256)) {
    problems.push(`the manifest must include ${GUEST_LOCK_PATH} and ${HOST_LOCK_PATH}`);
  }

  // The program is the designation's: the guest is untouched, and only a revisable file differs.
  if (subject.zkvmGuestTree !== d.subject.zkvmGuestTree) {
    problems.push(`the guest tree is ${subject.zkvmGuestTree}, not ${d.id}'s: a guest change is a designation's`);
  }
  if (subject.guestCargoLockSha256 !== d.subject.guestCargoLockSha256) {
    problems.push(`${GUEST_LOCK_PATH} is not ${d.id}'s: a guest lockfile change is a designation's`);
  }
  const changed = manifestDifferences(input.designatedManifest, manifest);
  const outside = changed.filter((c) => !REVISABLE_PATHS.includes(c.path));
  if (outside.length > 0) {
    problems.push(
      `a host revision may change only ${REVISABLE_PATHS.join(", ")}; these also differ from ${d.id}'s subject: ` +
        `${outside.map((c) => c.path).join(", ")} (a program change needs a designation)`,
    );
  }
  if (changed.length === 0 || subject.zkvmHostTree === d.subject.zkvmHostTree) {
    problems.push(`the subject is ${d.id}'s own: nothing was revised`);
  }
  const repeated = earlier.find(
    (r) =>
      r.subject.zkvmHostTree === subject.zkvmHostTree ||
      r.subject.sourceManifestSha256 === subject.sourceManifestSha256,
  );
  if (repeated) problems.push(`the subject is already recorded as ${repeated.id}: one subject, one record`);
  if (earlier.some((r) => r.designation.id !== d.id)) problems.push(`an earlier revision is not of ${d.id}`);

  // The rebuild, judged by the checker's own rules against the designation, the subject the only difference.
  const held: ProgramDesignation = {
    ...d,
    subject: {
      zkvmGuestTree: subject.zkvmGuestTree,
      zkvmHostTree: subject.zkvmHostTree,
      sourceManifestSha256: subject.sourceManifestSha256,
      guestCargoLockSha256: d.subject.guestCargoLockSha256,
    },
  };
  const options = { minimumHosts: HOST_REVISION_MINIMUM_HOSTS };
  const verdict = canonicalBuildVerdict(obs, held, options);
  if (verdict !== "REPRODUCED") {
    problems.push(
      `the rebuild of the revised subject is ${verdict}, not REPRODUCED:\n     ${canonicalBuildErrors(obs, held, options).join("\n     ")}`,
    );
  }
  const hostBinaries = builds
    .map((b) => ({ hostId: String(b?.hostId), sha256: String(b?.hostBinarySha256) }))
    .sort((a, b) => a.hostId.localeCompare(b.hostId));
  if (hostBinaries.some((h) => !isHex64(h.sha256))) problems.push("a build recorded no host binary digest");
  const results = (Array.isArray(obs?.vkeyRecompute?.results) ? obs.vkeyRecompute.results : []).filter(
    (r) => r?.program === d.program && r.elfSha256 === d.elf.sha256,
  );
  const agreeing = results.filter((r) => r.vkey === d.programVKey).length;

  if (problems.length > 0) {
    throw new Error(`the observation does not support a host revision of ${d.id}:\n - ${problems.join("\n - ")}`);
  }
  const sequence = earlier.length + 1;
  return {
    schema: HOST_REVISION_SCHEMA,
    id: hostRevisionIdOf(d.id, sequence),
    sequence,
    designation: { id: d.id, identity: d.identity },
    predecessor: earlier.at(-1)?.id ?? null,
    reason: input.reason,
    subject,
    changed,
    program: { elfSha256: d.elf.sha256, elfBytes: d.elf.bytes, programVKey: d.programVKey },
    rebuild: {
      verdict: "REPRODUCED",
      minimumHosts: HOST_REVISION_MINIMUM_HOSTS,
      hosts: builds.map((b) => b.hostId).sort(),
      sourceCommits: uniq(builds.map((b) => b.subject.head)).sort(),
      hostBinaries,
      vkeyRecomputed: {
        tool: obs.vkeyRecompute.tool,
        toolSha256: obs.vkeyRecompute.toolSha256,
        agreeing,
        conflicting: results.length - agreeing,
      },
    },
    evidence: { observation: { path: input.observationRef.path, sha256: input.observationRef.sha256 } },
    soundness: SOUNDNESS,
    scope: HOST_REVISION_SCOPE,
  };
}

// ---------------------------------------------------------------------------------------------------------
// The repository
// ---------------------------------------------------------------------------------------------------------

/** The committed revisions, by designation then sequence; a file must be named after the id it holds. */
export function readHostRevisions(repoRoot = "."): HostRevision[] {
  const dir = resolve(repoRoot, HOST_REVISIONS_DIR);
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((f) => f.endsWith(".json"))
    .map((file) => {
      const r = JSON.parse(readFileSync(resolve(dir, file), "utf8")) as HostRevision;
      if (`${r?.id}.json` !== file) throw new Error(`${HOST_REVISIONS_DIR}/${file} holds ${String(r?.id)}`);
      return r;
    })
    .sort(
      (a, b) =>
        String(a.designation?.id).localeCompare(String(b.designation?.id)) || Number(a.sequence) - Number(b.sequence),
    );
}

/** The latest revision of designation `id` among `revisions`, or null when it has none. */
export function latestHostRevisionOf(id: string, revisions: readonly HostRevision[]): HostRevision | null {
  return (
    revisions
      .filter((r) => r?.designation?.id === id)
      .sort((a, b) => a.sequence - b.sequence)
      .at(-1) ?? null
  );
}

/**
 * Whether an observation made of zkvm/host/Cargo.lock at `observedSha256` is still about the checkout's lockfile
 * (`liveSha256`): it is that file, or the checkout's lockfile is the latest recorded host revision's and the observed
 * one is the lockfile that revision revised (the designation's own; a revision names both digests in `changed`).
 *
 * This replaces no content check. An observation that reads crates (proving availability, the circuit tooling) still
 * has to find every crate it read pinned by the checkout's lockfile at the same version and checksum; this only says
 * that a lockfile-only host revision is no reason by itself to measure those unchanged crates again.
 */
export function observedHostLockIsHeld(
  observedSha256: unknown,
  liveSha256: string,
  revisions: readonly HostRevision[],
): boolean {
  if (observedSha256 === liveSha256) return true;
  const designations = uniq(revisions.map((r) => r?.designation?.id));
  return designations.some((id) => {
    const latest = latestHostRevisionOf(id, revisions);
    return (
      latest !== null &&
      latest.subject.hostCargoLockSha256 === liveSha256 &&
      latest.changed.some((c) => c.path === HOST_LOCK_PATH && c.designated === observedSha256)
    );
  });
}

function gitBytes(repoRoot: string, args: string[]): Buffer {
  return execFileSync("git", args, {
    cwd: resolve(repoRoot),
    stdio: ["ignore", "pipe", "ignore"],
    maxBuffer: 64 * 1024 * 1024,
  });
}

/**
 * The designation's own per-file manifest, read from its two trees in the repository's object store (a designated
 * tree is content-addressed, so this is the subject whatever HEAD holds); throws when the trees are not there (a
 * shallow clone) or are not the manifest the designation names.
 */
export function designatedSourceManifest(d: ProgramDesignation, repoRoot = "."): FileDigest[] {
  const of = (tree: string, prefix: string): FileDigest[] => {
    let names: string[];
    try {
      names = gitBytes(repoRoot, ["ls-tree", "-r", "-z", "--name-only", tree])
        .toString("utf8")
        .split("\0")
        .filter(Boolean);
    } catch {
      throw new Error(
        `${d.id}'s tree ${tree} (${prefix}) is not in this repository's object store: a host revision is checked ` +
          "against the designated subject itself, which needs the full history (not a shallow clone)",
      );
    }
    return names.map((name) => ({
      path: `${prefix}/${name}`,
      sha256: sha256Hex(gitBytes(repoRoot, ["cat-file", "blob", `${tree}:${name}`])),
    }));
  };
  const manifest = [...of(d.subject.zkvmGuestTree, "zkvm/guest"), ...of(d.subject.zkvmHostTree, "zkvm/host")];
  if (sourceManifestDigest(manifest) !== d.subject.sourceManifestSha256) {
    throw new Error(`the trees ${d.id} names do not hold the manifest it names (${d.subject.sourceManifestSha256})`);
  }
  return manifest;
}

/**
 * Every way the committed host revisions are not what their committed evidence derives; empty when each is. `set` is
 * the committed designations. A revision is generated from its observation, never edited; its observation is
 * re-derived from the committed raw records by this tree's canonical-build checker.
 */
export function hostRevisionErrors(repoRoot: string, set: readonly ProgramDesignation[]): string[] {
  let revisions: HostRevision[];
  try {
    revisions = readHostRevisions(repoRoot);
  } catch (error) {
    return [error instanceof Error ? error.message : String(error)];
  }
  const errors: string[] = [];
  const earlierOf = new Map<string, HostRevision[]>();
  for (const r of revisions) {
    const at = `host revision ${String(r?.id)}`;
    const d = set.find((x) => x.id === r?.designation?.id);
    if (!d) {
      errors.push(`${at}: ${String(r?.designation?.id)} is no designation`);
      continue;
    }
    const earlier = earlierOf.get(d.id) ?? [];
    earlierOf.set(d.id, [...earlier, r]);
    const observationRel = hostRevisionObservationRel(hostRevisionIdOf(d.id, earlier.length + 1));
    const path = resolve(repoRoot, observationRel);
    if (!existsSync(path)) {
      errors.push(`${at}: its canonical rebuild observation ${observationRel} is missing`);
      continue;
    }
    // The committed (LF) bytes: a checkout that converts line endings holds the same record.
    const text = readFileSync(path, "utf8").replace(/\r\n/g, "\n");
    const evidence = canonicalRebuildEvidenceErrors(repoRoot, observationRel);
    if (evidence.length > 0) {
      errors.push(...evidence.map((e) => `${at}: ${e}`));
      continue;
    }
    try {
      const derived = deriveHostRevision({
        designation: d,
        designatedManifest: designatedSourceManifest(d, repoRoot),
        earlier,
        observation: JSON.parse(text) as CanonicalBuildObservation,
        observationRef: { path: observationRel, sha256: sha256Hex(text) },
        reason: r.reason,
      });
      if (serializeHostRevision(derived) !== serializeHostRevision(r)) {
        errors.push(`${at} is not what its observation derives: a host revision is generated, never edited`);
      }
    } catch (error) {
      errors.push(`${at}: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  return errors;
}

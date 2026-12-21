/**
 * Designation-scoped canonical rebuild evidence for a successor designation (SECURITY-08;
 * docs/SP1_Implementation_Pin_Designation_Registry.md).
 *
 * d1's canonical rebuild observation is one fixed file (CANONICAL_REBUILD_OBSERVATION_REL) judged by
 * `canonicalRebuildEvidenceErrors`, and stays exactly there and exactly so. A successor's observation lives under
 * `evidence/zk/sp1-impl/observations/canonical-rebuild-successors/<designation>/<host>.raw.json`, its raw records beside
 * it (`<host>/builds`, `<host>/vkey-recompute`), and is judged here by the SAME re-derivation (this tree's checker over
 * the committed records, this tree's driver) plus what a successor adds:
 *
 *   - the observation is of THAT designation and its verdict against that designation is REPRODUCED (a d1 observation,
 *     or one of another subject, is another designation's and is refused);
 *   - the outside recompute's tool is the released cargo-prove v6.3.1, bound by a provenance record next to the recompute:
 *     the release URL, the pinned tarball digest (which must equal the digest the CI workflow pins), the retrieved
 *     binary's digest (which must equal the one the recompute names) and the response's length;
 *   - the directory holds only the layout the checker writes (closed), committed exactly as HEAD has it, and its history
 *     is append-only (a committed record is never edited or withdrawn);
 *   - the first designation is refused: its observation is d1's, judged where it is.
 *
 * A local observation is self-attested, as d1's is: the records are what the driver wrote on the machine that ran it.
 * It reproduces the designation on one host; the release rebuild still requires two (CI). It grants no proving authority.
 * Research prototype. Not audited. Testnet/local only. Do not use real funds.
 */
import { existsSync, lstatSync, readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";

import { directoryHistoryErrors } from "./append-only-history";
import { uncommittedEvidenceError } from "./committed-evidence";
import {
  canonicalBuildErrors,
  canonicalBuildVerdict,
  canonicalRebuildEvidenceErrors,
  type CanonicalBuildObservation,
} from "./sp1-canonical-build";
import { acceptanceDesignationError } from "./sp1-archive-acceptance";
import { designationSetErrors, readDesignations, type ProgramDesignation } from "./sp1-designation";

export const CANONICAL_SUCCESSORS_DIR = "evidence/zk/sp1-impl/observations/canonical-rebuild-successors";
export const CANONICAL_WORKFLOW_REL = ".github/workflows/sp1-canonical-build.yml";
export const RECOMPUTE_PROVENANCE_FILE = "cargo-prove-provenance.json";
export const RECOMPUTE_PROVENANCE_SCHEMA = "walletwall.sp1-recompute-tool-provenance.v1";
/** The released cargo-prove the outside recompute runs, and the digest of its tarball (the workflow pins the same). */
export const CARGO_PROVE_RELEASE = {
  tool: "cargo-prove",
  release: "v6.3.1",
  url: "https://github.com/succinctlabs/sp1/releases/download/v6.3.1/cargo_prove_v6.3.1_linux_amd64.tar.gz",
  tarballSha256: "c9d6ee7667fa9e0a2302324a6bb0295c55f6acf0e17a242ad11ee45767bb08df",
} as const;

const HEX64 = /^[0-9a-f]{64}$/;
const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const isObject = (x: unknown): x is Record<string, any> => typeof x === "object" && x !== null && !Array.isArray(x);

export const canonicalSuccessorDirRel = (designationId: string) => `${CANONICAL_SUCCESSORS_DIR}/${designationId}`;
export const canonicalSuccessorObservationRel = (designationId: string, host: string) =>
  `${canonicalSuccessorDirRel(designationId)}/${host}.raw.json`;

/** Every file under `dir` (repository-relative, posix, sorted); a link or special file is reported by name. */
function filesUnder(repoRoot: string, rel: string, links: string[]): string[] {
  const full = resolve(repoRoot, rel);
  const out: string[] = [];
  for (const name of readdirSync(full).sort()) {
    const child = `${rel}/${name}`;
    const st = lstatSync(resolve(repoRoot, child));
    if (st.isSymbolicLink()) links.push(child);
    else if (st.isDirectory()) out.push(...filesUnder(repoRoot, child, links));
    else if (st.isFile()) out.push(child);
    else links.push(child);
  }
  return out;
}

/** The tarball digest the CI workflow's vkey-recompute job verifies before extraction, or null when none is read. */
export function workflowPinnedCargoProveDigest(repoRoot: string): string | null {
  const p = resolve(repoRoot, CANONICAL_WORKFLOW_REL);
  if (!existsSync(p)) return null;
  const m = /echo "([0-9a-f]{64}) {2}cargo-prove\.tar\.gz" \| sha256sum -c -/.exec(readFileSync(p, "utf8"));
  return m ? m[1] : null;
}

/** Every way `provenance` is not the record of the cargo-prove release the observation's recompute names. */
export function recomputeProvenanceErrors(
  provenance: unknown,
  observation: CanonicalBuildObservation,
  workflowDigest: string | null,
): string[] {
  const out: string[] = [];
  if (!isObject(provenance)) return ["the recompute provenance is not an object"];
  const p = provenance;
  if (p.schema !== RECOMPUTE_PROVENANCE_SCHEMA)
    out.push(`the provenance schema must be ${RECOMPUTE_PROVENANCE_SCHEMA}`);
  if (p.tool !== CARGO_PROVE_RELEASE.tool || p.release !== CARGO_PROVE_RELEASE.release) {
    out.push(`the provenance is not of ${CARGO_PROVE_RELEASE.tool} ${CARGO_PROVE_RELEASE.release}`);
  }
  if (p.download?.url !== CARGO_PROVE_RELEASE.url)
    out.push("the provenance names another download URL than the release's");
  if (p.download?.finalHttpStatus !== 200) out.push("the download did not end with HTTP 200");
  if (
    p.pinnedDigest?.sha256 !== CARGO_PROVE_RELEASE.tarballSha256 ||
    p.tarball?.sha256 !== CARGO_PROVE_RELEASE.tarballSha256
  ) {
    out.push(`the tarball digest is not the pinned ${CARGO_PROVE_RELEASE.tarballSha256}`);
  }
  if (workflowDigest === null)
    out.push(`${CANONICAL_WORKFLOW_REL} pins no cargo-prove tarball digest this record can be held to`);
  else if (workflowDigest !== CARGO_PROVE_RELEASE.tarballSha256) {
    out.push(`the workflow pins ${workflowDigest}, not the digest this record names`);
  }
  if (
    !Number.isSafeInteger(p.tarball?.bytes) ||
    p.tarball.bytes <= 0 ||
    p.download?.responseHeaders?.contentLength !== p.tarball.bytes
  ) {
    out.push("the tarball length is not the response's Content-Length");
  }
  if (!HEX64.test(String(p.binary?.sha256)) || p.binary.sha256 !== observation?.vkeyRecompute?.toolSha256) {
    out.push("the retrieved binary's digest is not the one the outside recompute names");
  }
  if (typeof p.binary?.version !== "string" || p.binary.version !== observation?.vkeyRecompute?.tool) {
    out.push("the binary's version is not the one the outside recompute names");
  }
  if (typeof p.download?.redirectedTo === "string" && /[?&](sig|jwt)=/.test(p.download.redirectedTo)) {
    out.push("the provenance records a signed URL");
  }
  return out;
}

export interface CanonicalSuccessorEvidence {
  designation: string;
  files: string[];
  observations: string[];
  errors: string[];
}
export type CanonicalSuccessorState = "NO_RECORD" | "ACCEPTED" | "REFUSED";

export function canonicalSuccessorState(e: CanonicalSuccessorEvidence): CanonicalSuccessorState {
  if (e.errors.length > 0) return "REFUSED";
  return e.observations.length === 0 ? "NO_RECORD" : "ACCEPTED";
}

/**
 * What the repository holds for `designationId`'s canonical rebuild, judged. NO_RECORD while the directory is absent;
 * ACCEPTED when every observation in it reproduces the designation, re-derives from its committed records, names this
 * tree's driver and checker, carries its recompute provenance, and the directory is closed, committed and append-only.
 * Anything else is REFUSED with every reason, never read as "no record".
 */
export function canonicalSuccessorEvidence(
  repoRoot: string,
  designationId: string,
  options: { minimumHosts?: number } = {},
): CanonicalSuccessorEvidence {
  const dirRel = canonicalSuccessorDirRel(designationId);
  const out: CanonicalSuccessorEvidence = { designation: designationId, files: [], observations: [], errors: [] };
  const err = (e: string) => out.errors.push(e);
  const set = readDesignations(repoRoot);
  const malformed = designationSetErrors(set);
  if (malformed.length > 0) {
    err(`the designations are not a valid set: ${malformed.join("; ")}`);
    return out;
  }
  const refused = acceptanceDesignationError(set, designationId);
  if (refused !== null) {
    err(refused);
    return out;
  }
  const d = set.find((x) => x.id === designationId) as ProgramDesignation;
  const dir = resolve(repoRoot, dirRel);
  if (!existsSync(dir)) return out;
  if (!lstatSync(dir).isDirectory()) {
    err(`${dirRel} is not a directory`);
    return out;
  }
  const links: string[] = [];
  out.files = filesUnder(repoRoot, dirRel, links);
  for (const l of links) err(`${l} is not a regular file or directory`);
  const dirty = uncommittedEvidenceError(out.files, repoRoot);
  if (dirty !== null) err(`the canonical rebuild evidence is not as committed: ${dirty}`);
  for (const h of directoryHistoryErrors(repoRoot, dirRel)) err(h);

  const observationFiles = out.files.filter((f) => /^[^/]+\.raw\.json$/.test(f.slice(dirRel.length + 1)));
  out.observations = observationFiles;
  const hosts = observationFiles.map((f) => f.slice(dirRel.length + 1).replace(/\.raw\.json$/, ""));
  for (const host of hosts) if (!HOST_LABEL.test(host)) err(`${host} is not a host label`);
  // The closed layout: each observation, and under <host>/: builds/<host>/<the driver's records> (checked by the
  // re-derivation) and vkey-recompute/<host>.txt plus its provenance.
  for (const f of out.files) {
    const tail = f.slice(dirRel.length + 1);
    if (/^[^/]+\.raw\.json$/.test(tail)) continue;
    const m = /^([^/]+)\/(builds\/.+|vkey-recompute\/[^/]+)$/.exec(tail);
    if (!m || !hosts.includes(m[1])) {
      err(`${f} belongs to no observation of this designation`);
      continue;
    }
    if (
      m[2].startsWith("vkey-recompute/") &&
      m[2] !== `vkey-recompute/${m[1]}.txt` &&
      m[2] !== `vkey-recompute/${RECOMPUTE_PROVENANCE_FILE}`
    ) {
      err(`${f} is neither the recompute record nor its provenance`);
    }
  }
  if (observationFiles.length === 0 && out.files.length > 0) err(`${dirRel} holds records without an observation`);

  const minimumHosts = options.minimumHosts ?? 1;
  const workflowDigest = workflowPinnedCargoProveDigest(repoRoot);
  for (const rel of observationFiles) {
    for (const e of canonicalRebuildEvidenceErrors(repoRoot, rel)) err(e);
    let obs: CanonicalBuildObservation;
    try {
      obs = JSON.parse(readFileSync(resolve(repoRoot, rel), "utf8")) as CanonicalBuildObservation;
    } catch (error) {
      err(`${rel} is not JSON: ${(error as Error).message}`);
      continue;
    }
    if (obs?.designation !== designationId)
      err(`${rel} is of designation ${String(obs?.designation)}, not ${designationId}`);
    const verdict = canonicalBuildVerdict(obs, d, { minimumHosts });
    if (verdict !== "REPRODUCED") {
      err(`${rel}: ${verdict}: ${canonicalBuildErrors(obs, d, { minimumHosts }).join("; ")}`);
    }
    const host = rel.slice(dirRel.length + 1).replace(/\.raw\.json$/, "");
    const provRel = `${dirRel}/${host}/vkey-recompute/${RECOMPUTE_PROVENANCE_FILE}`;
    if (!out.files.includes(provRel)) {
      err(`${rel} has no recompute provenance (${provRel})`);
    } else {
      try {
        const prov = JSON.parse(readFileSync(resolve(repoRoot, provRel), "utf8"));
        for (const e of recomputeProvenanceErrors(prov, obs, workflowDigest)) err(`${provRel}: ${e}`);
      } catch (error) {
        err(`${provRel} is not JSON: ${(error as Error).message}`);
      }
    }
  }
  return out;
}

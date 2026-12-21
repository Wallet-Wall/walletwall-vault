/**
 * Designation-scoped archive acceptance: re-reads one WalletWall-controlled mirror of the circuit archive byte for byte
 * and writes a mirror observation under evidence/zk/sp1-impl/archive-acceptances/<designation>/
 * (scripts/lib/sp1-archive-acceptance.ts). A mirror counts only when the bytes it serves are exactly the canonical
 * archive; this tool measures that once, at the time it runs. It is not continuous availability.
 *
 *   npx tsx scripts/measure-sp1-archive-acceptance-mirror.ts --designation <id> --location <as the record names it> \
 *     --url <https URL to read> [--auth-env <NAME of an environment variable holding a bearer token>] \
 *     --control "<who controls it>" --host <label> --expect-bytes <N> --expect-sha256 <hex>
 *
 * It is PA2B's scripts/measure-sp1-circuit-mirror.ts with the output path derived, not given: the designation's
 * circuit-archive-mirror-<provider>.raw.json, created once. PA2B's script is bound to d1's committed observations byte
 * for byte and is not edited. The URL's query string and any token are never recorded: only the host and path. The
 * bytes are hashed as they stream and never written to disk. Research prototype.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { AGREES } from "./lib/sp1-circuit-archive";
import { MIRROR_SCHEMA, mirrorIdentity, serializeJson, type MirrorObservation } from "./lib/sp1-circuit-acquisition";
import { ACCEPTANCE_MIRROR_SCRIPT_REL, acceptanceAnchor, acceptanceMirrorRel } from "./lib/sp1-archive-acceptance";
import { runScript } from "./lib/run-script";
import { createEvidenceOutputDirectory, writeNewFiles } from "./lib/write-once";

const REPO = fileURLToPath(new URL("..", import.meta.url));
const sha256 = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
const utcNow = () => new Date().toISOString().replace(/\.\d{3}Z$/, "Z");

function arg(name: string, required = true): string | undefined {
  const i = process.argv.indexOf(name);
  const value = i === -1 ? undefined : process.argv[i + 1];
  if (required && (value === undefined || value.startsWith("--"))) throw new Error(`${name} is required`);
  return value;
}

runScript(async () => {
  const designation = arg("--designation") as string;
  acceptanceAnchor(REPO, designation); // refuses an unknown, first or uncommitted designation before any read
  const location = arg("--location") as string;
  const identity = mirrorIdentity(location);
  if (identity === null) throw new Error(`--location ${location} is not a WalletWall mirror location`);
  const out = resolve(REPO, acceptanceMirrorRel(designation, identity.split(":")[0]));
  const url = new URL(arg("--url") as string);
  if (url.protocol !== "https:") throw new Error("--url must be https");
  const authEnv = arg("--auth-env", false);
  const control = arg("--control") as string;
  const host = arg("--host") as string;
  const expected = { bytes: Number(arg("--expect-bytes")), sha256: String(arg("--expect-sha256")).toLowerCase() };
  if (!Number.isSafeInteger(expected.bytes) || expected.bytes <= 0 || !/^[0-9a-f]{64}$/.test(expected.sha256)) {
    throw new Error("--expect-bytes and --expect-sha256 must be the canonical archive's length and sha256");
  }
  const headers: Record<string, string> = {};
  if (authEnv) {
    const token = process.env[authEnv];
    if (!token) throw new Error(`${authEnv} is not set`);
    headers.Authorization = `Bearer ${token}`;
  }
  const startedAtUtc = utcNow();
  const r = await fetch(url, { headers, redirect: "error" });
  const hash = createHash("sha256");
  let bytes = 0;
  if (r.body) {
    for await (const chunk of r.body as unknown as AsyncIterable<Uint8Array>) {
      hash.update(chunk);
      bytes += chunk.length;
    }
  }
  const finishedAtUtc = utcNow();
  const digest = hash.digest("hex");
  const length = r.headers.get("content-length");
  const agrees = r.status === 200 && bytes === expected.bytes && digest === expected.sha256;
  const observation: MirrorObservation = {
    schema: MIRROR_SCHEMA,
    host,
    measuredAtUtc: utcNow(),
    tool: { script: ACCEPTANCE_MIRROR_SCRIPT_REL, scriptSha256: sha256(readFileSync(fileURLToPath(import.meta.url))) },
    location,
    control,
    fetch: {
      urlHost: url.host,
      urlPath: url.pathname,
      httpCode: r.status,
      startedAtUtc,
      finishedAtUtc,
      responseHeaders: {
        lastModified: r.headers.get("last-modified"),
        etag: r.headers.get("etag"),
        contentLength: length === null ? null : Number(length),
      },
    },
    bytes,
    sha256: digest,
    expected,
    agreement: agrees ? AGREES : "DISAGREES",
  };
  createEvidenceOutputDirectory(dirname(out), REPO);
  writeNewFiles([[out, serializeJson(observation)]], "an acceptance observation is never overwritten");
  console.log(`${location} (${designation}) served ${bytes} bytes, sha256 ${digest}: ${observation.agreement}`);
  if (!agrees) process.exitCode = 1;
});

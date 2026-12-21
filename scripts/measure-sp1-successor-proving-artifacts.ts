/**
 * Measures, read-only, what can be established about proving availability for a SUCCESSOR designation without the
 * circuit artifacts, and writes the observation under that designation's own directory (SECURITY-11;
 * scripts/lib/sp1-successor.ts).
 *
 *   cargo tree --offline --locked -e features -i sp1-recursion-gnark-ffi   (in zkvm/host) > <tree file>
 *   npx tsx scripts/measure-sp1-successor-proving-artifacts.ts --designation <id> --cargo-home <dir> --home <dir> \
 *                                                              --cargo-tree <tree file> [--host <id>]
 *
 * The measurement itself is the first designation's, unchanged (measureProvingArtifacts): the crates the checkout's
 * zkvm/host/Cargo.lock pins, read from the cargo cache and held to the lockfile's checksums; the host's gnark feature
 * tree; whether circuit artifacts and gnark images are present on this host. It downloads nothing, pulls nothing and
 * proves nothing. What differs is whose it is: the first designation's observation is bound to its own script by
 * sha256 and is never overwritten, so a successor is measured by this script into its own file, and only while HEAD
 * holds that successor's subject. Research prototype. Not audited. Testnet/local only.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { latestDesignation, readDesignations, subjectFreshnessErrors } from "./lib/sp1-designation";
import { GNARK_TREE_COMMAND, measureProvingArtifacts } from "./lib/sp1-proving-availability";
import { runScript } from "./lib/run-script";
import { SUCCESSOR_ARTIFACTS_SCRIPT_REL, successorArtifactsObservationRel } from "./lib/sp1-successor-scope";
import { writeNewFiles } from "./lib/write-once";

const REPO = fileURLToPath(new URL("..", import.meta.url));

function arg(name: string): string {
  const i = process.argv.indexOf(name);
  const value = i === -1 ? undefined : process.argv[i + 1];
  if (!value || value.startsWith("--")) throw new Error(`${name} is required`);
  return value;
}

function localImages(repository: string): string[] {
  const r = spawnSync(
    "docker",
    ["image", "ls", "--no-trunc", "--format", "{{.Repository}}:{{.Tag}} {{.ID}} {{.Digest}}", repository],
    { encoding: "utf8" },
  );
  if (r.status !== 0)
    throw new Error(`docker did not answer (${String(r.stderr || r.error)}): the local images are unmeasured`);
  return r.stdout.split(/\r?\n/).filter((l) => l.trim() !== "");
}

runScript(async () => {
  const id = arg("--designation");
  const host = process.argv.includes("--host") ? arg("--host") : "developer-workstation";
  const set = readDesignations(REPO);
  const d = set.find((x) => x.id === id);
  if (!d) throw new Error(`${id} is not a committed designation`);
  if (d.predecessor === null) throw new Error(`${id} is the first designation: it is measured by its own script`);
  if (latestDesignation(set)?.id !== id) throw new Error(`${id} is not the latest designation: HEAD is not held to it`);
  const stale = subjectFreshnessErrors(d, REPO);
  if (stale.length > 0) {
    throw new Error(
      `the checkout does not hold ${id}'s subject, so nothing measured here is its:\n - ${stale.join("\n - ")}`,
    );
  }
  const obs = measureProvingArtifacts({
    repoRoot: REPO,
    cargoHome: arg("--cargo-home"),
    home: arg("--home"),
    hostId: host,
    cargoTree: { command: GNARK_TREE_COMMAND, output: readFileSync(arg("--cargo-tree"), "utf8") },
    localImages,
    measuredAtUtc: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    tool: {
      script: SUCCESSOR_ARTIFACTS_SCRIPT_REL,
      scriptSha256: createHash("sha256")
        .update(readFileSync(resolve(REPO, SUCCESSOR_ARTIFACTS_SCRIPT_REL)))
        .digest("hex"),
    },
  });
  const rel = successorArtifactsObservationRel(id, host);
  mkdirSync(dirname(resolve(REPO, rel)), { recursive: true });
  writeNewFiles([[resolve(REPO, rel), `${JSON.stringify(obs, null, 2)}\n`]], "an observation is never overwritten");
  console.log(
    `${rel}: circuit ${obs.source.circuitVersion}, groth16_vk.bin sha256 ${obs.source.groth16Vk.sha256}, ` +
      `gnark ${obs.gnark.backend}, local artifacts ${obs.local.groth16DirPresent ? "present" : "absent"}`,
  );
});

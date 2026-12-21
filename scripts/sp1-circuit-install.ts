/**
 * Installs a verified SP1 Groth16 circuit archive (scripts/lib/sp1-circuit-install.ts), for designation d1, or, with
 * --designation, for a successor designation from its own accepted acceptance record (scripts/lib/sp1-successor-circuit.ts).
 *
 *   npm run sp1:circuit-install -- --archive <file.tar.gz> --record <record.json> --destination-root <absolute dir>
 *   npm run sp1:circuit-install -- --designation <successor> --archive <file.tar.gz> \
 *     --record evidence/zk/sp1-impl/archive-acceptances/<successor>/archive-record.json --destination-root <absolute dir>
 *
 * The record must be a production record: a file directly in evidence/zk/sp1-impl/proving-archives (none exists
 * yet; an acquisition lane creates one from measured bytes), exactly as committed, accepted for d1. The anchor is read
 * from the committed evidence of the checkout this script lives in, never from the working directory. The archive is
 * installed at <destination-root>/<circuit version> only if every check passes; an existing target is refused, never
 * merged or replaced, and there is no option that changes that. Use a root that holds nothing else, and the same root
 * as the prove gate's --circuit-root.
 *
 * No network, no download, no SP1, no tar(1). Research prototype. Not audited. Testnet/local only.
 */
import { fileURLToPath } from "node:url";

import { installCircuitArchive } from "./lib/sp1-circuit-install";
import { committedProductionAnchor, committedProductionRecord } from "./lib/sp1-circuit-tooling";
import { successorAnchor, successorAuthoritativeRecord } from "./lib/sp1-successor-circuit";
import { runScript } from "./lib/run-script";

const REPO = fileURLToPath(new URL("..", import.meta.url));

function arg(name: string): string {
  const i = process.argv.indexOf(name);
  const value = i === -1 ? undefined : process.argv[i + 1];
  if (!value) throw new Error(`${name} is required`);
  return value;
}

/** --designation <id>, or undefined when absent (the first designation's production record and anchor). */
function designation(): string | undefined {
  const i = process.argv.indexOf("--designation");
  if (i === -1) return undefined;
  const value = process.argv[i + 1];
  if (!value || value.startsWith("--")) throw new Error("--designation needs a value");
  return value;
}

runScript(async () => {
  // Without --designation: the first designation's production record and anchor, as before. With it: a successor's
  // own anchor and its committed, ACCEPTED acceptance record only (SECURITY-12); nothing else is authoritative.
  const id = designation();
  // The record first, then the anchor: a record that is not authoritative is refused as such, whatever the anchor.
  const record =
    id === undefined
      ? committedProductionRecord(arg("--record"), REPO)
      : successorAuthoritativeRecord(REPO, id, arg("--record"));
  const anchor = id === undefined ? committedProductionAnchor(REPO) : successorAnchor(REPO, id);
  const result = await installCircuitArchive({
    archivePath: arg("--archive"),
    record,
    anchor,
    destinationRoot: arg("--destination-root"),
  });
  console.log(JSON.stringify(result, null, 2));
});

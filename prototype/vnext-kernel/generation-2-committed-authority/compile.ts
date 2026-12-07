/**
 * EXPERIMENTAL PROTOTYPE TOOLING — NOT PRODUCTION.
 *
 * Compiles the COMMITTED-AUTHORITY SUCCESSOR through the Generation-2 candidate's own compiler path
 * (generation-2/compile.ts: the pinned solc, the same settings, in memory), and never writes artifacts.
 *
 * WHY ITS OWN TREE. generation-2/ is the measured input of the Generation-2 admission receipts, and
 * generation-2-binding-lapse/ is the merged record of the kernel this one extends. Neither moves. The successor's
 * relation to the lapse kernel is enforced, not remembered: test/Gen2CommittedAuthorityDerivation.test.ts.
 *
 * NOTHING IS COPIED BUT THE KERNEL. It imports the candidate's plane interface by path and is deployed behind the
 * candidate's own factory, unmodified: the factory is generic in its implementation address, and `genesisSalt` and
 * `initialize` are unchanged.
 */
import fs from "node:fs";

import type { CompiledUnit } from "../erc20-spend-plane/compile.js";
import { compileGen2 } from "../generation-2/compile.js";

export const COMMITTED_ROOT = "prototype/vnext-kernel/generation-2-committed-authority";
export const COMMITTED_SOURCE = `${COMMITTED_ROOT}/contracts/VaultKernelGen2CommittedPrototype.sol`;
export const COMMITTED_KERNEL = "VaultKernelGen2CommittedPrototype";

const lf = (s: string): string => s.split("\r\n").join("\n");

export function committedSource(): string {
  return lf(fs.readFileSync(COMMITTED_SOURCE, "utf8"));
}

function compile(text: string): CompiledUnit {
  const unit = compileGen2({ extraSources: { [COMMITTED_SOURCE]: text }, only: [COMMITTED_KERNEL] }).units.get(
    COMMITTED_KERNEL,
  );
  if (!unit) throw new Error("the successor did not compile to " + COMMITTED_KERNEL);
  return unit;
}

let cached: CompiledUnit | undefined;

/** The successor, compiled once per process. */
export function committedUnit(): CompiledUnit {
  if (!cached) cached = compile(committedSource());
  return cached;
}

/**
 * Exact-once textual edits of the successor, applied in order and compiled in memory. An anchor that is missing or
 * that occurs twice throws: a mutant that silently edits the wrong statement, or none, proves nothing.
 */
export function compileMutatedCommitted(...edits: (readonly [from: string, to: string])[]): CompiledUnit {
  if (edits.length === 0) throw new Error("a mutant with no edit is the successor");
  let text = committedSource();
  for (const [from, to] of edits) {
    const at = text.indexOf(from);
    if (at < 0 || text.indexOf(from, at + 1) >= 0) throw new Error("not exactly one occurrence: " + from);
    text = text.slice(0, at) + to + text.slice(at + from.length);
  }
  return compile(text);
}

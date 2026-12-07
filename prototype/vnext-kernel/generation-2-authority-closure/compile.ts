/**
 * EXPERIMENTAL PROTOTYPE TOOLING — NOT PRODUCTION.
 *
 * Compiles the AUTHORITY-CLOSURE SUCCESSOR through the Generation-2 candidate's own compiler path
 * (generation-2/compile.ts: the pinned solc, the same settings, in memory), and never writes artifacts.
 *
 * WHY ITS OWN TREE. generation-2/ is the measured input of the Generation-2 admission receipts,
 * generation-2-binding-lapse/ is the merged record of the D1-profile kernel, and
 * generation-2-committed-authority/ is the experimental checkpoint this kernel is derived from. None of them moves.
 * The successor's relation to that checkpoint is enforced, not remembered:
 * test/Gen2AuthorityClosureDerivation.test.ts.
 *
 * NOTHING IS COPIED BUT THE KERNEL. It imports the candidate's plane interface by path and is deployed behind the
 * candidate's own factory, unmodified: the factory is generic in its implementation address, and `genesisSalt` and
 * `initialize` keep their signatures.
 */
import fs from "node:fs";

import type { CompiledUnit } from "../erc20-spend-plane/compile.js";
import { compileGen2 } from "../generation-2/compile.js";

export const CLOSURE_ROOT = "prototype/vnext-kernel/generation-2-authority-closure";
export const CLOSURE_SOURCE = `${CLOSURE_ROOT}/contracts/VaultKernelGen2ClosurePrototype.sol`;
export const CLOSURE_KERNEL = "VaultKernelGen2ClosurePrototype";

/** The kernel's own constant, mirrored for the suites. A test compares it with the compiled getter. */
export const TRIGGER_COOLDOWN_SECONDS = 7 * 86_400;

const lf = (s: string): string => s.split("\r\n").join("\n");

export function closureSource(): string {
  return lf(fs.readFileSync(CLOSURE_SOURCE, "utf8"));
}

function compile(text: string): CompiledUnit {
  const unit = compileGen2({ extraSources: { [CLOSURE_SOURCE]: text }, only: [CLOSURE_KERNEL] }).units.get(
    CLOSURE_KERNEL,
  );
  if (!unit) throw new Error("the successor did not compile to " + CLOSURE_KERNEL);
  return unit;
}

let cached: CompiledUnit | undefined;

/** The successor, compiled once per process. */
export function closureUnit(): CompiledUnit {
  if (!cached) cached = compile(closureSource());
  return cached;
}

/**
 * Exact-once textual edits of the successor, applied in order and compiled in memory. An anchor that is missing or
 * that occurs twice throws: a mutant that silently edits the wrong statement, or none, proves nothing.
 */
export function compileMutatedClosure(...edits: (readonly [from: string, to: string])[]): CompiledUnit {
  if (edits.length === 0) throw new Error("a mutant with no edit is the successor");
  let text = closureSource();
  for (const [from, to] of edits) {
    const at = text.indexOf(from);
    if (at < 0 || text.indexOf(from, at + 1) >= 0) throw new Error("not exactly one occurrence: " + from);
    text = text.slice(0, at) + to + text.slice(at + from.length);
  }
  return compile(text);
}

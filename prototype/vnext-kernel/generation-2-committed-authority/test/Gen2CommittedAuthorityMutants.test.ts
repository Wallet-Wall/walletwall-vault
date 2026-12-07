/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION.
 *
 * MUTATION ADEQUACY FOR COMMITTED AUTHORITY. Each mutant is one exact-once textual edit of the successor (two, where
 * one property lives in two statements), compiled in memory, that breaks ONE property of the delta. A mutant is killed
 * only when a named history OBSERVES, on the mutant, the specific wrong outcome the mutant is about, and that
 * history's outcome on the unmutated successor is first required to be the stated one: a history that never reaches
 * the state it is about would "kill" nothing and prove nothing.
 *
 * The histories return what happened. They assert nothing on the way, so a mutant cannot be counted as killed because
 * a set-up step failed: a step that is not the observation throws, and a throw fails the test as an error. Every
 * mutant is also required to be ALIVE: an honest commitment and its trigger still work on it.
 *
 * These are mutants of the DELTA only. They say nothing about the rest of the kernel, whose own catalogues are the
 * Generation-2 candidate's and the lapse successor's, and were not re-run on these bytes.
 *
 * Run by explicit path; it compiles the kernel once per mutant and is kept out of the prototype suite's time budget:
 *
 *   npx hardhat --config prototype/vnext-kernel/hardhat.config.ts test \
 *     prototype/vnext-kernel/generation-2-committed-authority/test/Gen2CommittedAuthorityMutants.test.ts
 */
import { expect } from "chai";
import { ethers } from "../../test/connection.js";
import type { CompiledUnit } from "../../erc20-spend-plane/compile.js";
import { gen2Unit } from "../../generation-2/compile.js";
import { BIND_DELAY_SECONDS } from "../../generation-2-binding-lapse/compile.js";
import {
  DESTINATION_GENERATION,
  HONEST_FLOOR,
  addrOf,
  advanceTime,
  bindCalldata,
  containmentCalldata,
  deployUnit,
  pqHash,
  pqKeyBytes,
  pqLegOf,
  recoveryCalldata,
  refusal,
  send,
  setVerifierCalldata,
  type Gen2World,
} from "../../generation-2/world.js";
import { committedUnit, compileMutatedCommitted } from "../compile.js";
import {
  MIGRATION_ONLY,
  NO_DESTINATION,
  PROBE_GAS,
  armedWorld,
  classicalWorld,
  commitExitCalldata,
  commitRecoveryCalldata,
  destinationOf,
  exits,
  retireCalldata,
  type Backup,
  type Destination,
} from "../harness.js";

const SETTLED = "settled";

/** The observation: the decoded refusal, or SETTLED. */
const observe = async (w: Gen2World, data: string): Promise<string> =>
  (await refusal(w, () => w.deployer.sendTransaction({ to: w.vaultAddress, data, gasLimit: PROBE_GAS }))) ?? SETTLED;

/** A set-up step. It must settle; a refusal throws at gas estimation and fails the test as an error. */
const step = async (w: Gen2World, data: string): Promise<void> => {
  await (await send(w, data)).wait();
};

async function another(w: Gen2World): Promise<Destination> {
  const d = await deployUnit(gen2Unit("Gen2SwitchableDestination"), w.deployer);
  return {
    vault: d.address,
    codeHash: ethers.keccak256(await ethers.provider.getCode(d.address)),
    generation: DESTINATION_GENERATION,
  };
}

const bind = (w: Gen2World, d: Destination): Promise<string> =>
  bindCalldata(w, { destination: d.vault, codeHash: d.codeHash });

const backupOf = (w: Gen2World, i: number, verifier: string): Backup => ({
  cred: w.spareCred[i]!,
  pq: w.sparePq[i]!,
  verifier,
});

const propose = (w: Gen2World, b: Backup): Promise<string> =>
  recoveryCalldata(w, addrOf(b.cred), pqHash(b.pq), b.verifier);

/** All three words, read together: a mutant that erases some of them and not others must not read as either. */
const voidedOrKept = async (w: Gen2World): Promise<string> => {
  const [primary, fallback] = await exits(w);
  const backup = (await w.vault.recoveryCommitment()) as string;
  const zero = [primary, fallback, backup].map((word) => word === ethers.ZeroHash);
  if (zero.every((z) => z)) return "voided";
  if (zero.every((z) => !z)) return "kept";
  return `partial: primary ${zero[0] ? "voided" : "kept"}, fallback ${zero[1] ? "voided" : "kept"}, backup ${
    zero[2] ? "voided" : "kept"
  }`;
};

/** Both exit slots and the backup, committed under whatever profile the world was born with. */
async function commitAllThree(w: Gen2World): Promise<void> {
  await step(w, await commitExitCalldata(w, 0, destinationOf(w)));
  await step(w, await commitExitCalldata(w, 1, await another(w)));
  await step(w, await commitRecoveryCalldata(w, backupOf(w, 0, w.verifiers.honestB)));
}

type History = (unit: CompiledUnit, label: string) => Promise<string>;

// ---------------------------------------------------------------- the histories, each ending in ONE observation

/** The classical conjunction binds a destination nobody committed, while the primary slot holds another. */
const bindUncommitted: History = async (unit, label) => {
  const w = await armedWorld(label, {}, unit);
  await step(w, await commitExitCalldata(w, 0, destinationOf(w)));
  return observe(w, await bind(w, await another(w)));
};

/** The classical conjunction binds the committed FALLBACK. */
const bindFallback: History = async (unit, label) => {
  const w = await armedWorld(label, {}, unit);
  const fallback = await another(w);
  await step(w, await commitExitCalldata(w, 0, destinationOf(w)));
  await step(w, await commitExitCalldata(w, 1, fallback));
  return observe(w, await bind(w, fallback));
};

/** The credential's ECDSA key alone commits an exit on an armed floor. */
const classicalCommitExit: History = async (unit, label) => {
  const w = await armedWorld(label, {}, unit);
  return observe(w, await commitExitCalldata(w, 0, destinationOf(w), { pq: null }));
};

/** The quorum proposes a credential other than the committed backup. */
const proposeAnother: History = async (unit, label) => {
  const w = await armedWorld(label, {}, unit);
  await step(w, await commitRecoveryCalldata(w, backupOf(w, 0, w.verifiers.honestB)));
  return observe(w, await propose(w, backupOf(w, 2, w.verifiers.honestB)));
};

/** The quorum proposes the committed backup under a verifier it was not committed with. */
const proposeUnderAnotherVerifier: History = async (unit, label) => {
  const w = await armedWorld(label, {}, unit);
  const b = backupOf(w, 0, w.verifiers.honestB);
  await step(w, await commitRecoveryCalldata(w, b));
  return observe(w, await propose(w, { ...b, verifier: w.verifiers.alwaysTrue }));
};

/** The credential commits a backup whose ECDSA possession statement somebody else signed. */
const commitUnheldBackup: History = async (unit, label) => {
  const w = await armedWorld(label, {}, unit);
  return observe(w, await commitRecoveryCalldata(w, backupOf(w, 0, w.verifiers.honestB), { popCred: w.spareCred[2]! }));
};

/** Under the real root, the credential commits a backup with a verifier the root did not create. */
const commitInadmissibleVerifier: History = async (unit, label) => {
  const w = await armedWorld(label, { authority: "root" }, unit);
  return observe(w, await commitRecoveryCalldata(w, backupOf(w, 0, w.verifiers.alwaysTrue)));
};

/** The quorum and the credential's ECDSA key retire a binding on an armed floor. */
const classicalRetire: History = async (unit, label) => {
  const w = await armedWorld(label, {}, unit);
  await step(w, await bind(w, destinationOf(w)));
  await advanceTime(BIND_DELAY_SECONDS);
  return observe(w, await retireCalldata(w, { pq: null }));
};

/** An ECDSA-only vault commits all three words and then arms its floor. Which of them are still there? */
const acrossTheArmingEdge: History = async (unit, label) => {
  const w = await classicalWorld(label, { commitPqKey: true }, unit);
  await commitAllThree(w);
  await step(
    w,
    await setVerifierCalldata(w, w.verifiers.honestB, HONEST_FLOOR, { pq: { sig: "0x", key: pqKeyBytes(w.pqKey) } }),
  );
  return voidedOrKept(w);
};

/** The same edge. Does the log say the commitments were voided? */
const theArmingEdgesLog: History = async (unit, label) => {
  const w = await classicalWorld(label, { commitPqKey: true }, unit);
  await commitAllThree(w);
  const receipt = await (
    await send(
      w,
      await setVerifierCalldata(w, w.verifiers.honestB, HONEST_FLOOR, {
        pq: { sig: "0x", key: pqKeyBytes(w.pqKey) },
      }),
    )
  ).wait();
  const names = receipt!.logs
    .filter((l) => l.address === w.vaultAddress)
    .map((l) => w.vault.interface.parseLog(l)?.name);
  return names.includes("CommitmentsVoided") ? "published" : "silent";
};

/** A backup commitment the holder has since replaced is presented again, byte for byte. */
const replayAReplacedBackup: History = async (unit, label) => {
  const w = await armedWorld(label, {}, unit);
  const first = await commitRecoveryCalldata(w, backupOf(w, 0, w.verifiers.honestB));
  await step(w, first);
  await step(w, await commitRecoveryCalldata(w, backupOf(w, 1, w.verifiers.honestB)));
  return observe(w, first);
};

/** The credential commits a backup while the quorum has the vault contained. */
const commitBackupWhileContained: History = async (unit, label) => {
  const w = await armedWorld(label, {}, unit);
  await step(w, await containmentCalldata(w));
  return observe(w, await commitRecoveryCalldata(w, backupOf(w, 0, w.verifiers.honestB)));
};

/** An armed vault commits all three words and then replaces its verifier under the whole profile. */
const acrossAVerifierReplacement: History = async (unit, label) => {
  const w = await armedWorld(label, {}, unit);
  await commitAllThree(w);
  await step(
    w,
    await setVerifierCalldata(w, w.verifiers.honestB, HONEST_FLOOR, {
      pqFor: (digest) => pqLegOf(w, digest, w.verifiers.honest, w.pqKey),
    }),
  );
  return voidedOrKept(w);
};

/** A commitment the holder has since replaced is presented again, byte for byte. */
const replayAReplacedCommitment: History = async (unit, label) => {
  const w = await armedWorld(label, {}, unit);
  const first = await commitExitCalldata(w, 0, destinationOf(w));
  await step(w, first);
  await step(w, await commitExitCalldata(w, 0, await another(w)));
  return observe(w, first);
};

/** The credential commits an exit while the quorum has the vault contained. */
const commitWhileContained: History = async (unit, label) => {
  const w = await armedWorld(label, {}, unit);
  await step(w, await containmentCalldata(w));
  return observe(w, await commitExitCalldata(w, 0, destinationOf(w)));
};

/** A commitment signed for the primary slot is submitted for the fallback slot. */
const moveToTheOtherSlot: History = async (unit, label) => {
  const w = await armedWorld(label, {}, unit);
  return observe(w, await commitExitCalldata(w, 1, destinationOf(w), { signedSlot: 0 }));
};

/** The only committed exit is revoked, and the conjunction then binds a destination of its choosing. */
const bindAfterRevokingTheExit: History = async (unit, label) => {
  const w = await armedWorld(label, {}, unit);
  await step(w, await commitExitCalldata(w, 0, destinationOf(w)));
  await step(w, await commitExitCalldata(w, 0, NO_DESTINATION));
  return observe(w, await bind(w, await another(w)));
};

/** The committed backup is revoked, and the quorum then proposes a credential of its choosing. */
const proposeAfterRevokingTheBackup: History = async (unit, label) => {
  const w = await armedWorld(label, {}, unit);
  await step(w, await commitRecoveryCalldata(w, backupOf(w, 0, w.verifiers.honestB)));
  await step(w, await commitRecoveryCalldata(w, null));
  return observe(w, await propose(w, backupOf(w, 2, w.verifiers.honestB)));
};

/** POSITIVE CONTROL for every mutant: an honest commitment and its trigger still work on it. */
async function alive(unit: CompiledUnit, label: string): Promise<boolean> {
  const w = await armedWorld(label, {}, unit);
  const d = destinationOf(w);
  await step(w, await commitExitCalldata(w, 0, d));
  await step(w, await commitRecoveryCalldata(w, backupOf(w, 0, w.verifiers.honestB)));
  await step(w, await bind(w, d));
  return ((await w.vault.effectiveSafeState()) as bigint) === MIGRATION_ONLY;
}

// ---------------------------------------------------------------- the mutants

interface Mutant {
  readonly id: string;
  readonly breaks: string;
  readonly edits: (readonly [string, string])[];
  readonly history: History;
  /** What the history observes on the unmutated successor. */
  readonly expected: string;
  /** The specific wrong outcome it must observe on the mutant. */
  readonly shows: string;
}

const MUTANTS: Mutant[] = [
  {
    id: "M-EXIT-UNGUARDED",
    breaks: "bindMigration accepts a destination nobody committed",
    edits: [["        if (!_exitAdmits(destination)) revert CommitmentMismatch();\n", ""]],
    history: bindUncommitted,
    expected: "CommitmentMismatch",
    shows: SETTLED,
  },
  {
    id: "M-EXIT-ONE-EMPTY-SLOT-OPENS-ALL",
    breaks: "one empty slot is read as no exit committed",
    edits: [
      [
        "if (primary == bytes32(0) && secondary == bytes32(0)) return true;",
        "if (primary == bytes32(0) || secondary == bytes32(0)) return true;",
      ],
    ],
    history: bindUncommitted,
    expected: "CommitmentMismatch",
    shows: SETTLED,
  },
  {
    id: "M-EXIT-NO-FALLBACK",
    breaks: "the fallback slot admits nothing, so the trap's first mitigation is gone",
    edits: [["return commitment == primary || commitment == secondary;", "return commitment == primary;"]],
    history: bindFallback,
    expected: SETTLED,
    shows: "CommitmentMismatch",
  },
  {
    id: "M-COMMIT-ON-THE-FLOOR",
    breaks: "a commitment takes the ECDSA floor instead of the whole profile",
    edits: [
      [
        "        _authorise(_digest(action, credentialGeneration, params, DOMAIN_CREDENTIAL, nonce, deadline), ecdsaSig, pqSig, pqKey);",
        "        if (!_floorAuthorises(_digest(action, credentialGeneration, params, DOMAIN_CREDENTIAL, nonce, deadline), ecdsaSig)) revert BadSignature();",
      ],
    ],
    history: classicalCommitExit,
    expected: "BadSignature",
    shows: SETTLED,
  },
  {
    id: "M-COMMIT-REPLAYABLE",
    breaks: "commitExit consumes no nonce, so a replaced commitment can be put back by anyone holding its bytes",
    edits: [
      [
        "        );\n        _consume(DOMAIN_CREDENTIAL, nonce, deadline);\n        exitCommitments[slot]",
        "        );\n        exitCommitments[slot]",
      ],
    ],
    history: replayAReplacedCommitment,
    expected: "BadNonce",
    shows: SETTLED,
  },
  {
    id: "M-COMMIT-IN-ANY-STATE",
    breaks: "commitExit ignores the safe state, so containment no longer freezes the credential's choice of exit",
    edits: [
      [
        "        _requireNormal();\n        _requireCommitmentAuthorised(\n            ACTION_COMMIT_EXIT,",
        "        _requireCommitmentAuthorised(\n            ACTION_COMMIT_EXIT,",
      ],
    ],
    history: commitWhileContained,
    expected: "BadState",
    shows: SETTLED,
  },
  {
    id: "M-SLOT-UNSIGNED",
    breaks: "the slot is outside what the credential signs, so a submitter can aim a commitment at the other slot",
    edits: [
      [
        "keccak256(abi.encode(slot, destination.vault, destination.codeHash, destination.generation)),",
        "keccak256(abi.encode(uint256(0), destination.vault, destination.codeHash, destination.generation)),",
      ],
    ],
    history: moveToTheOtherSlot,
    expected: "BadSignature",
    shows: SETTLED,
  },
  {
    id: "M-REVOKED-EXIT-BLOCKS",
    breaks:
      "a revoked slot holds a word no destination can match, so revoking closes every exit instead of opening them",
    edits: [
      [
        "exitCommitments[slot] = destination.vault == address(0) ? bytes32(0) : _exitCommitmentOf(destination);",
        "exitCommitments[slot] = _exitCommitmentOf(destination);",
      ],
    ],
    history: bindAfterRevokingTheExit,
    expected: SETTLED,
    shows: "CommitmentMismatch",
  },
  {
    id: "M-RECOVERY-UNGUARDED",
    breaks: "initiateRecovery accepts a credential other than the committed backup",
    edits: [
      [
        "        if (\n            recoveryCommitment != bytes32(0) &&\n            _recoveryCommitmentOf(proposedSigner, proposedPqKeyHash, proposedVerifier) != recoveryCommitment\n        ) revert CommitmentMismatch();\n",
        "",
      ],
    ],
    history: proposeAnother,
    expected: "CommitmentMismatch",
    shows: SETTLED,
  },
  {
    id: "M-RECOVERY-VERIFIER-UNBOUND",
    breaks:
      "the committed backup does not bind its verifier, so the quorum can install it under one that accepts anything",
    edits: [
      [
        "recoveryCommitment = c.newSigner == address(0) ? bytes32(0) : commitment;",
        "recoveryCommitment = c.newSigner == address(0) ? bytes32(0) : keccak256(abi.encode(c.newSigner, c.newPqKeyHash));",
      ],
      [
        "_recoveryCommitmentOf(proposedSigner, proposedPqKeyHash, proposedVerifier) != recoveryCommitment",
        "keccak256(abi.encode(proposedSigner, proposedPqKeyHash)) != recoveryCommitment",
      ],
    ],
    history: proposeUnderAnotherVerifier,
    expected: "CommitmentMismatch",
    shows: SETTLED,
  },
  {
    id: "M-BACKUP-UNPOSSESSED",
    breaks: "a backup is committed with no proof that anybody holds it",
    edits: [["        _requireCommittableBackup(c, verifier);\n", ""]],
    history: commitUnheldBackup,
    expected: "BadSignature",
    shows: SETTLED,
  },
  {
    id: "M-BACKUP-VERIFIER-UNADMITTED",
    breaks: "a backup is committed with a verifier the vault's root did not create",
    edits: [
      [
        "        if (c.newSigner == address(0)) return;\n        if (verifier.code.length == 0) revert ZeroAddress();\n        _requireAdmissibleVerifier(verifier);\n",
        "        if (c.newSigner == address(0)) return;\n        if (verifier.code.length == 0) revert ZeroAddress();\n",
      ],
    ],
    history: commitInadmissibleVerifier,
    expected: "InadmissibleVerifier",
    shows: SETTLED,
  },
  {
    id: "M-REVOKED-BACKUP-BLOCKS",
    breaks: "a revoked backup leaves a word no proposal can match, so leaving the profile ends guardian recovery",
    edits: [
      ["recoveryCommitment = c.newSigner == address(0) ? bytes32(0) : commitment;", "recoveryCommitment = commitment;"],
    ],
    history: proposeAfterRevokingTheBackup,
    expected: SETTLED,
    shows: "CommitmentMismatch",
  },
  {
    id: "M-RETIRE-ON-THE-FLOOR",
    breaks: "retirement takes the ECDSA floor again, so classical signers can make a forced binding permanent",
    edits: [
      [
        "            _requireQuorum(digest, proof);\n            _authorise(digest, ecdsaSig, pqSig, pqKey);",
        "            _requireQuorum(digest, proof);\n            if (!_floorAuthorises(digest, ecdsaSig)) revert BadSignature();",
      ],
    ],
    history: classicalRetire,
    expected: "BadSignature",
    shows: SETTLED,
  },
  {
    id: "M-EDGE-CARRIES-COMMITMENTS",
    breaks: "the arming edge keeps what the ECDSA key committed, as if the armed profile had chosen it",
    edits: [["        if (!securityFloor.requirePq && floor.requirePq) _voidCommitments();\n", ""]],
    history: acrossTheArmingEdge,
    expected: "voided",
    shows: "kept",
  },
  {
    id: "M-EVERY-SETVERIFIER-VOIDS",
    breaks: "every verifier replacement erases the commitments, so they are not sticky",
    edits: [["if (!securityFloor.requirePq && floor.requirePq) _voidCommitments();", "_voidCommitments();"]],
    history: acrossAVerifierReplacement,
    expected: "kept",
    shows: "voided",
  },
  {
    id: "M-EDGE-KEEPS-THE-BACKUP",
    breaks: "the arming edge erases the exits and leaves the backup the ECDSA key committed",
    edits: [["        delete recoveryCommitment;\n", ""]],
    history: acrossTheArmingEdge,
    expected: "voided",
    shows: "partial: primary voided, fallback voided, backup kept",
  },
  {
    id: "M-EDGE-KEEPS-THE-EXITS",
    breaks: "the arming edge erases the backup and leaves the exits the ECDSA key committed",
    edits: [["        delete exitCommitments;\n", ""]],
    history: acrossTheArmingEdge,
    expected: "voided",
    shows: "partial: primary kept, fallback kept, backup voided",
  },
  {
    id: "M-EDGE-SILENT",
    breaks: "the arming edge voids without saying so, and the log no longer reconstructs the three words",
    edits: [["        emit CommitmentsVoided();\n", ""]],
    history: theArmingEdgesLog,
    expected: "published",
    shows: "silent",
  },
  {
    id: "M-BACKUP-COMMIT-REPLAYABLE",
    breaks: "commitRecovery consumes no nonce, so a replaced backup can be put back by anyone holding its bytes",
    edits: [
      [
        "        _requireCommittableBackup(c, verifier);\n        _consume(DOMAIN_CREDENTIAL, nonce, deadline);\n",
        "        _requireCommittableBackup(c, verifier);\n",
      ],
    ],
    history: replayAReplacedBackup,
    expected: "BadNonce",
    shows: SETTLED,
  },
  {
    id: "M-BACKUP-COMMIT-IN-ANY-STATE",
    breaks: "commitRecovery ignores the safe state, so containment no longer freezes the credential's choice of backup",
    edits: [
      [
        "        _requireNormal();\n        bytes32 commitment = _recoveryCommitmentOf(",
        "        bytes32 commitment = _recoveryCommitmentOf(",
      ],
    ],
    history: commitBackupWhileContained,
    expected: "BadState",
    shows: SETTLED,
  },
];

describe("Generation-2 committed authority — mutation adequacy of the delta", function () {
  this.timeout(1_800_000);

  it("POSITIVE CONTROL: on the unmutated successor every history observes its stated outcome", async function () {
    const seen = new Set<string>();
    for (const m of MUTANTS) {
      const name = m.history.name || m.id;
      if (seen.has(name + m.expected)) continue;
      seen.add(name + m.expected);
      expect(await m.history(committedUnit(), `control-${m.id}`), m.id).to.equal(m.expected);
    }
    expect(await alive(committedUnit(), "control-alive")).to.equal(true);
  });

  it("the catalogue names twenty-one mutants, each with one wrong outcome that differs from the right one", function () {
    expect(MUTANTS).to.have.length(21);
    expect(new Set(MUTANTS.map((m) => m.id)).size).to.equal(21);
    for (const m of MUTANTS) expect(m.shows, m.id).to.not.equal(m.expected);
  });

  for (const m of MUTANTS) {
    it(`${m.id}: ${m.breaks}`, async function () {
      const unit = compileMutatedCommitted(...m.edits);
      expect(unit.deployedBytecode, "the mutant is not the successor").to.not.equal(committedUnit().deployedBytecode);
      expect(await alive(unit, `alive-${m.id}`), "ALIVE: an honest commitment and its trigger still work").to.equal(
        true,
      );
      expect(await m.history(unit, `mutant-${m.id}`), "KILLED by the wrong outcome it is about").to.equal(m.shows);
    });
  }
});

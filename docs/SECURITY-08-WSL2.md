# SECURITY-08 local Codex handoff for Vault #256

Research prototype. Not audited. Testnet/local only. Do not use real funds. Since SECURITY-11 the gate-by-gate state of d2 (what has evidence of its own and what blocks the rest) is derived in `evidence/zk/sp1-impl/successors/mldsa65-withdrawal-d2/status.json`; this handoff describes the local operator steps that remain blocked on the owner.

Work only on the existing PR. Never reuse a d1 approval, proof, host binary or observer verdict. No deployment, paid resources or automatic merge. Keep raw traces, addresses, local identities, private inputs and credentials off GitHub. The assessment under `evidence/zk/sp1-impl/advisories/mldsa65-withdrawal-d2/` is blocked review evidence. It grants no proving authorization.

## Read-only inventory

Run in Windows PowerShell. Check the Windows volume backing the WSL virtual disk as well as the Linux filesystem. Dynamic VHDX capacity can exceed actual Windows free space. Match the distribution name to the listing.

```powershell
wsl.exe --version
wsl.exe --list --verbose
Get-Volume | Select-Object DriveLetter,SizeRemaining,Size
Get-CimInstance Win32_ComputerSystem | Select-Object TotalPhysicalMemory,NumberOfLogicalProcessors
Get-Process -Name 'Docker Desktop','com.docker.backend' -ErrorAction SilentlyContinue
wsl.exe -d Ubuntu-24.04 -u prover
```

Use a local console in the WSL distribution. Check that the native distribution Docker daemon owns the socket. Quit Docker Desktop and disable its integration for this distribution before qualification. Review other WSL distributions and network namespaces with the owner. Never interrupt unrelated workloads. Use a clean Linux filesystem checkout, with no spaces in its path. From an existing Vault clone, create a separate checkout without disturbing current branches.

```bash
set -euo pipefail
umask 077
git remote get-url origin | grep -Eq '[:/]Wallet-Wall/walletwall-vault(\.git)?$'
git fetch origin refs/heads/security/06-sp1-rebuild
head=$(git rev-parse FETCH_HEAD)
test "$head" = "$(gh api repos/Wallet-Wall/walletwall-vault/pulls/256 --jq .head.sha)"
git worktree add --detach "$HOME/vault-d2-$head" "$head"
cd "$HOME/vault-d2-$head"
read -r -p 'Absolute path to local v6.1.0-groth16.tar.gz: ' archive
read -r -p 'Absolute circuit root containing v6.1.0: ' circuits
read -r -p 'Absolute path to the d2 mldsa65-host executable: ' host
bash scripts/sp1-d2-wsl-preflight.sh "$archive" "$circuits" "$host"
```

The script requests sudo for read-only kernel checks. It neither installs nor executes the host. A missing prerequisite stops this phase. Inspect each result locally, including Docker image platform and digest, active workloads, cgroup limits, native engine storage and available memory. Do not substitute a d1 binary or silently download missing files.

- Storage in bytes is 6,211,807,514 for the archive plus 8,414,995,033 for the seven payloads, totaling 14,626,802,547 for one copy of each. Add 8,414,995,033 for each separate staged payload copy. Count existing copies once. Independently budget free capacity on the volumes for Docker layers, compiler workspace, proof scratch, raw traces and any swap growth. The archive sum alone cannot qualify a host. Report the measured shortfall before changing allocations.
- Use Linux amd64 CPU proving. Record CPU model, available threads and quotas. The d1 precedent was Ubuntu 24.04 WSL2 with 23.47 GiB visible RAM and 40 GiB swap. Historical host and sampled gnark peaks were 23,366,266,880 and 18,962,280,612 bytes. They are lower bounds measured separately. No validated d2 minimum CPU count, total disk or RAM is available. For planning, 64 GiB usable RAM and 100 GiB free scratch are conservative estimates, not gate thresholds or permission to resize.
- Two original canonical d2 build outputs from Actions run 50224475661 agreed on the host SHA-256 checked by the script. Independently reproduce it using the designated vendor image and entrypoint. The canonical driver intentionally deletes the executable after hashing. Keep a verified copy from the same build outside the repository. Never modify the committed driver. The production proof gate still needs a d2-specific host observation.
- The pinned gnark OCI index is in the archive record. Confirm linux/amd64 config `sha256:ceb60d80f46cd8e5869abd778f26dc34c4f3bab205f3d1d5275e532121cced4e`. The build image is separate and identified by the d2 designation. Compare artifact hashes even if the files were previously used for d1. Matching bytes do not transfer archive acceptance.

## Privileged qualification, separate from proving

Stop for explicit local operator approval of the maintenance window. The complete boundary interrupts outbound traffic across the shared WSL network namespace, including remote sessions. Use a local console with recovery access. Review the two pinned scripts before running them. Keep the unprivileged proving account separate from the admin who stages the observer. Do not run root code out of a user-writable checkout. Stop on changed pins, missing tools, unexpected namespaces or any unexplained live network activity.

In the same clean checkout as the prover, use the previously qualified Node distribution only after checking its ownership and digest. Run these commands interactively. The sudo invocations are for the authorized local administrator. If the prover lacks sudo, have that administrator run only the privileged steps from the same reviewed paths. Do not grant new privileges to the prover.

```bash
set -euo pipefail
unset DOCKER_CONTEXT DOCKER_TLS_VERIFY
export DOCKER_HOST=unix:///var/run/docker.sock
test "$(id -un)" = prover
repo=$PWD
nodebin=/opt/node/node-v24.16.0-linux-x64/bin/node
namei -l "$nodebin"
echo "b2959781cc5a74c357ffa02367efa8a0330cbb1c9cb347732fdfaaaca381cbcd  $nodebin" | sha256sum -c -
export PATH="$(dirname "$nodebin"):$PATH"
test "$(node --version)" = v24.16.0
npm ci --ignore-scripts --no-audit
npm test -- test/Sp1D2Assessment.test.ts test/Sp1ObserverQualification.test.ts
test -z "$(git status --porcelain)"
image=node@sha256:a0b9bf06e4e6193cf7a0f58816cc935ff8c2a908f81e6f1a95432d679c54fbfd
q() { "$nodebin" --import tsx scripts/sp1-observer-qualification.ts "$@"; }
registry=$(q registry-check --image "$image")
[[ "$registry" == *"HTTP 200, body sha256 == digest"* ]]
out=$(mktemp -d "$HOME/d2-observer.XXXXXXXX")
mkdir "$out/src"
git archive "$head" | tar -x -C "$out/src"
root=$(sudo mktemp -d /var/lib/sp1d2.XXXXXXXX)
sudo chgrp "$(id -gn)" "$root"
sudo chmod 0750 "$root"
sudo install -o root -g root -m 0644 scripts/sp1-{egress-observer,observer-soak}.ts "$root/"
echo "d53c53106aa257412ade8155412ed481e5e9d187546a1ddc784505c73575223c  $root/sp1-egress-observer.ts" | sudo sha256sum -c -
echo "6a5388e295eca120fad951aa6ab8a0a2dc4cb6a9167ce461ebad175d7891bc16  $root/sp1-observer-soak.ts" | sudo sha256sum -c -
for id in A B; do
  boundary=self-test-table
  if [[ $id == B ]]; then boundary=complete; fi
  table=sp1d2_${id}_$$
  sudo nft list tables | grep -Fx "table inet $table" && exit 1
  sudo "$nodebin" "$root/sp1-observer-soak.ts" --as prover --repo "$repo" \
    --observer "$root/sp1-egress-observer.ts" --out-dir "$root/$id" \
    --iterations 12 --table "$table" --boundary "$boundary" --id "$id"
  sudo nft list tables
done
```

Verify teardown after each soak, including on failure. Keep the root directory and all captures private. Never delete unrelated tables or probes. Do not count an exit code alone as qualification.

## Reconcile observer evidence

Run as the same unprivileged account after normal networking is restored. Keep the digest-pinned container offline and preserve every refusal.

```bash
set -euo pipefail
q derive --fixture --execution tsx --out "$out/fixture.json"
for id in A B; do
  mkdir "$out/$id" "$out/$id/in" "$out/$id/host" "$out/$id/container"
  q host-executable --path "$nodebin" --out "$out/$id/in/host-executable.json"
  for n in {1..12}; do
    q derive --execution tsx --raw "$root/$id/raw-$n" \
      --host-executable "$out/$id/in/host-executable.json" --out "$out/$id/host/derivation-raw-$n.json"
  done
  bash scripts/sp1-observer-qualification/container-derive.sh "$image" "$out/src" \
    "$root/$id" "$out/$id/in" "$out/$id/container" "$registry" "$head" fixture raw-{1..12}
  q reconcile "$out/fixture.json" "$out/$id/container/derivation-fixture.json"
  for n in {1..12}; do
    q reconcile "$out/$id/host/derivation-raw-$n.json" "$out/$id/container/derivation-raw-$n.json"
  done
done
fixture=(--fixture-host "$out/fixture.json" --fixture-container "$out/A/container/derivation-fixture.json")
q negative-controls "${fixture[@]}" --out "$out/negative.json"
q assemble --label wsl2-d2 "${fixture[@]}" --negative "$out/negative.json" \
  --soak "$root/A/soak.json" --host-dir "$out/A/host" --container-dir "$out/A/container" \
  --soak "$root/B/soak.json" --host-dir "$out/B/host" --container-dir "$out/B/container" \
  --out "$out/observer-qualification-wsl2-d2.raw.json"
```

Use a separate private export for the current measurement. The validator reads its first observation, so this export must contain only the fresh measurement. Leave the checkout and historical evidence intact.

```bash
mkdir "$out/check"
git archive "$head" -- . ':(exclude)evidence/zk/sp1-impl/observations/observer-qualification-*.raw.json' | tar -x -C "$out/check"
cp "$out/observer-qualification-wsl2-d2.raw.json" "$out/check/evidence/zk/sp1-impl/observations/"
node --import tsx --input-type=module - "$out/check" "$head" <<'JS'
import { validationContextFromRepo, qualificationRecordFrom, qualificationErrors } from "./scripts/lib/sp1-observer-qualification.ts";
const ctx = validationContextFromRepo(process.argv[2]);
const o = ctx.observations[0]?.observation;
if (ctx.observations.length !== 1 || o?.host !== "wsl2-d2" || o.source.commit !== process.argv[3]) throw Error("Wrong observer input");
const r = qualificationRecordFrom(ctx);
const errors = qualificationErrors(r, ctx);
console.log(r.state, r.blockers, errors);
if (errors.length || r.state !== "OBSERVER_QUALIFIED_FOR_PA3D") process.exitCode = 1;
JS
```

This checks observer readiness only. Never copy the private export into the checkout or replace its qualification record. Require the fresh complete-boundary soak to pass independently, including loss, refusal, counters, negative controls, teardown and host/container agreement. Keep earlier observations separate. See [the qualification and proof protocol](SP1_Circuit_Install_And_Archive_Only_Prove_Gate.md). Stop if the validator cannot bind fresh evidence.

## Local Codex stopping conditions

Report only sanitized capacities, digest comparisons, relevant versions, qualification verdicts and blockers. Keep the raw run and local identities private. Before any real proving, require a d2-specific advisory decision, authenticated archive acceptance, current canonical host observation, approved exercise manifest, fresh pre-proof attestation and qualified observer. The existing d1 CLI inputs do not authorize d2. Require every applicable gate to pass. Use only the repository's observer-controlled archive-only proof path and independent verifier in the prescribed order. Never directly invoke the prover to work around a refusal. Preserve the original receipt and evidence. Publish only verified, non-sensitive successor evidence on #256 for owner review.

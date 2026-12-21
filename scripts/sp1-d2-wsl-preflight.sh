#!/usr/bin/env bash
# Read-only inventory. Run as the proving user, never as root. No proof or network changes.
set -euo pipefail
[[ $# == 3 ]] || { echo "usage: bash $0 ARCHIVE CIRCUIT_ROOT HOST_BINARY" >&2; exit 2; }
[[ $EUID != 0 && $(uname -m) == x86_64 ]] || { echo "Requires non-root Linux x86_64"; exit 1; }
grep -qi microsoft-standard-WSL2 /proc/sys/kernel/osrelease || { echo "Expected WSL2"; exit 1; }
cd "$(git rev-parse --show-toplevel)"
git merge-base --is-ancestor aaeb84059011bfc1e4a444eee6caa4eaab0cc095 HEAD
[[ -z $(git status --porcelain) ]] || { echo "Use a clean #256 checkout"; exit 1; }
[[ $(git rev-parse HEAD:zkvm/host) == bc82cbebe5a696f1d77d3f6f7867dc38e4f079e5 ]]
[[ $(git rev-parse HEAD:zkvm/guest) == 1a40acb2549ff48c016fe2417e2e78d43b14716a ]]
git rev-parse HEAD
uname -srmo
nproc
lscpu | grep -E 'Architecture|CPU\(s\)|Thread|Core|Socket|Model name'
grep -E '^(MemTotal|MemAvailable|SwapTotal|SwapFree):' /proc/meminfo
for f in cpu.max memory.max memory.swap.max; do
  if [[ -r /sys/fs/cgroup/$f ]]; then echo "$f $(cat /sys/fs/cgroup/$f)"; fi
done
df -B1 . "$HOME" /tmp /var/lib
for f in "$@"; do
  [[ "$f" == /* ]] || { echo "Absolute paths required"; exit 2; }
  if [[ -e "$f" ]]; then df -B1 "$f"; fi
done
fail=0
check() { if ! "$@"; then echo "UNRESOLVED $1" >&2; fail=1; fi; }
for tool in node npm cargo docker ip getent setpriv python3 sudo; do check command -v "$tool"; done
check node --version
check cargo --version
check cargo audit --version
check sha256sum scripts/sp1-egress-observer.ts scripts/sp1-observer-soak.ts
# Force the local distribution socket. Never inspect a remote Docker context.
local_engine() { env -u DOCKER_CONTEXT -u DOCKER_TLS_VERIFY docker --host unix:///var/run/docker.sock "$@"; }
check local_engine info --format '{{.OperatingSystem}} {{.Architecture}} CPUs={{.NCPU}} RAM={{.MemTotal}} root={{.DockerRootDir}}'
check local_engine system df
check local_engine ps --format '{{.Image}}'
for image in ghcr.io/succinctlabs/sp1-gnark@sha256:e1a1cd62838b561ca301f9b2c26475c4a92bfe0e2c916e9bba213062e1548c4d node@sha256:a0b9bf06e4e6193cf7a0f58816cc935ff8c2a908f81e6f1a95432d679c54fbfd; do
  check local_engine image inspect "$image" --format '{{.Os}}/{{.Architecture}} {{.Id}} {{json .RepoDigests}}'
done
check python3 - "$@" <<'PY'
import hashlib, json, pathlib, sys
archive, root, host = map(pathlib.Path, sys.argv[1:])
record = json.loads(pathlib.Path('evidence/zk/sp1-impl/proving-archives/v6.1.0-groth16.json').read_bytes())
bad = []
def verify(p, expected, size=None):
    if p.is_symlink() or not p.is_file() or (size is not None and p.stat().st_size != size):
        bad.append(p.name)
        return
    h = hashlib.sha256()
    with p.open('rb') as stream:
        for block in iter(lambda:stream.read(4*1024*1024),b''):
            h.update(block)
    if h.hexdigest()!=expected:
        bad.append(p.name)
    else:
        print('MATCH',p.name,h.hexdigest())
verify(archive,'18beebb6cd0cc9b4d4a240ee4f49511da6c2a7e51724bad4232de538a9147810',6211807514)
verify(host,'69ebefbf27d171a4d9834aae2f6f12bbc5a6bcf7bbe8f358089b8cb5285619db')
base = root/'v6.1.0'
if root.is_symlink() or base.is_symlink() or not base.is_dir():
    bad.append('circuit directory')
elif set(root.iterdir())!={base} or set(base.iterdir())!={base/m['path'] for m in record['members']}:
    bad.append('unexpected or missing circuit entries')
else:
    for m in record['members']:
        verify(base/m['path'],m['sha256'],m['bytes'])
if bad:
    sys.exit('Missing or mismatched: '+', '.join(bad))
PY
check sudo /usr/bin/bash -eu -c '
  export PATH=/usr/sbin:/usr/bin:/sbin:/bin
  test "$(readlink /proc/1/ns/net)" = "$(readlink /proc/self/ns/net)"
  lsns -t net -o NS,NPROCS
  nft --version
  nft list tables
  test -r /sys/kernel/btf/vmlinux
  if [[ -r /sys/kernel/debug/kprobes/enabled ]]; then test "$(cat /sys/kernel/debug/kprobes/enabled)" = 1; fi
  cd /sys/kernel/tracing
  test -w instances
  test -w kprobe_events
  test -r kprobe_profile
  grep -w mono trace_clock
  test -e error_log
  grep -q NETFILTER_DROP events/skb/kfree_skb/format
  test -z "$(find instances -maxdepth 1 -name "sp1obs_*" -print -quit)"
  if grep -Eq "^[pr][0-9]*:sp1obs_" kprobe_events; then exit 1; fi
'
echo "Inventory only. No authority to prove. Check the d2 gates and observer qualification separately."
exit "$fail"

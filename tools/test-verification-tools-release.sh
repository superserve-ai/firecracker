#!/usr/bin/env bash
set -euo pipefail

# Exact historical candidate qualification is opt-in and never selects a release.
if [[ "${1:-}" == "--qualify-candidate" ]]; then
  [[ "$#" == 4 ]] || { echo 'usage: --qualify-candidate source artifact-dir output-dir' >&2; exit 2; }
  source_dir=$(realpath "$2")
  artifact_dir=$(realpath "$3")
  output_dir=$(realpath -m "$4")
  [[ ! -e "$output_dir" && $(uname -m) == x86_64 ]]
  [[ $(git -C "$source_dir" rev-parse HEAD) == 76f968ebd0abf232aa89c2e7ef4be883fbae4e7b ]]
  [[ -z $(git -C "$source_dir" status --porcelain) ]]
  scratch=$(mktemp -d)
  trap 'rm -rf -- "$scratch"' EXIT
  chmod 700 "$scratch"
  mkdir "$scratch/source" "$scratch/tools"
  git -C "$source_dir" archive HEAD | tar -x -C "$scratch/source"
  python3 - "$artifact_dir" "$scratch/tools" <<'CANDIDATE_ARCHIVE'
import hashlib, json, pathlib, tarfile, sys
root, destination = map(pathlib.Path, sys.argv[1:])
pins = {'verification-tools.json': '46d508263d41d828454577d5a998a09e6d9388005f3ea26ebfe35c98fa8feeb0',
        'verification-tools-linux-amd64.tar.gz': 'c17feca4f14b0ea0353b2595cb2b2ab5d04d88144731d904ba3f2180f5f37bc9'}
for name, digest in pins.items():
    path = root / name
    assert path.is_file() and not path.is_symlink()
    assert hashlib.sha256(path.read_bytes()).hexdigest() == digest
manifest = json.loads((root / 'verification-tools.json').read_text())
assert manifest['source_revision'] == '76f968ebd0abf232aa89c2e7ef4be883fbae4e7b'
assert manifest['source_repository'] == 'superserve-ai/firecracker'
assert manifest['architecture'] == 'amd64'
assert manifest['producer'] == {'workflow': '.github/workflows/ci.yml', 'run_id': '47625914846', 'run_attempt': '1'}
with tarfile.open(root / 'verification-tools-linux-amd64.tar.gz', 'r:gz') as archive:
    members = archive.getmembers()
    assert len(members) == 2 and {m.name for m in members} == {'snapshot-editor', 'cpu-template-helper'}
    for member in members:
        assert member.isfile() and 64 <= member.size <= 64 * 1024 * 1024
        raw = archive.extractfile(member).read()
        assert hashlib.sha256(raw).hexdigest() == manifest['tools'][member.name]['sha256']
        assert len(raw) == manifest['tools'][member.name]['size_bytes']
        path = destination / member.name
        with path.open('xb') as out:
            out.write(raw)
        path.chmod(0o500)
CANDIDATE_ARCHIVE
  mkdir -p "$scratch/source/src/vmm/examples"
  cat > "$scratch/source/src/vmm/examples/distribution-profile-fixtures.rs" <<'CANDIDATE_RUST'
use std::{fs, io::Write, path::PathBuf};
use kvm_bindings::{CpuId, Xsave};
use serde::{Deserialize, Serialize};
use semver::Version;
use vmm::{persist::MicrovmState, snapshot::Snapshot, vstate::vcpu::VcpuState};

// Nonbootable, synthetic serialization fixtures. No KVM or host CPUID reads.
fn cpu(index: u32, count: u32) -> VcpuState {
    let mut cpuid = CpuId::new(5).unwrap();
    let rows = cpuid.as_mut_slice();
    rows[0].function = 0;
    rows[0].eax = 0xb;
    rows[0].ebx = 0x756e6547;
    rows[0].edx = 0x49656e69;
    rows[0].ecx = 0x6c65746e;
    rows[1].function = 1;
    rows[1].eax = 0x000806f1;
    rows[1].ebx = (index << 24) | (count << 16) | (8 << 8);
    rows[1].ecx = 1;
    rows[1].edx = 1;
    rows[2].function = 0x80000000;
    rows[2].eax = 0x80000008;
    rows[3].function = 0xb;
    rows[3].flags = 1;
    rows[3].ebx = 1;
    rows[3].ecx = 1 << 8;
    rows[3].edx = index;
    rows[4].function = 0xb;
    rows[4].index = 1;
    rows[4].flags = 1;
    rows[4].eax = count.trailing_zeros();
    rows[4].ebx = count;
    rows[4].ecx = (2 << 8) | 1;
    rows[4].edx = index;
    VcpuState {
        cpuid, saved_msrs: vec![], debug_regs: Default::default(),
        lapic: Default::default(), mp_state: Default::default(),
        regs: Default::default(), sregs: Default::default(),
        vcpu_events: Default::default(), xcrs: Default::default(),
        xsave: Xsave::new(0).unwrap(), tsc_khz: None,
    }
}

// Decode the real serializer output into the same typed header layout solely
// to generate CRC-valid negative fixtures. Positive fixtures use Snapshot::save.
#[derive(Serialize, Deserialize)]
struct Header { magic: u64, version: Version }
#[derive(Serialize, Deserialize)]
struct Envelope { header: Header, data: MicrovmState }

fn negative(path: PathBuf, raw: &[u8], change: impl FnOnce(&mut Header)) {
    let mut value: Envelope = bitcode::deserialize(&raw[..raw.len()-8]).unwrap();
    change(&mut value.header);
    let mut encoded = bitcode::serialize(&value).unwrap();
    let crc = crc64::crc64(0, &encoded);
    encoded.extend_from_slice(&crc.to_le_bytes());
    assert!(Snapshot::<MicrovmState>::load(&mut encoded.as_slice()).is_err());
    fs::write(path, encoded).unwrap();
}

fn main() {
    assert_eq!(std::env::consts::ARCH, "x86_64");
    let output = PathBuf::from(std::env::args_os().nth(1).expect("output directory"));
    fs::create_dir(&output).unwrap();
    for count in [2, 4, 8, 16, 32] {
        let mut state = MicrovmState::default();
        state.vm_info.mem_size_mib = 128;
        state.vcpu_states = (0..count).map(|index| cpu(index, count)).collect();
        let mut raw = Vec::new();
        Snapshot::new(state).save(&mut raw).unwrap();
        let decoded = Snapshot::<MicrovmState>::load(&mut raw.as_slice()).unwrap();
        assert_eq!(decoded.version().to_string(), "9.0.0");
        assert_eq!(decoded.data.vcpu_states.len(), count as usize);
        fs::write(output.join(format!("vcpu-{count}.snapshot")), &raw).unwrap();
        if count == 32 {
            negative(output.join("future-major.snapshot"), &raw, |h| h.version.major += 1);
            negative(output.join("future-minor.snapshot"), &raw, |h| h.version.minor += 1);
            negative(output.join("wrong-architecture.snapshot"), &raw, |h| h.magic ^= 0xffff0000);
            let mut corrupt = raw.clone();
            *corrupt.last_mut().unwrap() ^= 1;
            fs::write(output.join("bad-crc.snapshot"), corrupt).unwrap();
            fs::write(output.join("truncated.snapshot"), &raw[..raw.len()/2]).unwrap();
        }
    }
    std::io::stdout().write_all(b"synthetic-snapshot-fixtures-v1\n").unwrap();
}
CANDIDATE_RUST
  cat > "$scratch/verify.py" <<'CANDIDATE_PYTHON'
"""Native AMD64 CI only; synthetic inputs, exact previously produced tool bytes."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

EDITOR_SHA = "ffb1d89ae1285bc24ad4b9b5c8f42185d4f204757be17b2f84d836af1ea9d381"
HELPER_SHA = "60f271c5ea3ea86b1873e759e8a1c6409f14164502b35907d5558f99245ac990"

def run(argv, ok=True):
    result = subprocess.run([str(x) for x in argv], capture_output=True, timeout=30,
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    assert len(result.stdout) <= 16 * 1024 * 1024
    assert len(result.stderr) <= 1024 * 1024
    assert (result.returncode == 0) == ok, (argv[1:3], result.returncode)
    return result.stdout

def pin(path, expected):
    assert path.is_file() and not path.is_symlink()
    assert hashlib.sha256(path.read_bytes()).hexdigest() == expected

def main():
    generator, editor, helper, source, output = map(Path, sys.argv[1:])
    assert os.uname().machine == "x86_64"
    pin(editor, EDITOR_SHA)
    pin(helper, HELPER_SHA)
    assert not output.exists()
    assert run([generator, output]) == b"synthetic-snapshot-fixtures-v1\n"
    results = []
    for count in (2, 4, 8, 16, 32):
        snapshot = output / f"vcpu-{count}.snapshot"
        assert run([editor, "info-vmstate", "version", "--vmstate-path", snapshot]) == b"v9.0.0\n"
        raw = run([editor, "info-vmstate", "vcpu-states", "--vmstate-path", snapshot])
        text = raw.decode("ascii")
        headers = re.findall(r"(?m)^vcpu ([0-9]+):$", text)
        assert headers == [str(i) for i in range(count)]
        blocks = re.split(r"(?m)^vcpu [0-9]+:\n", text)[1:]
        assert len(blocks) == count
        for index, block in enumerate(blocks):
            assert block.startswith("VcpuState {\n") and block.endswith("}\n")
            assert len(re.findall(r"\bcpuid: FamStructWrapper", block)) == 1
            entries = re.findall(r"kvm_cpuid_entry2 \{\s*function: (\d+),\s*index: (\d+),\s*flags: (\d+),\s*eax: (\d+),\s*ebx: (\d+),\s*ecx: (\d+),\s*edx: (\d+),\s*padding: \[\s*0,\s*0,\s*0,?\s*\],\s*\}", block)
            actual = [tuple(map(int, row)) for row in entries]
            expected = [(0,0,0,11,0x756e6547,0x6c65746e,0x49656e69),
                        (1,0,0,0x806f1,(index<<24)|(count<<16)|(8<<8),1,1),
                        (0x80000000,0,0,0x80000008,0,0,0),
                        (11,0,1,0,1,256,index),
                        (11,1,1,count.bit_length()-1,count,513,index)]
            assert actual == expected, (count, index)
        # These are purpose-made noncustomer outputs for Core parser integration.
        (output / f"vcpu-{count}.decoded.txt").write_bytes(raw)
        results.append({"vcpus": count, "snapshot_sha256": hashlib.sha256(snapshot.read_bytes()).hexdigest(),
                        "decoded_sha256": hashlib.sha256(raw).hexdigest()})
    for name in ("future-major", "future-minor", "wrong-architecture", "bad-crc", "truncated"):
        for operation in ("version", "vcpu-states"):
            run([editor, "info-vmstate", operation, "--vmstate-path", output / f"{name}.snapshot"], ok=False)
    # Prove the helper rejects invalid inputs without creating a projection.
    invalid = output / "invalid.json"
    invalid.write_text('{"unknown_field":true}')
    rejected = output / "rejected.json"
    run([helper, "template", "dump", "--config", invalid, "--output", rejected], ok=False)
    assert not rejected.exists()
    # Real helper projection uses only the existing noncustomer test kernel.
    # No guest is started by template dump, but creation of vCPU state needs KVM.
    if not Path("/dev/kvm").exists() or not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise RuntimeError("KVM unavailable: helper geometry qualification remains incomplete")
    kernel = source / "src/cpu-template-helper/src/utils/mock_kernel/kernel.bin"
    assert kernel.is_file()
    for count in (2, 4, 8, 16, 32):
        config = output / f"helper-{count}.json"
        config.write_text(json.dumps({"boot-source": {"kernel_image_path": str(kernel)}, "drives": [],
                          "machine-config": {"vcpu_count": count, "mem_size_mib": 128, "smt": False}}))
        target = output / f"target-{count}.json"
        run([helper, "template", "dump", "--config", config, "--output", target])
        value = json.loads(target.read_text())
        assert isinstance(value.get("cpuid_modifiers"), list) and value["cpuid_modifiers"]
        assert len(value["cpuid_modifiers"]) <= 512
        assert isinstance(value.get("msr_modifiers"), list) and len(value["msr_modifiers"]) <= 4096
        assert set(value) == {"cpuid_modifiers", "msr_modifiers", "kvm_capabilities"}
        assert value["kvm_capabilities"] == []
        leaves = {}
        for row in value["cpuid_modifiers"]:
            assert set(row) == {"leaf", "subleaf", "flags", "modifiers"}
            key = (int(row["leaf"], 16), int(row["subleaf"], 16))
            assert all(0 <= n < 2**32 for n in (*key, row["flags"]))
            assert key not in leaves
            registers = {}
            for modifier in row["modifiers"]:
                assert set(modifier) == {"register", "bitmap"}
                name, bitmap = modifier["register"], modifier["bitmap"]
                assert name not in registers and re.fullmatch(r"0b[01]{32}", bitmap)
                registers[name] = int(bitmap[2:], 2)
            assert set(registers) == {"eax", "ebx", "ecx", "edx"}
            leaves[key] = registers
        for msr in value["msr_modifiers"]:
            assert set(msr) == {"addr", "bitmap"}
            assert re.fullmatch(r"0x[0-9a-f]+", msr["addr"]) and 0 <= int(msr["addr"], 16) < 2**32
            assert re.fullmatch(r"0b[01]{64}", msr["bitmap"])
        assert ((leaves[(1,0)]["ebx"] >> 16) & 255) == count
        assert leaves[(11,0)]["ebx"] == 1
        assert leaves[(11,1)]["ebx"] == count
        results[count.bit_length()-2]["target_projection_sha256"] = hashlib.sha256(target.read_bytes()).hexdigest()
    pin(editor, EDITOR_SHA)
    pin(helper, HELPER_SHA)
    (output / "RESULT.json").write_text(json.dumps({"schema_version": 1,
        "evidence": "synthetic decoding and native KVM helper projection; not guest restore or installed fleet proof",
        "snapshot_editor_sha256": EDITOR_SHA, "cpu_helper_sha256": HELPER_SHA, "cases": results}, indent=2) + "\n")

if __name__ == "__main__":
    main()
CANDIDATE_PYTHON
  python3 - "$scratch" <<'FIXTURE_PINS'
import hashlib, pathlib, sys
root = pathlib.Path(sys.argv[1])
for path, digest in [('source/src/vmm/examples/distribution-profile-fixtures.rs', '72d0754a2ff0dfc16da1d31911013f7eb6f883cca983b31913e59aba6a1e6112'),
                     ('verify.py', '77bf8368f55dc7868220b9295ee72daf511212d120fae345c37bd79b535260f8')]:
    assert hashlib.sha256((root / path).read_bytes()).hexdigest() == digest
FIXTURE_PINS
  (
    cd "$scratch/source"
    # Use the original workspace and lock, adding only the temporary example.
    sha256sum Cargo.lock > "$scratch/lock.sha256"
    cargo build --locked -p vmm --example distribution-profile-fixtures
    sha256sum -c "$scratch/lock.sha256"
    # Identical compiler arguments to the source-bound helper build.rs.
    cd src/cpu-template-helper
    gcc -nostdlib -static -fno-asynchronous-unwind-tables -s \
      -o src/utils/mock_kernel/kernel.bin src/utils/mock_kernel/main.c
  )
  timeout 600 python3 "$scratch/verify.py" \
    "$scratch/source/build/cargo_target/debug/examples/distribution-profile-fixtures" \
    "$scratch/tools/snapshot-editor" "$scratch/tools/cpu-template-helper" \
    "$scratch/source" "$output_dir"
  python3 - "$scratch" "$output_dir" <<'EXECUTION_RECEIPT'
import hashlib, json, pathlib, subprocess, sys
root, output = map(pathlib.Path, sys.argv[1:])
paths = {'cargo_lock': root / 'source/Cargo.lock',
         'generator': root / 'source/build/cargo_target/debug/examples/distribution-profile-fixtures',
         'kernel': root / 'source/src/cpu-template-helper/src/utils/mock_kernel/kernel.bin',
         'fixture_source': root / 'source/src/vmm/examples/distribution-profile-fixtures.rs',
         'verifier': root / 'verify.py'}
receipt = {'schema_version': 1, 'source_revision': '76f968ebd0abf232aa89c2e7ef4be883fbae4e7b',
           'artifact_id': 15978080999, 'artifact_run': 47625914846,
           'compiler_versions': {name: subprocess.check_output([name, '--version'], text=True).strip() for name in ('rustc', 'gcc')},
           'fixture_contract_sha256': 'e3780e542fa9c62cbed495d3665ebd7c909e6b8173d3029727da4ea8405689ae',
           'inputs_sha256': {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in paths.items()},
           'outputs_sha256': {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in output.iterdir() if path.is_file()}}
(output / 'EXECUTION.json').write_text(json.dumps(receipt, indent=2) + '\n')
EXECUTION_RECEIPT
  exit 0
fi
python3 - "$@" <<'PY'
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import tempfile
from pathlib import Path

NAMES = {'snapshot-editor', 'cpu-template-helper'}


def verify(manifest_path, archive_path):
    manifest = json.loads(Path(manifest_path).read_text())
    assert set(manifest) == {'schema_version', 'source_repository', 'source_revision',
                             'architecture', 'toolchain', 'producer', 'tools'}
    assert manifest['schema_version'] == 1
    assert manifest['source_repository'] == 'superserve-ai/firecracker'
    assert re.fullmatch('[0-9a-f]{40}', manifest['source_revision'])
    if os.environ.get('GITHUB_SHA'):
        assert manifest['source_revision'] == os.environ['GITHUB_SHA']
    assert manifest['architecture'] == 'amd64' and manifest['toolchain'].startswith('rustc ')
    producer = manifest['producer']
    assert set(producer) == {'workflow', 'run_id', 'run_attempt'}
    assert producer['workflow'] == '.github/workflows/ci.yml'
    for key in ('run_id', 'run_attempt'):
        assert re.fullmatch('[1-9][0-9]*', producer[key])
        env = 'GITHUB_' + key.upper()
        if os.environ.get(env):
            assert producer[key] == os.environ[env]
    assert set(manifest['tools']) == NAMES
    with tarfile.open(archive_path, 'r:gz') as archive:
        members = archive.getmembers()
        assert len(members) == 2 and {m.name for m in members} == NAMES
        for member in members:
            assert member.isfile() and member.mode & 0o111 and not member.mode & 0o022
            assert 64 <= member.size <= 64 * 1024 * 1024
            pin = manifest['tools'][member.name]
            assert set(pin) == {'sha256', 'size_bytes'}
            raw = archive.extractfile(member).read()
            assert len(raw) == pin['size_bytes']
            assert hashlib.sha256(raw).hexdigest() == pin['sha256']
            assert raw[:6] == b'\x7fELF\x02\x01' and int.from_bytes(raw[18:20], 'little') == 62


if sys.argv[1:] == ['--self-test']:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        raw = bytearray(128)
        raw[:6] = b'\x7fELF\x02\x01'
        raw[18:20] = (62).to_bytes(2, 'little')
        manifest = dict(schema_version=1, source_repository='superserve-ai/firecracker',
                        source_revision=os.environ.get('GITHUB_SHA', 'a' * 40), architecture='amd64',
                        toolchain='rustc test', producer=dict(workflow='.github/workflows/ci.yml',
                            run_id=os.environ.get('GITHUB_RUN_ID', '1'),
                            run_attempt=os.environ.get('GITHUB_RUN_ATTEMPT', '1')),
                        tools={n: dict(sha256=hashlib.sha256(raw).hexdigest(), size_bytes=len(raw)) for n in NAMES})
        m, a = root / 'manifest.json', root / 'archive.tar.gz'
        def package(names=NAMES):
            with tarfile.open(a, 'w:gz') as archive:
                for name in names:
                    info = tarfile.TarInfo(name)
                    info.size, info.mode = len(raw), 0o755
                    archive.addfile(info, io.BytesIO(raw))
        m.write_text(json.dumps(manifest))
        package()
        verify(m, a)
        for fault in ('missing', 'traversal', 'digest', 'architecture', 'source'):
            candidate = json.loads(json.dumps(manifest))
            package()
            if fault == 'missing': package({'snapshot-editor'})
            if fault == 'traversal': package({'snapshot-editor', '../cpu-template-helper'})
            if fault == 'digest': candidate['tools']['snapshot-editor']['sha256'] = 'b' * 64
            if fault == 'architecture': candidate['architecture'] = 'arm64'
            if fault == 'source': candidate['source_repository'] = 'example/other'
            m.write_text(json.dumps(candidate))
            try: verify(m, a)
            except AssertionError: pass
            else: raise AssertionError('accepted ' + fault)
    print('verification tool packaging checks passed')
else:
    assert len(sys.argv) == 3, 'usage: script manifest archive | --self-test'
    verify(*sys.argv[1:])
PY

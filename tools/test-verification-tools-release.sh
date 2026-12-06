#!/usr/bin/env bash
set -euo pipefail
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

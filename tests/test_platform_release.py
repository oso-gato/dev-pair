from contextlib import redirect_stdout
import gzip
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
from textwrap import dedent
import tempfile
import time
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import fedora_ci as ci
import fedora_ci_guest as guest
import fedora_oci
import platform_release as publisher
import platform_release_ci as builder
import platform_release_intake as intake
import platform_release_protocol as protocol
import platform_tooling_refresh as refresh


class PlatformReleaseTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = 'a' * 40
        self.context = 'b' * 64
        self.nonce = 'c' * 32
        self.end = time.monotonic() + 30

    def for_push(self, **updates):
        path = self.root / 'event.json'
        path.write_bytes(protocol.canonical({'ref': 'refs/heads/main', 'after': self.source, 'deleted': False,
                                             'repository': {'full_name': publisher.REPOSITORY}}))
        return {'GITHUB_ACTIONS': 'true', 'GITHUB_REPOSITORY': publisher.REPOSITORY, 'GITHUB_EVENT_NAME': 'push',
                'GITHUB_REF': 'refs/heads/main', 'GITHUB_REF_PROTECTED': 'true', 'GITHUB_RUN_ATTEMPT': '1',
                'GITHUB_SHA': self.source, 'GITHUB_RUN_ID': '12345', 'GITHUB_EVENT_PATH': str(path),
                'GITHUB_WORKFLOW_REF': publisher.REPOSITORY + '/' + builder.PLATFORM_WORKFLOW + '@refs/heads/main',
                **updates}

    def test_native_entry_requires_same_protected_main_push_before_privilege(self):
        env = self.for_push()
        builder.admitted_push(self.source, env)
        for update in ({'GITHUB_EVENT_NAME': 'pull_request'}, {'GITHUB_REF_PROTECTED': 'false'},
                       {'GITHUB_RUN_ATTEMPT': '2'}, {'GITHUB_REF': 'refs/heads/unreviewed'}):
            with self.assertRaisesRegex(protocol.Blocked, 'exact protected main push'):
                builder.admitted_push(self.source, {**env, **update})
        path = Path(env['GITHUB_EVENT_PATH'])
        value = json.loads(path.read_bytes())
        value['after'] = 'b' * 40
        path.write_bytes(protocol.canonical(value))
        with self.assertRaisesRegex(protocol.Blocked, 'source mismatch'):
            builder.admitted_push(self.source, env)

    def test_ordinary_guest_inputs_stay_closed_and_release_scope_is_nonce_bound(self):
        inputs = {**{key: 'e' * length for key, length in guest.INPUT_LENGTHS.items()}, 'payload_bytes': 1}
        self.assertEqual(guest.validate_inputs(inputs), inputs)
        export = {'nonce': self.nonce, 'writer_sha256': 'a' * 64}
        protected = {**inputs, 'platform_export': export}
        self.assertEqual(guest.validate_inputs(protected), protected)
        refresh_inputs = {'codex_version': '0.170.0', 'refresh_tooling_sha256': 'f' * 64}
        self.assertEqual(guest.validate_inputs({**protected, **refresh_inputs}), {**protected, **refresh_inputs})
        with self.assertRaisesRegex(ValueError, 'protected|signed'):
            guest.validate_inputs({**inputs, **refresh_inputs})
        with self.assertRaises(ValueError):
            guest.validate_inputs({**inputs, 'platform_export': {**export, 'credentials': 'secret'}})
        budget = guest.INITIALIZE_SECONDS - guest.PLATFORM_EXPORT_SECONDS - guest.PLATFORM_VERIFY_SECONDS
        self.assertLessEqual(180 + guest.GUEST_ADMISSION_SECONDS + budget + guest.INITIALIZE_CLEANUP_SECONDS +
                             guest.GUEST_FINAL_SECONDS + guest.PLATFORM_EXPORT_SECONDS + guest.PLATFORM_VERIFY_SECONDS,
                             ci.VM_SECONDS)

    def test_guest_frame_terminator_digest_and_scope_are_independently_required(self):
        archive = self.root / 'input'
        data = b'public OCI transport fixture'
        archive.write_bytes(data)
        image = {'role': 'development', 'source_sha': self.source, 'context_sha256': self.context,
                 'image_id': 'd' * 64, 'archive_bytes': len(data), 'archive_sha256': publisher.digest(data),
                 'diff_ids': ['sha256:' + 'e' * 64]}
        wanted = {'source_sha': self.source, 'role': 'development', 'context_sha256': self.context,
                  'image_id': image['image_id'], 'nonce': self.nonce}
        frame = {'schema': 1, 'nonce': self.nonce, 'image': image, 'receipt': {}}
        wire = io.BytesIO()
        protocol.send_frame(wire, frame, archive, self.end)
        data_on_wire = wire.getvalue()
        spool = self.root / 'spool'
        spool.write_bytes(data_on_wire)
        out = self.root / 'output'
        self.assertEqual(protocol.receive_frame(spool, out, wanted, self.end), frame)
        self.assertEqual(out.read_bytes(), data)
        with self.assertRaisesRegex(protocol.Blocked, 'exact native result'):
            protocol.receive_frame(spool, self.root / 'wrong', {**wanted, 'nonce': 'f' * 32}, self.end)
        self.assertFalse((self.root / 'wrong').exists())
        for i, mutated in enumerate((data_on_wire + b'X', data_on_wire[:-1], data_on_wire.replace(data, b'X' * len(data)))):
            spool.write_bytes(mutated)
            with self.assertRaises(protocol.Blocked):
                protocol.receive_frame(spool, self.root / f'bad-{i}', wanted, self.end)

    def oci_image(self, directory, role, *, wrong_release_source=False):
        directory.mkdir(parents=True)
        layer = b'test layer bytes'
        diff = 'sha256:' + publisher.digest(layer)
        media = publisher.db.OCI_MIME
        labels = {'org.opencontainers.image.revision': ('f' * 40 if wrong_release_source else self.source),
                  'dev-pair.role': role, 'dev-pair.standards': protocol.STANDARDS,
                  'dev-pair.distrobox': publisher.public_inputs.DBX_SOURCE}
        if role != 'devbox':
            labels.update({'dev-pair.context': self.context, 'dev-pair.codex.version': publisher.CODEX_VERSION,
                           'dev-pair.codex.sha256': publisher.public_inputs.CODEX_SHA})
        layers = [layer, b'exact second layer'] if role == 'devbox' else [layer]
        diffs = ['sha256:' + publisher.digest(value) for value in layers]
        config = protocol.canonical({'architecture': 'amd64', 'os': 'linux', 'rootfs': {'type': 'layers', 'diff_ids': diffs},
                                     'config': {'Labels': labels}})
        desc = lambda value, kind: {'mediaType': media + kind, 'size': len(value), 'digest': 'sha256:' + publisher.digest(value)}
        manifest = protocol.canonical({'schemaVersion': 2, 'config': desc(config, 'config.v1+json'),
                                       'layers': [desc(value, 'layer.v1.tar') for value in layers]})
        index = protocol.canonical({'schemaVersion': 2, 'manifests': [desc(manifest, 'manifest.v1+json')]})
        path = directory / publisher.archive_name(role)
        members = {'index.json': index, 'oci-layout': b'{"imageLayoutVersion":"1.0.0"}',
                   **{'blobs/sha256/' + publisher.digest(value): value for value in (config, manifest, *layers)}}
        with tarfile.open(path, 'w', format=tarfile.USTAR_FORMAT) as archive:
            for name, value in members.items():
                item = tarfile.TarInfo(name)
                item.size = len(value)
                archive.addfile(item, io.BytesIO(value))
        image = {'role': role, 'source_sha': self.source, 'context_sha256': self.context,
                 'image_id': publisher.digest(config), 'archive_bytes': path.stat().st_size,
                 'archive_sha256': publisher.digest(path.read_bytes()), 'diff_ids': diffs}
        return image, publisher.digest(manifest), diff[7:]

    def test_released_oci_bytes_bind_actual_config_manifest_base_layer_and_labels(self):
        for role in protocol.ROLES:
            directory = self.root / role
            image, expected, base_diff = self.oci_image(directory, role)
            with mock.patch.object(fedora_oci, 'DIFF', base_diff):
                self.assertEqual(publisher.image_archive(directory / publisher.archive_name(role), image, self.end), expected)
            with self.assertRaisesRegex(protocol.Blocked, 'signed Fedora root layer'):
                publisher.image_archive(directory / publisher.archive_name(role), image, self.end)
        directory = self.root / 'wrong'
        image, _, base_diff = self.oci_image(directory, 'development', wrong_release_source=True)
        with mock.patch.object(fedora_oci, 'DIFF', base_diff), self.assertRaisesRegex(protocol.Blocked, 'archived image labels'):
            publisher.image_archive(directory / publisher.archive_name('development'), image, self.end)

    def git_repo(self):
        source = self.root / 'repo'
        source.mkdir()
        command = ['/usr/bin/git', '-C', str(source)]
        env = {'PATH': '/usr/bin:/usr/sbin', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null'}
        subprocess.run(command + ['init', '-q'], env=env, check=True)
        (source / 'tools').mkdir()
        (source / 'tools' / 'fixture.py').write_text('print("exact source")\n')
        (source / 'runtime').mkdir()
        native = source / 'runtime' / 'unit-command'
        native.write_text('#!/bin/sh\ntrue\n')
        native.chmod(0o755)
        subprocess.run(command + ['add', 'tools', 'runtime'], env=env, check=True)
        subprocess.run(command + ['-c', 'user.name=Test Fixture', '-c', 'user.email=test@example.invalid',
                                  'commit', '-q', '-m', 'isolated test fixture'], env=env, check=True)
        return source, publisher.source_git(source, 'rev-parse', 'HEAD').decode().strip()

    def test_host_bundle_uses_exact_git_bytes_and_preserves_executable_readonly_mode(self):
        source, revision = self.git_repo()
        result = self.root / 'host-output'
        identity = publisher.build_host(source, revision, result)
        unpacked = self.root / 'unpacked'
        unpacked.mkdir()
        self.assertEqual(publisher.validate_host(result, revision, self.end, unpacked), identity)
        self.assertEqual((unpacked / 'runtime/unit-command').stat().st_mode & 0o777, 0o555)
        self.assertEqual((unpacked / 'tools/fixture.py').stat().st_mode & 0o777, 0o444)
        (source / 'tools/fixture.py').write_text('not the committed source')
        with self.assertRaisesRegex(protocol.Blocked, 'exact clean commit'):
            publisher.build_host(source, revision, self.root / 'reject')
        self.assertFalse((self.root / 'reject').exists())

    def test_portable_index_binds_three_verified_oci_parts_and_exact_host(self):
        revision_path, self.source = self.git_repo()
        parts = self.root / 'platform-parts'
        parts.mkdir()
        host = parts / publisher.artifact_name('host', self.source)
        host_sha = publisher.build_host(revision_path, self.source, host)
        imports = {'source': fedora_oci.PROVENANCE, 'imported_config': 'sha256:' + fedora_oci.CONFIG,
                   'imported_manifest': 'sha256:' + fedora_oci.MANIFEST,
                   'conversion': 'source manifest/config retained on load; storage save gzip representation derived and fully rehashed',
                   'saveback': {'manifest_sha256': '3' * 64, 'config_sha256': fedora_oci.CONFIG,
                                'compressed_layer_sha256': '4' * 64, 'diff_id_sha256': fedora_oci.DIFF,
                                'derivation': 'storage export gzip recompression allowed; exact source config bytes and rootfs diff stream required'},
                   'verification': 'Source archive chain plus exported config-byte/rootfs-diff equality and full derived descriptor/blob graph',
                   'failure_recovery': 'Import is nontransactional; unreferenced store layers may remain, no broad prune/removal'}
        base = None
        images = {}
        for role in protocol.ROLES:
            directory = parts / publisher.artifact_name(role, self.source)
            image, _, base = self.oci_image(directory, role)
            images[role] = image
            if role == 'maintenance':
                result = {'kind': 'maintenance-gptbox-probe-candidate', 'source_sha': self.source,
                          'context_sha256': self.context, 'distrobox_sha': publisher.public_inputs.DBX_SOURCE,
                          'assembled_image_id': image['image_id'], 'boundary_and_version_cycles': 2,
                          'runtime_container_removed': True, 'job_admission': False, 'fedora_base': imports,
                          'runtime_container_id': '4' * 64, 'authentication': 'not verified',
                          'model_access': 'not verified', 'nested_placement': 'not verified',
                          'note': 'Probe-only candidate; no Codex job, credential or model request is admitted.'}
                proof = {'result': result, 'result_sha256': publisher.digest(json.dumps(result, sort_keys=True).encode() + b'\n')}
            elif role == 'development':
                proof = {key: value for key, value in image.items() if key != 'role'}
                proof.update(inputs_sha256='d' * 64, sealed_sha256='e' * 64)
            else:
                proof = {'tooling_image_id': '9' * 64, 'tooling_diff_ids': image['diff_ids'][:1],
                         'tooling_recipe_sha256': '8' * 64, 'signed_base': imports}
            with mock.patch.object(fedora_oci, 'DIFF', base):
                proof_container = proof.get('result', proof)
                if role in ('maintenance', 'devbox'):
                    proof_container['fedora_base' if role == 'maintenance' else 'signed_base']['saveback']['diff_id_sha256'] = base
                    if role == 'maintenance':
                        proof['result_sha256'] = publisher.digest(json.dumps(result, sort_keys=True).encode() + b'\n')
                publisher.write_image_part(directory, image, proof, self.end)
        text = (ROOT / '.github/workflows/platform-release.yml').read_text()
        step = text.split('      - name: Verify all parts and assemble the portable release index\n', 1)[1]
        shell = dedent(step.split('        run: |\n', 1)[1].split('      - uses:', 1)[0])
        shim = self.root / 'fixture-python.py'
        shim.write_text(dedent("""\
            import os
            from pathlib import Path
            import runpy
            import sys

            assert sys.argv[1:3] == ['-B', 'tools/platform_release.py']
            script = Path(sys.argv[2]).resolve()
            sys.path.insert(0, str(script.parent))
            import fedora_oci
            fedora_oci.DIFF = os.environ['FIXTURE_LAYER_DIFF']
            sys.argv = sys.argv[2:]
            runpy.run_path(str(script), run_name='__main__')
        """))
        env = {**os.environ, 'RUNNER_TEMP': str(self.root), 'GITHUB_SHA': self.source, 'GITHUB_RUN_ID': '1234',
               'PREVIOUS': 'initial', 'ARTIFACT_BYTES': str(publisher.TRANSPORT_BUDGET),
               'FIXTURE_LAYER_DIFF': base, 'PYTHON_SHIM': str(shim), 'FIXTURE_PYTHON': sys.executable}
        command = 'python3() { "$FIXTURE_PYTHON" -B "$PYTHON_SHIM" "$@"; }\n' + shell
        published = subprocess.run(['/bin/bash', '-e', '-c', command], cwd=ROOT, env=env,
                                   capture_output=True, text=True, timeout=15)
        self.assertEqual(published.returncode, 0, published.stderr)
        platform_sha = published.stdout.strip()
        output = self.root / ('platform-subjects-' + self.source)
        with mock.patch.object(fedora_oci, 'DIFF', base):
            agent_sha = publisher.assemble(parts, self.root / 'agent', self.source, 5678, platform_sha,
                                           publisher.AGENT_BUDGET, agent=True, base=platform_sha)
            next_sha = publisher.assemble(parts, self.root / 'site-chained', self.source, 6790, None,
                                          publisher.AGENT_BUDGET, agent=True, base=platform_sha, site_chain=True,
                                          tooling={'codex_version': publisher.CODEX_VERSION,
                                                   'codex_source_sha': publisher.public_inputs.CODEX_SOURCE,
                                                   'codex_sha256': publisher.public_inputs.CODEX_SHA})
        platform_raw, platform = publisher.readonly_json(output / 'platform.json')
        self.assertEqual(publisher.digest(platform_raw), platform_sha)
        protocol.portable_index(platform, self.source, 1234)
        self.assertEqual(platform['components']['host']['bundle_manifest_sha256'], host_sha)
        for role, image in images.items():
            name = protocol.COMPONENT[role]
            self.assertEqual(platform['components'][name]['oci_config_sha256'], image['image_id'])
            self.assertEqual(platform['transports'][role]['files'][publisher.archive_name(role)]['sha256'], image['archive_sha256'])
        agent_raw, agent = publisher.readonly_json(self.root / 'agent/platform.json')
        self.assertEqual(publisher.digest(agent_raw), agent_sha)
        protocol.portable_index(agent, self.source, 5678)
        self.assertEqual(set(agent['components']), {'maintenance-agent', 'development-agent'})
        self.assertEqual(agent['base_platform_sha256'], platform_sha)
        next_raw, next_package = publisher.readonly_json(self.root / 'site-chained/platform.json')
        self.assertEqual(publisher.digest(next_raw), next_sha)
        self.assertEqual((next_package['schema'], next_package['previous_platform_sha256'], next_package['base_platform_sha256']),
                         (3, None, platform_sha))
        protocol.portable_index(next_package, self.source, 6790)
        with self.assertRaisesRegex(protocol.Blocked, 'site-chained schema'):
            protocol.portable_index({**next_package, 'previous_platform_sha256': agent_sha}, self.source, 6790)
        local = {'schema': 1, 'platform_sha256': next_sha, 'base_platform_sha256': platform_sha,
                 'previous_platform_sha256': agent_sha}
        self.assertEqual(protocol.site_predecessor(local, next_sha, platform_sha), agent_sha)
        with self.assertRaisesRegex(protocol.Blocked, 'reference itself'):
            protocol.site_predecessor({**local, 'previous_platform_sha256': next_sha}, next_sha, platform_sha)

        staged = self.root / 'staged'
        staged.mkdir()
        ordinary_json = publisher.readonly_json
        with (mock.patch.object(intake, 'ROOT', staged),
              mock.patch.object(intake, 'protected', side_effect=lambda path, **_: path),
              mock.patch.object(intake, 'file_hash', side_effect=lambda path, maximum, end, **_:
                                protocol.file_hash(path, maximum, end, owner=os.getuid())),
              mock.patch.object(publisher, 'readonly_json', side_effect=lambda path, _owner=None: ordinary_json(path)),
              mock.patch.object(fedora_oci, 'DIFF', base)):
            for identity, raw, value in ((platform_sha, platform_raw, platform), (agent_sha, agent_raw, agent),
                                         (next_sha, next_raw, next_package)):
                destination = staged / identity
                destination.mkdir()
                (destination / 'platform.json').write_bytes(raw)
                receipt = {'schema': 2, 'platform_sha256': identity, 'source_sha': self.source,
                           'publisher_run': value['publisher_run'], 'kind': value['kind']}
                receipt_path = destination / 'intake.json'
                receipt_path.write_bytes(protocol.canonical(receipt))
                receipt_path.chmod(0o600)
                for role, transfer in value['transports'].items():
                    shutil.copytree(parts / transfer['name'], destination / role)
                proof = b''
                if value['schema'] == 3:
                    local_path = destination / 'site-predecessor.json'
                    proof = protocol.canonical(local)
                    local_path.write_bytes(proof)
                    local_path.chmod(0o600)
                self.assertEqual(intake.previous_release(identity, self.end), value)
                expected = publisher.digest(receipt_path.read_bytes() + proof)
                self.assertEqual(intake.retained_index(identity), (destination, value, expected))
                receipt_path.write_bytes(protocol.canonical(receipt) + b'\n')
                with self.assertRaisesRegex(protocol.Blocked, 'exact prior trust receipt'):
                    intake.retained_index(identity)
                receipt_path.write_bytes(protocol.canonical(receipt))

        agent['components']['development-agent']['codex_sha256'] = '0' * 64
        with self.assertRaisesRegex(protocol.Blocked, 'different verified tooling'):
            protocol.portable_index(agent, self.source, 5678)
        with self.assertRaisesRegex(protocol.Blocked, 'quota approval'):
            publisher.assemble(parts, self.root / 'other', self.source, 1234, 'initial', publisher.TRANSPORT_BUDGET - 1)

    def test_exact_action_zip_extraction_rejects_paths_modes_and_bombs(self):
        path = self.root / 'artifact.zip'
        output = self.root / 'out'
        output.mkdir()
        name, data = 'platform.json', b'bounded public subject'
        wanted = {name: (publisher.digest(data), len(data))}
        with zipfile.ZipFile(path, 'w') as archive:
            archive.writestr(name, data)
        with path.open('rb') as source:
            intake.extract_zip(source, output, wanted, self.end)
        self.assertEqual((output / name).read_bytes(), data)
        for i, (entry, payload) in enumerate(((name, b'a' * 10000), ('../' + name, data), (name + '.arbitrary', data))):
            with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(entry, payload)
            rejected = self.root / f'rejected-{i}'
            rejected.mkdir()
            with path.open('rb') as source, self.assertRaises(protocol.Blocked):
                intake.extract_zip(source, rejected, wanted, self.end)
            self.assertEqual(list(rejected.iterdir()), [])

    def test_transfer_workflow_separates_native_build_from_attestation_and_keeps_pr_path(self):
        text = (ROOT / '.github/workflows/platform-release.yml').read_text()
        publication = text.split('  publish:\n', 1)[1]
        self.assertIn('github.ref_protected', text)
        self.assertIn('branches: [main]', text)
        self.assertIn('id-token: write', publication)
        self.assertNotIn('id-token:', text.split('  publish:\n', 1)[0])
        self.assertNotIn('pull_request', text)
        self.assertNotIn('secrets.', text)
        self.assertEqual(text.count('retention-days: 1'), 4)
        self.assertNotIn('platform_release', (ROOT / '.github/workflows/fedora-vm.yml').read_text())

    def test_latest_stable_gate_checks_real_upstream_release_shape(self):
        raw = {'draft': False, 'prerelease': False, 'tag_name': 'rust-v0.169.0',
               'html_url': 'https://github.com/openai/codex/releases/tag/rust-v0.169.0'}
        self.assertEqual(publisher.stable_version(protocol.canonical(raw)), '0.169.0')
        for field, value in (('draft', 0), ('prerelease', True), ('tag_name', 'rust-v1.0.0-beta.1'), ('html_url', 'https://example.invalid')):
            with self.assertRaises(protocol.Blocked):
                publisher.stable_version(protocol.canonical({**raw, field: value}))

    def test_full_admission_uses_exact_reviewed_pair_and_counts_the_tooling_cache(self):
        public = publisher.public_inputs
        profile = public.codex_toolset
        reviewed = {'schema': 2, 'kind': 'dev-pair-verified-codex-toolset-proposal', 'reviewed_source_sha': self.source,
                    'toolset': profile.qualified(),
                    'assets': {name: {'bytes': row[2], 'sha256': row[3]} for name, row in profile.ASSETS.items()},
                    'verification_sha256': {'codex': 'a' * 64, profile.COMPANION: 'b' * 64}, 'cached_assets': []}
        output, tooling = self.root / 'env-output', self.root / 'full-tooling'
        output.touch()
        wanted = publisher.TRANSPORT_BUDGET + refresh.TOOLING_CACHE_BUDGET
        env = self.for_push(PREVIOUS='initial', ARTIFACT_BYTES=str(wanted), GITHUB_OUTPUT=str(output))
        with (mock.patch.dict(os.environ, env, clear=True), mock.patch.object(publisher, 'source_checkout'),
              mock.patch.object(publisher, 'official_version', return_value=profile.VERSION) as upstream,
              mock.patch.object(refresh, 'resolve', return_value=reviewed) as resolver):
            publisher.admit(self.source, tooling)
            resolver.assert_called_once_with(tooling, self.source, seconds_limit=220)
            self.assertIn('paired-tooling=true', output.read_text())
            resolver.reset_mock()
            os.environ['ARTIFACT_BYTES'] = str(wanted - 1)
            with self.assertRaisesRegex(protocol.Blocked, 'quota does not cover'):
                publisher.admit(self.source, tooling)
            os.environ['ARTIFACT_BYTES'] = str(wanted)
            upstream.return_value = '0.173.0'
            with self.assertRaisesRegex(protocol.Blocked, 'review the signed full platform tooling'):
                publisher.admit(self.source, tooling)
            resolver.assert_not_called()
        selected = publisher.tooling_row(reviewed)
        partial = self.root / publisher.artifact_name('maintenance', self.source)
        partial.mkdir()
        publisher.write_json(partial / 'part.json', {'schema': 1, 'image': {}, 'oci_manifest_sha256': 'a' * 64, 'producer': {}})
        for agent, flags in ((False, {}), (True, {'site_chain': True, 'base': 'c' * 64})):
            output = self.root / f'unqualified-{agent}'
            with self.assertRaisesRegex(protocol.Blocked, 'unexpected release record shape'):
                publisher.assemble(self.root, output, self.source, 123, None if agent else 'initial', wanted,
                                   agent=agent, tooling=selected, **flags)
            self.assertFalse(output.exists())

    def test_refresh_admits_only_exact_fixed_schedule_or_dispatch_for_both_agents(self):
        env = self.for_push(GITHUB_EVENT_NAME='schedule',
                            GITHUB_WORKFLOW_REF=publisher.REPOSITORY + '/' + builder.AGENT_WORKFLOW + '@refs/heads/main')
        path = Path(env['GITHUB_EVENT_PATH'])
        path.write_bytes(protocol.canonical({'schedule': builder.AGENT_SCHEDULE}))
        self.assertTrue(builder.admitted_source(self.source, 'maintenance', env))
        self.assertTrue(builder.admitted_source(self.source, 'development', env))
        with self.assertRaisesRegex(protocol.Blocked, 'only maintenance and development'):
            builder.admitted_source(self.source, 'devbox', env)
        path.write_bytes(protocol.canonical({'ref': 'refs/heads/main', 'inputs': {}}))
        env['GITHUB_EVENT_NAME'] = 'workflow_dispatch'
        self.assertTrue(builder.admitted_source(self.source, 'development', env))
        path.write_bytes(protocol.canonical({'ref': 'refs/heads/main', 'inputs': {'alternate': 'command'}}))
        with self.assertRaisesRegex(protocol.Blocked, 'fixed operation'):
            builder.admitted_source(self.source, 'development', env)

    def test_refresh_reuses_only_pinned_bytes_and_rejects_unverified_binary_members(self):
        cache = self.root / 'cache'
        cache.mkdir()
        data = b'checked public artifact bytes'
        digest = publisher.digest(data)
        blob = cache / (digest + '.blob')
        blob.write_bytes(data)
        path = self.root / 'copied'
        opener = mock.Mock()
        record = refresh.acquire(opener, path, ('https://github.com/unused', len(data), digest), self.end, cache)
        self.assertEqual(record, {'sha256': digest, 'bytes': len(data), 'reused': True})
        opener.open.assert_not_called()
        blob.write_bytes(b'x' * len(data))
        with self.assertRaisesRegex(protocol.Blocked, 'cache entry changed'):
            refresh.acquire(opener, self.root / 'bad-copy', ('https://github.com/unused', len(data), digest), self.end, cache)
        archive = self.root / 'tooling.tgz'
        with tarfile.open(archive, 'w:gz') as stream:
            member = tarfile.TarInfo('codex-x86_64-unknown-linux-musl')
            member.size = len(data)
            stream.addfile(member, io.BytesIO(data))
        self.assertEqual(refresh.extract_binary(archive, self.root / 'codex', self.end), (digest, len(data)))
        with tarfile.open(archive, 'w:gz') as stream:
            member = tarfile.TarInfo('../unexpected-file')
            member.size = len(data)
            stream.addfile(member, io.BytesIO(data))
        with self.assertRaisesRegex(protocol.Blocked, 'unsupported archive member'):
            refresh.extract_binary(archive, self.root / 'no-code', self.end)

    def upstream_metadata(self):
        fixture = ROOT / 'tests/data/platform/codex-rust-v0.169.0-release.json.gz'
        raw = gzip.decompress(fixture.read_bytes())
        self.assertEqual(len(raw), 413671)
        self.assertEqual(publisher.digest(raw), 'b784f8cfb2ae3cad0051c1e4273473810be8ea7153e2659afbe1e8fbfdbd76ea')
        return raw

    def response(self, raw):
        response = io.BytesIO(raw)
        response.status = 200
        response.geturl = lambda: publisher.LATEST
        return response

    def test_real_multi_asset_metadata_is_admitted_by_both_production_readers(self):
        raw = self.upstream_metadata()
        with mock.patch.object(publisher.urllib.request, 'urlopen', return_value=self.response(raw)):
            self.assertEqual(publisher.official_version(), '0.169.0')
        opener = mock.Mock()
        opener.open.return_value = self.response(raw)
        result, tag, version = refresh.latest(opener, self.end)
        self.assertEqual((len(result['assets']), tag, version), (194, 'rust-v0.169.0', '0.169.0'))
        for kind, name in (('archive', 'codex.tar.gz'), ('bundle', 'codex.sigstore')):
            url, size, digest = refresh.selected_asset(result, tag, kind)
            approved = publisher.public_inputs.ARTIFACTS[name]
            self.assertEqual((url, size), approved[:2])
            self.assertIn(digest, (None, approved[2]))
        with self.assertRaisesRegex(protocol.Blocked, 'release metadata exceeds'):
            protocol.json_bytes(raw)
        with mock.patch.object(publisher.urllib.request, 'urlopen',
                               return_value=self.response(b'X' * (protocol.UPSTREAM_RELEASE_LIMIT + 1))):
            with self.assertRaisesRegex(protocol.Blocked, 'official release metadata exceeds'):
                publisher.official_version()

    def test_full_tooling_cache_is_only_a_bounded_auxiliary_for_paired_subjects(self):
        names = [publisher.artifact_name(part, self.source) for part in (*protocol.ROLES, 'host', 'subjects')]
        extra = 'full-tooling-' + self.source
        inventory = [{'name': name, 'id': i, 'expired': False, 'digest': 'sha256:' + 'a' * 64, 'size_in_bytes': 8192}
                     for i, name in enumerate([*names, extra], 1)]
        old = {'kind': 'dev-pair-platform-release', 'source_sha': self.source, 'components': {'maintenance-agent': {}}}
        paired = {**old, 'components': {'maintenance-agent': {'codex_toolset_sha256': 'a' * 64}}}
        legacy = intake.artifacts({'artifacts': inventory[:-1], 'total_count': 5}, self.source, False)
        expanded = intake.artifacts({'artifacts': inventory, 'total_count': 6}, self.source, False)
        intake.verify_full_tooling_inventory(legacy, old)
        intake.verify_full_tooling_inventory(expanded, paired)
        for rows, signed in ((legacy, paired), (expanded, old)):
            with self.assertRaisesRegex(protocol.Blocked, 'attested paired baseline'):
                intake.verify_full_tooling_inventory(rows, signed)
        inventory[-1]['size_in_bytes'] = publisher.public_inputs.TOOLING_CACHE_LIMIT + intake.ZIP_OVERHEAD + 1
        with self.assertRaisesRegex(protocol.Blocked, 'cache transport exceeds'):
            intake.artifacts({'artifacts': inventory, 'total_count': 6}, self.source, False)
        inventory[-1].update(size_in_bytes=8192, name='foreign-tooling-' + self.source)
        with self.assertRaisesRegex(protocol.Blocked, 'closed release package'):
            intake.artifacts({'artifacts': inventory, 'total_count': 6}, self.source, False)

    def test_newer_signed_stable_carries_exact_public_inputs_for_both_role_builds(self):
        row = json.loads(self.upstream_metadata().replace(b'rust-v0.169.0', b'rust-v0.170.0'))
        companion = publisher.public_inputs.codex_toolset.COMPANION
        row['assets'] = [asset for asset in row['assets'] if not asset['name'].startswith(companion)]
        raw = json.dumps(row).encode()
        resolver = mock.Mock()
        resolver.open.side_effect = lambda *_args, **_kwargs: self.response(raw)
        prior = self.root / 'current-selection'
        prior.write_text('retained exact previous release')
        output = self.root / 'verified-tooling'

        def acquire(_opener, destination, _identity, _end, _cache):
            destination.write_bytes(b'x' * 41)
            return {'sha256': publisher.digest(b'x' * 41), 'bytes': 41, 'reused': False}

        with (
            mock.patch.object(refresh.urllib.request, 'build_opener', return_value=resolver),
            mock.patch.object(refresh.release, 'source_checkout'),
            mock.patch.object(refresh, 'commit_for_tag', return_value='a' * 40),
            mock.patch.object(refresh, 'acquire', side_effect=acquire),
            mock.patch.object(refresh, 'extract_binary', return_value=('4' * 64, 19)),
            mock.patch.object(Path, 'chmod'),
            mock.patch.object(refresh, 'verify_signature', return_value='5' * 64) as signature,
        ):
            verified = refresh.resolve(output, self.source)
            self.assertEqual(signature.call_args.args[-3:-1], ('rust-v0.170.0', 'a' * 40))
        _, proposal = publisher.readonly_json(output / 'tooling.json')
        self.assertEqual((proposal['tag'], proposal['version'], proposal['approved_pins_match']),
                         ('rust-v0.170.0', '0.170.0', False))
        self.assertEqual(verified, proposal)
        self.assertEqual(set(item.name for item in output.iterdir()),
                         {'tooling.json', 'codex.tar.gz', 'codex.sigstore', 'cosign'})
        selected = builder.Export('maintenance', self.root / 'unused', output)
        self.assertEqual(selected.tooling, verified)
        self.assertEqual(selected.input_cache(), ['--codex-cache', str(output), '--refresh-tooling', str(output / 'tooling.json')])
        artifacts, version, source, binary, size = publisher.public_inputs.selected_tooling(proposal)
        self.assertEqual((version, source, binary, size), ('0.170.0', 'a' * 40, '4' * 64, 19))
        self.assertEqual(artifacts['codex.tar.gz'][1:], (41, publisher.digest(b'x' * 41)))
        args = publisher.public_inputs.signature_args('/cosign', '/bundle', '/codex', proposal)
        self.assertIn('https://github.com/openai/codex/.github/workflows/rust-release.yml@refs/tags/rust-v0.170.0', args)
        self.assertEqual(args[args.index('--certificate-github-workflow-sha') + 1], source)
        self.assertEqual(publisher.tooling_row(proposal), {'codex_version': version, 'codex_source_sha': source, 'codex_sha256': binary})
        self.assertEqual(prior.read_text(), 'retained exact previous release')
        outputs = self.root / 'action-output'
        event = self.for_push(GITHUB_EVENT_NAME='schedule', GITHUB_OUTPUT=str(outputs),
                              GITHUB_WORKFLOW_REF=publisher.REPOSITORY + '/' + builder.AGENT_WORKFLOW + '@refs/heads/main',
                              BASE_PLATFORM='b' * 64, ARTIFACT_BYTES=str(publisher.AGENT_BUDGET + refresh.TOOLING_CACHE_BUDGET))
        Path(event['GITHUB_EVENT_PATH']).write_bytes(protocol.canonical({'schedule': builder.AGENT_SCHEDULE}))
        cli = ['platform_tooling_refresh.py', '--source', self.source, '--output', str(output), '--actions']
        with (mock.patch.dict(os.environ, event, clear=True), mock.patch.object(sys, 'argv', cli),
              mock.patch.object(refresh, 'resolve', return_value=verified), redirect_stdout(io.StringIO()) as messages):
            refresh.main()
        self.assertIn('TOOLING_REFRESH_DEFERRED', messages.getvalue())
        self.assertIn('tooling-verified=true\n', outputs.read_text())
        self.assertIn('tooling-build-eligible=false\n', outputs.read_text())
        self.assertEqual(publisher.readonly_json(output / 'tooling.json')[1], verified)
        self.assertFalse(publisher.public_inputs.nightly_build_eligible({**verified, 'approved_pins_match': True}))

    def test_later_paired_offer_uses_both_exact_assets_and_derives_stock_profile(self):
        profile = publisher.public_inputs.codex_toolset
        version, upstream = '0.173.0', 'e' * 40
        tag = 'rust-v' + version
        prefix = 'https://github.com/openai/codex/releases/download/' + tag
        binaries = {}
        parts = {}
        elf = b'\x7fELF\x02\x01' + bytes(12) + b'\x3e\x00'
        for binary, archive, bundle in (('codex', 'archive', 'bundle'),
                                        (profile.COMPANION, 'companion_archive', 'companion_bundle')):
            binaries[binary] = elf + binary.encode()
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode='w:gz') as output:
                member = tarfile.TarInfo(binary + '-x86_64-unknown-linux-musl')
                member.size = len(binaries[binary])
                output.addfile(member, io.BytesIO(binaries[binary]))
            parts[archive] = buf.getvalue()
            parts[bundle] = (binary + ' signature').encode()
        assets = [{'name': profile.ASSETS[part][0], 'state': 'uploaded', 'size': len(data),
                   'browser_download_url': prefix + '/' + profile.ASSETS[part][0],
                   'digest': 'sha256:' + profile.sha(data)} for part, data in parts.items()]
        row = {'id': 4321, 'assets': assets}
        catalog = profile.canonical({'models': [{'slug': profile.MODEL, 'tool_mode': 'code_mode_only',
                                                'use_responses_lite': True, 'supported_reasoning_levels': [{'effort': profile.EFFORT}]}]})
        observed = []

        def acquire(_opener, destination, _identity, _end, _cache):
            data = b'pinned cosign' if destination.name == 'cosign' else parts[destination.name]
            destination.write_bytes(data)
            return {'sha256': profile.sha(data), 'bytes': len(data), 'reused': False}

        def signature(_work, _verifier, bundle, binary, exact_tag, source, _end):
            self.assertEqual((exact_tag, source), (tag, upstream))
            self.assertEqual(binary.read_bytes(), binaries[binary.name])
            self.assertEqual(bundle.read_bytes(), (binary.name + ' signature').encode())
            observed.append(binary.name)
            return profile.sha(bundle.read_bytes())

        def export(binary, identity, _work):
            self.assertEqual(observed, ['codex'])
            self.assertEqual(identity, {'bytes': len(binaries['codex']), 'sha256': profile.sha(binary.read_bytes())})
            return catalog

        with (
            mock.patch.object(refresh.release, 'source_checkout'),
            mock.patch.object(refresh, 'latest', return_value=(row, tag, version)),
            mock.patch.object(refresh, 'commit_for_tag', return_value=upstream),
            mock.patch.object(refresh, 'acquire', side_effect=acquire),
            mock.patch.object(refresh, 'verify_signature', side_effect=signature),
            mock.patch.object(profile, 'catalog_output', side_effect=export),
        ):
            verified = refresh.resolve(self.root / 'paired', self.source)
            self.assertEqual(observed, ['codex', profile.COMPANION])
            self.assertEqual(verified['toolset']['version'], version)
            self.assertEqual(verified['toolset']['catalog'], profile.project_catalog(catalog)[1])
            row['assets'].pop()
            with self.assertRaisesRegex(protocol.Blocked, 'absent or ambiguous'):
                refresh.resolve(self.root / 'missing-companion-signature', self.source)
            self.assertFalse((self.root / 'missing-companion-signature').exists())

    def test_reports_identify_actual_workflow_trigger_role_limits_and_transfer_policy(self):
        for event, role, workflow in (
            ('pull_request', 'maintenance', '.github/workflows/fedora-vm.yml'),
            ('push', 'maintenance', builder.PLATFORM_WORKFLOW),
            ('push', 'devbox', builder.PLATFORM_WORKFLOW),
            ('schedule', 'development', builder.AGENT_WORKFLOW),
            ('workflow_dispatch', 'development', builder.AGENT_WORKFLOW),
        ):
            with self.subTest(event=event, role=role):
                summary = self.root / 'step-summary'
                summary.unlink(missing_ok=True)
                env = self.for_push(GITHUB_EVENT_NAME=event, GITHUB_STEP_SUMMARY=str(summary),
                                    GITHUB_WORKFLOW_REF=publisher.REPOSITORY + '/' + workflow + '@refs/heads/main')
                export = None if event == 'pull_request' else builder.Export(role, self.root / 'artifact')
                with mock.patch.dict(os.environ, env, clear=True), redirect_stdout(io.StringIO()) as log:
                    probe = ci.Probe(self.source, self.root, role if role != 'devbox' else 'maintenance', release=export)
                    probe.finish_report()
                output = json.loads(log.getvalue().split(' ', 1)[1])
                self.assertEqual((output['workflow'], output['workflow_sha256'], output['scenario']),
                                 (workflow, ci.file_hash(ROOT / workflow), role))
                self.assertEqual(output['trigger']['run_id'], '12345')
                if export is None:
                    self.assertIn('label', output['trigger'])
                    self.assertIn('No artifact/cache uploads', summary.read_text())
                    self.assertEqual(output['limits']['vm_seconds'], ci.VM_SECONDS)
                else:
                    self.assertNotIn('label', output['trigger'])
                    self.assertEqual(output['trigger']['event'], event)
                    self.assertEqual(output['limits']['release_storage_bytes'], builder.EXPORT_VOLUME)
                    self.assertIn('uploads a successful role export', summary.read_text())
                    if role == 'devbox':
                        self.assertNotIn('vm_seconds', output['limits'])
                        self.assertEqual(output['limits']['outer_build_seconds'], builder.OUTER_SECONDS)
                    else:
                        self.assertEqual(output['limits']['vm_seconds'], ci.VM_SECONDS - guest.PLATFORM_VERIFY_SECONDS)
                    if event == 'schedule':
                        self.assertEqual(output['trigger']['schedule'], builder.AGENT_SCHEDULE)

    def test_outer_role_reports_verified_output_but_withholds_success_after_cleanup_failure(self):
        with mock.patch.dict(os.environ, self.for_push(), clear=True):
            probe = ci.Probe(self.source, self.root, release=builder.Export('devbox', self.root / 'output'))
            with (
                mock.patch.object(Path, 'is_file', return_value=True),
                mock.patch.object(probe, 'preflight', side_effect=lambda:
                                  probe.phase('runner-preflight', 'pass', 'local preflight fixture')),
                mock.patch.object(builder, 'build_devbox'),
                mock.patch.object(probe, 'cleanup', side_effect=ci.Blocked('owned cleanup unresolved')),
                redirect_stdout(io.StringIO()) as output,
            ):
                self.assertEqual(builder.execute_devbox(probe), 2)
        report = json.loads(next(line.removeprefix('DP_REPORT ') for line in output.getvalue().splitlines()
                                 if line.startswith('DP_REPORT ')))
        self.assertEqual(report['scenario'], 'devbox')
        self.assertEqual(report['phases']['outer-devbox']['status'], 'pass')
        self.assertEqual(report['phases']['cleanup']['status'], 'fail')

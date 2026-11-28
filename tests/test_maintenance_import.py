"""Test exact local admission and command ordering with a mocked native engine."""

from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_gptbox import Engine, EXPECTED, SOURCE, SEALED, RUNTIME, g
import bootstrap as b
import fedora_ci_guest as guest
import native_io as n
from native_io_fixture import install, manager

MANIFEST = '1' * 64
PRODUCER = '2' * 64
ARCHIVE = '3' * 64
LAYER = 'sha256:' + '4' * 64
BOOT = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
REBOOT = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
PACKAGE_LIST = b'local fixture package list\n'
ENTRY = b'#!/bin/sh\n# fixture Distrobox entry\n'
# SHA-256 of tools/gptbox_runtime.py at retained source 1b3d078.
HISTORICAL_RUNTIME = '76303d6b78b0f3d089637c355c2f07102fa667c6b1be51ae3e593b68e958d6e1'


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


class Runner(Engine):
    native_register = None
    native_prefix = None
    cleanups = 0

    @contextmanager
    def phase(self, _seconds, prefix, native=True):
        self.native_prefix = prefix + '-12345678' if native else None
        yield

    def __call__(self, *args, **kwargs):
        if args[:2] in (('/usr/bin/id', '-u'), ('/usr/bin/id', '-g')):
            return str(os.getuid() if args[1] == '-u' else os.getgid()) + '\n'
        if args == ('/usr/sbin/getenforce',):
            return 'Enforcing\n'
        if args[:2] == ('/usr/bin/rpm', '-q'):
            return PACKAGE_LIST.decode()
        if args[-2:] == ('info', '--format=json'):
            return json.dumps(self.app.store)
        if args[-5:-4] == ('exec',):
            return self.app.seal_files[Path(args[-1]).name]
        output = super().__call__(*args, **kwargs)
        if '--label=dev-pair.imported-probe=' + SEALED in args:
            row = self.containers[output]
            row['Config']['Labels']['dev-pair.imported-probe'] = SEALED
            row['HostConfig']['IDMappings'] = {'UidMap': ['1000:0:1'], 'GidMap': ['1000:0:1']}
        for value in args if 'create' in args else ():
            if value.startswith('--label=dev-pair.job-request='):
                row = self.containers[output]
                row['Config']['Labels']['dev-pair.job-request'] = value.split('=', 2)[-1]
                row['HostConfig']['IDMappings'] = {'UidMap': ['1000:0:1'], 'GidMap': ['1000:0:1']}
        if 'rm' in args and args[-1] == RUNTIME:
            self.cleanups += 1
        return output


class Fixture(g.Gptbox):
    def __init__(self, root):
        run = Runner()
        super().__init__(root, run)
        run.app = self
        self.calls = []
        self.boot = BOOT
        self.store = {'host': {'security': {'rootless': True, 'selinuxEnabled': True}},
                      'store': {'graphRoot': g.MAINTENANCE_STORE,
                                'runRoot': f'/run/user/{os.getuid()}/dev-pair-gptbox', 'graphDriverName': 'vfs'}}
        self.directory('/var/lib/dev-pair', mode=0o755)
        self.state.mkdir(mode=0o700)
        self.target = g.ROOT + '/' + EXPECTED
        files = {'/opt/dev-pair/bin/codex': g.CODEX_SHA, '/usr/bin/distrobox-init': 'f' * 64, g.RUNTIME: HISTORICAL_RUNTIME}
        inputs = {'source_sha': SOURCE, 'context_sha256': EXPECTED, 'distrobox_sha': g.DBX_SHA,
                  'role': 'maintenance', 'files': files}
        inputs_raw = g.image_inputs_bytes(inputs)
        seal = {'kind': 'genuine-distrobox-assembled', 'inputs_sha256': g.sha(inputs_raw),
                'source_sha': SOURCE, 'uid': 1000, 'gid': 1000, 'packages_sha256': '7' * 64}
        self.seal_files = {'inputs.json': inputs_raw.decode(), 'sealed.json': g.image_inputs_bytes(seal).decode()}
        labels = {'dev-pair.role': 'maintenance', 'dev-pair.context': EXPECTED, 'dev-pair.distrobox': g.DBX_SHA,
                  'dev-pair.standards': g.candidate.STANDARDS, 'org.opencontainers.image.revision': SOURCE,
                  'dev-pair.codex.version': '0.169.0', 'dev-pair.codex.sha256': g.CODEX_SHA,
                  'dev-pair.inputs': seal['inputs_sha256'], 'dev-pair.init': files['/usr/bin/distrobox-init'],
                  'dev-pair.runtime': files[g.RUNTIME]}
        run.images['sha256:' + SEALED] = {'Id': SEALED, 'Digest': 'sha256:' + MANIFEST, 'Architecture': 'amd64',
                                          'Os': 'linux', 'Labels': labels, 'RootFS': {'Layers': [LAYER]}}

    def preflight(self, *, managed_runtime=False):
        self.calls.append('runtime-preflight' if managed_runtime else 'host-preflight')

    def protect_host_sources(self, upstream, revision):
        self.calls.append('protected-source')

    def context_inputs(self, context, expected, revision):
        self.calls.append('maintenance-context')
        return {'source_sha': revision}

    def protected(self, path):
        if path == Path(g.__file__).with_name('devbox.py'):
            return path
        return super().protected(path)

    def inputs(self, context, expected, upstream, revision):
        self.calls.append('exact-source')
        return {'source_sha': revision}, {'distrobox-enter': ENTRY}

    def maintenance_storage(self):
        self.calls.append('managed-storage')
        dev = self.path('/var/lib/dev-pair').stat().st_dev
        return f'{os.major(dev)}:{os.minor(dev)}'

    def preparation(self):
        preparation = SimpleNamespace(run=self.run, _host_prerequisites=self.host_prerequisites, attended_access=False)
        preparation._host_desired = lambda name, sources, context: self.desired(
            name, sources, context, attended=preparation.attended_access)
        return preparation

    def desired(self, name='core', sources=None, context=EXPECTED, *, attended=False):
        bootstrap = b.Bootstrap(self.root, self.run)
        bootstrap.attended_access = attended
        value = bootstrap._host_desired(name, ['192.0.2.1/32'] if sources is None else sources, context)
        return g.image_inputs_bytes(json.loads(value)).decode()

    def host_prerequisites(self, name, keys, sources, context, expected, *, password, source_check, **extra):
        self.calls.append(('host-prerequisites', name, keys, sources, extra))
        source_check()
        return self.host_ready(sources)

    def host_ready(self, sources):
        desired = self.desired(sources=sources, attended=self.attended_access).encode()
        self.atomic(g.STATE + '/desired.json', desired.decode())
        self.atomic(g.STATE + '/packages.txt', PACKAGE_LIST.decode())
        value = {'schema': 1, 'kind': 'host-prerequisites', 'source_sha': SOURCE, 'context_sha256': EXPECTED,
                 'standards_sha': g.candidate.STANDARDS, 'bootstrap_sha256': json.loads(desired)['bootstrap_sha256'],
                 'desired_sha256': g.sha(desired), 'packages_sha256': g.sha(PACKAGE_LIST)}
        self.atomic(g.STATE + '/host-ready.json', g.image_inputs_bytes(value).decode())
        return value

    def verify_builder(self):
        return g._RoleIdentity('dp-maint', os.getuid(), os.getgid())

    def validate_bootstrap_access(self, sources, console_receipt=None):
        self.calls.append(('access', sources, console_receipt))
        self.attended_access = console_receipt == b.ATTENDED_RECEIPT
        return [] if console_receipt else g.validate_sources(sources)

    def observed_ssh_peer(self):
        return None

    def directory(self, name, mode=0o700, owner=None):
        return super().directory(name, mode, owner=None)

    def live_boot_id(self):
        return self.boot

    def execute(self, *args, **kwargs):
        if any(token.endswith('/distrobox-enter') for token in args):
            self.calls.append(('entry', args))
            if args[-1] == 'probe':
                return json.dumps({'boundary_probe': 'passed', 'uid': 1000,
                                   'selinux_label': self.run.containers[RUNTIME]['ProcessLabel']})
            if args[-1] == 'version':
                return 'codex-cli 0.169.0\n'
            if args[-4] == 'job-turn':
                return json.dumps(self.job_response)
            raise AssertionError('unapproved fixture Distrobox entry')
        return super().execute(*args, **kwargs)


class MaintenanceImportTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.app = Fixture(Path(temp.name))
        self.enterContext(patch.object(g, 'verify_runtime_scratch', side_effect=self.app.run.project_scratch_readback))
        pinned_enter = patch.object(g, 'ENTER_SHA256', g.sha(ENTRY))
        pinned_enter.start()
        self.addCleanup(pinned_enter.stop)
        keys = patch.object(g, 'github_keys', return_value='public fixture key')
        keys.start()
        self.addCleanup(keys.stop)
        self.app.atomic(g.STATE + '/operator-password-set', 'already prepared\n')

    def setup_release(self, publisher_run=123, kind='dev-pair-platform-release'):
        part = {'schema': 1, 'image': {'role': 'maintenance', 'source_sha': SOURCE, 'context_sha256': EXPECTED,
                                       'image_id': SEALED, 'archive_sha256': ARCHIVE, 'archive_bytes': 123, 'diff_ids': [LAYER]},
                'oci_manifest_sha256': MANIFEST, 'producer': {'result_sha256': PRODUCER}}
        row = {'source_sha': SOURCE, 'context_sha256': EXPECTED, 'oci_config_sha256': SEALED,
               'oci_manifest_sha256': MANIFEST, 'archive_sha256': ARCHIVE, 'archive_bytes': 123,
               'codex_version': '0.169.0', 'codex_source_sha': SOURCE, 'codex_sha256': g.CODEX_SHA}
        raw = canonical(part)
        index = {'schema': 2, 'source_sha': SOURCE, 'publisher_run': publisher_run, 'kind': kind,
                 'components': {'maintenance-agent': row}, 'transports': {'maintenance': {'files': {
                     'part.json': {'bytes': len(raw), 'sha256': g.sha(raw)},
                     'maintenance.oci.tar': {'bytes': 123, 'sha256': ARCHIVE}}}}}
        self.platform = g.sha(canonical(index))
        self.release = g.PLATFORM_RELEASES + '/' + self.platform
        self.app.atomic(self.release + '/platform.json', canonical(index).decode())
        self.app.atomic(self.release + '/intake.json', canonical({'schema': 2, 'source_sha': SOURCE,
                        'publisher_run': publisher_run, 'kind': index['kind'], 'platform_sha256': self.platform}).decode())
        self.app.atomic(self.release + '/maintenance/part.json', raw.decode())

        # The release publisher validates the complete signed manifest in its
        # own suite. This fixture keeps exact on-disk P input and boundary checks.
        import platform_release as publisher
        import platform_release_protocol as protocol

        self.enterContext(patch.object(protocol, 'portable_index'))
        self.enterContext(patch.object(publisher, 'publication_evidence'))
        self.protocol, self.publisher = protocol, publisher

    def prepare_cli(self, *access):
        argv = ['gptbox.py', 'prepare-maintenance-host', '--context', '/candidate', '--expected-context-sha256', EXPECTED,
                '--distrobox-source', '/upstream', '--source-sha', SOURCE, *access]
        with patch.object(g, 'Gptbox', return_value=self.app), patch.object(sys, 'argv', argv), redirect_stdout(io.StringIO()) as output:
            code = g.main()
        return code, json.loads(output.getvalue()) if code == 0 else None

    def prepare(self):
        self.assertEqual(self.prepare_cli('--bootstrap-source', '192.0.2.1/32', '--apply')[0], 0)

    def verify(self, phase='verify'):
        argv = ['gptbox.py', 'verify-installed-maintenance', '--phase', phase, '--platform-sha256', self.platform,
                '--context-sha256', EXPECTED, '--source-sha', SOURCE, '--image', SEALED, '--oci-manifest-sha256', MANIFEST]
        with patch.object(g, 'Gptbox', return_value=self.app), patch.object(sys, 'argv', argv), redirect_stdout(io.StringIO()) as output:
            code = g.main()
        return code, json.loads(output.getvalue()) if code == 0 else None

    def receipt_path(self, platform=None, boot=BOOT):
        return self.app.import_receipt_path(EXPECTED, platform or self.platform, SEALED, boot)

    def import_witness(self, **changes):
        path = self.release + '/maintenance-import.json'
        record = {'schema': 1, 'kind': 'maintenance-native-oci-import', 'platform_sha256': self.platform,
                  'source_sha': SOURCE, 'context_sha256': EXPECTED, 'image_id': SEALED,
                  'oci_manifest_sha256': MANIFEST, 'boot_id': self.app.boot, 'archive_sha256': ARCHIVE,
                  'graphroot': g.MAINTENANCE_STORE, 'runroot': self.app.store['store']['runRoot'], **changes}
        self.app.atomic(path, canonical(record).decode(), expected=self.app.text(path) or None)

    def restore_host_readiness(self, desired, ready):
        desired_bytes = g.image_inputs_bytes(desired)
        ready_bytes = g.image_inputs_bytes({**ready, 'desired_sha256': g.sha(desired_bytes)})
        for name, data in (('desired.json', desired_bytes), ('prepared', desired_bytes), ('host-ready.json', ready_bytes)):
            path = g.STATE + '/' + name
            self.app.atomic(path, data.decode(), expected=self.app.text(path))
        return ready_bytes

    def test_normal_host_preparation_reuses_gateway_without_building(self):
        status, preview = self.prepare_cli('--bootstrap-source', '192.0.2.1/32')
        self.assertEqual(status, 0)
        self.assertFalse(preview['changes'])
        self.assertFalse(self.app.path(g.STATE + '/prepared').exists())
        status, prepared = self.prepare_cli('--console-receipt', '/signed-console.json', '--apply')
        self.assertEqual(status, 0)
        self.assertFalse(prepared['job_admission'])
        self.assertIn(('host-prerequisites', 'core', 'public fixture key', [],
                       {'console_receipt': '/signed-console.json'}), self.app.calls)
        self.assertLess(self.app.calls.index('managed-storage'), next(i for i, row in enumerate(self.app.calls)
                        if isinstance(row, tuple) and row[:1] == ('host-prerequisites',)))
        self.assertFalse(self.app.path(g.STATE + '/gptbox-image.json').exists())
        self.assertFalse(self.app.path(self.app.target + '/result.json').exists())
        self.assertEqual(self.app.path(g.STATE + '/prepared').read_bytes(), self.app.path(g.STATE + '/desired.json').read_bytes())
        self.assertEqual(self.app.calls.count('exact-source'), 1)
        self.assertFalse(any('build' in args or 'load' in args for args, _ in self.app.run.calls))

    def test_host_preparation_replay_requires_readiness_for_exact_target(self):
        self.prepare()
        git = self.app.path('/usr/bin/git')
        git.parent.mkdir(parents=True, exist_ok=True)
        git.touch()
        intent_path = self.app.path(g.MAINTENANCE_HOST_INTENT)
        intent = json.loads(intent_path.read_bytes())
        desired_path = g.STATE + '/desired.json'
        ready_path = g.STATE + '/host-ready.json'
        _, desired = self.app.read_config_record(desired_path)
        _, ready = self.app.read_config_record(ready_path)
        arguments = ('--bootstrap-source', '192.0.2.1/32', '--apply')
        reused = {**intent['target'], 'kind': 'maintenance-host-prerequisites',
                  'reused': True, 'job_admission': False}
        for completed_intent in (True, False):
            if not completed_intent:
                intent_path.unlink()
            snapshots = (
                ('matching', desired, ready),
                ('other-source', desired, {**ready, 'source_sha': '7' * 40}),
                ('other-context', {**desired, 'gptbox_context_sha256': '7' * 64},
                 {**ready, 'context_sha256': '7' * 64}),
                ('older-bootstrap', {**desired, 'bootstrap_sha256': '8' * 64},
                 {**ready, 'bootstrap_sha256': '8' * 64}),
                ('previous-release', {**desired, 'gptbox_context_sha256': '7' * 64, 'bootstrap_sha256': '8' * 64},
                 {**ready, 'source_sha': '7' * 40, 'context_sha256': '7' * 64, 'bootstrap_sha256': '8' * 64}),
            )
            for version, saved_desired, saved_ready in snapshots:
                with self.subTest(completed_intent=completed_intent, version=version):
                    ready_bytes = self.restore_host_readiness(saved_desired, saved_ready)
                    with (patch.object(self.app, 'atomic') as write, patch.object(self.app, 'setup_executor') as setup,
                          patch.object(self.app, 'host_prerequisites') as prepare, redirect_stderr(io.StringIO()) as error):
                        observed = self.prepare_cli(*arguments)
                    write.assert_not_called()
                    setup.assert_not_called()
                    prepare.assert_not_called()
                    if version == 'matching':
                        self.assertEqual(observed, (0, reused))
                        self.assertEqual(error.getvalue(), '')
                    else:
                        self.assertEqual(observed, (2, None))
                        self.assertEqual(error.getvalue(),
                                         'Maintenance installation blocked; inspect protected evidence locally\n')
                    self.assertEqual(intent_path.exists(), completed_intent)
                    self.assertEqual(self.app.path(ready_path).read_bytes(), ready_bytes)

    def check_replay_bootstrap_access(self, arguments, competing_access):
        arguments = (*arguments, '--apply')
        self.assertEqual(self.prepare_cli(*arguments)[0], 0)
        git = self.app.path('/usr/bin/git')
        git.parent.mkdir(parents=True)
        git.touch()
        intent = self.app.path(g.MAINTENANCE_HOST_INTENT)
        target = json.loads(intent.read_bytes())['target']
        _, desired = self.app.read_config_record(g.STATE + '/desired.json')
        _, ready = self.app.read_config_record(g.STATE + '/host-ready.json')
        for completed_intent in (True, False):
            if not completed_intent:
                intent.unlink()
            for matching in (True, False):
                with self.subTest(completed_intent=completed_intent, matching=matching):
                    restored = desired if matching else {**desired, **competing_access}
                    ready_bytes = self.restore_host_readiness(restored, ready)
                    previous_checks = self.app.calls.count('exact-source')
                    with (patch.object(self.app, 'atomic') as write, patch.object(self.app, 'setup_executor') as setup,
                          patch.object(self.app, 'host_prerequisites') as converge, redirect_stderr(io.StringIO()) as error):
                        observed = self.prepare_cli(*arguments)
                    for operation in (write, setup, converge):
                        operation.assert_not_called()
                    self.assertEqual(self.app.calls.count('exact-source'), previous_checks + 1)
                    if matching:
                        self.assertEqual(observed, (0, {**target, 'kind': 'maintenance-host-prerequisites',
                                                       'reused': True, 'job_admission': False}))
                        self.assertEqual(error.getvalue(), '')
                    else:
                        self.assertEqual(observed, (2, None))
                        self.assertEqual(error.getvalue(),
                                         'Maintenance installation blocked; inspect protected evidence locally\n')
                    self.assertEqual(intent.exists(), completed_intent)
                    self.assertEqual(self.app.path(g.STATE + '/host-ready.json').read_bytes(), ready_bytes)

    def test_replay_preserves_scoped_ssh_bootstrap_sources(self):
        self.check_replay_bootstrap_access(('--bootstrap-source', '192.0.2.1/32'),
                                          {'bootstrap_sources': ['198.51.100.17/32']})

    def test_replay_preserves_provider_ssh_bootstrap_sources(self):
        with patch.object(self.app, 'observed_ssh_peer', return_value={'remote': '192.0.2.1'}):
            self.check_replay_bootstrap_access(('--bootstrap-source', '192.0.2.1/32', '--provider-ssh'),
                                              {'bootstrap_sources': ['198.51.100.17/32']})

    def test_replay_preserves_verified_provider_console_transport(self):
        self.check_replay_bootstrap_access(('--console-receipt', '/signed-console.json'),
                                          {'bootstrap_transport': b.ATTENDED_ACCESS})

    def test_replay_preserves_attended_local_recovery_transport(self):
        self.check_replay_bootstrap_access(('--console-receipt', b.ATTENDED_RECEIPT),
                                          {'bootstrap_transport': b.ACCESS_MODE})

    def test_replay_binds_the_verified_receipt_to_the_checked_desired_bytes(self):
        self.prepare()
        git = self.app.path('/usr/bin/git')
        git.parent.mkdir(parents=True)
        git.touch()
        _, desired = self.app.read_config_record(g.STATE + '/desired.json')
        _, ready = self.app.read_config_record(g.STATE + '/host-ready.json')
        readiness = self.app.maintenance_host_readiness

        def restore_during_readback(context):
            self.restore_host_readiness({**desired, 'bootstrap_sources': ['198.51.100.17/32']}, ready)
            return readiness(context)

        with (patch.object(self.app, 'maintenance_host_readiness', side_effect=restore_during_readback),
              redirect_stderr(io.StringIO())):
            observed = self.prepare_cli('--bootstrap-source', '192.0.2.1/32', '--apply')
        self.assertEqual(observed, (2, None))

    def test_replay_needs_git_and_source_checks_in_the_current_run(self):
        self.prepare()
        git = self.app.path('/usr/bin/git')
        git.parent.mkdir(parents=True)
        storage = self.app.maintenance_storage

        def late_git():
            git.touch()
            return storage()

        def remove_git():
            git.unlink(missing_ok=True)
            return storage()

        observe = {'missing': storage, 'appeared': late_git, 'disappeared': remove_git}
        for completed_intent in (True, False):
            if not completed_intent:
                self.app.path(g.MAINTENANCE_HOST_INTENT).unlink()
            for state, observe_storage in observe.items():
                with self.subTest(completed_intent=completed_intent, state=state):
                    git.unlink(missing_ok=True)
                    if state == 'disappeared':
                        git.touch()
                    previous_checks = self.app.calls.count('exact-source')
                    with (patch.object(self.app, 'maintenance_storage', side_effect=observe_storage),
                          patch.object(self.app, 'atomic') as write, redirect_stderr(io.StringIO()) as error):
                        observed = self.prepare_cli('--bootstrap-source', '192.0.2.1/32', '--apply')
                    write.assert_not_called()
                    self.assertEqual(self.app.calls.count('exact-source') - previous_checks, int(state == 'disappeared'))
                    self.assertEqual(observed, (2, None))
                    self.assertEqual(error.getvalue(),
                                     'Maintenance installation blocked; inspect protected evidence locally\n')

    def test_historical_prepared_marker_with_missing_desired_stops_before_reconfiguration(self):
        self.prepare()
        self.app.path(g.MAINTENANCE_HOST_INTENT).unlink()
        self.app.path(g.STATE + '/desired.json').unlink()
        git = self.app.path('/usr/bin/git')
        git.parent.mkdir(parents=True)
        git.touch()
        with (patch.object(self.app, 'atomic') as write,
              patch.object(self.app, 'host_prerequisites', side_effect=g.Blocked('unrequested reconfiguration')) as converge,
              redirect_stderr(io.StringIO()) as error):
            observed = self.prepare_cli('--bootstrap-source', '192.0.2.1/32', '--apply')
        write.assert_not_called()
        converge.assert_not_called()
        self.assertEqual(observed, (2, None))
        self.assertEqual(error.getvalue(), 'Maintenance installation blocked; inspect protected evidence locally\n')

    def test_first_native_prepare_and_retry_after_rejected_old_prefix(self):
        install(self, self.app.root)
        runner, calls = g.Commands(), []
        prereq = self.app.host_prerequisites

        def prerequisite(*args, **kwargs):
            self.assertEqual(runner(sys.executable, '-c', 'print("native host prerequisite fixture")',
                                    timeout=10).strip(), 'native host prerequisite fixture')
            return prereq(*args, **kwargs)

        prep = SimpleNamespace(run=runner, _host_prerequisites=prerequisite, _host_desired=self.app.desired)
        arguments = ('--bootstrap-source', '192.0.2.1/32', '--apply')
        with patch.object(self.app, 'preparation', return_value=prep), \
                patch.object(subprocess, 'Popen', side_effect=manager(subprocess.Popen, calls)):
            self.assertEqual(self.prepare_cli(*arguments)[0], 0)
            _, intent = self.app.read_config_record(g.MAINTENANCE_HOST_INTENT)
            self.assertEqual(intent['phase'], 'complete')
            self.assertEqual(len(intent['native_units']), 1)
            self.assertRegex(intent['native_units'][0], r'^dev-pair-initialize-prepare-[0-9a-f]{8}-[0-9a-f]{8}$')
            first = intent['native_units'][0]

            # Simulate the protected intent left by the prior command, which
            # rejected its prefix before the manager or registration ran.
            prior = {**intent, 'phase': 'preparing', 'phase_prefixes': ['dev-pair-maint-host-12345678'],
                     'native_units': []}
            path = g.MAINTENANCE_HOST_INTENT
            self.app.atomic(path, canonical(prior).decode(), expected=self.app.text(path))
            self.assertEqual(self.prepare_cli(*arguments)[0], 2)
            self.assertEqual(self.prepare_cli(*arguments, '--retry')[0], 0)
            _, after = self.app.read_config_record(path)
            self.assertEqual(after['phase_prefixes'][0], prior['phase_prefixes'][0])
            self.assertEqual(len(after['phase_prefixes']), 2)
            self.assertEqual(len(after['native_units']), 1)
            self.assertNotEqual(first, after['native_units'][0])
        self.assertEqual(sum(row[0] == '/usr/bin/systemd-run' for row in calls), 2)

    def test_mask_staging_lookup_change_retains_only_bounded_host_diagnostic(self):
        root = install(self, self.app.root)
        other = root / 'non-runtime-lookup'
        other.mkdir(mode=0o755)
        runner, calls = g.Commands(), []

        def prerequisite(*args, **kwargs):
            runner(sys.executable, '-c', 'raise AssertionError("must never launch")', timeout=10)

        def change_lookup(*args):
            before = other.stat()
            os.utime(other, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000))

        def project(before, after, unit, **kwargs):
            def mapped(rows):
                return tuple((('/etc/systemd/system' if row[0] == str(other) else
                               '/run/systemd/system' + row[0].removeprefix(str(root / 'system'))),
                              *row[1:]) for row in rows)
            return n.configuration_mismatch(mapped(before), mapped(after), unit, **kwargs)

        prep = SimpleNamespace(run=runner, _host_prerequisites=prerequisite, _host_desired=self.app.desired)
        with patch.object(self.app, 'preparation', return_value=prep), \
                patch.object(subprocess, 'Popen', side_effect=manager(subprocess.Popen, calls)), \
                patch.object(b, 'lookup_paths', return_value=(str(root / 'system'), str(other))), \
                patch.object(b, 'verify_labels', side_effect=change_lookup), \
                patch.object(b, 'configuration_mismatch', side_effect=project):
            self.assertEqual(self.prepare_cli('--bootstrap-source', '192.0.2.1/32', '--apply')[0], 2)

        self.assertFalse(any(row[0] == '/usr/bin/systemd-run' for row in calls))
        self.assertEqual(len(calls), 3)
        self.assertEqual(list((root / 'records').iterdir()), [])
        self.assertEqual(list((root / 'system').iterdir()), [])
        self.assertFalse(self.app.path(g.STATE + '/host-ready.json').exists())
        self.assertIsNone(runner.metadata_diagnostic)
        self.assertIsNone(runner.mask_staging_diagnostic)
        _, intent = self.app.read_config_record(g.MAINTENANCE_HOST_INTENT)
        path = g.STATE + '/prepare-maintenance-host-diagnostics.json'
        _, receipt = self.app.read_config_record(path)
        self.assertEqual(self.app.path(path).stat().st_mode & 0o777, 0o600)
        self.assertEqual(receipt['unit'], intent['native_units'][0])
        self.assertEqual(receipt['attempt'], intent['phase_prefixes'][0])
        self.assertFalse(receipt['failure']['launcher_handle_observed'])
        witness = receipt['failure']['cache_comparison']
        self.assertEqual(witness['stage'], 'cache-staging-comparison')
        self.assertEqual(witness['path_class'], 'lookup-directory')
        self.assertEqual(witness['row_index'], 1)
        self.assertEqual(witness['lookup_index'], 0)
        self.assertEqual(witness['changed_fields'], 32)
        self.assertEqual(witness['rows'], [2, 2])
        self.assertNotIn(str(root), json.dumps(receipt))
        self.assertNotIn('must never launch', json.dumps(receipt))
        expected = {'source_sha': SOURCE, 'context_sha256': EXPECTED}
        projection = guest.maintenance_host_staging_projection
        current = guest.public_diagnostics(self.app.path(g.STATE), expected)['maintenance_host_staging']
        self.assertEqual(current['cache_comparison'], witness)
        self.assertEqual(current['status'], 'current')
        unavailable = {'availability': 'unavailable'}
        for field, mismatch in (('unit', receipt['attempt'] + '-00000000'), ('source_sha', '0' * 40),
                                ('context_sha256', '0' * 64), ('attempt', 'dev-pair-initialize-prepare-00000000')):
            self.assertEqual(projection({**receipt, field: mismatch}, intent, expected), unavailable)
        self.assertEqual(projection({key: val for key, val in receipt.items() if key != 'unit'}, intent, expected), unavailable)
        self.assertEqual(guest.native_failure_projection(receipt, expected, 'prepare'), unavailable)
        retry = {**intent, 'phase_prefixes': [*intent['phase_prefixes'], 'dev-pair-initialize-prepare-00000000']}
        self.assertEqual(projection(receipt, retry, expected)['status'], 'historical')
        receipt['failure']['launcher_handle_observed'] = True
        self.assertEqual(projection(receipt, intent, expected), unavailable)
        receipt['failure']['launcher_handle_observed'] = False
        receipt['failure']['cache_comparison']['stage'] = 'cache-final-comparison'
        self.assertEqual(projection(receipt, intent, expected), unavailable)

    def test_accepted_nonzero_wrapper_does_not_start_a_diagnostic_query(self):
        install(self, self.app.root)
        runner, calls = g.Commands(), []

        def prerequisite(*args, **kwargs):
            runner(sys.executable, '-c', 'raise SystemExit(3)', ok=(0, 3), timeout=10)
            raise g.Blocked('fixture stops after accepted wrapper')

        prep = SimpleNamespace(run=runner, _host_prerequisites=prerequisite, _host_desired=self.app.desired)
        with patch.object(self.app, 'preparation', return_value=prep), \
                patch.object(subprocess, 'Popen', side_effect=manager(subprocess.Popen, calls)):
            self.assertEqual(self.prepare_cli('--bootstrap-source', '192.0.2.1/32', '--apply')[0], 2)
        self.assertEqual(len(calls), 5)
        self.assertFalse(any('--property=StatusErrno' in call for call in calls))
        self.assertFalse(self.app.path(g.MAINTENANCE_HOST_DIAGNOSTIC).exists())

    def test_preflight_uses_signed_scope_before_any_oci_effect(self):
        self.prepare()
        # A newer signed release still uses the verified original host preparation.
        _, desired = self.app.read_config_record(g.STATE + '/desired.json')
        _, ready = self.app.read_config_record(g.STATE + '/host-ready.json')
        prior_context = '7' * 64
        prior_bootstrap = '8' * 64
        self.restore_host_readiness({**desired, 'gptbox_context_sha256': prior_context, 'bootstrap_sha256': prior_bootstrap},
                                    {**ready, 'source_sha': '7' * 40, 'context_sha256': prior_context,
                                     'bootstrap_sha256': prior_bootstrap})
        self.setup_release()
        status, result = self.verify('preflight')
        self.assertEqual(status, 0)
        self.assertEqual(result['boot_id'], BOOT)
        self.assertEqual(result['phase'], 'preflight')
        self.assertIn('runtime-preflight', self.app.calls)
        self.assertEqual(self.app.run.starts, 0)
        self.assertFalse(self.app.path(self.receipt_path()).exists())
        self.protocol.portable_index.assert_called_once()
        self.publisher.publication_evidence.assert_called_once()

    def test_prepared_assembly_maps_only_managed_storage_refusal_to_cli_block(self):
        import devbox

        self.prepare()
        mountinfo = self.app.path('/proc/self/mountinfo')
        mountinfo.parent.mkdir(parents=True)
        mountinfo.write_text('4 1 8:1 / / rw - ext4 /dev/fixture rw\n')
        archive = self.app.path('/var/lib/dev-pair/cache.tar')
        archive.write_bytes(b'owned fixture transport, must not be opened')
        argv = ['gptbox.py', 'assemble-prepared-maintenance', '--apply', '--context', '/candidate',
                '--expected-context-sha256', EXPECTED, '--distrobox-source', '/upstream', '--source-sha', SOURCE,
                '--rpm-cache', str(archive), '--expected-rpm-cache-manifest-sha256', MANIFEST]
        live_storage = g.Gptbox.maintenance_storage.__get__(self.app)

        def check_block(stage=None):
            with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as error:
                self.assertEqual(g.main(), 2)
            self.assertEqual(output.getvalue(), '')
            expected = 'gptbox operation blocked; no job/runtime admission; inspect protected evidence locally\n'
            if stage:
                expected += f'Maintenance assembly blocked at managed-storage/{stage} (rejected)\n'
            self.assertEqual(error.getvalue(), expected)

        with (patch.object(g, 'Gptbox', return_value=self.app), patch.object(sys, 'argv', argv),
              patch.object(self.app, 'maintenance_storage', live_storage),
              patch.object(self.app, '_assemble_locked') as construct):
            check_block('mount')
            floor = devbox.HOST_BYTE_RESERVE
            inodes = devbox.HOST_INODE_RESERVE
            space = devbox.managed_backing.ParentSpace
            cases = (
                (space('btrfs', floor - 1, None, 0, 16384), 'physical-byte-reserve'),
                (space('btrfs', floor, None, 2 * inodes * 16384 - 1, 16384), 'physical-btrfs-metadata-reserve'),
                (space('ext4', floor, inodes - 1), 'physical-inode-reserve'),
            )
            for observed, stage in cases:
                with self.subTest(stage=stage):
                    def rejected(_mountinfo, *, report_stage):
                        report_stage('physical-capacity')
                        observed.check(floor, inodes, devbox.db.Blocked, 'fixture private counters',
                                       report_refusal=report_stage)

                    with patch.object(devbox, 'managed_storage', side_effect=rejected) as measure:
                        check_block(stage)
                    measure.assert_called_once()

            def unknown_stage(_mountinfo, *, report_stage):
                report_stage('fixture-private-unlisted-stage')
                raise devbox.db.Blocked('fixture private counters')

            with patch.object(devbox, 'managed_storage', side_effect=unknown_stage):
                check_block()
            with patch.object(devbox, 'managed_storage', side_effect=RuntimeError('unexpected fixture failure')):
                with self.assertRaisesRegex(RuntimeError, 'unexpected fixture failure'):
                    g.main()
        construct.assert_not_called()
        self.assertFalse(self.app.path(self.app.target + '/rpm-cache.json').exists())
        self.assertFalse(self.app.path(self.app.target + '/attempt.json').exists())

    def test_prepared_readiness_preserves_commissioning_and_day0_storage_contracts(self):
        import commission_host as commission
        import devbox
        import owner_day0 as day

        self.prepare()
        mountinfo = self.app.path('/proc/self/mountinfo')
        mountinfo.parent.mkdir(parents=True)
        mountinfo.write_text('4 1 8:1 / / rw - ext4 /dev/fixture rw\n')
        live_storage = g.Gptbox.maintenance_storage.__get__(self.app)
        tls = self.app.path('/fixture-tls.pem')
        tls.write_bytes(b'local fixture')
        policy_data = b'protected fixture policy'
        policy = {'machine_id': 'fixture', 'site_config_sha256': EXPECTED, 'timers': [],
                  'platform_sha256': EXPECTED, 'checklist': {'tls_profile': '/fixture'}}
        index = {'components': {'maintenance-agent': {'context_sha256': EXPECTED}}}
        live = object.__new__(commission.Live)
        live.installer = SimpleNamespace(intake=SimpleNamespace(retained_index=lambda _: (None, index, None)))
        live.authority = lambda _policy: ({}, {})
        args = ['apply', '--source-sha', SOURCE, '--policy', '/fixture-policy', '--policy-sha256', g.sha(policy_data)]
        self.app.atomic(self.app.target + '/result.json', canonical({
            'kind': 'maintenance-gptbox-probe-candidate', 'source_sha': SOURCE, 'context_sha256': EXPECTED,
            'boundary_and_version_cycles': 2, 'runtime_container_removed': True, 'job_admission': False,
            'assembled_image_id': SEALED,
        }).decode())
        owner = day.DayZero(app=self.app)

        with (patch.object(g, 'Gptbox', return_value=self.app), patch.object(self.app, 'maintenance_storage', live_storage),
              patch.object(b, 'checked_file', return_value=tls), patch.object(day, 'BOOTSTRAP', str(self.app.state)),
              patch.object(day, 'local_file', side_effect=Path),
              patch.object(self.app, 'local_maintenance_completion') as complete):
            with self.subTest(caller='day0'):
                with self.assertRaisesRegex(devbox.db.Blocked, 'dedicated managed ext4 mount required'):
                    owner.maintenance_receipt(SOURCE, EXPECTED)
                complete.assert_not_called()
            with self.subTest(caller='commissioning'):
                with ExitStack() as controls:
                    for name, result in (('protected', None), ('verify_checkout', None), ('capture', policy_data),
                                         ('read_policy', policy), ('Live', live)):
                        controls.enter_context(patch.object(commission, name, return_value=result))
                    for name, result in (('inspect', {'boot_id': BOOT}), ('package', {}), ('require_first_site', None)):
                        controls.enter_context(patch.object(commission.Commission, name, return_value=result))
                    controls.enter_context(patch.object(commission, 'os', SimpleNamespace(
                        getuid=lambda: 0, geteuid=lambda: 0, umask=lambda _: None)))
                    controls.enter_context(patch.object(sys, 'path', list(sys.path)))
                    controls.enter_context(patch.object(b, 'Bootstrap', return_value=SimpleNamespace(run=self.app.run)))
                    later = controls.enter_context(patch.object(commission.Commission, 'require_inactive'))
                    output = controls.enter_context(redirect_stdout(io.StringIO()))
                    error = controls.enter_context(redirect_stderr(io.StringIO()))
                    self.assertEqual(commission.main(args), 2)
                later.assert_not_called()
                self.assertEqual(output.getvalue(), '')
                self.assertEqual(error.getvalue(),
                                 'Host commissioning blocked. required protected host or release observation failed\n')
            device = self.app.path(g.MAINTENANCE_STORE).stat().st_dev
            healthy = {'device': f'{os.major(device)}:{os.minor(device)}'}
            with patch.object(devbox, 'managed_storage', return_value=healthy) as storage:
                self.assertIsNone(live.configuration(policy, {}))
                self.assertEqual(owner.maintenance_receipt(SOURCE, EXPECTED), SEALED)
            self.assertEqual(storage.call_count, 2)
            self.assertTrue(all(call.kwargs == {'report_stage': None} for call in storage.call_args_list))
            complete.assert_called_once_with(EXPECTED, SOURCE, SEALED)

    def test_setup_preserves_conflicting_host_state_before_fetching_or_mutating(self):
        self.app.atomic(g.STATE + '/desired.json', '{"other":"protected"}\n')
        status, _ = self.prepare_cli('--bootstrap-source', '192.0.2.1/32', '--apply')
        self.assertEqual(status, 2)
        self.assertFalse(self.app.path(g.MAINTENANCE_HOST_INTENT).exists())
        self.assertEqual(self.app.text(g.STATE + '/desired.json'), '{"other":"protected"}\n')
        self.assertFalse(any(isinstance(row, tuple) and row[0] == 'host-prerequisites' for row in self.app.calls))

    def test_verify_runs_confined_two_cycle_probe_and_preserves_legacy_result(self):
        self.prepare()
        self.setup_release()
        self.import_witness()
        legacy = self.app.target + '/result.json'
        self.app.atomic(legacy, 'legacy unrelated local evidence\n')
        code, evidence = self.verify()
        self.assertEqual(code, 0)
        self.assertEqual(evidence, self.app.import_admission(self.platform, EXPECTED, SOURCE, SEALED, MANIFEST, BOOT, PRODUCER))
        self.assertEqual(self.app.run.starts, 2)
        self.assertEqual(self.app.run.cleanups, 1)
        self.assertFalse(self.app.run.containers)
        commands = [row[1] for row in self.app.calls if isinstance(row, tuple) and row[0] == 'entry']
        self.assertEqual([command[-1] for command in commands], ['probe', 'version'] * 2)
        self.assertTrue(all('--no-tty' in command and '/credentials' not in command for command in commands))
        self.assertEqual(self.app.text(legacy), 'legacy unrelated local evidence\n')
        self.assertTrue(all(not path.exists() for path in self.app.import_probe_leaves))
        self.assertEqual(self.app.admitted_maintenance_image(EXPECTED, SOURCE, SEALED, self.platform), '0.169.0')
        initial = self.app.path(self.receipt_path()).read_bytes()
        self.app.boot = REBOOT
        with self.assertRaisesRegex(g.Blocked, 'release or boot'):
            self.app.admitted_maintenance_image(EXPECTED, SOURCE, SEALED, self.platform)
        self.import_witness()
        code, current = self.verify()
        self.assertEqual(code, 0)
        self.assertEqual(current['boot_id'], REBOOT)
        self.assertEqual(current['platform_sha256'], evidence['platform_sha256'])
        self.assertEqual(self.app.path(self.receipt_path()).read_bytes(), initial)
        self.assertNotEqual(self.app.path(self.receipt_path(boot=REBOOT)).read_bytes(), initial)

    def test_historical_image_probe_boolean_cannot_replace_current_live_readback(self):
        self.prepare()
        self.setup_release()
        self.import_witness()
        self.assertEqual(json.loads(self.app.seal_files['inputs.json'])['files'][g.RUNTIME], HISTORICAL_RUNTIME)
        # The retained fixture image knows only the old boolean/UID/label response.
        original = self.app.execute

        def legacy_entry(*args, **kwargs):
            result = original(*args, **kwargs)
            if args[-1] == 'probe':
                self.assertEqual(set(json.loads(result)), {'boundary_probe', 'uid', 'selinux_label'})
                self.app.run.extra_interface = True
            return result

        with patch.object(self.app, 'execute', side_effect=legacy_entry):
            self.assertEqual(self.verify()[0], 2)
        self.assertEqual(self.app.run.starts, 2)
        self.assertFalse(self.app.path(self.receipt_path()).exists())
        self.assertFalse(self.app.run.containers)
        self.app.run.extra_interface = False
        self.assertEqual(self.verify()[0], 0)
        self.assertTrue(self.app.path(self.receipt_path()).is_file())

    def test_retained_image_with_null_capabilities_requires_zero_kernel_masks_for_import_and_job(self):
        self.prepare()
        self.setup_release()
        self.import_witness()
        self.app.run.capability_declarations = dict.fromkeys(('EffectiveCaps', 'BoundingCaps'))
        old_entry = self.app.execute
        for name in ('CapEff', 'CapBnd'):
            def change_next_start(*args, **kwargs):
                result = old_entry(*args, **kwargs)
                if args[-1] == 'probe':
                    self.app.run.capability_masks[name] = '0' * 15 + '1'
                return result

            with self.subTest(mask=name), patch.object(self.app, 'execute', side_effect=change_next_start):
                starts = self.app.run.starts
                self.assertEqual(self.verify()[0], 2)
                self.assertEqual(self.app.run.starts, starts + 2)
                self.assertFalse(self.app.path(self.receipt_path()).exists())
                self.assertFalse(self.app.run.containers)
                self.app.run.capability_masks[name] = '0' * 16
        self.assertEqual(self.verify()[0], 0)

        job, operation, request_sha = 'old-image', 'job-turn', '6' * 64
        mounts = {str(target): (str(self.app.root), False) for target in g.JOB_READONLY_MOUNTS}
        request = {'job': job, 'operation': operation, 'action': 'continue', 'role': 'maintenance',
                   'model': 'gpt-6.2-sol', 'effort': 'high', 'logical_session': 'retained-session'}
        self.app.job_response = {'schema': 2, 'request_sha256': request_sha, 'status': 'completed-turn', **request}
        for branch in ('workspaces', 'state', 'cache'):
            self.app.directory(f'/var/lib/dev-pair/maintenance/{branch}/{job}')
        self.app.target = g.ROOT + '/' + EXPECTED
        label = b'system_u:object_r:container_file_t:s0:c10,c20'

        def run():
            return self.app.run_job_locked(job, operation, request_sha, SEALED, EXPECTED, SOURCE, self.platform)

        with (patch.object(g, 'host_job_inputs', side_effect=lambda *_: (mounts.copy(), request)),
              patch.object(g.os, 'getxattr', return_value=label)):
            entries = len(self.app.calls)
            self.app.run.capability_masks['CapBnd'] = '0' * 15 + '1'
            with self.assertRaisesRegex(g.Blocked, 'capability mask is not zero'):
                run()
            self.assertFalse(any(call[0] == 'entry' for call in self.app.calls[entries:]))
            self.app.run.capability_masks['CapBnd'] = '0' * 16
            self.assertEqual(run()['turn'], self.app.job_response)
        self.assertFalse(self.app.run.containers)

    def test_two_platforms_can_reuse_exact_image_and_preserve_rollback(self):
        self.prepare()
        installs = []
        for run, kind in ((123, 'dev-pair-platform-release'), (124, 'dev-pair-platform-agent-refresh')):
            self.setup_release(run, kind)
            self.import_witness()
            self.assertEqual(self.verify()[0], 0)
            path = self.app.path(self.receipt_path())
            installs.append((self.platform, path, path.read_bytes()))
        self.assertNotEqual(installs[0][1], installs[1][1])
        for platform, path, exact in reversed(installs):
            self.assertEqual(self.app.admitted_maintenance_image(EXPECTED, SOURCE, SEALED, platform), '0.169.0')
            self.assertEqual(path.read_bytes(), exact)
        with self.assertRaisesRegex(g.Blocked, 'selected release or boot'):
            self.app.admitted_maintenance_image(EXPECTED, SOURCE, SEALED, '9' * 64)
        with self.assertRaisesRegex(g.Blocked, 'result.json'):
            self.app.admitted_maintenance_image(EXPECTED, SOURCE, SEALED)

    def test_wrong_import_and_rootless_store_are_rejected_before_runtime(self):
        self.prepare()
        self.setup_release()
        self.import_witness(boot_id=REBOOT)
        with self.assertRaisesRegex(g.Blocked, 'receipt differs'):
            self.app.verify_installed_maintenance('verify', self.platform, EXPECTED, SOURCE, SEALED, MANIFEST)
        self.import_witness()
        self.app.store['host']['security']['rootless'] = False
        with self.assertRaisesRegex(g.Blocked, 'rootless store'):
            self.app.verify_installed_maintenance('verify', self.platform, EXPECTED, SOURCE, SEALED, MANIFEST)
        self.assertFalse(self.app.run.containers)
        self.assertFalse(self.app.path(self.receipt_path()).exists())

    def test_tampered_transport_is_rejected_before_engine(self):
        self.prepare()
        self.setup_release()
        proof = self.app.path(self.release + '/maintenance/part.json')
        raw = proof.read_text()
        self.app.atomic(self.release + '/maintenance/part.json', raw.replace(PRODUCER, '9' * 64), expected=raw)
        with self.assertRaisesRegex(g.Blocked, 'transport'):
            self.app.verify_installed_maintenance('preflight', self.platform, EXPECTED, SOURCE, SEALED, MANIFEST)
        self.assertEqual(self.app.run.starts, 0)
        self.assertFalse(self.publisher.publication_evidence.called)

    def test_failed_seal_or_cleanup_creates_no_import_admission(self):
        self.prepare()
        self.setup_release()
        self.import_witness()
        original = self.app.seal_files['sealed.json']
        self.app.seal_files['sealed.json'] = original.replace('"uid": 1000', '"uid": 0')
        receipt = self.app.path(self.receipt_path())
        with self.assertRaisesRegex(g.Blocked, 'Distrobox seal differs'):
            self.app.verify_installed_maintenance('verify', self.platform, EXPECTED, SOURCE, SEALED, MANIFEST)
        self.assertFalse(receipt.exists())
        self.assertFalse(self.app.run.containers)
        self.app.seal_files['sealed.json'] = original
        self.app.run.fail = lambda args: 'rm' in args and args[-1] == RUNTIME
        with self.assertRaisesRegex(g.Blocked, 'injected engine boundary failure'):
            self.app.verify_installed_maintenance('verify', self.platform, EXPECTED, SOURCE, SEALED, MANIFEST)
        self.assertFalse(receipt.exists())
        self.assertIn(RUNTIME, self.app.run.containers)

    def test_existing_incompatible_admission_remains_unchanged(self):
        self.prepare()
        self.setup_release()
        self.import_witness()
        path = self.receipt_path()
        conflicting = self.app.import_admission('a' * 64, EXPECTED, SOURCE, SEALED, MANIFEST, BOOT, PRODUCER)
        self.app.atomic(path, g.image_inputs_bytes(conflicting).decode())
        with self.assertRaisesRegex(g.Blocked, 'conflicting imported maintenance'):
            self.app.verify_installed_maintenance('verify', self.platform, EXPECTED, SOURCE, SEALED, MANIFEST)
        self.assertEqual(self.app.path(path).read_bytes(), g.image_inputs_bytes(conflicting))
        self.assertEqual(self.app.run.starts, 0)


if __name__ == '__main__':
    unittest.main()

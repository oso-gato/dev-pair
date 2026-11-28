"""Synthetic engine/command tests only: no Fedora, Podman or Distrobox runtime acceptance."""
import copy
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import hashlib
import importlib.util
from io import StringIO
import subprocess
import json
import os
from pathlib import Path
import shlex
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import gptbox as g
import gptbox_runtime as runtime

REAL_COPY_WORKSPACE = g.fedora_oci.copy_workspace
REAL_RECOVER_WORKSPACES = g.fedora_oci.recover_workspaces
EXPECTED = 'a' * 64
SOURCE = '1' * 40
BASE = 'b' * 64
STAGE = 'c' * 64
SEALED = 'd' * 64
RUNTIME = 'e' * 64
RUNTIME_PID = 43521

class Engine:
    def __init__(self):
        self.calls = []
        self.containers = {}
        self.fail = None
        self.bad_attestation = False
        self.active = False
        self.starts = 0
        self.stale_logs = False
        self.extra_interface = False
        self.capability_declarations = {'EffectiveCaps': [], 'BoundingCaps': []}
        self.capability_masks = {'CapEff': '0' * 16, 'CapBnd': '0' * 16}
        self.app = None
        self.images={}

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if self.fail and self.fail(args):
            raise g.Blocked('injected engine boundary failure')
        if args[:2] == ('/usr/bin/id', '-u') or args[:2] == ('/usr/bin/id', '-g'):
            return '1001\n'
        if args[:2] == ('/usr/bin/systemctl', 'show'):
            return 'User=dp-maint\nDescription=dev-pair-owned-dev-pair-gptbox-' + EXPECTED + '.service\nActiveState=' + ('active' if self.active else 'inactive') + '\n'
        if args[:2] == ('/usr/bin/systemctl', 'stop'):
            self.active = False
        if not args or args[0] != '/usr/bin/systemd-run':
            return ''
        position = next(index for index, value in enumerate(args) if value.endswith('/bin/podman') and '=' not in value)
        command = args[position + 1:]
        if not command:
            return ''
        if command == ('unshare', '/usr/bin/cat', '/proc/self/uid_map', '/proc/self/gid_map'):
            return '         0       1001          1\n         1    1000000      65536\n' * 2
        if 'distrobox-enter' in ' '.join(args[:position]):
            return ''
        if command[:2] == ('image', 'inspect'):
            if command[-1] in self.images:return json.dumps([self.images[command[-1]]])
            return json.dumps([{'Id': SEALED, 'Labels': {'dev-pair.context': EXPECTED, 'dev-pair.distrobox': g.DBX_SHA, 'org.opencontainers.image.revision': SOURCE}}])
        if command[0] == 'pull':
            return ''
        if command[0] == 'build':
            self.build = Path(command[-1])
            import re
            line=next(v for v in (self.build/'Containerfile').read_text().splitlines() if v.startswith('LABEL '))
            labels=dict(v.split('=',1) for v in line[6:].split())
            self.images[BASE]={'Id':BASE,'Labels':labels,'Architecture':'amd64','Os':'linux'}
            return BASE
        if command[0] == 'commit':
            self.images['sha256:' + SEALED] = {**self.images[BASE], 'Id': SEALED}
            return SEALED
        if command[0] == 'create':
            runtime = '--read-only' in command
            identity = RUNTIME if runtime else STAGE
            name = next(value.split('=', 1)[1] for value in command if value.startswith('--name='))
            config = {'User': '1000:1000' if runtime else '',
                      'Timeout': int(next(value[10:] for value in command if value.startswith('--timeout='))),
                      'Labels': {'manager': 'distrobox', 'distrobox.unshare_groups': '0', 'dev-pair.context': EXPECTED}}
            host = {'Privileged': False, 'ReadonlyRootfs': runtime, 'CapAdd': [] if runtime else ['CAP_SYS_ADMIN'],
                    'CapDrop': ['ALL'] if runtime else [], 'SecurityOpt': ['no-new-privileges'],
                    'PidMode': 'private', 'IpcMode': 'private', 'UTSMode': 'private',
                    'NetworkMode': 'none' if '--network=none' in command else 'slirp4netns',
                    'UsernsMode': 'private', 'RestartPolicy': {'Name': 'no', 'MaximumRetryCount': 0},
                    'Tmpfs': (dict.fromkeys(('/run', '/tmp'), 'rw,nosuid,nodev,noexec,U,mode=0700,size=16m')
                              if runtime else {'/run': 'rw,nosuid,nodev,mode=0755', '/tmp': 'rw,nosuid,nodev,mode=1777'}),
                    'IDMappings': {'UidMap': ['1000:1001:1'], 'GidMap': ['1000:1001:1']},
                    'Memory': 2147483648, 'PidsLimit': 256 if runtime else 512, 'NanoCpus': 1000000000}
            self.containers[identity] = {'Id': identity, 'Name': name, 'Image': SEALED if runtime else BASE,
                'Config': config, 'HostConfig': host, 'State': {'Status': 'created', 'Running': False, 'ExitCode': 0},
                **self.capability_declarations,
                'ProcessLabel': 'system_u:system_r:' + ('container_t' if runtime else 'container_engine_t') + ':s0:c10,c20',
                'MountLabel': 'system_u:object_r:container_file_t:s0:c10,c20',
                'Mounts': [{'Type': 'bind', 'Destination': target, 'Source': source, 'RW': rw}
                           for target, (source, rw) in (self.app.mounts.items() if runtime else [])]}
            if runtime:
                self.saved_runtime = copy.deepcopy(self.containers[identity])
            else:
                self.saved_stage = copy.deepcopy(self.containers[identity])
            return identity
        if command[0] == 'inspect':
            identity = command[-1]
            found = self.containers.get(identity)
            if found is None:
                found = next((value for value in self.containers.values() if value['Name'] == identity), None)
            return json.dumps([found] if found else [])
        if command[:2] == ('container', 'exists'):
            identity = command[-1]
            present = identity in self.containers or any(item['Name'] == identity for item in self.containers.values())
            if (0 if present else 1) not in kwargs.get('ok', (0,)):
                raise g.Blocked('synthetic container existence status rejected')
            return ''
        if command[0] == 'start':
            identity = command[-1]
            if '--attach' in command:
                self.containers[identity]['State'].update(Status='exited', Running=False)
                record = {'kind': 'genuine-distrobox-assembled', 'source_sha': SOURCE, 'uid': 1000, 'gid': 1000,
                          'inputs_sha256': hashlib.sha256((self.build / 'inputs.json').read_bytes()).hexdigest(),
                          'packages_sha256': '1' * 64}
                if self.bad_attestation:
                    record['inputs_sha256'] = '0' * 64
                return 'Synthetic fixture upstream progress\n' + json.dumps(record)
            self.starts += 1
            self.resolve_tmpfs_owners(self.containers[identity])
            self.containers[identity]['State'].update(Status='running', Running=True, Pid=RUNTIME_PID,
                                                      StartedAt=f'2026-11-15T00:00:{self.starts:02d}.123456789Z')
            self.project_runtime_proc()
        if command[0] == 'logs':
            return '' if self.stale_logs and any(value.startswith('--since=') for value in command) else 'container_setup_done\n'
        if command[0] == 'stop':
            self.containers[command[-1]]['State'].update(Status='exited', Running=False)
        if command[0] == 'rm':
            self.containers.pop(command[-1], None)
        return ''

    @staticmethod
    def resolve_tmpfs_owners(row):
        row['HostConfig']['Tmpfs'] = {path: value.replace(',U,', ',uid=1000,gid=1000,')
                                      for path, value in row['HostConfig']['Tmpfs'].items()}

    def project_runtime_proc(self):
        proc = self.app.path(f'/proc/{RUNTIME_PID}')
        host = self.app.path('/proc/self')
        for directory in (proc / 'ns', host / 'ns', proc / 'root/etc', proc / 'net',
                          proc / 'root/run', proc / 'root/tmp'):
            directory.mkdir(parents=True, exist_ok=True)
        for leaf in ('run', 'tmp'):
            (proc / 'root' / leaf).chmod(0o700)
        for kind in ('net', 'mnt'):
            for path, inode in ((host / 'ns' / kind, 41), (proc / 'ns' / kind, 42)):
                path.unlink(missing_ok=True)
                path.symlink_to(f'{kind}:[{inode}]')
        (proc / 'status').write_text(f'Uid:\t{" ".join([self.app.uid] * 4)}\nGid:\t{" ".join([self.app.gid] * 4)}\n' +
                                     ''.join(f'{name}:\t{mask}\n' for name, mask in self.capability_masks.items()))
        (proc / 'mountinfo').write_text('1 0 0:1 / / ro,relatime - vfs vfs rw\n'
                                        '2 1 0:2 / /run rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n'
                                        '3 1 0:3 / /tmp rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n')
        network = 'Inter-| Receive | Transmit\n face | bytes   | bytes\n    lo: 0 0\n'
        if self.extra_interface:
            network += '  eth0: 0 0\n'
        (proc / 'net/dev').write_text(network)

    def project_scratch_readback(self, proc, uid, gid):
        assert (uid, gid) == (int(self.app.uid), int(self.app.gid))
        space = SimpleNamespace(f_frsize=4096, f_blocks=4096)
        with patch.object(runtime.os, 'statvfs', return_value=space):
            runtime.verify_runtime_scratch(proc, os.getuid(), os.getgid())

class Fixture(g.Gptbox):
    def preflight(self):
        return {'fixture': 'not Fedora evidence'}

    def inputs(self, context, expected, upstream, revision):
        # No production CLI fixture bypass exists. Tests inject the external provenance boundary.
        return {'codex':{'sha256':hashlib.sha256(Path(context,'codex').read_bytes()).hexdigest()}}, {'distrobox-init': b'upstream fixture NOT DISTROBOX\n', 'distrobox-enter': b'entry fixture NOT DISTROBOX\n'}

    def directory(self, name, mode=0o700, owner=None):
        return super().directory(name, mode, owner=None)

    def execute(self, *args, timeout=120, ok=(0,)):
        if any(value.endswith('/distrobox-enter') for value in args[:5]):
            self.entry_calls.append(args)
            self.assert_ready_identity = args[args.index('--name') + 1]
            return '{"boundary_probe":"passed"}\n' if args[-1] == 'probe' else 'codex-cli 0.169.0\n'
        return super().execute(*args, timeout=timeout, ok=ok)

class GptboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.engine = Engine()
        self.app = Fixture(self.root, self.engine)
        self.app.entry_calls = []
        self.engine.app = self.app
        self.enterContext(patch.object(g, 'verify_runtime_scratch', side_effect=self.engine.project_scratch_readback))
        self.app.directory('/var/lib/dev-pair', mode=0o755)
        path = self.app.path(g.STATE + '/prepared')
        path.parent.mkdir(parents=True)
        path.parent.chmod(0o700)
        self.app.atomic(g.STATE + '/prepared', 'fixture prepared state, not host evidence')
        # Completion is installed after the known synthetic Codex/proof inputs below.
        self.context = self.root / 'input'
        self.context.mkdir()
        import fedora_input_fixture
        fedora_input_fixture.install(self)
        (self.context / 'codex').write_bytes(b'fixture NOT CODEX')
        import fedora_input_fixture
        legacy={'kind':'host-maintenance-gptbox-oci-candidate','source_sha':SOURCE,'context_sha256':EXPECTED,'image_id':'f'*64,
            'base_image':g.FEDORA,'codex_sha256':hashlib.sha256((self.context/'codex').read_bytes()).hexdigest(),
            'local_tag':'localhost/dev-pair/maintenance-gptbox:'+EXPECTED,'runtime_user':'dp-maint','storage_driver':'vfs',
            'launch':'blocked: stock Distrobox 1.8.2.5 adds privileged, label=disable and host mounts','distrobox_assembled':False,'runtime_validated':False,
            'fedora_base':fedora_input_fixture.synthetic_import(lambda *a,**k:None,Path('/synthetic'))}
        self.app.atomic(g.STATE+'/gptbox-image.json',json.dumps(legacy)+'\n')
        self.engine.images['f'*64]={'Id':'f'*64,'Architecture':'amd64','Os':'linux','Labels':{'dev-pair.context':EXPECTED,'org.opencontainers.image.revision':SOURCE,'dev-pair.role':'maintenance','dev-pair.standards':g.candidate.STANDARDS,'dev-pair.codex.version':'0.169.0'}}
        self.disk = patch.object(g.shutil, 'disk_usage', return_value=SimpleNamespace(free=16 * 1024 ** 3))
        self.disk.start()
        self.addCleanup(self.disk.stop)

    def assemble(self, retry=False):
        return self.app.assemble(self.context, EXPECTED, '/unused', SOURCE, apply=True, retry=retry)

    def test_offline_assembly_stages_before_start_without_host_binds(self):
        self.app.target = g.ROOT + '/' + EXPECTED
        self.app.directory(self.app.target, mode=0o755)
        self.app.scripts = self.app.inputs(self.context, EXPECTED, '/unused', SOURCE)[1]
        self.app.setup_executor()
        self.app.rpm_cache = (self.root / 'cache.tar', '3' * 64)
        self.engine.build = self.root
        self.engine.images[BASE] = {'Id': BASE}
        inputs = {'context_sha256': EXPECTED}
        (self.root / 'inputs.json').write_bytes(g.image_inputs_bytes(inputs))
        stage = self.app.create_assembly_stage('dp-gptbox-a-' + EXPECTED[:16] + '-1', EXPECTED, BASE)
        self.assertEqual(self.engine.saved_stage['Mounts'], [])
        self.assertEqual(self.engine.saved_stage['HostConfig']['NetworkMode'], 'none')
        create = next(args for args, _ in self.engine.calls if 'create' in args)
        self.assertIn(g.FINAL_HOOK + '-offline-cache', create)

        def transfer(identity, context):
            self.assertEqual((identity, context), (stage, EXPECTED))
            self.assertEqual(self.engine.containers[identity]['State']['Status'], 'created')
            self.assertFalse(any('start' in args for args, _ in self.engine.calls if '--attach' in args))

        with (patch.object(self.app, 'stage_assembly_cache', side_effect=transfer) as copy,
              patch.object(self.app, 'verify_maintenance_cache_history') as audit):
            self.assertEqual(self.app.seal_assembly_stage(stage, BASE, SOURCE, inputs)[0], SEALED)
        copy.assert_called_once_with(stage, EXPECTED)
        audit.assert_called_once_with(SEALED, EXPECTED)

    def test_exhausted_cleanup_only_reclaims_recorded_image_work(self):
        self.app.target=g.ROOT+'/'+EXPECTED
        self.app.directory(self.app.target,mode=0o755)
        self.app.record('attempt',{'source_sha':SOURCE,'context_sha256':EXPECTED,'distrobox_sha':g.DBX_SHA,'count':2})
        work=self.app.path('/var/lib/dev-pair/artifacts/gptbox-adapter/'+EXPECTED+'/image-work')
        work.mkdir(parents=True);work.chmod(0o755)
        for verification in (False,True):
            with self.assertRaises(RuntimeError):
                with REAL_COPY_WORKSPACE(work,reconcile=lambda:(_ for _ in ()).throw(RuntimeError()),verification=verification) as leaf:
                    (leaf/'residue').write_text('interrupted own work')
        original=self.app.run
        def run(*args,**kwargs):
            if args[:2]==('/usr/bin/id','-u'):return str(os.getuid())+'\n'
            return original(*args,**kwargs)
        self.app.run=run
        with patch.object(g.fedora_oci,'copy_workspace',REAL_COPY_WORKSPACE), \
             patch.object(g.fedora_oci,'recover_workspaces',REAL_RECOVER_WORKSPACES):
            with self.assertRaisesRegex(g.Blocked,'build budget exhausted'):self.assemble(retry=True)
        self.assertEqual(list(work.iterdir()),[])
        self.assertFalse(any('build' in args for args,kw in self.engine.calls))
        self.assertEqual(json.loads(self.app.text(self.app.target+'/cleanup-only.json'))['phase'],'complete')

    def test_real_command_path_assembles_seals_probes_restarts_cleans_and_never_admits_jobs(self):
        result = self.assemble()
        recipe = (self.engine.build / 'Containerfile').read_text()
        shell = next(line[4:] for line in recipe.splitlines() if line.startswith('RUN '))
        subprocess.run(['/bin/sh', '-n'], input=shell, text=True, check=True, capture_output=True)
        self.assertEqual(shlex.split(shell)[:7], ['/bin/sh', '-ec', g.candidate.OCI_TIMEOUT,
                                                  'maintenance-build', '540s', '/bin/sh', '-ec'])
        self.assertIn('glibc-all-langpacks', shell)
        self.assertIn('dnf-plugins-core', shell)
        self.assertIn('test -d /usr/share/i18n/charmaps', shell)
        self.assertIn('localpkg_gpgcheck=1', shell)
        self.assertIn('rpms.txt', shell)
        self.assertEqual(result['boundary_and_version_cycles'], 2)
        self.assertFalse(result['job_admission'])
        self.assertTrue(result['runtime_container_removed'])
        self.assertEqual(len(self.app.entry_calls), 4)
        self.assertFalse(self.engine.containers)
        self.assertEqual(self.app.assert_ready_identity, RUNTIME)
        command_lists = [call[0] for call in self.engine.calls]
        for call in command_lists:
            if call[0] == '/usr/bin/systemd-run' and any(operation in call for operation in ('load','save','build')):
                temp = [value for value in call if value.startswith('TMPDIR=')]
                self.assertEqual(len(temp),1)
                self.assertIn('/image-work/image-copy',temp[0])
                self.assertGreater(call.index(temp[0]),call.index('-i'))
        wrapper = Path(self.app.wrapper).read_text()
        self.assertIn(str(g.fedora_oci.SAVE_FILE_LIMIT),wrapper)
        creates = [call for call in command_lists if 'create' in call]
        self.assertEqual(len(creates), 2)
        self.assertTrue(any('--network=slirp4netns:allow_host_loopback=false' in call for call in creates))
        self.assertTrue(any('--userns=keep-id:uid=1000,gid=1000' in call for call in creates))
        self.assertTrue({'--network=none', '--no-hosts', '--no-hostname', '--read-only'} <= set(creates[1]))
        self.assertFalse(any(value.startswith('--dns') for value in creates[1]))
        self.assertTrue(all('--privileged' not in call and '--security-opt=label=disable' not in call for call in creates))
        self.assertIn(g.FINAL_HOOK, creates[0])
        self.assertIn(g.FROZEN_HOOK, creates[1])
        for args, kwargs in self.engine.calls:
            if args[0] == '/usr/bin/systemd-run':
                runtime = next(value for value in args if value.startswith('--property=RuntimeMaxSec='))
                maximum = int(runtime.rsplit('=', 1)[1])
                self.assertGreater(kwargs['timeout'], maximum + 10)
                self.assertIn('--unit=dev-pair-gptbox-' + EXPECTED + '.service', args)
                self.assertIn('DBX_CONTAINER_MANAGER=podman', args)
        prior_builds = len([call for call in command_lists if 'build' in call])
        self.assertTrue(self.assemble()['reused_completed_evidence'])
        self.assertEqual(len([call for call, _ in self.engine.calls if 'build' in call]), prior_builds)

    def test_prepared_host_cli_lane_builds_and_executes_both_probes_without_core_setup(self):
        from contextlib import nullcontext

        self.app.path(g.STATE + '/gptbox-image.json').unlink()
        desired = self.app.text(g.STATE + '/prepared')
        self.app.atomic(g.STATE + '/desired.json', desired)
        self.app.atomic(g.STATE + '/packages.txt', 'fixture package readback\n')
        ready = {'schema': 1, 'kind': 'host-prerequisites', 'source_sha': SOURCE, 'context_sha256': EXPECTED,
                 'standards_sha': g.candidate.STANDARDS, 'bootstrap_sha256': g.sha((Path(g.__file__).with_name('bootstrap.py')).read_bytes()),
                 'desired_sha256': g.sha(desired.encode()), 'packages_sha256': g.sha(b'fixture package readback\n')}
        self.app.atomic(g.STATE + '/host-ready.json', json.dumps(ready) + '\n')
        argv = ['gptbox.py', 'assemble-prepared-maintenance', '--apply', '--context', str(self.context),
                '--expected-context-sha256', EXPECTED, '--distrobox-source', '/unused', '--source-sha', SOURCE]
        from contextlib import redirect_stdout
        from io import StringIO
        output = StringIO()
        with (patch.object(g, 'Gptbox', return_value=self.app),
              patch.object(self.app, 'maintenance_host_readiness', return_value=ready),
              patch.object(self.app.run, 'phase', return_value=nullcontext(), create=True),
              patch.object(sys, 'argv', argv), redirect_stdout(output)):
            self.assertEqual(g.main(), 0)
        observed = json.loads(output.getvalue())
        self.assertEqual(observed['boundary_and_version_cycles'], 2)
        self.assertTrue(observed['runtime_container_removed'])
        self.assertFalse(observed['job_admission'])
        self.assertEqual([args[-1] for args in self.app.entry_calls], ['probe', 'version', 'probe', 'version'])
        self.assertFalse(any('chpasswd' in args[0] for args, _ in self.engine.calls))

    def test_prepared_host_cli_rejects_permissive_preparation_marker(self):
        from contextlib import nullcontext, redirect_stderr
        from io import StringIO

        self.app.atomic(g.STATE + '/desired.json', '{}\n')
        marker = self.app.path(g.STATE + '/prepared')
        original = marker.read_bytes()
        marker.chmod(0o644)
        with self.assertRaisesRegex(g.Blocked, 'permissions conflict'):
            self.app.maintenance_host_readiness(EXPECTED)
        argv = ['gptbox.py', 'assemble-prepared-maintenance', '--apply', '--context', str(self.context),
                '--expected-context-sha256', EXPECTED, '--distrobox-source', '/unused', '--source-sha', SOURCE]
        with (patch.object(g, 'Gptbox', return_value=self.app),
              patch.object(self.app.run, 'phase', return_value=nullcontext(), create=True),
              patch.object(sys, 'argv', argv), redirect_stderr(StringIO())):
            self.assertEqual(g.main(), 2)
        self.assertEqual(marker.read_bytes(), original)
        self.assertFalse(self.engine.calls)
        self.assertFalse(self.app.entry_calls)

    def test_combined_initialize_retry_reconciles_native_inventory_and_completes_receipt(self):
        from contextlib import nullcontext

        self.app.path(g.STATE + '/gptbox-image.json').unlink()
        desired = self.app.text(g.STATE + '/prepared')
        self.app.atomic(g.STATE + '/desired.json', desired)
        self.app.atomic(g.STATE + '/packages.txt', 'fixture package readback\n')
        ready = {'schema': 1, 'kind': 'host-prerequisites', 'source_sha': SOURCE, 'context_sha256': EXPECTED,
                 'standards_sha': g.candidate.STANDARDS, 'bootstrap_sha256': g.sha((Path(g.__file__).with_name('bootstrap.py')).read_bytes()),
                 'desired_sha256': g.sha(desired.encode()), 'packages_sha256': g.sha(b'fixture package readback\n')}
        self.app.atomic(g.STATE + '/host-ready.json', json.dumps(ready) + '\n')
        self.app.atomic(g.STATE + '/operator-password-set', 'password configured; value remains external\n')
        access = ['192.0.2.44/32']
        target = {'source_sha': SOURCE, 'context_sha256': EXPECTED, 'distrobox_sha': g.DBX_SHA,
                  'bootstrap_sources': access}
        unit = 'dev-pair-initialize-adapter-1234abcd-5678efab'
        stale = {'schema': 2, 'target': target, 'phase': 'maintenance-gptbox', 'prepare': 'complete',
                 'maintenance_gptbox': 'blocked', 'native_units': [unit]}
        self.app.atomic(g.STATE + '/initialize.json', json.dumps(stale) + '\n')
        self.app.run.metadata_diagnostic = None
        preparation = SimpleNamespace(run=self.app.run, _host_prerequisites=lambda *args, **kwargs: ready)
        argv = ['gptbox.py', 'initialize', '--apply', '--retry', '--context', str(self.context),
                '--expected-context-sha256', EXPECTED, '--distrobox-source', '/unused', '--source-sha', SOURCE,
                '--bootstrap-source', access[0]]
        from contextlib import redirect_stdout
        from io import StringIO
        output = StringIO()
        with (patch.object(g, 'Gptbox', return_value=self.app), patch.object(g, 'github_keys', return_value='fixture'),
              patch.object(self.app, 'preparation', return_value=preparation),
              patch.object(self.app, 'protected', side_effect=lambda path: Path(path)),
              patch.object(self.app, 'check_gptbox_inputs', return_value=(None, None, {'source_sha': SOURCE})),
              patch.object(self.app.run, 'phase', return_value=nullcontext(), create=True),
              patch.object(self.app.run, 'reconcile_native', create=True) as reconcile,
              patch.object(sys, 'argv', argv), redirect_stdout(output)):
            self.assertEqual(g.main(), 0)
        observed = json.loads(output.getvalue())
        self.assertEqual(observed['phase'], 'complete')
        self.assertEqual(observed['result']['boundary_and_version_cycles'], 2)
        self.assertEqual(observed['native_units'], [unit])
        self.assertEqual(reconcile.call_args_list[0].args[0], ('--unit=' + unit, '--description=dev-pair-owned-' + unit))
        self.assertEqual(json.loads(self.app.text(g.STATE + '/initialize.json')), observed)
        self.assertEqual(len(self.app.entry_calls), 4)
        self.assertFalse(any('chpasswd' in args[0] for args, _ in self.engine.calls))

    def test_pre_change_local_completion_binds_the_actual_sealed_output(self):
        result = self.assemble()
        resources = self.app.target + '/resources.json'
        prepared = g.STATE + '/gptbox-image.json'
        with patch.object(self.app, 'maintenance_gateway'):
            # Standalone assemble retained the original minimal preparation.
            self.assertEqual(self.app.admitted_maintenance_image(EXPECTED, SOURCE, SEALED), '0.169.0')
            # Normal initialize publishes this same full candidate as preparation.
            self.app.atomic(prepared, self.app.text(self.app.target + '/candidate-image.json'),
                            expected=self.app.text(prepared))
            self.assertEqual(self.app.admitted_maintenance_image(EXPECTED, SOURCE, SEALED), '0.169.0')
            # A different image can carry the same labels and copy result fields.
            # It cannot replace the sealed ID recorded by the actual attempt.
            other = '0' * 64
            self.engine.images['sha256:' + other] = {**self.engine.images['sha256:' + SEALED], 'Id': other}
            self.app.record('result', {**result, 'assembled_image_id': other})
            with self.assertRaisesRegex(g.Blocked, 'assembly resources differ'):
                self.app.admitted_maintenance_image(EXPECTED, SOURCE, other)
            self.app.record('result', result)
            self.app.path(resources).unlink()
            with self.assertRaisesRegex(g.Blocked, 'resources.json'):
                self.app.admitted_maintenance_image(EXPECTED, SOURCE, SEALED)

    def test_bad_finalizer_never_commits_or_records_success_and_explicit_retry_is_bounded(self):
        self.engine.bad_attestation = True
        with self.assertRaises(g.Blocked):
            self.assemble()
        self.assertFalse(any('commit' in call for call, _ in self.engine.calls))
        self.assertFalse(self.app.path(self.app.target + '/result.json').exists())
        with self.assertRaises(g.Blocked):
            self.assemble()
        self.engine.bad_attestation = False
        self.assertFalse(self.assemble(retry=True)['job_admission'])
        self.assertEqual(json.loads(self.app.text(self.app.target + '/attempt.json'))['count'], 2)

    def test_storage_stage_is_after_exact_removal_and_never_after_failure(self):
        observed=[]
        original=self.app.observe_storage
        def observe(*args):
            self.assertFalse(self.engine.containers)
            observed.append(args)
            return original(*args)
        with patch.object(self.app,'observe_storage',side_effect=observe):
            self.assemble()
        self.assertEqual(observed,[('assembled-postcleanup',SOURCE,EXPECTED,'f'*64,SEALED)])
        value=json.loads(self.app.text(self.app.target+'/storage-assembled-postcleanup.json'))
        self.assertTrue(value['cleanup_verified']);self.assertEqual(value['reason'],'bounded-runner-unavailable')
        self.app.path(self.app.target+'/result.json').unlink()
        self.engine.bad_attestation=True
        with patch.object(self.app,'observe_storage',side_effect=AssertionError('observation after failed assembly')):
            with self.assertRaisesRegex(g.Blocked,'attestation'):self.assemble(retry=True)

    def test_storage_stage_does_not_run_after_failed_owned_cleanup(self):
        self.engine.fail=lambda args:'rm' in args
        with patch.object(self.app,'observe_storage',side_effect=AssertionError('postcleanup stage invented')):
            with self.assertRaisesRegex(g.Blocked,'injected engine boundary failure'):self.assemble()
        self.assertFalse(self.app.path(self.app.target+'/storage-assembled-postcleanup.json').exists())

    def test_runtime_security_mutations_fail_before_any_entry(self):
        self.assemble()
        # Field names follow Podman's InspectContainerHostConfig/InspectIDMappings
        # at a6a942f2ae0fc8ea001af86c2fd6322299c5a66c, not a Docker-only schema.
        original = copy.deepcopy(self.engine.saved_runtime)
        original['State'].update(Status='running', Running=True)
        before = len(self.app.entry_calls)
        mutations = [
            lambda row: row['HostConfig'].update(ReadonlyRootfs=False),
            lambda row: row['Config'].update(User='0'),
            lambda row: row['HostConfig'].update(Privileged=True),
            lambda row: row['HostConfig'].update(PidMode='host'),
            lambda row: row['HostConfig'].update(IpcMode='host'),
            lambda row: row['HostConfig'].update(UsernsMode='host'),
            lambda row: row['HostConfig'].update(NetworkMode='bridge'),
            lambda row: row['HostConfig'].update(Dns=['192.0.2.1']),
            lambda row: row['HostConfig'].update(DnsOptions=['unknown.option']),
            lambda row: row['HostConfig'].update(DnsSearch=['example.invalid']),
            lambda row: row.update(ResolvConfPath='/unexpected/resolv.conf'),
            lambda row: row['HostConfig'].update(Memory=0),
            lambda row: row['HostConfig'].update(PidsLimit=-1),
            lambda row: row['HostConfig'].update(NanoCpus=0),
            lambda row: row['Config'].update(Timeout=0),
            lambda row: row['HostConfig']['Tmpfs'].update({'/usr/local/lib': 'rw,nosuid,nodev,mode=0700'}),
            lambda row: row['HostConfig']['Tmpfs'].update({'/run': 'rw,suid,dev,mode=0700'}),
            lambda row: row['HostConfig'].update(RestartPolicy={'Name': 'always'}),
            lambda row: row['HostConfig'].update(IDMappings={'UidMap': ['0:100000:65536'], 'GidMap': []}),
            lambda row: row.update(EffectiveCaps=['CAP_SYS_ADMIN']),
            lambda row: row.update(ProcessLabel='unconfined_u:unconfined_r:unconfined_t:s0'),
            lambda row: row['Mounts'].append({'Type': 'bind', 'Source': '/', 'Destination': '/run/host', 'RW': True}),
        ]
        for mutate in mutations:
            row = copy.deepcopy(original)
            mutate(row)
            self.engine.containers[RUNTIME] = row
            with self.assertRaises(g.Blocked):
                self.app.enter(RUNTIME, SEALED, 'version')
        self.assertEqual(len(self.app.entry_calls), before)

    def test_maintenance_capability_declarations_must_be_present_and_empty(self):
        self.assemble()
        for field in ('EffectiveCaps', 'BoundingCaps'):
            for value in ('', False, 0, {}, ['CAP_CHOWN']):
                row = copy.deepcopy(self.engine.saved_runtime)
                row[field] = value
                self.engine.containers[RUNTIME] = row
                with self.subTest(field=field, value=value), self.assertRaisesRegex(g.Blocked, 'capability declaration'):
                    self.app.inspect_container(RUNTIME, SEALED)
            del row[field]
            self.engine.containers[RUNTIME] = row
            with self.subTest(field=field, value='absent'), self.assertRaisesRegex(g.Blocked, 'capability declaration'):
                self.app.inspect_container(RUNTIME, SEALED)

    def test_frozen_runtime_accepts_only_loopback_and_image_owned_configuration(self):
        proc = self.root / 'proc-fixture'
        (proc / 'net').mkdir(parents=True)
        (proc / 'root/etc').mkdir(parents=True)
        network = proc / 'net/dev'
        mounts = proc / 'mountinfo'
        default_network = 'Inter-| Receive | Transmit\n face | bytes   | bytes\n    lo: 0 0\n'
        default_mounts = '1 0 0:1 / / ro,relatime - vfs vfs rw\n'
        network.write_text(default_network)
        mounts.write_text(default_mounts)
        runtime.verify_offline_runtime(proc)
        network.write_text(default_network + '  eth0: 0 0\n')
        with self.assertRaisesRegex(RuntimeError, 'only loopback'):
            runtime.verify_offline_runtime(proc)
        network.write_text(default_network)
        for target in runtime.OFFLINE_CONFIG_FILES:
            mounts.write_text(default_mounts + f'2 1 0:2 / {target} ro,relatime - vfs vfs rw\n')
            with self.subTest(target=target), self.assertRaisesRegex(RuntimeError, 'network configuration mount'):
                runtime.verify_offline_runtime(proc)
        mounts.write_text(default_mounts)
        resolver = proc / 'root/etc/resolv.conf'
        resolver.symlink_to('/run/writable-resolver')
        with self.assertRaisesRegex(RuntimeError, 'must be an image-owned read-only file'):
            runtime.verify_offline_runtime(proc)
        resolver.unlink()
        mounts.write_text(default_mounts.replace(' / ro,', ' / rw,'))
        with self.assertRaisesRegex(RuntimeError, 'root is writable'):
            runtime.verify_offline_runtime(proc)

    def test_busy_executor_is_not_duplicated_and_retry_stops_it_before_recovery(self):
        self.engine.bad_attestation = True
        with self.assertRaises(g.Blocked):
            self.assemble()
        self.engine.bad_attestation = False
        self.engine.active = True
        before = len(self.engine.calls)
        with self.assertRaisesRegex(g.Blocked, 'busy'):
            self.assemble()
        self.assertFalse(any(call[0][0] == '/usr/bin/systemd-run' for call in self.engine.calls[before:]))
        self.assertFalse(self.assemble(retry=True)['job_admission'])
        self.assertTrue(any(call[:2] == ('/usr/bin/systemctl', 'stop') for call, _ in self.engine.calls))

    def test_two_failed_attempts_exhaust_budget_and_preserve_evidence(self):
        self.engine.bad_attestation = True
        for retry in (False, True):
            with self.assertRaises(g.Blocked):
                self.assemble(retry)
        before = len([call for call, _ in self.engine.calls if 'build' in call])
        with self.assertRaisesRegex(g.Blocked, 'budget'):
            self.assemble(True)
        self.assertEqual(len([call for call, _ in self.engine.calls if 'build' in call]), before)
        self.assertTrue(self.app.path(self.app.target + '/failure.json').exists())

    def test_bounded_nonsecret_diagnostics_survive_real_child_failure_and_later_success(self):
        app = g.Gptbox(self.root)
        app.target = '/diagnostic-fixture'
        app.directory(app.target)
        app.executor = []
        secret = 'synthetic-secret-must-not-be-inherited'
        with patch.dict(os.environ, {'OPENAI_API_KEY': secret}):
            with self.assertRaises(g.Blocked):
                app.execute(sys.executable, '-c', 'import os,sys; print(os.getenv("OPENAI_API_KEY")); print("native failure diagnostic",file=sys.stderr); sys.exit(7)', timeout=3)
        for _ in range(6):
            self.assertEqual(app.execute(sys.executable, '-c', 'print("ok")', timeout=3).strip(), 'ok')
        path = app.path(app.target + '/diagnostics.json')
        record = json.loads(path.read_text())
        self.assertEqual(len(record['recent']), 4)
        self.assertEqual(len(record['failures']), 1)
        self.assertIn('native failure diagnostic', record['failures'][0]['stderr_tail'])
        self.assertNotIn(secret, path.read_text())
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_exhausted_build_budget_still_cleans_orphan_after_second_cleanup_failure(self):
        self.engine.bad_attestation = True
        with self.assertRaises(g.Blocked):
            self.assemble()
        self.engine.bad_attestation = False
        self.engine.fail = lambda args: ('logs' in args or ('rm' in args and args[-1] == RUNTIME))
        with self.assertRaises(g.Blocked):
            self.assemble(True)
        self.assertTrue(self.engine.containers[RUNTIME]['State']['Running'])
        builds = len([call for call, _ in self.engine.calls if 'build' in call])
        self.engine.fail = None
        with patch.object(g.shutil, 'disk_usage', return_value=SimpleNamespace(free=1024)):
            with self.assertRaisesRegex(g.Blocked, 'resources cleaned without another build'):
                self.assemble(True)
        self.assertFalse(self.engine.containers)
        self.assertEqual(len([call for call, _ in self.engine.calls if 'build' in call]), builds)
        self.assertEqual(json.loads(self.app.text(self.app.target + '/cleanup-only.json'))['phase'], 'complete')
        creates = [call for call, _ in self.engine.calls if 'create' in call]
        self.assertTrue(all('--restart=no' in call for call in creates))
        self.assertTrue(all(any(value in call for value in ('--timeout=900', '--timeout=180')) for call in creates))

    def test_restart_requires_new_start_identity_and_current_start_readiness_marker(self):
        self.assemble()
        row = copy.deepcopy(self.engine.saved_runtime)
        self.engine.resolve_tmpfs_owners(row)
        row['State'].update(Status='running', Running=True, Pid=RUNTIME_PID, StartedAt='2026-11-15T01:02:03.123456789Z')
        self.engine.containers[RUNTIME] = row
        with self.assertRaisesRegex(g.Blocked, 'stale'):
            self.app.ready(RUNTIME, SEALED, row['State']['StartedAt'])
        self.engine.stale_logs = True
        with patch.object(g.time, 'monotonic', side_effect=[0, 1, 31]), patch.object(g.time, 'sleep'):
            with self.assertRaisesRegex(g.Blocked, 'deadline'):
                self.app.ready(RUNTIME, SEALED)
        logs = [call for call, _ in self.engine.calls if 'logs' in call]
        self.assertIn('--since=' + row['State']['StartedAt'], logs[-1])
        self.assertTrue(all(any(value.startswith('--since=') for value in call) for call in logs))

    def test_running_offline_gate_rejects_host_namespaces_and_engine_start_change(self):
        self.assemble()
        row = copy.deepcopy(self.engine.saved_runtime)
        self.engine.resolve_tmpfs_owners(row)
        row['State'].update(Status='running', Running=True, Pid=RUNTIME_PID, StartedAt='2026-11-15T01:02:03.123456789Z')
        self.engine.containers[RUNTIME] = row
        proc = self.app.path(f'/proc/{RUNTIME_PID}')
        for kind in ('net', 'mnt'):
            path = proc / 'ns' / kind
            path.unlink()
            path.symlink_to(os.readlink(self.app.path('/proc/self/ns/' + kind)))
            with self.subTest(kind=kind), self.assertRaisesRegex(g.Blocked, 'shared with the host'):
                self.app.ready(RUNTIME, SEALED)
            self.engine.project_runtime_proc()
        sample = self.app.verify_running_offline

        def change_pid(pid):
            sample(pid)
            row['State']['Pid'] += 1

        with patch.object(self.app, 'verify_running_offline', side_effect=change_pid):
            with self.assertRaisesRegex(g.Blocked, 'changed during effective runtime readback'):
                self.app.ready(RUNTIME, SEALED)
        entries = len(self.app.entry_calls)
        with self.assertRaisesRegex(g.Blocked, 'already running exact target'):
            self.app.enter(RUNTIME, SEALED, 'version', expected_start='2026-11-15T01:01:01Z')
        self.assertEqual(len(self.app.entry_calls), entries)

    def test_explicit_no_copy_tmpfs_matches_actual_upstream_normalization(self):
        self.assemble()
        # Podman 5.8.1 consumes notmpcopyup at validation and converts U into
        # numeric ownership when generating the OCI spec at start.
        creates = [call for call, _ in self.engine.calls if 'create' in call]
        for command in creates:
            options = [value for value in command if value.startswith(('--tmpfs=', '--mount=type=tmpfs,'))]
            self.assertEqual(len(options), 2)
            self.assertTrue(all(value.endswith(',notmpcopyup') for value in options))
            if '--read-only' in command:
                self.assertEqual(tuple(options), g.OFFLINE_RUNTIME_TMPFS)
        for runtime, identity, image, original in (
                (False, STAGE, BASE, self.engine.saved_stage),
                (True, RUNTIME, SEALED, self.engine.saved_runtime)):
            row = copy.deepcopy(original)
            row['HostConfig']['Tmpfs'] = {path: value + ',rprivate' for path, value in row['HostConfig']['Tmpfs'].items()}
            self.engine.containers[identity] = row
            self.app.inspect_container(identity, image, runtime=runtime)
            # Unexpected copying is outside the explicitly constructed policy;
            # extra destinations and unsafe options remain rejected as before.
            row['HostConfig']['Tmpfs']['/run'] += ',tmpcopyup'
            error = 'runtime tmpfs options' if runtime else 'undeclared tmpfs option'
            with self.assertRaisesRegex(g.Blocked, error):
                self.app.inspect_container(identity, image, runtime=runtime)
        row = copy.deepcopy(self.engine.saved_runtime)
        self.engine.containers[RUNTIME] = row
        row['State']['Status'] = 'running'
        with self.assertRaisesRegex(g.Blocked, 'runtime tmpfs options'):
            self.app.inspect_container(RUNTIME, SEALED)
        self.engine.resolve_tmpfs_owners(row)
        self.app.inspect_container(RUNTIME, SEALED)
        for old, new in (('size=16m', 'size=64m'), ('uid=1000', 'uid=0'), ('noexec,', '')):
            with self.subTest(option=old):
                original = row['HostConfig']['Tmpfs']['/run']
                row['HostConfig']['Tmpfs']['/run'] = original.replace(old, new)
                with self.assertRaisesRegex(g.Blocked, 'runtime tmpfs options'):
                    self.app.inspect_container(RUNTIME, SEALED)
                row['HostConfig']['Tmpfs']['/run'] = original

    def test_live_scratch_readback_rejects_unsafe_mount_ownership_mode_and_size(self):
        self.assemble()
        proc = self.app.path(f'/proc/{RUNTIME_PID}')
        self.engine.project_runtime_proc()
        path = proc / 'root/run'
        mounts = proc / 'mountinfo'
        content = mounts.read_text()
        with patch.object(runtime.os, 'statvfs', return_value=SimpleNamespace(f_frsize=4096, f_blocks=4096)):
            runtime.verify_runtime_scratch(proc, os.getuid(), os.getgid())
            with self.assertRaisesRegex(RuntimeError, 'ownership'):
                runtime.verify_runtime_scratch(proc, os.getuid() + 1, os.getgid())
            path.chmod(0o777)
            with self.assertRaisesRegex(RuntimeError, 'mode'):
                runtime.verify_runtime_scratch(proc, os.getuid(), os.getgid())
            path.chmod(0o700)
            mounts.write_text(content.replace('nodev,noexec', 'nodev', 1))
            with self.assertRaisesRegex(RuntimeError, 'unsafe runtime scratch'):
                runtime.verify_runtime_scratch(proc, os.getuid(), os.getgid())
            mounts.write_text(content)
        with patch.object(runtime.os, 'statvfs', return_value=SimpleNamespace(f_frsize=4096, f_blocks=4097)):
            with self.assertRaisesRegex(RuntimeError, 'byte ceiling'):
                runtime.verify_runtime_scratch(proc, os.getuid(), os.getgid())

    def test_preview_and_low_storage_leave_engine_unchanged(self):
        before = len(self.engine.calls)
        result = self.app.assemble(self.context, EXPECTED, '/unused', SOURCE)
        self.assertTrue(result['preview'])
        self.assertEqual(len(self.engine.calls), before)
        with patch.object(g.shutil, 'disk_usage', return_value=SimpleNamespace(free=7 * 1024 ** 3)):
            with self.assertRaisesRegex(g.Blocked, 'eight GiB'):
                self.assemble()
        self.assertFalse(any(call[0][0] == '/usr/bin/systemd-run' for call in self.engine.calls))

class MaintenanceHostAdmissionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.trace = []
        self.app = g.Gptbox(self.root, SimpleNamespace(phase=self.boundary('phase')))
        git = self.app.path('/usr/bin/git')
        git.parent.mkdir(parents=True)
        git.touch()
        self.secret = self.root / 'owner-private-password'
        self.secret.symlink_to('/not-an-authorized-password')
        self.args = ['gptbox.py', 'prepare-maintenance-host', '--context', str(self.root / 'context'),
                     '--expected-context-sha256', EXPECTED, '--distrobox-source', str(self.root / 'upstream'),
                     '--source-sha', SOURCE]

    @staticmethod
    def stub(trace, name):
        return lambda *args, **kwargs: trace.append(name)

    def boundary(self, name):
        @contextmanager
        def entered(*args, **kwargs):
            self.trace.append(name)
            yield
        return entered

    def run_cli(self, arguments, *, uid=0):
        stdout, stderr = StringIO(), StringIO()
        with (patch.object(g, 'Gptbox', return_value=self.app), patch.object(sys, 'argv', self.args + arguments),
              patch.object(g.os, 'getuid', return_value=uid), patch.object(g.os, 'geteuid', return_value=uid),
              patch.dict(os.environ, {}, clear=True), redirect_stdout(stdout), redirect_stderr(stderr)):
            status = g.main()
        return status, stdout.getvalue(), stderr.getvalue()

    def test_apply_reports_actual_managed_storage_stage_without_credential_or_lock_access(self):
        protected = self.root / 'sensitive-storage-reference'

        def storage_block():
            self.trace.append('managed-storage')
            raise PermissionError(13, 'untrusted exception details', str(protected))

        with ExitStack() as stack:
            for method in ('preflight', 'context_inputs', 'protect_host_sources', 'protected', 'inputs'):
                stack.enter_context(patch.object(self.app, method, self.stub(self.trace, method)))
            stack.enter_context(patch.object(self.app, 'maintenance_storage', storage_block))
            lock = stack.enter_context(patch.object(self.app, 'lock'))
            password = stack.enter_context(patch.object(g, 'operator_password'))
            args = ['--bootstrap-source', '192.0.2.33/32', '--password-file', str(self.secret)]
            result = self.run_cli([*args, '--apply'])
            self.assertEqual(result, (2, '', 'Maintenance host preparation blocked at managed-storage (access-denied)\n'))
            self.assertEqual(self.trace, ['phase', 'preflight', 'context_inputs', 'protect_host_sources',
                                          'protected', 'inputs', 'managed-storage'])
            lock.assert_not_called()
            password.assert_not_called()
            self.assertFalse(self.app.state.exists())
            self.assertNotIn(str(protected), result[2])
            self.assertEqual(self.run_cli([*args, '--apply'], uid=1000)[2],
                             'Maintenance installation blocked; inspect protected evidence locally\n')
            preview = self.run_cli(args)
            self.assertEqual(preview[0], 0)
            self.assertEqual(json.loads(preview[1])['source_verification'], 'complete')
            self.assertEqual(preview[2], '')

    def test_dangerous_console_evidence_stays_private_and_preview_keeps_existing_message(self):
        with patch.object(self.app, 'ssh_ancestor', return_value=False):
            args = ['--console-receipt', str(self.secret)]
            self.assertEqual(self.run_cli([*args, '--apply']),
                             (2, '', 'Maintenance host preparation blocked at bootstrap-access (rejected)\n'))
            self.assertEqual(self.run_cli(args),
                             (2, '', 'Maintenance installation blocked; inspect protected evidence locally\n'))
            self.assertEqual(self.trace, [])
            self.assertFalse(self.app.state.exists())

    def test_apply_distinguishes_managed_mount_refusal_before_lock(self):
        mountinfo = self.app.path('/proc/self/mountinfo')
        mountinfo.parent.mkdir(parents=True)
        mountinfo.write_text('4 1 8:1 / /private-operator-path rw - ext4 /dev/sensitive-name rw\n')
        with ExitStack() as stack:
            for method in ('preflight', 'context_inputs', 'protect_host_sources', 'protected', 'inputs'):
                stack.enter_context(patch.object(self.app, method))
            lock = stack.enter_context(patch.object(self.app, 'lock'))
            args = ['--bootstrap-source', '192.0.2.33/32', '--apply']
            self.assertEqual(self.run_cli(args), (
                2, '', 'Maintenance host preparation blocked at managed-storage/mount (rejected)\n'))
            self.assertEqual(self.run_cli(args, uid=1000), (
                2, '', 'Maintenance installation blocked; inspect protected evidence locally\n'))
            lock.assert_not_called()

    def test_apply_reports_typed_physical_reserve_refusals_without_private_values(self):
        import devbox

        info = self.app.path('/proc/self/mountinfo')
        info.parent.mkdir(parents=True)
        info.write_text('synthetic fixture only\n')
        floor = devbox.HOST_BYTE_RESERVE
        inodes = devbox.HOST_INODE_RESERVE
        space = devbox.managed_backing.ParentSpace
        failures = (
            (space('btrfs', floor - 1, None, 0, 16384), 'physical-byte-reserve'),
            (space('btrfs', floor, None, 2 * inodes * 16384 - 1, 16384), 'physical-btrfs-metadata-reserve'),
            (space('ext4', floor, inodes - 1), 'physical-inode-reserve'),
            (space('xfs', floor, inodes - 1), 'physical-inode-reserve'),
            (None, 'physical-capacity'),
        )
        with ExitStack() as stack:
            for method in ('preflight', 'context_inputs', 'protect_host_sources', 'protected', 'inputs'):
                stack.enter_context(patch.object(self.app, method))
            lock = stack.enter_context(patch.object(self.app, 'lock'))
            args = ['--bootstrap-source', '192.0.2.33/32', '--apply']
            for observed, detail in failures:
                with self.subTest(detail=detail):
                    def reject(_mountinfo, *, report_stage):
                        report_stage('physical-capacity')
                        if observed is None:
                            raise devbox.db.Blocked('private fixture counter')
                        observed.check(floor, inodes, devbox.db.Blocked, 'private fixture counter',
                                       report_refusal=report_stage)

                    with patch.object(devbox, 'managed_storage', side_effect=reject):
                        self.assertEqual(self.run_cli(args), (
                            2, '', f'Maintenance host preparation blocked at managed-storage/{detail} (rejected)\n'))
                        self.assertEqual(self.run_cli(args, uid=1000), (
                            2, '', 'Maintenance installation blocked; inspect protected evidence locally\n'))
            lock.assert_not_called()

    def test_final_public_helper_check_is_reported_as_executing_source(self):
        upstream = self.root / 'upstream'
        upstream.mkdir()
        for name in ('distrobox-init', 'distrobox-enter'):
            (upstream / name).write_text('recorded upstream fixture\n')

        def command(*argv):
            return g.DBX_SHA if 'rev-parse' in argv else 'recorded upstream fixture\n'

        command.phase = self.boundary('phase')
        self.app.run = command
        with (patch.object(self.app, 'preflight'), patch.object(self.app, 'context_inputs'),
              patch.object(self.app, 'protect_host_sources'), patch.object(self.app, 'source'),
              patch.object(self.app, 'protected', side_effect=Path),
              patch.object(g.candidate, 'verify'), patch.object(self.app, 'verify_public_input_source',
              side_effect=g.Blocked('untrusted helper details')) as helper):
            result = self.run_cli(['--bootstrap-source', '192.0.2.33/32', '--apply'])
        helper.assert_called_once_with(SOURCE)
        self.assertEqual(result, (2, '', 'Maintenance host preparation blocked at source-verification/executing-source (rejected)\n'))
        self.assertFalse(self.app.state.exists())

    def test_password_rejection_after_lock_uses_existing_protected_error_surface(self):
        with ExitStack() as stack:
            for method in ('preflight', 'context_inputs', 'protect_host_sources', 'protected', 'inputs',
                           'maintenance_storage', '_reject_development_host_intent'):
                stack.enter_context(patch.object(self.app, method, self.stub(self.trace, method)))
            stack.enter_context(patch.object(self.app, 'lock', self.boundary('bootstrap-lock')))
            result = self.run_cli(['--bootstrap-source', '192.0.2.33/32', '--password-file', str(self.secret), '--apply'])
        self.assertEqual(result, (2, '', 'Maintenance installation blocked; inspect protected evidence locally\n'))
        self.assertIn('bootstrap-lock', self.trace)
        self.assertIsNone(self.app.maintenance_admission_stage)
        self.assertFalse(self.app.state.exists())


class ProductionInputContractTests(unittest.TestCase):
    def test_refresh_tooling_is_unavailable_outside_the_authenticated_native_guest(self):
        with self.assertRaisesRegex(g.Blocked, 'authenticated native CI producer'):
            g.Gptbox().use_ci_tooling('b' * 64)

    def test_production_inputs_accepts_real_helper_triple_and_checks_git_objects(self):
        # Actual production inputs()/check_gptbox_inputs()/candidate verification run.
        # The tiny ELF/upstream scripts are explicitly UNTRUSTED synthetic artifacts;
        # only their external trust pins are injected. No engine or binary is run.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo = root / 'reviewed-adapter-source'
            tools = repo / 'tools'
            tools.mkdir(parents=True)
            for name in g.ADAPTER_SOURCE_FILES:
                (tools / name).write_bytes((ROOT / 'tools' / name).read_bytes())
            upstream = root / 'synthetic-upstream-NOT-DISTROBOX'
            upstream.mkdir()
            for name in ('distrobox-init', 'distrobox-enter'):
                (upstream / name).write_text('#!/bin/sh\nexit 0\n')
            def commit(path):
                for args in (('init', '--quiet'), ('add', '.'),
                             ('-c', 'user.name=Offline fixture', '-c', 'user.email=fixture@example.invalid',
                              '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null',
                              'commit', '--quiet', '-m', 'Untrusted test source')):
                    subprocess.run(['/usr/bin/git', '-C', str(path), *args], check=True, capture_output=True)
                return subprocess.run(['/usr/bin/git', '-C', str(path), 'rev-parse', 'HEAD'],
                                      check=True, text=True, capture_output=True).stdout.strip()
            source_sha, upstream_sha = commit(repo), commit(upstream)
            def module(name, file):
                spec = importlib.util.spec_from_file_location(name, file)
                value = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(value)
                return value
            adapter = module('production_adapter_contract_fixture', tools / 'gptbox.py')
            preparation = module('production_candidate_contract_fixture', tools / 'candidate.py')
            data = bytearray(64)
            data[:6] = b'\x7fELF\x02\x01'
            data[18:20] = b'\x3e\x00'
            binary = root / 'synthetic-ELF-NOT-CODEX'
            binary.write_bytes(data)
            manifest = {'kind': 'operator-verified-inputs', 'source_sha': source_sha,
                        'standards_sha': preparation.STANDARDS,
                        'fedora': dict(adapter.fedora_oci.PROVENANCE),
                        'codex': {'version': '0.169.0', 'sha256': hashlib.sha256(data).hexdigest(),
                                  'source': 'https://github.com/openai/codex/releases/download/rust-v0.169.0/codex-x86_64-unknown-linux-musl.tar.gz',
                                  'verification': 'SYNTHETIC OFFLINE CONTRACT TEST - not Codex provenance'},
                        'role': 'maintenance', 'provider': 'gptbox', 'model': 'gpt-6.1-sol', 'effort': 'high',
                        'mounts': {name: ('/var/lib/dev-pair/credentials/maintenance/contract-test' if name == 'credentials'
                                         else '/var/lib/dev-pair/maintenance/' + {'workspace': 'workspaces', 'state': 'state', 'cache': 'cache'}[name] + '/contract-test')
                                   for name in ('workspace', 'state', 'cache', 'credentials')}}
            context = root / 'actual-verified-context'
            import fedora_input_fixture
            fedora_input_fixture.install(self)
            prepared = preparation.prepare(manifest, binary, context, fedora_inputs=root)
            app = adapter.Gptbox(root)
            # Redirect only physical module location/external trust pins; preserve
            # production helper implementation and its actual three-value return.
            bootstrap_module = sys.modules[adapter.Bootstrap.__module__]
            public_dependency = module('production_public_dependency_fixture', tools / 'public_inputs.py')
            with patch.object(adapter.fedora_oci, '_public_inputs', return_value=public_dependency), \
                    patch.object(bootstrap_module, '__file__', str(tools / 'bootstrap.py')), \
                    patch.object(adapter, 'candidate', preparation), \
                    patch.object(adapter, 'CODEX_SHA', manifest['codex']['sha256']), \
                    patch.object(adapter, 'DBX_SHA', upstream_sha):
                observed, scripts = app.inputs(context, prepared['context_sha256'], upstream, source_sha)
                self.assertEqual(observed, manifest)
                self.assertEqual(scripts['distrobox-init'], (upstream / 'distrobox-init').read_bytes())
                self.assertFalse(app.state.exists())
                with self.assertRaisesRegex(adapter.Blocked, 'context source'):
                    app.inputs(context, prepared['context_sha256'], upstream, '0' * 40)
                (repo / 'extra-public-file').write_text('changed HEAD, unchanged executors\n')
                commit(repo)
                with self.assertRaisesRegex(adapter.Blocked, 'HEAD differs'):
                    app.inputs(context, prepared['context_sha256'], upstream, source_sha)
                subprocess.run(['/usr/bin/git', '-C', str(repo), 'reset', '--hard', source_sha], check=True, capture_output=True)
                (upstream / 'extra-public-file').write_text('changed HEAD, unchanged scripts\n')
                commit(upstream)
                with self.assertRaisesRegex(adapter.Blocked, 'HEAD differs'):
                    app.inputs(context, prepared['context_sha256'], upstream, source_sha)
                subprocess.run(['/usr/bin/git', '-C', str(upstream), 'reset', '--hard', upstream_sha], check=True, capture_output=True)
                (upstream / 'distrobox-enter').write_text('# mutated upstream source\n')
                with self.assertRaisesRegex(adapter.Blocked, 'exact Git object'):
                    app.inputs(context, prepared['context_sha256'], upstream, source_sha)

if __name__ == '__main__':
    unittest.main()

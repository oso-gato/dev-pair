"""Protected producer and portable evidence for paired stock Codex role tools."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import resource
import signal
import stat
import subprocess
import sysconfig
import tempfile

import codex_toolset as profile
from platform_release_protocol import CONTROL_LIMIT, MIB, canonical, fields, hex_id, require, seconds

WORK_LIMIT = 512 * MIB
CONTROL_RESERVE = 16 * MIB
STATE_LIMIT = 64 * MIB
ARCHIVE_PATH = {
    'codex': 'opt/dev-pair/bin/codex',
    'companion': 'opt/dev-pair/bin/codex-code-mode-host',
    'catalog': 'opt/dev-pair/share/standard-model-catalog.json',
    'runtime': 'usr/lib/dev-pair/gptbox/runtime.py',
    'init': 'usr/bin/distrobox-init',
    'inputs': 'usr/lib/dev-pair/gptbox/inputs.json',
    'seal': 'usr/lib/dev-pair/gptbox/sealed.json',
    'packages': 'usr/lib/dev-pair/gptbox/packages.txt',
}
SHADOWS = ('opt/dev-pair/codex-package.json', 'opt/dev-pair/codex-resources')
BROKER_MODULES = ('provider_broker.py', 'provider_billing.py', 'job_protocol.py', 'ledger_recovery.py')
FIXTURE = 'dev-pair-stock-responses-qualification-v1'
DIRECTIVE = 'Complete the supplied offline role qualification task with the provided local tool.'
BODY_LIMIT = 128 * 1024
LAYER_NAMES = 32768
LAYER_NAME_BYTES = 8 * MIB


def sha(data):
    return hashlib.sha256(data).hexdigest()


def capability_config(role):
    import codex_state
    import gptbox_runtime as runtime

    requirements, config = runtime.role_policy(DIRECTIVE, live=True, development=role == 'development')
    return codex_state.toml(requirements).encode(), codex_state.toml(config).encode()


def run_sandbox(inputs, role, toolset, work, end):
    uid, gid = os.geteuid(), os.getegid()
    require(uid != 0 and Path('/usr/bin/bwrap').is_file(), 'stock qualification requires an unprivileged runner sandbox')
    root = Path(__file__).resolve().parent
    standard = Path(sysconfig.get_path('stdlib'))
    libraries = Path('/usr/lib') / sysconfig.get_config_var('MULTIARCH')
    require(standard.is_relative_to('/usr/lib') and libraries.is_dir(), 'runner Python library geometry is unavailable')
    requirements, config = capability_config(role)
    for name, data in (('requirements.toml', requirements), ('config.toml', config)):
        path = work / name
        with path.open('xb') as output:
            output.write(data)
        path.chmod(0o400)
    argv = ['/usr/bin/setpriv', '--no-new-privs', '/usr/bin/bwrap', '--unshare-all', '--unshare-user',
            '--die-with-parent', '--new-session', '--cap-drop', 'ALL', '--uid', '1000', '--gid', '1000',
            '--clearenv', '--symlink', 'usr/bin', '/bin', '--symlink', 'usr/lib', '/lib',
            '--symlink', 'usr/lib64', '/lib64', '--proc', '/proc', '--dev', '/dev']
    for path in (Path('/usr/bin'), libraries, Path('/usr/lib64'), standard, Path('/usr/lib/locale')):
        argv.extend(('--ro-bind', str(path), str(path)))
    for directory, size in (('/state', STATE_LIMIT), ('/tmp', 8*MIB), ('/run', MIB), ('/work/job', 4*MIB),
                            ('/cache/job', 4*MIB), ('/build/job', 4*MIB)):
        argv.extend(('--size', str(size), '--tmpfs', directory))
    argv.extend(('--dir', '/home/gpt', '--dir', '/state/codex'))
    staged = {**{name: '/' + ARCHIVE_PATH[name] for name in ('codex', 'companion', 'catalog')},
              'runtime': '/qualification/gptbox_runtime.py'}
    runtime_bytes = (root / 'gptbox_runtime.py').read_bytes()
    expected = {'codex': toolset['binary'], 'companion': toolset['companion'], 'catalog': toolset['catalog']['derived'],
                'runtime': {'bytes': len(runtime_bytes), 'sha256': sha(runtime_bytes)}}
    held = {inputs[name]: expected[name] for name in staged}
    with ExitStack() as stack:
        binds = {inputs[name]: destination for name, destination in staged.items()}
        binds.update({root / name: '/qualification/' + name for name in (*BROKER_MODULES, 'stock_qualification_runner.py')})
        binds.update({work / 'requirements.toml': '/etc/codex/requirements.toml',
                      work / 'config.toml': '/state/codex/config.toml'})
        descriptors = []
        for path, destination in binds.items():
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            descriptors.append(fd)
            stack.callback(os.close, fd)
            node = os.fstat(fd)
            require(stat.S_ISREG(node.st_mode) and node.st_uid == uid and node.st_nlink == 1 and
                    not node.st_mode & 0o022, 'unprotected qualification member')
            if path in held:
                identity = held[path]
                require(node.st_size == identity['bytes'], 'held qualification member size differs')
                checksum = hashlib.sha256()
                while block := os.read(fd, MIB):
                    seconds(end, 40)
                    checksum.update(block)
                require(checksum.hexdigest() == identity['sha256'] and os.lseek(fd, 0, os.SEEK_SET) == 0,
                        'held qualification member digest differs')
            argv.extend(('--ro-bind', f'/proc/self/fd/{fd}', destination))
        argv.extend(('--remount-ro', '/', '--chdir', '/work/job', '--', '/usr/bin/python3', '-IB',
                     '/qualification/stock_qualification_runner.py'))

        def limits():
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            resource.setrlimit(resource.RLIMIT_FSIZE, (8*MIB, 8*MIB))
            resource.setrlimit(resource.RLIMIT_CPU, (30, 30))

        with tempfile.TemporaryFile(dir=work) as output, tempfile.TemporaryFile(dir=work) as error:
            process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=output, stderr=error,
                                       pass_fds=tuple(descriptors), preexec_fn=limits, start_new_session=True,
                                       env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'})
            try:
                process.communicate(canonical({'role': role, 'toolset': toolset}), timeout=seconds(end, 40))
                require(process.returncode == 0, 'offline stock role did not finish its witnessed start and resume')
            finally:
                if process.poll() is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait(timeout=2)
            output.seek(0)
            data = output.read(CONTROL_LIMIT + 1)
            require(0 < len(data) <= CONTROL_LIMIT, 'stock role measurement exceeds its byte bound')
            return json.loads(data, object_pairs_hook=profile.unique)


class SealedRole:
    """Hash every OCI layer and retain only the effective fixed role members."""

    def __init__(self, work, tooling):
        self.work = work
        self.tooling = profile.validate(tooling)
        self.files = {path: name for name, path in ARCHIVE_PATH.items()}
        self.ancestors = {str(parent) for leaf in self.files for parent in PurePosixPath(leaf).parents if str(parent) != '.'}
        self.resolved = {}
        self.symlinks = set()
        self.symlink_bytes = 0
        self.expansion = 0
        self.limits = {'codex': tooling['binary']['bytes'], 'companion': tooling['companion']['bytes'],
                       'catalog': tooling['catalog']['derived']['bytes'], 'runtime': 256 * 1024,
                       'inputs': 16384, 'seal': 16384, 'packages': 128 * 1024, 'init': 512 * 1024}
        capacity = os.statvfs(work)
        require(sum(self.limits.values()) + CONTROL_RESERVE <= WORK_LIMIT and capacity.f_bavail * capacity.f_frsize >= WORK_LIMIT
                and capacity.f_favail >= 64, 'protected stock role workspace lacks its approved reserve')

    def audit(self, stream, maximum, end):
        from fedora_rpm_cache import inspect_layer

        changes, removed = {}, set()
        directory_uses, hardlink_targets = set(), set()
        name_bytes = 0

        def claim(names, name):
            nonlocal name_bytes
            if name not in names:
                name_bytes += len(name.encode())
                require(len(directory_uses) + len(hardlink_targets) < LAYER_NAMES and name_bytes <= LAYER_NAME_BYTES,
                        'sealed layer path proof exceeds its bound')
                names.add(name)

        def under(name, parent):
            return not parent or name == parent or name.startswith(parent + '/')

        def discard(name):
            previous = self.resolved.pop(name, None)
            if type(previous) is dict:
                self.expansion -= previous['bytes']
                (self.work / self.files[name]).unlink()

        def inspect(raw_name, member, link, size, body):
            name = raw_name.removeprefix('./').rstrip('/')
            if name in ('', '.'):
                require(member.isdir() and member.uid == member.gid == 0 and not member.mode & 0o022,
                        'unsupported OCI root directory metadata')
                return
            path = PurePosixPath(name)
            require(not path.is_absolute() and str(path) == name and '..' not in path.parts
                    and len(path.parts) <= 64 and len(name.encode()) <= 4096, 'noncanonical sealed layer path')
            require(not any(under(name, shadow) for shadow in SHADOWS), 'unexpected stock Codex loader resource')
            claim(directory_uses, str(path.parent))
            if member.issym() and name not in self.symlinks:
                self.symlink_bytes += len(name.encode())
                require(len(self.symlinks) < LAYER_NAMES and self.symlink_bytes <= LAYER_NAME_BYTES,
                        'sealed archive symlink inventory exceeds its bound')
                self.symlinks.add(name)
            if member.islnk():
                link = link.removeprefix('./')
                target = PurePosixPath(link)
                require(link not in ('', '.') and not target.is_absolute() and str(target) == link
                        and '..' not in target.parts and len(target.parts) <= 64 and len(link.encode()) <= 4096,
                        'unsafe sealed layer hardlink')
                require(not {name, link} & (self.files.keys() | self.ancestors),
                        'sealed layer hardlink aliases a protected role member')
                claim(hardlink_targets, link)
                claim(directory_uses, str(target.parent))
            if path.name.startswith('.wh.'):
                parent = '' if str(path.parent) == '.' else str(path.parent)
                opaque = path.name == '.wh..wh..opq'
                removed_path = parent if opaque else (parent + '/' + path.name[4:]).lstrip('/')
                if any(under(item, removed_path) for item in (*self.ancestors, *self.files)):
                    require(member.isreg() and size == 0, 'unsafe sealed member whiteout')
                    removed.add((removed_path, opaque))
                return
            if name not in self.ancestors and name not in self.files:
                return
            require(name not in changes, 'duplicate protected OCI layer member')
            if name in self.ancestors:
                # A directory metadata change leaves its lower children intact.
                changes[name] = ('directory', member.uid == member.gid == 0 and not member.mode & 0o7022) if member.isdir() else None
                return
            key = self.files[name]
            discard(name)
            if not (member.isreg() and member.uid == member.gid == 0 and not member.mode & 0o7022
                    and 0 < size <= self.limits[key]):
                changes[name] = False
                return
            self.expansion += size
            require(self.expansion + CONTROL_RESERVE <= WORK_LIMIT, 'stock qualifier member limit exceeded')
            path = self.work / key
            checksum = hashlib.sha256()
            with path.open('xb') as output:
                for block in body:
                    output.write(block)
                    checksum.update(block)
                require(output.tell() == size, 'effective stock role member is truncated')
            path.chmod(0o500 if key in ('codex', 'companion') else 0o400)
            changes[name] = {'sha256': checksum.hexdigest(), 'bytes': size, 'mode': member.mode}

        digest, size = inspect_layer(stream, maximum, end, inspect, ownership=True)
        # This profile permits symlink leaves and ordinary hardlinks. Traversing
        # any current or earlier symlink as an archive parent, or using one as a
        # hardlink target, would make inode identity depend on extractor order.
        require(not hardlink_targets & self.symlinks, 'sealed layer hardlink target is a symlink')
        for name in directory_uses:
            require(name not in self.symlinks and not any(str(ancestor) in self.symlinks for ancestor in PurePosixPath(name).parents),
                    'sealed layer path traverses a symlink')

        def hidden(name):
            return any(under(name, hide) and (not opaque or name != hide) for hide, opaque in removed)

        for name in changes:
            for parent in PurePosixPath(name).parents:
                path = str(parent)
                inherited = self.resolved.get(path, ()) if not hidden(path) else ()
                require(changes.get(path, inherited) is not None, 'protected layer changes a file through a foreign ancestor')
        for name in tuple(self.resolved):
            if hidden(name) or any(value is None and name != parent and under(name, parent) for parent, value in changes.items()):
                discard(name)
        self.resolved.update(changes)
        return digest, size

    def verified_members(self, image, proof):
        require(all(self.resolved.get(name) == ('directory', True) for name in self.ancestors)
                and all(type(self.resolved.get(path)) is dict for path in self.files),
                'effective stock role files or protected ancestors are missing')
        data = {}
        for key, path in ARCHIVE_PATH.items():
            entry = self.resolved[path]
            mode = 0o555 if key in ('codex', 'companion', 'init') else 0o444
            require(entry['mode'] == mode, 'effective stock role member permissions differ')
            data[key] = {name: entry[name] for name in ('bytes', 'sha256')}
        assets = {key: self.work / key for key in ARCHIVE_PATH}
        require(all(data[name] == expected for name, expected in (
            ('codex', self.tooling['binary']), ('companion', self.tooling['companion']),
            ('catalog', self.tooling['catalog']['derived']))), 'sealed stock binaries or catalog differ from authenticated tooling')
        for name in ('codex', 'companion'):
            with assets[name].open('rb') as stream:
                profile.check_elf(stream.read(20))
        base = Path(__file__).resolve().parent
        require(data['runtime']['sha256'] == sha((base / 'gptbox_runtime.py').read_bytes()),
                'sealed stock role runtime differs from reviewed source')
        names = ('codex', 'companion', 'catalog', 'runtime', 'init')
        paths = {'/' + ARCHIVE_PATH[name]: data[name]['sha256'] for name in names}
        from public_inputs import DBX_SOURCE

        wanted = {'source_sha': image['source_sha'], 'context_sha256': image['context_sha256'], 'distrobox_sha': DBX_SOURCE,
                  'role': image['role'], 'files': paths, 'toolset': self.tooling}
        inputs = json.loads(assets['inputs'].read_bytes(), object_pairs_hook=profile.unique)
        seal = json.loads(assets['seal'].read_bytes(), object_pairs_hook=profile.unique)
        require(inputs == wanted, 'sealed stock role inputs do not identify the effective file set')
        require(seal == {'kind': 'genuine-distrobox-assembled', 'inputs_sha256': data['inputs']['sha256'],
                         'source_sha': image['source_sha'], 'uid': 1000, 'gid': 1000,
                         'packages_sha256': data['packages']['sha256']} and type(seal['uid']) is type(seal['gid']) is int,
                'sealed stock role package and inputs evidence differs')
        if image['role'] == 'development':
            require((proof['inputs_sha256'], proof['sealed_sha256']) == (data['inputs']['sha256'], data['seal']['sha256']),
                    'archived development seal differs from exact native evidence')
        return assets, data


def validate_receipt(value, image, manifest, tooling, run=None):
    import gptbox_runtime as runtime
    from provider_broker import canonical as request_bytes
    from stock_qualification_runner import CODE_FUNCTIONS, ROOT_FUNCTIONS, settled_rows, startup_bundle
    import uuid

    fields(value, 'schema kind publisher_run image oci_manifest_sha256 toolset member_digests broker_sha256 measure')
    require(type(value['schema']) is int and value['schema'] == 1 and value['kind'] == FIXTURE
            and type(value['publisher_run']) is int and 0 < value['publisher_run'] < 2**63
            and (run is None or value['publisher_run'] == run) and value['image'] == image
            and value['oci_manifest_sha256'] == manifest, 'stock qualification differs from the exact protected publisher and image')
    spec = profile.validate(value['toolset'])
    require(profile.sha(profile.canonical(spec)) == tooling['codex_toolset_sha256']
            and spec['version'] == tooling['codex_version'] and spec['source_sha'] == tooling['codex_source_sha']
            and spec['binary']['sha256'] == tooling['codex_sha256'], 'qualified stock file-set differs from portable tooling')
    members = fields(value['member_digests'], ' '.join(ARCHIVE_PATH))
    for file in members.values():
        fields(file, 'bytes sha256')
        require(type(file['bytes']) is int and 0 < file['bytes'] <= WORK_LIMIT, 'qualified member size is invalid')
        hex_id(file['sha256'])
    require(members['codex'] == spec['binary'] and members['companion'] == spec['companion']
            and members['catalog'] == spec['catalog']['derived'], 'qualified member digest differs from authenticated tooling')
    hex_id(value['broker_sha256'])
    measure = fields(value['measure'], 'fixture config_sha256 requirements_sha256 startup_sha256 turns rollout_before rollout_after '
                     'rollout_prefix_sha256 rollout_sha256 settled_requests settled_sha256 standard_responses')
    require(measure['fixture'] == FIXTURE and type(measure['settled_requests']) is int and measure['settled_requests'] == 4
            and measure['standard_responses'] is True and type(measure['rollout_before']) is type(measure['rollout_after']) is int
            and 0 < measure['rollout_before'] < measure['rollout_after'] <= 4*MIB,
            'same-session offline role continuity was not measured')
    for name in ('config_sha256', 'requirements_sha256', 'startup_sha256', 'rollout_prefix_sha256', 'rollout_sha256', 'settled_sha256'):
        hex_id(measure[name])
    role = image['role']
    requirements, config = capability_config(role)
    require((measure['requirements_sha256'], measure['config_sha256'], measure['startup_sha256']) ==
            (sha(requirements), sha(config), sha(startup_bundle(role).encode())),
            'measured stock startup and settings differ from the exact qualified role')
    require(measure['rollout_prefix_sha256'] != measure['rollout_sha256'], 'same-session rollout did not advance')
    turns = measure['turns']
    require(type(turns) is list and len(turns) == 2, 'missing start and resume qualification turns')
    for action, turn in zip(('start', 'resume'), turns):
        fields(turn, 'action session_uuid events_sha256 argv_sha256 result_sha256 challenge_sha256 observed_challenge_sha256 requests tools '
                     'nested_tools loaded_companion stock_standard')
        require(turn['action'] == action and turn['loaded_companion'] is True and turn['stock_standard'] is True
                and type(turn['session_uuid']) is str and str(uuid.UUID(turn['session_uuid'])) == turn['session_uuid'],
                'qualified turn lacks the expected stock execution and identity')
        for name in ('events_sha256', 'argv_sha256', 'result_sha256', 'challenge_sha256'):
            hex_id(turn[name])
        require(turn['observed_challenge_sha256'] == turn['challenge_sha256'], 'actual Code Mode challenge differs from its fixed input')
        selection = {'action': action, 'model': spec['model'], 'effort': spec['effort'], 'session_uuid': turn['session_uuid']}
        fixed = runtime.codex_tooling_args(selection, {'toolset': spec})
        require(turn['argv_sha256'] == sha(request_bytes(runtime.job_codex_argv(selection, 1, fixed))),
                'measured stock startup arguments differ from the qualified role')
        requests = turn['requests']
        require(type(requests) is list and len(requests) == 2, 'qualified processed-request count differs')
        for request in requests:
            fields(request, 'bytes sha256')
            require(type(request['bytes']) is int and 0 < request['bytes'] <= BODY_LIMIT, 'qualified stock request exceeds its ordinary continuity floor')
            hex_id(request['sha256'])
        tools = turn['tools']
        require(type(tools) is list and 0 < len(tools) <= 32 and ['custom', 'exec'] in tools,
                'qualified standard Code Mode declaration missing')
        allowed = {('custom', 'exec'), ('namespace', 'clock'), ('clock', 'sleep'), ('clock', 'curr_time')}
        allowed.update(('function', name) for name in ROOT_FUNCTIONS)
        require(all(type(tool) is list and len(tool) == 2 and all(type(item) is str for item in tool)
                    and tuple(tool) in allowed for tool in tools) and len(set(map(tuple, tools))) == len(tools),
                'qualified stock declaration includes an unsupported tool')
        nested = turn['nested_tools']
        require(type(nested) is list and 0 < len(nested) <= 32 and 'exec_command' in nested
                and all(type(name) is str and name in CODE_FUNCTIONS for name in nested) and nested == sorted(set(nested)),
                'qualified Code Mode declaration includes an unsupported local handler')
    require(turns[0]['session_uuid'] == turns[1]['session_uuid']
            and all(turns[0][key] != turns[1][key] for key in ('argv_sha256', 'events_sha256', 'result_sha256', 'challenge_sha256'))
            and len({part['sha256'] for turn in turns for part in turn['requests']}) == 4,
            'stock tool effects, normalized requests or resumed session do not correlate')
    require(turns[0]['tools'] == turns[1]['tools'] and turns[0]['nested_tools'] == turns[1]['nested_tools']
            and measure['settled_sha256'] == sha(request_bytes(settled_rows(role, turns))),
            'measured stock tool declarations or settled effects differ')
    return value


def certify(collector, image, manifest, proof, tooling, run, end):
    assets, data = collector.verified_members(image, proof)
    measurement = run_sandbox(assets, image['role'], collector.tooling, collector.work, end)
    broker = Path(__file__).with_name('provider_broker.py').read_bytes()
    receipt = {'schema': 1, 'kind': FIXTURE, 'publisher_run': run, 'image': image, 'oci_manifest_sha256': manifest,
               'toolset': collector.tooling, 'member_digests': data, 'broker_sha256': sha(broker), 'measure': measurement}
    return validate_receipt(receipt, image, manifest, tooling, run)


def validate_publisher_sources(receipt):
    """Validate source-specific digests in the originating protected checkout."""
    source = Path(__file__).resolve().parent
    runtime = (source / 'gptbox_runtime.py').read_bytes()
    require(receipt['broker_sha256'] == sha((source / 'provider_broker.py').read_bytes()) and
            receipt['member_digests']['runtime'] == {'bytes': len(runtime), 'sha256': sha(runtime)},
            'qualified broker or runtime differs from the protected publishing source')

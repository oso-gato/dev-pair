#!/usr/bin/env python3
"""Run an exact DevBox and its nested development gptbox."""

import argparse
from contextlib import ExitStack, contextmanager
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import signal
import stat
import sys
import time

TOOLS = Path(__file__).resolve().parent
RUNTIME = TOOLS.parent / 'runtime/devbox'
sys.path[:0] = [str(RUNTIME), str(TOOLS)]
import controller as db
import managed_backing

ROOT = Path('/var/lib/dev-pair/development')
MANAGED_BACKING = Path('/var/lib/dev-pair-managed.ext4')
MANAGED_INODE_LIMIT = 1310720
HOST_BYTE_RESERVE = 8 * db.GIB
HOST_INODE_RESERVE = 4096
DP_DEV_SUBORDINATES = [(1065536, 65536)]


def host_account():
    release = dict(line.split('=', 1) for line in Path('/etc/os-release').read_text().splitlines() if '=' in line)
    db.require((release.get('ID', '').strip('"'), release.get('VERSION_ID', '').strip('"')) == ('fedora', '44'),
               'designated Fedora 44 runner required')
    account = pwd.getpwuid(os.getuid())
    db.require(account.pw_name == 'dp-dev' and account.pw_uid == os.geteuid() >= 1000
               and account.pw_gid == os.getgid() == os.getegid()
               and os.getgroups() in ([], [account.pw_gid]), 'managed rootless dp-dev account required')
    db.require(Path(db.PODMAN).is_file() and Path(db.CRUN).is_file(), 'local Podman or crun unavailable')
    return account


def enforcing(end):
    _, output = db.bounded(['/usr/sbin/getenforce'], end, env=db.local_env(), seconds=5)
    db.require(output.strip() == b'Enforcing', 'host SELinux enforcement required')


def private_dir(path, account):
    db.require(path.resolve(strict=True) == path, f'symlink in {path.name} placement')
    info = path.stat()
    db.require(stat.S_ISDIR(info.st_mode) and (info.st_uid, info.st_gid) == (account.pw_uid, account.pw_gid)
               and stat.S_IMODE(info.st_mode) == 0o700, f'{path.name} must be an owned private directory')
    return info


def managed_storage(mountinfo, *, for_recovery=False, report_stage=None):
    """Prove the enclosing ext4 and require fresh-write reserves by default."""
    observe_stage = report_stage or (lambda _stage: None)
    observe_stage('mount')
    root = ROOT.parent
    entries = [line.split() for line in mountinfo.splitlines()]
    rows = [row for row in entries if row[4] == str(root)]
    db.require(len(rows) == 1, 'dedicated managed ext4 mount required')
    row = rows[0]
    separator = row.index('-')
    fs_type, source, options = row[separator + 1:separator + 4]
    db.require(row[3] == '/' and fs_type == 'ext4' and re.fullmatch(r'/dev/loop[0-9]+', source)
               and {'rw', 'nosuid', 'nodev'} <= set(row[5].split(','))
               and 'discard' not in options.split(',')
               and sum(entry[2] == row[2] for entry in entries) == 1,
               'managed ext4 mount geometry or safety flags differ')
    observe_stage('mountpoint')
    node = root.lstat()
    db.require(root.resolve(strict=True) == root and stat.S_ISDIR(node.st_mode)
               and (node.st_uid, node.st_gid, stat.S_IMODE(node.st_mode)) == (0, 0, 0o755)
               and row[2] == f'{os.major(node.st_dev)}:{os.minor(node.st_dev)}',
               'managed ext4 mountpoint ownership or device differs')
    observe_stage('loop-backing')
    loop = Path('/sys/dev/block') / row[2] / 'loop'
    db.require(Path((loop / 'backing_file').read_text().strip()) == MANAGED_BACKING
               and (loop / 'offset').read_text().strip() == '0'
               and (loop / 'sizelimit').read_text().strip() == '0',
               'managed ext4 requires its fixed full backing file')
    backing = MANAGED_BACKING.lstat()
    host_node = MANAGED_BACKING.parent.stat()
    db.require(MANAGED_BACKING.parent == root.parent and MANAGED_BACKING.resolve(strict=True) == MANAGED_BACKING
               and stat.S_ISREG(backing.st_mode) and backing.st_nlink == 1
               and (backing.st_uid, backing.st_gid, stat.S_IMODE(backing.st_mode)) == (0, 0, 0o600)
               and backing.st_dev == host_node.st_dev != node.st_dev
               and 0 < backing.st_size <= 20 * db.GIB and backing.st_blocks * 512 >= backing.st_size,
               'managed ext4 backing is foreign, sparse or exceeds twenty GiB')
    observe_stage('ext4-capacity')
    guest = os.statvfs(root)
    db.require(0 < guest.f_blocks * guest.f_frsize <= backing.st_size
               and 0 < guest.f_files <= MANAGED_INODE_LIMIT and 0 <= guest.f_favail <= guest.f_files,
               'managed ext4 byte or inode ceiling is unavailable')
    observe_stage('physical-observation')
    parent = MANAGED_BACKING.parent
    host = managed_backing.observe(parent, db.Blocked)
    protected_btrfs = host.kind == 'btrfs' and os.geteuid() == 0
    if protected_btrfs:
        observe_stage('physical-btrfs-backing')
        expected = host.mount if not for_recovery else None
        db.require(for_recovery or expected is not None and expected[0] == backing.st_dev,
                   'protected Btrfs backing filesystem changed')
        managed_backing.verify_backing(MANAGED_BACKING, backing, db.Blocked, parent_mount=expected)
    if not for_recovery:
        observe_stage('ext4-capacity')
        db.require(guest.f_favail > 0, 'managed ext4 byte or inode ceiling is unavailable')
        if protected_btrfs:
            # The synchronous backing check can change physical free space.
            observe_stage('physical-btrfs-resample')
            host = managed_backing.provisioning_space(parent, db.Blocked, HOST_INODE_RESERVE,
                                                      minimum_bytes=HOST_BYTE_RESERVE, parent_mount=expected)
        observe_stage('physical-capacity')
        host.check(HOST_BYTE_RESERVE, HOST_INODE_RESERVE, db.Blocked, 'physical host byte and finite inode reserve required')
    return {'device': row[2], 'source': source, 'bytes': guest.f_blocks * guest.f_frsize,
            'backing_bytes': backing.st_size, 'backing_inode': backing.st_ino,
            'available_bytes': guest.f_bavail * guest.f_frsize, 'inodes': guest.f_files,
            'available_inodes': guest.f_favail, 'host_available_bytes': host.available_bytes,
            'host_available_inodes': host.available_inodes,
            **({'host_available_metadata_bytes': host.metadata_bytes} if host.kind == 'btrfs' else {})}


def storage_mount(path, ceiling, mountinfo):
    entries = [line.split() for line in mountinfo.splitlines()]
    rows = [entry for entry in entries if entry[4] == str(path)]
    db.require(len(rows) == 1, 'dedicated development block filesystem must be mounted at the build leaf')
    info = rows[0]
    separator = info.index('-')
    fs_type, source = info[separator + 1:separator + 3]
    db.require(info[3] == '/' and fs_type in ('ext4', 'xfs') and source.startswith('/dev/')
               and 'rw' in info[5].split(',')
               and sum(entry[2] == info[2] for entry in entries) == 1,
               'development storage is not a private dedicated filesystem root')
    dev = path.stat().st_dev
    db.require(info[2] == f'{os.major(dev)}:{os.minor(dev)}' and dev != path.parent.stat().st_dev,
               'development storage must be separate from the role filesystem')
    backing = Path('/sys/dev/block') / info[2] / 'loop/backing_file'
    managed = None
    if backing.exists():
        image = Path(backing.read_text().strip())
        info_backing = image.lstat()
        db.require(image.is_absolute() and image.resolve(strict=True) == image
                   and stat.S_ISREG(info_backing.st_mode) and info_backing.st_blocks * 512 >= info_backing.st_size,
                   'loop-backed development storage must be fully allocated')
        if image == ROOT.parent / 'native-placements' / 'backings' / path.name / 'build.ext4':
            db.require(info_backing.st_dev == path.parent.stat().st_dev
                       and info_backing.st_nlink == 1
                       and (info_backing.st_uid, info_backing.st_gid, stat.S_IMODE(info_backing.st_mode)) == (0, 0, 0o600),
                       'nested backing differs from the managed filesystem lease')
            managed = managed_storage(mountinfo)
    limits = os.statvfs(path)
    total = limits.f_blocks * limits.f_frsize
    db.require(0 < total <= ceiling, 'actual filesystem capacity exceeds the declared storage ceiling')
    result = {'device': info[2], 'type': fs_type, 'bytes': total}
    if managed is None:
        host = os.statvfs(path.parent)
        db.require(host.f_bavail * host.f_frsize >= 8 * db.GIB, 'eight GiB host reserve required')
    else:
        result['managed_storage'] = managed
    return result


def check_label(path, expected):
    actual = os.getxattr(path, 'security.selinux').decode('ascii')
    db.require(db.same_label(actual, expected), f'{path.name} SELinux volume label mismatch')


def access_probe_root(build, digest):
    return build / ('.access-probe-' + db.hex_id(digest))


def probe_owner(root, manifest, device):
    node = root.lstat()
    db.require(root.resolve(strict=True) == root and stat.S_ISDIR(node.st_mode) and node.st_dev == device and
               (node.st_uid, node.st_gid, stat.S_IMODE(node.st_mode)) == (0, 0, 0o755),
               'private access probe requires its root-owned bounded directory')
    check_label(root, db.file_label(manifest, 'outer'))
    return sha256(str(root).encode()).hexdigest()


def clear_probe_data(root):
    for key in db.JOB_TARGETS:
        for entry in (root / key).iterdir():
            if entry.is_symlink() or not entry.is_dir():
                entry.unlink()
            else:
                shutil.rmtree(entry)


def placement(account, manifest, actual_manifest, job_turn=None, *, access_probe=None):
    job = manifest['job']
    build = ROOT / 'builds' / job
    build_stat = private_dir(build, account)
    mountinfo = Path('/proc/self/mountinfo').read_text()
    storage = storage_mount(build, manifest['storage_bytes'], mountinfo)
    inputs = build / 'inputs'
    if job_turn or access_probe:
        inputs /= job_turn[0] if job_turn else access_probe
    if job_turn:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from gptbox_runtime import host_job_inputs
    probe = access_probe_root(build, access_probe) if access_probe else None
    if probe:
        probe_owner(probe, manifest, build_stat.st_dev)
    storage_root = probe or build
    graph = storage_root / 'graph'
    image_copy = storage_root / 'image-copy'
    for directory in (graph, image_copy):
        db.require(private_dir(directory, account).st_dev == build_stat.st_dev,
                   f'{directory.name} must remain on bounded development storage')
        check_label(directory, db.file_label(manifest, 'outer'))
    db.require(inputs.resolve(strict=True) == inputs and inputs.stat().st_dev == build_stat.st_dev,
               'candidate inputs must remain on bounded storage')
    archive = inputs / 'development.oci.tar'
    db.require(actual_manifest == inputs / 'manifest.json', 'manifest must be at the selected job input leaf')
    for source in (actual_manifest, archive):
        info = source.lstat()
        db.require(stat.S_ISREG(info.st_mode) and info.st_dev == build_stat.st_dev and info.st_nlink == 1
                   and not info.st_mode & 0o222 and info.st_uid in (0, account.pw_uid),
                   'candidate inputs must be unique, read-only regular files on the dedicated filesystem')
        check_label(source, db.file_label(manifest, 'outer'))
    db.require(archive.stat().st_size == manifest['inner']['archive_bytes'], 'development archive byte count mismatch')
    mounts = {db.GRAPHROOT: (str(graph), True), db.IMAGE_COPY_DIR: (str(image_copy), True),
              db.ARCHIVE: (str(archive), False),
              db.MANIFEST: (str(actual_manifest), False)}
    for key in db.JOB_TARGETS:
        source = probe / key if probe else ROOT / key / job
        node = private_dir(source, account)
        if probe:
            db.require(node.st_dev == build_stat.st_dev, 'private access probe data escapes the bounded filesystem')
        check_label(source, db.file_label(manifest, 'inner'))
        if job_turn is None and probe is None:
            db.require(next(source.iterdir(), None) is None, 'development probe requires fresh synthetic job data leaves')
        mounts[f'{db.PARENT_JOB}/{key}'] = (str(source), True)
    if job_turn:
        _, operation, request_sha = job_turn
        work = build / 'work'
        db.require(private_dir(work, account).st_dev == build_stat.st_dev, 'job build must use bounded storage')
        check_label(work, db.file_label(manifest, 'inner'))
        mounts[db.PARENT_BUILD] = (str(work), True)
        role_mounts, _ = host_job_inputs('development', job, operation, request_sha, account.pw_gid)
        db.require(role_mounts.keys() == db.ADMISSION_ROLE.keys(), 'development role mount policy mismatch')
        for target, (source, writable) in role_mounts.items():
            check_label(Path(source), db.file_label(manifest, 'inner'))
            mounts[db.ADMISSION_ROLE[target]] = (source, writable)
    sources = {Path(source) for source, _ in mounts.values()} | {inputs}
    for line in mountinfo.splitlines():
        target = Path(line.split()[4])
        db.require(not any(target.is_relative_to(source) for source in sources),
                   'nested host mount intersects an admitted source')
    return mounts, storage


@contextmanager
def ownership(account, job, admission, *, job_turn=False):
    base = ROOT / 'evidence'
    private_dir(base, account)
    root = base / job
    root.mkdir(mode=0o700, exist_ok=True)
    private_dir(root, account)
    lock = os.open(root / 'owner.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(lock)
        db.require(stat.S_ISREG(info.st_mode) and info.st_uid == account.pw_uid
                   and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600, 'unsafe owner lock')
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise db.Blocked('the selected development leaf is in use') from error
        path = root / ('owner-' + db.hex_id(admission) + '.json' if job_turn else 'owner.json')
        if not os.path.lexists(path):
            value = {'manifest_sha256': admission, 'owner': os.urandom(32).hex()}
            stage = path.with_suffix('.new')
            fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            with os.fdopen(fd, 'w') as output:
                info = os.fstat(fd)
                db.require(stat.S_ISREG(info.st_mode) and info.st_uid == account.pw_uid
                           and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600, 'unsafe owner staging file')
                output.truncate(0)
                output.write(json.dumps(value, sort_keys=True) + '\n')
                output.flush()
                os.fsync(fd)
            os.replace(stage, path)
            directory = os.open(root, os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        info = path.lstat()
        db.require(stat.S_ISREG(info.st_mode) and info.st_uid == account.pw_uid and info.st_nlink == 1
                   and stat.S_IMODE(info.st_mode) == 0o600, 'unsafe DevBox ownership record')
        _, _, payload = db.file_hash(path, db.MANIFEST_LIMIT, time.monotonic() + 5, content=True)
        record = db.json_data(payload)
        db.fields(record, 'manifest_sha256 owner', 'DevBox ownership record')
        db.require(record['manifest_sha256'] == admission, 'development leaf is bound to another admission')
        hooks = root / 'empty-hooks'
        hooks.mkdir(mode=0o700, exist_ok=True)
        private_dir(hooks, account)
        db.require(next(hooks.iterdir(), None) is None, 'host OCI hooks directory must be empty')
        yield db.hex_id(record['owner']), hooks
    finally:
        os.close(lock)


def host_env(account):
    env = db.local_env()
    runtime = f'/run/user/{account.pw_uid}'
    env.update({'HOME': account.pw_dir, 'USER': 'dp-dev', 'LOGNAME': 'dp-dev',
                'XDG_RUNTIME_DIR': runtime, 'XDG_CONFIG_HOME': str(RUNTIME),
                'DBUS_SESSION_BUS_ADDRESS': f'unix:path={runtime}/bus',
                'CONTAINERS_CONF': str(RUNTIME / 'host-containers.conf')})
    return env


def observe_parent(row, manifest, account):
    pid = row['State'].get('Pid')
    db.require(row['State'].get('Running') is True and type(pid) is int and pid > 1, 'outer DevBox is not running')
    proc = Path('/proc') / str(pid)
    observed = db.proc_snapshot(proc, db.OUTER_CAPS, 0, db.process_label(manifest, 'outer'),
                                account.pw_uid, account.pw_gid)
    db.offline_interfaces(proc)
    db.require(all(observed['namespaces'][name] != os.readlink('/proc/self/ns/' + name) for name in db.NS_NAMES),
               'parent does not have private host-facing namespaces')
    db.require(os.readlink(proc / 'ns/cgroup') != os.readlink('/proc/self/ns/cgroup'),
               'parent does not have a private host-facing cgroup namespace')
    for kind, caller in (('uid', account.pw_uid), ('gid', account.pw_gid)):
        observed[kind + '_map'] = db.ids((proc / (kind + '_map')).read_text(), DP_DEV_SUBORDINATES, caller)
    match = re.fullmatch(r'0::(/[a-zA-Z0-9_.@/-]+)', observed['cgroup'])
    db.require(match is not None, 'central cgroup v2 membership required')
    group = Path('/sys/fs/cgroup') / match[1].lstrip('/')
    db.require(group.is_relative_to('/sys/fs/cgroup') and group.resolve(strict=True) == group,
               'invalid host cgroup membership')
    values = {name: (group / name).read_text().strip() for name in ('memory.max', 'memory.swap.max', 'pids.max', 'cpu.max')}
    cpu = values['cpu.max'].split()
    db.require(values['memory.max'] == str(2 * db.GIB) and values['memory.swap.max'] == '0'
               and values['pids.max'] == '512' and len(cpu) == 2 and cpu[0] == cpu[1] and cpu[0].isdigit(),
               'effective outer aggregate cgroup ceilings mismatch')
    observed.update({'pid': pid, 'limits': values})
    return observed


def validate_result(receipt, admission, owner, manifest, *, version=db.CODEX_VERSION):
    db.fields(receipt, 'kind manifest_sha256 owner inner_container_id inner_image_id cycles inner_removed job_admission',
              'nested receipt')
    db.require(receipt['kind'] == 'dev-pair-devbox-probe-v1' and receipt['manifest_sha256'] == admission
               and receipt['owner'] == owner and receipt['inner_image_id'] == manifest['inner']['image_id']
               and receipt['inner_removed'] is True and receipt['job_admission'] is False,
               'nested receipt binding mismatch')
    db.hex_id(receipt['inner_container_id'])
    cycles = receipt['cycles']
    db.require(type(cycles) is list and len(cycles) == 2 and cycles[0]['started_at'] != cycles[1]['started_at'],
               'two independent nested starts are required')
    for cycle in cycles:
        label = db.process_label(manifest, 'inner')
        db.require(cycle['version'] == f'codex-cli {version}' and cycle['probe']['boundary_probe'] == 'passed'
                   and db.same_label(cycle['proc']['label'], label)
                   and db.same_label(cycle['probe']['selinux_label'], label), 'nested probe evidence mismatch')


def launch(engine, manifest, admission, account, owner, hooks, mounts, job_turn=None, *, probe_version=None):
    name = 'dp-devbox-' + owner[:24]
    image = manifest['outer']['image_id']
    with db.owned_container(engine, name, owner, image):
        mount_args = [db.bind(src, dest, rw, executable=dest in (db.GRAPHROOT, db.PARENT_BUILD))
                      for dest, (src, rw) in mounts.items()]
        _, result = engine('create confined DevBox', 'create',
                           *db.container_args(name, owner, manifest, 'outer', hooks), *mount_args,
                           *db.container_command('outer', image))
        identity = db.engine_id(result.decode('ascii').strip())

        def inspect():
            row = engine.inspect('container', identity)
            db.inspect_policy(row, identity, owner, manifest, 'outer', mounts)
            return row

        inspect()
        engine('start confined DevBox', 'start', identity)
        parent = observe_parent(inspect(), manifest, account)
        budget = int(engine.deadline - time.monotonic()) - db.CLEANUP_SECONDS - 5
        db.require(budget > 0, 'insufficient time left for nested entry and cleanup')
        arguments = job_turn[1:] if job_turn else ('--probe-version', probe_version) if probe_version else ()
        _, output = engine('execute immutable nested controller', 'exec', '--user=1000:1000', identity,
                           '/usr/bin/python3', '-I', str(db.BASE / 'controller.py'), admission, owner,
                           str(budget), *arguments, seconds=budget + db.CLEANUP_SECONDS)
        receipt = db.json_data(output)
        if job_turn:
            validate_job_result(receipt, admission, owner, manifest, job_turn)
        else:
            validate_result(receipt, admission, owner, manifest, version=probe_version or db.CODEX_VERSION)
        db.require(observe_parent(inspect(), manifest, account) == parent, 'outer DevBox changed during nested entry')
        enforcing(engine.deadline)
    return {'outer_container_id': identity, 'outer_image_id': image, 'parent': parent, 'outer_removed': True, **receipt}


def validate_job_result(receipt, admission, owner, manifest, job_turn):
    db.fields(receipt, 'kind manifest_sha256 owner inner_container_id inner_image_id child started_at inner_removed codex_version turn',
              'nested role receipt')
    db.require(receipt['kind'] == 'dev-pair-devbox-job-v1' and receipt['manifest_sha256'] == admission
               and receipt['owner'] == owner and receipt['inner_image_id'] == manifest['inner']['image_id']
               and receipt['inner_removed'] is True and db.STARTED.fullmatch(receipt['started_at'])
               and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', receipt['codex_version'])
               and db.same_label(receipt['child']['label'], db.process_label(manifest, 'inner')),
               'inner role identity mismatch')
    db.hex_id(receipt['inner_container_id'])
    turn = receipt['turn']
    db.require(turn['schema'] == 2 and turn['request_sha256'] == job_turn[2] and turn['operation'] == job_turn[1]
               and turn['role'] == 'development' and turn['job'] == manifest['job']
               and turn['status'] in ('completed-turn', 'failed-turn'), 'inner operation receipt mismatch')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('run',))
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--sha256', required=True, help='independently recorded manifest SHA-256')
    parser.add_argument('--operation', help='run one protected live job turn in the exact placement')
    parser.add_argument('--request-sha256', help='independently recorded immutable role request digest')
    parser.add_argument('--access-probe', action='store_true', help='test only the selected immutable private placement')
    parser.add_argument('--probe-codex-version', help='version from the independently approved selected development release')
    args = parser.parse_args()
    if (args.operation is None) != (args.request_sha256 is None):
        parser.error('--operation and --request-sha256 are required together')
    if args.access_probe or args.probe_codex_version is not None:
        if (not args.access_probe or args.operation is not None or
                not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', args.probe_codex_version or '')):
            parser.error('--access-probe requires the approved version and accepts no job operation')
    job_turn = (args.sha256, args.operation, args.request_sha256) if args.operation is not None else None
    end = time.monotonic() + db.OUTER_SECONDS
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, db.interrupt)
    leases = ExitStack()
    try:
        if job_turn:
            from job_protocol import require_workload_access, workload_access_lease

            require_workload_access(ROOT.parent)
            leases.enter_context(workload_access_lease(ROOT.parent))
            require_workload_access(ROOT.parent)
        account = host_account()
        enforcing(end)
        db.require(args.manifest.is_absolute() and args.manifest.resolve(strict=True) == args.manifest,
                   'use the absolute, nonsymlink manifest path')
        manifest = db.read_manifest(args.manifest, args.sha256, end)
        if job_turn:
            require_workload_access(ROOT.parent, images={'development': manifest['inner']['image_id'],
                                                         'devbox': manifest['outer']['image_id']})
        engine = db.Engine([db.PODMAN, '--remote=false', '--runtime=' + db.CRUN, '--cgroup-manager=systemd'],
                           host_env(account), end)
        db.immutable_image(engine, manifest, 'outer')
        if args.access_probe:
            mounts, storage = placement(account, manifest, args.manifest, access_probe=args.sha256)
            build = ROOT / 'builds' / manifest['job']
            probe = access_probe_root(build, args.sha256)
            owner = probe_owner(probe, manifest, build.stat().st_dev)
            hooks = probe / 'empty-hooks'
            db.require(private_dir(hooks, account).st_dev == build.stat().st_dev and next(hooks.iterdir(), None) is None,
                       'private access probe hooks must be empty and on the bounded filesystem')
            check_label(hooks, db.file_label(manifest, 'outer'))
            db.remove_owned(engine, 'dp-devbox-' + owner[:24], owner, manifest['outer']['image_id'])
            clear_probe_data(probe)
            receipt = launch(engine, manifest, args.sha256, account, owner, hooks, mounts, probe_version=args.probe_codex_version)
        else:
            with ownership(account, manifest['job'], args.sha256, job_turn=bool(job_turn)) as (owner, hooks):
                db.remove_owned(engine, 'dp-devbox-' + owner[:24], owner, manifest['outer']['image_id'])
                mounts, storage = placement(account, manifest, args.manifest, job_turn)
                receipt = launch(engine, manifest, args.sha256, account, owner, hooks, mounts, job_turn)
        print(json.dumps({**receipt, 'storage': storage, 'standards_sha': db.STANDARDS,
                          'outer_source_sha': manifest['outer']['source_sha'],
                          'inner_source_sha': manifest['inner']['source_sha'],
                          'archive_sha256': manifest['inner']['archive_sha256']}, sort_keys=True))
        return 2 if job_turn and receipt['turn']['status'] != 'completed-turn' else 0
    except (RuntimeError, OSError, KeyError, ValueError, TypeError, IndexError) as error:
        print(f'DevBox blocked: {error}', file=sys.stderr)
        return 2
    finally:
        leases.close()


if __name__ == '__main__':
    sys.exit(main())

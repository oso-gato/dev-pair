"""Fixed physical storage for the disposable Fedora CI controller."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
import pathlib
import re
import resource
import signal
import stat
import struct
import sys

GIB = 1024 ** 3
MIB = 1024 ** 2
HOST_RESERVE = 3 * GIB
OVERHEAD_LIMIT = 4 * GIB
OVERLAY_LIMIT = 16 * GIB
PARENT_HEADROOM = 16 * MIB
INITIAL_PARENT_FREE = HOST_RESERVE + OVERHEAD_LIMIT + OVERLAY_LIMIT + PARENT_HEADROOM
PARENT_FREE_INODES = 4
BLOCK_BYTES = 4096
MOUNTINFO_LIMIT = MIB
TOOLS = ('/usr/sbin/losetup', '/usr/sbin/mkfs.ext4', '/usr/bin/mount', '/usr/bin/umount')
FIEMAP = 0xC020660B
FIEMAP_HEADER = struct.Struct('=QQIIII')
FIEMAP_EXTENT = struct.Struct('=QQQQQIIII')
EXTENT_LIMIT = 2048


class StorageBlocked(ValueError):
    pass


class MapperParent(StorageBlocked):
    pass


def require(condition, message):
    if not condition:
        raise StorageBlocked(message)


def identity(node):
    return node.st_dev, node.st_ino


def device_name(device):
    return f'{os.major(device)}:{os.minor(device)}'


def mount_table():
    with open('/proc/self/mountinfo', 'rb') as stream:
        raw = stream.read(MOUNTINFO_LIMIT + 1)
    require(len(raw) <= MOUNTINFO_LIMIT, 'kernel mount inventory exceeds its bound')
    rows = []
    for row in os.fsdecode(raw).rstrip('\n').split('\n'):
        left, separator, right = row.partition(' - ')
        fields, superblock = left.split(' '), right.split(' ')
        require(separator and len(fields) >= 6 and len(superblock) == 3, 'invalid kernel mount inventory')
        paths = [pathlib.Path(re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), field)) for field in fields[3:5]]
        rows.append((fields[0], fields[2], *paths, fields[5].split(','), fields[6:], superblock[0], superblock[2].split(',')))
    return rows


def fd_mount_id(fd):
    with open(f'/proc/self/fdinfo/{fd}', 'rb') as stream:
        data = stream.read(4096)
    match = re.search(rb'^mnt_id:\s+([0-9]+)$', data, re.M)
    require(match is not None, 'kernel mount identity unavailable')
    return match[1].decode()


def open_directory(path, parent=None):
    return os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=parent)


def verify_extents(fd, size):
    """Require a contiguous logical range of real allocated ext4 extents."""
    data = bytearray(FIEMAP_HEADER.size + EXTENT_LIMIT * FIEMAP_EXTENT.size)
    FIEMAP_HEADER.pack_into(data, 0, 0, size, 1, 0, EXTENT_LIMIT, 0)  # FIEMAP_FLAG_SYNC
    fcntl.ioctl(fd, FIEMAP, data)
    _, _, _, count, _, _ = FIEMAP_HEADER.unpack_from(data)
    require(0 < count <= EXTENT_LIMIT, 'physical backing extent inventory is unavailable')
    end = 0
    for index in range(count):
        logical, physical, length, _, _, flags, *_ = FIEMAP_EXTENT.unpack_from(
            data, FIEMAP_HEADER.size + index * FIEMAP_EXTENT.size)
        require(logical == end and physical > 0 and length > 0 and not flags & ~(0x1 | 0x800) and
                bool(flags & 0x1) == (index == count - 1),
                'backing extents are sparse, shared, delayed or incomplete')
        end += length
    require(end >= size, 'physical backing extent length is incomplete')


def native_device(device, sysfs=pathlib.Path('/sys/dev/block')):
    try:
        path = (sysfs / device).resolve(strict=True)
        partition = (path / 'partition').is_file()
    except (OSError, RuntimeError):
        return 'unknown', 'sysfs-unavailable'
    shape = 'partition' if partition else 'disk'
    disk = path.parent if partition else path
    if not re.fullmatch(r'(?:sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme[0-9]+n[0-9]+)', disk.name):
        for pattern, family in ((r'loop[0-9]+', 'loop'), (r'dm-[0-9]+', 'device-mapper'), (r'md[0-9]+', 'md')):
            if re.fullmatch(pattern, disk.name):
                return shape, family
        return shape, 'unsupported-disk-family'
    try:
        with os.scandir(disk / 'slaves') as slaves:
            return shape, 'stacked-device' if next(slaves, None) is not None else 'direct'
    except (FileNotFoundError, NotADirectoryError):
        return shape, 'missing-slaves'
    except OSError:
        return shape, 'slaves-unavailable'


def verify_native_device(device):
    shape, reason = native_device(device)
    if (shape, reason) == ('disk', 'device-mapper'):
        raise MapperParent('backing mount is not on a supported direct runner block device (device-mapper)')
    require(reason == 'direct', f'backing mount is not on a supported direct runner block device ({reason})')


DM_TABLE_STATUS = 0xC138FD0C
DM_HEADER = struct.Struct('<6IiIIIQ')
DM_TARGET = struct.Struct('<QQiI16s')
DM_START = 312
DM_BUFFER = 16 * 1024
DM_READ = (1 << 19) | (1 << 11)
DM_SECURE = 1 << 15
DM_ACTIVE = 1 << 5
DEVNUM = rb'([1-9][0-9]{0,3}):(0|[1-9][0-9]{0,6})'
LINEAR_STATUS = re.compile(rb'target_name=linear,target_version=(1\.[45]\.0),device_name=' + DEVNUM +
                           rb',start=(0|[1-9][0-9]{0,19});\0')
DM_TYPES = {b'striped': 'striped', b'thin': 'thin', b'thin-pool': 'thin', b'crypt': 'crypt',
            b'snapshot': 'snapshot', b'snapshot-origin': 'snapshot', b'snapshot-merge': 'snapshot'}
DM_REFUSALS = {'abi', 'state', 'multiple', 'layout', 'striped', 'thin', 'crypt', 'snapshot', 'other',
               'topology', 'lease', 'unavailable'}


def mapper_seals():
    return fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL


def dm_device(major, minor):
    require(0 < major < 4096 and 0 <= minor < 1048576, 'layout')
    return (major << 8) | (minor & 0xff) | ((minor & ~0xff) << 12)


def dm_request(device):
    buffer = bytearray(DM_BUFFER)
    DM_HEADER.pack_into(buffer, 0, 4, 48, 0, DM_BUFFER, DM_START, 0, 0, DM_READ | DM_SECURE, 0, 0,
                        dm_device(*map(int, device.split(':'))))
    return buffer


def dm_status(buffer, device):
    require(len(buffer) == DM_BUFFER, 'layout')
    major, minor, _patch, size, start, count, _opened, flags, event, _padding, selected = DM_HEADER.unpack_from(buffer)
    require(major == 4 and minor >= 48, 'abi')
    require(flags == (DM_READ | DM_ACTIVE), 'state')
    require(count == 1, 'multiple')
    require(selected == dm_device(*map(int, device.split(':'))) and
            start == DM_START and start + DM_TARGET.size < size <= DM_BUFFER, 'layout')
    logical, length, status, next_target, kind = DM_TARGET.unpack_from(buffer, start)
    require(next_target == ((size - start + 7) & ~7) and start + next_target <= DM_BUFFER, 'layout')
    if kind != b'linear'.ljust(16, b'\0'):
        raise StorageBlocked(DM_TYPES.get(kind.split(b'\0', 1)[0], 'other'))
    require(logical == 0 and length > 0 and status == 0 and size - start - DM_TARGET.size <= 128, 'layout')
    match = LINEAR_STATUS.fullmatch(buffer[start + DM_TARGET.size:size])
    require(match is not None, 'layout')
    version, major, minor, offset = match.groups()
    dm_device(int(major), int(minor))
    require(int(offset) < 1 << 64, 'layout')
    return event, length, version.decode(), (major + b':' + minor).decode(), int(offset)


def fixed_scalar(path, pattern):
    with path.open('rb') as source:
        raw = source.read(65)
    require(len(raw) <= 64 and raw.endswith(b'\n') and re.fullmatch(pattern, raw[:-1]), 'topology')
    return raw[:-1]


def block_scalar(path):
    value = int(fixed_scalar(path, rb'0|[1-9][0-9]{0,19}'))
    require(value < 1 << 64, 'topology')
    return value


def block_link(device, sysfs):
    path = (sysfs / device).resolve(strict=True)
    require(fixed_scalar(path / 'dev', DEVNUM).decode() == device, 'topology')
    return path


def only_block_link(path, expected):
    with os.scandir(path) as rows:
        first, extra = next(rows, None), next(rows, None)
    if expected is None:
        return first is None
    return first is not None and extra is None and first.is_symlink() and pathlib.Path(first.path).resolve(strict=True) == expected


def linear_geometry(device, status, sysfs=pathlib.Path('/sys/dev/block')):
    event, length, version, leaf_device, offset = status
    mapper = block_link(device, sysfs)
    leaf = block_link(leaf_device, sysfs)
    shape, family = native_device(leaf_device, sysfs)
    require(re.fullmatch(r'dm-[0-9]+', mapper.name) and not (mapper / 'partition').exists()
            and family == 'direct' and shape in ('disk', 'partition') and mapper != leaf, 'topology')
    disk = leaf.parent if shape == 'partition' else leaf
    disk_device = fixed_scalar(disk / 'dev', DEVNUM).decode()
    require(block_link(disk_device, sysfs) == disk and only_block_link(mapper / 'slaves', leaf)
            and only_block_link(mapper / 'holders', None) and only_block_link(disk / 'slaves', None)
            and (disk == leaf or not os.path.lexists(leaf / 'slaves') or only_block_link(leaf / 'slaves', None))
            and only_block_link(leaf / 'holders', mapper)
            and (disk == leaf or only_block_link(disk / 'holders', None)), 'topology')
    require(all(block_scalar(node / 'ro') == 0 for node in {mapper, leaf, disk}), 'topology')
    mapper_seq, disk_seq = (block_scalar(node / 'diskseq') for node in (mapper, disk))
    mapper_size, leaf_size, disk_size = (block_scalar(node / 'size') for node in (mapper, leaf, disk))
    physical_start = block_scalar(leaf / 'start') if shape == 'partition' else 0
    require(mapper_seq > 0 and disk_seq > 0 and length == mapper_size and
            0 < leaf_size <= disk_size and physical_start <= disk_size - leaf_size and
            0 < length <= leaf_size and offset <= leaf_size - length, 'topology')
    return (event, length, version, device, mapper_seq, leaf_device, disk_device, disk_seq,
            disk_size, leaf_size, physical_start, offset)


def live_linear(device, owner, group):
    sysfs = pathlib.Path('/sys/dev/block')
    mapper = block_link(device, sysfs)
    require(mapper.is_relative_to('/sys/devices') and native_device(device, sysfs) == ('disk', 'device-mapper'), 'topology')
    expected = fixed_scalar(pathlib.Path('/sys/class/misc/device-mapper/dev'), DEVNUM).decode()
    buffer = dm_request(device)
    try:
        directory = open_directory('/dev/mapper')
        try:
            def control(node):
                return (stat.S_ISCHR(node.st_mode) and node.st_uid == 0 and not node.st_mode & 0o022
                        and device_name(node.st_rdev) == expected)

            require(control(os.stat('control', dir_fd=directory, follow_symlinks=False)), 'unavailable')
            fd = os.open('control', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
            try:
                require(control(os.fstat(fd)), 'unavailable')
                fcntl.ioctl(fd, DM_TABLE_STATUS, buffer)
            finally:
                os.close(fd)
        finally:
            os.close(directory)
        os.setgroups([])
        os.setresgid(group, group, group)
        os.setresuid(owner, owner, owner)
        require(os.getresuid() == (owner,)*3 and os.getresgid() == (group,)*3 and not os.getgroups(), 'lease')
        geometry = linear_geometry(device, dm_status(buffer, device))
        return hashlib.sha256(json.dumps(geometry, separators=(',', ':')).encode()).hexdigest()
    finally:
        buffer[:] = bytes(DM_BUFFER)


def mapper_mount(fd, lease, expected_mount, rows):
    device = device_name(os.fstat(fd).st_dev)
    mounts = [row for row in rows if row[0] == expected_mount]
    require(fd_mount_id(fd) == expected_mount and len(mounts) == 1, 'lease')
    _, mapped, root, point, flags, propagation, filesystem, options = mounts[0]
    require(mapped == device and root == pathlib.Path('/') and filesystem == 'ext4'
            and point in lease.parents and 'rw' in flags and 'rw' in options and not propagation
            and not os.fstatvfs(fd).f_flag & os.ST_RDONLY and
            sum(row[1] == device and row[2] == root for row in rows) == 1, 'lease')
    return device


def linear_controller(source):
    seals = mapper_seals()
    require(os.geteuid() == 0 and os.getpid() > 1 and os.uname().machine == 'x86_64'
            and fcntl.fcntl(0, fcntl.F_GET_SEALS) & seals == seals, 'lease')
    with open('/proc/1/cmdline', 'rb') as stream:
        raw = stream.read(4097)
    init = os.fsdecode(raw).rstrip('\0').split('\0')
    require(len(raw) <= 4096 and raw.endswith(b'\0') and len(init) >= 9 and len(init) % 2 == 1
            and init[:2] == ['/usr/bin/python3', '-B'], 'lease')
    script = pathlib.Path(init[2])
    options = dict(zip(init[3::2], init[4::2]))
    require(script.is_absolute() and script.parts[-2:] == ('tools', 'fedora_ci.py')
            and len(options) == (len(init) - 3) // 2 and options.get('--expected-source') == source
            and set(options) == {'--expected-source', '--scenario', '--namespace-parent'}
            and options['--scenario'] in ('maintenance', 'development'), 'lease')
    ancestor = options.get('--namespace-parent', '')
    mount = os.readlink('/proc/self/ns/mnt')
    require(re.fullmatch(r'mnt:\[\d+\]', ancestor) and mount == os.readlink('/proc/1/ns/mnt') != ancestor
            and os.readlink('/proc/self/ns/pid') == os.readlink('/proc/1/ns/pid'), 'lease')
    pid = os.getppid()
    for _ in range(16):
        if pid <= 1:
            break
        with open(f'/proc/{pid}/stat', 'rb') as stream:
            fields = stream.read(4096).rsplit(b')', 1)[1].split()
        pid = int(fields[1])
    init_node = os.stat('/proc/1')
    require(pid == 1 and init_node.st_uid > 0 and init_node.st_gid > 0, 'lease')
    return init_node.st_uid, init_node.st_gid


def print_linear(lease, device, inode, mount, source):
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        require(re.fullmatch(r'/tmp/dpvm-[a-z0-9_]{8}', lease) and re.fullmatch(r'[0-9]{1,20}', device)
                and re.fullmatch(r'[1-9][0-9]{0,19}', inode) and re.fullmatch(r'[1-9][0-9]{0,19}', mount)
                and re.fullmatch(r'[0-9a-f]{40}', source), 'lease')
        owner, group = linear_controller(source)
        parent = open_directory('/tmp')
        try:
            node = os.fstat(parent)
            require(node.st_uid == 0 and (not node.st_mode & 0o022 or node.st_mode & stat.S_ISVTX), 'lease')
            path = pathlib.Path(lease)
            fd = open_directory(path.name, parent)
            try:
                node = os.fstat(fd)
                require(identity(node) == (int(device), int(inode)) and (node.st_uid, node.st_gid) == (owner, group)
                        and stat.S_IMODE(node.st_mode) == 0o700, 'lease')
                fingerprint = live_linear(mapper_mount(fd, path, mount, mount_table()), owner, group)
            finally:
                os.close(fd)
        finally:
            os.close(parent)
        print('linear ' + fingerprint)
    except (AttributeError, OSError, ValueError, IndexError, RuntimeError) as error:
        reason = str(error) if type(error) is StorageBlocked else None
        print(reason if reason in DM_REFUSALS else 'unavailable')


OBSERVED_FILESYSTEMS = {'ext4', 'xfs', 'btrfs', 'tmpfs', 'overlay'}


def observe_directory(raw, kind, rows, devices, mounts):
    path = pathlib.Path(raw)
    parts = path.parts
    require(raw and path.is_absolute() and str(path) == raw and 2 <= len(parts) <= 32 and parts[0] == '/'
            and '..' not in parts and len(raw) <= 512 and raw.isascii() and raw.isprintable(), 'path-invalid')
    fd = open_directory('/')
    walked = pathlib.Path('/')
    uid = os.geteuid()
    try:
        for index, part in enumerate(parts):
            if index:
                walked /= part
                require(not any(row[3] == walked and row[6] not in OBSERVED_FILESYSTEMS for row in rows),
                        'mount-filesystem-unavailable')
                child = open_directory(part, fd)
                os.close(fd)
                fd = child
            node = os.fstat(fd)
            owners = (0, uid) if walked != pathlib.Path('/tmp') else (0,)
            if kind == 'runner_temp' and walked == path and walked != pathlib.Path('/tmp'):
                owners = (uid,)
            sticky_tmp = walked == pathlib.Path('/tmp') and node.st_mode & stat.S_ISVTX
            require(node.st_uid in owners and (not node.st_mode & 0o022 or sticky_tmp), 'path-untrusted')
            mount_id = fd_mount_id(fd)
            matches = [row for row in rows if row[0] == mount_id]
            require(len(matches) == 1 and matches[0][1] == device_name(node.st_dev), 'mount-identity-unavailable')
            _, device, root, point, options, propagation, filesystem, _ = matches[0]
            require(filesystem in OBSERVED_FILESYSTEMS and (point == walked or point in walked.parents),
                    'mount-filesystem-unavailable')
        if kind == 'resource':
            require(point == path, 'resource-not-mounted')
        fs = os.fstatvfs(fd)
        shape, reason = native_device(device)
        access = os.access('.', os.W_OK | os.X_OK, dir_fd=fd, effective_ids=True)
        sample_runroot = path / 'dpvm-00000000/overhead/runroot'
        return {'status': 'observed', 'fs': filesystem, 'root': 'whole' if root == pathlib.Path('/') else 'subtree',
                'mount_mode': 'rw' if 'rw' in options and not fs.f_flag & os.ST_RDONLY else 'ro',
                'propagation': 'shared' if any(flag.startswith('shared:') for flag in propagation) else 'other' if propagation else 'private',
                'access': 'writable' if access else 'denied', 'runroot': 'fits' if len(os.fsencode(sample_runroot)) <= 50 else 'long',
                'device_shape': shape, 'device': reason, 'device_group': devices.setdefault(device, len(devices) + 1),
                'mount_group': mounts.setdefault(mount_id, len(mounts) + 1),
                'free': 'meets' if fs.f_bavail * fs.f_frsize >= INITIAL_PARENT_FREE else 'below',
                'inodes': 'meets' if fs.f_favail >= PARENT_FREE_INODES else 'below'}
    finally:
        os.close(fd)


def hosted_storage(runner_temp):
    rows = mount_table()
    devices, mounts = {}, {}
    report = {'status': 'observation'}
    for kind, raw in (('scratch', '/tmp'), ('runner_temp', runner_temp), ('resource', '/mnt')):
        try:
            if kind == 'resource':
                require(sum(row[3] == pathlib.Path(raw) for row in rows) == 1, 'resource-not-mounted')
            report[kind] = observe_directory(raw, kind, rows, devices, mounts)
        except StorageBlocked as error:
            reason = str(error)
            report[kind] = {'status': 'unavailable', 'reason': reason if reason in
                            ('path-invalid', 'path-untrusted', 'mount-filesystem-unavailable',
                             'mount-identity-unavailable', 'resource-not-mounted') else 'metadata-unavailable'}
        except (OSError, ValueError):
            report[kind] = {'status': 'unavailable', 'reason': 'metadata-unavailable'}
    return report


def print_hosted_storage():
    try:
        encoded = json.dumps(hosted_storage(os.environ.get('RUNNER_TEMP', '')), sort_keys=True, separators=(',', ':'))
        require(len(encoded) < 2048, 'observation-overflow')
    except (OSError, ValueError):
        encoded = '{"status":"unavailable","reason":"inventory-unavailable"}'
    print(encoded)


class Volume:
    def __init__(self, root, name, size, inodes, privileged):
        self.name = name
        self.path = root / name
        self.backing = root / (name + '.ext4')
        self.size = size
        self.inodes = inodes
        self.privileged = privileged
        self.backing_identity = None
        self.directory_identity = None
        self.mount_id = None

    def backing_node(self):
        node = self.backing.lstat()
        require(stat.S_ISREG(node.st_mode) and stat.S_IMODE(node.st_mode) == 0o600 and node.st_nlink == 1 and
                node.st_uid == os.getuid() and identity(node) == self.backing_identity,
                f'{self.name} backing file ownership changed')
        return node

    def physical_allocation(self, node):
        require(node.st_size == self.size and node.st_blocks * 512 >= self.size,
                f'{self.name} backing file is sparse, resized or incompletely allocated')
        return node.st_blocks * 512

    def associated_loop(self):
        node = self.backing_node()
        output = self.privileged('/usr/sbin/losetup', '--list', '--json', '--associated', str(self.backing),
                                 '--output', 'NAME,MAJ:MIN,BACK-MAJ:MIN,BACK-INO,OFFSET,SIZELIMIT,RO')
        value = json.loads(output)
        rows = value.get('loopdevices') if type(value) is dict else None
        require(type(rows) is list and len(rows) <= 1, f'{self.name} loop ownership is ambiguous')
        if not rows:
            return None
        row = rows[0]
        require(type(row) is dict and type(row.get('name')) is str and re.fullmatch(r'/dev/loop[0-9]+', row['name']) and
                str(row.get('back-ino')) == str(node.st_ino) and row.get('back-maj:min') == device_name(node.st_dev) and
                str(row.get('offset')) == '0' and str(row.get('sizelimit')) == str(self.size) and row.get('ro') is False,
                f'{self.name} loop does not match its admitted backing')
        block = os.stat(row['name'], follow_symlinks=False)
        require(stat.S_ISBLK(block.st_mode) and row.get('maj:min') == device_name(block.st_rdev),
                f'{self.name} loop device identity changed')
        sectors = pathlib.Path('/sys/dev/block') / row['maj:min'] / 'size'
        require(sectors.read_text().strip() == str(self.size // 512), f'{self.name} loop size changed')
        return row['name'], row['maj:min']

    def configure(self):
        self.path.mkdir(mode=0o700)
        self.directory_identity = identity(self.path.lstat())
        fd = os.open(self.backing, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        try:
            self.backing_identity = identity(os.fstat(fd))
            os.posix_fallocate(fd, 0, self.size)
            os.fsync(fd)
            self.physical_allocation(os.fstat(fd))
            verify_extents(fd, self.size)
        finally:
            os.close(fd)
        require(self.associated_loop() is None, f'{self.name} backing already has a loop')
        attached = self.privileged('/usr/sbin/losetup', '--find', '--show', '--nooverlap',
                                   '--sizelimit', str(self.size), '--', str(self.backing)).decode().strip()
        loop = self.associated_loop()
        require(loop and attached == loop[0], f'{self.name} loop creation could not be verified')
        self.privileged('/usr/sbin/mkfs.ext4', '-q', '-F', '-b', str(BLOCK_BYTES), '-I', '256', '-m', '0', '-N',
                        str(self.inodes), '-E', 'nodiscard,lazy_itable_init=0,lazy_journal_init=0', loop[0], seconds=45)
        self.privileged('/usr/bin/mount', '-i', '-n', '-t', 'ext4', '-o', 'rw,nodev,nosuid,nodiscard', '--', loop[0], str(self.path))
        rows = mount_table()
        mounted = self.owned_mount(rows, loop)
        require(mounted is not None, f'{self.name} mount not found')
        self.mount_id = mounted[0]
        self.privileged('/usr/bin/chown', f'{os.getuid()}:{os.getgid()}', '--', str(self.path))
        self.privileged('/usr/bin/chmod', '0755', '--', str(self.path))
        fd = os.open(self.backing, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            require(identity(os.fstat(fd)) == self.backing_identity, f'{self.name} backing identity changed')
            verify_extents(fd, self.size)
        finally:
            os.close(fd)
        self.observe(rows)

    def owned_mount(self, rows, loop):
        mounts = [row for row in rows if row[3] == self.path]
        if not mounts:
            return None
        require(len(mounts) == 1 and loop is not None, f'{self.name} mount ownership is ambiguous')
        mounted = mounts[0]
        _, device, source, _, flags, propagation, fstype, options = mounted
        require(device == loop[1] and source == pathlib.Path('/') and fstype == 'ext4' and
                {'rw', 'nodev', 'nosuid'} <= set(flags) and 'discard' not in options and not propagation and
                (self.mount_id is None or mounted[0] == self.mount_id), f'{self.name} mount identity changed')
        return mounted

    def filesystem(self, rows):
        require(self.mount_id is not None, f'{self.name} capacity is unavailable')
        fd = open_directory(self.path)
        try:
            node = os.fstat(fd)
            mounted = self.owned_mount(rows, (None, device_name(node.st_dev)))
            require(mounted is not None and fd_mount_id(fd) == mounted[0] and node.st_ino == 2 and node.st_uid == os.getuid() and
                    not node.st_mode & 0o022, f'{self.name} volume directory changed')
            return os.fstatvfs(fd)
        finally:
            os.close(fd)

    def observe(self, rows):
        allocated = self.physical_allocation(self.backing_node())
        fs = self.filesystem(rows)
        require(fs.f_frsize == BLOCK_BYTES and 0 < fs.f_blocks * BLOCK_BYTES <= self.size and fs.f_files == self.inodes and
                0 < fs.f_bavail <= fs.f_bfree <= fs.f_blocks and 0 < fs.f_favail <= fs.f_ffree <= fs.f_files,
                f'{self.name} volume capacity, geometry or inode reserve blocked')
        return {'backing_allocated_bytes': allocated, 'filesystem_bytes': fs.f_blocks * BLOCK_BYTES,
                'available_bytes': fs.f_bavail * BLOCK_BYTES, 'total_inodes': fs.f_files, 'available_inodes': fs.f_favail}

    def release(self):
        rows = mount_table()
        require(not any(self.path in row[3].parents for row in rows), f'{self.name} still contains an active mount')
        loop = self.associated_loop() if self.backing_identity is not None else None
        mounted = self.owned_mount(rows, loop)
        if mounted is not None:
            self.privileged('/usr/bin/umount', '-i', '-n', '--', str(self.path))
            require(not any(row[3] == self.path or self.path in row[3].parents for row in mount_table()),
                    f'{self.name} mount removal is unresolved')
        if self.directory_identity is not None:
            node = self.path.lstat()
            require(stat.S_ISDIR(node.st_mode) and identity(node) == self.directory_identity and node.st_uid == os.getuid(),
                    f'{self.name} mountpoint ownership changed')
        if loop is not None:
            require(self.associated_loop() == loop, f'{self.name} loop changed before detach')
            self.privileged('/usr/sbin/losetup', '--detach', '--', loop[0])
            require(self.associated_loop() is None, f'{self.name} loop detach is unresolved')
        if self.backing_identity is not None:
            self.backing_node()
            self.backing.unlink()
        if self.directory_identity is not None:
            self.path.rmdir()


class KernelStorage:
    def __init__(self, lease, privileged, measure_mapper=None):
        self.lease = lease
        self.lease_identity = identity(lease.lstat())
        self.overhead = Volume(lease, 'overhead', OVERHEAD_LIMIT, 65536, privileged)
        self.overlay = Volume(lease, 'overlay', OVERLAY_LIMIT, 4096, privileged)
        self.volumes = (self.overhead, self.overlay)
        self.parent_mount = None
        self.started = False
        self.measure_mapper = measure_mapper
        self.mapper_fd = None
        self.mapper_binding = None
        self.mapper_changed = False

    def check_mapper(self, fd, mount, rows, end):
        require(not self.mapper_changed, 'linear mapper binding changed or no longer verified')
        mapper_mount(fd, self.lease, mount, rows)
        if self.mapper_fd is not None:
            require(identity(os.fstat(self.mapper_fd)) == self.lease_identity and fd_mount_id(self.mapper_fd) == mount,
                    'linear mapper lease changed')
        binding = self.measure_mapper(self.lease, self.lease_identity, mount, end)
        require(type(binding) is str and re.fullmatch(r'[0-9a-f]{64}', binding), 'linear mapper proof is unavailable')
        if self.mapper_fd is None:
            self.mapper_fd = os.dup(fd)
            self.mapper_binding = binding
        else:
            require(binding == self.mapper_binding, 'linear mapper binding changed')

    def close_mapper(self):
        if self.mapper_fd is not None:
            os.close(self.mapper_fd)
            self.mapper_fd = None

    @contextmanager
    def proof_guard(self):
        try:
            yield
        except BaseException:
            # The controller's deadline can interrupt kernel path and mount
            # reads as well as the worker. Any incomplete proof is terminal.
            if self.mapper_binding is not None:
                self.mapper_changed = True
            raise

    def mounts(self):
        with self.proof_guard():
            return mount_table()

    def parent_free(self, pending=0, *, rows=None, reserve=True, end=None):
        with self.proof_guard():
            fd = open_directory(self.lease)
            try:
                node = os.fstat(fd)
                require(identity(node) == self.lease_identity and node.st_uid == os.getuid() and not node.st_mode & 0o022,
                        'owned backing directory identity changed')
                mount_id = fd_mount_id(fd)
                table = mount_table() if rows is None else rows
                matches = [row for row in table if row[0] == mount_id]
                require(len(matches) == 1 and matches[0][1] == device_name(node.st_dev) and matches[0][6] == 'ext4' and
                        matches[0][2] == pathlib.Path('/') and not matches[0][5] and
                        (self.parent_mount is None or mount_id == self.parent_mount),
                        'physical backing requires a private native ext4 runner mount')
                if self.parent_mount is None:
                    try:
                        verify_native_device(matches[0][1])
                    except MapperParent:
                        if self.measure_mapper is None:
                            raise
                        self.check_mapper(fd, mount_id, table, end)
                    self.parent_mount = mount_id
                elif self.mapper_binding is not None:
                    require(self.mapper_fd is not None, 'linear mapper lease is closed')
                    self.check_mapper(fd, mount_id, table, end)
                fs = os.fstatvfs(fd)
            finally:
                os.close(fd)
        free = fs.f_bavail * fs.f_frsize
        if reserve:
            require(free >= HOST_RESERVE + pending and fs.f_favail >= PARENT_FREE_INODES,
                    'physical backing or host recovery reserve insufficient')
        return free

    def configure(self):
        initial_free = self.parent_free(OVERHEAD_LIMIT + OVERLAY_LIMIT + PARENT_HEADROOM)
        self.started = True
        self.overhead.configure()
        self.parent_free(OVERLAY_LIMIT + PARENT_HEADROOM)
        self.overlay.configure()
        result = self.observe()
        result['initial_parent_free_bytes'] = initial_free
        return result

    def observe(self, *, end=None):
        rows = self.mounts()
        return {'parent_free_bytes': self.parent_free(rows=rows, end=end),
                **{volume.name: volume.observe(rows) for volume in self.volumes}}

    def verify_engine_mount(self):
        rows = self.mounts()
        self.parent_free(rows=rows, reserve=False)
        self.overhead.filesystem(rows)

    def release(self):
        rows = self.mounts()
        require(not any(row[3] == self.lease for row in rows), 'owned backing directory is covered by a mount')
        if self.started:
            self.parent_free(rows=rows, reserve=False)
            for position, volume in enumerate(reversed(self.volumes)):
                if position and self.mapper_fd is not None:
                    self.parent_free(reserve=False)
                volume.release()
        require(not any(row[3] == self.lease or self.lease in row[3].parents for row in self.mounts()),
                'owned backing directory still contains active mounts')


def stop_namespace_children(expected_namespace):
    """This helper can signal only children of the probe's private PID 1."""
    require(os.geteuid() == 0 and os.readlink('/proc/self/ns/pid') == expected_namespace,
            'native process namespace identity changed')
    with open('/proc/1/cmdline', 'rb') as stream:
        init = stream.read(4096).split(b'\0')
    controller = os.fsencode(pathlib.Path(__file__).with_name('fedora_ci.py').resolve())
    require(controller in init and b'--namespace-parent' in init and os.getpid() > 1,
            'native process namespace controller is unavailable')

    ancestry = {os.getpid()}
    pid = os.getppid()
    while pid > 1 and len(ancestry) < 16:
        ancestry.add(pid)
        data = pathlib.Path(f'/proc/{pid}/stat').read_bytes().rsplit(b')', 1)[1].split()
        pid = int(data[1])
    require(pid == 1, 'native cleanup helper has foreign ancestry')
    ancestry.add(1)

    candidates = sorted(int(name) for name in os.listdir('/proc') if name.isascii() and name.isdecimal())
    require(len(candidates) <= 2048, 'native process inventory exceeds its bound')
    for pid in reversed(candidates):
        if pid in ancestry:
            continue
        try:
            fd = os.pidfd_open(pid)
        except ProcessLookupError:
            continue
        try:
            signal.pidfd_send_signal(fd, signal.SIGKILL)
        except ProcessLookupError:
            pass
        finally:
            os.close(fd)


if __name__ == '__main__':
    if sys.argv[1:] == ['observe-hosted']:
        print_hosted_storage()
    elif len(sys.argv) == 3 and sys.argv[1] == 'stop-children':
        stop_namespace_children(sys.argv[2])
    elif len(sys.argv) == 7 and sys.argv[1] == 'measure-linear':
        print_linear(*sys.argv[2:])
    else:
        raise SystemExit(2)

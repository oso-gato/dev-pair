"""Physical reserve and fixed loop backing checks for the managed ext4 store."""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import ctypes
import fcntl
import os
from pathlib import Path
import struct
import subprocess
import time
import uuid

from storage import StorageBlocked, filesystem_type, mount_id, root_fd

MIB = 1024 ** 2
BTRFS_SYSFS = Path('/sys/fs/btrfs')
BTRFS_IOC_FS_INFO = 0x8400941F
BTRFS_IOC_GET_SUBVOL_INFO = 0x81F8943C
BTRFS_BLOCK_GROUP_METADATA = 4
FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602
FS_IOC_GETVERSION = 0x80087601
FS_COMPR_FL = 0x00000004
FS_NOCOW_FL = 0x00800000
FIEMAP = 0xC020660B
FIEMAP_HEADER = struct.Struct('=QQIIII')
FIEMAP_EXTENT = struct.Struct('=QQQQQIIII')
FIEMAP_LAST = 0x1
FIEMAP_UNWRITTEN = 0x800
EXTENTS_PER_QUERY = 128
AT_EMPTY_PATH = 0x1000
STATX_BTIME = 0x800


@dataclass(frozen=True)
class ParentSpace:
    kind: str
    available_bytes: int
    available_inodes: int | None
    metadata_bytes: int | None = None
    nodesize: int | None = None
    mount: tuple[int, int] | None = None

    def metadata_needed(self, requested_inodes):
        # Budget two allocated metadata nodes per requested recovery inode.
        return 2 * requested_inodes * self.nodesize

    def check(self, required_bytes, required_inodes, error, message, *, report_refusal=None):
        if self.available_bytes < required_bytes:
            reason = 'physical-byte-reserve'
        elif self.kind == 'btrfs':
            if self.metadata_bytes >= self.metadata_needed(required_inodes):
                return
            reason = 'physical-btrfs-metadata-reserve'
            message += ' (Btrfs metadata reserve is too low)'
        elif self.available_inodes < required_inodes:
            reason = 'physical-inode-reserve'
        else:
            return
        if report_refusal is not None:
            report_refusal(reason)
        raise error(message)

    def display(self):
        if self.kind == 'btrfs':
            return f'{self.metadata_bytes // MIB} MiB Btrfs metadata free'
        return f'{self.available_inodes} inodes'


def read_counter(path):
    with path.open('rb') as stream:
        raw = stream.read(22)
    if not 2 <= len(raw) <= 21 or not raw.endswith(b'\n') or not raw[:-1].isdigit():
        raise ValueError('invalid Btrfs allocation counter')
    return int(raw)


def btrfs_filesystem(fd):
    info = bytearray(1024)
    fcntl.ioctl(fd, BTRFS_IOC_FS_INFO, info)
    _, devices, fsid, nodesize = struct.unpack_from('=QQ16sI', info)
    if devices != 1 or not any(fsid) or nodesize not in (4096, 8192, 16384, 32768, 65536):
        raise ValueError('unsupported Btrfs physical geometry')
    return str(uuid.UUID(bytes=fsid)), nodesize


def btrfs_identity(fd, error):
    try:
        filesystem, _ = btrfs_filesystem(fd)
        subvolume = bytearray(504)
        fcntl.ioctl(fd, BTRFS_IOC_GET_SUBVOL_INFO, subvolume)
        (tree,) = struct.unpack_from('=Q', subvolume)
        subvol_uuid = bytes(subvolume[296:312])
        generation = bytearray(8)
        fcntl.ioctl(fd, FS_IOC_GETVERSION, generation)
        (generation,) = struct.unpack_from('=I', generation)
        if not tree or (tree != 5 and not any(subvol_uuid)):
            raise ValueError('invalid Btrfs subvolume identity')
        return {'filesystem_uuid': filesystem, 'subvolume_id': tree,
                'subvolume_uuid': str(uuid.UUID(bytes=subvol_uuid)), 'inode_generation': generation}
    except (OSError, ValueError) as exc:
        raise error('stable Btrfs backing filesystem or inode identity unavailable') from exc


def birth_ns(fd, error):
    # Use statx on the held file, with the Linux UAPI mask and timestamp layout.
    record = ctypes.create_string_buffer(256)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.statx(fd, b'', AT_EMPTY_PATH, STATX_BTIME, ctypes.byref(record)) != 0:
        raise error('legacy Btrfs backing creation time unavailable')
    (mask,) = struct.unpack_from('=I', record)
    seconds, nanoseconds = struct.unpack_from('=qI', record, 80)
    if not mask & STATX_BTIME or seconds <= 0 or nanoseconds >= 10**9:
        raise error('legacy Btrfs backing creation time unavailable')
    return seconds * 10**9 + nanoseconds


def btrfs_metadata(fd):
    filesystem, nodesize = btrfs_filesystem(fd)
    metadata = BTRFS_SYSFS / filesystem / 'allocation/metadata'
    if read_counter(metadata / 'flags') != BTRFS_BLOCK_GROUP_METADATA:
        raise ValueError('Btrfs requires dedicated metadata allocation')
    total = read_counter(metadata / 'total_bytes')
    # bytes_may_use already accounts for the kernel's global block reserve.
    occupied = sum(read_counter(metadata / name) for name in
                   ('bytes_used', 'bytes_pinned', 'bytes_reserved', 'bytes_may_use',
                    'bytes_readonly', 'bytes_zone_unusable'))
    return max(0, total - occupied), nodesize


def observe_fd(parent, error):
    try:
        identifier = mount_id(parent)
        kind = filesystem_type(identifier)
        fs = os.fstatvfs(parent)
        if kind not in ('ext4', 'xfs', 'btrfs') or not (
                fs.f_frsize > 0 and 0 <= fs.f_bavail <= fs.f_bfree <= fs.f_blocks
                and not fs.f_flag & os.ST_RDONLY):
            raise ValueError('unsupported physical filesystem')
        free = fs.f_bavail * fs.f_frsize
        if kind != 'btrfs':
            if not 0 <= fs.f_favail <= fs.f_ffree <= fs.f_files or fs.f_files == 0:
                raise ValueError('finite inode capacity unavailable')
            return ParentSpace(kind, free, fs.f_favail)
        # Btrfs exposes no fixed inode table. Observe metadata through a
        # readable descriptor bound to the same physical mount.
        fd = os.open('.', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=parent)
        try:
            metadata, nodesize = btrfs_metadata(fd)
        finally:
            os.close(fd)
        return ParentSpace(kind, free, None, metadata, nodesize, (os.fstat(parent).st_dev, identifier))
    except (OSError, ValueError) as exc:
        raise error('physical storage byte or finite inode geometry is unavailable') from exc


def observe(path, error):
    try:
        parent = root_fd(path)
    except (OSError, ValueError) as exc:
        raise error('physical storage byte or finite inode geometry is unavailable') from exc
    try:
        return observe_fd(parent, error)
    finally:
        os.close(parent)


def provisioning_space(path, error, reserve_inodes):
    """Settle pending filesystem writes once before rejecting recovery capacity."""
    space = observe(path, error)
    if space.kind == 'btrfs' and space.metadata_bytes < space.metadata_needed(reserve_inodes):
        try:
            subprocess.run(('/usr/bin/sync', '-f', '--', path), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as exc:
            raise error('Btrfs metadata could not settle before storage provisioning') from exc
        space = observe(path, error)
    return space


def prepare_btrfs(fd, *, empty, error):
    """Set NOCOW on a new empty file before reserving any extents."""
    flags = bytearray(8)
    fcntl.ioctl(fd, FS_IOC_GETFLAGS, flags)
    (current,) = struct.unpack_from('=I', flags)
    wanted = (current | FS_NOCOW_FL) & ~FS_COMPR_FL
    if empty and current != wanted:
        struct.pack_into('=I', flags, 0, wanted)
        fcntl.ioctl(fd, FS_IOC_SETFLAGS, flags)
        fcntl.ioctl(fd, FS_IOC_GETFLAGS, flags)
        (current,) = struct.unpack_from('=I', flags)
    if current & (FS_NOCOW_FL | FS_COMPR_FL) != FS_NOCOW_FL:
        raise error('Btrfs backing must have NOCOW and no compression before allocation')


def verify_btrfs(fd, size, error):
    """Verify the full file is exclusive, uncompressed and physically allocated."""
    prepare_btrfs(fd, empty=False, error=error)
    end = time.monotonic() + 30
    cursor = 0
    data = bytearray(FIEMAP_HEADER.size + EXTENTS_PER_QUERY * FIEMAP_EXTENT.size)
    while cursor < size:
        if time.monotonic() >= end:
            raise error('Btrfs backing extent verification exceeded its deadline')
        FIEMAP_HEADER.pack_into(data, 0, cursor, size - cursor, 1, 0, EXTENTS_PER_QUERY, 0)
        fcntl.ioctl(fd, FIEMAP, data)
        _, _, _, count, _, _ = FIEMAP_HEADER.unpack_from(data)
        if not 0 < count <= EXTENTS_PER_QUERY:
            raise error('Btrfs backing extent inventory is incomplete')
        for index in range(count):
            logical, physical, length, _, _, flags, *_ = FIEMAP_EXTENT.unpack_from(
                data, FIEMAP_HEADER.size + index * FIEMAP_EXTENT.size)
            if (logical != cursor or physical == 0 or length == 0 or logical + length > size
                    or flags & ~(FIEMAP_LAST | FIEMAP_UNWRITTEN)
                    or (flags & FIEMAP_LAST and logical + length != size)):
                raise error('Btrfs backing extents are sparse, shared, compressed or incomplete')
            cursor += length


def open_backing(path, *, parent=None):
    return os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)


def verify_backing_fd(fd, node, error, *, parent_mount=None):
    try:
        current = os.fstat(fd)
        if (node.st_dev, node.st_ino, node.st_size) != (current.st_dev, current.st_ino, current.st_size):
            raise error('protected backing identity changed')
        identifier = mount_id(fd)
        kind = filesystem_type(identifier)
        if parent_mount is not None and (kind != 'btrfs' or (current.st_dev, identifier) != parent_mount):
            raise error('protected Btrfs backing filesystem changed')
        if kind == 'btrfs':
            verify_btrfs(fd, node.st_size, error)
            return btrfs_identity(fd, error)
    except StorageBlocked as exc:
        raise error('protected backing filesystem identity unavailable') from exc


def verify_backing(path, node, error):
    """Recheck a protected Btrfs backing before admission or receipt publication."""
    fd = open_backing(path)
    try:
        return verify_backing_fd(fd, node, error)
    finally:
        os.close(fd)


@contextmanager
def admission_space(path, node, parent_node, original, error, report_stage):
    """Sample the original Btrfs parent after proving the held backing file."""
    expected = original.mount

    def parent_matches(fd):
        actual = os.fstat(fd)
        return (actual.st_dev, actual.st_ino, mount_id(fd)) == (parent_node.st_dev, parent_node.st_ino, expected[1])

    def backing_matches(fd):
        actual = os.fstat(fd)
        fields = ('st_dev', 'st_ino', 'st_size', 'st_nlink', 'st_mode', 'st_uid', 'st_gid')
        return (all(getattr(actual, field) == getattr(node, field) for field in fields)
                and actual.st_blocks * 512 >= node.st_size and mount_id(fd) == expected[1])

    with ExitStack() as opened:
        def hold(fd):
            opened.callback(os.close, fd)
            return fd

        parent = hold(root_fd(path.parent))
        if expected is None or expected[0] != node.st_dev or not parent_matches(parent):
            raise error('protected Btrfs backing filesystem changed')
        backing = hold(open_backing(path.name, parent=parent))
        if not backing_matches(backing):
            raise error('protected backing identity changed')
        verify_backing_fd(backing, node, error, parent_mount=expected)

        report_stage('physical-btrfs-resample')
        fresh = observe_fd(parent, error)
        if fresh.kind != 'btrfs' or fresh.mount != expected:
            raise error('protected Btrfs backing filesystem changed')
        yield fresh

        report_stage('physical-btrfs-resample')
        current_parent = hold(root_fd(path.parent))
        if not parent_matches(current_parent):
            raise error('protected Btrfs backing filesystem changed')
        current_backing = hold(os.open(path.name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=current_parent))
        if not backing_matches(backing) or not backing_matches(current_backing):
            raise error('protected backing identity changed')

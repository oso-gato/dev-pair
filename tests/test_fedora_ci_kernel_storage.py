import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from textwrap import dedent
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import fedora_ci as ci
import fedora_ci_storage as storage
import platform_release_ci as platform_ci


class FedoraKernelStorageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.lease = Path(temporary.name)
        self.privileged = mock.Mock()
        self.storage = storage.KernelStorage(self.lease, self.privileged)

    def mount_in_namespace(self, script, *, pid=False):
        unshare = shutil.which('unshare')
        if not unshare:
            self.skipTest('private namespace tool unavailable')
        args = [unshare, '--user', '--map-root-user', '--mount', '--propagation', 'private']
        if pid:
            args += ['--pid', '--mount-proc', '--kill-child=SIGKILL']
        result = subprocess.run([*args, sys.executable, '-B', '-c', dedent(script), str(self.lease),
                                 str(ROOT / 'tools'), str(ROOT / 'tools/fedora_ci.py'), '--namespace-parent'],
                                capture_output=True, timeout=15)
        if result.returncode == 77 or (result.returncode and result.stderr.startswith(b'unshare:') and
                                       b'Operation not permitted' in result.stderr):
            self.skipTest('private user or mount namespace unavailable')
        self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_actual_fiemap_distinguishes_allocated_and_sparse_files(self):
        path = self.lease / 'backing'
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        try:
            os.ftruncate(fd, storage.MIB)
            with self.assertRaisesRegex(storage.StorageBlocked, 'extent'):
                storage.verify_extents(fd, storage.MIB)
            os.posix_fallocate(fd, 0, storage.MIB)
            os.fsync(fd)
            storage.verify_extents(fd, storage.MIB)
            self.assertGreaterEqual(os.fstat(fd).st_blocks * 512, storage.MIB)
        finally:
            os.close(fd)

    def test_physical_parent_reserve_is_required_before_either_allocation(self):
        fd = storage.open_directory(self.lease)
        try:
            mount = storage.fd_mount_id(fd)
            device = storage.device_name(os.fstat(fd).st_dev)
        finally:
            os.close(fd)
        row = (mount, device, Path('/'), Path('/'), ['rw'], [], 'ext4', ['rw'])
        initial = storage.HOST_RESERVE + storage.OVERHEAD_LIMIT + storage.OVERLAY_LIMIT + storage.PARENT_HEADROOM
        stat = SimpleNamespace(f_frsize=storage.BLOCK_BYTES, f_bavail=initial // storage.BLOCK_BYTES - 1, f_favail=100)
        with mock.patch.object(storage, 'mount_table', return_value=[row]), \
             mock.patch.object(storage, 'verify_native_device') as native, \
             mock.patch.object(storage.os, 'fstatvfs', return_value=stat), \
             mock.patch.object(self.storage.overhead, 'configure') as overhead, \
             mock.patch.object(self.storage.overlay, 'configure') as overlay:
            with self.assertRaisesRegex(storage.StorageBlocked, 'recovery reserve'):
                self.storage.configure()
            native.assert_called_once_with(device)
            overhead.assert_not_called()
            overlay.assert_not_called()
        self.assertFalse(self.storage.started)
        self.privileged.assert_not_called()

    def test_direct_device_reason_keeps_partition_disk_and_stacked_distinct(self):
        sysfs = self.lease / 'sys'
        sysfs.mkdir()
        disk = sysfs / 'nvme0n1'
        partition = disk / 'nvme0n1p1'
        partition.mkdir(parents=True)
        (partition / 'partition').touch()
        (sysfs / '259:0').symlink_to(disk)
        (sysfs / '259:1').symlink_to(partition)
        self.assertEqual(storage.native_device('259:1', sysfs), ('partition', 'missing-slaves'))
        slaves = disk / 'slaves'
        slaves.mkdir()
        self.assertEqual(storage.native_device('259:0', sysfs), ('disk', 'direct'))
        self.assertEqual(storage.native_device('259:1', sysfs), ('partition', 'direct'))
        with mock.patch.object(storage.os, 'scandir', side_effect=PermissionError):
            self.assertEqual(storage.native_device('259:1', sysfs), ('partition', 'slaves-unavailable'))
        (slaves / 'underlying').touch()
        self.assertEqual(storage.native_device('259:0', sysfs), ('disk', 'stacked-device'))
        self.assertEqual(storage.native_device('259:5', sysfs), ('unknown', 'sysfs-unavailable'))
        loop = sysfs / 'loop1'
        loop.mkdir()
        (sysfs / '7:1').symlink_to(loop)
        self.assertEqual(storage.native_device('7:1', sysfs), ('disk', 'loop'))
        for reason in ('missing-slaves', 'slaves-unavailable', 'stacked-device', 'loop'):
            with mock.patch.object(storage, 'native_device', return_value=('disk', reason)):
                with self.assertRaisesRegex(storage.StorageBlocked, reason):
                    storage.verify_native_device('259:0')

    def test_hosted_observer_reports_alias_and_thresholds_without_path_output(self):
        rows = [(*row[:6], 'ext4', row[7]) for row in storage.mount_table() if row[3] != Path('/mnt')]
        unit = storage.BLOCK_BYTES
        stat = SimpleNamespace(f_frsize=unit, f_bavail=storage.INITIAL_PARENT_FREE // unit,
                               f_favail=storage.PARENT_FREE_INODES, f_flag=0)
        with (mock.patch.object(storage, 'mount_table', return_value=rows),
              mock.patch.object(storage.os, 'fstatvfs', return_value=stat),
              mock.patch.object(storage, 'native_device', return_value=('disk', 'direct'))):
            report = storage.hosted_storage('/tmp')
            for part in ('scratch', 'runner_temp'):
                self.assertEqual((report[part]['free'], report[part]['inodes']), ('meets', 'meets'))
            self.assertEqual(report['scratch'], report['runner_temp'])
            self.assertEqual(report['resource'], {'status': 'unavailable', 'reason': 'resource-not-mounted'})
            stat.f_bavail -= 1
            stat.f_favail -= 1
            report = storage.hosted_storage('/tmp')
            self.assertEqual((report['scratch']['free'], report['scratch']['inodes']), ('below', 'below'))
        self.assertNotIn('/tmp', str(report))
        alias = self.lease / 'alias'
        alias.symlink_to('/tmp')
        with mock.patch.object(storage, 'mount_table', return_value=rows):
            report = storage.hosted_storage(str(alias))
            self.assertEqual(report['runner_temp']['status'], 'unavailable')
            self.assertNotIn(str(alias), str(report))

    def test_hosted_observer_does_not_open_unrecognized_mount(self):
        rows = [(*row[:6], 'ext4', row[7]) for row in storage.mount_table() if row[3] != Path('/mnt')]
        rows.append(('only-a-fixture', '0:3', Path('/'), Path('/mnt'), ['rw'], [], 'autofs', ['rw']))
        with (mock.patch.object(storage, 'mount_table', return_value=rows),
              mock.patch.object(storage, 'open_directory', wraps=storage.open_directory) as opened):
            result = storage.hosted_storage('')
        self.assertEqual(result['resource']['reason'], 'mount-filesystem-unavailable')
        self.assertNotIn('mnt', [call.args[0] for call in opened.call_args_list])

    def test_loop_detach_requires_exact_backing_and_no_overmount_or_live_mount(self):
        volume = self.storage.overhead
        volume.path.mkdir()
        volume.directory_identity = storage.identity(volume.path.lstat())
        volume.backing.touch(mode=0o600)
        volume.backing_identity = storage.identity(volume.backing.lstat())
        loop = ('/dev/loop253', '7:253')
        mounted = ('423', loop[1], Path('/'), volume.path, ['rw', 'nodev', 'nosuid'], [], 'ext4', ['rw'])
        volume.mount_id = mounted[0]
        foreign = (*mounted[:3], volume.path / 'foreign', *mounted[4:])
        with mock.patch.object(storage, 'mount_table', return_value=[mounted, foreign]):
            with self.assertRaisesRegex(storage.StorageBlocked, 'active mount'):
                volume.release()
        self.privileged.assert_not_called()
        with mock.patch.object(storage, 'mount_table', return_value=[mounted]), \
             mock.patch.object(volume, 'associated_loop', return_value=('/dev/loop254', '7:254')):
            with self.assertRaisesRegex(storage.StorageBlocked, 'mount identity changed'):
                volume.release()
        self.privileged.assert_not_called()
        with mock.patch.object(storage, 'mount_table', side_effect=[[mounted], []]), \
             mock.patch.object(volume, 'associated_loop', side_effect=[loop, loop, loop]):
            with self.assertRaisesRegex(storage.StorageBlocked, 'detach is unresolved'):
                volume.release()
        self.assertEqual(self.privileged.call_args_list, [
            mock.call('/usr/bin/umount', '-i', '-n', '--', str(volume.path)),
            mock.call('/usr/sbin/losetup', '--detach', '--', loop[0]),
        ])
        self.assertTrue(volume.backing.exists())
        self.assertTrue(volume.path.exists())

    def test_volume_provisions_fixed_full_backing_and_disables_discard(self):
        volume = storage.Volume(self.lease, 'fixture', storage.MIB, 64, self.privileged)
        loop = ('/dev/loop252', '7:252')
        mounted = ('424', loop[1], Path('/'), volume.path, ['rw', 'nodev', 'nosuid'], [], 'ext4', ['rw'])

        def privileged(command, *args, **kwargs):
            self.assertGreaterEqual(volume.backing.stat().st_blocks * 512, volume.size)
            return loop[0].encode() if command == '/usr/sbin/losetup' else b''

        self.privileged.side_effect = privileged
        with (
            mock.patch.object(volume, 'associated_loop', side_effect=[None, loop]),
            mock.patch.object(storage, 'mount_table', return_value=[mounted]),
            mock.patch.object(volume, 'observe') as observe,
        ):
            volume.configure()
        self.assertEqual(volume.mount_id, mounted[0])
        self.assertEqual(volume.backing.stat().st_size, volume.size)
        attach, mkfs, mount, *_ = self.privileged.call_args_list
        self.assertEqual(attach.args[-4:], ('--sizelimit', str(volume.size), '--', str(volume.backing)))
        self.assertIn('nodiscard,lazy_itable_init=0,lazy_journal_init=0', mkfs.args)
        self.assertIn('rw,nodev,nosuid,nodiscard', mount.args)
        observe.assert_called_once_with([mounted])

    def test_real_kernel_split_caps_charge_unlinked_bytes_and_inodes(self):
        self.mount_in_namespace('''
            import ctypes
            import errno
            import os
            from pathlib import Path
            import sys

            lease = Path(sys.argv[1])
            overhead, overlay = lease / 'overhead', lease / 'overlay'
            overhead.mkdir()
            overlay.mkdir()
            libc = ctypes.CDLL(None, use_errno=True)
            for path in (overhead, overlay):
                result = libc.mount(b'tmpfs', os.fsencode(path), b'tmpfs', 6, b'size=64k,nr_inodes=8')
                if result:
                    err = ctypes.get_errno()
                    if err in (errno.EACCES, errno.EPERM, errno.ENOSYS):
                        sys.exit(77)
                    raise OSError(err, os.strerror(err))
            available = lambda path: os.statvfs(path).f_bavail
            baseline = available(overlay)
            with open(overhead / 'unlinked-spool', 'wb', buffering=0) as spool:
                (overhead / 'unlinked-spool').unlink()
                spool.write(b'a' * 65536)
                assert available(overhead) == 0
                assert available(overlay) == baseline
                try:
                    spool.write(b'a')
                except OSError as error:
                    assert error.errno == errno.ENOSPC
                else:
                    raise AssertionError('unlinked file escaped the bound')
            assert available(overhead) > 0
            for inode in range(os.statvfs(overlay).f_favail):
                (overlay / str(inode)).touch(exist_ok=False)
            assert os.statvfs(overlay).f_favail == 0
            assert available(overhead) > 0 and available(overlay) == baseline
            try:
                (overlay / 'extra').touch(exist_ok=False)
            except OSError as error:
                assert error.errno == errno.ENOSPC
            else:
                raise AssertionError('inode limit was unenforced')
        ''')

    def test_namespace_cleanup_stops_an_owned_detached_process_before_unmount(self):
        self.mount_in_namespace('''
            import os
            from pathlib import Path
            import signal
            import subprocess
            import sys

            assert os.getpid() == 1
            tool = Path(sys.argv[2]) / 'fedora_ci_storage.py'
            sleeper = subprocess.Popen([sys.executable, '-B', '-c', 'import time; time.sleep(60)'],
                                       start_new_session=True)
            namespace = os.readlink('/proc/self/ns/pid')
            subprocess.run([sys.executable, '-B', str(tool), 'stop-children', namespace], check=True, timeout=4)
            assert sleeper.wait(timeout=2) == -signal.SIGKILL
            assert not (Path('/proc') / str(sleeper.pid)).exists()
        ''', pid=True)

    def test_native_command_samples_kernel_without_calling_recursive_scanner(self):
        probe = ci.Probe('a' * 40, self.lease)
        sample = {'parent_free_bytes': storage.HOST_RESERVE,
                  'overhead': {'available_bytes': ci.fedora_oci.UNLINKED_RESERVE - 1}, 'overlay': {}}
        with mock.patch.object(ci, 'measure_storage', side_effect=AssertionError('recursive scan reached')), \
                mock.patch.object(probe.storage, 'observe', return_value=sample) as observe:
            self.assertEqual(probe.bounded([sys.executable, '-c', 'print("kernel fixture")'], 5, 'fixture'),
                             b'kernel fixture\n')
            self.assertGreaterEqual(observe.call_count, 1)
            self.assertEqual(probe.report['kernel_storage_last_sample'], sample)
            probe.image_copy_active = True
            with self.assertRaisesRegex(ci.Blocked, 'unlinked spool reserve'):
                probe.storage_measurement()
            self.assertIs(probe.storage_measurement(live=True), sample)
            self.assertTrue(probe.image_copy_active)

    def test_vm_only_mounts_overlay_for_creation_and_boot(self):
        probe = ci.Probe('a' * 40, self.lease)
        overlay = '--volume=' + str(probe.overlay) + ':/overlay:rw'
        overhead = '--volume=' + str(probe.root / 'disks') + ':/disks:rw'
        self.assertNotIn(overlay, probe.run_args('/usr/bin/genisoimage'))
        self.assertIn(overlay, probe.run_args('/usr/bin/qemu-img', overlay=True))
        self.assertIn(overlay, probe.run_args('/usr/bin/python3', vm=True))
        self.assertIn(overhead, probe.run_args('/usr/bin/python3', vm=True))
        self.assertNotEqual(probe.overlay, probe.root / 'disks')

    def test_outer_runner_enters_private_namespaces_with_only_declared_environment(self):
        with (
            mock.patch.object(Path, 'is_file', return_value=True),
            mock.patch.dict(os.environ, {'GITHUB_RUN_ID': '123', 'GITHUB_TOKEN': 'sentinel'}, clear=True),
            mock.patch.object(ci.subprocess, 'run', return_value=subprocess.CompletedProcess([], 2)) as invoke,
        ):
            self.assertEqual(ci.run_in_private_mount_namespace('a' * 40, 'maintenance'), 2)
        args = invoke.call_args.args[0]
        for value in ('--mount', '--pid', '--mount-proc', '--kill-child=SIGKILL', '--pdeathsig=keep', 'GITHUB_RUN_ID=123'):
            self.assertIn(value, args)
        self.assertNotIn('GITHUB_TOKEN', ' '.join(args))
        self.assertNotIn('GITHUB_TOKEN', invoke.call_args.kwargs['env'])
        self.assertEqual(invoke.call_args.kwargs['timeout'], ci.CONTROLLER_SECONDS + 5)

    def test_cleanup_preserves_storage_when_owned_process_exit_is_unproved(self):
        probe = ci.Probe('a' * 40, self.lease)
        probe.storage.started = True
        with mock.patch.object(probe, 'reconcile_processes', side_effect=ci.Blocked('owned process still runs')), \
                mock.patch.object(probe.storage, 'release') as release, \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ci.Blocked, 'still runs'):
                probe.cleanup()
        release.assert_not_called()
        self.assertTrue(self.lease.is_dir())


class HostedMapperTests(unittest.TestCase):
    device = '253:7'

    def status(self, *, target=b'linear', text=None, flags=None, count=1):
        if text is None:
            text = b'target_name=linear,target_version=1.4.0,device_name=259:1,start=8;\0'
        raw = storage.dm_request(self.device)
        size = 312 + 40 + len(text)
        fields = (4, 48, 0, size, 312, count, 1,
                  storage.DM_READ | storage.DM_ACTIVE if flags is None else flags,
                  12, 0, storage.dm_device(253, 7))
        storage.DM_HEADER.pack_into(raw, 0, *fields)
        storage.DM_TARGET.pack_into(raw, 312, 0, 4096, 0, (size - 312 + 7) & ~7, target.ljust(16, b'\0'))
        raw[352:size] = text
        return raw

    def test_fixed_ima_request_and_single_live_target_decoder(self):
        raw = storage.dm_request(self.device)
        flags = (1 << 19) | (1 << 11) | (1 << 15)
        self.assertEqual(storage.DM_TABLE_STATUS, 0xC138FD0C)
        self.assertEqual(len(raw), 16384)
        self.assertEqual(storage.DM_HEADER.unpack_from(raw),
                         (4, 48, 0, 16384, 312, 0, 0, flags, 0, 0, (253 << 8) | 7))
        self.assertEqual(raw[48:], bytes(16384 - 48))
        self.assertEqual(storage.dm_status(self.status(), self.device), (12, 4096, '1.4.0', '259:1', 8))
        for target, expected in ((b'thin-pool', 'thin'), (b'striped', 'striped'), (b'crypt', 'crypt'),
                                 (b'snapshot-origin', 'snapshot'), (b'unrecognized', 'other')):
            with self.subTest(target=target), self.assertRaisesRegex(storage.StorageBlocked, '^' + expected + '$'):
                storage.dm_status(self.status(target=target, text=b'unreported metadata\0'), self.device)
        for flags in (storage.DM_READ, *(storage.DM_READ | storage.DM_ACTIVE | additional for additional in
                                          (1 << 0, 1 << 1, 1 << 6, 1 << 8, 1 << 17, 1 << 18))):
            with self.subTest(flags=flags), self.assertRaisesRegex(storage.StorageBlocked, '^state$'):
                storage.dm_status(self.status(flags=flags), self.device)
        with self.assertRaisesRegex(storage.StorageBlocked, '^multiple$'):
            storage.dm_status(self.status(count=2), self.device)
        with self.assertRaisesRegex(storage.StorageBlocked, '^layout$'):
            storage.dm_status(self.status(text=b'truncated\0'), self.device)

    def test_live_read_uses_one_fixed_control_ioctl_and_wipes_raw_result(self):
        control = SimpleNamespace(st_mode=stat.S_IFCHR | 0o600, st_uid=0, st_rdev=os.makedev(10, 236))
        request = storage.dm_request(self.device)
        captured = []

        def kernel_reply(fd, request_code, data):
            self.assertEqual((fd, request_code, data), (22, 0xC138FD0C, request))
            data[:] = self.status()
            captured.append(data)

        credential_steps = []

        def geometry_after_drop(*_args):
            self.assertEqual(credential_steps, [('groups', []), ('gid', (1000,)*3), ('uid', (1000,)*3)])
            return (1, 2)

        with (mock.patch.object(storage, 'fixed_scalar', return_value=b'10:236') as device,
              mock.patch.object(storage, 'block_link', return_value=Path('/sys/devices/virtual/block/dm-7')),
              mock.patch.object(storage, 'native_device', return_value=('disk', 'device-mapper')) as device_type,
              mock.patch.object(storage, 'open_directory', return_value=21) as directory,
              mock.patch.object(storage.os, 'stat', return_value=control),
              mock.patch.object(storage.os, 'open', return_value=22) as opened,
              mock.patch.object(storage.os, 'fstat', return_value=control),
              mock.patch.object(storage.os, 'close') as close,
              mock.patch.object(storage.os, 'setgroups', side_effect=lambda groups: credential_steps.append(('groups', groups))),
              mock.patch.object(storage.os, 'setresgid', side_effect=lambda *group: credential_steps.append(('gid', group))),
              mock.patch.object(storage.os, 'setresuid', side_effect=lambda *user: credential_steps.append(('uid', user))),
              mock.patch.object(storage.os, 'getgroups', return_value=[]),
              mock.patch.object(storage.os, 'getresuid', return_value=(1000,)*3),
              mock.patch.object(storage.os, 'getresgid', return_value=(1000,)*3),
              mock.patch.object(storage.fcntl, 'ioctl', side_effect=kernel_reply) as invoke,
              mock.patch.object(storage, 'linear_geometry', side_effect=geometry_after_drop) as geometry):
            self.assertRegex(storage.live_linear(self.device, 1000, 1000), r'^[0-9a-f]{64}$')
            device_type.return_value = ('partition', 'device-mapper')
            with self.assertRaisesRegex(storage.StorageBlocked, '^topology$'):
                storage.live_linear(self.device, 1000, 1000)
            directory.assert_called_once_with('/dev/mapper')
            self.assertEqual(str(device.call_args.args[0]), '/sys/class/misc/device-mapper/dev')
            opened.assert_called_once_with('control', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=21)
            invoke.assert_called_once()
            self.assertEqual(captured, [bytes(16384)])
            geometry.assert_called_once_with(self.device, (12, 4096, '1.4.0', '259:1', 8))
            self.assertEqual(close.call_args_list, [mock.call(22), mock.call(21)])

    def test_terminal_geometry_and_holder_requirements(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        sysfs = root / 'dev-block'
        sysfs.mkdir()
        mapper, disk = root / 'dm-7', root / 'nvme0n1'
        leaf = disk / 'nvme0n1p1'
        disk.mkdir()
        for node, device, seq, size in ((mapper, self.device, 12, 4096),
                                        (disk, '259:0', 90, 10000), (leaf, '259:1', None, 4104)):
            node.mkdir(exist_ok=True)
            (node / 'holders').mkdir()
            (node / 'slaves').mkdir()
            for name, value in (('dev', device), ('ro', 0), ('diskseq', seq), ('size', size)):
                if value is not None:
                    (node / name).write_text(str(value) + '\n')
            (sysfs / device).symlink_to(node)
        (leaf / 'partition').write_text('1\n')
        (leaf / 'start').write_text('1000\n')
        (mapper / 'slaves' / leaf.name).symlink_to(leaf)
        (leaf / 'holders' / mapper.name).symlink_to(mapper)
        status = storage.dm_status(self.status(), self.device)
        measured = storage.linear_geometry(self.device, status, sysfs)
        self.assertEqual(measured[-3:], (4104, 1000, 8))
        for path, new in ((disk / 'diskseq', '91\n'), (leaf / 'start', '1001\n')):
            old = path.read_text()
            path.write_text(new)
            self.assertNotEqual(storage.linear_geometry(self.device, status, sysfs), measured)
            path.write_text(old)
        with self.assertRaisesRegex(storage.StorageBlocked, 'topology'):
            storage.linear_geometry(self.device, (*status[:-1], 9), sysfs)
        extra = disk / 'holders' / 'competitor'
        extra.symlink_to(mapper)
        with self.assertRaisesRegex(storage.StorageBlocked, 'topology'):
            storage.linear_geometry(self.device, status, sysfs)
        extra.unlink()
        (mapper / 'slaves' / leaf.name).unlink()
        (mapper / 'slaves' / disk.name).symlink_to(disk)
        (disk / 'holders' / mapper.name).symlink_to(mapper)
        self.assertEqual(storage.linear_geometry(self.device, (*status[:3], '259:0', 5904), sysfs)[-3:], (10000, 0, 5904))

    def test_mapper_binding_change_blocks_next_allocation_and_cleanup(self):
        lease = Path(self.enterContext(tempfile.TemporaryDirectory()))
        fd = storage.open_directory(lease)
        mount = storage.fd_mount_id(fd)
        os.close(fd)
        rows = [(mount, storage.device_name(lease.stat().st_dev), Path('/'), Path('/'), ['rw'], [], 'ext4', ['rw'])]
        fs = SimpleNamespace(f_frsize=4096, f_bavail=storage.INITIAL_PARENT_FREE // 4096, f_favail=4, f_flag=0)
        for fault in ('b'*64, storage.StorageBlocked('state'), OSError('unavailable')):
            with self.subTest(fault=type(fault).__name__):
                helper = mock.Mock(side_effect=['a'*64, fault, 'a'*64])
                kernel = storage.KernelStorage(lease, mock.Mock(), helper)
                self.addCleanup(kernel.close_mapper)
                with (mock.patch.object(storage, 'mount_table', return_value=rows),
                      mock.patch.object(storage, 'verify_native_device', side_effect=storage.MapperParent),
                      mock.patch.object(storage.os, 'fstatvfs', return_value=fs),
                      mock.patch.object(kernel.overhead, 'configure') as overhead,
                      mock.patch.object(kernel.overlay, 'configure') as overlay,
                      mock.patch.object(kernel.overhead, 'release') as release):
                    with self.assertRaises((storage.StorageBlocked, OSError)):
                        kernel.configure()
                    overhead.assert_called_once()
                    overlay.assert_not_called()
                    self.assertEqual(storage.identity(os.fstat(kernel.mapper_fd)), kernel.lease_identity)
                    self.assertEqual(helper.call_args.args, (lease, kernel.lease_identity, mount, None))
                    with self.assertRaisesRegex(storage.StorageBlocked, 'binding changed'):
                        kernel.release()
                    self.assertEqual(helper.call_count, 2)
                    release.assert_not_called()

    def test_mapper_drift_reaps_processes_before_preserving_owned_storage(self):
        lease = Path(self.enterContext(tempfile.TemporaryDirectory()))
        probe = ci.Probe('a'*40, lease)
        probe.storage.mapper_fd = storage.open_directory(lease)
        descriptor = probe.storage.mapper_fd
        probe.storage.mapper_binding = 'a'*64
        probe.storage.started = probe.engine_activity = True
        with (mock.patch.object(probe.storage, 'parent_free', side_effect=storage.StorageBlocked('linear mapper binding changed')),
              mock.patch.object(probe, 'reconcile_processes') as reconcile,
              mock.patch.object(probe.storage, 'release') as release,
              mock.patch.object(probe.storage, 'verify_engine_mount') as verify):
            with self.assertRaisesRegex(storage.StorageBlocked, 'binding changed'):
                probe.cleanup()
            reconcile.assert_called_once()
            release.assert_not_called()
            verify.assert_not_called()
            self.assertTrue(lease.exists())
            with self.assertRaises(OSError):
                os.fstat(descriptor)

    def test_cleanup_late_refusal_or_missing_lease_still_reaps_without_deleting(self):
        for missing in (False, True):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as directory:
                lease = Path(directory) / 'lease'
                lease.mkdir()
                probe = ci.Probe('a'*40, lease)
                probe.storage.mapper_fd = storage.open_directory(lease)
                probe.storage.mapper_binding = 'a'*64
                probe.storage.started = probe.engine_activity = True
                if missing:
                    lease.rename(lease.with_suffix('.preserved'))
                with (mock.patch.object(probe.storage, 'parent_free'),
                      mock.patch.object(probe.storage, 'verify_engine_mount', side_effect=storage.StorageBlocked('state')),
                      mock.patch.object(probe, 'reconcile_processes') as reconcile,
                      mock.patch.object(probe.storage, 'release') as release,
                      mock.patch.object(ci.subprocess, 'run') as engine):
                    with self.assertRaises(FileNotFoundError if missing else storage.StorageBlocked):
                        probe.cleanup()
                    reconcile.assert_called_once()
                    engine.assert_not_called()
                    release.assert_not_called()

    def test_interrupted_copy_rechecks_processes_after_successful_or_failed_engine_cleanup(self):
        for failing in (None, 'rm', 'ps'):
            with self.subTest(failing=failing), tempfile.TemporaryDirectory() as directory:
                lease = Path(directory) / 'lease'
                lease.mkdir()
                probe = ci.Probe('a'*40, lease)
                probe.storage.mapper_fd = storage.open_directory(lease)
                probe.storage.mapper_binding = 'a'*64
                probe.storage.started = probe.image_copy_active = probe.engine_activity = True
                events, owned = [], {'copy'}

                def reconcile(**_options):
                    events.append('reap')
                    owned.clear()

                def engine(argv, **_options):
                    action = 'rm' if 'rm' in argv else 'ps'
                    events.append(action)
                    owned.add(action + '-helper')
                    if action == 'ps' and action == failing:
                        raise OSError('fixture inventory refusal')
                    return subprocess.CompletedProcess(argv, int(action == failing), b'', b'')

                def release():
                    self.assertFalse(owned)
                    events.append('release')

                with (mock.patch.object(probe.storage, 'parent_free'),
                      mock.patch.object(probe.storage, 'verify_engine_mount'),
                      mock.patch.object(probe, 'reconcile_processes', side_effect=reconcile),
                      mock.patch.object(ci.subprocess, 'run', side_effect=engine),
                      mock.patch.object(probe.storage, 'release', side_effect=release),
                      contextlib.redirect_stdout(io.StringIO())):
                    if failing is None:
                        probe.cleanup()
                        self.assertEqual(events, ['reap', 'rm', 'ps', 'reap', 'release'])
                        self.assertFalse(lease.exists())
                    else:
                        with self.assertRaises((ci.Blocked, OSError)):
                            probe.cleanup()
                        self.assertEqual(events, ['reap', 'rm', 'reap'] if failing == 'rm' else ['reap', 'rm', 'ps', 'reap'])
                        self.assertTrue(lease.is_dir())

    def test_controller_alarm_during_mapped_proof_latches_before_cleanup(self):
        for interrupted in ('mount_table', 'open_directory'):
            with self.subTest(interrupted=interrupted), tempfile.TemporaryDirectory() as directory:
                lease = Path(directory) / 'lease'
                lease.mkdir()
                probe = ci.Probe('a'*40, lease)
                fd = storage.open_directory(lease)
                row = (storage.fd_mount_id(fd), storage.device_name(os.fstat(fd).st_dev), Path('/'), Path('/'),
                       ['rw'], [], 'ext4', ['rw'])
                os.close(fd)
                with (mock.patch.object(storage, 'mount_table', return_value=[row]),
                      mock.patch.object(storage, 'verify_native_device', side_effect=storage.MapperParent),
                      mock.patch.object(probe.storage, 'measure_mapper', return_value='a'*64) as measure,
                      mock.patch.object(probe, 'reconcile_processes') as reconcile,
                      mock.patch.object(probe.storage.overlay, 'release') as overlay,
                      mock.patch.object(probe.storage.overhead, 'release') as overhead):
                    probe.storage.parent_free(reserve=False)
                    probe.storage.started = True

                    def alarm(*_args):
                        signal.raise_signal(signal.SIGALRM)
                        self.fail('controller alarm did not interrupt proof')

                    with (mock.patch.object(storage, interrupted, side_effect=alarm),
                          self.assertRaisesRegex(ci.Blocked, 'phase wall-time budget')):
                        with ci.deadline(5):
                            probe.storage.observe()
                    self.assertTrue(probe.storage.mapper_changed)
                    with self.assertRaisesRegex(storage.StorageBlocked, 'binding changed'):
                        probe.cleanup()
                    reconcile.assert_called_once()
                    measure.assert_called_once()
                    overlay.assert_not_called()
                    overhead.assert_not_called()
                    self.assertTrue(lease.is_dir())

    def test_mapped_capacity_refusal_preserves_the_verified_binding(self):
        lease = Path(self.enterContext(tempfile.TemporaryDirectory()))
        fd = storage.open_directory(lease)
        row = (storage.fd_mount_id(fd), storage.device_name(os.fstat(fd).st_dev), Path('/'), Path('/'),
               ['rw'], [], 'ext4', ['rw'])
        os.close(fd)
        kernel = storage.KernelStorage(lease, mock.Mock(), mock.Mock(return_value='a'*64))
        self.addCleanup(kernel.close_mapper)
        fs = SimpleNamespace(f_frsize=4096, f_bavail=0, f_favail=4, f_flag=0)
        with (mock.patch.object(storage, 'mount_table', return_value=[row]),
              mock.patch.object(storage, 'verify_native_device', side_effect=storage.MapperParent),
              mock.patch.object(storage.os, 'fstatvfs', return_value=fs)):
            with self.assertRaisesRegex(storage.StorageBlocked, 'reserve insufficient'):
                kernel.parent_free()
            self.assertEqual(kernel.mapper_binding, 'a'*64)
            self.assertFalse(kernel.mapper_changed)
            self.assertEqual(kernel.parent_free(reserve=False), 0)

    def test_mapper_vm_report_closes_descriptors_and_preserves_fifo_names(self):
        lease = Path(self.enterContext(tempfile.TemporaryDirectory()))
        probe = ci.Probe('a'*40, lease)
        probe.storage.mapper_binding = 'a'*64
        probe.image = 'synthetic'
        disks = probe.root / 'disks'
        disks.mkdir(parents=True)
        descriptors = []

        def refused(_args, *, report_pipe, **_options):
            descriptors.extend((report_pipe.reader, report_pipe.keeper))
            probe.storage.mapper_changed = True
            raise storage.StorageBlocked('state')

        with (mock.patch.object(probe, 'storage_measurement'),
              mock.patch.object(probe, 'helper', side_effect=refused),
              mock.patch.object(ci.os, 'access', return_value=False)):
            with self.assertRaisesRegex(storage.StorageBlocked, '^state$'):
                probe.boot()
        self.assertEqual(sorted(path.name for path in disks.iterdir()), ['result.in', 'result.out'])
        self.assertTrue(all(stat.S_ISFIFO(path.lstat().st_mode) for path in disks.iterdir()))
        for fd in descriptors:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_report_pipe_creation_failure_respects_name_custody(self):
        for mapped in (False, True):
            with self.subTest(mapped=mapped), tempfile.TemporaryDirectory() as directory:
                base = Path(directory)
                mkfifo = os.mkfifo

                def partial(path, mode):
                    if path.name == 'result.out':
                        raise OSError('fixture second FIFO refusal')
                    mkfifo(path, mode)

                with mock.patch.object(ci.os, 'mkfifo', side_effect=partial):
                    with self.assertRaisesRegex(OSError, 'second FIFO'):
                        with ci.ReportPipe(base, retire_paths=not mapped):
                            self.fail('incomplete FIFO pair entered')
                self.assertEqual((base / 'result.in').is_fifo(), mapped)

    def test_final_mapper_lease_rmdir_refuses_a_reused_path(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        lease = base / 'lease'
        lease.mkdir()
        probe = ci.Probe('a'*40, lease)
        probe.storage.mapper_fd = storage.open_directory(lease)
        probe.storage.mapper_binding = 'a'*64
        probe.storage.started = True
        original = base / 'original-lease'

        def replace_lease():
            lease.rename(original)
            lease.mkdir()

        with (mock.patch.object(probe.storage, 'parent_free') as proof,
              mock.patch.object(probe.storage, 'release', side_effect=replace_lease),
              mock.patch.object(probe, 'reconcile_processes') as reconcile):
            with self.assertRaisesRegex(ci.Blocked, 'scratch identity changed'):
                probe.cleanup()
            self.assertEqual(proof.call_count, 2)
            reconcile.assert_called_once()
        self.assertTrue(lease.is_dir() and original.is_dir())
        self.assertTrue(probe.storage.mapper_changed)

    def test_pre_copy_refusal_preserves_both_workspace_leases_before_any_engine_or_delete(self):
        lease = Path(self.enterContext(tempfile.TemporaryDirectory()))
        probe = ci.Probe('a'*40, lease)
        probe.root.mkdir()
        fd = storage.open_directory(lease)
        mount = storage.fd_mount_id(fd)
        os.close(fd)
        row = (mount, storage.device_name(lease.stat().st_dev), Path('/'), Path('/'), ['rw'], [], 'ext4', ['rw'])
        with (mock.patch.object(storage, 'mount_table', return_value=[row]),
              mock.patch.object(storage, 'verify_native_device', side_effect=storage.MapperParent),
              mock.patch.object(probe.storage, 'measure_mapper',
                                side_effect=['a'*64, storage.StorageBlocked('state'), 'a'*64]) as measured,
              mock.patch.object(ci, 'download'),
              mock.patch.object(ci.fedora_oci, 'verified', return_value=contextlib.nullcontext((Path('/unused'), {}))),
              mock.patch.object(ci.fedora_oci, 'import_image', side_effect=lambda engine, _source: engine('load')),
              mock.patch.object(ci.shutil, 'disk_usage', return_value=SimpleNamespace(free=10**12)),
              mock.patch.object(ci, 'run_small') as direct, mock.patch.object(probe, 'bounded') as launch,
              mock.patch.object(probe, 'reconcile_processes') as reconcile):
            probe.storage.parent_free(reserve=False)
            probe.storage.started = True
            self.addCleanup(probe.storage.close_mapper)
            with self.assertRaisesRegex(storage.StorageBlocked, 'binding changed'):
                probe.tooling()
            self.assertTrue(probe.storage.mapper_changed)
            for name in ('image-copy', 'verification-work'):
                self.assertTrue((probe.root / name).is_dir())
                self.assertTrue((probe.root / (name + '-owner.json')).is_file())
            with self.assertRaisesRegex(storage.StorageBlocked, 'binding changed'):
                probe.cleanup()
            reconcile.assert_called_once()
            direct.assert_not_called()
            launch.assert_not_called()
            self.assertEqual(measured.call_count, 2)

    def test_nested_network_inspection_and_kvm_fallback_are_guarded(self):
        probe = ci.Probe('a'*40, Path(self.enterContext(tempfile.TemporaryDirectory())))
        probe.storage.mapper_binding = 'a'*64
        probe.image = 'synthetic'
        end = ci.time.monotonic() + 1
        reports = [json.dumps([{'HostConfig': {'NetworkMode': 'slirp4netns'}, 'State': {'Pid': 2}}]).encode(),
                   b'net:[private fixture]']
        with (mock.patch.object(ci, 'run_small', side_effect=reports) as invoke,
              mock.patch.object(probe.storage, 'parent_free') as parent):
            probe.observe_vm_network(operation_end=end)
            self.assertEqual(parent.call_args_list, [mock.call(reserve=True, end=end)]*2)
            self.assertTrue(all(0 < call.kwargs['timeout'] <= 1 for call in invoke.call_args_list))
        with (mock.patch.object(Path, 'exists', return_value=True),
              mock.patch.object(ci.os, 'access', return_value=True),
              mock.patch.object(Path, 'stat', return_value=SimpleNamespace(st_gid=1000)),
              mock.patch.object(probe, 'storage_measurement'),
              mock.patch.object(probe, 'helper', side_effect=ci.Blocked('KVM init failed')),
              mock.patch.object(probe.storage, 'parent_free', side_effect=storage.StorageBlocked('state')),
              mock.patch.object(ci.subprocess, 'run') as act):
            with self.assertRaisesRegex(storage.StorageBlocked, '^state$'):
                probe.boot()
            act.assert_not_called()

    def test_only_labelled_role_controller_can_use_mapper(self):
        lease = Path(self.enterContext(tempfile.TemporaryDirectory()))
        fd = storage.open_directory(lease)
        mount = storage.fd_mount_id(fd)
        os.close(fd)
        row = (mount, storage.device_name(lease.stat().st_dev), Path('/'), Path('/'), ['rw'], [], 'ext4', ['rw'])
        fs = SimpleNamespace(f_frsize=4096, f_bavail=storage.INITIAL_PARENT_FREE // 4096, f_favail=4, f_flag=0)
        release = mock.Mock()
        release.report_identity.return_value = ('.github/workflows/platform-release.yml', {})
        with (mock.patch.object(ci.Probe, 'measure_mapper', return_value='a'*64) as measure,
              mock.patch.object(storage, 'mount_table', return_value=[row]),
              mock.patch.object(storage, 'verify_native_device', side_effect=storage.MapperParent('device-mapper')),
              mock.patch.object(storage.os, 'fstatvfs', return_value=fs)):
            outer = platform_ci.OuterStorage(lease, mock.Mock())
            for protected in (outer, *(ci.Probe('a'*40, lease, role, release=release).storage for role in ci.SCENARIOS)):
                with self.assertRaisesRegex(storage.MapperParent, 'device-mapper'):
                    protected.configure()
                self.assertFalse(protected.started)
            measure.assert_not_called()
            for role in ci.SCENARIOS:
                probe = ci.Probe('a'*40, lease, role)
                self.addCleanup(probe.storage.close_mapper)
                probe.storage.parent_free()
            self.assertEqual(measure.call_count, 2)

    def test_mapper_dependent_child_checks_before_spawn_and_at_its_own_cutoff(self):
        lease = Path(self.enterContext(tempfile.TemporaryDirectory()))
        probe = ci.Probe('a'*40, lease)
        probe.storage.mapper_binding = 'a'*64
        cmd = [sys.executable, '-c', 'print("dependent fixture")']
        with (mock.patch.object(probe, 'storage_measurement', side_effect=storage.StorageBlocked('state')),
              mock.patch.object(ci.subprocess, 'Popen') as launch):
            with self.assertRaisesRegex(storage.StorageBlocked, 'state'):
                probe.bounded(cmd, 2, 'fixture')
            launch.assert_not_called()

        deadlines, clock = [], 100.0

        def observe(*, live, mapper_end):
            nonlocal clock
            self.assertTrue(live)
            deadlines.append(mapper_end)
            if len(deadlines) == 2:
                clock = 102.0

        with (mock.patch.object(probe, 'storage_measurement', side_effect=observe),
              mock.patch.object(ci, 'time', SimpleNamespace(monotonic=lambda: clock))):
            with self.assertRaisesRegex(ci.Blocked, 'deadline exceeded after dependent child'):
                probe.bounded(cmd, 2, 'fixture')
        self.assertEqual(deadlines, [102.0, 102.0])

    def test_root_wrapper_uses_exact_sealed_source_and_projected_output(self):
        if not hasattr(storage.fcntl, 'F_SEAL_WRITE'):
            self.skipTest('file seals unavailable in this interpreter')
        lease = Path(self.enterContext(tempfile.TemporaryDirectory()))
        probe = ci.Probe('a'*40, lease)
        self.addCleanup(lambda: probe.mapper_helper.close() if probe.mapper_helper is not None else None)
        source = Path(storage.__file__).read_bytes()
        evil = b'PRIVATE: discarded payload\n'
        replies = iter((b'linear ' + b'1'*64 + b'\n', evil, b'thin\n', b'x'*200))

        def write_reply(argv, **options):
            reply = options['stdout']
            self.assertEqual(os.fstat(reply).st_size, 128)
            seals = storage.fcntl.F_SEAL_GROW | storage.fcntl.F_SEAL_SHRINK | storage.fcntl.F_SEAL_SEAL
            self.assertEqual(storage.fcntl.fcntl(reply, storage.fcntl.F_GET_SEALS), seals)
            data = next(replies)
            self.assertEqual(os.write(reply, data[:128]), min(len(data), 128))
            if len(data) > 128:
                with self.assertRaises(OSError):
                    os.write(reply, data[128:])
            return subprocess.CompletedProcess(argv, 0)

        with (mock.patch.object(ci, 'run_small', return_value=source) as inspect_source,
              mock.patch.object(ci.os, 'getpid', return_value=1),
              mock.patch.object(ci.os, 'getuid', return_value=1000),
              mock.patch.object(ci.subprocess, 'run', side_effect=write_reply) as invoke):
            end = ci.time.monotonic() + 1
            self.assertEqual(probe.measure_mapper(lease, probe.scratch_identity, '90', end), '1'*64)
            self.assertLessEqual(invoke.call_args.kwargs['timeout'], 1)
            for reason in ('unavailable', 'thin', 'unavailable'):
                with self.assertRaisesRegex(storage.StorageBlocked, reason) as caught:
                    probe.measure_mapper(lease, probe.scratch_identity, '90')
                self.assertNotIn('PRIVATE', str(caught.exception))
                self.assertEqual(probe.report['kernel_storage_mapper'], reason)
            inspect_source.assert_called_once()
            self.assertEqual(inspect_source.call_args.args[0][-2:], ['blob', 'a'*40 + ':tools/fedora_ci_storage.py'])
            for call in invoke.call_args_list:
                argv = call.args[0]
                self.assertEqual(argv[5:14], ['/usr/bin/env', '-i', 'PATH=/usr/bin:/bin', 'LANG=C.UTF-8',
                                              '/usr/bin/python3', '-IBS', '/proc/self/fd/0', 'measure-linear', str(lease)])
                self.assertEqual(call.kwargs['stderr'], subprocess.DEVNULL)
                self.assertLessEqual(call.kwargs['timeout'], 2)
                self.assertEqual(storage.fcntl.fcntl(call.kwargs['stdin'], storage.fcntl.F_GET_SEALS), storage.mapper_seals())
            self.assertNotIn('1'*64, json.dumps(probe.report))

    def test_optional_seals_fail_closed_only_on_the_mapper_path(self):
        probe = ci.Probe('a'*40, Path(self.enterContext(tempfile.TemporaryDirectory())))
        with (mock.patch.object(storage, 'mapper_seals', side_effect=AttributeError),
              mock.patch.object(ci.os, 'getpid', return_value=1),
              mock.patch.object(ci.os, 'getuid', return_value=1000),
              mock.patch.object(ci.subprocess, 'run') as launch):
            self.assertEqual(probe.backing_call(5, lambda budget: budget), 5)
            with self.assertRaisesRegex(storage.StorageBlocked, 'unavailable'):
                probe.measure_mapper(probe.lease, probe.scratch_identity, '42')
            launch.assert_not_called()

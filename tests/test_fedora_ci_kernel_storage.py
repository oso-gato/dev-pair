import contextlib
import io
import json
import os
from pathlib import Path
import shutil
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

        with (mock.patch.object(storage, 'fixed_scalar', return_value=b'10:236') as device,
              mock.patch.object(storage, 'open_directory', return_value=21) as directory,
              mock.patch.object(storage.os, 'stat', return_value=control),
              mock.patch.object(storage.os, 'open', return_value=22) as opened,
              mock.patch.object(storage.os, 'fstat', return_value=control),
              mock.patch.object(storage.os, 'close') as close,
              mock.patch.object(storage.fcntl, 'ioctl', side_effect=kernel_reply) as invoke,
              mock.patch.object(storage, 'linear_geometry', return_value=(1, 2)) as geometry):
            self.assertRegex(storage.live_linear(self.device), r'^[0-9a-f]{64}$')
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
        helper = mock.Mock(side_effect=['a'*64, 'b'*64, 'a'*64])
        kernel = storage.KernelStorage(lease, mock.Mock(), helper)
        self.addCleanup(kernel.close_mapper)
        with (mock.patch.object(storage, 'mount_table', return_value=rows),
              mock.patch.object(storage, 'verify_native_device', side_effect=storage.MapperParent),
              mock.patch.object(storage.os, 'fstatvfs', return_value=fs),
              mock.patch.object(kernel.overhead, 'configure') as overhead,
              mock.patch.object(kernel.overlay, 'configure') as overlay,
              mock.patch.object(kernel.overhead, 'release') as release):
            with self.assertRaisesRegex(storage.StorageBlocked, 'binding changed'):
                kernel.configure()
            overhead.assert_called_once()
            overlay.assert_not_called()
            self.assertEqual(storage.identity(os.fstat(kernel.mapper_fd)), kernel.lease_identity)
            self.assertEqual(helper.call_args.args, (lease, kernel.lease_identity, mount))
            with self.assertRaisesRegex(storage.StorageBlocked, 'binding changed'):
                kernel.release()
            release.assert_not_called()

    def test_mapper_drift_reaps_processes_before_preserving_owned_storage(self):
        lease = Path(self.enterContext(tempfile.TemporaryDirectory()))
        probe = ci.Probe('a'*40, lease)
        probe.storage.mapper_fd = storage.open_directory(lease)
        descriptor = probe.storage.mapper_fd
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

    def test_root_wrapper_uses_exact_sealed_source_and_projected_output(self):
        lease = Path(self.enterContext(tempfile.TemporaryDirectory()))
        probe = ci.Probe('a'*40, lease)
        self.addCleanup(lambda: probe.mapper_helper.close() if probe.mapper_helper is not None else None)
        source = Path(storage.__file__).read_bytes()
        evil = b'PRIVATE: discarded payload\n'
        with (mock.patch.object(ci, 'run_small', return_value=source) as inspect_source,
              mock.patch.object(ci.os, 'getpid', return_value=1),
              mock.patch.object(ci.os, 'getuid', return_value=1000),
              mock.patch.object(ci.subprocess, 'run', side_effect=(
                  subprocess.CompletedProcess([], 0, b'linear ' + b'1'*64 + b'\n'),
                  subprocess.CompletedProcess([], 0, evil),
                  subprocess.CompletedProcess([], 0, b'thin\n'))) as invoke):
            self.assertEqual(probe.measure_mapper(lease, probe.scratch_identity, '90'), '1'*64)
            for reason in ('unavailable', 'thin'):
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
                self.assertEqual(storage.fcntl.fcntl(call.kwargs['stdin'], storage.fcntl.F_GET_SEALS), storage.DM_SEALS)
            self.assertNotIn('1'*64, json.dumps(probe.report))

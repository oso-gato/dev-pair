"""Effective OCI role files and authenticated measurement linkage."""
import copy
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import gptbox
import platform_release as release
import stock_qualification as stock
from platform_release_protocol import Blocked

SOURCE = 'a' * 40
CONTEXT = 'b' * 64
MANIFEST = 'c' * 64
UUID = '01234567-89ab-4def-8101-23456789abcd'


def projected_receipt(image, toolset, manifest, run):
    def ident(label):
        return stock.sha(label.encode())

    def turn(action):
        return {'action': action, 'session_uuid': UUID, 'events_sha256': ident(action+'events'),
                'argv_sha256': ident(action+'argv'), 'result_sha256': ident(action+'result'),
                'challenge_sha256': ident(action+'challenge'), 'loaded_companion': True, 'stock_standard': True,
                'tools': [['custom', 'exec']], 'nested_tools': ['exec_command'],
                'requests': [{'bytes': 60000 + i, 'sha256': ident(action+str(i))} for i in (1, 2)]}

    bundle = {name: {'bytes': len(name), 'sha256': stock.sha(name.encode())} for name in stock.ARCHIVE_PATH}
    bundle.update(codex=toolset['binary'], companion=toolset['companion'], catalog=toolset['catalog']['derived'])
    measure = {'fixture': stock.FIXTURE, 'config_sha256': ident('config'), 'requirements_sha256': ident('requirements'),
               'startup_sha256': ident('startup'), 'rollout_prefix_sha256': ident('old'), 'rollout_sha256': ident('new'),
               'rollout_before': 4096, 'rollout_after': 8192, 'standard_responses': True, 'settled_requests': 4,
               'turns': [turn('start'), turn('resume')]}
    return {'schema': 1, 'kind': stock.FIXTURE, 'publisher_run': run, 'image': image, 'oci_manifest_sha256': manifest,
            'toolset': toolset, 'member_digests': bundle, 'broker_sha256': ident('broker'), 'measure': measure}


class StockQualificationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.end = time.monotonic() + 15
        self.image = {'role': 'maintenance', 'source_sha': SOURCE, 'context_sha256': CONTEXT,
                      'image_id': 'd' * 64, 'archive_sha256': 'e' * 64, 'archive_bytes': 1024, 'diff_ids': ['sha256:' + 'f'*64]}
        self.toolset = stock.profile.qualified()

    @staticmethod
    def blob(raw):
        return {'bytes': len(raw), 'sha256': stock.sha(raw)}

    def layer(self, inspector, members, *, root_entries=False):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode='w') as stream:
            if root_entries:
                for folder in sorted(inspector.ancestors):
                    member = tarfile.TarInfo(folder)
                    member.type, member.mode = tarfile.DIRTYPE, 0o755
                    stream.addfile(member)
            for path, mode, body in members:
                member = tarfile.TarInfo(path)
                member.mode, member.size = mode, len(body)
                stream.addfile(member, io.BytesIO(body))
        data = raw.getvalue()
        self.assertEqual(inspector.audit(io.BytesIO(data), len(data), self.end),
                         ('sha256:' + hashlib.sha256(data).hexdigest(), len(data)))

    def prepared_layer(self):
        elf = b'\x7fELF\x02\x01' + bytes(12) + b'\x3e\x00'
        payload = {'codex': elf + b'CLI', 'companion': elf + b'helper', 'catalog': b'{}',
                   'runtime': Path(gptbox.__file__).with_name('gptbox_runtime.py').read_bytes(),
                   'init': b'Distrobox fixture', 'packages': b'RPM fixture'}
        self.toolset['binary'] = self.blob(payload['codex'])
        self.toolset['companion'] = self.blob(payload['companion'])
        self.toolset['catalog']['derived'] = self.blob(payload['catalog'])
        names = ('codex', 'companion', 'catalog', 'runtime', 'init')
        payload['inputs'] = gptbox.image_inputs_bytes({'source_sha': SOURCE, 'context_sha256': CONTEXT,
            'distrobox_sha': gptbox.DBX_SHA, 'role': 'maintenance', 'toolset': self.toolset,
            'files': {'/' + stock.ARCHIVE_PATH[name]: stock.sha(payload[name]) for name in names}})
        payload['seal'] = gptbox.image_inputs_bytes({'kind': 'genuine-distrobox-assembled', 'source_sha': SOURCE,
            'inputs_sha256': stock.sha(payload['inputs']), 'uid': 1000, 'gid': 1000, 'packages_sha256': stock.sha(payload['packages'])})
        collector = stock.SealedRole(self.root, self.toolset)
        members = [(stock.ARCHIVE_PATH[key], 0o555 if key in ('codex', 'companion', 'init') else 0o444, body)
                   for key, body in payload.items()]
        self.layer(collector, members, root_entries=True)
        return collector, payload

    def test_effective_role_checks_final_members_whiteouts_and_modes(self):
        collector, payload = self.prepared_layer()
        assets, data = collector.verified_members(self.image, {})
        self.assertEqual(data['companion'], self.blob(payload['companion']))
        self.assertEqual(assets['runtime'].read_bytes(), payload['runtime'])
        self.layer(collector, [(stock.ARCHIVE_PATH['runtime'], 0o555, payload['runtime'])])
        with self.assertRaisesRegex(Blocked, 'permissions differ'):
            collector.verified_members(self.image, {})
        self.layer(collector, [(stock.ARCHIVE_PATH['runtime'], 0o444, payload['runtime'])])
        self.layer(collector, [('opt/dev-pair/bin/.wh.codex-code-mode-host', 0o644, b'')])
        self.assertFalse(assets['companion'].exists())
        with self.assertRaisesRegex(Blocked, 'are missing'):
            collector.verified_members(self.image, {})

    def test_effective_role_rejects_shadow_and_same_layer_member_duplication(self):
        collector, payload = self.prepared_layer()
        with self.assertRaisesRegex(Blocked, 'unexpected stock Codex loader resource'):
            self.layer(collector, [('opt/dev-pair/codex-resources/codex-code-mode-host', 0o555, b'invalid')])
        member = (stock.ARCHIVE_PATH['companion'], 0o555, payload['companion'])
        with self.assertRaisesRegex(Blocked, 'duplicate protected OCI layer member'):
            self.layer(collector, [member, member])

    def test_paired_writer_and_reader_bind_receipt_to_run_image_and_complete_local_tool(self):
        tooling = release.tooling_row({'schema': 2, 'toolset': self.toolset})
        receipt = projected_receipt(self.image, self.toolset, MANIFEST, 77)
        with (mock.patch.object(release, 'publication_evidence'),
              mock.patch.object(release, 'image_archive', return_value=MANIFEST)):
            with self.assertRaisesRegex(Blocked, 'requires its protected stock'):
                release.write_image_part(self.root, self.image, {}, self.end, tooling)
            self.assertFalse((self.root / 'part.json').exists())
            part = release.write_image_part(self.root, self.image, {}, self.end, tooling, qualify=lambda *_: receipt, run=77)
            self.assertEqual(release.validate_image_part(self.root, 'maintenance', SOURCE, self.end, tooling, run=77)[0], part)
            with self.assertRaisesRegex(Blocked, 'publisher and image'):
                release.validate_image_part(self.root, 'maintenance', SOURCE, self.end, tooling, run=78)
            for field, value in (('loaded_companion', False), ('nested_tools', ['collaboration_spawn_agent']),
                                 ('session_uuid', '01234567-89ab-4def-8101-23456789abce')):
                changed = copy.deepcopy(part)
                changed['qualification']['measure']['turns'][1][field] = value
                with self.assertRaises(Blocked):
                    release.part_record(changed, tooling, 77)

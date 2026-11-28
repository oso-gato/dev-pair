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
import gptbox_runtime as runtime
import platform_release as release
import stock_qualification as stock
from platform_release_protocol import Blocked
from provider_broker import canonical
from stock_qualification_runner import settled_rows, startup_bundle

SOURCE = 'a' * 40
CONTEXT = 'b' * 64
MANIFEST = 'c' * 64
UUID = '01234567-89ab-4def-8101-23456789abcd'


def projected_receipt(image, toolset, manifest, run):
    role = image['role']
    def ident(label):
        return stock.sha(label.encode())

    def turn(action):
        selection = {'action': action, 'session_uuid': UUID, 'model': toolset['model'], 'effort': toolset['effort']}
        tools = runtime.codex_tooling_args(selection, {'toolset': toolset})
        challenge = ident(action+'challenge')
        return {'action': action, 'session_uuid': UUID, 'events_sha256': ident(action+'events'),
                'argv_sha256': stock.sha(canonical(runtime.job_codex_argv(selection, 1, tools))),
                'result_sha256': ident(action+'result'),
                'challenge_sha256': challenge, 'observed_challenge_sha256': challenge,
                'loaded_companion': True, 'stock_standard': True,
                'tools': [['custom', 'exec']], 'nested_tools': ['exec_command'],
                'requests': [{'bytes': 60000 + i, 'sha256': ident(action+str(i))} for i in (1, 2)]}

    bundle = {name: {'bytes': len(name), 'sha256': stock.sha(name.encode())} for name in stock.ARCHIVE_PATH}
    bundle.update(codex=toolset['binary'], companion=toolset['companion'], catalog=toolset['catalog']['derived'])
    runtime_bytes = Path(runtime.__file__).read_bytes()
    bundle['runtime'] = {'bytes': len(runtime_bytes), 'sha256': stock.sha(runtime_bytes)}
    requirements, config = stock.capability_config(role)
    turns = [turn('start'), turn('resume')]
    measure = {'fixture': stock.FIXTURE, 'config_sha256': stock.sha(config), 'requirements_sha256': stock.sha(requirements),
               'startup_sha256': ident(startup_bundle(role)), 'rollout_prefix_sha256': ident('old'), 'rollout_sha256': ident('new'),
               'rollout_before': 4096, 'rollout_after': 8192, 'standard_responses': True, 'settled_requests': 4,
               'settled_sha256': stock.sha(canonical(settled_rows(role, turns))), 'turns': turns}
    return {'schema': 1, 'kind': stock.FIXTURE, 'publisher_run': run, 'image': image, 'oci_manifest_sha256': manifest,
            'toolset': toolset, 'member_digests': bundle, 'measure': measure,
            'broker_sha256': stock.sha(Path(stock.__file__).with_name('provider_broker.py').read_bytes())}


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

    def layer(self, inspector, members, *, root_entries=False, entries=()):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode='w') as stream:
            if root_entries:
                for folder in sorted(inspector.ancestors):
                    member = tarfile.TarInfo(folder)
                    member.type, member.mode = tarfile.DIRTYPE, 0o755
                    stream.addfile(member)
            for entry in entries:
                stream.addfile(entry)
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

    def test_effective_role_keeps_children_through_directory_mode_changes(self):
        collector, payload = self.prepared_layer()
        entry = tarfile.TarInfo('opt/dev-pair/bin')
        entry.type, entry.mode = tarfile.DIRTYPE, 0o775
        self.layer(collector, [], entries=[entry])
        self.assertEqual((self.root / 'codex').read_bytes(), payload['codex'])
        with self.assertRaisesRegex(Blocked, 'protected ancestors are missing'):
            collector.verified_members(self.image, {})
        entry.mode = 0o755
        self.layer(collector, [], entries=[entry])
        collector.verified_members(self.image, {})

    def test_effective_role_rejects_untracked_hardlink_and_inherited_foreign_ancestor(self):
        collector, payload = self.prepared_layer()
        alias = tarfile.TarInfo('var/lib/alias')
        alias.type, alias.linkname = tarfile.LNKTYPE, './opt/dev-pair/bin/codex'
        with self.assertRaisesRegex(Blocked, 'hardlink aliases a protected'):
            self.layer(collector, [], entries=[alias])
        self.layer(collector, [('opt/dev-pair/bin', 0o644, b'foreign parent')])
        with self.assertRaisesRegex(Blocked, 'through a foreign ancestor'):
            self.layer(collector, [(stock.ARCHIVE_PATH['codex'], 0o555, payload['codex'])])

    def test_effective_role_requires_unambiguous_archive_paths_across_layers(self):
        collector, _ = self.prepared_layer()
        symbolic = tarfile.TarInfo('usr/etc-alias')
        symbolic.type, symbolic.linkname = tarfile.SYMTYPE, '../opt/dev-pair'
        hard = tarfile.TarInfo('usr/share/package-alias')
        hard.type, hard.linkname = tarfile.LNKTYPE, 'usr/share/package-data'
        self.layer(collector, [('usr/share/package-data', 0o644, b'genuine layout')], entries=[hard, symbolic])
        collector.verified_members(self.image, {})
        for target, reason in (('usr/etc-alias', 'target is a symlink'),
                               ('usr/etc-alias/bin/codex', 'path traverses a symlink')):
            hard.linkname = target
            with self.subTest(target=target), self.assertRaisesRegex(Blocked, reason):
                self.layer(collector, [], entries=[hard])
        self.layer(collector, [('usr/.wh.etc-alias', 0o644, b'')])
        with self.assertRaisesRegex(Blocked, 'path traverses a symlink'):
            self.layer(collector, [('usr/etc-alias/bin/codex', 0o644, b'ambiguous replacement')])

    def test_effective_role_denies_symlink_parent_or_target_in_either_layer_order(self):
        collector, _ = self.prepared_layer()
        for index, target_mode in enumerate(('hardlink-target-parent', 'hardlink-target', 'member-parent')):
            for reverse in (False, True):
                symbolic = tarfile.TarInfo(f'usr/fs-alias-{index}-{int(reverse)}')
                symbolic.type, symbolic.linkname = tarfile.SYMTYPE, '/opt/dev-pair/bin'
                alias = tarfile.TarInfo('usr/pkgdata')
                alias.type, alias.linkname = tarfile.LNKTYPE, symbolic.name + '/codex'
                if target_mode == 'hardlink-target':
                    alias.linkname = symbolic.name
                elif target_mode == 'member-parent':
                    alias.name, alias.linkname = symbolic.name + '/codex', 'usr/cache-file'
                entries = [alias, symbolic] if reverse else [symbolic, alias]
                with self.subTest(target_mode=target_mode, reverse=reverse), self.assertRaisesRegex(Blocked, 'symlink'):
                    self.layer(collector, [], entries=entries)

    def test_effective_role_replaces_descendants_on_opaque_whiteouts_and_reintroductions(self):
        collector, payload = self.prepared_layer()
        codex = (stock.ARCHIVE_PATH['codex'], 0o555, payload['codex'])
        companion = (stock.ARCHIVE_PATH['companion'], 0o555, payload['companion'])
        self.layer(collector, [codex, ('opt/dev-pair/bin/.wh..wh..opq', 0o644, b'')])
        self.assertTrue((self.root / 'codex').exists())
        self.assertFalse((self.root / 'companion').exists())
        self.layer(collector, [companion])
        collector.verified_members(self.image, {})
        self.layer(collector, [('opt/dev-pair/bin', 0o644, b'foreign')])
        parent = tarfile.TarInfo('opt/dev-pair/bin')
        parent.type, parent.mode = tarfile.DIRTYPE, 0o755
        self.layer(collector, [], entries=[parent])
        with self.assertRaisesRegex(Blocked, 'are missing'):
            collector.verified_members(self.image, {})
        self.layer(collector, [codex, companion])
        collector.verified_members(self.image, {})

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
                                 ('session_uuid', '01234567-89ab-4def-8101-23456789abce'),
                                 ('observed_challenge_sha256', '0'*64), ('argv_sha256', '0'*64)):
                changed = copy.deepcopy(part)
                changed['qualification']['measure']['turns'][1][field] = value
                with self.assertRaises(Blocked):
                    release.part_record(changed, tooling, 77)
            changed = copy.deepcopy(part)
            changed['qualification']['measure']['settled_sha256'] = '0'*64
            with self.assertRaisesRegex(Blocked, 'settled effects differ'):
                release.part_record(changed, tooling, 77)
            development = projected_receipt({**self.image, 'role': 'development'}, self.toolset, MANIFEST, 77)
            stock.validate_receipt(development, development['image'], MANIFEST, tooling, 77)
            changed['qualification']['measure'] = development['measure']
            with self.assertRaisesRegex(Blocked, 'exact qualified role'):
                release.part_record(changed, tooling, 77)

    def test_publisher_checks_source_local_broker_and_runtime(self):
        tooling = release.tooling_row({'schema': 2, 'toolset': self.toolset})
        receipt = projected_receipt(self.image, self.toolset, MANIFEST, 77)
        for field in ('broker_sha256', 'runtime'):
            changed = copy.deepcopy(receipt)
            if field == 'runtime':
                changed['member_digests'][field]['sha256'] = '0'*64
            else:
                changed[field] = '0'*64
            stock.validate_receipt(changed, self.image, MANIFEST, tooling, 77)
            with self.assertRaisesRegex(Blocked, 'protected publishing source'):
                stock.validate_publisher_sources(changed)
        stock.validate_publisher_sources(receipt)

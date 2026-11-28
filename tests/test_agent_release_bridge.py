import contextlib
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import agent_release_bridge as bridge
import platform_release_intake as intake
import platform_release_protocol as protocol

SOURCE = '1' * 40
BASE = '2' * 64
SITE = '3' * 64


def timestamp(day, hour, minute=0):
    return datetime(2026, 11, day, hour, minute, tzinfo=timezone.utc)


def release(run, version, binary, image, *, schema=3, previous=None):
    components = {}
    for role in ('maintenance-agent', 'development-agent'):
        components[role] = {'codex_version': version, 'codex_source_sha': SOURCE, 'codex_sha256': binary * 64,
                            'oci_manifest_sha256': image * 64}
    return bridge.Candidate(run, SOURCE, format(run, '064x'), {'schema': schema, 'kind': 'dev-pair-agent-release',
                           'base_platform_sha256': BASE, 'previous_platform_sha256': previous, 'components': components})


def run_row(identifier, date, **overrides):
    repo = {'full_name': bridge.REPOSITORY}
    return {'id': identifier, 'head_sha': SOURCE, 'head_branch': 'main', 'event': 'schedule', 'status': 'completed',
            'conclusion': 'success', 'run_attempt': 1, 'path': '.github/workflows/agent-refresh.yml',
            'repository': repo, 'head_repository': repo, 'created_at': date.strftime('%Y-%m-%dT%H:%M:%SZ'), **overrides}


class LocalSite(bridge.Site):
    """Exercise both bridge lock phases, with bounded stand-ins for F and U effects."""
    def __init__(self, directory, current):
        self.binding = self.binding_for(current)
        self.current = current
        self.state = None
        self.candidate = None
        self.control = directory
        self.offer = directory / 'offer.json'
        self.offer_owner = directory / 'agent-bridge-offer.json'
        self.nightly_status = directory / 'agent-nightly.json'
        (directory / 'requests').mkdir()
        (directory / 'attempts').mkdir()
        self.publisher_rows = []
        self.known = {current.digest: current.index}
        self.protocol = SimpleNamespace(hex_id=lambda value: value)
        self.intake = SimpleNamespace(release=SimpleNamespace(official_version=lambda: self.candidate.index['components']['maintenance-agent']['codex_version']))
        self.controller = SimpleNamespace(lock=self.lock)
        self.site = SimpleNamespace(offer_record=lambda offer, scope: offer)
        self.renewal = SimpleNamespace(read_json=lambda path: json.loads(path.read_bytes()),
                                       identity=lambda value: hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest(),
                                       MAX_ATTEMPTS=32, trusted_directory=lambda path: path,
                                       replace_json=lambda path, value: path.write_text(json.dumps(value)))
        self.resolver = SimpleNamespace(resolve=self.resolve, index=lambda value: (None, self.known[value], None))
        self.observation = SimpleNamespace(prepare=self.prepare_observation, fresh=self.fresh_observation,
                                           receive=self.receive_observation)
        self.observations = set()
        self.answer = b'fixture signed station response'
        self.trace = []
        self.locked = False
        self.race = None

    def binding_for(self, value):
        return {'release_sha256': format(value.run + 100000, '064x'), 'platform_sha256': value.digest,
                'base_platform_sha256': BASE, 'site_config_sha256': SITE}

    @contextlib.contextmanager
    def lock(self):
        assert not self.locked
        self.locked = True
        try:
            yield
        finally:
            self.locked = False

    @contextlib.contextmanager
    def lease(self):
        yield

    def live(self):
        assert self.locked
        return self.binding, self.current.index

    def transition(self):
        assert self.locked
        return 'ready', self.state

    def discover(self, window):
        assert not self.locked
        self.trace.append(('discover', window[2]))
        return self.candidate

    def publisher(self, window, end):
        return SOURCE, self.publisher_rows

    def stage(self, candidate, binding):
        assert not self.locked
        self.trace.append(('verify-and-install', candidate.run, binding['platform_sha256']))
        self.known[candidate.digest] = candidate.index
        if self.race:
            self.current = self.race
            self.binding = self.binding_for(self.race)

    def resolve(self, offer):
        assert self.locked
        self.trace.append(('resolve', offer['previous_release_sha256']))
        return self.binding_for(self.candidate)

    def prepare_observation(self, offer, reference):
        assert self.locked
        return {'role_artifacts': {'release_sha256': reference}, 'candidate': offer['platform_sha256']}

    def exchange_observation(self, request):
        assert not self.locked
        self.trace.append(('exchange', request['candidate']))
        return self.answer

    def fresh_observation(self, reference, _previous, _operation, *, expected):
        assert self.locked
        if reference not in self.observations:
            raise FileNotFoundError()

    def receive_observation(self, response, request):
        assert self.locked and response == self.answer
        self.trace.append(('receive', request['candidate']))
        self.observations.add(request['role_artifacts']['release_sha256'])

    def dispatch(self):
        assert not self.locked and self.offer.is_file()
        self.trace.append(('reconcile', json.loads(self.offer.read_bytes())['platform_sha256']))

    def accept(self):
        self.binding = self.binding_for(self.candidate)
        self.current = self.candidate


class AgentBridgeTests(unittest.TestCase):
    def test_nightly_retains_verified_proposal_without_using_partial_publication(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            site = LocalSite(directory, release(10, '0.169.0', 'd', 'e'))
            site.discover = bridge.Site.discover.__get__(site)
            now = timestamp(27, 21)
            site.publisher_rows = [(timestamp(27, 19), 42, 'completed', 'success')]
            inventory = {'total_count': 1, 'artifacts': [{'name': f'agent-tooling-{SOURCE}', 'id': 3, 'expired': False,
                         'digest': 'sha256:' + 'f'*64, 'size_in_bytes': 128}]}
            def job(name, conclusion):
                return {'name': name, 'conclusion': conclusion, 'status': 'completed',
                        'run_id': 42, 'run_attempt': 1, 'head_sha': SOURCE}
            jobs = {'total_count': 3, 'jobs': [job('resolve', 'success'), job('agent', 'skipped'), job('publish', 'skipped')]}
            detail = run_row(42, timestamp(27, 19))

            def api(endpoint, _end):
                if endpoint.endswith('attempts/1/jobs?per_page=8'):
                    return jobs
                if endpoint.endswith('artifacts?per_page=100'):
                    return inventory
                self.assertEqual(endpoint, 'actions/runs/42')
                return detail

            download = mock.Mock(side_effect=AssertionError('proposal must not fetch a release subject'))
            site.intake = SimpleNamespace(release=intake.release, ZIP_OVERHEAD=intake.ZIP_OVERHEAD,
                                          artifacts=intake.artifacts, checked_run=intake.checked_run,
                                          fetch_artifact=download, read_api=api)
            result = site.nightly(now)
            self.assertEqual(result, {'status': 'proposal-only', 'run': 42, 'proposal_source_sha': SOURCE})
            retained = site.nightly(timestamp(28, 1))
            self.assertEqual(retained['retained_codex_version'], '0.169.0')
            self.assertEqual(retained['status'], 'proposal-only')
            self.assertNotIn('proposal_profile', retained)
            self.assertFalse(site.offer.exists())
            self.assertEqual(site.trace, [])
            download.assert_not_called()
            del jobs['jobs'][1]['run_attempt']
            self.assertEqual(site.nightly(now), result)
            for bad in (True, 1.0, 2):
                jobs['jobs'][1]['run_attempt'] = bad
                with self.assertRaisesRegex(bridge.BridgeError, 'differs from the verified'):
                    site.nightly(now)
            del jobs['jobs'][1]['run_attempt']
            for field, bad in (('event', 'workflow_dispatch'), ('created_at', '2026-11-27T00:00:00Z'), ('id', 42.0), ('run_attempt', True)):
                old = detail[field]
                detail[field] = bad
                with self.assertRaises(bridge.BridgeError):
                    site.nightly(now)
                detail[field] = old
            for count in (True, 1.0):
                inventory['total_count'] = count
                with self.assertRaisesRegex(bridge.BridgeError, 'inventory count'):
                    site.nightly(now)
            inventory['total_count'] = 1
            jobs['total_count'] = 3.0
            with self.assertRaisesRegex(bridge.BridgeError, 'invalid proposal job inventory'):
                site.nightly(now)
            jobs['total_count'] = 3
            jobs['jobs'][1]['conclusion'] = 'success'
            with self.assertRaisesRegex(bridge.BridgeError, 'did not intentionally skip'):
                site.nightly(now)
            jobs['jobs'][1]['conclusion'] = 'skipped'
            jobs['jobs'][1]['head_sha'] = '0' * 40
            with self.assertRaisesRegex(bridge.BridgeError, 'differs from the verified'):
                site.nightly(now)
            inventory['artifacts'][0]['name'] = f'platform-subjects-{SOURCE}'
            with self.assertRaisesRegex(bridge.BridgeError, 'invalid scoped proposal cache'):
                site.nightly(now)
            self.assertFalse(site.offer.exists())

    def test_preflight_requires_current_read_shape_and_accepts_empty_workflow_lists(self):
        end = time.monotonic() + 10
        checked = []
        branch = {'name': 'main', 'protected': True, 'commit': {'sha': SOURCE}}

        def observe(responses, *, poll=False):
            lookup = iter(responses)

            def read(endpoint, deadline):
                self.assertEqual(deadline, end)
                checked.append(endpoint)
                return next(lookup)

            scope = SimpleNamespace(ROOT=Path('/approved'), read_api=read, protected=lambda *a, **k: None)
            if poll:
                site = SimpleNamespace(intake=scope, protocol=protocol)
                window = (timestamp(27, 17), timestamp(27, 18), 'schedule')
                return bridge.Site.publisher(site, window, end)
            bridge.confirm_publisher_read(scope, protocol, end)

        empty = {'total_count': 0, 'workflow_runs': []}
        observe([branch, empty, empty])
        self.assertEqual(checked, ['branches/main', *(
            f'actions/workflows/agent-refresh.yml/runs?branch=main&event={event}&head_sha={SOURCE}&per_page=1'
            for event in ('schedule', 'workflow_dispatch'))])
        date = timestamp(27, 17)
        valid = {'total_count': 1, 'workflow_runs': [run_row(42, date)]}
        observe([branch, valid, empty])
        for problem in (
            {'total_count': 1, 'workflow_runs': []},
            {'total_count': 1, 'workflow_runs': [run_row(42, date, head_sha='2' * 40)]},
            {'total_count': 1, 'workflow_runs': [run_row(42, date, repository={'full_name': 'other/repo'})]},
        ):
            with self.subTest(problem=problem), self.assertRaises(bridge.BridgeError):
                observe([branch, problem, empty])
        for invalid_branch in ({**branch, 'protected': False}, {**branch, 'name': 'other'},
                               {key: value for key, value in branch.items() if key != 'name'}):
            for poll in (False, True):
                with self.subTest(branch=invalid_branch, poll=poll), self.assertRaisesRegex(bridge.BridgeError, 'protected main'):
                    observe([invalid_branch, empty, empty], poll=poll)

    def test_matching_run_parser_is_shared_without_requiring_publication_eligibility(self):
        start, end = timestamp(27, 17), timestamp(27, 18)
        window = (start, end, 'schedule')
        branch = {'name': 'main', 'protected': True, 'commit': {'sha': SOURCE}}
        empty = {'total_count': 0, 'workflow_runs': []}

        def confirm(rows):
            values = iter((branch, rows, empty))
            scope = SimpleNamespace(ROOT=Path('/approved'), read_api=lambda *_: next(values), protected=lambda *a, **k: None)
            bridge.confirm_publisher_read(scope, protocol, time.monotonic() + 10)

        for row in (run_row(42, timestamp(27, 16)), run_row(43, timestamp(27, 19)),
                    run_row(44, start, conclusion='failure'), run_row(45, start, run_attempt=2),
                    run_row(46, start, status='queued', conclusion=None)):
            with self.subTest(run=row['id']):
                rows = {'total_count': 1, 'workflow_runs': [row]}
                confirm(rows)
                self.assertEqual(bridge.publisher_runs(rows, SOURCE, window), [])

        valid = run_row(1, start)
        for change in ({**valid, 'created_at': 'invalid'}, {**valid, 'created_at': '2026-02-30T17:00:00Z'},
                       {key: val for key, val in valid.items() if key != 'status'},
                       {key: val for key, val in valid.items() if key != 'conclusion'}, {**valid, 'run_attempt': 0}):
            with self.subTest(run=change):
                rows = {'total_count': 1, 'workflow_runs': [change]}
                with self.assertRaises(bridge.BridgeError):
                    confirm(rows)
                with self.assertRaises(bridge.BridgeError):
                    bridge.matching_runs(rows, SOURCE, window)

    def test_nightly_window_and_later_readback(self):
        self.assertIsNone(bridge.selection_window(timestamp(26, 18, 59), False))
        begin = timestamp(26, 19)
        first = bridge.selection_window(begin, False)
        later = bridge.selection_window(timestamp(26, 22), False)
        self.assertEqual(first, (begin, begin, 'schedule'))
        self.assertEqual(later, (begin, timestamp(26, 22), 'schedule'))
        self.assertIsNone(bridge.selection_window(timestamp(27, 0, 16), False))
        self.assertEqual(bridge.selection_window(timestamp(27, 11), True)[2], 'workflow_dispatch')

    def test_discovery_rejects_other_event_fork_attempt_time_and_source(self):
        window = bridge.selection_window(timestamp(26, 22), False)
        good = run_row(7, timestamp(26, 19, 5))
        later = run_row(8, timestamp(26, 19, 8))
        rows = [good, later, {**later, 'id': 9, 'run_attempt': 2}, {**later, 'id': 10, 'event': 'workflow_dispatch'},
                {**later, 'id': 11, 'head_repository': {'full_name': 'foreign/dev-pair'}},
                {**later, 'id': 12, 'head_sha': '7' * 40}, run_row(13, timestamp(26, 18))]
        self.assertEqual(bridge.publisher_runs({'workflow_runs': rows}, SOURCE, window), [8, 7])
        with self.assertRaisesRegex(bridge.BridgeError, 'ambiguous'):
            bridge.publisher_runs({'workflow_runs': [good, good]}, SOURCE, window)

    def test_two_nights_bind_current_local_predecessor_after_delayed_build(self):
        with tempfile.TemporaryDirectory() as directory:
            initial = release(1, '0.169.0', '4', '5')
            first = release(2, '0.170.0', '6', '7')
            second = release(3, '0.171.0', '8', '9')
            site = LocalSite(Path(directory), initial)
            for day, prior, candidate in [(26, initial, first), (27, first, second)]:
                site.candidate = None
                initial_window = bridge.selection_window(timestamp(day, 19), False)
                self.assertEqual(site.cycle(initial_window)['status'], 'awaiting-publication')
                site.candidate = candidate
                later_window = bridge.selection_window(timestamp(day, 21, 30), False)
                self.assertEqual(site.cycle(later_window)['status'], 'queued')
                offer = json.loads(site.offer.read_text())
                self.assertEqual(offer['previous_release_sha256'], site.binding_for(prior)['release_sha256'])
                self.assertEqual(offer['platform_sha256'], candidate.digest)
                self.assertIn(('verify-and-install', candidate.run, prior.digest), site.trace)
                self.assertEqual(site.trace[-1], ('reconcile', candidate.digest))
                site.accept()
                self.assertEqual(site.cycle(later_window)['status'], 'no-new-image')

    def test_pending_observation_preserves_selected_release_and_withholds_dispatch(self):
        with tempfile.TemporaryDirectory() as directory:
            current = release(1, '0.169.0', '4', '5')
            site = LocalSite(Path(directory), current)
            site.candidate = release(2, '0.170.0', '6', '7')
            site.answer = None
            window = bridge.selection_window(timestamp(26, 22), False)
            self.assertEqual(site.cycle(window)['status'], 'awaiting-independent-observation')
            self.assertIs(site.current, current)
            self.assertFalse(site.offer.exists())
            self.assertNotIn('reconcile', [step[0] for step in site.trace])
            site.answer = b'signed response using the same exact binding'
            self.assertEqual(site.cycle(window)['status'], 'queued')
            self.assertEqual([step[0] for step in site.trace[-3:]], ['exchange', 'receive', 'reconcile'])

    def test_failed_and_missed_nights_bind_retained_exact_site_selection(self):
        with tempfile.TemporaryDirectory() as directory:
            current = release(1, '0.169.0', '4', '5')
            site = LocalSite(Path(directory), current)
            site.candidate = bridge.Publication('publisher-running', 8)
            self.assertEqual(site.nightly(timestamp(26, 20))['status'], 'publisher-running')
            site.candidate = bridge.Publication('publisher-failed', 8)
            self.assertEqual(site.nightly(timestamp(26, 22))['status'], 'publisher-failed')
            retained = json.loads(site.nightly_status.read_bytes())
            self.assertEqual((retained['run'], retained['retained_platform_sha256']), (8, current.digest))
            self.assertEqual(site.nightly(timestamp(27, 0, 30))['status'], 'publisher-failed')
            site.publisher_rows = []
            self.assertEqual(site.nightly(timestamp(28, 0, 30))['status'], 'missed-publication')
            self.assertEqual(json.loads(site.nightly_status.read_bytes())['retained_release_sha256'],
                             site.binding['release_sha256'])
            self.assertFalse(site.offer.exists())

    def test_owned_unactivated_offer_superseded_only_after_newer_verified_staging(self):
        with tempfile.TemporaryDirectory() as directory:
            site = LocalSite(Path(directory), release(1, '0.169.0', '4', '5'))
            first = release(2, '0.170.0', '6', '7')
            site.candidate = first
            self.assertEqual(site.cycle(bridge.selection_window(timestamp(26, 22), False))['status'], 'queued')
            old = site.offer.read_bytes()
            new = release(3, '0.171.0', '8', '9')
            site.candidate = new
            window = bridge.selection_window(timestamp(27, 22), False)
            request = site.control / 'requests/agent.json'
            request.write_text('{}')
            self.assertEqual(site.cycle(window)['status'], 'other-offer')
            self.assertEqual(site.offer.read_bytes(), old)
            request.unlink()
            owned = site.offer_owner.read_bytes()
            site.offer_owner.unlink()
            self.assertEqual(site.cycle(window)['status'], 'other-offer')
            self.assertEqual(site.offer.read_bytes(), old)
            site.offer_owner.write_bytes(owned)
            self.assertEqual(site.cycle(window)['status'], 'queued')
            self.assertEqual(json.loads(site.offer.read_bytes())['platform_sha256'], new.digest)
            self.assertIn(first.digest, site.known)

    def test_interrupted_discovery_reopens_only_its_owned_partial_file(self):
        with tempfile.TemporaryDirectory() as directory:
            site = LocalSite(Path(directory), release(1, '0.169.0', '4', '5'))
            scratch = site.control / 'agent-discovery'
            scratch.mkdir(mode=0o700)
            partial = scratch / 'platform.json'
            partial.write_bytes(b'partial transport')
            unrelated = site.control / 'unrelated'
            unrelated.write_bytes(b'preserved')
            with site.discovery_directory() as stage:
                self.assertEqual(stage, scratch)
                self.assertFalse(partial.exists())
                partial.write_bytes(b'complete')
            self.assertFalse(partial.exists())
            self.assertEqual(unrelated.read_bytes(), b'preserved')
            partial.symlink_to(unrelated)
            with self.assertRaisesRegex(bridge.BridgeError, 'unsafe retained'):
                with site.discovery_directory():
                    self.fail('symlink was admitted')
            self.assertEqual(unrelated.read_bytes(), b'preserved')

    def test_requires_new_eligible_signed_identity_and_keeps_legacy_exact_chain(self):
        original = release(1, '0.169.0', '4', '5')
        binding = {'base_platform_sha256': BASE, 'platform_sha256': original.digest}
        with self.assertRaisesRegex(bridge.BridgeError, 'same stable version'):
            bridge.eligible(release(2, '0.169.0', '6', '7'), binding, original.index)
        with self.assertRaisesRegex(bridge.BridgeError, 'roll back'):
            bridge.eligible(release(3, '0.168.0', '6', '7'), binding, original.index)
        with self.assertRaisesRegex(bridge.BridgeError, 'stale signed predecessor'):
            bridge.eligible(release(4, '0.170.0', '6', '7', schema=2, previous='a' * 64), binding, original.index)
        self.assertTrue(bridge.eligible(release(5, '0.170.0', '6', '7', schema=2, previous=original.digest),
                                         binding, original.index))
        self.assertTrue(bridge.eligible(release(6, '0.169.0', '4', '7'), binding, original.index))

    def test_predecessor_race_never_publishes_offer_or_dispatches(self):
        with tempfile.TemporaryDirectory() as directory:
            first = release(1, '0.169.0', '4', '5')
            site = LocalSite(Path(directory), first)
            site.candidate = release(2, '0.170.0', '6', '7')
            site.race = release(3, '0.171.0', '8', '9')
            result = site.cycle(bridge.selection_window(timestamp(26, 21), False))
            self.assertEqual(result['status'], 'predecessor-changed')
            self.assertFalse(site.offer.exists())
            self.assertEqual([item[0] for item in site.trace], ['discover', 'verify-and-install'])


if __name__ == '__main__':
    unittest.main()

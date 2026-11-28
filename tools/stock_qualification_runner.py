"""Loopback-only measurement used by the protected role producer."""
from contextlib import closing, contextmanager, suppress
import hashlib
from http.server import HTTPServer
import io
import json
import os
from pathlib import Path
import resource
import secrets
import socket
import sqlite3
import sys
import threading
import time
import tomllib

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import gptbox_runtime as runtime
import provider_broker as broker

FIXTURE = 'dev-pair-stock-responses-qualification-v1'
DIRECTIVE = 'Complete the supplied offline role qualification task with the provided local tool.'
BODY_LIMIT = 128 * 1024
TURN_SECONDS = 12
ROOT_FUNCTIONS = frozenset(('get_goal', 'create_goal', 'update_goal', 'request_user_input',
                            'request_user_input_async', 'send_message_to_user_async', 'wait',
                            'list_mcp_resources', 'list_mcp_resource_templates', 'read_mcp_resource'))
CODE_FUNCTIONS = ROOT_FUNCTIONS | {'exec_command', 'write_stdin', 'view_image', 'apply_patch', 'clock__sleep',
                                  'clock__curr_time'}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def startup_bundle(role):
    return '\n\n'.join(name + '\nBound synthetic startup document for the ' + role + ' role.' for name in runtime.STARTUP_IDS)


def settled_rows(role, turns):
    return sorted((role, 'qualification-' + turn['action'], index, request['sha256'], 'completed')
                  for turn in turns for index, request in enumerate(turn['requests'], 1))


def tool_catalog(rows):
    runtime.require(type(rows) is list and 0 < len(rows) <= 32, 'standard tool catalog missing')
    observed = []
    for tool in rows:
        kind, name = tool['type'], tool['name']
        observed.append((kind, name))
        if kind == 'namespace':
            runtime.require(name == 'clock' and 0 < len(tool['tools']) <= 2, 'unapproved tool namespace')
            for child in tool['tools']:
                runtime.require(child['type'] == 'function' and child['name'] in ('sleep', 'curr_time'),
                                'unapproved clock tool')
                observed.append(('clock', child['name']))
        else:
            runtime.require((kind, name) == ('custom', 'exec') or kind == 'function' and name in ROOT_FUNCTIONS,
                            'unapproved or collaborative root tool')
    runtime.require(len(observed) <= 32 and len(set(observed)) == len(observed) and ('custom', 'exec') in observed,
                    'exact advertised root Code Mode tool is missing')
    return observed


class Reply(io.BytesIO):
    status = 200

    def getheader(self, name, default=None):
        return 'text/event-stream' if name == 'Content-Type' else default


class OfflineResponses:
    def __init__(self, action, challenge, prior_prompt, startup):
        self.action, self.challenge, self.prior_prompt = action, challenge, prior_prompt
        self.prompt = f'Run the announced local qualification tool for {action}.'
        self.call = 'qualification-' + action
        self.requests, self.tools, self.result = [], None, None
        self.failure = None
        self.startup = startup
        self.children = None
        self.observed_challenge = None

    def tool_result(self, inputs):
        matches = [row['output'] for row in inputs
                   if row['type'] == 'custom_tool_call_output' and row.get('call_id') == self.call]
        runtime.require(len(matches) == 1 and type(matches[0]) is list, 'real stock tool result missing')
        texts = [part['text'] for part in matches[0] if part.get('type') == 'input_text']
        results = [json.loads(text) for text in texts if text.startswith('{')]
        runtime.require(len(results) == 1, 'Code Mode did not return its fixed command result')
        observation = results[0]
        lines = observation['result']['output'].splitlines()
        challenges = [line for line in lines if line == self.challenge]
        runtime.require(type(observation['result']['exit_code']) is int and observation['result']['exit_code'] == 0
                        and len(challenges) == 1
                        and type(observation['tools']) is list and len(set(observation['tools'])) == len(observation['tools'])
                        and 'exec_command' in observation['tools'] and set(observation['tools']) <= CODE_FUNCTIONS,
                        'Code Mode command or local tool scope differs')
        self.children = sorted(observation['tools'])
        self.observed_challenge = digest(challenges[0].encode())
        return digest(broker.canonical(matches[0]))

    def responses(self, raw, _deadline):
        try:
            return self.reply(raw)
        except (RuntimeError, ValueError, KeyError, TypeError, IndexError) as error:
            self.failure = str(error) if type(error) is RuntimeError else type(error).__name__
            raise RuntimeError('synthetic upstream did not qualify the stock request') from error

    def reply(self, raw):
        body = json.loads(raw, object_pairs_hook=runtime.unique_object)
        runtime.require(raw == broker.canonical(body) and body['service_tier'] == 'default'
                        and body['truncation'] == 'disabled' and len(raw) <= BODY_LIMIT,
                        'synthetic upstream received an unsupported request')
        tools = tool_catalog(body['tools'])
        requests = len(self.requests)
        runtime.require(requests in (0, 1) and (not requests or self.tools == tools), 'unexpected synthetic request sequence')
        self.tools = tools
        user = [part.get('text', '') for row in body['input'] if row.get('role') == 'user' for part in row.get('content', ())]
        runtime.require(sum(text.count(self.prompt) for text in user) == 1
                        and (self.prior_prompt is None or sum(text.count(self.prior_prompt) for text in user) == 1)
                        and any(self.startup in text for text in user),
                        'stock request did not carry the expected original and current prompts')
        if requests:
            self.result = self.tool_result(body['input'])
            item = {'type': 'message', 'id': self.call + '-done', 'role': 'assistant',
                    'content': [{'type': 'output_text', 'text': self.call + '-complete'}]}
        else:
            args = {'cmd': '/usr/bin/cat /work/job/' + self.action, 'workdir': '/work/job',
                    'login': False, 'yield_time_ms': 10000, 'max_output_tokens': 2000}
            program = ('const result = await tools.exec_command(' + json.dumps(args) +
                       ');text(JSON.stringify({tools:ALL_TOOLS.map(tool => tool.name),result}));')
            item = {'type': 'custom_tool_call', 'id': self.call + '-item', 'call_id': self.call, 'name': 'exec', 'input': program}
        self.requests.append({'bytes': len(raw), 'sha256': digest(raw)})
        response = {'id': self.call + '-' + str(requests), 'model': body['model']}
        events = [('response.created', {'response': response}), ('response.output_item.done', {'item': item}),
                  ('response.completed', {'response': {**response, 'usage': {
                      'input_tokens': 100, 'output_tokens': 12, 'total_tokens': 112}}})]
        reply = Reply(b''.join(broker.sse(kind, {'type': kind, **row}) for kind, row in events))
        return reply, reply


class ObservedResponses(runtime.LocalResponses):
    def send_response(self, code, message=None):
        if self.command == 'POST':
            self.server.post_statuses.append(code)
        super().send_response(code, message)

    def do_POST(self):
        if self.headers.get('x-openai-internal-codex-responses-lite') is not None:
            self.send_error(400)
            return
        self.server.standard_posts += 1
        super().do_POST()


def observe_companion(stop, seen):
    wanted = runtime.CODEX_COMPANION.stat()
    while not stop.wait(.005):
        with os.scandir('/proc') as entries:
            for index, entry in enumerate(entries):
                if index >= 256:
                    return
                if entry.name.isdecimal():
                    with suppress(OSError):
                        node = (Path(entry.path) / 'exe').stat()
                        if (node.st_dev, node.st_ino) == (wanted.st_dev, wanted.st_ino):
                            seen.set()
                            return


def allowance_scope(now):
    directory = Path('/state/allowance')
    directory.mkdir(mode=0o700)
    policy = {'kind': broker.billing.ALLOWANCE_KIND, 'job': 'offline-proof', 'spend_microusd': 1000,
              'expires_unix': now + 120}
    raw = broker.canonical(policy)
    path = directory / 'allowance.json'
    path.write_bytes(raw)
    path.chmod(0o400)
    return broker.JobAllowance(directory, digest(raw), policy)


def rollout(session):
    db = Path('/state/sqlite/state_5.sqlite')
    with closing(sqlite3.connect(db.as_uri() + '?mode=ro', uri=True)) as connection:
        row = connection.execute('SELECT rollout_path FROM threads WHERE id = ?', (session,)).fetchone()
    runtime.require(row is not None, 'SQLite does not associate the stock session with its rollout')
    path = Path(row[0])
    runtime.require(path.is_relative_to(runtime.CODEX_HOME / 'sessions'), 'invalid fixture rollout location')
    return runtime.fixed_read(path, 4 * runtime.TURN_BYTES)


@contextmanager
def offline_exchange(provider, selection, grant, journal, allowance, deadline):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel, HTTPServer(('127.0.0.1', 0), ObservedResponses) as server:
        channel.bind(str(runtime.PROVIDER_SOCKET))
        channel.listen(2)
        channel.settimeout(TURN_SECONDS)
        server.binding, server.deadline, server.standard_posts = bytes.fromhex(grant['request_sha256']), deadline, 0
        server.post_statuses = []
        stop, helper = threading.Event(), threading.Event()

        def forward():
            for _ in range(2):
                try:
                    client, _ = channel.accept()
                except (OSError, TimeoutError):
                    return
                with client:
                    broker.forward(client, provider, selection, grant, journal, deadline, allowance=allowance)

        workers = (threading.Thread(target=forward, daemon=True),
                   threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .05}, daemon=True),
                   threading.Thread(target=observe_companion, args=(stop, helper), daemon=True))
        for worker in workers:
            worker.start()
        try:
            yield server, helper
        finally:
            stop.set()
            server.shutdown()
            channel.close()
            runtime.PROVIDER_SOCKET.unlink()
            for worker in workers:
                worker.join(1)
            runtime.require(not any(worker.is_alive() for worker in workers), 'synthetic broker or process observer cleanup unresolved')


def measure_turn(role, action, tools, allowance, session, prior_prompt, startup):
    challenge = secrets.token_hex(16)
    (runtime.WORK / action).write_text(challenge + '\n')
    provider = OfflineResponses(action, challenge, prior_prompt, startup)
    result_root = Path('/state') / action
    result_root.mkdir(mode=0o700)
    selection = {'role': role, 'action': action, 'job': 'offline-proof', 'logical_session': 'stock-proof',
                 'operation': 'qualification-' + action, 'model': 'gpt-6.2-sol', 'effort': 'high',
                 'workspace': str(runtime.WORK), 'session_uuid': session}
    grant = {'schema': 1, 'auth_profile': broker.PROFILE, 'request_sha256': digest(broker.canonical(selection)),
             'allowance_ref': 'offline-proof', 'allowance_sha256': allowance.digest, 'peer_uid': os.getuid(),
             'peer_gid': os.getgid(), 'spend_microusd': 100, 'seconds': TURN_SECONDS, 'expires_unix': allowance.approval['expires_unix'],
             'max_requests': 2, 'max_request_bytes': BODY_LIMIT, 'max_context_tokens': 4096, 'max_output_tokens': 256,
             'input_microusd_per_million': 1000, 'output_microusd_per_million': 1000, 'observed_models': [selection['model']]}
    journal = broker.Journal(result_root / 'journal.json', selection, grant)
    end = time.monotonic() + TURN_SECONDS
    with offline_exchange(provider, selection, grant, journal, allowance, end) as (server, helper):
        argv = runtime.job_codex_argv(selection, server.server_port, tools)
        prompt = provider.prompt if prior_prompt is not None else (
            'Read the complete startup documents below before starting the authorized job.\n\n' + startup +
            '\n\nAuthorized job request:\n' + provider.prompt)
        with (result_root / 'events').open('xb') as output, (result_root / 'stderr').open('xb') as error:
            failure, cleanup = runtime.run_turn(argv, prompt.encode(), output, error,
                                                {**runtime.ENV, 'CODEX_API_KEY': runtime.LOCAL_BEARER},
                                                seconds=TURN_SECONDS)
    runtime.require(failure is None and cleanup == 'reaped' and server.standard_posts == 2,
                    f'{action} result {failure or "completed"} {cleanup}, '
                    f'{server.standard_posts} standard posts, {len(provider.requests)} synthetic accepts'
                    f', status {server.post_statuses[:4]}, effects {[row["status"] for row in journal.value["attempts"]]}'
                    + ('' if provider.failure is None else ' (' + provider.failure + ')'))
    attempts = journal.value['attempts']
    runtime.require(len(attempts) == 2 and all(row['status'] == 'completed' for row in attempts)
                    and provider.result is not None and helper.is_set(), 'tool, companion, or broker evidence incomplete')
    runtime.require(provider.requests == [{'bytes': row['request_bytes'], 'sha256': row['request_body_sha256']}
                                         for row in attempts], 'broker normalized request projection differs')
    events = runtime.fixed_read(result_root / 'events', 4 * runtime.TURN_BYTES)
    observed = runtime.completed_turn(events)
    runtime.require(session is None or observed == session, 'stock CLI resumed a different session UUID')
    runtime.saved_session(selection, observed)
    fields = {'action': action, 'session_uuid': observed, 'events_sha256': digest(events),
              'argv_sha256': digest(broker.canonical(runtime.job_codex_argv(selection, 1, tools))),
              'result_sha256': provider.result, 'requests': provider.requests, 'tools': provider.tools,
              'nested_tools': provider.children, 'challenge_sha256': digest(challenge.encode()),
              'observed_challenge_sha256': provider.observed_challenge,
              'loaded_companion': True, 'stock_standard': True}
    return fields, provider.prompt


def measure(encoded):
    request = json.loads(encoded, object_pairs_hook=runtime.unique_object)
    role, toolset = request['role'], request['toolset']
    runtime.require(role in ('maintenance', 'development') and os.getuid() != 0, 'unprivileged offline role required')
    runtime.verify_turn_environment()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * runtime.TURN_BYTES,) * 2)
    _, process_limit = resource.getrlimit(resource.RLIMIT_NPROC)
    process_limit = 256 if process_limit < 0 else min(process_limit, 256)
    resource.setrlimit(resource.RLIMIT_NPROC, (process_limit, process_limit))
    for path in (runtime.CODEX_HOME, runtime.STATE / 'sqlite', runtime.STATE / 'logs'):
        path.mkdir(exist_ok=True, mode=0o700)
    runtime.PROVIDER_DIR.mkdir(mode=0o750)
    requirements, config = runtime.role_policy(DIRECTIVE, live=True, development=role == 'development')
    req = runtime.fixed_read(runtime.REQUIREMENTS, 65536, readonly=True)
    user = runtime.fixed_read(runtime.CODEX_HOME / 'config.toml', 8192, readonly=True)
    runtime.require(tomllib.loads(req.decode()) == requirements and tomllib.loads(user.decode()) == config,
                    'sealed fixture does not use the exact ordinary role configuration')
    selection = {'model': toolset['model'], 'effort': toolset['effort']}
    arguments = runtime.codex_tooling_args(selection, {'toolset': toolset})
    allowance = allowance_scope(int(time.time()))
    startup = startup_bundle(role)
    first, prompt = measure_turn(role, 'start', arguments, allowance, None, None, startup)
    prefix = rollout(first['session_uuid'])
    second, _ = measure_turn(role, 'resume', arguments, allowance, first['session_uuid'], prompt, startup)
    final = rollout(first['session_uuid'])
    remaining = allowance.remaining()
    runtime.require(len(final) > len(prefix) and final.startswith(prefix) and remaining['status'] == 'available'
                    and remaining['reserved_microusd'] > 0, 'saved session or scoped allowance did not continue')
    with allowance.connection() as connection:
        effects = connection.execute('SELECT role, operation, attempt, body_sha256, state FROM request_effect '
                                     'ORDER BY role, operation, attempt').fetchall()
    runtime.require(effects == settled_rows(role, (first, second)), 'normalized requests do not match actual allowance settlements')
    return {'fixture': FIXTURE, 'config_sha256': digest(user), 'requirements_sha256': digest(req),
            'startup_sha256': digest(startup.encode()),
            'turns': [first, second], 'rollout_before': len(prefix), 'rollout_after': len(final),
            'rollout_prefix_sha256': digest(prefix), 'rollout_sha256': digest(final),
            'settled_requests': len(effects), 'settled_sha256': digest(broker.canonical(effects)), 'standard_responses': True}


if __name__ == '__main__':
    try:
        raw = sys.stdin.buffer.read(16385)
        runtime.require(0 < len(raw) <= 16384, 'qualification scope exceeds its bound')
        print(json.dumps(measure(raw), sort_keys=True))
    except (RuntimeError, OSError, ValueError, KeyError, TypeError, IndexError, sqlite3.Error) as exc:
        # The runner receives only synthetic inputs; print no process output or path.
        reason = str(exc) if type(exc) is RuntimeError else type(exc).__name__
        print('stock qualification blocked (' + reason[:160] + ')', file=sys.stderr)
        raise SystemExit(2)

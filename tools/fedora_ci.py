#!/usr/bin/env python3
"""Bounded secret-free Fedora Cloud VM probe on a public standard CI runner.

This controller never installs packages into the runner or launches agents.
Runs the maintenance or development producer path with public verified inputs.
"""
import argparse
import base64
import contextlib
import fcntl
import hashlib
import json
import os
import pathlib
import re
import resource
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request

from fedora_ci_guest import (DEVELOPMENT_PHASES, validate_development_report, sealed_load_projection, REPORT_BEGIN, REPORT_END,
                             REPORT_LIMIT, REPORT_FRAME_LIMIT, REPORT_WRITE_SECONDS, REPORT_VERSION, GUEST_PHASES,
                             validate_inputs, validate_initialization, unique_object, validate_executor, STARTUP_MARKER,
                             validate_startup_witness, signed_load_projection)
import public_inputs as public
import fedora_oci
import fedora_ci_storage as kernel_storage

GIB = 1024 ** 3
MIB = 1024 ** 2
BASE = fedora_oci.IMAGE
FINGERPRINT = '36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6'
IMAGE_NAME = 'Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2'
IMAGE_SHA256 = '28680fe5b371a5a82ebf43a31926e086a168e59949d03969c5093e7071f90b7f'
IMAGE_BYTES = 583729152
IMAGE_ROOT = 'https://download.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images/'
CHECKSUM_NAME = 'Fedora-Cloud-44-1.7-x86_64-CHECKSUM'
CHECKSUM_SHA256 = 'a436186ff0e930d77637d03e6f357206b686c4ef3fcde234b6f1da63041d4b32'
HOST_RESERVE = kernel_storage.HOST_RESERVE
OVERLAY_LIMIT = kernel_storage.OVERLAY_LIMIT
OVERHEAD_LIMIT = kernel_storage.OVERHEAD_LIMIT
LOG_LIMIT = 8 * MIB
DU_CAPTURE_LIMIT = 65536  # unchanged until actual diagnostic volume/type is known
SOURCE_LIMIT = 32 * MIB
CONTAINER_SECONDS = 1050  # short helper ceiling retained
VM_SECONDS = 2640
VM_CONTAINER_SECONDS = VM_SECONDS + 30
PUBLIC_SECONDS = 540
CLEANUP_SECONDS = 120
CONTROLLER_SECONDS = 3300
VIRTUAL_BYTES = 32 * GIB
SAFE_ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8'}
PHASES = ('runner-preflight', 'signed-cloud-image', 'tooling', 'source-payload',
          'fedora-boot', 'fedora-preflight', 'bootstrap-inspect', 'bootstrap-status',
          'guest-inputs', 'bootstrap-prepare', 'maintenance-gptbox', 'bootstrap-post-inspect', 'bootstrap-post-status', 'cleanup')
SCENARIOS = ('maintenance', 'development')
NATIVE_LABEL_PREFIX = {'maintenance': 'fedora-m-', 'development': 'fedora-d-'}
NAMESPACE_TOOLS = ('/usr/bin/unshare', '/usr/bin/setpriv', '/usr/bin/sudo', '/usr/bin/timeout')
RUNNER_ENV = ('GITHUB_ACTIONS', 'GITHUB_REPOSITORY', 'GITHUB_EVENT_NAME', 'GITHUB_EVENT_PATH', 'GITHUB_RUN_ID',
              'GITHUB_RUN_ATTEMPT', 'GITHUB_ACTOR', 'RUNNER_TEMP', 'GITHUB_STEP_SUMMARY', 'ImageVersion', 'DP_MERGE_SOURCE')


def select_pull_request(event, source):
    if type(event) is not dict:
        return None
    repository, pull, action = (event.get(key) for key in ('repository', 'pull_request', 'action'))
    if (type(repository) is not dict or repository.get('full_name') != 'oso-gato/dev-pair' or type(pull) is not dict):
        return None
    head = pull.get('head')
    if type(head) is not dict or type(head.get('repo')) is not dict or head['repo'].get('full_name') != repository['full_name']:
        return None
    label = event.get('label')
    if action != 'labeled' or type(label) is not dict:
        return None
    require(type(source) is str and re.fullmatch('[0-9a-f]{40}', source) and head.get('sha') == source,
            'Exact pull request event head differs from the selected source')
    return next((scenario for scenario, prefix in NATIVE_LABEL_PREFIX.items() if label.get('name') == prefix + source), None)


def actions_native_event(supplied):
    # GitHub's job environment, read-only token and exact checkout are the
    # trust boundary. A caller cannot substitute another event file via argv.
    require(os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('GITHUB_EVENT_NAME') == 'pull_request'
            and os.environ.get('GITHUB_REPOSITORY') == 'oso-gato/dev-pair', 'Native Fedora requires the Actions pull request event')
    require(os.environ.get('GITHUB_RUN_ATTEMPT') == '1' and
            re.fullmatch('[1-9][0-9]{0,19}', os.environ.get('GITHUB_RUN_ID', '')),
            'Native Fedora requires the first attempt of an exact Actions run')
    path = pathlib.Path(os.environ.get('GITHUB_EVENT_PATH', ''))
    require(path.is_absolute() and (supplied is None or supplied == path) and path.resolve(strict=True) == path,
            'Native Fedora event path differs from the Actions event')
    return path


def read_pull_request(path, source, *, actions_event=False):
    fd = os.open(path, os.O_RDONLY | (os.O_NOFOLLOW | os.O_NONBLOCK if actions_event else 0))
    with os.fdopen(fd, 'rb') as stream:
        if actions_event:
            node = os.fstat(stream.fileno())
            require(stat.S_ISREG(node.st_mode) and node.st_uid in (0, os.geteuid()) and node.st_nlink == 1
                    and not node.st_mode & 0o022, 'Invalid Actions event file ownership or mode')
        data = stream.read(25 * MIB + 1)
    require(len(data) <= 25 * MIB, 'GitHub event exceeds byte limit')
    try:
        event = json.loads(data, object_pairs_hook=unique_object)
        selected = select_pull_request(event, source)
        if selected and actions_event:
            actor = os.environ.get('GITHUB_ACTOR', '')
            sender = event.get('sender')
            require(type(sender) is dict and re.fullmatch(r'[A-Za-z0-9-]{1,39}', actor) and
                    sender.get('login') == actor, 'Native Fedora label actor differs from the Actions actor')
        return selected
    except (ValueError, UnicodeError, RecursionError):
        raise Blocked('Invalid pull request event') from None


def scratch_root(runner_temp):
    require(runner_temp and pathlib.Path(runner_temp).is_dir(), 'RUNNER_TEMP unavailable')
    # Podman 4.9 rejects runroot paths longer than 50 characters. The normal
    # /home/runner/work/_temp prefix plus our leaf already exceeds that limit.
    # Both fixed volumes and their backing files use a unique short lease.
    parent = pathlib.Path('/tmp')
    info = parent.lstat()
    require(stat.S_ISDIR(info.st_mode) and not parent.is_symlink() and info.st_uid == 0 and
            (not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX), 'short scratch parent is not trusted')
    return pathlib.Path(tempfile.mkdtemp(prefix='dpvm-', dir=parent))


def run_in_private_mount_namespace(source, scenario):
    for tool in NAMESPACE_TOOLS:
        require(pathlib.Path(tool).is_file(), 'required preinstalled namespace tool unavailable: ' + tool)
    ancestor = os.readlink('/proc/self/ns/mnt')
    env = {**SAFE_ENV, **{key: os.environ[key] for key in RUNNER_ENV if key in os.environ}}
    args = ['/usr/bin/sudo', '-n', '/usr/bin/timeout', '--signal=TERM', '--kill-after=1s', f'{CONTROLLER_SECONDS}s',
            '/usr/bin/unshare', '--mount', '--propagation', 'private',
            '--pid', '--mount-proc', '--kill-child=SIGKILL',
            '/usr/bin/setpriv', '--reuid', str(os.getuid()), '--regid', str(os.getgid()), '--init-groups', '--pdeathsig=keep',
            '/usr/bin/env', '-i', *(f'{key}={value}' for key, value in env.items()),
            '/usr/bin/python3', '-B', str(pathlib.Path(__file__).resolve()), '--expected-source', source,
            '--scenario', scenario, '--namespace-parent', ancestor]
    try:
        return subprocess.run(args, env=SAFE_ENV, timeout=CONTROLLER_SECONDS + 5, check=False).returncode
    except subprocess.TimeoutExpired:
        raise Blocked('native namespace controller exceeded its wall-time budget') from None


class Blocked(Exception):
    pass


class StorageMeasurementBlocked(Blocked):
    def __init__(self, message, diagnostics):
        super().__init__(message)
        self.diagnostics = diagnostics


def require(condition, message):
    if not condition:
        raise Blocked(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


@contextlib.contextmanager
def deadline(seconds):
    # Preserve existing absolute timer when bounding nested controller work.
    started = time.monotonic()
    old_timer = signal.getitimer(signal.ITIMER_REAL)
    old_end = started + old_timer[0] if old_timer[0] else None
    end = min(started + seconds, old_end or float('inf'))
    require(end > time.monotonic(), 'controller execution budget exhausted')
    def expired(signum, frame):
        raise Blocked('public dependency phase wall-time budget exceeded')
    previous = signal.getsignal(signal.SIGALRM)
    try:
        signal.signal(signal.SIGALRM, expired)
        signal.setitimer(signal.ITIMER_REAL, max(.000001, end - time.monotonic()))
        yield
    finally:
        elapsed = time.monotonic() >= end
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        if old_end is not None:
            signal.setitimer(signal.ITIMER_REAL, max(.000001, old_end - time.monotonic()), old_timer[1])
        require(not elapsed, 'controller phase wall-time budget exceeded')


def file_hash(path):
    result = hashlib.sha256()
    with open(path, 'rb') as stream:
        for chunk in iter(lambda: stream.read(MIB), b''):
            result.update(chunk)
    return result.hexdigest()


def sanitize(data, limit=12000):
    """Public candidate output is untrusted: escape workflow and terminal controls."""
    text = data.decode('utf-8', 'replace') if isinstance(data, bytes) else str(data)
    text = ''.join(c if c in '\n\t' or 32 <= ord(c) < 127 else '?' for c in text)
    # Both current ::command:: and legacy ##[command] forms are recognized
    # anywhere in a runner log line. Break complete colon runs, not only pairs.
    text = re.sub(r':{2,}', lambda match: ' '.join(match.group()), text).replace('##[', '# #[')
    return ('[truncated; tail follows]\n' if len(text) > limit else '') + text[-limit:]


def safe_json(value):
    """Keep JSON evidence lossless while escaping runner command introducers."""
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=True)
    # Escape inside JSON strings only; structural colons remain valid JSON.
    # json.loads reconstructs every original string/key, including literal
    # backslashes, while the runner never sees either command introducer.
    return re.sub(r'"(?:\\.|[^"\\])*"',
                  lambda match: match.group().replace(':', r'\u003a').replace('#', r'\u0023'), encoded)


def emit_json(prefix, value):
    print(prefix + ' ' + safe_json(value), flush=True)


def emit_text(prefix, value, limit=12000):
    print(prefix + sanitize(value, limit), flush=True)


def evidence_tail(value, limit):
    text = value.decode('utf-8', 'replace') if isinstance(value, bytes) else str(value)
    return ('[truncated; tail follows]\n' if len(text) > limit else '') + text[-limit:]


class HTTPSOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require(newurl.startswith('https://'), 'non-HTTPS dependency redirect denied')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url, destination, maximum, exact_size=None, expected_sha=None, deadline=600):
    require(url.startswith('https://'), 'only official HTTPS dependency URLs are supported')
    started = time.monotonic()
    total = 0
    opener = urllib.request.build_opener(HTTPSOnly())
    with opener.open(url, timeout=30) as response, open(destination, 'xb') as output:
        require(response.geturl().startswith('https://'), 'non-HTTPS response denied')
        while True:
            require(time.monotonic() - started <= deadline, 'dependency download deadline exceeded')
            data = response.read(min(MIB, maximum - total + 1))
            if not data:
                break
            total += len(data)
            require(total <= maximum, 'dependency download exceeds byte limit')
            output.write(data)
    if exact_size is not None:
        require(total == exact_size, 'dependency byte length mismatch')
    if expected_sha is not None:
        require(file_hash(destination) == expected_sha, 'dependency SHA256 mismatch')
    return total


def checksum_identity(plaintext):
    """Require exactly one matching named image/length pair in verified plaintext."""
    text = plaintext.decode('utf-8') if isinstance(plaintext, bytes) else plaintext
    digests = re.findall(r'^SHA256 \(' + re.escape(IMAGE_NAME) + r'\) = ([0-9a-f]{64})$', text, re.M)
    lengths = re.findall(r'^# ' + re.escape(IMAGE_NAME) + r': ([0-9]+) bytes$', text, re.M)
    require(digests == [IMAGE_SHA256] and lengths == [str(IMAGE_BYTES)], 'signed checksum image identity mismatch')
    return {'name': IMAGE_NAME, 'sha256': digests[0], 'bytes': int(lengths[0])}


def run_small(argv, timeout=30, cwd=None, input_data=None):
    result = subprocess.run(argv, cwd=cwd, input=input_data, capture_output=True,
                            env=SAFE_ENV, timeout=timeout)
    require(result.returncode == 0, 'command failed: ' + evidence_tail(result.stderr, 1500))
    require(len(result.stdout) <= SOURCE_LIMIT, 'command output exceeds limit')
    return result.stdout


def verify_checksum(key_bundle, signed_checksum, home):
    home.mkdir(mode=0o700)
    gpg = ['/usr/bin/gpg', '--batch', '--no-options', '--no-autostart', '--no-auto-key-retrieve', '--homedir', str(home)]
    run_small(gpg + ['--import', str(key_bundle)])
    key = run_small(gpg + ['--export', FINGERPRINT])
    require(key, 'Fedora 44 signing key absent')
    keyring = home / 'fedora44.gpg'
    keyring.write_bytes(key)
    # Explicit isolated keyring: no trust in other Fedora keys from the bundle.
    result = subprocess.run(gpg + ['--no-default-keyring', '--keyring', str(keyring), '--status-fd=1',
                                  '--verify', str(signed_checksum)], capture_output=True, env=SAFE_ENV, timeout=30)
    require(result.returncode == 0, 'Fedora checksum signature verification failed')
    fingerprints = re.findall(rb'^\[GNUPG:\] VALIDSIG ([0-9A-F]{40}) ', result.stdout, re.M)
    require(fingerprints == [FINGERPRINT.encode()], 'unexpected Fedora signer fingerprint')
    # Only parse the text after successful cryptographic verification. The
    # immutable file digest also rules out ambiguous extra clear-signed content.
    require(file_hash(signed_checksum) == CHECKSUM_SHA256, 'signed checksum file identity mismatch')
    return checksum_identity(signed_checksum.read_bytes())


def du_disappearance(root, line):
    match = re.fullmatch(rb"(?:/usr/bin/)?du: cannot (access|read directory) '([^'\r\n]+)': No such file or directory", line)
    if match is not None and match[2].startswith(os.fsencode(root) + b'/') and b'..' not in match[2].split(b'/'):
        return match[1].decode()
    fatal = re.fullmatch(rb'(?:/usr/bin/)?du: fts_read failed: ([^\r\n]+): No such file or directory', line)
    if fatal is not None and fatal[1].startswith(os.fsencode(root) + b'/') and b'..' not in fatal[1].split(b'/'):
        return 'fts_read'
    return None


def du_diagnostics(root, result, seen=None, truncated=False):
    counts = {'access_enoent': 0, 'read_directory_enoent': 0, 'fatal_fts_enoent': 0, 'other': 0}
    for line in result.stderr.splitlines():
        kind = du_disappearance(root, line)
        field = {'access': 'access_enoent', 'read directory': 'read_directory_enoent', 'fts_read': 'fatal_fts_enoent'}.get(kind, 'other')
        counts[field] += 1
    return {'exit_status': result.returncode, 'capture_limit_bytes': DU_CAPTURE_LIMIT,
            'stdout_bytes_seen': (seen or {}).get('stdout', len(result.stdout)),
            'stderr_bytes_seen': (seen or {}).get('stderr', len(result.stderr)),
            'retained_diagnostic_lines': sum(counts.values()), 'retained_line_types': counts,
            'retained_trailing_partial_line': bool(result.stderr and not result.stderr.endswith(b'\n')),
            'truncated': truncated, 'counts_cover': 'retained prefix only' if truncated else 'complete captured output',
            'stderr_tail': evidence_tail(result.stderr, 2048), 'stdout_tail': evidence_tail(result.stdout, 512)}


def storage_diagnostics(root,result,seen=None,truncated=False):
    return {'schema':1,'exit_status':result.returncode,'capture_limit_bytes':DU_CAPTURE_LIMIT,
        'stdout_bytes_seen':(seen or {}).get('stdout',len(result.stdout)),'stderr_bytes_seen':(seen or {}).get('stderr',len(result.stderr)),
        'stdout_sha256':hashlib.sha256(result.stdout).hexdigest(),'stderr_sha256':hashlib.sha256(result.stderr).hexdigest(),
        'truncated':bool(truncated),'counts_cover':'retained prefix only' if truncated else 'complete captured output'}

def parse_storage(root,result,expected,worker_sha):
    try:
        require(len(result.stdout)+len(result.stderr)<=DU_CAPTURE_LIMIT and len(result.stdout)<=2048 and not result.stderr,'storage measurement diagnostics rejected')
        value=json.loads(result.stdout,object_pairs_hook=unique_object)
        require(type(value) is dict and set(value)=={'schema','worker_sha256','root','status','allocated_bytes','reason','counters'} and type(value['schema']) is int and value['schema']==1 and value['worker_sha256']==worker_sha and value['root']==expected,'invalid storage worker binding')
        require(type(value['root']) is dict and all(type(v) is int for v in value['root'].values()),'invalid storage root identity')
        counters=value['counters'];require(type(counters) is dict and set(counters)=={'entries','unique_inodes','vanished'} and all(type(v) is int and v>=0 for v in counters.values()) and counters['entries']<=524288 and counters['unique_inodes']<=262144 and counters['vanished']<=counters['entries'] and counters['unique_inodes']<=counters['entries']+1,'invalid storage counters')
        status=value['status'];size=value['allocated_bytes']
        if status=='failed':
            require(result.returncode==2 and size is None and value['reason'] in (
                'root-identity','identity-changed','permission','io','unsupported','mount-boundary',
                'mount-id-missing','mount-id-equal','mountinfo-unavailable','mountinfo-row-shape','mountinfo-device',
                'mountinfo-root-missing','mountinfo-entry-missing','held-root-path-missing','held-entry-path-missing',
                'held-entry-path-mismatch','root-path-outside-mount','bind-source-outside-root',
                'bind-source-before-missing','bind-source-before-identity','bind-source-before-exdev',
                'bind-source-before-exdev-regular','bind-source-before-exdev-nondirectory','bind-source-before-exdev-empty-name',
                'bind-source-before-exdev-parent-open','bind-source-before-exdev-parent-identity',
                'bind-source-before-exdev-overlay','bind-source-before-exdev-filesystem',
                'bind-source-before-exdev-leaf-open','bind-source-before-exdev-leaf-mount',
                'bind-source-after-missing','bind-source-after-identity','bind-source-after-exdev',
                'entry-reopen-missing','entry-resolve-exdev','entry-reopen-exdev','entry-limit','inode-limit','depth-limit','deadline',
                'enumeration-disappeared',
            ),'invalid worker failure')
            raise StorageMeasurementBlocked('storage worker reported bounded failure',{**storage_diagnostics(root,result),'worker':value})
        require(status in ('complete','provisional','no-total') and result.returncode==(1 if status=='no-total' else 0),'storage measurement failed or unsupported')
        require((status=='no-total' and size is None and value['reason']=='enumeration-disappeared') or (status in ('complete','provisional') and type(size) is int and 0<=size<2**63 and size%512==0 and value['reason']=='none' and counters['unique_inodes']>=1),'invalid storage measurement total')
        require(status!='complete' or counters['vanished']==0,'invalid stable storage sample')
        require(status!='provisional' or counters['vanished']>0,'invalid provisional storage sample')
        return size,status!='complete'
    except StorageMeasurementBlocked:raise
    except (Blocked,ValueError,KeyError,TypeError,RecursionError) as error:
        raise StorageMeasurementBlocked('storage worker result rejected',storage_diagnostics(root,result)) from None

def capture_du(root, argv):
    buffers = {'stdout': bytearray(), 'stderr': bytearray()}
    seen = {'stdout': 0, 'stderr': 0}
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=SAFE_ENV, start_new_session=True)
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ, 'stdout')
    selector.register(process.stderr, selectors.EVENT_READ, 'stderr')
    started = time.monotonic()
    failure = None
    try:
        while selector.get_map():
            require(time.monotonic() - started < 5, 'storage measurement deadline exceeded')
            for key, _ in selector.select(timeout=.1):
                data = os.read(key.fileobj.fileno(), 4096)
                if not data:
                    selector.unregister(key.fileobj)
                    continue
                seen[key.data] += len(data)
                remaining = DU_CAPTURE_LIMIT - sum(map(len, buffers.values()))
                buffers[key.data].extend(data[:remaining])
                require(sum(seen.values()) <= DU_CAPTURE_LIMIT, 'storage measurement diagnostic limit exceeded')
        return subprocess.CompletedProcess(argv, process.wait(timeout=1), bytes(buffers['stdout']), bytes(buffers['stderr']))
    except (Blocked, subprocess.SubprocessError) as exc:
        result = subprocess.CompletedProcess(argv, process.poll(), bytes(buffers['stdout']), bytes(buffers['stderr']))
        failure = StorageMeasurementBlocked(str(exc), storage_diagnostics(root, result, seen, truncated=True))
        raise failure from exc
    finally:
        selector.close()
        process.stdout.close()
        process.stderr.close()
        if process.poll() is None:
            try:
                if argv[0] == 'sudo':
                    # SIGTERM lets sudo relay to its root command. Independently,
                    # the root-side timeout below bounds even an orphaned scan.
                    process.terminate()
                else:
                    os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                process.wait(timeout=7 if argv[0] == 'sudo' else 1)
            except subprocess.TimeoutExpired:
                if failure:
                    failure.diagnostics['termination'] = 'controller wait expired; fixed root-side timeout remains the scan bound'
                try:
                    process.kill()
                except (ProcessLookupError, PermissionError):
                    pass
                try:
                    process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    pass  # failure remains blocked; root-side timeout is independent
        if failure:
            failure.diagnostics['controller_exit_status'] = process.poll()


def parse_du(root, result):
    try:
        return validate_du(root, result)
    except Blocked as exc:
        raise StorageMeasurementBlocked(str(exc), du_diagnostics(root, result)) from exc


def validate_du(root, result):
    require(len(result.stdout) + len(result.stderr) <= DU_CAPTURE_LIMIT, 'storage measurement diagnostic limit exceeded')
    summary = re.fullmatch(rb'([0-9]+)\t' + re.escape(os.fsencode(root)) + rb'\n', result.stdout)
    if result.returncode == 0:
        require(summary is not None, 'invalid storage measurement summary')
        require(not result.stderr, 'unexpected storage measurement diagnostics')
        return int(summary[1]), False
    require(result.returncode == 1 and result.stderr, 'storage measurement failed')
    # Accept only GNU du's precise ENOENT traversal race, beneath this owned
    # root. Permission, I/O, mount, sudo and unrecognized errors stay blockers.
    kinds = [du_disappearance(root, line) for line in result.stderr.splitlines()]
    require(all(kind is not None for kind in kinds), 'storage measurement has non-disappearance errors')
    if summary is None:
        require(result.stdout == b'' and 'fts_read' in kinds, 'invalid storage measurement summary')
        # A fatal traversal race supplies no total. It is retryable evidence,
        # never zero bytes or an independently usable measurement.
        return None, True
    return int(summary[1]), True


def measure_storage(root, live=False, sudo=True, attempts=3, expected_root=None, worker_sha=None):
    require(type(attempts) is int and 1 <= attempts <= 3, 'invalid storage retry bound')
    worker=pathlib.Path(__file__).with_name('storage_measure.py')
    require(not worker.is_symlink() and worker.is_file(),'storage worker source rejected')
    actual_sha=file_hash(worker);worker_sha=actual_sha if worker_sha is None else worker_sha
    require(actual_sha==worker_sha,'storage worker source changed')
    if expected_root is None:
        try:node=os.stat(root,follow_symlinks=False)
        except OSError:raise StorageMeasurementBlocked('storage root unavailable',{'schema':1,'worker_sha256':worker_sha,'availability':'not-launched','reason':'root-identity'}) from None
        expected={'device':node.st_dev,'inode':node.st_ino,'owner':node.st_uid}
    else:expected=expected_root
    argv = (['sudo', '-n'] if sudo else []) + ['/usr/bin/timeout', '--signal=TERM', '--kill-after=1s', '5s',
        '/usr/bin/prlimit','--core=0:0','--as=268435456:268435456','--nofile=256:256','--','/usr/bin/python3','-I',str(worker),
        '--root',str(root),'--device',str(expected['device']),'--inode',str(expected['inode']),'--owner',str(expected['owner']),'--sha256',worker_sha]
    maximum = None
    usable = missing = 0
    for attempt in range(attempts):
        try:
            result = capture_du(root, argv)
            size, vanished = parse_storage(root,result,expected,worker_sha)
        except StorageMeasurementBlocked as exc:
            exc.diagnostics.update(worker_sha256=worker_sha,root_identity=expected,attempts=attempt + 1, usable_samples=usable,
                                   missing_total_samples=missing, max_observed_bytes=maximum)
            raise
        if size is None:
            missing += 1
        else:
            usable += 1
            maximum = size if maximum is None else max(maximum, size)
        context = {'attempts': attempt + 1, 'usable_samples': usable,
                   'missing_total_samples': missing, 'max_observed_bytes': maximum}
        if maximum is not None and maximum > OVERHEAD_LIMIT:
            raise StorageMeasurementBlocked('capacity blocked: tooling/source overhead limit exceeded',
                                            {**storage_diagnostics(root, result), **context})
        if not vanished:
            return {'bytes':maximum,'provisional':False,'worker_sha256':worker_sha,'root_identity':expected,**context}
    # Live churn can produce valid but incomplete traversals. Keep the largest
    # observed count; it is provisional, never a completed-phase validation.
    if maximum is None:
        raise StorageMeasurementBlocked('storage measurement produced no usable total within bounded retries',
                                        {**storage_diagnostics(root, result), **context})
    if not live:
        raise StorageMeasurementBlocked('storage measurement did not stabilize within bounded retries',
                                        {**storage_diagnostics(root, result), **context})
    return {'bytes':maximum,'provisional':True,'worker_sha256':worker_sha,'root_identity':expected,**context}


TOOL_STAGES = ('run-shell-entered','timeout-launch','payload-entered','upgrade','install','rpm-hash',
               'cache-clean','payload-complete','timeout-exit')


def _stage(stage):
    require(stage in TOOL_STAGES, 'unknown tooling diagnostic stage')
    return "printf 'DP_TOOL_STAGE "+stage+"\\n' || :; "


def tooling_payload():
    # Freshness is a signed-repository candidate operation, not runtime mutation.
    return ('set -eu; '+_stage('payload-entered')+_stage('upgrade')+
                 'dnf -y --refresh --setopt=gpgcheck=1 --setopt=localpkg_gpgcheck=1 '
                 '--setopt=keepcache=True --disablerepo="*" --enablerepo=fedora --enablerepo=updates upgrade; '
                 +_stage('install')+
                 'dnf -y --setopt=gpgcheck=1 --setopt=localpkg_gpgcheck=1 --setopt=keepcache=True '
                 '--setopt=install_weak_deps=False --disablerepo="*" --enablerepo=fedora --enablerepo=updates '
                 'install qemu-system-x86-core qemu-img genisoimage python3 seabios-bin; '
                 +_stage('rpm-hash')+
                 'find /var/cache -type f -name "*.rpm" -exec sha256sum {} + > /tool-rpm-sha256.txt; '
                 'test -s /tool-rpm-sha256.txt; '+_stage('cache-clean')+'dnf clean all; '+_stage('payload-complete'))


def tooling_shell():
    import shlex
    return (_stage('run-shell-entered')+_stage('timeout-launch')+
            'if /usr/bin/timeout --signal=TERM --kill-after=10s 540s /bin/sh -ec '+shlex.quote(tooling_payload())+
            '; then dp_tool_rc=0; else dp_tool_rc=$?; fi; '
            'printf \'DP_TOOL_STAGE timeout-exit %s\\n\' "$dp_tool_rc" || :; exit "$dp_tool_rc"')


def tooling_recipe():
    return (f'FROM {BASE}\nRUN '+tooling_shell()+'\n'
            + 'RUN /usr/bin/rpm -qa --qf \'%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\\n\' | /usr/bin/sort > /tool-rpms.txt\n'
            + 'COPY qemu_entry.py /usr/local/bin/dp-qemu-entry.py\n'
            + 'ENTRYPOINT ["/usr/bin/python3", "/usr/local/bin/dp-qemu-entry.py"]\n')


def tooling_stage_evidence(data, truncated=False):
    observed=[];exit_status=None;last=-1;invalid=False;order_invalid=False;partial=False
    if len(data)>LOG_LIMIT:data=data[:LOG_LIMIT];truncated=True
    lines=data.split(b'\n')
    for index,line in enumerate(lines):
        if not line.startswith(b'DP_TOOL_STAGE '):continue
        if index==len(lines)-1:
            partial=True;continue
        line+=b'\n'
        match=re.fullmatch(rb'DP_TOOL_STAGE ([a-z-]+)(?: ([0-9]{1,3}))?\n',line)
        if match is None:
            invalid=True;continue
        stage=match[1].decode('ascii');number=match[2]
        if stage not in TOOL_STAGES or (stage=='timeout-exit')!=(number is not None) or number is not None and int(number)>255:
            invalid=True;continue
        index=TOOL_STAGES.index(stage)
        if index<=last:order_invalid=True;continue
        last=index;observed.append(stage)
        if number is not None:exit_status=int(number)
    return {'availability':'unavailable' if truncated or invalid or order_invalid or not observed else 'observed',
            'observed':observed,'timeout_exit_status':exit_status,'marker_invalid':invalid,'order_invalid':order_invalid,
            'capture_truncated':bool(truncated),'partial_marker_discarded':partial,
            'all_stages_observed':observed==list(TOOL_STAGES) and not (truncated or invalid or order_invalid or partial)}


def verification_evidence(directory, source, tooling=None):
    # Preserve bounded original public crypto evidence before downstream
    # packaging failures or isolated scratch cleanup can remove it.
    receipt_data, _ = public.capture_regular(directory / 'receipt.json', 65536)
    receipt = json.loads(receipt_data, object_pairs_hook=unique_object)
    artifacts, _, codex_source, codex_sha, codex_bytes = public.selected_tooling(tooling)
    expected_artifacts = public.artifact_receipt(artifacts)
    require(type(receipt) is dict and set(receipt) == set(('version kind helper_source_sha exit_status result codex_source_sha codex_binary_sha256 codex_binary_bytes artifacts verification_output_sha256 note').split()),
            'Original verification receipt schema mismatch')
    require(type(receipt.get('version')) is int and receipt.get('version') == 1 and receipt.get('kind') == 'public-codex-verification-receipt' and
            receipt.get('helper_source_sha') == source and type(receipt.get('exit_status')) is int and receipt.get('exit_status') == 0 and receipt.get('result') == 'Verified OK' and
            receipt.get('codex_source_sha') == codex_source and receipt.get('codex_binary_sha256') == codex_sha and
            receipt.get('artifacts') == expected_artifacts and receipt.get('codex_binary_bytes') == codex_bytes and receipt.get('note') == public.VERIFICATION, 'Original public verification receipt identity mismatch')
    bundle, bundle_sha = public.capture_regular(directory / 'codex.sigstore', artifacts['codex.sigstore'][1],
                                               exact_size=artifacts['codex.sigstore'][1])
    require(bundle_sha == artifacts['codex.sigstore'][2], 'Original signature bundle mismatch')
    proof, proof_sha = public.capture_regular(directory / 'cosign-verification.txt', MIB)
    require(proof_sha == receipt['verification_output_sha256'] and b'Verified OK' in proof, 'Original verification output mismatch')
    return {'receipt': receipt, 'bundle_base64': base64.b64encode(bundle).decode(), 'bundle_sha256': bundle_sha,
            'output_base64': base64.b64encode(proof[:32768]).decode(), 'output_sha256': proof_sha,
            'output_bytes': len(proof), 'output_truncated': len(proof) > 32768}


def seed_data(source, inputs, guest_sha):
    validate_inputs(inputs)
    require(inputs['source_sha'] == source and re.fullmatch('[0-9a-f]{64}', guest_sha), 'invalid payload identity')
    # Only public hashes and filenames enter NoCloud; password exists in guest only.
    command = ['/usr/bin/python3', '/run/dev-pair-payload/guest.py', '--stage-systemd', '--source', source,
               '--inputs-json', json.dumps(inputs, sort_keys=True), '--guest-sha256', guest_sha]
    return ('#cloud-config\n'
            'disable_root: true\nssh_pwauth: false\n'
            'bootcmd:\n  - [mkdir, -p, /run/dev-pair-payload]\n'
            '  - [mount, -o, "ro,nosuid,nodev,noexec", "LABEL=DPPAYLOAD", /run/dev-pair-payload]\n'
            'runcmd:\n  - ' + json.dumps(command) + '\n')


def startup_witness(console, expected_inputs, expected_guest):
    # Scan the already aggregate-bounded console before diagnostic tail truncation.
    # Neither a valid failure witness nor any console bytes can satisfy parse_serial.
    count = console.count(STARTUP_MARKER)
    evidence = {'availability': 'absent' if not count else 'ambiguous' if count != 1 else 'invalid', 'markers': count}
    if count != 1:
        return evidence
    start = console.index(STARTUP_MARKER)
    window = console[start:start + 4097]
    end = window.find(b'\n')
    if end < 0 or end + 1 > 4096:
        evidence['availability'] = 'partial-or-excessive'
        return evidence
    data = window[:end + 1]
    evidence.update(bytes=len(data), sha256=sha256(data))
    try:
        value = json.loads(data[len(STARTUP_MARKER):], object_pairs_hook=unique_object)
        evidence['diagnostic'] = validate_startup_witness(value, expected_inputs, expected_guest)
        evidence['availability'] = 'validated-failure-only'
        evidence['retained_base64'] = base64.b64encode(data).decode()
    except (ValueError, UnicodeError, TypeError, RecursionError):
        pass
    return evidence


def parse_serial(data, expected_source, expected_guest, expected_inputs):
    # Treat serial assertions as candidate-controlled test evidence. Require
    # one complete result, exact identities and every requested phase.
    require(len(data) <= REPORT_FRAME_LIMIT and data.startswith(REPORT_BEGIN) and data.endswith(REPORT_END) and
            data.count(REPORT_BEGIN) == data.count(REPORT_END) == 1, 'missing, partial or ambiguous dedicated Fedora report frame')
    body = data[len(REPORT_BEGIN):-len(REPORT_END)]
    require(0 < len(body) <= REPORT_LIMIT, 'guest result exceeds byte limit')
    def unique(items):
        value = {}
        for key, item in items:
            require(key not in value, 'duplicate guest result field')
            value[key] = item
        return value
    result = json.loads(body, object_pairs_hook=unique)
    validate_inputs(expected_inputs)
    if expected_inputs.get('scenario') == 'development':
        return validate_development_report(result, expected_source, expected_guest, expected_inputs)
    require(type(result) is dict and set(result) == {'version', 'source_sha', 'guest_sha256', 'inputs', 'initialization', 'phases', 'identity', 'diagnostics'}, 'invalid guest result shape')
    require(type(result['version']) is int and result['version'] == REPORT_VERSION and
            result['source_sha'] == expected_source and result['guest_sha256'] == expected_guest,
            'guest source/implementation identity mismatch')
    validate_inputs(result['inputs'])
    validate_inputs(expected_inputs)
    require(result['inputs'] == expected_inputs and result['inputs']['source_sha'] == expected_source, 'guest public input identity mismatch')
    require(type(result['identity']) is dict and type(result['diagnostics']) is dict and type(result['initialization']) is dict, 'invalid guest evidence objects')
    operations=result['diagnostics'].get('public_operations',{})
    if type(operations) is dict:
        for name in ('prepare','adapter'):
            group=operations.get(name)
            if type(group) is not dict:continue
            if 'sealed_signed_load' in group:
                require(sealed_load_projection(group['sealed_signed_load'],expected_inputs,signed_load_projection(group.get('sealed_signed_load_binding',{}),expected_inputs))==group['sealed_signed_load'], 'Invalid sealed load projection')
            for key in ('records','recent_metadata'):
                rows=group.get(key,[])
                if type(rows) is not list:continue
                for entry in rows:
                    if type(entry) is not dict or 'signed_load_payload' not in entry:continue
                    value=entry['signed_load_payload']
                    if value=={'availability':'unavailable'}:continue
                    bound={**entry,'diagnostic_identity':value.get('identity') if type(value) is dict else None}
                    require(signed_load_projection(bound,expected_inputs,'prepare' if name=='prepare' else 'maintenance-gptbox')==value,
                            'invalid signed load public payload evidence')
    required = set(GUEST_PHASES)
    require(type(result['phases']) is dict and set(result['phases']) == required, 'missing guest phases')
    for phase in result['phases'].values():
        require(type(phase) is dict and set(phase) == {'status', 'detail'} and
                phase['status'] in ('pass', 'fail', 'blocked') and type(phase['detail']) is str and
                len(phase['detail']) <= 4000, 'invalid guest phase')
    if any(phase['status'] == 'pass' for phase in result['phases'].values()):
        validate_executor(result['identity'].get('provisioning_executor'), expected_inputs, expected_guest)
    observed = result['initialization']
    if observed:
        validate_initialization(observed, expected_inputs)
    for name in ('bootstrap-prepare', 'maintenance-gptbox'):
        if result['phases'][name]['status'] == 'pass':
            require(observed.get('source_sha') == expected_source and observed.get('context_sha256') == expected_inputs['context_sha256'] and
                    observed.get('distrobox_sha') == expected_inputs['distrobox_sha'] and observed.get('job_admission') is False and
                    observed.get('prepare') == 'complete' and observed.get('prepared_image_verified') is True and
                    type(observed.get('packages_sha256')) is str and observed.get('package_count', 0) > 0 and
                    type(observed.get('prepared_image_id')) is str and re.fullmatch('[0-9a-f]{64}', observed['prepared_image_id']), 'missing matching actual preparation evidence')
            if name == 'maintenance-gptbox':
                require(observed.get('exit_status') == 0 and observed.get('phase') == 'complete' and
                        observed.get('maintenance_gptbox') == 'complete' and observed.get('assembled_image_verified') is True and
                        observed.get('boundary_and_version_cycles') == 2 and observed.get('runtime_container_removed') is True and
                        type(observed.get('assembled_image_id')) is str and re.fullmatch('[0-9a-f]{64}', observed['assembled_image_id']), 'missing matching actual assembly evidence')
    return result


def report_witness(data, overflow=False, *, include_bytes=True):
    complete = (not overflow and 0 < len(data) - len(REPORT_BEGIN) - len(REPORT_END) <= REPORT_LIMIT and
                data.startswith(REPORT_BEGIN) and data.endswith(REPORT_END) and
                data.count(REPORT_BEGIN) == data.count(REPORT_END) == 1)
    evidence = {'retained_bytes': len(data), 'sha256': sha256(data), 'overflow': overflow,
            'framing_complete': complete,
            'frame_limit_bytes': REPORT_FRAME_LIMIT, 'begin_markers': data.count(REPORT_BEGIN),
            'end_markers': data.count(REPORT_END), 'starts_with_begin': data.startswith(REPORT_BEGIN),
            'ends_with_end': data.endswith(REPORT_END)}
    if include_bytes:
        evidence.update(head_hex=data[:128].hex(), tail_hex=data[-128:].hex(), retained_base64=base64.b64encode(data).decode('ascii'))
    return evidence


class ReportPipe:
    """One controller-owned pipe pair; QEMU must never fall back to base."""
    def __init__(self, directory, *, retire_paths=True):
        self.directory = directory
        self.retire_paths = retire_paths
        self.base = directory / 'result'
        self.reader = self.keeper = None
        self.paths = {}
        self.data = bytearray()
        self.overflow = False

    def __enter__(self):
        info = self.directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and not self.directory.is_symlink() and info.st_uid == os.getuid() and
                not info.st_mode & 0o022, 'report pipe directory must be owned and protected')
        require(not os.path.lexists(self.base), 'QEMU report fallback base must be absent')
        try:
            for suffix in ('.in', '.out'):
                path = pathlib.Path(str(self.base) + suffix)
                os.mkfifo(path, 0o600)
                info = path.lstat()
                self.paths[path] = (info.st_dev, info.st_ino)
                require(stat.S_ISFIFO(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600,
                        'report pipe must be owned nonsymlink FIFO0600')
            output = pathlib.Path(str(self.base) + '.out')
            self.reader = os.open(output, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            self.keeper = os.open(output, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            for fd in (self.reader, self.keeper):
                info = os.fstat(fd)
                require(stat.S_ISFIFO(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600 and
                        (info.st_dev, info.st_ino) == self.paths[output], 'report pipe changed while opening')
            require(not os.path.lexists(self.base), 'QEMU report fallback base appeared')
            return self
        except BaseException:
            self.close()
            raise

    def release_keeper(self):
        if self.keeper is not None:
            fd, self.keeper = self.keeper, None
            os.close(fd)

    def close(self):
        try:
            self.release_keeper()
        finally:
            if self.reader is not None:
                fd, self.reader = self.reader, None
                os.close(fd)
        if not self.retire_paths:
            return
        for path, identity in self.paths.items():
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISFIFO(info.st_mode) and (info.st_dev, info.st_ino) == identity:
                path.unlink()

    def __exit__(self, *args):
        self.close()


class Probe:
    def __init__(self, source, root, scenario='maintenance', *, release=None):
        require(scenario in SCENARIOS, 'invalid requested Fedora scenario')
        self.source = source
        self.scenario = scenario
        self.release = release
        self.repo = pathlib.Path(__file__).resolve().parents[1]
        self.lease = root
        info = root.lstat()
        require(stat.S_ISDIR(info.st_mode) and not root.is_symlink() and info.st_uid == os.getuid(),
                'scratch must be an owned nonsymlink directory')
        self.storage = kernel_storage.KernelStorage(root, self.privileged, self.measure_mapper if release is None else None)
        self.mapper_helper = None
        self.root = self.storage.overhead.path
        self.overlay = self.storage.overlay.path
        require(all(len(os.fsencode(self.root / name)) <= 50 for name in ('graph', 'runroot', 'tmp')),
                'scratch engine paths exceed Podman 50-byte runroot compatibility limit')
        self.scratch_identity = (info.st_dev, info.st_ino)
        self.image_copy_active = False
        self.engine_activity = False
        self.primary_image_failure = None
        if release is None:
            workflow = '.github/workflows/fedora-vm.yml'
            trigger = {'run_id': os.environ.get('GITHUB_RUN_ID'), 'run_attempt': os.environ.get('GITHUB_RUN_ATTEMPT'),
                       'label_actor': os.environ.get('GITHUB_ACTOR'), 'label': NATIVE_LABEL_PREFIX[scenario] + source}
        else:
            workflow, trigger = release.report_identity()
        self.report = {'version': REPORT_VERSION, 'source_sha': source, 'executor': 'public-standard-ubuntu-24.04/Fedora44-QEMU',
                       'controller_sha256': file_hash(pathlib.Path(__file__)),
                       'workflow': workflow, 'workflow_sha256': file_hash(self.repo / workflow),
                       'storage_controller_sha256': file_hash(pathlib.Path(kernel_storage.__file__)),
                       'trigger': trigger,
                       'phases': {name: {'status': 'blocked', 'detail': 'Not reached'}
                                  for name in (PHASES if scenario == 'maintenance' else (*PHASES[:5], *DEVELOPMENT_PHASES, 'cleanup'))},
                       'limits': {'overlay_bytes': OVERLAY_LIMIT, 'host_reserve_bytes': HOST_RESERVE,
                                  'overhead_bytes': OVERHEAD_LIMIT, 'log_bytes': LOG_LIMIT,
                                  'parent_headroom_bytes': kernel_storage.PARENT_HEADROOM,
                                  'overhead_inodes': self.storage.overhead.inodes, 'overlay_inodes': self.storage.overlay.inodes,
                                  'report_json_bytes': REPORT_LIMIT, 'report_frame_bytes': REPORT_FRAME_LIMIT,
                                  'report_write_seconds': REPORT_WRITE_SECONDS,
                                  'container_seconds': CONTAINER_SECONDS, 'vm_container_seconds': VM_CONTAINER_SECONDS, 'guest_virtual_bytes': VIRTUAL_BYTES,
                                  'controller_seconds': CONTROLLER_SECONDS, 'public_seconds': PUBLIC_SECONDS, 'vm_seconds': VM_SECONDS, 'cleanup_seconds': CLEANUP_SECONDS,
                                  'cpus': 3, 'memory_bytes': 8 * GIB, 'guest_cpus': 2, 'guest_memory_bytes': 6 * GIB},
                       'hostinger_acceptance': False, 'job_admission': False}
        self.report['scenario'] = scenario
        if release is not None:
            release.report_profile(self)
        self.engine_env = {**SAFE_ENV, 'TMPDIR': str(self.root / 'tmp'), 'HOME': str(self.root / 'home'),
                           'XDG_RUNTIME_DIR': str(self.root / 'runtime'), 'REGISTRY_AUTH_FILE': str(self.root / 'empty-auth.json'),
                           'CONTAINERS_CONF_OVERRIDE': str(self.root / 'containers.conf')}
        self.podman = self.engine_command()
        self.container = 'dp-fedora-probe-' + root.name.rsplit('-', 1)[-1]
        self.log_used = 0
        self.phase_end = None
        self.engine_paths = {}

    def engine_command(self, *, copy_tmp=None, limits=()):
        env = self.engine_env if copy_tmp is None else {**self.engine_env, 'TMPDIR': str(copy_tmp)}
        return ['sudo', '-n', '/usr/bin/env', '-i', *(f'{key}={value}' for key, value in env.items()), *limits,
                '/usr/bin/podman', '--root=' + str(self.root / 'graph'), '--runroot=' + str(self.root / 'runroot'),
                '--tmpdir=' + str(self.root / 'tmp'), '--hooks-dir=' + str(self.root / 'empty-hooks'),
                '--storage-driver=overlay', '--events-backend=file', '--cgroup-manager=cgroupfs']

    def privileged(self, *args, seconds=10):
        if self.phase_end is not None:
            seconds = min(seconds, self.phase_end - time.monotonic())
        require(seconds > 0, 'kernel storage operation deadline exhausted')
        return run_small(['/usr/bin/sudo', '-n', '/usr/bin/timeout', '--signal=TERM', '--kill-after=1s',
                          f'{seconds:.6f}s', *args], timeout=seconds + 2)

    def seal_mapper_helper(self, seconds):
        seals = kernel_storage.mapper_seals()
        source = run_small(['/usr/bin/git', '-C', str(self.repo), 'cat-file', 'blob',
                            self.source + ':tools/fedora_ci_storage.py'], timeout=seconds)
        require(0 < len(source) <= 65536 and sha256(source) == self.report['storage_controller_sha256'],
                'exact linear mapper helper source unavailable')
        fd = os.memfd_create('dev-pair-storage', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        with contextlib.ExitStack() as stack:
            script = stack.enter_context(os.fdopen(fd, 'w+b'))
            script.write(source)
            script.flush()
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
            script.seek(0)
            self.mapper_helper = script
            stack.pop_all()

    def measure_mapper(self, lease, identity, mount, operation_end=None):
        remaining = signal.getitimer(signal.ITIMER_REAL)[0]
        now = time.monotonic()
        end = min(now + 2, self.phase_end if self.phase_end is not None else now + 2,
                  now + (remaining or 2), operation_end if operation_end is not None else now + 2)
        reason = 'unavailable'
        try:
            require(os.getpid() == 1 and os.getuid() != 0 and end > now, 'linear mapper controller unavailable')
            if self.mapper_helper is None:
                self.seal_mapper_helper(end - time.monotonic())
            fd = os.memfd_create('dev-pair-mapper-reply', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            try:
                os.ftruncate(fd, 128)
                fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
                seconds = end - time.monotonic()
                require(seconds > .05, 'linear mapper deadline exhausted')
                argv = ['/usr/bin/sudo', '-n', '/usr/bin/timeout', '--signal=KILL', f'{seconds-.05:.6f}s',
                        '/usr/bin/env', '-i', 'PATH=/usr/bin:/bin', 'LANG=C.UTF-8',
                        '/usr/bin/python3', '-IBS', '/proc/self/fd/0', 'measure-linear',
                        str(lease), str(identity[0]), str(identity[1]), mount, self.source]
                result = subprocess.run(argv, stdin=self.mapper_helper, stdout=fd, stderr=subprocess.DEVNULL,
                                        env=SAFE_ENV, timeout=seconds)
                count = os.lseek(fd, 0, os.SEEK_CUR)
                response = os.pread(fd, count, 0) if 0 < count < 128 else b''
            finally:
                os.close(fd)
            if result.returncode == 0 and time.monotonic() < end:
                valid = re.fullmatch(rb'linear ([0-9a-f]{64})\n', response)
                if valid:
                    self.report['kernel_storage_mapper'] = 'linear'
                    return valid[1].decode()
                observed = response.decode('ascii', errors='ignore').removesuffix('\n')
                if observed in kernel_storage.DM_REFUSALS and response == (observed + '\n').encode():
                    reason = observed
        except (AttributeError, Blocked, OSError, ValueError, subprocess.SubprocessError):
            pass
        self.report['kernel_storage_mapper'] = reason
        raise kernel_storage.StorageBlocked('native linear mapper verification blocked (' + reason + ')')

    def backing_call(self, timeout, invoke, *, operation_end=None, cleanup=False):
        if self.storage.mapper_binding is None:
            return invoke(timeout)
        now = time.monotonic()
        alarm = signal.getitimer(signal.ITIMER_REAL)[0]
        end = min(candidate for candidate in (now + timeout, operation_end, self.phase_end, now + alarm if alarm else None)
                  if candidate is not None)
        self.storage.parent_free(reserve=not cleanup, end=end)
        remaining = end - time.monotonic()
        require(remaining > 0, 'mapper-backed operation deadline exhausted before command')
        result = invoke(remaining)
        self.storage.parent_free(reserve=not cleanup, end=end)
        require(time.monotonic() < end, 'mapper-backed operation deadline exhausted after command')
        return result

    def phase(self, name, status, detail):
        self.report['phases'][name] = {'status': status, 'detail': evidence_tail(detail, 4000)}
        emit_json('DP_PHASE', {'phase': name, **self.report['phases'][name]})

    def initialize_directories(self):
        # Podman version can create graph/runroot/tmp while validating config.
        # Establish every declared leaf first; no post-probe mkdir may assume
        # the engine left those paths absent.
        device = self.root.lstat().st_dev
        private = ('graph', 'runroot', 'tmp', 'home', 'runtime')
        for name in (*private, 'payload', 'disks', 'empty-hooks', 'network'):
            path = self.root / name
            path.mkdir(mode=0o700 if name in private else 0o755, exist_ok=True)
            info = path.lstat()
            require(stat.S_ISDIR(info.st_mode) and not path.is_symlink() and info.st_uid == os.getuid() and
                    not info.st_mode & 0o022 and info.st_dev == device,
                    'declared scratch directory is unsafe or on another filesystem: ' + name)
            if name in ('graph', 'runroot', 'tmp'):
                self.engine_paths[path] = kernel_storage.identity(info)
        with (self.root / 'empty-auth.json').open('x') as auth:
            auth.write('{"auths":{}}\n')
        with (self.root / 'containers.conf').open('x') as config:
            config.write('[engine]\nlock_type = "file"\n')
            for name, relative in (('static_dir', 'graph/libpod'), ('volume_path', 'graph/volumes'),
                                   ('events_logfile_path', 'tmp/events.log')):
                config.write(f'{name} = {json.dumps(str(self.root / relative))}\n')
            config.write(f'[network]\nnetwork_config_dir = {json.dumps(str(self.root / "network"))}\n')

    def storage_measurement(self, live=False, mapper_end=None):
        measurement = self.storage.observe() if mapper_end is None else self.storage.observe(end=mapper_end)
        if self.image_copy_active and not live:
            require(measurement['overhead']['available_bytes'] >= fedora_oci.UNLINKED_RESERVE,
                    'capacity blocked: image-copy unlinked spool reserve exceeds overhead')
        self.report['kernel_storage_last_sample'] = measurement
        return measurement

    def bounded(self, argv, timeout, name, disk_check=True, file_limit=None, report_pipe=None, observe_network=False,
                tooling_stages=False, *, operation_end=None):
        """Bound logs/time and watch storage while a native child runs."""
        if self.phase_end is not None:
            timeout = min(timeout, self.phase_end - time.monotonic())
        require(timeout > 0, name + ' phase execution budget exhausted')
        log = bytearray()
        started = time.monotonic()
        mapper_end = None
        if self.storage.mapper_binding is not None:
            mapper_end = min(started + timeout, operation_end) if operation_end is not None else started + timeout
        if mapper_end is not None:
            self.storage_measurement(live=True, mapper_end=mapper_end)
            require(time.monotonic() < mapper_end, name + ' deadline exceeded before dependent child')
        def child_limits():
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            if file_limit is not None:
                resource.setrlimit(resource.RLIMIT_FSIZE, (file_limit, file_limit))
        child_env = {**SAFE_ENV, 'TMPDIR': str(self.root / 'tmp'), 'HOME': str(self.root / 'home'), 'PYTHONDONTWRITEBYTECODE': '1'}
        process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL, env=child_env, start_new_session=True,
                                   preexec_fn=child_limits)
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ, 'console')
        if report_pipe is not None:
            selector.register(report_pipe.reader, selectors.EVENT_READ, 'report')
        exited = None
        next_storage = 0 if mapper_end is None else time.monotonic() + 1
        network_observed = not observe_network
        try:
            while selector.get_map() or process.poll() is None:
                now = time.monotonic()
                require(now < (started + timeout if mapper_end is None else mapper_end), name + ' deadline exceeded')
                if not network_observed and now - started > 1:
                    if mapper_end is None:
                        self.observe_vm_network()
                    else:
                        self.observe_vm_network(operation_end=mapper_end)
                    network_observed = True
                if process.poll() is not None and exited is None:
                    exited = now
                    if report_pipe is not None:
                        report_pipe.release_keeper()
                if (disk_check or mapper_end is not None) and exited is None and now >= next_storage:
                    if mapper_end is None:
                        self.storage_measurement(live=True)
                    else:
                        self.storage_measurement(live=True, mapper_end=mapper_end)
                    next_storage = time.monotonic() + 1
                wait = .1 if report_pipe is not None else 1
                if mapper_end is not None:
                    wait = min(wait, max(0, mapper_end - time.monotonic()))
                events = selector.select(timeout=wait)
                for key, _ in events:
                    maximum = min(65536, max(1, LOG_LIMIT - self.log_used + 1))
                    if key.data == 'report':
                        maximum = min(maximum, REPORT_FRAME_LIMIT - len(report_pipe.data) + 1)
                    descriptor = key.fileobj if isinstance(key.fileobj, int) else key.fileobj.fileno()
                    try:
                        data = os.read(descriptor, maximum)
                    except BlockingIOError:
                        continue
                    if not data:
                        selector.unregister(key.fileobj)
                        continue
                    self.log_used += len(data)
                    if key.data == 'report':
                        report_pipe.data.extend(data)
                        report_pipe.overflow = len(report_pipe.data) > REPORT_FRAME_LIMIT
                        require(not report_pipe.overflow, 'dedicated report frame byte limit exceeded (truncated)')
                    require(self.log_used <= LOG_LIMIT, 'aggregate diagnostic byte limit exceeded (truncated)')
                    if key.data == 'console':
                        log.extend(data)
                # Executor completion, not FIFO EOF, bounds final draining. A
                # held writer cannot keep this controller alive indefinitely.
                if report_pipe is not None and exited is not None and time.monotonic() - exited >= 1:
                    break
            if mapper_end is None:
                process.wait(timeout=5)
            else:
                remaining = mapper_end - time.monotonic()
                require(remaining > 0, name + ' deadline exceeded')
                process.wait(timeout=min(5, remaining))
            require(network_observed, 'VM exited before its actual network isolation could be inspected')
            require(process.returncode == 0, name + ' failed with exit ' + str(process.returncode))
            if mapper_end is not None:
                self.storage_measurement(live=True, mapper_end=mapper_end)
                require(time.monotonic() < mapper_end, name + ' deadline exceeded after dependent child')
            elif disk_check:
                self.storage_measurement(live=True)
            return (bytes(log), bytes(report_pipe.data)) if report_pipe is not None else bytes(log)
        except BaseException:
            # Podman/conmon scopes may outlive the CLI; cleanup also force-removes
            # only our named container. Native --timeout limits the VM itself.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            process.wait(timeout=5)
            if report_pipe is None or self.scenario == 'maintenance':
                emit_text('', bytes(log), 12000)
            raise
        finally:
            if tooling_stages:
                self.report['tooling_stages']=tooling_stage_evidence(bytes(log),self.log_used>LOG_LIMIT)
            selector.close()
            process.stdout.close()
            if report_pipe is not None:
                report_pipe.release_keeper()
                maintenance = self.scenario == 'maintenance'
                if maintenance:
                    self.report['startup_failure_witness'] = startup_witness(bytes(log), self.handoff, self.guest_sha)
                self.report['dedicated_report_witness'] = report_witness(bytes(report_pipe.data), report_pipe.overflow,
                                                                         include_bytes=maintenance)
                self.report['dedicated_report_witness']['aggregate_limit_exceeded'] = self.log_used > LOG_LIMIT
                self.report['dedicated_report_witness']['executor_exit_status'] = process.poll()
                # Native container timeout/removal covers root conmon scopes;
                # local unprivileged descendant writers are killed here too.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass

    def helper(self, args, timeout=60, **kwargs):
        self.engine_activity = True  # version-only preflight never starts resources
        return self.bounded(self.podman + args, timeout, 'tooling command', **kwargs)

    def run_args(self, entrypoint, mounts=True, vm=False, *, overlay=False):
        args = ['run', '--rm', '--name=' + self.container, '--timeout=' + str(VM_CONTAINER_SECONDS if vm else CONTAINER_SECONDS),
                '--restart=no', '--network=' + ('slirp4netns:allow_host_loopback=false' if vm else 'none'), '--read-only', '--read-only-tmpfs=false',
                '--user=' + str(os.getuid()) + ':' + str(os.getgid()), '--cap-drop=ALL',
                '--security-opt=no-new-privileges', '--pids-limit=1024', '--memory=8g', '--cpus=3', '--log-driver=none',
                '--tmpfs=/tmp:rw,nosuid,nodev,size=64m', '--entrypoint=' + entrypoint]
        if mounts:
            args += ['--volume=' + str(self.root / 'payload') + ':/payload:ro',
                     '--volume=' + str(self.root / 'disks') + ':/disks:rw']
        if vm or overlay:
            args += ['--volume=' + str(self.overlay) + ':/overlay:rw']
        return args

    def preflight(self):
        require(os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('GITHUB_REPOSITORY') == 'oso-gato/dev-pair',
                'this mutating test harness is restricted to the authorized public CI repository')
        release = pathlib.Path('/etc/os-release').read_text()
        require('ID=ubuntu' in release and 'VERSION_ID="24.04"' in release, 'only ubuntu-24.04 standard runner supported')
        require(re.fullmatch('[0-9a-f]{40}', self.source), 'invalid exact source SHA')
        require(run_small(['/usr/bin/git', '-C', str(self.repo), 'rev-parse', 'HEAD']).decode().strip() == self.source,
                'checkout differs from the exact admitted source')
        require(not run_small(['/usr/bin/git', '-C', str(self.repo), 'status', '--porcelain']), 'source checkout must be clean')
        for command in ('/usr/bin/podman', '/usr/bin/gpg', '/usr/bin/git', '/usr/bin/sudo',
                        '/usr/bin/timeout', '/usr/bin/prlimit', '/usr/bin/python3', '/usr/bin/slirp4netns',
                        *kernel_storage.TOOLS):
            require(pathlib.Path(command).is_file(), 'required preinstalled runner tool unavailable: ' + command)
        require(os.cpu_count() >= 2, 'at least two CPUs required')
        mem = int(re.search(r'^MemTotal:\s+(\d+) kB$', pathlib.Path('/proc/meminfo').read_text(), re.M)[1]) * 1024
        require(mem >= 10 * GIB, 'insufficient runner memory')
        slirp_version = run_small(['/usr/bin/slirp4netns', '--version'], timeout=5).decode()
        require('slirp4netns' in slirp_version, 'preinstalled slirp implementation unavailable')
        slirp_help = run_small(['/usr/bin/slirp4netns', '--help'], timeout=5)
        slirp_features = ('--disable-host-loopback', '--netns-type')
        require(all(re.search(rb'(?<![\w-])'+feature.encode()+rb'(?=[=\s,]|$)', slirp_help)
                    for feature in slirp_features), 'preinstalled slirp lacks required loopback-denial/path-namespace features')
        if self.release is not None:
            self.release.preflight(self)
        self.report['kernel_storage_initial'] = self.storage.configure()
        if self.release is not None:
            self.release.allocate(self)
        self.initialize_directories()
        version = self.backing_call(30, lambda seconds: run_small(self.podman + ['version', '--format=json'], timeout=seconds)).decode()
        self.report['runner'] = {'kernel': os.uname().release, 'image_version': os.environ.get('ImageVersion', 'unreported'),
                                 'podman': json.loads(version), 'slirp_version': evidence_tail(slirp_version, 1000), 'memory_bytes': mem,
                                 'slirp_required_features': list(slirp_features), 'slirp_help_sha256': sha256(slirp_help)}
        if self.release is None:
            self.report['runner']['merge_sha'] = os.environ.get('DP_MERGE_SOURCE', 'unreported')
        self.phase('runner-preflight', 'pass', 'Actual standard-runner OS/source/tools/capacity checked; no host packages installed')

    def inputs(self):
        self.download_inputs()

    def download_inputs(self):
        downloads = self.root / 'downloads'
        downloads.mkdir()
        key = downloads / 'fedora.gpg'
        checksum = downloads / CHECKSUM_NAME
        download('https://fedoraproject.org/fedora.gpg', key, MIB)
        download(IMAGE_ROOT + CHECKSUM_NAME, checksum, 65536, expected_sha=CHECKSUM_SHA256)
        identity = verify_checksum(key, checksum, self.root / 'gnupg')
        download(IMAGE_ROOT + IMAGE_NAME, self.root / 'payload/base.qcow2', IMAGE_BYTES,
                 exact_size=IMAGE_BYTES, expected_sha=IMAGE_SHA256)
        self.report['cloud_image'] = {**identity, 'signer': FINGERPRINT, 'signature': 'verified-gpg'}
        self.phase('signed-cloud-image', 'pass', json.dumps(self.report['cloud_image']))

    def tooling(self):
        signed = self.root / 'signed-container-base'
        signed.mkdir()
        for name, (url, size, expected) in fedora_oci.ARTIFACTS.items():
            download(url, signed / name, size, exact_size=size, expected_sha=expected)
        def reconcile_copy():
            require(not self.image_copy_active, 'image copy worker termination unresolved; owned scratch preserved')
            if self.storage.mapper_binding is not None:
                self.storage.parent_free(reserve=False)
        def remove_copy(path):
            self.backing_call(20, lambda seconds: run_small(['sudo','-n','/bin/rm','-rf','--',str(path)],timeout=seconds),
                              cleanup=True)
        with fedora_oci.image_workspaces(self.root, reconcile=reconcile_copy, remove=remove_copy) as (copy_tmp, verification_root):
            with fedora_oci.verified(signed, temporary_parent=verification_root, leased=True) as (plain, proof):
                def local_image(*args, **kwargs):
                    operation = 'inspect' if args[:2]==('image','inspect') else args[0] if args and args[0] in ('load','save','build') else None
                    require(operation is not None, 'unsupported local image operation')
                    try:
                        seconds = min(kwargs.get('timeout',120),self.phase_end-time.monotonic() if self.phase_end else 120)
                        require(seconds > 0,'image copy deadline exhausted')
                        end = time.monotonic() + seconds if self.storage.mapper_binding is not None else None
                        self.image_copy_active=True
                        # Preflight one copy's headroom. The overhead filesystem
                        # also charges open, unlinked files during the copy.
                        try:
                            if end is None:
                                self.storage_measurement()
                            else:
                                self.storage_measurement(mapper_end=end)
                                seconds = end - time.monotonic()
                                require(seconds > 0, 'image copy deadline exhausted before command')
                        except BaseException:
                            self.image_copy_active=False  # The worker has not been launched.
                            raise
                        extra = ['/usr/bin/timeout','--signal=TERM','--kill-after=1s',str(seconds)+'s']
                        if args[0]=='save': extra += ['/usr/bin/prlimit','--fsize='+str(fedora_oci.SAVE_FILE_LIMIT)+':'+str(fedora_oci.SAVE_FILE_LIMIT)]
                        prefix = self.engine_command(copy_tmp=copy_tmp, limits=extra)
                        self.engine_activity=True  # Even a failed launch may leave owned engine resources.
                        timing = {'operation_end': end} if end is not None else {}
                        value=self.bounded(prefix+list(args),seconds,'owned image copy',tooling_stages=operation=='build', **timing)
                        self.image_copy_active=False
                        return value
                    except (Blocked, OSError, ValueError, subprocess.SubprocessError) as error:
                        # Workspace reconciliation can raise while unwinding.
                        # Preserve the first bounded operation failure separately
                        # and re-raise the original, without claiming termination.
                        if self.primary_image_failure is None:
                            self.primary_image_failure=(operation,evidence_tail(error,3900))
                        raise
                base_proof = fedora_oci.import_image(local_image, plain)
            self.report['signed_container_base'] = base_proof
            self.report['oci_runtime']={'status':'unavailable','reason':'not-collected'}
            self.report['tooling_stages']={'availability':'unavailable','reason':'build-not-started'}
            build = self.root / 'tool-build'
            build.mkdir()
            (build / 'Containerfile').write_text(tooling_recipe())
            shutil.copyfile(self.repo / 'tools/fedora_ci_qemu.py', build / 'qemu_entry.py')
            self.image = local_image('build', '--network=slirp4netns:allow_host_loopback=false', '--pull=never', '--http-proxy=false', '--authfile=' + str(self.root / 'empty-auth.json'),
                                      '--memory=2g', '--cpu-quota=200000', '--force-rm',
                                      '--ulimit=fsize=2147483648:2147483648', '--iidfile=' + str(self.root / 'tool-image'),
                                      '--file=' + str(build / 'Containerfile'), str(build), timeout=600)
        self.image = self.backing_call(30, lambda seconds: run_small(
            ['sudo', '-n', '/usr/bin/cat', str(self.root / 'tool-image')], timeout=seconds)).decode().strip()
        require(re.fullmatch('sha256:[0-9a-f]{64}', self.image), 'tool image ID missing')
        packages = self.helper(self.run_args('/usr/bin/cat', mounts=False) + [self.image, '/tool-rpms.txt', '/tool-rpm-sha256.txt'])
        self.report['tooling'] = {'base': BASE, 'image_id': self.image, 'rpm_manifest': packages.decode()}
        emit_text('DP_TOOL_RPMS\n', packages, 32000)
        self.phase('tooling', 'pass', 'Disposable image with GPG-checked RPMs; exact NEVRAs recorded, live repositories remain a reproducibility limit')

    def payload(self):
        payload = self.root / 'payload'
        bundle_name = self.scenario + '-inputs.tar.gz'
        guest = self.repo / 'tools/fedora_ci_guest.py'
        shutil.copyfile(guest, payload / 'guest.py')
        self.guest_sha = file_hash(guest)
        helper = self.repo / 'tools/public_inputs.py'
        cache = self.root / 'public-cache'
        handoff = self.root / 'public-handoff'
        fetch_args = [sys.executable, str(helper), 'fetch', '--fedora-cache', str(self.root/'signed-container-base'), '--output', str(cache)]
        tooling = None
        tooling_args = []
        source_caches = []
        if self.release is not None:
            fetch_args.extend(self.release.input_cache())
            tooling, tooling_args = self.release.tooling, self.release.build_tooling()
            if tooling is not None and tooling['schema'] == 2:
                fetch_args.append('--reuse-artifacts')
                source_caches = ['--fedora-cache', str(self.root / 'signed-container-base'),
                                 '--codex-cache', str(self.release.tooling_cache)]
        self.bounded(fetch_args, PUBLIC_SECONDS, 'fixed public input download')
        try:
            output = self.bounded([sys.executable, str(helper), 'build', '--role', self.scenario, '--cache', str(cache),
                                  '--distrobox-source', str(cache / 'distrobox'), '--output', str(handoff),
                                  *tooling_args, *source_caches], PUBLIC_SECONDS, 'strict public input verification/build')
        finally:
            if (handoff / 'verification/receipt.json').exists():
                verification = verification_evidence(handoff / 'verification', self.source, tooling)
                if self.scenario == 'development':
                    verification = {k: v for k, v in verification.items() if not k.endswith('_base64')}
                self.report['input_verification'] = verification
        produced = json.loads(output)
        manifest_data, manifest_sha = public.capture_regular(handoff / 'manifest.json', public.MANIFEST_LIMIT)
        record = public.parse_manifest(manifest_data, manifest_sha, produced['manifest_sha256'])
        require(record['kind'] == f'verified-public-{self.scenario}-inputs' and
                record['source_sha'] == self.source and record.get('tooling') == tooling and produced['source_sha'] == self.source and
                produced['context_sha256'] == record['context_sha256'] and produced['payload_sha256'] == record['payload']['sha256'],
                'Public producer target differs from exact checked out candidate')
        _, version, codex_source, codex_sha, _ = public.selected_tooling(tooling)
        self.handoff = {'controller_sha256': self.report['controller_sha256'], 'source_sha': self.source, 'helper_sha256': file_hash(helper), 'fedora_helper_sha256': file_hash(self.repo / 'tools/fedora_oci.py'), 'manifest_sha256': manifest_sha,
                        'payload_sha256': record['payload']['sha256'], 'payload_bytes': record['payload']['bytes'],
                        'context_sha256': record['context_sha256'], 'distrobox_sha': record['distrobox_sha'],
                        'standards_sha': record['standards_sha'], 'codex_sha256': codex_sha, 'codex_source_sha': codex_source}
        if tooling is not None:
            self.handoff.update(codex_version=version, refresh_tooling_sha256=hashlib.sha256(public.canonical(tooling)).hexdigest())
        toolset_helper = self.repo / 'tools/codex_toolset.py'
        self.handoff['codex_toolset_helper_sha256'] = file_hash(toolset_helper)
        if record['version'] == 4:
            self.handoff.update(public_input_version=4, codex_toolset_sha256=public.codex_toolset.sha(
                public.codex_toolset.canonical(tooling['toolset'])))
        if self.scenario == 'development':
            self.handoff.update(scenario='development', run_nonce=secrets.token_hex(16))
        if self.release is not None:
            self.handoff['platform_export'] = self.release.request(self)
        validate_inputs(self.handoff)
        for name in ('manifest.json', bundle_name):
            shutil.copyfile(handoff / name, payload / name)
            (payload / name).chmod(0o444)
        # Disposable public diagnostic recipient, bound to this exact source.
        diagnostic_grafts = []
        if self.scenario == 'maintenance':
            recipient=self.repo/'tools/ci/native35-diagnostic-recipient.asc'
            require(file_hash(recipient)=='3a0f32ce78af805d4662d5eaaebeca79b39c2ef5d63e485838491f967336dfe5', 'Diagnostic recipient mismatch')
            shutil.copyfile(recipient,payload/'native35-recipient.asc')
            (payload/'native35-recipient.asc').chmod(0o444)
            (payload/'native35-gpg-home').mkdir(mode=0o555)
            (payload/'native35-gpg-home').chmod(0o555)
            diagnostic_grafts = ['native35-gpg-home=/payload/native35-gpg-home', 'native35-recipient.asc=/payload/native35-recipient.asc']
        shutil.copyfile(helper, payload / 'public_inputs.py')
        (payload / 'public_inputs.py').chmod(0o444)
        shutil.copyfile(self.repo / 'tools/fedora_oci.py', payload / 'fedora_oci.py')
        (payload / 'fedora_oci.py').chmod(0o444)
        shutil.copyfile(toolset_helper, payload / 'codex_toolset.py')
        (payload / 'codex_toolset.py').chmod(0o444)
        require(file_hash(payload / bundle_name) == record['payload']['sha256'] and
                (payload / bundle_name).stat().st_size == record['payload']['bytes'], 'Payload copy identity mismatch')
        require('input_verification' in self.report, 'Original public verification receipt missing')
        receipt = self.report['input_verification']['receipt']
        self.report['public_inputs'] = {**self.handoff, 'verification_receipt': receipt}
        seed = self.root / 'seed'
        seed.mkdir()
        (seed / 'user-data').write_text(seed_data(self.source, self.handoff, self.guest_sha))
        (seed / 'meta-data').write_text('instance-id: dev-pair-' + self.source + '\nlocal-hostname: fedora-ci\n')
        # Only these reviewed public payload files reach the VM, never runner
        # environment, worktree .git metadata/config, credentials or private rules.
        self.helper(self.run_args('/usr/bin/genisoimage') + ['--volume=' + str(seed) + ':/seed:ro', self.image,
                    '-quiet', '-output', '/disks/seed.iso', '-volid', 'cidata', '-joliet', '-rock', '/seed'])
        # Base disk is excluded from the source ISO to avoid duplication.
        self.helper(self.run_args('/usr/bin/genisoimage') + [self.image, '-quiet', '-output', '/disks/payload.iso',
                    '-volid', 'DPPAYLOAD', '-joliet', '-rock', '-uid', '0', '-gid', '0', '-graft-points',
                    *diagnostic_grafts, 'guest.py=/payload/guest.py', 'public_inputs.py=/payload/public_inputs.py', 'fedora_oci.py=/payload/fedora_oci.py',
                    'codex_toolset.py=/payload/codex_toolset.py',
                    'manifest.json=/payload/manifest.json', bundle_name + '=/payload/' + bundle_name])
        base_info = json.loads(self.helper(self.run_args('/usr/bin/qemu-img') +
                                          [self.image, 'info', '--output=json', '/payload/base.qcow2']))
        require(base_info.get('format') == 'qcow2' and not base_info.get('backing-filename') and
                0 < base_info.get('virtual-size', 0) <= VIRTUAL_BYTES, 'signed base disk layout exceeds declared scope')
        self.report['cloud_image']['virtual_bytes'] = base_info['virtual-size']
        self.helper(self.run_args('/usr/bin/qemu-img', overlay=True) + [self.image, 'create', '-f', 'qcow2', '-F', 'qcow2',
                    '-b', '/payload/base.qcow2', '/overlay/guest.qcow2', '32G'])
        self.report['payload'] = {'source_sha': self.source, 'guest_sha256': self.guest_sha,
                                  'inputs': self.handoff}
        self.phase('source-payload', 'pass', json.dumps(self.report['payload']))

    def boot(self):
        self.storage_measurement()
        accel = 'tcg'
        # Merely finding /dev/kvm is insufficient. Prove VM initialization with
        # QEMU's native paused-start + QMP quit, bounded separately.
        if pathlib.Path('/dev/kvm').exists() and os.access('/dev/kvm', os.R_OK | os.W_OK):
            try:
                command = self.run_args('/usr/bin/python3', mounts=False) + ['--device=/dev/kvm',
                           '--group-add=' + str(pathlib.Path('/dev/kvm').stat().st_gid), self.image,
                           '-c', "import subprocess,sys; p=subprocess.run(['/usr/bin/qemu-system-x86_64','-machine','accel=kvm','-m','128','-nodefaults','-display','none','-S','-qmp','stdio'],input=b'{\"execute\":\"qmp_capabilities\"}\\n{\"execute\":\"quit\"}\\n',stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10); sys.stdout.buffer.write(p.stdout+p.stderr); raise SystemExit(p.returncode)"]
                self.helper(command, timeout=20)
                accel = 'kvm'
            except (Blocked, OSError, subprocess.SubprocessError):
                self.report['kvm'] = 'actual initialization failed; bounded TCG fallback selected'
                # A failed --rm command may still be stopping; remove own name.
                self.backing_call(15, lambda seconds: subprocess.run(self.podman + ['rm', '--force', self.container],
                                                                    env=SAFE_ENV, capture_output=True, timeout=seconds),
                                  cleanup=True)
        self.report['acceleration'] = accel
        args = self.run_args('/usr/bin/python3', vm=True)
        if accel == 'kvm':
            args += ['--device=/dev/kvm', '--group-add=' + str(pathlib.Path('/dev/kvm').stat().st_gid)]
        args += [self.image, '/usr/local/bin/dp-qemu-entry.py', '-machine', 'q35,accel=' + accel,
                 '-cpu', 'host' if accel == 'kvm' else 'max', '-smp', '2', '-m', '6144',
                 '-display', 'none', '-serial', 'stdio', '-serial', 'pipe:/disks/result', '-monitor', 'none', '-no-reboot',
                 '-nic', 'user,model=virtio-net-pci,ipv6=off', '-drive', 'file=/overlay/guest.qcow2,if=virtio,format=qcow2,cache=none',
                 '-drive', 'file=/disks/seed.iso,media=cdrom,readonly=on,format=raw',
                 '-drive', 'file=/disks/payload.iso,media=cdrom,readonly=on,format=raw']
        vm_seconds = VM_SECONDS
        if self.release is not None:
            args, vm_seconds = self.release.vm_arguments(args, self.image)
        # On a mapper, the guarded volume teardown owns the report names.
        # The pipe context only owns its descriptors.
        with ReportPipe(self.root / 'disks', retire_paths=self.storage.mapper_binding is None) as report_pipe:
            console, report_data = self.helper(args, timeout=vm_seconds, report_pipe=report_pipe, observe_network=True)
        if self.scenario == 'maintenance':
            emit_text('DP_SERIAL_TAIL\n', console, 24000)
        guest = parse_serial(report_data, self.source, self.guest_sha, self.handoff)
        self.report['guest'] = guest
        self.phase('fedora-boot', 'pass', 'Real signed Fedora Cloud image booted and emitted a complete candidate-bound serial result using ' + accel)
        for name, phase in guest['phases'].items():
            self.phase(name, phase['status'], phase['detail'])

    def observe_vm_network(self, *, operation_end=None):
        data = self.backing_call(5, lambda seconds: run_small(
            self.podman + ['inspect', '--type=container', self.container], timeout=seconds), operation_end=operation_end)
        rows = json.loads(data)
        require(type(rows) is list and len(rows) == 1, 'Owned VM network inspection unavailable')
        row = rows[0]
        host = row['HostConfig']
        require(host.get('NetworkMode') in ('slirp4netns', 'slirp4netns:allow_host_loopback=false') and
                not host.get('PortBindings') and not row.get('NetworkSettings', {}).get('Ports') and not host.get('Privileged'),
                'Actual VM network/port isolation mismatch')
        pid = row['State']['Pid']
        require(type(pid) is int and pid > 1, 'Owned VM process unavailable for namespace observation')
        remaining = 5 if operation_end is None else min(5, operation_end - time.monotonic())
        require(remaining > 0, 'VM network proof deadline exhausted')
        namespace = run_small(['sudo', '-n', '/usr/bin/readlink', '/proc/' + str(pid) + '/ns/net'], timeout=remaining).decode().strip()
        require(namespace and namespace != os.readlink('/proc/self/ns/net'), 'VM tooling shares runner network namespace')
        self.report['network'] = {'mode': host['NetworkMode'], 'requested': 'slirp4netns:allow_host_loopback=false', 'published_ports': 'none', 'namespace': namespace,
                                  'runner_namespace': os.readlink('/proc/self/ns/net'),
                                  'qemu': 'IPv4 usernet; no forwarding', 'destination_acl': False}

    def reconcile_processes(self, *, operation_end=None):
        require(os.getpid() == 1, 'private process namespace unavailable; owned storage preserved')
        namespace = os.readlink('/proc/self/ns/pid')
        for _ in range(3):
            seconds = 10 if operation_end is None else min(10, operation_end - time.monotonic())
            require(seconds > 0, 'native process cleanup deadline exhausted; owned storage preserved')
            self.privileged('/usr/bin/python3', '-B', str(pathlib.Path(kernel_storage.__file__).resolve()),
                            'stop-children', namespace, seconds=seconds)
            until = time.monotonic() + 1
            if operation_end is not None:
                until = min(until, operation_end)
            while time.monotonic() < until:
                try:
                    pid, _ = os.waitpid(-1, os.WNOHANG)
                except ChildProcessError:
                    return
                if not pid:
                    time.sleep(.02)
        raise Blocked('native process cleanup unresolved; owned storage preserved')

    def cleanup(self):
        mapped = self.storage.mapper_binding is not None
        alarm = signal.getitimer(signal.ITIMER_REAL)[0] if mapped else 0
        operation_end = time.monotonic() + alarm if alarm else None
        attempted = False

        def reconcile():
            nonlocal attempted
            if mapped:
                if attempted:
                    return
                attempted = True
                self.reconcile_processes(operation_end=operation_end)
            else:
                self.reconcile_processes()

        def clean_engine(argv):
            def invoke(seconds):
                nonlocal attempted
                # Even an unsuccessful cleanup command can leave a helper.
                attempted = False
                return subprocess.run(argv, capture_output=True, env=SAFE_ENV, timeout=seconds)

            return self.backing_call(20, invoke, cleanup=True)

        try:
            self.cleanup_owned(reconcile, clean_engine)
        except BaseException:
            if mapped and self.storage.started:
                reconcile()
            raise
        finally:
            self.storage.close_mapper()
            if self.mapper_helper is not None:
                self.mapper_helper.close()
                self.mapper_helper = None

    def verify_scratch_identity(self):
        with self.storage.proof_guard():
            info = self.lease.lstat()
            require(stat.S_ISDIR(info.st_mode) and not self.lease.is_symlink() and info.st_uid == os.getuid() and
                    (info.st_dev, info.st_ino) == self.scratch_identity, 'scratch identity changed; cleanup refused')

    def cleanup_owned(self, reconcile, clean_engine):
        # No system reset, prune, shared storage deletion or runner cleanup.
        # Rootful storage exists solely below the controller's mkdtemp leaf.
        self.verify_scratch_identity()
        if self.image_copy_active:
            require(self.storage.started, 'image copy worker unresolved; owned scratch preserved')
            reconcile()
            self.image_copy_active = False
        if self.storage.mapper_fd is not None and self.storage.started:
            self.storage.parent_free(reserve=False)
        if self.engine_activity:
            self.storage.verify_engine_mount()
            for path, expected in self.engine_paths.items():
                node = path.lstat()
                require(stat.S_ISDIR(node.st_mode) and kernel_storage.identity(node) == expected,
                        'engine path changed; owned scratch preserved')
            result = clean_engine(self.podman + ['rm', '--force', '--all'])
            require(result.returncode == 0, 'engine cleanup failed; owned scratch preserved for reconciliation: ' +
                    evidence_tail(result.stderr, 1500))
            remaining = clean_engine(self.podman + ['ps', '--all', '--external', '--format={{.ID}}'])
            require(remaining.returncode == 0 and not remaining.stdout.strip(),
                    'engine resource inventory unresolved; owned scratch preserved: ' +
                    evidence_tail(remaining.stderr, 1500))
        if self.storage.started:
            reconcile()
        if self.release is not None:
            self.release.close()
        self.storage.release()
        if self.storage.mapper_binding is not None:
            self.storage.parent_free(reserve=False)
            self.verify_scratch_identity()
        self.lease.rmdir()
        self.phase('cleanup', 'pass', 'Verified owned process, mount, loop and backing removal')

    def execute(self):
        active = 'runner-preflight'
        execution_started = time.monotonic()
        try:
            self.phase_end = execution_started + PUBLIC_SECONDS
            with deadline(PUBLIC_SECONDS):
                self.preflight()
                for active, action in (('signed-cloud-image', self.inputs), ('tooling', self.tooling), ('source-payload', self.payload)):
                    action()
            active = 'fedora-boot'
            self.phase_end = min(execution_started + CONTROLLER_SECONDS - CLEANUP_SECONDS, time.monotonic() + VM_SECONDS)
            with deadline(self.phase_end - time.monotonic()):
                self.boot()
                if self.release is not None:
                    self.release.capture(self)
        except (Blocked, OSError, ValueError, RecursionError, subprocess.SubprocessError) as exc:
            primary = self.primary_image_failure if active == 'tooling' else None
            self.report['blocker'] = ('Development VM execution or authenticated report blocked'
                                      if self.scenario == 'development' and active == 'fedora-boot' else
                                      evidence_tail('local image '+primary[0]+': '+primary[1] if primary else exc, 4000))
            self.phase(active, 'blocked', self.report['blocker'])
            emit_text('DP_BLOCKED ', self.report['blocker'], 4000)
        finally:
            try:
                self.phase_end = None
                with deadline(min(CLEANUP_SECONDS, max(.001, execution_started + CONTROLLER_SECONDS - time.monotonic()))):
                    self.cleanup()
            except (Blocked, OSError, ValueError, subprocess.SubprocessError) as exc:
                self.phase('cleanup', 'fail', 'Owned development VM cleanup could not be verified'
                           if self.scenario == 'development' else str(exc))
            self.finish_report()
        # Passing is exact-candidate disposable VM component evidence only.
        return 0 if all(p['status'] == 'pass' for p in self.report['phases'].values()) else 2

    def finish_report(self):
        if self.storage.mapper_changed:
            self.report['kernel_storage_mapper'] = 'binding-changed'
        emit_json('DP_REPORT', self.report)
        summary = os.environ.get('GITHUB_STEP_SUMMARY')
        if not summary:
            return
        with open(summary, 'a') as output:
            heading = 'Fedora 44 VM component probe' if self.release is None else 'Protected Fedora platform build'
            output.write(f'### {heading}\n\n')
            output.write(f'Source `{self.source}`. Hostinger and pair acceptance are **unverified**.\n\n')
            for name, phase in self.report['phases'].items():
                output.write('- ' + name + ': **' + phase['status'] + '** — ' + sanitize(phase['detail'], 500).replace('\n', ' ') + '\n')
            if self.release is None:
                output.write('\nNo artifact/cache uploads, secrets, enrollment or model calls.\n')
            else:
                output.write('\nThe workflow uploads a successful role export after verified teardown. '
                             'A separate publication job attests the portable index.\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--expected-source', required=True)
    parser.add_argument('--scenario', choices=SCENARIOS, default='maintenance')
    parser.add_argument('--github-event', type=pathlib.Path)
    parser.add_argument('--namespace-parent', help=argparse.SUPPRESS)
    parser.add_argument('--platform-release-role', choices=(*SCENARIOS, 'devbox'), help=argparse.SUPPRESS)
    parser.add_argument('--rpm-cache', type=pathlib.Path, help=argparse.SUPPRESS)
    parser.add_argument('--expected-rpm-cache-manifest-sha256', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.platform_release_role is not None:
        from platform_release_ci import entered, ci as platform_ci
        try:
            if args.rpm_cache is not None or args.expected_rpm_cache_manifest_sha256 is not None:
                return entered(args.expected_source, args.platform_release_role, args.namespace_parent,
                               rpm_cache=(args.rpm_cache, args.expected_rpm_cache_manifest_sha256))
            return entered(args.expected_source, args.platform_release_role, args.namespace_parent)
        except (platform_ci.Blocked, OSError, ValueError, KeyError, TypeError, ImportError, subprocess.SubprocessError) as exc:
            emit_text('PLATFORM_RELEASE_BLOCKED ', str(exc), 1500)
            return 2
    require(args.rpm_cache is None and args.expected_rpm_cache_manifest_sha256 is None,
            'outer-tooling cache requires the protected DevBox producer')
    event = actions_native_event(args.github_event)
    require(read_pull_request(event, args.expected_source, actions_event=True) == args.scenario,
            'Fedora scenario is outside the exact pull request label event')
    if args.namespace_parent is None:
        return run_in_private_mount_namespace(args.expected_source, args.scenario)
    require(os.getuid() != 0 and os.getpid() == 1 and re.fullmatch(r'mnt:\[\d+\]', args.namespace_parent) and
            os.readlink('/proc/self/ns/mnt') != args.namespace_parent, 'private native mount/PID namespace not established')
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    root = scratch_root(os.environ.get('RUNNER_TEMP'))
    return Probe(args.expected_source, root, args.scenario).execute()


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (Blocked, OSError) as exc:
        emit_text('DP_BLOCKED ', str(exc))
        sys.exit(2)

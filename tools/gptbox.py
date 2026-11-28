#!/usr/bin/python3
"""Confined gptbox assembly, controlled role entry and development image export."""
import argparse
import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import shlex
import selectors
import signal
import stat
import subprocess
import sys
import tarfile
import time
from types import ModuleType

from bootstrap import (Bootstrap, Blocked, STATE, DEVELOPMENT_HOST_INTENT, Commands, PrepareCost, KEYS_URL, PACKAGES, SOURCE_BASELINE, BUILDER_ACCOUNT,
                       ACCESS_MODE, ATTENDED_ACCESS, SUDO_PACKAGE_QUERY, _RoleIdentity, _canonical_role_id, github_keys, operator_password,
                       role_subordinate_range, validate_sources)
import candidate
import codex_toolset
import fedora_rpm_cache
from gptbox_runtime import (JOB, JOB_READONLY_MOUNTS, OPERATION, REPOSITORY_APPROVALS, RUNTIME_SCRATCH_MIB, TURN_READONLY_MOUNTS,
                           git_output, host_job_inputs, kernel_text, repository_origin, verify_offline_runtime,
                           verify_runtime_scratch)

DBX_SHA = '40c3cd724faa434aeb0a23e28776665b92de68bd'
CODEX_VERSION = '0.169.0'
CODEX_SHA = 'b452ca20f838a8855a88a41050ee4a694033fff4ea3ecdad5633e6e0e8d13f2b'
import fedora_oci
FEDORA = fedora_oci.IMAGE
BASE = '/usr/lib/dev-pair/gptbox'
RUNTIME = BASE + '/runtime.py'
CONTROL = '/usr/local/libexec/dev-pair-gptbox'
ROOT = STATE + '/gptbox-adapter'
MAINTENANCE_STORE = '/var/lib/dev-pair/maintenance/images'
MAINTENANCE_HOST_INTENT = STATE + '/prepare-maintenance-host.json'
MAINTENANCE_HOST_DIAGNOSTIC = STATE + '/prepare-maintenance-host-diagnostics.json'
MAINTENANCE_ADMISSION_STAGES = frozenset(('bootstrap-access', 'provider-ssh', 'execution-phase', 'host-preflight',
                                         'context-content', 'protected-source', 'source-verification',
                                         'managed-storage', 'bootstrap-lock'))
MAINTENANCE_SOURCE_STAGES = frozenset(('context-source', 'executing-source', 'upstream-head-and-bytes'))
MAINTENANCE_STORAGE_STAGES = frozenset(('mountinfo', 'mount', 'mountpoint', 'loop-backing', 'ext4-capacity',
                                       'physical-observation', 'physical-btrfs-backing', 'physical-btrfs-resample',
                                       'physical-capacity', 'physical-byte-reserve', 'physical-btrfs-metadata-reserve',
                                       'physical-inode-reserve'))
PLATFORM_RELEASES = '/var/lib/dev-pair/platform-releases'
IMPORTED_KIND = 'maintenance-imported-release-admission'
ENTER_SHA256 = '75359e1965dcb9897a221db7818be098138154ee11c2eb2de34989a37c4b8bb8'
CONTAINERS_CONF = '[containers]\nnetns="private"\n[engine]\nevents_logger="file"\n'
ARTIFACTS = '/var/lib/dev-pair/artifacts/gptbox-adapter'
DEVELOPMENT_ROOT = STATE + '/gptbox-development'
DEVELOPMENT_ARTIFACTS = '/var/lib/dev-pair/artifacts/gptbox-development'
DEVELOPMENT_ARCHIVE_LIMIT = 2 * 1024 ** 3
DEVELOPMENT_EXPANSION_LIMIT = 8 * 1024 ** 3
DEVELOPMENT_EXECUTION = 2040
RELEASE_ARCHIVE = 'development.oci.tar'
RELEASE_INNER = 'inner.json'
INIT = ['/usr/bin/distrobox-init', '--name', 'gpt', '--user', '1000', '--group', '1000', '--home', '/home/gpt', '--init', '0']
FINAL_HOOK = 'exec /usr/bin/python3 ' + RUNTIME + ' finalize'
FROZEN_HOOK = 'exec /usr/bin/python3 ' + RUNTIME + ' frozen'
OFFLINE_NETWORK_ARGS = ('--network=none', '--no-hosts', '--no-hostname')
# Podman converts the supported tmpfs ownership option U to OCI uid/gid
# for the configured process user. Its CLI rejects those raw options.
OFFLINE_RUNTIME_TMPFS = tuple(
    f'--mount=type=tmpfs,destination={path},rw,nosuid,nodev,noexec,U,'
    f'tmpfs-mode=0700,tmpfs-size={RUNTIME_SCRATCH_MIB}m,notmpcopyup'
    for path in ('/run', '/tmp'))
JOB_ENTER_WRAPPER = ('#!/bin/sh\ncase "$1" in inspect|exec) ;; *) exit 64 ;; esac\n'
                     'exec ' + CONTROL + '/bin/podman "$@"\n')
ASSEMBLY_LIFETIME = 900
RUNTIME_LIFETIME = 180
INITIALIZE_EXECUTION = 2280
PREPARE_EXECUTION = 600
PREPARE_NATIVE = 'dev-pair-initialize-prepare'
DEVELOPMENT_HOST_READY_KIND = 'development-host-prerequisites'
ADAPTER_EXECUTION = 1620
IMAGE_EXECUTION = 600
CLEANUP_EXECUTION = 45
COMMAND_CLEANUP_GRACE = 45
OCI_KILL_GRACE = 10
# Fedora's /proc/uptime is boot time in the shared time namespace. It is
# never earlier than CLOCK_MONOTONIC, including after suspend. Round elapsed
# time up and the supplied absolute cutoff down before starting any payload.
DEVELOPMENT_TIMED_EXEC = (
    'end=$1; max=$2; shift 2; read -r uptime idle </proc/uptime; now=${uptime%%.*}; '
    'case $end:$max:$now in *[!0-9:]*|:*|*::*|*:) exit 124;; esac; '
    'left=$((end - now - 1 - 10)); limit=$((max - 10)); '
    '[ "$left" -le "$limit" ] || left=$limit; [ "$left" -gt 0 ] || exit 124; '
    'set -- "${left}s" "$@"; ' + candidate.OCI_TIMEOUT)
# Match the pinned upstream setup_dnf availability resolution; aliases
# absent from Fedora's architecture-specific metadata are not forced.
PACKAGE_DEPENDENCIES = ('bash bash-completion bc bzip2 cracklib-dicts curl diffutils dnf-plugins-core findutils '
                'glibc-all-langpacks glibc-common glibc-locale-source gnupg2 gnupg2-smime hostname iproute '
                'iputils keyutils krb5-libs less lsof man-db man-pages mtr ncurses nss-mdns openssh-clients '
                'pam passwd pigz pinentry procps-ng rsync shadow-utils sudo tcpdump time traceroute tree '
                'tzdata unzip util-linux util-linux-script vte-profile wget wget2-wget which whois words '
                'xorg-x11-xauth xz zip mesa-dri-drivers mesa-vulkan-drivers vulkan')
PACKAGE_SCRIPT = ('set -eu; dnf -y --refresh --setopt=gpgcheck=1 --setopt=localpkg_gpgcheck=1 --disablerepo="*" --enablerepo=fedora --enablerepo=updates upgrade; for file in /etc/dnf/dnf.conf /etc/yum.conf; do '
                  'if [ -f "$file" ]; then sed -i "/tsflags=nodocs/d" "$file"; fi; done; dnf -q --setopt=gpgcheck=1 --disablerepo="*" --enablerepo=fedora --enablerepo=updates list '
                  + PACKAGE_DEPENDENCIES + ' > /tmp/upstream-packages; '
                  'grep -v Packages /tmp/upstream-packages | grep "$(uname -m)" | cut -d" " -f1 > /tmp/resolved-packages; '
                  'test -s /tmp/resolved-packages; '
                  'dnf -y --setopt=gpgcheck=1 --setopt=localpkg_gpgcheck=1 --disablerepo="*" --enablerepo=fedora --enablerepo=updates '
                  'install --allowerasing python3 coreutils $(cat /tmp/resolved-packages); '
                  'test -d /usr/share/i18n/charmaps; test -f /usr/share/zoneinfo/UTC; '
                  'locale -a | grep -qi en_us.utf8 || localedef -i en_US -f UTF-8 en_US.UTF-8; '
                  'mkdir -p /usr/lib/dev-pair/gptbox; '
                  'rpm -qa --qf "%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\\n" | sort > /usr/lib/dev-pair/gptbox/rpms.txt; '
                  'rm /tmp/upstream-packages /tmp/resolved-packages; dnf clean all')
ADAPTER_SOURCE_FILES = ('gptbox.py', 'gptbox_runtime.py', 'bootstrap.py', 'selinux_bootstrap.py',
                        'candidate.py', 'native_io.py', 'native_relay.py', 'fedora_oci.py', 'fedora_rpm_cache.py',
                        'public_inputs.py', 'codex_toolset.py', 'storage.py', 'storage_observation.py', 'selected_payload.py')


class StaleBuilderMapping(Blocked):
    """Podman retained single-ID mappings for both builder namespaces."""


class MaintenanceStorageRefusal(Blocked):
    def __init__(self, error, stage):
        super().__init__(str(error))
        self.stage = stage


def sha(data):
    return hashlib.sha256(data).hexdigest()


def image_inputs_bytes(inputs):
    return json.dumps(inputs, sort_keys=True).encode() + b'\n'


def toolset_identity(toolset):
    return codex_toolset.sha(codex_toolset.canonical(codex_toolset.validate(toolset)))


def toolset_image_files(toolset):
    return {f'/opt/dev-pair/bin/{codex_toolset.COMPANION}': toolset['companion']['sha256'],
            codex_toolset.CATALOG_PATH: toolset['catalog']['derived']['sha256']}


def exact_oci_timeout(observed, expected, ceiling):
    return type(observed) is type(expected) is int and 0 < observed == expected <= ceiling


def raw_digest(value, size=64):
    if type(value) is not str or not re.fullmatch(r'[0-9a-f]{' + str(size) + '}', value):
        raise Blocked('reviewed release identity must be a complete lowercase digest')
    return value


def podman_wrapper_tail(engine):
    limit = fedora_oci.SAVE_FILE_LIMIT
    return (f'if [ "$1" = save ]; then exec /usr/bin/prlimit --fsize={limit}:{limit} {engine} "$@"; fi\n'
            f'exec {engine} "$@"\n')


def podman_wrapper_script(body):
    # The pinned Distrobox entry names its container user through USER. Its
    # child Podman process still needs the real host account's subordinates.
    return f'#!/bin/sh\nexport USER={BUILDER_ACCOUNT} LOGNAME={BUILDER_ACCOUNT}\n' + body


def image_id(value):
    if type(value) is not str:
        raise Blocked('engine returned no immutable image/container identity')
    value = value.strip().removeprefix('sha256:')
    if not re.fullmatch(r'[0-9a-f]{64}', value):
        raise Blocked('engine returned no immutable image/container identity')
    return value


def image_diff_ids(value):
    if (type(value) is not list or not 1 <= len(value) <= 128
            or any(type(diff) is not str or not re.fullmatch(r'sha256:[0-9a-f]{64}', diff) for diff in value)):
        raise Blocked('missing or invalid ordered image DiffIDs')
    return value


def capture_release_file(path, maximum, owner, *, output=None, contents=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        node = os.fstat(stream.fileno())
        if (not stat.S_ISREG(node.st_mode) or node.st_nlink != 1 or node.st_uid != owner
                or not 0 < node.st_size <= maximum):
            raise Blocked('unsafe development release file or byte limit exceeded')
        digest = hashlib.sha256()
        data = bytearray()
        size = 0
        while block := stream.read(min(1024 * 1024, node.st_size - size + 1)):
            size += len(block)
            if size > node.st_size:
                raise Blocked('development release file grew during capture')
            digest.update(block)
            if output is not None:
                output.write(block)
            elif contents:
                data.extend(block)
        current = os.fstat(stream.fileno())
        if (size, current.st_size, current.st_mtime_ns, current.st_ctime_ns) != (
                node.st_size, node.st_size, node.st_mtime_ns, node.st_ctime_ns):
            raise Blocked('development release file changed during capture')
        return digest.hexdigest(), size, bytes(data)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class ProbeCommands(Commands):
    """Bounded diagnostics only for credential-free assembly/probe operations."""
    diagnostic = None

    def __call__(self, *args, ok=(0,), input_text=None, timeout=900, sudo_probe=None, sudo_package=False):
        if sudo_probe is not None or sudo_package:
            return super().__call__(*args, ok=ok, input_text=input_text, timeout=timeout,
                                    sudo_probe=sudo_probe, sudo_package=sudo_package)
        if self.diagnostic is None:
            return super().__call__(*args, ok=ok, input_text=input_text, timeout=timeout)
        if input_text is not None:
            raise Blocked('probe diagnostics cannot accept stdin credentials or prompts')
        try:
            return self._call(*args, ok=ok, timeout=timeout, maximum=4194304, probe=True)
        except Blocked as error:
            raise Blocked('probe command failed or timed out; ' + ('cleanup-unresolved' if 'cleanup unresolved' in str(error) else 'interrupted-or-failed') + '; ' + str(error)) from None


class Gptbox(Bootstrap):
    role = 'maintenance'
    ci_tooling_identity = None
    ci_tooling_request = None
    artifact_root = ARTIFACTS
    control = CONTROL

    def __init__(self, root=Path('/'), run=None):
        super().__init__(root, run or ProbeCommands())
        self.rpm_cache = None
        self.ci_toolset = None

    @property
    def codex_version(self):
        return self.ci_tooling_identity[0] if self.ci_tooling_identity is not None else CODEX_VERSION

    @property
    def codex_sha(self):
        return self.ci_tooling_identity[1] if self.ci_tooling_identity is not None else CODEX_SHA

    def protected(self, path):
        path = Path(path)
        if not path.is_absolute():
            raise Blocked('absolute reviewed input path required')
        for item in [path, *path.parents]:
            info = item.lstat()
            if item.is_symlink() or info.st_uid != (0 if self.root == Path('/') else os.getuid()) or info.st_mode & 0o022:
                raise Blocked('input/control path must be owned, protected and nonsymlink')
            if item == self.root:
                break
        return path

    def protect_host_sources(self, upstream, revision):
        def regular(path):
            node = self.protected(path).lstat()
            if not stat.S_ISREG(node.st_mode) or node.st_nlink != 1:
                raise Blocked('development host source requires protected regular files')

        repo = Path(__file__).parents[1]
        upstream = Path(upstream)
        for name in ADAPTER_SOURCE_FILES:
            regular(repo / 'tools' / name)
        regular(Path(fedora_oci._public_inputs().__file__))
        regular(repo / 'runtime/devbox/controller.py')
        for name in ('distrobox-init', 'distrobox-enter'):
            regular(upstream / name)
        # Only sanitized, digest-verified public-input extraction is admitted.
        # Protect the Git inputs too, including configuration and object paths.
        for checkout, head in ((repo, revision), (upstream, DBX_SHA)):
            metadata = checkout / '.git'
            for relative, names in (('', {'HEAD', 'config', 'shallow', 'refs', 'objects'}),
                                    ('refs', {'heads'}), ('refs/heads', {'public-input'}),
                                    ('objects', {'pack'})):
                directory = self.protected(metadata / relative)
                if {p.name for p in directory.iterdir()} != names:
                    raise Blocked('development host requires the extracted public-input Git layout')
            for relative, value in {
                'HEAD': 'ref: refs/heads/public-input\n',
                'config': '[core]\nrepositoryformatversion=0\nbare=false\nfilemode=true\n',
                'shallow': head + '\n', 'refs/heads/public-input': head + '\n',
            }.items():
                data = self.protected_bytes(metadata / relative, 4096)
                if data != value.encode():
                    raise Blocked('development host Git metadata differs from the extracted target')
            pack = self.protected(metadata / 'objects/pack')
            names = {p.name for p in pack.iterdir()}
            if len(names) not in (2, 3) or any(not re.fullmatch(r'pack-[0-9a-f]{40}\.(pack|idx|rev)', name) for name in names):
                raise Blocked('unexpected development host Git object layout')
            prefix = next(iter(names)).rsplit('.', 1)[0]
            if names not in ({prefix + '.pack', prefix + '.idx'}, {prefix + '.pack', prefix + '.idx', prefix + '.rev'}):
                raise Blocked('development host Git object pack and index do not match')
            for name in names:
                regular(pack / name)

    def protected_bytes(self, path, maximum, mode=None):
        try:
            self.protected(path)
            if mode is not None and stat.S_IMODE(path.lstat().st_mode) != mode:
                raise Blocked('protected development input permissions conflict')
            return capture_release_file(path, maximum, os.getuid(), contents=True)[2]
        except FileNotFoundError:
            raise Blocked(f'required protected development evidence is missing: {path.name}') from None

    def verify_builder(self):
        name, shell, start = BUILDER_ACCOUNT, '/usr/sbin/nologin', 1000000
        marker = self.protected_bytes(self.path(STATE + '/identity-' + name + '.json'), 4096, 0o600)
        if marker != image_inputs_bytes({'name': name, 'shell': shell, 'substart': start}):
            raise Blocked('managed builder identity marker does not match the bootstrap role')
        passwd = self.run('/usr/bin/getent', 'passwd', name, timeout=10).strip().split(':')
        if len(passwd) != 7 or passwd[0] != name or passwd[5:] != ['/home/' + name, shell]:
            raise Blocked('live builder account differs from the managed nologin role')
        uid, gid = (_canonical_role_id(value + '\n') for value in passwd[2:4])
        if (uid != _canonical_role_id(self.run('/usr/bin/id', '-u', name, timeout=10))
                or gid != _canonical_role_id(self.run('/usr/bin/id', '-g', name, timeout=10))
                or self.run('/usr/bin/id', '-nG', name, timeout=10).split() != [name]):
            raise Blocked('live builder UID, GID or private group differs from the managed account')
        role_root = self.path('/var/lib/dev-pair/maintenance')
        self.protected(role_root.parent)
        node = role_root.lstat()
        if (not stat.S_ISDIR(node.st_mode) or stat.S_IMODE(node.st_mode) != 0o700
                or (node.st_uid, node.st_gid) != (uid, gid)):
            raise Blocked('live builder account differs from the provisioned maintenance directory owner')
        status = self.run('/usr/bin/passwd', '-S', name, timeout=10).split()
        if len(status) < 2 or status[0] != name or status[1] not in ('L', 'LK'):
            raise Blocked('managed builder password must remain locked')
        for location in ('/etc/subuid', '/etc/subgid'):
            content = self.protected_bytes(self.path(location), 65536).decode('ascii')
            if not role_subordinate_range(content, name, str(uid), start):
                raise Blocked('live builder subordinate ID allocation is missing')
        if self.run('/usr/bin/hostnamectl', '--static', timeout=10).strip() != 'erebus':
            raise Blocked('managed builder requires the verified bootstrap host identity')
        package = self.run(*SUDO_PACKAGE_QUERY, timeout=10, sudo_package=True)
        proof = self.run('/usr/bin/sudo', '-l', '-U', name, timeout=10,
                         sudo_probe={'role': name, 'host_verified': True, 'package': package})
        if type(proof) is not dict or proof.get('outcome') != 'denied':
            raise Blocked('live builder sudo denial was not verified')
        return _RoleIdentity(name, uid, gid)

    def source(self, revision):
        if not re.fullmatch(r'[0-9a-f]{40}', revision or ''):
            raise Blocked('full reviewed adapter source revision required')
        repo = Path(__file__).resolve().parents[1]
        if self.run('/usr/bin/git', '-C', str(repo), 'rev-parse', 'HEAD').strip() != revision:
            raise Blocked('adapter source HEAD differs from requested exact target')
        for name in ADAPTER_SOURCE_FILES:
            data = self.protected(Path(__file__).with_name(name)).read_bytes()
            recorded = self.run('/usr/bin/git', '-C', str(repo), 'show', revision + ':tools/' + name)
            if recorded.encode() != data:
                raise Blocked('adapter revision does not identify executing source')

    def load_archive_verifier(self, revision):
        repo = Path(__file__).resolve().parents[1]
        relative = 'runtime/devbox/controller.py'
        path = self.protected(repo / relative)
        _, _, data = capture_release_file(path, 262144, os.getuid(), contents=True)
        recorded = self.run('/usr/bin/git', '-C', str(repo), 'show', revision + ':' + relative)
        if recorded.encode() != data:
            raise Blocked('DevBox archive verifier differs from the exact reviewed source')
        self.archive_verifier = ModuleType('dev_pair_archive_verifier')
        exec(compile(data, str(path), 'exec'), self.archive_verifier.__dict__)

    def ci_producer_source(self):
        source = Path('/root/dev-pair-ci-inputs/dev-pair')
        if (self.root != Path('/') or os.getuid() != 0 or os.geteuid() != 0 or
                Path(__file__).resolve().parents[1] != source or
                Path('/proc/self/cgroup').read_text().strip() != '0::/system.slice/dev-pair-ci-provision.service'):
            raise Blocked('refresh tooling is confined to the authenticated native CI producer')
        return source

    def use_ci_tooling(self, expected_digest):
        """Use only the tooling attached to the authenticated disposable producer request."""
        source = self.ci_producer_source()
        request_path = Path('/var/lib/dev-pair/ci-executor/request.json')
        request = json.loads(self.protected_bytes(request_path, 65536, 0o600), object_pairs_hook=fedora_oci.unique)
        incoming = request['inputs']
        revision = request['source_sha']
        if (type(request['version']) is not int or request['version'] != 2 or incoming['source_sha'] != revision or
                incoming.get('refresh_tooling_sha256') != raw_digest(expected_digest) or
                incoming.get('scenario', 'maintenance') != self.role or 'platform_export' not in incoming):
            raise Blocked('native CI request does not authorize this exact refresh role or evidence')
        # The authenticated guest has already verified the exact payload bytes.
        # Leave Git-object verification to inputs() after the signed prerequisite.
        helper_path = self.protected(source / 'tools/public_inputs.py')
        helper = fedora_oci._public_inputs()
        if Path(helper.__file__) != helper_path:
            raise Blocked('refresh input verification helper is outside the admitted checkout')
        evidence = source.parent / 'evidence'
        raw = self.protected_bytes(evidence / 'tooling.json', 65536, 0o444)
        tooling = helper.tooling_record(json.loads(raw, object_pairs_hook=fedora_oci.unique), revision)
        artifacts, version, codex_source, binary, size = helper.selected_tooling(tooling)
        receipt_raw = self.protected_bytes(evidence / 'verification-receipt.json', 65536, 0o444)
        receipt = json.loads(receipt_raw, object_pairs_hook=fedora_oci.unique)
        proof = self.protected_bytes(evidence / 'cosign-verification.txt', 1024 * 1024, 0o444)
        bundle = self.protected_bytes(evidence / 'codex.sigstore', artifacts['codex.sigstore'][1], 0o444)
        if (sha(raw) != expected_digest or raw != helper.canonical(tooling) or
                (version, codex_source, binary) != (incoming['codex_version'], incoming['codex_source_sha'], incoming['codex_sha256']) or
                receipt['helper_source_sha'] != revision or type(receipt['exit_status']) is not int or receipt['exit_status'] != 0 or
                receipt['result'] != 'Verified OK' or b'Verified OK' not in proof or
                receipt['verification_output_sha256'] != sha(proof) or receipt['artifacts'] != helper.artifact_receipt(artifacts) or
                (receipt['codex_source_sha'], receipt['codex_binary_sha256'], receipt['codex_binary_bytes']) != (codex_source, binary, size) or
                (len(bundle), sha(bundle)) != artifacts['codex.sigstore'][1:]):
            raise Blocked('native CI tooling does not match the original strict signature verification')
        if tooling['schema'] == 2:
            selected = tooling['toolset']
            if incoming.get('public_input_version') != 4 or incoming.get('codex_toolset_sha256') != toolset_identity(selected):
                raise Blocked('native CI signed toolset differs from the protected request')
            for name in helper.PAIRED_EVIDENCE:
                node = self.protected(evidence / name).lstat()
                if not stat.S_ISREG(node.st_mode) or node.st_nlink != 1 or stat.S_IMODE(node.st_mode) != 0o444:
                    raise Blocked('native CI toolset evidence is not protected')
            helper.validate_paired_evidence(source.parent, tooling)
            self.ci_toolset = selected
        elif 'codex_toolset_sha256' in incoming or self.ci_toolset is not None:
            raise Blocked('native CI signed tooling profile is inconsistent')
        self.ci_tooling_identity = (version, binary)
        self.ci_tooling_request = (source.parent / 'context', incoming['context_sha256'], revision)

    def context_inputs(self, context, expected, revision):
        if self.ci_tooling_request is not None and (Path(context), expected, revision) != self.ci_tooling_request:
            raise Blocked('context differs from the exact native CI tooling request')
        self.protected(context)
        for file in Path(context).iterdir():
            self.protected(file)
        _, _, manifest = self.check_gptbox_inputs(context, expected, expected_role=self.role)
        if (manifest['role'] != self.role or manifest['fedora']['image'] != FEDORA
                or manifest['codex']['version'] != self.codex_version or manifest['codex']['sha256'] != self.codex_sha
                or manifest.get('toolset') != self.ci_toolset):
            raise Blocked('adapter requires independently verified pinned inputs for its role')
        if manifest['source_sha'] != revision or not re.fullmatch(r'[0-9a-f]{40}', revision or ''):
            raise Blocked('context source differs from requested adapter target')
        return manifest

    def inputs(self, context, expected, upstream, revision):
        manifest = self.context_inputs(context, expected, revision)
        self.source_stage = 'context-source'
        candidate.verify(context, expected)
        self.source_stage = 'executing-source'
        self.source(revision)
        self.source_stage = 'upstream-head-and-bytes'
        upstream = self.protected(upstream)
        if self.run('/usr/bin/git', '-C', str(upstream), 'rev-parse', 'HEAD').strip() != DBX_SHA:
            raise Blocked('upstream Distrobox HEAD differs from pinned target')
        scripts = {}
        for name in ('distrobox-init', 'distrobox-enter'):
            path = self.protected(upstream / name)
            recorded = self.run('/usr/bin/git', '-C', str(upstream), 'show', DBX_SHA + ':' + name)
            if recorded.encode() != path.read_bytes():
                raise Blocked('upstream Distrobox script does not match exact Git object')
            scripts[name] = path.read_bytes()
        self.source_stage = 'executing-source'
        self.verify_public_input_source(revision)
        return manifest, scripts

    def verify_public_input_source(self, revision):
        helper = self.protected(Path(fedora_oci._public_inputs().__file__))
        repo = Path(__file__).resolve().parents[1]
        actual = self.run('/usr/bin/git', '-C', str(repo), 'show', revision + ':tools/public_inputs.py')
        if actual.encode() != helper.read_bytes():
            raise Blocked('executing public input dependency differs from reviewed source')

    def execute(self, *args, timeout=120, ok=(0,)):
        if self.executor and tuple(value for value in self.executor if value.startswith(('--uid=', 'USER=', 'LOGNAME='))) != (
                '--uid=' + BUILDER_ACCOUNT, 'USER=' + BUILDER_ACCOUNT, 'LOGNAME=' + BUILDER_ACCOUNT):
            raise Blocked('native executor account and engine environment differ')
        prefix = [value.replace('RuntimeMaxSec=1800', 'RuntimeMaxSec=' + str(timeout)) for value in self.executor]
        image_diagnostic=bool(getattr(self,'image_phase_active',False))
        previous_metadata = self.run.metadata_diagnostic if isinstance(self.run, Commands) else None
        if isinstance(self.run, ProbeCommands):
            current_diagnostic_recorded=False
            def diagnostic(buffers, status):
                nonlocal current_diagnostic_recorded
                path = self.target + '/diagnostics.json'
                prior = json.loads(self.text(path, '{"recent":[],"failures":[]}'))
                entry = {'status': status, 'scope': 'credential-free assembly/probe',
                         'diagnostic_identity':getattr(self,'failure_diagnostic_identity',None),
                         **{name + '_tail': ('' if image_diagnostic else bytes(data[-16384:]).decode('utf-8', errors='replace')) for name, data in buffers.items()},
                         **{name + '_truncated': len(data) > 16384 for name, data in buffers.items()},
                         **{name + '_bytes': len(data) for name, data in buffers.items()}}
                prior['recent'] = (prior['recent'] + [entry])[-4:]
                if status != 0:
                    prior['failures'] = (prior['failures'] + [entry])[-4:]
                self.record('diagnostics', prior)
                current_diagnostic_recorded=True
            def metadata(record):
                if not current_diagnostic_recorded:raise Blocked('current command diagnostic record unavailable')
                path = self.target + '/diagnostics.json'
                history = json.loads(self.text(path, '{"recent":[],"failures":[]}'))
                selected = {key: record[key] for key in ('operation_id','step','admission_stage', 'admission_outcome', 'admission_reason', 'relay_failure', 'relay_verified', 'native_exit_status', 'accepted_exit', 'elapsed_seconds','native_failure','signed_load_payload') if key in record}
                latest = history['recent'][-1] if history['recent'] else None
                failed = bool(latest is not None and history['failures'] and history['failures'][-1] == latest)
                if latest is not None:
                    latest.update(selected)
                if failed:
                    history['failures'][-1].update(selected)
                if 'sealed_signed_load' in record and 'sealed_signed_load' not in history:
                    history['sealed_signed_load']=record['sealed_signed_load']
                    history['sealed_signed_load_binding']={key:record[key] for key in ('step','operation_id','relay_verified','native_exit_status','signed_load_payload') if key in record}
                    history['sealed_signed_load_binding']['diagnostic_identity']=getattr(self,'failure_diagnostic_identity',None)
                self.record('diagnostics', history)
            self.run.diagnostic = diagnostic
            self.run.metadata_diagnostic = metadata
        try:
            scope=self.run.adapter_image_launcher(self.target.rsplit('/',1)[-1],self.uid,getattr(self,'failure_diagnostic_identity',None),rpm_cache=self.rpm_cache is not None) if image_diagnostic and isinstance(self.run,Commands) else contextlib.nullcontext()
            previous_step=getattr(self.run,'current_step',None)
            try:
                if image_diagnostic:self.run.current_step='candidate-image'
                with scope:return self.run(*prefix,*args,timeout=timeout+30,ok=ok)
            finally:
                if image_diagnostic:self.run.current_step=previous_step
        finally:
            if isinstance(self.run, ProbeCommands):
                self.run.diagnostic = None
                self.run.metadata_diagnostic = previous_metadata

    def engine(self, *args, timeout=120, ok=(0,)):
        return self.execute(self.wrapper, *args, timeout=timeout, ok=ok)

    def maintenance_engine(self, uid):
        return ('/usr/bin/podman', '--root', str(self.path(MAINTENANCE_STORE)), '--runroot',
                f'/run/user/{uid}/dev-pair-gptbox', '--storage-driver=vfs', '--events-backend=file')

    def setup_executor(self, retry=False, *, verified=None):
        if self.role == 'development':
            if type(verified) is not _RoleIdentity or verified.name != BUILDER_ACCOUNT:
                raise Blocked('development executor requires live verified builder identity')
            uid, self.gid = str(verified.uid), str(verified.gid)
        else:
            uid = self.run('/usr/bin/id', '-u', 'dp-maint').strip()
            if not uid.isdigit() or int(uid) < 1000:
                raise Blocked('invalid maintenance runtime UID')
            self.gid = self.run('/usr/bin/id', '-g', 'dp-maint').strip()
            if not self.gid.isdigit() or int(self.gid) < 1000:
                raise Blocked('invalid maintenance primary GID')
        self.uid = uid
        control = self.control
        self.directory('/usr/local/libexec', mode=0o755)
        self.directory(control, mode=0o755)
        self.directory(control + '/home', mode=0o755)
        self.directory(control + '/xdg-config', mode=0o755)
        self.directory(control + '/bin', mode=0o755)
        self.directory(control + '/empty-hooks', mode=0o755)
        if any(self.path(control + '/empty-hooks').iterdir()) or any(self.path(control + '/home').iterdir()) or any(self.path(control + '/xdg-config').iterdir()):
            raise Blocked('controller home/hooks contain undeclared parent integration')
        config = CONTAINERS_CONF
        self.atomic(control + '/containers.conf', config, mode=0o444)
        context = self.target.rsplit('/', 1)[-1]
        if self.role == 'development':
            storage = self.artifact_root + '/' + context + '/image-store'
            self._directory_as(storage, 0o700, verified.uid, verified.gid, change_owner=True, check_gid=True)
        else:
            storage = MAINTENANCE_STORE
            self.directory(storage, owner='dp-maint')
        runroot = f'/run/user/{uid}/dev-pair-gptbox'
        script = ''
        if self.role == 'development':
            runroot += '-development-' + context
            destination = self.path(self.artifact_root + '/' + context + '/export-work/image-copy') / RELEASE_ARCHIVE
            self.atomic(control + '/export-containers.conf', config + 'image_copy_tmp_dir = ' +
                        json.dumps(str(destination.parent)) + '\n', mode=0o444)
            engine = f'/usr/bin/podman --root {shlex.quote(str(self.path(storage)))} --runroot {runroot} --storage-driver=vfs --events-backend=file'
            limit = DEVELOPMENT_ARCHIVE_LIMIT
            script += (f'if [ "$#" = 5 ] && [ "$1" = save ] && [ "$2" = --format=oci-archive ] && '
                       f'[ "$3" = --output ] && [ "$4" = {shlex.quote(str(destination))} ]; then '
                       f'exec /usr/bin/prlimit --fsize={limit}:{limit} {engine} "$@"; fi\n')
        else:
            engine = shlex.join(self.maintenance_engine(uid))
        script += podman_wrapper_tail(engine)
        self.wrapper = str(self.path(control + '/bin/podman'))
        self.atomic(control + '/bin/podman', podman_wrapper_script(script), mode=0o555, expected='#!/bin/sh\n' + script)
        if self.role == 'maintenance':
            self.directory(control + '/job-bin', mode=0o755)
            self.atomic(control + '/job-bin/podman', JOB_ENTER_WRAPPER, mode=0o555)
        self.atomic(control + '/distrobox-enter', self.scripts['distrobox-enter'].decode(), mode=0o555)
        self.run('/usr/sbin/restorecon', '-RF', str(self.path(control)))
        self.run('/usr/bin/systemctl', 'start', f'user@{uid}.service')
        self.unit = 'dev-pair-gptbox-' + self.target.rsplit('/', 1)[-1] + '.service'
        status = self.run('/usr/bin/systemctl', 'show', '--property=User', '--property=Description', '--property=ActiveState', self.unit, ok=(0, 1, 4))
        values = dict(line.split('=', 1) for line in status.splitlines() if '=' in line)
        if values.get('ActiveState') in ('active', 'activating', 'deactivating', 'reloading'):
            if not retry or values.get('User') != 'dp-maint' or values.get('Description') != 'dev-pair-owned-' + self.unit:
                raise Blocked('context executor is still busy; explicit bounded retry required')
            self.run('/usr/bin/systemctl', 'stop', self.unit, timeout=30)
            after = self.run('/usr/bin/systemctl', 'show', '--property=ActiveState', self.unit, ok=(0, 1, 4))
            if any(value in after for value in ('=active', '=activating', '=deactivating', '=reloading')):
                raise Blocked('prior context executor has not stopped; no cleanup or duplicate operation')
        if retry and isinstance(self.run, Commands):
            self.run.reconcile_native(('--unit=' + self.unit, '--description=dev-pair-owned-' + self.unit, '--uid=dp-maint'), {})
        self.configure_executor(uid, control)

    def verify_builder_mapping(self):
        mapping = self.engine('unshare', '/usr/bin/cat', '/proc/self/uid_map', '/proc/self/gid_map', timeout=15)
        rows = [tuple(line.split()) for line in mapping.splitlines()]
        uid, gid = ('0', self.uid, '1'), ('0', self.gid, '1')
        if rows == [uid, gid]:
            raise StaleBuilderMapping('Podman is still using single-ID UID and GID mappings for the managed builder.')
        subordinates = ('1', '1000000', '65536')
        expected = [uid, subordinates, gid, subordinates]
        if rows != expected:
            raise Blocked('native builder UID/GID namespace does not map the exact managed subordinate ranges')

    def configure_executor(self, uid, control):
        self.executor = ['/usr/bin/systemd-run', '--unit=' + self.unit, '--description=dev-pair-owned-' + self.unit, '--quiet', '--wait', '--collect', '--service-type=exec',
                         '--uid=' + BUILDER_ACCOUNT, '--property=RuntimeMaxSec=1800', '--property=TimeoutStopSec=10',
                         '--property=KillMode=control-group', '--property=MemoryMax=2G', '--property=TasksMax=512',
                         '--property=CPUQuota=100%', '/usr/bin/env', '-i', 'PATH=' + str(self.path(control + '/bin')) + ':/usr/bin:/usr/sbin:/bin',
                         'HOME=' + str(self.path(control + '/home')), 'USER=' + BUILDER_ACCOUNT, 'LOGNAME=' + BUILDER_ACCOUNT,
                         'XDG_RUNTIME_DIR=/run/user/' + uid, 'XDG_CONFIG_HOME=' + str(self.path(control + '/xdg-config')),
                         'CONTAINERS_CONF=' + str(self.path(control + '/containers.conf')),
                         'DBX_CONTAINER_MANAGER=podman']

    def maintenance_gateway(self, context, identity=None):
        if identity is None:
            uid = self.run('/usr/bin/id', '-u', 'dp-maint').strip()
            gid = self.run('/usr/bin/id', '-g', 'dp-maint').strip()
            if not all(value.isdigit() and int(value) >= 1000 for value in (uid, gid)):
                raise Blocked('managed maintenance account required')
        else:
            if type(identity) is not _RoleIdentity or identity.name != BUILDER_ACCOUNT:
                raise Blocked('managed maintenance account required')
            uid, gid = str(identity.uid), str(identity.gid)
        self.uid, self.gid = uid, gid
        engine = shlex.join(self.maintenance_engine(uid))
        files = {
            'bin/podman': (0o555, sha(podman_wrapper_script(podman_wrapper_tail(engine)).encode())),
            'distrobox-enter': (0o555, ENTER_SHA256),
            'job-bin/podman': (0o555, sha(JOB_ENTER_WRAPPER.encode())),
            'containers.conf': (0o444, sha(CONTAINERS_CONF.encode())),
        }
        for name, (mode, expected) in files.items():
            if sha(self.protected_bytes(self.path(CONTROL + '/' + name), 65536, mode)) != expected:
                raise Blocked('fixed maintenance control executable or configuration changed')
        for name in ('home', 'xdg-config', 'empty-hooks'):
            if next(self.protected(self.path(CONTROL + '/' + name)).iterdir(), None) is not None:
                raise Blocked('maintenance control directory is not empty')
        self.wrapper = str(self.path(CONTROL + '/bin/podman'))
        self.unit = 'dev-pair-gptbox-' + context + '.service'
        self.configure_executor(uid, CONTROL)
        self.protected_job_entry = True

    def record(self, name, value):
        path = self.target + '/' + name + '.json'
        self.atomic(path, json.dumps(value, sort_keys=True) + '\n', expected=self.text(path) or None)

    def inspect_container(self, identity, sealed, runtime=True, timeout=30, *, lifetime=None):
        rows = json.loads(self.engine('inspect', '--type=container', identity, timeout=timeout))
        if not isinstance(rows, list) or len(rows) != 1:
            raise Blocked('ambiguous engine inspection')
        item = rows[0]
        host, config = item['HostConfig'], item['Config']
        if image_id(item['Id']) != identity or image_id(item['Image']) != sealed:
            raise Blocked('container identity/image mismatch')
        if host.get('Privileged') or any('label=disable' in str(value) or 'unconfined' in str(value) for value in host.get('SecurityOpt', [])):
            raise Blocked('privilege or confinement bypass in inspected container')
        network_ok = (host.get('NetworkMode') == 'none' if runtime or self.rpm_cache
                      else host.get('NetworkMode') in ('slirp4netns', 'slirp4netns:allow_host_loopback=false'))
        if host.get('PidMode') != 'private' or host.get('IpcMode') != 'private' or host.get('UTSMode') != 'private' or not network_ok:
            raise Blocked('host/shared namespaces are not admitted')
        if host.get('UsernsMode') not in (('private', 'keep-id') if runtime else ('private',)):
            raise Blocked('host user namespace is not admitted')
        if runtime:
            if (item.get('ResolvConfPath', '') != '' or
                    any(host.get(key, []) != [] for key in ('Dns', 'DnsOptions', 'DnsSearch'))):
                raise Blocked('offline runtime has engine-managed resolver configuration')
            # Podman serializes its nil capability slices as JSON null.
            # Require both declarations, and verify the actual masks at start.
            for name in ('EffectiveCaps', 'BoundingCaps'):
                if name not in item or (item[name] is not None and (type(item[name]) is not list or item[name])):
                    raise Blocked('runtime capability declaration is missing, malformed, or nonempty')
            if (not host.get('ReadonlyRootfs') or config.get('User') != '1000:1000'
                    or host.get('CapAdd')
                    or not any('no-new-privileges' in str(value) for value in host.get('SecurityOpt', []))):
                raise Blocked('runtime code/privilege policy mismatch')
            if not re.fullmatch(r'system_u:system_r:container_t:s0:c[0-9]+,c[0-9]+', item.get('ProcessLabel', '')):
                raise Blocked('effective confined SELinux process label missing')
            if not item.get('MountLabel', '').startswith('system_u:object_r:container_file_t:s0:'):
                raise Blocked('effective SELinux mount label missing')
            mappings = item.get('HostConfig', {}).get('IDMappings') or item.get('IDMappings', {})
            # Probe also proves writable bind ownership. Mapping metadata must show keep-id.
            for key, host_id in (('UidMap', self.uid), ('GidMap', self.gid)):
                values = mappings.get(key, [])
                if not any(value in ('1000:0:1', '1000:' + host_id + ':1') for value in values):
                    raise Blocked('keep-id mapping for writable service-account data is not proven')
            if (host.get('Memory') != 2147483648 or host.get('PidsLimit') != 256
                    or host.get('NanoCpus') != 1000000000):
                raise Blocked('runtime resource budget mismatch')
            if config.get('Labels', {}).get('manager') != 'distrobox' or config.get('Labels', {}).get('distrobox.unshare_groups') != '0':
                raise Blocked('actual Distrobox entry metadata mismatch')
        if not runtime:
            if (host.get('Memory') != 2147483648 or host.get('PidsLimit') != 512 or host.get('NanoCpus') != 1000000000
                    or ':container_engine_t:s0:' not in item.get('ProcessLabel', '')):
                raise Blocked('isolated assembly budget/confinement mismatch')
        ceiling = RUNTIME_LIFETIME if runtime else ASSEMBLY_LIFETIME
        lifetime = ceiling if lifetime is None else lifetime
        if not exact_oci_timeout(config.get('Timeout'), lifetime, ceiling):
            raise Blocked('independent native container lifetime is missing or mismatched')
        policy = host.get('RestartPolicy', {})
        if policy.get('Name') not in ('no', '') or policy.get('MaximumRetryCount', 0) != 0:
            raise Blocked('automatic OCI restart would bypass finite candidate lifetime')
        tmpfs = host.get('Tmpfs')
        if not isinstance(tmpfs, dict) or set(tmpfs) != {'/run', '/tmp'}:
            raise Blocked('tmpfs mounts must exactly match the private runtime allowlist')
        for destination, value in tmpfs.items():
            if not isinstance(value, str):
                raise Blocked('invalid tmpfs inspection format')
            entries = value.split(',')
            options = set(entries)
            if not {'rw', 'nosuid', 'nodev'} <= options or options & {'ro', 'suid', 'dev'}:
                raise Blocked('tmpfs access/security options mismatch')
            expected_mode = 0o700 if runtime else (0o755 if destination == '/run' else 0o1777)
            mode = [entry[5:] for entry in options if entry.startswith('mode=')]
            if len(mode) != 1 or not re.fullmatch(r'[0-7]{3,4}', mode[0]) or int(mode[0], 8) != expected_mode:
                raise Blocked('tmpfs mode differs from the fixed construction policy')
            if runtime:
                owner = {'U'} if 'U' in options else {'uid=1000', 'gid=1000'}
                required = {'rw', 'nosuid', 'nodev', 'noexec', f'size={RUNTIME_SCRATCH_MIB}m', 'mode=' + mode[0]} | owner
                optional = {'rprivate', 'private', 'relatime', 'noatime', 'strictatime'}
                if (len(entries) != len(options) or not required <= options <= required | optional
                        or item['State']['Status'] == 'running' and owner == {'U'}):
                    raise Blocked('runtime tmpfs options or ownership differ from the fixed policy')
                continue
            for entry in options:
                if entry in {'rw', 'nosuid', 'nodev', 'noexec', 'rprivate', 'private', 'relatime', 'noatime', 'strictatime'} or entry.startswith('mode='):
                    continue
                if entry.startswith(('uid=', 'gid=')):
                    if entry.split('=', 1)[1] != '0':
                        raise Blocked('tmpfs ownership mismatch')
                elif not re.fullmatch(r'size=[0-9]+[kKmMgG]?', entry):
                    raise Blocked('undeclared tmpfs option')
        actual = {}
        for mount in item.get('Mounts', []):
            if mount.get('Type') == 'tmpfs' and mount.get('Destination') in ('/run', '/tmp'):
                continue
            if mount.get('Type') != 'bind':
                raise Blocked('undeclared mount type')
            actual[mount['Destination']] = (mount['Source'], bool(mount.get('RW')))
        if actual != (self.mounts if runtime else {}):
            raise Blocked('unexpected/missing host bind mount')
        return item

    def enter(self, identity, sealed, operation, job=None, *, expected_start=None):
        if operation not in ('probe', 'version', 'turn', 'job-turn') or (operation == 'job-turn') != (job is not None):
            raise Blocked('unsupported fixed role entry')
        before = self.inspect_container(identity, sealed)
        if (before['State']['Status'] != 'running' or
                expected_start is not None and before['State'].get('StartedAt') != expected_start):
            raise Blocked('entry requires an already running exact target; no auto-create/start fallback')
        if operation in ('turn', 'job-turn'):
            readonly = JOB_READONLY_MOUNTS if job else TURN_READONLY_MOUNTS
            expected = {'/work/job': True, '/state': True, '/cache/job': True,
                        **dict.fromkeys(map(str, readonly), False)}
            actual = [mount for mount in before['Mounts'] if mount.get('Type') == 'bind']
            if (len(actual) != len(expected)
                    or {mount['Destination']: mount.get('RW') for mount in actual} != expected
                    or not before['State'].get('StartedAt')):
                raise Blocked('headless role entry requires the exact running job mounts')
        protected_entry = job or getattr(self, 'protected_job_entry', False)
        environment = ('/usr/bin/env', 'USER=gpt', 'LOGNAME=gpt')
        if protected_entry:
            environment += ('PATH=' + CONTROL + '/job-bin:/usr/bin:/usr/sbin:/bin',)
        output = self.execute(*environment, str(self.path(CONTROL + '/distrobox-enter')),
                          '--name', identity, '--no-tty', '--no-workdir', '--clean-path', '--',
                          '/usr/bin/python3', '-I', RUNTIME, 'entry', operation, *(job or ()), timeout=150 if job else 30)
        after = self.inspect_container(identity, sealed)
        if expected_start is not None and (after['State']['Status'] != 'running' or
                                          after['State'].get('StartedAt') != expected_start):
            raise Blocked('maintenance start changed during fixed entry')
        if operation in ('turn', 'job-turn') and (after['State']['Status'] != 'running' or
                                   before['State']['StartedAt'] != after['State'].get('StartedAt')):
            raise Blocked('runtime changed during headless entry; inspect durable turn state')
        return output

    def run_job(self, job, operation, request_sha, sealed, context, revision, platform_sha=None):
        from job_protocol import require_workload_access, workload_access_lease

        sealed = image_id(sealed)
        root = self.path('/var/lib/dev-pair')
        images = {'maintenance': sealed}
        require_workload_access(root, images=images)
        with workload_access_lease(root):
            require_workload_access(root, images=images)
            self.preflight(managed_runtime=True)
            if (not JOB.fullmatch(job) or not OPERATION.fullmatch(operation) or not re.fullmatch(r'[0-9a-f]{64}', context)
                    or not re.fullmatch(r'[0-9a-f]{40}', revision) or not self.path(STATE + '/prepared').exists()):
                raise Blocked('maintenance job requires exact reviewed input, target and host readiness')
            if platform_sha is not None:
                raw_digest(platform_sha)
            self.target = ROOT + '/' + context
            with self.lock():
                return self.run_job_locked(job, operation, request_sha, sealed, context, revision, platform_sha)

    def run_job_locked(self, job, operation, request_sha, sealed, context, revision, platform_sha=None):
        codex_version = self.admitted_maintenance_image(context, revision, sealed, platform_sha)
        uid, gid = self.uid, self.gid
        self.mounts, request = host_job_inputs('maintenance', job, operation, request_sha, int(gid))
        label = None
        for branch, destination in (('workspaces', '/work/job'), ('state', '/state'), ('cache', '/cache/job')):
            path = self.path(f'/var/lib/dev-pair/maintenance/{branch}/{job}')
            node = path.lstat()
            if (path.resolve(strict=True) != path or not stat.S_ISDIR(node.st_mode) or
                    (node.st_uid, node.st_gid) != (int(uid), int(gid)) or stat.S_IMODE(node.st_mode) != 0o700):
                raise Blocked('unsafe persistent maintenance job leaf')
            label = label or os.getxattr(path, 'security.selinux').decode('ascii').rstrip('\0')
            self.mounts[destination] = (str(path), True)
        match = re.fullmatch(r'system_u:object_r:container_file_t:(s0:c[0-9]+,c[0-9]+)', label or '')
        if not match:
            raise Blocked('maintenance job leaf has no explicit SELinux category allocation')
        mount_args = []
        for destination, (source, writable) in self.mounts.items():
            if os.getxattr(source, 'security.selinux').decode('ascii').rstrip('\0') != label:
                raise Blocked('maintenance job mount label mismatch')
            mount_args.append(f'--volume={source}:{destination}:{"rw" if writable else "ro"},nosuid,nodev,noexec,rprivate')
        name = 'dp-gptbox-job-' + sha((job + '\n' + request_sha).encode())[:24]
        timeout = str(RUNTIME_LIFETIME)
        identity = None
        marker = 'dev-pair.job-request=' + request_sha
        try:
            # A collision may hold previous evidence. Require operator reconciliation.
            self.engine('container', 'exists', name, ok=(1,))
            identity = image_id(self.engine('create', '--name=' + name, '--label=dev-pair.context=' + context,
                '--label=' + marker, '--label=manager=distrobox', '--label=distrobox.unshare_groups=0',
                '--pull=never', '--restart=no', '--timeout=' + timeout, '--read-only', '--read-only-tmpfs=false',
                '--user=1000:1000', '--userns=keep-id:uid=1000,gid=1000', '--cap-drop=ALL',
                '--security-opt=no-new-privileges', '--security-opt=label=level:' + match[1], *OFFLINE_NETWORK_ARGS,
                '--pid=private', '--ipc=private', '--uts=private', '--cgroupns=private', '--memory=2g',
                '--memory-swap=2g', '--pids-limit=256', '--cpus=1', '--http-proxy=false', '--image-volume=ignore',
                '--systemd=false', '--log-driver=k8s-file', '--log-opt=max-size=1mb',
                *OFFLINE_RUNTIME_TMPFS,
                '--hooks-dir=' + str(self.path(CONTROL + '/empty-hooks')), *mount_args,
                '--entrypoint=/usr/bin/distrobox-init', sealed, *INIT[1:], '--pre-init-hooks', FROZEN_HOOK))
            self.inspect_container(identity, sealed)
            self.engine('start', identity, timeout=20)
            started = self.ready(identity, sealed)
            if self.enter(identity, sealed, 'version', expected_start=started).strip() != f'codex-cli {codex_version}':
                raise Blocked('actual role binary version differs from exact image')
            report = json.loads(self.enter(identity, sealed, 'job-turn', (job, operation, request_sha), expected_start=started))
            if (report['schema'] != 2 or report['request_sha256'] != request_sha or any(report.get(field) != request[field]
                    for field in ('job', 'operation', 'action', 'role', 'model', 'effort', 'logical_session')) or
                    self.run('/usr/sbin/getenforce').strip() != 'Enforcing'):
                raise Blocked('maintenance turn or host confinement evidence mismatch')
        finally:
            if identity is not None:
                cleanup = json.loads(self.engine('inspect', '--type=container', identity, timeout=10))
                row, = cleanup
                if image_id(row['Id']) != identity or image_id(row['Image']) != sealed or row['Config']['Labels'].get('dev-pair.job-request') != request_sha:
                    raise Blocked('maintenance cleanup ownership changed')
                self.engine('rm', '--force', '--time=5', identity, timeout=20)
                self.engine('container', 'exists', identity, ok=(1,), timeout=10)
        return {'kind': 'dev-pair-maintenance-job-v1', 'image_id': sealed, 'context_sha256': context,
                'source_sha': revision, 'codex_version': codex_version,
                'runtime_container_id': identity, 'runtime_container_removed': True,
                'turn': report}

    def read_config_record(self, path, *, mode=0o600):
        raw = self.protected_bytes(self.path(path), 65536, mode)
        record = json.loads(raw, object_pairs_hook=fedora_oci.unique)
        if type(record) is not dict:
            raise Blocked('invalid protected maintenance evidence')
        return raw, record

    def live_boot_id(self):
        return self.admission_boot_id(self.text('/proc/sys/kernel/random/boot_id').strip())

    @staticmethod
    def admission_boot_id(value):
        if type(value) is not str or not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', value):
            raise Blocked('maintenance admission lacks the current host boot identity')
        return value

    def import_receipt_path(self, context, platform_sha, sealed, boot):
        context, platform_sha, sealed = (raw_digest(value) for value in (context, platform_sha, sealed))
        return f'{ROOT}/{context}/imported-releases/{platform_sha}/{sealed}/{self.admission_boot_id(boot)}.json'

    def import_authority(self, platform_sha, context, revision, sealed, manifest_sha):
        from platform_release import part_record
        from platform_release_protocol import canonical, portable_index

        root = PLATFORM_RELEASES + '/' + platform_sha
        raw, index = self.read_config_record(root + '/platform.json', mode=None)
        if sha(raw) != platform_sha or raw != canonical(index):
            raise Blocked('protected portable platform digest mismatch')
        portable_index(index, revision, index['publisher_run'])
        _, intake = self.read_config_record(root + '/intake.json')
        if intake != {'schema': 2, 'platform_sha256': platform_sha, 'source_sha': revision,
                      'kind': index['kind'], 'publisher_run': index['publisher_run']} or type(intake['schema']) is not int:
            raise Blocked('portable platform lacks exact protected intake authority')
        row = index['components']['maintenance-agent']
        if (row['context_sha256'], row['oci_config_sha256'], row['oci_manifest_sha256']) != (context, sealed, manifest_sha):
            raise Blocked('selected maintenance artifact differs from signed portable index')
        part_raw, part = self.read_config_record(root + '/maintenance/part.json', mode=None)
        transports = index['transports']['maintenance']['files']
        if (transports['part.json'] != {'sha256': sha(part_raw), 'bytes': len(part_raw)}
                or transports['maintenance.oci.tar'] != {'sha256': row['archive_sha256'], 'bytes': row['archive_bytes']}):
            raise Blocked('maintenance transport differs from signed index')
        image = part_record(part, row, index['publisher_run'])
        expected = {'role': 'maintenance', 'source_sha': revision, 'context_sha256': context,
                    'image_id': sealed, 'archive_sha256': row['archive_sha256'], 'archive_bytes': row['archive_bytes']}
        if (part['oci_manifest_sha256'] != manifest_sha
                or any(image[key] != value for key, value in expected.items())):
            raise Blocked('portable maintenance producer binding differs')
        return root, row, image['diff_ids'], part['producer']['result_sha256']

    def maintenance_labels(self, context, revision, sealed, row=None, diffs=None):
        rows = json.loads(self.engine('image', 'inspect', 'sha256:' + sealed), object_pairs_hook=fedora_oci.unique)
        if not isinstance(rows, list) or len(rows) != 1 or type(rows[0]) is not dict:
            raise Blocked('maintenance image inspection is ambiguous')
        actual = rows[0]
        labels = actual.get('Labels') or actual['Config']['Labels']
        wanted = {'dev-pair.role': 'maintenance', 'dev-pair.context': context, 'dev-pair.distrobox': DBX_SHA,
                  'org.opencontainers.image.revision': revision, 'dev-pair.standards': candidate.STANDARDS}
        if row is not None:
            wanted.update({'dev-pair.codex.version': row['codex_version'], 'dev-pair.codex.sha256': row['codex_sha256']})
            if labels.get('dev-pair.codex.toolset') != row.get('codex_toolset_sha256'):
                raise Blocked('installed maintenance signed toolset differs from the portable component')
            if (actual.get('Digest') != 'sha256:' + row['oci_manifest_sha256'] or actual.get('Os') != 'linux'
                    or actual.get('Architecture') != 'amd64' or image_diff_ids(actual['RootFS']['Layers']) != diffs):
                raise Blocked('installed maintenance OCI manifest, architecture or layers differ')
        version = labels.get('dev-pair.codex.version')
        if (image_id(actual['Id']) != sealed or any(labels.get(key) != value for key, value in wanted.items())
                or type(version) is not str or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version)):
            raise Blocked('maintenance image identity mismatch')
        return labels

    @staticmethod
    def import_admission(platform_sha, context, revision, sealed, manifest_sha, boot, producer):
        return {'schema': 1, 'kind': IMPORTED_KIND, 'platform_sha256': platform_sha,
                'source_sha': revision, 'context_sha256': context, 'image_id': sealed, 'oci_manifest_sha256': manifest_sha,
                'boot_id': boot, 'distrobox_sha': DBX_SHA, 'boundary_and_version_cycles': 2,
                'runtime_container_removed': True, 'job_admission': False, 'producer_result_sha256': producer}

    def admitted_maintenance_image(self, context, revision, sealed, platform_sha=None, *, expected_toolset=None):
        if platform_sha is not None:
            boot = self.live_boot_id()
            path = self.import_receipt_path(context, platform_sha, sealed, boot)
            if not os.path.lexists(self.path(path)):
                raise Blocked('imported maintenance proof is unavailable for the selected release or boot')
            self.maintenance_host_readiness(context)
            raw, proof = self.read_config_record(path)
            manifest_sha = raw_digest(proof.get('oci_manifest_sha256'))
            _, row, diffs, producer = self.import_authority(platform_sha, context, revision, sealed, manifest_sha)
            if expected_toolset is not None and row.get('codex_toolset_sha256') != raw_digest(expected_toolset):
                raise Blocked('protected maintenance release selects a different signed toolset')
            expected = self.import_admission(platform_sha, context, revision, sealed, manifest_sha, boot, producer)
            if raw != image_inputs_bytes(expected):
                raise Blocked('imported maintenance proof differs from the selected release or boot')
            return self.maintenance_labels(context, revision, sealed, row, diffs)['dev-pair.codex.version']
        self.maintenance_gateway(context)
        if expected_toolset is not None:
            raise Blocked('signed toolset requires protected portable maintenance evidence')
        return self.local_maintenance_completion(context, revision, sealed)

    def local_maintenance_completion(self, context, revision, sealed):
        _, legacy = self.read_config_record(self.target + '/result.json')
        binding = {'source_sha': revision, 'context_sha256': context, 'distrobox_sha': DBX_SHA}
        wanted = {**binding, 'kind': 'maintenance-gptbox-probe-candidate', 'assembled_image_id': sealed,
                  'boundary_and_version_cycles': 2, 'runtime_container_removed': True, 'job_admission': False,
                  'authentication': 'not verified', 'model_access': 'not verified', 'nested_placement': 'not verified',
                  'note': 'Probe-only candidate; no Codex job, credential or model request is admitted.'}
        if (set(legacy) != set(wanted) | {'fedora_base', 'runtime_container_id'}
                or any(legacy.get(key) != value for key, value in wanted.items())
                or type(legacy.get('boundary_and_version_cycles')) is not int
                or legacy.get('runtime_container_removed') is not True or legacy.get('job_admission') is not False):
            raise Blocked('maintenance image was not admitted by the exact completed assembly')
        runtime = raw_digest(legacy['runtime_container_id'])
        _, prepared = self.read_config_record(STATE + '/gptbox-image.json')
        _, built = self.read_config_record(self.target + '/candidate-image.json')
        self.check_prepared_record(prepared, context, revision, built.get('codex_sha256'))
        self.check_prepared_record(built, context, revision, prepared['codex_sha256'])
        if (built['kind'] != 'full-adapter-candidate' or built['fedora_base'] != legacy['fedora_base']
                or (prepared['kind'] == 'full-adapter-candidate' and prepared != built)):
            raise Blocked('local maintenance candidate differs from protected preparation or completion')
        if 'rpm_cache_manifest_sha256' in built:
            self.require_maintenance_cache_history(sealed, built['rpm_cache_manifest_sha256'])
        self.prepared_build_files(context, built)
        _, attempt = self.read_config_record(self.target + '/attempt.json')
        count = attempt.get('count')
        if type(count) is not int or not 1 <= count <= 2 or attempt != {**binding, 'count': count}:
            raise Blocked('local maintenance completion lacks its exact bounded assembly attempt')
        _, resources = self.read_config_record(self.target + '/resources.json')
        base_name, runtime_name = (f'dp-gptbox-{kind}-{context[:16]}-{count}' for kind in ('a', 'r'))
        if resources != {base_name: built['image_id'], runtime_name: sealed}:
            raise Blocked('local maintenance assembly resources differ from the selected sealed image')
        _, assembly = self.read_config_record(self.target + '/assembly-attestation.json')
        seal = {'kind': 'genuine-distrobox-assembled', 'source_sha': revision, 'uid': 1000, 'gid': 1000,
                'inputs_sha256': built['inputs_sha256'], 'packages_sha256': raw_digest(assembly.get('packages_sha256'))}
        labels = self.maintenance_labels(context, revision, sealed)
        pinned = {'dev-pair.inputs': built['inputs_sha256'], 'dev-pair.runtime': built['runtime_sha256'],
                  'dev-pair.init': built['init_sha256'], 'dev-pair.codex.sha256': built['codex_sha256'],
                  'dev-pair.codex.version': self.codex_version}
        if (assembly != seal or type(assembly['uid']) is not int or type(assembly['gid']) is not int
                or any(labels.get(key) != value for key, value in pinned.items())):
            raise Blocked('local maintenance Distrobox seal differs from the prepared and sealed images')
        for identity in (base_name, runtime_name, runtime):
            self.engine('container', 'exists', identity, ok=(1,), timeout=8)
        return labels['dev-pair.codex.version']

    def create_maintenance_probe(self, name, context, sealed, *, imported=False):
        self.mounts, arguments = {}, []
        self.import_probe_leaves = {}
        leaf = name if imported else 'gptbox-probe'
        for branch, destination in (('workspaces', '/work/job'), ('state', '/state'), ('cache', '/cache/job')):
            source = '/var/lib/dev-pair/maintenance/' + branch + '/' + leaf
            self.directory(source, owner='dp-maint')
            path = self.path(source)
            if imported:
                node = path.lstat()
                if (path.resolve(strict=True) != path or (node.st_uid, node.st_gid) != (int(self.uid), int(self.gid))
                        or next(path.iterdir(), None) is not None):
                    raise Blocked('imported maintenance probe requires clean private leaves')
                self.import_probe_leaves[path] = (node.st_dev, node.st_ino, node.st_uid, node.st_gid, node.st_mode)
            self.mounts[destination] = (str(path), True)
            opts = 'rw,Z,nosuid,nodev,noexec,rprivate' if imported else 'rw,Z'
            arguments.extend(('--volume', f'{path}:{destination}:{opts}'))
        isolation = ('--pull=never', '--http-proxy=false', '--image-volume=ignore', '--cgroupns=private',
                     '--systemd=false', '--label=dev-pair.imported-probe=' + sealed) if imported else ()
        return image_id(self.engine('create', '--name=' + name, '--label=dev-pair.context=' + context,
                        '--timeout=' + str(RUNTIME_LIFETIME), '--restart=no', '--read-only', '--read-only-tmpfs=false',
                        '--user=1000:1000', '--userns=keep-id:uid=1000,gid=1000', '--cap-drop=ALL',
                        '--security-opt=no-new-privileges', *OFFLINE_NETWORK_ARGS, '--pid=private', '--ipc=private',
                        '--uts=private', '--memory=2g', '--pids-limit=256', '--cpus=1',
                        *OFFLINE_RUNTIME_TMPFS,
                        '--hooks-dir=' + str(self.path(CONTROL + '/empty-hooks')), '--label=manager=distrobox',
                        '--label=distrobox.unshare_groups=0', *isolation, *arguments,
                        '--entrypoint=/usr/bin/distrobox-init', sealed, *INIT[1:], '--pre-init-hooks', FROZEN_HOOK))

    def maintenance_probe_cycles(self, identity, sealed, version, *, check_seal=None):
        self.inspect_container(identity, sealed)
        previous = None
        for _ in range(2):
            self.engine('start', identity)
            previous = self.ready(identity, sealed, previous)
            observed = json.loads(self.enter(identity, sealed, 'probe', expected_start=previous), object_pairs_hook=fedora_oci.unique)
            if observed.get('boundary_probe') != 'passed':
                raise Blocked('runtime boundary probe did not pass')
            if self.enter(identity, sealed, 'version', expected_start=previous).strip() != f'codex-cli {version}':
                raise Blocked('actual Distrobox entry returned unexpected Codex identity')
            if check_seal is not None:
                running = self.inspect_container(identity, sealed)
                if (running['State']['Status'] != 'running' or running['State']['StartedAt'] != previous
                        or observed.get('uid') != 1000
                        or observed.get('selinux_label', '').rstrip('\0') != running['ProcessLabel']):
                    raise Blocked('imported maintenance probe did not prove the exact confined process')
                check_seal(identity)
            self.engine('stop', '--time=10', identity)

    def inspect_imported_seal(self, identity, labels, context, revision):
        def read(name):
            raw = self.engine('exec', '--user=1000:1000', identity, '/usr/bin/cat', f'{BASE}/{name}', timeout=10).encode()
            if not 0 < len(raw) <= 16384:
                raise Blocked('imported maintenance evidence file is unbounded')
            return raw, json.loads(raw, object_pairs_hook=fedora_oci.unique)

        inputs_raw, inputs = read('inputs.json')
        inputs_sha = sha(inputs_raw)
        files = {'/opt/dev-pair/bin/codex': raw_digest(labels['dev-pair.codex.sha256']),
                 '/usr/bin/distrobox-init': raw_digest(labels['dev-pair.init']),
                 RUNTIME: raw_digest(labels['dev-pair.runtime'])}
        expected = {'source_sha': revision, 'context_sha256': context, 'distrobox_sha': DBX_SHA,
                    'role': 'maintenance', 'files': files}
        if 'dev-pair.codex.toolset' in labels:
            spec = inputs.get('toolset')
            if toolset_identity(spec) != labels['dev-pair.codex.toolset'] or spec['version'] != labels['dev-pair.codex.version'] \
                    or spec['binary']['sha256'] != files['/opt/dev-pair/bin/codex']:
                raise Blocked('imported maintenance signed toolset identity differs')
            files.update(toolset_image_files(spec))
            expected['toolset'] = spec
        if inputs != expected or inputs_sha != labels['dev-pair.inputs']:
            raise Blocked('imported maintenance sealed input identity differs')
        _, seal = read('sealed.json')
        if (type(seal) is not dict or set(seal) != {'kind', 'inputs_sha256', 'source_sha', 'uid', 'gid', 'packages_sha256'}
                or seal['kind'] != 'genuine-distrobox-assembled' or seal['inputs_sha256'] != inputs_sha
                or seal['source_sha'] != revision or any(type(seal[key]) is not int or seal[key] != 1000 for key in ('uid', 'gid'))):
            raise Blocked('imported maintenance Distrobox seal differs from the actual artifact')
        raw_digest(seal['packages_sha256'])

    def remove_import_probe(self, name, context, sealed, identity=None):
        raw = self.engine('inspect', '--type=container', name, ok=(0, 125), timeout=8)
        rows = json.loads(raw, object_pairs_hook=fedora_oci.unique) if raw.strip() else []
        if rows:
            if type(rows) is not list or len(rows) != 1:
                raise Blocked('imported probe ownership is ambiguous')
            row = rows[0]
            observed = image_id(row['Id'])
            labels = row['Config']['Labels']
            if (row['Name'].lstrip('/') != name or image_id(row['Image']) != sealed or identity not in (None, observed)
                    or labels.get('dev-pair.context') != context or labels.get('dev-pair.imported-probe') != sealed):
                raise Blocked('foreign imported probe collision preserved')
            self.engine('rm', '--force', '--time=5', observed, timeout=20)
            self.engine('container', 'exists', observed, ok=(1,), timeout=8)
        elif identity is not None:
            self.engine('container', 'exists', identity, ok=(1,), timeout=8)
        self.engine('container', 'exists', name, ok=(1,), timeout=8)

    def remove_import_probe_leaves(self):
        for path, owned in self.import_probe_leaves.items():
            node = path.lstat()
            if ((node.st_dev, node.st_ino, node.st_uid, node.st_gid, node.st_mode) != owned
                    or path.resolve(strict=True) != path):
                raise Blocked('imported maintenance probe leaf identity changed')
            path.rmdir()

    def verify_installed_maintenance(self, phase, platform_sha, context, revision, sealed, manifest_sha):
        for value in (platform_sha, context, sealed, manifest_sha):
            raw_digest(value)
        raw_digest(revision, 40)
        if phase not in ('preflight', 'verify'):
            raise Blocked('unsupported installed maintenance verification phase')
        self.preflight(managed_runtime=True)
        self.target = ROOT + '/' + context
        with self.lock():
            with self.run.phase(270 if phase == 'verify' else 45, 'dev-pair-maintenance-import', native=False):
                root, part, diffs, producer = self.import_authority(platform_sha, context, revision, sealed, manifest_sha)
                self.maintenance_host_readiness(context)
                binding = {'schema': 1, 'platform_sha256': platform_sha, 'source_sha': revision, 'context_sha256': context,
                           'image_id': sealed, 'oci_manifest_sha256': manifest_sha, 'boot_id': self.live_boot_id()}
                if phase == 'preflight':
                    return {**binding, 'phase': 'preflight'}
                destination = self.import_receipt_path(context, platform_sha, sealed, binding['boot_id'])
                proof = self.prove_installed_maintenance(root, binding, part, diffs, producer, destination)
            self.atomic(destination, image_inputs_bytes(proof).decode())
            return proof

    def prove_installed_maintenance(self, root, binding, part, diffs, producer, destination):
        sealed, context, revision = (binding[key] for key in ('image_id', 'context_sha256', 'source_sha'))
        wanted = {**binding, 'kind': 'maintenance-native-oci-import', 'archive_sha256': part['archive_sha256'],
                  'graphroot': MAINTENANCE_STORE, 'runroot': f'/run/user/{self.uid}/dev-pair-gptbox'}
        _, import_record = self.read_config_record(root + '/maintenance-import.json')
        if import_record != wanted or type(import_record['schema']) is not int:
            raise Blocked('native maintenance import receipt differs from this boot, release or store')
        store = json.loads(self.engine('info', '--format=json', timeout=15), object_pairs_hook=fedora_oci.unique)
        if (store['host']['security']['rootless'] is not True or store['host']['security']['selinuxEnabled'] is not True
                or (store['store']['graphRoot'], store['store']['runRoot'], store['store']['graphDriverName']) !=
                   (wanted['graphroot'], wanted['runroot'], 'vfs')):
            raise Blocked('installed maintenance engine is outside the admitted rootless store')
        labels = self.maintenance_labels(context, revision, sealed, part, diffs)
        proof = self.import_admission(binding['platform_sha256'], context, revision, sealed,
                                      binding['oci_manifest_sha256'], binding['boot_id'], producer)
        if os.path.lexists(self.path(destination)):
            existing, _ = self.read_config_record(destination)
            if existing != image_inputs_bytes(proof):
                raise Blocked('conflicting imported maintenance admission preserved')
        self.directory(self.target, mode=0o755)
        self.target = self.target + '/import-probes/' + sealed
        self.directory(self.target, mode=0o700)
        name = 'dp-gptbox-import-' + sealed[:24]
        self.remove_import_probe(name, context, sealed)
        identity = None
        try:
            identity = self.create_maintenance_probe(name, context, sealed, imported=True)
            self.maintenance_probe_cycles(identity, sealed, part['codex_version'],
                                          check_seal=lambda active: self.inspect_imported_seal(active, labels, context, revision))
        finally:
            self.remove_import_probe(name, context, sealed, identity)
            self.remove_import_probe_leaves()
        if self.live_boot_id() != binding['boot_id'] or self.run('/usr/sbin/getenforce').strip() != 'Enforcing':
            raise Blocked('host boot or SELinux enforcement changed during imported maintenance test')
        return proof

    def verify_running_offline(self, pid):
        # Use only the current controller's code. A retained image may have
        # emitted the original readiness marker with an older probe contract.
        try:
            fd = os.open(self.path(f'/proc/{pid}'), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                proc = Path('/proc/self/fd') / str(fd)
                status = kernel_text(proc / 'status', 8192)
                for field, expected in (('Uid', self.uid), ('Gid', self.gid)):
                    rows = re.findall(rf'^{field}:[ \t]+(.+)$', status, re.M)
                    if len(rows) != 1 or rows[0].split() != [expected] * 4:
                        raise Blocked('actual maintenance process is outside the managed account')
                for field in ('CapEff', 'CapBnd'):
                    if re.findall(rf'^{field}:[ \t]+(\S+)[ \t]*$', status, re.M) != ['0' * 16]:
                        raise Blocked('actual maintenance effective or bounding capability mask is not zero')
                namespaces = {}
                for namespace in ('net', 'mnt'):
                    target = os.readlink(proc / 'ns' / namespace)
                    host = os.readlink(self.path('/proc/self/ns/' + namespace))
                    pattern = rf'{namespace}:\[[1-9][0-9]*\]'
                    if target == host or not all(re.fullmatch(pattern, name) for name in (target, host)):
                        raise Blocked('actual maintenance network or mount namespace is shared with the host')
                    namespaces[namespace] = target
                verify_offline_runtime(proc)
                verify_runtime_scratch(proc, int(self.uid), int(self.gid))
                if any(os.readlink(proc / 'ns' / name) != target for name, target in namespaces.items()):
                    raise Blocked('maintenance namespaces changed during effective runtime readback')
            finally:
                os.close(fd)
        except RuntimeError as error:
            raise Blocked(str(error)) from None
        except (OSError, ValueError, IndexError):
            raise Blocked('effective maintenance runtime readback is unavailable') from None

    def ready(self, identity, sealed, previous_start=None):
        deadline = time.monotonic() + 30
        first = self.inspect_container(identity, sealed, timeout=5).get('State', {})
        started, pid = first.get('StartedAt'), first.get('Pid')
        if (not isinstance(started, str) or not re.fullmatch(r'20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9:.]+(?:Z|[+-][0-9]{2}:[0-9]{2})', started)
                or started == previous_start or type(pid) is not int or not 1 < pid < 2**31):
            raise Blocked('current container start identity is missing or stale')

        def same_start(item):
            state = item['State']
            return (state.get('Running') is True and state.get('Status') == 'running'
                    and state.get('StartedAt') == started and type(state.get('Pid')) is int and state['Pid'] == pid)

        while time.monotonic() < deadline:
            if not same_start(self.inspect_container(identity, sealed, timeout=5)):
                raise Blocked('frozen initializer exited or changed start identity before readiness')
            logs = self.engine('logs', '--since=' + started, '--tail=20', identity, timeout=5)
            if 'container_setup_done' in logs.splitlines():
                self.verify_running_offline(pid)
                if not same_start(self.inspect_container(identity, sealed, timeout=5)):
                    raise Blocked('maintenance container changed during effective runtime readback')
                return started
            time.sleep(0.2)
        raise Blocked('frozen Distrobox readiness deadline exceeded')

    def recover_resources(self, expected):
        record = json.loads(self.text(self.target + '/resources.json', '{}'))
        if not record:
            return
        for name, wanted_image in record.items():
            if not re.fullmatch(r'dp-gptbox-[ar]-' + expected[:16] + r'-[12]', name):
                raise Blocked('resource recovery name is outside bounded target')
            raw = self.engine('inspect', '--type=container', name, ok=(0, 125))
            rows = json.loads(raw) if raw.strip() else []
            if not rows:
                if self.role == 'development':
                    self.engine('container', 'exists', name, ok=(1,))
                continue
            if (not isinstance(rows, list) or len(rows) != 1
                    or rows[0]['Config'].get('Labels', {}).get('dev-pair.context') != expected
                    or image_id(rows[0]['Image']) != wanted_image):
                raise Blocked('foreign container collision preserved during recovery')
            identity = image_id(rows[0]['Id'])
            if self.role == 'development':
                self.remove_development_container(identity)
            else:
                self.engine('rm', '--force', identity)

    def recover_image_work(self, expected):
        for name in ('image-work', 'assembly-cache'):
            work = self.path(self.artifact_root + '/' + expected + '/' + name)
            if work.exists() or work.is_symlink():
                fedora_oci.recover_workspaces(self.protected(work), uid=int(self.uid),
                                              reconcile=self.reconcile_rpm_executor)

    def bind_rpm_cache(self, context, expected, revision):
        marker = self.path(self.target + '/rpm-cache.json')
        if self.rpm_cache is None:
            if marker.exists() or marker.is_symlink():
                raise Blocked('this construction target requires its original RPM cache manifest')
            return
        archive, digest = self.rpm_cache
        self.protected(archive)
        self.rpm_cache_key = self.protected(Path(context) / 'fedora-key')
        self.rpm_cache_binding = fedora_rpm_cache.binding(revision, candidate.STANDARDS, sha(PACKAGE_SCRIPT.encode()))
        if self.role == 'maintenance':
            self.load_archive_verifier(revision)
        value = {**self.rpm_cache_binding, 'context_sha256': expected, 'manifest_sha256': raw_digest(digest)}
        if marker.exists() or marker.is_symlink():
            prior = self.protected_bytes(marker, 4096, 0o600)
            if prior != image_inputs_bytes(value):
                raise Blocked('construction target RPM cache identity changed')
        else:
            if any(os.path.lexists(self.path(self.target + '/' + name))
                   for name in ('attempt.json', 'candidate-image.json', 'result.json', 'publication.json')):
                raise Blocked('existing construction target has no RPM cache binding')
            self.record('rpm-cache', value)

    def unpack_rpm_cache(self, workspace):
        return fedora_rpm_cache.unpack(*self._rpm_cache_inputs(workspace))

    def _rpm_cache_inputs(self, workspace):
        archive, digest = self.rpm_cache
        deadline = time.monotonic() + 120
        if isinstance(self.run, Commands):
            deadline = min(deadline, self.run.execution_deadline() or deadline)
        cache = workspace / 'rpm-cache'
        cache.mkdir(mode=0o700)
        return self.protected(archive), digest, self.rpm_cache_binding, cache, self.rpm_cache_key, deadline

    def _unpack_assembly_rpm_cache(self, workspace, context, verifier):
        if verifier is None:
            return self.unpack_rpm_cache(workspace)
        return verifier(*self._rpm_cache_inputs(workspace), role=self.role, context=context)

    def reconcile_rpm_executor(self):
        if isinstance(self.run, Commands):
            self.run.reconcile_native(('--unit=' + self.unit, '--description=dev-pair-owned-' + self.unit,
                                       '--uid=dp-maint'), {})

    def stage_assembly_cache(self, stage, expected):
        return self._stage_assembly_cache(stage, expected, None)

    def _stage_assembly_cache(self, stage, expected, cache_verifier):
        work = self.artifact_root + '/' + expected + '/assembly-cache'
        self.directory(work, mode=0o755)
        with fedora_oci.copy_workspace(self.path(work), verification=True,
                                       reserve=8 * 1024 ** 3 + fedora_rpm_cache.WORK_PEAK,
                                       reconcile=self.reconcile_rpm_executor) as private:
            canonical_cache = self._unpack_assembly_rpm_cache(private, expected, cache_verifier)
            cache, config = fedora_rpm_cache.assembly_handoff(private / 'rpm-handoff', canonical_cache, int(self.gid))
            self.engine('cp', '--archive=false', str(cache) + '/.', stage + ':' + fedora_rpm_cache.ROOT, timeout=120)
            self.engine('cp', '--archive=false', str(config), stage + ':' + fedora_rpm_cache.DROPIN_PATH, timeout=30)

    def archive_verification_deadline(self):
        deadline = time.monotonic() + 240
        if isinstance(self.run, Commands):
            deadline = min(deadline, self.run.execution_deadline() or deadline)
        return deadline

    def maintenance_history_save_argv(self, image, output):
        if self.role != 'maintenance' or self.rpm_cache is None:
            raise Blocked('large cache history save requires an exact maintenance cache build')
        target = self.target.rsplit('/', 1)[-1]
        raw_digest(target)
        sealed = raw_digest(image)
        wanted = self.path(f'{self.artifact_root}/{target}/assembly-cache/image-copy/sealed.oci.tar')
        if output != wanted:
            raise Blocked('maintenance cache history output differs from the owned verification workspace')
        return ('/usr/bin/env', 'TMPDIR=' + str(wanted.parent), '/usr/bin/prlimit',
                f'--fsize={DEVELOPMENT_ARCHIVE_LIMIT}:{DEVELOPMENT_ARCHIVE_LIMIT}', '--',
                *self.maintenance_engine(self.uid), 'save', '--format=oci-archive', '--output', str(wanted),
                'sha256:' + sealed)

    def verify_maintenance_cache_history(self, image, expected):
        work = self.artifact_root + '/' + expected + '/assembly-cache'
        rows = json.loads(self.engine('image', 'inspect', image), object_pairs_hook=fedora_oci.unique)
        if type(rows) is not list or len(rows) != 1 or image_id(rows[0]['Id']) != image:
            raise Blocked('maintenance cache-history image identity differs')
        labels = rows[0].get('Labels') or rows[0].get('Config', {}).get('Labels', {})
        if labels.get('dev-pair.context') != expected or labels.get('dev-pair.rpm-cache') != self.rpm_cache[1]:
            raise Blocked('maintenance cache-history manifest binding differs')
        diff_ids = image_diff_ids(rows[0]['RootFS']['Layers'])
        with fedora_oci.image_workspaces(self.path(work), uid=int(self.uid), reconcile=self.reconcile_rpm_executor,
                                         reserve=8 * 1024 ** 3 + 2 * DEVELOPMENT_ARCHIVE_LIMIT) as (private, verification):
            raw = private / 'sealed.oci.tar'
            # The gateway wrapper keeps its 192 MiB signed Fedora base save cap.
            # This construction-only command has an exact image and output leaf.
            self.execute(*self.maintenance_history_save_argv(image, raw), timeout=240)
            archive = verification / raw.name
            with archive.open('xb') as output:
                os.fchmod(output.fileno(), 0o400)
                _, size, _ = capture_release_file(raw, DEVELOPMENT_ARCHIVE_LIMIT, int(self.uid), output=output)
            verifier = self.archive_verifier
            try:
                verifier.check_archive_image(archive, {'archive_bytes': size, 'image_id': image, 'diff_ids': diff_ids},
                                             DEVELOPMENT_EXPANSION_LIMIT, self.archive_verification_deadline(),
                                             layer_audit=fedora_rpm_cache.audit_layer)
            except (verifier.Blocked, tarfile.TarError, EOFError) as error:
                raise Blocked(f'maintenance cache history verification failed: {error}') from None
        self.record('rpm-cache-history', {'image_id': image, 'manifest_sha256': self.rpm_cache[1]})

    def require_maintenance_cache_history(self, image, manifest):
        expected = {'image_id': image, 'manifest_sha256': manifest}
        raw = self.protected_bytes(self.path(self.target + '/rpm-cache-history.json'), 4096, 0o600)
        if raw != image_inputs_bytes(expected):
            raise Blocked('maintenance cache history receipt differs from the assembled image')

    def observe_assembled_storage(self,expected,revision,sealed):
        prepared=json.loads(self.text(STATE+'/gptbox-image.json'))
        if prepared.get('source_sha')!=revision or prepared.get('context_sha256')!=expected:
            raise Blocked('storage prepared identity mismatch')
        return self.observe_storage('assembled-postcleanup',revision,expected,prepared['image_id'],sealed)

    def _prepared_completion(self,context,expected,revision,manifest):
        path=self.protected(self.path(STATE+'/gptbox-image.json'))
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:
            node=os.fstat(stream.fileno())
            if not stat.S_ISREG(node.st_mode) or node.st_nlink!=1 or stat.S_IMODE(node.st_mode)!=0o600 or node.st_size>16384:raise Blocked('unsafe prepared completion')
            try:record=json.loads(stream.read(16385),object_pairs_hook=fedora_oci.unique)
            except (ValueError,UnicodeError):raise Blocked('invalid prepared completion JSON') from None
        self.check_prepared_record(record, expected, revision, manifest['codex']['sha256'])
        toolset = manifest.get('toolset')
        if record.get('codex_toolset_sha256') != (None if toolset is None else toolset_identity(toolset)):
            raise Blocked('prepared completion differs from current signed toolset')
        if record['kind'] == 'full-adapter-candidate':
            if (record['runtime_sha256'] != sha(Path(__file__).with_name('gptbox_runtime.py').read_bytes())
                    or record['init_sha256'] != sha(self.scripts['distrobox-init'])):
                raise Blocked('full prepared completion differs from current runtime')
            self.prepared_build_files(expected, record)
        return record

    def check_prepared_record(self, record, expected, revision, codex_sha):
        if type(record) is not dict:raise Blocked('invalid prepared completion')
        common=(record.get('source_sha')==revision and record.get('context_sha256')==expected and record.get('base_image')==FEDORA and
            record.get('codex_sha256')==raw_digest(codex_sha) and record.get('distrobox_assembled') is False and record.get('runtime_validated') is False and
            type(record.get('image_id')) is str and re.fullmatch(r'(?:sha256:)?[0-9a-f]{64}',record['image_id']))
        if not common:raise Blocked('prepared completion target/pins mismatch')
        extras = set()
        if 'codex_toolset_sha256' in record:
            raw_digest(record['codex_toolset_sha256'])
            extras.add('codex_toolset_sha256')
        if record.get('kind')=='host-maintenance-gptbox-oci-candidate':
            keys=set('kind source_sha context_sha256 base_image codex_sha256 image_id local_tag runtime_user storage_driver launch distrobox_assembled runtime_validated fedora_base'.split())
            if not keys<=set(record)<=keys|extras|{'logical_storage'} or record['local_tag']!='localhost/dev-pair/maintenance-gptbox:'+expected or record['runtime_user']!='dp-maint' or record['storage_driver']!='vfs' or record['launch']!='blocked: stock Distrobox 1.8.2.5 adds privileged, label=disable and host mounts':raise Blocked('unsupported legacy prepared completion')
            if 'logical_storage' in record:
                value=record['logical_storage']
                if type(value) is not dict or set(value)!={'logical_size_bytes','layer_count','layer_digests','semantics'} or value['semantics']!='logical-descriptors-not-unique-physical-usage':raise Blocked('invalid legacy logical descriptors')
                size=value['logical_size_bytes'];layers=value['layer_digests'];count=value['layer_count']
                if not (size is None or type(size) is int and 0<=size<2**63) or not (layers is None and count is None or type(layers) is list and len(layers)<=128 and type(count) is int and count==len(layers) and all(type(v) is str and re.fullmatch('sha256:[0-9a-f]{64}',v) for v in layers)):raise Blocked('invalid legacy logical descriptors')
        elif record.get('kind')=='full-adapter-candidate':
            keys=set('schema kind source_sha context_sha256 standards_sha base_image codex_sha256 distrobox_sha init_sha256 runtime_sha256 inputs_sha256 recipe_sha256 platform distrobox_assembled runtime_validated image_id fedora_base'.split())
            if not keys <= set(record) <= keys | extras | {'rpm_cache_manifest_sha256'} or type(record['schema']) is not int or record['schema']!=1 or record['standards_sha']!=candidate.STANDARDS or record['distrobox_sha']!=DBX_SHA or record['platform']!={'os':'linux','architecture':'amd64'}:raise Blocked('invalid full prepared completion')
            for name in ('image_id', 'runtime_sha256', 'init_sha256', 'inputs_sha256', 'recipe_sha256'):
                raw_digest(record[name])
            if 'rpm_cache_manifest_sha256' in record:
                raw_digest(record['rpm_cache_manifest_sha256'])
        else:raise Blocked('unknown prepared recipe kind')
        try:fedora_oci.validate_import_proof(record['fedora_base'])
        except (ValueError,KeyError,TypeError):raise Blocked('prepared signed import proof rejected') from None

    def prepared_build_files(self, context, record):
        build = self.path(f'/var/lib/dev-pair/artifacts/gptbox-adapter/{context}/build')
        for name, key in (('inputs.json', 'inputs_sha256'), ('Containerfile', 'recipe_sha256')):
            if sha(self.protected_bytes(build / name, 65536, 0o444)) != record[key]:
                raise Blocked('prepared recipe/input hash mismatch')

    def assemble(self, context, expected, upstream, revision, apply=False, retry=False, *, prepared_host=False):
        self.preflight()
        manifest, self.scripts = self.inputs(context, expected, upstream, revision)
        self.failure_diagnostic_identity={'source_sha':revision,'context_sha256':expected,'phase':'maintenance-gptbox'}
        if not apply:
            return {'preview': True, 'changes': False, 'job_admission': False,
                    'operation': 'genuine Distrobox assembly, seal, boundary/version entry and restart probes'}
        if not self.path(STATE + '/prepared').exists():
            raise Blocked('normal host preparation must complete first')
        if prepared_host:
            with self.run.phase(ADAPTER_EXECUTION, 'dev-pair-initialize-adapter'), self.lock():
                ready = self.maintenance_host_readiness(expected, prepared_assembly=True)
                self._validate_host_ready(ready, revision, expected)
                return self._assemble_locked(context, expected, upstream, revision, manifest, retry=retry, fresh=True)
        with self.lock():
            return self._assemble_locked(context,expected,upstream,revision,manifest,retry=retry)

    def _assemble_locked(self,context,expected,upstream,revision,manifest,*,retry=False,fresh=False,on_prepared=None):
        prepared=self._prepared_completion(context,expected,revision,manifest) if not fresh else None
        self.target = ROOT + '/' + expected
        self.directory(self.target, mode=0o755)
        self.bind_rpm_cache(context, expected, revision)
        previous = json.loads(self.text(self.target + '/attempt.json', '{}'))
        if previous and (set(previous)!={'source_sha','context_sha256','distrobox_sha','count'} or type(previous.get('count')) is not int or not 1<=previous['count']<=2):raise Blocked('invalid protected attempt record')
        if previous and (previous.get('source_sha') != revision or previous.get('context_sha256') != expected or previous.get('distrobox_sha') != DBX_SHA):
            raise Blocked('changed assembly target requires separately reviewed recovery')
        self.image_stage('executor-setup',revision,expected)
        self.setup_executor(retry=bool(previous and retry))
        def verify_prepared_image():
            if prepared is None:return
            rows=json.loads(self.engine('image','inspect',prepared['image_id']))
            if type(rows) is not list or len(rows)!=1 or type(rows[0]) is not dict or type(rows[0].get('Id')) is not str or image_id(rows[0]['Id'])!=image_id(prepared['image_id']) or rows[0].get('Os')!='linux' or rows[0].get('Architecture')!='amd64':raise Blocked('prepared immutable image unavailable')
            labels=rows[0].get('Labels') or (rows[0].get('Config',{}).get('Labels',{}) if type(rows[0].get('Config',{})) is dict else {})
            wanted={'dev-pair.context':expected,'org.opencontainers.image.revision':revision,'dev-pair.role':'maintenance','dev-pair.standards':candidate.STANDARDS,'dev-pair.codex.version':self.codex_version}
            if prepared['kind']=='full-adapter-candidate':wanted.update({'dev-pair.distrobox':DBX_SHA,'dev-pair.inputs':prepared['inputs_sha256'],'dev-pair.runtime':prepared['runtime_sha256'],'dev-pair.init':prepared['init_sha256'],'dev-pair.codex.sha256':prepared['codex_sha256']})
            if (type(labels) is not dict or any(labels.get(k)!=v for k,v in wanted.items())
                    or labels.get('dev-pair.codex.toolset') != prepared.get('codex_toolset_sha256')):
                raise Blocked('prepared immutable image labels mismatch')
        if self.path(self.target + '/result.json').exists():
            verify_prepared_image()
            if fresh or self.path(self.target+'/candidate-image.json').exists():
                if not self.path(self.target+'/candidate-image.json').exists():raise Blocked('completed initialize lacks full candidate record')
                self._full_candidate(context,expected,revision,manifest,fresh=fresh,on_prepared=on_prepared)
            result = json.loads(self.text(self.target + '/result.json'))
            if (result.get('source_sha') != revision or result.get('context_sha256') != expected
                    or result.get('distrobox_sha') != DBX_SHA or result.get('boundary_and_version_cycles') != 2
                    or result.get('runtime_container_removed') is not True or result.get('job_admission') is not False):
                raise Blocked('completed adapter identity/evidence mismatch')
            if self.rpm_cache:
                self.require_maintenance_cache_history(result['assembled_image_id'], self.rpm_cache[1])
            self.recover_resources(expected)
            rows = json.loads(self.engine('image', 'inspect', result['assembled_image_id']))
            labels = (rows[0].get('Labels') or rows[0].get('Config', {}).get('Labels', {})) if len(rows) == 1 else {}
            if (len(rows) != 1 or image_id(rows[0]['Id']) != result['assembled_image_id']
                    or labels.get('dev-pair.context') != expected or labels.get('dev-pair.distrobox') != DBX_SHA
                    or labels.get('org.opencontainers.image.revision') != revision):
                raise Blocked('recorded assembled image is unavailable')
            self.observe_assembled_storage(expected,revision,result['assembled_image_id'])
            return {**result, 'reused_completed_evidence': True}
        if previous and not retry:
            raise Blocked('incomplete attempt requires explicit --retry; evidence remains intact')
        count = previous.get('count', 0) + 1
        if count > 2:
            cleanup_path = self.target + '/cleanup-only.json'
            cleanup = json.loads(self.text(cleanup_path, '{"count":0}'))
            if cleanup.get('count', 0) >= 2:
                raise Blocked('cleanup-only retry budget exhausted; native lifetimes still bound candidates')
            cleanup = {'count': cleanup['count'] + 1, 'phase': 'begin', 'build_attempts': previous['count']}
            self.record('cleanup-only', cleanup)
            self.recover_resources(expected)
            self.recover_image_work(expected)
            self.record('cleanup-only', {**cleanup, 'phase': 'complete'})
            raise Blocked('build budget exhausted; exact owned resources cleaned without another build')
        if previous:
            self.verify_builder_mapping()
            self.recover_resources(expected)
            self.recover_image_work(expected)
        if shutil.disk_usage(self.path('/var/lib/dev-pair')).free < 8 * 1024 ** 3:
            raise Blocked('eight GiB free reserve is required before assembly')
        if not previous:
            self.verify_builder_mapping()
        verify_prepared_image()
        self.record('attempt', {'source_sha': revision, 'context_sha256': expected, 'distrobox_sha': DBX_SHA, 'count': count})
        with contextlib.ExitStack() as cache_handoff:
            construction_cache = assembly_cache = None
            if self.role == 'maintenance' and self.rpm_cache is not None and not retry:
                construction_cache, assembly_cache = cache_handoff.enter_context(
                    fedora_rpm_cache._maintenance_primary_handoff(expected, self.rpm_cache[1], self.rpm_cache_binding))
            base,imported,inputs=self._full_candidate(context,expected,revision,manifest,fresh=fresh,on_prepared=on_prepared,cache_verifier=construction_cache)
            if shutil.disk_usage(self.path('/var/lib/dev-pair')).free < 8 * 1024 ** 3:
                raise Blocked('eight GiB free reserve is required after image construction before actual assembly')
            self.image_stage('assembly',revision,expected)
            stage = runtime_id = None
            stage_name, runtime_name = 'dp-gptbox-a-' + expected[:16] + '-' + str(count), 'dp-gptbox-r-' + expected[:16] + '-' + str(count)
            self.record('resources', {stage_name: base})
            try:
                stage = self.create_assembly_stage(stage_name, expected, base)
                if assembly_cache is None:
                    sealed, _ = self.seal_assembly_stage(stage, base, revision, inputs)
                else:
                    sealed, _ = self._seal_assembly_stage(stage, base, revision, inputs, assembly_cache)
                self.record('resources', {stage_name: base, runtime_name: sealed})
                # A separate immutable runtime, never the writable assembly container.
                self.image_stage('runtime',revision,expected)
                runtime_id = self.create_maintenance_probe(runtime_name, expected, sealed)
                self.maintenance_probe_cycles(runtime_id, sealed, self.codex_version)
                result = {'kind': 'maintenance-gptbox-probe-candidate', 'source_sha': revision, 'context_sha256': expected,
                          'distrobox_sha': DBX_SHA, 'fedora_base': imported, 'assembled_image_id': sealed, 'runtime_container_id': runtime_id,
                          'boundary_and_version_cycles': 2, 'runtime_container_removed': True, 'job_admission': False, 'authentication': 'not verified',
                          'model_access': 'not verified', 'nested_placement': 'not verified',
                          'note': 'Probe-only candidate; no Codex job, credential or model request is admitted.'}
            except BaseException:
                self.record('failure', {'status': 'blocked-or-interrupted', 'job_admission': False,
                                       'diagnostics': 'bounded protected diagnostics.json; collect additional scoped audit AVCs externally'})
                raise
            finally:
                for identity in (runtime_id, stage):
                    if identity:
                        self.engine('rm', '--force', identity)
            self.observe_assembled_storage(expected,revision,sealed)
            self.record('result', result)
            self.image_stage('complete',revision,expected)
            return result

    def development_oci_end(self):
        if self.role != 'development' or not isinstance(self.run, Commands):
            return None
        deadline = self.run.execution_deadline()
        if deadline is None or deadline - time.monotonic() <= CLEANUP_EXECUTION + OCI_KILL_GRACE + 1:
            raise Blocked('insufficient time for development OCI execution and cleanup')
        return math.floor(deadline - CLEANUP_EXECUTION)

    def create_assembly_stage(self, name, expected, base):
        end = self.development_oci_end()
        lifetime = ASSEMBLY_LIFETIME
        entrypoint, assembly_args = INIT[0], INIT[1:]
        if end is not None:
            lifetime = min(lifetime, math.floor((end - time.monotonic()) / 2))
            if lifetime <= OCI_KILL_GRACE:
                raise Blocked('insufficient time for finite development assembly')
            entrypoint = '/bin/sh'
            # The service manager expands argv before the native relay sees
            # it. systemd.exec treats $$ as a literal dollar; only transport
            # this shell-program argument escaped. The shell gets its raw bytes.
            guard = DEVELOPMENT_TIMED_EXEC.replace('$', '$$')
            assembly_args = ['-ec', guard, 'development-assembly', str(end), str(lifetime), *INIT]
        network = (('--network=none', '--no-hosts', '--no-hostname', '--http-proxy=false') if self.rpm_cache
                   else ('--network=slirp4netns:allow_host_loopback=false',))
        finalizer = FINAL_HOOK if self.rpm_cache is None else FINAL_HOOK + '-offline-cache'
        identity = image_id(self.engine('create', '--name=' + name, '--label=dev-pair.context=' + expected,
            '--timeout=' + str(lifetime), '--restart=no',
            *network, '--pid=private', '--ipc=private', '--uts=private',
            '--userns=private', '--cap-add=SYS_ADMIN', '--security-opt=no-new-privileges',
            '--security-opt=label=type:container_engine_t', '--memory=2g', '--pids-limit=512', '--cpus=1',
            '--tmpfs=/run:rw,nosuid,nodev,mode=0755,notmpcopyup', '--tmpfs=/tmp:rw,nosuid,nodev,mode=1777,notmpcopyup',
            '--hooks-dir=' + str(self.path(self.control + '/empty-hooks')), '--entrypoint=' + entrypoint,
            base, *assembly_args, '--', finalizer))
        if end is not None:
            self.development_assembly = (identity, end, lifetime)
        return identity

    def seal_assembly_stage(self, stage, base, revision, inputs):
        return self._seal_assembly_stage(stage, base, revision, inputs, None)

    def _seal_assembly_stage(self, stage, base, revision, inputs, cache_verifier):
        lifetime, start_timeout = ASSEMBLY_LIFETIME, ASSEMBLY_LIFETIME
        if self.role == 'development' and isinstance(self.run, Commands):
            bound, end, lifetime = getattr(self, 'development_assembly', (None, None, None))
            if bound != stage:
                raise Blocked('development assembly lifetime is unbound')
        state = self.inspect_container(stage, base, runtime=False, lifetime=lifetime)['State']
        if self.rpm_cache or self.role == 'development' and isinstance(self.run, Commands):
            if state.get('Status') not in ('configured', 'created') or state.get('Running') is not False:
                raise Blocked('assembly was already started')
        if self.rpm_cache:
            if cache_verifier is None:
                self.stage_assembly_cache(stage, inputs['context_sha256'])
            else:
                self._stage_assembly_cache(stage, inputs['context_sha256'], cache_verifier)
            state = self.inspect_container(stage, base, runtime=False, lifetime=lifetime)['State']
            if state.get('Status') not in ('configured', 'created') or state.get('Running') is not False:
                raise Blocked('cache transfer changed the configured assembly state')
        if self.role == 'development' and isinstance(self.run, Commands):
            # Even a start delayed until the end of the attached command must
            # fit the independently configured OCI lifetime and cleanup reserve.
            end = min(end, self.development_oci_end())
            start_timeout = min(lifetime, math.floor(end - time.monotonic() - lifetime))
            if start_timeout <= OCI_KILL_GRACE:
                raise Blocked('development assembly start no longer fits its inspected lifetime')
        output = self.engine('start', '--attach', stage, timeout=start_timeout)
        lines = output.strip().splitlines()
        attestation = json.loads(lines[-1], object_pairs_hook=fedora_oci.unique) if lines else None
        if (type(attestation) is not dict or attestation.get('kind') != 'genuine-distrobox-assembled'
                or attestation.get('inputs_sha256') != sha(image_inputs_bytes(inputs))
                or attestation.get('source_sha') != revision or attestation.get('uid') != 1000 or attestation.get('gid') != 1000):
            raise Blocked('actual upstream finalizer attestation is missing or mismatched')
        self.record('assembly-attestation', attestation)
        if self.role == 'development':
            stopped = self.inspect_container(stage, base, runtime=False, lifetime=lifetime)['State']
            if stopped.get('Status') not in ('exited', 'stopped') or stopped.get('Running') is not False:
                raise Blocked('development commit requires the exact stopped Distrobox stage')
            format_args = ('--format=oci',)
        else:
            stopped = json.loads(self.engine('inspect', '--type=container', stage))[0]['State']
            format_args = ('--format=oci',) if self.rpm_cache else ()
        if stopped.get('ExitCode') != 0 or stopped.get('Running'):
            raise Blocked('actual upstream assembly did not exit successfully')
        sealed = image_id(self.engine('commit', '--pause=false', *format_args, stage))
        if self.rpm_cache and self.role == 'maintenance':
            self.verify_maintenance_cache_history(sealed, inputs['context_sha256'])
        return sealed, attestation


    def image_stage(self,stage,revision,expected):
        allowed=('executor-setup','input-staging','signed-import','build','immutable-inspect','completion-record','storage','prepared-marker','assembly','runtime','export','complete')
        if stage not in allowed:raise Blocked('unknown image stage')
        self.record('image-progress',{'schema':1,'source_sha':revision,'context_sha256':expected,'phase':'candidate-image','stage':stage})

    def _full_candidate(self,context,expected,revision,manifest,*,fresh=False,on_prepared=None,cache_verifier=None):
        budget=self.run.phase(IMAGE_EXECUTION,'dev-pair-gptbox-image',native=False) if isinstance(self.run,Commands) else contextlib.nullcontext()
        inherited_native=getattr(self.run,'native_prefix',None)
        self.image_phase_active=True;previous_marker=self.text(STATE+'/prepared')
        try:
            with budget:
                # Engine argv already names its unit; root storage collection
                # still needs the enclosing adapter's registered native wrapper.
                if isinstance(self.run,Commands):self.run.native_prefix=inherited_native
                result=self._candidate_image(context,expected,revision,manifest,fresh=fresh,cache_verifier=cache_verifier)
            if on_prepared:on_prepared()
            return result
        except BaseException:
            # A late timer/publication failure cannot leave this attempt's new
            # marker as public admission; durable image proof remains for retry.
            if fresh and not previous_marker and self.text(STATE+'/prepared')==self.text(STATE+'/desired.json'):
                marker=self.path(STATE+'/prepared')
                if marker.exists():self.protected(marker).unlink()
            raise
        finally:self.image_phase_active=False

    def _candidate_image(self,context,expected,revision,manifest,*,fresh=False,on_prepared=None,cache_verifier=None):
        self.image_stage('input-staging',revision,expected)
        self.directory('/var/lib/dev-pair/artifacts', mode=0o755)
        self.directory(self.artifact_root, mode=0o755)
        self.directory(self.artifact_root + '/' + expected, mode=0o755)
        build = self.artifact_root + '/' + expected + '/build'
        self.directory(build, mode=0o755)
        runtime = Path(__file__).with_name('gptbox_runtime.py').read_bytes()
        files = {'codex': Path(context, 'codex').read_bytes(), 'distrobox-init': self.scripts['distrobox-init'],
                 'runtime.py': runtime}
        inputs = {'source_sha': revision, 'context_sha256': expected, 'distrobox_sha': DBX_SHA,
                  'role': self.role,
                  'files': {'/opt/dev-pair/bin/codex': sha(files['codex']), '/usr/bin/distrobox-init': sha(files['distrobox-init']), RUNTIME: sha(runtime)}}
        toolset = manifest.get('toolset')
        toolset_sha = None
        if toolset is not None:
            if toolset != self.ci_toolset:
                raise Blocked('full image toolset differs from the authenticated native producer request')
            toolset_sha = toolset_identity(toolset)
            for path in toolset_image_files(toolset):
                name = Path(path).name
                files[name] = candidate.capture_toolset_file(Path(context) / name, name, candidate.paired_files(manifest)[name])
            inputs['files'].update(toolset_image_files(toolset))
            inputs['toolset'] = toolset
        input_bytes = image_inputs_bytes(inputs)
        input_digest = sha(input_bytes)
        recipe = (f'FROM {FEDORA}\nRUN {PACKAGE_SCRIPT}\n'
                  f'COPY --chmod=0555 codex /opt/dev-pair/bin/codex\nCOPY --chmod=0555 distrobox-init /usr/bin/distrobox-init\nCOPY --chmod=0555 runtime.py {RUNTIME}\nCOPY --chmod=0444 inputs.json {BASE}/inputs.json\n'
                  f'LABEL dev-pair.context={expected} dev-pair.distrobox={DBX_SHA} org.opencontainers.image.revision={revision} dev-pair.role={self.role} dev-pair.standards={candidate.STANDARDS} dev-pair.codex.version={self.codex_version} dev-pair.inputs={input_digest} dev-pair.runtime={sha(runtime)} dev-pair.init={sha(files['distrobox-init'])} dev-pair.codex.sha256={sha(files['codex'])}\nENV HOME=/home/gpt PATH=/opt/dev-pair/bin:/usr/bin:/bin container=podman LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8\n')
        lines = recipe.splitlines()
        if toolset_sha is not None:
            lines.extend((f'COPY --chmod=0555 {codex_toolset.COMPANION} /opt/dev-pair/bin/{codex_toolset.COMPANION}',
                          f'COPY --chmod=0444 {codex_toolset.CATALOG} {codex_toolset.CATALOG_PATH}',
                          f'LABEL dev-pair.codex.toolset={toolset_sha}'))
        if self.rpm_cache:
            label = next(index for index, line in enumerate(lines) if line.startswith('LABEL '))
            lines[label] += ' dev-pair.rpm-cache=' + self.rpm_cache[1]
        # Fixed source-controlled package/locale operation, never submitted
        # script input. This native inner bound also covers detached RUN
        # helpers; remaining build/VM budgets can still end sooner.
        package_script = shlex.quote(lines[1][4:])
        timed_build = self.role == 'development' and isinstance(self.run, Commands)
        if timed_build:
            lines[1] = ('ARG DP_OCI_END\nRUN /bin/sh -ec ' + shlex.quote(DEVELOPMENT_TIMED_EXEC) +
                        ' development-build "$DP_OCI_END" 550 /bin/sh -ec ' + package_script)
        else:
            lines[1] = ('RUN /bin/sh -ec ' + shlex.quote(candidate.OCI_TIMEOUT) +
                        ' maintenance-build 540s /bin/sh -ec ' + package_script)
        if self.rpm_cache:
            # `$0` carries the authenticated cache digest into Buildah's RUN key.
            lines[1] += ' rpm-cache-' + self.rpm_cache[1]
        recipe = '\n'.join(lines) + '\n'
        for name, data in {**files, 'inputs.json': input_bytes, 'Containerfile': recipe.encode()}.items():
            # Binary-safe atomic creation in a protected new build directory.
            destination = self.path(build) / name
            if destination.exists():
                if destination.is_symlink() or destination.read_bytes() != data or stat.S_IMODE(destination.stat().st_mode) != 0o444:
                    raise Blocked('staged adapter build bytes conflict')
                continue
            descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o444)
            with os.fdopen(descriptor, 'wb') as output:
                os.fchmod(output.fileno(), 0o444)
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
        if sha(files['codex'])!=manifest['codex']['sha256']:
            raise Blocked('full candidate Codex input identity mismatch')
        binding={'schema':1,'kind':'full-adapter-candidate','source_sha':revision,'context_sha256':expected,
            'standards_sha':candidate.STANDARDS,'base_image':FEDORA,'codex_sha256':sha(files['codex']),
            'distrobox_sha':DBX_SHA,'init_sha256':sha(files['distrobox-init']),'runtime_sha256':sha(runtime),
            'inputs_sha256':input_digest,'recipe_sha256':sha(recipe.encode()),
            'platform':{'os':'linux','architecture':'amd64'},'distrobox_assembled':False,'runtime_validated':False}
        if toolset_sha is not None:
            binding['codex_toolset_sha256'] = toolset_sha
        if self.rpm_cache:
            binding['rpm_cache_manifest_sha256'] = self.rpm_cache[1]
        location=self.target+'/candidate-image.json'
        path=self.path(location);exists=path.exists() or path.is_symlink();prior=None
        if exists:
            self.protected(path)
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,'rb') as stream:
                info=os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or stat.S_IMODE(info.st_mode)!=0o600 or info.st_size>16384:raise Blocked('unsafe full candidate completion record')
                prior=json.loads(stream.read(16385),object_pairs_hook=fedora_oci.unique)
            if type(prior) is not dict:raise Blocked('invalid full candidate completion record')
        if prior is not None:
            if type(prior) is not dict or type(prior.get('schema')) is not int or prior.get('distrobox_assembled') is not False or prior.get('runtime_validated') is not False or set(prior)!=set(binding)|{'image_id','fedora_base'} or any(prior[k]!=v for k,v in binding.items()):
                raise Blocked('full candidate completion identity/schema conflict')
            if type(prior['image_id']) is not str or not re.fullmatch('[0-9a-f]{64}',prior['image_id']):raise Blocked('invalid full candidate image ID')
            base=image_id(prior['image_id']);imported=prior['fedora_base']
        else:
            first_error=None
            def image_call(*args,**kwargs):
                nonlocal first_error
                try:return self.execute(*args,**kwargs)
                except BaseException as error:
                    if first_error is None:first_error=error
                    raise
            work = self.artifact_root + '/' + expected + '/image-work'
            self.directory(work, mode=0o755)
            try:
                reserve = 8 * 1024 ** 3 + (fedora_rpm_cache.WORK_PEAK if self.rpm_cache else 0)
                with fedora_oci.image_workspaces(self.path(work), uid=int(self.uid), reconcile=self.reconcile_rpm_executor,
                                                  reserve=reserve) as (copy_tmp, verification_root):
                    try:
                        canonical_cache = self._unpack_assembly_rpm_cache(verification_root, expected, cache_verifier) if self.rpm_cache else None
                        self.image_stage('signed-import',revision,expected)
                        with fedora_oci.verified(context, temporary_parent=verification_root, leased=True) as (plain, proof):
                            imported = fedora_oci.import_image(lambda *args, **kw: image_call('/usr/bin/env','TMPDIR='+str(copy_tmp),self.wrapper,*args,**kw), plain, uid=int(self.uid))
                        self.image_stage('build',revision,expected)
                        network = '--network=slirp4netns:allow_host_loopback=false'
                        mounts = ()
                        if canonical_cache is not None:
                            staging = verification_root / 'rpm-build'
                            staging.mkdir(mode=0o755)
                            staging.chmod(0o755)
                            mounts = fedora_rpm_cache.build_mounts(staging, canonical_cache, int(self.uid), int(self.gid))
                            network = '--network=none'
                        end = self.development_oci_end()
                        build_args = ('--pid=private', '--build-arg=DP_OCI_END=' + str(end)) if end is not None else ()
                        base = image_id(image_call('/usr/bin/env','TMPDIR='+str(copy_tmp),self.wrapper,'build', '--quiet', network, '--pull=never', '--http-proxy=false', *mounts, *build_args, '--file', str(self.path(build) / 'Containerfile'), str(self.path(build)), timeout=600))
                    except BaseException as error:
                        if first_error is None:first_error=error
                        raise
            except BaseException:
                try:self.record('image-failure',{'stage':'candidate-image','cleanup':'uncertain; exact ownership retained','job_admission':False})
                except Exception:pass  # A diagnostic write cannot replace the first image failure.
                if first_error is not None:raise first_error from None
                raise
            self.record('fedora-base', imported)
        try:fedora_oci.validate_import_proof(imported)
        except (ValueError,TypeError,KeyError):raise Blocked('stored signed import/saveback proof rejected') from None
        self.image_stage('immutable-inspect',revision,expected)
        rows=json.loads(self.engine('image','inspect',base))
        if type(rows) is not list or len(rows)!=1 or type(rows[0]) is not dict or type(rows[0].get('Id')) is not str:raise Blocked('malformed full candidate immutable inspection')
        config=rows[0].get('Config',{})
        if type(config) is not dict:raise Blocked('malformed full candidate labels')
        labels=rows[0].get('Labels') or config.get('Labels',{})
        if type(labels) is not dict:raise Blocked('malformed full candidate labels')
        wanted={'dev-pair.context':expected,'dev-pair.distrobox':DBX_SHA,'org.opencontainers.image.revision':revision,
            'dev-pair.role':self.role,'dev-pair.standards':candidate.STANDARDS,'dev-pair.codex.version':self.codex_version,
            'dev-pair.inputs':binding['inputs_sha256'],'dev-pair.runtime':binding['runtime_sha256'],'dev-pair.init':binding['init_sha256'],'dev-pair.codex.sha256':binding['codex_sha256']}
        if labels.get('dev-pair.codex.toolset') != toolset_sha:
            raise Blocked('full candidate immutable toolset differs')
        if self.rpm_cache:
            wanted['dev-pair.rpm-cache'] = self.rpm_cache[1]
        if (type(rows) is not list or len(rows)!=1 or image_id(rows[0]['Id'])!=base or rows[0].get('Architecture')!='amd64' or
            rows[0].get('Os')!='linux' or any(labels.get(k)!=v for k,v in wanted.items())):
            raise Blocked('full candidate immutable image/platform/labels mismatch')
        complete={**binding,'image_id':base,'fedora_base':imported}
        self.image_stage('completion-record',revision,expected)
        if prior is None:self.record('candidate-image',complete)
        if self.role == 'maintenance':
            existing=json.loads(self.text(STATE+'/gptbox-image.json','null'),object_pairs_hook=fedora_oci.unique)
            if type(existing) is dict and existing.get('kind')=='full-adapter-candidate' and existing!=complete:raise Blocked('prepared full candidate record conflict')
            if fresh:self._publish_prepared(complete,revision,expected)
        return base,imported,inputs


    def _validate_host_ready(self,ready,revision,expected):
        path=self.protected(self.path(STATE+'/host-ready.json'))
        actual=json.loads(path.read_text(),object_pairs_hook=fedora_oci.unique)
        wanted={'schema':1,'kind':'host-prerequisites','source_sha':revision,'context_sha256':expected,
            'standards_sha':candidate.STANDARDS,'bootstrap_sha256':sha(Path(__file__).with_name('bootstrap.py').read_bytes()),
            'desired_sha256':sha(self.text(STATE+'/desired.json').encode()),'packages_sha256':sha(self.text(STATE+'/packages.txt').encode())}
        if actual!=wanted or ready!=wanted:raise Blocked('fresh host prerequisite identity mismatch')
        return actual

    def _publish_prepared(self,complete,revision,expected):
        ready=json.loads(self.text(STATE+'/host-ready.json'),object_pairs_hook=fedora_oci.unique)
        self._validate_host_ready(ready,revision,expected)
        path=STATE+'/gptbox-image.json';old=self.text(path)
        if old and json.loads(old,object_pairs_hook=fedora_oci.unique)!=complete:
            raise Blocked('prepared record conflict; no silent minimal/full migration')
        self.atomic(path,json.dumps(complete,sort_keys=True)+'\n',expected=old or None)
        self.image_stage('storage',revision,expected)
        self.observe_storage('prepared-image',revision,expected,complete['image_id'])
        desired=self.text(STATE+'/desired.json')
        old_marker=self.text(STATE+'/prepared')
        if old_marker and old_marker!=desired:raise Blocked('prepared marker identity conflict')
        self.image_stage('prepared-marker',revision,expected)
        self.atomic(STATE+'/prepared',desired,expected=old_marker or None)
        self.event('prepare','complete')

    def preparation(self):
        return Bootstrap(self.root, Commands())

    def prepare_maintenance_host(self, context, expected, upstream, revision, sources, password_file=None,
                                 apply=False, retry=False, console_receipt=None, provider_ssh=False):
        self.maintenance_admission_stage = 'bootstrap-access'
        validate_access = getattr(self, 'validate_bootstrap_access', None)
        if validate_access is not None:
            sources = validate_access(sources or [], console_receipt)
        elif console_receipt is None:
            sources = validate_sources(sources or [])
        else:
            raise Blocked('verified provider-console bootstrap support is unavailable')
        self.maintenance_admission_stage = 'provider-ssh'
        if provider_ssh and (not sources or not getattr(self, 'observed_ssh_peer', lambda: None)()):
            raise Blocked('SSH-backed hPanel setup requires an observed SSH peer and scoped CIDRs')
        target = {'source_sha': revision, 'context_sha256': expected, 'standards_sha': candidate.STANDARDS,
                  'distrobox_sha': DBX_SHA, 'bootstrap_sources': sources, 'verified_console': console_receipt is not None,
                  'provider_ssh': provider_ssh}
        if getattr(self, 'attended_access', False):
            target['attended_console'] = True
        self.maintenance_admission_stage = 'execution-phase'
        with self.run.phase(PREPARE_EXECUTION + 120, 'dev-pair-maintenance-host', native=False):
            self.maintenance_admission_stage = 'host-preflight'
            self.preflight()
            self.maintenance_admission_stage = 'context-content'
            self.context_inputs(context, expected, revision)
            self.maintenance_admission_stage = 'protected-source'
            self.protect_host_sources(upstream, revision)
            self.protected(Path(__file__).with_name('devbox.py'))
            self.maintenance_admission_stage = 'source-verification'
            self.source_stage = None
            available = self.path('/usr/bin/git').exists()
            if available:
                self.inputs(context, expected, upstream, revision)
            if not apply:
                return {**target, 'preview': 'prepare-maintenance-host', 'changes': False, 'job_admission': False,
                        'source_verification': 'complete' if available else 'pending signed Git prerequisite'}
            self.maintenance_admission_stage = 'managed-storage'
            self.maintenance_storage_stage = None
            self.maintenance_storage()
            self.maintenance_admission_stage = 'bootstrap-lock'
            with self.lock():
                self.maintenance_admission_stage = None
                self._reject_development_host_intent()
                return self._prepare_maintenance_host_locked(
                    target, context, upstream, password_file, retry, console_receipt, source_verified=available)

    def _prepare_maintenance_host_locked(self, target, context, upstream, password_file, retry, console_receipt, *,
                                         source_verified):
        revision, expected = target['source_sha'], target['context_sha256']
        self.target = ROOT + '/' + expected
        raw = None
        record = {'schema': 1, 'target': target, 'phase': 'preparing', 'phase_prefixes': [], 'native_units': []}
        if os.path.lexists(self.path(MAINTENANCE_HOST_INTENT)):
            data, prior = self.read_config_record(MAINTENANCE_HOST_INTENT)
            phases, units = prior.get('phase_prefixes'), prior.get('native_units')
            # The former prefix was rejected before Commands could register any
            # native unit. Preserve its attempt, but grant no cleanup authority.
            phase_name = rf'(?:{PREPARE_NATIVE}|dev-pair-maint-host)-[0-9a-f]{{8}}'
            if (set(prior) != set(record) or type(prior['schema']) is not int or prior['schema'] != 1
                    or prior['target'] != target or prior['phase'] not in ('preparing', 'complete')
                    or type(phases) is not list or not 1 <= len(phases) <= 2
                    or any(type(prefix) is not str or not re.fullmatch(phase_name, prefix) for prefix in phases)
                    or len(set(phases)) != len(phases) or type(units) is not list or len(units) > 512
                    or any(type(unit) is not str or unit.rsplit('-', 1)[0] not in phases
                           or not re.fullmatch(PREPARE_NATIVE + r'-[0-9a-f]{8}-[0-9a-f]{8}', unit) for unit in units)
                    or len(set(units)) != len(units)):
                raise Blocked('protected maintenance host preparation target or native ownership differs')
            if prior['phase'] == 'preparing' and (not retry or len(phases) == 2):
                raise Blocked('partial maintenance host preparation requires its bounded exact-target retry')
            raw, record = data.decode(), prior
        preparation = self.preparation()
        if target.get('attended_console'):
            preparation.attended_access = True
        reuse = record['phase'] == 'complete' or (raw is None and os.path.lexists(self.path(STATE + '/prepared')))
        if reuse or os.path.lexists(self.path(STATE + '/desired.json')):
            desired = self.protected_bytes(self.path(STATE + '/desired.json'), 16384, 0o600)
            if desired != preparation._host_desired('core', target['bootstrap_sources'], expected).encode():
                raise Blocked('maintenance host request conflicts with protected existing bootstrap intent')
            if reuse:
                if not source_verified or not self.path('/usr/bin/git').exists():
                    raise Blocked('completed maintenance host lacks its verified Git prerequisite')
                ready = self.maintenance_host_readiness(expected)
                if ready['desired_sha256'] != sha(desired):
                    raise Blocked('maintenance host desired state changed during readiness verification')
                self._validate_host_ready(ready, revision, expected)
                return {**target, 'kind': 'maintenance-host-prerequisites', 'reused': True, 'job_admission': False}
        for unit in record['native_units']:
            preparation.run.reconcile_native(('--unit=' + unit, '--description=dev-pair-owned-' + unit), {})
        password = operator_password(password_file) if password_file else None
        if password is None and not self.path(STATE + '/operator-password-set').exists():
            raise Blocked('first maintenance host preparation requires a protected core password file')

        def save():
            nonlocal raw
            updated = image_inputs_bytes(record).decode()
            self.atomic(MAINTENANCE_HOST_INTENT, updated, expected=raw)
            raw = updated

        def prove_source():
            _, self.scripts = self.inputs(context, expected, upstream, revision)

        staging_failure = None
        def capture_mask_staging_failure(unit, failure):
            nonlocal staging_failure
            if not record['native_units'] or unit != record['native_units'][-1]:
                return
            attempt = record['phase_prefixes'][-1]
            if unit.rsplit('-', 1)[0] != attempt:
                return
            fields = ('point', 'category', 'launcher_handle_observed', 'status_sampled_before_interrupt',
                      'launcher_status_before_interrupt', 'decoder', 'cache_comparison')
            staging_failure = {'schema': 1, 'source_sha': revision, 'context_sha256': expected,
                               'attempt': attempt, 'unit': unit,
                               'failure': {key: failure[key] for key in fields}}

        @contextlib.contextmanager
        def observe_mask_staging():
            previous = getattr(preparation.run, 'mask_staging_diagnostic', None)
            preparation.run.mask_staging_diagnostic = capture_mask_staging_failure
            try:
                yield
            except Blocked:
                if staging_failure is not None:
                    # Persist after the native execution phase and keep its primary failure.
                    with contextlib.suppress(Exception):
                        path = self.path(MAINTENANCE_HOST_DIAGNOSTIC)
                        prior = self.protected_bytes(path, 2048, 0o600).decode() if os.path.lexists(path) else None
                        self.atomic(MAINTENANCE_HOST_DIAGNOSTIC, image_inputs_bytes(staging_failure).decode(), expected=prior)
                raise
            finally:
                preparation.run.mask_staging_diagnostic = previous

        with observe_mask_staging(), preparation.run.phase(PREPARE_EXECUTION, PREPARE_NATIVE):
            prefix = preparation.run.native_prefix
            if not re.fullmatch(PREPARE_NATIVE + r'-[0-9a-f]{8}', prefix or '') or prefix in record['phase_prefixes']:
                raise Blocked('maintenance host native phase identity collision')
            record['phase_prefixes'].append(prefix)
            save()

            def register(unit):
                if (not re.fullmatch(re.escape(prefix) + r'-[0-9a-f]{8}', unit)
                        or unit in record['native_units'] or len(record['native_units']) >= 512):
                    raise Blocked('maintenance host native ownership limit or conflict')
                record['native_units'].append(unit)
                save()

            preparation.run.native_register = register
            arguments = {'password': password, 'source_check': prove_source}
            if console_receipt is not None:
                arguments['console_receipt'] = console_receipt
            try:
                ready = preparation._host_prerequisites('core', github_keys(), target['bootstrap_sources'],
                                                        context, expected, **arguments)
            finally:
                preparation.run.native_register = None
        self._validate_host_ready(ready, revision, expected)
        self.directory(self.target, mode=0o755)
        self.setup_executor()
        self.maintenance_gateway(expected, self.verify_builder())
        desired = self.protected_bytes(self.path(STATE + '/desired.json'), 16384, 0o600)
        self.atomic(STATE + '/prepared', desired.decode())
        record['phase'] = 'complete'
        save()
        self.event('prepare-maintenance-host', 'complete')
        return {**target, 'kind': 'maintenance-host-prerequisites', 'reused': False, 'job_admission': False}

    def maintenance_host_readiness(self, context, *, prepared_assembly=False):
        raw, desired = self.read_config_record(STATE + '/desired.json')
        prepared = self.protected_bytes(self.path(STATE + '/prepared'), 65536, 0o600)
        packages = self.protected_bytes(self.path(STATE + '/packages.txt'), 16384, 0o600)
        _, ready = self.read_config_record(STATE + '/host-ready.json')
        fields = {'schema', 'source_baseline', 'standards_sha', 'bootstrap_sha256', 'gptbox_context_sha256',
                  'operator', 'keys_source', 'bootstrap_sources'}
        sources = desired.get('bootstrap_sources')
        if sources == [] and desired.get('bootstrap_transport') in (ACCESS_MODE, ATTENDED_ACCESS):
            fields.add('bootstrap_transport')
        elif type(sources) is not list or validate_sources(sources) != sources:
            raise Blocked('protected maintenance host ingress identity differs')
        if (set(desired) != fields or type(desired.get('schema')) is not int or desired['schema'] != 1
                or desired['source_baseline'] != SOURCE_BASELINE or desired['keys_source'] != KEYS_URL):
            raise Blocked('protected maintenance host configuration shape differs')
        raw_digest(ready.get('source_sha'), 40)
        base_context = raw_digest(desired.get('gptbox_context_sha256'))
        expected = {'schema': 1, 'kind': 'host-prerequisites', 'source_sha': ready['source_sha'],
                    'context_sha256': base_context, 'standards_sha': candidate.STANDARDS,
                    'bootstrap_sha256': raw_digest(desired.get('bootstrap_sha256')),
                    'desired_sha256': sha(raw), 'packages_sha256': sha(packages)}
        if (raw != prepared or ready != expected or type(ready['schema']) is not int
                or desired.get('standards_sha') != candidate.STANDARDS or desired.get('operator') != 'core'
                or self.run('/usr/bin/rpm', '-q', *PACKAGES, 'tailscale', timeout=15).encode() != packages):
            raise Blocked('live maintenance host differs from its protected host preparation')
        account = self.verify_builder()
        self.maintenance_gateway(context, account)
        device = self.maintenance_storage(prepared_assembly=True) if prepared_assembly else self.maintenance_storage()
        graph = self.path(MAINTENANCE_STORE)
        node = graph.lstat()
        if (graph.resolve(strict=True) != graph or not stat.S_ISDIR(node.st_mode)
                or (node.st_uid, node.st_gid, stat.S_IMODE(node.st_mode)) != (account.uid, account.gid, 0o700)
                or f'{os.major(node.st_dev)}:{os.minor(node.st_dev)}' != device):
            raise Blocked('maintenance image store is outside the bounded host allocation')
        return ready

    def maintenance_storage(self, *, prepared_assembly=False):
        from devbox import db as devbox_controller, managed_storage

        host_admission = getattr(self, 'maintenance_admission_stage', None) == 'managed-storage'
        last_stage = None

        def observe(stage):
            nonlocal last_stage
            last_stage = stage
            if host_admission:
                self.maintenance_storage_stage = stage

        if host_admission:
            observe('mountinfo')
        with self.path('/proc/self/mountinfo').open('rb') as stream:
            raw = stream.read(1024 * 1024 + 1)
        if not 0 < len(raw) <= 1024 * 1024:
            raise Blocked('maintenance managed storage mount inventory is unbounded')
        try:
            report_stage = observe if host_admission or prepared_assembly else None
            return managed_storage(raw.decode(), report_stage=report_stage)['device']
        except devbox_controller.Blocked as error:
            if not prepared_assembly:
                raise
            raise MaintenanceStorageRefusal(error, last_stage) from None

    def initialize(self, context, expected, upstream, revision, sources, password_file=None, apply=False, retry=False,
                   console_receipt=None):
        # The outer ceiling includes admission/fetch and a finite cleanup reserve.
        # Read-only admission uses no native unit; ordinary effects have their
        # own registered native cgroups and tighter phase ceilings below.
        with self.run.phase(INITIALIZE_EXECUTION, 'dev-pair-initialize', native=False):
            return self._initialize(context, expected, upstream, revision, sources, password_file, apply, retry,
                                    console_receipt=console_receipt)

    def _initialize(self, context, expected, upstream, revision, sources, password_file=None, apply=False, retry=False,
                    console_receipt=None):
        self.preflight()
        sources = self.validate_bootstrap_access(sources, console_receipt)
        if self.ci_tooling_request is None:
            _, _, manifest = self.check_gptbox_inputs(context, expected)
        else:
            manifest = self.context_inputs(context, expected, revision)
        if manifest['source_sha'] != revision or not re.fullmatch(r'[0-9a-f]{40}', revision or ''):
            raise Blocked('initialize context/source target mismatch')
        # Python-only protection/content admission precedes even the narrow Git
        # prerequisite. Full Git identity verification follows before normal effects.
        self.protected(upstream)
        for name in ('distrobox-init', 'distrobox-enter'):
            self.protected(Path(upstream) / name)
        for name in ADAPTER_SOURCE_FILES:
            self.protected(Path(__file__).with_name(name))
        self.protected(Path(fedora_oci._public_inputs().__file__))
        if self.path('/usr/bin/git').exists():
            self.inputs(context, expected, upstream, revision)
        password = operator_password(password_file) if password_file else None
        if password is None and not self.path(STATE + '/operator-password-set').exists():
            raise Blocked('first initialization requires a securely supplied core password file')
        if not apply:
            return {'preview': 'initialize', 'changes': False, 'source_sha': revision,
                    'context_sha256': expected, 'distrobox_sha': DBX_SHA, 'job_admission': False,
                    'source_verification': 'complete' if self.path('/usr/bin/git').exists() else 'pending signed Git prerequisite'}
        target = {'source_sha': revision, 'context_sha256': expected, 'distrobox_sha': DBX_SHA,
                  'bootstrap_sources': sources}
        if self.rpm_cache:
            target['rpm_cache_manifest_sha256'] = self.rpm_cache[1]
        if console_receipt:
            target['bootstrap_transport'] = ATTENDED_ACCESS if self.attended_access else ACCESS_MODE
        path = STATE + '/initialize.json'
        # The journey lock and existing global bootstrap lock span the private
        # host handoff and image/assembly; public entry points take that lock separately.
        with self.lock('initialize.lock'), self.lock():
            self._reject_development_host_intent()
            prior = json.loads(self.text(path, '{}'))
            if prior and (type(prior.get('schema',1)) is not int or prior.get('schema',1) not in (1,2)):raise Blocked('unsupported initializer state schema')
            if prior and (prior.get('phase') not in ('prepare','maintenance-gptbox','complete') or any(prior.get(k) not in ('pending','blocked','complete') for k in ('prepare','maintenance_gptbox'))):raise Blocked('invalid initializer phase record')
            if prior and prior.get('target') != target:
                raise Blocked('initialize target differs from protected prior intent')
            if prior and prior.get('phase') != 'complete' and not retry:
                raise Blocked('partial initialize requires explicit exact-target --retry')
            if prior and retry:
                # Reconcile the exact durable root-unit names before any retry
                # effects; descriptions prevent stopping an unrelated unit.
                for unit in prior.get('native_units', []):
                    if not re.fullmatch(r'dev-pair-initialize-(?:prepare|adapter|cleanup)-[0-9a-f]{8}-[0-9a-f]{8}', unit):
                        raise Blocked('invalid protected initializer unit identity')
                    self.run.reconcile_native(('--unit=' + unit, '--description=dev-pair-owned-' + unit),
                                              {'PATH': '/usr/bin:/usr/sbin', 'LANG': 'C', 'LC_ALL': 'C'})
            record = {'schema':2,'host_prerequisites':'pending','candidate_image':'pending','adapter_commenced':False,'native_units': prior.get('native_units', []), 'target': target, 'phase': 'prepare', 'prepare': 'pending', 'maintenance_gptbox': 'pending',
                      'job_admission': False, 'limits_seconds': {
                          'execution': INITIALIZE_EXECUTION, 'prepare': PREPARE_EXECUTION, 'adapter': ADAPTER_EXECUTION,
                          'image': IMAGE_EXECUTION, 'cleanup': CLEANUP_EXECUTION, 'command_cleanup_grace': COMMAND_CLEANUP_GRACE,
                          'assembly_native': ASSEMBLY_LIFETIME, 'runtime_native': RUNTIME_LIFETIME}}
            def save():
                self.atomic(path, json.dumps(record, sort_keys=True) + '\n', expected=self.text(path) or None)
            cost=None
            def diagnostic(entry,phase='prepare'):
                entry={**entry,'diagnostic_identity':{'source_sha':revision,'context_sha256':expected,'phase':phase}}
                if cost is not None and phase=='prepare':cost.command(entry)
                location = STATE + '/prepare-diagnostics.json' if phase=='prepare' else self.target+'/diagnostics.json'
                history = json.loads(self.text(location, '{"recent":[],"failures":[]}'))
                history['recent'] = (history['recent'] + [entry])[-4:]
                if entry.get('accepted_exit') is not True:
                    history['failures'] = (history['failures'] + [entry])[-4:]
                if 'sudo_package' in entry:
                    history['sudo_package'] = entry['sudo_package']
                if entry.get('operation_id') in ('maintenance-sudo-denial', 'development-sudo-denial') and 'sudo_denial' in entry:
                    history.setdefault('sudo_denials', {})[entry['operation_id']] = entry['sudo_denial']
                self.atomic(location, json.dumps(history, sort_keys=True) + '\n', expected=self.text(location) or None)
            save()
            def register(unit):
                if unit not in record['native_units']:
                    if len(record['native_units']) >= 512:
                        raise Blocked('initializer native unit evidence budget exhausted')
                    record['native_units'].append(unit)
                    save()
            preparation = self.preparation()
            preparation.run.native_register = register
            self.run.native_register = register
            preparation.run.diagnostic = diagnostic
            def source_check():
                previous = self.run.metadata_diagnostic
                def source_diagnostic(metadata):
                    status = metadata['status']
                    diagnostic({'operation': 'withheld', 'operation_id': 'source-git-read',
                                'step': 'adapter-source-and-upstream', 'status': status,
                                'accepted_exit': metadata['accepted_exit'], 'outcome': metadata['outcome'],
                                **{key:metadata[key] for key in ('elapsed_seconds','launcher_handle_observed','native_failure') if key in metadata}},phase='maintenance-gptbox' if record['host_prerequisites']=='complete' else 'prepare')
                try:
                    self.run.metadata_diagnostic = source_diagnostic
                    self.source_stage = 'input-content'
                    observed_inputs=self.inputs(context, expected, upstream, revision)
                    record['source_verification'] = {'stage': 'all-inputs', 'outcome': 'complete'}
                    return observed_inputs
                except BaseException:
                    record['source_verification'] = {'stage': getattr(self, 'source_stage', 'unavailable'), 'outcome': 'blocked-or-interrupted'}
                    raise
                finally:
                    self.run.metadata_diagnostic = previous
                    save()
            prepare_started = time.monotonic()
            record['prepare_cost_attempt']=os.urandom(16).hex()
            record['prepare_budget_scope']='host-prerequisites'
            cost=PrepareCost(revision,expected,record['prepare_cost_attempt'],prepare_started,phase='host-prerequisites')
            preparation.prepare_cost=cost
            adapter_started = None
            def snapshot_prepare_observations():
                cost.finish(record['host_prerequisites']=='complete')
                witness = getattr(preparation.run,'phase_budget_witness',None)
                record['prepare_budget_witness'] = dict(witness) if type(witness) is dict else None
                record['prepare_cost']=cost.snapshot(witness)
                record['role_directory_batches'] = {key:dict(value) for key,value in
                    getattr(preparation,'role_directory_batches',{}).items()}
            try:
                with preparation.run.phase(PREPARE_EXECUTION, PREPARE_NATIVE):
                    keys = github_keys()
                    # The shared preparation/adapter context unit has a fixed
                    # owner description. Retry reconciles it before prepare.
                    if prior and retry:
                        unit = 'dev-pair-gptbox-' + expected + '.service'
                        preparation.run.reconcile_native(('--unit=' + unit, '--description=dev-pair-owned-' + unit, '--uid=dp-maint'),
                                                         {'PATH': '/usr/bin:/usr/sbin', 'LANG': 'C', 'LC_ALL': 'C'})
                    access = {'console_receipt': console_receipt} if console_receipt else {}
                    ready=preparation._host_prerequisites('core',keys,sources,context,expected,password=password,source_check=source_check,**access)
                    cost.mark('finalization')
                cost.finish(True)
                snapshot_prepare_observations()
                record.update(phase='maintenance-gptbox',host_prerequisites='complete',
                              host_prepare_elapsed_seconds=round(time.monotonic() - prepare_started, 3))
                self.target = ROOT + '/' + expected
                save()
                adapter_started = time.monotonic()
                with self.run.phase(ADAPTER_EXECUTION, 'dev-pair-initialize-adapter'):
                    self._validate_host_ready(ready,revision,expected)
                    self.directory(self.target,mode=0o755)
                    manifest,self.scripts=source_check()
                    self.failure_diagnostic_identity={'source_sha':revision,'context_sha256':expected,'phase':'maintenance-gptbox'}
                    record.update(adapter_commenced=True,candidate_image='pending');save()
                    def prepared():
                        record.update(prepare='complete',candidate_image='complete',prepare_elapsed_seconds=round(time.monotonic()-prepare_started,3));save()
                    result=self._assemble_locked(context,expected,upstream,revision,manifest,retry=retry,fresh=True,on_prepared=prepared)
                record.update(phase='complete', maintenance_gptbox='complete', result=result,
                              adapter_elapsed_seconds=round(time.monotonic() - adapter_started, 3))
                save()
                return record
            except BaseException as error:
                snapshot_prepare_observations()
                # Preserve successful prerequisite phase independently. Native
                # per-command and OCI lifetimes remain finite after interruption.
                if record['prepare'] != 'complete':
                    record['prepare'] = 'blocked'
                    record['prepare_elapsed_seconds'] = round(time.monotonic() - prepare_started, 3)
                    if record['adapter_commenced']:record['candidate_image']='blocked'
                    else:record['host_prerequisites']='blocked'
                else:
                    record['maintenance_gptbox'] = 'blocked'
                    record['adapter_elapsed_seconds'] = round(time.monotonic() - (adapter_started or time.monotonic()), 3)
                record['prepare_step'] = getattr(preparation, 'prepare_step', 'not-started')
                record['failure'] = 'blocked-or-interrupted; inspect protected diagnostics; explicit retry required'
                record['cleanup'] = 'not verified; root-only native stdin transport may remain until exact retry/reboot; native/OCI lifetimes remain finite'
                if isinstance(error, StaleBuilderMapping):
                    record['failure'] = 'stale-builder-namespace; reboot and retry the exact source and context'
                    record['cleanup'] = 'builder map probe finished; recorded resources retained'
                elif record['adapter_commenced']:
                    try:
                        with self.run.phase(CLEANUP_EXECUTION, 'dev-pair-initialize-cleanup'):
                            cleanup = json.loads(self.text(self.target + '/cleanup-only.json', '{"count":0}'))
                            if cleanup.get('count', 0) >= 2:
                                raise Blocked('shared adapter cleanup-only budget exhausted')
                            cleanup = {'count': cleanup['count'] + 1, 'phase': 'begin',
                                       'origin': 'initialize-failure', 'context_sha256': expected, 'source_sha': revision}
                            self.record('cleanup-only', cleanup)
                            self.setup_executor(retry=True)
                            self.recover_resources(expected)
                            self.recover_image_work(expected)
                            self.record('cleanup-only', {**cleanup, 'phase': 'complete'})
                        record['cleanup'] = 'exact owned executor/recorded resources reconciled'
                    except BaseException:
                        record['cleanup'] = 'blocked; exact resources retained; native lifetimes enforced'
                save()
                raise
            finally:
                self.run.native_register = None
                preparation.run.native_register = None


class DevelopmentGptbox(Gptbox):
    role = 'development'
    artifact_root = DEVELOPMENT_ARTIFACTS

    def prepare_development_host(self, context, expected, upstream, revision, sources, password_file=None,
                                 apply=False, retry=False):
        sources = validate_sources(sources)
        result = {'kind': DEVELOPMENT_HOST_READY_KIND, 'source_sha': revision,
                  'context_sha256': expected, 'job_admission': False}
        with contextlib.ExitStack() as locked:
            with self.run.phase(PREPARE_EXECUTION, PREPARE_NATIVE, native=False):
                self.preflight()
                self.context_inputs(context, expected, revision)
                self.protect_host_sources(upstream, revision)
                git_available = self.path('/usr/bin/git').exists()
                if not apply:
                    if git_available:
                        self.inputs(context, expected, upstream, revision)
                    return {**result, 'preview': 'prepare-development-host', 'changes': False,
                            'source_verification': 'complete' if git_available else 'pending signed Git prerequisite'}
                locked.enter_context(self.lock())
                preparation = self.preparation()
                with preparation.run.phase(PREPARE_EXECUTION, PREPARE_NATIVE):
                    ready = self._prepare_development_host(preparation, context, expected, upstream, revision,
                                                           sources, password_file, retry)
            if ready is not None:
                # No readiness can be consumed after a failed phase or expiry.
                self.atomic(STATE + '/host-ready.json', image_inputs_bytes(ready).decode())
        return {**result, 'host_prerequisites': 'complete', 'reused': ready is None}

    def _read_development_host_intent(self, target):
        raw = self.protected_bytes(self.path(DEVELOPMENT_HOST_INTENT), 65536, 0o600)
        record = json.loads(raw, object_pairs_hook=fedora_oci.unique)
        if (type(record) is not dict or set(record) != {'schema', 'target', 'phase_prefixes', 'native_units'}
                or type(record['schema']) is not int or record['schema'] != 1 or record['target'] != target):
            raise Blocked('development host target differs from protected prior intent')
        phases, units = record['phase_prefixes'], record['native_units']
        if (type(phases) is not list or not 1 <= len(phases) <= 2
                or any(type(prefix) is not str or not re.fullmatch(PREPARE_NATIVE + r'-[0-9a-f]{8}', prefix) for prefix in phases)
                or len(set(phases)) != len(phases) or type(units) is not list or len(units) > 512
                or any(type(unit) is not str or unit.rsplit('-', 1)[0] not in phases
                       or not re.fullmatch(PREPARE_NATIVE + r'-[0-9a-f]{8}-[0-9a-f]{8}', unit) for unit in units)
                or len(set(units)) != len(units)):
            raise Blocked('invalid protected development host native ownership record')
        return raw, record

    def _prepare_development_host(self, preparation, context, expected, upstream, revision, sources,
                                  password_file, retry):
        target = {'source_sha': revision, 'context_sha256': expected, 'distrobox_sha': DBX_SHA,
                  'bootstrap_sources': sources}
        intent = self.path(DEVELOPMENT_HOST_INTENT)
        members = {node.name for node in self.state.iterdir()}
        raw = None
        record = {'schema': 1, 'target': target, 'phase_prefixes': [], 'native_units': []}
        desired = preparation._host_desired('core', sources, expected).encode()
        if intent.name in members:
            content, record = self._read_development_host_intent(target)
            raw = content.decode()
            if members & {'initialize.json', 'prepared', 'gptbox-image.json', 'gptbox-adapter', 'node.json', 'enrollment-intent.json'}:
                raise Blocked('prior maintenance bootstrap state conflicts with development host intent')
            if 'desired.json' in members and self.protected_bytes(self.path(STATE + '/desired.json'), 16384, 0o600) != desired:
                raise Blocked('development host desired state differs from protected prior intent')
            if 'packages.txt' in members:
                self.protected_bytes(self.path(STATE + '/packages.txt'), 16384, 0o600)
            if 'host-ready.json' in members:
                self.inputs(context, expected, upstream, revision)
                self.verify_host_readiness(revision, expected)
                self.verify_builder()
                return None
            if not retry:
                raise Blocked('partial development host preparation requires explicit exact-target --retry')
        elif members - {'lock'}:
            raise Blocked('development host preparation requires a fresh bootstrap state')

        # Before the desired record, this operation could only have installed signed Git.
        if 'desired.json' not in members:
            if self.path('/usr/sbin/nft').exists():
                self._reject_unowned_bootstrap_table()
            if members & {'operator-password-set', 'packages.txt', 'identity-core.json', 'identity-dp-maint.json', 'identity-dp-dev.json'}:
                raise Blocked('unbound bootstrap state preserved')
            for name in ('/etc/dev-pair', '/etc/ssh/dev-pair-keys', '/etc/ssh/sshd_config.d/00-dev-pair-operator.conf',
                         '/etc/sudoers.d/dev-pair-operator', '/etc/systemd/resolved.conf.d/90-dev-pair-discovery.conf',
                         '/etc/cloud/cloud.cfg.d/99-dev-pair-hostname.cfg', '/etc/sysctl.d/90-dev-pair-mosh.conf',
                         '/etc/profile.d/90-dev-pair-core-tmux.sh', '/etc/yum.repos.d/dev-pair-tailscale.repo',
                         '/etc/systemd/system/dev-pair-bootstrap-guard.service',
                         '/etc/systemd/system/tailscaled.service.d/50-dev-pair-guard.conf',
                         '/var/lib/dev-pair/maintenance', '/var/lib/dev-pair/development'):
                path = self.path(name)
                if path.exists() or path.is_symlink():
                    raise Blocked('development host preparation refuses unbound managed host paths')
            for name in ('core', 'dp-maint', 'dp-dev'):
                home = self.path('/home/' + name)
                if (home.exists() or home.is_symlink()
                        or self.run('/usr/bin/getent', 'passwd', name, ok=(0, 2), timeout=10).strip()):
                    raise Blocked('development host preparation refuses preexisting bootstrap accounts')
        password = operator_password(password_file) if password_file else None
        if 'operator-password-set' in members:
            if self.protected_bytes(self.path(STATE + '/operator-password-set'), 4096, 0o600) != b'password configured; value remains external\n':
                raise Blocked('existing operator password marker conflicts with development host intent')
        elif password is None:
            raise Blocked('first development host preparation requires a protected core password file')

        for unit in record['native_units']:
            preparation.run.reconcile_native(('--unit=' + unit, '--description=dev-pair-owned-' + unit), {})
        if len(record['phase_prefixes']) >= 2:
            raise Blocked('development host preparation retry budget exhausted')
        source = self.inputs(context, expected, upstream, revision)[0] if self.path('/usr/bin/git').exists() else None

        def save():
            nonlocal raw
            data = image_inputs_bytes(record).decode()
            self.atomic(DEVELOPMENT_HOST_INTENT, data, expected=raw)
            raw = data

        prefix = preparation.run.native_prefix
        if not re.fullmatch(PREPARE_NATIVE + r'-[0-9a-f]{8}', prefix or '') or prefix in record['phase_prefixes']:
            raise Blocked('development host native phase identity collision')
        record['phase_prefixes'].append(prefix)
        save()

        def register(unit):
            if (not re.fullmatch(re.escape(prefix) + r'-[0-9a-f]{8}', unit)
                    or unit in record['native_units'] or len(record['native_units']) >= 512):
                raise Blocked('development host native unit ownership limit or conflict')
            record['native_units'].append(unit)
            save()

        def prove_source():
            return source if source is not None else self.inputs(context, expected, upstream, revision)[0]

        preparation.run.native_register = register
        try:
            ready = preparation._host_prerequisites('core', github_keys, sources, context, expected,
                                                    password=password, source_check=prove_source, development_host=True)
            return {**ready, 'kind': DEVELOPMENT_HOST_READY_KIND, 'intent_sha256': sha(raw.encode())}
        finally:
            preparation.run.native_register = None

    def source(self, revision):
        super().source(revision)
        self.load_archive_verifier(revision)

    def verify_host_readiness(self, revision=None, expected=None):
        desired_raw = self.protected_bytes(self.path(STATE + '/desired.json'), 16384, 0o600)
        desired = json.loads(desired_raw, object_pairs_hook=fedora_oci.unique)
        fields = {'schema', 'standards_sha', 'source_baseline', 'bootstrap_sha256',
                  'gptbox_context_sha256', 'operator', 'keys_source', 'bootstrap_sources'}
        console = (type(desired) is dict and desired.get('bootstrap_transport') in (ACCESS_MODE, ATTENDED_ACCESS)
                   and desired.get('bootstrap_sources') == [])
        if console:
            fields.add('bootstrap_transport')
        if (type(desired) is not dict or set(desired) != fields or type(desired['schema']) is not int
                or desired['schema'] != 1 or desired['standards_sha'] != candidate.STANDARDS
                or desired['source_baseline'] != SOURCE_BASELINE or desired['operator'] != 'core'
                or desired['keys_source'] != KEYS_URL or type(desired['bootstrap_sources']) is not list
                or (not console and validate_sources(desired['bootstrap_sources']) != desired['bootstrap_sources'])
                or any(type(desired[key]) is not str or not re.fullmatch('[0-9a-f]{64}', desired[key])
                       for key in ('bootstrap_sha256', 'gptbox_context_sha256'))):
            raise Blocked('existing authorized host desired state is invalid')
        packages = self.protected_bytes(self.path(STATE + '/packages.txt'), 16384, 0o600)
        ready = self.path(STATE + '/host-ready.json')
        intent = self.path(DEVELOPMENT_HOST_INTENT)
        has_intent = intent.exists() or intent.is_symlink()
        if ready.exists() or ready.is_symlink():
            record = json.loads(self.protected_bytes(ready, 16384, 0o600), object_pairs_hook=fedora_oci.unique)
            if (type(record) is not dict or type(record.get('schema')) is not int
                    or type(record.get('source_sha')) is not str or not re.fullmatch('[0-9a-f]{40}', record['source_sha'])):
                raise Blocked('protected host prerequisite record does not match existing host evidence')
            pins = {'schema': 1, 'kind': 'host-prerequisites', 'source_sha': record['source_sha'],
                    'context_sha256': desired['gptbox_context_sha256'], 'standards_sha': candidate.STANDARDS,
                    'bootstrap_sha256': desired['bootstrap_sha256'], 'desired_sha256': sha(desired_raw),
                    'packages_sha256': sha(packages)}
            if record.get('kind') == DEVELOPMENT_HOST_READY_KIND:
                if console:
                    raise Blocked('standalone development host requires its scoped SSH preparation')
                if (pins['source_sha'], pins['context_sha256']) != (revision, expected):
                    raise Blocked('build target differs from the prepared development host')
                target = {'source_sha': revision, 'context_sha256': expected, 'distrobox_sha': DBX_SHA,
                          'bootstrap_sources': desired['bootstrap_sources']}
                intent_raw, _ = self._read_development_host_intent(target)
                pins.update(kind=DEVELOPMENT_HOST_READY_KIND, intent_sha256=sha(intent_raw))
            elif has_intent:
                raise Blocked('development host intent requires its own readiness record')
            if record != pins:
                raise Blocked('protected host prerequisite record does not match existing host evidence')
        elif has_intent:
            raise Blocked('development host preparation has not published readiness')
        elif self.protected_bytes(self.path(STATE + '/prepared'), 16384, 0o600) != desired_raw:
            raise Blocked('protected prepared marker does not match authorized host desired state')
        if self.run('/usr/bin/rpm', '-q', *PACKAGES, 'tailscale', timeout=15).encode() != packages:
            raise Blocked('live host package inventory differs from protected readiness evidence')

    def assemble(self, context, expected, upstream, revision, apply=False, retry=False):
        def phase(seconds):
            if isinstance(self.run, Commands):
                return self.run.phase(seconds, 'dev-pair-development-image', native=False)
            return contextlib.nullcontext()

        with phase(120):
            self.preflight()
            manifest, self.scripts = self.inputs(context, expected, upstream, revision)
        if not apply:
            return {'preview': 'build-development', 'changes': False, 'source_sha': revision,
                    'context_sha256': expected, 'job_admission': False}
        self.target = DEVELOPMENT_ROOT + '/' + expected
        self.control = '/usr/local/libexec/dev-pair-gptbox-development/' + expected
        self.failure_diagnostic_identity = {'source_sha': revision, 'context_sha256': expected,
                                            'phase': 'development-gptbox'}
        artifact_target = self.artifact_root + '/' + expected
        release = self.path(artifact_target + '/release')
        pending = self.path(artifact_target + '/release.pending')
        export_work = artifact_target + '/export-work'
        with self.lock():
            with phase(DEVELOPMENT_EXECUTION):
                self.verify_host_readiness(revision, expected)
                builder = self.verify_builder()
                if self.rpm_cache:
                    self.directory(self.target, mode=0o755)
                self.bind_rpm_cache(context, expected, revision)
                attempt = self.read_attempt(expected, revision)
                publication = self.read_publication(attempt)
                reused = release.exists() or release.is_symlink()
                if reused:
                    if not publication or publication['phase'] != 'ready' or pending.exists() or pending.is_symlink():
                        raise Blocked('published development release requires its exact ready evidence')
                    inner = self.read_release(release, publication)
                elif publication and publication['phase'] in ('verified', 'ready'):
                    if not retry:
                        raise Blocked('verified pending development release requires explicit --retry')
                    inner = self.read_release(pending, publication)
                    if publication['phase'] == 'verified':
                        self.setup_executor(retry=True, verified=builder)
                        self.reconcile_development_work(expected, export_work)
                        self.record('publication', {**publication, 'phase': 'ready'})
                else:
                    inner = self.stage_release(context, manifest, attempt, publication, pending, export_work, retry, builder)
            # Publish the directory only after the phase and its exact cleanup complete.
            if not reused:
                if release.exists() or release.is_symlink():
                    raise Blocked('conflicting development release path preserved')
                os.rename(pending, release)
                sync_directory(release.parent)
        return {'kind': 'development-gptbox-release-candidate', 'archive': str(release / RELEASE_ARCHIVE),
                'inner_record': str(release / RELEASE_INNER), 'inner': inner, 'reused': reused,
                'job_admission': False}

    def read_attempt(self, expected, revision):
        target = {'source_sha': revision, 'context_sha256': expected, 'distrobox_sha': DBX_SHA}
        intent = self.path(self.target + '/attempt.json')
        if not intent.exists() and not intent.is_symlink():
            return {**target, 'count': 0}
        prior = json.loads(self.protected_bytes(intent, 4096, 0o600), object_pairs_hook=fedora_oci.unique)
        count = prior.get('count') if type(prior) is dict else None
        if type(count) is not int or not 1 <= count <= 2 or prior != {**target, 'count': count}:
            raise Blocked('invalid protected development attempt record')
        return prior

    def read_publication(self, attempt):
        path = self.path(self.target + '/publication.json')
        if not path.exists() and not path.is_symlink():
            return None
        value = json.loads(self.protected_bytes(path, 16384, 0o600), object_pairs_hook=fedora_oci.unique)
        common = {'schema', 'attempt', 'phase', 'directory'}
        phases = {'copying': common, 'verified': common | {'inner', 'inner_sha256'},
                  'ready': common | {'inner', 'inner_sha256'}}
        if (type(value) is not dict or type(value.get('phase')) is not str or set(value) != phases.get(value['phase'])
                or type(value['schema']) is not int or value['schema'] != 1 or not attempt['count']
                or image_inputs_bytes(value['attempt']) != image_inputs_bytes(attempt)
                or type(value['directory']) is not list or len(value['directory']) != 5
                or any(type(number) is not int for number in value['directory'])):
            raise Blocked('invalid protected development publication evidence')
        return value

    def release_directory(self, path):
        node = self.protected(path).lstat()
        if not stat.S_ISDIR(node.st_mode) or stat.S_IMODE(node.st_mode) != 0o700:
            raise Blocked('invalid protected development release directory')
        return [node.st_dev, node.st_ino, node.st_uid, node.st_gid, node.st_mode]

    def read_release(self, release, publication):
        if (self.release_directory(release) != publication['directory']
                or {node.name for node in release.iterdir()} != {RELEASE_ARCHIVE, RELEASE_INNER}):
            raise Blocked('development release directory conflicts')
        raw = self.protected_bytes(release / RELEASE_INNER, 16384, 0o444)
        inner = publication['inner']
        attempt = publication['attempt']
        keys = {'source_sha', 'image_id', 'context_sha256', 'inputs_sha256', 'sealed_sha256',
                'archive_sha256', 'archive_bytes', 'diff_ids'}
        if (type(inner) is not dict or set(inner) != keys or sha(raw) != publication['inner_sha256']
                or raw != image_inputs_bytes(inner) or inner['source_sha'] != attempt['source_sha']
                or inner['context_sha256'] != attempt['context_sha256'] or type(inner['archive_bytes']) is not int
                or not 0 < inner['archive_bytes'] <= DEVELOPMENT_ARCHIVE_LIMIT
                or any(type(inner[key]) is not str or not re.fullmatch(r'[0-9a-f]{64}', inner[key])
                       for key in ('image_id', 'inputs_sha256', 'sealed_sha256', 'archive_sha256'))):
            raise Blocked('development inner record differs from protected publication evidence')
        image_diff_ids(inner['diff_ids'])
        archive = self.protected(release / RELEASE_ARCHIVE)
        if stat.S_IMODE(archive.lstat().st_mode) != 0o444:
            raise Blocked('development release archive permissions changed')
        digest, size, _ = capture_release_file(archive, inner['archive_bytes'], os.getuid())
        if (digest, size) != (inner['archive_sha256'], inner['archive_bytes']):
            raise Blocked('published development archive no longer matches its inner record')
        return inner

    def reconcile_executor(self):
        if isinstance(self.run, Commands):
            self.run.reconcile_native(('--unit=' + self.unit, '--description=dev-pair-owned-' + self.unit,
                                       '--uid=dp-maint'), {})

    def reconcile_development_work(self, expected, export_work):
        self.recover_resources(expected)
        self.recover_image_work(expected)
        work = self.path(export_work)
        if work.exists() or work.is_symlink():
            fedora_oci.recover_workspaces(self.protected(work), uid=int(self.uid), reconcile=self.reconcile_executor)

    def pending_members(self, pending, publication):
        if not publication or self.release_directory(pending) != publication['directory']:
            raise Blocked('unowned pending development release preserved')
        members = list(pending.iterdir())
        for node in members:
            info = self.protected(node).lstat()
            if node.name not in {RELEASE_ARCHIVE, RELEASE_INNER} or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise Blocked('unowned pending development release member preserved')
        return members

    def stage_release(self, context, manifest, attempt, publication, pending, export_work, retry, builder):
        expected, revision, count = attempt['context_sha256'], attempt['source_sha'], attempt['count']
        if count and not retry:
            raise Blocked('development assembly retry requires explicit --retry')
        pending_exists = pending.exists() or pending.is_symlink()
        if pending_exists:
            self.pending_members(pending, publication)
        self.directory(self.target, mode=0o755)
        self.directory('/var/lib/dev-pair/artifacts', mode=0o755)
        self.directory(self.artifact_root, mode=0o755)
        self.directory(self.artifact_root + '/' + expected, mode=0o755)
        self.image_stage('executor-setup', revision, expected)
        self.setup_executor(retry=bool(count), verified=builder)
        if count:
            if count < 2:
                self.verify_builder_mapping()
            self.reconcile_development_work(expected, export_work)
            if pending_exists:
                for node in self.pending_members(pending, publication):
                    node.unlink()
                pending.rmdir()
                sync_directory(pending.parent)
            if publication:
                path = self.path(self.target + '/publication.json')
                path.unlink()
                sync_directory(path.parent)
        if count == 2:
            raise Blocked('development assembly build retry budget exhausted')
        reserve = 8 * 1024 ** 3 + 2 * DEVELOPMENT_ARCHIVE_LIMIT
        if shutil.disk_usage(pending.parent).free < reserve:
            raise Blocked('insufficient capacity for the bounded development export and eight GiB reserve')
        if not count:
            self.verify_builder_mapping()
        attempt = {**attempt, 'count': count + 1}
        self.record('attempt', attempt)
        base, _, inputs = self._full_candidate(context, expected, revision, manifest)
        self.image_stage('assembly', revision, expected)
        stage_name = f'dp-gptbox-a-{expected[:16]}-{count + 1}'
        snapshot_name = f'dp-gptbox-r-{expected[:16]}-{count + 1}'
        self.record('resources', {stage_name: base})
        stage = snapshot = None
        primary = None
        execution_end = self.run.execution_deadline() if isinstance(self.run, Commands) else None
        try:
            stage = self.create_assembly_stage(stage_name, expected, base)
            sealed, seal = self.seal_assembly_stage(stage, base, revision, inputs)
            if sealed == base:
                raise Blocked('development commit did not produce a new immutable image')
            self.image_stage('export', revision, expected)
            self.record('resources', {stage_name: base, snapshot_name: sealed})
            end = self.development_oci_end()
            snapshot_lifetime = min(RUNTIME_LIFETIME, math.floor(end - time.monotonic())) if end is not None else RUNTIME_LIFETIME
            if snapshot_lifetime <= 0:
                raise Blocked('insufficient time for bounded development snapshot')
            snapshot = image_id(self.engine('create', '--name=' + snapshot_name, '--label=dev-pair.context=' + expected,
                '--timeout=' + str(snapshot_lifetime), '--restart=no', '--network=none', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges',
                '--hooks-dir=' + str(self.path(self.control + '/empty-hooks')), '--entrypoint=/usr/bin/false', 'sha256:' + sealed))
            publication = self.export_release(attempt, sealed, inputs, seal, snapshot, pending, export_work, reserve, snapshot_lifetime)
        except BaseException as error:
            primary = error
            raise
        finally:
            cleanup_error = self.cleanup_development_containers(expected, (snapshot, stage), execution_end, primary is not None)
            if cleanup_error is not None:
                try:
                    self.record('resource-cleanup', {'context_sha256': expected, 'source_sha': revision,
                                                     'status': 'unresolved; exact resources retained'})
                except (Blocked, OSError, ValueError):
                    pass
                if primary is None:
                    raise Blocked('development container cleanup unresolved; exact resources retained') from cleanup_error
        self.record('publication', {**publication, 'phase': 'ready'})
        self.image_stage('complete', revision, expected)
        return publication['inner']

    def remove_development_container(self, identity):
        self.engine('rm', '--force', identity)
        # Podman distinguishes a missing container (1) from inaccessible
        # storage or engine failure (125), unlike inspect's generic failure.
        self.engine('container', 'exists', identity, ok=(1,))

    def cleanup_development_containers(self, expected, identities, execution_end, failed):
        """Only exact recorded resources have cleanup authority beyond expiry."""
        command_runner = self.run if isinstance(self.run, Commands) else None
        previous = command_runner._cleanup_deadline if command_runner is not None else None
        error = None
        try:
            budget = contextlib.nullcontext()
            if command_runner is not None and execution_end is not None:
                command_runner._cleanup_deadline = min(time.monotonic(), execution_end) + CLEANUP_EXECUTION
                budget = command_runner.phase(CLEANUP_EXECUTION, 'dev-pair-development-cleanup', native=False)
            with budget:
                if failed:
                    if command_runner is not None:
                        self.reconcile_executor()
                    # A create interrupted before its ID arrived can only be
                    # reconciled by the protected name, image and context label.
                    self.recover_resources(expected)
                else:
                    for identity in identities:
                        if identity:
                            try:
                                self.remove_development_container(identity)
                            except (Blocked, OSError, ValueError, subprocess.SubprocessError) as exc:
                                if error is None:
                                    error = exc
        except (Blocked, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            return exc
        finally:
            if command_runner is not None:
                command_runner._cleanup_deadline = previous
        return error

    def export_release(self, attempt, sealed, inputs, seal, snapshot, pending, export_work, reserve, snapshot_lifetime):
        expected, revision = attempt['context_sha256'], attempt['source_sha']
        rows = json.loads(self.engine('inspect', '--type=container', snapshot), object_pairs_hook=fedora_oci.unique)
        if (type(rows) is not list or len(rows) != 1 or image_id(rows[0]['Id']) != snapshot
                or image_id(rows[0]['Image']) != sealed or rows[0]['State']['Status'] not in ('configured', 'created')
                or not exact_oci_timeout(rows[0]['Config'].get('Timeout'), snapshot_lifetime, RUNTIME_LIFETIME)
                or rows[0]['State'].get('Running') is not False):
            raise Blocked('development raw file read requires the exact never-started image snapshot')
        policy = rows[0]['HostConfig'].get('RestartPolicy', {})
        if policy.get('Name') not in ('no', '') or policy.get('MaximumRetryCount', 0) != 0:
            raise Blocked('development snapshot restart would bypass its finite lifetime')
        labels = {'dev-pair.role': 'development', 'dev-pair.context': expected,
                  'dev-pair.inputs': sha(image_inputs_bytes(inputs)), 'dev-pair.standards': candidate.STANDARDS,
                  'dev-pair.distrobox': DBX_SHA, 'dev-pair.codex.version': self.codex_version,
                  'org.opencontainers.image.revision': revision}
        if 'toolset' in inputs:
            labels['dev-pair.codex.toolset'] = toolset_identity(inputs['toolset'])
        if self.rpm_cache:
            labels['dev-pair.rpm-cache'] = self.rpm_cache[1]
        rows = json.loads(self.engine('image', 'inspect', 'sha256:' + sealed), object_pairs_hook=fedora_oci.unique)
        if (type(rows) is not list or len(rows) != 1 or image_id(rows[0]['Id']) != sealed
                or rows[0]['Os'] != 'linux' or rows[0]['Architecture'] != 'amd64'):
            raise Blocked('sealed development image inspection mismatch')
        image = rows[0]
        actual_labels = image.get('Labels') or image['Config'].get('Labels', {})
        if type(actual_labels) is not dict or any(actual_labels.get(key) != value for key, value in labels.items()):
            raise Blocked('sealed development image labels mismatch')
        diff_ids = image_diff_ids(image['RootFS']['Layers'])
        self.directory(export_work, mode=0o755)
        with fedora_oci.copy_workspace(self.path(export_work), uid=int(self.uid),
                                       reconcile=self.reconcile_executor, reserve=reserve) as work:
            for name, wanted in (('inputs.json', inputs), ('sealed.json', seal)):
                self.execute('/usr/bin/prlimit', '--fsize=16384:16384', self.wrapper, 'cp', '--archive=false',
                             snapshot + ':' + BASE + '/' + name, str(work / name), timeout=30)
                _, _, raw = capture_release_file(work / name, 16384, int(self.uid), contents=True)
                if raw != image_inputs_bytes(wanted):
                    raise Blocked('immutable development input or seal bytes differ from the Distrobox assembly')
                if name == 'sealed.json':
                    sealed_digest = sha(raw)
            source = work / RELEASE_ARCHIVE
            self.execute('/usr/bin/env', 'TMPDIR=' + str(work),
                         'CONTAINERS_CONF=' + str(self.path(self.control + '/export-containers.conf')),
                         self.wrapper, 'save', '--format=oci-archive', '--output', str(source), 'sha256:' + sealed, timeout=240)
            pending.mkdir(mode=0o700)
            pending.chmod(0o700)
            sync_directory(pending.parent)
            publication = {'schema': 1, 'attempt': attempt, 'phase': 'copying',
                           'directory': self.release_directory(pending)}
            self.record('publication', publication)
            archive = pending / RELEASE_ARCHIVE
            with archive.open('xb') as out:
                archive_sha, archive_bytes, _ = capture_release_file(source, DEVELOPMENT_ARCHIVE_LIMIT,
                                                                      int(self.uid), output=out)
                os.fchmod(out.fileno(), 0o444)
                out.flush()
                os.fsync(out.fileno())
            inner = {'source_sha': revision, 'image_id': sealed, 'context_sha256': expected,
                     'inputs_sha256': labels['dev-pair.inputs'], 'sealed_sha256': sealed_digest,
                     'archive_sha256': archive_sha, 'archive_bytes': archive_bytes, 'diff_ids': diff_ids}
            self.verify_archive(archive, inner, labels)
            raw_inner = image_inputs_bytes(inner)
            with (pending / RELEASE_INNER).open('xb') as out:
                out.write(raw_inner)
                os.fchmod(out.fileno(), 0o444)
                out.flush()
                os.fsync(out.fileno())
            sync_directory(pending)
            publication.update(phase='verified', inner=inner, inner_sha256=sha(raw_inner))
            self.record('publication', publication)
        return publication

    def verify_archive(self, path, inner, labels):
        verifier = self.archive_verifier
        deadline = self.archive_verification_deadline()
        try:
            audit = {'layer_audit': fedora_rpm_cache.audit_layer} if self.rpm_cache else {}
            verifier.check_archive_image(path, inner, DEVELOPMENT_EXPANSION_LIMIT, deadline, **audit)
            # The shared check proved the unique config blob and its bounded raw digest.
            with tarfile.open(path, 'r:') as archive:
                name = 'blobs/sha256/' + inner['image_id']
                config = next(member for member in archive if verifier.archive_path(member.name) == name)
                with archive.extractfile(config) as stream:
                    data = stream.read(verifier.OCI_METADATA_LIMIT + 1)
            raw_labels = verifier.json_data(data).get('config', {}).get('Labels', {})
            if type(raw_labels) is not dict or any(raw_labels.get(key) != value for key, value in labels.items()):
                raise Blocked('development archive labels differ from the inspected immutable image')
        except (verifier.Blocked, tarfile.TarError, EOFError, StopIteration) as error:
            raise Blocked(f'development archive verification failed: {error}') from None


def run_job_cli(argv):
    parser = argparse.ArgumentParser(prog='gptbox.py run-job', description='Enter the exact sealed maintenance role.')
    for name in ('job', 'operation', 'request-sha256', 'image', 'context-sha256', 'source-sha'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--platform-sha256')
    args = parser.parse_args(argv)
    try:
        report = Gptbox().run_job(args.job, args.operation, args.request_sha256, args.image,
                                  args.context_sha256, args.source_sha, args.platform_sha256)
        print(json.dumps(report, sort_keys=True))
        return 0 if report['turn']['status'] == 'completed-turn' else 2
    except (Blocked, RuntimeError, ImportError, OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError):
        print('Maintenance role blocked; inspect protected evidence locally', file=sys.stderr)
        return 2


def maintenance_install_cli(stage, argv):
    parser = argparse.ArgumentParser(prog='gptbox.py ' + stage)
    app = Gptbox()
    if stage == 'prepare-maintenance-host':
        for option in ('context', 'expected-context-sha256', 'distrobox-source'):
            parser.add_argument('--' + option, type=Path if option != 'expected-context-sha256' else str, required=True)
        source = parser.add_mutually_exclusive_group(required=True)
        source.add_argument('--bootstrap-source', action='append')
        source.add_argument('--console-receipt')
        parser.add_argument('--provider-ssh', action='store_true')
        parser.add_argument('--password-file')
        parser.add_argument('--apply', action='store_true')
        parser.add_argument('--retry', action='store_true')
    else:
        parser.add_argument('--phase', choices=('preflight', 'verify'), required=True)
        for option in ('platform-sha256', 'context-sha256', 'image', 'oci-manifest-sha256'):
            parser.add_argument('--' + option, required=True)
    parser.add_argument('--source-sha', required=True)
    args = parser.parse_args(argv)
    try:
        if stage == 'prepare-maintenance-host':
            result = app.prepare_maintenance_host(args.context, args.expected_context_sha256, args.distrobox_source,
                                                  args.source_sha, args.bootstrap_source, args.password_file,
                                                  args.apply, args.retry, args.console_receipt, args.provider_ssh)
        else:
            result = app.verify_installed_maintenance(args.phase, args.platform_sha256, args.context_sha256,
                                                      args.source_sha, args.image, args.oci_manifest_sha256)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (Blocked, RuntimeError, ImportError, OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError) as error:
        preparing = getattr(app, 'maintenance_admission_stage', None)
        if (stage == 'prepare-maintenance-host' and args.apply and os.getuid() == os.geteuid() == 0
                and preparing in MAINTENANCE_ADMISSION_STAGES):
            detail = getattr(app, 'source_stage', None)
            if preparing == 'source-verification' and detail in MAINTENANCE_SOURCE_STAGES:
                preparing += '/' + detail
            elif preparing == 'managed-storage':
                detail = getattr(app, 'maintenance_storage_stage', None)
                if detail in MAINTENANCE_STORAGE_STAGES:
                    preparing += '/' + detail
            reasons = ((subprocess.TimeoutExpired, 'timed-out'), (TimeoutError, 'timed-out'),
                       (FileNotFoundError, 'input-unavailable'), (PermissionError, 'access-denied'),
                       (subprocess.SubprocessError, 'check-failed'))
            reason = next((label for error_type, label in reasons if isinstance(error, error_type)), 'rejected')
            print(f'Maintenance host preparation blocked at {preparing} ({reason})', file=sys.stderr)
        else:
            print('Maintenance installation blocked; inspect protected evidence locally', file=sys.stderr)
        return 2


def approve_job(argv):
    parser = argparse.ArgumentParser(prog='gptbox.py approve-job', description='Record the approved Git acquisition and pinned startup input.')
    for field in ('job', 'repository', 'agreement-sha256', 'acquired-checkout', 'acquired-sha',
                  'startup-project', 'startup-project-sha', 'standards-cache'):
        parser.add_argument('--' + field, required=True)
    args = parser.parse_args(argv)
    try:
        from startup_delivery import IDS, load_private

        if (os.geteuid() != 0 or not JOB.fullmatch(args.job)
                or not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}', args.repository)
                or not re.fullmatch(r'[0-9a-f]{64}', args.agreement_sha256)
                or not re.fullmatch(r'[0-9a-f]{40}', args.acquired_sha)
                or not re.fullmatch(r'[0-9a-f]{40}', args.startup_project_sha)):
            raise Blocked('approved acquisition identity required')
        app = Gptbox()
        acquired = app.protected(Path(args.acquired_checkout))
        app.protected(acquired / '.git' / 'config')
        if (git_output(acquired, 'rev-parse', '--show-toplevel') != str(acquired)
                or git_output(acquired, 'rev-parse', '--verify', 'HEAD') != args.acquired_sha
                or not repository_origin(args.repository,
                                         git_output(acquired, 'config', '--local', '--no-includes', '--get-all', 'remote.origin.url'))):
            raise Blocked('protected Git acquisition did not match the approved source')
        tree = git_output(acquired, 'rev-parse', '--verify', 'HEAD^{tree}')
        project = app.protected(Path(args.startup_project))
        standards = app.protected(Path(args.standards_cache))
        corpus = load_private(project, standards, args.startup_project_sha, time.monotonic() + 20)
        manifest = image_inputs_bytes(corpus.manifest)
        approval = {'schema': 1, 'job': args.job, 'repository': args.repository,
                    'agreement_sha256': args.agreement_sha256, 'acquired_commit': args.acquired_sha, 'acquired_tree': tree,
                    'standards_sha': candidate.STANDARDS, 'startup_project_revision': args.startup_project_sha,
                    'startup_sha256': sha(manifest)}
        root = REPOSITORY_APPROVALS / args.job
        with app.lock('job-acquisition.lock'):
            app.directory(str(root), mode=0o700)
            app.atomic(str(root / 'manifest.json'), manifest.decode(), mode=0o400)
            for ident in IDS:
                app.atomic(str(root / (ident + '.txt')), corpus.private_document(ident).decode(), mode=0o400)
            app.atomic(str(REPOSITORY_APPROVALS / (args.job + '.json')), image_inputs_bytes(approval).decode(), mode=0o444)
        print(json.dumps(approval, sort_keys=True))
        return 0
    except (RuntimeError, OSError, TypeError, ValueError, KeyError, subprocess.SubprocessError):
        print('Job acquisition blocked; inspect protected source and standards identity locally', file=sys.stderr)
        return 2


def main():
    if sys.argv[1:2] == ['run-job']:
        return run_job_cli(sys.argv[2:])
    if sys.argv[1:2] == ['approve-job']:
        return approve_job(sys.argv[2:])
    if sys.argv[1:2] and sys.argv[1] in ('prepare-maintenance-host', 'verify-installed-maintenance'):
        return maintenance_install_cli(sys.argv[1], sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', choices=('assemble', 'assemble-prepared-maintenance', 'initialize', 'prepare-development-host', 'build-development'))
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--retry', action='store_true', help='reconcile and retry one incomplete exact target; at most two attempts')
    parser.add_argument('--context', required=True)
    parser.add_argument('--expected-context-sha256', required=True)
    parser.add_argument('--distrobox-source', required=True)
    parser.add_argument('--source-sha', required=True)
    access = parser.add_mutually_exclusive_group()
    access.add_argument('--bootstrap-source', action='append')
    access.add_argument('--console-receipt')
    parser.add_argument('--password-file')
    parser.add_argument('--work-deadline-monotonic', type=float, help=argparse.SUPPRESS)
    parser.add_argument('--ci-tooling-sha256', help=argparse.SUPPRESS)
    parser.add_argument('--rpm-cache', type=Path, help='protected Fedora construction cache transport')
    parser.add_argument('--expected-rpm-cache-manifest-sha256', help='independently supplied construction cache manifest digest')
    args = parser.parse_args()
    if args.stage == 'prepare-development-host' and not args.bootstrap_source:
        parser.error('prepare-development-host requires --bootstrap-source')
    if args.console_receipt and args.stage != 'initialize':
        parser.error('--console-receipt is supported only for maintenance initialize')
    if (args.rpm_cache is None) != (args.expected_rpm_cache_manifest_sha256 is None):
        parser.error('construction cache and the independently supplied manifest digest are both required')
    if args.rpm_cache is not None and (not args.apply or args.stage == 'prepare-development-host'):
        parser.error('construction cache requires an applied image build')
    try:
        app = DevelopmentGptbox() if args.stage in ('prepare-development-host', 'build-development') else Gptbox()
        if args.rpm_cache is not None:
            app.rpm_cache = (app.protected(args.rpm_cache), raw_digest(args.expected_rpm_cache_manifest_sha256))
        if args.ci_tooling_sha256 is not None:
            app.use_ci_tooling(args.ci_tooling_sha256)
        budget = contextlib.nullcontext()
        if args.work_deadline_monotonic is not None:
            if (args.stage not in ('prepare-development-host', 'build-development') or not args.apply
                    or not math.isfinite(args.work_deadline_monotonic) or args.work_deadline_monotonic <= time.monotonic()):
                raise Blocked('invalid development work deadline')
            # Existing phase, command and in-unit relay ceilings all consult this
            # monotonic deadline. Each stage can only use the earlier bound.
            app.run.deadline = args.work_deadline_monotonic
            budget = app.run.phase(args.work_deadline_monotonic - time.monotonic(), 'dev-pair-development-stage', native=False)
        with budget:
            if args.stage == 'initialize':
                result = app.initialize(args.context, args.expected_context_sha256, args.distrobox_source, args.source_sha,
                                        args.bootstrap_source, args.password_file, args.apply, args.retry,
                                        console_receipt=args.console_receipt)
            elif args.stage == 'prepare-development-host':
                result = app.prepare_development_host(args.context, args.expected_context_sha256, args.distrobox_source,
                                                      args.source_sha, args.bootstrap_source, args.password_file,
                                                      args.apply, args.retry)
            elif args.stage == 'assemble-prepared-maintenance':
                result = app.assemble(args.context, args.expected_context_sha256, args.distrobox_source, args.source_sha,
                                      args.apply, args.retry, prepared_host=True)
            else:
                result = app.assemble(args.context, args.expected_context_sha256, args.distrobox_source, args.source_sha, args.apply, args.retry)
            print(json.dumps(result, indent=2))
        return 0
    except StaleBuilderMapping as error:
        print(str(error), file=sys.stderr)
        action = ('Run ./day0.sh resume after reboot.' if args.stage in ('initialize', 'assemble-prepared-maintenance')
                  else 'Retry the same source and context after reboot.')
        print('Keep the recovery console available and reboot the host when authorized. ' + action +
              ' Protected setup progress is retained.', file=sys.stderr)
        return 2
    except (Blocked, OSError, ValueError, KeyError, TypeError, tarfile.TarError, subprocess.SubprocessError) as error:
        print('gptbox operation blocked; no job/runtime admission; inspect protected evidence locally', file=sys.stderr)
        if (args.stage == 'assemble-prepared-maintenance' and args.apply and isinstance(error, MaintenanceStorageRefusal)
                and error.stage in MAINTENANCE_STORAGE_STAGES):
            print(f'Maintenance assembly blocked at managed-storage/{error.stage} (rejected)', file=sys.stderr)
        return 2

if __name__ == '__main__':
    sys.exit(main())

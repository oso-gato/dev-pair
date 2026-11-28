"""Source-reviewed toolset for the stock standard-Responses Code Mode ABI."""
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import subprocess
import tempfile

MIB = 1024 * 1024
PROFILE = 'codex-standard-code-mode-v1'
MODEL = 'gpt-6.2-sol'
EFFORT = 'high'
COMPANION = 'codex-code-mode-host'
CATALOG = 'standard-model-catalog.json'
CATALOG_PATH = '/opt/dev-pair/share/' + CATALOG
PAYLOAD_LIMIT = 224 * MIB
EXPANSION_LIMIT = 464 * MIB
CATALOG_LIMIT = 2 * MIB
VERSION = '0.172.0'
TAG = 'rust-v' + VERSION
SOURCE = '3d86e43b075adeba2193ec5c22ac92f55afd82e6'
RELEASE_ID = 456141969
ASSETS = {
    'archive': ('codex-x86_64-unknown-linux-musl.tar.gz', 'codex.tar.gz',
                125369335, 'a2342a8f7f68f088be30620ccfe9cb84162c93a6b56177855961cda3ed6be392'),
    'bundle': ('codex-x86_64-unknown-linux-musl.sigstore', 'codex.sigstore',
               8509, '12dd57191ab7553e5f52cc1bee8a3907d9e344a107c0f2ffebbb14b3666cba76'),
    'companion_archive': (COMPANION + '-x86_64-unknown-linux-musl.tar.gz', COMPANION + '.tar.gz',
                          27134394, '20b0a4bcf332415a5997914c943d04af6c3627af0c379fdbf65400550e352bb4'),
    'companion_bundle': (COMPANION + '-x86_64-unknown-linux-musl.sigstore', COMPANION + '.sigstore',
                         8489, 'f67b1779629e4a1eb85c5fbb7e9bf6c7184e2f70db372e86384e39a387190631'),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False) + '\n').encode()


def unique(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, 'duplicate signed toolset field')
        value[key] = item
    return value


def fields(value, names):
    require(type(value) is dict and set(value) == set(names.split()), 'signed toolset field set differs')


def identity(value, length):
    require(type(value) is str and re.fullmatch(f'[0-9a-f]{{{length}}}', value), 'invalid signed toolset digest')


def blob(value, maximum):
    fields(value, 'bytes sha256')
    require(type(value['bytes']) is int and 0 < value['bytes'] <= maximum, 'signed toolset file exceeds its bound')
    identity(value['sha256'], 64)


def validate(value):
    """Validate the portable ABI receipt. Producer qualification is separate."""
    fields(value, 'schema profile model effort version tag source_sha release_id binary companion catalog')
    require(type(value['schema']) is int and value['schema'] == 1 and value['profile'] == PROFILE
            and value['model'] == MODEL and value['effort'] == EFFORT, 'unsupported signed toolset profile or model')
    version = value['version']
    require(type(version) is str and re.fullmatch(r'(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})', version)
            and value['tag'] == 'rust-v' + version and type(value['release_id']) is int and value['release_id'] > 0,
            'signed toolset release identity differs')
    identity(value['source_sha'], 40)
    for name in ('binary', 'companion'):
        blob(value[name], EXPANSION_LIMIT)
    catalog = value['catalog']
    fields(catalog, 'original derived original_row_sha256 derived_row_sha256')
    for key in ('original', 'derived'):
        blob(catalog[key], CATALOG_LIMIT)
    for key in ('original_row_sha256', 'derived_row_sha256'):
        identity(catalog[key], 64)
    require(value['binary']['sha256'] != value['companion']['sha256']
            and catalog['original']['sha256'] != catalog['derived']['sha256']
            and catalog['original_row_sha256'] != catalog['derived_row_sha256']
            and value['binary']['bytes'] + value['companion']['bytes'] + catalog['derived']['bytes'] < EXPANSION_LIMIT,
            'signed toolset identities or aggregate bound differ')
    return value


def qualified():
    """The first reviewed build profile. Later offers require qualification."""
    return {
        'schema': 1, 'profile': PROFILE, 'model': MODEL, 'effort': EFFORT,
        'version': VERSION, 'tag': TAG, 'source_sha': SOURCE, 'release_id': RELEASE_ID,
        'binary': {'bytes': 321244472, 'sha256': 'ad83b94c093f0cdd8176a6bc8005a461bdf23a759863e157d40f562b8a9d664d'},
        'companion': {'bytes': 69339672, 'sha256': '1800682c85429ff546b23a1aa96b5c1405fe74ac6743690d89d6dc5cfaf3b4f1'},
        'catalog': {
            'original': {'bytes': 920320, 'sha256': '62b6f557b7d01093323249b38f3237482c704345961596c5c57795d89e30c381'},
            'derived': {'bytes': 920321, 'sha256': '18fa47928f146fc1f5a97a5f2adde39497309b5da70b268ac4f739425fa97eb4'},
            'original_row_sha256': '87362c5ed4fc83637a99071523fe45d9e50b41c5e039f1b7fd1ec346adac7909',
            'derived_row_sha256': 'f4254f271f56e9193543a2511447afb2713c2bd7f065e1a01910667a11a577a3',
        },
    }


def check_bytes(data, expected):
    require(len(data) == expected['bytes'] and sha(data) == expected['sha256'], 'signed toolset file identity differs')


def derive_catalog(raw, toolset):
    catalog = validate(toolset)['catalog']
    check_bytes(raw, catalog['original'])
    derived, observed = project_catalog(raw)
    require(observed == catalog, 'qualified catalog derivation differs')
    return derived


def project_catalog(raw):
    require(0 < len(raw) <= CATALOG_LIMIT, 'stock bundled catalog exceeds its bound')
    document = json.loads(raw, object_pairs_hook=unique)
    fields(document, 'models')
    models = document['models']
    require(type(models) is list and 0 < len(models) <= 64 and all(type(row) is dict and type(row.get('slug')) is str for row in models),
            'invalid stock bundled model catalog')
    slugs = [row['slug'] for row in models]
    require(len(set(slugs)) == len(slugs) and MODEL in slugs, 'stock catalog model identity is missing or ambiguous')
    model = models[slugs.index(MODEL)]
    levels = model.get('supported_reasoning_levels')
    require(model.get('use_responses_lite') is True and model.get('tool_mode') == 'code_mode_only'
            and type(levels) is list and any(type(item) is dict and item.get('effort') == EFFORT for item in levels),
            'stock catalog does not support the qualified model and Code Mode')
    original_row = sha(canonical(model))
    model['use_responses_lite'] = False
    derived = canonical(document)
    require(len(derived) <= CATALOG_LIMIT, 'derived catalog exceeds its bound')
    return derived, {'original': {'bytes': len(raw), 'sha256': sha(raw)},
                     'derived': {'bytes': len(derived), 'sha256': sha(derived)},
                     'original_row_sha256': original_row, 'derived_row_sha256': sha(canonical(model))}


def check_elf(header):
    require(len(header) >= 20 and header[:6] == b'\x7fELF\x02\x01' and header[18:20] == b'\x3e\x00',
            'signed toolset requires an extracted x86_64 ELF binary')


def catalog_output(binary, expected, work):
    """Run only the protected, authenticated ELF in the nonroot, offline producer."""
    uid, gid = os.geteuid(), os.getegid()
    require(uid != 0 and Path('/usr/bin/bwrap').is_file() and Path('/usr/bin/setpriv').is_file(),
            'stock catalog needs the nonroot offline producer sandbox')
    fd = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source, tempfile.TemporaryFile(dir=work) as out, tempfile.TemporaryFile(dir=work) as err:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1 and
                stat.S_IMODE(info.st_mode) == 0o500 and info.st_size == expected['bytes'], 'unprotected signed catalog executable')
        check_elf(source.read(20))
        source.seek(0)
        require(hashlib.file_digest(source, 'sha256').hexdigest() == expected['sha256'], 'catalog executable digest differs')
        args = ['/usr/bin/setpriv', '--no-new-privs', '/usr/bin/bwrap', '--unshare-all', '--unshare-user',
                '--disable-userns', '--die-with-parent', '--new-session', '--cap-drop', 'ALL', '--uid', str(uid),
                '--gid', str(gid), '--clearenv', '--setenv', 'HOME', '/tmp/home', '--setenv', 'CODEX_HOME', '/tmp/home/.codex',
                '--setenv', 'LANG', 'C', '--setenv', 'PATH', '/bin', '--size', str(4 * MIB), '--tmpfs', '/tmp',
                '--dir', '/tmp/home', '--dir', '/tmp/home/.codex', '--ro-bind', f'/proc/self/fd/{fd}', '/bin/codex',
                '--proc', '/proc', '--dev', '/dev', '--chdir', '/tmp/home', '--', '/bin/codex', 'debug', 'models', '--bundled']

        def limits():
            resource.setrlimit(resource.RLIMIT_FSIZE, (CATALOG_LIMIT, CATALOG_LIMIT))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            resource.setrlimit(resource.RLIMIT_CPU, (10, 10))

        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=out, stderr=err, start_new_session=True,
                                   env={'PATH': '/usr/bin:/bin', 'LANG': 'C'}, pass_fds=(fd,), preexec_fn=limits)
        try:
            require(process.wait(timeout=15) == 0, 'offline stock catalog extraction failed')
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=2)
        out.seek(0)
        raw = out.read(CATALOG_LIMIT + 1)
        require(0 < len(raw) <= CATALOG_LIMIT, 'stock catalog did not fit the producer output bound')
        return raw

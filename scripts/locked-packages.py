#!/usr/bin/env python3
"""Fetch and verify the signed package versions selected for this source."""
import argparse
from functools import lru_cache
import hashlib
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import urllib.error
import urllib.request
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
LOCK = ROOT / 'config/build-dependencies.json'
CDN = 'https://dl-cdn.alpinelinux.org/alpine/'


@lru_cache(maxsize=1)
def mirror_roots():
    # Keep several usable endpoints even if the official directory is offline.
    roots = ['https://ftp.halifax.rwth-aachen.de/alpine/', 'https://mirror.jingk.ai/alpine/',
             'https://mirror.lagoon.nc/alpine/', 'https://mirrors.aliyun.com/alpine/']
    try:
        with urllib.request.urlopen('https://mirrors.alpinelinux.org/mirrors.txt', timeout=10) as listing:
            for line in listing.read().decode().splitlines():
                url = urlsplit(line.strip())
                if url.scheme in ('http', 'https') and url.hostname:
                    roots.append(url._replace(scheme='https').geturl().rstrip('/') + '/')
    except (OSError, UnicodeError, http.client.HTTPException) as error:
        print(f'Mirror list unavailable: {error}', file=sys.stderr)
    return tuple(dict.fromkeys(root for root in roots if root != CDN))


def sources(primary):
    yield primary
    if primary.startswith(CDN):
        for root in mirror_roots():
            yield root + primary[len(CDN):]


def fetch_package(record, path):
    temporary = path.with_name(path.name + '.part.' + str(os.getpid()))
    failures = []
    try:
        for url in sources(record['url']):
            print(f'Fetching {path.name} from {urlsplit(url).netloc}', flush=True)
            try:
                with urllib.request.urlopen(url, timeout=20) as source, temporary.open('wb') as output:
                    while block := source.read(1024 * 1024):
                        output.write(block)
            except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException) as error:
                failures.append(f'{url}: {error}')
                continue
            if digest(temporary) == record['sha256']:
                temporary.replace(path)
                return
            failures.append(f'{url}: SHA-256 mismatch')
        raise ValueError(f'No verified copy of {path.name}. Tried:\n' + '\n'.join(failures))
    finally:
        temporary.unlink(missing_ok=True)


def digest(path):
    with path.open('rb') as file:
        return hashlib.file_digest(file, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('fetch', 'verify', 'install', 'paths', 'installed', 'epoch', 'hash'))
    parser.add_argument('group', nargs='?', choices=('build', 'image', 'all'), default='all')
    parser.add_argument('--cache', type=Path, default=ROOT / 'image-work/packages')
    parser.add_argument('--root', type=Path, default=Path('/'))
    args = parser.parse_args()
    lock = json.loads(LOCK.read_text())
    if lock['format'] != 1 or lock['arch'] != 'aarch64':
        raise ValueError('unsupported dependency lock')
    if args.action == 'epoch':
        print(lock['source_date_epoch'])
        return
    if args.action == 'hash':
        print(digest(LOCK))
        return
    groups = ('build', 'image') if args.group == 'all' else (args.group,)
    packages = {record['file']: record for group in groups for record in lock[group]}
    # Alpine bundles the CLI with conntrackd. Only the daemon needs NFQUEUE.
    tool = lock['conntrack'] if 'image' in groups else None
    cli = args.root / 'usr/sbin/conntrack'
    if args.action == 'installed':
        if tool and (cli.is_symlink() or not os.access(cli, os.X_OK) or digest(cli) != tool['binary_sha256']):
            raise ValueError('missing or altered conntrack CLI')
        installed = {}
        for paragraph in (args.root / 'lib/apk/db/installed').read_text().split('\n\n'):
            fields = dict(line.split(':', 1) for line in paragraph.splitlines() if ':' in line)
            if 'P' in fields and 'V' in fields:
                installed[fields['P']] = fields['V']
        wrong = [record['name'] + '=' + record['version'] for record in packages.values()
                 if installed.get(record['name']) != record['version']]
        if wrong:
            raise ValueError('locked packages missing or different: ' + ', '.join(wrong))
        return
    if tool:
        packages[tool['file']] = tool
    if args.action == 'paths':
        for name in sorted(packages):
            print((args.cache / name).resolve())
        return
    args.cache.mkdir(parents=True, exist_ok=True)
    for name, record in sorted(packages.items()):
        if Path(name).name != name or not name.endswith('.apk'):
            raise ValueError('invalid package filename')
        path = args.cache / name
        if path.is_symlink():
            raise ValueError('linked package cache entry: ' + name)
        if args.action == 'fetch' and (not path.is_file() or digest(path) != record['sha256']):
            fetch_package(record, path)
        if path.is_symlink() or not path.is_file() or digest(path) != record['sha256']:
            raise ValueError('missing or altered locked package: ' + name)
    subprocess.run(['apk', 'verify', *(str(args.cache / name) for name in sorted(packages))], check=True)
    print('Verified ' + str(len(packages)) + ' locked ' + args.group + ' packages', file=sys.stderr)
    if args.action == 'install':
        if tool:
            packages.pop(tool['file'])
            with tarfile.open(args.cache / tool['file'], 'r:gz') as archive:
                binary = archive.extractfile('usr/sbin/conntrack').read()
            if hashlib.sha256(binary).hexdigest() != tool['binary_sha256']:
                raise ValueError('conntrack CLI differs from lock')
        subprocess.run(['apk', '--root', str(args.root), '--arch', lock['arch'], '--initdb',
                        '--keys-dir', str(args.root / 'etc/apk/keys'),
                        '--repositories-file', '/dev/null', '--no-network', '--no-cache',
                        '--no-logfile', 'add',
                        *(str((args.cache / name).resolve()) for name in sorted(packages))], check=True)
        if tool:
            with cli.open('xb') as output:
                output.write(binary)
            cli.chmod(0o755)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit('ERROR: ' + str(error) + '\nKeep the verified package cache for future offline rebuilds. Never substitute newer packages silently.')

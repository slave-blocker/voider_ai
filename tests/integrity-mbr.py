"""Exercise disk and partition seals using ordinary files. Build build/dev/voider-integrity first."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def check(binary, work):
    status = work / 'status'
    config = work / 'voider.conf'
    config.write_text(f'STATE_TAR={work / "state"}\n')
    env = dict(os.environ, VOIDER_CONFIG=str(config), VOIDER_INTEGRITY_STATUS=str(status))

    def run(*args, expected=0):
        result = subprocess.run([binary, *args], cwd=work, env=env,
                                capture_output=True, text=True)
        assert result.returncode == expected, (args, result.stderr, result.stdout)
        return result.stdout

    for name in ('boot', 'system', 'state'):
        (work / name).write_bytes(name.encode())
    disk = work / 'disk'
    sector = bytes(range(256)) * 2
    disk.write_bytes(sector + b'tail')
    manifest = work / 'manifest'
    run('fixture-manifest', 'boot', 'system', 'state', manifest, disk)
    original = manifest.read_text()
    fields = dict(line.split('=', 1) for line in original.splitlines())
    assert fields['MBR_SHA256'] == hashlib.sha256(sector).hexdigest()
    payload = 'VOIDER-INTERNAL-SYSTEM-DIGEST-V2\n' + ''.join(
        f'{key}={fields[key]}\n' for key in ('MBR_SHA256', 'BOOT_SHA256', 'SYSTEM_SHA256'))
    assert fields['COMBINED_SHA256'] == hashlib.sha256(payload.encode()).hexdigest()
    verify = ('fixture-verify', 'boot', 'system', manifest, disk)
    run(*verify)
    fingerprint = run('fixture-external', manifest, 'state')
    disk.write_bytes(sector + b'a different tail')
    run(*verify)

    # Bootstrap code, disk ID, partition table, and the final signature byte.
    for offset in (0, 440, 446, 511):
        changed = bytearray(sector)
        changed[offset] ^= 1
        disk.write_bytes(changed)
        run(*verify, expected=26)
        assert 'STATE=failure\nPHASE=MBR\n' in status.read_text()
    run('fixture-manifest', 'boot', 'system', 'state', work / 'changed', disk)
    assert fields['COMBINED_SHA256'] not in (work / 'changed').read_text()
    assert run('fixture-external', 'changed', 'state') != fingerprint

    disk.write_bytes(sector[:511])
    run(*verify, expected=26)
    run('fixture-manifest', 'boot', 'system', 'state', manifest, disk, expected=60)
    assert manifest.read_text() == original
    disk.unlink()
    run(*verify, expected=26)
    disk.write_bytes(sector)
    for name, code in [('boot', 22), ('system', 23)]:
        (work / name).write_bytes(b'changed')
        run(*verify, expected=code)
        (work / name).write_bytes(name.encode())
    manifest.write_text(original.replace('MBR_SHA256=', 'UNRECOGNIZED='))
    run(*verify, expected=20)

    # Golden fingerprint and backup binding from the pre-MBR verifier.
    run('fixture-manifest', 'boot', 'system', 'state', manifest)
    assert 'COMBINED_SHA256=0feb4fe5d76b7a7fc0d232629924799e7c01b2d8f460bc166afbdc9348b41f6e\n' in manifest.read_text()
    assert run('fixture-external', manifest, 'state').splitlines() == [
        '1f54e99f907ddc68b563ded69d7f6ec437408d303c0a51a99c8c85eb6fb9eeaf',
        '5YCG-N9XJ-HSG8-KFD5-WWDB']
    run('fixture-verify', 'boot', 'system', manifest)
    run(*verify, expected=20)  # A new installation requires the MBR seal.


if __name__ == '__main__':
    executable = Path(sys.argv[1] if len(sys.argv) > 1 else 'build/dev/voider-integrity').resolve()
    with tempfile.TemporaryDirectory() as directory:
        check(executable, Path(directory))
    print('PASS MBR seal, partition checks and legacy fingerprints')

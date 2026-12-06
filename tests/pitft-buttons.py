"""Feed GPIO edge traces through the actual bridge using a private FIFO and mock UI."""
import os
from pathlib import Path
import subprocess
import tempfile

bridge = Path(__file__).resolve().parents[1] / 'scripts/pitft-bridge'
with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    (work / 'gpiomon').write_text('''#!/usr/bin/env python3
import time
def edge(t, pin, kind):
    print(f"{t:.9f} {pin} {kind}", flush=True)
t=time.monotonic()
edge(t-1.0,23,"falling")
edge(t-.10,22,"rising")  # unmatched release
edge(t,23,"rising")
edge(t+.01,23,"falling")  # input buffered while the confirmation runs
edge(t+.02,23,"rising")
time.sleep(.6)
t=time.monotonic()
edge(t,27,"falling")
edge(t+.04,27,"rising")
''')
    (work / 'ui').write_text('''#!/bin/sh
echo "$2 $3" >> "$VOIDER_RUN_DIR/actions"
if [ "$3" = long ]; then sleep .2; fi
''')
    for exe in ('gpiomon', 'ui'):
        (work / exe).chmod(0o700)
    env = dict(os.environ, PATH=tmp+':'+os.environ['PATH'], VOIDER_RUN_DIR=tmp,
               LOG=str(work/'log'), UI_COMMAND=str(work/'ui'), LONG_S='0.8')
    subprocess.run([bridge], env=env, check=True, timeout=8)
    actual = (work/'actions').read_text().splitlines()
    assert actual == ['3 press','3 long','4 press','4 short'], (actual, (work/'log').read_text())
print('PASS held button, unmatched release, stale input during backup and next fresh press')

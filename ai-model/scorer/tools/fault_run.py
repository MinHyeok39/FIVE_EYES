#!/usr/bin/env python3
"""Replay test only: run the scorer once with one injected fault. The scorer code has no fault branches; this wrapper
replaces a function before calling the normal entry point. A crash is os._exit(137) (no cleanup, like a kill).

  fault_run.py FAULT -- <scorer arguments>
  FAULT: after_write   output written and fsynced, killed before the window's checkpoint save
         mid_write     killed in the middle of the output write (half of this batch's bytes written, a cut line)
         after_cp_tmp  checkpoint temporary file written, killed before it replaces the checkpoint
         before_write  killed after scoring, before the output write
         source_error  every search of this run fails (handled error, not a crash)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scorer import checkpoint as CP  # noqa: E402
from scorer import config, sources, writer  # noqa: E402
from scorer.__main__ import main  # noqa: E402


def die():
    os._exit(137)


def nth_call(module, name, n, action):
    real = getattr(module, name)
    count = {'c': 0}

    def wrapped(*a, **k):
        count['c'] += 1
        if count['c'] == n:
            return action(real, *a, **k)
        return real(*a, **k)
    setattr(module, name, wrapped)


fault, sep, args = sys.argv[1], sys.argv[2], sys.argv[3:]
assert sep == '--'
output = config.from_env().output_path
if fault == 'after_write':
    nth_call(CP, 'save', 2, lambda real, *a, **k: die())                 # call 1 = run marker, call 2 = first window commit
elif fault == 'after_cp_tmp':
    nth_call(CP, '_commit', 2, lambda real, *a, **k: die())
elif fault in ('mid_write', 'before_write'):
    real_append = writer.append_lines

    def append(path, lines):
        if path != output or not lines:
            return real_append(path, lines)
        if fault == 'before_write':
            die()
        data = ''.join(line + '\n' for line in lines).encode('utf-8')
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, writer.MODE)
        os.write(fd, data[:len(data) // 2 + 7])
        os.fsync(fd)
        die()
    writer.append_lines = append
elif fault == 'source_error':
    def fail(self, *a, **k):
        raise sources.SourceError('injected search failure')
    sources.ReplaySource.fetch = fail
else:
    sys.exit(f'unknown fault {fault}')
sys.exit(main(args))

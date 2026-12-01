"""Command line. Live (systemd timer): --once. Replay test: --once --source replay --replay-file F [--replay-file F2] --now EPOCH.

The only replay-specific inputs are the source (files instead of Splunk) and the clock (simulated now)."""
import argparse
import sys
import time

from . import config, logfmt, run
from .sources import ReplaySource, SplunkSource


def main(argv=None):
    ap = argparse.ArgumentParser(prog='scorer')
    ap.add_argument('--once', action='store_true', required=True)
    ap.add_argument('--source', choices=('splunk', 'replay'), default='splunk')
    ap.add_argument('--replay-file', action='append', default=[])
    ap.add_argument('--now', type=float, help='replay only: simulated current time (epoch)')
    args = ap.parse_args(argv)
    if (args.source == 'replay') != (args.now is not None) or (args.replay_file and args.source != 'replay'):
        ap.error('--now and --replay-file belong to --source replay')
    logfmt.setup()
    cfg = config.from_env()
    if args.source == 'replay':
        m0 = time.monotonic()
        clock = lambda: args.now + (time.monotonic() - m0)
        make_source = lambda: ReplaySource(args.replay_file)
    else:
        clock = time.time
        make_source = lambda: SplunkSource.from_config(cfg)
    return run.run_once(cfg, make_source, clock)


if __name__ == '__main__':
    sys.exit(main())

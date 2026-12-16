#!/usr/bin/env python3
"""Launcher. 'python -I -B run_scorer.py --once' (isolated mode does not put the script directory on sys.path, so
'python -I -m scorer' would not find the package; this file adds only its own directory)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scorer.__main__ import main  # noqa: E402

if __name__ == '__main__':
    sys.exit(main())

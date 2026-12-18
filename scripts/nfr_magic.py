#!/usr/bin/env python3
"""Skill entry point. Runs the bundled nfr_magic package with no installation needed.

    python3 scripts/nfr_magic.py <command> [options]     (same as the `nfr-magic` CLI)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from nfr_magic.cli import main  # noqa: E402

sys.exit(main())

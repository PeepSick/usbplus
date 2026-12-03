"""Deliberate vulnerability: only used to observe how a CodeQL finding is
reported on a pull request. Never merged."""

import os


def read_report(user_path: str) -> str:
    target = os.path.join("/srv/reports", user_path)
    with open(target, encoding="utf-8") as handle:
        return handle.read()

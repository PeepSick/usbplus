"""Deliberate vulnerability: only used to observe how a CodeQL finding is
reported on a pull request. Never merged."""

import os
import sys


def main() -> str:
    user_path = sys.argv[1]
    target = os.path.join("/srv/reports", user_path)
    with open(target, encoding="utf-8") as handle:
        return handle.read()


if __name__ == "__main__":
    print(main())

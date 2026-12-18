"""Allow ``python -m iradiff`` to run the CLI."""

from __future__ import annotations

import sys

from iradiff.cli import main

if __name__ == "__main__":
    sys.exit(main())

"""Allow running the package via `python -m phishguard`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())

"""Allow running the package with: python3 -m phish_analyzer <file-or-folder>"""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())

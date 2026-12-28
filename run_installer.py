"""PyInstaller entry point. The package uses relative imports, so it needs a
real script outside the package to start it."""
import sys

from hdfi.launcher import main

if __name__ == "__main__":
    sys.exit(main())

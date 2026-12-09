"""Where files live, frozen or not.

PyInstaller one-file unpacks to sys._MEIPASS; a source checkout has the repo
root two levels above this module. Everything that opens a data file goes
through here so there is one answer instead of several guesses.
"""
import glob
import os
import sys


def base_dir():
    if getattr(sys, "frozen", False):
        return getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def asset(*parts):
    return os.path.join(base_dir(), *parts)


def user_dir():
    """Writable per-user location for logs, certs and stray files."""
    override = os.environ.get("HDFI_HOME")          # tests keep this out of ~/.hdfi
    if override:
        os.makedirs(override, exist_ok=True)
        return override
    if sys.platform.startswith("win"):
        root = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        path = os.path.join(root, "HDFetchRun")
    else:
        path = os.path.expanduser("~/.hdfi")
    os.makedirs(path, exist_ok=True)
    return path


def bundled_bundle():
    """A bundle shipped beside the executable, if someone left one there.

    The installer no longer embeds a payload; this is only a convenience for a
    bundle copied next to the exe on a USB stick.
    """
    here = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else base_dir()
    # The name carries a version in hdfr's release output (hdfr-bundle-0.9.1.tar.gz),
    # so match the pattern rather than one fixed spelling.
    cands = sorted(glob.glob(os.path.join(here, "hdfr-bundle*.tar.gz")),
                   key=os.path.getmtime, reverse=True)
    cands += [c for c in (os.path.join(here, "bundle.tar.gz"),
                          os.path.join(here, "hdfr-bundle.tgz")) if os.path.exists(c)]
    return cands[0] if cands else None

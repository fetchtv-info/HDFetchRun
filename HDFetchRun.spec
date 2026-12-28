# -*- mode: python ; coding: utf-8 -*-
"""One-file Windows build.

Contains the payloads, the wizard's static files and the install bundle, so the
shipped exe needs nothing beside it. uac_admin embeds a requireAdministrator
manifest: ports 53/80/443 and the firewall rules need it, and asking once at
launch beats failing halfway through.
"""
import os
import sys

datas = [
    ("payloads", "payloads"),
    (os.path.join("hdfi", "web"), os.path.join("hdfi", "web")),
]
# No bundle: the installer takes one from the operator (drop it on the UI, or
# --bundle on the command line). hdfr's release artifact is built and versioned
# in the hdfr repo, so the two projects can move independently.

hidden = [
    "cryptography.hazmat.backends.openssl",
    "cryptography.hazmat.primitives.asymmetric.rsa",
]

# The window is optional: without pywebview the launcher opens a browser tab
# instead, so a build that cannot bundle it still works.
import importlib.util
if importlib.util.find_spec("elftools"):
    hidden += ["elftools", "elftools.elf.elffile", "elftools.dwarf.dwarfinfo"]
else:
    print("NOTE: pyelftools not installed - the version gate cannot analyse play")

if importlib.util.find_spec("webview"):
    hidden += [
        "webview",
        "webview.platforms.edgechromium",
        "clr_loader",
    ]
else:
    print("NOTE: pywebview not installed - the exe will open a browser tab")

a = Analysis(
    ["run_installer.py"],
    pathex=[],
    binaries=[],
    datas=datas,
    hiddenimports=hidden,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    # Note: no "email" here. cryptography imports email.message and friends, so
    # excluding it builds an exe that dies on first import of the TLS module.
    excludes=["tkinter", "unittest", "pydoc"],
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=None)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="HDFetchRun-Installer",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,            # windowed: output goes to installer.log
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    uac_admin=True,           # requireAdministrator
)

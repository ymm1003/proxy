# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for Windows x64 single-file executable."""

a = Analysis(
    ["main.py"],
    pathex=[],
    binaries=[],
    datas=[("socks5/static/index.html", "socks5/static")],
    hiddenimports=["asyncio.proactor_events", "asyncio.windows_utils"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=None,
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
    name="Socks5Proxy-win64",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
)

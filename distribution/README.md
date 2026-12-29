<!-- SPDX-FileCopyrightText: 2026 movblock -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# PhantomLoaderQQNT offline installer

This Windows 11 x64 bundle installs PhantomLoaderQQNT 1.2.4 for QQNT 9.9.39-56063, with LiteLoader API compatibility 5.2.1 and native API version 1. Installation, update, launch, removal and local capture reporting run as native Rust executables.

Follow the [release verification guide](https://github.com/mlbv/PhantomLoaderQQNT/blob/main/docs/releases.md) before using a downloaded bundle.

## Install and launch

Close QQ and extract the archive into a directory separate from the QQ installation and plugin profile. Double-click `PhantomLoader.exe` to install with Windows UAC, or run these commands in a terminal:

~~~text
PhantomLoader.exe install --check-only
PhantomLoader.exe install --elevate
~~~

The installer discovers QQ through Tencent's registry entries and the Windows Program Files folder. It uses the Windows Desktop and Local AppData folders, including redirected locations. Select custom locations with absolute paths:

~~~text
PhantomLoader.exe install --elevate --qq-root "C:\Program Files\Tencent\QQNT" --profile-directory "D:\LiteLoaderQQNT_data"
~~~

Other path options are `--install-directory`, `--desktop-directory` and `--bundle-directory`. The default runtime directory is `PhantomLoaderQQNT` beneath the QQ root; the default profile is `%LOCALAPPDATA%\PhantomLoaderQQNT\profile`. The desktop and installation parent must already exist. `--elevate` requests administrator access for installation or removal. `--check-only` validates without changing files, requesting elevation or starting QQ.

For a portable installation beneath the QQNT root, omit the desktop shortcut and keep the profile beside the runtime:

~~~text
PhantomLoader.exe install --portable --qq-root "D:\Tencent\QQNT"
~~~

Portable mode uses `PhantomLoaderQQNT` for the runtime and `PhantomLoaderQQNT-data` for the profile, stores no absolute paths in its installation receipt, and derives the bootstrap paths from its own location. Copy or move the QQNT directory to another path, drive or computer and launch `PhantomLoaderQQNT\PhantomLoader.exe launch` there. `--portable` cannot be combined with the directory override options.

Installation checks the exact QQ version selectors and file fingerprints in `profile.json`, saves the original package as `original-package.bin` and installs a bootstrap through the package entry point. It creates the **QQNT (PhantomLoader)** shortcut, which launches the installed native executable. The mandatory native payload applies the profiled verifier and wrapper inspection patches before normal wrapper initialization.

The profile accepts selector base/build pairs `9.9.37-54395`/`54395`, `9.9.38-54985`/`54985`, `9.9.38-55173`/`55173`, `9.9.38-55723`/`55723` and `9.9.39-56063`/`56063` with their recorded executable fingerprints, including the official 9.9.38-55723 installer root launcher. A staged update to an unsupported version is skipped by clearing `readyVersion`; a pending update installer is refused.

From the installed runtime directory:

~~~text
PhantomLoader.exe launch --check-only
PhantomLoader.exe launch
~~~

Launch verifies the installation receipt and owned files, repairs the derived desktop shortcut and starts QQ through the injector. The desktop shortcut displays errors in a Windows dialog. Repeating installation with the same bundle and paths validates the existing installation.

Start an installed QQNT directly from its path, forwarding remaining arguments to QQ:

~~~text
PhantomLoader.exe "D:\Tencent\QQNT"
PhantomLoader.exe "D:\Tencent\QQNT\QQ.exe" --no-sandbox
PhantomLoader.exe launch --qq-root "D:\Tencent\QQNT" -- --no-sandbox
~~~

When the executable is outside the installed runtime, the default `PhantomLoaderQQNT` runtime beneath that QQNT root is selected; use `--install-directory` for a custom runtime location. Direct launch never changes files and is available without PowerShell. Portable installations skip desktop shortcut creation and repair.

An existing installation is updated in place from a newly extracted bundle:

~~~text
PhantomLoader.exe update --check-only --qq-root "D:\Tencent\QQNT"
PhantomLoader.exe update --qq-root "D:\Tencent\QQNT"
~~~

Close QQ first and extract the replacement bundle separately from the QQNT directory and profile. Update reads the existing receipt, preserves the profile, plugins, settings and captures, replaces the runtime transactionally, restores the old package when switching QQNT profiles, and refreshes the bootstrap and desktop shortcut. Portable mode is inferred from the existing installation; `--portable` only asserts that the existing installation is portable. Use `--install-directory` for a non-default runtime, or run the installed executable with `--bundle-directory <extracted>` as the replacement source. To replace an older script-based installation, run native removal from the new bundle and install with the same `--profile-directory`.

## DLVM capture and reporting

Core capture starts before plugin cleanup and loading. Change `enable_dlvm_capture` in loader settings or `data/LiteLoader/config.json`, then restart QQ through the desktop shortcut.

A matching downloaded task is saved under `data/dlvm_capture/captures` before QQ terminates. The native launcher waits for exit and offers a local report for these outcomes:

| Exit code | Outcome |
| --- | --- |
| 0xD1500001 | Capture saved; QQ terminated. |
| 0xD1500002 | Capture write failed; QQ terminated. |
| 78 | Capture setup failed; QQ terminated. |

The reporter matches captures using the QQ process PID and creation/exit times, preserves the originals and prepares a ZIP under `captures/reports` after confirmation. It opens a prefilled GitHub issue in the browser for manual attachment and submission.

Capture directory paths accept up to 160 UTF-16 code units; the complete `QQNT.dll` path accepts up to 259. Select a shorter profile or QQ path when needed.

## Remove the platform

Close QQ and run from the extracted bundle:

~~~text
PhantomLoader.exe uninstall --check-only
PhantomLoader.exe uninstall --elevate
~~~

Use `--qq-root` and `--install-directory` for custom locations; portable installations also accept their moved `--qq-root`. Removal checks owned files independently of the current QQ version selector. It restores the original package only when the current bytes match the installed modification, then removes the owned bootstrap, shortcut and runtime. Profile data remains available for a later installation. Removal moves the runtime to a sibling directory before deleting it. When removal runs from the installed executable, a native helper deletes the renamed runtime after that executable exits. The completed helper image remains in Windows TEMP for normal system cleanup.

## Bundle and build

`PhantomLoader.exe` supplies installation, update, launch, removal and `verify-bundle`, which checks an extracted inventory against `bundle.json` and the compiled profile without installing. The desktop shortcut uses `PhantomLoaderUI.exe` to start the native CLI without a console window. `payload/` contains the injector and native payload, `loader/` contains runtime sources, `profile.json` specifies target compatibility and `bundle.json` inventories the release. `licenses/` contains redistribution notices. Installed runtimes also contain `state.json` and `original-package.bin`.

From a source checkout, build with the stable Rust MSVC toolchain, Visual Studio x64 C++ build tools, Node.js and PowerShell:

~~~text
npm run build:native
npm run package
~~~

The maintainer build scripts prepare pinned dependencies and emit a versioned directory, ZIP and SHA-256 file under `dist`. `LoaderRoot`, `NativeBuildDirectory` and `OutputDirectory` select build paths; choose a new output directory for each build. The setup, injector, payload and runtime carry the same compatibility profile.

`native/build.ps1 -Diagnostics` and `distribution/build-release.ps1 -Diagnostics` build and package an opt-in local diagnostics collector; both reject the switch in CI, and release archives are built without it.

Software is licensed under GNU LGPL version 3 or later; documentation uses CC BY 4.0. Corresponding source is available through GitHub's **Source code** downloads for the same signed release tag.

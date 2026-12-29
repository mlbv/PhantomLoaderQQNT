<!-- SPDX-FileCopyrightText: 2026 movblock -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Windows distribution

The offline bundle targets Windows 11 x64. Native Rust executables handle installation, update, launch, removal and local incident reporting. The [installer reference](../distribution/README.md) documents commands, custom directories and migration from earlier bundles.

## Installing a release

[Verify the release archive](releases.md), extract it outside the QQ installation and profile, and close QQ. Double-click `PhantomLoader.exe` for installation with Windows UAC, or run:

~~~text
PhantomLoader.exe install --check-only
PhantomLoader.exe install --elevate
~~~

Start QQ through the **QQNT (PhantomLoader)** desktop shortcut. To reuse an existing profile, supply `--profile-directory` during installation. QQ discovery uses Tencent registry entries and Windows known folders; custom paths must be absolute. `PhantomLoader.exe verify-bundle --bundle-directory <extracted>` checks an extracted bundle's inventory, file fingerprints and profile without installing.

For a portable QQNT tree, install with `--portable` and an explicit QQNT root. The runtime lives in `PhantomLoaderQQNT`, the profile lives in `PhantomLoaderQQNT-data`, no desktop shortcut is created, and the bootstrap resolves both paths relative to the QQNT root. Copying or moving that root preserves the installation without exposing absolute paths. `PhantomLoader.exe <QQNT-path> [QQ arguments...]` and `PhantomLoader.exe launch --qq-root <path> -- [QQ arguments...]` start an installed QQNT directly, using `PhantomLoaderQQNT` beneath the root when the invoking executable is outside the runtime.

The bundle's `profile.json` pins the supported current version, accepted base/build pairs and file fingerprints. It accepts QQNT 9.9.39-56063 with selector base/build pairs 9.9.37-54395/54395, 9.9.38-54985/54985, 9.9.38-55173/55173, 9.9.38-55723/55723 or 9.9.39-56063/56063, including the official 9.9.38-55723 installer root launcher fingerprint. Unsupported staged updates are skipped by clearing `readyVersion` before installation or launch; pending update installers are refused. Preflight previews this action without changing the selector.

Installation retains the original package bytes, installs the bootstrap and changes the package entry point. The payload applies the verifier and wrapper inspection patches before normal wrapper initialization. The shortcut points to the native executable and can be recreated from the installation receipt.

## Updating a release

Close QQ and extract the replacement bundle separately from the QQNT directory and profile. Run from the replacement bundle:

~~~text
PhantomLoader.exe update --check-only --qq-root "D:\Tencent\QQNT"
PhantomLoader.exe update --qq-root "D:\Tencent\QQNT"
~~~

Update loads the existing receipt, preserves the profile, plugins, settings and captures, stages and replaces the runtime transactionally, restores the previous package when transitioning QQNT profiles, and refreshes the bootstrap and shortcut. Portable mode is inferred from the existing receipt; `--portable` can assert it. Use `--install-directory` for a non-default runtime, or run the installed executable with `--bundle-directory <extracted>`. Older script-based installations still require removal followed by installation.

## Capture and removal

Core DLVM capture runs before plugin loading and has its own setting in `data/LiteLoader/config.json`. A captured program terminates QQ before protected execution resumes. The native launcher matches capture files to the exited process PID and lifetime, then offers a local report ZIP and prefilled GitHub issue for manual submission. Original captures remain in the profile. The complete capture directory accepts at most 160 UTF-16 code units; the QQNT.dll path accepts fewer than 260.

Run `PhantomLoader.exe uninstall --check-only` followed by `PhantomLoader.exe uninstall --elevate` from the extracted bundle. Removal validates ownership independently of QQ's current selector and restores the package when it still matches the installed modification. Plugins, settings and captures remain in the profile. Native removal also reads receipts from earlier script-based installations; reinstall with the same profile path afterwards. Portable removal works after moving the QQNT root by running the installed executable or supplying `--qq-root`. Installed self-removal completes through a native helper after the parent exits, leaving the completed helper in Windows TEMP for system cleanup.

## Building the bundle

Install stable Rust MSVC, Visual Studio x64 C++ build tools, Node.js and PowerShell for the maintainer build scripts:

~~~text
npm run build:native
npm run package
~~~

The native workspace builds `phantomloader-setup.exe`, the GUI desktop launcher, the injector and the payload. Packaging names the setup entry point `PhantomLoader.exe` and the desktop launcher `PhantomLoaderUI.exe`. Packaging validates their profile contract, copies runtime sources and license notices, verifies the native bundle inventory with `PhantomLoader.exe verify-bundle`, and creates a versioned ZIP and SHA-256 file under `dist`. The release builder accepts `-LoaderRoot`, `-NativeBuildDirectory` and `-OutputDirectory` overrides.

`native/build.ps1` and `distribution/build-release.ps1` accept an opt-in `-Diagnostics` switch that compiles and packages a local diagnostics collector. Both reject it when `GITHUB_ACTIONS` is `true`, and release archives omit the diagnostics collector.

Tagged releases are built by [GitHub Actions](../.github/workflows/release.yml). Corresponding source is available through GitHub's **Source code** downloads for the signed release tag. Rebuild the extracted source with the commands above and install the resulting bundle normally. [Release verification](releases.md) describes PGP signatures, archive checksums and provenance.

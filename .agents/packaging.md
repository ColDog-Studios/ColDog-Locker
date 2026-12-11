# Local Packaging

ColDog Locker packages are built from the current MSBuild version metadata in `Directory.Build.props`. The installer projects inherit that metadata at build time, so package names and metadata follow the same `Version`, `FileVersion`, `InformationalVersion`, and `AssemblyVersion` values used by the app.

Release automation passes the computed release version with `-p:Version=<release-version>` so prerelease sequence tags, package names, and the app-reported version stay aligned. Local package builds can use the same property override when validating a release candidate.

## Supported Packages

| OS | Format | Architectures | Install scope |
| --- | --- | --- | --- |
| Windows | `.msi` through WiX | `x64`, `arm64` | Per-machine only |
| Windows | `.exe` setup bundle through WiX Burn | `x64`, `arm64` | Per-machine only |
| Linux | `.deb` | `x64`, `arm64` | System package |
| Linux | `.rpm` | `x64`, `arm64` | System package |
| macOS | `.pkg` through `pkgbuild` | `x64`, `arm64` | System package |

macOS packages are unsigned and unnotarized because the project does not currently have Apple code-signing credentials. Gatekeeper warnings are expected, but macOS remains part of the supported package matrix.

The active package contents are:

- `ColDogLocker.Cli` as `cdlocker` / `cdlocker.exe`.
- `ColDogLocker.Avalonia` as `ColDogLocker` / `ColDogLocker.exe`.
- `README.md`, `LICENSE`, `THIRD-PARTY-NOTICES.md`, a generated machine-readable third-party inventory with resolved package versions and SHA-512 hashes, and the shared icon.
- `DOTNET-LICENSE.txt` and `DOTNET-THIRD-PARTY-NOTICES.txt` copied from the exact SDK root used for that package build.
- The `cdlocker(1)` man page on Linux and macOS packages.

Linux DEB/RPM and macOS PKG publish both entry points as framework-dependent, architecture-specific single-file app hosts. The application and its native dependencies are packaged, but the .NET shared runtime is not. Linux declares a `dotnet-runtime-10.0` package dependency. macOS users install the matching Microsoft .NET 10 Runtime separately.

On macOS, the CLI is installed as `/usr/local/bin/cdlocker`, the man page is installed as `/usr/local/share/man/man1/cdlocker.1.gz`, and the GUI is installed as `/Applications/ColDog Locker.app`.

Each installer/package is intentionally a combined app package. The CLI and GUI are not built or distributed as separate installers.

## Prerequisites

- A .NET 10 SDK or newer SDK that supports targeting .NET 10; no exact SDK pin.
- Python 3 for generating the resolved third-party inventory during packaging. Windows uses `python`; Linux/macOS use `python3`.
- WiX 7.0.0 is restored through `WixToolset.Sdk` and NuGet when building Windows installers. The maintainer explicitly authorized its [OSMF EULA](https://wixtoolset.org/osmf/) acceptance for this repository; the installer project passes `AcceptEula=wix7` for local and CI builds.
- A Windows host for `.msi` and `.exe` setup bundles; WiX restores on Linux but Windows installer build execution is Windows-only.
- `ar`, `tar`, and `gzip` for `.deb`.
- `rpmbuild` for `.rpm`.
- A native or compatible RPM build host for arm64 RPMs.
- A macOS host with Xcode command line tools for `.pkg`; `pkgbuild` is not available on Linux or Windows.

Fedora/RHEL example for RPM tooling:

```bash
sudo dnf install rpm-build
```

Fedora local RPM validation can be done with `rpm` after building the package:

```bash
rpm -qpi artifacts/packages/dist/ColDogLocker-<version>-linux-x64.rpm
rpm -qpl artifacts/packages/dist/ColDogLocker-<version>-linux-x64.rpm
```

For a real install/remove smoke test on Fedora, use a clean machine or VM and run `sudo dnf install ./artifacts/packages/dist/ColDogLocker-<version>-linux-x64.rpm`, then remove it with `sudo dnf remove coldog-locker`.

## Build Commands

Manual CI packaging is available from the `Packages` workflow in GitHub Actions. Automated releases are published by the `Release` workflow on pushes to `main` and by manual dispatch. Both workflows use native x64 and ARM64 runners for installed-package validation; a cross-platform build alone is not accepted as ARM evidence.

The manual `Packages` and automated `Release` workflows include macOS `.pkg` assets alongside Windows and Linux packages.

Windows MSI and setup EXE:

```bash
dotnet build ColDogLocker.Installer.Windows/ColDogLocker.Installer.Windows.wixproj -c Release -p:PackageArchitecture=x64
dotnet build ColDogLocker.Installer.Windows/ColDogLocker.Installer.Windows.wixproj -c Release -p:PackageArchitecture=arm64
```

Windows MSI only:

```bash
dotnet build ColDogLocker.Installer.Windows/ColDogLocker.Installer.Windows.wixproj -c Release -p:PackageArchitecture=x64 -p:BuildSetupBundle=false
dotnet build ColDogLocker.Installer.Windows/ColDogLocker.Installer.Windows.wixproj -c Release -p:PackageArchitecture=arm64 -p:BuildSetupBundle=false
```

Linux DEB:

```bash
dotnet msbuild ColDogLocker.Installer.Linux/ColDogLocker.Installer.Linux.proj -t:Build -p:PackageFormat=deb -p:PackageArchitecture=x64 -p:Configuration=Release
dotnet msbuild ColDogLocker.Installer.Linux/ColDogLocker.Installer.Linux.proj -t:Build -p:PackageFormat=deb -p:PackageArchitecture=arm64 -p:Configuration=Release
```

Linux RPM:

```bash
dotnet msbuild ColDogLocker.Installer.Linux/ColDogLocker.Installer.Linux.proj -t:Build -p:PackageFormat=rpm -p:PackageArchitecture=x64 -p:Configuration=Release
dotnet msbuild ColDogLocker.Installer.Linux/ColDogLocker.Installer.Linux.proj -t:Build -p:PackageFormat=rpm -p:PackageArchitecture=arm64 -p:Configuration=Release
```

Local RPM metadata validation on Fedora:

```bash
rpm -qpi artifacts/packages/dist/ColDogLocker-<version>-linux-x64.rpm
rpm -qpl artifacts/packages/dist/ColDogLocker-<version>-linux-x64.rpm
```

macOS PKG, unsigned:

```bash
dotnet msbuild ColDogLocker.Installer.Mac/ColDogLocker.Installer.Mac.proj -t:Build -p:PackageArchitecture=x64 -p:Configuration=Release
dotnet msbuild ColDogLocker.Installer.Mac/ColDogLocker.Installer.Mac.proj -t:Build -p:PackageArchitecture=arm64 -p:Configuration=Release
```

In practice, run MSI builds on Windows, Linux package builds on Linux, and macOS package builds on macOS. RPM arm64 builds need an arm64 RPM-capable runner or build environment; an x64 Fedora host may reject `aarch64` package builds as an incompatible build architecture.

Expected package output:

```text
artifacts/packages/dist/ColDogLocker-<version>-win-x64.msi
artifacts/packages/dist/ColDogLocker-<version>-win-arm64.msi
artifacts/packages/dist/ColDogLocker-<version>-win-x64-setup.exe
artifacts/packages/dist/ColDogLocker-<version>-win-arm64-setup.exe
artifacts/packages/dist/ColDogLocker-<version>-linux-x64.deb
artifacts/packages/dist/ColDogLocker-<version>-linux-arm64.deb
artifacts/packages/dist/ColDogLocker-<version>-linux-x64.rpm
artifacts/packages/dist/ColDogLocker-<version>-linux-arm64.rpm
artifacts/packages/dist/ColDogLocker-<version>-macos-x64.pkg
artifacts/packages/dist/ColDogLocker-<version>-macos-arm64.pkg
```

Publish output, staging trees, generated Debian control files, and generated RPM specs are under `artifacts/packages/`.

The checked-in `packaging/third-party-components.json` is a component/license catalog whose names must exactly match the restored Services and Avalonia `obj/project.assets.json` graphs. `python3 .github/scripts/release_manifest.py --check-only` verifies coverage and rejects conflicting resolved versions or hashes; test and release CI run that check. Packaging generates the inventory with resolved versions and hashes, so version-only updates need no catalog edit. A real local DEB content inspection should show all five license/notice/inventory files under `/opt/coldog-locker`.

DEB and RPM construction normalizes archive order, ownership and timestamps from `SOURCE_DATE_EPOCH`. Package and release CI build each x64 and ARM64 Linux package twice and require byte-for-byte equality before upload. Current Windows and macOS package tools are not treated as reproducible; checksums and GitHub artifact attestations identify their exact released bytes.

## Windows Installer Behavior

The MSI installs per-machine under:

```text
C:\Program Files\ColDog Studios\ColDog Locker\
```

It adds that install directory to the machine `PATH`, which exposes `cdlocker.exe` as `cdlocker` from new command prompts after installation.

The MSI is framework-dependent and requires the .NET 10 Runtime for the target architecture. If the runtime is missing, direct MSI installation is blocked with a link to the .NET 10 download page.

The setup EXE is the recommended Windows installer for normal users. It checks for the .NET 10 Core Runtime, downloads and installs the pinned Microsoft runtime package if needed, then launches the MSI UI. The EXE does not embed the .NET runtime, so its size stays close to the MSI plus bootstrapper overhead. Update `DotNetRuntimeVersion`, `DotNetRuntimeDownloadUrl`, `DotNetRuntimeSha512`, and `DotNetRuntimeSize` in `ColDogLocker.Installer.Windows/ColDogLocker.Installer.Windows.wixproj` when moving to a newer .NET 10 runtime package.

The desktop shortcut is an MSI feature selected by default and targets the installing user's desktop through `DesktopFolder`; it is not placed in `Public\Desktop`. The installer UI still lets the user clear the checkbox.

The Start Menu shortcut is installed by default.

User data preservation is the default. The current `WixUI_InstallDir` flow has no user-data cleanup checkbox; the `RemoveUserDataFeature` is an installed supporting feature, not a UI consent mechanism. Explicit standalone uninstall can set `REMOVE_USER_DATA_ON_UNINSTALL=1` to opt in to permanent deletion of settings, logs, the database and all locked/unlocked files in `%USERPROFILE%\Documents\ColDog Locker`. This property must never be supplied by the updater.

The cleanup condition requires `Installed`, full removal, the installed supporting feature and the explicit opt-in value, and excludes `UPGRADINGPRODUCTCODE`. Windows Installer sets that property when removing a product during a major upgrade ([Microsoft reference](https://learn.microsoft.com/en-us/windows/win32/msi/upgradingproductcode)). Source/XML checks do not replace Windows MSI execution: validate preservation during install, repair, upgrade and ordinary uninstall, and deletion only during an explicit standalone opt-in uninstall in an isolated Windows profile. Existing installed MSIs retain their old custom-action conditions; a new package cannot retroactively change those cached packages. Avoid passing the opt-in property when upgrading any older package.

Code signing is not configured.

MSI major upgrades use a stable `UpgradeCode`, so newer package versions replace older versions normally. The MSI `ProductVersion` uses the numeric base version because Windows Installer does not accept semantic prerelease labels. Same-version major upgrades are enabled so a prerelease and stable package with the same numeric base version can still replace each other.

## Linux Package Layout

Linux packages install root-owned app files under:

```text
/opt/coldog-locker/
```

The CLI command is exposed through:

```text
/usr/bin/cdlocker -> /opt/coldog-locker/cdlocker
```

Linux desktop application entries are installed under:

```text
/usr/share/applications/coldog-locker.desktop
/usr/share/applications/cdlocker.desktop
```

`coldog-locker.desktop` appears as `ColDogLocker` and launches the Avalonia GUI from `/opt/coldog-locker/ColDogLocker`. `cdlocker gui` also falls back to that installed GUI path so the `/usr/bin/cdlocker` command can launch the GUI even when invoked through the package-manager command link. `cdlocker.desktop` appears as `cdlocker` and opens the terminal interface with `cdlocker tui` so desktop users can see that the CLI/TUI entrypoint is installed.

The desktop icon is installed under:

```text
/usr/share/icons/hicolor/256x256/apps/coldog-locker.png
```

The CLI man page is installed under:

```text
/usr/share/man/man1/cdlocker.1.gz
```

The app currently stores runtime data per user through .NET `LocalApplicationData`. On Linux, that normally resolves under the user's local data area, for example:

```text
~/.local/share/ColDog Studios/ColDog Locker/
```

The default locker parent directory remains the user's documents folder as defined by `AppPaths.CdlDir`. The packages do not create `/etc/coldog-locker` or `/var/lib/coldog-locker` because the current app does not read system-wide config or shared state.

Package removal and Debian purge preserve all per-user app data. There is no purge script deleting unused system directories. The package owns only its installed application resources.

On Fedora, use `rpm -qpi` and `rpm -qpl` to validate RPM metadata and installed paths without installing it. Use a clean machine or VM for real `sudo dnf install` / `sudo dnf remove` smoke tests.

The updater installs verified Linux packages by selecting the package family from platform detection or the downloaded file extension. Debian-family packages use `apt-get`, `apt`, or `dpkg`. RPM-family packages use `dnf`, `yum`, `zypper`, or `rpm`. Linux updates intentionally remove the existing `coldog-locker` package before installing the verified package because Fedora/RPM testing showed local package replacement can require an uninstall-first flow, and the DEB path mirrors that conservative behavior until clean Debian/Ubuntu VM testing proves direct replacement is safe. Non-root installs prefer `pkexec` when a graphical authentication session is available, then fall back to `sudo`, then `pkexec`.

## macOS Package Layout

The macOS `.pkg` is unsigned and unnotarized. It installs system-wide and may trigger Gatekeeper warnings or require manual approval on first launch.

The GUI app bundle is installed under:

```text
/Applications/ColDog Locker.app
```

The CLI command is installed under:

```text
/usr/local/bin/cdlocker
```

The CLI man page is installed under:

```text
/usr/local/share/man/man1/cdlocker.1.gz
```

The package installs both the CLI and Avalonia GUI together. `cdlocker gui` launches `/Applications/ColDog Locker.app/Contents/MacOS/ColDogLocker`.

The `.pkg` format does not provide a native uninstall checkbox. Remove the macOS package files manually:

```bash
sudo rm -rf "/Applications/ColDog Locker.app"
sudo rm -f /usr/local/bin/cdlocker
```

## Native dependencies

DEB and RPM packages require the separately serviced `dotnet-runtime-10.0` package and retain explicit native dependencies (glibc, C++/GCC runtime, zlib, OpenSSL 3, ICU, certificates and time-zone data) and X11/font dependencies. RPM uses shared-library capabilities rather than distro-specific package names; ICU versions are alternatives because the runtime resolves compatible ICU dynamically. Single-file embedded native libraries cannot be discovered by normal RPM ELF scanning, so explicit declarations are required.

The declarations follow [Avalonia Linux deployment](https://docs.avaloniaui.net/docs/deployment/linux) and [.NET Linux dependencies](https://learn.microsoft.com/en-us/dotnet/core/install/linux-scripted-manual). Clean-container/VM installation still needs to validate each advertised distro and architecture. X11/XWayland must be available for the desktop UI; a container without a display can only validate CLI behavior unless an X server is started.

## Disposable installed-package checks

The manual Packages and automated Release workflows define native Windows x64/ARM64, Linux x64/ARM64 and macOS x64/ARM64 checks. Defining a job is not execution evidence; inspect the installed-package job logs for the revision being released.

`linux_installed_e2e.sh` runs as root only inside a disposable Ubuntu 24.04 or Fedora 43 container. Mount exactly one matching architecture/format package under `/packages` and scripts under `/review-scripts`, then pass `deb x64`, `rpm x64`, `deb arm64` or `rpm arm64`. It resolves dependencies, creates an unprivileged user, runs the current CLI E2E suite, checks GUI startup under Xvfb, reinstalls and removes while verifying a user marker survives. Run ARM64 on a native ARM64 host.

`windows_installed_e2e.ps1` checks setup/runtime bootstrap, native process architecture, CLI, GUI startup, baseline major upgrade, downgrade refusal, repair, reinstall and removal preservation; explicit user-data cleanup is tested only in an isolated profile. `macos_installed_e2e.sh` checks PKG install, architecture, CLI, GUI startup, reinstall and removal preservation. These scripts do not prove actual screen-reader speech, Gatekeeper/SmartScreen UX or complete GUI interaction; those remain manual.

Combined packages install CLI, TUI and GUI together. Musl RID support is a source-publish option, not a advertised DEB/RPM/musl graphical package guarantee. Avoid duplicating this layout in another distribution-plan file.

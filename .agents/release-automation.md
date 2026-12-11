# Release Automation

Release automation is wired through `.github/workflows/release.yml`.

Current policy:

- Pushes to `main` publish an automated release.
- Other branches do not publish releases automatically. The Packages workflow validates installer changes on pull requests targeting `main` without publishing a release.
- `workflow_dispatch` can run the same release flow manually.
- The active public `Main Branch Rules` ruleset protects the default branch from deletion, requires a pull request, requires test contexts including `Test Summary`, and enforces CodeQL results.
- Package signing on every platform, including macOS notarization, is explicitly deferred by the maintainer. Packages remain unsigned; checksums and the release manifest do not authenticate a publisher.
- `conventional-changelog` generates release notes from Conventional Commit messages so the app can render the release markdown through update checks.
- Release note sections are configured in `.github/conventional-changelog.config.mjs`.

## Version And Tags

The workflow reads `Version` from `Directory.Build.props`.

If `Version` contains a prerelease label, the workflow checks existing GitHub releases and remote tags, then uses the next sequence number for that base version and label:

```text
v<major>.<minor>.<patch>-<alpha|beta|rc>.<sequence>
```

For example, if no existing `0.8.0-alpha` release exists, `0.8.0-alpha` becomes:

```text
v0.8.0-alpha.1
```

If `v0.8.0-alpha.1` and `v0.8.0-alpha.2` already exist, the next release becomes `v0.8.0-alpha.3`.

Only `alpha`, `beta`, and `rc` prerelease labels are accepted by the automated metadata step. If `Version` is stable-shaped, the release tag uses that version directly and the workflow fails if the tag already exists:

```text
v0.8.0
```

GitHub release classification is label-specific:

- Stable versions with no suffix are full releases and are explicitly marked latest.
- `alpha`, `beta`, and `rc` versions are published as prereleases and explicitly marked not latest.
- The stable client independently rejects draft, prerelease-flagged, and semantically prerelease builds, including older RCs incorrectly marked latest.

Automated package builds override the MSBuild `Version` value with the computed release version. Package filenames, package metadata, and the generated `AppInfo.SemanticVersion` value inside the app therefore match the GitHub release tag used by update checks.

## Automated Flow

For `main` and manual dispatch:

1. Check out the triggering commit.
2. Read `Version` from `Directory.Build.props`.
3. Restore, build, and test the CLI, Core, Services, and Avalonia test projects in `Release`.
4. Publish the CLI and run the CLI E2E workflow against the published binary.
5. Build Windows x64 and arm64 `.msi` plus setup `.exe` installers.
6. Build Linux x64 and arm64 `.deb` packages.
7. Build Linux x64 and arm64 `.rpm` packages.
8. Build unsigned macOS x64 and arm64 `.pkg` packages.
9. On native x64 and ARM64 runners, rebuild each Linux package and require byte identity, then validate it in clean Ubuntu 24.04 or Fedora 43 containers (architecture, installed CLI E2E, GUI startup, reinstall, uninstall).
10. Download package artifacts and generate `SHA256SUMS` plus `release-manifest.json` with the source commit, manifest-generation SDK, artifact sizes/hashes, npm lock contents, central-version-file hash and resolved third-party component inventory. Add the project license and third-party notice/inventory as release assets.
11. Create a signed GitHub artifact attestation over every subject in `SHA256SUMS` using the workflow's short-lived OIDC identity. Verify a downloaded artifact with `gh attestation verify <artifact> --repo ColDog-Studios/ColDog-Locker`.
12. Generate release notes using the npm lock file and `conventionalcommits` preset.
13. Create the release and upload installers, checksums, and manifest.

The release job alone uses `contents: write` so it can create tags and GitHub Releases. It also has `id-token: write` and `attestations: write` for short-lived signed provenance; build jobs retain read-only repository permission.

In both Packages and Release, the Windows native service-test step sets `COLDOG_LOCKER_DATA_HOME` under `RUNNER_TEMP` so it can run before installer validation without creating application data in the installer test account's normal profile. The installed Windows validation still requires those profile paths to be absent before it starts. The macOS validator records the installed GUI executable's identity and Mach-O loader details after installation, before launching it, and after a launch failure.

## Main Branch Protection

The public GitHub API confirmed an active `Main Branch Rules` ruleset on the default branch on 2026-09-25. It currently:

- prevents branch deletion;
- requires a pull request;
- requires `Test Summary` and the listed Windows/Linux/macOS unit and CLI E2E contexts; and
- enforces CodeQL high-or-higher security alerts and error-level analysis results.

The ruleset does not currently require a branch to be up to date before merging. Enable strict required-status-check behavior if stale-base merges are not acceptable. Keep `Test Summary` required because it fails unless the dependency audit and every unit/CLI matrix dependency succeed.

The dependency audit restores with NuGet security warnings `NU1901` through `NU1904` promoted to errors, then prints the full direct and transitive vulnerability report.

## Current Package Build Entrypoints

Windows MSI and setup EXE:

```powershell
dotnet build ColDogLocker.Installer.Windows/ColDogLocker.Installer.Windows.wixproj -c Release -p:PackageArchitecture=x64 -p:Version=<release-version>
dotnet build ColDogLocker.Installer.Windows/ColDogLocker.Installer.Windows.wixproj -c Release -p:PackageArchitecture=arm64 -p:Version=<release-version>
```

Linux DEB/RPM:

```bash
dotnet msbuild ColDogLocker.Installer.Linux/ColDogLocker.Installer.Linux.proj -t:Build -p:PackageFormat=deb -p:PackageArchitecture=x64 -p:Configuration=Release -p:Version=<release-version>
dotnet msbuild ColDogLocker.Installer.Linux/ColDogLocker.Installer.Linux.proj -t:Build -p:PackageFormat=deb -p:PackageArchitecture=arm64 -p:Configuration=Release -p:Version=<release-version>
dotnet msbuild ColDogLocker.Installer.Linux/ColDogLocker.Installer.Linux.proj -t:Build -p:PackageFormat=rpm -p:PackageArchitecture=x64 -p:Configuration=Release -p:Version=<release-version>
dotnet msbuild ColDogLocker.Installer.Linux/ColDogLocker.Installer.Linux.proj -t:Build -p:PackageFormat=rpm -p:PackageArchitecture=arm64 -p:Configuration=Release -p:Version=<release-version>
```

macOS PKG, unsigned:

```bash
dotnet msbuild ColDogLocker.Installer.Mac/ColDogLocker.Installer.Mac.proj -t:Build -p:PackageArchitecture=x64 -p:Configuration=Release -p:Version=<release-version>
dotnet msbuild ColDogLocker.Installer.Mac/ColDogLocker.Installer.Mac.proj -t:Build -p:PackageArchitecture=arm64 -p:Configuration=Release -p:Version=<release-version>
```

## Release Validation

After the release is published:

1. Confirm all expected Windows, Linux, and macOS assets plus `LICENSE`, `THIRD-PARTY-NOTICES.md`, and `THIRD-PARTY-COMPONENTS.json` are attached.
2. Confirm GitHub shows digest metadata for package assets.
3. Confirm `cdlocker update` renders the generated Conventional Commit release notes when the app is on the matching update channel.
4. Confirm `cdlocker update --download` downloads and verifies the matching package. On Windows, this should be the `.msi` asset when both `.msi` and setup `.exe` assets are attached. On macOS, it should select the matching `.pkg` and open Installer.
5. Test installers on clean Windows, Linux, and macOS machines or VMs before treating the release as broadly usable.

## Dependency and SDK policy

Workflow actions use immutable commit references. Local builds use the installed .NET SDK without `global.json`; CI requests `10.0.x`. Projects still target .NET 10. The maintainer deliberately removed NuGet locks and locked restore to avoid SDK coupling and Dependabot's reported multi-project/central-management lock-refresh issue. `Directory.Packages.props` still controls direct and selected compatible transitive versions. Single-file compatibility analysis remains enabled during ordinary builds and publishing.

Dependabot checks NuGet, GitHub Actions and the npm release-note dependencies under `/.github` weekly. npm retains `package-lock.json` and installs through `npm ci --ignore-scripts`. Do not reintroduce exact SDK selection or NuGet locks as incidental maintenance.

`packaging/third-party-components.json` is the curated component/license catalog, not a version lock. After restoring the production projects, `release_manifest.py --check-only` checks component coverage. Version-only updates need no catalog edit. A new or removed component requires a license/scope review and catalog update. About uses the catalog without hard-coded package versions.

Each installer invokes `release_manifest.py --inventory-output <path>` after publishing to record the resolved production package versions and SHA-512 hashes from `project.assets.json`. Python 3 is required for packaging. The release job restores production dependencies before generating its inventory; `manifestDotnetSdk` records the SDK used for that manifest, not a claim that independently built artifacts all used an identical SDK. NuGet inputs are no longer frozen across SDK/feed changes. The manifest retains npm's lock, the central version file hash and the generated inventory.

SkiaSharp/HarfBuzzSharp follow Avalonia's compatible dependency graph rather than forcing unrelated standalone major versions. WiX 7.0.0 is enabled with explicitly authorized maintainer EULA acceptance in the installer project.

Build metadata records a source revision, not the current clock. Linux package archives normalize ordering, ownership and timestamps through `SourceDateEpoch`; repeated-package comparison is enforced within each native package job. Different SDKs need not produce byte-identical packages. WiX generates random MSI package codes and current summary timestamps, so Windows installer byte identity is not claimed. macOS package byte identity also remains unverified. The JSON release manifest is unsigned metadata, while GitHub's artifact attestation binds release subjects to workflow identity and source revision. It does not replace platform code signing. Notices and generated component inventory ship in each installer and as release assets.

## Security incident and release rollback

Handle vulnerability reports in a private GitHub security advisory. Record the affected source revision, package names, release-manifest digests, archive/database format versions and reproduction evidence before changing public assets. If a published artifact may be compromised, remove that artifact from distribution, publish a visible warning and prepare a higher-version replacement from reviewed source. Do not silently replace an asset under the same filename or digest.

Use a forward security release. Prerelease format changes can make downgrade unsafe, and the updater has no transactional application rollback. Release notes and the advisory must identify affected versions, whether users should unlock/export first, any database/archive compatibility boundary, recovery steps, and the new asset digests. Run the full source suite, crash-boundary harness, package inventory check and native install/update matrix before restoring normal publication. Rotate any exposed repository, signing or package credentials and replace compromised action/tool pins before rebuilding.

After publication, verify the public assets and digests independently, confirm the update client selects the fixed release, and update the advisory with remediation and disclosure timing. Preserve evidence and withdrawn artifacts in restricted storage for investigation; do not leave known-vulnerable packages available merely to support downgrade.

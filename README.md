<a id="readme-top"></a>

<!-- PROJECT SHIELDS -->

[![Stable Release][stable-release-shield]][stable-release-url]
[![Unstable Release][unstable-release-shield]][unstable-release-url]
[![Downloads][downloads-shield]][downloads-url]
[![Tests][tests-shield]][tests-url]
[![Issues][issues-shield]][issues-url]
[![Stargazers][stars-shield]][stars-url]
[![License][license-shield]][license-url]

<br />
<div align="center">
  <a href="https://github.com/ColDog-Studios/ColDog-Locker">
    <img src="resources/cdlIcon.ico" alt="Logo">
  </a>

<h1 align="center">ColDog Locker</h1>

  <p align="center">
    ColDog Locker is a desktop app for securely locking, unlocking, and managing encrypted file lockers.
    <br />
    <a href="https://github.com/ColDog-Studios/ColDog-Locker/tree/main/docs"><strong>Explore the docs »</strong></a>
    <br />
    <br />
    <a href="https://github.com/ColDog-Studios/ColDog-Locker/issues/new?labels=bug&template=bug_report.yml">Report Bug</a>
    ·
    <a href="https://github.com/ColDog-Studios/ColDog-Locker/issues/new?labels=enhancement&template=feature_request.yml">Request Feature</a>
  </p>
</div>

<details>
  <summary>Table of Contents</summary>
  <ol>
    <li>
      <a href="#about-the-project">About The Project</a>
      <ul>
        <li><a href="#built-with">Built With</a></li>
      </ul>
    </li>
    <li>
      <a href="#getting-started">Getting Started</a>
      <ul>
        <li><a href="#prerequisites">Prerequisites</a></li>
        <li><a href="#building-from-source">Building from Source</a></li>
      </ul>
    </li>
    <li><a href="#usage">Usage</a></li>
    <li><a href="#roadmap">Roadmap</a></li>
    <li><a href="#contributing">Contributing</a></li>
    <li><a href="#license">License</a></li>
    <li><a href="#contact">Contact</a></li>
    <li><a href="#third-party-libraries">Third-Party Libraries</a></li>
  </ol>
</details>

## About The Project

ColDog Locker is a desktop app for securely locking, unlocking, and managing encrypted file lockers.
It was created by Collin 'ColDog' Laney on 11/17/21 for a security project in Cybersecurity class.

> [!NOTE]
> ColDog Locker is still in development.
> Automated prerelease assets are available from GitHub Releases for validation, but they are not treated as fully supported stable releases yet. Keep independent, tested backups: concurrent file changes and interrupted operations still carry data-loss risks. See [Backup and Recovery](docs/backup-and-recovery.md). Breaking prerelease changes are permitted; this build accepts archive format version 2 only. Export files and back up before upgrading from older formats.

> [!WARNING]
> Windows and macOS packages are unsigned. Windows SmartScreen or macOS Gatekeeper may display a warning because the project does not currently have code-signing certificates.

Native Windows, macOS, and ARM64 launch validation is still incomplete. Review [Platform and Storage Support](docs/platform-support.md) before installing or choosing a locker location.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

### Built With

- [![.Net][.Net-shield]][.Net-url]
- [![C#][C#-shield]][C#-url]

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Getting Started

Prerelease installer assets are published from `main` on GitHub Releases for Windows, Linux, and macOS. Installed apps require the matching .NET 10 Runtime; see [Platform and Storage Support](docs/platform-support.md) for how to install it. You can also build from source following the instructions below.

### Prerequisites

- [![.Net][.Net-shield]][.Net-url] .NET 10 SDK or a newer SDK that supports targeting .NET 10

```bash
dotnet --version
```

### Building from Source

1. Clone the repository

```bash
git clone https://github.com/ColDog-Studios/ColDog-Locker.git
```

2. Navigate to the project directory

```bash
cd ColDog-Locker
```

3. Restore dependencies

```bash
dotnet restore
```

4. Build the project

```bash
dotnet build
```

5. Run the project

```bash
dotnet run --project ColDogLocker.Cli
```

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Usage

ColDog Locker is a desktop app for securely locking, unlocking, and managing encrypted file lockers.

> [!NOTE]
> To run a CLI command from source, use `dotnet run --project ColDogLocker.Cli -- <command>`. Installed packages provide `cdlocker <command>`.
> On Windows, the compiled executable is `cdlocker.exe`; on Linux and macOS it is `cdlocker`.

### Interactive Modes

- **GUI (Graphical User Interface)**: Run `cdlocker gui` for the Avalonia graphical interface.
- **TUI (Terminal User Interface)**: Run `cdlocker tui` for an interactive terminal menu

### Command-Line Interface

For scripting, automation, and quick operations, use the CLI commands:

#### Locker Commands

```bash
# Create a new locker
cdlocker new <name> [--path <path>] [--password <pass>]

# Lock a locker (encrypt and hide)
cdlocker lock <name> [--password <pass>]

# Unlock a locker (decrypt and unhide)
cdlocker unlock <name> [--password <pass>]

# List all lockers
cdlocker list [--locked | --unlocked]

# Show locker status
cdlocker status <name>

# Remove a locker
cdlocker remove <name> [--force] [--delete]
```

#### Locker Management

```bash
# Change locker password
cdlocker change-password <name>

# Check locker/archive consistency (no password-based authentication)
cdlocker verify <name>

# Edit registration without moving files, or open its folder
cdlocker edit <name> [--name <new-name>] [--location <existing-directory>]
cdlocker open <name>
```

#### Settings & Database

```bash
# View or modify settings
cdlocker settings [<key> [<value>]]

# Optimize database
cdlocker db-vacuum

# Show database information
cdlocker db-info
```

#### Help & Version

```bash
# Display help
cdlocker help [command]

# Show version
cdlocker --version

# Show licenses and third-party acknowledgements
cdlocker about
```

See the [CLI Reference](docs/cli-reference.md) for the complete command and settings list. For backup, standalone archive extraction and interrupted-operation recovery, follow [Backup and Recovery](docs/backup-and-recovery.md).

### Quick Examples

```bash
# Create a locker with automatic password prompt
cdlocker new MySecrets

# Create a locker at specific path
cdlocker new Docs --path "C:\Sensitive\Documents"

# Lock a locker
cdlocker lock MySecrets

# List only locked lockers
cdlocker list --locked

# Remove locker and delete its contents
cdlocker remove OldLocker --force --delete

# Check locker/archive consistency
cdlocker verify MySecrets
```

> [!TIP]
> For detailed command documentation, use `cdlocker help <command>` or check the `/docs` folder.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Roadmap

See the [open issues](https://github.com/ColDog-Studios/ColDog-Locker/issues) for a full list of proposed features (and known issues).

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Contributing

ColDog Locker is free software under the GNU GPLv3. Public contributions are not broadly accepted yet, but feedback and bug reports are always welcome!

If you encounter a bug or have a suggestion for improvement:

1. Open an issue with the appropriate tag ("bug" or "enhancement")
2. Provide detailed information about the issue or suggestion
3. The ColDog Studios team will review and respond

For business inquiries or collaboration opportunities, please contact us directly.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## License

ColDog Locker is free software licensed under the GNU General Public License v3.0. Copyright © 2026 ColDog Studios.

See [LICENSE](LICENSE) for the full terms and conditions of the GNU GPLv3.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- CONTACT -->

## Contact

ColDog Studios - [@ColDogStudios](https://twitter.com/ColDogStudios) - contact@coldogstudios.com

[![@ColDog5044][twitter-shield]][twitter-cds-url]
[![Collin-Laney][linkedin-shield]][linkedin-cds-url]

Collin Laney (ColDog5044) - [@ColDog5044](https://twitter.com/ColDog5044) - collin.laney@coldogstudios.com

[![@ColDog5044][twitter-shield]][twitter-coldog-url]
[![Collin-Laney][linkedin-shield]][linkedin-coldog-url]

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Third-Party Libraries

Acknowledgements are shown in **Help > About** and `cdlocker about`, in alphabetical order. The [third-party notices](THIRD-PARTY-NOTICES.md) and [component/license catalog](packaging/third-party-components.json) cover native graphics, fonts, icons and SQLite. Each installer includes a generated `THIRD-PARTY-COMPONENTS.json` with resolved package versions and hashes. Notices covering distributed .NET app hosts also ship with every installer.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- MARKDOWN LINKS & IMAGES -->

[stable-release-shield]: https://img.shields.io/github/v/release/ColDog-Studios/ColDog-Locker?style=for-the-badge&label=Stable%20Release
[stable-release-url]: https://github.com/ColDog-Studios/ColDog-Locker/releases
[unstable-release-shield]: https://img.shields.io/github/v/release/ColDog-Studios/ColDog-Locker?include_prereleases&style=for-the-badge&label=Latest%20Release
[unstable-release-url]: https://github.com/ColDog-Studios/ColDog-Locker/releases
[downloads-shield]: https://img.shields.io/github/downloads/ColDog-Studios/ColDog-Locker/total.svg?style=for-the-badge
[downloads-url]: https://github.com/ColDog-Studios/ColDog-Locker/releases
[tests-shield]: https://img.shields.io/github/actions/workflow/status/ColDog-Studios/ColDog-Locker/test.yml?style=for-the-badge&label=Tests
[tests-url]: https://github.com/ColDog-Studios/ColDog-Locker/actions/workflows/test.yml
[issues-shield]: https://img.shields.io/github/issues/ColDog-Studios/ColDog-Locker.svg?style=for-the-badge
[issues-url]: https://github.com/ColDog-Studios/ColDog-Locker/issues
[stars-shield]: https://img.shields.io/github/stars/ColDog-Studios/ColDog-Locker.svg?style=for-the-badge
[stars-url]: https://github.com/ColDog-Studios/ColDog-Locker/stargazers
[license-shield]: https://img.shields.io/github/license/ColDog-Studios/ColDog-Locker?style=for-the-badge
[license-url]: https://github.com/ColDog-Studios/ColDog-Locker/blob/main/LICENSE
[github-shield]: https://img.shields.io/badge/github-%23121011.svg?style=for-the-badge&logo=github&logoColor=white
[github-url]: https://github.com/ColDog-Studios
[twitter-shield]: https://img.shields.io/badge/Twitter-%231DA1F2.svg?style=for-the-badge&logo=Twitter&logoColor=white
[linkedin-shield]: https://img.shields.io/badge/linkedin-%230077B5.svg?style=for-the-badge&logo=linkedin&logoColor=white
[twitter-cds-url]: https://twitter.com/ColDogStudios
[linkedin-cds-url]: https://www.linkedin.com/company/coldog-studios
[twitter-coldog-url]: https://twitter.com/ColDog5044
[linkedin-coldog-url]: https://www.linkedin.com/in/collin-laney/
[PowerShell-shield]: https://img.shields.io/badge/PowerShell-%235391FE.svg?style=for-the-badge&logo=powershell&logoColor=white
[PowerShell-url]: https://docs.microsoft.com/en-us/powershell/
[C#-shield]: https://img.shields.io/badge/c%23-%23239120.svg?style=for-the-badge&logo=c-sharp&logoColor=white
[C#-url]: https://docs.microsoft.com/en-us/dotnet/csharp/
[.Net-shield]: https://img.shields.io/badge/.NET-5C2D91?style=for-the-badge&logo=.net&logoColor=white
[.Net-url]: https://dotnet.microsoft.com/

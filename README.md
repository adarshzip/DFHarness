# DFHarness

DFHarness is a local workbench for investigating disk images. Put a computer image and a USB image in the same case, search both, and trace a finding back to the file or event that supports it.

You can work entirely in the browser without an API key. Optional chat can run forensic tools and suggest leads. **Cloud chat can send case data to the provider.** Check your authorization before using it.

## Run it

You need Bash, Python 3.11 or newer, Node.js 20 or newer with npm, and a running Docker engine. Run these commands from the repository root.

```bash
./scripts/start.sh --build-worker
```

The first launch downloads dependencies and builds the forensic worker. Open [the workbench](http://localhost:5173). On later launches use `./scripts/start.sh`. Press Ctrl+C in the terminal to stop the servers.

## Try a case

**Start with sample data.** In a second terminal, run the command below. Refresh the workbench and open `first_case`. Choose a new name if it already exists.

```bash
./scripts/lab.sh demo first_case
```

**Or use your own images.** Choose **New case**, select a local image and check the detected segments. For a split EWF image, select the first `.E01`. Once intake finishes, use **Add evidence** for the next device.

### Are there identical files on both devices?

1. In **Evidence**, note each device ID and check for partial imports.
2. In **Files → Scan directory**, scan the root of each sample volume.
3. Open **Files → Compare**, choose the two devices and select **Compare files**.
4. In the sample, `PLAN.CSV` and `BUDGET.CSV` have the same SHA-256. The two files named `REPORT.TXT` differ. Open the scan records to check both results.

Matching content alone cannot tell you who copied it or in which direction.

The worker mounts evidence read-only and runs without network access. It indexes NTFS, FAT12/16/32 and exFAT, with additional parsers for Windows and selected applications. Protect `cases/` and `lab/`. They can contain extracted files, queries and conversations.

## Guides

- [Investigate a case](docs/investigation.md) · searches, timestamps, citations and exports
- [Intake and recovery](docs/intake.md) · unlisted volumes, interrupted jobs and missing images
- [Artifact reference](docs/artifacts.md) · coverage, tables and parser limits
- [Optional chat](docs/chat.md) · keys, prompts, rate limits and privacy
- [Development and testing](docs/development.md) · architecture, CLI, API and practice lab

[Roadmap](ROADMAP.md) · [Performance measurements](RESOURCE_BASELINE.md) · [Competition study](COMPETITION_SCOPE.md)

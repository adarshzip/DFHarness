"""Typed read-only wrappers around The Sleuth Kit and EZ Tools."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from dfworker.audit import AuditedRunner, CommandResult, sha256_file

EZTOOLS_ROOT = Path("/opt/eztools")
DEFAULT_RECMD_BATCH = EZTOOLS_ROOT / "RECmd" / "BatchExamples" / "Kroll_Batch.reb"
DEFAULT_EVTX_MAPS = EZTOOLS_ROOT / "EvtxECmd" / "Maps"

_MMLS_LINE_RE = re.compile(
    r"^\s*\d+:\s+(?P<slot>\S+)\s+(?P<start>\d+)\s+(?P<end>\d+)\s+(?P<length>\d+)\s+(?P<desc>.*)$"
)
_UNITS_RE = re.compile(r"Units are in (\d+)-byte sectors")
_FS_TYPE_RE = re.compile(r"File System Type:\s*(.+)")
_SECTOR_SIZE_RE = re.compile(r"Sector Size:\s*(\d+)")
_FLS_LINE_RE = re.compile(
    r"^(?P<entry_type>[a-zA-Z0-9/-]+)\s+(?P<deleted>\*\s+)?(?P<inode>[^:\s]+):\s+(?P<name>.+)$"
)

_SKIP_PART_PREFIXES = (
    "meta",
    "-------",
    "unallocated",
    "primary table",
    "extended table",
    "gpt header",
    "partition table",
    "safety table",
)


@dataclass(frozen=True)
class PartitionInfo:
    """Discovered disk partition and detected filesystem metadata."""

    slot: str
    start_sector: int
    byte_offset: int
    length_sectors: int
    fs_type: str
    description: str


@dataclass(frozen=True)
class FlsEntry:
    """Single directory entry parsed from fls output."""

    entry_type: str
    deleted: bool
    inode: str
    name: str

    @property
    def is_dir(self) -> bool:
        return self.entry_type.startswith("d/")


def parse_mmls_output(stdout: str) -> tuple[int, list[dict]]:
    """Parse mmls output into (sector_size, partition_dicts) skipping non-data slots."""
    sector_size = 512
    units_match = _UNITS_RE.search(stdout)
    if units_match:
        sector_size = int(units_match.group(1))

    partitions: list[dict] = []
    for line in stdout.splitlines():
        match = _MMLS_LINE_RE.match(line)
        if not match:
            continue
        slot = match.group("slot")
        desc_clean = match.group("desc").strip()
        desc_lower = desc_clean.lower()
        if slot.lower() == "meta" or set(slot) == {"-"}:
            continue
        if any(desc_lower.startswith(prefix) for prefix in _SKIP_PART_PREFIXES):
            continue
        start_sector = int(match.group("start"))
        length_sectors = int(match.group("length"))
        if length_sectors <= 0:
            continue
        partitions.append(
            {
                "slot": slot,
                "start_sector": start_sector,
                "byte_offset": start_sector * sector_size,
                "length_sectors": length_sectors,
                "description": desc_clean,
            }
        )
    return sector_size, partitions


def detect_fs_type(fsstat_stdout: str) -> tuple[str, int]:
    """Extract normalized filesystem type and sector size from fsstat output."""
    sector_size = 512
    sec_match = _SECTOR_SIZE_RE.search(fsstat_stdout)
    if sec_match:
        sector_size = int(sec_match.group(1))

    fs_match = _FS_TYPE_RE.search(fsstat_stdout)
    if not fs_match:
        return "UNKNOWN", sector_size

    raw_type = fs_match.group(1).strip()
    upper = raw_type.upper()
    if "NTFS" in upper:
        return "NTFS", sector_size
    if "EXFAT" in upper:
        return "exFAT", sector_size
    if "FAT32" in upper:
        return "FAT32", sector_size
    if "FAT16" in upper:
        return "FAT16", sector_size
    if "FAT12" in upper:
        return "FAT12", sector_size
    return raw_type, sector_size


def parse_fls_lines(stdout: str) -> list[FlsEntry]:
    """Parse standard fls output lines into FlsEntry records."""
    entries: list[FlsEntry] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _FLS_LINE_RE.match(line)
        if not match:
            continue
        entries.append(
            FlsEntry(
                entry_type=match.group("entry_type"),
                deleted=bool(match.group("deleted")),
                inode=match.group("inode"),
                name=match.group("name").strip(),
            )
        )
    return entries


def discover_partitions(runner: AuditedRunner, image_path: Path) -> list[PartitionInfo]:
    """Discover partitions with mmls + fsstat, falling back to sector 0 for raw volumes."""
    mmls_res = runner.run("mmls", ["mmls", str(image_path)])
    discovered: list[PartitionInfo] = []

    if mmls_res.exit_code == 0:
        mmls_sector_size, raw_parts = parse_mmls_output(
            mmls_res.stdout.decode("utf-8", errors="replace")
        )
        for part in raw_parts:
            fs_res = runner.run(
                "fsstat",
                ["fsstat", "-o", str(part["start_sector"]), str(image_path)],
            )
            fs_type = "UNKNOWN"
            sector_size = mmls_sector_size
            if fs_res.exit_code == 0:
                fs_type, detected_sector = detect_fs_type(
                    fs_res.stdout.decode("utf-8", errors="replace")
                )
                if detected_sector > 0:
                    sector_size = detected_sector
            discovered.append(
                PartitionInfo(
                    slot=part["slot"],
                    start_sector=part["start_sector"],
                    byte_offset=part["start_sector"] * sector_size,
                    length_sectors=part["length_sectors"],
                    fs_type=fs_type,
                    description=part["description"],
                )
            )
        if discovered:
            return discovered

    # Unpartitioned volume fallback
    fs_res = runner.run("fsstat", ["fsstat", "-o", "0", str(image_path)])
    if fs_res.exit_code == 0:
        fs_type, sector_size = detect_fs_type(fs_res.stdout.decode("utf-8", errors="replace"))
        length_sectors = image_path.stat().st_size // max(sector_size, 1)
        return [
            PartitionInfo(
                slot="0",
                start_sector=0,
                byte_offset=0,
                length_sectors=length_sectors,
                fs_type=fs_type,
                description=f"Raw volume ({fs_type})",
            )
        ]

    return []


def list_directory(
    runner: AuditedRunner,
    image_path: Path,
    start_sector: int,
    inode: str | None = None,
    recursive: bool = False,
) -> tuple[CommandResult, list[FlsEntry]]:
    """Run fls on a partition or specific directory inode."""
    cmd = ["fls", "-o", str(start_sector)]
    if recursive:
        cmd.append("-r")
    cmd.append(str(image_path))
    if inode:
        cmd.append(inode)
    res = runner.run("fls", cmd)
    entries = (
        parse_fls_lines(res.stdout.decode("utf-8", errors="replace"))
        if res.exit_code == 0
        else []
    )
    return res, entries


def list_bodyfile(
    runner: AuditedRunner,
    image_path: Path,
    start_sector: int,
    output_path: Path,
) -> CommandResult:
    """Run fls in bodyfile mode (-r -p -m /) and write output to output_path."""
    cmd = ["fls", "-r", "-p", "-m", "/", "-o", str(start_sector), str(image_path)]
    return runner.run("fls", cmd, output_path=output_path, stdout_to_file=output_path)


def get_inode_metadata(
    runner: AuditedRunner,
    image_path: Path,
    start_sector: int,
    inode: str,
) -> CommandResult:
    """Run istat on a specific inode to inspect timestamps, attributes, and data runs."""
    cmd = ["istat", "-o", str(start_sector), str(image_path), inode]
    return runner.run("istat", cmd)


def extract_inode(
    runner: AuditedRunner,
    image_path: Path,
    start_sector: int,
    inode: str,
    dest_path: Path,
) -> dict:
    """Extract a file or ADS via icat, compute SHA-256, and identify file type."""
    cmd = ["icat", "-o", str(start_sector), str(image_path), inode]
    res = runner.run("icat", cmd, output_path=dest_path, stdout_to_file=dest_path)
    if res.exit_code != 0 or not dest_path.exists():
        return {
            "ok": False,
            "audit_id": res.audit_id,
            "exit_code": res.exit_code,
            "stderr": res.stderr.decode("utf-8", errors="replace"),
        }

    file_res = runner.run("file", ["file", "-b", str(dest_path)])
    file_type = (
        file_res.stdout.decode("utf-8", errors="replace").strip()
        if file_res.exit_code == 0
        else "unknown"
    )
    return {
        "ok": True,
        "audit_id": res.audit_id,
        "local_path": str(dest_path),
        "sha256": sha256_file(dest_path),
        "size_bytes": dest_path.stat().st_size,
        "file_type": file_type,
    }


def _collect_csvs(out_dir: Path) -> list[Path]:
    if not out_dir.exists():
        return []
    return sorted(out_dir.glob("*.csv"))


def run_mftecmd(runner: AuditedRunner, target_path: Path, out_dir: Path) -> tuple[CommandResult, list[Path]]:
    """Run MFTECmd against an extracted $MFT or $J file."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "MFTECmd" / "MFTECmd.dll"
    cmd = ["dotnet", str(dll), "-f", str(target_path), "--csv", str(out_dir)]
    res = runner.run("MFTECmd", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_recmd(
    runner: AuditedRunner,
    hive_path: Path,
    out_dir: Path,
    batch_file: Path | None = None,
    key_path: str | None = None,
) -> tuple[CommandResult, list[Path]]:
    """Run RECmd against a Registry hive file or directory."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "RECmd" / "RECmd.dll"
    cmd = ["dotnet", str(dll)]
    if hive_path.is_dir():
        cmd.extend(["-d", str(hive_path)])
    else:
        cmd.extend(["-f", str(hive_path)])

    if key_path:
        cmd.extend(["--kn", key_path])
    else:
        batch = batch_file or DEFAULT_RECMD_BATCH
        if batch.exists():
            cmd.extend(["--bn", str(batch)])

    cmd.extend(["--nl", "--csv", str(out_dir)])
    res = runner.run("RECmd", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_evtxecmd(runner: AuditedRunner, evtx_dir: Path, out_dir: Path) -> tuple[CommandResult, list[Path]]:
    """Run EvtxECmd across a directory of .evtx logs."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "EvtxECmd" / "EvtxECmd.dll"
    cmd = ["dotnet", str(dll), "-d", str(evtx_dir), "--csv", str(out_dir)]
    if DEFAULT_EVTX_MAPS.exists():
        cmd.extend(["--maps", str(DEFAULT_EVTX_MAPS)])
    res = runner.run("EvtxECmd", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_pecmd(runner: AuditedRunner, prefetch_dir: Path, out_dir: Path) -> tuple[CommandResult, list[Path]]:
    """Run PECmd across a directory of Prefetch (.pf) files."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "PECmd" / "PECmd.dll"
    cmd = ["dotnet", str(dll), "-d", str(prefetch_dir), "--csv", str(out_dir)]
    res = runner.run("PECmd", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_lecmd(runner: AuditedRunner, lnk_dir: Path, out_dir: Path) -> tuple[CommandResult, list[Path]]:
    """Run LECmd across a directory of .lnk files."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "LECmd" / "LECmd.dll"
    cmd = ["dotnet", str(dll), "-d", str(lnk_dir), "--csv", str(out_dir)]
    res = runner.run("LECmd", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_amcache_parser(runner: AuditedRunner, amcache_file: Path, out_dir: Path) -> tuple[CommandResult, list[Path]]:
    """Run AmcacheParser against an extracted Amcache.hve."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "AmcacheParser" / "AmcacheParser.dll"
    cmd = ["dotnet", str(dll), "-f", str(amcache_file), "--csv", str(out_dir)]
    res = runner.run("AmcacheParser", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_jlecmd(runner: AuditedRunner, jumplist_dir: Path, out_dir: Path) -> tuple[CommandResult, list[Path]]:
    """Run JLECmd across a directory of Jump List files."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "JLECmd" / "JLECmd.dll"
    cmd = ["dotnet", str(dll), "-d", str(jumplist_dir), "--csv", str(out_dir), "-q"]
    res = runner.run("JLECmd", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_appcompatcache_parser(
    runner: AuditedRunner, system_hive: Path, out_dir: Path
) -> tuple[CommandResult, list[Path]]:
    """Run AppCompatCacheParser (ShimCache) against an extracted SYSTEM hive."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "AppCompatCacheParser" / "AppCompatCacheParser.dll"
    cmd = ["dotnet", str(dll), "-f", str(system_hive), "--nl", "--csv", str(out_dir)]
    res = runner.run("AppCompatCacheParser", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_sbecmd(runner: AuditedRunner, hive_dir: Path, out_dir: Path) -> tuple[CommandResult, list[Path]]:
    """Run SBECmd (ShellBags) across a directory of Registry hives."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "SBECmd" / "SBECmd.dll"
    cmd = ["dotnet", str(dll), "-d", str(hive_dir), "--nl", "--dedupe", "--csv", str(out_dir)]
    res = runner.run("SBECmd", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_rbcmd(runner: AuditedRunner, recycle_dir: Path, out_dir: Path) -> tuple[CommandResult, list[Path]]:
    """Run RBCmd across a directory of extracted $I Recycle Bin metadata files."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "RBCmd" / "RBCmd.dll"
    cmd = ["dotnet", str(dll), "-d", str(recycle_dir), "-q", "--csv", str(out_dir)]
    res = runner.run("RBCmd", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_srumecmd(
    runner: AuditedRunner,
    sru_file: Path,
    out_dir: Path,
    software_hive: Path | None = None,
) -> tuple[CommandResult, list[Path]]:
    """Run SrumECmd against an extracted SRUDB.dat and optional SOFTWARE hive."""
    out_dir.mkdir(parents=True, exist_ok=True)
    temp_dir = Path("/tmp/srum_temp")
    temp_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "SrumECmd" / "SrumECmd.dll"
    cmd = ["dotnet", str(dll), "-f", str(sru_file), "--csv", str(out_dir), "--temp", str(temp_dir)]
    if software_hive is not None and software_hive.is_file():
        cmd.extend(["-r", str(software_hive)])
    res = runner.run("SrumECmd", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)

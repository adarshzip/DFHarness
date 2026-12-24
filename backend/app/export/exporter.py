"""Build JSON, Markdown, and standalone shell reproduction bundles from case records."""

from __future__ import annotations

import datetime as dt
import json
import shlex
from typing import Any

from app import query_help
from app.case_store import CaseStore


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def build_export_bundle(
    store: CaseStore,
    case_name: str,
    include_unverified: bool = False,
) -> dict[str, Any]:
    """Assemble a self-contained forensic report bundle and command manifest."""
    summary = store.get_case_summary(case_name)
    all_findings = store.list_findings(case_name)
    extracted_files = store.list_extracted_files(case_name)

    allowed_statuses = (
        {"verified", "unverified"} if include_unverified else {"verified"}
    )
    selected_findings = [f for f in all_findings if f["status"] in allowed_statuses]

    cited_ids = {int(aid) for f in selected_findings for aid in f["audit_ids"]}
    for finding in selected_findings:
        for review in finding["reviews"]:
            for link in review["replays"]:
                cited_ids.update((link["original_id"], link["replay_id"]))
    all_audit = store.export_audits(case_name, cited_ids)
    audit_by_id = {int(entry["id"]): entry for entry in all_audit}

    enriched_findings: list[dict[str, Any]] = []
    for finding in selected_findings:
        citations: list[dict[str, Any]] = []
        for aid in finding.get("audit_ids", []):
            entry = audit_by_id.get(int(aid))
            if entry:
                citations.append(
                    {
                        "id": entry["id"],
                        "evidence_id": entry["evidence_id"],
                        "timestamp_utc": entry["timestamp_utc"],
                        "initiator": entry["initiator"],
                        "tool_name": entry["tool_name"],
                        "command_line": entry["command_line"],
                        "output_sha256": entry["output_sha256"],
                    }
                )
        enriched = dict(finding)
        enriched["cited_audit_records"] = citations
        enriched_findings.append(enriched)

    command_manifest = [
        {
            "id": entry["id"],
            "evidence_id": entry["evidence_id"],
            "timestamp_utc": entry["timestamp_utc"],
            "initiator": entry["initiator"],
            "tool_name": entry["tool_name"],
            "command_line": entry["command_line"],
            "args_json": entry["args_json"],
            "exit_code": entry["exit_code"],
            "output_sha256": entry["output_sha256"],
            "output_path": entry["output_path"],
        }
        for entry in all_audit
    ]

    return {
        "exported_at_utc": _utc_now_iso(),
        "include_unverified": include_unverified,
        "case": summary["case"],
        "evidence": summary["evidence"],
        "partitions": summary["partitions"],
        "coverage": summary["coverage"],
        "artifact_tables": summary["artifact_tables"],
        "findings": enriched_findings,
        "extracted_files": extracted_files,
        "command_manifest": command_manifest,
    }


def render_markdown_report(bundle: dict[str, Any]) -> str:
    """Render an export bundle as a structured Markdown forensic report."""
    case = bundle["case"]
    partitions = bundle["partitions"]
    tables = bundle["artifact_tables"]
    findings = bundle["findings"]
    extracted = bundle["extracted_files"]
    manifest = bundle["command_manifest"]

    lines: list[str] = [
        f"# Forensic Investigation Report: {case['name']}",
        "",
        "## Case Metadata",
        f"- **Case ID:** `{case['id']}`",
        f"- **Intake Created (UTC):** `{case['created_at_utc']}`",
        f"- **Report Exported (UTC):** `{bundle['exported_at_utc']}`",
        "",
        "## Evidence",
    ]
    for source in bundle["evidence"]:
        lines.extend(
            [
                f"### {source['evidence_id']} · {source['label']} ({source['status']})",
                f"- Image: {source['host_path']} ({source['image_size_bytes']} bytes)",
                f"- SHA-256: {source['image_sha256']}",
                f"- Acquired: {source.get('acquired_at') or 'Unspecified'}",
                f"- Notes: {source.get('notes', '')}",
                source["diagnostic"],
            ]
        )
        if source.get("segments"):
            lines.append("- Image size and SHA-256 above cover the first segment only.")
            for segment in source["segments"]:
                lines.append(f"- {ascii(segment['name'])} mounted as {ascii(segment['mounted'])}")
        if scan := source.get("volume_scan"):
            mode = "Deep" if scan.get("mode") == "deep" else "Quick"
            lines.append(f"- {mode} gap scan (limited coverage), audit #{scan['audit_id']}")
            if scan.get("sectors_read") is not None:
                lines.append(f"- Gap sectors read: {scan['sectors_read']} of {scan['gap_sectors']}")
            if any(scan.get(k) for k in ("probe_limit_reached", "read_limit_reached", "skipped_gaps", "failed_reads")):
                lines.append("- Scan incomplete. Review the scan audit before drawing conclusions.")
            lines.extend(f"- {issue}" for issue in scan.get("anomalies", []))
    lines.extend(["", "## Partition Layout"])

    if not partitions:
        lines.append("No partitions recorded.")
    else:
        lines.extend(
            [
                "| ID | Slot | Start Sector | Byte Offset | Length Sectors | Filesystem | Description |",
                "| --- | --- | ---: | ---: | ---: | --- | --- |",
            ]
        )
        for p in partitions:
            lines.append(
                f"| {p['evidence_id']} p{p['id']} | `{p['slot']}` | {p['start_sector']} | {p['byte_offset']} | "
                f"{p['length_sectors']} | `{p['fs_type']}` | {p['description']} · {p.get('profile', '')} · {p.get('diagnostic', '')} |"
            )

    lines.extend(["", "## Indexed Artifact Tables"])
    if not tables:
        lines.append("No DuckDB artifact tables indexed.")
    else:
        lines.extend(["| Table | Row Count |", "| --- | ---: |"])
        for tbl, count in tables.items():
            lines.append(f"| `{tbl}` | {count} |")

    report = bundle["coverage"]
    lines.extend(
        [
            "",
            "## Artifact coverage",
            "Query references indicate activity only. Missing indexes do not establish absence.",
            "",
            "| Source | Rows | Latest tracked query |",
            "| --- | ---: | --- |",
        ]
    )
    for source in report["sources"]:
        rows = source["rows"] if source["rows"] is not None else "Not indexed"
        ref = source["last_query"]
        lines.append(f"| {source['table']} | {rows} | {ref or 'Untracked'} |")
    lines.append(
        f"\nIntake commands with nonzero exit status: {len(report['intake_errors'])}"
    )
    for part in report.get("partitions", []):
        lines.extend(["", f"### {part['evidence_id']} · p{part['partition_id']} · {part['profile']}", ""])
        if part.get("unrecorded_triage_inputs"):
            lines.append("No intake record for " + ", ".join(part["unrecorded_triage_inputs"]))
        if not part["imports"]:
            lines.append("No partition import records available.")
        for item in part["imports"]:
            rows = item["rows"] if item["rows"] is not None else "unknown"
            text = f"- {item['table']} · {item['status']} · intake rows {rows} · import #{item['audit_id']}"
            if item.get("parser_audit_id"):
                text += f" · parser #{item['parser_audit_id']}"
            if item.get("parser_exit"):
                text += f" · exit {item['parser_exit']}"
            if "omitted" in item:
                text += f" · {item['omitted']} omitted · {item['rejected']} rejected"
            if item.get("missing_fields"):
                text += " · missing " + ", ".join(item["missing_fields"])
            lines.append(text)
        for reason, issue in part["application_issues"].items():
            lines.append(f"- {reason} · {issue['count']} application stores · first audit #{issue['audit_id']}")
    lines.extend(["", "## Findings"])
    if not findings:
        scope_note = (
            "verified or unverified" if bundle["include_unverified"] else "verified"
        )
        lines.append(f"No {scope_note} findings recorded.")
    else:
        for f in findings:
            lines.extend(
                [
                    f"### Finding #{f['id']}: {f['title']} (`{f['status']}`)",
                    f"- **Updated (UTC):** `{f['updated_at_utc']}`",
                    f"- **Observation:** {f['observation']}",
                    f"- **Assessment:** {f['assessment']}",
                    f"- **Artifact Reference:** `{json.dumps(f['artifact_ref'])}`",
                    "- **Supporting Audit Records:**",
                ]
            )
            for rec in f.get("cited_audit_records", []):
                lines.append(
                    f"  - `audit #{rec['id']}` ({rec['evidence_id'] or 'Case'} · `{rec['tool_name']}`): "
                    f"`{rec['command_line']}` (SHA-256 `{rec['output_sha256']}`)"
                )
            lines.append("")

    lines.extend(["", "## Extracted Files"])
    if not extracted:
        lines.append("No extracted files recorded.")
    else:
        lines.extend(
            [
                "| ID | Partition | Inode | Original Path | Size (bytes) | SHA-256 | Audit ID |",
                "| ---: | ---: | --- | --- | ---: | --- | ---: |",
            ]
        )
        for ef in extracted:
            lines.append(
                f"| {ef['id']} | {ef['evidence_id']} p{ef['partition_id']} | `{ef['inode']}` | "
                f"`{ef['original_path']}` | {ef['size_bytes']} | `{ef['sha256']}` | #{ef['audit_id']} |"
            )

    lines.extend(["", "## Reproducible Command Manifest"])
    if not manifest:
        lines.append("No commands in manifest.")
    else:
        lines.extend(
            [
                "| Audit ID | Timestamp (UTC) | Initiator | Tool | Command Line | Exit | Output SHA-256 |",
                "| ---: | --- | --- | --- | --- | ---: | --- |",
            ]
        )
        for cmd in manifest:
            cmd_text = str(cmd["command_line"]).replace("|", "\\|")
            lines.append(
                f"| #{cmd['id']} {cmd['evidence_id'] or 'Case'} | `{cmd['timestamp_utc']}` | `{cmd['initiator']}` | "
                f"`{cmd['tool_name']}` | `{cmd_text}` | {cmd['exit_code']} | `{cmd['output_sha256']}` |"
            )

    lines.append("")
    return "\n".join(lines)


def render_reproduce_script(bundle: dict[str, Any]) -> str:
    """Emit a standalone bash script documenting how to reproduce manifest commands."""
    case = bundle["case"]
    manifest = bundle["command_manifest"]

    lines: list[str] = [
        "#!/usr/bin/env bash",
        "# Standalone forensic reproduction manifest",
        f"# Case: {case['name']} ({case['id']})",
        *[
            f"# {e['evidence_id']} {ascii(e['host_path'])} SHA-256 {e['image_sha256']}"
            for e in bundle["evidence"]
        ],
        f"# Exported (UTC): {bundle['exported_at_utc']}",
        "set -euo pipefail",
        "",
    ]

    mapped = set()
    for e in bundle["evidence"]:
        for segment in e.get("segments", []):
            mapped.add(e["evidence_id"])
            lines.append(f"# {e['evidence_id']} mount {ascii(segment['name'])} read-only "
                         f"at {ascii('/evidence/' + segment['mounted'])}")
    multiple = len(bundle["evidence"]) > 1
    if multiple:
        lines.extend(
            [
                "# Run separately for each read-only mount with DFHARNESS_SOURCE=E001 etc.",
                "# Use DFHARNESS_SOURCE=Case to run only case-wide SQL.",
                'case "${DFHARNESS_SOURCE:-}" in',
                "  "
                + "|".join(e["evidence_id"] for e in bundle["evidence"])
                + "|Case) ;;",
                '  *) echo "Set DFHARNESS_SOURCE to the mounted evidence ID or Case" >&2; exit 2 ;;',
                "esac",
            ]
        )
    for entry in manifest:
        audit_id = entry["id"]
        sha = entry["output_sha256"]
        tool = entry["tool_name"]
        cmd_line = str(entry["command_line"])
        if tool == "img_cat":
            cmd_line += " > /dev/null"
        if entry["evidence_id"] and entry["evidence_id"] not in mapped:
            lines.append(
                f"# Mount the parent directory for {entry['evidence_id']} read-only at /evidence"
            )
        lines.append(f"# audit_id={audit_id} tool={tool} expected_sha256={sha}")

        if multiple:
            lines.append(
                f"""if [[ "$DFHARNESS_SOURCE" == "{entry["evidence_id"] or "Case"}" ]]; then"""
            )
            lines.append(":")
        if tool == "query_artifacts":
            try:
                args_obj = json.loads(entry["args_json"])
                sql = str(args_obj.get("sql", ""))
            except Exception:
                sql = cmd_line
            else:
                # Match ordered tool pages, including SQL ending in a line comment.
                if "offset" in args_obj and not query_help.page_issue(sql):
                    sql += f"\nLIMIT {int(args_obj['limit'])} OFFSET {int(args_obj['offset'])}"
                if args_obj.get("utc"):
                    sql = "SET TimeZone='UTC';\n" + sql
            lines.append(f"duckdb artifacts.duckdb -readonly -c {shlex.quote(sql)}")
        elif isinstance(json.loads(entry["args_json"]), list):
            if entry["exit_code"]:
                lines.extend(["code=0", f"{cmd_line} || code=$?", f'test "$code" -eq {int(entry["exit_code"])}'])
            else:
                lines.append(cmd_line)
        else:
            lines.append(f"# Internal operation: {ascii(cmd_line)}")
        if multiple:
            lines.append("fi")
        lines.append("")

    return "\n".join(lines)

"""Read-only application parsers. Only fixed output schemas are exported."""

from __future__ import annotations

import csv
import datetime as dt
import json
import mailbox
import sqlite3
import sys
from contextlib import closing, ExitStack
from email import policy
from email.parser import BytesHeaderParser, HeaderParser
from email.utils import parsedate_to_datetime
from pathlib import Path, PurePosixPath

UTC = dt.timezone.utc
EPOCH = dt.datetime(1970, 1, 1, tzinfo=UTC)
SRUM = {
    "network_data": (
        "srum_network_usage",
        "InterfaceLuid L2ProfileId BytesSent BytesRecvd",
    ),
    "network_connectivity": (
        "srum_network_connections",
        "InterfaceLuid L2ProfileId ConnectedTime ConnectStartTime",
    ),
    "application": (
        "srum_app_usage",
        "ForegroundCycleTime BackgroundCycleTime FaceTime ForegroundBytesRead ForegroundBytesWritten BackgroundBytesRead BackgroundBytesWritten",
    ),
    "application_timeline": ("srum_app_timeline", "EndTime DurationMS SpanMS"),
}
SCHEMAS = {
    "browser_history": "browser username url title visit_count typed_count last_visit_utc profile",
    "browser_downloads": "browser username target_path tab_url referrer total_bytes received_bytes start_time_utc end_time_utc profile download_id",
    "browser_visits": "browser username profile visit_id url title visit_utc from_visit transition",
    "outlook_items": "folder record_id item_class subject created_utc modified_utc",
    "mail_messages": "folder message_id sender recipients subject submit_utc delivery_utc header_date_utc item_class record_id",
    "application_databases": "table_name columns_json",
    "windows_activity": "activity_id app_id activity_type start_utc end_utc",
    **{
        name: "AutoIncId TimeStamp AppId UserId ExeInfo UserSid " + fields
        for name, fields in SRUM.values()
    },
}


def iso(value):
    if not value:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def timestamp(raw, epoch="unix_us"):
    if raw is None or raw == 0:
        return None
    try:
        if epoch == "safari":
            delta = dt.timedelta(seconds=float(raw) + 978307200)
        elif epoch == "unix":
            delta = dt.timedelta(seconds=int(raw))
        else:
            delta = dt.timedelta(
                microseconds=int(raw) - (11644473600000000 if epoch == "webkit" else 0)
            )
        return iso(EPOCH + delta)
    except (TypeError, ValueError, OverflowError):
        return None


def browser_context(path):
    p = PurePosixPath(path)
    user = (
        p.parts[2]
        if len(p.parts) > 3 and p.parts[1].lower() in ("users", "home")
        else ""
    )
    brands = {
        "ebwebview": "WebView2",
        "chrome": "Chrome",
        "google-chrome": "Chrome",
        "edge": "Edge",
        "microsoft edge": "Edge",
        "brave-browser": "Brave",
        "chromium": "Chromium",
        "vivaldi": "Vivaldi",
        "opera stable": "Opera",
        "opera gx stable": "Opera GX",
        "safari": "Safari",
        "firefox": "Firefox",
        ".mozilla": "Firefox",
    }
    brand = next(
        (brands[s.lower()] for s in reversed(p.parts[:-1]) if s.lower() in brands), ""
    )
    return brand, user, p.parent.name


def sqlite_rows(source, original):
    brand, user, profile = browser_context(original)
    with closing(
        sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)
    ) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        # Limit work from adversarial schemas and joins.
        budget = iter(range(100000))
        db.set_progress_handler(lambda: int(next(budget, None) is None), 10000)
        db.text_factory = lambda value: value.decode("utf-8", errors="replace")
        tables = {}
        for (name,) in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ):
            cols = [
                r[0]
                for r in db.execute("SELECT name FROM pragma_table_info(?)", [name])
            ]
            tables[name.lower()] = {c.lower() for c in cols}
            yield "application_databases", (name, json.dumps(cols, ensure_ascii=False))

        def rows(table, fields):
            # Identifiers come only from static parser definitions.
            select = ",".join(
                field if field in tables[table] else "NULL" for field in fields.split()
            )
            return db.execute(f"SELECT {select} FROM {table}")

        for urls, visits, fk, date, transition, clock, default in (
            ("urls", "visits", "url", "visit_time", "transition", "webkit", "Chromium"),
            (
                "moz_places",
                "moz_historyvisits",
                "place_id",
                "visit_date",
                "visit_type",
                "unix_us",
                "Firefox",
            ),
            (
                "history_items",
                "history_visits",
                "history_item",
                "visit_time",
                None,
                "safari",
                "Safari",
            ),
        ):
            if not {"url", "id"} <= tables.get(urls, set()):
                continue
            if (
                visits not in tables
                and not {"last_visit_time", "last_visit_date"} & tables[urls]
            ):
                continue
            browser = brand or default
            if clock != "safari":
                fields = "url title visit_count " + (
                    "typed_count last_visit_time"
                    if clock == "webkit"
                    else "typed last_visit_date"
                )
                for url, title, count, typed, last in rows(urls, fields):
                    yield (
                        "browser_history",
                        (
                            browser,
                            user,
                            url,
                            title,
                            count,
                            typed,
                            timestamp(last, clock),
                            profile,
                        ),
                    )
            if visits not in tables:
                continue
            cols = tables[visits]
            title = (
                "v.title"
                if "title" in cols
                else "u.title"
                if "title" in tables[urls]
                else "NULL"
            )
            prev = "v.from_visit" if "from_visit" in cols else "NULL"
            kind = f"v.{transition}" if transition in cols else "NULL"
            for vid, url, label, raw, parent, code in db.execute(
                f"SELECT v.id,u.url,{title},v.{date},{prev},{kind} FROM {visits} v LEFT JOIN {urls} u ON v.{fk}=u.id"
            ):
                yield (
                    "browser_visits",
                    (
                        browser,
                        user,
                        profile,
                        vid,
                        url,
                        label,
                        timestamp(raw, clock),
                        parent,
                        code,
                    ),
                )

        if {"start_time", "received_bytes"} <= tables.get("downloads", set()):
            for rid, target, current, tab, ref, total, received, start, end in rows(
                "downloads",
                "id target_path current_path tab_url referrer total_bytes received_bytes start_time end_time",
            ):
                yield (
                    "browser_downloads",
                    (
                        brand or "Chromium",
                        user,
                        target or current,
                        tab,
                        ref,
                        total,
                        received,
                        timestamp(start, "webkit"),
                        timestamp(end, "webkit"),
                        profile,
                        rid,
                    ),
                )
        if {"id", "appid", "activitytype", "starttime"} <= tables.get(
            "activity", set()
        ):
            for rid, app, kind, start, end in rows(
                "activity", "id appid activitytype starttime endtime"
            ):
                yield (
                    "windows_activity",
                    (
                        rid.hex() if isinstance(rid, bytes) else rid,
                        app,
                        kind,
                        timestamp(start, "unix"),
                        timestamp(end, "unix"),
                    ),
                )


def parse_browser_history_db(db_path, browser, username):
    """Compatibility API for consumers of aggregate URL and download rows."""
    history, downloads = [], []
    if db_path.is_file():
        for table, row in sqlite_rows(db_path, str(db_path)):
            if table == "browser_history":
                history.append([browser, username, *row[2:7]])
            elif table == "browser_downloads":
                downloads.append([browser, username, *row[2:9]])
    return history, downloads


def srum_rows(source, original):
    from dissect.esedb.tools.sru import SRU

    with source.open("rb") as stream:
        sru = SRU(stream)
        found = False
        for provider, (name, fields) in SRUM.items():
            table = sru.get_table(provider)
            if table is None:
                continue
            found = True
            columns = {c.name for c in table.columns}
            for entry in sru.get_table_entries(table=table):
                ids = [entry.record.get(key) for key in ("AppId", "UserId")]
                resolved = []
                for key in ids:
                    try:
                        resolved.append(
                            sru.resolve_id(key) if key is not None else None
                        )
                    except (IndexError, UnicodeError):
                        resolved.append(None)
                values = [entry[k] if k in columns else None for k in fields.split()]
                yield (
                    name,
                    (
                        entry.AutoIncId,
                        iso(entry.TimeStamp),
                        *ids,
                        *resolved,
                        *(iso(v) if isinstance(v, dt.datetime) else v for v in values),
                    ),
                )
        if not found:
            raise ValueError("No supported SRUM providers")


def mail_headers(source, original):
    with source.open("rb") as fh:
        yield from header_record(fh, 1)


def mbox_rows(source, original):
    with closing(mailbox.mbox(str(source), create=False)) as box:
        for key in box.iterkeys():
            with closing(box.get_file(key)) as fh:
                yield from header_record(fh, key)


def header_record(fh, record_id):
    # Only decode the header block, with a bound for malformed messages.
    data = bytearray()
    while len(data) < 1024 * 1024:
        line = fh.readline(1024 * 1024 + 1 - len(data))
        if line in (b"", b"\n", b"\r\n"):
            break
        data.extend(line)
    else:
        raise ValueError("Oversized mail header")
    msg = BytesHeaderParser(policy=policy.default).parsebytes(bytes(data))
    if not any(k in msg for k in ("From", "To", "Message-ID", "Date")):
        raise ValueError("Missing mail headers")
    date = None
    if msg.get("Date"):
        try:
            raw = parsedate_to_datetime(str(msg["Date"]))
            if raw.tzinfo:
                date = iso(raw)
        except (ValueError, OverflowError, TypeError):
            pass
    recipients = ", ".join(
        str(v) for key in ("To", "Cc", "Bcc") for v in msg.get_all(key, [])
    )
    yield (
        "mail_messages",
        (
            "",
            msg.get("Message-ID"),
            msg.get("From"),
            recipients,
            msg.get("Subject"),
            None,
            None,
            date,
            "RFC message",
            record_id,
        ),
    )


def string_properties(item, tags):
    if item is None:
        return []
    result = []
    for record in item.record_sets:
        values = {}
        for field in record.entries:
            if field.entry_type in tags and field.value_type in (30, 31):
                values[field.entry_type] = field.data_as_string
        value = next((values[k] for k in tags if values.get(k)), None)
        if value:
            result.append(value)
    return result


def outlook_rows(source, original):
    import pypff

    db = pypff.file()
    db.open(str(source))
    try:
        pending = [(db.root_folder, "")]
        seen = set()
        while pending:
            folder, parent = pending.pop()
            if folder.identifier in seen:
                raise ValueError("Cyclic folder tree")
            seen.add(folder.identifier)
            path = parent + "/" + (folder.name or "")
            pending.extend((child, path) for child in folder.sub_folders)
            for msg in folder.sub_messages:
                classes = string_properties(msg, (0x001A,))
                item_class = classes[0] if classes else ""
                normalized = item_class.casefold()
                if normalized != "ipm.note" and not normalized.startswith("ipm.note."):
                    # Calendar, contact, task and unknown classes are not mail.
                    yield (
                        "outlook_items",
                        (
                            path,
                            msg.identifier,
                            item_class,
                            msg.subject,
                            iso(msg.creation_time),
                            iso(msg.modification_time),
                        ),
                    )
                    continue
                senders = string_properties(msg, (0x5D01, 0x0C1F, 0x0065))
                recipients = string_properties(msg.recipients, (0x39FE, 0x3003, 0x3001))
                if not recipients or not senders:
                    headers = HeaderParser(policy=policy.compat32).parsestr(
                        msg.transport_headers or ""
                    )
                    if not recipients:
                        recipients = [
                            v
                            for k in ("To", "Cc", "Bcc")
                            for v in headers.get_all(k, [])
                        ]
                    if not senders and headers.get("From"):
                        senders = [headers.get("From")]
                yield (
                    "mail_messages",
                    (
                        path,
                        msg.identifier,
                        "; ".join(senders) or msg.sender_name,
                        "; ".join(recipients),
                        msg.subject,
                        iso(msg.client_submit_time),
                        iso(msg.delivery_time),
                        None,
                        item_class,
                        msg.identifier,
                    ),
                )
    finally:
        db.close()


PARSERS = {
    "sqlite": sqlite_rows,
    "srum": srum_rows,
    "outlook": outlook_rows,
    "eml": mail_headers,
    "mbox": mbox_rows,
}


def export(parser, source, original, inode, output):
    output.mkdir(parents=True, exist_ok=True)
    counts = {}
    writers = {}
    with ExitStack() as stack:
        for table, row in PARSERS[parser](source, original):
            if table not in writers:
                stream = stack.enter_context(
                    (output / (table + ".csv")).open("w", encoding="utf-8", newline="")
                )
                writer = writers[table] = csv.writer(stream)
                writer.writerow(
                    [*SCHEMAS[table].split(), "source_path", "source_inode"]
                )
            if len(row) != len(SCHEMAS[table].split()):
                raise ValueError("Unexpected record shape")
            writers[table].writerow([*row, original, inode])
            counts[table] = counts.get(table, 0) + 1
    return counts


if __name__ == "__main__":
    parser, source, original, inode, out = sys.argv[1:]
    print(json.dumps(export(parser, Path(source), original, inode, Path(out))))

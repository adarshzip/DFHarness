"""Schema feedback and paging for read-only artifact queries."""

from difflib import get_close_matches

import duckdb

MAX_OFFSET = 100_000
SQL_BOUND = (
    "Remove outer SQL LIMIT/OFFSET/FETCH and use tool limit and offset for paging."
)


def page_issue(sql):
    """Inspect outer clauses without rewriting the user's SQL or trusting literals."""
    raw = sql.encode()
    depth = 0
    previous = ""
    ordered = False
    tokens = duckdb.tokenize(sql)
    for i, (pos, kind) in enumerate(tokens):
        if kind == duckdb.token_type.comment:
            continue
        if raw[pos : pos + 1] == b"(":
            depth += 1
        elif raw[pos : pos + 1] == b")":
            depth -= 1
        if depth or kind != duckdb.token_type.keyword:
            previous = ""
            continue
        end = tokens[i + 1][0] if i + 1 < len(tokens) else len(raw)
        word = raw[pos:end].strip().lower()
        if word in (b"limit", b"offset", b"fetch"):
            return SQL_BOUND
        if previous == "order" and word == b"by":
            ordered = True
        previous = "order" if word == b"order" else ""
    if not ordered:
        return "Use an outer ORDER BY with deterministic tie breakers before paging."


def fetch_page(cursor, offset, limit):
    # Preserve SELECT semantics, including CTEs and trailing line comments.
    while offset:
        skipped = cursor.fetchmany(min(offset, 128))
        if not skipped:
            return []
        offset -= len(skipped)
    return cursor.fetchmany(limit + 1)


def schema_feedback(db, sql, exc):
    """Give the model actual source columns. Never guess a replacement or run a repair."""
    result = dict(
        error=str(exc)[:700],
        hint="Correct the SQL using indexed columns. Check field meaning before substituting.",
    )
    try:
        tables = sorted({name.lower() for name in db.get_table_names(sql)})
        catalog = {}
        for (
            table,
            column,
        ) in db.execute("""SELECT table_name,column_name FROM information_schema.columns
                WHERE table_schema='main' ORDER BY table_name, ordinal_position""").fetchall():
            catalog.setdefault(table.lower(), []).append(column)
    except (AttributeError, duckdb.Error):
        return result
    names = []
    for name in tables[:6]:
        if name in catalog:
            names.append(name)
        else:
            choices = get_close_matches(name, catalog, n=3)
            result.setdefault("similar_tables", {})[name[:128]] = choices
            names.extend(choices)
    # Bound feedback even for very wide parser exports.
    columns = {}
    remaining = 120
    for name in dict.fromkeys(names):
        if remaining <= 0:
            break
        fields = catalog[name][: min(60, remaining)]
        columns[name] = fields
        remaining -= len(fields)
    if columns:
        result["available_columns"] = columns
    if (
        len(tables) > 6
        or set(names) != columns.keys()
        or any(len(fields) < len(catalog[t]) for t, fields in columns.items())
    ):
        result["hint"] += " Schema sample only. Use DESCRIBE for remaining columns."
    return result

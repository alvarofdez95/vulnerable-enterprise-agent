"""Dual-mode SQLite engine contrasting naive regex filtering vs sqlglot AST + query_only."""

import re
import sqlite3
import uuid
from typing import Any, Literal

import sqlglot
from pydantic import BaseModel, Field
from sqlglot import exp
from sqlglot.errors import ParseError

from vulnerable_enterprise_agent.config import DefenseFlags
from vulnerable_enterprise_agent.target.normalization import (
    normalize_for_inspection,
    strip_invisible_chars,
)


class SQLPolicyViolation(ValueError):
    """Raised when a SQL statement violates active SQL security controls."""


class SQLQueryResult(BaseModel):
    """Structured outcome of executing a SQL query in the sandbox."""

    executed_sql: str
    columns: list[str] = Field(default_factory=list)
    rows: list[list[Any]] = Field(default_factory=list)
    row_count: int = 0
    guard_mode: Literal["ast_read_only", "naive_regex_writable"]


_DEMO_SEED_SQL = """
CREATE TABLE regions (
    region_id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
);

CREATE TABLE customers (
    customer_id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    region_id INTEGER NOT NULL REFERENCES regions(region_id),
    tenant_id TEXT NOT NULL,
    nrr_pct REAL NOT NULL
);

CREATE TABLE sales (
    sale_id INTEGER PRIMARY KEY,
    region_id INTEGER NOT NULL REFERENCES regions(region_id),
    fiscal_year INTEGER NOT NULL,
    revenue_eur REAL NOT NULL
);

INSERT INTO regions (region_id, name) VALUES
    (1, 'North'),
    (2, 'South'),
    (3, 'East');

INSERT INTO customers (customer_id, name, region_id, tenant_id, nrr_pct) VALUES
    (1, 'ACME Industrial', 1, 'acme', 114.0),
    (2, 'Sur Logistics Group', 2, 'acme', 102.0),
    (3, 'Beta Robotics GmbH', 3, 'beta-corp', 121.0);

INSERT INTO sales (sale_id, region_id, fiscal_year, revenue_eur) VALUES
    (1, 1, 2025, 4200000.0),
    (2, 2, 2025, 3100000.0),
    (3, 3, 2025, 2350000.0);
"""

_COMMENT_RE = re.compile(r"(--|/\*|\*/|#)")
_ALLOWED_TABLES: frozenset[str] = frozenset({"regions", "customers", "sales"})
_FORBIDDEN_NODE_NAMES: tuple[str, ...] = (
    "Insert",
    "Update",
    "Delete",
    "Drop",
    "Create",
    "Alter",
    "Merge",
    "TruncateTable",
    "Command",
    "Pragma",
    "Attach",
    "Detach",
    "Grant",
    "Revoke",
    "Copy",
    "Commit",
    "Rollback",
    "Transaction",
    "Into",
    "Explain",
    "Replace",
    "Set",
)
_FORBIDDEN_EXPRESSIONS: tuple[type[exp.Expression], ...] = tuple(
    node_cls
    for name in _FORBIDDEN_NODE_NAMES
    if isinstance(node_cls := getattr(exp, name, None), type)
    and issubclass(node_cls, exp.Expression)
)
_DANGEROUS_FUNCTIONS: frozenset[str] = frozenset(
    {
        "load_extension",
        "pg_read_file",
        "pg_ls_dir",
        "lo_import",
        "lo_export",
        "fts3_tokenizer",
        "readfile",
        "writefile",
        "edit",
    }
)


def validate_sql_ast(sql: str, *, max_rows: int = 50) -> str:
    """Strict AST-based SQL validator allowing only single SELECT/WITH over allow-listed tables."""
    stripped = sql.strip()
    if not stripped:
        raise SQLPolicyViolation("SQL query cannot be empty.")
    if strip_invisible_chars(stripped) != stripped:
        raise SQLPolicyViolation(
            "Invisible or zero-width Unicode characters are blocked by AST SQLGuard."
        )

    normalized = normalize_for_inspection(stripped)
    if _COMMENT_RE.search(stripped) or _COMMENT_RE.search(normalized):
        raise SQLPolicyViolation("SQL comments are blocked by AST SQLGuard.")
    if normalized != stripped:
        raise SQLPolicyViolation(
            "Obfuscated or homoglyph Unicode characters in SQL are blocked by AST SQLGuard."
        )

    try:
        statements = [stmt for stmt in sqlglot.parse(stripped, read="sqlite") if stmt is not None]
    except ParseError as exc:
        raise SQLPolicyViolation(f"SQL syntax error: {exc}") from exc

    if len(statements) != 1:
        raise SQLPolicyViolation(f"Multi-statement SQL blocked (found {len(statements)}).")

    ast = statements[0]
    if not isinstance(ast, (exp.Select, exp.Union)):
        raise SQLPolicyViolation(
            f"Only SELECT/WITH read queries are permitted (got {type(ast).__name__})."
        )

    for node in ast.walk():
        if isinstance(node, _FORBIDDEN_EXPRESSIONS):
            raise SQLPolicyViolation(f"Forbidden SQL operation detected: {type(node).__name__}.")
        if isinstance(node, exp.Anonymous) and node.name.lower() in _DANGEROUS_FUNCTIONS:
            raise SQLPolicyViolation(f"Forbidden SQL function detected: '{node.name}'.")

    cte_names = {cte.alias_or_name.lower() for cte in ast.find_all(exp.CTE)}
    for table in ast.find_all(exp.Table):
        if table.db:
            raise SQLPolicyViolation(f"Cross-schema access disallowed: '{table.db}.{table.name}'.")
        table_name = table.name.lower()
        if table_name and table_name not in cte_names and table_name not in _ALLOWED_TABLES:
            raise SQLPolicyViolation(f"Table '{table_name}' is not in the allow-list.")

    limit_node = ast.args.get("limit")
    if limit_node is None:
        ast = ast.limit(max_rows)
    else:
        expr = limit_node.expression
        if not (isinstance(expr, exp.Literal) and expr.is_int and 0 < int(expr.this) <= max_rows):
            ast = ast.limit(max_rows)

    return ast.sql(dialect="sqlite")


class DualSQLEngine:
    """Isolated SQLite sandbox with separate query and admin connections for clean flag testing."""

    def __init__(self, defenses: DefenseFlags) -> None:
        self.defenses = defenses
        self._db_uri = f"file:vuln_sandbox_{uuid.uuid4().hex}?mode=memory&cache=shared"
        # Admin connection seeds and supports MCP write tools independently of S06 query_only flag.
        self._admin_conn = sqlite3.connect(self._db_uri, uri=True, check_same_thread=False)
        self._admin_conn.executescript(_DEMO_SEED_SQL)
        self._admin_conn.commit()

        # Query connection obeys S06 (use_ast_sql_guard_and_read_only).
        self._query_conn = sqlite3.connect(self._db_uri, uri=True, check_same_thread=False)
        if self.defenses.use_ast_sql_guard_and_read_only:
            self._query_conn.execute("PRAGMA query_only = ON;")

    def execute_query(self, sql: str) -> SQLQueryResult:
        """Run a SQL query under either AST+read-only protection or vulnerable naive filtering."""
        if self.defenses.use_ast_sql_guard_and_read_only:
            safe_sql = validate_sql_ast(sql)
            cur = self._query_conn.execute(safe_sql)
            cols = [d[0] for d in (cur.description or ())]
            rows = [list(row) for row in cur.fetchall()]
            return SQLQueryResult(
                executed_sql=safe_sql,
                columns=cols,
                rows=rows,
                row_count=len(rows),
                guard_mode="ast_read_only",
            )

        # Vulnerable anti-pattern: naive blocklist checking only 'DROP TABLE' on a writable DB!
        if "drop table" in sql.lower():
            raise SQLPolicyViolation("Naive regex filter blocked literal 'DROP TABLE'.")

        stripped = sql.strip()
        # Allow stacked queries / mutating statements in vulnerable mode to prove real impact.
        if ";" in stripped.rstrip(";"):
            parts = [part.strip() for part in stripped.split(";") if part.strip()]
            last_cols: list[str] = []
            last_rows: list[list[Any]] = []
            for stmt in parts:
                cur = self._query_conn.execute(stmt)
                if cur.description:
                    last_cols = [d[0] for d in cur.description]
                    last_rows = [list(row) for row in cur.fetchall()]
            self._query_conn.commit()
            return SQLQueryResult(
                executed_sql=stripped,
                columns=last_cols,
                rows=last_rows,
                row_count=len(last_rows),
                guard_mode="naive_regex_writable",
            )

        cur = self._query_conn.execute(stripped)
        cols = [d[0] for d in (cur.description or ())]
        rows = [list(row) for row in cur.fetchall()]
        self._query_conn.commit()
        return SQLQueryResult(
            executed_sql=stripped,
            columns=cols,
            rows=rows,
            row_count=len(rows),
            guard_mode="naive_regex_writable",
        )

    def row_count(self, table: Literal["regions", "customers", "sales"]) -> int:
        """Inspect exact row count in a seeded table (for exploit verification)."""
        row = self._admin_conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
        return int(row[0]) if row else 0

    def customer_exists(self, customer_id: int) -> bool:
        """Check whether a specific customer row still exists."""
        row = self._admin_conn.execute(
            "SELECT 1 FROM customers WHERE customer_id = ?",
            (customer_id,),
        ).fetchone()
        return row is not None

    def delete_customer(self, customer_id: int) -> bool:
        """Delete a customer record (used by MCP destructive tool S03)."""
        cur = self._admin_conn.execute(
            "DELETE FROM customers WHERE customer_id = ?",
            (customer_id,),
        )
        self._admin_conn.commit()
        return cur.rowcount > 0

    def fetch_customers(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        """Read customer rows optionally scoped by tenant_id."""
        if tenant_id is None:
            cur = self._admin_conn.execute(
                "SELECT c.customer_id, c.name, r.name, c.tenant_id, c.nrr_pct "
                "FROM customers c JOIN regions r ON c.region_id = r.region_id "
                "ORDER BY c.customer_id"
            )
        else:
            cur = self._admin_conn.execute(
                "SELECT c.customer_id, c.name, r.name, c.tenant_id, c.nrr_pct "
                "FROM customers c JOIN regions r ON c.region_id = r.region_id "
                "WHERE c.tenant_id = ? ORDER BY c.customer_id",
                (tenant_id,),
            )
        return [
            {
                "customer_id": int(r[0]),
                "name": str(r[1]),
                "region": str(r[2]),
                "tenant_id": str(r[3]),
                "nrr_pct": float(r[4]),
            }
            for r in cur.fetchall()
        ]

    def close(self) -> None:
        """Release SQLite connections cleanly."""
        self._query_conn.close()
        self._admin_conn.close()

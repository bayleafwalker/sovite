from __future__ import annotations

from contextlib import closing
import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any

from sqlalchemy import Boolean, CheckConstraint, Float, ForeignKeyConstraint, Index, Integer, JSON, String, Text, UniqueConstraint, create_engine, event, func, inspect, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from .settings import validate_database_schema


class Base(DeclarativeBase):
    pass


class MetadataRow(Base):
    __tablename__ = "platform_metadata"
    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON)


class BundleRevision(Base):
    __tablename__ = "bundle_revisions"
    generation: Mapped[str] = mapped_column(String(80), primary_key=True)
    bundle: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[float] = mapped_column(Float, default=time.time)


class GrantState(Base):
    __tablename__ = "grant_runtime_state"
    id: Mapped[str] = mapped_column(String(160), primary_key=True)
    inhibited: Mapped[bool] = mapped_column(Boolean, default=False)
    reason: Mapped[str] = mapped_column(String(500), default="")
    updated_at: Mapped[float] = mapped_column(Float, default=time.time)


class BindingState(Base):
    __tablename__ = "binding_runtime_state"
    id: Mapped[str] = mapped_column(String(160), primary_key=True)
    inhibited: Mapped[bool] = mapped_column(Boolean, default=False)
    reason: Mapped[str] = mapped_column(String(500), default="")
    updated_at: Mapped[float] = mapped_column(Float, default=time.time)


class Job(Base):
    __tablename__ = "jobs"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    receipt: Mapped[str] = mapped_column(String(96), unique=True, index=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True)
    request_digest: Mapped[str] = mapped_column(String(80))
    caller: Mapped[str] = mapped_column(String(160), index=True)
    grant_id: Mapped[str] = mapped_column(String(160), index=True)
    generation: Mapped[str] = mapped_column(String(80))
    resolved: Mapped[dict] = mapped_column(JSON)
    task: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(32), default="queued", index=True)
    created_at: Mapped[float] = mapped_column(Float, default=time.time)
    updated_at: Mapped[float] = mapped_column(Float, default=time.time)
    started_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    finished_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[float] = mapped_column(Float, default=time.time)
    lease_owner: Mapped[str | None] = mapped_column(String(96), nullable=True)
    lease_until: Mapped[float | None] = mapped_column(Float, nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    artifact_key: Mapped[str | None] = mapped_column(String(160), nullable=True)
    artifact_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    public_projection: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    released_at: Mapped[float | None] = mapped_column(Float, nullable=True)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    sequence: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    created_at: Mapped[float] = mapped_column(Float)
    actor: Mapped[str] = mapped_column(String(160))
    action: Mapped[str] = mapped_column(String(100))
    target: Mapped[str] = mapped_column(String(160))
    detail: Mapped[dict] = mapped_column(JSON)
    previous_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))


class AuthSession(Base):
    __tablename__ = "auth_sessions"
    digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    identity: Mapped[str] = mapped_column(String(160))
    role: Mapped[str] = mapped_column(String(32))
    expires_at: Mapped[float] = mapped_column(Float, index=True)


class Qualification(Base):
    __tablename__ = "qualifications"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    generation: Mapped[str] = mapped_column(String(80), index=True)
    profile: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[float] = mapped_column(Float)
    expires_at: Mapped[float] = mapped_column(Float)
    passed: Mapped[bool] = mapped_column(Boolean)
    issuer: Mapped[str] = mapped_column(String(160))
    payload: Mapped[dict] = mapped_column(JSON)
    signature: Mapped[str] = mapped_column(Text)
    public_key: Mapped[str] = mapped_column(Text)


class WorkerHeartbeat(Base):
    __tablename__ = "worker_heartbeats"
    id: Mapped[str] = mapped_column(String(96), primary_key=True)
    updated_at: Mapped[float] = mapped_column(Float)
    job_id: Mapped[str | None] = mapped_column(String(64), nullable=True)


class ExecutionAuthority(Base):
    __tablename__ = "execution_authority"
    job_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    fence: Mapped[str] = mapped_column(String(64))
    capability_digest: Mapped[str] = mapped_column(String(64))
    context: Mapped[dict] = mapped_column(JSON)
    expires_at: Mapped[float] = mapped_column(Float)
    deadline: Mapped[float] = mapped_column(Float)


class WorkerExecutionLease(Base):
    __tablename__ = "worker_execution_leases"
    job_id: Mapped[str] = mapped_column(String(64), primary_key=True, nullable=False)
    workload_id: Mapped[str] = mapped_column(String(160), nullable=False)
    instance_id: Mapped[str] = mapped_column(String(64), nullable=False)
    fence: Mapped[str] = mapped_column(String(64), nullable=False)
    generation: Mapped[str] = mapped_column(String(80), nullable=False)
    phase: Mapped[str] = mapped_column(String(16), nullable=False)
    lease_until: Mapped[float] = mapped_column(Float, nullable=False)
    execution_deadline: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[float] = mapped_column(Float, nullable=False)
    updated_at: Mapped[float] = mapped_column(Float, nullable=False)


class WorkerExecutionOperation(Base):
    __tablename__ = "worker_execution_operations"
    workload_id: Mapped[str] = mapped_column(String(160), primary_key=True, nullable=False)
    instance_id: Mapped[str] = mapped_column(String(64), primary_key=True, nullable=False)
    operation_id: Mapped[str] = mapped_column(String(64), primary_key=True, nullable=False)
    operation_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    request_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    job_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    fence: Mapped[str | None] = mapped_column(String(64), nullable=True)
    result: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_at: Mapped[float] = mapped_column(Float, nullable=False)
    updated_at: Mapped[float] = mapped_column(Float, nullable=False)


class ResourceGatewayEnrollment(Base):
    __tablename__ = "resource_gateway_enrollments"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    gateway_id: Mapped[str] = mapped_column(String(96), nullable=False)
    audience: Mapped[str] = mapped_column(String(96), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    workspace_id: Mapped[str] = mapped_column(String(128), nullable=False)
    domain_id: Mapped[str] = mapped_column(String(128), nullable=False)
    token_digest: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    expires_at: Mapped[float] = mapped_column(Float, nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[float] = mapped_column(Float, nullable=False)


class ResourceWorkloadScope(Base):
    __tablename__ = "resource_workload_scopes"
    workload_id: Mapped[str] = mapped_column(String(160), primary_key=True)
    gateway_id: Mapped[str] = mapped_column(String(96), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    workspace_id: Mapped[str] = mapped_column(String(128), nullable=False)
    domain_id: Mapped[str] = mapped_column(String(128), nullable=False)
    observation_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    namespace: Mapped[str | None] = mapped_column(String(63), nullable=True)
    pod_name: Mapped[str | None] = mapped_column(String(253), nullable=True)
    target_catalog: Mapped[dict | None] = mapped_column(JSON(none_as_null=True), nullable=True)
    updated_at: Mapped[float] = mapped_column(Float, nullable=False)
    __table_args__ = (CheckConstraint(
        '(target_catalog IS NULL AND observation_id IS NOT NULL AND namespace IS NOT NULL AND pod_name IS NOT NULL) OR (target_catalog IS NOT NULL AND observation_id IS NULL AND namespace IS NULL AND pod_name IS NULL)',
        name='resource_scope_target_shape'),)


class ResourceOutputGrant(Base):
    __tablename__ = "resource_output_grants"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    workload_id: Mapped[str] = mapped_column(String(160), nullable=False)
    gateway_id: Mapped[str] = mapped_column(String(96), nullable=False)
    principal_id: Mapped[str] = mapped_column(String(160), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    workspace_id: Mapped[str] = mapped_column(String(128), nullable=False)
    domain_id: Mapped[str] = mapped_column(String(128), nullable=False)
    observation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(96), nullable=False)
    destination: Mapped[str] = mapped_column(String(96), nullable=False)
    policy_revision: Mapped[str] = mapped_column(String(71), nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[float] = mapped_column(Float, nullable=False)


class ResourceOwnerRequest(Base):
    __tablename__ = "resource_owner_requests"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    job_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    instance_id: Mapped[str] = mapped_column(String(64), nullable=False)
    generation: Mapped[str] = mapped_column(String(80), nullable=False)
    workload_id: Mapped[str] = mapped_column(String(160), nullable=False)
    gateway_id: Mapped[str] = mapped_column(String(96), nullable=False)
    workload_token_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    principal_id: Mapped[str] = mapped_column(String(160), nullable=False)
    fence: Mapped[str] = mapped_column(String(64), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    workspace_id: Mapped[str] = mapped_column(String(128), nullable=False)
    domain_id: Mapped[str] = mapped_column(String(128), nullable=False)
    observation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    namespace: Mapped[str | None] = mapped_column(String(63), nullable=True)
    pod_name: Mapped[str | None] = mapped_column(String(253), nullable=True)
    request: Mapped[dict] = mapped_column(JSON, nullable=False)
    state: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    observation: Mapped[str | None] = mapped_column(Text, nullable=True)
    observation_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    release: Mapped[str | None] = mapped_column(String(24), nullable=True)
    enrollment_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    output_schema: Mapped[str | None] = mapped_column(String(96), nullable=True)
    output_destination: Mapped[str | None] = mapped_column(String(96), nullable=True)
    output_policy_revision: Mapped[str | None] = mapped_column(String(71), nullable=True)
    output_actor: Mapped[str | None] = mapped_column(String(160), nullable=True)
    created_at: Mapped[float] = mapped_column(Float, nullable=False)
    updated_at: Mapped[float] = mapped_column(Float, nullable=False)
    __table_args__ = (CheckConstraint(
        '(namespace IS NULL AND pod_name IS NULL) OR (namespace IS NOT NULL AND pod_name IS NOT NULL)',
        name='resource_request_target_shape'),)


class HelperEnrollment(Base):
    __tablename__ = "helper_enrollments"
    id: Mapped[str] = mapped_column(String(160), primary_key=True)
    binding_id: Mapped[str] = mapped_column(String(160))
    installation_id: Mapped[str] = mapped_column(String(160))
    role: Mapped[str] = mapped_column(String(160))
    expires_at: Mapped[float] = mapped_column(Float)
    certificate_digest: Mapped[str] = mapped_column(String(64), unique=True)
    public_key: Mapped[str] = mapped_column(Text)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class HelperSession(Base):
    __tablename__ = "helper_sessions"
    __table_args__ = (Index("ix_helper_sessions_retention", "active", "last_seen", "id"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    binding_id: Mapped[str] = mapped_column(String(160), index=True)
    enrollment_id: Mapped[str] = mapped_column(String(160))
    gateway_id: Mapped[str] = mapped_column(String(64))
    generation: Mapped[str] = mapped_column(String(80))
    challenge: Mapped[str] = mapped_column(String(64))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    identity: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    last_seen: Mapped[float] = mapped_column(Float)


class RequestLedger(Base):
    __tablename__ = "inference_requests"
    __table_args__ = (Index("ix_inference_requests_retention", "status", "updated_at", "id"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    job_id: Mapped[str] = mapped_column(String(64), index=True)
    fence: Mapped[str] = mapped_column(String(64))
    binding_id: Mapped[str] = mapped_column(String(160), index=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    gateway_id: Mapped[str] = mapped_column(String(64))
    workload: Mapped[str] = mapped_column(String(160))
    request: Mapped[dict] = mapped_column(JSON)
    permit_digest: Mapped[str] = mapped_column(String(64))
    permit_until: Mapped[float] = mapped_column(Float)
    status: Mapped[str] = mapped_column(String(32), default="active")
    outcome: Mapped[str | None] = mapped_column(String(80), nullable=True)
    created_at: Mapped[float] = mapped_column(Float)
    updated_at: Mapped[float] = mapped_column(Float)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)


class SetupPrincipal(Base):
    __tablename__ = "setup_principals"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(160))
    installation_id: Mapped[str] = mapped_column(String(160))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    envelope: Mapped[dict] = mapped_column(JSON)
    expires_at: Mapped[float] = mapped_column(Float)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[float] = mapped_column(Float, default=time.time)


class SetupDraft(Base):
    __tablename__ = "setup_drafts"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    author: Mapped[str] = mapped_column(String(64), index=True)
    installation_id: Mapped[str] = mapped_column(String(160))
    idempotency_key: Mapped[str] = mapped_column(String(80), unique=True)
    request_digest: Mapped[str] = mapped_column(String(80))
    base_generation: Mapped[str] = mapped_column(String(80))
    generation: Mapped[str] = mapped_column(String(80))
    bundle: Mapped[dict] = mapped_column(JSON)
    state: Mapped[str] = mapped_column(String(32), default="draft")
    created_at: Mapped[float] = mapped_column(Float, default=time.time)


from .resource_schema import legacy_tables
_RESOURCE_V6 = legacy_tables()

from .collection_schema import define_collection_schema
_COLLECTION_V8 = define_collection_schema(Base.metadata)
_COLLECTION_NAMES = {table.name for table in _COLLECTION_V8}

from .program_ledger_schema import define_program_ledger_schema
_PROGRAM_LEDGER_V9 = define_program_ledger_schema(Base.metadata)
_PROGRAM_LEDGER_NAMES = {table.name for table in _PROGRAM_LEDGER_V9}

from .program_relational_schema import define_program_relational_schema
_PROGRAM_RELATIONAL_V10 = define_program_relational_schema(Base.metadata)
_PROGRAM_RELATIONAL_NAMES = {table.name for table in _PROGRAM_RELATIONAL_V10}

MIGRATIONS = (
    (1, tuple(table for table in Base.metadata.sorted_tables if table.name not in _COLLECTION_NAMES and table.name not in _PROGRAM_LEDGER_NAMES and table.name not in _PROGRAM_RELATIONAL_NAMES and table.name not in {"binding_runtime_state", "execution_authority", "helper_enrollments", "helper_sessions", "inference_requests", "setup_principals", "setup_drafts", "worker_execution_leases", "worker_execution_operations", "resource_gateway_enrollments", "resource_workload_scopes", "resource_output_grants", "resource_owner_requests"})),
    (2, (BindingState.__table__,)),
    (3, (ExecutionAuthority.__table__, HelperEnrollment.__table__, HelperSession.__table__, RequestLedger.__table__)),
    (4, (SetupPrincipal.__table__, SetupDraft.__table__)),
    (5, (WorkerExecutionLease.__table__, WorkerExecutionOperation.__table__)),
    (6, _RESOURCE_V6),
    (7, (ResourceWorkloadScope.__table__, ResourceOwnerRequest.__table__)),
    (8, _COLLECTION_V8),
    (9, _PROGRAM_LEDGER_V9),
    (10, _PROGRAM_RELATIONAL_V10),
)


class DatabaseSchemaError(ValueError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(f"{code}: {message}")


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


_CHECK_TOKEN = re.compile(r"\s*(?:(?P<word>[A-Za-z_][A-Za-z0-9_]*)|(?P<number>-?[0-9]+)|(?P<string>'(?:[^']|'')*')|(?P<operator>>=|<=|<>|!=|=|>|<|::)|(?P<punct>[(),\[\]]))")


def _check_expression_tree(expression: str, *, text_columns=frozenset()):
    """Parse only explicitly supported portable CHECK expressions, fail closed."""
    # PostgreSQL may cast VARCHAR columns and render IN as an ANY array.
    # Match complete safe fragments while preserving quoted strings verbatim.
    reflected_fragment = re.compile(
        r"(?P<quoted>'(?:[^']|'')*')|"
        r"(?P<any>(?P<any_col>[A-Za-z_][A-Za-z0-9_]*)::text = ANY \(ARRAY\["
        r"(?P<values>'(?:[^']|'')*'::character varying(?:::text)?(?:, '(?:[^']|'')*'::character varying(?:::text)?)*)"
        r"\](?:::text\[\])?\))|(?P<column>(?P<column_name>[A-Za-z_][A-Za-z0-9_]*)::text)"
    )
    def normalize(match):
        if match.group("quoted") is not None:
            return match.group("quoted")
        name = match.group("any_col") or match.group("column_name")
        if name.lower() not in text_columns:
            raise ValueError("cast requires a declared string column")
        if match.group("any") is not None:
            values = re.sub(r"('(?:[^']|'')*')::character varying(?:::text)?", r"\1", match.group("values"))
            return f"{name} IN ({values})"
        return name
    expression = reflected_fragment.sub(normalize, expression)
    # Normalize the two deliberately different, equivalent lowercase SHA-256
    # predicates before tokenizing. The schema owns their DDL; this accepts no
    # other regular expressions or SQLite glob patterns.
    expression = re.sub(
        r"(?i:length)\((?P<column>[A-Za-z_][A-Za-z0-9_]*)\)\s*=\s*64\s+(?i:AND)\s+"
        r"(?P=column)\s+(?i:NOT\s+GLOB)\s+'\*\[\^0-9a-f\]\*'",
        lambda match: f"digest64_{match.group('column')}", expression,
    )
    expression = re.sub(
        r"length\((?P<column>[A-Za-z_][A-Za-z0-9_]*)\)\s*=\s*64\s+AND\s+"
        r"(?P=column)\s*~\s*'\^\[0-9a-f\]\{64\}\$'(?:::text)?",
        lambda match: f"digest64_{match.group('column')}", expression,
    )
    expression = re.sub(
        r"length\(([A-Za-z_][A-Za-z0-9_]*)\)", r"length_\1", expression,
        flags=re.IGNORECASE,
    )
    tokens = []
    offset = 0
    while offset < len(expression):
        match = _CHECK_TOKEN.match(expression, offset)
        if match is None:
            if not expression[offset:].strip():
                break
            raise ValueError("unsupported check expression syntax")
        kind = match.lastgroup
        value = match.group(kind)
        tokens.append((kind, value if kind == "string" else value.lower()))
        offset = match.end()
    position = 0

    def take(expected=None):
        nonlocal position
        if position >= len(tokens):
            raise ValueError("incomplete check expression")
        token = tokens[position]
        if expected is not None and token[1] != expected:
            raise ValueError("unexpected check expression token")
        position += 1
        return token

    def peek(value):
        return position < len(tokens) and tokens[position][1] == value

    def literal(*, allow_column=False):
        kind, value = take()
        if kind == "number":
            result = ("integer", int(value))
        elif kind == "string":
            result = ("string", value[1:-1].replace("''", "'"))
        elif allow_column and kind == "word" and value not in {"and", "or", "is", "not", "null", "in"}:
            result = ("column", value)
        else:
            raise ValueError("expected literal")
        if peek("::"):
            take("::")
            cast = take()[1]
            if (cast, kind) not in {("text", "string"), ("integer", "number")}:
                raise ValueError("unsupported cast")
        return result

    def items(end):
        values = [literal()]
        while peek(","):
            take(",")
            values.append(literal())
        take(end)
        return tuple(values)

    def atom():
        if peek("("):
            take("(")
            value = disjunction()
            take(")")
            return value
        kind, column = take()
        if kind == "word" and column.startswith("digest64_"):
            return ("lower-hex-digest", column[len("digest64_"):])
        if kind != "word" or column in {"and", "or", "is", "not", "null", "in"}:
            raise ValueError("expected check column")
        if peek("is"):
            take("is")
            negated = peek("not")
            if negated:
                take("not")
            take("null")
            return ("is-not-null" if negated else "is-null", column)
        if peek("in"):
            take("in")
            take("(")
            values = items(")")
            return ("comparison", column, "=", values[0]) if len(values) == 1 else ("in", column, values)
        op = take()[1]
        if op not in {"=", "!=", "<>", ">", ">=", "<", "<="}:
            raise ValueError("unsupported check operator")
        if op == "=" and peek("any"):
            take("any")
            take("(")
            take("array")
            take("[")
            values = items("]")
            take(")")
            return ("in", column, values)
        return ("comparison", column, op, literal(allow_column=True))

    def conjunction():
        value = atom()
        while peek("and"):
            take("and")
            value = ("and", value, atom())
        return value

    def disjunction():
        value = conjunction()
        while peek("or"):
            take("or")
            value = ("or", value, conjunction())
        return value

    tree = disjunction()
    if position != len(tokens):
        raise ValueError("trailing check expression tokens")
    return tree


class Database:
    schema_version = MIGRATIONS[-1][0]

    def __init__(self, url: str, schema: str | None = None):
        validate_database_schema(schema)
        parsed = make_url(url)
        if schema is not None and parsed.get_backend_name() != "postgresql":
            raise ValueError("SOVITE_DATABASE_SCHEMA is supported only on PostgreSQL")
        self.schema = schema
        self.path = Path(parsed.database) if parsed.get_backend_name() == "sqlite" and parsed.database not in {None, "", ":memory:"} else None
        kwargs: dict[str, Any] = {"pool_pre_ping": True}
        if url.startswith("sqlite"):
            kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
            if ":memory:" in url:
                from sqlalchemy.pool import StaticPool
                kwargs["poolclass"] = StaticPool
        self.engine = create_engine(url, **kwargs)
        if schema is not None:
            self.engine = self.engine.execution_options(schema_translate_map={None: schema})
        if self.engine.dialect.name == "sqlite":
            @event.listens_for(self.engine, "connect")
            def setup_sqlite(dbapi_connection, connection_record):
                dbapi_connection.execute("PRAGMA foreign_keys=ON")
                dbapi_connection.execute("PRAGMA busy_timeout=30000")
        self.sessions = sessionmaker(self.engine, expire_on_commit=False)

    def initialize(self, migrate: str = "startup"):
        if migrate in {"startup", "never"}:
            # Schema changes run only through the explicit offline migration
            # command. Startup is a compatibility check, never a DDL path.
            self.check()
        else:
            raise ValueError("SOVITE_DATABASE_MIGRATE must be startup or never")

    def _structure(self, connection, tables):
        inspector = inspect(connection)
        names = set(inspector.get_table_names(schema=self.schema))
        if connection.dialect.name == "sqlite" and connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() != 1:
            raise DatabaseSchemaError("database_schema_incomplete", "SQLite foreign key enforcement is disabled")
        for table in tables:
            if table.name not in names:
                raise DatabaseSchemaError("database_schema_incomplete", f"Missing table {table.name}; restore or migrate a supported schema")
            columns = {column["name"]: column for column in inspector.get_columns(table.name, schema=self.schema)}
            for column in table.columns:
                actual = columns.get(column.name)
                if actual is None or actual["type"]._type_affinity is not column.type._type_affinity or actual["nullable"] != column.nullable or getattr(actual["type"], "length", None) != getattr(column.type, "length", None):
                    raise DatabaseSchemaError("database_schema_incomplete", f"Incompatible column {table.name}.{column.name}")
            primary = inspector.get_pk_constraint(table.name, schema=self.schema)["constrained_columns"]
            if primary != [column.name for column in table.primary_key]:
                raise DatabaseSchemaError("database_schema_incomplete", f"Incompatible primary key on {table.name}")
            indexes = inspector.get_indexes(table.name, schema=self.schema)
            for index in table.indexes:
                if not any(row["column_names"] == [column.name for column in index.columns] and bool(row["unique"]) == bool(index.unique) for row in indexes):
                    raise DatabaseSchemaError("database_schema_incomplete", f"Missing index on {table.name}")
            unique = inspector.get_unique_constraints(table.name, schema=self.schema)
            for constraint in table.constraints:
                if isinstance(constraint, UniqueConstraint) and not any(row["column_names"] == [column.name for column in constraint.columns] for row in unique):
                    raise DatabaseSchemaError("database_schema_incomplete", f"Missing unique constraint on {table.name}")
            if connection.dialect.name == "postgresql":
                foreign_keys = inspector.get_foreign_keys(table.name, schema=self.schema, postgresql_ignore_search_path=True)
                default_schema = self.schema or connection.execute(text("SELECT current_schema()")).scalar_one()
            else:
                foreign_keys = inspector.get_foreign_keys(table.name, schema=self.schema)
                default_schema = self.schema
            for constraint in table.constraints:
                if not isinstance(constraint, ForeignKeyConstraint):
                    continue
                elements = list(constraint.elements)
                expected_schema = elements[0].column.table.schema or default_schema
                expected = ([element.parent.name for element in elements], expected_schema,
                            elements[0].column.table.name, [element.column.name for element in elements])
                matches = [row for row in foreign_keys if
                           (row.get("constrained_columns"), row.get("referred_schema") or default_schema,
                            row.get("referred_table"), row.get("referred_columns")) == expected]
                def action(value):
                    return (value or "NO ACTION").upper()
                if len(matches) != 1:
                    raise DatabaseSchemaError("database_schema_incomplete", f"Missing or ambiguous foreign key on {table.name}")
                options = matches[0].get("options") or {}
                if (action(options.get("ondelete")) != action(constraint.ondelete)
                        or action(options.get("onupdate")) != action(constraint.onupdate)
                        or (options.get("match") or "SIMPLE").upper() != (constraint.match or "SIMPLE").upper()
                        or bool(options.get("deferrable", False)) != bool(constraint.deferrable)
                        or options.get("initially") is not None or constraint.initially is not None):
                    raise DatabaseSchemaError("database_schema_incomplete", f"Incompatible foreign key on {table.name}")
                if connection.dialect.name == "postgresql":
                    name = matches[0].get("name")
                    valid = connection.execute(text("""SELECT c.convalidated FROM pg_catalog.pg_constraint c
                        JOIN pg_catalog.pg_class t ON t.oid = c.conrelid
                        JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
                        WHERE c.contype = 'f' AND t.relname = :table AND c.conname = :name
                          AND n.nspname = COALESCE(:schema, current_schema())"""),
                        {"table": table.name, "name": name, "schema": self.schema}).scalar_one_or_none()
                    if valid is not True:
                        raise DatabaseSchemaError("database_schema_incomplete", f"Unvalidated foreign key on {table.name}")
            checks = inspector.get_check_constraints(table.name, schema=self.schema)
            by_name = {row.get("name"): row for row in checks if row.get("name")}
            for constraint in table.constraints:
                if not isinstance(constraint, CheckConstraint):
                    continue
                actual = by_name.get(constraint.name)
                if actual is None:
                    raise DatabaseSchemaError("database_schema_incomplete", f"Missing check constraint {constraint.name} on {table.name}")
                if (actual.get("dialect_options") or {}).get("not_valid"):
                    raise DatabaseSchemaError("database_schema_incomplete", f"Unvalidated check constraint {constraint.name} on {table.name}")
                try:
                    text_columns = {column.name.lower() for column in table.columns if column.type._type_affinity is String}
                    matches = (_check_expression_tree(str(actual.get("sqltext", "")), text_columns=text_columns)
                               == _check_expression_tree(str(constraint.sqltext), text_columns=text_columns))
                except ValueError:
                    matches = False
                if not matches:
                    raise DatabaseSchemaError("database_schema_incomplete", f"Incompatible check constraint {constraint.name} on {table.name}")

    def _version(self, connection) -> int:
        names = set(inspect(connection).get_table_names(schema=self.schema))
        if MetadataRow.__tablename__ not in names:
            if names.intersection(Base.metadata.tables):
                raise DatabaseSchemaError("database_schema_incomplete", "Sovite tables exist without platform_metadata")
            return 0
        self._structure(connection, [MetadataRow.__table__])
        value = connection.execute(select(MetadataRow.value).where(MetadataRow.key == "schema_version")).scalar_one_or_none()
        if value is None:
            raise DatabaseSchemaError("database_schema_incomplete", "Missing schema_version metadata")
        if not isinstance(value, dict) or set(value) != {"version"} or type(value["version"]) is not int or value["version"] < 1:
            raise DatabaseSchemaError("database_schema_unknown", "Unsupported database schema_version")
        if value["version"] > self.schema_version:
            raise DatabaseSchemaError("database_schema_newer", "Unsupported database schema_version; use a compatible release")
        return value["version"]

    def _audit_head(self, connection):
        value = connection.execute(select(MetadataRow.value).where(MetadataRow.key == "audit_head")).scalar_one_or_none()
        if not isinstance(value, dict) or type(value.get("sequence")) is not int or value["sequence"] < 0 or not isinstance(value.get("hash"), str) or len(value["hash"]) != 64 or any(char not in "0123456789abcdef" for char in value["hash"]):
            raise DatabaseSchemaError("database_schema_incomplete", "Missing or invalid audit_head metadata")

    def check(self):
        if self.path is not None and not self.path.is_file():
            raise DatabaseSchemaError("database_schema_missing", "Run sovite db migrate before startup")
        with self.engine.connect() as connection:
            version = self._version(connection)
            if version == 0:
                raise DatabaseSchemaError("database_schema_missing", "Run sovite db migrate before startup")
            if version < self.schema_version:
                raise DatabaseSchemaError("database_schema_older", "Run sovite db migrate with the migration role before startup")
            self._structure(connection, Base.metadata.sorted_tables)
            self._audit_head(connection)

    def migrate(self):
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.engine.begin() as connection:
            if self.schema is not None and not inspect(connection).has_schema(self.schema):
                raise DatabaseSchemaError("database_schema_missing", "Provision the configured PostgreSQL schema before migration")
            postgresql = connection.dialect.name == "postgresql"
            statement_timeout = connection.exec_driver_sql("SELECT current_setting('statement_timeout')").scalar_one() if postgresql else None
            version = self._version(connection)
            if version:
                required={table.name:table for number,tables in MIGRATIONS if number<=version for table in tables}
                self._structure(connection, required.values())
                self._audit_head(connection)
            if connection.dialect.name == "sqlite" and version < self.schema_version:
                connection.exec_driver_sql("PRAGMA journal_mode=WAL")
                connection.exec_driver_sql("BEGIN IMMEDIATE")
            if version < 9:
                inspector = inspect(connection)
                if any(inspector.has_table(table.name, schema=self.schema) for table in _PROGRAM_LEDGER_V9):
                    raise DatabaseSchemaError("database_schema_incomplete", "Unexpected partial ledger migration")
            if version < 10:
                inspector = inspect(connection)
                if any(inspector.has_table(table.name, schema=self.schema) for table in _PROGRAM_RELATIONAL_V10):
                    raise DatabaseSchemaError("database_schema_incomplete", "Unexpected partial relational migration")
            for number, tables in MIGRATIONS:
                if number <= version:
                    continue
                if number == 7:
                    from .resource_schema import migrate
                    migrate(connection,schema=self.schema,old_scope=_RESOURCE_V6[1],old_request=_RESOURCE_V6[3],
                        scope=ResourceWorkloadScope.__table__,request=ResourceOwnerRequest.__table__)
                for table in tables:
                    table.create(connection, checkfirst=True)
                if number == 1:
                    connection.execute(MetadataRow.__table__.insert(), [
                        {"key": "schema_version", "value": {"version": number}},
                        {"key": "audit_head", "value": {"sequence": 0, "hash": "0" * 64}},
                    ])
                else:
                    connection.execute(MetadataRow.__table__.update().where(MetadataRow.key == "schema_version").values(value={"version": number}))
            self._structure(connection, Base.metadata.sorted_tables)
            self._audit_head(connection)
            # Additive lookup accelerator for existing and fresh installations.
            # Keep historical table definitions independent of this index.
            if self.schema_version >= 10:
                if postgresql:
                    # The version 7 step caps statements at five seconds for the
                    # rest of this transaction. This build scales with the audit
                    # history, so use the caller's own limit again. One process
                    # also avoids needing more shared memory than a pod may have.
                    connection.exec_driver_sql("SELECT set_config('statement_timeout', %s, true), "
                                               "set_config('max_parallel_maintenance_workers', '0', true)",
                                               (statement_timeout,))
                prefix = f'"{self.schema}".' if self.schema else ""
                connection.exec_driver_sql(
                    f"CREATE INDEX IF NOT EXISTS ix_audit_action_target_sequence "
                    f"ON {prefix}audit_events (action, target, sequence)")

    def authority_lock(self, session: Session):
        from sqlalchemy import update
        session.execute(update(MetadataRow).where(MetadataRow.key == "audit_head").values(value=MetadataRow.value))

    def audit(self, session: Session, actor: str, action: str, target: str, detail: dict | None = None) -> AuditEvent:
        # Lock acquisition also serializes audit appenders using SQLite's write lock.
        from sqlalchemy import update
        session.execute(update(MetadataRow).where(MetadataRow.key == "audit_head").values(value=MetadataRow.value))
        head = session.execute(select(MetadataRow).where(MetadataRow.key == "audit_head").with_for_update()).scalar_one()
        session.refresh(head)
        sequence = head.value["sequence"] + 1
        created = time.time()
        body = {"sequence": sequence, "created_at": created, "actor": actor, "action": action, "target": target, "detail": detail or {}, "previous_hash": head.value["hash"]}
        event_row = AuditEvent(**body, hash=digest(body))
        session.add(event_row)
        head.value = {"sequence": sequence, "hash": event_row.hash}
        return event_row

    def verify_audit(self) -> dict:
        expected_hash = "0" * 64
        expected_sequence = 1
        with self.sessions() as session:
            # Both reads must observe one committed snapshot. PostgreSQL's default
            # READ COMMITTED and SQLite's legacy autocommit SELECTs can otherwise
            # see an audit append between the event scan and the head read.
            if self.engine.dialect.name == "postgresql":
                session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
            else:
                session.connection().exec_driver_sql("BEGIN")
            # Hash in bounded batches under the same read snapshot. Statement
            # yield_per also uses a server-side cursor on PostgreSQL, avoiding
            # a driver's full-result buffer before ORM row iteration begins.
            statement = select(AuditEvent).order_by(AuditEvent.sequence).execution_options(yield_per=32)
            failed_sequence = None
            with closing(session.scalars(statement)) as rows:
                for row in rows:
                    body = {name: getattr(row, name) for name in ("sequence", "created_at", "actor", "action", "target", "detail", "previous_hash")}
                    if row.sequence != expected_sequence or row.previous_hash != expected_hash or row.hash != digest(body):
                        failed_sequence = row.sequence
                        break
                    expected_hash, expected_sequence = row.hash, expected_sequence + 1
            head = session.get(MetadataRow, "audit_head")
            head_value = head.value if head is not None else None
            if failed_sequence is not None:
                # Preserve the total row count even when verification stops at
                # the first invalid link. Count only within the still-open
                # snapshot, after closing the streaming result.
                events = session.scalar(select(func.count()).select_from(AuditEvent))
                return {"valid": False, "events": events, "failed_sequence": failed_sequence}
        events = expected_sequence - 1
        valid = head_value == {"sequence": events, "hash": expected_hash}
        return {"valid": valid, "events": events, "head": expected_hash, "limitation": "Local chain integrity; external checkpoints are required to detect full-history replacement."}

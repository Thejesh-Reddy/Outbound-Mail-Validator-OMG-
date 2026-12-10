"""MySQL connection and persistence models for the OMG schema."""

import os
import re
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import (
    CHAR, JSON, BIGINT, Boolean, Column, DateTime, DECIMAL,
    Enum, ForeignKey, ForeignKeyConstraint, Index, Integer, UniqueConstraint,
    String, Text, URL, create_engine, text as sql_text,
)
from sqlalchemy.dialects.mysql import BIGINT as MYSQL_BIGINT, INTEGER as MYSQL_INTEGER, LONGTEXT, TINYINT
from sqlalchemy.orm import declarative_base, sessionmaker

load_dotenv(Path(__file__).resolve().parent / "n-omg.env", override=False)

MYSQL_HOST = os.getenv("MYSQL_HOST", "").strip()
MYSQL_PORT = int(os.getenv("MYSQL_PORT", "3306"))
MYSQL_USER = os.getenv("MYSQL_USER", "").strip()
MYSQL_PASSWORD = os.getenv("MYSQL_PASSWORD")
MYSQL_DATABASE = os.getenv("MYSQL_DATABASE", "OMG_Database").strip()

if not MYSQL_HOST:
    raise RuntimeError("MYSQL_HOST is missing from environment configuration")
if not 1 <= MYSQL_PORT <= 65535:
    raise RuntimeError("MYSQL_PORT is invalid")
if not MYSQL_USER:
    raise RuntimeError("MYSQL_USER is missing from environment configuration")
if not MYSQL_PASSWORD:
    raise RuntimeError("MYSQL_PASSWORD is missing from environment configuration")
if not re.fullmatch(r"[A-Za-z0-9_]+", MYSQL_DATABASE):
    raise RuntimeError("MYSQL_DATABASE may contain only letters, numbers and underscores")

Base = declarative_base()


def utc_now_naive():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(Base):
    __tablename__ = "users"
    user_id = Column(Integer().with_variant(MYSQL_INTEGER(unsigned=True), "mysql"), primary_key=True, autoincrement=True)
    account_id = Column(Integer, nullable=False, server_default=sql_text("0"))
    created_by = Column(Integer().with_variant(MYSQL_INTEGER(unsigned=True), "mysql"), nullable=True)
    full_name = Column(String(100), nullable=False)
    email = Column(String(320), nullable=False, unique=True)
    password_hash = Column(String(255), nullable=False)
    status = Column(
        Enum("active", "inactive", "suspended", "deleted", name="user_status"),
        nullable=False,
        server_default=sql_text("'active'"),
    )
    created_at = Column(DateTime, nullable=False, server_default=sql_text("CURRENT_TIMESTAMP"))
    updated_at = Column(
        DateTime,
        nullable=False,
        server_default=sql_text("CURRENT_TIMESTAMP"),
        onupdate=sql_text("CURRENT_TIMESTAMP"),
    )

    @property
    def id(self):
        return str(self.user_id)

    @id.setter
    def id(self, value):
        if value is not None:
            self.user_id = int(value)

    @property
    def name(self):
        return self.full_name

    @name.setter
    def name(self, value):
        self.full_name = value

    @property
    def is_active(self):
        return self.status == "active"

    @is_active.setter
    def is_active(self, value):
        self.status = "active" if value else "inactive"


class AuthSession(Base):
    __tablename__ = "sessions"
    session_id = Column(BIGINT().with_variant(MYSQL_BIGINT(unsigned=True), "mysql"), primary_key=True, autoincrement=True)
    user_id = Column(Integer().with_variant(MYSQL_INTEGER(unsigned=True), "mysql"), ForeignKey("users.user_id", ondelete="CASCADE", onupdate="CASCADE"), nullable=False, index=True)
    account_id = Column(Integer, nullable=False, index=True)
    token = Column(CHAR(64), nullable=False, unique=True)
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, nullable=False, server_default=sql_text("CURRENT_TIMESTAMP"))
    updated_at = Column(DateTime, nullable=True)

    @property
    def id(self):
        return str(self.session_id)

    @property
    def jti_hash(self):
        return self.token

    @jti_hash.setter
    def jti_hash(self, value):
        self.token = value

    @property
    def revoked_at(self):
        return self.updated_at if self.updated_at is not None else None

    @revoked_at.setter
    def revoked_at(self, value):
        self.updated_at = value


class ContentSecurityAudit(Base):
    __tablename__ = "content_security_audits"
    audit_id = Column(BIGINT().with_variant(MYSQL_BIGINT(unsigned=True), "mysql"), primary_key=True, autoincrement=True)
    reference_id = Column(String(128), nullable=True)
    account_id = Column(Integer, nullable=False)
    sender_address = Column(String(320), nullable=True)
    subject = Column(Text, nullable=False)
    body_content = Column(Text().with_variant(LONGTEXT(), "mysql"), nullable=True)
    status = Column(Enum("safe", "warning", "restricted", "none", name="audit_status"), nullable=False, server_default=sql_text("'none'"))
    is_valid_format = Column(Integer, nullable=False, server_default=sql_text("0"))
    confidence_score = Column(DECIMAL(5, 2), nullable=False, server_default=sql_text("0.00"))
    ml_validated_response = Column(Text, nullable=True)
    exception_details = Column(JSON, nullable=True)
    audit_checklist_log = Column(JSON, nullable=True)
    total_audit_result = Column(JSON, nullable=True)
    security_flags = Column(JSON, nullable=True)
    is_audit_passed = Column(Integer, nullable=False, server_default=sql_text("0"))
    verdict = Column(Enum("PENDING", "PASS", "QUARANTINE", "BLOCK", "MANUAL_REVIEW", name="audit_verdict"), nullable=False, server_default=sql_text("'PENDING'"))
    processing_time_ms = Column(DECIMAL(12, 3), nullable=True)
    created_at = Column(DateTime, nullable=False, server_default=sql_text("CURRENT_TIMESTAMP"))
    updated_at = Column(DateTime, nullable=True)

    __table_args__ = (
        Index("idx_audits_account_created", "account_id", "created_at"),
        Index("idx_audits_sender_address", "sender_address"),
        Index("idx_audits_verdict_status", "verdict", "status"),
        UniqueConstraint("audit_id", "account_id", name="uq_audits_audit_account"),
    )

    @property
    def audit_account_id(self):
        return self.account_id

# Legacy name retained temporarily while repository queries are migrated.
AnalysisRecord = ContentSecurityAudit


class ContentSecurityAuditText(Base):
    __tablename__ = "content_security_audit_text"
    text_audit_id = Column(BIGINT().with_variant(MYSQL_BIGINT(unsigned=True), "mysql"), primary_key=True, autoincrement=True)
    audit_id = Column(BIGINT().with_variant(MYSQL_BIGINT(unsigned=True), "mysql"), nullable=False)
    reference_id = Column(String(128), nullable=True)
    account_id = Column(Integer, nullable=False)
    text = Column(JSON, nullable=True)
    text_status = Column(Enum("safe", "warning", "restricted", "empty", name="text_audit_status"), nullable=False, server_default=sql_text("'empty'"))
    text_confidence_score = Column(DECIMAL(5, 2), nullable=True)
    validated_text_response = Column(Text, nullable=True)
    text_type = Column(String(30), nullable=True)
    created_at = Column(DateTime, nullable=False, server_default=sql_text("CURRENT_TIMESTAMP"))

    __table_args__ = (
        ForeignKeyConstraint(["audit_id", "account_id"], ["content_security_audits.audit_id", "content_security_audits.account_id"], ondelete="CASCADE", onupdate="CASCADE", name="fk_audit_text_transaction"),
        Index("uq_audit_text_transaction", "audit_id", unique=True),
    )


class ContentSecurityAuditUrl(Base):
    __tablename__ = "content_security_audit_urls"
    url_audit_id = Column(BIGINT().with_variant(MYSQL_BIGINT(unsigned=True), "mysql"), primary_key=True, autoincrement=True)
    audit_id = Column(BIGINT().with_variant(MYSQL_BIGINT(unsigned=True), "mysql"), nullable=False)
    reference_id = Column(String(128), nullable=True)
    account_id = Column(Integer, nullable=False)
    url = Column(JSON, nullable=True)
    url_status = Column(Enum("safe", "warning", "restricted", "empty", name="url_audit_status"), nullable=False, server_default=sql_text("'empty'"))
    url_confidence_score = Column(DECIMAL(5, 2), nullable=True)
    validated_url_response = Column(Text, nullable=True)
    created_at = Column(DateTime, nullable=False, server_default=sql_text("CURRENT_TIMESTAMP"))

    __table_args__ = (
        ForeignKeyConstraint(["audit_id", "account_id"], ["content_security_audits.audit_id", "content_security_audits.account_id"], ondelete="CASCADE", onupdate="CASCADE", name="fk_audit_urls_transaction"),
        Index("uq_audit_urls_transaction", "audit_id", unique=True),
    )


class ContentSecurityAuditAttachment(Base):
    __tablename__ = "content_security_audit_attachments"
    attachment_audit_id = Column(BIGINT().with_variant(MYSQL_BIGINT(unsigned=True), "mysql"), primary_key=True, autoincrement=True)
    audit_id = Column(BIGINT().with_variant(MYSQL_BIGINT(unsigned=True), "mysql"), nullable=False)
    reference_id = Column(String(128), nullable=True)
    account_id = Column(Integer, nullable=False)
    attachment = Column(JSON, nullable=True)
    attachments_status = Column(Enum("safe", "warning", "restricted", "empty", name="attachment_audit_status"), nullable=False, server_default=sql_text("'empty'"))
    attachments_confidence_score = Column(DECIMAL(5, 2), nullable=True)
    validated_attachment_response = Column(Text, nullable=True)
    attachments_type = Column(String(30), nullable=True)
    created_at = Column(DateTime, nullable=False, server_default=sql_text("CURRENT_TIMESTAMP"))

    __table_args__ = (
        ForeignKeyConstraint(["audit_id", "account_id"], ["content_security_audits.audit_id", "content_security_audits.account_id"], ondelete="CASCADE", onupdate="CASCADE", name="fk_audit_attachments_transaction"),
        Index("uq_audit_attachments_transaction", "audit_id", unique=True),
    )


class ContentSecurityAuditChecklist(Base):
    __tablename__ = "content_security_audit_checklist"
    checklist_id = Column(BIGINT().with_variant(MYSQL_BIGINT(unsigned=True), "mysql"), primary_key=True, autoincrement=True)
    audit_id = Column(BIGINT().with_variant(MYSQL_BIGINT(unsigned=True), "mysql"), nullable=False)
    reference_id = Column(String(128), nullable=True)
    account_id = Column(Integer, nullable=False)
    check_list = Column(JSON, nullable=False)

    __table_args__ = (
        ForeignKeyConstraint(["audit_id", "account_id"], ["content_security_audits.audit_id", "content_security_audits.account_id"], ondelete="CASCADE", onupdate="CASCADE", name="fk_checklist_audit"),
        Index("uq_checklist_audit_id", "audit_id", unique=True),
    )


_url = URL.create("mysql+pymysql", username=MYSQL_USER, password=MYSQL_PASSWORD, host=MYSQL_HOST, port=MYSQL_PORT, database=MYSQL_DATABASE, query={"charset": "utf8mb4"})
engine = create_engine(_url, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


def connect_to_mysql():
    server_url = URL.create(_url.drivername, username=MYSQL_USER, password=MYSQL_PASSWORD, host=MYSQL_HOST, port=MYSQL_PORT, query={"charset": "utf8mb4"})
    server_engine = create_engine(server_url, pool_pre_ping=True)
    try:
        with server_engine.begin() as connection:
            connection.execute(sql_text(f"CREATE DATABASE IF NOT EXISTS `{MYSQL_DATABASE}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"))
    finally:
        server_engine.dispose()

    with engine.begin() as connection:
        connection.execute(sql_text("SELECT 1"))
        # Never mutate legacy production tables at startup.
        from sqlalchemy import inspect
        inspector = inspect(connection)
        for table in Base.metadata.sorted_tables:
            if inspector.has_table(table.name):
                actual = {c["name"]: c for c in inspector.get_columns(table.name)}
                missing = set(table.columns.keys()) - set(actual)
                if missing:
                    raise RuntimeError(f"Schema migration required for {table.name}: missing {sorted(missing)}")
                for col in table.columns:
                    if isinstance(col.type, DECIMAL) and (getattr(actual[col.name]["type"], "precision", None), getattr(actual[col.name]["type"], "scale", None)) != (col.type.precision, col.type.scale):
                        raise RuntimeError(f"Schema migration required for {table.name}.{col.name}: decimal precision mismatch")

    # Use the canonical SQL DDL, including checks and unsigned types.
    schema = (Path(__file__).resolve().parent / "mysql_schema.sql").read_text(encoding="utf-8")
    schema = re.sub(r"/\*.*?\*/", "", schema, flags=re.S)
    schema = re.sub(r"(?m)^--.*$", "", schema)
    with engine.begin() as connection:
        for statement in schema.split(";"):
            if statement.strip().upper().startswith("CREATE TABLE"):
                connection.execute(sql_text(statement.strip()))
    print("MySQL connected successfully")


def close_database():
    engine.dispose()
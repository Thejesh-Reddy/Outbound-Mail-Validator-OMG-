"""MySQL persistence and secure analysis history for OMG."""

import logging

from datetime import datetime, timezone
from decimal import Decimal

from sqlalchemy import String, cast, exists as sql_exists, func, or_, text
from sqlalchemy.sql import cast
from sqlalchemy.types import String

from database import (
    ContentSecurityAudit,
    ContentSecurityAuditAttachment,
    ContentSecurityAuditChecklist,
    ContentSecurityAuditText,
    ContentSecurityAuditUrl,
    User,
    SessionLocal,
    engine,
    utc_now_naive,
)

logger = logging.getLogger(__name__)

TRANSACTION_LOCK = "omg_audit_sequence"

VALID_STATUSES = {
    "SAFE",
    "WARNING",
    "RESTRICTED",
}

AnalysisRecord = ContentSecurityAudit


# ============================================================
# SAVE EMAIL ANALYSIS
# ============================================================

def save_analysis(
    account_id: str,
    analysis_result: dict,
    email_data=None,
    request_id=None,
    user_email=None,
    uploaded_files=None,
    processing_time_ms=None,
    exception_details=None,
    reference_id=None,
):

    if not account_id:
        raise ValueError("Authenticated account ID is required")

    tx_key = "audit" if "audit" in analysis_result else "transaction"
    tx = analysis_result.get(tx_key)
    if not isinstance(tx, dict):
        raise ValueError("Analysis result must include a transaction or audit object")
    tx["reference_id"] = reference_id
    summary = analysis_result["summary"]
    text_section = summary.get("text") or {}
    url_section = summary.get("url") or {}
    attachment_section = summary.get("attachments") or {}
    checklist = analysis_result.get("check_list")
    if checklist is None:
        checklist = summary.get("check_list")

    status = str(tx["status"]).lower()
    if status not in {"safe", "warning", "restricted"}:
        raise ValueError("Invalid analysis status")

    score = tx["confidence_score"]
    confidence = Decimal(str(float(score) if score is not None else 0.0)).quantize(Decimal("0.01"))

    attachment_names = []
    attachment_types = []
    for uploaded in uploaded_files or []:
        name = getattr(uploaded, "filename", None)
        if name:
            attachment_names.append(name)
            suffix = name.rsplit(".", 1)[-1].lower() if "." in name else ""
            if suffix:
                attachment_types.append(suffix)

    verdict = {"safe": "PASS", "warning": "MANUAL_REVIEW", "restricted": "BLOCK"}[status]
    checklist_summary = analysis_result.get("checklist_summary")
    if checklist_summary is None:
        checklist_summary = summary.get("checklist_summary")

    with SessionLocal() as db:
        audit = ContentSecurityAudit(
            reference_id=reference_id,
            account_id=account_id,
            sender_address=(email_data or {}).get("from"),
            subject=(email_data or {}).get("subject") or tx.get("subject") or "",
            body_content=(email_data or {}).get("body"),
            status=status,
            is_valid_format=1,
            confidence_score=confidence,
            ml_validated_response=(
                tx.get("ml_validated_response")
                or tx.get("ml_response")
                or tx.get("message")
            ),
            exception_details=(
                exception_details
                if exception_details is not None
                else analysis_result.get("_error_details")
            ),
            audit_checklist_log=checklist_summary,
            total_audit_result=analysis_result,
            security_flags=None,
            is_audit_passed=1 if status == "safe" else 0,
            verdict=verdict,
            processing_time_ms=(
                Decimal(str(processing_time_ms)).quantize(Decimal("0.001"))
                if processing_time_ms is not None
                else None
            ),
            created_at=utc_now_naive(),
        )
        db.add(audit)
        db.flush()

        def module_confidence(section, key):
            value = section.get(key)
            if value is None:
                return None
            return Decimal(str(float(value))).quantize(Decimal("0.01"))

        db.add(ContentSecurityAuditText(
            audit_id=audit.audit_id,
            reference_id=reference_id,
            account_id=account_id,
            text=text_section,
            text_status=text_section.get("text_status", "empty").lower(),
            text_confidence_score=module_confidence(text_section, "text_confidence_score"),
            validated_text_response=text_section.get("text_message"),
            created_at=utc_now_naive(),
        ))
        db.add(ContentSecurityAuditUrl(
            audit_id=audit.audit_id,
            reference_id=reference_id,
            account_id=account_id,
            url=url_section,
            url_status=url_section.get("url_status", "empty").lower(),
            url_confidence_score=module_confidence(url_section, "url_confidence_score"),
            validated_url_response=url_section.get("url_message"),
            created_at=utc_now_naive(),
        ))
        db.add(ContentSecurityAuditAttachment(
            audit_id=audit.audit_id,
            reference_id=reference_id,
            account_id=account_id,
            attachment={
                "response": attachment_section,
                "filenames": attachment_names,
                "types": attachment_types,
            } if attachment_names or attachment_section.get("attachments_status") != "empty" else None,
            attachments_status=attachment_section.get("attachments_status", "empty").lower(),
            attachments_confidence_score=module_confidence(attachment_section, "attachments_confidence_score"),
            validated_attachment_response=attachment_section.get("attachments_message"),
            attachments_type=",".join(sorted(set(attachment_types)))[:30] if attachment_types else None,
            created_at=utc_now_naive(),
        ))
        db.add(ContentSecurityAuditChecklist(
            audit_id=audit.audit_id,
            reference_id=reference_id,
            account_id=account_id,
            check_list=checklist,
        ))

        tx["audit_id"] = audit.audit_id
        audit.total_audit_result = {**analysis_result, tx_key: dict(tx)}
        db.commit()
        return {
            "saved": True,
            "audit_id": audit.audit_id,
            "record_id": str(audit.audit_id),
        }


# ============================================================
# SECURE HISTORY FILTERS
# ============================================================

def _history_conditions(
    account_id,
    status=None,
    start_at=None,
    end_before=None,
    search=None,
    record_id=None,
):

    if not account_id:
        raise ValueError(
            "Authenticated account ID is required"
        )

    conditions = [
        ContentSecurityAudit.account_id == account_id
    ]

    if status:

        status = str(status).strip().lower()

        if status not in {"safe", "warning", "restricted", "none"}:
            raise ValueError("Invalid status filter")

        conditions.append(ContentSecurityAudit.status == status)

    if record_id:
        conditions.append(ContentSecurityAudit.audit_id == int(record_id))

    if start_at:
        conditions.append(ContentSecurityAudit.created_at >= start_at)

    if end_before:
        conditions.append(ContentSecurityAudit.created_at < end_before)

    if search:
        escaped = str(search).replace("!", "!!").replace("%", "!%").replace("_", "!_")
        pattern = f"%{escaped}%"
        conditions.append(or_(
            cast(ContentSecurityAudit.audit_id, String).like(pattern, escape="!"),
            ContentSecurityAudit.ml_validated_response.like(pattern, escape="!"),
            ContentSecurityAudit.subject.like(pattern, escape="!"),
        ))

    return conditions


# ============================================================
# QUERY ANALYSIS RECORDS
# ============================================================

def query_analysis_records(
    account_id=None,
    status=None,
    start_at=None,
    end_before=None,
    search=None,
    record_id=None,
    module=None,
    sort_by="created_at",
    descending=True,
    offset=0,
    limit=None,
):

    conditions = _history_conditions(
        account_id=account_id,
        status=status,
        start_at=start_at,
        end_before=end_before,
        search=search,
        record_id=record_id,
    )

    module_tables = {
        "content": (ContentSecurityAuditText, ContentSecurityAuditText.text_status),
        "urls": (ContentSecurityAuditUrl, ContentSecurityAuditUrl.url_status),
        "attachments": (ContentSecurityAuditAttachment, ContentSecurityAuditAttachment.attachments_status),
    }
    if module in module_tables:
        module_table, module_status = module_tables[module]
        conditions.append(
            sql_exists().where(
                module_table.audit_id == ContentSecurityAudit.audit_id,
                module_status != "empty",
            )
        )

    columns = {
        "created_at": ContentSecurityAudit.created_at,
        "status": ContentSecurityAudit.status,
        "confidence_score": ContentSecurityAudit.confidence_score,
        "audit_id": ContentSecurityAudit.audit_id,
        "user_email": User.email,
    }

    column = columns.get(
        sort_by,
        ContentSecurityAudit.created_at
    )

    with SessionLocal() as db:
        query = db.query(ContentSecurityAudit, User.email).outerjoin(
            User,
            ContentSecurityAudit.account_id == User.user_id,
        ).filter(*conditions)

        total = query.count()
        query = query.order_by(
            column.desc() if descending else column.asc(),
            ContentSecurityAudit.audit_id.desc() if descending else ContentSecurityAudit.audit_id.asc(),
        )

        if offset:
            query = query.offset(offset)
        if limit is not None:
            query = query.limit(max(0, int(limit)))

        records = []
        audits = query.all()

        audit_ids = [audit.audit_id for audit, _ in audits]
        if audit_ids:
            text_rows = {
                row.audit_id: row
                for row in db.query(ContentSecurityAuditText).filter(
                    ContentSecurityAuditText.audit_id.in_(audit_ids)
                ).all()
            }
            url_rows = {
                row.audit_id: row
                for row in db.query(ContentSecurityAuditUrl).filter(
                    ContentSecurityAuditUrl.audit_id.in_(audit_ids)
                ).all()
            }
            attachment_rows = {
                row.audit_id: row
                for row in db.query(ContentSecurityAuditAttachment).filter(
                    ContentSecurityAuditAttachment.audit_id.in_(audit_ids)
                ).all()
            }
            checklist_rows = {
                row.audit_id: row
                for row in db.query(ContentSecurityAuditChecklist).filter(
                    ContentSecurityAuditChecklist.audit_id.in_(audit_ids)
                ).all()
            }
        else:
            text_rows = {}
            url_rows = {}
            attachment_rows = {}
            checklist_rows = {}

        for audit, email in audits:
            records.append(_record_to_dict(
                audit,
                text_rows.get(audit.audit_id),
                url_rows.get(audit.audit_id),
                attachment_rows.get(audit.audit_id),
                checklist_rows.get(audit.audit_id),
                email,
            ))

        return int(total), records


def _contains_malware_finding(value):
    malware_codes = {"MALWARE_DETECTED", "MALWARE_INFECTED_FILE", "MALWARE_DOWNLOAD_URL"}
    malware_states = {"DETECTED", "INFECTED", "FOUND", "MALICIOUS"}

    if isinstance(value, dict):
        for key, child in value.items():
            normalized_key = str(key).lower()
            normalized_value = str(child).upper()
            if normalized_key in {"code", "finding_code", "rule_code", "failure_code"} and normalized_value in malware_codes:
                return True
            if normalized_key in {"malware", "malware_status"} and normalized_value in malware_states:
                return True
            if _contains_malware_finding(child):
                return True
    elif isinstance(value, list):
        return any(_contains_malware_finding(item) for item in value)

    return False


def query_validation_insights(account_id, start_at, end_before, include_malware=True):
    conditions = _history_conditions(
        account_id=account_id,
        start_at=start_at,
        end_before=end_before,
    )
    statuses = {"total": 0, "safe": 0, "warning": 0, "restricted": 0}
    trend = {}
    modules = [
        {"key": "content", "module": "Content", "safe": 0, "warning": 0, "restricted": 0, "empty": 0},
        {"key": "urls", "module": "URLs", "safe": 0, "warning": 0, "restricted": 0, "empty": 0},
        {"key": "attachments", "module": "Attachments", "safe": 0, "warning": 0, "restricted": 0, "empty": 0},
    ]
    module_specs = [
        (ContentSecurityAuditText, ContentSecurityAuditText.text_status),
        (ContentSecurityAuditUrl, ContentSecurityAuditUrl.url_status),
        (ContentSecurityAuditAttachment, ContentSecurityAuditAttachment.attachments_status),
    ]

    with SessionLocal() as db:
        status_rows = db.query(
            ContentSecurityAudit.status,
            func.count(ContentSecurityAudit.audit_id),
        ).filter(*conditions).group_by(ContentSecurityAudit.status).all()
        for status, count in status_rows:
            key = str(status or "none").lower()
            statuses[key] = int(count)
            statuses["total"] += int(count)

        date_expression = func.date(ContentSecurityAudit.created_at)
        trend_rows = db.query(
            date_expression,
            ContentSecurityAudit.status,
            func.count(ContentSecurityAudit.audit_id),
        ).filter(*conditions).group_by(
            date_expression,
            ContentSecurityAudit.status,
        ).all()
        for record_date, status, count in trend_rows:
            date_key = str(record_date)
            point = trend.setdefault(date_key, {"date": date_key, "safe": 0, "warning": 0, "restricted": 0})
            key = str(status or "none").lower()
            if key in point:
                point[key] = int(count)

        for module, (module_table, module_status) in zip(modules, module_specs):
            module_rows = db.query(
                module_status,
                func.count(ContentSecurityAudit.audit_id),
            ).outerjoin(
                module_table,
                module_table.audit_id == ContentSecurityAudit.audit_id,
            ).filter(*conditions).group_by(module_status).all()
            for status, count in module_rows:
                key = str(status or "empty").lower()
                if key not in module:
                    key = "empty"
                module[key] += int(count)

        malware_total = 0
        if include_malware:
            malware_patterns = [
                "%MALWARE_DETECTED%",
                "%MALWARE_INFECTED_FILE%",
                "%MALWARE_DOWNLOAD_URL%",
            ]
            malware_patterns.extend(
                f'%"{key}"%{state}%'
                for key in ("malware", "malware_status")
                for state in ("DETECTED", "INFECTED", "FOUND", "MALICIOUS")
            )
            malware_filter = or_(
                *(
                    cast(ContentSecurityAudit.total_audit_result, String).like(pattern)
                    for pattern in malware_patterns
                )
            )
            candidates = db.query(
                ContentSecurityAudit.total_audit_result,
            ).filter(*conditions, malware_filter).all()
            malware_total = sum(
                1 for (result,) in candidates if _contains_malware_finding(result)
            )

    return {
        "statuses": statuses,
        "trend": list(trend.values()),
        "modules": modules,
        "malware_total": malware_total,
    }


# ============================================================
# ACCOUNT HISTORY
# ============================================================

def get_account_history(
    account_id: str,
    limit: int = 50,
):

    _, records = query_analysis_records(
        account_id=account_id,
        limit=limit,
        sort_by="created_at",
        descending=True,
    )

    return records


# ============================================================
# SINGLE RECORD LOOKUP
# ============================================================

def get_analysis_by_id(
    account_id: str,
    record_id,
):

    _, records = query_analysis_records(
        account_id=account_id,
        record_id=record_id,
        limit=1,
    )

    return records[0] if records else None


# ============================================================
# AUTHORIZED USERS VIEW
# ============================================================

def query_unique_analysis_users(
    account_id=None,
    status=None,
    start_at=None,
    end_before=None,
    search=None,
    ascending=True,
    offset=0,
    limit=None,
    **kwargs,
):

    conditions = _history_conditions(
        account_id=account_id,
        status=status,
        start_at=start_at,
        end_before=end_before,
        search=search,
    )

    with SessionLocal() as db:

        query = db.query(
            User.email
        ).join(
            ContentSecurityAudit,
            ContentSecurityAudit.account_id == User.user_id,
        ).filter(
            *conditions
        ).distinct()

        total = query.count()

        query = query.order_by(
            User.email.asc()
            if ascending else User.email.desc()
        )

        if offset:
            query = query.offset(
                max(0, int(offset))
            )

        if limit is not None:
            query = query.limit(
                max(0, int(limit))
            )

        users = [
            {"user_email": email}
            for (email,) in query.all()
        ]

        return int(total), users


def _record_to_dict(audit, text_row=None, url_row=None, attachment_row=None, checklist_row=None, user_email=None):
    text_data = text_row.text if text_row else None
    url_data = url_row.url if url_row else None
    attachment_data = attachment_row.attachment if attachment_row else None

    return {
        "_id": str(audit.audit_id),
        "audit_id": audit.audit_id,
        "reference_id": audit.reference_id,
        "check_list": checklist_row.check_list if checklist_row else None,
        "account_id": audit.account_id,
        "user_email": user_email,
        "subject": audit.subject,
        "sender_address": audit.sender_address,
        "body_content": audit.body_content,
        "processing_time_ms": float(audit.processing_time_ms) if audit.processing_time_ms is not None else None,
        "analysis_result": audit.total_audit_result,
        "ml_validated_response": audit.ml_validated_response,
        "status": audit.status.upper() if audit.status else "NONE",
        "confidence_score": float(audit.confidence_score or 0),
        "message": audit.ml_validated_response,
        "text_result": text_data,
        "url_result": url_data,
        "attachment_result": attachment_data,
        "error_details": audit.exception_details,
        "text": text_data,
        "url": url_data,
        "attachments": attachment_data,
        "errors": audit.exception_details,
        "popup": "SHOW" if audit.status == "warning" else ("CLOSE" if audit.status == "restricted" else "NONE"),
        "created_at": audit.created_at.isoformat() if audit.created_at else None,
    }


def query_reference_ids(account_id):
    if not account_id:
        raise ValueError("Authenticated account ID is required")
    with SessionLocal() as db:
        return [value for (value,) in db.query(ContentSecurityAudit.reference_id).filter(
            ContentSecurityAudit.account_id == account_id,
            ContentSecurityAudit.reference_id.isnot(None),
            ContentSecurityAudit.reference_id != "",
        ).distinct().order_by(ContentSecurityAudit.reference_id).all()]

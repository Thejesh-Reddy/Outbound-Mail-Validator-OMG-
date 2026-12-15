"""Audit evidence from completed existing inspections; never infer a pass from verdict."""


TEXT = {
 'spam_check': ('SPAM',), 'promotional_check': ('PROMOTIONAL','PROMOTION'),
 'unsolicited_check': ('UNSOLICITED',), 'phishing_check': ('PHISHING',),
 'financial_fraud_check': ('FINANCIAL_FRAUD','PAYMENT_FRAUD','INVOICE_FRAUD','PAYMENT_REDIRECTION','INVESTMENT_SCAM','ADVANCE_FEE_SCAM'),
 'credential_harvesting_check': ('CREDENTIAL','MFA_CODE','OTP_OR_AUTH_CODE','PASSWORD_REQUEST'),
 'data_leakage_check': ('DISCLOSURE','EXFILTRATION','DATA_EXPOSURE','DATA_LEAKAGE','SENSITIVE_DATA_REQUEST'),
}

def codes(findings):
    return [str(f.get('code','')).upper()+' '+str(f.get('category','')).upper() for f in findings if isinstance(f,dict)]

def matched(items, patterns):
    return any(p in item for item in items for p in patterns)

def aggregate(values):
    if not values:
        return None

    if any(value is False for value in values):
        return False

    if all(value is True for value in values):
        return True

    return None

def build_checklist(content, urls, report, content_present=True, *, module_results=None):
    tc = codes(content.get('findings', [])); uc = codes(urls.get('findings', []))
    coverage = content.get('coverage', {})
    complete = content_present and all(coverage.get(k)=='complete' for k in ('runtime_text_rules','html_inspection','fraud_pattern_detection','contextual_text_rules'))
    text = {k: False if matched(tc,p) else True if complete else None for k,p in TEXT.items()}
    applicable = bool(urls.get('url_count') or uc)
    url_complete = applicable and urls.get('coverage',{}).get('url_syntax_inspection')=='complete'
    url = {
      'url_format_check': False if matched(uc,('MALFORMED_URL','INVALID_HOSTNAME','RESERVED_INVALID_DOMAIN','RESERVED_EXAMPLE_DOMAIN','AMBIGUOUS_URL','DNS_NXDOMAIN','NXDOMAIN','DOCUMENTATION_IP')) else True if url_complete else None,
      'malicious_url_check': False if matched(uc,('DANGEROUS_URL_SCHEME','KNOWN_MALICIOUS_URL','MALWARE_DOWNLOAD_URL')) else True if applicable and urls.get('coverage', {}).get('url_reputation') == 'complete' else None,
      'phishing_url_check': False if matched(uc,('LINK_TEXT_MISMATCH','INSECURE_LOGIN_URL','ACCOUNT_UPDATE_LINK_REVIEW','CREDENTIAL_CAPTURE_URL','PHISHING_URL')) else True if url_complete else None,
      'lookalike_domain_check': False if matched(uc, ('LOOKALIKE_DOMAIN','DECEPTIVE_SUBDOMAIN','TYPOSQUATTING_DOMAIN','BRAND_KEYWORD_IMPERSONATION')) else True if url_complete else None,
    }
    files = (report or {}).get("attachments") or []
    format_failure_codes = (
        "TYPE_MISMATCH",
        "INVALID_JSON", "INVALID_XML", "INVALID_ZIP", "EMPTY_FILE", "CORRUPT_FILE",
        "UNSUPPORTED_EXTENSION",
        "INVALID_FORMAT",
        "RESTRICTED_EXTENSION",
        "BLOCKED_EXTENSION",
        "DANGEROUS_EXTENSION",
        "EXECUTABLE_EXTENSION",
        "EXECUTABLE_ATTACHMENT",
        "SCRIPT_EXTENSION",
        "SCRIPT_ATTACHMENT",
        "MACRO_ENABLED_EXTENSION",
        "MACRO_ENABLED_ATTACHMENT",
        "FORBIDDEN_EXTENSION",
        "DOUBLE_EXTENSION",
        "DISALLOWED_FILE_TYPE",
        "RESTRICTED_FILE_TYPE",
        "INVALID_FILE_TYPE",
    )
    malware_failure_codes = (
        "MALWARE_DETECTED",
        "VIRUS_DETECTED",
        "TROJAN_DETECTED",
        "RANSOMWARE_DETECTED",
        "MALICIOUS_ATTACHMENT",
        "ANTIVIRUS_DETECTED",
        "CLAMAV_DETECTED",
    )

    antivirus_checks = []
    format_checks = []
    malware_checks = []

    for file_report in files:
        finding_codes = codes((file_report.get("findings") or []) + (file_report.get("advisories") or []))
        antivirus_status = str(
            file_report.get("antivirus") or ""
        ).strip().upper()
        malware_status = str(
            file_report.get("malware") or ""
        ).strip().upper()

        if matched(finding_codes, format_failure_codes):
            format_checks.append(False)
        elif file_report.get("detected_type"):
            format_checks.append(True)
        else:
            format_checks.append(None)

        if antivirus_status in {"DETECTED", "INFECTED", "FOUND", "MALICIOUS"}:
            antivirus_checks.append(False)
        elif antivirus_status == "CLEAN":
            antivirus_checks.append(True)
        else:
            antivirus_checks.append(None)

        if (
            matched(finding_codes, malware_failure_codes)
            or antivirus_status in {"DETECTED", "INFECTED", "FOUND", "MALICIOUS"}
            or malware_status in {"DETECTED", "INFECTED", "FOUND", "MALICIOUS"}
        ):
            malware_checks.append(False)
        elif malware_status == "CLEAN":
            malware_checks.append(True)
        else:
            malware_checks.append(None)

    envelope_codes = codes(((report or {}).get("findings") or []) + ((report or {}).get("popup") or {}).get("reasons", []))
    attachment = {
        "file_format_check": (
            False
            if matched(envelope_codes, format_failure_codes)
            else aggregate(format_checks)
        ),
        "antivirus_check": aggregate(antivirus_checks),
        "malware_check": (
            False
            if matched(envelope_codes, malware_failure_codes)
            else aggregate(malware_checks)
        ),
    }

    # Separate policy outcome from individual detector evidence. Never label
    # a file as malware or a URL as phishing merely because it was restricted.
    def policy_check(section):
        if not isinstance(section, dict):
            return None
        status = str(section.get("status", "")).upper()
        if status in {"WARNING", "RESTRICTED"}:
            return False
        if status == "SAFE":
            return True
        return None

    if module_results is not None:
        text["content_policy_check"] = policy_check(module_results.get("content"))
        url["url_policy_check"] = policy_check(module_results.get("urls"))
        attachment["attachment_policy_check"] = policy_check(module_results.get("attachments")) if report is not None else None

    return {
        "text_checks": text,
        "url_checks": url,
        "attachment_checks": attachment,
    }

def summarize(checklist):
    values=[v for group in checklist.values() for v in group.values()]
    return {
        'total_checks': len(values),
        'passed_checks': sum(v is True for v in values),
        'failed_checks': sum(v is False for v in values),
        'unverified_checks': sum(v is not True and v is not False for v in values),
    }

def failed_message(checklist):
    return '; '.join(k.removesuffix('_check').replace('_',' ').capitalize()+' check failed' for group in checklist.values() for k,v in group.items() if v is False)

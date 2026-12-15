"""Refresh approved OMG feeds. Configure feed URLs via environment variables."""
import idna
import csv
import argparse
import ipaddress
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import urlopen

FEEDS = {
    'malicious_urls.txt': ('OMG_MALICIOUS_URL_FEED', 'mixed'),
    'phishing_urls.txt': ('OMG_PHISHING_URL_FEED', 'url'),
    'malicious_domains.txt': ('OMG_MALICIOUS_DOMAIN_FEED', 'domain'),
    'adult_domains.txt': ('OMG_ADULT_DOMAIN_FEED', 'domain'),
    'gambling_domains.txt': ('OMG_GAMBLING_DOMAIN_FEED', 'domain'),
}
MAX_BYTES = 64 * 1024 * 1024

def normalize(raw, kind):
    line = raw.strip()
    if not line or line.startswith(('#', '!')):
        return None
    if kind == 'mixed':
                # Support URLHaus domain-anchor rules with $all.
        if line.startswith("||"):
            if not line.endswith("^$all"):
                return None

            candidate = line[2:-5]

            if (
                not candidate
                or any(c.isspace() for c in candidate)
                or any(c in candidate for c in "|*^$\\")
            ):
                return None

            # Reuse existing mixed-format validation.
            return normalize(candidate, "mixed")
        
        full = normalize(line, 'url')
        if full:
            return full
        # Exact domain anchors are host-wide rules; never reinterpret wildcards.
        anchor = re.fullmatch(r"\|\|([^/|*^$\\\\]+)\^", line)
        if anchor:
            value = normalize(anchor.group(1), "mixed")
            return value if value and value.startswith("host:") else None
        if len(line) > 8000 or any(c.isspace() for c in line) or any(c in line for c in "|*^$\\\\"):
            return None
        try:
            p = urlsplit("//" + line)
            if not p.hostname or p.username is not None or p.password is not None or p.fragment:
                return None
            port = p.port
            try:
                host = str(ipaddress.ip_address(p.hostname))
            except ValueError:
                host = idna.encode(p.hostname.rstrip("."), uts46=True).decode().lower()
                if "." not in host:
                    return None
            if p.path or p.query or port is not None:
                return "url-noscheme:" + line
            return "host:" + host
        except (ValueError, UnicodeError, idna.IDNAError):
            return None
    if kind == 'url':
        # Accept plain URLs, URLHaus CSV records and exact anchored URL filters.
        if line.startswith('|') and not line.startswith('||') and line.endswith('|'):
            line = line[1:-1]
        if not line.lower().startswith(('http://', 'https://')):
            try:
                fields = next(csv.reader([line], strict=True))
                if len(fields) >= 3 and fields[0].isdigit():
                    line = fields[2].strip()
            except (csv.Error, StopIteration):
                return None
        try:
            p = urlsplit(line)
            if (p.scheme not in ('http', 'https') or not p.hostname
                    or p.username is not None or p.password is not None
                    or len(line) > 8192 or any(c.isspace() or ord(c) < 32 for c in line)):
                return None
            p.port
            try:
                ipaddress.ip_address(p.hostname)
            except ValueError:
                idna.encode(p.hostname.rstrip('.'), uts46=True)
            return line
        except (ValueError, UnicodeError, idna.IDNAError):
            return None
    fields = line.split('#', 1)[0].split()
    if len(fields) == 2 and fields[0] in ('0.0.0.0', '127.0.0.1', '::'):
        line = fields[1]
    elif len(fields) == 1:
        line = fields[0]
    else:
        return None
    try:
        line = idna.encode(
            line.rstrip('.').lower(),
            uts46=True
        ).decode('ascii')
        ipaddress.ip_address(line)
        return None
    except (UnicodeError, idna.IDNAError):
        return None
    except ValueError:
        pass
    if len(line) <= 253 and '.' in line and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', p) for p in line.split('.')) and line not in ('localhost.localdomain', 'localdomain.localdomain'):
        return line
    return None

def refresh(target, source, kind):
    if urlsplit(source).scheme != 'https':
        raise ValueError('Feed source must use HTTPS')
    with urlopen(source, timeout=60) as response:
        if urlsplit(response.geturl()).scheme != 'https':
            raise ValueError('Non-HTTPS redirect')
        raw = response.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError('Feed exceeds size limit')
    body = raw.decode('utf-8-sig')
    if body.lstrip().startswith('<'):
        raise ValueError('Unexpected HTML/XML response')
    entries = set()
    accepted = rejected = 0
    for line in body.splitlines():
        if not line.strip() or line.lstrip().startswith(('#', '!')):
            continue
        value = normalize(line, kind)
        if value:
            entries.add(value)
            accepted += 1
        else:
            rejected += 1
    if not entries:
        raise ValueError('No valid entries (check source format)')
    if kind in {'url', 'mixed'} and rejected / (accepted + rejected) > 0.05:
        raise ValueError(f'Excessive invalid URL entries: {rejected}/{accepted + rejected}')
    if rejected:
        print(f'NOTICE {target.name}: skipped {rejected} unsupported or invalid entries')
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', newline='\n', dir=target.parent, delete=False) as f:
            tmp = Path(f.name)
            f.write('\n'.join(sorted(entries)) + '\n')
        os.replace(tmp, target)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
    return len(entries)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, default=Path(os.getenv('OMG_URL_THREAT_DIR', str(Path(__file__).resolve().parent / 'data'))))
    args = parser.parse_args()
    args.data_dir.mkdir(parents=True, exist_ok=True)
    failed = False
    for i, (name, (key, kind)) in enumerate(FEEDS.items()):
        source = os.getenv(key)
        if not source:
            print(f'SKIP {name}: configure {key}')
            failed |= i < 3
            continue
        try:
            count = refresh(args.data_dir / name, source, kind)
            print(f'OK {name}: {count} entries')
        except Exception as exc:
            reason = str(exc).replace(source, "[feed URL]")
            print(
                f"FAILED {name}: {type(exc).__name__}: "
                f"{reason}; previous file retained"
            )
            failed = True
    custom = args.data_dir / 'custom_blocklist.txt'
    if not custom.exists():
        with custom.open('x', encoding='utf-8') as f:
            f.write('# Organization-approved URLs and domains, one per line.\n')
    return int(failed)

if __name__ == '__main__':
    raise SystemExit(main())

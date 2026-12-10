"""Refresh approved OMG feeds. Configure feed URLs via environment variables."""
import argparse
import ipaddress
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import urlopen

FEEDS = {
    'malicious_urls.txt': ('OMG_MALICIOUS_URL_FEED', 'url'),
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
    if kind == 'url':
        try:
            p = urlsplit(line)
            if p.scheme in ('http', 'https') and p.hostname and not p.username and not any(c.isspace() for c in line):
                return line
        except ValueError:
            pass
        return None
    fields = line.split('#', 1)[0].split()
    if len(fields) == 2 and fields[0] in ('0.0.0.0', '127.0.0.1', '::'):
        line = fields[1]
    elif len(fields) == 1:
        line = fields[0]
    else:
        return None
    try:
        line = line.rstrip('.').lower().encode('idna').decode('ascii')
        ipaddress.ip_address(line)
        return None
    except UnicodeError:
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
    entries = {v for line in body.splitlines() if (v := normalize(line, kind))}
    if not entries:
        raise ValueError('No valid entries; previous file retained')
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

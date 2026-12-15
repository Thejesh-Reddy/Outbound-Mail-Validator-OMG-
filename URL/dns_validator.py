"""Bounded hostname-only DNS checks; never connects to URL destinations."""
import ipaddress, os, re, time, threading, hashlib
from urllib.parse import urlsplit
from concurrent.futures import ThreadPoolExecutor, wait
import dns.resolver
import dns.exception
import idna

_POOL = ThreadPoolExecutor(max_workers=8)
_SLOTS = threading.BoundedSemaphore(16)
_CACHE = {}
_LOCK = threading.Lock()

def resolve_host(host):
    with _LOCK:
        entry = _CACHE.get(host)
        if entry and entry[0] > time.monotonic(): return entry[1]
    resolver = dns.resolver.Resolver()
    addresses = []
    uncertain = False
    ttl = 300
    for kind in ('A', 'AAAA'):
        try:
            answer = resolver.resolve(host + '.', kind, lifetime=1.2, search=False)
            addresses.extend(str(x) for x in answer)
            ttl = min(ttl, answer.rrset.ttl)
        except dns.resolver.NXDOMAIN:
            if not addresses and not uncertain: return 'nxdomain'
            uncertain = True
        except dns.resolver.NoAnswer: pass
        except (dns.exception.DNSException, OSError): uncertain = True
    result = ('nonpublic' if any(not ipaddress.ip_address(x).is_global for x in addresses) else 'resolved') if addresses else ('unavailable' if uncertain else 'no_address')
    if result == 'resolved':
        with _LOCK:
            if len(_CACHE) >= 4096: _CACHE.clear()
            _CACHE[host] = (time.monotonic()+max(0,ttl), result)
    return result

def _job(host):
    try: return resolve_host(host)
    finally: _SLOTS.release()

def inspect_dns(candidates):
    findings=[]; hosts={}; jobs={}
    def add(code, message, host, block=False):
        findings.append(dict(code=code, category='SUSPICIOUS_LINK', severity='HIGH' if block else 'MEDIUM', confirmed=block, message=message, url_id=hashlib.sha256(host.encode()).hexdigest()[:24]))
    for url in candidates:
        try:
            host=idna.encode(urlsplit(url).hostname or '', uts46=True).decode().lower().rstrip('.')
        except (ValueError, idna.IDNAError): continue
        try: ipaddress.ip_address(host); continue
        except ValueError: pass
        if '.' not in host or host.rsplit('.',1)[-1] in {'invalid','example','test','localhost','local','internal','onion'}: continue
        if any(host==d or host.endswith('.'+d) for d in ('example.com','example.net','example.org')): continue
        hosts[host]=None
    if not hosts: return findings,'not_applicable'
    if os.getenv('OMG_ENABLE_DNS_CHECK','true').lower() not in {'true','1','yes'}: return findings,'not_performed'
    for host in hosts:
        label=host.split('.')[-2]
        if len(label)>=9 and sum(c.isdigit() for c in label)>=5 and any(c.isalpha() for c in label):
            add('RANDOM_LOOKING_DOMAIN','Hostname has an unusual digit-heavy label; review destination.',host)
        if len(jobs)<16 and _SLOTS.acquire(blocking=False):
            jobs[host]=_POOL.submit(_job,host)
    done,_=wait(jobs.values(),timeout=2.6)
    for host in hosts:
        f=jobs.get(host)
        try: result=f.result() if f in done else 'unavailable'
        except Exception: result='unavailable'
        if result=='nxdomain': add('DNS_NXDOMAIN','DNS reports that the hostname does not exist.',host,True)
        elif result=='no_address': add('DNS_NO_ADDRESS','Hostname has no A or AAAA address.',host,True)
        elif result=='nonpublic': add('DNS_NONPUBLIC_ADDRESS','Hostname resolves to a non-public address.',host)
        elif result!='resolved': add('DNS_UNVERIFIED','DNS resolution unavailable or inspection budget exceeded.',host)
    return findings,'dns_checked' if not any(x['code']=='DNS_UNVERIFIED' for x in findings) else 'dns_review_required'

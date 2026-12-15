"""Download configured feed only; never visit listed destinations."""
import os
from collections import Counter
from urllib.request import urlopen
from URL.update_threat_feeds import normalize, MAX_BYTES
from urllib.parse import urlsplit
source = os.environ["OMG_MALICIOUS_URL_FEED"]
if urlsplit(source).scheme != "https":
    raise ValueError("HTTPS required")
with urlopen(source, timeout=120) as response:
    if urlsplit(response.geturl()).scheme != "https":
        raise ValueError("HTTPS required")
    raw = response.read(MAX_BYTES+1)
if len(raw)>MAX_BYTES:
    raise ValueError("Feed too large")
counts = Counter()
samples = {}
for line in raw.decode("utf-8-sig").splitlines():
    line=line.strip()
    if not line or line.startswith(("#","!")): continue
    kind = ("domain anchor" if line.startswith("||") else "anchored" if line.startswith("|") else "full URL" if line.lower().startswith(("http://","https://")) else "host/path" if "/" in line else "other")
    valid = bool(normalize(line,"mixed"))
    counts[kind,valid]+=1
    if not valid:
        # Show syntax shape only, not live malicious destinations.
        shape = "".join("a" if c.isalpha() else "0" if c.isdigit() else c for c in line[:160])
        if len(samples.setdefault(kind,[]))<5: samples[kind].append(shape)
for key,count in counts.most_common(): print(key,count)
print("Rejected syntax samples:",samples)

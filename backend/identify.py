# ipidentify.py
# pip install ipwhois
import ipaddress

from ipwhois.asn import IPASN
from ipwhois.net import Net

_cache = {}  # ip -> owner description; only successful lookups are stored


def identify_ip(ip):
    """Return the ASN owner description for a public IP, or None."""
    if ip in _cache:
        return _cache[ip]
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if not addr.is_global:       # private, loopback, link-local, multicast...
        return None

    try:
        # DNS-only ASN lookup: one small query, no HTTPS to RDAP servers.
        result = IPASN(Net(ip)).lookup(asn_methods=["dns"])
        owner = result.get("asn_description")
        if owner:
            _cache[ip] = owner
        return owner
    except Exception as e:
        print(f"[WARN] Lookup failed for {ip}: {e}")
        return None

# ipidentify.py
# Install: pip install ipwhois

import ipaddress

from ipwhois.asn import IPASN
from ipwhois.net import Net

_cache = {}  # IP -> ASN owner description or "Not Found"


def identify_ip(ip):
    """
    Return the ASN owner description for a public IP.

    Returns None for invalid, private, reserved, or unsuccessful lookups.
    Successful and unsuccessful public-IP lookups are cached.
    """

    if ip in _cache:
        return _cache[ip]

    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None

    # Skip private, loopback, link-local, multicast, and reserved addresses.
    if not addr.is_global:
        return None

    try:
        # DNS-based ASN lookup.
        net = Net(ip)
        net.timeout = 3

        result = IPASN(net).lookup(asn_methods=["dns"])
        owner = result.get("asn_description")

        # Cache successful and unsuccessful lookups.
        _cache[ip] = owner or "Not Found"

        return owner

    except Exception as e:
        print(f"[WARN] Lookup failed for {ip}: {e}")

        # Cache failures to avoid repeatedly querying unavailable IPs.
        _cache[ip] = "Not Found"

        return None

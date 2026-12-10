"""Shared settings for the isolated lab network (WSL network namespaces).

Every lab host is a Linux network namespace named NS_PREFIX + host, plugged into one
bridge. The bridge has no IP address and no route out, so lab traffic never leaves it.

All lab scripts use only the Python standard library (Python 3.10+), so WSL's
built-in python3 runs them without installing anything.
"""

BRIDGE = "labbr"
NS_PREFIX = "cn-"
PREFIX_LEN = 24

HOSTS = {
    "server": "10.10.0.2",
    "client1": "10.10.0.11",
    "client2": "10.10.0.12",
    "client3": "10.10.0.13",
    "attacker": "10.10.0.66",
}
CLIENTS = ["client1", "client2", "client3"]
SERVER_IP = HOSTS["server"]
ATTACKER_IP = HOSTS["attacker"]

# Services on the server host
HTTP_PORT = 80          # web pages and file downloads
DNS_PORT = 53           # small DNS responder for the names below
LOGIN_PORT = 2222       # toy login service: answers OK or FAILED
SINK_PORT = 9999        # UDP sink (flood target)
CLOSED_PORT = 23        # nothing listens: the server answers SYN with RST
FILTERED_PORT = 3389    # dropped by the server's firewall: SYNs get no answer at all

# Names the lab DNS server knows (all point at the server). Anything else -> NXDOMAIN.
ZONE = ["www.lab", "intranet.lab", "files.lab", "news.lab", "mail.lab", "wiki.lab"]

# The one valid account on the login service (normal clients use it; attackers guess).
LOGIN_USER = "alice"
LOGIN_PASSWORD = "lab-pass"


def ns_name(host: str) -> str:
    return NS_PREFIX + host

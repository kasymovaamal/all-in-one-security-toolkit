"""Port Scanner module.

Checks which TCP ports are open on a target host. Open ports are potential
entry points, so knowing what's exposed is a basic defensive check.

For an educational toolkit, default to scanning localhost / your own machine.
Only scan hosts you own or have explicit permission to test.
"""

import socket

# A small set of well-known ports with what normally runs on them.
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    8080: "HTTP-alt",
}


def scan_port(host, port, timeout=0.5):
    """Return True if the TCP port is open (accepts a connection)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            return sock.connect_ex((host, port)) == 0
        except socket.gaierror:
            # Hostname could not be resolved.
            raise ValueError(f"Could not resolve host: {host}")


def scan(host="127.0.0.1", ports=None, timeout=0.5):
    """Scan a host for open ports.

    Returns a dict with the results and a short explanation.
    """
    if ports is None:
        ports = sorted(COMMON_PORTS.keys())

    open_ports = []
    for port in ports:
        if scan_port(host, port, timeout):
            open_ports.append({"port": port, "service": COMMON_PORTS.get(port, "unknown")})

    return {
        "host": host,
        "scanned": len(ports),
        "open_ports": open_ports,
        "explanation": (
            f"Found {len(open_ports)} open port(s) out of {len(ports)} checked. "
            "Each open port is a service reachable from the network and a possible "
            "entry point. Close or firewall any you don't need."
        ),
    }


if __name__ == "__main__":
    import json
    print(json.dumps(scan("127.0.0.1"), indent=2))

"""Modular SSRF validation utilities for user-supplied HTTP target URLs."""

import ipaddress
import socket
from typing import Callable, Sequence
from urllib.parse import urlsplit

IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
DnsResolver = Callable[[str, int], Sequence[str]]

_ALLOWED_SCHEMES = frozenset({"http", "https"})

_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
    }
)

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_THIS_NETWORK = ipaddress.ip_network("0.0.0.0/8")
_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)


class SSRFValidationError(ValueError):
    """Raised when an external URL targets a forbidden or unsafe destination."""


def default_dns_resolver(hostname: str, port: int) -> list[str]:
    """Resolve hostname via OS DNS and return unique IP address strings."""
    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFValidationError(f"DNS resolution failed for host '{hostname}'.") from exc

    ips: list[str] = []
    for _, _, _, _, sockaddr in addr_infos:
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        if raw_ip not in ips:
            ips.append(raw_ip)

    if not ips:
        raise SSRFValidationError(f"No IP addresses resolved for host '{hostname}'.")
    return ips


def is_restricted_ip(ip: IpAddress) -> bool:
    """Return True if the IP belongs to loopback, private, link-local, or reserved space."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return is_restricted_ip(ip.ipv4_mapped)

    if ip in _METADATA_IPS:
        return True
    if (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in _CGNAT_NETWORK or ip in _THIS_NETWORK:
            return True
    return False


def _validate_hostname_syntax(hostname: str) -> None:
    """Reject empty, localhost, and known internal metadata hostnames."""
    lowered = hostname.strip().rstrip(".").lower()
    if not lowered:
        raise SSRFValidationError("Target URL must contain a valid hostname.")
    if lowered in _BLOCKED_HOSTNAMES or lowered.endswith(".localhost"):
        raise SSRFValidationError(f"Blocked internal hostname '{hostname}'.")


class SSRFValidator:
    """Validates URL syntax, schemes, hostnames, and resolved destination IPs."""

    def __init__(self, dns_resolver: DnsResolver = default_dns_resolver) -> None:
        self._dns_resolver = dns_resolver

    def validate_url(self, url: str) -> list[str]:
        """Validate a URL against SSRF rules and return validated resolved IP strings."""
        if not isinstance(url, str) or "\\" in url or any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
            raise SSRFValidationError(
                "Target URL must not contain backslashes or control characters."
            )
        cleaned = url.strip()
        if not cleaned or any(ch.isspace() for ch in cleaned):
            raise SSRFValidationError(
                "Target URL must not be empty, contain backslashes, whitespace, or control characters."
            )

        parsed = urlsplit(cleaned)
        scheme = parsed.scheme.lower()
        if scheme not in _ALLOWED_SCHEMES:
            raise SSRFValidationError(f"Unsupported URL scheme '{parsed.scheme}'. Only HTTP/HTTPS allowed.")

        if parsed.username is not None or parsed.password is not None:
            raise SSRFValidationError("Target URL must not contain embedded credentials.")

        hostname = parsed.hostname
        if not hostname:
            raise SSRFValidationError("Target URL must include a hostname.")

        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise SSRFValidationError("Target URL contains an invalid port.") from exc

        _validate_hostname_syntax(hostname)

        # Check literal IP (including decimal/hex/octal/shorthand IPv4 forms) before DNS lookup.
        cleaned_host = hostname.split("%", 1)[0]
        literal_ip: IpAddress | None = None
        try:
            literal_ip = ipaddress.ip_address(cleaned_host)
        except ValueError:
            try:
                packed = socket.inet_aton(cleaned_host)
                literal_ip = ipaddress.IPv4Address(packed)
            except OSError:
                literal_ip = None

        if literal_ip is not None:
            if is_restricted_ip(literal_ip):
                raise SSRFValidationError(f"Blocked restricted IP address '{literal_ip}'.")
            return [str(literal_ip)]

        resolved_ips = list(self._dns_resolver(hostname, port))
        if not resolved_ips:
            raise SSRFValidationError(f"No IP addresses resolved for host '{hostname}'.")

        validated_ips: list[str] = []
        for ip_str in resolved_ips:
            try:
                parsed_ip = ipaddress.ip_address(ip_str.split("%", 1)[0])
            except ValueError as exc:
                raise SSRFValidationError(f"Invalid resolved IP address '{ip_str}'.") from exc
            if is_restricted_ip(parsed_ip):
                raise SSRFValidationError(
                    f"Host '{hostname}' resolved to restricted IP '{parsed_ip}'."
                )
            validated_ips.append(str(parsed_ip))

        return validated_ips


def validate_url_target(
    url: str,
    dns_resolver: DnsResolver = default_dns_resolver,
) -> list[str]:
    """Validate URL safety with default or custom DNS resolver."""
    return SSRFValidator(dns_resolver=dns_resolver).validate_url(url)

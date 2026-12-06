"""Trusted network source of a request (SEC-19).

The source limit of the rate limiter needs the network address of the
caller. That address must come from the TRUSTED INGRESS only: with API Gateway
it is the source address that the gateway itself puts into the request
context. A header that the client sends (X-Forwarded-For, Forwarded, X-Real-IP
and the like) and any field of the request body can be chosen by an attacker,
so they are never accepted here: trusted_source_from_ingress_address takes one
address and no headers at all.

A TrustedSourceContext cannot be built from request data. Its constructor
needs a key that is private to this module, and the rate limiter accepts
nothing else as a source. This separates data from trusted code inside one
process. It does NOT stop code that runs in the process and imports the
private key, and it does not prove that the caller really took the address
from the trusted ingress: the later API Gateway integration must do that, and
a test with the real gateway context stays an open requirement.

The address is reduced before it is used: an IPv4 address stays as it is, an
IPv6 address becomes its /64 network (one customer can usually use a whole
/64, so single IPv6 addresses would be a way around the limit), and an IPv4
address in IPv6 form becomes IPv4. An address that is missing or unusable
becomes ONE shared "unknown" source. It is not skipped, so an unusable value
cannot be used to avoid the source limit.

The address is personal data. It is held only in memory for the duration of
one request and the rate limiter stores only a keyed digest of it.
"""

import ipaddress
from typing import NoReturn

# The key that makes a context. It is private to this module.
_TRUST_KEY = object()

# A longer text is never a valid address. This bounds the work.
MAX_ADDRESS_LENGTH = 64

UNKNOWN_SOURCE = "unknown"
IPV4_PREFIX = "v4:"
IPV6_PREFIX = "v6:"
IPV6_NETWORK_BITS = 64

CONTEXT_ERROR = "invalid trusted source context"
CONTEXT_CHANGE_ERROR = "a trusted source context cannot be changed or copied"


class TrustedSourceContext:
    """The reduced source of a request, made by trusted code only."""

    __slots__ = ("_network",)

    def __init__(self, network: str, trust_key: object) -> None:
        # The check uses identity, so no other object can pass it.
        if trust_key is not _TRUST_KEY:
            raise TypeError(CONTEXT_ERROR)
        if type(network) is not str:
            raise TypeError(CONTEXT_ERROR)
        object.__setattr__(self, "_network", network)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError(CONTEXT_CHANGE_ERROR)

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError(CONTEXT_CHANGE_ERROR)

    def __reduce__(self) -> NoReturn:
        raise TypeError(CONTEXT_CHANGE_ERROR)

    def __repr__(self) -> str:
        # The address is personal data and never shown.
        return "TrustedSourceContext(<hidden>)"

    @property
    def network(self) -> str:
        return self._network


def trusted_source_from_ingress_address(address: object) -> TrustedSourceContext:
    """Return the source context for an address from the trusted ingress.

    Call this only with the address that the trusted ingress set (for API
    Gateway the source address of the request context), never with a header
    or a field of the request body. An unusable address gives the shared
    unknown source.
    """
    network = _reduce_address(address)
    return TrustedSourceContext(network, _TRUST_KEY)


def _reduce_address(address: object) -> str:
    if type(address) is not str:
        return UNKNOWN_SOURCE
    if len(address) == 0:
        return UNKNOWN_SOURCE
    if len(address) > MAX_ADDRESS_LENGTH:
        return UNKNOWN_SOURCE

    # A scope id ("fe80::1%eth0") is not part of an internet source address.
    if "%" in address:
        return UNKNOWN_SOURCE

    parsed = None
    try:
        # No stripping: a value with spaces is not an address.
        parsed = ipaddress.ip_address(address)
    except ValueError:
        parsed = None

    if parsed is None:
        return UNKNOWN_SOURCE

    if parsed.version == 6:
        mapped = parsed.ipv4_mapped
        if mapped is not None:
            parsed = mapped

    if parsed.version == 4:
        return IPV4_PREFIX + str(parsed)

    network = ipaddress.ip_network((parsed, IPV6_NETWORK_BITS), strict=False)
    return IPV6_PREFIX + str(network)

"""Which address a request came from.

X-Forwarded-For is written by whoever sends the request, so it is believed only
when the connection itself comes from an address the operator listed in
TRUSTED_PROXIES."""
import ipaddress


def parse_trusted(value: str) -> tuple:
    """Networks from a comma-separated list of addresses or CIDR ranges.
    Raises ValueError naming the first entry that is neither."""
    networks = []
    for entry in (e.strip() for e in value.split(",")):
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry))
        except ValueError:
            raise ValueError("TRUSTED_PROXIES must list IP addresses or CIDR ranges, "
                             f"got {entry!r}") from None
    return tuple(networks)


def _address(text: str):
    try:
        address = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    # A dual-stack socket reports IPv4 clients as ::ffff:a.b.c.d.
    return getattr(address, "ipv4_mapped", None) or address


def _is_trusted(address, trusted: tuple) -> bool:
    return address is not None and any(address in network for network in trusted)


def client_address(peer: str, forwarded: list, trusted: tuple) -> str:
    """`peer` is the address of the connection, `forwarded` the values of its
    X-Forwarded-For headers in order. Each proxy appends the address it received
    the request from, so the list is read from the right: the first entry that
    is not itself a trusted proxy is the client. Anything further left was
    supplied by that client."""
    if not _is_trusted(_address(peer), trusted):
        return peer
    client = peer
    for entry in reversed(",".join(forwarded).split(",")):
        address = _address(entry)
        if address is None:
            break
        client = str(address)
        if not _is_trusted(address, trusted):
            break
    return client

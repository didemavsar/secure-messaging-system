"""Birebir iletiler için ortak adres denetimleri."""

RESERVED = frozenset((None, "", "auto", "other"))


def is_peer(name):
    return isinstance(name, str) and name.strip() not in RESERVED


def addressed_to(header, username):
    sender = header.get("sender")
    return (not header.get("group_id") and is_peer(username) and header.get("target") == username
            and is_peer(sender) and sender != username)

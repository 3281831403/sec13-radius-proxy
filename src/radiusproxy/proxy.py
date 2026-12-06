"""RADIUS proxy: packet validation, suffix routing, attribute policy and loop defence."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid radius exchange"
STAGES = ("packet", "route", "attributes", "state", "verdict")
POLICIES = ("relaxed", "strict")
DEFAULT_POLICY = "strict"
CODES = ("access-accept", "access-reject", "access-request", "accounting-request")
ATTRIBUTES = (
    "class",
    "nas-ip-address",
    "proxy-state",
    "reply-message",
    "session-timeout",
    "user-name",
)
ROUTES = {
    "example": "10.20.0.1",
    "corp.example": "10.20.0.11",
    "guest.example": "10.20.0.12",
    "iot.corp.example": "10.20.0.111",
}
MAX_ATTRS = 12
MAX_PROXY = 2
MAX_HOPS = 8
MAX_TIMEOUT = 3600
STRICT_TIMEOUT = 600
REALM_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789.-"
USER_ATTR_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789.-_"
HEX_LOWER = "0123456789abcdef"


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _client(value):
    text = _text(value, 15)
    parts = text.split(".")
    if len(parts) != 4:
        raise ValueError(ERROR)
    for part in parts:
        if not part.isdigit():
            raise ValueError(ERROR)
        if len(part) > 1 and part.startswith("0"):
            raise ValueError(ERROR)
        if int(part) > 255:
            raise ValueError(ERROR)
    return text


def _realm(value):
    text = _text(value, 64)
    if len(text) < 3:
        raise ValueError(ERROR)
    if text[0] in ".-" or text[-1] in ".-" or ".." in text:
        raise ValueError(ERROR)
    if "." not in text:
        raise ValueError(ERROR)
    if any(char not in REALM_CHARS for char in text):
        raise ValueError(ERROR)
    return text


def _attribute(name, value):
    if name not in ATTRIBUTES:
        raise ValueError(ERROR)
    if name == "proxy-state":
        text = _text(value, 64)
        if len(text) < 8 or any(char not in HEX_LOWER for char in text):
            raise ValueError(ERROR)
        return text
    if name == "session-timeout":
        text = _text(value, 5)
        if not text.isdigit() or not 1 <= int(text) <= MAX_TIMEOUT:
            raise ValueError(ERROR)
        return text
    if name == "nas-ip-address":
        return _client(value)
    if name == "user-name":
        text = _text(value, 64)
        if any(char not in USER_ATTR_CHARS for char in text):
            raise ValueError(ERROR)
        return text
    text = _text(value, 64)
    if any(ord(char) < 0x21 or ord(char) > 0x7E for char in text):
        raise ValueError(ERROR)
    return text


def _canonical(value):
    """Recursively sort mapping keys and the packet's attribute pairs."""
    if isinstance(value, dict):
        return {key: _canonical(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        items = [_canonical(item) for item in value]
        if items and all(
            isinstance(item, list)
            and len(item) == 2
            and isinstance(item[0], str)
            for item in items
        ):
            return sorted(items, key=lambda pair: pair[0])
        return items
    return value


def canonical_packet(exchange):
    """Serialize a submitted exchange into comparable canonical bytes.

    Mapping keys and attribute-pair order are normalized so that two
    submissions differing only in write order produce the same bytes.
    """
    return json.dumps(
        _canonical(exchange), ensure_ascii=True, separators=(",", ":")
    ).encode("ascii")


def digest_of(exchange):
    """Derive the lowercase hexadecimal digest of a submitted exchange."""
    return hashlib.sha256(canonical_packet(exchange)).hexdigest()


def hop_seal(client, realm, identifier):
    """Derive the proxy seal appended for one forwarding hop."""
    material = "%s|%s|%d" % (client, realm, identifier)
    return hashlib.sha256(material.encode("ascii")).hexdigest()[:16]


def radius_profile(policy=DEFAULT_POLICY):
    """Report the attribute vocabulary, the route table and the budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "codes": list(CODES),
        "attributes": list(ATTRIBUTES),
        "routes": dict(ROUTES),
        "max_attrs": MAX_ATTRS,
        "max_proxy": MAX_PROXY,
        "max_hops": MAX_HOPS,
        "strict_timeout": STRICT_TIMEOUT,
        "stages": list(STAGES),
    }


def parse_packet(raw):
    """Check the envelope, the code, the identifier, the attributes and the path."""
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if set(raw) != {"client", "realm", "packet", "path"}:
        raise ValueError(ERROR)
    if not isinstance(raw["path"], list) or len(raw["path"]) > MAX_HOPS:
        raise ValueError(ERROR)
    path = [_realm(item) for item in raw["path"]]
    if len(set(path)) != len(path):
        raise ValueError(ERROR)
    packet = raw["packet"]
    if not isinstance(packet, dict) or set(packet) != {"code", "id", "attributes"}:
        raise ValueError(ERROR)
    code = _text(packet["code"], 24)
    if code not in CODES:
        raise ValueError(ERROR)
    attributes = packet["attributes"]
    if not isinstance(attributes, list) or len(attributes) > MAX_ATTRS:
        raise ValueError(ERROR)
    entries = []
    seen = []
    proxied = 0
    for entry in attributes:
        if not isinstance(entry, list) or len(entry) != 2:
            raise ValueError(ERROR)
        name = _text(entry[0], 24)
        if name == "proxy-state":
            proxied += 1
            if proxied > MAX_PROXY:
                raise ValueError(ERROR)
        else:
            if name in seen:
                raise ValueError(ERROR)
            seen.append(name)
        entries.append([name, _attribute(name, entry[1])])
    return {
        "state": "packet",
        "stage": "packet",
        "stages": list(STAGES[:1]),
        "source": raw,
        "client": _client(raw["client"]),
        "code": code,
        "identifier": _count(packet["id"], 0, 255),
        "attributes": sorted(entries),
        "path": path,
        "realm": "",
        "upstream": "",
        "policy": DEFAULT_POLICY,
    }


def check_route(state):
    """Pick the upstream by the longest matching realm suffix."""
    if state.get("state") != "packet":
        return state
    realm = _realm(state["source"]["realm"])
    match = ""
    for suffix in sorted(ROUTES, key=len, reverse=True):
        if realm == suffix or realm.endswith("." + suffix):
            match = suffix
            break
    if not match:
        raise ValueError(ERROR)
    out = dict(state)
    out["realm"] = realm
    out["suffix"] = match
    out["upstream"] = ROUTES[match]
    out["state"] = "routed"
    out["stage"] = "route"
    out["stages"] = list(STAGES[:2])
    return out


def check_attributes(state, policy=DEFAULT_POLICY):
    """Apply the attribute policy on top of the parsed attribute list."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "routed":
        return state
    if policy == "strict":
        for name, value in state["attributes"]:
            if name == "session-timeout" and int(value) > STRICT_TIMEOUT:
                raise ValueError(ERROR)
    out = dict(state)
    out["policy"] = policy
    out["state"] = "attrs"
    out["stage"] = "attributes"
    out["stages"] = list(STAGES[:3])
    return out


def check_path(state):
    """Refuse a relayed realm and record the hop count."""
    if state.get("state") != "attrs":
        return state
    if state["realm"] in state["path"] or len(state["path"]) > MAX_HOPS:
        raise ValueError(ERROR)
    out = dict(state)
    out["path_length"] = len(state["path"])
    out["state"] = "routed_path"
    out["stage"] = "state"
    out["stages"] = list(STAGES[:4])
    return out


def _reject(stage, reason):
    cutoff = STAGES.index(stage) + 1
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[:cutoff]),
        "upstream": "",
        "realm": "",
        "code": "",
        "hop_seal": "",
        "decision": "",
        "digest": "",
    }


def run_proxy(raw, policy=DEFAULT_POLICY):
    """Walk packet, route, attributes, state and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(raw, dict):
        return _reject("packet", "malformed_packet")
    try:
        parsed = parse_packet(raw)
    except ValueError:
        return _reject("packet", "malformed_packet")
    try:
        routed = check_route(parsed)
    except ValueError:
        return _reject("route", "no_route")
    try:
        attrs = check_attributes(routed, policy)
    except ValueError:
        return _reject("attributes", "attribute_denied")
    try:
        walked = check_path(attrs)
    except ValueError:
        return _reject("state", "loop_detected")
    return {
        "state": "published",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "upstream": walked["upstream"],
        "realm": walked["realm"],
        "code": walked["code"],
        "suffix": walked["suffix"],
        "path_length": walked["path_length"],
        "hop_seal": hop_seal(walked["client"], walked["realm"], walked["identifier"]),
        "policy": policy,
        "decision": "forward",
        "digest": digest_of(raw),
    }
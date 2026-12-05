"""Public smoke tests for the RADIUS proxy relay chain."""

from __future__ import annotations

import hashlib

import pytest

from radiusproxy import (
    STAGES,
    canonical_packet,
    check_attributes,
    check_path,
    check_route,
    digest_of,
    hop_seal,
    parse_packet,
    radius_profile,
    run_proxy,
)


def exchange(
    client="198.51.100.9",
    realm="corp.example",
    code="access-request",
    ident=7,
    attributes=None,
    path=None,
):
    return {
        "client": client,
        "realm": realm,
        "packet": {
            "code": code,
            "id": ident,
            "attributes": [["nas-ip-address", "192.0.2.10"], ["user-name", "alice"]]
            if attributes is None
            else [list(pair) for pair in attributes],
        },
        "path": [] if path is None else list(path),
    }


def attr(name, value):
    return [name, value]


def parsed(raw):
    return parse_packet(raw)


def routed(raw):
    return check_route(parsed(raw))


def attrs(raw, policy="strict"):
    return check_attributes(routed(raw), policy)


def test_profile_table_and_canonical_digest():
    front = radius_profile()
    assert front["policy"] == "strict"
    assert front["routes"] == {
        "example": "10.20.0.1",
        "corp.example": "10.20.0.11",
        "guest.example": "10.20.0.12",
        "iot.corp.example": "10.20.0.111",
    }
    assert front["attributes"] == [
        "class",
        "nas-ip-address",
        "proxy-state",
        "reply-message",
        "session-timeout",
        "user-name",
    ]
    assert front["max_hops"] == 8 and front["max_proxy"] == 2
    assert front["strict_timeout"] == 600 and front["stages"] == list(STAGES)
    with pytest.raises(ValueError):
        radius_profile("half")

    assert canonical_packet({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    raw = exchange()
    assert digest_of(raw) == hashlib.sha256(canonical_packet(raw)).hexdigest()
    one = parsed(raw)
    assert one["state"] == "packet" and one["stages"] == ["packet"]
    assert one["client"] == "198.51.100.9" and one["identifier"] == 7
    assert one["attributes"] == [["nas-ip-address", "192.0.2.10"], ["user-name", "alice"]]
    assert hop_seal("198.51.100.9", "corp.example", 7) == hop_seal("198.51.100.9", "corp.example", 7)
    assert len(hop_seal("198.51.100.9", "corp.example", 7)) == 16


def test_packet_envelope_and_path():
    with pytest.raises(ValueError):
        parsed(exchange(code="access-challenge"))
    with pytest.raises(ValueError):
        parsed(exchange(ident=256))
    with pytest.raises(ValueError):
        parsed(exchange(client="198.51.100.09"))
    with pytest.raises(ValueError):
        parsed(exchange(path=["corp"]))
    with pytest.raises(ValueError):
        parsed(exchange(path=["h0.example", "h0.example"]))
    with pytest.raises(ValueError):
        parsed(dict(exchange(), extra=1))
    nine = ["h%d.example" % index for index in range(9)]
    with pytest.raises(ValueError):
        parsed(exchange(path=nine))
    with pytest.raises(ValueError):
        parsed(exchange(attributes=[attr("framed-ip", "192.0.2.1")]))

    assert parsed(exchange(ident=0))["identifier"] == 0
    assert parsed(exchange(path=["h0.example", "h1.example"]))["path"] == ["h0.example", "h1.example"]


def test_attribute_vocabulary_and_shapes():
    with pytest.raises(ValueError):
        parsed(exchange(attributes=[attr("tunnel-type", "vlan")]))
    with pytest.raises(ValueError):
        parsed(exchange(attributes=[attr("user-name", "alice"), attr("user-name", "bob")]))
    with pytest.raises(ValueError):
        parsed(
            exchange(
                attributes=[
                    attr("proxy-state", "0123456789abcdef"),
                    attr("proxy-state", "fedcba9876543210"),
                    attr("proxy-state", "0011223344556677"),
                ]
            )
        )
    with pytest.raises(ValueError):
        parsed(exchange(attributes=[attr("proxy-state", "abc")]))
    with pytest.raises(ValueError):
        parsed(exchange(attributes=[attr("proxy-state", "0123456789ABCDEF")]))
    with pytest.raises(ValueError):
        parsed(exchange(attributes=[attr("user-name", "al ice")]))
    with pytest.raises(ValueError):
        parsed(exchange(attributes=[attr("nas-ip-address", "192.0.2.010")]))
    with pytest.raises(ValueError):
        parsed(exchange(attributes=[attr("session-timeout", "0")]))
    with pytest.raises(ValueError):
        parsed(exchange(attributes=[attr("session-timeout", "3601")]))

    two = parsed(
        exchange(
            attributes=[
                attr("proxy-state", "0123456789abcdef"),
                attr("proxy-state", "fedcba9876543210"),
                attr("user-name", "alice"),
            ]
        )
    )
    assert two["attributes"][0] == ["proxy-state", "0123456789abcdef"]
    assert parsed(exchange(attributes=[attr("session-timeout", "3600")]))["stages"] == ["packet"]


def test_route_uses_the_longest_suffix():
    assert routed(exchange(realm="corp.example"))["upstream"] == "10.20.0.11"
    assert routed(exchange(realm="guest.example"))["upstream"] == "10.20.0.12"
    assert routed(exchange(realm="iot.corp.example"))["upstream"] == "10.20.0.111"
    one = routed(exchange(realm="iot.corp.example"))
    assert one["suffix"] == "iot.corp.example" and one["stages"] == list(STAGES[:2])
    with pytest.raises(ValueError):
        routed(exchange(realm="evil.test"))
    with pytest.raises(ValueError):
        routed(exchange(realm="-corp.example"))


def test_policy_loop_and_staged_rollback():
    with pytest.raises(ValueError):
        attrs(exchange(attributes=[attr("session-timeout", "900")]))
    assert attrs(exchange(attributes=[attr("session-timeout", "900")]), "relaxed")["policy"] == "relaxed"
    assert attrs(exchange(attributes=[attr("session-timeout", "600")]))["stages"] == list(STAGES[:3])
    with pytest.raises(ValueError):
        attrs(exchange(), "half")
    with pytest.raises(ValueError):
        check_path(attrs(exchange(path=["corp.example"])))
    walked = check_path(attrs(exchange(path=["h0.example"])))
    assert walked["path_length"] == 1 and walked["stages"] == list(STAGES[:4])

    out = run_proxy(exchange(realm="evil.test"))
    assert out["state"] == "rejected" and out["stage"] == "route"
    assert out["stages"] == list(STAGES[:2])
    assert out["upstream"] == "" and out["realm"] == "" and out["decision"] == ""
    assert out["digest"] == ""
    with pytest.raises(ValueError):
        run_proxy(exchange(), "half")
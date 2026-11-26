"""End-to-end API tests for the RPKI cut-over guard.

Run from the repository root with the project venv:
    .venv/bin/python -m pytest -q
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.store import DEFAULT_SEED_PATH, load_seed_table, store


@pytest.fixture(autouse=True)
def _reset_state():
    store.reset(load_seed_table(DEFAULT_SEED_PATH))
    yield
    store.reset(load_seed_table(DEFAULT_SEED_PATH))


@pytest.fixture()
def client():
    return TestClient(app)


def announce(client: TestClient, prefix: str, asn, **extra):
    body = {"prefix": prefix, "origin_asn": asn, **extra}
    r = client.post("/api/bgp/announcements", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def put_candidate(client: TestClient, cid: str, records, version=None):
    body = {"records": records}
    if version is not None:
        body["version"] = version
    r = client.put(f"/api/candidates/{cid}", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def enable(client: TestClient, cid: str, **body):
    return client.post(f"/api/candidates/{cid}/enable", json=body or {})


SEED_RECORDS = [
    {"prefix": "192.0.2.0/24", "max_length": 25, "origin_asn": 65001},
    {"prefix": "198.51.100.0/24", "max_length": 28, "origin_asn": 65002},
    {"prefix": "203.0.113.0/24", "max_length": 24, "origin_asn": 65003},
]


def test_health_and_seed_loaded(client):
    r = client.get("/healthz")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "ok"
    assert data["active_version"] == "2026-11-26-active-1"
    assert data["announced_routes"] == 0

    table = client.get("/api/active/authorizations").json()
    assert table["record_count"] == 3
    assert table["fingerprint"].startswith("sha256:")


@pytest.mark.parametrize(
    "prefix,asn,state,reason",
    [
        ("192.0.2.0/24", 65001, "valid", None),
        ("192.0.2.128/25", 65001, "valid", None),
        # length within /24 but beyond maxLength 25
        ("192.0.2.192/26", 65001, "invalid", "max_length_exceeded"),
        # covering prefix but wrong origin ASN
        ("192.0.2.0/24", 65099, "invalid", "origin_as_unauthorized"),
        # no covering ROA
        ("198.18.0.0/16", 65010, "not_found", None),
    ],
)
def test_route_classification(client, prefix, asn, state, reason):
    result = announce(client, prefix, asn)
    verdict = result["validation"]
    assert verdict["state"] == state
    if reason is not None:
        assert verdict["reason"] == reason
    assert result["active_version"] == "2026-11-26-active-1"


def test_asn_string_form_accepted(client):
    result = announce(client, "192.0.2.0/24", "AS65001")
    assert result["route"]["origin_asn"] == 65001
    assert result["validation"]["state"] == "valid"


def test_routes_distinguished_by_prefix_and_asn(client):
    announce(client, "192.0.2.0/24", 65001)
    announce(client, "192.0.2.0/24", 65099)  # same prefix, different origin
    routes = client.get("/api/routes").json()["routes"]
    assert len(routes) == 2

    # Withdrawing one exact (prefix, ASN) leaves the other.
    r = client.post(
        "/api/bgp/withdrawals",
        json={"prefix": "192.0.2.0/24", "origin_asn": 65099},
    )
    assert r.status_code == 200
    assert r.json()["removed_count"] == 1
    routes = client.get("/api/routes").json()["routes"]
    assert len(routes) == 1
    assert routes[0]["origin_asn"] == 65001


def test_withdraw_without_asn_removes_all_origins_of_prefix(client):
    announce(client, "192.0.2.0/24", 65001)
    announce(client, "192.0.2.0/24", 65099)
    r = client.post("/api/bgp/withdrawals", json={"prefix": "192.0.2.0/24"})
    assert r.json()["removed_count"] == 2
    assert client.get("/api/routes").json()["count"] == 0

    # Idempotent: withdrawing again removes nothing but is still 200.
    r = client.post("/api/bgp/withdrawals", json={"prefix": "192.0.2.0/24"})
    assert r.status_code == 200
    assert r.json()["removed_count"] == 0


def test_invalid_prefixes_rejected(client):
    # IPv6 is out of scope.
    r = client.post(
        "/api/bgp/announcements",
        json={"prefix": "2001:db8::/32", "origin_asn": 65001},
    )
    assert r.status_code == 422
    # Host bits set (non-strict prefix).
    r = client.post(
        "/api/bgp/announcements",
        json={"prefix": "192.0.2.7/24", "origin_asn": 65001},
    )
    assert r.status_code == 422
    # max_length below prefix length.
    r = client.put(
        "/api/candidates/bad",
        json={
            "version": "bad-1",
            "records": [
                {"prefix": "192.0.2.0/24", "max_length": 23, "origin_asn": 65001}
            ],
        },
    )
    assert r.status_code == 422


def test_trial_reports_new_invalid_routes(client):
    # Allowed under active table: valid and not_found routes.
    announce(client, "192.0.2.0/24", 65001)
    announce(client, "198.18.0.0/16", 65010)

    # Candidate moves 192.0.2.0/24 to a different ASN -> new Invalid.
    data = put_candidate(
        client,
        "c1",
        [
            {"prefix": "192.0.2.0/24", "max_length": 25, "origin_asn": 65077},
        ],
        version="v2-draft",
    )
    trial = data["trial"]
    assert trial["authorization_version"] == "v2-draft"
    assert trial["new_invalid_count"] == 1
    blocker = trial["new_invalid"][0]
    assert blocker["prefix"] == "192.0.2.0/24"
    assert blocker["origin_asn"] == 65001
    assert blocker["active_state"] == "valid"
    assert blocker["candidate_state"] == "invalid"


def test_new_announcement_after_clean_trial_blocks_enable(client):
    # Baseline route; candidate only ADDS an authorization -> clean trial.
    announce(client, "198.18.0.0/16", 65010)
    data = put_candidate(
        client,
        "cutover",
        SEED_RECORDS
        + [{"prefix": "198.18.0.0/16", "max_length": 24, "origin_asn": 65010}],
        version="v2-final",
    )
    trial_id = data["trial"]["trial_id"]
    assert data["trial"]["new_invalid_count"] == 0

    # New routes arrive AFTER trial. Receipts are still judged by active v1,
    # under which 198.18/16 has no covering ROA -> not_found (allowed).
    rcpt_as = announce(client, "198.18.1.0/24", 65099, collector="collector-a")
    assert rcpt_as["active_version"] == "2026-11-26-active-1"
    assert rcpt_as["validation"]["state"] == "not_found"

    rcpt_len = announce(client, "198.18.0.0/25", 65010)
    assert rcpt_len["validation"]["state"] == "not_found"

    # Enable with unchanged authorization version -> live recheck blocks.
    r = enable(client, "cutover", trial_id=trial_id)
    assert r.status_code == 409
    detail = r.json()["detail"]
    assert detail["code"] == "ENABLE_BLOCKED"
    assert detail["recheck"]["routes_checked"] == 3
    assert detail["recheck"]["new_invalid_count"] == 2
    prefixes = {b["prefix"] for b in detail["blockers"]}
    assert prefixes == {"198.18.1.0/24", "198.18.0.0/25"}
    reasons = {b["prefix"]: b["candidate_reason"] for b in detail["blockers"]}
    assert reasons["198.18.1.0/24"] == "origin_as_unauthorized"
    assert reasons["198.18.0.0/25"] == "max_length_exceeded"

    # Active table must be untouched.
    health = client.get("/healthz").json()
    assert health["active_version"] == "2026-11-26-active-1"

    # Withdraw the still-announced blockers, then the SAME trial enables:
    # version unchanged, but recheck now sees no blockers.
    for prefix, asn in [
        ("198.18.1.0/24", 65099),
        ("198.18.0.0/25", 65010),
    ]:
        w = client.post(
            "/api/bgp/withdrawals", json={"prefix": prefix, "origin_asn": asn}
        )
        assert w.status_code == 200

    r = enable(client, "cutover", trial_id=trial_id)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["enabled"] is True
    assert body["already_active"] is False
    assert body["active_version"] == "v2-final"
    assert body["recheck"]["new_invalid_count"] == 0

    # Table really switched: the formerly allowed bad-origin route receipt
    # is now Invalid under the new effective table.
    rcpt = announce(client, "198.18.1.0/24", 65099)
    assert rcpt["active_version"] == "v2-final"
    assert rcpt["validation"]["state"] == "invalid"


def test_changed_candidate_authorization_requires_retrial(client):
    announce(client, "198.18.0.0/16", 65010)

    r1 = put_candidate(
        client,
        "c",
        SEED_RECORDS
        + [{"prefix": "198.18.0.0/16", "max_length": 16, "origin_asn": 65010}],
        version="rc1",
    )
    old_trial = r1["trial"]["trial_id"]

    # Replace whole table under the same candidate id -> authorization changes.
    r2 = put_candidate(
        client,
        "c",
        SEED_RECORDS
        + [{"prefix": "198.18.0.0/16", "max_length": 24, "origin_asn": 65010}],
        version="rc2",
    )
    new_trial = r2["trial"]["trial_id"]
    assert old_trial != new_trial

    # Presenting the stale trial token is rejected with RETRIAL_REQUIRED.
    r = enable(client, "c", trial_id=old_trial)
    assert r.status_code == 409
    detail = r.json()["detail"]
    assert detail["code"] == "RETRIAL_REQUIRED"
    assert detail["reason"] == "candidate_authorization_changed"

    # A wrong asserted version is likewise rejected.
    r = enable(client, "c", authorization_version="rc1")
    assert r.status_code == 409
    assert r.json()["detail"]["code"] == "RETRIAL_REQUIRED"

    # Explicit retrial produces a usable token and enable succeeds.
    rt = client.post("/api/candidates/c/trial").json()
    r = enable(client, "c", trial_id=rt["trial_id"])
    assert r.status_code == 200, r.text
    assert r.json()["active_version"] == "rc2"


def test_active_table_changed_since_trial_requires_retrial(client):
    """Two candidates: enabling A moves the active table, so B's trial is stale."""
    announce(client, "198.18.0.0/16", 65010)

    a = put_candidate(
        client,
        "a",
        SEED_RECORDS
        + [{"prefix": "203.0.113.128/25", "max_length": 25, "origin_asn": 65003}],
        version="v-a",
    )
    b = put_candidate(
        client,
        "b",
        SEED_RECORDS
        + [{"prefix": "203.0.113.0/25", "max_length": 25, "origin_asn": 65004}],
        version="v-b",
    )
    trial_b = b["trial"]["trial_id"]

    assert enable(client, "a", trial_id=a["trial"]["trial_id"]).status_code == 200

    r = enable(client, "b", trial_id=trial_b)
    assert r.status_code == 409
    detail = r.json()["detail"]
    assert detail["code"] == "RETRIAL_REQUIRED"
    assert detail["reason"] == "active_table_changed"


def test_trial_blocker_can_disappear_after_withdrawal_without_retrial(client):
    # Active table has no 198.18/16 cover -> this route is allowed (NotFound).
    announce(client, "198.18.1.0/24", 65099)
    data = put_candidate(
        client,
        "c",
        [{"prefix": "198.18.0.0/16", "max_length": 24, "origin_asn": 65010}],
        version="v-x",
    )
    tid = data["trial"]["trial_id"]
    assert data["trial"]["new_invalid_count"] == 1

    # ... but operators withdraw it before enable; same trial token then works
    # because enable rechecks the live route set.
    client.post(
        "/api/bgp/withdrawals",
        json={"prefix": "198.18.1.0/24", "origin_asn": 65099},
    )
    r = enable(client, "c", trial_id=tid)
    assert r.status_code == 200, r.text


def test_enable_unknown_candidate_404(client):
    r = enable(client, "nope")
    assert r.status_code == 404


def test_post_duplicate_candidate_id_conflicts(client):
    body = {"candidate_id": "dup", "version": "v1", "records": SEED_RECORDS}
    assert client.post("/api/candidates", json=body).status_code == 201
    r = client.post("/api/candidates", json=body)
    assert r.status_code == 409
    assert r.json()["detail"]["code"] == "CANDIDATE_EXISTS"


def test_enable_without_trial_for_freshly_posted_candidate_uses_latest(client):
    r = client.post(
        "/api/candidates",
        json={
            "candidate_id": "auto",
            "version": "v9",
            "records": SEED_RECORDS,
        },
    )
    assert r.status_code == 201
    # No explicit trial_id: latest trial is used; table equals seed content
    # except version label -> fingerprint differs, recheck clean -> enabled.
    r = enable(client, "auto")
    assert r.status_code == 200, r.text
    assert r.json()["active_version"] == "v9"


# ---------------------------------------------------------------------------
# Decoded BGP UPDATE packet ingress (new collector feed)
# ---------------------------------------------------------------------------


def update(client: TestClient, collector: str, peer: str, asn, **fields):
    body = {
        "collector": collector,
        "peer": peer,
        "origin_asn": asn,
        "withdrawn_prefixes": fields.pop("withdrawn", []),
        "announced_prefixes": fields.pop("announced", []),
        **fields,
    }
    r = client.post("/api/bgp/updates", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def route_index(client: TestClient):
    routes = client.get("/api/routes").json()["routes"]
    return {(r["prefix"], r["origin_asn"]): r for r in routes}


def test_update_announcement_creates_route_with_peer_source(client):
    data = update(
        client, "collector-a", "198.51.100.1", 65001,
        announced=["192.0.2.0/24"],
    )
    assert data["source_kind"] == "peer"
    assert data["source_id"] == "peer:collector-a/198.51.100.1"
    assert data["summary"]["announced"] == 1
    action = data["actions"][0]
    assert action["action"] == "announced"
    assert action["effect"] == "route_added"

    route = route_index(client)[("192.0.2.0/24", 65001)]
    assert route["source_count"] == 1
    source = route["sources"][0]
    assert source["source_kind"] == "peer"
    assert source["collector"] == "collector-a"
    assert source["peer"] == "198.51.100.1"
    assert route["validation"]["state"] == "valid"


def test_same_peer_same_prefix_keeps_only_latest_origin(client):
    update(client, "c1", "p1", 65001, announced=["192.0.2.0/24"])
    data = update(client, "c1", "p1", 65099, announced=["192.0.2.0/24"])

    action = data["actions"][0]
    assert action["action"] == "re-originated"
    assert action["peer_previous_origin_asn"] == 65001
    assert action["origin_asn"] == 65099
    assert action["old_route_effect"] == "route_removed"

    index = route_index(client)
    assert ("192.0.2.0/24", 65001) not in index
    route = index[("192.0.2.0/24", 65099)]
    assert route["source_count"] == 1
    assert route["sources"][0]["peer"] == "p1"
    # first_seen is preserved across the re-origination, last_seen refreshed.
    assert route["sources"][0]["first_seen_at"] == route["first_seen_at"]


def test_withdraw_and_announce_same_prefix_in_one_packet_announce_wins(client):
    data = update(
        client, "c1", "p1", 65001,
        withdrawn=["192.0.2.0/24"],
        announced=["192.0.2.0/24"],
    )
    # No withdrawal action at all: the prefix is treated as announced once.
    assert data["withdrawn_prefixes"] == []
    assert data["announced_prefixes"] == ["192.0.2.0/24"]
    assert data["summary"] == {
        "withdrawn": 0,
        "announced": 1,
        "re_originated": 0,
        "routes_for_touched_prefixes": 1,
    }
    assert ("192.0.2.0/24", 65001) in route_index(client)


def test_route_removed_only_after_last_source_withdraws(client):
    # Two neighbors of (possibly different) collectors announce the same route.
    update(client, "collector-a", "peer-1", 65001, announced=["192.0.2.0/24"])
    update(client, "collector-a", "peer-2", 65001, announced=["192.0.2.0/24"])
    route = route_index(client)[("192.0.2.0/24", 65001)]
    assert route["source_count"] == 2

    data = update(
        client, "collector-a", "peer-1", 65001,
        withdrawn=["192.0.2.0/24"],
    )
    assert data["actions"][0]["effect"] == "source_removed"
    route = route_index(client)[("192.0.2.0/24", 65001)]
    assert route["source_count"] == 1
    assert route["sources"][0]["peer"] == "peer-2"

    data = update(
        client, "collector-a", "peer-2", 65001,
        withdrawn=["192.0.2.0/24"],
    )
    assert data["actions"][0]["effect"] == "route_removed"
    assert ("192.0.2.0/24", 65001) not in route_index(client)


def test_withdrawal_is_scoped_to_the_sending_peer_only(client):
    update(client, "collector-a", "peer-1", 65001, announced=["192.0.2.0/24"])
    update(client, "collector-a", "peer-2", 65001, announced=["192.0.2.0/24"])

    # A peer that never announced this prefix withdrawing it is a no-op and
    # must not remove the other peers' sources.
    data = update(
        client, "collector-a", "peer-3", 65001,
        withdrawn=["192.0.2.0/24"],
    )
    assert data["actions"][0]["effect"] == "no_change"
    route = route_index(client)[("192.0.2.0/24", 65001)]
    assert route["source_count"] == 2
    assert {s["peer"] for s in route["sources"]} == {"peer-1", "peer-2"}


def test_unknown_withdrawal_is_idempotent_and_changes_nothing(client):
    update(client, "c1", "p1", 65001, announced=["192.0.2.0/24"])
    before = client.get("/api/routes").json()
    data = update(client, "c1", "p1", 65001, withdrawn=["198.18.0.0/16"])
    assert data["actions"][0]["effect"] == "no_change"
    assert client.get("/api/routes").json() == before


def test_reorigination_when_other_sources_keep_both_routes(client):
    # Add-Path is unsupported: each peer has one origin per prefix.
    # peer-1 announces 65001, peer-2 announces 65099 for the same prefix.
    update(client, "c1", "peer-1", 65001, announced=["192.0.2.0/24"])
    update(client, "c1", "peer-2", 65099, announced=["192.0.2.0/24"])

    index = route_index(client)
    assert index[("192.0.2.0/24", 65001)]["source_count"] == 1
    assert index[("192.0.2.0/24", 65099)]["source_count"] == 1

    # Re-announcing the same origin is a refresh, not a re-origination.
    data = update(client, "c1", "peer-2", 65099, announced=["192.0.2.0/24"])
    assert data["actions"][0]["action"] == "announced"
    assert data["actions"][0]["effect"] == "refreshed"

    # peer-1 re-originates to 65099: the 65001 route loses its last source and
    # is removed; the 65099 route aggregates both peers.
    data = update(client, "c1", "peer-1", 65099, announced=["192.0.2.0/24"])
    action = data["actions"][0]
    assert action["action"] == "re-originated"
    assert action["peer_previous_origin_asn"] == 65001
    assert action["old_route_effect"] == "route_removed"
    index = route_index(client)
    assert ("192.0.2.0/24", 65001) not in index
    route = index[("192.0.2.0/24", 65099)]
    assert {s["peer"] for s in route["sources"]} == {"peer-1", "peer-2"}


def test_legacy_announcement_is_its_own_source_alongside_peer(client):
    update(client, "collector-a", "peer-1", 65001, announced=["192.0.2.0/24"])
    legacy = announce(client, "192.0.2.0/24", 65001, collector="old-collector")
    assert legacy["source_kind"] == "legacy"
    assert legacy["source_id"].startswith("legacy:")

    route = route_index(client)[("192.0.2.0/24", 65001)]
    assert route["source_count"] == 2
    kinds = {s["source_kind"] for s in route["sources"]}
    assert kinds == {"peer", "legacy"}

    # The packet-path withdrawal must not remove the legacy source.
    update(client, "collector-a", "peer-1", 65001, withdrawn=["192.0.2.0/24"])
    route = route_index(client)[("192.0.2.0/24", 65001)]
    assert route["source_count"] == 1
    assert route["sources"][0]["source_kind"] == "legacy"

    # The legacy withdrawal then removes the last source.
    r = client.post(
        "/api/bgp/withdrawals",
        json={"prefix": "192.0.2.0/24", "origin_asn": 65001},
    )
    assert r.json()["removed_count"] == 1
    assert ("192.0.2.0/24", 65001) not in route_index(client)


def test_legacy_withdrawal_does_not_touch_peer_sources(client):
    update(client, "collector-a", "peer-1", 65001, announced=["192.0.2.0/24"])
    r = client.post(
        "/api/bgp/withdrawals",
        json={"prefix": "192.0.2.0/24", "origin_asn": 65001},
    )
    assert r.json()["removed_count"] == 0
    route = route_index(client)[("192.0.2.0/24", 65001)]
    assert route["sources"][0]["source_kind"] == "peer"


def test_packet_only_touches_its_own_prefixes(client):
    update(client, "c1", "p1", 65001, announced=["192.0.2.0/24"])
    update(client, "c1", "p1", 65002, announced=["198.51.100.0/24"])
    untouched = route_index(client)[("198.51.100.0/24", 65002)]
    first_seen = untouched["first_seen_at"]
    source_seen = untouched["sources"][0]["last_seen_at"]

    # A packet for a different prefix must not refresh/count the other route.
    update(
        client, "c1", "p1", 65010,
        announced=["198.18.0.0/16"], withdrawn=["203.0.113.0/24"],
    )
    still = route_index(client)[("198.51.100.0/24", 65002)]
    assert still["first_seen_at"] == first_seen
    assert still["sources"][0]["last_seen_at"] == source_seen
    assert still["announcement_count"] == 1


def test_malformed_packet_rejected_whole_and_table_unchanged(client):
    update(client, "c1", "p1", 65001, announced=["192.0.2.0/24"])
    before = client.get("/api/routes").json()

    bad_bodies = [
        # IPv6 is out of scope.
        {"collector": "c1", "peer": "p1", "origin_asn": 65001,
         "announced_prefixes": ["2001:db8::/32"]},
        # Host bits set.
        {"collector": "c1", "peer": "p1", "origin_asn": 65001,
         "withdrawn_prefixes": ["192.0.2.7/24"]},
        # ASN out of 32-bit range.
        {"collector": "c1", "peer": "p1", "origin_asn": 2**32,
         "announced_prefixes": ["192.0.2.0/24"]},
        # Missing collector.
        {"peer": "p1", "origin_asn": 65001,
         "announced_prefixes": ["192.0.2.0/24"]},
        # Blank peer.
        {"collector": "c1", "peer": "  ", "origin_asn": 65001,
         "announced_prefixes": ["192.0.2.0/24"]},
        # Empty packet: neither withdrawn nor announced.
        {"collector": "c1", "peer": "p1", "origin_asn": 65001},
        # One bad prefix among good ones: the whole packet is rejected.
        {"collector": "c1", "peer": "p1", "origin_asn": 65001,
         "announced_prefixes": ["192.0.2.0/24", "not-a-prefix"]},
    ]
    for body in bad_bodies:
        r = client.post("/api/bgp/updates", json=body)
        assert r.status_code == 422, body

    # Nothing changed: same routes, same timestamps/counts.
    assert client.get("/api/routes").json() == before


def test_packet_routes_feed_trial_and_enable_recheck(client):
    update(client, "collector-a", "peer-1", 65010, announced=["198.18.0.0/16"])
    data = put_candidate(
        client,
        "cutover",
        [{"prefix": "198.18.0.0/16", "max_length": 24, "origin_asn": 65077}],
        version="v2",
    )
    # Packet-fed route is NotFound under the active table and would become
    # Invalid under the candidate -> trial blocker, then enable blocker.
    assert data["trial"]["routes_evaluated"] == 1
    assert data["trial"]["new_invalid_count"] == 1
    r = enable(client, "cutover", trial_id=data["trial"]["trial_id"])
    assert r.status_code == 409
    assert r.json()["detail"]["code"] == "ENABLE_BLOCKED"

    # Withdraw via packet, then the same trial enables.
    update(client, "collector-a", "peer-1", 65010, withdrawn=["198.18.0.0/16"])
    r = enable(client, "cutover", trial_id=data["trial"]["trial_id"])
    assert r.status_code == 200, r.text
    assert r.json()["active_version"] == "v2"


def test_packet_response_only_contains_touched_prefix_routes(client):
    update(client, "c1", "p1", 65001, announced=["192.0.2.0/24"])
    update(client, "c1", "p1", 65002, announced=["198.51.100.0/24"])
    data = update(client, "c1", "p1", 65003, announced=["203.0.113.0/24"])
    assert {r["prefix"] for r in data["routes"]} == {"203.0.113.0/24"}

    # Withdrawal response likewise reports only the touched prefix.
    data = update(client, "c1", "p1", 65002, withdrawn=["198.51.100.0/24"])
    assert data["routes"] == []
    assert data["prefixes_touched"] == ["198.51.100.0/24"]


def test_health_reports_source_and_peer_counters(client):
    update(client, "c1", "p1", 65001, announced=["192.0.2.0/24"])
    update(client, "c1", "p2", 65001, announced=["192.0.2.0/24"])
    announce(client, "198.18.0.0/16", 65010)
    health = client.get("/healthz").json()
    assert health["announced_routes"] == 2
    assert health["announced_sources"] == 3
    assert health["tracked_peers"] == 2


def test_two_neighbors_only_one_reoriginates_demo_scenario(client):
    """End-to-end version of the documented two-neighbor example."""
    update(client, "collector-a", "peer-1", 65001, announced=["192.0.2.0/24"])
    update(client, "collector-a", "peer-2", 65001, announced=["192.0.2.0/24"])

    data = update(client, "collector-a", "peer-1", 65099,
                  announced=["192.0.2.0/24"])
    assert data["actions"][0]["action"] == "re-originated"

    index = route_index(client)
    # Old origin still announced (by peer-2), new origin appears (peer-1).
    assert index[("192.0.2.0/24", 65001)]["sources"][0]["peer"] == "peer-2"
    assert index[("192.0.2.0/24", 65099)]["sources"][0]["peer"] == "peer-1"


def test_multi_prefix_packet_applies_everything_or_nothing(client):
    # A valid multi-prefix packet lands all prefixes in one atomic step.
    data = update(
        client, "c1", "p1", 65001,
        announced=["192.0.2.0/24", "192.0.2.128/25"],
        withdrawn=["198.18.0.0/16"],
    )
    assert data["summary"]["announced"] == 2
    index = route_index(client)
    assert ("192.0.2.0/24", 65001) in index
    assert ("192.0.2.128/25", 65001) in index
    # Response snapshot covers exactly the three touched prefixes' routes.
    assert {r["prefix"] for r in data["routes"]} == {
        "192.0.2.0/24",
        "192.0.2.128/25",
    }

    # A packet whose SECOND prefix is invalid must not apply its first prefix:
    # the whole packet is rejected, the live table is untouched.
    before = client.get("/api/routes").json()
    r = client.post(
        "/api/bgp/updates",
        json={
            "collector": "c1",
            "peer": "p1",
            "origin_asn": 65001,
            "announced_prefixes": ["203.0.113.0/24", "203.0.113.9/24"],
        },
    )
    assert r.status_code == 422
    assert client.get("/api/routes").json() == before


def test_concurrent_packets_never_observe_half_applied_state(client):
    import threading

    errors: list[Exception] = []

    def worker(peer: str, asn: int) -> None:
        try:
            for i in range(25):
                body = {
                    "collector": "collector-a",
                    "peer": peer,
                    "origin_asn": asn + (i % 3),
                    "announced_prefixes": [
                        "192.0.2.0/24",
                        "192.0.2.128/25",
                        "203.0.113.0/24",
                    ],
                }
                r = client.post("/api/bgp/updates", json=body)
                assert r.status_code == 200, r.text
                # Each peer keeps exactly one origin per prefix (no Add-Path):
                # the serialized store must never expose two origins per peer.
                for route in r.json()["routes"]:
                    peer_sources = [
                        s for s in route["sources"]
                        if s["source_id"] == f"peer:collector-a/{peer}"
                    ]
                    assert len(peer_sources) <= 1
        except Exception as exc:  # pragma: no cover - failure reporting only
            errors.append(exc)

    threads = [
        threading.Thread(target=worker, args=("peer-1", 65001)),
        threading.Thread(target=worker, args=("peer-2", 64512)),
        threading.Thread(target=worker, args=("peer-3", 65500)),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []

    # Final invariant: one RIB entry per (peer, prefix), at most one source
    # per peer on any route.
    routes = client.get("/api/routes").json()["routes"]
    for route in routes:
        seen: set[str] = set()
        for source in route["sources"]:
            if source["source_kind"] == "peer":
                assert source["source_id"] not in seen
                seen.add(source["source_id"])

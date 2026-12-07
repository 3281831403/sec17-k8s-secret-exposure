"""Public acceptance tests for the secret read gateway."""

from __future__ import annotations

import pytest

from secretgate import (
    STAGES,
    audit,
    authorize_scope,
    build_page,
    compile_gateway,
    decrypt_secret,
    fetch_secrets,
    mask_result,
    profile,
    resolve_subject,
)


def doc(**over):
    raw = {
        "cluster": "prod-1",
        "namespace": "team-a",
        "max_items": 5,
        "providers": ["aescbc", "identity"],
        "keys": {
            "k-01": {"state": "active", "material": "material-01"},
            "k-02": {"state": "disabled", "material": "material-02"},
        },
        "roles": [
            {"name": "reader", "rules": [
                {"verbs": ["get", "list"], "resourceNames": [], "namespaces": ["team-a", "team-b"]},
            ]},
            {"name": "named", "rules": [
                {"verbs": ["get"], "resourceNames": ["db"], "namespaces": []},
            ]},
            {"name": "listing", "rules": [
                {"verbs": ["list"], "resourceNames": ["db"], "namespaces": ["team-a"]},
            ]},
        ],
        "bindings": [
            {"name": "alice", "role": "reader",
             "subjects": [{"kind": "User", "name": "alice", "namespace": ""}]},
            {"name": "bob", "role": "named",
             "subjects": [{"kind": "User", "name": "bob", "namespace": ""}]},
            {"name": "devs", "role": "named",
             "subjects": [{"kind": "Group", "name": "devs", "namespace": ""}]},
            {"name": "dave", "role": "listing",
             "subjects": [{"kind": "User", "name": "dave", "namespace": ""}]},
        ],
        "secrets": [
            {"name": "db", "namespace": "team-a", "provider": "aescbc",
             "keyId": "k-01", "ciphertext": "cipher-db"},
            {"name": "api", "namespace": "team-a", "provider": "aescbc",
             "keyId": "k-01", "ciphertext": "cipher-api"},
            {"name": "old", "namespace": "team-a", "provider": "identity",
             "keyId": "", "ciphertext": ""},
            {"name": "cold", "namespace": "team-a", "provider": "aescbc",
             "keyId": "k-02", "ciphertext": "cipher-cold"},
        ],
    }
    raw.update(over)
    return raw


def req(**over):
    raw = {
        "user": "alice",
        "groups": [],
        "verb": "get",
        "namespace": "team-a",
        "name": "db",
        "fieldSelector": {},
        "limit": 2,
        "token": "",
    }
    raw.update(over)
    return raw


def bound(**over):
    return resolve_subject(compile_gateway(doc()), req(**over))


def test_profile_and_provider_downgrade_is_refused():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["providers"] == ["aescbc", "identity"]
    with pytest.raises(ValueError):
        compile_gateway(doc(providers=["identity", "identity"]))

    state = fetch_secrets(doc(), req(name="old"), 100)
    assert state["state"] == "skipped" and state["reason"] == "stale"
    assert state["stages"] == list(STAGES[:3])


def test_list_never_carries_secret_material():
    state = fetch_secrets(doc(), req(verb="list", name="", limit=2), 100)
    assert state["state"] == "served" and state["stages"] == list(STAGES)
    assert len(state["items"]) == 2
    for item in state["items"]:
        assert "value" not in item
    assert state["nextToken"].startswith("tok_2_")


def test_selector_is_applied_before_the_page_cut():
    state = fetch_secrets(doc(), req(verb="list", name="", fieldSelector={"metadata.name": "cold"}), 100)
    assert state["state"] == "served"
    assert [item["name"] for item in state["items"]] == ["cold"]
    assert state["nextToken"] == ""


def test_named_role_cannot_list_the_collection():
    state = fetch_secrets(doc(), req(user="dave", verb="list", name=""), 100)
    assert state["state"] == "skipped" and state["reason"] == "denied"
    single = fetch_secrets(doc(), req(user="bob", name="db"), 100)
    assert single["state"] == "served" and single["items"][0]["value"].startswith("s:")


def test_audit_digest_covers_the_namespace():
    left = fetch_secrets(doc(), req(user="alice", name="db"), 100)
    right = fetch_secrets(doc(secrets=[dict(item, namespace="team-b") for item in doc()["secrets"]]),
                          req(user="alice", name="db", namespace="team-b"), 100)
    assert right["state"] == "served"
    assert left["digest"] != right["digest"]
    assert left["handle"] == "secret_" + left["digest"] and left["stamp"] == 100

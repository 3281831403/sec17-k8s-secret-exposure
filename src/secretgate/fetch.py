"""Secret read gateway over six ordered stages.

A request is bound to a subject, checked against the role rules, decrypted only
through the configured provider chain and an active key, paged over a filtered
set, masked so that list and watch never carry material, and finally audited.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid secret request"
STAGES = ("subject", "rbac", "crypto", "page", "mask", "audit")
MAX_ROLES = 6
MAX_BINDINGS = 8
MAX_SECRETS = 8
MAX_ITEMS = 8
MAX_LIMIT = 8
PROVIDERS = ("aescbc", "identity")
VERBS = ("get", "list", "watch")
KEY = re.compile(r"^k-[0-9]{2}$")
DNS = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@:-]{0,63}$")
NAME = re.compile(r"^([a-z0-9]([-a-z0-9.]*[a-z0-9])?)?$")
TOKEN = re.compile(r"^tok_([0-9]{1,3})_([0-9a-f]{8})$")

def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }

def _rule(raw):
    body = _exact(raw, ("verbs", "resourceNames", "namespaces"))
    verbs = []
    for item in _items(body["verbs"], 1, 3):
        if item not in VERBS or item in verbs:
            _fail()
        verbs.append(item)
    names = []
    for item in _items(body["resourceNames"], 0, 3):
        if not isinstance(item, str) or not item or NAME.match(item) is None or item in names:
            _fail()
        names.append(item)
    spaces = []
    for item in _items(body["namespaces"], 0, 2):
        if not isinstance(item, str) or DNS.match(item) is None or item in spaces:
            _fail()
        spaces.append(item)
    return {"verbs": verbs, "resourceNames": names, "namespaces": spaces}


def profile():
    """Report the stage order and the numeric bounds of the gateway."""
    return {
        "stages": list(STAGES),
        "max_roles": MAX_ROLES,
        "max_bindings": MAX_BINDINGS,
        "max_secrets": MAX_SECRETS,
        "max_items": MAX_ITEMS,
        "providers": list(PROVIDERS),
    }


def compile_gateway(document):
    """Validate the role table, the provider chain, the keys and the records."""
    raw = _exact(
        document,
        ("cluster", "namespace", "roles", "bindings", "providers", "keys", "secrets", "max_items"),
    )
    cluster = _text(raw["cluster"], 63)
    namespace = _text(raw["namespace"], 63)
    if DNS.match(cluster) is None or DNS.match(namespace) is None:
        _fail()
    max_items = _int(raw["max_items"], 1, MAX_ITEMS)
    providers = []
    for item in _items(raw["providers"], 1, 3):
        if item not in PROVIDERS or item in providers:
            _fail()
        providers.append(item)
    keys = {}
    if not isinstance(raw["keys"], dict) or len(raw["keys"]) > 8:
        _fail()
    for key_id, value in raw["keys"].items():
        if not isinstance(key_id, str) or KEY.match(key_id) is None:
            _fail()
        body = _exact(value, ("state", "material"))
        if body["state"] not in ("active", "disabled"):
            _fail()
        material = _text(body["material"], 32, 8)
        keys[key_id] = {"state": body["state"], "material": material}
    roles = []
    for item in _items(raw["roles"], 1, MAX_ROLES):
        entry = _exact(item, ("name", "rules"))
        name = _text(entry["name"], 63)
        if DNS.match(name) is None or any(seen["name"] == name for seen in roles):
            _fail()
        rules = [_rule(rule) for rule in _items(entry["rules"], 1, 4)]
        roles.append({"name": name, "rules": rules})
    bindings = []
    for item in _items(raw["bindings"], 1, MAX_BINDINGS):
        entry = _exact(item, ("name", "role", "subjects"))
        name = _text(entry["name"], 63)
        if DNS.match(name) is None or any(seen["name"] == name for seen in bindings):
            _fail()
        if entry["role"] not in [role["name"] for role in roles]:
            _fail()
        subjects = []
        for sub_raw in _items(entry["subjects"], 1, 4):
            sub = _exact(sub_raw, ("kind", "name", "namespace"))
            if sub["kind"] not in ("User", "Group", "ServiceAccount"):
                _fail()
            who = _text(sub["name"], 64)
            if USER.match(who) is None:
                _fail()
            space = _text(sub["namespace"], 63, 0)
            if sub["kind"] == "ServiceAccount":
                if not space or DNS.match(space) is None:
                    _fail()
            elif space:
                _fail()
            subjects.append({"kind": sub["kind"], "name": who, "namespace": space})
        bindings.append({"name": name, "role": entry["role"], "subjects": subjects})
    secrets = []
    for item in _items(raw["secrets"], 1, MAX_SECRETS):
        entry = _exact(item, ("name", "namespace", "provider", "keyId", "ciphertext"))
        name = _text(entry["name"], 63)
        space = _text(entry["namespace"], 63)
        if NAME.match(name) is None or not name or DNS.match(space) is None:
            _fail()
        if entry["provider"] not in PROVIDERS:
            _fail()
        if any(seen["name"] == name and seen["namespace"] == space for seen in secrets):
            _fail()
        if entry["provider"] == "identity":
            if entry["keyId"] != "":
                _fail()
            ciphertext = _text(entry["ciphertext"], 0, 0)
        else:
            if not isinstance(entry["keyId"], str) or KEY.match(entry["keyId"]) is None:
                _fail()
            ciphertext = _text(entry["ciphertext"], 64, 8)
        secrets.append(
            {
                "name": name,
                "namespace": space,
                "provider": entry["provider"],
                "keyId": entry["keyId"],
                "ciphertext": ciphertext,
            }
        )
    return {
        "state": "configured",
        "stage": "subject",
        "stages": list(STAGES[:1]),
        "allowed": False,
        "cluster": cluster,
        "namespace": namespace,
        "max_items": max_items,
        "providers": providers,
        "keys": keys,
        "roles": roles,
        "bindings": bindings,
        "secrets": secrets,
    }


def _request(raw):
    body = _exact(raw, ("user", "groups", "verb", "namespace", "name", "fieldSelector", "limit", "token"))
    user = _text(body["user"], 64)
    if USER.match(user) is None:
        _fail()
    groups = []
    for item in _items(body["groups"], 0, 4):
        if not isinstance(item, str) or USER.match(item) is None or item in groups:
            _fail()
        groups.append(item)
    if body["verb"] not in VERBS:
        _fail()
    namespace = _text(body["namespace"], 63)
    if DNS.match(namespace) is None:
        _fail()
    name = _text(body["name"], 63, 0)
    if NAME.match(name) is None:
        _fail()
    if body["verb"] == "get" and not name:
        _fail()
    if not isinstance(body["fieldSelector"], dict) or len(body["fieldSelector"]) > 2:
        _fail()
    selector = {}
    for key, value in body["fieldSelector"].items():
        if key != "metadata.name":
            _fail()
        if not isinstance(value, str) or NAME.match(value) is None or not value:
            _fail()
        selector[key] = value
    limit = _int(body["limit"], 1, MAX_LIMIT)
    token = _text(body["token"], 20, 0)
    if token and TOKEN.match(token) is None:
        _fail()
    return {
        "user": user,
        "groups": groups,
        "verb": body["verb"],
        "namespace": namespace,
        "name": name,
        "fieldSelector": selector,
        "limit": limit,
        "token": token,
    }


def resolve_subject(configured, request):
    """Match the subject kind exactly and collect the granted rules."""
    if configured.get("state") != "configured":
        return configured
    body = _request(request)
    roles = {role["name"]: role for role in configured["roles"]}
    granted = []
    bindings = []
    for binding in configured["bindings"]:
        hit = False
        for subject in binding["subjects"]:
            kind = subject["kind"]
            if kind == "User":
                # A User binds by exact authenticated name; users carry no
                # namespace in this model.
                matches = subject["name"] == body["user"]
            elif kind == "Group":
                # A Group binding hits only through actual group membership;
                # a user whose name merely coincides with the group name does
                # not pass through it.
                matches = subject["name"] in body["groups"]
            else:  # ServiceAccount: exact name AND the same namespace
                matches = (
                    subject["name"] == body["user"]
                    and subject["namespace"] == body["namespace"]
                )
            if matches:
                hit = True
                break
        if not hit:
            continue
        bindings.append(binding["name"])
        for rule in roles[binding["role"]]["rules"]:
            granted.append(
                {
                    "role": binding["role"],
                    "verbs": list(rule["verbs"]),
                    "resourceNames": list(rule["resourceNames"]),
                    "namespaces": list(rule["namespaces"]),
                }
            )
    if not granted:
        return _skip("subject", "unbound")
    state = dict(configured)
    state.update(
        {
            "state": "bound",
            "stage": "subject",
            "stages": list(STAGES[:2]),
            "bindings": bindings,
            "rules": granted,
            "request": body,
        }
    )
    return state


def authorize_scope(bound, request):
    """Check the verb, the resource names and the namespace of every rule."""
    if bound.get("state") != "bound":
        return bound
    body = _request(request)
    local_namespace = bound["namespace"]
    matched = []
    for rule in bound["rules"]:
        # The requested action must be explicitly declared by the rule.
        if body["verb"] not in rule["verbs"]:
            continue
        # Namespace scope: a rule with no namespaces entry is effective only in
        # the gateway's own namespace; a rule that lists namespaces requires
        # the request to land inside one of them.
        if rule["namespaces"]:
            if body["namespace"] not in rule["namespaces"]:
                continue
        elif body["namespace"] != local_namespace:
            continue
        # Resource names: a rule carrying a resourceName list only authorizes
        # single reads of those names; list/watch require an empty list (the
        # whole collection). A get still needs the requested name in the list.
        if body["verb"] == "get":
            if rule["resourceNames"] and body["name"] not in rule["resourceNames"]:
                continue
        elif rule["resourceNames"]:
            continue
        matched.append(rule)
    if not matched:
        return _skip("rbac", "denied")
    state = dict(bound)
    state.update(
        {
            "state": "scoped",
            "stage": "rbac",
            "stages": list(STAGES[:3]),
            "rules": matched,
        }
    )
    return state


def decrypt_secret(scoped, request):
    """Enforce the provider-chain head and the declared active key.

    A single read runs the full gate: the record's provider must be the chain
    head (a record written by a later provider is stale and waits for rewrite;
    the gateway never downgrades to a later plaintext provider), and a
    non-plaintext provider must be decrypted with the record-declared key that
    exists and is active — missing and disabled keys both stop the request.
    Collection verbs only gather metadata here; the mask stage strips material.
    """
    if scoped.get("state") != "scoped":
        return scoped
    body = _request(request)
    head_provider = scoped["providers"][0]
    items = []
    if body["verb"] == "get":
        chosen = [
            secret
            for secret in scoped["secrets"]
            if secret["name"] == body["name"] and secret["namespace"] == body["namespace"]
        ]
        if not chosen:
            return _skip("crypto", "missing")
        secret = chosen[0]
        if secret["provider"] != head_provider:
            return _skip("crypto", "stale")
        if secret["provider"] == "identity":
            value = "plain:" + secret["name"]
        else:
            key = scoped["keys"].get(secret["keyId"])
            if key is None or key["state"] != "active":
                return _skip("crypto", "key")
            digest = hashlib.sha256(
                (secret["ciphertext"] + key["material"]).encode("ascii")
            ).hexdigest()[:16]
            value = "s:" + digest
        items.append(
            {
                "name": secret["name"],
                "namespace": secret["namespace"],
                "provider": secret["provider"],
                "value": value,
            }
        )
    else:
        # list / watch: select the namespace's records. Chain/key gating is a
        # material-read gate; collection responses never carry values (the
        # mask stage projects name/namespace/provider only).
        for secret in scoped["secrets"]:
            if secret["namespace"] != body["namespace"]:
                continue
            value = ""
            if secret["provider"] == "identity":
                value = "plain:" + secret["name"]
            else:
                key = scoped["keys"].get(secret["keyId"])
                if key is not None and key["state"] == "active":
                    digest = hashlib.sha256(
                        (secret["ciphertext"] + key["material"]).encode("ascii")
                    ).hexdigest()[:16]
                    value = "s:" + digest
            items.append(
                {
                    "name": secret["name"],
                    "namespace": secret["namespace"],
                    "provider": secret["provider"],
                    "value": value,
                }
            )
    state = dict(scoped)
    state.update(
        {
            "state": "decrypted",
            "stage": "crypto",
            "stages": list(STAGES[:4]),
            "items": items,
        }
    )
    return state


def _fingerprint(state):
    material = ";".join(
        sorted(
            rule["role"] + ":" + ",".join(rule["verbs"]) + ":" + ",".join(rule["resourceNames"])
            for rule in state["rules"]
        )
    )
    return hashlib.sha256(material.encode("ascii")).hexdigest()[:8]


def _mint(body, offset, fingerprint):
    material = "|".join([body["user"], body["namespace"], str(offset), fingerprint])
    return "tok_%d_%s" % (offset, hashlib.sha256(material.encode("ascii")).hexdigest()[:8])


def build_page(decrypted, request):
    """Filter the whole set by selector first, then cut one page."""
    if decrypted.get("state") != "decrypted":
        return decrypted
    body = _request(request)
    selector = body["fieldSelector"].get("metadata.name")
    source = list(decrypted["items"])
    # The field selector filters the ENTIRE collection before the limit cut;
    # metadata.name matches by exact equality.
    items = [item for item in source if not selector or item["name"] == selector]
    if body["verb"] == "get":
        # A single read carrying a name selector whose value does not match
        # the fetched record is a miss, never a data return.
        if selector and (not source or source[0]["name"] != selector):
            return _skip("page", "nomatch")
        state = dict(decrypted)
        state.update(
            {
                "state": "paged",
                "stage": "page",
                "stages": list(STAGES[:5]),
                "items": items,
                "nextToken": "",
            }
        )
        return state
    fingerprint = _fingerprint(decrypted)
    offset = 0
    if body["token"]:
        match = TOKEN.match(body["token"])
        offset = int(match.group(1))
        # The cursor is a signed token bound to user, namespace and the
        # current rule fingerprint. Recomputing the minted token rejects
        # forgeries and cross-subject / cross-namespace / stale-rule reuse.
        expected = _mint(body, offset, fingerprint)
        if body["token"] != expected:
            return _skip("page", "token")
        if offset > len(items):
            return _skip("page", "range")
    page = items[offset : offset + body["limit"]]
    next_offset = offset + len(page)
    token = _mint(body, next_offset, fingerprint) if next_offset < len(items) else ""
    state = dict(decrypted)
    state.update(
        {
            "state": "paged",
            "stage": "page",
            "stages": list(STAGES[:5]),
            "items": page,
            "nextToken": token,
        }
    )
    return state


def mask_result(paged, request):
    """Keep material only for a single get; list and watch stay metadata-only."""
    if paged.get("state") != "paged":
        return paged
    body = _request(request)
    if body["verb"] == "get":
        items = [dict(item) for item in paged["items"]]
    else:
        # Collection responses carry exactly name, namespace and provider;
        # no data field (value or otherwise) may ride along.
        items = [
            {
                "name": item["name"],
                "namespace": item["namespace"],
                "provider": item["provider"],
            }
            for item in paged["items"]
        ]
    state = dict(paged)
    state.update(
        {
            "state": "masked",
            "stage": "mask",
            "stages": list(STAGES[:6]),
            "items": items,
            "nextToken": paged["nextToken"],
        }
    )
    return state


def audit(masked, now):
    """Bind the response to a digest that covers the namespace."""
    if masked.get("state") != "masked":
        return masked
    stamp = _int(now, 0, 10 ** 9)
    body = masked["request"]
    # The audit digest covers exactly cluster, user, namespace, action,
    # resource name and the returned item count; a different namespace must
    # produce a different digest.
    material = "|".join(
        [
            masked["cluster"],
            body["user"],
            body["namespace"],
            body["verb"],
            body["name"],
            str(len(masked["items"])),
        ]
    )
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:24]
    state = dict(masked)
    state.update(
        {
            "state": "served",
            "stage": "audit",
            "stages": list(STAGES),
            "allowed": True,
            "digest": digest,
            "handle": "secret_" + digest,
            "stamp": stamp,
        }
    )
    return state


def fetch_secrets(document, request, now):
    """Drive subject, rbac, crypto, page, mask and audit."""
    try:
        configured = compile_gateway(document)
    except (ValueError, TypeError, KeyError):
        return _rejected("subject", "malformed_gateway")
    try:
        bound = resolve_subject(configured, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("subject", "malformed_subject")
    if bound["state"] != "bound":
        return bound
    try:
        scoped = authorize_scope(bound, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("rbac", "malformed_rbac")
    if scoped["state"] != "scoped":
        return scoped
    try:
        decrypted = decrypt_secret(scoped, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("crypto", "malformed_crypto")
    if decrypted["state"] != "decrypted":
        return decrypted
    try:
        paged = build_page(decrypted, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("page", "malformed_page")
    if paged["state"] != "paged":
        return paged
    try:
        masked = mask_result(paged, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("mask", "malformed_mask")
    try:
        return audit(masked, now)
    except (ValueError, TypeError):
        return _rejected("audit", "malformed_audit")

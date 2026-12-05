"""
Hysteria2 delivery.

Hysteria2 is not an Xray protocol — it runs on a separate sing-box server over
QUIC/UDP, invisible to Marzban's core. Subscriptions are therefore patched per
output format:

  v2ray       -> one extra share link
  sing-box    -> one extra outbound, wired into the selector/urltest groups
  clash-meta  -> not handled (Hiddify, v2rayNG and sing-box all prefer JSON)

The password is the account's VLESS uuid: already a per-user secret, already in
every config, and it keeps the two transports in sync with no extra state.
"""

import json
from urllib.parse import quote, urlencode

from app.models.proxy import ProxyTypes
from config import (
    HYSTERIA_ENABLED,
    HYSTERIA_HOST,
    HYSTERIA_OBFS_PASSWORD,
    HYSTERIA_PORT,
    HYSTERIA_SNI,
)

TAG = "HY2 \u00b7 udp"


def _password(proxies):
    if not HYSTERIA_ENABLED or not HYSTERIA_HOST:
        return None
    vless = proxies.get(ProxyTypes.VLESS)
    if not vless:
        return None
    user_id = getattr(vless, "id", None)
    return str(user_id) if user_id else None


def _obfs():
    if not HYSTERIA_OBFS_PASSWORD:
        return None
    return {"type": "salamander", "password": HYSTERIA_OBFS_PASSWORD}


def _link(user_id: str) -> str:
    params = {}
    if HYSTERIA_SNI:
        params["sni"] = HYSTERIA_SNI
    if HYSTERIA_OBFS_PASSWORD:
        params["obfs"] = "salamander"
        params["obfs-password"] = HYSTERIA_OBFS_PASSWORD
    query = f"?{urlencode(params)}" if params else "/"
    label = quote(TAG)
    return f"hysteria2://{user_id}@{HYSTERIA_HOST}:{HYSTERIA_PORT}{query}#{label}"


def generate_hysteria2_links(proxies) -> list:
    user_id = _password(proxies)
    return [_link(user_id)] if user_id else []


def singbox_outbound(proxies):
    user_id = _password(proxies)
    if not user_id:
        return None
    outbound = {
        "type": "hysteria2",
        "tag": TAG,
        "server": HYSTERIA_HOST,
        "server_port": HYSTERIA_PORT,
        "password": user_id,
        "tls": {"enabled": True, "server_name": HYSTERIA_SNI} if HYSTERIA_SNI else {"enabled": True},
    }
    obfs = _obfs()
    if obfs:
        outbound["obfs"] = obfs
    return outbound


def inject_singbox(rendered: str, proxies) -> str:
    """Append the Hysteria2 outbound and wire it into the auto groups.

    The builder only knows the proxy types it was written for, so the outbound
    is added after rendering and then spliced into every selector/urltest —
    otherwise the client would receive it but never route through it.
    """
    outbound = singbox_outbound(proxies)
    if not outbound:
        return rendered

    try:
        conf = json.loads(rendered)
    except (TypeError, ValueError):
        return rendered

    outbounds = conf.setdefault("outbounds", [])
    if any(o.get("tag") == TAG for o in outbounds):
        return rendered

    outbounds.append(outbound)
    for o in outbounds:
        if o.get("type") in ("selector", "urltest"):
            group = o.setdefault("outbounds", [])
            if TAG not in group:
                group.append(TAG)

    return json.dumps(conf, indent=4)

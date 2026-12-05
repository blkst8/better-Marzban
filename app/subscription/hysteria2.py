"""
Hysteria2 links.

Hysteria2 is not an Xray protocol — it runs on a separate sing-box server over
QUIC/UDP. Marzban has no concept of it, so the links are generated here and
appended to the v2ray subscription.

The password is the account's VLESS uuid: already a per-user secret, already in
every config, and it keeps the two transports in sync with no extra state.
"""

from urllib.parse import quote, urlencode

from app.models.proxy import ProxyTypes
from config import (
    HYSTERIA_ENABLED,
    HYSTERIA_HOST,
    HYSTERIA_OBFS_PASSWORD,
    HYSTERIA_PORT,
    HYSTERIA_SNI,
)


def _link(user_id: str) -> str:
    params = {}
    if HYSTERIA_SNI:
        params["sni"] = HYSTERIA_SNI
    if HYSTERIA_OBFS_PASSWORD:
        params["obfs"] = "salamander"
        params["obfs-password"] = HYSTERIA_OBFS_PASSWORD
    query = f"?{urlencode(params)}" if params else "/"
    label = quote("HY2 \u00b7 udp")
    return f"hysteria2://{user_id}@{HYSTERIA_HOST}:{HYSTERIA_PORT}{query}#{label}"


def generate_hysteria2_links(proxies) -> list:
    if not HYSTERIA_ENABLED or not HYSTERIA_HOST:
        return []

    vless = proxies.get(ProxyTypes.VLESS)
    if not vless:
        return []

    user_id = getattr(vless, "id", None)
    if not user_id:
        return []

    return [_link(str(user_id))]

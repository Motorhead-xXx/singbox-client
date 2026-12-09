#!/usr/bin/env python3
"""Собирает singbox/config.json из шаблона и данных подключения.

Источники подключения (можно несколько, --link и --file повторяются):
  --link  URI вида hy2://, hysteria2:// или vless://
  --file  путь к файлу: конфиг sing-box (берутся все прокси-outbound),
          одиночный outbound в JSON, либо текстовый файл со ссылками (по одной на строку).

Одно подключение -> outbound "proxy". Несколько -> urltest "auto" (самый быстрый
из живых узлов, с failover) и selector "proxy" (по умолчанию auto, вручную можно
закрепить узел через панель).

Только стандартная библиотека, чтобы не тащить зависимости на малинку.
"""
import argparse
import ipaddress
import json
import os
import re
import secrets
import sys
from urllib.parse import parse_qs, unquote, urlsplit

TAG = "proxy"
PROXY_TYPES = {
    "hysteria2", "hysteria", "vless", "vmess", "trojan", "shadowsocks",
    "tuic", "anytls", "shadowtls", "naive", "socks", "http", "ssh", "wireguard",
}
LINK_RE = re.compile(r"^[a-z][a-z0-9+.-]*://\S+$", re.I)


class ConfigError(Exception):
    pass


def split_hostport(netloc):
    """'pw@host:443' -> ('pw', 'host', '443'). Порт остаётся строкой: у hy2 бывают диапазоны."""
    userinfo, _, hostport = netloc.rpartition("@")
    if hostport.startswith("["):
        host, _, rest = hostport[1:].partition("]")
        port = rest.lstrip(":")
    else:
        host, _, port = hostport.partition(":")
    if not host:
        raise ConfigError("в ссылке не указан адрес сервера")
    return unquote(userinfo), host, port


def first(params, *names, default=""):
    for n in names:
        if params.get(n):
            return params[n][0]
    return default


def truthy(v):
    return str(v).lower() in ("1", "true", "yes")


def set_port(out, port, default):
    if not port:
        out["server_port"] = default
    elif port.isdigit():
        out["server_port"] = int(port)
    else:  # диапазоны/списки портов hy2: 443,5000-6000 -> server_ports
        out["server_port"] = default
        out["server_ports"] = [p.strip().replace("-", ":") for p in port.split(",")]


def from_hysteria2(u):
    password, host, port = split_hostport(u.netloc)
    if not password:
        raise ConfigError("в hy2-ссылке нет пароля (hy2://ПАРОЛЬ@хост:порт)")
    q = parse_qs(u.query)
    out = {"type": "hysteria2", "tag": TAG, "server": host, "password": password}
    set_port(out, port, 443)
    obfs_pw = first(q, "obfs-password", "obfs_password")
    if first(q, "obfs") == "salamander" or obfs_pw:
        if not obfs_pw:
            raise ConfigError("указан obfs=salamander, но нет obfs-password")
        out["obfs"] = {"type": "salamander", "password": obfs_pw}
    tls = {"enabled": True, "server_name": first(q, "sni", "peer", default=host)}
    if truthy(first(q, "insecure", "allowInsecure")):
        tls["insecure"] = True
    alpn = first(q, "alpn")
    tls["alpn"] = alpn.split(",") if alpn else ["h3"]
    out["tls"] = tls
    if first(q, "pinSHA256"):
        print("предупреждение: pinSHA256 из ссылки не переносится (в sing-box другой формат пина)", file=sys.stderr)
    return out


_XHTTP_RANGE_FIELDS = (
    (("xPaddingBytes", "x_padding_bytes"), "x_padding_bytes"),
    (("scMaxEachPostBytes", "sc_max_each_post_bytes"), "sc_max_each_post_bytes"),
    (("scMinPostsIntervalMs", "sc_min_posts_interval_ms"), "sc_min_posts_interval_ms"),
    (("uplinkChunkSize", "uplink_chunk_size"), "uplink_chunk_size"),
    (("sessionIDLength", "sessionLength", "session_length"), "session_length"),
    (("scStreamUpServerSecs", "sc_stream_up_server_secs"), "sc_stream_up_server_secs"),
)

_XHTTP_SCALAR_FIELDS = (
    (("noGRPCHeader", "no_grpc_header"), "no_grpc_header"),
    (("noSSEHeader", "no_sse_header"), "no_sse_header"),
    (("xPaddingObfsMode", "x_padding_obfs_mode"), "x_padding_obfs_mode"),
    (("xPaddingKey", "x_padding_key"), "x_padding_key"),
    (("xPaddingHeader", "x_padding_header"), "x_padding_header"),
    (("xPaddingPlacement", "x_padding_placement"), "x_padding_placement"),
    (("xPaddingMethod", "x_padding_method"), "x_padding_method"),
    (("uplinkHTTPMethod", "uplink_http_method"), "uplink_http_method"),
    (("uplinkDataPlacement", "uplink_data_placement"), "uplink_data_placement"),
    (("uplinkDataKey", "uplink_data_key"), "uplink_data_key"),
    (("sessionPlacement", "session_placement"), "session_placement"),
    (("sessionKey", "session_key"), "session_key"),
    (("seqPlacement", "seq_placement"), "seq_placement"),
    (("seqKey", "seq_key"), "seq_key"),
    (("sessionIDTable", "sessionTable", "session_table"), "session_table"),
    (("scMaxConcurrentPosts", "sc_max_concurrent_posts"), "sc_max_concurrent_posts"),
    (("scMaxBufferedPosts", "sc_max_buffered_posts"), "sc_max_buffered_posts"),
    (("serverMaxHeaderBytes", "server_max_header_bytes"), "server_max_header_bytes"),
)

_XHTTP_XMUX_RANGE_FIELDS = (
    (("maxConcurrency", "max_concurrency"), "max_concurrency"),
    (("maxConnections", "max_connections"), "max_connections"),
    (("cMaxReuseTimes", "c_max_reuse_times"), "c_max_reuse_times"),
    (("hMaxRequestTimes", "h_max_request_times"), "h_max_request_times"),
    (("hMaxReusableSecs", "h_max_reusable_secs"), "h_max_reusable_secs"),
)


def _pick(d, keys):
    for k in keys:
        if k in d and d[k] not in (None, ""):
            return d[k]
    return None


def _apply_xhttp_extra(tr, extra):
    for keys, dst in _XHTTP_RANGE_FIELDS:
        val = _pick(extra, keys)
        if val is not None and not isinstance(val, bool):
            tr[dst] = str(val)
    for keys, dst in _XHTTP_SCALAR_FIELDS:
        val = _pick(extra, keys)
        if val is not None and val is not False:
            tr[dst] = val
    headers = extra.get("headers")
    if isinstance(headers, dict) and headers:
        tr["headers"] = headers
    xmux_raw = extra.get("xmux")
    if isinstance(xmux_raw, dict) and xmux_raw:
        xmux = {}
        for keys, dst in _XHTTP_XMUX_RANGE_FIELDS:
            val = _pick(xmux_raw, keys)
            if val is not None and not isinstance(val, bool):
                xmux[dst] = str(val) if isinstance(val, int) else val
        keepalive = _pick(xmux_raw, ("hKeepAlivePeriod", "h_keep_alive_period"))
        if isinstance(keepalive, int) and not isinstance(keepalive, bool) and keepalive != 0:
            xmux["h_keep_alive_period"] = keepalive
        if xmux:
            tr["xmux"] = xmux


def from_vless(u):
    uuid, host, port = split_hostport(u.netloc)
    if not uuid:
        raise ConfigError("в vless-ссылке нет UUID (vless://UUID@хост:порт)")
    if not port.isdigit():
        raise ConfigError("в vless-ссылке нет корректного порта")
    q = parse_qs(u.query)
    out = {"type": "vless", "tag": TAG, "server": host, "server_port": int(port), "uuid": uuid}
    flow = first(q, "flow")
    if flow:
        out["flow"] = flow
    out["packet_encoding"] = first(q, "packetEncoding", default="xudp")

    security = first(q, "security", default="none")
    if security in ("tls", "reality"):
        tls = {"enabled": True, "server_name": first(q, "sni", "peer", default=host)}
        alpn = first(q, "alpn")
        if alpn:
            tls["alpn"] = alpn.split(",")
        if truthy(first(q, "allowInsecure", "insecure")):
            tls["insecure"] = True
        fp = first(q, "fp", default="chrome" if security == "reality" else "")
        if fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}
        if security == "reality":
            pbk = first(q, "pbk")
            if not pbk:
                raise ConfigError("security=reality, но в ссылке нет pbk (public key)")
            tls["reality"] = {"enabled": True, "public_key": pbk, "short_id": first(q, "sid")}
        out["tls"] = tls
    elif security != "none":
        raise ConfigError(f"неподдерживаемый security={security}")

    net = first(q, "type", default="tcp")
    path, hosthdr = first(q, "path", default="/"), first(q, "host")
    if net == "ws":
        tr = {"type": "ws", "path": path}
        if hosthdr:
            tr["headers"] = {"Host": hosthdr}
        out["transport"] = tr
    elif net == "grpc":
        out["transport"] = {"type": "grpc", "service_name": first(q, "serviceName")}
    elif net == "httpupgrade":
        tr = {"type": "httpupgrade", "path": path}
        if hosthdr:
            tr["host"] = hosthdr
        out["transport"] = tr
    elif net in ("http", "h2"):
        tr = {"type": "http", "path": path}
        if hosthdr:
            tr["host"] = [hosthdr]
        out["transport"] = tr
    elif net in ("xhttp", "splithttp"):
        tr = {"type": "xhttp", "path": path}
        if hosthdr:
            tr["host"] = hosthdr
        mode = first(q, "mode")
        if mode:
            tr["mode"] = mode
        extra_raw = first(q, "extra")
        if extra_raw:
            try:
                extra = json.loads(extra_raw)
            except ValueError as e:
                raise ConfigError(f"некорректный JSON в параметре extra ссылки xhttp: {e}")
            if not isinstance(extra, dict):
                raise ConfigError("параметр extra в ссылке xhttp должен быть JSON-объектом")
            _apply_xhttp_extra(tr, extra)
        out["transport"] = tr
    elif net != "tcp":
        raise ConfigError(f"неподдерживаемый транспорт type={net}")
    return out


def from_link(link):
    link = link.strip()
    u = urlsplit(link)
    scheme = u.scheme.lower()
    if scheme in ("hy2", "hysteria2"):
        out = from_hysteria2(u)
    elif scheme == "vless":
        out = from_vless(u)
    else:
        raise ConfigError(
            f"схема {scheme or '?'}:// не поддерживается (умею hy2://, hysteria2://, vless://); "
            "для остального дайте файл конфига sing-box"
        )
    # имя узла: #фрагмент ссылки, иначе тип-хост
    out["tag"] = unquote(u.fragment).strip() or f"{out['type']}-{out['server']}"
    return out


def from_file(path):
    """Возвращает список outbound."""
    try:
        raw = open(path, encoding="utf-8-sig").read()
    except OSError as e:
        raise ConfigError(f"не удалось прочитать {path}: {e.strerror}")
    text = raw.strip()
    lines = [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]
    if lines and all(LINK_RE.match(l) for l in lines):
        return [from_link(l) for l in lines]
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ConfigError(f"{path}: это не JSON и не список ссылок ({e})")

    if isinstance(data, dict) and "outbounds" in data:
        cands = data["outbounds"]
    elif isinstance(data, list):
        cands = data
    elif isinstance(data, dict) and "type" in data:
        cands = [data]
    else:
        raise ConfigError(f"{path}: не нашёл ни outbounds, ни одиночного outbound")

    proxies = [o for o in cands if isinstance(o, dict) and o.get("type") in PROXY_TYPES]
    if not proxies:
        raise ConfigError(f"{path}: нет ни одного прокси-outbound (hysteria2, vless, trojan, ...)")
    out = []
    for o in proxies:
        o = dict(o)
        if o.pop("detour", None):
            print("предупреждение: у outbound есть detour, цепочка не переносится", file=sys.stderr)
        out.append(o)
    return out


def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


RESERVED_TAGS = {TAG, "auto", "direct", "block"}
URLTEST_URL = "https://www.gstatic.com/generate_204"


def unique_tags(outbounds):
    seen = set(RESERVED_TAGS)
    for o in outbounds:
        base = re.sub(r"\s+", " ", str(o.get("tag") or o["type"])).strip() or o["type"]
        tag, n = base, 2
        while tag in seen:
            tag, n = f"{base}-{n}", n + 1
        seen.add(tag)
        o["tag"] = tag


def build(template_path, outbounds):
    cfg = json.load(open(template_path, encoding="utf-8"))
    for o in outbounds:
        host = o.get("server")
        if not host:
            raise ConfigError("в outbound нет поля server")
        # Домен сервера нельзя резолвить через сам прокси (default_domain_resolver = proxy-dns).
        if not is_ip(host) and "domain_resolver" not in o:
            o["domain_resolver"] = "direct-dns"
    if len(outbounds) == 1:
        outbounds[0]["tag"] = TAG
        group = outbounds
    else:
        unique_tags(outbounds)
        tags = [o["tag"] for o in outbounds]
        auto = {"type": "urltest", "tag": "auto", "outbounds": tags,
                "url": URLTEST_URL, "interval": "3m", "tolerance": 50}
        sel = {"type": "selector", "tag": TAG, "outbounds": ["auto"] + tags, "default": "auto"}
        group = [sel, auto] + outbounds
    # первый outbound = маршрут по умолчанию, поэтому "proxy" (или его группа) стоит первым
    cfg["outbounds"][0:0] = group
    cfg["experimental"]["clash_api"]["secret"] = secrets.token_urlsafe(24)
    return cfg


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--template", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--link", action="append", default=[], help="ссылка на подключение (можно несколько раз)")
    ap.add_argument("--file", action="append", default=[], help="файл с подключениями (можно несколько раз)")
    a = ap.parse_args()
    if not a.link and not a.file:
        ap.error("нужен хотя бы один --link или --file")
    try:
        outbounds = [from_link(l) for l in a.link]
        for f in a.file:
            outbounds += from_file(f)
        if not outbounds:
            raise ConfigError("не найдено ни одного подключения")
        cfg = build(a.template, outbounds)
    except ConfigError as e:
        sys.exit(f"ошибка: {e}")
    fd = os.open(a.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
        f.write("\n")
    if len(outbounds) == 1:
        o = outbounds[0]
        print(f"Подключение: {o['type']} -> {o['server']}:{o.get('server_port', '?')}")
    else:
        print(f"Подключений: {len(outbounds)}, балансировка urltest (быстрейший + failover):")
        for o in outbounds:
            print(f"  {o['tag']}: {o['type']} -> {o['server']}:{o.get('server_port', '?')}")


if __name__ == "__main__":
    main()

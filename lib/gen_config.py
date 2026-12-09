#!/usr/bin/env python3
"""Собирает singbox/config.json из шаблона и данных подключения.

Источник подключения (ровно один):
  --link  URI вида hy2://, hysteria2:// или vless://
  --file  путь к файлу: конфиг sing-box (берётся первый прокси-outbound),
          одиночный outbound в JSON, либо текстовый файл со ссылкой.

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
    elif net != "tcp":
        raise ConfigError(f"неподдерживаемый транспорт type={net}")
    return out


def from_link(link):
    link = link.strip()
    u = urlsplit(link)
    scheme = u.scheme.lower()
    if scheme in ("hy2", "hysteria2"):
        return from_hysteria2(u)
    if scheme == "vless":
        return from_vless(u)
    raise ConfigError(
        f"схема {scheme or '?'}:// не поддерживается (умею hy2://, hysteria2://, vless://); "
        "для остального дайте файл конфига sing-box"
    )


def from_file(path):
    try:
        raw = open(path, encoding="utf-8-sig").read()
    except OSError as e:
        raise ConfigError(f"не удалось прочитать {path}: {e.strerror}")
    text = raw.strip()
    if LINK_RE.match(text.splitlines()[0] if text else ""):
        return from_link(text.splitlines()[0])
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ConfigError(f"{path}: это не JSON и не ссылка ({e})")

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
    chosen = next((o for o in proxies if o.get("tag") == TAG), proxies[0])
    if len(proxies) > 1:
        print(f"в файле {len(proxies)} прокси-outbound, взят '{chosen.get('tag', chosen['type'])}'", file=sys.stderr)
    out = dict(chosen)
    if out.get("detour"):
        print("предупреждение: у outbound есть detour, цепочка не переносится", file=sys.stderr)
        del out["detour"]
    out["tag"] = TAG
    return out


def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def build(template_path, outbound):
    cfg = json.load(open(template_path, encoding="utf-8"))
    host = outbound.get("server")
    if not host:
        raise ConfigError("в outbound нет поля server")
    # Домен сервера нельзя резолвить через сам прокси (default_domain_resolver = proxy-dns).
    if not is_ip(host) and "domain_resolver" not in outbound:
        outbound["domain_resolver"] = "direct-dns"
    cfg["outbounds"].insert(0, outbound)
    cfg["experimental"]["clash_api"]["secret"] = secrets.token_urlsafe(24)
    return cfg


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--template", required=True)
    ap.add_argument("--output", required=True)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--link")
    src.add_argument("--file")
    a = ap.parse_args()
    try:
        outbound = from_link(a.link) if a.link else from_file(a.file)
        cfg = build(a.template, outbound)
    except ConfigError as e:
        sys.exit(f"ошибка: {e}")
    fd = os.open(a.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
        f.write("\n")
    srv = outbound["server"]
    print(f"{outbound['type']} -> {srv}:{outbound.get('server_port', '?')}")


if __name__ == "__main__":
    main()

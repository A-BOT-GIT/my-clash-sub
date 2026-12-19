#!/usr/bin/env python3
"""
Automated free Clash Verge (Mihomo) subscription collector, validator, speed tester,
and YAML generator for GitHub Actions (or local execution).
"""

from __future__ import annotations

import argparse
import base64
import copy
import datetime as dt
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

import requests
import yaml

# Disable urllib3 warnings for self-signed endpoints during scraping if needed
requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]

USER_AGENT = "clash-verge/v2.0.0 mihomo/1.19.0"

# Empirically verified high-survival protocols from 1,100-node China-direct feature study:
# hysteria (v1) = 93.8%, vmess+tcp+tls = 43.3%, vless+reality = 17.6%, ss = 14.7%
# Dropped: hysteria2 (0.0%), trojan (4.0%), tuic (0.0%)
SUPPORTED_PROXY_TYPES = {
    "hysteria",
    "vmess",
    "vless",
    "ss",
}

PROTOCOL_PRIORITY = {
    "hysteria": 0,
    "vmess": 1,
    "vless": 2,
    "ss": 3,
}

SUPPORTED_SS_CIPHERS = {
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "rc4-md5",
    "chacha20-ietf",
    "none",
}

GITHUB_SEARCH_QUERIES = [
    "clash free node in:name,description,readme",
    "mihomo free-nodes in:name,description,readme,topics",
    "free clash subscription yaml in:name,description,readme",
    "proxypool clash meta in:name,description,readme",
]

URI_PATTERN = re.compile(
    r"(?:vmess|vless|trojan|ss|hy2|hysteria2)://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+",
    re.IGNORECASE,
)

RAW_URL_PATTERN = re.compile(
    r"https?://[^\s<>\"'()\]\[]+?(?:\.ya?ml|\.txt|/sub\b|/clash\b)[^\s<>\"'()\]\[]*",
    re.IGNORECASE,
)

COUNTRY_HINTS = {
    "HK": ["香港", "HK", "Hong Kong", "HongKong"],
    "TW": ["台湾", "台灣", "TW", "Taiwan"],
    "JP": ["日本", "JP", "Japan", "Tokyo", "Osaka"],
    "SG": ["新加坡", "狮城", "SG", "Singapore"],
    "KR": ["韩国", "韓國", "KR", "Korea", "Seoul"],
    "US": ["美国", "美國", "US", "USA", "United States", "Los Angeles", "San Jose", "Seattle", "New York"],
    "GB": ["英国", "英國", "UK", "GB", "London", "Britain"],
    "DE": ["德国", "德國", "DE", "Germany", "Frankfurt"],
    "FR": ["法国", "法國", "FR", "France", "Paris"],
    "NL": ["荷兰", "荷蘭", "NL", "Netherlands", "Amsterdam"],
    "CA": ["加拿大", "CA", "Canada", "Toronto"],
    "AU": ["澳大利亚", "澳洲", "AU", "Australia", "Sydney"],
    "IN": ["印度", "IN", "India", "Mumbai"],
    "TR": ["土耳其", "TR", "Turkey"],
    "RU": ["俄罗斯", "俄羅斯", "RU", "Russia"],
}


COUNTRY_ZH_NAMES = {
    "HK": "香港",
    "TW": "台湾",
    "JP": "日本",
    "SG": "新加坡",
    "KR": "韩国",
    "US": "美国",
    "GB": "英国",
    "DE": "德国",
    "FR": "法国",
    "NL": "荷兰",
    "CA": "加拿大",
    "AU": "澳大利亚",
    "IN": "印度",
    "TR": "土耳其",
    "RU": "俄罗斯",
    "CH": "瑞士",
    "SE": "瑞典",
    "NO": "挪威",
    "FI": "芬兰",
    "IT": "意大利",
    "ES": "西班牙",
    "PL": "波兰",
    "BR": "巴西",
    "MX": "墨西哥",
    "VN": "越南",
    "TH": "泰国",
    "MY": "马来西亚",
    "ID": "印度尼西亚",
    "PH": "菲律宾",
    "AE": "阿联酋",
    "UN": "未知",
}


COUNTRY_DISPLAY_ORDER = [
    "HK", "TW", "JP", "SG", "KR",
    "US", "CA",
    "GB", "DE", "FR", "NL", "CH", "SE", "FI", "IT", "ES", "PL",
    "AU", "IN", "TR", "RU", "BR", "VN", "TH", "MY", "ID", "PH", "AE",
]


def country_to_zh(code: str) -> str:
    return COUNTRY_ZH_NAMES.get((code or "").strip().upper(), (code or "未知").strip().upper())


def country_to_flag(code: str) -> str:
    code = (code or "").strip().upper()
    if len(code) != 2 or not code.isalpha():
        return "🌐"
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code)


def guess_country_from_name(name: str) -> str:
    if not name:
        return "UN"
    upper = name.upper()
    for code, keywords in COUNTRY_HINTS.items():
        for kw in keywords:
            if len(kw) <= 2:
                if re.search(rf"(?<![A-Z]){re.escape(kw)}(?![A-Z])", upper):
                    return code
            elif kw.lower() in name.lower():
                return code
    return "UN"


def safe_b64decode(data: str) -> str:
    s = data.strip().replace("\r", "").replace("\n", "")
    # Handle URL-safe base64
    s = s.replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    if pad:
        s += "=" * pad
    raw = base64.b64decode(s)
    return raw.decode("utf-8", errors="ignore")


def is_valid_public_host(server: Any) -> bool:
    if not isinstance(server, str):
        return False
    host = server.strip().strip("[]")
    if not host or len(host) > 253 or " " in host:
        return False
    low = host.lower()
    if low in {"localhost", "0.0.0.0", "::", "::1", "example.com", "127.0.0.1"}:
        return False
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
            return False
        return True
    except ValueError:
        # Must look like a valid domain name
        return "." in host and all(c.isalnum() or c in ".-_" for c in host)


def is_valid_uuid(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    try:
        uuid.UUID(val.strip())
        return True
    except ValueError:
        return False


def validate_ss_2022_key(cipher: str, password: str) -> bool:
    req_len = 16 if "128" in cipher else 32
    parts = password.split(":")
    for part in parts:
        try:
            padded = part + "=" * ((-len(part)) % 4)
            decoded = base64.b64decode(padded)
            if len(decoded) != req_len:
                return False
        except Exception:
            return False
    return True


def sanitize_proxy(raw_proxy: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(raw_proxy, dict):
        return None
    proxy = copy.deepcopy(raw_proxy)
    ptype = str(proxy.get("type", "")).strip().lower()
    if ptype == "hy2":
        ptype = "hysteria2"
    if ptype not in SUPPORTED_PROXY_TYPES:
        return None
    proxy["type"] = ptype

    server = proxy.get("server")
    if not is_valid_public_host(server):
        return None
    proxy["server"] = str(server).strip()

    try:
        port = int(proxy.get("port", 0))
    except (TypeError, ValueError):
        return None
    if not (1 <= port <= 65535):
        return None
    proxy["port"] = port

    # Protocol-specific sanity checks
    if ptype == "ss":
        cipher = str(proxy.get("cipher", "")).strip().lower()
        password = str(proxy.get("password", ""))
        if cipher not in SUPPORTED_SS_CIPHERS or not password:
            return None
        if cipher.startswith("2022-blake3-") and not validate_ss_2022_key(cipher, password):
            return None
        proxy["cipher"] = cipher
        proxy["password"] = password

    elif ptype == "vmess":
        uid = str(proxy.get("uuid", "")).strip()
        if not is_valid_uuid(uid):
            return None
        proxy["uuid"] = uid
        try:
            proxy["alterId"] = max(0, int(proxy.get("alterId", 0)))
        except (TypeError, ValueError):
            proxy["alterId"] = 0
        proxy["cipher"] = str(proxy.get("cipher") or "auto")

    elif ptype == "vless":
        uid = str(proxy.get("uuid", "")).strip()
        if not is_valid_uuid(uid):
            return None
        proxy["uuid"] = uid
        if "reality-opts" in proxy and isinstance(proxy["reality-opts"], dict):
            if not proxy["reality-opts"].get("public-key"):
                return None

    elif ptype == "trojan":
        password = str(proxy.get("password", ""))
        if not password:
            return None
        proxy["password"] = password

    elif ptype == "hysteria2":
        password = str(proxy.get("password", ""))
        if not password:
            return None
        proxy["password"] = password

    elif ptype == "tuic":
        if not proxy.get("uuid") and not proxy.get("token"):
            return None

    # Clean empty/None top-level keys
    cleaned = {k: v for k, v in proxy.items() if v is not None}
    cleaned["name"] = str(cleaned.get("name") or f"{ptype}-{server}").strip()[:64]
    cleaned.setdefault("udp", True)
    return cleaned


# Ports with 0%~1.4% survival in our 1,100-node offline China-direct study (standard CDN/443/80)
LOW_SURVIVAL_PORTS = {80, 443, 8080, 8443, 8880, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096}

# Empirically observed high-survival /16 prefixes (soft tie-breaker boost, not a hard requirement)
HIGH_SURVIVAL_IP16 = {
    "178.93", "76.9", "40.27", "137.175", "82.153",
    "188.191", "173.232", "176.126", "158.173",
}


def is_direct_ipv4(server: str) -> bool:
    host = str(server or "").strip().strip("[]")
    try:
        return ipaddress.ip_address(host).version == 4
    except ValueError:
        return False


def cn_resilience_score(proxy: dict[str, Any]) -> float:
    """Data-driven China survivability score calibrated from 1,100-node local offline benchmark."""
    ptype = str(proxy.get("type", "")).lower()
    net = str(proxy.get("network", "tcp") or "tcp").lower()
    tls = bool(proxy.get("tls"))
    port = int(proxy.get("port", 0) or 0)
    server = str(proxy.get("server", "")).strip().strip("[]")

    # Offline study: domains (0.8%), IPv6 (0%), and standard 443/80/CDN ports (0%~1.4%) are near-dead
    if not is_direct_ipv4(server):
        return 0.0
    if port in LOW_SURVIVAL_PORTS:
        return 0.0

    # Offline study: vmess+ws+tls (2.2%), vless+ws+* (0%), httpupgrade (0%) are near-dead
    if ptype == "vmess" and net == "ws" and tls:
        return 0.0
    if ptype == "vless" and net in {"ws", "httpupgrade"}:
        return 0.0
    if net == "httpupgrade":
        return 0.0

    # Base empirical survival tier
    if ptype == "hysteria":
        score = 6.0  # 93.8% alive
    elif ptype == "vmess" and ((net in {"tcp", "raw"} and tls) or (net == "ws" and not tls)):
        score = 5.0  # 43.3% alive (77.1% combined precision)
    elif ptype == "vmess":
        score = 3.5
    elif ptype == "vless" and isinstance(proxy.get("reality-opts"), dict) and proxy["reality-opts"].get("public-key"):
        score = 3.0  # 17.6% alive
    elif ptype == "ss":
        score = 2.5  # 14.7% alive
    else:
        score = 1.0

    # Soft reputation bonus (+1.5) for empirically verified high-survival /16 blocks
    ip16 = ".".join(server.split(".")[:2])
    if ip16 in HIGH_SURVIVAL_IP16:
        score += 1.5

    return score


def proxy_subnet_key(proxy: dict[str, Any]) -> str:
    """Group nodes by /24 IPv4 block (or hostname) to prevent one blocked IP block from filling a country."""
    host = str(proxy.get("server", "")).strip().strip("[]").lower()
    try:
        ip = ipaddress.ip_address(host)
        if ip.version == 4:
            parts = host.split(".")
            return ".".join(parts[:3])  # /24 subnet
        return ":".join(ip.exploded.split(":")[:3])  # /48 IPv6
    except ValueError:
        return host


def proxy_fingerprint(proxy: dict[str, Any]) -> tuple[Any, ...]:
    ptype = proxy.get("type", "")
    server = str(proxy.get("server", "")).lower()
    port = int(proxy.get("port", 0))
    cred = str(proxy.get("uuid") or proxy.get("password") or proxy.get("token") or "")
    network = str(proxy.get("network", ""))
    sni = str(proxy.get("sni") or proxy.get("servername") or "")
    path = ""
    if isinstance(proxy.get("ws-opts"), dict):
        path = str(proxy["ws-opts"].get("path", ""))
    elif isinstance(proxy.get("grpc-opts"), dict):
        path = str(proxy["grpc-opts"].get("grpc-service-name", ""))
    return (ptype, server, port, cred, network, sni, path)


# ------------------------- URI Parsers -------------------------

def parse_vmess_uri(uri: str) -> dict[str, Any] | None:
    try:
        payload = uri[len("vmess://"):].strip()
        data = json.loads(safe_b64decode(payload))
        if not isinstance(data, dict):
            return None
        proxy: dict[str, Any] = {
            "name": str(data.get("ps") or "vmess"),
            "type": "vmess",
            "server": str(data.get("add", "")).strip(),
            "port": int(data.get("port", 0)),
            "uuid": str(data.get("id", "")).strip(),
            "alterId": int(data.get("aid", 0) or 0),
            "cipher": str(data.get("scy") or "auto"),
            "udp": True,
        }
        tls_val = str(data.get("tls", "")).lower()
        if tls_val in {"tls", "1", "true"}:
            proxy["tls"] = True
            sni = data.get("sni") or data.get("host")
            if sni:
                proxy["servername"] = str(sni).strip()
            proxy["skip-cert-verify"] = True
        net = str(data.get("net", "")).lower()
        if net == "ws":
            proxy["network"] = "ws"
            ws_opts: dict[str, Any] = {"path": str(data.get("path") or "/")}
            if data.get("host"):
                ws_opts["headers"] = {"Host": str(data["host"]).strip()}
            proxy["ws-opts"] = ws_opts
        elif net == "grpc":
            proxy["network"] = "grpc"
            proxy["grpc-opts"] = {"grpc-service-name": str(data.get("path") or "")}
        return sanitize_proxy(proxy)
    except Exception:
        return None


def parse_vless_uri(uri: str) -> dict[str, Any] | None:
    try:
        parsed = urllib.parse.urlparse(uri)
        if not parsed.hostname or not parsed.port or not parsed.username:
            return None
        qs = urllib.parse.parse_qs(parsed.query)
        q = lambda k, default="": (qs.get(k, [default])[0] or default).strip()
        name = urllib.parse.unquote(parsed.fragment) if parsed.fragment else f"vless-{parsed.hostname}"
        proxy: dict[str, Any] = {
            "name": name,
            "type": "vless",
            "server": parsed.hostname,
            "port": parsed.port,
            "uuid": urllib.parse.unquote(parsed.username),
            "udp": True,
        }
        flow = q("flow")
        if flow:
            proxy["flow"] = flow
        security = q("security").lower()
        if security in {"tls", "reality"}:
            proxy["tls"] = True
            sni = q("sni") or q("host")
            if sni:
                proxy["servername"] = sni
            fp = q("fp")
            if fp:
                proxy["client-fingerprint"] = fp
            if security == "reality":
                pbk = q("pbk")
                if not pbk:
                    return None
                reality: dict[str, Any] = {"public-key": pbk}
                sid = q("sid")
                if sid:
                    reality["short-id"] = sid
                proxy["reality-opts"] = reality
            elif q("allowInsecure") in {"1", "true"}:
                proxy["skip-cert-verify"] = True
        net = q("type", "tcp").lower()
        if net == "ws":
            proxy["network"] = "ws"
            ws_opts: dict[str, Any] = {"path": urllib.parse.unquote(q("path", "/"))}
            host = q("host")
            if host:
                ws_opts["headers"] = {"Host": host}
            proxy["ws-opts"] = ws_opts
        elif net == "grpc":
            proxy["network"] = "grpc"
            proxy["grpc-opts"] = {"grpc-service-name": q("serviceName") or q("path")}
        return sanitize_proxy(proxy)
    except Exception:
        return None


def parse_trojan_uri(uri: str) -> dict[str, Any] | None:
    try:
        parsed = urllib.parse.urlparse(uri)
        if not parsed.hostname or not parsed.port or not parsed.username:
            return None
        qs = urllib.parse.parse_qs(parsed.query)
        q = lambda k, default="": (qs.get(k, [default])[0] or default).strip()
        name = urllib.parse.unquote(parsed.fragment) if parsed.fragment else f"trojan-{parsed.hostname}"
        proxy: dict[str, Any] = {
            "name": name,
            "type": "trojan",
            "server": parsed.hostname,
            "port": parsed.port,
            "password": urllib.parse.unquote(parsed.username),
            "udp": True,
        }
        sni = q("sni") or q("peer") or q("host")
        if sni:
            proxy["sni"] = sni
        if q("allowInsecure") in {"1", "true"} or q("insecure") in {"1", "true"}:
            proxy["skip-cert-verify"] = True
        net = q("type", "tcp").lower()
        if net == "ws":
            proxy["network"] = "ws"
            ws_opts: dict[str, Any] = {"path": urllib.parse.unquote(q("path", "/"))}
            host = q("host")
            if host:
                ws_opts["headers"] = {"Host": host}
            proxy["ws-opts"] = ws_opts
        elif net == "grpc":
            proxy["network"] = "grpc"
            proxy["grpc-opts"] = {"grpc-service-name": q("serviceName") or q("path")}
        return sanitize_proxy(proxy)
    except Exception:
        return None


def parse_ss_uri(uri: str) -> dict[str, Any] | None:
    try:
        body = uri[len("ss://"):].strip()
        name = "ss"
        if "#" in body:
            body, frag = body.split("#", 1)
            name = urllib.parse.unquote(frag)
        if "?" in body:
            body, _ = body.split("?", 1)  # Skip complex SIP003 plugins for simplicity

        if "@" in body:
            userinfo, hostport = body.rsplit("@", 1)
            if ":" not in userinfo:
                userinfo = safe_b64decode(userinfo)
            else:
                userinfo = urllib.parse.unquote(userinfo)
            cipher, password = userinfo.split(":", 1)
        else:
            decoded = safe_b64decode(body)
            userinfo, hostport = decoded.rsplit("@", 1)
            cipher, password = userinfo.split(":", 1)

        # Parse host:port (handling IPv6 brackets)
        if hostport.startswith("["):
            host, port_s = hostport.rsplit(":", 1)
            host = host.strip("[]")
        else:
            host, port_s = hostport.rsplit(":", 1)

        proxy = {
            "name": name,
            "type": "ss",
            "server": host.strip(),
            "port": int(port_s),
            "cipher": cipher.strip().lower(),
            "password": password,
            "udp": True,
        }
        return sanitize_proxy(proxy)
    except Exception:
        return None


def parse_hy2_uri(uri: str) -> dict[str, Any] | None:
    try:
        norm = uri
        if norm.lower().startswith("hy2://"):
            norm = "hysteria2://" + norm[6:]
        parsed = urllib.parse.urlparse(norm)
        if not parsed.hostname or not parsed.port or not parsed.username:
            return None
        qs = urllib.parse.parse_qs(parsed.query)
        q = lambda k, default="": (qs.get(k, [default])[0] or default).strip()
        name = urllib.parse.unquote(parsed.fragment) if parsed.fragment else f"hy2-{parsed.hostname}"
        proxy: dict[str, Any] = {
            "name": name,
            "type": "hysteria2",
            "server": parsed.hostname,
            "port": parsed.port,
            "password": urllib.parse.unquote(parsed.username),
            "udp": True,
        }
        sni = q("sni")
        if sni:
            proxy["sni"] = sni
        if q("insecure") in {"1", "true"}:
            proxy["skip-cert-verify"] = True
        obfs = q("obfs")
        if obfs:
            proxy["obfs"] = obfs
            obfs_pw = q("obfs-password")
            if obfs_pw:
                proxy["obfs-password"] = obfs_pw
        return sanitize_proxy(proxy)
    except Exception:
        return None


def parse_uri(uri: str) -> dict[str, Any] | None:
    low = uri.lower()
    if low.startswith("vmess://"):
        return parse_vmess_uri(uri)
    if low.startswith("vless://"):
        return parse_vless_uri(uri)
    if low.startswith("trojan://"):
        return parse_trojan_uri(uri)
    if low.startswith("ss://"):
        return parse_ss_uri(uri)
    if low.startswith("hy2://") or low.startswith("hysteria2://"):
        return parse_hy2_uri(uri)
    return None


def extract_proxies_from_content(text: str) -> list[dict[str, Any]]:
    proxies: list[dict[str, Any]] = []
    if not text or len(text) < 20:
        return proxies

    stripped = text.lstrip("\ufeff \t\r\n")

    # 1. Try parsing as Clash / Mihomo YAML if it contains "proxies:"
    if "proxies:" in stripped[:20000] or "\nproxies:" in stripped:
        try:
            doc = yaml.safe_load(stripped)
            if isinstance(doc, dict) and isinstance(doc.get("proxies"), list):
                for item in doc["proxies"]:
                    clean = sanitize_proxy(item)
                    if clean:
                        proxies.append(clean)
                if proxies:
                    return proxies
        except Exception:
            pass

    # 2. Try Base64 decoding if payload looks like an encoded subscription
    candidate_texts = [stripped]
    compact = re.sub(r"\s+", "", stripped)
    if len(compact) >= 32 and len(compact) <= 4_000_000 and re.fullmatch(r"[A-Za-z0-9+/=_\-]+", compact):
        try:
            decoded = safe_b64decode(compact)
            if "://" in decoded:
                candidate_texts.append(decoded)
        except Exception:
            pass

    # 3. Extract URIs from raw or decoded text (also works on Telegram HTML)
    seen_uris: set[str] = set()
    for blob in candidate_texts:
        # Unescape HTML entities common in t.me/s/ pages
        blob = blob.replace("&amp;", "&")
        for match in URI_PATTERN.findall(blob):
            if match in seen_uris:
                continue
            seen_uris.add(match)
            p = parse_uri(match)
            if p:
                proxies.append(p)

    return proxies


# ------------------------- Source Discovery -------------------------

def make_github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "clash-auto-sub-bot",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def discover_github_sources(max_repos: int = 16, days_back: int = 14) -> list[str]:
    urls: list[str] = []
    seen_repos: set[str] = set()
    headers = make_github_headers()
    since_date = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days_back)).strftime("%Y-%m-%d")

    session = requests.Session()
    session.headers.update(headers)

    for query in GITHUB_SEARCH_QUERIES:
        if len(seen_repos) >= max_repos:
            break
        try:
            resp = session.get(
                "https://api.github.com/search/repositories",
                params={
                    "q": f"{query} pushed:>{since_date}",
                    "sort": "updated",
                    "order": "desc",
                    "per_page": 10,
                },
                timeout=15,
            )
            if resp.status_code != 200:
                print(f"[自动寻源] GitHub 搜索返回 HTTP {resp.status_code}，关键词: '{query}'")
                continue
            items = resp.json().get("items", [])
            for repo in items:
                full_name = repo.get("full_name")
                if not full_name or full_name in seen_repos or repo.get("archived"):
                    continue
                seen_repos.add(full_name)
                default_branch = repo.get("default_branch") or "main"
                repo_urls = inspect_github_repo(session, full_name, default_branch)
                urls.extend(repo_urls)
                if len(seen_repos) >= max_repos:
                    break
        except Exception as exc:
            print(f"[自动寻源] 搜索出错 '{query}': {exc}")

    # Deduplicate preserving order
    unique_urls = list(dict.fromkeys(urls))
    print(f"[自动寻源] 从 {len(seen_repos)} 个近期活跃 GitHub 仓库发现 {len(unique_urls)} 个候选订阅链接")
    return unique_urls


def inspect_github_repo(session: requests.Session, full_name: str, branch: str) -> list[str]:
    found: list[str] = []
    skip_keywords = (
        ".github/", "readme", "license", "docker", "requirement", "package",
        "ruleset", "rules/", "geosite", "geoip", "template", "example", "test",
    )
    good_keywords = ("clash", "mihomo", "meta", "sub", "node", "free", "proxy", "proxies", "v2ray", "all")

    try:
        tree_resp = session.get(
            f"https://api.github.com/repos/{full_name}/git/trees/{branch}",
            params={"recursive": "1"},
            timeout=12,
        )
        if tree_resp.status_code == 200:
            tree = tree_resp.json().get("tree", [])
            candidates: list[tuple[int, str]] = []
            for entry in tree:
                if entry.get("type") != "blob":
                    continue
                path = entry.get("path", "")
                size = int(entry.get("size", 0))
                if size < 100 or size > 3_000_000:
                    continue
                low = path.lower()
                if any(sk in low for sk in skip_keywords):
                    continue
                if not (low.endswith(".yaml") or low.endswith(".yml") or low.endswith(".txt")):
                    continue
                # Score candidate relevance (prefer clash/mihomo yaml and latest date-named files)
                score = 0
                if low.endswith(".yaml") or low.endswith(".yml"):
                    score += 3
                if any(gk in low for gk in good_keywords):
                    score += 4
                if "clash" in low or "mihomo" in low:
                    score += 3
                if score > 0:
                    candidates.append((score, path))

            # Sort by score desc, then path desc (helps pick newest date filenames like 2026-12-16.yaml)
            candidates.sort(key=lambda x: (x[0], x[1]), reverse=True)
            for _, path in candidates[:4]:
                raw_url = f"https://raw.githubusercontent.com/{full_name}/{branch}/{urllib.parse.quote(path)}"
                found.append(raw_url)

        # Also peek README.md for external subscription links
        readme_url = f"https://raw.githubusercontent.com/{full_name}/{branch}/README.md"
        r = requests.get(readme_url, headers={"User-Agent": USER_AGENT}, timeout=8)
        if r.status_code == 200 and len(r.text) < 200_000:
            extra_count = 0
            for link in RAW_URL_PATTERN.findall(r.text):
                low_link = link.lower()
                if any(sk in low_link for sk in ("shields.io", "badge", "example.com", "github.com/issues")):
                    continue
                found.append(link)
                extra_count += 1
                if extra_count >= 3:
                    break
    except Exception:
        pass
    return found


def load_custom_sources(path: Path) -> list[str]:
    if not path.exists():
        return []
    urls: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("http://") or line.startswith("https://"):
            urls.append(line)
    return urls


def fetch_url_content(url: str, timeout: int = 12) -> tuple[str, str]:
    try:
        resp = requests.get(
            url,
            headers={"User-Agent": USER_AGENT},
            timeout=timeout,
            allow_redirects=True,
        )
        if resp.status_code == 200 and len(resp.content) <= 5_000_000:
            return url, resp.text
    except Exception:
        pass
    return url, ""


def collect_all_proxies(urls: list[str], max_candidates: int) -> list[dict[str, Any]]:
    all_proxies: list[dict[str, Any]] = []
    seen_fp: set[tuple[Any, ...]] = set()
    extra_sub_urls: list[str] = []

    print(f"[拉取订阅] 正在并发下载 {len(urls)} 个订阅源...")
    with ThreadPoolExecutor(max_workers=16) as pool:
        futures = [pool.submit(fetch_url_content, u) for u in urls]
        for fut in as_completed(futures):
            url, text = fut.result()
            if not text:
                continue
            # If this is a Telegram public channel page, also harvest subscription URLs inside it
            if "t.me/s/" in url:
                for link in RAW_URL_PATTERN.findall(text):
                    if link not in urls and len(extra_sub_urls) < 20:
                        extra_sub_urls.append(link)
            extracted = extract_proxies_from_content(text)
            for p in extracted:
                fp = proxy_fingerprint(p)
                if fp not in seen_fp:
                    seen_fp.add(fp)
                    all_proxies.append(p)

    # Fetch any extra subscription URLs found inside Telegram pages
    if extra_sub_urls:
        with ThreadPoolExecutor(max_workers=10) as pool:
            futures = [pool.submit(fetch_url_content, u) for u in extra_sub_urls]
            for fut in as_completed(futures):
                _, text = fut.result()
                if not text:
                    continue
                for p in extract_proxies_from_content(text):
                    fp = proxy_fingerprint(p)
                    if fp not in seen_fp:
                        seen_fp.add(fp)
                        all_proxies.append(p)

    # Drop nodes that score 0.0 under our offline-learned China feature filter (domains, IPv6, 443/80, ws+tls)
    filtered = [p for p in all_proxies if cn_resilience_score(p) > 0.0]
    if len(filtered) >= 30:
        print(f"[特征过滤] 离线特征规则剔除 {len(all_proxies) - len(filtered)} 个低存活特征节点，保留 {len(filtered)} 个高存活特征候选")
        all_proxies = filtered

    # Sort by offline-learned CN survival score & cap per-/24 subnet (max 4) before Stage 1
    by_proto: dict[str, list[dict[str, Any]]] = {}
    for p in all_proxies:
        by_proto.setdefault(p.get("type", "other"), []).append(p)
    for lst in by_proto.values():
        lst.sort(key=cn_resilience_score, reverse=True)

    ordered = sorted(by_proto.keys(), key=lambda t: PROTOCOL_PRIORITY.get(t, 9))
    balanced: list[dict[str, Any]] = []
    subnet_counts: dict[str, int] = {}
    overflow: list[dict[str, Any]] = []
    max_p = max((len(by_proto[t]) for t in ordered), default=0)
    for idx in range(max_p):
        for t in ordered:
            if idx < len(by_proto[t]):
                cand = by_proto[t][idx]
                skey = proxy_subnet_key(cand)
                if subnet_counts.get(skey, 0) < 4:
                    balanced.append(cand)
                    subnet_counts[skey] = subnet_counts.get(skey, 0) + 1
                else:
                    overflow.append(cand)

    balanced.sort(key=lambda p: cn_resilience_score(p), reverse=True)
    all_proxies = balanced + overflow

    print(f"[解析去重] 最终进入测速池的候选节点: {len(all_proxies)} 个（按离线特征模型排序）")
    if len(all_proxies) > max_candidates:
        print(f"[解析去重] 优先选取前 {max_candidates} 个高抗封锁、分散 IP 段的节点参与测速")
        all_proxies = all_proxies[:max_candidates]
    return all_proxies


# ------------------------- Mihomo Verification & Speed Test -------------------------

def write_mihomo_test_config(path: Path, proxies: list[dict[str, Any]], mixed_port: int, api_port: int) -> None:
    names = [p["name"] for p in proxies]
    cfg = {
        "mixed-port": mixed_port,
        "allow-lan": False,
        "mode": "global",
        "log-level": "silent",
        "unified-delay": True,
        "external-controller": f"127.0.0.1:{api_port}",
        "proxies": proxies,
        "proxy-groups": [
            {
                "name": "SPEEDTEST",
                "type": "select",
                "proxies": names if names else ["DIRECT"],
            }
        ],
    }
    path.write_text(yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False), encoding="utf-8")


def mihomo_config_is_valid(mihomo_bin: str, proxies: list[dict[str, Any]], tmp_dir: Path) -> bool:
    cfg_path = tmp_dir / "check.yaml"
    write_mihomo_test_config(cfg_path, proxies, mixed_port=17899, api_port=19099)
    res = subprocess.run(
        [mihomo_bin, "-t", "-f", str(cfg_path)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=15,
    )
    return res.returncode == 0


def filter_valid_with_mihomo(mihomo_bin: str, proxies: list[dict[str, Any]], tmp_dir: Path) -> list[dict[str, Any]]:
    """Use `mihomo -t` with binary-split fallback to guarantee every proxy loads cleanly."""
    def check_chunk(chunk: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not chunk:
            return []
        if mihomo_config_is_valid(mihomo_bin, chunk, tmp_dir):
            return chunk
        if len(chunk) == 1:
            return []
        mid = len(chunk) // 2
        return check_chunk(chunk[:mid]) + check_chunk(chunk[mid:])

    valid: list[dict[str, Any]] = []
    batch_size = 50
    for i in range(0, len(proxies), batch_size):
        batch = proxies[i:i + batch_size]
        valid.extend(check_chunk(batch))
    print(f"[内核校验] {len(valid)}/{len(proxies)} 个节点通过 Mihomo 严格格式校验")
    return valid


def wait_for_mihomo_api(api_base: str, timeout_sec: float = 12.0) -> bool:
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        try:
            r = requests.get(f"{api_base}/version", timeout=1.5)
            if r.status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.3)
    return False


def test_single_delay(api_base: str, internal_name: str, test_url: str, timeout_ms: int) -> int | None:
    try:
        r = requests.get(
            f"{api_base}/proxies/{urllib.parse.quote(internal_name, safe='')}/delay",
            params={"timeout": timeout_ms, "url": test_url},
            timeout=(timeout_ms / 1000.0) + 2.0,
        )
        if r.status_code == 200:
            delay = int(r.json().get("delay", 0))
            if delay > 0:
                return delay
    except Exception:
        pass
    return None


BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


def measure_download_speed_mbps(proxy_url: str, max_bytes: int = 4_000_000, max_seconds: float = 5.0) -> float:
    test_urls = [
        f"https://speed.cloudflare.com/__down?bytes={max_bytes}",
        "http://cachefly.cachefly.net/10mb.test",
    ]
    proxies = {"http": proxy_url, "https": proxy_url}
    for url in test_urls:
        try:
            start = time.perf_counter()
            downloaded = 0
            with requests.get(url, headers={"User-Agent": BROWSER_UA}, proxies=proxies, stream=True, timeout=(3.0, 3.0)) as resp:
                if resp.status_code != 200:
                    continue
                for chunk in resp.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    downloaded += len(chunk)
                    if downloaded >= max_bytes or (time.perf_counter() - start) >= max_seconds:
                        break
            elapsed = max(time.perf_counter() - start, 0.05)
            if downloaded >= 131072:  # At least 128 KB downloaded cleanly
                return downloaded / elapsed / (1024 * 1024)
        except Exception:
            continue
    return 0.0


def detect_exit_country(proxy_url: str) -> str:
    proxies = {"http": proxy_url, "https": proxy_url}
    endpoints = [
        ("https://api.country.is", "country"),
        ("http://ip-api.com/json/?fields=countryCode", "countryCode"),
    ]
    for url, key in endpoints:
        try:
            r = requests.get(url, proxies=proxies, timeout=2.5)
            if r.status_code == 200:
                code = str(r.json().get(key, "")).strip().upper()
                if len(code) == 2 and code.isalpha():
                    return code
        except Exception:
            continue
    return ""


def run_mihomo_benchmark(
    mihomo_bin: str,
    raw_proxies: list[dict[str, Any]],
    delay_timeout_ms: int,
    max_delay_ms: int,
    speedtest_candidates: int,
    min_speed_mbps: float,
    target_fast_nodes: int,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    stats = {
        "candidates": len(raw_proxies),
        "validated": 0,
        "alive": 0,
        "speed_passed": 0,
    }
    if not raw_proxies:
        return [], stats

    # Assign unique internal names while preserving original name
    prepared: list[dict[str, Any]] = []
    orig_names: dict[str, str] = {}
    for idx, p in enumerate(raw_proxies):
        item = copy.deepcopy(p)
        internal_name = f"n_{idx:04d}"
        orig_names[internal_name] = item["name"]
        item["name"] = internal_name
        prepared.append(item)

    with tempfile.TemporaryDirectory(prefix="mihomo_test_") as tmp_str:
        tmp_dir = Path(tmp_str)
        valid_proxies = filter_valid_with_mihomo(mihomo_bin, prepared, tmp_dir)
        stats["validated"] = len(valid_proxies)
        if not valid_proxies:
            return [], stats

        mixed_port = 17890
        api_port = 19090
        api_base = f"http://127.0.0.1:{api_port}"
        proxy_url = f"http://127.0.0.1:{mixed_port}"

        cfg_path = tmp_dir / "run.yaml"
        write_mihomo_test_config(cfg_path, valid_proxies, mixed_port=mixed_port, api_port=api_port)

        proc = subprocess.Popen(
            [mihomo_bin, "-f", str(cfg_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            if not wait_for_mihomo_api(api_base):
                print("[内核错误] Mihomo 控制接口启动失败。")
                return [], stats

            # Stage 1: Real HTTP delay check via Google generate_204
            print(f"[阶段 1/2] 正在对 {len(valid_proxies)} 个节点并发测真 HTTPS 延迟...")
            delay_map: dict[str, int] = {}
            test_url = "https://www.gstatic.com/generate_204"
            with ThreadPoolExecutor(max_workers=35) as pool:
                futs = {
                    pool.submit(test_single_delay, api_base, p["name"], test_url, delay_timeout_ms): p["name"]
                    for p in valid_proxies
                }
                for fut in as_completed(futs):
                    name = futs[fut]
                    d = fut.result()
                    if d is not None and d <= max_delay_ms:
                        delay_map[name] = d

            stats["alive"] = len(delay_map)
            print(f"[阶段 1/2] 共 {len(delay_map)} 个节点在 {max_delay_ms}ms 内真连通")
            if not delay_map:
                return [], stats

            # Group alive nodes by guessed country; inside each country prefer high CN-resilience
            # protocols (Hysteria2 / VLESS-Reality / WS+TLS) and diverse /24 subnets first!
            proxy_by_name = {p["name"]: p for p in valid_proxies}
            alive_sorted = sorted(
                delay_map.items(),
                key=lambda x: (-cn_resilience_score(proxy_by_name[x[0]]), x[1]),
            )
            by_cc: dict[str, list[tuple[str, int]]] = {}
            stage2_subnet_seen: dict[str, int] = {}
            for internal_name, delay_ms in alive_sorted:
                skey = proxy_subnet_key(proxy_by_name[internal_name])
                if stage2_subnet_seen.get(skey, 0) >= 3:
                    continue
                stage2_subnet_seen[skey] = stage2_subnet_seen.get(skey, 0) + 1
                cc_guess = guess_country_from_name(orig_names.get(internal_name, ""))
                by_cc.setdefault(cc_guess, []).append((internal_name, delay_ms))

            cc_keys = sorted(
                by_cc.keys(),
                key=lambda c: (COUNTRY_DISPLAY_ORDER.index(c) if c in COUNTRY_DISPLAY_ORDER else 999, c),
            )
            balanced_candidates: list[tuple[str, int]] = []
            max_bucket = max((len(v) for v in by_cc.values()), default=0)
            for idx in range(max_bucket):
                for ck in cc_keys:
                    if idx < len(by_cc[ck]):
                        balanced_candidates.append(by_cc[ck][idx])

            to_speedtest = balanced_candidates[:speedtest_candidates]
            print(f"[阶段 2/2] 正在对跨地区、分散 IP 段、高抗封锁协议优先的前 {len(to_speedtest)} 个存活节点测速...")

            tested_results: list[dict[str, Any]] = []
            fast_count = 0

            for internal_name, delay_ms in to_speedtest:
                try:
                    sw = requests.put(
                        f"{api_base}/proxies/GLOBAL",
                        json={"name": internal_name},
                        timeout=3,
                    )
                    if sw.status_code not in (200, 204):
                        continue
                except Exception:
                    continue

                speed_mbps = measure_download_speed_mbps(proxy_url)
                if speed_mbps >= min_speed_mbps:
                    country = detect_exit_country(proxy_url) or guess_country_from_name(orig_names.get(internal_name, ""))
                    tested_results.append({
                        "proxy": copy.deepcopy(proxy_by_name[internal_name]),
                        "delay": delay_ms,
                        "speed": speed_mbps,
                        "country": country,
                    })
                    if speed_mbps >= 2.0:
                        fast_count += 1
                    print(f"  [通过] {country_to_zh(country)} | {speed_mbps:.2f} MB/s | {delay_ms} ms")
                    if fast_count >= target_fast_nodes:
                        print(f"[阶段 2/2] 已凑齐 {target_fast_nodes} 个高速节点，提前结束测速。")
                        break

            stats["speed_passed"] = len(tested_results)

            # Fallback if speed test endpoints were temporarily blocked/throttled
            if len(tested_results) < 5:
                print("[阶段 2/2] 达标测速节点不足 5 个，用延迟最低的存活节点补充。")
                existing_names = {r["proxy"]["name"] for r in tested_results}
                for internal_name, delay_ms in alive_sorted[:20]:
                    if internal_name in existing_names:
                        continue
                    tested_results.append({
                        "proxy": copy.deepcopy(proxy_by_name[internal_name]),
                        "delay": delay_ms,
                        "speed": 0.0,
                        "country": guess_country_from_name(orig_names.get(internal_name, "")),
                    })

            # Rank combining CN anti-censorship protocol resilience + real speed + low delay
            tested_results.sort(
                key=lambda r: (
                    r["speed"] >= min_speed_mbps,
                    cn_resilience_score(r["proxy"]) * 10.0 + min(r["speed"], 25.0) - (r["delay"] / 250.0),
                ),
                reverse=True,
            )
            return tested_results, stats
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


# ------------------------- Final Clash Verge YAML Output -------------------------

def build_clash_verge_config(
    ranked_nodes: list[dict[str, Any]],
    max_output: int,
    max_per_country: int = 8,
    max_per_subnet: int = 3,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    # Balance final output across both countries AND /24 IP subnets so no single blocked IP block dominates
    selected: list[dict[str, Any]] = []
    overflow: list[dict[str, Any]] = []
    cc_picked: dict[str, int] = {}
    subnet_picked: dict[str, int] = {}
    for entry in ranked_nodes:
        cc = entry.get("country") or "UN"
        skey = proxy_subnet_key(entry["proxy"])
        if cc_picked.get(cc, 0) < max_per_country and subnet_picked.get(skey, 0) < max_per_subnet:
            selected.append(entry)
            cc_picked[cc] = cc_picked.get(cc, 0) + 1
            subnet_picked[skey] = subnet_picked.get(skey, 0) + 1
            if len(selected) >= max_output:
                break
        else:
            overflow.append(entry)
    if len(selected) < max_output:
        for entry in overflow:
            cc = entry.get("country") or "UN"
            if cc_picked.get(cc, 0) < max_per_country:
                selected.append(entry)
                cc_picked[cc] = cc_picked.get(cc, 0) + 1
                if len(selected) >= max_output:
                    break

    final_proxies: list[dict[str, Any]] = []
    summary_rows: list[dict[str, Any]] = []
    nodes_by_country: dict[str, list[str]] = {}

    country_counters: dict[str, int] = {}
    for entry in selected:
        cc = entry.get("country") or "UN"
        country_counters[cc] = country_counters.get(cc, 0) + 1
        idx = country_counters[cc]
        flag = country_to_flag(cc)
        zh_name = country_to_zh(cc)
        delay = entry["delay"]
        speed = entry["speed"]

        if speed > 0:
            nice_name = f"{flag} {zh_name} {idx:02d} | {speed:.1f}MB/s | {delay}ms"
        else:
            nice_name = f"{flag} {zh_name} {idx:02d} | {delay}ms"

        proxy = copy.deepcopy(entry["proxy"])
        proxy["name"] = nice_name
        final_proxies.append(proxy)
        nodes_by_country.setdefault(cc, []).append(nice_name)
        summary_rows.append({
            "name": nice_name,
            "type": proxy.get("type", ""),
            "country": zh_name,
            "speed": speed,
            "delay": delay,
        })

    node_names = [p["name"] for p in final_proxies]

    # Build per-country auto-fastest (url-test) proxy groups in a clean display order
    ordered_ccs = sorted(
        nodes_by_country.keys(),
        key=lambda c: (COUNTRY_DISPLAY_ORDER.index(c) if c in COUNTRY_DISPLAY_ORDER else 999, c),
    )
    country_group_names: list[str] = []
    country_groups: list[dict[str, Any]] = []
    other_nodes: list[str] = []

    for cc in ordered_ccs:
        members = nodes_by_country[cc]
        if cc == "UN":
            other_nodes.extend(members)
            continue
        gname = f"{country_to_flag(cc)} {country_to_zh(cc)}节点"
        country_group_names.append(gname)
        country_groups.append({
            "name": gname,
            "type": "url-test",
            "url": "https://www.gstatic.com/generate_204",
            "interval": 300,
            "tolerance": 50,
            "proxies": members,
        })

    if other_nodes:
        gname = "🌐 其他地区"
        country_group_names.append(gname)
        country_groups.append({
            "name": gname,
            "type": "url-test",
            "url": "https://www.gstatic.com/generate_204",
            "interval": 300,
            "tolerance": 50,
            "proxies": other_nodes,
        })

    proxy_groups: list[dict[str, Any]] = [
        {
            "name": "🚀 节点选择",
            "type": "select",
            "proxies": ["⚡ 自动选择", "🛡️ 故障转移"] + country_group_names + ["🎯 手动切换", "DIRECT"],
        },
        {
            "name": "⚡ 自动选择",
            "type": "url-test",
            "url": "https://www.gstatic.com/generate_204",
            "interval": 300,
            "tolerance": 50,
            "proxies": node_names if node_names else ["DIRECT"],
        },
        {
            "name": "🛡️ 故障转移",
            "type": "fallback",
            "url": "https://www.gstatic.com/generate_204",
            "interval": 300,
            "proxies": node_names if node_names else ["DIRECT"],
        },
    ] + country_groups + [
        {
            "name": "🎯 手动切换",
            "type": "select",
            "proxies": node_names if node_names else ["DIRECT"],
        },
        {
            "name": "🐟 漏网之鱼",
            "type": "select",
            "proxies": ["🚀 节点选择", "DIRECT"],
        },
    ]

    config: dict[str, Any] = {
        "mixed-port": 7897,
        "allow-lan": False,
        "bind-address": "*",
        "mode": "rule",
        "log-level": "warning",
        "ipv6": False,
        "unified-delay": True,
        "tcp-concurrent": True,
        "find-process-mode": "strict",
        "dns": {
            "enable": True,
            "ipv6": False,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-filter": [
                "*.lan",
                "*.local",
                "localhost.ptlogin2.qq.com",
                "+.msftconnecttest.com",
                "+.msftncsi.com",
            ],
            "default-nameserver": [
                "223.5.5.5",
                "119.29.29.29",
            ],
            "nameserver": [
                "https://doh.pub/dns-query",
                "https://dns.alidns.com/dns-query",
            ],
            "fallback": [
                "https://1.1.1.1/dns-query",
                "https://dns.google/dns-query",
            ],
            "fallback-filter": {
                "geoip": True,
                "geoip-code": "CN",
            },
        },
        "proxies": final_proxies,
        "proxy-groups": proxy_groups,
        "rules": [
            # Local & Private networks direct
            "GEOIP,PRIVATE,DIRECT,no-resolve",
            "DOMAIN-SUFFIX,local,DIRECT",
            "DOMAIN-SUFFIX,lan,DIRECT",
            # Common CN domains direct
            "DOMAIN-SUFFIX,cn,DIRECT",
            "DOMAIN-SUFFIX,baidu.com,DIRECT",
            "DOMAIN-SUFFIX,qq.com,DIRECT",
            "DOMAIN-SUFFIX,weixin.qq.com,DIRECT",
            "DOMAIN-SUFFIX,taobao.com,DIRECT",
            "DOMAIN-SUFFIX,tmall.com,DIRECT",
            "DOMAIN-SUFFIX,jd.com,DIRECT",
            "DOMAIN-SUFFIX,alipay.com,DIRECT",
            "DOMAIN-SUFFIX,bilibili.com,DIRECT",
            "DOMAIN-SUFFIX,zhihu.com,DIRECT",
            "DOMAIN-SUFFIX,douyin.com,DIRECT",
            "DOMAIN-SUFFIX,163.com,DIRECT",
            "DOMAIN-SUFFIX,126.com,DIRECT",
            "DOMAIN-SUFFIX,mi.com,DIRECT",
            "DOMAIN-SUFFIX,aliyun.com,DIRECT",
            "DOMAIN-SUFFIX,tencent.com,DIRECT",
            # Common global services via proxy
            "DOMAIN-SUFFIX,google.com,🚀 节点选择",
            "DOMAIN-SUFFIX,googleapis.com,🚀 节点选择",
            "DOMAIN-SUFFIX,gstatic.com,🚀 节点选择",
            "DOMAIN-SUFFIX,youtube.com,🚀 节点选择",
            "DOMAIN-SUFFIX,googlevideo.com,🚀 节点选择",
            "DOMAIN-SUFFIX,github.com,🚀 节点选择",
            "DOMAIN-SUFFIX,githubusercontent.com,🚀 节点选择",
            "DOMAIN-SUFFIX,openai.com,🚀 节点选择",
            "DOMAIN-SUFFIX,chatgpt.com,🚀 节点选择",
            "DOMAIN-SUFFIX,claude.ai,🚀 节点选择",
            "DOMAIN-SUFFIX,anthropic.com,🚀 节点选择",
            "DOMAIN-SUFFIX,t.me,🚀 节点选择",
            "DOMAIN-SUFFIX,telegram.org,🚀 节点选择",
            "DOMAIN-SUFFIX,x.com,🚀 节点选择",
            "DOMAIN-SUFFIX,twitter.com,🚀 节点选择",
            "DOMAIN-SUFFIX,wikipedia.org,🚀 节点选择",
            # GeoIP CN direct, everything else proxy
            "GEOIP,CN,DIRECT",
            "MATCH,🐟 漏网之鱼",
        ],
    }
    return config, summary_rows


def write_status_report(path: Path, stats: dict[str, int], rows: list[dict[str, Any]], source_count: int) -> None:
    tz_cn = dt.timezone(dt.timedelta(hours=8))
    now_str = dt.datetime.now(tz_cn).strftime("%Y-%m-%d %H:%M:%S (UTC+8)")
    lines = [
        "# 订阅自动更新状态",
        "",
        f"- **最近更新时间**：{now_str}",
        f"- **本次采集源数量**：{source_count}",
        f"- **去重后候选节点**：{stats.get('candidates', 0)}",
        f"- **通过内核校验节点**：{stats.get('validated', 0)}",
        f"- **真连通存活节点**：{stats.get('alive', 0)}",
        f"- **通过测速节点**：{stats.get('speed_passed', 0)}",
        f"- **最终输出节点数**：{len(rows)}",
        "",
        "> 提示：测速数据为 GitHub Actions 云端机房实测结果，实际国内直连延迟以导入 Clash Verge 后点击 `⚡ 自动选择` 的本地测速结果为准。",
        "",
        "## 本次筛选节点列表",
        "",
        "| # | 节点名称 | 协议 | 出口地区 | 云端测速 | 云端延迟 |",
        "|---:|---|---|---|---|---|",
    ]
    for i, r in enumerate(rows, 1):
        spd = f"{r['speed']:.2f} MB/s" if r["speed"] > 0 else "备用"
        lines.append(f"| {i} | `{r['name']}` | {r['type']} | {r['country']} | {spd} | {r['delay']} ms |")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Auto scrape & benchmark free Clash Verge subscriptions.")
    parser.add_argument("--mihomo", required=True, help="Path to mihomo binary")
    parser.add_argument("--sources", default="sources.txt", help="Path to custom sources.txt")
    parser.add_argument("--output", default="dist/clash.yaml", help="Output Clash YAML path")
    parser.add_argument("--status", default="dist/status.md", help="Output Markdown status report path")
    parser.add_argument("--no-discover", action="store_true", help="Disable automatic GitHub repo discovery")
    parser.add_argument("--max-candidates", type=int, default=700, help="Max deduplicated proxies to test")
    parser.add_argument("--delay-timeout", type=int, default=3500, help="HTTP delay test timeout (ms)")
    parser.add_argument("--max-delay", type=int, default=1500, help="Max acceptable delay (ms)")
    parser.add_argument("--speedtest-limit", type=int, default=95, help="Max alive nodes to speed test")
    parser.add_argument("--min-speed", type=float, default=0.5, help="Minimum download speed (MB/s)")
    parser.add_argument("--target-fast", type=int, default=65, help="Stop speed test early after N fast (>=2MB/s) nodes")
    parser.add_argument("--max-output", type=int, default=55, help="Maximum nodes to include in final YAML")
    args = parser.parse_args()

    urls = load_custom_sources(Path(args.sources))
    if not args.no_discover:
        urls.extend(discover_github_sources())
    urls = list(dict.fromkeys(urls))

    if not urls:
        print("[错误] 未找到任何可用的订阅源。")
        return 1

    candidates = collect_all_proxies(urls, max_candidates=args.max_candidates)
    if not candidates:
        print("[错误] 未能从订阅源中解析出任何节点。")
        return 1

    ranked, stats = run_mihomo_benchmark(
        mihomo_bin=args.mihomo,
        raw_proxies=candidates,
        delay_timeout_ms=args.delay_timeout,
        max_delay_ms=args.max_delay,
        speedtest_candidates=args.speedtest_limit,
        min_speed_mbps=args.min_speed,
        target_fast_nodes=args.target_fast,
    )

    out_path = Path(args.output)
    status_path = Path(args.status)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    status_path.parent.mkdir(parents=True, exist_ok=True)

    if not ranked:
        print("[警告] 本次未筛选出可用节点，保留原有订阅文件。")
        return 1

    clash_cfg, summary_rows = build_clash_verge_config(ranked, max_output=args.max_output)
    out_path.write_text(
        yaml.safe_dump(clash_cfg, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )
    write_status_report(status_path, stats, summary_rows, source_count=len(urls))
    print(f"[完成] 已将 {len(summary_rows)} 个实测可用节点写入 {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

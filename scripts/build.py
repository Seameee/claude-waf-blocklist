#!/usr/bin/env python3
"""收集 Claude / Anthropic 的 IP 段与 User-Agent，生成可直接被 1Panel WAF 订阅的列表。

数据源（全部为 Anthropic 官方或 RIR 公开数据）：
  - https://claude.com/crawling/bots.json         官方爬虫出口 IP
  - https://claude.com/.well-known/sail           官方各机器人服务（ClaudeBot / Claude-User /
                                                  Claude-SearchBot / Claude-Agent）的出口 IP 与名称
  - RIPE stat announced-prefixes                 Anthropic 各 ASN 当前公告的前缀
                                                  （AS399358 / AS400243 / AS401551）

输出（dist/）：
  - claude-ip.txt      IPv4 + IPv6，一行一个 CIDR（给 1Panel WAF 远程订阅/粘贴）
  - claude-ipv4.txt    仅 IPv4
  - claude-ipv6.txt    仅 IPv6
  - claude-ua.txt      一行一个 User-Agent 关键字（同时是合法正则）
  - claude-block.json  带元数据与各来源明细的 JSON
"""
import ipaddress
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST = os.path.join(ROOT, "dist")
UA_EXTRA = os.path.join(ROOT, "sources", "ua-extra.txt")

BOTS_URL = "https://claude.com/crawling/bots.json"
SAIL_URL = "https://claude.com/.well-known/sail"
RIPE_URL = "https://stat.ripe.net/data/announced-prefixes/data.json?resource={}"
ASNS = ["AS399358", "AS400243", "AS401551"]

# 低于这些数量视为抓取/解析异常，拒绝覆盖已有列表
MIN_IPV4 = 5
MIN_V6 = 0
MIN_UA = 4

UA_ORDER = ["ClaudeBot", "Claude-User", "Claude-SearchBot", "Claude-Agent"]


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def http_get(url):
    req = urllib.request.Request(
        url, headers={"User-Agent": "Mozilla/5.0 (compatible; claude-waf-blocklist/1.0)"}
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode("utf-8", "replace")


def parse_bots(text):
    doc = json.loads(text)
    out = []
    for item in doc.get("prefixes", []):
        val = item.get("ipv4Prefix") or item.get("ipv6Prefix")
        if val:
            out.append(val)
    return out, doc.get("creationTime")


def parse_sail(text):
    prefixes = []
    for key in ("ipv4_prefixes", "ipv6_prefixes"):
        for m in re.finditer(key + r"\s*=\s*\[(.*?)\]", text, re.S):
            prefixes += re.findall(r'"([^"]+)"', m.group(1))
    services = re.findall(r'\[\[services\]\][^\[]*?name\s*=\s*"([^"]+)"', text, re.S)
    updated = None
    m = re.search(r'modified\s*=\s*"?([0-9T:\-Z]+)"?', text)
    if m:
        updated = m.group(1)
    return prefixes, services, updated


def parse_ripe(text):
    doc = json.loads(text)
    return [p["prefix"] for p in doc.get("data", {}).get("prefixes", [])]


def clean_prefixes(prefixes):
    v4, v6 = set(), set()
    for raw in prefixes:
        try:
            net = ipaddress.ip_network(str(raw).strip(), strict=False)
        except ValueError:
            continue
        (v4 if net.version == 4 else v6).add(net)
    v4 = sorted(ipaddress.collapse_addresses(v4), key=lambda n: (int(n.network_address), n.prefixlen))
    v6 = sorted(ipaddress.collapse_addresses(v6), key=lambda n: (int(n.network_address), n.prefixlen))
    return v4, v6


def fmt_net(net):
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


def read_ua_extra():
    if not os.path.exists(UA_EXTRA):
        return []
    out = []
    with open(UA_EXTRA, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                out.append(line)
    return out


def build_ua(services):
    tokens = []
    for t in UA_ORDER:
        if t in services:
            tokens.append(t)
    for t in services:
        if t not in tokens:
            tokens.append(t)
    for t in read_ua_extra():
        if t not in tokens:
            tokens.append(t)
    return tokens


def write_if_changed(path, content):
    old = None
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            old = f.read()
    if old == content:
        return False
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    os.replace(tmp, path)
    return True


def main():
    sources = {}
    errors = []
    all_prefixes = []
    service_names = []
    bots_created = None
    sail_updated = None

    # 1) 官方爬虫 IP
    try:
        prefixes, bots_created = parse_bots(http_get(BOTS_URL))
        if not prefixes:
            raise ValueError("bots.json 解析为空")
        sources["bots.json"] = {"url": BOTS_URL, "count": len(prefixes)}
        all_prefixes += prefixes
    except Exception as e:  # noqa: BLE001
        errors.append("bots.json: %s" % e)
        log("WARN bots.json 拉取失败: %s" % e)

    # 2) SAIL（各机器人服务 + 出口 IP）
    try:
        prefixes, service_names, sail_updated = parse_sail(http_get(SAIL_URL))
        if not prefixes:
            raise ValueError("sail 解析为空")
        sources["sail"] = {"url": SAIL_URL, "count": len(prefixes), "services": service_names,
                           "updated": sail_updated}
        all_prefixes += prefixes
    except Exception as e:  # noqa: BLE001
        errors.append("sail: %s" % e)
        log("WARN sail 拉取失败: %s" % e)

    # 3) Anthropic ASN 公告前缀
    for asn in ASNS:
        url = RIPE_URL.format(asn)
        try:
            prefixes = parse_ripe(http_get(url))
            sources[asn] = {"url": url, "count": len(prefixes)}
            all_prefixes += prefixes
        except Exception as e:  # noqa: BLE001
            errors.append("%s: %s" % (asn, e))
            log("WARN %s 拉取失败: %s" % (asn, e))

    if not all_prefixes:
        log("ERROR 所有 IP 数据源均失败，保留现有列表")
        return 1

    v4, v6 = clean_prefixes(all_prefixes)
    ua = build_ua(service_names)
    if len(v4) < MIN_IPV4 or len(v6) < MIN_V6 or len(ua) < MIN_UA:
        log("ERROR 数据异常: ipv4=%d ipv6=%d ua=%d，拒绝覆盖" % (len(v4), len(v6), len(ua)))
        return 1

    os.makedirs(DIST, exist_ok=True)
    v4_lines = [fmt_net(n) for n in v4]
    v6_lines = [fmt_net(n) for n in v6]

    changed = []
    changed.append(write_if_changed(os.path.join(DIST, "claude-ip.txt"), "\n".join(v4_lines + v6_lines) + "\n"))
    changed.append(write_if_changed(os.path.join(DIST, "claude-ipv4.txt"), "\n".join(v4_lines) + "\n"))
    changed.append(write_if_changed(os.path.join(DIST, "claude-ipv6.txt"), ("\n".join(v6_lines) + "\n") if v6_lines else ""))
    changed.append(write_if_changed(os.path.join(DIST, "claude-ua.txt"), "\n".join(ua) + "\n"))
    ua_regex = "|".join(ua)
    changed.append(write_if_changed(os.path.join(DIST, "claude-ua-regex.txt"), ua_regex + "\n"))

    meta = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "counts": {"ipv4": len(v4), "ipv6": len(v6), "user_agents": len(ua)},
        "sources": sources,
        "source_errors": errors,
        "sail_updated": sail_updated,
        "bots_json_created": bots_created,
        "ipv4": v4_lines,
        "ipv6": v6_lines,
        "user_agents": ua,
        "user_agent_regex": ua_regex,
    }
    # JSON 里不写 generated_at 变化之外的噪声；内容不变则保留旧文件避免无意义提交
    json_path = os.path.join(DIST, "claude-block.json")
    old_meta = {}
    if os.path.exists(json_path):
        try:
            with open(json_path, encoding="utf-8") as f:
                old_meta = json.load(f)
        except ValueError:
            old_meta = {}
    same = all(old_meta.get(k) == meta[k] for k in
               ("counts", "ipv4", "ipv6", "user_agents", "sources", "sail_updated", "bots_json_created"))
    if same and old_meta:
        meta["generated_at"] = old_meta.get("generated_at", meta["generated_at"])
    changed.append(write_if_changed(json_path, json.dumps(meta, ensure_ascii=False, indent=2) + "\n"))

    log("IPv4=%d IPv6=%d UA=%d 变更=%d" % (len(v4), len(v6), len(ua), sum(1 for c in changed if c)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

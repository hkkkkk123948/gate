"""Discover published VPN endpoints and verify the country of their public IPv4 addresses."""
import csv
import ipaddress
import json
import os
import re
import socket
import threading
from bisect import bisect_right
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import requests
from lxml import html

TIANQI = "https://ip.tianqiip.com/serverList"
JANTIT = "https://www.vpnjantit.com"
MULLVAD = "https://api.mullvad.net/www/relays/all/"
GEO = "https://raw.githubusercontent.com/sapics/ip-location-db/main/dbip-country/dbip-country-ipv4.csv"
local = threading.local()


def get(url):
    if not hasattr(local, "session"):
        local.session = requests.Session()
    response = local.session.get(url, timeout=(5, 15))
    response.raise_for_status()
    return response


def document(url):
    return html.fromstring(get(url).content, parser=html.HTMLParser(encoding="utf-8"))


def tianqi():
    result = []
    for tr in document(TIANQI).xpath("//tr[td]"):
        cells = [" ".join(td.text_content().split()) for td in tr.xpath("./td")]
        if len(cells) < 7:
            continue
        province, city, carrier, host, protocols, status, secret = cells[:7]
        if not re.fullmatch(r"[a-z0-9-]+\.tianqiip\.com", host) or "L2TP" not in protocols or status != "可用":
            continue
        result.append(dict(host=host, city=f"{province} · {city}", carrier=carrier, protocol="L2TP/IPsec",
                           secret=secret, source="天启 IP", url=TIANQI, account="需要服务商账号"))
    return result, []


def jantit_page(path):
    result = []
    for anchor in document(JANTIT + "/" + path).xpath('//a[contains(@href,"/download-openvpn.php?")]'):
        ident = parse_qs(urlsplit(anchor.get("href")).query).get("server", [""])[0]
        cards = anchor.xpath('ancestor::div[contains(concat(" ",normalize-space(@class)," ")," block-7 ")][1]')
        if not cards or not re.fullmatch(r"[a-z0-9-]+", ident):
            continue
        card = cards[0]
        registration = card.xpath('.//a[starts-with(@href,"/create-free-account?")]/@href')
        if not registration:
            continue
        hosts = card.xpath('.//a[starts-with(@href,"/host-to-ip?")]/@href')
        if not hosts:
            continue
        host = parse_qs(urlsplit(hosts[0]).query).get("host", [""])[0]
        if not re.fullmatch(r"[a-z0-9-]+\.vpnjantit\.com", host):
            continue
        texts = [t.strip() for t in card.xpath(".//li/text()")]
        place = next((t[9:] for t in texts if t.startswith("Location ")), "")
        ports = next((t[5:] for t in texts if t.startswith("Port ")), "")
        result.append(dict(host=host, city=place, ports=ports, protocol="OpenVPN", source="VPN Jantit",
                           url=JANTIT + "/" + path, account="需申请节点账号",
                           profile=JANTIT + "/download-openvpn.php?server=" + ident,
                           signup=JANTIT + "/create-free-account?server=" + ident + "&type=OpenVPN"))
    return result


def jantit():
    anchors = document(JANTIT + "/free-openvpn").xpath('//a[@href]')
    paths = sorted({a.get("href").lstrip("/") for a in anchors if "server" in a.text_content().lower()
                    and re.fullmatch(r"/?free-openvpn-[a-z]+(?:-[a-z]+)*", a.get("href"))})
    if not paths:
        raise ValueError("找不到国家目录")
    rows, missed = [], []
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = {path: pool.submit(jantit_page, path) for path in paths}
        for path, job in jobs.items():
            try:
                found = job.result()
                rows.extend(found)
                if not found:
                    missed.append(path)
            except (requests.RequestException, ValueError):
                missed.append(path)
    return rows, missed


def mullvad():
    return [dict(host=r.get("fqdn") or r["hostname"], ip=r["ipv4_addr_in"], city=r["city_name"],
                 carrier=r.get("provider", ""), protocol="WireGuard", source="Mullvad",
                 url="https://mullvad.net/servers", account="需付费账号",
                 profile="https://mullvad.net/account/wireguard-config")
            for r in get(MULLVAD).json() if r.get("active") and r.get("type") == "wireguard" and r.get("ipv4_addr_in")], []


def vpn_gate(directory):
    data = json.loads((directory / "data.json").read_text(encoding="utf-8"))
    rows = []
    for group in data["countries"].values():
        for n in group["nodes"]:
            if not n.get("ip") or not n.get("success"):
                continue
            row = dict(host=n["host"], ip=n["ip"], city=(n.get("exit") or {}).get("city", ""),
                       ports=str(n["port"]), protocol="SSTP", source="VPN Gate",
                       url="https://www.vpngate.net/en/", account="公开账号 vpn / vpn",
                       checked=n.get("checked_at"), check_region=(n.get("exit") or {}).get("country_code"))
            if re.fullmatch(r"ovpn/[0-9a-f]{64}\.ovpn", n.get("ovpn_path") or ""):
                row["profile"] = n["ovpn_path"]
            rows.append(row)
    return rows, []


def public_v4(value):
    try:
        address = ipaddress.IPv4Address(value)
        return address.is_global and not address.is_multicast
    except ipaddress.AddressValueError:
        return False


def resolve(host):
    try:
        records = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
        return sorted({r[4][0] for r in records if public_v4(r[4][0])})
    except socket.gaierror:
        return []


def ip_number(value):
    return int.from_bytes(socket.inet_aton(value), "big")


def region_lookup():
    starts, ends, codes = [], [], []
    for start, end, code in csv.reader(get(GEO).text.splitlines()):
        starts.append(ip_number(start))
        ends.append(ip_number(end))
        codes.append(code)
    if not starts:
        raise ValueError("归属库为空")

    def lookup(ip):
        value = ip_number(ip)
        idx = bisect_right(starts, value) - 1
        return codes[idx] if idx >= 0 and value <= ends[idx] else ""

    return lookup


def generate(directory, previous=None):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    previous = previous or {}
    geo = region_lookup()
    entries, status = [], {}
    sources = {"VPN Gate": lambda: vpn_gate(directory), "天启 IP": tianqi, "VPN Jantit": jantit, "Mullvad": mullvad}
    for name, loader in sources.items():
        try:
            rows, missed = loader()
            hosts = {r["host"] for r in rows if not r.get("ip")}
            with ThreadPoolExecutor(max_workers=12) as pool:
                dns = dict(zip(hosts, pool.map(resolve, hosts)))
            found = {}
            for row in rows:
                for ip in ([row["ip"]] if row.get("ip") else dns.get(row["host"], [])):
                    if not public_v4(ip):
                        continue
                    cc = geo(ip)
                    if not cc or (name == "天启 IP" and cc != "CN"):
                        continue
                    found[(ip, row["host"], row.get("ports", ""))] = dict(row, ip=ip, cc=cc)
            if not found:
                raise ValueError("无可核对的入口")
            entries.extend(found.values())
            status[name] = dict(time=now, count=len(found), skipped_pages=len(missed),
                                unresolved=sum(not ips for ips in dns.values()), stale=False)
        except (requests.RequestException, OSError, ValueError, KeyError) as exc:
            print(f"{name}: {exc}")
            old = [r for r in previous.get("entries", []) if r.get("source") == name and not r.get("profile", "").startswith("ovpn/")]
            entries.extend(old)
            status[name] = dict(count=len(old), time=previous.get("sources", {}).get(name, {}).get("time"), stale=True)
    return dict(generated_at=now, sources=status, entries=entries)


def publish(directory):
    prior = {}
    repo = os.getenv("GITHUB_REPOSITORY", "")
    if re.fullmatch(r"[a-zA-Z0-9-]+/[a-zA-Z0-9._-]+", repo):
        owner, project = repo.split("/")
        try:
            prior = get(f"https://{owner}.github.io/{project}/directory.json").json()
        except (requests.RequestException, ValueError):
            pass
    try:
        data = generate(directory, prior)
    except (requests.RequestException, OSError, ValueError) as exc:
        print(f"IP 归属库读取失败: {exc}")
        data = prior or {"entries": [], "sources": {}, "generated_at": None}
        data["warning"] = "归属库暂不可用，未完成本次更新"
        data["entries"] = [r for r in data["entries"] if not r.get("profile", "").startswith("ovpn/")]
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "directory.json").write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    (directory / "world.html").write_bytes((Path(__file__).parent / "web/world.html").read_bytes())
    print(f"全球目录: {len(data['entries'])} 条线路；{data['sources']}")


if __name__ == "__main__":
    publish(Path(os.environ.get("PUBLIC_DIR", "public")))


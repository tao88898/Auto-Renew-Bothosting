#!/usr/bin/env python3
"""用节点链接起本地 sing-box 代理，供续期脚本走节点出口登录。

支持 hysteria2/hy2、vless、vmess、trojan、tuic、anytls、socks5 链接。
验证出口国家（默认芬兰 FI，可用环境变量 EXPECT_COUNTRY 改，设为空关闭校验），
日志里出口 IP 打码。失败时写 IS_PROXY=false 并发出醒目警告，续期退回直连；
设 PROXY_REQUIRED=true 时代理失败直接让本步骤失败、不再直连。
"""
import base64
import binascii
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

SING_BOX_URL = (
    "https://github.com/SagerNet/sing-box/releases/download/"
    "v1.12.12/sing-box-1.12.12-linux-amd64.tar.gz"
)
PROXY_URL = "http://127.0.0.1:1080"


def set_env(key, value):
    env_file = os.environ.get("GITHUB_ENV")
    if env_file:
        with open(env_file, "a", encoding="utf-8") as f:
            f.write(f"{key}={value}\n")


def fail(msg, status="direct-fallback"):
    # 醒目警告：Actions 页面会出现黄色 annotation，不再静默降级
    print(f"::warning title=节点代理未生效::{msg}，本次续期将退回直连")
    print(f"[WARN] {msg}，退回直连")
    set_env("IS_PROXY", "false")
    set_env("PROXY_STATUS", status)
    if os.environ.get("PROXY_REQUIRED", "").lower() == "true":
        print("[ERROR] PROXY_REQUIRED=true，代理失败，终止")
        return 1
    return 0


def q1(q, *names, default=""):
    for n in names:
        v = (q.get(n) or [""])[0]
        if v:
            return v
    return default


def truthy(v):
    return str(v).lower() in ("1", "true", "yes")


def tls_cfg(q, host, default_alpn=None):
    sni = q1(q, "sni", "peer", "host")
    if not sni:
        # 没带 sni 时用域名本身；host 是 IP 且没开 insecure 时证书大概率过不了，
        # 不再瞎填 www.bing.com 掩盖问题
        sni = host if not _is_ip(host) else ""
    tls = {"enabled": True, "insecure": truthy(q1(q, "insecure", "allowInsecure", "allow_insecure"))}
    if sni:
        tls["server_name"] = sni
    alpn = q1(q, "alpn")
    if alpn:
        tls["alpn"] = [a for a in alpn.split(",") if a]
    elif default_alpn:
        tls["alpn"] = default_alpn
    fp = q1(q, "fp", "fingerprint")
    if fp and fp != "none":
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    pin = q1(q, "pinSHA256", "pinsha256", "pcs")
    if pin:
        tls["certificate_public_key_sha256"] = [_pin_to_b64(pin)]
    return tls


def _is_ip(host):
    parts = (host or "").split(".")
    return len(parts) == 4 and all(p.isdigit() for p in parts) or ":" in (host or "")


def _pin_to_b64(pin):
    pin = pin.strip()
    # 链接里常见十六进制（可带冒号）或 base64 两种写法，sing-box 要 base64
    hexed = pin.replace(":", "")
    try:
        raw = bytes.fromhex(hexed)
        if len(raw) == 32:
            return base64.b64encode(raw).decode()
    except (ValueError, binascii.Error):
        pass
    return pin


def transport_cfg(q):
    net = q1(q, "type", "net", default="tcp").lower()
    if net in ("tcp", "raw", "none", ""):
        return None
    if net == "ws":
        t = {"type": "ws", "path": q1(q, "path", default="/")}
        host = q1(q, "host")
        if host:
            t["headers"] = {"Host": host}
        return t
    if net == "grpc":
        return {"type": "grpc", "service_name": q1(q, "serviceName", "path")}
    if net in ("httpupgrade", "http-upgrade"):
        t = {"type": "httpupgrade", "path": q1(q, "path", default="/")}
        host = q1(q, "host")
        if host:
            t["host"] = host
        return t
    raise ValueError(f"sing-box 不支持的传输类型 {net}（如 xhttp 请换节点或传输）")


def build_hysteria2(u, q):
    # 密码可能是 userinfo 整体，也可能是 user:pass 形式
    password = urllib.parse.unquote(u.password or u.username or "")
    if not (u.hostname and u.port and password):
        raise ValueError("hysteria2 链接解析不完整")
    out = {
        "type": "hysteria2", "tag": "node",
        "server": u.hostname, "server_port": u.port,
        "password": password,
        "tls": tls_cfg(q, u.hostname, default_alpn=["h3"]),
    }
    mport = q1(q, "mport", "ports")
    if mport:
        # 端口跳跃：如 20000-30000 或 8443,20000-30000
        out["server_ports"] = [p.strip() for p in mport.split(",") if p.strip()]
        out.pop("server_port", None)
    up, down = q1(q, "up", "upmbps"), q1(q, "down", "downmbps")
    if up.isdigit():
        out["up_mbps"] = int(up)
    if down.isdigit():
        out["down_mbps"] = int(down)
    obfs_pw = q1(q, "obfs-password", "obfs_password")
    if obfs_pw:
        out["obfs"] = {"type": q1(q, "obfs", default="salamander"), "password": obfs_pw}
    return out


def build_vless(u, q):
    uuid = urllib.parse.unquote(u.username or "")
    if not (u.hostname and u.port and uuid):
        raise ValueError("vless 链接解析不完整")
    out = {
        "type": "vless", "tag": "node",
        "server": u.hostname, "server_port": u.port, "uuid": uuid,
    }
    flow = q1(q, "flow")
    if flow:
        out["flow"] = flow
    security = q1(q, "security", default="none").lower()
    if security == "tls":
        out["tls"] = tls_cfg(q, u.hostname)
    elif security == "reality":
        tls = tls_cfg(q, u.hostname)
        tls["reality"] = {
            "enabled": True,
            "public_key": q1(q, "pbk"),
            "short_id": q1(q, "sid"),
        }
        out["tls"] = tls
    t = transport_cfg(q)
    if t:
        out["transport"] = t
    return out


def build_vmess(link):
    raw = link.split("://", 1)[1].strip()
    raw += "=" * (-len(raw) % 4)
    try:
        data = json.loads(base64.b64decode(raw).decode("utf-8"))
    except Exception:
        raise ValueError("vmess 链接不是标准 base64 JSON 格式")
    if not (data.get("add") and data.get("port") and data.get("id")):
        raise ValueError("vmess 链接解析不完整")
    out = {
        "type": "vmess", "tag": "node",
        "server": data["add"], "server_port": int(data["port"]),
        "uuid": data["id"], "security": data.get("scy") or "auto",
        "alter_id": int(data.get("aid") or 0),
    }
    if str(data.get("tls", "")).lower() == "tls":
        q = {"sni": [data.get("sni") or data.get("host") or ""]}
        out["tls"] = tls_cfg(q, data["add"])
    net = str(data.get("net") or "tcp").lower()
    if net == "ws":
        t = {"type": "ws", "path": data.get("path") or "/"}
        if data.get("host"):
            t["headers"] = {"Host": data["host"]}
        out["transport"] = t
    elif net == "grpc":
        out["transport"] = {"type": "grpc", "service_name": data.get("path") or ""}
    elif net not in ("tcp", "raw", ""):
        raise ValueError(f"sing-box 不支持的 vmess 传输类型 {net}")
    return out


def build_trojan(u, q):
    password = urllib.parse.unquote(u.password or u.username or "")
    if not (u.hostname and u.port and password):
        raise ValueError("trojan 链接解析不完整")
    out = {
        "type": "trojan", "tag": "node",
        "server": u.hostname, "server_port": u.port, "password": password,
        "tls": tls_cfg(q, u.hostname),
    }
    t = transport_cfg(q)
    if t:
        out["transport"] = t
    return out


def build_tuic(u, q):
    uuid = urllib.parse.unquote(u.username or "")
    password = urllib.parse.unquote(u.password or "")
    if not (u.hostname and u.port and uuid):
        raise ValueError("tuic 链接解析不完整")
    out = {
        "type": "tuic", "tag": "node",
        "server": u.hostname, "server_port": u.port,
        "uuid": uuid, "password": password,
        "tls": tls_cfg(q, u.hostname, default_alpn=["h3"]),
    }
    cc = q1(q, "congestion_control", "congestion-control")
    if cc:
        out["congestion_control"] = cc
    urm = q1(q, "udp_relay_mode", "udp-relay-mode")
    if urm:
        out["udp_relay_mode"] = urm
    return out


def build_anytls(u, q):
    password = urllib.parse.unquote(u.password or u.username or "")
    if not (u.hostname and u.port and password):
        raise ValueError("anytls 链接解析不完整")
    return {
        "type": "anytls", "tag": "node",
        "server": u.hostname, "server_port": u.port, "password": password,
        "tls": tls_cfg(q, u.hostname),
    }


def build_socks(u, q):
    if not (u.hostname and u.port):
        raise ValueError("socks5 链接解析不完整")
    out = {
        "type": "socks", "tag": "node", "version": "5",
        "server": u.hostname, "server_port": u.port,
    }
    if u.username:
        out["username"] = urllib.parse.unquote(u.username)
    if u.password:
        out["password"] = urllib.parse.unquote(u.password)
    return out


def build_outbound(link):
    u = urllib.parse.urlparse(link)
    scheme = u.scheme.lower()
    q = urllib.parse.parse_qs(u.query)
    if scheme in ("hysteria2", "hy2"):
        return build_hysteria2(u, q)
    if scheme == "vless":
        return build_vless(u, q)
    if scheme == "vmess":
        return build_vmess(link)
    if scheme == "trojan":
        return build_trojan(u, q)
    if scheme == "tuic":
        return build_tuic(u, q)
    if scheme == "anytls":
        return build_anytls(u, q)
    if scheme in ("socks5", "socks"):
        return build_socks(u, q)
    raise ValueError(
        f"不支持的协议 {scheme}（支持 hysteria2/vless/vmess/trojan/tuic/anytls/socks5）"
    )


def mask_ip(ip):
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.*.*"
    return ip[:6] + "***" if ip else "?"


def check_exit(opener):
    """经代理查出口 IP 和国家，两个数据源互相兜底。返回 (ip, country_code)。"""
    try:
        req = urllib.request.Request(
            "https://ipapi.co/json/", headers={"User-Agent": "Mozilla/5.0"})
        data = json.loads(opener.open(req, timeout=15).read().decode())
        return data.get("ip", ""), (data.get("country_code") or "").upper()
    except Exception:
        pass
    req = urllib.request.Request(
        "http://ip-api.com/json/?fields=query,countryCode",
        headers={"User-Agent": "Mozilla/5.0"})
    data = json.loads(opener.open(req, timeout=15).read().decode())
    return data.get("query", ""), (data.get("countryCode") or "").upper()


def main():
    link = os.environ.get("NODE_LINK", "").strip()
    if not link:
        return fail("NODE_LINK 为空")
    try:
        outbound = build_outbound(link)
    except ValueError as e:
        return fail(str(e), status="bad-link")

    cfg = {
        "log": {"level": "warn"},
        "inbounds": [
            {"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 1080}
        ],
        "outbounds": [outbound],
        "route": {"final": "node"},
    }

    try:
        subprocess.run(
            ["bash", "-c",
             f"curl -sL --fail --connect-timeout 15 --max-time 120 "
             f"--retry 3 --retry-delay 3 -o sing-box.tar.gz {SING_BOX_URL} "
             "&& tar xzf sing-box.tar.gz --strip-components=1 --no-same-owner "
             "&& chmod +x sing-box"],
            check=True, timeout=300,
        )
    except Exception as e:
        return fail(f"sing-box 下载失败 {type(e).__name__}")

    # 配置含节点密码，放临时目录并锁权限，不留在仓库目录里
    fd, cfg_path = tempfile.mkstemp(prefix="sing-box-", suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    os.chmod(cfg_path, 0o600)

    log = open("sing-box.log", "ab")
    proc = subprocess.Popen(["./sing-box", "run", "-c", cfg_path],
                            stdout=log, stderr=log, start_new_session=True)

    expect = os.environ.get("EXPECT_COUNTRY", "FI").strip().upper()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": PROXY_URL, "https": PROXY_URL})
    )
    last_err = ""
    for attempt in range(1, 4):
        time.sleep(3)
        if proc.poll() is not None:
            return fail(f"sing-box 启动后退出（exit {proc.returncode}），看 sing-box.log")
        try:
            ip, country = check_exit(opener)
            if not ip:
                raise ValueError("出口查询无结果")
        except Exception as e:
            last_err = type(e).__name__
            print(f"[WARN] 尝试 {attempt}/3 代理未通: {last_err}")
            continue
        if expect and country != expect:
            proc.terminate()
            return fail(
                f"出口国家是 {country or '未知'}，不是预期的 {expect}，"
                f"出口 {mask_ip(ip)}，节点可能填错",
                status="wrong-country",
            )
        print(f"[OK] 节点代理已通，出口 {mask_ip(ip)}（{country or '国家未知'}）")
        set_env("IS_PROXY", "true")
        set_env("PROXY_SERVER", PROXY_URL)
        set_env("PROXY_STATUS", "ok")
        set_env("PROXY_EXIT_COUNTRY", country)
        return 0
    proc.terminate()
    return fail(f"节点代理连接失败（{last_err}）")


if __name__ == "__main__":
    sys.exit(main())

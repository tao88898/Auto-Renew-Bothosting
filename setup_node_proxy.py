#!/usr/bin/env python3
"""用节点链接起本地 sing-box 代理，供续期脚本走节点出口登录。
只支持 hysteria2:// 链接；失败时写 IS_PROXY=false，脚本退回直连原档。"""
import json
import os
import subprocess
import sys
import time
import urllib.parse
import urllib.request

SING_BOX_URL = (
    "https://github.com/SagerNet/sing-box/releases/download/"
    "v1.12.12/sing-box-1.12.12-linux-amd64.tar.gz"
)


def set_env(key, value):
    env_file = os.environ.get("GITHUB_ENV")
    if env_file:
        with open(env_file, "a", encoding="utf-8") as f:
            f.write(f"{key}={value}\n")


def fail(msg):
    print(f"[WARN] {msg}，退回直连")
    set_env("IS_PROXY", "false")
    return 0


def main():
    link = os.environ.get("NODE_LINK", "").strip()
    if not link:
        return fail("NODE_LINK 为空")
    u = urllib.parse.urlparse(link)
    if u.scheme != "hysteria2":
        return fail(f"暂不支持的协议 {u.scheme}")
    q = urllib.parse.parse_qs(u.query)
    password = urllib.parse.unquote(u.username or "")
    if not (u.hostname and u.port and password):
        return fail("节点链接解析不完整")

    cfg = {
        "log": {"level": "warn"},
        "inbounds": [
            {"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 1080}
        ],
        "outbounds": [
            {
                "type": "hysteria2",
                "tag": "node",
                "server": u.hostname,
                "server_port": u.port,
                "password": password,
                "tls": {
                    "enabled": True,
                    "server_name": (q.get("sni") or ["www.bing.com"])[0],
                    "insecure": (q.get("insecure") or ["0"])[0] in ("1", "true"),
                    "alpn": [(q.get("alpn") or ["h3"])[0]],
                },
            }
        ],
        "route": {"final": "node"},
    }
    # obfs 混淆（链接带 obfs-password 时才加）
    obfs_pw = (q.get("obfs-password") or [""])[0]
    if obfs_pw:
        cfg["outbounds"][0]["obfs"] = {"type": "salamander", "password": obfs_pw}

    try:
        subprocess.run(
            ["bash", "-c",
             f"curl -sL --max-time 120 -o sing-box.tar.gz {SING_BOX_URL} "
             "&& tar xzf sing-box.tar.gz --strip-components=1 --no-same-owner "
             "&& chmod +x sing-box"],
            check=True, timeout=180,
        )
    except Exception as e:
        return fail(f"sing-box 下载失败 {type(e).__name__}")

    with open("sing-box-config.json", "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    os.chmod("sing-box-config.json", 0o600)

    log = open("sing-box.log", "ab")
    subprocess.Popen(["./sing-box", "run", "-c", "sing-box-config.json"],
                     stdout=log, stderr=log, start_new_session=True)

    # 等代理真正通了再宣布成功：经代理查出口 IP，最多试 3 轮
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler(
            {"http": "http://127.0.0.1:1080", "https": "http://127.0.0.1:1080"})
    )
    for attempt in range(1, 4):
        time.sleep(3)
        try:
            ip = opener.open("https://api.ipify.org", timeout=15).read().decode().strip()
            print(f"[OK] 节点代理已通，出口 IP: {ip}")
            set_env("IS_PROXY", "true")
            set_env("PROXY_SERVER", "http://127.0.0.1:1080")
            return 0
        except Exception as e:
            print(f"[WARN] 尝试 {attempt}/3 代理未通: {type(e).__name__}")
    return fail("节点代理连接失败")


if __name__ == "__main__":
    sys.exit(main())

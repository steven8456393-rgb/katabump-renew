#!/bin/bash
# setup_proxy.sh - sing-box 代理配置脚本
# 支持协议: VLESS / VMess / Trojan / Shadowsocks / Hysteria2 / TUIC / AnyTLS
# 用法: NODE_LINK='vless://...' bash setup_proxy.sh
set -e

if [ -z "$NODE_LINK" ]; then
  echo "⚠️ 未配置 NODE_LINK，跳过代理设置，将直连运行"
  echo "IS_PROXY=false" >> $GITHUB_ENV
  exit 0
fi

echo "🔧 正在配置 sing-box 代理..."

# 下载 sing-box
SINGBOX_VERSION="1.11.15"
wget -q "https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/sing-box-${SINGBOX_VERSION}-linux-amd64.tar.gz" -O /tmp/sing-box.tar.gz
tar -xzf /tmp/sing-box.tar.gz -C /tmp
sudo mv /tmp/sing-box-${SINGBOX_VERSION}-linux-amd64/sing-box /usr/local/bin/
chmod +x /usr/local/bin/sing-box

# 用 Python 解析节点链接并生成配置
python3 << 'PYEOF'
import os, json, base64, urllib.parse, sys

link = os.environ.get('NODE_LINK', '').strip()
if not link:
    sys.exit(0)

def b64decode(s):
    s = s.strip()
    pad = len(s) % 4
    if pad:
        s += '=' * (4 - pad)
    return base64.urlsafe_b64decode(s).decode('utf-8', errors='ignore')

outbound = None

try:
    if link.startswith('vless://'):
        u = urllib.parse.urlparse(link)
        q = dict(urllib.parse.parse_qsl(u.query))
        outbound = {
            "type": "vless",
            "tag": "proxy",
            "server": u.hostname,
            "server_port": u.port,
            "uuid": u.username,
        }
        if q.get('flow'):
            outbound["flow"] = q['flow']
        security = q.get('security', '')
        if security in ('tls', 'reality'):
            tls = {"enabled": True, "server_name": q.get('sni', u.hostname)}
            if q.get('fp'):
                tls["utls"] = {"enabled": True, "fingerprint": q['fp']}
            if security == 'reality':
                tls["reality"] = {"enabled": True, "public_key": q.get('pbk', ''), "short_id": q.get('sid', '')}
            outbound["tls"] = tls
        net = q.get('type', 'tcp')
        if net == 'ws':
            outbound["transport"] = {"type": "ws", "path": q.get('path', '/'), "headers": {"Host": q.get('host', q.get('sni', u.hostname))}}
        elif net == 'grpc':
            outbound["transport"] = {"type": "grpc", "service_name": q.get('serviceName', '')}

    elif link.startswith('vmess://'):
        data = json.loads(b64decode(link[8:]))
        outbound = {
            "type": "vmess",
            "tag": "proxy",
            "server": data.get('add'),
            "server_port": int(data.get('port')),
            "uuid": data.get('id'),
            "security": data.get('scy', 'auto'),
            "alter_id": int(data.get('aid', 0)),
        }
        if data.get('tls') == 'tls':
            outbound["tls"] = {"enabled": True, "server_name": data.get('sni') or data.get('host') or data.get('add')}
        net = data.get('net', 'tcp')
        if net == 'ws':
            outbound["transport"] = {"type": "ws", "path": data.get('path', '/'), "headers": {"Host": data.get('host', '')}}
        elif net == 'grpc':
            outbound["transport"] = {"type": "grpc", "service_name": data.get('path', '')}

    elif link.startswith('trojan://'):
        u = urllib.parse.urlparse(link)
        q = dict(urllib.parse.parse_qsl(u.query))
        outbound = {
            "type": "trojan",
            "tag": "proxy",
            "server": u.hostname,
            "server_port": u.port,
            "password": urllib.parse.unquote(u.username),
            "tls": {"enabled": True, "server_name": q.get('sni', u.hostname)},
        }
        net = q.get('type', 'tcp')
        if net == 'ws':
            outbound["transport"] = {"type": "ws", "path": q.get('path', '/'), "headers": {"Host": q.get('host', q.get('sni', u.hostname))}}
        elif net == 'grpc':
            outbound["transport"] = {"type": "grpc", "service_name": q.get('serviceName', '')}

    elif link.startswith('ss://'):
        body = link[5:].split('#')[0]
        if '@' in body:
            userinfo, hostport = body.rsplit('@', 1)
            try:
                decoded = b64decode(userinfo)
                method, password = decoded.split(':', 1)
            except Exception:
                method, password = urllib.parse.unquote(userinfo).split(':', 1)
            host, port = hostport.rsplit(':', 1)
        else:
            decoded = b64decode(body)
            cred, hostport = decoded.rsplit('@', 1)
            method, password = cred.split(':', 1)
            host, port = hostport.rsplit(':', 1)
        outbound = {
            "type": "shadowsocks",
            "tag": "proxy",
            "server": host,
            "server_port": int(port),
            "method": method,
            "password": password,
        }

    elif link.startswith('hysteria2://') or link.startswith('hy2://'):
        u = urllib.parse.urlparse(link)
        q = dict(urllib.parse.parse_qsl(u.query))
        outbound = {
            "type": "hysteria2",
            "tag": "proxy",
            "server": u.hostname,
            "server_port": u.port,
            "password": urllib.parse.unquote(u.username),
            "tls": {"enabled": True, "server_name": q.get('sni', u.hostname), "insecure": q.get('insecure') == '1'},
        }
        if q.get('obfs'):
            outbound["obfs"] = {"type": q['obfs'], "password": q.get('obfs-password', '')}

    elif link.startswith('tuic://'):
        u = urllib.parse.urlparse(link)
        q = dict(urllib.parse.parse_qsl(u.query))
        outbound = {
            "type": "tuic",
            "tag": "proxy",
            "server": u.hostname,
            "server_port": u.port,
            "uuid": u.username,
            "password": urllib.parse.unquote(u.password or ''),
            "congestion_control": q.get('congestion_control', 'bbr'),
            "tls": {"enabled": True, "server_name": q.get('sni', u.hostname), "alpn": [q.get('alpn', 'h3')]},
        }

    elif link.startswith('anytls://'):
        u = urllib.parse.urlparse(link)
        q = dict(urllib.parse.parse_qsl(u.query))
        outbound = {
            "type": "anytls",
            "tag": "proxy",
            "server": u.hostname,
            "server_port": u.port,
            "password": urllib.parse.unquote(u.username),
            "tls": {"enabled": True, "server_name": q.get('sni', u.hostname), "insecure": q.get('insecure') == '1'},
        }

    else:
        print(f"❌ 不支持的协议: {link.split('://')[0]}")
        sys.exit(1)

except Exception as e:
    print(f"❌ 节点解析失败: {e}")
    sys.exit(1)

config = {
    "log": {"level": "info", "timestamp": True},
    "dns": {
        "servers": [{"type": "udp", "tag": "dns-remote", "server": "8.8.8.8", "detour": "proxy"}],
        "final": "dns-remote",
        "strategy": "ipv4_only"
    },
    "inbounds": [
        {"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 1080},
        {"type": "http", "tag": "http-in", "listen": "127.0.0.1", "listen_port": 1081}
    ],
    "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
    "route": {"final": "proxy", "auto_detect_interface": True}
}

with open('/tmp/sing-box.json', 'w') as f:
    json.dump(config, f, indent=2)
print(f"✅ 节点解析成功: {outbound['type']} {outbound['server']}:{outbound['server_port']}")
PYEOF

# 启动 sing-box
nohup sing-box run -c /tmp/sing-box.json > /tmp/sing-box.log 2>&1 &

# 等待代理就绪并测试
echo "⏳ 等待代理启动..."
for i in $(seq 1 15); do
  sleep 2
  if curl -s --max-time 10 --socks5-hostname 127.0.0.1:1080 https://api.ipify.org > /tmp/proxy_ip.txt 2>/dev/null; then
    echo "✅ 代理连接成功! 出口 IP: $(cat /tmp/proxy_ip.txt)"
    echo "IS_PROXY=true" >> $GITHUB_ENV
    echo "PROXY_SERVER=socks5://127.0.0.1:1080" >> $GITHUB_ENV
    exit 0
  fi
  echo "  第 $i 次尝试..."
done

echo "❌ 代理连接失败，sing-box 日志:"
cat /tmp/sing-box.log
echo "IS_PROXY=false" >> $GITHUB_ENV
exit 1

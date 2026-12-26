# -*- coding: utf-8 -*-
"""
离线自检：覆盖配置装载、命名网段派生、地址池、数据库、流量批量落库、
隧道端口 1:1 转发（含握手 / 保活 / 双向数据 / 连接关闭 / 超长帧清洗）、
反滥用（连接速率 / 并发上限 / 熔断）、注册限流、邀请码原子消费、
统一配额限速、运行时健康快照、用户彻底删除、配置持久化，
以及控制面与管理接口的防爆破封禁。

特点：不依赖 root、不触碰真实内核与网络设备，仅使用回环地址，
可直接在部署前或 CI 中运行。

用法：python3 test_smoke.py
"""
import asyncio
import os
import ssl
import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import core, net, edge, web

BASE = Path(__file__).resolve().parent
tmp = Path(tempfile.mkdtemp())
db_path = str(tmp / "t.db")
keys = tmp / "keys"

# ---- 基础初始化 ----
# 优先用示例配置（仓库自带、可复现）；本地无示例时退回 config.yaml
cfg_file = BASE / "config.example.yaml"
if not cfg_file.exists():
    cfg_file = BASE / "config.yaml"
cfg = core.load_config(str(cfg_file))
cfg["_path"] = str(tmp / "config.yaml")
cfg["db"]["path"] = db_path
cfg["db"]["keys_dir"] = str(keys)
cfg["network"]["prefix"] = "2600:1:2:3::/48"
cfg["network"]["ranges"] = {}
cfg["network"]["tunnel_range"] = ""
cfg["server"]["register_enabled"] = True
cfg["server"]["host"] = "127.0.0.1"
cfg["tunnel"]["enabled"] = True
cfg["tunnel"]["port"] = 39481
cfg["tunnel"]["listen"] = "127.0.0.1"   # 测试环境绑定回环
cfg["tunnel"]["bind"] = "127.0.0.1"
# 测试用自签名证书（CN=localhost，SAN DNS:localhost,IP:127.0.0.1；仅测试使用）
_TEST_CERT = """-----BEGIN CERTIFICATE-----
MIIDJTCCAg2gAwIBAgIUSfK0Aitne0vLZTeoNvEmZVCWBmowDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIyNTIzMTg0OFoXDTM2MTIy
MjIzMTg0OFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAzwjhA+IRRuF7+dOyBvlUOzjFOw9cOaHRS/Zb0zar3G5E
GuQQqTnpBLwRuLpHpry0joPxePluxV7KY59q24bmk6ip3R7S9eruFW62HAnPQ/lD
hiJCAfztV+v/+IKpHedDbSzVTYP9VrWyTUgPJ/+Gy+WgONaaM17om5VNhbvhCUwC
Jqdhlmfl7JQ+nbOyFwcq9yDucU35S31ujG8VQ75t4ttLKc3cCW0MfYrLY3H3GTKu
XLcVBL/fk0ZCr5wqTZNXw/xUvbimsdur7VUJ8FR4UFHE338khYYoDYg4oOsj9nv3
Wvyuc2VxFWRoPHRAflFboM4I7VPQTdAASBGs/MQtlQIDAQABo28wbTAdBgNVHQ4E
FgQUXhiMhsb71vw2ni/0/oXA9lgLyPIwHwYDVR0jBBgwFoAUXhiMhsb71vw2ni/0
/oXA9lgLyPIwDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SH
BH8AAAEwDQYJKoZIhvcNAQELBQADggEBAASf6dqcnkHn/G1t5YRroIy7yFw3iCMe
dqitQdAIw4a6149NgxTzs9P6PtYBa3WI9IBySXM0GQNVWPFrmH8tbpj9hbvannbp
O98AqXpfkUf29pK5mOgkrhvR55kn4JRs3cS9Shw7hags2lNXiJvNBMgxo8XsAjJO
//sS5v3CL9zaYanMqhqeKGA4YWKVRN8PtX87vzR+/92UYKw+8H5EigYRB8go1AJz
2YzbFZfCPO8OQnzi5WcO2WYLOlIEf46BtfHsv1Yv96f1+azLHh/artaJEDwySsBC
2dlX9t02W1FzM0eYH+XScBuhtdg7NxqHgjiK6LClD5ppObWMYjFNOaA=
-----END CERTIFICATE-----
"""
_TEST_KEY = """-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDPCOED4hFG4Xv5
07IG+VQ7OMU7D1w5odFL9lvTNqvcbkQa5BCpOekEvBG4ukemvLSOg/F4+W7FXspj
n2rbhuaTqKndHtL16u4VbrYcCc9D+UOGIkIB/O1X6//4gqkd50NtLNVNg/1WtbJN
SA8n/4bL5aA41pozXuiblU2Fu+EJTAImp2GWZ+XslD6ds7IXByr3IO5xTflLfW6M
bxVDvm3i20spzdwJbQx9istjcfcZMq5ctxUEv9+TRkKvnCpNk1fD/FS9uKax26vt
VQnwVHhQUcTffySFhigNiDig6yP2e/da/K5zZXEVZGg8dEB+UVugzgjtU9BN0ABI
Eaz8xC2VAgMBAAECggEAEHhhW5YOz80SYs6PjsnOWfkV37FEzKTt6erLD/jSdUfP
DTXwNAuSWQ5pI9arP+gqk7KKxu1OUvn2hIm4eNxjgthbzbvXsTlOVXrS6/9vyLWP
b0qnEPzBGPSCZDpoyniNFFCzwLtBBTaRMmAK10tsZX4lX+rapj7k/F5FUN/1yBpq
Dyia6FzVIvGJDkbFFjr6vrNKbMV1m1cHGgmSyrYMTIxU78YuR3j7yhSCd5oO6y1s
FoE0KghZmXkIGszJxS+s/ygjVo5X6EFkb6tsnVI2qsBbnwDL8NKjAbAFwhP1KzRp
iSnsTNYziSYIesUlm+cvp39M7EO8ahoh9a0ATmJt4QKBgQD+oZiVsHtAhXaWE73J
a9mffQyl8yFqrafRNuaSCDHk5IhUpJHV/mlyfA7OKStLJTt9Q7oV9x/j6zijcHzV
W00WbMCk8YJhK3iHNy6TQtB6vv8pPsnDAgPj0oIIdp5/ADtlK71CC17DuHY08qpl
eDtqm9+Tg9cSfL21vBYhMD8BmQKBgQDQJcjB/18xOQaD3oGFG1Ku7XueqdCWXjug
U3ynno/wY4ZETwlp2eIRkLtrB6zszgalUzE1Kwcp73LoK7+z6Q3ccee2/3k1C+WB
2rzltZOjXplxg3TEC/u4RlUfL/4mvwRaMlnyxt2xE9sFE6n8fgjvVSZIdMwjaoUr
eY4VNzcBXQKBgQCz4r+kCICaTW9AiQPL91hP9wzndAMIlVP4Vpu/UPDGrrita3Hn
xwsBqSjgdm8ycEQ9s4oUGHi8EKH7vO1D4XNtQzk5jbC5KvfENrS9rjcQcDxdDBGH
pbXPzhi1F+/S8vwC9kqHDPdOt9MyhrjgZHc9Uo85bKuVUPDJIe5UVfw9CQKBgFCP
Xy0efqRZctkVBEIVOiI0DhVxmiaooCFETsm9R+59Rpknkfgi+SldP/yDwv0AHHhe
Q3xVg/dKEsojLJYgTFoWx9z+8dWDHjftBhFN/q9LTM4vV8EM9kbzCb0BYTdz1OZn
+IJLT8Bac/l6C9+KlEC1TxTaB6xpbNNPv5scfLCNAoGBAODHgF+XOHHZHeizDImC
a/8z+vtgsqmYULMzThwE1py28hU5wG96CFjPnDSDe0aJj1s7B+mD+NKRVcqzQd0t
2IhmGclLuLivLrkJflwinabnVIqzkEPc4O3gcxegc+GPN9yRTtiFoAoKFNu7Zc5z
ETmqcAthavrZdZSAtjq4fpgR
-----END PRIVATE KEY-----
"""
_tls_dir = tmp / "tunnel-tls"
_tls_dir.mkdir(parents=True, exist_ok=True)
(_tls_dir / "cert.pem").write_text(_TEST_CERT, encoding="utf-8")
(_tls_dir / "key.pem").write_text(_TEST_KEY, encoding="utf-8")
cfg["tunnel"]["tls_required"] = True
cfg["tunnel"]["sni"] = "localhost"
cfg["tunnel"]["cert"] = str(_tls_dir / "cert.pem")
cfg["tunnel"]["key"] = str(_tls_dir / "key.pem")
cfg["tunnel"]["tls_dir"] = str(_tls_dir)
core.normalize(cfg)

core.init(db_path)
core.setup_mutex(cfg)
core.setup_pools(cfg)
net.setup(cfg)
edge.setup(cfg)
edge.setup_guard(cfg)

print("== 1. 命名网段派生 ==")
ranges = cfg["network"]["ranges"]
assert "" in ranges and "tunnel" in ranges
assert ranges["tunnel"].endswith("/56")
print("  主段   =", ranges[""])
print("  隧道段 =", ranges["tunnel"])

print("== 2. 地址池与静态地址 ==")
import ipaddress
a1 = core.addr_for("tunnel", 1)
assert a1 == core.addr_for("tunnel", 1), "静态地址必须可复现"
assert ipaddress.IPv6Address(a1) in ipaddress.IPv6Network(ranges["tunnel"])
print("  隧道静态地址 =", a1)

cfg["network"]["ranges"]["game"] = "2600:1:2:3:8000::/60"
core.setup_pools(cfg)
g1 = core.addr_for("game", 1)
assert ipaddress.IPv6Address(g1) in ipaddress.IPv6Network(
    "2600:1:2:3:8000::/60", strict=False)
assert core.range_of(g1) == "game"
print("  业务分段地址 =", g1, "归属 =", core.range_of(g1))

print("== 3. 数据库与用户 ==")
uid = 1
core.add_user(uid, "alice", core.internal_ip(1), a1, 1, "pub1", "priv1",
              "uuid1", 0, 0, "tunnel")
assert core.get_user(uid)["range_name"] == "tunnel"
core.add_tunnel_user(uid, "tok-alice", 0, 0)
row = core.get_tunnel_user_by_token("tok-alice")
assert row, row
print("  用户 =", row["user_name"], "  静态地址 =", row["egress_ip"])

# 回归：历史库自增序列可能存在空洞（曾删除过用户），用户 id 必须由调用方显式指定，
# 否则内核地址与库记录会因预测 id 与实际自增 id 不一致而对不上。
core.raw_conn().execute("UPDATE sqlite_sequence SET seq=9 WHERE name='users'")
core.raw_conn().commit()
uid2 = core.next_user_id()
core.add_user(uid2, "bob", core.internal_ip(uid2), core.addr_for("", uid2), 2,
              "pub2", "priv2", "uuid2")
assert (core.get_user(uid2) or {}).get("name") == "bob", "显式 id 写入失效"
core.delete_user(uid2)
print("  显式 id 写入 OK（自增序列空洞场景）")

print("== 4. 高频流量计数缓冲 ==")
for _ in range(1000):
    core.buffer_traffic(uid, 100, 200)
core.buffer_tunnel_bytes(uid, 5000)
core.flush_traffic()
user = core.get_user(uid)
assert user["used_up"] == 100000 and user["used_down"] == 200000
assert core.get_tunnel_user(uid)["used_bytes"] == 5000
print("  批量落库 OK：up =", user["used_up"], "down =", user["used_down"])

print("== 5. 隧道端到端转发（端口 1:1） ==")


async def echo(reader, writer):
    try:
        while True:
            data = await reader.read(4096)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        writer.close()


async def tunnel_flow():
    # 用户内网服务（模拟用户主机，使用独立回环地址）
    echo_srv = await asyncio.start_server(echo, "127.0.0.2", 38080)
    await edge.tunnel_start()

    # 0) 默认强制 TLS：明文 HELLO 必须被拒绝（不接受认证也不回 OK）
    raw_r, raw_w = await asyncio.open_connection("127.0.0.1", 39481)
    raw_w.write(b"HELLO tok-alice\n")
    await raw_w.drain()
    try:
        raw_reply = await asyncio.wait_for(raw_r.read(64), 3)
    except Exception:
        raw_reply = b""
    raw_w.close()
    assert not raw_reply.startswith(b"OK"), f"默认应拒绝明文控制连接: {raw_reply!r}"
    print("  默认强制 TLS 生效：明文握手被拒绝")

    # 1) 控制连接握手（TLS 校验服务端证书）
    tls_ctx = ssl.create_default_context(cafile=str(_tls_dir / "cert.pem"))
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", 39481, ssl=tls_ctx, server_hostname="localhost")
    writer.write(b"HELLO tok-alice\n")
    await writer.drain()
    hello = (await reader.readline()).decode().strip()
    assert hello.startswith("OK "), hello
    print("  握手成功，静态地址:", hello[3:])

    # 2) 声明端口映射：公网端口 == 用户本地端口
    writer.write(b"A 38080 127.0.0.2\n")
    await writer.drain()
    resp = (await reader.readline()).decode().strip()
    assert resp.startswith("OKP "), resp
    port = int(resp.split(" ")[1])
    assert port == 38080, port
    print("  端口映射声明成功：公网端口 = 本地端口 =", port, "（1:1）")

    # 2b) 端口策略：默认全开（1-65535，只看物理占用），保留清单是可选收紧项
    tun = edge.CFG["tunnel"]
    tun["deny_ports"] = [12222]
    writer.write(b"A 12222 127.0.0.2\n")
    await writer.drain()
    denied = (await reader.readline()).decode().strip()
    tun["deny_ports"] = []
    assert denied.startswith("ERRP 12222 ") and "保留端口" in denied, denied
    assert await edge.port_denied(45678) == "", "空闲高位端口不应被拒绝"
    print("  端口策略生效：保留清单拒绝，空闲端口可用（默认全开）")

    # 2c) 单用户映射数量上限
    tun["max_maps_per_user"] = 1
    writer.write(b"A 38081 127.0.0.2\n")
    await writer.drain()
    cap_resp = (await reader.readline()).decode().strip()
    tun["max_maps_per_user"] = 32
    assert cap_resp.startswith("ERRP 38081 ") and "上限" in cap_resp, cap_resp
    print("  单用户映射数量上限生效：超限声明被拒绝")

    # 3) 保活
    writer.write(b"PING\n")
    await writer.drain()
    assert (await reader.readline()).decode().strip() == "PONG"
    print("  保活 PING/PONG 正常")

    # 4) 公网客户端接入
    pc_r, pc_w = await asyncio.open_connection("127.0.0.1", port)
    pc_w.write(b"ping-through-tunnel")
    await pc_w.drain()

    # 5) 客户端收到 N 帧，连接用户本地服务
    first = await reader.readexactly(1)
    assert first == b"N", first
    cid, nlen = struct.unpack("!II", await reader.readexactly(8))
    payload = await reader.readexactly(nlen)
    lport = struct.unpack("!H", payload[:2])[0]
    lip = payload[2:].decode()
    assert lport == 38080 and lip == "127.0.0.2"
    print(f"  N 帧：cid={cid} → 用户主机 {lip}:{lport}")
    lr, lw = await asyncio.open_connection(lip, lport)

    # 6) 下行 D 帧 → 写入用户主机
    first = await reader.readexactly(1)
    assert first == b"D", first
    dcid, dlen = struct.unpack("!II", await reader.readexactly(8))
    ddata = await reader.readexactly(dlen)
    assert dcid == cid and ddata == b"ping-through-tunnel"
    lw.write(ddata)
    await lw.drain()
    print("  下行 D 帧已转发至用户主机")

    # 7) 用户主机回显 → 上行 U 帧
    echoed = await asyncio.wait_for(lr.read(64), 5)
    assert echoed == b"ping-through-tunnel", echoed
    writer.write(b"U" + struct.pack("!II", cid, len(echoed)) + echoed)
    await writer.drain()

    # 8) 公网侧收到回显
    back = await asyncio.wait_for(pc_r.read(64), 5)
    assert back == b"ping-through-tunnel", back
    print("  端到端回显成功（公网 → 用户主机 → 公网）")

    # 8b) 半帧拆分：同一条 U 帧跨两次读到达，必须靠缓冲偏移正确拼回
    writer.write(b"U" + struct.pack("!II", cid, len(echoed)) + echoed[:3])
    await writer.drain()
    await asyncio.sleep(0.1)
    writer.write(echoed[3:])
    await writer.drain()
    back2 = await asyncio.wait_for(pc_r.read(64), 5)
    assert back2 == echoed, back2
    print("  半帧跨读边界正确重组")

    # 9) 公网关闭 → X 帧
    pc_w.close()
    first = await asyncio.wait_for(reader.readexactly(1), 5)
    assert first == b"X", first
    await reader.readexactly(8)          # 帧头：连接号 + 长度（X 帧长度为 0 也要读掉）
    print("  连接关闭 X 帧正常")

    # 10) 超长帧保护（超过 frame_max 的载荷直接断开；不做内容检查）
    oversize = int(cfg["tunnel"]["frame_max"]) + 1
    writer.write(b"U" + struct.pack("!II", cid, oversize) + b"x" * 10)
    await writer.drain()
    await asyncio.sleep(0.5)
    assert not any(s.uid == uid for s in edge._sessions.values()), \
        "超长帧应导致会话被断开"
    print(f"  超长帧保护生效：会话已断开（上限 {oversize - 1} 字节）")

    writer.close()
    try:
        lw.close()          # 3.12 起 Server.wait_closed() 会等所有连接结束，必须先关用户侧连接
    except (OSError, RuntimeError):
        pass
    echo_srv.close()
    try:
        await asyncio.wait_for(echo_srv.wait_closed(), 5)
    except asyncio.TimeoutError:
        pass
    await edge.tunnel_stop_async()


async def _run_tunnel_flow():
    try:
        await asyncio.wait_for(tunnel_flow(), timeout=60)
    finally:
        if edge._srv is not None or edge._RELAY is not None:
            try:
                await asyncio.wait_for(edge.tunnel_stop_async(), timeout=10)
            except Exception:
                pass


asyncio.run(_run_tunnel_flow())

print("== 5b. 出口私网封禁与按用户地址防火墙 ==")
rules = edge.user_rules({"id": 7, "name": "alice"}, [])
assert rules and rules[0].get("outboundTag") == "block"
assert "127.0.0.0/8" in rules[0]["ip"] and "::1/128" in rules[0]["ip"]
assert "169.254.0.0/16" in rules[0]["ip"] and "fc00::/7" in rules[0]["ip"]
assert "u7-block" in edge._rule_tags({"id": 7, "name": "alice"})
print("  Xray 每用户 blackhole 规则覆盖回环/私网/链路本地/元数据 OK")


async def _fw_pair_test():
    calls = []
    orig_cmd, orig_backend, orig_have = net.cmd, net._fw_backend, net.have_bin

    async def fake_cmd(*a, check=False, timeout=None):
        calls.append(a)
        return ""

    try:
        net.cmd = fake_cmd
        net.have_bin = lambda name: True
        net._fw_backend = False
        await net.fw_open(23456, addr="2600:1:2:ff00::1234")
        assert any("dynamic_pairs" in " ".join(map(str, c)) and "2600:1:2:ff00::1234 . 23456" in " ".join(map(str, c))
                   for c in calls), calls
        calls.clear()
        await net.fw_close(23456, addr="2600:1:2:ff00::1234")
        assert any("delete" in c and "dynamic_pairs" in " ".join(map(str, c)) for c in calls), calls
        calls.clear()
        net._fw_backend = True
        await net.fw_open(23456, addr="2600:1:2:ff00::1234")
        assert any(c[:2] == ("ufw", "allow") and "2600:1:2:ff00::1234" in c for c in calls), calls
        calls.clear()
        await net.fw_close(23456, addr="2600:1:2:ff00::1234")
        assert any(c[:2] == ("ufw", "delete") and "2600:1:2:ff00::1234" in c for c in calls), calls
    finally:
        net.cmd, net._fw_backend, net.have_bin = orig_cmd, orig_backend, orig_have


asyncio.run(_fw_pair_test())
print("  映射端口按用户 /128 + 端口精确放行/撤销 OK（nft 与 ufw 双后端）")

print("== 5c. 可信代理与登录响应最小化 ==")
_saved_cfg = web.CFG
_saved_pg = web.PUBLIC_GUARD
web.CFG = {"server": {"trust_proxy_from": ["127.0.0.1"]}}
web.PUBLIC_GUARD = web.Guard(cfg)


class _FakeReq:
    def __init__(self, remote, headers=None):
        self.remote = remote
        self.headers = headers or {}

    async def json(self):
        return {}


assert web._client_ip(_FakeReq("127.0.0.1", {"X-Forwarded-For": "203.0.113.9"})) == "203.0.113.9"
assert web._client_ip(_FakeReq("198.51.100.8", {"X-Forwarded-For": "203.0.113.9"})) == "198.51.100.8"
web.CFG = _saved_cfg
web.PUBLIC_GUARD = _saved_pg
print("  仅 trust_proxy_from 可信代理采信 X-Forwarded-For OK")

print("== 6. 反滥用：连接速率 / 并发上限 / 熔断 ==")


async def abuse_flow():
    guard = edge.GUARD
    limit = guard.conn_rate
    if limit:
        ok = 0
        for _ in range(limit + 10):
            if guard.note_conn(999):
                ok += 1
        assert ok == limit, (ok, limit)
        print(f"  连接速率上限生效：{ok}/{limit + 10} 通过")
    else:
        ok = sum(1 for _ in range(50) if guard.note_conn(999))
        assert ok == 50, ok
        print(f"  连接速率不限（0 = 放开）：{ok}/50 通过")
    for _ in range(ok):
        guard.drop_conn(999)

    original_max = guard.conn_max
    guard.conn_max = 5
    passed = 0
    for _ in range(20):
        if guard.note_conn(1001):
            passed += 1
    assert passed == 5, passed
    print("  并发上限生效：5/20 通过")
    for _ in range(passed):
        guard.drop_conn(1001)
    guard.conn_max = original_max

    await guard.trip(uid, "alice", "测试熔断")
    fresh = core.get_user(uid)
    assert guard.is_protected(fresh)
    assert core.get_tunnel_user(uid)["max_mbps"] == guard.protect_mbps
    print(f"  熔断生效：限速 {guard.protect_mbps}Mbps，事件已记录 "
          f"{len(core.list_abuse())} 条")

    # 保护期到期后必须把限速一并还原（只清 protect_until 会永久锁在保护带宽）
    core.update_user(uid, protect_until=core.now_ms() - 1000)
    await guard.sweep()
    assert core.get_tunnel_user(uid)["max_mbps"] == 0, "熔断到期未还原限速"
    assert not guard.is_protected(core.get_user(uid))
    print("  熔断到期：限速已还原（不会永久锁在保护带宽）")


asyncio.run(abuse_flow())

print("== 7. 注册限流（单 IP + 全局） ==")
guard = web.Guard(cfg)
allowed = sum(1 for _ in range(guard.reg_per_hour + 5) if guard.reg_allowed("1.2.3.4"))
assert allowed == guard.reg_per_hour, allowed
print(f"  单 IP 限流生效：{allowed}/{guard.reg_per_hour + 5} 通过")
guard2 = web.Guard(cfg)
guard2.reg_global_per_hour = 3
total = sum(1 for i in range(10) if guard2.reg_allowed(f"10.0.0.{i}"))
assert total == 3, total
print(f"  全局限流生效：{total}/10 通过")

print("== 8. 邀请码原子消费 ==")
core.add_invite("CODE-1")
assert core.consume_invite("CODE-1", "alice") is True
assert core.consume_invite("CODE-1", "bob") is False
print("  一次性消费正确（并发安全）")

print("== 9. 统一配额与限速（常规 + 隧道） ==")
core.update_user(uid, quota_mb=1024, max_mbps=20)
core.update_tunnel_user(uid, quota_mb=1024, max_mbps=20)
view = web._user_view(core.get_user(uid))
assert view["quota_mb"] == 1024 and view["max_mbps"] == 20
assert view["tunnel"]["quota_mb"] == 1024 and view["tunnel"]["max_mbps"] == 20
print("  统一视图 OK：配额", view["quota_mb"], "MB，限速", view["max_mbps"], "Mbps")

print("== 10. 运行时健康快照 ==")
core.set_runtime_stat(uid, up_bps=2048, down_bps=8192, conns=3,
                      online=1, tunnel_on=1, ports=1)
stat = core.list_runtime_stats()[uid]
assert stat["up_bps"] == 2048 and stat["conns"] == 3 and stat["ports"] == 1
print("  健康快照 OK：上行 2KB/s 下行 8KB/s 连接 3 端口 1")

print("== 11. 用户彻底删除 ==")
asyncio.run(web.purge_user(uid))
assert core.get_user(uid) is None
assert core.get_tunnel_user(uid) is None
assert core.list_tunnel_maps(uid) == []
print("  用户、隧道账号与映射记录已全部清理")

print("== 12. 配置持久化与网段无损调整 ==")
cfg2 = core.load_config(cfg["_path"])
cfg2["network"]["ranges"]["video"] = "2600:1:2:3:c000::/60"
core.save_config(cfg2, cfg["_path"])
reloaded = core.load_config(cfg["_path"])
assert reloaded["network"]["ranges"].get("video") == "2600:1:2:3:c000::/60"
print("  配置持久化 OK；既有用户地址存于数据库，网段调整不影响在服用户")

print("== 13. 控制面与管理接口防爆破 ==")
edge.setup_guard(cfg)                       # 重置计数状态
guard = edge.GUARD
for _ in range(guard.auth_fails - 1):
    assert guard.note_fail("2001:db8::9", "tokhash1") is False
assert guard.note_fail("2001:db8::9", "tokhash1") is True, "认证失败达阈值应封禁来源"
assert guard.ip_banned("2001:db8::9", "tokhash1") > 0
assert guard.ip_banned("2001:db8::9", "tokhash2") == 0, "不同令牌标识不应被连坐封禁"
assert any(k.startswith("2001:db8::9|") for k in guard.banned_sources())
guard.note_ok("2001:db8::9", "tokhash1")
assert guard.ip_banned("2001:db8::9", "tokhash1") == 0, "合法令牌应清除本标识封禁"
for _ in range(guard.conn_burst):
    assert guard.note_conn_ip("2001:db8::a") is True
assert guard.note_conn_ip("2001:db8::a") is False, "同源新建连接应被限速"
wguard = web.Guard(cfg)
for _ in range(wguard.login_fails):
    wguard.login_fail("198.51.100.7")
assert wguard.login_blocked("198.51.100.7") > 0, "管理接口失败达阈值应真正封禁"
print(f"  隧道来源失败 {guard.auth_fails} 次封禁 {guard.auth_ban_s}s；"
      f"管理接口失败 {wguard.login_fails} 次封禁生效")

print("== 14. 地址与账户绑定（轮换默认关闭，隧道用户永不轮换） ==")
assert cfg["rotation"].get("enabled") is False, "轮换应默认关闭"
uid3 = core.next_user_id()
core.add_user(uid3, "bindtest", core.internal_ip(uid3),
              core.addr_for("tunnel", uid3), 1, "pub3", "priv3", "uuid3", 0, 0, "tunnel")
core.add_tunnel_user(uid3, "tok-bind")
rotator = net.Rotator(cfg)
assert rotator.enabled is False
asyncio.run(rotator.run())              # 未启用时应立即返回、不建立轮换任务
assert rotator._tasks == [], "未启用时不应产生轮换任务"
before = core.get_user(uid3)["egress_ip"]
try:
    asyncio.run(rotator.rotate_one(core.get_user(uid3)))
    raise AssertionError("隧道用户的地址不应允许轮换")
except RuntimeError as e:
    assert "不允许轮换" in str(e), e
assert core.get_user(uid3)["egress_ip"] == before, "地址不得被改动"
core.delete_user(uid3)
print(f"  地址永久绑定 OK：{before}（轮换未启用，隧道用户轮换被拒）")

print("== 15. 口令哈希（PBKDF2 加盐与旧哈希自动升级） ==")
uid4 = core.next_user_id()
core.add_user(uid4, "pwtest", core.internal_ip(uid4),
              core.addr_for("tunnel", uid4), 1, "pub4", "priv4", "uuid4", 0, 0, "tunnel")
core.update_user(uid4, password_hash=core._legacy_hash_password("OldPass123"))
assert core.verify_password("OldPass123", core.get_user(uid4)["password_hash"])
assert core.verify_and_upgrade_password(core.get_user(uid4), "OldPass123")
upgraded = core.get_user(uid4)["password_hash"]
assert upgraded.startswith("pbkdf2_sha256$"), upgraded
assert core.verify_password("OldPass123", upgraded)
assert not core.verify_password("WrongPass", upgraded)
assert not core.verify_password("abc", "")
assert core.validate_password("Abcd1234!xy", "pwtest") == ""
assert "至少 10 位" in core.validate_password("Abc123!x", "pwtest")
assert "常见" in core.validate_password("Password123!", "pwtest")
assert core.validate_password("abcdefghijkl", "pwtest") != ""
assert core.validate_password("Abcdefghij1!", "pwtest") == ""
core.delete_user(uid4)
_orig_deadline = core._LEGACY_PASSWORD_DEADLINE
core._LEGACY_PASSWORD_DEADLINE = 0
assert not core.verify_password("OldPass123", core._legacy_hash_password("OldPass123")), \
    "旧版哈希超过截止期限后必须拒绝"
core._LEGACY_PASSWORD_DEADLINE = _orig_deadline
print("  PBKDF2 加盐存储、旧哈希升级、截止期限与口令策略 OK")

print("== 15b. 登录响应最小化与认证前缓冲上限 ==")
import json as _json
uid5 = core.next_user_id()
core.add_user(uid5, "logintest", core.internal_ip(uid5),
              core.addr_for("tunnel", uid5), 1, "pub5", "priv5", "uuid5", 0, 0, "tunnel")
core.update_user(uid5, password_hash=core.hash_password("Abcd1234!xy"))
core.add_tunnel_user(uid5, "tok-login")
_saved_cfg = web.CFG
_saved_pg = web.PUBLIC_GUARD
web.CFG = cfg
web.PUBLIC_GUARD = web.Guard(cfg)
_keys_dir = Path(cfg["db"]["keys_dir"])
_keys_dir.mkdir(parents=True, exist_ok=True)
for _kname, _kval in (("x25519.pub", "dGVzdHB1Yg=="), ("x25519.priv", "dGVzdHByaXY="),
                      ("shortid", "abcd1234")):
    _kp_file = _keys_dir / _kname
    if not _kp_file.exists():
        _kp_file.write_text(_kval, encoding="utf-8")


class _LoginReq:
    remote = "203.0.113.77"
    headers = {}

    def __init__(self, payload):
        self._payload = payload

    async def json(self):
        return self._payload


_base = {"name": "logintest", "password": "Abcd1234!xy"}
_resp = asyncio.run(web._login(_LoginReq(_base)))
_body = _json.loads(_resp.text)
_data = _body.get("data", {})
assert _body.get("ok") is True and "vless" not in _data and "wg" not in _data, _body
assert "tunnel_token" not in _data and _data.get("name") == "logintest", _body
_resp = asyncio.run(web._login(_LoginReq(dict(_base, channels=["tunnel_token"]))))
_data = _json.loads(_resp.text).get("data", {})
assert _data.get("tunnel_token") == "tok-login" and "vless" not in _data, _data
_resp = asyncio.run(web._login(_LoginReq(dict(_base, channels=["vless"]))))
_data = _json.loads(_resp.text).get("data", {})
assert _data.get("vless", "").startswith("vless://") and "tunnel_token" not in _data, _data
_old_uuid = core.get_user(uid5)["uuid"]
_resp = asyncio.run(web._rotate_account(_LoginReq(dict(_base, channel="vless"))))
_body = _json.loads(_resp.text)
assert _body.get("ok") is True and _body.get("data", {}).get("uuid") != _old_uuid, _body
_resp = asyncio.run(web._rotate_account(_LoginReq(dict(_base, channel="tunnel_token"))))
_body = _json.loads(_resp.text)
assert _body.get("ok") is True and _body.get("data", {}).get("tunnel_token") != "tok-login", _body
assert _body.get("data", {}).get("tunnel_token") == core.get_tunnel_user(uid5)["token"]
_resp = asyncio.run(web._rotate_account(_LoginReq(
    {"name": "logintest", "password": "WrongPass123!", "channel": "vless"})))
assert _resp.status == 401, _resp.status
web.CFG = _saved_cfg
web.PUBLIC_GUARD = _saved_pg
core.delete_user(uid5)


class _FakeTransport:
    def __init__(self):
        self.closed = False

    def get_extra_info(self, key):
        return ("203.0.113.88", 12345) if key == "peername" else None

    def pause_reading(self):
        pass

    def resume_reading(self):
        pass

    def write(self, data):
        pass

    def close(self):
        self.closed = True


_p = edge.ControlProtocol()
_p.transport = _FakeTransport()
_p.peer = "203.0.113.88"
_p.data_received(b"A" * 5000)
assert _p.closed and _p.transport.closed, "认证前超长缓冲必须直接断开"
print("  登录默认不返回凭据、按 channels 裁剪；认证前 4KB 缓冲硬上限生效 OK")

print("== 16. 直连数据面缓冲换档完整性 ==")
import importlib.util
import socket
import types

_tspec = importlib.util.spec_from_file_location("antipole_tunnel_smoke", BASE / "tools" / "antipole-tunnel.py")
_tun_mod = importlib.util.module_from_spec(_tspec)
_tspec.loader.exec_module(_tun_mod)
_rc = object.__new__(_tun_mod.TunnelClient)
_rc._stopping = False
_rc.stats = types.SimpleNamespace(up=0, down=0)
_rc._pipes = 0
_rc._pipe_errs = 0


async def _pump_raw_integrity():
    loop = asyncio.get_running_loop()
    relay_a, relay_b = socket.socketpair()
    local_a, local_b = socket.socketpair()
    for sock in (relay_a, relay_b, local_a, local_b):
        sock.setblocking(False)
    task = asyncio.create_task(_rc._pump_raw(relay_a, local_a))
    payload = os.urandom(900_000)
    # 覆盖 64KB 起步 → 连续读满扩容到 128KB/256KB → 小块回落收缩的全过程
    sizes = [65536] * 6 + [32768] + [1000] * 12 + [65536] * 5 + [4096] * 8

    async def feed(peer, data):
        off = i = 0
        while off < len(data):
            n = sizes[i % len(sizes)]
            await loop.sock_sendall(peer, data[off:off + n])
            off += n
            i += 1
            await asyncio.sleep(0)
        peer.shutdown(socket.SHUT_WR)

    async def drain(peer, n):
        out = bytearray()
        while len(out) < n:
            chunk = await loop.sock_recv(peer, 131072)
            if not chunk:
                break
            out += chunk
        return bytes(out)

    try:
        down, up, _feeds = await asyncio.wait_for(asyncio.gather(
            drain(local_b, len(payload)), drain(relay_b, len(payload)),
            asyncio.gather(feed(relay_b, payload), feed(local_b, payload))), timeout=15)
        assert down == payload, "直连下行缓冲换档后数据不一致"
        assert up == payload, "直连上行缓冲换档后数据不一致"
        await asyncio.wait_for(task, timeout=5)
    finally:
        _rc._stopping = True
        for sock in (relay_a, relay_b, local_a, local_b):
            try:
                sock.close()
            except OSError:
                pass
        if not task.done():
            task.cancel()


asyncio.run(_pump_raw_integrity())
print("  64KB→256KB 扩容与小块回落全程字节一致 OK")

print("\n== 全部通过 ==")
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""antipoleBGP 四从一主清洗集群进程。

拓扑（与高保真原型一致）：
  Attacker ──► 入口（aBGP 主节点 entry_port）
                  ├─ 正常流量 ──► target（目标源站）
                  └─ 攻击流量 ──► S1..S4 死端口（每台一个清洗进程，丢弃/统计）
  User     ──► aBGP（主节点）──► target Server

主节点（master，对应原型 aBGP）：
  * 拉起并守护 4 个从节点子进程（每个独立进程，角色 replica）；
  * 监听 control_port 接收从节点注册/心跳/统计；
  * 监听 entry_port：按窗口内新建连接速率做攻击判定，异常流量按份额
    （share，自动归一化到 100%）加权轮询引流到从节点死端口，正常流量转发 target；
  * 定期输出清洗报表与状态文件，控制单机清洗比例，避免把 aBGP 拖垮。

从节点（replica，S1..S4，每台运行一个 HeZong 清洗进程）：
  * 监听本机 dead_ports（死端口），接收主节点引流来的攻击流量并丢弃；
  * 回连主节点控制口，上报心跳与连接/字节计数，接收份额配置。

仅依赖 Python 3.8+ 标准库与 PyYAML（读取 YAML 配置）。
用法：
  python3 tools/scrub-cluster.py --config /etc/antipole/config.yaml --role master
  python3 tools/scrub-cluster.py --config /etc/antipole/config.yaml --check
  python3 tools/scrub-cluster.py --config /etc/antipole/config.yaml --role replica --name S1
"""
import argparse
import asyncio
import hmac
import json
import os
import random
import signal
import ssl
import sys
import time
from pathlib import Path

try:
    import yaml
except ImportError:                                    # pragma: no cover
    yaml = None

DEFAULTS = {
    "enabled": False,
    "listen_addr": "127.0.0.1",
    "control_bind": "",            # 主节点控制口绑定地址（留空 = listen_addr）
    "master_host": "",             # 从节点回连主节点的地址（留空 = listen_addr）
    "control_token": "",           # 从节点注册令牌（非空时强制校验）
    "guard_sock": "",              # 全站引流决策 Unix socket（留空关闭）
    "entry_port": 18300,
    "control_port": 18301,
    "target": "127.0.0.1:18310",
    "threshold_cps": 30,           # 单来源每秒新建连接阈值
    "global_threshold_cps": 300,   # 全部站点合计每秒新建连接阈值
    "window_s": 5,
    "max_diversion": 80,
    "max_mbps": 80,                # 单个从节点最高清洗速率（Mbps）
    "quota_gb": 100,               # 单个从节点每月引流流量上限（GB，按自然月重置）
    "usage_file": "",              # 从节点用量持久化文件（留空仅内存统计）
    "tls_ca": "",                  # 清洗集群 mTLS CA 证书
    "tls_cert": "",                # 本节点证书（主节点与从节点各自配置）
    "tls_key": "",                 # 本节点私钥
    "state_file": "/run/antipole-scrub.json",
    "replicas": [
        {"name": "S1", "host": "127.0.0.1", "bind_host": "", "share": 25, "dead_ports": [19101, 19102]},
        {"name": "S2", "host": "127.0.0.1", "bind_host": "", "share": 25, "dead_ports": [19103, 19104]},
        {"name": "S3", "host": "127.0.0.1", "bind_host": "", "share": 25, "dead_ports": [19105, 19106]},
        {"name": "S4", "host": "127.0.0.1", "bind_host": "", "share": 25, "dead_ports": [19107, 19108]},
    ],
}


def log(role: str, text: str):
    print(f"[scrub][{role}] {time.strftime('%H:%M:%S')} {text}", flush=True)


def load_scrub(path: str) -> dict:
    raw = {}
    if path and Path(path).is_file():
        text = Path(path).read_text(encoding="utf-8")
        if yaml is not None:
            doc = yaml.safe_load(text) or {}
        else:
            doc = json.loads(text)
        raw = doc.get("scrub", {}) if isinstance(doc, dict) else {}
    cfg = dict(DEFAULTS)
    cfg.update(raw or {})
    replicas = cfg.get("replicas") or []
    clean = []
    for idx, item in enumerate(replicas):
        if not isinstance(item, dict):
            continue
        ports = [int(p) for p in (item.get("dead_ports") or []) if int(p) > 0]
        if not ports:
            continue
        clean.append({
            "name": str(item.get("name") or f"S{idx + 1}"),
            "host": str(item.get("host") or "127.0.0.1"),
            "bind_host": str(item.get("bind_host") or ""),
            "max_mbps": float(item.get("max_mbps") or cfg.get("max_mbps") or 80),
            "quota_gb": float(item.get("quota_gb") or cfg.get("quota_gb") or 100),
            "share": max(0, int(item.get("share") or 1)),
            "dead_ports": ports,
        })
    if not clean:
        clean = [dict(x) for x in DEFAULTS["replicas"]]
    total = sum(r["share"] for r in clean) or len(clean)
    for item in clean:
        item["share"] = round(item["share"] / total * 100, 2) if total else 0
    cfg["replicas"] = clean
    cfg["threshold_cps"] = max(1, int(cfg.get("threshold_cps") or 30))
    cfg["global_threshold_cps"] = max(1, int(cfg.get("global_threshold_cps") or 300))
    cfg["window_s"] = max(1, int(cfg.get("window_s") or 5))
    cfg["max_diversion"] = max(0, min(100, int(cfg.get("max_diversion") or 80)))
    cfg["max_mbps"] = max(0.0, float(cfg.get("max_mbps") or 80))
    cfg["quota_gb"] = max(0.0, float(cfg.get("quota_gb") or 100))
    return cfg


class TokenRateLimiter:
    """异步令牌桶：限制单个从节点全部引流连接合计字节速率（字节/秒）。"""

    def __init__(self, rate_bps: float):
        self.rate = float(rate_bps)
        # 令牌桶容量限制在 64KB 以内，避免初始突发导致短时超过标称清洗速率
        self.cap = min(self.rate, 65536.0) if self.rate > 0 else 0.0
        self.tokens = self.cap
        self.ts = time.monotonic()
        self.lock = asyncio.Lock()

    async def consume(self, n: int):
        if self.rate <= 0 or n <= 0:
            return
        async with self.lock:
            remaining = float(n)
            while remaining > 0:
                now = time.monotonic()
                self.tokens = min(self.cap, self.tokens + (now - self.ts) * self.rate)
                self.ts = now
                take = min(remaining, self.tokens)
                if take > 0:
                    self.tokens -= take
                    remaining -= take
                    if remaining <= 0:
                        return
                need = min(remaining, self.cap)
                if self.tokens < need:
                    await asyncio.sleep(min(max((need - self.tokens) / self.rate, 0.0005), 1.0))


def parse_addr(value: str, default_host="127.0.0.1", default_port=0):
    value = (value or "").strip()
    if not value:
        return default_host, default_port
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        port = rest.lstrip(":")
        return host, int(port) if port else default_port
    if value.count(":") == 1:
        host, port = value.rsplit(":", 1)
        return host or default_host, int(port)
    return value, default_port


def addr_str(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
               counter: dict, key: str) -> int:
    total = 0
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            total += len(chunk)
            writer.write(chunk)
            await writer.drain()
    except (ConnectionError, OSError, asyncio.CancelledError):
        pass
    finally:
        counter[key] = counter.get(key, 0) + total
        try:
            writer.write_eof()
        except (AttributeError, OSError, RuntimeError):
            pass
    return total


async def close_writer(writer):
    try:
        writer.close()
    except Exception:
        pass
    try:
        await writer.wait_closed()
    except Exception:
        pass


# ---------------- 从节点（S1..S4 / HeZong 清洗进程） ----------------

async def replica_main(cfg: dict, name: str):
    master_host = str(cfg.get("master_host") or cfg["listen_addr"]).strip()
    _, master_port = parse_addr(addr_str(master_host, int(cfg["control_port"])))
    info = next((r for r in cfg["replicas"] if r["name"].lower() == name.lower()), None)
    if info is None:
        sys.exit(f"未知从节点 {name}（可选：{', '.join(r['name'] for r in cfg['replicas'])}）")
    host = info["host"]
    bind_host = info.get("bind_host") or host
    dead_ports = info["dead_ports"]
    token = str(cfg.get("control_token") or "")
    max_mbps = float(info.get("max_mbps") or cfg.get("max_mbps") or 80)
    quota_bytes = int(float(info.get("quota_gb") or cfg.get("quota_gb") or 100) * 1_000_000_000)
    limiter = TokenRateLimiter(max_mbps * 1_000_000 / 8.0)
    usage_file = str(cfg.get("usage_file") or "").strip()
    period = time.strftime("%Y-%m")
    total_bytes = 0
    if usage_file:
        try:
            saved = json.loads(Path(usage_file).read_text(encoding="utf-8"))
            if saved.get("period") == period:
                total_bytes = int(saved.get("bytes") or 0)
        except (OSError, ValueError):
            total_bytes = 0
    quota_exhausted = bool(quota_bytes > 0 and total_bytes >= quota_bytes)
    stats = {"conns": 0, "bytes": 0, "share": info["share"],
             "used_bytes": total_bytes, "quota_exhausted": quota_exhausted}
    stop = asyncio.Event()

    def save_usage():
        if not usage_file:
            return
        try:
            path = Path(usage_file)
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"period": period, "bytes": total_bytes}) + "\n",
                           encoding="utf-8")
            tmp.replace(path)
        except OSError:
            pass

    tls_ca = str(cfg.get("tls_ca") or "").strip()
    tls_cert = str(cfg.get("tls_cert") or "").strip()
    tls_key = str(cfg.get("tls_key") or "").strip()
    server_ssl = client_ssl = None
    if tls_ca and tls_cert and tls_key:
        try:
            server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
            server_ssl.load_cert_chain(tls_cert, tls_key)
            server_ssl.load_verify_locations(cafile=tls_ca)
            server_ssl.verify_mode = ssl.CERT_REQUIRED
            client_ssl = ssl.create_default_context(cafile=tls_ca)
            client_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
            client_ssl.load_cert_chain(tls_cert, tls_key)
        except (OSError, ssl.SSLError, ValueError) as e:
            sys.exit(f"{info['name']} TLS 证书加载失败：{e}")

    async def sink(reader, writer):
        """死端口：mTLS 接入，全局限速与月度流量配额内接收数据并丢弃。"""
        nonlocal total_bytes, quota_exhausted
        if quota_exhausted:
            await close_writer(writer)
            return
        stats["conns"] += 1
        try:
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                remain = quota_bytes - total_bytes if quota_bytes > 0 else len(chunk)
                if remain <= 0:
                    quota_exhausted = True
                    stats["quota_exhausted"] = True
                    save_usage()
                    break
                if len(chunk) > remain:
                    chunk = chunk[:remain]
                await limiter.consume(len(chunk))
                total_bytes += len(chunk)
                stats["bytes"] += len(chunk)
                stats["used_bytes"] = total_bytes
                if quota_bytes > 0 and total_bytes >= quota_bytes:
                    quota_exhausted = True
                    stats["quota_exhausted"] = True
                    log(info["name"], f"月度清洗流量配额已用尽（{quota_bytes / 1e9:.1f}GB）")
                    save_usage()
                    break
        except (ConnectionError, OSError, asyncio.CancelledError):
            pass
        finally:
            await close_writer(writer)

    servers = []
    for port in dead_ports:
        try:
            srv = await asyncio.start_server(sink, bind_host, port, limit=65536, ssl=server_ssl)
            servers.append(srv)
        except OSError as e:
            log(info["name"], f"死端口 {addr_str(bind_host, port)} 监听失败：{e}")
    if not servers:
        sys.exit(f"{info['name']} 所有死端口监听均失败")
    log(info["name"], f"HeZong 清洗进程启动（{'mTLS' if server_ssl else '明文'}），"
                       f"死端口 {', '.join(addr_str(bind_host, p) for p in dead_ports)}，"
                       f"份额 {info['share']:.2f}%，限速 {max_mbps:.1f}Mbps，"
                       f"月度配额 {quota_bytes / 1e9:.1f}GB（已用 {total_bytes / 1e9:.2f}GB）")

    async def heartbeat():
        """回连 aBGP 主节点控制口：hello + 心跳 + 统计；断线自动重试。"""
        while not stop.is_set():
            writer = None
            try:
                conn_kw = {}
                if client_ssl is not None:
                    conn_kw = {"ssl": client_ssl, "server_hostname": master_host}
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(master_host, master_port, **conn_kw), 5)
                hello = {"type": "hello", "name": info["name"], "host": host,
                         "dead_ports": dead_ports, "share": info["share"],
                         "token": token}
                writer.write((json.dumps(hello) + "\n").encode())
                await writer.drain()
                log(info["name"], f"已注册到主节点 {addr_str(master_host, master_port)}")
                while not stop.is_set():
                    await asyncio.sleep(5)
                    save_usage()
                    payload = {"type": "stats", "name": info["name"], **stats}
                    writer.write((json.dumps(payload) + "\n").encode())
                    await writer.drain()
                    try:
                        line = await asyncio.wait_for(reader.readline(), 0.1)
                        if line:
                            msg = json.loads(line.decode(errors="replace") or "{}")
                            if msg.get("type") == "share":
                                stats["share"] = float(msg.get("share", stats["share"]))
                    except asyncio.TimeoutError:
                        pass
            except (OSError, asyncio.TimeoutError, ConnectionError, ssl.SSLError):
                pass
            finally:
                if writer is not None:
                    await close_writer(writer)
            if not stop.is_set():
                await asyncio.sleep(2)

    hb = asyncio.create_task(heartbeat())
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            asyncio.get_running_loop().add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    await stop.wait()
    hb.cancel()
    save_usage()
    for srv in servers:
        srv.close()
        try:
            await srv.wait_closed()
        except Exception:
            pass
    log(info["name"], "清洗进程已停止")


# ---------------- 主节点（aBGP：调度 + 清洗判定 + 份额控制） ----------------

async def master_main(cfg: dict, config_path: str):
    listen_addr = cfg["listen_addr"]
    control_bind = str(cfg.get("control_bind") or listen_addr).strip() or listen_addr
    control_token = str(cfg.get("control_token") or "")
    guard_sock = str(cfg.get("guard_sock") or "").strip()
    global_threshold = float(cfg["global_threshold_cps"])
    stop = asyncio.Event()
    replicas = {}
    for item in cfg["replicas"]:
        replicas[item["name"]] = {
            "name": item["name"], "host": item["host"], "pending_share": item["share"],
            "dead_ports": list(item["dead_ports"]), "last_seen": 0.0,
            "conns": 0, "bytes": 0, "share": item["share"], "proc": None, "rr": 0, "cw": 0.0,
            "max_mbps": float(item.get("max_mbps") or cfg.get("max_mbps") or 80),
            "quota_gb": float(item.get("quota_gb") or cfg.get("quota_gb") or 100),
            "used_bytes": 0, "quota_exhausted": False,
        }
    target_host, target_port = parse_addr(cfg["target"], "127.0.0.1", 18310)
    entry_port = int(cfg["entry_port"])
    control_port = int(cfg["control_port"])
    window_s = float(cfg["window_s"])
    threshold = float(cfg["threshold_cps"])
    max_diversion = int(cfg["max_diversion"]) / 100.0
    state_file = str(cfg.get("state_file") or "")
    counters = {"normal_conns": 0, "diverted_conns": 0, "normal_bytes": 0,
                "diverted_bytes": 0, "attack_windows": 0, "started": time.time()}
    recent = []               # 最近 window_s 内入口新建连接的时间戳
    peer_recent = {}          # 来源 IP -> 最近 window_s 内新建连接时间戳

    def pick_replica(require_fresh: bool = False):
        """按清洗份额平滑加权轮询挑选从节点，并轮换其死端口。"""
        if not replicas:
            return None
        now = time.time()
        any_fresh = any(r["last_seen"] and now - r["last_seen"] < 15
                        for r in replicas.values())
        eligible = []
        for item in replicas.values():
            if item["share"] <= 0 or item.get("quota_exhausted"):
                continue
            fresh = bool(item["last_seen"]) and (now - item["last_seen"] < 15)
            if require_fresh:
                if not fresh:
                    continue
            elif not fresh and any_fresh:
                continue
            eligible.append(item)
        if not eligible:
            if require_fresh:
                return None
            eligible = [r for r in replicas.values() if r["share"] > 0] or list(replicas.values())
        total = sum(r["share"] for r in eligible) or len(eligible)
        for item in eligible:
            item["cw"] = item.get("cw", 0.0) + item["share"]
        chosen = max(eligible, key=lambda r: r.get("cw", 0.0))
        chosen["cw"] -= total
        port = chosen["dead_ports"][chosen["rr"] % len(chosen["dead_ports"])]
        chosen["rr"] += 1
        return chosen, port

    async def relay(reader, writer, upstream_reader, upstream_writer, bucket: dict):
        try:
            await asyncio.gather(
                pipe(reader, upstream_writer, bucket, "up"),
                pipe(upstream_reader, writer, bucket, "down"),
                return_exceptions=True)
        finally:
            await close_writer(writer)
            await close_writer(upstream_writer)

    async def handle_entry(reader, writer):
        now = time.monotonic()
        recent.append(now)
        while recent and now - recent[0] > window_s:
            recent.pop(0)
        cps = len(recent) / window_s
        attacking = cps >= threshold
        diversion_allowed = max_diversion >= 1.0 or random.random() < max_diversion
        target = None
        bucket = {"up": 0, "down": 0}
        if attacking and diversion_allowed:
            picked = pick_replica()
            if picked:
                item, port = picked
                try:
                    ur, uw = await asyncio.wait_for(
                        asyncio.open_connection(item["host"], port, limit=65536), 1.5)
                    counters["diverted_conns"] += 1
                    await relay(reader, writer, ur, uw, bucket)
                    counters["diverted_bytes"] += bucket["up"] + bucket["down"]
                    return
                except (OSError, asyncio.TimeoutError):
                    pass                      # 从节点不可用则回退正常转发，避免误伤正常流量
        try:
            ur, uw = await asyncio.wait_for(
                asyncio.open_connection(target_host, target_port, limit=65536), 3)
        except (OSError, asyncio.TimeoutError):
            await close_writer(writer)
            return
        counters["normal_conns"] += 1
        await relay(reader, writer, ur, uw, bucket)
        counters["normal_bytes"] += bucket["up"] + bucket["down"]

    def cert_cn(writer) -> str:
        cert = writer.get_extra_info("peercert") or {}
        for rdn in cert.get("subject", ()):
            for key, value in rdn:
                if key == "commonName":
                    return str(value)
        return ""

    async def handle_control(reader, writer):
        authed_name = ""
        peer_cn = cert_cn(writer) if control_ssl is not None else ""
        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                try:
                    msg = json.loads(line.decode(errors="replace") or "{}")
                except ValueError:
                    continue
                name = str(msg.get("name") or "")
                item = replicas.get(name)
                if item is None:
                    continue
                if msg.get("type") == "hello":
                    # mTLS 客户端证书 CN 必须与所声明从节点身份一致，防止节点互相冒充
                    if control_ssl is not None:
                        allowed_cn = {name.lower(), f"antipole-scrub-{name}".lower()}
                        if peer_cn.lower() not in allowed_cn:
                            log("master", f"拒绝从节点 {name} 注册：客户端证书身份不匹配（CN={peer_cn or '空'}）")
                            break
                    token = str(msg.get("token") or "")
                    if control_token and not hmac.compare_digest(token, control_token):
                        log("master", f"拒绝从节点 {name} 注册：控制令牌不匹配")
                        break
                    authed_name = name
                    item["last_seen"] = time.time()
                    log("master", f"从节点 {name} 接入（share {item['share']:.2f}%）")
                elif msg.get("type") == "stats":
                    if authed_name != name:
                        continue
                    item["last_seen"] = time.time()
                    item["conns"] = int(msg.get("conns", 0))
                    item["bytes"] = int(msg.get("bytes", 0))
                    item["used_bytes"] = int(msg.get("used_bytes", 0))
                    item["quota_exhausted"] = bool(msg.get("quota_exhausted"))
        finally:
            await close_writer(writer)

    def prune_recent(items, now):
        while items and now - items[0] > window_s:
            items.pop(0)

    async def handle_guard(reader, writer):
        """全站映射连接的清洗决策口：按来源 IP 与全局新建速率判定是否引流。"""
        try:
            while not stop.is_set():
                line = await reader.readline()
                if not line:
                    break
                try:
                    msg = json.loads(line.decode(errors="replace") or "{}")
                except ValueError:
                    continue
                op = str(msg.get("op") or "")
                if op == "ping":
                    writer.write(b'{"ok":true}\n')
                    await writer.drain()
                    continue
                if op != "pick":
                    continue
                now = time.monotonic()
                peer = str(msg.get("peer") or "").split("%", 1)[0][:64]
                recent.append(now)
                prune_recent(recent, now)
                peer_items = peer_recent.get(peer)
                if peer_items is None:
                    peer_items = []
                    peer_recent[peer] = peer_items
                peer_items.append(now)
                prune_recent(peer_items, now)
                global_cps = len(recent) / window_s
                peer_cps = len(peer_items) / window_s if peer else 0.0
                attacking = (peer_cps >= threshold) or (global_cps >= global_threshold)
                picked = None
                if attacking and (max_diversion >= 1.0 or random.random() < max_diversion):
                    got = pick_replica(require_fresh=True)
                    if got:
                        picked = got
                if picked:
                    item, port = picked
                    counters["diverted_conns"] += 1
                    resp = {"action": "divert", "replica": item["name"],
                            "addr": addr_str(item["host"], port)}
                else:
                    counters["normal_conns"] += 1
                    resp = {"action": "normal"}
                writer.write((json.dumps(resp) + "\n").encode())
                await writer.drain()
                if len(peer_recent) > 4096:
                    for key in list(peer_recent):
                        if not peer_recent[key] or now - peer_recent[key][-1] > window_s:
                            peer_recent.pop(key, None)
        except (ConnectionError, OSError, asyncio.CancelledError):
            pass
        finally:
            await close_writer(writer)

    # 启动本地回环从节点子进程；远程从节点由各自机器上的进程注册
    local_hosts = {"", "127.0.0.1", "localhost", "::1", "0.0.0.0", "::"}
    async def spawn_replicas():
        script = str(Path(__file__).resolve())
        while not stop.is_set():
            for name, item in replicas.items():
                if item["host"] not in local_hosts:
                    continue
                proc = item.get("proc")
                if proc is None or proc.returncode is not None:
                    if proc is not None:
                        log("master", f"从节点 {name} 进程退出（code={proc.returncode}），重新拉起")
                    argv = [sys.executable, script, "--config", config_path,
                            "--role", "replica", "--name", name]
                    try:
                        item["proc"] = await asyncio.create_subprocess_exec(*argv)
                    except OSError as e:
                        log("master", f"拉起从节点 {name} 失败：{e}")
            await asyncio.sleep(2)

    async def reporter():
        last = dict(counters)
        last_rep = time.time()
        while not stop.is_set():
            await asyncio.sleep(5)
            now = time.time()
            delta_plan = {
                "normal_conns": counters["normal_conns"] - last["normal_conns"],
                "diverted_conns": counters["diverted_conns"] - last["diverted_conns"],
                "normal_bytes": counters["normal_bytes"] - last["normal_bytes"],
                "diverted_bytes": counters["diverted_bytes"] - last["diverted_bytes"],
            }
            last = dict(counters)
            parts = []
            for name, item in replicas.items():
                alive = item["last_seen"] and (now - item["last_seen"] < 15)
                parts.append(f"{name}[{'在线' if alive else '离线'}] 份额{item['share']:.1f}% "
                             f"连接{item['conns']} 清洗{item['bytes']}B")
            log("master", f"入口正常 {delta_plan['normal_conns']} 连接/"
                          f"{delta_plan['normal_bytes']}B  引流清洗 {delta_plan['diverted_conns']} 连接/"
                          f"{delta_plan['diverted_bytes']}B  " + " | ".join(parts))
            if state_file:
                try:
                    state = {
                        "updated": now,
                        "listen": f"{listen_addr}:{entry_port}",
                        "target": addr_str(target_host, target_port),
                        "window_s": window_s,
                        "threshold_cps": threshold,
                        "counters": counters,
                        "replicas": {
                            n: {"share": r["share"], "online": bool(
                                r["last_seen"] and now - r["last_seen"] < 15),
                                "conns": r["conns"], "bytes": r["bytes"],
                                "used_bytes": r.get("used_bytes", 0),
                                "quota_exhausted": bool(r.get("quota_exhausted")),
                                "quota_gb": r.get("quota_gb", 0),
                                "max_mbps": r.get("max_mbps", 0),
                                "dead_ports": r["dead_ports"]}
                            for n, r in replicas.items()
                        },
                    }
                    tmp = Path(state_file).with_suffix(".tmp")
                    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
                    tmp.replace(state_file)
                except OSError:
                    pass

    servers = []
    guard_server = None
    if guard_sock:
        if not hasattr(asyncio, "start_unix_server"):
            log("master", "当前平台不支持 Unix socket，全站清洗决策口已跳过")
        else:
            try:
                Path(guard_sock).unlink(missing_ok=True)
                guard_server = await asyncio.start_unix_server(handle_guard, path=guard_sock)
                try:
                    os.chmod(guard_sock, 0o600)
                except OSError:
                    pass
            except (OSError, AttributeError) as e:
                log("master", f"全站清洗决策口 {guard_sock} 监听失败：{e}")
    tls_ca = str(cfg.get("tls_ca") or "").strip()
    tls_cert = str(cfg.get("tls_cert") or "").strip()
    tls_key = str(cfg.get("tls_key") or "").strip()
    control_ssl = None
    if tls_ca and tls_cert and tls_key:
        try:
            control_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            control_ssl.minimum_version = ssl.TLSVersion.TLSv1_2
            control_ssl.load_cert_chain(tls_cert, tls_key)
            control_ssl.load_verify_locations(cafile=tls_ca)
            control_ssl.verify_mode = ssl.CERT_REQUIRED
        except (OSError, ssl.SSLError, ValueError) as e:
            sys.exit(f"主节点 TLS 证书加载失败：{e}")
    try:
        servers.append(await asyncio.start_server(handle_entry, listen_addr, entry_port, limit=65536))
        servers.append(await asyncio.start_server(handle_control, control_bind, control_port,
                                                  limit=65536, ssl=control_ssl))
    except OSError as e:
        sys.exit(f"主节点监听失败：{e}")
    log("master", f"aBGP 主节点启动（控制口 {'mTLS' if control_ssl else '明文'}）："
                  f"入口 {addr_str(listen_addr, entry_port)} → "
                  f"目标 {addr_str(target_host, target_port)}，控制口 {addr_str(control_bind, control_port)}，"
                  f"全站决策口 {guard_sock or '关闭'}，从节点 {', '.join(replicas)}")
    spawn_task = asyncio.create_task(spawn_replicas())
    report_task = asyncio.create_task(reporter())
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            asyncio.get_running_loop().add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    await stop.wait()
    spawn_task.cancel()
    report_task.cancel()
    for srv in servers:
        srv.close()
    if guard_server is not None:
        guard_server.close()
        try:
            Path(guard_sock).unlink(missing_ok=True)
        except OSError:
            pass
    for item in replicas.values():
        proc = item.get("proc")
        if proc is not None and proc.returncode is None:
            try:
                proc.terminate()
            except ProcessLookupError:
                pass
    log("master", "aBGP 主节点已停止")


def check_config(cfg: dict) -> int:
    ok = True
    names = [r["name"] for r in cfg["replicas"]]
    if len(names) < 2:
        print("从节点数量不足（原型为四从一主：S1..S4）")
        ok = False
    ports = set()
    for r in cfg["replicas"]:
        for p in r["dead_ports"]:
            if p in ports:
                print(f"死端口冲突：{p}")
                ok = False
            ports.add(p)
        if r["share"] <= 0:
            print(f"从节点 {r['name']} 份额为 0")
            ok = False
    total = sum(r["share"] for r in cfg["replicas"])
    print(f"清洗集群配置：从节点 {len(names)} 个（{', '.join(names)}），"
          f"份额合计 {total:.2f}%")
    for r in cfg["replicas"]:
        print(f"  {r['name']}: host={r['host']} share={r['share']}% "
              f"dead_ports={','.join(str(p) for p in r['dead_ports'])}")
    print(f"  主节点入口 {cfg['listen_addr']}:{cfg['entry_port']} → "
          f"target {cfg['target']}，控制口 {cfg.get('control_bind') or cfg['listen_addr']}:{cfg['control_port']}，"
          f"全站决策口 {cfg.get('guard_sock') or '关闭'}，"
          f"单源阈值 {cfg['threshold_cps']} conn/s，全站阈值 {cfg.get('global_threshold_cps')} conn/s，"
          f"窗口 {cfg['window_s']}s，最大引流比例 {cfg['max_diversion']}%")
    if cfg.get("control_token"):
        print("  从节点控制令牌：已配置")
    return 0 if ok else 1


def main():
    parser = argparse.ArgumentParser(description="antipoleBGP 四从一主清洗集群")
    parser.add_argument("--config", default="/etc/antipole/config.yaml")
    parser.add_argument("--role", choices=("master", "replica"), default="master")
    parser.add_argument("--name", default="S1", help="replica 角色对应的从节点名称")
    parser.add_argument("--check", action="store_true", help="仅校验配置并打印拓扑")
    args = parser.parse_args()
    cfg = load_scrub(args.config)
    if args.check:
        sys.exit(check_config(cfg))
    if args.role == "replica":
        asyncio.run(replica_main(cfg, args.name))
    else:
        asyncio.run(master_main(cfg, args.config))


if __name__ == "__main__":
    main()

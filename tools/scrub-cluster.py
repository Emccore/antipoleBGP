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
import json
import os
import random
import signal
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
    "entry_port": 18300,
    "control_port": 18301,
    "target": "127.0.0.1:18310",
    "threshold_cps": 30,
    "window_s": 5,
    "max_diversion": 80,
    "state_file": "/run/antipole-scrub.json",
    "replicas": [
        {"name": "S1", "host": "127.0.0.1", "share": 25, "dead_ports": [19101, 19102]},
        {"name": "S2", "host": "127.0.0.1", "share": 25, "dead_ports": [19103, 19104]},
        {"name": "S3", "host": "127.0.0.1", "share": 25, "dead_ports": [19105, 19106]},
        {"name": "S4", "host": "127.0.0.1", "share": 25, "dead_ports": [19107, 19108]},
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
    cfg["window_s"] = max(1, int(cfg.get("window_s") or 5))
    cfg["max_diversion"] = max(0, min(100, int(cfg.get("max_diversion") or 80)))
    return cfg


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
    master_host, master_port = parse_addr(
        addr_str(cfg["listen_addr"], cfg["control_port"]))
    info = next((r for r in cfg["replicas"] if r["name"].lower() == name.lower()), None)
    if info is None:
        sys.exit(f"未知从节点 {name}（可选：{', '.join(r['name'] for r in cfg['replicas'])}）")
    host = info["host"]
    dead_ports = info["dead_ports"]
    stats = {"conns": 0, "bytes": 0, "share": info["share"]}
    stop = asyncio.Event()

    async def sink(reader, writer):
        """死端口：接收攻击流量直接丢弃，只做最小计数，不做任何回包。"""
        stats["conns"] += 1
        try:
            while True:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                stats["bytes"] += len(chunk)
        except (ConnectionError, OSError):
            pass
        finally:
            await close_writer(writer)

    servers = []
    for port in dead_ports:
        try:
            srv = await asyncio.start_server(sink, host, port, limit=65536)
            servers.append(srv)
        except OSError as e:
            log(info["name"], f"死端口 {addr_str(host, port)} 监听失败：{e}")
    if not servers:
        sys.exit(f"{info['name']} 所有死端口监听均失败")
    log(info["name"], f"HeZong 清洗进程启动，死端口 {', '.join(addr_str(host, p) for p in dead_ports)}"
                       f"，份额 {info['share']:.2f}%")

    async def heartbeat():
        """回连 aBGP 主节点控制口：hello + 心跳 + 统计；断线自动重试。"""
        while not stop.is_set():
            writer = None
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(master_host, master_port), 5)
                hello = {"type": "hello", "name": info["name"], "host": host,
                         "dead_ports": dead_ports, "share": info["share"]}
                writer.write((json.dumps(hello) + "\n").encode())
                await writer.drain()
                log(info["name"], f"已注册到主节点 {addr_str(master_host, master_port)}")
                while not stop.is_set():
                    await asyncio.sleep(5)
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
            except (OSError, asyncio.TimeoutError, ConnectionError):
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
    stop = asyncio.Event()
    replicas = {}
    for item in cfg["replicas"]:
        replicas[item["name"]] = {
            "name": item["name"], "host": item["host"], "pending_share": item["share"],
            "dead_ports": list(item["dead_ports"]), "last_seen": 0.0,
            "conns": 0, "bytes": 0, "share": item["share"], "proc": None, "rr": 0,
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
    rr_weights = []           # 按份额展开的加权轮询槽位

    def rebuild_weights():
        rr_weights.clear()
        for name, item in replicas.items():
            slots = max(1, int(round(item["share"]))) if item["share"] > 0 else 0
            rr_weights.extend([name] * slots)
        if not rr_weights and replicas:
            rr_weights.extend(list(replicas))

    def pick_replica():
        """按清洗份额加权轮询挑选从节点，并轮换其死端口。"""
        if not replicas:
            return None
        now = time.time()
        for _ in range(len(replicas) * 2):
            if not rr_weights:
                rebuild_weights()
            name = rr_weights.pop(0)
            item = replicas.get(name)
            if not item:
                continue
            if item["share"] <= 0:
                continue
            fresh = (now - item["last_seen"] < 15) if item["last_seen"] else True
            if not fresh and any(time.time() - r["last_seen"] < 15 for r in replicas.values()):
                continue
            port = item["dead_ports"][item["rr"] % len(item["dead_ports"])]
            item["rr"] += 1
            return item, port
        rebuild_weights()
        item = next(iter(replicas.values()))
        return item, item["dead_ports"][0]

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
        diversion_allowed = random.random() < max_diversion or max_diversion >= 1.0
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

    async def handle_control(reader, writer):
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
                    item["last_seen"] = time.time()
                    log("master", f"从节点 {name} 接入（share {item['share']:.2f}%）")
                elif msg.get("type") == "stats":
                    item["last_seen"] = time.time()
                    item["conns"] = int(msg.get("conns", 0))
                    item["bytes"] = int(msg.get("bytes", 0))
        finally:
            await close_writer(writer)

    # 启动从节点子进程（S1..S4，一机一进程）
    async def spawn_replicas():
        script = str(Path(__file__).resolve())
        while not stop.is_set():
            for name, item in replicas.items():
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
                                "dead_ports": r["dead_ports"]}
                            for n, r in replicas.items()
                        },
                    }
                    tmp = Path(state_file).with_suffix(".tmp")
                    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
                    tmp.replace(state_file)
                except OSError:
                    pass

    rebuild_weights()
    servers = []
    try:
        servers.append(await asyncio.start_server(handle_entry, listen_addr, entry_port, limit=65536))
        servers.append(await asyncio.start_server(handle_control, listen_addr, control_port, limit=65536))
    except OSError as e:
        sys.exit(f"主节点监听失败：{e}")
    log("master", f"aBGP 主节点启动：入口 {addr_str(listen_addr, entry_port)} → "
                  f"目标 {addr_str(target_host, target_port)}，控制口 {control_port}，"
                  f"从节点 {', '.join(replicas)}")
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
          f"target {cfg['target']}，控制口 {cfg['control_port']}，"
          f"阈值 {cfg['threshold_cps']} conn/s，窗口 {cfg['window_s']}s，"
          f"最大引流比例 {cfg['max_diversion']}%")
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

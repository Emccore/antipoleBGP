#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""四从一主清洗集群集成测试：正常流量转发、突发攻击引流、份额与配置校验。

不依赖 pytest，直接 python test_scrub.py 运行（CI 与本地通用）。
"""
import asyncio
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / "tools" / "scrub-cluster.py"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 8.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.3)
            try:
                s.connect(("127.0.0.1", port))
                return True
            except OSError:
                time.sleep(0.1)
    return False


def echo_once(port: int, payload: bytes, timeout: float = 1.5) -> bytes:
    """连接入口发送一段数据，返回收到的回显（被引流到死端口时返回空字节）。"""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(payload)
            try:
                return s.recv(1024)
            except OSError:
                return b""
    except OSError:
        return b""


def kill_tree(proc):
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        try:
            os.killpg(proc.pid, 15)
        except OSError:
            proc.terminate()


def main():
    target_port = free_port()
    entry_port = free_port()
    control_port = free_port()
    dead_ports = [free_port() for _ in range(8)]
    state_file = Path(tempfile.mkdtemp(prefix="antipole-scrub-test-")) / "state.json"

    cfg = {
        "scrub": {
            "enabled": True,
            "listen_addr": "127.0.0.1",
            "entry_port": entry_port,
            "control_port": control_port,
            "target": f"127.0.0.1:{target_port}",
            "threshold_cps": 5,
            "window_s": 2,
            "max_diversion": 100,
            "state_file": str(state_file),
            "replicas": [
                {"name": f"S{i + 1}", "host": "127.0.0.1", "share": 25,
                 "dead_ports": dead_ports[i * 2:i * 2 + 2]}
                for i in range(4)
            ],
        }
    }
    cfg_path = state_file.parent / "config.yaml"
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

    # 1) --check 校验：合法配置返回 0
    r = subprocess.run([sys.executable, str(SCRIPT), "--config", str(cfg_path), "--check"],
                       capture_output=True, text=True)
    assert r.returncode == 0, f"check 失败：{r.stdout} {r.stderr}"
    assert "从节点 4 个" in r.stdout, r.stdout

    log_path = state_file.parent / "master.log"
    log_file = open(log_path, "w", encoding="utf-8")
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUNBUFFERED="1")
    proc = subprocess.Popen(
        [sys.executable, str(SCRIPT), "--config", str(cfg_path), "--role", "master"],
        stdout=log_file, stderr=subprocess.STDOUT, env=env,
        creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))

    # 本地 echo 服务，代表清洗后正常转发的目标源站
    async def echo_server():
        async def handler(reader, writer):
            try:
                while True:
                    data = await reader.read(4096)
                    if not data:
                        break
                    writer.write(data)
                    await writer.drain()
            except (ConnectionError, OSError):
                pass
            finally:
                writer.close()
        return await asyncio.start_server(handler, "127.0.0.1", target_port)

    async def scenario():
        echo = await echo_server()
        try:
            assert wait_port(entry_port), "清洗入口未监听"
            assert wait_port(control_port), "清洗控制口未监听"
            time.sleep(1.5)          # 等待四个从节点子进程注册并监听死端口

            # 2) 正常流量：低于阈值的单条连接应转发到 target 并回显
            reply = await asyncio.to_thread(echo_once, entry_port, b"ping-normal")
            assert reply == b"ping-normal", f"正常流量未回显：{reply!r}"

            # 3) 突发攻击：瞬间打满阈值，后续连接应被引流到死端口（无回显）
            loop = asyncio.get_running_loop()
            tasks = [loop.run_in_executor(None, echo_once, entry_port, b"attack-%d" % i)
                     for i in range(40)]
            results = await asyncio.gather(*tasks)
            ok = sum(1 for x in results if x.startswith(b"attack-"))
            dropped = len(results) - ok
            assert dropped >= 15, f"攻击引流不足：回显 {ok}，被清洗 {dropped}"

            # 4) 状态文件：四个从节点在线且统计到引流连接
            deadline = time.time() + 8
            state = None
            while time.time() < deadline:
                if state_file.is_file():
                    try:
                        state = json.loads(state_file.read_text(encoding="utf-8"))
                        if state.get("counters", {}).get("diverted_conns", 0) > 0:
                            break
                    except (OSError, ValueError):
                        pass
                await asyncio.sleep(0.5)
            assert state, "未生成清洗状态文件"
            counters = state["counters"]
            assert counters["normal_conns"] >= 1, counters
            assert counters["diverted_conns"] >= 1, counters
            names = sorted(state["replicas"].keys())
            assert names == ["S1", "S2", "S3", "S4"], names
            assert all(v["online"] for v in state["replicas"].values()), state["replicas"]
            print("清洗集群测试通过：",
                  f"正常 {counters['normal_conns']} 条，清洗 {counters['diverted_conns']} 条，"
                  f"突发回显 {ok} 条 / 丢弃 {dropped} 条，从节点 {', '.join(names)} 均在线")
        finally:
            echo.close()
            await echo.wait_closed()

    try:
        asyncio.run(scenario())
    except Exception:
        print("---- master log ----")
        try:
            log_file.flush()
            print(log_path.read_text(encoding="utf-8", errors="replace")[-4000:])
        except OSError:
            pass
        raise
    finally:
        kill_tree(proc)
        try:
            log_file.close()
        except OSError:
            pass


if __name__ == "__main__":
    main()

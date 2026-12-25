# -*- coding: utf-8 -*-
"""清洗集群从节点一键接入。

在服务器上执行 `antipole scrub add-node <名称> <主机或IP>`：
  * 自动分配未占用的死端口与均衡份额；
  * 若主节点已启用清洗 mTLS，则用 CA 为新节点签发双向证书；
  * 生成从节点专用配置与安装包；
  * 可选 `--remote root@主机` 通过 SSH 密钥自动上传并启动 systemd 服务。
"""
import ipaddress
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

NODE_DIR = Path("/etc/antipole/scrub-nodes")
TLS_DIR = Path("/etc/antipole/scrub-tls")
BASE = Path(__file__).resolve().parent.parent


def _free_ports(existing: set) -> list:
    for start in range(19101, 19900, 2):
        pair = [start, start + 1]
        if not any(p in existing for p in pair):
            return pair
    raise RuntimeError("没有可用的死端口")


def _insert_replica(cfg_path: Path, line: str):
    """保留注释，仅向 scrub.replicas 列表末尾插入一行。"""
    text = cfg_path.read_text(encoding="utf-8")
    raw = text.splitlines()
    try:
        start = next(i for i, x in enumerate(raw) if re.match(r"^scrub:\s*$", x))
    except StopIteration:
        raise RuntimeError("配置中没有 scrub: 段，请先启用清洗集群")
    block_end = len(raw)
    for i in range(start + 1, len(raw)):
        if raw[i] and not raw[i][0].isspace():
            block_end = i
            break
    rep_start = None
    for i in range(start + 1, block_end):
        if re.match(r"^\s+replicas:\s*$", raw[i]):
            rep_start = i
            break
    if rep_start is None:
        raw.insert(block_end, "  replicas:")
        raw.insert(block_end + 1, line)
    else:
        indent_re = len(raw[rep_start]) - len(raw[rep_start].lstrip()) + 2
        last_item = rep_start
        for i in range(rep_start + 1, block_end):
            stripped = raw[i].lstrip()
            if raw[i].strip() and not stripped.startswith("-") and len(raw[i]) - len(stripped) <= indent_re - 2:
                break
            if re.match(r"^\s+-\s", raw[i]):
                last_item = i
        raw.insert(last_item + 1, line)
    cfg_path.write_text("\n".join(raw) + "\n", encoding="utf-8")


def _load_bundle_cfg(cfg: dict, replicas: list, name: str, host: str,
                     ports: list, share: float, max_mbps: float, quota_gb: float,
                     master_host: str, tls: bool) -> dict:
    sc = cfg.get("scrub") or {}
    tls_block = {
        "tls_ca": "/etc/antipole/scrub-tls/ca.crt" if tls else "",
        "tls_cert": "/etc/antipole/scrub-tls/node.crt" if tls else "",
        "tls_key": "/etc/antipole/scrub-tls/node.key" if tls else "",
    }
    return {"scrub": {
        "enabled": True,
        "listen_addr": "127.0.0.1",
        "master_host": master_host,
        "control_port": int(sc.get("control_port") or 18301),
        "control_token": str(sc.get("control_token") or ""),
        "guard_sock": "",
        "entry_port": int(sc.get("entry_port") or 18300),
        "target": str(sc.get("target") or "127.0.0.1:18310"),
        "threshold_cps": int(sc.get("threshold_cps") or 30),
        "global_threshold_cps": int(sc.get("global_threshold_cps") or 300),
        "window_s": int(sc.get("window_s") or 5),
        "max_diversion": int(sc.get("max_diversion") or 80),
        "max_mbps": max_mbps,
        "quota_gb": quota_gb,
        "usage_file": "/root/antipole/scrub-usage.json",
        **tls_block,
        "state_file": "/run/antipole-scrub-replica.json",
        "replicas": replicas,
    }}


def _issue_cert(name: str, host: str, out_dir: Path) -> tuple:
    """使用主节点清洗 CA 签发从节点 mTLS 证书（含 serverAuth/clientAuth）。"""
    ca_crt = TLS_DIR / "ca.crt"
    ca_key = TLS_DIR / "ca.key"
    if not ca_crt.is_file() or not ca_key.is_file():
        raise RuntimeError(f"清洗 CA 不存在：{ca_crt} 或 {ca_key}")
    out_dir.mkdir(parents=True, exist_ok=True)
    key = out_dir / "node.key"
    csr = out_dir / "node.csr"
    crt = out_dir / "node.crt"
    ext = out_dir / "node.ext"
    try:
        ipaddress.ip_address(host)
        san = f"IP:{host}"
    except ValueError:
        san = f"DNS:{host}"
    ext.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth,clientAuth\n"
        f"subjectAltName={san}\n", encoding="utf-8")
    for argv in (
        ["openssl", "genrsa", "-out", str(key), "2048"],
        ["openssl", "req", "-new", "-key", str(key), "-subj",
         f"/CN=antipole-scrub-{name}", "-out", str(csr)],
        ["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_crt),
         "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(crt),
         "-days", "1825", "-sha256", "-extfile", str(ext)],
    ):
        r = subprocess.run(argv, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"签发证书失败：{r.stderr.strip()[:200]}")
    key.chmod(0o600)
    try:
        csr.unlink()
        ext.unlink()
    except OSError:
        pass
    return crt, key


def _remote_parts(remote: str):
    remote = remote.strip()
    user, host = remote.split("@", 1) if "@" in remote else ("root", remote)
    host = host.strip("[]")
    if host.startswith("-") or not re.match(r"^[A-Za-z0-9.:-]+$", host):
        raise ValueError("远程地址格式非法")
    if not re.match(r"^[A-Za-z0-9._-]+$", user):
        raise ValueError("远程用户名格式非法")
    return user, host


def _ssh_argv(user: str, host: str, ssh_port: int) -> list:
    argv = ["ssh", "-p", str(ssh_port), "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10"]
    if ":" in host:
        argv.append("-6")
    return argv + [f"{user}@{host}"]


def _scp_argv(user: str, host: str, ssh_port: int) -> list:
    argv = ["scp", "-P", str(ssh_port), "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10"]
    if ":" in host:
        argv.append("-6")
    return argv


def _scp_target(user: str, host: str) -> str:
    return f"{user}@[{host}]" if ":" in host else f"{user}@{host}"


def _remote_deploy(remote: str, ssh_port: int, unit_name: str, bundle: Path,
                   files: list) -> tuple:
    """通过 SSH 密钥上传并启用/重启从机；返回 (成功, 错误信息)。"""
    try:
        user, host = _remote_parts(remote)
    except ValueError as e:
        return False, str(e)
    ssh = _ssh_argv(user, host, ssh_port)
    scp = _scp_argv(user, host, ssh_port)
    target = _scp_target(user, host)
    r = subprocess.run(ssh + ["mkdir -p /root/antipole /etc/antipole/scrub-tls /etc/systemd/system"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        return False, r.stderr.strip()[:240] or "SSH 登录失败（需要先配置主节点公钥免密）"
    for local, dest in files:
        r = subprocess.run(scp + [str(local), f"{target}:{dest}"], capture_output=True, text=True)
        if r.returncode != 0:
            return False, r.stderr.strip()[:240] or f"上传失败：{local.name}"
    cmd = ("chmod 700 /etc/antipole/scrub-tls && "
           "chmod 600 /etc/antipole/scrub-tls/node.key /root/antipole/scrub-replica.json && "
           "chmod 600 /root/antipole/scrub-usage.json 2>/dev/null || true; "
           f"systemctl daemon-reload && systemctl enable --now {unit_name} && "
           f"systemctl restart {unit_name} && systemctl is-active --quiet {unit_name}")
    r = subprocess.run(ssh + [cmd], capture_output=True, text=True)
    if r.returncode != 0:
        return False, r.stderr.strip()[:240] or "远端服务启动失败"
    return True, ""


def add_node(cfg_path: Path, cfg: dict, args) -> int:
    sc = cfg.get("scrub") or {}
    if not sc.get("enabled"):
        print("清洗集群未启用，请先在配置中开启 scrub.enabled: true")
        return 1
    name = str(args.name).strip()
    host = str(args.host).strip()
    if not re.match(r"^[A-Za-z0-9_-]{1,16}$", name):
        print("从节点名称仅允许字母、数字、下划线和短横线（1-16 字符）")
        return 1
    if not host:
        print("必须指定从节点主机名或公网地址")
        return 1
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not re.match(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$", host):
            print("从节点地址必须是合法 IP 或主机名（不允许空格、引号、换行和特殊字符）")
            return 1
    remote = str(getattr(args, "remote", "") or "").strip()
    if remote and not re.match(r"^(?:[A-Za-z0-9._-]+@)?[A-Za-z0-9\[][A-Za-z0-9.:\-\[\]]*$", remote):
        print("--remote 格式非法，应为 user@host 或 host")
        return 1
    ssh_port = int(getattr(args, "ssh_port", 22) or 22)
    if not (1 <= ssh_port <= 65535):
        print("--ssh-port 必须在 1-65535 之间")
        return 1
    if getattr(args, "share", 0) and not (1 <= int(args.share) <= 100):
        print("--share 必须在 1-100 之间")
        return 1
    replicas = [dict(r) for r in (sc.get("replicas") or [])]
    if any(str(r.get("name", "")).lower() == name.lower() for r in replicas):
        print(f"从节点名称已存在：{name}")
        return 1
    if any(str(r.get("host", "")).lower() == host.lower() for r in replicas):
        print(f"从节点地址已存在：{host}")
        return 1
    used_ports = {int(p) for r in replicas for p in (r.get("dead_ports") or [])}
    if args.ports:
        try:
            ports = [int(x) for x in str(args.ports).replace(",", " ").split()]
        except ValueError:
            ports = []
        if len(ports) != 2 or len(set(ports)) != 2 or any(p in used_ports or p < 1024 or p > 65535 for p in ports):
            print("--ports 需要两个未占用的 1024-65535 端口，逗号分隔")
            return 1
    else:
        ports = _free_ports(used_ports)
    share = int(args.share) if getattr(args, "share", 0) else (
        round(sum(float(r.get("share") or 0) for r in replicas) / len(replicas))
        if replicas else 50)
    max_mbps = float(sc.get("max_mbps") or 80)
    quota_gb = float(sc.get("quota_gb") or 100)
    master_host = str(sc.get("advertise_host") or "").strip()
    if not master_host:
        print("请先在配置 scrub 段设置 advertise_host（主节点公网地址），供从节点回连")
        return 1
    tls_enabled = bool(sc.get("tls_ca") and sc.get("tls_cert") and sc.get("tls_key"))
    new_rep = {"name": name, "host": host, "bind_host": "::", "share": share,
               "max_mbps": max_mbps, "quota_gb": quota_gb, "dead_ports": ports}
    all_reps = replicas + [new_rep]
    # 归一化份额写入主配置之前保持原始权重，load_scrub 会自动归一化
    bundle = NODE_DIR / name
    if bundle.exists():
        shutil.rmtree(bundle, ignore_errors=True)
    NODE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    bundle.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        bundle.chmod(0o700)
    except OSError:
        pass
    bcfg = _load_bundle_cfg(cfg, all_reps, name, host, ports, share, max_mbps,
                            quota_gb, master_host, tls_enabled)
    cfg_out = bundle / "scrub-replica.json"
    cfg_out.write_text(json.dumps(bcfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    cfg_out.chmod(0o600)
    unit = f"""[Unit]
Description=antipoleBGP scrub replica ({name})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=/root/antipole
Environment=PYTHONUNBUFFERED=1
ExecStart=/usr/bin/python3 /root/antipole/scrub-cluster.py --config /root/antipole/scrub-replica.json --role replica --name {name}
Restart=always
RestartSec=5
MemoryMax=192M
LimitNOFILE=65536
CPUQuota=50%

[Install]
WantedBy=multi-user.target
"""
    unit_path = bundle / f"antipole-scrub-replica-{name}.service"
    unit_path.write_text(unit, encoding="utf-8")
    tls_ok = False
    if tls_enabled:
        try:
            crt, key = _issue_cert(name, host, bundle)
            shutil.copy2(TLS_DIR / "ca.crt", bundle / "ca.crt")
            tls_ok = True
        except Exception as e:
            print(f"签发 mTLS 证书失败：{e}")
            return 1
    script = BASE / "tools" / "scrub-cluster.py"
    script_ok = script.is_file()
    if script_ok:
        shutil.copy2(script, bundle / "scrub-cluster.py")

    if remote:
        files = [
            (bundle / "scrub-cluster.py", "/root/antipole/scrub-cluster.py"),
            (bundle / "scrub-replica.json", "/root/antipole/scrub-replica.json"),
            (unit_path, "/etc/systemd/system/antipole-scrub-replica.service"),
        ]
        if tls_ok:
            files += [
                (bundle / "ca.crt", "/etc/antipole/scrub-tls/ca.crt"),
                (bundle / "node.crt", "/etc/antipole/scrub-tls/node.crt"),
                (bundle / "node.key", "/etc/antipole/scrub-tls/node.key"),
            ]
        ok, err = _remote_deploy(remote, ssh_port, "antipole-scrub-replica", bundle, files)
        if not ok:
            print(f"远程自动部署失败：{err}")
            print(f"安装包已生成：{bundle}（配置主节点未修改）")
            return 1
    # 写入主节点配置
    backup = cfg_path.with_name(cfg_path.name + f".bak-addnode-{time.strftime('%Y%m%d-%H%M%S')}")
    shutil.copy2(cfg_path, backup)
    line = (f"    - {{name: {name}, host: \"{host}\", bind_host: \"::\", share: {share}, "
            f"max_mbps: {max_mbps:g}, quota_gb: {quota_gb:g}, dead_ports: [{ports[0]}, {ports[1]}]}}")
    try:
        _insert_replica(cfg_path, line)
    except Exception as e:
        shutil.copy2(backup, cfg_path)
        print(f"写入主节点配置失败：{e}")
        return 1
    if shutil.which("systemctl"):
        r = subprocess.run(["systemctl", "restart", "antipole-scrub"], capture_output=True, text=True)
        if r.returncode != 0:
            print(f"提示：主节点清洗服务重启失败：{r.stderr.strip()[:160]}")
    print(f"从节点 {name} 已添加：host={host} 死端口={ports[0]},{ports[1]} 份额={share}% "
          f"限速={max_mbps:g}Mbps 月度配额={quota_gb:g}GB mTLS={'是' if tls_ok else '否'}")
    if remote:
        print(f"已通过 SSH 自动部署并启动：{remote}")
    else:
        print(f"安装包：{bundle}")
        print("未指定 --remote，安装包已生成但尚未上传；可将以下目录上传到新机器后执行：")
        print(f"  scp -r {bundle} root@{host}:/root/antipole-bundle && "
              f"ssh root@{host} 'mkdir -p /etc/antipole/scrub-tls && "
              f"cp /root/antipole-bundle/scrub-cluster.py /root/antipole/ && "
              f"cp /root/antipole-bundle/scrub-replica.json /root/antipole/ && "
              f"cp /root/antipole-bundle/antipole-scrub-replica-{name}.service "
              f"/etc/systemd/system/antipole-scrub-replica.service && "
              + ("cp /root/antipole-bundle/ca.crt /etc/antipole/scrub-tls/ca.crt && "
                 "cp /root/antipole-bundle/node.crt /etc/antipole/scrub-tls/node.crt && "
                 "cp /root/antipole-bundle/node.key /etc/antipole/scrub-tls/node.key && "
                 if tls_ok else "")
              + f"systemctl daemon-reload && systemctl enable --now antipole-scrub-replica'")
    return 0


# ---------------- 集群全生命周期命令 ----------------

def _valid_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(re.match(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$", host))


def _yaml_scalar(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return f"{value:g}" if isinstance(value, float) else str(value)
    return json.dumps(str(value), ensure_ascii=False)


def _restart_master() -> bool:
    if not shutil.which("systemctl"):
        return True
    r = subprocess.run(["systemctl", "restart", "antipole-scrub"], capture_output=True, text=True)
    if r.returncode != 0:
        print(f"主节点清洗服务重启失败：{r.stderr.strip()[:160]}")
        return False
    return True


def _update_scrub_options(cfg_path: Path, updates: dict, replica_fields: dict = None):
    """在保留注释的前提下更新 scrub 段顶层键与 replicas 行内字段。"""
    text = cfg_path.read_text(encoding="utf-8")
    raw = text.splitlines()
    try:
        start = next(i for i, x in enumerate(raw) if re.match(r"^scrub:\s*$", x))
    except StopIteration:
        raise RuntimeError("配置中没有 scrub: 段")
    block_end = len(raw)
    for i in range(start + 1, len(raw)):
        if raw[i] and not raw[i][0].isspace():
            block_end = i
            break
    rep_idx = None
    for i in range(start + 1, block_end):
        if re.match(r"^\s+replicas:\s*$", raw[i]):
            rep_idx = i
            break
    for key, value in updates.items():
        line_new = f"  {key}: {_yaml_scalar(value)}"
        found = False
        for i in range(start + 1, block_end):
            if re.match(rf"^  {re.escape(key)}:\s*", raw[i]):
                raw[i] = line_new
                found = True
                break
        if not found:
            insert_at = rep_idx if rep_idx is not None else block_end
            raw.insert(insert_at, line_new)
            if rep_idx is not None:
                rep_idx += 1
            block_end += 1
    if replica_fields:
        for i in range(start + 1, block_end):
            if re.match(r"^\s+-\s*\{.*name:", raw[i]):
                line = raw[i]
                for key, value in replica_fields.items():
                    line = re.sub(rf"({re.escape(key)}:\s*)[^,}}]+", rf"\g<1>{value}", line)
                raw[i] = line
    backup = cfg_path.with_name(cfg_path.name + f".bak-opt-{time.strftime('%Y%m%d-%H%M%S')}")
    shutil.copy2(cfg_path, backup)
    cfg_path.write_text("\n".join(raw) + "\n", encoding="utf-8")


def _build_node_bundle(cfg: dict, rep: dict, reuse_cert: bool = True):
    sc = cfg.get("scrub") or {}
    name = str(rep["name"])
    host = str(rep["host"])
    ports = [int(p) for p in rep["dead_ports"]]
    share = rep.get("share", 50)
    max_mbps = float(rep.get("max_mbps") or sc.get("max_mbps") or 80)
    quota_gb = float(rep.get("quota_gb") or sc.get("quota_gb") or 100)
    master_host = str(sc.get("advertise_host") or "").strip()
    if not master_host:
        raise RuntimeError("scrub.advertise_host 未设置")
    tls_enabled = bool(sc.get("tls_ca") and sc.get("tls_cert") and sc.get("tls_key"))
    NODE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        NODE_DIR.chmod(0o700)
    except OSError:
        pass
    bundle = NODE_DIR / name
    bundle.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        bundle.chmod(0o700)
    except OSError:
        pass
    tls_ok = False
    if tls_enabled:
        crt = bundle / "node.crt"
        key = bundle / "node.key"
        if reuse_cert:
            if not (crt.is_file() and key.is_file()):
                src_crt = TLS_DIR / name / "cert.pem"
                src_key = TLS_DIR / name / "key.pem"
                if src_crt.is_file() and src_key.is_file():
                    shutil.copy2(src_crt, crt)
                    shutil.copy2(src_key, key)
        if not (crt.is_file() and key.is_file()):
            _issue_cert(name, str(rep["host"]), bundle)
        key.chmod(0o600)
        shutil.copy2(TLS_DIR / "ca.crt", bundle / "ca.crt")
        tls_ok = True
    all_reps = [dict(r) for r in sc.get("replicas") or []]
    bcfg = _load_bundle_cfg(cfg, all_reps, name, host, ports, share, max_mbps,
                            quota_gb, master_host, tls_enabled)
    cfg_out = bundle / "scrub-replica.json"
    cfg_out.write_text(json.dumps(bcfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    cfg_out.chmod(0o600)
    unit = f"""[Unit]
Description=antipoleBGP scrub replica ({name})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=/root/antipole
Environment=PYTHONUNBUFFERED=1
ExecStart=/usr/bin/python3 /root/antipole/scrub-cluster.py --config /root/antipole/scrub-replica.json --role replica --name {name}
Restart=always
RestartSec=5
MemoryMax=192M
LimitNOFILE=65536
CPUQuota=50%

[Install]
WantedBy=multi-user.target
"""
    unit_path = bundle / f"antipole-scrub-replica-{name}.service"
    unit_path.write_text(unit, encoding="utf-8")
    script = BASE / "tools" / "scrub-cluster.py"
    if not script.is_file():
        raise RuntimeError(f"缺少 {script}")
    shutil.copy2(script, bundle / "scrub-cluster.py")
    return bundle, unit_path, tls_ok


def _bundle_files(bundle: Path, unit_path: Path, tls_ok: bool) -> list:
    files = [
        (bundle / "scrub-cluster.py", "/root/antipole/scrub-cluster.py"),
        (bundle / "scrub-replica.json", "/root/antipole/scrub-replica.json"),
        (unit_path, "/etc/systemd/system/antipole-scrub-replica.service"),
    ]
    if tls_ok:
        files += [
            (bundle / "ca.crt", "/etc/antipole/scrub-tls/ca.crt"),
            (bundle / "node.crt", "/etc/antipole/scrub-tls/node.crt"),
            (bundle / "node.key", "/etc/antipole/scrub-tls/node.key"),
        ]
    return files


def sync_node(cfg_path: Path, cfg: dict, args) -> int:
    sc = cfg.get("scrub") or {}
    reps = sc.get("replicas") or []
    if getattr(args, "all", False):
        targets = reps
    else:
        name = str(getattr(args, "name", "") or "").strip()
        targets = [r for r in reps if str(r.get("name", "")).lower() == name.lower()]
    if not targets:
        print("未找到要同步的从节点")
        return 1
    ssh_port = int(getattr(args, "ssh_port", 22) or 22)
    failed = 0
    for rep in targets:
        name = str(rep["name"])
        try:
            bundle, unit_path, tls_ok = _build_node_bundle(cfg, rep, reuse_cert=True)
        except Exception as e:
            print(f"[{name}] 生成安装包失败：{e}")
            failed += 1
            continue
        remote = f"root@{rep['host']}"
        ok, err = _remote_deploy(remote, ssh_port, "antipole-scrub-replica",
                                 bundle, _bundle_files(bundle, unit_path, tls_ok))
        if ok:
            print(f"[{name}] 已同步并重启：master_host={sc.get('advertise_host')} "
                  f"限速={rep.get('max_mbps')}Mbps 配额={rep.get('quota_gb')}GB mTLS={'是' if tls_ok else '否'}")
        else:
            print(f"[{name}] 同步失败：{err}")
            failed += 1
    return 1 if failed else 0


def _ssh_run(rep: dict, command: str, ssh_port: int = 22) -> tuple:
    user, host = _remote_parts(f"root@{rep['host']}")
    r = subprocess.run(_ssh_argv(user, host, ssh_port) + [command], capture_output=True, text=True)
    return r.returncode == 0, (r.stderr.strip() or r.stdout.strip())[:240]


def remove_node(cfg_path: Path, cfg: dict, args) -> int:
    sc = cfg.get("scrub") or {}
    name = str(args.name).strip()
    rep = next((r for r in sc.get("replicas") or [] if str(r.get("name", "")).lower() == name.lower()), None)
    if rep is None:
        print(f"从节点不存在：{name}")
        return 1
    text = cfg_path.read_text(encoding="utf-8")
    raw = text.splitlines()
    start = next((i for i, x in enumerate(raw) if re.match(r"^scrub:\s*$", x)), None)
    if start is None:
        print("配置中没有 scrub: 段")
        return 1
    end = len(raw)
    for i in range(start + 1, len(raw)):
        if raw[i] and not raw[i][0].isspace():
            end = i
            break
    removed = False
    for i in range(start + 1, end):
        if re.match(r"^\s+-\s*\{.*\bname:\s*[\"']?" + re.escape(name) + r"[\"']?(?=[,}\s])", raw[i]):
            raw.pop(i)
            removed = True
            break
    if not removed:
        print(f"未在配置 replicas 中找到 {name}（仅支持单行节点配置）")
        return 1
    backup = cfg_path.with_name(cfg_path.name + f".bak-rmnode-{time.strftime('%Y%m%d-%H%M%S')}")
    shutil.copy2(cfg_path, backup)
    cfg_path.write_text("\n".join(raw) + "\n", encoding="utf-8")
    shutil.rmtree(NODE_DIR / name, ignore_errors=True)
    if getattr(args, "remote", False):
        cmd = ("systemctl disable --now antipole-scrub-replica >/dev/null 2>&1 || true; "
               "rm -f /etc/systemd/system/antipole-scrub-replica.service "
               "/root/antipole/scrub-replica.json /root/antipole/scrub-cluster.py "
               "/root/antipole/scrub-usage.json /etc/antipole/scrub-tls/node.crt "
               "/etc/antipole/scrub-tls/node.key; systemctl daemon-reload")
        ok, err = _ssh_run(rep, cmd, int(getattr(args, "ssh_port", 22) or 22))
        print(f"[{name}] 远程清理{'成功' if ok else '失败：' + err}")
    _restart_master()
    print(f"从节点 {name} 已移除，主节点份额将在重启后自动归一化")
    return 0


def reset_usage(cfg_path: Path, cfg: dict, args) -> int:
    sc = cfg.get("scrub") or {}
    reps = sc.get("replicas") or []
    if getattr(args, "all", False):
        targets = reps
    else:
        name = str(getattr(args, "name", "") or "").strip()
        targets = [r for r in reps if str(r.get("name", "")).lower() == name.lower()]
    if not targets:
        print("未找到从节点")
        return 1
    ssh_port = int(getattr(args, "ssh_port", 22) or 22)
    failed = 0
    for rep in targets:
        cmd = ("systemctl stop antipole-scrub-replica; "
               "rm -f /root/antipole/scrub-usage.json; "
               "systemctl start antipole-scrub-replica; "
               "systemctl is-active --quiet antipole-scrub-replica")
        ok, err = _ssh_run(rep, cmd, ssh_port)
        print(f"[{rep['name']}] 本月用量已清零" if ok else f"[{rep['name']}] 清零失败：{err}")
        if not ok:
            failed += 1
    if getattr(args, "counters", False):
        _restart_master()
        print("主节点清洗计数已重置")
    return 1 if failed else 0


def limits(cfg_path: Path, cfg: dict, args) -> int:
    sc = cfg.get("scrub") or {}
    max_mbps = getattr(args, "max_mbps", None)
    quota_gb = getattr(args, "quota_gb", None)
    if max_mbps is None and quota_gb is None:
        print("请至少指定 --max-mbps 或 --quota-gb")
        return 1
    updates = {}
    fields = {}
    if max_mbps is not None:
        if not (0 < float(max_mbps) <= 1000):
            print("--max-mbps 需在 0-1000 之间")
            return 1
        updates["max_mbps"] = float(max_mbps)
        fields["max_mbps"] = f"{float(max_mbps):g}"
        sc["max_mbps"] = float(max_mbps)
        for r in sc.get("replicas") or []:
            r["max_mbps"] = float(max_mbps)
    if quota_gb is not None:
        if float(quota_gb) < 0:
            print("--quota-gb 不能为负")
            return 1
        updates["quota_gb"] = float(quota_gb)
        fields["quota_gb"] = f"{float(quota_gb):g}"
        sc["quota_gb"] = float(quota_gb)
        for r in sc.get("replicas") or []:
            r["quota_gb"] = float(quota_gb)
    try:
        _update_scrub_options(cfg_path, updates, fields)
    except Exception as e:
        print(f"更新配置失败：{e}")
        return 1
    if not getattr(args, "no_sync", False):
        sync_args = type("A", (), {"all": True, "name": "", "ssh_port": getattr(args, "ssh_port", 22)})()
        rc = sync_node(cfg_path, cfg, sync_args)
        if rc != 0:
            print("限速/配额已写入主配置，但部分从节点同步失败")
            return rc
    _restart_master()
    print(f"已更新清洗限额：max_mbps={sc.get('max_mbps')} quota_gb={sc.get('quota_gb')}")
    return 0


def tls_init(cfg_path: Path, cfg: dict, args) -> int:
    sc = cfg.get("scrub") or {}
    domain = str(getattr(args, "domain", "") or sc.get("advertise_host") or "").strip()
    advertise = str(getattr(args, "advertise", "") or domain).strip()
    if not domain or not _valid_host(domain) or not advertise or not _valid_host(advertise):
        print("--domain / --advertise 必须是合法域名或 IP")
        return 1
    TLS_DIR.mkdir(parents=True, exist_ok=True)
    try:
        TLS_DIR.chmod(0o700)
    except OSError:
        pass
    ca_crt = TLS_DIR / "ca.crt"
    ca_key = TLS_DIR / "ca.key"
    try:
        if not ca_crt.is_file() or not ca_key.is_file():
            for argv in (
                ["openssl", "genrsa", "-out", str(ca_key), "2048"],
                ["openssl", "req", "-x509", "-new", "-nodes", "-key", str(ca_key),
                 "-sha256", "-days", "3650", "-subj", "/CN=antipole-scrub-ca", "-out", str(ca_crt)],
            ):
                r = subprocess.run(argv, capture_output=True, text=True)
                if r.returncode != 0:
                    raise RuntimeError(r.stderr.strip()[:200])
            ca_key.chmod(0o600)
        key = TLS_DIR / "key.pem"
        cert = TLS_DIR / "cert.pem"
        if cert.is_file():
            shutil.copy2(cert, TLS_DIR / "cert.pem.pre-domain")
        tmp_key = TLS_DIR / "key.pem.new"
        csr = TLS_DIR / "master.csr"
        ext = TLS_DIR / "master.ext"
        sans = []
        for item in (domain, advertise, "localhost"):
            if not item:
                continue
            try:
                ipaddress.ip_address(item)
                entry = f"IP:{item}"
            except ValueError:
                entry = f"DNS:{item}"
            if entry not in sans:
                sans.append(entry)
        if "IP:127.0.0.1" not in sans:
            sans.append("IP:127.0.0.1")
        ext.write_text(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth,clientAuth\n"
            f"subjectAltName={','.join(sans)}\n", encoding="utf-8")
        for argv in (
            ["openssl", "genrsa", "-out", str(tmp_key), "2048"],
            ["openssl", "req", "-new", "-key", str(tmp_key),
             "-subj", "/CN=antipole-scrub-master", "-out", str(csr)],
            ["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_crt),
             "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(cert),
             "-days", "1825", "-sha256", "-extfile", str(ext)],
        ):
            r = subprocess.run(argv, capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError(r.stderr.strip()[:200])
        tmp_key.replace(key)
        key.chmod(0o600)
        for p in (csr, ext):
            try:
                p.unlink()
            except OSError:
                pass
        _update_scrub_options(cfg_path, {
            "advertise_host": advertise,
            "master_host": advertise,
            "tls_ca": str(ca_crt),
            "tls_cert": str(cert),
            "tls_key": str(key),
        })
        print(f"主节点证书已签发：SAN={','.join(sans)}")
        print("下一步：antipole scrub sync-node --all && antipole scrub restart")
        return 0
    except Exception as e:
        print(f"tls-init 失败：{e}")
        return 1


def test_security(cfg_path: Path, cfg: dict, args) -> int:
    import socket
    import ssl
    sc = cfg.get("scrub") or {}
    ca = str(sc.get("tls_ca") or "")
    cert = str(sc.get("tls_cert") or "")
    key = str(sc.get("tls_key") or "")
    control_port = int(sc.get("control_port") or 18301)
    master = str(sc.get("master_host") or sc.get("advertise_host") or "127.0.0.1")
    guard_sock = str(sc.get("guard_sock") or "")
    results = []

    def rec(name, ok, detail=""):
        results.append(ok)
        print(("PASS " if ok else "FAIL ") + name + ((" :: " + detail) if detail else ""))

    for label, path in (("config", cfg_path), ("guard-sock", guard_sock), ("tls-key", key)):
        if path and Path(path).exists():
            mode = Path(path).stat().st_mode & 0o777
            rec(f"perm-{label}", mode == 0o600, oct(mode))
        else:
            rec(f"perm-{label}", False, "missing")

    def tls_no_cert(host, port):
        c = ssl.create_default_context(cafile=ca)
        c.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            s = socket.create_connection((host, port), timeout=5)
            try:
                ss = c.wrap_socket(s, server_hostname=host)
                ss.settimeout(1.5)
                try:
                    ss.sendall(b"x")
                    d = ss.recv(64)
                    return d == b"", "closed" if d == b"" else "unexpected data"
                except (ssl.SSLError, OSError):
                    return True, "tls/read rejected"
                finally:
                    ss.close()
            except ssl.SSLError:
                return True, "handshake rejected"
            finally:
                s.close()
        except OSError as e:
            return False, str(e)[:60]

    # 控制口明文探测
    try:
        s = socket.create_connection((master, control_port), timeout=4)
        s.settimeout(1.5)
        s.sendall(b'{"type":"hello","name":"S1","token":"x"}\n')
        try:
            d = s.recv(64)
        except socket.timeout:
            d = b""
        s.close()
        rec("control-plaintext-rejected", not d.startswith(b"{"), repr(d[:16]))
    except OSError as e:
        rec("control-plaintext-rejected", True, "closed/" + type(e).__name__)

    ok, d = tls_no_cert(master, control_port)
    rec("control-mtls-required", ok, d)

    # 合法主节点证书但冒用从节点身份（CN 不匹配）应拒绝
    try:
        ctx = ssl.create_default_context(cafile=ca)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        reps = sc.get("replicas") or []
        if reps:
            target = str(reps[0]["name"])
            s = socket.create_connection((master, control_port), timeout=5)
            ss = ctx.wrap_socket(s, server_hostname=master)
            ss.settimeout(2)
            msg = {"type": "hello", "name": target, "host": "x", "dead_ports": [1],
                   "share": 50, "token": str(sc.get("control_token") or "")}
            ss.sendall((json.dumps(msg) + "\n").encode())
            try:
                d = ss.recv(64)
            except (ssl.SSLError, OSError):
                d = b""
            ss.close()
            rec("control-cert-identity-bound", d == b"", repr(d[:20]))
        else:
            rec("control-cert-identity-bound", False, "no replicas")
    except Exception as e:
        rec("control-cert-identity-bound", False, type(e).__name__)

    # 从节点死端口
    for rep in sc.get("replicas") or []:
        name = str(rep["name"])
        host = str(rep["host"])
        port = int(rep["dead_ports"][0])
        try:
            s = socket.create_connection((host, port), timeout=5)
            s.settimeout(1.0)
            s.sendall(b"GET / HTTP/1.0\r\n\r\n")
            try:
                d = s.recv(64)
            except socket.timeout:
                d = b""
            s.close()
            rec(f"dead-{name}-plaintext-rejected", not d.startswith(b"HTTP"), repr(d[:12]))
        except OSError as e:
            rec(f"dead-{name}-plaintext-rejected", True, "closed/" + type(e).__name__)
        ok, d = tls_no_cert(host, port)
        rec(f"dead-{name}-mtls-required", ok, d)
        try:
            ctx = ssl.create_default_context(cafile=ca)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(cert, key)
            s = socket.create_connection((host, port), timeout=5)
            ss = ctx.wrap_socket(s, server_hostname=host)
            rec(f"dead-{name}-mtls-master-accepted", True, ss.version() or "")
            ss.close()
        except Exception as e:
            rec(f"dead-{name}-mtls-master-accepted", False, type(e).__name__)
    passed = sum(1 for x in results if x)
    print(f"安全自检结果：{passed}/{len(results)} 通过")
    return 0 if passed == len(results) else 1


def test_performance(cfg_path: Path, cfg: dict, args) -> int:
    import asyncio
    import socket
    import ssl
    import statistics
    import threading
    import time
    sc = cfg.get("scrub") or {}
    ca = str(sc.get("tls_ca") or "")
    cert = str(sc.get("tls_cert") or "")
    key = str(sc.get("tls_key") or "")
    guard_sock = str(sc.get("guard_sock") or "")
    seconds = float(getattr(args, "seconds", 3.0) or 3.0)
    samples = int(getattr(args, "samples", 200) or 200)
    if not guard_sock or not Path(guard_sock).exists():
        print(f"决策口不存在：{guard_sock}")
        return 1

    async def bench():
        lat = []
        for i in range(samples):
            t0 = time.perf_counter()
            r, w = await asyncio.open_unix_connection(guard_sock)
            peer = f"198.51.{100 + i // 250}.{1 + (i % 250)}"
            w.write((json.dumps({"op": "pick", "peer": peer, "uid": 99, "port": 18082}) + "\n").encode())
            await w.drain()
            line = await r.readline()
            lat.append((time.perf_counter() - t0) * 1000)
            w.close()
            try:
                await w.wait_closed()
            except Exception:
                pass
            if not line:
                raise RuntimeError("决策口无响应")
        lat.sort()
        q = lambda p: lat[min(len(lat) - 1, int(len(lat) * p))]
        print(f"清洗决策 UDS：n={samples} rps={samples / (sum(lat) / 1000):.0f} "
              f"avg={sum(lat)/len(lat):.2f}ms p50={q(.5):.2f}ms p95={q(.95):.2f}ms p99={q(.99):.2f}ms")
    box = {}

    def _run_bench():
        try:
            asyncio.run(bench())
            box["ok"] = True
        except Exception as e:
            box["err"] = str(e)

    t = threading.Thread(target=_run_bench)
    t.start()
    t.join()
    if not box.get("ok"):
        print(f"决策延迟测试失败：{box.get('err')}")
        return 1

    results = {}
    def rate_test(rep, dur):
        name = str(rep["name"])
        host = str(rep["host"])
        port = int(rep["dead_ports"][0])
        info = {"name": name}
        try:
            ctx = ssl.create_default_context(cafile=ca)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(cert, key)
            s = socket.create_connection((host, port), timeout=6)
            ss = ctx.wrap_socket(s, server_hostname=host)
            buf = b"A" * 262144
            t0 = time.monotonic()
            sent = 0
            while time.monotonic() - t0 < dur:
                ss.sendall(buf)
                sent += len(buf)
            dt = time.monotonic() - t0
            ss.close()
            info.update(ok=True, mbps=sent * 8 / dt / 1e6)
        except Exception as e:
            info.update(ok=False, error=type(e).__name__)
        results[name] = info

    threads = []
    for rep in sc.get("replicas") or []:
        t = threading.Thread(target=rate_test, args=(rep, seconds))
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    ok_all = True
    for rep in sc.get("replicas") or []:
        name = str(rep["name"])
        r = results.get(name, {})
        cap = float(rep.get("max_mbps") or sc.get("max_mbps") or 80)
        if r.get("ok"):
            within = r["mbps"] <= cap * 1.05
            ok_all = ok_all and within
            print(f"死端口 mTLS 吞吐 {name}：{r['mbps']:.1f}Mbps（上限 {cap:g}Mbps）"
                  f" {'OK' if within else '超限'}")
        else:
            ok_all = False
            print(f"死端口 mTLS 吞吐 {name}：失败 {r.get('error')}")
    print("性能自检结果：", "通过" if ok_all else "存在异常")
    return 0 if ok_all else 1


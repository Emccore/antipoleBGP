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


def _remote_deploy(remote: str, ssh_port: int, unit_name: str, bundle: Path,
                   files: list) -> tuple:
    """通过 SSH 密钥上传并启用从机；返回 (成功, 错误信息)。"""
    target = remote if "@" in remote else f"root@{remote}"
    ssh = ["ssh", "-p", str(ssh_port), "-o", "BatchMode=yes",
           "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10", target]
    scp = ["scp", "-P", str(ssh_port), "-o", "BatchMode=yes",
           "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10"]
    r = subprocess.run(ssh + ["mkdir -p /root/antipole /etc/antipole/scrub-tls /etc/systemd/system"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        return False, r.stderr.strip()[:240] or "SSH 登录失败（需要先配置主节点公钥免密）"
    for local, dest in files:
        r = subprocess.run(scp + [str(local), f"{target}:{dest}"], capture_output=True, text=True)
        if r.returncode != 0:
            return False, r.stderr.strip()[:240] or f"上传失败：{local.name}"
    cmd = (f"chmod 600 /etc/antipole/scrub-tls/node.key && "
           f"systemctl daemon-reload && systemctl enable --now {unit_name} && "
           f"systemctl is-active --quiet {unit_name}")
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
    bundle.mkdir(parents=True, exist_ok=True)
    bcfg = _load_bundle_cfg(cfg, all_reps, name, host, ports, share, max_mbps,
                            quota_gb, master_host, tls_enabled)
    (bundle / "scrub-replica.json").write_text(
        json.dumps(bcfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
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

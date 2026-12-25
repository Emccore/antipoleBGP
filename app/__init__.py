# -*- coding: utf-8 -*-
"""
antipoleBGP 出口调度管理系统 V3.29.0

面向大规模多用户场景的 IPv6 出口调度与网络接入管理系统：
BGP 广播前缀并为每个用户分配独立 /128 出口，集成 VLESS Reality 代理、
WARP 多隧道出口、类 Cloudflare Tunnel 的 TCP 端口映射、多业务命名网段、
可选自助注册、反滥用防护与地址独立性守护。

控制面为纯 Python 实现（asyncio + aiohttp + sqlite + yaml）；隧道数据面由独立 Go 进程承载。
"""

__version__ = "3.29.0"
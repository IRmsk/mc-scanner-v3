# -*- coding: utf-8 -*-
"""Bedrock（基岩版）服务器探测：UDP 上的 RakNet unconnected ping。

Java 版走 TCP 25565 的 Server List Ping，基岩版完全不搭这套：它在 UDP 19132
上跑 RakNet，握手包里带 16 字节 magic，应答是一条 ``0x1c`` unconnected pong，
正文是一串分号分隔的字段。协议不同，所以单独一个模块，不塞进 core/probe.py。

用法::

    from scanner.bedrock import bedrock_ping
    info = bedrock_ping("play.example.com")      # 默认 19132
    info["version"], info["players_online"]

一个必须说清楚的点：**基岩版没有 Java 那种 ``online-mode`` 开关**。任何用户名都
能直接登录，身份校验只存在于代理层（Geyser / Nukkit 的 xbox-auth），而 ping 应答
里拿不到这个信息。所以这里只报「开着、什么版本、多少人」，不猜认证模式。
"""
from __future__ import annotations

import json
import random
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor

# RakNet unconnected ping/pong 的固定魔数，用于过滤乱扫的 UDP 噪声。
MAGIC = bytes.fromhex("00ffff00fefefefefdfdfdfd12345678")
ID_UNCONNECTED_PING = 0x01
ID_UNCONNECTED_PONG = 0x1C

DEFAULT_BEDROCK_PORT = 19132
# 19133 是同一台机器上常见的手动配置的第二端口（IPv6 / 备用实例）。
DEFAULT_BEDROCK_PORTS = (19132, 19133)

# pong 的最小长度：1 + 8 + 8 + 16 + 2。再短必然是坏的。
_MIN_PONG = 35
# 正常 pong 只有几百字节；给恶意端一个上限，避免它用超大 UDP 包撑爆内存。
_MAX_PONG = 4096

_EDITIONS = {"MCPE", "MCEE"}


def build_unconnected_ping(client_guid: int, timestamp_ms: int | None = None) -> bytes:
    """构造 unconnected ping（1 字节 ID + 8 字节时间戳 + 16 字节 magic + 8 字节 guid）。"""
    if timestamp_ms is None:
        timestamp_ms = int(time.time() * 1000)
    return struct.pack(">Bq", ID_UNCONNECTED_PING, timestamp_ms) + MAGIC + struct.pack(">q", client_guid)


def _as_int(value: str) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_pong(data: bytes) -> dict | None:
    """解析 unconnected pong。不合法就返回 None，绝不抛异常。

    远端字段全部不可信：长度前缀可以撒谎、字段可以缺、数字可以写成空串，
    所以每个字段都按「解析失败就留 None」处理，而不是让整条结果报废。
    """
    if not data or len(data) < _MIN_PONG:
        return None
    if data[0] != ID_UNCONNECTED_PONG:
        return None
    timestamp, server_guid = struct.unpack(">qq", data[1:17])
    if data[17:33] != MAGIC:
        return None
    declared = struct.unpack(">H", data[33:35])[0]
    body = data[35:35 + declared]
    if len(body) < declared:
        # 截断的应答：还愿意给出多少字段就解析多少，不因为缺尾巴整条丢掉。
        body = body
    text = body.decode("utf-8", "replace")
    fields = text.split(";")
    if len(fields) < 3 or fields[0] not in _EDITIONS:
        return None

    def field(idx: int) -> str:
        return fields[idx] if idx < len(fields) else ""

    extra = None
    if len(fields) > 12:
        tail = ";".join(fields[12:]).strip()
        if tail:
            extra = tail
            if tail[0] in "{[":
                try:
                    extra = json.loads(tail)
                except ValueError:
                    pass

    return {
        "state": "up",
        "edition": field(0),
        "motd_line1": field(1),
        "motd": " / ".join(x for x in (field(1), field(7)) if x),
        "motd_line2": field(7),
        "proto": _as_int(field(2)),
        "version": field(3),
        "players_online": _as_int(field(4)),
        "players_max": _as_int(field(5)),
        # 包头里的 8 字节 GUID 才是权威值；字段 6 是服务端自报的字符串 ID，
        # 有些实现填的是同一个数，有些填的是别的东西，所以分开暴露。
        "server_guid": server_guid,
        "server_id": field(6) or None,
        "gamemode": field(8) or None,
        "gamemode_id": _as_int(field(9)) if field(9) else None,
        "port_v4": _as_int(field(10)) if field(10) else None,
        "port_v6": _as_int(field(11)) if field(11) else None,
        "timestamp": timestamp,
        "extra": extra,
    }


def _resolve(host: str, port: int):
    """解析目标地址，返回 (family, sockaddr)。IPv6 字面量走 AAAA 分支。"""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
    if not infos:
        raise OSError(f"无法解析 {host}")
    family, _, _, _, sockaddr = infos[0]
    return family, sockaddr


def bedrock_ping(host: str, port: int = DEFAULT_BEDROCK_PORT, timeout: float = 2.0,
                 client_guid: int | None = None) -> dict:
    """向一台基岩版服务器发 unconnected ping，返回统一结果字典。

    成功：``{"state": "up", ...parse_pong 的字段, "ip", "port", "latency_ms"}``
    失败：``{"state": "offline", "ip", "port", "error": "..."}``

    只接受时间戳与本机发出值一致的应答：UDP 没有握手也没有连接，随便谁都能往
    这个端口回一个包，时间戳比对是这里唯一能做的伪造过滤。
    """
    guid = client_guid if client_guid is not None else random.getrandbits(63) | 1
    sent = int(time.time() * 1000)
    sock = None
    started = time.monotonic()
    deadline = started + max(timeout, 0.05)
    error = "timeout"
    try:
        family, addr = _resolve(host, port)
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.sendto(build_unconnected_ping(guid, sent), addr)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                data, _ = sock.recvfrom(_MAX_PONG)
            except socket.timeout:
                break
            except OSError as e:
                error = str(e)[:100]
                break
            pong = parse_pong(data)
            if pong is None:
                # 不是我们的应答（或包头损坏）：继续等剩下的时间。
                continue
            if pong["timestamp"] != sent:
                error = "应答时间戳不匹配（可能是伪造包）"
                continue
            pong.update({
                "ip": host,
                "port": port,
                "latency_ms": int((time.monotonic() - started) * 1000),
            })
            return pong
    except OSError as e:
        error = str(e)[:100]
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    return {"state": "offline", "ip": host, "port": port, "error": error}


def parse_target(text: str, default_port: int = DEFAULT_BEDROCK_PORT) -> tuple[str, int]:
    """把 ``host`` / ``host:port`` / ``[::1]:port`` 拆成 (host, port)。

    端口非法直接抛 ValueError：与其静默退回默认端口扫到别的东西，不如让调用方知道写错了。
    """
    text = (text or "").strip()
    if not text:
        raise ValueError("空目标")
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            raise ValueError(f"IPv6 地址缺少右括号：{text}")
        host = text[1:end]
        rest = text[end + 1:]
        if not rest:
            return host, default_port
        if not rest.startswith(":"):
            raise ValueError(f"无法解析目标：{text}")
        port_text = rest[1:]
    else:
        host, sep, port_text = text.partition(":")
        if not sep:
            return host, default_port
    if not host:
        raise ValueError(f"缺少主机名：{text}")
    if not port_text:
        return host, default_port
    try:
        port = int(port_text)
    except ValueError:
        raise ValueError(f"端口不是数字：{port_text}") from None
    if not 1 <= port <= 65535:
        raise ValueError(f"端口越界：{port}")
    return host, port


def ping_many(targets, timeout: float = 2.0, workers: int = 32) -> list[dict]:
    """并发探测一批 ``(host, port)``。结果顺序与输入一致，方便对着列表看。"""
    pairs = list(targets)
    if not pairs:
        return []
    if workers < 1:
        workers = 1

    def one(pair):
        host, port = pair
        return bedrock_ping(host, port, timeout=timeout)

    with ThreadPoolExecutor(max_workers=min(workers, len(pairs)),
                            thread_name_prefix="bedrock-ping") as pool:
        return list(pool.map(one, pairs))

# -*- coding: utf-8 -*-
"""基岩版（Bedrock）探测：解析器容错 + 真实 UDP 往返。

这里每个用例都在防一类真实事故：
- 远端给的字节全是不可信的（长度撒谎、字段缺、魔数不对）
- UDP 没有连接概念，谁都能往端口回包，必须靠时间戳过滤
- 探测失败必须返回 offline 而不是抛异常，否则一批目标里一个坏的就炸掉整轮
"""
import socket
import struct
import threading
import time

import pytest

from scanner.bedrock import (
    MAGIC,
    bedrock_ping,
    build_unconnected_ping,
    parse_pong,
    parse_target,
    ping_many,
)

# 一条真实形态的应答：MCPE;motd1;924;1.21.100;3;20;123456789;motd2;Survival;1;19132;19133
_PONG_FIELDS = "MCPE;Test Bedrock;924;1.21.100;3;20;123456789;Second line;Survival;1;19132;19133"


def _pong(timestamp=1, server_guid=42, text=_PONG_FIELDS, magic=MAGIC):
    body = text.encode("utf-8")
    return (b"\x1c" + struct.pack(">qq", timestamp, server_guid) + magic
            + struct.pack(">H", len(body)) + body)


class _FakeServer(threading.Thread):
    """本地 UDP 假服务器：把收到的 ping 原样（或按 hook 改坏）回一条 pong。"""

    def __init__(self, text=_PONG_FIELDS, hook=None, answer=True):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.text = text
        self.hook = hook
        self.answer = answer
        self._stop = threading.Event()

    def run(self):
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if not self.answer or len(data) < 33:
                continue
            ts = struct.unpack(">q", data[1:9])[0]
            guid = struct.unpack(">q", data[25:33])[0]
            reply = self.hook(ts, guid) if self.hook else _pong(ts, guid, self.text)
            try:
                self.sock.sendto(reply, addr)
            except OSError:
                break

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


class TestParsePong:
    def test_full_fields(self):
        info = parse_pong(_pong(timestamp=777, server_guid=9))
        assert info["state"] == "up"
        assert info["edition"] == "MCPE"
        assert info["motd_line1"] == "Test Bedrock"
        assert info["motd_line2"] == "Second line"
        assert info["motd"] == "Test Bedrock / Second line"
        assert (info["proto"], info["version"]) == (924, "1.21.100")
        assert (info["players_online"], info["players_max"]) == (3, 20)
        assert info["gamemode"] == "Survival"
        assert (info["port_v4"], info["port_v6"]) == (19132, 19133)
        assert info["timestamp"] == 777
        assert info["server_guid"] == 9  # 包头 GUID
        assert info["server_id"] == "123456789"  # 字段 6 是自报字符串 ID

    def test_missing_optional_fields_still_parsed(self):
        """只给前 6 个字段的老服务端不该被判成离线。"""
        info = parse_pong(_pong(text="MCPE;Only line;800;1.21.80;1;10"))
        assert info["state"] == "up"
        assert info["players_online"] == 1
        assert info["gamemode"] is None
        assert info["port_v4"] is None
        assert info["motd"] == "Only line"

    def test_length_prefix_lies(self):
        """声明的长度大于实际字节：截断的应答也要按已有字段解析，不整条丢弃。"""
        packet = bytearray(_pong())
        packet[33:35] = struct.pack(">H", 4096)
        info = parse_pong(bytes(packet))
        assert info["state"] == "up"
        assert info["version"] == "1.21.100"

    def test_bad_magic_rejected(self):
        assert parse_pong(_pong(magic=b"\x00" * 16)) is None

    def test_wrong_packet_id_rejected(self):
        packet = bytearray(_pong())
        packet[0] = 0x1D
        assert parse_pong(bytes(packet)) is None

    def test_short_packet_rejected(self):
        assert parse_pong(b"\x1c" + b"\x00" * 10) is None
        assert parse_pong(b"") is None

    def test_non_bedrock_edition_rejected(self):
        assert parse_pong(_pong(text="JAVA;x;1;1.0;0;0")) is None

    def test_json_extra_is_parsed(self):
        text = _PONG_FIELDS + ';{"ServerId":"abc","xbox-auth":false}'
        info = parse_pong(_pong(text=text))
        assert isinstance(info["extra"], dict)
        assert info["extra"]["ServerId"] == "abc"

    def test_plain_extra_kept_as_text(self):
        info = parse_pong(_pong(text=_PONG_FIELDS + ";RTX"))
        assert info["extra"] == "RTX"

    def test_non_numeric_fields_become_none(self):
        """数字字段写成空串或乱码时留 None，不能让整条结果报废。"""
        info = parse_pong(_pong(text="MCPE;motd;;v;x;;guid;;;p4;"))
        assert info["state"] == "up"
        assert info["proto"] is None
        assert info["players_online"] is None
        assert info["port_v4"] is None


class TestParseTarget:
    def test_host_only_uses_default_port(self):
        assert parse_target("example.com") == ("example.com", 19132)

    def test_host_port(self):
        assert parse_target("example.com:19133") == ("example.com", 19133)

    def test_ipv6_brackets(self):
        assert parse_target("[::1]:19132") == ("::1", 19132)
        assert parse_target("[::1]") == ("::1", 19132)

    @pytest.mark.parametrize("bad", ["", "host:abc", "host:0", "host:70000", "[]:19132", "[::1"])
    def test_invalid(self, bad):
        with pytest.raises(ValueError):
            parse_target(bad)


class TestBuildPing:
    def test_layout(self):
        packet = build_unconnected_ping(1234, timestamp_ms=99)
        assert packet[0] == 0x01
        assert struct.unpack(">q", packet[1:9])[0] == 99
        assert packet[9:25] == MAGIC
        assert struct.unpack(">q", packet[25:33])[0] == 1234


class TestLivePing:
    def test_up(self):
        srv = _FakeServer()
        srv.start()
        try:
            info = bedrock_ping("127.0.0.1", srv.port, timeout=2.0)
        finally:
            srv.close()
        assert info["state"] == "up"
        assert info["version"] == "1.21.100"
        assert info["port"] == srv.port
        assert info["latency_ms"] >= 0

    def test_silent_server_times_out(self):
        srv = _FakeServer(answer=False)
        srv.start()
        started = time.monotonic()
        try:
            info = bedrock_ping("127.0.0.1", srv.port, timeout=0.3)
        finally:
            srv.close()
        assert info["state"] == "offline"
        assert info["error"] == "timeout"
        assert time.monotonic() - started < 3

    def test_spoofed_timestamp_rejected(self):
        """时间戳对不上的应答一律不认，最后按超时处理。"""
        srv = _FakeServer(hook=lambda ts, guid: _pong(ts + 1, guid))
        srv.start()
        try:
            info = bedrock_ping("127.0.0.1", srv.port, timeout=0.4)
        finally:
            srv.close()
        assert info["state"] == "offline"
        assert "时间戳" in info["error"]

    def test_garbage_reply_is_ignored_then_timeout(self):
        """乱码包不能让探测崩，也不能被当成 up。"""
        srv = _FakeServer(hook=lambda ts, guid: b"\x00" * 40)
        srv.start()
        try:
            info = bedrock_ping("127.0.0.1", srv.port, timeout=0.4)
        finally:
            srv.close()
        assert info["state"] == "offline"

    def test_unresolvable_host_returns_offline(self):
        info = bedrock_ping("no-such-host.invalid", 19132, timeout=0.3)
        assert info["state"] == "offline"
        assert info["error"]

    def test_ping_many_keeps_order(self):
        srv = _FakeServer()
        srv.start()
        silent = _FakeServer(answer=False)
        silent.start()
        try:
            results = ping_many(
                [("127.0.0.1", srv.port), ("127.0.0.1", silent.port)], timeout=0.4, workers=4)
        finally:
            srv.close()
            silent.close()
        assert [r["state"] for r in results] == ["up", "offline"]
        assert results[0]["port"] == srv.port

    def test_ping_many_empty(self):
        assert ping_many([], timeout=0.1) == []

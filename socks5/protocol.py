"""RFC 1928 (SOCKS5) and RFC 1929 (username/password auth) wire protocol."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import struct

SOCKS_VERSION = 0x05
AUTH_VERSION = 0x01

METHOD_NO_AUTH = 0x00
METHOD_USERPASS = 0x02
METHOD_NO_ACCEPTABLE = 0xFF

CMD_CONNECT = 0x01
CMD_BIND = 0x02
CMD_UDP_ASSOCIATE = 0x03

ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04

REP_SUCCEEDED = 0x00
REP_GENERAL_FAILURE = 0x01
REP_NOT_ALLOWED = 0x02
REP_NETWORK_UNREACHABLE = 0x03
REP_HOST_UNREACHABLE = 0x04
REP_CONNECTION_REFUSED = 0x05
REP_TTL_EXPIRED = 0x06
REP_COMMAND_NOT_SUPPORTED = 0x07
REP_ADDRESS_TYPE_NOT_SUPPORTED = 0x08

REPLY_NAMES = {
    0x00: "成功",
    0x01: "常规失败",
    0x02: "被访问策略拒绝",
    0x03: "网络不可达",
    0x04: "主机不可达",
    0x05: "连接被拒绝",
    0x06: "TTL 超时",
    0x07: "不支持的命令",
    0x08: "不支持的地址类型",
}

MAX_UDP_PAYLOAD = 65507
MAX_ADDR_LEN = 255


async def read_exact(reader: asyncio.StreamReader, size: int) -> bytes:
    try:
        return await reader.readexactly(size)
    except asyncio.IncompleteReadError as exc:
        raise EOFError("连接提前关闭") from exc


async def read_greeting(reader: asyncio.StreamReader) -> list[int]:
    head = await read_exact(reader, 2)
    ver, nmethods = head
    if ver != SOCKS_VERSION:
        raise ValueError(f"不支持的 SOCKS 版本: {ver}")
    if nmethods == 0:
        raise ValueError("客户端未提供认证方法")
    return list(await read_exact(reader, nmethods))


async def read_auth(reader: asyncio.StreamReader) -> tuple[str, str]:
    ver = (await read_exact(reader, 1))[0]
    if ver != AUTH_VERSION:
        raise ValueError(f"不支持的认证子协议版本: {ver}")
    ulen = (await read_exact(reader, 1))[0]
    username = (await read_exact(reader, ulen)).decode("utf-8", errors="replace")
    plen = (await read_exact(reader, 1))[0]
    password = (await read_exact(reader, plen)).decode("utf-8", errors="replace")
    return username, password


async def read_request(reader: asyncio.StreamReader) -> tuple[int, str, int]:
    head = await read_exact(reader, 4)
    ver, cmd, rsv, atyp = head
    if ver != SOCKS_VERSION:
        raise ValueError(f"不支持的 SOCKS 版本: {ver}")
    if rsv != 0x00:
        raise ValueError("RSV 字段必须为 0")
    if atyp == ATYP_IPV4:
        host = str(ipaddress.IPv4Address(await read_exact(reader, 4)))
    elif atyp == ATYP_DOMAIN:
        length = (await read_exact(reader, 1))[0]
        if length == 0:
            raise ValueError("域名长度不能为 0")
        raw = await read_exact(reader, length)
        try:
            host = raw.decode("ascii").rstrip(".")
        except UnicodeDecodeError:
            host = raw.decode("idna").rstrip(".")
    elif atyp == ATYP_IPV6:
        host = str(ipaddress.IPv6Address(await read_exact(reader, 16)))
    else:
        raise ValueError(f"不支持的地址类型: {atyp}")
    port = struct.unpack("!H", await read_exact(reader, 2))[0]
    return cmd, host, port


def encode_address(host: str, port: int) -> bytes:
    if not (0 <= port <= 65535):
        raise ValueError("端口超出范围")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            raw = host.encode("idna")
        except UnicodeError:
            raw = host.encode("ascii", errors="ignore")
        if not raw or len(raw) > MAX_ADDR_LEN:
            raise ValueError("域名不合法或过长")
        return bytes([SOCKS_VERSION, REP_SUCCEEDED, 0x00, ATYP_DOMAIN, len(raw)]) + raw + struct.pack("!H", port)
    if ip.version == 4:
        return bytes([SOCKS_VERSION, REP_SUCCEEDED, 0x00, ATYP_IPV4]) + ip.packed + struct.pack("!H", port)
    return bytes([SOCKS_VERSION, REP_SUCCEEDED, 0x00, ATYP_IPV6]) + ip.packed + struct.pack("!H", port)


def encode_reply(rep: int, host: str = "0.0.0.0", port: int = 0) -> bytes:
    try:
        return encode_address(host, port).replace(
            bytes([SOCKS_VERSION, REP_SUCCEEDED, 0x00]),
            bytes([SOCKS_VERSION, rep, 0x00]),
            1,
        )
    except ValueError:
        return bytes([SOCKS_VERSION, rep, 0x00, ATYP_IPV4]) + socket.inet_aton("0.0.0.0") + struct.pack("!H", port)


def encode_udp_header(host: str, port: int, payload: bytes, frag: int = 0) -> bytes:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raw = host.encode("idna")
        if not raw or len(raw) > MAX_ADDR_LEN:
            raise ValueError("域名不合法或过长")
        header = bytes([0x00, 0x00, frag, ATYP_DOMAIN, len(raw)]) + raw + struct.pack("!H", port)
    else:
        atyp = ATYP_IPV4 if ip.version == 4 else ATYP_IPV6
        header = bytes([0x00, 0x00, frag, atyp]) + ip.packed + struct.pack("!H", port)
    return header + payload


def decode_udp_header(data: bytes) -> tuple[int, int, str, int, bytes] | None:
    """Return (rsv, frag, host, port, payload) or None when malformed."""
    if len(data) < 10:
        return None
    rsv = struct.unpack("!H", data[0:2])[0]
    frag, atyp = data[2], data[3]
    if rsv != 0x0000:
        return None
    pos = 4
    if atyp == ATYP_IPV4:
        if len(data) < pos + 6:
            return None
        host = str(ipaddress.IPv4Address(data[pos : pos + 4]))
        pos += 4
    elif atyp == ATYP_IPV6:
        if len(data) < pos + 18:
            return None
        host = str(ipaddress.IPv6Address(data[pos : pos + 16]))
        pos += 16
    elif atyp == ATYP_DOMAIN:
        length = data[pos]
        pos += 1
        if length == 0 or len(data) < pos + length + 2:
            return None
        raw = data[pos : pos + length]
        pos += length
        try:
            host = raw.decode("ascii")
        except UnicodeDecodeError:
            try:
                host = raw.decode("idna")
            except UnicodeError:
                return None
    else:
        return None
    port = struct.unpack("!H", data[pos : pos + 2])[0]
    pos += 2
    return rsv, frag, host, port, data[pos:]

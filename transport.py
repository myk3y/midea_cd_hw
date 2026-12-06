from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import md5, sha256
import logging
import struct
from typing import Any

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
from Crypto.Util.strxor import strxor

_LOGGER = logging.getLogger(__name__)

HEADER_8370_1ST_BYTE = 0x83
HEADER_8370_2ND_BYTE = 0x70
HEADER_8370_4TH_BYTE = 0x20
MIN_DECODE_8370_DATA_LENGTH = 6
MAX_DOUBLE_BYTE_VALUE = 0xFFFF

MSGTYPE_HANDSHAKE_REQUEST = 0x0
MSGTYPE_HANDSHAKE_RESPONSE = 0x1
MSGTYPE_ENCRYPTED_RESPONSE = 0x3
MSGTYPE_ENCRYPTED_REQUEST = 0x6
TCP_KEY_RESPONSE_LENGTH = 64
V2_HEADER_LEN = 40
V2_TRAILER_LEN = 16

V2_SALT = bytes.fromhex(
    format(
        233912452794221312800602098970898185176935770387238278451789080441632479840061417076563,
        "x",
    )
)
V2_FIXED_AES_KEY = bytes.fromhex(
    format(141661095494369103254425781617665632877, "x")
)

ZERO_IV = b"\x00" * 16


@dataclass
class LanError(Exception):
    """Transport or protocol error for Midea LAN communication."""

    message: str
    auth: bool = False

    def __str__(self) -> str:
        return self.message or "Unknown LAN error"


def _describe_error(err: BaseException) -> str:
    text = str(err).strip()
    return f"{type(err).__name__}: {text}" if text else type(err).__name__


def checksum(data: bytes | bytearray | Iterable[int]) -> int:
    """Compute Midea two's-complement single-byte checksum over frame bytes."""
    return (-sum(data)) & 0xFF


def encode_v2_packet(device_id: int, payload: bytes, msg_type: int = 0x03) -> bytes:
    """Wrap an appliance payload in standard Midea V2 packet framing."""
    body_len = len(payload) + 6
    pkt = bytearray()
    pkt.extend(b"\x5a\x5a")
    pkt.extend(struct.pack("<H", body_len))
    pkt.append(0x00)
    pkt.append(msg_type)
    pkt.extend(struct.pack("<Q", device_id)[:6])
    pkt.extend(payload)
    pkt.append(checksum(pkt[2:]))
    return bytes(pkt)


def extract_aa_frames(data: bytes | bytearray) -> list[bytes]:
    """Extract valid 0xAA appliance frames from raw or 0xAA-containing payloads."""
    buf = bytes(data)
    frames: list[bytes] = []
    pos = 0
    n = len(buf)

    while pos < n:
        aa_idx = buf.find(b"\xaa", pos)
        if aa_idx == -1:
            break

        if aa_idx + 11 <= n:
            frame_len = buf[aa_idx + 1]
            if frame_len >= 10:
                end = aa_idx + frame_len + 1
                if end <= n:
                    candidate = buf[aa_idx:end]
                    if checksum(candidate[1:-1]) == candidate[-1]:
                        frames.append(candidate)
                        pos = end
                        continue

        pos = aa_idx + 1

    return frames


def build_c3_frame(
    msg_type: int = 0x03,
    payload: bytes | bytearray | Iterable[int] = b"",
    protocol: int = 0,
    appliance: int = 0xCD,
    *args: Any,
    **kwargs: Any,
) -> bytes:
    """Build a standard Midea 0xAA appliance frame for 0xCD heat pump water heaters."""
    if isinstance(payload, (bytes, bytearray)):
        body = bytes(payload)
    else:
        body = bytes(int(b) & 0xFF for b in payload)

    appliance_byte = int(kwargs.get("appliance_type", appliance)) & 0xFF
    protocol_byte = int(kwargs.get("protocol_version", protocol)) & 0xFF
    msg_byte = int(msg_type) & 0xFF

    frame = bytearray(
        [
            0xAA,
            (len(body) + 10) & 0xFF,
            appliance_byte,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            protocol_byte,
            msg_byte,
        ]
    )
    frame.extend(body)
    frame.append(checksum(frame[1:]))
    return bytes(frame)


class V3SecurityCodec:
    """Implements Midea V3 (0x8370) framing, handshake, and AES session codec."""

    def __init__(self, token_hex: str | None, key_hex: str | None) -> None:
        token_clean = (token_hex or "").strip()
        key_clean = (key_hex or "").strip()
        if not token_clean or not key_clean:
            raise LanError("V3 protocol requires both token and key", auth=True)
        try:
            self._token: bytes = bytes.fromhex(token_clean)
            self._key: bytes = bytes.fromhex(key_clean)
        except ValueError as err:
            raise LanError("Invalid hex format in V3 token or key", auth=True) from err

        if len(self._key) not in (16, 32):
            raise LanError(
                f"Unexpected V3 key byte length: {len(self._key)}", auth=True
            )

        self._tcp_key: bytes | None = None
        self._request_count: int = 0
        self._response_count: int = 0
        self._buffer: bytearray = bytearray()

    @property
    def token(self) -> bytes:
        return self._token

    @property
    def key(self) -> bytes:
        return self._key

    def reset_session(self) -> None:
        self._tcp_key = None
        self._request_count = 0
        self._response_count = 0
        self._buffer.clear()

    @staticmethod
    def _packet_time() -> bytearray:
        t = datetime.now(tz=UTC).strftime("%Y%m%d%H%M%S%f")[:16]
        b = bytearray()
        for i in range(0, len(t), 2):
            b.insert(0, int(t[i : i + 2]))
        return b

    def build_handshake_request(self) -> bytes:
        """Encode full token bytes into an 0x8370 handshake request packet."""
        return self.encode_8370(self._token, MSGTYPE_HANDSHAKE_REQUEST)

    def process_handshake_response(self, raw_packet: bytes) -> bytes:
        """Decode handshake response and derive the session TCP key."""
        messages, leftover = self.decode_8370(raw_packet)
        if leftover:
            _LOGGER.debug("Ignoring %d trailing bytes after handshake", len(leftover))
        if not messages:
            raise LanError("Empty V3 handshake response", auth=True)

        response_payload = messages[0]
        if response_payload == b"ERROR":
            raise LanError("Device rejected V3 handshake (ERROR)", auth=True)
        if len(response_payload) != TCP_KEY_RESPONSE_LENGTH:
            raise LanError(
                f"Unexpected V3 handshake payload length: {len(response_payload)}",
                auth=True,
            )

        enc_block = response_payload[:32]
        expected_sig = response_payload[32:]
        plain = AES.new(self._key, AES.MODE_CBC, iv=ZERO_IV).decrypt(enc_block)
        if sha256(plain).digest() != expected_sig:
            raise LanError(
                "V3 handshake signature mismatch (wrong token or key)", auth=True
            )

        self._tcp_key = strxor(plain, self._key)
        self._request_count = 0
        self._response_count = 0
        return self._tcp_key

    def aes_encrypt(self, data: bytes) -> bytes:
        """Encrypt appliance command bytes with AES-128-ECB / PKCS7 (PacketBuilder layout)."""
        return AES.new(V2_FIXED_AES_KEY, AES.MODE_ECB).encrypt(pad(data, 16))

    def aes_decrypt(self, data: bytes) -> bytes:
        """Decrypt V2 inner payload using AES-128-ECB with V2_FIXED_AES_KEY."""
        if len(data) == 0 or len(data) % 16 != 0:
            return data
        decrypted = AES.new(V2_FIXED_AES_KEY, AES.MODE_ECB).decrypt(data)
        try:
            return unpad(decrypted, 16)
        except ValueError:
            return decrypted

    def encode32_data(self, data: bytes | bytearray) -> bytes:
        """Compute 16-byte MD5 trailer digest for V2 appliance packets."""
        return md5(bytes(data) + V2_SALT).digest()

    def build_v2_command_packet(self, device_id: int, command: bytes) -> bytes:
        """Build a 40-byte-header 5a5a packet with encrypted command and 16B MD5 trailer."""
        packet = bytearray(40)
        packet[0:4] = b"\x5a\x5a\x01\x11"
        packet[6:8] = b"\x20\x00"
        packet[12:20] = self._packet_time()
        packet[20:28] = int(device_id).to_bytes(8, "little")
        packet.extend(self.aes_encrypt(command))
        packet[4:6] = (len(packet) + V2_TRAILER_LEN).to_bytes(2, "little")
        packet.extend(self.encode32_data(packet))
        return bytes(packet)

    def decode_v2_inner_payloads(self, decoded_v3_msg: bytes) -> list[bytes]:
        """Extract decrypted inner payloads from a V3-decoded 5a5a... packet."""
        results: list[bytes] = []
        buf = bytes(decoded_v3_msg)
        pos = 0
        n = len(buf)

        while pos + V2_HEADER_LEN <= n:
            if buf[pos : pos + 2] != b"\x5a\x5a":
                pos += 1
                continue
            pkt_len = int.from_bytes(buf[pos + 4 : pos + 6], "little")
            total = (
                pkt_len
                if pkt_len >= V2_HEADER_LEN + V2_TRAILER_LEN and pos + pkt_len <= n
                else n - pos
            )
            enc_body = (
                buf[pos + V2_HEADER_LEN : pos + total - V2_TRAILER_LEN]
                if total > V2_HEADER_LEN + V2_TRAILER_LEN
                else b""
            )
            if enc_body:
                results.append(self.aes_decrypt(enc_body))
            pos += total

        if not results and buf:
            results.append(buf)
        return results

    def encode_8370(self, data: bytes, msgtype: int) -> bytes:
        """Encode payload into an 0x8370 V3 packet."""
        header = bytearray([HEADER_8370_1ST_BYTE, HEADER_8370_2ND_BYTE])
        size = len(data)
        padding = 0

        if msgtype in (MSGTYPE_ENCRYPTED_RESPONSE, MSGTYPE_ENCRYPTED_REQUEST) and (
            (size + 2) % 16 != 0
        ):
            padding = 16 - ((size + 2) & 0xF)
            size += padding + 32
            data = data + get_random_bytes(padding)

        header.extend(size.to_bytes(2, "big"))
        header.extend([HEADER_8370_4TH_BYTE, ((padding << 4) & 0xF0) | (msgtype & 0x0F)])

        body = self._request_count.to_bytes(2, "big") + data
        self._request_count += 1
        if self._request_count >= MAX_DOUBLE_BYTE_VALUE:
            self._request_count = 0

        if msgtype in (MSGTYPE_ENCRYPTED_RESPONSE, MSGTYPE_ENCRYPTED_REQUEST):
            if self._tcp_key is None:
                raise LanError("V3 session key not established before encrypted write")
            sig = sha256(bytes(header) + body).digest()
            encrypted = AES.new(self._tcp_key, AES.MODE_CBC, iv=ZERO_IV).encrypt(body)
            body = encrypted + sig

        return bytes(header) + body

    def decode_8370(self, data: bytes) -> tuple[list[bytes], bytes]:
        """Decode one or more 0x8370 V3 frames from buffered bytes."""
        if len(data) < MIN_DECODE_8370_DATA_LENGTH:
            return [], data

        header = data[:6]
        if header[0] != HEADER_8370_1ST_BYTE or header[1] != HEADER_8370_2ND_BYTE:
            raise LanError(f"Not an 0x8370 V3 frame: {header[:2].hex()}")

        total_len = int.from_bytes(header[2:4], "big") + 8
        leftover = b""
        if len(data) > total_len:
            leftover = data[total_len:]
            frame = data[:total_len]
        elif len(data) < total_len:
            return [], data
        else:
            frame = data

        if header[4] != HEADER_8370_4TH_BYTE:
            raise LanError(f"Invalid V3 header byte 4: 0x{header[4]:02x}")

        padding = header[5] >> 4
        msgtype = header[5] & 0x0F
        payload = frame[6:]

        if msgtype in (MSGTYPE_ENCRYPTED_RESPONSE, MSGTYPE_ENCRYPTED_REQUEST):
            if self._tcp_key is None:
                raise LanError("Received encrypted V3 packet without session key")
            if len(payload) < 32:
                raise LanError("Encrypted V3 payload too short for SHA-256 signature")
            sig = payload[-32:]
            enc_body = payload[:-32]
            decrypted = AES.new(self._tcp_key, AES.MODE_CBC, iv=ZERO_IV).decrypt(
                enc_body
            )
            if sha256(header + decrypted).digest() != sig:
                raise LanError("Encrypted V3 packet signature mismatch")
            if padding:
                decrypted = decrypted[:-padding]
            body = decrypted
        else:
            body = payload

        if len(body) < 2:
            raise LanError("V3 frame body missing sequence counter")

        self._response_count = int.from_bytes(body[:2], "big")
        inner = body[2:]

        if leftover:
            more_msgs, rem = self.decode_8370(leftover)
            return [inner, *more_msgs], rem
        return [inner], b""

    def feed_and_decode(self, chunk: bytes) -> list[bytes]:
        """Append incoming bytes to stream buffer and return decoded inner payloads."""
        if not chunk:
            return []
        self._buffer.extend(chunk)
        messages, remainder = self.decode_8370(bytes(self._buffer))
        self._buffer = bytearray(remainder)
        return messages


class MideaLanClient:
    """Async TCP client for Midea LAN devices (V2 and V3)."""

    def __init__(
        self,
        host: str,
        port: int,
        device_id: int,
        version: int = 3,
        token: str | None = None,
        key: str | None = None,
        token_hex: str | None = None,
        key_hex: str | None = None,
        on_message: Callable[[bytes], None] | None = None,
        on_unsolicited: Callable[[bytes], None] | None = None,
        timeout: float = 5.0,
        **kwargs: Any,
    ) -> None:
        self.host = host
        self.port = int(port)
        self.device_id = int(device_id)
        self.version = int(version)
        self.token_hex = token_hex if token_hex is not None else token
        self.key_hex = key_hex if key_hex is not None else key
        self.on_message = on_message
        self.on_unsolicited = on_unsolicited
        self.timeout = float(kwargs.get("timeout", timeout))

        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._read_task: asyncio.Task[None] | None = None
        self._io_lock = asyncio.Lock()
        self._request_lock = asyncio.Lock()
        self._waiters: deque[tuple[Callable[[bytes], bool], asyncio.Future[bytes]]] = deque()
        self._codec: V3SecurityCodec | None = None
        self._closed = True

    def _fail_waiters(self, exc: BaseException) -> None:
        while self._waiters:
            _, fut = self._waiters.popleft()
            if not fut.done():
                fut.set_exception(exc)

    def _emit_message(self, msg: bytes) -> None:
        matched = False
        remaining: deque[tuple[Callable[[bytes], bool], asyncio.Future[bytes]]] = deque()
        while self._waiters:
            predicate, fut = self._waiters.popleft()
            if fut.done():
                continue
            if not matched and predicate(msg):
                fut.set_result(msg)
                matched = True
            else:
                remaining.append((predicate, fut))
        self._waiters = remaining

        if self.on_message is not None:
            self.on_message(msg)
        if not matched and self.on_unsolicited is not None:
            self.on_unsolicited(msg)

    async def connect_and_handshake(self) -> None:
        """Open TCP socket and perform V3 handshake if version == 3."""
        await self.close()
        self._closed = False

        try:
            self._reader, self._writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=self.timeout,
            )
        except TimeoutError as err:
            self._closed = True
            raise LanError(f"Timed out connecting to {self.host}:{self.port}") from err
        except OSError as err:
            self._closed = True
            raise LanError(
                f"Failed to connect to {self.host}:{self.port}: {_describe_error(err)}"
            ) from err

        if self.version == 3:
            self._codec = V3SecurityCodec(self.token_hex, self.key_hex)
            req = self._codec.build_handshake_request()
            try:
                async with asyncio.timeout(self.timeout):
                    assert self._writer is not None
                    assert self._reader is not None
                    self._writer.write(req)
                    await self._writer.drain()

                    header = await self._reader.readexactly(8)
                    if (
                        header[0] != HEADER_8370_1ST_BYTE
                        or header[1] != HEADER_8370_2ND_BYTE
                    ):
                        raise LanError(
                            f"Invalid V3 handshake header: {header.hex()}", auth=True
                        )
                    payload_len = int.from_bytes(header[2:4], "big")
                    body = await self._reader.readexactly(payload_len)
            except asyncio.IncompleteReadError as err:
                await self.close()
                raise LanError(
                    f"Connection to {self.host} closed during V3 handshake", auth=True
                ) from err
            except TimeoutError as err:
                await self.close()
                raise LanError(
                    f"Timed out waiting for V3 handshake response from {self.host}",
                    auth=True,
                ) from err
            except OSError as err:
                await self.close()
                raise LanError(
                    f"Socket error during V3 handshake with {self.host}: {_describe_error(err)}",
                    auth=True,
                ) from err

            try:
                self._codec.process_handshake_response(header + body)
            except LanError:
                await self.close()
                raise

        self._read_task = asyncio.create_task(self._read_loop())

    async def send_payload(self, payload: bytes, msg_type: int = 0x03) -> None:
        """Send an appliance command frame (encrypted V2/V3 when version == 3)."""
        if self._closed or self._writer is None or self._writer.is_closing():
            raise LanError(f"Connection to {self.host} is not open")

        if self.version == 3 and self._codec is not None:
            v2_pkt = self._codec.build_v2_command_packet(self.device_id, payload)
            wire_data = self._codec.encode_8370(v2_pkt, MSGTYPE_ENCRYPTED_REQUEST)
        else:
            wire_data = encode_v2_packet(self.device_id, payload, msg_type=msg_type)

        async with self._io_lock:
            if self._writer is None or self._writer.is_closing():
                raise LanError(f"Connection to {self.host} closed before write")
            try:
                async with asyncio.timeout(self.timeout):
                    self._writer.write(wire_data)
                    await self._writer.drain()
            except Exception as err:
                raise LanError(
                    f"Failed sending to {self.host}:{self.port}: {_describe_error(err)}"
                ) from err

    async def request(
        self,
        cmd: bytes,
        accept: Callable[[bytes], bool] | None = None,
        optional: bool = False,
        msg_type: int = 0x03,
    ) -> bytes | None:
        """Send command frame and wait for a matching response frame."""
        predicate = accept if accept is not None else (lambda _msg: True)
        loop = asyncio.get_running_loop()

        async with self._request_lock:
            try:
                if (
                    self._closed
                    or self._writer is None
                    or self._writer.is_closing()
                    or self._read_task is None
                    or self._read_task.done()
                ):
                    await self.connect_and_handshake()

                fut: asyncio.Future[bytes] = loop.create_future()
                entry = (predicate, fut)
                self._waiters.append(entry)
                try:
                    await self.send_payload(cmd, msg_type=msg_type)
                    return await asyncio.wait_for(fut, timeout=self.timeout)
                finally:
                    if entry in self._waiters:
                        self._waiters.remove(entry)
            except (LanError, TimeoutError, asyncio.TimeoutError, OSError) as err:
                if optional:
                    _LOGGER.debug(
                        "Optional request to %s failed/timed out: %s",
                        self.host,
                        _describe_error(err),
                    )
                    return None
                detail = _describe_error(err)
                raise LanError(f"Request to {self.host} failed: {detail}") from err

    async def _read_loop(self) -> None:
        """Continuously read packets from the socket until EOF or close."""
        assert self._reader is not None
        try:
            while not self._closed:
                chunk = await self._reader.read(4096)
                if not chunk:
                    _LOGGER.debug("Remote peer closed connection to %s", self.host)
                    self._fail_waiters(
                        LanError(f"Remote peer closed connection to {self.host}")
                    )
                    break

                if self.version == 3 and self._codec is not None:
                    messages = self._codec.feed_and_decode(chunk)
                    for msg in messages:
                        for inner in self._codec.decode_v2_inner_payloads(msg):
                            for aa_frame in extract_aa_frames(inner):
                                self._emit_message(aa_frame)
                else:
                    for aa_frame in extract_aa_frames(chunk):
                        self._emit_message(aa_frame)
        except asyncio.CancelledError:
            return
        except Exception as err:
            _LOGGER.warning("Read loop error on %s: %s", self.host, _describe_error(err))
            self._fail_waiters(
                LanError(f"Read error on {self.host}: {_describe_error(err)}")
            )
        finally:
            await self.close()

    async def close(self) -> None:
        """Close the stream and cancel the background reader task."""
        self._closed = True
        self._fail_waiters(LanError(f"Connection to {self.host} closed"))
        task = self._read_task
        self._read_task = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

        writer = self._writer
        self._writer = None
        self._reader = None
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
        if self._codec is not None:
            self._codec.reset_session()


__all__ = [
    "LanError",
    "MideaLanClient",
    "V3SecurityCodec",
    "build_c3_frame",
    "checksum",
    "encode_v2_packet",
    "extract_aa_frames",
    "pad",
    "unpad",
]
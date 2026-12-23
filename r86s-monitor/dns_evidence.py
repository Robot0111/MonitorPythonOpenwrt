"""Bounded, in-memory attribution from DNS answers sent by the LAN resolver."""
import ipaddress
import os
import re
import struct
import subprocess


MAX_KEYS = 8192
LABEL = re.compile(rb"[A-Za-z0-9_-]{1,63}")


def dns_name(packet, offset):
    end = None
    labels = []
    visited = set()
    while offset < len(packet) and offset not in visited and len(labels) < 128:
        visited.add(offset)
        length = packet[offset]
        offset += 1
        if length == 0:
            name = b".".join(labels)
            if len(name) > 253:
                break
            return name.decode("ascii").lower(), end or offset
        if length & 192 == 192 and offset < len(packet):
            end = end or offset + 1
            offset = (length & 63) * 256 + packet[offset]
            continue
        label = packet[offset:offset + length]
        if len(label) != length or not LABEL.fullmatch(label):
            break
        labels.append(label)
        offset += length
    raise ValueError("invalid DNS name")


def dns_answers(packet):
    _, flags, questions, answers, _, _ = struct.unpack_from("!6H", packet)
    if flags & 0xFA0F != 0x8000 or questions != 1 or not 1 <= answers <= 64:
        return
    question, offset = dns_name(packet, 12)
    kind, class_ = struct.unpack_from("!HH", packet, offset)
    if kind not in (1, 28) or class_ != 1 or "." not in question:
        return
    offset += 4
    aliases = {}
    addresses = []
    for _ in range(answers):
        owner, offset = dns_name(packet, offset)
        kind, class_, ttl, size = struct.unpack_from("!HHIH", packet, offset)
        start = offset + 10
        offset = start + size
        if offset > len(packet):
            return
        if class_ != 1:
            continue
        if kind == 5:
            alias, end = dns_name(packet, start)
            if end != offset:
                return
            aliases[owner] = alias, ttl
        elif (kind, size) in ((1, 4), (28, 16)):
            addresses.append((owner, str(ipaddress.ip_address(packet[start:offset])), ttl))
    names = {question: 600}
    owner = question
    while owner in aliases:
        next_owner, ttl = aliases[owner]
        if next_owner in names:
            return
        names[next_owner] = min(names[owner], ttl)
        owner = next_owner
    for owner, address, ttl in addresses:
        if owner in names and min(ttl, names[owner]) > 0:
            yield address, question, min(ttl, names[owner])


def lan_reply(record, layout):
    # tcpdump on "any" uses Linux cooked v1 or v2.
    if layout == 276:
        protocol, packet = int.from_bytes(record[:2], "big"), record[20:]
    elif layout == 113:
        protocol, packet = int.from_bytes(record[14:16], "big"), record[16:]
    else:
        return None
    if protocol == 0x0800 and len(packet) >= 20 and packet[9] == 17:
        offset = (packet[0] & 15) * 4
        if offset < 20 or int.from_bytes(packet[6:8], "big") & 0x3FFF:
            return None
        origin, client = packet[12:16], packet[16:20]
    elif protocol == 0x86DD and len(packet) >= 40 and packet[6] == 17:
        offset = 40
        origin, client = packet[8:24], packet[24:40]
    else:
        return None
    port, _, size = struct.unpack_from("!HHH", packet, offset)
    if port != 53 or size < 20 or offset + size > len(packet):
        return None
    return str(ipaddress.ip_address(origin)), str(ipaddress.ip_address(client)), packet[offset + 8:offset + size]


class DnsEvidence:
    def __init__(self, enabled):
        self.capture = None
        self.buffer = bytearray()
        self.entries = {}
        self.next_start = 0 if enabled else float("inf")
        self.next_cleanup = 0
        self.endian = self.layout = None

    def read(self, lan, now):
        if self.capture is None or self.capture.poll() is not None:
            if now < self.next_start:
                return
            self.close()
            self.next_start = now + 60
            try:
                self.capture = subprocess.Popen(
                    ["tcpdump", "-i", "any", "-U", "-nn", "-s", "2048", "-w", "-", "udp and src port 53"],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                os.set_blocking(self.capture.stdout.fileno(), False)
            except OSError:
                self.close()
                return
        try:
            self.buffer.extend(os.read(self.capture.stdout.fileno(), 65536))
        except BlockingIOError:
            pass
        except OSError:
            self.close()
            return
        if now >= self.next_cleanup:
            self.next_cleanup = now + 30
            self.entries = {key: current for key, entries in self.entries.items()
                            if (current := {name: expiry for name, expiry in entries.items() if expiry > now})}
        if self.layout is None:
            if len(self.buffer) < 24:
                return
            magic = bytes(self.buffer[:4])
            self.endian = {b"\xd4\xc3\xb2\xa1": "<", b"\x4d\x3c\xb2\xa1": "<",
                           b"\xa1\xb2\xc3\xd4": ">", b"\xa1\xb2\x3c\x4d": ">"}.get(magic)
            if self.endian is None:
                self.close()
                return
            self.layout = struct.unpack_from(self.endian + "I", self.buffer, 20)[0] & 0xffff
            del self.buffer[:24]
        offset = 0
        while len(self.buffer) >= offset + 16:
            stamp, _, length, _ = struct.unpack_from(self.endian + "IIII", self.buffer, offset)
            if not 0 < length <= 2048:
                self.close()
                return
            start = offset + 16
            end = start + length
            if end > len(self.buffer):
                break
            self.record(bytes(self.buffer[start:end]), lan, now, stamp)
            offset = end
        del self.buffer[:offset]

    def record(self, packet, lan, now, stamp):
        if not now - 30 <= stamp <= now + 2:
            return
        try:
            reply = lan_reply(packet, self.layout)
            if reply is None:
                return
            origin, client, frame = reply
            client_address = ipaddress.ip_address(client)
            if origin not in lan.local or client in lan.local or not any(
                    client_address in network for network in lan.networks):
                return
            for address, name, ttl in dns_answers(frame):
                key = client, address
                if key not in self.entries and len(self.entries) >= MAX_KEYS:
                    continue
                entries = self.entries.setdefault(key, {})
                entries[name] = stamp + ttl
                if len(entries) > 16:
                    # Preserve ambiguity until the most recent evidence expires.
                    self.entries[key] = {"": max(entries.values())}
        except (ValueError, struct.error):
            return

    def lookup(self, client, address, now):
        names = [name for name, expires in self.entries.get((client, address), {}).items() if expires > now]
        return names[0] if len(names) == 1 and names[0] else None

    def close(self):
        if self.capture is not None:
            if self.capture.poll() is None:
                self.capture.terminate()
                try:
                    self.capture.wait(timeout=0.25)
                except subprocess.TimeoutExpired:
                    self.capture.kill()
                    self.capture.wait(timeout=0.25)
            self.capture.stdout.close()
        self.capture = None
        self.layout = None
        self.buffer.clear()

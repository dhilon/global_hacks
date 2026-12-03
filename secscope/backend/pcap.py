"""Minimal stdlib parser for classic libpcap AND pcapng files.

Extracts per-packet records (ts, IPs, ports, proto, TCP flags, payload bytes) and
reassembles TCP/UDP "streams" so the UI can Follow-a-Stream like Wireshark.
No third-party deps.
"""
import struct
from collections import OrderedDict

# link-layer types we can strip to reach IPv4
LT_ETHERNET, LT_NULL, LT_RAW, LT_SLL, LT_SLL2 = 1, 0, 101, 113, 276


def _l3_ipv4(pkt, linktype):
    if linktype == LT_ETHERNET:
        if len(pkt) < 14:
            return None
        return pkt[14:] if struct.unpack(">H", pkt[12:14])[0] == 0x0800 else None
    if linktype == LT_SLL:
        if len(pkt) < 16:
            return None
        return pkt[16:] if struct.unpack(">H", pkt[14:16])[0] == 0x0800 else None
    if linktype == LT_SLL2:
        if len(pkt) < 20:
            return None
        return pkt[20:] if struct.unpack(">H", pkt[0:2])[0] == 0x0800 else None
    if linktype == LT_NULL:
        return pkt[4:]
    if linktype == LT_RAW:
        return pkt
    return pkt[14:]  # best effort


# --------------------------------------------------------------------------
# raw frame readers -> list of (ts_seconds, frame_bytes), plus linktype
# --------------------------------------------------------------------------
def _read_pcap(data):
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        raise ValueError("not classic pcap")
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    off, frames = 24, []
    while off + 16 <= len(data):
        ts_sec, ts_usec, caplen, _orig = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        frame = data[off:off + caplen]
        off += caplen
        if len(frame) < caplen:
            break
        frames.append((ts_sec + ts_usec / 1e6, frame))
    return linktype, frames


def _read_pcapng(data):
    if data[:4] != b"\x0a\x0d\x0d\x0a":
        raise ValueError("not pcapng")
    # byte-order magic (0x1A2B3C4D) in the first SHB body, read as raw bytes:
    # on disk as 1a 2b 3c 4d => big-endian; as 4d 3c 2b 1a => little-endian.
    if data[8:12] == b"\x1a\x2b\x3c\x4d":
        endian = ">"
    elif data[8:12] == b"\x4d\x3c\x2b\x1a":
        endian = "<"
    else:
        raise ValueError("bad pcapng byte-order magic")
    U = lambda fmt, b: struct.unpack(endian + fmt, b)
    off, linktype, tsresol = 0, LT_ETHERNET, 1e6
    frames = []
    n = len(data)
    while off + 8 <= n:
        btype, blen = U("II", data[off:off + 8])
        if blen < 12 or off + blen > n:
            break
        body = data[off + 8:off + blen - 4]
        if btype == 0x00000001:  # Interface Description Block
            linktype = U("H", body[0:2])[0]
        elif btype == 0x00000006:  # Enhanced Packet Block
            _ifid, ts_hi, ts_lo, caplen, _orig = U("IIIII", body[0:20])
            ts = ((ts_hi << 32) | ts_lo) / tsresol
            frames.append((ts, body[20:20 + caplen]))
        elif btype == 0x00000003:  # Simple Packet Block
            caplen = U("I", body[0:4])[0]
            frames.append((0.0, body[4:4 + caplen]))
        off += blen
    return linktype, frames


# --------------------------------------------------------------------------
# packet dissection
# --------------------------------------------------------------------------
def parse(path):
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise ValueError("file too short")
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        linktype, frames, fmt = (*_read_pcapng(data), "pcapng")
    else:
        linktype, frames, fmt = (*_read_pcap(data), "pcap")

    packets = []
    for idx, (ts, frame) in enumerate(frames):
        l3 = _l3_ipv4(frame, linktype)
        if not l3 or len(l3) < 20 or (l3[0] >> 4) != 4:
            continue
        ihl = (l3[0] & 0x0F) * 4
        proto = l3[9]
        src = ".".join(str(b) for b in l3[12:16])
        dst = ".".join(str(b) for b in l3[16:20])
        l4 = l3[ihl:]
        rec = {"idx": idx, "ts": round(ts, 6), "src": src, "dst": dst,
               "proto": proto, "sport": None, "dport": None, "flags": "",
               "payload": b""}
        if proto == 6 and len(l4) >= 20:  # TCP
            sp, dp = struct.unpack(">HH", l4[:4])
            doff = (l4[12] >> 4) * 4
            fl = l4[13]
            flags = "".join(c for c, bit in
                            zip("FSRPAU", (0x01, 0x02, 0x04, 0x08, 0x10, 0x20)) if fl & bit)
            rec.update(sport=sp, dport=dp, flags=flags, payload=l4[doff:])
        elif proto == 17 and len(l4) >= 8:  # UDP
            sp, dp = struct.unpack(">HH", l4[:4])
            rec.update(sport=sp, dport=dp, payload=l4[8:])
        else:
            continue
        packets.append(rec)
    return {"format": fmt, "linktype": linktype, "packets": packets}


PROTO_NAME = {6: "TCP", 17: "UDP"}


def _stream_key(p):
    a = (p["src"], p["sport"])
    b = (p["dst"], p["dport"])
    lo, hi = sorted([a, b])
    return (p["proto"], lo, hi)


def summarize(parsed):
    pkts = parsed["packets"]
    from collections import Counter
    src_ips, dst_ips, tcp_ports, udp_ports = Counter(), Counter(), Counter(), Counter()
    streams = OrderedDict()
    for p in pkts:
        src_ips[p["src"]] += 1
        dst_ips[p["dst"]] += 1
        if p["proto"] == 6:
            tcp_ports[p["dport"]] += 1
        elif p["proto"] == 17:
            udp_ports[p["dport"]] += 1
        streams.setdefault(_stream_key(p), [])
        streams[_stream_key(p)].append(p)
    ts = [p["ts"] for p in pkts if p["ts"]]
    duration = round(max(ts) - min(ts), 3) if ts else 0
    return {
        "format": parsed["format"],
        "packets": len(pkts),
        "duration_sec": duration,
        "unique_src_ips": len(src_ips),
        "unique_dst_ips": len(dst_ips),
        "top_src_ips": src_ips.most_common(5),
        "top_dst_ips": dst_ips.most_common(5),
        "top_tcp_dst_ports": tcp_ports.most_common(8),
        "top_udp_dst_ports": udp_ports.most_common(8),
        "tcp_streams": sum(1 for k in streams if k[0] == 6),
        "stream_count": len(streams),
    }


def stream_list(parsed):
    """One row per conversation, in first-seen order."""
    streams = OrderedDict()
    for p in parsed["packets"]:
        k = _stream_key(p)
        s = streams.setdefault(k, {"packets": 0, "bytes": 0, "first_ts": p["ts"]})
        s["packets"] += 1
        s["bytes"] += len(p["payload"])
    out = []
    for i, (k, s) in enumerate(streams.items()):
        proto, (ip_a, pa), (ip_b, pb) = k
        out.append({
            "stream_id": i,
            "proto": PROTO_NAME.get(proto, str(proto)),
            "endpoint_a": f"{ip_a}:{pa}",
            "endpoint_b": f"{ip_b}:{pb}",
            "packets": s["packets"],
            "payload_bytes": s["bytes"],
            "first_ts": s["first_ts"],
        })
    return out


def _hexdump(data, base=0):
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        hex_part = f"{hex_part:<47}"
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + i:08x}  {hex_part}  {ascii_part}")
    return "\n".join(lines)


def follow_stream(parsed, stream_id):
    """Reassemble a conversation like Wireshark 'Follow TCP Stream'.

    Returns per-segment payloads tagged by direction (client = whoever sent the
    first byte-bearing packet), plus hex+ASCII dumps for each direction and the
    combined conversation.
    """
    # rebuild ordered stream map matching stream_list ids
    streams = OrderedDict()
    for p in parsed["packets"]:
        streams.setdefault(_stream_key(p), []).append(p)
    keys = list(streams.keys())
    if stream_id < 0 or stream_id >= len(keys):
        raise ValueError("stream_id out of range")
    pkts = sorted(streams[keys[stream_id]], key=lambda p: p["ts"])

    client = None
    segments = []
    client_buf, server_buf, combined = bytearray(), bytearray(), bytearray()
    for p in pkts:
        ep = (p["src"], p["sport"])
        if p["payload"]:
            if client is None:
                client = ep
            direction = "c2s" if ep == client else "s2c"
            segments.append({
                "dir": direction,
                "ts": p["ts"],
                "len": len(p["payload"]),
                "text": "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in p["payload"]),
                "hex": " ".join(f"{b:02x}" for b in p["payload"][:512]),
            })
            (client_buf if direction == "c2s" else server_buf).extend(p["payload"])
            combined.extend(p["payload"])
    proto, (ip_a, pa), (ip_b, pb) = keys[stream_id]
    return {
        "stream_id": stream_id,
        "proto": PROTO_NAME.get(proto, str(proto)),
        "client": f"{client[0]}:{client[1]}" if client else None,
        "endpoint_a": f"{ip_a}:{pa}",
        "endpoint_b": f"{ip_b}:{pb}",
        "packet_count": len(pkts),
        "segments": segments,
        "client_bytes": len(client_buf),
        "server_bytes": len(server_buf),
        "hexdump_client": _hexdump(bytes(client_buf)),
        "hexdump_server": _hexdump(bytes(server_buf)),
        "ascii_combined": "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in combined),
        "truncated": len(combined) > 200000,
    }

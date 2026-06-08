import ipaddress
import json
import struct
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parents[1] / "data" / "packets.json"


def mac(raw):
    return ":".join(f"{b:02x}" for b in raw)


def ipv4(raw):
    return str(ipaddress.IPv4Address(raw))


def iter_pcapng_packets(path):
    data = path.read_bytes()
    endian = "<"
    offset = 0
    while offset + 12 <= len(data):
        block_type = struct.unpack_from(endian + "I", data, offset)[0]
        if block_type == 0x0A0D0D0A:
            bom = data[offset + 8 : offset + 12]
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
        block_len = struct.unpack_from(endian + "I", data, offset + 4)[0]
        if block_len < 12 or offset + block_len > len(data):
            break
        if block_type == 6:
            cap_len = struct.unpack_from(endian + "I", data, offset + 20)[0]
            packet = data[offset + 28 : offset + 28 + cap_len]
            yield packet
        offset += block_len


def parse_packet(packet, number):
    if len(packet) < 14:
        return None
    result = {
        "no": number,
        "length": len(packet),
        "dst_mac": mac(packet[0:6]),
        "src_mac": mac(packet[6:12]),
        "ethertype": f"0x{struct.unpack('!H', packet[12:14])[0]:04x}",
    }
    etype = struct.unpack("!H", packet[12:14])[0]
    network_offset = 14
    if etype == 0x8100 and len(packet) >= 18:
        result["vlan_id"] = struct.unpack("!H", packet[14:16])[0] & 0x0FFF
        etype = struct.unpack("!H", packet[16:18])[0]
        result["inner_ethertype"] = f"0x{etype:04x}"
        network_offset = 18
    if etype == 0x0806 and len(packet) >= 42:
        arp = packet[network_offset : network_offset + 28]
        result["protocol"] = "ARP"
        result["arp"] = {
            "hardware_type": struct.unpack("!H", arp[0:2])[0],
            "protocol_type": f"0x{struct.unpack('!H', arp[2:4])[0]:04x}",
            "hardware_size": arp[4],
            "protocol_size": arp[5],
            "opcode": struct.unpack("!H", arp[6:8])[0],
            "sender_mac": mac(arp[8:14]),
            "sender_ip": ipv4(arp[14:18]),
            "target_mac": mac(arp[18:24]),
            "target_ip": ipv4(arp[24:28]),
        }
        return result
    if etype != 0x0800 or len(packet) < network_offset + 20:
        return result

    ip = packet[network_offset:]
    ihl = (ip[0] & 0x0F) * 4
    total_len = struct.unpack("!H", ip[2:4])[0]
    flags_offset = struct.unpack("!H", ip[6:8])[0]
    result["ip"] = {
        "version": ip[0] >> 4,
        "header_length": ihl,
        "dscp_ecn": f"0x{ip[1]:02x}",
        "total_length": total_len,
        "identification": struct.unpack("!H", ip[4:6])[0],
        "flags": (flags_offset >> 13) & 0x7,
        "more_fragments": bool(flags_offset & 0x2000),
        "dont_fragment": bool(flags_offset & 0x4000),
        "fragment_offset": flags_offset & 0x1FFF,
        "ttl": ip[8],
        "protocol": ip[9],
        "checksum": f"0x{struct.unpack('!H', ip[10:12])[0]:04x}",
        "src": ipv4(ip[12:16]),
        "dst": ipv4(ip[16:20]),
    }
    payload = ip[ihl:total_len]
    if ip[9] == 1 and len(payload) >= 8:
        result["protocol"] = "ICMP"
        result["icmp"] = {
            "type": payload[0],
            "code": payload[1],
            "checksum": f"0x{struct.unpack('!H', payload[2:4])[0]:04x}",
            "identifier": struct.unpack("!H", payload[4:6])[0],
            "sequence": struct.unpack("!H", payload[6:8])[0],
            "data_length": len(payload) - 8,
        }
    elif ip[9] == 6 and len(payload) >= 20:
        src_port, dst_port, seq, ack = struct.unpack("!HHII", payload[:12])
        header_len = (payload[12] >> 4) * 4
        flags = payload[13]
        flag_names = [
            name
            for bit, name in [
                (0x80, "CWR"),
                (0x40, "ECE"),
                (0x20, "URG"),
                (0x10, "ACK"),
                (0x08, "PSH"),
                (0x04, "RST"),
                (0x02, "SYN"),
                (0x01, "FIN"),
            ]
            if flags & bit
        ]
        options = []
        pos = 20
        while pos < header_len and pos < len(payload):
            kind = payload[pos]
            if kind == 0:
                break
            if kind == 1:
                pos += 1
                continue
            if pos + 1 >= len(payload):
                break
            size = payload[pos + 1]
            if size < 2 or pos + size > len(payload):
                break
            value = payload[pos + 2 : pos + size]
            if kind == 2 and len(value) == 2:
                options.append({"kind": "MSS", "value": struct.unpack("!H", value)[0]})
            elif kind == 3 and len(value) == 1:
                options.append({"kind": "Window Scale", "value": value[0]})
            elif kind == 4:
                options.append({"kind": "SACK Permitted", "value": True})
            pos += size
        result["protocol"] = "TCP"
        result["tcp"] = {
            "src_port": src_port,
            "dst_port": dst_port,
            "seq": seq,
            "ack": ack,
            "header_length": header_len,
            "flags": flag_names,
            "window": struct.unpack("!H", payload[14:16])[0],
            "checksum": f"0x{struct.unpack('!H', payload[16:18])[0]:04x}",
            "urgent_pointer": struct.unpack("!H", payload[18:20])[0],
            "data_length": max(0, len(payload) - header_len),
            "options": options,
        }
    elif ip[9] == 17 and len(payload) >= 8:
        src_port, dst_port, udp_len, checksum = struct.unpack("!HHHH", payload[:8])
        result["protocol"] = "UDP"
        result["udp"] = {
            "src_port": src_port,
            "dst_port": dst_port,
            "length": udp_len,
            "checksum": f"0x{checksum:04x}",
        }
        bootp = payload[8:]
        if {src_port, dst_port} == {67, 68} and len(bootp) >= 240:
            xid = struct.unpack("!I", bootp[4:8])[0]
            dhcp = {
                "transaction_id": f"0x{xid:08x}",
                "client_ip": ipv4(bootp[12:16]),
                "your_ip": ipv4(bootp[16:20]),
                "next_server_ip": ipv4(bootp[20:24]),
                "relay_ip": ipv4(bootp[24:28]),
                "client_mac": mac(bootp[28:34]),
                "options": {},
            }
            pos = 240
            while pos < len(bootp):
                code = bootp[pos]
                if code == 255:
                    break
                if code == 0:
                    pos += 1
                    continue
                if pos + 1 >= len(bootp):
                    break
                size = bootp[pos + 1]
                value = bootp[pos + 2 : pos + 2 + size]
                if code == 53 and value:
                    dhcp["message_type"] = value[0]
                elif code in (1, 3, 6, 54) and size % 4 == 0:
                    dhcp["options"][str(code)] = [
                        ipv4(value[i : i + 4]) for i in range(0, size, 4)
                    ]
                elif code == 51 and size == 4:
                    dhcp["options"]["51"] = struct.unpack("!I", value)[0]
                pos += 2 + size
            result["protocol"] = "DHCP"
            result["dhcp"] = dhcp
    return result


def parse_file(path):
    packets = []
    for number, raw in enumerate(iter_pcapng_packets(path), 1):
        parsed = parse_packet(raw, number)
        if parsed:
            packets.append(parsed)
    return packets


def main():
    result = {}
    for name in ["icmp.pcapng", "icmp_fragment.pcapng", "dhcp.pcapng", "arp.pcapng", "tcp.pcapng"]:
        result[name] = parse_file(ROOT / name)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Wrote {OUT}")
    for name, packets in result.items():
        counts = {}
        for packet in packets:
            protocol = packet.get("protocol", "OTHER")
            counts[protocol] = counts.get(protocol, 0) + 1
        print(name, len(packets), counts)


if __name__ == "__main__":
    main()

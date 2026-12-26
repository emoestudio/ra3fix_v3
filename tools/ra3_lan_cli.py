"""
RA3 LAN Dual-Machine CLI & UDP Wire Probe (Phase 3A & 3B Tool)
Runs on @luse (192.168.31.145) with ZERO GUI / ZERO focus stealing.
Implements RA3's exact 476-byte LAN UDP wire codec (sub_62E410):
  - Encode: for k in 0..N-1: wire_dw[k] = htonl(plain_dw[k] ^ ((0x38D9B7D4 - k * 0x7F39C50E) & 0xFFFFFFFF))
  - Decode: for k in 0..N-1: plain_dw[k] = ntohl(wire_dw[k]) ^ ((0x38D9B7D4 - k * 0x7F39C50E) & 0xFFFFFFFF)
"""
import argparse
import json
import socket
import struct
import sys
import time
from pathlib import Path

KEY_INIT = 0x38D9B7D4
KEY_STEP = 0x7F39C50E  # sub edi, 0x7F39C50E == add edi, 0x80C63AF2


def sage_crc(data: bytes, init: int = 0) -> int:
    """Exact RA3 sub_92F110 rolling checksum over payload[4:]."""
    crc = init & 0xFFFFFFFF
    for b in data:
        hib = (crc >> 31) & 1
        crc = ((crc << 1) + hib + b) & 0xFFFFFFFF
    return crc


def ra3_lan_decode(wire: bytes) -> bytes:
    n = len(wire) // 4
    out = bytearray(len(wire))
    key = KEY_INIT
    for k in range(n):
        (w,) = struct.unpack_from("!I", wire, k * 4)  # ntohl
        plain = w ^ key
        struct.pack_into("<I", out, k * 4, plain)
        key = (key - KEY_STEP) & 0xFFFFFFFF
    if len(wire) % 4:
        out[n * 4:] = wire[n * 4:]
    return bytes(out)


def ra3_lan_encode(plain: bytes) -> bytes:
    n = len(plain) // 4
    out = bytearray(len(plain))
    key = KEY_INIT
    for k in range(n):
        (p,) = struct.unpack_from("<I", plain, k * 4)
        w = p ^ key
        struct.pack_into("!I", out, k * 4, w)  # htonl
        key = (key - KEY_STEP) & 0xFFFFFFFF
    if len(plain) % 4:
        out[n * 4:] = plain[n * 4:]
    return bytes(out)


def extract_u16_strings(buf: bytes, min_len: int = 2) -> list[str]:
    res = []
    i = 0
    while i + 1 < len(buf):
        j = i
        chars = []
        while j + 1 < len(buf):
            ch = struct.unpack_from("<H", buf, j)[0]
            if 0x20 <= ch <= 0x7E or 0x4E00 <= ch <= 0x9FFF:
                chars.append(chr(ch))
                j += 2
            else:
                break
        if len(chars) >= min_len:
            res.append("".join(chars))
            i = j + 2
        else:
            i += 2
    return res


def decode_summary(wire: bytes) -> dict:
    plain = ra3_lan_decode(wire)
    dws = struct.unpack_from("<8I", plain, 0) if len(plain) >= 32 else ()
    u16s = extract_u16_strings(plain)
    ascii_s = "".join(chr(b) if 32 <= b < 127 else "." for b in plain[:96])
    return {
        "len": len(wire),
        "hdr_dws": [f"0x{x:08X}" for x in dws],
        "msg_type_guess": dws[1] if len(dws) > 1 else None,
        "u16_strings": u16s[:8],
        "ascii_head": ascii_s,
        "plain_hex": plain.hex(),
    }


def is_valid_rule_num_str(s: str, max_len: int = 11) -> bool:
    """Exact match for C++ IsValidRuleNumStr(s, 11)."""
    if not s or len(s) > max_len:
        return False
    has_digit = False
    has_dot = False
    for i, c in enumerate(s):
        if "0" <= c <= "9":
            has_digit = True
        elif c == ".":
            if has_dot:
                return False
            has_dot = True
        elif c in ("-", "+"):
            if i != 0:
                return False
        else:
            return False
    return has_digit


def cmd_listen(args):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.bind((args.bind_ip, args.port))
    sock.settimeout(0.5)

    packets = []
    valid_count = 0
    ext_rule_total = 0
    ext_rule_valid = 0
    t0 = time.monotonic()
    print(f"[ra3_lan_cli] Listening on {args.bind_ip}:{args.port} for {args.duration:.1f}s ...", flush=True)
    while time.monotonic() - t0 < args.duration:
        try:
            data, addr = sock.recvfrom(4096)
        except socket.timeout:
            continue
        ts = time.monotonic() - t0
        if len(data) == 48 and data[:8] == b"RA3EXTR1":
            ext_rule_total += 1
            seq, flags = struct.unpack_from("<II", data, 8)
            cheat = data[16:27].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            aicheat = data[28:39].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            orig_ip_bytes = data[40:44]
            orig_ip_u32, pkt_crc = struct.unpack_from("<II", data, 40)
            orig_ip_str = socket.inet_ntoa(orig_ip_bytes) if orig_ip_u32 != 0 else ""
            calc_crc = sage_crc(data[:44], 0)
            crc_ok = (pkt_crc == calc_crc)
            rules_ok = (seq > 0) and is_valid_rule_num_str(cheat, 11) and is_valid_rule_num_str(aicheat, 11)
            rec = {
                "t": round(ts, 3),
                "type": "RA3EXTR1",
                "src_ip": addr[0],
                "src_port": addr[1],
                "len": len(data),
                "seq": seq,
                "flags": flags,
                "disable_sw": bool(flags & 1),
                "corona_pve": bool(flags & 2),
                "scatter_ore": bool(flags & 4),
                "cheat_mult": cheat,
                "ai_cheat_mult": aicheat,
                "originator_ip": orig_ip_str,
                "crc_ok": crc_ok,
                "rules_ok": rules_ok,
                "pkt_crc": f"0x{pkt_crc:08X}",
                "calc_crc": f"0x{calc_crc:08X}",
            }
            packets.append(rec)
            if crc_ok and rules_ok:
                valid_count += 1
                ext_rule_valid += 1
            print(
                f"[+{ts:5.2f}s] {addr[0]}:{addr[1]} [RA3EXTR1] seq={seq} orig={orig_ip_str or addr[0]} sw={int(rec['disable_sw'])} pve={int(rec['corona_pve'])} ore={int(rec['scatter_ore'])} cheat={cheat} ai={aicheat} crc_ok={crc_ok} rules_ok={rules_ok}",
                flush=True,
            )
            continue
        dec = decode_summary(data)
        rec = {
            "t": round(ts, 3),
            "type": "RA3_LAN",
            "src_ip": addr[0],
            "src_port": addr[1],
            "wire_hex": data.hex(),
            **dec,
        }
        packets.append(rec)
        valid_count += 1
        print(
            f"[+{ts:5.2f}s] {addr[0]}:{addr[1]} len={len(data)} hdr={dec['hdr_dws'][:4]} u16={dec['u16_strings'][:4]}",
            flush=True,
        )
    sock.close()
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(packets, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[ra3_lan_cli] Done. Captured {len(packets)} packet(s) ({valid_count} valid, RA3EXTR1={ext_rule_valid}/{ext_rule_total}).", flush=True)
    if args.only_ext_rule:
        return 0 if ext_rule_valid > 0 else 2
    if ext_rule_total > 0 and ext_rule_valid == 0:
        return 2
    return 0 if valid_count > 0 else 2


def build_ext_rule_packet(seq: int, disable_sw: int, corona_pve: int, scatter_ore: int,
                          cheat_mult: str, ai_cheat_mult: str, originator_ip: str = "") -> bytes:
    if seq <= 0 or seq > 0xFFFFFFFF:
        raise ValueError(f"seq must be 1..0xFFFFFFFF, got {seq}")
    if not is_valid_rule_num_str(cheat_mult, 11):
        raise ValueError(f"invalid --cheat value '{cheat_mult}' (must match C++ IsValidRuleNumStr, <=11 chars)")
    if not is_valid_rule_num_str(ai_cheat_mult, 11):
        raise ValueError(f"invalid --ai-cheat value '{ai_cheat_mult}' (must match C++ IsValidRuleNumStr, <=11 chars)")
    orig_bytes = b"\x00\x00\x00\x00"
    if originator_ip and originator_ip != "0.0.0.0":
        try:
            orig_bytes = socket.inet_aton(originator_ip)
        except OSError as exc:
            raise ValueError(f"invalid originator IP '{originator_ip}': {exc}") from exc
    flags = (1 if disable_sw else 0) | (2 if corona_pve else 0) | (4 if scatter_ore else 0)
    c_b = cheat_mult.encode("ascii").ljust(12, b"\x00")
    a_b = ai_cheat_mult.encode("ascii").ljust(12, b"\x00")
    body = b"RA3EXTR1" + struct.pack("<II", seq & 0xFFFFFFFF, flags) + c_b + a_b + orig_bytes
    if len(body) != 44:
        raise RuntimeError(f"unexpected RA3EXTR1 body length: {len(body)}")
    crc = sage_crc(body, 0)
    return body + struct.pack("<I", crc)


def cmd_ext_rule(args):
    if args.repeat < 1:
        print("Error: --repeat must be >= 1", file=sys.stderr)
        return 1
    if args.interval < 0:
        print("Error: --interval must be >= 0", file=sys.stderr)
        return 1
    try:
        pkt = build_ext_rule_packet(
            args.seq, args.disable_sw, args.pve, args.scatter_ore, args.cheat, args.ai_cheat,
            originator_ip=args.src_ip,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    if args.src_port > 0:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.src_ip, args.src_port))
    bound_port = sock.getsockname()[1]
    for i in range(args.repeat):
        sock.sendto(pkt, (args.dst_ip, args.dst_port))
        print(
            f"[ra3_lan_cli] Sent RA3EXTR1 #{i+1}/{args.repeat} ({len(pkt)}B) seq={args.seq} "
            f"sw={args.disable_sw} pve={args.pve} ore={args.scatter_ore} cheat={args.cheat} ai={args.ai_cheat} "
            f"{args.src_ip}:{bound_port} -> {args.dst_ip}:{args.dst_port}",
            flush=True,
        )
        if i + 1 < args.repeat:
            time.sleep(args.interval)
    sock.close()
    return 0


def cmd_announce_peer(args):
    """Clone a captured RA3 LAN peer packet, replace UTF-16LE nickname, re-encode, and broadcast."""
    if args.repeat < 1:
        print("Error: --repeat must be >= 1", file=sys.stderr)
        return 1
    if args.interval < 0:
        print("Error: --interval must be >= 0", file=sys.stderr)
        return 1
    cap = json.loads(Path(args.capture).read_text(encoding="utf-8"))
    if not cap:
        print("Empty capture file", file=sys.stderr)
        return 1
    chosen = None
    for pkt in cap:
        if args.old_nick in pkt.get("u16_strings", []):
            chosen = pkt
            break
    if not chosen:
        chosen = cap[0]
    plain = bytearray(bytes.fromhex(chosen["plain_hex"]))
    old_b = args.old_nick.encode("utf-16le")
    new_b = args.new_nick.encode("utf-16le")
    idx = plain.find(old_b)
    if idx >= 0:
        # Pad/truncate to same fixed buffer region safely
        end_null = plain.find(b"\x00\x00", idx)
        if end_null < 0 or end_null - idx > 64:
            end_null = idx + len(old_b)
        max_len = max(len(old_b), end_null - idx)
        repl = (new_b + b"\x00\x00" * 32)[:max_len]
        plain[idx:idx + max_len] = repl
        print(f"[ra3_lan_cli] Replaced UTF-16LE '{args.old_nick}' -> '{args.new_nick}' at offset 0x{idx:X}")
    else:
        print(f"[ra3_lan_cli] Warning: '{args.old_nick}' not found in plain payload; sending unmodified clone")

    # Recompute exact RA3 sub_92F110 checksum in plain[0:4]
    new_crc = sage_crc(bytes(plain[4:]), 0)
    struct.pack_into("<I", plain, 0, new_crc)
    print(f"[ra3_lan_cli] Recomputed SAGE CRC32 = 0x{new_crc:08X}")

    wire = ra3_lan_encode(bytes(plain))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.bind((args.src_ip, args.src_port))
    for i in range(args.repeat):
        sock.sendto(wire, (args.dst_ip, args.dst_port))
        print(f"[ra3_lan_cli] Sent #{i+1}/{args.repeat} ({len(wire)}B) {args.src_ip}:{args.src_port} -> {args.dst_ip}:{args.dst_port}", flush=True)
        if i + 1 < args.repeat:
            time.sleep(args.interval)
    sock.close()
    return 0


def main():
    ap = argparse.ArgumentParser(description="RA3 LAN Dual-Machine CLI & Wire Codec Tool")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_l = sub.add_parser("listen")
    p_l.add_argument("--bind-ip", default="0.0.0.0")
    p_l.add_argument("--port", type=int, default=None, help="UDP port (default: 18095 with --only-ext-rule, else 8086)")
    p_l.add_argument("--duration", type=float, default=15.0)
    p_l.add_argument("--out", default="TEST_RESULTS/phase3a_lan_capture.json")
    p_l.add_argument("--only-ext-rule", action="store_true")

    p_a = sub.add_parser("announce-peer")
    p_a.add_argument("--capture", required=True)
    p_a.add_argument("--old-nick", default="always2666")
    p_a.add_argument("--new-nick", default="LusePeer01")
    p_a.add_argument("--src-ip", default="192.168.31.145")
    p_a.add_argument("--src-port", type=int, default=8086)
    p_a.add_argument("--dst-ip", default="192.168.31.255")
    p_a.add_argument("--dst-port", type=int, default=8086)
    p_a.add_argument("--repeat", type=int, default=5)
    p_a.add_argument("--interval", type=float, default=0.8)

    p_e = sub.add_parser("ext-rule")
    p_e.add_argument("--seq", type=int, default=1)
    p_e.add_argument("--disable-sw", type=int, default=0)
    p_e.add_argument("--pve", type=int, default=0)
    p_e.add_argument("--scatter-ore", type=int, default=0)
    p_e.add_argument("--cheat", default="1.0")
    p_e.add_argument("--ai-cheat", default="-1.0")
    p_e.add_argument("--src-ip", default="192.168.31.145")
    p_e.add_argument("--src-port", type=int, default=0)
    p_e.add_argument("--dst-ip", default="192.168.31.255")
    p_e.add_argument("--dst-port", type=int, default=18095)
    p_e.add_argument("--repeat", type=int, default=3)
    p_e.add_argument("--interval", type=float, default=0.5)

    args = ap.parse_args()
    if args.cmd == "listen":
        if args.port is None:
            args.port = 18095 if args.only_ext_rule else 8086
        sys.exit(cmd_listen(args))
    elif args.cmd == "announce-peer":
        sys.exit(cmd_announce_peer(args))
    elif args.cmd == "ext-rule":
        sys.exit(cmd_ext_rule(args))


if __name__ == "__main__":
    main()

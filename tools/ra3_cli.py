"""
RA3Fix v4.2 Unified CLI Controller (Local & WinRM Remote)
Drives RA3 via RA3Apt_cmd.txt and verifies real execution receipts via RA3Fix_status.json
using unique per-batch IDs (never relying on .done claim files as completion evidence).
"""
import argparse
import base64
import json
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

DEFAULT_LOCAL_DATA = r"D:\Games\Red Alert 3\Data"
DEFAULT_REMOTE_DATA = r"C:\Games\Red Alert 3\Data"
_RULE_NUM_RE = re.compile(r"^-?\d+(\.\d+)?$")


def _ps_sq(val: str) -> str:
    """Escape a string for safe inclusion inside a single-quoted PowerShell literal."""
    return val.replace("'", "''")


def _winrm_ps(machine: str, script: str, timeout: float = 30.0) -> str:
    safe_machine = _ps_sq(machine)
    full_script = "$ErrorActionPreference = 'Stop';\n" + script
    b64 = base64.b64encode(full_script.encode("utf-16le")).decode("ascii")
    wrapper = (
        f"$ErrorActionPreference = 'Stop'; "
        f"$S = \"$env:USERPROFILE\\.agents\\skills\\winrm-remote-toolkit\\scripts\"; "
        f"$sess = & \"$S\\cred-session.ps1\" -MachineName '{safe_machine}'; "
        f"if (-not $sess) {{ throw 'Failed to create WinRM session' }}; "
        f"try {{ Invoke-Command -Session $sess -ErrorAction Stop -ScriptBlock {{ "
        f"param($enc) $ErrorActionPreference = 'Stop'; "
        f"$txt = [System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($enc)); "
        f"Invoke-Expression $txt }} -ArgumentList '{b64}' }} "
        f"finally {{ Remove-PSSession $sess -ErrorAction SilentlyContinue }}"
    )
    res = subprocess.run(
        ["pwsh", "-NoProfile", "-Command", wrapper],
        capture_output=True,
        text=True,
        timeout=max(2.0, timeout),
    )
    if res.returncode != 0:
        raise RuntimeError(f"WinRM ({machine}) failed rc={res.returncode}: {res.stderr.strip()}")
    return res.stdout


def read_status(data_dir: str, remote: str | None, timeout: float = 15.0) -> dict | None:
    status_path = f"{data_dir}\\RA3Fix_status.json"
    if not remote:
        p = Path(status_path)
        if not p.exists():
            return None
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return None
    sp = _ps_sq(status_path)
    out = _winrm_ps(
        remote,
        f"if (Test-Path -LiteralPath '{sp}') {{ Get-Content -Raw -Encoding UTF8 -LiteralPath '{sp}' }}",
        timeout=timeout,
    ).strip()
    if not out:
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return None


def write_apt_cmd(data_dir: str, remote: str | None, lines: list[str], timeout: float = 15.0) -> None:
    payload = "\r\n".join(lines) + "\r\n"
    try:
        raw = payload.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"AptCli lines must be ASCII: {exc}") from exc
    if len(raw) >= 16384:
        raise ValueError(f"AptCli payload too large ({len(raw)} bytes >= 16384B queue limit)")
    tag = f"{os.getpid()}.{uuid.uuid4().hex[:8]}"
    cmd_path = f"{data_dir}\\RA3Apt_cmd.txt"
    tmp_path = f"{data_dir}\\RA3Apt_cmd.txt.stage.{tag}"
    if not remote:
        Path(tmp_path).write_bytes(raw)
        os.replace(tmp_path, cmd_path)
        return
    b64 = base64.b64encode(raw).decode("ascii")
    tp = _ps_sq(tmp_path)
    cp = _ps_sq(cmd_path)
    remote_script = (
        f"[IO.File]::WriteAllBytes('{tp}', [Convert]::FromBase64String('{b64}'));\n"
        f"if (-not ('RA3AtomicMove' -as [type])) {{\n"
        f"  Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; "
        f"public static class RA3AtomicMove {{ [DllImport(\"kernel32.dll\", SetLastError=true, CharSet=CharSet.Unicode)] "
        f"public static extern bool MoveFileExW(string src, string dst, int flags); }}'\n"
        f"}}\n"
        f"if (-not [RA3AtomicMove]::MoveFileExW('{tp}', '{cp}', 1)) {{\n"
        f"  $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error();\n"
        f"  throw \"MoveFileExW failed err=$err\"\n"
        f"}}"
    )
    _winrm_ps(remote, remote_script, timeout=timeout)


def send_and_wait(data_dir: str, remote: str | None, lines: list[str], timeout: float = 10.0) -> dict:
    batch_id = f"cli_{os.getpid()}_{uuid.uuid4().hex[:10]}"
    deadline = time.monotonic() + timeout
    rem = max(2.0, deadline - time.monotonic())
    write_apt_cmd(data_dir, remote, [f"BATCH {batch_id}"] + lines, timeout=min(15.0, rem))
    while time.monotonic() < deadline:
        time.sleep(0.35)
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        st = read_status(data_dir, remote, timeout=min(15.0, max(2.0, rem)))
        if st and st.get("lastCmdId") == batch_id:
            return st
    raise TimeoutError(f"Timed out waiting for RA3Fix_status.json lastCmdId={batch_id} (remote={remote or 'local'})")


def _norm_bool_str(val: str) -> str:
    s = (val or "").strip().lower()
    if s in ("1", "true", "on", "yes"):
        return "1"
    if s in ("0", "false", "off", "no"):
        return "0"
    return s


def _num_eq(live_str: str, req_str: str) -> bool:
    try:
        return abs(float(live_str) - float(req_str)) < 1e-4
    except Exception:
        return (live_str or "").strip() == (req_str or "").strip()


def _run(args: argparse.Namespace) -> int:
    data_dir = args.data_dir or (DEFAULT_REMOTE_DATA if args.remote else DEFAULT_LOCAL_DATA)

    if args.cmd == "status":
        st = send_and_wait(data_dir, args.remote, ["STATUS"], timeout=args.timeout) if args.refresh else read_status(data_dir, args.remote)
        if not st:
            print(json.dumps({"error": "RA3Fix_status.json not found"}, ensure_ascii=False))
            return 2
        print(json.dumps(st, indent=2, ensure_ascii=False))
        if args.refresh and st.get("lastCmdResult") != "ok":
            return 1
        return 0

    if args.cmd == "apt":
        for ln in args.lines:
            if "\r" in ln or "\n" in ln:
                raise ValueError("User-supplied apt lines must not contain embedded newlines")
            if ln.lstrip().startswith("BATCH "):
                raise ValueError("User-supplied apt lines must not start with reserved 'BATCH ' header")
        st = send_and_wait(data_dir, args.remote, args.lines, timeout=args.timeout)
        print(json.dumps(st, indent=2, ensure_ascii=False))
        return 0 if st.get("lastCmdResult") == "ok" else 1

    if args.cmd == "extrule":
        if args.reset:
            if any(x is not None for x in (args.sw, args.pve, args.ore, args.cheat, args.ai_cheat)):
                print(json.dumps({"error": "--reset cannot be combined with rule flags"}, ensure_ascii=False))
                return 2
            line = "EXTRULE RESET"
            expected = {"sw": "0", "pve": "0", "ore": "0", "cheat": "1.0", "aiCheat": "-1.0"}
        else:
            parts = []
            expected = {}
            if args.sw is not None:
                parts.append(f"SW={args.sw}")
                expected["sw"] = str(args.sw)
            if args.pve is not None:
                parts.append(f"PVE={args.pve}")
                expected["pve"] = str(args.pve)
            if args.ore is not None:
                parts.append(f"Ore={args.ore}")
                expected["ore"] = str(args.ore)
            if args.cheat is not None:
                if not _RULE_NUM_RE.match(args.cheat) or len(args.cheat) > 11:
                    raise ValueError(f"Invalid --cheat value: {args.cheat!r}")
                parts.append(f"Cheat={args.cheat}")
                expected["cheat"] = args.cheat
            if args.ai_cheat is not None:
                if not _RULE_NUM_RE.match(args.ai_cheat) or len(args.ai_cheat) > 11:
                    raise ValueError(f"Invalid --ai-cheat value: {args.ai_cheat!r}")
                parts.append(f"AICheat={args.ai_cheat}")
                expected["aiCheat"] = args.ai_cheat
            if not parts:
                print(json.dumps({"error": "specify --reset or at least one rule flag"}, ensure_ascii=False))
                return 2
            line = "EXTRULE " + " ".join(parts)

        before = read_status(data_dir, args.remote, timeout=min(10.0, args.timeout))
        prev_pid = before.get("pid") if before else None
        prev_seq = int(before.get("extRule", {}).get("seq", 0)) if before else 0

        st = send_and_wait(data_dir, args.remote, [line, "SLEEP 200", "STATUS"], timeout=args.timeout)
        print(json.dumps(st, indent=2, ensure_ascii=False))
        er = st.get("extRule", {})
        seq = int(er.get("seq", 0))
        app_seq = int(er.get("appliedSeq", 0))
        seq_ok = (seq > prev_seq) or (prev_pid is not None and st.get("pid") != prev_pid and seq > 0)
        vals_ok = True
        for k, v in expected.items():
            live_v = str(er.get(k, ""))
            if k in ("sw", "pve", "ore"):
                if _norm_bool_str(live_v) != _norm_bool_str(v):
                    vals_ok = False
            else:
                if not _num_eq(live_v, v):
                    vals_ok = False
        ok = (
            st.get("lastCmdResult") == "ok"
            and bool(er.get("liveOk"))
            and seq > 0
            and seq == app_seq
            and seq_ok
            and vals_ok
        )
        return 0 if ok else 1

    if args.cmd == "wait-frame":
        deadline = time.monotonic() + args.timeout
        last = None
        last_pid = None
        last_tick = None
        last_advance_at = 0.0
        stale_limit = max(5.0, args.poll * 3.0)
        while time.monotonic() < deadline:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            st = read_status(data_dir, args.remote, timeout=min(15.0, max(2.0, rem)))
            if st:
                now_mono = time.monotonic()
                pid = st.get("pid")
                tick = st.get("tickMs")
                tick_advanced = False
                if last_pid is None or pid != last_pid:
                    last_pid, last_tick = pid, tick
                    last_advance_at = 0.0
                elif tick is not None and last_tick is not None:
                    delta = (int(tick) - int(last_tick)) & 0xFFFFFFFF
                    if 0 < delta < 0x80000000:
                        last_tick = tick
                        last_advance_at = now_mono
                        tick_advanced = True
                fresh_live = (last_advance_at > 0.0) and ((now_mono - last_advance_at) <= stale_limit)
                last = st
                fr = int(st.get("frame", 0))
                ds = int(st.get("desync", 0))
                print(
                    f"[ra3_cli] {args.remote or 'local'} pid={pid} tick={tick} fresh={int(fresh_live)} adv={int(tick_advanced)} "
                    f"mode={st.get('mode')} frame={fr}/{args.target} desync={ds} "
                    f"theLan={st.get('theLan')} theNet={st.get('theNetwork')}",
                    flush=True,
                )
                if fresh_live and ds > 0:
                    print(json.dumps(st, indent=2, ensure_ascii=False))
                    return 3
                if fresh_live and tick_advanced and fr >= args.target:
                    print(json.dumps(st, indent=2, ensure_ascii=False))
                    return 0
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            time.sleep(min(args.poll, rem))
        if last:
            print(json.dumps(last, indent=2, ensure_ascii=False))
        return 2

    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="RA3Fix v4.2 Unified CLI Controller")
    ap.add_argument("--remote", default=None, help="WinRM machine name (e.g. TS-ASTATION); omit for local")
    ap.add_argument("--data-dir", default=None, help="Override RA3 Data directory")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("status", help="Read live RA3Fix_status.json (optionally trigger fresh STATUS)")
    p_st.add_argument("--refresh", action="store_true", help="Send STATUS command and wait for receipt")
    p_st.add_argument("--timeout", type=float, default=12.0)

    p_apt = sub.add_parser("apt", help="Send one or more AptCli lines and wait for execution receipt")
    p_apt.add_argument("lines", nargs="+", help="AptCli lines (e.g. 'CallGameFunction|%%StartGame')")
    p_apt.add_argument("--timeout", type=float, default=12.0)

    p_ext = sub.add_parser("extrule", help="Apply & verify Corona extended rules in lobby")
    p_ext.add_argument("--reset", action="store_true")
    p_ext.add_argument("--sw", type=int, choices=[0, 1], default=None)
    p_ext.add_argument("--pve", type=int, choices=[0, 1], default=None)
    p_ext.add_argument("--ore", type=int, choices=[0, 1], default=None)
    p_ext.add_argument("--cheat", default=None)
    p_ext.add_argument("--ai-cheat", default=None)
    p_ext.add_argument("--timeout", type=float, default=12.0)

    p_wf = sub.add_parser("wait-frame", help="Wait until live frame >= target (verifies liveness + desync=0)")
    p_wf.add_argument("--target", type=int, required=True)
    p_wf.add_argument("--timeout", type=float, default=300.0)
    p_wf.add_argument("--poll", type=float, default=3.0)

    args = ap.parse_args()
    try:
        return _run(args)
    except (TimeoutError, subprocess.TimeoutExpired) as exc:
        print(json.dumps({"error": f"timeout: {exc}"}, ensure_ascii=False))
        return 2
    except (RuntimeError, ValueError, OSError) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    sys.exit(main())

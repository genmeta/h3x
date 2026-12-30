#!/usr/bin/env python3
"""Flash and validate the built firmware over a serial port."""
import json
from pathlib import Path
import subprocess
import sys
import time

import serial
from esptool.reset import HardReset

root = Path(__file__).resolve().parents[1]
chip = sys.argv[3] if len(sys.argv) == 4 else "esp32c6"
targets = {"esp32c6": "riscv32imac-esp-espidf", "esp32s3": "xtensa-esp32s3-espidf"}
if len(sys.argv) not in (3, 4) or sys.argv[1] not in ("dependencies", "echo", "wifi") or chip not in targets:
    raise SystemExit("usage: python tools/flash.py [dependencies|echo|wifi] PORT [esp32c6|esp32s3]")
binary, port = sys.argv[1:3]
target = root / "target" / targets[chip] / "debug"
if binary == "wifi":
    target = root / "target/wifi" / targets[chip] / "release"
elf = target / binary
builds = list((target / "build").glob("esp-idf-sys*/**/out/build/flasher_args.json"))
if not elf.is_file() or not builds:
    raise SystemExit(f"build the firmware with tools/build.py first, selecting {chip}")
sdk_build = max(builds, key=lambda p: p.stat().st_mtime).parent
flash_args = json.loads((sdk_build / "flasher_args.json").read_text())
if flash_args["extra_esptool_args"]["chip"] != chip:
    raise SystemExit(f"SDK build does not target {chip}")
output = root / "target/hardware" / chip
output.mkdir(parents=True, exist_ok=True)
image = output / f"{binary}.bin"
esptool = [sys.executable, "-m", "esptool", "--chip", chip]
subprocess.run(esptool + ["elf2image", "--flash_size", flash_args["flash_settings"]["flash_size"],
                          "-o", str(image), str(elf)], check=True)
command = esptool + ["--port", port, "--baud", "921600", "--after", "no_reset",
                     "write_flash"] + flash_args["write_flash_args"]
for offset, file in flash_args["flash_files"].items():
    path = image if offset == flash_args["app"]["offset"] else sdk_build / file
    command += [offset, str(path)]
print(f"Flashing {binary} to {chip} on {port}", flush=True)
with (output / f"{binary}-flash.log").open("w") as log:
    subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, check=True)

markers = ["PASS: Tokio UDP loopback", "PASS: qtls QUIC TLS handshake"] if binary == "dependencies" else [
    "PASS: pointer-sized counters wrap and preserve sampled deltas",
    "PASS: qudp datagram boundaries, truncation and buffer reuse",
    "PASS: verified QUIC handshake", "PASS: bidirectional echo"]
if binary == "wifi":
    markers = ["LAMP: GPIO6 initialized off", "READY: SoftAP HTTP/3 provisioning", "READY: Wi-Fi firmware running",
               "READY: HTTP/3 init.device.dhttp.net and walle.lamp.dhttp.net"]
else:
    markers += ["Returned from app_main()"]
captured = b""
ready_at = None
with serial.Serial(port, 115200, timeout=0.5) as monitor, (output / f"{binary}.txt").open("wb") as log:
    monitor.dtr = False
    monitor.rts = False
    HardReset(monitor, uses_usb=chip == "esp32c6")()
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        chunk = monitor.read(monitor.in_waiting or 1)
        captured += chunk
        log.write(chunk)
        log.flush()
        print(chunk.decode(errors="replace"), end="", flush=True)
        if any(error in captured for error in [b"Guru Meditation Error", b"panicked at", b"abort() was called"]):
            raise SystemExit(f"{chip} firmware crashed; see the captured serial log")
        if all(marker.encode() in captured for marker in markers):
            if binary == "wifi":
                if b"heap DDNS starting:" in captured.partition(b"NETWORK: time synchronized")[0]:
                    raise SystemExit(f"{chip} started DDNS before SNTP synchronization")
                if ready_at is None:
                    ready_at = time.monotonic()
                if time.monotonic() - ready_at < 5:
                    continue
                print(f"PASS: wifi firmware ready on {chip} hardware", flush=True)
            else:
                print(f"PASS: {binary} firmware completed on {chip} hardware", flush=True)
            break
    else:
        missing = [marker for marker in markers if marker.encode() not in captured]
        raise SystemExit(f"{chip} validation timed out; missing: {missing}")

"""Native LAN Device Discovery, OUI Vendor Lookup, and Security Analysis."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import ipaddress
import json
import logging
import os
import platform
import re
import socket
import struct
import subprocess
from typing import Any
import uuid

from app.db.database import DBWrapper, ensure_org_defaults
from app.modules.logging_service import record_security_event
from app.modules.notifications import emit_notification

logger = logging.getLogger("sentinelwaf.lan_scanner")

# Common TCP ports checked ONLY when the user runs an explicit authorized port inspection on a device.
TARGET_INSPECTION_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
    1433, 3306, 3389, 4444, 5432, 5900, 8000, 8080, 8443,
)

SUSPICIOUS_PORTS: dict[int, str] = {
    21: "FTP (unencrypted file transfer)",
    22: "SSH (remote shell access)",
    23: "Telnet (insecure plaintext remote shell)",
    135: "MSRPC (Windows RPC endpoint mapper)",
    139: "NetBIOS Session Service",
    445: "SMB (file sharing / lateral movement target)",
    1433: "Microsoft SQL Server",
    3306: "MySQL Database",
    3389: "RDP (Remote Desktop Protocol)",
    4444: "Common reverse shell / Metasploit default port",
    5900: "VNC remote desktop",
    8080: "HTTP alternate / proxy service",
}

# Verified IEEE OUI prefix registry (uppercase XX:XX:XX -> vendor).
OUI_VENDORS: dict[str, str] = {
    "00:05:69": "VMware",
    "00:0C:29": "VMware",
    "00:15:5D": "Microsoft Hyper-V",
    "00:1A:11": "Google",
    "00:1B:63": "Apple",
    "00:1C:42": "Parallels",
    "00:1D:D8": "Microsoft",
    "00:1E:C2": "Apple",
    "00:21:6A": "Intel",
    "00:22:48": "Microsoft",
    "00:23:12": "Apple",
    "00:24:D7": "Intel",
    "00:25:00": "Apple",
    "00:25:90": "Super Micro",
    "00:26:B9": "Dell",
    "00:50:56": "VMware",
    "00:E0:4C": "Realtek",
    "04:03:D6": "Nintendo",
    "08:00:27": "Oracle VirtualBox",
    "0C:8B:FD": "Intel",
    "10:DD:B1": "Apple",
    "14:7D:DA": "Apple",
    "18:31:BF": "ASUSTek",
    "18:B4:30": "Nest / Google",
    "1C:1B:0D": "Giga-Byte",
    "20:DF:B9": "Google",
    "24:0A:C4": "Espressif (IoT)",
    "24:5E:BE": "QNAP",
    "28:6A:BA": "Apple",
    "28:CD:C1": "Raspberry Pi",
    "2C:F0:5D": "Micro-Star (MSI)",
    "30:AE:A4": "Espressif (IoT)",
    "34:36:3B": "Apple",
    "38:F9:D3": "Apple",
    "3C:22:FB": "Apple",
    "3C:5A:B4": "Google",
    "40:B0:76": "ASUSTek",
    "44:65:0D": "Amazon",
    "48:2C:A0": "Xiaomi",
    "4C:CC:6A": "Micro-Star (MSI)",
    "50:C7:BF": "TP-Link",
    "54:27:1E": "AzureWave",
    "58:CB:52": "Google",
    "5C:CF:7F": "Espressif (IoT)",
    "60:01:94": "Espressif (IoT)",
    "60:38:E0": "Belkin",
    "64:16:66": "Nest / Google",
    "68:54:FD": "Amazon",
    "6C:2B:59": "Dell",
    "70:85:C2": "ASRock",
    "74:DA:38": "Edimax",
    "78:4F:43": "Apple",
    "7C:2E:BD": "Google",
    "80:E6:50": "Apple",
    "84:38:35": "Apple",
    "84:F3:EB": "Espressif (IoT)",
    "88:66:5A": "Apple",
    "8C:85:90": "Apple",
    "90:9F:33": "D-Link",
    "94:E9:79": "Liteon",
    "98:01:A7": "Apple",
    "9C:B6:D0": "Rivet / Killer Networking",
    "A0:99:9B": "Apple",
    "A4:5E:60": "Apple",
    "A4:77:33": "Google",
    "A8:60:B6": "Apple",
    "AC:BC:32": "Apple",
    "B0:BE:76": "TP-Link",
    "B4:2E:99": "Giga-Byte",
    "B8:27:EB": "Raspberry Pi",
    "BC:92:6B": "Apple",
    "C0:25:E9": "TP-Link",
    "C4:4F:33": "Espressif (IoT)",
    "C8:2A:14": "Apple",
    "CC:50:E3": "Espressif (IoT)",
    "D0:73:D5": "LIFX (IoT)",
    "D4:3D:7E": "Micro-Star (MSI)",
    "D8:3A:DD": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E0:5F:45": "Apple",
    "E4:5F:01": "Raspberry Pi",
    "E8:4E:06": "EDUP / Realtek",
    "EC:FA:BC": "Espressif (IoT)",
    "F0:18:98": "Apple",
    "F4:5C:89": "Apple",
    "F8:FF:C2": "Apple",
    "FC:EC:DA": "Ubiquiti",
    "00:17:88": "Philips Lighting (IoT)",
    "00:1E:58": "D-Link",
    "00:24:01": "D-Link",
    "00:90:4C": "Epigram / Broadcom",
    "2C:30:33": "Netgear",
    "4C:ED:FB": "ASUSTek",
    "70:4F:57": "TP-Link",
    "74:AC:B9": "Ubiquiti",
    "80:2A:A8": "Ubiquiti",
    "8C:3B:AD": "Netgear",
    "A0:40:A0": "Netgear",
    "B0:39:56": "Netgear",
    "C0:56:27": "Belkin",
    "D8:0D:17": "TP-Link",
    "E4:F0:42": "Google",
    "F0:9F:C2": "Ubiquiti",
    "34:97:F6": "ASUSTek",
    "10:FE:ED": "TP-Link",
    "50:3E:AA": "TP-Link",
    "64:70:02": "TP-Link",
    "98:DA:C4": "TP-Link",
    "C4:E9:84": "TP-Link",
    "F4:F2:6D": "TP-Link",
    "20:4E:7F": "Netgear",
    "44:94:FC": "Netgear",
    "84:1B:5E": "Netgear",
    "9C:3D:CF": "Netgear",
    "00:09:5B": "Netgear",
    "00:14:6C": "Netgear",
    "00:1F:33": "Netgear",
    "00:26:F2": "Netgear",
    "00:18:E7": "Cameo / D-Link",
    "1C:7E:E5": "D-Link",
    "28:10:7B": "D-Link",
    "C8:BE:19": "D-Link",
    "00:1B:11": "D-Link",
    "00:1C:F0": "D-Link",
    "00:21:91": "D-Link",
    "00:22:B0": "D-Link",
    "00:26:5A": "D-Link",
    "14:D6:4D": "D-Link",
    "00:15:E9": "D-Link",
    "78:54:2E": "D-Link",
    "BC:F6:85": "D-Link",
    "00:19:E3": "Apple",
    "00:21:E9": "Apple",
    "04:0C:CE": "Apple",
    "04:15:52": "Apple",
    "04:DB:56": "Apple",
    "04:E5:36": "Apple",
    "04:F7:E4": "Apple",
    "10:40:F3": "Apple",
    "10:9A:DD": "Apple",
    "14:10:9F": "Apple",
    "14:5A:05": "Apple",
    "18:E7:F4": "Apple",
    "1C:AB:A7": "Apple",
    "20:78:F0": "Apple",
    "20:C9:D0": "Apple",
    "24:A0:74": "Apple",
    "24:AB:81": "Apple",
    "28:37:37": "Apple",
    "28:CF:DA": "Apple",
    "28:E0:2C": "Apple",
    "28:F0:76": "Apple",
    "34:15:9E": "Apple",
    "38:CA:DA": "Apple",
    "40:30:04": "Apple",
    "40:6C:8F": "Apple",
    "44:2A:60": "Apple",
    "48:43:7C": "Apple",
    "48:60:BC": "Apple",
    "4C:8D:79": "Apple",
    "54:26:96": "Apple",
    "58:55:CA": "Apple",
    "5C:96:9D": "Apple",
    "60:33:4B": "Apple",
    "60:C5:47": "Apple",
    "60:F8:1D": "Apple",
    "64:B9:E8": "Apple",
    "68:96:7B": "Apple",
    "6C:40:08": "Apple",
    "70:11:24": "Apple",
    "70:CD:60": "Apple",
    "78:31:C1": "Apple",
    "78:A3:E4": "Apple",
    "7C:D1:C3": "Apple",
    "80:92:9F": "Apple",
    "84:78:8B": "Apple",
    "88:1F:A1": "Apple",
    "8C:2D:AA": "Apple",
    "90:27:E4": "Apple",
    "90:84:0D": "Apple",
    "98:FE:94": "Apple",
    "A4:D1:D2": "Apple",
    "A8:20:66": "Apple",
    "AC:87:A3": "Apple",
    "B8:17:C2": "Apple",
    "B8:78:2E": "Apple",
    "B8:E8:56": "Apple",
    "BC:3B:AF": "Apple",
    "C0:84:7A": "Samsung",
    "00:12:FB": "Samsung",
    "00:15:99": "Samsung",
    "00:16:32": "Samsung",
    "00:17:C9": "Samsung",
    "00:17:D5": "Samsung",
    "00:1A:8A": "Samsung",
    "00:1D:25": "Samsung",
    "00:1E:7D": "Samsung",
    "00:21:19": "Samsung",
    "00:23:39": "Samsung",
    "00:24:54": "Samsung",
    "00:25:66": "Samsung",
    "00:26:37": "Samsung",
    "08:08:C2": "Samsung",
    "08:D4:2B": "Samsung",
    "10:1D:C0": "Samsung",
    "14:49:E0": "Samsung",
    "18:22:7E": "Samsung",
    "1C:62:B8": "Samsung",
    "20:13:E0": "Samsung",
    "24:4B:81": "Samsung",
    "28:98:7B": "Samsung",
    "2C:AE:2B": "Samsung",
    "34:23:BA": "Samsung",
    "38:01:97": "Samsung",
    "38:AA:3C": "Samsung",
    "40:0E:85": "Samsung",
    "50:01:BB": "Samsung",
    "50:B7:C3": "Samsung",
    "54:88:0E": "Samsung",
    "5C:0A:5B": "Samsung",
    "60:6B:BD": "Samsung",
    "64:77:91": "Samsung",
    "68:EB:AE": "Samsung",
    "70:F9:27": "Samsung",
    "78:47:1D": "Samsung",
    "80:18:A7": "Samsung",
    "84:25:DB": "Samsung",
    "88:32:9B": "Samsung",
    "8C:71:F8": "Samsung",
    "90:18:7C": "Samsung",
    "94:35:0A": "Samsung",
    "98:52:B1": "Samsung",
    "A0:82:1F": "Samsung",
    "A8:06:00": "Samsung",
    "B4:79:A7": "Samsung",
    "BC:14:85": "Samsung",
    "CC:07:AB": "Samsung",
    "D0:22:BE": "Samsung",
    "D8:90:E8": "Samsung",
    "E4:12:1D": "Samsung",
    "EC:1F:72": "Samsung",
    "F0:25:B7": "Samsung",
    "F4:09:D8": "Samsung",
    "F8:04:2E": "Samsung",
    "00:13:77": "Samsung",
    "00:21:6B": "Intel",
    "00:13:E8": "Intel",
    "00:16:EA": "Intel",
    "00:19:D1": "Intel",
    "00:1B:77": "Intel",
    "00:1E:64": "Intel",
    "00:1F:3B": "Intel",
    "00:22:FA": "Intel",
    "00:26:C6": "Intel",
    "04:D4:C4": "ASUSTek",
    "08:11:96": "Intel",
    "0C:D2:92": "Intel",
    "18:5E:0F": "Intel",
    "24:77:03": "Intel",
    "28:B2:BD": "Intel",
    "34:02:86": "Intel",
    "3C:A9:F4": "Intel",
    "48:51:B7": "Intel",
    "58:91:CF": "Intel",
    "5C:51:4F": "Intel",
    "60:57:18": "Intel",
    "64:D4:DA": "Intel",
    "68:05:CA": "Intel",
    "6C:29:95": "Intel",
    "7C:5C:F8": "Intel",
    "80:86:F2": "Intel",
    "84:A6:C8": "Intel",
    "8C:A9:82": "Intel",
    "94:65:9C": "Intel",
    "9C:4E:36": "Intel",
    "A0:36:9F": "Intel",
    "A4:4C:C8": "Intel",
    "B4:B6:76": "Intel",
    "C4:85:08": "Intel",
    "D0:AB:D5": "Intel",
    "E0:9D:31": "Intel",
    "F4:8C:50": "Intel",
    "F8:16:54": "Intel",
    "00:14:22": "Dell",
    "00:1E:4F": "Dell",
    "14:FE:B5": "Dell",
    "18:03:73": "Dell",
    "24:B6:FD": "Dell",
    "34:17:EB": "Dell",
    "5C:26:0A": "Dell",
    "74:86:7A": "Dell",
    "84:8F:69": "Dell",
    "98:90:96": "Dell",
    "B0:83:FE": "Dell",
    "D4:BE:D9": "Dell",
    "F0:1F:AF": "Dell",
    "00:1A:4B": "Hewlett Packard",
    "00:21:5A": "Hewlett Packard",
    "00:23:7D": "Hewlett Packard",
    "10:1F:74": "Hewlett Packard",
    "2C:41:38": "Hewlett Packard",
    "3C:D9:2B": "Hewlett Packard",
    "6C:3B:E5": "Hewlett Packard",
    "9C:8E:99": "Hewlett Packard",
    "D4:C9:EF": "Hewlett Packard",
    "00:21:CC": "Lenovo",
    "28:D2:44": "Lenovo",
    "54:EE:75": "Lenovo",
    "60:D8:19": "Lenovo / Hon Hai",
    "70:72:0D": "Lenovo",
    "8C:16:45": "Lenovo",
    "C8:5B:76": "Lenovo",
    "00:0E:C6": "ASIX / USB-LAN",
    "00:13:3B": "Speed Dragon",
    "00:E0:4D": "Realtek",
    "52:54:00": "QEMU / KVM",
}


def normalize_mac(mac: str) -> str:
    """Normalize MAC address to AA:BB:CC:DD:EE:FF or 'Unknown'."""
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac or "").upper()
    if len(cleaned) != 12 or cleaned == "000000000000" or cleaned == "FFFFFFFFFFFF":
        return "Unknown"
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def lookup_mac_vendor(mac: str) -> str:
    """Resolve hardware manufacturer from IEEE OUI prefix or note randomized MACs."""
    norm = normalize_mac(mac)
    if norm == "Unknown":
        return "Unknown"
    prefix = norm[:8]
    if prefix in OUI_VENDORS:
        return OUI_VENDORS[prefix]
    # IEEE 802 locally-administered bit (LSB+1 of first octet: second hex char in {2,6,A,E})
    if len(norm) >= 2 and norm[1] in {"2", "6", "A", "E"}:
        return "Unknown (Randomized MAC)"
    return "Unknown"


def infer_device_type(
    *,
    is_gateway: bool,
    hostname: str,
    manufacturer: str,
    mac_address: str = "",
) -> str:
    """Infer device class strictly from verified local evidence (no fabricated guesses)."""
    if is_gateway:
        return "Router"
    host_l = (hostname or "").lower()
    mfg_l = (manufacturer or "").lower()

    if any(k in host_l for k in ("router", "gateway", "fritz", "openwrt", "mikrotik")) or any(
        k in mfg_l for k in ("tp-link", "netgear", "d-link", "ubiquiti", "mikrotik")
    ):
        return "Router"

    if any(k in mfg_l for k in ("espressif", "nest", "amazon", "raspberry pi", "philips", "lifx", "iot")) or any(
        k in host_l for k in ("esp-", "tuya", "smart", "cam", "thermostat", "echo", "chromecast", "pi")
    ):
        return "IoT"

    if any(k in host_l for k in ("iphone", "ipad", "android", "pixel", "galaxy", "redmi", "oneplus")) or any(
        k in mfg_l for k in ("samsung", "xiaomi", "oneplus", "motorola")
    ):
        return "Mobile"

    if any(k in host_l for k in ("laptop", "thinkpad", "macbook", "notebook")):
        return "Laptop"

    if any(k in host_l for k in ("desktop", "pc-", "workstation", "server")) or any(
        k in mfg_l for k in ("intel", "realtek", "dell", "hewlett", "lenovo", "asustek", "micro-star", "giga-byte", "vmware", "virtualbox", "hyper-v")
    ):
        return "PC"

    if "apple" in mfg_l:
        return "Mobile" if "randomized" in mfg_l else "Laptop"

    if "randomized" in mfg_l:
        return "Mobile"

    return "Unknown"


def _local_host_mac_for_ip(ip_addr: str) -> str:
    """Best-effort local node MAC when inspecting the host's own IP."""
    try:
        for sock_info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            if sock_info[4][0] == ip_addr:
                node = uuid.getnode()
                if (node >> 40) % 2 == 0 or node > 0:
                    hex_str = f"{node:012X}"
                    return ":".join(hex_str[i : i + 2] for i in range(0, 12, 2))
    except Exception:
        pass
    return "Unknown"


def _detect_interfaces_windows() -> tuple[list[dict[str, Any]], list[str]]:
    """Parse `ipconfig` on Windows to detect active IPv4 adapters, masks, CIDRs, and gateways."""
    errors: list[str] = []
    try:
        proc = subprocess.run(
            ["ipconfig"],
            capture_output=True,
            text=True,
            timeout=6,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode != 0:
            errors.append(f"ipconfig exited with code {proc.returncode}: {(proc.stderr or '').strip()}")
            return [], errors
    except Exception as exc:
        errors.append(f"Unable to run ipconfig: {exc}")
        return [], errors

    interfaces: list[dict[str, Any]] = []
    current_name = ""
    current_ip = ""
    current_mask = ""
    current_gw = ""

    def _flush() -> None:
        if current_name and current_ip and current_mask:
            try:
                net = ipaddress.IPv4Network(f"{current_ip}/{current_mask}", strict=False)
                is_virtual = any(v in current_name.lower() for v in ("virtualbox", "vmware", "hyper-v", "wsl", "loopback"))
                interfaces.append(
                    {
                        "name": current_name,
                        "ip_address": current_ip,
                        "subnet_mask": current_mask,
                        "cidr": str(net),
                        "gateway": current_gw or None,
                        "is_virtual": is_virtual,
                        "is_primary": bool(current_gw) and not is_virtual,
                    }
                )
            except ValueError:
                pass

    for raw_line in (proc.stdout or "").splitlines():
        line = raw_line.rstrip()
        if not line:
            continue
        if not raw_line.startswith((" ", "\t")) and line.endswith(":"):
            _flush()
            current_name = line[:-1].strip()
            current_ip = ""
            current_mask = ""
            current_gw = ""
            continue
        if "IPv4 Address" in line or "IP Address" in line:
            m = re.search(r":\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", line)
            if m and not m.group(1).startswith("127."):
                current_ip = m.group(1)
        elif "Subnet Mask" in line:
            m = re.search(r":\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", line)
            if m:
                current_mask = m.group(1)
        elif "Default Gateway" in line:
            m = re.search(r":\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", line)
            if m:
                current_gw = m.group(1)

    _flush()
    interfaces.sort(key=lambda i: (not i["is_primary"], i["is_virtual"], i["name"]))
    return interfaces, errors


def _detect_interfaces_posix() -> tuple[list[dict[str, Any]], list[str]]:
    """Fallback IPv4 interface detection on Linux/macOS using `ip -4 addr`."""
    errors: list[str] = []
    interfaces: list[dict[str, Any]] = []
    try:
        proc = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, timeout=5)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[2] == "inet":
                    iface = parts[1]
                    cidr_ip = parts[3]
                    if cidr_ip.startswith("127."):
                        continue
                    iface_obj = ipaddress.IPv4Interface(cidr_ip)
                    interfaces.append(
                        {
                            "name": iface,
                            "ip_address": str(iface_obj.ip),
                            "subnet_mask": str(iface_obj.netmask),
                            "cidr": str(iface_obj.network),
                            "gateway": None,
                            "is_virtual": iface.startswith(("docker", "br-", "veth", "virbr")),
                            "is_primary": not iface.startswith(("docker", "br-", "veth", "virbr")),
                        }
                    )
    except Exception as exc:
        errors.append(f"POSIX interface lookup error: {exc}")
    return interfaces, errors


def detect_local_interfaces(override_interfaces: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Detect local OS, hostname, and active LAN IPv4 interfaces/subnets."""
    sys_name = platform.system()
    hostname = socket.gethostname()
    if override_interfaces is not None:
        return {
            "os_name": sys_name,
            "os_release": platform.release(),
            "local_hostname": hostname,
            "interfaces": list(override_interfaces),
            "errors": [],
        }

    if sys_name == "Windows":
        ifaces, errors = _detect_interfaces_windows()
    else:
        ifaces, errors = _detect_interfaces_posix()

    return {
        "os_name": sys_name,
        "os_release": platform.release(),
        "local_hostname": hostname,
        "interfaces": ifaces,
        "errors": errors,
    }


def _read_windows_ip_net_table() -> tuple[dict[str, list[str]], list[str]]:
    """Read kernel IPv4 ARP table via `iphlpapi.GetIpNetTable`, tracking all MACs seen per IP."""
    macs_by_ip: dict[str, list[str]] = {}
    errors: list[str] = []
    if platform.system() != "Windows":
        return macs_by_ip, errors

    try:
        iphlpapi = ctypes.WinDLL("iphlpapi")

        class MIB_IPNETROW(ctypes.Structure):
            _fields_ = [
                ("dwIndex", wintypes.DWORD),
                ("dwPhysAddrLen", wintypes.DWORD),
                ("bPhysAddr", ctypes.c_ubyte * 8),
                ("dwAddr", wintypes.DWORD),
                ("dwType", wintypes.DWORD),
            ]

        buf_len = wintypes.ULONG(0)
        rc = iphlpapi.GetIpNetTable(None, ctypes.byref(buf_len), False)
        if rc not in (0, 122):  # ERROR_INSUFFICIENT_BUFFER = 122
            errors.append(f"GetIpNetTable size query failed (rc={rc})")
            return macs_by_ip, errors

        buf = ctypes.create_string_buffer(buf_len.value)
        rc = iphlpapi.GetIpNetTable(buf, ctypes.byref(buf_len), False)
        if rc != 0:
            errors.append(f"GetIpNetTable read failed (rc={rc})")
            return macs_by_ip, errors

        num_entries = struct.unpack_from("<I", buf.raw, 0)[0]
        row_size = ctypes.sizeof(MIB_IPNETROW)
        for idx in range(num_entries):
            offset = 4 + idx * row_size
            if offset + row_size > len(buf.raw):
                break
            row = MIB_IPNETROW.from_buffer_copy(buf.raw, offset)
            # dwType: 3 = Dynamic, 4 = Static (skip 2=Invalid)
            if row.dwType not in (3, 4) or row.dwPhysAddrLen != 6:
                continue
            ip_str = socket.inet_ntoa(struct.pack("<I", row.dwAddr))
            mac_raw = ":".join(f"{row.bPhysAddr[i]:02X}" for i in range(6))
            mac = normalize_mac(mac_raw)
            if mac != "Unknown":
                bucket = macs_by_ip.setdefault(ip_str, [])
                if mac not in bucket:
                    bucket.append(mac)
    except Exception as exc:
        errors.append(f"GetIpNetTable error: {exc}")

    return macs_by_ip, errors


def _read_arp_command_fallback() -> tuple[dict[str, list[str]], list[str]]:
    """Parse `arp -a` output as a cross-platform / restricted-shell fallback."""
    macs_by_ip: dict[str, list[str]] = {}
    errors: list[str] = []
    try:
        proc = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True,
            timeout=6,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode != 0:
            errors.append(f"arp -a exited with {proc.returncode}: {(proc.stderr or '').strip()}")
            return macs_by_ip, errors
        for line in proc.stdout.splitlines():
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", line)
            if m:
                ip_str, mac_raw = m.group(1), m.group(2)
                mac = normalize_mac(mac_raw)
                if mac != "Unknown":
                    bucket = macs_by_ip.setdefault(ip_str, [])
                    if mac not in bucket:
                        bucket.append(mac)
    except Exception as exc:
        errors.append(f"arp -a failed: {exc}")
    return macs_by_ip, errors


def _send_arp_probe(target_ip: str) -> tuple[str, str] | None:
    """Send one native Windows ARP request via iphlpapi.SendARP."""
    try:
        iphlpapi = ctypes.WinDLL("iphlpapi")
        dest_ip = struct.unpack("<I", socket.inet_aton(target_ip))[0]
        mac_buf = (ctypes.c_ubyte * 6)()
        mac_len = wintypes.ULONG(6)
        rc = iphlpapi.SendARP(wintypes.DWORD(dest_ip), wintypes.DWORD(0), mac_buf, ctypes.byref(mac_len))
        if rc == 0 and mac_len.value == 6:
            mac = normalize_mac(":".join(f"{mac_buf[i]:02X}" for i in range(6)))
            if mac != "Unknown":
                return target_ip, mac
    except Exception:
        return None
    return None


def _resolve_hostname_safe(ip_str: str, local_ip: str, local_hostname: str) -> str:
    """Resolve device hostname via reverse DNS without blocking excessively."""
    if ip_str == local_ip and local_hostname:
        return local_hostname
    try:
        host, _, _ = socket.gethostbyaddr(ip_str)
        return host.strip() or "Unknown"
    except Exception:
        return "Unknown"


def probe_lan_neighbors(
    interface_info: dict[str, Any],
    *,
    local_hostname: str,
    override_neighbors: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Probe the chosen local subnet using SendARP + ARP table + reverse DNS."""
    if override_neighbors is not None:
        return {
            "neighbors": list(override_neighbors),
            "scan_method": "Test Override Neighbors",
            "errors": [],
        }

    cidr = str(interface_info["cidr"])
    local_ip = str(interface_info["ip_address"])
    net = ipaddress.IPv4Network(cidr, strict=False)
    all_hosts = [str(ip) for ip in net.hosts()]
    # Cap scan host sweep at 254 addresses for responsive interactive UI scans.
    sweep_hosts = all_hosts[:254]

    errors: list[str] = []
    observed_macs: dict[str, list[str]] = {}
    scan_method = "ARP Cache"

    if platform.system() == "Windows":
        scan_method = "Windows SendARP + GetIpNetTable"
        with ThreadPoolExecutor(max_workers=40) as pool:
            futures = [pool.submit(_send_arp_probe, ip) for ip in sweep_hosts]
            for fut in as_completed(futures):
                res = fut.result()
                if res:
                    ip_str, mac = res
                    bucket = observed_macs.setdefault(ip_str, [])
                    if mac not in bucket:
                        bucket.append(mac)

        table_macs, net_errs = _read_windows_ip_net_table()
        errors.extend(net_errs)
        for ip_str, mac_list in table_macs.items():
            try:
                if ipaddress.IPv4Address(ip_str) in net and not ipaddress.IPv4Address(ip_str).is_multicast:
                    bucket = observed_macs.setdefault(ip_str, [])
                    for mac in mac_list:
                        if mac not in bucket:
                            bucket.append(mac)
            except ValueError:
                continue

    if not observed_macs:
        arp_macs, arp_errs = _read_arp_command_fallback()
        errors.extend(arp_errs)
        if not observed_macs and arp_macs:
            scan_method = "OS arp -a Cache"
        for ip_str, mac_list in arp_macs.items():
            try:
                ip_obj = ipaddress.IPv4Address(ip_str)
                if ip_obj in net and not ip_obj.is_multicast and not str(ip_obj).endswith(".255"):
                    bucket = observed_macs.setdefault(ip_str, [])
                    for mac in mac_list:
                        if mac not in bucket:
                            bucket.append(mac)
            except ValueError:
                continue

    # Ensure the local scanning host itself is accurately represented on the active subnet.
    if local_ip not in observed_macs:
        local_mac = _local_host_mac_for_ip(local_ip)
        observed_macs[local_ip] = [local_mac]

    neighbors: list[dict[str, Any]] = []
    ip_list = sorted(observed_macs.keys(), key=lambda x: tuple(int(p) for p in x.split(".")))
    hostnames: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=16) as pool:
        fmap = {pool.submit(_resolve_hostname_safe, ip_str, local_ip, local_hostname): ip_str for ip_str in ip_list}
        for fut in as_completed(fmap):
            ip_str = fmap[fut]
            hostnames[ip_str] = fut.result()

    for ip_str in ip_list:
        macs = [m for m in observed_macs[ip_str] if m != "Unknown"]
        primary_mac = macs[0] if macs else "Unknown"
        neighbors.append(
            {
                "ip_address": ip_str,
                "mac_address": primary_mac,
                "observed_macs": macs,
                "hostname": hostnames.get(ip_str, "Unknown"),
            }
        )

    return {
        "neighbors": neighbors,
        "scan_method": scan_method,
        "errors": errors,
    }


def inspect_device_ports(
    db: DBWrapper,
    *,
    org_id: int,
    ip_address: str,
    authorized: bool,
    override_open_ports: list[int] | None = None,
) -> dict[str, Any]:
    """Run an authorized targeted TCP connect check on common ports for one discovered LAN host."""
    if not authorized:
        raise ValueError("Explicit authorization confirmation is required before checking device open ports.")

    ensure_org_defaults(db, org_id)
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    if override_open_ports is not None:
        open_ports = sorted({int(p) for p in override_open_ports if 1 <= int(p) <= 65535})
    else:
        def _probe_port(port: int) -> int | None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.35)
            try:
                if sock.connect_ex((ip_address, port)) == 0:
                    return port
            except Exception:
                return None
            finally:
                sock.close()
            return None

        open_ports = []
        with ThreadPoolExecutor(max_workers=16) as pool:
            for port in pool.map(_probe_port, TARGET_INSPECTION_PORTS):
                if port is not None:
                    open_ports.append(port)
        open_ports.sort()

    suspicious = [
        {"port": p, "reason": SUSPICIOUS_PORTS[p]}
        for p in open_ports
        if p in SUSPICIOUS_PORTS
    ]

    row = db.fetchone(
        "SELECT * FROM lan_devices WHERE org_id = ? AND ip_address = ? LIMIT 1",
        (org_id, ip_address),
    )
    if row:
        db.execute(
            """
            UPDATE lan_devices
            SET open_ports_json = ?, suspicious_ports_json = ?, last_seen = ?
            WHERE org_id = ? AND ip_address = ?
            """,
            (json.dumps(open_ports), json.dumps([s["port"] for s in suspicious]), now_str, org_id, ip_address),
        )

    if suspicious:
        ports_desc = ", ".join(f"{s['port']} ({s['reason']})" for s in suspicious[:5])
        record_security_event(
            db,
            org_id=org_id,
            website_id=None,
            website_domain="lan-discovery",
            source_ip=ip_address,
            destination_ip=ip_address,
            destination_port=suspicious[0]["port"],
            protocol="TCP",
            direction="local",
            method="PORT-SCAN-CHECK",
            endpoint=f"lan://{ip_address}/ports",
            attack_type="Suspicious Open Ports Detected",
            risk_level="MEDIUM",
            risk_score=62.0,
            ml_anomaly_score=0.0,
            matched_rule="LAN-SUSPICIOUS-PORTS",
            action_taken="Alerted",
            false_positive_mitigated=False,
            detection_status="Suspicious Activity",
            enforcement_status="Alert Generated",
            event_category="Network Discovery",
            source_component="LAN Port Check",
            confidence=0.85,
            raw_snippet=f"Authorized TCP check found risky open ports on {ip_address}: {ports_desc}",
            evidence={"ip_address": ip_address, "open_ports": open_ports, "suspicious_ports": suspicious},
        )
        emit_notification(
            db,
            org_id=org_id,
            trigger_type="high_severity_event",
            dedup_key=f"lan-suspicious-ports:{ip_address}:{','.join(str(s['port']) for s in suspicious)}",
            title=f"Suspicious Open Ports on {ip_address}",
            message=f"Authorized port inspection discovered risky open services on {ip_address}: {ports_desc}.",
            severity="MEDIUM",
        )

    return {
        "ip_address": ip_address,
        "open_ports": open_ports,
        "suspicious_ports": suspicious,
        "scanned_at": now_str,
    }


def scan_lan_network(
    db: DBWrapper,
    *,
    org_id: int,
    authorized: bool,
    interface_name: str | None = None,
    override_interfaces: list[dict[str, Any]] | None = None,
    override_neighbors: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Scan an authorized owned local LAN subnet, persist device inventory, and raise security alerts."""
    if not authorized:
        raise ValueError("Explicit network ownership authorization is required before scanning the LAN.")

    ensure_org_defaults(db, org_id)
    iface_info = detect_local_interfaces(override_interfaces=override_interfaces)
    interfaces = iface_info["interfaces"]
    if not interfaces:
        return {
            "scan_completed": False,
            "os_name": iface_info["os_name"],
            "local_hostname": iface_info["local_hostname"],
            "interfaces": [],
            "selected_interface": None,
            "scan_method": "Unavailable",
            "errors": iface_info["errors"] or ["No active IPv4 LAN interface was detected."],
            "newly_connected": [],
            "disconnected": [],
            "duplicate_ips": [],
            "devices": list_lan_devices(db, org_id=org_id),
        }

    selected = interfaces[0]
    if interface_name:
        for item in interfaces:
            if item["name"] == interface_name or item["cidr"] == interface_name:
                selected = item
                break

    probe = probe_lan_neighbors(
        selected,
        local_hostname=iface_info["local_hostname"],
        override_neighbors=override_neighbors,
    )
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    subnet = str(selected["cidr"])
    gateway_ip = selected.get("gateway")

    existing_rows = db.fetchall(
        "SELECT * FROM lan_devices WHERE org_id = ?",
        (org_id,),
    )
    existing_by_ip = {str(r["ip_address"]): r for r in existing_rows}

    seen_ips: set[str] = set()
    newly_connected: list[dict[str, Any]] = []
    disconnected: list[dict[str, Any]] = []
    duplicate_ips: list[dict[str, Any]] = []

    for neighbor in probe["neighbors"]:
        ip_str = str(neighbor["ip_address"])
        seen_ips.add(ip_str)
        mac = normalize_mac(str(neighbor.get("mac_address") or "Unknown"))
        observed_macs = [normalize_mac(m) for m in (neighbor.get("observed_macs") or []) if normalize_mac(m) != "Unknown"]
        if mac != "Unknown" and mac not in observed_macs:
            observed_macs.insert(0, mac)

        hostname = str(neighbor.get("hostname") or "Unknown").strip() or "Unknown"
        manufacturer = lookup_mac_vendor(mac)
        is_gateway = bool(gateway_ip and ip_str == gateway_ip)
        dev_type = infer_device_type(
            is_gateway=is_gateway,
            hostname=hostname,
            manufacturer=manufacturer,
            mac_address=mac,
        )

        prev = existing_by_ip.get(ip_str)
        prev_macs: list[str] = []
        if prev and prev.get("previous_macs_json"):
            try:
                prev_macs = [str(m) for m in json.loads(prev["previous_macs_json"])]
            except Exception:
                prev_macs = []

        combined_macs = list(dict.fromkeys([*prev_macs, *observed_macs]))
        dup_detected = False
        if len(observed_macs) > 1:
            dup_detected = True
        elif prev and prev.get("mac_address") not in ("", "Unknown") and mac != "Unknown" and prev["mac_address"] != mac:
            dup_detected = True

        if dup_detected:
            duplicate_ips.append({"ip_address": ip_str, "macs": combined_macs})
            record_security_event(
                db,
                org_id=org_id,
                website_id=None,
                website_domain="lan-discovery",
                source_ip=ip_str,
                destination_ip=str(selected["ip_address"]),
                protocol="ARP",
                direction="local",
                method="ARP-AUDIT",
                endpoint=f"lan://{ip_str}",
                attack_type="Duplicate IP Address / ARP Conflict",
                risk_level="HIGH",
                risk_score=78.0,
                ml_anomaly_score=0.0,
                matched_rule="LAN-DUP-IP",
                action_taken="Alerted",
                false_positive_mitigated=False,
                detection_status="Potential Attack",
                enforcement_status="Alert Generated",
                event_category="Network Discovery",
                source_component="LAN Discovery",
                confidence=0.88,
                raw_snippet=f"Multiple MAC addresses observed for {ip_str}: {', '.join(combined_macs)}",
                evidence={"ip_address": ip_str, "mac_addresses": combined_macs, "subnet": subnet},
            )
            emit_notification(
                db,
                org_id=org_id,
                trigger_type="high_severity_event",
                dedup_key=f"lan-dup-ip:{ip_str}:{'|'.join(sorted(combined_macs))}",
                title=f"Duplicate IP Conflict on {ip_str}",
                message=f"IP {ip_str} has been associated with multiple MAC addresses ({', '.join(combined_macs)}). Verify for ARP spoofing or DHCP conflict.",
                severity="HIGH",
            )

        if not prev:
            db.execute(
                """
                INSERT INTO lan_devices (
                    org_id, ip_address, mac_address, hostname, manufacturer, device_type,
                    interface_name, subnet, is_gateway, status, previous_macs_json,
                    duplicate_ip_detected, open_ports_json, suspicious_ports_json,
                    allowlisted, blocklisted, is_newly_joined, first_seen, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Online', ?, ?, '[]', '[]', ?, 0, 1, ?, ?)
                """,
                (
                    org_id,
                    ip_str,
                    mac,
                    hostname,
                    manufacturer,
                    dev_type,
                    selected["name"],
                    subnet,
                    1 if is_gateway else 0,
                    json.dumps(combined_macs),
                    1 if dup_detected else 0,
                    1 if ip_str == selected["ip_address"] else 0,
                    now_str,
                    now_str,
                ),
            )
            newly_connected.append({"ip_address": ip_str, "mac_address": mac, "hostname": hostname, "manufacturer": manufacturer})
            if ip_str != selected["ip_address"]:
                record_security_event(
                    db,
                    org_id=org_id,
                    website_id=None,
                    website_domain="lan-discovery",
                    source_ip=ip_str,
                    destination_ip=str(selected["ip_address"]),
                    protocol="ARP",
                    direction="local",
                    method="LAN-JOIN",
                    endpoint=f"lan://{ip_str}",
                    attack_type="New Unknown Device Joined LAN" if manufacturer.startswith("Unknown") else "New Device Joined LAN",
                    risk_level="MEDIUM" if manufacturer.startswith("Unknown") else "LOW",
                    risk_score=48.0 if manufacturer.startswith("Unknown") else 22.0,
                    ml_anomaly_score=0.0,
                    matched_rule="LAN-NEW-DEVICE",
                    action_taken="Logged",
                    false_positive_mitigated=False,
                    detection_status="Suspicious Activity" if manufacturer.startswith("Unknown") else "Normal Traffic",
                    enforcement_status="Logged",
                    event_category="Network Discovery",
                    source_component="LAN Discovery",
                    confidence=0.92,
                    raw_snippet=f"New LAN host {ip_str} ({hostname}, MAC {mac}, Vendor {manufacturer}) joined subnet {subnet}.",
                    evidence={"ip_address": ip_str, "mac_address": mac, "hostname": hostname, "manufacturer": manufacturer},
                )
                if manufacturer.startswith("Unknown"):
                    emit_notification(
                        db,
                        org_id=org_id,
                        trigger_type="suspicious_burst",
                        dedup_key=f"lan-new-unknown:{ip_str}:{mac}",
                        title=f"Unknown Device Joined LAN: {ip_str}",
                        message=f"A new unrecognized device ({ip_str}, MAC {mac}) joined {subnet}. Review and allowlist if expected.",
                        severity="MEDIUM",
                    )
        else:
            was_offline = str(prev.get("status") or "").lower() != "online"
            effective_mac = mac if mac != "Unknown" else str(prev.get("mac_address") or "Unknown")
            effective_host = hostname if hostname != "Unknown" else str(prev.get("hostname") or "Unknown")
            effective_mfg = manufacturer if not manufacturer.startswith("Unknown") or prev.get("manufacturer", "").startswith("Unknown") else str(prev["manufacturer"])
            effective_type = dev_type if dev_type != "Unknown" else str(prev.get("device_type") or "Unknown")
            db.execute(
                """
                UPDATE lan_devices
                SET mac_address = ?, hostname = ?, manufacturer = ?, device_type = ?,
                    interface_name = ?, subnet = ?, is_gateway = ?, status = 'Online',
                    previous_macs_json = ?, duplicate_ip_detected = ?,
                    is_newly_joined = ?, last_seen = ?
                WHERE org_id = ? AND ip_address = ?
                """,
                (
                    effective_mac,
                    effective_host,
                    effective_mfg,
                    effective_type,
                    selected["name"],
                    subnet,
                    1 if is_gateway else 0,
                    json.dumps(combined_macs),
                    1 if dup_detected else 0,
                    1 if was_offline else 0,
                    now_str,
                    org_id,
                    ip_str,
                ),
            )
            if was_offline:
                newly_connected.append({"ip_address": ip_str, "mac_address": effective_mac, "hostname": effective_host, "manufacturer": effective_mfg})

    # Transition missing devices on this same subnet to Offline (never remove history).
    for row in existing_rows:
        row_ip = str(row["ip_address"])
        if str(row.get("subnet") or "") == subnet and row_ip not in seen_ips:
            if str(row.get("status") or "") != "Offline":
                db.execute(
                    "UPDATE lan_devices SET status = 'Offline', is_newly_joined = 0 WHERE org_id = ? AND ip_address = ?",
                    (org_id, row_ip),
                )
                disconnected.append({"ip_address": row_ip, "hostname": row.get("hostname", "Unknown")})

    devices = list_lan_devices(db, org_id=org_id)
    return {
        "scan_completed": True,
        "scanned_at": now_str,
        "os_name": iface_info["os_name"],
        "os_release": iface_info["os_release"],
        "local_hostname": iface_info["local_hostname"],
        "interfaces": interfaces,
        "selected_interface": selected,
        "scan_method": probe["scan_method"],
        "errors": [*iface_info["errors"], *probe["errors"]],
        "newly_connected": newly_connected,
        "disconnected": disconnected,
        "duplicate_ips": duplicate_ips,
        "devices": devices,
    }


def list_lan_devices(db: DBWrapper, *, org_id: int) -> list[dict[str, Any]]:
    """Return persisted LAN devices for an organization with unknown/suspicious flags."""
    rows = db.fetchall(
        "SELECT * FROM lan_devices WHERE org_id = ? ORDER BY is_gateway DESC, status = 'Online' DESC, ip_address ASC",
        (org_id,),
    )
    items: list[dict[str, Any]] = []
    for row in rows:
        open_ports = json.loads(row.get("open_ports_json") or "[]")
        suspicious_ports = json.loads(row.get("suspicious_ports_json") or "[]")
        previous_macs = json.loads(row.get("previous_macs_json") or "[]")
        allowlisted = bool(row.get("allowlisted"))
        blocklisted = bool(row.get("blocklisted"))
        mfg = str(row.get("manufacturer") or "Unknown")
        is_unknown = (not allowlisted) and (mfg.startswith("Unknown") or str(row.get("device_type") or "Unknown") == "Unknown")
        items.append(
            {
                "id": row["id"],
                "ip_address": row["ip_address"],
                "mac_address": row["mac_address"],
                "hostname": row["hostname"],
                "manufacturer": mfg,
                "device_type": row["device_type"],
                "interface_name": row["interface_name"],
                "subnet": row["subnet"],
                "is_gateway": bool(row["is_gateway"]),
                "status": row["status"],
                "previous_macs": previous_macs,
                "duplicate_ip_detected": bool(row["duplicate_ip_detected"]),
                "open_ports": open_ports,
                "suspicious_ports": suspicious_ports,
                "allowlisted": allowlisted,
                "blocklisted": blocklisted,
                "is_newly_joined": bool(row["is_newly_joined"]),
                "is_unknown": is_unknown,
                "first_seen": row["first_seen"],
                "last_seen": row["last_seen"],
            }
        )
    return items

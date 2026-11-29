"""Poll a GE MDS Orbit LN master for connected remote radios.

MDS-IF-LN-MIB defines mIfLnStatusConnRemEntry at
1.3.6.1.4.1.4130.10.2.5.1.2.2.1 (mdsInterfaces.5.1.2.2.1).
The index is ifIndex plus mIfLnStatusConnRemAddress. Column 6 is
mIfLnStatusConnRemRssi and column 23 is mIfLnStatusConnRemStatsDwnRssi.
"""

from __future__ import annotations

import asyncio
import logging
import math
import random
import re
import socket
import threading
import time
from datetime import datetime, timezone

from trapsnmp.reliability import IncompleteTable, env_int

from pysnmp.hlapi.asyncio import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    bulkWalkCmd,
    walkCmd,
)

log = logging.getLogger("trapsnmp.radios")

ENTRY = "1.3.6.1.4.1.4130.10.2.5.1.2.2.1"
STATUS_ENTRY = "1.3.6.1.4.1.4130.10.2.5.1.2.1.1"
ENDPOINT_ENTRY = "1.3.6.1.4.1.4130.10.2.5.1.2.3.1"
LN_SLOTS = 4
ENDPOINT_SLOTS = 1024
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,252}$")


def _master_address(value: str, *, required: bool) -> str:
    text = value.strip()
    if not text:
        if required:
            raise ValueError("GE Master Station 1 address is required.")
        return ""
    if not _HOST.fullmatch(text):
        raise ValueError("Each master address must be a hostname or IPv4 address.")
    return text
_MAX_REMOTES = 255
MASTER_COUNT = 7
DEFAULT_HOSTS = [f"192.168.1.{10 * number}" for number in range(1, MASTER_COUNT + 1)]

# Names and numbers are from MDS-IF-LN-MIB (May 16, 2018).
LINK_STATUS = {
    0: "initializing",
    1: "scanning",
    2: "negotiating",
    3: "authenticating",
    4: "associated",
    5: "disassociated",
}
RADIO_MODE = {
    1: "standard",
    2: "storeAndForward",
    3: "transparent",
    4: "packetWithMac",
    5: "advanced",
    7: "advancedPolling",
    8: "multihop",
    9: "streamingQam",
}
INIT_STATUS = {
    0: "off",
    1: "initializing",
    2: "discovering",
    3: "reprogramming",
    4: "configuring",
    5: "complete",
    6: "error",
}
DEVICE_MODE = {
    0: "remote",
    1: "accessPoint",
    2: "storeAndForward",
    3: "test",
}
ACTIVE_MODULATION = {
    0: "qpsk",
    1: "qam16",
    2: "qam64",
    3: "automatic",
}
FEC_TYPE = {
    0: "disabled",
    1: "adaptiveGain",
    2: "lowGain",
}
ALARM_BITS = {
    23: "notCalibrated",
    22: "synthesizerError",
    16: "vswrFault",
    0: "temperature",
}
MODULATION = {
    0: "unknown",
    4: "qpsk",
    16: "qam16",
    32: "qam32",
    64: "qam64",
    65: "fsk9600",
    66: "fsk9600m",
    67: "fsk19200",
    68: "fsk19200m",
    69: "fsk3200",
    70: "fsk19200e",
    71: "fsk19200n",
    72: "fsk38400n",
    73: "fsk38400e",
}

# column, row key, OPC UA tag, decoder
CONN_REM_COLUMNS = (
    ("1", "address", "mIfLnStatusConnRemAddress", "mac"),
    ("2", "ip", "mIfLnStatusConnRemIpAddress", "ip"),
    ("3", "ttl", "mIfLnStatusConnRemTimeToLive", "uint"),
    ("4", "link", "mIfLnStatusConnRemLinkStatus", "link"),
    ("5", "nicId", "mIfLnStatusConnRemNicId", "uint"),
    ("6", "rssi", "mIfLnStatusConnRemRssi", "int"),
    ("7", "evm", "mIfLnStatusConnRemEvm", "uint"),
    ("8", "mod", "mIfLnStatusConnRemMod", "mod"),
    ("9", "txPackets", "mIfLnStatusConnRemStatsTxPackets", "uint"),
    ("10", "txBytes", "mIfLnStatusConnRemStatsTxBytes", "uint"),
    ("11", "rxPackets", "mIfLnStatusConnRemStatsRxPackets", "uint"),
    ("12", "rxBytes", "mIfLnStatusConnRemStatsRxBytes", "uint"),
    ("13", "txError", "mIfLnStatusConnRemStatsTxError", "uint"),
    ("14", "rxError", "mIfLnStatusConnRemStatsRxError", "uint"),
    ("15", "txDrop", "mIfLnStatusConnRemStatsTxDrop", "uint"),
    ("16", "rxDrop", "mIfLnStatusConnRemStatsRxDrop", "uint"),
    ("17", "gateway", "mIfLnStatusConnRemStatsGateway", "mac"),
    ("18", "allIp", "mIfLnStatusConnRemStatsAllIp", "text"),
    ("19", "name", "mIfLnStatusConnRemStatsName", "text"),
    ("20", "alarmed", "mIfLnStatusConnRemStatsAlarmed", "bool"),
    ("21", "version", "mIfLnStatusConnRemStatsVersion", "text"),
    ("22", "temp", "mIfLnStatusConnRemStatsTemp", "int"),
    ("23", "downRssi", "mIfLnStatusConnRemStatsDwnRssi", "int"),
    ("24", "downEvm", "mIfLnStatusConnRemStatsDwnEvm", "uint"),
    ("25", "downMod", "mIfLnStatusConnRemStatsDwnMod", "mod"),
)

# mIfLnStatusEntry, indexed by ifIndex. OID 1.3.6.1.4.1.4130.10.2.5.1.2.1.1
STATUS_COLUMNS = (
    ("1", "link", "mIfLnLinkStatus", "link"),
    ("2", "init", "mIfLnInitStatus", "init"),
    ("3", "device", "mIfLnCurrentDeviceMode", "device"),
    ("4", "alarms", "mIfLnAlarms", "alarm"),
    ("5", "serial", "mIfLnSerialNumber", "uint"),
    ("6", "firmware", "mIfLnFirmwareRevision", "text"),
    ("7", "hardwareId", "mIfLnHardwareId", "uint"),
    ("8", "hardwareRevision", "mIfLnHardwareRevision", "uint"),
    ("9", "temperature", "mIfLnTemperature", "int"),
    ("10", "apAddress", "mIfLnApInfoApAddress", "mac"),
    ("11", "apIp", "mIfLnApInfoIpAddress", "ip"),
    ("12", "connectedTime", "mIfLnApInfoConnectedTime", "int"),
    ("13", "apRssi", "mIfLnApInfoRssi", "int"),
    ("14", "apEvm", "mIfLnApInfoEvm", "uint"),
    ("15", "apMod", "mIfLnApInfoMod", "mod"),
    ("16", "macTxSuccess", "mIfLnMacStatsTxSuccess", "uint"),
    ("17", "macTxQueueFull", "mIfLnMacStatsTxQueueFull", "uint"),
    ("18", "macTxError", "mIfLnMacStatsTxError", "uint"),
    ("19", "macTxRetry", "mIfLnMacStatsTxRetry", "uint"),
    ("20", "macRxSuccess", "mIfLnMacStatsRxSuccess", "uint"),
    ("21", "modemTxSuccess", "mIfLnModemStatsTxSuccess", "uint"),
    ("22", "modemTxError", "mIfLnModemStatsTxError", "uint"),
    ("23", "modemRxSuccess", "mIfLnModemStatsRxSuccess", "uint"),
    ("24", "modemRxError", "mIfLnModemStatsRxError", "uint"),
    ("25", "txFrequency", "mIfLnActiveTxFrequency", "text"),
    ("26", "rxFrequency", "mIfLnActiveRxFrequency", "text"),
    ("27", "channel", "mIfLnActiveChannel", "text"),
    ("28", "activeMod", "mIfLnActiveModulation", "modtype"),
    ("29", "fec", "mIfLnActiveFec", "fec"),
    ("30", "lastRssi", "mIfLnLastRssi", "int"),
    ("31", "lastEvm", "mIfLnLastEvm", "uint"),
    ("32", "lastMod", "mIfLnLastMod", "mod"),
    ("33", "lastRate", "mIfLnLastRate", "text"),
    ("34", "activeNic", "mIfLnActiveNic", "bool"),
    ("35", "radioMode", "mIfLnCurrentRadioMode", "radio"),
)

# mIfLnStatusEndpointEntry, indexed by ifIndex and endpoint MAC.
ENDPOINT_COLUMNS = (
    ("1", "address", "mIfLnStatusEndpointAddress", "mac"),
    ("2", "ip", "mIfLnStatusEndpointIpAddress", "ip"),
    ("3", "ttl", "mIfLnStatusEndpointTimeToLive", "uint"),
    ("4", "remote", "mIfLnStatusEndpointRemAddress", "mac"),
    ("5", "txPackets", "mIfLnStatusEndpointStatsTxPackets", "uint"),
    ("6", "txBytes", "mIfLnStatusEndpointStatsTxBytes", "uint"),
    ("7", "rxPackets", "mIfLnStatusEndpointStatsRxPackets", "uint"),
    ("8", "rxBytes", "mIfLnStatusEndpointStatsRxBytes", "uint"),
    ("9", "txError", "mIfLnStatusEndpointStatsTxError", "uint"),
    ("10", "rxError", "mIfLnStatusEndpointStatsRxError", "uint"),
    ("11", "txDrop", "mIfLnStatusEndpointStatsTxDrop", "uint"),
    ("12", "rxDrop", "mIfLnStatusEndpointStatsRxDrop", "uint"),
)

_OPC_KIND = {
    "mac": "string",
    "ip": "string",
    "text": "string",
    "link": "string",
    "mod": "string",
    "modtype": "string",
    "init": "string",
    "device": "string",
    "fec": "string",
    "radio": "string",
    "alarm": "string",
    "int": "int",
    "uint": "uint",
    "bool": "bool",
}

def radio_display_name(name: str) -> str:
    """Short OPC UA display name. The node path keeps the MIB name."""
    prefix = "mIfLnStatusConnRem"
    for prefix in ("mIfLnStatusConnRem", "mIfLnStatusEndpoint", "mIfLn"):
        if name.startswith(prefix) and len(name) > len(prefix):
            return name[len(prefix):]
    return name


OPC_TAGS = (
    ("down", "int"),
    ("if_index", "uint"),
    ("master", "string"),
    ("oid", "string"),
) + tuple((name, _OPC_KIND[kind]) for _column, _key, name, kind in CONN_REM_COLUMNS)

SLOT_KEYS = (
    "oid",
    "remote_mac",
    "remote_ip",
    "rssi",
    "down",
    "if_index",
    "master",
    "link",
    "ttl",
    "nicId",
    "evm",
    "mod",
    "name",
    "temp",
    "alarmed",
    "version",
    "gateway",
    "txPackets",
    "txBytes",
    "rxPackets",
    "rxBytes",
    "txError",
    "rxError",
    "txDrop",
    "rxDrop",
    "downEvm",
    "downMod",
    "allIp",
)


def parse_index(suffix: str) -> tuple[int, str] | None:
    parts = suffix.split(".")
    if len(parts) < 7 or not all(part.isdigit() for part in parts[:7]):
        return None
    if_index = int(parts[0])
    mac = ":".join(f"{int(part) & 0xFF:02X}" for part in parts[1:7])
    return if_index, mac


def split_instance(oid: str) -> tuple[str, str] | None:
    text = oid.lstrip(".")
    prefix = ENTRY + "."
    if not text.startswith(prefix):
        return None
    column, _, index = text[len(prefix) :].partition(".")
    if not column.isdigit() or not index:
        return None
    return column, index


def _as_int(value) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return int(value)
    text = str(value).strip()
    if text.startswith("-") or text.isdigit():
        try:
            return int(text)
        except ValueError:
            return None
    return None


def _octets(value) -> bytes:
    """Raw bytes of an OCTET STRING. Never calls bytes() on an integer,
    which would build a zero-filled buffer of that length."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    as_octets = getattr(value, "asOctets", None)
    if callable(as_octets):
        try:
            return bytes(as_octets())
        except Exception:
            return b""
    return b""


def _as_text(value) -> str:
    raw = _octets(value)
    if raw and all(32 <= byte < 127 for byte in raw):
        return raw.decode("ascii").strip()
    text = str(value).strip().strip('"')
    if text.lower().startswith("0x"):
        return ""
    return text


def _as_mac(value) -> str:
    if isinstance(value, str):
        text = value.strip().replace("-", ":")
        parts = text.split(":")
        if len(parts) == 6 and all(re.fullmatch(r"[0-9A-Fa-f]{1,2}", part) for part in parts):
            return ":".join(f"{int(part, 16):02X}" for part in parts)
        compact = text.lower().removeprefix("0x").replace(" ", "")
        if re.fullmatch(r"[0-9a-f]{12}", compact):
            return ":".join(compact[index : index + 2] for index in range(0, 12, 2)).upper()
        return ""
    raw = _octets(value)
    if len(raw) == 6:
        return ":".join(f"{byte:02X}" for byte in raw)
    return ""


def _as_ip(value) -> str:
    text = str(value).strip()
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", text):
        return text
    raw = _octets(value)
    if len(raw) == 4:
        return ".".join(str(byte) for byte in raw)
    if len(raw) == 16:
        return ":".join(f"{raw[index]:02x}{raw[index + 1]:02x}" for index in range(0, 16, 2))
    return text or ""


def _as_enum(value, names: dict[int, str]) -> str:
    number = _as_int(value)
    if number is None:
        text = _as_text(value)
        return text
    return names.get(number, str(number))


def _as_bool(value) -> bool | None:
    number = _as_int(value)
    if number == 1:
        return True
    if number == 2 or number == 0:
        return False
    text = str(value).strip().lower()
    if text in ("true", "1"):
        return True
    if text in ("false", "2", "0"):
        return False
    return None


def _as_alarm(value) -> str | None:
    number = _as_int(value)
    if number is None:
        raw = _octets(value)
        if not raw:
            text = _as_text(value)
            return text or None
        number = int.from_bytes(raw, "big")
    names = [label for bit, label in sorted(ALARM_BITS.items()) if number & (1 << bit)]
    return ",".join(names) if names else "none"


def _decode(kind: str, value):
    if kind == "mac":
        return _as_mac(value) or None
    if kind == "ip":
        return _as_ip(value) or None
    if kind == "int":
        return _as_int(value)
    if kind == "uint":
        number = _as_int(value)
        if number is None or number < 0:
            return None
        return number
    if kind == "text":
        return _as_text(value) or None
    if kind == "link":
        return _as_enum(value, LINK_STATUS) or None
    if kind == "mod":
        return _as_enum(value, MODULATION) or None
    if kind == "modtype":
        return _as_enum(value, ACTIVE_MODULATION) or None
    if kind == "init":
        return _as_enum(value, INIT_STATUS) or None
    if kind == "device":
        return _as_enum(value, DEVICE_MODE) or None
    if kind == "fec":
        return _as_enum(value, FEC_TYPE) or None
    if kind == "radio":
        return _as_enum(value, RADIO_MODE) or None
    if kind == "alarm":
        return _as_alarm(value)
    if kind == "bool":
        return _as_bool(value)
    return None


def _blank_row(if_index: int, mac: str, index: str) -> dict:
    row = {key: None for _column, key, _name, _kind in CONN_REM_COLUMNS}
    row.update(
        {
            "ifIndex": if_index,
            "mac": mac,
            "key": mac.replace(":", ""),
            "address": mac,
            "oid": f"{ENTRY}.6.{index}",
        }
    )
    return row


def rows_from_entry(binds: list[tuple[str, object]], entry: str, columns, *, mac_index: bool) -> list[dict]:
    grouped: dict[str, dict] = {}
    by_column = {column: (key, kind) for column, key, _name, kind in columns}
    prefix = entry + "."
    for oid, value in binds:
        text = str(oid).lstrip(".")
        if not text.startswith(prefix):
            continue
        column, _, index = text[len(prefix):].partition(".")
        if column not in by_column or not index:
            continue
        row = grouped.get(index)
        if row is None:
            row = {key: None for _column, key, _name, _kind in columns}
            row["ifIndex"] = 0
            if mac_index:
                parsed = parse_index(index)
                if parsed is None:
                    continue
                row["ifIndex"], row["mac"] = parsed
                row["address"] = parsed[1]
            elif index.split(".", 1)[0].isdigit():
                row["ifIndex"] = int(index.split(".", 1)[0])
            grouped[index] = row
        key, kind = by_column[column]
        row[key] = _decode(kind, value)
    return list(grouped.values())


def column_values(row: dict | None, columns) -> list[tuple[str, object, str]]:
    tags = [("if_index", "uint")] + [(name, _OPC_KIND[kind]) for _column, _key, name, kind in columns]
    if row is None:
        return [(name, _blank_opc(kind), kind) for name, kind in tags]
    source = {"if_index": int(row.get("ifIndex") or 0)}
    for _column, key, name, _kind in columns:
        source[name] = row.get(key)
    return [(name, _opc_value(source.get(name), kind), kind) for name, kind in tags]


def _has_table_value(row: dict) -> bool:
    """True when a trap carries a connected-remote column other than the MAC itself."""
    for _column, key, _name, _kind in CONN_REM_COLUMNS:
        if key == "address":
            continue
        if row.get(key) not in (None, ""):
            return True
    return False


def rows_from_binds(binds: list[tuple[str, object]]) -> list[dict]:
    grouped: dict[str, dict] = {}
    by_column = {column: (key, kind) for column, key, _name, kind in CONN_REM_COLUMNS}
    for oid, value in binds:
        split = split_instance(oid)
        if split is None:
            continue
        column, index = split
        parsed = parse_index(index)
        if parsed is None:
            continue
        if_index, mac = parsed
        row = grouped.setdefault(index, _blank_row(if_index, mac, index))
        spec = by_column.get(column)
        if spec is None:
            continue
        key, kind = spec
        try:
            row[key] = _decode(kind, value)
        except Exception:
            log.debug("could not decode %s", oid, exc_info=True)
            row[key] = None
    rows = list(grouped.values())
    rows.sort(key=lambda item: (item["ifIndex"], item["mac"]))
    return rows


def _blank_opc(kind: str):
    if kind == "bool":
        return False
    if kind in ("int", "uint"):
        return 0
    return ""


def _opc_value(value, kind: str):
    if value is None or value == "" or value == "—":
        return _blank_opc(kind)
    if kind == "bool":
        return bool(value)
    if kind in ("int", "uint"):
        return int(value)
    return str(value)


def remote_opc_values(row: dict | None) -> list[tuple[str, object, str]]:
    if row is None:
        return [(name, _blank_opc(kind), kind) for name, kind in OPC_TAGS]
    source = {
        "down": row.get("downRssi"),
        "if_index": row.get("ifIndex") or 0,
        "master": row.get("master") or "",
        "oid": row.get("oid") or "",
    }
    for _column, key, name, _kind in CONN_REM_COLUMNS:
        source[name] = row.get(key)
    return [(name, _opc_value(source.get(name), kind), kind) for name, kind in OPC_TAGS]


def slot_fields(row: dict | None) -> dict:
    if row is None:
        return {key: None for key in SLOT_KEYS}
    ip = row.get("ip")
    values = {key: row.get(key) for key in SLOT_KEYS}
    values["remote_mac"] = row.get("mac") or None
    values["remote_ip"] = None if ip in (None, "", "—") else ip
    values["down"] = row.get("downRssi")
    values["if_index"] = row.get("ifIndex")
    values["master"] = row.get("master")
    return values


def is_loopback(host: str) -> bool:
    return host.strip().lower() in {"127.0.0.1", "localhost", "::1"}


_SIM_MODS = ("qpsk", "qam16", "qam64", "fsk9600")
_SIM_COUNTERS = ("txPackets", "txBytes", "rxPackets", "rxBytes", "txError", "rxError", "txDrop", "rxDrop")


def simulated_remotes(master: int, host: str, elapsed: float, stats: dict) -> list[dict]:
    """Stable simulated radios for a master whose address is this machine."""
    angle = 2 * math.pi * ((elapsed % 30.0) / 30.0)
    rssi = int(round(-75 + 15 * math.sin(angle)))
    down = int(round(-81 + 15 * math.sin(angle - 0.8)))
    rows = []
    for number in range(1, _MAX_REMOTES + 1):
        mac = f"00:1A:8B:{master:02X}:{(number >> 8) & 0xFF:02X}:{number & 0xFF:02X}"
        index = "1." + ".".join(str(int(part, 16)) for part in mac.split(":"))
        ip = f"10.{master}.{(number - 1) // 254 + 1}.{(number - 1) % 254 + 1}"
        counters = stats.setdefault(number, {key: random.randint(0, 500) for key in _SIM_COUNTERS})
        for key, value in counters.items():
            counters[key] = (value + random.randint(0, 40 if key.endswith("Bytes") else 8)) % 1_000_000
        shift = (master - 1) * 3
        rows.append({
            "ifIndex": 1,
            "mac": mac,
            "key": mac.replace(":", ""),
            "index": index,
            "address": mac,
            "simulated": True,
            "ip": ip,
            "allIp": ip,
            "name": f"ORBIT-{number}",
            "version": "4.6.1",
            "gateway": "00:1A:8B:FF:00:01",
            "link": "associated" if random.random() > 0.08 else random.choice(("scanning", "negotiating", "disassociated")),
            "ttl": random.randint(30, 300),
            "nicId": 1000 + number,
            "rssi": max(-110, min(-40, rssi - shift + random.randint(-8, 8))),
            "downRssi": max(-110, min(-40, down - shift + random.randint(-8, 8))),
            "evm": random.randint(4, 35),
            "downEvm": random.randint(4, 35),
            "mod": random.choice(_SIM_MODS),
            "downMod": random.choice(_SIM_MODS),
            "temp": int(round(38 + 6 * math.sin(angle + number / 8) + random.randint(-2, 2))),
            "alarmed": random.random() < 0.08,
            "oid": f"{ENTRY}.6.{index}",
            "master": host,
            "source": host,
            "absent": False,
            **counters,
        })
    return rows


def simulated_ln(master: int, host: str) -> dict:
    return {
        "ifIndex": 1,
        "link": "associated",
        "init": "complete",
        "device": "accessPoint",
        "alarms": "none",
        "serial": 100000 + master,
        "firmware": "4.6.1",
        "hardwareId": 12,
        "hardwareRevision": 3,
        "temperature": 42 + master,
        "apAddress": f"00:1A:8B:{master:02X}:00:01",
        "apIp": host,
        "connectedTime": 3600,
        "apRssi": -62 - master,
        "apEvm": 12,
        "apMod": "qam16",
        "macTxSuccess": 1000 * master,
        "macTxQueueFull": 0,
        "macTxError": 1,
        "macTxRetry": 4,
        "macRxSuccess": 900 * master,
        "modemTxSuccess": 800 * master,
        "modemTxError": 0,
        "modemRxSuccess": 850 * master,
        "modemRxError": 2,
        "txFrequency": "450.000",
        "rxFrequency": "460.000",
        "channel": "1",
        "activeMod": "automatic",
        "fec": "adaptiveGain",
        "lastRssi": -64 - master,
        "lastEvm": 11,
        "lastMod": "qam16",
        "lastRate": "64",
        "activeNic": True,
        "radioMode": "standard",
        "master": host,
    }


def simulated_endpoints(master: int, host: str) -> list[dict]:
    rows = []
    for number in range(1, 5):
        mac = f"02:1A:8B:{master:02X}:00:{number:02X}"
        remote = f"00:1A:8B:{master:02X}:00:{number:02X}"
        rows.append({
            "ifIndex": 1,
            "mac": mac,
            "address": mac,
            "simulated": True,
            "ip": f"10.{master}.20.{number}",
            "ttl": 120,
            "remote": remote,
            "txPackets": 100 * number,
            "txBytes": 1000 * number,
            "rxPackets": 80 * number,
            "rxBytes": 800 * number,
            "txError": 0,
            "rxError": 0,
            "txDrop": 0,
            "rxDrop": 0,
            "master": host,
        })
    return rows


def _mac_key(value) -> str:
    """One MAC is one key, whatever way it was written."""
    return _as_mac(value) or str(value or "").strip().upper()


SIMULATED_OID = "1.3.6.1.4.1.30144.12.3.1.0"


def is_simulated(row) -> bool:
    """True only when the generator marked the row. A MAC prefix is not enough."""
    return bool(isinstance(row, dict) and row.get("simulated"))


def _newer_than(row: dict, moment: float | None) -> bool:
    if moment is None:
        return False
    try:
        return float(row.get("revised") or 0) > moment
    except (TypeError, ValueError):
        return False


def assign_slots(
    previous: list[dict],
    incoming: list[dict],
    limit: int = _MAX_REMOTES,
    *,
    complete: bool = False,
    claimed: set[str] | None = None,
    as_of: float | None = None,
) -> tuple[list[dict], list[str], list[str]]:
    """Keep each MAC in the slot it already has.

    complete=False is a partial update, used for one trap. Only the MACs in
    the update change. Every other slot is left as it was, including absent.
    complete=True is a full inventory, used after a poll has collected the
    whole table. A MAC missing from that table is marked absent, unless a
    trap updated it after the poll started.

    An existing MAC is never moved, released, or given to another radio.
    """
    owned = set(claimed or ())
    slots: list[dict | None] = []
    by_mac: dict[str, int] = {}
    added: list[str] = []
    rejected: list[str] = []
    for row in previous:
        if not row or not row.get("mac"):
            slots.append(None)
            continue
        mac = _mac_key(row.get("mac"))
        if not mac or mac in by_mac:
            slots.append(dict(row) if row else None)
            continue
        kept = dict(row)
        kept["mac"] = mac
        if _as_mac(kept.get("address")):
            kept["address"] = mac
        slots.append(kept)
        by_mac[mac] = len(slots) - 1
    seen: set[str] = set()
    for row in incoming:
        if is_simulated(row):
            continue
        mac = _mac_key(row.get("mac"))
        if mac and mac in by_mac:
            current = slots[by_mac[mac]] or {}
            if _newer_than(current, as_of):
                current["absent"] = False
                slots[by_mac[mac]] = current
                seen.add(mac)
                continue
            for key, value in row.items():
                if key in ("simulated", "revised"):
                    continue
                if value not in (None, ""):
                    current[key] = value
            current["mac"] = mac
            if _as_mac(current.get("address")):
                current["address"] = mac
            current["absent"] = False
            slots[by_mac[mac]] = current
            seen.add(mac)
            continue
        if not mac or mac in owned:
            continue
        placed = None
        for index, current in enumerate(slots):
            if current is None or not _mac_key(current.get("mac")):
                placed = index
                break
        if placed is None:
            if len(slots) >= limit:
                rejected.append(mac)
                continue
            slots.append(None)
            placed = len(slots) - 1
        fresh = dict(row)
        fresh.pop("simulated", None)
        fresh["mac"] = mac
        if _as_mac(fresh.get("address")):
            fresh["address"] = mac
        fresh["absent"] = False
        slots[placed] = fresh
        by_mac[mac] = placed
        owned.add(mac)
        seen.add(mac)
        added.append(mac)
    if complete:
        for row in slots:
            if not row or not _mac_key(row.get("mac")):
                continue
            mac = _mac_key(row.get("mac"))
            if mac in seen:
                continue
            if _newer_than(row, as_of):
                row["absent"] = False
            else:
                row["absent"] = True
    while slots and (slots[-1] is None or not _mac_key(slots[-1].get("mac"))):
        slots.pop()
    return slots, added, rejected


class OrbitMaster:
    def __init__(self, on_update) -> None:
        self.hosts = list(DEFAULT_HOSTS)
        self.community = "public"
        self.port = 161
        self.interval = 15
        self.active = [False] * MASTER_COUNT
        self.stations: list[list[dict]] = [[] for _ in range(MASTER_COUNT)]
        self.interfaces: list[list[dict]] = [[] for _ in range(MASTER_COUNT)]
        self.endpoints: list[list[dict]] = [[] for _ in range(MASTER_COUNT)]
        # Persisted measurements are not live data until a complete walk succeeds.
        self.stale = [True] * MASTER_COUNT
        self.stale_ln = [True] * MASTER_COUNT
        self.stale_end = [True] * MASTER_COUNT
        self.table_health = [
            {key: {"lastSuccess": "", "error": "Not yet acquired", "failures": 0}
             for key in ("remote", "ln", "end")}
            for _ in range(MASTER_COUNT)
        ]
        self.poll_duration_ms = [0] * MASTER_COUNT
        self.max_walks = env_int("TRAPSNMP_MAX_WALKS", 7, 1, MASTER_COUNT * 3)
        self.walk_timeout = env_int("TRAPSNMP_WALK_TIMEOUT", 90, 5, 600)
        self._config_generation = [0] * MASTER_COUNT
        self.full = [False] * MASTER_COUNT
        self._full_logged = [False] * MASTER_COUNT
        self._endpoint_full_logged = [False] * MASTER_COUNT
        self.alarms: list[str] = []
        self.preview_remotes: list[list[dict]] = [[] for _ in range(MASTER_COUNT)]
        self.preview_endpoints: list[list[dict]] = [[] for _ in range(MASTER_COUNT)]
        self.error: str | None = None
        self.updated_at = ""
        self.polling = False
        self._on_update = on_update
        self.on_save = None
        self._tasks: list[asyncio.Task | None] = [None] * MASTER_COUNT
        self._master_busy = [False] * MASTER_COUNT
        self.master_errors: list[str | None] = [None] * MASTER_COUNT
        self._snmp = None
        self._pool: asyncio.Queue | None = None
        self._engines: list = []
        self._lock = asyncio.Lock()
        self._host_ips: dict[str, tuple[float, str]] = {}
        self._resolving: set[str] = set()
        self._sim_t0 = time.monotonic()
        self._sim_stats: dict[int, dict] = {}
        self.replaced: list[tuple[int, list]] = []
        self.quieted: list[tuple[int, list]] = []

    @property
    def host(self) -> str:
        for item in self.hosts:
            if item:
                return item
        return ""

    @host.setter
    def host(self, value: str) -> None:
        self.hosts[0] = str(value or "").strip()

    def _save(self) -> bool:
        if not self.on_save:
            return True
        result = self.on_save()
        return result is not False

    def _drop_unconfirmed(self, tables: list[list], fresh: dict[int, set[str]]) -> None:
        """Remove MACs that were not stored, without moving any slot that was."""
        for index, macs in fresh.items():
            if not macs or index >= len(tables):
                continue
            kept = []
            for row in tables[index]:
                if row and _mac_key(row.get("mac")) in macs:
                    kept.append(None)
                else:
                    kept.append(row)
            while kept and (kept[-1] is None or not _mac_key(kept[-1].get("mac"))):
                kept.pop()
            tables[index] = kept

    def _claimed(self, index: int, extra: set[str], tables: list[list] | None = None) -> set[str]:
        """MAC addresses that already belong to a different master."""
        found = set(extra)
        groups = tables if tables is not None else self.stations
        for other, rows in enumerate(groups):
            if other == index:
                continue
            for row in rows or []:
                if not row:
                    continue
                mac = _mac_key(row.get("mac"))
                if mac:
                    found.add(mac)
        return found

    def _host_ip(self, host: str) -> str:
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            return host
        cached = self._host_ips.get(host)
        now = time.monotonic()
        if cached is not None and now - cached[0] < 300:
            return cached[1]
        self._resolve_later(host)
        return cached[1] if cached else ""

    def _resolve_later(self, host: str) -> None:
        if host in self._resolving:
            return
        self._resolving.add(host)

        def run() -> None:
            try:
                found = socket.gethostbyname(host)
            except OSError:
                found = ""
            self._host_ips[host] = (time.monotonic(), found)
            self._resolving.discard(host)

        threading.Thread(target=run, name="trapsnmp-dns", daemon=True).start()

    def _matches_host(self, host: str, source: str) -> bool:
        if not host or not source:
            return False
        if host == source:
            return True
        return self._host_ip(host) == source

    def station_name(self, source: str) -> str:
        source = (source or "").strip()
        labels = tuple(f"GE Master Station {number}" for number in range(1, MASTER_COUNT + 1))
        for label, host, enabled in zip(labels, self.hosts, self.active):
            if enabled and self._matches_host(host, source):
                return label
        return ""

    def station_index(self, source: str) -> int | None:
        source = (source or "").strip()
        for index, host in enumerate(self.hosts):
            if self._matches_host(host, source):
                return index
        return None

    def find_mac(self, mac: str) -> tuple[int, int] | None:
        """Return the master index and slot of a MAC that already has a remote."""
        wanted = _as_mac(mac) or str(mac or "").strip().upper()
        if not wanted:
            return None
        for index, rows in enumerate(self.stations):
            for slot, row in enumerate(rows):
                if row and _as_mac(row.get("mac")) == wanted:
                    return index, slot
        return None

    def _macs_in_trap(self, binds: list[tuple[str, object]]) -> list[dict]:
        return [
            row
            for row in rows_from_binds([(str(oid).lstrip("."), value) for oid, value in binds])
            if _has_table_value(row)
        ]

    def apply_trap(self, source: str, binds: list[tuple[str, object]]) -> list[tuple[int, list[tuple[int, dict]]]]:
        """Update remotes from a trap. The source IP selects a master, and a known MAC selects its slot."""
        if any(str(oid).lstrip(".") == SIMULATED_OID for oid, _value in binds):
            return []
        incoming = [
            row
            for row in self._macs_in_trap(binds)
            if not is_simulated(row)
        ]
        if not incoming:
            return []
        source_index = self.station_index(source)
        if is_loopback(source):
            source_index = None
        grouped: dict[int, list[dict]] = {}
        for row in incoming:
            mac = _mac_key(row.get("mac"))
            owner = self.find_mac(mac) if mac else None
            if owner is not None:
                index = owner[0]
            elif source_index is not None:
                index = source_index
            else:
                continue
            if not self.active[index]:
                continue
            if owner is None:
                elsewhere = self.find_mac(mac)
                if elsewhere is not None and elsewhere[0] != index:
                    continue
            grouped.setdefault(index, []).append(row)
        results: list[tuple[int, list[tuple[int, dict]]]] = []
        for index, rows in grouped.items():
            wanted = {_mac_key(row.get("mac")) for row in rows}
            before = {_mac_key(row.get("mac")) for row in self.stations[index] if row and row.get("mac")}
            placed, added, rejected = assign_slots(
                self.stations[index],
                rows,
                complete=False,
                claimed=self._claimed(index, set()),
            )
            self._alarm_full(index, "remote", rejected, _MAX_REMOTES)
            now = time.monotonic()
            for row in placed:
                if row and _mac_key(row.get("mac")) in wanted:
                    row["revised"] = now
            changed = [
                (slot, row)
                for slot, row in enumerate(placed, start=1)
                if row and _mac_key(row.get("mac")) in wanted
            ]
            if not changed and not added:
                continue
            self.stations[index] = placed
            if added and not self._save():
                kept = []
                added_set = set(added)
                for row in placed:
                    if row and _mac_key(row.get("mac")) in added_set and _mac_key(row.get("mac")) not in before:
                        kept.append(None)
                    else:
                        kept.append(row)
                while kept and (kept[-1] is None or not _mac_key(kept[-1].get("mac"))):
                    kept.pop()
                self.stations[index] = kept
                changed = [item for item in changed if _mac_key(item[1].get("mac")) not in added_set]
            if changed:
                results.append((index + 1, changed))
        if results:
            self.updated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
            self.error = None
        return results

    @property
    def enabled(self) -> bool:
        return any(self.active)

    @enabled.setter
    def enabled(self, value: bool) -> None:
        self.active = [bool(value)] * MASTER_COUNT

    @property
    def remotes(self) -> list[dict]:
        return [row for group in self.stations for row in group if row and row.get("mac")]

    @remotes.setter
    def remotes(self, rows: list[dict]) -> None:
        self.stations[0] = list(rows)[:_MAX_REMOTES]

    def snapshot(self) -> dict:
        filled = [item for item in self.hosts if item]
        return {
            "host": ", ".join(filled),
            "hosts": list(self.hosts),
            "community": self.community,
            "port": self.port,
            "interval": self.interval,
            "enabled": self.enabled,
            "active": list(self.active),
            "polling": self.polling,
            "error": self.error,
            "stale": list(self.stale),
            "staleLn": list(self.stale_ln),
            "staleEndpoints": list(self.stale_end),
            "tableHealth": [{key: dict(value) for key, value in health.items()} for health in self.table_health],
            "pollDurationMs": list(self.poll_duration_ms),
            "full": list(self.full),
            "alarms": list(self.alarms),
            "updatedAt": self.updated_at,
            "count": sum(1 for group in self.stations for row in group if row and row.get("mac") and not row.get("absent")),
            "masterCounts": [
                sum(1 for row in group if row and row.get("mac") and not row.get("absent"))
                for group in self.stations
            ],
            "stations": self.stations,
            "interfaces": self.interfaces,
            "endpoints": self.endpoints,
            "remotes": self.remotes,
            "table": ENTRY,
        }

    def configure(
        self,
        *,
        host: str,
        hosts: list[str] | None = None,
        community: str,
        port: int,
        interval: int,
        enabled: bool,
        active: list[bool] | None = None,
    ) -> None:
        chosen = list(hosts) if hosts is not None else [host]
        if chosen:
            chosen[0] = host or chosen[0]
        while len(chosen) < MASTER_COUNT:
            chosen.append("")
        chosen = chosen[:MASTER_COUNT]
        parsed = [
            _master_address(item, required=index == 0) for index, item in enumerate(chosen)
        ]
        filled = [item for item in parsed if item]
        if len(filled) != len(set(filled)):
            raise ValueError("GE Master Station addresses must be different.")
        community = community.strip()
        if not community or len(community) > 256:
            raise ValueError("Community must be 1 to 256 characters.")
        if not 1 <= int(port) <= 65535:
            raise ValueError("SNMP port must be from 1 to 65535.")
        if not 5 <= int(interval) <= 300:
            raise ValueError("Poll interval must be from 5 to 300 seconds.")
        previous = list(self.hosts)
        previous_active = list(self.active)
        transport_changed = (self.community, self.port) != (community.strip(), int(port))
        self.hosts = parsed
        while len(previous) < MASTER_COUNT:
            previous.append("")
        for index, (before, after) in enumerate(zip(previous, parsed)):
            if before == after:
                continue
            for table in (self.stations[index], self.endpoints[index]):
                for row in table:
                    if row:
                        row["master"] = after
        self.community = community
        self.port = int(port)
        self.interval = int(interval)
        if active is None:
            self.enabled = bool(enabled)
        else:
            flags = [bool(item) for item in list(active)[:MASTER_COUNT]]
            while len(flags) < MASTER_COUNT:
                flags.append(False)
            self.active = flags
        for index in range(MASTER_COUNT):
            if (
                transport_changed
                or previous[index] != parsed[index]
                or previous_active[index] != self.active[index]
            ):
                self._config_generation[index] += 1
                self.stale[index] = self.stale_ln[index] = self.stale_end[index] = True
                for health in self.table_health[index].values():
                    health.update(lastSuccess="", error="Configuration changed")
                self.preview_remotes[index] = []
                self.preview_endpoints[index] = []
        self._save()
        self._ensure_loop()

    def set_active(self, index: int, enabled: bool) -> None:
        if not 0 <= int(index) < MASTER_COUNT:
            raise ValueError("Choose a GE Master Station from 1 to 7.")
        index = int(index)
        if enabled and not self.hosts[index]:
            raise ValueError("Enter an address before activating this station.")
        turning_off = self.active[index] and not enabled
        if self.active[index] != bool(enabled):
            self._config_generation[index] += 1
            self.stale[index] = self.stale_ln[index] = self.stale_end[index] = True
            for health in self.table_health[index].values():
                health.update(lastSuccess="", error="Awaiting acquisition" if enabled else "Disabled")
        self.active[index] = bool(enabled)
        if turning_off:
            self.quieted.append((index, list(self.stations[index])))
            self.stale[index] = True
            self.stale_ln[index] = True
            self.stale_end[index] = True
        self._save()
        self._ensure_loop()

    def _alarm_full(self, index: int, kind: str, rejected: list[str], limit: int) -> None:
        if not rejected:
            return
        logged = self._full_logged if kind == "remote" else self._endpoint_full_logged
        if kind == "remote":
            self.full[index] = True
        mac = rejected[0]
        text = (
            f"GE Master Station {index + 1} {kind} table is full "
            f"({limit}). {mac} was not assigned."
        )
        if text not in self.alarms:
            self.alarms.append(text)
        if not logged[index]:
            log.warning(text)
            logged[index] = True

    def _note_full(self, index: int, occupied: int | None = None) -> None:
        if occupied is None:
            occupied = sum(1 for row in self.stations[index] if row and row.get("mac"))
        full = occupied >= _MAX_REMOTES
        self.full[index] = full
        if full and not self._full_logged[index]:
            log.warning("GE Master Station %s already has 255 MAC addresses. Another radio was not stored.", index + 1)
        self._full_logged[index] = full

    def _ensure_loop(self) -> None:
        """One long-lived task per master. A slow master does not delay the others."""
        for index in range(MASTER_COUNT):
            task = self._tasks[index]
            running = task is not None and not task.done()
            wanted = bool(self.active[index] and self.hosts[index])
            if wanted and not running:
                self._tasks[index] = asyncio.create_task(self.poll_master_loop(index))
            elif not wanted and running:
                task.cancel()
                self._tasks[index] = None

    async def poll_master_loop(self, index: int) -> None:
        while self.active[index]:
            try:
                await self.poll_master(index)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.record_master_error(index, exc)
            try:
                await asyncio.sleep(self.interval)
            except asyncio.CancelledError:
                raise

    def record_master_error(self, index: int, exc: BaseException) -> None:
        text = str(exc)[:200] or exc.__class__.__name__
        if self.master_errors[index] != text:
            log.warning("GE Master Station %s poll failed: %s", index + 1, text)
        self.master_errors[index] = text
        self.stale[index] = True
        self.stale_ln[index] = True
        self.stale_end[index] = True
        for health in self.table_health[index].values():
            health["error"] = text
            health["failures"] += 1
        self._refresh_error()

    def _refresh_error(self) -> None:
        parts = [f"Master{index + 1}: {text}" for index, text in enumerate(self.master_errors) if text]
        self.error = "; ".join(parts)[:300] or None

    async def poll(self) -> list[dict]:
        await asyncio.gather(*(self.poll_master(index) for index in range(MASTER_COUNT)))
        return self.remotes

    async def poll_master(self, index: int) -> None:
        """Poll one master. The MAC lock is not held while SNMP is on the network."""
        if not 0 <= index < MASTER_COUNT or self._master_busy[index]:
            return
        host = self.hosts[index]
        if not host or not self.active[index]:
            return
        self._master_busy[index] = True
        self.polling = True
        poll_at = time.monotonic()
        generation = self._config_generation[index]
        packet = None
        try:
            if not is_loopback(host):
                packet = await self._fetch_tables(host)
            async with self._lock:
                if not self.active[index] or generation != self._config_generation[index]:
                    return
                self.poll_duration_ms[index] = int((time.monotonic() - poll_at) * 1000)
                self._apply_master(index, host, packet, poll_at)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.record_master_error(index, exc)
        finally:
            self._master_busy[index] = False
            self.polling = any(self._master_busy)
        update = self._on_update(self.snapshot())
        if asyncio.iscoroutine(update):
            await update

    def _apply_master(self, index: int, host: str, packet: dict | None, poll_at: float) -> None:
        if is_loopback(host):
            self.preview_remotes[index] = simulated_remotes(
                index + 1,
                host,
                time.monotonic() - self._sim_t0,
                self._sim_stats.setdefault(index, {}),
            )
            self.preview_endpoints[index] = simulated_endpoints(index + 1, host)
            if self.master_errors[index]:
                log.info("GE Master Station %s poll recovered", index + 1)
            self.master_errors[index] = None
            self.stale[index] = self.stale_ln[index] = self.stale_end[index] = False
            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            for health in self.table_health[index].values():
                health["lastSuccess"] = now
                health["error"] = ""
            self._refresh_error()
            self.updated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
            return
        self.preview_remotes[index] = []
        self.preview_endpoints[index] = []
        packet = packet or {}
        remote_binds = packet.get("remote")
        ln_binds = packet.get("ln")
        end_binds = packet.get("end")
        for key, result in (("remote", remote_binds), ("ln", ln_binds), ("end", end_binds)):
            health = self.table_health[index][key]
            if result is None or isinstance(result, Exception):
                health["error"] = str(result or "Missing table")[:300]
                health["failures"] += 1
            else:
                health["lastSuccess"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
                health["error"] = ""
        notes: list[str] = []
        incoming = None
        incoming_end = None
        if isinstance(remote_binds, Exception) or remote_binds is None:
            notes.append(str(remote_binds or "no remote table"))
            self.stale[index] = True
        else:
            self.stale[index] = False
            incoming = []
            seen: set[str] = set()
            for row in rows_from_binds(remote_binds):
                row["master"] = host
                mac = str(row.get("mac") or "")
                if mac and mac in seen:
                    continue
                if mac:
                    seen.add(mac)
                incoming.append(row)
            incoming = [
                row
                for row in incoming
                if (owner := self.find_mac(row.get("mac"))) is None or owner[0] == index
            ]
        if isinstance(ln_binds, Exception) or ln_binds is None:
            notes.append(f"status: {ln_binds or 'missing'}")
            self.stale_ln[index] = True
        else:
            self.stale_ln[index] = False
            self.interfaces[index] = rows_from_entry(ln_binds, STATUS_ENTRY, STATUS_COLUMNS, mac_index=False)[:LN_SLOTS]
        if isinstance(end_binds, Exception) or end_binds is None:
            notes.append(f"endpoints: {end_binds or 'missing'}")
            self.stale_end[index] = True
        else:
            self.stale_end[index] = False
            incoming_end = rows_from_entry(end_binds, ENDPOINT_ENTRY, ENDPOINT_COLUMNS, mac_index=True)
            for row in incoming_end:
                row["master"] = host
        added: list[str] = []
        rejected: list[str] = []
        if incoming is not None:
            placed, added, rejected = assign_slots(
                self.stations[index],
                incoming,
                complete=True,
                claimed=self._claimed(index, set()),
                as_of=poll_at,
            )
            self._alarm_full(index, "remote", rejected, _MAX_REMOTES)
            self.stations[index] = placed
            self._note_full(index, occupied=sum(1 for row in placed if row and row.get("mac")))
        end_added: list[str] = []
        if incoming_end is not None:
            end_placed, end_added, end_rejected = assign_slots(
                self.endpoints[index],
                incoming_end,
                ENDPOINT_SLOTS,
                complete=True,
                claimed=self._claimed(index, set(), self.endpoints),
                as_of=poll_at,
            )
            self._alarm_full(index, "endpoint", end_rejected, ENDPOINT_SLOTS)
            self.endpoints[index] = end_placed
        if added or end_added:
            fresh_remotes = {index: set(added)} if added else {}
            fresh_endpoints = {index: set(end_added)} if end_added else {}
            if not self._save():
                self._drop_unconfirmed(self.stations, fresh_remotes)
                self._drop_unconfirmed(self.endpoints, fresh_endpoints)
        if notes:
            text = "; ".join(notes)[:200]
            if self.master_errors[index] != text:
                log.warning("GE Master Station %s: %s", index + 1, text)
            self.master_errors[index] = text
        else:
            if self.master_errors[index]:
                log.info("GE Master Station %s poll recovered", index + 1)
            self.master_errors[index] = None
        self._refresh_error()
        self.updated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    def _engine_pool(self) -> asyncio.Queue:
        if self._pool is None:
            self._pool = asyncio.Queue()
            for _number in range(self.max_walks):
                snmp = SnmpEngine()
                self._engines.append(snmp)
                self._pool.put_nowait(snmp)
        return self._pool

    async def _fetch_tables(self, host: str) -> dict:
        """Walk the three MIB tables concurrently, bounded by the shared engine pool."""
        port, community = self.port, self.community

        async def one(base: str, columns, rows: int):
            pool = self._engine_pool()
            snmp = await pool.get()
            try:
                return await asyncio.wait_for(
                    _walk(snmp, host, port, community, base, walk_limit(columns, rows)),
                    timeout=self.walk_timeout,
                )
            finally:
                pool.put_nowait(snmp)

        remote, ln, end = await asyncio.gather(
            one(ENTRY, CONN_REM_COLUMNS, _MAX_REMOTES),
            one(STATUS_ENTRY, STATUS_COLUMNS, LN_SLOTS),
            one(ENDPOINT_ENTRY, ENDPOINT_COLUMNS, ENDPOINT_SLOTS),
            return_exceptions=True,
        )
        return {"remote": remote, "ln": ln, "end": end}

    def _engine(self):
        if self._snmp is None:
            self._snmp = SnmpEngine()
        return self._snmp


def walk_limit(columns, rows: int) -> int:
    """Per-table acquisition limit. Overflow is not a complete inventory."""
    needed = (rows + 1) * (len(columns) + 1)
    if rows == _MAX_REMOTES:
        return max(8192, needed)
    if rows == LN_SLOTS:
        return max(256, needed)
    if rows == ENDPOINT_SLOTS:
        return max(16384, needed)
    return needed


async def _walk(engine, host: str, port: int, community: str, base: str = ENTRY, limit: int | None = None) -> list[tuple[str, object]]:
    target = UdpTransportTarget((host, port), timeout=2, retries=1)
    auth = CommunityData(community, mpModel=1)
    context = ContextData()
    request = ObjectType(ObjectIdentity(base))
    cap = limit if limit is not None else walk_limit(CONN_REM_COLUMNS, _MAX_REMOTES)
    try:
        return await _collect(
            bulkWalkCmd(engine, auth, target, context, 0, 25, request, lexicographicMode=False),
            cap,
        )
    except IncompleteTable:
        raise
    except Exception:
        log.info("bulk walk failed, falling back to get-next")
        return await _collect(
            walkCmd(engine, auth, target, context, request, lexicographicMode=False),
            cap,
        )


async def _collect(stream, limit: int) -> list[tuple[str, object]]:
    found: list[tuple[str, object]] = []
    async for error_indication, error_status, _error_index, var_binds in stream:
        if error_indication:
            raise RuntimeError(str(error_indication))
        if error_status:
            raise RuntimeError(str(error_status))
        for var_bind in var_binds:
            name = ".".join(str(int(part)) for part in var_bind[0])
            found.append((name, var_bind[1]))
            if len(found) > limit:
                raise IncompleteTable(f"SNMP table exceeds {limit} varbinds; inventory not applied")
    return found

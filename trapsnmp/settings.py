"""Load and save trapsnmp configuration in one INI file."""

from __future__ import annotations

import configparser
import json
import logging
import os
from pathlib import Path

from trapsnmp.agent import COMPARISONS
from trapsnmp.radios import DEFAULT_HOSTS, ENDPOINT_SLOTS, MASTER_COUNT, _MAX_REMOTES
from trapsnmp.snmp_in import _clean_user

log = logging.getLogger("trapsnmp.settings")

_REMOTE_FIELDS = (
    "ifIndex",
    "mac",
    "key",
    "index",
    "ip",
    "address",
    "name",
    "version",
    "allIp",
    "gateway",
    "link",
    "ttl",
    "nicId",
    "rssi",
    "downRssi",
    "evm",
    "downEvm",
    "mod",
    "downMod",
    "temp",
    "alarmed",
    "oid",
    "master",
    "source",
    "absent",
    "txPackets",
    "txBytes",
    "rxPackets",
    "rxBytes",
    "txError",
    "rxError",
    "txDrop",
    "rxDrop",
)
_ENDPOINT_FIELDS = (
    "ifIndex",
    "mac",
    "address",
    "ip",
    "ttl",
    "remote",
    "master",
    "absent",
    "txPackets",
    "txBytes",
    "rxPackets",
    "rxBytes",
    "txError",
    "rxError",
    "txDrop",
    "rxDrop",
)
_REMOTE_INTS = {
    "ifIndex",
    "ttl",
    "nicId",
    "rssi",
    "downRssi",
    "evm",
    "downEvm",
    "temp",
    "txPackets",
    "txBytes",
    "rxPackets",
    "rxBytes",
    "txError",
    "rxError",
    "txDrop",
    "rxDrop",
}


def data_dir() -> Path:
    chosen = os.environ.get("TRAPSNMP_DATA", "").strip()
    if chosen:
        path = Path(chosen).expanduser()
    elif Path("/workspace/data").is_dir():
        path = Path("/workspace/data")
    else:
        path = Path("data")
    path.mkdir(parents=True, exist_ok=True)
    return path


def ini_path() -> Path:
    return data_dir() / "trapsnmp.ini"


def legacy_json_path() -> Path:
    return data_dir() / "ge-master.json"


def _parser() -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    return parser


def _bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _int(value: str | None, default: int) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def load(service) -> None:
    service._loading = True
    try:
        if ini_path().exists():
            parser = _parser()
            try:
                parser.read(ini_path(), encoding="utf-8")
            except (configparser.Error, UnicodeDecodeError) as exc:
                _set_aside(service, exc)
            else:
                _apply(service, parser)
        else:
            _migrate_master(service)
    finally:
        service._loading = False
    if ini_path().is_file():
        try:
            os.chmod(ini_path(), 0o600)
        except OSError:
            log.warning("Could not restrict permissions on %s", ini_path())
    else:
        try:
            save(service)
        except OSError:
            log.exception("Could not create %s", ini_path())


def _set_aside(service, exc: Exception) -> None:
    """Keep a file that cannot be read as trapsnmp.ini.bad and start with defaults."""
    path = ini_path()
    broken = path.with_name(path.name + ".bad")
    try:
        os.replace(path, broken)
        where = f"; it was kept as {broken}"
    except OSError:
        where = ""
    message = f"Could not read {path} ({exc.__class__.__name__}){where}. Started with defaults."
    log.error("%s %s", message, exc)
    trace = getattr(service, "_trace", None)
    if callable(trace):
        trace(message)


def save(service) -> None:
    if getattr(service, "_loading", False):
        return
    parser = _parser()
    parser["snmp"] = {
        "communities": ", ".join(service.snmp.communities),
        "trap_port": str(getattr(service, "trap_port", 162) or 162),
    }
    for user in service.snmp.users:
        parser[f"v3.{user['name']}"] = {
            "level": user.get("level", ""),
            "auth": user.get("auth", ""),
            "auth_key": user.get("authKey", ""),
            "priv": user.get("priv", ""),
            "priv_key": user.get("privKey", ""),
        }
    master = service.radios
    parser["master"] = {
        "host": master.hosts[0] if master.hosts else "",
        **{f"host{number}": master.hosts[number - 1] if len(master.hosts) >= number else "" for number in range(2, MASTER_COUNT + 1)},
        "community": master.community,
        "port": str(master.port),
        "interval": str(master.interval),
        "enabled": "true" if master.enabled else "false",
        "active": "true" if master.active and master.active[0] else "false",
        **{
            f"active{number}": "true" if len(master.active) >= number and master.active[number - 1] else "false"
            for number in range(2, MASTER_COUNT + 1)
        },
    }
    parser["tags"] = {
        "community": service.tags.community,
        "device_ip": service.tags.device_ip,
    }
    upstream = service.opc.upstream
    parser["upstream"] = {
        "enabled": "true" if upstream.get("enabled") else "false",
        "endpoint": upstream.get("endpoint") or "",
        "node_id": upstream.get("nodeId") or "",
    }
    agent = service.agent
    parser["agent"] = {
        "enabled": "true" if agent.enabled else "false",
        "active": "true" if agent.active else "false",
        "accept_all": "true" if agent.accept_all else "false",
        "comparison": agent.comparison,
        "threshold": str(agent.threshold),
        "description": agent.description,
        "contact": agent.contact,
        "name": agent.name,
        "location": agent.location,
        "hosts": ", ".join(agent.hosts),
    }
    for item in agent.communities:
        parser[f"agent.community.{item['name']}"] = {"rights": item.get("rights", "read-only")}
    for index, dest in enumerate(agent.destinations, start=1):
        parser[f"agent.destination.{index}"] = {
            "address": dest.get("address", ""),
            "port": str(dest.get("port", 162)),
            "community": dest.get("community", "public"),
            "version": dest.get("version", "2c"),
        }
    parser["console"] = {
        "password": getattr(service, "console_password", "") or "P@ssw0rd",
        "port": str(getattr(service, "console_port", 8888) or 8888),
    }
    parser["sine"] = {"enabled": "true" if service._sine_on else "false"}
    parser["readback"] = {"enabled": "true" if service.opc.readback_enabled else "false"}
    parser["windows"] = {
        "enabled": "true" if getattr(service, "windows_service", False) else "false",
    }
    for name, password in service.opc.users.passwords.items():
        parser[f"opc.user.{name}"] = {"password": password}
    for master_index, rows in enumerate(service.radios.stations, start=1):
        for index, row in enumerate(rows, start=1):
            if not row or not row.get("mac"):
                continue
            section = {}
            for key in _REMOTE_FIELDS:
                value = row.get(key)
                if value is None or value == "":
                    continue
                if key in ("alarmed", "absent"):
                    section[key] = "true" if value else "false"
                else:
                    section[key] = str(value)
            if section:
                parser[f"master{master_index}.remote.{index}"] = section
    for master_index, rows in enumerate(service.radios.endpoints, start=1):
        for index, row in enumerate(rows, start=1):
            if not row or not row.get("mac"):
                continue
            section = {}
            for key in _ENDPOINT_FIELDS:
                value = row.get(key)
                if value is None or value == "":
                    continue
                if key == "absent":
                    section[key] = "true" if value else "false"
                else:
                    section[key] = str(value)
            if section:
                parser[f"master{master_index}.endpoint.{index}"] = section
    path = ini_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".ini.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write("; trapsnmp settings. Loaded automatically on the next start.\n")
        parser.write(handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)
    os.chmod(path, 0o600)


def _migrate_master(service) -> None:
    try:
        saved = json.loads(legacy_json_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    if not isinstance(saved, dict):
        return
    _apply_master(service.radios, {key: str(value) for key, value in saved.items() if value is not None})
    if "enabled" in saved:
        service.radios.enabled = bool(saved.get("enabled"))


def _apply(service, parser: configparser.ConfigParser) -> None:
    if parser.has_section("snmp"):
        names = [item.strip() for item in parser["snmp"].get("communities", "").split(",") if item.strip()]
        if names:
            service.snmp.communities = names
        raw_port = parser["snmp"].get("trap_port", "").strip()
        if raw_port:
            port = _int(raw_port, 162)
            if port != 161 and 1 <= port <= 65535:
                service.trap_port = port
    users = []
    for section in parser.sections():
        if not section.startswith("v3."):
            continue
        item = parser[section]
        users.append(
            {
                "name": section.split(".", 1)[1],
                "level": item.get("level", "authPriv"),
                "auth": item.get("auth", "SHA"),
                "authKey": item.get("auth_key", ""),
                "priv": item.get("priv", "AES"),
                "privKey": item.get("priv_key", ""),
            }
        )
    valid = []
    for profile in users:
        try:
            valid.append(_clean_user(profile))
        except (KeyError, ValueError) as exc:
            # One bad user used to stop the whole trap receiver at start.
            log.warning("Skipping SNMPv3 user %r in %s: %s", profile.get("name"), ini_path(), exc)
    users = valid
    if users:
        service.snmp.users = users
    if parser.has_section("master"):
        _apply_master(service.radios, parser["master"])
    if parser.has_section("tags"):
        service.tags.community = parser["tags"].get("community", "")
        service.tags.device_ip = parser["tags"].get("device_ip", "")
    if parser.has_section("upstream"):
        item = parser["upstream"]
        service.opc.upstream["enabled"] = _bool(item.get("enabled"))
        service.opc.upstream["endpoint"] = item.get("endpoint", "")
        service.opc.upstream["nodeId"] = item.get("node_id", "")
        service.opc.upstream["status"] = "Armed" if service.opc.upstream["enabled"] else "Not forwarding"
    if parser.has_section("agent"):
        item = parser["agent"]
        agent = service.agent
        agent.enabled = _bool(item.get("enabled"), True)
        agent.active = _bool(item.get("active"), False)
        agent.accept_all = _bool(item.get("accept_all"), True)
        agent._store["enabled"] = agent.enabled
        comparison = item.get("comparison", agent.comparison)
        if comparison in COMPARISONS:
            agent.comparison = comparison
        elif comparison:
            log.warning("Ignoring unknown agent comparison %r in %s", comparison, ini_path())
        agent.threshold = _int(item.get("threshold"), agent.threshold)
        agent.description = item.get("description", agent.description)
        agent.contact = item.get("contact", "")
        agent.name = item.get("name", agent.name)
        agent.location = item.get("location", "")
        agent.hosts = [host.strip() for host in item.get("hosts", "").split(",") if host.strip()]
        agent._reset_values()
    communities = []
    for section in parser.sections():
        if section.startswith("agent.community."):
            communities.append(
                {
                    "name": section.split(".", 2)[2],
                    "rights": parser[section].get("rights", "read-only"),
                }
            )
    if communities:
        service.agent.communities = communities
    destinations = []
    numbered = []
    for section in parser.sections():
        if section.startswith("agent.destination."):
            try:
                numbered.append((int(section.rsplit(".", 1)[1]), section))
            except ValueError:
                continue
    for _index, section in sorted(numbered):
        item = parser[section]
        destinations.append(
            {
                "address": item.get("address", ""),
                "port": _int(item.get("port"), 162),
                "community": item.get("community", "public"),
                "version": item.get("version", "2c"),
            }
        )
    if numbered:
        service.agent.destinations = destinations
    if parser.has_section("console"):
        password = parser["console"].get("password", "")
        if password:
            service.console_password = password
            service._console_from_file = True
        port = _int(parser["console"].get("port"), 0)
        if 1 <= port <= 65535:
            service.console_port = port
    # A [sine] section from an older file is ignored. The RSSI sine starts
    # stopped and is started from the Simulation page.
    opc_users: dict[str, str] = {}
    for section in parser.sections():
        if section.startswith("opc.user."):
            password = parser[section].get("password", "")
            if password:
                opc_users[section[len("opc.user.") :]] = password
    if opc_users:
        service.opc.users.passwords = opc_users
    # [readback] from an older file is ignored. The internal OPC UA session
    # starts stopped and is started from the Publish page.
    service.opc.readback_enabled = False
    if parser.has_section("readback") and parser["readback"].get("enabled", "false").strip().lower() == "true":
        service._readback_reset = True
    if parser.has_section("windows"):
        service.windows_service = parser["windows"].get("enabled", "false").strip().lower() == "true"
    loaded: list[list[dict]] = [[], [], []]
    legacy = []
    slots = []
    for section in parser.sections():
        if section.startswith("master") and ".remote." in section:
            try:
                master_index = int(section[6 : section.index(".remote.")])
                remote_index = int(section.rsplit(".", 1)[1])
            except ValueError:
                continue
            if master_index < 1 or master_index > MASTER_COUNT:
                continue
            slots.append((master_index, remote_index, section))
            continue
        if section.startswith("remote."):
            try:
                legacy.append((int(section.split(".", 1)[1]), section))
            except ValueError:
                continue
    groups: list[list] = [[] for _ in range(MASTER_COUNT)]
    for master_index, remote_index, section in sorted(slots):
        row = _remote_row(parser[section])
        if not row or remote_index < 1 or remote_index > _MAX_REMOTES:
            continue
        group = groups[master_index - 1]
        while len(group) < remote_index:
            group.append(None)
        group[remote_index - 1] = row
    loaded = groups
    if not any(row for group in loaded for row in group if row):
        for _index, section in sorted(legacy):
            row = _remote_row(parser[section])
            if row and len(loaded[0]) < _MAX_REMOTES:
                loaded[0].append(row)
    if any(row for row in loaded[0] if row):
        hosts = list(service.radios.hosts)
        if hosts and hosts[0]:
            for row in loaded[0]:
                if not row:
                    continue
                if not row.get("master"):
                    row["master"] = hosts[0]
                row["source"] = hosts[0]
    service.radios.stations = loaded
    ends: list[list] = [[] for _ in range(MASTER_COUNT)]
    for section in parser.sections():
        if not (section.startswith("master") and ".endpoint." in section):
            continue
        try:
            master_index = int(section[6 : section.index(".endpoint.")])
            endpoint_index = int(section.rsplit(".", 1)[1])
        except ValueError:
            continue
        if master_index < 1 or master_index > MASTER_COUNT or endpoint_index < 1 or endpoint_index > ENDPOINT_SLOTS:
            continue
        row = _remote_row_fields(parser[section], _ENDPOINT_FIELDS)
        if not row or not row.get("mac"):
            continue
        group = ends[master_index - 1]
        while len(group) < endpoint_index:
            group.append(None)
        group[endpoint_index - 1] = row
    service.radios.endpoints = ends
    for master_index, rows in enumerate(loaded, start=1):
        for row in rows:
            if not row:
                continue
            stats = {}
            for key in ("txPackets", "txBytes", "rxPackets", "rxBytes", "txError", "rxError", "txDrop", "rxDrop"):
                if key in row:
                    stats[key] = int(row[key])
            if stats:
                service._sine_stats[(master_index, row.get("mac") or len(service._sine_stats))] = stats


def _remote_row(item) -> dict:
    return _remote_row_fields(item, _REMOTE_FIELDS)


def _remote_row_fields(item, fields) -> dict:
    row = {}
    for key in fields:
        if key not in item:
            continue
        raw = item.get(key, "")
        if key == "alarmed" or key == "absent":
            row[key] = _bool(raw)
        elif key in _REMOTE_INTS:
            row[key] = _int(raw, 0)
        else:
            row[key] = raw
    return row


def _apply_master(master, item) -> None:
    hosts = list(DEFAULT_HOSTS)
    for number in range(1, MASTER_COUNT + 1):
        key = "host" if number == 1 else f"host{number}"
        if key in item:
            hosts[number - 1] = str(item.get(key) or "").strip()
    master.hosts = hosts
    community = str(item.get("community") or "").strip()
    if community:
        master.community = community
    port = _int(item.get("port"), master.port)
    interval = _int(item.get("interval"), master.interval)
    if 1 <= port <= 65535:
        master.port = port
    if 5 <= interval <= 300:
        master.interval = interval
    active_keys = ["active"] + [f"active{number}" for number in range(2, MASTER_COUNT + 1)]
    if any(key in item for key in active_keys):
        flags = [False] * MASTER_COUNT
        for number, key in enumerate(active_keys):
            if key in item:
                flags[number] = _bool(str(item.get(key)))
        master.active = flags
    elif "enabled" in item:
        master.enabled = _bool(str(item.get("enabled")))

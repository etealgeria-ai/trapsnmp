"""OPC UA server for trap state, plus an optional client that forwards each trap."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from collections import deque
from datetime import datetime, timezone

from asyncua import Client, Server, ua

from trapsnmp.durable_queue import DurableQueue
from trapsnmp.opc_users import USER_POLICY, PasswordUsers
from trapsnmp.reliability import env_int
from trapsnmp.pki import PROFILES, Pki
from trapsnmp.radios import (
    ENDPOINT_COLUMNS,
    ENDPOINT_SLOTS,
    LN_SLOTS,
    MASTER_COUNT,
    OPC_TAGS,
    STATUS_COLUMNS,
    column_values,
    radio_display_name,
    remote_opc_values,
)
from trapsnmp.trap_tags import startup_nodes

log = logging.getLogger("trapsnmp.opcua")
UPSTREAM_QUEUE_LIMIT = 32


def upstream_queue_path():
    from trapsnmp.settings import ini_path

    return ini_path().with_name("upstream-queue.json")


def load_upstream_queue(path=None, limit: int = UPSTREAM_QUEUE_LIMIT) -> list[str]:
    target = path or upstream_queue_path()
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeError):
        return []
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, str)][-limit:]


def save_upstream_queue(items, path=None) -> None:
    target = path or upstream_queue_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(".json.tmp")
    payload = json.dumps(list(items)[-UPSTREAM_QUEUE_LIMIT:], separators=(",", ":"))
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(temporary, 0o600)
    os.replace(temporary, target)
    os.chmod(target, 0o600)

_TAG_TYPES = {
    "bool": ua.VariantType.Boolean,
    "string": ua.VariantType.String,
    "int": ua.VariantType.Int32,
    "uint": ua.VariantType.UInt32,
}
_TAG_INITIAL = {"bool": False, "string": "", "int": 0, "uint": 0}

NS_URI = "urn:trapsnmp:snmp"
SLOT_COUNT = 8
REMOTE_TAG_COUNT = 255
MASTERS = tuple(f"Master{number}" for number in range(1, MASTER_COUNT + 1))

LATEST_FIELDS = (
    ("Source", ua.VariantType.String, ""),
    ("SourcePort", ua.VariantType.UInt16, 0),
    ("Community", ua.VariantType.String, ""),
    ("User", ua.VariantType.String, ""),
    ("SecurityLevel", ua.VariantType.String, ""),
    ("Version", ua.VariantType.String, ""),
    ("Kind", ua.VariantType.String, ""),
    ("TrapOid", ua.VariantType.String, ""),
    ("TrapName", ua.VariantType.String, ""),
    ("Severity", ua.VariantType.String, ""),
    ("SeverityCode", ua.VariantType.UInt16, 0),
    ("SysUpTime", ua.VariantType.UInt32, 0),
    ("Message", ua.VariantType.String, ""),
    ("Varbinds", ua.VariantType.String, ""),
)


def _iso(value) -> str:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat(timespec="seconds")
    return "" if value is None else str(value)


def _node_path(key: str) -> str:
    if key.startswith("Recent.") and key.count(".") >= 2:
        _folder, slot, name = key.split(".", 2)
        return f"/Objects/trapsnmp/Recent/Slot{slot}/{name}"
    if key.startswith("Master") and key.split(".", 1)[0] in MASTERS and key.count(".") >= 2:
        master, child, name = key.split(".", 2)
        if child.startswith("Remote"):
            return f"/Objects/trapsnmp/Radios/{master}/Remotes/{child}/{name}"
        if child.startswith("Ln"):
            return f"/Objects/trapsnmp/Radios/{master}/Ln/{child}/{name}"
        if child.startswith("Endpoint"):
            return f"/Objects/trapsnmp/Radios/{master}/Endpoints/{child}/{name}"
        return f"/Objects/trapsnmp/Radios/{master}/{child}/{name}"
    if key.startswith("Remote") and key[6:7].isdigit() and "." in key:
        folder, name = key.split(".", 1)
        return f"/Objects/trapsnmp/Radios/{folder}/{name}"
    if key.startswith("Radios."):
        rest = key[len("Radios.") :]
        if "." not in rest:
            return f"/Objects/trapsnmp/Radios/{rest}"
        folder, name = rest.rsplit(".", 1)
        return f"/Objects/trapsnmp/Radios/{folder}/{name}"
    if key.startswith(("Latest.", "Gateway.", "Upstream.")):
        folder, name = key.split(".", 1)
        return f"/Objects/trapsnmp/{folder}/{name}"
    return f"/Objects/trapsnmp/Tags/{key}"


def _opc_text(value) -> tuple[str, str]:
    if isinstance(value, bool):
        return "Boolean", "true" if value else "false"
    if isinstance(value, int):
        return "Int32", str(value)
    if isinstance(value, datetime):
        return "DateTime", _iso(value)
    if value is None:
        return "Null", ""
    return "String", str(value)


class OpcuaBridge:
    def __init__(self) -> None:
        self.ready = False
        self.error: str | None = None
        self.endpoint = "opc.tcp://127.0.0.1:4840/trapsnmp/"
        self.namespace_index = 0
        self.event_count = 0
        self.pki: Pki | None = None
        self.users = PasswordUsers()
        self.nodes: dict = {}
        self.node_ids: dict[str, str] = {}
        self._server: Server | None = None
        self._events = None
        self._reader: Client | None = None
        self._forwarder: Client | None = None
        self._forward_url = ""
        self._forward_lock = asyncio.Lock()
        self._forward_pause_until = 0.0
        self._forward_pause_reason = ""
        self._durable = DurableQueue(
            upstream_queue_path().with_name("upstream-queue.sqlite3"),
            env_int("TRAPSNMP_QUEUE_CAPACITY", 100_000, 1, 10_000_000),
        )
        self._enqueue_lock = asyncio.Lock()
        self._forward_task: asyncio.Task | None = None
        self._legacy_warned = False
        self._read_lock = asyncio.Lock()
        self.readback_enabled = False
        self._tag_store = None
        self._tags_parent = None
        self._radios_parent = None
        self._radio_folders: dict = {}
        self._radio_keys: set[str] = set()
        self._radio_slots = 0
        self._ns = 0
        self.upstream = {
            "enabled": False,
            "endpoint": "",
            "nodeId": "",
            "status": "Not forwarding",
            "forwarded": 0,
            "failed": 0,
            "queued": 0,
            "held": 0,
        }

    def active_clients(self) -> int:
        server = self._server
        bserver = getattr(server, "bserver", None) if server is not None else None
        clients = getattr(bserver, "clients", None) if bserver is not None else None
        total = len(clients) if clients is not None else 0
        if self.readback_enabled and self._reader is not None and total:
            total -= 1
        return total

    async def start(self) -> None:
        server = Server(user_manager=self.users)
        await server.init()
        await server.set_application_uri("urn:trapsnmp:gateway")
        server.product_uri = "urn:trapsnmp:snmp-opcua"
        server.manufacturer_name = "trapsnmp"
        server.set_server_name("trapsnmp SNMP Gateway")
        server.set_endpoint(self.endpoint)
        server.socket_address = ("0.0.0.0", 4840)
        try:
            self.pki = await Pki.ensure()
            await server.load_certificate(self.pki.cert_file, "der")
            await server.load_private_key(self.pki.key_file)
            server.set_security_policy(list(PROFILES))
            server.set_identity_tokens([ua.AnonymousIdentityToken, ua.UserNameIdentityToken])
            server.set_certificate_validator(self.pki.validator)
        except Exception:
            log.exception("OPC UA certificate setup failed; staying open")
            self.pki = None
            server.set_security_policy([ua.SecurityPolicyType.NoSecurity])
            server.set_identity_tokens([ua.AnonymousIdentityToken, ua.UserNameIdentityToken])
        try:
            idx = await server.register_namespace(NS_URI)
            objects = server.nodes.objects
            root = await objects.add_object(ua.NodeId("trapsnmp", idx), "trapsnmp")
            self.node_ids["trapsnmp"] = f"ns={idx};s=trapsnmp"
            gateway = await root.add_object(ua.NodeId("Gateway", idx), "Gateway")
            latest = await root.add_object(ua.NodeId("Latest", idx), "Latest")
            recent = await root.add_object(ua.NodeId("Recent", idx), "Recent")
            upstream = await root.add_object(ua.NodeId("Upstream", idx), "Upstream")

            async def add_var(parent, node_key: str, browse: str, value, variant):
                node = await parent.add_variable(
                    ua.NodeId(node_key, idx), browse, value, varianttype=variant
                )
                self.nodes[node_key] = node
                self.node_ids[node_key] = f"ns={idx};s={node_key}"
                short = radio_display_name(browse)
                if short != browse:
                    await node.write_attribute(
                        ua.AttributeIds.DisplayName,
                        ua.DataValue(ua.Variant(ua.LocalizedText(short), ua.VariantType.LocalizedText)),
                    )
                return node

            async def add_table(parent, key: str, browse: str, columns):
                folder = await parent.add_object(ua.NodeId(key, idx), browse)
                await add_var(folder, f"{key}.if_index", "if_index", 0, ua.VariantType.UInt32)
                for _column, _field, name, kind in columns:
                    opc_kind = {"mac": "string", "ip": "string", "text": "string", "link": "string", "mod": "string", "modtype": "string", "init": "string", "device": "string", "fec": "string", "radio": "string", "alarm": "string", "int": "int", "uint": "uint", "bool": "bool"}[kind]
                    await add_var(folder, f"{key}.{name}", name, _TAG_INITIAL[opc_kind], _TAG_TYPES[opc_kind])

            await add_var(gateway, "Gateway.Listening", "Listening", False, ua.VariantType.Boolean)
            await add_var(gateway, "Gateway.UdpPort", "UdpPort", 0, ua.VariantType.UInt16)
            await add_var(gateway, "Gateway.TrapCount", "TrapCount", 0, ua.VariantType.UInt64)
            await add_var(gateway, "Gateway.InformCount", "InformCount", 0, ua.VariantType.UInt64)
            await add_var(gateway, "Gateway.LastError", "LastError", "", ua.VariantType.String)
            received = datetime(1970, 1, 1, tzinfo=timezone.utc)
            await add_var(latest, "Latest.ReceivedAt", "ReceivedAt", received, ua.VariantType.DateTime)
            for name, variant, initial in LATEST_FIELDS:
                await add_var(latest, f"Latest.{name}", name, initial, variant)
            for slot in range(1, SLOT_COUNT + 1):
                folder = await recent.add_object(ua.NodeId(f"Recent.{slot}", idx), f"Slot{slot}")
                for name in ("TrapOid", "TrapName", "Source", "Severity", "ReceivedAt"):
                    await add_var(
                        folder,
                        f"Recent.{slot}.{name}",
                        name,
                        "",
                        ua.VariantType.String,
                    )
            await add_var(upstream, "Upstream.Inbox", "Inbox", "", ua.VariantType.String)
            await self.nodes["Upstream.Inbox"].set_writable(True)
            await add_var(upstream, "Upstream.Status", "Status", "Not forwarding", ua.VariantType.String)
            await add_var(upstream, "Upstream.Forwarded", "Forwarded", 0, ua.VariantType.UInt64)
            await add_var(upstream, "Upstream.Queued", "Queued", 0, ua.VariantType.UInt64)
            await add_var(upstream, "Upstream.Held", "Held", 0, ua.VariantType.UInt64)
            await add_var(upstream, "Upstream.Failed", "Failed", 0, ua.VariantType.UInt64)

            self._ns = idx
            radios = await root.add_object(ua.NodeId("Radios", idx), "Radios")
            self._radios_parent = radios
            await add_var(radios, "Radios.Count", "Count", 0, ua.VariantType.UInt32)
            await add_var(radios, "Radios.Master", "Master", "", ua.VariantType.String)
            await add_var(radios, "Radios.Error", "Error", "", ua.VariantType.String)
            for master in range(1, MASTER_COUNT + 1):
                parent = await radios.add_object(ua.NodeId(f"Master{master}", idx), f"Master{master}")
                diag = await parent.add_object(ua.NodeId(f"Master{master}.Diagnostics", idx), "Diagnostics")
                for label in ("Remote", "Ln", "Endpoint"):
                    prefix = f"Master{master}.Diagnostics.{label}"
                    await add_var(diag, prefix + "CommOK", label + "CommOK", False, ua.VariantType.Boolean)
                    await add_var(diag, prefix + "LastSuccess", label + "LastSuccess", "", ua.VariantType.String)
                    await add_var(diag, prefix + "Error", label + "Error", "Not yet acquired", ua.VariantType.String)
                    await add_var(diag, prefix + "FailureCount", label + "FailureCount", 0, ua.VariantType.UInt64)
                await add_var(diag, f"Master{master}.Diagnostics.PollDurationMs", "PollDurationMs", 0, ua.VariantType.UInt32)
                ln = await parent.add_object(ua.NodeId(f"Master{master}.Ln", idx), "Ln")
                for number in range(1, LN_SLOTS + 1):
                    await add_table(ln, f"Master{master}.Ln{number}", f"Ln{number}", STATUS_COLUMNS)
                for number in range(1, ENDPOINT_SLOTS + 1):
                    await add_table(parent, f"Master{master}.Endpoint{number}", f"Endpoint{number}", ENDPOINT_COLUMNS)
                remotes = await parent.add_object(ua.NodeId(f"Master{master}.Remotes", idx), "Remotes")
                for number in range(1, REMOTE_TAG_COUNT + 1):
                    folder = await remotes.add_object(
                        ua.NodeId(f"Master{master}.Remote{number}", idx),
                        f"Remote{number}",
                    )
                    for name, kind in OPC_TAGS:
                        node = await add_var(
                            folder,
                            f"Master{master}.Remote{number}.{name}",
                            name,
                            _TAG_INITIAL[kind],
                            _TAG_TYPES[kind],
                        )
                        short = radio_display_name(name)
                        if short != name:
                            await node.write_attribute(
                                ua.AttributeIds.DisplayName,
                                ua.DataValue(ua.Variant(ua.LocalizedText(short), ua.VariantType.LocalizedText)),
                            )
            event_type = await server.create_custom_event_type(
                idx,
                "SnmpTrapEvent",
                ua.ObjectIds.BaseEventType,
                [
                    ("TrapOid", ua.VariantType.String),
                    ("SourceAddress", ua.VariantType.String),
                    ("Community", ua.VariantType.String),
                    ("SeverityName", ua.VariantType.String),
                    ("Varbinds", ua.VariantType.String),
                ],
            )
            self._events = await server.get_event_generator(event_type, root)
            await server.start()
            self._arm_tag_writes(server)
        except Exception as exc:
            self.error = str(exc)
            self.ready = False
            log.exception("OPC UA server failed")
            try:
                await server.stop()
            except Exception:
                pass
            return
        self._server = server
        self.namespace_index = idx
        self.ready = True
        self.error = None
        log.info("OPC UA server at %s (ns=%s)", self.endpoint, idx)
        if not self.readback_enabled:
            return
        try:
            await self._connect_reader()
        except Exception as exc:
            log.warning("OPC UA readback client not connected yet: %s", exc)

    async def set_listener(self, listening: bool, port: int) -> None:
        if not self.ready:
            return
        await self._write("Gateway.Listening", listening, ua.VariantType.Boolean)
        await self._write("Gateway.UdpPort", int(port or 0), ua.VariantType.UInt16)

    async def publish(self, trap: dict, history: list[dict], counts: dict) -> dict:
        result = {"event": False, "written": 0, "upstream": "skipped", "error": None}
        if self.upstream["enabled"]:
            result["upstream"] = await self._forward(trap)
        if not self.ready:
            result["error"] = self.error or "OPC UA server is not running"
            return result
        try:
            pairs = [
                ("Latest.Source", trap["source"], ua.VariantType.String),
                ("Latest.SourcePort", int(trap["sourcePort"]), ua.VariantType.UInt16),
                ("Latest.Community", trap["community"], ua.VariantType.String),
                ("Latest.User", trap.get("user", ""), ua.VariantType.String),
                ("Latest.SecurityLevel", trap.get("securityLevel", ""), ua.VariantType.String),
                ("Latest.Version", trap["version"], ua.VariantType.String),
                ("Latest.Kind", trap["kind"], ua.VariantType.String),
                ("Latest.TrapOid", trap["trapOid"], ua.VariantType.String),
                ("Latest.TrapName", trap["trapName"], ua.VariantType.String),
                ("Latest.Severity", trap["severity"], ua.VariantType.String),
                ("Latest.SeverityCode", int(trap["severityCode"]), ua.VariantType.UInt16),
                ("Latest.SysUpTime", int(trap["sysUpTime"]), ua.VariantType.UInt32),
                ("Latest.Message", trap["message"], ua.VariantType.String),
                ("Latest.Varbinds", trap["varbindsJson"], ua.VariantType.String),
                ("Latest.ReceivedAt", trap["received"], ua.VariantType.DateTime),
                ("Gateway.TrapCount", int(counts["traps"]), ua.VariantType.UInt64),
                ("Gateway.InformCount", int(counts["informs"]), ua.VariantType.UInt64),
                ("Gateway.LastError", "", ua.VariantType.String),
            ]
            for key, value, variant in pairs:
                await self._write(key, value, variant)
            for slot in range(1, SLOT_COUNT + 1):
                item = history[slot - 1] if slot - 1 < len(history) else None
                fields = {
                    "TrapOid": item["trapOid"] if item else "",
                    "TrapName": item["trapName"] if item else "",
                    "Source": item["source"] if item else "",
                    "Severity": item["severity"] if item else "",
                    "ReceivedAt": item["receivedAt"] if item else "",
                }
                for name, value in fields.items():
                    await self._write(f"Recent.{slot}.{name}", value, ua.VariantType.String)
            result["written"] = len(pairs) + SLOT_COUNT * 5
            self._events.event.TrapOid = trap["trapOid"]
            self._events.event.SourceAddress = trap["source"]
            self._events.event.Community = trap["community"]
            self._events.event.SeverityName = trap["severity"]
            self._events.event.Varbinds = trap["varbindsJson"][:4000]
            self._events.event.Severity = int(trap["severityCode"])
            await self._events.trigger(message=trap["message"])
            self.event_count += 1
            result["event"] = True
        except Exception as exc:
            result["error"] = str(exc)
            log.exception("OPC UA publish failed")
            try:
                await self._write("Gateway.LastError", str(exc)[:400], ua.VariantType.String)
            except Exception:
                pass
            return result
        return result

    async def set_readback(self, enabled: bool) -> None:
        async with self._read_lock:
            self.readback_enabled = bool(enabled)
            if not self.readback_enabled:
                await self._drop_reader()
                log.info("Internal OPC UA readback session stopped")
                return
            if self.ready and self._reader is None:
                await self._connect_reader()
                log.info("Internal OPC UA readback session started")

    async def readback(self) -> dict:
        if not self.readback_enabled:
            return {"ok": False, "enabled": False, "error": "Internal readback is off"}
        if not self.ready:
            return {"ok": False, "enabled": True, "error": self.error or "OPC UA server is not running"}
        async with self._read_lock:
            if not self.readback_enabled:
                return {"ok": False, "enabled": False, "error": "Internal readback is off"}
            result = await self._readback()
        result["enabled"] = True
        return result

    async def _readback(self) -> dict:
        keys = (
            "Latest.TrapOid",
            "Latest.TrapName",
            "Latest.Source",
            "Latest.Community",
            "Latest.User",
            "Latest.SecurityLevel",
            "Latest.Version",
            "Latest.Kind",
            "Latest.Severity",
            "Latest.SeverityCode",
            "Latest.Message",
            "Latest.SysUpTime",
            "Gateway.TrapCount",
            "Gateway.InformCount",
            "Gateway.UdpPort",
            "Upstream.Inbox",
            "Upstream.Status",
        )
        try:
            values = await self._read_keys(keys)
        except Exception as exc:
            await self._drop_reader()
            try:
                values = await self._read_keys(keys)
            except Exception as again:
                return {"ok": False, "error": str(again or exc)}
        received = ""
        try:
            if self._reader is not None:
                when = await self._reader.get_node(self.node_ids["Latest.ReceivedAt"]).read_value()
                received = _iso(when)
        except Exception:
            received = ""
        return {
            "ok": True,
            "error": None,
            "trapOid": values["Latest.TrapOid"],
            "trapName": values["Latest.TrapName"],
            "source": values["Latest.Source"],
            "community": values["Latest.Community"],
            "user": values["Latest.User"],
            "securityLevel": values["Latest.SecurityLevel"],
            "version": values["Latest.Version"],
            "kind": values["Latest.Kind"],
            "severity": values["Latest.Severity"],
            "severityCode": values["Latest.SeverityCode"],
            "message": values["Latest.Message"],
            "sysUpTime": values["Latest.SysUpTime"],
            "trapCount": values["Gateway.TrapCount"],
            "informCount": values["Gateway.InformCount"],
            "udpPort": values["Gateway.UdpPort"],
            "receivedAt": received,
            "inbox": values["Upstream.Inbox"],
            "upstreamStatus": values["Upstream.Status"],
        }

    def _master_child(self, folder: str) -> bool:
        master, _, child = folder.partition(".")
        if master not in MASTERS or not child or "." in child:
            return False
        if child.startswith("Ln") and child[2:].isdigit():
            return 1 <= int(child[2:]) <= LN_SLOTS
        if child.startswith("Endpoint") and child[8:].isdigit():
            return 1 <= int(child[8:]) <= ENDPOINT_SLOTS
        if child.startswith("Remote") and child[6:].isdigit():
            return 1 <= int(child[6:]) <= REMOTE_TAG_COUNT
        return False

    async def browse(self, folder: str, query: str = "") -> dict:
        if not self.ready:
            return {
                "ok": False,
                "error": self.error or "OPC UA server is not running",
                "folders": [],
                "items": [],
            }
        folder = (folder or "Latest").strip() or "Latest"
        query = query.strip().lower()
        ns = self.namespace_index or 2
        folders: list[str] = []
        if folder == "trapsnmp":
            folders = ["Latest", "Gateway", "Upstream", "Recent", "Radios"]
            keys: list[str] = []
        elif folder == "Radios":
            folders = list(MASTERS)
            keys = [key for key in self.nodes if key.startswith("Radios.")]
        elif folder in MASTERS:
            folders = ["Ln", "Endpoints", "Remotes"]
            keys = []
        elif folder in tuple(f"{name}.Ln" for name in MASTERS):
            folders = [f"Ln{number}" for number in range(1, LN_SLOTS + 1)]
            keys = []
        elif folder in tuple(f"{name}.Endpoints" for name in MASTERS):
            folders = [f"Endpoint{number}" for number in range(1, ENDPOINT_SLOTS + 1)]
            keys = []
        elif folder in tuple(f"{name}.Remotes" for name in MASTERS):
            folders = [f"Remote{number}" for number in range(1, REMOTE_TAG_COUNT + 1)]
            keys = []
        elif self._master_child(folder):
            keys = [key for key in self.nodes if key.startswith(folder + ".")]
        elif folder.startswith("Remote") and folder[6:].isdigit() and 1 <= int(folder[6:]) <= REMOTE_TAG_COUNT:
            keys = [key for key in self.nodes if key.startswith(folder + ".")]
        elif folder in ("Latest", "Gateway", "Upstream", "Recent"):
            keys = [key for key in self.nodes if key.startswith(folder + ".")]
        else:
            return {"ok": False, "error": "Unknown folder.", "folders": [], "items": []}
        if query:
            keys = [key for key in keys if query in key.lower()]
        keys.sort()
        truncated = len(keys) > 300
        items = []
        for key in keys[:300]:
            try:
                data_value = await self.nodes[key].read_data_value(False)
                raw = None if data_value.Value is None else data_value.Value.Value
                code = data_value.StatusCode
                quality = code.name if code is not None and getattr(code, "value", 0) else ""
            except Exception:
                raw = None
                quality = ""
            kind, text = _opc_text(raw)
            if quality and quality != "Good":
                text = f"{text} ({quality})" if text else quality
            items.append(
                {
                    "name": radio_display_name(key.split(".")[-1] if "." in key else key),
                    "nodeId": f"ns={ns};s={key}",
                    "path": _node_path(key),
                    "value": text,
                    "type": kind,
                }
            )
        if folder == "Radios":
            for name in MASTERS:
                if query and query not in name.lower():
                    continue
                items.append(
                    {
                        "name": name,
                        "nodeId": f"ns={ns};s={name}",
                        "path": f"/Objects/trapsnmp/Radios/{name}",
                        "value": "",
                        "type": "Object",
                    }
                )
        return {
            "ok": True,
            "folder": folder,
            "endpoint": self.endpoint,
            "namespace": NS_URI,
            "namespaceIndex": ns,
            "folders": folders,
            "items": items,
            "truncated": truncated,
        }

    def security_summary(self) -> dict:
        summary = {
            "policies": ["NoSecurity"],
            "subject": "",
            "expires": "",
            "thumbprint": "",
            "uri": "",
            "trusted": [],
            "rejected": [],
        }
        if self.pki is not None:
            summary.update(self.pki.summary())
        summary["users"] = self.users.names()
        summary["userPolicy"] = USER_POLICY
        return summary

    def configure_upstream(self, *, enabled: bool, endpoint: str, node_id: str) -> None:
        endpoint = endpoint.strip()
        node_id = node_id.strip()
        if enabled:
            if not endpoint.startswith("opc.tcp://"):
                raise ValueError("Endpoint must start with opc.tcp://")
            if not node_id.startswith("ns="):
                raise ValueError("Node id looks like ns=2;s=Upstream.Inbox")
        self.upstream["enabled"] = enabled
        self.upstream["endpoint"] = endpoint
        self.upstream["nodeId"] = node_id
        if not enabled:
            self.upstream["status"] = "Not forwarding"
        else:
            self.upstream["status"] = "Armed"
        self._forward_url = ""
        self._forward_pause_until = 0.0
        self._forward_pause_reason = ""

    def _forward_failed(self, reason: str) -> str:
        text = (reason or "Upstream did not answer").strip() or "Upstream did not answer"
        self.upstream["failed"] += 1
        self.upstream["status"] = text
        return "failed"

    async def _forward(self, trap: dict) -> str:
        payload = {
            "source": trap["source"],
            "sourcePort": trap["sourcePort"],
            "community": trap["community"],
            "user": trap.get("user", ""),
            "securityLevel": trap.get("securityLevel", ""),
            "version": trap["version"],
            "kind": trap["kind"],
            "trapOid": trap["trapOid"],
            "trapName": trap["trapName"],
            "severity": trap["severity"],
            "severityCode": trap["severityCode"],
            "message": trap["message"],
            "receivedAt": trap["receivedAt"],
            "varbinds": trap["varbinds"],
        }
        endpoint, node_id = self.upstream["endpoint"], self.upstream["nodeId"]
        try:
            async with self._enqueue_lock:
                await asyncio.to_thread(self._durable.put, endpoint, node_id, payload)
        except Exception as exc:
            log.exception("upstream trap could not be persisted")
            return self._forward_failed(str(exc))
        self.start_upstream_worker()
        return "queued"

    def start_upstream_worker(self) -> None:
        if self._forward_task is None or self._forward_task.done():
            self._forward_task = asyncio.create_task(self._upstream_worker())
        if upstream_queue_path().exists() and not self._legacy_warned:
            self._legacy_warned = True
            log.warning(
                "Legacy upstream JSON queue retained; import it with the confirmed destination before use"
            )

    async def _upstream_worker(self) -> None:
        previous = None
        delay = 5.0
        retry_at = 0.0
        refresh_at = 0.0
        try:
            while True:
                destination = (self.upstream["endpoint"], self.upstream["nodeId"])
                if destination != previous:
                    previous = destination
                    delay, retry_at = 5.0, 0.0
                try:
                    now = time.monotonic()
                    if now >= refresh_at:
                        total, current = await asyncio.to_thread(self._durable.counts, *destination)
                        self.upstream["queued"] = total
                        self.upstream["held"] = total - current
                        await self._mirror_queue_status()
                        refresh_at = now + 2.0
                    if not self.upstream["enabled"] or not all(destination) or now < retry_at:
                        await asyncio.sleep(1.0)
                        continue
                    item = await asyncio.to_thread(self._durable.head, *destination)
                    if item is None:
                        await asyncio.sleep(1.0)
                        continue
                    row_id, encoded = item
                    async with self._forward_lock:
                        if not self.upstream["enabled"] or destination != (
                            self.upstream["endpoint"],
                            self.upstream["nodeId"],
                        ):
                            continue
                        client = await asyncio.wait_for(self._forward_client(destination[0]), 4.0)
                        if not self.upstream["enabled"] or destination != (
                            self.upstream["endpoint"],
                            self.upstream["nodeId"],
                        ):
                            continue
                        node = client.get_node(destination[1])
                        await asyncio.wait_for(node.write_value(encoded, ua.VariantType.String), 4.0)
                    await asyncio.to_thread(self._durable.acknowledge, row_id)
                    self.upstream["forwarded"] += 1
                    self.upstream["status"] = "Last write succeeded"
                    delay, retry_at = 5.0, 0.0
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._forward_failed(str(exc))
                    log.warning("persistent upstream queue retry: %s", exc)
                    retry_at = time.monotonic() + delay
                    delay = min(delay * 2, 60.0)
                    try:
                        async with self._forward_lock:
                            await asyncio.wait_for(self._drop_forwarder(), 4.0)
                    except Exception:
                        log.exception("could not close upstream client")
                    await asyncio.sleep(1.0)
        finally:
            try:
                await asyncio.wait_for(self._drop_forwarder(), 4.0)
            except Exception:
                pass

    async def _mirror_queue_status(self) -> None:
        if not self.ready:
            return
        try:
            await self._write("Upstream.Status", self.upstream["status"], ua.VariantType.String)
            for label in ("Forwarded", "Queued", "Held", "Failed"):
                await self._write(
                    "Upstream." + label,
                    int(self.upstream.get(label.lower(), 0)),
                    ua.VariantType.UInt64,
                )
        except Exception:
            log.exception("could not mirror upstream status")

    def bind_tag_store(self, store) -> None:
        self._tag_store = store

    async def _install_tag_nodes(self) -> None:
        for address, kind in startup_nodes():
            await self._ensure_tag(address, kind)

    async def _ensure_tag(self, address: str, kind: str):
        if address in self.nodes or self._tags_parent is None:
            return self.nodes.get(address)
        variant = _TAG_TYPES[kind]
        initial = _TAG_INITIAL[kind]
        node = await self._tags_parent.add_variable(
            ua.NodeId(address, self._ns),
            ua.QualifiedName(address, self._ns),
            initial,
            varianttype=variant,
        )
        self.nodes[address] = node
        self.node_ids[address] = f"ns={self._ns};s={address}"
        writable = address == "EVENTS_COUNT" or (kind == "bool" and "[" not in address)
        if writable:
            await node.set_writable(True)
        return node

    def _arm_tag_writes(self, server: Server) -> None:
        bridge = self

        def setter(node, _attr, value):
            node.attributes[_attr].value = value
            ident = node.nodeid.Identifier
            if bridge._tag_store is None or not isinstance(ident, str):
                return
            raw = None if value.Value is None else value.Value.Value
            if ident == "EVENTS_COUNT" or ident in bridge._tag_store.bits or ident.endswith("(T)") or ident.startswith("TRAP_"):
                bridge._tag_store.note_write(ident, raw)

        for address, node in list(self.nodes.items()):
            if address == "EVENTS_COUNT" or address.endswith("(T)") or address.startswith("TRAP_"):
                if "[" in address:
                    continue
                server.set_attribute_value_setter(node.nodeid, setter)

    async def write_tags(self, updates: list[dict]) -> int:
        if not self.ready:
            return 0
        written = 0
        for item in updates:
            address = item["address"]
            kind = item["variant"]
            try:
                if address not in self.nodes:
                    await self._ensure_tag(address, kind)
                    if self._server is not None and kind == "bool":
                        self._arm_one(address)
                await self._write(address, item["value"], _TAG_TYPES[kind])
                written += 1
            except Exception:
                log.exception("tag write failed for %s", address)
        return written

    async def write_station_updates(self, master: int, updates: list[tuple[int, dict]]) -> None:
        if not self.ready:
            return
        for slot, row in updates:
            for name, value, kind in remote_opc_values(row):
                try:
                    await self._write(f"Master{master}.Remote{slot}.{name}", value, _TAG_TYPES[kind])
                except Exception:
                    log.exception("trap remote write failed for Master%s.Remote%s.%s", master, slot, name)

    async def write_rssi_wave(self, rows: list[dict]) -> None:
        await self.write_stations([rows, [], []])

    async def mark_master(self, master: int, rows: list, status) -> None:
        if status == "bad":
            status = ua.StatusCodes.BadOutOfService
        elif status == "uncertain":
            status = ua.StatusCodes.UncertainLastUsableValue
        if not self.ready:
            return
        for number, remote in enumerate(list(rows)[:REMOTE_TAG_COUNT], start=1):
            if not remote or not remote.get("mac"):
                continue
            for name, value, kind in remote_opc_values(remote):
                try:
                    await self._write(f"Master{master}.Remote{number}.{name}", value, _TAG_TYPES[kind], status)
                except Exception:
                    log.exception("remote quality write failed for Master%s.Remote%s.%s", master, number, name)

    async def write_stations(self, stations: list[list[dict]], *, uncertain: bool = False) -> None:
        if not self.ready:
            return
        groups = list(stations[:MASTER_COUNT])
        while len(groups) < MASTER_COUNT:
            groups.append([])
        total = sum(min(len(group), REMOTE_TAG_COUNT) for group in groups)
        try:
            await self._write("Radios.Count", total, ua.VariantType.UInt32)
        except Exception:
            log.exception("radio count write failed")
        for master, rows in enumerate(groups, start=1):
            for number, row in enumerate(rows[:REMOTE_TAG_COUNT], start=1):
                if not row or not row.get("mac"):
                    continue
                if row.get("absent"):
                    status = ua.StatusCodes.BadOutOfService
                elif uncertain:
                    status = ua.StatusCodes.UncertainLastUsableValue
                else:
                    status = None
                for name, value, kind in remote_opc_values(row):
                    try:
                        await self._write(f"Master{master}.Remote{number}.{name}", value, _TAG_TYPES[kind], status)
                    except Exception:
                        log.exception("rssi wave write failed for Master%s.Remote%s.%s", master, number, name)

    async def publish_radios(self, snap: dict) -> int:
        if not self.ready:
            return 0
        written = 0
        master = f"{snap.get('host', '')}:{snap.get('port', '')}"
        try:
            await self._write("Radios.Count", int(snap.get("count") or 0), ua.VariantType.UInt32)
            await self._write("Radios.Master", master, ua.VariantType.String)
            await self._write("Radios.Error", str(snap.get("error") or ""), ua.VariantType.String)
            written += 3
        except Exception:
            log.exception("radio summary write failed")
        current = set()
        for remote in snap.get("remotes") or []:
            key = remote["key"]
            current.add(key)
            rssi = remote.get("rssi")
            down = remote.get("downRssi")
            fields = [
                ("Present", True, "bool"),
                ("Mac", remote["mac"], "string"),
                ("Ip", remote.get("ip") or "", "string"),
                ("Name", remote.get("name") or "", "string"),
                ("Link", remote.get("link") or "", "string"),
                ("IfIndex", int(remote.get("ifIndex") or 0), "uint"),
            ]
            if rssi is not None:
                fields.append(("Rssi", int(rssi), "int"))
            if down is not None:
                fields.append(("DownRssi", int(down), "int"))
            for name, value, kind in fields:
                written += await self._put_radio(key, f"Radios.{key}.{name}", name, value, kind)
        stations = list(snap.get("stations") or [[] for _ in range(MASTER_COUNT)])
        while len(stations) < MASTER_COUNT:
            stations.append([])
        if not any(stations) and snap.get("remotes"):
            stations[0] = list(snap.get("remotes") or [])
        stale = list(snap.get("stale") or [False] * MASTER_COUNT)
        stale_ln = list(snap.get("staleLn") or stale)
        stale_end = list(snap.get("staleEndpoints") or stale)
        for master, remotes in enumerate(stations[:MASTER_COUNT], start=1):
            offline = bool(stale[master - 1]) if master - 1 < len(stale) else False
            ln_offline = bool(stale_ln[master - 1]) if master - 1 < len(stale_ln) else offline
            end_offline = bool(stale_end[master - 1]) if master - 1 < len(stale_end) else offline
            for number, remote in enumerate(remotes[:REMOTE_TAG_COUNT], start=1):
                if not remote or not remote.get("mac"):
                    continue
                if offline:
                    status = ua.StatusCodes.UncertainNoCommunicationLastUsableValue
                elif remote.get("absent"):
                    status = ua.StatusCodes.BadOutOfService
                else:
                    status = None
                for name, value, kind in remote_opc_values(remote):
                    try:
                        await self._write(
                            f"Master{master}.Remote{number}.{name}",
                            value,
                            _TAG_TYPES[kind],
                            status,
                        )
                        written += 1
                    except Exception:
                        log.exception("remote tag write failed for Master%s.Remote%s.%s", master, number, name)
            written += await self._write_mib(master, "Ln", LN_SLOTS, STATUS_COLUMNS, (list(snap.get("interfaces") or []) + [[] for _ in range(MASTER_COUNT)])[master - 1], ln_offline)
            written += await self._write_mib(master, "Endpoint", ENDPOINT_SLOTS, ENDPOINT_COLUMNS, (list(snap.get("endpoints") or []) + [[] for _ in range(MASTER_COUNT)])[master - 1], end_offline)
            health = (list(snap.get("tableHealth") or []) + [{} for _ in range(MASTER_COUNT)])[master - 1]
            prefix = f"Master{master}.Diagnostics."
            try:
                active = (list(snap.get("active") or []) + [False] * MASTER_COUNT)[master - 1]
                for label, key, offline_flag in (
                    ("Remote", "remote", offline),
                    ("Ln", "ln", ln_offline),
                    ("Endpoint", "end", end_offline),
                ):
                    item = health.get(key, {})
                    await self._write(
                        prefix + label + "CommOK",
                        bool(active and not offline_flag and item.get("lastSuccess")),
                        ua.VariantType.Boolean,
                    )
                    await self._write(prefix + label + "LastSuccess", str(item.get("lastSuccess", "")), ua.VariantType.String)
                    await self._write(prefix + label + "Error", str(item.get("error", "")), ua.VariantType.String)
                    await self._write(prefix + label + "FailureCount", int(item.get("failures", 0)), ua.VariantType.UInt64)
                duration = (list(snap.get("pollDurationMs") or []) + [0] * MASTER_COUNT)[master - 1]
                await self._write(prefix + "PollDurationMs", int(duration), ua.VariantType.UInt32)
            except Exception:
                log.exception("master diagnostics write failed for Master%s", master)
        for key in list(self._radio_keys):
            if key in current:
                continue
            written += await self._put_radio(key, f"Radios.{key}.Present", "Present", False, "bool")
        self._radio_keys = current
        return written

    async def _write_mib(self, master: int, label: str, limit: int, columns, rows, offline: bool) -> int:
        written = 0
        group = list(rows or [])
        for number, row in enumerate(group[:limit], start=1):
            if not row:
                continue
            if offline:
                status = ua.StatusCodes.UncertainNoCommunicationLastUsableValue
            elif row.get("absent"):
                status = ua.StatusCodes.BadOutOfService
            else:
                status = None
            for name, value, kind in column_values(row, columns):
                try:
                    await self._write(f"Master{master}.{label}{number}.{name}", value, _TAG_TYPES[kind], status)
                    written += 1
                except Exception:
                    log.exception("MIB write failed for Master%s.%s%s.%s", master, label, number, name)
        return written

    async def _put_radio(self, key: str, address: str, browse: str, value, kind: str) -> int:
        try:
            await self._ensure_radio(key, address, browse, kind)
            await self._write(address, value, _TAG_TYPES[kind])
        except Exception:
            log.exception("radio write failed for %s", address)
            return 0
        return 1

    async def _ensure_radio(self, key: str, address: str, browse: str, kind: str):
        if address in self.nodes or self._radios_parent is None:
            return self.nodes.get(address)
        folder = self._radio_folders.get(key)
        if folder is None:
            folder = await self._radios_parent.add_object(
                ua.NodeId(f"Radios.{key}", self._ns),
                key,
            )
            self._radio_folders[key] = folder
        node = await folder.add_variable(
            ua.NodeId(address, self._ns),
            ua.QualifiedName(browse, self._ns),
            _TAG_INITIAL[kind],
            varianttype=_TAG_TYPES[kind],
        )
        self.nodes[address] = node
        self.node_ids[address] = f"ns={self._ns};s={address}"
        return node

    def _arm_one(self, address: str) -> None:
        node = self.nodes.get(address)
        if node is None or self._server is None:
            return

        bridge = self

        def setter(ndata, attr, value):
            ndata.attributes[attr].value = value
            if bridge._tag_store is not None:
                raw = None if value.Value is None else value.Value.Value
                bridge._tag_store.note_write(address, raw)

        self._server.set_attribute_value_setter(node.nodeid, setter)

    async def read_tag(self, address: str):
        if not self.ready or not self.readback_enabled or address not in self.node_ids:
            return None
        async with self._read_lock:
            if not self.readback_enabled:
                return None
            if self._reader is None:
                await self._connect_reader()
            node = self._reader.get_node(self.node_ids[address])
            return await node.read_value()

    async def _write(self, key: str, value, variant: ua.VariantType, status=None) -> None:
        if status is None:
            await self.nodes[key].write_value(value, variant)
            return
        await self.nodes[key].write_value(
            ua.DataValue(ua.Variant(value, variant), ua.StatusCode(status))
        )

    async def _connect_reader(self) -> None:
        if not self.readback_enabled or self._reader is not None:
            return
        client = Client(self.endpoint)
        client.session_timeout = 600_000
        await client.connect()
        if not self.readback_enabled:
            try:
                await client.disconnect()
            except Exception:
                pass
            return
        self._reader = client

    async def _drop_reader(self) -> None:
        client = self._reader
        self._reader = None
        if client is not None:
            try:
                await client.disconnect()
            except Exception:
                pass

    async def _read_keys(self, keys: tuple[str, ...]) -> dict:
        if not self.readback_enabled:
            raise RuntimeError("Internal readback is off")
        if self._reader is None:
            await self._connect_reader()
        if self._reader is None:
            raise RuntimeError("Internal readback is off")
        out = {}
        for key in keys:
            value = await self._reader.get_node(self.node_ids[key]).read_value()
            out[key] = _iso(value) if isinstance(value, datetime) else value
        return out

    async def _forward_client(self, url: str | None = None) -> Client:
        url = self.upstream["endpoint"] if url is None else url
        if self._forwarder is not None and self._forward_url == url:
            return self._forwarder
        await self._drop_forwarder()
        client = Client(url)
        client.session_timeout = 10_000
        try:
            await client.connect()
        except BaseException:
            try:
                await client.disconnect()
            except Exception:
                pass
            raise
        self._forwarder = client
        self._forward_url = url
        return client

    async def _drop_forwarder(self) -> None:
        client = self._forwarder
        self._forwarder = None
        self._forward_url = ""
        if client is not None:
            try:
                await client.disconnect()
            except Exception:
                pass

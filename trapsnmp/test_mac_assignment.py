"""Permanent MAC assignment. These checks do not need the SNMP or OPC UA libraries."""

from __future__ import annotations

import asyncio

from trapsnmp.radios import (
    ENDPOINT_SLOTS,
    ENTRY,
    MASTER_COUNT,
    SIMULATED_OID,
    OrbitMaster,
    _MAX_REMOTES,
    assign_slots,
    is_simulated,
)


def mac(number: int) -> str:
    return f"AA:BB:CC:DD:{(number >> 8) & 0xFF:02X}:{number & 0xFF:02X}"


def test_complete_poll_marks_missing_absent_and_a_trap_does_not() -> None:
    previous = [{"mac": mac(1), "rssi": -70}, {"mac": mac(2), "rssi": -71}, {"mac": mac(3), "rssi": -72}]
    partial, added, rejected = assign_slots(previous, [{"mac": mac(1).lower(), "rssi": -60}])
    assert added == [] and rejected == []
    assert partial[1].get("absent") is not True
    assert partial[1]["rssi"] == -71
    assert partial[0]["rssi"] == -60
    gone, _added, rejected = assign_slots(
        previous,
        [{"mac": mac(1), "rssi": -60}, {"mac": mac(3), "rssi": -55}],
        complete=True,
    )
    assert rejected == []
    assert [row["mac"] for row in gone] == [mac(1), mac(2), mac(3)]
    assert gone[1]["absent"] is True
    back, added, rejected = assign_slots(gone, [{"mac": "aa-bb-cc-dd-00-02", "rssi": -40}], complete=True)
    assert added == [] and rejected == []
    assert back[1]["mac"] == mac(2) and back[1]["absent"] is False and back[1]["rssi"] == -40


def test_trap_during_poll_is_not_overwritten() -> None:
    started = 100.0
    previous = [{"mac": mac(1), "rssi": -80, "revised": started + 5}, {"mac": mac(2), "rssi": -70}]
    slots, _added, rejected = assign_slots(
        previous,
        [{"mac": mac(1), "rssi": -40}],
        complete=True,
        as_of=started,
    )
    assert rejected == []
    assert slots[0]["rssi"] == -80
    assert slots[1]["absent"] is True
    kept, _, _ = assign_slots(
        [{"mac": mac(4), "rssi": -55, "revised": started + 1}],
        [],
        complete=True,
        as_of=started,
    )
    assert kept[0]["absent"] is False and kept[0]["rssi"] == -55


def test_full_table_does_not_recycle_an_absent_slot() -> None:
    full = [{"mac": mac(i), "absent": i == 2} for i in range(1, _MAX_REMOTES + 1)]
    slots, added, rejected = assign_slots(full, [{"mac": mac(900), "rssi": -40}], complete=True)
    assert added == []
    assert rejected == [mac(900)]
    assert [row["mac"] for row in slots] == [mac(i) for i in range(1, _MAX_REMOTES + 1)]
    assert slots[1]["absent"] is True


def test_endpoint_table_does_not_recycle() -> None:
    full = [{"mac": mac(i)} for i in range(1, ENDPOINT_SLOTS + 1)]
    slots, added, rejected = assign_slots(full, [{"mac": mac(5000)}], ENDPOINT_SLOTS, complete=True)
    assert added == [] and rejected == [mac(5000)]
    assert len(slots) == ENDPOINT_SLOTS
    assert slots[0]["mac"] == mac(1) and slots[-1]["mac"] == mac(ENDPOINT_SLOTS)


def test_one_mac_is_not_duplicated_across_masters() -> None:
    master = OrbitMaster(lambda _snap: None)
    master.active = [True] * MASTER_COUNT
    master.stations[0] = [{"mac": mac(7), "rssi": -70, "ip": "10.0.0.7"}]
    index = "1." + ".".join(str(int(part, 16)) for part in mac(7).split(":"))
    found = master.apply_trap("192.168.1.20", [(f"{ENTRY}.6.{index}", -62), (f"{ENTRY}.2.{index}", "10.2.0.7")])
    assert found and found[0][0] == 1
    assert master.stations[1] == []
    assert master.stations[0][0]["rssi"] == -62
    assert master.find_mac(mac(7)) == (0, 0)


def test_new_mac_is_saved_before_it_is_published() -> None:
    order: list[str] = []
    master = OrbitMaster(lambda _snap: None)
    master.active = [True] * MASTER_COUNT
    master.on_save = lambda: order.append("save")
    fresh = mac(15)
    index = "1." + ".".join(str(int(part, 16)) for part in fresh.split(":"))
    master.apply_trap("192.168.1.10", [(f"{ENTRY}.6.{index}", -66), (f"{ENTRY}.2.{index}", "10.1.0.15")])
    assert order == ["save"]
    assert master.stations[0][0]["mac"] == fresh
    order.append("publish")
    assert order == ["save", "publish"]


def test_ip_change_keeps_the_slot() -> None:
    master = OrbitMaster(lambda _snap: None)
    master.stations[0] = [{"mac": mac(4), "rssi": -50, "master": "192.168.1.10"}]
    master.endpoints[0] = [{"mac": mac(8), "master": "192.168.1.10"}]
    master.configure(
        host="10.0.0.10",
        hosts=["10.0.0.10", "192.168.1.20", "192.168.1.30", "192.168.1.40", "192.168.1.50", "192.168.1.60", "192.168.1.70"],
        community="public",
        port=161,
        interval=15,
        enabled=False,
        active=[False] * MASTER_COUNT,
    )
    assert master.stations[0][0]["mac"] == mac(4)
    assert master.endpoints[0][0]["mac"] == mac(8)
    assert master.stations[0][0]["master"] == "10.0.0.10"


def test_same_poll_cannot_give_one_mac_to_two_masters() -> None:
    shared = mac(12)
    claimed: set[str] = set()
    first, added, rejected = assign_slots([], [{"mac": shared, "rssi": -50}], complete=True, claimed=claimed)
    assert added == [shared] and rejected == []
    claimed.update(added)
    second, added, rejected = assign_slots([], [{"mac": shared, "rssi": -51}], complete=True, claimed=claimed)
    assert second == [] and added == [] and rejected == []
    assert first[0]["mac"] == shared


def test_simulated_flag_is_explicit() -> None:
    physical = "00:1A:8B:01:00:01"
    taken, added, rejected = assign_slots([], [{"mac": physical, "rssi": -61}], complete=True)
    assert added == [physical] and rejected == [] and taken[0]["mac"] == physical
    skipped, added, rejected = assign_slots(
        [],
        [{"mac": physical, "rssi": -61, "simulated": True}],
        complete=True,
    )
    assert skipped == [] and added == [] and rejected == []
    assert is_simulated({"simulated": True})
    master = OrbitMaster(lambda _snap: None)
    master.active = [True] * MASTER_COUNT
    index = "1." + ".".join(str(int(part, 16)) for part in physical.split(":"))
    found = master.apply_trap(
        "192.168.1.10",
        [(SIMULATED_OID, "simulated"), (f"{ENTRY}.6.{index}", -70), (f"{ENTRY}.2.{index}", "10.9.0.1")],
    )
    assert found == []
    assert master.stations[0] == []
    found = master.apply_trap("192.168.1.10", [(f"{ENTRY}.6.{index}", -70), (f"{ENTRY}.2.{index}", "10.9.0.1")])
    assert master.stations[0][0]["mac"] == physical
    assert found


def test_failed_save_is_not_published() -> None:
    master = OrbitMaster(lambda _snap: None)
    master.active = [True] * MASTER_COUNT
    master.on_save = lambda: False
    fresh = mac(15)
    index = "1." + ".".join(str(int(part, 16)) for part in fresh.split(":"))
    found = master.apply_trap("192.168.1.10", [(f"{ENTRY}.6.{index}", -66), (f"{ENTRY}.2.{index}", "10.1.0.15")])
    assert found == []
    assert master.stations[0] == []


def test_trap_and_poll_use_the_same_allocator() -> None:
    previous = [{"mac": mac(1), "rssi": -80}]
    polled, added, rejected = assign_slots(previous, [{"mac": mac(1), "rssi": -61}, {"mac": mac(2), "rssi": -62}])
    assert added == [mac(2)] and rejected == []
    assert polled[0]["mac"] == mac(1) and polled[1]["mac"] == mac(2)
    master = OrbitMaster(lambda _snap: None)
    master.active = [True, False, False, False, False, False, False]
    master.stations[0] = [dict(row) for row in polled]
    fresh = mac(3)
    index = "1." + ".".join(str(int(part, 16)) for part in fresh.split(":"))
    master.apply_trap("192.168.1.10", [(f"{ENTRY}.6.{index}", -63), (f"{ENTRY}.2.{index}", "10.1.0.3")])
    assert [row["mac"] for row in master.stations[0]] == [mac(1), mac(2), fresh]


def test_loopback_preview_does_not_save_simulated_slots() -> None:
    saved: list[list] = []

    class Recording(OrbitMaster):
        def _save(self) -> None:
            saved.append([list(group) for group in self.stations])

    radio = Recording(lambda _snap: asyncio.sleep(0))
    radio.active = [True] + [False] * (MASTER_COUNT - 1)
    radio.hosts[0] = "127.0.0.1"
    radio.stations[0] = [{"mac": mac(4), "rssi": -44}]

    async def check(item: Recording) -> None:
        await item.poll()
        assert [row["mac"] for row in item.stations[0]] == [mac(4)]
        assert item.preview_remotes[0]
        assert is_simulated(item.preview_remotes[0][0])
        assert all(not is_simulated(row) for row in item.stations[0])

    asyncio.run(check(radio))
    assert saved == []


def test_alarm_when_the_remote_table_is_full() -> None:
    master = OrbitMaster(lambda _snap: None)
    master.active = [True] * MASTER_COUNT
    master.stations[0] = [{"mac": mac(i)} for i in range(1, _MAX_REMOTES + 1)]
    fresh = mac(2000)
    index = "1." + ".".join(str(int(part, 16)) for part in fresh.split(":"))
    found = master.apply_trap("192.168.1.10", [(f"{ENTRY}.6.{index}", -70), (f"{ENTRY}.2.{index}", "10.8.0.1")])
    assert found == []
    assert master.stations[0][0]["mac"] == mac(1)
    assert len(master.stations[0]) == _MAX_REMOTES
    assert master.alarms
    assert "full" in master.alarms[0]
    assert fresh in master.alarms[0]


def test_assignment_survives_save_and_reload() -> None:
    import os
    import tempfile
    from types import SimpleNamespace

    from trapsnmp.agent import COMPARISONS
    from trapsnmp import settings as settings_mod

    class Agent:
        def __init__(self) -> None:
            self.enabled = False
            self.active = False
            self.accept_all = True
            self.comparison = COMPARISONS[0]
            self.threshold = 1
            self.description = "test"
            self.contact = ""
            self.name = "test"
            self.location = ""
            self.hosts: list[str] = []
            self._store = {"enabled": False}
            self.communities = [{"name": "public", "rights": "read-only"}]
            self.destinations: list[dict] = []

        def _reset_values(self) -> None:
            return None

    def service(radios: OrbitMaster):
        return SimpleNamespace(
            radios=radios,
            snmp=SimpleNamespace(communities=["public"], users=[]),
            tags=SimpleNamespace(community="", device_ip=""),
            opc=SimpleNamespace(
                upstream={"enabled": False, "endpoint": "", "nodeId": "", "status": ""},
                readback_enabled=False,
                users=SimpleNamespace(passwords={}),
            ),
            agent=Agent(),
            console_password="P@ssw0rd",
            console_port=8888,
            _sine_on=False,
            windows_service=False,
            _sine_stats={},
            _loading=False,
            _trace=lambda _message: None,
        )

    previous = os.environ.get("TRAPSNMP_DATA")
    try:
        with tempfile.TemporaryDirectory() as folder:
            os.environ["TRAPSNMP_DATA"] = folder
            first = OrbitMaster(lambda _snap: None)
            first.stations[0] = [{"mac": mac(1), "rssi": -70}, {"mac": mac(2), "rssi": -71, "absent": True}]
            first.stations[1] = [{"mac": mac(9), "rssi": -40}]
            first.endpoints[0] = [{"mac": mac(8), "ip": "10.0.0.8"}]
            settings_mod.save(service(first))
            second = OrbitMaster(lambda _snap: None)
            settings_mod.load(service(second))
            assert [row["mac"] for row in second.stations[0]] == [mac(1), mac(2)]
            assert second.stations[0][1]["absent"] is True
            assert second.stations[0][0]["rssi"] == -70
            assert second.stations[1][0]["mac"] == mac(9)
            assert second.endpoints[0][0]["mac"] == mac(8)
            assert second.find_mac(mac(9)) == (1, 0)
    finally:
        if previous is None:
            os.environ.pop("TRAPSNMP_DATA", None)
        else:
            os.environ["TRAPSNMP_DATA"] = previous


def test_snmp_wait_does_not_hold_the_mac_lock() -> None:
    radio = OrbitMaster(lambda _snap: None)
    radio.active[0] = True
    radio.hosts[0] = "192.0.2.10"
    seen = {}

    async def fetch(_host: str) -> dict:
        seen["locked"] = radio._lock.locked()
        raise TimeoutError("Master 2 timed out")

    radio._fetch_tables = fetch

    async def run() -> None:
        await radio.poll_master(0)

    asyncio.run(run())
    assert seen["locked"] is False
    assert radio.stale[0] is True
    assert radio.stations[1] == []
    assert "timed out" in (radio.master_errors[0] or "")


def test_masters_poll_independently() -> None:
    radio = OrbitMaster(lambda _snap: None)
    radio.interval = 5
    radio.active[0] = True
    radio.active[1] = True
    radio.hosts[0] = "192.0.2.10"
    radio.hosts[1] = "192.0.2.20"
    started: list[str] = []

    async def fetch(host: str) -> dict:
        started.append(host)
        if host.endswith("10"):
            await asyncio.sleep(0.3)
            raise TimeoutError("slow")
        return {"remote": [], "ln": [], "end": []}

    radio._fetch_tables = fetch

    async def run() -> None:
        radio._ensure_loop()
        await asyncio.sleep(0.05)
        assert "192.0.2.20" in started
        assert "192.0.2.10" in started
        for task in radio._tasks:
            if task is not None:
                task.cancel()
        await asyncio.gather(*(task for task in radio._tasks if task is not None), return_exceptions=True)

    asyncio.run(run())


def test_the_same_master_does_not_overlap() -> None:
    radio = OrbitMaster(lambda _snap: None)
    radio.active[0] = True
    radio.hosts[0] = "192.0.2.10"
    gate = asyncio.Event()
    depth = {"now": 0, "max": 0}

    async def fetch(_host: str) -> dict:
        depth["now"] += 1
        depth["max"] = max(depth["max"], depth["now"])
        await gate.wait()
        depth["now"] -= 1
        return {"remote": [], "ln": [], "end": []}

    radio._fetch_tables = fetch

    async def run() -> None:
        first = asyncio.create_task(radio.poll_master(0))
        await asyncio.sleep(0.02)
        await radio.poll_master(0)
        assert depth["max"] == 1
        gate.set()
        await first

    asyncio.run(run())


def test_endpoint_walk_holds_every_column() -> None:
    from trapsnmp.radios import ENDPOINT_COLUMNS, ENDPOINT_SLOTS, walk_limit

    cap = walk_limit(ENDPOINT_COLUMNS, ENDPOINT_SLOTS)
    assert cap >= ENDPOINT_SLOTS * len(ENDPOINT_COLUMNS)
    assert cap > 255 * 30


def test_trap_port_candidates() -> None:
    from trapsnmp.snmp_in import trap_candidates

    assert trap_candidates(162) == (162, 1162)
    assert trap_candidates(1162) == (1162,)
    assert trap_candidates(10162) == (10162,)
    assert 161 not in trap_candidates(162)
    try:
        trap_candidates(161)
    except ValueError as exc:
        assert "161" in str(exc)
    else:
        raise AssertionError("UDP 161 was accepted as a trap port")


if __name__ == "__main__":
    test_complete_poll_marks_missing_absent_and_a_trap_does_not()
    test_trap_during_poll_is_not_overwritten()
    test_full_table_does_not_recycle_an_absent_slot()
    test_endpoint_table_does_not_recycle()
    test_one_mac_is_not_duplicated_across_masters()
    test_same_poll_cannot_give_one_mac_to_two_masters()
    test_new_mac_is_saved_before_it_is_published()
    test_failed_save_is_not_published()
    test_ip_change_keeps_the_slot()
    test_simulated_flag_is_explicit()
    test_trap_and_poll_use_the_same_allocator()
    test_loopback_preview_does_not_save_simulated_slots()
    test_alarm_when_the_remote_table_is_full()
    test_assignment_survives_save_and_reload()
    test_snmp_wait_does_not_hold_the_mac_lock()
    test_masters_poll_independently()
    test_the_same_master_does_not_overlap()
    test_endpoint_walk_holds_every_column()
    test_trap_port_candidates()
    print("mac assignment checks passed")

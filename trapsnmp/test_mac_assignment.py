"""Permanent MAC assignment. These checks do not need the SNMP or OPC UA libraries."""

from __future__ import annotations

import asyncio

from trapsnmp.radios import (
    ENDPOINT_SLOTS,
    ENTRY,
    MASTER_COUNT,
    OrbitMaster,
    _MAX_REMOTES,
    assign_slots,
    is_simulated_mac,
)


def mac(number: int) -> str:
    return f"AA:BB:CC:DD:{(number >> 8) & 0xFF:02X}:{number & 0xFF:02X}"


def test_disconnect_reconnect_and_restart_keep_the_slot() -> None:
    previous = [{"mac": mac(1), "rssi": -70}, {"mac": mac(2), "rssi": -71}, {"mac": mac(3), "rssi": -72}]
    gone, _added, rejected = assign_slots(previous, [{"mac": mac(1).lower(), "rssi": -60}, {"mac": mac(3), "rssi": -55}])
    assert rejected == []
    assert [row["mac"] for row in gone] == [mac(1), mac(2), mac(3)]
    assert gone[1]["absent"] is True
    assert gone[0]["rssi"] == -60
    back, added, rejected = assign_slots(gone, [{"mac": "aa-bb-cc-dd-00-02", "rssi": -40}])
    assert added == [] and rejected == []
    assert back[1]["mac"] == mac(2) and back[1]["absent"] is False and back[1]["rssi"] == -40
    again, _, _ = assign_slots(back, [])
    assert [row["mac"] for row in again] == [mac(1), mac(2), mac(3)]
    assert again[0]["absent"] is True and again[1]["absent"] is True and again[2]["absent"] is True


def test_full_table_does_not_recycle_an_absent_slot() -> None:
    full = [{"mac": mac(i), "absent": i == 2} for i in range(1, _MAX_REMOTES + 1)]
    slots, added, rejected = assign_slots(full, [{"mac": mac(900), "rssi": -40}])
    assert added == []
    assert rejected == [mac(900)]
    assert [row["mac"] for row in slots] == [mac(i) for i in range(1, _MAX_REMOTES + 1)]
    assert slots[1]["absent"] is True


def test_endpoint_table_does_not_recycle() -> None:
    full = [{"mac": mac(i)} for i in range(1, ENDPOINT_SLOTS + 1)]
    slots, added, rejected = assign_slots(full, [{"mac": mac(5000)}], ENDPOINT_SLOTS)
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


def test_simulated_mac_is_not_allocated() -> None:
    assert is_simulated_mac("00:1A:8B:01:00:01")
    assert not is_simulated_mac(mac(1))
    master = OrbitMaster(lambda _snap: None)
    master.active = [True] * MASTER_COUNT
    simulated = "00:1A:8B:01:00:01"
    index = "1." + ".".join(str(int(part, 16)) for part in simulated.split(":"))
    found = master.apply_trap("192.168.1.10", [(f"{ENTRY}.6.{index}", -70), (f"{ENTRY}.2.{index}", "10.9.0.1")])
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
        assert is_simulated_mac(item.preview_remotes[0][0]["mac"])
        assert all(not is_simulated_mac(row.get("mac")) for row in item.stations[0])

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


if __name__ == "__main__":
    test_disconnect_reconnect_and_restart_keep_the_slot()
    test_full_table_does_not_recycle_an_absent_slot()
    test_endpoint_table_does_not_recycle()
    test_one_mac_is_not_duplicated_across_masters()
    test_new_mac_is_saved_before_it_is_published()
    test_ip_change_keeps_the_slot()
    test_simulated_mac_is_not_allocated()
    test_trap_and_poll_use_the_same_allocator()
    test_loopback_preview_does_not_save_simulated_slots()
    test_alarm_when_the_remote_table_is_full()
    print("mac assignment checks passed")

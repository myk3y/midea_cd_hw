from __future__ import annotations

from dataclasses import dataclass
from typing import Any

CD_GENERAL_BODY = 0x01
APPLIANCE_WATER_HEATER = 0xCD

# Standard Midea LAN message types used by C3 / CD frames
MSG_SET = 0x02
MSG_QUERY = 0x03
MSG_QUERY_APPLIANCE = 0xA0
MSG_NOTIFY2 = 0x04

LEGACY_MODES: dict[int, str] = {
    1: "energy_save",
    2: "standard",
    3: "dual",
    4: "smart",
}

EXTENDED_MODES: dict[int, str] = {
    1: "energy_save",
    2: "hybrid",
    3: "e_heater",
    4: "smart",
    5: "heat_pump",
    9: "boost",
    10: "silent",
}

NEW_PROTOCOL_MODELS = frozenset({"RSJRAC01", "RSJRAC06", "RSJRAC07", "2530001N"})
FORCED_TEMPERATURE_MODELS = frozenset({"RSJRAC06", "RSJRAC07", "2530001N"})

EXTENDED_SUPPORT_INDICES = (53, 54, 55, 57, 58, 59, 60, 66)
CAPABILITY_FLAGS_INDEX = 66
NEW_BODY_LENGTH = 35

TR_MIN = 2
TR_MAX = 6
TR_DEFAULT = 5


@dataclass
class FormatState:
    encoding: str | None = None  # "old" or "new"
    forced: bool = False


def _bit(val: int, mask: int) -> bool:
    return (val & mask) != 0


def _from_fahrenheit(value: float) -> float:
    return round(((value - 32.0) * 5.0 * 10.0) / 9.0) / 10.0


def _from_old(value: float) -> float:
    return (value - 30.0) / 2.0


def _signed_byte(value: int) -> int:
    return value - 256 if value > 127 else value


def parse_cd_state(body: bytes | bytearray) -> dict[str, Any]:
    if len(body) < 30:
        raise ValueError(f"water heater state too short ({len(body)} bytes)")

    def at(idx: int) -> int | None:
        return body[idx] if len(body) > idx else None

    mode = 0
    if _bit(body[2], 0x02):
        mode = 1
    elif _bit(body[2], 0x04):
        mode = 2
    elif _bit(body[2], 0x08):
        mode = 3

    smart_flag = _bit(body[28], 0x20)
    if smart_flag:
        mode = 4
    elif mode == 0 and body[29] == 0x04:
        mode = 4

    extended = any((at(i) or 0) > 0 for i in EXTENDED_SUPPORT_INDICES)
    ext_flags = (at(52) or 0) if extended else 0

    if mode == 0:
        if ext_flags & 0x04:
            mode = 5
        elif ext_flags & 0x08:
            mode = 4
        elif ext_flags & 0x10:
            mode = 9
        elif ext_flags & 0x20:
            mode = 10

    long_frame = len(body) > NEW_BODY_LENGTH
    vacation = bool(long_frame and _bit(body[35], 0x01))
    fahrenheit = bool(long_frame and _bit(body[35], 0x80))

    caps = at(CAPABILITY_FLAGS_INDEX)
    cap = lambda mask: None if caps is None else _bit(caps, mask)
    sup = lambda idx: None if at(idx) is None else (at(idx) == 0x01)

    return {
        "power": _bit(body[2], 0x01),
        "mode": mode,
        "vacation": vacation,
        "fahrenheit": fahrenheit,
        "raw": {
            "target": body[3],
            "current": body[4],
            "top": body[5],
            "bottom": body[6],
            "condenser": body[7],
            "outdoor": body[8],
            "compressor": body[9],
            "max": body[10],
            "min": body[11],
        },
        "error_code": body[20],
        "bottom_heater": _bit(body[27], 0x01),
        "top_heater": _bit(body[27], 0x02),
        "water_pump": _bit(body[27], 0x04),
        "compressor_on": _bit(body[27], 0x08),
        "electric_heater_support": _bit(body[28], 0x01),
        "extended": extended,
        "support_heat_pump_mode": sup(53),
        "support_smart_mode": sup(54),
        "support_boost_mode": cap(0x01),
        "support_silent_mode": cap(0x02),
        "support_electric_mode": cap(0x08),
    }


def cd_format(model: str, state: dict[str, Any]) -> FormatState | None:
    if model in NEW_PROTOCOL_MODELS:
        return FormatState(encoding="new", forced=model in FORCED_TEMPERATURE_MODELS)
    if state["fahrenheit"]:
        return FormatState(encoding=None, forced=False)

    raw = state["raw"]
    if model == "RSJRAC02" or max(raw["max"], raw["min"], raw["target"]) >= 100:
        return FormatState(encoding="old", forced=False)
    if raw["max"] == 0:
        return None
    return FormatState(encoding="new", forced=raw["current"] >= 100)


def merge_format(previous: FormatState | None, next_fmt: FormatState | None) -> FormatState:
    prev_enc = previous.encoding if previous else None
    next_enc = next_fmt.encoding if next_fmt else None
    encoding = prev_enc if prev_enc is not None else next_enc

    next_forced = bool(next_fmt.forced) if next_fmt else False
    prev_forced = bool(prev_enc == "new" and previous and previous.forced)
    forced = bool(encoding == "new" and (next_forced or prev_forced))
    return FormatState(encoding=encoding, forced=forced)


def to_celsius(state: dict[str, Any], fmt: FormatState) -> dict[str, float]:
    is_old = fmt.encoding == "old"
    is_f = bool(state["fahrenheit"])

    def convert(val: int, *, force_old: bool = False, force_f: bool = False) -> float:
        if is_f or force_f:
            return _from_fahrenheit(val)
        if is_old or force_old:
            return _from_old(float(val))
        return float(val)

    raw = state["raw"]
    outdoor = (
        _from_old(float(raw["outdoor"]))
        if is_old
        else (
            float(_signed_byte(raw["outdoor"]))
            if (not is_f and not fmt.forced)
            else convert(raw["outdoor"], force_f=fmt.forced)
        )
    )

    return {
        "target": convert(raw["target"]),
        "current": convert(raw["current"], force_old=fmt.forced),
        "top": convert(raw["top"]),
        "bottom": convert(raw["bottom"]),
        "outdoor": outdoor,
        "max": convert(raw["max"]),
        "min": convert(raw["min"]),
    }


def selectable_modes(state: dict[str, Any]) -> list[tuple[str, int]]:
    if not state["extended"]:
        return [(name, code) for code, name in LEGACY_MODES.items()]

    names = ["energy_save", "hybrid"]
    if state["support_electric_mode"] is not False:
        names.append("e_heater")
    if state["support_smart_mode"] is not False:
        names.append("smart")
    if state["support_heat_pump_mode"]:
        names.append("heat_pump")
    if state["support_boost_mode"]:
        names.append("boost")
    if state["support_silent_mode"]:
        names.append("silent")

    rev = {name: code for code, name in EXTENDED_MODES.items()}
    return [(name, rev[name]) for name in names if name in rev]


def build_set_cd_body(
    *,
    power: bool,
    mode: int,
    target_c: float,
    encoding: str,
    tr_value: int | None = None,
    max_temperature_c: float = 65.0,
) -> bytes:
    target_raw = (
        round(target_c * 2.0 + 30.0) if encoding == "old" else round(target_c)
    )
    tr = (
        tr_value
        if isinstance(tr_value, int) and TR_MIN <= tr_value <= TR_MAX
        else TR_DEFAULT
    )
    ts_max = int(max_temperature_c) & 0xFF

    # 25-byte body after CD_GENERAL_BODY and 0x01 sub-command
    payload = bytearray([
        CD_GENERAL_BODY,
        0x01,
        0x01 if power else 0x00,
        mode & 0xFF,
        target_raw & 0xFF,
        tr & 0xFF,
        0x00,  # openPTC
        0x00,  # ptcTemp
        0x00,  # flags byte
    ])
    payload.extend(b"\x00" * 13)  # vacation days/dates/setpoint (unused)
    payload.extend([0x00, ts_max, 0x00])  # timer_type, tsMax (°C), dr_switch
    return bytes(payload)

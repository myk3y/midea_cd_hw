def cd_format(model: str, state: dict[str, Any]) -> FormatState | None:
    if model in NEW_PROTOCOL_MODELS:
        return FormatState(encoding="new", forced=model in FORCED_TEMPERATURE_MODELS)
    if state["fahrenheit"]:
        return FormatState(encoding=None, forced=False)

    raw = state["raw"]
    if max(raw["max"], raw["min"], raw["target"]) >= 100:
        return FormatState(encoding="old", forced=False)
    if raw["max"] == 0:
        return None
    return FormatState(encoding="new", forced=False)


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
        float(_signed_byte(raw["outdoor"]))
        if not is_f
        else _from_fahrenheit(raw["outdoor"])
    )

    return {
        "target": convert(raw["target"]),
        "current": convert(raw["current"]),
        "top": convert(raw["top"]),
        "bottom": convert(raw["bottom"]),
        "outdoor": outdoor,
        "max": convert(raw["max"]),
        "min": convert(raw["min"]),
    }

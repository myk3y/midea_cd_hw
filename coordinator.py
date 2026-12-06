from __future__ import annotations

import asyncio
from datetime import timedelta
import logging
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .const import (
    CONF_DEVICE_ID,
    CONF_KEY,
    CONF_MODEL,
    CONF_TOKEN,
    CONF_VERSION,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
)
from .protocol import (
    APPLIANCE_WATER_HEATER,
    CD_GENERAL_BODY,
    FormatState,
    MSG_NOTIFY2,
    MSG_QUERY,
    MSG_QUERY_APPLIANCE,
    MSG_SET,
    TR_DEFAULT,
    build_set_cd_body,
    cd_format,
    merge_format,
    parse_cd_state,
    to_celsius,
)
from .transport import LanError, MideaLanClient, build_c3_frame, checksum

_LOGGER = logging.getLogger(__name__)


def _is_cd_state_frame(frame: bytes) -> bool:
    return (
        len(frame) >= 12
        and frame[0] == 0xAA
        and frame[2] == APPLIANCE_WATER_HEATER
        and frame[9] in (MSG_QUERY, MSG_NOTIFY2)
        and frame[10] == CD_GENERAL_BODY
    )


def _is_cd_set_frame(frame: bytes) -> bool:
    return (
        len(frame) >= 12
        and frame[0] == 0xAA
        and frame[2] == APPLIANCE_WATER_HEATER
        and frame[9] == MSG_SET
        and frame[10] == CD_GENERAL_BODY
    )


def _is_cd_appliance_frame(frame: bytes) -> bool:
    return (
        len(frame) >= 11
        and frame[0] == 0xAA
        and frame[2] == APPLIANCE_WATER_HEATER
        and frame[9] == MSG_QUERY_APPLIANCE
    )


class MideaCdCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        super().__init__(
            hass,
            _LOGGER,
            name=f"{DOMAIN}_{entry.entry_id}",
            update_interval=timedelta(seconds=DEFAULT_SCAN_INTERVAL),
        )
        self.entry = entry
        data = entry.data
        self.model: str = data.get(CONF_MODEL, "") or ""
        self.protocol_version: int | None = None
        self.format_state = FormatState()
        self.tr_value: int = TR_DEFAULT
        self._control_lock = asyncio.Lock()

        self.client = MideaLanClient(
            host=data["host"],
            port=data.get("port", 6444),
            device_id=int(data[CONF_DEVICE_ID]),
            version=int(data[CONF_VERSION]),
            token_hex=data.get(CONF_TOKEN),
            key_hex=data.get(CONF_KEY),
            on_unsolicited=self._handle_unsolicited_frame,
        )

    def _validate_and_extract_body(self, frame: bytes) -> bytes:
        if len(frame) < 11 or frame[0] != 0xAA:
            raise LanError(f"invalid CD frame: {frame.hex()}")
        if checksum(frame[1:-1]) != frame[-1]:
            raise LanError(f"CD frame checksum mismatch: {frame.hex()}")
        return frame[10:-1]

    def _process_state_frame(self, frame: bytes) -> dict[str, Any]:
        body = self._validate_and_extract_body(frame)
        state = parse_cd_state(body)
        detected = cd_format(self.model, state)
        self.format_state = merge_format(self.format_state, detected)
        temps_c = to_celsius(state, self.format_state)
        return {
            "state": state,
            "temps_c": temps_c,
            "format": self.format_state,
            "tr_value": self.tr_value,
        }

    def _handle_unsolicited_frame(self, frame: bytes) -> None:
        if _is_cd_set_frame(frame):
            try:
                body = self._validate_and_extract_body(frame)
                if len(body) > 5 and 2 <= body[5] <= 6:
                    self.tr_value = body[5]
            except LanError:
                pass
            return

        if _is_cd_state_frame(frame) and frame[9] == MSG_NOTIFY2:
            try:
                payload = self._process_state_frame(frame)
                self.hass.loop.call_soon_threadsafe(self.async_set_updated_data, payload)
            except Exception as err:
                _LOGGER.debug("Ignoring malformed NOTIFY2 frame: %s", err)

    async def _ensure_protocol(self) -> int:
        if self.protocol_version is not None:
            return self.protocol_version
        cmd = build_c3_frame(
            MSG_QUERY_APPLIANCE,
            b"\x00" * 19,
            protocol=0,
            appliance=APPLIANCE_WATER_HEATER,
        )
        resp = await self.client.request(cmd, accept=_is_cd_appliance_frame, optional=True)
        self.protocol_version = resp[8] if resp is not None and len(resp) > 8 else 0
        return self.protocol_version

    async def _async_update_data(self) -> dict[str, Any]:
        try:
            proto = await self._ensure_protocol()
            query = build_c3_frame(
                MSG_QUERY,
                [CD_GENERAL_BODY, 0x01],
                protocol=proto,
                appliance=APPLIANCE_WATER_HEATER,
            )
            resp = await self.client.request(query, accept=_is_cd_state_frame)
            if resp is None:
                raise UpdateFailed("No response from water heater")
            return self._process_state_frame(resp)
        except LanError as err:
            raise UpdateFailed(str(err)) from err

    async def async_send_control(
        self,
        *,
        power: bool | None = None,
        mode: int | None = None,
        target_c: float | None = None,
    ) -> None:
        async with self._control_lock:
            if self.data is None:
                await self.async_config_entry_first_refresh()
            assert self.data is not None

            current_state = self.data["state"]
            current_temps = self.data["temps_c"]

            next_power = bool(current_state["power"]) if power is None else bool(power)
            next_mode = int(current_state["mode"]) if mode is None else int(mode)
            next_target_c = (
                float(current_temps["target"]) if target_c is None else float(target_c)
            )
            max_temp_c = float(current_temps.get("max") or 65.0)
            encoding = self.format_state.encoding or "new"

            proto = await self._ensure_protocol()
            body = build_set_cd_body(
                power=next_power,
                mode=next_mode,
                target_c=next_target_c,
                encoding=encoding,
                tr_value=self.tr_value,
                max_temperature_c=max_temp_c,
            )
            cmd = build_c3_frame(
                MSG_SET,
                body,
                protocol=proto,
                appliance=APPLIANCE_WATER_HEATER,
            )

            try:
                resp = await self.client.request(cmd, accept=_is_cd_set_frame)
                if resp is not None:
                    resp_body = self._validate_and_extract_body(resp)
                    if len(resp_body) > 5 and 2 <= resp_body[5] <= 6:
                        self.tr_value = resp_body[5]
            except LanError as err:
                raise UpdateFailed(str(err)) from err

            await self.async_request_refresh()
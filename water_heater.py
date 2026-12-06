from __future__ import annotations

from typing import Any

from homeassistant.components.water_heater import (
    ATTR_TEMPERATURE,
    WaterHeaterEntity,
    WaterHeaterEntityFeature,
)
from homeassistant.const import UnitOfTemperature
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .protocol import selectable_modes


async def async_setup_entry(
    hass: HomeAssistant,
    entry: Any,
    async_add_entities: AddEntitiesCallback,
) -> None:
    coordinator = entry.runtime_data.coordinator
    async_add_entities([MideaCdWaterHeater(coordinator, entry.entry_id)])


class MideaCdWaterHeater(CoordinatorEntity, WaterHeaterEntity):
    _attr_temperature_unit = UnitOfTemperature.CELSIUS
    _attr_has_entity_name = True
    _attr_name = None
    _attr_supported_features = (
        WaterHeaterEntityFeature.TARGET_TEMPERATURE
        | WaterHeaterEntityFeature.OPERATION_MODE
        | WaterHeaterEntityFeature.ON_OFF
    )

    def __init__(self, coordinator: Any, unique_id: str) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{unique_id}_water_heater"

    @property
    def _state(self) -> dict[str, Any]:
        return self.coordinator.data["state"]

    @property
    def _temps(self) -> dict[str, float]:
        return self.coordinator.data["temps_c"]

    @property
    def current_temperature(self) -> float | None:
        return self._temps.get("current")

    @property
    def target_temperature(self) -> float | None:
        return self._temps.get("target")

    @property
    def min_temp(self) -> float:
        return self._temps.get("min", 35.0)

    @property
    def max_temp(self) -> float:
        return self._temps.get("max", 75.0)

    @property
    def operation_list(self) -> list[str]:
        return [name for name, _ in selectable_modes(self._state)]

    @property
    def current_operation(self) -> str | None:
        if not self._state.get("power"):
            return "off"
        code = self._state.get("mode")
        for name, mode_code in selectable_modes(self._state):
            if mode_code == code:
                return name
        return None

    async def async_set_temperature(self, **kwargs: Any) -> None:
        target = kwargs.get(ATTR_TEMPERATURE)
        if target is None:
            return
        await self.coordinator.async_send_control(target_c=float(target), power=True)

    async def async_set_operation_mode(self, operation_mode: str) -> None:
        if operation_mode == "off":
            await self.async_turn_off()
            return
        modes = dict(selectable_modes(self._state))
        if operation_mode not in modes:
            raise ValueError(f"Unsupported operation mode: {operation_mode}")
        await self.coordinator.async_send_control(
            mode=modes[operation_mode],
            power=True,
        )

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self.coordinator.async_send_control(power=True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self.coordinator.async_send_control(power=False)
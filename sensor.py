from __future__ import annotations

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import UnitOfTemperature
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .coordinator import MideaCdCoordinator
from .protocol import EXTENDED_MODES, LEGACY_MODES

SENSOR_DESCRIPTIONS: tuple[SensorEntityDescription, ...] = (
    SensorEntityDescription(
        key="top",
        name="Top Temperature",
        device_class=SensorDeviceClass.TEMPERATURE,
        state_class=SensorStateClass.MEASUREMENT,
        native_unit_of_measurement=UnitOfTemperature.CELSIUS,
    ),
    SensorEntityDescription(
        key="bottom",
        name="Bottom Temperature",
        device_class=SensorDeviceClass.TEMPERATURE,
        state_class=SensorStateClass.MEASUREMENT,
        native_unit_of_measurement=UnitOfTemperature.CELSIUS,
    ),
    SensorEntityDescription(
        key="outdoor",
        name="Outdoor Temperature",
        device_class=SensorDeviceClass.TEMPERATURE,
        state_class=SensorStateClass.MEASUREMENT,
        native_unit_of_measurement=UnitOfTemperature.CELSIUS,
    ),
    SensorEntityDescription(
        key="error_code",
        name="Error Code",
    ),
    SensorEntityDescription(
        key="active_mode",
        name="Active Mode",
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    coordinator: MideaCdCoordinator = entry.runtime_data.coordinator
    async_add_entities(
        MideaCdSensor(coordinator, entry.entry_id, desc) for desc in SENSOR_DESCRIPTIONS
    )


class MideaCdSensor(CoordinatorEntity[MideaCdCoordinator], SensorEntity):
    _attr_has_entity_name = True

    def __init__(
        self,
        coordinator: MideaCdCoordinator,
        unique_prefix: str,
        description: SensorEntityDescription,
    ) -> None:
        super().__init__(coordinator)
        self.entity_description = description
        self._attr_unique_id = f"{unique_prefix}_sensor_{description.key}"

    @property
    def native_value(self):
        data = self.coordinator.data
        if not data:
            return None
        key = self.entity_description.key
        if key in ("top", "bottom", "outdoor"):
            return data["temps_c"].get(key)
        if key == "error_code":
            code = data["state"].get("error_code", 0)
            return None if not code else code
        if key == "active_mode":
            state = data["state"]
            mode_code = state.get("mode", 0)
            table = EXTENDED_MODES if state.get("extended") else LEGACY_MODES
            return table.get(mode_code, str(mode_code))
        return None
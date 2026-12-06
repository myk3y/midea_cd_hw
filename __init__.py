from __future__ import annotations

from dataclasses import dataclass
import logging

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady

from .const import DOMAIN
from .coordinator import MideaCdCoordinator
from .transport import LanError

_LOGGER = logging.getLogger(__name__)

PLATFORMS: list[Platform] = [Platform.WATER_HEATER, Platform.SENSOR]


@dataclass(slots=True)
class MideaCdRuntimeData:
    coordinator: MideaCdCoordinator


type MideaCdConfigEntry = ConfigEntry[MideaCdRuntimeData]


async def async_setup_entry(hass: HomeAssistant, entry: MideaCdConfigEntry) -> bool:
    coordinator = MideaCdCoordinator(hass, entry)

    try:
        await coordinator.async_config_entry_first_refresh()
    except Exception as err:
        cause = err.__cause__ if isinstance(err.__cause__, LanError) else None
        if cause is not None and cause.auth:
            await coordinator.client.close()
            raise ConfigEntryAuthFailed(str(cause)) from err
        await coordinator.client.close()
        raise ConfigEntryNotReady(str(err)) from err

    entry.runtime_data = MideaCdRuntimeData(coordinator=coordinator)
    hass.data.setdefault(DOMAIN, {})[entry.entry_id] = coordinator
    entry.async_on_unload(entry.add_update_listener(_async_update_listener))

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: MideaCdConfigEntry) -> bool:
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    coordinator: MideaCdCoordinator | None = hass.data.get(DOMAIN, {}).pop(
        entry.entry_id, None
    )
    if coordinator is None and entry.runtime_data is not None:
        coordinator = entry.runtime_data.coordinator
    if coordinator is not None:
        await coordinator.client.close()
    return unload_ok


async def _async_update_listener(hass: HomeAssistant, entry: MideaCdConfigEntry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)
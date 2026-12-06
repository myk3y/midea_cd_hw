from __future__ import annotations

from typing import Any
import voluptuous as vol

from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.const import CONF_HOST, CONF_PORT
from homeassistant.core import callback

from .const import (
    CONF_DEVICE_ID,
    CONF_KEY,
    CONF_MODEL,
    CONF_TOKEN,
    CONF_VERSION,
    DEFAULT_PORT,
    DOMAIN,
)


def _build_schema(defaults: dict[str, Any] | None = None) -> vol.Schema:
    src = defaults or {}
    return vol.Schema(
        {
            vol.Required(CONF_HOST, default=src.get(CONF_HOST, "")): str,
            vol.Optional(CONF_PORT, default=src.get(CONF_PORT, DEFAULT_PORT)): int,
            vol.Required(CONF_DEVICE_ID, default=src.get(CONF_DEVICE_ID, 0)): int,
            vol.Optional(CONF_VERSION, default=src.get(CONF_VERSION, 3)): vol.In([2, 3]),
            vol.Optional(CONF_TOKEN, default=src.get(CONF_TOKEN) or ""): str,
            vol.Optional(CONF_KEY, default=src.get(CONF_KEY) or ""): str,
            vol.Optional(CONF_MODEL, default=src.get(CONF_MODEL) or ""): str,
        }
    )


def _normalize_data(user_input: dict[str, Any]) -> dict[str, Any]:
    token_raw = str(user_input.get(CONF_TOKEN) or "").strip()
    key_raw = str(user_input.get(CONF_KEY) or "").strip()
    model_raw = str(user_input.get(CONF_MODEL) or "").strip()
    return {
        CONF_HOST: str(user_input[CONF_HOST]).strip(),
        CONF_PORT: int(user_input[CONF_PORT]),
        CONF_DEVICE_ID: int(user_input[CONF_DEVICE_ID]),
        CONF_VERSION: int(user_input[CONF_VERSION]),
        CONF_TOKEN: token_raw or None,
        CONF_KEY: key_raw or None,
        CONF_MODEL: model_raw,
    }


class MideaCdConfigFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        return MideaCdOptionsFlow(config_entry)

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        if user_input is None:
            return self.async_show_form(step_id="user", data_schema=_build_schema())

        data = _normalize_data(user_input)
        device_id = data[CONF_DEVICE_ID]
        await self.async_set_unique_id(f"midea_cd_{device_id}")
        self._abort_if_unique_id_configured()

        title = data[CONF_MODEL] or f"Midea Hot Water ({device_id})"
        return self.async_create_entry(title=title, data=data)

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        entry = self._get_reconfigure_entry()
        if user_input is None:
            return self.async_show_form(
                step_id="reconfigure",
                data_schema=_build_schema(entry.data),
            )

        data = _normalize_data(user_input)
        device_id = data[CONF_DEVICE_ID]
        await self.async_set_unique_id(f"midea_cd_{device_id}")
        self._abort_if_unique_id_mismatch()

        title = data[CONF_MODEL] or f"Midea Hot Water ({device_id})"
        return self.async_update_reload_and_abort(
            entry,
            title=title,
            data=data,
        )


class MideaCdOptionsFlow(OptionsFlow):
    def __init__(self, config_entry: ConfigEntry) -> None:
        self._config_entry = config_entry

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        if user_input is None:
            return self.async_show_form(
                step_id="init",
                data_schema=_build_schema(self._config_entry.data),
            )

        data = _normalize_data(user_input)
        title = data[CONF_MODEL] or f"Midea Hot Water ({data[CONF_DEVICE_ID]})"
        self.hass.config_entries.async_update_entry(
            self._config_entry,
            title=title,
            data=data,
        )
        return self.async_create_entry(title="", data={})
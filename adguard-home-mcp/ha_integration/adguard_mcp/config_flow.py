"""Config flow: the AdGuard MCP add-on submits url + webhook_id itself; a person can also fill it in."""
from __future__ import annotations

import voluptuous as vol

from homeassistant.components import webhook
from homeassistant.config_entries import ConfigFlow
from homeassistant.const import CONF_URL, CONF_WEBHOOK_ID

from .const import DOMAIN


class AdguardMcpFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input=None):
        if self._async_current_entries():
            return self.async_abort(reason="single_instance_allowed")
        if user_input is not None:
            return self.async_create_entry(
                title="AdGuard MCP",
                data={
                    CONF_URL: user_input[CONF_URL],
                    CONF_WEBHOOK_ID: user_input.get(CONF_WEBHOOK_ID) or webhook.async_generate_id(),
                    "key": user_input.get("key", ""),
                },
            )
        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema(
                {vol.Required(CONF_URL): str, vol.Optional(CONF_WEBHOOK_ID): str, vol.Optional("key"): str}
            ),
        )

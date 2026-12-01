"""Expose the AdGuard MCP add-on's MCP endpoint through a Home Assistant webhook.

Nabu Casa Remote UI forwards https://<id>.ui.nabu.casa/api/webhook/<webhook_id> to Home Assistant
without HA authentication, so the long random webhook id is the secret. The request is forwarded
unchanged to the add-on's MCP URL (the add-on has no auth of its own, so keep the webhook id secret).
"""
from __future__ import annotations

import hmac
import logging

from aiohttp import ClientError, ClientTimeout, web

from homeassistant.components import persistent_notification, webhook
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_URL, CONF_WEBHOOK_ID
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)
_PASS = ("Content-Type", "Accept", "Mcp-Session-Id", "Mcp-Protocol-Version")


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    target = entry.data[CONF_URL]
    wid = entry.data[CONF_WEBHOOK_ID]
    key = entry.data.get("key", "")

    async def _handle(hass: HomeAssistant, webhook_id: str, request: web.Request) -> web.Response:
        if key and not hmac.compare_digest(request.query.get("key", ""), key):
            _LOGGER.warning("AdGuard MCP request rejected: missing or wrong key")
            return web.Response(status=404)
        headers = {k: v for k, v in request.headers.items() if k in _PASS}
        try:
            async with async_get_clientsession(hass).request(
                request.method,
                target,
                data=await request.read(),
                headers=headers,
                timeout=ClientTimeout(total=90),
            ) as resp:
                out = {k: v for k, v in resp.headers.items() if k in _PASS}
                return web.Response(body=await resp.read(), status=resp.status, headers=out)
        except (ClientError, TimeoutError) as err:
            _LOGGER.warning("AdGuard MCP add-on unreachable: %s", err)
            return web.Response(status=502, text="AdGuard MCP add-on unreachable")

    webhook.async_register(
        hass, DOMAIN, "AdGuard MCP", wid, _handle, allowed_methods=["POST", "GET"]
    )
    entry.async_on_unload(lambda: webhook.async_unregister(hass, wid))

    path = f"/api/webhook/{wid}" + (f"?key={key}" if key else "")
    base = None
    try:
        from homeassistant.components import cloud

        base = cloud.async_remote_ui_url(hass)
    except Exception:  # noqa: BLE001 - cloud missing/not connected: fall back to the path only
        pass
    url = f"{base}{path}" if base else f"<your Nabu Casa remote URL>{path}"
    persistent_notification.async_create(
        hass,
        f"Add this as a custom connector URL in Claude:\n\n`{url}`",
        title="AdGuard MCP",
        notification_id=DOMAIN,
    )
    _LOGGER.info("AdGuard MCP webhook ready (%s)", path[:24] + "...")
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    persistent_notification.async_dismiss(hass, DOMAIN)
    return True

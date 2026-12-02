"""CI check: the integration may only register methods HA webhooks accept.

homeassistant.components.webhook.async_register raises ValueError for any
method outside webhook.SUPPORTED_METHODS, which makes the config entry fail
to set up. Keep this list in sync with Home Assistant if it ever changes.
"""

import ast
import pathlib
import sys

SUPPORTED_METHODS = {"GET", "HEAD", "POST", "PUT"}  # HA 2026.11 webhook/__init__.py

source = pathlib.Path(__file__).resolve().parents[2] / "adguard-home-mcp/ha_integration/adguard_mcp/__init__.py"
found = False
for node in ast.walk(ast.parse(source.read_text())):
    if isinstance(node, ast.keyword) and node.arg == "allowed_methods":
        found = True
        methods = set(ast.literal_eval(node.value))
        unsupported = methods - SUPPORTED_METHODS
        if unsupported:
            sys.exit(f"{source}: unsupported webhook methods {sorted(unsupported)}")
        print(f"allowed_methods {sorted(methods)} are all supported")
if not found:
    sys.exit(f"{source}: no allowed_methods found")

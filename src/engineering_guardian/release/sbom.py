"""Build a minimal CycloneDX document from a uv.lock the caller already has."""

import re

from engineering_guardian import __version__

_PACKAGE = re.compile(r'(?m)^\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"')


def cyclonedx_from_uv_lock(text: str) -> dict[str, object]:
    """Return CycloneDX 1.5 JSON for the name and version pairs in the lock text."""

    seen: set[tuple[str, str]] = set()
    components: list[dict[str, str]] = []
    for name, version in _PACKAGE.findall(text):
        identity = (name, version)
        if identity in seen:
            continue
        seen.add(identity)
        components.append({"type": "library", "name": name, "version": version})
    components.sort(key=lambda item: (item["name"], item["version"]))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "engineering-guardian",
                "version": __version__,
            }
        },
        "components": components,
    }

"""Environment attributes: network zone derivation, time context and named presets."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, Optional

from .models import Environment

CORP_NETWORKS = (ipaddress.ip_network("10.0.0.0/8"),)
VPN_NETWORKS = (ipaddress.ip_network("100.64.0.0/10"),)

#: Deterministic default for demos and tests: a Wednesday, mid-morning UTC.
DEFAULT_TIME = datetime(2026, 12, 2, 10, 30, tzinfo=timezone.utc)


def classify_network(ip_address: str) -> str:
    """Map an IP to ``corp``, ``vpn`` or ``public``; anything unparsable is ``unknown``."""
    try:
        ip = ipaddress.ip_address(ip_address)
    except ValueError:
        return "unknown"
    if any(ip in net for net in CORP_NETWORKS):
        return "corp"
    if any(ip in net for net in VPN_NETWORKS):
        return "vpn"
    return "public"


def build_environment(ip_address: str, device_managed: bool, mfa_verified: bool,
                      at: Optional[datetime] = None) -> Environment:
    at = (at or DEFAULT_TIME).astimezone(timezone.utc)
    return Environment(id="env", attributes={
        "timestamp": at.isoformat(timespec="minutes"),
        "date": at.date().isoformat(),
        "hour": at.hour,
        "weekday": at.strftime("%A").lower(),
        "ip_address": ip_address,
        "network_zone": classify_network(ip_address),
        "device_managed": device_managed,
        "mfa_verified": mfa_verified,
    })


@dataclass(frozen=True)
class EnvironmentPreset:
    description: str
    ip_address: str
    device_managed: bool
    mfa_verified: bool


PRESETS: Dict[str, EnvironmentPreset] = {
    "office": EnvironmentPreset("Corporate network, managed laptop, MFA", "10.20.30.40", True, True),
    "vpn": EnvironmentPreset("Corporate VPN, managed laptop, MFA", "100.64.12.7", True, True),
    "cafe": EnvironmentPreset("Public Wi-Fi, personal device, no MFA", "203.0.113.55", False, False),
}

#: Named points in time, so demos can show time-based policies without waiting for the clock.
TIME_PRESETS: Dict[str, datetime] = {
    "business_hours": DEFAULT_TIME,
    "night": datetime(2026, 12, 2, 23, 30, tzinfo=timezone.utc),
    "weekend": datetime(2026, 12, 5, 10, 30, tzinfo=timezone.utc),
}


def environment_from_preset(preset: str, at: Optional[datetime] = None) -> Environment:
    spec = PRESETS[preset]
    return build_environment(spec.ip_address, spec.device_managed, spec.mfa_verified, at)

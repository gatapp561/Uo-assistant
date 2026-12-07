"""Feature ids, shard profiles and the feature gate.

Every action the assistant can take maps to a feature id. The gate combines
the shard profile with any live Razor-style negotiation from the server; a
disabled feature is off for the UI, scripts and agents alike.
"""
from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path


class Feature(str, Enum):
    # Razor negotiation bits, in bit order (bit set by server = disallowed).
    WEATHER_FILTER = "weather_filter"
    LIGHT_FILTER = "light_filter"
    SMART_LAST_TARGET = "smart_last_target"
    RANGE_CHECK_LAST_TARGET = "range_check_last_target"
    AUTO_OPEN_DOORS = "auto_open_doors"
    UNEQUIP_BEFORE_CAST = "unequip_before_cast"
    AUTO_POTION_EQUIP = "auto_potion_equip"
    BLOCK_HEAL_POISONED = "block_heal_poisoned"
    LOOPING_MACROS = "looping_macros"
    USE_ONCE_AGENT = "use_once_agent"
    RESTOCK_AGENT = "restock_agent"
    SELL_AGENT = "sell_agent"
    BUY_AGENT = "buy_agent"
    POTION_HOTKEYS = "potion_hotkeys"
    RANDOM_TARGETS = "random_targets"
    CLOSEST_TARGETS = "closest_targets"
    OVERHEAD_HEALTH = "overhead_health"
    AUTOLOOT_AGENT = "autoloot_agent"
    BONE_CUTTER_AGENT = "bone_cutter_agent"
    ADVANCED_MACROS = "advanced_macros"
    AUTO_REMOUNT = "auto_remount"
    AUTO_BANDAGE = "auto_bandage"
    ENEMY_TARGET_SHARE = "enemy_target_share"
    FILTER_SEASON = "filter_season"
    SPELL_TARGET_SHARE = "spell_target_share"
    HUMANOID_HEALTH_CHECKS = "humanoid_health_checks"
    SPEECH_JOURNAL_CHECKS = "speech_journal_checks"
    # Assistant-specific features with no Razor bit.
    HOTKEYS = "hotkeys"
    MACROS = "macros"
    SCRIPTING = "scripting"
    ORGANIZER_AGENT = "organizer_agent"
    AUTO_HEAL = "auto_heal"
    DRESS = "dress"
    OVERLAYS = "overlays"


RAZOR_BITS: list[Feature] = list(Feature)[:27]


@dataclass
class ShardProfile:
    name: str
    host: str = ""
    port: int = 2593
    client_version: str = "7.0.102.3"
    encryption: str = "none"  # none | login | login+twofish
    assistants: str = "allowed"  # allowed | banned | approved
    approval_note: str = ""
    approved_accounts: list[str] = field(default_factory=list)
    disabled: set[Feature] = field(default_factory=set)
    min_action_delay_ms: int = 600
    packet_lengths: dict[int, int] = field(default_factory=dict)
    notes: str = ""

    @classmethod
    def load(cls, path: str | Path) -> "ShardProfile":
        data = tomllib.loads(Path(path).read_text())
        shard = data.get("shard", {})
        rules = data.get("rules", {})
        lengths = {int(k, 0): int(v) for k, v in data.get("packet_lengths", {}).items()}
        disabled = {Feature(f) for f in rules.get("disabled", [])}
        prof = cls(
            name=shard["name"],
            host=shard.get("host", ""),
            port=int(shard.get("port", 2593)),
            client_version=shard.get("client_version", "7.0.102.3"),
            encryption=shard.get("encryption", "none"),
            assistants=rules.get("assistants", "allowed"),
            approval_note=rules.get("approval_note", ""),
            approved_accounts=list(rules.get("approved_accounts", [])),
            disabled=disabled,
            min_action_delay_ms=int(rules.get("min_action_delay_ms", 600)),
            packet_lengths=lengths,
            notes=shard.get("notes", ""),
        )
        if prof.assistants not in ("allowed", "banned", "approved"):
            raise ValueError(f"{path}: rules.assistants must be allowed, banned or approved")
        return prof

    def may_attach(self, account: str | None) -> tuple[bool, str]:
        if self.assistants == "allowed":
            return True, "shard allows assistants"
        if self.assistants == "approved":
            if not self.approved_accounts or (account and account in self.approved_accounts):
                return True, f"staff approval: {self.approval_note or 'recorded in profile'}"
            return False, "staff approval in this profile does not cover this account"
        return False, f"{self.name} does not allow third-party assistants"


class FeatureDisabled(Exception):
    pass


class FeatureGate:
    def __init__(self, profile: ShardProfile):
        self.profile = profile
        self.negotiated: set[Feature] = set()

    def apply_negotiation(self, disallowed_bits: int) -> set[Feature]:
        self.negotiated = {f for i, f in enumerate(RAZOR_BITS) if disallowed_bits & (1 << i)}
        return self.negotiated

    def allowed(self, feature: Feature) -> bool:
        return feature not in self.profile.disabled and feature not in self.negotiated

    def require(self, feature: Feature) -> None:
        if not self.allowed(feature):
            raise FeatureDisabled(f"feature '{feature.value}' is disabled on {self.profile.name}")

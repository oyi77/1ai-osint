"""Tests for deep_scan scan profiles (ProfilesManager)."""

import json
from pathlib import Path

import pytest

from src.modules.deep_scan.profiles import (
    ProfilesManager,
    fast_module_list,
    fast_scan_defaults,
)


@pytest.fixture
def manager(tmp_path: Path) -> ProfilesManager:
    return ProfilesManager(config_dir=tmp_path / "profiles")


class TestBuiltins:
    def test_list_profiles_has_builtins(self, manager: ProfilesManager):
        profiles = manager.list_profiles()
        assert len(profiles) > 0
        for name, prof in profiles.items():
            assert set(prof.keys()) >= {"description", "modules", "settings"}

    def test_get_profile(self, manager: ProfilesManager):
        assert manager.get_profile("nonexistent") is None
        some = manager.profile_names()[0]
        assert manager.get_profile(some) is not None

    def test_profile_names_sorted(self, manager: ProfilesManager):
        names = manager.profile_names()
        assert names == sorted(names)

    def test_resolve_settings_fallback(self, manager: ProfilesManager):
        settings = manager.resolve_settings("nonexistent_profile")
        assert settings.get("max_iterations") is not None


class TestFastHelpers:
    def test_fast_module_list(self):
        modules = fast_module_list()
        assert isinstance(modules, list)
        assert modules

    def test_fast_scan_defaults(self):
        defaults = fast_scan_defaults()
        assert defaults["max_iterations"] > 0


class TestValidation:
    def test_missing_keys(self):
        errors = ProfilesManager.validate({})
        assert any("Missing required keys" in e for e in errors)

    def test_empty_description(self):
        errors = ProfilesManager.validate(
            {"description": "  ", "modules": ["data_leaks"], "settings": {"max_iterations": 3}}
        )
        assert any("non-empty string" in e for e in errors)

    def test_empty_modules(self):
        errors = ProfilesManager.validate({"description": "x", "modules": [], "settings": {"max_iterations": 3}})
        assert any("non-empty list" in e for e in errors)

    def test_unknown_module(self):
        errors = ProfilesManager.validate(
            {"description": "x", "modules": ["bogus_module"], "settings": {"max_iterations": 3}}
        )
        assert any("Unknown module" in e for e in errors)

    def test_missing_settings_keys(self):
        errors = ProfilesManager.validate({"description": "x", "modules": ["data_leaks"], "settings": {}})
        assert any("Settings missing keys" in e for e in errors)

    def test_bad_type(self):
        errors = ProfilesManager.validate(
            {
                "description": "x",
                "modules": ["data_leaks"],
                "settings": {
                    "max_iterations": "three",
                    "timeout_per_module": 1,
                    "max_identifiers": 2,
                    "max_pivot_handles": 1,
                    "max_targets_per_iteration": 1,
                    "max_concurrency": 1,
                },
            }
        )
        assert any("'max_iterations'" in e for e in errors)


class TestSaveBuild:
    def test_save_and_reload(self, manager: ProfilesManager, tmp_path: Path):
        prof = {
            "description": "test",
            "modules": ["data_leaks"],
            "settings": {
                "max_iterations": 2,
                "timeout_per_module": 5.0,
                "max_identifiers": 10,
                "max_pivot_handles": 1,
                "max_targets_per_iteration": 2,
                "max_concurrency": 3,
            },
        }
        manager.save_profile("custom", prof)
        assert manager.get_profile("custom")["description"] == "test"
        # persists on disk
        on_disk = tmp_path / "profiles" / "custom.json"
        assert on_disk.exists()

    def test_save_invalid_raises(self, manager: ProfilesManager):
        with pytest.raises(ValueError):
            manager.save_profile("bad", {"description": "x"})

    def test_build_profile(self, manager: ProfilesManager):
        prof = manager.build_profile(name="built", description="d", modules=["data_leaks"])
        assert prof["settings"]["max_iterations"] == 3
        assert manager.get_profile("built") is not None

    def test_resolve_modules_unknown_raises(self, manager: ProfilesManager):
        with pytest.raises(KeyError):
            manager.resolve_modules("nonexistent")


class TestLoadFromDir:
    def test_loads_valid_json(self, manager: ProfilesManager, tmp_path: Path):
        cfg = tmp_path / "profiles"
        cfg.mkdir(parents=True)
        (cfg / "extra.json").write_text(
            json.dumps(
                {
                    "extra_profile": {
                        "description": "from file",
                        "modules": ["data_leaks"],
                        "settings": {
                            "max_iterations": 1,
                            "timeout_per_module": 1,
                            "max_identifiers": 1,
                            "max_pivot_handles": 1,
                            "max_targets_per_iteration": 1,
                            "max_concurrency": 1,
                        },
                    }
                }
            ),
            encoding="utf-8",
        )
        assert manager.get_profile("extra_profile")["description"] == "from file"

    def test_invalid_json_skipped(self, manager: ProfilesManager, tmp_path: Path):
        cfg = tmp_path / "profiles"
        cfg.mkdir(parents=True)
        (cfg / "bad.json").write_text("{not json", encoding="utf-8")
        # does not raise; built-ins still present
        assert manager.profile_names()

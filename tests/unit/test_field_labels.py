"""Tests for deep_scan field_labels (pure functions, no network)."""

from src.modules.deep_scan.field_labels import (
    _humanize_key,
    _platform_url,
    format_platform_block,
    format_record_fields,
    source_blurb,
    source_display_name,
)


class TestSourceDisplayName:
    def test_known_module(self):
        name = source_display_name("data_leaks")
        assert "💧" in name
        assert "Data Leaks" in name

    def test_unknown_module(self):
        name = source_display_name("foo_bar")
        assert "Foo Bar" in name

    def test_source_prefix(self):
        name = source_display_name("source_hibp")
        assert "Hibp" in name  # wrong case? Actually the function strips source_ then titles

    def test_none_module(self):
        name = source_display_name("")
        assert "Unknown" in name


class TestSourceBlurb:
    def test_known_module(self):
        assert "Aggregated breach" in source_blurb("data_leaks")

    def test_source_prefix(self):
        assert "Have I Been Pwned" in source_blurb("source_hibp")

    def test_unknown_module(self):
        assert "Intelligence collected" in source_blurb("unknown")


class TestHumanizeKey:
    def test_basic(self):
        assert _humanize_key("phone_number") == "Phone Number"

    def test_extra_spaces(self):
        assert _humanize_key("  full_name  ") == "Full Name"


class TestFormatRecordFields:
    def test_empty_record(self):
        assert format_record_fields({}) == ""

    def test_known_field(self):
        result = format_record_fields({"email": "a@b.com"})
        assert "📩" in result
        assert "a@b.com" in result

    def test_list_value(self):
        result = format_record_fields({"data_classes": ["email", "password"]})
        assert "email, password" in result

    def test_skip_keys(self):
        result = format_record_fields({"platforms": ["x"], "email": "a@b.com"})
        assert "platforms" not in result
        assert "a@b.com" in result

    def test_unknown_key_humanized(self):
        result = format_record_fields({"z_last": "z", "a_first": "a"})
        assert "A First" in result
        assert "Z Last" in result


class TestPlatformUrl:
    def test_github(self):
        assert "github.com/fikri" in _platform_url("github", "Fikri")

    def test_unknown_platform(self):
        assert _platform_url("bogus", "x") == ""

    def test_sanitizes_handle(self):
        url = _platform_url("twitter", "@Fikri!")
        assert "fikri" in url
        assert "@" not in url


class TestFormatPlatformBlock:
    def test_valid_platform(self):
        result = format_platform_block([{"platform": "github", "status": "200", "exists": True}], "fikri")
        assert "✅" in result
        assert "github" in result
        assert "github.com/fikri" in result

    def test_non_dict_skipped(self):
        result = format_platform_block(["not a dict"], "x")
        assert result == ""

    def test_not_exists(self):
        result = format_platform_block([{"platform": "twitter", "status": "404", "exists": False}], "x")
        assert "❌" in result

"""Runs every check of the package: python3 -m presets.tests, from scripts/."""

from . import test_flow_line, test_mutations, test_paths, test_preset, test_spec  # noqa: F401

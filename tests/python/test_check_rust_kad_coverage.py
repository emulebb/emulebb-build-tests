"""Protect the denominator of the optional, single-module coverage report."""

import pytest

from emule_test_harness.script_modules import load_script_module


coverage = load_script_module("check_rust_kad_coverage", "check-rust-kad-coverage.py")


def document(*regions):
    return {"data": [{"functions": [
        {"filenames": ["shared_file_publication.rs", "other.rs"], "regions": regions},
    ]}]}


def test_production_regions_exclude_tests_dependencies_and_duplicate_instantiations():
    assert coverage.production_regions(document(
        [10, 3, 11, 8, 0, 0, 0, 0],
        [10, 3, 11, 8, 1, 0, 0, 0],
        [13, 2, 14, 9, 0, 0, 0, 0],
        [13, 2, 14, 7, 0, 1, 0, 0],
        [18, 5, 18, 8, 0, 0, 0, 1],
        [20, 5, 21, 8, 9, 0, 0, 0],
    ), 20) == {"covered": 1, "regions": 2, "missedLines": [13]}


def test_absent_coverage_source_is_an_error():
    with pytest.raises(ValueError, match="No production regions"):
        coverage.production_regions(document([1, 1, 5, 1, 9, 1, 0, 0]), 20)

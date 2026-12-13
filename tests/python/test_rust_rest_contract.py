from urllib.parse import parse_qs, urlsplit

import pytest

from emule_test_harness.rust_rest_contract import (
    iter_categories, iter_library_files, iter_library_locations, iter_library_roots,
)


def test_category_iterator_follows_short_pages_and_preserves_creation_order():
    calls = []

    def fetch(path):
        calls.append(path)
        if len(calls) == 1:
            return {
                "data": [{"name": "Zeta", "comment": "first"}],
                "meta": {"hasMore": True, "nextCursor": "previous-id"},
            }
        return {
            "data": [{"name": "Alpha", "comment": "second"}],
            "meta": {"hasMore": False, "nextCursor": None},
        }

    assert [row["name"] for row in iter_categories(fetch)] == ["Zeta", "Alpha"]
    assert calls == ["/categories?limit=100", "/categories?limit=100&cursor=previous-id"]


@pytest.mark.parametrize("limit", [0, 201, True, "1"])
def test_library_page_limit_is_bounded_before_request(limit):
    with pytest.raises(ValueError, match="between 1 and 200"):
        list(iter_library_files(lambda _path: pytest.fail("invalid page limit reached HTTP"), limit=limit))


def test_library_pages_keep_filters_and_continue_without_total_cap():
    calls = []
    def fetch(path):
        calls.append(path)
        cursor = parse_qs(urlsplit(path).query).get("cursor", [None])[0]
        index = 1 if cursor else 0
        return {"data": [{"hash": f"{index + 1:032x}", "displayName": "Sample.bin"}],
                "meta": {"hasMore": not index, "nextCursor": None if index else "next"}}
    rows = list(iter_library_files(fetch, view="shared", search="Sample", root_id="7", count_total=True,
                                   sort="sizeBytes", order="desc"))
    assert [row["hash"] for row in rows] == [f"{n:032x}" for n in (1, 2)]
    assert len(calls) == 2
    for path in calls:
        query = parse_qs(urlsplit(path).query)
        assert {key: query[key] for key in ("view", "q", "rootId", "limit", "countTotal")} == {
            "view": ["shared"], "q": ["Sample"], "rootId": ["7"], "limit": ["200"], "countTotal": ["true"]}
        assert query["sort"] == ["sizeBytes"] and query["order"] == ["desc"]


def test_library_pages_preserve_descending_order_with_the_default_sort():
    paths = []
    def fetch(path):
        paths.append(path)
        return {"data": [], "meta": {"hasMore": False, "nextCursor": None}}
    assert list(iter_library_files(fetch, order="desc")) == []
    assert parse_qs(urlsplit(paths[0]).query)["order"] == ["desc"]


def test_library_locations_use_separate_cached_pages():
    paths = []
    display = r"/library/Sample-\xFF.bin"
    rows = [{"path": display, "present": False}, {"path": None, "displayPath": display, "present": True}]

    def fetch(path):
        paths.append(path)
        return {"data": rows, "meta": {"hasMore": False, "nextCursor": None}}

    assert list(iter_library_locations(fetch, "41" * 16)) == rows
    assert paths == [f"/library/files/{'41' * 16}/locations?limit=200"]


@pytest.mark.parametrize("row", [
    {"present": True, "displayPath": "/library/Display"},
    {"path": None, "present": True},
    {"path": None, "displayPath": None, "present": True},
    {"path": "/library/Sample.bin", "displayPath": "/library/Display", "present": True},
    {"path": False, "present": True},
])
def test_library_locations_reject_ambiguous_path_shapes(row):
    def fetch(_path):
        return {"data": [row], "meta": {"hasMore": False, "nextCursor": None}}

    with pytest.raises(RuntimeError, match="library location"):
        list(iter_library_locations(fetch, "41" * 16))


def test_shared_paging_owner_preserves_identity_order_and_refuses_stalled_cursor():
    def roots(_):
        return {"data": [{"id": "2"}, {"id": "1"}], "meta": {"hasMore": False, "nextCursor": None}}
    with pytest.raises(RuntimeError, match="immutable identities"):
        list(iter_library_roots(roots))
    def files(_):
        return {"data": [{"hash": "41" * 16, "displayName": "Sample.bin"}],
                "meta": {"hasMore": True, "nextCursor": "same"}}
    with pytest.raises(RuntimeError, match="continuation did not advance"):
        list(iter_library_files(files))

"""Typosquat detection and edit distance."""

from itertools import product

import pytest

from pipsentry.checks.typos import TyposquatCheck, ranked_names


def test_canonical_snapshot_is_unique():
    names = ranked_names()
    assert len(names) == len(set(names)) == 3000
    assert not TyposquatCheck(["some-package"]).run("Some_Package")


def test_index_finds_edits_at_either_end_and_adjacent_swaps():
    # Exhaustively compare a small alphabet against independently generated edits.
    targets = ["".join(chars) for chars in product("abc", repeat=4)]
    expected = {}
    for name in targets:
        variants = set()
        for i in range(5):
            variants.add(name[:i] + name[i + 1 :])
            for char in "abc":
                for delete in (0, 1):
                    variants.add(name[:i] + char + name[i + delete :])
            variants.add(name[:i] + name[i : i + 2][::-1] + name[i + 2 :])
        for variant in variants - {name}:
            expected.setdefault(variant, set()).add(name)
    check = TyposquatCheck(targets)
    for length in (3, 4, 5):
        for chars in product("abc", repeat=length):
            candidate = "".join(chars)
            assert check.similar(candidate) == sorted(expected.get(candidate, ()))


def test_typos_and_distance():
    check = TyposquatCheck(["requests", "django"])
    assert not check.run("requests")
    for name in ("requets", "reqeusts", "requestss", "python-requests", "django-dev"):
        assert check.run(name), name


@pytest.mark.parametrize(
    "name",
    ["requests-python", "py-requests", "googlecloudstorage", "rnatplotlib", "c0lorama"],
)
def test_added_words_hyphen_removal_and_confusables(name):
    check = TyposquatCheck(
        ["requests", "google-cloud-storage", "matplotlib", "colorama"]
    )
    assert check.run(name), name


def test_plain_py_prefix_is_not_flagged():
    # pyarrow and arrow are separate, legitimate projects.
    assert not TyposquatCheck(["arrow"]).run("pyarrow")

"""Typosquat detection and edit distance."""

import pytest

from pipsentry.checks.typos import TyposquatCheck, levenshtein


def test_empty_and_symmetric_edit_distance():
    from pipsentry.checks.typos import TyposquatCheck, levenshtein

    assert levenshtein("", "abc") == 3
    assert levenshtein("kitten", "sitting") == 3
    assert levenshtein("sitting", "kitten") == 3
    assert not TyposquatCheck(["some-package"]).run("Some_Package")


def test_typos_and_distance():
    check = TyposquatCheck(["requests", "django"])
    assert levenshtein("cat", "cut") == 1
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

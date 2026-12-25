"""Release and wheel selection for a target environment, following pip's rules."""

import pytest
from packaging.markers import Marker

from pipsentry.environment import Environment, TargetError
from pipsentry.models import Target
from pipsentry.selection import (
    choose_version,
    installable_wheels,
    parse_files,
    release_files,
)

LINUX = Environment.parse("3.12-manylinux_2_28_x86_64")


def file(name, **fields):
    return {
        "filename": name,
        "url": f"https://files.pythonhosted.org/packages/{name}",
        "sha256": "a" * 64,
        "size": 10,
        "upload_time": "2024-01-01T00:00:00Z",
        "yanked": False,
        "requires_python": None,
        "metadata_sha256": None,
        "provenance": False,
        **fields,
    }


def choose(files, target, env=LINUX):
    chosen = choose_version(parse_files("demo", files), target, env)
    return str(chosen) if chosen else None


@pytest.mark.parametrize(
    "text,python,system,machine",
    [
        ("3.12-manylinux_2_28_x86_64", "3.12", "linux", "x86_64"),
        ("3.11-linux-aarch64", "3.11", "linux", "aarch64"),
        ("3.13-win_amd64", "3.13", "win32", "AMD64"),
        ("3.13-macosx_14_0_arm64", "3.13", "darwin", "arm64"),
        ("3.12-musllinux_1_2_x86_64", "3.12", "linux", "x86_64"),
    ],
)
def test_targets(text, python, system, machine):
    env = Environment.parse(text)
    assert env.markers["python_version"] == python
    assert env.markers["sys_platform"] == system
    assert env.markers["platform_machine"] == machine
    assert Marker(f'sys_platform == "{system}"').evaluate(env.markers)


@pytest.mark.parametrize(
    "text", ["", "x", "3.12", "3-linux-x86_64", "3.12-beos", "3.12-a b"]
)
def test_bad_targets(text):
    with pytest.raises(TargetError):
        Environment.parse(text)


def test_current_environment_matches_the_interpreter():
    import sys

    env = Environment.current()
    major, minor = sys.version_info[:2]
    assert env.markers["python_version"] == f"{major}.{minor}"
    assert env.wheel_rank("demo-1-py3-none-any.whl") is not None


@pytest.mark.parametrize(
    "wheel,fits",
    [
        ("demo-1-py3-none-any.whl", True),
        ("demo-1-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", True),
        ("demo-1-cp39-abi3-manylinux_2_28_x86_64.whl", True),
        ("demo-1-cp312-cp312-linux_x86_64.whl", True),
        ("demo-1-cp312-cp312-manylinux_2_34_x86_64.whl", False),
        ("demo-1-cp312-cp312-musllinux_1_2_x86_64.whl", False),
        ("demo-1-cp311-cp311-manylinux_2_17_x86_64.whl", False),
        ("demo-1-cp312-cp312-win_amd64.whl", False),
        ("demo-1-cp313-abi3-manylinux_2_28_x86_64.whl", False),
        ("broken.whl", False),
    ],
)
def test_wheel_compatibility(wheel, fits):
    assert (LINUX.wheel_rank(wheel) is not None) == fits


def test_best_wheel_comes_first():
    files = parse_files(
        "demo",
        [
            file("demo-1-py3-none-any.whl"),
            file("demo-1-cp312-cp312-win_amd64.whl"),
            file("demo-1-cp312-cp312-manylinux_2_17_x86_64.whl"),
            file("demo-1-cp39-abi3-manylinux_2_17_x86_64.whl"),
        ],
    )
    names = [w["filename"] for w in installable_wheels(files, LINUX)]
    assert names == [
        "demo-1-cp312-cp312-manylinux_2_17_x86_64.whl",
        "demo-1-cp39-abi3-manylinux_2_17_x86_64.whl",
        "demo-1-py3-none-any.whl",
    ]


FILES = [
    file("demo-1.0-py3-none-any.whl"),
    file("demo-1.1-py3-none-any.whl"),
    file("demo-1.2-py3-none-any.whl", yanked=True),
    file("demo-1.3-py3-none-any.whl", requires_python=">=3.13"),
    file("demo-1.4-cp312-cp312-win_amd64.whl"),
    file("demo-2.0rc1-py3-none-any.whl"),
    file("demo-junk.txt"),
    file("other-9.0-py3-none-any.whl"),
]


@pytest.mark.parametrize(
    "target,version",
    [
        (Target("demo"), "1.1"),
        (Target("demo", "==1.2"), "1.2"),
        (Target("demo", ">=1.2"), None),
        (Target("demo", "==1.3"), None),
        (Target("demo", prereleases=True), "2.0rc1"),
        (Target("demo", ">=2.0rc1"), "2.0rc1"),
        (Target("demo", constraints=("<1.1",)), "1.0"),
        (Target("demo", constraints=('<1.1; sys_platform == "win32"',)), "1.1"),
        (Target("demo", "==1.1", constraints=("<1.1",)), None),
        (Target("demo", "==9"), None),
    ],
)
def test_version_choice(target, version):
    assert choose(FILES, target) == version


def test_only_prereleases_are_used_as_a_last_resort():
    assert choose([file("demo-1.0b1.tar.gz")], Target("demo")) == "1.0b1"


def test_hashes_decide_which_files_count():
    files = [
        file("demo-1.0-py3-none-any.whl", sha256="b" * 64),
        file("demo-1.1-py3-none-any.whl"),
    ]
    assert choose(files, Target("demo", hashes=frozenset(["b" * 64]))) == "1.0"


def test_windows_and_linux_can_get_different_versions():
    windows = Environment.parse("3.12-win_amd64")
    assert choose(FILES, Target("demo"), windows) == "1.4"


def test_release_files_are_exact():
    files = parse_files("demo", FILES)
    from packaging.version import Version

    assert [f["filename"] for f in release_files(files, Version("1.0.0"))] == [
        "demo-1.0-py3-none-any.whl"
    ]

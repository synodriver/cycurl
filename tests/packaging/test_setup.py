import subprocess
import sys
from importlib.machinery import EXTENSION_SUFFIXES
from pathlib import Path
from zipfile import ZipFile

from packaging.tags import sys_tags
from packaging.utils import parse_wheel_filename


def test_wheel_tag_matches_native_extension(tmp_path):
    root = Path(__file__).resolve().parents[2]
    subprocess.run(
        [sys.executable, "setup.py", "bdist_wheel", "--dist-dir", str(tmp_path)],
        cwd=root,
        check=True,
    )
    (wheel,) = tmp_path.glob("*.whl")
    _, _, _, tags = parse_wheel_filename(wheel.name)
    native_tag = next(sys_tags())
    assert tags <= set(sys_tags())
    assert {tag.abi for tag in tags} == {native_tag.abi}
    assert {tag.interpreter for tag in tags} == {native_tag.interpreter}
    with ZipFile(wheel) as archive:
        files = set(archive.namelist())
        assert any("cycurl/_curl" + suffix in files for suffix in EXTENSION_SUFFIXES)

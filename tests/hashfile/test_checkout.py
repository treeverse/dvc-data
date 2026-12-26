import errno
import os
from contextlib import nullcontext
from copy import deepcopy
from functools import partial
from os.path import realpath, samefile
from pathlib import Path

import pytest
from attrs import evolve
from dvc_objects.fs.generic import transfer
from dvc_objects.fs.local import LocalFileSystem, localfs
from dvc_objects.fs.memory import MemoryFileSystem
from dvc_objects.fs.system import inode
from fsspec.callbacks import Callback

from dvc_data.hashfile import checkout as checkout_mod
from dvc_data.hashfile.build import build
from dvc_data.hashfile.checkout import (
    CheckoutError,
    LinkError,
    PromptError,
    _determine_files_to_relink,
    checkout,
)
from dvc_data.hashfile.db import HashFileDB
from dvc_data.hashfile.db.local import LocalHashFileDB
from dvc_data.hashfile.diff import Change, DiffResult, TreeEntry
from dvc_data.hashfile.hash_info import HashInfo
from dvc_data.hashfile.meta import Meta
from dvc_data.hashfile.state import State
from dvc_data.hashfile.transfer import transfer as otransfer
from dvc_data.hashfile.utils import get_mtime_and_size


@pytest.mark.parametrize("cache_type", ["copy", "hardlink", "symlink", "reflink"])
@pytest.mark.parametrize("link", ["copy", "hardlink", "symlink", "reflink"])
def test_determine_relinking(tmp_path, cache_type, link):
    fs = LocalFileSystem()
    cache = HashFileDB(fs, tmp_path, type=[cache_type])

    foo_oid = "acbd18db4cc2f85cedef654fccc4a4d8"
    cache.add_bytes(foo_oid, b"foo")
    bar_oid = "37b51d194a7513e45b56f6524f2d51f2"
    cache.add_bytes(bar_oid, b"bar")

    try:
        transfer(
            fs,
            [cache.oid_to_path(foo_oid), cache.oid_to_path(bar_oid)],
            fs,
            [tmp_path / "foo", tmp_path / "bar"],
            links=[link],
        )
    except OSError:
        if link == "reflink":
            pytest.skip(f"{link=} not supported")

    _, foo_meta, foo_obj = build(cache, str(tmp_path / "foo"), fs, "md5")
    _, bar_meta, bar_obj = build(cache, str(tmp_path / "bar"), fs, "md5")
    foo_entry = TreeEntry(cache.check(foo_oid), ("foo",), foo_meta, foo_obj.hash_info)
    bar_entry = TreeEntry(cache.check(bar_oid), ("bar",), bar_meta, bar_obj.hash_info)
    diff = DiffResult(
        unchanged=[Change(foo_entry, foo_entry), Change(bar_entry, bar_entry)]
    )

    # _determine_files_to_relink modifies existing diff
    old_diff = deepcopy(diff)
    _determine_files_to_relink(diff, "dataset", fs, cache)

    if cache_type == link or {cache_type, link} <= {"copy", "reflink"}:
        assert diff == old_diff
    else:
        assert diff == evolve(old_diff, modified=old_diff.unchanged)


@pytest.mark.parametrize("remote_cache", [True, False])
def test_determine_relinking_nonlocal(remote_cache):
    remote = MemoryFileSystem(global_store=False)
    fs, cache_fs = (localfs, remote) if remote_cache else (remote, localfs)
    cache = HashFileDB(cache_fs, "cache", type=["hardlink", "copy"])
    oid = HashInfo("md5", "acbd18db4cc2f85cedef654fccc4a4d8")
    entry = TreeEntry(Meta(), ("foo",), Meta(nlink=1), oid)
    change = Change(entry, entry)
    diff = DiffResult(unchanged=[change])

    assert _determine_files_to_relink(diff, "dataset", fs, cache) == set()
    assert diff.modified == [change]


def _check_link(path, target, link_type):
    if link_type in ("reflink", "copy"):
        return (
            localfs.iscopy(path)
            and Path(path).read_bytes() == Path(target).read_bytes()
        )
    if link_type == "symlink":
        return realpath(path) == target
    if link_type == "hardlink":
        return samefile(path, target)
    raise ValueError(f"Unknown {link_type=}")


@pytest.mark.parametrize("link", ["copy", "hardlink", "symlink", "reflink"])
@pytest.mark.parametrize("cache_type", ["copy", "hardlink", "symlink", "reflink"])
@pytest.mark.parametrize("db_cls", [HashFileDB, LocalHashFileDB])
def test_checkout_relinking(tmp_path, cache_type, link, db_cls):
    fs = LocalFileSystem()
    cache = db_cls(fs, tmp_path, type=[cache_type])

    foo_oid = "acbd18db4cc2f85cedef654fccc4a4d8"
    cache.add_bytes(foo_oid, b"foo")
    bar_oid = "37b51d194a7513e45b56f6524f2d51f2"
    cache.add_bytes(bar_oid, b"bar")

    (tmp_path / "dataset").mkdir()
    try:
        transfer(
            fs,
            [cache.oid_to_path(foo_oid), cache.oid_to_path(bar_oid)],
            fs,
            [tmp_path / "dataset" / "foo", tmp_path / "dataset" / "bar"],
            links=[link],
        )
    except OSError:
        if link == "reflink":
            pytest.skip(f"{link=} not supported")

    _, _, obj = build(cache, str(tmp_path / "dataset"), fs, "md5")
    assert obj.hash_info.value == "5ea40360f5b4ec688df672a4db9c17d1.dir"

    try:
        checkout(str(tmp_path / "dataset"), fs, obj, cache, relink=True)
    except LinkError:
        if cache_type == "reflink":
            pytest.skip(f"{cache_type=} not supported for checkout")

    assert _check_link(
        tmp_path / "dataset" / "foo", cache.oid_to_path(foo_oid), cache_type
    )
    assert _check_link(
        tmp_path / "dataset" / "bar", cache.oid_to_path(bar_oid), cache_type
    )

    expected = cache_type not in ("copy", "reflink") and isinstance(
        cache, LocalHashFileDB
    )
    assert cache.is_protected(str(tmp_path / "dataset" / "foo")) == expected
    assert cache.is_protected(str(tmp_path / "dataset" / "bar")) == expected


@pytest.mark.parametrize("link", ["copy", "hardlink", "symlink", "reflink"])
@pytest.mark.parametrize("cache_type", ["copy", "hardlink", "symlink", "reflink"])
@pytest.mark.parametrize("db_cls", [HashFileDB, LocalHashFileDB])
def test_checkout_relinking_optimization(mocker, tmp_path, cache_type, link, db_cls):
    fs = LocalFileSystem()
    cache = db_cls(fs, tmp_path, type=[cache_type])

    foo_oid = "acbd18db4cc2f85cedef654fccc4a4d8"
    cache.add_bytes(foo_oid, b"foo")
    bar_oid = "37b51d194a7513e45b56f6524f2d51f2"
    cache.add_bytes(bar_oid, b"bar")

    (tmp_path / "dataset").mkdir()
    fs.pipe(str(tmp_path / "dataset" / "foo"), b"foo")

    try:
        transfer(
            fs,
            [cache.oid_to_path(bar_oid)],
            fs,
            [tmp_path / "dataset" / "bar"],
            links=[link],
        )
    except OSError:
        if link == "reflink":
            pytest.skip(f"{link=} not supported")

    _, _, obj = build(cache, str(tmp_path / "dataset"), fs, "md5")
    assert obj.hash_info.value == "5ea40360f5b4ec688df672a4db9c17d1.dir"
    m = mocker.spy(checkout_mod, "_checkout_file")

    try:
        checkout(str(tmp_path / "dataset"), fs, obj, cache, relink=True)
    except LinkError:
        if cache_type == "reflink":
            pytest.skip(f"{cache_type=} not supported for checkout")

    ca = m.call_args_list

    if {cache_type, link} <= {"copy", "reflink"}:
        assert m.call_count == 0
    elif cache_type in (link, "copy", "reflink"):
        changed_file = "foo" if cache_type == link else "bar"
        assert m.call_count == 1
        assert ca[0][0][1] == str(tmp_path / "dataset" / changed_file)
    else:
        assert m.call_count == 2
        assert {ca[0][0][1], ca[1][0][1]} == {
            str(tmp_path / "dataset" / "foo"),
            str(tmp_path / "dataset" / "bar"),
        }

    assert _check_link(
        tmp_path / "dataset" / "foo", cache.oid_to_path(foo_oid), cache_type
    )
    assert _check_link(
        tmp_path / "dataset" / "bar", cache.oid_to_path(bar_oid), cache_type
    )

    expected = cache_type not in ("copy", "reflink") and isinstance(
        cache, LocalHashFileDB
    )
    assert cache.is_protected(str(tmp_path / "dataset" / "foo")) == expected
    assert cache.is_protected(str(tmp_path / "dataset" / "bar")) == expected


@pytest.mark.parametrize(
    "failure", [None, "cross_device", "link_limit", "replace", "cleanup", "interrupted"]
)
def test_checkout_relinks_existing_copy_when_hardlink_is_available(
    mocker, tmp_path, failure
):
    fs = LocalFileSystem()
    cache = LocalHashFileDB(fs, tmp_path / "cache", type=["hardlink", "copy"])
    oid = "acbd18db4cc2f85cedef654fccc4a4d8"
    cache.add_bytes(oid, b"foo")
    other_oid = "37b51d194a7513e45b56f6524f2d51f2"
    cache.add_bytes(other_oid, b"bar")

    dataset = tmp_path / "dataset"
    dataset.mkdir()
    path = dataset / "foo"
    path.write_bytes(b"foo")
    other = dataset / "bar"
    fs.hardlink(cache.oid_to_path(other_oid), other)
    old_inode = inode(path)
    _, _, obj = build(cache, str(dataset), fs, "md5")

    hardlink = fs.hardlink

    def link(source, target):
        # Model a dataset mounted on the same device as the cache, with its
        # parent directory on a different device.
        if Path(target).parent != dataset or failure == "cross_device":
            raise OSError(errno.EXDEV, "cross-device link")
        if failure == "link_limit":
            raise OSError(errno.EMLINK, "too many links")
        hardlink(source, target)

    mocker.patch.object(fs, "hardlink", side_effect=link)

    if failure in ("replace", "cleanup"):
        mocker.patch.object(
            os, "replace", side_effect=OSError(errno.EACCES, "replace refused")
        )
    elif failure == "interrupted":
        mocker.patch.object(
            os, "replace", side_effect=RuntimeError("replace interrupted")
        )

    remove = fs.remove
    if failure == "cleanup":
        mocker.patch.object(
            fs, "remove", side_effect=OSError(errno.EACCES, "cleanup refused")
        )

    expected = {
        "cleanup": pytest.raises(PermissionError, match="cleanup refused"),
        "interrupted": pytest.raises(RuntimeError, match="replace interrupted"),
    }.get(failure, nullcontext())
    progress = Callback()
    with expected:
        checkout(
            str(dataset),
            fs,
            obj,
            cache,
            old=obj,
            relink=True,
            progress_callback=progress,
        )

    cache_path = cache.oid_to_path(oid)
    assert path.read_bytes() == b"foo"
    assert samefile(path, cache_path) == (failure is None)
    assert cache.is_protected(cache_path)
    assert samefile(other, cache.oid_to_path(other_oid))
    if failure == "cleanup":
        (temporary,) = set(dataset.iterdir()) - {path, other}
        remove(str(temporary))
        cache.protect(cache_path)
    elif failure != "interrupted":
        assert progress.value == 2
    assert set(dataset.iterdir()) == {path, other}
    if failure:
        assert inode(path) == old_inode


@pytest.fixture
def fallback_copy(tmp_path):
    fs = LocalFileSystem()
    cache = LocalHashFileDB(fs, tmp_path / "cache", type=["hardlink", "copy"])
    oid = "acbd18db4cc2f85cedef654fccc4a4d8"
    cache.add_bytes(oid, b"foo")
    dataset = tmp_path / "dataset"
    dataset.mkdir()
    path = dataset / "foo"
    path.write_bytes(b"foo")
    return cache, path, cache.oid_to_path(oid)


def test_checkout_relink_with_stale_copy_metadata(fallback_copy):
    cache, path, cache_path = fallback_copy
    dataset = path.parent
    _, _, obj = build(cache, str(dataset), cache.fs, "md5")

    # The second checkout still sees the copy metadata from before the first.
    for _ in range(2):
        checkout(str(dataset), cache.fs, obj, cache, old=obj, relink=True)
        assert samefile(path, cache_path)
        assert list(dataset.iterdir()) == [path]
        assert cache.is_protected(cache_path)


def test_checkout_preserves_reused_temporary_name(mocker, fallback_copy):
    cache, path, cache_path = fallback_copy
    dataset = path.parent
    _, _, obj = build(cache, str(dataset), cache.fs, "md5")
    replace = os.replace

    def reuse_name(source, target):
        replace(source, target)
        Path(source).write_bytes(b"unrelated")

    mocker.patch.object(os, "replace", side_effect=reuse_name)
    checkout(str(dataset), cache.fs, obj, cache, old=obj, relink=True)

    assert samefile(path, cache_path)
    (other,) = set(dataset.iterdir()) - {path}
    assert other.read_bytes() == b"unrelated"


def test_checkout_keeps_fallback_copy_when_cache_object_is_missing(fallback_copy):
    cache, path, _ = fallback_copy
    dataset = path.parent
    old_inode = inode(path)
    missing = dataset / "bar"
    missing.write_bytes(b"bar")
    _, _, obj = build(cache, str(dataset), cache.fs, "md5")
    missing.unlink()

    with pytest.raises(CheckoutError) as exc:
        checkout(str(dataset), cache.fs, obj, cache, relink=True)

    assert exc.value.paths == [str(missing)]
    assert not missing.exists()
    assert path.read_bytes() == b"foo"
    assert inode(path) == old_inode


def test_checkout_keeps_fallback_copy_when_removal_is_declined(tmp_path):
    fs = LocalFileSystem()
    cache = LocalHashFileDB(fs, tmp_path / "cache", type=["hardlink", "copy"])
    oid = "acbd18db4cc2f85cedef654fccc4a4d8"
    cache.add_bytes(oid, b"foo")

    dataset = tmp_path / "dataset"
    dataset.mkdir()
    path = dataset / "foo"
    path.write_bytes(b"foo")
    old_inode = inode(path)
    _, _, obj = build(cache, str(dataset), fs, "md5")
    unsaved = dataset / "unsaved"
    unsaved.write_bytes(b"keep me")

    with pytest.raises(PromptError):
        checkout(str(dataset), fs, obj, cache, relink=True, prompt=lambda _: False)

    assert path.read_bytes() == b"foo"
    assert inode(path) == old_inode
    assert unsaved.read_bytes() == b"keep me"


@pytest.mark.parametrize("relink", [True, False])
def test_recheckout_old_obj(tmp_path, relink):
    fs = LocalFileSystem()
    cache = HashFileDB(fs, str(tmp_path))

    fs.makedirs(tmp_path / "dir" / "sub")
    fs.pipe(
        {
            str(tmp_path / "dir" / "foo"): b"foo",
            str(tmp_path / "dir" / "bar"): b"bar",
            str(tmp_path / "dir" / "sub" / "file"): b"file",
        }
    )
    staging, _, obj = build(cache, str(tmp_path / "dir"), fs, "md5")
    otransfer(staging, cache, {obj.hash_info}, shallow=False)

    (tmp_path / "dir" / "sub" / "file").unlink()
    fs.pipe(
        {str(tmp_path / "dir" / "foo"): b"food", str(tmp_path / "dir" / "bar"): b"baz"}
    )

    checkout(str(tmp_path / "dir"), fs, obj, cache, force=True, relink=relink)

    assert (tmp_path / "dir" / "foo").read_text() == "foo"
    assert (tmp_path / "dir" / "bar").read_text() == "bar"


def get_inode_and_mtime(path):
    return inode(path), get_mtime_and_size(os.fspath(path), localfs)[0]


def test_checkout_save_link_dir(request, tmp_path):
    fs = LocalFileSystem()
    state = State(tmp_path, tmp_dir=tmp_path / "tmp")
    request.addfinalizer(state.close)

    cache = HashFileDB(fs, str(tmp_path), state=state)

    directory = tmp_path / "dir"
    directory.mkdir()
    (directory / "foo").write_text("foo", encoding="utf-8")
    (directory / "bar").write_text("bar", encoding="utf-8")

    staging, _, obj = build(cache, os.fspath(directory), fs, "md5")
    otransfer(staging, cache, {obj.hash_info}, shallow=False)
    chkout = partial(checkout, os.fspath(directory), fs, obj, cache=cache, state=state)

    chkout()
    assert "dir" not in state.links

    chkout(relink=True)
    assert state.links["dir"] == get_inode_and_mtime(directory)

    # modify file
    (directory / "foo").write_text("food", encoding="utf-8")
    chkout(force=True)
    assert state.links["dir"] == get_inode_and_mtime(directory)

    # remove file
    (directory / "bar").unlink()
    chkout()
    assert state.links["dir"] == get_inode_and_mtime(directory)

    # add file
    (directory / "foobar").write_text("foobar", encoding="utf-8")
    chkout(force=True)
    assert state.links["dir"] == get_inode_and_mtime(directory)


def test_checkout_save_link_file(request, tmp_path):
    fs = LocalFileSystem()
    state = State(tmp_path, tmp_dir=tmp_path / "tmp")
    request.addfinalizer(state.close)

    cache = HashFileDB(fs, os.fspath(tmp_path), state=state)

    file = tmp_path / "foo"
    file.write_text("foo", encoding="utf-8")

    staging, _, obj = build(cache, os.fspath(file), fs, "md5")
    otransfer(staging, cache, {obj.hash_info}, shallow=False)
    chkout = partial(checkout, os.fspath(file), fs, obj, cache=cache, state=state)

    chkout()
    assert "foo" not in state.links

    chkout(relink=True)
    assert state.links["foo"] == get_inode_and_mtime(file)

    # modify file
    file.write_text("food", encoding="utf-8")
    chkout(force=True)
    assert state.links["foo"] == get_inode_and_mtime(file)

    # remove file
    file.unlink()
    chkout()
    assert state.links["foo"] == get_inode_and_mtime(file)

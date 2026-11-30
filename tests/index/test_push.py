from pathlib import Path

from dvc_objects.fs.local import FsspecLocalFileSystem, LocalFileSystem

from dvc_data.hashfile.hash_info import HashInfo
from dvc_data.hashfile.meta import Meta
from dvc_data.index import DataIndex, DataIndexEntry, FileStorage
from dvc_data.index.push import push


class VersionedLocalBackend(FsspecLocalFileSystem):
    def info(self, path, **kwargs):
        info = super().info(path, **kwargs)
        if info["type"] == "file":
            info.update(etag=Path(path).read_text(encoding="utf-8"), version_id="live")
        return info


class VersionedFileSystem(LocalFileSystem):
    PARAM_CHECKSUM = "etag"

    def version_path(self, path, version_id):
        root = Path(path).parent.parent
        return str(root / "history" / Path(path).name / version_id)


def test_push_reuses_archived_version_without_deleting_live_file(tmp_path):
    cache = tmp_path / "cache"
    cache.mkdir()
    remote = tmp_path / "remote"
    remote.mkdir()
    remote_fs = VersionedFileSystem(fs=VersionedLocalBackend(), version_aware=True)
    live = remote / "tracked"
    live.write_text("current", encoding="utf-8")
    archived = Path(remote_fs.version_path(str(live), "archived"))
    archived.parent.mkdir(parents=True)
    archived.write_text("previous", encoding="utf-8")
    (cache / "tracked").write_text("previous", encoding="utf-8")
    (remote / "updated").write_text("old", encoding="utf-8")
    (cache / "updated").write_text("new", encoding="utf-8")

    index = DataIndex()
    index.storage_map.add_cache(FileStorage((), LocalFileSystem(), str(cache)))
    index.storage_map.add_data(FileStorage((), remote_fs, str(remote)))
    index.add(
        DataIndexEntry(
            key=("tracked",),
            meta=Meta(etag="previous", version_id="archived"),
            hash_info=HashInfo("md5", "2327346e833efcd6b2e7b3f0a4df8ebb"),
        )
    )
    index.add(
        DataIndexEntry(
            key=("updated",),
            meta=Meta(etag="new"),
            hash_info=HashInfo("md5", "22af645d1859cb5ca6da0c484f1f37ea"),
        )
    )

    assert push([index], jobs=1) == (1, 0)
    assert push([index], jobs=1) == (0, 0)
    assert (remote / "updated").read_text(encoding="utf-8") == "new"
    assert archived.read_text(encoding="utf-8") == "previous"
    assert live.read_text(encoding="utf-8") == "current"

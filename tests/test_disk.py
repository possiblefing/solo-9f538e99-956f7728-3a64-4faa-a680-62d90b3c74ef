"""End-to-end tests for POST /extract-disk (sparse virtual disk extraction)."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import subprocess
import tarfile

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.sample_image import (
    DISK_HEAD,
    DISK_LOGICAL_SIZE,
    DISK_TAIL,
    MT_CONFIG,
    MT_LAYER,
    MT_LAYER_GZ,
    MT_MANIFEST,
)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_layout(data: bytes):
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
        for m in tf.getmembers():
            if m.isreg():
                files[m.name] = tf.extractfile(m).read()
    return files


def write_layout(files) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name in sorted(files):
            ti = tarfile.TarInfo(name)
            ti.size = len(files[name])
            tf.addfile(ti, io.BytesIO(files[name]))
    return buf.getvalue()


class LayoutEditor:
    def __init__(self, data: bytes):
        self.files = read_layout(data)

    def manifest(self):
        d = json.loads(self.files["index.json"])["manifests"][0]["digest"].split(":")[1]
        return json.loads(self.files[f"blobs/sha256/{d}"])

    def _write_manifest(self, manifest):
        raw = json.dumps(manifest).encode()
        h = sha256(raw)
        self.files[f"blobs/sha256/{h}"] = raw
        idx = json.loads(self.files["index.json"])
        idx["manifests"][0] = {
            "mediaType": MT_MANIFEST,
            "digest": f"sha256:{h}",
            "size": len(raw),
        }
        self.files["index.json"] = json.dumps(idx).encode()

    def config(self):
        d = self.manifest()["config"]["digest"].split(":")[1]
        return json.loads(self.files[f"blobs/sha256/{d}"])

    def set_config(self, config):
        raw = json.dumps(config).encode()
        h = sha256(raw)
        self.files[f"blobs/sha256/{h}"] = raw
        m = self.manifest()
        m["config"] = {
            "mediaType": MT_CONFIG,
            "digest": f"sha256:{h}",
            "size": len(raw),
        }
        self._write_manifest(m)

    def set_layer_blob(self, i, media_type, raw: bytes):
        h = sha256(raw)
        self.files[f"blobs/sha256/{h}"] = raw
        m = self.manifest()
        m["layers"][i] = {
            "mediaType": media_type,
            "digest": f"sha256:{h}",
            "size": len(raw),
        }
        self._write_manifest(m)

    def to_bytes(self) -> bytes:
        return write_layout(self.files)


def _ti(name, type_, mode=0o644, size=0, linkname=""):
    ti = tarfile.TarInfo(name)
    ti.type = type_
    ti.mode = mode
    ti.mtime = 1_700_000_000
    ti.uid = ti.gid = 0
    ti.size = size
    ti.linkname = linkname
    return ti


def _add_dir(tf, name):
    tf.addfile(_ti(name, tarfile.DIRTYPE, 0o755))


def _add_file(tf, name, data: bytes, mode=0o644):
    tf.addfile(_ti(name, tarfile.REGTYPE, mode, size=len(data)), io.BytesIO(data))


def _add_hardlink(tf, name, target):
    tf.addfile(_ti(name, tarfile.LNKTYPE, linkname=target))


def _add_symlink(tf, name, target):
    tf.addfile(_ti(name, tarfile.SYMTYPE, 0o777, linkname=target))


def sparse_member(name, realsize, extents, segments, mode=0o600):
    """Build the raw blocks of a GNU tar 1.x in-data-map sparse 1.0 member."""
    pax_headers = {
        "GNU.sparse.major": "1",
        "GNU.sparse.minor": "0",
        "GNU.sparse.name": name,
        "GNU.sparse.realsize": str(realsize),
    }
    xheader = tarfile.TarInfo._create_pax_generic_header(
        pax_headers, tarfile.XHDTYPE, tarfile.ENCODING
    )
    lines = [str(len(extents))]
    for off, nb in extents:
        lines.append(str(off))
        lines.append(str(nb))
    lines.append(str(realsize))
    lines.append("0")
    map_text = ("\n".join(lines) + "\n").encode("ascii")
    map_block = map_text + b"\x00" * (512 - len(map_text))
    stored = map_block + b"".join(segments)
    ti = tarfile.TarInfo(name)
    ti.type = tarfile.REGTYPE
    ti.mode = mode
    ti.mtime = 1_700_000_000
    ti.uid = ti.gid = 0
    ti.size = len(stored)
    header = ti.tobuf(tarfile.USTAR_FORMAT, tarfile.ENCODING, "surrogateescape")
    pad = b"\x00" * ((512 - len(stored) % 512) % 512)
    return xheader + header + stored + pad


def xheader_sparse_member(name, realsize, extents, segments, mode=0o600):
    """GNU PAX sparse 1.0 with the map carried in the xheader (Go style)."""
    map_value = ",".join(f"{o},{n}" for o, n in extents)
    ti = tarfile.TarInfo(name)
    ti.type = tarfile.REGTYPE
    ti.mode = mode
    ti.mtime = 1_700_000_000
    ti.uid = ti.gid = 0
    stored = b"".join(segments)
    ti.size = len(stored)
    ti.pax_headers = {
        "GNU.sparse.major": "1",
        "GNU.sparse.minor": "0",
        "GNU.sparse.name": name,
        "GNU.sparse.size": str(realsize),
        "GNU.sparse.realsize": str(realsize),
        "GNU.sparse.map": map_value,
    }
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        tf.addfile(ti, io.BytesIO(stored))
    return buf.getvalue()


def layer_with_sparse(kind="indata", gz=False, extra_entries=()):
    """A one-layer image containing a 1 GiB sparse disk at /disks/disk.img."""
    buf = io.BytesIO()
    extents = [(0, 4096), (DISK_LOGICAL_SIZE - 4096, 4096)]
    segments = [DISK_HEAD, DISK_TAIL]
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        _add_dir(tf, "disks")
        if kind == "indata":
            tf.fileobj.write(
                sparse_member("disks/disk.img", DISK_LOGICAL_SIZE, extents, segments)
            )
        else:
            tf.fileobj.write(
                xheader_sparse_member(
                    "disks/disk.img", DISK_LOGICAL_SIZE, extents, segments
                )
            )
        for name, typ, payload in extra_entries:
            if typ == "file":
                _add_file(tf, name, payload)
            elif typ == "hardlink":
                _add_hardlink(tf, name, payload)
            elif typ == "symlink":
                _add_symlink(tf, name, payload)
    layer = buf.getvalue()
    if gz:
        blob = gzip.compress(layer, mtime=0)
        media = MT_LAYER_GZ
    else:
        blob = layer
        media = MT_LAYER

    config = {
        "architecture": "amd64",
        "os": "linux",
        "rootfs": {
            "type": "layers",
            "diff_ids": [f"sha256:{sha256(layer)}"],
        },
    }
    config_b = json.dumps(config, sort_keys=True).encode()
    manifest = {
        "schemaVersion": 2,
        "mediaType": MT_MANIFEST,
        "config": {
            "mediaType": MT_CONFIG,
            "digest": f"sha256:{sha256(config_b)}",
            "size": len(config_b),
        },
        "layers": [
            {"mediaType": media, "digest": f"sha256:{sha256(blob)}", "size": len(blob)}
        ],
    }
    manifest_b = json.dumps(manifest, sort_keys=True).encode()
    index = {
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": MT_MANIFEST,
            "digest": f"sha256:{sha256(manifest_b)}",
            "size": len(manifest_b),
        }],
    }
    files = {
        "oci-layout": b'{"imageLayoutVersion":"1.0.0"}',
        "index.json": json.dumps(index, sort_keys=True).encode(),
        f"blobs/sha256/{sha256(config_b)}": config_b,
        f"blobs/sha256/{sha256(manifest_b)}": manifest_b,
        f"blobs/sha256/{sha256(blob)}": blob,
    }
    return write_layout(files)


def extract(client, image: bytes, path: str):
    return client.post(
        "/extract-disk",
        files={"file": ("image.tar", image, "application/x-tar")},
        data={"path": path},
    )


def parse_output_tar(content: bytes):
    """Return (member_name, realsize, stored_data, map extents)."""
    with tarfile.open(fileobj=io.BytesIO(content), mode="r:") as tf:
        members = tf.getmembers()
        assert len(members) == 1
        m = members[0]
        return m


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="module")
def sample(client):
    r = client.get("/sample-image")
    assert r.status_code == 200
    return r.content


HAVE_GNU_TAR = subprocess.run(
    ["tar", "--version"], capture_output=True, text=True
).stdout.startswith("tar (GNU tar)")


# ---------------------------------------------------------------------------
# happy path
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["indata", "xheader"])
@pytest.mark.parametrize("gz", [False, True])
def test_extract_sparse_disk_roundtrip(client, kind, gz):
    image = layer_with_sparse(kind=kind, gz=gz)
    r = extract(client, image, "/disks/disk.img")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "application/x-tar"
    # the download filename is the path basename + .tar
    assert 'filename="disk.img.tar"' in r.headers["content-disposition"]
    # 1 GiB logical disk with two 4 KiB ends -> well under 1 MiB
    assert len(r.content) < 1024 * 1024
    m = parse_output_tar(r.content)
    assert m.name == "disk.img"
    assert m.size == DISK_LOGICAL_SIZE
    sparse = getattr(m, "sparse", None)
    # the two real extents are present (a trailing (size, 0) closer is
    # optional depending on the reader)
    assert (0, 4096) in sparse
    assert (DISK_LOGICAL_SIZE - 4096, 4096) in sparse
    assert all(off >= 0 and nb >= 0 for off, nb in sparse)


@pytest.mark.skipif(not HAVE_GNU_TAR, reason="GNU tar required")
def test_gnu_tar_restores_holes_and_bytes(client, tmp_path):
    image = layer_with_sparse()
    r = extract(client, image, "/disks/disk.img")
    arc = tmp_path / "d.tar"
    arc.write_bytes(r.content)
    out = tmp_path / "restored"
    out.mkdir()
    res = subprocess.run(
        ["tar", "-xf", str(arc), "-C", str(out)], capture_output=True, text=True
    )
    assert res.returncode == 0, res.stderr
    disk = out / "disk.img"
    st = disk.stat()
    assert st.st_size == DISK_LOGICAL_SIZE
    # holes must be real: only the two 4 KiB data segments allocated
    assert st.st_blocks * 512 <= 16384
    with open(disk, "rb") as f:
        assert f.read(4096) == DISK_HEAD
        f.seek(DISK_LOGICAL_SIZE - 4096)
        assert f.read(4096) == DISK_TAIL
        # the middle is logically zero
        f.seek(4096)
        assert f.read(4096) == b"\x00" * 4096


def test_hardlink_other_end_keeps_original_disk(client, sample):
    # upper layer replaces /disks/root-disk.img with a plain file; the
    # hardlinked /disks/root-disk.link must still expose the sparse disk
    bad = extract(client, sample, "/disks/root-disk.img")
    assert bad.status_code == 400  # now a plain, non-sparse file
    good = extract(client, sample, "/disks/root-disk.link")
    assert good.status_code == 200, good.text
    assert len(good.content) < 1024 * 1024
    m = parse_output_tar(good.content)
    assert m.name == "root-disk.link"
    assert m.size == DISK_LOGICAL_SIZE


def test_hardlink_direct_selection(client):
    image = layer_with_sparse(
        extra_entries=[("disks/disk.alias", "hardlink", "disks/disk.img")]
    )
    r = extract(client, image, "/disks/disk.alias")
    assert r.status_code == 200, r.text
    m = parse_output_tar(r.content)
    assert m.name == "disk.alias"
    assert m.size == DISK_LOGICAL_SIZE


def test_symlink_path_to_disk(client):
    image = layer_with_sparse(
        extra_entries=[
            ("ln", "symlink", "disks/disk.img"),
            ("abs", "symlink", "/disks/disk.img"),
        ]
    )
    for p in ("/ln", "/abs"):
        r = extract(client, image, p)
        assert r.status_code == 200, (p, r.text)
        m = parse_output_tar(r.content)
        assert m.size == DISK_LOGICAL_SIZE


def test_archive_contains_only_the_disk(client):
    image = layer_with_sparse(
        extra_entries=[("disks/other.txt", "file", b"unrelated content\n")]
    )
    r = extract(client, image, "/disks/disk.img")
    assert r.status_code == 200
    with tarfile.open(fileobj=io.BytesIO(r.content), mode="r:") as tf:
        names = [m.name for m in tf.getmembers()]
    assert names == ["disk.img"]


# ---------------------------------------------------------------------------
# path validation / target validation errors
# ---------------------------------------------------------------------------


def test_relative_path_rejected(client):
    image = layer_with_sparse()
    r = extract(client, image, "disks/disk.img")
    assert r.status_code == 400
    assert "absolute" in r.json()["detail"]


def test_dotdot_path_rejected(client):
    image = layer_with_sparse()
    r = extract(client, image, "/disks/../etc/passwd")
    assert r.status_code == 400
    assert ".." in r.json()["detail"]


def test_missing_path_rejected(client):
    image = layer_with_sparse()
    r = extract(client, image, "/no/such/disk.img")
    assert r.status_code == 400


def test_plain_file_rejected(client, sample):
    r = extract(client, sample, "/etc/motd")
    assert r.status_code == 400
    assert "sparse" in r.json()["detail"]


def test_directory_rejected(client, sample):
    r = extract(client, sample, "/disks")
    assert r.status_code == 400


def test_non_sparse_overwrite_rejected(client, sample):
    r = extract(client, sample, "/disks/replaced.img")
    assert r.status_code == 400
    assert "sparse" in r.json()["detail"]


def test_dangling_symlink_rejected(client):
    image = layer_with_sparse(
        extra_entries=[("dangling", "symlink", "/no/such/target")]
    )
    r = extract(client, image, "/dangling")
    assert r.status_code == 400
    assert "no such file" in r.json()["detail"]


# ---------------------------------------------------------------------------
# verification failures (must behave exactly like /unpack)
# ---------------------------------------------------------------------------


def test_blob_sha256_mismatch(client, sample):
    ed = LayoutEditor(sample)
    digest = ed.manifest()["layers"][0]["digest"].split(":")[1]
    blob = bytearray(ed.files[f"blobs/sha256/{digest}"])
    blob[0] ^= 0xFF
    ed.files[f"blobs/sha256/{digest}"] = bytes(blob)
    r = extract(client, ed.to_bytes(), "/disks/root-disk.link")
    assert r.status_code == 400


def test_diff_id_mismatch(client, sample):
    ed = LayoutEditor(sample)
    cfg = ed.config()
    cfg["rootfs"]["diff_ids"][0] = "sha256:" + "0" * 64
    ed.set_config(cfg)
    r = extract(client, ed.to_bytes(), "/disks/root-disk.link")
    assert r.status_code == 400
    assert "diff_id" in r.json()["detail"]


def test_not_a_tar(client):
    r = extract(client, b"this is not a tar file", "/disks/disk.img")
    assert r.status_code == 400


def test_multiple_manifests_rejected(client, sample):
    ed = LayoutEditor(sample)
    idx = json.loads(ed.files["index.json"])
    idx["manifests"].append(dict(idx["manifests"][0]))
    ed.files["index.json"] = json.dumps(idx).encode()
    r = extract(client, ed.to_bytes(), "/disks/root-disk.link")
    assert r.status_code == 400
    assert "single-manifest" in r.json()["detail"]


# ---------------------------------------------------------------------------
# corrupt sparse maps
# ---------------------------------------------------------------------------


def _image_with_raw_layer(layer: bytes, gz=False):
    """Wrap an arbitrary (possibly corrupt) layer into a valid layout."""
    if gz:
        blob = gzip.compress(layer, mtime=0)
        media = MT_LAYER_GZ
    else:
        blob = layer
        media = MT_LAYER
    config = {
        "architecture": "amd64",
        "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": [f"sha256:{sha256(layer)}"]},
    }
    config_b = json.dumps(config, sort_keys=True).encode()
    manifest = {
        "schemaVersion": 2,
        "mediaType": MT_MANIFEST,
        "config": {
            "mediaType": MT_CONFIG,
            "digest": f"sha256:{sha256(config_b)}",
            "size": len(config_b),
        },
        "layers": [
            {"mediaType": media, "digest": f"sha256:{sha256(blob)}", "size": len(blob)}
        ],
    }
    manifest_b = json.dumps(manifest, sort_keys=True).encode()
    index = {
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": MT_MANIFEST,
            "digest": f"sha256:{sha256(manifest_b)}",
            "size": len(manifest_b),
        }],
    }
    files = {
        "oci-layout": b'{"imageLayoutVersion":"1.0.0"}',
        "index.json": json.dumps(index, sort_keys=True).encode(),
        f"blobs/sha256/{sha256(config_b)}": config_b,
        f"blobs/sha256/{sha256(manifest_b)}": manifest_b,
        f"blobs/sha256/{sha256(blob)}": blob,
    }
    return write_layout(files)


def test_corrupt_map_extent_past_end(client):
    # extent reaches beyond the declared logical size
    bad = sparse_member(
        "disks/disk.img",
        1024,
        [(0, 4096)],
        [b"X" * 4096],
    )
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        _add_dir(tf, "disks")
        tf.fileobj.write(bad)
    image = _image_with_raw_layer(buf.getvalue())
    r = extract(client, image, "/disks/disk.img")
    assert r.status_code == 400
    assert "sparse" in r.json()["detail"]


def test_corrupt_map_size_mismatch(client):
    # map declares 8 KiB of extents but the member stores only 4 KiB:
    # rebuild the sparse member with a header claiming both segments while
    # only the first is present in the payload.
    extents = [(0, 4096), (DISK_LOGICAL_SIZE - 4096, 4096)]
    pax_headers = {
        "GNU.sparse.major": "1",
        "GNU.sparse.minor": "0",
        "GNU.sparse.name": "disks/disk.img",
        "GNU.sparse.realsize": str(DISK_LOGICAL_SIZE),
    }
    xheader = tarfile.TarInfo._create_pax_generic_header(
        pax_headers, tarfile.XHDTYPE, tarfile.ENCODING
    )
    lines = ["2", "0", "4096", str(DISK_LOGICAL_SIZE - 4096), "4096",
             str(DISK_LOGICAL_SIZE), "0"]
    map_text = ("\n".join(lines) + "\n").encode()
    map_block = map_text + b"\x00" * (512 - len(map_text))
    stored = map_block + DISK_HEAD  # second 4 KiB segment missing
    ti = tarfile.TarInfo("disks/disk.img")
    ti.size = len(stored)
    ti.mode = 0o600
    ti.mtime = 1_700_000_000
    ti.uid = ti.gid = 0
    header = ti.tobuf(tarfile.USTAR_FORMAT, tarfile.ENCODING, "surrogateescape")
    pad = b"\x00" * ((512 - len(stored) % 512) % 512)
    bad_member = xheader + header + stored + pad

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        _add_dir(tf, "disks")
        tf.fileobj.write(bad_member)
    image = _image_with_raw_layer(buf.getvalue())
    r = extract(client, image, "/disks/disk.img")
    assert r.status_code == 400
    assert "sparse" in r.json()["detail"] or "truncated" in r.json()["detail"]


def test_corrupt_xheader_map_garbage(client):
    ti = tarfile.TarInfo("disks/disk.img")
    ti.size = 8
    ti.pax_headers = {
        "GNU.sparse.major": "1",
        "GNU.sparse.minor": "0",
        "GNU.sparse.name": "disks/disk.img",
        "GNU.sparse.realsize": str(DISK_LOGICAL_SIZE),
        "GNU.sparse.map": "not,numbers,here",
    }
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        _add_dir(tf, "disks")
        tf.addfile(ti, io.BytesIO(b"12345678"))
    image = _image_with_raw_layer(buf.getvalue())
    r = extract(client, image, "/disks/disk.img")
    assert r.status_code == 400
    assert "sparse" in r.json()["detail"]


def test_multichunk_sparse_rejected(client):
    # GNU 0.0 style offset/numbytes markers must be refused
    ti = tarfile.TarInfo("disks/disk.img")
    ti.size = 8
    ti.pax_headers = {
        "GNU.sparse.major": "1",
        "GNU.sparse.minor": "0",
        "GNU.sparse.name": "disks/disk.img",
        "GNU.sparse.realsize": str(DISK_LOGICAL_SIZE),
        "GNU.sparse.offset": "0",
        "GNU.sparse.numbytes": "8",
    }
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        _add_dir(tf, "disks")
        tf.addfile(ti, io.BytesIO(b"12345678"))
    image = _image_with_raw_layer(buf.getvalue())
    r = extract(client, image, "/disks/disk.img")
    assert r.status_code == 400
    assert "multi-chunk" in r.json()["detail"]


# ---------------------------------------------------------------------------
# overlay semantics
# ---------------------------------------------------------------------------


def test_whiteout_hides_lower_disk(client):
    # layer 1 has the disk, layer 2 whites it out -> not found
    l1 = io.BytesIO()
    with tarfile.open(fileobj=l1, mode="w", format=tarfile.PAX_FORMAT) as tf:
        _add_dir(tf, "disks")
        tf.fileobj.write(
            sparse_member(
                "disks/disk.img",
                DISK_LOGICAL_SIZE,
                [(0, 4096), (DISK_LOGICAL_SIZE - 4096, 4096)],
                [DISK_HEAD, DISK_TAIL],
            )
        )
    l1 = l1.getvalue()
    l2 = io.BytesIO()
    with tarfile.open(fileobj=l2, mode="w", format=tarfile.PAX_FORMAT) as tf:
        _add_file(tf, "disks/.wh.disk.img", b"", 0o000)
    l2 = l2.getvalue()

    config = {
        "architecture": "amd64",
        "os": "linux",
        "rootfs": {
            "type": "layers",
            "diff_ids": [f"sha256:{sha256(l1)}", f"sha256:{sha256(l2)}"],
        },
    }
    config_b = json.dumps(config, sort_keys=True).encode()
    manifest = {
        "schemaVersion": 2,
        "mediaType": MT_MANIFEST,
        "config": {
            "mediaType": MT_CONFIG,
            "digest": f"sha256:{sha256(config_b)}",
            "size": len(config_b),
        },
        "layers": [
            {"mediaType": MT_LAYER, "digest": f"sha256:{sha256(l1)}", "size": len(l1)},
            {"mediaType": MT_LAYER, "digest": f"sha256:{sha256(l2)}", "size": len(l2)},
        ],
    }
    manifest_b = json.dumps(manifest, sort_keys=True).encode()
    index = {
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": MT_MANIFEST,
            "digest": f"sha256:{sha256(manifest_b)}",
            "size": len(manifest_b),
        }],
    }
    files = {
        "oci-layout": b'{"imageLayoutVersion":"1.0.0"}',
        "index.json": json.dumps(index, sort_keys=True).encode(),
        f"blobs/sha256/{sha256(config_b)}": config_b,
        f"blobs/sha256/{sha256(manifest_b)}": manifest_b,
        f"blobs/sha256/{sha256(l1)}": l1,
        f"blobs/sha256/{sha256(l2)}": l2,
    }
    image = write_layout(files)
    r = extract(client, image, "/disks/disk.img")
    assert r.status_code == 400


def test_gzip_layer_sparse_disk(client):
    # explicit gzip coverage (parametrized case inlined for clarity)
    image = layer_with_sparse(gz=True)
    r = extract(client, image, "/disks/disk.img")
    assert r.status_code == 200, r.text
    assert len(r.content) < 1024 * 1024
    m = parse_output_tar(r.content)
    assert m.size == DISK_LOGICAL_SIZE


# ---------------------------------------------------------------------------
# no side effects on /unpack
# ---------------------------------------------------------------------------


def test_unpack_still_works(client, sample):
    r = client.post(
        "/unpack", files={"file": ("image.tar", sample, "application/x-tar")}
    )
    assert r.status_code == 200, r.text
    with tarfile.open(fileobj=io.BytesIO(r.content), mode="r:") as tf:
        names = tf.getnames()
    assert "etc/motd" in names
    assert "disks/root-disk.link" in names

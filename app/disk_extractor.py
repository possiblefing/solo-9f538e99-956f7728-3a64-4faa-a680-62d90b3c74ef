"""Extract a single sparse virtual disk out of an OCI image.

The caller uploads a single-manifest OCI Image Layout tar and names the
absolute in-image path of the disk.  The image's digest / diff_id
verification and its layer-overlay semantics are exactly the same as for
``POST /unpack``, but instead of materialising the whole root filesystem
this module:

* keeps every layer's *metadata* (names, types, links, whiteouts) in an
  in-memory overlay tree -- no other file's content is ever stored;
* remembers, for every regular-file inode, where its bytes live inside the
  verified layer blob (the layer source plus a tar data offset);
* only the inode the requested path finally points at is ever read, and
  only the data segments of its GNU PAX sparse 1.0 representation are
  copied -- holes are synthesised in the output tar and are never written
  as zero bytes;
* hardlinks are inode identities, so replacing one end in an upper layer
  leaves the other end pointing at the original disk.

Only the GNU PAX sparse 1.0 dialect is accepted, in either of its two
writings:

* sparse map in the PAX extended header (``GNU.sparse.map``);
* sparse map in the first data block(s) (GNU tar 1.x style).

Multi-chunk (``GNU.sparse.offset`` / ``GNU.sparse.numbytes``) maps and the
older GNU 0.0/0.1 header layouts are rejected.  Any invalid path, missing
or non-sparse target, corrupt sparse map or failed verification/overlay
operation raises :class:`~app.unpacker.UnpackError` and the whole request
fails.
"""

from __future__ import annotations

import gzip
import os
import tarfile

from .unpacker import (
    CHUNK,
    GZIP_MEDIA_TYPES,
    MAX_SYMLINK_DEPTH,
    TAR_MEDIA_TYPES,
    UnpackError,
    _normalize_archive_name,
    _parse_digest,
    _read_json,
    _verify_blob,
)

BLOCK = 512

# entry node types
T_DIR = "dir"
T_REG = "reg"
T_SYM = "sym"
T_FIFO = "fifo"
T_DEV = "dev"


# ---------------------------------------------------------------------------
# layer descriptor (re-uses the verification of unpacker.load_and_verify)
# ---------------------------------------------------------------------------


class LayerRef:
    """One verified layer: where its blob is and how to open its tar."""

    __slots__ = ("index", "blob_path", "media_type", "diff_id")

    def __init__(self, index, blob_path, media_type, diff_id):
        self.index = index
        self.blob_path = blob_path
        self.media_type = media_type
        self.diff_id = diff_id

    def open_raw(self):
        """Return a binary stream of the *uncompressed* layer tar bytes."""
        if self.media_type in TAR_MEDIA_TYPES:
            return open(self.blob_path, "rb")
        if self.media_type in GZIP_MEDIA_TYPES:
            return gzip.open(self.blob_path, "rb")
        raise UnpackError(
            f"layer {self.index}: unsupported mediaType {self.media_type!r}"
        )


def verify_layers(layout_dir):
    """Verify the whole layout exactly like the unpacker does.

    Returns a list of :class:`LayerRef`; gzip blobs are hashed by streaming
    and are never decompressed to disk.
    """
    from .unpacker import _layer_digest

    _read_json(os.path.join(layout_dir, "oci-layout"), "oci-layout")
    index = _read_json(os.path.join(layout_dir, "index.json"), "index.json")
    manifests = index.get("manifests") if isinstance(index, dict) else None
    if not isinstance(manifests, list) or not manifests:
        raise UnpackError("index.json: no manifests")
    if len(manifests) != 1:
        raise UnpackError(
            f"only single-manifest layouts are supported (got {len(manifests)})"
        )

    mdesc = manifests[0]
    mhex = _parse_digest(mdesc.get("digest") if isinstance(mdesc, dict) else None)
    mpath = os.path.join(layout_dir, "blobs", "sha256", mhex)
    _verify_blob(mpath, mdesc, "manifest")
    manifest = _read_json(mpath, "manifest")
    if not isinstance(manifest, dict):
        raise UnpackError("manifest is not a JSON object")

    cdesc = manifest.get("config")
    chex = _parse_digest(cdesc.get("digest") if isinstance(cdesc, dict) else None)
    cpath = os.path.join(layout_dir, "blobs", "sha256", chex)
    _verify_blob(cpath, cdesc, "config")
    config = _read_json(cpath, "config")

    rootfs_cfg = config.get("rootfs") if isinstance(config, dict) else None
    diff_ids = rootfs_cfg.get("diff_ids") if isinstance(rootfs_cfg, dict) else None
    if not isinstance(diff_ids, list):
        raise UnpackError("config: missing rootfs.diff_ids")
    diff_ids = [_parse_digest(d) for d in diff_ids]

    layers = manifest.get("layers")
    if not isinstance(layers, list):
        raise UnpackError("manifest: missing layers")
    if len(layers) != len(diff_ids):
        raise UnpackError(
            f"manifest has {len(layers)} layers but config has "
            f"{len(diff_ids)} diff_ids"
        )

    refs = []
    for i, ldesc in enumerate(layers):
        if not isinstance(ldesc, dict):
            raise UnpackError(f"layer {i}: invalid descriptor")
        lhex = _parse_digest(ldesc.get("digest"))
        lpath = os.path.join(layout_dir, "blobs", "sha256", lhex)
        media_type = ldesc.get("mediaType")
        _verify_blob(lpath, ldesc, f"layer {i}")
        actual = _layer_digest(lpath, media_type, i)
        if actual != diff_ids[i]:
            raise UnpackError(
                f"layer {i}: diff_id mismatch "
                f"(config says sha256:{diff_ids[i]}, got sha256:{actual})"
            )
        refs.append(LayerRef(i, lpath, media_type, diff_ids[i]))
    return refs


# ---------------------------------------------------------------------------
# block-level tar scanning
#
# tarfile's own reader crashes on newline-delimited GNU.sparse.map values
# (it hard-codes comma splitting), so sparse members are parsed from raw
# 512-byte blocks.  Non-sparse metadata is still taken from tarfile.
# ---------------------------------------------------------------------------


def _parse_octal(field):
    field = field.rstrip(b"\x00 ")
    if not field:
        return 0
    try:
        return int(field, 8)
    except ValueError:
        # GNU base-256 encoding starts with 0x80; not expected for our sizes.
        raise UnpackError("unsupported numeric field in tar header")


def _parse_pax_records(buf):
    """Parse a PAX extended-header payload into an ordered record list."""
    records = []
    pos = 0
    n = len(buf)
    while pos < n and buf[pos] != 0x00:
        try:
            sp = buf.index(b" ", pos)
            length = int(buf[pos:sp])
            end = pos + length - 1
            if length < 5 or end >= n or buf[end] != 0x0A:
                raise ValueError
            keyword, sep, value = buf[sp + 1:end].partition(b"=")
            if not sep:
                raise ValueError
            records.append((keyword.decode("utf-8"), value.decode("utf-8")))
        except (ValueError, UnicodeDecodeError):
            raise UnpackError("corrupt PAX extended header")
        pos += length
    return records


class RawMember:
    """Everything we need to know about one tar member, without its bytes."""

    __slots__ = (
        "name",
        "typeflag",
        "linkname",
        "size",
        "mode",
        "mtime",
        "pax",
        "data_offset",
        "data_end",
        "sparse",
        "realsize",
        "map_blocks",
    )

    def __init__(self, name, typeflag, linkname, size, mode, mtime):
        self.name = name
        self.typeflag = typeflag
        self.linkname = linkname
        self.size = size
        self.mode = mode
        self.mtime = mtime
        self.pax = {}
        # byte offset (relative to the uncompressed tar stream) of the
        # member's data payload
        self.data_offset = -1
        # byte offset just past the member's padded data payload
        self.data_end = -1
        # list of (offset, numbytes) extents when GNU PAX sparse 1.0
        self.sparse = None
        # logical file size for sparse members
        self.realsize = None
        # number of leading 512-byte blocks occupied by an in-data sparse map
        self.map_blocks = 0


def iter_raw_members(stream):
    """Yield :class:`RawMember` objects from an uncompressed tar stream.

    Only header blocks (and, for GNU-tar-style sparse files, the in-data
    map block) are inspected; file payload bytes are skipped over, so no
    other file's content is buffered here.  Works on non-seekable streams
    (gzip): every offset needed later is captured while scanning.

    Returns ``(generator, info)`` where ``info['length']`` is filled with
    the total number of uncompressed tar bytes consumed, used to detect
    members whose declared data would run past a truncated stream.
    """
    read = stream.read
    pos = 0
    pending_pax = None
    info = {"length": None}

    def gen():
        nonlocal pos, pending_pax
        while True:
            header = read(BLOCK)
            if not header:
                info["length"] = pos
                return
            if len(header) < BLOCK:
                raise UnpackError("corrupt layer tar: truncated header")
            if header == b"\x00" * BLOCK or not header.rstrip(b"\x00"):
                info["length"] = pos
                return
            try:
                typeflag = header[156:157]
                size = _parse_octal(header[124:136])
                mode = _parse_octal(header[100:108])
                mtime = _parse_octal(header[136:148])
                name = header[0:100].rstrip(b"\x00").decode(
                    "utf-8", "surrogateescape"
                )
                linkname = header[157:257].rstrip(b"\x00").decode(
                    "utf-8", "surrogateescape"
                )
                prefix = header[345:500].rstrip(b"\x00").decode(
                    "utf-8", "surrogateescape"
                )
            except UnpackError:
                raise
            if prefix:
                name = prefix + "/" + name

            data_blocks = (size + BLOCK - 1) // BLOCK
            payload_start = pos + BLOCK
            payload_end = payload_start + data_blocks * BLOCK

            if typeflag in (b"x", b"g"):
                payload = read(size)
                if len(payload) < size:
                    raise UnpackError("corrupt layer tar: truncated PAX header")
                pad = data_blocks * BLOCK - size
                if pad:
                    read(pad)
                pos = payload_end
                if typeflag == b"x":
                    pending_pax = dict(_parse_pax_records(payload))
                continue

            member = RawMember(name, typeflag, linkname, size, mode, mtime)
            member.data_offset = payload_start
            member.data_end = payload_end
            if pending_pax is not None:
                member.pax = pending_pax
                pending_pax = None

            if typeflag == b"0" or typeflag == b"\x00":
                _maybe_mark_sparse(member, read)

            # skip the payload (the in-data sparse map, if any, was already
            # consumed by _maybe_mark_sparse)
            consumed = member.map_blocks * BLOCK if member.map_blocks else 0
            remaining = data_blocks * BLOCK - consumed
            if remaining:
                skipped = read(remaining)
                if len(skipped) < remaining:
                    raise UnpackError(
                        f"corrupt layer tar: truncated data for {member.name!r}"
                    )
            pos = payload_end
            yield member

    return gen(), info


def _parse_int(value, what):
    try:
        return int(value)
    except (TypeError, ValueError):
        raise UnpackError(f"corrupt sparse map: {what} is not an integer")


def _validate_extents(extents, realsize, stored_size, map_overhead):
    if not extents:
        raise UnpackError("corrupt sparse map: no data extents")
    prev_end = 0
    total = 0
    for off, nb in extents:
        if off < 0 or nb <= 0:
            raise UnpackError("corrupt sparse map: invalid extent")
        if off < prev_end:
            raise UnpackError("corrupt sparse map: extents overlap or are unsorted")
        prev_end = off + nb
        total += nb
    if prev_end > realsize:
        raise UnpackError("corrupt sparse map: extent past end of file")
    if total + map_overhead != stored_size:
        raise UnpackError(
            "corrupt sparse map: extent bytes do not match stored tar size"
        )


def _maybe_mark_sparse(member, read):
    """Detect/validate GNU PAX sparse 1.0 on a regular-file member.

    For GNU-tar-style in-data maps the first payload block is read and
    parsed right here (the stream is positioned at it), so the information
    survives the forward-only scan of gzip layers.
    """
    pax = member.pax
    if pax.get("GNU.sparse.major") != "1" or pax.get("GNU.sparse.minor") != "0":
        return
    if "GNU.sparse.offset" in pax or "GNU.sparse.numbytes" in pax:
        # multi-chunk sparse 1.0 layout -- not supported, reject explicitly
        raise UnpackError(
            "multi-chunk GNU sparse maps (GNU.sparse.offset/numbytes) "
            "are not supported"
        )

    realsize = pax.get("GNU.sparse.realsize") or pax.get("GNU.sparse.size")
    realsize = _parse_int(realsize, "GNU.sparse.realsize")
    if realsize <= 0:
        raise UnpackError("corrupt sparse map: bad real size")
    member.realsize = realsize

    if "GNU.sparse.map" in pax:
        # map carried in the extended header (comma or whitespace separated)
        raw = pax["GNU.sparse.map"]
        nums = [_parse_int(tok, "GNU.sparse.map")
                for tok in raw.replace(",", " ").split()]
        if len(nums) % 2 or not nums:
            raise UnpackError("corrupt sparse map: odd number of map numbers")
        extents = list(zip(nums[0::2], nums[1::2]))
        # header size already equals the stored data length
        _validate_extents(extents, realsize, member.size, 0)
        member.sparse = extents
        return

    # GNU tar style: the first data block is the textual sparse map.
    first = read(BLOCK)
    if len(first) < BLOCK:
        raise UnpackError("corrupt sparse map: truncated map block")
    member.map_blocks = 1
    try:
        nl = first.index(b"\n")
        count = int(first[:nl])
    except (ValueError, IndexError):
        raise UnpackError("corrupt sparse map: bad extent count")
    if count <= 0:
        raise UnpackError("corrupt sparse map: no extents")
    nums = []
    rest = first[nl + 1:]
    while rest and len(nums) < 2 * count:
        line, sep, rest = rest.partition(b"\n")
        if not sep:
            break
        line = line.strip()
        if line:
            nums.append(_parse_int(line.decode("ascii"), "sparse map"))
    if len(nums) != 2 * count:
        raise UnpackError("multi-block GNU sparse maps are not supported")
    # closing "realsize 0" record
    closing = []
    while rest and len(closing) < 2:
        line, sep, rest = rest.partition(b"\n")
        if not sep:
            break
        line = line.strip()
        if line:
            closing.append(_parse_int(line.decode("ascii"), "sparse map"))
    if closing and closing[0] != realsize:
        raise UnpackError("corrupt sparse map: closing size mismatch")
    extents = list(zip(nums[0::2], nums[1::2]))
    _validate_extents(extents, realsize, member.size, BLOCK)
    member.sparse = extents


# ---------------------------------------------------------------------------
# in-memory overlay
# ---------------------------------------------------------------------------


class Inode:
    """A regular-file inode: metadata plus the location of its bytes."""

    __slots__ = (
        "inode_id",
        "mode",
        "mtime",
        "layer",
        "data_offset",
        "stored_size",
        "sparse",
        "realsize",
        "typeflag",
        "stream_pos",
        "map_blocks",
    )

    def __init__(self, inode_id, mode, mtime, layer, data_offset,
                 stored_size, sparse, realsize, typeflag, stream_pos=None,
                 map_blocks=0):
        self.inode_id = inode_id
        self.mode = mode
        self.mtime = mtime
        self.layer = layer
        # byte offset inside the *uncompressed* tar stream
        self.data_offset = data_offset
        self.stored_size = stored_size
        # None: plain file; list of (offset, numbytes): parsed sparse extents
        self.sparse = sparse
        self.realsize = realsize
        self.typeflag = typeflag
        # for non-seekable (gzip) layers: absolute position of the data
        # payload within the uncompressed stream, captured at scan time
        self.stream_pos = stream_pos
        # number of leading 512-byte blocks occupied by an in-data sparse map
        self.map_blocks = map_blocks


class Node:
    """A directory entry in the overlay tree."""

    __slots__ = ("kind", "inode", "target", "mode", "mtime", "children")

    def __init__(self, kind, mode=0o755, mtime=0, inode=None, target=None):
        self.kind = kind
        self.inode = inode
        self.target = target
        self.mode = mode
        self.mtime = mtime
        self.children = {} if kind == T_DIR else None


class Overlay:
    """The merged metadata state of all layers applied so far.

    The tree stores only metadata (:class:`Node`); regular-file bytes live
    in the verified layer blobs and are referenced through :class:`Inode`.
    Path resolution follows the same component-at-a-time symlink rules as
    the on-disk unpacker.
    """

    def __init__(self):
        self.root = Node(T_DIR)
        self._next_inode = 0

    def _alloc_inode_id(self):
        self._next_inode += 1
        return self._next_inode

    # -- resolution --------------------------------------------------------

    def _resolve(self, parts):
        """Resolve *parts* against the tree, following every symlink.

        Symlinks are followed even when they appear at the final component
        (POSIX ``open`` semantics); a dangling final link raises.  The
        returned node is therefore never a symlink.
        """
        node = self.root
        depth = 0
        todo = list(parts)
        while todo:
            comp = todo.pop(0)
            nxt = node.children.get(comp) if node.kind == T_DIR else None
            if nxt is None:
                raise UnpackError(
                    f"no such file or directory: {'/'.join(parts)!r}"
                )
            if nxt.kind == T_SYM:
                depth += 1
                if depth > MAX_SYMLINK_DEPTH:
                    raise UnpackError(
                        "too many symlinks while resolving overlay path"
                    )
                target = nxt.target
                tparts = [p for p in target.split("/") if p not in ("", ".")]
                if target.startswith("/"):
                    node = self.root
                # relative targets are expanded in place against the
                # directory that contains the link
                todo = tparts + todo
                continue
            node = nxt
        return node

    def _parent_of(self, parts):
        """Return the directory Node that contains the last component."""
        node = self._resolve(parts[:-1])
        if node.kind != T_DIR:
            raise UnpackError(
                f"not a directory in path: {'/'.join(parts)!r}"
            )
        return node

    # -- mutations ---------------------------------------------------------

    def whiteout(self, parts):
        parent = self._parent_of(parts)
        parent.children.pop(parts[-1], None)

    def opaque(self, parts):
        if not parts:
            self.root.children.clear()
            return
        node = self._resolve(parts)
        if node.kind == T_DIR:
            node.children.clear()

    def mkdir(self, parts, mode, mtime):
        node = self.root
        for comp in parts:
            nxt = node.children.get(comp)
            if nxt is None or nxt.kind != T_DIR:
                nxt = Node(T_DIR, mode, mtime)
                node.children[comp] = nxt
            node = nxt
        node.mode = mode
        node.mtime = mtime

    def add_regular(self, parts, mode, mtime, layer, member, seekable):
        parent = self._parent_of(parts)
        stream_pos = None if seekable else member.data_offset
        inode = Inode(
            self._alloc_inode_id(),
            mode,
            mtime,
            layer,
            member.data_offset,
            member.size,
            member.sparse,
            member.realsize,
            member.typeflag,
            stream_pos=stream_pos,
            map_blocks=member.map_blocks,
        )
        parent.children[parts[-1]] = Node(T_REG, mode, mtime, inode=inode)

    def add_hardlink(self, link_parts, parts):
        """Create *parts* as a hardlink to existing *link_parts*."""
        target_node = self._resolve(link_parts)
        if target_node.kind != T_REG or target_node.inode is None:
            raise UnpackError(
                f"hardlink target is not a regular file: {'/'.join(link_parts)!r}"
            )
        parent = self._parent_of(parts)
        parent.children[parts[-1]] = Node(
            T_REG, target_node.mode, target_node.mtime,
            inode=target_node.inode,
        )

    def add_symlink(self, parts, target, mode, mtime):
        if not target or "\x00" in target:
            raise UnpackError(f"invalid symlink target: {target!r}")
        parent = self._parent_of(parts)
        parent.children[parts[-1]] = Node(T_SYM, mode, mtime, target=target)

    def add_special(self, parts, kind, mode, mtime):
        parent = self._parent_of(parts)
        parent.children[parts[-1]] = Node(kind, mode, mtime)

    # -- public lookup -----------------------------------------------------

    def resolve(self, parts):
        return self._resolve(parts)


# ---------------------------------------------------------------------------
# layer application (metadata only)
# ---------------------------------------------------------------------------


def apply_layer_metadata(overlay, layer_ref):
    """Scan one layer and fold its metadata into *overlay*.

    Whiteouts/opaque markers are collected first and applied to the lower
    state before this layer's entries, exactly matching the unpacker's
    two-phase semantics.
    """
    seekable = layer_ref.media_type in TAR_MEDIA_TYPES
    members = []
    try:
        with layer_ref.open_raw() as stream:
            scanner, info = iter_raw_members(stream)
            for member in scanner:
                members.append(member)
            stream_length = info["length"]
    except UnpackError:
        raise
    except (OSError, EOFError, tarfile.TarError) as e:
        raise UnpackError(f"layer {layer_ref.index}: corrupt tar: {e}")

    if stream_length is None:
        raise UnpackError(f"layer {layer_ref.index}: corrupt tar (no end marker)")
    for member in members:
        if member.data_end > stream_length:
            raise UnpackError(
                f"layer {layer_ref.index}: member {member.name!r} runs past "
                "the end of the tar (truncated data)"
            )

    deletions = []
    opaque_dirs = []
    entries = []
    for member in members:
        parts = _normalize_archive_name(member.name, "layer entry")
        if not parts:
            continue
        base = parts[-1]
        if base == ".wh..wh..opq":
            opaque_dirs.append(parts[:-1])
        elif base.startswith(".wh."):
            target_name = base[len(".wh."):]
            if not target_name:
                raise UnpackError(f"invalid whiteout entry: {member.name!r}")
            deletions.append(parts[:-1] + [target_name])
        else:
            entries.append((member, parts))

    for target in deletions:
        overlay.whiteout(target)
    for d in opaque_dirs:
        overlay.opaque(d)

    for member, parts in entries:
        tf_ = member.typeflag
        if tf_ == b"5":  # directory
            overlay.mkdir(parts, member.mode & 0o7777, member.mtime)
        elif tf_ in (b"0", b"\x00"):  # regular file
            overlay.add_regular(
                parts, member.mode & 0o7777, member.mtime,
                layer_ref, member, seekable,
            )
        elif tf_ == b"1":  # hardlink
            tparts = _normalize_archive_name(
                member.linkname, f"hardlink target of {member.name!r}"
            )
            if not tparts:
                raise UnpackError(f"hardlink {member.name!r}: empty target")
            overlay.add_hardlink(tparts, parts)
        elif tf_ == b"2":  # symlink
            if not member.linkname or "\x00" in member.linkname:
                raise UnpackError(f"invalid symlink target: {member.linkname!r}")
            overlay.add_symlink(parts, member.linkname, member.mode & 0o7777,
                                member.mtime)
        elif tf_ == b"6":  # fifo
            overlay.add_special(parts, T_FIFO, member.mode & 0o7777, member.mtime)
        elif tf_ in (b"3", b"4"):  # char/block device
            overlay.add_special(parts, T_DEV, member.mode & 0o7777, member.mtime)
        else:
            raise UnpackError(
                f"layer {layer_ref.index}: unsupported entry type "
                f"{tf_!r} for {member.name!r}"
            )


# ---------------------------------------------------------------------------
# reading the chosen inode and producing the output tar
# ---------------------------------------------------------------------------


def _resolve_disk_inode(overlay, image_path):
    """Validate the user-supplied absolute path and return (Inode, basename)."""
    if not isinstance(image_path, str) or not image_path:
        raise UnpackError("path must be a non-empty absolute path")
    if "\x00" in image_path:
        raise UnpackError("path contains a NUL byte")
    if not image_path.startswith("/"):
        raise UnpackError(
            f"path must be absolute (start with '/'): {image_path!r}"
        )
    parts = [p for p in image_path.split("/") if p not in ("", ".")]
    if not parts:
        raise UnpackError("path does not name a file")
    if any(p == ".." for p in parts):
        raise UnpackError(f"'..' is not allowed in path: {image_path!r}")

    node = overlay.resolve(parts)
    if node.kind != T_REG:
        raise UnpackError(f"path is not a regular file: {image_path!r}")
    inode = node.inode
    if inode.sparse is None:
        raise UnpackError(
            f"path does not point at a GNU PAX sparse 1.0 file: {image_path!r}"
        )
    return inode, parts[-1]


def _pax_header_block(pax_headers):
    """Build a PAX extended-header block sequence (xheader + records)."""
    return tarfile.TarInfo._create_pax_generic_header(
        pax_headers, tarfile.XHDTYPE, tarfile.ENCODING
    )


def _read_exact(stream, n):
    chunks = []
    remaining = n
    while remaining:
        blk = stream.read(min(CHUNK, remaining))
        if not blk:
            raise UnpackError("layer stream ended inside sparse extent")
        chunks.append(blk)
        remaining -= len(blk)
    return b"".join(chunks)


def _stream_extents_seekable(src, inode, extents, out):
    """Copy extent payloads from a seekable (plain tar) layer stream.

    Sparse payloads store the allocated segments back to back; the in-data
    map (if any) occupies the first map_blocks blocks of the member payload.
    """
    base = inode.data_offset + inode.map_blocks * BLOCK
    src.seek(base)
    for _off, nb in extents:
        out.write(_read_exact(src, nb))


def _stream_extents_forward(src, inode, extents, out):
    """Copy extent payloads from a forward-only (gzip) layer stream.

    The stream is reopened and advanced to the member's stored-data
    position.  Because sparse payloads store *only* the allocated segments
    (back to back, no hole bytes), the extents are simply read in order;
    their logical offsets matter only for the output sparse map.
    """
    # stream_pos points at the member payload; the in-data map occupies the
    # first map_blocks blocks of that payload.
    target_pos = inode.stream_pos + inode.map_blocks * BLOCK
    _drain(src, target_pos)
    for _off, nb in extents:
        out.write(_read_exact(src, nb))


def _drain(stream, n):
    remaining = n
    while remaining:
        blk = stream.read(min(CHUNK, remaining))
        if not blk:
            raise UnpackError("layer stream ended while skipping hole")
        remaining -= len(blk)


def write_disk_tar(inode, arcname, out_path):
    """Stream the chosen disk into a GNU PAX sparse 1.0 output tar.

    *arcname* is the member name stored inside the archive (the basename of
    the caller-supplied image path).  Only the stored data segments are read
    and copied; holes are represented by the sparse map and never
    materialised as zero bytes.
    """
    layer = inode.layer
    extents = inode.sparse
    realsize = inode.realsize
    seekable = layer.media_type in TAR_MEDIA_TYPES

    pax_headers = {
        "GNU.sparse.major": "1",
        "GNU.sparse.minor": "0",
        "GNU.sparse.name": arcname,
        "GNU.sparse.realsize": str(realsize),
    }
    xheader = _pax_header_block(pax_headers)

    # in-data map block, exactly the GNU tar 1.x layout
    map_lines = [str(len(extents))]
    for off, nb in extents:
        map_lines.append(str(off))
        map_lines.append(str(nb))
    map_lines.append(str(realsize))
    map_lines.append("0")
    map_text = ("\n".join(map_lines) + "\n").encode("ascii")
    if len(map_text) > BLOCK:
        raise UnpackError("sparse map too large for one block")
    map_block = map_text + b"\x00" * (BLOCK - len(map_text))

    stored_data_size = sum(nb for _, nb in extents)
    member = tarfile.TarInfo(arcname)
    member.size = BLOCK + stored_data_size
    member.mode = inode.mode & 0o7777
    member.mtime = inode.mtime
    member.uid = 0
    member.gid = 0
    header = member.tobuf(
        tarfile.USTAR_FORMAT, tarfile.ENCODING, "surrogateescape"
    )

    tmp = out_path + ".tmp"
    try:
        with layer.open_raw() as src, open(tmp, "wb") as out:
            out.write(xheader)
            out.write(header)
            out.write(map_block)
            if seekable:
                _stream_extents_seekable(src, inode, extents, out)
            else:
                _stream_extents_forward(src, inode, extents, out)
            pad = (BLOCK - (stored_data_size % BLOCK)) % BLOCK
            if pad:
                out.write(b"\x00" * pad)
            out.write(b"\x00" * (BLOCK * 2))
        os.replace(tmp, out_path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


# ---------------------------------------------------------------------------
# top level
# ---------------------------------------------------------------------------


def extract_disk(layout_dir, image_path, out_path):
    """Verify the layout, build the metadata overlay and write the disk tar.

    Raises :class:`UnpackError` on any problem.
    """
    refs = verify_layers(layout_dir)
    overlay = Overlay()
    for ref in refs:
        apply_layer_metadata(overlay, ref)
    inode, arcname = _resolve_disk_inode(overlay, image_path)
    write_disk_tar(inode, arcname, out_path)
    return out_path

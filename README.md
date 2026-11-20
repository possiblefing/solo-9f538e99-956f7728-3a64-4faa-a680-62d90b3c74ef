# OCI Image Unpacker

离线排查容器文件缺失时，从交付镜像还原最终根文件系统、或抽取镜像内稀疏虚拟磁盘的服务。
上传仅含单个 manifest 的 OCI Image Layout tar：

- `POST /unpack`：当次请求返回还原后的 `rootfs.tar`；
- `POST /extract-disk`：填写镜像内绝对路径，当次请求仅返回该路径所指的那块
  GNU PAX sparse 1.0 虚拟磁盘的 tar。

## 快速开始（docker compose）

```bash
docker compose up --build
```

服务监听 <http://localhost:8000>，打开 <http://localhost:8000/docs>：

1. 先调 `GET /sample-image` 下载样例镜像 `sample-image.tar`（Swagger 里点 "Download file"）；
2. 再在 `POST /unpack` 里上传该 tar，响应即为 `rootfs.tar`；
3. 或在 `POST /extract-disk` 里上传该 tar、`path` 填 `/disks/root-disk.link`，
   响应即为只含这块 1 GiB 稀疏盘的 tar（下载体积约 11 KiB）。

命令行等价操作：

```bash
curl -OJ http://localhost:8000/sample-image          # 下载样例镜像
curl -F "file=@sample-image.tar" -OJ \
     http://localhost:8000/unpack                    # 得到 rootfs.tar
tar -tf rootfs.tar                                   # 查看还原结果

curl -F "file=@sample-image.tar" \
     -F "path=/disks/root-disk.link" -OJ \
     http://localhost:8000/extract-disk              # 得到 root-disk.link.tar
mkdir restored && tar -xf root-disk.link.tar -C restored
stat restored/root-disk.link                         # 逻辑 1 GiB，实际仅占 8 KiB
```

本地开发（不用 Docker）：

```bash
pip install -r requirements-dev.txt
uvicorn app.main:app --reload
pytest                 # 运行测试
```

## API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `POST` | `/unpack` | 上传 OCI Image Layout tar（单 manifest），返回 `rootfs.tar`；任何校验/解包失败返回 400，不返回残缺文件系统 |
| `POST` | `/extract-disk` | 表单字段 `file`（OCI Image Layout tar）+ `path`（镜像内绝对路径），仅返回该路径指向的 GNU PAX sparse 1.0 磁盘的 tar；路径无效、目标不是合格稀疏盘、稀疏映射损坏或校验/叠层失败均返回 400 |
| `GET` | `/sample-image` | 下载样例镜像（含删除、opaque、硬链接覆盖、稀疏磁盘及其硬链接） |
| `GET` | `/healthz` | 健康检查 |

## 校验与还原语义

- **完整性校验**：index.json 引用的 manifest blob、manifest 引用的 config 与
  各 layer blob 都会核对**存在性、字节大小、SHA-256**；每个 layer 解压后
  （gzip 层先解压）再与 config 中 `rootfs.diff_ids` 逐一核对。层数与
  diff_ids 数量不一致、摘要不符、缺块、损坏，整次请求报错。
- **层格式**：支持未压缩层（`...layer.v1.tar`）与 gzip 层
  （`...layer.v1.tar+gzip`，含 docker 对应 mediaType）。
- **按清单层序还原**：普通文件、目录、符号链接、硬链接与权限位（含
  setuid/sgid/sticky）；目录权限与 mtime 在全部层应用完后统一设置，避免
  只读目录阻断同层/上层写入。
- **whiteout / opaque**：每层先扫描全部条目，把 `.wh.<name>` 与
  `.wh..wh..opq` 的删除动作**只作用于下层文件系统**，然后再写入本层新
  内容。因此删除标记在层内的位置（文件前/后）不会影响同层新增文件。
- **硬链接覆盖安全**：新文件先写临时文件再 `rename` 替换，绝不原地截断，
  所以覆盖硬链接的一端时，另一端保留原字节。输出 tar 中仍共享 inode 的
  硬链接会以硬链接条目保留。
- **路径安全**：条目路径拒绝绝对路径与 `..`；符号链接目标（绝对目标按
  rootfs 内解释）与硬链接目标经解析后必须落在隔离目录内，写入前再随
  符号链接逐层解析校验，任何逃逸都会让整次请求失败。
- **请求隔离**：每个请求使用独立临时目录，失败即清理，成功响应发送后
  清理；请求之间互不影响。

## 稀疏磁盘抽取语义（`/extract-disk`）

- **目标要求**：`path` 必须是镜像内绝对路径，最终（沿符号链接解析后）指向一个
  **GNU PAX sparse 1.0** 普通文件；允许选择它的硬链接名字。目标是目录、符号链接
  本身、普通非稀疏文件、不存在或悬空，均返回 400。
- **叠层与硬链接**：沿用与 `/unpack` 完全相同的校验和叠层规则。上层把硬链接的
  一端替换成普通文件时，另一端仍指向原来的稀疏 inode，因此从另一端仍能取回原盘。
- **只在内存保存元数据**：各层只扫描 tar 头并在内存中维护目录/链接/whiteout
  叠层树与 inode 位置，**不会解压 gzip 层落盘、不会展开 rootfs、不会另存任何其他
  文件的内容**；只有被选中 inode 的数据段会被读取。
- **不写零填洞**：空洞只通过稀疏映射表达，绝不成批写零。首尾各 4 KiB 数据、
  其余为空洞的 1 GiB 磁盘，下载的 tar 小于 1 MiB（实测约 11 KiB）。
- **输出格式**：当次下载的 tar 只含这一块盘，归档内成员名取所填路径的文件名；
  采用 GNU tar 1.x 的 PAX sparse 1.0 in-data map 写法，`GNU tar` 解开后还原逻辑
  大小、各数据段字节与真实空洞（`st_blocks` 远小于 `st_size`）。
- **稀疏映射校验**：同时接受 map 位于 PAX 扩展头（`GNU.sparse.map`，含 Go
  `archive/tar` 写法）与 map 位于首个数据块（GNU tar 写法）两种 1.0 方言；
  校验 extent 有序、不重叠、不越界、字节数与成员大小一致。多 chunk
  （`GNU.sparse.offset/numbytes`）映射、古老 GNU 0.0/0.1 布局、映射损坏或
  数据截断，一律返回 400。

## 样例镜像内容

两层（第一层 gzip，第二层未压缩），用于验证上述语义：

- 下层文件 `app/config.txt`、`app/data/remove.txt` 被 whiteout 删除；
- `secret/` 被标记 opaque：下层的 `secret/token.txt` 消失，同层新增的
  `secret/public.txt` 保留；
- `app/data/rebuilt.txt` 在同层先写新内容、后出现其 whiteout —— 新内容
  必须保留；
- `bin/tool` 与 `bin/tool-link` 在下层是同一硬链接，上层只覆盖
  `bin/tool`（`tool-v2`），`bin/tool-link` 必须仍是 `tool-v1`；
- 相对符号链接 `bin/tool-alias -> tool` 与绝对符号链接
  `etc/motd-link -> /etc/motd`；
- 权限位：`bin/tool` 0755、`secret/` 0700；
- `disks/root-disk.img` 与 `disks/root-disk.link` 在下层是同一块 1 GiB
  GNU PAX sparse 1.0 磁盘（仅首尾各 4 KiB 有数据）的两个硬链接；上层把
  `root-disk.img` 替换为普通文件并硬链接到 `disks/replaced.img`，于是
  `/disks/root-disk.link` 仍可取回原稀疏盘，而 `/disks/root-disk.img`
  与 `/disks/replaced.img` 因不再稀疏而被接口拒绝。

## 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `UNPACK_WORKDIR` | `$TMPDIR/oci-unpacker` | 请求临时目录与样例镜像存放位置 |

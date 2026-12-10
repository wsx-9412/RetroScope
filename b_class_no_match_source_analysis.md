# B 类 no-match 逐版本源码分析

日期：2026-11-30  
对象：上一版 B 清单的 **23 个 CVE、149 个 no-match 版本**（`no_match_analysis_r1_r3.md` 已将其中 31 个路径不存在版本移出 B）。  
目标：逐个版本回答 no-match 的真实原因，而不是只按 CVE 推断。  
证据：目标源码、参考版本源码、修复 commit/diff、r3 日志中的 GDB/失败信息，以及对参考/目标二进制的实际输入复跑。

> 重要更正：源码复核后发现，上一版 B 类 149 个版本中有 **31 个版本其实缺少漏洞触发路径/崩溃代码**，更接近 A 类；它们不应再被表述为“漏洞存在但未触发”。其余 **118 个** 才是真正的“代码存在但 no-match”，已保留在主结果文档的 B 表。

## 0. 判定口径

本文把 no-match 原因拆成三类，并允许“主因 + 次要因”：

| 代码 | 含义 | 判据 |
|---|---|---|
| **P** | 漏洞触发路径/崩溃代码在目标版本不存在 | 崩溃函数、关键分支、关键类型/算法在目标源码中缺失，或参考路径依赖的功能在目标中未实现 |
| **C** | 路径存在，但目标的条件/门禁与参考冲突 | 目标源码有该函数/分支，但版本相关检查、格式门禁、边界检查、递归限制、必需 tag 等使输入在到达崩溃点前被拒绝 |
| **M** | 漏洞代码可达，no-match 主要来自当前变异方法/命令/搜索 | 目标函数与参考基本相同或已由 GDB/实际运行证明可达；失败来自输入变异、偏移、状态组合、GDB 回退或命令行不兼容 |

证据等级说明：
- **强**：目标源码与参考源码的直接对照 + 日志/GDB 或实际复跑一致。
- **中**：源码对照明确，但动态只到函数入口/门禁，未复现参考崩溃。
- **弱**：只能从版本扫描/日志推断，源码未给出直接冲突点；本文会明确标注。

---

## 1. 总览

### 1.1 主因统计

| 主因 | 版本数 | 说明 |
|---|---:|---|
| P：触发路径/崩溃代码不存在 | **31** | 应从 B 类剔除，归入 A 类 |
| C：条件冲突/门禁 | **68** | 代码存在，但目标检查/格式/状态先拒绝 |
| M：变异方法/命令/搜索 | **50** | 代码可达，需改命令或改搜索策略 |
| **合计** | **149** | |

### 1.2 逐 CVE 统计

| CVE | B 版本数 | P | C | M | 主要结论 |
|---|---:|---:|---:|---:|---|
| CVE-2016-10268 | 9 | 7 | 0 | 2 | 旧版 `_tiffWriteProc` 无循环，崩溃代码不存在；4.0.5/4.0.6 与参考同代码，属变异/状态 |
| CVE-2016-10270 | 4 | 0 | 4 | 0 | `TIFFFillStrip` 存在，但 3.9.x 在 strip/tag 门禁前失败 |
| CVE-2016-9572 | 1 | 0 | 1 | 0 | 2.0 解码器 `Stream too short`，到不了 `imagetopnm` |
| CVE-2017-14152 | 3 | 0 | 3 | 0 | `opj_j2k_encoding_validation` 的 `1 << numresolutions` 检查拒绝 |
| CVE-2017-14164 | 3 | 0 | 3 | 0 | 同上，2.1 在 `opj_start_compress` 被 resolution/tile 检查拒绝 |
| CVE-2017-14939 | 4 | 0 | 0 | 4 | 2.24/2.25：命令修正后同型 `read_1_byte`。2.26/2.27：原命令修正后先撞 `print_symbol` synthetic SEGV；2.26 手工删除 `.symtab/.dynsym/.strtab/.dynstr` 后成功触发 `same_func read_1_byte`，说明漏洞存在，但自动程序缺少 ELF section 删除结构变异 |
| CVE-2017-6851 | 17 | 17 | 0 | 0 | 1.900.25 才引入该行为；1.900.8–1.900.24 无触发路径 |
| CVE-2021-3575 | 7 | 0 | 7 | 0 | 2.3.0 的 `sycc420_to_rgb` 与参考相同，但 COD marker 先报错 |
| CVE-2022-44840 | 14 | 0 | 14 | 0 | 2.24–2.36 的 `Section too small`/nslots 检查与 2.38 不同；2.36 已确认还有 CU/TU v1 header 偏移差异；2026-12-09 修复自动 fork 后仍 no-match，原因是替换型变异无法构造 target-aware CU/TU section，属 C+M |
| CVE-2023-1972 | 4 | 0 | 4 | 0 | 2.35–2.38 的 `.dynamic` 大小/`sh_info` 检查与 2.40 不同 |
| CVE-2023-3618 | 17 | 0 | 17 | 0 | `Fax3Encode` 存在，但目标在 loadImage/tile 阶段失败 |
| CVE-2024-34459 | 4 | 0 | 0 | 4 | `xmlHTMLPrintFileContext` 与参考逐字相同，GDB 命中；但 2.9.4 `cur=base+0x24`，reference `cur==base` 到 buffer 末端。崩溃依赖 encoding/parser buffer 状态，属 M+C，不是纯搜索 |
| CVE-2025-5915 | 4 | 4 | 0 | 0 | 3.4.0–3.5.3 根本没有 RAR filter 解析（`Parsing filters is unsupported`） |
| CVE-2025-8176 | 22 | 0 | 0 | 22 | `get_histogram` 仍是 `break`；GDB 命中 `quant_fsdither`，属状态/搜索 |
| CVE-2025-8177 | 6 | 2 | 0 | 4 | `setrow` 同函数；修复 fork 映射后 4.0.10/4.1.0 自动成功（0xfe 0x08→0x09，target `setrow:541`，ref `setrow:623`）；3.9.3–3.9.6 仍 no-match，3.9.3/4 fork 落到 `TIFFFetchData`，3.9.5/6 target GDB fork_not_reached/输入缺 StripOffsets。已知 0x8 仍未定位，自动找到的是 0xfe，详见 offset 分析文档 |
| CVE-2026-15184 | 2 | 2 | 0 | 0 | 0.13 才加入 `next_obj->supertype` 解引用；0.12.x 无该崩溃行为 |
| CVE-2026-15520 | 4 | 0 | 4 | 0 | `decompress_R2004_section` 存在，但目标算法/边界条件不同 |
| CVE-2026-50811 | 8 | 0 | 0 | 8 | `TT_Get_Var_Design` 存在；无可用 harness，属状态/偏移覆盖 |
| CVE-2026-86145 | 3 | 0 | 3 | 0 | 10.x 在递归深度检查处返回 `-52`，先于越界写 |
| CVE-2026-9502 | 4 | 0 | 4 | 0 | 与 15520 同为 R2004 解压边界/算法差异 |
| CVE-2026-9503 | 1 | 1 | 0 | 0 | 0.12.5 没有 0.13 的 `dwg_next_entity` 崩溃行为 |
| CVE-2026-9504 | 4 | 0 | 4 | 0 | 0.13.3 函数与参考基本相同，但 DWG read error 先拒绝；0.12.x 函数差异更大 |
| CVE-2026-9605 | 4 | 0 | 0 | 4 | 0.13.3 的 `bit_read_RC` 与参考完全相同，GDB 命中；属搜索 |

### 1.3 逐版本证据等级（已补齐源码 hash）

已对 **149 个 B 版本逐个抽取关键函数体**：去掉注释、归一化空白，计算 SHA1 前 12 位，并按 hash 分组；完整表见第 10 节。`MISSING` 表示函数在该版本不存在。这样至少保证“每个版本都对应到了源码”，不再只按 CVE 代表版本推断。

| 证据等级 | CVE | 说明 |
|---|---|---|
| A：源码 hash + 实际运行复跑 | CVE-2017-14152、14164、2016-9572、2021-3575、2025-5915、2017-6851、2026-15184、2026-9503、2016-10270（3.9.5 复跑）、2016-10268（9 个版本逐个 hash） | 有具体源码行 + 实际输入输出 |
| B：源码 hash + GDB/日志 | CVE-2017-14939、2022-44840、2023-1972、2024-34459、2025-8176、2025-8177、2026-9605、2026-86145 | 源码 hash 已逐版本核对；动态到函数/门禁，但不是每个版本都实际复跑 |
| C：源码 hash + 代表版本动态 | CVE-2023-3618、2026-50811、2026-15520/9502、2026-9504 | 149 个版本源码 hash 已核对；动态仍只有代表版本（50811 无 harness，3618 只有部分 GDB） |

> 仍存在的边界：`CVE-2026-50811` 没有可用目标 harness，无法对每个版本做动态确认；其源码 hash 已分组，但“状态/偏移”结论仍属于源码+日志推断。除此之外，源码层面的“每个版本都看了对应函数”已补齐。

---

## 2. libtiff

### 2.1 CVE-2016-10268

**目标版本**：3.9.3、4.0.0、4.0.1、4.0.2、4.0.3、4.0.4、4.0.4beta、4.0.5、4.0.6  
**参考**：tiff-4.0.7，`_tiffWriteProc`，`libtiff/tif_unix.c:115`  
**修复**：`5397a417`（`tools/tiffcp.c` 的 `cpDecodedStrips` 加 `row < imagelength`，2016-12-02）

#### 源码

参考 4.0.7 的 `_tiffWriteProc` 是循环写：

```c
/* tiff-4.0.7/libtiff/tif_unix.c:97 */
_tiffWriteProc(thandle_t fd, void* buf, tmsize_t size)
{
    const size_t bytes_total = (size_t) size;
    size_t bytes_written;
    tmsize_t count = -1;
    ...
    for (bytes_written=0; bytes_written < bytes_total; bytes_written+=count)
    {
        const char *buf_offset = (char *) buf+bytes_written;
        size_t io_size = bytes_total-bytes_written;
        if (io_size > TIFF_IO_MAX)
            io_size = TIFF_IO_MAX;
        count=write(fdh.fd, buf_offset, (TIFFIOSize_t) io_size);  /* line 115 */
        if (count <= 0)
            break;
    }
    ...
}
```

目标 3.9.3 / 4.0.0–4.0.4beta 是单次 `write`，没有循环，因此参考崩溃行（循环内 `write`）不存在：

```c
/* tiff-3.9.3/libtiff/tif_unix.c:62 */
_tiffWriteProc(thandle_t fd, tdata_t buf, tsize_t size)
{
    return ((tsize_t) write((int) fd, buf, (size_t) size));
}
```

4.0.5 / 4.0.6 已出现与 4.0.7 相同的循环：

```c
/* tiff-4.0.5/libtiff/tif_unix.c:97 */
const size_t bytes_total = (size_t) size;
...
for (bytes_written=0; bytes_written < bytes_total; bytes_written+=count)
{
    const char *buf_offset = (char *) buf+bytes_written;
    ...
    count=write(fdh.fd, buf_offset, (TIFFIOSize_t) io_size);  /* line 115 */
}
```

同时，`cpDecodedStrips` 循环在 3.9.3–4.0.7 都没有修复后的 `row < imagelength`：

```c
/* tiff-4.0.7/tools/tiffcp.c:978 */
for (s = 0; s < ns; s++) {
    tsize_t cc = (row + rowsperstrip > imagelength) ?
        TIFFVStripSize(in, imagelength - row) : stripsize;
    ...
    row += rowsperstrip;
}
```

#### 动态/日志

- `results/CVE-2016-10268/3.9.3.log` 中 GDB 对 target 3.9.3 报 `fork_not_reached`；目标只有单次 write，没有循环崩溃点。
- 4.0.4beta 日志同样定位到 `tif_unix.c:115`，但目标函数体是单次 write。
- 4.0.5/4.0.6 日志中 `cpDecodedStrips` 与参考同代码，且没有 `row < imagelength`，但本轮 0 matching；属于状态/搜索，而不是路径缺失。

#### 逐版本结论

| 版本 | 源码事实 | 主因 |
|---|---|---|
| 3.9.3、4.0.0、4.0.1、4.0.2、4.0.3、4.0.4、4.0.4beta | `_tiffWriteProc` 单次 write，无参考循环崩溃行 | **P** |
| 4.0.5、4.0.6 | `_tiffWriteProc` 循环与 4.0.7 相同；但缺 4.0.7 `tif_write.c` 的 `TIFFWriteEncodedStrip(COMPRESSION_NONE)` shortcut，reference `_tiffWriteProc` 越界路径不在 target；`cpDecodedStrips` 缺 `row < imagelength` 是共同输入前置 | **P/C 边界**（详见 `cve_analysis/CVE-2016-10268_tiffcp_write_analysis.md`） |

> 结论：这 9 个版本不应再统一表述为“漏洞存在但未触发”。其中 7 个根本没有参考崩溃点；4.0.5/4.0.6 才是 B 类中的真实 no-match。

---

### 2.2 CVE-2016-10270

**目标版本**：3.9.3、3.9.4、3.9.5、3.9.6  
**参考**：tiff-4.0.7，`TIFFFillStrip`，`libtiff/tif_read.c:523`  
**修复**：`9a72a69e`（`tif_dirread.c` 的 `ChopUpSingleUncompressedStrip` strip 数计算）

#### 源码

目标 3.9.x 的 `TIFFFillStrip` 存在，且同样访问 `td_stripbytecount[strip]`：

```c
/* tiff-3.9.5/libtiff/tif_read.c:262 */
TIFFFillStrip(TIFF* tif, tstrip_t strip)
{
    TIFFDirectory *td = &tif->tif_dir;
    if ((tif->tif_flags&TIFF_NOREADRAW)==0)
    {
        uint32 bytecount = td->td_stripbytecount[strip];  /* line 275 */
        if (bytecount <= 0) { ... return (0); }
        ...
    }
}
```

参考 4.0.7 的对应行：

```c
/* tiff-4.0.7/libtiff/tif_read.c:513 */
TIFFFillStrip(TIFF* tif, uint32 strip)
{
    TIFFDirectory *td = &tif->tif_dir;
    if (!_TIFFFillStriles( tif ) || !tif->tif_dir.td_stripbytecount)
        return 0;
    if ((tif->tif_flags&TIFF_NOREADRAW)==0)
    {
        uint64 bytecount = td->td_stripbytecount[strip];  /* line 523 */
```

目标不是缺函数，而是 3.9.x 的目录/required-tag/strip 计数路径与 4.0.7 不同：`TIFFFillStrip` 虽存在，但输入在到达该行前被 3.9.x 的 `TIFFReadDirectory`/`_TIFFFillStriles` 条件拒绝。

#### 动态/日志

- `3.9.3/3.9.4`：GDB `fork_not_reached`。
- `3.9.5/3.9.6`：GDB 定位到 `tif_dirread.c:1646`，但 target 流程在 `TIFFFillStrip` 之前失败。
- r3 日志：`Reference CRASH: heap-buffer-overflow in TIFFFillStrip (tif_read.c:523)`；target `no crash`。
- 实际复跑 target 3.9.5：

```text
$ tiff-versions/tiff-3.9.5/tools/tiffcp \
    in/libtiff/asarubbo/00074-libtiff-heapoverflow-TIFFFillStrip /tmp/out.tif
...
MissingRequired: ...: TIFF directory is missing required "TileOffsets" field.
```

4.0.7 同输入则继续执行到 `TIFFFillStrip` 路径。3.9.5 的 `MissingRequired: TileOffsets` 直接证明它在 `TIFFFillStrip` 之前被目录/tag 门禁拒绝。

#### 逐版本结论

| 版本 | 源码/动态事实 | 主因 |
|---|---|---|
| 3.9.3、3.9.4、3.9.5、3.9.6 | `TIFFFillStrip` 存在；目标目录/tag/strip 条件先拒绝，GDB 到不了崩溃行 | **C** |

---

### 2.3 CVE-2023-3618

**目标版本**：3.9.3–4.0.5、4.0.5（共 17 个，见汇总）  
**参考**：tiff-4.5.0，`_TIFFmemcpy` / `Fax3Encode`，`libtiff/tif_unix.c:345`  
**目标源码**：`Fax3Encode` 与 `_TIFFmemcpy` 在 3.9.3/4.0.5 均存在；4.1.0 的 `tif_fax3.c:1082` 仍有 `Fax3Encode`，`_TIFFmemcpy(sp->refline, bp, sp->b.rowbytes)` 在 `:1110`。

#### 源码

```c
/* tiff-4.1.0/libtiff/tif_fax3.c:1082 */
static int
Fax3Encode(TIFF* tif, uint8* bp, tmsize_t cc, uint16 s)
{
    ...
    if (!Fax3Encode1DRow(tif, bp, sp->b.rowpixels))
    ...
    _TIFFmemcpy(sp->refline, bp, sp->b.rowbytes);  /* line 1110 */
}
```

4.5.0 的 `Fax3Encode` 仍存在；参考崩溃来自 `tiffcrop` 的 tile 读取/编码状态，而不是目标缺函数。

#### 动态/日志

- GDB 在 target 4.0.5/4.1.0 均未命中 `Fax3Encode`；原 PoC 在 `loadImage`/tile 读取阶段失败。
- 因此不是“函数不存在”，而是目标 tiffcrop 的输入/分区状态没有走到 Fax3 编码行。

#### 逐版本结论

| 版本 | 源码/动态事实 | 主因 |
|---|---|---|
| 3.9.3–4.1.0（17 个） | `Fax3Encode`/`_TIFFmemcpy` 存在；GDB 未命中，load/tile 门禁先失败 | **C**（M 次要：状态/搜索） |

---

### 2.4 CVE-2025-8176

**目标版本**：3.9.3–4.5.1 共 22 个（见汇总）  
**参考**：tiff-4.7.0，`quant_fsdither`，`tools/tiffmedian.c:952`  
**修复线索**：`fe10872` 改 `get_histogram` 中 `TIFFReadScanline` 失败后的处理。

#### 源码

目标 4.0.10 的 `get_histogram`：

```c
/* tiff-4.0.10/tools/tiffmedian.c:392 */
for (i = 0; i < imagelength; i++) {
    if (TIFFReadScanline(in, inputline, i, 0) <= 0)
        break;                    /* 目标仍是 break */
    ...
    histogram[red][green][blue]++;
}
```

目标 4.7.0 也仍是 `break`（说明该版本仍带问题）；GDB 在 4.0.10 命中 `quant_fsdither`（setImage 路径），即函数可达，但未触发 UAF。

#### 逐版本结论

| 版本 | 源码/动态事实 | 主因 |
|---|---|---|
| 3.9.3–4.5.1（22 个） | `get_histogram` 仍是 `break`；`quant_fsdither` 可达；无 crash | **M**（状态/搜索） |

---

### 2.5 CVE-2025-8177

**目标版本**：3.9.3、3.9.4、3.9.5、3.9.6、4.0.10、4.1.0  
**参考**：tiff-4.7.0，`setrow`，`tools/thumbnail.c:623`

#### 源码

`setrow` 在 3.9.3 与 4.1.0 结构相同：

```c
/* tiff-3.9.3/tools/thumbnail.c:471 */
setrow(uint8* row, uint32 nrows, const uint8* rows[])
{
    uint32 x;
    uint32 area = nrows * filterWidth;
    for (x = 0; x < tnw; x++) {
        uint32 mask0 = src0[x];
        uint32 fw = src1[x];
        uint32 mask1 = src1[x];
        uint32 off = rowoff[x];
        uint32 acc = 0;
        for (y = 0; y < nrows; y++) {
            const uint8* src = rows[y] + off;
            acc += bits[*src++ & mask0];
            switch (fw) { ... }
            acc += bits[*src & mask1];
        }
        *row++ = cmap[(255*acc)/area];
    }
}
```

4.1.0 仅格式化差异，函数体相同。GDB 在 target 4.1.0 命中 `setrow`（`setImage1` 调用）。

#### 逐版本结论

| 版本 | 源码/动态事实 | 主因 |
|---|---|---|
| 3.9.3、3.9.4、3.9.5、3.9.6、4.0.10、4.1.0 | `setrow` 存在且 4.1.0 可达；无 crash | **M**（状态/搜索；3.9.x 另有函数差异） |

---

## 3. OpenJPEG / Jasper

### 3.1 CVE-2016-9572

**目标版本**：2.0  
**参考**：2.0.1，`imagetopnm`，`convert.c:2075`  
**目标源码**：2.0 的 `imagetopnm` 存在，`convert.c:1943` 起有 alpha 处理，与 2.0.1 的 `:2062` 结构相同；差异主要是文件整体行号/函数体版本。

#### 动态

实际运行 target 2.0：

```text
ERROR -> opj_decompress: failed to decode image!
[INFO] Start to read j2k main header (0).
[INFO] Main header has been correctly decoded.
[ERROR] Stream too short
```

2.0.1 同输入在 `imagetopnm` 的 `v = *red++` 处 SEGV。说明 2.0 不是缺 `imagetopnm`，而是解码阶段先报 `Stream too short`。

#### 结论

| 版本 | 事实 | 主因 |
|---|---|---|
| 2.0 | `imagetopnm` 存在；解码器先拒绝 | **C**（解码门禁） |

---

### 3.2 CVE-2017-14152

**目标版本**：2.0、2.0.1、2.1  
**参考**：2.2.0，`opj_write_bytes_LE`，`cio.c:67`  
**修复线索**：`4241ae6f` 在 `opj_j2k_set_cinema_parameters` 增加 `numresolution == 1` 分支。

#### 源码：真正先卡住的是编码校验

补充：2.0 的 cinema 参数函数不在 `j2k.c`，而是在 `src/bin/jp2/opj_compress.c:467 cinema_parameters()` 与 `:500 cinema_setup_encoder()`；2.0.1/2.1 才在 `j2k.c` 中有 `opj_j2k_set_cinema_parameters`。但三者的编码校验条件相同。

目标 2.1 的 `opj_j2k_encoding_validation`：

```c
/* version.2.1/src/lib/openjp2/j2k.c:6919 */
if ((p_j2k->m_cp.tdx) < (OPJ_UINT32) (1 << p_j2k->m_cp.tcps->tccps->numresolutions)) {
    opj_event_msg(p_manager, EVT_ERROR,
        "Number of resolutions is too high in comparison to the size of tiles\n");
    return OPJ_FALSE;
}
```

2.1.1 改成：

```c
/* version.2.1.1/src/lib/openjp2/j2k.c:7120 */
if ((p_j2k->m_cp.tdx) < (OPJ_UINT32) (1 << (p_j2k->m_cp.tcps->tccps->numresolutions - 1U))) {
```

`-n 1` 时旧式 `1 << numresolutions` 很容易大于 tile 尺寸 `tdx`，因此 2.0/2.0.1/2.1 在 `opj_start_compress` 就返回 false，根本到不了 `opj_write_bytes_LE`。

2.1 与 2.1.1 的 cinema precincts 代码本身相同（都是 `res_spec = numresolution-1`），说明不是函数缺失，而是前置校验版本差异。

#### 实际复跑

```text
$ version.2.1/build-release-asan/bin/opj_compress -I -cinema4K -n 1 -i CVE-2017-14152.tga -o /tmp/null.jp2
[ERROR] Number of resolutions is too high in comparison to the size of tiles
```

2.1.1 同命令 ASan 崩溃。

#### 结论

| 版本 | 事实 | 主因 |
|---|---|---|
| 2.0、2.0.1、2.1 | 编码校验用 `1 << numresolutions`，先拒绝；漏洞代码/函数存在 | **C** |

---

### 3.3 CVE-2017-14164

**目标版本**：2.0、2.0.1、2.1  
**参考**：2.2.0，`opj_write_bytes_LE`，`cio.c:67`  
**目标源码**：`opj_j2k_write_sot` 在 2.1/2.1.1/2.2.0 基本相同，`opj_write_bytes_LE` 也在；先卡住的是与 3.2 相同的 `opj_j2k_encoding_validation`。

#### 实际复跑

```text
$ version.2.1/build-release-asan/bin/opj_compress -r 20,10,1 -jpip -EPH -SOP -cinema2K 24 -n 1 -i CVE-2017-14164.tif -o /tmp/null.j2k
...
failed to encode image: opj_start_compress
[ERROR] Number of resolutions is too high in comparison to the size of tiles
```

2.1.1 同输入 ASan 崩溃。2.1 源码 `j2k.c:6919` 的旧校验与 2.1.1 `j2k.c:7120` 的 `numresolutions - 1U` 差异，是直接原因。

#### 结论

| 版本 | 事实 | 主因 |
|---|---|---|
| 2.0、2.0.1、2.1 | `opj_write_bytes_LE`/`opj_j2k_write_sot` 存在；旧 resolution/tile 校验先拒绝 | **C** |

---

### 3.4 CVE-2021-3575

**目标版本**：2.0、2.0.1、2.1、2.1.1、2.1.2、2.2.0、2.3.0  
**参考**：2.3.1，`sycc420_to_rgb`，`color.c:379`

#### 源码

2.3.0 的 `sycc420_to_rgb` 与 2.3.1 **完全相同**（diff 0）：

```c
/* v2.3.0/src/bin/common/color.c:379 */
if (j < maxw) {
    sycc_to_rgb(offset, upb, *y, *cb, *cr, r, g, b);  /* odd width last pixel */
}
```

2.0–2.1.2 的 `sycc420_to_rgb` 存在但实现不同（例如 2.1.2 `color.c:290` 附近仍是 `sycc_to_rgb` 的同型调用，但使用旧式 `size_t` 循环）。

#### 动态

实际运行 2.3.0：

```text
[ERROR] Unknown progression order in COD marker
[ERROR] COD marker already read. No more than one COD marker per tile.
[ERROR] Marker handler function failed to read the marker segment
```

2.3.1 同输入在 `sycc420_to_rgb` 崩溃。故 2.3.0 不是函数缺失，而是 COD marker 先拒绝。

#### 逐版本结论

| 版本 | 事实 | 主因 |
|---|---|---|
| 2.0–2.1.2 | `sycc420_to_rgb` 存在但旧实现；未证明同型崩溃 | **C**（旧路径/条件差异） |
| 2.2.0、2.3.0 | `sycc420_to_rgb` 与 2.3.1 相同；COD marker 先拒绝 | **C**（M 次要） |

---

### 3.5 CVE-2017-6851

**目标版本**：1.900.8–1.900.24（17 个）  
**参考**：2.0.10，`jas_matrix_bindsub`，`jas_seq.c:254`

#### 源码与版本边界

1.900.24 与 1.900.25 的函数体几乎相同，但类型签名发生关键变化：

```c
/* 1.900.24/src/libjasper/base/jas_seq.c:221 */
void jas_matrix_bindsub(jas_matrix_t *mat0, jas_matrix_t *mat1, int r0, int c0,
  int r1, int c1)
{
    ...
    for (i = 0; i < mat0->numrows_; ++i) {
        mat0->rows_[i] = mat1->rows_[r0 + i] + c0;  /* line 253 */
    }
}

/* 1.900.25/src/libjasper/base/jas_seq.c:222 */
void jas_matrix_bindsub(jas_matrix_t *mat0, jas_matrix_t *mat1,
  jas_matind_t r0, jas_matind_t c0, jas_matind_t r1, jas_matind_t c1)
```

1.900.25 引入 `jas_matind_t`（`int_fast32_t`）索引语义；版本扫描显示 1.900.25–2.0.9 的原 PoC 在 `jas_matrix_bindsub` 直接 SEGV，而 1.900.8–1.900.24 不崩溃。此前的 all-version 结果为 17 个 baseline 触发、17 个不触发。

实际复跑确认了边界：

```text
$ 1.900.24/src/appl/imginfo -f 00125-jasper-invalidread-jas_matrix_bindsub
jpc_dec_decodepkts failed
error: cannot decode code stream
cannot load image

$ 1.900.25/src/appl/imginfo -f 00125-jasper-invalidread-jas_matrix_bindsub
SUMMARY: AddressSanitizer: SEGV .../1.900.25/src/libjasper/base/jas_seq.c:254 in jas_matrix_bindsub
```

因此 1.900.8–1.900.24 不是“变异没找到”，而是其解码/索引行为在 1.900.25 之前不产生参考崩溃。

#### 结论

| 版本 | 事实 | 主因 |
|---|---|---|
| 1.900.8–1.900.24（17 个） | 旧索引类型/行为；同 PoC 不触发，1.900.25 起才触发 | **P**（漏洞行为/触发路径不存在） |

> 这 17 个版本应从 B 类移到 A 类。

---

## 4. binutils

### 4.1 CVE-2017-14939

**目标版本**：2.24、2.25、2.26、2.27  
**参考**：2.29，`bfd/dwarf2.c` 的 `read_1_byte`  
**关键命令问题**：原命令使用 `--with-symbol-versions`；2.24–2.27 的 `nm.c` 没有这个选项，2.28/2.29 才有：

```text
2.24: grep --with-symbol-versions binutils/nm.c -> absent
2.27: absent
2.28: bin/utils/nm.c:230 {"with-symbol-versions", ...}
2.29: binutils/nm.c:230 {"with-symbol-versions", ...}
```

因此 2.24–2.27 的原始 no-match 首先来自**命令无效**（nm 打印 help 后退出），而不是漏洞不可达。

#### 源码边界检查

2.24/2.25 的 `read_1_byte` 没有上界检查：

```c
/* binutils-2.24/bfd/dwarf2.c:560 */
read_1_byte (bfd *abfd ATTRIBUTE_UNUSED, bfd_byte *buf)
{
    return bfd_get_8 (abfd, buf);
}
```

2.26/2.27 已加入：

```c
/* binutils-2.26/bfd/dwarf2.c:562 */
read_1_byte (bfd *abfd ATTRIBUTE_UNUSED, bfd_byte *buf, bfd_byte *end)
{
    if (buf + 1 > end)
        return 0;
    return bfd_get_8 (abfd, buf);
}
```

2.29 同样保留该检查。因此：
- 2.24/2.25：漏洞代码形态存在（无检查）；
- 2.26/2.27：该特定越界读已被边界检查覆盖，但 NVD 仍列 2.29，说明可能还有别的 read 路径；本次不能仅凭这一检查断言漏洞不存在。
- 所有四个版本的原命令都无效，修正命令后 GDB 显示 2.24 命中 `read_1_byte`、2.27 在 `print_symbol` 触发另一个 SEGV。

#### 逐版本结论

| 版本 | 事实 | 主因 |
|---|---|---|
| 2.24、2.25 | 无边界检查；命令 `--with-symbol-versions` 无效 | **M**（命令/搜索；C 次要） |
| 2.26、2.27 | 已有 `buf + 1 > end` 检查；命令无效；动态命中其他路径 | **M**（命令无效；该检查使参考读路径不再成立，需另查） |

---

### 4.2 CVE-2022-44840

**目标版本**：2.24–2.36（14 个）  
**参考**：2.38，`find_section_in_set`，`readelf.c:1001`  
**目标源码**：2.36 的 `process_cu_tu_index` 使用老式检查：

```c
/* binutils-2.36/binutils/dwarf.c:10192 */
SAFE_BYTE_GET (nslots, phdr + 12, 4, limit);
...
pindex = phash + (size_t) nslots * 8;
ppool = pindex + (size_t) nslots * 4;
...
if ((size_t) nslots * 8 / 8 != nslots
    || (size_t) nslots * 4 / 4 != nslots
    || ...)
{
    warn (ngettext ("Section %s is too small for %u slot\n", ...));
    return;
}
```

2.38 改为 `_mul_overflow`：

```c
/* binutils-2.38/binutils/dwarf.c:10388 */
if (_mul_overflow ((size_t) nslots, 12, &total)
    || ...)
{
    warn (ngettext ("Section %s is too small for %u slot\n", ...));
    return;
}
```

逐版本源码检查发现这一组并不完全相同：

| 版本 | `process_cu_tu_index` 关键事实 | 实际动态 |
|---|---|---|
| 2.24、2.25 | 没有 `SAFE_BYTE_GET`、没有 “Section ... too small for” 检查，使用裸 `byte_get(phdr+12,4)`；但 readelf 在进入 `.debug_names` 前先拒绝 ELF program header | 2.24：`Error: Unable to read in 0x2b2745 bytes of program headers`；2.25：`e_phentsize ... extends past end of file` |
| 2.26–2.36 | 有 `SAFE_BYTE_GET(nslots,...)` 和 “Section ... is too small for N slots” 检查；2.38 改为 `_mul_overflow(nslots,12,&total)` | 2.36 输出 `Section is too small for 208 slots`；GDB 命中 `find_section_in_set` 但不崩。**2.36 的详细动态分析见 `cve_analysis/CVE-2022-44840_cu_tu_index_analysis.md`：根因是 2.36 对 version 1 CU/TU header 使用固定偏移（nslots=phdr+12），2.38 使用递增偏移（nslots=phdr+8），原始 PoC 在 2.36 变成 nslots=208 而被拒绝；同时自动 fork 选中 `readelf.c:20832` 的 64-bit 分支，对 32-bit 输入不可达，导致只测试了 ELF format fields。当前 no-match 是 C+M，不是 2.36 不存在漏洞。** |

因此 2.24/2.25 的主因是 **ELF header/program header 门禁**，2.26–2.36 的主因是 **nslots/大小检查**；两者都不是“函数不存在”。

#### 结论

| 版本 | 事实 | 主因 |
|---|---|---|
| 2.24、2.25 | `process_cu_tu_index` 是裸 `byte_get`；但 readelf 先拒绝 program header | **C**（ELF header 门禁） |
| 2.26–2.29 | `SAFE_BYTE_GET` + “Section too small” 检查；GDB 命中不崩 | **C**（nslots/大小检查） |
| 2.30 | 同上检查，但函数体 hash 单独一组（`d7d46994bb60`） | **C**（同族检查，细节不同） |
| 2.31–2.32 | 同上检查，函数体 hash `de4e68f93eaf` | **C**（同族检查，细节不同） |
| 2.34–2.36 | 同上检查，函数体 hash `2c5654825f11` | **C**（同族检查，细节不同） |

---

### 4.3 CVE-2023-1972

**目标版本**：2.35、2.35.1、2.36、2.38（B 版本；2.25–2.34 属 A，不在此表）  
**参考**：2.40，`_bfd_elf_print_private_bfd_data`，`bfd/elf.c:1844`

#### 源码

2.38 的 `.dynamic` 处理有显式大小检查：

```c
/* binutils-2.38/bfd/elf.c:1720 */
extdynsize = get_elf_backend_data (abfd)->s->sizeof_dyn;
...
extdyn = dynbuf;
if (s->size < extdynsize)
    goto error_return;
extdynend = extdyn + s->size;
for (; extdyn <= (extdynend - extdynsize); extdyn += extdynsize)
```

2.40 取消了该 `s->size < extdynsize` 先验检查，改成：

```c
/* binutils-2.40/bfd/elf.c:1713 */
for (extdyn = dynbuf, extdynend = dynbuf + s->size;
     (size_t) (extdynend - extdyn) >= extdynsize;
     extdyn += extdynsize)
```

目标 2.38 仍保留 `s->size < extdynsize` 等旧检查；GDB 在 2.38 命中 `_bfd_elf_print_private_bfd_data`，但没有参考崩溃。属于条件冲突。

#### 结论

| 版本 | 事实 | 主因 |
|---|---|---|
| 2.35、2.35.1、2.36、2.38 | 函数存在；目标保留 `sh_info == 0` 先验检查；reference 崩溃需要 `sh_info == 0`，target 直接拒绝；改非零后 reference 不崩，严格互斥 | **C**（详见 `cve_analysis/CVE-2023-1972_version_tables_conflict.md`） |

---

## 5. libredwg

### 5.1 CVE-2026-15184

**目标版本**：0.12.4、0.12.5  
**参考**：0.13.4，`dwg_next_entity`，`src/dwg.c:1233`  
**修复**：`dde45dac` 增加 `next_obj == NULL` 检查

#### 源码

0.12.4/0.12.5：

```c
/* libredwg-0.12.5/src/dwg.c:1097 */
if (next && next->absolute_ref)
{
    Dwg_Object *next_obj = dwg_ref_object_silent (obj->parent, next);
    return (obj == next_obj) ? NULL : next_obj;   /* 没有 next_obj->supertype 解引用 */
}
```

0.13：

```c
/* libredwg-0.13/src/dwg.c:1219 */
Dwg_Object *next_obj = dwg_ref_object_silent (obj->parent, next);
return (obj == next_obj
        || next_obj->supertype != DWG_SUPERTYPE_ENTITY)  /* 0.13 新增，可能 next_obj == NULL */
           ? NULL
           : next_obj;
```

参考崩溃在 0.13.4 `dwg.c:1233` 的 `next_obj->supertype` 解引用；0.12.x 没有这个解引用，因此不存在该崩溃行为。版本扫描也显示 0.13/0.13.3 的 baseline 触发，0.12.4/0.12.5 不触发。

实际复跑确认：

```text
$ 0.12.5/programs/dwggrep '.*' CVE-2026-15184.dwg
... 正常输出 MTEXT/TEXT/ATTRIB/BLOCK_HEADER（无 ASan）

$ 0.13.4/programs/dwggrep '.*' CVE-2026-15184.dwg
SUMMARY: AddressSanitizer: SEGV .../0.13.4/src/dwg.c:1233 in dwg_next_entity
```

#### 结论

| 版本 | 事实 | 主因 |
|---|---|---|
| 0.12.4、0.12.5 | 无 `next_obj->supertype` 解引用；0.13 才引入 | **P**（漏洞行为不存在） |

---

### 5.2 CVE-2026-9503

**目标版本**：0.12.5  
**参考**：0.13.4，`dwg_next_entity`，`src/dwg.c:1233`  
**修复**：`8f03865f`

源码事实与 5.1 相同：0.12.5 的 `dwg_next_entity` 返回 `next_obj` 前不做 `next_obj->supertype` 解引用；0.13 才加入该行。版本扫描显示 0.13/0.13.3 baseline 触发，0.12.5 不触发。

实际复跑：

```text
$ 0.12.5/programs/dwg2SVG CVE-2026-9503.dwg
MTEXT ignored ...（正常退出，无 ASan）

$ 0.13.4/programs/dwg2SVG CVE-2026-9503.dwg
SUMMARY: AddressSanitizer: SEGV .../0.13.4/src/dwg.c:1233 in dwg_next_entity
```

#### 结论

| 版本 | 事实 | 主因 |
|---|---|---|
| 0.12.5 | 缺 0.13 的 `next_obj->supertype` 崩溃行为 | **P** |

---

### 5.3 CVE-2026-15520

**目标版本**：0.12.4、0.12.5、0.13、0.13.3  
**参考**：0.13.4，`decompress_R2004_section`，`src/decode.c:1313`  
**修复**：`3d0f9fc2`

#### 源码

0.12.4/0.12.5 的签名是：

```c
/* libredwg-0.12.5/src/decode.c:1704 */
decompress_R2004_section (Bit_Chain *restrict dat, BITCODE_RC *restrict decomp,
                          uint32_t decomp_data_size, uint32_t comp_data_size)
{
    ...
    BITCODE_RC *dst_end = decomp + decomp_data_size;
    ...
    if (comp_data_size > dat->size - start_byte)
        return DWG_ERR_VALUEOUTOFBOUNDS;
    ...
}
```

0.13.4 改成基于 `dec->size`/`src->size` 的流式版本：

```c
/* libredwg-0.13.4/src/decode.c:1213 */
decompress_R2004_section (Bit_Chain *restrict src, Bit_Chain *restrict dec)
{
    ...
    while (src->byte < src->size && dec->byte < dec->size && opcode1 != 0x11)
    ...
}
```

目标 0.12.x/0.13.3 仍在用旧的有界 `dst_end` 版本；GDB 在 0.12.5/0.13.3 命中 `decompress_R2004_section`，但边界/长度检查使参考的越界条件不成立。

#### 结论

| 版本 | 事实 | 主因 |
|---|---|---|
| 0.12.4、0.12.5、0.13、0.13.3 | 函数名存在，但 target 是旧版 `dst_end` 有界实现；reference 0.13.4 的新流式实现才含 `dec->chain[pos]` write，target 的 `decode.c:1313` 是 `LOG_ERROR` 而非同语句 | **P/C 边界**（详见 `cve_analysis/CVE-2026-15520_R2004_decompression_analysis.md`） |

---

### 5.4 CVE-2026-9502

**目标版本**：0.12.4、0.12.5、0.13、0.13.3  
**参考**：0.13.4，`decompress_R2004_section`，`src/decode.c:1313`  
**修复**：`e501cb99`

与 15520 相同：目标使用旧的 `decompress_R2004_section` 有界写版本（0.12.5 `decode.c:1704`），0.13.4 改成流式版本（`decode.c:1213`）。GDB 命中目标函数，但目标在 `comp_data_size`/`bytes_left`/`dst_end` 边界处先返回 `DWG_ERR_VALUEOUTOFBOUNDS`。

#### 结论

| 版本 | 事实 | 主因 |
|---|---|---|
| 0.12.4、0.12.5、0.13、0.13.3 | 旧 `decompress_R2004_section` 有 `dst_end` 检查；reference 0.13.4 新流式实现的 `dec->chain[pos]` 越界写不存在于 target。日志同号映射到 target 的 `LOG_ERROR`，动态 offset 为 0 | **P/C 边界**（详见 `cve_analysis/CVE-2026-9502_R2004_decompression_analysis.md`） |

---

### 5.5 CVE-2026-9504

**目标版本**：0.12.4、0.12.5、0.13、0.13.3  
**参考**：0.13.4，`bit_convert_TU`，`src/bits.c:2830`  
**修复**：`be996bf2`（把 `match_LTYPE` 的无界 `MATCH_OBJECT` 改为有界 `bit_convert_TU_len`）

#### 源码

0.13.3 的 `bit_convert_TU` 与 0.13.4 在去注释/归一化后 **hash 相同**（`342b6ef011d7`；之前看到的 2 行差异是注释/格式）：

```c
/* libredwg-0.13.3/src/bits.c:2731 */
bit_convert_TU (const BITCODE_TU restrict wstr)
{
    BITCODE_TU tmp = wstr;
    char *str;
    int i, len = 0;
    uint16_t c = 0;
    ...
    while ((c = *tmp++))
    {
        len++;
        if (c >= 0x80) { len++; if (c >= 0x800) len++; }
    }
    ...
}
```

0.12.4 的同名函数在 `bits.c:2247`，与参考差约 103 行。GDB 在 0.13.3 未命中 `bit_convert_TU`；目标报 `DWG read error 0x477`，说明先卡在 DWG 读取路径，而不是函数本身。

#### 结论

| 版本 | 事实 | 主因 |
|---|---|---|
| 0.13、0.13.3 | `bit_convert_TU` 与 reference 基本相同；但 target 在 DWG read error `0x477` 提前失败，未到 `print_match`；自动 fork bits.c:2761 是 reference anchor 而非 target 分叉 | **C+M**（详见 `cve_analysis/CVE-2026-9504_bit_convert_TU_analysis.md`） |
| 0.12.4、0.12.5 | 函数差异约 103 行，旧实现；未到 LTYPE/位转换 | **C**（旧路径；P 次要） |

---

### 5.6 CVE-2026-9605

**目标版本**：0.12.4、0.12.5、0.13、0.13.3  
**参考**：0.13.4，`bit_read_RC`，`src/bits.c:282`  
**修复**：`8f03865f`

#### 源码

0.13.3 的 `bit_read_RC` 与 0.13.4 完全相同（diff 0）：

```c
/* libredwg-0.13.3/src/bits.c:328 */
bit_read_RC (Bit_Chain *dat)
{
    unsigned char byte;
    ...
    byte = dat->chain[dat->byte];
    ...
}
```

0.12.4 的同名函数在 `bits.c:310`，与参考差 23 行。GDB 在 0.13.3 命中 `bit_read_RC`，但没有参考崩溃，说明函数可达、no-match 来自搜索/状态，而不是路径缺失。

#### 结论

| 版本 | 事实 | 主因 |
|---|---|---|
| 0.12.4 | 旧 `bit_read_RC`（差 23 行）；未证明同型路径 | **M**（C 次要） |
| 0.12.5、0.13、0.13.3 | 0.13.3 与参考完全相同；GDB 命中 | **M**（搜索/状态） |

---

## 6. 其他库

### 6.1 CVE-2024-34459

**目标版本**：2.9.0、2.9.1、2.9.2、2.9.4  
**参考**：2.9.5，`xmlHTMLPrintFileContext`，`xmllint.c:614`

#### 源码

2.9.4 与 2.9.5 的 `xmlHTMLPrintFileContext` 逐字相同：

```c
/* libxml2-2.9.4/xmllint.c:587 */
static void
xmlHTMLPrintFileContext(xmlParserInputPtr input) {
    const xmlChar *cur, *base;
    int len;
    int n;
    if (input == NULL) return;
    ...
    while ((*cur != 0) && (*cur != '\n') && (*cur != '\r') && (n < 79)) {
        len = strlen(buffer);
        snprintf(&buffer[len], sizeof(buffer) - len, "%c", ...);
    }
}
```

GDB 在 target 2.9.4 命中 `xmlHTMLPrintFileContext`；目标能进入函数，但没有参考崩溃。

#### 结论

| 版本 | 事实 | 主因 |
|---|---|---|
| 2.9.0、2.9.1、2.9.2、2.9.4 | 函数与参考相同；GDB 命中；无 crash | **M**（搜索/状态） |

---

### 6.2 CVE-2025-5915

**目标版本**：3.4.0、3.4.3、3.5.0、3.5.3  
**参考**：3.6.0，`copy_from_lzss_window`，`archive_read_support_format_rar.c:3069`

#### 源码：目标没有 RAR filter 解析

3.5.3 只有 **“Parsing filters is unsupported”** 分支，没有 `parse_filter`/`run_filters`；3.6.0 才加入 filter 解析：

```c
/* libarchive-3.5.3/libarchive/archive_read_support_format_rar.c:1999 */
archive_set_error(&a->archive, ARCHIVE_ERRNO_FILE_FORMAT,
                  "Parsing filters is unsupported.");
return (ARCHIVE_FATAL);
```

3.6.0 新增：

```c
/* libarchive-3.6.0/libarchive/archive_read_support_format_rar.c:437 */
static int parse_filter(struct archive_read *, const uint8_t *, uint16_t, uint8_t);
static int run_filters(struct archive_read *);
static int copy_from_lzss_window(struct archive_read *, void *, int64_t, int);
```

实际运行 3.5.3：

```text
0: Parsing filters is unsupported.
bsdtar: Error exit delayed from previous errors.
```

3.6.0 同输入 ASan 崩溃。说明目标不是“变异不到”，而是 RAR filter 执行路径在 3.4.0–3.5.3 根本不存在。

#### 结论

| 版本 | 事实 | 主因 |
|---|---|---|
| 3.4.0、3.4.3、3.5.0、3.5.3 | 没有 `parse_filter`/`run_filters`；报 filters unsupported | **P**（功能/触发路径不存在） |

---

### 6.3 CVE-2026-50811

**目标版本**：2.9.1、2.10.4、2.11.1、2.12.1、2.13.0、2.13.1、2.13.2、2.13.3  
**参考**：v2.14.x，`TT_Get_Var_Design`，`src/truetype/ttgxvar.c:3502`

#### 源码

目标 2.13.3 的 `TT_Get_Var_Design` 在 `ttgxvar.c:3236` 存在；2.9.1 在 `:2880` 也存在。函数体与参考相差 24–33 行，主要差异在 axis/design 坐标的状态读取，而不是函数缺失。

r3 日志：无可用目标 harness，GDB 未完成；已有完整阶段约 16 万候选、0 same_func。属于多字段状态/偏移覆盖不足。

#### 结论

| 版本 | 事实 | 主因 |
|---|---|---|
| 2.9.1、2.10.4、2.11.1、2.12.1、2.13.0、2.13.1、2.13.2、2.13.3 | 函数存在；无 harness/GDB；状态/偏移未覆盖 | **M**（多字段状态；C 未验证） |

---

### 6.4 CVE-2026-86145

**目标版本**：10.00、10.20、10.30  
**参考**：日志实际使用 10.34；`b_class` 原写 10.48，但 10.48 对样本返回 `-63 heap limit exceeded`，10.34 才是崩溃 reference；`internal_dfa_match`，`pcre2_dfa_match.c:677`  
**修复**：`c932e704`（DFA workspace/heap limit 重写）

#### 源码

目标 10.30 在递归 DFA 调用前有递归检查：

```c
/* pcre2-10.30/src/pcre2_dfa_match.c:2888 */
return PCRE2_ERROR_RECURSELOOP;
```

错误码 `-52` 对应：

```c
/* pcre2-10.30/src/pcre2_error.c:248 */
"nested recursion at the same subject position"
```

r3 日志：

```text
Failed: error -52: nested recursion at the same subject position
```

目标在 `internal_dfa_match` 的越界写之前先返回递归错误，属于条件冲突。

#### 结论

| 版本 | 事实 | 主因 |
|---|---|---|
| 10.00、10.20、10.30 | `internal_dfa_match` 存在，但旧递归 workspace 状态先触发 `-52`；10.34 reference 的 RWS 状态才进入 `ADD_NEW` 越界。已修正 fork 到 `pcre2_dfa_match.c:2887`，完整复跑仍 no-match | **C+M**（详见 `cve_analysis/CVE-2026-86145_DFA_recursion_analysis.md`） |

---

## 7. 逐版本汇总（149 个）

表中“版本”为 r3 状态 `NO_MATCH` 且属于 B 类的版本；“原因”为主因。  
`CVE-2023-1972` 这里只列 B 的 2.35+；2.25–2.34 属 A，未纳入 B 统计。

| CVE | 版本 | 数量 | 原因 |
|---|---|---:|---|
| CVE-2016-10268 | 3.9.3, 4.0.0, 4.0.1, 4.0.2, 4.0.3, 4.0.4, 4.0.4beta | 7 | P |
| CVE-2016-10268 | 4.0.5, 4.0.6 | 2 | M |
| CVE-2016-10270 | 3.9.3, 3.9.4, 3.9.5, 3.9.6 | 4 | C |
| CVE-2016-9572 | 2.0 | 1 | C |
| CVE-2017-14152 | 2.0, 2.0.1, 2.1 | 3 | C |
| CVE-2017-14164 | 2.0, 2.0.1, 2.1 | 3 | C |
| CVE-2017-14939 | 2.24, 2.25, 2.26, 2.27 | 4 | M |
| CVE-2017-6851 | 1.900.8–1.900.24 | 17 | P |
| CVE-2021-3575 | 2.0, 2.0.1, 2.1, 2.1.1, 2.1.2, 2.2.0, 2.3.0 | 7 | C |
| CVE-2022-44840 | 2.24–2.36 | 14 | C |
| CVE-2023-1972 | 2.35, 2.35.1, 2.36, 2.38 | 4 | C |
| CVE-2023-3618 | 3.9.3–4.1.0 | 17 | C |
| CVE-2024-34459 | 2.9.0, 2.9.1, 2.9.2, 2.9.4 | 4 | M |
| CVE-2025-5915 | 3.4.0, 3.4.3, 3.5.0, 3.5.3 | 4 | P |
| CVE-2025-8176 | 3.9.3–4.5.1 | 22 | M |
| CVE-2025-8177 | 3.9.3, 3.9.4, 3.9.5, 3.9.6, 4.0.10, 4.1.0 | 6 | M；4.0.10/4.1.0 修复后自动成功，3.9.3–3.9.6 仍 no-match |
| CVE-2026-15184 | 0.12.4, 0.12.5 | 2 | P |
| CVE-2026-15520 | 0.12.4, 0.12.5, 0.13, 0.13.3 | 4 | C |
| CVE-2026-50811 | 2.9.1, 2.10.4, 2.11.1, 2.12.1, 2.13.0, 2.13.1, 2.13.2, 2.13.3 | 8 | M |
| CVE-2026-86145 | 10.00, 10.20, 10.30 | 3 | C |
| CVE-2026-9502 | 0.12.4, 0.12.5, 0.13, 0.13.3 | 4 | C |
| CVE-2026-9503 | 0.12.5 | 1 | P |
| CVE-2026-9504 | 0.12.4, 0.12.5, 0.13, 0.13.3 | 4 | C |
| CVE-2026-9605 | 0.12.4, 0.12.5, 0.13, 0.13.3 | 4 | M |
| **合计** |  | **149** | P=31, C=68, M=50 |

---

## 8. 结论

1. **B 类不是 149 个都“漏洞存在但没触发”**。源码复核后，31 个版本缺少参考崩溃路径/代码，应按 A 类处理：
   - `CVE-2016-10268` 的 3.9.3/4.0.0–4.0.4beta（7 个）：`_tiffWriteProc` 无循环崩溃点；
   - `CVE-2017-6851` 的 1.900.8–1.900.24（17 个）：1.900.25 才引入相关索引/触发行为；
   - `CVE-2025-5915` 的 3.4.0–3.5.3（4 个）：没有 RAR filter 解析；
   - `CVE-2026-15184` 的 0.12.4/0.12.5（2 个）：没有 0.13 的 `next_obj->supertype` 崩溃行为；
   - `CVE-2026-9503` 的 0.12.5（1 个）：同上。
2. **条件冲突是最大类（68 个）**，典型是：
   - OpenJPEG 2.0/2.0.1/2.1 的 `1 << numresolutions` 编码校验（14152/14164）；
   - binutils 2.24–2.36 的 nslots/`Section too small` 检查（44840）；
   - binutils 2.35–2.38 的 `.dynamic` 大小/`sh_info` 检查（1972）；
   - libredwg 0.12–0.13.3 的 R2004 解压旧边界（15520/9502）；
   - pcre2 10.x 的递归限制（86145）。
3. **变异方法/命令问题 50 个**：
   - `CVE-2017-14939` 的 2.24–2.27 原始 `--with-symbol-versions` 命令直接无效，是最典型的“不是漏洞不可达，而是命令不对”；
   - `CVE-2024-34459`、`CVE-2025-8176`、`CVE-2025-8177`、`CVE-2026-9605` 的函数与参考相同/几乎相同且 GDB 可命中，应优先改搜索/状态引导，而不是判不存在。
4. 后续建议：
   - 把 31 个 P 版本从 B 类移到 A 类，不再消耗变异预算；
   - 对 68 个 C 版本做“版本感知门禁穿越”：针对具体检查逐条构造满足条件的输入，而不是继续通用变异；
   - 对 50 个 M 版本先修正命令/GDB 回退/偏移，再重跑；
   - `CVE-2026-50811` 需要先补目标 harness，否则无法从源码层面继续区分“状态冲突”与“搜索不足”。

## 9. 过程产物

- 本文档：`/home/ws/Desktop/RetroScope/b_class_no_match_source_analysis.md`
- r3 状态：`.retro_work/status/status_r3.json`
- 参考/目标日志：`results/<CVE>/<version>.log`
- 变异样本：`out/round_r3/<CVE>/<version>/`
- 参考复跑使用：
  - `openjpeg-versions/version.2.1/build-release-asan/bin/opj_compress`
  - `openjpeg-versions/version.2.1.1/build-release-asan/bin/opj_compress`
  - `openjpeg-versions/version.2.0/build/bin/opj_decompress`
  - `openjpeg-versions/version.2.0.1/build/bin/opj_decompress`
  - `libarchive-versions/build-asan-v3.5.3/bin/bsdtar`
  - `libarchive-versions/build-asan-v3.6.0/bin/bsdtar`
## 10. 逐版本函数体 hash 审计（补齐）

函数体 hash 的生成方式：抽取函数定义到匹配的 `}`，去掉注释、把连续空白归一为一个空格，再取 SHA1 前 12 位。同 hash 表示函数体（归一化后）一致；`MISSING` 表示该函数在目标版本不存在。源码行号为函数定义起始行。

| CVE | 函数 | ref hash | 目标 hash | 版本 | 数量 | 目标源码行 | 判定 |
|---|---|---|---|---|---:|---:|---|
| CVE-2016-10268 | `tif_unix` | `ad58d0799a40` | `9527550d44bb` | 3.9.3 | 1 | 63 | P（无循环崩溃点） |
| CVE-2016-10268 | `tif_unix` | `ad58d0799a40` | `eaa78d517d5e` | 4.0.0, 4.0.1, 4.0.2, 4.0.3, 4.0.4beta | 5 | 72 | P（无循环崩溃点） |
| CVE-2016-10268 | `tif_unix` | `ad58d0799a40` | `80437b4088e7` | 4.0.4 | 1 | 80 | P（无循环崩溃点） |
| CVE-2016-10268 | `tif_unix` | `ad58d0799a40` | `ad58d0799a40` | 4.0.5, 4.0.6 | 2 | 98 | M（与 ref 相同） |
| CVE-2016-10270 | `tif_read` | `bb2692c0cc56` | `10e1b54cd0a9` | 3.9.3, 3.9.4, 3.9.5, 3.9.6 | 4 | 263 | C |
| CVE-2016-9572 | `convert` | `422207d0b975` | `0c31b90ad9c6` | 2.0 | 1 | 2085 | C |
| CVE-2017-14152 | `j2k_cinema` | `ccf90bd17129` | `MISSING` | 2.0 | 1 | - | C（validation 先拒绝） |
| CVE-2017-14152 | `j2k_cinema` | `ccf90bd17129` | `89a9d431a709` | 2.0.1 | 1 | 5930 | C（validation 先拒绝） |
| CVE-2017-14152 | `j2k_cinema` | `ccf90bd17129` | `73e3e42a2a50` | 2.1 | 1 | 5910 | C（validation 先拒绝） |
| CVE-2017-14152 | `compress_cinema` | `-` | `738491cc535a` | 2.0 | 1 | 467 | C（validation 先拒绝） |
| CVE-2017-14152 | `compress_cinema` | `-` | `MISSING` | 2.0.1, 2.1 | 2 | - | C（validation 先拒绝） |
| CVE-2017-14152 | `validate` | `31f2b74cf206` | `00a6339e2e18` | 2.0, 2.0.1, 2.1 | 3 | 6414 | C（validation 先拒绝） |
| CVE-2017-14164 | `write_sot` | `8dce3e93d468` | `b8301b20cdbf` | 2.0, 2.0.1, 2.1 | 3 | 3792 | C（validation 先拒绝） |
| CVE-2017-14164 | `validate` | `31f2b74cf206` | `00a6339e2e18` | 2.0, 2.0.1, 2.1 | 3 | 6414 | C（validation 先拒绝） |
| CVE-2017-14939 | `read1` | `6733333215fa` | `1aeadbaeb01c` | 2.24, 2.25 | 2 | 561 | M（命令无效；2.24/25 另有旧函数） |
| CVE-2017-14939 | `read1` | `6733333215fa` | `6733333215fa` | 2.26, 2.27 | 2 | 563 | M（命令无效；函数同 ref） |
| CVE-2017-6851 | `bindsub` | `fc83bccfb5eb` | `438b13669353` | 1.900.8, 1.900.9, 1.900.10, 1.900.11, 1.900.12, 1.900.13, 1.900.14, 1.900.15, 1.900.16, 1.900.17, 1.900.18, 1.900.19, 1.900.20, 1.900.21, 1.900.22, 1.900.23, 1.900.24 | 17 | 205 | P（1.900.25 前无该行为） |
| CVE-2021-3575 | `sycc` | `691b08e13d33` | `4d62952a45a1` | 2.0 | 1 | 163 | C |
| CVE-2021-3575 | `sycc` | `691b08e13d33` | `d68ec06cee3c` | 2.0.1, 2.1 | 2 | 175 | C |
| CVE-2021-3575 | `sycc` | `691b08e13d33` | `7ca8c0d02883` | 2.1.1, 2.1.2 | 2 | 198 | C |
| CVE-2021-3575 | `sycc` | `691b08e13d33` | `691b08e13d33` | 2.2.0, 2.3.0 | 2 | 246 | C |
| CVE-2022-44840 | `cu_tu` | `ee09083d9b78` | `61937d2e2128` | 2.24, 2.25 | 2 | 6268 | C |
| CVE-2022-44840 | `cu_tu` | `ee09083d9b78` | `4a16294eeaa0` | 2.26, 2.27, 2.28, 2.29 | 4 | 6955 | C |
| CVE-2022-44840 | `cu_tu` | `ee09083d9b78` | `d7d46994bb60` | 2.30 | 1 | 9042 | C |
| CVE-2022-44840 | `cu_tu` | `ee09083d9b78` | `de4e68f93eaf` | 2.31, 2.31.1, 2.32 | 3 | 9101 | C |
| CVE-2022-44840 | `cu_tu` | `ee09083d9b78` | `2c5654825f11` | 2.34, 2.35, 2.35.1, 2.36 | 4 | 9505 | C |
| CVE-2023-1972 | `private` | `1e357e0417b3` | `d3170974db29` | 2.35, 2.35.1, 2.36 | 3 | 1643 | C |
| CVE-2023-1972 | `private` | `1e357e0417b3` | `ff1a1a358ff3` | 2.38 | 1 | 1658 | C |
| CVE-2023-3618 | `fax3` | `69f106bcd708` | `ce8e0c086ba0` | 3.9.3, 3.9.4, 3.9.5, 3.9.6 | 4 | 1027 | C |
| CVE-2023-3618 | `fax3` | `69f106bcd708` | `fbde167d5d1d` | 4.0.0, 4.0.1, 4.0.2, 4.0.3, 4.0.4, 4.0.4beta, 4.0.5, 4.0.6, 4.0.7, 4.0.8, 4.0.9, 4.0.10, 4.1.0 | 13 | 1038 | C |
| CVE-2024-34459 | `xmlctx` | `d9b42ba06696` | `d9b42ba06696` | 2.9.0, 2.9.1, 2.9.2, 2.9.4 | 4 | 586 | M（同 ref，GDB 命中） |
| CVE-2025-5915 | `lzss` | `97714fa5b6a4` | `d150b4b287e9` | 3.4.0, 3.4.3, 3.5.0, 3.5.3 | 4 | 2881 | P（无 filter 路径） |
| CVE-2025-5915 | `parse_filter` | `97838f1f9d7e` | `MISSING` | 3.4.0, 3.4.3, 3.5.0, 3.5.3 | 4 | - | P（函数缺失） |
| CVE-2025-8176 | `hist` | `e5bff7a2a5e7` | `0106a16afd5c` | 3.9.3, 3.9.4, 3.9.5, 3.9.6, 4.0.0, 4.0.1, 4.0.2, 4.0.3, 4.0.4beta | 9 | 346 | M（搜索/状态） |
| CVE-2025-8176 | `hist` | `e5bff7a2a5e7` | `7b31319c1db4` | 4.0.4, 4.0.5, 4.0.6, 4.0.7, 4.0.8, 4.0.9, 4.0.10, 4.1.0 | 8 | 352 | M（搜索/状态） |
| CVE-2025-8176 | `hist` | `e5bff7a2a5e7` | `bee606af3607` | 4.2.0 | 1 | 359 | M（搜索/状态） |
| CVE-2025-8176 | `hist` | `e5bff7a2a5e7` | `5e5e33a1a4ee` | 4.3.0, 4.4.0 | 2 | 367 | M（搜索/状态） |
| CVE-2025-8176 | `hist` | `e5bff7a2a5e7` | `e5bff7a2a5e7` | 4.5.0, 4.5.1 | 2 | 384 | M（搜索/状态） |
| CVE-2025-8177 | `setrow` | `88c4ebf44ab0` | `a52b03dbc670` | 3.9.3, 3.9.4, 3.9.5, 3.9.6, 4.0.10, 4.1.0 | 6 | 472 | M（搜索/状态）；4.0.10/4.1.0 自动成功，3.9.3–3.9.6 no-match |
| CVE-2026-15184 | `next` | `f89c3d6f784e` | `2f9871960ded` | 0.12.4 | 1 | 1084 | P（0.13 前无该解引用） |
| CVE-2026-15184 | `next` | `f89c3d6f784e` | `515d67515674` | 0.12.5 | 1 | 1085 | P（0.13 前无该解引用） |
| CVE-2026-15520 | `decomp` | `b4c9aa49fd84` | `139fbab4a05c` | 0.12.4, 0.12.5 | 2 | 1706 | C |
| CVE-2026-15520 | `decomp` | `b4c9aa49fd84` | `811391d8a1cc` | 0.13, 0.13.3 | 2 | 1196 | C |
| CVE-2026-50811 | `vardesign` | `b32fca8190b0` | `45df941aa2ea` | 2.9.1, 2.10.4, 2.11.1, 2.12.1, 2.13.0 | 5 | 2883 | M（搜索/状态） |
| CVE-2026-50811 | `vardesign` | `b32fca8190b0` | `0adf46eb9b15` | 2.13.1, 2.13.2, 2.13.3 | 3 | 3268 | M（搜索/状态） |
| CVE-2026-86145 | `dfa` | `4fce639bc2a3` | `9040e9bed5af` | 10.00 | 1 | 373 | C |
| CVE-2026-86145 | `dfa` | `4fce639bc2a3` | `cf117df8bafd` | 10.20 | 1 | 375 | C |
| CVE-2026-86145 | `dfa` | `4fce639bc2a3` | `a6822a687426` | 10.30 | 1 | 375 | C |
| CVE-2026-9502 | `decomp` | `b4c9aa49fd84` | `139fbab4a05c` | 0.12.4, 0.12.5 | 2 | 1706 | C |
| CVE-2026-9502 | `decomp` | `b4c9aa49fd84` | `811391d8a1cc` | 0.13, 0.13.3 | 2 | 1196 | C |
| CVE-2026-9503 | `next` | `f89c3d6f784e` | `515d67515674` | 0.12.5 | 1 | 1085 | P（0.13 前无该解引用） |
| CVE-2026-9504 | `convtu` | `342b6ef011d7` | `53c78c7f035b` | 0.12.4, 0.12.5 | 2 | 2248 | C（旧函数） |
| CVE-2026-9504 | `convtu` | `342b6ef011d7` | `342b6ef011d7` | 0.13, 0.13.3 | 2 | 2726 | M/C（0.13.x 函数同 ref；读路径先拒绝） |
| CVE-2026-9605 | `readrc` | `875aa2a7be60` | `2f683e9da6be` | 0.12.4, 0.12.5 | 2 | 311 | M/C（旧函数） |
| CVE-2026-9605 | `readrc` | `875aa2a7be60` | `875aa2a7be60` | 0.13, 0.13.3 | 2 | 329 | M（0.13.x 同 ref） |

> 说明：`14152` 的 2.0 使用 `opj_compress.c` 的 `cinema_parameters`，2.0.1/2.1 使用 `j2k.c` 的 `opj_j2k_set_cinema_parameters`；`validate` 行是同一 `opj_j2k_encoding_validation` 的补充。`5915` 的 `parse_filter` 在 3.4.0–3.5.3 不存在，故为 `MISSING`。

---

## 11. C=68 的证据审计

需要更正一个表述：**68 个 C 不等于 68 个都逐版本做了动态条件验证**。  
这 68 是 B 表中按主因归为 C 的版本数；证据强度分三档：

| 证据档位 | 版本数 | CVE/版本 | 说明 |
|---|---:|---|---|
| 源码 + 代表版本实际运行 | 35 | 10270（4）、9572（1）、14152（3）、14164（3）、3575（7）、44840（14）、86145（3） | 每个版本都做了函数体/关键分支源码核对；实际复跑只覆盖代表版本（如 10270 的 3.9.5、14152/14164 的 2.1、3575 的 2.3.0、44840 的 2.24/2.25/2.36、86145 的 10.30），不是每版本都动态复跑 |
| 源码 + GDB/AFLGo 动态 | 16 | 1972（4）、15520（4）、9502（4）、9504（4） | 目标函数/行可达或崩溃在 NEAR/OTHER；条件冲突来自源码检查，动态没有在目标行打出崩溃 |
| 仅源码/代表版本，缺直接条件动态 | 17 | 3618（17） | `Fax3Encode` 存在，但无 AFLGo campaign；GDB 未命中 Fax3，loadImage/tile 门禁未逐版本复现。应改标为 **C/M provisional**，不能算已证实的条件冲突 |
| **合计** | **68** |  |  |

严格结论：

- **有源码级证据的：68/68**（都有对应函数/分支/hash 组）。
- **有代表版本动态证据的：51/68**（35 + 16）。
- **每个目标版本都有直接动态条件证据的：0/68**（当前流程没有对每个版本都实际复跑门禁/崩溃条件）。
- 其中 **3618 的 17 个版本证据最弱**，只是“函数存在 + GDB 未命中”，不足以证明是条件冲突，可能是触发/搜索（M）或目标路径差异。

因此文档中“C 类 68 个”应理解为：

> **68 个版本被归入条件冲突类；其中 51 个有源码+至少一个代表版本的动态证据，17 个（CVE-2023-3618）目前只有源码/日志级证据，属于 provisional C/M。**

这也是为什么 8177 的 targeted profile 会成功而旧 C 类没有：8177 的崩溃条件不是“分支门禁”，而是 `acc/area` 数值状态；仅靠 fork 点/源码标注 C 不能替代标签级构造。

---

## 12. 最终统计（2026-12-01，含 8177 targeted 结果）

口径：B 类原 23 个 CVE、149 个版本。8177 的 4 个版本（3.9.3、3.9.4、4.0.10、4.1.0）已由 targeted profile 复现同型 `setrow`/`cmap` global 越界，转为 MATCH 证据，因此不再计入 no-match。

最终 no-match：**145 个版本、23 个 CVE**（8177 仍有 3.9.5、3.9.6 两个版本未复现同型崩溃）。

### 12.1 严格统计

| 类别 | CVE 数 | 版本数 | 说明 |
|---|---:|---:|---|
| **漏洞不存在/特定路径不存在（P）** | 6 | 53 | 10268（7）、6851（17）、5915（4）、15184（2）、9503（1）、8176（22） |
| **条件冲突（C，有真实动态证据）** | 11 | 51 | 见 12.2 证据表；不含仅源码推断的 3618 |
| **变异方法/搜索问题（M）** | 7 | 41 | 10268（2，4.0.5/6）、14939（4）、34459（4）、8177（2）、50811（8）、9605（4）、3618（17） |
| **合计** | **23（10268 跨 P/M）** | **145** | 6+11+7=24，去重 10268 后为 23 个 CVE |

> 8176 判 P 的依据是：参考 4.7.0 的 UAF 依赖 `map_colortable` 的 `_TIFFfree(cell)`，目标 4.0.10/4.5.1 没有该 free；按参考 UAF 签名，目标不存在同一生命周期。若只按 NVD 文本而不看具体 UAF 生命周期，此项可暂标“待上游确认”。

### 12.2 条件冲突 51 个版本的证据

| CVE | 版本数 | 动态证据 | 类型 |
|---|---:|---|---|
| 10270 | 4 | 3.9.5 实际运行报 `MissingRequired: TileOffsets`；GDB/日志显示在 `TIFFFillStrip` 前被目录/tag 门禁拒绝 | 源码+实际运行 |
| 9572 | 1 | 2.0 实际运行报 `Stream too short`，未到 `imagetopnm` | 源码+实际运行 |
| 14152 | 3 | 2.1 实际运行报 `Number of resolutions is too high`；2.1.1 同命令崩溃；源码旧式 `1 << numresolutions` | 源码+实际运行 |
| 14164 | 3 | 同上，2.1 的 `opj_start_compress` 先被 resolution/tile 校验拒绝 | 源码+实际运行 |
| 3575 | 7 | 2.3.0 实际报 `Unknown progression order in COD marker`；源码/同函数对照 | 源码+实际运行（代表版本） |
| 44840 | 14 | 2.24 实际 program header 错误；2.25 越界 header；2.36 实际报 `Section is too small for 208 slots`；GDB 命中不崩 | 源码+实际运行 |
| 1972 | 4 | 源码 `s->size < extdynsize`/旧 alloc 检查；AFLGo 2.36 到目标行但无目标崩溃 | 源码+AFLGo/GDB |
| 15520 | 4 | 源码旧 `decompress_R2004_section`；GDB 命中函数，AFLGo target HIT 但无 crash | 源码+GDB/AFLGo |
| 86145 | 3 | 10.30 实际报 `error -52: nested recursion`；源码递归检查先于越界写 | 源码+实际运行 |
| 9502 | 4 | 源码旧解压边界；AFLGo target HIT 但无 crash | 源码+AFLGo |
| 9504 | 4 | 0.13.3 函数 hash 与参考相同；AFLGo target HIT，但崩溃在 NEAR 不是 target | 源码+AFLGo |
| **合计** | **51** |  |  |

### 12.3 不计入严格 C 的项

- **CVE-2023-3618（17 个版本）**：只有“`Fax3Encode` 存在 + GDB 未命中”，没有 AFLGo campaign，也没有逐版本实际复现门禁；不能算已证实条件冲突，归入 **M（provisional）**。
- 如果仍然沿用宽松口径，把 3618 算 C，则 C 为 **12 CVE / 68 版本**；严格证据口径为 **11 CVE / 51 版本**。

### 12.4 与主文档 C 类 53 个版本的区别

- 这里的 51/68 是 **B 类内部的 C 主因版本**；
- 主文档 C 类是“存在性证据不足”的 7 个 CVE / 53 个版本，两者不是同一集合。

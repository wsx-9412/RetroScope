# PoC 老版本同触发清单（严格口径）

本表收录：PoC 在**发现漏洞的版本**触发，且**该版本之前的所有已测版本都触发相同漏洞**
（不允许发现版本之前的触发区间内存在不触发版本）的 CVE。
这些 PoC 不满足跨版本 fork 分析的"老版本不触发"条件，从 `poc_run_commands.md` 主表剔除，单独备查。

判定标准与主表一致：同漏洞 = ASan 崩溃类型一致 + 最内层用户帧函数一致
（same_site/same_func）；同类型异点（函数不同）判为不同漏洞。
数据来源：`results/poc_samevuln/results.json`（103-CVE 同漏洞跨版本验证）；
严格口径筛选后保留 48 个条目（47 个 CVE + openjpeg issue879）。

环境: `ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1`
工作目录: `/home/ws/Desktop/RetroScope`

---

## binutils

工具: `binutils-versions/binutils-<ver>/build-asan/binutils/<tool>`
ld 类: `binutils-versions/binutils-<ver>/build-asan-ld/ld/ld-new`

### objdump/readelf — 老版本同漏洞触发（真实内存安全崩溃）

| CVE | 同漏洞版本 | 修复版本 | 命令 | 崩溃 |
|-----|-----------|----------|------|------|
| CVE-2017-6965 | 2.24-2.27 | 2.29+ | `readelf -w in/CVE-2017-6965` | heap-buffer-overflow byte_put_little_endian |
| CVE-2017-12448 | 2.24-2.28 | 2.30+ | `objdump -x in/CVE-2017-12448` | heap-use-after-free bfd_cache_close |
| CVE-2017-12450 | 2.24-2.28 | 2.30+ | `objdump -x in/CVE-2017-12450` | heap-buffer-overflow alpha_vms_object_p |
| CVE-2017-12451 | 2.24-2.28 | 2.30+ | `objdump -x in/CVE-2017-12451` | stack-buffer-overflow _bfd_xcoff_read_ar_hdr |
| CVE-2017-12453 | 2.24-2.28 | 2.30+ | `objdump -x in/CVE-2017-12453` | heap-buffer-overflow _bfd_vms_slurp_eeom |
| CVE-2017-12458 | 2.24-2.28 | 2.30+ | `objdump -x in/CVE-2017-12458` | heap-buffer-overflow nlm_swap_auxiliary_headers_in |
| CVE-2017-14130 | 2.24-2.28 | 2.30+ | `objdump -x in/CVE-2017-14130` | heap-buffer-overflow _bfd_elf_attr_strdup |
| CVE-2019-9077 | 2.24-2.31.1 | 2.34+ | `readelf -a in/CVE-2019-9077` | heap-buffer-overflow process_mips_specific |
| CVE-2021-45078 | 2.24-2.35.1 | 2.38+ | `objdump -g in/CVE-2021-45078` | heap-buffer-overflow finish_stab |

### objdump/readelf — 仅 ASan OOM（分配失败，非内存安全崩溃）

| CVE | 触发版本 | 命令 |
|-----|----------|------|
| CVE-2017-15996 | 2.24-2.28 | `readelf -w in/CVE-2017-15996` |
| CVE-2018-6323 | 2.24-2.31 | `objdump -x in/CVE-2018-6323` |
| CVE-2018-19931 | 2.24-2.31 | `objdump -x in/CVE-2018-19931` |
| CVE-2020-16599 | 2.24-2.31.1 | `objdump -s in/CVE-2020-16599` |

### objdump/readelf — 仅最老 2.24 触发

严格口径下无保留项。CVE-2018-17360、CVE-2018-18309、CVE-2018-20671 仅 2.24 触发，
不满足"发现版本之前全部已测版本触发"，见文末剔除清单。

### objdump/readelf — 2025-2026（部分版本 / SIGABRT，无 ASAN 报告）

严格口径下无保留项。CVE-2025-11081（仅 2.45）、CVE-2025-11839、CVE-2025-69645
（2.42 之前不触发）、CVE-2025-69652（触发区间有缺口）均不满足要求，见文末剔除清单。

### ld 类 2025-2026（ld-new）

| CVE | 触发版本 | 命令 |
|-----|----------|------|
| CVE-2025-11412 | 2.44-2.45 | `ld --gc-sections --no-print-gc-sections -w in/<poc>` |
| CVE-2025-11413 | 2.44-2.45 | `ld --gc-sections --no-print-gc-sections -w in/<poc>` |
| CVE-2025-11414 | 2.44-2.45 | `ld --gc-sections --no-print-gc-sections -w in/<poc>` |
| CVE-2025-11082 | 2.44-2.45 | `ld --gc-sections --no-print-gc-sections -w in/<poc>` |
| CVE-2025-11083 | 2.44-2.45 | `ld --version-exports-section symbol --shared in/<poc>` |
| CVE-2025-11840 | 2.44-2.45 | `ld --version-exports-section symbol --shared in/<poc>` |
| CVE-2025-11494 | 2.44-2.45 | `ld --version-exports-section symbol --shared in/<poc>` |
| CVE-2026-6846 | 2.44-2.45 | `ld -o /dev/null in/<poc>` |
| CVE-2026-15003 | 2.44-2.45 | `ld --gc-sections -o /dev/null in/<poc>` |
| CVE-2026-90801 | 2.44-2.47 | `ld --gc-sections -w in/<poc>` |
| CVE-2026-90802 | 2.44-2.47 | `ld -o /dev/null in/<poc>` |
| CVE-2026-90828 | 2.44-2.47 | `ld -r -o /dev/null in/<poc>` |
| CVE-2026-90829 | 2.44-2.47 | `ld -r -o /dev/null in/<poc>` |
| CVE-2026-90830 | 2.44-2.47 | `ld --shared -z now -o /dev/null in/<poc>` |
| CVE-2026-91779 | 2.44-2.47 | `ld -r -o /dev/null in/<poc>` |
| CVE-2026-91780 | 2.44-2.47 | `ld -o /dev/null in/<poc>` |
| CVE-2026-91781 | 2.44-2.47 | `ld -r -o /dev/null in/<poc>` |

严格口径剔除：CVE-2025-5244（仅 2.44）、CVE-2025-11495（仅 2.45）、
CVE-2026-90803 / CVE-2026-90831（2.44 不触发）、CVE-2026-91782（仅 2.44），见文末剔除清单。

---

## libxml2

工具: `libxml2-versions/libxml2-<ver>/xmllint`

| CVE | 同漏洞版本 | 不触发版本 | 命令 | 崩溃 |
|-----|-----------|-----------|------|------|
| CVE-2015-8710 | 2.9.0-2.9.2 | 2.9.4+ | `./build/h8710_2.9.1 in/CVE-2015-8710` | heap-buffer-overflow htmlCurrentChar |
| CVE-2017-9047 | 2.9.0-2.9.4 | 2.9.5+ | `xmllint --valid in/CVE-2017-9047` | stack-buffer-overflow xmlSnprintfElementContent |
| CVE-2017-7376 | 2.9.0-2.9.4 | 2.9.5+ | `xmllint --xinclude in/CVE-2017-7376`（需先启动 `build/redir_server.py`） | heap-buffer-overflow snprintf (nanohttp) |
| CVE-2024-56171 | 2.9.0-2.11.5 | 2.12.10+ | `xmllint --noout --schema <版本自带 test/schemas/bug322411_1.xsd> in/CVE-2024-56171` | heap-use-after-free xmlSchemaIDCFillNodeTables |
| CVE-2025-27113 | 2.9.0-2.10.4 | 2.12.10+ | `xmllint --walker --pattern '/child::info/.' in/CVE-2025-27113` | SEGV xmlPatMatch |
| CVE-2025-49794 | 2.9.14, 2.11.5, 2.13.6（全部） | — | `gcc -O1 -g -fsanitize=address -I<libxml2>/include in/CVE-2025-49794.c <libxml2>/.libs/libxml2.a -lz -lm -fsanitize=address -o /tmp/t && /tmp/t` | SEGV xmlSchematronFormatReport |
| CVE-2025-49796 | 2.9.14, 2.11.5, 2.13.6（全部） | — | 同上，`in/CVE-2025-49796.c` | SEGV xmlSchematronFormatReport |

严格口径剔除：CVE-2016-3627（2.9.1 同类型异点）、CVE-2017-9049（仅 2.9.4）、
CVE-2024-25062（仅 2.11.5），见文末剔除清单。

---

## giflib

工具: `giflib-versions/giflib-<ver>/util/<tool>`（5.1.8+ 在版本根目录）

| CVE | 同漏洞版本 | 不触发版本 | 命令 | 崩溃 |
|-----|-----------|-----------|------|------|
| CVE-2015-7555 | 4.1.6, 5.1.1 | 5.1.2+ | `giffix in/CVE-2015-7555` | heap-buffer-overflow (WRITE) |
| CVE-2024-45993 | 4.1.6-5.2.2 | 6.1.3 | `gif2rgb -o /tmp/o in/CVE-2024-45993` | heap-buffer-overflow DumpScreen2RGB |

严格口径剔除：CVE-2026-26740（4.1.6 不触发），见文末剔除清单。

---

## freetype

工具: harness 编译产物 `build/tf_<ver>` / `build/tv_<ver>`

严格口径下无保留项。CVE-2020-15999 因 2.8.1 为同类型异点（不同漏洞）被剔除，见文末剔除清单。

---

## openjpeg

工具: `openjpeg-versions/<ver>/bin/opj_decompress`

| CVE/Issue | 触发版本 | 不触发版本 | 命令 | 崩溃 |
|-----------|----------|-----------|------|------|
| issue879 | version.2.0-2.1（全部） | v2.3.0+ | `opj_decompress -i in/openjpeg/issue879/poc1.j2k -o /tmp/out.pgm`（zip 密码 `infected`） | SEGV opj_read_bytes_LE (cio.c:87) |

严格口径剔除：issue1221（含 2.0 与 2.3.x 两个不同漏洞，且 2.0.1-2.2.0 不触发）、
CVE-2025-50952（条目信息不全），见文末剔除清单。

---

## libtiff

严格口径下无保留项。CVE-2025-8177 在发现版本 4.7.0 之前存在 3.9.3-3.9.5、4.0.10、4.1.0
等不触发版本，触发区间不连续，已剔除，见文末剔除清单。

---

## libarchive

无。已下载 PoC 中：CVE-2025-5915 为版本敏感（3.4.0-3.5.3 不触发，已入主表）；
issue1276 (crash_file_1)、issue759 (62.crashes) 全版本不触发。

---

## libming

工具: `libming-versions/v<ver>/util/swftophp`

| CVE | 触发版本 | 不触发版本 | 命令 | 崩溃 |
|-----|----------|-----------|------|------|
| CVE-2018-8807 | 0.4.5-0.4.8 | 无（全部） | `libming-versions/v0.4.8/util/swftophp in/libming/CVE-2018-8807.swf >/dev/null` | heap-use-after-free decompileCALLFUNCTION (decompile.c:2864) |
| CVE-2017-11733 | 0.4.5-0.4.8 | 无（全部） | `libming-versions/v0.4.8/util/swftophp in/libming/CVE-2017-11733.swf >/dev/null` | SEGV stackswap (decompile.c:629) |

注: 0.4.5-0.4.8 均触发同一函数/同一崩溃类型；0.4.8 为最后发布版。

---

## swftools

工具: `swftools-versions/v<ver>/src/<tool>`

| CVE | 触发版本 | 不触发版本 | 命令 | 崩溃 |
|-----|----------|-----------|------|------|
| CVE-2021-42195 | 0.8.1, 0.9.0, 0.9.2 | 无（全部） | `swftools-versions/v0.9.2/src/swfdump in/swftools/CVE-2021-42195.swf >/dev/null` | heap-buffer-overflow handleEditText/printf_common |
| CVE-2021-42200 | 0.8.1, 0.9.0, 0.9.2 | 无（全部） | `swftools-versions/v0.9.2/src/swfdump in/swftools/CVE-2021-42200.swf >/dev/null` | SEGV main (swfdump.c) |
| CVE-2021-42199 | 0.8.1, 0.9.0, 0.9.2 | 无（全部） | `swftools-versions/v0.9.2/src/swfstrings in/swftools/CVE-2021-42199.swf >/dev/null` | heap-buffer-overflow swf_FontExtract_DefineTextCallback (swftext.c:508) |
| CVE-2021-42203 | 0.8.1, 0.9.0, 0.9.2 | 无（全部） | `swftools-versions/v0.9.2/src/swfstrings in/swftools/CVE-2021-42203.swf >/dev/null` | heap-buffer-overflow swf_FontExtract_DefineTextCallback (swftext.c:508) |
| CVE-2021-42204 | 0.8.1, 0.9.0, 0.9.2 | 无（全部） | `swftools-versions/v0.9.2/src/swfstrings in/swftools/CVE-2021-42204.swf >/dev/null` | heap-buffer-overflow swf_GetBits (rfxswf.c:213) |
| CVE-2021-42198 | 0.8.1, 0.9.0, 0.9.2 | 无（全部） | `swftools-versions/v0.9.2/src/swfdump in/swftools/CVE-2021-42198.swf >/dev/null` | SEGV swf_GetBits (rfxswf.c:213) |

注: CVE-2021-42203 公开描述为 heap-use-after-free；本地 ASan 在 0.8.1/0.9.0/0.9.2 均先报告同函数 heap-buffer-overflow (swftext.c:508)。
CVE-2021-42201 (`swf_GetD64`) 仅在 0.8.1/0.9.0 触发，0.9.2 不触发，未计入本表。

---

## 汇总

### 按原分类

| 项目 | CVE 数 | 触发版本数（去重） | CVE×版本 累计 |
|------|--------|--------------------|----------------|
| binutils objdump/readelf（真实崩溃） | 9 | 13 | 56 |
| binutils objdump/readelf（仅 OOM） | 4 | 9 | 30 |
| binutils objdump/readelf（仅 2.24） | 0 | 0 | 0 |
| binutils objdump/readelf（2025-2026） | 0 | 0 | 0 |
| binutils ld（2025-2026） | 17 | 3 | 42 |
| libxml2 | 7 | 15 | 44 |
| giflib | 2 | 9 | 11 |
| freetype | 0 | 0 | 0 |
| openjpeg | 1 | 5 | 5 |
| libtiff | 0 | 0 | 0 |
| libarchive | 0 | 0 | 0 |
| libming | 2 | 4 | 8 |
| swftools | 6 | 3 | 18 |

### 按项目（binutils 合并）

| 项目 | CVE 数 | 触发版本数（去重） | CVE×版本 累计 |
|------|--------|--------------------|----------------|
| binutils | 30 | 16 | 128 |
| libxml2 | 7 | 15 | 44 |
| giflib | 2 | 9 | 11 |
| freetype | 0 | 0 | 0 |
| openjpeg | 1 | 5 | 5 |
| libtiff | 0 | 0 | 0 |
| libarchive | 0 | 0 | 0 |
| libming | 2 | 4 | 8 |
| swftools | 6 | 3 | 18 |
| **合计** | **48** | **52** | **214** |

统计口径:

- 触发版本数（去重）: 该项目所有保留 CVE 的触发版本取并集后的版本个数；CVE×版本 累计: 各 CVE 触发版本数之和（同一版本被多个 CVE 触发会重复计）。
- 严格口径: 只保留"发现漏洞版本之前的所有已测版本都触发同一漏洞"的条目；发现版本之前存在任一不触发版本（含同类型异点/异类型）即剔除。
- binutils 合并行的触发版本数为全项目并集，不是各分类行简单相加。
- binutils 以实际参与测试的 22 个版本为全集（2.24-2.32、2.34-2.36、2.38、2.40-2.45、2.47；2.33/2.37/2.39/2.46 未测试/未构建），区间跨过这些版本时按实际版本数计。
- openjpeg 的 issue879 为 issue 编号，不是 CVE；CVE-2025-50952 条目信息不全，未计入统计。

## 严格口径剔除清单

| 项目 | 剔除的 CVE/Issue | 剔除原因 |
|------|------------------|----------|
| binutils objdump/readelf（真实崩溃） | CVE-2017-8392、CVE-2017-12454、CVE-2017-12455、CVE-2017-12456、CVE-2017-14529、CVE-2017-14729、CVE-2017-15225、CVE-2017-16832、CVE-2017-17080、CVE-2017-17121、CVE-2018-10372、CVE-2018-18605、CVE-2018-18606、CVE-2018-18607、CVE-2019-9075、CVE-2021-46174、CVE-2025-0840 | 发现版本之前存在旧版本不触发（2.24/2.25 异类型或同类型异点等） |
| binutils objdump/readelf（仅 OOM） | CVE-2017-16826、CVE-2017-17122、CVE-2018-1000876、CVE-2018-20002、CVE-2019-9073、CVE-2019-9076、CVE-2019-17450、CVE-2019-17451、CVE-2022-48063、CVE-2022-48064、CVE-2023-1972 | 发现版本之前存在旧版本不触发（2.24 异类型、区间缺口等） |
| binutils objdump/readelf（仅 2.24） | CVE-2018-17360、CVE-2018-18309、CVE-2018-20671 | 仅最老 2.24 触发，2.25-2.47 不触发，不具备"发现版本之前全部触发" |
| binutils objdump/readelf（2025-2026） | CVE-2025-11081、CVE-2025-11839、CVE-2025-69645、CVE-2025-69652 | 仅新版本触发，2.42 之前或区间内存在不触发版本 |
| binutils ld（2025-2026） | CVE-2025-5244、CVE-2025-11495、CVE-2026-90803、CVE-2026-90831、CVE-2026-91782 | 仅 2.44/2.45 触发；更老 ld 版本不触发或无更老已测版本 |
| libxml2 | CVE-2016-3627、CVE-2017-9049、CVE-2024-25062 | 2.9.1 同类型异点；仅 2.9.4 或 2.11.5 触发 |
| giflib | CVE-2026-26740 | 4.1.6 不触发 |
| freetype | CVE-2020-15999 | 2.8.1 同类型异点（不同漏洞） |
| openjpeg | issue1221、CVE-2025-50952 | issue1221 含两个不同漏洞且 2.0.1-2.2.0 不触发；CVE-2025-50952 条目信息不全 |
| libtiff | CVE-2025-8177 | 4.7.0 之前 3.9.3-3.9.5、4.0.10、4.1.0 不触发，触发区间不连续 |

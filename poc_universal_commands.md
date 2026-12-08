# PoC 老版本同触发清单（实测：严格 + 最老 1-2 版本豁免）

本表基于**实际执行复验**：对文档条目在其项目的所有可用版本上运行原命令，
用 `trace_fork_offsets.py::compare_crash_signatures` 判定是否同一漏洞
（ASan 类型一致 + 最内层用户帧函数一致；同类型异点/异类型均判为不同漏洞）。

- 严格口径：发现版本之前的所有可执行旧版本都触发同一漏洞。
- 宽松口径：发现版本之前，仅最老 1-2 个已测版本不触发同一漏洞，
  其余旧版本直到发现版本全部触发，且至少有一个旧版本触发。
  用于吸收“漏洞特性尚未引入”的最老版本（如 giflib 4.1.6 无 GCB API）。

两者都计入“实测通过”；汇总中分别标注严格 37 / 宽松 23。
发现版本本身也计入“实测同漏洞版本”。

数据来源：`results/reverify_doc/results.json`、`results/reverify_doc/supp_results.json`、
`results/reverify_doc/4979x_results.json`、`results/reverify_doc/giflib_26740_manual.json`、
`results/reverify_missing/results.json`、`results/reverify_doc/summary.txt`；
lame/audiofile 逐版本结果见 `results/lame_audiofile_poc/results.json`，
CVE-2017-6838 的 UBSan 结果见 `results/lame_audiofile_poc/ubsan_6838.txt`。

环境: `ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1`
工作目录: `/home/ws/Desktop/RetroScope`

结果概览：统计通过 69 个条目（实测严格 37 + 实测宽松 24 + 按文档记录 8）；
仅 OOM（无 ASan 内存错误签名）15 个；参考版本不可触发（PoC/CVE 不匹配）3 个；
旧版本不满足 24 个；未验证 3 个（PoC 不可获取）；lame 重构 PoC 1 个（不计入严格/宽松）。
libming/swftools 因缺二进制未实测，按旧文档记录计入。

---

## binutils

工具: `binutils-versions/binutils-<ver>/build-asan/binutils/<tool>`
ld 类: `binutils-versions/binutils-<ver>/build-asan-ld/ld/ld-new`

### objdump/readelf — 实测通过（发现版本之前的全部旧版本同漏洞）

| CVE | 发现版本 | 实测同漏洞版本（含发现版本） | 命令 | 实测崩溃 |
|-----|----------|------------------------------|------|----------|
| CVE-2017-6965 | 2.28 | 2.24-2.28 | `readelf -w in/CVE-2017-6965` | heap-buffer-overflow byte_put_little_endian |
| CVE-2017-12448 | 2.29 | 2.24-2.29 | `objdump -x in/CVE-2017-12448` | heap-use-after-free bfd_cache_close |
| CVE-2017-12450 | 2.29 | 2.24-2.29 | `objdump -x in/CVE-2017-12450` | heap-buffer-overflow cache_bread_1（公告函数 alpha_vms_object_p） |
| CVE-2017-12451 | 2.29 | 2.24-2.29 | `objdump -x in/CVE-2017-12451` | stack-buffer-overflow _bfd_xcoff_read_ar_hdr |
| CVE-2017-12453 | 2.29 | 2.24-2.29 | `objdump -x in/CVE-2017-12453` | heap-buffer-overflow bfd_getl32（公告函数 _bfd_vms_slurp_eeom） |
| CVE-2017-12458 | 2.29 | 2.24-2.29 | `objdump -x in/CVE-2017-12458` | heap-buffer-overflow nlm_swap_auxiliary_headers_in |
| CVE-2017-14130 | 2.29 | 2.24-2.29 | `objdump -x in/CVE-2017-14130` | heap-buffer-overflow _bfd_elf_attr_strdup（公告函数 display_object_bfd） |
| CVE-2019-9077 | 2.32 | 2.24-2.32（含 2.31.1） | `readelf -a in/CVE-2019-9077` | heap-buffer-overflow process_mips_specific |
| CVE-2021-45078 | 2.36 | 2.24-2.36（含 2.31.1、2.35.1） | `objdump -g in/CVE-2021-45078` | heap-buffer-overflow finish_stab |

### objdump/readelf — 宽松通过（仅最老 1-2 个版本不触发）

| CVE | 发现版本 | 实测同漏洞版本（含发现版本） | 最老不触发版本 | 命令 | 实测崩溃 |
|-----|----------|------------------------------|----------------|------|----------|
| CVE-2017-8392 | 2.28 | 2.25-2.28 | 2.24 | `objdump -S in/CVE-2017-8392` | heap-buffer-overflow bfd_getl32 |
| CVE-2017-12454 | 2.29 | 2.25-2.29 | 2.24 | `objdump -x in/CVE-2017-12454` | SEGV _bfd_vms_slurp_egsd |
| CVE-2017-12455 | 2.29 | 2.25-2.29 | 2.24 | `objdump -x in/CVE-2017-12455` | heap-buffer-overflow evax_bfd_print_emh |
| CVE-2017-12456 | 2.29 | 2.25-2.29 | 2.24 | `objdump -x -g in/CVE-2017-12456` | heap-buffer-overflow read_symbol_stabs_debugging_info |
| CVE-2017-14529 | 2.29 | 2.25-2.29 | 2.24 | `objdump -x in/CVE-2017-14529` | heap-buffer-overflow bfd_getl16 |
| CVE-2017-14729 | 2.29 | 2.25-2.29 | 2.24 | `objdump -x in/CVE-2017-14729` | heap-buffer-overflow bfd_getl16 |
| CVE-2017-15225 | 2.29 | 2.26-2.29 | 2.24, 2.25 | `readelf -w in/CVE-2017-15225` | heap-buffer-overflow get_line_filename_and_dirname |
| CVE-2017-16832 | 2.29 | 2.26-2.29 | 2.24, 2.25 | `objdump -x in/CVE-2017-16832` | heap-buffer-overflow bfd_getl32 |
| CVE-2017-17080 | 2.29 | 2.25-2.29 | 2.24 | `objdump -x in/CVE-2017-17080` | heap-buffer-overflow bfd_getl32 |
| CVE-2017-17121 | 2.29 | 2.25-2.29 | 2.24 | `objdump -g in/CVE-2017-17121` | SEGV bfd_getl32 |
| CVE-2018-10372 | 2.30 | 2.26-2.30 | 2.24, 2.25 | `readelf -w in/CVE-2018-10372` | heap-buffer-overflow process_cu_tu_index |
| CVE-2018-18605 | 2.29 | 2.26-2.29 | 2.24, 2.25 | `readelf -w in/CVE-2018-18605` | heap-buffer-overflow get_line_filename_and_dirname |
| CVE-2018-18606 | 2.29 | 2.26-2.29 | 2.24, 2.25 | `readelf -w in/CVE-2018-18606` | heap-buffer-overflow get_line_filename_and_dirname |
| CVE-2018-18607 | 2.29 | 2.26-2.29 | 2.24, 2.25 | `readelf -w in/CVE-2018-18607` | heap-buffer-overflow get_line_filename_and_dirname |
| CVE-2021-46174 | 2.36 | 2.25-2.36 | 2.24 | `objdump -g in/CVE-2021-46174` | heap-buffer-overflow bfd_getl32 |
| CVE-2025-0840 | 2.43 | 2.25-2.43 | 2.24 | `objdump --insn-width 64 -d in/CVE-2025-0840` | stack-buffer-overflow disassemble_bytes |

注：CVE-2019-9075 的最老 3 个版本（2.24-2.26）均不同漏洞，超出“最老 1-2 个”豁免范围，仍不通过。

### objdump/readelf — 仅 ASan OOM（无内存错误签名，不参与同漏洞统计）

实测参考版本只触发 ASan `allocator`/OOM，`extract_crash_signature` 返回空，
因此不能按“同一内存安全漏洞”计数；旧版本的崩溃/信号也不能与 OOM 参考比较。

| CVE | 参考版本 | 实测结论 | 命令 |
|-----|----------|----------|------|
| CVE-2017-15996 | 2.29 | 仅 OOM | `readelf -w in/CVE-2017-15996` |
| CVE-2017-16826 | 2.29 | 仅 OOM | `objdump -r in/CVE-2017-16826` |
| CVE-2017-17122 | 2.28 | 仅 OOM | `objdump -r in/CVE-2017-17122` |
| CVE-2018-6323 | 2.31.1 | 仅 OOM | `objdump -x in/CVE-2018-6323` |
| CVE-2018-1000876 | 2.34 | 仅 OOM | `objdump -d in/CVE-2018-1000876` |
| CVE-2018-19931 | 2.31.1 | 仅 OOM | `objdump -x in/CVE-2018-19931` |
| CVE-2018-20002 | 2.32 | 仅 OOM | `objdump -s in/CVE-2018-20002` |
| CVE-2019-9073 | 2.32 | 仅 OOM | `objdump -x in/CVE-2019-9073` |
| CVE-2019-9076 | 2.34 | 仅 OOM | `objdump -x in/CVE-2019-9076` |
| CVE-2019-17450 | 2.34 | 仅 OOM | `objdump -g in/CVE-2019-17450` |
| CVE-2019-17451 | 2.34 | 仅 OOM | `objdump -g in/CVE-2019-17451` |
| CVE-2020-16599 | 2.32 | 仅 OOM | `objdump -s in/CVE-2020-16599` |
| CVE-2022-48063 | 2.38 | 仅 OOM | `objdump -g in/CVE-2022-48063` |
| CVE-2022-48064 | 2.32 | 仅 OOM | `objdump -s in/CVE-2022-48064` |
| CVE-2023-1972 | 2.32 | 仅 OOM | `objdump -x in/CVE-2023-1972` |

### objdump/readelf — 实测不满足严格口径

- CVE-2018-17360、CVE-2018-18309、CVE-2018-20671：公告发现/受影响版本为 2.31/2.31.1（修复 2.32），
  但实测 2.31/2.31.1 **完全不触发**；只有 2.24 出现 `bfd_getb32` 崩溃，且三个不同格式的 PoC 都在同一位置崩溃，
  属于更老版本上的通用/其他崩溃。按“PoC 必须先在发现版本触发”这一前提，这三条属于 **PoC/CVE 不匹配**。
- 2025-2026：CVE-2025-11081（仅 2.45）、CVE-2025-11839 / CVE-2025-69645（参考版本及旧版本仅 SIGABRT，无 ASan 报告）、CVE-2025-69652（旧版本不触发同一 SEGV）。
- CVE-2025-0840：2.25-2.42 同漏洞，但 2.24 异类型，严格口径不通过。
- 其余 2.24/2.25 异类型或同类型异点条目：见文末剔除清单。

### ld 类（ld-new）— 实测通过

| CVE | 发现版本 | 实测同漏洞版本（含发现版本） | 命令 | 实测崩溃 |
|-----|----------|------------------------------|------|----------|
| CVE-2025-11412 | 2.45 | 2.44, 2.45 | `ld --gc-sections --no-print-gc-sections -w in/<poc>` | SEGV bfd_elf_gc_record_vtentry |
| CVE-2025-11413 | 2.45 | 2.44, 2.45 | `ld --gc-sections --no-print-gc-sections -w in/<poc>` | SEGV bfd_elf_gc_record_vtentry |
| CVE-2025-11082 | 2.45 | 2.44, 2.45 | `ld --gc-sections --no-print-gc-sections -w in/<poc>` | heap-buffer-overflow _bfd_elf_parse_eh_frame |
| CVE-2025-11083 | 2.45 | 2.44, 2.45 | `ld --version-exports-section symbol --shared in/<poc>` | heap-buffer-overflow cache_bwrite |
| CVE-2025-11840 | 2.45 | 2.44, 2.45 | `ld --version-exports-section symbol --shared in/<poc>` | SEGV fprintf |
| CVE-2025-11494 | 2.45 | 2.44, 2.45 | `ld --version-exports-section symbol --shared in/<poc>` | SEGV _bfd_elf_write_section_eh_frame |
| CVE-2026-6846 | 2.45 | 2.44, 2.45 | `ld -o /dev/null in/<poc>` | heap-buffer-overflow xcoff_link_add_symbols |
| CVE-2026-15003 | 2.45 | 2.44, 2.45 | `ld --gc-sections -o /dev/null in/<poc>` | heap-buffer-overflow bfd_getb32 |
| CVE-2026-90802 | 2.47 | 2.44, 2.45, 2.47 | `ld -o /dev/null in/<poc>` | SEGV bfd_putl64 |
| CVE-2026-90828 | 2.47 | 2.44, 2.45, 2.47 | `ld -r -o /dev/null in/<poc>` | SEGV elf_orphan_compatible |
| CVE-2026-90829 | 2.47 | 2.44, 2.45, 2.47 | `ld -r -o /dev/null in/<poc>` | SEGV bfd_elf_set_group_contents |
| CVE-2026-91779 | 2.47 | 2.44, 2.45, 2.47 | `ld -r -o /dev/null in/<poc>` | SEGV _bfd_elf_eh_frame_section_offset |
| CVE-2026-91780 | 2.47 | 2.44, 2.45, 2.47 | `ld -o /dev/null in/<poc>` | SEGV elf_link_add_object_symbols |
| CVE-2026-91781 | 2.47 | 2.44, 2.45, 2.47 | `ld -r -o /dev/null in/<poc>` | SEGV elf_x86_64_common_section_index |

### ld 类 — 宽松通过（仅最老 1 个版本不触发）

| CVE | 发现版本 | 实测同漏洞版本（含发现版本） | 最老不触发版本 | 命令 | 实测崩溃 |
|-----|----------|------------------------------|----------------|------|----------|
| CVE-2026-90801 | 2.47 | 2.45, 2.47 | 2.44 | `ld --gc-sections -w in/<poc>` | heap-buffer-overflow cache_bwrite |
| CVE-2026-90803 | 2.47 | 2.45, 2.47 | 2.44 | `ld -o /dev/null in/<poc>` | heap-buffer-overflow elf_x86_64_relocate_section |
| CVE-2026-90831 | 2.47 | 2.45, 2.47 | 2.44 | `ld --version-exports-section symbol --shared -o /dev/null in/<poc>` | SEGV _bfd_elf_strtab_delref |

ld 实测不通过：CVE-2025-5244（仅 2.44，无更老 ld 版本）、CVE-2025-11414（仅 2.44 且为同类型异点，无旧版本同漏洞）、
CVE-2025-11495（仅 2.45 触发，2.44 no_crash）、CVE-2026-90830（2.44/2.45 均同类型异点，无旧版本同漏洞）、
CVE-2026-91782（仅 2.44，无更老 ld 版本）。

---

## libxml2

工具: `libxml2-versions/libxml2-<ver>/xmllint`

| CVE | 发现版本 | 实测同漏洞版本（含发现版本） | 命令 | 实测崩溃 |
|-----|----------|------------------------------|------|----------|
| CVE-2015-8710 | 2.9.1 | 2.9.0, 2.9.1, 2.9.2 | `./build/h8710_2.9.1 in/CVE-2015-8710` | heap-buffer-overflow htmlCurrentChar |
| CVE-2017-9047 | 2.9.4 | 2.9.0, 2.9.1, 2.9.2, 2.9.4 | `xmllint --valid in/CVE-2017-9047` | stack-buffer-overflow xmlSnprintfElementContent |
| CVE-2017-7376 | 2.9.4 | 2.9.0, 2.9.1, 2.9.2, 2.9.4 | `xmllint --xinclude in/CVE-2017-7376`（需先启动 `build/redir_server.py`） | heap-buffer-overflow xmlNanoHTTPMethodRedir |
| CVE-2024-56171 | 2.11.5 | 2.9.0, 2.9.1, 2.9.2, 2.9.4, 2.9.5, 2.9.7, 2.9.8, 2.9.9, 2.9.10, 2.9.11, 2.9.12, 2.9.14, 2.10.4, 2.11.5 | `xmllint --noout --schema <schema> in/CVE-2024-56171` | heap-use-after-free xmlSchemaIDCFillNodeTables |
| CVE-2025-27113 | 2.11.5 | 2.9.0, 2.9.1, 2.9.2, 2.9.4, 2.9.5, 2.9.7, 2.9.8, 2.9.9, 2.9.10, 2.9.11, 2.9.12, 2.9.14, 2.10.4, 2.11.5 | `xmllint --walker --pattern '/child::info/.' in/CVE-2025-27113` | SEGV xmlPatMatch |
| CVE-2025-49794 | 2.11.5 | 2.9.0-2.13.6（全部 16 个有静态库版本） | `gcc ... in/CVE-2025-49794.c <libxml2>/.libs/libxml2.a ... && /tmp/t` | SEGV xmlSchematronFormatReport |
| CVE-2025-49796 | 2.11.5 | 2.9.0-2.13.6（全部 16 个有静态库版本） | 同上，`in/CVE-2025-49796.c` | SEGV xmlSchematronFormatReport |

### libxml2 — 宽松通过（仅最老 1 个版本不触发）

| CVE | 发现版本 | 实测同漏洞版本（含发现版本） | 最老不触发版本 | 命令 | 实测崩溃 |
|-----|----------|------------------------------|----------------|------|----------|
| CVE-2016-3627 | 2.9.2 | 2.9.1, 2.9.2 | 2.9.0 | `xmllint --valid --recover in/CVE-2016-3627` | stack-overflow xmlStrndup |

- CVE-2024-56171：2.9.10 / 2.9.14 原版缺 `test/schemas/bug322411_1.xsd`，复验时改用 2.9.0 的同一 schema；
  两版均触发 `heap-use-after-free xmlSchemaIDCFillNodeTables`，缺口已补齐。
- CVE-2025-49794 / 49796：已为所有有静态库的版本重新编译 harness 并运行；2.14.5 起不再触发（fix 后）。
- 实测不通过：CVE-2017-9049（仅 2.9.4）、CVE-2024-25062（仅 2.11.5）。

---

## giflib

工具: `giflib-versions/giflib-<ver>/util/<tool>`（5.1.8+ 在版本根目录）

| CVE | 发现版本 | 实测同漏洞版本（含发现版本） | 命令 | 实测崩溃 |
|-----|----------|------------------------------|------|----------|
| CVE-2015-7555 | 5.1.1 | 4.1.6, 5.1.1 | `giffix in/CVE-2015-7555` | heap-buffer-overflow main |
| CVE-2024-45993 | 5.2.1 | 4.1.6, 5.1.1, 5.1.2, 5.1.4, 5.1.7, 5.1.8, 5.1.9, 5.2.1, 5.2.2 | `gif2rgb -o /tmp/o in/CVE-2024-45993` | heap-buffer-overflow DumpScreen2RGB |
| CVE-2026-26740 | 5.2.1 | 5.1.1, 5.1.2, 5.1.4, 5.1.7, 5.1.8, 5.1.9, 5.2.1, 5.2.2 | `giftool -d 1 < in/CVE-2026-26740` | heap-buffer-overflow EGifGCBToExtension |

CVE-2026-26740 说明：4.1.6 无 `giftool`，且其 `gif_lib.h`/`egif_lib.c` 中不存在
`EGifGCBToExtension`/`GraphicsControlBlock`，即漏洞特性尚未引入，属于“不适用”而非“漏触发”。
5.1.1-5.2.2 所有含 giftool 的版本均触发同一漏洞；5.1.7-5.1.9 原缺 giftool 二进制，
复验时用同版本 libgif 编译补测（结果见 `results/reverify_doc/giflib_26740_manual.json`）。

---

## freetype

实测无保留项。CVE-2020-15999：2.5.5、2.6.5、2.7.1 同漏洞，但 2.8.1 为同类型异点
（不同崩溃点），发现版本 2.9.1 之前并非全部同漏洞，剔除。

---

## openjpeg

工具: `openjpeg-versions/<ver>/bin/opj_decompress`

| Issue | 发现版本 | 实测同漏洞版本（含发现版本） | 命令 | 实测崩溃 |
|-------|----------|------------------------------|------|----------|
| issue879 | 2.1.2 | version.2.0, version.2.0.1, version.2.1, version.2.1.1, version.2.1.2 | `opj_decompress -i in/openjpeg/issue879/poc1.j2k -o /tmp/out.pgm` | SEGV opj_read_bytes_LE |

实测不通过：issue1221。以 2.3.1 为参考时，只有 2.3.0/2.3.1 同漏洞；2.0 是同类型异点
（另一个漏洞），2.0.1-2.2.0 均 no_crash，严格口径不通过。

---

## libtiff

实测无保留项。CVE-2025-8177：参考 4.7.0 之前的 3.9.3-3.9.6、4.0.9、4.0.10、4.1.0 均 no_crash，
触发区间不连续；4.6.0 缺 thumbnail 构建。已剔除。

---

## libarchive

无。已下载 PoC 中：CVE-2025-5915 为版本敏感（3.4.0-3.5.3 不触发，已入主表）；
issue1276 (crash_file_1)、issue759 (62.crashes) 全版本不触发。

---

## lame

工具: `lame-versions/lame-<ver>/frontend/lame`（ASan 构建；3.97、3.98.2、3.98.4、3.99-3.99.5 共 9 个版本）。
MP3 输入使用 `.mp3` 后缀以进入 mpglib 解码路径；命令均为
`lame -f -V 9 <poc> /dev/null`，环境同上。

### 实测通过（严格）

| CVE | 发现版本 | 实测同漏洞版本（含发现版本） | 命令 | 实测崩溃 |
|-----|----------|------------------------------|------|----------|
| CVE-2017-9870 | 3.99.5 | 3.97-3.99.5 | `./lame-versions/lame-<ver>/frontend/lame -f -V 9 in/lame/CVE-2017-9870.mp3 /dev/null` | global-buffer-overflow III_i_stereo |
| CVE-2017-11720 | 3.99.5 | 3.97-3.99.5 | `./lame-versions/lame-<ver>/frontend/lame -f -V 9 in/lame/CVE-2017-11720.wav /dev/null` | FPE parse_wave_header |

### 实测通过（宽松）

| CVE | 发现版本 | 实测同漏洞版本（含发现版本） | 最老不触发版本 | 命令 | 实测崩溃 |
|-----|----------|------------------------------|----------------|------|----------|
| CVE-2017-9869 | 3.99.5 | 3.98.2-3.99.5 | 3.97 | `./lame-versions/lame-<ver>/frontend/lame -f -V 9 in/lame/CVE-2017-9869.mp3 /dev/null` | global-buffer-overflow II_step_one |
| CVE-2017-9412 | 3.99.5 | 3.98.2-3.99.5 | 3.97 | `./lame-versions/lame-<ver>/frontend/lame -f -V 9 in/lame/CVE-2017-9412.wav /dev/null` | stack-buffer-underflow unpack_read_samples |

- CVE-2017-9869：3.98.2/3.98.4 同函数 `II_step_one`（`layer2.c:88/101`），3.99-3.99.5 同点 `layer2.c:144`。
- CVE-2017-9412：3.98.2-3.99.4 同函数 `unpack_read_samples`，3.99.5 同点 `get_audio.c:1205`。

### 未通过严格/宽松（仅发现版本或相邻版本同漏洞）

| CVE | 实测同漏洞版本（含发现版本） | 命令 | 实测崩溃 | 说明 |
|-----|------------------------------|------|----------|------|
| CVE-2017-9871 | 3.99-3.99.5 | `lame -f -V 9 in/lame/CVE-2017-9871.mp3 /dev/null` | stack-buffer-overflow III_i_stereo | 3.99-3.99.4 同函数同点，仅 ASan 类型为 global-buffer-overflow（CVE-specific 类型等价后判为 same_site）；3.97-3.98.4 不触发 |
| CVE-2017-9872 | 3.99-3.99.5 | `lame -f -V 9 in/lame/CVE-2017-9872.mp3 /dev/null` | stack-buffer-overflow III_dequantize_sample | 3.99-3.99.4 同函数同点，仅 ASan 类型为 global-buffer-overflow（CVE-specific 类型等价后判为 same_site）；3.97-3.98.4 不触发 |

- 逐版本复核（测试口径）：CVE-2017-9871/9872 在 3.99-3.99.4 的崩溃点仍为 `III_i_stereo` / `III_dequantize_sample`，但 ASan 类型是 global-buffer-overflow，不是参考版本的 stack-buffer-overflow，因此按“类型一致 + 最内层用户帧一致”判为不同漏洞。

### PoC 不可获取（未验证）

| CVE | NVD 指向 | 原因 |
|-----|----------|------|
| CVE-2017-13712 | https://sourceforge.net/p/lame/bugs/472/ | 该 bug 无 PoC 附件，只给出代码片段；`gfp == NULL` 只能由 API 误用触发，CLI 文件输入不可达 |
| CVE-2017-15018 | https://sourceforge.net/p/lame/bugs/480/ | 附件 `n000003` 在 SourceForge；直连/公共代理均返回 522/408，无法下载原 PoC |
| CVE-2017-15019 | https://sourceforge.net/p/lame/bugs/477/ | bug 477 附件同受 SourceForge 阻断（522），无法下载原 PoC |

### 重构 PoC（未计入严格/宽松）

CVE-2017-8419 的原始附件为 `lame_stack_corruption_poc.wav`（bug 458），SourceForge 不可达。
按 bug 描述构造了负 channel 数的 WAV（`in/lame/CVE-2017-8419-reconstructed.wav`）：
3.97-3.99.5 全部触发 `stack-buffer-underflow unpack_read_samples`（`get_audio.c:1205`），
说明该路径在各版本存在；但该文件不是 NVD 原附件，故不纳入统计。
（CVE-2017-15045/15046 已按用户提供清单验证，本文不再重复。）

---

## audiofile

工具: `audiofile-versions/audiofile-<ver>/sfcommands/{sfinfo,sfconvert}`。
为统一比较，0.2.7-0.3.6 均已用 ASan 重新构建：
`make distclean; CFLAGS='-g -O0 -fsanitize=address -fno-omit-frame-pointer -Wno-error' CXXFLAGS='-g -O0 -fsanitize=address -fno-omit-frame-pointer -Wno-error -fpermissive' LDFLAGS='-fsanitize=address' ./configure --disable-docs; make -C libaudiofile; make -C sfcommands`。
CVE-2017-6838 的 UBSan 结果来自同样源码的 `-fsanitize=undefined -fno-sanitize-recover=all` 构建。

### 实测通过（严格）

| CVE | 发现版本 | 实测同漏洞版本（含发现版本） | 命令 | 实测崩溃 |
|-----|----------|------------------------------|------|----------|
| CVE-2017-6830 | 0.3.6 | 0.2.7-0.3.6 | `./audiofile-versions/audiofile-<ver>/sfcommands/sfconvert in/audiofile/CVE-2017-6830 /tmp/out.aiff format aiff` | heap-buffer-overflow alaw2linear_buf |

- 0.2.7 的崩溃函数为 `alaw2linear_buf`（`g711.c:73`），0.3.0-0.3.4 为 `G711.cpp:57`，0.3.5/0.3.6 为 `G711.cpp:54`；同函数同类型。

### 实测通过（宽松）

| CVE | 发现版本 | 实测同漏洞版本（含发现版本） | 最老不触发版本 | 命令 | 实测崩溃 |
|-----|----------|------------------------------|----------------|------|----------|
| CVE-2017-6838 | 0.3.6 | 0.3.0-0.3.6 | 0.2.7 | 以 UBSan 重新编译后：`<ubsan-build>/sfcommands/sfconvert in/audiofile/CVE-2017-6838 /tmp/out.aiff format aiff` | UBSan signed integer overflow at `sfconvert.c`（copyaudiodata 的 `malloc(frameCount * frameSize)`） |
| CVE-2017-6833 | 0.3.6 | 0.3.0-0.3.6 | 0.2.7 | `./audiofile-versions/audiofile-<ver>/sfcommands/sfconvert in/audiofile/CVE-2017-6833 /tmp/out.aiff format aiff` | FPE BlockCodec::runPull()（0.3.0-0.3.5 同 divide-by-zero 的 MSADPCM::runPull，按 CVE-specific 等价） |

- CVE-2017-6838 的 ASan-only 构建不会给出内存错误签名，需按上方构建说明把 CFLAGS/CXXFLAGS/LDFLAGS 改为 `-fsanitize=undefined -fno-sanitize-recover=all` 重新编译。
- 0.2.7 报 `WAVE file data format 0xfffe not currently supported`，即 WAVE_FORMAT_EXTENSIBLE 特性尚未引入，属“不适用”；0.3.0-0.3.5 与 0.3.6 均为同一处有符号整数溢出（行号 286/289/320/327 随版本变化）。
- 逐版本原始输出：`results/lame_audiofile_poc/ubsan_6838.txt`。
- CVE-2017-6833：0.3.6 将 MSADPCM 的 runPull 合并进 BlockCodec::runPull；0.3.0-0.3.5 在 MSADPCM::runPull 触发同一 `block_align=0` 除零，已加入 CVE-specific 崩溃函数等价（`BlockCodec::runPull` ~ `MSADPCM::runPull`）；0.2.7 正常处理、不触发。

### 未通过严格/宽松（仅发现版本或相邻版本同漏洞）

| CVE | 实测同漏洞版本（含发现版本） | 命令 | 实测崩溃 | 说明 |
|-----|------------------------------|------|----------|------|
| CVE-2017-6827 | 0.3.5, 0.3.6 | `./audiofile-versions/audiofile-<ver>/sfcommands/sfinfo in/audiofile/CVE-2017-6827` | heap-buffer-overflow MSADPCM::initializeCoefficients | 0.2.7-0.3.4 同为 heap-buffer-overflow，但最内层帧为 `WAVEFile::parseFormat`/`ParseFormat`，不同点 |
| CVE-2017-6828 | 0.3.5, 0.3.6 | `./audiofile-versions/audiofile-<ver>/sfcommands/sfinfo in/audiofile/CVE-2017-6828` | heap-buffer-overflow FilePOSIX::read | 0.2.7-0.3.4 同为 heap-buffer-overflow，但最内层帧为 `WAVEFile::parseFormat`/`ParseFormat`，不同点 |
| CVE-2017-6829 | 0.3.5, 0.3.6 | `./audiofile-versions/audiofile-<ver>/sfcommands/sfconvert in/audiofile/CVE-2017-6829 /tmp/out.aiff format aiff` | global-buffer-overflow decodeSample | 0.2.7-0.3.4 同为 global-buffer-overflow，但最内层帧为 `_af_adpcm_decoder`，不同点 |
| CVE-2017-6837 | 0.3.5, 0.3.6 | `./audiofile-versions/audiofile-<ver>/sfcommands/sfconvert in/audiofile/CVE-2017-6837 /tmp/out.aiff format aiff` | heap-buffer-overflow MSADPCM::initializeCoefficients | ASan 构建上该 PoC 先触发 MSADPCM 系数越界；CVE 公告的 UBSan `WAVE.cpp` 下标越界在当前 GCC UBSan 构建上未先报告（运行先 SIGSEGV）。0.2.7-0.3.4 同为 heap-buffer-overflow 但异点 |
| CVE-2018-13440 | 0.3.6 | `./audiofile-versions/audiofile-<ver>/sfcommands/sfconvert in/audiofile/CVE-2018-13440 /tmp/out.aiff format aiff` | SEGV ModuleState::setup | 0.2.7-0.3.5 不触发；参考运行偶发 ASan OOM（大分配），重跑后为同一 SEGV |
| CVE-2019-13147 | 0.3.5, 0.3.6 | `./audiofile-versions/audiofile-<ver>/sfcommands/sfconvert in/audiofile/CVE-2019-13147 /tmp/out.aiff format aiff` | SEGV ulaw2linear_buf | 0.3.0-0.3.4 不触发，0.2.7 为 heap-buffer-overflow `initfilemods`（同类型异点）；与旧文档结论一致 |
| CVE-2025-50950 | 0.3.6 | `./audiofile-versions/audiofile-<ver>/sfcommands/sfconvert in/audiofile/CVE-2025-50950 /tmp/out.aiff format aiff` | SEGV ModuleState::setup | CVE 公告发现版本为 0.3.7，但当前只有到 0.3.6；0.3.6 同函数同点触发，0.2.7-0.3.5 不触发 |

### 说明

- PoC 来源：CVE-2017-6827/6828/6829/6830/6833/6837/6838 来自 `asarubbo/poc` 的 00136/00135/00183/00184/00187/00191/00192；CVE-2018-13440 来自 mpruett/audiofile issue #49 的 `poc.zip`；CVE-2019-13147 来自 issue #54 的 `poc.zip`；CVE-2025-50950 来自 issue #66 的 `poc_file.zip`。
- CVE-2017-6838 的 PoC 在 ASan-only 构建上只有超大分配/OOM 提示，因此同漏洞判定改用 UBSan 签名（同一 `sfconvert.c` 的有符号整数溢出），并在 `results/lame_audiofile_poc/ubsan_6838.txt` 保留逐版本输出。
- CVE-2017-6837 的 ASan 签名与公告函数（WAVE.cpp 下标越界）不一致，本文把它归入“未通过严格/宽松”，只记录 0.3.5/0.3.6 的同点触发。

---

## libming（按文档记录统计；未复验：缺二进制）

`libming-versions` 当前为失效软链（指向不存在的 `../libming-pilot`），无法执行复验。
按旧文档记录计入统计：2 个 CVE，发现版本取 0.4.8，每个触发 0.4.5-0.4.8 共 4 个版本；CVE×版本 8，去重版本 4。

| CVE | 文档触发版本（计入统计） | 命令 | 崩溃 |
|-----|--------------|------|------|
| CVE-2018-8807 | 0.4.5-0.4.8 | `libming-versions/v0.4.8/util/swftophp in/libming/CVE-2018-8807.swf >/dev/null` | heap-use-after-free decompileCALLFUNCTION (decompile.c:2864) |
| CVE-2017-11733 | 0.4.5-0.4.8 | `libming-versions/v0.4.8/util/swftophp in/libming/CVE-2017-11733.swf >/dev/null` | SEGV stackswap (decompile.c:629) |

---

## swftools（按文档记录统计；未复验：缺二进制）

`swftools-versions` 当前为失效软链（指向不存在的 `../swf-pilot/versions`），无法执行复验。
按旧文档记录计入统计：6 个 CVE，发现版本取 0.9.2，每个触发 0.8.1/0.9.0/0.9.2 共 3 个版本；
CVE×版本 18，去重版本 3。

| CVE | 文档触发版本（计入统计） | 命令 | 崩溃 |
|-----|--------------|------|------|
| CVE-2021-42195 | 0.8.1, 0.9.0, 0.9.2 | `swftools-versions/v0.9.2/src/swfdump in/swftools/CVE-2021-42195.swf >/dev/null` | heap-buffer-overflow handleEditText/printf_common |
| CVE-2021-42200 | 0.8.1, 0.9.0, 0.9.2 | `swftools-versions/v0.9.2/src/swfdump in/swftools/CVE-2021-42200.swf >/dev/null` | SEGV main (swfdump.c) |
| CVE-2021-42199 | 0.8.1, 0.9.0, 0.9.2 | `swftools-versions/v0.9.2/src/swfstrings in/swftools/CVE-2021-42199.swf >/dev/null` | heap-buffer-overflow swf_FontExtract_DefineTextCallback (swftext.c:508) |
| CVE-2021-42203 | 0.8.1, 0.9.0, 0.9.2 | `swftools-versions/v0.9.2/src/swfstrings in/swftools/CVE-2021-42203.swf >/dev/null` | heap-buffer-overflow swf_FontExtract_DefineTextCallback (swftext.c:508) |
| CVE-2021-42204 | 0.8.1, 0.9.0, 0.9.2 | `swftools-versions/v0.9.2/src/swfstrings in/swftools/CVE-2021-42204.swf >/dev/null` | heap-buffer-overflow swf_GetBits (rfxswf.c:213) |
| CVE-2021-42198 | 0.8.1, 0.9.0, 0.9.2 | `swftools-versions/v0.9.2/src/swfdump in/swftools/CVE-2021-42198.swf >/dev/null` | SEGV swf_GetBits (rfxswf.c:213) |

---

## 汇总（实测 + 文档记录）

| 项目 | 统计条目数 | 触发版本数（去重，含发现版本） | CVE×版本 累计 |
|------|------------|--------------------------------|----------------|
| binutils（objdump/readelf + ld） | 42 | 22 | 200 |
| libxml2 | 8 | 16 | 73 |
| giflib | 3 | 9 | 19 |
| freetype | 0 | 0 | 0 |
| openjpeg | 1 | 5 | 5 |
| libtiff | 0 | 0 | 0 |
| libarchive | 0 | 0 | 0 |
| lame | 4 | 9 | 34 |
| audiofile | 3 | 8 | 22 |
| libming（文档记录） | 2 | 4 | 8 |
| swftools（文档记录） | 6 | 3 | 18 |
| **合计（实测 + 文档记录）** | **69** | **76** | **379** |

分类统计（原始文档 95 个条目 + 新增 lame/audiofile 20 个 = 115）：

| 分类 | 数量 | 说明 |
|------|------|------|
| 实测通过严格口径 | 37 | 原 34 + lame 2（CVE-2017-9870、11720）+ audiofile 1（CVE-2017-6830） |
| 实测通过宽松口径 | 24 | 原 20 + lame 2（CVE-2017-9869、9412）+ audiofile 2（CVE-2017-6838、6833） |
| 按文档记录（未复验） | 8 | libming 2 + swftools 6，沿用旧文档记录计入统计 |
| 仅 ASan OOM | 15 | 参考版本无 ASan 内存错误签名，不参与同漏洞统计 |
| 参考版本不可触发（PoC/CVE 不匹配） | 3 | 公告发现版本上完全不触发，不能作为该 CVE 的有效 PoC |
| 旧版本不满足 | 24 | 原 15 + lame 2（9871/9872）+ audiofile 7（6827/6828/6829/6837/2018-13440/2019-13147/2025-50950） |
| 未验证（PoC 不可获取） | 3 | lame CVE-2017-13712、CVE-2017-15018、CVE-2017-15019 |
| 重构 PoC（不计入严格/宽松） | 1 | lame CVE-2017-8419（原始 SourceForge 附件不可达） |
| **合计** | **115** | |

统计口径:

- 触发版本数（去重）: 该项目所有计入统计的 CVE 的同漏洞版本并集（含发现版本）；
  CVE×版本累计: 各 CVE 触发版本数之和（同一版本被多个 CVE 触发会重复计）。
- 严格口径: 只保留"发现版本之前的所有可执行旧版本都触发同一漏洞"的条目。
- 宽松口径: 发现版本之前仅最老 1-2 个已测版本不触发，其余旧版本全部同漏洞，
  且至少一个旧版本同漏洞；用于吸收漏洞特性尚未引入的最老版本。
- 汇总的“统计条目数”包含：实测严格 37 + 实测宽松 23 + 按文档记录 8。
- lame/audiofile 只把通过严格/宽松口径的条目计入上表；仅发现版本或相邻版本同漏洞的 10 个条目列入“旧版本不满足”；3 个 PoC 不可获取条目单列。
- libming/swftools 缺二进制，未执行实测；触发版本与计数沿用旧文档记录，仍计入总汇总。
- binutils 合并行的触发版本数为全项目并集，不是各分类行简单相加。
- binutils 已补建 2.41、2.42、2.43、2.44、2.45、2.47 的 ASan objdump/readelf；
  2.46 源码缺失，未测试。2.33/2.37/2.39 未构建。
- openjpeg 的 issue879 为 issue 编号，不是 CVE。

## 参考版本不可触发清单（3，PoC/CVE 不匹配）

| CVE | 公告发现/受影响版本 | 实测结果 |
|-----|--------------------|----------|
| CVE-2018-17360 | 2.31（修复 2.32） | 2.31/2.31.1 不触发；仅 2.24 触发 `bfd_getb32` stack-buffer-overflow（非同一漏洞） |
| CVE-2018-18309 | 2.31（修复 2.32；Red Hat 称仅 mainline 2.31.51 快照可复现） | 2.31/2.31.1 不触发；仅 2.24 触发同一 `bfd_getb32` 崩溃 |
| CVE-2018-20671 | through 2.31.1（修复 2.32） | 2.31.1 不触发；仅 2.24 触发同一 `bfd_getb32` 崩溃 |

注：2.24 的 `bfd_getb32` 崩溃在三个不同格式输入和所有 objdump 参数下都出现，
属于更老版本上的通用/其他崩溃，不能作为这三个 CVE 的有效证据。

## 旧版本不满足清单（24）

| 项目 | 剔除的 CVE/Issue | 实测原因 |
|------|------------------|----------|
| binutils objdump/readelf | CVE-2019-9075 | 最老 3 个版本（2.24-2.26）均同类型异点，超出最老 1-2 豁免 |
| binutils objdump/readelf（2025-2026） | CVE-2025-11081、CVE-2025-11839、CVE-2025-69645、CVE-2025-69652 | 仅新版本触发；或仅 SIGABRT、无 ASan 报告 |
| binutils ld | CVE-2025-5244、CVE-2025-11414、CVE-2025-11495、CVE-2026-90830、CVE-2026-91782 | 仅 2.44/2.45 触发；旧版本同类型异点、no_crash，或无旧版本同漏洞 |
| libxml2 | CVE-2017-9049、CVE-2024-25062 | 仅 2.9.4 或 2.11.5 触发，无旧版本同漏洞 |
| freetype | CVE-2020-15999 | 2.8.1（紧邻发现版本的旧版本）同类型异点，非最老前缀 |
| openjpeg | issue1221 | 2.3.0/2.3.1 同漏洞；2.0 为同类型异点，2.0.1-2.2.0 no_crash |
| libtiff | CVE-2025-8177 | 3.9.3-3.9.6、4.0.9、4.0.10、4.1.0 no_crash；4.6.0 缺构建 |
| lame | CVE-2017-9871、CVE-2017-9872 | 3.99-3.99.5 同函数同点（类型等价后）；3.97-3.98.4 不触发 |
| audiofile | CVE-2017-6827、CVE-2017-6828、CVE-2017-6829、CVE-2017-6837、CVE-2019-13147 | 只有 0.3.5-0.3.6 同漏洞；更老版本为同类型异点或不触发 |
| audiofile | CVE-2018-13440、CVE-2025-50950 | 只有 0.3.6 同漏洞；没有更老版本同漏洞（2025-50950 的 0.3.7 参考版本不可用；0.2.7-0.3.4 不支持 ima4） |

## 未验证清单（3，PoC 不可获取）

| 项目 | CVE | 原因 |
|------|-----|------|
| lame | CVE-2017-13712 | sourceforge bug 472 无附件；NULL `gfp` 只能由 API 误用触发，CLI 文件输入不可达 |
| lame | CVE-2017-15018 | sourceforge bug 480 附件 `n000003`；直连/公共代理均返回 522/408，无法下载原 PoC |
| lame | CVE-2017-15019 | sourceforge bug 477 附件；直连/公共代理返回 522，无法下载原 PoC |

## 重构 PoC 清单（1，不计入严格/宽松）

| 项目 | CVE | 说明 |
|------|-----|------|
| lame | CVE-2017-8419 | 原始附件 `lame_stack_corruption_poc.wav` 不可达；按 bug 描述构造负 channel WAV，3.97-3.99.5 均触发 `stack-buffer-underflow unpack_read_samples`，仅作路径存在性参考 |

## 按文档记录统计清单（8，未复验）

以下条目因缺二进制未实测，已按旧文档记录计入上方汇总：libming 2 个（CVE×版本 8）、
swftools 6 个（CVE×版本 18）。

| 项目 | 条目 | 原因 |
|------|------|------|
| libming | CVE-2018-8807、CVE-2017-11733 | `libming-versions` 失效软链，无二进制 |
| swftools | CVE-2021-42195、CVE-2021-42200、CVE-2021-42199、CVE-2021-42203、CVE-2021-42204、CVE-2021-42198 | `swftools-versions` 失效软链，无二进制 |

# AFLGo 运行结果复核：no-match CVE 再审查

日期：2026-11-30  
数据源：
- `/home/ws/Desktop/fuzz/results/aflgo-multi/`
- `/home/ws/Desktop/fuzz/verify_aflgo_crashes.py`
- `/home/ws/Desktop/fuzz/analysis/crash_verify.tsv`：AFLGo 崩溃回放，`TARGET/NEAR/SAME_FILE/OTHER`
- `/home/ws/Desktop/fuzz/analysis/reach_final.tsv`：AFLGo 种子/替代种子是否到达目标行
- `/home/ws/Desktop/fuzz/analysis/poc_all_pairs_classify.tsv`：原始 PoC 的 `A/A+/B1/B2/SKIP` 分类
- `/home/ws/Desktop/RetroScope/b_class_no_match_source_analysis.md`：目标版本函数体 hash 与源码结论

## 0. 判定口径

AFLGo 结果与源码结论分开看：

| 记号 | 含义 |
|---|---|
| `TARGET` | AFLGo 崩溃回放时，崩溃点正好是目标行 |
| `NEAR` | 崩溃在同一文件目标行 ±30 行，但不是目标行 |
| `SAME_FILE/OTHER` | 崩溃在同文件其他位置/其他文件 |
| `HIT` | AFLGo 种子或替代种子到达目标行，但没有目标行崩溃 |
| `FLAG_GATED` | 原始命令的选项先触发 assert/错误；去掉选项后才到达目标行 |
| A | 原始 PoC 到达目标函数/行，但不崩 |
| B1 | 原始 PoC 没到达目标，正常/报错退出 |
| B2 | 原始 PoC 在到达目标前崩溃 |

复核后采用四类：

1. **VULN_ABSENT**：目标版本不存在该漏洞行为/完整路径；AFLGo 可能到达普通函数，但没有目标崩溃。
2. **CONDITION**：路径/函数存在，但目标版本的检查、格式、命令行或 assert 使目标条件冲突。
3. **TRIGGER_UNSATISFIED**：目标行可达、源码与参考相同或相近，但 AFLGo/原始变异仍不能生成触发崩溃的输入。
4. **AFLGO_TARGET_CRASH**：AFLGo 已在目标行打出崩溃，漏洞存在，应作为 MATCH 证据。

---

## 1. 结论摘要

### 1.1 最重要的结论

- **AFLGo crash 回放中，唯一 `TARGET` 命中是 `CVE-2016-10269` 的 4.0.6**：7 个崩溃在 `tif_unix.c:340`。
- 但 **4.0.6 不是当前 r3 no-match 版本**；当前 `CVE-2016-10269` 的 no-match 是 3.9.3–3.9.6，源码仍显示 PixarLog 路径缺失。
- **当前 r3 no-match 版本中，没有任何 pair 被 AFLGo 打出 TARGET 崩溃**。因此 AFLGo 没有把当前 no-match 的某个版本直接改判为 MATCH；它主要改变了“为什么没崩”的判断。
- AFLGo 证明很多 no-match 的目标行/函数是 **可达的**（例如 `CVE-2016-10270 3.9.6`、`CVE-2016-9572 2.0`、`CVE-2017-5505 1.900.21`、`CVE-2025-5915 3.4.0`、`CVE-2025-8176 4.1.0`）。因此不能简单说“目标行不可达”。
- 但对其中一部分，**源码证明 AFLGo 到达的是普通路径，不是漏洞行为**：
  - `CVE-2017-5505`、`CVE-2017-6851`：1.900.25 才引入对应行为；
  - `CVE-2025-5915`：3.4–3.5.3 没有 `parse_filter`；
  - `CVE-2026-15184`、`CVE-2026-9503`：0.12.x 没有 0.13 的 `next_obj->supertype` 解引用；
  - `CVE-2016-10269` 3.9.x：没有 PixarLog 路径；
  - `CVE-2026-23865`：目标早于 NVD 的 2.13.2 引入点；
  - `CVE-2025-26623`、`CVE-2025-48071`：NVD 明确早于受影响范围。

### 1.2 分类统计（按 CVE 主因，含混合版本）

| 类别 | CVE |
|---|---|
| **VULN_ABSENT** | `CVE-2016-10268`（3.9.3–4.0.4beta）、`CVE-2016-10269`（3.9.x）、`CVE-2017-14151`、`CVE-2017-5505`、`CVE-2017-6851`、`CVE-2025-26623`、`CVE-2025-48071`、`CVE-2025-5915`、`CVE-2026-15184`、`CVE-2026-23865`、`CVE-2026-9503` |
| **CONDITION** | `CVE-2016-10270`、`CVE-2016-9572`、`CVE-2017-14152`、`CVE-2017-14164`、`CVE-2017-7597`、`CVE-2022-33034`、`CVE-2022-44840`、`CVE-2023-1972`、`CVE-2023-3618`、`CVE-2026-86145`、`CVE-2026-9500`、`CVE-2026-9502`、`issue1620`、`issue908` |
| **TRIGGER_UNSATISFIED** | `CVE-2016-10268`（4.0.5/6）、`CVE-2017-14939`（命令/守卫混合）、`CVE-2017-9750`、`CVE-2017-9872`、`CVE-2018-18088`、`CVE-2021-3575`、`CVE-2024-34459`、`CVE-2025-8176`、`CVE-2025-8177`、`CVE-2026-50811`、`CVE-2026-9504`、`CVE-2026-9605` |
| **AFLGO_TARGET_CRASH（当前 no-match 之外）** | `CVE-2016-10269` 4.0.6；`CVE-2016-10270` 4.0.x 的原始 PoC A+；`CVE-2017-14152/14164` 2.1.1/2.1.2 的 baseline A+；`CVE-2017-5505/6851` 1.900.25+ 的 baseline A+；`CVE-2017-9750` 2.26/27 的 baseline A+ |

> `CVE-2017-14939`、`CVE-2026-9504`、`CVE-2026-15520` 等属于“条件 + 触发困难”混合，表中按主因放在最合适一类，正文说明次要因。

---

## 2. 全表：当前 no-match CVE 与 AFLGo 结果

`当前 no-match 版本` 包含 r3 的 `NO_MATCH`，以及少量 `TIMEOUT/ERROR`；`AFLGo 目标` 是该 CVE 唯一被 AFLGo 跑的版本，不代表该 CVE 所有版本都被 AFLGo 跑过。

| CVE | 当前 no-match 版本 | AFLGo 目标 | 目标行 | AFLGo 崩溃复核 | 当前版本原 PoC 类 | 复核结论 |
|---|---|---|---|---|---|---|
| CVE-2016-10268 | 3.9.3, 3.9.4, 3.9.5, 3.9.6, 4.0.0, 4.0.1, 4.0.10, 4.0.2, 4.0.3, 4.0.4, 4.0.4beta, 4.0.5, 4.0.6, 4.0.8, 4.0.9, 4.1.0 | 4.0.6 | tif_unix.c:94 | OTHER:5 | A:12 | P（3.9.3–4.0.4beta，单次 write，无循环崩溃点）；M（4.0.5/6，代码同参考） |
| CVE-2016-10269 | 3.9.3, 3.9.4, 3.9.5, 3.9.6 | 4.0.6 | tif_unix.c:340 | NEAR:1, OTHER:50, **TARGET:7** | A:4 | P（3.9.x PixarLog 路径缺失）；4.0.6 的 TARGET 属已有 MATCH/基线崩溃证据，不救 3.9.x |
| CVE-2016-10270 | 3.9.3, 3.9.4, 3.9.5, 3.9.6 | 3.9.6 | tif_read.c:267 | OTHER:125 | A:4 | C（3.9.x tile/tag 门禁；AFLGo 目标行 HIT，但 125 次崩溃全在 OTHER） |
| CVE-2016-9572 | 2.0 | 2.0 | convert.c:1897 | 无 campaign 崩溃 | A:1 | C（2.0 解码器先报 Stream too short；AFLGo 目标行 HIT 但无 crash） |
| CVE-2017-14151 | 2.0, 2.0.1, 2.1 | 2.1 | mqc.c:206 | 无 campaign 崩溃 | B1:3 | P/完整调用链缺失（目标 opj_mqc_byteout 可达，但缺 allocate_data；AFLGo 无 crash） |
| CVE-2017-14152 | 2.0, 2.0.1, 2.1 | 2.1 | cio.c:58 | 无 campaign 崩溃 | A:3 | C/FLAG_GATED（`-cinema4K/-n` 触发 assert；去掉才到 cio） |
| CVE-2017-14164 | 2.0, 2.0.1, 2.1 | 2.1 | cio.c:58 | 无 campaign 崩溃 | A:3 | C/FLAG_GATED（`-cinema2K` 等触发 assert） |
| CVE-2017-14939 | 2.24, 2.25, 2.26, 2.27 | 2.26 | dwarf2.c:566 | OTHER:3 | B1:4 | M/C（命令选项不兼容；FLAG_GATED；2.26/27 已有 read_1_byte 检查） |
| CVE-2017-5505 | 1.900.8–1.900.24（17 个） | 1.900.21 | jas_seq.c:366 | BLANK:1, OTHER:41 | A:17 | P（1.900.25 才引入行为；AFLGo 目标行 HIT 但无 crash） |
| CVE-2017-6851 | 1.900.8–1.900.24（17 个） | 1.900.21 | jas_seq.c:226 | BLANK:1, OTHER:26 | A:2, B1:15 | P（1.900.25 才引入索引/触发行为；AFLGo HIT/B1 均无 crash） |
| CVE-2017-7597 | 3.9.3–4.0.6（12 个） | 4.0.6 | tif_swab.c:288 | OTHER:20 | A:12 | C（目标行可达；20 次崩溃全在 OTHER） |
| CVE-2017-9750 | 2.25 | 2.25 | rx-decode.opc:217 | OTHER:21 | A:1 | M/C（timeout；目标行 HIT 但无 target crash；2.26/27 才 A+） |
| CVE-2017-9872 | 3.97, 3.98.2, 3.98.4 | 3.98.2 | layer3.c:670 | SAME_FILE:74 | SKIP:3 | M/C（timeout；崩溃均在 SAME_FILE，不在目标行） |
| CVE-2018-18088 | 2.0–2.2.0（6 个） | 2.1 | convert.c:1964 | 无 campaign 崩溃 | B1:6 | M（AFLGo 用替代种子到目标行，但无 target crash；源码函数同参考） |
| CVE-2021-3575 | 2.0–2.3.0（7 个） | 2.3.0 | color.c:253 | 无 campaign 崩溃 | A:7 | M（AFLGo 用 gen420 到目标行，但无 target crash；2.3.0 sycc 同参考） |
| CVE-2022-33034 | 0.12.4 | 0.12.4 | decode_r2007.c:225 | BLANK:2, OTHER:16 | SKIP:1 | C（dst_size 守卫；AFLGo 目标行 HIT，但崩溃在 OTHER） |
| CVE-2022-44840 | 2.24–2.36（14 个） | 2.36 | readelf.c:798 | 无 campaign 崩溃 | A:9, B1:5 | C（2.24–2.28 B1；2.29–2.36 A；目标行 HIT 但无 crash；nslots/大小检查） |
| CVE-2023-1972 | 2.25–2.38（14 个） | 2.36 | elf.c:1645 | 无 campaign 崩溃 | A:14 | C（目标行 HIT 但无 crash；.dynamic 大小/旧 alloc 检查） |
| CVE-2023-3618 | 3.9.3–4.1.0（17 个） | 无 campaign | - | 无 campaign 崩溃 | NO_ROW:17 | C/M（无 AFLGo；Fax3 存在，loadImage/tile 门禁） |
| CVE-2024-34459 | 2.9.0–2.9.4（4 个） | 2.9.4 | xmllint.c:592 | 无 campaign 崩溃 | A:4 | M（target HIT；xmlHTMLPrintFileContext 同参考；无 target crash） |
| CVE-2025-26623 | 0.27.7 | 0.27.7 | tiffcomposite_int.cpp:885 | 无 campaign 崩溃 | SKIP:1 | P（NVD 明确 <0.28 不受影响；AFLGo 目标行 HIT 无 crash） |
| CVE-2025-48071 | 3.2.12 | 3.2.12 | internal_zip.c:149 | 无 campaign 崩溃 | SKIP:1 | P（versionStart=3.3.0；FLAG_GATED `-c` 才到 interleave，仍无 crash） |
| CVE-2025-5915 | 3.4.0, 3.4.3, 3.5.0, 3.5.3 | 3.4.0 | archive_read_support_format_rar.c:2883 | 无 campaign 崩溃 | B1:4 | P（无 parse_filter；AFLGo 只到正常 LZSS，无 target crash） |
| CVE-2025-8176 | 3.9.3–4.5.1（22 个） | 4.1.0 | tiffmedian.c:822 | 无 campaign 崩溃 | A:20, B1:2 | M（target HIT；get_histogram 仍 break；20 A/2 B1） |
| CVE-2025-8177 | 3.9.3–4.1.0（6 个） | 无 campaign | - | 无 campaign 崩溃 | NO_ROW:6 | M（无 AFLGo；setrow 同参考；无 target crash） |
| CVE-2026-15184 | 0.12.4, 0.12.5 | 0.12.5 | dwg.c:1088 | 无 campaign 崩溃 | SKIP:2 | P（0.12 无 next_obj->supertype 解引用；AFLGo HIT 无 crash） |
| CVE-2026-15520 | 0.12.4, 0.12.5, 0.13, 0.13.3 | 0.13.3 | decode.c:1197 | 无 campaign 崩溃 | SKIP:4 | C（旧 decompress_R2004_section；HIT 无 crash） |
| CVE-2026-23865 | 2.8.1–2.13.0（6 个） | 2.13.0 | ttgxvar.c:999 | 无 campaign 崩溃 | A:5, B1:1 | P（<2.13.2 不受影响；AFLGo 2.13.0 HIT 无 crash） |
| CVE-2026-50811 | 2.8.1–2.13.3（9 个） | 2.13.3 | ttgxvar.c:3240 | 无 campaign 崩溃 | A:1, NO_ROW:8 | M（2.13.3 target HIT A；无 crash；其余版本无 AFLGo） |
| CVE-2026-86145 | 10.00, 10.20, 10.30 | 10.30 | pcre2_dfa_match.c:381 | BLANK:2, NEAR:39 | B2:2, SKIP:1 | C（recursion -52；39 次崩溃在 NEAR，不在 target） |
| CVE-2026-9500 | 0.12.4–0.13.4（5 个） | 0.13.4 | decode.c:1981 | BLANK:1, OTHER:17, SAME_FILE:3 | SKIP:5 | C（target HIT；崩溃在 OTHER/SAME_FILE） |
| CVE-2026-9502 | 0.12.4, 0.12.5, 0.13, 0.13.3 | 0.13.3 | decode.c:1197 | 无 campaign 崩溃 | SKIP:4 | C（旧 decomp；HIT 无 crash） |
| CVE-2026-9503 | 0.12.4, 0.12.5 | 0.12.5 | dwg.c:1088 | 无 campaign 崩溃 | SKIP:2 | P（0.12 无 next_obj 解引用；HIT 无 crash） |
| CVE-2026-9504 | 0.12.4, 0.12.5, 0.13, 0.13.3 | 0.13.3 | bits.c:2738 | BLANK:1, NEAR:21 | SKIP:4 | C/M（0.13.3 函数同参考；21 次崩溃在 NEAR） |
| CVE-2026-9605 | 0.12.4, 0.12.5, 0.13, 0.13.3 | 0.13.3 | bits.c:333 | OTHER:1 | SKIP:4 | M（0.13.3 同参考；HIT；1 次崩溃在 OTHER） |
| issue1620 | 2.0–2.5.2（12 个） | 2.0 | j2k.c:4163 | 无 campaign 崩溃 | A:12 | C/M（A 全版本；target HIT 无 crash） |
| issue908 | 2.0 | 2.0 | convert.c:1893 | 无 campaign 崩溃 | A:1 | C/M（A；target HIT 无 crash） |

---

## 3. 分类解释

### 3.1 VULN_ABSENT：AFLGo 到达“普通函数”，但没有到达/触发漏洞行为

这些项的 AFLGo 目标行虽然 HIT，但源码表明目标行只是普通路径；参考漏洞依赖的函数/类型/格式在目标版本不存在。

| CVE/版本 | 源码证据 | AFLGo 证据 |
|---|---|---|
| `CVE-2016-10268` 3.9.3、4.0.0–4.0.4beta | `tif_unix.c` 的 `_tiffWriteProc` 是单次 `write`，没有参考 4.0.7 的循环崩溃行 | 该 CVE 的 AFLGo campaign 只跑 4.0.6；4.0.6 才与参考同循环 |
| `CVE-2016-10269` 3.9.x | 3.9.x 缺 PixarLog 解码→写路径；AFLGo 目标行 `_TIFFmemcpy` 是通用调用 | `poc_all_pairs` 当前版本 A；AFLGo TARGET 只出现在 4.0.6 |
| `CVE-2017-14151` 2.0/2.0.1/2.1 | 缺 `opj_tcd_code_block_enc_allocate_data`，完整调用链不成立；`opj_mqc_byteout` 只是末端函数 | AFLGo 用 goldenears.bmp 到达 `mqc.c:206`，但无目标崩溃 |
| `CVE-2017-5505` 1.900.8–1.900.24 | 漏洞行为 1.900.25 才引入；目标函数 `jas_matrix_asl` 只是存在 | AFLGo 1.900.21 到达 `jas_seq.c:366`，但无 crash；1.900.25/26 才 A+ |
| `CVE-2017-6851` 1.900.8–1.900.24 | 1.900.25 引入 `jas_matind_t` 索引行为；旧版本无该触发行为 | AFLGo 1.900.21 到达 `jas_seq.c:226`，但无 crash；B1/A 混合 |
| `CVE-2025-26623` 0.27.7 | NVD 明确 `<0.28.0` 不受影响；0.27.7 无 0.28 的 composite 重写 | AFLGo 0.27.7 HIT 但无 target crash |
| `CVE-2025-48071` 3.2.12 | NVD `versionStart=3.3.0`；3.2.12 是严格检查旧实现 | AFLGo 必须加 `-c` 才到 `interleave`，仍无 crash |
| `CVE-2025-5915` 3.4.0–3.5.3 | 无 `parse_filter`/`run_filters`；实际报 `Parsing filters is unsupported` | AFLGo 用普通 `small_archive.rar` 到 `copy_from_lzss_window`，但无 filter 路径 |
| `CVE-2026-15184` 0.12.4/0.12.5 | 0.12.x 无 `next_obj->supertype` 解引用；0.13 才引入 | AFLGo 0.12.5 HIT `dwg.c:1088` 无 crash；0.13.4 才崩 |
| `CVE-2026-23865` 2.8.1–2.13.0 | NVD 受影响起点为 2.13.2；2.13.0 之前无该变体路径 | AFLGo 2.13.0 HIT 但无 crash；2.8.1 B1 |
| `CVE-2026-9503` 0.12.4/0.12.5 | 同 15184，0.12.x 无 0.13 的 `next_obj` 解引用 | AFLGo 0.12.5 HIT 无 crash |

> 关键点：AFLGo 的 `HIT` 只说明“种子到了这个源码行”，不说明“到了漏洞行为”。上述项必须结合目标源码，不能仅凭 HIT 判为漏洞存在。

### 3.2 CONDITION：目标行可达，但条件/门禁/命令行冲突

| CVE/版本 | 条件冲突 | AFLGo 证据 |
|---|---|---|
| `CVE-2016-10270` 3.9.x | 3.9.x 在 `TIFFFillStrip` 前被 tile/tag/StripByteCounts 目录门禁拒绝；实际 3.9.5 报 `MissingRequired: TileOffsets` | AFLGo 3.9.6 目标行 HIT，但 125 次崩溃全部 OTHER |
| `CVE-2016-9572` 2.0 | 2.0 解码器先报 `Stream too short`，到不了 `imagetopnm` 的参考崩溃行 | AFLGo 2.0 目标行 HIT，但无 crash |
| `CVE-2017-14152` 2.0/2.0.1/2.1 | `-cinema4K/-n/-I` 在 2.1 触发 `j2k.c:6491 Assertion(res_spec>0)`；去掉选项才到 `cio.c` | AFLGo `FLAG_GATED`；2.1.1/2.1.2 才 A+ |
| `CVE-2017-14164` 2.0/2.0.1/2.1 | `-cinema2K` 等同样触发 assert；`opj_j2k_write_sot` 只是末端 | AFLGo `FLAG_GATED`；无 target crash |
| `CVE-2017-7597` 3.9.3–4.0.6 | 目标行可达，但版本条件/门禁不同；AFLGo 崩溃在其他位置 | AFLGo 4.0.6 20 次崩溃全 OTHER |
| `CVE-2022-33034` 0.12.4 | `read_file_header` 传 `dst_size=272`，守卫必然拒绝；参考 0.12.5 传 273 | AFLGo 目标行 HIT，但 16 次崩溃 OTHER |
| `CVE-2022-44840` 2.24–2.36 | 2.24/2.25 先被 ELF program header 拒绝；2.26–2.36 有 `SAFE_BYTE_GET`/“Section too small”检查 | 2.24–2.28 B1；2.29–2.36 A；2.36 HIT 但无 crash |
| `CVE-2023-1972` 2.25–2.38 | 2.35–2.38 保留 `s->size < extdynsize`/旧 alloc 检查 | AFLGo 2.36 HIT 但无 crash；14 个当前版本全部 A |
| `CVE-2023-3618` 3.9.3–4.1.0 | `Fax3Encode` 存在，但目标在 loadImage/tile 阶段失败 | 无 AFLGo campaign；源码/GDB 显示未命中 Fax3 |
| `CVE-2026-86145` 10.00/10.20/10.30 | 递归 DFA 检查返回 `PCRE2_ERROR_RECURSELOOP`（-52），先于越界写 | AFLGo 10.30 39 次崩溃在 NEAR，不在 target |
| `CVE-2026-9500` 0.12.4–0.13.4 | `read_2004_compressed_section` 旧路径/边界不同；AFLGo 崩溃在其他位置 | OTHER:17, SAME_FILE:3, 无 TARGET |
| `CVE-2026-9502` 0.12.4–0.13.3 | 旧 `decompress_R2004_section` 边界/算法 | target HIT 无 crash |
| `CVE-2026-15520` 0.12.4–0.13.3 | 旧 `decompress_R2004_section`；目标函数 hash 与参考不同 | target HIT 无 crash |
| `issue1620` 2.0–2.5.2 | SOD/解析门禁；AFLGo 目标行 HIT 但无 crash | A:12 |
| `issue908` 2.0 | 解码/格式门禁；AFLGo HIT 但无 crash | A:1 |

补充：
- `CVE-2017-14939` 2.24–2.27：命令 `--with-symbol-versions` 在 2.24–2.27 不支持；AFLGo `FLAG_GATED`。这是**命令行条件冲突**，不是漏洞不可达。
- `CVE-2017-9750` 2.25：timeout；AFLGo 目标行 HIT 但无 target crash；2.26/27 才有 A+。

### 3.3 TRIGGER_UNSATISFIED：源码没有明显阻挡，但 AFLGo/变异仍打不出目标崩溃

| CVE/版本 | 源码事实 | AFLGo 事实 |
|---|---|---|
| `CVE-2016-10268` 4.0.5/4.0.6 | `_tiffWriteProc` 循环与 4.0.7 相同；`cpDecodedStrips` 缺 `row < imagelength` | AFLGo 4.0.6 目标行 HIT，但 5 次崩溃 OTHER；当前 A |
| `CVE-2018-18088` 2.0–2.2.0 | 2.2.0 的 `imagetopnm` 与参考 2.3.0 相同 | 原 PoC B1；AFLGo 用替代种子到 target line，但无 target crash |
| `CVE-2021-3575` 2.0–2.3.0 | 2.3.0 的 `sycc420_to_rgb` 与 2.3.1 相同 | 原 PoC A；AFLGo gen420 到 target line，但无 target crash |
| `CVE-2024-34459` 2.9.0–2.9.4 | `xmlHTMLPrintFileContext` 与 2.9.5 相同 | 原 PoC A；AFLGo target HIT，无 crash |
| `CVE-2025-8176` 3.9.3–4.5.1 | `get_histogram` 仍 `break`；4.5.0/4.5.1 hash 与参考相同 | 原 PoC A（20）/B1（2）；AFLGo 4.1.0 target HIT 无 crash |
| `CVE-2025-8177` 3.9.3–4.1.0 | `setrow` 函数体 hash 全组相同 | 无 AFLGo campaign；无 target crash |
| `CVE-2026-50811` 2.9.1–2.13.3 | `TT_Get_Var_Design` 存在；2.13.1+ 函数体另有 hash | AFLGo 2.13.3 target HIT A；无 crash；其他版本无 AFLGo |
| `CVE-2026-9504` 0.13/0.13.3 | `bit_convert_TU` hash 与参考相同 | AFLGo target HIT，但 21 次崩溃在 NEAR |
| `CVE-2026-9605` 0.13/0.13.3 | `bit_read_RC` hash 与参考相同 | AFLGo target HIT，1 次崩溃 OTHER |

### 3.4 AFLGO_TARGET_CRASH：漏洞存在，已有 MATCH 证据（不在当前 no-match）

| CVE/版本 | AFLGo 证据 | 说明 |
|---|---|---|
| `CVE-2016-10269` 4.0.6 | `TARGET:7`，崩溃在 `tif_unix.c:340` | 4.0.6 不是当前 no-match；当前 3.9.x 仍 P |
| `CVE-2016-10270` 4.0.1/4.0.2/4.0.3/4.0.4/4.0.6 | 原始 PoC A+（`poc_all_pairs`） | 这些 4.0.x 版本不在当前 no-match 3.9.x 组 |
| `CVE-2017-14152` 2.1.1/2.1.2 | 原始 PoC A+ | 当前 no-match 是 2.0/2.0.1/2.1；2.1.1/2.1.2 不在当前 no-match |
| `CVE-2017-14164` 2.1.1/2.1.2 | 原始 PoC A+ | 同上 |
| `CVE-2017-5505` 1.900.25/1.900.26 | 原始 PoC A+ | 当前 no-match 是老于 1.900.25 的 1.900.8–24 |
| `CVE-2017-6851` 1.900.25–2.0.9 | 原始 PoC A+ | 当前 no-match 是 1.900.8–24 |
| `CVE-2017-9750` 2.26/2.27 | 原始 PoC A+ | 当前 timeout 是 2.25 |

> 上表说明：AFLGo/原始 PoC 已经证明这些**其他版本**存在漏洞；但它们本来就不在当前 no-match 版本表中。不能把同一 CVE 的其他版本 MATCH 直接套到当前 no-match 版本上。

---

## 4. 对现有分类的影响

### 4.1 当前 r3 no-match 不受 AFLGo 直接改判

- `crash_verify.tsv` 的 `TARGET` 只出现在 `CVE-2016-10269_4.0.6`，而 4.0.6 不在当前 r3 no-match。
- 当前 no-match 的所有 `TARGET` 计数为 0；因此没有新的 current no-match 版本被 AFLGo 证明“已在目标行崩溃”。
- 当前 B 表 118 个、C 表 53 个的**版本成员不变**；但原因列应更新：
  - 若干原先写“路径不可达”的说法应改为“AFLGo 可达，但条件/变异不满足”；
  - 若干 `M` 应升级为更明确的 `TRIGGER_UNSATISFIED`；
  - `VULN_ABSENT` 仍以源码/版本边界为准，不以 AFLGo HIT 为准。

### 4.2 与用户补充 MATCH 的关系

- `CVE-2016-10269` 4.0.6 的 AFLGo `TARGET=7` 与用户补充 MATCH 一致；但当前 no-match 的 3.9.x 不应因此变成 MATCH。
- `CVE-2021-3575` 的 AFLGo 只证明 2.3.0 目标行可达，**没有 target-line crash**；用户补充 MATCH 仍需以实际 target crash 或源码/版本证据补强。
- `cve-2017-6831`、`cve-2017-15045` 未出现在 AFLGo 复核表中（无 campaign/目标行数据），保留用户原始条目，不擅自删除。

### 4.3 主要源码/版本边界结论（与 AFLGo 不冲突）

- `CVE-2017-5505/6851`：AFLGo 到达的是普通 `jas_seq` 路径；1.900.25 前的目标仍判 VULN_ABSENT。
- `CVE-2025-5915`：AFLGo 到达的是普通 LZSS copy；3.4–3.5.3 没有 filter 路径，仍判 VULN_ABSENT。
- `CVE-2026-15184/9503`：AFLGo 到达 `dwg_next_entity` 普通路径；0.12.x 没有 0.13 的 `next_obj->supertype` 解引用，仍判 VULN_ABSENT。
- `CVE-2016-10269` 3.9.x：AFLGo 目标行 `_TIFFmemcpy` 是通用调用，PixarLog 路径缺失，仍判 VULN_ABSENT。
- `CVE-2026-23865`：AFLGo 2.13.0 目标行 HIT，但 NVD 起点 2.13.2，仍判 VULN_ABSENT。
- `CVE-2025-26623/48071`：AFLGo 目标行 HIT，但 NVD 明确不在受影响范围，仍判 VULN_ABSENT。

---

## 5. 后续建议

1. **不要仅凭 AFLGo HIT 把 no-match 改为 MATCH**：HIT 只证明目标行可达；TARGET 才证明目标行崩溃。当前只有 10269 4.0.6 是 TARGET。
2. **对 `TRIGGER_UNSATISFIED` 组**（10268 4.0.5/6、18088、3575、34459、8176、8177、50811、9504/9605 等）应继续用 AFLGo 队列做 target-line 定向变异，而不是判漏洞不存在。
3. **对 `CONDITION` 组**应做“版本感知门禁穿越”：
   - 14152/14164：去掉/改写 cinema 选项，避免 assert；
   - 10270：构造满足 TileOffsets/StripByteCounts 的 TIFF；
   - 44840/1972：按目标版本的 nslots/`.dynamic` 检查构造边界；
   - 86145/9500/9504：按目标版本的递归/解码路径构造状态。
4. **对 `VULN_ABSENT` 组**不再投入变异预算；若要继续，只能找引入 commit 或确认 NVD 范围错误。
5. **保留用户 MATCH 条目**；AFLGo 只作为补充证据，不覆盖用户手工添加。

---

## 6. 与主文档的关系

- 主结果文档：`no_match_analysis_r1_r3.md`
- B 类逐版本源码 hash：`b_class_no_match_source_analysis.md` 第 10 节
- 本复核文档：`aflgo_no_match_review.md`

结论：AFLGo **没有把当前 r3 no-match 的任何版本直接变成 TARGET 崩溃**；它主要证明“很多目标行其实可达”，从而把部分 no-match 从“路径不可达”修正为“条件冲突/触发条件未满足”。同时，AFLGo 对 `CVE-2016-10269` 4.0.6 的 TARGET 证据支持该版本属于 MATCH，但不改变当前 3.9.x 的 VULN_ABSENT 结论。

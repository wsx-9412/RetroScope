# 条件冲突的触发链证据审计

## 0. 标准

不再把 warning/报错单独当条件冲突证据。每个 C 版本必须给出：

1. 参考版本从输入到崩溃点的完整调用链；
2. 每层关键分支/条件变量；
3. 目标版本同一输入下链的命中/缺失点；
4. 条件消除实验：绕过缺失点后，目标是否到达参考崩溃行并触发同类崩溃；
5. 结论：C-proven / C-observed / VULN_ABSENT / M-provisional。

## 1. CVE-2017-14152 / 14164（已有链级结果）

参考 2.2.0：

- 原始命令触发 `opj_write_bytes_LE` 堆溢出。
- 目标 2.0、2.0.1、2.1 原始命令先报
  `Number of resolutions is too high in comparison to the size of tiles`。
- 源码：`opj_j2k_encoding_validation` 中目标版本是
  `tdx < (1 << numresolutions)`；2.1.1 改为
  `tdx < (1 << (numresolutions - 1))`。

条件消除实验：

- 在 2.0/2.0.1/2.1 上改成 `-n 0` 可以绕过该校验；
- 随后程序确实继续执行，但崩溃点变成
  `opj_dwt_calc_explicit_stepsizes`（`dwt.c:532/535`），
  不是参考的 `opj_write_bytes_LE`。

结论：

- 该 warning/校验是**真实门禁**，可以消除；
- 但消除后目标没有进入参考崩溃链，而是更早/不同位置崩溃；
- 因此不能把它简单归为“漏洞不存在”；更准确是
  **reference chain 在目标版本不成立，目标存在另一处崩溃**。
- 这是 C-observed + chain divergence，不是 C-proven 参考链条件冲突。

## 2. CVE-2016-9572（链级复核中）

- 参考 2.0.1 `imagetopnm` 崩溃。
- 目标 2.0 原始 PoC 报 `Stream too short`，未到 `imagetopnm`。
- 但用 `not_kitty.jp2` 替代种子，目标 2.0 正常解码并生成 PPM，没有 crash；
  `reach_final.tsv` 也显示目标行可达。
- 说明“Stream too short”不是充分证据；真正条件应是图像组件/尺寸
  (`dx/dy/prec`) 不一致，当前替代种子没有满足。
- 结论：目前应归 **M/未证明**，不是已证实条件冲突。

## 3. CVE-2021-3575（链级复核中）

- 参考 2.3.1 `sycc420_to_rgb` 崩溃。
- 目标 2.3.0 原始 PoC 报 `Unknown progression order in COD marker`。
- 用 `gen420_420.j2k` 替代种子，目标 2.3.0 正常解码并写出 PGM，无 crash；
  目标行可达。
- 说明 COD marker 报错不能直接证明条件冲突；需要构造满足
  `sycc420`/奇偶宽度/子采样条件的图像状态。
- 结论：目前 **M/未证明**。

## 4. 其余 C 项状态

- 10270、44840、1972、15520、86145、9502、9504：仍需做同样的
  “参考链 + 目标链 + 条件消除”实验。
- 在这些实验完成前，文档里的 51 个 C 只能算 **C-observed**，
  不能算 **C-proven**。
- CVE-2023-3618 继续视为 **M-provisional**，因为没有门禁动态证据。

## 5. 目前的严格结论

- **C-proven：0**（尚未完成全部链级/条件消除实验）。
- **C-observed：51**（有门禁/报错/源码检查，但没有证明“绕过门禁后能到参考崩溃”）。
- 14152/14164 的链级实验已经说明：warning 可以是真实门禁，但绕过它不等于进入参考漏洞链。

## 6. 第一批链级动态结果（chain_validate.py）

| CVE | 参考链 | 目标链结果 | 解释 |
|---|---|---|---|
| 10270 | `TIFFClientOpen → TIFFReadDirectory → TIFFFetchNormalTag → TIFFFillStrip`，参考崩溃 | 3.9.3–3.9.6 全部命中 `TIFFClientOpen/TIFFReadDirectory/TIFFFetchNormalTag`，但 **0 次命中 `TIFFFillStrip`** | 目标链在到达崩溃函数前断开；这是实际链级证据，不再只是 warning |
| 44840 | 参考命中 `process_section_headers/find_section_in_set/process_cu_tu_index` | 2.24–2.28 只命中 `process_section_headers`，未命中后两个函数；2.29–2.36 全部命中但无崩溃 | 2.24–2.28 是真实链断点；2.29+ 链到目标但没有崩溃条件 |
| 1972 | 参考命中 `_bfd_elf_print_private_bfd_data` 并崩溃 | 2.35–2.38 命中 `slurp_symtab` 和 `_bfd_elf_print_private_bfd_data`，无崩溃 | 链到达目标函数，但不是目标行/条件；需要条件变量级验证 |
| 86145 | 10.34 命中 `internal_dfa_match` 并 heap 崩溃 | 10.00/10.20 未命中 `internal_dfa_match`，在别处 global 崩溃；10.30 命中 18 次但无崩溃 | 10.00/10.20 是链前不同崩溃；10.30 是链到达但不满足触发条件 |
| 15520 | 参考命中解压函数并崩溃 | 四个目标都命中 `read_2004_compressed_section/decompress_R2004_section`，无崩溃 | 链到达函数，条件/数据状态不满足 |
| 9502 | 同上 | 四个目标都命中两个解压函数，无崩溃 | 链到达函数，条件/数据状态不满足 |
| 9504 | 参考命中 `match_LTYPE/bit_convert_TU` 并崩溃 | 0.12.4/0.12.5/0.13/0.13.3 均未命中这两个函数 | 目标链在更早的 DWG 读取/匹配门禁断开 |

产物：

- `chain_audit/chain_results.json`
- `chain_audit/logs/<CVE>/<version>.log`

### 当前严格状态

- **链断点已实际确认**：10270、44840（2.24–2.28）、86145（10.00/10.20）、9504。
- **链到达但无目标崩溃**：1972、15520、9502、86145（10.30）、44840（2.29+）。
- 这些仍不等于 C-proven：还需要在每个“链到达但无崩溃”的目标上继续做**条件变量/条件消除**，确认具体比较式和可满足性。
- 当前没有后台 chain 进程在运行。

## 7. 专项：CVE-2016-10270 的 TIFFFetchNormalTag 跨版本分析

详见独立文档：

`cve_analysis/CVE-2016-10270_TIFFFetchNormalTag_analysis.md`

结论：3.9.5 与 4.0.7 的 `TIFFFetchNormalTag` 是 137 行 vs 678 行的大规模重写，包含新增 `recover`、typed reader、字段类型分派和错误恢复。原始 PoC 下两边在 `dp->tdir_count > 1` 处都为 1，真实差异是后续畸形 tag 的 recover/返回行为，不能靠单个输入偏移修正。

## 8. 剩余 no-match 的同模式扫描

详见：

`no_match_same_pattern_analysis.md`

初步结果：

- **确定与 10270 相同**：CVE-2026-15520、CVE-2026-9502（`decompress_R2004_section` 相似度约 0.19，签名/算法重写）。
- **疑似相同**：CVE-2016-9572、CVE-2026-86145（函数体大改，目标可达但无参考崩溃）。
- 其余 C 项更接近条件/状态/上游路径问题，不是同一类函数重写。

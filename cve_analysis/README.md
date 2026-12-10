# CVE 分析文档

本目录集中存放 CVE 级别的失败/定位分析文档，后续新的失败分析统一放入本目录。

| 文档 | 类型 | 内容 |
|---|---|---|
| `CVE-2016-10270_TIFFFetchNormalTag_analysis.md` | 失败分析 | `TIFFFetchNormalTag` 语义重写、条件冲突、原始 PoC 变异边界 |
| `CVE-2016-9572_EOF_decode_analysis.md` | 失败分析 | OpenJPEG 2.0 缺少 2.0.1 EOF/NEOC 处理，`Stream too short` 先于 `imagetopnm` |
| `CVE-2017-14152_validation_fork_analysis.md` | 失败分析 | OpenJPEG 2.1 漏掉 `tdy` 第二处 resolution 校验；尺寸/像素数据需协调变异 |
| `CVE-2017-14164_validation_fork_analysis.md` | 成功样本 + 全版本分析 | 2.1 成功；2.0/2.0.1 的 t2 EPH 崩溃阻断，输入尺寸/组件网格未找到同型路径 |
| `CVE-2026-86145_DFA_recursion_analysis.md` | 失败分析 | 10.30 递归 guard 先返回 `-52`；已修正 fork 到 `pcre2_dfa_match.c:2887`，完整复跑仍 no-match |
| `CVE-2026-9504_bit_convert_TU_analysis.md` | 失败分析 | 0.13.3 与 reference 的 `bit_convert_TU` 基本相同，但 target 在 DWG read error `0x477` 提前失败；已改 fork 到 `dwggrep.c:2019`，主分析/fork-flip 仍 no-match |
| `CVE-2026-9502_R2004_decompression_analysis.md` | 失败分析 | 与 15520 同一旧/新 `decompress_R2004_section` 实现差异；target 0.13.3 无 reference 越界写，日志同号映射到 `LOG_ERROR` |
| `CVE-2026-15520_R2004_decompression_analysis.md` | 失败分析 | 0.13.3 旧 `decompress_R2004_section` 与 0.13.4 新流式实现不同；已修正 target 分叉定位到 `decode.c:1207`，完整复跑仍 no-match，属 P/C 边界 |
| `CVE-2023-1972_version_tables_conflict.md` | 失败分析 | 2.35–2.38 的 `sh_info == 0` guard 与 reference `sh_info==0` 崩溃状态严格互斥；普通变异无法同型 |
| `CVE-2022-44840_cu_tu_index_analysis.md` | CU/TU shndx_pool 崩溃 | 2.36 header 解析偏移不同，且 fork 选中不可达的 64-bit 分支；当前 no-match 是 C+M，不是漏洞不存在 |
| `CVE-2022-3627_case_study.md` | 对照案例 | 返回码守卫型 fork 的正确定位与单字节变异成功案例 |

约定：

- 文件名格式：`CVE-<编号>_<主题>_analysis.md`；
- 文档需包含：结论、源码差异、动态执行证据、变异尝试、失败原因、后续建议；
- 原始 PoC 变异与重构新 PoC 明确区分；
- 成功案例用于对照时也放入本目录，并在 README 中标注类型。
| `CVE-2025-8177_offset_position_analysis.md` | 修复验证 | fork 映射改为优先实际 crash statement；4.0.10/4.1.0 自动成功（0xfe 0x08→0x09，target `setrow:541`，ref `setrow:623`）；已知 0x8 仍未定位，3.9.3–3.9.6 仍 no-match |
| `CVE-2025-8177_target_profile_mismatch.md` | 文档/日志对照 | 文档“targeted profile match”原本指 4.0.x 已触发版本或 4.1.0/4.0.10 事后验证；修复 fork 映射后 4.1.0/4.0.10 已自动成功，3.9.3–3.9.6 仍 no-match |
| `CVE-2024-34459_xmlHTMLContext_analysis.md` | 失败分析 | 2.9.4/2.9.5 `xmlHTMLPrintFileContext` 完全相同；2.9.4 `cur=base+0x24` 安全，2.9.5 `cur==base` 在 buffer 末端越界；当前静态 XML 变异覆盖不到 encoding buffer 状态 |
| `CVE-2017-14939_nm_symbol_version_analysis.md` | 失败分析 + 2.26 PoC | 2.26 手工删除 `.symtab/.dynsym/.strtab/.dynstr` 后触发同型 `read_1_byte`；程序缺少 ELF section 删除结构变异，故自动 no-match |
| `CVE-2016-10268_tiffcp_write_analysis.md` | 失败分析 | 4.0.5/4.0.6 缺少 4.0.7 `TIFFWriteEncodedStrip(COMPRESSION_NONE)` shortcut；reference `_tiffWriteProc` 路径不在 target，改判 P/C |

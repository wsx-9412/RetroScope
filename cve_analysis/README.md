# CVE 分析文档

本目录集中存放 CVE 级别的失败/定位分析文档，后续新的失败分析统一放入本目录。

| 文档 | 类型 | 内容 |
|---|---|---|
| `CVE-2016-10270_TIFFFetchNormalTag_analysis.md` | 失败分析 | `TIFFFetchNormalTag` 语义重写、条件冲突、原始 PoC 变异边界 |
| `CVE-2016-9572_EOF_decode_analysis.md` | 失败分析 | OpenJPEG 2.0 缺少 2.0.1 EOF/NEOC 处理，`Stream too short` 先于 `imagetopnm` |
| `CVE-2017-14152_validation_fork_analysis.md` | 失败分析 | OpenJPEG 2.1 漏掉 `tdy` 第二处 resolution 校验；尺寸/像素数据需协调变异 |
| `CVE-2017-14164_validation_fork_analysis.md` | 成功样本 + 全版本分析 | TIFF 语义组已自动生成 2.1 成功样本；2.0/2.0.1 仍进入不同的 `opj_t2_encode_packet` 崩溃 |
| `CVE-2022-3627_case_study.md` | 对照案例 | 返回码守卫型 fork 的正确定位与单字节变异成功案例 |

约定：

- 文件名格式：`CVE-<编号>_<主题>_analysis.md`；
- 文档需包含：结论、源码差异、动态执行证据、变异尝试、失败原因、后续建议；
- 原始 PoC 变异与重构新 PoC 明确区分；
- 成功案例用于对照时也放入本目录，并在 README 中标注类型。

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

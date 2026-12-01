# Targeted profiles: 8177 / 9605

Independent runner: `targeted_profiles.py`  
Outputs: `targeted_results/8177/`, `targeted_results/9605/`  
Legacy `run_analysis.sh` and `out/round_r3/` were not modified.

## CVE-2025-8177

Profile ran 1,500 candidates × 6 target versions. Exact reference signature was
**global-buffer-overflow in `setrow` at `cmap`**.

### Successful target versions

| Target | Mutant | Crash location |
|---|---|---|
| 3.9.3 | `targeted_results/8177/hits/3.9.3/valid_4128x32_tag100_4096.tif` | `thumbnail.c:502` in `setrow`, global `cmap` overflow |
| 3.9.4 | same input (manually verified) | `thumbnail.c:502` in `setrow`, global `cmap` overflow |
| 4.0.10 | `targeted_results/8177/hits/4.0.10/CVE-2025-8177_tag116_4.tif` | `thumbnail.c:541` in `setrow`, global `cmap` overflow |
| 4.1.0 | same input (manually verified) | `thumbnail.c:541` in `setrow`, global `cmap` overflow |

Reference 4.7.0 crashes at `thumbnail.c:623` in `setrow` (global `cmap` overflow).

### Not matching the reference signature

- 3.9.5: the found candidate produces `heap-buffer-overflow` in `setrow` at
  `thumbnail.c:500`, not the reference global `cmap` overflow.
- 3.9.6: no crash found in this profile.

### Hit logs

`targeted_results/8177/hits/<version>/*.log`

## CVE-2026-9605

Two independent runs were started and completed:

- 1,500 candidates × 4 target versions: 0 hits
- 5,000 candidates × 4 target versions: 0 hits

Targets: 0.12.4, 0.12.5, 0.13, 0.13.3.  
No `heap-buffer-overflow in bit_read_RC` was found.

Source observation: target 0.13.3 has the same `bit_read_RC` body as reference
0.13.4, but the caller/decompression path and size state differ; this profile's
byte-level candidates did not reproduce the reference crash. More work would
need DWG section-size/offset-aware mutation, not further generic byte mutation.

## Logs / PIDs

- `targeted_results/logs/8177.log`
- `targeted_results/logs/9605.log`
- `targeted_results/logs/9605_round2.log`

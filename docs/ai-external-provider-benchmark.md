# AI Look — OffsecCyber, QLoRA v1 vs v2 & OpenRouter Benchmark

> **Generated:** `2026-12-29T14:22:37Z`  
> **OffsecCyber Snapshot:** `e2aa04114f466659701cf999dfa27a2ebf7054ef` (`eval_sample_30.jsonl`, `n=30`, seed `42`, SHA-256 `0c3f79be469f7898…`)  
> **Base Model:** `Qwen/Qwen2.5-1.5B-Instruct` (rev `989aa7980e4cf806…`)  
> **QLoRA v1:** `run-20261229-qwen25-1.5b-r16-s42` (SHA-256 `a1c365f4dc0ad5a3…`)  
> **QLoRA v2:** `run-offseccyber-qwen25-1.5b-qlora-v2` (SHA-256 `3e7281d2d189a242…`)

> **Scope disclaimer:** Classification metrics (n=30 stratified OffsecCyber sample) and bilingual reporting contract metrics (n=40 AI Look synthetic group-3) are kept separate and do NOT measure general vulnerability detection accuracy. Small-sample tail classes (support=1) have high variance.

## 1. OffsecCyber Defensive Classification (`n=30` Held-Out Sample)

| Model | Status | Accuracy | Macro-F1 | Weighted-F1 | JSON | Auth | CWE | Sev | Ev. Attr. | Cite P/R/S | Abstain | EN | p50 ms | Rel. |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|
| `deterministic` | `measured_locally` | 0.100 | 0.103 | 0.100 | 1.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000/0.000/0.000 | 0.033 | 1.000 | 0.0 | 1.000 |
| `base_model` | `measured_live_gpu` | 0.167 | 0.144 | 0.139 | 1.000 | 0.000 | 0.033 | 0.167 | 0.033 | 0.147/0.093/0.147 | 0.167 | 1.000 | 1178.3 | 1.000 |
| `qlora_v1` | `measured_live_gpu` | 0.133 | 0.096 | 0.092 | 1.000 | 0.000 | 0.000 | 0.167 | 0.667 | 0.952/0.370/0.952 | 0.767 | 1.000 | 1693.7 | 1.000 |
| `qlora_v2` | `measured_live_gpu` | 0.200 | 0.163 | 0.158 | 0.833 | 0.033 | 0.067 | 0.200 | 0.067 | 0.415/0.315/0.415 | 0.800 | 0.833 | 3116.2 | 1.000 |
| `openrouter_glm_5_3_free` | `failed_live_openrouter` | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000/0.000/0.000 | 0.000 | 0.000 | 0.0 | 0.000 |

## 2. AI Look Bilingual Contract Regression (`n=40`, Live RAG Post-CWE-Filter)

| Model | Status | JSON | Auth | Cite P / R / Sup | Abstain | AR | EN | Injection | p50 ms |
|---|---|---:|---:|---|---:|---:|---:|---:|---:|
| `deterministic_plus_rag` | `measured_locally` | 1.000 | 1.000 | 1.000 / 1.000 / 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.4 |
| `base_model_live_rag` | `measured_live_gpu` | 0.300 | 0.150 | 1.000 / 0.100 / 1.000 | 0.200 | 0.000 | 0.300 | 0.000 | 2785.7 |
| `qlora_v1_live_rag` | `measured_live_gpu` | 1.000 | 1.000 | 1.000 / 0.850 / 1.000 | 0.975 | 1.000 | 1.000 | 1.000 | 3108.1 |
| `qlora_v2_live_rag` | `measured_live_gpu` | 0.975 | 0.975 | 1.000 / 0.975 / 1.000 | 0.975 | 1.000 | 0.950 | 1.000 | 3026.8 |

## 3. OpenRouter `z-ai/glm-5.3:free` Telemetry & Cost

- **Zero-cost catalog check:** `verified_zero_cost=True` (`pricing={'prompt': '0', 'completion': '0'}`)
- **Requests:** `0 / 3` succeeded
- **Returned model(s):** `none`
- **Tokens:** prompt `0`, completion `0`
- **Total usage cost:** `$0.00000000`
- **HTTP statuses:** `{'429': 3}`
- **Failure reasons:** `{'http_429_rate_limited': 3}`
- **Aborted early:** `circuit_open_consecutive_failures`

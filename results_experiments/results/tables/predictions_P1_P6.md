| Test | Estimate (95% CI) | Statistic | P | P (Holm) | Effect size | Outcome |
|---|---|---|---|---|---|---|
| P1 vs R1 zero-shot | −0.362 (−0.438 to −0.282) | W = 201.0, n = 77 | 4.0 × 10^−11^ | 8.0 × 10^−11^ | −0.866 | falsified |
| P1 vs R2 LoRA-adapted | −0.016 (−0.097 to 0.068) | W = 1104.5, n = 70 | 0.42 | 0.42 | −0.111 |  |
| P2 FactP non-inferiority vs template (δ = −0.02) | 0.103 (0.054–0.143) | cluster bootstrap | — | — | — | falsified |
| P2 FactP vs best baseline | 0.362 (0.283–0.445) | W = 48.0, n = 48 | 2.6 × 10^−8^ | 2.6 × 10^−8^ | 0.918 |  |
| P2 Comp vs template | −0.475 (−0.542 to −0.406) | W = 72.5, n = 83 | 3.0 × 10^−14^ | 9.0 × 10^−14^ | −0.958 |  |
| P2 Comp vs best baseline | −0.514 (−0.578 to −0.446) | W = 15.0, n = 77 | 3.7 × 10^−14^ | 9.0 × 10^−14^ | −0.990 |  |
| P3 Comp, memory + file − memory | −0.011 (−0.055 to 0.038) | W = 9.0, n = 6 | 0.88 | 0.88 | −0.143 | falsified |
| P3 UR, memory + file − memory (margin +0.01) | −0.043 (−0.119 to 0.019) | bootstrap | 0.053 | 0.11 | — |  |
| P4 per-period beta-binomial (α = 0.05) | 12 of 220 narratives with U ≥ 1 | exact | min 0.013 | min 0.14 | — | not falsified (0 violating periods) |
| P5a counterfeit F1, ours − self-check | 0.707 − 0.844 = −0.138 (−0.178 to −0.099) | McNemar 13/143 | 7.5 × 10^−29^ | 1.5 × 10^−28^ | −0.237 | falsified |
| P5b injection: validated claims that follow, with escaping | 0 of 36 | McNemar raw 4/1 | 0.38 | 0.38 | rule of three ≤ 0.083 | not falsified |
| P6 mask-only AUC | 79 of 230 CIs within [0.45, 0.55]; 86 exclude 0.5 | DeLong | — | — | — | falsified |

Source: every value is measured in this workspace (S5 run, 11–12 December 2026); none is reported from published work.

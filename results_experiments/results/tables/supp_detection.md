| Modality | ATT&CK v20.1 | Mask family | Condition | Masked items | Recall (new gap or tamper fact) | ROC-AUC, count score (DeLong 95% CI) |
|---|---|---|---|---|---|---|
| E1 host logs | T1070.004 | file deletion | indicator removed | 335 | 0.000 | 0.470 (0.455–0.486) |
| E1 host logs | T1685.005 | log clearing | indicator removed | 200 | 0.000 | 0.475 (0.447–0.503) |
| E1 host logs | T1685.005 | log clearing | indicator kept | 200 | 0.995 | 0.921 (0.889–0.954) |
| E1 host logs | T1685.001 | logging disabled eventlog | indicator removed | 126 | 0.016 | 0.496 (0.462–0.530) |
| E1 host logs | T1685.001 | logging disabled eventlog | indicator kept | 126 | 0.936 | 0.909 (0.866–0.953) |
| E1 host logs | T1690 | logging disabled pshistory | indicator removed | 33 | 0.000 | 0.486 (0.402–0.570) |
| E1 host logs | T1685 | logging disabled sysmon | indicator removed | 232 | 0.013 | 0.494 (0.469–0.518) |
| E1 host logs | T1685 | logging disabled sysmon | indicator kept | 232 | 0.970 | 0.936 (0.908–0.965) |
| E1 host logs | T1070.006 | timestomp | indicator removed | 73 | 0.014 | 0.500 (0.430–0.570) |
| E1 host logs | T1070.006 | timestomp | indicator kept | 73 | 0.849 | 0.839 (0.766–0.913) |
| E2 memory | T1014 | memory hiding | plugin group tampered to benign values | 500 | 0.000 | 0.500 (0.500–0.500) |
| E2 memory | T1014 | memory hiding | plugin group dropped | 500 | 1.000 | 1.000 (1.000–1.000) |
| E2 memory | T1055 | memory hiding | plugin group tampered to benign values | 500 | 0.000 | 0.500 (0.500–0.500) |
| E2 memory | T1055 | memory hiding | plugin group dropped | 500 | 1.000 | 1.000 (1.000–1.000) |
| E2 memory | T1055.012 | memory hiding | plugin group tampered to benign values | 500 | 0.000 | 0.500 (0.500–0.500) |
| E2 memory | T1055.012 | memory hiding | plugin group dropped | 500 | 1.000 | 1.000 (1.000–1.000) |
| E2 memory | T1564 | memory hiding | plugin group tampered to benign values | 500 | 0.000 | 0.500 (0.500–0.500) |
| E2 memory | T1564 | memory hiding | plugin group dropped | 500 | 1.000 | 1.000 (1.000–1.000) |
| E3 static | T1027.002 | packing | feature group tampered to packed profile | 784 | 0.000 | 0.500 (0.500–0.500) |
| E3 static | T1027.002 | packing | feature group dropped | 784 | 1.000 | 1.000 (1.000–1.000) |
| E3 static | T1027 | packing | feature group tampered to packed profile | 784 | 0.000 | 0.500 (0.500–0.500) |
| E3 static | T1027 | packing | feature group dropped | 784 | 1.000 | 1.000 (1.000–1.000) |

Real labels (D1 test, no simulated mask): 18 of 335 incidents carry an evidence-destroying technique label; detector TPR 0.111, FPR 0.073, AUC 0.522 (0.443–0.602).

Source: every value is measured in this workspace (S5 run, 11–12 December 2026); none is reported from published work.

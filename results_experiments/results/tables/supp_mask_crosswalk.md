| Mask family | ATT&CK v20.1 | Name | Evidence affected | Conditions |
|---|---|---|---|---|
| log_clearing | T1685.005 | Clear Windows Event Logs | E1 events | indicator kept / removed |
| logging_disabled_eventlog | T1685.001 | Disable or Modify Windows Event Log | E1 events | indicator kept / removed |
| logging_disabled_sysmon | T1685 | Disable or Modify Tools | E1 events | indicator kept / removed |
| logging_disabled_pshistory | T1690 | Prevent Command History Logging | E1 events | indicator kept / removed |
| file_deletion | T1070.004 | File Deletion | E1 events | indicator kept / removed |
| timestomp | T1070.006 | Timestomp (simulated) | E1 events | indicator kept / removed |
| memory hiding T1014 | T1014 | Rootkit | E2 plugin groups: psxview, modules, callbacks | tamper (benign values) / drop (group missing) |
| memory hiding T1055 | T1055 | Process Injection | E2 plugin groups: malfind, ldrmodules | tamper (benign values) / drop (group missing) |
| memory hiding T1055.012 | T1055.012 | Process Hollowing | E2 plugin groups: malfind, ldrmodules, psxview | tamper (benign values) / drop (group missing) |
| memory hiding T1564 | T1564 | Hide Artifacts | E2 plugin groups: psxview, handles | tamper (benign values) / drop (group missing) |
| packing T1027.002 | T1027.002 | Software Packing | E3 feature groups: ImportsInfo, StringExtractor, ByteEntropyHistogram, SectionInfo | tamper (packed profile) / drop |
| packing T1027 | T1027 | Obfuscated Files or Information | E3 feature groups: StringExtractor, ByteHistogram | tamper (packed profile) / drop |
| MCAR feature masks | — | missingness mechanism | E2 and E3 features | rates 0.1–0.9; MAR/MNAR class-matched for E2 |
| MAR feature masks | — | missingness mechanism | E2 and E3 features | rates 0.1–0.9; MAR/MNAR class-matched for E2 |
| MNAR feature masks | — | missingness mechanism | E2 and E3 features | rates 0.1–0.9; MAR/MNAR class-matched for E2 |

Source: every value is measured in this workspace (S5 run, 11–12 December 2026); none is reported from published work.

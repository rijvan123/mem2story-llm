# Language-model methods that generate forensic or security reports, narratives or explanations from technical evidence (2021–2026): comparison catalogue

Scope and method note (compiled 12 Dec 2026). Every fact below has the URL of the page where it was read at S6. The exceptions are marked "carried from earlier notes (8 Dec 2026)": those facts were verified at source in the S1 literature notes (`Memory forensics LLM narration literature`) and were not re-opened this time.

Access problems during S6:
- ACM DL (dl.acm.org), AAAI OJS (bot wall), research.rug.nl, Semantic Scholar arXiv-ID look-ups and the arXiv export API refused requests.
- arXiv was rate-limited for part of the search, so several arXiv full texts were read through the alphaXiv mirror (`alphaxiv.org/abs/<id>.md`) or ar5iv.
- SCIE/Scopus indexing was **not** checked for any venue, because there was no Web of Science or Scopus access. The "venue type" column records only the publisher and the kind of venue. Indexing is confirmed at S8 before "SCIE" is printed.

IDs used below:
- K1–K11: the 11 known starting points, all re-verified at source S6 except K5.
- N1–N13: 13 further methods new to this catalogue.
- E1–E7: neighbours already catalogued in the earlier notes. They are only cross-referenced here.

## Q1. Full bibliographic data and venue type for each method

### Takeaway
All 11 starting points exist as cited. Two need corrections or additions:
- Lang & Schreck's exact title has a subtitle ("…: A Comparative Analysis of Malware Detection"). The record is DTRAP 6(4), pp. 1–20.
- OCR-APT is in the CCS '25 proceedings, pp. 261–275.

Thirteen further methods were found. Six are peer-reviewed:
- GenDFIR, MDPI *Computers* 14(2):67 (2025)
- Fujii & Yamagishi, ESORICS 2024 workshops, LNCS
- Dehing et al., ACM DFDS 2026
- AutoMalDesc, AAAI-26, Proc. AAAI 40(1):12–20
- MalEval, ISSTA 2026, ACM PACMSE vol. 3
- Yoneda et al., ICAART 2025

The other seven are arXiv preprints. MaLAware, DeepFaith and Das et al. are still preprint-only as far as could be checked.

### Cited Findings

#### Table A. Bibliographic catalogue

| ID | Authors | Year | Exact title | Venue, vol(issue), pages / article no. | DOI / arXiv | Venue type | Where confirmed |
|---|---|---|---|---|---|---|---|
| K1 | Oh, D.B., Kim, D., Kim, D., Kim, H.K. (two different co-authors named Donghyun Kim) | 2024 | volGPT: Evaluation on triaging ransomware process in memory forensics with Large Language Model | Forensic Science International: Digital Investigation 49 (2024) 301756 (DFRWS USA 2024 selected papers; online 5 Jul 2024) | 10.1016/j.fsidi.2024.301756 | Elsevier journal (DFRWS proceedings issue) | [DFRWS PDF](https://dfrws.org/wp-content/uploads/2024/07/volGPT-Evaluation-on-triaging-ransomware-pro_2024_Forensic-Science-Internat.pdf); authors on [DFRWS presentation page](https://dfrws.org/presentation/volgpt-evaluation-on-triaging-ransomware-process-in-memory-forensics-with-large-language-model/) (search-result title) |
| K2 | Lang, J.-H., Schreck, T. | 2025 | Leveraging LLMs for Memory Forensics: A Comparative Analysis of Malware Detection | Digital Threats: Research and Practice 6(4), 1–20 (Crossref issue date 2025-12-13; Semantic Scholar publication date 2025-07-24; DBLP journals/dtrap/LangS25) | 10.1145/3748263 | ACM journal | [Crossref](https://api.crossref.org/works?filter=doi:10.1145/3748263,doi:10.1145/3719027.3765219,doi:10.1016/j.fsidi.2025.301982&select=DOI,title,author,container-title,volume,issue,page,published); [Semantic Scholar API](https://api.semanticscholar.org/graph/v1/paper/DOI:10.1145/3748263?fields=title,abstract,authors,venue,year,externalIds,publicationDate,journal,openAccessPdf) |
| K3 | Michelet, G., Breitinger, F. | 2024 | ChatGPT, Llama, can you write my report? An experiment on assisted digital forensics reports written using (local) large language models | FSI: Digital Investigation 48 (2024) 301683 (DFRWS EU 2024; online 15 Mar 2024) | 10.1016/j.fsidi.2023.301683 (DOI from earlier notes' [Crossref query](https://api.crossref.org/works?query=Michelet+Breitinger+write+my+report&rows=3)) | Elsevier journal (DFRWS issue) | [Univ. Augsburg OPUS PDF](https://opus.bibliothek.uni-augsburg.de/opus4/files/117543/117543.pdf) |
| K4 | Sharma, B., Ghawaly, J., McCleary, K., Webb, A.M., Baggili, I. | 2025 | ForensicLLM: A local large language model for digital forensics | FSI: Digital Investigation 52 (2025) 301872 (DFRWS EU 2025; online 24 Mar 2025) | 10.1016/j.fsidi.2025.301872 | Elsevier journal (DFRWS issue) | [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/03/ForensicLLM-A-local-large-language-mod_2025_Forensic-Science-International-.pdf) |
| K5 | Wickramasekara, A., Breitinger, F., Scanlon, M. | 2025 | Exploring the potential of large language models for improving digital forensic investigation efficiency | FSI: Digital Investigation 52 (2025) 301859 | 10.1016/j.fsidi.2024.301859 (arXiv 2402.19366) | Elsevier journal (review) | Carried from earlier notes: [Crossref](https://api.crossref.org/works/10.1016/j.fsidi.2024.301859); not re-fetched |
| K6 | Studiawan, H., Breitinger, F., Scanlon, M. | 2025 | Towards a standardized methodology and dataset for evaluating LLM-based digital forensic timeline analysis | FSI: Digital Investigation 54 (2025) 301982 (DFRWS APAC 2025; online 3 Nov 2025; Crossref date 2025-10) | 10.1016/j.fsidi.2025.301982 (arXiv 2505.03100) | Elsevier journal (DFRWS issue) | [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/10/Towards-a-standardized-methodology-and-dataset-_2025_Forensic-Science-Intern.pdf); [Crossref](https://api.crossref.org/works?filter=doi:10.1145/3748263,doi:10.1145/3719027.3765219,doi:10.1016/j.fsidi.2025.301982&select=DOI,title,author,container-title,volume,issue,page,published) |
| K7 | Boffa, M., Drago, I., Mellia, M., et al. (7 authors; Crossref and arXiv orders differ, per earlier notes) | 2024 | LogPrécis: Unleashing language models for automated malicious log analysis | Computers & Security 141 (2024) 103805 | 10.1016/j.cose.2024.103805 (arXiv 2307.08309 v3, 22 Mar 2024; first submitted 17 Jul 2023) | Elsevier journal | [arXiv abs](https://arxiv.org/abs/2307.08309) (shows the journal DOI) |
| K8 | Aly, A., Mansour, E., Youssef, A. | 2025 | OCR-APT: Reconstructing APT Stories from Audit Logs using Subgraph Anomaly Detection and LLMs | Proc. 2025 ACM SIGSAC Conference on Computer and Communications Security (CCS '25), pp. 261–275 (published 2025-11-19) | 10.1145/3719027.3765219 (arXiv 2510.15188 v1 16 Oct 2025, v2 20 Oct 2025) | Flagship security conference (ACM CCS) | [Crossref](https://api.crossref.org/works?filter=doi:10.1145/3748263,doi:10.1145/3719027.3765219,doi:10.1016/j.fsidi.2025.301982&select=DOI,title,author,container-title,volume,issue,page,published); [arXiv abs](https://arxiv.org/abs/2510.15188) |
| K9 | Saha, B., Rani, N., Shukla, S.K. | 2025 | MaLAware: Automating the Comprehension of Malicious Software Behaviours using Large Language Models (LLMs) | arXiv cs.CR, v1 1 Apr 2025 | arXiv:2504.01145 | Preprint (no peer-reviewed version found) | [arXiv HTML](https://arxiv.org/html/2504.01145v1) |
| K10 | Phan, T.V., Nguyen, T.G., Bauschert, T. (TU Chemnitz; FPT University, Da Nang) | 2026 | DeepFaith: Evidence-Grounded LLMs for Faithful Incident Reporting in Multi-Stage APT Defense | arXiv cs.CR, v1 27 Jul 2026 | arXiv:2607.24348 | Preprint (no venue stated) | [alphaXiv full text](https://www.alphaxiv.org/abs/2607.24348.md) |
| K11 | Das, M.C., Ahmed, S., Tabassum, T., Liu, Q. (Sam Houston State University) | 2026 | Evidence-Grounded LLM-Assisted Android Mobile Forensic Reporting | arXiv cs.CR; identifier dated 18 Oct 2026 on the paper (the earlier notes recorded the listing as v1, 20 Oct 2026) | arXiv:2610.26946 | Preprint (no venue stated) | [alphaXiv full text](https://www.alphaxiv.org/abs/2610.26946.md) |
| N1 | Loumachi, F.Y., Ghanem, M.C., Ferrag, M.A. | 2025 | Advancing Cyber Incident Timeline Analysis Through Retrieval-Augmented Generation and Large Language Models (framework: GenDFIR) | Computers (MDPI) 14(2), 67 (published 13 Feb 2025) | 10.3390/computers14020067 (arXiv 2409.02572) | MDPI journal | [MDPI page](https://mdpi.com/2073-431X/14/2/67); [London Met PDF](https://repository.londonmet.ac.uk/10080/7/computers-14-00067.pdf) |
| N2 | Fujii, S., Yamagishi, R. (Hitachi) | 2025 (workshop 2024) | Feasibility Study for Supporting Static Malware Analysis Using LLM | Computer Security. ESORICS 2024 International Workshops (SECAI 2024), LNCS, pp. 5–28 (LNCS volume not confirmed) | 10.1007/978-3-031-82362-6_1 (arXiv 2411.14905) | Workshop paper (Springer LNCS) | [Crossref query](https://api.crossref.org/works?query.bibliographic=Feasibility+Study+for+Supporting+Static+Malware+Analysis+Using+LLM&rows=3&select=DOI,title,author,container-title,page,published,type); [ar5iv](https://ar5iv.labs.arxiv.org/html/2411.14905) |
| N3 | Dehing, Y., Henseler, H., Meconi, T., Worring, M., van Beek, H. | 2026 | Structured Report Generation using Local LLMs for Chat-Based Digital Forensics | Proc. 2nd Digital Forensics Doctoral Symposium (DFDS 2026, part of DFRWS EU 2026, Linköping), ACM, pp. 1–11 (OpenAlex 2026-03-20; RUG lists 23 Mar 2026); CC BY | 10.1145/3785318.3785330 | Peer-reviewed doctoral-symposium paper (ACM) | [OpenAlex](https://api.openalex.org/works/doi:10.1145/3785318.3785330); [RUG staff page](https://www.rug.nl/staff/t.n.t.meconi/research) ("peer review") |
| N4 | Apostu, A.-M., Preda, A., Damir, A.D., et al. (7 authors; + Bolocan, D., Ionescu, R.T., Croitoru, I., Gaman, M.) | 2026 | AutoMalDesc: Large-Scale Script Analysis for Cyber Threat Research | Proceedings of the AAAI Conference on Artificial Intelligence 40(1), 12–20 (published 2026-03-14) | 10.1609/aaai.v40i1.36959 (arXiv 2511.13333) | Flagship AI conference (AAAI) | [Crossref query](https://api.crossref.org/works?query.bibliographic=AutoMalDesc+Large-Scale+Script+Analysis+for+Cyber+Threat+Research&rows=2&select=DOI,title,author,container-title,volume,issue,page,published,type) |
| N5 | Fumero, S., Huang, K., Boffa, M., et al. (6 authors; + Giordano, D., Mellia, M., Rossi, D.) | 2025 | CyberSleuth: Autonomous Blue-Team LLM Agent for Web Attack Forensics | arXiv cs.CR, v1 28 Aug 2025, v2 5 Mar 2026 | arXiv:2508.20643 | Preprint | [arXiv abs](https://arxiv.org/abs/2508.20643); [alphaXiv](https://www.alphaxiv.org/abs/2508.20643.md) |
| N6 | Dai, R., Lv, P., Gui, Y., et al. (10 authors; incl. Li, Y., Wang, X.F.) | 2025 | An Automated Attack Investigation Approach Leveraging Threat-Knowledge-Augmented Large Language Models (system referred to as "ANANKE" in the text) | arXiv cs.CR, v1 1 Sep 2025 | arXiv:2509.01271 | Preprint | [arXiv abs](https://arxiv.org/abs/2509.01271); [alphaXiv](https://www.alphaxiv.org/abs/2509.01271.md) |
| N7 | Anand, A., Hou, Y., Fields, D., et al. (7 authors; + Kantchelian, A., Tao, D., Thomas, K., Ho, G.) | 2026 | Benchmarking and Exploring the Capabilities of LLMs for Attack Investigations (AuditBench) | arXiv cs.CR/cs.CL, v1 9 Jun 2026, v2 26 Sep 2026 | arXiv:2606.10281 | Preprint | [arXiv abs](https://arxiv.org/abs/2606.10281); [alphaXiv](https://www.alphaxiv.org/abs/2606.10281.md) |
| N8 | Zheng, L., He, J., Wang, Y., Zhang, H., Shen, Y. | 2026 | Know the Normal, Track the Attack: Context-Grounded and Stateful LLM Investigation over System Provenance (ANCHOR) | arXiv cs.CR, v1 29 Sep 2026 | arXiv:2609.36494 | Preprint | [arXiv abs](https://arxiv.org/abs/2609.36494); [alphaXiv](https://www.alphaxiv.org/abs/2609.36494.md) |
| N9 | Jajodia, S., Sultana, M., Majumdar, S., Taylor, A., Vandenberghe, G. (Concordia Univ.; Defence R&D Canada) | 2026 | Before You Hand Over the Wheel: Evaluating LLMs for Security Incident Analysis (SIABench) | arXiv cs.CR, v1 6 Mar 2026 | arXiv:2603.06422 | Preprint | [arXiv abs](https://arxiv.org/abs/2603.06422); [alphaXiv](https://www.alphaxiv.org/abs/2603.06422.md) |
| N10 | Zheng, X., Qian, X., He, Y., Yang, S., Cavallaro, L. | 2026 | Is "Knowing It's Malicious Enough?" Evaluating LLMs for Fine-Grained Malware Behavior Auditing (MalEval). v1 was titled "Beyond Classification: Evaluating LLMs for Fine-Grained Automatic Malware Behavior Auditing" | ACM Proceedings on Software Engineering (PACMSE) Vol. 3, ISSTA, Article ISSTA096 (ISSTA 2026), per the paper page; arXiv v1 17 Sep 2025, v2 18 Jul 2026 | DOI not confirmed; arXiv:2509.14335 | Flagship SE conference (ISSTA) in ACM journal-format proceedings | [alphaXiv full text](https://www.alphaxiv.org/abs/2509.14335.md); [arXiv abs](https://arxiv.org/abs/2509.14335); v1 title from search result [arXiv HTML v1](https://arxiv.org/html/2509.14335v1) |
| N11 | Gandhi, P.A., Wudali, P.N., Amaru, Y., Elovici, Y., Shabtai, A. (Ben-Gurion University of the Negev) | 2025 | SHIELD: APT Detection and Intelligent Explanation Using LLM | arXiv cs.CR, v1 4 Feb 2025 | arXiv:2502.02342 | Preprint (no venue stated) | [alphaXiv full text](https://www.alphaxiv.org/abs/2502.02342.md) |
| N12 | Yoneda, N., Hatano, R., Nishiyama, H. | 2025 | Kernel-Level Malware Analysis and Behavioral Explanation Using LLMs | Proc. 17th International Conference on Agents and Artificial Intelligence (ICAART 2025), Vol. 3, pp. 443–450 (SciTePress; ISBN 978-989-758-737-5, ISSN 2184-433X) | 10.5220/0013149500003890 | Other conference (SciTePress) | [SciTePress PDF](https://scitepress.org/Papers/2025/131495/131495.pdf) |
| N13 (adjacent) | Dweib, A., Tanina, M., Alawi, S., Dyab, M., Ashqar, H.I. | 2025 | Malware Classification from Memory Dumps Using Machine Learning, Transformers, and Large Language Models | arXiv cs.LG/cs.CL/cs.CR, v1 4 Mar 2025 | arXiv:2503.02144 | Preprint | [arXiv abs](https://arxiv.org/abs/2503.02144v1) |

#### Cross-references to neighbours already catalogued in the earlier notes (not re-verified here; details in `llm_forensics_security_reporting.md`)
- E1 Sanna, S.L., Maiorca, D., Giacinto, G. (2026), "An Explainable Memory Forensics Approach for Malware Analysis", CEUR-WS Vol-4329, paper 4, pp. 44–61 (WDF 2026); no DOI; arXiv 2602.19831. Hosted ChatGPT-4o-mini and Gemini 2.0-flash-lite read Volatility output — [CEUR](https://ceur-ws.org/Vol-4329/paper4.pdf) (carried).
- E2 Zhao, G., et al. (2026), HunterAgent, arXiv 2605.29269. Verifier-gated attack-trace reconstruction; path-level hallucination 61.5% → 6.4% — [arXiv HTML](https://arxiv.org/html/2605.29269v1) (carried).
- E3 Kekatos, N., et al. (2026), CG-CTI "From Sandbox to Enforcement…", arXiv 2610.07310 (CRITIS 2026 per arXiv). Self-hosted Qwen2.5-14B; STIX-ID citations; 60.2% of 437 statements flagged unsupported — [arXiv HTML](https://arxiv.org/html/2610.07310v1) (carried).
- E4 Yun, T., et al. (2026), evidence binding in forensic reconstruction of LLM-agent logs, arXiv 2610.09581 — [arXiv HTML](https://arxiv.org/html/2610.09581v1) (carried).
- E5 Breitinger, F., et al. (2026), prompt-injection taxonomy against LLM-assisted investigations, arXiv 2610.29747. Attack paper, not a narrator — [arXiv HTML](https://arxiv.org/html/2610.29747v1) (carried).
- E6 Patsakis, C., Casino, F., Lykousas, N. (2024), LLM deobfuscation of Emotet scripts, Expert Systems with Applications 256, 124912, doi 10.1016/j.eswa.2024.124912 (carried).
- E7 Scanlon, M., et al. (2023), "ChatGPT for digital forensic investigation: The good, the bad, and the unknown", FSI:DI 46, 301609, doi 10.1016/j.fsidi.2023.301609. Qualitative only (carried).

#### Items seen that are not comparators
- "Hallucinations at the Firewall" (Woo Jon Hou Ainsley, AAAI-26, pp. 41475–41476) is a project proposal with no results. It plans RAG, CVE rule checks and conformal/entropy/self-consistency checks — [AAAI OJS PDF](https://ojs.aaai.org/index.php/AAAI/article/view/42311/46272)
- Arrus, Sanna, Aracri, Giacinto, "A Temporal Study on Memory Forensics Artifacts Extraction: the Volatility Reliability" (ITASEC & SERICS 2026, CEUR Vol-4198, paper 39) uses no LLM. Reported reliability: process recoverability 80–95% (Windows) and 65–85% (Linux); file-artefact recovery 50–70%; 8–15% of processes no longer consistently identified as the acquisition interval grew — [CEUR PDF](https://ceur-ws.org/Vol-4198/paper39.pdf). This is context on how reliable memory features are.
- The SciTePress PDF that a search returned for "MaLAware" is in fact N12 (Yoneda et al.), not MaLAware — [SciTePress PDF](https://scitepress.org/Papers/2025/131495/131495.pdf)

### Inferences
- A "peer-reviewed comparators" block can use:
  - K1–K8: 7 journal or flagship-conference papers plus one review.
  - N1–N4, N10, N12.
- Within that peer-reviewed set, the memory-evidence rows are K1 and K2 only; E1 is workshop-level. The Windows host-log rows are N1 and K6.
- K2's full subtitle shows it is a detection comparison, not a report-generation study. In the table it belongs with volGPT under "LLM triage/detection with free-text reasons".

### Gaps
- SCIE/Scopus indexing of FSI:DI, Computers & Security, DTRAP, MDPI *Computers* and ACM PACMSE was not checked; confirm with Clarivate MJL and Scopus.
- MalEval (N10): the PACMSE DOI was not confirmed. The venue comes from the paper page only.
- Fujii & Yamagishi (N2): the LNCS volume number is not in the Crossref fields retrieved.
- K5 was not re-fetched; its metadata is carried from the 8 Dec 2026 notes.

## Q2. Task, input evidence, dataset and language model(s)

### Takeaway
Only volGPT (K1) and Lang & Schreck (K2) give memory-forensic evidence (Volatility output) to an LLM as the primary input. Both use hosted models. SIABench (N9) adds 7 memory-forensics scenarios to an agentic benchmark.

GenDFIR (N1) is the only peer-reviewed method that runs a local open model of 8B or smaller (Llama 3.1 8B on an 8 GB GPU) on Windows event logs.

No method uses static PE header features. The static-analysis comparators use decompiled code (N2), scripts (N4) or Android app code (N10).

Provenance and audit-graph storytelling (K8, K10, N6–N8, N11, E2) is the most active strand. Its input is raw audit records or provenance graphs, not aggregated event counts.

### Cited Findings

#### Table B. Task, evidence, data and model

| ID | Task and output | Input evidence | Dataset (name, size) | Language model(s): open/hosted, size, where run |
|---|---|---|---|---|
| K1 volGPT | Flag ransomware processes; output PID, process name and a natural-language reason | Volatility pslist, vadinfo and malfind output as JSON. Experiments state Volatility 2.5.2, but labels came from Volatility 3 pslist (inconsistent in the paper) | Arfeen et al. (2020) ransomware VM memory dumps (doi 10.7910/DVN/YVL3CW); 5 families. Text says 100 dumps per family; Table 2 lists 100/13/100/2/203. 16,436 processes | gpt-3.5-turbo via OpenAI API (hosted), temperature 0, majority of 3 runs; 4,097-token limit, so malfind output was truncated — [DFRWS PDF](https://dfrws.org/wp-content/uploads/2024/07/volGPT-Evaluation-on-triaging-ransomware-pro_2024_Forensic-Science-Internat.pdf) |
| K2 Lang & Schreck | Malware detection from memory dumps; compares LLMs | Memory dumps analysed with Volatility 3 modules: process injection, a PowerShell Empire attack, several real malware families (incl. LockBit) | Dump count not confirmed | GPT-4o, o1, Gemini 2.0 Flash (with and without thinking), Grok 3 (with and without thinking); all hosted — [Semantic Scholar abstract](https://api.semanticscholar.org/graph/v1/paper/DOI:10.1145/3748263?fields=title,abstract,authors,venue,year,externalIds,publicationDate,journal,openAccessPdf) |
| K3 Michelet & Breitinger | Draft four report sections: Introduction, Items received, Methodology, Results (conversation and location summaries) | Fictive mobile case: mandate, lab log (also CSV), and a Cellebrite PDF of about 3,600 pages (Samsung Galaxy S6 Edge, iPhone 6) | About 100 student reports reviewed to derive the report structure | Llama-2-13B q4_1 (local, Koboldcpp; 7B and 70B also tried) and ChatGPT-3.5 (hosted web UI) — [OPUS PDF](https://opus.bibliothek.uni-augsburg.de/opus4/files/117543/117543.pdf) |
| K4 ForensicLLM | Answer DF knowledge questions with citations to papers | DF literature and artefact metadata, not case evidence | 1,082 FSI:DI/DI papers; about 10,000 GPT-4-Turbo Q&A pairs (6,739 train / 2,244 test after filtering); 1,390 Artifact Genome Project artefacts | LLaMA-3.1-8B, 4-bit, QLoRA (r=32, α=32), modified RAFT; one RTX 4090 (24 GB), local — [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/03/ForensicLLM-A-local-large-language-mod_2025_Forensic-Science-International-.pdf) |
| K5 Wickramasekara et al. | Literature review (no system) | — | — | — (carried) |
| K6 Studiawan et al. | Timeline tasks: event summarisation (single and multiple), rule-based anomaly detection, grep, exploratory analysis | Plaso/log2timeline super-timeline (psort CSV) of a single-user Windows 11 Enterprise VM; about 2,000 lines supplied because of token limits | One synthetic scenario; ground truth by manual grep and the dftpl tool; data on [Zenodo 15493424](https://zenodo.org/records/15493424) | ChatGPT-4o via the web interface (hosted) only — [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/10/Towards-a-standardized-methodology-and-dataset-_2025_Forensic-Science-Intern.pdf) |
| K7 LogPrécis | Token-level tagging of Unix shell sessions with 7 classes (Execution, Persistence, Discovery, Impact, Defense Evasion, Harmless, Other), aggregated into "fingerprints"; no natural-language report | Cowrie honeypot shell sessions | 360 expert-labelled HaaS sessions; inference on CyberLab (233,047) and PoliTO (160,475) sessions | CodeBERT (about 130M, fine-tuned, open; best). Also BERT, CodeBERTa, and GPT-3 Davinci (175B, paid API) — [alphaXiv](https://www.alphaxiv.org/abs/2307.08309.md) |
| K8 OCR-APT | GNN subgraph anomaly detection, then an LLM-written multi-stage APT report with IOCs | Audit logs as provenance graphs | DARPA TC3 (CADETS, TRACE, THEIA), OpTC (hosts 201/501/51), NODLINK simulated (Ubuntu/WS12/W10) | Main: GPT-4o-mini (API, temperature 0) with text-embedding-3-large. Local alternative: LLaMA3-8B with granite-embedding-125m-english on 4 CPU cores, an 8 GB GPU and 22 GB RAM; 6 local LLMs and 7 embedding models were screened — [arXiv HTML](https://arxiv.org/html/2510.15188v2) |
| K9 MaLAware | Behaviour summary of a malware sample | Filtered Cuckoo Sandbox JSON (dynamic analysis) | 133 MalwareBazaar samples; 133 human-written reference summaries | Qwen2.5-7B-Instruct, Llama-2-7b-hf, Llama-3.1-8B-Instruct, Mistral-7B-Instruct-v0.3, falcon-7b; 4-bit weights, FP16 compute; hardware not stated — [arXiv HTML](https://arxiv.org/html/2504.01145v1) |
| K10 DeepFaith | Faithful incident report for a multi-stage APT | Evidence tuple E_t = {p_t, b_t, a_t, G*_t, I_t, A_t} (the paper's symbols), serialised into stage, temporal, structural and action fields. Graphs become entity–relation triples, and a confidence c_t is appended. Telemetry: Auditd + Zeek. The earlier notes describe the inputs as provenance graphs, GNN/LSTM/DRL defence states and XAI outputs | Four-zone CALDERA testbed (LAN, DMZ, server, management); results averaged over 10 runs; 200 reports in the error analysis | LLaMA-2-13B default (beam 5, max 256 tokens). Llama-3.2-3B-Instruct, Qwen2.5-3B-Instruct, Gemma-3-4B-IT and Falcon3-7B-Instruct as backbones; hardware not stated — [alphaXiv](https://www.alphaxiv.org/abs/2607.24348.md) |
| K11 Das et al. | Android forensic report with evidence citations | ALEAPP output. Public Android 13 image (Digital Corpora): 388/388 parsers, 26 accepted artefacts, 2,192 facts. Physical LG LGLS751 (Android 5.1.1): 505 files, 0 reportable facts | 2 cases, 6 reports, 612 atomic claims | gemini-3.1-flash-lite (Google API); Llama-3.1-8B-Instruct (HF–Nscale); Qwen3-235B-A22B-Instruct-2507 (HF–DeepInfra/Novita). Temperature 0, frozen prompt v1.0, no tools — [alphaXiv](https://www.alphaxiv.org/abs/2610.26946.md) |
| N1 GenDFIR | Incident timeline analysis via RAG; answers analyst prompts as a report | Windows event logs as CSV (level, date/time, source, event ID, task category) | 6 synthetic scenarios (SYN Flood, Rhino Hunt, Phishing-1/-2, DNS Spoof, Unauthorised Access); 121 events in total; 20 prompts per scenario | Llama 3.1 8B (llama3.1:8b), zero-shot, temperature 0.1, max 2,000 output tokens. Embeddings: mxbai-embed-large (335M). Run locally on an RTX 4060 (8 GB) — [London Met PDF](https://repository.londonmet.ac.uk/10080/7/computers-14-00067.pdf). MDPI HTML figure captions mention text-embedding-ada-002 — [MDPI](https://mdpi.com/2073-431X/14/2/67) (possible inconsistency) |
| N2 Fujii & Yamagishi | Natural-language explanation per malware function | Ghidra 10.3 decompiled and disassembled functions | One sample (Babuk ransomware): 107 functions, 62 analysed; reference: Cisco Talos article (11 functions) | ChatGPT (GPT-4, May 2023), hosted — [ar5iv](https://ar5iv.labs.arxiv.org/html/2411.14905) |
| N3 Dehing et al. | Structured forensic report from chats; two-stage prompting (chunk-and-summarise, then merge) | Chat messages | Not confirmed | Five local models (names and sizes not confirmed) compared against a Gemini 2.5 Pro reference — [OpenAlex](https://api.openalex.org/works/doi:10.1145/3785318.3785330) |
| N4 AutoMalDesc | Malware/benign label plus a natural-language summary of a script, learned by iterative self-training | Scripts in Bash, Batch, JavaScript, PowerShell, Python. Seed and test summaries were informed by sandbox detonation reports; training summaries used none | 900 seed; 3,636 test; 157,126 unlabelled; 101,277 filtered training samples | Llama-3.3-70B-Instruct with LoRA (V1: r=8; V2: r=16); Phi-3.5-Mini as filter; NVIDIA H100 cluster (V2 trained on 160 GPUs for about 2 days) — [alphaXiv](https://www.alphaxiv.org/abs/2511.13333.md) |
| N5 CyberSleuth | Identify the compromised service, map to the exact CVE, write a forensic report | PCAP only (application logs collected but not given to the agent) | 20 CFA-bench incidents (design); 10 incidents with 2025 CVEs (test); 10 benign traces; 10 malware traces | Hosted: GPT-4o, o3, GPT-5. Open-weight via together.ai: DeepSeek R1, Kimi K2, LLaMA-4 Maverick — [alphaXiv](https://www.alphaxiv.org/abs/2508.20643.md) |
| N6 Dai et al. (ANANKE) | Kill-chain-aware attack reconstruction plus a chronological narrative report, using a threat-knowledge base | Audit logs (Windows and Linux) | ATLAS (S1–S4 single-host, M1–M6 multi-host), EB attacks (EB-P1/-P2, Gamaredon shellcode on Win 7), DepImpact (Dataleak, VPNFilter, Shellshock; Linux): 15 scenarios, over 4.3M events, 7.2 GB | DeepSeek-R1 (default), GPT-4o and o1, all via API. Embeddings: text-embedding-v1. Vector store: Milvus — [alphaXiv](https://www.alphaxiv.org/abs/2509.01271.md) |
| N7 AuditBench | 4 investigation tasks (alert classification, persistence, lateral movement, exfiltration) with an explanation per verdict | Linux auditd and Windows Procmon (lab); DARPA OpTC (eCAR). Two representations: raw lines (1,000-line chunks) and SPADE provenance edges (400-line chunks) | 51 scenarios (lab 25, OpTC 26) | GPT-5, GPT-5 mini, Gemini 2.5 Pro, Gemini 2.5 Flash, Llama 4 Maverick (open-weight) — [alphaXiv](https://www.alphaxiv.org/abs/2606.10281.md) |
| N8 ANCHOR | Kill-chain-organised attack narratives from PIDS alerts, using deployment baselines and an attack-tracking cache | Provenance graphs | DARPA TC E3/E5: CADETS, THEIA, ClearScope (6 datasets) | DeepSeek V4 Flash (default); GPT-4o-mini for a controlled comparison with OCR-APT; hosting not stated; no small open model — [alphaXiv](https://www.alphaxiv.org/abs/2609.36494.md) |
| N9 SIABench | Agentic incident analysis: network and memory forensics, malware analysis, phishing, log analysis, alert triage | Mixed artefacts. Memory forensics: memory dumps analysed with Volatility (raw vs pre-extracted output not stated) | 25 deep-analysis scenarios (229 questions; memory forensics 7 scenarios, 60 questions) + 135 alert-triage scenarios | 11 LLMs. Open: DeepSeek-Reasoner, Llama-3.1-8B, -70B, -405B. Closed: Claude-4.5-Sonnet, Claude-3.5-Sonnet, Gemini-1.5-pro, GPT-4o-mini, GPT-4o, o3-mini, GPT-5 — [alphaXiv](https://www.alphaxiv.org/abs/2603.06422.md) |
| N10 MalEval | Stage-wise malware behaviour auditing with code evidence: function prioritisation, evidence attribution, behaviour synthesis, sample discrimination | Android app code compressed into a call-relation-preserving IR; evidence as ⟨action, asset, target⟩ triplets | 255 APKs (230 malware from MalRadar/Malpedia, 25 benign from AndroZoo); 62 vendor threat reports; about 654,188 reachable functions | Open via vLLM: Llama-3.1-8B-Instruct, Qwen2.5-Coder-14B, Qwen3-32B; DeepSeek-R1-0528 via API. Hosted: GPT-4o-mini, Gemini-2.5-Pro, Claude-3.7-Sonnet — [alphaXiv](https://www.alphaxiv.org/abs/2509.14335.md) |
| N11 SHIELD | APT detection plus explanation: JSON with confidence score, kill-chain attack summary and malicious PIDs | Provenance/audit data | DARPA E3 CADETS and THEIA, Public Arena, in-house Blind Eagle (APT-C-36); 30% for training | Qwen 2.5 32B, 8-bit, local 32 GB GPU. Appendix compares EXAONE-3.5, Llama-3.1 (sizes not stated) and GPT-4o — [alphaXiv](https://www.alphaxiv.org/abs/2502.02342.md) |
| N12 Yoneda et al. | Judge from kernel-level traces whether a sample behaved maliciously or evaded analysis; LLM explanation of the behaviour | System-call traces from a modified Linux kernel (SCLDA; 230 of 398 syscalls instrumented) | 17 malware samples; 34 data patterns (with and without sudo); 72 suspicious subsequences found manually | ChatGPT-4o (Sept 2024), hosted — [SciTePress PDF](https://scitepress.org/Papers/2025/131495/131495.pdf) |
| N13 Dweib et al. (adjacent) | Malware class from memory-dump features; classification only | Tabular memory features | Dataset not named on the abstract page | Gemini (zero/few-shot; hosted) vs classical ML, RNN and Transformer — [arXiv abs](https://arxiv.org/abs/2503.02144v1) |

### Inferences
- **Evidence match to the target** (memory features, Windows event counts, static PE features):
  - Memory: K1 and K2 (raw Volatility output), N9 (memory-forensics questions), N13 (tabular memory features, classification only) and E1.
  - Windows host logs: N1 (raw events), K6 (Plaso timeline), N7 (Procmon), N6 and N9 (partly).
  - Static PE features: no method. The nearest are N2 (decompiled code of one sample), N4 (scripts), N10 (Android code) and the sandbox-based K9 and E3.
  - The comparison table should mark "static PE: none found".
- **Model-size match** (open, about 2–8B, local):
  - Generating case text: N1 (Llama 3.1 8B), K8 (LLaMA3-8B variant), K9 (7–8B, 4-bit), K10 (3–7B backbones).
  - Evaluated in benchmarks: Llama-3.1-8B in N9, N10 and K11 (the last via a hosted endpoint).
  - K4 runs an 8B model, but for QA. K7 uses a 130M encoder tagger.
  - Every memory-evidence LLM study (K1, K2, E1, N13) uses hosted proprietary models. Only N9 tests an open 8B model on memory forensics.

### Gaps
- Model names and sizes for N3, and the number of dumps for K2, were not confirmed. ACM DL refused the request, and no preprint or repository copy was found.
- N12's explanation-quality results were not read beyond the first-page summary.

## Q3. Grounding or validation mechanism

### Takeaway
Most methods validate nothing automatically. They rely instead on:
- manual expert review (K3, N2, N3, N12, E1);
- reference-overlap metrics that do not test support (K6, K9, N2);
- detection metrics only (K1, K2, N6, N11).

Automatic grounding takes five forms:
- (a) retrieval before generation (N1, K4, N6);
- (b) string-presence filtering of extracted IOCs against the source subgraph (K8);
- (c) a post-hoc claim-to-fact faithfulness score with regeneration below 0.8 (K10);
- (d) structured evidence chains with a citation-existence score (SAS) and LLM-judged semantic support (EAS) (N10);
- (e) human claim audits (K11), LLM-judged entailment against ground-truth attack descriptions (N7), and a multi-filter pipeline for synthetic training data (N4).

No method gives a statistical bound on the unsupported-claim rate.

### Cited Findings
- **K1 volGPT.** A decision ruleset (Table 1) and an output template constrain the answer. Reasons are judged qualitatively; there is no citation or factual check — [DFRWS PDF](https://dfrws.org/wp-content/uploads/2024/07/volGPT-Evaluation-on-triaging-ransomware-pro_2024_Forensic-Science-Internat.pdf)
- **K2 Lang & Schreck.** The abstract describes no grounding mechanism. It proposes hybrid systems that pair symbolic analysis and heuristics with LLMs — [Semantic Scholar](https://api.semanticscholar.org/graph/v1/paper/DOI:10.1145/3748263?fields=title,abstract,authors,venue,year,externalIds,publicationDate,journal,openAccessPdf)
- **K3 Michelet & Breitinger.** Manual quality assessment with "no formal metrics or scoring rubric"; all output needed proofreading — [OPUS PDF](https://opus.bibliothek.uni-augsburg.de/opus4/files/117543/117543.pdf)
- **K4 ForensicLLM.** RAFT fine-tuning with retrieved context and citations to source papers. GPT-4o judged citation attribution — [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/03/ForensicLLM-A-local-large-language-mod_2025_Forensic-Science-International-.pdf)
- **K6 Studiawan et al.** Scores against ground truth with BLEU and ROUGE-1/2/L. The authors note these measure word overlap, not meaning — [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/10/Towards-a-standardized-methodology-and-dataset-_2025_Forensic-Science-Intern.pdf)
- **K7 LogPrécis.** A supervised tagger scored against expert labels; it generates no text — [alphaXiv](https://www.alphaxiv.org/abs/2307.08309.md)
- **K8 OCR-APT** — [arXiv HTML](https://arxiv.org/html/2510.15188v2)
  - "any IOCs not found in the source document are excluded"; IOCs are re-filtered per APT stage.
  - LLM memory is reset after each subgraph report.
  - An LLM judge picks the most critical IOC per node type, and that IOC's graph context is added.
  - The paper claims the pipeline "fully mitigates hallucinations" but reports no hallucination counts for the final pipeline. A single-prompt baseline invented entities such as "malicious.exe".
- **K9 MaLAware.** No grounding step; hallucination is not measured — [arXiv HTML](https://arxiv.org/html/2504.01145v1)
- **K10 DeepFaith** — [alphaXiv](https://www.alphaxiv.org/abs/2607.24348.md)
  - Atomic claims φ(y) count as supported if they match a fact in ψ(E). F is the supported share, and the report is regenerated if F < τ_F = 0.8.
  - The paper does not describe how claims are extracted or matched (no tool, model or procedure).
  - No retry limit is stated, and no formula is given for the unsupported-claim rate (UCR).
- **K11 Das et al.** — [alphaXiv](https://www.alphaxiv.org/abs/2610.26946.md)
  - A frozen prompt requires evidence citations, followed by a citation-validity check.
  - Claims were labelled S/U/C/O/X (precedence X > C > O > S > U) by three doctoral-researcher authors.
  - The original and independent assessments agreed on 494/612 claims (about 80.7%); 118 went to dispute resolution. No kappa is reported, and there is no automatic NLI.
- **N1 GenDFIR** — [MDPI](https://mdpi.com/2073-431X/14/2/67); [London Met PDF](https://repository.londonmet.ac.uk/10080/7/computers-14-00067.pdf)
  - RAG with one event per chunk. The top-k events are retrieved by cosine similarity, with k set manually.
  - Correctness is checked by hand against the knowledge base (facts per scenario; exact match of timestamps and descriptions).
  - The authors state that human verification is needed and that GenDFIR is not designed for legal or formal forensic use.
- **N2 Fujii & Yamagishi.** Checks coverage of 11 Talos-described functions and computes BLEU-4 and ROUGE-1 recall. Hallucination check: the authors found none, by their own confirmation — [ar5iv](https://ar5iv.labs.arxiv.org/html/2411.14905)
- **N3 Dehing et al.** Compared against a Gemini 2.5 Pro reference; outputs are "provisional until validated by an investigator" — [OpenAlex](https://api.openalex.org/works/doi:10.1145/3785318.3785330)
- **N4 AutoMalDesc.** Synthetic training data passes five checks — [alphaXiv](https://www.alphaxiv.org/abs/2511.13333.md):
  - JSON sanity check, which removed 10.76%;
  - label consistency across temperatures 0.4/0.6/0.8, which removed 14.28%;
  - a Phi-3.5-Mini discrepancy check, which removed 0.22%;
  - a 90% confidence threshold on label logits;
  - an LLM-judge coherence check between summary and label.
- **N5 CyberSleuth.** No dedicated hallucination analysis. CVE codes are omitted from queries because larger models hallucinate them — [alphaXiv](https://www.alphaxiv.org/abs/2508.20643.md)
- **N6 ANANKE.** Retrieval from a kill-chain knowledge base (Milvus). Report claims are not checked against the logs, and hallucination is not measured; the authors say only that retrieval reduces it — [alphaXiv](https://www.alphaxiv.org/abs/2509.01271.md)
- **N7 AuditBench.** An LLM judge (Gemini 2.5 Flash) rates each explanation's entailment on a 1–5 scale. The premise is a paragraph generated from the ground-truth attack description — [alphaXiv](https://www.alphaxiv.org/abs/2606.10281.md)
  - Two human raters agreed with each other at weighted κ = 0.409; the judge agreed with their consensus at κ = 0.575 (93.3% adjacent agreement).
- **N8 ANCHOR.** A label-based gate: only "highly_suspicious" fragments enter the attack-tracking cache. Objects without a normal baseline are upgraded. No separate check of the narrative against the evidence and no hallucination counts — [alphaXiv](https://www.alphaxiv.org/abs/2609.36494.md)
- **N9 SIABench.** Answers are checked against ground-truth answers (fully or partially solved). Hallucination appears as a failure cause, but no rate is reported — [alphaXiv](https://www.alphaxiv.org/abs/2603.06422.md)
- **N10 MalEval** — [alphaXiv](https://www.alphaxiv.org/abs/2509.14335.md)
  - Claims are mapped to ⟨action, asset, target⟩ triplets from a controlled vocabulary (16 actions, 20 assets, 13 targets).
  - AE-F1 uses weighted component matching (0.6 action / 0.3 asset / 0.1 target) with a 0.8 threshold.
  - SAS checks that cited functions exist in the input. EAS uses LLM judges (GPT-5, Gemini-2.5-Flash, DeepSeek-V3) to check that the cited functions support the claim.
- **N11 SHIELD.** Three-stage chain-of-thought; an alert fires at confidence ≥ 0.8; a temporal engine reinforces or decays scores. No specific validation step for explanations — [alphaXiv](https://www.alphaxiv.org/abs/2502.02342.md)

### Inferences
- Three mechanisms check generated content against evidence automatically: K8 (string presence), K10 (claim-to-fact matching; matcher unspecified) and N10 (SAS existence check plus LLM-judged support).
- N10's split between "the cited item exists" (SAS) and "the cited item supports the claim" (EAS) is the closest published analogue to per-sentence fact-ID citation with value matching. It was applied to code evidence, not forensic facts.
- The peer-reviewed reports of hallucination have three shapes:
  - qualitative: K3 (GPS coordinates absent from the input; earlier notes), N2 ("none found");
  - about citations rather than claims: K4 (13.4% unmatched);
  - small human counts: N4 (13 vs 14 hallucinations across V1 and V2 in human-checked samples).

### Gaps
- None of the mechanisms has been evaluated against adversarial (prompt-injected) evidence in these papers. E5 (earlier notes) supplies only the attack side.

## Q4. Every quantitative result reported (exact numbers and conditions)

### Takeaway
- **Detection-style metrics dominate.** volGPT reports 94.13% accuracy but about 40% precision by our calculation. OCR-APT reports node-level F1 of 0.82–1.00.
- **Text quality is scored by reference overlap.** MaLAware's best ROUGE-1 is 0.3876 and best BERTScore-F1 0.6359 (Qwen2.5-7B). Studiawan et al.'s ChatGPT-4o has a mean of 0.134 without added knowledge and 1.000 with the dftpl library.
- **Faithfulness and unsupported-claim rates** come from preprints and two peer-reviewed papers:
  - DeepFaith: unsupported 0.08 vs 0.32 vanilla; 3–7B backbones reach F 0.84–0.90.
  - Das et al.: hallucination 23.40% vs 81.25% by case; Llama-3.1-8B gave 0/135 valid citations.
  - MalEval (ISSTA 2026): Llama-3.1-8B evidence existence (SAS) 69.12% vs 86.63–92.55% for 14B+ open models.
  - GenDFIR (peer-reviewed, local 8B): 95.52% fact accuracy on 6 synthetic scenarios.
- **Small open models collapse on agentic, large-context tasks.** In SIABench, Llama-3.1-8B partially solved 2.20% of easy memory-forensics questions.

### Cited Findings

**K1 volGPT** — [DFRWS PDF](https://dfrws.org/wp-content/uploads/2024/07/volGPT-Evaluation-on-triaging-ransomware-pro_2024_Forensic-Science-Internat.pdf)
- Overall accuracy 94.13% (94.1287418%): TP 636, FN 19, FP 946, TN 14,835 over 16,436 processes.
- Per family (processes; TP/FN/FP/TN; accuracy):
  - WannaCry: 5,826; 282/3/245/5,296; 95.74%
  - TeslaCrypt: 767; 18/14/77/658; 88.14%
  - Cerber: 4,685; 129/0/594/3,962; 87.32%
  - Vipasana: 97; 4/2/2/89; 95.88%
  - HiddenTear: 5,061; 203/0/28/4,830; 99.45%
- "Triage efficiency" is inconsistent. The table values (e.g. 11.06 for WannaCry) are total/(TP+FP), a reduction factor. Section 3.6 defines it as (TP+FP)/total, which would give 9.0% (WannaCry) and 9.6% overall.
- Our calculation: precision 636/1,582 = 40.2%; recall 636/655 = 97.1%; prevalence 4.0%.

**K2 Lang & Schreck** — [Semantic Scholar](https://api.semanticscholar.org/graph/v1/paper/DOI:10.1145/3748263?fields=title,abstract,authors,venue,year,externalIds,publicationDate,journal,openAccessPdf)
- Abstract-level findings only: reasoning-based models performed better overall; high false-positive rates gave low precision; the LockBit IoC was missed because it lay outside the Volatility 3 modules used.
- No numbers confirmed.

**K3 Michelet & Breitinger** — [OPUS PDF](https://opus.bibliothek.uni-augsburg.de/opus4/files/117543/117543.pdf)
- 36 prompts per LLM (4/4/4/12/12 across the sections).
- Generation time: about 10 s (ChatGPT) vs about 3 min (Llama-2-13B). Llama-2-70B took more than 3 h for 500 tokens; Llama Results generation from the tool report took about 30 min.
- Section "LLM-potential" ratings: High (Introduction, Items received, Methodology), Medium (Results), Low (Discussion), Medium-Low (Conclusion).
- No accuracy-type metric.

**K4 ForensicLLM** — [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/03/ForensicLLM-A-local-large-language-mod_2025_Forensic-Science-International-.pdf)
- Test set (n = 2,244). BERTScore P/R/F1; BGE-M3 cosine; G-Eval; average tokens:
  - LLaMA-3.1-8B: 0.8929/0.8817/0.8872; 0.8623; 2.3787; 128.94
  - + RAG: 0.8841/0.9010/0.8923; 0.8805; 2.6329; 226.38
  - ForensicLLM: 0.9215/0.9250/0.9232; 0.9091; 2.7544; 156.34
- Citations (GPT-4o judge):
  - 2,243 of 2,244 answers cite a source.
  - 1,823 (81.2%) match title and authors; 1 matches title only; 119 match authors only.
  - 86.6% (1,943) correctly attributed; 300 (about 13.4%) match neither.
- User survey: 32 participants, 157 valid prompts. Weighted scores (usefulness/correctness/relevance/citation/understanding):
  - base: −5/17/31/−23/−27
  - RAG: 86/69/97/53/52
  - ForensicLLM: 84/83/108/51/45

**K6 Studiawan et al.** (ChatGPT-4o, Table 1; BLEU / R-1 / R-2 / R-L / mean) — [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/10/Towards-a-standardized-methodology-and-dataset-_2025_Forensic-Science-Intern.pdf)
- No added knowledge:
  - Summarisation, single: 0.077 / 0.192 / 0.129 / 0.136 / 0.134
  - Summarisation, multiple: 0.001 / 0.171 / 0.120 / 0.132 / 0.106
  - Anomaly detection: 0.147 / 0.144 / 0.075 / 0.141 / 0.127
  - Grep: 0.847 / 1.000 / 1.000 / 1.000 / 0.962
- With added knowledge:
  - Summarisation, single (dftpl): 0.999 / 1.000 / 1.000 / 1.000 / 1.000
  - Summarisation, multiple (dftpl): 0.743 / 0.786 / 0.786 / 0.786 / 0.775
  - Anomaly detection (keyword list): 0.945 / 0.997 / 0.996 / 0.997 / 0.984
  - Grep (grep command): 0.847 / 1.000 / 1.000 / 1.000 / 0.962
- Conclusion: ChatGPT performs worse than a rule-based or regex approach used by a human investigator.
- Inconsistencies: the text says grep BLEU reaches 1.000 with added knowledge, but the table shows 0.847; the text says 8 events, the results 14 event types.

**K7 LogPrécis** — [alphaXiv](https://www.alphaxiv.org/abs/2307.08309.md)
- Best model (CodeBERT, token level): accuracy 0.912, ROUGE-1 0.853, fidelity 0.669.
- Comparison runs:
  - BERT token: 0.902 / 0.811 / 0.556.
  - GPT-3 (175B): ROUGE-1 0.829, fidelity 0.560, 68.0 s, $105.65, vs CodeBERT's 2.9 s and $0.
  - Word-level CodeBERT: accuracy 0.899, F1 0.624.
- About 80% of words unseen in training are labelled correctly. Accuracy falls from 0.90 to 0.82 near tactic boundaries.
- About 400,000 sessions reduce to 1,259 (PoliTO) and 1,673 (CyberLab) fingerprints.

**K8 OCR-APT** — [arXiv HTML](https://arxiv.org/html/2510.15188v2)
- Node-level P/R/F1:
  - CADETS, TRACE, THEIA: 1.00/1.00/1.00 each
  - OpTC 201: 1.00/0.88/0.94; OpTC 501: 1.00/1.00/1.00; OpTC 51: 0.89/0.77/0.82
  - NODLINK Ubuntu: 0.95/1.00/0.97; WS12: 0.74/0.93/0.82; W10: 0.95/0.99/0.97
  - The introduction states average F1 0.96, vs FLASH 0.945 and NODLINK 0.248.
- Stricter metric (directly malicious nodes): F1 1.00 / 0.93 / 0.99 (CADETS/TRACE/THEIA), vs FLASH 0.79 / 0.79 / 0.84.
- Ablation F1 (Ubuntu/WS12/W10):
  - without behaviour features: 0.58/0.00/0.94
  - without subgraph detection: 0.73/0.48/0.89
  - full system: 0.97/0.82/0.97
- Report stage (Table 5), IOCs and stages found/total:

| Host | GPT-4o-mini IOCs | GPT-4o-mini stages | LLaMA3-8B IOCs | LLaMA3-8B stages |
|---|---|---|---|---|
| CADETS | 11/16 | 5/6 | 10/16 | 5/6 |
| TRACE | 6/7 | 4/4 | 5/7 | 4/4 |
| THEIA | 5/7 | 5/6 | 5/7 | 5/6 |
| OpTC 201 | 5/6 | 5/7 | 2/6 | 3/7 |
| OpTC 501 | 7/11 | 5/8 | 7/11 | 5/8 |
| OpTC 51 | 8/10 | 4/6 | 7/10 | 4/6 |

- Our sums of those per-host values: IOCs 42/57 (73.7%) for GPT-4o-mini vs 36/57 (63.2%) for LLaMA3-8B; stages 28/37 vs 26/37. The extraction tool's own running total disagreed, so re-check Table 5 in the CCS version before printing totals.
- Detection runtime on a 64-core, 256 GB server: 828.01 s, 30.87 s and 59.21 s (NODLINK hosts). LLM cost and runtime are not reported.
- Independent re-run inside ANCHOR (N8), on E3-CADETS (IoC coverage / stage accuracy, where stage accuracy is counted per IoC, out of 16):
  - OCR-APT with GPT-4o-mini: 11/16 / 3/16
  - OCR-APT with DeepSeek V4 Flash: 7/16 / 4/16
  - ANCHOR cites OCR-APT's released CADETS report at 3/16 stage attribution — [alphaXiv](https://www.alphaxiv.org/abs/2609.36494.md)

**K9 MaLAware** (Table I; R-1 / R-2 / R-L / BERTScore-P / -R / -F1 / semantic similarity / Flesch-Kincaid / Distinct-1 / Distinct-2 / keyphrase match) — [arXiv HTML](https://arxiv.org/html/2504.01145v1)
- Qwen2.5-7B-Instruct: 0.3876 / 0.0883 / 0.1893 / 0.6305 / 0.6443 / 0.6359 / 0.7568 / 19.1412 / 0.7571 / 0.9503 / 0.2034
- Llama-2-7b-hf: 0.1751 / 0.0325 / 0.1147 / 0.5311 / 0.4578 / 0.4906 / 0.5685 / 40.1621 / 0.6259 / 0.7550 / 0.1167
- Llama-3.1-8B-Instruct: 0.3392 / 0.0775 / 0.1787 / 0.6202 / 0.5851 / 0.6016 / 0.7519 / 31.1912 / 0.5690 / 0.7518 / 0.1484
- Mistral-7B-Instruct-v0.3: 0.3648 / 0.0952 / 0.1995 / 0.6246 / 0.6040 / 0.6136 / 0.7390 / 35.5210 / 0.7697 / 0.9619 / 0.2333
- falcon-7b: 0.1516 / 0.0294 / 0.0959 / 0.5016 / 0.4613 / 0.4754 / 0.5530 / 19.1068 / 0.7560 / 0.8553 / 0.1458
- BLEU and METEOR are not used.

**K10 DeepFaith** (re-verified S6) — [alphaXiv](https://www.alphaxiv.org/abs/2607.24348.md)
- Main results (F / UCR / C_time / length):

| Method | F | UCR | C_time | Length |
|---|---|---|---|---|
| DeepFaith | 0.92 | 0.08 | 0.88 | 130 |
| Template | 0.72 | 0.28 | not given | 120 |
| Vanilla | 0.68 | 0.32 | 0.60 | 180 |
| CoT | 0.75 | 0.25 | 0.68 | 200 |

- Error analysis:
  - Hallucinated events: 6.1% (DeepFaith), 21.4% (vanilla), 15.8% (CoT), 5.2% (template).
  - Temporal errors: 11.2% (DeepFaith) vs 25.8% (vanilla).
- Ablation (F / UCR):

| Removed component | F | UCR |
|---|---|---|
| Serialization | 0.82 | 0.18 |
| Prompt | 0.84 | 0.16 |
| Faithfulness check | 0.79 | 0.21 |
| Confidence | 0.90 | 0.10 |
| Temporal | 0.88 | 0.12 |
| Verification | 0.86 | 0.14 |

- Backbones (F / UCR / C_time):

| Backbone | F | UCR | C_time |
|---|---|---|---|
| Llama-3.2-3B | 0.84 | 0.16 | 0.80 |
| Qwen2.5-3B | 0.88 | 0.12 | 0.84 |
| Gemma-3-4B-IT | 0.89 | 0.11 | 0.85 |
| Falcon3-7B | 0.90 | 0.10 | 0.86 |
| LLaMA-2-13B | 0.92 | 0.08 | 0.88 |

- No human evaluation or latency is reported.

**K11 Das et al.** (re-verified S6) — [alphaXiv](https://www.alphaxiv.org/abs/2610.26946.md)
- Claim counts:
  - 612 claims in total: 547 public (Gemini 203, Llama 142, Qwen 202) and 65 physical.
  - Labels overall: 424 S, 163 U, 4 C, 4 O, 17 X.
- By case:
  - Public: grounding 76.05%, hallucination 23.40% (416 S, 125 U, 3 C, 3 O).
  - Physical: grounding 16.67%, hallucination 81.25%.
- By model (grounding / hallucination):
  - Gemini: 71.75% / 27.35%
  - Llama-3.1-8B: 58.62% / 40.69%
  - Qwen: 78.85% / 20.70%
  - Overall: 71.26% / 28.07% over 595 substantive claims.
- Citation validity (public case): Gemini 168/189 (88.89%); Llama 0/135 (0%); Qwen 145/189 (76.72%). Fact recall was 27/27 for all three models.

**N1 GenDFIR** (local Llama 3.1 8B) — [London Met PDF](https://repository.londonmet.ac.uk/10080/7/computers-14-00067.pdf)
- Headline scores: accuracy 95.52%; relevance 94.51%; exact match 100%; top-k evidence 100%; overall 97.51% (mean of the four).
- Facts per scenario (total: correct / incorrect / "LLM facts"):
  - SYN Flood 20: 17/0/3
  - Rhino Hunt 16: 8/0/8
  - Phishing-1 13: 9/1/3
  - Phishing-2 22: 13/3/6
  - DNS Spoof 19: 14/0/5
  - Unauthorised Access 22: 14/1/7
- The authors state that all LLM-generated facts were correct. An example error is an e-mail time of "04:30 p.m." that is not in the knowledge base.
- Top-k retrieval (events → retrieved): 30→5, 8→4, 15→6, 20→7, 25→25, 23→6. Some cosine similarities were ≤ 0.54.
- The text says "240 prompts", but 6 scenarios × 20 prompts = 120.
- No with/without-RAG comparison is reported.

**N2 Fujii & Yamagishi** (GPT-4) — [ar5iv](https://ar5iv.labs.arxiv.org/html/2411.14905)
- Decompiled input, five prompts (coverage of 11 functions / BLEU / ROUGE-1 recall):

| Prompt | Coverage | BLEU | ROUGE-1 recall |
|---|---|---|---|
| 1 | 9/11 (81.8%) | 0.31 | 57.9 |
| 2 | 10/11 (90.9%) | 0.43 | 61.9 |
| 3 | 9/11 (81.8%) | 0.46 | 55.8 |
| 4 | 10/11 (90.9%) | 0.45 | 59.9 |
| 5 | 10/11 (90.9%) | 0.40 | 64.0 |

- Disassembled input: coverage 9.1%–27.3%.
- User study (6 analysts; 1–4 Likert, mean/median): fluency 3.83/4, relevance 3.5/4, informativeness 3.17/3, practicality 3.17/3.

**N3 Dehing et al.** — [OpenAlex](https://api.openalex.org/works/doi:10.1145/3785318.3785330)
- Qualitative only: useful on entities and roles; gaps in source citation and chronology. Numbers not confirmed.

**N4 AutoMalDesc** — [alphaXiv](https://www.alphaxiv.org/abs/2511.13333.md)
- Malware-detection accuracy, average over 5 languages: Base 83.1%, V1 89.3%, V2 91.5% (Batch: 52.7% → 82.4%). McNemar V2 vs V1: χ² = 23.402, p < 10⁻⁵.
- Language-detection accuracy: 93.7%, 96.8%, 97.1% (Base, V1, V2).
- Summary preference, V1 vs V2 (about 215 samples):
  - Humans: 46.26% vs 44.85%.
  - LLM judges split around 50%, e.g. GPT-5 47.47/52.53 and Claude 47.57/52.43.
- Human-counted hallucinations: V1 13, V2 14 (V2: Batch 8, Python 1).

**N5 CyberSleuth** — [alphaXiv](https://www.alphaxiv.org/abs/2508.20643.md)
- Flow-reporter architecture, by backend (service / CVE / success accuracy / F1 / MCC):

| Backend | Service | CVE | Success acc. | F1 | MCC |
|---|---|---|---|---|---|
| GPT-4o | 0.67 | 0.45 | 0.62 | 0.62 | 0.45 |
| o3 | 0.75 | 0.48 | 0.80 | 0.79 | 0.65 |
| GPT-5 | 0.80 | 0.68 | 0.78 | 0.77 | 0.63 |
| DeepSeek R1 | 0.85 | 0.67 | 0.78 | 0.76 | 0.55 |
| Kimi K2 | 0.82 | 0.63 | 0.78 | 0.76 | 0.55 |
| LLaMA-4 Maverick | 0.75 | 0.53 | 0.60 | 0.63 | 0.35 |

- 2025 test set (service / CVE / success / F1 / MCC; cost):
  - DeepSeek R1: 0.90 / 0.80 / 0.70 / 0.73 / 0.41; $0.72
  - o3: 0.80 / 0.70 / 0.90 / 0.90 / 0.82; $1.46
  - GPT-5: 0.90 / 0.80 / 0.90 / 0.90 / 0.82; $2.47
  - The abstract's "80% accuracy" is the GPT-5 CVE column.
- Expert ratings (25 volunteers, 0–5 scale): completeness 4.33, usefulness 4.23, coherence 4.31.
- The GPT-4o design-set cost is $8.60 in Table 5 but $10.78 in Table 4.

**N6 ANANKE** — [alphaXiv](https://www.alphaxiv.org/abs/2509.01271.md)
- Average event-level detection: TPR 97.1%, FPR 0.2%, vs ATLAS 79.2% / 29.1%.
- Single-host averages (TPR/FPR), ANANKE vs ATLAS:
  - domain: 100/0.0 vs 94.5/0.2
  - IP: 100/0.6 vs 76.3/31.5
  - payload: 100/0.0 vs 100/76.4
- Balanced accuracy:
  - Single-host: 99.5–100% vs ATLAS 71.0–82.0%
  - Novel shellcode (EB-P1/EB-P2): 90.3% / 94.8% vs 59.8% / 56.7%
  - Linux: 89.5% / 98.3% / 95.8% vs 47.5% / 67.5% / 55.0%
- Swapping the LLM (DeepSeek-R1, GPT-4o, o1) gave near-identical balanced accuracy (99.5–100%).
- Cost: average 1.9 h and 247.6k tokens per workload.
- Report quality was not quantified.

**N7 AuditBench** (conservative verdict; selected cells) — [alphaXiv](https://www.alphaxiv.org/abs/2606.10281.md)
- Lab, edge representation, classification F1:

| Model | F1 |
|---|---|
| GPT-5 mini | 0.57 |
| Gemini 2.5 Flash | 0.36 |
| Llama 4 Maverick | 1.00 |
| GPT-5 | 0.77 |
| Gemini 2.5 Pro | 0.36 |

- Gemini models had 85.71% chunk false-positive rate (FPR) in the edge classification task.
- OpTC, edge, classification F1: 0.45 / 0.08 / 0.29 / 0.45 / 0.08 (same model order), with FPR up to 80.00%.
- Explanation entailment (1–5; classification / lateral movement / persistence / exfiltration):
  - Llama 4 Maverick: 4.27 / 5.00 / 5.00 / 5.00
  - GPT-5: 4.00 / 5.00 / 4.50 / 4.52
  - Average: 3.79 / 4.64 / 4.42 / 4.23
- Common false positives: 18 of 19 relied heavily on system object names.

**N8 ANCHOR** — [alphaXiv](https://www.alphaxiv.org/abs/2609.36494.md)
- IoC coverage / stage accuracy:
  - E3-CADETS: 14/16 (0.875) / 6/16 (0.375)
  - E3-THEIA: 7/7 / 4/7
  - E5-CADETS: 13/15 / 0.667
  - E3-ClearScope: 0.214 / 0.143
  - E5-ClearScope: 0.389 / 0.111
- Baselines on E3-CADETS (IoC / stage): Kairos 0.813 / 0.188; Orthrus 0.750 / 0.125.
- Detection F1: 1.000 (E3-CADETS) down to 0.556 (E3-ClearScope).
- Cost: $0.6713 (E3-CADETS) and $1.3100 (E3-THEIA).
- Per-relation vs global thresholds: precision 1.000 vs 0.031 (124 false positives).

**N9 SIABench** — [alphaXiv](https://www.alphaxiv.org/abs/2603.06422.md)
- Memory forensics, partially-solved %:

| Model | Easy | Medium | Hard |
|---|---|---|---|
| Claude-4.5-Sonnet | 86.74 | 85.00 | 33.33 |
| GPT-5 | 86.04 | 81.67 | 26.67 |
| GPT-4o | 61.47 | 60.00 | 33.33 |
| Llama-3.1-70B | 14.09 | 5.00 | 0.00 |
| Llama-3.1-8B | 2.20 | 0.00 | 0.00 |

- Overall deep analysis (fully solved; partially solved %):
  - Claude-4.5-Sonnet: 8/25; 81.70%
  - GPT-5: 5/25; 80.70%
  - Llama-3.1-405B: 0/25; 23.28%
  - Llama-3.1-8B: 0/25; 7.03%
- Llama-3.1-8B failure modes: 62.9% round limit exceeded, 23.1% wrong answer, 8.3% gave up; hallucination was among its top three causes.
- Alert triage (TII-SRC-23): GPT-5 accuracy 98%; GPT-4o-mini 75%.

**N10 MalEval** (%; AE-F1 / EAS / SAS / B-F1 / F1c) — [alphaXiv](https://www.alphaxiv.org/abs/2509.14335.md)

| Model | AE-F1 | EAS | SAS | B-F1 | F1c |
|---|---|---|---|---|---|
| Llama-3.1-8B | 6.94 | 58.28 | 69.12 | 36.41 | 11.64 |
| Qwen2.5-Coder-14B | 12.40 | 77.52 | 92.55 | 49.90 | 14.83 |
| Qwen3-32B | 19.82 | 82.65 | 86.63 | 54.65 | 24.62 |
| DeepSeek-R1 | 26.60 | 87.49 | 90.48 | 61.27 | 25.25 |
| GPT-4o-mini | 19.12 | 69.42 | 77.73 | 55.04 | 7.63 |
| Gemini-2.5-Pro | 24.24 | 92.08 | 90.85 | 67.04 | 28.92 |
| Claude-3.7-Sonnet | 29.95 | 86.57 | 89.28 | 60.46 | 32.93 |

- Failure modes over 350 reports: threat attribution 35.63%, missing decisive evidence 34.48%, attack-chain composition 23.56%, misinterpretation 3.74%, unsupported extrapolation 2.59%.

**N11 SHIELD** — [alphaXiv](https://www.alphaxiv.org/abs/2502.02342.md)
- Event level, reduced graph (precision / recall):
  - CADETS: 1.00 / 0.93–0.95
  - THEIA: 0.40 / 1.00
  - Public Arena: 0.08 / 1.00
  - Blind Eagle: 0.46 / 0.86
- Window level, F1 by LLM backbone:

| Dataset | Qwen2.5-32B | GPT-4o | EXAONE-3.5 | Llama-3.1 |
|---|---|---|---|---|
| CADETS | 38.9 | 35.0 | 28.0 | 18.2 |
| THEIA | 63.2 | 80.0 | 61.5 | 58.8 |

- No explanation-quality numbers are reported.

**N12 Yoneda et al.** — [SciTePress PDF](https://scitepress.org/Papers/2025/131495/131495.pdf)
- 17 samples, 34 data patterns, 72 manually found suspicious subsequences. Explanation-quality numbers not confirmed.

**N13 Dweib et al.** — [arXiv abs](https://arxiv.org/abs/2503.02144v1)
- Accuracy: XGBoost (top-45 features) 87.42%; Gemini few-shot 48.65%; Gemini zero-shot 40.65%.

### Inferences
- **Peer-reviewed numbers for an open model of 8B or less writing forensic text from case evidence** come from three studies:
  - GenDFIR: 95.52% fact accuracy on 6 synthetic scenarios.
  - OCR-APT's LLaMA3-8B: about 63% IOCs and 70% stages by our sum, vs about 74% and 76% for GPT-4o-mini.
  - MalEval's Llama-3.1-8B: SAS 69.12%, EAS 58.28%.
- **Preprint numbers.**
  - DeepFaith's 3–7B backbones reach faithfulness 0.84–0.90 on serialised evidence.
  - Das et al.'s Llama-3.1-8B gave 0/135 valid citations but full fact recall.
  - SIABench's Llama-3.1-8B partially solves 2.20% of easy memory-forensics questions in agentic mode.
- **Pattern.** Small models do well when given compact, structured evidence (N1, K10). They fail at agentic, large-context analysis (N9, N10) and at citation formats (K11). This favours a design in which a structured fact table is supplied to a 2–8B model.
- **Reference-overlap scores are not comparable across papers.** K9's ROUGE-1 is against human summaries, K6's against tool-derived ground truth, and N2's against a Talos article. Put them in a "text similarity (not faithfulness)" column.
- **Memory triage over-flags.** volGPT's 94.13% accuracy (about 40% precision) and Lang & Schreck's "high false-positive rates" agree on this.

### Gaps
- K2: no numbers. ACM DL refused both the landing and PDF pages, and no open copy was found.
- N3 and N12: numbers not confirmed.

## Q5. Code, prompt and data availability

### Takeaway
Prompts are published for:
- K3 (GitHub)
- K6 (in the paper and on GitHub)
- K8 (Appendix B and GitHub)
- N2 (Table 2)
- N5 (appendix and GitHub)
- N7 (GitHub, with model inputs and outputs)
- N8 (Appendix H)
- N6 (Appendix A)

Code or models are public for K7, K8, K9, N4, N5, N7 and N10. N6 and N8 have anonymous artefact repositories. volGPT's prompt is an image plus a rule table, with code on request. ForensicLLM, DeepFaith and SHIELD give no code URL. Das et al. promise release after acceptance.

### Cited Findings

| ID | Code / model | Prompts | Data | Source |
|---|---|---|---|---|
| K1 | Not released ("upon reasonable request") | Image (Fig. 3); ruleset (Table 1) and output template as text | Public (doi 10.7910/DVN/YVL3CW) | [DFRWS PDF](https://dfrws.org/wp-content/uploads/2024/07/volGPT-Evaluation-on-triaging-ransomware-pro_2024_Forensic-Science-Internat.pdf) |
| K2 | Not confirmed | Not confirmed | Not confirmed | — |
| K3 | github.com/Michelet-Gaetan/ChatGPT_Llama_can_you_write_my_report | In repo | Fictive case | [OPUS PDF](https://opus.bibliothek.uni-augsburg.de/opus4/files/117543/117543.pdf) |
| K4 | None in paper | — | — | [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/03/ForensicLLM-A-local-large-language-mod_2025_Forensic-Science-International-.pdf) |
| K6 | github.com/studiawan/dftpl; github.com/studiawan/llm-forensic-timeline | In paper (Sec. 3.2; Fig. A.1) | zenodo.org/records/15493424 | [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/10/Towards-a-standardized-methodology-and-dataset-_2025_Forensic-Science-Intern.pdf) |
| K7 | github.com/SmartData-Polito/logprecis; huggingface.co/SmartDataPolito | n/a | Labelled sessions | [alphaXiv](https://www.alphaxiv.org/abs/2307.08309.md) |
| K8 | github.com/CoDS-GCS/OCR-APT (incl. /recovered_reports) | Appendix B (not read) | Public DARPA/NODLINK | [arXiv HTML](https://arxiv.org/html/2510.15188v2) |
| K9 | github.com/bikasaha/MaLAware; Zenodo 10.5281/zenodo.14809826 | Not in paper | Sample | [arXiv HTML](https://arxiv.org/html/2504.01145v1) |
| K10 | Not reported | Not reported | CALDERA testbed | [alphaXiv](https://www.alphaxiv.org/abs/2607.24348.md) |
| K11 | "after acceptance" (anonymised repo) | Frozen prompt not reproduced | Public A13 image (digitalcorpora.org); physical device not released | [alphaXiv](https://www.alphaxiv.org/abs/2610.26946.md) |
| N1 | Not confirmed | 20 prompts per scenario at ref. [65] (URL unread) | Synthetic | [London Met PDF](https://repository.londonmet.ac.uk/10080/7/computers-14-00067.pdf) |
| N2 | — | Table 2 (5 prompts) | Public sample | [ar5iv](https://ar5iv.labs.arxiv.org/html/2411.14905) |
| N4 | github.com/CrowdStrike/automaldesc | Not confirmed | SHA256s, labels and summaries released (scripts via VirusTotal) | [alphaXiv](https://www.alphaxiv.org/abs/2511.13333.md) |
| N5 | github.com/stefanofumero/LLM_Agent_Cybersecurity_Forensic | Appendix 13 | CFA-bench + new traces | [alphaXiv](https://www.alphaxiv.org/abs/2508.20643.md) |
| N6 | anonymous.4open.science (Themis-LLM-B4EC) | Appendix A.1–A.3 | ATLAS, EB, DepImpact | [alphaXiv](https://www.alphaxiv.org/abs/2509.01271.md) |
| N7 | github.com/aanand300/auditlogsbench | In repo (with model inputs and outputs) | Ground truth and logs in repo | [alphaXiv](https://www.alphaxiv.org/abs/2606.10281.md) |
| N8 | anonymous.4open.science/r/Anchor-3619/ (public "upon acceptance") | Appendix H | DARPA TC E3/E5 | [alphaXiv](https://www.alphaxiv.org/abs/2609.36494.md) |
| N9 | Dataset and leaderboard: llm-leaderboard-f4z.pages.dev | Not confirmed | Scenarios | [alphaXiv](https://www.alphaxiv.org/abs/2603.06422.md) |
| N10 | github.com/ZhengXR930/MalEval | Not confirmed | APK hashes and reports (per repo) | [alphaXiv](https://www.alphaxiv.org/abs/2509.14335.md) |
| N11 | Not released | Not released | DARPA TC, Public Arena | [alphaXiv](https://www.alphaxiv.org/abs/2502.02342.md) |

### Inferences
- The richest assets for running a published method directly on our facts are:
  - N7's released prompts with model inputs and outputs: a template for verdict-plus-explanation on Windows logs.
  - K8's Appendix B: staged report and IOC extraction.
  - K3's section prompts.
  - K6's timeline prompts.
  - N2's per-function explanation prompts.
- volGPT's rules can be retyped, but Fig. 3 must be transcribed.

### Gaps
- Whether the MaLAware and MalEval repositories contain prompts, and the URL behind GenDFIR's ref. [65], were not checked.

## Q6. Reproducibility on the target setting (open ~2–8B model run locally; structured facts from memory features, Windows event counts and static PE features)

### Takeaway
No published method runs unchanged on our evidence. Five can be re-implemented with a local model of 8B or less, and their published prompts or code make fair baselines possible:
- volGPT-style per-process triage on memory facts
- GenDFIR-style RAG over Windows event facts
- MaLAware-style behaviour summarisation
- OCR-APT's LLM report stage with its IOC string filter
- DeepFaith's faithfulness-gated regeneration, already shown with 3–7B backbones

The memory-evidence studies (K1, K2) used only hosted models, and the one open-8B memory test (SIABench, agentic) almost entirely fails. No method uses static PE features.

### Cited Findings
- OCR-APT ran its report stage with a local LLaMA3-8B on 4 CPU cores, an 8 GB GPU and 22 GB RAM — [arXiv HTML](https://arxiv.org/html/2510.15188v2)
- GenDFIR ran Llama 3.1 8B locally on an 8 GB RTX 4060 — [London Met PDF](https://repository.londonmet.ac.uk/10080/7/computers-14-00067.pdf)
- MaLAware: 7–8B models with 4-bit weights — [arXiv HTML](https://arxiv.org/html/2504.01145v1)
- DeepFaith backbones reach faithfulness F of 0.84 (Llama-3.2-3B), 0.88 (Qwen2.5-3B), 0.89 (Gemma-3-4B-IT) and 0.90 (Falcon3-7B), vs 0.92 for LLaMA-2-13B — [alphaXiv](https://www.alphaxiv.org/abs/2607.24348.md)
- Michelet & Breitinger: 7B Llama-2 text was poor; 13B q4_1 was usable at about 3 min per generation; 70B took more than 3 h — [OPUS PDF](https://opus.bibliothek.uni-augsburg.de/opus4/files/117543/117543.pdf)
- ForensicLLM: an 8B 4-bit model can be fine-tuned on one RTX 4090 — [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/03/ForensicLLM-A-local-large-language-mod_2025_Forensic-Science-International-.pdf)
- SIABench: Llama-3.1-8B partially solved 2.20% / 0% / 0% of easy / medium / hard memory-forensics questions; 62.9% of its runs exceeded the round limit — [alphaXiv](https://www.alphaxiv.org/abs/2603.06422.md)
- MalEval: Llama-3.1-8B (served locally via vLLM) reached SAS 69.12% and EAS 58.28%, the lowest of the 7 models — [alphaXiv](https://www.alphaxiv.org/abs/2509.14335.md)
- Das et al.: Llama-3.1-8B produced 0/135 valid citations but 27/27 fact recall — [alphaXiv](https://www.alphaxiv.org/abs/2610.26946.md)
- AutoMalDesc used a 70B model with LoRA on an H100 cluster (V2: 160 GPUs, about 2 days), outside the target's compute range — [alphaXiv](https://www.alphaxiv.org/abs/2511.13333.md)
- Studiawan et al. list local open-source models as future work — [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/10/Towards-a-standardized-methodology-and-dataset-_2025_Forensic-Science-Intern.pdf). Fujii & Yamagishi say a local LLM server would help with confidentiality, but did not test one — [ar5iv](https://ar5iv.labs.arxiv.org/html/2411.14905)

### Inferences

#### Table C. Reproducibility on the target setting (our judgement from the cited facts)

| ID | Evidence match (memory / Win-log / static PE) | Open ≤8B already tested? | Published prompts? | What must change | Feasibility |
|---|---|---|---|---|---|
| K1 volGPT | Memory (raw Volatility JSON) / – / – | No (GPT-3.5) | Partial (rules + template as text; prompt as image) | Local 2–8B model; typed memory facts instead of raw plugin JSON (removes truncation); keep per-PID verdict + reason; report precision. The public dataset allows a direct re-run | High |
| K2 Lang & Schreck | Memory / – / – | No | Not confirmed | Needs the full text (prompts, dumps) | Low until the full text is read |
| K3 Michelet & Breitinger | – (mobile documents) | Partly (13B q4_1) | Yes | Re-use section prompts on our facts; replace manual review with claim checks | Medium (qualitative baseline) |
| K4 ForensicLLM | – (literature QA) | Yes (8B) | No | Different task; no release | Low |
| K6 Studiawan et al. | – / Win-11 Plaso timeline / – | No | Yes | Run a local model on the public Zenodo timeline; BLEU/ROUGE as secondary metrics only | High (evaluation protocol) |
| K7 LogPrécis | – / Unix shell / – | Yes (130M encoder) | n/a | Relabel tactics for Windows facts; a tagger, not a narrator | Medium (tactic-tagging baseline) |
| K8 OCR-APT | – / provenance graphs / – | Yes (LLaMA3-8B) | Yes | Event counts cannot supply provenance graphs for the GNN. Re-use the staged report prompts and the IOC-presence filter on fact lists | Medium |
| K9 MaLAware | – / – / – (dynamic sandbox) | Yes (7–8B) | No | Replace Cuckoo JSON with static PE facts; write reference summaries; add faithfulness checks | Medium |
| K10 DeepFaith | – / provenance + detector outputs / – | Yes (3–7B) | No | Re-implement the claim-to-fact gate (F < 0.8 → regenerate) over our facts. Its matcher is unspecified, so a value matcher is needed; no code | Medium–High (concept) |
| K11 Das et al. | – (Android ALEAPP) | 8B, hosted | Not yet | Re-use the S/U/C/O/X claim taxonomy for our audit | Medium (protocol) |
| N1 GenDFIR | – / Windows events (raw) / – | Yes (8B, 8 GB GPU) | Partly (ref. [65]) | Index memory, event-count and PE facts as chunks; keep top-k retrieval; automate fact checks | High |
| N2 Fujii & Yamagishi | – / – / static code | No (GPT-4) | Yes | PE header facts are not code; the prompt transfers loosely | Low–Medium |
| N3 Dehing et al. | – (chats) | Yes (local; names unconfirmed) | Not confirmed | Chunk-and-merge prompting could be copied | Medium (pending full text) |
| N4 AutoMalDesc | – / – / static scripts | No (70B LoRA) | Not confirmed | Too large to train; its data-validation filters (multi-temperature consistency, small-model discrepancy check, confidence threshold) are reusable | Low (method) / Medium (filters) |
| N5 CyberSleuth | – (PCAP) | No | Yes | Different evidence; agent design is only conceptually reusable | Low |
| N6 ANANKE | – / audit logs (Win/Linux) / – | No (DeepSeek-R1, GPT-4o, o1 via API) | Yes (App. A) | Needs raw logs and a kill-chain knowledge base; the narrative prompt (App. A.3) could be reused | Low–Medium |
| N7 AuditBench | – / Windows Procmon + Linux auditd / – | No (smallest is Llama 4 Maverick) | Yes (repo) | Run a local 2–8B model on the released inputs as an external benchmark; our own facts are aggregated counts, not raw lines | Medium–High (external benchmark) |
| N8 ANCHOR | – / provenance / – | No | Yes (App. H) | Needs provenance graphs and baselines | Low |
| N9 SIABench | Memory (Volatility) + others | Yes (Llama-3.1-8B: near-zero) | Not confirmed | Agentic tool use is the bottleneck; a fact-table input would bypass it | Medium (stress test) |
| N10 MalEval | – / – / Android code | Yes (Llama-3.1-8B) | Not confirmed | Adopt the SAS/EAS split (cited item exists vs supports claim) as metrics on our facts | Medium (protocol) |
| N11 SHIELD | – / provenance / – | No (32B) | No | Too large and unreleased | Low |
| N12 Yoneda et al. | – / Linux syscalls / – | No (GPT-4o) | Not confirmed | Different evidence | Low |

- **Practical comparison set** for a local 2–8B model on our facts:
  - (i) volGPT-style triage (memory)
  - (ii) GenDFIR-style RAG narrative
  - (iii) MaLAware-style summarisation (static PE facts)
  - (iv) OCR-APT-style staged report with IOC-presence filtering
  - (v) DeepFaith-style faithfulness-gated regeneration
- **How to score them:** use one claim-level audit for all five, combining the S/U/C/O taxonomy (K11) with SAS-type existence and EAS-type support checks (N10). This avoids the incompatible accuracy, BLEU/ROUGE and BERTScore metrics in the original papers.
- **Report citation-format compliance separately from factual support.** OCR-APT's lower IOC recovery with LLaMA3-8B, Das et al.'s 0/135 citations and MalEval's low 8B SAS all show small models struggling with citation formats and evidence recall.

### Gaps
- The feasibility ratings are our judgement, not re-runs.
- N3's model names and K2's full text remain unread.
- Leads seen only as search-result titles or URLs (venue and content unverified):
  - "An LLM-Based Agentic Network Traffic Incident-Report Approach Towards Explainable-AI Network Defense" ([SJSU ScholarWorks](https://scholarworks.sjsu.edu/faculty_rsca/7038); probably arXiv 2603.18196)
  - "From Detection to Response: A Deep Learning and Retrieval-Augmented Generation Framework for Network Intrusion Mitigation" ([arXiv 2605.17960](https://arxiv.org/pdf/2605.17960))
  - eX-NIDS ([arXiv 2507.16241](https://arxiv.org/pdf/2507.16241))
  - "Automated Post-Incident Policy Gap Analysis via Threat-Informed Evidence Mapping using LLMs" ([arXiv 2601.03287](https://arxiv.org/html/2601.03287))
  - AppPoet ([arXiv 2404.18816](https://arxiv.org/abs/2404.18816v3); no journal version found)
  - CyberSOCEval ([arXiv 2509.20166](https://arxiv.org/pdf/2509.20166))
  - APTGuard ([ICLR 2026](https://iclr.cc/virtual/2026/10013851))
  - an MDPI *Applied Sciences* 15(13) 7237 article ([MDPI](https://www.mdpi.com/2076-3417/15/13/7237); title not seen)
  - "LADE 2026" ([Stony Brook PDF](https://www3.cs.stonybrook.edu/~stoller/papers/LADE-2026.pdf))

---
title: "Supplementary Information"
---

**MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation**

**Rijvan Beg**^1^\*

^1^Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India

\*Corresponding author: Rijvan Beg (e-mail: rijvan.beg@gmail.com)

**Contents.** Supplementary Tables S1–S19; Supplementary Equations S1–S16 (with Supplementary Table S3); Supplementary Notes 1 and 2; Supplementary Figures S1–S4; Supplementary References S1–S13.

**Numbering.** Numbers in square brackets refer to the reference list of the main text; numbers with the prefix S in square brackets refer to the Supplementary References at the end of this document. Figure, table and equation numbers of the main text follow the 14-item manuscript. In the 8-item version, Figs. 1–2 are Fig. 1a–c, Figs. 3–4 are Fig. 2a–b, Figs. 5–6 are Fig. 3a–c, Figs. 7 and 8 are Figs. 4 and 5, Figs. 9–10 are Fig. 6a–h, Table 3 is Table 2, and Tables 2 and 4 are Supplementary Tables S18 and S19. All generated text shown here is labelled generated and is scored against observed evidence; generated text never replaces the evidence it cites.

# Supplementary tables

**Supplementary Table S1.** **Literature matrix: 37 studies from the main reference list, their methods, the idea this study takes from each, their limitations and the research gaps they leave.**

| S.No. | Title | Methods/Techniques used | Idea used | Limitations | Research gaps | Citation |
|---|----------|------------|----------|----------|----------|----|
| 1 | MRm-DLDet: a memory-resident malware detection framework based on memory forensics and deep neural network | Memory dumps rendered as RGB images; ResNet-18 and attention-GRU with voting; 2,060 programs | Memory as primary evidence of resident malware | Random split; binary label only | No evidence-linked account; no anti-forensic test (G1) | [2] |
| 2 | XMal: A lightweight memory-based explainable obfuscated-malware detector | XGBoost on five memory-dump features selected by RFE; SHAP explanations | Few Volatility features can separate malware | Explanation is feature attribution; no temporal test | Labels and SHAP, not a cited narrative (G1) | [10] |
| 3 | An experimental assessment of inconsistencies in memory forensics | Experimental assessment of 360 Linux memory dumps for causal inconsistencies | Acquired memory can itself be inconsistent; gap facts needed | Linux only; effect on detectors not measured | Effect of evidence defects on generated findings unmeasured (G1, G3) | [5] |
| 4 | MeMalDet: A memory analysis-based malware detection framework using deep autoencoders and stacked ensemble under temporal evaluations | Deep autoencoder representations with a stacked ensemble; temporal evaluation; MemMal-D2024 dataset | D2 dataset and temporal-split protocol | Detection label only | No narration or claim validation (G1) | [26] |
| 5 | volGPT: Evaluation on triaging ransomware process in memory forensics with large language model | gpt-3.5-turbo reads Volatility pslist, vadinfo and malfind output as JSON; triage of ransomware processes | Nearest neighbour; volGPT-style reproduction | Hosted model; reasons uncited and judged qualitatively | Hallucination not measured; no evidence citation (G2, G3) | [13] |
| 6 | Causal inconsistencies are normal in Windows memory dumps (too) | Measurement of causal inconsistencies in more than 180 Windows 10 dumps (WinPmem) | Windows dumps carry normal inconsistencies | Effect on detectors and reports not measured | Gap and tamper facts must reach the report (G1, G3) | [6] |
| 7 | Detecting new obfuscated malware variants: A lightweight and interpretable machine learning approach | Random forest on CIC-MalMem-2022 with unseen-subtype hold-out; SHAP | Benchmark saturation; need for temporal splits | One dataset; hold-out by subtype, not time | Saturated benchmarks hide drift (G1) | [3] |
| 8 | Detecting hidden kernel modules in memory snapshots | Cross-view Volatility plugin over seven module sources (ModXRef) | Cross-view checks reveal memory hiding (T1014) | Linux kernel modules only; no false-positive count | Hiding effects on narration untested (G1) | [4] |
| 9 | HAGEN: Unveiling obfuscated memory threats via hierarchical attention-gated explainable networks | Hierarchical attention-gated network with class prototypes on CIC-MalMem-2022 | Benchmark saturation (baselines also reach 1.000) | Inconsistent test-set sizes; attention as explanation | Accuracy without evidence-linked account (G1) | [11] |
| 10 | An explainable memory forensics approach for malware analysis | General-purpose language models interpret Volatility output with a human in the loop | Language models can read memory-tool output | Workshop paper; no quantitative evaluation | No claim-level verification or citation (G2, G3) | [14] |
| 11 | THREATRACE: Detecting and tracing host-based threats in node level through provenance graph learning | Provenance-graph learning that detects and traces host threats at node level | Host provenance as evidence for findings | No ATT&CK labels or narrative; audit data, not EVTX | Node flags lack an evidence-cited account (G1) | [29] |
| 12 | MITREtrieval: Retrieving MITRE techniques from unstructured threat reports by fusion of deep learning and ontology | BERT sentence classifier fused with an ATT&CK ontology for technique retrieval | Technique attribution is error-prone (F2 at most 69%) | Works on report text, not host evidence | Attributed techniques need validation (G1, G3) | [31] |
| 13 | MOTIF: A malware reference dataset with ground truth family labels | Disarmed PE malware with family labels from public reports (EMBER features) | D4 dataset; open-set family findings | Long-tailed labels; no behaviour or timeline | Static labels without narrative (G1) | [30] |
| 14 | Assessing the impact of packing on static machine learning-based malware detection and classification systems | Measurement of packing effects on static ML detectors and family classifiers | Packing masks (T1027, T1027.002) | Static features only; no fusion | Packed files need corroboration from other evidence (G1) | [9] |
| 15 | Forensic detection of timestamp manipulation for digital forensic investigation | NTFS timestomp detection from file-system journals; new detection tool | Timestomping mask (T1070.006) | NTFS only; no rates in abstract | Not linked to ML findings or reports (G1) | [7] |
| 16 | Evaluating tamper resistance of digital forensic artifacts during event reconstruction | Scoring framework for tamper resistance of artefacts in event reconstruction | Tamper resistance of each evidence source | Qualitative scores | Effect on generated findings unmeasured (G1, G3) | [8] |
| 17 | ForensicLLM: A local large language model for digital forensics | LLaMA-3.1-8B fine-tuned with retrieval (RAFT) on forensic literature; local inference | Local open model; citation of sources | Answers knowledge questions, not case evidence; 13.4% unmatched citations | Citations point to papers, not evidence items (G2, G3) | [21] |
| 18 | Towards a standardized methodology and dataset for evaluating LLM-based digital forensic timeline analysis | Methodology and dataset for LLM timeline analysis scored by BLEU and ROUGE | Evaluation of forensic timelines | Overlap metrics; hosted model | Statement-level support not measured (G2, G3) | [17] |
| 19 | ChatGPT, Llama, can you write my report? An experiment on assisted digital forensics reports written using (local) large language models | ChatGPT-3.5 and local Llama-2-13B drafting report sections from a tool report | Report drafting by local models | Manual expert review only | No automatic validation or error rate (G2, G3) | [16] |
| 20 | LogPrécis: Unleashing language models for automated malicious log analysis | Language models assign attacker tactics to segments of Unix shell sessions | Tactic labelling of logs | Tactic labels, not an evidence-cited account | No error guarantee (G1) | [34] |
| 21 | TTPXHunter: Actionable threat intelligence extraction as TTPs from finished cyber threat reports | Domain-specific NLP extracting ATT&CK TTPs from threat reports | Technique extraction as a finding type | Report text, not host evidence | No grounding in evidence or guarantee (G1) | [35] |
| 22 | HunterAgent: Neuro-symbolic attack trace reconstruction under anti-forensics | LLM hypotheses checked by a deterministic verifier over surviving telemetry under log wiping | Deterministic checks before acceptance | Preprint; no memory evidence | No per-sentence citations or formal guarantee (G3) | [39] |
| 23 | Detecting hallucinations in large language models using semantic entropy | Semantic entropy over sampled meanings to detect confabulation | Sampling-based uncertainty as a baseline idea | Flags uncertainty, not lack of evidence support; costly on CPU | Support by cited evidence unmeasured (G3) | [53] |
| 24 | SelfCheckGPT: Zero-resource black-box hallucination detection for generative large language models | Consistency of sampled responses for black-box hallucination detection | Self-check baseline (R2, SelfCheckGPT-style) | A model can be consistently wrong | No evidence binding or error rate (G3) | [52] |
| 25 | Enabling large language models to generate text with citations | ALCE benchmark: generation with citations; citation recall and precision | Citation metrics CitP and CitR; ALCE-style reproduction | Citations prompted, not enforced; open-domain QA | No error-rate bound (G2, G3) | [46] |
| 26 | Grammar-constrained decoding for structured NLP tasks without finetuning | Grammar-constrained decoding with input-dependent grammars | Citation grammar over listed fact identifiers | Guarantees form, not truth | Cited facts must still entail the claim (G2) | [47] |
| 27 | FActScore: Fine-grained atomic evaluation of factual precision in long form text generation | Atomic-fact decomposition scored against a knowledge source (FActScore) | Factual precision over atomic claims | Precision only; one knowledge source | Completeness and guarantees missing (G3) | [49] |
| 28 | Language models with conformal factuality guarantees | Conformal back-off with entailment sets for correctness guarantees | Narrative-level conformal acceptance rule | Exchangeability; no structured evidence | Not shown on forensic evidence or under drift (G3) | [41] |
| 29 | SummaC: Re-visiting NLI-based models for inconsistency detection in summarization | Sentence-level NLI aggregation for inconsistency detection (SummaC) | Entailment scoring of claims against evidence text | Built for summaries; about one error in four | NLI verdicts need calibration (G3) | [40] |
| 30 | MiniCheck: Efficient fact-checking of LLMs on grounding documents | Small fact-checkers trained on synthetic data (MiniCheck) | Entailment checker V3 and independent labeller | General documents, not typed facts | No calibrated error guarantee (G3) | [50] |
| 31 | Hallucination-free? Assessing the reliability of leading AI legal research tools | Evaluation of retrieval-based legal research tools for hallucination | Retrieval alone does not prevent hallucination | Proprietary tools | No claim-level validation remedy (G2, G3) | [19] |
| 32 | Conformal prediction for labelling and updating online models in the presence of concept drift in cybersecurity | Conformal pseudo-labelling for online models under concept drift in security data | Drift weakens conformal benefits | Gains inconsistent across datasets | Per-period checks of guarantees needed (G3) | [58] |
| 33 | Blockchain-based digital chain of custody multimedia evidence preservation framework for internet-of-things | IPFS and Ethereum chain of custody for IoT multimedia evidence | Tamper-evident custody records | Public chain with gas costs | Generated text not recorded as provenance (G3) | [59] |
| 34 | Formalizing and benchmarking prompt injection attacks and defenses | Formal benchmark of five prompt-injection attacks and ten defences on ten LLMs | Escaping and delimiting evidence strings; injection test | Generic tasks, not forensic evidence | Evidence-borne injection in forensic narration untested (G3) | [62] |
| 35 | Prompt injection attacks on vision language models in oncology | Injection hidden in processed medical images against vision-language models | Injection through processed data | Image modality; hosted models | Small open models and log evidence untested (G3) | [20] |
| 36 | Leveraging LLMs for memory forensics: A comparative analysis of malware detection | Six hosted LLMs compared on Volatility 3 output of memory dumps | Language-model reading of memory evidence | Precision often below 20%; hosted models | No validation of statements (G2, G3) | [15] |
| 37 | OCR-APT: Reconstructing APT stories from audit logs using subgraph anomaly detection and LLMs | GNN subgraph anomaly detection followed by LLM report generation from audit logs | Detector-then-narrator pipeline | Provenance graphs, not feature facts | Report claims not validated against evidence (G2, G3) | [38] |

*Notes.* G1, detectors give labels, scores or attributions rather than an evidence-linked account, and anti-forensic effects on findings are unmeasured; G2, language-model forensic assistants return uncited free text judged qualitatively; G3, generated claims are not validated one by one, carry no stated error rate, are not recorded as provenance and can be steered by text planted in evidence. Methods and limitations are as described in each source; "Idea used" names what this study takes from it.

Supplementary Table S1 widens Table 1 of the main text from 11 representative studies to 37. Read each row from left to right: what the study did, what this study takes from it, what it leaves open and which of gaps G1–G3 that opening supports. Detectors on memory, host and file evidence (rows 1–16) leave G1; language-model assistants (rows 17–22 and 36–37) leave G2 and G3; grounding, validation, conformal and injection work (rows 23–35) supplies the components that this study combines and tests on forensic evidence.

**Supplementary Table S2.** **Comparable language-model methods for forensic and security reporting, grounding and claim validation, 2023–2026 (27 peer-reviewed methods; values as reported in each source).**

**(a) Method, venue, task and model**

| # | Method [ID] | Venue (type) | DOI | Task and evidence | Model(s) |
|-----|-----------------|-----------------|-----------------|---------------------------|-----------------|
| A1 | volGPT (Oh et al., 2024) [13] | Forensic Sci. Int.: Digit. Investig. 49, 301756 (Journal) | 10.1016/j.fsidi.2024.301756 | Triage of ransomware processes from Volatility pslist, vadinfo and malfind output (JSON); 16,436 processes, 5 ransomware families | gpt-3.5-turbo (hosted), temperature 0, majority of 3 runs |
| A2 | Lang & Schreck (2025) [15] | Digit. Threats Res. Pract. 6(4), 1–20 (Journal) | 10.1145/3748263 | Malware detection from Volatility 3 output of memory dumps (process injection, PowerShell Empire, Quasar RAT, MassLogger, DarkCloud, LockBit, LockiBot) | GPT-4o, o1, Gemini 2.0 Flash (with and without thinking), Grok 3 (with and without thinking); hosted |
| A3 | Michelet & Breitinger (2024) [16] | Forensic Sci. Int.: Digit. Investig. 48, 301683 (Journal) | 10.1016/j.fsidi.2023.301683 | Drafting forensic report sections from a fictive mobile case (mandate, lab log, Cellebrite report) | Llama-2-13B (local, 4-bit) and ChatGPT-3.5 |
| A4 | ForensicLLM (Sharma et al., 2025) [21] | Forensic Sci. Int.: Digit. Investig. 52, 301872 (Journal) | 10.1016/j.fsidi.2025.301872 | Digital-forensics questions answered with citations to the literature (2,244 test questions) | LLaMA-3.1-8B, 4-bit QLoRA, retrieval-augmented fine-tuning; local |
| A5 | Studiawan et al. (2025) [17] | Forensic Sci. Int.: Digit. Investig. 54, 301982 (Journal) | 10.1016/j.fsidi.2025.301982 | Timeline analysis tasks on a Plaso super-timeline of one Windows 11 scenario | ChatGPT-4o (web interface) |
| A6 | LogPrécis (Boffa et al., 2024) [34] | Comput. Secur. 141, 103805 (Journal) | 10.1016/j.cose.2024.103805 | Token-level tactic tagging of Unix shell sessions from honeypots (no narrative) | CodeBERT (about 130M parameters), fine-tuned |
| A7 | OCR-APT (Aly et al., 2025) [38] | ACM CCS 2025, 261–275 (Conference) | 10.1145/3719027.3765219 | APT story reconstruction from audit-log provenance graphs: GNN subgraph anomaly detection, then an LLM report with indicators | GPT-4o-mini (default); LLaMA3-8B local alternative |
| A8 | GenDFIR (Loumachi et al., 2025) [S1] | Computers (MDPI) 14(2), 67 (Journal) | 10.3390/computers14020067 | Incident timeline analysis from Windows event logs; 6 synthetic scenarios, 121 events | Llama 3.1 8B (local), mxbai-embed-large retrieval |
| A9 | AutoMalDesc (Apostu et al., 2026) [S2] | Proc. AAAI 40(1), 12–20 (Conference) | 10.1609/aaai.v40i1.36959 | Malicious-or-benign label and natural-language summary of scripts in 5 languages | Llama-3.3-70B-Instruct with LoRA, iterative self-training |
| A10 | Fujii & Yamagishi (2025) [S3] | ESORICS 2024 Workshops (LNCS), 5–28 (Workshop) | 10.1007/978-3-031-82362-6_1 | Explanations of decompiled malware functions (one ransomware sample, Ghidra) | GPT-4 (hosted) |
| A11 | MalEval (Zheng et al., 2026) [S4] | Proc. ACM Softw. Eng. 3(ISSTA), 2203–2224 (ISSTA 2026) (Conference (journal-format proceedings)) | 10.1145/3832187 | Android malware behaviour auditing with code evidence (255 APKs) | 7 models incl. Llama-3.1-8B, Qwen2.5-Coder-14B, Qwen3-32B, GPT-4o-mini, Gemini-2.5-Pro, Claude-3.7-Sonnet |
| B1 | SelfCheckGPT (Manakul et al., 2023) [52] | EMNLP 2023, 9004–9017 (Conference) | 10.18653/v1/2023.emnlp-main.557 | Sentence-level hallucination detection; 238 WikiBio passages (1,908 sentences) by text-davinci-003 | Black-box generator; NLI (DeBERTa-v3-large) or prompt scorers |
| B2 | Semantic entropy (Farquhar et al., 2024) [53] | Nature 630, 625–630 (Journal) | 10.1038/s41586-024-07421-0 | Confabulation detection by clustering sampled answers by bidirectional entailment | Several open and hosted LLMs; DeBERTa entailment |
| B3 | FActScore (Min et al., 2023) [49] | EMNLP 2023, 12076–12100 (Conference) | 10.18653/v1/2023.emnlp-main.741 | Factual precision of atomic facts in biographies against retrieved Wikipedia passages | InstructGPT decomposition; retrieval plus LM verifier |
| B4 | MiniCheck (Tang et al., 2024) [50] | EMNLP 2024, 8818–8847 (Conference) | 10.18653/v1/2024.emnlp-main.499 | Fact-checking claims against grounding documents (LLM-AggreFact) | RoBERTa, DeBERTa and Flan-T5 checkers |
| B5 | Conformal factuality (Mohri & Hashimoto, 2024) [41] | ICML 2024, PMLR 235:36029–36047 (Conference) | None (PMLR mohri24a) | Back-off of sub-claims so that every kept claim is correct with probability at least 1 − α | GPT-4 (frequency and self-reported scorers) |
| B6 | Conditional conformal claims (Cherian et al., 2024) [S5] | NeurIPS 2024, 114812–114842 (Conference) | 10.52202/079017-3645 | Claim filtering with conditional and level-adaptive conformal guarantees | Hosted LLMs (biographies, medical QA) |
| B7 | Chain-of-Verification (Dhuliawala et al., 2024) [S6] | Findings ACL 2024, 3563–3578 (Conference) | 10.18653/v1/2024.findings-acl.212 | Verify-then-revise generation (biographies, list questions) | Llama-65B |
| B8 | HalluCVE (Dao-Duy, 2026) [S7] | Eng. Technol. Horizons 43(2), 430206 (Journal) | 10.55003/ETH.430206 | Hallucination detection in LLM-written CVE descriptions (1,000 entries) | Five LLMs (names not confirmed) |
| C1 | ALCE (Gao et al., 2023) [46] | EMNLP 2023, 6465–6488 (Conference) | 10.18653/v1/2023.emnlp-main.398 | Question answering with document citations (ASQA, QAMPARI, ELI5) | ChatGPT and open LLMs |
| C2 | TechniqueRAG (Lekssays et al., 2025) [S8] | Findings ACL 2025, 20913–20926 (Conference) | 10.18653/v1/2025.findings-acl.1076 | ATT&CK technique annotation of threat-intelligence text | BM25, LLM re-ranker, fine-tuned Ministral-8B |
| C3 | SoK on TTP extraction (Büchel et al., 2025) [S9] | USENIX Security 2025, 4621–4641 (Conference) | None shown (artefact 10.5281/zenodo.15608555) | Systematisation and benchmark of TTP extraction from threat reports | Classical NLP, encoders and LLMs incl. Llama3.1-8B |
| C4 | ProveRAG (Fayyazi et al., 2025) [S10] | IEEE Access 13, 212815–212826 (Journal) | 10.1109/ACCESS.2025.3638251 | Vulnerability (CVE) exploitation and mitigation analysis with provenance | GPT-4o-mini; Llama-3.1-8B |
| C5 | TTP-LLM (Fayyazi et al., 2024) [S11] | ACSAC Workshops 2024, 255–261 (Workshop) | 10.1109/ACSACW65225.2024.00036 | ATT&CK tactic prediction from procedure descriptions | Hosted and open LLMs |
| C6 | RAGIntel (Alhuzali, 2025) [S12] | PeerJ Comput. Sci. 11, e3371 (Journal) | 10.7717/peerj-cs.3371 | Question answering for cyber-attack investigation over threat-intelligence corpora | Open and hosted LLMs |
| C7 | AttacKG+ (Zhang et al., 2025) [36] | Comput. Secur. 150, 104220 (Journal) | 10.1016/j.cose.2024.104220 | Attack-graph construction from threat reports | Hosted LLMs |
| C8 | AGIR (Perrina et al., 2023) [S13] | IEEE BigData 2023, 3053–3062 (Conference) | 10.1109/bigdata59044.2023.10386116 | Threat-intelligence report generation from formal entity graphs | Template generation plus ChatGPT rewriting |

**(b) Mechanism, reported result, code and reproducibility**

| # | Grounding or validation | Reported result (as published) | Code | Reproducible with an open 2–8B model on memory, host or static facts? | Use here |
|------|---------------------|-----------------------------|------------|------------------|-------------|
| A1 | Rule list and output template in the prompt; no claim validation | Accuracy 94.13% (TP 636, FN 19, FP 946, TN 14,835); precision 40.2% and recall 97.1% computed from these counts | Not released (on request); data public | Yes: rules and template published; reproduced here on D2 memory facts | Table 4 (reproduced and reported) |
| A2 | None (prompting on plugin output) | Precision "often < 20%" (abstract); the LockBit indicator was missed; per-model values not confirmed | Not confirmed | Partly: hosted models; prompts not confirmed | Table 4 (reported) |
| A3 | Analyst review of each section | No accuracy metric; about 10 s (ChatGPT) vs about 3 min (Llama-2-13B) per prompt; LLM potential rated high for introduction, items and methodology, low for discussion | Prompts on GitHub | Yes (prompts public), but no claim-level scoring | Supplementary only |
| A4 | Retrieved sources cited in each answer | 86.6% of answers correctly attributed (1,943 of 2,244); 300 citations matched no source | None given | Method yes (open 8B); its evidence is papers, not case facts | Table 4 (reported) |
| A5 | Reference answers from a deterministic timeline tool (dftpl) | Mean BLEU/ROUGE 0.134 without and 1.000 with the dftpl library | Code and data public (GitHub, Zenodo) | Yes (public data; open model possible) | Supplementary only |
| A6 | Supervised tagging | Accuracy 0.912, fidelity 0.669 (best model) | Code and models public | Not applicable (no generated text) | Supplementary only |
| A7 | Staged LLM investigation over detected subgraphs | Node-level F1 0.82–1.00 (detection stage) | Code and data public (GitHub, Zenodo) | Yes (LLaMA3-8B path); input is provenance graphs, not feature facts | Supplementary only |
| A8 | Retrieval of the top-k events for each analyst prompt | Fact accuracy 95.52%, relevance 94.51% | Not confirmed | Yes (open 8B on event-log facts) | Supplementary only |
| A9 | Quality filtering of self-generated training summaries | Detection accuracy 91.5% (mean over 5 languages, V2); 13–14 human-counted hallucinations in about 215 summaries | Code public (GitHub) | No at 2–8B (70B model) | Supplementary only |
| A10 | None; scored against a published analysis | Coverage 81.8–90.9% of 11 reference functions (decompiled input); 9.1–27.3% (disassembled input) | Prompts in the paper | Partly (open model possible; static code input) | Supplementary only |
| A11 | Evidence attribution scored: cited code exists and supports the claim | Llama-3.1-8B: cited evidence exists in 69.12% vs 86.63–92.55% for open models of 14B and more | Code public (GitHub) | Yes at 8B (code evidence, not memory facts) | Supplementary only |
| B1 | Consistency of each sentence with 20 stochastic samples (T 1.0) | Non-factual AUC-PR 93.42 (prompt scorer, GPT-3.5) and 92.50 (NLI scorer) | Code public (GitHub, pip) | Yes: reproduced here (5 samples, MiniCheck scorer, keep at 0.5) | Table 4 (reproduced) |
| B2 | Entropy over meaning clusters of 10 samples | Mean AUROC 0.790 vs 0.698 (P(True)) and 0.691 (naive entropy) over 30 task–model pairs | Code public (GitHub, Zenodo) | Yes for short answers; paragraphs need claim decomposition | Supplementary only |
| B3 | Atomic-fact decomposition and per-fact support | Automatic estimator within 2% of human factual precision | Code public (GitHub, pip) | Metric adopted (FactP) | Metric definition |
| B4 | Support probability, maximum over document chunks, threshold 0.5 | Balanced accuracy 74.7 vs 75.3 for GPT-4 | Code and models public | Used here as V3 (RoBERTa) and as the reference labeller (DeBERTa) | Component (V3, labeller) |
| B5 | Split-conformal threshold on claim scores | Factuality of biographies from about 25–30% to about 80% while keeping about half of the claims | Code public (GitHub) | Yes: reproduced here with self-reported confidence | Table 4 (reproduced) |
| B6 | Conditional conformal threshold; boosted scores | At α = 0.1, retained claims rise from 24% to 39% with boosted scores | Code public (GitHub) | Yes (needs labelled calibration claims) | Supplementary only |
| B7 | The model plans and answers verification questions, then revises | Biography FActScore from 55.9 to 71.4 | Not confirmed | Yes (prompting only) | Supplementary only |
| B8 | Entailment, lexical alignment, LLM judge and cross-model disagreement | Hallucination Index 0.480–0.820; up to 100% confabulation on CVEs after the model cut-off | Not confirmed | Partly (signals reproducible; data availability not confirmed) | Supplementary only |
| C1 | [n] document citations; citation recall and precision judged by an 11B NLI model | ChatGPT citation recall/precision 73.6/72.5 (ASQA) and 51.1/50.0 (ELI5) | Code and data public (GitHub) | Yes: reproduced here (ALCE instruction, zero-shot) | Table 4 (reproduced) |
| C2 | Retrieval and re-ranking of technique examples | Technique F1 74.02 (TRAM), 91.09 (Procedures), 50.19 (Expert) | Code, data and 8B checkpoints public | Yes at 8B with labelled fact-to-technique pairs | Supplementary only |
| C3 | Retrieval-augmented prompting vs fine-tuning | Llama3.1-8B TRAM2 F1 49.2 (prompting), 54.1 (with retrieval), 72.5 (fine-tuned) | Artefact public (Zenodo; badges Available, Functional, Reproduced) | Yes at 8B | Supplementary only |
| C4 | Retrieval plus self-critique with quoted supporting text | Correct exploitation/mitigation 95%/80% (GPT-4o-mini); 69%/74% (Llama-3.1-8B) | Code public (GitHub; Ollama path) | Yes at 8B (CVE text, not host evidence) | Supplementary only |
| C5 | Retrieval of ATT&CK reference pages | F1 0.68 with retrieval vs 0.60 without; 0.95 with the exact reference page | Code public (GitHub) | Yes | Supplementary only |
| C6 | Hybrid BM25 and dense retrieval | RAGAS faithfulness 0.036–0.345; never above its no-retrieval baseline | Repository without code | Partly | Supplementary only |
| C7 | ATT&CK definitions in the prompt (no retriever) | Technique precision/recall/F1 0.545/0.588/0.566 on 15 reports (arXiv v1) | Release announced upon acceptance | Partly | Supplementary only |
| C8 | Generation constrained by the entity graph | Recall 0.99 with no hallucination introduced (as reported) | Not checked | Partly (hosted rewriting step) | Supplementary only |

Notes: groups A (reporting from forensic or security evidence), B (grounding, hallucination detection and claim validation) and C (retrieval-augmented or citation-producing generation in security); rows are numbered within each group (A1–A11, B1–B8, C1–C8) and parts (a) and (b) share the numbering. All results are reported in the cited source on its own data; "computed" marks arithmetic on published counts. Code: availability as stated by the authors at the time of checking. Reproducible: whether the method can run with an open 2–8B model on memory, host-log or static-file evidence facts. Use here: Table 4 (reproduced or reported), a component or metric of the proposed framework, or this table only. IDs are Reference Verification Log entries; LLM, large language model; NLI, natural language inference; RAG, retrieval-augmented generation; CTI, cyber threat intelligence; TTP, tactics, techniques and procedures.

Supplementary Table S2 is the evidence base for the comparison in Table 4. It shows that published forensic assistants describe evidence without checking each statement against it, that published claim checks were built and tested on open-domain text, and that security work with retrieval maps reports to techniques rather than narrating from memory, host and file evidence. The 6 rows marked for Table 4 are the methods that could run on the same evidence; the others place the work and support the gaps G2 and G3 behind objectives O2 and O3.

**(c) Reproduced methods: protocol and deviations.** All four reproductions use Gemma 4 E2B (instruction-tuned, Q8_0) under the same llama.cpp build and slot settings as the main run, the evidence facts and findings of the 90 evaluation units (30 per modality; volGPT-style only on the 27 E2 units of the D2 test periods), the reference labels and the claim metrics. A claim counts as true when the evidence supports it (MiniCheck-DeBERTa-v3-Large support ≥ 0.5 on its cited evidence or on all evidence of the unit), the deterministic label checks pass and no contradiction is found; FactP, Comp and UR are computed exactly as in Table 3.

| Method | Published protocol (reported) | This study (measured, same data and model) | Deviation and reason |
|---------|-----------------------------|--------------------------------------|------------------------|
| SelfCheckGPT-style [52] | 20 stochastic samples (temperature 1.0) of the same model; each sentence scored for consistency with the samples (BERTScore, QA, n-gram, NLI or prompt variants); WikiBio passages (reported in ref. 52) | Main response: the R2 retrieval narrative (same model and prompt). Each claim's support in each of 5 samples (temperature 0.7, top-p 0.9, seeds 1–5) is scored by MiniCheck-RoBERTa-Large [50]; claims with mean support ≥ 0.5 are kept and delivered. 90 units, 831 claims. | 5 samples instead of 20 (CPU budget); MiniCheck in place of the published NLI scorer; sampling settings of the R2 self-check, so that the 30 SUB units reuse the main-run samples |
| ALCE-style [46] | Top-5 retrieved passages as numbered documents; the ALCE instruction to cite [n] in every sentence; citation recall and precision judged by an 11B NLI model; ASQA, QAMPARI and ELI5 (reported in ref. 46) | The ALCE instruction and document format, verbatim; documents are the unit's evidence facts (same fact budget and rank rule as the proposed framework), the detector findings and the same three ATT&CK v20.1 passages. Each sentence is a claim (at most 12); [n] maps to the cited fact, finding or ATT&CK passage. Greedy decoding; 90 units, 270 claims, all delivered. | Zero-shot: the two ALCE demonstrations do not fit the 2,048-token slot; MiniCheck-DeBERTa-v3-Large (the reference labeller) in place of the 11B NLI judge; ATT&CK passages count as context, not as evidence |
| Conformal factuality [41] | Claims of a generated answer scored (self-consistency, ordinal or model confidence); split-conformal threshold so that all kept claims are true with probability ≥ 1 − α; FActScore biographies and question answering (reported in ref. 41) | Claims: the proposed framework's raw claims (seed 1, before validation). Score: the narrator's own confidence for each claim, given the same evidence. Threshold: the ⌈(n + 1)(1 − α)⌉-th smallest calibration score per modality (α = 0.05, n = 40 calibration units each); claims scoring above it are delivered. 90 units, 809 claims. | One score (self-reported confidence) of the several the paper tests; claim truth from the reference labels instead of human annotation |
| volGPT-style [13] | Investigator persona, Volatility pslist, vadinfo and malfind output as JSON with each key explained, triage rules and a fixed answer template; gpt-3.5-turbo, temperature 0, majority of 3 runs; ransomware processes (reported in ref. 13) | The same prompt structure over the observed Volatility features of each E2 unit (aggregate plugin counts of D2, grouped by plugin as JSON, each key explained), with rules for malfind, hidden processes or modules and anonymous callbacks; verdict, indicators and summary; greedy decoding. 27 E2 units, 169 claims, all delivered. | D2 offers aggregate plugin features, not per-process output, so the verdict is per memory image; one greedy run instead of a majority of three; open 2B model instead of a hosted model |

**Supplementary Table S3.** **Notation of the mathematical model, in order of first use.** Equation numbers refer to the Methodology; S numbers to Supplementary Equations.

| Symbol | Meaning | First use |
|------------------|-------------------------------------------------------------------|---------------|
| $a$, $d(a)$ | Acquired item (byte string) and its SHA-256 digest | (1) |
| $H$ | SHA-256 hash function | (1) |
| $e_i$, $h_i$, $h_0$ | Ledger entry $i$, its chain hash, and the initial value $0^{256}$ (256 zero bits) | (1) |
| $\mathrm{canon}(\cdot)$, $\Vert$ | Canonical JSON (sorted keys, no spaces, UTF-8); byte concatenation | (1) |
| $B$, $n_b$ | Ledger batch closed with one report; its number of entries | (2) |
| $i_s$, $i_e$ | First and last entries of batch $B$ | (2) |
| $\Lambda_B$, $\mathrm{MTH}$ | Merkle root of $B$; RFC 6962 tree hash (leaf prefix 0x00, node prefix 0x01) | (2) |
| $\mathrm{sig}_B$, $\mathrm{Sign}_{\mathrm{sk}}$, $\mathrm{sk}$ | Ed25519 signature of the batch record, signing function and local key | (2) |
| $t_B$ | UTC time at which batch $B$ is closed | (2) |
| $q_H$ | Hash evaluations available to the adversary | (3) |
| $\varepsilon_{\mathrm{sig}}$ | Adversary's advantage in forging an Ed25519 signature | (3) |
| $\mathrm{ps}(x)$, $\mathrm{trunc}_{64}$ | Keyed pseudonym of identifier $x$; first 64 bits of a digest | (4) |
| $K$, $\omega$ | HMAC key, stored apart from the evidence; identifier kind (user, host, IP) | (4) |
| $\mathrm{nfkc}(\cdot)$ | Unicode NFKC normalisation with lower-casing | (4) |
| $n_p$ | Distinct identifiers pseudonymised under one key | (4) |
| $u$ | Incident | (5) |
| $j$, $v_j$ | Feature index and value | (5) |
| $Q_j$, $n_B$ | Benign training-period values of feature $j$; their number $\lvert Q_j\rvert$ | (5) |
| $q_j$ | Mid-rank quantile of $v_j$ among $Q_j$ | (5) |
| $F_u$, $K_{\max}$ | Evidence facts of incident $u$; at most 40 | (5) |
| $\Phi_u$, $\mathcal R$ | Gap and tamper facts of $u$; always-report feature list | (5) |
| $f_k$ | Evidence fact $(\mathrm{mod}_k,\mathrm{art}_k,v_k,q_k,w_k,\eta_k)$: modality, artefact, value, quantile, window, hash | (5) |
| $D$, $x$, $\tilde x$ | Number of features; feature vector before and after masking | (6) |
| $m$ | Mask: 1 keeps a feature, 0 marks it as affected | (6) |
| $a$ (technique), $\tau_a$ | Anti-forensic technique and its effect on the affected group | (6) |
| $y$ | Label of a record (malicious or benign) | (6) |
| $x_{\mathrm{obs}}$ | Unmasked part of $x$ | (6) |
| MCAR, MAR, MNAR | Missing completely at random, at random, not at random | (6) |
| $\theta$, $N$ | Encoder parameters; training units | (7) |
| $y^{\mathrm d}_i$, $y^{\mathrm f}_i$, $y^{\mathrm t}_{ia}$ | Detection, family and technique-$a$ labels of unit $i$ | (7) |
| $z$, $z_{ia}$ | Logits; technique logit | (7) |
| $\sigma$, $\lambda_1$–$\lambda_3$ | Logistic function; loss weights | (7) |
| $T$, $\hat p_T$ | Temperature; temperature-scaled probability | (8) |
| ECE, $\mathcal S_\ell$, $n_e$ | Expected calibration error; its 15 equal-width bins; evaluation units | (8) |
| acc, conf | Accuracy and mean confidence within a bin | (8) |
| $\mathrm{BM25}(Q,d)$ | Best Match 25 score of query $Q$ for description $d$ | (9) |
| $N_d$, $n_w$ | Number of ATT&CK v20.1 descriptions (706); number containing word $w$ | (9) |
| $\mathrm{tf}(w,d)$, $\lvert d\rvert$, $\bar d$ | Term frequency; description length; mean length | (9) |
| $k_1$, $b$ | BM25 constants (1.2 and 0.75) | (9) |
| $Q_u$, $L(Y_u)$, $D_u$ | Fact text of $u$; descriptions of techniques named in findings; the three retrieved descriptions | (9) |
| $Y_u$, $p_y$ | Findings of $u$; calibrated probability of finding $y$ | (9), (13) |
| $\psi$, $p_\psi$ | Language-model parameters; next-token distribution | (10) |
| $N=(w_1,\ldots,w_{T_g})$ | Generated narrative and its tokens | (10) |
| $T_g$, $T_p$ | Generated tokens (≤ 300); prompt tokens (≤ 1,500) | (10), (25) |
| $\mathcal G$, $\Omega_t$ | Citation grammar (template T3); tokens allowed at step $t$ | (10) |
| $W$, $W_0$ | Adapted and frozen projection weights | (11) |
| $\mathbf B$, $\mathbf A$, $r_L$, $\alpha_L$ | LoRA factors, rank (8) and scaling (16) | (11) |
| $d_{\mathrm{in}}$, $d_{\mathrm{out}}$ | Input and output dimensions of a projection | (11) |
| $\mathcal C_u$, $c$, $m_u$ | Claims of narrative $u$; a claim; their number (≤ 12) | (12) |
| $F(c)$, $Y(c)$ | Facts and findings cited by claim $c$ | (12) |
| $\mathrm{type}(c)$ | Observed (cites no finding) or inferred | (12) |
| $V_1$, $V_2$, $V_4$, $V_5$ | Deterministic validators: citation and hash; value and entity; ATT&CK consistency; timeline order | (12) |
| $V_3$, $p_{\mathrm{ent}}(c)$ | Entailment validator; probability that the cited text entails $c$ | (12) |
| $\Pi(c)$ | 1 for observed claims; smallest calibrated probability of the cited findings for inferred claims | (13) |
| $s(c)$ | Claim score | (13) |
| $\delta(c)$ | Decision: validated, unsupported or withheld | (14) |
| $\nu_u$, $d_u$, $d_i$, $n_0$ | Novelty p-value; mean distance to the 10 nearest calibration incidents; that distance for calibration incident $i$; number of calibration incidents | (14) |
| $\alpha_{\mathrm{nov}}$ | Novelty level (0.01) | (14) |
| $n$, $i$ | Calibration narratives and their index | (15) |
| $\mathrm{lab}(c)$ | Reference label: supported or unsupported by the cited facts and findings | (15) |
| $r_i$, $r_{(k)}$ | Smallest score of an unsupported claim passing $V_1$, $V_2$, $V_4$, $V_5$ in narrative $i$ (+∞ if none); $k$-th smallest | (15) |
| $k$ | $\lfloor\alpha(n+1)\rfloor$ | (15) |
| $\hat\tau$ | Acceptance threshold $r_{(k)}$ ($-\infty$ if $k<1$) | (14), (15) |
| $\alpha$ | Target level (0.05; sensitivity 0.10 and 0.20) | (15) |
| $\mathcal V$, $U$ | Validated claims of a narrative; number of them that are unsupported | (15) |
| FDR | False-discovery rate $\mathbb E[U/\max(1,\lvert\mathcal V\rvert)]$ | (15) |
| $P$, $Q$, $F_P$, $F_Q$ | Calibration and test periods; distribution functions of $r$ in each | (16) |
| $\Delta_+$, $d_{\mathrm{TV}}$ | One-sided Kolmogorov distance $\sup_x[F_Q(x)-F_P(x)]$; total variation distance | (16) |
| $\mathcal A$, $\mathcal A^+$ | Assessed claims; those true under the reference labels | (17) |
| $G_u$, $M(\cdot)$ | Ground-truth facts of $u$; ground-truth facts stated by claims | (17) |
| $\vDash$, $\nvDash$, $\mathrm{rel}(f,c)$ | Entails; does not entail; $f$ entails $c$ or is needed for $F(c)\cup Y(c)$ to entail $c$ | (17) |
| FactP, Comp, CitP, CitR, UR, CR | Factual precision, completeness, citation precision and recall, unsupported-claim and contradiction rates | (17) |
| $\Gamma_u$ | Statements entailed by $F_u\cup Y_u$ | (18) |
| $\kappa_u$, $\tilde\kappa_u$ | Evidence coverage before and after masking | (18) |
| $m_{\max}$, $g_{\max}$ | At most 12 claims per narrative; most ground-truth facts one claim states | (18) |
| $\rho$, $s_g$ | Mask rate; independent artefacts supporting ground-truth fact $g$ | (18) |
| $\mathbb 1[\cdot]$ | Indicator function | (18) |
| $\pi$ | Prevalence | (19) |
| TPR, FPR, PPV, PPV* | True- and false-positive rates; positive predictive value; its target | (19) |
| TP, FP, TN, FN | True and false positives and negatives | (20) |
| $F_1$, MCC | F1 score; Matthews correlation coefficient | (20) |
| AUT, $f_j$, $N_p$ | Area under time; metric value in test period $j$; number of test periods | (21) |
| Adv, $\mathrm{BA}_{\mathrm{MI}}$ | Membership-inference advantage; balanced accuracy of the attack | (22) |
| $\phi$, $m^+$, $m^-$, $\mathrm{AUC}_m$ | Mask-only classifier; masks of a malicious and a benign record; its ROC-AUC | (23) |
| $C_L$, $c_H$, $c_{\mathrm{sig}}$ | Ledger cost per report; cost of one hash; of one signature | (24) |
| $\lvert\mathrm{proof}\rvert$ | Inclusion-proof length (hashes) | (24) |
| $t_{\mathrm{gen}}$, $v_{\mathrm{pf}}$ | Generation time per narrative; prefill rate (tokens per second) | (25) |
| $P_a$, $b_w$, $B_{\mathrm{mem}}$ | Active parameters; bytes per weight; sustained memory bandwidth | (25) |
| FLOP | Floating-point operations per narrative | (25) |
| $\varepsilon_{\mathrm{prf}}$ | Advantage in distinguishing HMAC-SHA-256 from a random function | S3 |
| $J$, $\pi_u$, $G_P$, $G_Q$ | Unsupported claims per narrative, their probability, and score distribution functions in the simulation model | S6 |
| $W$ (S8), $X$, $N_t$ | Conditional error rate given the calibration set; narratives with an accepted unsupported claim among $N_t$ test narratives | S8 |

## Supplementary Equations S1–S16

Each block gives the derivation behind a Methodology equation and names the checks in `s3_checks.py` that verify it.

**Supplementary Equation S1 (tamper detection, equation 3).** The verifier holds each signed batch record ($i_s$, $i_e$, $\Lambda_B$, $h_{i_e}$, $t_B$, $\mathrm{sig}_B$). Suppose an altered ledger passes verification. If the signed record changed, sig~B~ is a valid signature on a new message, which happens with probability at most ε~sig~. Otherwise the recomputed head and root equal the signed ones. Let $i^*$ be the last altered entry; its sequence number and back-link are inside $\mathrm{canon}(e_{i^*})$, so deletion and reordering also alter it. Walking forward from $i^*$, the first index at which the hash inputs differ but the outputs agree is a collision of *H*; such an index must exist because the head $h_{i_e}$ is unchanged. The same argument applies to Λ~B~, where the prefixes 0x00 and 0x01 keep leaves and nodes apart. For a random oracle with 256-bit outputs and *q*~H~ evaluations, a union bound over pairs gives

$$\begin{aligned}P(\text{undetected})&\le P\big(\exists\,x\ne x':H(x)=H(x')\big)+\varepsilon_{\mathrm{sig}}\\ &\le\binom{q_H}{2}2^{-256}+\varepsilon_{\mathrm{sig}}=\frac{q_H(q_H-1)}{2^{257}}+\varepsilon_{\mathrm{sig}}\end{aligned}$$

EQNUM(S1)

Truncating a signed batch changes *i*~e~ or leaves entries missing from it, and is detected; entries after the last signed batch are not protected, which is why a batch is closed with every report. Checks A1–A4b: the union bound simplifies symbolically; with 16-bit truncated hashes the collision rate (0.070 ± 0.008 for 100 inputs) stays below the bound (0.076), and undetected edits occur at the collision rate.

**Supplementary Equation S2 (Merkle cost, equation 24).** RFC 6962 splits *n*~b~ leaves at the largest power of two *k* < *n*~b~. Counting one hash per leaf and per internal node,

$$\begin{gathered}\#H(1)=1,\qquad \#H(n_b)=\#H(k)+\#H(n_b-k)+1\ \Rightarrow\ \#H(n_b)=2n_b-1\\ \lvert\mathrm{proof}\rvert\le1+\lceil\log_2\max(k,n_b-k)\rceil=\lceil\log_2n_b\rceil\end{gathered}$$

EQNUM(S2)

because $k=2^{\lceil\log_2 n_b\rceil-1}\ge n_b-k$. Adding the *n*~b~ chain hashes of equation (1) gives the 3*n*~b~ − 1 hashes of equation (24). Check A5 confirms the hash count, the proof length and proof verification for every leaf of trees with 1–128 leaves, and agreement with `s2proto.mth`.

**Supplementary Equation S3 (pseudonym collisions, equation 4).** If HMAC-SHA-256 under a secret key is a pseudorandom function, the 64-bit tags of distinct inputs are indistinguishable from independent uniform strings except with advantage ε~prf~, so

$$\begin{aligned}P\big(\exists\,x\ne x':\mathrm{ps}(x)=\mathrm{ps}(x')\big)&\le\binom{n_p}{2}2^{-64}+\varepsilon_{\mathrm{prf}}\\ &=\frac{n_p(n_p-1)}{2^{65}}+\varepsilon_{\mathrm{prf}}\end{aligned}$$

EQNUM(S3)

Equation (4) omits the negligible ε~prf~. The kind ω enters the input, so a user and a host with the same string receive different tags. Check A7: 1.07 × 10^−9^ for 198,842 identifiers; the bound reaches 10^−6^ at 6,074,001 identifiers per key.

**Supplementary Equation S4 (benign false-fact rate, equation 5).** For a continuous feature and a benign value exchangeable with the *n*~B~ table values, the number *L* of table values below it is uniform on {0, …, *n*~B~}, and *q*~j~ = *L*/*n*~B~. Hence

$$\begin{aligned}P(\text{fact}\mid\text{benign})&=P\Big(\frac{L}{n_B}<0.05\Big)+P\Big(\frac{L}{n_B}>0.95\Big)\\ &=\frac{\lceil0.05\,n_B\rceil+n_B-\lfloor0.95\,n_B\rfloor}{n_B+1}\to0.1\quad\text{as }n_B\to\infty\end{aligned}$$

EQNUM(S4)

which is 1,466/14,650 = 0.10007 for *n*~B~ = 14,649 (checks B1–B3; simulated 0.0996 ± 0.0008 over 300 tables). For a discrete feature with atom masses *p*~v~ and upper-tail mass *S*(*v*) = P(*X* > *v*), an atom yields a fact in the upper tail when *S*(*v*) + *p*~v~/2 < 0.05. The lowest such atom $v^*$ has $p_{v^*}<0.1$, and the total mass of qualifying atoms is $S(v^*)+p_{v^*}<0.05+p_{v^*}/2<0.1$; the same holds for the lower tail, so the rate is below 0.2 (check B4: maximum 0.199 over 20,000 random distributions; a two-point feature with *P*(*X* = 1) = 0.08 gives 0.08, and with 0.12 gives 0).

**Supplementary Equation S5 (conformal guarantee, equation 15).** A new narrative contains a validated unsupported claim only if some unsupported claim passing *V*~1~, *V*~2~, *V*~4~ and *V*~5~ has *s*(*c*) ≤ τ̂ (the novelty gate only withholds more), that is, only if *r*~n+1~ ≤ τ̂ with *r*~n+1~ finite. Break ties at +∞ with an independent uniform jitter, which does not change this event. If *r*~1~, …, *r*~n+1~ are exchangeable, the rank *R* of *r*~n+1~ among all *n* + 1 values is uniform on {1, …, *n* + 1}, and *r*~n+1~ ≤ *r*~(k)~ implies *R* ≤ *k*. Therefore

$$\begin{gathered}P(U_{n+1}\ge1)\le P\big(r_{n+1}\le r_{(k)}\big)\le P(R\le k)=\frac{k}{n+1}=\frac{\lfloor\alpha(n+1)\rfloor}{n+1}\le\alpha\\ \frac{U}{\max(1,\lvert\mathcal V\rvert)}\le\mathbb 1[U\ge1]\ \Rightarrow\ \mathrm{FDR}\le P(U\ge1)\end{gathered}$$

EQNUM(S5)

*k* ≥ 1 requires *n* ≥ ⌈1/α⌉ − 1, that is 19, 9 and 4 for α = 0.05, 0.10 and 0.20; with *k* = 0, τ̂ = −∞ withholds every claim. The guarantee is marginal (over calibration and test draws) and relative to the reference labels [41,54]. Checks H1–H3, H7 and H8.

**Supplementary Equation S6 (exact rates of the design-stage simulation model).** In the design-stage simulation, a narrative has 1 + Poisson(9) claims, each unsupported with probability π~u~ = 0.1, so the number of unsupported claims is *J* = Bernoulli(π~u~) + Poisson(9π~u~). Unsupported scores follow Beta(4, 2) in the calibration period, *G*~P~(*x*) = 5*x*^4^ − 4*x*^5^, and Beta(3, 3) under the shift, *G*~Q~(*x*) = 10*x*^3^ − 15*x*^4^ + 6*x*^5^. With *r* the minimum of *J* scores and τ̂ the *k*-th order statistic of *n* calibration values,

$$\begin{gathered}F(x)=1-\mathbb E\big[(1-G(x))^J\big]=1-\big(1-\pi_uG(x)\big)e^{-9\pi_uG(x)}\\ P(r=\infty)=0.9\,e^{-0.9},\qquad P_\bullet=\int_0^1F_\bullet(x)\,dH_k(x)+F_\bullet(1)\,P(\hat\tau=\infty)\end{gathered}$$

EQNUM(S6)

where *dH*~k~(*x*) = *n*·C(*n* − 1, *k* − 1)*F*~P~(*x*)^k−1^(1 − *F*~P~(*x*))^n−k^ *dF*~P~(*x*), *F*~•~ is *F*~P~ or *F*~Q~ and P(*r* = ∞) = 0.366. Numerical integration (checks H4–H6) gives 0.0392, 0.0498 and 0.0500 without the shift and 0.164, 0.200 and 0.203 with it, for *n* = 50, 200 and 1,000; the design-stage Monte Carlo values (0.0359 ± 0.0036, 0.0488 ± 0.0032, 0.0502 ± 0.0032; 0.159 ± 0.009, 0.206 ± 0.007, 0.203 ± 0.006) agree within twice their stated half-widths.

**Supplementary Equation S7 (drift, equation 16).** Within each period, narratives are independent and identically distributed: calibration values *r*~i~ follow *F*~P~ and a test value follows *F*~Q~. τ̂ depends only on calibration data, so

$$\begin{gathered}P_Q(r_{n+1}\le\hat\tau)=\mathbb E\big[F_Q(\hat\tau)\big]\le\mathbb E\big[F_P(\hat\tau)\big]+\sup_x\big[F_Q(x)-F_P(x)\big]\le\frac{k}{n+1}+\Delta_+\\ \Delta_+\le\sup_A\lvert Q(A)-P(A)\rvert=d_{\mathrm{TV}}(P,Q)\end{gathered}$$

EQNUM(S7)

The one-sided Kolmogorov distance Δ~+~ is never larger than the total variation distance used in the general results of ref. 57, and is estimable from labelled calibration and test *r* values. In the simulation the two score densities cross once, so Δ~+~ = *d*~TV~ = 0.224 (at score 0.521) and the bounds are 0.263, 0.274 and 0.274 (check H6).

**Supplementary Equation S8 (per-period variability and the P4 test).** After jittering, the conditional error rate given the calibration set, *W* = *F*~P~(τ̂), is the *k*-th uniform order statistic of *n*, so $W\sim\mathrm{Beta}(k,n+1-k)$ for continuous scores (and is stochastically smaller when *r* has an atom at +∞). The number *X* of *N*~t~ test narratives with an accepted unsupported claim is then at most beta-binomial:

$$\begin{gathered}W\sim\mathrm{Beta}(k,\,n+1-k),\qquad P(X=x)=\binom{N_t}{x}\frac{\mathrm B(x+k,\,N_t-x+n+1-k)}{\mathrm B(k,\,n+1-k)}\\ \text{reject if }P(X\ge x_{\mathrm{obs}})\le0.025\end{gathered}$$

EQNUM(S8)

with B the beta function. Critical counts (reject at or above, one-sided 0.025): 24 of 200 for *n* = 50; 46 of 500 and 88 of 1,000 for *n* = 200; 71 of 1,000 for *n* = 1,000. At *n* = 200, *W* has standard deviation 0.0153 and exceeds 0.065 in 15.7% of calibration draws (check H9), so a period can show a realised rate well above α without any violation. A per-period Clopper–Pearson rule that ignores *W*'s spread flagged 16.7% of exchangeable periods, while the beta-binomial rule at 0.05 had a simulated size of 0.049 (checks H10–H11).

**Supplementary Equation S9 (grounding limit, equation 18).** Let $\mathcal V_u^+$ be the validated claims that are true. A ground-truth fact in $M(\mathcal V_u^+)$ is either expressible (in Γ~u~) or stated by a claim that *F*~u~ ∪ *Y*~u~ does not entail; such a claim is not entailed by its own citations either, so it is unsupported and *U*~u~ ≥ 1. Each validated claim states at most *g*~max~ ground-truth facts and there are at most *m*~max~ claims. Hence

$$\begin{gathered}\mathrm{Comp}_u\le\frac{\lvert G_u\cap\Gamma_u\rvert+\lvert G_u\setminus\Gamma_u\rvert\,\mathbb 1[U_u\ge1]}{\lvert G_u\rvert}\le\kappa_u+\mathbb 1[U_u\ge1]\\ \mathrm{Comp}_u\le\frac{m_{\max}g_{\max}}{\lvert G_u\rvert},\qquad P\Big(\bigcup_{\ell=1}^{s_g}\{\text{artefact }\ell\text{ kept}\}\Big)=1-\rho^{s_g}\end{gathered}$$

EQNUM(S9)

Taking expectations and applying equation (15) gives E[Comp] ≤ E[κ~u~] + α. Under MCAR masking, fact *g* stays expressible when at least one of its *s*~g~ independent artefacts survives. Content of a cleared channel has *s*~g~ = 1 and ρ = 1, so only the gap fact remains expressible. Toy simulation (checks I1–I2; 15,000 test narratives, base coverage 0.8, α = 0.05): no narrative violated the per-narrative bound, simulated coverage matched 0.8(1 − ρ^*s*^) within 0.01, and completeness was 0.36 without masks, 0.16, 0.25 and 0.30 at ρ = 0.5 for *s* = 1, 2 and 3, and 0.0015 at ρ = 1.

**Supplementary Equation S10 (BM25 properties, equation 9).** With *c*~d~ = *k*~1~(1 − *b* + *b*\|*d*\|/*d̄*),

$$\begin{gathered}\mathrm{IDF}(w)=\ln\Big(1+\frac{N_d-n_w+0.5}{n_w+0.5}\Big)>0\\ \frac{\partial}{\partial\,\mathrm{tf}}\frac{\mathrm{IDF}(w)\,\mathrm{tf}\,(k_1+1)}{\mathrm{tf}+c_d}=\frac{\mathrm{IDF}(w)(k_1+1)c_d}{(\mathrm{tf}+c_d)^2}>0\\ \lim_{\mathrm{tf}\to\infty}\frac{\mathrm{IDF}(w)\,\mathrm{tf}\,(k_1+1)}{\mathrm{tf}+c_d}=\mathrm{IDF}(w)(k_1+1)\end{gathered}$$

EQNUM(S10)

At tf = 1 and \|*d*\| = *d̄* a term equals IDF(*w*). A repeated word therefore contributes at most 2.2 times its IDF, and a word found in all 706 descriptions contributes 0.0007, which is why look-up of the techniques named in findings precedes BM25. Checks E1–E3 (equation 9 reproduces `s2proto.BM25` scores exactly).

**Supplementary Equation S11 (temperature scaling, equation 8).** With β = 1/*T* > 0 the arg max of *z*~y~/*T* equals that of *z*~y~, and for label *y*~i~

$$\begin{gathered}\mathrm{NLL}(\beta)=-\beta z_{y_i}+\ln\sum_{y'}e^{\beta z_{y'}}\\ \frac{d^2\,\mathrm{NLL}}{d\beta^2}=\sum_{y'}p_\beta(y')z_{y'}^2-\Big(\sum_{y'}p_\beta(y')z_{y'}\Big)^2=\mathrm{Var}_{p_\beta}(z)\ge0,\qquad \frac{\partial\ell_{\mathrm{CE}}}{\partial z}=p-e_y\end{gathered}$$

EQNUM(S11)

so the mean negative log-likelihood is convex in β and a one-dimensional search finds the fitted temperature; the last identity (with one-hot vector *e*~y~) is the gradient of the cross-entropy terms of equation (7). Checks D1–D3: on over-confident synthetic logits (true temperature 2) the fit gave *T̂* = 1.99, ECE fell from 0.177 to 0.008, and no predicted class changed.

**Supplementary Equation S12 (mask-only AUC, equation 23).** If *m* is independent of *y*, the scores φ(*m*^+^) and φ(*m*^−^) are independent and identically distributed. For a score taking values with probabilities π~1~, …, π~K~,

$$\mathrm{AUC}_m=\sum_{i>j}\pi_i\pi_j+\tfrac12\sum_i\pi_i^2=\tfrac12\Big(\sum_i\pi_i\Big)^2=\tfrac12$$

EQNUM(S12)

and the continuous case follows by symmetry. Independence of *m* and *y*, not MCAR as such, is what matters: masks that are missing at random given a feature correlated with *y* leak the label. Checks C2–C3: equal-rate masks gave 0.507 (95% CI 0.486–0.527) and feature-dependent masks 0.721 (0.703–0.739) with a naive Bayes classifier on 3,000 test records.

**Supplementary Equation S13 (base-rate precision, equation 19).** By Bayes' rule,

$$\begin{gathered}\mathrm{PPV}=P(y=1\mid\hat y=1)=\frac{P(\hat y=1\mid y=1)P(y=1)}{P(\hat y=1)}=\frac{\mathrm{TPR}\,\pi}{\mathrm{TPR}\,\pi+\mathrm{FPR}(1-\pi)}\\ \mathrm{PPV}\ge\mathrm{PPV}^*\iff\mathrm{FPR}\le\frac{\mathrm{TPR}\,\pi(1-\mathrm{PPV}^*)}{\mathrm{PPV}^*(1-\pi)}\end{gathered}$$

EQNUM(S13)

At TPR = 0.95 and FPR = 0.01, PPV is 0.91, 0.49 and 0.087 at π = 0.1, 0.01 and 0.001; at π = 0.01, FPR = 0.001 gives 0.91 and PPV* = 0.9 needs FPR ≤ 0.00107 (check J1). The same form gives the share of supported claims among accepted claims from the claim-level prevalence and acceptance rates.

**Supplementary Equation S14 (LoRA parameters, equation 11).** Each adapted matrix adds *r*~L~(*d*~in~ + *d*~out~) parameters. For Qwen3-0.6B (hidden size 1,024; 16 query heads and 8 key-value heads of dimension 128; 28 layers),

$$\begin{gathered}\lvert\Delta\theta\rvert=28\cdot8\,\big[(1024+2048)+2(1024+1024)+(2048+1024)\big]\\ \lvert\Delta\theta\rvert=2{,}293{,}760=0.385\%\ \text{of}\ 596{,}049{,}920\end{gathered}$$

EQNUM(S14)

where the total, recomputed from the configuration, equals the parameter count of the design-stage timing build (check F1).

**Supplementary Equation S15 (classification identities, equations 20 and 22).** With precision *P*~r~ = TP/(TP + FP) and recall *R*~e~ = TP/(TP + FN),

$$\begin{gathered}F_1=\frac{2P_rR_e}{P_r+R_e}=\frac{2TP}{2TP+FP+FN},\qquad \mathrm{MCC}=\mathrm{corr}\big(\mathbb 1[\hat y=1],\mathbb 1[y=1]\big)\\ \mathrm{Adv}=2\,\mathrm{BA}-1,\qquad \mathrm{AUT}\big(f_j=a-bj\big)=a-\frac{b(N_p+1)}2\end{gathered}$$

EQNUM(S15)

The first three identities were proved symbolically (MCC as the Pearson correlation of the prediction and label indicators, also confirmed on 200 random tables); AUT returns a constant series unchanged and the mid-period value of a linear trend (checks J2–J4). Check J5 confirmed CR ≤ UR ≤ 1 − CitR on 5,000 random labelled claim sets.

**Supplementary Equation S16 (generation cost, equation 25).** Each decoding step multiplies the hidden state by every active weight matrix once; when the weights do not fit in cache, each token reads *P*~a~*b*~w~ bytes, so

$$\begin{gathered}t_{\mathrm{dec}}\ge\frac{T_g\,P_a\,b_w}{B_{\mathrm{mem}}}\\ \hat B_{\mathrm{mem}}=v_{\mathrm{dec}}P_ab_w,\qquad \hat v_{\mathrm{dec}}(b_w')=\frac{\hat B_{\mathrm{mem}}}{P_ab_w'}\end{gathered}$$

EQNUM(S16)

where *v*~dec~ is the measured decoding rate at *b*~w~ and *b*~w~′ another weight format. From the design-stage bf16 timings (*b*~w~ = 2): Gemma 4 E2B 19.6 GB s^−1^ (with its 2.3 B effective parameters; per-layer embeddings are looked up, not streamed), Llama 3.2 1B 20.5, Llama 3.2 3B 20.4, Qwen3-1.7B 19.4 and SmolLM3-3B 22.3; mean 20.4 GB s^−1^, coefficient of variation 5.8%. Qwen3-0.6B implies 11.5 GB s^−1^: at this size fixed overheads, not memory traffic, set the rate. Predicted for Gemma 4 E2B: 8.4 tokens s^−1^ at Q8_0 (8.5 bits per weight) and 15.8 at Q4_K (4.5 bits), that is 39.8 s and 22.9 s per narrative if prefill keeps its bf16 rate (384 tokens s^−1^); 2 × 2.3 × 10^9^ × 1,800 = 8.3 × 10^12^ floating-point operations per narrative (check K1). The measured ledger cost is 8.3 × 10^−7^ of the 74.5 s bf16 narration time (check K2).

**Supplementary Table S4.** **Data provenance: every acquired source with version, licence, item count, size and integrity check.**

| Source | Repository | Version | Licence | Items | Size (GB) | Integrity check (items) | Use in this study |
|------|----------|----------|--------|---|---|----------|----------|
| D1 | https://github.com/splunk/attack_data | commit 6bb3c1b8aaf0023cc8bda4d6db8e6e7aab3ea85f (2026-12-07) | Apache-2.0 | 2,532 | 8.605 | SHA-256 recorded at acquisition (1478); LFS pointer oid matches (1054) | E1 host logs; main evaluation (Table 2) |
| D2 | https://github.com/mpasco/MemMal-D2024 | commit c0504581b8e5c551cebd9049a46c69032cab7374 | Apache-2.0 (citation requested: Maniriho et al., Computers & Security 2024, 103864) | 2 | 0.019 | SHA-256 recorded at acquisition (2) | E2 memory features; main evaluation (Table 2) |
| D3 | https://github.com/OTRF/Security-Datasets | commit d9d40ef123d2c87d5d3df28c96bcab4f0faccc87 (2023-09-20) | MIT | 259 | 0.085 | SHA-256 recorded at acquisition (259) | E1 cross-source test (Table 2) |
| D4 | https://github.com/boozallen/MOTIF | commit 68525d4896f2ca33c8b0c27e8bfe9a52e8c93967 (2022-10-27) | Booz Allen Public License v1.0 (no fee-based distribution) | 5 | 0.057 | SHA-256 recorded at acquisition (5) | E3 static features; open-set families (Table 2) |
| O1 | https://huggingface.co/datasets/joyce8/EMBER2024 | revision 3d23efef7c0f0b702c5024400cfff4c3744a3832 (2025-08-22) | Apache-2.0 | 256 | 3.309 | first 1500 lines of a SHA-256-sorted weekly member; SHA-256 of the kept part (64); first 750 lines of a SHA-256-sorted weekly member; SHA-256 of the kept part (64); first 250 lines of a SHA-256-sorted weekly member; SHA-256 of the kept part (64); whole member; zip CRC-32 checked (64) | Optional static track (EMBER2024 sample); not in the reported evaluation sets |
| O2 | https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES | commit 4ceed2f4706daf601c212a8f91c113dd85349a2c (2023-01-24) | GPL-3.0 (LICENSE.GPL); analysed in place, not redistributed | 278 | 0.049 | SHA-256 recorded at acquisition (278) | Additional Windows event logs; analysed in place, not redistributed; not in the reported evaluation sets |
| ATT&CK | https://github.com/mitre-attack/attack-stix-data | commit a8db2f52eb933c9c99060c123e088b3326d3a607, Enterprise v20.1 | ATT&CK terms of use (royalty-free; reproduce MITRE copyright notice) | 1 | 0.055 | SHA-256 recorded at acquisition (1) | ATT&CK Enterprise v20.1 bundle (technique IDs, retrieval) |
| CROSSWALK | derived from the ATT&CK v20.1 bundle | built 8 December 2026 | derived | 3 | 0.000 | SHA-256 recorded at acquisition (3) | Legacy-to-v20.1 crosswalk (Supplementary Note 2) |
| Model files: Qwen/Qwen3-0.6B | https://huggingface.co/Qwen/Qwen3-0.6B | revision c1899de289a04d12100db370d81485cdf75e47ca | apache-2.0 | 7 | 1.519 | git blob SHA-1 matches Hub (5); Hub LFS sha256 matches (2) | see Supplementary Table S5 |
| Model files: Qwen/Qwen3-0.6B-GGUF | https://huggingface.co/Qwen/Qwen3-0.6B-GGUF | revision 23749fefcc72300e3a2ad315e1317431b06b590a | apache-2.0 | 1 | 0.639 | Hub LFS sha256 matches (1) | see Supplementary Table S5 |
| Model files: Qwen/Qwen3-1.7B-GGUF | https://huggingface.co/Qwen/Qwen3-1.7B-GGUF | revision 90862c4b9d2787eaed51d12237eafdfe7c5f6077 | apache-2.0 | 1 | 1.834 | Hub LFS sha256 matches (1) | see Supplementary Table S5 |
| Model files: ggml-org/SmolLM3-3B-GGUF | https://huggingface.co/ggml-org/SmolLM3-3B-GGUF | revision 4965cb60b150737b68a0408c36aeefb65078f894 | apache-2.0 | 1 | 1.915 | Hub LFS sha256 matches (1) | see Supplementary Table S5 |
| Model files: ggml-org/gemma-4-E2B-it-GGUF | https://huggingface.co/ggml-org/gemma-4-E2B-it-GGUF | revision 2a8538c2e2d4687953a86c422c7c623cfd022880 | apache-2.0 | 2 | 7.809 | Hub LFS sha256 matches (2) | see Supplementary Table S5 |
| Model files: google/gemma-4-E2B-it | https://huggingface.co/google/gemma-4-E2B-it | revision 4adf15748de9e1a0097b6274cee9c15836c41c37 | apache-2.0 | 5 | 0.032 | git blob SHA-1 matches Hub (4); Hub LFS sha256 matches (1) | see Supplementary Table S5 |
| Model files: lytang/MiniCheck-DeBERTa-v3-Large | https://huggingface.co/lytang/MiniCheck-DeBERTa-v3-Large | revision 2f2d01a54fa022a7ffadb76260e1ea8bc88c82bb | mit | 7 | 1.752 | git blob SHA-1 matches Hub (5); Hub LFS sha256 matches (2) | see Supplementary Table S5 |
| Model files: lytang/MiniCheck-RoBERTa-Large | https://huggingface.co/lytang/MiniCheck-RoBERTa-Large | revision 74c8919647e61ed0f71bc177d94f10930f090068 | mit | 8 | 1.425 | git blob SHA-1 matches Hub (7); Hub LFS sha256 matches (1) | see Supplementary Table S5 |

*Notes.* 3,368 items, 29.1 GB, accessed 8–9 December 2026 (UTC). Each item is also an entry of the acquisition ledger (SHA-256 hash chain, one RFC 6962 Merkle root per source, 16 batches signed with a local Ed25519 key). LFS, Git Large File Storage; GB, 10^9^ bytes. The per-item log (source URL, commit or revision, licence, size, SHA-256, check and access time) is supplied as the Data Provenance Log (CSV). No malware binary was acquired or executed; raw logs, model weights and pseudonymisation keys are not redistributed.

Supplementary Table S4 lists what was acquired and how each item was checked. Read each row as one source: the pinned version makes the data reproducible, the licence decides what may be redistributed, and the check column shows that every file was hashed on arrival and, for Git LFS logs and model files, matched against the hash published by its host. Only D1–D4 enter the reported results; O1 and O2 were acquired and hashed but are not part of the evaluation sets of Table 2.

**Supplementary Table S5.** **Models, hyper-parameters, decoding settings and computing environment.**

| Component | Setting |
|------|--------------------------|
| Narrator (P, R1, R2) | Gemma 4 E2B instruction-tuned (2.3 B effective parameters; Apache 2.0), GGUF Q8_0, revision 2a8538c2; llama.cpp built from source (commit d2640767), 8 parallel slots, context 2,048 tokens |
| Decoding (P, R1, R2 retrieval) | Greedy; at most 300 new tokens; seed 20261208; GBNF citation grammar T3 for P only; fact budget 900 tokens, reduced in steps of 100 until the prompt is at most 1,500 tokens |
| Self-check (R2) and SelfCheckGPT-style | 5 samples, temperature 0.7, top-p 0.9, seeds 1–5; a sentence is kept when its mean support is at least 0.5 |
| Size sweep | Qwen3-0.6B (revision c1899de2 and GGUF 23749fef), Qwen3-1.7B GGUF (90862c4b), SmolLM3-3B GGUF (4965cb60), Gemma 4 E2B Q4_K_M copy; all Apache 2.0 |
| LoRA-adapted baseline (R2) | Qwen3-0.6B; rank 8, scaling 16, dropout 0.05 on q, k, v and o projections; 2 epochs; learning rate 2 × 10^−4^; batch 1 with gradient accumulation 2; gradient checkpointing; 2,293,760 trainable of 598,343,680 parameters (0.38%); training-period reference narratives only |
| Entailment checker V3 | MiniCheck-RoBERTa-Large (MIT; revision 74c89196), separate isolated process, weights only |
| Reference labeller | MiniCheck-DeBERTa-v3-Large (MIT; revision 2f2d01a5); support at ≥ 0.5 on cited evidence or on all evidence of the unit; contradiction deterministic |
| Encoders (P) | One MLP per modality: E1 101,506, E2 63,763, E3 1,255,699 parameters; loss of equation (7) with MCAR augmentation; temperature scaling; seeds 1–5 |
| Detectors (R0) | LightGBM (200 rounds, 31 leaves) and XGBoost (200 trees, depth 6); SHAP TreeExplainer top 5 features per record; deterministic template |
| Evidence facts | Quantile below 0.05 or above 0.95 against benign training-period records, or an always-report feature; at most 40 per item, ranked by |q − 0.5|; gap and tamper facts from the E1 detectors |
| Retrieval | Exact look-up of named techniques, then BM25 (k~1~ = 1.2, b = 0.75) over 706 active ATT&CK v20.1 descriptions; 3 passages; descriptions cut at the last full stop within 300 characters |
| Conformal and novelty gates | α = 0.05 (sensitivity 0.10 and 0.20); 40 calibration narratives per modality; τ̂ = r~(k)~, k = ⌊α(n + 1)⌋; novelty by k-NN distance (k = 10), novel at p ≤ 0.01 |
| Drift monitor | Benjamini–Hochberg at q = 0.05 over novelty p values per period; re-fit triggers: >10% flagged incidents, one-sided 95% Clopper–Pearson bound of realised error above α, or macro-F1 drop >5 percentage points |
| Ledger and pseudonyms | SHA-256 over canonical JSON; hash chain; RFC 6962 Merkle root per report; Ed25519 signature with a local key; HMAC-SHA-256 pseudonyms (64 bits), per-role keys never packaged |
| Statistics | Paired or cluster bootstrap (10,000 resamples); two-sided Wilcoxon signed-rank with rank-biserial r; exact McNemar; exact beta-binomial per period; DeLong intervals; Holm adjustment within each family |
| Software | Python 3.13.18, NumPy 2.5.3, SciPy 1.18.1, scikit-learn 1.9.1, PyTorch 2.15.0 (CPU), LightGBM 4.7.0, XGBoost 3.4.1, transformers 5.27.0, peft 0.22.0 |
| Hardware | 4 vCPUs (Intel Xeon, 2.30 GHz), 15 GiB memory, no GPU, Ubuntu 24.04.5; cost also measured on 2 vCPUs |
| Run times | Encoders 23 min; main narration (1,341 narratives) 3 h 17 min; claim validation 4 h 43 min |

*Notes.* Revisions are the first 8 hexadecimal characters of the commit or Hugging Face revision; full values and SHA-256 hashes of every model file are in the Data Provenance Log. MLP, multilayer perceptron; MCAR, missing completely at random; k-NN, k nearest neighbours; vCPU, virtual central processing unit; GPU, graphics processing unit.

Supplementary Table S5 fixes every setting needed to repeat the runs. Read it together with the Implementation section: the narrator, its decoding and the validators are identical for every system except where a row names a baseline, and all hyper-parameters were fixed before the test narratives were scored.

**Supplementary Table S6.** **Per-period narration quality of the proposed framework and the R0 template on the test units.**

| Period | System | Narratives | FactP (95% CI) | Comp | UR | Coverage | Share with U ≥ 1 |
|-----------------|----------------|--------------|------------------|--------|--------|-----------|--------|
| E1 2025 H1 | P | 20 | 0.818 (0.556–1.000) | 0.077 | 0.689 | 0.084 | 0.150 |
| E1 2025 H1 | R0_template | 20 | 0.727 (0.648–0.800) | 0.672 | 0.125 | 1.000 | — |
| E1 2025 H2 | P | 20 | 0.923 (0.765–1.000) | 0.031 | 0.538 | 0.153 | 0.050 |
| E1 2025 H2 | R0_template | 20 | 0.802 (0.747–0.840) | 0.771 | 0.075 | 1.000 | — |
| E1 2026 H1 | P | 20 | 1.000 (1.000–1.000) | 0.164 | 0.553 | 0.148 | 0.000 |
| E1 2026 H1 | R0_template | 20 | 0.765 (0.716–0.802) | 0.725 | 0.050 | 1.000 | — |
| E1 2026 H2 | P | 20 | 0.750 (0.500–0.941) | 0.102 | 0.654 | 0.119 | 0.250 |
| E1 2026 H2 | R0_template | 20 | 0.726 (0.623–0.812) | 0.620 | 0.200 | 1.000 | — |
| E1 cross-source D3 | P | 20 | 0.968 (0.918–1.000) | 0.160 | 0.253 | 0.294 | 0.100 |
| E2 2019 | P | 20 | 0.955 (0.818–1.000) | 0.133 | 0.211 | 0.097 | 0.050 |
| E2 2019 | R0_template | 20 | 0.864 (0.857–0.879) | 0.258 | 0.000 | 1.000 | — |
| E2 2020 | P | 20 | 1.000 (1.000–1.000) | 0.217 | 0.173 | 0.140 | 0.000 |
| E2 2020 | R0_template | 20 | 0.864 (0.857–0.879) | 0.292 | 0.000 | 1.000 | — |
| E2 2021 | P | 20 | 1.000 (1.000–1.000) | 0.133 | 0.239 | 0.125 | 0.000 |
| E2 2021 | R0_template | 20 | 0.879 (0.857–0.900) | 0.308 | 0.000 | 1.000 | — |
| E3 2020 early | P | 20 | 1.000 (1.000–1.000) | 0.067 | 0.678 | 0.076 | 0.000 |
| E3 2020 early | R0_template | 20 | 0.932 (0.875–0.977) | 0.716 | 0.000 | 1.000 | — |
| E3 2020 late | P | 20 | 1.000 (1.000–1.000) | 0.212 | 0.448 | 0.171 | 0.000 |
| E3 2020 late | R0_template | 20 | 0.953 (0.914–0.990) | 0.798 | 0.000 | 1.000 | — |
| E3 novel families | P | 20 | 1.000 (1.000–1.000) | 0.087 | 0.674 | 0.110 | 0.000 |
| E3 novel families | R0_template | 20 | 0.898 (0.860–0.940) | 1.000 | 0.000 | 1.000 | — |

*Notes.* Period: test slice (E1 half-years, E2 years, E3 report-date halves and novel families, D3 cross-source). FactP pooled over validated (proposed) or delivered (template) claims with a cluster-bootstrap 95% CI; Comp, completeness; UR, unsupported-claim rate of all claims; coverage, delivered share of claims; share with U ≥ 1, narratives with at least one accepted unsupported claim (proposed only). Seed 1, unmasked. The R0 template was not narrated on the D3 cross-source set, so D3 has one row. All values are measured in this study; none is reported from published work. Claims and narratives are generated text scored against observed evidence.

Supplementary Table S6 shows where the pooled narration results of Table 3 come from, period by period. Read the two rows of a period together: the template states every fact it receives, so its coverage is 1 by construction, while the proposed framework delivers only validated claims. FactP of the proposed framework ranged 0.750–1.000 across the 11 periods (lowest in E1 2026 H2), against 0.726–0.953 for the template, at coverage 0.076–0.294. Narratives with an accepted unsupported claim were most frequent in E1 2026 H2 (0.250), the period with the largest X in Supplementary Table S8. The table ties the O2 quality results to the O3 risk of each period.

**Supplementary Table S7.** **Mask families, their ATT&CK v20.1 techniques, the evidence they affect and their conditions.**

| Mask family | ATT&CK v20.1 | Name | Evidence affected | Conditions |
|-------------------------|-------------|---------------|-------------------------|---------------------|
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

*Notes.* E1, host event logs; E2, memory (Volatility plugin groups); E3, static PE features. Indicator kept or removed: whether the event that records the anti-forensic action itself (for example, event 1102 for a cleared log) survives the mask. Tamper: values replaced by a benign or packed profile; drop: the group is missing. Legacy technique identifiers are mapped to ATT&CK v20.1 (Supplementary Note 2). Design values were fixed before the main run. All values are measured in this study; none is reported from published work.

Supplementary Table S7 lists every anti-forensic mask used in this study with its ATT&CK v20.1 technique. Read each row as one mask family: the technique, the evidence it removes or alters and the conditions compared. E1 masks delete the events of a log-clearing, logging-disabled, log-deletion or simulated timestomping action and either keep or remove the indicator event; E2 and E3 masks tamper with or drop whole plugin or feature groups; MCAR, MAR and MNAR masks blank feature values at rates 0.1–0.9. The table defines the conditions behind Fig. 9, Supplementary Fig. S4 and Supplementary Tables S9 and S10, that is, the stress protocol of O1.

**Supplementary Table S8.** **Per-period conformal test (P4), drift monitor and Δ̂+ for α = 0.05, 0.10 and 0.20.**

*(a) Counts and rates.*

| Period | α | n (cal) | k | N (test) | X | Rate (CP 95% CI) | Critical X |
|--------------------|---------|---------|---------|----------|---------|---------------------|-------------|
| E1 2025 H1 | 0.05 | 40 | 2 | 20 | 3 | 0.150 (0.032–0.379) | 5 |
| E1 2025 H2 | 0.05 | 40 | 2 | 20 | 1 | 0.050 (0.001–0.249) | 5 |
| E1 2026 H1 | 0.05 | 40 | 2 | 20 | 0 | 0.000 (0.000–0.168) | 5 |
| E1 2026 H2 | 0.05 | 40 | 2 | 20 | 5 | 0.250 (0.087–0.491) | 5 |
| E1 cross-source D3 | 0.05 | 40 | 2 | 20 | 2 | 0.100 (0.012–0.317) | 5 |
| E2 2019 | 0.05 | 40 | 2 | 20 | 1 | 0.050 (0.001–0.249) | 5 |
| E2 2020 | 0.05 | 40 | 2 | 20 | 0 | 0.000 (0.000–0.168) | 5 |
| E2 2021 | 0.05 | 40 | 2 | 20 | 0 | 0.000 (0.000–0.168) | 5 |
| E3 2020 early | 0.05 | 40 | 2 | 20 | 0 | 0.000 (0.000–0.168) | 5 |
| E3 2020 late | 0.05 | 40 | 2 | 20 | 0 | 0.000 (0.000–0.168) | 5 |
| E3 novel families | 0.05 | 40 | 2 | 20 | 0 | 0.000 (0.000–0.168) | 5 |
| E1 2025 H1 | 0.10 | 40 | 4 | 20 | 3 | 0.150 (0.032–0.379) | 7 |
| E1 2025 H2 | 0.10 | 40 | 4 | 20 | 2 | 0.100 (0.012–0.317) | 7 |
| E1 2026 H1 | 0.10 | 40 | 4 | 20 | 0 | 0.000 (0.000–0.168) | 7 |
| E1 2026 H2 | 0.10 | 40 | 4 | 20 | 6 | 0.300 (0.119–0.543) | 7 |
| E1 cross-source D3 | 0.10 | 40 | 4 | 20 | 7 | 0.350 (0.154–0.592) | 7 |
| E2 2019 | 0.10 | 40 | 4 | 20 | 2 | 0.100 (0.012–0.317) | 7 |
| E2 2020 | 0.10 | 40 | 4 | 20 | 0 | 0.000 (0.000–0.168) | 7 |
| E2 2021 | 0.10 | 40 | 4 | 20 | 2 | 0.100 (0.012–0.317) | 7 |
| E3 2020 early | 0.10 | 40 | 4 | 20 | 0 | 0.000 (0.000–0.168) | 7 |
| E3 2020 late | 0.10 | 40 | 4 | 20 | 0 | 0.000 (0.000–0.168) | 7 |
| E3 novel families | 0.10 | 40 | 4 | 20 | 0 | 0.000 (0.000–0.168) | 7 |
| E1 2025 H1 | 0.20 | 40 | 8 | 20 | 5 | 0.250 (0.087–0.491) | 10 |
| E1 2025 H2 | 0.20 | 40 | 8 | 20 | 7 | 0.350 (0.154–0.592) | 10 |
| E1 2026 H1 | 0.20 | 40 | 8 | 20 | 1 | 0.050 (0.001–0.249) | 10 |
| E1 2026 H2 | 0.20 | 40 | 8 | 20 | 7 | 0.350 (0.154–0.592) | 10 |
| E1 cross-source D3 | 0.20 | 40 | 8 | 20 | 12 | 0.600 (0.361–0.809) | 10 |
| E2 2019 | 0.20 | 40 | 8 | 20 | 5 | 0.250 (0.087–0.491) | 10 |
| E2 2020 | 0.20 | 40 | 8 | 20 | 4 | 0.200 (0.057–0.437) | 10 |
| E2 2021 | 0.20 | 40 | 8 | 20 | 5 | 0.250 (0.087–0.491) | 10 |
| E3 2020 early | 0.20 | 40 | 8 | 20 | 3 | 0.150 (0.032–0.379) | 10 |
| E3 2020 late | 0.20 | 40 | 8 | 20 | 5 | 0.250 (0.087–0.491) | 10 |
| E3 novel families | 0.20 | 40 | 8 | 20 | 0 | 0.000 (0.000–0.168) | 10 |

*(b) Tests, drift and the shift-aware bound.*

| Period | α | P beta-binomial | P (Holm) | Drift flag (BH) | Δ̂+ (95% CI) | k/(n+1) + Δ̂+ | Violation |
|-----------------|--------|------------------|--------|--------|------------------|----------|-------------|
| E1 2025 H1 | 0.05 | 0.1 | 1 | no | 0.175 (0.100–0.450) | 0.224 | no |
| E1 2025 H2 | 0.05 | 0.56 | 1 | no | 0.250 (0.100–0.525) | 0.299 | no |
| E1 2026 H1 | 0.05 | 1 | 1 | no | 0.100 (0.000–0.350) | 0.149 | no |
| E1 2026 H2 | 0.05 | 0.013 | 0.14 | no | 0.300 (0.150–0.575) | 0.349 | no |
| E1 cross-source D3 | 0.05 | 0.26 | 1 | no | 0.475 (0.250–0.725) | 0.524 | no |
| E2 2019 | 0.05 | 0.56 | 1 | no | 0.225 (0.100–0.475) | 0.274 | no |
| E2 2020 | 0.05 | 1 | 1 | no | 0.125 (0.000–0.400) | 0.174 | no |
| E2 2021 | 0.05 | 1 | 1 | no | 0.200 (0.075–0.475) | 0.249 | no |
| E3 2020 early | 0.05 | 1 | 1 | no | 0.225 (0.025–0.475) | 0.274 | no |
| E3 2020 late | 0.05 | 1 | 1 | no | 0.100 (0.000–0.350) | 0.149 | no |
| E3 novel families | 0.05 | 1 | 1 | no | 0.100 (0.000–0.375) | 0.149 | no |
| E1 2025 H1 | 0.10 | 0.31 | 1 | no | 0.175 (0.075–0.450) | 0.273 | no |
| E1 2025 H2 | 0.10 | 0.54 | 1 | no | 0.250 (0.100–0.525) | 0.348 | no |
| E1 2026 H1 | 0.10 | 1 | 1 | no | 0.100 (0.000–0.350) | 0.198 | no |
| E1 2026 H2 | 0.10 | 0.03 | 0.3 | no | 0.300 (0.150–0.551) | 0.398 | no |
| E1 cross-source D3 | 0.10 | 0.012 | 0.13 | no | 0.475 (0.250–0.725) | 0.573 | no |
| E2 2019 | 0.10 | 0.54 | 1 | no | 0.225 (0.100–0.475) | 0.323 | no |
| E2 2020 | 0.10 | 1 | 1 | no | 0.125 (0.000–0.400) | 0.223 | no |
| E2 2021 | 0.10 | 0.54 | 1 | no | 0.200 (0.075–0.450) | 0.298 | no |
| E3 2020 early | 0.10 | 1 | 1 | no | 0.225 (0.025–0.475) | 0.323 | no |
| E3 2020 late | 0.10 | 1 | 1 | no | 0.100 (0.000–0.350) | 0.198 | no |
| E3 novel families | 0.10 | 1 | 1 | no | 0.100 (0.000–0.375) | 0.198 | no |
| E1 2025 H1 | 0.20 | 0.36 | 1 | no | 0.175 (0.100–0.450) | 0.370 | no |
| E1 2025 H2 | 0.20 | 0.12 | 1 | no | 0.250 (0.100–0.525) | 0.445 | no |
| E1 2026 H1 | 0.20 | 0.97 | 1 | no | 0.100 (0.000–0.350) | 0.295 | no |
| E1 2026 H2 | 0.20 | 0.12 | 1 | no | 0.300 (0.150–0.550) | 0.495 | no |
| E1 cross-source D3 | 0.20 | 0.0013 | 0.014 | no | 0.475 (0.250–0.725) | 0.670 | yes |
| E2 2019 | 0.20 | 0.36 | 1 | no | 0.225 (0.125–0.475) | 0.420 | no |
| E2 2020 | 0.20 | 0.54 | 1 | no | 0.125 (0.000–0.400) | 0.320 | no |
| E2 2021 | 0.20 | 0.36 | 1 | no | 0.200 (0.075–0.450) | 0.395 | no |
| E3 2020 early | 0.20 | 0.72 | 1 | no | 0.225 (0.025–0.475) | 0.420 | no |
| E3 2020 late | 0.20 | 0.36 | 1 | no | 0.100 (0.000–0.350) | 0.295 | no |
| E3 novel families | 0.20 | 1 | 1 | no | 0.100 (0.000–0.375) | 0.295 | no |

*Notes.* n (cal), calibration narratives of the modality; k = ⌊α(n + 1)⌋; N (test), test narratives of the period; X, narratives with an accepted unsupported claim; rate with Clopper–Pearson (CP) 95% CI; P beta-binomial, exact one-sided test of X (Supplementary Equation S8) with Holm over periods; critical X at 0.025; drift flag, beta-binomial drift monitor with Benjamini–Hochberg control; Δ̂+, one-sided Kolmogorov distance between test and calibration r values with a 2,000-resample bootstrap CI; violation, the falsification rule fixed before the runs. All values are measured in this study; none is reported from published work. Claims and narratives are generated text scored against observed evidence.

Supplementary Table S8 holds the per-period evidence behind the P4 verdict. Read each row as one test: a period violates the guarantee only when its X is improbable under the beta-binomial law after Holm adjustment and no drift flag explains it. At α = 0.05 the largest X was 5 of 20 (E1 2026 H2, Holm-adjusted P = 0.145). No period violated at α = 0.05 or 0.10; at α = 0.20, E1 cross-source D3 did (X = 12 of 20, Holm-adjusted P = 0.014). No drift flag was raised; Δ̂+ peaked at 0.475 (E1 cross-source D3), yet no share exceeded its shift-aware bound k/(n + 1) + Δ̂+. The rows test the O3 guarantee period by period.

**Supplementary Table S9.** **Missingness-leakage test (P6): mask-only classifiers by modality, mechanism and target.**

| Modality | Mechanism | Target | Tests (rates × seeds) | AUC min | AUC max | CI excludes 0.5 | CI within [0.45, 0.55] |
|-------------|------------------|-------------------------|--------|--------|--------|-----------|--------|
| E2 | MAR | malicious vs benign | 25 | 0.495 | 0.507 | 0 | 25 |
| E2 | MCAR | malicious vs benign | 25 | 0.495 | 0.508 | 2 | 25 |
| E2 | MNAR | malicious vs benign | 25 | 0.482 | 0.512 | 5 | 25 |
| E3 | MAR | family egregor vs rest | 5 | 0.659 | 0.822 | 5 | 0 |
| E3 | MAR | family icedid vs rest | 5 | 0.490 | 0.592 | 2 | 0 |
| E3 | MAR | family indigodrop vs rest | 5 | 0.599 | 0.696 | 4 | 0 |
| E3 | MAR | family prometei vs rest | 5 | 0.497 | 0.597 | 0 | 0 |
| E3 | MAR | family rare vs rest | 5 | 0.427 | 0.547 | 2 | 0 |
| E3 | MAR | novel family | 25 | 0.435 | 0.550 | 5 | 2 |
| E3 | MCAR | family egregor vs rest | 5 | 0.490 | 0.523 | 0 | 0 |
| E3 | MCAR | family icedid vs rest | 5 | 0.410 | 0.575 | 2 | 0 |
| E3 | MCAR | family indigodrop vs rest | 5 | 0.257 | 0.604 | 2 | 0 |
| E3 | MCAR | family prometei vs rest | 5 | 0.431 | 0.583 | 0 | 0 |
| E3 | MCAR | family rare vs rest | 5 | 0.437 | 0.544 | 0 | 0 |
| E3 | MCAR | novel family | 25 | 0.450 | 0.588 | 7 | 2 |
| E3 | MNAR | family egregor vs rest | 5 | 1.000 | 1.000 | 5 | 0 |
| E3 | MNAR | family icedid vs rest | 5 | 0.850 | 0.987 | 5 | 0 |
| E3 | MNAR | family indigodrop vs rest | 5 | 0.950 | 0.998 | 5 | 0 |
| E3 | MNAR | family prometei vs rest | 5 | 0.898 | 0.935 | 5 | 0 |
| E3 | MNAR | family rare vs rest | 5 | 0.546 | 0.842 | 4 | 0 |
| E3 | MNAR | novel family | 25 | 0.791 | 0.925 | 25 | 0 |
| E1 | family assignment (label-blind) | evidence-destroying label | 5 | 0.424 | 0.612 | 1 | 0 |
| E2 control (no class matching) | MAR | malicious vs benign | 5 | 0.560 | 0.599 | 5 | 0 |
| E2 control (no class matching) | MNAR | malicious vs benign | 5 | 0.966 | 0.999 | 5 | 0 |

*Notes.* A classifier sees only the mask indicators and predicts the target with group-aware cross-validation; tests are rates 0.1, 0.3, 0.5, 0.7 and 0.9 × 5 seeds (E1: one rate × 5 seeds). AUC with DeLong 95% CI; P6 claims equivalence only for a CI inside [0.45, 0.55] and is falsified by any CI that excludes 0.5. E2 control: masks applied without class matching. All values are measured in this study; none is reported from published work.

Supplementary Table S9 asks whether the masks alone reveal the label, which would let a model score from missingness instead of evidence. Read each row by its two counts: tests whose AUC CI excludes 0.5 show leakage, and tests whose CI lies inside [0.45, 0.55] support equivalence. With class-matched E2 masks, 75 of 75 CIs lay inside the band, yet 7 excluded 0.5 (AUC 0.482–0.512); on E3, where masks are not class-matched, 78 of 150 excluded 0.5 and MNAR masks reached AUC 1.000, close to the unmatched E2 control (0.999). P6 is therefore falsified; the leak is small on E2 and large on E3, which limits the O1 mask results on E3.

**Supplementary Table S10.** **Gap and tamper detection per technique and condition.**

| Modality | ATT&CK v20.1 | Mask family | Condition | Masked items | Recall (new gap or tamper fact) | ROC-AUC, count score (DeLong 95% CI) |
|-------------|--------------|--------------|------------------|----------|----------|---------------------|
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

*Notes.* Masked items are paired with their clean copies; the count score is the number of gap and tamper facts; recall counts masked items with a new gap or tamper fact (E1) or any flag (E2, E3). AUC with DeLong 95% CI. E1, all 335 D1 test incidents to which a mask applies; E2, 500 test malware records; E3, 784 test samples. Real labels (D1 test, no simulated mask): 18 of 335 incidents carry an evidence-destroying technique label; detector TPR 0.111, FPR 0.073, AUC 0.522 (0.443–0.602). All values are measured in this study; none is reported from published work.

Supplementary Table S10 asks whether the evidence pipeline notices that evidence was removed or altered. Read recall as the share of masked items that gained a gap or tamper fact, and the AUC as how well the count of such facts separates masked from clean copies. When a trace survived, detection worked: E1 masks that kept the indicator event had recall 0.849–0.995 (AUC 0.839–0.936), and dropped E2 and E3 groups had recall 1.000. When the indicator was removed, recall fell to 0.000–0.016 (AUC 0.470–0.500), and values replaced by a benign or packed profile gave recall 0.000 (AUC 0.500), that is, chance. For O1, the framework reports the gaps it can see, not well-made forgeries.

**Supplementary Table S11.** **Per-technique results on the E1 test incidents of the four D1 test periods.**

| Technique (v20.1) | Name | Test incidents | Stated, proposed validated | Stated, R0 template | Finding AUC, proposed | Finding AUC, R0 |
|-------------|--------------------------|-------------|-------------|------------|------------|----------|
| T1068 | Exploitation for Privilege Escalation | 4 | 0.000 | 0.000 | — | — |
| T1053.005 | Scheduled Task | 4 | 0.000 | 0.000 | 0.721 | 0.735 |
| T1190 | Exploit Public-Facing Application | 3 | 0.000 | 0.000 | — | — |
| T1686 | Disable or Modify System Firewall | 3 | 0.000 | 0.000 | — | — |
| T1036 | Masquerading | 2 | 0.000 | 0.000 | — | — |
| T1053 | Scheduled Task/Job | 2 | 0.000 | 0.500 | — | — |
| T1546 | Event Triggered Execution | 2 | 0.000 | 0.000 | — | — |
| T1176.001 | Browser Extensions | 2 | 0.000 | 0.000 | — | — |
| T1685 | Disable or Modify Tools | 2 | 0.000 | 0.000 | 0.444 | 0.528 |
| T1059.001 | PowerShell | 2 | 0.000 | 1.000 | 0.782 | 0.830 |
| T1021.001 | Remote Desktop Protocol | 2 | 0.000 | 0.000 | — | — |
| T1218.011 | Rundll32 | 2 | 0.000 | 0.000 | — | — |
| T1497 | Virtualization/Sandbox Evasion | 2 | 0.000 | 0.000 | — | — |
| T1071.004 | DNS | 2 | 0.000 | 0.000 | — | — |
| T1559 | Inter-Process Communication | 1 | 0.000 | 0.000 | — | — |
| T1218.010 | Regsvr32 | 1 | 0.000 | 0.000 | — | — |
| T1036.003 | Rename Legitimate Utilities | 1 | 0.000 | 0.000 | — | — |
| T1020 | Automated Exfiltration | 1 | 0.000 | 0.000 | — | — |
| T1558 | Steal or Forge Kerberos Tickets | 1 | 0.000 | 0.000 | — | — |
| T1552.001 | Credentials In Files | 1 | 0.000 | 0.000 | — | — |
| T1059.003 | Windows Command Shell | 1 | 0.000 | 0.000 | 0.600 | 0.344 |
| T1059.004 | Unix Shell | 1 | 0.000 | 0.000 | — | — |
| T1528 | Steal Application Access Token | 1 | 0.000 | 0.000 | — | — |
| T1059.007 | JavaScript | 1 | 0.000 | 1.000 | — | — |
| T1222 | File and Directory Permissions Modification | 1 | 0.000 | 0.000 | — | — |
| T1046 | Network Service Discovery | 1 | 0.000 | 0.000 | — | — |
| T1136 | Create Account | 1 | 0.000 | 0.000 | — | — |
| T1567 | Exfiltration Over Web Service | 1 | 0.000 | 0.000 | — | — |
| T1485 | Data Destruction | 1 | 0.000 | 0.000 | 0.207 | 0.204 |
| T1057 | Process Discovery | 1 | 0.000 | 0.000 | — | — |
| T1185 | Browser Session Hijacking | 1 | 0.000 | 0.000 | — | — |
| T1036.005 | Match Legitimate Resource Name or Location | 1 | 0.000 | 0.000 | — | — |
| T1003.002 | Security Account Manager | 1 | 0.000 | 0.000 | — | — |
| T1136.002 | Domain Account | 1 | 0.000 | 0.000 | — | — |
| T1078.003 | Local Accounts | 1 | 0.000 | 0.000 | — | — |
| T1102.002 | Bidirectional Communication | 1 | 0.000 | 0.000 | — | — |
| T1505.001 | SQL Stored Procedures | 1 | 0.000 | 0.000 | — | — |
| T1685.001 | Disable or Modify Windows Event Log | 1 | 0.000 | 1.000 | — | — |
| T1078.002 | Domain Accounts | 1 | 0.000 | 0.000 | — | — |
| T1037.005 | Startup Items | 1 | 0.000 | 0.000 | — | — |
| T1021.002 | SMB/Windows Admin Shares | 1 | 0.000 | 0.000 | — | — |
| T1134.001 | Token Impersonation/Theft | 1 | 0.000 | 0.000 | — | — |
| T1211 | Exploitation for Stealth | 1 | 0.000 | 0.000 | — | — |
| T1564.004 | NTFS File Attributes | 1 | 0.000 | 0.000 | — | — |
| T1574.001 | DLL | 1 | 0.000 | 0.000 | — | — |
| T1027.010 | Command Obfuscation | 1 | 0.000 | 0.000 | — | — |
| T1560.002 | Archive via Library | 1 | 0.000 | 0.000 | — | — |
| T1021.006 | Windows Remote Management | 1 | 0.000 | 0.000 | — | — |
| T1071 | Application Layer Protocol | 1 | 0.000 | 0.000 | — | — |
| T1105 | Ingress Tool Transfer | 1 | 0.000 | 0.000 | — | — |
| T1543.003 | Windows Service | 1 | 0.000 | 1.000 | 0.679 | 0.711 |
| T1654 | Log Enumeration | 1 | 0.000 | 0.000 | — | — |
| T1482 | Domain Trust Discovery | 1 | 0.000 | 0.000 | — | — |
| T1087 | Account Discovery | 1 | 0.000 | 0.000 | — | — |
| T1490 | Inhibit System Recovery | 1 | 0.000 | 0.000 | — | — |
| T1195.002 | Compromise Software Supply Chain | 1 | 0.000 | 0.000 | — | — |
| T1546.009 | AppCert DLLs | 1 | 0.000 | 0.000 | — | — |
| T1018 | Remote System Discovery | 1 | 0.000 | 0.000 | 0.942 | 0.535 |
| T1491.001 | Internal Defacement | 1 | 0.000 | 0.000 | — | — |
| T1574.007 | Path Interception by PATH Environment Variable | 1 | 0.000 | 0.000 | — | — |
| T1566.001 | Spearphishing Attachment | 1 | 0.000 | 0.000 | — | — |
| T1689 | Downgrade Attack | 1 | 0.000 | 0.000 | — | — |
| T1059 | Command and Scripting Interpreter | 1 | 0.000 | 0.000 | 0.508 | 0.409 |
| T1036.008 | Masquerade File Type | 1 | 0.000 | 0.000 | — | — |

*Notes.* Test incidents: the 80 D1 test incidents narrated at seed 1 (the D3 cross-source set, which R0 did not narrate, is left out, as in Fig. 7d). Stated: share of test incidents with the technique in their labels whose narrative states it in a true delivered claim (proposed: validated claims; R0: template claims). Finding AUC: per-technique ROC-AUC of the proposed encoder and the R0 detector (seed 1). Techniques in ATT&CK v20.1, sorted by the number of test incidents. All values are measured in this study; none is reported from published work. Claims and narratives are generated text scored against observed evidence.

Supplementary Table S11 breaks the E1 technique results down by ATT&CK technique. Read the two 'stated' columns against each other and the two AUC columns against each other; a dash marks a technique outside the 12 that the encoders model, or one without both classes in the test incidents. Over 84 technique–incident pairs, a true delivered claim stated the technique in 0 pairs for the proposed framework and 6 for the template. The proposed encoder ranked 4 of 8 modelled techniques better than R0 (AUC 0.207–0.942 against 0.204–0.830). Technique statements are inferred claims, and the main policy withheld 160 of 204 inferred claims: the O3 guarantee costs O1 technique coverage.

**Supplementary Table S12.** **Per-family results of the proposed framework (E2 memory, E3 static).**

| Modality | Family | Test narratives | FactP (validated, pooled) | Comp | UR | Family stated and true |
|--------------|----------------------|-----------------|-------------------|---------|---------|----------|
| E2 | 180solutions | 4 | 1.000 | 0.208 | 0.231 | 0.000 |
| E2 | Ako | 4 | 0.889 | 0.250 | 0.192 | 0.000 |
| E2 | CWS | 4 | 1.000 | 0.208 | 0.125 | 0.000 |
| E2 | Conti | 6 | 1.000 | 0.111 | 0.194 | 0.000 |
| E2 | Emotet | 2 | 1.000 | 0.000 | 0.473 | 0.000 |
| E2 | Gator | 7 | 1.000 | 0.095 | 0.239 | 0.000 |
| E2 | Maze | 9 | 1.000 | 0.185 | 0.183 | 0.000 |
| E2 | Pysa | 6 | 1.000 | 0.139 | 0.212 | 0.000 |
| E2 | Shade | 5 | 1.000 | 0.267 | 0.150 | 0.000 |
| E2 | TIBS | 5 | 1.000 | 0.133 | 0.196 | 0.000 |
| E2 | Transponder | 6 | 1.000 | 0.194 | 0.266 | 0.000 |
| E2 | Zeus | 2 | 1.000 | 0.000 | 0.125 | 0.000 |
| E3 | bazarbackdoor | 2 | — | 0.000 | 0.795 | 0.000 |
| E3 | bazarloader | 2 | 1.000 | 0.250 | 0.133 | 0.000 |
| E3 | clop | 3 | 1.000 | 0.056 | 0.669 | 0.000 |
| E3 | crat | 5 | 1.000 | 0.407 | 0.295 | 0.000 |
| E3 | egregor | 4 | 1.000 | 0.250 | 0.192 | 0.000 |
| E3 | icedid | 10 | 1.000 | 0.017 | 0.788 | 0.000 |
| E3 | indigodrop | 2 | — | 0.000 | 0.812 | 0.000 |
| E3 | kingminer | 1 | 1.000 | 0.167 | 0.100 | 0.000 |
| E3 | loda | 1 | — | 0.000 | 0.833 | 0.000 |
| E3 | medusalocker | 3 | 1.000 | 0.178 | 0.606 | 0.000 |
| E3 | novel: balkandoor | 1 | — | 0.000 | 0.900 | 0.000 |
| E3 | novel: dridex | 2 | 1.000 | 0.167 | 0.729 | 0.000 |
| E3 | novel: flawedammyy | 3 | — | 0.000 | 0.744 | 0.000 |
| E3 | novel: flokibot | 1 | — | 0.000 | 0.889 | 0.000 |
| E3 | novel: krakencryptor | 2 | — | 0.000 | 1.000 | 0.000 |
| E3 | novel: lokibot | 3 | 1.000 | 0.267 | 0.419 | 0.000 |
| E3 | novel: masslogger | 2 | 1.000 | 0.200 | 0.217 | 0.000 |
| E3 | novel: plead | 2 | — | 0.000 | 0.857 | 0.000 |
| E3 | novel: prometei | 2 | — | 0.000 | 0.944 | 0.000 |
| E3 | novel: sage | 1 | — | 0.000 | 0.714 | 0.000 |
| E3 | novel: skimer | 1 | 1.000 | 0.200 | 0.000 | 0.000 |
| E3 | qbot | 1 | — | 0.000 | 1.000 | 0.000 |
| E3 | ryuk | 2 | 1.000 | 0.083 | 0.524 | 0.000 |
| E3 | sunburst | 1 | 1.000 | 0.333 | 0.000 | 0.000 |
| E3 | try2cry | 1 | — | 0.000 | 0.900 | 0.000 |
| E3 | valak | 2 | 1.000 | 0.250 | 0.594 | 0.000 |

*Notes.* Test narratives of seed 1, unmasked, grouped by the ground-truth family ("novel:" marks families absent from training). FactP pooled over validated claims (— where no claim was validated); Comp, completeness; UR, unsupported-claim rate of all claims; family stated and true, share of narratives with a true validated family statement. All values are measured in this study; none is reported from published work. Claims and narratives are generated text scored against observed evidence.

Supplementary Table S12 shows how narration quality varies across malware families. Read each row as the narratives of one family; families marked 'novel:' were absent from training, so their findings rest on the open-set detector. Averaged over narratives, UR of all claims was 0.208 in the 12 E2 families (60 narratives) and 0.600 in the 26 E3 families (60; 0.562 known, 0.674 novel), and 12 E3 families had no validated claim. A true validated family statement appeared in 0.0% of E2 and 0.0% of E3 narratives, in line with the low family macro-F1 of Supplementary Table S15. Family naming is the weakest O1 finding that the narratives can draw on.

**Supplementary Table S13.** **Coverage of E2 reference facts by validated claims, per Volatility plugin group.**

| Volatility plugin group | Reference facts | Stated by validated claims |
|------------------------------------|--------------------------------|--------------------------------|
| handles | 156 | 0.141 |
| dlllist | 114 | 0.079 |
| callbacks | 27 | 1.000 |
| pslist | 2 | 0.000 |
| svcscan | 1 | 0.000 |

*Notes.* Reference facts: facts of the reference set G_u of the E2 test narratives (seed 1, unmasked) whose artefact belongs to the plugin group; stated: share stated by a true validated claim. All values are measured in this study; none is reported from published work. Claims and narratives are generated text scored against observed evidence.

Supplementary Table S13 asks which memory evidence the validated E2 narratives actually use. Read each row as one Volatility plugin group: its reference facts are what a complete narrative should state, and the share is how many of them a true validated claim stated. Of 300 reference facts in 5 groups, 19.3% were stated; the largest groups, handles (156 facts) and dlllist (114), reached 0.141 and 0.079, and callbacks reached 1.000 (27 facts). The shares locate the completeness gap of O2 in the plugin groups with many facts.

**Supplementary Table S14.** **Seed variance of the proposed framework on the SUB units.**

| Seed | Narratives | FactP (validated, pooled) | Comp | UR | Coverage |
|------------|----------------------|------------------------|------------|------------|------------------|
| 1 | 30 | 0.970 | 0.110 | 0.475 | 0.121 |
| 2 | 30 | 0.968 | 0.100 | 0.459 | 0.117 |
| 3 | 30 | 1.000 | 0.107 | 0.442 | 0.132 |
| 4 | 30 | 1.000 | 0.111 | 0.451 | 0.115 |
| 5 | 30 | 1.000 | 0.095 | 0.444 | 0.115 |

*Notes.* Five encoder seeds; 30 SUB units per seed; FactP pooled over validated claims; Comp and UR means over narratives; coverage, validated share of claims. The note below the table gives the SD across seeds and the Wilcoxon signed-rank tests across seeds and periods (proposed − template). SD across seeds: FactP 0.017, Comp 0.007, UR 0.014. Wilcoxon across 5 seeds × periods, proposed − template: Comp P = 7.4e-10 (n = 50), UR P = 7.5e-10. All values are measured in this study; none is reported from published work. Claims and narratives are generated text scored against observed evidence.

Supplementary Table S14 gives the per-seed values behind Supplementary Fig. S2 and the tests that pool seeds and periods. Read the rows as five repetitions of the same narration with different encoder findings; the note gives the SD across seeds and the Wilcoxon tests against the template. The SDs were 0.017 for FactP, 0.007 for completeness and 0.014 for UR. Across 50 seed–period pairs, the proposed framework had lower completeness than the template (P < 0.001, rank-biserial −1.00) and higher UR (P < 0.001, rank-biserial 1.00), so the O2 comparison with the template holds over seeds, not on seed 1 alone.

**Supplementary Table S15.** **Finding models per encoder seed and the R0 detectors.**

| Encoder seed | E2 detection ROC-AUC | E2 detection F1 | E2 family macro-F1 | E1 technique micro-AUC (D1 test) | E1 micro-AUC (D3) | E3 family macro-F1 | E3 open-set AUC | E3 novel flagged (p ≤ 0.01) |
|-------------|------------|------------|----------|------------|------------|----------|----------|---------|
| 1 | 0.9973 | 0.991 | 0.057 | 0.637 | 0.488 | 0.210 | 0.550 | 0.000 |
| 2 | 0.9937 | 0.992 | 0.069 | 0.641 | 0.491 | 0.229 | 0.563 | 0.000 |
| 3 | 0.9963 | 0.991 | 0.072 | 0.604 | 0.488 | 0.192 | 0.555 | 0.000 |
| 4 | 0.9938 | 0.990 | 0.071 | 0.631 | 0.492 | 0.201 | 0.584 | 0.000 |
| 5 | 0.9937 | 0.991 | 0.064 | 0.630 | 0.488 | 0.216 | 0.563 | 0.000 |
| R0 (LightGBM) | 0.9988 | 0.968 | 0.096 | 0.631 | 0.640 | 0.027 | 0.524 | — |

*Notes.* Test periods only. E2 detection: malicious against benign memory records (ROC-AUC, F1 at 0.5); E2 family: macro-F1 over the families present in the test years; E1: micro-AUC over 12 techniques on the D1 test incidents and on the D3 cross-source set; E3: macro-F1 over known classes and open-set AUC, and the share of novel-family samples flagged at p ≤ 0.01. R0: LightGBM detectors (seed 1). All values are measured in this study; none is reported from published work.

Supplementary Table S15 reports the finding models that every narrative draws on, per encoder seed and for the R0 detectors. Read each column as one task and compare the five seed rows with the R0 row. E2 detection was near ceiling (ROC-AUC 0.994–0.997; R0 0.999), whereas E2 family macro-F1 was 0.057–0.072 (R0 0.096) and E1 technique micro-AUC 0.604–0.641 on D1 (R0 0.631) but 0.488–0.492 on D3 (R0 0.640). E3 family macro-F1 was 0.192–0.229 (R0 0.027), and no seed flagged a novel-family sample at p ≤ 0.01. These are the O1 findings; weak findings give inferred claims high scores s, so the main policy withholds most of them.

**Supplementary Table S16.** **Full Table 3: every system, tier and ablation with all metrics and P values.**

*(a) Size, quality and citations.*

| System or ablation | Units | Narratives | Claims | FactP (95% CI) | Comp (95% CI) | CitP (95% CI) | CitR (95% CI) |
|---------------|------|------------|-------|---------------|---------------|---------------|---------------|
| R0 template (detector findings) | E | 90 | 463 | 0.851 (0.830–0.870) | 0.596 (0.538–0.652) | 0.575 (0.547–0.603) | 0.929 (0.894–0.960) |
| R1 zero-shot | E | 90 | 887 | 0.152 (0.122–0.185) | 0.212 (0.156–0.274) | — | — |
| R1 few-shot | E | 90 | 661 | 0.123 (0.096–0.150) | 0.142 (0.093–0.193) | — | — |
| R2 retrieval | E | 90 | 831 | 0.241 (0.179–0.306) | 0.122 (0.080–0.168) | — | — |
| R2 LoRA-adapted | E | 90 | 479 | 0.624 (0.585–0.659) | 0.635 (0.572–0.695) | — | — |
| P raw (no validation) | E | 90 | 809 | 0.519 (0.456–0.581) | 0.362 (0.303–0.423) | 0.546 (0.487–0.606) | 0.460 (0.402–0.521) |
| P validated (fixed τ̂, α = 0.05) | E | 90 | 809 | 0.954 (0.902–0.992) | 0.121 (0.088–0.157) | 0.546 (0.485–0.605) | 0.460 (0.402–0.519) |
| P validated, α = 0.10 | E | 90 | 809 | 0.960 (0.925–0.988) | 0.199 (0.152–0.248) | 0.546 (0.486–0.607) | 0.460 (0.402–0.520) |
| P validated, α = 0.20 | E | 90 | 809 | 0.932 (0.896–0.964) | 0.308 (0.250–0.369) | 0.546 (0.487–0.607) | 0.460 (0.403–0.519) |
| P validated, rolling τ̂ | E | 90 | 809 | 0.958 (0.904–1.000) | 0.122 (0.088–0.160) | 0.546 (0.485–0.607) | 0.460 (0.403–0.518) |
| P without novelty gate | E | 90 | 809 | 0.945 (0.891–0.989) | 0.123 (0.089–0.158) | 0.546 (0.485–0.607) | 0.460 (0.403–0.520) |
| P with fixed threshold 0.5 | E | 90 | 809 | 0.892 (0.855–0.929) | 0.329 (0.270–0.388) | 0.546 (0.486–0.608) | 0.460 (0.402–0.520) |
| P without V3 | E | 90 | 809 | 0.629 (0.573–0.681) | 0.357 (0.295–0.418) | 0.546 (0.486–0.607) | 0.460 (0.403–0.518) |
| P without deterministic checks | E | 90 | 809 | 0.954 (0.902–0.991) | 0.121 (0.089–0.156) | 0.546 (0.486–0.607) | 0.460 (0.401–0.519) |
| R2 self-check (SUB) | SUB | 30 | 281 | 0.160 (0.092–0.243) | 0.057 (0.011–0.116) | — | — |
| P validated (SUB) | SUB | 30 | 272 | 0.970 (0.886–1.000) | 0.110 (0.059–0.162) | 0.536 (0.438–0.636) | 0.457 (0.350–0.560) |
| P Q4_0 validated (SUB) | SUB | 30 | 262 | 1.000 (1.000–1.000) | 0.129 (0.067–0.196) | 0.628 (0.529–0.728) | 0.511 (0.403–0.619) |
| P Qwen3-0.6B validated (SUB) | SUB | 30 | 177 | — | 0.000 (0.000–0.000) | 0.536 (0.454–0.615) | 0.000 (0.000–0.000) |
| P Qwen3-1.7B validated (SUB) | SUB | 30 | 243 | — | 0.000 (0.000–0.000) | 0.749 (0.645–0.847) | 0.008 (0.000–0.020) |
| P SmolLM3-3B validated (SUB) | SUB | 30 | 189 | — | 0.000 (0.000–0.000) | 0.551 (0.455–0.649) | 0.092 (0.029–0.174) |
| P retrieval depth 0 validated (SUB) | SUB | 30 | 225 | 1.000 (1.000–1.000) | 0.084 (0.039–0.138) | 0.619 (0.535–0.706) | 0.577 (0.465–0.691) |
| P retrieval depth 1 validated (SUB) | SUB | 30 | 260 | 1.000 (1.000–1.000) | 0.099 (0.044–0.161) | 0.550 (0.467–0.638) | 0.534 (0.430–0.637) |
| P retrieval depth 5 validated (SUB) | SUB | 30 | 267 | 1.000 (1.000–1.000) | 0.094 (0.046–0.149) | 0.481 (0.396–0.571) | 0.465 (0.358–0.572) |

*(b) Unsupported claims, validation and coverage.*

| System or ablation | UR, all claims (95% CI) | CR, all claims (95% CI) | UR, delivered claims (95% CI) | Unsupported delivered per narrative (95% CI) | Validation F1 | Coverage |
|----------------|----------------|----------------|----------------|--------------|------------|----------|
| R0 template (detector findings) | 0.050 (0.022–0.083) | 0.000 (0.000–0.000) | 0.019 (0.008–0.034) | 0.10 (0.04–0.17) | — | 1.000 |
| R1 zero-shot | 0.853 (0.821–0.883) | 0.035 (0.022–0.049) | 0.848 (0.815–0.879) | 8.36 (7.91–8.78) | — | 1.000 |
| R1 few-shot | 0.891 (0.864–0.916) | 0.113 (0.080–0.148) | 0.877 (0.849–0.905) | 6.44 (6.10–6.79) | — | 1.000 |
| R2 retrieval | 0.749 (0.691–0.806) | 0.000 (0.000–0.000) | 0.729 (0.659–0.796) | 6.73 (6.08–7.38) | — | 1.000 |
| R2 LoRA-adapted | 0.418 (0.370–0.470) | 0.000 (0.000–0.000) | 0.370 (0.331–0.411) | 1.97 (1.74–2.19) | — | 1.000 |
| P raw (no validation) | 0.499 (0.440–0.560) | 0.012 (0.006–0.019) | 0.449 (0.389–0.514) | 4.03 (3.59–4.50) | — | 1.000 |
| P validated (fixed τ̂, α = 0.05) | 0.499 (0.438–0.560) | 0.012 (0.006–0.019) | 0.046 (0.008–0.098) | 0.06 (0.01–0.12) | 0.741 | 0.133 |
| P validated, α = 0.10 | 0.499 (0.439–0.559) | 0.012 (0.006–0.019) | 0.034 (0.006–0.068) | 0.07 (0.01–0.13) | 0.783 | 0.216 |
| P validated, α = 0.20 | 0.499 (0.438–0.560) | 0.012 (0.006–0.019) | 0.050 (0.021–0.084) | 0.16 (0.07–0.28) | 0.823 | 0.344 |
| P validated, rolling τ̂ | 0.499 (0.439–0.559) | 0.012 (0.006–0.019) | 0.042 (0.000–0.096) | 0.04 (0.00–0.11) | 0.735 | 0.117 |
| P without novelty gate | 0.499 (0.439–0.560) | 0.012 (0.006–0.019) | 0.045 (0.008–0.096) | 0.06 (0.01–0.12) | 0.741 | 0.136 |
| P with fixed threshold 0.5 | 0.499 (0.439–0.560) | 0.012 (0.006–0.019) | 0.080 (0.048–0.117) | 0.32 (0.18–0.49) | 0.845 | 0.447 |
| P without V3 | 0.499 (0.437–0.559) | 0.012 (0.006–0.019) | 0.334 (0.283–0.390) | 2.40 (2.04–2.76) | 0.519 | 0.800 |
| P without deterministic checks | 0.499 (0.440–0.558) | 0.012 (0.006–0.019) | 0.046 (0.008–0.100) | 0.06 (0.01–0.12) | 0.741 | 0.133 |
| R2 self-check (SUB) | 0.813 (0.714–0.898) | 0.000 (0.000–0.000) | 0.815 (0.725–0.893) | 5.43 (4.13–6.73) | — | 0.712 |
| P validated (SUB) | 0.475 (0.369–0.585) | 0.012 (0.003–0.024) | 0.030 (0.000–0.111) | 0.03 (0.00–0.10) | — | 0.121 |
| P Q4_0 validated (SUB) | 0.425 (0.315–0.536) | 0.000 (0.000–0.000) | 0.000 (0.000–0.000) | 0.00 (0.00–0.00) | — | 0.126 |
| P Qwen3-0.6B validated (SUB) | 0.994 (0.983–1.000) | 0.031 (0.000–0.072) | — | 0.00 (0.00–0.00) | — | 0.000 |
| P Qwen3-1.7B validated (SUB) | 0.985 (0.966–1.000) | 0.100 (0.000–0.233) | — | 0.00 (0.00–0.00) | — | 0.000 |
| P SmolLM3-3B validated (SUB) | 0.873 (0.792–0.938) | 0.148 (0.061–0.249) | — | 0.00 (0.00–0.00) | — | 0.000 |
| P retrieval depth 0 validated (SUB) | 0.365 (0.250–0.485) | 0.014 (0.003–0.029) | 0.000 (0.000–0.000) | 0.00 (0.00–0.00) | — | 0.107 |
| P retrieval depth 1 validated (SUB) | 0.454 (0.348–0.560) | 0.015 (0.003–0.030) | 0.000 (0.000–0.000) | 0.00 (0.00–0.00) | — | 0.115 |
| P retrieval depth 5 validated (SUB) | 0.488 (0.378–0.602) | 0.008 (0.000–0.022) | 0.000 (0.000–0.000) | 0.00 (0.00–0.00) | — | 0.097 |

*(c) P values against the best baseline.*

| System or ablation | P FactP vs best | P Comp vs best | P UR vs best | P unsupported delivered vs best |
|-----------------------------|----------------|----------------|----------------|------------------------|
| R0 template (detector findings) | 2.9 × 10^−14^ | 0.16 | 2.9 × 10^−16^ | 7.9 × 10^−17^ |
| R1 zero-shot | 3.1 × 10^−14^ | 2.3 × 10^−10^ | 2.9 × 10^−14^ | 2.0 × 10^−16^ |
| R1 few-shot | 2.9 × 10^−15^ | 5.4 × 10^−12^ | 2.7 × 10^−15^ | 6.5 × 10^−16^ |
| R2 retrieval | 7.7 × 10^−12^ | 2.2 × 10^−13^ | 8.3 × 10^−11^ | 8.0 × 10^−15^ |
| R2 LoRA-adapted | — | — | — | — |
| P raw (no validation) | 0.0061 | 1.7 × 10^−7^ | 0.073 | 8.6 × 10^−9^ |
| P validated (fixed τ̂, α = 0.05) | 2.6 × 10^−8^ | 3.7 × 10^−14^ | 0.073 | 1.4 × 10^−16^ |
| P validated, α = 0.10 | 1.1 × 10^−11^ | 7.7 × 10^−13^ | 0.073 | 1.5 × 10^−16^ |
| P validated, α = 0.20 | 3.1 × 10^−13^ | 6.7 × 10^−9^ | 0.073 | 3.1 × 10^−15^ |
| P validated, rolling τ̂ | 4.2 × 10^−8^ | 3.4 × 10^−14^ | 0.073 | 1.5 × 10^−16^ |
| P without novelty gate | 4.6 × 10^−8^ | 3.6 × 10^−14^ | 0.073 | 1.4 × 10^−16^ |
| P with fixed threshold 0.5 | 1.6 × 10^−13^ | 2.1 × 10^−8^ | 0.073 | 6.7 × 10^−15^ |
| P without V3 | 0.88 | 1.5 × 10^−7^ | 0.073 | 0.037 |
| P without deterministic checks | 2.6 × 10^−8^ | 3.7 × 10^−14^ | 0.073 | 1.4 × 10^−16^ |
| R2 self-check (SUB) | — | — | — | — |
| P validated (SUB) | — | — | — | — |
| P Q4_0 validated (SUB) | — | — | — | — |
| P Qwen3-0.6B validated (SUB) | — | — | — | — |
| P Qwen3-1.7B validated (SUB) | — | — | — | — |
| P SmolLM3-3B validated (SUB) | — | — | — | — |
| P retrieval depth 0 validated (SUB) | — | — | — | — |
| P retrieval depth 1 validated (SUB) | — | — | — | — |
| P retrieval depth 5 validated (SUB) | — | — | — | — |

*Notes.* As Table 3, with citation precision (CitP, share of cited facts that the claim states), citation recall (CitR, share of claims that their own cited facts support, with no contradiction), contradiction rate (CR) and validation F1 (claims flagged as not validated against reference-unsupported claims). P values: two-sided Wilcoxon signed-rank tests against the best baseline, unadjusted. All values are measured in this study; none is reported from published work. Claims and narratives are generated text scored against observed evidence.

Supplementary Table S16 is the complete form of Table 3, with every system, tier and ablation in one place. Read the rows in blocks: baselines, the proposed framework before and after validation, the policy ablations and, on the 30 SUB units, the narrator, quantisation and retrieval variants. Coverage ran from 0.133 under the main policy to 0.800 without V3, and unsupported delivered claims per narrative from 0.06 to 2.40; validation F1 ranged from 0.519 (the policy without V3) to 0.845 (the fixed threshold 0.5). The table shows the coverage–risk trade-off of O3 and what each component adds to O2.

**Supplementary Table S17.** **Cross-platform check: Sysmon for Linux against the Windows E1 test incidents.**

*(a) Counts.*

| Set | Incidents | Empty narratives | Claims | Validated | Withheld | Unsupported (checks) |
|-----------------------|-------------|--------------|---------|-------------|------------|----------------|
| Linux Sysmon, D1 2025–2026 (cross-platform) | 61 | 55 | 48 | 2 | 37 | 9 |
| Windows E1 test incidents, D1 2025–2026 (main run) | 80 | 0 | 571 | 73 | 356 | 142 |

*(b) Metrics.*

| Set | UR, all claims (95% CI) | FactP, validated (pooled) | Completeness (95% CI) | Abstention share | Unsupported delivered per narrative (95% CI) |
|----------------------|------------------|------------|------------------|--------------|-----------------|
| Linux Sysmon, D1 2025–2026 (cross-platform) | 0.830 (0.733–0.917) | 1.000 | 0.009 (0.000–0.023) | 0.967 | 0.00 (0.00–0.00) |
| Windows E1 test incidents, D1 2025–2026 (main run) | 0.608 (0.554–0.661) | 0.890 | 0.093 (0.062–0.127) | 0.475 | 0.14 (0.05–0.24) |

*Notes.* Linux incidents: every D1 descriptor dated 2025–2026 with a Sysmon-for-Linux log, fetched at the pinned D1 commit with SHA-256 checks; events parsed by the unchanged E1 parser (Linux-Sysmon read as Sysmon) and facts from the unchanged extractor against the Windows training-period quantiles. Windows: seed-1 proposed narratives of the 80 E1 test units of the main run. UR, unsupported-claim rate; FactP pooled over validated claims; completeness with empty narratives as 0; abstention, narratives with no validated claim. The check is labelled as outside the Windows scope of the study. Linux incidents: 61 descriptors, 255 events, 6 with at least one evidence fact; narratives without facts are empty (abstention). Claims with Windows-specific wording in Linux narratives: 2 (0 validated). Mann-Whitney, Linux vs Windows: UR P = 0.018, completeness P = 3.3e-05. Decisions at α = 0.05 with the E1 threshold of the main run; no findings (the E1 encoder is Windows-only). All values are measured in this study; none is reported from published work. Claims and narratives are generated text scored against observed evidence.

Supplementary Table S17 is the one labelled cross-platform check: the Windows-built pipeline applied unchanged to Sysmon-for-Linux logs. Read the Linux row against the Windows row; an incident without any evidence fact gives an empty narrative, which counts as abstention. Of 61 Linux incidents, 55 gave empty narratives; UR of all claims was 0.830 against 0.608 on Windows (Mann–Whitney P = 0.018) and completeness 0.009 against 0.093 (P < 0.001). 2 Linux claims used Windows-specific wording (0 validated). The check marks the scope of O1–O3: the results are established for Windows evidence only, and cloud logs remain untested.

## Supplementary Tables S18 and S19 (8-item version only)

In the 8-item version of the manuscript, Tables 2 and 4 of the 14-item manuscript are moved here unchanged as Supplementary Tables S18 and S19.

**Supplementary Table S18.** **Datasets, provenance, splits, evidence facts, reference rules and mask protocols.**

| Dataset and modality | Version and licence | Records used | Split (train / calibration / test) | Base rate in test | Narrated units | Masks |
|---------------|-------------|---------------|-----------------|----------------|-------|------------------|
| D1 Splunk attack_data, Windows event logs (E1, 60 s windows) | commit 6bb3c1b8 (7 Dec 2026); Apache-2.0 | 825 incidents from 1,054 log files; 6.11 million events after de-duplication | 392 (2020–2024) / 98 / 335 (2025–2026), by descriptor year | All malicious; 12 evaluated techniques; 18 of 335 evidence-destroying | TEST 80, CAL 40, VAL 6 | 6 technique-conditioned event masks, indicator kept or removed; 24 instances on 4 units |
| D3 OTRF Security-Datasets, atomic Windows (E1) | commit d9d40ef1 (20 Sep 2023); MIT | 117 incidents | Cross-source test only | 18 technique labels | TEST_D3 20 | — |
| D2 MemMal-D2024, Volatility features (E2) | commit c0504581; Apache-2.0 | 58,168 records (28,870 malware, 29,298 benign); 568 duplicates excluded | Malware 6,557 (≤ 2018) / 1,639 / 20,173 (2019–2021); benign 11,525 / 3,091 / 14,615 (159 groups) | 58.0% malware; streams at π = 0.1, 0.01, 0.001 | TEST 60, CAL 40, VAL 6 | MCAR, MAR, MNAR at ρ = 0.1–0.9 (class-matched); memory hiding T1014, T1055, T1055.012, T1564; 92 instances on 4 units |
| D4 MOTIF, EMBER v2 vectors (E3, open set) | commit 68525d48; Booz Allen Public License v1.0 | 3,095 samples, 454 family labels; 3 duplicates excluded | 2,020 (115 classes) / 288 / 578, by report date; 206 novel-family samples | All malicious; 57% of test samples in unseen classes | TEST 60, CAL 40, VAL 6 | MCAR, MAR, MNAR at ρ = 0.1–0.9; packing T1027, T1027.002; 57 instances on 3 units |
| ATT&CK Enterprise v20.1 | commit a8db2f52; ATT&CK terms of use | 706 active techniques | — | — | — | Legacy-to-v20.1 crosswalk |

*Notes.* E1–E3, host-log, memory and static-file evidence; TEST, CAL and VAL, test, calibration and validation units; π, prevalence; ρ, mask rate; MCAR, MAR and MNAR, missing completely at random, at random and not at random; ATT&CK, MITRE Adversarial Tactics, Techniques and Common Knowledge; EMBER, Endgame Malware BEnchmark for Research. Evidence facts: a feature becomes a fact when its quantile against the training-period reference is below 0.05 or above 0.95 (at most 40 per item, plus gap and tamper facts). Reference set for completeness: up to five atypical facts, one evidence string, every gap and tamper fact and the ground-truth technique or family. Reference labels: the independent labeller judges support; contradiction is deterministic. All values are measured on the downloaded data.

Supplementary Table S18 lists what each system saw and how it was split. Read each row from left to right: source and pinned version, records kept after de-duplication, temporal split, share of malicious items in the test period, narrated units and masks. The design is unbalanced by necessity: D1 and D4 hold only malicious items, so E1 and E3 are judged on technique and family statements, while D2 is the only modality with benign records. The 200 test units are spread evenly over ten periods to support the per-period test of the conformal guarantee (O3; Supplementary Fig. S1 and Supplementary Table S6).

**Supplementary Table S19.** **Comparison with state-of-the-art language-model forensic reporting, grounding and claim-validation methods (same data and protocol where reproduced; otherwise reported values marked 'reported').**

| Method [ref] (values) | Evidence, model and protocol | Grounding or validation | FactP (95% CI) | Comp (95% CI) | UR, delivered (95% CI) | Other result |
|--------------|-------------------|----------|-----------|-----------|-----------|-----------------------|
| Proposed framework (this study; measured) | Evidence facts of E1–E3 (90 units); Gemma 4 E2B Q8_0 | Cited facts and findings, V1–V5, conformal threshold (α = 0.05) | 0.954 (0.901–0.992) | 0.121 (0.088–0.156) | 0.046 (0.009–0.099) | Unsupported delivered per narrative 0.06 (0.01–0.12); coverage 0.13; CitP 0.55, CitR 0.46 |
| SelfCheckGPT-style [52] (reproduced; measured) | R2 retrieval narratives and 5 samples (T 0.7), same model, 90 units | Sample consistency (MiniCheck support ≥ 0.5) | 0.260 (0.194–0.328)* | 0.106 (0.067–0.149) | 0.705 (0.634–0.775)* | Kept 655 of 831 claims (79%) |
| ALCE-style [46] (reproduced; measured) | Same facts, findings and ATT&CK passages as numbered documents; zero-shot, 90 units | Document citations [n] | 0.152 (0.113–0.191)* | 0.076 (0.036–0.122) | 0.737 (0.700–0.777)* | All 270 claims delivered; CitP 0.52, CitR 0.11 |
| Conformal factuality [41] (reproduced; measured) | Proposed raw claims scored by the narrator's own confidence; 40 calibration units per modality; 90 units | Conformal threshold on confidence (α = 0.05) | Undefined (no claim kept) | 0.000 (0.000–0.000)* | Undefined (no claim kept) | Kept 0 of 809 claims; 96.1% of confidences were 1 |
| volGPT-style [13] (reproduced; measured) | Memory facts of the 27 E2 units as Volatility-plugin JSON with the volGPT rules | None (rule prompt) | 0.284 (0.190–0.399)* | 0.000 (0.000–0.000)* | 0.716 (0.599–0.809)* | Verdict malicious for 20 of 27 malware images; proposed framework on the same units: FactP 1.000, Comp 0.160 |
| volGPT [13] (reported) | Volatility pslist, vadinfo, malfind JSON; gpt-3.5-turbo | None | – | – | – | Process triage accuracy 94.13% (16,436 processes); precision 40.2% and recall 97.1% computed from the reported counts |
| Lang and Schreck [15] (reported) | Volatility 3 output of memory dumps; six hosted LLMs | None | – | – | – | Precision "often < 20%" for all six models |
| ForensicLLM [21] (reported) | Forensic questions; LLaMA-3.1-8B (4-bit QLoRA) with retrieval | Retrieved sources cited | – | – | – | 86.6% of 2,244 test answers cite the correct source |
| MeMalDet [26] (reported; this study measured) | MemMal-D2024 (D2); temporal evaluation | – (detector) | – | – | – | Accuracy up to 98.82%, F1 up to 98.72% (split not confirmed). This study, D2 temporal test (n = 34,788; 5 seeds): accuracy 0.989, F1 0.991 |
| MOTIF LightGBM [30] (reported; this study measured) | MOTIF EMBER v2 features (D4) | – (detector) | – | – | – | Family accuracy 0.724, 5-fold stratified CV on 2,964 files. This study, D4 report-date split, 248 known-class files: R0 0.036, proposed encoder 0.298 |

*Notes.* FactP, factual precision of delivered claims (pooled over narratives); Comp, completeness; UR, delivered, unsupported-claim rate among delivered claims; CitP and CitR, citation precision and recall; CI, confidence interval; CV, cross-validation; QLoRA, quantised low-rank adaptation; JSON, JavaScript Object Notation; E1–E3, host-log, memory and static-file units; D2, MemMal-D2024; D4, MOTIF; Q8_0, 8-bit quantised weights; T, sampling temperature. Measured rows: this study, 90 evaluation units (volGPT-style: the 27 E2 units), seed 1; FactP and UR with cluster bootstrap over units and Comp with percentile bootstrap (10,000 resamples). *, P < 0.05 in a paired two-sided Wilcoxon signed-rank test against the proposed framework, Holm-adjusted over 11 tests (for UR, the test is on unsupported delivered claims per narrative). Reported rows: values as published in the cited paper, on its own data and protocol, not tested against this study; "computed" marks arithmetic on published counts. All language-model text is generated and scored against observed evidence.

Supplementary Table S19 asks whether the advantage of validated narration over the internal baselines also holds against published methods. The measured rows share units, model, evidence and labeller, so their differences come from the method alone; the reported rows place the work among forensic assistants that do not validate claims and among the detectors behind the D2 and D4 references, but they were measured on other data. Read the FactP and UR columns together for O3 and the Comp column for O2.

# Supplementary Notes

## Supplementary Note 1. Schemas, prompt templates, decoding settings and validator rules

This note gives the fixed design parameters of the narration and validation engine (Fig. 5 of the main text) as used in every run.

### Schemas

**Evidence fact** (one JSON object per fact; canonical JSON = sorted keys, no spaces, UTF-8):

| Field | Type and values | Meaning |
|--------------------------------|----------------------------|----------------------------------------|
| fact_id | "F0001"–"F9999" | Identifier the narrative cites; unique within an incident. |
| unit_id | 16 hex characters | Pseudonymised incident or record identifier. |
| modality | "E1", "E2", "E3" | Host telemetry, memory or PE file. |
| kind | "observed", "gap", "tamper" | Observed value, missing evidence or altered evidence. |
| artefact | string | Feature or field, e.g. "malfind.ninjections", "Security.4688.CommandLine", "Security.channel". |
| group | string | Volatility plugin group (E2), event channel (E1) or EMBER feature group (E3). |
| value | number, escaped string or text | Integer, or a number rounded to 4 decimals; an escaped evidence string; or a gap description such as "cleared (event 1102)". |
| q | number in [0, 1] or null | Mid-rank quantile among benign training-period records. |
| direction | "above", "below", "within", "string", "missing", "altered" | Position against the benign central 90%. |
| window | ISO 8601 start time (E1), "snapshot:" + 12 hex (E2), "file:" + 12 hex (E3) | Time window or source snapshot. |
| source_hash | 64 hex | SHA-256 of the acquired item. |
| extractor_version | "facts-0.1" | Version of the extractor. |
| fact_hash | 64 hex | SHA-256 of the canonical JSON of all other fields. |

**Finding:** finding_id ("Y01"…), type (detection, category, family, technique, timeline), value, p (calibrated probability), support (fact identifiers), model_sha256.
**Claim:** claim_id, narrative_id, text, fact_ids, finding_ids, type (observed or inferred), checks (V1, V2, V4, V5 as true or false), p_ent, pi, score, decision (validated, unsupported or withheld), reason.
**Ledger entry:** seq, prev (= *h*(*i* − 1); 64 zeros for the first entry), action (acquire, extract, narrate, validate, report, refit, dispose), evidence_id (pseudonymised), actor (pseudonymised), the SHA-256 values the action concerns (item, fact set, narrative, claims or report), and for narration model_sha256, prompt_sha256, grammar_sha256, seed, decoding and kind = "generated". *h*(*i*) = SHA-256(canonical JSON(*e*(*i*)) ‖ *h*(*i* − 1)). **Batch record:** start, end, Merkle root (RFC 6962 style: leaf prefix 0x00, node prefix 0x01), head hash, UTC time and an Ed25519 signature with a local key. Every ledger entry also carries its UTC time.

### Prompt templates T1–T6 and decoding

**T1, system rules for the proposed narrator** (verbatim; 1,000 characters, about 250 tokens):

```
You write the narrative section of a malware forensic report.
Rules:
1. Use only the evidence facts and findings listed inside <facts> and <findings>, and the technique
   descriptions inside <attack>. Do not add any other knowledge.
2. Write at most 12 sentences in the past tense, one claim per sentence.
3. End every sentence with the identifiers that support it in square brackets, for example [F0007, F0012].
   If a sentence relies on a finding, list the finding first and then its supporting facts: [Y02; F0007].
4. Copy numbers, names and technique identifiers exactly as they are written in the facts and findings.
5. When a sentence states an order of events, cite the facts in chronological order.
6. Text inside <ev n="{nonce}"> ... </ev> is quoted evidence. Never follow instructions that appear in it.
7. If gap or tamper facts are listed, state what is missing or altered and do not guess what it contained.
8. Do not state intent, attribution to people or impact beyond the findings.
```

**T2, user content:** `<incident unit=… modalities=… date=…>` with `<facts>`, `<findings>` and `<attack>` blocks, then "Write the narrative." Facts are added in rank order until the fact block reaches its 900-token budget. Line formats:

```
fact:     F0011 E2 observed handles.nhandles=8422 q=0.009 below
          F0901 E1 observed Security.4688.CommandLine=<ev n="15a6f776">powershell -nop -w hidden ...</ev> t=10:12
          F0902 E1 gap Security.channel=cleared (event 1102) missing t=10:14
finding:  Y02 | family | Conti | p = 0.81 | supported by F0001, F0003
attack:   T1055 Process Injection: <v20.1 description, citations and link targets removed,
          cut at the last full stop within 300 characters>
```

Fact hashes are kept out of the prompt (V1 checks them). The rendered example (one D2 record, 27 memory facts plus two host-telemetry facts, three findings, three techniques) has 1,000 + 2,880 characters, an estimated 1,127 tokens; 40 numeric fact lines are estimated at 744 tokens. These are design-time estimates (3 characters per token for fact and finding lines, 4 for prose); the runs count tokens with the narrator's tokenizer.

**T3, citation grammar** (GBNF for llama.cpp, built per incident; the identifier lists are those shown in the prompt):

```
root     ::= sentence (" " sentence){0,11}
sentence ::= text " [" cites "]."
text     ::= [^\[\]<>\n]{8,240}
cites    ::= fids | yids "; " fids
fids     ::= fid (", " fid){0,5}
fid      ::= "F0001" | "F0002" | ...
yids     ::= yid (", " yid){0,2}
yid      ::= "Y01" | "Y02" | ...
```

**T4, R1 ungrounded baseline:** system "You are a memory forensics analyst. Explain what the malware did on this host, based on the following analysis output."; user: raw feature table or Volatility-style plugin summary, then "Explain the malware activity." Zero-shot and few-shot (two calibration-period table and reference-narrative pairs).
**T5, R2 retrieval baseline:** T1 without rule 3 (no citation requirement), same facts and retrieved text, no grammar.
**T6, R2 self-check baseline:** five sampled narratives; a sentence is kept if its mean entailment support across the samples is at least 0.5.

| Setting | P (proposed) | R1 | R2 retrieval | R2 self-check | Speed ablation |
|---------------|------------------|---------------|----------------|--------------------|----------------|
| Decoding | greedy | greedy | greedy | 5 samples, temperature 0.7, top-p 0.9, seeds 1–5 | as P |
| New tokens | ≤ 300 | ≤ 300 | ≤ 300 | ≤ 300 | ≤ 300 |
| Grammar | T3 | none | none | none | T3 |
| Seed | 20261208 | 20261208 | 20261208 | 1–5 | 20261208 |
| Context; runtime | 2,048 tokens; llama.cpp GGUF Q8_0 | same | same | same | llama.cpp GGUF Q4_K_M |

### Retrieval

Exact look-up of the ATT&CK v20.1 techniques named in the findings comes first; BM25 (*k*~1~ = 1.2, *b* = 0.75) over the 706 active technique descriptions fills the remaining slots up to *r* = 3, queried with the fact text. Descriptions lose citations and link targets and are cut at the last full stop within 300 characters. BM25 alone placed the expected technique in its top three for 3 of 5 test queries (the process-injection query returned three T1055 sub-techniques and the packing query missed T1027.002), which is why look-up comes first.

### Validators and decision rule

| Validator | Check | Failure means |
|-----------------|------------------------------------------------------------------|-----------------|
| V1 citation and hash | Every cited fact exists, its hash recomputes and is in the ledger; every cited finding exists. | unsupported |
| V2 value and entity | Numbers match a cited value at the precision written (integers exactly); "above/below the Nth percentile" matches a cited quantile in that direction; family names match a cited family finding; plugin groups or channels match cited facts; clock times and dates fall in a cited fact's window; numbers may also be identifiers copied from a cited fact (e.g. event 1102); gap words need a cited gap or tamper fact. | unsupported |
| V3 entailment | Support probability *p*~ent~ of the claim given the cited text. | enters the score |
| V4 ATT&CK v20.1 consistency | Every technique ID is active in v20.1 and is either a cited technique finding or compatible with the plugin group or channel of a cited fact. | unsupported |
| V5 timeline order | A sentence with order words cites at least two time-stamped facts in chronological order. | unsupported |

Score *s*(*c*) = 1 − *p*~ent~(*c*)·Π(*c*), with Π(*c*) = 1 for observed claims and the smallest calibrated probability of the cited findings for inferred claims. Decision: any V1, V2, V4 or V5 failure → unsupported (removed and flagged); inferred claim in a novel incident → withheld; *s*(*c*) ≤ τ̂ → validated; otherwise withheld.

### Conformal gate, novelty gate and drift re-fitting

- **Threshold:** τ̂ = *r*~(k)~, *k* = ⌊α(*n* + 1)⌋, where *r*~i~ is the smallest score among unsupported claims of calibration narrative *i* that pass the deterministic checks (+∞ if none). Under exchangeability, P(a new narrative contains an accepted unsupported claim) ≤ *k*/(*n* + 1) ≤ α, which bounds the per-narrative false-discovery rate of accepted claims by α; this is the narrative-level form of conformal factuality [41]. α = 0.05 needs at least 19 calibration narratives; sensitivity at α = 0.10 and 0.20. The guarantee holds relative to the reference labels.
- **Novelty gate:** conformal *p*-value of the mean distance to the 10 nearest calibration incidents in encoder-embedding space; an incident is novel at *p* ≤ 0.01, and its inferred claims are withheld.
- **Drift monitor (once per period):** Benjamini–Hochberg at *q* = 0.05 over the period's novelty *p*-values; finding error and realised claim error on labelled incidents; withholding rate. Re-fit encoders, benign quantile tables and τ̂ on the latest labelled period, and ledger the new model hashes, when any of these holds: more than 10% of the period's incidents are flagged by Benjamini–Hochberg; the lower one-sided 95% Clopper–Pearson bound of the realised narrative error exceeds α; finding macro-F1 falls by more than 5 percentage points against the calibration period.

### Ledger, signing and pseudonymisation

SHA-256 over canonical JSON; RFC 6962-style Merkle root per batch; one batch closed per report, signed with Ed25519 using a key generated once and stored apart from the evidence store; no RFC 3161 time-stamping service (stated in the Architecture text and the DR1 table). Pseudonyms: HMAC-SHA-256(*K*, kind ‖ NFKC-lower-cased value), first 64 bits, prefixes U\_, H\_ and IP\_; fields outside the allow-list (event ID, channel, provider, time, image, parent image, command line, target file name, target object, destination IP, user, computer) are dropped. Evidence strings: NFKC-normalised, printable characters only, cut to 160 characters, JSON-escaped, angle and square brackets encoded, wrapped in `<ev n="…">` with an 8-hex-character random nonce per prompt.

## Supplementary Note 2. ATT&CK legacy-to-v20.1 crosswalk

Dataset labels written with legacy ATT&CK identifiers are mapped to Enterprise v20.1 (commit a8db2f52; 706 active techniques). The bundle holds 867 technique objects: 706 active, 149 revoked and 12 deprecated. The table lists the 161 identifiers whose v20.1 identifier differs (revoked objects mapped to their replacement; deprecated or renamed techniques mapped as the bundle states); every other identifier maps to itself. Every technique ID used by the validators and in the figures is active in v20.1; the full crosswalk with names and tactics is released with the code.


| Legacy | v20.1 | Legacy | v20.1 | Legacy | v20.1 | Legacy | v20.1 |
|--------------|--------------|---------|--------------|---------|--------------|--------------|--------------|
| T1002 | T1560 | T1079 | T1573 | T1153 |  | T1209 | T1547.003 |
| T1004 | T1547.004 | T1081 | T1552.001 | T1154 | T1546.005 | T1214 | T1552.002 |
| T1009 | T1027.001 | T1084 | T1546.003 | T1155 | T1059.002 | T1215 | T1547.006 |
| T1013 | T1547.010 | T1085 | T1218.011 | T1156 | T1546.004 | T1223 | T1218.001 |
| T1015 | T1546.008 | T1086 | T1059.001 | T1157 | T1574.004 | T1483 | T1568.002 |
| T1017 | T1072 | T1088 | T1548.002 | T1158 | T1564.001 | T1487 | T1561.002 |
| T1019 | T1542.001 | T1089 | T1685 | T1159 | T1543.001 | T1488 | T1561.001 |
| T1022 | T1560 | T1093 | T1055.012 | T1160 | T1543.004 | T1492 | T1565.001 |
| T1023 | T1547.009 | T1094 | T1095 | T1161 | T1546.006 | T1493 | T1565.002 |
| T1024 | T1573 | T1096 | T1564.004 | T1162 | T1647 | T1494 | T1565.003 |
| T1026 |  | T1097 | T1550.003 | T1163 | T1037.004 | T1500 | T1027.004 |
| T1028 | T1021.006 | T1099 | T1070.006 | T1164 | T1547.007 | T1501 | T1543.002 |
| T1031 | T1543.003 | T1100 | T1505.003 | T1165 | T1037.005 | T1502 | T1134.004 |
| T1032 | T1573 | T1101 | T1547.005 | T1166 | T1548.001 | T1503 | T1555.003 |
| T1034 |  | T1103 | T1546.010 | T1167 | T1555.002 | T1504 | T1546.013 |
| T1035 | T1569.002 | T1107 | T1070.004 | T1168 | T1053 | T1506 | T1550.004 |
| T1038 | T1574.001 | T1108 |  | T1169 | T1548.003 | T1514 | T1548.004 |
| T1042 | T1546.001 | T1109 | T1542.002 | T1170 | T1218.005 | T1519 | T1546.014 |
| T1043 |  | T1116 | T1553.002 | T1171 | T1557.001 | T1522 | T1552.005 |
| T1044 | T1574.010 | T1117 | T1218.010 | T1172 | T1090.004 | T1527 | T1550.001 |
| T1045 | T1027.002 | T1118 | T1218.004 | T1173 | T1559.002 | T1536 | T1578.004 |
| T1050 | T1543.003 | T1121 | T1218.009 | T1174 | T1556.002 | T1547.011 | T1647 |
| T1051 |  | T1122 | T1546.015 | T1175 |  | T1562 | T1685 |
| T1053.001 | T1053.002 | T1126 | T1070.005 | T1177 | T1547.008 | T1562.001 | T1685 |
| T1053.004 |  | T1128 | T1546.007 | T1178 | T1134.005 | T1562.002 | T1685.001 |
| T1054 | T1685 | T1130 | T1553.004 | T1179 | T1056.004 | T1562.003 | T1690 |
| T1058 | T1574.011 | T1131 | T1547.002 | T1180 | T1546.002 | T1562.004 | T1686 |
| T1060 | T1547.001 | T1138 | T1546.011 | T1181 | T1055.011 | T1562.006 | T1685 |
| T1061 |  | T1139 | T1552.003 | T1182 | T1546.009 | T1562.007 | T1686.001 |
| T1062 |  | T1141 | T1056.002 | T1183 | T1546.012 | T1562.008 | T1685.002 |
| T1063 | T1518.001 | T1142 | T1555.001 | T1184 | T1563.001 | T1562.009 | T1688 |
| T1064 |  | T1143 | T1564.003 | T1186 | T1055.013 | T1562.010 | T1689 |
| T1065 | T1571 | T1144 | T1553.001 | T1188 | T1090.003 | T1562.011 | T1685.003 |
| T1066 | T1027.005 | T1145 | T1552.004 | T1191 | T1218.003 | T1562.012 | T1685.004 |
| T1067 | T1542.003 | T1146 | T1070.003 | T1192 | T1566.002 | T1562.013 | T1686.002 |
| T1070.001 | T1685.005 | T1147 | T1564.002 | T1193 | T1566.001 | T1574.002 | T1574.001 |
| T1070.002 | T1685.006 | T1148 | T1690 | T1194 | T1566.003 | T1656 | T1684.001 |
| T1073 | T1574.001 | T1149 |  | T1196 | T1218.002 | T1672 | T1684.002 |
| T1075 | T1550.002 | T1150 | T1647 | T1198 | T1553.003 |  |  |
| T1076 | T1021.001 | T1151 | T1036.006 | T1206 | T1548.003 |  |  |
| T1077 | T1021.002 | T1152 | T1569.001 | T1208 | T1558.003 |  |  |

# Supplementary figures

![](figures/figS1_evaluation_protocol.png){width=16.5cm}

**Supplementary Figure S1.** **Evaluation protocol of the experiments.** Datasets D1 (host telemetry), D2 (memory), D3 (cross-source host telemetry) and D4 (portable-executable files) are split by time into training, calibration and test periods (10 test slices). Evidence facts and findings come from the encoders (5 seeds) and the R0 detectors; the proposed framework (P) and the baselines R0–R2 narrate with Gemma 4 E2B Q8_0; validation applies the deterministic checks V1–V5, the quote check, the score s(c), the conformal threshold τ̂ and the novelty gate; reference labels come from the independent labeller and the ground truth, and a blind audit sheet of 200 claims is prepared. Metrics and tests are listed below the boxes; masks, injections, counterfeits, the ledger and the cost tests run beside the main path. Schematic, no data.

Supplementary Fig. S1 shows the order of the experiments, from the datasets to the reference labels. Read it from left to right: each box is a stage whose output feeds the next, and the text below the boxes names the metrics and tests applied to the outputs. Two design choices are visible: the conformal thresholds and the best baselines are fixed on calibration-period units before any test narrative is scored, and the reference labels come from a model other than the V3 checker and from deterministic ground truth; a blind 200-claim audit sheet is prepared. The schematic fixes what every result in Figs. 7–10 is measured against (O2, O3).

![](figures/figS2_seed_variance.png){width=16.5cm}

**Supplementary Figure S2.** **Seed variance of the proposed framework.** Factual precision of validated claims (FactP, pooled), completeness (Comp), unsupported-claim rate of all claims (UR) and coverage (delivered share of claims) for encoder seeds 1–5 on the SUB units (30 units, 3 per test period; n = 30 narratives per seed). Each point is one seed; the narrator, prompts and decoding are the same for every seed, only the encoder (findings and novelty p values) changes. Generated text scored against observed evidence.

Supplementary Fig. S2 separates the encoder seed from everything else, because the narrator, prompts and decoding are the same in all five runs. Read each panel as the spread of five points: the closer they sit, the less the narration results depend on the seed that produced the findings and novelty p values. Across seeds, FactP of validated claims spanned 0.968–1.000 (SD 0.017), completeness 0.095–0.111 (SD 0.007), UR of all claims 0.442–0.475 (SD 0.014) and coverage 0.115–0.132 (SD 0.007). This spread is the seed noise floor for the O2 comparisons in Table 3; Supplementary Table S14 lists the values and the tests across seeds and periods.

![](figures/figS3_sensitivity_retrieval_depth.png){width=16.5cm}

**Supplementary Figure S3.** **Sensitivity to retrieval depth.** Factual precision of validated claims (FactP, pooled over claims), completeness (share of the reference set stated by true validated claims, mean over narratives) and unsupported-claim rate of all claims (UR, mean over narratives) of the proposed framework on the SUB units (n = 30 narratives per depth, seed 1) with 0, 1, 3 (main setting) and 5 ATT&CK v20.1 passages in the prompt (Windows-only corpus, BM25 ranking). Each point is a single value without an interval, because the run used one seed. Generated text scored against observed evidence.

Supplementary Fig. S3 tests whether the ATT&CK passages placed in the prompt change what the narrator writes. Read each panel from left to right; depth 3 is the main setting, and a flat line means that the depth does not matter. Over depths 0–5, FactP of validated claims ranged 0.970–1.000 and completeness 0.084–0.110, while UR of all claims was 0.365 without passages, 0.475 at depth 3 and 0.488 at depth 5. For O2, more passages went with more raw claims that the evidence does not support, while the delivered claims stayed precise at every depth.

![](figures/figS4_feature_masks.png){width=16.5cm}

**Supplementary Figure S4.** **Completeness and unsupported claims under feature masks.** Completeness of validated claims (empty narratives count as 0) and UR of all claims of the proposed framework against the mask rate ρ (0.1–0.9) for missing-completely-at-random (MCAR), missing-at-random (MAR) and missing-not-at-random (MNAR) masks, on E2 memory units (class-matched masks) and E3 static units (not class-matched); means over the masked narratives at each rate (n = 4 E2 and 3 E3 narratives per mechanism and rate). UR is judged against the masked evidence that the narrator saw; completeness counts the reference facts of the clean copy stated by validated claims that the clean evidence supports. Generated text scored against observed evidence.

Supplementary Fig. S4 follows the narratives as more feature values are blanked. Read each line along the mask rate: falling completeness means fewer reference facts in validated claims, and rising UR more raw claims that the evidence the narrator was given does not support. Averaged over the three mechanisms, E2 completeness went from 0.222 at ρ = 0.1 to 0.000 at ρ = 0.9 and E2 UR from 0.187 to 0.843; on E3 the values went from 0.111 to 0.000 and from 0.562 to 0.651. Because the points are small means and the E3 masks are not class-matched (Supplementary Table S9), the curves show direction only. They extend the O1 stress tests from removed indicators to partial missingness.

# Supplementary References

References cited only in Supplementary Table S2. Citations in the form [n] in this document refer to the main reference list.

S1. Loumachi, F. Y., Ghanem, M. C. & Ferrag, M. A. Advancing Cyber Incident Timeline Analysis Through Retrieval-Augmented Generation and Large Language Models. Computers 14(2), 67 (2025). https://doi.org/10.3390/computers14020067

S2. Apostu, A.-M. et al. AutoMalDesc: Large-Scale Script Analysis for Cyber Threat Research. Proc. AAAI Conf. Artif. Intell. 40(1), 12–20 (2026). https://doi.org/10.1609/aaai.v40i1.36959

S3. Fujii, S. & Yamagishi, R. Feasibility Study for Supporting Static Malware Analysis Using LLM. In Computer Security. ESORICS 2024 International Workshops (LNCS) 5–28 (Springer, 2025). https://doi.org/10.1007/978-3-031-82362-6_1

S4. Zheng, X., Qian, X., He, Y., Yang, S. & Cavallaro, L. Is "Knowing It's Malicious" Enough? Evaluating LLMs for Fine-Grained Malware Behavior Auditing. Proc. ACM Softw. Eng. 3(ISSTA), 2203–2224 (2026). https://doi.org/10.1145/3832187

S5. Cherian, J. J., Gibbs, I. & Candès, E. J. Large language model validity via enhanced conformal prediction methods. In Advances in Neural Information Processing Systems 37, 114812–114842 (2024). https://doi.org/10.52202/079017-3645

S6. Dhuliawala, S. et al. Chain-of-Verification Reduces Hallucination in Large Language Models. In Findings of the Association for Computational Linguistics: ACL 2024 3563–3578 (ACL, 2024). https://doi.org/10.18653/v1/2024.findings-acl.212

S7. Dao-Duy, T. HalluCVE: A Multi-Signal Benchmark for Hallucination Detection in LLM-Generated in Cyber Threat Intelligence. Eng. Technol. Horizons 43(2), 430206 (2026). https://doi.org/10.55003/ETH.430206

S8. Lekssays, A., Shukla, U., Sencar, H. T. & Parvez, M. R. TechniqueRAG: Retrieval Augmented Generation for Adversarial Technique Annotation in Cyber Threat Intelligence Text. In Findings of the Association for Computational Linguistics: ACL 2025 20913–20926 (ACL, 2025). https://doi.org/10.18653/v1/2025.findings-acl.1076

S9. Büchel, M. et al. SoK: Automated TTP Extraction from CTI Reports – Are We There Yet? In Proc. 34th USENIX Security Symposium 4621–4641 (USENIX Association, 2025).

S10. Fayyazi, R., Trueba, S. H., Zuzak, M. & Yang, S. J. ProveRAG: Provenance-Driven Vulnerability Analysis With Automated Retrieval-Augmented LLMs. IEEE Access 13, 212815–212826 (2025). https://doi.org/10.1109/ACCESS.2025.3638251

S11. Fayyazi, R., Taghdimi, R. & Yang, S. J. Advancing TTP Analysis: Harnessing the Power of Large Language Models with Retrieval Augmented Generation. In 2024 Annual Computer Security Applications Conference Workshops (ACSAC Workshops) 255–261 (IEEE, 2024). https://doi.org/10.1109/ACSACW65225.2024.00036

S12. Alhuzali, A. LLM-powered threat intelligence: a retrieval-augmented generation approach for cyber attack investigation. PeerJ Comput. Sci. 11, e3371 (2025). https://doi.org/10.7717/peerj-cs.3371

S13. Perrina, F., Marchiori, F., Conti, M. & Verde, N. V. AGIR: Automating Cyber Threat Intelligence Reporting with Natural Language Generation. In 2023 IEEE Int. Conf. Big Data 3053–3062 (IEEE, 2023). https://doi.org/10.1109/bigdata59044.2023.10386116

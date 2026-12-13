# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
# Supplementary Table S1: literature matrix (37 studies from the main reference list).
# Columns: S.No. | Title | Methods/Techniques used | Idea used | Limitations | Research gaps | Citation
ROWS = [
('C005','Memory dumps rendered as RGB images; ResNet-18 and attention-GRU with voting; 2,060 programs','Memory as primary evidence of resident malware','Random split; binary label only','No evidence-linked account; no anti-forensic test (G1)'),
('C006','XGBoost on five memory-dump features selected by RFE; SHAP explanations','Few Volatility features can separate malware','Explanation is feature attribution; no temporal test','Labels and SHAP, not a cited narrative (G1)'),
('C007','Experimental assessment of 360 Linux memory dumps for causal inconsistencies','Acquired memory can itself be inconsistent; gap facts needed','Linux only; effect on detectors not measured','Effect of evidence defects on generated findings unmeasured (G1, G3)'),
('C008','Deep autoencoder representations with a stacked ensemble; temporal evaluation; MemMal-D2024 dataset','D2 dataset and temporal-split protocol','Detection label only','No narration or claim validation (G1)'),
('C009','gpt-3.5-turbo reads Volatility pslist, vadinfo and malfind output as JSON; triage of ransomware processes','Nearest neighbour; volGPT-style reproduction','Hosted model; reasons uncited and judged qualitatively','Hallucination not measured; no evidence citation (G2, G3)'),
('C010','Measurement of causal inconsistencies in more than 180 Windows 10 dumps (WinPmem)','Windows dumps carry normal inconsistencies','Effect on detectors and reports not measured','Gap and tamper facts must reach the report (G1, G3)'),
('C011','Random forest on CIC-MalMem-2022 with unseen-subtype hold-out; SHAP','Benchmark saturation; need for temporal splits','One dataset; hold-out by subtype, not time','Saturated benchmarks hide drift (G1)'),
('C014','Cross-view Volatility plugin over seven module sources (ModXRef)','Cross-view checks reveal memory hiding (T1014)','Linux kernel modules only; no false-positive count','Hiding effects on narration untested (G1)'),
('C016','Hierarchical attention-gated network with class prototypes on CIC-MalMem-2022','Benchmark saturation (baselines also reach 1.000)','Inconsistent test-set sizes; attention as explanation','Accuracy without evidence-linked account (G1)'),
('C017','General-purpose language models interpret Volatility output with a human in the loop','Language models can read memory-tool output','Workshop paper; no quantitative evaluation','No claim-level verification or citation (G2, G3)'),
('C024','Provenance-graph learning that detects and traces host threats at node level','Host provenance as evidence for findings','No ATT&CK labels or narrative; audit data, not EVTX','Node flags lack an evidence-cited account (G1)'),
('C025','BERT sentence classifier fused with an ATT&CK ontology for technique retrieval','Technique attribution is error-prone (F2 at most 69%)','Works on report text, not host evidence','Attributed techniques need validation (G1, G3)'),
('C026','Disarmed PE malware with family labels from public reports (EMBER features)','D4 dataset; open-set family findings','Long-tailed labels; no behaviour or timeline','Static labels without narrative (G1)'),
('C028','Measurement of packing effects on static ML detectors and family classifiers','Packing masks (T1027, T1027.002)','Static features only; no fusion','Packed files need corroboration from other evidence (G1)'),
('C029','NTFS timestomp detection from file-system journals; new detection tool','Timestomping mask (T1070.006)','NTFS only; no rates in abstract','Not linked to ML findings or reports (G1)'),
('C030','Scoring framework for tamper resistance of artefacts in event reconstruction','Tamper resistance of each evidence source','Qualitative scores','Effect on generated findings unmeasured (G1, G3)'),
('C034','LLaMA-3.1-8B fine-tuned with retrieval (RAFT) on forensic literature; local inference','Local open model; citation of sources','Answers knowledge questions, not case evidence; 13.4% unmatched citations','Citations point to papers, not evidence items (G2, G3)'),
('C036','Methodology and dataset for LLM timeline analysis scored by BLEU and ROUGE','Evaluation of forensic timelines','Overlap metrics; hosted model','Statement-level support not measured (G2, G3)'),
('C037','ChatGPT-3.5 and local Llama-2-13B drafting report sections from a tool report','Report drafting by local models','Manual expert review only','No automatic validation or error rate (G2, G3)'),
('C039','Language models assign attacker tactics to segments of Unix shell sessions','Tactic labelling of logs','Tactic labels, not an evidence-cited account','No error guarantee (G1)'),
('C043','Domain-specific NLP extracting ATT&CK TTPs from threat reports','Technique extraction as a finding type','Report text, not host evidence','No grounding in evidence or guarantee (G1)'),
('C048','LLM hypotheses checked by a deterministic verifier over surviving telemetry under log wiping','Deterministic checks before acceptance','Preprint; no memory evidence','No per-sentence citations or formal guarantee (G3)'),
('C057','Semantic entropy over sampled meanings to detect confabulation','Sampling-based uncertainty as a baseline idea','Flags uncertainty, not lack of evidence support; costly on CPU','Support by cited evidence unmeasured (G3)'),
('C058','Consistency of sampled responses for black-box hallucination detection','Self-check baseline (R2, SelfCheckGPT-style)','A model can be consistently wrong','No evidence binding or error rate (G3)'),
('C063','ALCE benchmark: generation with citations; citation recall and precision','Citation metrics CitP and CitR; ALCE-style reproduction','Citations prompted, not enforced; open-domain QA','No error-rate bound (G2, G3)'),
('C065','Grammar-constrained decoding with input-dependent grammars','Citation grammar over listed fact identifiers','Guarantees form, not truth','Cited facts must still entail the claim (G2)'),
('C066','Atomic-fact decomposition scored against a knowledge source (FActScore)','Factual precision over atomic claims','Precision only; one knowledge source','Completeness and guarantees missing (G3)'),
('C067','Conformal back-off with entailment sets for correctness guarantees','Narrative-level conformal acceptance rule','Exchangeability; no structured evidence','Not shown on forensic evidence or under drift (G3)'),
('C068','Sentence-level NLI aggregation for inconsistency detection (SummaC)','Entailment scoring of claims against evidence text','Built for summaries; about one error in four','NLI verdicts need calibration (G3)'),
('C069','Small fact-checkers trained on synthetic data (MiniCheck)','Entailment checker V3 and independent labeller','General documents, not typed facts','No calibrated error guarantee (G3)'),
('C077','Evaluation of retrieval-based legal research tools for hallucination','Retrieval alone does not prevent hallucination','Proprietary tools','No claim-level validation remedy (G2, G3)'),
('C087','Conformal pseudo-labelling for online models under concept drift in security data','Drift weakens conformal benefits','Gains inconsistent across datasets','Per-period checks of guarantees needed (G3)'),
('C090','IPFS and Ethereum chain of custody for IoT multimedia evidence','Tamper-evident custody records','Public chain with gas costs','Generated text not recorded as provenance (G3)'),
('C103','Formal benchmark of five prompt-injection attacks and ten defences on ten LLMs','Escaping and delimiting evidence strings; injection test','Generic tasks, not forensic evidence','Evidence-borne injection in forensic narration untested (G3)'),
('C109','Injection hidden in processed medical images against vision-language models','Injection through processed data','Image modality; hosted models','Small open models and log evidence untested (G3)'),
('C124','Six hosted LLMs compared on Volatility 3 output of memory dumps','Language-model reading of memory evidence','Precision often below 20%; hosted models','No validation of statements (G2, G3)'),
('C128','GNN subgraph anomaly detection followed by LLM report generation from audit logs','Detector-then-narrator pipeline','Provenance graphs, not feature facts','Report claims not validated against evidence (G2, G3)'),
]

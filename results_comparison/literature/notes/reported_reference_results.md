# Reported reference results for a malware-forensics comparison table: MeMalDet on MemMal-D2024, MOTIF baselines, other peer-reviewed results on both datasets, LLM memory-forensics studies (volGPT; Lang & Schreck), and CIC-MalMem-2022 (2021–2026)

*Compiled at S6 (12 December 2026).*

*Method note.* This file extends `../Memory forensics LLM narration literature/memory_forensics.md` (rows 2, 8, 9) and `host_static_attack_antiforensics.md` (row 7) and does not repeat them. Facts were taken from pages opened at S6: the arXiv v1 PDF and the Computers & Security journal pre-proof of MOTIF (UMBC MDSOAR repository), the SciTePress PDF of the CIC-MalMem-2022 paper, the La Trobe University repository record of MeMalDet (served through the public figshare API), Crossref records, the HM Munich security-lab publication list, the MDPI *Electronics* article page, and the arXiv PDF of ClarAVy.

*Access limits.* The MeMalDet full text could not be opened by any route. The attempts were: ScienceDirect (robots-disallowed), the Elsevier API (client error), linkinghub (empty page), ACM DL's index page (client error), ResearchGate (client error), the figshare and La Trobe OPAL web pages (client error), the repository PDF (its signed S3 link expires after 10 s and exceeds the web reader's URL-length limit), and the Wayback Machine (site blocked). The ACM DL full text of Lang & Schreck also failed (client error).

The network proxy refused direct shell access to arXiv, figshare, ACM DL, OpenAlex, Semantic Scholar and La Trobe OPAL. GitHub API access to the MemMal-D2024 repository is not enabled at S6. Search time ran out near the end of the search.

*About quotes.* Quotes are as returned by the web reader's text extraction. Table values were read from PDF text, so check them against the typeset tables before publication. Rows marked "verified in the S1 notes" were confirmed by the S1 literature pass and were not reopened here.

## 1. MeMalDet (Maniriho, Mahmood & Chowdhury, 2024) and MemMal-D2024: bibliographic data, dataset, protocol, and every headline metric

### Takeaway
MeMalDet's bibliographic data are confirmed: Computers & Security 142, article 103864, July 2024, CC BY 4.0, doi:10.1016/j.cose.2024.103864. So is its headline claim: "up to 98.82% accuracy and 98.72% F1-score in detecting previously unseen advanced obfuscated malware" under temporal evaluation.

The following are **not confirmed**: the exact temporal split years, which split the "up to" figures refer to, precision, recall, AUC, and every baseline number. No full-text route was reachable.

MemMal-D2024's composition is confirmed only through a peer-reviewed 2026 user of the dataset. It has 58,168 records (29,298 benign, 28,870 malware) and 60 features, plus a binary label and a family label. The malware is provided as yearly sets from 2006 to 2021 in three categories: Trojan Horse, Spyware and Ransomware.

### Cited Findings

#### Consolidated "reported" reference rows (for the comparison table)
Values are copied exactly as reported. "n.c." means not confirmed at the source. Calculations of my own are marked.

| Ref | Study (venue; DOI) | Dataset and task | Protocol as reported | Metric | Reported value | Confirmed at | Protocol differences to flag in the table |
|---|---|---|---|---|---|---|---|
| R1 | MeMalDet: deep autoencoders + stacked ensemble (Computers & Security 142, 103864, 2024; 10.1016/j.cose.2024.103864) | MemMal-D2024; benign vs. malicious; test = "previously unseen advanced obfuscated malware" | Temporal evaluation; exact train/test years **n.c.** | Accuracy | "up to 98.82%" | [La Trobe/figshare record](https://api.figshare.com/v2/articles/26526049) | "Up to" is the best result across the paper's temporal scenarios; the split is n.c. |
| R2 | MeMalDet (as R1) | as R1 | as R1 | F1 | "up to … 98.72%" | [La Trobe/figshare record](https://api.figshare.com/v2/articles/26526049) | as R1 |
| R3 | MeMalDet: precision, recall, AUC; all baselines | as R1 | as R1 | P / R / AUC; baselines | **n.c.** | URLs tried are listed in the Gaps | — |
| R4 | Alazba et al., PSO-optimised hybrid DNN+RNN (Electronics 15(11), 2382, 2026; 10.3390/electronics15112382) | MemMal-D2024; binary; after removing 8,611 duplicates: 49,557 records (26,614 benign, 22,943 malicious), 55 columns | 5-fold stratified CV repeated twice (10 train–test evaluations); preprocessing and PSO tuning inside training folds; **no temporal split** | Test accuracy | 99.98% | [MDPI](https://www.mdpi.com/2079-9292/15/11/2382) | Random CV after deduplication, not temporal. Its P/R/F1/AUC table (Table 5) is an image that was not read. |
| R5 | MOTIF baseline: LightGBM on EMBER v2 feature vectors, default settings (Computers & Security 124, 102921, 2023; 10.1016/j.cose.2022.102921) | MOTIF family classification | "five-fold stratified cross-validation on the remaining 2,964 files (323 families)"; singleton families left out | Accuracy (mean, SD) | 0.724 (SD 0.021) | [arXiv v1](https://arxiv.org/pdf/2111.15031); [C&S pre-proof](https://api.mdsoar.org/server/api/core/bitstreams/bce5dd65-3257-4ce1-9a73-52b710c6fa59/content) | Accuracy only; no macro-F1. Singletons (131 samples) excluded. The Table 7 caption says "few-shot learning approach". |
| R6 | MOTIF baseline: MalConv2 on disarmed raw binaries, default settings | as R5 | as R5 | Accuracy (mean, SD) | 0.487 (SD 0.017) | as R5 | as R5 |
| R7 | MOTIF chance level | as R5 | as R5 | Accuracy | "random guessing (4.79%)" | as R5 | — |
| R8 | MOTIF: AVClass labelling (not ML on features) | All 3,095 samples; AV-label-based family labelling | MOTIF-Default and MOTIF-Alias family-name mappings (Table 5) | P / R / F1 / Acc | Default: 0.763 / 0.674 / 0.716 / 0.468 (text: 46.78% accuracy, 76.35% precision, 67.36% recall). Alias: 0.773 / 0.700 / 0.735 / 0.506 | [C&S pre-proof](https://api.mdsoar.org/server/api/core/bitstreams/bce5dd65-3257-4ce1-9a73-52b710c6fa59/content) | Labeller, not classifier. Text and table accuracy differ slightly (46.78% vs 0.468). |
| R9 | MOTIF: AV majority voting | 3,095 samples | 1,178 correct, 719 incorrect, 1,198 with no clear majority | Accuracy | 62.10% | as R8 | Computed only over the 1,897 samples with a clear majority (1,178/1,897 = 62.10%; my check) |
| R10 | MOTIF: novel-family detection (outlier detection on EMBER vectors) | Held out the 131 singleton-family samples plus 10% of the rest (297 files) | Trained on the remainder | P / R / F1 | One-Class SVM 0.233 / 0.382 / 0.289; LOF 0.265 / 0.206 / 0.232; Isolation Forest 0.0 / 0.0 / 0.0 (Table 8) | [arXiv v1](https://arxiv.org/pdf/2111.15031); [C&S pre-proof](https://api.mdsoar.org/server/api/core/bitstreams/bce5dd65-3257-4ce1-9a73-52b710c6fa59/content) | Open-set task, not closed-set classification |
| R11 | ClarAVy (WWW Companion '25, per the arXiv PDF; DOI n.c.) | MOTIF, all 3,095 samples; AV-label family labelling | Prediction counted correct "if it outputs any alias of the true malware family" | Accuracy | ClarAVy w/ SparseIBCC 64.16%; ClarAVy w/ plurality voting 60.00%; AVClass (defaults) 51.41%; AVClass w/ update module 54.09%; AVClass++ (defaults) 44.09%; EUPHONY 29.23%; TagClass w/ plurality voting 37.38%; TagClass w/ Dawid-Skene ≈56% (quoted from Jiang et al., not reproduced); Sumav DNF (Table 2) | [arXiv 2502.02759](https://arxiv.org/pdf/2502.02759) | Labellers, not feature-based ML. Alias-tolerant scoring differs from MOTIF's Table 5. |
| R12 | CIC-MalMem-2022 original: stacked ensemble NB+RF+DT → LR (ICISSP 2022, pp. 177–188; 10.5220/0010908200003120) | 58,596 records (29,298 benign / 29,298 malicious); **binary only** | Train/test split not stated in the text read | P / R / F1 / Acc | 0.99 / 0.99 / 0.99 / 0.99 (Table 4); abstract: 99.00% accuracy, 99.02% F1 | [SciTePress PDF](https://www.scitepress.org/Papers/2022/109082/109082.pdf) | Random/unspecified split; no temporal or category-level result |
| R13 | volGPT: gpt-3.5-turbo on Volatility pslist/vadinfo/malfind JSON (FSI:DI 49, 301756, 2024; 10.1016/j.fsidi.2024.301756) | 16,436 processes from ransomware VM dumps of 5 families | Per-process triage; temperature 0; majority of 3 runs | Accuracy; confusion counts | 94.13%; TP 636, FN 19, FP 946, TN 14,835 | Verified in the S1 notes: [DFRWS PDF](https://dfrws.org/wp-content/uploads/2024/07/volGPT-Evaluation-on-triaging-ransomware-pro_2024_Forensic-Science-Internat.pdf) | Process-level at about 4% prevalence. My calculation from the counts: precision 40.2%, recall 97.1%, F1 56.9%, FPR 6.0%. |
| R14 | Lang & Schreck: GPT-4o, o1, Gemini 2.0 Flash, Gemini 2.0 Flash-Thinking, Grok 3, Grok 3 thinking (DTRAP 6(4), art. 22, 2025; 10.1145/3748263) | Memory dumps: MSFVenom process injection, PowerShell Empire, real malware (Quasar RAT, MassLogger, DarkCloud, LockBit, LockiBot) | Accuracy, precision, recall, F1, plus ANOVA and correlation tests | Precision | "often < 20%"; per-model values **n.c.** | [Crossref](https://api.crossref.org/works/10.1145/3748263) | Per-dump or per-IoC LLM detection; not comparable with tabular accuracy |

#### MeMalDet: bibliographic data
- Title: "MeMalDet: A memory analysis-based malware detection framework using deep autoencoders and stacked ensemble under temporal evaluations". Authors: Pascal Maniriho, Abdun Naser Mahmood, Mohammad Jabed Morshed Chowdhury. Computers & Security, volume 142, article 103864, issued 2024-07. The licences include CC BY 4.0. The full-text links name PII S0167404824001652. The `is-referenced-by-count` is 57 (stored copy dated 2026-10-22). Crossref has no affiliations and no abstract — [Crossref](https://api.crossref.org/works/10.1016/j.cose.2024.103864)
- The La Trobe repository record (figshare-hosted) lists journal "Computers and Security", volume "142", article number "103864", pagination "20p.", publisher Elsevier, ISSN 0167-4048, licence CC BY 4.0, repository DOI 10.26181/26526049.v1, deposited 2024-08-09. Its single file is "1639983_Maniriho,P_2024.pdf" — [figshare API record](https://api.figshare.com/v2/articles/26526049)
- "Available online 24 April 2024" was seen only in the search-result title of the repository PDF ("Computers & Security 142 (2024) 103864 Available online 24 April 2024"); the PDF itself was not opened — [search-result URL (signed, expired)](https://s3-ap-southeast-2.amazonaws.com/figshare-production-eu-latrobe-storage9079-ap-southeast-2/48298048/1639983_ManirihoP_2024.pdf)

#### MeMalDet: reported claims (abstract, from the repository record)
- "We achieve up to 98.82% accuracy and 98.72% F1-score in detecting previously unseen advanced obfuscated malware," — [figshare API record](https://api.figshare.com/v2/articles/26526049)
- "We introduce an improved dataset with temporal attributes enabling more realistic evaluations of memory-based malware [detection]" (the bracketed word was cut off by the tool) and "The improved dataset enables temporally robust evaluations, which is a novel contribution." — [figshare API record](https://api.figshare.com/v2/articles/26526049)
- Method, as paraphrased from the abstract by the web reader: deep autoencoders for unsupervised feature extraction, then a stacked ensemble of supervised classifiers, with concept-drift (temporal) evaluation — [figshare API record](https://api.figshare.com/v2/articles/26526049)

#### MemMal-D2024: what the dataset page and its users say
- README: "Improved dataset for memory analysis-based malware detection in Windows". The repository holds a folder "Benign and Malware Features-CSV Files", a LICENSE (Apache-2.0) and a README that cites MeMalDet. The visible README gives no counts, years or features — [GitHub](https://github.com/mpasco/MemMal-D2024)
- Alazba et al. (2026) describe the dataset as memory-derived feature files for benign and malware samples. These include combined benign, combined malware, and **yearly malware sets for 2006 to 2021**. The version they used "contains 58,168 instances, including 29,298 benign samples and 28,870 malware samples", with 60 features and two labels (binary benign/malicious and a multiclass malware-family label). Malware is about 32.5% Trojan Horse, 33.67% Spyware and 33.8% Ransomware. They cite github.com/mpasco/MemMal-D2024 (accessed 6 April 2026). No Volatility plugins are named on the page — [MDPI Electronics 15(11), 2382](https://www.mdpi.com/2079-9292/15/11/2382)
- Alazba et al. also call MemMal-D2024 a dataset "with timestamp attributes" introduced with MeMalDet "under temporal evaluation settings" (paraphrased by the tool) — [MDPI](https://www.mdpi.com/2079-9292/15/11/2382)

### Inferences
- MemMal-D2024's benign count (29,298) equals CIC-MalMem-2022's benign count, and its three malware categories are the same as CIC-MalMem-2022's (see §5). This fits the README's "improved dataset" wording and the abstract's "improved dataset with temporal attributes": MemMal-D2024 is probably CIC-MalMem-2022-style Volatility feature records with per-sample years added. **This is not confirmed in MeMalDet's own text.**
- Alazba et al. removed 8,611 duplicate rows, which is 14.8% of 58,168 (my calculation; 2,684 benign and 5,927 malware rows by subtraction). A measured result on the raw CSVs with a random split may therefore include train/test duplicate leakage. The comparison table should state whether deduplication was applied.
- "Up to 98.82%" should be shown as "best reported temporal result (split n.c.)". It should not be paired with a measured value from a specific year split until the year split is confirmed.

### Gaps
- **Not confirmed:** MeMalDet's exact temporal protocol (train years, test years, number of scenarios); the split behind 98.82% and 98.72%; precision, recall, AUC, FPR and FNR; the baseline models and their numbers; the feature count and Volatility plugins used; and whether family labels were evaluated. URLs tried without success:
  - https://www.sciencedirect.com/science/article/pii/S0167404824001652 (robots-disallowed)
  - https://api.elsevier.com/content/article/PII:S0167404824001652?httpAccept=text/plain (client error)
  - https://linkinghub.elsevier.com/retrieve/pii/S0167404824001652 (empty)
  - https://dl.acm.org/doi/10.1016/j.cose.2024.103864 and /doi/abs/… (client error)
  - https://www.researchgate.net/publication/380080862_MeMalDet_A_Memory_analysis-based_Malware_Detection_Framework_using_deep_autoencoders_and_stacked_ensemble_under_temporal_evaluations (client error)
  - https://figshare.com/articles/journal_contribution/MeMalDet_A_memory_analysis-based_malware_detection_framework_using_deep_autoencoders_and_stacked_ensemble_under_temporal_evaluations/26526049 (client error)
  - https://ndownloader.figshare.com/files/48298048 (redirects to a signed S3 link with a 10 s expiry that exceeds the web reader's URL-length limit)
  - https://web.archive.org/web/2025/https://ndownloader.figshare.com/files/48298048 (site blocked)
  - https://www.aminer.org/pub/6629cafa01d2a3fbfc8cffd9/... (homepage only)

  The CC BY PDF is public, so a human or an unrestricted client can download it from the La Trobe record (repository DOI 10.26181/26526049.v1) and copy the tables.
- MemMal-D2024's per-year record counts and family list were not confirmed; the CSV folder listing could not be read.
- Affiliations are not in Crossref. The La Trobe repository deposit suggests La Trobe University, but this is not confirmed on an opened page.

## 2. MOTIF (Joyce, Amlani, Nicholas & Raff, Computers & Security 124, 102921, 2023): size, features, baselines and protocol

### Takeaway
MOTIF has 3,095 disarmed Windows PE samples from 454 families. Labels come from 644 public reports by 14 organisations, dated 1 January 2016 to 1 January 2021. EMBER raw features (feature version 2) are released for every sample.

The only family-classification baselines are LightGBM on EMBER v2 vectors (accuracy 0.724, SD 0.021) and MalConv2 on disarmed binaries (0.487, SD 0.017). Both were trained with default settings, using five-fold stratified cross-validation on 2,964 files from 323 families, with singleton families excluded. Chance is 4.79%. Only accuracy is reported, not macro-F1. The C&S journal pre-proof and arXiv v1 give identical numbers.

### Cited Findings
- "MOTIF contains 3,095 malware samples from 454 families" (abstract; Sect. 2.2). "Of the thousands of reports we surveyed, only 644 met these conditions" (Sect. 2.1). There are 14 source organisations (Table 4), and reports date "between January 1, 2016 and January 1, 2021" (Sect. 2.1). Data were collected "between Feb. and Aug. 2021" and the dataset "will be made public on 12/1/2021" (Datasheet) — [arXiv v1, 29 Nov 2021](https://arxiv.org/pdf/2111.15031)
- Features: "we also release EMBER raw features (feature version 2) for each malware sample" (Sect. 2); the Datasheet says "EMBERv2 feature vectors". Disarming is done by "replacing the values of their OPTIONAL_HEADER.Subsystem and FILE_HEADER.Machine fields with zero" — [arXiv v1](https://arxiv.org/pdf/2111.15031)
- **Table 7 (family classification):** LightGBM accuracy 0.724, SD 0.021; MalConv2 accuracy 0.487, SD 0.017. Models were trained "using default settings": LightGBM on EMBER feature vectors and MalConv2 on disarmed binaries. The authors "performed five-fold stratified cross-validation on the remaining 2,964 files (323 families)". "Singleton families" were "left out of the experiment" because they "cannot be represented in both the training and test sets". Both models are "significantly better than random guessing (4.79%)". No other classifier and no macro-F1 is reported — [arXiv v1](https://arxiv.org/pdf/2111.15031); the same values and protocol are in the [C&S journal pre-proof](https://api.mdsoar.org/server/api/core/bitstreams/bce5dd65-3257-4ce1-9a73-52b710c6fa59/content)
- The Table 7 caption in the journal pre-proof says the models were "trained using a few-shot learning approach", but the text describes standard stratified 5-fold CV — [C&S pre-proof](https://api.mdsoar.org/server/api/core/bitstreams/bce5dd65-3257-4ce1-9a73-52b710c6fa59/content)
- **Table 8 (novel-family detection):** precision / recall / F1 are Isolation Forest 0.0 / 0.0 / 0.0, Local Outlier Factor 0.265 / 0.206 / 0.232, and One-Class SVM 0.233 / 0.382 / 0.289. The held-out set is "the 131 malware samples from singleton families in MOTIF, in addition to 10% of the remaining dataset (297 files)", and models were trained on EMBER vectors of the remainder — [arXiv v1](https://arxiv.org/pdf/2111.15031); [C&S pre-proof](https://api.mdsoar.org/server/api/core/bitstreams/bce5dd65-3257-4ce1-9a73-52b710c6fa59/content)
- **Table 5 (AVClass):** MOTIF-Default precision 0.763, recall 0.674, F1 0.716, accuracy 0.468; MOTIF-Alias 0.773, 0.700, 0.735, 0.506. The text and abstract give AVClass "46.78%" accuracy (precision 76.35%, recall 67.36%) — [C&S pre-proof](https://api.mdsoar.org/server/api/core/bitstreams/bce5dd65-3257-4ce1-9a73-52b710c6fa59/content); abstract also on [MDSOAR record](https://mdsoar.org/items/e23a034f-d83e-45a0-9467-1bbc357fc490/full)
- **AV majority voting:** "only 62.10% accuracy" (1,178 correct, 719 incorrect, 1,198 reports with no clear majority). On a 2,121-sample subset, 863 of 1,267 were correct (68.11%); the subset's definition was not captured — [C&S pre-proof](https://api.mdsoar.org/server/api/core/bitstreams/bce5dd65-3257-4ce1-9a73-52b710c6fa59/content); [arXiv v1](https://arxiv.org/pdf/2111.15031)
- Versions. arXiv v1 is titled "MOTIF: A **Large** Malware Reference Dataset with Ground Truth Family Labels" (arXiv:2111.15031v1, 29 Nov 2021) and states no venue — [arXiv v1](https://arxiv.org/pdf/2111.15031). The journal pre-proof is labelled "COSE 102921", "Computers & Security (2022)", doi:10.1016/j.cose.2022.102921, with no volume yet — [MDSOAR PDF](https://api.mdsoar.org/server/api/core/bitstreams/bce5dd65-3257-4ce1-9a73-52b710c6fa59/content). Volume 124 (January 2023) is verified in the S1 notes from [Crossref](https://api.crossref.org/works/10.1016/j.cose.2022.102921) (see `host_static_attack_antiforensics.md`, row 7).
- The MDSOAR record also states MOTIF is "nearly 3× larger than any prior expert-labeled corpus and 36× larger than the prior Windows malware corpus" — [MDSOAR](https://mdsoar.org/items/e23a034f-d83e-45a0-9467-1bbc357fc490/full)

### Inferences
- A measured MOTIF row is directly comparable with R5/R6 only if it uses accuracy under stratified 5-fold CV on the 2,964 non-singleton files (323 families). Including singletons, using a single hold-out, or scoring macro-F1 is a protocol difference that must be flagged.
- A long-tailed family distribution with "accuracy" (effectively micro-averaged) favours large families. A macro-F1 measured by the study will probably be lower than the 0.724 accuracy without contradicting it. No reported MOTIF macro-F1 exists to compare against.
- Because of the "few-shot" Table 7 caption, the table should describe the protocol by the text ("5-fold stratified CV, default settings"), not by the caption.

### Gaps
- The final typeset version of the C&S article (vol. 124) was not opened. The journal pre-proof and arXiv v1 agree, but later copy-editing changes were not checked.
- The MOTIF GitHub README and the Booz Allen blog ("Advancing Malware Family Classification with MOTIF", https://www.boozallen.com/insights/cyber/tech/advancing-malware-family-classification-with-motif.html) were not opened. Neither is peer-reviewed.
- MOTIF reports no per-family results and no LightGBM hyperparameters beyond "default settings".

## 3. Other peer-reviewed results (2021–2026) on MemMal-D2024 and on MOTIF

### Takeaway
On **MemMal-D2024**, one peer-reviewed result was confirmed: Alazba et al. (Electronics 15(11), 2382, 2026) report 99.98% test accuracy for a PSO-optimised DNN+RNN. They used repeated stratified 5-fold CV after removing 8,611 duplicates, which is random rather than temporal. A *Cluster Computing* 2025 paper cites MeMalDet, but whether it uses MemMal-D2024, and its numbers, were not confirmed.

On **MOTIF**, the confirmed peer-reviewed follow-up is ClarAVy (WWW Companion '25). It reports AV-label family-labelling accuracy on all 3,095 samples: ClarAVy w/ SparseIBCC 64.16% (best), AVClass 51.41%, and EUPHONY 29.23%. No peer-reviewed ML classifier result on MOTIF's EMBER features was found other than the MOTIF paper's own baselines.

### Cited Findings
- **Alazba A., Almutairi K., Albassam S., Alameer A.** (King Saud University), "Memory-Based Detection of Obfuscated Malware Using PSO-Optimized Deep Learning to Enhance Cybersecurity Posture", *Electronics* 15(11), 2382, published 1 June 2026, doi:10.3390/electronics15112382 — [MDPI](https://www.mdpi.com/2079-9292/15/11/2382)
  - Dataset: MemMal-D2024 only. 58,168 instances (29,298 benign, 28,870 malware). After cleaning, "The final cleaned dataset used for classification contained 49,557 records and 55 columns" (26,614 benign, 22,943 malicious). 8,611 duplicates were removed and features were z-scored on training-fold statistics.
  - Protocol: "5-fold stratified cross-validation repeated two times, resulting in 10 train–test evaluations"; PSO tuning on training data only within each fold. No temporal split.
  - Result: "The results show that the PSO-optimized hybrid model achieves 99.98% test accuracy on the MemMal-D2024 dataset" (abstract).
  - Other figures: per-model P/R/F1/AUC are in Table 5, an image the tool could not read. Figure 4c shows train and test AUC of about 1.000 over 30 epochs. A Wilcoxon test finds PSO not significantly better than the non-optimised hybrid or random search. Inference time is 0.1108 s for Random Forest vs 0.0075 s for DNN+RNN (Table 6). MeMalDet [30] is cited, but no MeMalDet numbers are quoted.
- **Odeh A., Abu Taleb A., Alhajahjeh T., Navarro F.**, "Advanced memory forensics for malware classification with deep learning algorithms", *Cluster Computing* 28(6), article 353, issued 16 June 2025 (print issue September 2025). It cites MeMalDet (reference 5104_CR24) but not MOTIF. Crossref has no abstract, so the dataset and results are **n.c.** — [Crossref](https://api.crossref.org/works/10.1007%2FS10586-025-05104-7)
- **MeLeMaD** (Haneef K. A., Singh K. K., Madhu Kumar S. D., NIT Calicut; arXiv 2512.23987, no venue stated, **not peer-reviewed**) cites MeMalDet and spells the dataset "MalMem-D2024". Its Table 1 notes MeMalDet "Use[s] only memory analysis dataset, static features were not considered". It reports no MemMal-D2024 numbers — [arXiv](https://arxiv.org/pdf/2512.23987v1)
- **Joyce R.J., Everett D., Fuchs M., Raff E., Holt J.**, "ClarAVy: A Tool for Scalable and Accurate Malware Family Labeling", 2025 — [arXiv 2502.02759](https://arxiv.org/pdf/2502.02759)
  - Venue: the ACM reference block names WWW Companion '25, Sydney, 28 April–2 May 2025, with "Publication rights licensed to ACM". The same block also names the "16th ACM/SPEC International Conference on Performance Engineering", apparently a template error. The DOI was not confirmed.
  - Table 2, MOTIF accuracy: AVClass (Defaults) 51.41%; AVClass w/ Update Module 54.09%; EUPHONY 29.23%; AVClass++ (Defaults) 44.09%; Sumav DNF; TagClass w/ Plurality Voting 37.38%; TagClass w/ Dawid-Skene ≈56% (footnote: taken from Jiang et al., not reproduced; the authors suspect selection bias); ClarAVy w/ Plurality Voting 60.00%; ClarAVy w/ SparseIBCC 64.16%.
  - Protocol: the full set ("MOTIF contains 3,095 malicious PE files with ground truth family labels"). "A tool is considered to have made a correct prediction if it outputs any alias of the true malware family." AVClass and AVClass2 are treated as one codebase. Only accuracy is reported.
- Checked and found **not** to use MOTIF (in the 100,000 characters read): Bálik, Jureček & Stamp, "RawMal-TF: Raw Malware Dataset Labeled by Type and Family" (arXiv 2506.23909, venue not stated). It uses VirusShare, VX Underground and MalwareBazaar with EMBER features, a 66/33 split, and KNN/MLP/SVM/XGBoost/RF — [arXiv](https://arxiv.org/html/2506.23909v1)

### Inferences
- MeMalDet is the only temporal reference row on MemMal-D2024. Alazba et al.'s 99.98% is a random-CV, deduplicated, different-model result, and should be shown as a separate "random split" reference.
- The roughly 1.2-percentage-point gap between 99.98% (random CV) and MeMalDet's "up to 98.82%" (temporal) should not be read as a measured drift penalty. Model, preprocessing and split all differ.
- AVClass accuracy on MOTIF differs by source: 46.78% (Default) and 50.6% (Alias) in the MOTIF paper, and 51.41% (defaults) in ClarAVy. The differences come from tool version, alias mapping and scoring rules. A comparison table should quote the figure whose protocol matches the measured row.
- All peer-reviewed MOTIF follow-ups found are AV-label labellers, not EMBER-feature classifiers. The MOTIF paper's LightGBM (0.724) and MalConv2 (0.487) therefore remain the only peer-reviewed reference points for feature-based family classification on MOTIF.

### Gaps
- Odeh et al. (Cluster Computing 2025): the dataset (CIC-MalMem-2022 or MemMal-D2024) and the results were not opened because the search time ran out. The Springer page https://link.springer.com/article/10.1007/s10586-025-05104-7 was attempted but refused by the budget.
- A systematic "cited-by" search of MOTIF and MeMalDet users could not be run (OpenAlex and Semantic Scholar unreachable). Crossref reports 57 citations of MeMalDet, and most were not screened.
- Seen only as search-result titles; not opened, venue and use of MOTIF unverified: "Decoding the Secrets of Machine Learning in Malware Classification: A Deep Dive into Datasets, Feature Extraction, and Model Performance" (https://arxiv.org/pdf/2307.14657) and "MALITE: Lightweight Malware Detection and Classification for Constrained Devices" (https://arxiv.org/pdf/2309.03294). The primary TagClass paper (Jiang et al.), cited by ClarAVy as ≈56% on MOTIF, was not opened.
- Alazba et al.'s Table 5 (P/R/F1/AUC per model) is an image and was not read.

## 4. Language-model memory-forensics studies: volGPT (Oh et al., 2024) and Lang & Schreck (2025)

### Takeaway
volGPT (FSI:DI 49, 301756) reports 94.13% accuracy over 16,436 processes (TP 636, FN 19, FP 946, TN 14,835). This implies about 40% precision at about 4% prevalence. These figures are verified in the S1 notes.

Lang & Schreck (Digital Threats: Research and Practice 6(4), article 22, pp. 1–20, December 2025; doi:10.1145/3748263) tested six hosted LLMs on Volatility3 output from attack and malware memory dumps. Reasoning models did better, but "All LLM-based approaches suffer from high false-positive (FP) rates, reflected in low precision (often < 20%)", and the LockBit IoC was missed. Per-model numbers were not confirmed.

### Cited Findings
- **volGPT** (verified in the S1 notes; not reopened). gpt-3.5-turbo, temperature 0, majority of 3 runs, reading Volatility pslist/vadinfo/malfind output as JSON. Accuracy 94.13% over 16,436 processes (TP 636, FN 19, FP 946, TN 14,835). Per family (Table 3): WannaCry 95.74%, TeslaCrypt 88.14%, Cerber 87.32%, Vipasana 95.88%, HiddenTear 99.45%. Data: Arfeen et al. (2020) ransomware VM dumps, 5 families, 418 preprocessed dumps (100 + 13 + 100 + 2 + 203). The PDF has internal inconsistencies in its "triage efficiency" figures (11.06, 8.07, 6.48, 16.17, 21.91; overall 10.39), in its dump counts, and in the Volatility version — [DFRWS PDF](https://dfrws.org/wp-content/uploads/2024/07/volGPT-Evaluation-on-triaging-ransomware-pro_2024_Forensic-Science-Internat.pdf); see `memory_forensics.md` row 9 and `llm_forensics_security_reporting.md` row 2.
- **Lang & Schreck, bibliographic data.** "Leveraging LLMs for Memory Forensics: A Comparative Analysis of Malware Detection"; Jan-Hendrik Lang and Thomas Schreck, Munich University of Applied Sciences HM. *Digital Threats: Research and Practice* 6(4), pp. 1–20, published online 2025-12-13, print 2025-12-31. Reference count 26; no relation or update-to entries — [Crossref](https://api.crossref.org/works/10.1145/3748263). The article number is 22 — [HM seclab publications](https://seclab.cs.hm.edu/publications/)
- **Models.** "…evaluate multiple LLMs, including OpenAI GPT4o, OpenAI o1, Gemini 2.0 Flash…". The sentence continues with Gemini 2.0 Flash-Thinking, Grok 3, and Grok 3 with thinking mode enabled — [Crossref abstract](https://api.crossref.org/works/10.1145/3748263)
- **Data.** "We collect memory dumps encompassing a variety of attack scenarios such as process injection (using MSFVenom)…", continuing with a PowerShell Empire-based attack and real-world malware: Quasar RAT, MassLogger, DarkCloud, LockBit and LockiBot — [Crossref abstract](https://api.crossref.org/works/10.1145/3748263)
- **Metrics and results.** Evaluated with "accuracy, precision, recall, and F1 score metrics" plus ANOVA and correlation tests. Reasoning-oriented models performed better. "All LLM-based approaches suffer from high false-positive (FP) rates, reflected in low precision (often < 20%)." "The LockBit indicator of compromise (IoC) could not be detected with the LLM", because the IoCs lie beyond the Volatility3 modules used. Conclusion: "The study lays the foundation for hybrid forensic systems combining symbolic analysis…" with domain heuristics and LLM-driven intelligence — [Crossref abstract](https://api.crossref.org/works/10.1145/3748263); summary also on [HM seclab](https://seclab.cs.hm.edu/publications/)

### Inferences
- Both peer-reviewed LLM-on-Volatility studies show the same pattern: high recall or accuracy with low precision (volGPT about 40% by calculation; Lang & Schreck often below 20%). A measured LLM row in the comparison should report precision and FP counts, not accuracy alone, to be comparable.
- Neither study is comparable with tabular MemMal-D2024 or CIC-MalMem-2022 accuracy. Their unit of analysis is a process or a dump/IoC, not a feature record, and prevalence differs.

### Gaps
- Lang & Schreck's per-model accuracy, precision, recall and F1, the number of dumps, the Volatility3 plugins, and the prompting protocol are **n.c.** The attempt at https://dl.acm.org/doi/full/10.1145/3748263 failed (client error). The ResearchGate copy (https://www.researchgate.net/publication/393999359_Leveraging_LLMs_for_Memory_Forensics_A_Comparative_Analysis_of_Malware_Detection) was not tried.
- Membership in the "IMF 2025 Special Issue" of DTRAP was seen only as a search-result title (doi:10.1145/3771289) and is unverified.

## 5. CIC-MalMem-2022 (Carrier et al., ICISSP 2022): headline results to place memory-feature detection numbers

### Takeaway
The original paper (which calls the dataset MalMemAnalysis-2022) reports **binary detection only**. A stacked ensemble with Naive Bayes, Decision Tree and Random Forest as base learners and Logistic Regression as meta-learner scores 0.99 on precision, recall, F1 and accuracy (Table 4); the abstract gives 99.00% accuracy and 99.02% F1. The data are 58,596 balanced records from 2,916 malware memory dumps (15 families, 3 categories), with 58 VolMemLyzer features. The train/test split is not stated in the text read. Later papers on this dataset report 99.84–100% (see `memory_forensics.md`).

### Cited Findings
- The abstract reports 99.00% accuracy and 99.02% F1-score and says "the proposed solution can detect obfuscated and hidden malware" — [SciTePress PDF](https://www.scitepress.org/Papers/2022/109082/109082.pdf)
- Dataset: 58,596 records (29,298 benign, 29,298 malicious). Table 2 lists malware memory dumps by family:
  - Trojan Horse (948): Zeus 195, Emotet 196, Refroso 200, scar 200, Reconyc 157.
  - Spyware (982): 180Solutions 200, Coolwebsearch 200, Gator 200, Transponder 241, TIBS 141. The 180Solutions cell was garbled in the extracted text; 200 is inferred from the column total.
  - Ransomware (986): Conti 200, MAZE 195, Pysa 171, Ako 200, Shade 220.
  - Total: 2,916.
  - [SciTePress PDF](https://www.scitepress.org/Papers/2022/109082/109082.pdf)
- Features and setup: 58 features extracted by VolMemLyzer (26 of them new), using Volatility 2.6. Sources are malfind, ldrmodules, handles, process view (pslist, psscan, thrdproc, pspcid, session, deskthrd) and API hooks. The guest is 64-bit Windows 10 in VirtualBox — [SciTePress PDF](https://www.scitepress.org/Papers/2022/109082/109082.pdf)
- **Table 3 (single classifiers; precision / recall / F1 / accuracy):** RF 0.98 / 0.97 / 0.97 / 0.97; NB 0.92 / 0.92 / 0.92 / 0.92; DT 0.97 / 0.97 / 0.97 / 0.97; KNN 0.95 / 0.95 / 0.95 / 0.95; SVM 0.91 / 0.90 / 0.90 / 0.90; LP 0.61 / 0.59 / 0.53 / 0.60 — [SciTePress PDF](https://www.scitepress.org/Papers/2022/109082/109082.pdf)
- **Table 4 (stacked ensembles; base learners / meta-learner):**
  - NB, LP, DT / SVM: 0.96 / 0.95 / 0.95 / 0.95.
  - SVM, LP, DT / KNN: 0.97 / 0.96 / 0.96 / 0.96.
  - NB, LP, RF / LR: 0.98 / 0.97 / 0.97 / 0.97.
  - **NB, RF, DT / LR: 0.99 / 0.99 / 0.99 / 0.99** (selected).
  - Table 5 gives classification times from 0.4 s for 50 samples to 2.4 s for 300; the text says about 0.008 ms per sample.
  - [SciTePress PDF](https://www.scitepress.org/Papers/2022/109082/109082.pdf)
- Bibliographic data: ICISSP 2022, pp. 177–188, doi:10.5220/0010908200003120 (verified in the S1 notes via [Crossref](https://api.crossref.org/works/10.5220/0010908200003120)). A UNB repository copy also exists — [UNB Scholar](https://unbscholar.lib.unb.ca/items/75dd57af-43b3-41ea-83aa-63f61f1d410a)
- Later re-uses report near-ceiling binary results under random or subtype splits (verified in the S1 notes):
  - Madamidola et al. (ISWA 25, 2025): Random Forest reaches 1.0000 on all four metrics on a stratified 80/20 split, and 99.84% when trained on the Transponder subtype only and tested on unseen subtypes. The same arXiv text gives "55 features extracted with VolMemLyzer" for the public CSV — [arXiv 2407.07918v2](https://arxiv.org/pdf/2407.07918v2)
  - HAGEN (Electronics 2026): 99.95–99.99% — see `memory_forensics.md`.

### Inferences
- Memory-feature binary detection under random splits is at ceiling (0.99 originally; 99.84–100% later). A measured binary accuracy near 99% on CIC-MalMem-2022 or MemMal-D2024 with a random split is therefore uninformative. MeMalDet's temporal "up to 98.82%" is the only reference row that tests generalisation over time.
- The feature count differs between sources: 58 extracted per the original paper, 55 in the public CSV per Madamidola et al., and 60 in MemMal-D2024 per Alazba et al. The comparison table should state which feature set was used.

### Gaps
- The original paper's train/test split and any category or family classification results were not found in the text read; only binary results appear.
- How 2,916 malware dumps yield 29,298 malicious records (e.g., repeated captures per sample) was not stated in the text read.
- The UNB repository copy and the CIC dataset page were not opened.

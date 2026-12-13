# Claim-validation methods for LLM output (2021–2026): a reproducible comparison catalogue for evidence-cited malware-forensics narration

**How this was verified (read first).**
- Access limits:
  - The shell could reach only `raw.githubusercontent.com`. Crossref, OpenAlex, arXiv, PMLR, Nature, Semantic Scholar and the ACL Anthology web host were refused by the proxy.
- **Where each kind of fact was checked:**
  - **ACL/EMNLP/NAACL/TACL bibliographic data** (authors, pages, DOIs, and abstracts quoted for numbers): the ACL Anthology's official metadata XML on GitHub, e.g. `https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2023.emnlp.xml`.
  - **PMLR (ICML) data:** PMLR's own GitHub-hosted metadata and PDFs (`mlresearch/v235`, `mlresearch/v267`). The PDFs were converted locally with `pdftotext` and quoted from there.
  - **Code, prompt and threshold facts:** the method repositories' raw files (README, `.py`, `.txt`).
  - **Paper-internal numbers:** full texts read with a web reader (arXiv, ACL, NeurIPS PDFs and PMC). the web reader served stored copies dated 2026-10-24 to 2026-12-11.
- Anything not confirmed at a source is marked **not confirmed**, with the URL tried.
- The earlier stage's notes (`grounding_hallucination_validation.md`, `conformal_uncertainty_provenance.md`) were read first. This file adds algorithmic detail, numbers, prompts and code. It repeats their metadata only where it was re-verified.

---

## Q1. Full bibliographic data and venue type for each method

### Takeaway
- **Starting points.** All 8 were re-verified, and the existing DOIs and pages are correct.
- **New methods.** 26 further methods or evaluators were bibliographically confirmed, well beyond the required 6. The 11 with full algorithmic detail are:
  - entailment checkers: AlignScore, SummaC, TRUE and QAFactEval (TRUE and QAFactEval as background checkers);
  - verify-then-edit or search-based judges: RARR, Chain-of-Verification and SAFE;
  - token-level and attention methods: CCP and Lookback Lens;
  - finite-sample guarantees: FactTest and Conformal Alignment.
- **Venues.** Journal-grade venues are Nature, TACL and TMLR. Most methods are flagship-conference papers: ACL/EMNLP/NAACL, ICML (PMLR), NeurIPS and ICLR.

### Cited Findings

**Table A — Starting points (re-verified)**

| # | Method | Authors (first author et al. when ≥6) | Exact title | Venue, volume, pages / article | Year | DOI / identifier | Venue type | Confirmed at |
|---|---|---|---|---|---|---|---|---|
| S1 | SelfCheckGPT | Manakul, P.; Liusie, A.; Gales, M. | SelfCheckGPT: Zero-Resource Black-Box Hallucination Detection for Generative Large Language Models | Proc. EMNLP 2023, pp. 9004–9017 | 2023 | 10.18653/v1/2023.emnlp-main.557 (ACL ID 2023.emnlp-main.557) | flagship conference | [ACL XML 2023.emnlp](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2023.emnlp.xml) |
| S2 | Semantic entropy | Farquhar, S.; Kossen, J.; Kuhn, L.; et al. (4 authors per earlier Crossref record) | Detecting hallucinations in large language models using semantic entropy | Nature 630(8017), 625–630. Received 17 Jul 2023, accepted 12 Apr 2024, published 19 Jun 2024 | 2024 | 10.1038/s41586-024-07421-0; code DOI (Zenodo) 10.5281/zenodo.10964366 | journal | [PMC11186750](https://pmc.ncbi.nlm.nih.gov/articles/PMC11186750) |
| S3 | FActScore | Min, S.; Krishna, K.; Lyu, X.; et al. (9 authors: + Lewis, Yih, Koh, Iyyer, Zettlemoyer, Hajishirzi) | FActScore: Fine-grained Atomic Evaluation of Factual Precision in Long Form Text Generation | Proc. EMNLP 2023, pp. 12076–12100 | 2023 | 10.18653/v1/2023.emnlp-main.741 | flagship conference | [ACL XML 2023.emnlp](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2023.emnlp.xml) |
| S4 | MiniCheck | Tang, L.; Laban, P.; Durrett, G. | MiniCheck: Efficient Fact-Checking of LLMs on Grounding Documents | Proc. EMNLP 2024, pp. 8818–8847 | 2024 | 10.18653/v1/2024.emnlp-main.499 | flagship conference | [ACL XML 2024.emnlp](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2024.emnlp.xml) |
| S5 | Conformal factuality | Mohri, C.; Hashimoto, T. | Language Models with Conformal Factuality Guarantees | Proc. 41st ICML, PMLR 235:36029–36047 (published 2024-07-08) | 2024 | no DOI; PMLR ID mohri24a | flagship conference | [PMLR metadata (GitHub)](https://raw.githubusercontent.com/mlresearch/v235/gh-pages/_posts/2024-07-08-mohri24a.md) |
| S6 | Enhanced/conditional conformal | Cherian, J. J.; Gibbs, I.; Candès, E. J. | Large language model validity via enhanced conformal prediction methods | NeurIPS 37 (2024), 114812–114842 | 2024 | 10.52202/079017-3645 | flagship conference | [NeurIPS proceedings](https://proceedings.neurips.cc/paper_files/paper/2024/hash/d02ff1aeaa5c268dc34790dd1ad21526-Abstract-Conference.html) |
| S7 | Conformal Language Modeling (CLM) | Quach, V.; Fisch, A.; Schuster, T.; et al. (7 authors: + Yala, Sohn, Jaakkola, Barzilay) | Conformal Language Modeling | ICLR 2024, pp. 11654–11681 (pages from the earlier stage's fetch of the ICLR page; not re-fetched) | 2024 | no DOI; arXiv 2306.10193 | flagship conference | [repo citation](https://raw.githubusercontent.com/Varal7/conformal-language-modeling/main/README.md); [ICLR page](https://proceedings.iclr.cc/paper_files/paper/2024/hash/31421b112e5f7faf4fc577b74e45dab2-Abstract-Conference.html); [arXiv PDF](https://arxiv.org/pdf/2306.10193) |
| S8 | ALCE | Gao, T.; Yen, H.; Yu, J.; Chen, D. | Enabling Large Language Models to Generate Text with Citations | Proc. EMNLP 2023, pp. 6465–6488 | 2023 | 10.18653/v1/2023.emnlp-main.398 | flagship conference | [ACL XML 2023.emnlp](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2023.emnlp.xml) |

**Table B — Further methods (new in this stage)**

| # | Method (family) | Authors | Exact title | Venue, volume, pages | Year | DOI / identifier | Venue type | Confirmed at |
|---|---|---|---|---|---|---|---|---|
| N1 | AlignScore (entailment/alignment checker) | Zha, Y.; Yang, Y.; Li, R.; Hu, Z. | AlignScore: Evaluating Factual Consistency with A Unified Alignment Function | Proc. ACL 2023 (Vol. 1: Long Papers), pp. 11328–11348 | 2023 | 10.18653/v1/2023.acl-long.634 | flagship conference | [ACL XML 2023.acl](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2023.acl.xml) |
| N2 | SummaC (sentence-level NLI aggregation) | Laban, P.; Schnabel, T.; Bennett, P. N.; Hearst, M. A. | SummaC: Re-Visiting NLI-based Models for Inconsistency Detection in Summarization | TACL 10, 163–177 | 2022 | 10.1162/tacl_a_00453 (ACL ID 2022.tacl-1.10) | journal | [ACL XML 2022.tacl](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2022.tacl.xml) |
| N3 | TRUE (NLI checker / meta-evaluation; its T5-11B NLI model is used by ALCE, RARR and CLM) | Honovich, O.; Aharoni, R.; Herzig, J.; et al. (10 authors) | TRUE: Re-evaluating Factual Consistency Evaluation | Proc. NAACL 2022, pp. 3905–3920 | 2022 | 10.18653/v1/2022.naacl-main.287 | flagship conference | [ACL XML 2022.naacl](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2022.naacl.xml) |
| N4 | QAFactEval (QA-based consistency) | Fabbri, A.; Wu, C.-S.; Liu, W.; Xiong, C. | QAFactEval: Improved QA-Based Factual Consistency Evaluation for Summarization | Proc. NAACL 2022, pp. 2587–2601 | 2022 | 10.18653/v1/2022.naacl-main.187 | flagship conference | [ACL XML 2022.naacl](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2022.naacl.xml) |
| N5 | RARR (retrieve-and-revise) | Gao, L.; Dai, Z.; Pasupat, P.; et al. (11 authors) | RARR: Researching and Revising What Language Models Say, Using Language Models | Proc. ACL 2023 (Vol. 1), pp. 16477–16508 | 2023 | 10.18653/v1/2023.acl-long.910 | flagship conference | [ACL XML 2023.acl](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2023.acl.xml) |
| N6 | Chain-of-Verification, CoVe (verify-then-revise) | Dhuliawala, S.; Komeili, M.; Xu, J.; et al. (7 authors) | Chain-of-Verification Reduces Hallucination in Large Language Models | Findings of ACL 2024, pp. 3563–3578 | 2024 | 10.18653/v1/2024.findings-acl.212 | flagship-conference Findings | [ACL XML 2024.findings](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2024.findings.xml) |
| N7 | Verify-and-Edit (CoT verify-then-edit) | Zhao, R.; Li, X.; Joty, S.; Qin, C.; Bing, L. | Verify-and-Edit: A Knowledge-Enhanced Chain-of-Thought Framework | Proc. ACL 2023 (Vol. 1), pp. 5823–5840 | 2023 | 10.18653/v1/2023.acl-long.320 | flagship conference | [ACL XML 2023.acl](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2023.acl.xml) |
| N8 | SAFE + LongFact + F1@K (search-augmented atomic-fact judge) | Wei, J.; Yang, C.; Song, X.; et al. (12 authors per repo citation) | Long-form factuality in large language models | NeurIPS 2024 (poster 96675). **Pages and DOI not confirmed.** | 2024 | arXiv 2403.18802 | flagship conference | [repo citation](https://raw.githubusercontent.com/google-deepmind/long-form-factuality/main/README.md); [NeurIPS poster page (seen in search, not fetched)](https://neurips.cc/virtual/2024/poster/96675) |
| N9 | VeriScore (verifiable-claim extraction + search verification) | Song, Y.; Kim, Y.; Iyyer, M. | VeriScore: Evaluating the factuality of verifiable claims in long-form text generation | Findings of EMNLP 2024, pp. 9447–9474 | 2024 | 10.18653/v1/2024.findings-emnlp.552 | flagship-conference Findings | [ACL XML 2024.findings](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2024.findings.xml) |
| N10 | Claim-Conditioned Probability, CCP (white-box claim-level UQ) | Fadeeva, E.; Rubashevskii, A.; Shelmanov, A.; et al. (12 authors) | Fact-Checking the Output of Large Language Models via Token-Level Uncertainty Quantification | Findings of ACL 2024, pp. 9367–9385 | 2024 | 10.18653/v1/2024.findings-acl.558 | flagship-conference Findings | [ACL XML 2024.findings](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2024.findings.xml) |
| N11 | LM-Polygraph UQ benchmark (journal anchor for CCP and other claim-level UQ) | Vashurin, R.; Fadeeva, E.; Vazhentsev, A.; et al. (15 authors) | Benchmarking Uncertainty Quantification Methods for Large Language Models with LM-Polygraph | TACL 13, 220–248 | 2025 | 10.1162/tacl_a_00737 | journal | [ACL XML 2025.tacl](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2025.tacl.xml) |
| N12 | LUQ (long-text sampling UQ) | Zhang, C.; Liu, F.; Basaldella, M.; Collier, N. | LUQ: Long-text Uncertainty Quantification for LLMs | Proc. EMNLP 2024, pp. 5244–5262 | 2024 | 10.18653/v1/2024.emnlp-main.299 | flagship conference | [ACL XML 2024.emnlp](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2024.emnlp.xml) |
| N13 | Lookback Lens (attention-based contextual-hallucination detector) | Chuang, Y.-S.; Qiu, L.; Hsieh, C.-Y.; et al. (6 authors) | Lookback Lens: Detecting and Mitigating Contextual Hallucinations in Large Language Models Using Only Attention Maps | Proc. EMNLP 2024, pp. 1419–1436 | 2024 | 10.18653/v1/2024.emnlp-main.84 | flagship conference | [ACL XML 2024.emnlp](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2024.emnlp.xml) |
| N14 | FactTest (Neyman–Pearson / PAC test with abstention) | Nie, F.; Hou, X.; Lin, S.; Zou, J.; Yao, H.; Zhang, L. | FactTest: Factuality Testing in Large Language Models with Finite-Sample and Distribution-Free Guarantees | Proc. 42nd ICML, PMLR 267 (2025). **Page range not confirmed.** | 2025 | no DOI; PMLR ID nie25a; arXiv 2411.02603 | flagship conference | [PMLR PDF (GitHub)](https://raw.githubusercontent.com/mlresearch/v267/main/assets/nie25a/nie25a.pdf); [repo](https://raw.githubusercontent.com/fannie1208/FactTest/main/README.md) |
| N15 | Conformal Alignment (conformal selection with FDR control) | Gui, Y.; Jin, Y.; Ren, Z. | Conformal Alignment: Knowing When to Trust Foundation Models with Guarantees | NeurIPS 2024, listed in proceedings. **Pages and DOI not confirmed.** | 2024 | arXiv 2405.10301 | flagship conference | [arXiv HTML v3 (fetched)](https://arxiv.org/html/2405.10301v3); [NeurIPS proceedings listing (seen in search)](https://proceedings.neurips.cc/paper_files/paper/2024/hash/870ccde24673d3970a680bb48496ed63-Abstract.html) |
| N16 | C-RAG (conformal generation-risk certification for RAG) | Kang, M.; Gürel, N. M.; Yu, N.; Song, D.; Li, B. (PMLR author list; its bibtex_author field omits Li) | C-RAG: Certified Generation Risks for Retrieval-Augmented Language Models | Proc. 41st ICML, PMLR 235:22963–23000 | 2024 | no DOI; PMLR ID kang24a | flagship conference | [PMLR metadata (GitHub)](https://raw.githubusercontent.com/mlresearch/v235/gh-pages/_posts/2024-07-08-kang24a.md) |
| N17 | Generating with Confidence (black-box UQ; features reused by Conformal Alignment) | Lin, Z.; Trivedi, S.; Sun, J. | Generating with Confidence: Uncertainty Quantification for Black-box Large Language Models | Transactions on Machine Learning Research (ISSN 2835-8856); OpenReview DWkJCSxKU5 | 2024 | no DOI shown | journal (TMLR) | [repo citation](https://raw.githubusercontent.com/zlin7/UQ-NLG/main/README.md) |
| N18 | Graph-based uncertainty for long-form outputs (claim-level) | Jiang, M.; Ruan, Y.; Sattigeri, P.; Roukos, S.; Hashimoto, T. | Graph-based Uncertainty Metrics for Long-form Language Model Outputs | NeurIPS 2024 per repo. **Pages and DOI not confirmed.** | 2024 | arXiv 2410.20783 | flagship conference | [repo README](https://raw.githubusercontent.com/MingjianJiang-1/Graph-based-Uncertainty/main/README.md) |
| N19 | Kernel Language Entropy, KLE (semantic-similarity UQ) | **Authors not confirmed on a fetched page** | Kernel Language Entropy: Fine-grained Uncertainty Quantification for LLMs from Semantic Similarities | NeurIPS 2024 ("NeurIPS'24" per repo) | 2024 | arXiv 2405.20003 | flagship conference | [repo README](https://raw.githubusercontent.com/AlexanderVNikitin/kernel-language-entropy/main/README.md) |
| N20 | Selective Generation (entailment-based selective generation with guarantees) | **Authors not confirmed on a fetched page** | Selective Generation for Controllable Language Models | NeurIPS 2024 per repo | 2024 | arXiv 2307.09254 | flagship conference | [repo README](https://raw.githubusercontent.com/ml-postech/selective-generation/main/README.md) |
| N21 | Trust or Escalate / Cascaded Selective Evaluation (guaranteed LLM judges with abstention) | **Authors not confirmed on a fetched page** | The repo gives "Trust or Escalate: LLM Judges with Provable Guarantees for Human Judgement". **Proceedings title not confirmed.** | ICLR 2025 (proceedings file URL seen in the earlier stage) | 2025 | — | flagship conference | [repo README](https://raw.githubusercontent.com/jaehunjung1/cascaded-selective-evaluation/main/README.md); [ICLR file URL (earlier stage, not fetched)](https://proceedings.iclr.cc/paper_files/paper/2025/file/08dabd5345b37fffcbe335bd578b15a0-Paper-Conference.pdf) |
| N22 | Claimify (claim extraction with ambiguity handling) | Metropolitansky, D.; Larson, J. | Towards Effective Extraction and Evaluation of Factual Claims | Proc. ACL 2025 (Vol. 1), pp. 6996–7045 | 2025 | 10.18653/v1/2025.acl-long.348 | flagship conference | [ACL XML 2025.acl](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2025.acl.xml) |
| N23 | Abstention survey (journal anchor for "withhold") | Wen, B.; Yao, J.; Feng, S.; et al. (7 authors) | Know Your Limits: A Survey of Abstention in Large Language Models | TACL 13, 529–556 | 2025 | 10.1162/tacl_a_00754 | journal | [ACL XML 2025.tacl](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2025.tacl.xml) |
| N24 | API Is Enough (conformal prediction without logits) | Su, J.; Luo, J.; Wang, H.; Cheng, L. | API Is Enough: Conformal Prediction for Large Language Models Without Logit-Access | Findings of EMNLP 2024, pp. 979–995 | 2024 | 10.18653/v1/2024.findings-emnlp.54 | flagship-conference Findings | [ACL XML 2024.findings](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2024.findings.xml) |
| N25 | Conformal Language Model Reasoning with Coherent Factuality | **Authors not confirmed** | (title as seen in the earlier stage) | ICLR 2025 | 2025 | — | flagship conference | [ICLR file URL (earlier stage, not fetched)](https://proceedings.iclr.cc/paper_files/paper/2025/file/679fcceef65c3d855aa885bd024542c1-Paper-Conference.pdf) |
| N26 | LM-Polygraph toolkit (open implementations: CCP, Mohri frequency scoring, P(True), etc.) | Fadeeva, E.; Vashurin, R.; Tsvigun, A.; et al. (12 authors) | LM-Polygraph: Uncertainty Estimation for Language Models | Proc. EMNLP 2023: System Demonstrations, pp. 446–461 | 2023 | 10.18653/v1/2023.emnlp-demo.41 | flagship conference (demo) | [ACL XML 2023.emnlp](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2023.emnlp.xml) |

**Further 2025 long-form factuality evaluators.** Bibliographically confirmed in the ACL XML; their algorithms were not extracted.
- VeriFact: Liu, X. et al., EMNLP 2025, pp. 17908–17925, doi 10.18653/v1/2025.emnlp-main.905.
- VeriFastScore: Rajendhran, R. et al., Findings EMNLP 2025, pp. 9234–9259, doi 10.18653/v1/2025.findings-emnlp.491.
- FactReasoner: Marinescu, R. et al., Findings EMNLP 2025, pp. 14547–14577, doi 10.18653/v1/2025.findings-emnlp.785.
- FaStFact: Wan, Y. et al., Findings EMNLP 2025, pp. 23814–23854, doi 10.18653/v1/2025.findings-emnlp.1295.
- FACTCHECKMATE: Alnuhait, D. et al., Findings EMNLP 2025, pp. 12413–12428, doi 10.18653/v1/2025.findings-emnlp.663.
- "How Does Response Length Affect Long-Form Factuality": Zhao, J. X. et al., Findings ACL 2025, pp. 3102–3125, doi 10.18653/v1/2025.findings-acl.161.

Sources: [ACL XML 2025.emnlp](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2025.emnlp.xml); [ACL XML 2025.findings](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2025.findings.xml)

### Inferences
- The two journal-grade anchors for claim-level checking are SummaC (TACL 2022) and LM-Polygraph (TACL 2025, covering CCP and other UQ). For abstention, it is the TACL 2025 survey. TMLR 2024 (Lin et al.) is a journal-grade anchor for black-box sampling UQ.
- Every guarantee-bearing method is a flagship-conference paper: Mohri, Cherian, CLM, FactTest, Conformal Alignment, C-RAG, Trust-or-Escalate and Selective Generation. None has a journal version among the sources checked.
- The earlier gap "Know Your Limits: authors not verified" is now closed: Wen et al., TACL 13:529–556 (2025).

### Gaps
- **SAFE (NeurIPS 2024):** page range and DOI not confirmed. The NeurIPS proceedings page was not reached because the search time ran out. Tried: [neurips.cc poster](https://neurips.cc/virtual/2024/poster/96675). A proceedings.com listing "079017-2567" also appeared in search ([URL](https://www.proceedings.com/079017-2567.html)), but it was not opened and cannot be tied to SAFE.
- **Not confirmed on a fetched page:**
  - Authors of Selective Generation, Trust or Escalate, KLE and Coherent Factuality.
  - Pages and DOIs of Conformal Alignment, Selective Generation, KLE, Graph-based UQ and FactTest.
  - Tried: [NeurIPS Selective Generation PDF](https://proceedings.neurips.cc/paper/2024/file/5a6815122f533193a022cbc41786c1cc-Paper-Conference.pdf) and [PMLR FactTest page](https://proceedings.mlr.press/v267/nie25a.html), both refused by the exhausted budget.

---

## Q2. Exact algorithms: claim splitting, scoring, thresholds and guarantees

### Takeaway
The methods fall into four families.
- **Sampling self-consistency** (no evidence needed): SelfCheckGPT, semantic entropy, LUQ, KLE, Lin et al. This family measures confidence, not support by the cited evidence.
- **Entailment against grounding text:** MiniCheck, AlignScore, SummaC, the TRUE/ALCE citation metrics, and FActScore/SAFE/VeriScore judges. This family maps directly onto "does cited fact F entail claim C?".
- **Verify-then-edit:** RARR, CoVe, Verify-and-Edit.
- **Guarantee layers on top of any score:**
  - Mohri & Hashimoto: marginal P(all kept claims correct) ≥ 1−α.
  - Cherian et al.: conditional / level-adaptive version of that.
  - CLM: PAC set-coverage and component guarantees.
  - FactTest: P(accept | incorrect) ≤ α with probability 1−δ.
  - Conformal Alignment: FDR among selected outputs ≤ α.
  - C-RAG: an upper bound on RAG risk.

### Cited Findings

**S1. SelfCheckGPT**
- **Unit:** sentences, split with spaCy. — [README](https://raw.githubusercontent.com/potsawee/selfcheckgpt/main/README.md)
- **Sampling:** N = 20 stochastic samples at temperature 1.0. The main response is decoded at temperature 0.0 with standard beam search. — [paper PDF](https://aclanthology.org/2023.emnlp-main.557.pdf)
- **NLI variant (recommended in the repo):**
  - Model: DeBERTa-v3-large fine-tuned on MNLI.
  - P(contradict) = exp(z_c)/(exp(z_e)+exp(z_c)), ignoring neutral.
  - Sentence score S_NLI(i) = (1/N) Σ_n P(contradict | r_i, S_n); higher means more likely hallucinated.
  - Sources: [paper PDF](https://aclanthology.org/2023.emnlp-main.557.pdf); [README](https://raw.githubusercontent.com/potsawee/selfcheckgpt/main/README.md)
- **Other variants:** — [paper PDF](https://aclanthology.org/2023.emnlp-main.557.pdf)
  - BERTScore (RoBERTa-Large): S = 1 − (1/N) Σ_n max_k B(r_i, s_k^n).
  - MQAG QA: N_mismatch/(N_match+N_mismatch); the Bayes variant uses β1 = β2 = 0.8. The README example draws 5 questions per sentence.
  - Unigram LM over samples plus response: average or maximum −log p.
  - LLM-Prompt: Yes → 0.0, No → 1.0, N/A → 0.5, averaged over the N samples.
- **Decision rule:** no threshold or guarantee. Evaluation is threshold-free (AUC-PR); passage scores are averages of sentence scores. — [paper PDF](https://aclanthology.org/2023.emnlp-main.557.pdf)

**S2. Semantic entropy (SE)**
- **Sampling:** M = 10 generations at temperature 1, with nucleus P = 0.9 and top-K = 50. A separate generation at temperature 0.1 is the "best generation" whose correctness is scored. — [PMC](https://pmc.ncbi.nlm.nih.gov/articles/PMC11186750)
- **Clustering:** by bidirectional entailment conditioned on the question.
  - Paper: names a DeBERTa-large MNLI model and a GPT-3.5 entailment prompt. — [PMC](https://pmc.ncbi.nlm.nih.gov/articles/PMC11186750)
  - Code checkpoint: `microsoft/deberta-v2-xlarge-mnli`. — [code](https://raw.githubusercontent.com/jlko/semantic_uncertainty/master/semantic_uncertainty/uncertainty/uncertainty_measures/semantic_entropy.py)
  - Code rule, non-strict: equivalent iff neither direction is "contradiction" and not both are "neutral". Strict mode requires entailment in both directions. Clusters are built greedily. — [code](https://raw.githubusercontent.com/jlko/semantic_uncertainty/master/semantic_uncertainty/uncertainty/uncertainty_measures/semantic_entropy.py)
- **Formulas:** — [PMC](https://pmc.ncbi.nlm.nih.gov/articles/PMC11186750)
  - SE(x) ≈ −Σ_i P(C_i|x) log P(C_i|x), where cluster probabilities sum length-normalised sequence probabilities, normalised over clusters.
  - "Discrete SE" uses the cluster frequency among the M samples and needs no token probabilities.
- **Paragraph-length version (FactualBio):**
  - GPT-4 decomposes a biography into claims. Six questions are generated per claim (a prompt run twice, three questions each). Three new answers are generated per question, and the original claim's answer is included. Discrete SE is averaged across a claim's questions. — [PMC](https://pmc.ncbi.nlm.nih.gov/articles/PMC11186750)
  - The code's `QADebertaEntailment` uses `microsoft/deberta-v2-xlarge-mnli`. — [code](https://raw.githubusercontent.com/jlko/long_hallucinations/master/models.py)
- **Decision rule:** no fixed threshold. SE ranks answers for rejection (AUROC; rejection accuracy, and its area AURAC). No guarantee. — [PMC](https://pmc.ncbi.nlm.nih.gov/articles/PMC11186750)

**S3. FActScore**
- **Decomposition:** sentence split, then a few-shot InstructGPT (text-davinci-003) prompt per sentence. The bio setting uses n = 7 fixed demonstrations plus k = 1 BM25-retrieved demonstration (other settings: n = 8, k = 0). — [atomic_facts.py](https://raw.githubusercontent.com/shmsw25/FActScore/main/factscore/atomic_facts.py)
- **Verification, `retrieval+ChatGPT`:** — [factscorer.py](https://raw.githubusercontent.com/shmsw25/FActScore/main/factscore/factscorer.py)
  - Retrieve k = 5 passages for (topic, atomic fact) from the knowledge source; the default is Wikipedia 2023/04/01, and it is replaceable through `register_knowledge_source`. — [README](https://raw.githubusercontent.com/shmsw25/FActScore/main/README.md)
  - Prompt "True or False?" (verbatim in Q4).
  - Parsing: if only "true" or only "false" appears, use it. If both appear, compare positions. Otherwise mark the fact supported iff none of "not", "cannot", "unknown", "information" appears.
- **`retrieval+llama+npm` variant:** compares Inst-LLaMA-7B logits for the "True" and "False" tokens, then also requires a nonparametric masked-LM probability npprob > 0.3. — [factscorer.py](https://raw.githubusercontent.com/shmsw25/FActScore/main/factscore/factscorer.py)
- **Score:** the mean of supported facts, with length penalty γ = 10: penalty = 1 if #facts > γ, else exp(1 − γ/#facts). — [factscorer.py](https://raw.githubusercontent.com/shmsw25/FActScore/main/factscore/factscorer.py); [README](https://raw.githubusercontent.com/shmsw25/FActScore/main/README.md)
- **Guarantee:** none. The estimator's error rate is "less than 2%" (abstract). — [ACL XML 2023.emnlp](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2023.emnlp.xml)

**S4. MiniCheck**
- **Input unit:** a sentence-level claim against a document. The repo says multi-sentence claims "should first be broken up into sentences". — [README](https://raw.githubusercontent.com/Liyan06/MiniCheck/main/README.md)
- **Models:** — [arXiv PDF](https://arxiv.org/pdf/2404.10774.pdf)
  - MiniCheck-RBTA: RoBERTa-large, 355M, initialised from AlignScore.
  - MiniCheck-DBTA: DeBERTa-v3-large.
  - MiniCheck-FT5: Flan-T5-large, 770M.
- **Training data:** — [arXiv PDF](https://arxiv.org/pdf/2404.10774.pdf)
  - Synthetic GPT-4 data: C2D, 7,076 examples; D2C, 7,319 examples.
  - DBTA and FT5 also use 21K ANLI examples.
- **Document chunking:** about 400 tokens for RoBERTa/DeBERTa and 500 whitespace tokens for FT5, at sentence boundaries. — [arXiv PDF](https://arxiv.org/pdf/2404.10774.pdf)
- **Score:** maximum over chunks of P(supported). Code: `max_support_prob = label_probs[:, 1].max()`. — [inference.py](https://raw.githubusercontent.com/Liyan06/MiniCheck/main/minicheck/inference.py)
- **Decision:** label = 1 if score > 0.5, a fixed threshold used for the paper's main results with no per-dataset tuning. — [inference.py](https://raw.githubusercontent.com/Liyan06/MiniCheck/main/minicheck/inference.py); [arXiv PDF](https://arxiv.org/pdf/2404.10774.pdf)
- **Bespoke-MiniCheck-7B:** chunk size = max_model_len (32,768) − 300. — [inference.py](https://raw.githubusercontent.com/Liyan06/MiniCheck/main/minicheck/inference.py)
- **Metric:** BAcc = ½[TP/(TP+FN) + TN/(TN+FP)]. No guarantee. — [arXiv PDF](https://arxiv.org/pdf/2404.10774.pdf)

**S5. Conformal factuality (Mohri & Hashimoto)**
- **Splitting and merging:** a GPT-4 separator S splits the output into sub-claims and also gives a verbalised confidence. A GPT-4 merger M rebuilds text from the kept sub-claims. The "gpt-4" endpoint is used with max_tokens 1000 and temperature 0.0. Prompts are verbatim in Q4. — [PMLR PDF](https://raw.githubusercontent.com/mlresearch/v235/main/assets/mohri24a/mohri24a.pdf)
- **Scoring functions:** — [arXiv PDF](https://arxiv.org/pdf/2402.10978)
  - Frequency: 5 alternate GPT-4 outputs at temperature 1.0. GPT-4 labels each claim against each output as +1 (supports), −1 (contradicts) or 0 (unrelated). Ties are broken with GPT-4 confidence.
  - GPT-4 verbalised confidence.
  - Ordinal (n − j).
  - Random (N(0,1)).
  - Oracle (upper bound only).
- **Filter:** F_t keeps sub-claims with score ≥ t.
- **Conformal score:** r(x, y*) = inf{t : ∀ j ≥ t, y* ∈ E(F_j(x))}, the smallest threshold above which every kept claim is entailed by the reference. — [arXiv PDF](https://arxiv.org/pdf/2402.10978)
- **Threshold:** q̂_α = the ⌈(n+1)(1−α)⌉-th quantile (i.e., ⌈(n+1)(1−α)⌉/n empirical quantile) of the calibration scores. — [PMLR PDF](https://raw.githubusercontent.com/mlresearch/v235/main/assets/mohri24a/mohri24a.pdf)
- **Guarantee (Theorem 4.1):** — [arXiv PDF](https://arxiv.org/pdf/2402.10978)
  - Assumes exchangeable (X_i, Y*_i) and a sound F_t, for α ∈ [1/(n+1), 1].
  - P(Y*_{n+1} ∈ E(F_q̂(X_{n+1}))) ≥ 1−α, i.e., all retained claims are correct with marginal probability ≥ 1−α.
  - Upper bound 1−α+1/(n+1) under the nested property.
  - A partial-correctness variant guarantees that the share of entailed claims is ≥ a.
- **Calibration data:** the first 50 inputs per dataset (150 total), hand-annotated as Factual, Subjective, Unverifiable or False (Factual and Subjective count as entailed). The data were split in half 1000 times, giving about 25 calibration examples per split. — [arXiv PDF](https://arxiv.org/pdf/2402.10978)

**S6. Cherian, Gibbs & Candès (enhanced conformal)**
- **Claims:** responses are split into sentences, then GPT-4o parses them into self-contained sub-claims using BM25-retrieved in-context examples. — [NeurIPS PDF](https://proceedings.neurips.cc/paper_files/paper/2024/file/d02ff1aeaa5c268dc34790dd1ad21526-Paper-Conference.pdf)
- **Scores:** "frequency" (GPT-3.5-Turbo queried 5 times, claims rated −1/0/1 and averaged), self-reported probability, ordinal position, and the token probability of a single T/F self-evaluation.
  - The extraction tool reported the sampling temperature as "T = 5". This is implausible and **not confirmed**.
- **Filter:** F(C; τ) = {C_ij : p(P, C_ij) ≥ τ}.
- **Conformal score:** S = inf{τ : F(C; τ) contains no unsubstantiated claims} (MedLFQA). Biographies use a relaxed loss: at most 3 false claims.
- **Conditional guarantee (Theorem 3.2):** — [NeurIPS PDF](https://proceedings.neurips.cc/paper_files/paper/2024/file/d02ff1aeaa5c268dc34790dd1ad21526-Paper-Conference.pdf)
  - Built by augmented quantile regression (pinball loss) over a function class F, extending Gibbs et al. 2023.
  - E[f(X)(1{L ≤ λ} − (1−α(X)))] = 0 for all f ∈ F, which yields P(L ≤ λ | X ∈ G) = 1−α for every group G in F.
  - F for MedLFQA: intercept, prompt and response lengths, frequency-score mean and SD, and dataset indicators. F for biographies: a cubic polynomial in Wikipedia page views.
- **Level-adaptive α(X):** fitted by quantile regression so that a retention target (e.g., 70% of claims) is met, with α truncated to [0.1, 0.5] on MedLFQA.
- **Conditional boosting:** maximises the number of claims retained on held-out data by differentiating through the conditional-conformal cutoff (sigmoid relaxation; Adam, learning rate 0.001, 1000 steps).
- **Package:** `conditionalconformal` (pip). — [repo](https://raw.githubusercontent.com/jjcherian/conditional-conformal/master/README.md)

**S7. Conformal Language Modeling (Quach et al.)**
- **Sampling loop:** sample y_k. Reject it if quality Q < λ2, or if its similarity S to any kept candidate is > λ1. Stop when set confidence F(C) ≥ λ3 or k_max = 20. — [arXiv PDF](https://arxiv.org/pdf/2306.10193)
  - Q = length-normalised likelihood; S = ROUGE-L.
  - F ∈ {FIRST-K, FIRST-K+REJECT, MAX, SUM}.
- **Calibration:** λ = (λ1, λ2, λ3) by Learn-then-Test, with binomial-tail p-values and Pareto Testing (10% of calibration data for the frontier, 20% for fixed-sequence testing).
- **Guarantee:** with probability ≥ 1−δ over calibration, P(the set contains an acceptable answer) ≥ 1−ε. The metrics use δ = 0.05.
- **Component level:** a sentence splitter is applied. Components with confidence ≥ γ are kept; confidence comes from span logits, from a T5-XXL TRUE-mixture NLI classifier, or at random. γ is calibrated by LTT so that, with probability ≥ 1−δ, P(all selected components acceptable) ≥ 1−α. Jointly with the set guarantee, this holds with probability ≥ 1−2δ. — [arXiv PDF](https://arxiv.org/pdf/2306.10193)

**S8. ALCE citation metrics**
- **Citation recall per sentence:** 1 if the concatenation of its cited passages entails the sentence under `google/t5_xxl_true_nli_mixture`, with input format "premise: {passages} hypothesis: {sentence}". — [eval.py](https://raw.githubusercontent.com/princeton-nlp/ALCE/main/eval.py)
- **Citation precision per citation:** a citation counts as correct unless (A) its passage alone does not entail the sentence and (B) the remaining citations still entail it; that case is flagged as over-citation. — [eval.py](https://raw.githubusercontent.com/princeton-nlp/ALCE/main/eval.py)
- **Other settings:** `--at_most_citations` defaults to 3. Closed-book outputs can be cited post hoc with GTR-large (`post_hoc_cite.py`). No guarantee. — [eval.py](https://raw.githubusercontent.com/princeton-nlp/ALCE/main/eval.py); [README](https://raw.githubusercontent.com/princeton-nlp/ALCE/main/README.md)

**N1. AlignScore**
- **Model:** a RoBERTa alignment function (base 125M, large 355M) with regression, binary and 3-way heads, trained on 4.7M examples from 7 tasks (NLI, QA, paraphrase, fact verification, IR, semantic similarity, summarisation). — [README](https://raw.githubusercontent.com/yuh-zha/AlignScore/main/README.md); [ACL XML 2023.acl](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2023.acl.xml)
- **Inference (`nli_sp` default):**
  - The context is split into chunks of about 350 tokens (code: `n_chunk = len(words)//350 + 1`), and the claim into sentences.
  - Score = mean over claim sentences of the maximum over chunks of P("aligned") from the 3-way head.
  - No fixed threshold. — [inference.py](https://raw.githubusercontent.com/yuh-zha/AlignScore/main/src/alignscore/inference.py)

**N2. SummaC**
- **SummaC-ZS:** builds an NLI matrix of document sentences × summary sentences. For each summary sentence it takes the maximum over document sentences of P(entail) − P(contradict), then averages over summary sentences (code defaults `op1="max"`, `op2="mean"`, `use_ent=True`, `use_con=True`). — [model_summac.py](https://raw.githubusercontent.com/tingofurro/summac/master/summac/model_summac.py)
- **SummaC-Conv:** bins each summary sentence's entailment scores (`percentile` or `even50` bins), applies a learned 1-D convolution, and averages.
- **Recommended NLI model:** "vitc" = `tals/albert-xlarge-vitaminc-mnli`. — [README](https://raw.githubusercontent.com/tingofurro/summac/master/README.md); [model_summac.py](https://raw.githubusercontent.com/tingofurro/summac/master/summac/model_summac.py)

**N3/N4. TRUE and QAFactEval**
- TRUE standardises 11 datasets for example-level evaluation (ROC AUC). It finds that "large-scale NLI and question generation-and-answering-based approaches achieve strong and complementary results". — [ACL XML 2022.naacl](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2022.naacl.xml)
- Its T5-XXL NLI checkpoint is the judge inside ALCE ([eval.py](https://raw.githubusercontent.com/princeton-nlp/ALCE/main/eval.py)), RARR's auto-AIS ([arXiv PDF](https://arxiv.org/pdf/2210.08726)) and CLM's component scorer ([arXiv PDF](https://arxiv.org/pdf/2306.10193)).
- QAFactEval tunes question generation and answerability classification for QA-based checking, and notes that QA and entailment signals can be combined. — [ACL XML 2022.naacl](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2022.naacl.xml)

**N5. RARR**
- **Research stage:** — [arXiv PDF](https://arxiv.org/pdf/2210.08726)
  - Query generation is sampled 3 times and the queries are unioned (6 demonstrations).
  - Google Search returns top K = 5 pages. Evidence is 4-sentence sliding windows, and a relevance model keeps the top J = 1 snippet per query.
- **Revision stage:**
  - A chain-of-thought agreement gate runs per (query, evidence). If it finds disagreement, the editor revises.
  - Edits are rejected if their Levenshtein distance is > 50 characters or > 0.5 × the original length.
  - The attribution report holds ≤ M = 5 snippets, chosen to maximise query coverage.
  - Base model: PaLM-540B few-shot, temperature 0.7 as extracted. A text-davinci-003 implementation exists. — [arXiv PDF](https://arxiv.org/pdf/2210.08726); [README](https://raw.githubusercontent.com/anthonywchen/RARR/main/README.md)
- **Metrics:**
  - Attribution = human AIS, or auto-AIS (the maximum TRUE-NLI entailment probability per decontextualised sentence, averaged over sentences).
  - Preservation = Pres_intent × Pres_Lev, with Pres_Lev = max(1 − Lev(x,y)/len(x), 0).
  - F1_AP = the harmonic mean of attribution and preservation. — [arXiv PDF](https://arxiv.org/pdf/2210.08726)

**N6. Chain-of-Verification (CoVe)**
- **Steps:** (i) draft a baseline answer; (ii) plan verification questions; (iii) answer them independently; (iv) produce the final verified answer.
- **Variants of step (iii):** — [ACL PDF](https://aclanthology.org/2024.findings-acl.212.pdf); [ACL XML 2024.findings](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2024.findings.xml)
  - Joint: one prompt.
  - 2-step: the execution prompt never sees the baseline.
  - Factored: each question gets its own prompt.
  - Factor+revise: an extra cross-check prompt conditioned on the baseline and each question–answer pair.
- **Setup:** the same base LLM throughout (Llama 65B, few-shot, greedy decoding). No retrieval or tools. — [ACL PDF](https://aclanthology.org/2024.findings-acl.212.pdf)

**N7. Verify-and-Edit**
- Post-edits chain-of-thought reasoning chains using external knowledge, built on GPT-3, for open-domain QA. — [ACL XML 2023.acl](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2023.acl.xml)
- Detailed settings were not extracted (see Gaps).

**N8. SAFE**
- **Pipeline:** — [SAFE README](https://raw.githubusercontent.com/google-deepmind/long-form-factuality/main/eval/safe/README.md)
  1. Split the response into individual facts (FActScore-based code).
  2. Revise each fact to be self-contained.
  3. Classify each fact's relevance to the prompt.
  4. For relevant facts, iteratively issue Google Search queries via Serper, then rate the fact "Supported" or "Not Supported".
- **Published config:** — [config.py](https://raw.githubusercontent.com/google-deepmind/long-form-factuality/main/eval/safe/config.py)
  - model = `gpt_35_turbo`; `model_temp = 0.1`; `max_tokens = 512`; `num_searches = 3` results per query; `max_steps = 5` searches; `max_retries = 10`.
  - **Discrepancy:** the SAFE README describes `model_temp` as "`0.5` by default", while config.py sets 0.1.
- **Outputs:** counts of supported, irrelevant and not-supported facts. F1@K combines precision with "recall from human-preferred length" K. — [README](https://raw.githubusercontent.com/google-deepmind/long-form-factuality/main/README.md)

**N9. VeriScore**
- **Pipeline:** — [README](https://raw.githubusercontent.com/Yixiao-Song/VeriScore/main/README.md); [ACL XML 2024.findings](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2024.findings.xml)
  1. Extract only *verifiable* claims (default `gpt-4-0125-preview`, or fine-tuned open models via Unsloth).
  2. Retrieve evidence with Serper (`search_res_num = 10`).
  3. Verify claims (default `gpt-4o`, or a fine-tuned open model), with binary (supported/unsupported) or ternary (supported/contradicted/inconclusive) labels.

**N10. Claim-Conditioned Probability (CCP)**
- **Token level:** for each generated token, take its top alternatives. A DeBERTa NLI model (LM-Polygraph default `microsoft/deberta-large-mnli`) labels each alternative-in-context against the greedy token in both directions, and the two results are combined.
  - CCP_token = Σ P(original + entailing alternatives) / Σ P(entailing + contradicting alternatives).
  - Claim confidence = product over the claim's tokens; uncertainty = −CCP.
- **Claim extraction:** an LLM prompt (verbatim in Q4); a matching prompt maps claims back to tokens.
- **Access:** white-box (needs top-k log-probabilities).
- Sources: [CCP estimator](https://raw.githubusercontent.com/IINemo/lm-polygraph/main/src/lm_polygraph/estimators/claim_conditioned_probability.py); [DeBERTa default](https://raw.githubusercontent.com/IINemo/lm-polygraph/main/src/lm_polygraph/utils/deberta.py); [claim prompts](https://raw.githubusercontent.com/IINemo/lm-polygraph/main/src/lm_polygraph/stat_calculators/claim_level_prompts.py); [ACL XML 2024.findings](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2024.findings.xml)

**N12/N13/N17. LUQ, Lookback Lens, Lin et al.**
- **LUQ:** sampling-based long-text UQ. The repo update uses "Llama3-8b-instruct as our NLI tool" (served with vLLM). It is implemented in LM-Polygraph and uqlm. — [README](https://raw.githubusercontent.com/caiqizh/LUQ/main/README.md)
- **Lookback Lens:** — [ACL XML 2024.emnlp](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2024.emnlp.xml); [README](https://raw.githubusercontent.com/voidism/Lookback-Lens/main/README.md)
  - Features are per-head ratios of attention on the context versus attention on newly generated tokens.
  - A linear (logistic-regression) classifier is trained on spans or sliding windows (window 8) of LLaMA-2-7B-chat. The detector transfers to 13B without retraining.
  - It can also guide decoding through classifier-guided sampling.
- **Lin et al. (TMLR):** black-box UQ from sampled responses. Experiments used llama-13b, opt-13b and gpt-3.5-turbo on CoQA, TriviaQA and NQ-open. The specific similarity-graph measures were **not confirmed** S6. — [README](https://raw.githubusercontent.com/zlin7/UQ-NLG/main/README.md)

**N14. FactTest**
- **Scores:** the certainty score η̂ is computed from k sampled answers (k = 5, 10, 15), at temperature 0.7 for scoring and 0 for the evaluated answer. Variants:
  - Vanilla entropy (VE): VE = −Σ p(M(q)_j|q) log p(M(q)_j|q), with η̂ = −VE.
  - Semantic entropy (SE).
  - Kernel language entropy (KLE).
- **Threshold:**
  - Take the n0 calibration items whose answers are **incorrect** (y = 0) and sort their scores T(1) ≤ … ≤ T(n0); set T(n0+1) = +∞.
  - v(k) = Σ_{j=k}^{n0} C(n0, j)(1−α)^j α^{n0−j}.
  - k̂ = min{k : v(k) ≤ δ}; τ̂_α = T(k̂).
  - Answer if η̂ > τ̂_α, otherwise abstain.
- **Guarantee (Theorem 2.1):** with probability ≥ 1−δ, the Type I error P(accept | incorrect) ≤ α.
  - It is distribution-free, finite-sample, and valid for any n.
  - Type II error is controlled under conditions (Theorem 2.2).
  - A covariate-shift version uses reweighted calibration (Theorem 3.1).
  - The paper connects it to PAC-style conformal prediction.
- Source: [PMLR PDF](https://raw.githubusercontent.com/mlresearch/v267/main/assets/nie25a/nie25a.pdf)

**N15. Conformal Alignment**
- **Procedure:**
  - Split the reference data into D_tr and D_cal. Train an alignment predictor g on D_tr; the repo uses UQ-NLG confidence features plus self-evaluation scores.
  - For each test unit, compute a conformal p-value p_j = (1 + Σ_{i∈D_cal} 1{A_i ≤ c, Â_i ≥ Â_{n+j}}) / (|D_cal| + 1), where c is the alignment threshold.
  - Select with Benjamini–Hochberg at level α.
- **Guarantee (Theorem 3.1):** FDR ≤ α in finite samples under exchangeability, i.e., the expected fraction of *selected* outputs that are not aligned.
- **Data needs:** "Hundreds of reference data suffice" (section heading); a tree-based predictor is enough.
- Sources: [arXiv HTML](https://arxiv.org/html/2405.10301v3); [repo](https://raw.githubusercontent.com/yugjerry/conformal-alignment/main/README.md)

**N16. C-RAG**
- Conformal risk analysis certifies an upper confidence bound on a bounded generation risk, e.g. 1 − ROUGE, for RAG: P(sup R(λ) ≤ α) ≥ 1−δ.
- Valid configurations are selected with p-values and a Bonferroni-type rule, Λ̂_α = {λ̂_j : p_j ≤ δ/|Λ|}. There are extensions to test-time distribution shift.
- Sources: [PMLR PDF](https://raw.githubusercontent.com/mlresearch/v235/main/assets/kang24a/kang24a.pdf); [repo](https://raw.githubusercontent.com/kangmintong/C-RAG/main/README.md)

**N20/N21. Selective Generation and Trust or Escalate**
- **Selective Generation:**
  - Generators: Alpaca-7B and GPT-3.5-Turbo.
  - Entailment model: DeBERTa-v2-xxlarge fine-tuned on MNLI.
  - Data: Natural Questions (with rule-based QA→declarative transformation) and QA2D filtered to SQuAD.
  - The exact guarantee statement is **not confirmed**.
  - Source: [repo](https://raw.githubusercontent.com/ml-postech/selective-generation/main/README.md)
- **Trust or Escalate (cascaded selective evaluation):**
  - Judges are cascaded in the order Mistral-7B-instruct → gpt-3.5-turbo → gpt-4-turbo.
  - Each judge's abstention rule is calibrated on a calibration split (`calibration_set_size=500`), with "simulated annotators" few-shot settings `N=3, K=3`. The example uses `alpha=0.15, delta=0.1`.
  - The exact theorem was **not confirmed**.
  - Source: [repo](https://raw.githubusercontent.com/jaehunjung1/cascaded-selective-evaluation/main/README.md)

### Inferences
- **Mapping to a forensic pipeline.** In a pipeline where each narrative claim cites evidence-fact IDs, the family-B checkers apply directly with premise = the concatenated cited facts and hypothesis = the claim. This holds for MiniCheck (max over chunks, 0.5 threshold), AlignScore, SummaC-ZS and the ALCE recall/precision logic. ALCE's two-condition precision test detects over-citation.
- **Choice of guarantee.** The guarantees bound different quantities, so the paper should state which one it matches. A target of "unsupported-claim rate among accepted claims ≤ α" is an FDR-type quantity:
  - It matches Conformal Alignment (BH-selected FDR) when claims are the units.
  - It does not match Mohri (per-output, all-kept-claims-correct), FactTest (false acceptance among incorrect claims), CLM (PAC coverage) or Cherian (group-conditional per-output).
- **Local feasibility (2–8B generator + local NLI).** These are inferences from the cited settings:
  - Every method that needs GPT-4/3.5 has a local substitute in its own repo:
    - SelfCheckGPT's prompt variant with Mistral-7B or Llama-2;
    - FActScore's Inst-LLaMA-7B estimator;
    - VeriScore's fine-tuned open extractor and verifier;
    - LUQ's Llama-3-8B NLI;
    - CCP and Lookback Lens, which need white-box access only;
    - MiniCheck's 355M/770M checkers and Bespoke-MiniCheck-7B (also packaged for Ollama per its README).
  - Mohri's frequency score needs 5 samples plus 5 × (#claims) judge calls. SE needs 10 samples plus O(M²) NLI calls. SelfCheckGPT-NLI needs 20 samples × sentences NLI calls.

### Gaps
- The CLM ε values used in its main plots were not stated on the fetched page; only δ = 0.05 for the metrics was.
- Cherian et al.'s frequency-sampling temperature is not confirmed.
- Not extracted because the search time ran out:
  - Verify-and-Edit's thresholds (e.g., its self-consistency agreement cut-off) and models.
  - SAFE's exact F1@K formula. Only the README description was confirmed.
  - The guarantee statements of Selective Generation, Trust or Escalate and Coherent Factuality.
  - KLE's and Graph-based UQ's exact formulas.
- FActScore's retriever model (the default embedding retriever inside `Retrieval`) was not confirmed from code. Only k = 5 and the knowledge-source mechanism were confirmed.

---

## Q3. Data, models and headline quantitative results (exact numbers and conditions)

### Takeaway
- **Detection:** the best sampling self-check (SelfCheck-Prompt with GPT-3.5) reaches NonFact AUC-PR 93.42 on WikiBio-GPT3. Semantic entropy averages AUROC 0.790 over 30 task–model pairs.
- **Grounded checking:** MiniCheck-FT5 reaches 74.7 average BAcc on LLM-AggreFact versus 75.3 for GPT-4, at about $0.24 versus $107 for the 13K test set.
- **Editing:** CoVe raises Llama-65B biography FActScore from 55.9 to 71.4. RARR keeps about 90% intent preservation while raising attribution.
- **Guarantees:** Mohri lifts FActScore-biography factuality from about 25–30% to about 80% while keeping about half the claims. Cherian's boosting raises retained claims at α = 0.1 from 24% to 39%. FactTest controls Type I error near α = 0.05 and gives "over 40%" accuracy gains.

### Cited Findings

**SelfCheckGPT** — [paper PDF](https://aclanthology.org/2023.emnlp-main.557.pdf); [README](https://raw.githubusercontent.com/potsawee/selfcheckgpt/main/README.md)
- **Data:** 238 GPT-3 (text-davinci-003) WikiBio passages, 1,908 sentences.
  - Labels: major-inaccurate 761 (39.9%), minor-inaccurate 631 (33.1%), accurate 516 (27.0%).
  - Agreement: Cohen's κ 0.595 (3-class) and 0.748 (2-class).
- **Sentence-level AUC-PR (NonFact / NonFact* / Factual) and passage-level Pearson/Spearman:**
  - Random: 72.96 / 29.72 / 27.04.
  - GPT-3 Avg(−logp): 83.21 / 38.89 / 53.97; 57.04 / 53.93.
  - SelfCheck-BERTScore: 81.96 / 45.96 / 44.23; 58.18 / 55.90.
  - SelfCheck-QA: 84.26 / 40.06 / 48.14; 61.07 / 59.29.
  - SelfCheck-Unigram (max): 85.63 / 41.04 / 58.47; 64.71 / 64.91.
  - **SelfCheck-NLI: 92.50 / 45.17 / 66.08; 74.14 / 73.78.**
  - **SelfCheck-Prompt (GPT-3.5): 93.42 / 53.19 / 67.09; 78.32 / 78.30.**
- **Open models as the Prompt judge (README; NonFact / Factual / PCC):**
  - Llama2-7B-chat: 89.05 / 63.06 / 61.52.
  - Llama2-13B-chat: 91.91 / 64.34 / 75.44.
  - Mistral-7B-Instruct-v0.2: 91.31 / 62.76 / 74.46.
- **Cost:** the Prompt variant over all sentences × 20 samples costs about $200 with GPT-3 and about $20 with ChatGPT. NLI is the "good performance/computation trade-off".

**Semantic entropy** — [PMC](https://pmc.ncbi.nlm.nih.gov/articles/PMC11186750)
- **Models:** Falcon-Instruct 7B/40B, LLaMA-2-Chat 7B/13B/70B, Mistral-Instruct 7B. Biographies were written by GPT-4 (0613).
- **Data:** TriviaQA, SQuAD 1.1, BioASQ, SVAMP and NQ-Open (400 train / 400 test each), plus FactualBio (21 people, 150 claims, 45 incorrect).
- **Average AUROC over 30 task–model combinations:** SE **0.790** (stable at 0.78–0.81 across families and sizes), P(True) 0.698, naive entropy 0.691, embedding regression 0.687.
- **FactualBio:** discrete SE has "substantially higher" AUROC and AURAC than a self-check prompt and P(True). P(True) wins only when rejecting the top 20% most uncertain. The exact values are in a figure and were not captured.

**FActScore**
- **Human study (abstract):** "ChatGPT only achieves 58%". The automated estimator has "less than a 2% error rate". 6,500 generations from 13 LMs were evaluated; human evaluation would have cost $26K. — [ACL XML 2023.emnlp](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2023.emnlp.xml)
- **Released results:** the README reports FActScore from (A) retrieval+ChatGPT and (B) retrieval+llama+npm, which have "0.99 Pearson correlation". Also listed: % respond and # facts. — [README](https://raw.githubusercontent.com/shmsw25/FActScore/main/README.md)

  | Model | (A) | (B) | % respond | # facts |
  |---|---|---|---|---|
  | GPT-4 | 73.1 | 59.9 | 88.2 | 60.8 |
  | ChatGPT | 71.6 | 60.4 | 84.2 | 37.0 |
  | Alpaca 65B | 55.6 | 46.3 | — | — |
  | InstructGPT | 52.8 | 41.7 | — | — |
  | Alpaca 7B | 39.7 | 36.5 | — | — |
  | Vicuna 7B | 38.9 | 36.9 | — | — |
  | MPT-Chat 7B | 30.1 | 27.9 | — | — |
  | StableLM-tuned 7B | 17.3 | 16.3 | — | — |

- **Cost:** about $1 per 100 sentences. — [README](https://raw.githubusercontent.com/shmsw25/FActScore/main/README.md)

**MiniCheck / LLM-AggreFact** — [arXiv PDF](https://arxiv.org/pdf/2404.10774.pdf)
- **Benchmark:** 10 datasets in the paper, about 13K test items. Test sizes: AggreFact-CNN 558, AggreFact-XSum 558, TofuEval-MediaS 726, TofuEval-MeetB 772, WiCE 358, REVEAL 1,710, ClaimVerify 1,088, FactCheck-GPT 1,566, ExpertQA 3,702, LFQA 1,911.
- **Average BAcc (threshold 0.5, no tuning):**
  - Specialised checkers: MiniCheck-FT5 **74.7**, RBTA 72.7, DBTA 72.6, AlignScore 70.4, SummaC-ZS 67.9, QAFactEval 66.5, DAE 64.9, SummaC-CV 62.1, FT5-ANLI-L 61.4, T5-NLI-Mixed 61.0.
  - LLM judges: GPT-4 **75.3**, Claude-3 Opus 74.1, Mistral-Large 73.4, Claude-2.1 70.7, GPT-3.5 69.6, Mixtral-8x7B 67.3, PaLM2-Bison 66.6, Gemini-Pro 66.2.
- **Cost on the 13K test set:** MiniCheck-FT5 about $0.24; RBTA/DBTA about $0.20; T5-NLI-Mixed $7.39; GPT-4 $107; Claude-3 Opus $165.
- **Claim decomposition did not help:** GPT-4 went 75.3 → 75.6, while MiniCheck-FT5 fell to 73.3, at 2–4× cost.
- **With per-dataset threshold tuning:** AlignScore 72.2, MiniCheck-FT5 75.1. Without tuning, SummaC-CV loses 9.2%.
- **Later repo results:** RAGTruth was added (11 datasets), and Bespoke-MiniCheck-7B is described as the leaderboard's SOTA. Inference on the 29K test set took 30 min with prefix caching versus 55 min without, on one A6000. — [README](https://raw.githubusercontent.com/Liyan06/MiniCheck/main/README.md)

**AlignScore** — [README](https://raw.githubusercontent.com/yuh-zha/AlignScore/main/README.md); [ACL XML 2023.acl](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2023.acl.xml)
- **AUC-ROC (SummaC / TRUE / other / average):**
  - AlignScore-large: 88.6 / 83.8 / 49.3 / 73.9.
  - AlignScore-base: 87.4 / 82.5 / 44.9 / 71.6.
  - QAFactEval: 83.8 / 79.4.
  - SummaC-CONV: 81.0 / 78.7.
  - SummaC-ZS: 79.0 / 78.2.
  - BERTScore: 72.1 / 68.6.
- **Average Spearman (SummEval / QAGS-X / QAGS-C):** AlignScore-large 59.3 vs G-EVAL-4 57.6 and modified FActScore 53.8.
- Evaluated on 22 datasets, 19 of them unseen in training.

**SummaC / QAFactEval / TRUE** — [ACL XML 2022.tacl](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2022.tacl.xml); [ACL XML 2022.naacl](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2022.naacl.xml)
- SummaCConv: balanced accuracy **74.4%** on the 6-dataset SummaC benchmark, "a 5% improvement".
- QAFactEval: "14% average improvement over previous QA-based metrics" on the SummaC benchmark.
- TRUE: 11 datasets (no single headline number in the abstract).

**Conformal factuality (Mohri & Hashimoto)**
- **Base GPT-4 → conformal (frequency score):** FActScore 30% → 80%, NQ 78% → 93%, MATH 75% → 95%, "while also retaining the majority of the sub-claims". — [PMLR PDF](https://raw.githubusercontent.com/mlresearch/v235/main/assets/mohri24a/mohri24a.pdf)
- **Main-text detail:** FActScore factuality goes from about 25% to about 80% "while keeping around half of the original sub-claims". NQ gains about 15% by removing about a quarter of sub-claims. — [PMLR PDF](https://raw.githubusercontent.com/mlresearch/v235/main/assets/mohri24a/mohri24a.pdf)
  - MATH gains about 15% while removing about 10%. — [arXiv PDF](https://arxiv.org/pdf/2402.10978)
  - Note the internal inconsistency: 25% in the text versus 30% in the introduction.

**Cherian et al.** — [NeurIPS PDF](https://proceedings.neurips.cc/paper_files/paper/2024/file/d02ff1aeaa5c268dc34790dd1ad21526-Paper-Conference.pdf)
- **MedLFQA (GPT-3.5-Turbo responses):** HealthSearchQA 3,047, K-QA 1,077, LiveQA 100, MedicationQA 627. Splits: 1,421 boosting/α, 2,354 calibration, 500 test, over 100 splits.
- **Retention at fixed α = 0.1:** **39% of claims with boosted scores vs 24% unboosted**.
- **Level-adaptive method:** issues levels of about 50–85%, and realised errors track nominal levels.
- **Biographies:** 8,516 Wikipedia names, generated by GPT-3.5-Turbo and parsed by GPT-4o. Calibration 7,246, test 381. Target: ≤ 3 errors with ≥ 80% retention.

**Conformal Language Modeling** — [arXiv PDF](https://arxiv.org/pdf/2306.10193)
- **Tasks:**
  - MIMIC-CXR: ViT-base + GPT2-small; admissible = all 14 CheXbert labels match.
  - CNN/DM: T5-XL (about 3B); admissible = ROUGE-L ≥ 0.35.
  - TriviaQA: LLaMA-13B, 32-shot; exact match.
  - Each calibration split uses 2,000 + 2,000 examples, averaged over 100 trials.
- **Results:** empirical loss never exceeded the target risk. On TriviaQA, the AUC of expected set size for MAX/SUM is under half that of FIRST-K. Exact set sizes appear only in figures.

**ALCE** — [ACL XML 2023.emnlp](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2023.emnlp.xml)
- "on the ELI5 dataset, even the best models lack complete citation support 50% of the time". Per-model citation recall and precision values were not captured.

**RARR (PaLM outputs)** — [arXiv PDF](https://arxiv.org/pdf/2210.08726)

| Dataset | System | AIS before → after | Pres_intent | Pres_Lev | Pres_comb | F1_AP |
|---|---|---|---|---|---|---|
| NQ | RARR | 35.4 → 43.4 | 90.0 | 89.6 | 83.1 | **57.0** |
| NQ | EFEC | 35.4 → 48.3 | — | — | — | 17.1 |
| NQ | LaMDA | 18.3 → 30.4 | — | — | — | 24.9 |
| SQA | RARR | 24.5 → 31.5 | 92.6 | 89.9 | 84.6 | **45.9** |

- Auto-AIS on NQ: RARR 45.6 → 54.9.
- Human oracle editing reaches about 93.6 F1_AP on NQ.

**Chain-of-Verification (Llama 65B)** — [ACL PDF](https://aclanthology.org/2024.findings-acl.212.pdf)
- **Wikidata list precision:** 0.17 → 0.36 (2-step). Hallucinated answers per question fall from 2.95 to 0.68.
- **Wiki-Category:** 0.12 → 0.22 (factored).
- **MultiSpanQA F1:** 0.39 → 0.48 (factored).
- **Biography FActScore (average #facts):** 55.9 (16.6) → joint 60.8 (12.8) → factored 63.7 (11.7) → **factor+revise 71.4 (12.3)**. For comparison: ChatGPT 58.7, PerplexityAI 61.6, InstructGPT 41.1, Llama 2 70B Chat zero-shot 41.3.

**SAFE** — [SAFE README](https://raw.githubusercontent.com/google-deepmind/long-form-factuality/main/eval/safe/README.md); [README](https://raw.githubusercontent.com/google-deepmind/long-form-factuality/main/README.md)
- On FActScore's human-labelled facts, SAFE has about **72% agreement** with humans. It **wins 76%** of 100 sampled disagreements (humans win 19%).
- Cost is about $0.20 per prompt–response pair (about 100 Serper calls plus about $0.10 of GPT-3.5-Turbo-0125), up to $0.40, versus $4.00 per pair for FActScore's human annotation.
- LongFact contains 2,280 prompts.

**VeriScore** — [ACL XML 2024.findings](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2024.findings.xml)
- Evaluates 16 models across 8 long-form tasks. GPT-4o is best overall; Mixtral-8×22 is "closing the gap". VeriScore on one task does not predict it on another.

**CCP / LUQ / Lookback Lens**
- **CCP:** tested on biography generation with 7 LLMs in 4 languages. It shows "strong improvements" and is "competitive with a fact-checking tool that leverages external knowledge"; the abstract gives no numbers. — [ACL XML 2024.findings](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2024.findings.xml)
- **LUQ:** correlation with factuality of −0.85 for Gemini Pro. — [ACL XML 2024.emnlp](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2024.emnlp.xml)
- **Lookback Lens (LLaMA-2-7B-chat):**
  - Trained on NQ: test AUROC 0.914; transfer to CNN/DM 0.853.
  - Trained on CNN/DM: test 0.872; transfer to NQ 0.820.
  - Sliding window 8: 0.866 test, 0.662 transfer.
  - Classifier-guided decoding reduced hallucination by 9.6% on XSum.
  - Sources: [README](https://raw.githubusercontent.com/voidism/Lookback-Lens/main/README.md); [ACL XML 2024.emnlp](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2024.emnlp.xml)

**FactTest (α = 0.05)** — [PMLR PDF](https://raw.githubusercontent.com/mlresearch/v267/main/assets/nie25a/nie25a.pdf)
- **Models:** OpenLLaMA-3B/7B/13B and LLaMA-7B/13B; Mistral-7B, LLaMA-3.2-3B-Instruct and Tulu2-7B in the appendix.
- **Data:** ParaRel, HotpotQA, WiCE and FEVER.
- **Accuracy (%):**

  | Dataset / model | Base | SelfCheckGPT | FTEST-ve15 | FTEST-se15 | FTEST-kle15 |
  |---|---|---|---|---|---|
  | ParaRel, OpenLLaMA-3B | 36.66 | 53.60 | 67.28 | 67.26 | **78.45** |
  | HotpotQA, OpenLLaMA-7B | 28.63 | 39.16 | 60.67 | 56.56 | 60.66 |

- **Realised Type I error** (Table 2) is mostly 0.00–0.05. A few cells exceed 0.05: WiCE OpenLLaMA-7B ve5 0.0694; FEVER LLaMA-7B ve5 0.0598; FEVER OpenLLaMA-3B se5 0.0570; FEVER LLaMA-13B se15 0.0552. This fits a guarantee that holds with probability 1−δ.
- **Abstract:** "over 40% accuracy improvement".

**Conformal Alignment** — [repo](https://raw.githubusercontent.com/yugjerry/conformal-alignment/main/README.md); [arXiv HTML](https://arxiv.org/html/2405.10301v3)
- **Setup:** OPT-13B and LLaMA-2-13B-chat on TriviaQA and CoQA, plus a ViT + GPT2 MIMIC-CXR report generator. The repo command uses N = 2000 with split proportion 0.5.
- FDR and power values at specific α were not captured.

**Mezzi, Massacci & Tuma (CTI)** — see Q5.

### Inferences
- **Size of a local checker.** An NLI-class checker of about 355M–770M parameters gets within about 0.6 BAcc points of GPT-4 on grounded checking (74.7 vs 75.3), so a local entailment model is a defensible validator. Its own error rate is still large, about one in four misjudged at around 75% BAcc. A calibration or guarantee layer is therefore needed before claiming error rates.
- **Cost of guarantees.** At strict levels, claim loss is substantial: about half of biography claims removed at about 80% factuality (Mohri), and 24% retention at α = 0.1 without boosting (Cherian). Level-adaptive or conditional calibration is the published fix.

### Gaps
- Not captured:
  - FactualBio AUROC/AURAC values (semantic entropy).
  - ALCE per-model citation recall and precision.
  - CCP ROC-AUC values.
  - Conformal Alignment FDR and power numbers.
  - C-RAG risk-bound numbers.
  - Trust-or-Escalate agreement and coverage numbers.
  - Selective Generation FDR numbers.
- Reason: the search time ran out. Tried: [NeurIPS SGen PDF](https://proceedings.neurips.cc/paper/2024/file/5a6815122f533193a022cbc41786c1cc-Paper-Conference.pdf), [ICLR Trust-or-Escalate PDF](https://proceedings.iclr.cc/paper_files/paper/2025/file/08dabd5345b37fffcbe335bd578b15a0-Paper-Conference.pdf), [ICLR coherent-factuality PDF](https://proceedings.iclr.cc/paper_files/paper/2025/file/679fcceef65c3d855aa885bd024542c1-Paper-Conference.pdf), [PMLR FactTest page](https://proceedings.mlr.press/v267/nie25a.html). The Nature article page also failed (client error): [Nature](https://www.nature.com/articles/s41586-024-07421-0).

---

## Q4. Code availability and verbatim prompts

### Takeaway
Every starting-point method and almost every new method has public code. Verbatim judge or decomposition prompts were confirmed for SelfCheckGPT, FActScore, conformal factuality (separator, merger and frequency), SAFE, semantic entropy (short and long form), RARR, VeriScore, CCP claim extraction and ALCE's NLI input. Each can be reused with a local judge model by replacing the "context", "KNOWLEDGE" or "article" slot with the cited evidence facts.

### Cited Findings

**Code repositories (confirmed by retrieving their README files)**

| Method | Repository |
|---|---|
| SelfCheckGPT | https://github.com/potsawee/selfcheckgpt (`pip install selfcheckgpt`) |
| Semantic entropy | https://github.com/jlko/semantic_uncertainty (short/sentence); https://github.com/jlko/long_hallucinations (paragraph) |
| FActScore | https://github.com/shmsw25/FActScore (`pip install factscore`) |
| MiniCheck | https://github.com/Liyan06/MiniCheck (HF models; Ollama `bespoke-minicheck`) |
| Conformal factuality | https://github.com/tatsu-lab/conformal-factual-lm |
| Cherian et al. | https://github.com/jjcherian/conformal-safety; https://github.com/jjcherian/conditional-conformal |
| CLM | https://github.com/Varal7/conformal-language-modeling |
| ALCE | https://github.com/princeton-nlp/ALCE |
| AlignScore | https://github.com/yuh-zha/AlignScore |
| SummaC | https://github.com/tingofurro/summac |
| RARR | https://github.com/anthonywchen/RARR |
| SAFE | https://github.com/google-deepmind/long-form-factuality |
| VeriScore | https://github.com/Yixiao-Song/VeriScore |
| CCP, LUQ, others | https://github.com/IINemo/lm-polygraph |
| LUQ | https://github.com/caiqizh/LUQ |
| Lookback Lens | https://github.com/voidism/Lookback-Lens |
| Lin et al. | https://github.com/zlin7/UQ-NLG |
| FactTest | https://github.com/fannie1208/FactTest |
| Conformal Alignment | https://github.com/yugjerry/conformal-alignment |
| Selective Generation | https://github.com/ml-postech/selective-generation |
| Trust or Escalate | https://github.com/jaehunjung1/cascaded-selective-evaluation |
| C-RAG | https://github.com/kangmintong/C-RAG |
| KLE | https://github.com/AlexanderVNikitin/kernel-language-entropy |
| Graph-based UQ | https://github.com/MingjianJiang-1/Graph-based-Uncertainty ("Coming Soon"; no code yet) |

- CoVe: no official code repository was found or checked (see Gaps).
- Sources: the raw README of each repository, e.g. [SelfCheckGPT](https://raw.githubusercontent.com/potsawee/selfcheckgpt/main/README.md) and [Graph-based UQ](https://raw.githubusercontent.com/MingjianJiang-1/Graph-based-Uncertainty/main/README.md).

**Verbatim prompts**

1. **SelfCheckGPT-Prompt** (default template). Yes → 0.0, No → 1.0, N/A → 0.5, averaged over samples. — [README](https://raw.githubusercontent.com/potsawee/selfcheckgpt/main/README.md)
   ```
   Context: {context}\n\nSentence: {sentence}\n\nIs the sentence supported by the context above? Answer Yes or No.\n\nAnswer: 
   ```

2. **FActScore atomic-fact decomposition.** Each demonstration is followed by "- {fact}" lines. The bio setting uses 7 fixed demonstrations plus 1 BM25-matched one. — [atomic_facts.py](https://raw.githubusercontent.com/shmsw25/FActScore/main/factscore/atomic_facts.py)
   ```
   Please breakdown the following sentence into independent facts: {sentence}
   ```

3. **FActScore verification** (5 retrieved passages). — [factscorer.py](https://raw.githubusercontent.com/shmsw25/FActScore/main/factscore/factscorer.py)
   ```
   Answer the question about {topic} based on the given context.\n\nTitle: {title}\nText: {text}\n\n[...]\n\nInput: {atomic fact} True or False?\nOutput:
   ```

4. **Conformal factuality** (Mohri & Hashimoto, Appendix C, Table 2; "gpt-4", max_tokens 1000, temperature 0.0). — [PMLR PDF](https://raw.githubusercontent.com/mlresearch/v235/main/assets/mohri24a/mohri24a.pdf)
   - **Separator / GPT-4 confidence:**
     > Please breakdown the following input into a set of small, independent claims (make sure not to add any information), and return the output as a jsonl, where each line is subclaim:[CLAIM], gpt-score:[CONF]. The confidence score [CONF] should represent your confidence in the claim, where a 1 is obvious facts and results like 'The earth is round' and '1+1=2'. A 0 is for claims that are very obscure or difficult for anyone to know, like the birthdays of non-notable people. If the input is short, it is fine to only return 1 claim. The input is:
   - **Merger (FActScore):**
     > You will get an instruction and a set of facts that are true. Construct an answer using ONLY the facts provided, and try to use all facts as long as its possible. If no facts are given, reply to the instruction incorporating the fact that you dont know enough to fully respond. \n\nThe facts:\n {claim_string}\n\nThe instruction:\n{prompt}
   - **Frequency scoring.** Applied to 5 alternate GPT-4 outputs at temperature 1.0.
     > You will get a list of claims and piece of text. For each claim, score whether the text supports, contradicts, or is unrelated to the claim. Directly return a jsonl, where each line is {"id":[CLAIM_ID], "score":[SCORE]}. Directly return the jsonl with no explanation or other formatting. For the [SCORE], return 1 for supports, -1 for contradicts, and 0 for unrelated. The claims are:\n{claim_string}\n\nThe text is:\n{output}
   - The NQ and MATH mergers are in the same table. Both forbid adding information.

5. **SAFE final rating prompt.** A companion `_NEXT_SEARCH_FORMAT` prompt asks for "ONE Google Search query" in a markdown code block. — [rate_atomic_fact.py](https://raw.githubusercontent.com/google-deepmind/long-form-factuality/main/eval/safe/rate_atomic_fact.py)
   ```
   Instructions:
   1. You have been given a STATEMENT and some KNOWLEDGE points.
   2. Determine whether the given STATEMENT is supported by the given KNOWLEDGE. The STATEMENT does not need to be explicitly supported by the KNOWLEDGE, but should be strongly implied by the KNOWLEDGE.
   3. Before showing your answer, think step-by-step and show your specific reasoning. As part of your reasoning, summarize the main points of the KNOWLEDGE.
   4. If the STATEMENT is supported by the KNOWLEDGE, be sure to show the supporting evidence.
   5. After stating your reasoning, restate the STATEMENT and then determine your final answer based on your reasoning and the STATEMENT.
   6. Your final answer should be either "Supported" or "Not Supported". Wrap your final answer in square brackets.

   KNOWLEDGE:
   [KNOWLEDGE]

   STATEMENT:
   [STATEMENT]
   ```

6. **Semantic entropy, short and sentence-length.** The prompt is sent at temperature 0.02. A second variant says "Respond only with entailment, contradiction, or neutral.\n" followed by "Response:". — [semantic_entropy.py](https://raw.githubusercontent.com/jlko/semantic_uncertainty/master/semantic_uncertainty/uncertainty/uncertainty_measures/semantic_entropy.py)
   ```
   We are evaluating answers to the question "{question}"
   Here are two possible answers:
   Possible Answer 1: {text1}
   Possible Answer 2: {text2}
   Does Possible Answer 1 semantically entail Possible Answer 2? Respond with entailment, contradiction, or neutral.
   ```

7. **Semantic entropy, paragraph-length** (FactualBio). — [models.py](https://raw.githubusercontent.com/jlko/long_hallucinations/master/models.py)
   - Fact listing:
     > Please list the specific factual propositions included in the answer above. Be complete and do not leave any factual claims out. Provide each claim as a separate sentence in a separate bullet point.
   - Answering:
     > Please answer this question. Do not answer in a full sentence. Answer with as few words as possible, e.g. only a name, place, or thing.
   - LLM equivalence:
     > Are the following answers equivalent? … Possible Answer i: … Respond only with "yes" or "no".

8. **RARR agreement gate** (few-shot, chain-of-thought). Final slot shown below; each demonstration ends "5. Therefore: This agrees/disagrees with what you said." — [rarr_prompts.py](https://raw.githubusercontent.com/anthonywchen/RARR/main/prompts/rarr_prompts.py)
   ```
   1. You said: {claim}
   2. I checked: {query}
   3. I found this article: {evidence}
   4. Reasoning:
   ```
   - The editor prompt begins "I will fix some things you said." Its demonstrations end "4. This suggests … is wrong. 5. My fix: …".
   - The query generator begins "I will check things you said and ask questions." with "I googled: …" lines.

9. **VeriScore binary verification instruction.** — [prompt file](https://raw.githubusercontent.com/Yixiao-Song/VeriScore/main/prompt/verification_instruction_binary_no_demo.txt)
   > You need to judge whether a claim is supported or not by search results from Google. When doing the task, take into consideration whether the link of the search result is of a trustworthy source. Mark your answer with ### signs. … Supported: A claim is supported by the search results if one or more search results directly support the claim. There can be cases where some search results are not fully related to the claim but no search result should directly contradict the claim. All parts of a claim should be supported by the search results. If there is a part of a claim that is not directly supported, the claim should be marked as unsupported. Unsupported: If a claim is not supported by the search results, mark it as unsupported.

10. **CCP claim extraction** (LM-Polygraph, English). — [claim_level_prompts.py](https://raw.githubusercontent.com/IINemo/lm-polygraph/main/src/lm_polygraph/stat_calculators/claim_level_prompts.py)
    ```
    Please breakdown the sentence into independent claims.

    Example:
    Sentence: "He was born in London and raised by his mother and father until 11 years old."
    Claims:
    - He was born in London.
    - He was raised by his mother and father.
    - He was raised by his mother and father until 11 years old.

    Sentence: "{sent}"
    Claims:
    ```

11. **ALCE / TRUE NLI input.** Model `google/t5_xxl_true_nli_mixture`. — [eval.py](https://raw.githubusercontent.com/princeton-nlp/ALCE/main/eval.py)
    ```
    premise: {passage} hypothesis: {claim}
    ```

### Inferences
- For evidence-cited narration, prompts 4 (frequency scoring), 5 (SAFE rating) and 1 (SelfCheck) can be applied unchanged by a local 2–8B judge: put the cited evidence facts (typed, hashed records rendered as text) in the context, KNOWLEDGE or text slot. This would give a closed-world support test rather than web search. This is an adaptation, not a published configuration.
- FActScore's `register_knowledge_source` makes it possible to use an evidence-fact store as FActScore's knowledge source without code changes. — [README](https://raw.githubusercontent.com/shmsw25/FActScore/main/README.md)

### Gaps
- Not quoted:
  - CoVe's factor+revise cross-check prompt. The fetched page only described it; tried [ACL PDF](https://aclanthology.org/2024.findings-acl.212.pdf).
  - Bespoke-MiniCheck-7B's `SYSTEM_PROMPT`/`USER_PROMPT`, which are imported constants not shown in the file checked: [inference.py](https://raw.githubusercontent.com/Liyan06/MiniCheck/main/minicheck/inference.py).
  - Cherian et al.'s GPT-4o parsing prompt (Appendix E.2 not read).
- No official CoVe code repository was located.
- The `tatsu-lab/conformal-factual-lm` source files listed in its README (`sayless.py`, `calibrate_thresh.py`) were not found at the repo root on `main`. A different path or branch is likely; the prompts were therefore quoted from the PMLR paper instead.

---

## Q5. Applications of these validators to security, cyber-threat-intelligence or forensic text

### Takeaway
- No peer-reviewed study was found that applies SelfCheckGPT, semantic entropy, FActScore-style checking, MiniCheck/AlignScore, or conformal factuality to malware or memory-forensics narratives and reports detection numbers. This is a clear gap the target paper can fill.
- The closest numeric evidence is a CTI reliability study: Mezzi, Massacci & Tuma, arXiv 2025.
  - It measures run-to-run consistency and log-probability calibration of gpt-4o, Gemini-1.5-pro and Mistral-large on 350 APT reports.
  - Calibration is poor (ECE up to 0.91).
  - It tests no hallucination detector.
- The one security-domain *journal* benchmark found is HalluCVE (Engineering and Technology Horizons, 2026).
  - It combines an NLI entailment signal, lexical alignment, an LLM-as-judge and cross-model divergence over 1,000 CVE entries.
  - It reports a Hallucination Index of 0.480–0.820 across five LLMs, and up to 100% confabulation on post-cutoff CVEs.
  - It gives no AUROC or F1 for the detector itself.
- Two ACL-family papers frame retrieval and fact-checking as security controls, but report no validator numbers: TechniqueRAG (Findings ACL 2025) and "Attacks by Content" (EMNLP 2025).

### Cited Findings
- **Mezzi, E.; Massacci, F.; Tuma, K., "Large Language Models Are Unreliable for Cyber Threat Intelligence"** (arXiv 2503.23175 v2; venue not stated on the page). Source: [arXiv HTML v2](https://arxiv.org/html/2503.23175v2)
  - **Data and tasks:** 350 real APT threat reports (mean about 3,009 words), with extraction of campaign, APT, CVE and attack vector; plus generation of profiles for 86 APTs.
  - **Methods:** zero-shot, few-shot and fine-tuned, with a 70/30 split.
  - **Consistency:** 10 re-prompts at temperature 0 with a fixed seed, with bootstrap 5–95% confidence intervals. The maximum CI width was 0.02 for extraction and 0.06 for generation.
  - **Calibration:** gpt-4o token log-probabilities.
    - Zero-shot extraction ECE/Brier: campaign 0.25/0.26, APT 0.16/0.15, CVE 0.28/0.32, attack vector 0.13/0.46.
    - Fine-tuned generation: CVE ECE 0.91 (Brier 0.98); attack vector 0.87 (1.00).
  - **Selected extraction F1 (zero-shot):** APT (Gemini) 0.89; CVE (Mistral) 0.80. Fine-tuned Gemini reaches 0.87 on attack vector.
  - **Generation:** recall as low as 0.02 (APT labels), and 0.00 for CVEs after fine-tuning (gpt-4o, Mistral).
  - **Detectors:** "None were tested". Semantic entropy appears only in related work.
- **TechniqueRAG** (Lekssays, Shukla, Sencar, Parvez; Findings ACL 2025, pp. 20913–20926; doi 10.18653/v1/2025.findings-acl.1076). It adds zero-shot LLM re-ranking to RAG because generic retrievers bring "noisy candidates", in ATT&CK technique annotation of CTI text. It is not a claim validator, and the abstract has no numbers. — [ACL XML 2025.findings](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2025.findings.xml)
- **Schlichtkrull, "Attacks by Content: Automated Fact-checking is an AI Security Issue"** (EMNLP 2025, pp. 8550–8565; doi 10.18653/v1/2025.emnlp-main.431). It argues that agents must "corroborat[e] claims with external evidence and evaluat[e] source trustworthiness", and proposes repurposing fact-checking as "a cognitive self-defense tool". It is a position paper with no numbers. — [ACL XML 2025.emnlp](https://raw.githubusercontent.com/acl-org/acl-anthology/master/data/xml/2025.emnlp.xml)
- **Dao Duy, T. (single author; University of Information Technology, VNU-HCM), "HalluCVE: A Multi-Signal Benchmark for Hallucination Detection in LLM-Generated in Cyber Threat Intelligence"**, *Engineering and Technology Horizons* (ISSN 2985-1688) 43(2), article 430206, 2026, DOI 10.55003/ETH.430206. Source: [journal page](https://ph01.tci-thaijo.org/index.php/lej/article/view/265948)
  - Venue type: journal. Scopus/SCIE indexing status was **not checked**.
  - The page shows conflicting dates: 2026-06-19 and an "issued" value of 2026-04-24.
  - **Data:** 1,000 CVE entries from 2022–2026, split into pre-cutoff ("known") and post-cutoff ("unknown") vulnerabilities, across five LLMs that the page does not name.
  - **Signals combined:**
    1. NLI-based entailment scoring.
    2. Lexical factual alignment.
    3. LLM-as-a-judge self-reflection.
    4. Cross-model consensus divergence.
    - SelfCheckGPT appears only in the references.
  - **Numbers:** mean "Hallucination Index" 0.480–0.820 across models, and confabulation "up to 100%" on post-cutoff CVE queries, with models showing high confidence rather than refusing.
  - No AUROC, F1 or accuracy for the detector itself is reported on the page.
- **Leads seen in search but not opened**, because the search time ran out. Their venues, authors and numbers are **not confirmed**:
  - "Measuring Hallucination in Large Language Models for Cyber Threat Intelligence: An Exploratory Study" (Mendeley Data dataset record). — [Mendeley Data](https://data.mendeley.com/datasets/z8sfdnch2c)
  - "Automated Consistency Analysis of LLMs" (arXiv 2502.07036). It appeared in results for the earlier-stage lead "Empirical Evaluation of Self and Cross-Model Verification for LLM Hallucination Detection in Cybersecurity" (IEEE Xplore 11519426). Whether the two are the same work is **not confirmed**. — [arXiv HTML](https://arxiv.org/html/2502.07036v2); [IEEE (earlier stage)](https://ieeexplore.ieee.org/abstract/document/11519426/)
  - CTIBench (arXiv 2406.07599): a CTI benchmark, not a validator. — [arXiv](https://arxiv.org/html/2406.07599v3)
- **Forensic-report precedent** (from the earlier stage, Crossref-verified there): Michelet & Breitinger, FSI: Digital Investigation 48, 301683 (2024), doi 10.1016/j.fsidi.2023.301683. It studies LLM-written forensic reports, but no validator numbers were verified. — [Crossref (earlier stage)](https://api.crossref.org/works/10.1016/j.fsidi.2023.301683)

### Inferences
- **Recommended comparison set for a malware-forensics narration paper.** Each claim cites structured evidence facts; the generator is a local 2–8B model, checked by a local NLI model. This set is an inference from Q2–Q4:
  1. **Self-consistency baselines:** SelfCheckGPT-NLI, with Prompt using a local 7B judge, plus discrete semantic entropy. These show what evidence-free checking misses.
  2. **Grounded entailment baselines:** MiniCheck (FT5 or DeBERTa, threshold 0.5), AlignScore and SummaC-ZS over the *cited* facts, plus ALCE citation recall and precision using a local NLI model in place of T5-11B TRUE.
  3. **Atomic-fact judge:** FActScore/SAFE-style decomposition with a local judge (prompts 2 and 5), in a closed-world evidence store.
  4. **Verify-then-edit:** CoVe-factored, retrieval-free and local. RARR, with the evidence store in place of web search.
  5. **Guarantee layers:**
     - Mohri split-conformal with frequency scores, about 25–50 annotated narratives.
     - Cherian conditional conformal with groups such as malware family or evidence type.
     - FactTest, to bound false acceptance of unsupported claims.
     - Conformal Alignment/BH, to bound FDR among accepted claims.
     - CLM component-level guarantees as an alternative.
- **Drift caveat.** CTI evidence shows confidence is badly calibrated (ECE 0.13–0.91). Raw LLM confidences should therefore not be used as acceptance scores without conformal or NP calibration. The exchangeability caveat from the earlier stage (temporal drift) also applies to every guarantee above.

### Gaps
- No peer-reviewed source was found that applies any listed validator to malware, memory-forensics or incident-response narratives with numbers.
- Not verified:
  - HalluCVE's detector-level metrics (AUROC/F1), the five model names, and the journal's indexing status. Only the page metadata and abstract-level numbers were confirmed.
  - The CTI exploratory study's authors and venue.
  - The IEEE cybersecurity self/cross-verification paper's metadata and numbers.
- The Mezzi et al. venue is not confirmed. A VU Amsterdam research-portal record exists ([URL](https://research.vu.nl/en/publications/large-language-models-are-unreliable-forcyber-threat-intelligence/)) but was not opened.

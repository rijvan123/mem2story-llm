# Retrieval-augmented and citation-producing LLM generation in cybersecurity and digital forensics (2021–2026): comparison methods and reproducible baselines

*Method note (compiled 12 Dec 2026).* Facts come from pages opened at S6. These were arXiv abs and HTML pages; publisher and repository pages (PeerJ, Springer, USENIX, TU Delft Pure, Southampton ePrints, Gonzaga Pure, a DFRWS-hosted PDF); Crossref REST records; and README or source files read from raw.githubusercontent.com. The GitHub files were only displayed or grepped, never run. Search time ran out near the end of the search. Items that could not be re-checked are marked "not re-verified" or listed under Gaps. The network proxy refused shell access to Crossref, OpenAlex, DBLP, the ACL Anthology and USENIX, so SCIE/Scopus indexing was **not** checked for any venue. Many numbers were read from tables. Where a paper's text contradicts its own tables, both values are given. Methods already described in the S1 notes `../Memory forensics LLM narration literature/llm_forensics_security_reporting.md` are cross-referenced, not repeated: CG-CTI, DeepFaith, Das et al., HunterAgent, Yun et al., MaLAware, volGPT, Sanna et al., TTPXHunter and LogPrécis.

## Q1. Full bibliographic data and venue type for every method

### Takeaway
The catalogue holds 20 methods: the 7 starting points (re-verified except MITREtrieval) and 13 new ones. By venue type:
- 1 IEEE Transactions paper: MITREtrieval.
- 5 journal papers: LLM-TIKG, AttacKG+, ForensicLLM, ProveRAG (IEEE Access) and RAGIntel (PeerJ CS).
- 4 flagship-conference papers: ALCE (EMNLP 2023), TechniqueRAG (ACL 2025 Findings), SoK TTP extraction (USENIX Security 2025) and OCR-APT (ACM CCS 2025).
- 4 other conference or workshop papers: Krašovec et al. (ARES 2025), AGIR (IEEE BigData 2023), Fayyazi et al. (ACSAC Workshops 2024) and Rajapaksha et al. (SECAI@ESORICS 2024).
- 6 preprints: Ng & Milani Fard (also a SecDev 2026 poster), H-TechniqueRAG, IntelEX, RAM, Cadet et al. and TraceRAG.

### Cited Findings

#### Master bibliographic table (S = starting point, N = new)

| ID | Short name | Authors (all if ≤5; first et al. if ≥6) | Year | Exact title | Venue, vol(issue), pages / article no. | DOI / arXiv | Venue type | Where confirmed |
|---|---|---|---|---|---|---|---|---|
| S1 | MITREtrieval | Huang, Y.-T., Vaitheeshwari, R., Chen, M.-C., et al. (11 authors) | 2024 | MITREtrieval: Retrieving MITRE Techniques From Unstructured Threat Reports by Fusion of Deep Learning and Ontology | IEEE Transactions on Network and Service Management 21(4), 4871–4886 (Aug 2024) | 10.1109/TNSM.2024.3401200 | IEEE Transactions | **Not re-verified S6** (the Crossref fetch was refused because the budget was exhausted). Carried over from S1 notes, which checked the [author PDF](https://speed.cs.nycu.edu.tw/~ydlin/papers/MITREtrieval_Retrieving_MITRE_Techniques_From_Unstructured_Threat_Reports_by_Fusion_of_Deep_Learning_and_Ontology.pdf) |
| S2 | LLM-TIKG | Hu, Y., Zou, F., Han, J., Sun, X., Wang, Y. | 2024 | LLM-TIKG: Threat intelligence knowledge graph construction utilizing large language model | Computers & Security 145, art. 103999 (print Oct 2024) | 10.1016/j.cose.2024.103999 | journal (Elsevier) | [Crossref](https://api.crossref.org/works/10.1016/j.cose.2024.103999) |
| S3 | AttacKG+ | Zhang, Y., Du, T., Ma, Y., et al. (8 authors; last Chang, E.-C.) | 2025 | AttacKG+: Boosting attack graph construction with Large Language Models | Computers & Security 150, art. 104220 (print Mar 2025) | 10.1016/j.cose.2024.104220; arXiv:2405.04753 | journal (Elsevier) | [Crossref](https://api.crossref.org/works/10.1016/j.cose.2024.104220); [arXiv](https://arxiv.org/abs/2405.04753) |
| S4 | ForensicLLM | Sharma, B., Ghawaly, J., McCleary, K., et al. (full author count not re-confirmed) | 2025 | ForensicLLM: A local large language model for digital forensics | Forensic Science International: Digital Investigation 52 (Suppl.), art. 301872 | 10.1016/j.fsidi.2025.301872 | journal | Paper content re-read in the [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/03/ForensicLLM-A-local-large-language-mod_2025_Forensic-Science-International-.pdf). DOI from the S1 notes' [Crossref](https://api.crossref.org/works/10.1016/j.fsidi.2025.301872) check |
| S5 | RAG-Explain-Malware | Ng, J., Milani Fard, A. | 2026 | Evaluating Retrieval-Augmented Generation for Explainable Malware Analysis | arXiv preprint. The repository README says: "Poster at ACM Secure Development Conference (SecDev), Montreal, Canada, 2026" | arXiv:2605.03140 (no DOI seen) | preprint (+ poster) | [arXiv HTML](https://arxiv.org/html/2605.03140v1); [GitHub README](https://github.com/nyit-vancouver/RAG-Explain-Malware) |
| S6 | Krašovec et al. | Krašovec, A., Steri, G., Karopoulos, G., Trapani, M. | 2025 | Large Language Models for Cyber Threat Intelligence: Extracting MITRE With LLMs | Availability, Reliability and Security – ARES 2025, LNCS 15995 (Springer, Cham). Pages not shown | 10.1007/978-3-032-00633-2_5 | other conference | [Springer](https://link.springer.com/chapter/10.1007/978-3-032-00633-2_5) |
| S7 | ALCE | Gao, T., Yen, H., Yu, J., Chen, D. | 2023 | Enabling Large Language Models to Generate Text with Citations | Proceedings of the 2023 Conference on Empirical Methods in Natural Language Processing, pp. 6465–6488 (ACL) | 10.18653/v1/2023.emnlp-main.398; arXiv:2305.14627 | flagship conference (NLP) | [Crossref](https://api.crossref.org/works/10.18653/v1/2023.emnlp-main.398); [arXiv](https://arxiv.org/abs/2305.14627) |
| N1 | TechniqueRAG | Lekssays, A., Shukla, U., Sencar, H.T., Parvez, M.R. | 2025 | TechniqueRAG: Retrieval Augmented Generation for Adversarial Technique Annotation in Cyber Threat Intelligence Text | Findings of the Association for Computational Linguistics: ACL 2025, pp. 20913–20926 | 10.18653/v1/2025.findings-acl.1076; arXiv:2505.11988 | flagship conference (Findings track) | [Crossref](https://api.crossref.org/works/10.18653/v1/2025.findings-acl.1076); [arXiv v2](https://arxiv.org/html/2505.11988v2) |
| N2 | H-TechniqueRAG | Morbiato, F., Keller, M., Nair, P., Romano, L. | 2026 | Hierarchical Retrieval Augmented Generation for Adversarial Technique Annotation in Cyber Threat Intelligence Text | arXiv (cs.CL), v1 only, 24 Mar 2026. No comments, journal-ref or code link | arXiv:2604.14166 | preprint | [arXiv abs](https://arxiv.org/abs/2604.14166) |
| N3 | TTP-LLM | Fayyazi, R., Taghdimi, R., Yang, S.J. | 2024 | Advancing TTP Analysis: Harnessing the Power of Large Language Models with Retrieval Augmented Generation | Proceedings – 2024 Annual Computer Security Applications Conference Workshops (ACSACW 2024), Honolulu, 9–13 Dec 2024, IEEE, pp. 255–261 | 10.1109/ACSACW65225.2024.00036; arXiv:2401.00280 | other conference (workshop) | [Gonzaga Pure](https://pure.gonzaga.edu/p/en/research-outputs/ldabd7jkhpzg-b9b54443-848f-467f-88a9-ef7d687ee4f3); [arXiv v3](https://arxiv.org/html/2401.00280v3) |
| N4 | SoK TTP extraction | Büchel, M., Paladini, T., Longari, S., et al. (14 authors; corresponding author van Ede, T.) | 2025 | SoK: Automated TTP Extraction from CTI Reports – Are We There Yet? | 34th USENIX Security Symposium (USENIX Security 25), Seattle, Aug 2025, pp. 4621–4641 (ISBN 978-1-939133-52-6) | No paper DOI shown on the USENIX page; artefact DOI 10.5281/zenodo.15608555 | flagship conference | [USENIX page](https://www.usenix.org/conference/usenixsecurity25/presentation/buechel); [PDF](https://www.usenix.org/system/files/usenixsecurity25-buechel.pdf) |
| N5 | IntelEX | Xu, M., Wang, H., Liu, J., et al. (8 authors) | 2024 | IntelEX: A LLM-driven Attack-level Threat Intelligence Extraction Framework | arXiv (cs.CR), v1 14 Dec 2024, "17 pages". No venue | arXiv:2412.10872 | preprint | [arXiv HTML](https://arxiv.org/html/2412.10872v1); [abs](https://export.arxiv.org/abs/2412.10872) |
| N6 | RAM | Wudali, P.N., Kravchik, M., Malul, E., et al. (6 authors) | 2025 | Rule-ATT&CK Mapper (RAM): Mapping SIEM Rules to TTPs Using LLMs | arXiv (cs.CR), v1 04 Feb 2025. No venue | arXiv:2502.02337 | preprint | [arXiv HTML](https://arxiv.org/html/2502.02337v1) |
| N7 | RAGIntel | Alhuzali, A. (sole author per Crossref) | 2025 | LLM-powered threat intelligence: a retrieval-augmented generation approach for cyber attack investigation | PeerJ Computer Science 11, e3371 (published 2025-11-14) | 10.7717/peerj-cs.3371 | journal | [Crossref](https://api.crossref.org/works/10.7717/peerj-cs.3371); [PeerJ](https://peerj.com/articles/cs-3371) |
| N8 | RAG-QA | Rajapaksha, S., Rani, R., Karafili, E. | 2024 | A RAG-Based Question-Answering Solution for Cyber-Attack Investigation and Attribution | Workshop on Security and Artificial Intelligence (SECAI) 2024 at the 29th European Symposium on Research in Computer Security (ESORICS), Springer. "In Press" at deposit (accepted 20 Jul 2024). LNCS volume, pages and DOI not shown | arXiv:2408.06272 | workshop | [Southampton ePrints](https://eprints.soton.ac.uk/493520); [arXiv HTML](https://arxiv.org/html/2408.06272v1) |
| N9 | ProveRAG | Fayyazi, R., Hoyos Trueba, S., Zuzak, M., Yang, S.J. | 2025 | ProveRAG: Provenance-Driven Vulnerability Analysis With Automated Retrieval-Augmented LLMs | IEEE Access 13, 212815–212826 (published 2 Dec 2025) | 10.1109/ACCESS.2025.3638251; arXiv:2410.17406 | journal (IEEE) | DOI and date: [arXiv v3](https://arxiv.org/html/2410.17406v3). Volume and pages from the authors' IEEE BibTeX in the [repo README](https://github.com/RezzFayyazi/ProveRAG). Crossref not checked |
| N10 | AGIR | Perrina, F., Marchiori, F., Conti, M., Verde, N.V. | 2023 | AGIR: Automating Cyber Threat Intelligence Reporting with Natural Language Generation | 2023 IEEE International Conference on Big Data (BigData), Sorrento, 15–18 Dec 2023, pp. 3053–3062 | 10.1109/bigdata59044.2023.10386116 (Crossref form); arXiv:2310.02655 | other conference | [Crossref query](https://api.crossref.org/works?query.bibliographic=AGIR+Automating+Cyber+Threat+Intelligence+Reporting+with+Natural+Language+Generation&rows=3&select=DOI,title,author,container-title,volume,issue,page,published,type); [TU Delft Pure](https://research.tudelft.nl/en/publications/agir-automating-cyber-threat-intelligence-reporting-with-natural-) |
| N11 | OCR-APT | Aly, A., Mansour, E., Youssef, A. | 2025 | OCR-APT: Reconstructing APT Stories from Audit Logs using Subgraph Anomaly Detection and LLMs | ACM SIGSAC CCS 2025 (arXiv v1 is "an extended version"). Pages not confirmed | 10.1145/3719027.3765219; arXiv:2510.15188 | flagship conference | [arXiv HTML](https://arxiv.org/html/2510.15188v1); [GitHub README/BibTeX](https://github.com/CoDS-GCS/OCR-APT) |
| N12 | RAG incident analysis | Cadet, X., Singh, A.V., Mamania, H., et al. (9 authors) | 2026 | Retrieval-Augmented LLMs for Security Incident Analysis | arXiv (cs.CR), v1 18 Mar 2026. No venue | arXiv:2603.18196 | preprint | [arXiv HTML](https://arxiv.org/html/2603.18196v1) |
| N13 | TraceRAG | Zhang, G., Wang, X., Sun, S., et al. (6 authors; corresponding author Xiong, Y.) | 2025 | TraceRAG: A LLM-Based Framework for Explainable Android Malware Detection and Behavior Analysis | arXiv (cs.SE), v1 10 Sep 2025. No venue | arXiv:2509.08865 | preprint | [arXiv HTML](https://arxiv.org/html/2509.08865v1) |

#### Other bibliographic facts
- The Crossref records for TechniqueRAG, ALCE, RAGIntel, LLM-TIKG and AttacKG+ have no update-to or relation entries, so no correction or retraction is recorded — [TechniqueRAG](https://api.crossref.org/works/10.18653/v1/2025.findings-acl.1076); [ALCE](https://api.crossref.org/works/10.18653/v1/2023.emnlp-main.398); [RAGIntel](https://api.crossref.org/works/10.7717/peerj-cs.3371); [LLM-TIKG](https://api.crossref.org/works/10.1016/j.cose.2024.103999); [AttacKG+](https://api.crossref.org/works/10.1016/j.cose.2024.104220)
- The AttacKG+ journal title ("…Boosting attack graph construction…") differs from the arXiv title ("AttacKG+: Boosting Attack Knowledge Graph Construction with Large Language Models", v1 8 May 2024, the only version) — [Crossref](https://api.crossref.org/works/10.1016/j.cose.2024.104220); [arXiv](https://arxiv.org/abs/2405.04753)
- The ACL Findings record for TechniqueRAG has no month or day (year 2025 only). The arXiv v2 (9 Aug 2025, CC BY 4.0) does not mention ACL — [Crossref](https://api.crossref.org/works/10.18653/v1/2025.findings-acl.1076); [arXiv v2](https://arxiv.org/html/2505.11988v2)
- RAGIntel: the PeerJ page shows the author only as "Alhuzali" (copyright line). The code repository owner is spelled "AbeerAlhuthali" — [PeerJ](https://peerj.com/articles/cs-3371); [Crossref](https://api.crossref.org/works/10.7717/peerj-cs.3371)
- IntelEX title conflict. A web-search result linking to arxiv.org/pdf/2412.10872 carried the title "ThreatPilot: Attack-Driven Threat Intelligence Extraction". The abs-page copy that was read lists only v1, titled IntelEX. Unresolved — [search-result URL](https://arxiv.org/pdf/2412.10872); [abs](https://export.arxiv.org/abs/2412.10872)
- Ng & Milani Fard: the arXiv HTML's ACM reference header is blank, and the README cites the work as `@misc` (arXiv) while noting the SecDev 2026 poster — [arXiv HTML](https://arxiv.org/html/2605.03140v1); [README](https://github.com/nyit-vancouver/RAG-Explain-Malware)
- OCR-APT: the README says the paper was "accepted at ACM CCS 2025" and lists Zenodo DOIs 10.5281/zenodo.17254415 and 10.5281/zenodo.17107271 for data and code — [README](https://github.com/CoDS-GCS/OCR-APT)
- Krašovec et al.: the Springer page lists editors B. Coppens, B. Volckaert, V. Naessens and B. De Sutter, and the copyright year 2025. Its "Published" field was blank — [Springer](https://link.springer.com/chapter/10.1007/978-3-032-00633-2_5)

### Inferences
- The strongest-venue comparators are as follows. For technique mapping: TechniqueRAG (ACL 2025 Findings) and the SoK (USENIX Security 2025, which re-evaluates RAG with an open 8B model). For evidence-to-narrative generation: OCR-APT (CCS 2025). For cited answers with a local 8B model in a forensic venue: ForensicLLM (FSI:DI).
- Several numbers below come from arXiv versions (TechniqueRAG v2, AttacKG+ v1, ProveRAG v3, OCR-APT v1). Check them against the proceedings or journal PDFs before citing them as the published values.

### Gaps
- MITREtrieval: the bibliographic record was not re-opened (the search time was exhausted when the Crossref call was made). The values are those verified in the S1 notes.
- ForensicLLM: the full author list and author count were not re-confirmed S6. Only the first three names are carried over.
- ProveRAG: volume 13 and pages 212815–212826 come only from the authors' BibTeX. Crossref was not checked.
- Rajapaksha et al.: the final Springer LNCS volume, pages and DOI were not found (the ePrints record said "In Press").
- OCR-APT (CCS 2025) and Krašovec et al. (ARES 2025): page ranges were not confirmed.
- SCIE/Scopus indexing of Computers & Security, FSI:DI, IEEE Access, PeerJ CS and IEEE TNSM was not checked at S6.

## Q2. Task, retrieval corpus, retriever, generator, and how citations are produced and checked

### Takeaway
Most methods use dense retrieval. TechniqueRAG uses BM25, ALCE uses BM25 for ELI5, and RAGIntel alone is hybrid (BM25 plus dense). Most use hosted generators. Open 7–8B generators appear in these methods:
- TechniqueRAG: Ministral-8B, LoRA.
- ForensicLLM: Llama-3.1-8B, QLoRA.
- LLM-TIKG: Llama2-7B, LoRA (per a secondary source).
- SoK: Llama3.1-8B.
- Rajapaksha et al.: Mistral-7B.
- ProveRAG: a Llama-3.1-8B variant.
- RAM: Granite-3.0-8B, Mistral-7B and Qwen-2.5-7B.
- Cadet et al.: Foundation-Sec-8B.
- OCR-APT: Llama3-8B, in the README experiment.

Only ALCE checks citations automatically with a fixed NLI model (TRUE, T5-11B). ForensicLLM checks citation attribution with a GPT-4o judge. ProveRAG checks its own answers by LLM self-critique, with quoted provenance scored by ROUGE-L and cosine similarity. Ng & Milani Fard and Cadet et al. ask for evidence citations but do not check them. The CTI technique mappers output IDs from a retrieved candidate set and cite nothing.

### Cited Findings

#### Method-design table

| ID | Task | Input evidence | Corpus retrieved from | Retriever | Generator(s) (size; open/hosted) | How citations/references are produced | How they are checked | Source |
|---|---|---|---|---|---|---|---|---|
| S1 MITREtrieval | Multi-label ATT&CK technique identification from CTI reports | CTI report text (724 reports) | COMAT ATT&CK ontology fused by voting with a sentence-level BERT classifier (no LLM generation) | n/a (classifier + ontology) | BERT (not generative) | none | n/a | S1 notes, from the [author PDF](https://speed.cs.nycu.edu.tw/~ydlin/papers/MITREtrieval_Retrieving_MITRE_Techniques_From_Unstructured_Threat_Reports_by_Fusion_of_Deep_Learning_and_Ontology.pdf) (not re-opened) |
| S2 LLM-TIKG | Topic classification, joint entity–relation extraction and TTP classification into a Neo4j KG | 12,542 CTI reports collected, 9,681 used | none: GPT-3.5 few-shot annotation followed by LoRA instruction tuning (no RAG) | n/a | Llama2-7B with LoRA (r=8, lr 1e-4, ≤10 epochs); GPT-3.5 for annotation | none | Semantic-conflict filtering of hallucinated entities during annotation | Secondary Chinese summary only: [secrss.com](https://www.secrss.com/articles/82706) |
| S3 AttacKG+ | Rewriter → parser → identifier → summarizer; temporal attack KG with TTP labels | 500 CTI reports (Cisco Talos, Microsoft Security Intelligence, others); 15 with manual ground truth | No retriever. Per-tactic ATT&CK technique numbers, names and examples are placed in the prompt (234 techniques, 14 tactics) | none | "the APIs of several commercial LLMs (such as GLM-4)"; sizes not given | Triplets carry a "context paragraph" aligned to text position | none automatic | [arXiv HTML v1](https://arxiv.org/html/2405.04753v1) |
| S4 ForensicLLM | DF knowledge Q&A with source attribution | 1,082 papers (FSI:DI and Digital Investigation) + 1,390 Artifact Genome Project artefacts; ~2,000-character chunks (chunks under 600 characters dropped) | Same corpus, in ChromaDB | Dense only: UAE-Large-V1 embeddings, top-10 chunks | LLaMA-3.1-8B, 4-bit QLoRA (rank 32, alpha 32), fine-tuned with RAFT on ~10k GPT-4-Turbo Q&A; one RTX 4090 | Trailing line: "This answer may include information from the following academic article: Title: … Authors: …" | GPT-4o judge compares the cited title/authors with the retrieved context; random manual checks | [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/03/ForensicLLM-A-local-large-language-mod_2025_Forensic-Science-International-.pdf) |
| S5 Ng & Milani Fard | Explain malware behaviour from structured VirusTotal reports (API calls, registry operations) | 1,702 VirusTotal reports "derived from the MalGPT corpus" | 26 documents: MITRE ATT&CK (Enterprise, ICS, Mobile), MalGPT/CISA-MITRE mapping guidance, VirusTotal documentation, malware intelligence (family taxonomies, CVE records); 1,024-token chunks, 100-token overlap; LlamaIndex + ChromaDB | Dense only: all-MiniLM-L6-v2 vs OpenAI text-embedding-3-large; top-k with a 0.5 similarity threshold (k not stated) | GPT OSS (21B), DeepSeek-R1 (671B), GPT-5.1 (reference), all via OpenRouter | The system prompt requires "evidence bullets with JSON citations" and a raw evidence appendix | No citation or accuracy check described | [arXiv HTML](https://arxiv.org/html/2605.03140v1) |
| S6 Krašovec et al. | LLM-only filtering of candidate ATT&CK techniques per CTI sentence, then classification | One FIN6 report (Orbinato et al. repository; 4 analysts, consensus labels); TRAM (12,945 sentences, 9,915 after discarding unlabelled) | **No RAG and no embeddings**: prompting only | none | Mixtral 8x7B, Llama 3.3 70B and GPT-4o compared on 100 TRAM samples; Llama was best and used throughout, on the authors' internal LLM infrastructure | none | n/a | [Springer](https://link.springer.com/chapter/10.1007/978-3-032-00633-2_5) |
| S7 ALCE | Long-form QA with in-line citations (benchmark + baselines) | ASQA, QAMPARI, ELI5 | Top-100 DPR/GTR results (ASQA, QAMPARI) from a Wikipedia snapshot; top-100 BM25 (ELI5, Sphere/Common Crawl index) | GTR/DPR (dense) or BM25; optional post-hoc citation with GTR-large | ChatGPT, GPT-4, LLaMA-family open models (best open: LLaMA-2-70B-Chat) | Per-statement citations of retrieved passages | Automatic **citation recall** (statement supported by the concatenated cited passages) and **citation precision** (each citation needed). Judged by the TRUE NLI model (T5-11B; `AUTOAIS_MODEL="google/t5_xxl_true_nli_mixture"` in `eval.py`) | [arXiv PDF](https://arxiv.org/pdf/2305.14627); [README](https://github.com/princeton-nlp/ALCE); [eval.py](https://raw.githubusercontent.com/princeton-nlp/ALCE/main/eval.py) |
| N1 TechniqueRAG | Map CTI text to ATT&CK technique/sub-technique IDs | TRAM (4,797 texts), Procedures (11,723), Expert (695; multi-label, ~1.84 labels/text) | The paired **training set** (text → technique), not ATT&CK pages | Off-the-shelf BM25 (top-K=40) → zero-shot re-ranking by frozen DeepSeek v3 (temp 0, sliding window of 40, overlap 20) → k=3 exemplars to the generator | Ministral-8B-Instruct-2410, LoRA via LLaMA-Factory (lr 1e-4, rank 8, alpha 4); temp 0.7, top-p 0.1, 2,048-token context. Open weights. The README serves it through a local vLLM OpenAI-compatible endpoint | No passage citations; the generator is "constrained to generate outputs from the re-ranked candidate set" | Exemplars "help to reduce hallucination"; no separate verifier | [arXiv v2](https://arxiv.org/html/2505.11988v2); [README](https://github.com/qcri/TechniqueRAG) |
| N2 H-TechniqueRAG | Same task. Retrieves tactics first, then techniques within them; tactic-aware re-ranker; hierarchy-constrained context | "three" CTI datasets (unnamed in the abstract) | not stated in the abstract | Hierarchical (tactic → technique) | not stated in the abstract | not stated | not stated | [arXiv abs](https://arxiv.org/abs/2604.14166) |
| N3 TTP-LLM | Predict ATT&CK **tactic(s)** (14, multi-label) for procedure descriptions | 9,532 enterprise procedure descriptions (ATT&CK v14.1, "as of Oct. 31, 2023") | ATT&CK procedure pages (URLs) chunked to 8,000 characters with 500 overlap | FAISS top-3 similar procedures → their URLs → OpenAI embeddings, top-3 chunks. Variants: prompt-only; "reference URL" (oracle); "relevant procedures" (realistic) | GPT-3.5-turbo-1106 (temp 0, seed 1106) vs fine-tuned RoBERTa-base and SecureBERT | none (labels only) | Keyword post-processing of tactic names | [arXiv v3](https://arxiv.org/html/2401.00280v3) |
| N4 SoK TTP extraction | Unified re-evaluation of more than 40 TTP-extraction approaches (NER, classifiers, embedders, generative LLMs) | TRAM2 (150 reports, 19,011 sentences, 50 techniques/sub-techniques); AnnoCTR (120 reports, 4,491 sentences, 133 techniques/sub-techniques); open-set up to all 637 ATT&CK techniques | ATT&CK entries | RAG with a Qwen2-Instruct 7B embedder, top-5 ATT&CK entries; few-shot prompting (FSP) with 5 random examples; SFT variants | Llama3.1-Instruct 8B (open). GPT-4o and Llama3.3-70B said to give "similar results" (Appendix B, not read) | none (labels) | n/a | [USENIX PDF](https://www.usenix.org/system/files/usenixsecurity25-buechel.pdf) |
| N5 IntelEX | Attack-level TTP extraction, procedure generation, detection-rule generation | 1,769 Cisco Talos reports; 16 public reports (5 DARPA TC + 11 campaign) labelled by SOC staff, giving 171 calibrated techniques | Vector DB of ATT&CK technique descriptions ("14 tactics and 253 techniques", elsewhere "235"); 677 ATT&CK procedures with GraphRAG global search | Dense: text-embedding-ada-002, cosine, K=3 | GPT-4o-mini (recommended) and GPT-4o, temp 0, hosted. A separate, context-isolated LLM judge (model not visible) | Technique list in JSON; "contextual reasons" mentioned | LLM-as-a-judge checks each candidate against the full report and the technique descriptions | [arXiv HTML](https://arxiv.org/html/2412.10872v1) |
| N6 RAM | Map Splunk SIEM rules to ATT&CK techniques/sub-techniques | 360 endpoint rules from Splunk Security Content (created or modified on or after Nov 2024); the dataset's own ATT&CK labels as ground truth | Web search (ReAct agent) + agentic RAG over ATT&CK data components and mitigations (vector DB, ChromaDB as example) | Top-5 documents per query (embedding model not stated); technique recommendation with fixed k=11 or dynamic-k (confidence ≥0.8) | Hosted: GPT-4-Turbo, GPT-4o, GPT-4o-mini. Local: IBM Granite-3.0-8B, Mistral-7B, Qwen-2.5-7B (unquantised, one RTX 4090) | Chain-of-thought reasoning with a confidence score | none | [arXiv HTML](https://arxiv.org/html/2502.02337v1) |
| N7 RAGIntel | Attack investigation Q&A: CTI-ATE (technique extraction), CTI-TAA (actor/malware attribution), CTI-ATTACK (description → technique ID) | CTIBench subsets (60 and 50 queries) and CTI-ATTACK (229 descriptions) | MITRE ATT&CK HTML (203 enterprise techniques + 453 sub-techniques, mobile, ICS, groups, campaigns, software, mitigations); parent chunks of 2,000 characters and child chunks of 500 | **Hybrid** BM25 + dense (nomic-embed-text-v1.5, FAISS); dedupe by content hash; FlashrankRerank 10 → 3 | GPT-4o mini and GPT-3.5 turbo (hosted); BART-base and Flan-T5-small (open); temp 0, zero-shot | Returns retrieved contexts with responses; citation production not described | RAGAS metrics only | [PeerJ](https://peerj.com/articles/cs-3371) |
| N8 RAG-QA | Analyst Q&A for attack investigation and attribution | AttackER dataset: 202 long texts (Mandiant, Malwarebytes, Talos, MITRE, Securelist, Trend Micro, plus about 60 more) | Same, in a FAISS store (chunk size not given) | Dense (embedding model not named), cosine, top-k (k not given) | Mistral-7B (main); Llama-2-7b-chat and Zephyr-7b-alpha as alternatives, via the Hugging Face API through LangChain | Each answer shows question category, retrieved context, answer and "sources" (format not specified) | RAGAS; no citation verification | [arXiv HTML](https://arxiv.org/html/2408.06272v1) |
| N9 ProveRAG | Exploitation and mitigation analysis for CVEs, with self-critique | 482 CVEs from 2024 (to 25 July), CVSS ≥ 9.0 with a direct CWE mapping | NVD, CWE, hyperlinks from NVD entries (vendor advisories); + Aqua Vulnerability DB in the best setting | LLM "summarizing" retriever (relevance check + summary, no chunking); baseline "chunking" (15,000-character chunks, top-10, embedding model not named) | GPT-4o-mini (hosted) and Llama-3.1-8B (open, local on an RTX 3060 with 12 GB). The same model acts as retriever, generator and evaluator | The evaluator outputs a label (TP / FP = hallucination / FN = omission), a rationale, and **quoted provenance segments** from raw chunks (top-10 chunks) | Self-critique by the same LLM; provenance quality scored by ROUGE-L and cosine similarity (multi-qa-mpnet-base-dot-v1); manual review of TPs | [arXiv v3](https://arxiv.org/html/2410.17406v3) |
| N10 AGIR | Generate CTI reports from formal entity graphs | Formal CTI entity graphs (the page read says "formal entity graphs"; the graph format was not confirmed) | none (template-based generation from the graph, then LLM rewriting; two stages) | n/a | ChatGPT (LLM stage) | Report text derived from graph entities (template stage) | Recall of graph facts; hallucination assessed (summary below) | [TU Delft Pure](https://research.tudelft.nl/en/publications/agir-automating-cyber-threat-intelligence-reporting-with-natural-) |
| N11 OCR-APT | APT detection on provenance graphs (one-class GNN, anomalous subgraphs) + LLM attack-story reports | Audit logs as RDF provenance graphs: DARPA TC3 (CADETS, TRACE, THEIA), DARPA OpTC, NODLINK | Serialised subgraph logs and generated reports in vector stores (LlamaIndex `VectorStoreIndex`) | Dense: OpenAI text-embedding-3-large (default); `SIM_TOP_K=1` in code | GPT-4o-mini, temp 0 (paper and code default). The code also supports Ollama and DeepSeek. README: local "LLAMA3 (8B parameters)" experiment | Multi-stage prompting over serialised subgraph logs, which keep subject, object, action and timestamp. Whether sentences carry explicit node or event IDs was not confirmed | IOCs not found in the source are filtered out; an LLM-as-judge selects critical IOCs; validation between stages | [arXiv HTML](https://arxiv.org/html/2510.15188v1); [investigator code](https://raw.githubusercontent.com/CoDS-GCS/OCR-APT/main/src/ocrapt_llm_investigator.py); [README](https://github.com/CoDS-GCS/OCR-APT) |
| N12 Cadet et al. | SIEM incident analysis (malware cases + an Active Directory attack timeline) | Security Onion logs (Suricata, Zeek conn/HTTP/DNS, Kerberos, Windows events 4662, 4886, 4887, 4768, 4769); 3,694 / 1,044 / 774 / 5,701 logs in 4 malware cases; private AD red-team data | IOC query aggregations from a query library that also holds the ATT&CK mapping (not ATT&CK text) | Dense: all-mpnet-base-v2, FAISS cosine, k=7 by default | Claude Sonnet 4, DeepSeek V3, GPT-4, GPT-4o, GPT-5-mini, GPT-5.2 (hosted); Llama 3.1 70B via Ollama and Cisco Foundation-Sec-8B (local) | Responses are asked to cite specific evidence and attribute findings to source files | No formal citation check. References validated by two analysts (Wireshark, Kibana) | [arXiv HTML](https://arxiv.org/html/2603.18196v1) |
| N13 TraceRAG | Explainable Android malware detection + behaviour reports | 100 AndroZoo apps (70 malicious, 30 benign by AndroZoo labels) | Per-app vector DB (Weaviate) of method-level code snippets with LLM-written descriptions + method/class metadata | Dense: text-embedding-ada-002, top-5 + an LLM relevance reviewer | OpenAI o3-mini for all modules (hosted) | Reports list code snippets, fully qualified code paths and call chains | LLM reviewers (relevance, collision, query); manual verification of disagreements; expert feedback. No automated faithfulness metric | [arXiv HTML](https://arxiv.org/html/2509.08865v1); [README](https://github.com/yanhaixiong/TraceRAG) |

### Inferences
- Two separate design patterns appear, and no catalogued method combines them over host evidence:
  - **Constrained label selection** from retrieved candidates: TechniqueRAG, IntelEX, RAM, Fayyazi et al., Krašovec et al.
  - **Free text with source citations**: ALCE, ForensicLLM, ProveRAG, Ng & Milani Fard, Cadet et al., TraceRAG, AGIR, OCR-APT.

  A narrator that cites evidence facts *and* ATT&CK v20.1 technique IDs would combine the two. This is a defensible point of novelty, but it is inferred from absence in this catalogue.
- Only three methods check citations at all: ALCE (NLI), ForensicLLM (LLM judge on title/authors) and ProveRAG (same-LLM self-critique with quoted spans). Only ALCE's check uses a model independent of the generator. This makes ALCE's metrics the natural reproducible citation-quality yardstick.
- The inputs closest to the target's evidence are Ng & Milani Fard (structured VirusTotal fields), Cadet et al. (Windows authentication and Kerberos event IDs inside SIEM logs), RAM (SIEM detection logic), OCR-APT (provenance subgraphs) and AGIR (formal entity graphs). All other methods consume prose CTI.

### Gaps
- H-TechniqueRAG's retriever, generator and datasets are not named in the abstract, and the full text was not read.
- AGIR's retrieval or grounding mechanism beyond "template + LLM" and its exact hallucination procedure were not read (only the TU Delft abstract page).
- OCR-APT: it was not confirmed whether report sentences carry explicit evidence (node/event) IDs.
- IntelEX: the judge model's name was not visible in the fetched portion.
- LLM-TIKG: design details come from a secondary blog summary, not the publisher's page.

## Q3. Every quantitative result (exact values with conditions)

### Takeaway
On CTI text, the best fine-tuned open-8B RAG system reaches technique-level F1 of 74.02 (TRAM), 91.09 (Procedures) and 50.19 (Expert) (TechniqueRAG). An untuned Ministral-8B scores 11.50–12.36 on the same sets, and 38.81–65.34 with plain RAG. The SoK finds RAG adds only about 5 F1 points to Llama3.1-8B, and that SFT beats RAG.

Citation and faithfulness numbers are sparse and low where measured:
- ALCE: ChatGPT citation recall/precision 73.6/72.5 on ASQA but 51.1/50.0 on ELI5.
- ForensicLLM: 86.6% correct attribution, with 300/2,244 citations unmatched.
- RAGAS faithfulness: 0.036–0.345 in RAGIntel and 0.56–0.62 in Rajapaksha et al.
- ProveRAG: its own critique gives 95%/80% true positives (exploitation/mitigation) with GPT-4o-mini, but 69%/74% with Llama-3.1-8B.

### Cited Findings

**S1 MITREtrieval** (not re-opened; from S1 notes)
- Multi-label technique identification: F2 = 58%, 62% and 69% at 113, 46 and 23 techniques respectively, on 724 CTI reports. No F1, precision or recall is reported in the abstract — [author PDF](https://speed.cs.nycu.edu.tw/~ydlin/papers/MITREtrieval_Retrieving_MITRE_Techniques_From_Unstructured_Threat_Reports_by_Fusion_of_Deep_Learning_and_Ontology.pdf)

**S2 LLM-TIKG** (secondary source only: Chinese blog summary, 2025-09-03; tables are images; verify against the paper)
- NER: BERT-CRF F1 68.61%. GPT-4 F1 86.33%, recall 94.73%. LLaMA-1600 precision 87.88% (no recall or F1 in the text) — [secrss.com](https://www.secrss.com/articles/82706)
- TTP classification:
  - TTPDrill: accuracy 10.23%, F1 11.05%.
  - Tram: recall 99.49%, accuracy 23.83% (50 predefined techniques only).
  - LLaMA-Tec (technique level): accuracy 97.47%, F1 98.21%.
  - LLaMA-SubTec (595 classes): F1 87.50%.

  The same summary elsewhere gives TTP accuracy as 96.53%, which is a conflict — [secrss.com](https://www.secrss.com/articles/82706)
- Annotation cost reportedly down 83.6%, with 92.4% annotation accuracy. KG size: 50,745 entities and 64,948 relations — [secrss.com](https://www.secrss.com/articles/82706)

**S3 AttacKG+** (arXiv v1, 15 manually labelled reports, Table 1; P / R / F1)
- Entities: EXTRACTOR 0.046 / 0.034 / 0.039; AttacKG+ 0.668 / 0.732 / 0.698 — [arXiv HTML](https://arxiv.org/html/2405.04753v1)
- Relations: EXTRACTOR 0.221 / 0.472 / 0.301; AttacKG+ 0.601 / 0.647 / 0.623 — [arXiv HTML](https://arxiv.org/html/2405.04753v1)
- Techniques: AttacKG 0.179 / 0.458 / 0.258; AttacKG+ 0.545 / 0.588 / 0.566 — [arXiv HTML](https://arxiv.org/html/2405.04753v1)
- Rewriter: 14 of 15 reports reached "Level-4" delineation accuracy (>90%). Corpus totals: 7,305 technique, 20,350 entity and 10,175 relation instances (14.61 techniques per report). No confidence intervals or significance tests — [arXiv HTML](https://arxiv.org/html/2405.04753v1)

**S4 ForensicLLM** (test set of 2,244)

| Model | BERTScore P | BERTScore R | BERTScore F1 | BGE-M3 cosine | G-Eval overall |
|---|---|---|---|---|---|
| LLaMA-3.1-8B | 0.8929 | 0.8817 | 0.8872 | 0.8623 | 2.3787 |
| LLaMA-3.1-8B + RAG | 0.8841 | 0.9010 | 0.8923 | 0.8805 | 2.6329 |
| ForensicLLM | 0.9215 | 0.9250 | 0.9232 | 0.9091 | 2.7544 |

Source: [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/03/ForensicLLM-A-local-large-language-mod_2025_Forensic-Science-International-.pdf).

- Citations: 2,243 of 2,244 responses carried one. 1,823 (81.2%) matched title and authors, 119 matched authors only, 1 matched title only, and 300 did not match. Overall correct attribution was 86.6% — [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/03/ForensicLLM-A-local-large-language-mod_2025_Forensic-Science-International-.pdf)
- User study: 32 participants, 157 of 180 prompts kept. Weighted scores for usefulness / correctness / relevance / citation / improved understanding:
  - Base: −5 / 17 / 31 / −23 / −27
  - RAG: 86 / 69 / 97 / 53 / 52
  - ForensicLLM: 84 / 83 / 108 / 51 / 45

  Experience effects were significant for relevance (p = 0.026), citation (p = 0.038) and understanding (p = 0.021) — [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/03/ForensicLLM-A-local-large-language-mod_2025_Forensic-Science-International-.pdf)

**S5 Ng & Milani Fard** (BERTScore of explanations against GPT-5.1 without RAG as the reference; this is the only metric reported)

| Model | No retrieval | all-MiniLM-L6-v2 | text-embedding-3-large |
|---|---|---|---|
| GPT OSS (21B) | 0.8407 | 0.8184 | 0.8493 |
| DeepSeek-R1 (671B) | 0.8617 | 0.8583 | 0.8582 |
| GPT-5.1 | 1.0000 (the reference itself) | 0.8778 | 0.9047 |

Source: [arXiv HTML](https://arxiv.org/html/2605.03140v1).

- Not reported: faithfulness, citation accuracy, hallucination rate, ATT&CK-mapping metrics and human ratings. The authors note: "Retrieval thresholds were intentionally permissive to expose potential distractions." — [arXiv HTML](https://arxiv.org/html/2605.03140v1)

**S6 Krašovec et al.**
- Single-report filtering: on average 8.34 techniques remain (24.34× reduction), with 94.29% coverage — [Springer](https://link.springer.com/chapter/10.1007/978-3-032-00633-2_5)
- TRAM filtering: 33.28× reduction, 84.84% coverage — [Springer](https://link.springer.com/chapter/10.1007/978-3-032-00633-2_5)
- Classification: on the report, ACC 11.43% and TOP3 48.57%; on TRAM, ACC 29.08% and TOP3 63.87% — [Springer](https://link.springer.com/chapter/10.1007/978-3-032-00633-2_5)
- Internal conflict: the conclusion says about 97% of techniques were filtered and 6.10 remained on average. This does not match 8.34 and 24.34× — [Springer](https://link.springer.com/chapter/10.1007/978-3-032-00633-2_5)

**S7 ALCE** (fluency MAUVE / correctness / citation recall / citation precision)
- ChatGPT VANILLA (5 passages):
  - ASQA: 66.6 / 40.4 (EM recall) / 73.6 / 72.5
  - QAMPARI: recall-5 20.8, precision 20.8; citation recall 20.5, precision 20.9
  - ELI5: 57.2 / 12.0 (claim recall) / 51.1 / 50.0

  Source: [arXiv PDF](https://arxiv.org/pdf/2305.14627).
- LLaMA-2-70B-Chat (best open model, 5 passages):
  - ASQA: 88.3 / 41.5 / 62.9 / 61.3
  - QAMPARI: recall-5 21.8, precision 18.4; citation recall 15.1, precision 15.6
  - ELI5: 38.6 / 12.8 / 38.3 / 37.9

  Source: [arXiv PDF](https://arxiv.org/pdf/2305.14627).
- Agreement of the automatic metrics with humans: Cohen's κ 0.698 for citation recall and 0.525 for citation precision. The metrics match human labels 85.1% (recall) and 77.6% (precision) of the time — [arXiv PDF](https://arxiv.org/pdf/2305.14627)
- On ELI5, "around 50% generations of our ChatGPT and GPT-4 baselines are not fully supported by the cited passages". The abstract says even the best models "lack complete citation support 50% of the time" — [arXiv PDF](https://arxiv.org/pdf/2305.14627); [arXiv abs](https://arxiv.org/abs/2305.14627)

**N1 TechniqueRAG** (arXiv v2; P / R / F1 in %; datasets in the order TRAM | Procedures | Expert)

Technique level:

| System | TRAM | Procedures | Expert |
|---|---|---|---|
| **TechniqueRAG** | 76.00/72.14/74.02 | 91.11/91.06/91.09 | 75.16/37.67/50.19 |
| Ministral 8B (RAG) | 51.88/57.61/54.60 | 61.40/69.81/65.34 | 43.21/35.23/38.81 |
| Ministral 8B | 7.68/31.71/12.36 | 7.07/30.79/11.50 | 8.47/19.63/11.84 |
| Ministral 8B w/ CoT+Ref | 14.94/26.21/19.03 | 16.58/29.29/21.17 | 16.88/17.17/17.02 |
| GPT-4o | 38.28/49.98/43.35 | 51.42/64.04/57.04 | 20.91/32.96/25.59 |
| GPT-4o w/ CoT+Ref | 43.52/67.20/52.83 | 51.84/78.47/62.43 | 38.19/48.67/42.80 |
| GPT-4(o) (RAG) | 55.50/70.64/62.16 | 71.34/88.06/78.82 | 47.49/55.76/51.30 |
| DeepSeek v3 | 43.74/65.69/52.51 | 50.87/78.13/61.62 | 40.17/46.89/43.27 |
| DeepSeek v3 (RAG) | 54.59/77.36/64.01 | 66.43/91.57/77.00 | 40.94/60.86/48.95 |
| IntelEx (TechniqueRAG's re-implementation) | 60.67/70.71/65.31 | 61.13/75.07/67.39 | 48.03/41.88/44.74 |
| BM25 | 67.86/64.74/66.26 | 32.54/32.48/32.51 | N/A |
| RankGPT | 61.93/58.56/60.20 | 59.40/59.33/59.37 | — |
| "Our Re-Ranker" | 64.69/61.43/63.02 | 85.46/85.29/85.37 | — |
| NCE | 90.30/78.90/84.22 | 84.10/80.60/82.31 | — |
| Text2TTP | 51.59/21.36/30.22 | 74.76/74.65/74.70 | — |

Source: [arXiv v2](https://arxiv.org/html/2505.11988v2). On TRAM the NCE baseline (F1 84.22) beats TechniqueRAG (74.02).

- Sub-technique level:
  - TechniqueRAG: 72.69/68.74/70.66 | 91.11/88.09/88.11 | 70.06/30.21/42.22
  - Ministral 8B (RAG): 34.94/40.86/37.67 | 53.41/63.75/58.12 | 32.90/28.24/30.39
  - IntelEx: 53.09/63.33/57.76 | 53.07/67.77/59.53 | 43.55/33.52/37.88
  - GPT-4o: 27.62/36.34/31.38 | 42.42/55.04/47.91 | 16.69/24.26/19.77
  - NCE: 77.00/65.80/70.96 | 75.70/71.88/73.74 | —

  Source: [arXiv v2](https://arxiv.org/html/2505.11988v2).
- Re-ranker alone (Expert, sub-technique): top-1 P/R/F1 66.9/29.0/40.5; top-3 47.1/54.2/50.4 — [arXiv v2](https://arxiv.org/html/2505.11988v2)
- Stated weaknesses: it "rarely assigned more than two technique labels". "only 47 out of 203 techniques (23.2%) have more than 50 training samples". The tables label the same baseline both "GPT-4 (RAG)" and "GPT4o (RAG)". TRAM has 198 unique labels in §5.1 but 193 in Table 6 — [arXiv v2](https://arxiv.org/html/2505.11988v2)

**N2 H-TechniqueRAG** (abstract only; paraphrased by the web reader)
- Candidate search space reduced by 77.5%. F1 +3.8% over TechniqueRAG, inference latency −62.4% and LLM API calls −60%, across three unnamed CTI datasets. No P/R values — [arXiv abs](https://arxiv.org/abs/2604.14166)

**N3 TTP-LLM** (14 tactics, samples-average metrics)
- F1: RoBERTa-SFT 0.41; SecureBERT-SFT 0.54; GPT-3.5 prompt-only 0.60; GPT-3.5 RAG with relevant procedures 0.68; GPT-3.5 RAG with reference URL (oracle) 0.95 — [arXiv v3](https://arxiv.org/html/2401.00280v3)
- P / R / F1:
  - GPT-3.5, matched URLs (4,635 labels): 0.85 / 0.95 / 0.88
  - GPT-3.5, unmatched URLs (6,317 labels): 0.47 / 0.65 / 0.52
  - SecureBERT-SFT (10,952 labels): 0.55 / 0.54 / 0.54

  Source: [arXiv v3](https://arxiv.org/html/2401.00280v3).
- The generic-prompt comparison is qualitative, on 20 procedures — [arXiv v3](https://arxiv.org/html/2401.00280v3)

**N4 SoK TTP extraction** (Llama3.1-8B; F1 / P / R in %)
- Sentence-level generative results (Table 9):

  | Setting | AnnoCTR | TRAM2 |
  |---|---|---|
  | Raw | 30.3/24.4/50.8 | 49.2/39.6/65.1 |
  | FSP | 26.4/34.1/24.5 | 46.2/47.5/44.9 |
  | **RAG** | 35.9/32.7/53.1 | 54.1/45.5/66.8 |
  | RAG+FSP | 34.6/33.3/39.3 | 53.2/48.5/65.5 |
  | SFT Raw | 55.3/50.8/60.7 | 72.5/66.3/80.0 |
  | SFT RAG | 47.6/48.7/54.9 | 65.5/57.6/76.0 |

  Source: [USENIX PDF](https://www.usenix.org/system/files/usenixsecurity25-buechel.pdf).
- TRAM2 with augmented data: Raw 71.8/70.7/72.9; RAG 68.0/78.0/60.3; FSP+RAG 69.9/81.0/61.5 — [USENIX PDF](https://www.usenix.org/system/files/usenixsecurity25-buechel.pdf)
- Document level: AnnoCTR Raw 26.7, RAG 27.4 (F1); TRAM2 Raw 34.2, RAG 30.9 (F1) — [USENIX PDF](https://www.usenix.org/system/files/usenixsecurity25-buechel.pdf)
- Best non-generative systems:
  - RoBERTa-Large classifier on TRAM2: 70.55/77.59/68.39; 71.41/72.76/74.53 with OOD augmentation.
  - CySecBERT on AnnoCTR: 62.75/60.75/67.86.
  - NER pipeline on TRAM2: P 65.42, R 57.83, F1 61.39.

  Source: [USENIX PDF](https://www.usenix.org/system/files/usenixsecurity25-buechel.pdf).
- Findings: top-50 techniques reach "a precision of around 80% for a recall of around 66%". "traditional NLP approaches still notably outperform modern embedder-based and generative NLP approaches" — [USENIX PDF](https://www.usenix.org/system/files/usenixsecurity25-buechel.pdf)

**N5 IntelEX** (16 calibrated reports, 171 techniques)
- Technique identification P / R / F1:
  - IntelEX (GPT-4o-mini): 0.818 [0.625, 1] / 0.767 [0.571, 0.920] / 0.792 [0.625, 0.902]
  - IntelEX (GPT-4o): 0.696 / 0.756 / 0.724
  - AttacKG: 0.313 / 0.366 / 0.338

  Source: [arXiv HTML](https://arxiv.org/html/2412.10872v1).
- Detection rules: F1 "up to 0.929" (Splunk). Procedures: 83.48% judged complete and useful by two analysts. 3,591 techniques identified across 1,769 Talos reports — [arXiv HTML](https://arxiv.org/html/2412.10872v1)
- The abstract's "1.34x" improvement over AttacKG does not match the F1 ratio (0.792/0.338 ≈ 2.34). It probably means "134% higher"; check before citing — [arXiv HTML](https://arxiv.org/html/2412.10872v1)

**N6 RAM** (360 Splunk endpoint rules; AR (WAR) / AP (WAP))
- With RAM:

  | Model | AR (WAR) | AP (WAP) |
  |---|---|---|
  | GPT-4-Turbo | 0.75 (0.724) | 0.52 (0.51) |
  | GPT-4o | 0.71 (0.69) | 0.49 (0.47) |
  | GPT-4o-mini | 0.38 (0.36) | 0.29 (0.275) |
  | IBM Granite-3.0-8B | 0.34 (0.31) | 0.28 (0.24) |
  | Mistral-7B | 0.12 (0.09) | 0.08 (0.05) |
  | Qwen-2.5-7B | 0.23 (0.19) | 0.16 (0.15) |

  Source: [arXiv HTML](https://arxiv.org/html/2502.02337v1).
- Baselines: zero-shot GPT-4-Turbo 0.46 (0.43) / 0.31 (0.30); BERT 0.68 (0.65) / 0.39 (0.38); CodeBERT 0.65 (0.63) / 0.47 (0.45); TTPxHunter 0.59 (0.56) / 0.42 (0.41) — [arXiv HTML](https://arxiv.org/html/2502.02337v1)
- Ablation (GPT-4-Turbo): rule as-is 0.46 (0.42) / 0.39 (0.36); translated without context 0.54 (0.49) / 0.42 (0.40); translated with context 0.75 (0.724) / 0.52 (0.51) — [arXiv HTML](https://arxiv.org/html/2502.02337v1)
- k sweep, F1: k=1 0.35; k=3 0.44; k=5 0.53; k=7 0.527; k=9 0.52; k=11 0.51; k=13 0.48; dynamic-k 0.62 — [arXiv HTML](https://arxiv.org/html/2502.02337v1)

**N7 RAGIntel** (RAGAS: FC = factual correctness, RR = response relevancy, NS = noise sensitivity, F = faithfulness)
- CTI-ATE (60 queries): GPT-3.5 FC 0.150, RR 0.669, NS 0.065, F 0.140. GPT-4o FC 0.153, RR 0.843, NS 0.078, F 0.145. BART FC 0.063, RR 0.000, NS 0.224, F 0.345. Flan-T5 FC 0.005, RR 0.595, NS 0.173, F 0.256. Context recall 0.465, context precision 0.790 — [PeerJ](https://peerj.com/articles/cs-3371)
- CTI-TAA (50 queries): GPT-3.5 FC 0.037, F 0.036. GPT-4o FC 0.057, F 0.070. BART F 0.140. Flan-T5 FC 0.094, F 0.283. CR 0.344, CP 0.091 — [PeerJ](https://peerj.com/articles/cs-3371)
- CTI-ATTACK (229): GPT-3.5 FC 0.115, F 0.118. GPT-4o FC 0.186, F 0.069. BART F 0.169. Flan-T5 F 0.100. CR 0.418, CP 0.340 — [PeerJ](https://peerj.com/articles/cs-3371)
- Non-RAG baseline F1 for ATE / TAA / ATTACK: GPT-3.5 0.474 / 0.210 / 0.339; GPT-4o 0.217 / 0.208 / 0.226; BART 0.144 / 0.049 / 0.095; Flan-T5 0.119 / 0.140 / 0.061 — [PeerJ](https://peerj.com/articles/cs-3371)
- The RAG factual-correctness scores are below the non-RAG F1 in all 12 model–dataset pairs. The abstract's "comparable" claim is not borne out numerically. The text and tables also conflict (e.g., Flan-T5 ATE FC 0.016 in the text vs 0.005 in the table) — [PeerJ](https://peerj.com/articles/cs-3371)

**N8 RAG-QA** (Mistral-7B; RAGAS averaged over the whole database, zero-shot → few-shot)
- Faithfulness 0.5638 → 0.6249; answer relevancy 0.8593 → 0.9171; context precision 0.6492 → 0.6603; context recall 0.5544 → 0.5855; context entity recall 0.3314 → 0.3474; context relevancy 0.1248 → 0.1147; answer similarity 0.8538 → 0.8291; answer correctness 0.4081 → 0.4356 — [arXiv HTML](https://arxiv.org/html/2408.06272v1)
- 280 questions were generated and 170 selected; the bulk evaluation used 50. The comparison with GPT-3.5/GPT-4o is qualitative on 3–4 questions, with no hallucination counts — [arXiv HTML](https://arxiv.org/html/2408.06272v1)

**N9 ProveRAG** (482 CVEs; counts are TP (TP rate), FP = hallucination, FN = omission)
- Prompt-only (GPT-4o-mini): exploitation 51 (11%), 400 FP, 31 FN; mitigation 29 (6%), 335 FP, 118 FN — [arXiv v3](https://arxiv.org/html/2410.17406v3)
- Chunking RAG, NVD+CWE+Refs: exploitation 472 (98%), 10 FP; mitigation 227 (47%), 54 FP, 201 FN. Summarizing retriever, same sources: exploitation 476 (99%), 6 FP; mitigation 379 (79%), 68 FP, 35 FN — [arXiv v3](https://arxiv.org/html/2410.17406v3)
- Full ProveRAG: exploitation 460 (95%), 22 FP, 0 FN; mitigation 384 (80%), 66 FP, 32 FN. ProveRAG-Aqua: exploitation 479 (99%), 3 FP; mitigation 469 (97%), 0 FP, 13 FN — [arXiv v3](https://arxiv.org/html/2410.17406v3)
- Llama-3.1-8B (full ProveRAG): exploitation 331 (69%), 73 FP, 38 FN; mitigation 357 (74%), 66 FP, 19 FN. 40 responses were guardrailed (refused). Prompt-only Llama refused all 482 — [arXiv v3](https://arxiv.org/html/2410.17406v3)
- The headline 99%/97% figures apply only to ProveRAG-Aqua. The text's claims "7%" and "over 30%" conflict with Table 1 (47%, and 227→379 ≈ 67%) — [arXiv v3](https://arxiv.org/html/2410.17406v3)

**N10 AGIR** (abstract as summarised by the web reader; exact wording not captured)
- Recall 0.99 with no hallucination introduced. Fluency (SLOR) higher than state-of-the-art approaches. Utility higher in questionnaires. Report-writing time estimated to drop by "more than 40%" — [TU Delft Pure](https://research.tudelft.nl/en/publications/agir-automating-cyber-threat-intelligence-reporting-with-natural-)

**N11 OCR-APT** (detection; Table 2, node level, P / R / F1; GPT-4o-mini reports)
- TC3: CADETS 1.00/1.00/1.00; TRACE 1.00/1.00/1.00; THEIA 1.00/1.00/1.00 — [arXiv HTML](https://arxiv.org/html/2510.15188v1)
- OpTC: (201) 1.00/0.88/0.94; (501) 1.00/1.00/1.00; (51) 0.89/0.77/0.82 — [arXiv HTML](https://arxiv.org/html/2510.15188v1)
- NODLINK: Ubuntu 0.95/1.00/0.97; WS12 0.74/0.93/0.82; W10 0.95/0.99/0.97 — [arXiv HTML](https://arxiv.org/html/2510.15188v1)
- Baselines, for example FLASH: OpTC (201) 0.90/0.92/0.91; TC3 CADETS 0.95/0.99/0.97. NODLINK on its own Ubuntu dataset: 0.04/0.38/0.07 — [arXiv HTML](https://arxiv.org/html/2510.15188v1)
- The introduction gives an average F1 of 0.96. Report-quality scores were not in the portion read — [arXiv HTML](https://arxiv.org/html/2510.15188v1)
- README: LLAMA3 8B, run locally on 4 CPU cores, an 8 GB GPU and 22 GB RAM, "generated reports comparable in quality to ChatGPT". Details are in a spreadsheet in the repository (not opened) — [README](https://github.com/CoDS-GCS/OCR-APT)

**N12 Cadet et al.**
- Mean recall over 4 malware scenarios:

  | Model | Mean recall |
  |---|---|
  | Claude Sonnet 4 | 100 |
  | DeepSeek V3 | 100 |
  | Llama 3.1 70B (Ollama) | 95 |
  | Cisco Foundation-Sec-8B | 90 |
  | GPT-5.2 | 85 |
  | GPT-4o | 80 |
  | GPT-4 | 75 |
  | GPT-5-mini | 75 |

  Source: [arXiv HTML](https://arxiv.org/html/2603.18196v1).
- Retrieval ablation (Fake Authenticator case): Claude and DeepSeek rise from 60% at k=1 to 100% at k=7. Without RAG: 60% for Claude and DeepSeek, 40% for GPT-4 and GPT-4o — [arXiv HTML](https://arxiv.org/html/2603.18196v1)
- AD attack: attack-step precision 100% and recall 82% on average (windows 100/100, 100/75, 100/71); defence-action recall 80% per window — [arXiv HTML](https://arxiv.org/html/2603.18196v1)
- Cost per analysis: DeepSeek $0.008, Claude $0.12 — [arXiv HTML](https://arxiv.org/html/2603.18196v1)

**N13 TraceRAG**
- Binary detection:
  - AndroZoo labels: accuracy 90.00%, P 87.50, R 100.00, F1 93.33.
  - Refined VT + manual labels: accuracy 96.00, P 95.89, R 98.59, F1 97.22.

  Source: [arXiv HTML](https://arxiv.org/html/2509.08865v1).
- Behaviours (micro-averaged): accuracy 83.81, P 84.89, R 86.35, F1 85.46 (176 of 210 labelled behaviours correct). By category, accuracy / precision / recall / F1:
  - Information theft: 88.57/98.41/89.86/93.94
  - Monetary fraud: 75.71/68.75/75.86/72.13
  - Privilege abuse: 87.14/87.50/93.33/90.32

  Source: [arXiv HTML](https://arxiv.org/html/2509.08865v1).
- Expert feedback (Google Android Security Team; 31 responses on 24 APKs):
  - Usefulness: App Info 4.83, Detailed Analyses 3.69, Overall Summary 3.53 (5-point scale).
  - Behaviour alignment: 65.52% agree.
  - Final classification judged accurate: 53.33%.

  Hallucination was not measured. Cost: more than 100 million tokens, about $600 for 100 reports — [arXiv HTML](https://arxiv.org/html/2509.08865v1)

### Inferences
- Retrieval helps small open models a lot but does not close the gap without fine-tuning. Ministral-8B rises from 11.50–12.36 to 38.81–65.34 F1 with plain RAG, and reaches 50.19–91.09 only with TechniqueRAG fine-tuning. In the SoK, RAG adds about 5 F1 points to Llama3.1-8B, and SFT adds about 23 on TRAM2.
- Measured citation quality is far from perfect even for strong hosted models: ALCE ChatGPT citation precision is 50.0 on ELI5. Small models will likely do worse unless citation is constrained, for example by restricting cited IDs to retrieved fact IDs and checking them deterministically. This is inferred and was not measured in these papers.
- Same-model self-critique (ProveRAG) and RAGAS faithfulness (RAGIntel, RAG-QA) give numbers that cannot be compared across papers. An independent NLI check (ALCE) has published human-agreement figures (κ 0.698/0.525), which makes it the more defensible evaluation for a journal paper.

### Gaps
- ALCE results for 7B and 13B open models (the scale closest to the target) were not extracted. Only ChatGPT and LLaMA-2-70B-Chat rows were read.
- OCR-APT report-quality metrics and the README spreadsheet comparing Llama3-8B with ChatGPT were not read.
- SoK Appendix B numbers (GPT-4o, Llama3.3-70B) and the open-set Figure 4 values were not read.
- IntelEX baselines beyond AttacKG and its limitations section were not read (the page was truncated at 100k characters).
- LLM-TIKG numbers are from a secondary summary only, with an internal conflict (96.53% vs 97.47%). ScienceDirect was not opened.
- AttacKG+ numbers come from arXiv v1 and may differ in the Computers & Security version.
- AGIR: exact abstract wording and the hallucination-measurement procedure were not captured.

## Q4. Code, prompts and data availability

### Takeaway
Fully reusable public releases exist for ALCE (code, data, retrieval results, evaluator), TechniqueRAG (code, datasets and three fine-tuned Ministral-8B checkpoints on Hugging Face, plus a re-implementation of IntelEX), OCR-APT (code, data and models on Zenodo), ProveRAG (code, CVE dataset, Ollama scripts for open models), TTP-LLM (code and crawled ATT&CK datasets), TraceRAG (code and generated reports) and RAG-QA (code and demo). Several releases are absent or effectively empty: RAGIntel (empty README), Ng & Milani Fard (minimal README), AttacKG+ ("will be released upon acceptance"; prompts on an anonymous site), ForensicLLM (no URLs in the paper), RAM (no code), Krašovec (no code) and H-TechniqueRAG (no code link).

### Cited Findings

| ID | Code | Prompts | Data | Models/weights | Source |
|---|---|---|---|---|---|
| S1 MITREtrieval | not checked | — | 724-report dataset (availability not checked) | — | not re-opened |
| S2 LLM-TIKG | not found | not found | not found | not found | [secrss.com](https://www.secrss.com/articles/82706) (no links given) |
| S3 AttacKG+ | "All the code and datasets will be released upon acceptance." | Prompt templates at https://anonymous.4open.science/r/CTKEG_Appendix-19DC/ | not released | — | [arXiv abs](https://arxiv.org/abs/2405.04753); [arXiv HTML](https://arxiv.org/html/2405.04753v1) |
| S4 ForensicLLM | none given | judge prompt in an appendix figure (Fig. A.8) | none given | none given | [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/03/ForensicLLM-A-local-large-language-mod_2025_Forensic-Science-International-.pdf) |
| S5 Ng & Milani Fard | https://github.com/nyit-vancouver/RAG-Explain-Malware (README holds only the citation and poster note) | The 10 sections of the system prompt are described; the full text is not given | "derived from the MalGPT corpus"; no URL | via OpenRouter | [arXiv HTML](https://arxiv.org/html/2605.03140v1); [README](https://github.com/nyit-vancouver/RAG-Explain-Malware) |
| S6 Krašovec et al. | none | — | TRAM; Orbinato et al. repository (existing) | — | [Springer](https://link.springer.com/chapter/10.1007/978-3-032-00633-2_5) |
| S7 ALCE | https://github.com/princeton-nlp/ALCE (`run.py`, `eval.py`, `post_hoc_cite.py`, `retrieval.py`) | in the repository | `download_data.sh`: ASQA, QAMPARI, ELI5 with top-100 DPR/GTR/BM25 retrieval results and reranked oracle top-5. GTR Wikipedia index on HF (`princeton-nlp/gtr-t5-xxl-wikipedia-psgs_w100-index`) | Evaluator `google/t5_xxl_true_nli_mixture` | [README](https://github.com/princeton-nlp/ALCE); [eval.py](https://raw.githubusercontent.com/princeton-nlp/ALCE/main/eval.py) |
| N1 TechniqueRAG | https://github.com/qcri/TechniqueRAG (inference via a vLLM OpenAI-compatible endpoint; evaluation script; LLaMA-Factory YAMLs; an IntelEX re-implementation, `intelex_pipeline.py`) | the instruction field is included in the dataset JSON | HF `qcri-cs/TechniqueRAG-Datasets` | HF `qcri-cs/TechniqueRAG-FS-Ministral-8B` (main), `-ZS-Ministral-8B`, `-Reflection-Ministral-8B` | [README](https://github.com/qcri/TechniqueRAG); [arXiv v2](https://arxiv.org/html/2505.11988v2) |
| N2 H-TechniqueRAG | none linked | — | unnamed | — | [arXiv abs](https://arxiv.org/abs/2604.14166) |
| N3 TTP-LLM | https://github.com/RezzFayyazi/TTP-LLM (`main.py --mode [prompt_only, reference_url, similar_procedure_urls, all_urls]`, `postprocess.py`, `evaluation.py`; config takes OpenAI and HuggingFace keys) | in the scripts | `MITRE_Tactic_and_Techniques_Descriptions.csv`, `MITRE_Procedures.csv`, `Procedures_RAG_Similarity.csv` | RoBERTa/SecureBERT notebooks | [README](https://github.com/RezzFayyazi/TTP-LLM) |
| N4 SoK | Zenodo artefact 10.5281/zenodo.15608555 (USENIX badges: Available, Functional, Reproduced) | — | TRAM2, AnnoCTR (public datasets) | — | [USENIX PDF](https://www.usenix.org/system/files/usenixsecurity25-buechel.pdf); [USENIX page](https://www.usenix.org/conference/usenixsecurity25/presentation/buechel) |
| N5 IntelEX | not linked in the visible text (a third-party re-implementation is in the TechniqueRAG repo) | — | "open-sourced dataset repository" mentioned, no URL visible | — | [arXiv HTML](https://arxiv.org/html/2412.10872v1); [TechniqueRAG README](https://github.com/qcri/TechniqueRAG) |
| N6 RAM | not released | — | Splunk Security Content (public): https://github.com/splunk/security_content/tree/develop/detections | — | [arXiv HTML](https://arxiv.org/html/2502.02337v1) |
| N7 RAGIntel | https://github.com/AbeerAlhuthali/RAGIntel (the README contains only "# RAGIntel") | — | CTIBench and CTI-ATTACK cited without URLs; modified sets' availability not stated | — | [PeerJ](https://peerj.com/articles/cs-3371); [README](https://github.com/AbeerAlhuthali/RAGIntel) |
| N8 RAG-QA | https://github.com/sampathrajapaksha/RAG-based-QA.git; demo https://huggingface.co/spaces/rubypnchl/Question_Answer_Engine | — | AttackER (arXiv:2408.05149) | via the HF API | [arXiv HTML](https://arxiv.org/html/2408.06272v1) |
| N9 ProveRAG | https://github.com/RezzFayyazi/ProveRAG (`baseline.py`, `generation.py`, `evaluation.py`; open-model path `Ollama_relevancy.py → Ollama_generation.py → Ollama_provenance.py`; `provenance_quality.py` for ROUGE-L and embedding similarity) | in the paper appendix | `cve_2024_critical_hyper.csv` | via OpenAI or Ollama | [README](https://github.com/RezzFayyazi/ProveRAG); [arXiv v3](https://arxiv.org/html/2410.17406v3) |
| N10 AGIR | not checked | — | — | — | (not checked) |
| N11 OCR-APT | https://github.com/CoDS-GCS/OCR-APT (`llm_prompt.py`, `ocrapt_llm_investigator.py`, full pipeline scripts) | `llm_prompt.py` | Zenodo 10.5281/zenodo.17254415 (audit logs, ground truth, trained GNNs, recovered reports); `/recovered_reports` folder | OpenAI by default; Ollama/DeepSeek supported | [README](https://github.com/CoDS-GCS/OCR-APT); [investigator code](https://raw.githubusercontent.com/CoDS-GCS/OCR-APT/main/src/ocrapt_llm_investigator.py) |
| N12 Cadet et al. | https://anonymous.4open.science/r/2f6e9598-b4a8-42e6-927c-60331a1fa857/README.md (code, query library, RAG pipeline, evaluation scripts) | in the code | malware-traffic-analysis.net cases; AD data private | — | [arXiv HTML](https://arxiv.org/html/2603.18196v1) |
| N13 TraceRAG | https://github.com/yanhaixiong/TraceRAG (bundles JADX 1.5.1; Weaviate; `questions.json` question set) | `src/Prompt_and_Question/questions.json` | AndroZoo (no sample list in the text) | o3-mini (API) | [README](https://github.com/yanhaixiong/TraceRAG); [arXiv HTML](https://arxiv.org/html/2509.08865v1) |

### Inferences
- The only releases that bundle **code, data, open-weight fine-tuned models and an evaluation script** are TechniqueRAG (technique mapping) and ALCE (citation evaluation). OCR-APT and ProveRAG release code and data with a switch to local Ollama models. These four are the realistic reproducible baselines.
- RAGIntel's and Ng & Milani Fard's repositories were effectively empty when read (README only). Treat them as non-reproducible until code appears.

### Gaps
- The Hugging Face pages for TechniqueRAG models and datasets, the Zenodo records (SoK, OCR-APT) and the anonymous repositories (AttacKG+, Cadet et al.) were not opened. Their presence is asserted only by READMEs or papers.
- AGIR's code availability was not checked.
- Licences were not checked for any repository.

## Q5. Can each method be reproduced with an open ~2–8B model on evidence facts from memory features, Windows event-log counts and static PE features, and what would change?

### Takeaway
Five methods have been run at 7–8B by their authors:
- TechniqueRAG: Ministral-8B fine-tuned.
- SoK: Llama3.1-8B with RAG.
- ForensicLLM: Llama-3.1-8B with QLoRA and RAG.
- ProveRAG: Llama-3.1-8B.
- OCR-APT: Llama3-8B, per the README.

Three more report ≤8B results: RAG-QA (Mistral-7B), Cadet et al. (Foundation-Sec-8B) and RAM (Granite/Mistral/Qwen).

Small models stay usable in single-step, retrieval-constrained pipelines: Foundation-Sec-8B reaches 90 mean recall versus 100 for the best hosted models, and fine-tuned Ministral-8B reaches TechniqueRAG's headline scores. They collapse in long agentic chains: in RAM, Mistral-7B reaches AR 0.12. They also refuse often under self-critique (ProveRAG with Llama-3.1-8B: 40 refusals).

No catalogued method consumes typed host-evidence facts. Every reproduction would need new retrieval keys, fact-ID citation markers, labelled fact→technique exemplars and ATT&CK v20.1 re-mapping.

Recommended reproducible baselines:
- **B1** ALCE-style cited generation, with an open 7–8B model and ALCE's NLI citation metrics.
- **B2** TechniqueRAG for technique mapping (BM25 → re-ranker → fine-tuned Ministral-8B).
- **B3** OCR-APT's LlamaIndex investigator on Ollama Llama3-8B, as an evidence-to-narrative baseline without per-sentence citations.
- **B4** ProveRAG's Ollama scripts as a provenance/self-critique baseline.

### Cited Findings
- TechniqueRAG's generator is open-weight Ministral-8B-Instruct-2410 (LoRA). Its re-ranker is frozen DeepSeek v3 (hosted). The README serves models from a local vLLM endpoint and publishes the three fine-tuned 8B checkpoints. Untuned Ministral 8B scores F1 12.36/11.50/11.84 (TRAM/Procedures/Expert) — [arXiv v2](https://arxiv.org/html/2505.11988v2); [README](https://github.com/qcri/TechniqueRAG)
- SoK: Llama3.1-Instruct 8B was chosen because it is "popularly used in research, is open source". RAG (Qwen2-7B embedder, top-5 ATT&CK entries) gave TRAM2 F1 54.1, versus 49.2 raw and 72.5 with SFT — [USENIX PDF](https://www.usenix.org/system/files/usenixsecurity25-buechel.pdf)
- ForensicLLM ran LLaMA-3.1-8B in 4 bits on one RTX 4090 at a claimed >100 tokens/s; 300/2,244 citations were unmatched — [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/03/ForensicLLM-A-local-large-language-mod_2025_Forensic-Science-International-.pdf)
- ProveRAG with Llama-3.1-8B ran locally on an RTX 3060 (12 GB). Exploitation was 69% true positives versus 95% for GPT-4o-mini, with 40 guardrail refusals. The authors note that Llama "often ignored formatting instructions" (fetch-tool paraphrase) — [arXiv v3](https://arxiv.org/html/2410.17406v3)
- OCR-APT's README reports local LLAMA3 8B on 4 CPU cores, an 8 GB GPU and 22 GB RAM, "comparable in quality to ChatGPT". The code switches to Ollama with `temperature=0, seed=seed` and supports Ollama embeddings — [README](https://github.com/CoDS-GCS/OCR-APT); [investigator code](https://raw.githubusercontent.com/CoDS-GCS/OCR-APT/main/src/ocrapt_llm_investigator.py)
- Cadet et al.: Cisco Foundation-Sec-8B (local) had a mean malware-scenario recall of 90, against 100 for Claude Sonnet 4 and DeepSeek V3, 80 for GPT-4o and 75 for GPT-5-mini. The inputs included Windows authentication and Kerberos event IDs — [arXiv HTML](https://arxiv.org/html/2603.18196v1)
- RAM's local ≤8B models (unquantised, one RTX 4090) reached AR/AP of 0.34/0.28 (Granite-3.0-8B), 0.12/0.08 (Mistral-7B) and 0.23/0.16 (Qwen-2.5-7B), against 0.75/0.52 for GPT-4-Turbo. The authors list "similar technique descriptions caused hallucinations" as a limitation (fetch-tool paraphrase) — [arXiv HTML](https://arxiv.org/html/2502.02337v1)
- RAG-QA used Mistral-7B as its main model: faithfulness 0.5638 zero-shot and 0.6249 few-shot — [arXiv HTML](https://arxiv.org/html/2408.06272v1)
- ALCE's citation evaluator is an 11B T5 NLI model loaded in bfloat16 with `device_map="auto"`. This exceeds the 2–8B range and expects a GPU — [eval.py](https://raw.githubusercontent.com/princeton-nlp/ALCE/main/eval.py); [arXiv PDF](https://arxiv.org/pdf/2305.14627)
- The catalogued methods use older ATT&CK snapshots. Fayyazi et al. used ATT&CK v14.1 (Oct 2023). RAGIntel's KB has 203 enterprise techniques and 453 sub-techniques. AttacKG+ prompts list 234 techniques in 14 tactics. IntelEX states "253" (elsewhere "235") techniques. LLM-TIKG maps to 229 techniques (secondary source) — [TTP-LLM](https://arxiv.org/html/2401.00280v3); [PeerJ](https://peerj.com/articles/cs-3371); [AttacKG+](https://arxiv.org/html/2405.04753v1); [IntelEX](https://arxiv.org/html/2412.10872v1); [secrss.com](https://www.secrss.com/articles/82706)

### Inferences

#### Per-method reproducibility at 2–8B on memory, EVTX and PE facts

| ID | Runs at ≤8B as published? | What would change for typed evidence facts and ATT&CK v20.1 | Baseline value |
|---|---|---|---|
| S7 ALCE | Generation yes (any open instruct model). The evaluator is 11B | Passages become verbalised facts with fact IDs (`[F12]`). NLI may misjudge numeric or count facts (e.g., "4104 events = 57"), so add a deterministic value-match check. A smaller NLI evaluator would need re-validation against human labels (ALCE's reference κ is 0.698/0.525) | **High**: standard, published citation recall/precision |
| N1 TechniqueRAG | Generator yes (Ministral-8B checkpoints published). The DeepSeek-v3 re-ranker must be replaced by an ≤8B re-ranker or dropped (BM25 → generator) | The retrieval corpus must become labelled (fact-set → technique) exemplars; BM25 suits tokens such as event IDs, API names and plugin names. Re-train with the published LoRA recipe. Re-map labels to v20.1 (revoked or deprecated IDs). Output is IDs only, so citations need a separate step | **High** for technique set P/R/F1 |
| N4 SoK (Llama3.1-8B RAG/SFT) | yes | Same as TechniqueRAG. The SoK's evidence that SFT beats RAG (72.5 vs 54.1 on TRAM2) argues for fine-tuning on fact→technique pairs | Medium (evaluation protocol rather than a system) |
| N11 OCR-APT | yes (README: Llama3-8B via Ollama) | Replace subgraph serialisation with fact serialisation and index facts instead of logs (LlamaIndex `SIM_TOP_K=1` may be too small for multi-fact sentences). Add per-sentence fact-ID markers, since the paper's reports were not confirmed to carry them. The GNN detector is not needed | **High** as a narrative-from-structured-evidence comparator (CCS 2025) |
| N9 ProveRAG | yes (Ollama scripts; Llama-3.1-8B tested) | The web/NVD retriever becomes a fact store. The self-critique (TP/FP/FN plus quoted provenance) maps directly onto claim-vs-fact checking, but same-model critique is not independent. Expect refusals and format errors at 8B | Medium (provenance/self-critique baseline) |
| S4 ForensicLLM | yes (8B, 4-bit QLoRA, RAFT) | The citation target changes from papers (title/authors) to fact IDs. RAFT training data would have to be generated over evidence facts. No released code or weights | Medium (design reference; not runnable as released) |
| N3 TTP-LLM | Probably: README config accepts a HuggingFace key, but the published runs are GPT-3.5 + OpenAI embeddings | Tactic-level only (14 tactics). The "similar procedure" retrieval needs procedure-like text, which evidence facts are not | Low–medium (tactic-level RAG reference) |
| N12 Cadet et al. | yes (Foundation-Sec-8B: 90 recall) | Closest evidence type (Windows authentication and Kerberos event IDs in SIEM logs). Retrieval is over IOC query aggregations from a hand-built query library. Citation to source files is requested but not checked | Medium (preprint; code on an anonymous site) |
| N6 RAM | yes, but poor (AR 0.12–0.34) | Inputs are detection rules, not observed counts. The six-stage agent chain degrades at ≤8B | Low (negative evidence for agentic pipelines at small scale) |
| N8 RAG-QA | yes (Mistral-7B) | KB of CTI prose; answers not tied to evidence IDs | Low |
| S5 Ng & Milani Fard | Not tested below 21B | Input type is closest to the target (structured malware-report fields), and the prompt already asks for JSON citations. But there is no citation check, BERTScore against a GPT-5.1 reference is the only metric, and the repository is effectively empty | Low as a baseline; useful as a near-neighbour |
| N5 IntelEX | Not as published (GPT-4o-mini). The TechniqueRAG repo's re-implementation can point at a local endpoint | Candidate retrieval over ATT&CK descriptions (K=3) plus an LLM judge maps to fact → candidate technique → judge | Medium (via the TechniqueRAG re-implementation) |
| N13 TraceRAG | No (o3-mini; about $600 per 100 apps) | Code-snippet retrieval does not transfer to memory, EVTX or PE facts | Low |
| N7 RAGIntel | Only tiny encoder-decoders tested (BART-base, Flan-T5-small) | Hybrid BM25+dense retrieval over ATT&CK HTML is reusable as a technique-description retriever. Very low faithfulness (≤0.345) | Low |
| S2 LLM-TIKG / S3 AttacKG+ / S6 Krašovec / S1 MITREtrieval | LLM-TIKG yes (Llama2-7B LoRA, if its weights or data were available, which they are not). AttacKG+ uses commercial APIs. Krašovec's best model is 70B. MITREtrieval is BERT-sized | All extract from prose CTI; none consumes host evidence or cites | Low (context only) |

#### Recommended reproducible baselines for the target paper
- **B1 Cited-narrative baseline (ALCE VANILLA).** Prompt an open 7–8B instruct model with the top-k evidence facts, each prefixed by its fact ID, and ask for bracketed citations per sentence. Score with ALCE `eval.py` (citation recall and precision via TRUE NLI), plus a deterministic numeric check. Report which NLI model was used if TRUE-11B is replaced.
- **B2 Technique-mapping baseline (TechniqueRAG).** Run BM25 top-40 over labelled fact→technique exemplars, then a fine-tuned 8B generator (the published LoRA recipe). Either drop the DeepSeek-v3 re-ranker or substitute the same 8B model, and document the change. Score with technique set P/R/F1 after mapping gold and predicted labels to ATT&CK v20.1.
- **B3 Structured-evidence narrative baseline (OCR-APT investigator on Ollama Llama3-8B).** Index serialised facts in place of subgraph logs. This shows what a peer-reviewed (CCS 2025) narrative generator does without per-sentence evidence IDs. Score it with B1's metrics.
- **B4 (optional) ProveRAG self-critique on Llama-3.1-8B.** Use it to contrast same-model self-critique with the target's independent multi-check validation.

These are design recommendations derived from the findings above. They are not results reported by any paper.

### Gaps
- No paper found evaluates RAG or cited generation over **memory-forensic features** (Volatility outputs), **Windows event-log counts** or **static PE features** as typed facts. The nearest inputs are SIEM logs (Cadet et al.), VirusTotal report fields (Ng & Milani Fard), provenance subgraphs (OCR-APT), formal entity graphs (AGIR) and STIX objects (CG-CTI, in the S1 notes).
- No catalogued method reports results at 2–3B parameters. The smallest decoder-only results are at 7–8B (Qwen-2.5-7B in RAM is listed as ~3B in one table and 7B in the text, which is an internal conflict) — [arXiv HTML](https://arxiv.org/html/2502.02337v1)
- How well TRUE-NLI or smaller NLI models judge numeric or count claims was not investigated at S6.
- Candidates seen only as search-result titles or Crossref hits, and not opened, so content and metrics are unverified:
  - CTINexus (IEEE EuroS&P 2025; uses demonstration retrieval for CTI KG construction): [author PDF](https://people.cs.vt.edu/penggao/papers/ctinexus-eurosp25.pdf).
  - Loevenich, J.F., Adler, E., Hürten, T., Spelter, F., Roncevic, D., Lopes, R.R.F., "Automating Cyber Threat Intelligence and Attack Chain Generation using Cyber Security Knowledge Graphs and Large Language Models", 2025 International Conference on Military Communication and Information Systems (ICMCIS), pp. 1–10, doi:10.1109/icmcis64378.2025.11047951 (metadata seen in a [Crossref query](https://api.crossref.org/works?query.bibliographic=AGIR+Automating+Cyber+Threat+Intelligence+Reporting+with+Natural+Language+Generation&rows=3&select=DOI,title,author,container-title,volume,issue,page,published,type); content not read).
  - XGen-Q (arXiv:2510.19006); AsmRAG (arXiv:2604.23196); "Know the Normal, Track the Attack: Context-Grounded and Stateful LLM Investigation over System Provenance" (arXiv:2609.36494); "From Text to Actionable Intelligence: Automating STIX Entity and Relationship Extraction" (arXiv:2507.16576).
- Related comparators already verified in the S1 notes, not repeated here: CG-CTI (arXiv:2610.07310; per-statement STIX-ID citations with self-hosted Qwen2.5-14B), DeepFaith (arXiv:2607.24348), Das et al. (arXiv:2610.26946), HunterAgent (arXiv:2605.29269), Yun et al. (arXiv:2610.09581), MaLAware (arXiv:2504.01145) and TTPXHunter (DTRAP 5(4), doi:10.1145/3696427). See `llm_forensics_security_reporting.md`.

## Threats to validity

*Internal validity.* Reference labels come from a language-model labeller and deterministic checks, not from people. We used a labeller of a different architecture from the entailment checker, made contradiction deterministic and prepared a blind 200-claim audit sheet. *Construct validity.* Completeness counts only a reference set built from dataset labels and atypical facts, so a narrative can be useful in ways it does not score; we therefore report citation, contradiction and coverage metrics beside it. *External validity.* Masks simulate anti-forensics on recorded evidence, memory and file evidence come from different incidents, D2 gives aggregate rather than per-process features, and the system reads Windows evidence only. We stress real evidence-destroying labels, a cross-source set and a Linux check (Supplementary Table S17), and name each constructed set as such in tables and captions. *Conclusion validity.* Twenty narratives per period and 40 calibration narratives per modality give low power to detect a violation; we use exact tests, Holm adjustment and 95% CIs, and report falsified predictions as found. Thresholds, margins and tests were fixed before the runs, and the best baselines were chosen on validation units only.

## Limitations

First, validation delivers few claims: 13.3% at α = 0.05, with completeness 0.121 against 0.596 for the template. Second, findings from memory families and host-log techniques are weak under temporal splits (macro-F1 0.066; micro-AUC 0.629), and no validated claim stated a host-log technique. Third, the guarantee is marginal, relative to the reference labels and dependent on exchangeability; it failed on cross-source data at α = 0.20, and tampered values that look plausible leave nothing to detect. Fourth, the strict ledger verifier was added after the tamper tests exposed three misses of the original check, so it was tested on the same manipulations that motivated it. Finally, all runs used one narrator family for the main results; three other open narrators delivered no claim, so the gains may not transfer to other small models.

## Future scope

Three directions follow from the results. First, claim-type-conditional conformal rules could keep more true claims than the narrative-level rule, which withheld 56.5% true claims; we found no forensic application. Second, paired memory and file evidence of the same incident, with per-process Volatility output, would test multimodal corroboration on real rather than constructed bundles; no public dataset offers both. Third, a controlled study with practising examiners could measure whether validation marks change decisions and trust in generated statements; published forensic studies of language models rely on expert proofreading of single reports [C037].

## Conclusion

We asked whether memory-centred forensic evidence can support generated narratives that an examiner can rely on. For O1, typed, hashed evidence facts and findings were accurate for memory detection under a temporal split, but family and technique findings were weak, and anti-forensic masks were detected only when they left a trace. For O2, a citation-constrained small open model did not by itself produce reliable text: half of its raw claims were unsupported, and an adapted baseline was as good on its first claims. For O3, claim-level validation with a conformal acceptance rule delivered claims with a factual precision of 0.954 and 0.06 unsupported claims per narrative, held its guarantee in every test period at the primary level, blocked every planted instruction and, with the strict verifier, made every tested ledger manipulation visible. The price was completeness, well below that of the template. Validated narration is therefore a precise but partial complement to the template, and abstention is correct when the evidence supports no claim.

## Data availability

All datasets are public: Splunk attack_data (commit 6bb3c1b8) [A06], MemMal-D2024 (commit c0504581) [C008], OTRF Security-Datasets (commit d9d40ef1) [A07], the MOTIF EMBER v2 feature vectors (commit 68525d48; no binaries were used) [C026] and ATT&CK Enterprise v20.1 (commit a8db2f52) [A05]. The provenance manifest gives each file's source, commit, licence and SHA-256 hash. Evidence facts, generated narratives, claim decisions, reference labels and result files are archived with the code [A08]; raw logs are not redistributed and pseudonymisation keys are never released.

## Code availability

Code, configuration, masks, prompts, diagram sources and the provenance manifest: https://github.com/rijvan123/mem2story-llm (v1.0.0, MIT licence; https://doi.org/10.5281/zenodo.25146332).


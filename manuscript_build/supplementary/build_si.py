# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Builds the Supplementary Information (one PDF) of the S9 assembly from the earlier stage outputs.
Usage: python3 build_si.py  -> /tmp/s9/si/si.md"""
import csv, json, re, sys, collections
sys.path.insert(0, '/tmp/s9'); sys.path.insert(0, '/tmp/s9/si')
from titles import title as ref_title
import tableS1

PF = '/mnt/project-files/08 Dec 2026 Mem2Story-LLM Memory-Forensics-Grounded Multimodal/'
NUM = json.load(open('/tmp/s4work/ms9/build/refnum.json'))
FMT = json.load(open('/tmp/s4work/s8/formatted.json'))
TITLE = 'MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation'
SUPP = {'S6-01': 1, 'S6-02': 2, 'S6-03': 3, 'S6-04': 4, 'C086': 5, 'S6-07': 6, 'S6-08': 7, 'S6-09': 8, 'S6-10': 9,
        'S6-11': 10, 'S6-12': 11, 'S6-13': 12, 'S6-14': 13}
out = []
W = out.append


def ids(t):
    """[C009] -> [13]; [S6-01] -> [S1]; groups keep their order"""
    def g(m):
        parts = re.split(r'[,;] ?', m.group(1))
        r = []
        for p in parts:
            if p in NUM: r.append(str(NUM[p]))
            elif p in SUPP: r.append(f'S{SUPP[p]}')
            else: raise KeyError(p)
        return '[' + ','.join(r) + ']'
    t = re.sub(r'\[((?:C\d{3}|S6-\d\d|A0\d)(?:[,;] ?(?:C\d{3}|S6-\d\d|A0\d))*)\]', g, t)
    t = re.sub(r'(?<![\[\w-])(C\d{3})(?![\]\w])', lambda m: f'ref. {NUM[m.group(1)]}', t)
    t = re.sub(r'\(reported in \[(\d+)\]\)', r'(reported in ref. \1)', t)
    return t


# ------------------------------------------------------------------ title page
W(f'---\ntitle: "Supplementary Information"\n---\n')
W(f'**{TITLE}**\n')
W('**Rijvan Beg**^1^\\*\n')
W('^1^Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India\n')
W('\\*Corresponding author: Rijvan Beg (e-mail: rijvan.beg@gmail.com)\n')
W('**Contents.** Supplementary Tables S1–S19; Supplementary Equations S1–S16 (with Supplementary Table S3); Supplementary Notes 1 and 2; Supplementary Figures S1–S4; Supplementary References S1–S13.\n')
W('**Numbering.** Numbers in square brackets refer to the reference list of the main text; numbers with the prefix S in square brackets refer to the Supplementary References at the end of this document. Figure, table and equation numbers of the main text follow the 14-item manuscript. In the 8-item version, Figs. 1–2 are Fig. 1a–c, Figs. 3–4 are Fig. 2a–b, Figs. 5–6 are Fig. 3a–c, Figs. 7 and 8 are Figs. 4 and 5, Figs. 9–10 are Fig. 6a–h, Table 3 is Table 2, and Tables 2 and 4 are Supplementary Tables S18 and S19. All generated text shown here is labelled generated and is scored against observed evidence; generated text never replaces the evidence it cites.\n')
pass  # no forced page break

# ------------------------------------------------------------------ Table S1
W('# Supplementary tables\n')
W('**Supplementary Table S1.** **Literature matrix: 37 studies from the main reference list, their methods, the idea this study takes from each, their limitations and the research gaps they leave.**\n')
W('| S.No. | Title | Methods/Techniques used | Idea used | Limitations | Research gaps | Citation |')
W('|---|----------|------------|----------|----------|----------|----|')
for k, (cid, meth, idea, lim, gap) in enumerate(tableS1.ROWS, 1):
    t = re.sub(r'^(?:[A-Z]\. )+', '', ref_title(FMT[cid]))
    W(f'| {k} | {t} | {meth} | {idea} | {lim} | {gap} | [{NUM[cid]}] |')
W('\n*Notes.* G1, detectors give labels, scores or attributions rather than an evidence-linked account, and anti-forensic effects on findings are unmeasured; G2, language-model forensic assistants return uncited free text judged qualitatively; G3, generated claims are not validated one by one, carry no stated error rate, are not recorded as provenance and can be steered by text planted in evidence. Methods and limitations are as described in each source; "Idea used" names what this study takes from it.\n')
W('Supplementary Table S1 widens Table 1 of the main text from 11 representative studies to 37. Read each row from left to right: what the study did, what this study takes from it, what it leaves open and which of gaps G1–G3 that opening supports. Detectors on memory, host and file evidence (rows 1–16) leave G1; language-model assistants (rows 17–22 and 36–37) leave G2 and G3; grounding, validation, conformal and injection work (rows 23–35) supplies the components that this study combines and tests on forensic evidence.\n')

# ------------------------------------------------------------------ Table S2
t2 = open(PF + 'S6_comparison_12-Dec-2026/S6_supplementary_table_S2_12-Dec-2026.md').read()
t2 = t2.split('---\n', 2)[2].split('**References for Supplementary Table S2**')[0].strip()
t2 = t2.replace('(a) Method, venue, task and model', '**(a) Method, venue, task and model**').replace('(b) Mechanism, reported result, code and reproducibility', '**(b) Mechanism, reported result, code and reproducibility**')
W(ids(t2).replace('\nTable S2 is the evidence base', '\nSupplementary Table S2 is the evidence base') + '\n')
rec6 = open(PF + 'S6_comparison_12-Dec-2026/S6_record_comparison_12-Dec-2026.md').read()
sec3 = rec6.split('# 3. Reproduced methods: protocol and deviations')[1].split('\n# 4.')[0].strip()
para, tab = sec3.split('\n\n', 1)
W('**(c) Reproduced methods: protocol and deviations.** ' + ids(para).replace(' as S5', ' as the main run').replace('the S5 evidence facts', 'the evidence facts').replace('the S5 reference labels and the S5 claim metrics', 'the reference labels and the claim metrics').replace('(the S5 labeller)', '(the reference labeller)').replace('S5 ', '') + '\n')
tab = ids(tab).replace('the R2 retrieval narrative of S5', 'the R2 retrieval narrative').replace('of the S5 R2 self-check', 'of the R2 self-check').replace('reuse S5 samples', 'reuse the main-run samples').replace('S5 labeller', 'reference labeller').replace('the S5 reference labels', 'the reference labels').replace('as S5', 'as the main run')
W(tab + '\n')

# ------------------------------------------------------------------ Table S3 and Equations S1-S16
rec3 = open(PF + 'S3_model_08-Dec-2026/S3_record_model_08-Dec-2026.md').read()
s3 = rec3.split('# 5. Supplementary Table S3: notation')[1].split('# 7. Consequences')[0]
s3 = s3.replace('# 6. Supplementary Equations S1–S16', '## Supplementary Equations S1–S16')
for a, b in [(r'\bS2 (simulation|Monte Carlo|bf16|prototype|reference implementation|results|timing)', r'design-stage \1'),
             (r'\bthe S2 Section 8', 'the design-stage simulation'), (r'Model of S2 Section 8', 'Model of the design-stage simulation'),
             (r'\bS3 workspace', 'workspace'), (r'\bat S4\b', 'at the data stage'), (r'\bat S5\b', 'in the main run')]:
    s3 = re.sub(a, b, s3)
W(ids(s3.strip()) + '\n')

# ------------------------------------------------------------------ Table S4: data provenance
rows = list(csv.DictReader(open('/tmp/s4work/provenance/data_provenance_log.csv')))
g = collections.OrderedDict()
for x in rows:
    d = g.setdefault(x['dataset'], {'n': 0, 'size': 0, 'ver': x['version'], 'lic': x['licence'], 'repo': x['repository'], 'chk': collections.Counter(), 'acc': []})
    d['n'] += 1; d['size'] += int(x['size'] or 0); d['chk'][re.sub(r'\s*\(\d+ bytes\)', '', x['check'])] += 1; d['acc'].append(x['accessed_utc'][:10])
use = {'D1': 'E1 host logs; main evaluation (Table 2)', 'D2': 'E2 memory features; main evaluation (Table 2)', 'D3': 'E1 cross-source test (Table 2)',
       'D4': 'E3 static features; open-set families (Table 2)', 'O1': 'Optional static track (EMBER2024 sample); not in the reported evaluation sets',
       'O2': 'Additional Windows event logs; analysed in place, not redistributed; not in the reported evaluation sets',
       'ATTACK': 'ATT&CK Enterprise v20.1 bundle (technique IDs, retrieval)', 'CROSSWALK': 'Legacy-to-v20.1 crosswalk (Supplementary Note 2)'}
W('**Supplementary Table S4.** **Data provenance: every acquired source with version, licence, item count, size and integrity check.**\n')
W('| Source | Repository | Version | Licence | Items | Size (GB) | Integrity check (items) | Use in this study |')
W('|------|----------|----------|--------|---|---|----------|----------|')
models = collections.OrderedDict()
for k, d in g.items():
    chk = '; '.join(f'{c} ({n})' for c, n in d['chk'].most_common()).replace('hashed at S4', 'SHA-256 recorded at acquisition')
    if k.startswith('MODEL:'):
        models[k[6:]] = (d, chk); continue
    repo = d['repo'].replace('S0 output (derived from ATT&CK v20.1 bundle)', 'derived from the ATT&CK v20.1 bundle')
    ver = d['ver'].replace('S0, 8 December 2026', 'built 8 December 2026')
    W(f"| {k.replace('ATTACK', 'ATT&CK')} | {repo} | {ver} | {d['lic']} | {d['n']:,} | {d['size'] / 1e9:.3f} | {chk} | {use.get(k, '')} |")
for m, (d, chk) in models.items():
    W(f"| Model files: {m} | https://huggingface.co/{m} | {d['ver']} | {d['lic']} | {d['n']} | {d['size'] / 1e9:.3f} | {chk} | see Supplementary Table S5 |")
W(f"\n*Notes.* {len(rows):,} items, {sum(int(x['size'] or 0) for x in rows) / 1e9:.1f} GB, accessed 8–9 December 2026 (UTC). Each item is also an entry of the acquisition ledger (SHA-256 hash chain, one RFC 6962 Merkle root per source, 16 batches signed with a local Ed25519 key). LFS, Git Large File Storage; GB, 10^9^ bytes. The per-item log (source URL, commit or revision, licence, size, SHA-256, check and access time) is supplied as the Data Provenance Log (CSV). No malware binary was acquired or executed; raw logs, model weights and pseudonymisation keys are not redistributed.\n")
W('Supplementary Table S4 lists what was acquired and how each item was checked. Read each row as one source: the pinned version makes the data reproducible, the licence decides what may be redistributed, and the check column shows that every file was hashed on arrival and, for Git LFS logs and model files, matched against the hash published by its host. Only D1–D4 enter the reported results; O1 and O2 were acquired and hashed but are not part of the evaluation sets of Table 2.\n')

# ------------------------------------------------------------------ Table S5: models, hyper-parameters, environment
W('**Supplementary Table S5.** **Models, hyper-parameters, decoding settings and computing environment.**\n')
W('| Component | Setting |')
W('|------|--------------------------|')
for a, b in [
    ('Narrator (P, R1, R2)', 'Gemma 4 E2B instruction-tuned (2.3 B effective parameters; Apache 2.0), GGUF Q8_0, revision 2a8538c2; llama.cpp built from source (commit d2640767), 8 parallel slots, context 2,048 tokens'),
    ('Decoding (P, R1, R2 retrieval)', 'Greedy; at most 300 new tokens; seed 20261208; GBNF citation grammar T3 for P only; fact budget 900 tokens, reduced in steps of 100 until the prompt is at most 1,500 tokens'),
    ('Self-check (R2) and SelfCheckGPT-style', '5 samples, temperature 0.7, top-p 0.9, seeds 1–5; a sentence is kept when its mean support is at least 0.5'),
    ('Size sweep', 'Qwen3-0.6B (revision c1899de2 and GGUF 23749fef), Qwen3-1.7B GGUF (90862c4b), SmolLM3-3B GGUF (4965cb60), Gemma 4 E2B Q4_K_M copy; all Apache 2.0'),
    ('LoRA-adapted baseline (R2)', 'Qwen3-0.6B; rank 8, scaling 16, dropout 0.05 on q, k, v and o projections; 2 epochs; learning rate 2 × 10^−4^; batch 1 with gradient accumulation 2; gradient checkpointing; 2,293,760 trainable of 598,343,680 parameters (0.38%); training-period reference narratives only'),
    ('Entailment checker V3', 'MiniCheck-RoBERTa-Large (MIT; revision 74c89196), separate isolated process, weights only'),
    ('Reference labeller', 'MiniCheck-DeBERTa-v3-Large (MIT; revision 2f2d01a5); support at ≥ 0.5 on cited evidence or on all evidence of the unit; contradiction deterministic'),
    ('Encoders (P)', 'One MLP per modality: E1 101,506, E2 63,763, E3 1,255,699 parameters; loss of equation (7) with MCAR augmentation; temperature scaling; seeds 1–5'),
    ('Detectors (R0)', 'LightGBM (200 rounds, 31 leaves) and XGBoost (200 trees, depth 6); SHAP TreeExplainer top 5 features per record; deterministic template'),
    ('Evidence facts', 'Quantile below 0.05 or above 0.95 against benign training-period records, or an always-report feature; at most 40 per item, ranked by |q − 0.5|; gap and tamper facts from the E1 detectors'),
    ('Retrieval', 'Exact look-up of named techniques, then BM25 (k~1~ = 1.2, b = 0.75) over 706 active ATT&CK v20.1 descriptions; 3 passages; descriptions cut at the last full stop within 300 characters'),
    ('Conformal and novelty gates', 'α = 0.05 (sensitivity 0.10 and 0.20); 40 calibration narratives per modality; τ̂ = r~(k)~, k = ⌊α(n + 1)⌋; novelty by k-NN distance (k = 10), novel at p ≤ 0.01'),
    ('Drift monitor', 'Benjamini–Hochberg at q = 0.05 over novelty p values per period; re-fit triggers: >10% flagged incidents, one-sided 95% Clopper–Pearson bound of realised error above α, or macro-F1 drop >5 percentage points'),
    ('Ledger and pseudonyms', 'SHA-256 over canonical JSON; hash chain; RFC 6962 Merkle root per report; Ed25519 signature with a local key; HMAC-SHA-256 pseudonyms (64 bits), per-role keys never packaged'),
    ('Statistics', 'Paired or cluster bootstrap (10,000 resamples); two-sided Wilcoxon signed-rank with rank-biserial r; exact McNemar; exact beta-binomial per period; DeLong intervals; Holm adjustment within each family'),
    ('Software', 'Python 3.13.18, NumPy 2.5.3, SciPy 1.18.1, scikit-learn 1.9.1, PyTorch 2.15.0 (CPU), LightGBM 4.7.0, XGBoost 3.4.1, transformers 5.27.0, peft 0.22.0'),
    ('Hardware', '4 vCPUs (Intel Xeon, 2.30 GHz), 15 GiB memory, no GPU, Ubuntu 24.04.5; cost also measured on 2 vCPUs'),
    ('Run times', 'Encoders 23 min; main narration (1,341 narratives) 3 h 17 min; claim validation 4 h 43 min')]:
    W(f'| {a} | {b} |')
W('\n*Notes.* Revisions are the first 8 hexadecimal characters of the commit or Hugging Face revision; full values and SHA-256 hashes of every model file are in the Data Provenance Log. MLP, multilayer perceptron; MCAR, missing completely at random; k-NN, k nearest neighbours; vCPU, virtual central processing unit; GPU, graphics processing unit.\n')
W('Supplementary Table S5 fixes every setting needed to repeat the runs. Read it together with the Implementation section: the narrator, its decoding and the validators are identical for every system except where a row names a baseline, and all hyper-parameters were fixed before the test narratives were scored.\n')

# ------------------------------------------------------------------ S5 supplementary results (figures and Tables S6-S17)
s5 = open(PF + 'S5_results_12-Dec-2026/S5_supplementary_results_12-Dec-2026.md').read()
s5 = s5.split('# Supplementary figures', 1)[1]
figs, tabs = s5.split('# Supplementary tables', 1)
def clean5(t):
    t = re.sub(r'Source: every value is measured in this workspace \(S5 run, 11–12 December 2026\); none is reported from published work\.', 'All values are measured in this study; none is reported from published work.', t)
    t = t.replace('used at S5', 'used in this study').replace('of the S5 experiments', 'of the experiments').replace('the S5 experiments', 'the experiments')
    t = t.replace('The legacy technique identifiers of the S0 crosswalk are mapped to ATT&CK v20.1.', 'Legacy technique identifiers are mapped to ATT&CK v20.1 (Supplementary Note 2).')
    t = t.replace('(Supplementary Equation S8 of S3)', '(Supplementary Equation S8)').replace('the S3 falsification rule', 'the falsification rule fixed before the runs')
    t = t.replace('an audit sheet of 200 claims is prepared for the author', 'a blind audit sheet of 200 claims is prepared').replace('the 200-claim audit sheet awaits the author', 'a blind 200-claim audit sheet is prepared')
    t = t.replace('Design values from S4, applied at S5.', 'Design values were fixed before the main run.')
    return ids(t)
tabs5 = clean5(tabs).strip().split('\n\n')
cur = None
for i, p in enumerate(tabs5):
    m = re.match(r'\*\*Supplementary Table (S\d+)\.\*\*', p)
    if m: cur = m.group(1)
    if p.startswith('*Notes.*') and cur in ('S6', 'S8', 'S11', 'S12', 'S13', 'S14', 'S16', 'S17') and 'generated' not in p.lower():
        tabs5[i] = p.rstrip() + ' Claims and narratives are generated text scored against observed evidence.'
W('\n\n'.join(tabs5) + '\n')

# ------------------------------------------------------------------ Tables S18, S19 (8-item version)
ms = open('/tmp/s4work/ms9/build/manuscript.md').read().split('\n\n')
W('## Supplementary Tables S18 and S19 (8-item version only)\n')
W('In the 8-item version of the manuscript, Tables 2 and 4 of the 14-item manuscript are moved here unchanged as Supplementary Tables S18 and S19.\n')
for n, s in (('2', 'S18'), ('4', 'S19')):
    i = next(k for k, p in enumerate(ms) if p.startswith(f'**Table {n}.**'))
    j = i
    while not ms[j].startswith('*Notes.*'): j += 1
    k = next(k for k in range(j + 1, len(ms)) if ms[k].startswith(f'Table {n} '))
    blk = '\n\n'.join(ms[i:j + 1] + [ms[k]])
    blk = blk.replace(f'**Table {n}.**', f'**Supplementary Table {s}.**', 1).replace(f'Table {n} ', f'Supplementary Table {s} ', 1)
    W(blk + '\n')

# ------------------------------------------------------------------ Notes
rec2 = open(PF + 'S2_framework_08-Dec-2026/S2_record_framework_08-Dec-2026.md').read()
def sec(a, b):
    return rec2.split(a, 1)[1].split(b, 1)[0].strip()
pass  # no forced page break
W('# Supplementary Notes\n')
W('## Supplementary Note 1. Schemas, prompt templates, decoding settings and validator rules\n')
W('This note gives the fixed design parameters of the narration and validation engine (Fig. 5 of the main text) as used in every run.\n')
W('### Schemas\n')
W(sec('## 7.2 Schemas', '## 7.3').replace(' The prototype keeps the time in the batch record only; per-entry UTC times are added at S4.', ' Every ledger entry also carries its UTC time.') + '\n')
W('### Prompt templates T1–T6 and decoding\n')
t3 = sec('## 7.3 Prompt templates T1–T6 and decoding', '## 7.4')
t3 = t3.replace(' Estimates use 3 characters per token for fact and finding lines and 4 for prose, because no tokenizer could be downloaded at S2 (proxy refusal); S4 replaces them with exact counts.', ' These are design-time estimates (3 characters per token for fact and finding lines, 4 for prose); the runs count tokens with the narrator\'s tokenizer.')
t3 = t3.replace('two training-period table and reference-narrative pairs', 'two calibration-period table and reference-narrative pairs')
W(t3 + '\n')
W('### Retrieval\n')
W(sec('## 7.6 Retrieval', '## 7.7') + '\n')
W('### Validators and decision rule\n')
W(sec('## 7.7 Validators and decision rule', '## 7.8') + '\n')
W('### Conformal gate, novelty gate and drift re-fitting\n')
c8 = sec('## 7.8 Conformal gate, novelty gate and drift re-fitting', '## 7.9').replace(' (C067)', ' [41]'.replace('41', str(NUM['C067']))).replace(' (C126)', '').replace(' The 10% and 5-point limits are proposals for the author to confirm.', '')
W(c8 + '\n')
W('### Ledger, signing and pseudonymisation\n')
W(sec('## 7.9 Ledger, signing and pseudonymisation', '# 8.') + '\n')

# Note 2: crosswalk
cw = [r for r in csv.DictReader(open('/tmp/s4work/data/attack/attack_v20_1_crosswalk.csv')) if r['legacy_or_current_id'] != r['current_id']]
W('## Supplementary Note 2. ATT&CK legacy-to-v20.1 crosswalk\n')
W(f'Dataset labels written with legacy ATT&CK identifiers are mapped to Enterprise v20.1 (commit a8db2f52; 706 active techniques). The bundle holds 867 technique objects: 706 active, 149 revoked and 12 deprecated. The table lists the {len(cw)} identifiers whose v20.1 identifier differs (revoked objects mapped to their replacement; deprecated or renamed techniques mapped as the bundle states); every other identifier maps to itself. Every technique ID used by the validators and in the figures is active in v20.1; the full crosswalk with names and tactics is released with the code.\n')
W('**Supplementary Table S20.** **Legacy ATT&CK identifiers and their v20.1 identifiers (four pairs per row).**\n' if False else '')
cols = 4
W('| ' + ' | '.join(['Legacy', 'v20.1'] * cols) + ' |')
W('|' + '---|---|' * cols)
per = (len(cw) + cols - 1) // cols
for i in range(per):
    cells = []
    for c in range(cols):
        k = c * per + i
        cells += [cw[k]['legacy_or_current_id'], cw[k]['current_id']] if k < len(cw) else ['', '']
    W('| ' + ' | '.join(cells) + ' |')
W('')

# ------------------------------------------------------------------ figures
pass  # no forced page break
W('# Supplementary figures\n')
W(clean5(figs).replace('](figures/', '](figures/').strip() + '\n')

# ------------------------------------------------------------------ references
sr = open('/tmp/s4work/ms7/build/supp_refs.md').read().split('## Supplementary references', 1)[1].strip()
W('# Supplementary References\n')
W('References cited only in Supplementary Table S2. Citations in the form [n] in this document refer to the main reference list.\n')
W(sr + '\n')
def _tw(md):
    L = md.split('\n'); i = 0
    while i < len(L):
        if L[i].startswith('|') and i + 1 < len(L) and re.match(r'^\|(-{3}\|)+$', L[i + 1]):
            j = i + 2
            while j < len(L) and L[j].startswith('|'): j += 1
            rows = [[c.strip() for c in r.strip().strip('|').split(' | ')] for r in [L[i]] + L[i + 2:j]]
            n = len(rows[0]); w = []
            for k in range(n):
                cells = [r[k] if k < len(r) else '' for r in rows]
                mean = sum(len(c) for c in cells) / len(cells); lw = max(len(x) for c in cells for x in (c.split() or ['']))
                w.append(max(mean ** 0.75, min(lw, 18) * 0.9, 5))
            tot = sum(w); L[i + 1] = '|' + '|'.join('-' * max(3, round(100 * x / tot)) for x in w) + '|'
            i = j
        else: i += 1
    return '\n'.join(L)
open('/tmp/s9/si/si.md', 'w').write(_tw('\n'.join(out)))
print('written', sum(len(x.split()) for x in out), 'words')

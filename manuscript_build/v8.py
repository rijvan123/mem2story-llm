# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""8-item variant of the manuscript (prompt, display-item fallback): the six diagrams regrouped as panels of
three figures, the results merged into three figures, Tables 2 and 4 moved to Supplementary Information
(Supplementary Tables S18 and S19). Applied to the assembled text before reference numbering."""
import re

FIGMAP = {'1': '1a', '2': '1b,c', '2a': '1b', '2b': '1c', '3': '2a', '4': '2b', '5': '3a,b', '5a': '3a',
          '5b': '3b', '6': '3c', '9': '6a–d', '9a': '6a', '9a–c': '6a–c', '9d': '6d', '10': '6e–h', '10a': '6e'}


def _fig(m):
    n, l = m.group(1), m.group(2) or ''
    if n in ('7', '8'):
        return f"Fig. {int(n) - 3}{l}"
    return 'Fig. ' + FIGMAP[n + l]


def _cap(p):
    """split '**Figure N.** **Title.** body' into (title, body)"""
    m = re.match(r'\*\*Figure (\d+)\.\*\* \*\*(.+?)\*\* (.*)$', p, re.S)
    return m.group(2), m.group(3)


def words(s):
    return len(re.sub(r'[*~^]', '', s).split())


def transform(txt, fig_dir='v8fig'):
    P = txt.split('\n\n')
    idx = {}
    for i, p in enumerate(P):
        m = re.match(r'\*\*Figure (\d+)\.\*\*', p)
        if m:
            idx[int(m.group(1))] = i
    cap = {n: _cap(P[i]) for n, i in idx.items()}
    # description paragraphs whose panel letters change
    for i, p in enumerate(P):
        if p.startswith('Fig. 2 states'):
            P[i] = p.replace('In panel a,', 'In panel b,').replace('Panel b lists', 'Panel c lists')
        if p.startswith('Fig. 10 gathers'):
            P[i] = p.replace('In panel a,', 'In panel e,').replace('Panel b shows', 'Panel f shows').replace('panels c and d', 'panels g and h')
    b2 = cap[2][1].replace('**b**,', '**c**,').replace('**a**,', '**b**,')
    c1 = f"**Figure 1.** **Conceptual model (a) and threat model (b, c).** **a**, {cap[1][1]} {b2}"
    c2 = f"**Figure 2.** **Technique and modality taxonomy (a) and layered architecture (b).** **a**, {cap[3][1]} **b**, {cap[4][1]}"
    c3 = f"**Figure 3.** **Internal working of the two engines (a, b) and the process flow (c).** {cap[5][1]} **c**, {cap[6][1]}"
    b9 = cap[9][1].replace(' per technique group: log clearing or deletion (T1685.005, T1070.004), logging disabled (T1685, T1685.001, T1690), timestomping (T1070.006, simulated), memory hiding (T1014, T1055, T1055.012, T1564) and packing (T1027, T1027.002);',
                           ' per technique group (log clearing or deletion, logging disabled, simulated timestomping, memory hiding and packing; IDs in Fig@@. 1c);')
    b9 = b9.replace('(36 pairs from 3 E1 test incidents, 72 narratives; Clopper–Pearson 95% CIs)', '(36 pairs, 72 narratives; Clopper–Pearson 95% CIs)').replace(' (masked copy against its clean copy)', '')
    b10 = cap[10][1]
    for a, b in (('(d)', '(h)'), ('(c)', '(g)'), ('(b)', '(f)'), ('(a)', '(e)')):
        b10 = b10.replace(a, b)
    b10 = b10.replace('Panel a scores', 'Panel e scores').replace('panels b–d are', 'panels f–h are')
    b9 = b9.replace('Panels a and b show', 'Panels a and b show')
    c6 = f"**Figure 6.** **Robustness to masks and injection (a–d); counterfeit detection, provenance, memorisation and cost (e–h).** {b9} {b10}"
    for c in (c1, c2, c3, c6):
        assert words(c) <= 350, (c[:40], words(c))
    imgs = {n: i - 1 for n, i in idx.items()}
    for n in imgs:
        assert P[imgs[n]].startswith('!['), n
    P[imgs[1]] = f'![]({fig_dir}/Fig1_v8.png){{width=12cm}}'; P[idx[1]] = c1
    P[imgs[3]] = f'![]({fig_dir}/Fig2_v8.png){{width=12cm}}'; P[idx[3]] = c2
    P[imgs[5]] = f'![]({fig_dir}/Fig3_v8.png){{width=12cm}}'; P[idx[5]] = c3
    P[imgs[7]] = f'![]({fig_dir}/Fig4_v8.png){{width=11.5cm}}'; P[idx[7]] = P[idx[7]].replace('**Figure 7.**', '**Figure 4.**')
    P[imgs[8]] = f'![]({fig_dir}/Fig5_v8.png){{width=13.5cm}}'; P[idx[8]] = P[idx[8]].replace('**Figure 8.**', '**Figure 5.**')
    P[imgs[9]] = f'![]({fig_dir}/Fig6_v8.png){{width=12cm}}'; P[idx[9]] = c6
    drop = {imgs[2], idx[2], imgs[4], idx[4], imgs[6], idx[6], imgs[10], idx[10]}
    # Tables 2 and 4: caption, table, notes and description paragraph move to Supplementary Information
    for n in ('2', '4'):
        i = next(k for k, p in enumerate(P) if p.startswith(f'**Table {n}.**'))
        j = i + 1
        while not P[j].startswith('*Notes.*'):
            j += 1
        drop.update(range(i, j + 1))
        k = next(k for k in range(j + 1, len(P)) if P[k].startswith(f'Table {n} '))
        drop.add(k)
    P = [p for k, p in enumerate(P) if k not in drop]
    out = '\n\n'.join(P)
    # figure references (single pass), then table references
    out = re.sub(r'\bFig\. (\d+)([a-d](?:–[a-d])?)?(?![0-9])', _fig, out)
    out = re.sub(r'\bTable ([234])\b', lambda m: {'2': 'Supplementary Table S18', '3': 'Table 2', '4': 'Supplementary Table S19'}[m.group(1)], out)
    out = out.replace('**Supplementary Table S18.**', '**Table 2.**') if False else out
    out = out.replace('**Table 2.**', '**Table 2.**')
    return out.replace('Fig@@.', 'Fig.')

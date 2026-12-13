# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
from docx import Document
from docx.shared import Pt, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH
d = Document()
s = d.sections[0]
s.page_height, s.page_width = Cm(29.7), Cm(21.0)
for side in ('left_margin', 'right_margin', 'top_margin', 'bottom_margin'):
    setattr(s, side, Cm(2.5))
st = d.styles['Normal']; st.font.name = 'Times New Roman'; st.font.size = Pt(11)
st.element.rPr.rFonts.set('{http://schemas.openxmlformats.org/wordprocessingml/2006/main}eastAsia', 'Times New Roman')
st.paragraph_format.space_after = Pt(6); st.paragraph_format.line_spacing = 1.15
J = WD_ALIGN_PARAGRAPH.JUSTIFY
def P(t='', bold=False, align=J):
    p = d.add_paragraph(); p.alignment = align
    if t:
        r = p.add_run(t); r.bold = bold
    return p
def PR(parts, align=J):
    p = d.add_paragraph(); p.alignment = align
    for t, b in parts:
        r = p.add_run(t); r.bold = b
    return p
P('Rijvan Beg\nDepartment of Computer Science and Engineering\nSRM University-AP\nAmaravati-522240, Andhra Pradesh, India\nE-mail: rijvan.beg@gmail.com', align=WD_ALIGN_PARAGRAPH.LEFT)
P('13 December 2026', align=WD_ALIGN_PARAGRAPH.LEFT)
P('The Editor\nScientific Reports', align=WD_ALIGN_PARAGRAPH.LEFT)
P('Dear Editor,')
PR([('I submit the manuscript “', False), ('MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation', True), ('” for consideration as an Article in Scientific Reports.', False)])
P('Forensic examiners increasingly receive text written by language models from memory dumps, event logs and file features. Such text reads like evidence but is not evidence, and no published forensic study has measured how often its statements are unsupported or offered a stated error rate for the statements it delivers. The manuscript turns public memory, host-log and static-file evidence into typed, hashed evidence facts, lets a small open language model narrate them with a citation to a fact in every sentence, and then validates every claim with deterministic checks, an entailment checker and a conformal acceptance rule before delivery; every action is recorded in a signed provenance ledger, and generated text is always labelled as generated.')
P('The main results are measured on four public datasets with temporal splits and pre-registered predictions. Validation raised the factual precision of delivered claims from 0.519 to 0.954 (95% CI 0.902–0.992) and cut unsupported delivered claims to 0.06 per narrative, above every reproduced published method on the same evidence, but at the cost of completeness (0.121 against 0.596 for a deterministic template). The acceptance rule held its guarantee in every test period at the primary level, blocked every planted prompt-injection string and, with a strict ledger verifier, exposed every tested manipulation. Five of seven predictions were falsified and are reported as found.')
P('We believe the work suits Scientific Reports because it addresses a question of broad interest across computer science, digital forensics and the use of generated text as evidence, with methods that are fully specified, statistics that are reported with confidence intervals and multiplicity adjustment, and data and code that are public. It does not depend on proprietary models: every model is open, pinned by revision and hash, and runs on a central processing unit.')
P('Format and policies.', bold=True)
for t in ['The manuscript is one file in the journal’s one-column format with figures and tables inline (39 pages). It has 14 display items (six framework diagrams and eight results figures and tables). Because the journal guideline lists up to eight display items, I also provide an 8-item version in which the diagrams are grouped as panels of three figures, the results figures are merged into three figures and two tables are moved to the Supplementary Information; I am glad to proceed with whichever version the Editor prefers.',
          'The main text in the journal’s sense (Introduction, Literature review, Results, Discussion, Threats to validity, Limitations, Future scope and Conclusion) has about 4,100 words; the abstract has 186 words; the reference list has 69 entries, slightly above the guideline of 60, because each entry supports a stated claim.',
          'The manuscript is original, has not been published and is not under consideration elsewhere. No human or animal subjects were involved, no live malware was executed and only public datasets were used under their licences. The author declares no competing interests and received no specific funding.',
          'Data availability: all datasets are public at pinned commits. Code availability: the source code, configuration, derived data and the data-provenance manifest will be released at https://github.com/rijvan123/mem2story-llm (release v1.0.0) and archived on Zenodo; the DOI will be added before publication.']:
    p = d.add_paragraph(t, style='List Bullet'); p.alignment = J
P('Suggested reviewers.', bold=True)
P('The following researchers work on the topics of the manuscript and, to my knowledge, have no conflict of interest with me. Their current affiliations and e-mail addresses are given as I will confirm them at submission.')
for t in ['Prof. Mark Scanlon, School of Computer Science, University College Dublin, Ireland (digital forensics; evaluation of language models in forensic timeline analysis). E-mail: [to be confirmed].',
          'Prof. Felix Freiling, Department of Computer Science, Friedrich-Alexander-Universität Erlangen-Nürnberg, Germany (memory forensics; consistency of memory acquisition). E-mail: [to be confirmed].',
          'Prof. Ibrahim Baggili, Louisiana State University, USA (digital forensics; local language models for forensic questions). E-mail: [to be confirmed].',
          'Dr Davide Maiorca, Department of Electrical and Electronic Engineering, University of Cagliari, Italy (malware analysis; explainable memory forensics with language models). E-mail: [to be confirmed].']:
    p = d.add_paragraph(t, style='List Number'); p.alignment = J
P('Reviewers to exclude: none.', bold=False)
P('Prior discussion with an Editor or Editorial Board Member about this work: none.')
P('Thank you for considering this submission.')
P('Yours sincerely,\n\nRijvan Beg\nDepartment of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India\nrijvan.beg@gmail.com', align=WD_ALIGN_PARAGRAPH.LEFT)
cp = d.core_properties
cp.author = 'Rijvan Beg'; cp.last_modified_by = 'Rijvan Beg'; cp.title = 'Cover letter'; cp.comments = ''; cp.keywords = ''; cp.subject = ''
d.save('/tmp/s9/out/S9_cover_letter_13-Dec-2026.docx')
print('ok')

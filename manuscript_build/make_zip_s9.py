# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Builds the S9 code and data package (memveritas_code_data.zip): code, results and logs of the experiments and
the comparison, provenance files, the ATT&CK crosswalk, the manuscript and Supplementary Information build tools
and the figure sources. Raw data, model weights, the LoRA adapter, the key folder and anything from
EVTX-ATTACK-SAMPLES (O2) are left out. Usage: python3 -I make_zip_s9.py OUT.zip"""
import io, os, sys, zipfile

PF = '/mnt/project-files/08 Dec 2026 Mem2Story-LLM Memory-Forensics-Grounded Multimodal/'
TOP = 'memveritas_code_data'
SKIP_SUFFIX = ('.pyc', '.pt', '.gguf', '.safetensors', '.bin', '.pkl', '.key', '.pem')
SKIP_DIRS = {'__pycache__', 'keys'}
TREES = [('/tmp/s4work/code', 'code'),
         ('/tmp/s4work/ms9/src', 'manuscript_build/src'),
         ('/tmp/s9/figsrc', 'manuscript_build/figure_sources_diagrams'),
         ('/tmp/s9/si', 'manuscript_build/supplementary')]
FILES = [('/tmp/s4work/ms9/assemble.py', 'manuscript_build/assemble.py'), ('/tmp/s4work/ms9/v8.py', 'manuscript_build/v8.py'),
         ('/tmp/s4work/ms9/build.sh', 'manuscript_build/build.sh'), ('/tmp/s4work/ms9/pdf.sh', 'manuscript_build/pdf.sh'),
         ('/tmp/s4work/ms9/build_v8.sh', 'manuscript_build/build_v8.sh'), ('/tmp/s4work/ms9/pdf_v8.sh', 'manuscript_build/pdf_v8.sh'),
         ('/tmp/s4work/ms9/wc.py', 'manuscript_build/wc.py'), ('/tmp/s4work/ms9/placement.py', 'manuscript_build/placement.py'),
         ('/tmp/s4work/ms9/journal_end_matter.py', 'manuscript_build/journal_end_matter.py'),
         ('/tmp/s4work/s8/formatted.json', 'manuscript_build/references_formatted.json'),
         ('/tmp/s4work/ms9/main_refs.json', 'manuscript_build/main_refs.json'),
         ('/tmp/s4work/doc_tools/postprocess_docx_s9.py', 'manuscript_build/doc_tools/postprocess_docx_s9.py'),
         ('/tmp/s4work/doc_tools/build_html_s9.py', 'manuscript_build/doc_tools/build_html_s9.py'),
         ('/tmp/s4work/doc_tools/s9_print.css', 'manuscript_build/doc_tools/s9_print.css'),
         ('/tmp/s4work/doc_tools/si_print.css', 'manuscript_build/doc_tools/si_print.css'),
         ('/tmp/s4work/doc_tools/s7_template.html', 'manuscript_build/doc_tools/s7_template.html'),
         ('/tmp/s4work/doc_tools/pdf_author.py', 'manuscript_build/doc_tools/pdf_author.py'),
         ('/tmp/s9/titles.py', 'manuscript_build/titles.py'), ('/tmp/s9/fig10_relabel.py', 'manuscript_build/fig10_relabel.py'),
         ('/tmp/s9/vec_figs.py', 'manuscript_build/vec_figs.py'), ('/tmp/s9/vec_fig7.py', 'manuscript_build/vec_fig7.py'),
         ('/tmp/s9/make_zip_s9.py', 'manuscript_build/make_zip_s9.py'), ('/tmp/s9/shrink_docx.py', 'manuscript_build/shrink_docx.py'), ('/tmp/s9/cover_letter.py', 'manuscript_build/cover_letter.py'),
         ('/tmp/s4work/data/attack/attack_v20_1_crosswalk.csv', 'provenance/attack_v20_1_crosswalk.csv'),
         ('/tmp/s4work/provenance/data_provenance_log.csv', 'provenance/data_provenance_log.csv'),
         ('/tmp/s4work/provenance/models_manifest.csv', 'provenance/models_manifest.csv'),
         ('/tmp/s4work/provenance/sha256_manifest.txt', 'provenance/sha256_manifest.txt'),
         ('/tmp/s9/README_s9.md', 'README.md')]
ZIPS = [(PF + 'S5_results_12-Dec-2026/s5_results.zip', 's5_results/', ('results/', 'logs/'), 'experiments/'),
        (PF + 'S6_comparison_12-Dec-2026/s6_comparison.zip', 's6_comparison/', ('results/', 'logs/', 'literature/'), 'comparison/'),
        (PF + 'S3_model_08-Dec-2026/s3_model.zip', 's3_model/', ('s3_checks.py', 's2proto.py'), 'model_checks/')]


def main(dst):
    n = 0
    with zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for base, arc in TREES:
            for dp, dns, fns in os.walk(base):
                dns[:] = sorted(d for d in dns if d not in SKIP_DIRS)
                for f in sorted(fns):
                    if (arc.endswith('src') and f.startswith(('s2_', 's3_'))) or f.endswith(SKIP_SUFFIX) or f.endswith('.pdf') and 'supplementary' in arc or f.endswith('.html'):
                        continue
                    p = os.path.join(dp, f)
                    z.write(p, os.path.join(TOP, arc, os.path.relpath(p, base))); n += 1
        for p, arc in FILES:
            if os.path.exists(p):
                z.write(p, os.path.join(TOP, arc)); n += 1
            else:
                print('missing', p)
        for zp, pre, keep, arc in ZIPS:
            with zipfile.ZipFile(zp) as src:
                for i in src.infolist():
                    rel = i.filename[len(pre):]
                    if i.is_dir() or not rel.startswith(keep) or rel.endswith(SKIP_SUFFIX):
                        continue
                    z.writestr(os.path.join(TOP, arc, rel), src.read(i)); n += 1
    print(dst, n, 'files')


if __name__ == '__main__':
    main(sys.argv[1])

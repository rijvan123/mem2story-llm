# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Runs llama.cpp's convert_hf_to_gguf.py (pinned commit) for a Qwen3 model folder. Qwen3 ships a BPE
tokenizer.json and no tokenizer.model; the converter imports sentencepiece before it checks for that file
and then falls back to BPE. A stand-in module object lets the import succeed so the BPE path is taken;
sentencepiece is never used. Usage: python convert_gguf.py LLAMA_CPP_DIR MODEL_DIR OUT.gguf"""
import importlib.machinery, runpy, sys, types
llama_dir, model_dir, out = sys.argv[1:4]
stub = types.ModuleType("sentencepiece")                     # import only; never called
stub.SentencePieceProcessor = None
stub.__spec__ = importlib.machinery.ModuleSpec("sentencepiece", None)
sys.modules["sentencepiece"] = stub
sys.path.insert(0, llama_dir)
sys.argv = ["convert_hf_to_gguf.py", model_dir, "--outfile", out, "--outtype", "f16"]
runpy.run_path(f"{llama_dir}/convert_hf_to_gguf.py", run_name="__main__")

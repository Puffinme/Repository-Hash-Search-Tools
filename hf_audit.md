HF AUDIT

Hugging Face Model Hash Auditor

PURPOSE
Searches HuggingFace models and outputs SHA256 hashes for all files in selected repositories.
Results are displayed directly in the terminal.

REQUIREMENTS
Python 3
requests
huggingface_hub
tqdm

USAGE
python3 hf_audit.py                     Interactive mode, prompts for search query
python3 hf_audit.py "Qwen"              Search for models matching Qwen
python3 hf_audit.py "gpt2" --limit 20   Search with custom result limit

OPTIONS
query       Search query for model name or family
--limit     Maximum number of models to display (default 15)

OUTPUT
Displays formatted table with filename, SHA256 hash, and source (LFS Metadata or Calculated).

NOTES
LFS files use metadata hash (no download required).
Non-LFS files are streamed and hashed on the fly.






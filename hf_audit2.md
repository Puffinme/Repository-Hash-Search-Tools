HF AUDIT 2

Hugging Face Model Hash Auditor with File Output

PURPOSE
Searches HuggingFace models and outputs SHA256 hashes for all files in selected repositories.
Results are saved to a text file for further processing.

REQUIREMENTS
Python 3
requests
huggingface_hub
tqdm

USAGE
python3 hf_audit2.py                              Interactive mode, saves to audit_report.txt
python3 hf_audit2.py "Qwen"                       Search for Qwen models
python3 hf_audit2.py "gpt2" --output results.txt  Custom output file
python3 hf_audit2.py "gpt2" --limit 20            Search with custom result limit

OPTIONS
query       Search query for model name or family
--limit     Maximum number of models to display (default 15)
--output    Output file path (default audit_report.txt)

OUTPUT FORMAT
Results saved in normalized format:
  AUDIT TARGET: repo_name
  filename
  sha256hash
  (blank line)

NOTES
All progress and interactive output goes to stderr.
File output goes to the specified output file.
LFS files use metadata hash (no download required).
Non-LFS files are streamed and hashed on the fly.






import argparse
import hashlib
import sys
import requests
from typing import List, Dict, Optional
from huggingface_hub import HfApi, hf_hub_url
from huggingface_hub.utils import EntryNotFoundError, RepositoryNotFoundError
from tqdm import tqdm

# Configuration for output formatting
USER_AGENT = "DeepSearch-Audit/1.0"
DEFAULT_OUTPUT_FILE = "audit_report.txt"

def calculate_sha256_stream(url: str, desc: str) -> str:
    """
    Streams a file from a URL and calculates SHA256 without saving to disk.
    Used for non-LFS files.
    """
    sha256_hash = hashlib.sha256()
    try:
        # Stream the file to avoid memory overflow on unexpectedly large non-LFS files
        with requests.get(url, stream=True, headers={"User-Agent": USER_AGENT}) as r:
            r.raise_for_status()
            # Write progress to stderr so it doesn't mess up the piped output
            total_size = int(r.headers.get('content-length', 0))
            
            # If file is tiny, don't show progress bar to keep log clean
            if total_size < 1024 * 1024: 
                for chunk in r.iter_content(chunk_size=8192):
                    if chunk:
                        sha256_hash.update(chunk)
            else:
                with tqdm(total=total_size, unit='B', unit_scale=True, desc=f"Hashing {desc}", leave=False, file=sys.stderr) as pbar:
                    for chunk in r.iter_content(chunk_size=8192):
                        if chunk:
                            sha256_hash.update(chunk)
                            pbar.update(len(chunk))
                            
        return sha256_hash.hexdigest()
    except Exception as e:
        return f"ERROR: {str(e)}"

def get_repo_hashes(repo_id: str, api: HfApi, output_file):
    """
    Audits a single repository and writes normalized output to the provided file handle.
    """
    # Normalized header format
    print(f"AUDIT TARGET: {repo_id}", file=output_file)

    try:
        # Get all file info including LFS metadata
        model_info = api.model_info(repo_id, files_metadata=True)
        
        for sibling in model_info.siblings:
            filename = sibling.rfilename
            
            # Skip directories (which might appear as 0-byte entries in some views)
            if filename.endswith('/'):
                continue

            sha256 = "N/A"

            if sibling.lfs:
                # OPTIMIZATION: If it's LFS, we trust the pointer file from the server metadata.
                sha256 = sibling.lfs.get('sha256')
            else:
                # FALLBACK: Standard Git file (json, py, txt).
                # We must download/stream to hash it.
                url = hf_hub_url(repo_id=repo_id, filename=filename)
                sha256 = calculate_sha256_stream(url, filename)

            # Normalized output format: Filename, newline, Hash, newline
            print(f"{filename}", file=output_file)
            print(f"{sha256}", file=output_file)
            print(file=output_file) # Blank line separator

    except RepositoryNotFoundError:
        print(f"Error: Repository {repo_id} not found or is private.", file=sys.stderr)
    except Exception as e:
        print(f"Critical Error: {e}", file=sys.stderr)

def list_and_select_models(search_query: str, api: HfApi, limit: int = 20) -> List[str]:
    """
    Searches for models and prompts user for selection.
    """
    print(f"\n[*] Searching for models matching '{search_query}' (Limit: {limit})...", file=sys.stderr)
    
    # Sort by downloads to show most relevant/popular models first
    models = list(api.list_models(search=search_query, sort="downloads", direction=-1, limit=limit))

    if not models:
        print("[!] No models found.", file=sys.stderr)
        return []

    print(f"\n{'IDX':<4} | {'MODEL ID':<60} | {'DOWNLOADS'}", file=sys.stderr)
    print("-" * 80, file=sys.stderr)
    
    for i, model in enumerate(models):
        print(f"{i+1:<4} | {model.modelId:<60} | {model.downloads}", file=sys.stderr)

    print("-" * 80, file=sys.stderr)
    print("Options:", file=sys.stderr)
    print("  [1-N] : Enter a single number to audit one model.", file=sys.stderr)
    print("  all   : Audit ALL listed models.", file=sys.stderr)
    print("  exit  : Quit.", file=sys.stderr)
    
    choice = input("\nSelect option: ").strip().lower()

    if choice == 'exit':
        sys.exit(0)
    
    if choice == 'all':
        return [m.modelId for m in models]
    
    try:
        idx = int(choice) - 1
        if 0 <= idx < len(models):
            return [models[idx].modelId]
        else:
            print("[!] Invalid index.", file=sys.stderr)
            return []
    except ValueError:
        print("[!] Invalid input.", file=sys.stderr)
        return []

def main():
    parser = argparse.ArgumentParser(description="Hugging Face Recursive Hash Auditor")
    parser.add_argument("query", nargs="?", help="Search query (e.g., 'Qwen/Qwen2.5')")
    parser.add_argument("--limit", type=int, default=15, help="Max models to list in search")
    parser.add_argument("--output", type=str, default=DEFAULT_OUTPUT_FILE, help=f"Output file (default: {DEFAULT_OUTPUT_FILE})")
    args = parser.parse_args()

    api = HfApi()

    query = args.query
    if not query:
        query = input("Enter model family to search (e.g., Qwen/): ").strip()

    targets = list_and_select_models(query, api, args.limit)

    if not targets:
        print("No targets selected. Exiting.", file=sys.stderr)
        return

    print(f"\n[*] Starting Deep Audit on {len(targets)} repositories...", file=sys.stderr)
    print(f"[*] Saving results to: {args.output}", file=sys.stderr)
    
    with open(args.output, "w", encoding="utf-8") as f:
        for repo in targets:
            print(f"[*] Processing: {repo}", file=sys.stderr)
            get_repo_hashes(repo, api, output_file=f)
    
    print(f"\n[+] Audit Complete. Results saved to {args.output}", file=sys.stderr)

if __name__ == "__main__":
    main()
import argparse
import hashlib
import sys
import requests
from typing import List, Dict, Optional
from huggingface_hub import HfApi, hf_hub_url
from huggingface_hub.utils import EntryNotFoundError, RepositoryNotFoundError
from tqdm import tqdm

# Configuration for output formatting
COLUMN_WIDTH_FILE = 60
COLUMN_WIDTH_HASH = 64
USER_AGENT = "DeepSearch-Audit/1.0"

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
            # Use tqdm for visual feedback on larger downloads
            total_size = int(r.headers.get('content-length', 0))
            
            # If file is tiny, don't show progress bar to keep log clean
            if total_size < 1024 * 1024: 
                for chunk in r.iter_content(chunk_size=8192):
                    if chunk:
                        sha256_hash.update(chunk)
            else:
                with tqdm(total=total_size, unit='B', unit_scale=True, desc=f"Hashing {desc}", leave=False) as pbar:
                    for chunk in r.iter_content(chunk_size=8192):
                        if chunk:
                            sha256_hash.update(chunk)
                            pbar.update(len(chunk))
                            
        return sha256_hash.hexdigest()
    except Exception as e:
        return f"ERROR: {str(e)}"

def get_repo_hashes(repo_id: str, api: HfApi):
    """
    Audits a single repository.
    """
    print(f"\n{'='*126}")
    print(f"AUDIT TARGET: {repo_id}")
    print(f"{'='*126}")
    print(f"{'FILENAME':<{COLUMN_WIDTH_FILE}} | {'SHA256 HASH':<{COLUMN_WIDTH_HASH}} | {'SOURCE'}")
    print(f"{'-'*126}")

    try:
        # Get all file info including LFS metadata
        model_info = api.model_info(repo_id, files_metadata=True)
        
        for sibling in model_info.siblings:
            filename = sibling.rfilename
            
            # Skip directories (which might appear as 0-byte entries in some views)
            if filename.endswith('/'):
                continue

            sha256 = "N/A"
            source = "UNKNOWN"

            if sibling.lfs:
                # OPTIMIZATION: If it's LFS, we trust the pointer file from the server metadata.
                # This prevents downloading GBs of data.
                sha256 = sibling.lfs.get('sha256')
                source = "LFS Metadata"
            else:
                # FALLBACK: Standard Git file (json, py, txt).
                # We must download/stream to hash it.
                url = hf_hub_url(repo_id=repo_id, filename=filename)
                sha256 = calculate_sha256_stream(url, filename)
                source = "Calculated (Stream)"

            # Truncate filename if too long for display
            display_name = (filename[:COLUMN_WIDTH_FILE-3] + '...') if len(filename) > COLUMN_WIDTH_FILE else filename
            
            print(f"{display_name:<{COLUMN_WIDTH_FILE}} | {sha256:<{COLUMN_WIDTH_HASH}} | {source}")

    except RepositoryNotFoundError:
        print(f"Error: Repository {repo_id} not found or is private.")
    except Exception as e:
        print(f"Critical Error: {e}")

def list_and_select_models(search_query: str, api: HfApi, limit: int = 20) -> List[str]:
    """
    Searches for models and prompts user for selection.
    """
    print(f"\n[*] Searching for models matching '{search_query}' (Limit: {limit})...")
    
    # Sort by downloads to show most relevant/popular models first
    models = list(api.list_models(search=search_query, sort="downloads", direction=-1, limit=limit))

    if not models:
        print("[!] No models found.")
        return []

    print(f"\n{'IDX':<4} | {'MODEL ID':<60} | {'DOWNLOADS'}")
    print("-" * 80)
    
    for i, model in enumerate(models):
        print(f"{i+1:<4} | {model.modelId:<60} | {model.downloads}")

    print("-" * 80)
    print("Options:")
    print("  [1-N] : Enter a single number to audit one model.")
    print("  all   : Audit ALL listed models.")
    print("  exit  : Quit.")
    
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
            print("[!] Invalid index.")
            return []
    except ValueError:
        print("[!] Invalid input.")
        return []

def main():
    parser = argparse.ArgumentParser(description="Hugging Face Recursive Hash Auditor")
    parser.add_argument("query", nargs="?", help="Search query (e.g., 'Qwen/Qwen2.5')")
    parser.add_argument("--limit", type=int, default=15, help="Max models to list in search")
    args = parser.parse_args()

    api = HfApi()

    query = args.query
    if not query:
        query = input("Enter model family to search (e.g., Qwen): ").strip()

    targets = list_and_select_models(query, api, args.limit)

    if not targets:
        print("No targets selected. Exiting.")
        return

    print(f"\n[*] Starting Deep Audit on {len(targets)} repositories...")
    for repo in targets:
        get_repo_hashes(repo, api)

if __name__ == "__main__":
    main()
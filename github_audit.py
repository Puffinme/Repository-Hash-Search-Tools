import argparse
import hashlib
import sys
import json
import os
import re
import requests
from typing import List, Dict, Optional, Tuple
from tqdm import tqdm

GITHUB_API = "https://api.github.com"
USER_AGENT = "DeepSearch-Audit/1.0"
DEFAULT_OUTPUT_FILE = "audit_report_github.txt"

# Regex to detect Git LFS pointer files
LFS_POINTER_REGEX = re.compile(r"version https://git-lfs\.github\.com/spec/v1\s+oid sha256:([a-f0-9]{64})\s+size \d+", re.MULTILINE)

class GitHubAuditor:
    def __init__(self, token: str = None):
        self.headers = {
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": USER_AGENT
        }
        if token:
            self.headers["Authorization"] = f"Bearer {token}"
        else:
            print("[!] WARNING: No GitHub Token provided. Rate limit is 60 requests/hour.", file=sys.stderr)

    def _request(self, url: str, stream: bool = False):
        """Wrapper to handle rate limits and errors."""
        try:
            response = requests.get(url, headers=self.headers, stream=stream)
            if response.status_code == 403 and "rate limit" in response.text.lower():
                print("\n[!] CRITICAL: GitHub API Rate Limit Exceeded.", file=sys.stderr)
                print("[!] Please provide a token via --token or GITHUB_TOKEN env var.", file=sys.stderr)
                sys.exit(1)
            response.raise_for_status()
            return response
        except requests.exceptions.RequestException as e:
            print(f"[!] Request Error: {e}", file=sys.stderr)
            return None

    def search_repositories(self, query: str, limit: int = 15, name_only: bool = False, 
                            sort_by: str = "forks") -> List[Dict]:
        """
        Searches GitHub repositories matching the query.
        Results are re-sorted to prioritize repos with keyword in org/repo name.
        sort_by: 'stars' or 'forks' for secondary ranking within tiers.
        """
        print(f"[*] Querying GitHub for: '{query}'...", file=sys.stderr)
        
        # Use 'in:name' qualifier if name_only flag is set
        search_query = f"{query} in:name" if name_only else query
        
        # Fetch extra results to ensure we capture repos with keyword in name
        fetch_count = max(limit * 3, 50)
        url = f"{GITHUB_API}/search/repositories?q={search_query}&sort=stars&order=desc&per_page={fetch_count}"
        res = self._request(url)
        if not res:
            return []
        
        data = res.json()
        items = data.get("items", [])
        
        # Re-sort: prioritize repos where query appears in org or repo name
        query_lower = query.lower()
        
        def sort_key(repo):
            owner = repo['owner']['login'].lower()
            name = repo['name'].lower()
            metric = repo['forks_count'] if sort_by == "forks" else repo['stargazers_count']
            
            if query_lower in owner:
                tier = 0
            elif query_lower in name:
                tier = 1
            else:
                tier = 2
            
            # Within each tier, sort by chosen metric descending (negate for ascending sort)
            return (tier, -metric)
        
        items.sort(key=sort_key)
        # Return only the requested limit after sorting
        return items[:limit]

    def get_default_branch(self, owner: str, repo: str) -> str:
        """Retrieves the default branch (main/master) of a repo."""
        url = f"{GITHUB_API}/repos/{owner}/{repo}"
        res = self._request(url)
        if res:
            return res.json().get("default_branch", "main")
        return "main"

    def calculate_stream_hash(self, url: str, desc: str) -> str:
        """Streams a file from a Raw URL and calculates SHA256."""
        sha256_hash = hashlib.sha256()
        try:
            with requests.get(url, stream=True, headers=self.headers) as r:
                r.raise_for_status()
                total_size = int(r.headers.get('content-length', 0))
                
                # Silent if small, progress bar if large
                if total_size < 1024 * 1024 * 5: # 5MB
                    for chunk in r.iter_content(chunk_size=8192):
                        if chunk: sha256_hash.update(chunk)
                else:
                    with tqdm(total=total_size, unit='B', unit_scale=True, desc=f"Hashing {desc}", leave=False, file=sys.stderr) as pbar:
                        for chunk in r.iter_content(chunk_size=8192):
                            if chunk:
                                sha256_hash.update(chunk)
                                pbar.update(len(chunk))
            return sha256_hash.hexdigest()
        except Exception as e:
            return f"ERROR: {str(e)}"

    def process_repo_files(self, owner: str, repo: str, output_file, path_filter: str = None):
        """
        Recursively lists files and determines hashes via LFS pointer or streaming.
        If path_filter is provided, only files whose path contains the filter string are processed.
        """
        branch = self.get_default_branch(owner, repo)
        tree_url = f"{GITHUB_API}/repos/{owner}/{repo}/git/trees/{branch}?recursive=1"
        
        print(f"[*] Fetching file tree for {owner}/{repo} ({branch})...", file=sys.stderr)
        res = self._request(tree_url)
        if not res:
            return

        tree_data = res.json()
        if tree_data.get("truncated"):
            print("[!] WARNING: File tree truncated by GitHub (too many files).", file=sys.stderr)

        # Filter to only blobs (files)
        files = [item for item in tree_data.get("tree", []) if item["type"] == "blob"]
        total_files = len(files)
        
        # Apply path filter if specified
        if path_filter:
            filter_lower = path_filter.lower()
            files = [f for f in files if filter_lower in f["path"].lower()]
            print(f"[*] Found {total_files} files, {len(files)} match path filter '{path_filter}'", file=sys.stderr)
        
        file_count = len(files)
        
        if file_count == 0:
            print("[!] No files to process after filtering.", file=sys.stderr)
            return
        
        print(f"[*] Found {file_count} files to process...", file=sys.stderr)
        print(f"AUDIT TARGET: {owner}/{repo}", file=output_file)
        output_file.flush()

        # Progress bar for overall file processing
        for item in tqdm(files, desc="Processing files", unit="file", file=sys.stderr):
            path = item["path"]
            size = item.get("size", 0)
            sha = "N/A"

            raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"

            if size < 1024: 
                # Download the small content to inspect
                try:
                    content_resp = requests.get(raw_url, headers=self.headers)
                    content_resp.raise_for_status()
                    content_bytes = content_resp.content
                    content_str = content_bytes.decode('utf-8', errors='ignore')

                    # Check for LFS signature
                    lfs_match = LFS_POINTER_REGEX.search(content_str)
                    
                    if lfs_match:
                        # IT IS LFS: Use the hash from the pointer
                        sha = lfs_match.group(1)
                    else:
                        # NOT LFS: Hash the actual small content
                        sha = hashlib.sha256(content_bytes).hexdigest()
                except Exception as e:
                    sha = f"ERROR: {str(e)}"
            else:
                # Large file in tree means it's NOT LFS-tracked (or LFS wasn't used correctly).
                # We must stream and hash.
                sha = self.calculate_stream_hash(raw_url, path[:40])

            # Normalized Output
            print(f"{path}", file=output_file)
            print(f"{sha}", file=output_file)
            print(file=output_file)
            output_file.flush()

def main():
    parser = argparse.ArgumentParser(description="GitHub Recursive Hash Auditor")
    parser.add_argument("query", nargs="?", help="Search query (e.g., 'MoonshotAI/Kimi')")
    parser.add_argument("--token", help="GitHub Personal Access Token (or set GITHUB_TOKEN env)")
    parser.add_argument("--limit", type=int, default=15, help="Max repos to list")
    parser.add_argument("--output", type=str, default=DEFAULT_OUTPUT_FILE, help="Output file")
    parser.add_argument("--name-only", action="store_true", 
                        help="Only search repos with keyword in their name (not just description)")
    parser.add_argument("--path-filter", type=str, default=None,
                        help="Only hash files whose path contains this string (case-insensitive)")
    parser.add_argument("--sort-by", type=str, choices=["stars", "forks"], default="forks",
                        help="Sort results by: stars or forks (default: forks)")
    args = parser.parse_args()

    # Auth handling
    token = args.token or os.environ.get("GITHUB_TOKEN")
    auditor = GitHubAuditor(token)

    # Input handling
    query = args.query
    if not query:
        print("--- GitHub Hash Auditor ---", file=sys.stderr)
        query = input("Enter repository keyword to search (e.g. 'Kimi-K2'): ").strip()

    # Search Phase
    repos = auditor.search_repositories(query, args.limit, name_only=args.name_only, 
                                        sort_by=args.sort_by)
    if not repos:
        print("[!] No repositories found.", file=sys.stderr)
        sys.exit(0)

    # Selection Menu - mark repos with keyword in name
    query_lower = query.lower()
    print(f"\n{'IDX':<4} | {'REPO NAME':<45} | {'FORKS':<8} | {'STARS':<8} | MATCH", file=sys.stderr)
    print("-" * 85, file=sys.stderr)
    for i, repo in enumerate(repos):
        owner = repo['owner']['login'].lower()
        name = repo['name'].lower()
        # Mark repos where keyword appears in org or repo name
        if query_lower in owner:
            match_type = "ORG"
        elif query_lower in name:
            match_type = "NAME"
        else:
            match_type = "-"
        print(f"{i+1:<4} | {repo['full_name']:<45} | {repo['forks_count']:<8} | {repo['stargazers_count']:<8} | {match_type}", file=sys.stderr)
    
    print("-" * 85, file=sys.stderr)
    print(f"Sorted by: {args.sort_by.upper()} | Options: [1-N] specific, 'all', 'exit'", file=sys.stderr)
    print("Match: ORG=keyword in org, NAME=keyword in repo name", file=sys.stderr)
    
    choice = input("\nSelect option: ").strip().lower()
    
    targets = []
    if choice == 'exit':
        sys.exit(0)
    elif choice == 'all':
        targets = repos
    else:
        try:
            idx = int(choice) - 1
            if 0 <= idx < len(repos):
                targets = [repos[idx]]
            else:
                print("[!] Invalid selection.", file=sys.stderr)
                sys.exit(1)
        except ValueError:
            print("[!] Invalid input.", file=sys.stderr)
            sys.exit(1)

    print(f"\n[*] Starting GitHub Audit on {len(targets)} repositories...", file=sys.stderr)
    print(f"[*] Saving results to: {args.output}", file=sys.stderr)

    with open(args.output, "w", encoding="utf-8") as f:
        for repo in targets:
            auditor.process_repo_files(repo['owner']['login'], repo['name'], 
                                       output_file=f, path_filter=args.path_filter)

    print(f"\n[+] Audit Complete. Check {args.output}", file=sys.stderr)

if __name__ == "__main__":
    main()
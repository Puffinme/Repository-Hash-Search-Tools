import argparse
import hashlib
import sys
import json
import requests
import tarfile
import io
from typing import List, Dict, Optional
from tqdm import tqdm

# --- Configuration ---
NPM_REGISTRY_API = "https://registry.npmjs.org"
SEARCH_API = "https://registry.npmjs.org/-/v1/search"
USER_AGENT = "DeepSearch-Intel/1.0"
DEFAULT_OUTPUT_FILE = "audit_report_npm.txt"

class NPMAuditor:
    def __init__(self):
        self.headers = {
            "User-Agent": USER_AGENT
        }

    def _request(self, url: str, stream: bool = False):
        """Wrapper to handle errors."""
        try:
            response = requests.get(url, headers=self.headers, stream=stream)
            response.raise_for_status()
            return response
        except requests.exceptions.RequestException as e:
            print(f"[!] Request Error: {e}", file=sys.stderr)
            return None

    def search_packages(self, query: str, limit: int = 15) -> List[Dict]:
        """Searches NPM registry matching the query."""
        print(f"[*] Querying NPM Registry for: '{query}'...", file=sys.stderr)
        
        params = {
            "text": query,
            "size": limit,
            "popularity": 1.0 # Weight by popularity to filter noise, though for malware 0 might be better
        }
        
        try:
            res = requests.get(SEARCH_API, params=params, headers=self.headers)
            res.raise_for_status()
            data = res.json()
            
            # Extract relevant fields from NPM's specific response structure
            results = []
            for item in data.get("objects", []):
                pkg = item["package"]
                results.append({
                    "name": pkg["name"],
                    "version": pkg["version"],
                    "description": pkg.get("description", "No description"),
                    "links": pkg.get("links", {})
                })
            return results
        except Exception as e:
            print(f"[!] Search Failed: {e}", file=sys.stderr)
            return []

    def get_package_metadata(self, package_name: str) -> Optional[Dict]:
        """Retrieves metadata for a specific package."""
        url = f"{NPM_REGISTRY_API}/{package_name}"
        res = self._request(url)
        return res.json() if res else None

    def process_package(self, package_name: str, output_file, version_tag: str = "latest"):
        """
        Streams the NPM tarball, extracts files in memory, and hashes them.
        """
        metadata = self.get_package_metadata(package_name)
        if not metadata:
            return

        # Resolve version tag to actual version number
        if version_tag == "latest":
            version = metadata.get("dist-tags", {}).get("latest")
        else:
            version = version_tag

        if not version or version not in metadata.get("versions", {}):
            print(f"[!] Version {version} not found for {package_name}", file=sys.stderr)
            return

        # Get the tarball URL
        version_data = metadata["versions"][version]
        dist_url = version_data.get("dist", {}).get("tarball")
        
        if not dist_url:
            print(f"[!] No tarball URL found for {package_name}@{version}", file=sys.stderr)
            return

        print(f"[*] Fetching tarball for {package_name}@{version}...", file=sys.stderr)
        print(f"AUDIT TARGET: npm/{package_name}@{version}", file=output_file)
        output_file.flush()

        try:
            # Stream the tarball
            with requests.get(dist_url, stream=True, headers=self.headers) as r:
                r.raise_for_status()
                
                # We need to wrap the raw stream in BytesIO because tarfile needs seek capabilities 
                # for some operations, though 'r|gz' works sequentially. 
                # Ideally, we read the stream directly into tarfile.open via fileobj
                file_stream = r.raw
                
                # Use tarfile to open the stream (decompression happens on the fly)
                # mode='r|gz' means open for reading with gzip compression as a stream (no seek)
                with tarfile.open(fileobj=file_stream, mode='r|gz') as tar:
                    for member in tar:
                        if not member.isfile():
                            continue

                        # NPM packages usually wrap contents in a 'package/' root folder. 
                        # We keep the name as is.
                        filename = member.name
                        
                        # Extract file object
                        f = tar.extractfile(member)
                        if f:
                            sha256_hash = hashlib.sha256()
                            # Read in chunks to handle large files in the tarball
                            while chunk := f.read(8192):
                                sha256_hash.update(chunk)
                            
                            hex_digest = sha256_hash.hexdigest()
                            
                            # Normalized Output
                            print(f"{filename}", file=output_file)
                            print(f"{hex_digest}", file=output_file)
                            print(file=output_file)
                            output_file.flush()

        except Exception as e:
            print(f"[!] Error processing tarball: {e}", file=sys.stderr)

def main():
    parser = argparse.ArgumentParser(description="NPM Recursive Hash Auditor")
    parser.add_argument("query", nargs="?", help="Search query (e.g., 'express')")
    parser.add_argument("--limit", type=int, default=15, help="Max packages to list")
    parser.add_argument("--output", type=str, default=DEFAULT_OUTPUT_FILE, help="Output file")
    args = parser.parse_args()

    auditor = NPMAuditor()

    # Input handling
    query = args.query
    if not query:
        print("--- NPM Hash Auditor ---", file=sys.stderr)
        query = input("Enter package keyword to search: ").strip()

    # Search Phase
    packages = auditor.search_packages(query, args.limit)
    if not packages:
        print("[!] No packages found.", file=sys.stderr)
        sys.exit(0)

    # Selection Menu
    print(f"\n{'IDX':<4} | {'PACKAGE NAME':<40} | {'VERSION':<15}", file=sys.stderr)
    print("-" * 65, file=sys.stderr)
    for i, pkg in enumerate(packages):
        print(f"{i+1:<4} | {pkg['name']:<40} | {pkg['version']:<15}", file=sys.stderr)
    
    print("-" * 65, file=sys.stderr)
    print("Options: [1-N] specific, 'all', 'exit'", file=sys.stderr)
    
    choice = input("\nSelect option: ").strip().lower()
    
    targets = []
    if choice == 'exit':
        sys.exit(0)
    elif choice == 'all':
        targets = packages
    else:
        try:
            idx = int(choice) - 1
            if 0 <= idx < len(packages):
                targets = [packages[idx]]
            else:
                print("[!] Invalid selection.", file=sys.stderr)
                sys.exit(1)
        except ValueError:
            print("[!] Invalid input.", file=sys.stderr)
            sys.exit(1)

    print(f"\n[*] Starting NPM Audit on {len(targets)} packages...", file=sys.stderr)
    print(f"[*] Saving results to: {args.output}", file=sys.stderr)

    with open(args.output, "w", encoding="utf-8") as f:
        for pkg in tqdm(targets, desc="Auditing Packages"):
            auditor.process_package(pkg['name'], output_file=f)

    print(f"\n[+] Audit Complete. Check {args.output}", file=sys.stderr)

if __name__ == "__main__":
    main()
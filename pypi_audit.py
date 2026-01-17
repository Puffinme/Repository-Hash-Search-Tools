import argparse
import hashlib
import sys
import requests
import zipfile
import tarfile
import io
import xmlrpc.client
from typing import List, Dict, Optional
from tqdm import tqdm

# --- Configuration ---
PYPI_JSON_API = "https://pypi.org/pypi"
PYPI_XMLRPC_API = "https://pypi.org/pypi"
USER_AGENT = "DeepSearch-Intel/1.0"
DEFAULT_OUTPUT_FILE = "audit_report_pypi.txt"

class PyPIAuditor:
    def __init__(self):
        self.headers = {
            "User-Agent": USER_AGENT
        }
        # XML-RPC client for search functionality
        self.rpc_client = xmlrpc.client.ServerProxy(PYPI_XMLRPC_API)

    def search_packages(self, query: str, limit: int = 15) -> List[Dict]:
        """
        Searches PyPI using XML-RPC.
        Note: PyPI XML-RPC search can be heavy/slow.
        """
        print(f"[*] Querying PyPI XML-RPC for: '{query}'...", file=sys.stderr)
        
        try:
            # Search usually returns a list of dictionaries with 'name', 'summary', 'version'
            # We search for name matches or summary matches
            hits = self.rpc_client.search({'name': query, 'summary': query}, 'or')
            
            # Sort by name length (heuristic for relevance) and limit
            # Deduplicate by name (XMLRPC returns multiple versions)
            seen = set()
            unique_hits = []
            for hit in hits:
                if hit['name'] not in seen:
                    unique_hits.append(hit)
                    seen.add(hit['name'])
            
            # Sort exact matches to top
            unique_hits.sort(key=lambda x: (len(x['name']), x['name']))
            return unique_hits[:limit]

        except Exception as e:
            print(f"[!] XML-RPC Search Failed: {e}", file=sys.stderr)
            # Fallback: Just return the query itself as a direct target if search fails
            return [{"name": query, "version": "latest", "summary": "Direct Lookup"}]

    def get_package_metadata(self, package_name: str) -> Optional[Dict]:
        """Retrieves JSON metadata for a specific package."""
        url = f"{PYPI_JSON_API}/{package_name}/json"
        try:
            res = requests.get(url, headers=self.headers)
            if res.status_code == 404:
                return None
            res.raise_for_status()
            return res.json()
        except Exception as e:
            print(f"[!] Metadata fetch failed: {e}", file=sys.stderr)
            return None

    def process_package(self, package_name: str, output_file, version_tag: str = "latest"):
        """
        Downloads all distribution files (Wheels/Source) for a version and hashes contents.
        """
        metadata = self.get_package_metadata(package_name)
        if not metadata:
            print(f"[!] Package '{package_name}' not found.", file=sys.stderr)
            return

        # Determine version
        if version_tag == "latest":
            version = metadata.get("info", {}).get("version")
        else:
            version = version_tag

        if not version or version not in metadata.get("releases", {}):
            print(f"[!] Version {version} not found for {package_name}", file=sys.stderr)
            return

        release_files = metadata["releases"][version]
        if not release_files:
            print(f"[!] No files found for {package_name}@{version}", file=sys.stderr)
            return

        print(f"[*] Found {len(release_files)} distributions for {package_name}@{version}...", file=sys.stderr)

        for dist in release_files:
            filename = dist.get("filename")
            url = dist.get("url")
            packagetype = dist.get("packagetype") # 'bdist_wheel' or 'sdist'

            if not url: 
                continue

            print(f"[*] Processing: {filename}", file=sys.stderr)
            print(f"AUDIT TARGET: pypi/{package_name}@{version}/{filename}", file=output_file)
            output_file.flush()

            try:
                # Stream download to memory buffer
                with requests.get(url, stream=True, headers=self.headers) as r:
                    r.raise_for_status()
                    total_size = int(r.headers.get('content-length', 0))
                    
                    # Create in-memory bytes buffer
                    file_buffer = io.BytesIO()
                    
                    with tqdm(total=total_size, unit='B', unit_scale=True, desc="Downloading", leave=False, file=sys.stderr) as pbar:
                        for chunk in r.iter_content(chunk_size=8192):
                            file_buffer.write(chunk)
                            pbar.update(len(chunk))
                    
                    file_buffer.seek(0) # Rewind for reading

                    # Handle Archive Types
                    if filename.endswith(".whl") or filename.endswith(".zip"):
                        self._process_zip(file_buffer, output_file)
                    elif filename.endswith(".tar.gz") or filename.endswith(".tgz"):
                        self._process_tar(file_buffer, output_file)
                    else:
                        print(f"[!] Skipping unsupported format: {filename}", file=sys.stderr)

            except Exception as e:
                print(f"[!] Error processing {filename}: {e}", file=sys.stderr)

    def _process_zip(self, file_buffer, output_file):
        """Extracts and hashes files from a ZIP (Wheel) archive."""
        try:
            with zipfile.ZipFile(file_buffer) as z:
                for name in z.namelist():
                    if name.endswith("/"): continue
                    
                    with z.open(name) as f:
                        sha256 = hashlib.sha256(f.read()).hexdigest()
                        
                        print(f"{name}", file=output_file)
                        print(f"{sha256}", file=output_file)
                        print(file=output_file)
        except zipfile.BadZipFile:
            print("[!] Invalid ZIP/Wheel file.", file=sys.stderr)

    def _process_tar(self, file_buffer, output_file):
        """Extracts and hashes files from a Tar archive."""
        try:
            with tarfile.open(fileobj=file_buffer, mode="r:gz") as t:
                for member in t:
                    if not member.isfile(): continue
                    
                    f = t.extractfile(member)
                    if f:
                        sha256 = hashlib.sha256(f.read()).hexdigest()
                        
                        print(f"{member.name}", file=output_file)
                        print(f"{sha256}", file=output_file)
                        print(file=output_file)
        except tarfile.ReadError:
            print("[!] Invalid Tar file.", file=sys.stderr)

def main():
    parser = argparse.ArgumentParser(description="PyPI Recursive Hash Auditor")
    parser.add_argument("query", nargs="?", help="Search query (e.g., 'requests')")
    parser.add_argument("--limit", type=int, default=15, help="Max packages to list")
    parser.add_argument("--output", type=str, default=DEFAULT_OUTPUT_FILE, help="Output file")
    args = parser.parse_args()

    auditor = PyPIAuditor()

    # Input handling
    query = args.query
    if not query:
        print("--- PyPI Hash Auditor ---", file=sys.stderr)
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
        print(f"{i+1:<4} | {pkg['name']:<40} | {pkg.get('version', 'latest'):<15}", file=sys.stderr)
    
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

    print(f"\n[*] Starting PyPI Audit on {len(targets)} packages...", file=sys.stderr)
    print(f"[*] Saving results to: {args.output}", file=sys.stderr)

    with open(args.output, "w", encoding="utf-8") as f:
        for pkg in tqdm(targets, desc="Auditing Packages"):
            auditor.process_package(pkg['name'], output_file=f)

    print(f"\n[+] Audit Complete. Check {args.output}", file=sys.stderr)

if __name__ == "__main__":
    main()
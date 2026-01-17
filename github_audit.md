GitHub SHA256 Hash Search  Script

# Overview

This script searches GitHub repositories and generates SHA256 hashes for all files.
It is designed for auditing model repositories and verifying file integrity.
The script handles Git LFS pointer files by extracting the hash from the pointer
rather than hashing the pointer content itself.

# Features

- Search GitHub repositories by keyword
- Prioritizes repositories where the keyword appears in the org or repo name
- Recursive file tree traversal with progress indication
- SHA256 hash calculation via streaming (memory efficient for large files)
- Git LFS pointer detection and hash extraction
- Path filtering to process only specific files within a repository
- Output saved to text file for comparison and auditing

# Requirements

Python 3.7 or higher
Required packages: requests, tqdm

Install dependencies:
pip install requests tqdm

# GitHub Personal Access Token Setup

Without a token, GitHub limits you to 60 API requests per hour.
With a token, you get 5000 requests per hour.

Step 1: Create a Personal Access Token

1. Go to GitHub Settings at https://github.com/settings/personal-access-tokens
2. Click Generate new token (classic)
3. Give it a name like "audit-script"
4. Select scope: public_repo (read-only access to public repos)
5. Click Generate token
6. Copy the token immediately (you cannot see it again)

Step 2: Set the token as an environment variable
For current session only:
export GITHUB_TOKEN="ghp_your_token_here"

For permanent use, add to your shell profile:
echo 'export GITHUB_TOKEN="ghp_your_token_here"' >> ~/.zshrc
source ~/.zshrc

Or pass it directly when running:
python3 github_audit.py qwen --token ghp_your_token_here

# Usage Examples

Basic search (interactive mode):
python3 github_audit.py

Search for a specific keyword:
python3 github_audit.py qwen

Only show repos with keyword in the name:
python3 github_audit.py qwen --name-only

Filter files by path pattern (only hash files containing "qwen" in path):
python3 github_audit.py qwen --path-filter qwen

Sort by stars instead of forks:
python3 github_audit.py qwen --sort-by stars

Specify output file:
python3 github_audit.py qwen --output qwen_audit.txt

Increase number of results:
python3 github_audit.py qwen --limit 30

# Command Line Options

query Search keyword (optional, prompts if not provided)
--token GitHub Personal Access Token
--limit Maximum repos to display (default: 15)
--output Output file path (default: audit_report_github.txt)
--name-only Only search repos with keyword in their name
--path-filter Only hash files whose path contains this string
--sort-by Sort results by: stars or forks (default: forks)

# Output Format

The output file contains entries in this format:

AUDIT TARGET: owner/repo
path/to/file.py
abc123...def456 (64 character SHA256 hash)

path/to/another/file.go
789abc...xyz012

Each file entry includes the relative path and its SHA256 hash.

# Display Columns

IDX Row number for selection
REPO Full repository name (owner/repo)
FORKS Number of times the repo has been forked
STARS Number of stars
MATCH Indicates if keyword is in ORG name, repo NAME, or neither (-)

# Notes

- Repositories with keyword in org/repo name appear first
- Large files are streamed to avoid memory issues
- Git LFS files use the hash from the LFS pointer
- Progress bar shows file processing status
- Results are written incrementally (you can tail the output file)

NPM Audit Tool Documentation

OVERVIEW
The npm_audit.py script is a command-line tool that searches the NPM registry for packages, downloads their tarballs, extracts all files, and computes SHA256 hashes for each file. This tool is useful for auditing NPM packages and generating hash reports for security analysis.

PURPOSE
This tool performs recursive hash auditing of NPM packages by:
- Searching the NPM registry for packages matching a query
- Allowing interactive selection of packages to audit
- Downloading package tarballs from the NPM registry
- Extracting files from tarballs in memory
- Computing SHA256 hashes for each file
- Writing results to an output file

USAGE
Basic usage:
python npm_audit.py [query] [options]

Command line arguments:
- query (optional): Search query keyword for NPM packages. If not provided, the script will prompt for input.
- --limit: Maximum number of packages to display in search results. Default is 15.
- --output: Output file path for the audit report. Default is audit_report_npm.txt.

Examples:
python npm_audit.py express
python npm_audit.py react --limit 20 --output my_report.txt
python npm_audit.py

WORKFLOW
1. Search Phase: The script queries the NPM registry search API with the provided keyword. Results are sorted by popularity by default.

2. Selection Menu: A numbered list of matching packages is displayed. The user can:
   - Enter a number (1-N) to select a specific package
   - Enter 'all' to audit all packages in the results
   - Enter 'exit' to quit

3. Audit Phase: For each selected package:
   - Package metadata is retrieved from the NPM registry
   - The latest version tarball URL is obtained
   - The tarball is streamed and extracted in memory
   - Each file in the tarball is hashed using SHA256
   - Results are written to the output file

OUTPUT FORMAT
The output file contains entries in the following format:
AUDIT TARGET: npm/package-name@version
filename
sha256_hash

Each file entry consists of:
- The file path within the package
- The SHA256 hash in hexadecimal format
- A blank line separator

DEPENDENCIES
Required Python packages:
- requests: For HTTP requests to NPM registry
- tqdm: For progress bar display
- tarfile: For extracting tarball contents (standard library)
- hashlib: For SHA256 hashing (standard library)
- argparse: For command-line argument parsing (standard library)

INSTALLATION
Install required dependencies:
pip install requests tqdm

CONFIGURATION
The script uses the following constants:
- NPM_REGISTRY_API: https://registry.npmjs.org
- SEARCH_API: https://registry.npmjs.org/-/v1/search
- USER_AGENT: DeepSearch-Intel/1.0
- DEFAULT_OUTPUT_FILE: audit_report_npm.txt

TECHNICAL DETAILS
- The tool streams tarballs directly without saving to disk, processing files in memory
- Uses tarfile with mode 'r|gz' for streaming gzip-compressed tarballs
- Files are read in 8KB chunks for efficient memory usage
- Error handling is implemented for network requests and file processing
- Progress is displayed using tqdm for multiple package audits

ERROR HANDLING
The script handles various error conditions:
- Network request failures
- Missing package versions
- Invalid tarball URLs
- File extraction errors
- Invalid user input

All errors are printed to stderr, allowing clean separation of audit results and status messages.


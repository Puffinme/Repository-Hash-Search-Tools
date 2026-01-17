PyPI Audit Tool Documentation

OVERVIEW
--------
The PyPI Audit Tool (pypi_audit.py) is a Python script that searches PyPI (Python Package Index), downloads package distributions, and generates SHA256 hashes for all files contained within those packages. This tool is useful for auditing package contents and verifying file integrity.

FUNCTIONALITY
-------------
The tool performs the following operations:

1. Searches PyPI packages using XML-RPC API based on a search query
2. Displays a list of matching packages for user selection
3. Downloads all distribution files (wheels and source distributions) for selected packages
4. Extracts files from downloaded archives (ZIP/Wheel and TAR.GZ formats)
5. Calculates SHA256 hashes for each file within the archives
6. Outputs the results to a text file

USAGE
-----
Basic usage:
    python pypi_audit.py [query] [options]

Examples:
    python pypi_audit.py requests
    python pypi_audit.py numpy --limit 10
    python pypi_audit.py flask --output my_audit.txt

If no query is provided, the script will prompt for input interactively.

COMMAND LINE ARGUMENTS
----------------------
query (positional, optional)
    Search query string to find packages on PyPI
    Example: requests, numpy, flask

--limit (optional, default: 15)
    Maximum number of packages to display in search results
    Example: --limit 20

--output (optional, default: audit_report_pypi.txt)
    Output file path for audit results
    Example: --output my_results.txt

INTERACTIVE MODE
----------------
When running the script, you will see:

1. A search prompt (if no query provided)
2. A numbered list of matching packages
3. Selection options:
    - Enter a number (1-N) to audit a specific package
    - Enter 'all' to audit all listed packages
    - Enter 'exit' to quit

OUTPUT FORMAT
-------------
The output file contains:
    AUDIT TARGET: pypi/package_name@version/filename
    path/to/file/in/archive
    sha256_hash_of_file
    
    path/to/another/file
    sha256_hash_of_another_file
    
    ...

Each distribution file is processed separately, with an AUDIT TARGET header followed by file paths and their SHA256 hashes.

SUPPORTED ARCHIVE FORMATS
-------------------------
- ZIP files (.whl, .zip) - Python wheels and ZIP archives
- TAR.GZ files (.tar.gz, .tgz) - Source distributions

DEPENDENCIES
------------
Required Python packages:
    argparse (standard library)
    hashlib (standard library)
    sys (standard library)
    requests
    zipfile (standard library)
    tarfile (standard library)
    io (standard library)
    xmlrpc.client (standard library)
    typing (standard library)
    tqdm

Install dependencies:
    pip install requests tqdm

CONFIGURATION
-------------
The script uses the following default settings:
    PyPI JSON API: https://pypi.org/pypi
    PyPI XML-RPC API: https://pypi.org/pypi
    User Agent: DeepSearch-Intel/1.0
    Default Output: audit_report_pypi.txt

NOTES
-----
- PyPI XML-RPC search can be slow or heavy depending on the query
- The tool downloads packages into memory before processing
- Progress bars are displayed during download and processing
- Error messages are printed to stderr, results to the output file
- Only the latest version of each package is audited by default


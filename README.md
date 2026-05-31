# python-email-parser
This is a small .eml parser. That looks for malicious links and other suspicious indicators within emails.
# Usage:
```
└─$ python3 eml_analyzer.py -h                    
usage: eml_analyzer.py [-h] [--json] [--no-color] FILE.eml [FILE.eml ...]

Analyze .eml files for phishing / spoofing indicators.

positional arguments:
  FILE.eml    One or more .eml files to analyze

options:
  -h, --help  show this help message and exit
  --json      Output results as JSON instead of the human-readable report
  --no-color  Disable ANSI colors (useful for piping to files)

Examples:
  eml_analyzer.py suspicious.eml
  eml_analyzer.py *.eml
  eml_analyzer.py --json invoice.eml > report.json
  eml_analyzer.py --no-color alert.eml | tee log.txt

```

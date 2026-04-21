#!/usr/bin/env python
import os
import re
import json
from patterns import PATTERNS

WHITELIST_FILE = "scanner/whitelist.json"

def load_whitelist():
    if not os.path.exists(WHITELIST_FILE):
        return []
    with open(WHITELIST_FILE) as f:
        return json.load(f)

def is_whitelisted_old(match, whitelist):
    return match in whitelist

def is_whitelisted(match, whitelist):
    return any(w in match for w in whitelist)

def scan_file(filepath, whitelist):
    findings = []

    with open(filepath, "r", errors="ignore") as f:
        for i, line in enumerate(f, 1):

            # Ignorar comentarios con IGNORE
            if "IGNORE" in line:
                continue

            for name, pattern in PATTERNS.items():
                for match in re.findall(pattern, line):
                    if not is_whitelisted(match, whitelist):
                        findings.append({
                            "file": filepath,
                            "line": i,
                            "type": name,
                            "match": match.strip()
                        })

    return findings

def scan_repo():
    whitelist = load_whitelist()
    results = []

    for root, _, files in os.walk("."):
        for file in files:
            if file.endswith((".py", ".js", ".env", ".txt")):
                path = os.path.join(root, file)
                results.extend(scan_file(path, whitelist))

    return results

def add_to_whitelist(secret):
    whitelist = load_whitelist()
    if secret not in whitelist:
        whitelist.append(secret)

    with open(WHITELIST_FILE, "w") as f:
        json.dump(whitelist, f, indent=4)

import sys

if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--whitelist":
        add_to_whitelist(sys.argv[2])
        print(f"Added '{sys.argv[2]}' to whitelist")
        exit(0)

    findings = scan_repo()

    if findings:
        print("❌ Secrets detected:")
        for f in findings:
            print(f"{f['file']}:{f['line']} -> {f['type']} ({f['match']})")
        exit(1)
    else:
        print("✅ No secrets found")
        exit(0)
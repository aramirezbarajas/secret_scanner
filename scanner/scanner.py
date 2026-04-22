#!/usr/bin/env python
import os
import re
import json
from patterns import PATTERNS
import requests

import re
LLM_LIMIT = 10
llm_calls = 0
def is_suspicious(line):
    line = line.strip()

    # ignorar comentarios y prints
    if line.startswith("#") or "print" in line:
        return False

    # solo asignaciones tipo variable = "valor"
    if not re.search(r"\w+\s*=\s*['\"].+['\"]", line):
        return False

    # excluir cosas normales de auth/http
    blacklist = [
        "headers",
        "Authorization",
        "Proxy",
        "realm",
        "cfg.get",
        "split",
        "ask_password"
    ]

    if any(b.lower() in line.lower() for b in blacklist):
        return False

    return True

def llm_detect(line):
    global llm_calls

    # límite de llamadas
    if llm_calls >= LLM_LIMIT:
        return False

    llm_calls += 1
    prompt = f"""Does this line contain a secret (API key, password, token)?
Answer ONLY yes or no.

Line:
{line}
"""

    try:
        response = requests.post(
            "http://localhost:11434/api/generate",
            json={
                "model": "llama3",   # o phi3 si quieres más ligero
                "prompt": prompt,
                "stream": False
            }
        )

        result = response.json()["response"].lower()
        return "yes" in result

    except Exception:
        return False
    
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

            if "IGNORE" in line:
                continue

            found = False

            # 1. REGEX PRIMERO (OBLIGATORIO)
            for name, pattern in PATTERNS.items():
                matches = re.findall(pattern, line)

                if matches:
                    for match in matches:
                        if is_whitelisted(match, whitelist):
                            found = True   # 👈 CLAVE
                            continue
                        findings.append({
                            "file": filepath,
                            "line": i,
                            "type": name,
                            "match": match.strip()
                        })
                        found = True

            # 2. LLM SOLO SI REGEX FALLA
            if not found and is_suspicious(line):
                if llm_detect(line):

                # aplicar whitelist también aquí
                    if is_whitelisted(line, whitelist):
                        continue

                    findings.append({
                        "file": filepath,
                        "line": i,
                        "type": "LLM_DETECTED",
                        "match": line.strip()
                    })

    return findings

def scan_repo():
    whitelist = load_whitelist()
    results = []

    for root, _, files in os.walk("."):
      
        for file in files:

            if file.endswith((".py", ".js", ".env", ".txt")):
                path = os.path.join(root, file)
                if "venv" in path or "site-packages" in path:
                    continue
                if file.endswith((".py", ".js", ".env", ".txt")):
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
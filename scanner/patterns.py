PATTERNS = {
    # password en cualquier variable
    "PASSWORD": r"(?i)\b\w*password\w*\b\s*=\s*['\"][^'\"]+['\"]",

    # API keys reales
    "API_KEY": r"(?i)\b\w*api[_-]?key\w*\b\s*=\s*['\"][A-Za-z0-9_\-]{10,}['\"]",

    # tokens tipo github / cloud
    "TOKEN": r"\b(ghp|sk_live|AKIA)[A-Za-z0-9_\-]{10,}\b"
}
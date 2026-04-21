PATTERNS = {
    "API_KEY": r"(?i)api[_-]?key\s*=\s*['\"][A-Za-z0-9\-]{10,}['\"]",
    "PASSWORD": r"(?i)password\s*=\s*['\"].+['\"]",
    "TOKEN": r"ghp_[A-Za-z0-9]{10,}",
}
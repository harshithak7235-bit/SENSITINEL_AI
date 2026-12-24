import re


def detect_sensitive_data(text):

    patterns = {
        "Email Address": r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b',

        "Phone Number": r'(?<!\d)(?:\+91[-\s]?)?[6-9]\d{9}(?!\d)',

        "API Key Pattern": r'(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*[A-Za-z0-9_\-]{8,}',

        "Password Field": r'(?i)\bpassword\s*[:=]\s*\S+'
    }

    findings = []
    masked_text = text

    for category, pattern in patterns.items():

        matches = list(re.finditer(pattern, masked_text))

        for match in reversed(matches):
            findings.append(category)

            masked_text = (
                masked_text[:match.start()]
                + "[REDACTED]"
                + masked_text[match.end():]
            )

    return {
        "contains_sensitive_data": len(findings) > 0,
        "findings": sorted(set(findings)),
        "masked_text": masked_text
    }
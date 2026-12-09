"""محرّك مراجعة دفاعي محلي من SMART TIME."""

from collections import Counter

from datetime import datetime, timezone, timedelta

import ipaddress

import json

import re

def _lines(text):
    lines = text.splitlines()
    if len(lines) > 25000:
        raise ValueError("عدد الأسطر يتجاوز الحد (25,000).")
    return [(i, s.strip()) for i, s in enumerate(lines, 1) if s.strip()]

def _f(severity, message, fix):
    return {"severity": severity, "message": message, "fix": fix}

class _Review:
    """Keep full finding counts and prioritize severity when viewer output is bounded."""
    _LEVELS = {"info": 0, "low": 1, "medium": 2, "high": 3}
    def __init__(self):
        self.findings = []
        self.total = 0
        self.severity_counts = Counter()

    def flag(self, severity, message, fix):
        self.total += 1
        self.severity_counts[severity] += 1
        item = _f(severity, message, fix)
        if len(self.findings) < 60:
            self.findings.append(item)
        else:
            weakest = min(self._LEVELS[f["severity"]] for f in self.findings)
            if self._LEVELS[severity] > weakest:
                for i in range(len(self.findings) - 1, -1, -1):
                    if self._LEVELS[self.findings[i]["severity"]] == weakest:
                        self.findings.pop(i)
                        self.findings.append(item)
                        break

    def result(self, summary, **details):
        return {"summary": summary, "findings": self.findings,
                "details": {"total_findings": self.total, "shown_findings": len(self.findings),
                            "severity_counts": dict(self.severity_counts), **details}}

_SSH = re.compile(
    r"\bsshd(?:-session)?(?:\[\d+\])?:\s+"
    r"(Failed (?:password|publickey|keyboard-interactive(?:/pam)?)|Accepted (?:password|publickey|keyboard-interactive(?:/pam)?))"
    r"\s+for\s+(?:invalid user\s+)?\S+\s+from\s+([0-9A-Fa-f:.]+)\s+port\s+[0-9]+\b"
)

def _ssh_auth(text):
    failed, accepted, methods = Counter(), Counter(), Counter()
    accepts_after = skipped = parsed = 0
    for _, line in _lines(text):
        match = _SSH.search(line)
        if not match:
            skipped += 1
            continue
        try:
            source = ipaddress.ip_address(match[2])
        except ValueError:
            skipped += 1
            continue
        action, method = match[1].split(" ", 1)
        parsed += 1
        if action == "Failed":
            failed[source] += 1
        else:
            accepted[source] += 1
            methods[method] += 1
            if failed[source] >= 5:
                accepts_after += 1
    if not parsed:
        raise ValueError("السجل لا يحتوي على أحداث نجاح/إخفاق OpenSSH بالشكل المدعوم.")
    r = _Review()
    repeated = sum(v >= 5 for v in failed.values())
    if repeated:
        r.flag("medium", f"{repeated} مصدر سجل خمسة إخفاقات SSH أو أكثر ضمن الملف.",
               "قارن مع نافذة الصيانة والأجهزة الموثوقة قبل تصعيد الحادثة.")
    if accepts_after:
        r.flag("medium", f"{accepts_after} دخول ناجح بعد خمسة إخفاقات أو أكثر من المصدر نفسه بحسب ترتيب الأسطر.",
               "تحقق من المستخدم والجلسة عبر سجلات موثوقة؛ النمط لا يثبت اختراقاً.")
    return r.result("مراجعة أحداث SSH المعروفة اكتملت.", parsed=parsed, skipped=skipped,
                    failed=sum(failed.values()), accepted=sum(accepted.values()),
                    successful_methods=dict(methods), repeated_failure_sources=repeated,
                    successes_after_failures=accepts_after)

def audit(text: str) -> dict:
    if not isinstance(text, str) or len(text) > 2_000_000:
        raise ValueError("النص المدخل غير صالح أو يتجاوز مليوني محرف.")
    return _ssh_auth(text)

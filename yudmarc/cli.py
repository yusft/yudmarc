"""Komut satırı: yudmarc alanadi.com [--dns 1.1.1.1] [--selector s1] [--json]"""
from __future__ import annotations

import argparse
import json
import re
import sys

from .check import audit
from .dns import DNSError, query

_SEV = {"high": "YUKSEK", "medium": "ORTA", "low": "DUSUK", "info": "BILGI"}
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$", re.I)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="yudmarc", description="Alan adı e-posta güvenliği denetimi")
    ap.add_argument("domain")
    ap.add_argument("--dns", default="1.1.1.1", help="Kullanılacak DNS sunucusu (varsayılan 1.1.1.1)")
    ap.add_argument("--selector", action="append", help="DKIM seçicisi (birden çok verilebilir)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

    if not _DOMAIN.match(args.domain.rstrip(".")):
        print(f"Gecersiz alan adi: {args.domain}", file=sys.stderr)
        return 2
    try:
        r = audit(args.domain, lambda n, t: query(n, t, args.dns), args.selector)
    except DNSError as e:
        print(f"DNS hatasi: {e}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(r.to_dict(), ensure_ascii=False, indent=2))
        return 0
    print(f"{r.domain}  ->  not {r.grade}  (risk {r.score}/100)")
    print(f"MX   : {', '.join(r.records['mx']) or '(yok)'}")
    print(f"SPF  : {r.records['spf'][0] if r.records['spf'] else '(yok)'}")
    print(f"DMARC: {r.records['dmarc'][0] if r.records['dmarc'] else '(yok)'}")
    print(f"DKIM : {', '.join(r.records['dkim']) or '(bulunamadi)'}")
    print("-" * 60)
    for f in sorted(r.findings, key=lambda x: ["high", "medium", "low", "info"].index(x.severity)):
        print(f"[{_SEV[f.severity]:6}] {f.area}: {f.title}")
        if f.detail:
            print(f"         {f.detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

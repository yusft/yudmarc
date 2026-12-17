"""yudmarc - alan adı e-posta güvenliği denetimi (SPF, DMARC, DKIM, MTA-STS)."""
from .check import Report, audit
from .dns import query

__all__ = ["Report", "audit", "query"]

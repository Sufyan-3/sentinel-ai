"""Rule-based threat analysis for Sentinel login events.

Pure functions, no network. Always available, so the agent still answers
when no LLM key is configured or the LLM call fails.
"""
from __future__ import annotations
import re
from datetime import datetime, timezone
from typing import Any

HOSTING_HINTS = ("amazon", "aws", "google cloud", "googleusercontent", "microsoft", "azure",
                 "digitalocean", "ovh", "hetzner", "linode", "akamai", "vultr", "choopa",
                 "m247", "leaseweb", "contabo", "oracle", "alibaba", "tencent", "colo",
                 "hosting", "datacenter", "data center", "vpn", "proxy", "tor ", "cloudflare")
BOT_UA = re.compile(r"curl|wget|python|requests|httpx|aiohttp|go-http|java/|okhttp|scrapy|"
                    r"headless|phantom|selenium|playwright|puppeteer|bot|spider|postman|insomnia", re.I)
PRIVILEGED_IDS = {"admin", "administrator", "root", "owner", "sentinel", "superuser", "test", "user", "guest"}


def _s(v: Any, n: int = 120) -> str:
    """Untrusted text -> short, printable, single-line string."""
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(v if v is not None else "")).strip()[:n]


def device_of(ua: str) -> str:
    ua = ua or ""
    os_ = ("Windows" if "Windows" in ua else "Android" if "Android" in ua else
           "iOS" if re.search(r"iPhone|iPad", ua) else "macOS" if "Mac" in ua else
           "Linux" if "Linux" in ua else "unknown OS")
    br = ("Edge" if "Edg" in ua else "Chrome" if "Chrome" in ua else "Firefox" if "Firefox" in ua
          else "Safari" if "Safari" in ua else "unknown browser")
    return f"{os_} / {br}"


def level_for(score: int) -> str:
    return "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 30 else "low"


def analyze(event: dict, history: list[dict], owner_country: str | None = None) -> dict:
    """event: the failed login. history: recent events (any IP, newest first, includes `event`)."""
    ip = _s(event.get("ip"), 64)
    now = int(event.get("t") or datetime.now(timezone.utc).timestamp() * 1000)
    same_ip = [e for e in history if e.get("ip") == ip and e.get("type") in ("bad_login", "brute_force")
               and now - int(e.get("t") or 0) <= 15 * 60_000]
    attempts = max(1, len(same_ip))
    ids = {_s(e.get("user"), 40).lower() for e in same_ip} | {_s(event.get("user"), 40).lower()}
    ids.discard("")
    ts = sorted(int(e.get("t") or 0) for e in same_ip)
    span_s = max(1, (ts[-1] - ts[0]) / 1000) if len(ts) > 1 else 0
    rate = (len(ts) - 1) / span_s * 60 if span_s else 0
    ua, isp, loc = _s(event.get("ua"), 250), _s(event.get("isp"), 80), _s(event.get("loc"), 80)
    tried = _s(event.get("user"), 40) or "unknown"

    score, reasons, actions = 15, [], []
    if attempts >= 2:
        score += min(40, 12 * attempts); reasons.append(f"{attempts} failed sign-ins from this address in 15 minutes")
    if len(ids) >= 3:
        score += 20; reasons.append(f"{len(ids)} different IDs tried (credential guessing)")
    if tried.lower() in PRIVILEGED_IDS:
        score += 10; reasons.append(f'it targeted a privileged-looking ID "{tried}"')
    if rate >= 6:
        score += 15; reasons.append(f"about {rate:.0f} attempts per minute, faster than a human")
    if BOT_UA.search(ua):
        score += 20; reasons.append("the client looks like a script or automation tool, not a normal browser")
    if any(h in isp.lower() for h in HOSTING_HINTS):
        score += 10; reasons.append(f"the network ({isp}) is a hosting/VPN provider, common for attack tools")
    cty = loc.split(",")[-1].strip() if loc else ""
    if owner_country and cty and cty.lower() != owner_country.lower():
        score += 10; reasons.append(f"it comes from {cty}, not your usual country")
    if event.get("type") == "brute_force":
        score = max(score, 70)
    score = max(0, min(100, score))
    lvl = level_for(score)

    actions.append("Check the IP in Threat monitoring and block it in Cloudflare (Security > WAF > Tools > IP Access Rules).")
    if lvl in ("high", "critical"):
        actions.append("Change the admin password now and add a Cloudflare rate-limiting rule on /api/login.")
    if len(ids) >= 3:
        actions.append("Keep the admin ID non-obvious; it is being guessed.")

    where = ", ".join(x for x in (loc, isp) if x) or "an unknown location"
    headline = {"low": "Failed sign-in", "medium": "Suspicious sign-in attempt",
                "high": "Intruder attempt", "critical": "Active attack in progress"}[lvl]
    msg = (f"{headline}. Someone entered a wrong password at your sign-in page from IP {ip} ({where}) "
           f"on {device_of(ua)}, trying the ID \"{tried}\". ")
    msg += ("Why this matters: " + "; ".join(reasons) + ". ") if reasons else "This looks like a single failed attempt, possibly a typo. "
    msg += f"Risk {score} out of 100 ({lvl})."
    return {"risk": score, "level": lvl, "headline": headline, "message": msg,
            "reasons": reasons, "recommendations": actions, "ip": ip, "attempts": attempts, "source": "rules"}


def summarize(events: list[dict], hours: int = 24) -> dict:
    now = max((int(e.get("t") or 0) for e in events), default=0) or int(datetime.now(timezone.utc).timestamp() * 1000)
    win = [e for e in events if now - int(e.get("t") or 0) <= hours * 3_600_000]
    bad = [e for e in win if e.get("type") in ("bad_login", "brute_force")]
    ips: dict[str, int] = {}
    for e in bad:
        ips[_s(e.get("ip"), 64)] = ips.get(_s(e.get("ip"), 64), 0) + 1
    return {"hours": hours, "total": len(win), "bad": len(bad), "ok": sum(e.get("type") == "login_success" for e in win),
            "ips": sorted(ips.items(), key=lambda x: -x[1]), "latest": bad[0] if bad else None,
            "brute": sum(e.get("type") == "brute_force" for e in bad)}


def answer_rules(question: str, events: list[dict]) -> str:
    """Tiny intent matcher so voice/chat works even with no LLM."""
    q = question.lower()
    hrs = 1 if "hour" in q and "last" in q and not re.search(r"\d\d", q) else 168 if "week" in q else 24
    sm = summarize(events, hrs)
    span = "the last hour" if hrs == 1 else "the last 7 days" if hrs == 168 else "the last 24 hours"
    if re.search(r"latest|last attempt|recent|who|where|attacker", q) and sm["latest"]:
        e = sm["latest"]
        d = analyze(e, events)
        return d["message"]
    if re.search(r"what.*(do|should)|advice|recommend|block|protect|secure", q):
        return ("Block the offending IPs in Cloudflare, rotate the admin password if you see brute force, "
                "and add a rate-limit rule on /api/login. Ask me for the latest attacker to get the IP.")
    if re.search(r"how many|count|any|summary|summar|status|report|today|intrud|attack|threat|safe", q):
        if not sm["bad"]:
            return f"All clear. No intruder attempts in {span}. {sm['ok']} owner sign-ins."
        top = ", ".join(f"{ip} ({n}x)" for ip, n in sm["ips"][:3])
        return (f"In {span} I saw {sm['bad']} intruder attempt{'s' if sm['bad'] != 1 else ''} from {len(sm['ips'])} address"
                f"{'es' if len(sm['ips']) != 1 else ''}. Most active: {top}. "
                f"{sm['brute']} flagged as brute force. {sm['ok']} owner sign-ins.")
    return "I can summarize intruder activity, name the latest attacker, or suggest what to block. Try: any intruders today?"

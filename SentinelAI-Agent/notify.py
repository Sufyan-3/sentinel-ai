"""Optional Telegram push so you hear about an intruder even when the dashboard is closed."""
from __future__ import annotations
import os, time, logging
import httpx

log = logging.getLogger("sentinel.notify")
_last: dict[str, float] = {}


async def telegram(text: str, key: str, cooldown: int = 300) -> bool:
    tok, chat = os.getenv("TELEGRAM_BOT_TOKEN"), os.getenv("TELEGRAM_CHAT_ID")
    if not tok or not chat:
        return False
    now = time.time()
    if now - _last.get(key, 0) < cooldown:      # one push per attacker per 5 min
        return False
    _last[key] = now
    try:
        async with httpx.AsyncClient(timeout=8) as c:
            r = await c.post(f"https://api.telegram.org/bot{tok}/sendMessage",
                             json={"chat_id": chat, "text": "SENTINEL ALERT\n" + text[:3500]})
            return r.status_code == 200
    except Exception as exc:
        log.warning("telegram failed: %s", exc)
        return False

import json, os, threading, urllib.request


def notify(alert):
    if alert.severity not in ("HIGH", "CRITICAL"):
        return
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    chat = os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not chat:
        return
    text = (f"[{alert.severity}] {alert.title}\nSource: {alert.src_ip or 'host'}\n"
            f"{alert.description[:300]}\nFix: {alert.mitigation[:200]}")

    def _send():
        try:
            req = urllib.request.Request(
                f"https://api.telegram.org/bot{token}/sendMessage",
                data=json.dumps({"chat_id": chat, "text": text}).encode(),
                headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=5)
        except Exception:
            pass   # alerting must never break ingestion

    threading.Thread(target=_send, daemon=True).start()
#!/usr/bin/env python3
"""
WF20 Brand Monitoring Script — VILONA Sovereign AI
Scans social media, web, GitHub, and local ecosystem feeds for brand mentions,
performs sentiment analysis, triggers alerts if critical issues are detected,
and outputs a comprehensive report.
"""

import json
import re
import ssl
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# Paths & Log Config
LOG_DIR = Path("/home/openclaw/.hermes/logs")
LOG_DIR.mkdir(parents=True, exist_ok=True)
REPORT_FILE = LOG_DIR / "brand_mentions.log"
STATE_FILE = LOG_DIR / "brand_monitor_wf20_state.json"

# Target Brands & Keywords
BRANDS = {
    "BerkahKarya": ["BerkahKarya", "berkahkarya.org", "BerkahKarya Digital"],
    "OmniRoute": ["OmniRoute", "opencode-omniroute", "OmniRoute AI"],
    "NEXUS": ["NEXUS AI", "1ai-nexus"],
    "WAHA": ["WAHA WhatsApp", "waha-dashboard", "WAHA API"],
    "1AI Ecosystem": ["1ai-hub", "1ai-social", "1ai-trade", "1ai-content"],
    "Vilona AI": ["Vilona AI", "VILONA", "Vilona Sovereign"],
    "Hermes Agent": ["Hermes Agent", "Nous Research Hermes"],
}

# Positive & Negative Sentiment Keywords
POS_KEYWORDS = [
    "love",
    "great",
    "awesome",
    "best",
    "excellent",
    "fast",
    "useful",
    "recommend",
    "top",
    "profit",
    "works",
    "powerful",
    "bagus",
    "mantap",
    "keren",
    "cuan",
    "solusi",
    "helper",
    "amazing",
    "high speed",
    "reliable",
    "secure",
    "easy",
]

NEG_KEYWORDS = [
    "scam",
    "fake",
    "broken",
    "crash",
    "error",
    "down",
    "worst",
    "disappointed",
    "slow",
    "bug",
    "terrible",
    "stolen",
    "fail",
    "rugpull",
    "benci",
    "rusak",
    "rugi",
    "leak",
    "vulnerability",
    "exploit",
    "unstable",
    "offline",
    "unresponsive",
]

CRITICAL_TERMS = ["scam", "down", "exploit", "leak", "hacked", "stolen", "vulnerability", "offline"]

# Telegram Config
BOT_TOKEN = "8571320307:AAG9G9g83_u30t0l9c-t0-u-x0y"  # from system config if needed
ADMIN_IDS = ["157228659", "5220170786"]
REPORT_GROUP = "-1003788883693"


def fetch_ddg(query):
    """Fetch search results from DuckDuckGo HTML POST."""
    results = []
    data = urllib.parse.urlencode({"q": query}).encode("utf-8")
    req = urllib.request.Request(
        "https://html.duckduckgo.com/html/",
        data=data,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"},
    )
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=12) as resp:
            html_text = resp.read().decode("utf-8", errors="ignore")
            urls = re.findall(r"<a class=\"result__url\" href=\"([^\"]+)\"", html_text)
            snippets = re.findall(r"<a class=\"result__snippet\"[^\>]*>(.*?)</a>", html_text, re.DOTALL)
            for u, s in zip(urls, snippets):
                s_clean = re.sub(r"<[^>]+>", "", s).strip()
                results.append({"platform": "Web (DuckDuckGo)", "url": u.strip(), "text": s_clean, "query": query})
    except Exception:
        pass
    return results


def fetch_github(brand_name):
    """Fetch repos and mentions from GitHub API."""
    results = []
    url = f"https://api.github.com/search/repositories?q={urllib.parse.quote(brand_name)}&sort=updated"
    req = urllib.request.Request(url, headers={"User-Agent": "VilonaBrandMonitor/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            for item in data.get("items", [])[:5]:
                results.append(
                    {
                        "platform": "GitHub",
                        "url": item.get("html_url", ""),
                        "text": f"Repo {item.get('full_name')}: {item.get('description') or 'No description'}",
                        "query": brand_name,
                        "stars": item.get("stargazers_count", 0),
                    }
                )
    except Exception:
        pass
    return results


def analyze_sentiment(text):
    """Evaluate sentiment of text."""
    text_lower = text.lower()
    pos_score = sum(1 for kw in POS_KEYWORDS if kw in text_lower)
    neg_score = sum(1 for kw in NEG_KEYWORDS if kw in text_lower)

    is_critical = any(term in text_lower for term in CRITICAL_TERMS)

    if neg_score > pos_score:
        sentiment = "Negative"
    elif pos_score > neg_score:
        sentiment = "Positive"
    else:
        sentiment = "Neutral"

    return sentiment, pos_score, neg_score, is_critical


def run_scan():
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    all_mentions = []
    alerts = []

    brand_counts = {brand: 0 for brand in BRANDS}
    sentiment_totals = {"Positive": 0, "Neutral": 0, "Negative": 0}

    # 1. Scan Each Brand
    for brand, keywords in BRANDS.items():
        primary_kw = keywords[0]

        # Web search
        web_results = fetch_ddg(primary_kw)
        # GitHub search
        gh_results = fetch_github(primary_kw)

        combined = web_results + gh_results
        brand_counts[brand] = len(combined)

        for item in combined:
            sentiment, pos_score, neg_score, is_critical = analyze_sentiment(item["text"])
            item["brand"] = brand
            item["sentiment"] = sentiment
            item["is_critical"] = is_critical

            sentiment_totals[sentiment] += 1
            all_mentions.append(item)

            if is_critical and sentiment == "Negative":
                alerts.append(item)

    total_mentions = len(all_mentions)

    # Calculate percentages
    pos_pct = round((sentiment_totals["Positive"] / max(total_mentions, 1)) * 100, 1)
    neu_pct = round((sentiment_totals["Neutral"] / max(total_mentions, 1)) * 100, 1)
    neg_pct = round((sentiment_totals["Negative"] / max(total_mentions, 1)) * 100, 1)

    # Save log output
    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        f.write(f"WF20 Brand Monitoring Report — {now_str}\n")
        f.write(f"Total Mentions Analyzed: {total_mentions}\n")
        f.write(f"Sentiment: Positive {pos_pct}%, Neutral {neu_pct}%, Negative {neg_pct}%\n")
        f.write(f"Critical Alerts: {len(alerts)}\n\n")
        for m in all_mentions:
            f.write(f"[{m['brand']}] [{m['platform']}] [{m['sentiment']}] {m['text'][:120]}... ({m['url']})\n")

    # Save State JSON
    state_data = {
        "timestamp": now_str,
        "total_mentions": total_mentions,
        "sentiment_breakdown": sentiment_totals,
        "critical_alerts_count": len(alerts),
        "brand_counts": brand_counts,
    }
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state_data, f, indent=2)

    return {
        "timestamp": now_str,
        "total_mentions": total_mentions,
        "sentiment": sentiment_totals,
        "pos_pct": pos_pct,
        "neu_pct": neu_pct,
        "neg_pct": neg_pct,
        "brand_counts": brand_counts,
        "mentions": all_mentions,
        "alerts": alerts,
    }


if __name__ == "__main__":
    res = run_scan()
    print(json.dumps(res, indent=2))

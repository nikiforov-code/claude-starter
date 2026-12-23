#!/usr/bin/env python3
"""Бережная техническая SEO-проверка сайта по статическому HTML (без JavaScript).

Что делает: читает robots.txt и sitemap, обходит страницы (sitemap + внутренние
ссылки), проверяет статусы, редиректы, canonical, robots/X-Robots-Tag, title,
description, H1, lang, hreflang (взаимность, коды языков), JSON-LD, og-теги,
смешанный контент, дубли, согласованность sitemap ↔ canonical ↔ индексируемость,
зеркала (http/www), страницу 404, правила для ИИ-ботов в robots.txt.

Пишет отчёт Markdown (по-русски) и JSON. Только GET/HEAD-запросы, только к
одному сайту, с паузой между запросами; при 429/503 останавливается.

Примеры:
  python3 site_check.py https://example.kz --out ./seo-check
  python3 site_check.py https://example.kz --delay 6 --max-pages 25   # ActiveCloud банит частые запросы
  python3 site_check.py https://example.kz --mode sitemap --max-pages 100
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import ssl
import sys
import time
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urldefrag, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener, HTTPSHandler

VERSION = "1.0"
DEFAULT_UA = f"SeoKzByCheck/{VERSION} (site owner audit; polite, static HTML only)"

# ISO 639-1 — двухбуквенные коды языков. Частые ошибки: kz (это страна, казахский — kk),
# by (страна, белорусский — be), ua (страна, украинский — uk), en-UK (регион — GB).
ISO639_1 = set("""aa ab ae af ak am an ar as av ay az ba be bg bh bi bm bn bo br bs ca ce ch co cr cs cu cv cy
da de dv dz ee el en eo es et eu fa ff fi fj fo fr fy ga gd gl gn gu gv ha he hi ho hr ht hu hy hz ia id ie ig
ii ik io is it iu ja jv ka kg ki kj kk kl km kn ko kr ks ku kv kw ky la lb lg li ln lo lt lu lv mg mh mi mk ml
mn mr ms mt my na nb nd ne ng nl nn no nr nv ny oc oj om or os pa pi pl ps pt qu rm rn ro ru rw sa sc sd se sg
si sk sl sm sn so sq sr ss st su sv sw ta te tg th ti tk tl tn to tr ts tt tw ty ug uk ur uz ve vi vo wa wo xh
yi yo za zh zu""".split())
COUNTRY_NOT_LANG = {"kz": "kk", "by": "be", "ua": "uk", "gr": "el", "dk": "da", "se": "sv", "cz": "cs",
                    "jp": "ja", "cn": "zh", "kr": "ko", "ee": "et?", "am": "hy?", "ge": "ka", "rs": "sr"}
AI_AND_SEARCH_BOTS = ["Googlebot", "Google-Extended", "Yandex", "YandexBot", "YandexAdditional", "Bingbot",
                      "OAI-SearchBot", "ChatGPT-User", "GPTBot", "PerplexityBot", "Perplexity-User",
                      "ClaudeBot", "Claude-SearchBot", "Applebot-Extended", "CCBot", "Bytespider"]
HTML_TYPES = ("text/html", "application/xhtml+xml")


# ---------------------------------------------------------------- HTTP

def ssl_context() -> ssl.SSLContext:
    """Системный Python на macOS часто без корневых сертификатов: пробуем certifi и системные файлы."""
    candidates = []
    try:
        import certifi  # type: ignore
        candidates.append(certifi.where())
    except Exception:
        pass
    candidates += ["/etc/ssl/cert.pem", "/opt/homebrew/etc/ca-certificates/cert.pem",
                   "/usr/local/etc/openssl@3/cert.pem", "/etc/ssl/certs/ca-certificates.crt"]
    ctx = ssl.create_default_context()
    if ctx.cert_store_stats().get("x509_ca", 0) == 0:
        for path in candidates:
            if os.path.exists(path):
                ctx.load_verify_locations(path)
                break
    return ctx


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401 — редиректы считаем сами
        return None


class Fetcher:
    def __init__(self, ua: str, delay: float, timeout: float, budget: int):
        self.ua, self.delay, self.timeout, self.budget = ua, delay, timeout, budget
        self.opener = build_opener(NoRedirect, HTTPSHandler(context=ssl_context()))
        self.requests = 0
        self.last = 0.0
        self.stopped_reason: str | None = None

    def _wait(self):
        pause = self.delay - (time.monotonic() - self.last)
        if pause > 0:
            time.sleep(pause)
        self.last = time.monotonic()

    def one(self, url: str, method: str = "GET", max_bytes: int = 5_000_000) -> dict:
        if self.stopped_reason:
            return {"url": url, "status": None, "error": "stopped: " + self.stopped_reason}
        if self.requests >= self.budget:
            self.stopped_reason = f"исчерпан лимит запросов ({self.budget})"
            return {"url": url, "status": None, "error": "stopped: " + self.stopped_reason}
        self._wait()
        self.requests += 1
        req = Request(url, method=method, headers={
            "User-Agent": self.ua, "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "ru,kk;q=0.8,be;q=0.7,en;q=0.5", "Accept-Encoding": "gzip"})
        started = time.monotonic()
        try:
            resp = self.opener.open(req, timeout=self.timeout)
            status, headers = resp.status, resp.headers
            body = resp.read(max_bytes) if method == "GET" else b""
        except HTTPError as exc:  # 3xx (без авто-редиректа), 4xx, 5xx
            status, headers = exc.code, exc.headers
            body = exc.read(max_bytes) if method == "GET" else b""
        except (URLError, TimeoutError, ssl.SSLError, ConnectionError, OSError) as exc:
            return {"url": url, "status": None, "error": f"{type(exc).__name__}: {getattr(exc, 'reason', exc)}",
                    "ms": int((time.monotonic() - started) * 1000)}
        if headers.get("Content-Encoding", "").lower() == "gzip" and body:
            try:
                body = gzip.decompress(body)
            except OSError:
                pass
        if status in (429, 503):
            self.stopped_reason = f"сервер ответил {status} на {url} — обход остановлен, чтобы не получить бан"
        return {"url": url, "status": status, "headers": {k.lower(): v for k, v in headers.items()},
                "body": body, "ms": int((time.monotonic() - started) * 1000)}

    def follow(self, url: str, method: str = "GET", max_hops: int = 6) -> dict:
        """Идёт по редиректам вручную, записывая каждый шаг."""
        chain, current = [], url
        for _ in range(max_hops):
            res = self.one(current, method)
            chain.append({"url": current, "status": res.get("status"), "error": res.get("error")})
            status = res.get("status")
            if status in (301, 302, 303, 307, 308) and res.get("headers", {}).get("location"):
                current = urljoin(current, res["headers"]["location"])
                continue
            res["chain"] = chain
            res["final_url"] = current
            return res
        return {"url": url, "status": None, "error": "слишком много редиректов", "chain": chain, "final_url": current}


# ---------------------------------------------------------------- HTML

class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.lang = None
        self.title_parts: list[str] = []
        self.in_title = False
        self.metas: list[dict] = []
        self.links: list[dict] = []          # <link>
        self.anchors: list[str] = []         # <a href>
        self.h1: list[str] = []
        self._h1_depth = 0
        self._h1_buf: list[str] = []
        self.jsonld: list[str] = []
        self._in_jsonld = False
        self._jsonld_buf: list[str] = []
        self._skip = 0                       # script/style/noscript
        self.text_parts: list[str] = []
        self.imgs_total = 0
        self.imgs_no_alt: list[str] = []
        self.http_resources: list[str] = []
        self.microdata = False
        self.has_viewport = False

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if "itemscope" in a:
            self.microdata = True
        if tag == "html":
            self.lang = a.get("lang")
        elif tag == "title":
            self.in_title = True
        elif tag == "meta":
            self.metas.append(a)
            if a.get("name", "").lower() == "viewport":
                self.has_viewport = True
        elif tag == "link":
            self.links.append(a)
        elif tag == "a" and a.get("href"):
            self.anchors.append(a["href"])
        elif tag == "h1":
            self._h1_depth += 1
            self._h1_buf = []
        elif tag == "script":
            if "ld+json" in a.get("type", "").lower():
                self._in_jsonld = True
                self._jsonld_buf = []
            else:
                self._skip += 1
            if a.get("src", "").startswith("http://"):
                self.http_resources.append(a["src"])
        elif tag in ("style", "noscript", "template", "svg"):
            self._skip += 1
        elif tag == "img":
            self.imgs_total += 1
            if "alt" not in a:
                self.imgs_no_alt.append(a.get("src", "")[:120])
            if a.get("src", "").startswith("http://"):
                self.http_resources.append(a["src"])
        elif tag in ("iframe", "source", "video", "audio") and a.get("src", "").startswith("http://"):
            self.http_resources.append(a["src"])

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        elif tag == "h1" and self._h1_depth:
            self._h1_depth -= 1
            self.h1.append(" ".join("".join(self._h1_buf).split()))
        elif tag == "script":
            if self._in_jsonld:
                self.jsonld.append("".join(self._jsonld_buf))
                self._in_jsonld = False
            elif self._skip:
                self._skip -= 1
        elif tag in ("style", "noscript", "template", "svg") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if self._in_jsonld:
            self._jsonld_buf.append(data)
            return
        if self.in_title:
            self.title_parts.append(data)
        if self._h1_depth:
            self._h1_buf.append(data)
        if not self._skip:
            self.text_parts.append(data)


def meta_content(parser: PageParser, key: str, attr: str = "name") -> list[str]:
    return [m.get("content", "") for m in parser.metas if m.get(attr, "").lower() == key]


def jsonld_types(blocks: list[str]) -> tuple[list[str], list[str]]:
    types, errors = [], []

    def walk(node):
        if isinstance(node, dict):
            t = node.get("@type")
            if isinstance(t, list):
                types.extend(str(x) for x in t)
            elif t:
                types.append(str(t))
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    for raw in blocks:
        try:
            walk(json.loads(raw))
        except json.JSONDecodeError as exc:
            errors.append(f"JSON-LD не разбирается: {exc.msg} (строка {exc.lineno})")
    return types, errors


def norm(url: str) -> str:
    url, _ = urldefrag(url)
    p = urlsplit(url)
    path = p.path or "/"
    return urlunsplit((p.scheme.lower(), p.netloc.lower(), path, p.query, ""))


def decode(body: bytes, headers: dict) -> str:
    m = re.search(r"charset=([\w-]+)", headers.get("content-type", ""), re.I)
    for enc in ([m.group(1)] if m else []) + ["utf-8", "cp1251"]:
        try:
            return body.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return body.decode("utf-8", "replace")


def check_lang_code(code: str) -> str | None:
    """Возвращает описание ошибки hreflang-кода или None."""
    c = code.strip()
    if c.lower() == "x-default":
        return None
    parts = re.split(r"[-_]", c)
    lang = parts[0].lower()
    if lang in COUNTRY_NOT_LANG and lang not in ISO639_1:
        return f"«{c}»: {lang} — код страны, а не языка (нужно {COUNTRY_NOT_LANG[lang]})"
    if lang not in ISO639_1:
        return f"«{c}»: неизвестный код языка ISO 639-1"
    if "_" in c:
        return f"«{c}»: разделитель должен быть дефисом"
    if len(parts) > 1 and not re.fullmatch(r"[A-Za-z]{2}|\d{3}", parts[1]):
        if not re.fullmatch(r"[A-Za-z]{4}", parts[1]):  # скрипт (Latn/Cyrl) допустим
            return f"«{c}»: регион должен быть ISO 3166-1 alpha-2"
    if len(parts) > 1 and parts[1].upper() == "UK":
        return f"«{c}»: регион Великобритании — GB"
    return None


# ---------------------------------------------------------------- robots / sitemap

def parse_robots(text: str) -> dict:
    groups, current, sitemaps, other = [], None, [], []
    last_was_agent = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = [x.strip() for x in line.split(":", 1)]
        k = key.lower()
        if k == "user-agent":
            if not last_was_agent or current is None:
                current = {"agents": [], "rules": []}
                groups.append(current)
            current["agents"].append(val)
            last_was_agent = True
            continue
        last_was_agent = False
        if k == "sitemap":
            sitemaps.append(val)
        elif current is not None and k in ("allow", "disallow"):
            current["rules"].append((k, val))
        elif current is not None:
            current["rules"].append((k, val))
            other.append((",".join(current["agents"]), key, val))
    return {"groups": groups, "sitemaps": sitemaps, "other": other}


def group_for(robots: dict, agent: str) -> dict | None:
    agent_l = agent.lower()
    best, best_len = None, -1
    for g in robots["groups"]:
        for a in g["agents"]:
            al = a.lower()
            if al == "*" and best_len < 0:
                best, best_len = g, 0
            elif al != "*" and agent_l.startswith(al) and len(al) > best_len:
                best, best_len = g, len(al)
    return best


def path_allowed(group: dict | None, path: str) -> bool:
    if not group:
        return True
    best, verdict = -1, True
    for kind, pattern in group["rules"]:
        if kind not in ("allow", "disallow"):
            continue
        if kind == "disallow" and pattern == "":
            continue
        rx = re.escape(pattern).replace(r"\*", ".*")
        if rx.endswith(r"\$"):
            rx = rx[:-2] + "$"
        if re.match(rx, path):
            ln = len(pattern)
            if ln > best or (ln == best and kind == "allow"):
                best, verdict = ln, kind == "allow"
    return verdict


def parse_sitemap(xml: str) -> tuple[list[dict], list[str], list[dict]]:
    """Возвращает (url-записи, вложенные sitemap, hreflang из sitemap)."""
    urls, children, alternates = [], [], []
    for block in re.findall(r"<url>(.*?)</url>", xml, re.S | re.I):
        loc = re.search(r"<loc>\s*(.*?)\s*</loc>", block, re.S | re.I)
        lastmod = re.search(r"<lastmod>\s*(.*?)\s*</lastmod>", block, re.S | re.I)
        if loc:
            urls.append({"loc": loc.group(1).strip().replace("&amp;", "&"),
                         "lastmod": lastmod.group(1).strip() if lastmod else None})
            for alt in re.findall(r"<xhtml:link[^>]*>", block, re.I):
                hl = re.search(r'hreflang="([^"]+)"', alt)
                href = re.search(r'href="([^"]+)"', alt)
                if hl and href:
                    alternates.append({"page": loc.group(1).strip(), "hreflang": hl.group(1), "href": href.group(1)})
    for block in re.findall(r"<sitemap>(.*?)</sitemap>", xml, re.S | re.I):
        loc = re.search(r"<loc>\s*(.*?)\s*</loc>", block, re.S | re.I)
        if loc:
            children.append(loc.group(1).strip())
    return urls, children, alternates


# ---------------------------------------------------------------- main audit

class Audit:
    def __init__(self, args):
        self.args = args
        start = args.url if "://" in args.url else "https://" + args.url
        p = urlsplit(start)
        self.origin = f"{p.scheme}://{p.netloc}"
        self.host = p.netloc.lower()
        self.f = Fetcher(args.ua, args.delay, args.timeout, args.max_requests)
        self.findings: list[dict] = []
        self.pages: dict[str, dict] = {}
        self.sitemap_urls: list[dict] = []
        self.sitemap_alternates: list[dict] = []
        self.sitemap_files: list[dict] = []
        self.robots: dict = {"groups": [], "sitemaps": [], "other": []}
        self.robots_raw = ""
        self.discovered_by_links: set[str] = set()
        self.link_sources: dict[str, set[str]] = defaultdict(set)
        self.failed: list[dict] = []
        self.site_checks: dict = {}

    def add(self, severity, category, issue, evidence, fix, urls=None):
        self.findings.append({"severity": severity, "category": category, "issue": issue,
                              "evidence": evidence, "fix": fix, "urls": (urls or [])[:15],
                              "count": len(urls or []), "evidence_level": "observed (static HTML/HTTP)"})

    def same_site(self, url: str) -> bool:
        return urlsplit(url).netloc.lower() == self.host

    # --- шаги
    def step_robots(self):
        res = self.f.follow(self.origin + "/robots.txt")
        self.site_checks["robots_status"] = res.get("status")
        if res.get("status") != 200:
            self.add("high" if res.get("status") and res["status"] >= 500 else "medium", "crawl",
                     f"robots.txt отвечает {res.get('status') or res.get('error')}",
                     "GET /robots.txt", "Отдавать robots.txt с кодом 200 (или 404, если ограничений нет). 5xx Google трактует как запрет обхода.")
            return
        self.robots_raw = decode(res["body"], res["headers"])
        self.robots = parse_robots(self.robots_raw)
        size = len(res["body"])
        if size > 500 * 1024:
            self.add("high", "crawl", f"robots.txt {size // 1024} КБ — больше лимита 500 КБ", "размер файла",
                     "Сократить robots.txt: всё сверх лимита роботы игнорируют.")
        star = group_for(self.robots, "*")
        if star and not path_allowed(star, "/"):
            self.add("critical", "crawl", "robots.txt закрывает весь сайт для всех роботов (Disallow: /)",
                     "группа User-agent: *", "Если сайт должен быть в поиске — убрать Disallow: /.")
        directives = Counter(k.lower() for _, k, _ in self.robots["other"])
        if directives.get("host"):
            self.add("low", "crawl", "В robots.txt есть устаревшая директива Host",
                     "Host: …", "Яндекс отказался от Host в 2018 году; главное зеркало задаётся 301-редиректом и в Вебмастере. Директиву можно удалить.")
        if directives.get("crawl-delay"):
            self.add("low", "crawl", "В robots.txt есть Crawl-delay",
                     "Crawl-delay: …", "Google её не поддерживает, в текущей справке Яндекса по robots.txt её нет; скорость обхода Яндекса настраивается в Вебмастере («Скорость обхода»).")
        bots = {}
        for bot in AI_AND_SEARCH_BOTS:
            g = group_for(self.robots, bot)
            bots[bot] = "разрешён" if path_allowed(g, "/") else "закрыт"
        self.site_checks["bots"] = bots
        for bot in ("Googlebot", "YandexBot", "Bingbot"):
            if bots.get(bot) == "закрыт":
                self.add("critical", "crawl", f"robots.txt закрывает сайт для {bot}", f"правило для {bot}",
                         "Открыть обход для основных поисковых роботов.")
        if bots.get("OAI-SearchBot") == "закрыт":
            self.add("medium", "ai_search", "OAI-SearchBot закрыт — сайт не попадёт в поиск ChatGPT",
                     "robots.txt", "Если нужна видимость в ChatGPT Search — открыть OAI-SearchBot (обучение регулирует отдельный GPTBot).")
        if bots.get("YandexAdditional") == "закрыт":
            self.add("medium", "ai_search", "YandexAdditional закрыт — сайт не будет источником быстрых ответов Алисы AI",
                     "robots.txt", "Открыть YandexAdditional, если нужна видимость в ответах Алисы AI.")
        self.site_checks["clean_param"] = [v for _, k, v in self.robots["other"] if k.lower() == "clean-param"]

    def step_sitemaps(self):
        queue = list(self.robots["sitemaps"]) or [self.origin + "/sitemap.xml", self.origin + "/sitemap-index.xml",
                                                  self.origin + "/sitemap_index.xml"]
        from_robots = bool(self.robots["sitemaps"])
        seen = set()
        while queue and len(seen) < 50:
            sm = queue.pop(0)
            if sm in seen:
                continue
            seen.add(sm)
            res = self.f.follow(sm)
            status = res.get("status")
            self.sitemap_files.append({"url": sm, "status": status, "final": res.get("final_url")})
            if status != 200:
                if from_robots:
                    self.add("high", "discovery", f"sitemap из robots.txt отвечает {status or res.get('error')}",
                             sm, "Исправить путь в robots.txt или отдачу sitemap.")
                continue
            xml = decode(res["body"], res["headers"])
            urls, children, alts = parse_sitemap(xml)
            self.sitemap_urls += urls
            self.sitemap_alternates += alts
            queue += children
            if not from_robots:
                break  # нашли sitemap наугад — достаточно
        if not self.sitemap_urls:
            self.add("medium", "discovery", "sitemap не найден или пуст",
                     "robots.txt Sitemap: и /sitemap.xml", "Сделать sitemap с каноническими индексируемыми URL и указать его в robots.txt.")
        elif not from_robots:
            self.add("low", "discovery", "sitemap не указан в robots.txt", "robots.txt",
                     "Добавить строку Sitemap: — Яндекс и Bing находят карту по ней.")
        foreign = [u["loc"] for u in self.sitemap_urls if not self.same_site(u["loc"])]
        if foreign:
            self.add("high", "discovery", "В sitemap есть URL другого хоста/протокола", "sitemap <loc>",
                     "В sitemap — только канонический хост и протокол.", foreign)
        lastmods = [u["lastmod"] for u in self.sitemap_urls if u["lastmod"]]
        if lastmods and len(set(lastmods)) == 1 and len(lastmods) > 5:
            self.add("low", "discovery", "У всех URL в sitemap одинаковый lastmod", lastmods[0],
                     "lastmod должен меняться только при реальной правке страницы, иначе поисковики перестают ему доверять.")
        if self.sitemap_alternates:
            self.site_checks["hreflang_in_sitemap"] = len(self.sitemap_alternates)

    def page(self, url: str) -> dict:
        res = self.f.follow(url)
        info = {"url": url, "final_url": res.get("final_url", url), "status": res.get("status"),
                "chain": res.get("chain", []), "error": res.get("error"), "ms": res.get("ms")}
        if res.get("status") is None:
            self.failed.append({"url": url, "error": res.get("error")})
            return info
        headers = res.get("headers", {})
        info["x_robots"] = headers.get("x-robots-tag")
        info["content_type"] = headers.get("content-type", "")
        info["cache_control"] = headers.get("cache-control")
        if res["status"] == 200 and any(t in info["content_type"] for t in HTML_TYPES):
            html = decode(res["body"], headers)
            p = PageParser()
            try:
                p.feed(html)
            except Exception as exc:  # битый HTML не должен ронять обход
                info["parse_error"] = str(exc)
            canon = [l.get("href") for l in p.links if "canonical" in l.get("rel", "").lower().split()]
            info.update({
                "lang": p.lang,
                "title": " ".join("".join(p.title_parts).split()),
                "description": (meta_content(p, "description") or [None])[0],
                "robots_meta": meta_content(p, "robots") + [f"yandex: {x}" for x in meta_content(p, "yandex")]
                               + [f"googlebot: {x}" for x in meta_content(p, "googlebot")],
                "canonical": [urljoin(info["final_url"], c) for c in canon if c],
                "hreflang": [{"hreflang": l.get("hreflang"), "href": urljoin(info["final_url"], l.get("href", ""))}
                             for l in p.links if "alternate" in l.get("rel", "").lower() and l.get("hreflang")],
                "h1": p.h1,
                "og": {k: (meta_content(p, k, "property") or [None])[0] for k in ("og:title", "og:description", "og:image")},
                "jsonld_types": [], "jsonld_errors": [],
                "microdata": p.microdata,
                "viewport": p.has_viewport,
                "imgs_total": p.imgs_total, "imgs_no_alt": len(p.imgs_no_alt),
                "http_resources": p.http_resources[:10] if info["final_url"].startswith("https://") else [],
                "words": len(" ".join(p.text_parts).split()),
                "yandex_verification": bool(meta_content(p, "yandex-verification")),
                "metrika": bool(re.search(r"mc\.yandex\.(ru|by|kz|com)|ym\(\d+", html)),
                "google_tag": bool(re.search(r"googletagmanager\.com|gtag\(", html)),
            })
            info["jsonld_types"], info["jsonld_errors"] = jsonld_types(p.jsonld)
            links = set()
            for href in p.anchors:
                if href.startswith(("mailto:", "tel:", "javascript:", "#", "whatsapp:", "viber:", "tg:")):
                    continue
                absu = norm(urljoin(info["final_url"], href))
                if self.same_site(absu):
                    links.add(absu)
            info["internal_links"] = sorted(links)
        return info

    def step_pages(self):
        sitemap_set = [norm(u["loc"]) for u in self.sitemap_urls if self.same_site(u["loc"])]
        queue = []
        if self.args.urls_file:
            lines = Path(self.args.urls_file).read_text(encoding="utf-8").splitlines()
            queue += [norm(urljoin(self.origin + "/", x.strip())) for x in lines if x.strip() and not x.startswith("#")]
        elif self.args.mode in ("sitemap", "both"):
            queue += sitemap_set
        queue = queue[self.args.offset:]
        if (self.args.mode in ("crawl", "both") and not self.args.offset and not self.args.urls_file) or not queue:
            queue.insert(0, norm(self.origin + "/"))
        seen, order = set(), []
        while queue and len(self.pages) < self.args.max_pages and not self.f.stopped_reason:
            url = queue.pop(0)
            if url in seen:
                continue
            seen.add(url)
            star = group_for(self.robots, self.args.ua.split("/")[0])
            if not path_allowed(star, urlsplit(url).path or "/"):
                self.pages[url] = {"url": url, "status": None, "skipped": "закрыто в robots.txt для нашего UA"}
                continue
            info = self.page(url)
            self.pages[url] = info
            order.append(url)
            for link in info.get("internal_links", []):
                self.link_sources[link].add(url)
            if self.args.mode in ("crawl", "both"):
                for link in info.get("internal_links", []):
                    if link not in seen and not re.search(r"\.(jpe?g|png|webp|avif|gif|svg|pdf|zip|docx?|xlsx?|mp4|webm|ico|css|js|xml|txt)$", urlsplit(link).path, re.I):
                        if link not in sitemap_set:
                            self.discovered_by_links.add(link)
                        queue.append(link)
        self.not_fetched = [u for u in queue if u not in seen]

    def step_site_level(self):
        if self.f.stopped_reason:
            return
        p = urlsplit(self.origin)
        bare = p.netloc[4:] if p.netloc.startswith("www.") else p.netloc
        variants = {f"http://{bare}/", f"http://www.{bare}/", f"https://www.{bare}/", f"https://{bare}/"}
        variants.discard(self.origin + "/")
        mirrors = {}
        for v in sorted(variants):
            res = self.f.follow(v)
            mirrors[v] = {"final": res.get("final_url"), "chain": [c["status"] for c in res.get("chain", [])],
                          "error": res.get("error")}
            chain = res.get("chain", [])
            if res.get("error") and "Name or service" not in str(res.get("error")) and "nodename" not in str(res.get("error")):
                continue
            if chain and chain[0]["status"] == 200:
                self.add("high", "canonical", f"Зеркало {v} отвечает 200 вместо 301 на основной хост",
                         f"GET {v}", "Настроить 301 со всех зеркал (http, www) на один канонический адрес.")
            elif chain and chain[0]["status"] in (302, 307):
                self.add("medium", "canonical", f"Зеркало {v} перенаправляет временным редиректом {chain[0]['status']}",
                         f"GET {v}", "Для склейки зеркал нужен постоянный 301/308.")
            elif len(chain) > 2:
                self.add("low", "canonical", f"Зеркало {v} — цепочка из {len(chain) - 1} редиректов",
                         " → ".join(str(c["status"]) for c in chain), "Лучше один шаг на канонический адрес.")
        self.site_checks["mirrors"] = mirrors
        probe = f"{self.origin}/seo-check-{uuid.uuid4().hex[:10]}/"
        res = self.f.follow(probe)
        self.site_checks["not_found_probe"] = {"url": probe, "status": res.get("status"),
                                               "chain": [c["status"] for c in res.get("chain", [])]}
        if res.get("status") == 200:
            self.add("high", "indexing", "Несуществующий адрес отвечает 200 (soft 404)", f"GET {probe}",
                     "Отдавать 404/410 на несуществующие адреса.")
        elif res.get("chain") and res["chain"][0]["status"] in (301, 302) and res.get("final_url", "").rstrip("/") == self.origin:
            self.add("medium", "indexing", "Несуществующие адреса редиректят на главную",
                     f"GET {probe}", "Поисковики считают это soft 404; лучше 404 со ссылками на разделы.")
        llms = self.f.one(self.origin + "/llms.txt", "GET", 200_000)
        self.site_checks["llms_txt"] = llms.get("status")

    # --- анализ
    def analyze(self):
        fetched = {u: i for u, i in self.pages.items() if i.get("status") is not None}
        html_pages = {u: i for u, i in fetched.items() if "title" in i}
        sitemap_norm = {norm(u["loc"]) for u in self.sitemap_urls}
        by_final = {norm(i["final_url"]): i for i in fetched.values()}

        def group(cond_urls, severity, category, issue, evidence, fix):
            if cond_urls:
                self.add(severity, category, issue, evidence, fix, cond_urls)

        broken = []
        for u, i in fetched.items():
            if i["status"] >= 400 and self.link_sources.get(u):
                src = sorted(self.link_sources[u])
                broken.append(f"{u} ({i['status']}) ← {', '.join(src[:3])}" + (f" и ещё {len(src) - 3}" if len(src) > 3 else ""))
        group(broken, "high", "architecture", "Внутренние ссылки ведут на ошибку 4xx/5xx (битые ссылки)",
              "ссылки <a href> на проверенных страницах + ответ цели",
              "Исправить ссылку на рабочий адрес или вернуть страницу; если удалена навсегда — убрать ссылку.")
        group([u for u, i in fetched.items() if i["status"] >= 500], "critical", "crawl",
              "Страницы отвечают 5xx", "HTTP-статус", "Проверить сервер/логи; 5xx долго — выпадение из индекса.")
        group([u for u, i in fetched.items() if 400 <= i["status"] < 500 and u in sitemap_norm], "high", "discovery",
              "URL из sitemap отвечают 4xx", "sitemap + HTTP", "Убрать из sitemap или вернуть страницы.")
        group([u for u, i in fetched.items() if len(i.get("chain", [])) > 1 and u in sitemap_norm], "medium", "discovery",
              "URL из sitemap редиректят", "sitemap + HTTP", "В sitemap — только конечные адреса со статусом 200.")
        group([u for u, i in fetched.items() if len(i.get("chain", [])) > 2], "low", "technical",
              "Цепочки из 2+ редиректов", "HTTP", "Сократить до одного шага.")
        group([u for u, i in fetched.items() if any(c["status"] in (302, 307) for c in i.get("chain", [])[:-1])],
              "low", "technical", "Временные редиректы (302/307)", "HTTP",
              "Если переезд постоянный — заменить на 301/308.")

        noindex = []
        for u, i in html_pages.items():
            vals = " ".join(i.get("robots_meta", []) + [i.get("x_robots") or ""]).lower()
            if "noindex" in vals:
                noindex.append(u)
        group([u for u in noindex if u in sitemap_norm], "high", "indexing",
              "Страницы с noindex лежат в sitemap", "meta robots / X-Robots-Tag + sitemap",
              "Противоречивые сигналы: либо убрать noindex, либо убрать из sitemap.")
        group([u for u in noindex if u not in sitemap_norm], "info", "indexing",
              "Страницы с noindex (проверить, что так задумано)", "meta robots / X-Robots-Tag", "—")

        no_canon = [u for u, i in html_pages.items() if not i["canonical"]]
        multi_canon = [u for u, i in html_pages.items() if len(set(i["canonical"])) > 1]
        foreign_canon, canon_to_other = [], []
        for u, i in html_pages.items():
            if len(set(i["canonical"])) == 1:
                c = norm(i["canonical"][0])
                if c != norm(i["final_url"]):
                    canon_to_other.append(f"{u} → {c}")
                    if c in sitemap_norm and u in sitemap_norm:
                        foreign_canon.append(u)
                tgt = by_final.get(c) or self.pages.get(c)
                if tgt and tgt.get("status") not in (200, None):
                    self.add("high", "canonical", "canonical указывает на не-200 страницу",
                             f"{u} → {c} ({tgt.get('status')})", "canonical должен вести на рабочую каноническую страницу.", [u])
        group(no_canon, "low", "canonical", "Нет rel=canonical", "HTML <head>",
              "Добавить самоссылающийся canonical (не обязателен, но снимает неоднозначность с параметрами/utm).")
        group(multi_canon, "high", "canonical", "Несколько разных canonical на странице", "HTML <head>",
              "Оставить один — при конфликте поисковики игнорируют все.")
        group([x for x in canon_to_other if x.split(" → ")[0] in sitemap_norm], "medium", "canonical",
              "Страница из sitemap канонизирована на другой URL", "sitemap + canonical",
              "В sitemap — только канонические URL; проверить, что так задумано.")

        titles = defaultdict(list)
        descs = defaultdict(list)
        for u, i in html_pages.items():
            if u in noindex:
                continue
            if i["title"]:
                titles[i["title"]].append(u)
            if i["description"]:
                descs[i["description"].strip()].append(u)
        group([u for u, i in html_pages.items() if not i["title"]], "high", "on_page", "Пустой или отсутствующий <title>",
              "HTML", "У каждой индексируемой страницы — свой понятный title.")
        group([f"«{t[:70]}» ×{len(us)}: {', '.join(us[:3])}" for t, us in titles.items() if len(us) > 1], "medium",
              "on_page", "Одинаковые title у разных страниц", "HTML", "Сделать title различимыми по смыслу страницы.")
        group([u for u, i in html_pages.items() if not i["description"] and u not in noindex], "low", "on_page",
              "Нет meta description", "HTML", "Описание — кандидат в сниппет; Яндекс и Google могут взять его.")
        group([f"×{len(us)}: {', '.join(us[:3])}" for d, us in descs.items() if len(us) > 1], "low", "on_page",
              "Одинаковые meta description", "HTML", "Описать каждую страницу своими словами.")
        group([u for u, i in html_pages.items() if not i["h1"] and u not in noindex], "low", "on_page",
              "Нет H1", "HTML", "Не фактор ранжирования сам по себе, но главный заголовок помогает понять страницу.")
        group([u for u, i in html_pages.items() if not i.get("lang")], "medium", "international",
              "Нет атрибута lang у <html>", "HTML", "Указать язык страницы (ru, kk, be…).")
        group([u for u, i in html_pages.items() if not i.get("viewport")], "medium", "technical",
              "Нет meta viewport", "HTML", "Без него мобильная версия ломается.")
        group([f"{u}: {', '.join(i['http_resources'][:3])}" for u, i in html_pages.items() if i.get("http_resources")],
              "medium", "technical", "Смешанный контент (http-ресурсы на https-странице)", "HTML src",
              "Перевести ресурсы на https.")
        group([f"{u}: {'; '.join(i['jsonld_errors'])}" for u, i in html_pages.items() if i.get("jsonld_errors")],
              "high", "structured_data", "Ошибки синтаксиса JSON-LD", "HTML <script type=application/ld+json>",
              "Исправить JSON — нечитаемая разметка игнорируется целиком.")
        group([f"{u}: {i['imgs_no_alt']} из {i['imgs_total']}" for u, i in html_pages.items() if i.get("imgs_no_alt")],
              "low", "image_search", "Картинки без атрибута alt", "HTML <img>",
              "Содержательным картинкам — описание по смыслу, декоративным — alt=\"\".")
        group([u for u, i in html_pages.items() if not i["og"].get("og:image") and u not in noindex], "low", "on_page",
              "Нет og:image", "HTML", "Нужна для превью ссылок в Telegram/WhatsApp/соцсетях.")
        rich = Counter(t for i in html_pages.values() for t in i.get("jsonld_types", []))
        self.site_checks["jsonld_types"] = dict(rich.most_common())
        if "FAQPage" in rich:
            self.add("info", "structured_data", "Есть FAQPage-разметка",
                     f"{rich['FAQPage']} стр.", "Расширенного FAQ-сниппета в Google не будет (в 2023 ограничен гос/мед сайтами, к 05.2026 по документации Search Console API не показывается вовсе). Разметка не вредит, если совпадает с видимым текстом; эффект — только машиночитаемость.")
        for t in ("AggregateRating", "Review"):
            if t in rich:
                self.add("medium", "structured_data", f"Разметка {t}",
                         f"{rich[t]} стр.", "Проверить, что отзывы/рейтинг видны на странице и не являются самооценкой компании (саморейтинг LocalBusiness/Organization Google не показывает и может счесть спамом).")
        self.hreflang_checks(html_pages, by_final)

        if self.discovered_by_links:
            self.add("info", "discovery", "Страницы найдены по ссылкам, но их нет в sitemap",
                     "обход ссылок", "Если страницы должны индексироваться — добавить в sitemap; если нет — закрыть noindex.",
                     sorted(self.discovered_by_links))
        linked = set()
        for i in html_pages.values():
            linked.update(i.get("internal_links", []))
        orphans = [u for u in sitemap_norm if u not in linked and u in fetched and u != norm(self.origin + "/")]
        if orphans and self.args.mode in ("crawl", "both") and len(fetched) >= len(sitemap_norm):
            self.add("medium", "architecture", "Страницы из sitemap без внутренних ссылок (сироты)",
                     "sitemap минус ссылки со всех проверенных страниц",
                     "Поставить ссылки из меню/разделов/статей — без них страница слабее и для Яндекса, и для Google.", orphans)
        slow = [f"{u}: {i['ms']} мс" for u, i in fetched.items() if (i.get("ms") or 0) > 1500]
        group(slow, "medium", "performance", "Ответ сервера дольше 1,5 с (одиночный замер, не Core Web Vitals)",
              "время до получения HTML", "Проверить кеш страниц/хостинг; поля CWV смотреть в Search Console/CrUX.")
        group([u for u, i in html_pages.items() if (i.get("words") or 0) < 120 and u not in noindex], "info", "content",
              "Мало видимого текста в статическом HTML (<120 слов)", "подсчёт слов без JS",
              "Не правило ранжирования. Проверить: текст не грузится скриптом? страница отвечает на вопрос клиента?")

    def hreflang_checks(self, html_pages, by_final):
        sets = {u: i["hreflang"] for u, i in html_pages.items() if i.get("hreflang")}
        self.site_checks["hreflang_pages"] = len(sets)
        if not sets:
            if self.sitemap_alternates:
                self.add("high", "international", "hreflang только в sitemap, в HTML его нет",
                         f"{len(self.sitemap_alternates)} xhtml:link в sitemap",
                         "Яндекс больше не поддерживает hreflang в sitemap — продублировать <link rel=alternate hreflang> в <head>.")
            return
        bad_codes, no_self, non_recip, bad_target, lang_mismatch = set(), [], [], [], []
        for u, alts in sets.items():
            page = html_pages[u]
            hrefs = {norm(a["href"]) for a in alts}
            for a in alts:
                err = check_lang_code(a["hreflang"] or "")
                if err:
                    bad_codes.add(err)
            if norm(page["final_url"]) not in hrefs:
                no_self.append(u)
            own = [a["hreflang"] for a in alts if norm(a["href"]) == norm(page["final_url"])]
            if own and page.get("lang") and own[0].lower() != "x-default":
                if own[0].split("-")[0].lower() != page["lang"].split("-")[0].lower():
                    lang_mismatch.append(f"{u}: hreflang={own[0]}, lang={page['lang']}")
            for a in alts:
                tgt = norm(a["href"])
                tp = by_final.get(tgt) or self.pages.get(tgt)
                if not tp or tp.get("status") is None:
                    continue
                if tp.get("status") != 200:
                    bad_target.append(f"{u} → {tgt} ({tp.get('status')})")
                elif tp.get("hreflang") is not None and tgt != norm(page["final_url"]):
                    back = {norm(x["href"]) for x in tp.get("hreflang", [])}
                    if norm(page["final_url"]) not in back:
                        non_recip.append(f"{u} ↔ {tgt}")
        if bad_codes:
            self.add("high", "international", "Неверные коды hreflang", "<link rel=alternate hreflang>",
                     "Язык — ISO 639-1 (казахский kk, белорусский be, русский ru), регион — ISO 3166-1 (KZ, BY).", sorted(bad_codes))
        if no_self:
            self.add("medium", "international", "В наборе hreflang нет ссылки на саму страницу", "HTML",
                     "Каждая версия перечисляет все версии, включая себя.", no_self)
        if non_recip:
            self.add("high", "international", "hreflang не взаимный (нет обратной ссылки)", "HTML обеих страниц",
                     "Если A ссылается на B, B должна ссылаться на A — иначе пара игнорируется.", non_recip)
        if bad_target:
            self.add("high", "international", "hreflang ведёт на не-200 страницу", "HTML + HTTP",
                     "Ссылаться только на рабочие канонические версии.", bad_target)
        if lang_mismatch:
            self.add("medium", "international", "hreflang страницы не совпадает с её lang", "HTML",
                     "Проверить, на каком языке реально страница.", lang_mismatch)

    # --- отчёт
    def report(self) -> tuple[str, dict]:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        self.findings.sort(key=lambda f: (order[f["severity"]], f["category"]))
        fetched = [i for i in self.pages.values() if i.get("status") is not None]
        html_pages = [i for i in fetched if "title" in i]
        now = datetime.now(timezone.utc).astimezone()
        cov = {
            "sitemap_urls": len(self.sitemap_urls),
            "discovered_by_links_not_in_sitemap": len(self.discovered_by_links),
            "fetched": len(fetched), "html_parsed": len(html_pages),
            "failed": len(self.failed), "skipped_robots": sum(1 for i in self.pages.values() if i.get("skipped")),
            "not_fetched_due_to_limit": len(getattr(self, "not_fetched", [])),
            "requests": self.f.requests, "stopped_reason": self.f.stopped_reason,
        }
        icon = {"critical": "🔴", "high": "🔴", "medium": "🟠", "low": "🟡", "info": "ℹ️"}
        lines = [f"# Техническая проверка {self.origin}", "",
                 f"Дата: {now:%Y-%m-%d %H:%M %Z}. Скрипт site_check.py {VERSION}. Режим: {self.args.mode}, "
                 f"пауза {self.args.delay} с, лимит {self.args.max_pages} стр. User-Agent: `{self.args.ua}`.", "",
                 "**Граница доказательств:** проверен только статический HTML и HTTP-ответы (без выполнения JavaScript). "
                 "Индексация, позиции, запросы и Core Web Vitals этим скриптом не измеряются — это данные Вебмастера/Search Console.", "",
                 "## Покрытие", "",
                 f"- URL в sitemap: {cov['sitemap_urls']}; найдено по ссылкам вне sitemap: {cov['discovered_by_links_not_in_sitemap']}",
                 f"- Получено ответов: {cov['fetched']} (HTML разобран: {cov['html_parsed']}); ошибок соединения: {cov['failed']}; "
                 f"закрыто robots.txt: {cov['skipped_robots']}; не дошли из-за лимита: {cov['not_fetched_due_to_limit']}",
                 f"- Всего запросов: {cov['requests']}" + (f"; **обход остановлен: {cov['stopped_reason']}**" if cov["stopped_reason"] else ""),
                 "- Не проверялось: отрисовка JavaScript, внешние ссылки, скорость в поле (CWV), индекс и запросы.", ""]
        if self.findings:
            lines += ["## Находки", "", "| # | Важность | Категория | Что | Сколько | Что сделать |", "|---|---|---|---|---|---|"]
            for n, f in enumerate(self.findings, 1):
                lines.append(f"| {n} | {icon[f['severity']]} {f['severity']} | {f['category']} | {f['issue']} | "
                             f"{f['count'] or '—'} | {f['fix']} |")
            lines.append("")
            lines.append("### Примеры адресов по находкам")
            for n, f in enumerate(self.findings, 1):
                if f["urls"]:
                    lines.append(f"\n**{n}. {f['issue']}** (доказательство: {f['evidence']})")
                    lines += [f"- {u}" for u in f["urls"]]
                    if f["count"] > len(f["urls"]):
                        lines.append(f"- … и ещё {f['count'] - len(f['urls'])}")
            lines.append("")
        else:
            lines += ["## Находки", "", "Технических проблем в проверенном объёме не найдено.", ""]
        lines += ["## Сводка по сайту", ""]
        if self.site_checks.get("bots"):
            lines.append("**robots.txt — доступ ботов к /:** " + ", ".join(f"{b}: {s}" for b, s in self.site_checks["bots"].items()))
        if self.site_checks.get("clean_param"):
            lines.append(f"**Clean-param:** {'; '.join(self.site_checks['clean_param'])}")
        for v, m in (self.site_checks.get("mirrors") or {}).items():
            lines.append(f"**Зеркало** {v}: {' → '.join(str(s) for s in m['chain']) or m['error']} → {m['final']}")
        nf = self.site_checks.get("not_found_probe")
        if nf:
            lines.append(f"**Несуществующий адрес:** {' → '.join(str(s) for s in nf['chain'])}")
        if "llms_txt" in self.site_checks:
            lines.append(f"**llms.txt:** {self.site_checks['llms_txt']} (необязателен; Google заявляет, что он не влияет на поиск)")
        if self.site_checks.get("jsonld_types"):
            lines.append("**Типы JSON-LD:** " + ", ".join(f"{t} ×{c}" for t, c in self.site_checks["jsonld_types"].items()))
        lines.append(f"**hreflang:** в HTML на {self.site_checks.get('hreflang_pages', 0)} стр., в sitemap — {self.site_checks.get('hreflang_in_sitemap', 0)} ссылок")
        met = sum(1 for i in html_pages if i.get("metrika"))
        gt = sum(1 for i in html_pages if i.get("google_tag"))
        lines.append(f"**Счётчики:** Метрика на {met}/{len(html_pages)} стр., Google tag на {gt}/{len(html_pages)} стр.")
        lines += ["", "## Страницы", "", "| URL | Код | мс | lang | title | canonical | H1 |", "|---|---|---|---|---|---|---|"]
        for i in list(self.pages.values())[:500]:
            canon = i.get("canonical") or []
            canon_s = "self" if canon and norm(canon[0]) == norm(i.get("final_url", "")) else (canon[0] if canon else "—")
            chain = " → ".join(str(c["status"]) for c in i.get("chain", [])) or (i.get("skipped") or i.get("error") or "")
            title = (i.get("title") or "").replace("|", "/")[:80]
            lines.append(f"| {i['url']} | {chain} | {i.get('ms', '')} | {i.get('lang') or ''} | {title} | {canon_s} | {len(i.get('h1', []))} |")
        lines += ["", "## Перезапуск", "", "```", "python3 site_check.py " + " ".join(sys.argv[1:]), "```", ""]
        data = {"version": VERSION, "generated_at": now.isoformat(), "origin": self.origin, "args": vars(self.args),
                "coverage": cov, "findings": self.findings, "site_checks": self.site_checks,
                "sitemap_files": self.sitemap_files, "failed": self.failed,
                "pages": [{k: v for k, v in i.items() if k != "internal_links"} for i in self.pages.values()]}
        return "\n".join(lines), data

    def run(self):
        self.step_robots()
        self.step_sitemaps()
        self.step_pages()
        self.step_site_level()
        self.analyze()
        return self.report()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("url", help="адрес сайта, например https://example.kz")
    ap.add_argument("--mode", choices=["both", "sitemap", "crawl"], default="both",
                    help="both — sitemap + ссылки (по умолчанию); sitemap — только карта; crawl — только ссылки")
    ap.add_argument("--max-pages", type=int, default=150, help="сколько страниц разобрать (150)")
    ap.add_argument("--offset", type=int, default=0,
                    help="пропустить первые N URL из sitemap/списка — для проверки большого сайта частями "
                         "(напр. 0, 25, 50 … с --mode sitemap и перерывом между запусками)")
    ap.add_argument("--urls-file", default=None, help="файл со списком URL/путей (по одному в строке) вместо sitemap")
    ap.add_argument("--max-requests", type=int, default=400, help="жёсткий потолок всех запросов (400)")
    ap.add_argument("--delay", type=float, default=1.0,
                    help="пауза между запросами, с (1.0). Для хостингов, банящих за частоту (ActiveCloud) — 6")
    ap.add_argument("--timeout", type=float, default=25.0)
    ap.add_argument("--ua", default=DEFAULT_UA, help="User-Agent")
    ap.add_argument("--out", default=None, help="папка для report.md и report.json (по умолчанию — только вывод в консоль)")
    args = ap.parse_args()
    if args.delay < 0.5:
        sys.exit("Пауза меньше 0,5 с не допускается: проверка не должна нагружать сайт.")
    audit = Audit(args)
    md, data = audit.run()
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "report.md").write_text(md, encoding="utf-8")
        (out / "report.json").write_text(json.dumps(data, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
        print(f"Отчёт: {out / 'report.md'}\nДанные: {out / 'report.json'}")
        crit = [f for f in data["findings"] if f["severity"] in ("critical", "high")]
        print(f"Страниц: {data['coverage']['fetched']}, находок: {len(data['findings'])} (серьёзных: {len(crit)})"
              + (f"\nОСТАНОВЛЕНО: {data['coverage']['stopped_reason']}" if data["coverage"]["stopped_reason"] else ""))
    else:
        print(md)


if __name__ == "__main__":
    main()

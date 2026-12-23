#!/usr/bin/env python3
"""Выгрузка данных Яндекс.Вебмастера и Яндекс.Метрики для SEO-аудита (только чтение).

Токен OAuth (права Вебмастер + Метрика) ищется так:
  1) --token-file ПУТЬ;  2) переменная YANDEX_OAUTH_TOKEN;
  3) файл .yandex-token в текущей папке, её родителях или их подпапке «Сайт/».
Значение токена никогда не печатается.

Команды:
  hosts                                   сайты аккаунта и их host_id
  report  --host example.kz [--days 28] [--counter auto|ID] [--out file.md]
                                          сводный отчёт: индекс, проблемы, sitemap,
                                          события, запросы, обход, трафик из Метрики
  queries --host … [--days 28] [--limit 100]   популярные запросы (показы, клики, позиция)
  raw     --host … PATH                    любой GET к API Вебмастера (например /diagnostics)
  recrawl --host … URL [URL…] --yes        ЗАПИСЬ: отправить URL на переобход (тратит квоту)

Примеры:
  python3 yandex_api.py hosts
  python3 yandex_api.py report --host example.kz --days 28 --out yandex-report.md
"""
from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
from datetime import date, timedelta
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import Request, urlopen

WM = "https://api.webmaster.yandex.net/v4"
MT = "https://api-metrika.yandex.net"
AI_REFERRERS = ("chatgpt.com", "chat.openai.com", "perplexity.ai", "gemini.google.com", "copilot.microsoft.com",
                "chat.deepseek.com", "deepseek.com", "claude.ai", "alice.yandex.ru", "giga.chat", "chat.mistral.ai")

PROBLEM_RU = {
    "NO_REGIONS": "не задан регион сайта (Вебмастер → Региональность / Яндекс Бизнес)",
    "NO_METRIKA_COUNTER": "нет счётчика Метрики",
    "NO_METRIKA_COUNTER_BINDING": "счётчик Метрики не привязан к сайту в Вебмастере",
    "SOFT_404": "несуществующие страницы отвечают 200 (soft 404)",
    "MAIN_MIRROR_IS_NOT_HTTPS": "главное зеркало не на https",
    "NO_SITEMAP_MODIFICATIONS": "sitemap давно не менялся",
    "ERROR_IN_ROBOTS_TXT": "ошибки в robots.txt",
    "ERROR_IN_SITEMAPS": "ошибки в sitemap",
    "NO_SITEMAPS": "Яндекс не знает ни одного sitemap",
    "BIG_FAVICON_ABSENT": "нет фавиконки большого размера (SVG или ≥120×120)",
    "FAVICON_ERROR": "ошибка фавиконки",
    "FAVICON_PROBLEM": "Яндекс не может загрузить фавиконку или она неподходящая",
    "NOT_IN_SPRAV": "сайт не привязан к организации в Яндекс Бизнесе (Справочнике)",
    "INSIGNIFICANT_CGI_PARAMETER": "в URL незначащие параметры — нужен Clean-param",
    "DUPLICATE_PAGES": "есть дубли страниц",
    "DUPLICATE_CONTENT_ATTRS": "одинаковые title/description у страниц",
    "NOT_MOBILE_FRIENDLY": "страницы не оптимизированы для мобильных",
    "SLOW_AVG_RESPONSE": "медленный ответ сервера",
    "SSL_CERTIFICATE_ERROR": "ошибка SSL-сертификата",
    "DISALLOWED_URLS_ALERT": "важные страницы закрыты в robots.txt",
    "DOCUMENTS_MISSING_TITLE": "страницы без title",
    "DOCUMENTS_MISSING_DESCRIPTION": "страницы без description",
    "URL_ALERT_4XX": "важные страницы отвечают 4xx",
    "URL_ALERT_5XX": "важные страницы отвечают 5xx",
    "THREATS": "угрозы безопасности / нарушения",
    "CONNECT_FAILED": "робот не может подключиться к сайту",
    "HOST_NOT_RESOLVED": "DNS не резолвится",
    "TOO_MANY_DOMAINS_ON_SEARCH": "в поиске несколько зеркал",
}


def ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if ctx.cert_store_stats().get("x509_ca", 0) == 0:
        try:
            import certifi  # type: ignore
            ctx.load_verify_locations(certifi.where())
            return ctx
        except Exception:
            pass
        for path in ("/etc/ssl/cert.pem", "/opt/homebrew/etc/ca-certificates/cert.pem"):
            if os.path.exists(path):
                ctx.load_verify_locations(path)
                break
    return ctx


CTX = ssl_context()


def find_token(arg: str | None) -> str:
    if arg:
        return Path(arg).expanduser().read_text().strip()
    if os.environ.get("YANDEX_OAUTH_TOKEN"):
        return os.environ["YANDEX_OAUTH_TOKEN"].strip()
    here = Path.cwd().resolve()
    for d in [here, *here.parents]:
        for cand in (d / ".yandex-token", d / "Сайт" / ".yandex-token"):
            if cand.is_file():
                return cand.read_text().strip()
    sys.exit("Токен не найден: укажите --token-file, переменную YANDEX_OAUTH_TOKEN или положите .yandex-token "
             "в папку проекта (он должен быть в .gitignore).")


class Api:
    def __init__(self, token: str):
        self.h = {"Authorization": f"OAuth {token}", "Accept": "application/json"}
        self._uid = None

    def get(self, url: str, params: list | dict | None = None):
        if params:
            url += ("&" if "?" in url else "?") + urlencode(params, doseq=True)
        try:
            with urlopen(Request(url, headers=self.h), timeout=40, context=CTX) as r:
                return json.load(r)
        except HTTPError as exc:
            try:
                body = json.load(exc)
            except Exception:
                body = {"error_message": str(exc)}
            return {"_error": exc.code, **body}
        except URLError as exc:
            return {"_error": "network", "error_message": str(exc.reason)}

    def post(self, url: str, payload: dict):
        req = Request(url, data=json.dumps(payload).encode(), method="POST",
                      headers={**self.h, "Content-Type": "application/json"})
        try:
            with urlopen(req, timeout=40, context=CTX) as r:
                return json.load(r)
        except HTTPError as exc:
            try:
                return {"_error": exc.code, **json.load(exc)}
            except Exception:
                return {"_error": exc.code}

    @property
    def uid(self):
        if not self._uid:
            d = self.get(f"{WM}/user")
            if "_error" in d:
                sys.exit(f"Вебмастер не принял токен: {d.get('error_message')}")
            self._uid = d["user_id"]
        return self._uid

    def hosts(self):
        return self.get(f"{WM}/user/{self.uid}/hosts").get("hosts", [])

    def host_id(self, host: str) -> str:
        want = urlsplit(host if "://" in host else "https://" + host).netloc.lower()
        hosts = self.hosts()
        cands = [h for h in hosts if urlsplit(h["ascii_host_url"]).netloc.lower() in (want, "www." + want, want.removeprefix("www."))]
        if not cands:
            sys.exit(f"{host} нет в Вебмастере этого аккаунта. Есть: " + ", ".join(h["ascii_host_url"] for h in hosts))
        # главное зеркало: у него main_mirror = None
        cands.sort(key=lambda h: (h.get("main_mirror") is not None, not h["ascii_host_url"].startswith("https")))
        return cands[0]["host_id"]

    def wm(self, host_id: str, path: str, params=None):
        return self.get(f"{WM}/user/{self.uid}/hosts/{quote(host_id, safe=':')}{path}", params)


def fmt_date(s: str | None) -> str:
    return (s or "")[:10]


def section_webmaster(api: Api, host_id: str, days: int) -> list[str]:
    d_to = date.today()
    d_from = d_to - timedelta(days=days)
    out = []
    info = api.wm(host_id, "")
    summ = api.wm(host_id, "/summary")
    out += [f"## Яндекс.Вебмастер — {info.get('unicode_host_url', host_id)}", "",
            f"- Статус данных: {info.get('host_data_status')}; подтверждён: {info.get('verified')}",
            f"- ИКС (sqi): {summ.get('sqi')}; страниц в поиске: {summ.get('searchable_pages_count')}; "
            f"исключено: {summ.get('excluded_pages_count')}; проблемы: {summ.get('site_problems')}"]
    diag = api.wm(host_id, "/diagnostics").get("problems", {})
    present = {k: v for k, v in diag.items() if v.get("state") == "PRESENT"}
    out += ["", "### Диагностика (только активные проблемы)", ""]
    if present:
        for k, v in sorted(present.items(), key=lambda kv: kv[1].get("severity", "")):
            out.append(f"- **{v.get('severity')}** `{k}` — {PROBLEM_RU.get(k, 'см. Вебмастер → Диагностика')} "
                       f"(с {fmt_date(v.get('last_state_update'))})")
    else:
        out.append("- активных проблем нет")
    sm = api.wm(host_id, "/sitemaps").get("sitemaps", [])
    out += ["", "### Sitemap (как их видит Яндекс)", ""]
    for s in sm:
        out.append(f"- {s['sitemap_url']} — тип {s.get('sitemap_type')}, URL {s.get('urls_count')}, ошибок "
                   f"{s.get('errors_count')}, вложенных {s.get('children_count')}, источник {','.join(s.get('sources', []))}, "
                   f"обращение {fmt_date(s.get('last_access_date'))}")
    if not sm:
        out.append("- Яндекс не знает ни одного sitemap")
    hist = api.wm(host_id, "/search-urls/in-search/history",
                  {"date_from": d_from.isoformat(), "date_to": d_to.isoformat()}).get("history", [])
    if hist:
        out += ["", f"### Страниц в поиске: {hist[0]['value']} ({fmt_date(hist[0]['date'])}) → "
                    f"{hist[-1]['value']} ({fmt_date(hist[-1]['date'])})"]
    ev = api.wm(host_id, "/search-urls/events/samples", {"limit": 30})
    if ev.get("samples"):
        out += ["", f"### Последние события в поиске (показано {len(ev['samples'])} из {ev.get('count')})", "",
                "| Дата | Событие | URL | Причина |", "|---|---|---|---|"]
        for s in ev["samples"]:
            reason = s.get("excluded_url_status") or s.get("bad_http_status") or ""
            if s.get("target_url"):
                reason += f" → {s['target_url']}"
            out.append(f"| {fmt_date(s.get('event_date'))} | {s.get('event')} | {s.get('url')} | {reason} |")
    idx = api.wm(host_id, "/indexing/history", {"date_from": d_from.isoformat() + "T00:00:00Z",
                                                "date_to": d_to.isoformat() + "T23:59:59Z"}).get("indicators", {})
    if idx:
        tot = {k: int(sum(p["value"] for p in v)) for k, v in idx.items()}
        out += ["", f"### Обход роботом за {days} дн. (страниц по кодам ответа): " +
                ", ".join(f"{k}: {v}" for k, v in sorted(tot.items()))]
    q = api.wm(host_id, "/search-queries/popular", [
        ("order_by", "TOTAL_SHOWS"), ("query_indicator", "TOTAL_SHOWS"), ("query_indicator", "TOTAL_CLICKS"),
        ("query_indicator", "AVG_SHOW_POSITION"), ("query_indicator", "AVG_CLICK_POSITION"),
        ("date_from", d_from.isoformat()), ("date_to", d_to.isoformat()), ("limit", 25)])
    out += ["", f"### Популярные запросы ({q.get('date_from')}…{q.get('date_to')}, Яндекс отдаёт не все запросы)", ""]
    if q.get("queries"):
        out += ["| Запрос | Показы | Клики | Ср. позиция показа |", "|---|---|---|---|"]
        for r in q["queries"]:
            ind = r.get("indicators", {})
            pos = ind.get("AVG_SHOW_POSITION")
            out.append(f"| {r.get('query_text')} | {int(ind.get('TOTAL_SHOWS') or 0)} | {int(ind.get('TOTAL_CLICKS') or 0)} | "
                       f"{round(pos, 1) if pos else '—'} |")
    else:
        out.append(f"- данных нет ({q.get('error_message') or 'пока мало показов'})")
    imp = api.wm(host_id, "/important-urls").get("urls", [])
    out += ["", f"### Важные страницы под наблюдением: {len(imp)}" + ("" if imp else " (не настроены — можно добавить в Вебмастере → Мониторинг важных страниц)")]
    for u in imp[:20]:
        st = u.get("indexing_status") or {}
        out.append(f"- {u.get('url')} — код {st.get('http_code')}, в поиске: {(u.get('search_status') or {}).get('searchable')}")
    quota = api.wm(host_id, "/recrawl/quota")
    out += ["", f"### Переобход: квота {quota.get('quota_remainder')}/{quota.get('daily_quota')} в сутки"]
    return out


def find_counter(api: Api, host: str, counter: str) -> str | None:
    if counter and counter != "auto":
        return counter
    want = urlsplit(host if "://" in host else "https://" + host).netloc.lower().removeprefix("www.")
    data = api.get(f"{MT}/management/v1/counters")
    for c in data.get("counters", []):
        site = (c.get("site") or "").lower().removeprefix("www.")
        if site.split("/")[0] == want:
            return str(c["id"])
    return None


def metrika_table(api: Api, counter: str, metrics: str, dims: str, days: int, limit=15, filters=None):
    params = {"ids": counter, "metrics": metrics, "dimensions": dims, "date1": f"{days}daysAgo", "date2": "today",
              "limit": limit, "accuracy": "full", "lang": "ru"}
    if filters:
        params["filters"] = filters
    return api.get(f"{MT}/stat/v1/data", params)


def section_metrika(api: Api, counter: str, days: int) -> list[str]:
    out = ["", f"## Яндекс.Метрика — счётчик {counter}, последние {days} дн.", ""]
    se = metrika_table(api, counter, "ym:s:visits,ym:s:users,ym:s:bounceRate", "ym:s:lastSearchEngineRoot", days,
                       filters="ym:s:lastTrafficSource=='organic'")
    if se.get("_error"):
        return out + [f"- ошибка API: {se.get('message') or se.get('error_message')}"]
    total = metrika_table(api, counter, "ym:s:visits", "ym:s:lastTrafficSource", days)
    out.append("**Источники визитов:** " + (", ".join(f"{r['dimensions'][0]['name']}: {int(r['metrics'][0])}"
                                                      for r in total.get("data", [])) or "нет данных"))
    out.append("")
    out.append("**Поисковые системы (органика):** " + (", ".join(
        f"{r['dimensions'][0]['name']}: {int(r['metrics'][0])} визитов" for r in se.get("data", [])) or "нет данных"))
    geo = metrika_table(api, counter, "ym:s:visits", "ym:s:regionCountry", days, 8)
    out.append("")
    out.append("**Страны:** " + (", ".join(f"{r['dimensions'][0]['name']}: {int(r['metrics'][0])}"
                                           for r in geo.get("data", [])) or "нет данных"))
    ref = metrika_table(api, counter, "ym:s:visits", "ym:s:lastReferalSource", days, 50)
    ai = [(r["dimensions"][0]["name"], int(r["metrics"][0])) for r in ref.get("data", [])
          if any(a in (r["dimensions"][0]["name"] or "") for a in AI_REFERRERS)]
    out.append("")
    out.append("**Переходы с ИИ-сервисов (по реферу):** " + (", ".join(f"{n}: {v}" for n, v in ai) or
               "не найдено (приложения ИИ часто не передают реферер; Алиса AI видна как обычный Яндекс)"))
    goals = api.get(f"{MT}/management/v1/counter/{counter}/goals").get("goals", [])
    if goals:
        metrics = ",".join(f"ym:s:goal{g['id']}reaches" for g in goals[:10])
        g = metrika_table(api, counter, metrics, "ym:s:lastTrafficSource", days)
        totals = g.get("totals") or [0] * len(goals[:10])
        out.append("")
        out.append("**Цели (достижения, все источники):** " + ", ".join(
            f"{goal['name']}: {int(t)}" for goal, t in zip(goals[:10], totals)))
        org = [r for r in g.get("data", []) if r["dimensions"][0].get("id") == "organic"]
        if org:
            out.append("**Цели из поиска:** " + ", ".join(
                f"{goal['name']}: {int(v)}" for goal, v in zip(goals[:10], org[0]["metrics"])))
    out.append("")
    out.append("_Метрика считает визиты с JS и согласием (если на сайте баннер cookie) — это не все поисковые переходы._")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--token-file")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("hosts")
    r = sub.add_parser("report")
    r.add_argument("--host", required=True)
    r.add_argument("--days", type=int, default=28)
    r.add_argument("--counter", default="auto", help="ID счётчика Метрики, auto — найти по домену, none — без Метрики")
    r.add_argument("--out")
    q = sub.add_parser("queries")
    q.add_argument("--host", required=True)
    q.add_argument("--days", type=int, default=28)
    q.add_argument("--limit", type=int, default=100)
    w = sub.add_parser("raw")
    w.add_argument("--host", required=True)
    w.add_argument("path")
    c = sub.add_parser("recrawl")
    c.add_argument("--host", required=True)
    c.add_argument("urls", nargs="+")
    c.add_argument("--yes", action="store_true", help="подтверждение записи")
    args = ap.parse_args()
    api = Api(find_token(args.token_file))

    if args.cmd == "hosts":
        for h in api.hosts():
            mm = h.get("main_mirror")
            print(f"{h['host_id']:40} {h['ascii_host_url']:35} подтверждён={h.get('verified')} "
                  f"{'зеркало → ' + mm['ascii_host_url'] if mm else 'главное'}")
    elif args.cmd == "report":
        hid = api.host_id(args.host)
        lines = [f"# Данные Яндекса: {args.host} ({date.today().isoformat()})", "",
                 "_Источник — API Вебмастера и Метрики (первичные данные Яндекса). Google сюда не входит: "
                 "запросы и индекс Google — только Search Console._", ""]
        lines += section_webmaster(api, hid, args.days)
        if args.counter != "none":
            cid = find_counter(api, args.host, args.counter)
            lines += section_metrika(api, cid, args.days) if cid else ["", "## Метрика: счётчик для домена не найден"]
        lines += ["", "_Не выгружается через API (смотреть в интерфейсе): «Видимость сайта в Алисе AI», "
                      "внешние ссылки (нужен отдельный scope), Wordstat (нужен доступ API Директа)._"]
        text = "\n".join(lines)
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            print(f"Сохранено: {args.out}")
        else:
            print(text)
    elif args.cmd == "queries":
        hid = api.host_id(args.host)
        d_to = date.today()
        res = api.wm(hid, "/search-queries/popular", [
            ("order_by", "TOTAL_SHOWS"), ("query_indicator", "TOTAL_SHOWS"), ("query_indicator", "TOTAL_CLICKS"),
            ("query_indicator", "AVG_SHOW_POSITION"), ("date_from", (d_to - timedelta(days=args.days)).isoformat()),
            ("date_to", d_to.isoformat()), ("limit", min(args.limit, 500))])
        print("запрос\tпоказы\tклики\tпозиция")
        for r in res.get("queries", []):
            i = r.get("indicators", {})
            print(f"{r['query_text']}\t{int(i.get('TOTAL_SHOWS') or 0)}\t{int(i.get('TOTAL_CLICKS') or 0)}\t"
                  f"{round(i['AVG_SHOW_POSITION'], 1) if i.get('AVG_SHOW_POSITION') else ''}")
        if not res.get("queries"):
            print(f"# нет данных за {res.get('date_from')}…{res.get('date_to')} {res.get('error_message', '')}")
    elif args.cmd == "raw":
        path = args.path if args.path.startswith("/") else "/" + args.path
        if path.startswith("/owners"):
            sys.exit("/owners содержит логины владельцев — не выгружается этим скриптом.")
        print(json.dumps(api.wm(api.host_id(args.host), path), ensure_ascii=False, indent=1))
    elif args.cmd == "recrawl":
        if not args.yes:
            sys.exit("Переобход — действие записи (тратит суточную квоту). Повторите с --yes после согласия владельца.")
        hid = api.host_id(args.host)
        for u in args.urls:
            res = api.post(f"{WM}/user/{api.uid}/hosts/{quote(hid, safe=':')}/recrawl/queue", {"url": u})
            print(u, "→", res.get("task_id") or res)


if __name__ == "__main__":
    main()

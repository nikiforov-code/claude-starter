#!/usr/bin/env python3
"""Механические проверки безопасности: только чтение, значений секретов не печатает.

  scan.py ПАПКА            библиотеки с известными дырами, секреты в git и его истории, лишние файлы, опасные вызовы
  scan.py --url АДРЕС      СВОЙ сайт снаружи: служебные файлы, заголовки, сертификат, ключи в скриптах, WordPress
  scan.py --self-test      самопроверка без сети
Код выхода: 0 — чисто, 1 — есть находки, 2 — часть проверок не выполнена. Нужны git и curl.
"""
import json, os, re, secrets, socket, ssl, subprocess, sys, time
from pathlib import Path
from urllib.parse import urljoin, urlparse

SKIP = {"node_modules", "venv", ".venv", ".git", "worktrees", "dist", "out", "__pycache__", "vendor", ".claude", ".next"}
B = "(^|[^A-Za-z0-9_])"   # вместо \\b: git log -G на Mac его не понимает и молча ничего не находит
SECRETS = {
    "токен Telegram-бота": B + r"[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}",
    "ключ Google API": r"AIza[0-9A-Za-z_-]{35}",
    "ключ Google AQ": B + r"AQ\.[A-Za-z0-9_-]{40,}",
    "секрет Google OAuth": r"GOCSPX-[A-Za-z0-9_-]{20,}",
    "токен Meta": B + r"EAA[A-Za-z0-9]{40,}",
    "ключ нейросети": B + r"sk-(ant-|proj-)?[A-Za-z0-9_-]{32,}",
    "ключ GitHub": B + r"(gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})",
    "ключ AWS": B + r"AKIA[0-9A-Z]{16}",
    "ключ агента CRM": B + r"ndk_[A-Za-z0-9_-]{40,}",
    "закрытый ключ": r"BEGIN [A-Z ]*PRIVATE KEY",
    "закрытый ключ age": r"AGE-SECRET-KEY-1[A-Z0-9]{50,}",
}
NAMES = re.compile(r"(^|/)(\.env(\.(?!example|sample|template)[^/]*)?|[^/]*\.(pem|p12|pfx|sqlite3?|db|bak)|[^/]*(dump|backup|бэкап)[^/]*\.sql|id_(rsa|ed25519)"
                   r"|client_secret[^/]*\.json|[^/]*_vps_key|wp-config\.php)$", re.I)
RISKY = {
    r"\bpickle\.loads?\(|\bmarshal\.loads\(|\bunserialize\(": "сборка объекта из чужих байтов",
    r"yaml\.load\((?!.*Safe)": "yaml.load без SafeLoader",
    r"(?<![\w.])(eval|exec)\(": "выполнение строки как кода",
    r"shell=True|os\.system\(|\bshell_exec\(|\bpassthru\(": "команда через оболочку",
    r"verify=False|CURLOPT_SSL_VERIFYPEER\s*(=>|,)\s*(false|0)": "проверка сертификата выключена",
    r"dangerouslySetInnerHTML|\.innerHTML\s*=|v-html=|set:html=": "вставка HTML",
    r"execute\w*\(\s*f[\"']": "SQL из f-строки",
    r"\$wpdb->(query|get_\w+)\(\s*[\"'][^\"']*\$": "SQL со вставленной переменной",
    r"debug\s*=\s*True|WP_DEBUG_DISPLAY'\s*,\s*true": "отладка включена",
}
PROBES = {  # путь: признак настоящего содержимого (а не страницы «не найдено» с кодом 200)
    "/.env": rb"^\s*[A-Z][A-Z0-9_]+\s*=", "/.git/HEAD": rb"^(ref: |[0-9a-f]{40})", "/.git/config": rb"\[core\]",
    "/.DS_Store": rb"^\x00\x00\x00\x01Bud1", "/backup.zip": rb"^PK\x03\x04", "/backup.sql": rb"(CREATE TABLE|INSERT INTO)",
    "/dump.sql": rb"(CREATE TABLE|INSERT INTO)", "/wp-config.php.bak": rb"DB_PASSWORD", "/phpinfo.php": rb"PHP Version",
    "/composer.lock": rb"\"packages\"", "/openapi.json": rb"\"openapi\"", "/server-status": rb"Apache Server Status",
    "/debug.log": rb"PHP (Warning|Notice|Fatal)", "/wp-content/debug.log": rb"PHP (Warning|Notice|Fatal)",
}
found, failed = [], []


def hit(level, text):
    found.append((level, text))


def run(*cmd, inp=None, binary=False):
    return subprocess.run(cmd, input=inp, capture_output=True, text=not binary, errors=None if binary else "replace")


def walk(root, match):
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP]
        yield from (Path(d) / f for f in files if match(f))


# ---------- библиотеки ----------
def packages(root):
    """{(экосистема, имя, версия): где объявлено}. Установленное окружение точнее requirements: в нём есть и зависимости зависимостей."""
    out = {}
    for p in walk(root, lambda f: f == "package-lock.json"):
        for k, v in json.loads(p.read_text("utf-8")).get("packages", {}).items():
            if k and v.get("version") and not v.get("dev") and not v.get("link"):
                out.setdefault(("npm", k.split("node_modules/")[-1], v["version"]), str(p.relative_to(root)))
    for p in walk(root, lambda f: f == "composer.lock"):
        for v in json.loads(p.read_text("utf-8")).get("packages", []):
            out.setdefault(("Packagist", v["name"], v["version"].lstrip("v")), str(p.relative_to(root)))
    for p in walk(root, lambda f: re.fullmatch(r"requirements.*\.txt", f)):
        rel, loose = str(p.relative_to(root)), []
        for line in p.read_text("utf-8").splitlines():
            m = re.match(r"\s*([A-Za-z0-9][\w.-]*)(\[[^\]]*\])?\s*(==\s*([^\s;#]+))?", line)
            if not m:
                continue
            if m[4]:
                out.setdefault(("PyPI", m[1].lower(), m[4]), rel)
            else:
                loose.append(m[1])
        if loose:
            hit("низкая", f"{rel}: версия не закреплена — {', '.join(loose)}")
        for venv in ("venv", ".venv"):
            for info in (p.parent / venv).glob("lib/python*/site-packages/*.dist-info"):
                name, _, ver = info.name[:-10].rpartition("-")
                out.setdefault(("PyPI", name.lower().replace("_", "-"), ver), f"{p.parent.relative_to(root)}/{venv}")
    return out


def osv(path, body):
    r = run("curl", "-fsS", "-m", "60", "--data-binary", "@-", "https://api.osv.dev/v1/" + path, inp=json.dumps(body))
    if r.returncode:
        raise RuntimeError(r.stderr.strip()[:120])
    return json.loads(r.stdout)


def version_key(v):
    return [int(x) if x.isdigit() else -1 for x in re.split(r"[.\-+]", v)]


def scan_packages(root):
    pk = packages(root)
    items = sorted(pk)
    try:
        res = []
        for i in range(0, len(items), 500):
            res += osv("querybatch", {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v}
                                                  for e, n, v in items[i:i + 500]]})["results"]
        for (e, n, v), r in zip(items, res):
            if not r.get("vulns"):
                continue
            vulns = osv("query", {"package": {"ecosystem": e, "name": n}, "version": v}).get("vulns", [])
            order = ["LOW", "MODERATE", "HIGH", "CRITICAL"]
            sev = max((x.get("database_specific", {}).get("severity") or "LOW" for x in vulns),
                      key=lambda s: order.index(s) if s in order else 0, default="LOW")
            fixed = set()
            for x in vulns:                       # наименьшее исправление каждой дыры новее нашей версии
                c = [ev["fixed"] for a in x.get("affected", []) if a.get("package", {}).get("name", "").lower() == n.lower()
                     for rg in a.get("ranges", []) if rg.get("type") != "GIT" for ev in rg.get("events", []) if "fixed" in ev
                     and version_key(ev["fixed"]) > version_key(v)]
                fixed |= {min(c, key=version_key)} if c else set()
            to = max(fixed, key=version_key) if fixed else "исправления нет"
            level = {"CRITICAL": "критично", "HIGH": "высокая", "MODERATE": "средняя"}.get(sev, "низкая")
            hit(level, f"{n} {v} → {to}: известных дыр {len(vulns)} ({pk[(e, n, v)]})")
    except (RuntimeError, ValueError, KeyError) as ex:
        failed.append(f"библиотеки: база OSV не ответила ({ex})")
    return len(items)


# ---------- git и код ----------
def scan_git(root):
    tracked = not run("git", "-C", str(root), "rev-parse", "--git-dir").returncode
    if not tracked:                               # секрет в файле рядом с проектом — не утечка, но место надо знать
        failed.append("история git: папка не под git")
        files = [str(p.relative_to(root)) for p in walk(root, lambda f: True)]
    else:
        files = [f for f in run("git", "-C", str(root), "ls-files", "-z").stdout.split("\0") if f]
        for title, rx in SECRETS.items():
            log = run("git", "-c", "core.quotepath=off", "-C", str(root), "log", "--all", "--format=@%h %as", "--name-only", "-G", rx)
            if log.returncode:
                failed.append(f"история git, {title}: {log.stderr.strip()[:80]}")
            places = [x for x in log.stdout.splitlines() if x.strip()]
            if places:
                hit("высокая", f"{title} есть в истории git: {'; '.join(places[:4])}")
        url = run("git", "-C", str(root), "remote", "get-url", "origin").stdout.strip()
        if m := re.search(r"github\.com[:/]([^/]+/[^/]+?)(\.git)?$", url):
            v = run("gh", "repo", "view", m[1], "--json", "visibility", "-q", ".visibility")
            if v.returncode:
                failed.append("видимость репозитория на GitHub")
            elif v.stdout.strip() == "PUBLIC":
                hit("средняя", f"репозиторий {m[1]} открыт всем")
    risky = {}
    for f in files:
        if tracked and NAMES.search(f):
            hit("высокая", f"лишний файл в проекте: {f}")
        p = root / f
        if set(Path(f).parts) & SKIP or not p.is_file() or p.stat().st_size > 2_000_000:
            continue
        data = p.read_bytes()
        if b"\0" in data[:4096]:
            continue
        for n, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            for title, rx in SECRETS.items():
                if re.search(rx, line):
                    hit("критично" if tracked else "низкая", f"{title}{'' if tracked else ' в файле на диске'}: {f}:{n}")
            if p.suffix in {".py", ".php", ".js", ".ts", ".tsx", ".jsx", ".vue", ".astro"} and not re.search(r"tests?/|\.test\.|test_", f):
                for rx, title in RISKY.items():
                    if re.search(rx, line):
                        risky.setdefault(title, []).append(f"{f}:{n}")
    return len(files), risky


# ---------- свой сайт снаружи ----------
def get(url, *extra):
    r = run("curl", "-sS", "-m", "15", "--max-filesize", "5000000", "-D", "-", "-o", "-", "-w", "", *extra, url, binary=True)
    head, _, body = r.stdout.partition(b"\r\n\r\n")
    m = re.match(rb"HTTP/\S+ (\d+)", head)
    return (int(m[1]) if m else 0), head.decode("latin-1").lower(), body


def scan_url(base):
    base = base if "://" in base else "https://" + base
    u = urlparse(base)
    root = f"https://{u.hostname}"
    code, head, body = get(root + "/")
    if not code:
        failed.append(f"{root}: нет ответа")
        return
    _, _, ghost = get(f"{root}/{secrets.token_hex(8)}.env")
    if re.search(rb"captcha|challenge|cf-chl|enable javascript|location\.reload\(", body, re.I) and len(body) < 20000:
        failed.append(f"{root}: хостинг показал страницу защиты от роботов — повторить позже или смотреть в браузере")
        return
    for path, sign in PROBES.items():
        c, _, b = get(root + path)
        if not c:                                # защита хостинга закрыла наш адрес: дальше только продлевать блокировку
            failed.append(f"{root}: перестал отвечать на {path} — похоже, хостинг заблокировал наш IP; остальное не проверено")
            return
        if c == 200 and b != ghost and re.search(sign, b[:5000], re.M):
            hit("критично", f"{root}{path} открыт всем")
    for name in ("strict-transport-security", "content-security-policy", "x-content-type-options"):
        if f"\n{name}:" not in head:
            hit("низкая", f"{root}: нет заголовка {name}")
    if m := re.search(r"\nx-powered-by: ([^\r\n]+)", head):
        hit("низкая", f"{root}: показывает версию {m[1]}")
    c, h, _ = get(f"http://{u.hostname}/")
    if c and not (300 <= c < 400 and "location: https://" in h):
        hit("средняя", f"{root}: http не перенаправляет на https")
    try:
        raw = ssl.create_default_context(cafile="/etc/ssl/cert.pem" if os.path.exists("/etc/ssl/cert.pem") else None)
        with raw.wrap_socket(socket.create_connection((u.hostname, 443), 10), server_hostname=u.hostname) as s:
            days = int((ssl.cert_time_to_seconds(s.getpeercert()["notAfter"]) - time.time()) // 86400)
        if days < 14:
            hit("высокая", f"{root}: сертификат кончается через {days} дн.")
    except OSError as ex:
        failed.append(f"{root}: сертификат ({ex})")
    for src in re.findall(rb"<script[^>]+src=[\"']([^\"']+)", body)[:20]:
        js = urljoin(root + "/", src.decode("utf-8", "replace"))
        if urlparse(js).hostname != u.hostname:
            continue
        _, _, code_js = get(js)
        for title, rx in SECRETS.items():
            if re.search(rx.encode(), code_js):
                hit("критично", f"{title} в скрипте {js}")
        if get(js.split("?")[0] + ".map")[2][:30].lstrip().startswith(b'{"version"'):
            hit("низкая", f"исходный код фронтенда открыт: {js}.map")
    if b"wp-content" in body:
        if re.match(rb"\s*\[\s*\{\s*\"id\"", get(root + "/wp-json/wp/v2/users")[2]):
            hit("средняя", f"{root}/wp-json/wp/v2/users показывает логины")
        if b"XML-RPC server" in get(root + "/xmlrpc.php")[2]:
            hit("средняя", f"{root}/xmlrpc.php открыт: подбор паролей в обход формы входа")


def self_test():
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        r = Path(d)
        git = lambda *a: run("git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@t", *a)
        git("init", "-q")
        fake = "123456789" + ":AA" + "x" * 33
        (r / "old.py").write_text(f"T = '{fake}'\n")
        git("add", "-A"), git("commit", "-qm", "1")
        (r / "old.py").write_text("eval(x)\n")
        (r / ".env").write_text("A=1\n"), (r / ".env.example").write_text("A=\n")
        (r / "requirements.txt").write_text("Pillow==12.3.0\ntzdata\n# нет\n")
        git("add", "-A"), git("commit", "-qm", "2")
        assert packages(r) == {("PyPI", "pillow", "12.3.0"): "requirements.txt"}
        _, risky = scan_git(r)
        text = "\n".join(t for _, t in found)
        assert "не закреплена — tzdata" in text and "токен Telegram-бота есть в истории git" in text, text
        assert "лишний файл в проекте: .env" in text and ".env.example" not in text
        assert risky == {"выполнение строки как кода": ["old.py:1"]} and fake not in text
        assert version_key("13.0.0") > version_key("12.10.1")
    print("самопроверка: ок")


def main(a):
    if a == ["--self-test"]:
        return self_test()
    if len(a) == 2 and a[0] == "--url":
        scan_url(a[1])
        print(f"# {a[1]} снаружи")
    elif len(a) == 1 and Path(a[0]).is_dir():
        root = Path(a[0]).resolve()
        n = scan_packages(root)
        files, risky = scan_git(root)
        print(f"# {root.name}: библиотек {n}, файлов {files}")
        if risky:
            print("\nПосмотреть глазами (это места, а не дыры):")
            for title, places in risky.items():
                print(f"- {title}: {len(places)} — {', '.join(places[:8])}{' …' if len(places) > 8 else ''}")
    else:
        sys.exit(__doc__)
    order = ["критично", "высокая", "средняя", "низкая"]
    print("\nНаходки:" if found else "\nНаходок нет.")
    for level, text in sorted(dict.fromkeys(found), key=lambda x: order.index(x[0])):
        print(f"- [{level}] {text}")
    for x in failed:
        print(f"! не проверено: {x}")
    sys.exit(1 if found else 2 if failed else 0)


if __name__ == "__main__":
    main(sys.argv[1:])

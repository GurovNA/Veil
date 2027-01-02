#!/usr/bin/env python3
"""Сборка статического демо Veil для GitHub Pages.

Берёт корневой index_demo.html, подставляет демо-дизайн, переписывает
корневые пути на относительные (сайт живёт в подкаталоге /Veil/),
копирует иконки, i18n.json, manifest.json и demo-api.js в выходной каталог.
"""
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = Path(__file__).resolve().parent

ASSETS = (
    "i18n.json",
    "icon-veil.png",
    "icon-192.png",
    "icon-512.png",
    "apple-touch-icon.png",
    "apple-touch-icon-167x167.png",
    "apple-touch-icon-152x152.png",
    "apple-touch-icon-120x120.png",
    "apple-touch-icon-87x87.png",
    "apple-touch-icon-80x80.png",
    "apple-touch-icon-76x76.png",
    "apple-touch-icon-58x58.png",
)
STATIC = ("manifest.json", "demo-api.js")


def replace_exact(html, old, new, count=1):
    got = html.count(old)
    if got != count:
        raise SystemExit(
            "demo build: expected %d occurrence(s) of %r, found %d" % (count, old, got)
        )
    return html.replace(old, new)


def build_html():
    html = (ROOT / "index_demo.html").read_text(encoding="utf-8")
    html = replace_exact(html, "__UI_STYLE__", "new ui-demo")
    html = replace_exact(html, "__UI_NS__", "0")
    html = replace_exact(html, "__UI_LEVEL__", "std")

    # head: manifest и иконки лежат рядом со страницей
    for old, new in (
        ("href=/manifest.json", "href=manifest.json"),
        ("href=/apple-touch-icon", "href=apple-touch-icon"),
        ("href=/icon-veil.png", "href=icon-veil.png"),
        ("href=/icon-192.png", "href=icon-192.png"),
    ):
        if old not in html:
            raise SystemExit("demo build: %r not found in index_demo.html" % old)
        html = html.replace(old, new)

    # логотип и обои: локальные файлы вместо серверных ручек
    html = replace_exact(html, 'src="/p/logo.png"', 'src="icon-veil.png"', count=2)
    html = replace_exact(html, "'/p/logo.png'", "'icon-veil.png'")
    html = replace_exact(html, "'/logo?t='", "'icon-veil.png?t='", count=3)
    html = replace_exact(
        html,
        "document.body.style.setProperty('--wall', 'url(/wallpaper?t='+Date.now()+')');",
        "document.body.style.setProperty('--wall', 'none');",
    )

    # словарь интерфейса и ссылки, которые в статике вели бы в никуда
    html = replace_exact(html, "fetch('/i18n.json'", "fetch('i18n.json'")
    html = replace_exact(html, 'href="/pay/i/\'+v.id+\'"', 'href="#" data-demo-link="pay"')
    html = replace_exact(
        html,
        "window.location.href = url;",
        "if (window.__demoBlockNav) window.__demoBlockNav(url);",
    )
    html = replace_exact(
        html,
        "location.href = 'https://' + d.domain + ':' + location.port + '/';",
        "if (window.__demoBlockNav) window.__demoBlockNav('https://' + d.domain + ':' + location.port + '/');",
    )

    stale = (
        "href=/",
        'src="/p/',
        "src='/p/",
        "'/p/logo.png'",
        "'/logo?t='",
        "url(/wallpaper",
        "fetch('/i18n.json'",
        "window.location.href = url;",
        "__UI_STYLE__",
        "__UI_NS__",
        "__UI_LEVEL__",
    )
    for marker in stale:
        if marker in html:
            raise SystemExit("demo build: root-absolute marker survived: %r" % marker)

    html = replace_exact(html, "</head>", '<script src="demo-api.js"></script></head>')
    return html


def main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "_site"
    if not out.is_absolute():
        out = Path.cwd() / out
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    (out / "index.html").write_text(build_html(), encoding="utf-8")
    for name in ASSETS:
        shutil.copy2(ROOT / name, out / name)
    for name in STATIC:
        shutil.copy2(SRC / name, out / name)

    print("demo site built: %s" % out)


if __name__ == "__main__":
    main()

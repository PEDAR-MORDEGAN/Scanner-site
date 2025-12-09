# This project is proudly designed and developed in Persian.

# ASCII Banner
BANNER = r"""
  _____                                 
 / ____|                                
| (___   ___  ___ _ __   ___ _ __ _ __  
 \___ \ / _ \/ __| '_ \ / _ \ '__| '_ \ 
 ____) |  __/ (__| | | |  __/ |  | |_) |
|_____/ \___|\___|_| |_|\___|_|  | .__/ 
                                 | |    
                                 |_|    
      S C A N N E R
"""

print(BANNER)

import argparse
import requests
from urllib.parse import urljoin, urlparse, parse_qs
from bs4 import BeautifulSoup
from collections import defaultdict, deque
import json
import datetime
import socket
import ssl
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from reportlab.lib.utils import simpleSplit
import os

requests.packages.urllib3.disable_warnings()

USER_AGENT = "PassiveReconEnhanced/1.0"

# ---------------------- Utility functions ----------------------

def same_domain(base, url):
    try:
        return urlparse(base).netloc == urlparse(url).netloc
    except Exception:
        return False


def normalize_url(base, link):
    if not link:
        return None
    return urljoin(base, link.split('#')[0])


def fetch(url, timeout=10):
    try:
        r = requests.get(url, timeout=timeout, verify=True, allow_redirects=True,
                         headers={"User-Agent": USER_AGENT})
        return r
    except Exception as e:
        return None


# ---------------------- Extraction helpers ----------------------

def extract_forms(soup):
    forms = []
    for f in soup.find_all("form"):
        action = f.get("action")
        method = f.get("method", "GET").upper()
        inputs = []
        for inp in f.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            itype = inp.name
            inputs.append({"name": name, "type": inp.get("type"), "tag": itype})
        forms.append({"action": action, "method": method, "inputs": inputs})
    return forms


# basic TLS certificate check
def tls_check(hostname, port=443, timeout=5):
    info = {"valid": None, "notBefore": None, "notAfter": None, "subject": None, "issuer": None, "error": None}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                info['subject'] = dict(x[0] for x in cert.get('subject', ()))
                info['issuer'] = dict(x[0] for x in cert.get('issuer', ()))
                info['notBefore'] = cert.get('notBefore')
                info['notAfter'] = cert.get('notAfter')
                # basic validity: check expiry
                try:
                    fmt = '%b %d %H:%M:%S %Y %Z'
                    notAfter = datetime.datetime.strptime(info['notAfter'], fmt)
                    info['valid'] = notAfter > datetime.datetime.utcnow()
                except Exception:
                    info['valid'] = None
    except Exception as e:
        info['error'] = str(e)
    return info


# check cookie flags
def analyze_cookies(set_cookie_header):
    # set_cookie_header can be a single string or list
    results = []
    if not set_cookie_header:
        return results
    if isinstance(set_cookie_header, str):
        cookies = [set_cookie_header]
    else:
        cookies = set_cookie_header
    for c in cookies:
        parts = c.split(';')
        name_val = parts[0].strip()
        flags = [p.strip().lower() for p in parts[1:]]
        results.append({"cookie": name_val, "httponly": 'httponly' in flags, "secure": 'secure' in flags,
                        "samesite": next((f.split('=')[1] for f in flags if f.startswith('samesite')), None)})
    return results


# read robots.txt and sitemap
def fetch_robots_sitemap(seed_url):
    parsed = urlparse(seed_url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    data = {"robots": None, "sitemaps": []}
    try:
        r = requests.get(urljoin(base, '/robots.txt'), headers={"User-Agent": USER_AGENT}, timeout=8)
        if r and r.status_code == 200:
            data['robots'] = r.text
            # naive sitemap extraction
            for line in r.text.splitlines():
                if line.lower().startswith('sitemap:'):
                    data['sitemaps'].append(line.split(':',1)[1].strip())
    except Exception:
        pass

    # try common sitemap location
    try:
        r2 = requests.get(urljoin(base, '/sitemap.xml'), headers={"User-Agent": USER_AGENT}, timeout=8)
        if r2 and r2.status_code == 200:
            data['sitemaps'].append(urljoin(base, '/sitemap.xml'))
    except Exception:
        pass

    return data


# ---------------------- Main scanning routine ----------------------

def scan(seed_url, max_pages=200, max_depth=3, timeout=10):
    results = {
        "seed": seed_url,
        "scanned_urls": [],
        "errors": [],
        "forms": defaultdict(list),
        "headers": {},
        "scripts_iframes": defaultdict(lambda: {"scripts": [], "iframes": []}),
        "params": defaultdict(list),
        "cookies": defaultdict(list),
        "tls": None,
        "robots_sitemap": {},
    }

    # tls
    try:
        parsed = urlparse(seed_url)
        host = parsed.hostname
        if host:
            results['tls'] = tls_check(host)
    except Exception as e:
        results['tls'] = {'error': str(e)}

    results['robots_sitemap'] = fetch_robots_sitemap(seed_url)

    visited = set()
    q = deque()
    q.append((seed_url, 0))
    visited.add(seed_url)

    while q and len(results['scanned_urls']) < max_pages:
        url, depth = q.popleft()
        r = fetch(url, timeout=timeout)
        if r is None:
            results['errors'].append({"url": url, "error": "fetch failed"})
            continue

        results['scanned_urls'].append(url)

        # headers
        hdrs = {
            "status_code": r.status_code,
            "server": r.headers.get('Server'),
            "content-type": r.headers.get('Content-Type'),
            "x-frame-options": r.headers.get('X-Frame-Options'),
            "content-security-policy": r.headers.get('Content-Security-Policy'),
            "referrer-policy": r.headers.get('Referrer-Policy'),
            "strict-transport-security": r.headers.get('Strict-Transport-Security'),
            "set-cookie": r.headers.get('Set-Cookie'),
        }
        results['headers'][url] = hdrs

        # cookies
        cookies_analysis = analyze_cookies(r.headers.get('Set-Cookie'))
        if cookies_analysis:
            results['cookies'][url] = cookies_analysis

        soup = BeautifulSoup(r.text, 'html.parser')

        # forms
        forms = extract_forms(soup)
        if forms:
            results['forms'][url].extend(forms)

        # scripts & iframes
        scripts = [normalize_url(url, s.get('src')) for s in soup.find_all('script') if s.get('src')]
        iframes = [normalize_url(url, i.get('src')) for i in soup.find_all('iframe') if i.get('src')]
        results['scripts_iframes'][url]['scripts'].extend([s for s in scripts if s])
        results['scripts_iframes'][url]['iframes'].extend([i for i in iframes if i])

        # params
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        if qs:
            results['params'][url] = list(qs.keys())

        # enqueue links
        if depth < max_depth:
            for a in soup.find_all('a', href=True):
                href = normalize_url(url, a['href'])
                if href and same_domain(seed_url, href) and href not in visited:
                    visited.add(href)
                    q.append((href, depth+1))

    return results


# ---------------------- Reporting ----------------------

REMEDIATION_SNIPPETS = {
    'missing_hsts': 'Enable Strict-Transport-Security (HSTS) with an appropriate max-age and includeSubDomains for HTTPS-only sites.',
    'missing_csp': 'Define a restrictive Content-Security-Policy to reduce risk of XSS and inline script execution. Prefer nonce or hash-based policies and avoid unsafe-inline.',
    'missing_xfo': 'Set X-Frame-Options: DENY or use frame-ancestors in CSP to prevent clickjacking.',
    'cookies_flags': 'Set HttpOnly and Secure flags on cookies, and consider SameSite=Lax/Strict based on application needs.',
    'exposed_server_header': 'Avoid exposing server and framework versions in headers; configure server to hide or genericize Server header.',
    'unvalidated_inputs': 'Sanitize and validate all input server-side. Use prepared statements / parameterized queries to prevent SQL injection.',
    'third_party_scripts': 'Audit third-party scripts and host critical scripts from trusted sources or self-host them. Use Subresource Integrity (SRI) where possible.',
}


def generate_pdf(report_data, output_path):
    c = canvas.Canvas(output_path, pagesize=A4)
    width, height = A4
    margin = 40
    y = height - margin

    def write_line(text, size=10, leading=12):
        nonlocal y
        if y < margin + 40:
            c.showPage()
            y = height - margin
        lines = simpleSplit(text, "Helvetica", size, width - 2*margin)
        for ln in lines:
            c.setFont("Helvetica", size)
            c.drawString(margin, y, ln)
            y -= leading

    # Header
    c.setFont("Helvetica-Bold", 16)
    c.drawString(margin, y, f"Passive Recon Report")
    y -= 22
    c.setFont("Helvetica", 10)
    c.drawString(margin, y, f"Target: {report_data.get('seed')}    Generated: {datetime.datetime.utcnow().isoformat()} UTC")
    y -= 18

    # Executive summary
    write_line("خلاصهٔ اجرایی:", 12, 14)
    write_line(f"- صفحات اسکن‌شده: {len(report_data.get('scanned_urls', []))}", 10, 12)
    write_line(f"- صفحات دارای فرم: {len(report_data.get('forms', {}))}", 10, 12)
    write_line(f"- صفحات با پارامتر در URL: {len(report_data.get('params', {}))}", 10, 12)
    y -= 6

    # TLS
    write_line("بررسی TLS:", 12, 14)
    tls = report_data.get('tls') or {}
    if tls.get('error'):
        write_line(f"- خطا در بررسی TLS: {tls.get('error')}", 10, 12)
    else:
        write_line(f"- گواهی معتبر: {tls.get('valid')}", 10, 12)
        write_line(f"- صادرکننده: {tls.get('issuer')}", 10, 12)
        write_line(f"- تاریخ انقضا: {tls.get('notAfter')}", 10, 12)
    y -= 6

    # Headers security
    write_line("هدرها و سیاست‌های امنیتی (نمونه‌ها):", 12, 14)
    for url, hdrs in list(report_data.get('headers', {}).items())[:30]:
        write_line(f"صفحه: {url}", 10, 12)
        for k, v in hdrs.items():
            if v:
                write_line(f"  {k}: {v}", 9, 11)
        # quick checks
        if not hdrs.get('strict-transport-security'):
            write_line("  -> پیشنهاد: HSTS فعال نیست.", 9, 11)
        if not hdrs.get('content-security-policy'):
            write_line("  -> پیشنهاد: CSP تنظیم نشده است.", 9, 11)
        if not hdrs.get('x-frame-options'):
            write_line("  -> پیشنهاد: X-Frame-Options/Frame-Ancestors بررسی شود.", 9, 11)
        y -= 4

    # Forms
    write_line("فرم‌ها و نقاط ورودی:", 12, 14)
    for url, forms in report_data.get('forms', {}).items():
        write_line(f"صفحه: {url}", 10, 12)
        for idx, f in enumerate(forms, 1):
            write_line(f"  فرم #{idx}: action={f.get('action')} method={f.get('method')}", 9, 11)
            for inp in f.get('inputs', []):
                write_line(f"    - {inp.get('tag')} name={inp.get('name')} type={inp.get('type')}", 8, 10)
        y -= 4

    # Cookies
    write_line("کوکی‌ها:", 12, 14)
    for url, cookies in report_data.get('cookies', {}).items():
        write_line(f"صفحه: {url}", 10, 12)
        for c in cookies:
            write_line(f"  - {c.get('cookie')} HttpOnly={c.get('httponly')} Secure={c.get('secure')} SameSite={c.get('samesite')}", 9, 11)
        y -= 4

    # Scripts / iframes
    write_line("اسکریپت‌ها و iframeها (نمونه):", 12, 14)
    for url, si in report_data.get('scripts_iframes', {}).items():
        if si['scripts'] or si['iframes']:
            write_line(f"صفحه: {url}", 10, 12)
            if si['scripts']:
                write_line(f"  اسکریپت‌ها:", 9, 11)
                for s in si['scripts'][:10]:
                    write_line(f"    - {s}", 8, 10)
            if si['iframes']:
                write_line(f"  iframes:", 9, 11)
                for i in si['iframes'][:10]:
                    write_line(f"    - {i}", 8, 10)
        y -= 4

    # Robots / sitemaps
    write_line("robots.txt و sitemap:", 12, 14)
    robots = report_data.get('robots_sitemap', {})
    if robots.get('robots'):
        write_line("robots.txt موجود است. محتوای آن در فایل JSON ذخیره شده است.", 10, 12)
    if robots.get('sitemaps'):
        write_line(f"sitemaps: {robots.get('sitemaps')}", 10, 12)
    y -= 6

    # Recommendations (generic)
    write_line("توصیه‌های عمومی برای رفع خطرات:", 12, 14)
    write_line("- اعمال سیاست‌های امنیتی هدر: HSTS, CSP, X-Frame-Options, Referrer-Policy.", 10, 12)
    write_line("- تضمن HttpOnly و Secure برای کوکی‌ها و استفاده از SameSite مناسب.", 10, 12)
    write_line("- اعتبارسنجی و پاک‌سازی ورودی‌ها server-side و استفاده از prepared statements.", 10, 12)
    write_line("- بازبینی و کاهش بار اسکریپت‌های شخص ثالث و استفاده از SRI اگر ممکن باشد.", 10, 12)
    write_line("- برنامه‌ریزی برای انجام تست‌های فعال (Active) تنها با مجوز کتبی و استفاده از ابزارهای استاندارد مثل OWASP ZAP یا Burp در محیط کنترل‌شده.", 10, 12)
    y -= 6

    # Authorization template
    write_line("الگوی مجوز کتبی (قبل از هر تست فعال تکمیل شود):", 12, 14)
    auth_sample = (
        "من، [نام سازمان]، با امضای زیر اجازه می‌دهم تیم امنیت [نام شما/شرکت] در بازهٔ زمانی "
        "[تاریخ شروع] تا [تاریخ پایان] آزمون نفوذ (scope: [دامنه‌ها/مسیرها]) را بر روی سیستم‌های تحت مالکیت یا اختیار ما اجرا نماید. "
        "آزمون باید طبق استانداردهای اخلاقی و قانونی انجام شده و هرگونه یافته حساس بلافاصله گزارش شود."
    )
    write_line(auth_sample, 9, 11)

    c.showPage()
    c.save()


# ---------------------- CLI ----------------------

def main():
    parser = argparse.ArgumentParser(description='Enhanced Passive Recon (Non-invasive)')
    parser.add_argument('url', help='Seed URL (e.g. https://example.com)')
    parser.add_argument('--depth', type=int, default=2, help='Crawl depth (default 2)')
    parser.add_argument('--max-pages', type=int, default=200, help='Max pages to scan')
    parser.add_argument('--output', default='recon_report.pdf', help='Output PDF filename')
    parser.add_argument('--json', default='recon_output.json', help='Output JSON filename')
    args = parser.parse_args()

    seed = args.url
    print(f"[+] شروع اسکن غیرتهاجمی روی {seed}")
    data = scan(seed, max_pages=args.max_pages, max_depth=args.depth)
    print(f"[+] اسکن خاتمه یافت. صفحات اسکن‌شده: {len(data['scanned_urls'])}")

    # save JSON
    with open(args.json, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    print(f"[+] خروجی JSON ذخیره شد: {args.json}")

    # generate PDF
    generate_pdf(data, args.output)
    print(f"[+] گزارش PDF ساخته شد: {args.output}")

    print("[!] یادآوری: این ابزار تنها برای شناسایی غیرتهاجمی و جمع‌آوری اطلاعات است. برای هر تست فعال یا بهره‌برداری به مجوز کتبی نیاز است.")


if __name__ == '__main__':
    main()

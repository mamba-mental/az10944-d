#!/usr/bin/env python3
# Azure Blob data/conversation image+small-PDF credential scanner (runs in GH Actions)
# env: KIND(img|pdf), MANIFEST, THREADS, BUDGET_MIN, OUTDIR
import os, sys, io, re, json, time, base64, subprocess, tempfile, threading, urllib.parse
from concurrent.futures import ThreadPoolExecutor

import requests

ACCOUNT = 'ksiegoboty'
BASE = f'https://{ACCOUNT}.blob.core.windows.net/data/'
KIND = os.environ.get('KIND', 'img')
MANIFEST = os.environ.get('MANIFEST', '')
THREADS = int(os.environ.get('THREADS', '4'))
BUDGET_MIN = float(os.environ.get('BUDGET_MIN', '300'))
OUT = os.environ.get('OUTDIR', 'out')
os.makedirs(OUT, exist_ok=True)
T0 = time.time()
DEADLINE = T0 + BUDGET_MIN * 60

lock = threading.Lock()
hits_f = open(os.path.join(OUT, 'hits.jsonl'), 'a')
proc_f = open(os.path.join(OUT, 'processed.txt'), 'a')
counts = {'done': 0, 'bytes': 0, 'errors': 0, 'hit_objs': 0, 'ocr_pages': 0}
errors = []

KEY_RE = re.compile(r'(sk-ant-[A-Za-z0-9_\-]{20,}|sk-proj-[A-Za-z0-9_\-]{20,}|sk-svcacct-[A-Za-z0-9_\-]{20,}|sk-admin-[A-Za-z0-9_\-]{20,}|sk-or-v1-[A-Za-z0-9a-zA-Z_\-]{20,}|xai-[A-Za-z0-9_\-]{20,}|AIzaSy[A-Za-z0-9_\-]{30,}|gsk_[A-Za-z0-9]{40,}|pplx-[A-Za-z0-9]{30,}|hf_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16})')
ASSIGN_RE = re.compile(r'(?i)([A-Za-z0-9_\-]{0,40}(?:API_?KEY|APIKEY|ACCESS_?TOKEN|AUTH_?TOKEN|_TOKEN|_SECRET|BASE_?URL|ENDPOINT)[A-Za-z0-9_\-]{0,20})\s*[=:]\s*["\']?([^\s"\'<>,;]{12,300})')
BEARER_RE = re.compile(r'Authorization\s*[:=]\s*["\']?Bearer\s+([A-Za-z0-9_\-\.~+/=]{16,})')
SA_RE = re.compile(r'(type\s*["\']?\s*[:=]\s*["\']?service_account|private_key_id|BEGIN (?:RSA )?PRIVATE KEY|client_email|iam\.gserviceaccount\.com|aiplatform\.googleapis\.com)')
B64_RE = re.compile(r'(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{48,}={0,2})(?![A-Za-z0-9+/=])')
HEX_RE = re.compile(r'(?<![0-9a-fA-F])([0-9a-fA-F]{40,})(?![0-9a-fA-F])')
NOISE = re.compile(r'(?i)(example|placeholder|your[_\-]?key|xxxx|sample|test[_\-]?key|\.\.\.|\$\{|%s|%d|base64,|/images/|avatar)')
SUSP = re.compile(r'(?i)(api[_\-]?key|apikey|token|secret|sk-|sk_|AIza|xai-|gsk_|pplx|hf_|bearer|openai|anthropic|moonshot|deepseek|gemini|vertex|service_account|private_key|password|AccountKey)')


def burl(name):
    return BASE + '/'.join(urllib.parse.quote(p, safe='') for p in name.split('/'))


def match(text, name):
    out = []
    t = text or ''

    def add(v, ctx):
        out.append((v[:400], name, ctx[:600].replace('\n', ' ')))
    for m in KEY_RE.finditer(t):
        add(m.group(1), t[max(0, m.start() - 120):m.end() + 120])
    for m in ASSIGN_RE.finditer(t):
        v = m.group(2)
        if len(v) >= 12 and not v.lower().startswith(('http', 'true', 'false', 'none', 'null', 'urn')):
            add(m.group(1) + '=' + v, t[max(0, m.start() - 100):m.end() + 100])
    for m in BEARER_RE.finditer(t):
        add('Bearer:' + m.group(1), t[max(0, m.start() - 100):m.end() + 100])
    if SA_RE.search(t):
        i = SA_RE.search(t).start()
        add('SA_JSON_FEATURE', t[max(0, i - 200):i + 400])
    for rx, dec in ((B64_RE, lambda s: base64.b64decode(s + '=' * (-len(s) % 4))), (HEX_RE, lambda s: bytes.fromhex(s))):
        for m in list(rx.finditer(t))[:40]:
            try:
                s2 = dec(m.group(1)).decode('utf-8', 'ignore')
            except Exception:
                continue
            m2 = KEY_RE.search(s2)
            if m2:
                add(m2.group(1) + ' [decoded]', s2[max(0, m2.start() - 80):m2.end() + 80])
    return [o for o in out if not NOISE.search(o[0])]


TD = tempfile.mkdtemp(prefix='az')


def ocr_png(png_bytes, maxdim, psm, timeout):
    from PIL import Image, ImageOps
    im = Image.open(io.BytesIO(png_bytes))
    im = ImageOps.exif_transpose(im)
    if im.mode not in ('RGB', 'L'):
        im = im.convert('RGB')
    w, h = im.size
    mx = max(w, h)
    if mx > maxdim or mx < 1000:
        r = float(maxdim) / mx
        im = im.resize((max(1, int(w * r)), max(1, int(h * r))))
    p = os.path.join(TD, 'x%d.png' % (threading.get_ident() % 997))
    im.save(p)
    pr = subprocess.run(['tesseract', p, 'stdout', '-l', 'eng', '--psm', psm], capture_output=True, timeout=timeout)
    return pr.stdout.decode('utf-8', 'ignore')


def img_text(b, name):
    from PIL import Image
    try:
        im = Image.open(io.BytesIO(b))
        w, h = im.size
    except Exception:
        w, h = 0, 0
    txt = ocr_png(b, 1800, '3', 180)
    with lock:
        counts['ocr_pages'] += 1
    if SUSP.search(txt) or len(txt.strip()) < 25:
        txt += '\n' + ocr_png(b, 2000, '6', 180)
        with lock:
            counts['ocr_pages'] += 1
        if not KEY_RE.search(txt) and SUSP.search(txt):
            txt += '\n' + ocr_png(b, 2000, '11', 180)
            with lock:
                counts['ocr_pages'] += 1
    return txt


def pdf_text(b, name):
    import pymupdf
    doc = pymupdf.open(stream=b, filetype='pdf')
    n = doc.page_count
    parts = []
    for i in range(min(n, 80)):
        try:
            parts.append(doc[i].get_text())
        except Exception:
            pass
    txt = '\n'.join(parts)
    if len(txt.strip()) < 40 and n > 0:
        for i in range(min(n, 3)):
            try:
                pix = doc[i].get_pixmap(dpi=140)
                txt += '\n' + ocr_png(pix.tobytes('png'), 1700, '3', 180)
                with lock:
                    counts['ocr_pages'] += 1
            except Exception as ex:
                errors.append('pdfocr:' + repr(ex)[:70])
    doc.close()
    return txt


def process(name, size):
    if time.time() > DEADLINE:
        return
    try:
        r = requests.get(burl(name), timeout=180)
        if r.status_code != 200:
            with lock:
                counts['errors'] += 1
                errors.append('http%d %s' % (r.status_code, name[-40:]))
            return
        b = r.content
        txt = img_text(b, name) if KIND == 'img' else pdf_text(b, name)
        ms = match(txt, name)
        with lock:
            counts['done'] += 1
            counts['bytes'] += len(b)
            proc_f.write(name + '\n')
            proc_f.flush()
            if ms:
                counts['hit_objs'] += 1
                hits_f.write(json.dumps({'object': name, 'size': size, 'hits': ms, 'text_head': txt[:3000]}, ensure_ascii=False) + '\n')
                hits_f.flush()
    except Exception as ex:
        with lock:
            counts['errors'] += 1
            errors.append(repr(ex)[:100] + ' ' + name[-40:])


def main():
    lines = []
    for line in open(MANIFEST):
        line = line.strip()
        if not line:
            continue
        p = line.split('\t')
        lines.append((p[0], int(p[1]) if len(p) > 1 and p[1].isdigit() else 0))
    target = len(lines)
    print('kind', KIND, 'target', target, 'threads', THREADS, 'manifest', MANIFEST, flush=True)
    with ThreadPoolExecutor(max_workers=THREADS) as ex:
        futures = [ex.submit(process, n, s) for n, s in lines]
        for i, f in enumerate(futures):
            f.result()
            if (i + 1) % 100 == 0:
                print('progress %d/%d %.0fs rate=%.2f/s' % (i + 1, target, time.time() - T0, (i + 1) / max(1, time.time() - T0)), flush=True)
    summary = {'kind': KIND, 'target': target, 'counts': counts, 'errors': errors[:30], 'secs': round(time.time() - T0, 1)}
    json.dump(summary, open(os.path.join(OUT, 'summary.json'), 'w'), ensure_ascii=False, indent=1)
    print(json.dumps(summary)[:2000], flush=True)


main()

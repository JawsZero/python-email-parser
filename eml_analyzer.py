#!/usr/bin/env python3
"""
EML Security Analyzer
Analyzes .eml files for suspicious indicators including links, IPs,
SPF/DKIM/DMARC records, spoofing attempts, and other red flags.
"""

import argparse
import email
import email.policy
import ipaddress
import json
import quopri
import re
import sys
from base64 import b64decode
from email import message_from_file
from email.header import decode_header
from pathlib import Path
from urllib.parse import urlparse


# ── ANSI colors ──────────────────────────────────────────────────────────────
class C:
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    GREEN  = "\033[92m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"

def red(s):    return f"{C.RED}{s}{C.RESET}"
def yellow(s): return f"{C.YELLOW}{s}{C.RESET}"
def green(s):  return f"{C.GREEN}{s}{C.RESET}"
def cyan(s):   return f"{C.CYAN}{s}{C.RESET}"
def bold(s):   return f"{C.BOLD}{s}{C.RESET}"
def dim(s):    return f"{C.DIM}{s}{C.RESET}"

def no_color(s): return s  # passthrough when colors disabled


# ── Regex patterns ────────────────────────────────────────────────────────────
RE_URL = re.compile(
    r'https?://[^\s<>"\')\]}]+',
    re.IGNORECASE,
)
RE_IP = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}'
    r'(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
)
RE_EMAIL_ADDR = re.compile(r'[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}')
RE_RECEIVED_IP = re.compile(r'\[(\d{1,3}(?:\.\d{1,3}){3})\]')
RE_PHISH_KEYWORDS = re.compile(
    r'\b(verify.your.account|confirm.your.identity|unusual.sign.?in|'
    r'suspend(?:ed|ing)|click.here.immediately|urgent.action|'
    r'limited.time|reset.your.password|bank.account|'
    r'social.security|wire.transfer|gift.card|bitcoin|'
    r'you.have.won|congratulations|claim.your.prize|warning|'
    r'update.your.information|your.account.(?:has.been|will.be))\b',
    re.IGNORECASE,
)
RE_OBFUSCATED = re.compile(
    r'(?:&#x?[0-9a-fA-F]+;|%[0-9a-fA-F]{2}){3,}'  # HTML/URL entity runs
)
RE_SHORTENERS = re.compile(
    r'https?://(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|'
    r'buff\.ly|is\.gd|cli\.gs|short\.io|rb\.gy|cutt\.ly)/',
    re.IGNORECASE,
)

SUSPICIOUS_TLDS = {'.xyz', '.top', '.click', '.gq', '.ml', '.cf', '.tk',
                   '.pw', '.work', '.loan', '.racing', '.win', '.download', '.ua'}
FREE_EMAIL_PROVIDERS = {'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com',
                        'protonmail.com', 'icloud.com', 'aol.com', 'mail.com', 'firebaseapp.com'}


# ── Helpers ───────────────────────────────────────────────────────────────────

def decode_mime_words(s: str) -> str:
    """Decode RFC-2047 encoded header value."""
    if s is None:
        return ""
    parts = decode_header(s)
    decoded = []
    for chunk, charset in parts:
        if isinstance(chunk, bytes):
            try:
                decoded.append(chunk.decode(charset or "utf-8", errors="replace"))
            except Exception:
                decoded.append(chunk.decode("utf-8", errors="replace"))
        else:
            decoded.append(chunk)
    return "".join(decoded)


def extract_addr(header_val: str) -> tuple[str, str]:
    """Return (display_name, email_address) from a From/To/Reply-To value."""
    import email.utils
    name, addr = email.utils.parseaddr(header_val or "")
    return name, addr.lower()


def get_body_parts(msg) -> list[tuple[str, str]]:
    """
    Walk a message and return list of (content_type, decoded_text) for
    text/plain and text/html parts.
    """
    parts = []
    for part in msg.walk():
        ct = part.get_content_type()
        if ct not in ("text/plain", "text/html"):
            continue
        enc = part.get("Content-Transfer-Encoding", "").lower()
        payload = part.get_payload(decode=True)
        if payload is None:
            continue
        charset = part.get_content_charset() or "utf-8"
        try:
            text = payload.decode(charset, errors="replace")
        except Exception:
            text = payload.decode("latin-1", errors="replace")
        parts.append((ct, text))
    return parts


def is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def extract_domain(email_addr: str) -> str:
    parts = email_addr.rsplit("@", 1)
    return parts[1].lower() if len(parts) == 2 else ""


# ── Analysis functions ────────────────────────────────────────────────────────

def analyze_headers(msg) -> dict:
    """Extract and evaluate key email headers."""
    results = {}

    # Core identity headers
    from_raw   = msg.get("From", "")
    reply_to   = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    sender     = msg.get("Sender", "")

    from_name, from_addr   = extract_addr(from_raw)
    _, reply_addr          = extract_addr(reply_to)
    _, return_addr         = extract_addr(return_path)

    results["from"]        = from_raw
    results["from_addr"]   = from_addr
    results["from_name"]   = from_name
    results["reply_to"]    = reply_to
    results["return_path"] = return_path
    results["sender"]      = sender
    results["subject"]     = decode_mime_words(msg.get("Subject", ""))
    results["date"]        = msg.get("Date", "")
    results["message_id"]  = msg.get("Message-ID", "")
    results["x_mailer"]    = msg.get("X-Mailer", msg.get("User-Agent", ""))

    # ── Authentication results ────────────────────────────────────────────
    auth_results = msg.get("Authentication-Results", "")
    results["auth_results_raw"] = auth_results

    spf_match  = re.search(r'spf=(\S+)',  auth_results, re.I)
    dkim_match = re.search(r'dkim=(\S+)', auth_results, re.I)
    dmarc_match= re.search(r'dmarc=(\S+)',auth_results, re.I)

    results["spf"]   = spf_match.group(1).rstrip(';')  if spf_match  else "not found"
    results["dkim"]  = dkim_match.group(1).rstrip(';') if dkim_match else "not found"
    results["dmarc"] = dmarc_match.group(1).rstrip(';')if dmarc_match else "not found"

    # Also look in individual headers
    if results["spf"] == "not found":
        spf_hdr = msg.get("Received-SPF", "")
        if spf_hdr:
            m = re.match(r'(\w+)', spf_hdr.strip())
            results["spf"] = m.group(1) if m else spf_hdr[:30]
            results["spf_raw"] = spf_hdr

    # ── Received chain ────────────────────────────────────────────────────
    received = msg.get_all("Received") or []
    results["received_chain"] = received
    hop_ips = []
    for hop in received:
        for ip in RE_RECEIVED_IP.findall(hop):
            if not is_private_ip(ip):
                hop_ips.append(ip)
    results["hop_public_ips"] = list(dict.fromkeys(hop_ips))  # deduplicated

    # ── Mismatch checks ───────────────────────────────────────────────────
    flags = []
    from_domain = extract_domain(from_addr)
    reply_domain = extract_domain(reply_addr) if reply_addr else ""
    return_domain = extract_domain(return_addr) if return_addr else ""

    if reply_addr and reply_domain != from_domain:
        flags.append(f"Reply-To domain ({reply_domain}) differs from From domain ({from_domain})")

    if return_addr and return_domain and return_domain != from_domain:
        flags.append(f"Return-Path domain ({return_domain}) differs from From domain ({from_domain})")

    if from_domain in FREE_EMAIL_PROVIDERS:
        flags.append(f"Sender uses free email provider ({from_domain})")

    tld = "." + from_domain.rsplit(".", 1)[-1] if "." in from_domain else ""
    if tld in SUSPICIOUS_TLDS:
        flags.append(f"Sender domain uses suspicious TLD ({tld})")

    results["header_flags"] = flags
    return results


def analyze_body(msg) -> dict:
    """Extract URLs, IPs, keywords, and other body indicators."""
    parts = get_body_parts(msg)
    all_text = "\n".join(text for _, text in parts)

    results = {}

    # ── URLs ──────────────────────────────────────────────────────────────
    raw_urls = list(dict.fromkeys(RE_URL.findall(all_text)))
    results["urls"] = raw_urls

    shortener_urls  = [u for u in raw_urls if RE_SHORTENERS.search(u)]
    suspicious_tld_urls = []
    http_only_urls  = []
    for u in raw_urls:
        parsed = urlparse(u)
        host = parsed.netloc.lower().split(":")[0]
        tld = "." + host.rsplit(".", 1)[-1] if "." in host else ""
        if tld in SUSPICIOUS_TLDS:
            suspicious_tld_urls.append(u)
        if parsed.scheme == "http":
            http_only_urls.append(u)

    results["shortener_urls"]     = shortener_urls
    results["suspicious_tld_urls"]= suspicious_tld_urls
    results["http_only_urls"]     = http_only_urls

    # ── Mismatched anchor text ─────────────────────────────────────────────
    # Find <a href="X">Y</a> where Y looks like a URL but differs from X
    html_parts = [text for ct, text in parts if ct == "text/html"]
    anchor_mismatches = []
    for html in html_parts:
        for href, anchor_text in re.findall(
            r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
            html, re.IGNORECASE | re.DOTALL
        ):
            anchor_text = re.sub(r'<[^>]+>', '', anchor_text).strip()
            if RE_URL.match(anchor_text):
                href_domain = urlparse(href).netloc.lower()
                txt_domain  = urlparse(anchor_text).netloc.lower()
                if href_domain and txt_domain and href_domain != txt_domain:
                    anchor_mismatches.append(
                        {"displayed": anchor_text, "actual": href}
                    )
    results["anchor_mismatches"] = anchor_mismatches

    # ── IP addresses in body ──────────────────────────────────────────────
    all_ips = list(dict.fromkeys(RE_IP.findall(all_text)))
    results["ips_in_body"] = all_ips
    results["private_ips"] = [ip for ip in all_ips if is_private_ip(ip)]
    results["public_ips"]  = [ip for ip in all_ips if not is_private_ip(ip)]

    # ── Phishing keywords ─────────────────────────────────────────────────
    kw_matches = list(dict.fromkeys(
        m.group(0) for m in RE_PHISH_KEYWORDS.finditer(all_text)
    ))
    results["phish_keywords"] = kw_matches

    # ── Obfuscation ───────────────────────────────────────────────────────
    results["entity_obfuscation"] = bool(RE_OBFUSCATED.search(all_text))

    # Base64 detection — scan every MIME part's raw payload and inline
    # data: URIs / suspicious b64 blobs embedded in text/html bodies.
    b64_findings = []

    # 1. MIME parts encoded as base64 (Content-Transfer-Encoding: base64)
    for part in msg.walk():
        ct = part.get_content_type()
        enc = part.get("Content-Transfer-Encoding", "").strip().lower()
        if enc != "base64":
            continue
        raw_payload = part.get_payload(decode=False) or ""
        b64_blob = "".join(raw_payload.split())
        if len(b64_blob) < 40:
            continue  # too short to be meaningful

        try:
            decoded_bytes = b64decode(b64_blob + "==")
        except Exception:
            continue

        # Flag non-image, non-font MIME parts that are base64-encoded
        suspicious_ct = ct not in (
            "image/png", "image/jpeg", "image/gif", "image/webp",
            "image/svg+xml", "font/woff", "font/woff2", "font/ttf",
        )

        try:
            decoded_text = decoded_bytes.decode("utf-8", errors="replace")
        except Exception:
            decoded_text = ""

        embedded_urls    = RE_URL.findall(decoded_text)
        embedded_scripts = bool(re.search(
            r'<script|eval\(|document\.write|fromCharCode|unescape\(',
            decoded_text, re.IGNORECASE
        ))
        embedded_exe = decoded_bytes[:2] == b'MZ'
        embedded_zip = decoded_bytes[:2] == b'PK'
        embedded_pdf = decoded_bytes[:4] == b'%PDF'

        b64_findings.append({
            "mime_part":        ct,
            "encoding":         "base64 (Content-Transfer-Encoding)",
            "decoded_size":     len(decoded_bytes),
            "suspicious_type":  suspicious_ct,
            "embedded_urls":    embedded_urls[:10],
            "embedded_scripts": embedded_scripts,
            "binary_magic": (
                "Windows PE (EXE/DLL)" if embedded_exe else
                "ZIP/Office archive"   if embedded_zip else
                "PDF document"         if embedded_pdf else
                None
            ),
        })

    # 2. Inline base64 data: URIs in HTML (e.g. data:text/html;base64,...)
    for html in html_parts:
        for mime_hint, b64_data in re.findall(
            r'data:([^;]+);base64,([A-Za-z0-9+/=]{40,})',
            html, re.IGNORECASE
        ):
            try:
                decoded_bytes = b64decode(b64_data + "==")
                decoded_text  = decoded_bytes.decode("utf-8", errors="replace")
            except Exception:
                decoded_text  = ""
                decoded_bytes = b""

            embedded_scripts = bool(re.search(
                r'<script|eval\(|document\.write|fromCharCode|unescape\(',
                decoded_text, re.IGNORECASE
            ))
            b64_findings.append({
                "mime_part":        mime_hint,
                "encoding":         "base64 (inline data: URI)",
                "decoded_size":     len(decoded_bytes),
                "suspicious_type":  "html" in mime_hint.lower() or "script" in mime_hint.lower(),
                "embedded_urls":    RE_URL.findall(decoded_text)[:10],
                "embedded_scripts": embedded_scripts,
                "binary_magic":     None,
            })

    # 3. Large standalone base64 blobs in plain-text body (no CTE header)
    #    Pattern: 60+ chars of pure base64 alphabet, 3+ consecutive lines
    RE_B64_BLOCK = re.compile(r'(?:[A-Za-z0-9+/]{60,}={0,2}\n){3,}')
    for ct, text in parts:
        for match in RE_B64_BLOCK.finditer(text):
            blob = "".join(match.group(0).split())
            try:
                decoded_bytes = b64decode(blob + "==")
                decoded_text  = decoded_bytes.decode("utf-8", errors="replace")
            except Exception:
                continue
            embedded_scripts = bool(re.search(
                r'<script|eval\(|document\.write|fromCharCode|unescape\(',
                decoded_text, re.IGNORECASE
            ))
            b64_findings.append({
                "mime_part":        ct,
                "encoding":         "base64 (inline blob in body text)",
                "decoded_size":     len(decoded_bytes),
                "suspicious_type":  True,  # raw b64 blocks in body text are always suspicious
                "embedded_urls":    RE_URL.findall(decoded_text)[:10],
                "embedded_scripts": embedded_scripts,
                "binary_magic":     None,
            })

    results["b64_findings"] = b64_findings

    # ── Attachments ───────────────────────────────────────────────────────
    dangerous_exts = {
        '.exe', '.js', '.vbs', '.bat', '.cmd', '.scr', '.hta', '.pif',
        '.ps1', '.jar', '.iso', '.lnk', '.docm', '.xlsm', '.zip', '.rar',
        '.7z', '.html', '.htm',
    }
    attachments = []
    for part in msg.walk():
        disp = part.get_content_disposition() or ""
        filename = part.get_filename()
        if filename or "attachment" in disp:
            filename = decode_mime_words(filename or "unknown")
            ext = Path(filename).suffix.lower()
            double_ext = bool(re.search(r'\.\w{2,4}\.\w{2,4}$', filename))
            attachments.append({
                "filename":    filename,
                "content_type": part.get_content_type(),
                "dangerous_ext": ext in dangerous_exts,
                "double_extension": double_ext,
            })
    results["attachments"] = attachments

    return results


def score_suspicion(header_res: dict, body_res: dict) -> tuple[int, list[str]]:
    """
    Produce a simple suspicion score (0-100) and a list of finding strings.
    """
    score = 0
    findings = []

    def add(pts, msg):
        nonlocal score
        score += pts
        findings.append(msg)

    # Header authentication
    spf = header_res["spf"].lower()
    if "fail" in spf:
        add(25, f"SPF FAIL — sender not authorized by domain's SPF record")
    elif "softfail" in spf:
        add(15, f"SPF SoftFail (~all) — message may be spoofed")
    elif "neutral" in spf or spf in ("not found", "none"):
        add(5,  f"SPF result: {header_res['spf']} — authentication incomplete")

    dkim = header_res["dkim"].lower()
    if "fail" in dkim:
        add(20, "DKIM FAIL — signature invalid or missing")
    elif dkim in ("not found", "none"):
        add(5,  "DKIM: not found in Authentication-Results")

    dmarc = header_res["dmarc"].lower()
    if "fail" in dmarc:
        add(20, "DMARC FAIL — email does not comply with domain policy")
    elif dmarc in ("not found", "none"):
        add(5,  "DMARC: not found in Authentication-Results")

    # Header mismatches / flags
    for flag in header_res["header_flags"]:
        add(10, flag)

    # Body indicators
    if body_res["shortener_urls"]:
        add(10, f"URL shortener(s) detected ({len(body_res['shortener_urls'])}): "
                + ", ".join(body_res["shortener_urls"][:3]))

    if body_res["suspicious_tld_urls"]:
        add(10, f"URLs with suspicious TLDs: "
                + ", ".join(body_res["suspicious_tld_urls"][:3]))

    if body_res["anchor_mismatches"]:
        add(20, f"Anchor text/href mismatch(es) — displayed URL differs from actual link "
                f"({len(body_res['anchor_mismatches'])} found)")

    if body_res["phish_keywords"]:
        add(10, "Phishing-related keywords: " + ", ".join(body_res["phish_keywords"][:5]))

    if body_res["entity_obfuscation"]:
        add(10, "HTML entity / URL encoding obfuscation detected in body")

    for b in body_res["b64_findings"]:
        if b["embedded_scripts"]:
            add(30, f"Base64-encoded script/eval payload in {b['mime_part']} "
                    f"({b['encoding']}, {b['decoded_size']} bytes decoded)")
        elif b["binary_magic"]:
            add(25, f"Base64-encoded binary detected: {b['binary_magic']} "
                    f"in {b['mime_part']} ({b['decoded_size']} bytes)")
        elif b["embedded_urls"]:
            add(20, f"Base64 blob contains embedded URLs in {b['mime_part']}: "
                    + ", ".join(b["embedded_urls"][:3]))
        elif b["suspicious_type"]:
            add(15, f"Suspicious base64-encoded content in {b['mime_part']} "
                    f"({b['encoding']}, {b['decoded_size']} bytes)")

    if body_res["public_ips"]:
        add(5, f"Raw public IP address(es) in body: {', '.join(body_res['public_ips'])}")

    for att in body_res["attachments"]:
        if att["dangerous_ext"]:
            add(20, f"Dangerous attachment: {att['filename']} ({att['content_type']})")
        if att["double_extension"]:
            add(15, f"Double-extension attachment (possible masquerade): {att['filename']}")

    if body_res["http_only_urls"] and not body_res["urls"]:
        add(5, "All links use plain HTTP (no HTTPS)")

    score = min(score, 100)
    return score, findings


# ── Output rendering ──────────────────────────────────────────────────────────

def verdict_label(score: int) -> tuple[str, callable]:
    if score >= 70:
        return "HIGH RISK", red
    elif score >= 40:
        return "SUSPICIOUS", yellow
    elif score >= 15:
        return "LOW RISK", yellow
    else:
        return "LIKELY CLEAN", green


def auth_color(val: str) -> str:
    v = val.lower()
    if "pass" in v:   return green(val)
    if "fail" in v:   return red(val)
    if "softfail" in v: return yellow(val)
    return yellow(val)


def print_report(path: str, header_res: dict, body_res: dict,
                 score: int, findings: list[str], use_color: bool = True):
    if not use_color:
        # Monkey-patch color functions to no-ops
        global red, yellow, green, cyan, bold, dim
        red = yellow = green = cyan = bold = dim = no_color
        auth_color_fn = lambda s: s
    else:
        auth_color_fn = auth_color

    label, label_color = verdict_label(score)
    bar_filled = int(score / 5)
    bar = "█" * bar_filled + "░" * (20 - bar_filled)

    print()
    print(bold("═" * 70))
    print(bold(f"  EML ANALYSIS REPORT"))
    print(bold(f"  File : {path}"))
    print(bold("═" * 70))

    # ── Overview ──────────────────────────────────────────────────────────
    print()
    print(bold("▶ OVERVIEW"))
    print(f"  From       : {header_res['from']}")
    print(f"  Subject    : {header_res['subject']}")
    print(f"  Date       : {header_res['date']}")
    print(f"  Message-ID : {dim(header_res['message_id'])}")
    if header_res['x_mailer']:
        print(f"  X-Mailer   : {header_res['x_mailer']}")

    # ── Authentication ────────────────────────────────────────────────────
    print()
    print(bold("▶ EMAIL AUTHENTICATION"))
    print(f"  SPF   : {auth_color_fn(header_res['spf'])}")
    print(f"  DKIM  : {auth_color_fn(header_res['dkim'])}")
    print(f"  DMARC : {auth_color_fn(header_res['dmarc'])}")
    if header_res.get("spf_raw"):
        print(f"  SPF raw header: {dim(header_res['spf_raw'][:120])}")

    # ── Received chain ────────────────────────────────────────────────────
    print()
    print(bold("▶ RECEIVED CHAIN (public IPs, outermost hop first)"))
    if header_res["hop_public_ips"]:
        for i, ip in enumerate(header_res["hop_public_ips"], 1):
            print(f"  Hop {i}: {ip}")
    else:
        print(f"  {dim('No public IPs found in Received headers')}")

    # ── URLs ──────────────────────────────────────────────────────────────
    print()
    print(bold(f"▶ URLS IN BODY  ({len(body_res['urls'])} total)"))
    if body_res["urls"]:
        for url in body_res["urls"][:20]:
            tag = ""
            if RE_SHORTENERS.search(url):
                tag = red("  [SHORTENER]")
            elif urlparse(url).scheme == "http":
                tag = yellow("  [HTTP]")
            parsed = urlparse(url)
            tld = "." + parsed.netloc.rsplit(".", 1)[-1] if "." in parsed.netloc else ""
            if tld in SUSPICIOUS_TLDS:
                tag += red("  [SUSPICIOUS TLD]")
            print(f"  {url}{tag}")
        if len(body_res["urls"]) > 20:
            extra = len(body_res["urls"]) - 20
            print(f"  {dim(f'... and {extra} more')}")
    else:
        print(f"  {dim('None found')}")

    if body_res["anchor_mismatches"]:
        print()
        print(red("  ⚠  ANCHOR TEXT / HREF MISMATCHES:"))
        for m in body_res["anchor_mismatches"][:5]:
            print(f"    Displayed : {m['displayed']}")
            print(f"    Actual    : {red(m['actual'])}")

    # ── IP addresses ──────────────────────────────────────────────────────
    print()
    print(bold("▶ IP ADDRESSES IN BODY"))
    if body_res["public_ips"]:
        print(f"  Public  : {yellow(', '.join(body_res['public_ips']))}")
    if body_res["private_ips"]:
        print(f"  Private : {', '.join(body_res['private_ips'])}")
    if not body_res["ips_in_body"]:
        print(f"  {dim('None found')}")

    # ── Attachments ───────────────────────────────────────────────────────
    print()
    print(bold(f"▶ ATTACHMENTS  ({len(body_res['attachments'])} found)"))
    if body_res["attachments"]:
        for att in body_res["attachments"]:
            flags_str = ""
            if att["dangerous_ext"]:    flags_str += red(" [DANGEROUS EXT]")
            if att["double_extension"]: flags_str += red(" [DOUBLE EXT]")
            print(f"  {att['filename']}  ({att['content_type']}){flags_str}")
    else:
        print(f"  {dim('None')}")

    # ── Phishing keywords ─────────────────────────────────────────────────
    print()
    print(bold("▶ PHISHING KEYWORDS"))
    if body_res["phish_keywords"]:
        print(f"  {yellow(', '.join(body_res['phish_keywords']))}")
    else:
        print(f"  {dim('None detected')}")

    # ── Obfuscation ───────────────────────────────────────────────────────
    print()
    print(bold("▶ OBFUSCATION"))
    print(f"  HTML/URL entity encoding: "
          + (red("DETECTED") if body_res["entity_obfuscation"] else green("Not detected")))
    b64 = body_res["b64_findings"]
    if b64:
        print(f"  Base64 payloads found    : {red(str(len(b64)))}")
        for i, b in enumerate(b64, 1):
            has_script  = b["embedded_scripts"]
            has_binary  = b["binary_magic"]
            has_urls    = b["embedded_urls"]
            risk_tag    = (red("[SCRIPT]")   if has_script else
                           red("[BINARY]")   if has_binary else
                           yellow("[URLS]")  if has_urls   else
                           yellow("[SUSPICIOUS]"))
            print(f"    {i}. {b['mime_part']}  {b['encoding']}  "
                  f"{b['decoded_size']} bytes  {risk_tag}")
            if has_binary:
                print(f"       Magic bytes: {red(b['binary_magic'])}")
            if has_urls:
                for u in b["embedded_urls"][:3]:
                    print(f"       Embedded URL: {red(u)}")
    else:
        print(f"  Base64 payloads found    : {green('None detected')}")

    # ── Verdict ───────────────────────────────────────────────────────────
    print()
    print(bold("═" * 70))
    print(bold(f"  SUSPICION SCORE : {label_color(f'{score}/100  {bar}')}"))
    print(bold(f"  VERDICT         : {label_color(label)}"))
    print(bold("═" * 70))

    if findings:
        print()
        print(bold("▶ KEY FINDINGS"))
        for f in findings:
            prefix = red("  ✗") if any(w in f for w in ("FAIL", "RISK", "mismatch", "shortener",
                                                          "Dangerous", "double", "obfuscation",
                                                          "Base64", "binary", "script", "payload",
                                                          "phish", "differs")) else yellow("  !")
            print(f"{prefix}  {f}")
    print()


def output_json(path: str, header_res: dict, body_res: dict,
                score: int, findings: list[str]):
    out = {
        "file": path,
        "score": score,
        "verdict": verdict_label(score)[0],
        "findings": findings,
        "headers": {
            "from":         header_res["from"],
            "from_addr":    header_res["from_addr"],
            "subject":      header_res["subject"],
            "date":         header_res["date"],
            "reply_to":     header_res["reply_to"],
            "return_path":  header_res["return_path"],
            "spf":          header_res["spf"],
            "dkim":         header_res["dkim"],
            "dmarc":        header_res["dmarc"],
            "hop_public_ips": header_res["hop_public_ips"],
            "header_flags": header_res["header_flags"],
        },
        "body": {
            "urls":               body_res["urls"],
            "shortener_urls":     body_res["shortener_urls"],
            "suspicious_tld_urls":body_res["suspicious_tld_urls"],
            "http_only_urls":     body_res["http_only_urls"],
            "anchor_mismatches":  body_res["anchor_mismatches"],
            "ips_in_body":        body_res["ips_in_body"],
            "phish_keywords":     body_res["phish_keywords"],
            "entity_obfuscation":   body_res["entity_obfuscation"],
            "b64_findings":         body_res["b64_findings"],
            "attachments":        body_res["attachments"],
        },
    }
    print(json.dumps(out, indent=2))


# ── Entry point ───────────────────────────────────────────────────────────────

def analyze_file(path: str, json_mode: bool, no_color: bool):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            msg = message_from_file(f)
    except Exception as e:
        print(red(f"ERROR reading {path}: {e}"), file=sys.stderr)
        return 1

    header_res = analyze_headers(msg)
    body_res   = analyze_body(msg)
    score, findings = score_suspicion(header_res, body_res)

    if json_mode:
        output_json(path, header_res, body_res, score, findings)
    else:
        print_report(path, header_res, body_res, score, findings,
                     use_color=not no_color)
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="Analyze .eml files for phishing / spoofing indicators.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s suspicious.eml
  %(prog)s *.eml
  %(prog)s --json invoice.eml > report.json
  %(prog)s --no-color alert.eml | tee log.txt
        """,
    )
    parser.add_argument("files", nargs="+", metavar="FILE.eml",
                        help="One or more .eml files to analyze")
    parser.add_argument("--json", action="store_true",
                        help="Output results as JSON instead of the human-readable report")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable ANSI colors (useful for piping to files)")

    args = parser.parse_args()

    exit_code = 0
    for path in args.files:
        code = analyze_file(path, json_mode=args.json, no_color=args.no_color)
        if code != 0:
            exit_code = code

    sys.exit(exit_code)


if __name__ == "__main__":
    main()

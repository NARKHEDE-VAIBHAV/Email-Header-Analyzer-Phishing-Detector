import re
import requests
from tabulate import tabulate
from colorama import Fore, Style, init
import os

init(autoreset=True)

def extract_basic_info(lines):
    info = {}
    for line in lines:
        if line.lower().startswith("from:"):
            info['From'] = line.split(":", 1)[1].strip()
        elif line.lower().startswith("to:"):
            info['To'] = line.split(":", 1)[1].strip()
        elif line.lower().startswith("subject:"):
            info['Subject'] = line.split(":", 1)[1].strip()
        elif line.lower().startswith("return-path:"):
            info['Return-Path'] = line.split(":", 1)[1].strip()
        elif line.lower().startswith("reply-to:"):
            info['Reply-To'] = line.split(":", 1)[1].strip()
    return info

def extract_auth_results(lines):
    auth = {'SPF': 'N/A', 'DKIM': 'N/A', 'DMARC': 'N/A'}
    for line in lines:
        l = line.lower()
        if "spf=" in l:
            match = re.search(r"spf=([\w\-]+)", l)
            if match: auth['SPF'] = match.group(1)
        if "dkim=" in l:
            match = re.search(r"dkim=([\w\-]+)", l)
            if match: auth['DKIM'] = match.group(1)
        if "dmarc=" in l:
            match = re.search(r"dmarc=([\w\-]+)", l)
            if match: auth['DMARC'] = match.group(1)
    return auth

def extract_received(lines):
    return [line for line in lines if line.lower().startswith("received:")]

def extract_ips(received_headers):
    ips = []
    for header in received_headers:
        ips.extend(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", header))
    return ips

def geoip_lookup(ip):
    try:
        res = requests.get(f"https://ipinfo.io/{ip}/json", timeout=5)
        if res.status_code == 200:
            data = res.json()
            return f"{data.get('city','N/A')}, {data.get('region','N/A')}, {data.get('country','N/A')}"
    except:
        pass
    return "N/A"

def detect_phishing_keywords(lines, keyword_file="keywords.txt"):
    if not os.path.exists(keyword_file):
        return []
    with open(keyword_file, 'r', encoding='utf-8') as f:
        keywords = [k.strip().lower() for k in f if k.strip()]
    found = []
    for line in lines:
        for kw in keywords:
            if kw in line.lower():
                found.append(kw)
    return list(set(found))

def detect_spoofing(basic_info, auth_results, ips):
    score = 0
    warnings = []

    # SPF check
    if auth_results.get('SPF','N/A').lower() != 'pass':
        score += 2
        warnings.append("SPF check failed.")

    # DKIM check
    if auth_results.get('DKIM','N/A').lower() != 'pass':
        score += 2
        warnings.append("DKIM check failed.")

    # DMARC check
    if auth_results.get('DMARC','N/A').lower() != 'pass':
        score += 2
        warnings.append("DMARC check failed.")

    # Return-Path mismatch
    if 'From' in basic_info and 'Return-Path' in basic_info:
        from_domain = basic_info['From'].split('@')[-1].lower()
        return_domain = basic_info['Return-Path'].split('@')[-1].lower().strip('<>')
        if from_domain != return_domain:
            score += 1
            warnings.append("Return-Path domain mismatch.")

    # Reply-To mismatch
    if 'From' in basic_info and 'Reply-To' in basic_info:
        from_domain = basic_info['From'].split('@')[-1].lower()
        reply_domain = basic_info['Reply-To'].split('@')[-1].lower()
        if from_domain != reply_domain:
            score += 1
            warnings.append("Reply-To domain mismatch.")

    # IP domain mismatch
    if ips:
        from_domain = basic_info.get('From','').split('@')[-1]
        first_ip = ips[-1]  # bottom-most is origin
        try:
            res = requests.get(f"https://ipinfo.io/{first_ip}/json", timeout=3)
            if res.status_code == 200:
                ip_org = res.json().get('org','').lower()
                if from_domain.lower() not in ip_org:
                    score += 1
                    warnings.append("From domain doesn't match sending server org.")
        except:
            pass

    # Excessive hops
    if len(ips) > 10:
        score += 1
        warnings.append("Email passed through many servers, unusual path.")

    return score, warnings

def analyze_email_header(file_path, geo_lookup=False, keyword_file="keywords.txt"):
    with open(file_path, 'r', encoding='utf-8') as f:
        lines = f.read().splitlines()

    basic_info = extract_basic_info(lines)
    auth_results = extract_auth_results(lines)
    received_headers = extract_received(lines)
    ips = extract_ips(received_headers)
    phishing_keywords = detect_phishing_keywords(lines, keyword_file)

    # Print Basic Info
    print(Fore.CYAN + "\n=== BASIC INFO ===")
    print(tabulate(basic_info.items(), headers=["Field","Value"], tablefmt="grid"))

    # Print Auth Results
    print(Fore.CYAN + "\n=== AUTHENTICATION RESULTS ===")
    print(tabulate(auth_results.items(), headers=["Auth Type","Result"], tablefmt="grid"))

    # Print Route
    print(Fore.CYAN + "\n=== EMAIL ROUTE ===")
    if received_headers:
        for i, r in enumerate(received_headers, 1):
            print(f"{i}: {r}")
    else:
        print("No Received headers found.")

    # IP & Geo
    print(Fore.CYAN + "\n=== IPs & GEOLOCATION ===")
    ip_table = []
    for ip in ips:
        location = geoip_lookup(ip) if geo_lookup else "Lookup disabled"
        ip_table.append([ip, location])
    if ip_table:
        print(tabulate(ip_table, headers=["IP","Location"], tablefmt="grid"))
    else:
        print("No IPs found.")

    # Spoofing detection
    score, warnings = detect_spoofing(basic_info, auth_results, ips)

    # Phishing detection
    if phishing_keywords:
        score += len(phishing_keywords)
        warnings.append(f"Phishing keywords detected: {', '.join(phishing_keywords)}")

    # Verdict
    if score >= 6:
        verdict = Fore.RED + "Likely Phishing"
    elif score >= 3:
        verdict = Fore.YELLOW + "Suspicious"
    else:
        verdict = Fore.GREEN + "Safe"

    print(Fore.CYAN + "\n=== SECURITY ANALYSIS ===")
    print(f"Risk Score: {score}/10  Verdict: {verdict}")
    if warnings:
        for w in warnings:
            print(Fore.RED + "- " + w)
    else:
        print(Fore.GREEN + "No obvious spoofing or phishing indicators found.")

    return {
        "basic_info": basic_info,
        "auth_results": auth_results,
        "received_headers": received_headers,
        "ips": ips,
        "risk_score": score,
        "warnings": warnings,
        "phishing_keywords": phishing_keywords
    }

if __name__ == "__main__":
    analyze_email_header("sample_header.txt", geo_lookup=True, keyword_file="keywords.txt")

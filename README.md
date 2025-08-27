
# Email Header Analyzer & Phishing Detector

## 📌 Overview
This Python tool analyzes **email headers** to:
- Extract sender/recipient information
- Check **SPF**, **DKIM**, **DMARC** authentication results
- Trace the **email route** through Received headers
- Identify **IP addresses** and perform **GeoIP lookups**
- Detect **spoofing attempts**
- Detect **phishing** by scanning against a list of suspicious keywords

## 🚀 Features
- **SPF/DKIM/DMARC** validation
- **Return-Path** and **Reply-To** domain mismatch detection
- **IP origin** verification against sending domain
- **Phishing keyword scanning** from `keywords.txt`
- **Risk scoring system** with verdicts:
  - ✅ Safe
  - ⚠️ Suspicious
  - ❌ Likely Phishing
- **Color-coded output** for clarity

## 📂 Project Structure
```

.
├── analyzer.py             # Main script
├── header.txt              # Example email header file
├── keywords.txt            # List of phishing-related keywords
└── README.md               # Documentation

````

## 📋 Requirements
Install dependencies:
```bash
pip install requests tabulate colorama
````

## 📄 Usage

1. **Prepare Input**

   * Save your raw email header in a text file (e.g., `sample_header.txt`).
   * Add phishing keywords to `keywords.txt` (one keyword per line).

2. **Run the Script**

```bash
python3 analyzer.py
```

3. **Example Output**

```
=== BASIC INFO ===
+-------------+--------------------------+
| Field       | Value                    |
+-------------+--------------------------+
| From        | example@domain.com        |
| To          | you@yourmail.com          |
| Subject     | Urgent: Verify Your Account|
| Return-Path | noreply@scammer.com        |
| Reply-To    | support@fakebank.com       |
+-------------+--------------------------+

=== AUTHENTICATION RESULTS ===
+-----------+--------+
| Auth Type | Result |
+-----------+--------+
| SPF       | fail   |
| DKIM      | pass   |
| DMARC     | fail   |
+-----------+--------+

=== IPs & GEOLOCATION ===
+---------------+------------------------+
| IP            | Location               |
+---------------+------------------------+
| 192.0.2.10    | New York, NY, US        |
| 203.0.113.5   | Lookup disabled         |
+---------------+------------------------+

=== SECURITY ANALYSIS ===
Risk Score: 7/10  Verdict: ❌ Likely Phishing
- SPF check failed.
- DMARC check failed.
- Return-Path domain mismatch.
- Phishing keywords detected: verify your account, urgent action required
```

## ⚙️ Options

* Enable/disable GeoIP lookup by passing:

```python
analyze_email_header("sample_header.txt", geo_lookup=False)
```

* Change phishing keywords file:

```python
analyze_email_header("sample_header.txt", keyword_file="my_keywords.txt")
```

## 🛡 Phishing Keywords

The `keywords.txt` file should contain **one keyword per line**, for example:

```
verify your account
update your account
account suspended
urgent action required
login immediately
reset your password
```

## 📌 Notes

* This tool does **not** parse email bodies — it only analyzes **headers**.
* For more accurate GeoIP results, ensure you have a stable internet connection.

---


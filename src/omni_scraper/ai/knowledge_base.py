"""Authoritative, source-cited OSINT & Exposure Remediation Knowledge Base (semantically chunked)."""

from __future__ import annotations

from typing import Any, Dict, List

KNOWLEDGE_CHUNKS: List[Dict[str, Any]] = [
    {
        "id": "kb_password_breach_01",
        "doc_id": "nist-800-63b-credentials",
        "title": "Compromised Password & Credential Stuffing Containment",
        "category": "breach",
        "source_url": "https://pages.nist.gov/800-63-3/sp800-63b.html",
        "tags": ["password", "pwned", "hibp", "k-anonymity", "credential_combo", "stuffing", "mfa", "passkey"],
        "content": (
            "When a password appears in a breach corpus or email:password combo dump, rotate it immediately "
            "on every account where it was reused. Enforce unique 16+ character passphrases via a password "
            "manager, revoke active OAuth and browser sessions, and upgrade MFA to phishing-resistant FIDO2 "
            "passkeys or hardware security keys per NIST SP 800-63B."
        ),
    },
    {
        "id": "kb_staff_breach_02",
        "doc_id": "cisa-identity-breach-response",
        "title": "Organization Staff Email Breach & Infostealer Response",
        "category": "breach",
        "source_url": "https://www.cisa.gov/resources-tools/resources/phishing-resistant-mfa",
        "tags": ["staff", "email", "breach", "xposedornot", "intelx", "infostealer", "idp", "sso", "okta"],
        "content": (
            "For corporate staff emails exposed in third-party breaches or dark-web infostealer logs: "
            "(1) force IdP password reset and revoke all refresh tokens/VPN sessions, (2) audit sign-in logs "
            "for impossible travel, unfamiliar user-agents, or MFA fatigue prompts, (3) verify endpoint EDR "
            "health for infostealer malware, and (4) block personal corporate-email reuse on third-party sites."
        ),
    },
    {
        "id": "kb_cloud_secrets_03",
        "doc_id": "owasp-secrets-management",
        "title": "Exposed Cloud Keys, API Tokens & Database URI Revocation",
        "category": "secret",
        "source_url": "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
        "tags": [
            "aws_access_key", "akia", "github_token", "ghp", "gitlab_token", "stripe_live_key",
            "gcp_api_key", "slack_token", "database_uri_with_creds", "secret", "api_key", "revoke"
        ],
        "content": (
            "Exposed cloud keys (AWS AKIA/ASIA, GCP AIza, GitHub ghp_, GitLab glpat-, Stripe sk_live_, "
            "Slack xoxb-, database URIs) must be treated as compromised within minutes due to automated "
            "scrapers. Revoke and rotate the credential FIRST, then audit CloudTrail/IAM/GitHub/DB logs for "
            "unauthorized use, scrub leaked secrets from git history, and deploy pre-commit secret scanning."
        ),
    },
    {
        "id": "kb_private_key_jwt_04",
        "doc_id": "rfc-7519-key-revocation",
        "title": "Cryptographic Private Key & JWT Token Compromise Playbook",
        "category": "secret",
        "source_url": "https://owasp.org/www-project-api-security/",
        "tags": ["private_key_header", "pem", "openssh", "rsa", "jwt_token", "jwks", "crl", "ocsp"],
        "content": (
            "If an RSA/EC/OpenSSH private key or signing key is exposed, revoke associated X.509 certificates "
            "(CRL/OCSP), remove the SSH public key from authorized_keys across all hosts, and generate a new "
            "keypair. For leaked JWTs, rotate signing keys (JWKS kid rollover), shorten access-token TTLs "
            "to 15 minutes or less, and maintain server-side jti revocation lists."
        ),
    },
    {
        "id": "kb_email_auth_05",
        "doc_id": "dmarc-spf-dkim-hardening",
        "title": "Email Security Hardening: SPF, DKIM, DMARC & MTA-STS",
        "category": "email_security",
        "source_url": "https://dmarc.org/overview/",
        "tags": ["spf", "dmarc", "dkim", "mta-sts", "caa", "spoofing", "bec", "phishing", "p=none", "+all"],
        "content": (
            "Eliminate domain spoofing and Business Email Compromise (BEC) by publishing a single valid SPF "
            "record ending in '-all' (never '+all'), signing outbound mail with 2048-bit DKIM keys, and "
            "progressing DMARC from p=none through p=quarantine to p=reject with RUA aggregate reporting. "
            "Add DNS CAA records to restrict Certificate Authorities and publish _mta-sts for inbound TLS."
        ),
    },
    {
        "id": "kb_brand_typosquat_06",
        "doc_id": "brand-impersonation-takedown",
        "title": "Brand Impersonation, Typosquatting & Lookalike Domain Takedown",
        "category": "brand_impersonation",
        "source_url": "https://www.icann.org/resources/pages/help/dndr/udrp-en",
        "tags": ["brand", "typosquatting", "lookalike", "homoglyph", "combosquatting", "mx", "phishing", "takedown", "udrp"],
        "content": (
            "Live lookalike domains with active MX records pose an imminent credential-harvesting and BEC "
            "threat. Immediately block the lookalike in corporate email/DNS/SASE gateways, submit abuse "
            "takedown notices to the registrar and hosting provider, report phishing URLs to Google Safe "
            "Browsing and Netcraft, and evaluate UDRP/URS trademark recovery or defensive registration."
        ),
    },
    {
        "id": "kb_ct_subdomains_07",
        "doc_id": "attack-surface-ct-logs",
        "title": "Certificate Transparency & Exposed Staging/Admin Subdomain Hardening",
        "category": "attack_surface",
        "source_url": "https://certificate.transparency.dev/",
        "tags": ["crt.sh", "subdomain", "staging", "dev", "admin", "jenkins", "grafana", "kibana", "wildcard", "zero-trust"],
        "content": (
            "Certificate Transparency logs (crt.sh) publicly expose internal naming conventions such as "
            "staging, dev, admin, jenkins, grafana, or vpn subdomains. Decommission orphaned DNS records to "
            "prevent subdomain takeovers, restrict non-production hosts behind Zero Trust Access/VPN/IAP, "
            "and avoid issuing public CA certificates for private RFC1918 hostnames."
        ),
    },
    {
        "id": "kb_shodan_cve_08",
        "doc_id": "cisa-kev-perimeter-hardening",
        "title": "Internet-Exposed Ports, Databases & Known CVE Remediation",
        "category": "vulnerability",
        "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "tags": ["shodan", "cve", "port", "ssh", "rdp", "redis", "postgres", "mongodb", "elasticsearch", "smb", "6379", "3389", "22"],
        "content": (
            "Never expose databases or admin ports (Redis 6379, MongoDB 27017, Elasticsearch 9200, Postgres "
            "5432, MySQL 3306, SMB 445, RDP 3389, Telnet 23, Docker 2375) directly to the public internet. "
            "Bind management interfaces to private networks/bastions with MFA, patch internet-facing CVEs "
            "prioritizing CISA KEV vulnerabilities within 24–72 hours, and verify closure with follow-up scans."
        ),
    },
    {
        "id": "kb_wayback_historical_09",
        "doc_id": "archived-exposure-remediation",
        "title": "Wayback Machine & Archived Sensitive Endpoint Cleanup",
        "category": "historical_leak",
        "source_url": "https://owasp.org/www-project-web-security-testing-guide/",
        "tags": ["wayback", "archive", "env", "git", "sql", "backup", "swagger", "actuator", "historical"],
        "content": (
            "When historical archives (Wayback CDX) reveal exposed .env, .git, .sql, backup archives, "
            "Swagger docs, or Spring Actuator endpoints: assume any secrets ever published there are "
            "permanently harvested. Rotate all credentials from those snapshots, disable directory listing "
            "and debug endpoints in production, and verify HTTP 404/403 on live servers."
        ),
    },
    {
        "id": "kb_pii_compliance_10",
        "doc_id": "pii-pci-gdpr-ndpa-response",
        "title": "Exposed Payment Cards (PCI-DSS) & Regulated PII Containment",
        "category": "pii",
        "source_url": "https://gdpr-info.eu/art-33-gdpr/",
        "tags": ["pii", "payment_card", "luhn", "ssn", "nin", "bvn", "iban", "gdpr", "ndpa", "pci-dss", "notification"],
        "content": (
            "Confirmed exposure of Luhn-valid payment cards, SSNs, National IDs (NIN/BVN), or bulk personal "
            "data triggers regulatory incident obligations. Immediately contain the leak source, preserve "
            "forensic evidence, notify Legal/DPO to assess 72-hour breach reporting timelines (GDPR Art. 33, "
            "Nigeria NDPA 2023, PCI-DSS card-brand notification), and tokenize or purge unnecessary raw PII."
        ),
    },
    {
        "id": "kb_file_metadata_11",
        "doc_id": "document-exif-sanitization",
        "title": "Document Metadata, EXIF GPS & File Leak Sanitization",
        "category": "metadata_leak",
        "source_url": "https://owasp.org/www-community/vulnerabilities/Information_exposure_through_query_strings_in_url",
        "tags": ["exif", "gps", "pdf", "docx", "ooxml", "png", "metadata", "author", "sanitization"],
        "content": (
            "Publicly shared PDFs, Office files (DOCX/XLSX/PPTX), and JPEG/PNG images frequently leak "
            "employee usernames, internal file paths, software patch levels, and exact GPS coordinates. "
            "Strip EXIF and document properties automatically in publishing pipelines (e.g., ExifTool -all= "
            "or PDF/Office scrubbers) before external distribution."
        ),
    },
    {
        "id": "kb_individual_footprint_12",
        "doc_id": "personal-opsec-hardening",
        "title": "Individual Digital Footprint, Username Reuse & Phone SIM-Swap Defense",
        "category": "footprint",
        "source_url": "https://www.cisa.gov/secure-our-world",
        "tags": ["username", "phone", "voip", "sim-swap", "gravatar", "individual", "footprint", "privacy", "opsec"],
        "content": (
            "To reduce personal doxxing, social engineering, and account takeover: separate personal and "
            "work usernames/emails, delete unused legacy accounts, place a carrier port-out / SIM-swap PIN "
            "on mobile numbers, replace SMS 2FA with authenticator apps or hardware passkeys, and monitor "
            "email/phone exposure continuously."
        ),
    },
    {
        "id": "kb_darkweb_opsec_13",
        "doc_id": "darkweb-triage-opsec",
        "title": "Dark-Web Paste & .onion Leak Monitoring OPSEC",
        "category": "darkweb_leak",
        "source_url": "https://community.torproject.org/onion-services/",
        "tags": ["tor", "onion", "socks5h", "darkweb", "paste", "opsec", "crawler", "newnym", "redact"],
        "content": (
            "When monitoring .onion paste sites or leak forums, enforce fail-closed socks5h:// remote DNS "
            "routing, isolate collection inside hardened containers or Whonix VMs, cap response sizes to "
            "prevent memory exhaustion, deduplicate mirror pages via SHA-256 hashes, and redact extracted "
            "credentials/PII before exporting to incident tickets."
        ),
    },
    {
        "id": "kb_web_headers_14",
        "doc_id": "owasp-secure-headers",
        "title": "Web Security Headers & RFC 9116 security.txt Hardening",
        "category": "web_hardening",
        "source_url": "https://owasp.org/www-project-secure-headers/",
        "tags": ["hsts", "csp", "x-frame-options", "nosniff", "referrer-policy", "security.txt", "headers"],
        "content": (
            "Harden public web properties with Strict-Transport-Security (HSTS), Content-Security-Policy "
            "(CSP), X-Content-Type-Options: nosniff, X-Frame-Options: DENY, and Referrer-Policy. Remove "
            "verbose Server/X-Powered-By version banners and publish /.well-known/security.txt (RFC 9116) "
            "so ethical security researchers can report vulnerabilities directly to your CSIRT."
        ),
    },
    {
        "id": "kb_infostealer_15",
        "doc_id": "hudson-rock-infostealer-response",
        "title": "Infostealer Malware Compromise Containment (RedLine / Lumma / Vidar)",
        "category": "infostealer",
        "source_url": "https://www.hudsonrock.com/threat-intelligence-cybersecurity-tools",
        "tags": ["hudson_rock", "infostealer", "redline", "lumma", "vidar", "raccoon", "stealer", "cookies", "session"],
        "content": (
            "Infostealer logs exfiltrate not just saved passwords but live browser session cookies and "
            "OAuth refresh tokens, bypassing basic MFA. Immediately isolate the infected host in EDR, "
            "revoke all active SSO/cloud/VPN sessions and cookies, force password resets from a clean device, "
            "and block unmanaged browser password sync for corporate accounts."
        ),
    },
    {
        "id": "kb_ransomware_extortion_16",
        "doc_id": "cisa-stopransomware-guide",
        "title": "Ransomware Extortion & Leak-Site Mention Incident Triage",
        "category": "ransomware_leak",
        "source_url": "https://www.cisa.gov/stopransomware",
        "tags": ["ransomware", "ransomware_live", "extortion", "leak_site", "lockbit", "clop", "blackcat", "csirt"],
        "content": (
            "When an organization or subsidiary name appears on a ransomware leak tracker (Ransomware.live), "
            "immediately validate whether the listing reflects a true primary intrusion, a third-party vendor "
            "breach, or an affiliate re-posting old data. Activate CSIRT triage, verify immutable backups, "
            "audit external VPN/RDP/perimeter logs, and engage Legal/DPO before any external communication."
        ),
    },
    {
        "id": "kb_cisa_kev_zero_day_17",
        "doc_id": "cisa-bod-22-01-kev",
        "title": "CISA KEV Actively Exploited Vulnerability Emergency Patching",
        "category": "cisa_kev",
        "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "tags": ["cisa_kev", "kev", "actively_exploited", "zero_day", "cve", "emergency_patch", "ransomware_campaign"],
        "content": (
            "CVEs listed in the CISA Known Exploited Vulnerabilities (KEV) catalog have confirmed active "
            "in-the-wild exploitation. Treat internet-facing KEV matches as P0 emergencies: apply vendor "
            "patches or virtual WAF/IPS mitigations immediately, hunt web/EDR logs for post-exploitation "
            "webshells or reverse shells, and rotate host secrets if exploitation is suspected."
        ),
    },
    {
        "id": "kb_malware_c2_blacklist_18",
        "doc_id": "abusech-otx-vt-ioc-containment",
        "title": "Malware C2, DNSBL Blacklist & Threat-Intel IOC Containment",
        "category": "malware_ioc",
        "source_url": "https://urlhaus.abuse.ch/",
        "tags": [
            "urlhaus", "threatfox", "virustotal", "alienvault_otx", "abuseipdb", "greynoise",
            "dnsbl", "spamhaus", "c2", "botnet", "blacklist", "malware_ioc", "ip_reputation"
        ],
        "content": (
            "If an organization IP, domain, or file hash is flagged by abuse.ch URLhaus/ThreatFox, "
            "VirusTotal, AlienVault OTX, AbuseIPDB, GreyNoise, or Spamhaus DNSBL: inspect the host for "
            "compromised web shells, open mail relays, or botnet beacons; block malicious outbound C2 traffic "
            "at firewall/DNS; remediate root cause; then submit delisting requests to affected blacklists."
        ),
    },
]

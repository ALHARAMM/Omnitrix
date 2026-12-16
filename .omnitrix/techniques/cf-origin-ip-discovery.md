---
title: Cloudflare origin IP discovery methodology
slug: cf-origin-ip-discovery
tags: [cloudflare, origin-ip, recon, bypass, dns]
date_learned: 2026-12-16
triggers:
  - cloudflare origin ip
  - real ip behind cloudflare
  - cf bypass origin
  - cloudflare direct connect
  - origin server discovery
---

## What
Comprehensive methodology for discovering the real origin IP behind Cloudflare,
enabling direct connection to the server and bypassing WAF/DDoS protection entirely.

## Mechanism (why it works)
Cloudflare acts as a reverse proxy. All DNS records point to CF's anycast IPs. If
the origin IP can be found, an attacker can connect directly (via `/etc/hosts` or
curl `--resolve`) bypassing all Cloudflare protections. Origin IPs leak through
historical DNS records, misconfigured subdomains, mail headers, certificate data,
or outbound connections from the server.

## When to use
- Target is behind Cloudflare (check `Server: cloudflare`, `cf-ray` header)
- WAF is blocking injection payloads (403 Forbidden)
- Need to test the origin directly for vulnerabilities CF masks
- Comprehensive recon phase of any CF-protected engagement

## Steps / Commands / Code

### Step 1: Confirm Cloudflare presence
```bash
# Check headers
curl -sI https://target.com | grep -iE 'server:|cf-ray'

# Check nameservers (full zone on CF = harder to bypass)
dig NS target.com +short
# If *.ns.cloudflare.com → entire zone is on CF

# CDN trace endpoint
curl -s https://target.com/cdn-cgi/trace
# Returns: colo=CDG (CF PoP), ip= (YOUR ip, not origin)
```

### Step 2: DNS & subdomain enumeration
```bash
# Subdomain brute force
subfinder -d target.com -silent | sort -u > subs.txt
# Or: amass enum -passive -d target.com

# Resolve all subdomains, look for non-CF IPs
while read sub; do
  ip=$(dig +short "$sub" | head -1)
  # CF ranges: 104.16.0.0/12, 172.64.0.0/13, 173.245.48.0/20, etc.
  echo "$sub → $ip"
done < subs.txt

# Key subdomains that often leak origin:
# mail., smtp., ftp., cpanel., webmail., direct., origin.,
# staging., dev., test., api. (if separate from main)
# monitoring tools: zabbix., grafana., nagios., prometheus.
```

### Step 3: Mail / SPF / DMARC analysis
```bash
# MX records (on-prem mail = origin IP)
dig MX target.com +short

# SPF record (ip4: directive leaks origin)
dig TXT target.com +short | grep spf
# BAD: v=spf1 ip4:203.0.113.42 include:...  → 203.0.113.42 is origin
# GOOD: v=spf1 include:spf.protection.outlook.com -all  → no leak

# DMARC (may reference reporting endpoint)
dig TXT _dmarc.target.com +short

# If app sends emails (signup, password reset), check SMTP headers:
# Received: from origin-hostname (203.0.113.42)
# X-Originating-IP: [203.0.113.42]
```

### Step 4: Historical DNS records
```bash
# SecurityTrails (requires free account)
# https://securitytrails.com/domain/target.com/history/a

# ViewDNS.info
# https://viewdns.info/iphistory/?domain=target.com

# DNSDumpster
# https://dnsdumpster.com/ → search target.com

# Compare old IPs with current — if different, old IP may be the origin
```

### Step 5: Certificate transparency
```bash
# crt.sh — find all certificates issued to the domain
curl -s "https://crt.sh/?q=%25.target.com&output=json" | \
  jq -r '.[].name_value' | sort -u

# Check discovered subdomains for non-CF IPs
# Also search Censys/Shodan for the cert's SHA256 fingerprint
```

### Step 6: Shodan / Censys passive lookup
```bash
# Shodan — search for the HTML title or unique string from the site
shodan search "http.title:\"Target App Name\"" --fields ip_str,port,org

# Censys — search by certificate or HTTP body hash
# censys.io → search SSL cert serial number

# Look for IPs NOT in Cloudflare's ranges serving the same content
```

### Step 7: Outbound connection tricks
```bash
# If the app fetches URLs (webhooks, avatars, link previews):
# 1. Set up a listener: python3 -m http.server 8080
# 2. Submit your IP as a webhook/avatar URL
# 3. Check the connecting IP — it's the origin, not CF

# Collaborator/interactsh for blind outbound:
# Generate payload, inject into any URL-accepting field
# Monitor for DNS/HTTP callbacks — source IP = origin
```

### Step 8: Validate discovered origin IP
```bash
# If you found candidate IP 203.0.113.42:
curl -sk https://203.0.113.42/ -H "Host: target.com"

# Or with /etc/hosts:
echo "203.0.113.42 target.com" >> /etc/hosts
curl -sk https://target.com/

# Compare response to the CF-proxied response
# Match = confirmed origin
```

## Gotchas & detection/OPSEC notes
- **Full-zone CF setups** (all NS on cloudflare.com) are hardest — no subdomain
  will accidentally expose the origin via DNS.
- **Cloud-only mail** (M365, Google Workspace) means no MX origin leak.
- **Clean SPF** (`include:` only, no `ip4:`) means no SPF origin leak.
- When all passive methods fail, outbound connection tricks (Step 7) are the
  strongest remaining vector — but require an input that triggers server-side
  URL fetching.
- Direct connection to the origin may be blocked by origin firewall rules
  (Cloudflare Authenticated Origin Pull, IP allowlisting).
- Shodan/Censys scans are passive; actually connecting to the origin is active
  and may be logged differently than CF-proxied traffic.

## Related
- [[cf-waf-sqli-path-bypass]]
- [[cf-waf-bypass-payloads]]
- [[cf-waf-header-spoof]]

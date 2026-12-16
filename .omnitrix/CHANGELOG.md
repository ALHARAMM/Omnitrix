# Omnitrix Learning Changelog

## 2026-12-16
- **Initial learning capture** from Laravel/Inertia/Cloudflare pentest session
- Added 6 techniques: CF WAF SQLi path bypass, Inertia.js JSON recon, Laravel session auth fingerprinting, HTTP/2 Cloudflare requirement, CORS wildcard on API prefix, OAuth PKCE recon
- Added 1 playbook: Laravel + Inertia.js unauthenticated pentest (full workflow)
- Created `.omnitrix/` structure (INDEX.md, techniques/, agents/, playbooks/)
- **Added 4 Cloudflare bypass techniques**: origin IP discovery methodology, WAF bypass payload catalog (SQLi/XSS/SSTI), header spoofing bypass, WAF filtering behavior map by input location
- **Learning loop pass 2**: added 5 techniques — Burp MCP Collaborator SSRF workflow, Eloquent ORM defense assessment, Laravel CSRF injection barrier, CF double-encoding passthrough, UUID IDOR resistance assessment

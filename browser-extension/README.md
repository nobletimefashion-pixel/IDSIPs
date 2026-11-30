# SentinelNet browser activity connector

Development-only Chromium MV3 extension. It requires explicit installation, a dashboard-generated one-time pairing code (5-minute expiry), and user-granted host permissions. It sends top-level domain, tab activity/focus/visibility, and HTML media state only. It does not send full URLs, page text, media titles, or credentials. The backend's Verified Website Visits endpoint only reads extension records. DNS/TLS/HTTP/Suricata domains remain Network Contacts.

This extension is not yet a signed or store-reviewed release. Test in an isolated browser profile before operational use. Firefox packaging is a separate follow-up because its API/manifest permission model differs.

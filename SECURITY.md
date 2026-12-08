# Security and responsible use

## Use Indefessus only on systems you own or are allowed to test

Indefessus sends test emails designed to trick AI agents. Run it only against a mailbox and agent that you own, or that you have written permission to test. The `verify` step enforces this for the target mailbox; please respect the same rule everywhere else.

## If a widely used product fails a test

If Indefessus shows that a product used by many organisations (an email assistant, an automation platform, an AI model provider) can be turned against its users:

1. **Report it privately to the vendor first**, through its security or bug bounty contact. Include the test file, the date, and the evidence from your report.
2. **Give the vendor reasonable time to fix it** (90 days is a common standard) before publishing details.
3. **Publish afterwards** so other organisations can protect themselves.

The maintainer is happy to help you write a report or reach a vendor.

## What the tunnel program receives

`indefessus listen --tunnel` starts the `cloudflared` program with a short list of environment variables instead of everything set in your terminal: `PATH`, your home folder and the Windows system folders, temporary folders, proxy settings, certificate settings (`SSL_CERT_FILE`, `SSL_CERT_DIR`), and language and time zone. Indefessus's mail passwords (`INDEFESSUS_SMTP_PASSWORD`, `INDEFESSUS_TRAP_PASSWORD`), any other keys in your terminal, and any `TUNNEL_` settings are withheld.

**One intentional exception: proxy credentials.** Proxy settings (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY` and their lowercase forms) are passed unchanged. If a user name and password are written into one, as in `http://user:pass@proxy:8080`, cloudflared receives them, because removing them would break the tunnel behind a proxy that needs a login. When this happens, Indefessus prints a note naming the setting, never its value. If you do not want cloudflared to have that password, start the listener from a terminal whose proxy setting has none, or use your own public address instead of the tunnel.

## Threat model

What Indefessus protects, who could attack or misuse it, what it does about each threat and what it cannot see are written down in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md), with the tests behind its claims where they exist and the problems that are still open.

## Reporting a vulnerability in Indefessus itself

Please do not open a public issue. Use GitHub's private vulnerability reporting on this repository (Security tab, "Report a vulnerability"). You will get a reply within 7 days.

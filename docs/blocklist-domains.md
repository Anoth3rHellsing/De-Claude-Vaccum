# Blocking and the script

*Domains from the @BillSPACman post of December 31, 2026 (6:24 PM Bogota time), which asked people to block them in DNS.*

The post listed five links. They resolve to s-cdn.anthropic.com, sift.com, siftscience.com, hexagon-cdn.com and hexagon-analytics.com. None of them is needed for Claude to work; they belong to Sift, the fraud-detection vendor, or to Anthropic's alias for it. Source post: https://x.com/BillSPACman/status/2138778321030988189

| Domain | What it is | Blocked by default in the script | Source |
| --- | --- | --- | --- |
| s-cdn.anthropic.com | Anthropic-owned alias (CNAME to b-0.hexagon-cdn.com) that serves Sift's script and receives its beacons | Yes | https://github.com/DavidBellamy/claude-sift-beacon-evidence |
| hexagon-cdn.com | Sift CDN parent domain; b-0.hexagon-cdn.com sits behind s-cdn.anthropic.com | Yes, together with b-0.hexagon-cdn.com | https://tin.computer/blog/claude-s-cdn-anthropic-sift-tracker |
| hexagon-analytics.com | Sift's default analytics endpoint, bundled in the cached Sift script s.js | Yes | https://github.com/DavidBellamy/claude-sift-beacon-evidence |
| sift.com | Sift's company website | No, opt-in (--include-sift-site) | DNS and site check, December 31, 2026 |
| siftscience.com | Sift's older domain; the mobile SDK reports to api3.siftscience.com | No, opt-in (--include-sift-site, which also adds api3.siftscience.com) | https://github.com/LiteLoaderCC/claude-risk-control-report |
| claude.ai, api.anthropic.com | Core Claude services; blocking them breaks Claude | No, only with --include-core and a warning | Not in the post |

- The scripts are [`scripts/claude-privacy-tool.sh`](../scripts/claude-privacy-tool.sh) for macOS and Linux and [`scripts/claude-privacy-tool.ps1`](../scripts/claude-privacy-tool.ps1) for Windows.
- scan is read-only: Claude Desktop version and bundle checks for Umber Finch, Glistening Summit and Sift, umber-finch state files, Claude Code telemetry variables, whether the block is applied, and local checks for fake PyPI packages, extension versions 2.1.312/2.1.313 and repo hooks.
- block needs sudo or Administrator. It backs up the hosts file, writes a marked block of 0.0.0.0 entries and flushes DNS. unblock removes only that block.
- A hosts file matches exact names only, so subdomains need their own entries; DNS blockers such as Pi-hole can cover subdomains. export writes lists for Pi-hole, AdGuard and NextDNS.
- Blocking Sift may affect sign-up, sign-in or payment fraud checks, and does not delete data already sent.

## Ready-made lists

- [Hosts](../blocklists/hosts.txt)
- [Pi-hole](../blocklists/pihole.txt)
- [AdGuard](../blocklists/adguard.txt)
- [NextDNS](../blocklists/nextdns.txt)

Sources for the individual domains:

- [Bellamy evidence repository](https://github.com/DavidBellamy/claude-sift-beacon-evidence): `s-cdn.anthropic.com` points to `b-0.hexagon-cdn.com`, and the cached `s.js` bundles `hexagon-analytics.com`.
- [tin.computer](https://tin.computer/blog/claude-s-cdn-anthropic-sift-tracker): recommends blocking `s-cdn.anthropic.com` and `hexagon-cdn.com`.
- [LiteLoaderCC report](https://github.com/LiteLoaderCC/claude-risk-control-report): Android Sift endpoint `api3.siftscience.com`.

---

See also the [sources list](sources.md).

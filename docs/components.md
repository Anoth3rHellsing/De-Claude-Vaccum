# Components, detection and removal

[Extended scanner v1.2.0 · Escáner ampliado](extended.md) — The historical research below is separate from local observations. / Esta investigación histórica es independiente de los hallazgos locales.

## Summary

The components behind the “Anthropic spyware” discussion are anti-fraud and telemetry code inside Anthropic’s own apps, not outside malware. Umber Finch was a hidden, encrypted device check in Claude Desktop that Anthropic says was a fraud-prevention test on fewer than 10% of personal accounts; it has been switched off and removed. Sift is a third-party fraud-detection company that Anthropic lists as a supplier: its script still runs in current Claude Desktop builds, and researchers showed it sends device fingerprints and the account ID, and Anthropic later confirmed it had unintentionally sent chat, project and artifact titles to Sift.

- Confirmed: Umber Finch was in Claude Desktop from December 15, 2026, inspected the device, and is gone from 20.3155.2 and the other fixed builds.
- Confirmed: Sift’s script loads from s-cdn.anthropic.com, which points to Sift’s servers, and sends a fingerprint beacon; Anthropic confirmed titles were sent to Sift by mistake.
- Confirmed in code only: Glistening Summit, a second Anthropic browser-report check, present but switched off in 20.3155.2 and gone from 20.10192.x.
- Not shown: that Umber Finch caused bans, that Glistening Summit sent reports, or that message bodies went to Sift.

## Anthropic-made and Anthropic-integrated components

*Status as of December 31, 2026, per the cited sources.*

| Component | Made by | Where found | Sent to | Status | Evidence |
| --- | --- | --- | --- | --- | --- |
| Umber Finch | Anthropic | Claude Desktop builds from Dec 15 to 27, 2026 (19.28495.1, 19.39161.7, 19.56994.1, 20.3155.1) | Anthropic: /api/organizations/{org}/device_check_token | Off since Dec 27; removed in 20.3155.2, 19.39161.8 and 20.9373.0+ | Confirmed by code, capture and Anthropic |
| Glistening Summit | Anthropic | Claude Desktop bundled web code (ion-dist.asar); still in 20.3155.2 | device_check_token via a browser_report flow | Gone from 20.10192.x; Anthropic has not commented | Code confirmed; a sent report was not shown |
| Sift (Sift Science) | Third-party fraud vendor, integrated by Anthropic | Claude Desktop (still in 20.10192.1 and 20.10767.0), claude.ai in browsers, Android and iOS apps | s-cdn.anthropic.com (CNAME to b-0.hexagon-cdn.com); mobile: api3.siftscience.com | Anthropic says it is fixing the title sharing; restart Claude Desktop | Confirmed by cache file, live captures and script analysis |
| Desktop telemetry and crash reporting | Anthropic, Datadog and Sentry | Claude Desktop | Anthropic /api/event_logging/v2/batch, Datadog, Sentry | Present; statistics choice stops usage events | Confirmed by static analysis and audits |
| Ad pixels and ad IDs | Anthropic and ad platforms | Claude Desktop sign-in page | Google Ads, DoubleClick and other ad services | Marketing choice inside the app | Confirmed by Kaamel audit (October 2026) |
| Claude Code telemetry | Anthropic | Claude Code CLI and IDE extensions | api.anthropic.com/api/event_logging/v2/batch | Present; can be turned off with environment variables | Confirmed by code and capture |
| Mobile device checks and SDKs | Anthropic, Sift, Datadog, Sentry, Statsig, Firebase | Claude for Android 1.261218.19, Claude for iOS 1.261023.20 | Anthropic device_check_token and event logging; api3.siftscience.com | Anthropic says the similar mobile test is off; removal updates were upcoming | Static analysis only; no live capture |

## Umber Finch

| Property | Details |
| --- | --- |
| What it is | An encrypted file, resources/umber-finch.bin, holding a WebAssembly program that inspects the computer after sign-in once Anthropic’s server sends a key |
| Versions | Claude Desktop builds from December 15, 2026: 19.28495.1, 19.39161.4 (191,337 bytes), 19.39161.7, 19.56994.1 and 20.3155.1 (255,597 bytes). Not in 19.9903.1 (December 11). |
| Discovered by | LiteLoaderCC (author WJZ-P / SuperWJZ), which published the teardown; X users such as @shew16888h pointed to umber-finch in app.asar on December 24 |
| Still present? | No. Removed in stable 20.3155.2, latest channel 20.9373.0+ and staggered channel 19.39161.8+ |

### How it worked and what it collected

- About 30 seconds after sign-in the app posted to /api/organizations/{org}/device_check_token; the reply carried a challenge, a list of requested checks and a grant whose first 32 bytes are the AES-256-GCM key.
- It ran only for first-party signed-in accounts, behind remote flag 4002574122; third-party and API-key setups skipped it.
- In an offline test the module made 153 native system queries and built a 136-field report; in one live capture the server asked for 26 checks. The offline report shows what it can ask, not what a real session sent.
- Offline test queries covered MachineGuid, ProductId, TPM public keys, Secure Boot, BitLocker, Defender status, activation, VM and hook-tool signatures (Frida, MinHook, Sandboxie, Proxifier), listening ports, hosts-file changes, loaded modules, usernames and environment variables.
- It counted key and mouse events in the app window for five seconds without recording which keys or where the mouse was.
- A listening port 7890 was labeled as the Clash proxy in the test.

### Anthropic’s response

- Help Center: the test ran December 15 to 27 on fewer than 10% of Free, Pro, Max and Ultra accounts using Claude Desktop; not Team, Enterprise, API accounts or Claude Code in the terminal; it did not read chats; collected data is being deleted.
- Anthropic says the code was broader than the test required and could have allowed access to data it did not collect.
- Addy Osmani of Anthropic confirmed the test on X on December 27 and later apologized that the check should have been more transparent.
- Anthropic says an umber-finch file on disk does not prove the check ran, because it was written when the app asked the server for permission.
- A proposed class action was filed December 30, 2026 in the Northern District of California; its allegations are unproven.

### Detection

- Check the Claude Desktop version and compare it with the fixed versions for your release channel. Note that 19.56994.1 is numerically higher than 19.39161.8 but still contained Umber Finch.
- macOS bundle: grep -c umber-finch /Applications/Claude.app/Contents/Resources/app.asar (6 in 20.3155.1, 0 after removal).
- State files: umber-finch.json (asked the server), umber-finch-2.json (macOS, server unlocked the check), umber-finch-3.json (report accepted).
- macOS: ls -l ~/Library/Application\ Support/Claude | grep umber
- Windows: Get-ChildItem "$env:APPDATA\Claude", "$env:LOCALAPPDATA\Claude-Data" -Filter "umber-finch*"; also the Claude folder under %LOCALAPPDATA%\Packages.
- Linux: ls ~/.config/Claude/umber-finch*
- Network: look for POST requests to /api/organizations/.../device_check_token in proxy logs from December 15 to 27.

Sources: https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude, https://enjoy.dev/blog/claude-desktop-umber-finch/, https://github.com/LiteLoaderCC/claude-risk-control-report, https://x.com/shew16888h/status/2136023814173823159, https://x.com/murata187/status/2138057428088295476, https://x.com/addyosmani/status/2137276318526148657, https://x.com/RyanYanBuilds/status/2138485303111561525, https://www.theguardian.com/technology/2026/dec/29/anthropic-fraud-prevention-test-ai-users-data-scan

## Glistening Summit

| Property | Details |
| --- | --- |
| What it is | An Anthropic browser-report check in the web code bundled with Claude Desktop; a code comment calls it an “Anti-fraud control for claude.ai sign-in” |
| Versions | Present in 19.9903.1 (December 11), before Umber Finch; present but switched off in the shipped copy of 20.3155.2 |
| Discovered by | Reported on Reddit and X after Umber Finch was removed; analyzed by LiteLoaderCC and Enjoy |
| Still present? | Gone from 20.10192.0, 20.10192.1 and 20.10767.0 |

- Lives in ion-dist.asar, not app.asar; entry flag cai_glistening_summit and component SendBrowserReport.
- Collects about 23 browser and device attributes, including WebGL and canvas fingerprints.
- Reuses device_check_token through a browser_report flow.
- Some traces suggest it started on some machines, but nobody has shown a report being sent.
- Anthropic has not explained it.

Detection: grep -c cai_glistening_summit on ion-dist.asar (macOS: /Applications/Claude.app/Contents/Resources/ion-dist.asar). Removal: update to 20.10192.1 or later. Sources: https://enjoy.dev/blog/claude-desktop-umber-finch/, https://github.com/LiteLoaderCC/claude-risk-control-report, https://x.com/SamRoseBaum/status/2137943044980920697

## Sift

| Property | Details |
| --- | --- |
| What it is | Sift (Sift Science), a fraud-detection company. Its browser script is loaded by Claude’s pages. It is not an Anthropic-written module, but Anthropic integrated it and serves it from its own domain. |
| Where | Claude Desktop (still configured in 20.10192.1 and 20.10767.0), claude.ai in a browser, the Android app and the iOS app |
| Disclosed? | Listed on Anthropic’s Trust Center supplier list for fraud and abuse detection on all products except Claude for Government; not named in the privacy policy. The __ssid cookie is listed as “Security”. |
| Still present? | Yes. Updating removes Umber Finch and Glistening Summit but not Sift. |

### What it sends

- The page loads a script from s-cdn.anthropic.com (s.js / js/s-122.js); s-cdn.anthropic.com is a CNAME to b-0.hexagon-cdn.com, and the certificate names Sift Science, Inc.
- Config in ion-dist.asar: siftBeaconKey "99dfa2e716", siftCdnHost "s-cdn.anthropic.com", and remote switch sift_browser_script_kill_switch.
- It reports with a 1×1 GIF request to https://<tracker>/images/<random>.gif with the fields in the URL.
- LiteLoaderCC capture on macOS 20.10192.1, December 30: 77 parameters on the login page and 79 after sign-in, when the account UUID (ui) is added.
- Fields include device UUID uu from the __ssid cookie, session hash, CPU threads, memory, screen, and canvas, audio, WebGL, math, plugin and MIME hashes, plus ad-blocker and private-window checks.
- David Bellamy published a cached macOS request from September 11, 2026, 3:46 PM Bogota time, for 497750.gif from s-cdn.anthropic.com with 79 parameters, including t = “B12 and pins and needles relief - Claude”, the chat URL (u) and account/session IDs; message bodies were not included.
- Sulat reproduced it with the test title “Planning a tortoise birthday party” and 78 fields; the title was sent, a fake message was not. Claude blanks the URL parameters q and returnTo but not the title, which is the chat name.
- Kaamel (October 30, 2026) found the script ran at most launches, before sign-in, still sent the account ID after opting out of tracking in the app, and was not stopped by an EU IP. It noted the request carries the page address and title.
- Sulat found no microphone, camera, keyboard or mouse reading in the script.

### Confirmed versus alleged

- Confirmed: Sift is integrated, served through an Anthropic subdomain, and sends fingerprint fields and the account ID.
- Supported by one published cache file plus reproduction: chat titles reached Sift.
- Not shown: message bodies going to Sift.
- Anthropic confirmed on December 31, 2026 (9:24 PM Bogota time) that it unintentionally sent chat, project and artifact titles to Sift, and said full conversations were not shared.

### Detection and limiting

- Search ion-dist.asar for siftCdnHost or siftBeaconKey.
- In DNS, proxy or browser network logs, look for s-cdn.anthropic.com and its /images/*.gif requests.
- No user setting to turn Sift off was found; the script is gated by the remote switch sift_browser_script_kill_switch.
- Blocking s-cdn.anthropic.com in hosts or a firewall would stop the script, but this is not an Anthropic-supported setting and its effect on sign-in or fraud checks has not been tested in these sources.
- Avoid third-party patchers that rewrite checks or send false answers: they modify the app and may breach Anthropic’s terms.

Sources: https://github.com/LiteLoaderCC/claude-risk-control-report, https://hol.org/blog/claude-desktop-sift-chat-titles, https://news.sulat.com/2026/12/31/claude-chat-titles-sift/, https://pasqualepillitteri.it/en/news/50976/claude-desktop-sends-your-account-id-to-sift-and-one-user, https://www.kaamel.com/blog/en-claude-desktop-privacy-audit/, https://enjoy.dev/blog/claude-desktop-umber-finch/, https://x.com/doppenhe/status/2138676212700733445

## Other telemetry and analytics

LiteLoaderCC counted five reporting paths in macOS Claude Desktop 19.39161.7 besides the device checks.

| Path | What it carries | User control |
| --- | --- | --- |
| Usage events to /api/event_logging/v2/batch | Account/org UUID, install ID, CPU model, RAM, OS version, process usage | Statistics cookie choice |
| Datadog browser monitoring | Page timing and errors; replay sample rate 0 | Statistics choice or browser GPC |
| Anonymous failure rows to the same endpoint | A few fixed failures, user ID “anonymous” | No switch found |
| Sentry errors and crashes | Error text and stack, install ID, locale, resolution, CPU/GPU; possibly an unredacted memory snapshot on crash | No UI switch found |
| Device check device_check_token | Hardware, runtime, environment and attestation data | No personal switch |

- The install ID ant-did is a random UUID in userData/ant-did; it is install_id in telemetry and user.id in Sentry.
- anthropic-client-* headers report platform, app id, version, memory bucket, RAM and OS version.
- Kaamel also found Segment, Meta and Google ad IDs, ad pixels, a Stripe fingerprint on billing and Intercom. The analytics switch stopped Datadog browser monitoring but not Anthropic’s event log.
- Bundled web code suggested autocomplete may send input after three characters; this is bundled-code evidence, not a live capture.

For managed third-party deployments, Anthropic documents the keys disableEssentialTelemetry and disableNonessentialTelemetry. Sources: https://github.com/LiteLoaderCC/claude-risk-control-report, https://www.kaamel.com/blog/en-claude-desktop-privacy-audit/, https://claude.com/docs/third-party/claude-desktop/telemetry

## Claude Code telemetry

- No Umber Finch, Glistening Summit or Sift was found in Claude Code; Enjoy searched 2.1.358 for Mac on December 30.
- Model requests carry metadata.user_id with device_id, account_uuid and session_id, plus the working directory and Git context; telemetry switches do not remove these.
- First-party events go to https://api.anthropic.com/api/event_logging/v2/batch with device_id, process stats, environment, CLI flags, and terminal, IDE and CI detection. One startup batch on 2.1.358 held 102 events.
- Setting ANTHROPIC_BASE_URL to a gateway does not stop telemetry to api.anthropic.com.

~~~json
{
  "env": {
    "DISABLE_TELEMETRY": "1",
    "DISABLE_ERROR_REPORTING": "1"
  }
}
~~~

- DISABLE_TELEMETRY=1 (or DO_NOT_TRACK) turns off first-party events, Datadog events and usage metrics.
- DISABLE_ERROR_REPORTING=1 turns off error reports.
- CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 turns off both plus auto-updates, release notes, bootstrap and /feedback.
- Set them in the shell or in the env block of ~/.claude/settings.json. Any non-empty value, including 0, counts as set.
- None of these removes the device ID, path or email from model requests.

Sources: https://ccdeck.dev/claude-code-telemetry/, https://github.com/LiteLoaderCC/claude-risk-control-report, https://enjoy.dev/blog/claude-desktop-umber-finch/

## Mobile apps

- Anthropic says the iOS and Android apps included code related to a similar test, now off, and that upcoming mobile updates remove it.
- Android 1.261218.19 (static analysis by LiteLoaderCC): Sift sends the raw Android ID as installation_id to api3.siftscience.com/v3/accounts/{account}/mobile_events, plus device, carrier, SIM, local IPs, root traces and battery state; events flow when logged out too. No personal switch; the organization setting third_party_analytics can turn it off.
- Android: Anthropic’s own device check uses organizations/{organization}/device_check_token and an encrypted assets/tables.bin (59,851 bytes) decrypted with a server grant, plus AndroidKeyStore attestation and Play Integrity. It reports Android ID hash, VPN/proxy, root/emulator/debug state and hardware overview.
- Android SDKs seen: Datadog, Sentry, Statsig/Firebase dependencies, and Plaid when linking a bank; incognito chat does not stop telemetry.
- iOS 1.261023.20 (static analysis by RootSir): Sift Science embedded, with a persistent Keychain ID and the IDFV, reporting to api3.siftscience.com/mobile_events; Datadog carrier info; Sentry Session Replay module present, enabled by the server; App Attest and DeviceCheck.
- These are static findings; neither analysis captured live mobile traffic.

Sources: https://github.com/LiteLoaderCC/claude-risk-control-report, https://github.com/RootSir/claude-ios-privacy-analysis, https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude

## Detection and removal by OS

*Run read-only checks first. Back up local sessions and MCP config before deleting data folders.*

### Windows

1. Check the version in About Claude. Umber Finch is removed in 20.3155.2 (stable), 20.9373.0+ (latest) and 19.39161.8+ (staggered); Glistening Summit is gone from 20.10192.1. Sift remains in later builds.
2. State files: Get-ChildItem "$env:APPDATA\Claude", "$env:LOCALAPPDATA\Claude-Data" -Filter "umber-finch*"; also check the Claude folder under %LOCALAPPDATA%\Packages.
3. Bundles: search app.asar for umber-finch and ion-dist.asar for cai_glistening_summit, siftCdnHost and siftBeaconKey.
4. Network: look for s-cdn.anthropic.com and device_check_token requests in DNS or proxy logs.
5. Processes: Claude.exe while the app runs.
6. Update from inside the app. To uninstall: Settings > Apps > Installed apps > Claude > Uninstall, or winget uninstall --id Anthropic.Claude. Leftovers: %APPDATA%\Claude (config, sessions, web storage), %LOCALAPPDATA%\Claude (logs), %LOCALAPPDATA%\AnthropicClaude (program folder), and MSIX data under %LOCALAPPDATA%\Packages\Claude_pzs8sxrjxfjjc\LocalCache\.

### macOS

1. Check the version in About Claude, against the same fixed versions.
2. State files: ls -l ~/Library/Application\ Support/Claude | grep umber
3. Bundles: grep -c umber-finch /Applications/Claude.app/Contents/Resources/app.asar and grep -c cai_glistening_summit /Applications/Claude.app/Contents/Resources/ion-dist.asar; search ion-dist.asar for siftCdnHost.
4. Network: look for s-cdn.anthropic.com in network or proxy logs.
5. Update from inside the app. To uninstall, quit Claude and remove /Applications/Claude.app, then ~/Library/Application Support/Claude and Claude-3p, ~/Library/HTTPStorages/com.anthropic.claudefordesktop, caches for com.anthropic.claudefordesktop and its ShipIt updater, ~/Library/Preferences/com.anthropic.claudefordesktop.plist and ~/Library/Logs/Claude.

### Linux

1. Check the version: dpkg -l claude-desktop.
2. State files: ls ~/.config/Claude/umber-finch*
3. Update: sudo apt update && sudo apt upgrade.
4. Uninstall: sudo apt remove claude-desktop, which also removes the repository entry and signing key it registered; if you added the repository yourself, remove /etc/apt/sources.list.d/claude-desktop.list. Then remove ~/.config/Claude if you want local data gone.

### Claude Code and phones

- Claude Code: set DISABLE_TELEMETRY=1 and DISABLE_ERROR_REPORTING=1, or CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1.
- Claude Code removal: npm uninstall -g @anthropic-ai/claude-code, or remove the native binary at ~/.local/bin/claude and ~/.local/share/claude; leftovers are ~/.claude, ~/.claude.json and ~/.cache/claude (Windows: %USERPROFILE%\.claude).
- Phones: install the latest Claude app update; Anthropic said upcoming mobile updates would remove the related test code.

> **Limits:** Removing files from disk does not delete data already sent. Blocking Sift or patching the app is unsupported. No launch agent, background service or registry key specific to Umber Finch or Sift was documented by the sources reviewed; both run inside the Claude app.

---

See also the [sources list](sources.md).

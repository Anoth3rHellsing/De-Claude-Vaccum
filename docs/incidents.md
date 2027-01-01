# Incidents

*How the Umber Finch and Sift stories unfolded. All times are Bogota time (UTC-5), converted from UTC timestamps on X, Hacker News and articles.*

Two separate privacy incidents hit Anthropic in the last week of December 2026. The first was Umber Finch, a hidden device check Anthropic built into Claude Desktop, followed by reports of a second check called Glistening Summit. The second was Sift, a third-party fraud-detection vendor that received chat titles. On the evening of December 31, Anthropic’s head of engineering apologized for both and said the company had been “too slow in our communication.”

| Incident | What happened | Who surfaced it | Anthropic’s answer | Where it stands |
| --- | --- | --- | --- | --- |
| Umber Finch | Hidden, server-unlocked device check in Claude Desktop, Dec 15–27, 2026 | LiteLoaderCC teardown; early X thread by @shew16888h (Dec 24); viral thread by @WildVariable01 (Dec 26) | Fraud-prevention test on fewer than 10% of personal accounts; code broader than needed; data being deleted | Off and removed in 20.3155.2 and other fixed builds; proposed class action filed Dec 30 |
| Glistening Summit | Second Anthropic browser-report check found in the build that removed Umber Finch | X replies on Dec 28; Reddit threads on Dec 29 | No statement found | Gone from 20.10192.1 (Dec 29); whether it sent reports was never shown |
| Sift | Third-party fraud script served from s-cdn.anthropic.com; chat titles reached Sift | Kaamel audit (Oct 30); Reddit analysis (Dec 29); David Bellamy’s cache evidence (Dec 30) | Confirmed titles, page addresses and some mobile location were sent “unintentionally”; Sift to delete the data | Fix rolling out; users asked to restart Claude Desktop |

## Incident 1: Umber Finch

### Timeline

| When (Bogota) | Event | Source |
| --- | --- | --- |
| Dec 15 | Anthropic’s fraud-prevention test begins in Claude Desktop. | https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude |
| Dec 24, 3:57 AM | @shew16888h posts that reversing Claude Desktop 19.56994.1’s app.asar revealed a module called umber-finch that describes itself as “Anti-fraud code that belongs to Anthropic”. | https://x.com/shew16888h/status/2136023404310655205 |
| Dec 26 | LiteLoaderCC publishes its teardown of the encrypted umber-finch.bin. | https://enjoy.dev/blog/claude-desktop-umber-finch/ |
| Dec 26, 10:32 PM | @WildVariable01 posts a Chinese-language thread listing 128 items the device check and Claude Code can collect. It later reached about 5.3 million views, 28,136 likes and 4,366 reposts. | https://x.com/WildVariable01/status/2137028909870858703 |
| Dec 27, 1:22 PM | @bobopig57’s English summary spreads the story (about 309,000 views, 2,813 likes). | https://x.com/bobopig57/status/2137252920085344457 |
| Dec 27, 2:55 PM | Addy Osmani of Anthropic replies under the WildVariable thread: “This was a test on some Claude Desktop accounts to help us catch account farms and people who resell access to Claude, which is against our policy. It didn’t read your chats and we’ve turned off the test.” (about 7.4 million views) | https://x.com/addyosmani/status/2137276318526148657 |
| Dec 27, 10:06 PM | WildVariable says the Mac build ships the same Umber Finch module with the same SHA-256, plus Apple DeviceCheck and App Attest. | https://x.com/WildVariable01/status/2137384728508445132 |
| Dec 27, 10:00 PM (HN) | LiteLoaderCC’s Windows analysis is submitted to Hacker News. | https://news.ycombinator.com/item?id=51081082 |
| Dec 28 | Fixed builds 20.3155.2 (stable) and 19.39161.8 (staggered) are published without umber-finch. | https://enjoy.dev/blog/claude-desktop-umber-finch/ |
| Dec 28, 3:36 PM (HN) | A community checker, “Check if Claude Desktop’s hidden device check ran on your computer”, reaches 1,156 points and 396 comments. | https://news.ycombinator.com/item?id=51093851 |
| Dec 28, 8:10 PM | Osmani posts “An update on the anti-fraud device check we tested in the Claude Desktop app”. | https://x.com/addyosmani/status/2137717905844519226 |
| Dec 29, 12:27 AM | Osmani apologizes: “This system fingerprinting check in the Claude apps is something we should have been way more transparent about and the code was broader than it needed to be. That wasn’t okay at all, whatever our reasons were.” (about 6.1 million views) | https://x.com/addyosmani/status/2137782466043654191 |
| Dec 29, 6:11 AM | The Verge reports the removal. | https://www.theverge.com/ai-artificial-intelligence/1063167/anthropic-claude-umber-finch-module-device-scanner |
| Dec 29 | The Guardian covers the story; Anthropic’s Help Center article explains the test. | https://www.theguardian.com/technology/2026/dec/29/anthropic-fraud-prevention-test-ai-users-data-scan |
| Dec 30 | Hall Attorneys and Cutter Law file Boswell et al. v. Anthropic, PBC, No. 3:26-cv-17205, in the Northern District of California. | https://www.hallattorneys.com/news/anthropic-class-action |

### Who found it and how

- LiteLoaderCC (developer WJZ-P, credited on X as @WJZ1427521) published the teardown. Its report says it started from Windows Claude Desktop after sign-in, saw a POST to /api/organizations/{org}/device_check_token, and decrypted resources/umber-finch.bin with the key in the server’s reply.
- @shew16888h wrote on December 24 that they reversed app.asar of 19.56994.1 after their Claude account was banned, and named the sendUmberFinch function and remote flag 4002574122.
- The Verge credits “Chinese developer WildVariable”, whose thread brought the findings to a large English-speaking audience.
- WildVariable later thanked “the developers who first dug this out and open-sourced it, especially @WJZ1427521”.

### Community reaction and coverage

- Chinese-language posts on December 26–27 described the author as a Linux.do user who had two accounts banned and reverse-engineered the client in response.
- Replies under the original thread were largely hostile, with calls for lawsuits and demands for proof that collected data was deleted.
- Hacker News carried the checker tool (1,156 points), The Verge article (665 points) and later threads.
- Media: The Verge, The Guardian, the Indian Express and Tom’s Hardware.
- @0xSero posted on December 29 that “Thousands of people have sent GDPR takedown notices”; this is his claim and was not independently verified.

### Anthropic’s response

- Help Center: “We've updated Claude Desktop to remove a recent fraud prevention test we ran across fewer than 10% of Free, Pro, Max, and Ultra accounts.”
- Help Center: “this code was broader than the test required, and could have allowed for access to data that we did not collect. We will find ways to be more transparent with users when conducting similar tests in the future.”
- Help Center: the test ran December 15 to 27, never on Team, Enterprise or API accounts or Claude Code in the terminal, and did not read chats, documents or typed text.
- Help Center: having an Umber Finch file “does not mean that the device check ran or that any data was collected.”
- Osmani on December 27, 9:38 PM: “I was not involved in the set of changes here being made, but did push for them to be turned off as soon as I learned about them today.”

### Aftermath

- Proposed class action Boswell et al. v. Anthropic, PBC, filed December 30, 2026. It alleges Umber Finch arrived through routine updates without notice, that customers had no setting to refuse it, and that the data could link the same computer across accounts. Eleven claims are pleaded; the allegations are not court findings and no class has been certified.
- Bans: posts link the discovery to account bans, but no source reviewed shows that Umber Finch reports caused specific bans.
- No regulator action was found in the sources reviewed.

### Confirmed, alleged, debunked

- Confirmed: the module existed, was server-unlocked, and could query a wide range of device data; Anthropic confirmed the test and its removal.
- Alleged: that it was “spyware” or a “trojan”; Anthropic says it was an anti-fraud test. That it caused bans.
- Corrected: “176 fields” in some posts versus 136 report fields in LiteLoaderCC’s offline run; the offline run shows capability, not what was sent.

### Open questions

- Whether all collected data has been deleted, beyond Anthropic’s statement that it is being deleted.
- Why the code could access more than the test required.

## Incident 2: Glistening Summit

### Timeline

| When (Bogota) | Event | Source |
| --- | --- | --- |
| Dec 28, 7:18 PM | @32Vii23 replies that Anthropic “deleted it 11 hours ago and replaced it with another one called Glistening Summit”. | https://x.com/32Vii23/status/2137704699377909930 |
| Dec 28, 8:36 PM | The same user asks Osmani: “ok now what about "Glistening Summit"?” | https://x.com/32Vii23/status/2137724510832885869 |
| Dec 29, 10:18 AM (HN) | Reddit thread “What is "Glistening Summit"? Evidence of more fingerprinting inside Claude?” reaches 267 points. | https://news.ycombinator.com/item?id=51104907 |
| Dec 29, 6:53 PM | @omeragoldberg: “Glistening Summit's wires into Umber Finch’s exact reporting endpoint”; notes the removal notice does not mention it. | https://x.com/omeragoldberg/status/2138060766632984957 |
| Dec 29 | 20.10192.1 is published without Glistening Summit. | https://enjoy.dev/blog/claude-desktop-umber-finch/ |
| Dec 29, 9:13 PM | @gocacheme says that after seeing the Reddit post they checked 20.3155.2 on their Mac (about 59,000 views). | https://x.com/gocacheme/status/2138095993614954539 |
| Dec 30, 8:14 PM (HN) | Reddit thread “Anthropic replaced the spyware Umber Finch with another: Glistening Summit” reaches 605 points. | https://news.ycombinator.com/item?id=51127182 |

- Not a replacement: Sulat found the name in a December 1 build and Enjoy in 19.9903.1 from December 11, before Umber Finch arrived on December 15.
- Enjoy: it seems to have started on some computers, but nobody has shown a report being sent.
- Anthropic has not commented on Glistening Summit in any source reviewed.
- Open question: what it collected in practice and whether it ever reported.

## Incident 3: Sift

### Timeline

| When (Bogota) | Event | Source |
| --- | --- | --- |
| Jun 2024 | Start of the period in which Anthropic says titles were shared with Sift from Claude on the web and Claude Desktop. | https://support.claude.com/en/articles/19350237-chat-titles-and-location-data-erroneously-shared-with-our-fraud-prevention-provider |
| Sep 11, 3:46 PM | Time of the cached Sift beacon that David Bellamy later published, carrying the title “B12 and pins and needles relief - Claude”. | https://github.com/DavidBellamy/claude-sift-beacon-evidence |
| Oct 30 | Kaamel’s privacy audit reports the Sift script running at most launches, before sign-in. | https://www.kaamel.com/blog/en-claude-desktop-privacy-audit/ |
| Dec 12, 8:17 AM | Chinese-language X post describes Sift in the reversed Claude iOS app, including a Keychain device ID. | https://x.com/imocone/status/2131740105299648735 |
| Dec 29 | Reddit analysis of 20.3155.2 reports Sift and Glistening Summit still present after Umber Finch’s removal. | https://explainx.ai/blog/claude-desktop-sift-glistening-summit-fingerprinting-after-umber-finch-claimed-vs-verified-december-2026 |
| Dec 30, 4:48 PM | French post by @Parlons_Cyber on Sift and Glistening Summit (about 44,000 views). | https://x.com/Parlons_Cyber/status/2138210497618960430 |
| Dec 30, 9:12 PM | David Bellamy posts that he found Sift “disguised under an anthropic domain” and that Sift received “the plaintext titles of my private conversations”. Later about 3.5 million views, 29,172 likes and 5,106 reposts. | https://x.com/DavidRBellamy/status/2138458339247833340 |
| Dec 30, 11:41 PM | Bellamy posts his GitHub evidence repo. | https://x.com/DavidRBellamy/status/2138495842478657803 |
| Dec 31, 3:50 AM (HN) | “Claude Sift Beacon Evidence” submitted to Hacker News; a later submission reached 727 points and 579 comments. | https://news.ycombinator.com/item?id=51134890 |
| Dec 31 | Sulat reproduces the title in a test; The Next Web covers the story. | https://news.sulat.com/2026/12/31/claude-chat-titles-sift/ |
| Dec 31, 9:24 PM | Anthropic posts an apology from head of engineering Rahul Patil and links Help Center articles on “the two incidents”. | https://x.com/AnthropicAI/status/2138823724597948788 |
| Dec 31, 9:44 PM | Bellamy replies: “An official (-ish?) response from Anthropic’s head of engineering”. | https://x.com/DavidRBellamy/status/2138828690876502447 |

### Who found it and how

- David Bellamy, an AI research scientist, examined the Chromium cache of Claude Desktop on his Mac (~/Library/Application Support/Claude/Cache/Cache_Data) and published two raw cache files with SHA-256 hashes.
- The beacon file is a response from https://s-cdn.anthropic.com/images/497750.gif whose URL carried the chat title, chat URL, account and session IDs and about 75 fingerprint parameters; the embedded TLS certificate names Sift Science, Inc.
- The cached s.js from November 24 bundles fingerprintjs2.
- Bellamy says he picked this beacon “among many” and that it “does not represent the most sensitive information of mine that was sent to Sift.”
- JP Caparas of Sulat reproduced the title with a test chat; Kaamel had documented the script in October.

### Community reaction and coverage

- Bellamy’s post passed 3.5 million views; replies ranged from anger to explanations that fraud vendors are common in e-commerce.
- Community tools appeared, including a macOS checker by Jon Crain based on Bellamy’s evidence.
- Coverage: The Next Web, Sulat, Implicator, Unite.AI, HOL and Pillitteri. Before Anthropic’s statement, several outlets noted it had not responded.
- One user, @500xengineer, reported 15 Sift beacons dated December 16–30 in their Mac cache, all with generic titles.

### Anthropic’s response

- Help Center: “We recently discovered that we unintentionally sent chat, project, and artifact titles to Sift, a vendor we use to detect fake accounts and fraud. In some limited cases we also shared mobile location data. Sift doesn't need all this data, and we shouldn't have sent it.”
- Help Center: “Full conversations were not shared.” Titles were not shared from the API, Bedrock, Vertex AI, Foundry, Claude Code in the terminal, Claude Desktop in 3P mode, or Claude for Government.
- Affected: Claude on the web and Claude Desktop, all plans, June 2024 to December 2026; Claude Code on the web, January to May 2026; Claude Code on Claude Desktop, January to December 2026; Claude Duet, September to December 2026.
- Page addresses could include a pre-filled prompt; mobile location may have been collected on apps released September 2025 to July 2026 if location access was granted.
- Fix: iOS and Android users should have version 1.260709 or later; web users should refresh tabs and Desktop users restart the app. Sift is working with Anthropic to delete the data.
- Rahul Patil: “we disclosed two privacy incidents in the past week, you probably read about them somewhere else before you heard from us directly, and we were too slow in our communication with you.” He promised privacy principles, audits of vendor relationships and of Anthropic’s own data collection, and more staffing.
- @Excellion posted a screenshot described as an email from Anthropic about the Sift issue; its contents were not verified here.

### Aftermath and open questions

- No lawsuit or regulator action specific to Sift was found in the sources reviewed.
- Open: how many users were affected, whether Sift still receives titles after the fix, and what the vendor audit will find.
- Open: whether the Sift script itself remains in Claude after the title fix; Anthropic’s notice describes fixing the sharing, not removing Sift.

### Confirmed, alleged, debunked

- Confirmed by Anthropic: chat, project and artifact titles, some page addresses and limited mobile location went to Sift.
- Confirmed by evidence: Sift is served through s-cdn.anthropic.com and receives fingerprint data and account IDs.
- Not shown: message bodies going to Sift; Anthropic says full conversations were not shared.
- Disputed framing: “installed unknown to me” and “disguised”; Sift is listed on Anthropic’s supplier list, though not named in the privacy policy.

## Embedded notice text

Both Umber Finch and Glistening Summit were reported to contain plain-English notice text that observers interpreted as an attempt to deter AI analysis. See [Embedded notice text](prompt-injection-notice.md).

---

See also the [sources list](sources.md).

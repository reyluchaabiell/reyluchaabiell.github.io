---
layout: writeup-layout.njk
title: "HTB Sherlocks: ShellForSell — Full Walkthrough"
icon: "/img/shellforsell/shellforsell.webp"
date: 2026-12-28
category: FORENSICS
tags: ["writeups", "htb", "forensics", "wordpress", "linux" ]
tldr: "Unpatched WordPress + one reused password = wp2shell RCE, root over SSH, and every database dumped."
description: "An in-depth analysis demonstration to identify vulnerabilities in wp2shell involving UAC files, for the purpose of investigation and uncovering the truth regarding the exploitation process"
---

| Field | Detail |
|---|---|
| **Author** | r3yshellz |
| **Platform / Difficulty** | HackTheBox Sherlocks — Easy (591 xp) — DFIR |
| **Sherlocks Author** | cyberjunkie |
| **Core Techniques** | Log analysis, UAC triage, wp2shell (CVE-2026-63030 + CVE-2026-60137), web shell, password reuse, SSH key persistence |


### Victim Compromise Chain Overview

```mermaid
graph LR
    A["WPScan<br/>Enumeration"] --> B["45 Failed<br/>Login Attempts"]
    B --> C["wp2shell<br/>Batch API + SQLi"]
    C --> D["Rogue Admin<br/>+ Web Shell Plugin"]
    D --> E["SSH as root<br/>Password Reuse"]
    E --> F["Dump All<br/>Databases"]
    E --> G["SSH Key<br/>Persistence"]
```

### <svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 6h16M4 12h12M4 18h16"/></svg> Simple Explanation

Picture an office front desk that accepts a whole stack of request forms at once. Normally each form gets checked against its own rules. But if one form is deliberately broken, the clerk loses count, and the next forms get checked with the *wrong* rules. That's the route confusion. The attacker slips a sneaky question into one of those forms (SQL injection), ends up with an admin badge, and walks right in. Then they discover the same key also opens the server room (password reuse). Oops.

---

## 1. Challenge Description

**Sherlock Scenario**
A recently deployed internal server is believed to have been compromised. The server serves multiple purposes internally at Alliance Systems; thus, it is critical to understand the extent of the incident. A triage image from the UAC tool has been provided. However, the incident is believed to have occurred at least a day before the incident team was informed, so live artifacts may not be of much help.

**Initial access info:**

| Component | Detail |
|---|---|
| Target | Attachment File `ShellForSell.zip` 386 MB (ShellForSell, HTB) |
| Initial Information | Password for attachment `hacktheblue` |
| Note | This is an HTB Sherlock: we investigate artifacts collected by UAC (Unix-like Artifacts Collector) |

## 2. Concepts You Need to Understand

- **UAC (Unix-like Artifacts Collector):** A script that collects evidence from Unix-like systems (Linux, macOS, and more) using built-in tools, so incident responders can triage faster. Think of it as a detective's "grab everything important" kit.
- **bodyfile:** A big list of file metadata, including four timestamps: accessed (atime), modified (mtime), changed (ctime), and created (crtime).
- **Web shell:** A small script planted on a web server that runs whatever command the attacker sends through a URL. A secret remote control.
- **Credential stuffing:** Trying username and password pairs leaked from somewhere else, hoping people reused them.
- **wp2shell:** A WordPress Core chain of two bugs that lets someone with no account run commands on the server.

## 3. Reconstructing the Thought Process (Recon & Analysis)


#### Step 1 — Fingerprinting

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Map out what is actually stored in this file.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

```bash
$ sha256sum ShellForSell.zip
$ unzip ShellForSell.zip -d investigation
$ sha256sum investigation/uac-admsrv01.tar.gz
$ tar -xzvf investigation/uac-admsrv01.tar.gz -C investigation
$ tree investigation
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
07074339f3a7b4d69010154e0616610d865e2f0bcf1c4de538da44e1fa18d7eb  ShellForSell.zip

f452013d400416356ee8e0f15b052abf44c3deefe1a6f62ae3fc5976631ef5d7  investigation/uac-admsrv01.tar.gz

investigation/
├── bodyfile/                  # Filesystem metadata (replaces $MFT in Linux)
├── hash_executables/          # MD5 and SHA1 hashes of executable files
├── live_response/             # Output of “live” commands (processes, network, etc.)
├── [root]/                    # Copies of important files and directories from the root filesystem
├── system/                    # Files with suspicious attributes (SUID, world-writable, hidden)
└── uac.log                    # UAC execution log (commands, errors, info)
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
We hash the files first (so we can prove the evidence never changed), then unpack. We get five folders and one log file to play with.

#### Step 2 — Task 1 When did the attacker start the enumeration of the server?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find when the attacker first started poking at the server.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> Enumeration from outside leaves footprints in the web server log, so we go to `/var/log/apache2/` first. Scanners guess lots of pages that don't exist, so we filter for `404`.
```bash
grep -E ' 404 ' 'investigation/[root]/var/log/apache2/access.log.1' | head -20
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
192.168.72.88 - - [31/Jul/2026:08:26:04 +0000] "GET /favicon.ico HTTP/1.1" 404 492 "http://192.168.72.164/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36 Edg/150.0.0.0"
192.168.72.131 - - [31/Jul/2026:09:09:22 +0000] "GET /c2f2d96.html HTTP/1.1" 404 437 "http://192.168.72.164" "WPScan v3.8.28 (https://wpscan.com/wordpress-security-scanner)"
192.168.72.131 - - [31/Jul/2026:09:09:23 +0000] "HEAD /robots.txt HTTP/1.1" 404 140 "http://192.168.72.164" "WPScan v3.8.28 (https://wpscan.com/wordpress-security-scanner)"
192.168.72.131 - - [31/Jul/2026:09:09:23 +0000] "HEAD /searchreplacedb2.php HTTP/1.1" 404 140 "http://192.168.72.164" "WPScan v3.8.28 (https://wpscan.com/wordpress-security-scanner)"
[...]
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
- The first line is a normal browser (Edge) asking for a missing `favicon.ico`, so it's not our guy.
- The second line is where the fun starts: `192.168.72.131` using **WPScan v3.8.28**, a WordPress scanner, firing many requests within seconds.

The Answer Is: `2026-07-31 09:09:22`

#### Step 3 — Task 2 The attacker performed a credential-stuffing attack. How many total attempts were made in total?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Count the credential-stuffing attempts.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> We know the attacker IP, so we count its `POST` requests to the WordPress login page.
```bash
$ grep '^192.168.72.131 ' 'investigation/[root]/var/log/apache2/access.log.1' | grep "POST /wp-login.php" | wc -l
$ grep '^192.168.72.131 ' 'investigation/[root]/var/log/apache2/access.log.1' | grep "POST /wp-login.php" | awk '{print $9}' | sort | uniq -c
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
192.168.72.131 - - [31/Jul/2026:09:10:04 +0000] "POST /wp-login.php HTTP/1.1" 200 2525 "http://192.168.72.164" "WPScan v3.8.28 (https://wpscan.com/wordpress-security-scanner)"
192.168.72.131 - - [31/Jul/2026:09:16:04 +0000] "POST /wp-login.php HTTP/1.1" 302 1239 "-" "wp2shell"
```

```text
47
45 200
2 302
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
- On the WordPress login page, `200` does **not** mean success. It usually means the login form came back again. A successful login redirects with `302`.
- 47 POSTs in total: 45 are failed guesses, and the 2 with `302` come from the `wp2shell` exploit logging in later, so they aren't part of the stuffing.

The Answer Is: `45`

#### Step 4 — Task 3 Which CVEs did the attacker chain together to gain command execution on the server?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Identify the CVEs used for exploitation.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> Those successful logins use a weird User-Agent: `wp2shell`. So I searched for it.

**wp2shell** is a pre-authentication Remote Code Execution (RCE) chain in WordPress Core, made public on July 17, 2026. No plugins needed. Two bugs team up:

1. **Batch Route Confusion (CVE-2026-63030):** the batch REST API (`/wp-json/batch/v1` or `/?rest_route=/batch/v1`) can send a sub-request to the wrong handler.
2. **SQL Injection (CVE-2026-60137):** the `author__not_in` query parameter (`author_exclude` in the REST API) isn't cleaned properly when it's a string.

Put them together and an attacker can create an admin account, log in, upload a malicious plugin with a web shell, and run OS commands.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

- The task wants ascending order.
The Answer Is: `CVE-2026-60137, CVE-2026-63030`

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
The full chain hits WordPress 6.9.0–6.9.4 and 7.0.0–7.0.1, fixed in 6.9.5 and 7.0.2. The attack here happened on July 31, two weeks after the patch came out.

#### Step 5 — Task 4 When was the vulnerability exploited?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the first time the exploit was used.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> The exploit has its own User-Agent, so a simple `grep` does the job.
```bash
$ grep '^192.168.72.131 ' 'investigation/[root]/var/log/apache2/access.log.1' | grep "wp2shell" | head -5
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
192.168.72.131 - - [31/Jul/2026:09:15:14 +0000] "POST /?rest_route=/batch/v1 HTTP/1.1" 207 9732 "-" "wp2shell"
192.168.72.131 - - [31/Jul/2026:09:15:14 +0000] "POST /?rest_route=/batch/v1 HTTP/1.1" 207 9765 "-" "wp2shell"
[...]
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
The first `wp2shell` request hits the batch API at 09:15:14. `207` means "Multi-Status": the server answered several sub-requests in one go.

The Answer Is: `2026-07-31 09:15:14`

#### Step 6 — Task 5 The exploit specifically adds spoofed timestamps during its exploitation of the backend. What is the spoofed timestamp value?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the fake timestamp.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> The exploit talks to the database, and WordPress can write database errors into `debug.log`. Let's peek.
```bash
$ cat 'investigation/[root]/var/www/html/wordpress/wp-content/debug.log' 2>/dev/null
$ echo '323032302d30312d30312030303a30303a3030' | xxd -r -p
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
[31-Jul-2026 09:16:04 UTC] WordPress database error ... for query SELECT ...
UNION ALL SELECT 0,1,0x323032302d30312d30312030303a30303a3030,0x323032302d30312d30312030303a30303a3030,...
-- -)  AND ((wp_posts.post_type = 'post' ...
```

```text
2020-01-01 00:00:00
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
The injected `UNION SELECT` builds a fake post row, and those two hex values sit where the post's date columns go. Decode them and you get a date from 2020, long before this attack.

The Answer Is: `2020-01-01 00:00:00`

#### Step 7 — Task 6 When did the attacker first gain OS-level RCE capability via the exploit?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the first OS command the attacker ran.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> Same `grep` as before, this time reading further down.
```bash
$ grep '^192.168.72.131 ' 'investigation/[root]/var/log/apache2/access.log.1' | grep "wp2shell"
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
192.168.72.131 - - [31/Jul/2026:09:16:08 +0000] "GET /wp-content/plugins/wp2shell_3bc0ab20/wp2shell_3bc0ab20.php?t=8070d9982f82daefc06aafc6b3cf7e73&c=id HTTP/1.1" 200 259 "-" "wp2shell"
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
The web shell receives `c=id` ("who am I?") and answers `200`. That's command execution.

The Answer Is: `2026-07-31 09:16:08`

#### Step 8 — Task 7 What is the full filesystem path of the web shell primarily used by the attacker?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the path of the web shell that did most of the work.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> Same log output. The trick: there are **two waves**, each with its own web shell.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

First wave (test run, then cleanup):

```text
192.168.72.131 - - [31/Jul/2026:09:16:05 +0000] "POST /wp-admin/update.php?action=upload-plugin HTTP/1.1" 200 78705 "-" "wp2shell"
192.168.72.131 - - [31/Jul/2026:09:16:08 +0000] "GET /wp-content/plugins/wp2shell_3bc0ab20/wp2shell_3bc0ab20.php?t=8070d9982f82daefc06aafc6b3cf7e73&c=id HTTP/1.1" 200 259 "-" "wp2shell"
192.168.72.131 - - [31/Jul/2026:09:16:08 +0000] "GET /wp-content/plugins/wp2shell_3bc0ab20/wp2shell_3bc0ab20.php?t=8070d9982f82daefc06aafc6b3cf7e73&delete_user=wp2_9340b7bbc696&reassign=1 HTTP/1.1" 200 189 "-" "wp2shell"
192.168.72.131 - - [31/Jul/2026:09:16:08 +0000] "GET /wp-content/plugins/wp2shell_3bc0ab20/wp2shell_3bc0ab20.php?t=8070d9982f82daefc06aafc6b3cf7e73&c=d%3D%24%28pwd%29%3B+case+%22%24d%22+in+%2A%2Fwp-content%2Fplugins%2F%2A%29+cd+%2F+%26%26+rm+-rf+%22%24d%22%3B%3B+esac HTTP/1.1" 200 182 "-" "wp2shell"
```

Second wave (the real work):

```text
192.168.72.131 - - [31/Jul/2026:09:16:24 +0000] "GET /wp-content/plugins/wp2shell_767ea7d9/wp2shell_767ea7d9.php?t=de336222b928e26a93e23138e5d6193b&c=pwd HTTP/1.1" 200 266 "-" "wp2shell"
192.168.72.131 - - [31/Jul/2026:09:16:32 +0000] "GET /wp-content/plugins/wp2shell_767ea7d9/wp2shell_767ea7d9.php?t=de336222b928e26a93e23138e5d6193b&c=cd+%2Fvar%2Fwww%2Fhtml%2Fwordpress%2Fwp-content%2Fplugins%2Fwp2shell_767ea7d9+2%3E%2Fdev%2Fnull%3B+uname+-a%3B+printf+%27__wp2shellcwd__%25s%27+%22%24%28pwd%29%22 HTTP/1.1" 200 410 "-" "wp2shell"
192.168.72.131 - - [31/Jul/2026:09:16:49 +0000] "GET /wp-content/plugins/wp2shell_767ea7d9/wp2shell_767ea7d9.php?t=de336222b928e26a93e23138e5d6193b&c=cd+%2F+2%3E%2Fdev%2Fnull%3B+ls+-la%3B+printf+%27__wp2shellcwd__%25s%27+%22%24%28pwd%29%22 HTTP/1.1" 200 1832 "-" "wp2shell"
192.168.72.131 - - [31/Jul/2026:09:17:26 +0000] "GET /wp-content/plugins/wp2shell_767ea7d9/wp2shell_767ea7d9.php?t=de336222b928e26a93e23138e5d6193b&c=cd+%2F+2%3E%2Fdev%2Fnull%3B+cat+%2Fetc%2Fpasswd%3B+printf+%27__wp2shellcwd__%25s%27+%22%24%28pwd%29%22 HTTP/1.1" 200 2185 "-" "wp2shell"
192.168.72.131 - - [31/Jul/2026:09:18:26 +0000] "GET /wp-content/plugins/wp2shell_767ea7d9/wp2shell_767ea7d9.php?t=de336222b928e26a93e23138e5d6193b&c=cd+%2F+2%3E%2Fdev%2Fnull%3B+ps+aux%3B+printf+%27__wp2shellcwd__%25s%27+%22%24%28pwd%29%22 HTTP/1.1" 200 22445 "-" "wp2shell"
192.168.72.131 - - [31/Jul/2026:09:18:38 +0000] "GET /wp-content/plugins/wp2shell_767ea7d9/wp2shell_767ea7d9.php?t=de336222b928e26a93e23138e5d6193b&delete_user=wp2_758d54eed8a9&reassign=1 HTTP/1.1" 200 189 "-" "wp2shell"
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
- Wave two is clearly the main one: `pwd`, `uname -a`, `ls -la`, `/etc/passwd`, `ps aux`.
- The long `c=d%3D...` request in wave one (it shows up again in wave two) decodes to the command below. It deletes the web shell's own folder. Sneaky! The `404` that follows fits that.

```bash
d=$(pwd); case "$d" in */wp-content/plugins/*) cd / && rm -rf "$d";; esac
```

The Answer Is: `/var/www/html/wordpress/wp-content/plugins/wp2shell_767ea7d9/wp2shell_767ea7d9.php`

#### Step 9 — Task 8 When did the attacker successfully log in to the machine with a privileged account due to password reuse across the blog and system login?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find when the attacker got into the privileged account.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> Logins are recorded in `auth.log`. We search for the attacker IP.
```bash
$ grep '192.168.72.131' 'investigation/[root]/var/log/auth.log'
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
2026-07-31T09:23:10.784393+00:00 admsrv01 sshd[2130]: Accepted password for root from 192.168.72.131 port 50428 ssh2
2026-07-31T09:31:56.763948+00:00 admsrv01 sshd[2283]: Connection closed by authenticating user root 192.168.72.131 port 46870 [preauth]
2026-07-31T09:31:56.900988+00:00 admsrv01 sshd[2285]: Connection closed by authenticating user root 192.168.72.131 port 46874 [preauth]
2026-07-31T09:32:06.719286+00:00 admsrv01 sshd[2287]: Accepted password for root from 192.168.72.131 port 46880 ssh2
2026-07-31T09:32:07.253430+00:00 admsrv01 sshd[2287]: Received disconnect from 192.168.72.131 port 46880:11: disconnected by user
2026-07-31T09:32:07.254148+00:00 admsrv01 sshd[2287]: Disconnected from user root 192.168.72.131 port 46880
2026-07-31T09:33:41.218464+00:00 admsrv01 sshd[2353]: Accepted password for root from 192.168.72.131 port 46424 ssh2
2026-07-31T09:33:41.786071+00:00 admsrv01 sshd[2353]: Received disconnect from 192.168.72.131 port 46424:11: disconnected by user
2026-07-31T09:33:41.786970+00:00 admsrv01 sshd[2353]: Disconnected from user root 192.168.72.131 port 46424
2026-07-31T09:33:47.801378+00:00 admsrv01 sshd[2130]: Received disconnect from 192.168.72.131 port 50428:11: disconnected by user
2026-07-31T09:33:47.803509+00:00 admsrv01 sshd[2130]: Disconnected from user root 192.168.72.131 port 50428
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
- The first successful login is on line 1: `root`, with a password, over SSH.
- That session (`sshd[2130]`, port `50428`) stays open until 09:33:47. The others are short visits, and the `[preauth]` lines never logged in.

The Answer Is: `2026-07-31 09:23:10`

And just like that, the attacker is root. Game over, server!

#### Step 10 — Task 9 What is the full path of the file that the attacker added for persistence?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find how the attacker planned to come back.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> With root access, a classic way back in is an SSH key.
```bash
$ grep -i 'authorized_keys' investigation/bodyfile/bodyfile.txt
$ cat 'investigation/[root]/root/.ssh/authorized_keys'
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
0|/root/.ssh/authorized_keys|524295|-rw-------|0|0|735|1785490316|1785490327|1785490327|1769430934

ssh-rsa AAAAB3NzaC1yc2E... root@kali
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
- The file was last modified at **09:32:07**, the same second as a short root SSH login from the attacker.
- Its creation time is 2026-01-26, so the file already existed. The attacker most likely *added a key* to it, not created it.

The Answer Is: `/root/.ssh/authorized_keys`

#### Step 11 — Task 10 What is the full path of the file that gave the attacker database credential access?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the file that exposed the database credentials.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> Let's see what was typed as root.
```bash
$ cat 'investigation/[root]/root/.bash_history'
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
nano /var/www/html/wordpress/wp-config.php
nano /etc/apache2/sites-available/000-default.conf 
systemctl restart apache2
id
ls -la /var/www/html/
cat /var/www/html/wordpress/wp-config.php 
mysqldump -u wpuser -p --all-databases > config.sql
mysqldump -u root -p --all-databases > config.sql
ls -la config.sql 
ls -la
pwd
exit
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
`wp-config.php` is where WordPress keeps its database username and password, and it's read with `cat` shortly before the dump commands.

The Answer Is: `/var/www/html/wordpress/wp-config.php`

#### Step 12 — Task 11 What is the full command that the attacker used to dump every database on the server?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the database dump command.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> It is right there in the same `.bash_history`.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
mysqldump -u wpuser -p --all-databases > config.sql
mysqldump -u root -p --all-databases > config.sql
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
Two tries: first as `wpuser`, then as the database `root`. Both write to `config.sql`, so the later one overwrites the first. An innocent-looking name for a full database dump.

The Answer Is: `mysqldump -u root -p --all-databases > config.sql`

#### Step 13 — Task 12 When was the database successfully dumped?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the timestamp of the dump.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> We know the file name, so we ask the bodyfile.
```bash
$ grep 'config.sql' investigation/bodyfile/bodyfile.txt
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
0|/root/config.sql|524306|-rw-r--r--|0|0|1487161|1785490421|1785490120|1785490120|1785490043
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
The last four numbers are atime, mtime, ctime, crtime (Unix epoch, UTC):

| Field | Value | Meaning |
|---|---|---|
| crtime `1785490043` | 09:27:23 | file created |
| mtime `1785490120` | 09:28:40 | last write |
| atime `1785490421` | 09:33:41 | last access, same second as a short root SSH login (possibly a copy-out, not proven) |

The Answer Is: `2026-07-31 09:27:23`

#### Step 14 — Task 13 What is the name of the WordPress administrator user that was created by exploiting the vulnerability to upload the web shell and used for the majority of their operation?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the admin account behind most of the activity.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> Back to `access.log.1`. The web shell cleans up its own user, and that leaves the name in the URL.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
192.168.72.131 - - [31/Jul/2026:09:18:38 +0000] "GET /wp-content/plugins/wp2shell_767ea7d9/wp2shell_767ea7d9.php?t=de336222b928e26a93e23138e5d6193b&delete_user=wp2_758d54eed8a9&reassign=1 HTTP/1.1" 200 189 "-" "wp2shell"
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
This delete request belongs to the second (main) wave, so this is the account we want.

The Answer Is: `wp2_758d54eed8a9`

#### Step 15 — Task 14 What is the username and hostname of the attacker's machine?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the attacker's username and hostname.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> Look at the end of the planted SSH key.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
ssh-rsa AAAAB3NzaC1yc2E... root@kali
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
SSH keys usually carry a `user@hostname` comment from the machine that generated them: user `root`, host `kali`. The comment can be edited, so treat it as a clue rather than proof.

The Answer Is: `root, kali`

### Investigation Process (full chain summary)

```text
1.  09:09:22  WPScan enumeration starts from 192.168.72.131
2.  09:10:04  Failed login attempts seen (45 in total)
3.  09:15:14  wp2shell hits the batch API
4.  09:16:04  Exploit logs in as its own admin
5.  09:16:08  First OS command (id), then cleanup
6.  09:16:20  Second wave: main web shell, system recon
7.  09:23:10  SSH login as root (reused password)
8.  09:27:23  config.sql created (database dump)
9.  09:32:07  authorized_keys modified (persistence)
10. 09:33:47  Main root session ends
```

## 4. Failed Attempts & Lessons Learned

| Attempt | Why it failed | Lesson |
|---|---|---|
| Treating the first `404` line as the attacker | It was a normal browser asking for `favicon.ico` | Check the IP and User-Agent, not just the status code |
| Searching many files for the spoofed timestamp | Too broad, lots of time wasted | Follow the exploit's path: it touches the database, so check `debug.log` |


## 5. Root Cause

- **Vulnerable WordPress Core:** the wp2shell chain worked two weeks after the fix was released, so the site had not been patched.
- **Password reuse:** the same password worked for the blog and the system login, so one leak became a whole-server problem.
- **Root could log in over SSH with a password:** that turned the reused password into instant full control.

## 6. How to Prevent It (Defense Perspective)

### Remediation Recommendations

| Priority | Fix | Type | Effort |
|---|---|---|---|
| [CRITICAL]Immediate | Isolate and rebuild the server from a clean source; remove the unknown SSH key and any `wp2_` users | Incident response | High |
| [CRITICAL]Immediate | Update WordPress to 6.9.5, 7.0.2, or newer | Fix | Low |
| [CRITICAL]Immediate | Change all root, WordPress, and database passwords, each one unique | Fix | Medium |
| [HIGH]Short-Term | Disable SSH password login for root (`PermitRootLogin no`) | Hardening | Low |
| [MEDIUM]Long-Term | Rate-limit `wp-login.php` and alert on new plugins or admin users | Detection | Medium |


## 7. Key Takeaways

- ✅ A custom User-Agent like `wp2shell` is a great clue, but attackers can change it.
- ✅ A missing web shell folder doesn't mean the server is clean. The logs remember.
- ✅ Read all four bodyfile timestamps, because each tells a different story.
- ✅ One reused password can turn a website hack into a full server takeover.


## 8. Short Timeline



| Stage | Activity |
|---|---|
| 00:00 | WPScan starts (09:09:22 UTC) |
| 05:52 | wp2shell exploitation begins |
| 06:46 | First OS command |
| 06:58 | Second wave starts |
| 13:48 | Root login over SSH |
| 18:01 | Database dump file created |
| 22:45 | SSH key persistence |
| 24:25 | Main root session ends |


## References

## References

All accessed 2026-12-28

1. Rapid7. (2026, July 17). *CVE-2026-63030: wp2shell a Critical Remote Code Execution Vulnerability in WordPress Core*. https://www.rapid7.com/blog/post/etr-cve-2026-63030-wp2shell-a-critical-remote-code-execution-vulnerability-in-wordpress-core/ 
2. Elastic Security Labs. (2026, July 23). *wp2shell hits WordPress: detecting pre-auth RCE from plugin drop to command execution*. https://www.elastic.co/security-labs/blog/wp2shell-wordpress-rce-detection-elastic-defend 
3. Zugec, M. (2026, July 27). *Technical Advisory: wp2shell — Unauthenticated Remote Code Execution and Full Site Takeover in WordPress Core*. Bitdefender. https://www.bitdefender.com/en-gb/blog/businessinsights/technical-advisory-wp2shell-unauthenticated-remote-code-execution-full-site-takeover-wordpress-core 
4. Wordfence. (2026, July). *wp2shell Aftermath: The First Critical Unauthenticated WordPress Core RCE in Nearly a Decade*. https://www.wordfence.com/blog/2026/07/wp2shell-aftermath-the-first-critical-unauthenticated-wordpress-core-rce-in-nearly-a-decade/ 
5. Lahr, T. C. *UAC (Unix-like Artifacts Collector)* [Computer software]. GitHub. https://github.com/tclahr/uac 
6. Hack The Box [@hackthebox_eu]. (2026). *Post on X*. https://x.com/hackthebox_eu/status/2113956203302719591

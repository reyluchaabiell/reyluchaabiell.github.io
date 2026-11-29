---
layout: writeup-layout.njk
title: "HTB: Layover — Full Walkthrough"
date: 2026-11-28
category: WEB
tags: ["writeups", "htb", "boot2root", "wifi-sniffing", "craft-cms", "yii-rce", "cups", "privesc"]
tldr: "Starting from RDP with contractor credentials, we enable the workstation's virtual Wi-Fi interfaces and sniff plaintext Craft CMS credentials (jenny:Fl1ghtDeck2026!) over an unencrypted open AP. After bypassing a Blind SQLi rabbit hole, we achieve www-data RCE via a Yii Gadget Chain, decrypt an SMTP password from .env to SSH as aporter, and exploit a vulnerable CUPS service (CVE-2026-34990) to leak its local admin token and write an arbitrary sudoers rule for root."
description: "Full walkthrough of HackTheBox Layover (Medium): Open Wi-Fi credential sniffing, Craft CMS Yii Gadget Chain RCE, .env secret decryption, and CUPS IPP local privilege escalation."
---

| Field | Detail |
|---|---|
| **Author** | Reylucha Biel |
| **Platform / Difficulty** | HackTheBox — Medium (845 xp) |
| **Machine Author** | TRX |
| **Core Techniques** | Open Wi-Fi Sniffing → Craft CMS Yii RCE (`CVE-2026-25498`) → `.env` Decryption → CUPS IPP Arbitrary Write (`CVE-2026-34990`) |

### Attack Chain Overview

```mermaid
graph LR
    A["Initial creds<br/>contractor:Contractor2026!"] --> B["RDP access<br/>root shell via sudo su"]
    B --> C["Enable Wi-Fi<br/>wlan2 / wlan3"]
    C --> D["Open SSID found<br/>HTB International WiFi"]
    D --> E["Monitor mode sniffing<br/>wlan3"]
    E --> F["Plaintext creds captured<br/>jenny:Fl1ghtDeck2026!"]
    F --> G["Craft CMS /admin login"]
    G --> H["Blind SQLi<br/>CVE-2026-31858 (rabbit hole)"]
    G --> I["Yii Gadget Chain RCE<br/>reverse shell as www-data"]
    I --> J["Read .env<br/>CRAFT_SECURITY_KEY leak"]
    J --> K["Decrypt mailRelayPassword<br/>Skyp0rt_Relay!26"]
    K --> L["SSH as aporter<br/>user.txt"]
    L --> M["CUPS IPP token leak<br/>CVE-2026-34990"]
    M --> N["Arbitrary write to sudoers.d<br/>root.txt 🏁"]
```

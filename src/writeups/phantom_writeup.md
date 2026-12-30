---
layout: writeup-layout.njk
title: "HTB Sherlocks: Phantom — Full Walkthrough"
icon: "/img/phantom/phantom.webp"
date: 2026-12-30
category: FORENSICS
tags: ["writeups", "htb", "forensics", "linux", "dump", "vol3", "kernel", "rootkit" ]
tldr: "A RAM dump from an Ubuntu 24.04 server reveals the hidden singularity kernel rootkit: 82 ftrace hooks, one tracepoint hook, and three bash reverse shells to 192.168.200.164:8081."
description: "Linux memory forensics with Volatility 3 on HTB Sherlock Phantom, from finding a hidden kernel module to mapping its hooks, C2 connections, and privilege escalation clue."
---

| Field | Detail |
|---|---|
| **Author** | r3yshellz |
| **Platform / Difficulty** | HackTheBox Sherlocks — Easy (591 xp) — DFIR |
| **Sherlocks Author** | mtzsec |
| **Core Techniques** | Linux memory forensics, Volatility 3, hidden LKM detection, ftrace and tracepoint hook analysis, reverse shell hunting |


### Victim Compromise Chain Overview

```mermaid
graph LR
    A["Initial access
    not visible in this evidence"] -.-> B["PID 2669 loads singularity
    2490.47 s after boot"]
    B --> C["Module hides itself
    82 ftrace hooks + 1 tracepoint"]
    C --> D["Reverse shells
    PIDs 2693, 2695, 2698
    to 192.168.200.164:8081"]
    C --> E["Privilege escalation clue
    OPERATOR=access"]
```

### <svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 6h16M4 12h12M4 18h16"/></svg> Simple Explanation

Imagine an office building where someone secretly replaced the receptionist. Ask "who is in the building?" and the fake receptionist reads you the guest list, but quietly skips their own friends. That is what a kernel rootkit does: your commands ask the kernel for the truth, and the rootkit edits the answer.

So how do we catch it? We stop asking the receptionist. A memory dump is like a photo of the whole building, and Volatility lets us look at every room ourselves.

---

## 1. Challenge Description

**Sherlock Scenario**
A Linux server in your organization has been exhibiting suspicious behavior. Network monitoring detected unusual outbound connections to an unknown IP address, and system administrators noticed that several standard diagnostic commands were returning incomplete information. A memory dump was captured from the compromised server before isolation. Your task is to analyze this memory dump to uncover evidence of a sophisticated rootkit infection, map its capabilities, and document all indicators of compromise.

**Initial access info:**

| Component | Detail |
|---|---|
| Target | Attachment File `Phantom.zip` 278 MB (ShellForSell, HTB) |
| Initial Information | Password for attachment `hacktheblue` |
| Note | All analysis is offline, on the memory dump. The IP addresses are private lab addresses. |

## 2. Concepts You Need to Understand

- **Loadable Kernel Module (LKM):** code you can plug into a running Linux kernel, like a driver. A malicious one runs with the highest privilege on the machine.
- **ftrace hook:** ftrace is a built-in kernel tracing tool. A rootkit can abuse it to step in when a kernel function is called, then change what that function does or returns.
- **Tracepoint:** a fixed "checkpoint" inside the kernel where code can attach to watch an event, such as a process creating a child (`sched_process_fork`).
- **ISF (Intermediate Symbol File):** the JSON "map" that tells Volatility how this exact kernel is laid out in memory. Without a matching one, the Linux plugins cannot read the dump.
- **LiME format:** a common file format for Linux memory images. It starts with the bytes `EMiL`.
- **Reverse shell:** the victim connects out to the attacker and hands over a shell.
- **ICMP covert channel:** hidden commands carried inside ICMP, the protocol behind `ping`.

## 3. Reconstructing the Thought Process (Recon & Analysis)


#### Step 1 — Fingerprinting

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Map out what is actually stored in this file.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

```bash
$ sha256sum Phantom.zip
$ unzip Phantom.zip -d investigation
$ tree investigation
$ file investigation/*
$ xxd -l 64 investigation/dump_srv.mem
$ strings -a investigation/dump_srv.mem | grep -m 5 "Linux version"
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
30b7c5a375d520bd929bb3dde3c721572cfe2f39e821aa9ec4eb60657c904c27  Phantom.zip

investigation
├── dump_srv.mem  # A snapshot file from the server
└── Ubuntu_6.8.0-87-generic.json # This file stored a dictionary for the binary file

1 directory, 2 files

investigation/dump_srv.mem:                 data
investigation/Ubuntu_6.8.0-87-generic.json: ASCII text

00000000: 454d 694c 0100 0000 0010 0000 0000 0000  EMiL............
00000010: ffdf 0900 0000 0000 0000 0000 0000 0000  ................
00000020: 89c6 0509 0000 00ff e08d 8648 0000 0089  ...........H....
00000030: 8640 0000 008d 86b0 0000 0089 8632 0000  .@...........2..

Linux version 6.8.0-87-generic : Ubuntu 24.04 : moon : 2025-11-19T17:01:53
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
We hash the file first, so we can prove later that the evidence never changed. After unpacking we get two files:

- `dump_srv.mem` is the RAM snapshot of the server. The `EMiL` header tells us it is in LiME format.
- `Ubuntu_6.8.0-87-generic.json` is the ISF, our map for reading it.

The `strings` search confirms the victim kernel is `6.8.0-87-generic`, which matches the ISF name.

#### Step 2 — Task 1 What is the name of the hidden kernel module?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the hidden module of a classic LKM rootkit.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> First, set up Volatility 3 and drop the ISF file into its symbol folder.
```bash
# Basic dependencies
sudo apt update
sudo apt install -y python3-pip python3-venv python3-dev git

# Clone Volatility 3
git clone https://github.com/volatilityfoundation/volatility3.git
cd volatility3

# Virtual environment
python3 -m venv venv
source venv/bin/activate

# Install in editable mode
pip install -e ".[dev]"

# Create the Linux symbol directory
mkdir -p ~/Documents/CyberSecurityJourney/theroom/Phantom/volatility3/volatility3/symbols/linux/

# Copy the ISF into it (investigation/ sits next to the volatility3 folder)
cp ../investigation/Ubuntu_6.8.0-87-generic.json volatility3/symbols/linux/

# Go back to the working folder
cd ..
```

> Next, `linux.lsmod` lists the loaded kernel modules, as the system itself would see them.
```bash
$ vol -f investigation/dump_srv.mem linux.lsmod
```

> Then `linux.malware.hidden_modules` carves through memory to find modules that are missing from that list.
```bash
$ vol -f investigation/dump_srv.mem linux.malware.hidden_modules
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

`linux.lsmod` (trimmed):

```text
Volatility 3 Framework 2.29.0
Offset	Module Name	Code Size	Taints	Load Arguments	File Output

0xffffc0b27340	tls	0x26000			N/A
0xffffc0b07180	qrtr	0xd000			N/A
0xffffc0af9500	intel_rapl_msr	0x5000			N/A
0xffffc0aee380	intel_rapl_common	0xa000			N/A
[...]
```

`linux.malware.hidden_modules`:

```text
Volatility 3 Framework 2.29.0
Progress:  100.00		Stacking attempts finished
Offset	Module Name	Code Size	Taints	Load Arguments	File Output

0xffffc0b42640	singularity	0x19000	OOT_MODULE,UNSIGNED_MODULE		N/A
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
`singularity` is nowhere in the `lsmod` output, but memory carving finds it at offset `0xffffc0b42640`, with a code size of `0x19000` (102,400 bytes). A module that is in memory but not on the list is hiding on purpose.

The name matches [Singularity](https://github.com/MatheuZSecurity/Singularity), a public Linux kernel rootkit. Hello there, sneaky one.

The Answer Is: `singularity`

#### Step 3 — Task 2 What kernel taint flags are set for the rootkit module? (comma-separated, alphabetical order)

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the taint flags.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> No new command needed. The `Taints` column from the previous plugin already shows them.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
Taints

OOT_MODULE,UNSIGNED_MODULE
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
A taint flag is the kernel's way of saying "something unusual got in here".

- `OOT_MODULE`: built outside the official kernel source tree.
- `UNSIGNED_MODULE`: no valid digital signature.

The Answer Is: `OOT_MODULE,UNSIGNED_MODULE`

#### Step 4 — Task 3 At what exact time (in seconds since boot) was the rootkit module loaded

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the exact load time of the hidden module.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> The kernel log (what `dmesg` shows) lives in RAM, and `linux.kmsg` reads it straight from the dump. Loading an unsigned, out-of-tree module leaves a warning there, stamped with seconds since boot.
```bash
$ vol -f investigation/dump_srv.mem linux.kmsg | grep -iE "singularity"
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
kern	warn	2490.473832	Task(2669)	singularity: loading out-of-tree module taints kernel.
kern	notice	2490.473840	Task(2669)	singularity: module verification failed: signature and/or required key missing - tainting kernel
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
The columns are facility, level, timestamp, caller, and message. The first line marks the load, and the second follows 8 microseconds later as part of the same check.

Fun detail: the public Singularity code filters these words out of normal log readers. We read the raw memory instead, so the evidence is still there.

The Answer Is: `2490.473832`

#### Step 5 — Task 4 What was the PID of the process that loaded the rootkit module?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the PID that loaded the rootkit module.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> The `linux.kmsg` output from the previous task already includes the caller.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
Task(2669)
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
`Task(2669)` is the task that wrote those log lines while the module was loading.

The Answer Is: `2669`

#### Step 6 — Task 5 Which kernel tracepoint is hooked by the rootkit

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the affected kernel tracepoint.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> `linux.tracing.tracepoints` lists the probes attached to kernel tracepoints and which module owns them.
```bash
$ vol -f investigation/dump_srv.mem linux.tracing.tracepoints
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
Volatility 3 Framework 2.29.0
Progress:  100.00		Stacking attempts finished
tracepoint	tracepoint address	Probe	Probe address	Probe priority	Module	Module address

sched_process_fork	0xffff961fbae0	-	0xffffc0b3a990	10	singularity	0xffffc0b42640
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
The probe belongs to `singularity`. This tracepoint fires whenever a process forks. In the public code, it is used to track child processes, so children of a hidden process stay hidden too.

The Answer Is: `sched_process_fork`

#### Step 7 — Task 6 What is the IP address of the command and control server?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the attacker's remote IP.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> `linux.sockstat` lists the network sockets of each process. We keep only the `ESTABLISHED` ones.
```bash
$ vol -f investigation/dump_srv.mem linux.sockstat | grep ESTABLISHED
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
4026531840	bash	2693	2693	0	0x8e7a08d2ef00	AF_INET	STREAM	TCP	192.168.200.177	48440	192.168.200.164	8081	ESTABLISHED	-
4026531840	bash	2693	2693	1	0x8e7a08d2ef00	AF_INET	STREAM	TCP	192.168.200.177	48440	192.168.200.164	8081	ESTABLISHED	-
4026531840	bash	2693	2693	2	0x8e7a08d2ef00	AF_INET	STREAM	TCP	192.168.200.177	48440	192.168.200.164	8081	ESTABLISHED	-
4026531840	bash	2695	2695	0	0x8e7a08d2dc80	AF_INET	STREAM	TCP	192.168.200.177	48444	192.168.200.164	8081	ESTABLISHED	-
4026531840	bash	2695	2695	1	0x8e7a08d2dc80	AF_INET	STREAM	TCP	192.168.200.177	48444	192.168.200.164	8081	ESTABLISHED	-
4026531840	bash	2695	2695	2	0x8e7a08d2dc80	AF_INET	STREAM	TCP	192.168.200.177	48444	192.168.200.164	8081	ESTABLISHED	-
4026531840	bash	2698	2698	0	0x8e7a08d2ae40	AF_INET	STREAM	TCP	192.168.200.177	48454	192.168.200.164	8081	ESTABLISHED	-
4026531840	bash	2698	2698	1	0x8e7a08d2ae40	AF_INET	STREAM	TCP	192.168.200.177	48454	192.168.200.164	8081	ESTABLISHED	-
4026531840	bash	2698	2698	2	0x8e7a08d2ae40	AF_INET	STREAM	TCP	192.168.200.177	48454	192.168.200.164	8081	ESTABLISHED	-
4026531840	sshd	2702	2702	4	0x8e7a04aa1280	AF_INET	STREAM	TCP	192.168.200.177	22	192.168.200.1	63600	ESTABLISHED	-
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
Three `bash` processes (`2693`, `2695`, `2698`) talk to `192.168.200.164:8081`. In each one, file descriptors `0`, `1`, and `2` (input, output, errors) point to the same socket. A normal shell reads from your keyboard, not from a remote server, so this is a reverse shell.

The `sshd` line on port `22` is a separate incoming SSH session from `192.168.200.1`.

The Answer Is: `192.168.200.164`

#### Step 8 — Task 7 What port is the C2 server listening on?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the port used by the C2.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> Same `sockstat` output: look at the remote port of those `bash` connections.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
bash  2693  2693  0  0x8e7a08d2ef00  AF_INET  STREAM  TCP  192.168.200.177  48440  192.168.200.164  8081  ESTABLISHED
bash  2693  2693  1  0x8e7a08d2ef00  AF_INET  STREAM  TCP  192.168.200.177  48440  192.168.200.164  8081  ESTABLISHED
bash  2693  2693  2  0x8e7a08d2ef00  AF_INET  STREAM  TCP  192.168.200.177  48440  192.168.200.164  8081  ESTABLISHED

bash  2695  2695  0  0x8e7a08d2dc80  AF_INET  STREAM  TCP  192.168.200.177  48444  192.168.200.164  8081  ESTABLISHED
bash  2695  2695  1  0x8e7a08d2dc80  AF_INET  STREAM  TCP  192.168.200.177  48444  192.168.200.164  8081  ESTABLISHED
bash  2695  2695  2  0x8e7a08d2dc80  AF_INET  STREAM  TCP  192.168.200.177  48444  192.168.200.164  8081  ESTABLISHED

bash  2698  2698  0  0x8e7a08d2ae40  AF_INET  STREAM  TCP  192.168.200.177  48454  192.168.200.164  8081  ESTABLISHED
bash  2698  2698  1  0x8e7a08d2ae40  AF_INET  STREAM  TCP  192.168.200.177  48454  192.168.200.164  8081  ESTABLISHED
bash  2698  2698  2  0x8e7a08d2ae40  AF_INET  STREAM  TCP  192.168.200.177  48454  192.168.200.164  8081  ESTABLISHED
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
All three shells use remote port `8081`. It is also the default port in the public Singularity code, which is configured to hide it from network tools.

The Answer Is: `8081`

#### Step 9 — Task 8 What are the PIDs of the compromised bash processes connected to the C2 server? (comma-separated, ascending order)

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the PIDs.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> Already answered by the Task 6 output.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

- We just arrange the three PIDs in ascending order.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
Three connections, three compromised shells.

The Answer Is: `2693,2695,2698`

#### Step 10 — Task 9 How many hooks has the rootkit installed?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Count the hooks installed by `singularity`.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> `linux.tracing.ftrace` shows each ftrace callback, the function it hooks, and the module behind it. The list is long, so the second command counts it for us.
```bash
$ vol -f investigation/dump_srv.mem linux.tracing.ftrace | grep -i singularity
$ vol -f investigation/dump_srv.mem linux.tracing.ftrace | grep -i singularity | wc -l
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

Trimmed to a few representative lines, followed by the count:

```text
0xffffc0b422c0	-	0xffffc0b3aac0	icmp_rcv	singularity	0xffffc0b35000
0xffffc0b3e4c0	-	0xffffc0b3aac0	tcp6_seq_show	singularity	0xffffc0b35000
0xffffc0b3e3e0	-	0xffffc0b3aac0	tcp4_seq_show	singularity	0xffffc0b35000
0xffffc0b3df80	-	0xffffc0b3aac0	__x64_sys_getdents64	singularity	0xffffc0b35000
0xffffc0b3d740	-	0xffffc0b3aac0	__do_sys_getuid,__ia32_sys_getuid,__x64_sys_getuid	singularity	0xffffc0b35000
0xffffc0b3d660	-	0xffffc0b3aac0	__x64_sys_kill	singularity	0xffffc0b35000
[...]
82
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
There are 82 ftrace entries owned by `singularity`. They cover file listing, reading and writing, process queries, networking, module loading, and BPF. The tracepoint from Task 5 is counted separately.

The Answer Is: `82`

#### Step 11 — Task 10 Which function is hooked to hide IPv4 network connections?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the hooked function that can hide IPv4 connections.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> `tcp4_seq_show` builds the lines you see in `/proc/net/tcp`, so it is the first place to look in our hook list.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
0xffffc0b3e3e0	-	0xffffc0b3aac0	tcp4_seq_show	singularity	0xffffc0b35000
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
By hooking it, the rootkit can skip its own connection while the list is being built.

The Answer Is: `tcp4_seq_show`

#### Step 12 — Task 11 How many variants of getdents syscalls are hooked?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Count the `getdents` syscalls hooked by `singularity`.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> `getdents` (Get Directory Entries) is the system call that answers "what is in this folder?". Tools like `ls` rely on it. We filter the Task 9 list for it.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
0xffffc0b3e300	-	0xffffc0b3aac0	__ia32_compat_sys_getdents	singularity	0xffffc0b35000
0xffffc0b3e220	-	0xffffc0b3aac0	__ia32_sys_getdents	singularity	0xffffc0b35000
0xffffc0b3e140	-	0xffffc0b3aac0	__ia32_sys_getdents64	singularity	0xffffc0b35000
0xffffc0b3e060	-	0xffffc0b3aac0	__x64_sys_getdents	singularity	0xffffc0b35000
0xffffc0b3df80	-	0xffffc0b3aac0	__x64_sys_getdents64	singularity	0xffffc0b35000
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
Five variants, covering both 64-bit and 32-bit calls. Whichever door a program uses, the rootkit is waiting behind it.

The Answer Is: `5`

#### Step 13 — Task 12 Which function is hooked to enable an ICMP-based covert channel?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the function that enables an ICMP-based covert channel.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> `icmp_rcv` is the kernel function that handles incoming ICMP packets. We look for it in the Task 9 list.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

```text
0xffffc0b422c0	-	0xffffc0b3aac0	icmp_rcv	singularity	0xffffc0b35000
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
With this hook, a specially crafted ping can act as a secret doorbell. The public Singularity code uses it to trigger a reverse shell. We did not capture the packet itself, so this explains the capability, not proof of how these three shells started.

The Answer Is: `icmp_rcv`

#### Step 14 — Task 13 What is the memory address of the centralized callback function? (Format:0x************)

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the centralized callback function.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> We need the single callback shared by the rootkit's hooks in the ftrace table.


**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

- In the Task 9 output, the callback address column repeats the same value on every `singularity` line.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
All 82 entries go through one central function first. One front door, many rooms.

The Answer Is: `0xffffc0b3aac0`

#### Step 15 — Task 14 What is the value of the suspicious environment variable which leads to the escalation of privileges?

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg> Goal:** Find the suspicious environment variable.

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Action:**

> `linux.envars` lists processes with their environment variables. We narrow the output to the shells.
```bash
$ vol -f investigation/dump_srv.mem linux.envars | grep -E "^\s*(2669|PID)|bash|sh\b"
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V3m0 0l-4 4m4-4l4 4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg> Result:**

Trimmed to the relevant lines:

```text
PID	PPID	COMM	KEY	VALUE
2774	2773	bash	USER	workstation
2774	2773	bash	SSH_CLIENT	192.168.200.1 63600 22
[...]
2792	2774	bash	OPERATOR	access
2792	2774	bash	SHELL	/bin/bash
2792	2774	bash	PWD	/home/workstation
[...]
```

**<svg class="writeup-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 2v5M15 2v5M9 17v5M15 17v5M2 9h5M2 15h5M17 9h5M17 15h5"/></svg> Interpretation:**
`OPERATOR=access` sits in PID `2792`, a `bash` started from the `workstation` user's SSH shell (PID `2774`). It is not a normal Linux variable.

The public Singularity code hooks `getuid` and gives root when it sees a "magic" environment variable. Its public value is different, so this build appears to use a custom one. The `getuid` hook is in our Task 9 list.

The Answer Is: `access`

### Investigation Process (full chain summary)

```text
Phantom.zip
  -> hash and unpack: LiME memory image + ISF
  -> lsmod vs hidden_modules: singularity (OOT, unsigned)
  -> kmsg: loaded at 2490.473832 s by PID 2669
  -> tracepoints: sched_process_fork
  -> sockstat: bash 2693, 2695, 2698 -> 192.168.200.164:8081
  -> ftrace: 82 hooks, one callback at 0xffffc0b3aac0
  -> envars: OPERATOR=access in PID 2792
```

## 5. Failed Attempts & Lessons Learned

| Attempt | Why it failed | Lesson |
|---|---|---|
| Looking for the rootkit with `linux.lsmod` only | The module is hidden from the module list | Compare the normal list with memory carving (`hidden_modules`) |
| Looking for a dedicated plugin to get the load time | We used none; the time was in the kernel log | Check `linux.kmsg` for timestamps |
| Reading the full `ftrace` output by eye | Far too long and easy to miscount | Filter with `grep`, then count with `wc -l` |


## 6. Root Cause

The server accepted an unsigned, out-of-tree kernel module. Once that code was running inside the kernel, it could control what the system reported about files, processes, logs, and network connections.

Loading a module already requires root-level privilege, so the attacker had it before this point. This memory dump does not show how they first got in.

## 7. How to Prevent It (Defense Perspective)

### Remediation Recommendations

| Priority | Fix | Type | Effort |
|---|---|---|---|
| [Critical]Immediate | Keep the server isolated and rebuild it from a trusted image; do not trust tools running on the infected host | Containment and recovery | High |
| [Critical]Immediate | Block `192.168.200.164:8081` and rotate passwords and keys used on the server | Containment | Medium |
| [High]Short-Term | Enforce module signing (`module.sig_enforce=1`, or Secure Boot with kernel lockdown) | Hardening | Medium |
| [High]Short-Term | Set `kernel.modules_disabled=1` after boot on servers that need no further modules | Hardening | Low |
| [Medium]Long-Term | Limit root access and send logs to a separate server as they are written | Prevention and detection | Medium |


## 8. Key Takeaways

- ✅ Never trust an infected system to describe itself. Analyze memory from outside.
- ✅ A module missing from `lsmod` but present in memory is a big red flag.
- ✅ The kernel log in RAM can give you both the load time and the loader's PID.
- ✅ Check both ftrace and tracepoints, because a rootkit can use more than one hooking method.
- ✅ File descriptors `0`, `1`, and `2` on one network socket is a classic reverse shell sign.

## 9. Short Timeline

Only the module load has a timestamp in this analysis. The other stages are listed in investigation order, not attack order.

| Stage | Activity |
|---|---|
| 1. Fingerprinting | Verified the hash, identified the LiME image and kernel version |
| 2. Module hunting | Found the hidden `singularity` module and its taint flags |
| 3. Load event (2490.473832 s after boot, about 41.5 minutes) | PID `2669` loaded the module |
| 4. Hook mapping | Found the tracepoint hook, 82 ftrace hooks, and the central callback |
| 5. Network analysis | Found three reverse shells to `192.168.200.164:8081` |
| 6. Privilege clue | Found `OPERATOR=access` |



## References

All accessed 2026-12-30.

1. MatheuZSecurity, *Singularity* (rootkit source and README): https://github.com/MatheuZSecurity/Singularity
2. LWN.net, *A free and open-source rootkit for Linux*: https://lwn.net/SubscriberLink/1053099/19c2e8180aeb0438/
3. Volatility 3, *ftrace plugin*: https://volatility3.readthedocs.io/en/latest/volatility3.plugins.linux.tracing.ftrace.html
4. Volatility 3, *tracepoints plugin*: https://volatility3.readthedocs.io/en/latest/volatility3.plugins.linux.tracing.tracepoints.html
5. Volatility 3, *hidden_modules source*: https://volatility3.readthedocs.io/en/latest/_modules/volatility3/plugins/linux/malware/hidden_modules.html
6. The Linux Kernel, *Kernel module signing facility*: https://docs.kernel.org/admin-guide/module-signing.html
7. Microsoft, *AVML* (notes on the LiME output format): https://github.com/microsoft/avml
8. MITRE ATT&CK, *T1547.006 Kernel Modules and Extensions*: https://attack.mitre.org/techniques/T1547/006/
9. MITRE ATT&CK, *T1095 Non-Application Layer Protocol*: https://attack.mitre.org/techniques/T1095/

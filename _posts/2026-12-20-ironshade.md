---
layout: post
mermaid: true
title: "Ironshade"
date: 2026-12-20
categories: [CTF, DFIR]
tags: [linux-forensics, dfir, incident-response, persistence, log-analysis, systemd]
---

## Overview

| | |
|---|---|
| **Platform** | TryHackMe |
| **Difficulty** | Medium |
| **URL** | <a href="https://tryhackme.com/room/ironshade" target="_blank">https://tryhackme.com/room/ironshade</a> |
| **Focus** | Linux compromise assessment: finding the footprints an attacker leaves behind |

Ironshade hands you a Linux honeypot that an APT group already broke into. There is no exploitation — just a live compromise assessment with native tooling, working through the room's questions in order and reconstructing what the attacker did. The room's secret code (question 12) is redacted here; everything else is lab data.

---

## Machine ID

`hostnamectl` fingerprints the host. The Machine ID is the unique install identifier in `/etc/machine-id`, set on first boot and stable across reboots — unlike the Boot ID, which changes every time.

```bash
hostnamectl

   Static hostname: cybertees
         Machine ID: dc7c8ac5c09a4bbfaf3d09d399f10d96
    Virtualization: xen
  Operating System: Ubuntu 20.04.6 LTS
```

**Answer:** `dc7c8ac5c09a4bbfaf3d09d399f10d96`

---

## Backdoor account

Session records live in binary databases, read with `last`/`lastb`/`lastlog` (not `cat`). Filtering for odd logins surfaces an account that shouldn't exist:

```bash
last -f /var/log/wtmp -F -i | grep -i mirco

mircoser pts/1  <ATTACKER_IP>  Tue Aug  6 00:28:56 2024 - Tue Aug  6 01:16:34 2024
```

`last` truncates the name to eight characters, so I confirmed it in `/etc/passwd`:

```bash
grep mirco /etc/passwd

mircoservice:x:1001:1001:,,,:/home/mircoservice:/bin/bash
```

UID 1001 (a regular user, not a service account), its own home, an interactive `/bin/bash`, and all activity from one external IP — every mark of a backdoor.

**Answer:** `mircoservice`

---

## Persistence cronjob

Persistence is rarely in one place, so I swept every user's crontab:

```bash
for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u "$u" 2>/dev/null | sed "s/^/$u: /"; done

root: @reboot /home/mircoservice/printer_app
```

The malicious entry is in root's crontab and launches a binary from the backdoor account's home at every boot, running as root. (The sweep also returned a couple of benign `ubuntu` entries, which I discarded.)

**Answer:** `@reboot /home/mircoservice/printer_app`

---

## Hidden process

The cron job pointed at the backdoor's home, so I listed what runs under that account:

```bash
ps aux | grep mirco

root  576  /home/mircoservice/.tmp/.strokes
root  914  /home/mircoservice/printer_app
```

`.strokes` stands out: a dot-prefixed name inside a dot-prefixed `.tmp`, hidden from a plain `ls`. The directory gives away its purpose — `strokes.c` (a keylogger source) and `systmd` (a binary posing as systemd, one letter short).

**Answer:** `.strokes`

---

## Processes from the backdoor directory

Both running binaries above execute from under `/home/mircoservice/`: `.tmp/.strokes` and `printer_app` (ignoring my own `grep` line).

**Answer:** `2`

---

## Hidden file in the root directory

Listing `/` with hidden entries turns up the same trick at the top of the filesystem:

```bash
ls -la /

.systmd      # 17088 bytes, identical to the systmd in .tmp
```

`.systmd` is the implant replicated into `/`; `find / -name '*systmd'` shows three copies in all. The room calls this file "in memory", but it is a file on disk — a reminder that true memory-resident artifacts (deleted-but-open files, `memfd:`, tmpfs) are a separate hunt.

**Answer:** `.systmd`

---

## Suspicious services

Locally installed units live in `/etc/systemd/system/`, and `ExecStart` tells you what each one runs:

```bash
cat /etc/systemd/system/backup.service /etc/systemd/system/strokes.service

# backup.service -> ExecStart=/home/mircoservice/backup/sys_backup   Restart=always
# strokes.service -> ExecStart=/home/mircoservice/.tmp/.strokes      Restart=always
```

`strokes.service` runs the keylogger, which is present on disk. `backup.service` points at `/home/mircoservice/backup/sys_backup`, but that directory is empty — the payload is missing. With the binary gone it never settles:

```bash
systemctl status backup.service

● backup.service - updater
     Active: activating (start-pre); 462ms ago
   Cntrl PID: 13946 (sleep)
     CGroup: /system.slice/backup.service
             └─13946 /bin/sleep 5
```

Each cycle runs `ExecStartPre=/bin/sleep 5`, then `ExecStart` fails on the missing binary, and `Restart=always` loops it back; the sleep paces it under the start limit, so it churns in `activating (start-pre)` forever instead of running. Dangling persistence, but still attacker-installed.

**Answer:** `backup.service, strokes.service`

---

## When the account was created

`useradd` writes a `new user` line with the exact timestamp. The log holds binary bytes, so `grep` needs `-a`, and `zgrep` reaches the rotated archives:

```bash
zgrep -a -i 'new user' /var/log/auth.log* | grep mircoserv

Aug  5 22:05:33 cybertees useradd[2067]: new user: name=mircoservice, UID=1001, GID=1001, home=/home/mircoservice, shell=/bin/bash, from=/dev/pts/0
```

`from=/dev/pts/0` — created by hand from an interactive terminal.

**Answer:** `Aug 5 22:05:33`

---

## SSH source IP

Filtering the account's SSH activity shows one recurring source address:

```bash
grep -a -i mircoservice /var/log/auth.log* | grep -a -i ssh
```

**Answer:** `<ATTACKER_IP>` (a single external address; the real value is per-scenario lab data)

---

## Failed SSH attempts

Two sources disagree, and knowing which one is authoritative is the point:

```bash
grep -a -c 'Failed password for mircoservice' /var/log/auth.log   # 6
lastb -i | grep -c mircoser                                        # 8
```

`rsyslog` folds repeated lines into a `message repeated N times` marker that counts as one line but stands for several attempts, so `grep -c` undercounts. `btmp` (read with `lastb`) keeps one row per attempt. Note too the `invalid user microservice` decoy — one transposed letter from the real account — which the `for mircoservice` pattern correctly excludes.

**Answer:** `8`

---

## Malicious package

Every install is logged in `/var/log/dpkg.log`. Filtering the install action (the spaces drop `half-installed`/`configure` noise) surfaces a package that doesn't belong, installed inside the incident window:

```bash
grep ' install ' /var/log/dpkg.log

2024-08-06 01:10:20 install pscanner:amd64 <none> 1.5
```

**Answer:** `pscanner`

---

## Secret code in the package metadata

A Debian package carries attacker-controllable free text in its control metadata. Here the `Description` field was tampered with, readable via `dpkg -l`, `dpkg -s pscanner` or `dpkg -I` on the `.deb` — a reminder to inspect a package's metadata, not just its payload. The value is the room's reward, redacted here.

**Answer:** `REDACTED`

---

## Attack Flow

```mermaid
graph TD
 subgraph ACCESS["INITIAL ACCESS"]
  A["SSH logins from one external IP"] --> B["Backdoor account mircoservice<br/>UID 1001, interactive shell"]
 end

 subgraph PERSIST["PERSISTENCE"]
  C["root cron runs printer_app at boot"]
  D["strokes.service keylogger"]
  E["backup.service sys_backup<br/>dangling, payload missing"]
 end

 subgraph IMPLANT["IMPLANTS"]
  F["Hidden keylogger .strokes from strokes.c"]
  G["Disguised binary .systmd<br/>copied to home, Music and root"]
 end

 subgraph TOOL["TOOLING"]
  H["Malicious package pscanner<br/>planted data in its metadata"]
 end

 B --> C
 B --> D
 B --> E
 B --> F
 B --> G
 B --> H
```

---

## Key Takeaways

**Binary logs need binary-aware tools.** `wtmp`, `btmp` and `lastlog` are read with `last`, `lastb` and `lastlog`, and text logs that carry stray binary bytes need `grep -a`, or grep just reports "Binary file matches" and prints nothing.

**Pick the artifact that counts straight.** A `grep -c 'Failed password'` undercounts because `rsyslog` collapses repeats into a `message repeated N times` marker that reads as one line but stands for several attempts. `btmp` keeps one row per attempt, so it answers "how many failures" cleanly. Knowing which source is authoritative for each question is the whole skill.

**Attackers hide in plain sight.** Dot-prefixed names and directories, binaries that imitate system components (`systmd` for `systemd`), and accounts separated by a single transposed letter (`mircoservice` versus `microservice`) all count on a tired analyst skimming. Cross-check names, paths, UIDs and timestamps instead of trusting one signal.

**Absence is a finding.** A service wired for persistence whose payload is missing from disk is still an indicator: it says an implant was planned or pulled. Don't discard a dangling unit just because its binary isn't there — date the empty directory and note it.

# PATCH AVAILABILITY — php2shell (CVE-2026-109618 / CVE-2026-109619)

**Verified from primary sources on 2026-10-23.** This is the "are we actually patched?" page.

> ⚠️ **Two rules before the tables:**
> 1. **"Patched" = fixed package installed **AND** PHP workers restarted.** Stale worker state
>    survives a package upgrade; an upgraded-but-not-restarted host is **still exploitable**.
> 2. **Patching the application does nothing.** This is a bug in **PHP itself**. WordPress,
>    Drupal, Laravel, Magento, cPanel and plugin updates do **not** fix it — the PHP runtime
>    must be updated.

---

## 0. URGENCY CHANGE (2026-10-27): CISA KEV listed, exploitation confirmed

CISA added **CVE-2026-109618** and **CVE-2026-109619** to the KEV catalog on **2026-10-26** (catalog
2026.10.26) with a **2026-10-29** due date. US federal civilian agencies are bound by that date; for
everyone else it is a strong statement that working exploitation is happening. A researcher also
confirmed working RCE on an Apache mod_php PHP 8.4.26 honeypot (35 shells across three sensors on 24 Oct,
matching the single-worker profile we benchmarked). No named victim organisation is confirmed.

Patch priority is now: (1) PHP runtimes, (2) every embedded-PHP appliance with an exposed management
plane (PAN-OS, Citrix NetScaler, Cisco Expressway), (3) worker restarts everywhere you patched.

## 1. Upstream PHP — official releases (2026-10-21)

| Branch | Fixed version | Notes |
|---|---|---|
| 8.5 | **8.5.12** | |
| 8.4 | **8.4.27** | |
| 8.3 | **8.3.36** | |
| 8.2 | **8.2.35** | Minimum supported branch |

## 2. End-of-life branches — no official release

| Branch | Status |
|---|---|
| **8.1 / 8.0 / 7.4** | **Affected.** No official release. PHP published **minimal source backports** in branches `PHP-7.4-CVE-2026-109618-109619`, `PHP-8.0-…`, `PHP-8.1-…`. You must build from source, or use a distro/LTS backport (Ubuntu ESM and Debian LTS both ship one — see below). |
| ≤ 7.3 | Affected, **no backport**. Migrate or isolate. |

## 3. Ubuntu — USN-8948-1 / USN-8948-2 (priority: critical) ✅

| Release | Package | Fixed version |
|---|---|---|
| **24.04 noble** | php8.3 | **8.3.6-0ubuntu0.24.04.13** |
| **22.04 jammy** | php8.1 | **8.1.2-1ubuntu2.28** |
| 20.04 focal | php7.4 | 7.4.3-4ubuntu2.29+esm5 *(ESM)* |
| 18.04 bionic | php7.2 | 7.2.24-0ubuntu0.18.04.17+esm14 *(ESM)* |
| 16.04 xenial | php7.0 | 7.0.33-0ubuntu0.16.04.16+esm22 *(ESM)* |
| 14.04 trusty | php5 | 5.5.9+dfsg-1ubuntu4.29+esm18 *(ESM)* |

```sh
sudo apt update && sudo apt install --only-upgrade 'php*'
sudo systemctl restart apache2   # and/or php*-fpm
```
**Note the ESM rows:** Ubuntu users on EOL releases **do have a supported patch path** — this is
not a "no fix available" situation.

## 4. Debian ✅ (both current branches now fixed)

| Release | Package | Fixed version | Advisory |
|---|---|---|---|
| **trixie (13)** | php8.4 | **8.4.27-1~deb13u1** | **DSA-6574-1** |
| **bookworm (12)** | php8.2 | **8.2.35-1~deb12u1** | **DLA-4848-1** |
| sid | php8.4 | 8.4.27-1 | — |
| forky (14) | php8.4 | 8.4.26-1 — **still vulnerable** | — |

⚠️ **Debian 12 bookworm is now fixed** (security pocket). It was *not* fixed on 21–22 Oct; if
your notes say otherwise, they are out of date.

## 5. RHEL / CentOS / Alma / Rocky — verify with your vendor ⚠️

**Not independently verified at publication time.** What is known:
- The **Remi repository** (`rpms.remirepo.net`) — very common on RHEL-family hosts — did **not**
  publish the fix on 21 Oct; the PHP Foundation indicated the volunteer-run repo would not ship
  that day.
- Distribution PHP packages (if you use them) follow your distro's advisory stream.

**AlmaLinux and Rocky Linux fixed builds are now documented (9 Nov).** The NCSC-NL inventory merged
vendor-errata evidence for both distributions, with the fixed package scopes below. Confirm the exact
package on the host, since module streams are assessed separately:

| Distribution / stream | Fixed build |
|---|---|
| AlmaLinux 10 default PHP (8.3) | **8.3.36-1.el10_2** (ALSA-2026:87070) |
| AlmaLinux 10 `php8.4` | **8.4.27-1.el10_2** (ALSA-2026:87071) |
| AlmaLinux 8 `php:7.2` / `php:7.3` | **7.2.24-1.module_el8.10.0+4315+7b734bf3.alma.1** / **7.3.20-1.module_el8.10.0+4316+90ea5fe5.alma.1** |
| AlmaLinux 8 `php:7.4` / `php:8.0` / `php:8.2` | **7.4.33-8.module_el8.10.0+4321+cf5fd4bb** / **8.0.30-1.module_el8.10.0+4319+26f10322.alma.1** / **8.2.35-1.module_el8.10.0+4323+fc907035** |
| AlmaLinux 9 default PHP (8.0) / `php:8.1` / `php:8.2` / `php:8.3` | **8.0.30-8.el9_8.1** / **8.1.32-1.module_el9.8.0+326+528679fc.alma.1** / **8.2.35-1.module_el9.8.0+329+e5668d75** / **8.3.36-1.module_el9.8.0+330+fdc30075** |
| Rocky Linux 10 / 9 / 8 fixed streams | equivalent RLSA rebuilds of the RHSA/Alma builds above (RLSA-2026:87070/87071/87151/87072/87079/87080/87073, plus Rocky 8 `php:7.4` and `php:8.2`) |

**Recorded as Investigation, not fixed:** Rocky Linux 8 `php:7.2`, `php:7.3`, `php:8.0` and Rocky Linux 9
`php:8.1`. Absence of a vendor assessment for a stream is not evidence that it is unaffected — treat those
streams as needing manual confirmation.

**Action:** check the package *origin* on each host (`rpm -qi php`), not just the version
string — a host can look patched and still be running Remi bits, or vice versa.

## 6. Containers — official `php` images published 2026-10-21 ✅

Verified present on Docker Hub: **`php:8.5.12-apache`**, **`php:8.4.27-apache`**,
**`php:8.3.36-apache`**, **`php:8.2.35-apache`** (all published 2026-10-21).

⚠️ **Base-image drift caution:** the floating `php:8.4.x-apache` tag has moved from Debian 12
to Debian 13 in recent builds, which changes glibc and therefore heap behaviour. Pin an explicit
tag (and ideally a digest) rather than tracking a floating tag.

## 7. Applications do not need patching — the runtime does

| You run | What to patch |
|---|---|
| WordPress / Drupal / Joomla / Magento | **PHP runtime only.** No plugin/theme/core update addresses this. |
| Laravel / Symfony / generic PHP apps | **PHP runtime only.** |
| cPanel / Plesk / shared hosting | Your provider must update the PHP packages; check cPanel's EasyApache 4 PHP versions. |
| Appliances / vendor products bundling PHP | **Vendor firmware.** You cannot patch PHP yourself — isolate management interfaces meanwhile. |

## 8. Verify a host (copy-paste)

```sh
# 1. What PHP is actually serving requests? (CLI version can differ!)
curl -s http://localhost/phpinfo-check.php | grep -o 'PHP Version [0-9.]*'
# or
php -v | head -1

# 2. Is it at a fixed level?
#    8.5 >= 8.5.12 | 8.4 >= 8.4.27 | 8.3 >= 8.3.36 | 8.2 >= 8.2.35

# 3. Has the worker been restarted since the package upgrade? (compare times)
systemctl show -p ActiveEnterTimestamp php8.3-fpm apache2 2>/dev/null

# 4. Debian/Ubuntu package state
dpkg -l | grep -E '^ii\s+php' | awk '{print $2, $3}'
#    then compare against the tables above
```

## 7b. ⚠️ Palo Alto Networks PAN-OS / Panorama — affected; **fixes now shipping (since 25 Oct)**

PAN-OS and Panorama are **affected** by both CVEs, with **no special configuration required**.
**All 20 hotfix builds are released.** The final build, `11.1.7-h12`, shipped on 29 Oct. PAN's advisory
records **Exploitation Status: active exploitation targeting the management interface when exposed to the
internet** (TLP:AMBER, CVSS-BT 9.2). PAN rates its own product impact **CVSS-B 8.7 HIGH** (suggested
urgency: MODERATE).

| Branch | Fixed builds | Status |
|---|---|---|
| 12.2 | `12.2.4-h1` | released 27 Oct |
| 12.1 | `12.1.7-h11` · `12.1.4-h13` · `12.1.10-h3` | all released by 29 Oct |
| 11.2 | `11.2.10-h16` · `11.2.7-h23` · `11.2.13-h4` · `11.2.16-h1` · `11.2.4-h23` | all released by 29 Oct |
| 11.1 | `11.1.4-h38` · `11.1.6-h40` · `11.1.10-h36` · `11.1.13-h16` · `11.1.16-h4` · `11.1.7-h12` | all released by 29 Oct |
| 10.2 | `10.2.18-h13` · `10.2.13-h27` · `10.2.16-h12` · `10.2.7-h39` · `10.2.10-h42` | all released by 29 Oct |


**UPDATE 2026-10-26 — hotfixes have begun to ship.** Palo Alto's advisory carries its own timeline:
*"2026-10-26 Removed the ETAs for 11.1.4-h38, 11.1.6-h40, 11.1.10-h36 and 11.1.13-h16 as these versions
are released"* and *"2026-10-25 … removed the ETA for 10.2.18-h13, 11.1.16-h4 and 11.2.10-h16 as these
versions are released"*. PAN-OS release notes confirm each build "includes a fix to address
CVE-2026-109618".

| Status | Builds |
|---|---|
| **Released 25 Oct** | `10.2.18-h13` · `11.1.16-h4` · `11.2.10-h16` |
| **Released 27 Oct** | `10.2.13-h27` · `10.2.16-h12` · `12.1.7-h11` · `12.2.4-h1` · `11.2.7-h23` · `11.2.13-h4` · `11.2.16-h1` (timeline confirmed 28 Oct) |
| **Released 26 Oct** | `11.1.4-h38` · `11.1.6-h40` · `11.1.10-h36` · `11.1.13-h16` |
| **Released 29 Oct** | `10.2.7-h39` · `10.2.10-h42` · `11.2.4-h23` · `12.1.4-h13` · `12.1.10-h3` |
| Released 29 Oct | **`11.1.7-h12`** — **no builds remain pending** |

**Action:** if your branch has a released build, upgrade now (maintenance window, then verify the
management interface is reachable only from trusted sources). Branches still pending keep the interim
controls below. **Panorama is covered by the same maintenance releases** (the advisory lists PAN-OS and
Panorama together; upgrade Panorama to the same hotfix for its train). **WF-500 / WF-500-B are not affected**
(vendor correction, 23 Oct; verified 26 Oct). Confirm build existence on the
advisory page before scheduling — PAN revises ETAs.

**Interim mitigations (for branches without a released fix):**
1. **Restrict management-plane access** — never expose the MGT interface to the internet.
2. Enable the **full current** Threat Prevention ID list — **543004, 97622–97625, and the wider set added 24 Oct (`97643`, `97647`, `97649`, `97652`, `97653`, `97656`–`97659`, `97662`–`97664`, `97670`–`97674`, `97676`–`97678`) — content **9162+, 9163, 9164+****. ⚠️ **Updated 24 Oct:** the list
   grew from 5 to 25 signatures; enabling only the original five leaves you under-covered. Verify the
   content version is **≥9164**.
   These only help if the firewall sees management traffic: route MGT through a DP port, replace
   the inbound management certificate, **decrypt inbound management traffic**, and enable threat
   prevention on management services.
3. **Frontier Virtual Patching (ATP Plus)** on PAN-OS 12.2.4+ — Threat ID 543004.

**Not affected:** GlobalProtect App, Prisma (Access/Cloud/SD-WAN), Cortex XDR/XSIAM/XSOAR/Xpanse,
Cloud NGFW. **Already remediated:** Cortex XCORE (21 Oct), WildFire Cloud (22 Oct).

**Not affected (corrected 23 Oct):** **WildFire appliances WF-500 / WF-500-B** (all versions). Earlier
23 Oct text listed them as affected; the vendor corrected this the same day. Also affected:
**Panorama** (all versions) — **affected, and fixed by the same PAN-OS maintenance releases**: the advisory
states the issue applies to "PAN-OS software on PA-Series and VM-Series firewalls and on Panorama (virtual and
M-Series)" and publishes one shared hotfix table. Upgrade Panorama to the same build for its train (for
example 11.2.4-h23, 11.1.7-h12, 10.2.7-h39) as it becomes available. This replaces the earlier "no fix date"
line: PAN never published a separate Panorama row, which we had read too literally (see dossier §56).

**Scope:** the HTTPS management web UI **and the XML API service**, plus dataplane interfaces that
carry a **management profile**. GlobalProtect portal/gateway and captive portal are **not** affected.

**Impact note:** PAN's vector is `VC:N/VI:N/VA:H` — it assesses **outage**, not data compromise, and
says it is unaware of exploitation against its products. Public PoCs do **not** bypass ASLR on
x86-64; a private working exploit exists. See `PAN-OS-EXPOSURE.md`.

**Industrial:** Siemens **RUGGEDCOM APE1808** hosting PAN-OS is affected (**SSA-566512**) — contact
Siemens support; no self-service fix.

**Note:** you cannot patch the appliance's embedded PHP — only PAN-OS maintenance releases apply.


## 8c. Appliance and platform vendors beyond PAN-OS (added 2026-10-27)

Several appliance vendors embed PHP. These are the ones with published php2shell positions. Check the
vendor advisory before acting, because fixed "releases" are sometimes future plans rather than downloads.

### Citrix NetScaler ADC / NetScaler Gateway — IMPACTED, fixes published 27 Oct

Advisory: **CTX697263**, *"Citrix Security Advisory for CVE-2026-109618 and CVE-2026-109619"*, severity
critical, created 22 Oct, **updated 27 Oct** (remediation versions updated). NetScaler ADC and NetScaler
Gateway are impacted.

| Product | Fixed versions |
|---|---|
| NetScaler ADC / Gateway 14.1 | **14.1-73.49** and later |
| NetScaler ADC / Gateway 13.1 | **13.1-64.32** and later 13.1 releases |
| NetScaler ADC 14.1-FIPS | **14.1-73.49 FIPS** and later |
| NetScaler ADC 13.1-FIPS / 13.1-NDcPP | **13.1.37.286** and later |

Not impacted (vendor list): NetScaler Console, Citrix Analytics, Endpoint Analysis, Endpoint Management,
Observability, Secure Access, Secure Private Access, Session Remote Start, Virtual Apps and Desktops,
Workspace App, StoreFront, Provisioning, eLux Scout, XenServer. Citrix-managed cloud services were
remediated before publication, so cloud customers need no action.

Citrix's mitigation guidance is again about **management access**: restrict the management interface to
trusted networks until the fixed build is installed. Treat a NetScaler management interface the same way
you would treat PAN-OS MGT.

### Cisco — PARTLY AFFECTED, mostly fixes not yet available

Advisory: *"Vulnerabilities in PHP Affecting Cisco Products: October 2026"*
(cisco-sa-php-october26-Jj384Daq), **last updated 6 Nov 14:21 GMT, version 1.11 — marked Final**. Cisco's
rule: a product not listed is not affected. v1.11 marks the URWB / Unified Industrial Wireless fix as
**available**, and adds Snort rules **1:67375, 1:67359, 1:67360** for the advisory.

| Cisco product | Bug | Fixed release |
|---|---|---|
| Expressway Series / Expressway Select Series | CSCwx37062 | **15.5.21**, availability date TBD |
| Ultra-Reliable Wireless Backhaul (URWB) / Unified Industrial Wireless Software | CSCwx37073 | **26.2.1.9, now available** (v1.11, 6 Nov; v1.10 had it planned for November 2026 and corrected the version from 27.1.1; v1.8 had said March 2027). Requires administrator authentication, CVSS 6.6, workaround available |
| Duo Access Gateway | — | **3.2.0** (released) |
| Identity Services Engine (ISE) Portal Builder | — | **Fix deployed, no customer action required** (v1.10; earlier v1.9 said offline for remediation) |

Cisco lists workarounds in the relevant bug IDs. Planned release versions are not downloads: confirm in the
Cisco download channel before scheduling.

### QNAP, Xerox, Trend Micro, OroCommerce — vendor-confirmed fixed scopes (12 Nov)

Added from NCSC-NL PR #84, which merged on **2026-11-12 11:39 UTC** and moved the inventory to
**972 products tracked, 212 vulnerable, 213 fixed** (status "12 November 2026 08:56 CET"). These are
vendor-published fixes, not our testing; we read the QNAP advisory directly (see below).

| Product / scope | Fixed version | Source |
|---|---|---|
| Cisco URWB / Unified Industrial Wireless | 26.2.1.9 | Cisco advisory v1.11 (see the Cisco section) |
| QNAP QNE (ADRA) | **1.0.7.q327** | QSA-26-19 |
| Xerox AltaLink 82xx/81xx, EC81xx | **123.xxx.006.29800** | XRX26-016 v6 |
| Xerox VersaLink C/B415, C/B625, C/B620 | **123.xxx.006.30100** | XRX26-016 v6 |
| Trend Micro Apex One 2019, Japanese Windows | **Critical Patch 20113** | KA-0025018 / KA-0024807 |
| Trend Micro Apex Central 2019, Japanese Windows | **Critical Patch 7351** | KA-0025014 / KA-0024807 |
| OroCommerce on OroCloud | managed environments patched 22 Oct | Oro security update |

**Still Vulnerable on the same evidence:** Xerox AltaLink **C80xx/B80xx/EC80xx** (XRX26-018 is a
configuration mitigation), **WorkCentre 3655/3655i, EC7836/EC7856** (mitigation patch `1088114v1.dlm`),
generic **Apex One / Apex Central** (new patches are Japanese-Windows scoped), **self-hosted
OroCommerce**, **Observium** (request filtering, not a fixed interpreter), **Fiery DFE** and the Xerox
Worldwide Ticketing Tool. A mitigation patch does not close the finding.

**Verification note:** we confirmed the QNAP advisory text ("QNE (ADRA) 1.0.7 and earlier → Resolved,
1.0.7.q327") and reached the Trend Micro and Xerox pages; the OroCommerce page returned 403 to our
fetcher, so treat that row as vendor-cited rather than independently checked here.

### Siemens — RUGGEDCOM APE1808 plus a software portfolio (expanded 29–30 Oct)

**RUGGEDCOM APE1808 (with PAN-OS):** advisory **SSA-566512** (2026-10-23, V1.0): **RUGGEDCOM APE1808**
devices running PAN-OS are affected in **every listed PAN-OS branch: 10.2, 11.1, 11.2, 12.1, 12.2**. Siemens
directs customers to the Palo Alto Networks advisories; the PAN-OS fix chain in section 7b is the remediation,
and the APE1808 must follow its branch's PAN-OS release. No separate Siemens firmware fix.

**Software products:** advisory **SSA-166980** (V1.2, updated **29 Oct**) now lists a much wider affected
portfolio than the appliance. **Most of it has no fix.** Affected entries include:

| Siemens product | Fix status |
|---|---|
| AMIS TS (all versions) | **No fix available** |
| blueplanet 360 NX3 M6 WM OD IISX (and `- S`) | **No fix available** |
| Energy Engage V2.0SP9 | **No fix planned** |
| Energy Engage V3.1SP1 | Upgrade PHP to 8.1.34 release 6 |
| Spectrum Power 3 (IHM/NagiosXI on RHEL 7) | Red Hat PHP patch for RHEL 7 |
| Spectrum Power 4 (Nagios/Zabbix, Web Office Portal V3.0–3.2, HISViews V1.0) | **No fix available** |
| Spectrum Power 7 (IHM/NagiosXI) | Red Hat PHP patch for RHEL 8/9 |
| Spectrum Power TG (WebConsole/WebQuery on Windows) | Upgrade PHP to 8.5.12 |

**New, 24 November: Siemens Energy SSA-862892** (V1.0, CVSS 3.1 **9.8** / CVSS 4.0 9.2) covers
**CP61850 (6DD7050-0AA80) for Simatic TDC, all versions >= V3.5.4**, affected by **both**
CVE-2026-109618 and CVE-2026-109619. **Currently no fix is available**; Siemens Energy says to contact
customer service for a firmware update via normal procedures, and to review defence-in-depth controls,
especially network-layer restrictions so the configuration interface is not reachable from other
segments. CP61850 devices are typically on separate LAN segments, which limits exposure but does not
remove it. NVD added this advisory as a reference to both CVEs on 24 November (refs now 13 and 20).

A companion advisory, **SSA-566435 (V1.4, updated 30 Oct)**, lists products Siemens has determined are **not
affected** (component not present). NVD added both SSA-166980 and SSA-566435 as references to both CVEs on
30 Oct (refs now 11 for 109618, 19 for 109619). The practical point for energy/SCADA estates: this is no
longer only an appliance question; the affected list includes grid and energy-management software, and where
Siemens says "no fix available" the mitigation is exposure reduction (management/web interfaces off untrusted
networks) plus compensating controls.

Why this matters for scanning: NVD added Siemens CPE entries (`ruggedcom_ape1808_firmware`,
`ruggedcom_ape1808`) to both CVEs on 2026-10-28, so CPE-based scanners will flag these industrial edge
devices. They are PAN-OS hosts, not a separate PHP runtime.

### Fortinet — FortiSOAR fixes confirmed via NCSC-NL inventory (9 Nov)

Fortinet's PSIRT advisory **FG-IR-26-186** confirms both CVEs affect **FortiSOAR** and **FortiSOAR PaaS**,
with fixes available:

| Product | Fixed releases |
|---|---|
| FortiSOAR / FortiSOAR PaaS | **8.0.1 or later**; **8.0.0 + Security Patch #2**; **7.6.7 or 7.5.4 + Security Patch #1** |

The patches update bundled PHP to **8.2.35**. Two calibration points matter when you brief this:
Fortinet describes the confirmed impact as **PHP-service and GUI availability (denial of service)**, scored
**CVSS 3.1 5.3**, which is narrower than the upstream RCE description and narrower than our own benchmark
results on stock PHP. Treat "Fortinet rates it 5.3" and "PHP rates the underlying bug critical" as both
true but not interchangeable. Unpatched older releases remain affected; 7.6.8 and 7.5.5 were described as
upcoming at the time of the merge. NCSC-NL recorded this in a 6 Nov commit, merged **9 Nov 08:39 UTC**
(PR #83).

### Other vendor positions worth checking (not tracked in detail here)
Red Hat, Ubuntu, Debian, cPanel, Plesk, Sophos and Veeam have published positions; the distributions are
covered in sections 3 to 5 above. Broadcom has a portfolio response with isolated affected products
(Symantec Endpoint Protection Manager, Carbon Black App Control Server, CloudSOC SpanVA). If your estate
includes an appliance not listed here, the vendor advisory is the only reliable source.

## 8d. Appliance compromise confirmed (27→29 Oct) — PAN-OS named, Unit 42 verified, 25 rooted servers

Dream Group reports a real-world chain on **Palo Alto Networks PAN-OS** management servers (**PHP 8**, **appweb**,
which also fronts the GlobalProtect portal) using a custom PHP2Shell exploit plus **Fragnesia
(CVE-2026-46300)** kernel LPE to gain root on **25 servers**, three in a US government-affiliated environment.
**Palo Alto Networks' Unit 42 has independently verified the attacker's tooling and results**, and PAN's
advisory records active exploitation against internet-exposed management interfaces. **No victim organisation
has named itself; vendor IOCs are on Palo Alto's site.**

**What this means for patching:**
- The appliance's management interface was the entry point. Any internet-exposed appliance management
  interface running an affected PHP build is in the demonstrated attack path.
- **Two patch layers:** the PHP runtime fix (vendor firmware or backported package) **and** the kernel fix
  for CVE-2026-46300. Patching only PHP leaves the root escalation available. **Both are now KEV-listed:**
  PHP2Shell due **29 Oct**, Fragnesia (CVE-2026-46300) added 28 Oct and due **31 Oct**.
- The report does not name the vendor, so use the vendor-advisory checks in section 8c for every appliance
  you own, and treat "runs PHP 8.0.30" as a reason to look harder.
- Detection guidance (web shell, reverse SSH tunnel, `/etc/pam.d/su` tampering, AD spray from management
  server) is in `04-hunting/incident-firewall-root-2026-10-25.md`.

## 8b. CVE-2026-115560## 8b. CVE-2026-115560 — no patch yet; mitigate by configuration

PHP published an **informational advisory** on 2026-10-23 (session upload progress) assigning
**CVE-2026-115560**. **There is no patch yet** — it is queued for the next regular release.

**Only relevant if all three are true:** `session.serialize_handler` is set to `php_binary` or
`php_serialize` in config, the application switches it to `php` at runtime with `ini_set()` before
`session_start()`, and `session.upload_progress.enabled` is on.

**Mitigation (public since 21 Oct):** set `session.upload_progress.enabled=0`. This is already
step 1 of the containment order in `06-soc-triage/INCIDENT-RESPONSE.md` — **if you applied it,
nothing further is required.** PHP describes the issue as an *"unlikely RCE vector"* and notes that
apps which never change the serialize handler at runtime can leave upload progress enabled.

**This is not a bypass of the 8.5.12 / 8.4.27 / 8.3.36 / 8.2.35 fixes** — see
`CLARIFICATION-second-vulnerability-claim.md` §6.

## 8e. Unresolved CGI SAPI claim (28 Oct) — separate issue, precaution only

A Full Disclosure post (27 Oct) claims a **PHP-CGI `PATH_INFO` pointer underflow** (CVE-2019-11043 class,
`sapi/cgi/cgi_main.c`) and labels it CVE-2026-109618. The defect is real (upstream PR **php-src#23411** is
open), but the **CVE mapping is contested**: the official advisory and release describe OOM corruption, and
PR #23411 is **not merged**, so it is not fixed by the 21 Oct release as the post claims.

**What to do:** keep the official CVE actions (patch, disable `session.upload_progress`), and **additionally**
set `cgi.fix_pathinfo=0` if you run CGI or FPM with the default `1`. That is cheap defense-in-depth against an
unpatched, separate issue, not a substitute for patching. Do not cite the post's exposure figures.

## 9. Fleet status summary## 9. Fleet status summary (2026-10-23)

| Population | Status |
|---|---|
| Upstream PHP 8.2–8.5 | ✅ fixed |
| Upstream PHP 7.4 / 8.0 / 8.1 | ⚠️ source backports only |
| Upstream PHP ≤ 7.3 | ❌ no fix — migrate/isolate |
| **Ubuntu (all supported + ESM)** | ✅ **fixed — USN-8948-1/-2** |
| **Debian 13 trixie** | ✅ fixed — DSA-6574-1 |
| **Debian 12 bookworm** | ✅ **fixed — DLA-4848-1** |
| Debian forky (14) | ❌ still vulnerable |
| RHEL family / Remi | ⚠️ **verify with vendor** |
| Official Docker `php` images | ✅ fixed tags available (2026-10-21) |
| Appliances embedding PHP | ⚠️ vendor firmware only |

**Sources:** php.net release announcements; Ubuntu CVE tracker + USN-8948-1/-2; Debian Security
Tracker (DSA-6574-1, DLA-4848-1); Docker Hub `library/php`; PHP advisory GHSA-w8hw-w9fx-j79w /
GHSA-6wmf-4rv5-p3rp.


## 10. Known regression introduced by the fixed releases (2026-10-24)

The 21 October security releases changed the garbage collector. **8.4.27 and 8.5.12 introduce a
double-free in SimpleXML**: when an object converted via `json_encode()`, `(array)` or
`get_object_vars()` (i.e. the everyday `json_decode(json_encode($xml), true)`) is collected in a
reference cycle, PHP aborts the worker with `zend_mm_heap corrupted`.

| | |
|---|---|
| Upstream issue | [php-src#24488](https://github.com/php/php-src/issues/24488) — closed, `Status: Verified` |
| Affects | PHP 8.4.27 and 8.5.12 (introduced by the security release); 8.3.36 / 8.2.35 not affected by this change |
| Impact | Availability only — crashed worker, no memory corruption primitive demonstrated |
| Fix | Merged upstream 22 October, **not in any released build** as of 2 November (latest releases remain 8.5.12 / 8.4.27 / 8.3.36 / 8.2.35) |
| What to do | Stage the upgrade; search for the conversion pattern on SimpleXML objects; know the crash signature. **Do not roll back to a vulnerable PHP build.** |

**Other PHP follow-ups, none of which change the php2shell patch advice.** These are not bypasses of the
php2shell fixes and PHP does not treat them as re-opening CVE-2026-109618/109619:

| Issue | State at 2 November | Relevance |
|---|---|---|
| [`php-src#24481`](https://github.com/php/php-src/issues/24481) — `unserialize()` re-entrancy UAF | **closed 30 Oct**, fix in source, **not in any release**; no CVE | Reachable when the application unserializes attacker-controlled data, or by code already executing. Not a php2shell bypass |
| [`php-src#24674`](https://github.com/php/php-src/issues/24674) — same UAF via `SplObjectStorage::__unserialize()` and other routes | **open**; fix PR [`#24751`](https://github.com/php/php-src/pull/24751) **open against master, unmerged** | Further entry points to the same class of bug. One tracker claims the fix is aimed at the next major only; that is their reading, the PR itself targets master |
| [`CVE-2026-115560`](https://www.php.net/archive/2026.php#2026-10-23-1) | **unfixed in any release**; `session.upload_progress.enabled=0` is the mitigation | Already in our guidance; see §8e |

Practical read: patching to the 21 October releases remains correct and closes php2shell. These three are
separate, lower-impact issues that will land in a later PHP release; keep `session.upload_progress.enabled=0`
until then, and if you run SimpleXML conversions in reference cycles, plan for the #24488 crash.

**Scheduled PHP security release, 19 November 2026 (announced 18 November, verified).** The PHP security
team announced security releases for **Thursday, 19 November 2026 between 14:00 and 14:30 UTC**, in its
regular four-week cycle, covering all supported versions. The highest severity is **CRITICAL**; the team
says those CRITICAL issues require non-default configuration or uncommon setups. Fixed version numbers and
technical details will be published with the releases. Treat this as the window in which the follow-up
fixes above may land: prepare to upgrade promptly, then read the release notes to see exactly which issues
are fixed. Do not roll back to a vulnerable build to avoid the pending changes, and do not assume
CVE-2026-109618/109619 guidance changes before the notes say so.

## 11b. Scheduled PHP security release, 17 December 2026 (announced 16 December, verified)

PHP announced on **16 December 2026** security releases for **Thursday, 17 December 2026, between 14:00 and
14:30 UTC** (regular four-week cycle, all supported PHP versions). **Highest severity: CRITICAL**, with the
qualifier that the CRITICAL issues require **non-default configuration or uncommon setups**. No CVE
identifiers or fixed versions are published in advance; details come with the releases.

Until the releases publish, the current patched builds remain **8.5.13 / 8.4.28 / 8.3.37 / 8.2.36** (19 Nov)
and **8.6.0** GA. This announcement is **not** a sign that CVE-2026-109618/109619 have been re-opened; it is a
new cycle, and the 17 December changelogs should be checked for new CVEs, for anything affecting the two
php2shell issues, and for #24481 or #24674.

## 13. PHP security releases of 17 December 2026

Released **2026-12-17**: **PHP 8.2.37, 8.3.38, 8.4.29, 8.5.14 and 8.6.1** (security releases), fixing **14
CVEs** in the same set across all five branches: CVE-2026-151113, CVE-2026-150630, CVE-2024-8928,
CVE-2026-150387, CVE-2026-151070, CVE-2026-151083, CVE-2026-151112, CVE-2026-150728, CVE-2026-151055,
CVE-2026-151056, CVE-2026-128988, CVE-2026-150185, CVE-2026-150690 and CVE-2026-150691 (Apache module
memory issues, FPM status XSS, MySQLnd SQL injection and over-reads, PDO Firebird, session path leak, SOAP
crashes, shell escaping command injection, OPcache/JIT memory corruption).

The changelogs contain **no reference to CVE-2026-109618/109619, #24481 or #24674**; the 19 November fixes
(CVE-2026-115560, CVE-2026-129538) remain in place. **Upgrade to 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1.**

## 12. PHP security releases of 19 November 2026 (update)

**Released 2026-11-19:** PHP **8.5.13, 8.4.28, 8.3.37 and 8.2.36** (security releases) and PHP **8.6.0**
(GA). These are the releases the 18 November announcement referred to; details and fixed versions were
published with them. Verified from php.net release pages, each release's changelog and NEWS.

**Tracked follow-ups:**

| Issue | Outcome on 19 Nov |
|---|---|
| **CVE-2026-115560** — session serializer mismatch to RCE | **FIXED** in all four security releases (GHSA-658j-r8rw-q6mx). **NVD record published 19 Nov 15:17 UTC**: status `Received`, **CVSS 4.0 9.2** (security@php.net), CWE-20 / CWE-502 |
| **php-src#24488** — SimpleXML GC double-free from 8.4.27/8.5.12 | **FIXED and released**: fix merged to 8.4/8.5 branches 22 Oct; listed in 8.4.28 NEWS; carried in 8.5.13 |
| **php-src#24481** — `unserialize()` re-entrancy UAF | **Not confirmed shipped**: issue closed 30 Oct, but the branch fix PR was closed unmerged and no NEWS reference exists. Do not claim fixed |
| **php-src#24674** — same UAF, further routes | **Not fixed**; PR #24751 still open against master |
| **PHP-CGI PATH_INFO underflow** (separate from CVE-2026-109618) | **CVE-2026-129538**, fixed in all four releases; **PR #23411 closed 19 Nov as fixed**, maintainer comment cites GHSA-5j3f-64r7-f564 in 8.4.28 / 8.5.13 / 8.6.0 |

**Also fixed in these releases** (not php2shell): CVE-2026-129474 (magic-backtrace UAF RCE),
CVE-2026-129182 (`last_fatal_error_backtrace` UAF), CVE-2026-129496 (timezone cache UAF RCE),
CVE-2026-129501 (DOM double free), CVE-2026-129291 (FPM epoll UAF LPE), CVE-2026-129289 (FPM request
smuggling), CVE-2026-129292 (FPM status XSS), CVE-2026-128090 (PHAR signature bypass),
CVE-2026-129506 / CVE-2026-15353 (SOAP), CVE-2026-126714 (session file overwrite RCE),
CVE-2026-129481 (session shutdown UAF), CVE-2026-128064 (URL plaintext), CVE-2026-127960 (header DoS),
CVE-2026-48841 (uriparser), CVE-2026-129438 (URI serialization).

**What to do:** upgrade to 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 (or 8.6.0 where appropriate), then
**restart the PHP workers**. The `session.upload_progress.enabled=0` workaround can be retired on hosts
verified to run a fixed runtime; it remains reasonable defence-in-depth where applications do not need
the feature. Stage SimpleXML-heavy applications before rollout because #24488's fix is new. Nothing in
these releases re-opens CVE-2026-109618/109619 or changes the 21 October php2shell guidance.

## 11. Community mitigation for hosts that cannot patch (third-party)

`HOSTED-POWER/php_uploadprogress_guard` — a native PHP extension that mirrors the official fix for
CVE-2026-109618/109619 on unpatched PHP, forces `session.upload_progress.enabled=0` (covering
CVE-2026-115560), and applies upstream fixes for three open PHP issues (CVE-2026-115560, the `unserialize()` UAF, and the
SimpleXML regression) by patching from inside the extension. **v3.2.6 (2 November)** fixed a
fiber-isolation bug in the module itself: with PHP 8.1+ fibers, its saved `unserialize()` state could be
restored after another fiber freed it. **v3.2.7 (12 November)** is the current release: it isolates
`unserialize()` state across `session_start()`/`session_reset()` as well, clears ext/filter's copy of a
dropped form, and lets PHP release cached chunks before the upload-progress headroom guard refuses a
request. Its README states that it covers all three unreleased PHP issues by default, including
CVE-2026-115560, and that the php2shell layers step aside on an already-patched PHP. Those are the
author's claims: **we have not tested this module at any version.** Prebuilt for Linux x86_64/aarch64 and
Windows x64, with checksums (release assets: `hp_uploadprogress_guard-3.2.7.tar.gz`,
`hp_uploadprogress_guard-3.2.7.zip`, `SHA256SUMS`).

**Caveats:** third-party native extension loaded into the web server — supply-chain and stability
risk. It is **not** a substitute for the official fixed builds. Recommended only where patching is
genuinely impossible, after source review, checksum verification and staging tests.

## Government-maintained vendor/product status — NCSC-NL (TLP:CLEAR)

An independent, continuously updated **vendor-by-vendor** status list is maintained by the Dutch
government CERT:

- Repo: https://github.com/NCSC-NL/php2shell — **298★ / 101 forks**, created 21 Oct, updated hourly
- Machine-readable layout: `software/software_list_<letter>.md` (31 files), plus
  `software/changelog_software_list.md` (changes), `detection_mitigation/`, `tools/`, `tests/`
- Per product: supplier, product, versions, **status for CVE-2026-109618 / CVE-2026-109619**
  (`Vulnerable` / `Fix` / `Not vuln` / …), and links to the vendor's own advisory
- TLP:CLEAR — safe to redistribute

**Current inventory (1 Dec, merged 7 Dec):** **980 products tracked, 211 vulnerable, 222 fixed** (status
"1 December 2026 08:42 CET"), after **PR #86 merged 7 December 07:29 UTC**. The four additions are fixed
hosted services: **EspoCRM official Docker images (10.0.10 / 9.3.10)**, **EspoCRM SaaS**, **WoltLab Cloud**
and **XenForo Cloud** (PHP 8.3.36). Previous state: **976 / 211 / 218** (18 Nov, PR #85). PR #85 reviewed 304
Investigation/Vulnerable entries and added **five vendor-confirmed fixed scopes**: **RHEL 9 php:8.4
module** (php-8.4.27-1.module+el9.9.0+25112+f4f032cf, **RHSA-2026:97880**); **Trend Micro Apex Central
2019 English Windows** (Critical Patch 7351, PHP 8.2.35); **Trend Micro Apex One 2019 on-prem English
Windows** (SP1 Critical Patch 20113); **X-Cart hosted stores** on patched PHP 7.4+ (vendor-confirmed 5
Nov); **Xerox Worldwide Ticketing Tool** (hosted service remediated, XRX26-016 v7, no build published).
Two entries we had carried as retained-vulnerable are now fixed: **Apex One / Apex Central English
Windows** (previously only Japanese Windows) and **Xerox Worldwide Ticketing Tool**. Language-edition
and hosting distinctions still matter. PR #85 also corrected timestamps on earlier entries. See dossier
§69.6.

**Why it matters for us:** it closes the gap our patch matrix cannot cover — **embedded PHP in
commercial appliances**. Every "can't patch this product" question now has an authoritative place to
start. Entries are investigation leads unless backed by a vendor advisory (the repo says so itself).

**Cross-check on PAN-OS:** NCSC-NL lists PAN-OS 12.2/12.1/11.2/11.1/10.2 and Panorama as
**Vulnerable, fixed releases not yet announced** — independently consistent with our
`PAN-OS-EXPOSURE.md` assessment (fixes pending, ETAs 27–30 Oct).

**Usage:** filter by your product inventory; for each hit follow the vendor link for the fix version.
Do not treat "Not vuln" as a permanent state — the list is updated daily and vendors revise.

### ✅ RESOLVED 2026-10-27 — 10.2 branch documentation confirmed by advisory

The advisory was updated on **27 Oct** and now lists `10.2.13-h27` and `10.2.16-h12` as released (their
ETAs were removed). The earlier note below records what the docs-first state looked like; it is history now.

The per-release **"Addressed Issues" pages for `10.2.13-h27` and `10.2.16-h12` are published** and both
state: *"The PAN-OS 10.2.13-h27 / 10.2.16-h12 release includes a fix to address CVE-2026-109618."*
The **advisory had not yet flipped them to released**: it still showed `ETA: 10/27` and `ETA: 10/28`.

Read this the right way:
- **Documentation is not a download.** Check the support portal / software updates page for availability
  in your account before scheduling.
- **Do not treat the advisory ETA as "unavailable"** if your portal offers the build. Palo Alto's
  release notes normally go live with the release; the advisory update can lag by hours.
- The monitor now HEAD-checks every pending build's release-notes page
  (`pan.rn_pending_documented`), so documentation publication is detected as its own signal.

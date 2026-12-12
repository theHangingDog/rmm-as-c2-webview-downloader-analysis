## RMM-as-C2: "Statement of Account09.7.exe" / webview_support.dll Analysis

Technical analysis of a previously undocumented downloader chain that installs
a legitimate, signed ManageEngine Endpoint Central (UEMS) agent configured to
beacon to an attacker-run server. No known family match.

TLP: AMBER (as marked in report) | Date: 2026-09-09 | Author: Arkaprava Goswami

--------------------------------------------------------------------
OVERVIEW
--------------------------------------------------------------------
Signed carrier EXE (NetEase WebView helper) loads a malicious
webview_support.dll. The DLL downloads a ~31.4 MB archive over HTTPS and
silently installs a genuine Zoho-signed agent pointed at an attacker server.
Final payload is fully legitimate software, so signature/hash-based
detection is ineffective.

Chain:
  Statement of Account09.7.exe (signed)
    -> webview_support.dll (rundll32 <dll>,#200)
    -> HTTPS GET /sys/L2/1/c2b8.zip (WinHTTP, BITS fallback)
    -> UEMSAgent.msi + setup1.vbs
    -> msiexec /qn (UAC bypass via ICMLuaUtil, VBS fallback)
    -> UEMS Agent service -> 134.122.155.217:8151

--------------------------------------------------------------------
KEY FINDINGS
--------------------------------------------------------------------
- Obfuscation: 142-entry string table XOR-encoded (key 0x70) at 0x18002B420;
  43 APIs across 7 DLLs resolved at runtime via API hashing.
- Single-instance mutex: Global\NEWorkGate
- Staging dir: C:\Users\Public\Documents\WU\
- Download logic: Range probe, spoofed Chrome UA, C2 failover, backoff
  with jitter, SHA-256 integrity check, BITS job "WUDL" fallback.
- Custom setup1.vbs wrapper (not in the official ManageEngine kit).
- Attacker-controlled Endpoint Central server (self-signed CA certs, 
  placeholder tenant config); RemCom.exe (PsExec clone) staged for
  lateral movement.
- No overlap with known families via YARA/imphash; assessed as a custom
  toolset (Moderate confidence). RMM-as-C2 end state (High confidence).

--------------------------------------------------------------------
MITRE ATT&CK
--------------------------------------------------------------------
T1566.002  Phishing: Spearphishing Link/Attachment (lure)
T1204.002  User Execution: Malicious File
T1218.011  Rundll32 / DLL side-loading via signed host
T1027      Obfuscated Files or Information
T1106      Native API (hash-resolved)
T1105      Ingress Tool Transfer
T1197      BITS Jobs
T1548.002  Bypass UAC
T1543.003  Windows Service (persistence)
T1219      Remote Access Software
T1082/1083 System / File Discovery

--------------------------------------------------------------------
KEY IOCs
--------------------------------------------------------------------
SHA-256 (carrier): ac638090f39f6343b1dc8673ae88c5b6a19e858a70da8435a73dcb7a6d239b38
SHA-1 (c2b8.zip):  d8cad8605b3a9047d1279c318f55c20d213844f1
Domains:           putong[.]tiantianxiazai88[.]com
                   putong[.]wantiyou[.]wiki
IP:Port:           134[.]122[.]155[.]217:8151
URI:               /sys/L2/1/c2b8[.]zip, /r/L2/download_started|download_fail
Mutex:             Global\NEWorkGate
Path:              C:\Users\Public\Documents\WU\
Full list in the report.

--------------------------------------------------------------------
DETECTION
--------------------------------------------------------------------
- YARA: WEBVIEW_DOWNLOADER_Stage1 (webview_downloader.yar)
- Sigma ideas: unauthorized UEMS agent install from Public/random-hex
  paths; rundll32 "*.dll",#* with network connection within 60s
- Hunt: outbound to 134.122.155.217, /sys/L2/* requests, WU\ directory,
  mutex.owner, unmanaged UEMS agent installs, BITS job "WUDL"

--------------------------------------------------------------------
TOOLS
--------------------------------------------------------------------
IDA Pro, capa, FLOSS, PEStudio, Detect-It-Easy, Wireshark, FakeNet-NG,
Procmon, vxCube, FLARE VM, IDAPython

--------------------------------------------------------------------
OPEN QUESTIONS
--------------------------------------------------------------------
Hash algorithm of the API resolver not reversed; bcrypt call site
unconfirmed; vulkan-1.dll sideload branch not observed; real server
response not captured (FakeNet fallback); post-install attacker activity
and infection scope unknown.

--------------------------------------------------------------------
REPO CONTENTS
--------------------------------------------------------------------
report.pdf               Full analysis report
webview_downloader.yar   YARA rule
README.txt               This file

--------------------------------------------------------------------
DISCLAIMER
--------------------------------------------------------------------
For defensive research and education. No malware samples are included.
Defang all IOCs before sharing.

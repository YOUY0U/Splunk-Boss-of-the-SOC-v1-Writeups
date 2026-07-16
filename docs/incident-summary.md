# Incident Summary and Indicators of Compromise

## Scenario 1 — Website Defacement

### Key Findings

| Item | Value |
|---|---|
| Victim website | `imreallynotbatman.com` |
| Internal web server | `192.168.250.70` |
| Vulnerability scanner source | `40.80.148.42` |
| Scanner | `Acunetix` |
| Attack infrastructure | `23.22.63.114` |
| Dynamic DNS domain | `prankglassinebracket.jumpingcrab.com` |
| Defacement file | `poisonivy-is-coming-for-you-batman.jpeg` |
| Uploaded executable | `3791.exe` |
| MD5 | `AAE3F5A29935E6ABCC2C2754D12A9AF0` |
| Related OSINT malware | `MirandaTateScreensaver.scr.exe` |
| SHA-256 | `9709473ab351387aab9e816eff3910b9f28a7a70202e250ed46dba8f820f34a8` |
| Compromised password | `batman` |

### Logical Timeline

1. `40.80.148.42` scans the website with Acunetix.
2. The attacker identifies a Joomla application.
3. The web server retrieves the defacement image from infrastructure associated with `23.22.63.114`.
4. The same infrastructure brute-forces the administrator interface.
5. The password `batman` is discovered and reused for a successful login.
6. `3791.exe` is uploaded and executed from the Joomla web directory.

## Scenario 2 — Cerber Ransomware

### Key Findings

| Item | Value |
|---|---|
| Victim workstation | `we8105desk` |
| Workstation IPv4 | `192.168.250.100` |
| USB drive | `MIRANDA_PRI` |
| Initial document | `Miranda_Tate_unveiled.dotm` |
| First suspicious domain | `solidaritedeproximite.org` |
| Final Cerber domain | `cerberhhyed5frqa.xmfir0.win` |
| Temporary process | `121214.tmp` |
| Initial ParentProcessId | `3968` |
| Downloaded payload | `mhtr.jpg` |
| Obfuscation technique | `Steganography` |
| File server | `192.168.250.20` |
| Remote PDFs encrypted | `257` |
| Local TXT files encrypted | `406` |

### Logical Timeline

1. Bob connects the `MIRANDA_PRI` USB drive and opens a macro-enabled document.
2. A 4490-character VBScript is executed.
3. The script launches `121214.tmp`.
4. The workstation contacts `solidaritedeproximite.org` and downloads `mhtr.jpg`.
5. Cerber encrypts local files and files accessible through the SMB server.
6. The ransomware then directs the user to `cerberhhyed5frqa.xmfir0.win`.

# MITRE ATT&CK Mapping

This mapping is a defensive interpretation of the behaviors observed in the available logs. It does not replace a complete validation using additional telemetry.

## Scenario 1 — Website Defacement

| Technique | ID | Evidence |
|---|---|---|
| Vulnerability Scanning | `T1595.002` | Automated Acunetix requests from `40.80.148.42`. |
| Exploit Public-Facing Application | `T1190` | Compromise of an internet-facing Joomla application. |
| Password Guessing | `T1110.001` | 412 distinct passwords tested against the administrator interface. |
| Ingress Tool Transfer | `T1105` | Upload of `3791.exe` to the web server. |
| External Defacement | `T1491.002` | Deployment of `poisonivy-is-coming-for-you-batman.jpeg`. |

## Scenario 2 — Cerber Ransomware

| Technique | ID | Evidence |
|---|---|---|
| User Execution: Malicious File | `T1204.002` | Opening `Miranda_Tate_unveiled.dotm`. |
| Command and Scripting Interpreter: Visual Basic | `T1059.005` | Execution of a VBScript during the infection. |
| Ingress Tool Transfer | `T1105` | Download of `mhtr.jpg`. |
| Obfuscated Files or Information: Steganography | `T1027.003` | Cryptor code hidden inside a file presented as a JPEG image. |
| Data Encrypted for Impact | `T1486` | Encryption of local files and files on an SMB share. |

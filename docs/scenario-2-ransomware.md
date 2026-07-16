# Scenario 2 — Cerber Ransomware

## Context

Bob Smith plugs a USB drive found in a parking lot into his Windows 10 workstation, `we8105desk`, and opens `Miranda_Tate_unveiled.dotm`. Shortly afterward, his wallpaper changes, his speakers play a message, and his files become inaccessible.

The investigation primarily uses:

- Sysmon for process creation and file modification events;
- Suricata for alerts and HTTP traffic;
- `stream:dns` for DNS queries;
- `stream:smb` for access to the file server;
- Windows Registry events to identify the USB drive.

---

## Q200 — Bob Smith's workstation IPv4 address

**Corrected question based on the query and scenario context**

> What was the IPv4 address of Bob Smith's workstation?

**Answer: `192.168.250.100`**

```spl
index=botsv1 host=we8105desk
| top limit=20 src_ip
```

The `we8105desk` workstation primarily uses the source address `192.168.250.100`.

![Q200 — Bob Smith's workstation IP](../assets/scenario-2/q200-workstation-ip.png)

> Note: the source document accidentally repeats the wording of Q101. The search, context, and expected answer clearly identify Bob Smith's workstation address.

---

## Q201 — Least frequent Suricata signature

**Question**

> Amongst the Suricata signatures that detected the Cerber malware, which one alerted the fewest number of times?

**Answer: `2816763`**

```spl
index=botsv1 sourcetype=suricata alert.signature="*cerber*"
| stats count BY alert.signature_id
| sort 0 count
| head 1
```

Sorting by ascending count isolates the signature ID that generated the fewest alerts.

![Q201 — Least frequent Suricata signature](../assets/scenario-2/q201-suricata-signature.png)

---

## Q202 — FQDN shown at the end of encryption

**Question**

> What fully qualified domain name does the Cerber ransomware attempt to direct the user to at the end of its encryption phase?

**Answer: `cerberhhyed5frqa.xmfir0.win`**

```spl
index=botsv1 sourcetype=stream:dns src_ip=192.168.250.100
| where NOT like(query, "%.in-addr.arpa")
  AND NOT like(query, "%.ip6.arpa")
| stats min(_time) AS first_seen max(_time) AS last_seen count BY query
| convert ctime(first_seen) ctime(last_seen)
| sort 0 first_seen
```

The chronological DNS query analysis reveals this Cerber-related domain near the end of the infection sequence.

![Q202 — Cerber FQDN](../assets/scenario-2/q202-cerber-fqdn.png)

---

## Q203 — First suspicious domain visited

**Question**

> What was the first suspicious domain visited by we8105desk on 24AUG2016?

**Answer: `solidaritedeproximite.org`**

```spl
index=botsv1 sourcetype=suricata
src_ip=192.168.250.100 event_type=http
earliest="08/24/2016:00:00:00"
latest="08/25/2016:00:00:00"
| table _time http.hostname http.url dest_ip
| sort 0 _time
```

Sorting by `_time` identifies the first suspicious HTTP domain contacted on the day of the infection.

![Q203 — First suspicious domain](../assets/scenario-2/q203-first-suspicious-domain.png)

---

## Q204 — Length of the field containing the VBScript

**Question**

> During the initial Cerber infection a VB script is run. The entire script, pre-pended by the name of the launching executable, can be found in a field in Splunk. What is the length of the value of this field?

**Answer: `4490`**

```spl
index=botsv1 host=we8105desk
sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
EventCode=1 CommandLine=*
earliest="08/24/2016:00:00:00"
latest="08/25/2016:00:00:00"
| eval command_length=len(CommandLine)
| table _time Image CommandLine command_length
| sort 0 - command_length
| head 10
```

The relevant maximum `CommandLine` length is 4490 characters.

![Q204 — CommandLine field length](../assets/scenario-2/q204-command-length.png)

---

## Q205 — USB drive name

**Question**

> What is the name of the USB key inserted by Bob Smith?

**Answer: `MIRANDA_PRI`**

```spl
index=botsv1 host=we8105desk sourcetype=WinRegistry "FriendlyName"
| table _time key_path value_name data
```

Registry events related to the removable device expose its friendly name.

![Q205 — USB drive name](../assets/scenario-2/q205-usb-name.png)

---

## Q206 — File server IPv4 address

**Question**

> Bob Smith's workstation was connected to a file server during the ransomware outbreak. What is the IPv4 address of the file server?

**Answer: `192.168.250.20`**

```spl
index=botsv1 sourcetype=stream:smb src_ip=192.168.250.100
| stats count BY dest_ip
| sort - count
```

The dominant SMB destination from the victim workstation is the file server.

![Q206 — File server IP address](../assets/scenario-2/q206-file-server-ip.png)

---

## Q207 — PDFs encrypted on the remote server

**Question**

> How many distinct PDFs did the ransomware encrypt on the remote file server?

**Answer: `257`**

```spl
index=botsv1 host=we9041srv "*.pdf"
Source_Address=192.168.250.100
| where isnotnull(Relative_Target_Name)
| stats dc(Relative_Target_Name) AS distinct_pdfs
```

A distinct count prevents multiple events for the same file from being counted more than once.

![Q207 — Distinct encrypted PDFs](../assets/scenario-2/q207-distinct-pdfs.png)

---

## Q208 — ParentProcessId of the initial `121214.tmp` launch

**Question**

> The VBScript found in question 204 launches 121214.tmp. What is the ParentProcessId of this initial launch?

**Answer: `3968`**

```spl
index=botsv1
sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
"121214.tmp" CommandLine=*
| table _time ProcessId ParentProcessId ParentCommandLine
| reverse
```

The first observed launch of `121214.tmp` has a `ParentProcessId` of 3968.

![Q208 — Initial ParentProcessId](../assets/scenario-2/q208-parent-process-id.png)

---

## Q209 — TXT files encrypted in the user profile

**Question**

> The Cerber ransomware encrypts files located in Bob Smith's Windows profile. How many .txt files does it encrypt?

**Answer: `406`**

```spl
index=botsv1
sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
host=we8105desk EventCode=2
TargetFilename="C:\\Users\\bob.smith.WAYNECORPINC\\*.txt"
| stats dc(TargetFilename) AS encrypted_txt_files
```

The distinct target path count gives the actual number of affected TXT files.

![Q209 — Encrypted TXT files](../assets/scenario-2/q209-encrypted-txt.png)

---

## Q210 — File containing the Cerber cryptor

**Question**

> The malware downloads a file that contains the Cerber ransomware cryptor code. What is the name of that file?

**Answer: `mhtr.jpg`**

```spl
index=botsv1 sourcetype=suricata src_ip="192.168.250.100" url=*
| stats count values(url) AS urls BY dest
```

Reviewing the URLs downloaded by the victim workstation identifies `mhtr.jpg`.

![Q210 — File containing the cryptor](../assets/scenario-2/q210-cryptor-file.png)

---

## Q211 — Obfuscation technique

**Question**

> Now that you know the name of the ransomware's encryptor file, what obfuscation technique does it likely use?

**Answer: `Steganography`**

The file uses a `.jpg` extension while containing cryptor code. Hiding malicious content inside a file presented as an image is consistent with **steganography**.

---

## Scenario Conclusion

The timeline shows an infection initiated by a macro-enabled document opened from a USB drive. A VBScript launches `121214.tmp`, the workstation downloads a payload hidden in `mhtr.jpg`, and Cerber encrypts both local files and documents available through the SMB server at `192.168.250.20`.

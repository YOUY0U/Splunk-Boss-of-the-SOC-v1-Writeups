# Scenario 1 — Website Defacement

## Context

The Gotham City Police Department reports that `www.imreallynotbatman.com`, hosted within Wayne Enterprises' address space, may have been compromised and defaced by the Po1s0n1vy group.

The investigation follows this attack path:

```text
Web reconnaissance
    -> Joomla identification
    -> defacement file download
    -> Dynamic DNS infrastructure
    -> administrator password brute force
    -> successful login
    -> executable upload
    -> OSINT enrichment of related malware
```

---

## Q101 — Vulnerability scanner source IP

**Question**

> What is the likely IPv4 address of someone from the Po1s0n1vy group scanning imreallynotbatman.com for web application vulnerabilities?

**Answer: `40.80.148.42`**

```spl
index=botsv1 imreallynotbatman.com
| stats count values(http_user_agent) AS user_agent BY src_ip
| sort - count
```

The source `40.80.148.42` generates a large volume of requests containing payloads that are characteristic of automated web vulnerability scanning.

![Q101 — Scanner source IP](../assets/scenario-1/q101-scanner-ip.png)

---

## Q102 — Web scanner vendor

**Question**

> What company created the web vulnerability scanner used by Po1s0n1vy?

**Answer: `Acunetix`**

```spl
index=botsv1 imreallynotbatman.com 40.80.148.42
| stats count values(http_user_agent) AS user_agent BY src_ip
```

Strings observed in `http_user_agent`, including `acunetix_wvs_security_test`, identify **Acunetix Web Vulnerability Scanner**.

![Q102 — Acunetix](../assets/scenario-1/q102-acunetix.png)

---

## Q103 — Content management system

**Question**

> What content management system is imreallynotbatman.com likely using?

**Answer: `Joomla`**

```spl
index=botsv1 imreallynotbatman.com
| stats count BY uri
| sort - count
```

URIs such as `/joomla/`, `/joomla/administrator/`, `/component/`, and `/templates/` are consistent with a Joomla installation.

![Q103 — Joomla](../assets/scenario-1/q103-joomla.png)

---

## Q104 — Defacement file

**Question**

> What is the name of the file that defaced the imreallynotbatman.com website?

**Answer: `poisonivy-is-coming-for-you-batman.jpeg`**

```spl
index=botsv1 sourcetype=stream:http src_ip=192.168.250.70
| table _time src_ip dest_ip site url uri http_method
```

The internal web server `192.168.250.70` makes two HTTP GET requests for this image.

![Q104 and Q105 — Defacement file and FQDN](../assets/scenario-1/q104-q105-file-fqdn.png)

---

## Q105 — Dynamic DNS domain

**Question**

> This attack used dynamic DNS to resolve to the malicious IP. What fully qualified domain name is associated with this attack?

**Answer: `prankglassinebracket.jumpingcrab.com`**

```spl
index=botsv1 sourcetype=stream:http src_ip=192.168.250.70
| table _time src_ip dest_ip site url uri http_method
```

The `site` field links the defacement file download to `prankglassinebracket.jumpingcrab.com` on port `1337`.

![Q104 and Q105 — Defacement file and FQDN](../assets/scenario-1/q104-q105-file-fqdn.png)

---

## Q106 — Pre-staged attack infrastructure IP

**Question**

> What IPv4 address has Po1s0n1vy tied to domains that are pre-staged to attack Wayne Enterprises?

**Answer: `23.22.63.114`**

```spl
index=botsv1 sourcetype=stream:http src_ip=192.168.250.70
| table _time src_ip dest_ip site url uri http_method
```

The domain resolution and HTTP traffic point to `23.22.63.114`.

![Q106 — Malicious infrastructure](../assets/scenario-1/q106-malicious-ip.png)

---

## Q108 — Brute-force source IP

**Question**

> What IPv4 address is likely attempting a brute force password attack against imreallynotbatman.com?

**Answer: `23.22.63.114`**

```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70
http_method=POST form_data="*username*passwd*"
| stats count BY src_ip
| sort - count
```

The address `23.22.63.114` is responsible for `412` authentication POST requests, far more than any other source.

![Q108 — Brute-force source](../assets/scenario-1/q108-bruteforce-ip.png)

---

## Q109 — Uploaded executable

**Question**

> What is the name of the executable uploaded by Po1s0n1vy?

**Answer: `3791.exe`**

```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70 http_method=POST
| search "exe"
| table _time src_ip dest_ip uri form_data part_filename{} part_content_type{} _raw
```

The multivalue field `part_filename{}` reveals that `3791.exe` was uploaded through the Joomla application.

![Q109 — Uploaded executable](../assets/scenario-1/q109-uploaded-executable.png)

---

## Q110 — Executable MD5 hash

**Question**

> What is the MD5 hash of the executable uploaded?

**Answer: `AAE3F5A29935E6ABCC2C2754D12A9AF0`**

```spl
index=botsv1 3791.exe md5
sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| rex field=_raw "MD5=(?<md5>[A-Fa-f0-9]+)"
| table _time Image CommandLine md5
```

The process associated with `C:\inetpub\wwwroot\joomla\3791.exe` contains the required MD5 hash.

![Q110 — MD5 hash](../assets/scenario-1/q110-md5.png)

---

## Q111 — SHA-256 of the spear-phishing malware

**Question**

> Using research techniques, provide the SHA256 hash of the custom malware connected to Po1s0n1vy's initial attack infrastructure.

**Answer: `9709473ab351387aab9e816eff3910b9f28a7a70202e250ed46dba8f820f34a8`**

### OSINT method

1. Search for `23.22.63.114` in VirusTotal.
2. Open the **Relations** tab.
3. Review files that communicated with this IP address.
4. Identify `MirandaTateScreensaver.scr.exe`.
5. Open the file report and record its SHA-256 hash.

![Q111 — VirusTotal relations pivot](../assets/scenario-1/q111-virustotal-relations.png)

![Q111 — Malware SHA-256](../assets/scenario-1/q111-sha256.png)

---

## Q112 — Special hexadecimal code

**Question**

> What special hex code is associated with the customized malware discussed in question 111?

**Answer**

```text
53 74 65 76 65 20 42 72 61 6e 74 27 73 20 42 65 61 72 64 20 69 73 20 61 20 70 6f 77 65
72 66 75 6c 20 74 68 69 6e 67 2e 20 46 69 6e 64 20 74 68 69 73 20 6d 65 73 73 61 67 65
20 61 6e 64 20 61 73 6b 20 68 69 6d 20 74 6f 20 62 75 79 20 79 6f 75 20 61 20 62 65 65 72
21 21 21
```

The string appears in the VirusTotal community comments. Decoding it with CyberChef's **From Hex** operation produces:

```text
Steve Brant's Beard is a powerful thing. Find this message and ask him to buy you a beer!!!
```

![Q112 — Hexadecimal string](../assets/scenario-1/q112-community-hex.png)

![Q112 — CyberChef decoding](../assets/scenario-1/q112-cyberchef-decoding.png)

---

## Q114 — First brute-force password

**Question**

> What was the first brute force password used?

**Answer: `12345678`**

```spl
index=botsv1 sourcetype=stream:http
src_ip=23.22.63.114 dest_ip=192.168.250.70 http_method=POST
| search uri="*/administrator/index.php"
| rex field=form_data "passwd=(?<password>[^&]+)"
| where isnotnull(password)
| sort 0 _time
| table _time src_ip uri password form_data
| head 1
```

Sorting chronologically and applying `head 1` isolates the first attempt.

![Q114 — First password](../assets/scenario-1/q114-first-password.png)

---

## Q115 — Coldplay song used as a password

**Question**

> One of the passwords in the brute force attack is James Brodsky's favorite Coldplay song. We are looking for a six character word. Which is it?

**Answer: `yellow`**

```spl
index=botsv1 sourcetype=stream:http
src_ip=23.22.63.114 dest_ip=192.168.250.70 http_method=POST
| search uri="*/administrator/index.php"
| rex field=form_data "passwd=(?<password>[^&]+)"
| table _time src_ip uri password form_data
```

The six-character value `yellow` appears in the tested password list.

![Q115 — Password yellow](../assets/scenario-1/q115-yellow.png)

---

## Q116 — Correct administrator password

**Question**

> What was the correct password for admin access to the content management system running imreallynotbatman.com?

**Answer: `batman`**

```spl
index=botsv1 sourcetype=stream:http
src_ip=23.22.63.114 dest_ip=192.168.250.70 http_method=POST
uri="/joomla/administrator/index.php"
| rex field=form_data "passwd=(?<password>[^&]+)"
| where isnotnull(password)
| stats count BY password
| sort - count
```

`batman` is the only value that appears twice: once during the brute-force attempt and once during the successful compromised login.

![Q116 — Correct password](../assets/scenario-1/q116-correct-password.png)

---

## Q117 — Average password length

**Question**

> What was the average password length used in the password brute forcing attempt?

**Answer: `6`**

```spl
index=botsv1 sourcetype=stream:http
src_ip=23.22.63.114 dest_ip=192.168.250.70 http_method=POST
uri="/joomla/administrator/index.php"
| rex field=form_data "passwd=(?<password>[^&]+)"
| where isnotnull(password)
| eval password_length=len(password)
| stats avg(password_length) AS average_length
| eval average_length=round(average_length,0)
```

![Q117 — Average password length](../assets/scenario-1/q117-average-length.png)

---

## Q118 — Time between password discovery and login

**Question**

> How many seconds elapsed between the time the brute force password scan identified the correct password and the compromised login?

**Answer: `92.17` seconds**

```spl
index=botsv1 sourcetype=stream:http http_method=POST
| rex field=form_data "passwd=(?<password>\w+)"
| search password="batman"
| transaction password
| eval duration=round(duration,2)
| table duration
```

The `transaction` command groups the two events containing `batman` and calculates the elapsed time between them.

![Q118 — Time between events](../assets/scenario-1/q118-duration.png)

---

## Q119 — Number of unique passwords

**Question**

> How many unique passwords were attempted in the brute force attempt?

**Answer: `412`**

```spl
index=botsv1 sourcetype=stream:http
src_ip=23.22.63.114 dest_ip=192.168.250.70 http_method=POST
uri="/joomla/administrator/index.php"
| rex field=form_data "passwd=(?<password>[^&]+)"
| where isnotnull(password)
| stats dc(password) AS unique_passwords
```

`dc(password)` directly calculates the number of distinct password values.

![Q119 — Unique passwords](../assets/scenario-1/q119-unique-passwords.png)

---

## Scenario Conclusion

The logs reveal a coherent attack chain: automated reconnaissance, Joomla identification, retrieval of defacement content from Dynamic DNS infrastructure, administrator password brute force, successful authentication, and upload of `3791.exe`. The OSINT pivot then links the same infrastructure to a second customized malware sample.

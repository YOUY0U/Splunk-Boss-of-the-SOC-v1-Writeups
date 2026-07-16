<p align="center">
  <img src="assets/boss-of-the-soc-logo.png" alt="Boss of the SOC 2016 logo" width="520">
</p>

# Splunk Boss of the SOC v1 — Investigation Writeups

<p align="center">
  <a href="https://www.splunk.com/">
    <img src="https://img.shields.io/badge/SIEM-Splunk-65A637?logo=splunk&logoColor=white" alt="SIEM Splunk">
  </a>
  <a href="#">
    <img src="https://img.shields.io/badge/Dataset-BOTS%20v1-2F6F9F" alt="Dataset BOTS v1">
  </a>
  <a href="#">
    <img src="https://img.shields.io/badge/Scenarios-2-success" alt="2 Scenarios">
  </a>
  <a href="#">
    <img src="https://img.shields.io/badge/Questions-29-informational" alt="29 Questions">
  </a>
</p>

This repository documents my investigations of **Splunk Boss of the SOC version 1 (2015)**.

It covers two incidents:

1. **Website Defacement** — compromise and defacement of `imreallynotbatman.com`.
2. **Cerber Ransomware** — infection of the `we8105desk` workstation and encryption of files on a remote share.

> The Splunk interface shown in the screenshots is configured in French, but all investigation notes and documentation are written in English.

## Contents

| Scenario | Focus                                                | Questions | Writeup                                              |
| -------- | ---------------------------------------------------- | --------: | ---------------------------------------------------- |
| 1        | Web scanning, brute force, malware upload, and OSINT |        17 | [Read Scenario 1](docs/scenario-1-web-defacement.md) |
| 2        | Cerber ransomware, Sysmon, Suricata, DNS, and SMB    |        12 | [Read Scenario 2](docs/scenario-2-ransomware.md)     |

Additional resources:

* [Incident timelines and indicators of compromise](docs/incident-summary.md)
* [MITRE ATT&CK mapping](docs/mitre-attack-mapping.md)

## Skills Demonstrated

* Analysis of HTTP, DNS, SMB, Suricata, FortiGate, and Sysmon logs.
* Field extraction with `rex`.
* Aggregation with `stats`, `values`, `dc`, `avg`, and `count`.
* Timeline reconstruction with `_time`, `sort`, `transaction`, and `convert`.
* Investigation pivots across IP addresses, domains, URLs, processes, and hashes.
* OSINT enrichment with VirusTotal and hexadecimal decoding with CyberChef.

## Repository Structure

```text
splunk-boss-of-the-soc-v1/
├── README.md
├── assets/
│   ├── boss-of-the-soc-logo.png
│   ├── scenario-1/          # Splunk, VirusTotal, and CyberChef screenshots
│   └── scenario-2/          # Splunk screenshots for the Cerber scenario
└── docs/
    ├── scenario-1-web-defacement.md
    ├── scenario-2-ransomware.md
    ├── incident-summary.md
    └── mitre-attack-mapping.md
```

## Environment

The searches assume that the BOTS v1 events are indexed under:

```spl
index=botsv1
```

To avoid missing historical events, select **All time** while working through the lab.

## Disclaimer

The IP addresses, domains, passwords, executables, and hashes documented here come from a historical training environment. They are retained as investigation evidence and should not be treated as current indicators.

The BOTS v1 dataset is not redistributed in this repository.

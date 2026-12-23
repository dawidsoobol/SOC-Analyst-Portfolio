# L1 SOC/NOC Triage — SmartApeSG ClickFix (PCAP Analysis)

Triage of `2026-09-30-SmartApeSG-ClickFix-pushes-CNCmachineRMS-RAT.pcap` in Wireshark mapped to the OSI model.

## Executive Summary

* **Case:** `2026-09-30-SmartApeSG-ClickFix-pushes-CNCmachineRMS-RAT.pcap` (L1 triage).
* **Activity:** After DNS resolutions via gateway `10.9.30.1`, host `10.9.30.101` initiated TCP `59007 -> 443` to `195.63.128.106` with ~13 MB transferred (predominantly server-to-client).
* **L1 Actions:** Isolate `10.9.30.101`, block `195.63.128.106` and related domains/IPs at the perimeter; escalate to L2/DFIR (certificate/SNI, EDR telemetry, process owning port `59007`).

## OSI Model Report

| OSI Layer | Observations | Evidence / IOCs |
| :--- | :--- | :--- |
| **L2 — Data Link** | Frames between local interface and gateway with comparable packet volume | MAC: `00:01:64:5a:d3:38`, `00:22:fa:c2:83:4e` |
| **L3 — Network** | IPv4 traffic across host, gateway, resolver, and C2 server | Host: `10.9.30.101`, Gateway: `10.9.30.1`, DNS: `8.8.4.4`, C2: `195.63.128.106` |
| **L4 — Transport** | TCP session with handshake (`SYN`, `SYN, ACK`, `ACK`), `59007 -> 443`, strong asymmetry | `tcp.stream eq 8` (13 MB: 494 client pkts, 9,890 server pkts) |
| **L5–L6 — Session / Presentation** | No readable ASCII; Wireshark labels payload as `SSLv2` / `Encrypted Data` (parser artifact for encrypted traffic on 443) | `Follow TCP Stream` (`tcp.stream eq 8`) |
| **L7 — Application** | DNS A queries/responses for external domains; C2 stream without plaintext HTTP | `aamcodrivingschool.com` (`50.63.8.175`), `divinenarratives.org` (`159.223.106.143`), `fennelcanticle.co` (`44.203.10.190`), `copseandonyx.com` (`35.170.55.9`), `dns.google` |

## IOCs

* **Victim Host (IP / MAC):** `10.9.30.101` / `00:01:64:5a:d3:38`
* **Gateway (IP / MAC):** `10.9.30.1` / `00:22:fa:c2:83:4e`
* **C2 Server:** `195.63.128.106` (TCP/443, `tcp.stream eq 8`)
* **Domains & Resolved IPs:**
  * `aamcodrivingschool.com` (`50.63.8.175`)
  * `divinenarratives.org` (`159.223.106.143`)
  * `fennelcanticle.co` (`44.203.10.190`)
  * `copseandonyx.com` (`35.170.55.9`)

## Evidence

### 1. Endpoints (IPv4)
![Endpoints IPv4](images/01-endpoints-ipv4.png)

### 2. DNS Responses (`dns.flags.response == 1`)
![DNS Responses](images/02-dns-responses.png)

### 3. C2 TCP Stream — ASCII (`tcp.stream eq 8`)
![C2 TCP Stream ASCII](images/03-c2-stream-tcp-8-ascii.png)

### 4. C2 TCP Stream — Handshake & Header (`tcp.stream eq 8`)
![C2 TCP Stream Header](images/04-c2-stream-tcp-8-header.png)

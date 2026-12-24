# SOC Detection Project: Port Scanning & SIEM Visibility Gaps

A hands-on Blue Team home lab built on **VMware Workstation** to simulate TCP SYN port scanning, install endpoint telemetry (**Sysmon**), resolve a **Windows Firewall** logging visibility gap, and detect reconnaissance activity in **Splunk Enterprise**.

## Architecture
- **Attacker:** Kali Linux (`192.168.107.129`) running `Nmap`
- **Target & SIEM:** Windows 10 (`192.168.107.139`, host `DESKTOP-KQ2B56M`) running **Splunk Enterprise 10.6.2.5**, **Sysmon v15.22**, and **Wireshark**

## Workflow & Findings
1. **Reconnaissance:** Executed `sudo nmap -sS -T4 192.168.107.139` (`5357/tcp open wsdapi`, remaining ports filtered).
2. **Traffic Capture:** Monitored live interface traffic in Wireshark (`Ethernet0`).
3. **Endpoint Telemetry:** Installed Sysmon using `Sysmon64.exe -accepteula -i sysmonconfig-export.xml` and verified the service state (`RUNNING`).
4. **Closing the Visibility Gap:** Enabled Windows Firewall dropped-packet logging (`C:\Windows\System32\LogFiles\Firewall\pfirewall.log`) and ingested it into Splunk under `sourcetype=pfirewall_custom`.
5. **Detection & Correlation:** Parsed `DROP` events using `rex` and aggregated `blocked_attempts` and `scanned_ports` (including `135`, `139`, `445`, `5432`, `8000`, `8089`) with `stats`.

## SPL Query
See [`queries/port_scan_detection.spl`](queries/port_scan_detection.spl).

```splunk
index=* sourcetype=pfirewall_custom "DROP" "192.168.107.129"
| rex field=_raw "DROP\s+(?<proto>\w+)\s+(?<src_ip>\d+\.\d+\.\d+\.\d+)\s+(?<dst_ip>\d+\.\d+\.\d+\.\d+)\s+(?<src_port>\d+)\s+(?<dst_port>\d+)"
| stats count as blocked_attempts, values(dst_port) as scanned_ports by src_ip, dst_ip, proto

# Layered Defense Blueprint for Hybrid Cloud Networks

**Author:** Enterprise Cybersecurity Architecture Team  
**Environment:** Simulated Hybrid Cloud Enterprise (On-Premises HQ + AWS/Azure Hybrid VPC)  
**Standard Compliance:** NIST SP 800-53 Rev. 5, NIST CSF 2.0, CIS Controls v8, Zero Trust Architecture (NIST SP 800-207)  
**Version:** 1.0.0  

---

## 1. Executive Summary & Architecture Overview

Modern enterprise infrastructure extends past static on-premises perimeters into multi-cloud environments. Threat actors routinely exploit the seams between on-premises and cloud networks—leveraging lateral movement across uninspected site-to-site tunnels, weak segmentation between virtual subnets, and mismatched identity/firewall policies.

This document establishes an end-to-end **Layered Defense Blueprint for Hybrid Cloud Networks**, implementing a defense-in-depth model where security boundaries do not rely on a single defensive control. The architecture unifies:
1. **Network Segmentation & Micro-Segmentation**: Demilitarized Zone (DMZ), Internal Subnets (Workstations, App Tier, Database Tier), Dedicated Management Subnet, and Cloud VPC/VNet Subnets (Public Ingress, Private Compute, Cloud DB, Outbound NAT/Inspection).
2. **Multi-Boundary Firewall Engineering**: Edge Next-Generation Firewalls (NGFW), Cloud Security Groups (SG), Network Access Control Lists (NACL), and Transit Gateway/VPN Firewalls operating both stateful L4 inspection and deep Layer 7 application inspection (TLS Decryption, App-ID, IPS signatures).
3. **Hybrid IDS/IPS Deployment**: Network-based IDS/IPS (NIDS/NIPS) sensors placed at ingress choke points and inter-site transit tunnels, complemented by Host-based IDS/IPS (HIDS) and Endpoint Detection & Response (EDR) agents on critical workloads.
4. **Multi-Vector Malware Defense**: Next-Gen Antivirus (NGAV/EDR) with behavioral heuristics, Secure Email Gateway (SEG) with DMARC/DKIM/SPF and attachment sandboxing, and Automated Zero-Day Sandboxing.
5. **Rigorous Threat & Risk Assessment**: Quantitative and qualitative threat modeling mapped to MITRE ATT&CK techniques with concrete mitigation controls.

---

## 2. Network Topology & Segmentation Architecture

### 2.1 Topology Overview
The enterprise topology spans two major macro-zones interconnected via an encrypted IPsec VPN / Direct Connect pipeline:
- **On-Premises Data Center (10.0.0.0/16)**
  - **Edge / Perimeter**: Dual-homed Edge NGFW with HA failover.
  - **DMZ Subnet (10.0.1.0/24)**: Houses Reverse Proxies, WAF, Public Web Portals, External SFTP. Isolated from direct database access.
  - **Internal Corporate Subnet (10.0.10.0/24)**: User workstations, endpoints, printers, 802.1X NAC.
  - **Internal Application Subnet (10.0.20.0/24)**: Business logic, ERP middleware, internal microservices.
  - **Secure Database Subnet (10.0.30.0/24)**: Oracle/PostgreSQL clusters; non-routable directly from DMZ or Corporate workstation subnets.
  - **Management Subnet (OOBM) (10.0.99.0/24)**: Bastion host / Jumpbox, SIEM collectors, TACACS+/RADIUS, IPMI/iLO interfaces.
- **Hybrid Cloud VPC (172.16.0.0/16)**
  - **Cloud Ingress Subnet / Public DMZ (172.16.1.0/24)**: Cloud Application Load Balancer (ALB), Cloud NGFW / Virtual Appliance.
  - **Cloud Private Application Subnet (172.16.10.0/24)**: Auto-scaling container clusters (EKS/ECS/VM scale sets).
  - **Cloud Database Subnet (172.16.20.0/24)**: Managed database tier (Aurora / Cloud SQL / RDS), strict IAM and Security Group bindings.
  - **Cloud Egress / Inspection Subnet (172.16.254.0/24)**: Outbound NAT Gateways, Cloud Egress Proxy with SSL Forward Proxy.
- **Interconnect Boundary (Transit Pipeline)**
  - Dedicated IPSec over AWS Direct Connect / Azure ExpressRoute (`10.255.0.0/30` point-to-point peering).
  - Cloud Transit Gateway (TGW) attached with security VPC / Virtual Appliance for east-west traffic inspection.

### 2.2 Network Segmentation & Addressing Table

| Zone / Domain | Subnet CIDR | Primary Role & Assets | Ingress Inbound Permissions | Egress Outbound Permissions |
| :--- | :--- | :--- | :--- | :--- |
| **On-Prem DMZ** | `10.0.1.0/24` | Reverse Proxy, WAF, Public API Gateway | Public Internet (80/443 via Edge NGFW) | Internal App Subnet (`10.0.20.0/24:8443` only) |
| **On-Prem Corporate** | `10.0.10.0/24` | Employee Workstations, VDI Desktops | IT Jumpbox (`10.0.99.10`) via SSH/RDP | Internal Apps, Cloud Apps (via Edge NGFW / Web Proxy) |
| **On-Prem App Tier** | `10.0.20.0/24` | ERP Servers, Microservices, API Consumers | DMZ Proxy (`10.0.1.0/24`), Workstations (`10.0.10.0/24`) | DB Subnet (`10.0.30.0/24:5432/1521`), SIEM Syslog |
| **On-Prem DB Tier** | `10.0.30.0/24` | Production DB Clusters, Secret Stores | Internal App Tier (`10.0.20.0/24:5432`) only | Cloud DB Replica (`172.16.20.0/24:5432`), Syslog |
| **On-Prem OOBM** | `10.0.99.0/24` | Bastion Host, SIEM, Vulnerability Scanners | Dedicated SecOps VPN with MFA | All Subnets (Port restricted: 22, 3389, 443, SNMP) |
| **Cloud Ingress DMZ** | `172.16.1.0/24` | Cloud ALB, Cloud WAF, External API Endpoints | Internet (`0.0.0.0/0:443`) | Cloud App Subnet (`172.16.10.0/24:8080`) |
| **Cloud App Subnet** | `172.16.10.0/24` | Containerized Microservices, Worker Nodes | Cloud ALB (`172.16.1.0/24:8080`), Hybrid Tunnel | Cloud DB Subnet (`172.16.20.0/24`), NAT Gateway |
| **Cloud DB Subnet** | `172.16.20.0/24` | Managed Cloud Databases (PostgreSQL / Aurora)| Cloud App Subnet (`172.16.10.0/24:5432`), On-Prem DB | Isolated (No direct Internet route) |
| **Cloud Egress/NAT** | `172.16.254.0/24`| Managed NAT Gateway, Egress Filter Proxy | Internal Cloud Subnets (`172.16.0.0/16`) | Internet (`0.0.0.0/0:443` whitelist only) |
| **Hybrid Interconnect**| `10.255.0.0/30` | IPsec over DirectConnect / Transit Gateway | On-Prem Gateways, Cloud Transit Routers | Restricted routing between internal subnets |

---

## 3. Boundary Firewall Engineering & Rule Specifications

The blueprint enforces strict default-deny policies across all perimeter firewalls, inter-zone internal firewalls, and cloud security groups/NACLs. Inspection is split across **Layer 4 Stateful Inspection** (connection state tracking, sequence validation, TCP flag checks) and **Layer 7 Application Filtering** (SNI filtering, protocol validation, TLS decryption, App-ID, HTTP header inspection).

### 3.1 On-Premises Edge & Internal Firewall Rule Base

#### Rule Set 1: Perimeter / Edge NGFW (Internet $\leftrightarrow$ DMZ / Corporate)
```
Default Policy: DROP / LOG
Stateful Engine: Enabled (SYN-flood mitigation, Strict TCP state tracking, ICMP rate limiting)
TLS Decryption: Inbound SSL Inspection on DMZ Web VIPs; Outbound Forward Proxy on Corporate Egress
```

| Rule ID | Direction | Source | Destination | Protocol / Port | L7 App-ID / Signature | Action | Stateful Flags / Profile |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **EDGE-01** | Inbound | `Any (Internet)` | `10.0.1.10 (DMZ WAF VIP)` | TCP 80, 443 | `ssl`, `web-browsing`, `http2` | **ALLOW** | Inspection: Inbound TLS offload + WAF Inspection |
| **EDGE-02** | Inbound | `Any (Internet)` | `10.0.1.25 (Mail Gateway)`| TCP 25, 587 | `smtp`, `starttls` | **ALLOW** | Anti-Spam Profile, Max Conn Rate: 50/sec |
| **EDGE-03** | Inbound | `Any (Internet)` | `10.0.0.0/16` | Any | Any | **DROP** | Stealth drop; Alert on Port Scan detection |
| **EDGE-04** | Outbound | `10.0.10.0/24 (Corp)` | `Any (Internet)` | TCP 443 | `web-browsing`, `ssl` | **ALLOW** | Forward SSL Decryption, URL Category Filter: Business/Tech |
| **EDGE-05** | Outbound | `10.0.10.0/24 (Corp)` | `10.0.1.5 (DMZ DNS)` | UDP/TCP 53 | `dns` | **ALLOW** | DNS Sinkholing + DNS-over-HTTPS (DoH) blocker |
| **EDGE-06** | Outbound | `10.0.0.0/16` | `Any (Internet)` | Any | Any | **DROP** | Log & Alert on anomalous outbound egress |

#### Rule Set 2: Internal Inter-Zone Firewall (DMZ $\leftrightarrow$ Internal $\leftrightarrow$ DB Tier)
```
Default Policy: DROP / LOG
Inspection: Strict Zero-Trust L7 validation; no direct connections permitted between DMZ and Database
```

| Rule ID | Source | Destination | Protocol / Port | L7 App-ID | Action | Justification / Security Mechanism |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **INT-01** | `10.0.1.10 (DMZ Proxy)` | `10.0.20.50-60 (App Nodes)` | TCP 8443 | `custom-app-rpc` | **ALLOW** | DMZ proxies route to internal business logic via mutual TLS |
| **INT-02** | `10.0.1.0/24 (DMZ)` | `10.0.30.0/24 (DB)` | Any | Any | **DROP** | **Strict Boundary**: Eliminates pivot from compromised DMZ to DB |
| **INT-03** | `10.0.20.0/24 (App)` | `10.0.30.100 (Prod DB)` | TCP 5432 | `postgresql` | **ALLOW** | Database connections restricted to application connection pools |
| **INT-04** | `10.0.10.0/24 (Corp)` | `10.0.20.0/24 (App)` | TCP 443 | `https` | **ALLOW** | Internal employees access web dashboard; no direct DB route |
| **INT-05** | `10.0.99.10 (Bastion)` | `10.0.0.0/16` | TCP 22, 3389 | `ssh`, `ms-rdp` | **ALLOW** | MFA required; session recorded via Privileged Access Management |
| **INT-06** | `Any` | `Any` | Any | Any | **DROP** | Catch-all default deny with syslog emission to SIEM |

---

### 3.2 Hybrid Interconnect & Cloud Security Controls

#### Rule Set 3: Site-to-Site Transit Firewall (On-Premises $\leftrightarrow$ Cloud VPC)
```
Interface: ipsec-tun0 / AWS Transit Gateway Attachment (TGW)
Security Posture: Explicit whitelist between paired microservices and database replication
```

| Rule ID | Source Subnet | Destination Subnet | Port / Proto | L7 Profile | Action | Purpose |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **HYB-01** | `10.0.30.100 (On-Prem DB)` | `172.16.20.50 (Cloud DB Replica)`| TCP 5432 | `postgresql` | **ALLOW** | Cross-cloud continuous WAL / database replication |
| **HYB-02** | `10.0.20.0/24 (On-Prem App)` | `172.16.10.0/24 (Cloud App)` | TCP 443 | `grpc`, `https` | **ALLOW** | Hybrid API services communication over authenticated mTLS |
| **HYB-03** | `10.0.99.10 (On-Prem Bastion)`| `172.16.0.0/16` | TCP 22 | `ssh` | **ALLOW** | Centralized administrative management with bastion hop |
| **HYB-04** | `172.16.0.0/16 (Cloud)` | `10.0.10.0/24 (Workstations)` | Any | Any | **DROP** | Prohibits cloud workloads from accessing user desktop subnet |
| **HYB-05** | `Any` | `Any` | Any | Any | **DROP** | Default deny on Transit Gateway routing table |

#### Rule Set 4: Cloud Native Controls (Security Groups & Network ACLs)

```json
// Cloud Security Group: sg-cloud-app-tier
{
  "GroupName": "sg-cloud-app-tier",
  "Description": "Allow inbound traffic from Cloud ALB and Hybrid transit; outbound to Cloud DB",
  "IngressRules": [
    {
      "SourceSecurityGroup": "sg-cloud-alb",
      "Protocol": "tcp",
      "FromPort": 8080,
      "ToPort": 8080,
      "Description": "Inbound HTTP from ALB reverse proxy"
    },
    {
      "CidrIp": "10.0.20.0/24",
      "Protocol": "tcp",
      "FromPort": 8443,
      "ToPort": 8443,
      "Description": "Inbound gRPC/HTTPS from On-Premises Application Tier"
    }
  ],
  "EgressRules": [
    {
      "DestinationSecurityGroup": "sg-cloud-db-tier",
      "Protocol": "tcp",
      "FromPort": 5432,
      "ToPort": 5432,
      "Description": "Outbound PostgreSQL queries to DB tier"
    },
    {
      "CidrIp": "172.16.254.0/24",
      "Protocol": "tcp",
      "FromPort": 443,
      "ToPort": 443,
      "Description": "Outbound HTTPS via Egress Inspection NAT"
    }
  ]
}
```

```json
// Cloud Security Group: sg-cloud-db-tier
{
  "GroupName": "sg-cloud-db-tier",
  "Description": "Strict DB access; no internet route",
  "IngressRules": [
    {
      "SourceSecurityGroup": "sg-cloud-app-tier",
      "Protocol": "tcp",
      "FromPort": 5432,
      "ToPort": 5432,
      "Description": "Postgres queries from Cloud App Tier"
    },
    {
      "CidrIp": "10.0.30.100/32",
      "Protocol": "tcp",
      "FromPort": 5432,
      "ToPort": 5432,
      "Description": "Replication stream from On-Premises Primary DB"
    }
  ],
  "EgressRules": [
    {
      "CidrIp": "0.0.0.0/0",
      "Protocol": "all",
      "Action": "DROP",
      "Description": "Complete outbound isolation"
    }
  ]
}
```

---

## 4. Intrusion Detection & Prevention System (IDS/IPS) Deployment

A resilient hybrid cloud defense requires a dual **Network-based (NIDS/NIPS)** and **Host-based (HIDS/EDR)** strategy. Blind spots occur when relying on only one paradigm: NIDS cannot inspect encrypted application payloads without intrusive decryption proxies, while HIDS cannot detect unmanaged device attacks, lateral network scans, or volumetric infrastructure exploits.

### 4.1 Deployment Architecture & Sensor Placement Matrix

```
[Internet]
    |
    v
[External Edge NGFW + Inline NIPS]  <-- Sensor 1: Edge Perimeter NIPS (Snort/Suricata)
    |
    +---> [DMZ Subnet (10.0.1.0/24)] (WAF / Reverse Proxy with HIDS/Wazuh)
    |
[Internal Core Switch + SPAN Tap]   <-- Sensor 2: Core East-West Passive NIDS (Zeek)
    |
    +---> [Corporate Subnet (10.0.10.0/24)] (Workstations with Osquery/EDR)
    |
    +---> [App Subnet (10.0.20.0/24)] (App Servers with HIDS Agent)
    |
    +---> [DB Subnet (10.0.30.0/24)] (DB Servers with HIDS File Integrity Monitoring)
    |
[Hybrid IPsec Transit Gateway]       <-- Sensor 3: Inter-Cloud Boundary NIPS
    |
    +---> [AWS/Azure VPC Transit Hub] (VPC Traffic Mirroring to Suricata Cluster)
          |
          +---> [Cloud App VMs/Containers] (Cilium eBPF / Wazuh HIDS)
          +---> [Cloud Database Tier] (AWS GuardDuty + DB Audit Logging)
```

| Sensor Identifier | Sensor Type | Operational Mode | Physical / Virtual Placement | Detection Scope | Justification & Rationale |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Sensor 1 (Edge NIPS)** | Network-Based (Suricata) | **Inline (IPS)** | Between Edge Router and DMZ Switches | Inbound exploits, CVE web attacks, DDoS syn-floods, known botnet IPs | Drops weaponized exploit attempts before packets reach DMZ web servers or perimeter services. |
| **Sensor 2 (Core NIDS)** | Network-Based (Zeek / Snort) | **Passive (Out-of-band via SPAN/TAP)** | Core L3 Switch Inter-VLAN Mirror Port | East-West internal traffic, lateral movement, ARP poisoning, SMB/RPC probing | Passive monitoring ensures zero latency impact on internal corporate and app services while retaining deep protocol metadata. |
| **Sensor 3 (Transit NIPS)** | Network-Based (Suricata Virtual Appliance)| **Inline (IPS)** | Inter-Cloud Transit Gateway (TGW) VPC Route | Tunnel traffic between On-Prem and Cloud VPC subnets | Inspects cross-environment communications to prevent a compromised on-prem machine from pivoting into cloud VPC assets. |
| **Sensor 4 (Cloud Mirror)** | Cloud NIDS (VPC Traffic Mirroring) | **Passive (VPC Traffic Mirror)** | Cloud Ingress Elastic Network Interfaces (ENIs) | Cloud Inbound/Outbound traffic, API abuse, out-of-spec DNS queries | Cloud-native packet mirroring delivers raw traffic to IDS instances without requiring inline agent installations on AWS ALB. |
| **Sensor 5 (Host EDR/HIDS)**| Host-Based (Wazuh / Osquery / CrowdStrike) | **Active Agent (HIDS/EDR)** | Workstations, Servers, DB Hosts, Cloud EC2 instances | System call analysis, privilege escalation, process tampering, File Integrity Monitoring (FIM) | Delivers end-to-end visibility into host-level behaviors, process execution trees, and encrypted session activities inside TLS terminations. |

### 4.2 Concrete IDS/IPS Rule Sets

#### Suricata / Snort Rule 1: Detecting Log4j / RCE attempts targeting DMZ Web Applications
```snort
# Rule to detect and block CVE-2021-44228 (Log4j JNDI injection) in HTTP headers
alert http any any -> $DMZ_HTTP_SERVERS any (
    msg:"SEC-HYBRID-IDS: Inbound Log4j JNDI Exploit Injection Attempt";
    flow:established,to_server;
    content:"${jndi:"; nocase; http_uri;
    classtype:attempted-admin;
    sid:1000001; rev:3;
    action:reject;
)
```

#### Suricata / Snort Rule 2: Detecting Lateral SMB / PsExec Execution across Hybrid Tunnel
```snort
# Rule to block unauthorized SMB Named Pipe execution from On-Prem Corp to Cloud VPC
drop smb $ONPREM_CORP_NET any -> $CLOUD_VPC_NET 445 (
    msg:"SEC-HYBRID-IPS: Unauthorized Lateral PsExec/SMB Session to Cloud Subnet";
    flow:to_server,established;
    content:"|ff|SMB"; depth:4;
    content:"\PIPE\psexecsvc"; nocase;
    metadata:mitre_attack_id T1021.002, mitre_technique_name "SMB/Windows Admin Shares";
    sid:1000002; rev:1;
)
```

#### Wazuh / OSSEC HIDS Rule: Detecting Unauthorized Privilege Escalation and Binary Modification
```xml
<!-- File Integrity & Privilege Escalation Detection on Critical Servers -->
<group name="syscheck,privilege_escalation,">
  <rule id="100100" level="12">
    <if_group>syscheck</if_group>
    <match>/etc/shadow|/etc/sudoers|C:\Windows\System32\drivers\etc\hosts</match>
    <description>Critical System File Modified: $(file)</description>
    <mitre>
      <id>T1078</id>
      <id>T1548</id>
    </mitre>
  </rule>
</group>
```

---

## 5. Defense-in-Depth Malware Countermeasure Strategy

Modern malware blends living-off-the-land techniques (fileless PowerShell, WMI scripts), weaponized attachments, and zero-day memory exploits. Our malware defense implements a tri-fold framework spanning endpoints, email ingestion, and automated sandboxing.

```
       [External Email / Files]                   [Internet Web Downloads]
                 |                                          |
                 v                                          v
   +-----------------------------+            +----------------------------+
   | Secure Email Gateway (SEG)  |            | Secure Web Gateway (SWG)   |
   | - SPF, DKIM, DMARC Reject   |            | - SSL Decryption & URL Rep |
   | - Macro Disarm (CDR)        |            | - Static File Signature    |
   +-----------------------------+            +----------------------------+
                 |                                          |
                 +-------------------+----------------------+
                                     |
                                     v
                       +---------------------------+
                       | Automated Cloud Sandbox   |
                       | - Dynamic Detonation      |
                       | - Anti-Evasion Counter    |
                       | - C2 Callback Emulation   |
                       +---------------------------+
                                     |
                       (Benign)      |      (Malicious IOC Generated)
                       +-------------+-------------+
                       |                           |
                       v                           v
              [Delivered to User]     [Global Threat Feed Update]
                                                   |
                                                   v
                                      +--------------------------+
                                      | Endpoint EDR / NGAV      |
                                      | - Behavioral Block       |
                                      | - Memory Exploit Guard   |
                                      | - Host Network Isolation |
                                      +--------------------------+
```

### 5.1 Endpoint Protection (EDR / NGAV)
- **Heuristic & Machine Learning Detection**: Endpoint agents utilize pre-execution ML models to evaluate binary entropy, import table anomalies, and code signatures without relying solely on traditional static hash lists.
- **Behavioral Process Tree Monitoring**: Analyzes live execution telemetry (e.g., `cmd.exe` or `powershell.exe` spawned from `winword.exe` or `excel.exe`, followed by unauthorized `certutil.exe` or `curl.exe` invocation). Triggers automatic process termination and parent-tree quarantine.
- **Exploit Prevention & Memory Guard**: Prevents API unhooking, AMSI (Antimalware Scan Interface) bypasses, LSASS memory dumping (`T1003.001`), and stack-pivot return-oriented programming (ROP) chains.
- **Automated Containment Action**: When a high-severity alert occurs, the EDR agent isolates the host from the network at the NDIS driver level, maintaining only an encrypted telemetry connection to the SOC console.

### 5.2 Email Security Gateway (SEG) & Attachment Disarm
- **Authentication Protocols**: Strict `DMARC: p=reject`, mandatory `DKIM` signature verification, and hardened `SPF` lookups to neutralize spoofed executive communications and brand impersonation.
- **Content Disarm & Reconstruction (CDR)**: Strips active macros, OLE embedded objects, dynamic JavaScript, and external hyperlink templates from Microsoft Office (`.docx`, `.xlsx`) and PDF documents before delivering sanitized files to internal recipient inboxes.
- **Time-of-Click URL Protection**: Rewrites all URLs embedded in incoming messages. When a recipient clicks a link, the target domain is dynamically re-evaluated in real time against global threat reputation feeds and browser isolation engines.

### 5.3 Automated Zero-Day Threat Sandboxing
- **Dynamic Detonation Chamber**: Unrecognized or untrusted executables, DLLs, and scripts (`.ps1`, `.bat`, `.vbs`, `.elf`) are queued into an isolated bare-metal hypervisor cluster.
- **Anti-Evasion Capabilities**:
  - Emulates realistic human interactions (mouse curves, keyboard strokes, window navigation).
  - Accelerates virtual system time counters to defeat time-delay and sleep-loop evasion tactics.
  - Detects hypervisor fingerprinting (CPUID instructions, registry artifacts, virtual display driver checks).
- **Automated Feedback Loop (C2 & Threat Intelligence Feeds)**: When dynamic detonation reveals malicious traits (e.g., persistent registry modification, ransomware file encryption, command-and-control DNS beaconing), the sandbox automatically exports indicators of compromise (IOCs: SHA256 hashes, C2 IP/FQDNs, Mutexes) directly to Edge NGFWs, Cloud WAFs, and EDR consoles in $<60$ seconds.

---

## 6. Comprehensive Threat Modeling & Risk Assessment

The hybrid environment threat landscape encompasses both on-premises vectors and cloud IAM vulnerabilities. The risk evaluation utilizes standard quantitative metrics:
$$\text{Risk Score} = \text{Likelihood} \times \text{Impact}$$
*(Likelihood: 1-Low to 5-Very High; Impact: 1-Minor to 5-Catastrophic; Max Score: 25)*

| Threat ID | Threat Name & Description | MITRE ATT&CK Mapping | Likelihood (1-5) | Impact (1-5) | Initial Risk Level | Layered Mitigation Controls (Blueprint Architecture) | Residual Risk |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- | :---: |
| **THREAT-01** | **Supply Chain Compromise of DMZ Web App**<br>Attacker exploits vulnerability in third-party library (e.g., Log4j / RCE) to gain interactive reverse shell on DMZ reverse proxy. | `T1190` (Exploit Public-Facing App)<br>`T1059` (Command & Scripting Interpreter) | 4 | 5 | **20 (Critical)** | 1. Inline Edge NIPS (Suricata Rule 1000001) drops exploit payloads.<br>2. Cloud/Edge WAF inspects HTTP headers.<br>3. Inter-zone firewall rule `INT-02` strictly drops DMZ-to-DB connections.<br>4. Wazuh HIDS detects shell spawns and alerts SOC. | **Low (6)** |
| **THREAT-02** | **Hybrid Pivot & Lateral Movement via VPN**<br>Attacker compromises an on-premises workstation via phishing and leverages active IPSec/DirectConnect link to compromise cloud VPC EC2 instances. | `T1021.002` (SMB/Admin Shares)<br>`T1078` (Valid Accounts) | 4 | 5 | **20 (Critical)** | 1. Micro-segmentation: Workstation subnet has **no route** to Cloud VPC.<br>2. Transit Gateway NIPS (Suricata Rule 1000002) blocks SMB/RPC lateral probing.<br>3. Cloud Security Groups restrict inbound SSH/RDP strictly to Management Bastion (`10.0.99.10`). | **Low (4)** |
| **THREAT-03** | **Zero-Day Ransomware Outbreak**<br>Novel ransomware variant with unknown hash evades signature antivirus, encrypting local shares and staging data exfiltration. | `T1486` (Data Encrypted for Impact)<br>`T1048` (Exfiltration Over Alternative Protocol) | 3 | 5 | **15 (High)** | 1. Automated dynamic sandboxing detonates file and identifies encryption loops.<br>2. EDR behavioral heuristic engine kills process tree upon rapid canary file modification.<br>3. Automated host isolation cuts NDIS network adapter.<br>4. Immutable cloud snapshots ensure rapid RPO recovery. | **Low (5)** |
| **THREAT-04** | **Phishing Campaign with Weaponized Macro Document**<br>Spear-phishing email targeting HR/Finance staff with macro-enabled invoice payload delivering Trojan/InfoStealer. | `T1566.001` (Spearphishing Attachment)<br>`T1204.002` (Malicious File) | 5 | 4 | **20 (Critical)** | 1. Secure Email Gateway enforces DMARC reject and DANE verification.<br>2. Content Disarm & Reconstruction (CDR) strips VBA macros before inbox delivery.<br>3. EDR Attack Surface Reduction (ASR) rules block Office applications from spawning child processes (`cmd`, `powershell`). | **Very Low (3)**|
| **THREAT-05** | **Cloud IAM Credential Theft & Exfiltration**<br>Attacker steals AWS IAM keys or IAM instance profile metadata via SSRF vulnerability on cloud container. | `T1552.005` (Cloud Instance Metadata)<br>`T1530` (Data from Cloud Storage) | 4 | 5 | **20 (Critical)** | 1. IMDSv2 enforced across all cloud workloads (hop limit = 1), defeating SSRF token theft.<br>2. Outbound Egress NAT Proxy enforces domain whitelisting and blocks unapproved external transfers.<br>3. AWS GuardDuty / CloudTrail anomaly detector flags anomalous API calls from foreign IPs. | **Low (4)** |

---

## 7. Incident Response & SOC Triage Workflow

When a security incident bridges the hybrid divide, SOC analysts follow this automated and orchestrated workflow:

```
+--------------------------------------------------------------------------+
| 1. DETECTION & ENRICHMENT                                                |
| - Edge NIPS / Host EDR / Cloud GuardDuty fires high-fidelity alert      |
| - Centralized SIEM/XDR correlates network events with endpoint PID logs |
+--------------------------------------------------------------------------+
                                     |
                                     v
+--------------------------------------------------------------------------+
| 2. AUTOMATED CONTAINMENT                                                 |
| - SOAR playbook executes endpoint isolation via EDR API                 |
| - Cloud Security Group automatically swapped to 'Quarantine-SG'          |
| - Edge & Transit NGFW dynamically appends source IP to Blacklist DB      |
+--------------------------------------------------------------------------+
                                     |
                                     v
+--------------------------------------------------------------------------+
| 3. FORENSICS & ERADICATION                                               |
| - Volatile memory dumped via EDR for live root-cause analysis           |
| - Wazuh FIM baseline diff performed on compromised node                  |
| - Malicious persistence artifacts (scheduled tasks, registry) purged    |
+--------------------------------------------------------------------------+
                                     |
                                     v
+--------------------------------------------------------------------------+
| 4. RECOVERY & LESSONS LEARNED                                            |
| - Node restored from verified immutable golden AMI / container image     |
| - Suricata/Snort custom rules authored and pushed across sensor cluster  |
| - Threat model risk table updated with new attack indicators             |
+--------------------------------------------------------------------------+
```

---

## 8. Summary of Architectural Best Practices

1. **Zero Implicit Trust Across Boundaries**: Never trust traffic arriving over a site-to-site VPN or DirectConnect link simply because it originated internally. Treat the hybrid interconnect as an untrusted boundary with full stateful and application-layer scrutiny.
2. **Layer Separation**: Web/DMZ layers must never establish direct connections to the database layer. Always enforce intermediate application or proxy inspection.
3. **Telemetry Convergence**: Feed NIDS packet metadata (Zeek), NIPS drop logs (Suricata), host telemetry (EDR/Wazuh), and cloud logs (CloudTrail/VPC Flow Logs) into a unified SIEM with synchronized NTP time sources for rapid correlation.
4. **Resilient Automation**: Deploy SOAR playbooks to respond to zero-day threats in seconds, neutralizing lateral movement before attackers can establish persistence.

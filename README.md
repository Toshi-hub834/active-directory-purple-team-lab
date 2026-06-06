# Active Directory Purple-Team Lab — Attack & Detection

A self-built, isolated Active Directory lab where I deliberately introduced common misconfigurations, executed real attacks against them from Kali Linux, and engineered **custom SIEM detection rules** to catch each one.

This project demonstrates the full purple-team loop:

> **Attack → Host Telemetry → Custom Detection → Actionable Alert**

![Architecture diagram](docs/architecture.svg)

---

## Objective

Build a realistic AD environment to:

1. Practise core Active Directory attack techniques hands-on.
2. Understand the **telemetry** each attack generates on a domain controller.
3. Author **custom detection rules** that turn raw, noisy logs into high-fidelity alerts — the work a SOC / detection engineer actually does.

---

## Lab Environment

| Host | Role | OS | IP |
|------|------|----|----|
| `DC01` | Domain Controller (`corp.lab`) | Windows Server 2022 | `10.0.0.10` |
| `SIEM` | Wazuh 4.14 (indexer + server + dashboard) | Ubuntu Server 22.04 LTS | `10.0.0.20` |
| `kali` | Attacker | Kali Linux | `10.0.0.50` |

**Network:** isolated host-only segment `10.0.0.0/24` — no internet exposure during attacks. Built on VMware Workstation Pro. Telemetry is shipped from the DC to Wazuh via the Wazuh agent, enriched with **Sysmon**.

---

## Seeded Misconfigurations

Each weakness maps to a real-world attack path.

| Misconfiguration | Attack it enables | MITRE ATT&CK |
|------------------|-------------------|--------------|
| Service account `svc-sql` with an SPN + weak password | Kerberoasting | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) |
| User `jsmith` with Kerberos pre-authentication disabled | AS-REP Roasting | [T1558.004](https://attack.mitre.org/techniques/T1558/004/) |
| `jsmith` granted `GenericAll` over `backupadmin` | ACL abuse / privilege escalation | [T1098](https://attack.mitre.org/techniques/T1098/) |

---

## Attacks

### 1. AS-REP Roasting

Because `jsmith` doesn't require Kerberos pre-authentication, a TGT can be requested **without any credentials**, and the response is crackable offline.

```bash
impacket-GetNPUsers corp.lab/ -usersfile users.txt -no-pass -dc-ip 10.0.0.10 -format hashcat
```

![AS-REP Roasting attack output](screenshots/01-asrep-attack.png)

*A `$krb5asrep$` hash is extracted for `jsmith`. The remaining accounts correctly report that pre-authentication is required.*

### 2. Kerberoasting

Any authenticated domain user can request a service ticket for an SPN-bearing account. The ticket is encrypted with the service account's password hash and cracked offline.

```bash
impacket-GetUserSPNs corp.lab/jsmith:'Summer2024!' -dc-ip 10.0.0.10 -request
```

![Kerberoasting attack output](screenshots/02-kerberoast-attack.png)

*A `$krb5tgs$` hash is retrieved for the `svc-sql` service account via its `MSSQLSvc` SPN.*

### 3. Cracking the ticket

The captured Kerberoast hash is cracked offline with Hashcat, recovering the plaintext service-account password.

```bash
hashcat -m 13100 kerb.hash /usr/share/wordlists/rockyou.txt
```

![Hashcat cracking the Kerberoast hash](screenshots/03-hashcat-crack.png)

*`svc-sql`'s password recovered in seconds — full compromise of the service account from attack to plaintext.*

---

## Detection Engineering

By default, Wazuh logs Kerberos events (4768 / 4769) at **level 0** — they're far too common to alert on. The skill is isolating the *attack signature* within the noise:

- **AS-REP Roasting** requests a TGT (4768) with **pre-auth type `0`**.
- **Kerberoasting** requests a service ticket (4769) with **RC4 encryption (`0x17`)** so the ticket can be cracked offline.

I authored two custom rules in `/var/ossec/etc/rules/local_rules.xml` to elevate exactly those patterns into high-severity alerts:

```xml
<group name="windows,attack,kerberos,">
  <rule id="100100" level="12">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^4769$</field>
    <field name="win.eventdata.ticketEncryptionType">^0x17$</field>
    <description>Kerberoasting detected: RC4 service ticket (4769) requested for $(win.eventdata.serviceName)</description>
    <mitre><id>T1558.003</id></mitre>
  </rule>

  <rule id="100101" level="12">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^4768$</field>
    <field name="win.eventdata.preAuthType">^0$</field>
    <description>AS-REP Roasting detected: TGT (4768) for $(win.eventdata.targetUserName) with pre-auth disabled</description>
    <mitre><id>T1558.004</id></mitre>
  </rule>
</group>
```

After reloading the manager and re-running the attacks, both fired as **level-12 alerts** with the relevant account / service interpolated:

![Custom Wazuh alerts firing](screenshots/04-wazuh-alerts.png)

*Filtered to the two custom rules — the noise is gone and only the named detections remain.*

---

## Defensive Recommendations

| Finding | Remediation |
|---------|-------------|
| Kerberoastable service account | Use **Group Managed Service Accounts (gMSA)** with long, auto-rotated passwords; enforce AES; remove unnecessary SPNs |
| AS-REP roastable user | Remove "Do not require Kerberos pre-authentication" from all accounts; enforce strong passwords |
| Dangerous ACL (`GenericAll`) | Audit and remediate excessive object permissions; protect Tier-0 assets |
| Detection gaps | Alert on 4769 with RC4 encryption and 4768 with pre-auth type 0; baseline normal Kerberos behaviour |

---

## Skills Demonstrated

- Active Directory architecture and attack paths (Kerberos, ACLs)
- Offensive tooling: **Impacket**, **Hashcat**
- SIEM deployment and agent management (**Wazuh** + **Sysmon**)
- **Custom detection rule authoring** mapped to **MITRE ATT&CK**
- Purple-team methodology: attack, observe, detect, remediate

---

## Repository Structure

```
.
├── README.md
├── docs/
│   └── architecture.svg
├── detection-rules/
│   └── local_rules.xml
└── screenshots/
    ├── 01-asrep-attack.png
    ├── 02-kerberoast-attack.png
    ├── 03-hashcat-crack.png
    └── 04-wazuh-alerts.png
```

---

## Disclaimer

This lab runs on an **isolated, host-only network** with no internet exposure. All targets are systems I own and built for educational purposes. These techniques are demonstrated strictly for defensive learning and authorised testing.

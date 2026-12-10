# Hypothesis Library

A starter backlog of hunting hypotheses, written in the *if / then / in* form. Each one is a prompt to adapt to your environment, not a finished query. Score them for **impact × likelihood × feasibility** (1–3 each) before you start.

---

## Control bypass and shadow IT

### H-01 · Web-control bypass through in-browser proxies
- **Hypothesis:** If users are bypassing web filtering, we would see browser processes successfully connecting to web-proxy and unblocker domains in network telemetry, with no matching block events from the endpoint or perimeter filter.
- **ATT&CK:** T1090.002 External Proxy
- **Data:** Endpoint network events, endpoint block events, proxy or firewall logs
- **Watch for:** Proxy sites that encode the target in a URL parameter; new mirror domains appearing after a block.

### H-02 · Proxyware bundled in free VPN apps
- **Hypothesis:** If free VPN or "unblocker" apps are installed, some devices will be running residential-proxy SDKs that relay third-party traffic. We would see long-running processes from unusual ProgramData or Program Files folders making thousands of outbound connections to unrelated sites.
- **ATT&CK:** T1090.003 Multi-hop Proxy, T1496 Resource Hijacking
- **Data:** Process events (path, signer, parent), network events per process
- **Watch for:** One process with a very high count of distinct destinations; services running as SYSTEM from user-installed software.

### H-03 · Alternative browsers and tunnels around inspection
- **Hypothesis:** If users are evading inspection, we would see browsers with built-in VPNs, standalone VPN clients, or secure enterprise browsers that tunnel traffic outside the perimeter filter.
- **ATT&CK:** T1572 Protocol Tunneling
- **Data:** Process events, software inventory
- **Watch for:** Sanctioned client tools (for example a customer's secure browser) that are legitimate but carry unrelated browsing outside your controls.

### H-04 · Controls that are configured but not enforcing
- **Hypothesis:** If a block list or policy isn't enforcing, we would see successful connections to listed destinations and no corresponding block events after the policy change date.
- **Data:** Endpoint block events, network events
- **Output:** A control-effectiveness finding. This is often the most valuable result of a hunt.

---

## Identity and privilege

### H-05 · Shared and generic accounts used for discovery
- **Hypothesis:** If a shared account is being abused, we would see discovery and credential-search commands (`whoami /priv`, `net group "Domain Admins"`, `findstr /si password`) under that account, which normal use never requires.
- **ATT&CK:** T1078, T1033, T1069, T1552.001

### H-06 · Local administrator use outside the IT function
- **Hypothesis:** If local admin rights are misused or over-granted, we would see interactive logons with elevated tokens on endpoints by accounts outside the named technician group.
- **ATT&CK:** T1078.003 Local Accounts

### H-07 · Credential reuse across servers
- **Hypothesis:** If stolen credentials are being reused, we would see one account authenticating interactively or over RDP to three or more servers within a short window, from a host with no history of administering them.
- **ATT&CK:** T1021.001, T1078

---

## Data protection and insider risk

### H-08 · Sensitive documents sent to personal mail
- **Hypothesis:** If sensitive data is leaving through email, we would see messages with attachments sent to personal webmail domains from users in roles that handle payroll, HR or customer data, especially around resignation or role-change dates.
- **ATT&CK:** T1048.003, T1567

### H-09 · Staging before departure
- **Hypothesis:** If a leaver is staging data, we would see an unusual volume of archive creation, cloud-sync writes or removable-media writes in the 14 days before their leaving date, compared with their own baseline.
- **ATT&CK:** T1074.001, T1052.001

---

## Endpoint tradecraft

### H-10 · Unsanctioned remote-access tools
- **Hypothesis:** If an attacker or a user has installed remote access, we would see RMM or remote-desktop binaries that aren't on the approved list making persistent outbound connections.
- **ATT&CK:** T1219 Remote Access Software

### H-11 · Living off the land from unusual parents
- **Hypothesis:** If an operator is using built-in tools, we would see script hosts, `rundll32`, `mshta` or encoded PowerShell launched by Office applications, browsers or service accounts outside change windows.
- **ATT&CK:** T1059.001, T1218

### H-12 · Malvertising chains from high-risk browsing
- **Hypothesis:** If users visit piracy or streaming sites, some will hit malicious ad and redirect infrastructure. We would see random-word domains on low-cost TLDs clustering on the same devices, followed by unexpected downloads or browser-extension installs.
- **ATT&CK:** T1189 Drive-by Compromise, T1176 Browser Extensions

---

*Contributions welcome: open a pull request with a new hypothesis in the same format.*

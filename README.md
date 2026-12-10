# Hypothesis-Driven Threat Hunting

### A practitioner's guide to hunting with intent, not with hope

*Samuel Kamure · Threat Hunter & Security Engineering Lead*

**▶ Interactive field guide (hypothesis builder, prioritisation scorer, hypothesis library): https://samuel-kamure.github.io/threat-hunting/**

---

## Why this exists

Most security programmes say they "do threat hunting." In practice, many of them run a few saved queries, scroll through results until something looks odd, and call it a hunt. That's not hunting; it's browsing.

A hunt is a structured attempt to **prove or disprove a specific belief about adversary behaviour in your environment**. The belief is the hypothesis. Without one, you can't tell whether you've finished, whether you've failed, or whether you've learned anything worth keeping.

This article sets out how I approach hypothesis-driven hunting at a senior level:

- how hypotheses are formed
- what makes one testable
- how a hunt should end
- how hunting should feed the rest of the security programme

It's tool-agnostic. The examples use KQL because it reads clearly, but the method applies equally to SPL, EQL, Sigma or SQL.

---

## 1. What a hunting hypothesis is (and isn't)

A hypothesis is a **falsifiable statement** that links an adversary behaviour to observable evidence in a defined scope.

> **If** [actor or behaviour] **is occurring in** [scope], **then we would expect to see** [observable evidence] **in** [data source], **which our current controls would not already alert on.**

The last clause matters most. If an existing detection would fire on the behaviour, you're not hunting; you're testing a detection. That's still useful, but it's a different exercise with a different output.

| Weak | Strong |
|---|---|
| "Look for suspicious PowerShell." | "If an operator is using encoded PowerShell for discovery on servers, we'd see `-enc` or `-EncodedCommand` launched by a non-interactive parent outside change windows in process telemetry, and our EDR's default rules only alert when the decoded content matches known-bad strings." |
| "Check for data exfiltration." | "If an insider is staging data for exfiltration, we'd see a single user writing an unusual volume of archives to removable media or personal cloud sync folders in the 14 days before their leaving date." |
| "Hunt for lateral movement." | "If credentials from a compromised workstation are being reused, we'd see the same account authenticating interactively to three or more servers within ten minutes from a host that has never administered them." |

A strong hypothesis tells you:

- **What to query**: the data source and fields.
- **Where to look**: the scope and the population.
- **What "found" looks like**: the evidence pattern.
- **What "not found" means**: a gap is closed, or a control is validated.

---

## 2. Where good hypotheses come from

Mature teams don't wait for inspiration. They draw hypotheses from four sources, and they keep a balance between them.

### 2.1 Threat intelligence (intel-driven)

A new advisory, a known-exploited vulnerability, a report on a group targeting your sector. The job is to translate the **behaviour**, not the indicators. Indicators expire in days; behaviours persist for years.

*Example:* An advisory describes an actor abusing a remote-monitoring tool for persistence. The hypothesis isn't "search for these five hashes." It's "if this tradecraft is present, we'd see an RMM binary that isn't one of our sanctioned tools establishing outbound connections from endpoints outside the IT estate."

### 2.2 Technique coverage gaps (framework-driven)

Map your detection library against MITRE ATT&CK and ask where you're blind. A technique with no detection and plausible relevance is a standing hypothesis.

*Example:* No detection exists for T1090 (Proxy) on endpoints. Hypothesis: "If users or malware are routing traffic through external proxies to evade web controls, we'd see browser or service processes connecting to proxy, unblocker or residential-proxy infrastructure."

### 2.3 Environmental knowledge (baseline-driven)

You know things about your environment that no vendor does: who has admin rights, which segments are flat, where the shared accounts live, what changed last quarter. Anomalies against your own baseline are often the richest source.

*Example:* "Shared or generic accounts are used on training machines. If anyone is abusing them, we'd see discovery commands (`whoami /priv`, `net group`, credential-file searches) under those accounts, which a normal training session never needs."

### 2.4 Incidents and near-misses (lessons-driven)

Every incident should produce at least one hunt: "Where else could this have happened, and would we have seen it?" This is how a single case becomes fleet-wide assurance.

*Example:* An investigation finds a user bypassing web filtering with an in-browser proxy. The follow-on hunt asks the broader question: what else bypasses our controls? Alternative browsers with built-in VPNs, free VPN clients, secure enterprise browsers that tunnel around the perimeter. In my experience this second hunt is often where the real risk turns up. Free VPN apps, for example, regularly bundle **proxyware SDKs** that quietly sell the device's bandwidth as a residential proxy exit node.

---

## 3. Prioritising: which hypothesis first?

You'll always have more hypotheses than hours. I score each one on three axes, 1–3:

| Axis | Question |
|---|---|
| **Impact** | If this is true and we miss it, how bad is it? (Data loss, regulatory exposure, lateral spread) |
| **Likelihood** | Is there current intel, a known gap, or a recent incident pointing at it? |
| **Feasibility** | Do we have the data, the retention and the access to test it this week? |

Hunt the highest product first. A hypothesis that scores high on impact and likelihood but low on feasibility isn't discarded. It becomes a **data-gap ticket**, which is a legitimate hunt output in its own right.

---

## 4. The hunt lifecycle

```
 Hypothesis ──► Scope & data ──► Investigate ──► Conclude ──► Operationalise
     ▲                                                           │
     └──────────────────── Lessons & new hypotheses ◄────────────┘
```

### 4.1 Scope and data

Before writing a query, write down:

- **Population**: which tenants, device groups, users or segments are in scope, and which are explicitly out.
- **Window**: the time period, constrained by retention. Know your retention limits before you promise anything.
- **Data sources**: the tables or indexes, and the fields that carry the evidence.
- **Known blind spots**: encrypted channels, unmanaged devices, logs you don't collect. Writing these down up front stops "nothing found" being mistaken for "nothing there."

### 4.2 Investigate: hunt in layers

Work from broad to narrow, and keep every layer:

1. **Prevalence**: how common is this behaviour across the estate? Use counts by device, user and business unit.
2. **Stacking**: group by the attributes that should be uniform (parent process, signer, path, destination) and look at the long tail.
3. **Pivot**: take the outliers and expand them. What else did that device, user or binary do in the same window?
4. **Attribution**: who and why. Join to identity, asset ownership and change records before you draw conclusions.

A simple stacking pattern for an "unsanctioned remote-access or proxy software" hypothesis:

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessVersionInfoCompanyName has_any ("VPN", "Proxy", "Data")   // tune to your hypothesis
   or FolderPath has_any (@"\ProgramData\", @"\AppData\Local\Temp\")
| summarize Devices = dcount(DeviceName), Users = dcount(AccountName),
            Paths = make_set(FolderPath, 5), Signers = make_set(ProcessVersionInfoCompanyName, 5)
  by FileName, SHA256
| where Devices < 10                       // the long tail is where hunts pay off
| order by Devices asc
```

And always check whether your controls actually enforced, not just whether they're configured:

```kql
// Did the control fire? Zero rows is a finding, not a non-result.
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType in ("ExploitGuardNetworkProtectionBlocked", "SmartScreenUrlWarning")
| summarize Events = count(), Devices = dcount(DeviceName), Sample = make_set(RemoteUrl, 10)
  by ActionType, tostring(parse_json(AdditionalFields).ResponseCategory)
```

### 4.3 Conclude: every hunt ends in one of four states

| Outcome | Meaning | Output |
|---|---|---|
| **Confirmed: malicious** | The hypothesis is true and the activity is hostile | Escalate to incident response immediately; the hunt stops being a hunt |
| **Confirmed: policy or risk** | The behaviour exists but isn't an attack (misuse, misconfiguration, shadow IT) | Risk finding with an owner and a remediation date |
| **Refuted** | We looked properly and it isn't there | A documented negative, with the evidence and the scope that supports it |
| **Inconclusive** | We couldn't test it properly | A named data gap, logged and tracked like any other risk |

"Inconclusive" isn't failure. An honest *inconclusive because we have 30 days of retention and the technique dwells for 90* is worth more to leadership than a confident *nothing found*.

### 4.4 Operationalise: never hunt the same thing twice by hand

A hunt that finds something real should leave behind at least one of these:

- **A detection rule**, if the signal is high-fidelity and the volume is low enough to triage daily.
- **A preventive control**, if blocking is better than alerting. High-volume policy violations nearly always belong here.
- **A saved, parameterised query**, for repeat hunts or for the next analyst.
- **A data-onboarding request**, if the gap blocked the hunt.

The test I apply: *if this happened again tomorrow, would we know without someone choosing to look?*

---

## 5. Documenting a hunt

If it isn't written down, it didn't happen. Every hunt gets a short record, even when the result is negative. The fields I insist on:

- Hunt name, hunter, reviewer, dates
- Type: intel, gap, baseline or IOC sweep
- Hypothesis (in the *if / then / in* form)
- ATT&CK technique(s)
- Scope, data sources and time window
- Queries, linked or saved, not pasted from memory
- Findings, in two or three sentences
- Outcome (one of the four states)
- Actions taken and owners
- Could this become a detection? Yes or no, and why
- Missing data
- Lesson learned: one thing you'd do differently

A ready-to-use version is in [`templates/hunt-record.md`](templates/hunt-record.md). A starter backlog is in [`hypotheses/hypothesis-library.md`](hypotheses/hypothesis-library.md).

---

## 6. Measuring a hunting programme

Counting hunts is the wrong metric; it rewards volume over value. The measures I'd put in front of leadership:

| Metric | Why it matters |
|---|---|
| **ATT&CK techniques validated** (by hunt or detection) | Shows coverage moving, not just activity |
| **Detections created from hunts** | Hunting that doesn't improve detection is a cost centre |
| **Data gaps identified and closed** | Hunting is the best way to find out what you can't see |
| **Control-effectiveness findings** | How often a "deployed" control turned out not to enforce |
| **Mean time from intel to hunt** | How quickly the team turns new threats into tested hypotheses |
| **Findings by outcome state** | A healthy programme has refuted and inconclusive outcomes too. All "confirmed" suggests you're only hunting the obvious |

---

## 7. Lessons that apply everywhere

1. **"Blocked" is a claim, not a fact.** Verify enforcement with telemetry the day after any control change. Configured, deployed and enforcing are three different states.
2. **Policy violations are leading indicators.** Users who bypass web controls are also the users who install the free VPN, the cracked tool or the browser extension. That's how commodity risk gets in.
3. **Hunt behaviours, not indicators.** Domain and hash lists can't keep up with rotating mirrors and fresh infrastructure. Categories, behaviours and process lineage outlast them.
4. **Scope the negative.** "Nothing found" is only meaningful alongside what you searched, for how long, and what you couldn't see.
5. **Look sideways from every finding.** The question you were asked is rarely the most important one you'll answer.
6. **Keep the human in it.** A hunt record your successor can read and repeat is worth more than a clever query only you understand.

---

## 8. Further reading

- MITRE ATT&CK: <https://attack.mitre.org>
- The PEAK threat hunting framework (Splunk SURGe)
- Sqrrl's Threat Hunting Maturity Model (HMM0–HMM4)
- *The Threat Hunter Playbook* (OTRF)

---

*The views and examples here are my own and are generalised from field experience. They contain no client, employer or personal data.*

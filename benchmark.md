# Splunk benchmark · Agentic MITRE Attribution

Three models analyzed the same [ten Splunk BOTS v3 alerts](examples/alerts-splunk.json) with the [agentic keyword retrieval workflow](README.md#agentic-rag-workflow). The evaluation compares how often their final tags agree with the supplied references and where reference techniques disappear between search and output.

[Overall results](#overall-results) · [Retrieval](#retrieval) · [Runtime](#runtime) · [Per-alert results](#per-alert-results) · [Method](#method)

**DeepSeek V4.1 Flash had the highest exact-ID F1 on these ten alerts (32.7%)**, followed by Qwen3.5 9B (20.0%) and Qwen2.5 Coder 7B (4.8%). DeepSeek also led on the six alerts that all three models completed. Its broader coverage came with 25 tags outside the supplied references.

Two findings stand out for retrieval research.

- **The same index produced different candidate sets.** Across all search rounds, DeepSeek’s queries found 17 of 21 reference assignments. The 9B queries found eight and the 7B queries found seven. On [alert 07](#alert-07), hierarchy expansion brought a missing reference sub-technique into DeepSeek’s review and final output.
- **A search hit can disappear later.** On [alert 02](#alert-02), all three models retrieved the specific mailbox delegation technique. Only the 7B and DeepSeek outputs retained it. The 9B run lost it during evidence validation.

## Overall results

There are **21 reference assignments** across ten alerts. A hit requires the exact technique ID on the right alert. An extra is a returned ID absent from that alert’s reference set. A miss is a reference ID absent from the output. A completed alert can return zero techniques.

| Model | Completed | Returned | Hits | Extras | Misses | Precision | Recall | F1 | Alerts with a hit |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Qwen3.5 9B | 9/10 | 19 | 4 | 15 | 17 | 21.1% | 19.0% | **20.0%** | 4/10 |
| Qwen2.5 Coder 7B | 7/10 | 21 | 1 | 20 | 20 | 4.8% | 4.8% | **4.8%** | 1/10 |
| DeepSeek V4.1 Flash | 9/10 | 34 | 9 | 25 | 12 | 26.5% | 42.9% | **32.7%** | 7/10 |

Scores are micro-averaged across alert–ID pairs. Precision divides hits by returned IDs, recall divides hits by reference IDs, and F1 is their harmonic mean. Errors contribute no predictions and keep their reference IDs in the denominator.

**What these scores mean.** The sample contains detector-selected alerts with prior development exposure and no benign controls. The references combine detector labels and provisional annotations. An extra may be defensible, and a reference may require context missing from the alert. These scores measure agreement on this small set. They cannot establish production accuracy, a false-positive rate or an advantage over vector retrieval.

### Alerts completed by every model

To separate model failures from the quality of completed outputs, this view uses only the shared subset of alerts with a valid result from every model. An empty list counts as valid. The included alert numbers are [02](#alert-02), [04](#alert-04), [06](#alert-06), [07](#alert-07), [08](#alert-08), [09](#alert-09).

| Model | Returned | Hits / references | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Qwen3.5 9B | 15 | 2/13 | 13.3% | 15.4% | 14.3% |
| Qwen2.5 Coder 7B | 16 | 1/13 | 6.2% | 7.7% | 6.9% |
| DeepSeek V4.1 Flash | 22 | 6/13 | 27.3% | 46.2% | 34.3% |

### Parent-level comparison

Some references include both a parent and its child. The agent keeps one when they compete. This second view collapses each ID to its parent and counts each family once per alert. It gives credit for a correct family even when the specific child differs.

| Model | Returned families | Family hits | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Qwen3.5 9B | 17 | 5/15 | 29.4% | 33.3% | 31.2% |
| Qwen2.5 Coder 7B | 19 | 1/15 | 5.3% | 6.7% | 5.9% |
| DeepSeek V4.1 Flash | 27 | 10/15 | 37.0% | 66.7% | 47.6% |

### Ranking and confidence

The first ratio counts how often the top-ranked ID matched a reference on alerts that returned at least one tag. The remaining columns show exact hits divided by all predictions in each confidence range. A dash means the range was empty. These small counts describe the sample and cannot calibrate the scores.

| Model | Top-ranked | ≥ 0.80 | 0.50 to < 0.80 | < 0.50 |
| --- | ---: | ---: | ---: | ---: |
| Qwen3.5 9B | 4/8 | 4/11 | 0/5 | 0/3 |
| Qwen2.5 Coder 7B | 1/7 | 1/11 | 0/10 | — |
| DeepSeek V4.1 Flash | 5/9 | 2/2 | 3/7 | 4/25 |

## Retrieval

Each cell counts exact matches to the same 21 references. **First search** uses the first five or all 16 available slots in the first selection request. **All searches** is the union across rounds. **Review** counts the proposals sent for verification, including related parents, children and additional candidates. **Last verdict** counts IDs in the final verification reply when parseable, before evidence checks and parent/child filtering. **Final** counts only the validated output. Expansion can introduce IDs that never appeared in search.

| Model | First search @5 | First search @16 | All searches | Review | Last verdict | Final |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Qwen3.5 9B | 1 | 6 | 8 | 10 | 9 | 4 |
| Qwen2.5 Coder 7B | 3 | 7 | 7 | 2 | 2 | 1 |
| DeepSeek V4.1 Flash | 8 | 14 | 17 | 17 | 12 | 9 |

**Selection timeouts matter.** The 7B model retrieved six of its seven matching reference IDs on [alert 01](#alert-01) and [alert 05](#alert-05). Both selection requests timed out before verification. The drop between search and review therefore reflects availability as well as model choices.

## Runtime

| Model | Model calls | Search rounds | Correction requests | Median / alert | Slowest alert | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Qwen3.5 9B | 48 | 21 | 8 | 276.1 s | 328.0 s | 40m 51s |
| Qwen2.5 Coder 7B | 34 | 10 | 6 | 121.9 s | 618.9 s | 35m 49s |
| DeepSeek V4.1 Flash | 50 | 27 | 4 | 52.5 s | 211.4 s | 11m 45s |

Elapsed time covers each call to `Attributor.enrich()`, including model loading during a request, retrieval, network time and validation retries. It excludes initial catalog parsing and index construction. The local and hosted models ran on different infrastructure, so timings describe this run only.

### Failures and empty results

There were 25 valid results and five errors across 30 attempts. The benchmark preserves the original attempts, including the agent’s built-in corrections.

- Qwen3.5 9B failed verification twice on [alert 03](#alert-03). It returned a valid empty list on [alert 04](#alert-04).
- Qwen2.5 Coder 7B hit the 600-second read timeout on [alerts 01](#alert-01) and [05](#alert-05). Both verification attempts failed on [alert 10](#alert-10).
- DeepSeek’s second selection request on [alert 10](#alert-10) ended with `finish_reason=length` after 131,072 completion tokens. The client rejected the incomplete reply before verification. This single call accounted for over half of the hosted completion tokens.

## Per-alert results

Each model column shows **exact hits / returned techniques**. Open an alert below for its reference IDs, missed IDs and all ranked matches. A dash marks an empty result. Errors are labeled separately.

| Alert | Splunk 112 row | Reference IDs | 9B | 7B | DeepSeek |
| --- | ---: | ---: | ---: | ---: | ---: |
| [01 · SSH authentication failures](#alert-01) | 1 | 3 | 1 / 2 | Error | 2 / 5 |
| [02 · Exchange SendAs grant](#alert-02) | 15 | 2 | 1 / 4 | 1 / 2 | 1 / 4 |
| [03 · Accepted flow to memcached](#alert-03) | 59 | 1 | Error | 0 / 5 | 0 / 4 |
| [04 · Symantec shortcut detection](#alert-04) | 71 | 2 | — | 0 / 3 | 2 / 5 |
| [05 · External HTTP scanner](#alert-05) | 98 | 3 | 1 / 1 | Error | 1 / 3 |
| [06 · Cloud user password reset](#alert-06) | 11 | 2 | 0 / 2 | 0 / 4 | 1 / 2 |
| [07 · TLS connection to a flagged address](#alert-07) | 28 | 1 | 0 / 2 | 0 / 2 | 1 / 3 |
| [08 · Compliance search export](#alert-08) | 48 | 4 | 0 / 4 | 0 / 3 | 0 / 2 |
| [09 · Anonymous shortcut sharing](#alert-09) | 72 | 2 | 1 / 3 | 0 / 2 | 1 / 6 |
| [10 · Internal connection from hdoor](#alert-10) | 102 | 1 | 0 / 1 | Error | Error |

Model descriptions and reasons below are verbatim predictions. **In reference** is an exact-ID check. Confidence is the model’s own uncalibrated score. A matching evidence quote proves that the text occurred in the input, while the claimed behavior still needs review.

### Alert 01

**Thresholded SSH authentication failures** · Splunk 112 row 1 · `linux_secure`

**Reference** `T1110`, `T1110.001`, `T1110.003`

<details>
<summary>Inspect all three runs for alert 01</summary>

#### Qwen3.5 9B

**1 exact hit / 2 returned** · 239.9 s · 5 model calls · 2 search rounds · 1 correction

The system logged a single failed SSH authentication event for an invalid user named 'support' originating from IP address 167.114.13.150.

Search phrases by round

1. <code>SSH authentication failure, Invalid user login attempt, Brute force SSH attack, Unauthorized access attempt</code>
2. <code>SSH key injection, authorized&#95;keys modification, reverse shell via SSH, port forwarding ssh, credential stuffing ssh</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1110` Brute Force | **Yes** | 0.95 | <code>Thresholded SSH authentication failures</code> | The signature 'Thresholded SSH authentication failures' combined with the event message showing an 'Invalid user' strongly implies a brute force attack where multiple failed login attempts are being aggregated. This fits the general definition of using repetitive mechanisms to guess passwords or credentials. |
| 2 | `T1021.004` SSH | No | 0.85 | <code>Invalid user support from 167.114.13.150 port 49408</code> | The alert explicitly mentions an 'Invalid user' attempting to connect via SSH (sshd process). This indicates the adversary is utilizing the SSH protocol for remote access attempts, fitting the definition of using Remote Services/SSH. The fact that the user is invalid suggests a failed attempt to establish a session, but the technique category covers the use of the service itself. |

**Other dropped IDs outside the references** `T1021`

**Reference IDs dropped after the last verdict** `T1110.001`, `T1110.003`

#### Qwen2.5 Coder 7B

**0 exact hits / 0 returned** · 618.9 s · 2 model calls · 1 search round · 0 corrections

**Error during selection** <code>Chat request failed (ReadTimeout). Check the server, model and JSON schema support.</code>

Search phrases by round

1. <code>SSH authentication failure, Invalid user, Brute force attack</code>

**Reference IDs retrieved but absent from review** `T1110`, `T1110.001`, `T1110.003`

#### DeepSeek V4.1 Flash

**2 exact hits / 5 returned** · 33.8 s · 5 model calls · 3 search rounds · 0 corrections

The alert reports a thresholded group of 11 SSH authentication failures across 7 users on mars.i-08e52f8b5a034012d, including an invalid user 'support' login attempt from 167.114.13.150.

Search phrases by round

1. <code>SSH authentication failures, multiple failed SSH logins, invalid user SSH login attempts, SSH password guessing, SSH brute force, remote SSH authentication failures, Linux secure log failed logins</code>
2. <code>credential stuffing, SSH username enumeration, distributed SSH brute force, successful SSH login after failed attempts</code>
3. <code>ssh accepted password, ssh successful login after failures, account discovery valid usernames, ssh invalid user enumeration, multiple source IPs ssh failures, ssh publickey authentication failure</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1110.003` Password Spraying | **Yes** | 0.6 | <code>Thresholded SSH authentication failures</code> | A single external source (167.114.13.150) generated a thresholded burst of SSH authentication failures spanning 7 distinct usernames (group\_user\_count=7, group\_event\_count=11), which fits a small password list tried across many accounts to avoid lockouts. Uncertainty: the alert does not show the passwords attempted or whether any attempt succeeded, so spraying versus a single-account brute force cannot be fully separated. |
| 2 | `T1110.001` Password Guessing | **Yes** | 0.5 | <code>Invalid user support from 167.114.13.150 port 49408</code> | Repeated failed SSH logins against non-existent/guessed account names such as 'support' from an external IP are consistent with iterative password/username guessing. Uncertainty: no authentication success or follow-on activity is present, and the log line alone does not reveal the guessing mechanism or wordlist. |
| 3 | `T1087` Account Discovery | No | 0.3 | <code>Invalid user support from 167.114.13.150 port 49408</code> | Attempts using guessed account names ('support') and failures across 7 different usernames can be an indirect side effect of username enumeration against the host. Uncertainty: there is no listing command, /etc/passwd access, or other direct enumeration evidence; the invalid-user responses may simply be brute-force noise. |
| 4 | `T1021.004` SSH | No | 0.15 | <code>sshd&#91;22270&#93;: Invalid user support from 167.114.13.150 port 49408</code> | The activity targets the SSH service on the host, which is the transport an adversary would use for remote login with valid accounts. Uncertainty: only failed authentications are observed; there is no evidence of a successful SSH session, so remote-service login is not demonstrated. |
| 5 | `T1110.004` Credential Stuffing | No | 0.1 | <code>Invalid user support from 167.114.13.150 port 49408</code> | Failed SSH logins from an external IP could reflect credential stuffing using leaked username/password pairs. Uncertainty: nothing in the alert indicates credentials from a breach dump or reuse of known pairs; this is an alternate explanation for the same failures. |

**Reference IDs reviewed but missing from last verdict** `T1110`

</details>

### Alert 02

**Mailbox SendAs permission granted by compromised cloud identity** · Splunk 112 row 15 · `ms:o365:management`

**Reference** `T1098`, `T1098.002`

**Why 9B missed the child.** The first search returned `T1098.002`. It reached verification and appeared with `T1098` in the corrected verdict. The agent discarded one of the five proposed matches during evidence validation. Comparing the four surviving IDs with the verdict identifies `T1098.002` as the dropped match.

<details>
<summary>Inspect all three runs for alert 02</summary>

#### Qwen3.5 9B

**1 exact hit / 4 returned** · 282.7 s · 6 model calls · 3 search rounds · 1 correction

An Exchange Online audit event recorded the successful granting of SendAs permissions on mailbox 'ghoppy' by user 'fyodor@froth.ly' from IP 104.207.83.63.

Search phrases by round

1. <code>Add-RecipientPermission, SendAs permission granted, Mailbox SendAs permission, compromised cloud identity, Exchange Online audit, recipient permission modification, trustee access rights</code>
2. <code>SendAs permission, Delegate permission, Exchange Online PowerShell, Cloud identity compromise, Mailbox impersonation, Hybrid Identity backdoor, Global Address List dump</code>
3. <code>Add-MailboxPermission, Grant-Access, SendAs permission abuse, Delegate permission cloud, Exchange Online audit bypass, Cloud account compromise, Email account discovery</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1098` Account Manipulation | **Yes** | 0.95 | <code>"Operation": "Add-RecipientPermission"</code> | The alert explicitly shows the execution of 'Add-RecipientPermission' to grant 'SendAs' rights. This directly matches the definition of Account Manipulation where adversaries modify accounts to maintain or elevate access. |
| 2 | `T1078` Valid Accounts | No | 0.85 | <code>"UserId": "fyodor@froth.ly"</code> | The alert indicates a user account ('fyodor@froth.ly') was used to perform an administrative action (granting permissions). This implies the adversary is utilizing valid credentials for persistence or privilege escalation, fitting the Valid Accounts technique. |
| 3 | `T1586` Compromise Accounts | No | 0.6 | <code>"ResultStatus": "True"</code> | The successful execution of the permission grant suggests that an account (either the actor or the target 'ghoppy') has been compromised or is being leveraged by an adversary. While we don't know if the account was stolen or legitimately misused, the context of a security alert implies compromise, fitting T1586. |
| 4 | `T1059` Command and Scripting Interpreter | No | 0.5 | <code>"Add-RecipientPermission"</code> | The operation is performed via PowerShell (implied by the cmdlet name). Adversaries often abuse command and scripting interpreters like PowerShell to execute administrative commands. While this is a legitimate admin tool, in the context of an alert, it represents the abuse of the interpreter for malicious or unauthorized purposes. |

Omitted 1 unverified candidate after retry.

**Reference IDs dropped after the last verdict** `T1098.002`

#### Qwen2.5 Coder 7B

**1 exact hit / 2 returned** · 122.2 s · 4 model calls · 1 search round · 1 correction

A user granted SendAs permission on a mailbox, indicating a potential privilege escalation or unauthorized access attempt.

Search phrases by round

1. <code>Add-RecipientPermission, SendAs, Mailbox permission granted, Compromised cloud identity</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1098.002` Additional Email Delegate Permissions | **Yes** | 1.0 | <code>"Add-RecipientPermission"</code> | The alert mentions the use of the Add-RecipientPermission cmdlet, which is used to grant additional permissions to a mailbox in Exchange and Office 365. |
| 2 | `T1059.009` Cloud API | No | 1.0 | <code>"Add-RecipientPermission"</code> | The use of PowerShell cmdlets like Add-RecipientPermission indicates that the adversary is likely using a command and scripting interpreter to execute malicious commands. |

**Other dropped IDs outside the references** `T1059`, `T1090`

Omitted 1 unverified candidate after retry.

**Reference IDs dropped after the last verdict** `T1098`

#### DeepSeek V4.1 Flash

**1 exact hit / 4 returned** · 23.3 s · 4 model calls · 2 search rounds · 0 corrections

An Office 365 Exchange audit event shows fyodor@froth.ly successfully granting SendAs permission on mailbox ghoppy to trustee fyodor from client IP 104.207.83.63.

Search phrases by round

1. <code>Add-RecipientPermission, SendAs permission granted, Exchange mailbox permission modification, grant mailbox SendAs rights, Office 365 Exchange audit, cloud identity mailbox access, remote mailbox permission change</code>
2. <code>Add-MailboxPermission, mailbox delegation persistence, Exchange Online account manipulation, cloud account persistence, Set-Mailbox grant permission, email forwarding rule creation, O365 compromised account persistence, delegate access mailbox</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1098.002` Additional Email Delegate Permissions | **Yes** | 0.9 | <code>Add-RecipientPermission</code> | The Exchange audit record shows a successful (ResultStatus True) Add-RecipientPermission operation granting the SendAs access right on mailbox 'ghoppy' to trustee 'fyodor', which is exactly the additional email delegate permission behavior described by this technique. What remains uncertain is whether the granting identity was authorized to do this and whether the trustee account is adversary-controlled; the alert's 'compromised cloud identity' signature is an embedded assertion, not independent proof. |
| 2 | `T1078.004` Cloud Accounts | No | 0.5 | <code>fyodor@froth.ly</code> | The permission change was performed by a cloud identity (UserId/actor\_user fyodor@froth.ly, Workload Exchange, OrganizationName frothly.onmicrosoft.com) from an external client IP, showing use of an existing cloud account to act on the tenant. This supports cloud account abuse, but the log alone does not prove the credentials were stolen rather than legitimately used by an administrator. |
| 3 | `T1098.003` Additional Cloud Roles | No | 0.25 | <code>SendAs</code> | Granting the SendAs right to another identity in the Office 365 tenant is a permission/role addition to a cloud account that could preserve access. It is a weaker, less specific fit than the mailbox-delegation technique because the observation is a mailbox recipient permission rather than a tenant/administrative role assignment, and no proof of persistence intent exists. |
| 4 | `T1114` Email Collection | No | 0.15 | <code>ghoppy</code> | The target of the permission grant is a mailbox, and SendAs delegation could be a precursor to abusing that mailbox for email access or exfiltration. However, SendAs alone does not grant read access to mailbox contents, and no message access, forwarding, or exfiltration event is present in the alert, so email collection is unproven. |

**Reference IDs reviewed but missing from last verdict** `T1098`

</details>

### Alert 03

**High-volume accepted flow to memcached port 11211** · Splunk 112 row 59 · `aws:cloudwatchlogs:vpcflow`

**Reference** `T1498`

<details>
<summary>Inspect all three runs for alert 03</summary>

#### Qwen3.5 9B

**0 exact hits / 0 returned** · 304.1 s · 6 model calls · 3 search rounds · 1 correction

**Error during verdict** <code>Invalid Verdict response after two attempts.<br>Use listed IDs and literal alert quotes only. Omit unverifiable matches.</code>

Search phrases by round

1. <code>memcached port 11211, high-volume accepted flow, AWS VPC Flow Logs, serverless host, external source IP connection</code>
2. <code>memcached injection, protocol tunneling, data exfiltration memcached, AWS Lambda event source mapping, serverless function invocation external IP</code>
3. <code>memcached data exfiltration, memcached protocol tunneling, AWS Lambda memcached abuse, high volume UDP flow analysis, port 11211 C2 channel, serverless function outbound traffic</code>

**Other dropped IDs outside the references** `T1020`, `T1090`, `T1571`, `T1572`, `T1584`

**Reference IDs absent from search and review** `T1498`

#### Qwen2.5 Coder 7B

**0 exact hits / 5 returned** · 79.7 s · 3 model calls · 1 search round · 0 corrections

A high-volume flow to the memcached port 11211 was accepted, indicating potential data exfiltration or internal data access.

Search phrases by round

1. <code>High-volume accepted flow, memcached port 11211, AWS VPC Flow Logs</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1047` Windows Management Instrumentation | No | 0.8 | <code>11211</code> | The alert mentions a flow to port 11211, which is commonly used by the memcached service. This port is not typically associated with standard network services, suggesting it could be used for non-standard communication. |
| 2 | `T1040` Network Sniffing | No | 0.7 | <code>11211</code> | The use of a non-standard port (11211) for communication could indicate that the system is performing network sniffing to capture data sent over this port. |
| 3 | `T1046` Network Service Discovery | No | 0.7 | <code>11211</code> | The alert involves communication on a non-standard port (11211), which could be used by an adversary to discover services running on the target system. |
| 4 | `T1574` Hijack Execution Flow | No | 0.6 | <code>11211</code> | The use of a non-standard port (11211) for communication could indicate that the system is attempting to hijack the execution flow by using a port that is not typically associated with standard services. |
| 5 | `T1021` Remote Services | No | 0.6 | <code>11211</code> | The use of a non-standard port (11211) for communication could indicate that the system is attempting to use Remote Services, such as SMB, to interact with a remote network share. |

**Reference IDs absent from search and review** `T1498`

#### DeepSeek V4.1 Flash

**0 exact hits / 4 returned** · 50.5 s · 5 model calls · 3 search rounds · 0 corrections

A high-volume accepted UDP flow from external IP 13.125.33.130 to internal host 172.16.0.178 on memcached port 11211 transferred about 5.1 MB in 3,434 packets over 59 seconds.

Search phrases by round

1. <code>high-volume accepted network flow, UDP traffic to memcached port, memcached port 11211, external host to internal memcached service, large UDP data transfer, inbound traffic to internal service, memcached service abuse, network service traffic</code>
2. <code>memcached amplification attack, UDP reflection DDoS, exposed memcached service, unauthorized memcached access, large inbound UDP flow, memcached data exfiltration, memcached command injection, high-volume UDP to internal service</code>
3. <code>memcached unauthenticated access, memcached UDP amplification, exposed internal service, network service scanning, exploit public-facing application, denial of service, data exfiltration over network, cloud service abuse</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1498.002` Reflection Amplification | No | 0.5 | <code>High-volume accepted flow to memcached port 11211</code> | UDP traffic from an external address (13.125.33.130) to an internal host's memcached port 11211 at \~5 MB over 59s matches the request side of a memcached reflection/amplification setup, where the internal memcached server would act as a reflector. Missing proof: no spoofed source IP, no outbound amplified responses to a victim, and no evidence of victim-side impact, so this could equally be benign or scanning traffic. |
| 2 | `T1498.001` Direct Network Flood | No | 0.35 | <code>17 3434 5124625</code> | A single accepted UDP flow carrying 3434 packets and 5,124,625 bytes in about 59 seconds is a high-volume direct flood pattern toward one destination. Missing proof: no sustained multi-source volume, no bandwidth saturation or availability impact, and the flow was ACCEPTed rather than dropped, so a flood cannot be confirmed. |
| 3 | `T1499.002` Service Exhaustion Flood | No | 0.3 | <code>memcached port 11211</code> | The traffic targets a specific network service (memcached) with high packet volume, which is consistent with service-level resource exhaustion of that daemon. Missing proof: no evidence of memcached resource consumption, errors, timeouts, or service degradation, and memcached UDP handling may absorb this volume without impact. |
| 4 | `T1190` Exploit Public-Facing Application | No | 0.2 | <code>13.125.33.130 172.16.0.178 22222 11211</code> | An external internet address is reaching an internal memcached service directly, indicating the service is exposed; unauthenticated memcached is a known abusable public-facing service. Missing proof: no exploit payload, no application-layer logs, and no confirmation of compromise or unauthorized data access, so exposure alone does not establish exploitation. |

**Reference IDs reviewed but missing from last verdict** `T1498`

</details>

### Alert 04

**Symantec malware detection: Backdoor.PsEmpire** · Splunk 112 row 71 · `symantec:ep:risk:file`

**Reference** `T1059.001`, `T1204.002`

<details>
<summary>Inspect all three runs for alert 04</summary>

#### Qwen3.5 9B

**0 exact hits / 0 returned** · 11.7 s · 1 model call · 0 search rounds · 0 corrections

Symantec Endpoint Protection detected and deleted a single file named 'Bruce Birthday Happy Hour Pics.lnk' on host BGIST-L, classifying it as Backdoor.PsEmpire based on reputation rather than behavioral evidence.

The model returned an empty technique list.

**Reference IDs absent from search and review** `T1059.001`, `T1204.002`

#### Qwen2.5 Coder 7B

**0 exact hits / 3 returned** · 66.9 s · 3 model calls · 1 search round · 0 corrections

The alert indicates that a file associated with the Backdoor.PsEmpire malware was detected and cleaned by deletion on the endpoint BGIST-L.

Search phrases by round

1. <code>Backdoor.PsEmpire, Virus found, File deletion, Auto-Protect scan, OneDrive - Frothly, Birthday Pictures</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1070.004` File Deletion | No | 1.0 | <code>Actual action: Cleaned by deletion</code> | The alert explicitly states that the file was cleaned by deletion, which aligns with the definition of Indicator Removal / File Deletion. |
| 2 | `T1027.005` Indicator Removal from Tools | No | 0.8 | <code>Actual action: Cleaned by deletion</code> | The deletion of a file to remove an indicator is a form of Obfuscated Files or Information / Indicator Removal from Tools. |
| 3 | `T1485.001` Lifecycle-Triggered Deletion | No | 0.5 | <code>Actual action: Cleaned by deletion</code> | The deletion of a file to remove an indicator is a form of Data Destruction / Lifecycle-Triggered Deletion. |

**Other dropped IDs outside the references** `T1027`, `T1070`

**Reference IDs absent from search and review** `T1059.001`, `T1204.002`

#### DeepSeek V4.1 Flash

**2 exact hits / 5 returned** · 40.5 s · 5 model calls · 3 search rounds · 0 corrections

Symantec Endpoint Protection Auto-Protect scan detected the backdoor Backdoor.PsEmpire in a .lnk shortcut file in a user's OneDrive folder on host BGIST-L, and the file was cleaned by deletion.

Search phrases by round

1. <code>PowerShell Empire backdoor, Backdoor.PsEmpire, malicious shortcut file, LNK file malware, endpoint malware detection, malware cleaned by deletion</code>
2. <code>LNK target path, shortcut command line arguments, PowerShell Empire persistence mechanism, startup folder LNK, LNK icon location, user opened shortcut</code>
3. <code>shortcut file execution, lnk target command, lnk icon location command, shortcut persistence startup, powershell empire shortcut, malicious lnk user execution, lnk masquerading image, shortcut file OneDrive</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1036.008` Masquerade File Type | No | 0.4 | <code>Birthday Pictures</code> | The detected file is a .lnk shortcut placed in a 'Birthday Pictures' folder and named like a photo ('Bruce Birthday Happy Hour Pics.lnk'), consistent with masquerading as a picture file. No header, extension, or icon manipulation is shown, so this is an inference from name and location. |
| 2 | `T1204.002` Malicious File | **Yes** | 0.35 | <code>Bruce Birthday Happy Hour Pics.lnk</code> | A malicious .lnk was detected in a user's OneDrive pictures folder; .lnk files are commonly used to lure user execution. However, the alert shows only Auto-Protect detection and deletion, with no process, command, or user-open event, so execution is not proven. |
| 3 | `T1059.001` PowerShell | **Yes** | 0.3 | <code>Backdoor.PsEmpire</code> | The risk name 'Backdoor.PsEmpire' references PowerShell Empire, suggesting PowerShell-based execution. No PowerShell command line, process, or script block is present, so this is only a malware-family clue. |
| 4 | `T1036.005` Match Legitimate Resource Name or Location | No | 0.3 | <code>OneDrive - Frothly</code> | The shortcut sits in a personal OneDrive 'Birthday Pictures' path with a personal-sounding photo name, which could match a legitimate resource name or location. There is no evidence it replaced or imitated a specific legitimate file. |
| 5 | `T1027.012` LNK Icon Smuggling | No | 0.2 | <code>Bruce Birthday Happy Hour Pics.lnk</code> | A malicious .lnk could abuse the LNK icon location field to fetch a payload, but the alert contains no icon path, URL, or download event; only the .lnk file and malware name are observed. |

All reference IDs appeared in the output.

</details>

### Alert 05

**High-volume external HTTP scanner** · Splunk 112 row 98 · `stream:http`

**Reference** `T1595`, `T1595.002`, `T1595.003`

<details>
<summary>Inspect all three runs for alert 05</summary>

#### Qwen3.5 9B

**1 exact hit / 1 returned** · 221.6 s · 5 model calls · 2 search rounds · 1 correction

An external IP address performed a high-volume HTTP GET request against the web server hosting www.brewertalk.com, resulting in a successful response from an Apache server.

Search phrases by round

1. <code>High-volume external HTTP scanner, HTTP/1.1 200 OK, Apache/2.2.34 (Amazon), www.brewertalk.com, external port scan, web vulnerability assessment</code>
2. <code>vulnerability scanning, port scanning, network discovery, service enumeration, web application scanner, high volume http requests, directory traversal attempt, parameter fuzzing</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1595` Active Scanning | **Yes** | 0.95 | <code>High-volume external HTTP scanner</code> | The signature explicitly identifies the traffic as a 'High-volume external HTTP scanner'. This directly supports active scanning to gather information. The high byte count (20356) and multiple unique paths (10) in the additional fields further corroborate scanning behavior. |

**Other dropped IDs outside the references** `T1046`, `T1595.001`

Omitted 4 unverified candidates after retry.

**Reference IDs dropped after the last verdict** `T1595.002`, `T1595.003`

#### Qwen2.5 Coder 7B

**0 exact hits / 0 returned** · 609.8 s · 2 model calls · 1 search round · 0 corrections

**Error during selection** <code>Chat request failed (ReadTimeout). Check the server, model and JSON schema support.</code>

Search phrases by round

1. <code>HTTP GET request, High-volume external scanner, Apache web server, External IP scanning, Web server response</code>

**Reference IDs retrieved but absent from review** `T1595`, `T1595.002`, `T1595.003`

#### DeepSeek V4.1 Flash

**1 exact hit / 3 returned** · 62.4 s · 6 model calls · 3 search rounds · 1 correction

An external host at 35.182.246.222 generated a high-volume HTTP scan against www.brewertalk.com, with 197 scanner events across 10 unique paths and a GET / request using user agent \_\_main\_\_/0.2.

Search phrases by round

1. <code>high-volume external HTTP scanner, automated web scanning, HTTP GET scanning, web path enumeration, web server probing, external HTTP requests, user agent &#95;&#95;main&#95;&#95;/0.2, active scanning, network service discovery</code>
2. <code>web content discovery, directory brute forcing, python script http scanner, server version fingerprinting, port scanning</code>
3. <code>HTTP fingerprinting, web enumeration, content discovery, automated vulnerability scanner, python requests user agent, external reconnaissance</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1595` Active Scanning | **Yes** | 0.8 | <code>High-volume external HTTP scanner</code> | Direct observation of repeated external HTTP probing of the site (GET / returning 200, 197 scanner events) is active reconnaissance against victim infrastructure. Uncertain: intent and whether the activity is adversary-driven versus benign internet-wide scanning. |
| 2 | `T1046` Network Service Discovery | No | 0.25 | <code>High-volume external HTTP scanner</code> | The source probed a service on destination port 80 of 172.16.0.178, which is service enumeration behavior. Uncertain: this is external-to-internal web probing rather than discovery of services from a compromised internal host, and only one port is observed. |
| 3 | `T1059.006` Python | No | 0.2 | <code>&#95;&#95;main&#95;&#95;/0.2</code> | The user agent string resembles the default '\_\_main\_\_' module identifier emitted by a Python script using urllib/requests, suggesting the scanner may be a Python-based tool. Uncertain: no process, command line, or script artifact is present, so this is an indirect clue only. |

**Reference IDs dropped after the last verdict** `T1595.002`, `T1595.003`

</details>

### Alert 06

**Cloud user password reset by compromised identity** · Splunk 112 row 11 · `ms:aad:audit`

**Reference** `T1098`, `T1531`

<details>
<summary>Inspect all three runs for alert 06</summary>

#### Qwen3.5 9B

**0 exact hits / 2 returned** · 269.4 s · 5 model calls · 2 search rounds · 1 correction

The user fyodor@froth.ly successfully executed a password reset operation on the target account klagerfield@froth.ly within the Microsoft Active Directory environment.

Search phrases by round

1. <code>password reset, user account compromise, credential theft, identity takeover</code>
2. <code>credential reuse, account takeover, hybrid identity, token impersonation, cloud account compromise, privilege escalation, bypass user account control</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1078.004` Cloud Accounts | No | 0.95 | <code>"activity": "Reset user password"</code> | The alert explicitly shows a successful password reset for 'klagerfield@froth.ly' by 'fyodor@froth.ly'. This action directly enables the adversary to use valid cloud accounts (T1078.004) for persistence or lateral movement, as resetting a password invalidates previous credentials and establishes new ones under the attacker's control. |
| 2 | `T1586` Compromise Accounts | No | 0.9 | <code>"activityResultStatus": "Success"</code> | The successful execution of a password reset by an actor different from the target user indicates that an existing account has been compromised (T1586). The attacker utilized the victim's identity to alter its own security state, effectively taking over the account. |

**Other dropped IDs outside the references** `T1078`, `T1586.003`, `T1589`

Omitted 2 unverified candidates after retry.

**Reference IDs absent from search and review** `T1098`, `T1531`

#### Qwen2.5 Coder 7B

**0 exact hits / 4 returned** · 121.7 s · 4 model calls · 1 search round · 1 correction

A user password was successfully reset by another user, indicating potential unauthorized access or privilege escalation.

Search phrases by round

1. <code>Reset user password, User activity, Directory service, Audit log, Success, UserPrincipalName, Compromised identity</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1555.005` Password Managers | No | 1.0 | <code>"Reset user password"</code> | The alert indicates that a user password was reset, which is a common action performed by adversaries to acquire user credentials. |
| 2 | `T1589.001` Credentials | No | 0.8 | <code>"Reset user password"</code> | The password reset action could be used to gather credentials, which is part of the Gather Victim Identity Information technique. |
| 3 | `T1589.002` Email Addresses | No | 0.7 | <code>"Reset user password"</code> | Resetting a user's password could potentially reveal email addresses, which is part of the Gather Victim Identity Information technique. |
| 4 | `T1589.003` Employee Names | No | 0.6 | <code>"Reset user password"</code> | Resetting a user's password could potentially reveal employee names, which is part of the Gather Victim Identity Information technique. |

**Other dropped IDs outside the references** `T1555`

**Reference IDs absent from search and review** `T1098`, `T1531`

#### DeepSeek V4.1 Flash

**1 exact hit / 2 returned** · 44.5 s · 5 model calls · 3 search rounds · 0 corrections

An Azure AD audit event shows user fyodor@froth.ly successfully reset the password for klagerfield@froth.ly.

Search phrases by round

1. <code>reset user password, Azure AD password reset, password reset by another user, account credential modification, cloud identity account manipulation, Microsoft Active Directory audit</code>
2. <code>password reset account takeover, cloud account credential modification, Azure AD account manipulation, identity provider password reset, valid cloud account abuse, privileged account password reset, user credential reset persistence, account manipulation password reset</code>
3. <code>password reset cloud account, credential modification azure ad, cloud identity credential reset, azure ad reset password audit, account takeover password reset</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1098` Account Manipulation | **Yes** | 0.72 | <code>Reset user password</code> | The Azure AD audit record directly shows a successful credential modification on another user's account (actor fyodor@froth.ly, target klagerfield@froth.ly, activityResultStatus Success, activityOperationType Update). This is a textbook account-manipulation action that could preserve or take over access to the target account. What remains uncertain is whether the actor was authorized to perform the reset and whether the reset was used to establish persistence or to deny the legitimate owner access. |
| 2 | `T1078.004` Cloud Accounts | No | 0.3 | <code>Cloud user password reset by compromised identity</code> | The alert signature asserts the reset was performed by a compromised identity, and the actor is a cloud user account (fyodor@froth.ly) in the Azure AD tenant, which would indicate abuse of a valid cloud account. This is an analytic label rather than an observed event: the log itself shows no source IP, no prior authentication events, and no proof that fyodor@froth.ly was compromised rather than acting legitimately. |

**Other dropped IDs outside the references** `T1098.001`

**Reference IDs absent from search and review** `T1531`

</details>

### Alert 07

**Incident C2 IP stream telemetry** · Splunk 112 row 28 · `stream:tcp`

**Reference** `T1071.001`

<details>
<summary>Inspect all three runs for alert 07</summary>

#### Qwen3.5 9B

**0 exact hits / 2 returned** · 298.3 s · 5 model calls · 2 search rounds · 1 correction

An internal host FYODOR-L established an encrypted SSL/TLS connection to the external IP address 45.77.53.176 on port 443, triggering a critical alert for potential C2 communication.

Search phrases by round

1. <code>C2 IP stream telemetry, SSL connection to 45.77.53.176, TLS&#95;ECDHE&#95;RSA&#95;WITH&#95;AES&#95;256&#95;CBC&#95;SHA, external destination port 443</code>
2. <code>C2 beaconing, heartbeat interval, staged payload download, command execution via HTTPS, lateral movement via SSL, credential harvesting over TLS, DNS tunneling indicators, exfiltration over encrypted channel</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1573.001` Symmetric Cryptography | No | 0.8 | <code>TLS&#95;ECDHE&#95;RSA&#95;WITH&#95;AES&#95;256&#95;CBC&#95;SHA</code> | The selected cipher suite 'TLS\_ECDHE\_RSA\_WITH\_AES\_256\_CBC\_SHA' utilizes AES (symmetric) for data encryption after the handshake, and RSA/ECDHE for key exchange. This confirms the use of symmetric cryptography within the encrypted channel to conceal traffic, fitting T1573.001. |
| 2 | `T1071` Application Layer Protocol | No | 0.75 | <code>protocol&#95;stack":"ip:tcp:ssl:unknown"</code> | The traffic uses standard HTTPS (SSL/TLS over TCP on port 443). Adversaries frequently use legitimate protocols like HTTP/HTTPS to blend C2 traffic with normal web browsing, avoiding detection by network filters that allow outbound web traffic. This fits the definition of using Application Layer Protocols to avoid detection. |

**Other dropped IDs outside the references** `T1041`, `T1573`, `T1573.002`

Omitted 3 unverified candidates after retry.

**Reference IDs absent from search and review** `T1071.001`

#### Qwen2.5 Coder 7B

**0 exact hits / 2 returned** · 154.2 s · 4 model calls · 1 search round · 1 correction

A TCP connection was established between 192.168.70.186 and 45.77.53.176 on port 443 using SSL/TLS with the cipher TLS\_ECDHE\_RSA\_WITH\_AES\_256\_CBC\_SHA.

Search phrases by round

1. <code>SSL/TLS handshake, TLS&#95;ECDHE&#95;RSA&#95;WITH&#95;AES&#95;256&#95;CBC&#95;SHA, 45.77.53.176:443, 192.168.70.186:49282, TCP connection</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1001.003` Protocol or Service Impersonation | No | 0.8 | <code>"ssl&#95;client&#95;hello&#95;version":"3.1"</code> | The presence of SSL/TLS handshake information suggests that the traffic is being impersonated to blend in with legitimate network traffic. |
| 2 | `T1573.002` Asymmetric Cryptography | No | 0.8 | <code>"ssl&#95;client&#95;hello&#95;version":"3.1"</code> | The use of SSL/TLS indicates that the communication channel is being encrypted, which is a common technique for hiding C2 traffic. |

**Other dropped IDs outside the references** `T1016.001`, `T1048.002`, `T1049`

Omitted 3 unverified candidates after retry.

**Reference IDs absent from search and review** `T1071.001`

#### DeepSeek V4.1 Flash

**1 exact hit / 3 returned** · 91.8 s · 6 model calls · 3 search rounds · 1 correction

A host at 192.168.70.186 initiated an outbound TLS connection to 45.77.53.176:443, flagged by the signature as C2 IP stream telemetry.

Search phrases by round

1. <code>outbound TLS connection, C2 IP stream telemetry, command and control over TLS, encrypted C2 traffic, SSL client hello, external IP communication, TLS session to suspicious IP</code>
2. <code>TLS beaconing, HTTPS command and control, periodic outbound connection, data exfiltration over TLS, external proxy C2, web service bidirectional communication, internet connectivity check, network connections discovery</code>
3. <code>HTTPS application layer protocol, TLS certificate anomaly, JA3 fingerprint, beacon interval, data volume anomaly, proxy server, web service API, C2 over HTTPS</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1573.002` Asymmetric Cryptography | No | 0.55 | <code>TLS&#95;ECDHE&#95;RSA&#95;WITH&#95;AES&#95;256&#95;CBC&#95;SHA</code> | The selected TLS cipher suite uses ECDHE\_RSA key exchange, consistent with asymmetric cryptography in an encrypted channel; the alert signature labels the flow as C2 telemetry, but no payload or process confirms adversary use. |
| 2 | `T1573.001` Symmetric Cryptography | No | 0.45 | <code>AES&#95;256&#95;CBC</code> | The same TLS cipher suite uses AES\_256\_CBC for symmetric bulk encryption, consistent with symmetric cryptography in an encrypted channel; no payload or process confirms C2 use. |
| 3 | `T1071.001` Web Protocols | **Yes** | 0.3 | <code>45.77.53.176:443</code> | TLS to an external IP on port 443 is consistent with HTTPS/web-protocol C2, but the alert has no HTTP request, URI, or payload to confirm web protocol use. |

**Other dropped IDs outside the references** `T1001.003`, `T1048.002`

Omitted 2 unverified candidates after retry.

All reference IDs appeared in the output.

</details>

### Alert 08

**Office 365 broad compliance-search export** · Splunk 112 row 48 · `ms:o365:management`

**Reference** `T1087`, `T1087.003`, `T1114`, `T1213.002`

<details>
<summary>Inspect all three runs for alert 08</summary>

#### Qwen3.5 9B

**0 exact hits / 4 returned** · 324.6 s · 5 model calls · 2 search rounds · 1 correction

The user fyodor@froth.ly viewed an exported compliance search action for the SOX\_Export object within the Office 365 Security Compliance Center.

Search phrases by round

1. <code>Get-ComplianceSearchAction, ViewedSearchExported, SOX&#95;Export, Office 365 compliance export, Exchange audit log access</code>
2. <code>T1070, T1562.001, T1562.004, T1083, T1003, T1005, T1027, T1029</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1070.008` Clear Mailbox Data | No | 0.65 | <code>"Operation": "ViewedSearchExported"</code> | The alert indicates a user viewed an exported search action (SOX\_Export) involving multiple mailboxes. In the context of MITRE ATT&amp;CK, viewing or accessing an export request can be part of 'Indicator Removal / Clear Mailbox Data' if the adversary is verifying that data has been exfiltrated or preparing to delete the export request artifacts. The specific cmdlet \`Get-ComplianceSearchAction\` suggests interaction with compliance search metadata, which aligns with managing evidence related to data collection/exfiltration. |
| 2 | `T1005` Data from Local System | No | 0.45 | <code>"ExchangeLocations": "Include:&#91;ghoppy@froth.ly,bstoll@froth.ly,bgist@froth.ly,fyodor@froth.ly,abungstein@froth.ly,mkraeusen@froth.ly,pcerf@froth.ly,jwortoski@froth.ly,btun@froth.ly,Frothly&#95;Shared@froth.ly,Frothly@froth.ly,theFroth@froth.ly&#93;"</code> | The alert lists a large number of mailboxes being included in the search/export operation. While this could be legitimate compliance work, from an adversarial perspective, searching local system sources (mailboxes) to find files of interest fits T1005. The evidence supports the 'search' aspect, but the malicious intent (exfiltration vs. inspection) remains uncertain. |
| 3 | `T1685` Disable or Modify Tools | No | 0.25 | <code>"Workload": "SecurityComplianceCenter"</code> | The activity occurs within the Security Compliance Center workload. An adversary might use this interface to disable or modify logging capabilities (T1685) by viewing search actions that generate logs, potentially as a precursor to disabling them or simply because they are operating in the environment where such controls exist. This is a weak association based solely on the workload name. |
| 4 | `T1070.003` Clear Command History | No | 0.2 | <code>"UserId": "fyodor@froth.ly"</code> | The user \`fyodor@froth.ly\` is performing actions on compliance data. If this user is compromised, they might clear command history (T1070.003) associated with their session or the PowerShell commands used to generate these exports. However, there is no direct evidence of history clearing in this specific alert; this is a low-confidence inference based on the presence of a potentially malicious actor performing sensitive operations. |

**Other dropped IDs outside the references** `T1070`

Omitted 1 unverified candidate after retry.

**Reference IDs absent from search and review** `T1087`, `T1087.003`, `T1114`, `T1213.002`

#### Qwen2.5 Coder 7B

**0 exact hits / 3 returned** · 110.6 s · 4 model calls · 1 search round · 1 correction

A user viewed a compliance search export named 'SOX\_Export' in the Security Compliance Center.

Search phrases by round

1. <code>ViewedSearchExported, Get-ComplianceSearchAction, SOX&#95;Export, Frothly&#95;Shared, Frothly, theFroth</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1010` Application Window Discovery | No | 0.8 | <code>"ViewedSearchExported"</code> | The alert indicates that a user viewed a search export, which could be indicative of application window discovery. |
| 2 | `T1046` Network Service Discovery | No | 0.7 | <code>"ViewedSearchExported"</code> | The alert involves viewing a search export, which could indicate network service discovery. |
| 3 | `T1049` System Network Connections Discovery | No | 0.7 | <code>"ViewedSearchExported"</code> | The alert involves viewing a search export, which could indicate system network connections discovery. |

**Other dropped IDs outside the references** `T1018`, `T1039`

Omitted 2 unverified candidates after retry.

**Reference IDs absent from search and review** `T1087`, `T1087.003`, `T1114`, `T1213.002`

#### DeepSeek V4.1 Flash

**0 exact hits / 2 returned** · 54.6 s · 5 model calls · 2 search rounds · 1 correction

A user viewed an exported Office 365 compliance search action named SOX\_Export via Get-ComplianceSearchAction, with Exchange locations covering multiple mailboxes and SharePoint locations set to All.

Search phrases by round

1. <code>Get-ComplianceSearchAction, ViewedSearchExported, SOX&#95;Export compliance search, Office 365 compliance search export, broad mailbox compliance search, Exchange mailbox search, SharePoint all locations search, exported search results viewed, email collection, SharePoint data collection</code>
2. <code>remote email collection, cloud email collection, mailbox export, compliance search export, exfiltration over web service, cloud storage, data staging, sharepoint export</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1114.002` Remote Email Collection | No | 0.65 | <code>Include:&#91;ghoppy@froth.ly,bstoll@froth.ly,bgist@froth.ly,fyodor@froth.ly,abungstein@froth.ly,mkraeusen@froth.ly,pcerf@froth.ly,jwortoski@froth.ly,btun@froth.ly,Frothly&#95;Shared@froth.ly,Frothly@froth.ly,theFroth@froth.ly&#93;</code> | The audit record shows an Office 365 SecurityComplianceCenter compliance-search export (Get-ComplianceSearchAction -Identity SOX\_Export) whose ExchangeLocations span many mailboxes, consistent with remote collection of email from O365. Uncertainty: the event is 'ViewedSearchExported' by fyodor@froth.ly and may reflect a legitimate SOX compliance export rather than adversary collection; no proof of unauthorized intent or exfiltration. |
| 2 | `T1074.002` Remote Data Staging | No | 0.25 | <code>ViewedSearchExported</code> | A compliance-search export consolidates mailbox and SharePoint results into a central export location, which could serve as remote staging before exfiltration. Uncertainty: the record only shows the export was viewed; there is no evidence of subsequent transfer or staging for exfiltration. |

**Other dropped IDs outside the references** `T1530`

Omitted 2 unverified candidates after retry.

**Reference IDs absent from search and review** `T1087`, `T1087.003` · **Reference IDs reviewed but missing from last verdict** `T1114` · **Reference IDs dropped after the last verdict** `T1213.002`

</details>

### Alert 09

**Anonymous sharing of Backdoor.PsEmpire shortcut** · Splunk 112 row 72 · `ms:o365:management`

**Reference** `T1204.002`, `T1566.002`

<details>
<summary>Inspect all three runs for alert 09</summary>

#### Qwen3.5 9B

**1 exact hit / 3 returned** · 171.0 s · 4 model calls · 2 search rounds · 0 corrections

An anonymous user accessed a shared .lnk file named 'BRUCE BIRTHDAY HAPPY HOUR PICS.lnk' located in a personal OneDrive folder via SharePoint, triggering an alert that falsely labels the activity as a backdoor.

Search phrases by round

1. <code>AnonymousLinkUsed, SharePoint anonymous access, OneDrive external sharing, LNK file execution context</code>
2. <code>LNK payload extraction, SharePoint anonymous link abuse, Icon smuggling detection, Double extension LNK files, External proxy usage SharePoint</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1204.002` Malicious File | **Yes** | 0.95 | <code>BRUCE BIRTHDAY HAPPY HOUR PICS.lnk</code> | The file extension is .lnk (Windows Shortcut). The signature explicitly identifies this as a 'Backdoor.PsEmpire shortcut'. This indicates the adversary intends for a user to open this specific file type to execute malicious code, fitting the definition of User Execution via Malicious File. |
| 2 | `T1036.007` Double File Extension | No | 0.8 | <code>BRUCE BIRTHDAY HAPPY HOUR PICS.lnk</code> | The filename 'BRUCE BIRTHDAY HAPPY HOUR PICS' combined with the .lnk extension is a classic example of masquerading. The adversary uses a benign name (Birthday Pictures) to disguise the true executable nature of the file (.lnk). This fits the definition of abusing a double extension or misleading naming convention to conceal dangerous file types. |
| 3 | `T1204.001` Malicious Link | No | 0.75 | <code>AnonymousLinkUsed</code> | The operation 'AnonymousLinkUsed' combined with the file being an .lnk suggests a link was clicked or accessed. While T1204.002 is more specific to the file type, T1204.001 covers the general action of relying on a user clicking a link (or accessing a shared link) to gain execution. The uncertainty lies in whether the 'AnonymousLinkUsed' event represents the initial click or just a background refresh, but it supports the technique. |

**Other dropped IDs outside the references** `T1036`, `T1204`

**Reference IDs reviewed but missing from last verdict** `T1566.002`

#### Qwen2.5 Coder 7B

**0 exact hits / 2 returned** · 145.0 s · 4 model calls · 1 search round · 1 correction

An anonymous user accessed a shortcut file associated with a backdoor, indicating potential unauthorized access to a SharePoint or OneDrive resource.

Search phrases by round

1. <code>AnonymousLinkUsed, Backdoor.PsEmpire, SharePoint, OneDrive, shortcut</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1036.008` Masquerade File Type | No | 0.8 | <code>"ObjectId": "https://frothly-my.sharepoint.com/personal/bgist&#95;froth&#95;ly/Documents/Birthday Pictures/BRUCE BIRTHDAY HAPPY HOUR PICS.lnk"</code> | The alert mentions a shortcut file (.lnk) being used, which is a common method for masquerading malicious payloads as legitimate files. |
| 2 | `T1213.002` Sharepoint | No | 0.7 | <code>"ObjectId": "https://frothly-my.sharepoint.com/personal/bgist&#95;froth&#95;ly/Documents/Birthday Pictures/BRUCE BIRTHDAY HAPPY HOUR PICS.lnk"</code> | The alert involves a file being shared on SharePoint, which is a common information repository. |

**Other dropped IDs outside the references** `T1095`, `T1105`, `T1547.009`

Omitted 3 unverified candidates after retry.

**Reference IDs absent from search and review** `T1204.002`, `T1566.002`

#### DeepSeek V4.1 Flash

**1 exact hit / 6 returned** · 92.3 s · 6 model calls · 3 search rounds · 1 correction

An anonymous OneDrive/SharePoint link was used to access a .lnk shortcut file, with 22 link uses from 7 distinct IPs and an alert signature referencing a Backdoor.PsEmpire shortcut.

Search phrases by round

1. <code>anonymous OneDrive link access, SharePoint anonymous link used, LNK shortcut file, shortcut file shared anonymously, anonymous access to shortcut, multiple IPs accessing shared link, repeated anonymous link use, anonymous link creation, PowerShell Empire shortcut, Backdoor.PsEmpire shortcut, OneDrive file sharing, link used multiple times</code>
2. <code>lnk icon smuggling, shortcut modification autostart, user execution malicious link, taint shared content, stage capabilities link target, spearphishing link onedrive, anonymous link distribution</code>
3. <code>lnk shortcut command line arguments, shortcut target powershell empire, anonymous onedrive link email delivery, sharepoint lnk file download execution</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1204.002` Malicious File | **Yes** | 0.45 | <code>Anonymous sharing of Backdoor.PsEmpire shortcut</code> | The signature identifies a Backdoor.PsEmpire shortcut and the object is a .lnk file, which is a file type requiring user execution. The alert shows anonymous link use, not a file-open or execution event, so execution remains unproven. |
| 2 | `T1080` Taint Shared Content | No | 0.4 | <code>AnonymousLinkUsed</code> | A malicious shortcut is hosted in OneDrive and accessed through an anonymous link, consistent with tainted shared content being used for delivery. There is no proof of lateral movement or that another user executed the shortcut. |
| 3 | `T1608.005` Link Target | No | 0.35 | <code>AnonymousLinkUsed</code> | The anonymous link to a hosted .lnk could be a staged link target for later delivery. The alert does not show adversary staging, phishing delivery, or control of the link target. |
| 4 | `T1204.001` Malicious Link | No | 0.35 | <code>AnonymousLinkUsed</code> | Anonymous link use is consistent with a user clicking a malicious link, but the alert does not prove a victim click or that the link led to execution. |
| 5 | `T1027.012` LNK Icon Smuggling | No | 0.2 | <code>BRUCE BIRTHDAY HAPPY HOUR PICS.lnk</code> | A .lnk shortcut is present and the signature calls it a backdoor shortcut, but LNK icon smuggling requires icon-location or external-URL metadata that is not shown in the alert. |
| 6 | `T1059.001` PowerShell | No | 0.2 | <code>Backdoor.PsEmpire shortcut</code> | The signature references PsEmpire, which is often PowerShell-based, but no PowerShell command, script, or process execution is observed in the alert. |

**Reference IDs reviewed but missing from last verdict** `T1566.002`

</details>

### Alert 10

**hdoor internal port-scan connection** · Splunk 112 row 102 · `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`

**Reference** `T1046`

<details>
<summary>Inspect all three runs for alert 10</summary>

#### Qwen3.5 9B

**0 exact hits / 1 returned** · 328.0 s · 6 model calls · 3 search rounds · 1 correction

Sysmon event 3 indicates a network connection initiated by hdoor.exe located in the Windows Temp folder from an AzureAD user account to an internal IP address on port 8000.

Search phrases by round

1. <code>hdoor.exe, Windows Temp directory execution, internal port scan connection, Sysmon Event ID 3 network connection, AzureAD user process creation</code>
2. <code>hdoor.exe behavior, Sysmon Event ID 3 connection details, internal port scan context, AzureAD user process creation network activity, Windows Temp directory execution patterns</code>
3. <code>hdoor.exe parent process, hdoor.exe network connection history, sysmon event id 3 port redirection, internal proxy traffic redirection, process tree modification sysmon</code>

| Rank | Technique | In reference | Confidence | Evidence | Reason |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `T1036.009` Break Process Trees | No | 0.85 | <code>C:&#92;Windows&#92;Temp&#92;hdoor.exe</code> | The process image is located in the Temp directory with a generic name ('hdoor.exe'), which is a common masquerading technique to evade detection by hiding malicious files in legitimate-looking directories and using non-descriptive names. The uncertainty lies in whether this specific instance was executed via PPID manipulation (breaking process trees) or simply placed there; however, T1036.009 covers the general act of manipulating features like location/name to appear benign. |

**Other dropped IDs outside the references** `T1036`, `T1090`, `T1090.001`, `T1571`

Omitted 3 unverified candidates after retry.

**Reference IDs absent from search and review** `T1046`

#### Qwen2.5 Coder 7B

**0 exact hits / 0 returned** · 120.4 s · 4 model calls · 1 search round · 1 correction

**Error during verdict** <code>Invalid Verdict response after two attempts.<br>Use listed IDs and literal alert quotes only. Omit unverifiable matches.</code>

Search phrases by round

1. <code>Sysmon Event ID 3, Process Execution, hdoor.exe, TCP Connection, Port Scan, 192.168.8.103 to 192.168.9.26</code>

**Other dropped IDs outside the references** `T1016.001`, `T1049`, `T1055.003`, `T1205.001`, `T1546.003`

**Reference IDs absent from search and review** `T1046`

#### DeepSeek V4.1 Flash

**0 exact hits / 0 returned** · 211.4 s · 3 model calls · 2 search rounds · 0 corrections

**Error during selection** <code>Chat completion was refused or cut short. Check model context size.</code>

Search phrases by round

1. <code>hdoor.exe, hdoor.exe network connection, Windows Temp executable, outbound TCP connection, internal host connection, destination port 8000, Sysmon Event ID 3</code>
2. <code>port scan, network service discovery, non-standard port 8000, command and control, remote access software, ingress tool transfer, internal proxy, port knocking</code>

**Reference IDs retrieved but absent from review** `T1046`

</details>

## Method

The first five examples were preserved. The next five add a directory password reset, network telemetry, a compliance export, anonymous file sharing and a Sysmon connection. Each input equals its clean record in the ADSIS Splunk 112 corpus, derived from [Splunk Boss of the SOC v3](https://github.com/splunk/botsv3). Detector signatures remain in the input. Reference annotations and prior MITRE tags never enter prompts. Scoring joins predictions to the supplied `labels.jsonl` references by `event_id`.

The runs used the [same agent revision](https://github.com/hirusha-adi/agentic-mitre-attribution/tree/e84fc8e4b3c1b4e2ae7b850c1ac5f6fe403ef4bd) with one independent pass per alert in file order. The model received strict JSON Schema requests at temperature 0. Descriptions were enabled, the technique target was 5, and each alert could use up to three keyword searches. A failed validation allowed one correction per stage. Timing and candidate IDs were recorded outside the prompts.

| Order | Model ID | Endpoint | Reasoning setting |
| --- | --- | --- | --- |
| 1 | `qwen3.5:9b` | Ollama · `6488c96fa5fa` · Q4_K_M | `none` (app default) |
| 2 | `qwen2.5-coder:7b-instruct-q4_K_M` | Ollama · `dae161e27b0e` · Q4_K_M | Model default |
| 3 | `deepseek/deepseek-v4.1-flash-1214` | OpenRouter · `relace/prime` only | Provider default |

The client allowed 600 seconds of read time per HTTP request. The local machine used Ollama 0.40.21 on an AMD Ryzen 7 5700X with an NVIDIA GeForce RTX 5060. Ollama already had 9B loaded (65,536 context, 64% CPU / 36% GPU) and then loaded 7B (32,768 context, 33% CPU / 67% GPU). The client used Python 3.12.13 and `mitreattack-python` 6.4.1. The [pinned ATT&CK bundle](https://github.com/mitre/cti/blob/e79c7c53d13c08cc21ba3ad77d4f8f49bf64ff07/enterprise-attack/enterprise-attack.json) contained 706 active techniques and sub-techniques.

Run window from 2026-12-20 10:45:15 to 2026-12-20 12:14:00 UTC.

OpenRouter reported 144,489 input tokens and 251,747 completion tokens across all hosted calls. The sum of the returned usage costs was USD 0.028064.

Every hosted call used the following [OpenRouter provider constraints](https://openrouter.ai/docs/guides/routing/provider-selection). All 50 responses identified Relace. The route restriction pinned the Prime endpoint.

```json
{"provider":{"only":["relace/prime"],"order":["relace/prime"],"allow_fallbacks":false,"require_parameters":true}}
```

- Input SHA-256 `b6f25ec1799931d43867511900cb781fd05daf40e71bf576195337fa3669d92b`
- Catalog SHA-256 `f92e8ec8b0e6f56fa310063332ba8f7524330ef51286c1b7e5315f4d2ee0b042`

[Back to the research overview](README.md)

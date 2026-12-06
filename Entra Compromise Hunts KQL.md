# Client Compromise Hunts

Nine hunts to check whether a client may be compromised. Use them when a client is concerned, or when another company in their industry is being targeted.

| # | Hunt | Answers | Tables |
|---|------|---------|--------|
| 1 | New sign-in attributes | Did someone get in? | SigninLogs |
| 2 | Credential attacks that worked | Did someone get in? | SigninLogs |
| 3 | Risky and anomalous sign-ins | Did someone get in? | SigninLogs |
| 4 | Token and session abuse | Did someone get in? | SigninLogs, AADNonInteractiveUserSignInLogs |
| 5 | User-level persistence | What did they do? | AuditLogs |
| 6 | App persistence | What did they do? | AuditLogs |
| 7 | Tenant and privilege changes | What did they do? | AuditLogs |
| 8 | Mail and data activity | What did they do? | OfficeActivity, EmailEvents |
| 9 | IOC sweep | Have we seen the known attacker? | All of the above |

**How to use:** run 1–4 first. Any user that comes up there becomes the focus for 5–8. Run 9 whenever an industry alert includes IOCs.

**Before running:**
- Every query has its variables at the top (`lookback`, thresholds). The defaults are starting points, so tune them per tenant.
- `ResultType` is a string; `"0"` means success.
- In `AADNonInteractiveUserSignInLogs`, `LocationDetails` is a string, so it's wrapped in `parse_json()` where used.

---

## 1. New sign-in attributes

Compares each successful sign-in in the hunt window against the user's own baseline. It flags whichever of these are new for that user: IP, country, user agent, app, or authentication method. Device code and legacy auth are also flagged on their own, since they're rarely legitimate.

`NewCount` is the score. One new attribute is usually a new phone or a trip; three or more at once is worth a closer look.

```kql
let lookback = 7d;           // hunt window
let baselineDays = 30d;      // history to compare against
let minNew = 2;              // minimum new attributes to show
let legacyClients = dynamic(["Exchange ActiveSync", "IMAP4", "POP3", "Authenticated SMTP", "Exchange Web Services",
                             "MAPI Over HTTP", "Other clients", "AutoDiscover", "Outlook Anywhere (RPC over HTTP)",
                             "Exchange Online PowerShell", "Offline Address Book"]);
let baseline = SigninLogs
| where TimeGenerated between (ago(lookback + baselineDays) .. ago(lookback))
| where ResultType == "0"
| extend Country = tostring(LocationDetails.countryOrRegion),
         ASN = tostring(AutonomousSystemNumber)
| summarize
    KnownASNs = make_set(ASN, 200),
    KnownCountries = make_set(Country, 100),
    KnownUAs = make_set(UserAgent, 500),
    KnownApps = make_set(AppDisplayName, 500),
    KnownProtocols = make_set(AuthenticationProtocol, 50),
    KnownClients = make_set(ClientAppUsed, 50)
    by UserPrincipalName;
SigninLogs
| where TimeGenerated > ago(lookback)
| where ResultType == "0"
| extend Country = tostring(LocationDetails.countryOrRegion),
         ASN = tostring(AutonomousSystemNumber)
| join kind=leftouter baseline on UserPrincipalName
| extend NoBaseline = isempty(UserPrincipalName1)
| extend
    NewASN = not(set_has_element(KnownASNs, ASN)),
    NewCountry = not(set_has_element(KnownCountries, Country)),
    NewUA = not(set_has_element(KnownUAs, UserAgent)),
    NewApp = not(set_has_element(KnownApps, AppDisplayName)),
    NewAuthMethod = not(set_has_element(KnownProtocols, AuthenticationProtocol)) or not(set_has_element(KnownClients, ClientAppUsed)),
    HighRiskAuth = AuthenticationProtocol == "deviceCode" or ClientAppUsed in (legacyClients)
| extend NewCount = toint(NewASN) + toint(NewCountry) + toint(NewUA) + toint(NewApp) + toint(NewAuthMethod)
| extend NewAttributes = strcat_array(set_difference(pack_array(
        iff(NewASN, "ASN", ""), iff(NewCountry, "Country", ""), iff(NewUA, "UserAgent", ""),
        iff(NewApp, "App", ""), iff(NewAuthMethod, "AuthMethod", "")), dynamic([""])), ", ")
| where NewCount >= minNew or HighRiskAuth
| summarize
    SignIns = count(),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    IPs = make_set(IPAddress, 10),
    Apps = make_set(AppDisplayName, 10),
    UserAgents = make_set(UserAgent, 5),
    AuthProtocols = make_set(AuthenticationProtocol, 5),
    ClientApps = make_set(ClientAppUsed, 5)
    by UserPrincipalName, IPAddress, ASN, Country, NewCount, NewAttributes, HighRiskAuth, NoBaseline
| order by HighRiskAuth desc, NewCount desc, FirstSeen desc
```

**Notes**
- `NoBaseline = true` means the user had no sign-ins in the baseline window (a new or dormant account). Every attribute will show as new for these users, so read them separately. A dormant account suddenly active is a finding in its own right.
- Large tenants can hit the `make_set` caps. If a user has more than 1,000 IPs, they're probably on mobile data and the IP flag is noise for them anyway.

---

## 2. Credential attacks that worked

Covers password spray, brute force and MFA fatigue. All three are failures followed by a success; the difference is whether you key on the IP or the user.

```kql
let lookback = 7d;
let sprayMinUsers = 5;        // spray: distinct users failed from one IP
let sprayMinFailures = 20;
let bruteMinFailures = 10;    // brute force: failures against one user
let mfaMinDenials = 3;        // MFA fatigue: MFA denials against one user
let failCodes = dynamic(["50126", "50053", "500121"]);  // bad password, locked, MFA denied
let failures = SigninLogs
| where TimeGenerated > ago(lookback)
| where ResultType in (failCodes);
let successes = SigninLogs
| where TimeGenerated > ago(lookback)
| where ResultType == "0"
| project SuccessTime = TimeGenerated, UserPrincipalName, SuccessIP = IPAddress,
          Country = tostring(LocationDetails.countryOrRegion), AppDisplayName, AuthenticationRequirement;
// Spray: one IP failing against many users, then a success from that IP
let spray = failures
| summarize Failures = count(), TargetedUsers = dcount(UserPrincipalName), FirstFail = min(TimeGenerated), LastFail = max(TimeGenerated)
    by AttackIP = IPAddress
| where TargetedUsers >= sprayMinUsers or Failures >= sprayMinFailures
| join kind=inner successes on $left.AttackIP == $right.SuccessIP
| where SuccessTime > FirstFail
| extend Pattern = "Spray / IP-based";
// Brute force and MFA fatigue: one user failing repeatedly, then a success for that user
let userAttacks = failures
| summarize Failures = count(), MFADenials = countif(ResultType == "500121"),
            FailIPs = make_set(IPAddress, 20), FirstFail = min(TimeGenerated), LastFail = max(TimeGenerated)
    by UserPrincipalName
| where Failures >= bruteMinFailures or MFADenials >= mfaMinDenials
| join kind=inner successes on UserPrincipalName
| where SuccessTime between (FirstFail .. (LastFail + 1h))
| extend Pattern = iff(MFADenials >= mfaMinDenials, "MFA fatigue", "Brute force"),
         AttackIP = strcat_array(FailIPs, ", ");
union spray, userAttacks
| summarize SuccessTime = min(SuccessTime), Apps = make_set(AppDisplayName, 10)
    by Pattern, UserPrincipalName, SuccessIP, Country, AttackIP, Failures, FirstFail, LastFail
| order by Pattern asc, SuccessTime desc
```

**Look for:** for spray, a success from the attacking IP. For MFA fatigue, the success IP matching the IPs that were sending the MFA prompts.

---

## 3. Risky and anomalous sign-ins

Successful sign-ins with Identity Protection risk, impossible travel, anonymiser or malicious IPs, or a single-factor sign-in on an account that normally does MFA. Impossible travel and anonymiser detection come from Identity Protection's risk event types, so there's no separate logic for them.

```kql
let lookback = 7d;
let baselineDays = 30d;
let mfaUserThreshold = 0.8;   // user counts as "normally MFA" above this ratio
let mfaUsers = SigninLogs
| where TimeGenerated between (ago(lookback + baselineDays) .. ago(lookback))
| where ResultType == "0"
| summarize MFARatio = todouble(countif(AuthenticationRequirement == "multiFactorAuthentication")) / count() by UserPrincipalName
| where MFARatio >= mfaUserThreshold
| project UserPrincipalName;
SigninLogs
| where TimeGenerated > ago(lookback)
| where ResultType == "0"
| extend Country = tostring(LocationDetails.countryOrRegion),
         RiskEvents = tostring(RiskEventTypes_V2)
| join kind=leftouter (mfaUsers | extend NormallyMFA = true) on UserPrincipalName
| extend
    Risky = RiskLevelDuringSignIn in ("medium", "high") or RiskState == "atRisk",
    ImpossibleTravel = RiskEvents has "impossibleTravel",
    BadIP = RiskEvents has_any ("anonymizedIPAddress", "maliciousIPAddress", "nationStateIP", "suspiciousAPITraffic"),
    UnusualSingleFactor = AuthenticationRequirement == "singleFactorAuthentication" and NormallyMFA == true
| where Risky or ImpossibleTravel or BadIP or UnusualSingleFactor
| extend Reasons = strcat_array(set_difference(pack_array(
        iff(Risky, strcat("Risk:", RiskLevelDuringSignIn), ""),
        iff(ImpossibleTravel, "ImpossibleTravel", ""),
        iff(BadIP, "Anonymiser/MaliciousIP", ""),
        iff(UnusualSingleFactor, "SingleFactor", "")), dynamic([""])), ", ")
| project TimeGenerated, UserPrincipalName, IPAddress, Country, AppDisplayName, Reasons,
          RiskLevelDuringSignIn, RiskEvents, AuthenticationRequirement, ConditionalAccessStatus, UserAgent
| order by TimeGenerated desc
```

**Tune:** sign-ins from trusted locations that skip MFA by Conditional Access design will show as `SingleFactor`. Exclude the client's trusted IP ranges if so.

---

## 4. Token and session abuse

Two checks for stolen tokens or cookies being replayed:

- **A.** Non-interactive sign-ins from an IP the user has never used interactively.
- **B.** One session ID seen from several IPs or countries.

Run them as separate queries.

**4A: Non-interactive sign-ins from unseen IPs**

```kql
let lookback = 7d;
let baselineDays = 30d;
let interactiveIPs = SigninLogs
| where TimeGenerated > ago(lookback + baselineDays)
| where ResultType == "0"
| distinct UserPrincipalName, IPAddress;
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(lookback)
| where ResultType == "0"
| join kind=leftanti interactiveIPs on UserPrincipalName, IPAddress
| extend Country = tostring(parse_json(LocationDetails).countryOrRegion)
| summarize
    SignIns = count(),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    Apps = make_set(AppDisplayName, 10),
    Resources = make_set(ResourceDisplayName, 10),
    UserAgents = make_set(UserAgent, 5)
    by UserPrincipalName, IPAddress, Country
| order by SignIns desc
```

Mobile devices changing carrier IP make this noisy. Focus on rows where the country or user agent also looks wrong.

**4B: One session from multiple IPs or countries**

```kql
let lookback = 7d;
let minIPs = 3;
let interactive = SigninLogs
| where TimeGenerated > ago(lookback)
| where ResultType == "0" and isnotempty(SessionId)
| project TimeGenerated, UserPrincipalName, SessionId, IPAddress,
          Country = tostring(LocationDetails.countryOrRegion), UserAgent;
let nonInteractive = AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(lookback)
| where ResultType == "0" and isnotempty(SessionId)
| project TimeGenerated, UserPrincipalName, SessionId, IPAddress,
          Country = tostring(parse_json(LocationDetails).countryOrRegion), UserAgent;
union interactive, nonInteractive
| summarize
    IPCount = dcount(IPAddress),
    CountryCount = dcount(Country),
    IPs = make_set(IPAddress, 20),
    Countries = make_set(Country, 10),
    UserAgents = make_set(UserAgent, 5),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by UserPrincipalName, SessionId
| where CountryCount > 1 or IPCount >= minIPs
| order by CountryCount desc, IPCount desc
```

**Look for:** a session that starts in the user's normal country, then continues from a different country or a hosting provider IP. That's the classic AiTM or cookie theft pattern.

---

## 5. User-level persistence

MFA method changes, admin password resets, new users or guests, and re-enabled accounts.

```kql
let lookback = 7d;
AuditLogs
| where TimeGenerated > ago(lookback)
| where OperationName has "security info"
    or OperationName in (
        "Reset password (by admin)", "Reset user password",
        "Add user", "Invite external user",
        "Enable account", "Restore user")
| extend Category = case(
    OperationName has "security info", "MFA method change",
    OperationName has "password", "Admin password reset",
    OperationName in ("Add user", "Invite external user"), "New account",
    "Account re-enabled")
| extend
    Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)),
    ActorIP = tostring(InitiatedBy.user.ipAddress),
    Target = coalesce(tostring(TargetResources[0].userPrincipalName), tostring(TargetResources[0].displayName))
| project TimeGenerated, Category, OperationName, Actor, ActorIP, Target, Result, ResultReason
| order by Category asc, TimeGenerated desc
```

**Look for**
- A user registering MFA from an IP that also appears in hunts 1–4.
- One actor resetting several passwords.
- New accounts created by a person rather than the client's usual provisioning or sync app.

---

## 6. App persistence

Consent grants, new apps or service principals, app permission grants, and secrets or certificates added to apps.

```kql
let lookback = 30d;
let riskyScopes = dynamic(["Mail.Read", "Mail.ReadWrite", "Mail.Send", "MailboxSettings.ReadWrite",
                           "Files.ReadWrite.All", "Sites.ReadWrite.All", "Directory.ReadWrite.All",
                           "User.ReadWrite.All", "Application.ReadWrite.All", "full_access_as_app",
                           "RoleManagement.ReadWrite.Directory", "offline_access"]);
AuditLogs
| where TimeGenerated > ago(lookback)
| where OperationName has_any (
    "Consent to application",
    "Add application",
    "Add service principal",
    "Add service principal credentials",
    "Certificates and secrets management",
    "Add delegated permission grant",
    "Add app role assignment to service principal")
| extend Category = case(
    OperationName has "Consent", "Consent grant",
    OperationName has_any ("credentials", "Certificates and secrets"), "Credential added",
    OperationName has_any ("permission grant", "app role assignment"), "Permission grant",
    "New app / service principal")
| extend
    Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)),
    ActorIP = tostring(InitiatedBy.user.ipAddress),
    AppName = tostring(TargetResources[0].displayName),
    AppId = tostring(TargetResources[0].id)
| mv-apply p = TargetResources[0].modifiedProperties on (
    summarize Props = make_bag(bag_pack(tostring(p.displayName), tostring(p.newValue)))
  )
| extend
    IsAdminConsent = tostring(Props["ConsentContext.IsAdminConsent"]),
    Permissions = coalesce(tostring(Props["ConsentAction.Permissions"]),
                           tostring(Props["DelegatedPermissionGrant.Scope"]),
                           tostring(Props["AppRole.Value"]))
| extend HasRiskyScope = Permissions has_any (riskyScopes)
| project TimeGenerated, Category, OperationName, Actor, ActorIP, AppName, AppId,
          IsAdminConsent, HasRiskyScope, Permissions, Result
| order by HasRiskyScope desc, TimeGenerated desc
```

**Look for**
- User consents to unfamiliar apps with mail or file scopes.
- Credentials added to an existing app by someone who doesn't normally manage apps.

---

## 7. Tenant and privilege changes

Role assignments (including PIM), Conditional Access changes, and domain or federation changes.

```kql
let lookback = 30d;
let sensitiveRoles = dynamic(["Global Administrator", "Privileged Role Administrator", "Privileged Authentication Administrator",
                              "Security Administrator", "Exchange Administrator", "SharePoint Administrator",
                              "User Administrator", "Application Administrator", "Cloud Application Administrator",
                              "Authentication Administrator", "Conditional Access Administrator", "Hybrid Identity Administrator"]);
AuditLogs
| where TimeGenerated > ago(lookback)
| where OperationName has_any ("member to role", "conditional access policy")
    or OperationName in (
        "Set domain authentication", "Set federation settings on domain",
        "Add unverified domain", "Verify domain", "Add domain to company", "Update domain")
| extend Category = case(
    OperationName has "role", "Role assignment",
    OperationName has "conditional access", "Conditional Access change",
    "Domain / federation change")
| extend
    Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)),
    ActorIP = tostring(InitiatedBy.user.ipAddress),
    Target = coalesce(tostring(TargetResources[0].userPrincipalName), tostring(TargetResources[0].displayName))
| mv-apply p = TargetResources[0].modifiedProperties on (
    summarize Props = make_bag(bag_pack(tostring(p.displayName), tostring(p.newValue)))
  )
| extend RoleName = trim(@'"', tostring(Props["Role.DisplayName"]))
| extend SensitiveRole = RoleName in (sensitiveRoles)
| project TimeGenerated, Category, OperationName, Actor, ActorIP, Target, RoleName, SensitiveRole, Result
| order by Category asc, TimeGenerated desc
```

**Look for**
- Any domain or federation change; these should be very rare.
- Deleted CA policies, or policies switched to report-only.
- Sensitive roles given to accounts from hunts 1–5.
- PIM activations outside working hours.

---

## 8. Mail and data activity

What an attacker does once they're in a mailbox or OneDrive. These use M365 tables rather than Entra, so check the client has the connectors. Run each part separately.

**8A: Inbox rules and mailbox forwarding**

```kql
let lookback = 30d;
OfficeActivity
| where TimeGenerated > ago(lookback)
| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox", "New-TransportRule")
| extend Details = tostring(Parameters)
| where Details has_any ("ForwardTo", "ForwardAsAttachmentTo", "RedirectTo", "ForwardingSmtpAddress",
                         "DeliverToMailboxAndForward", "DeleteMessage", "MoveToFolder", "MarkAsRead")
    or Operation == "UpdateInboxRules"
| project TimeGenerated, UserId, Operation, ClientIP, Details
| order by TimeGenerated desc
```

**Look for:** rules that forward externally, or that delete or move mail matching words like "invoice", "payment" or "security". Rules created in Outlook (`UpdateInboxRules`) don't always populate `Parameters`, so open those rows manually.

**8B: Unusual outbound or internal mail volume (internal phishing)**

```kql
let lookback = 7d;
let minRecipients = 50;     // per hour
EmailEvents
| where TimeGenerated > ago(lookback)
| where EmailDirection in ("Outbound", "Intra-org")
| summarize Emails = count(), Recipients = dcount(RecipientEmailAddress),
            Subjects = make_set(Subject, 10)
    by SenderFromAddress, Hour = bin(TimeGenerated, 1h)
| where Recipients >= minRecipients
| order by Recipients desc
```

**8C: Bulk downloads and sharing links**

```kql
let lookback = 7d;
let minDownloads = 100;     // per user per hour
OfficeActivity
| where TimeGenerated > ago(lookback)
| where Operation in ("FileDownloaded", "FileSyncDownloadedFull", "AnonymousLinkCreated",
                      "SharingInvitationCreated", "CompanyLinkCreated", "AddedToSecureLink")
| extend Kind = iff(Operation has "Download", "Download", "Sharing")
| summarize Count = count(), Files = make_set(SourceFileName, 20), IPs = make_set(ClientIP, 10)
    by UserId, Kind, Hour = bin(TimeGenerated, 1h)
| where (Kind == "Download" and Count >= minDownloads) or Kind == "Sharing"
| order by Kind asc, Count desc
```

**MailItemsAccessed:** this needs Purview Audit (Premium) and isn't reliably in Sentinel. For a user you suspect is compromised, check it in the Purview audit search to see which mail the attacker actually read.

---

## 9. IOC sweep

Paste in IOCs from the industry alert. Leave the placeholder values in any list you aren't using; they won't match anything.

```kql
let lookback = 30d;
let iocIPs = dynamic(["0.0.0.0"]);
let iocUAs = dynamic(["placeholder-ua-string"]);    // partial strings are fine
let s1 = SigninLogs
| where TimeGenerated > ago(lookback)
| where IPAddress in (iocIPs) or UserAgent has_any (iocUAs)
| project TimeGenerated, Source = "SigninLogs", User = UserPrincipalName, IPAddress, UserAgent, Result = ResultType, Activity = AppDisplayName;
let s2 = AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(lookback)
| where IPAddress in (iocIPs) or UserAgent has_any (iocUAs)
| project TimeGenerated, Source = "NonInteractive", User = UserPrincipalName, IPAddress, UserAgent, Result = ResultType, Activity = AppDisplayName;
let s3 = AuditLogs
| where TimeGenerated > ago(lookback)
| extend IPAddress = tostring(InitiatedBy.user.ipAddress)
| where IPAddress in (iocIPs)
| project TimeGenerated, Source = "AuditLogs", User = tostring(InitiatedBy.user.userPrincipalName), IPAddress, UserAgent = "", Result, Activity = OperationName;
let s4 = OfficeActivity
| where TimeGenerated > ago(lookback)
| where ClientIP in (iocIPs)
| project TimeGenerated, Source = "OfficeActivity", User = UserId, IPAddress = ClientIP, UserAgent = "", Result = ResultStatus, Activity = Operation;
union s1, s2, s3, s4
| order by TimeGenerated desc
```

**Domain IOCs (mail):**

```kql
let lookback = 30d;
let iocDomains = dynamic(["example-bad-domain.com"]);
EmailUrlInfo
| where TimeGenerated > ago(lookback)
| where UrlDomain in (iocDomains)
| join kind=inner (EmailEvents | where TimeGenerated > ago(lookback)) on NetworkMessageId
| project TimeGenerated, SenderFromAddress, RecipientEmailAddress, Subject, Url, DeliveryAction, ThreatTypes
```

`OfficeActivity` stores some client IPs with a port number or in brackets. If an IP IOC gets no hits there, try `ClientIP has "<ip>"`.

import { a11yStrings } from "./en/a11y";
import { consoleStrings } from "./en/console";
import { templatesStrings } from "./en/templates";
import { retentionStrings } from "./en/retention";
import { ssoStrings } from "./en/sso";
import { hintsStrings } from "./en/hints";
import { tokensStrings } from "./en/tokens";
import { redirectsStrings } from "./en/redirects";
import { streamsStrings } from "./en/streams";
import { notesStrings } from "./en/notes";
import { crashStrings } from "./en/crash";
import { connCheckStrings } from "./en/conncheck";
import { proxyProtocolStrings } from "./en/proxyprotocol";
import { updateStrings } from "./en/update";
import { headersStrings } from "./en/headers";
import { locationsStrings } from "./en/locations";
import { staticPageStrings } from "./en/staticpage";
import { limitsStrings } from "./en/limits";
import { certReplaceStrings } from "./en/certreplace";
import { dnsCredsStrings } from "./en/dnscreds";
import { listFeedsStrings } from "./en/listfeeds";
import { bansStrings } from "./en/bans";
import { backupStrings } from "./en/backup";
import { pagesStrings } from "./en/pages";
import { consoleHostStrings } from "./en/consolehost";
import { challengeStrings } from "./en/challenge";
import { underAttackStrings } from "./en/underattack";
import { botsStrings } from "./en/bots";
import { http3Strings } from "./en/http3";
import { behaviourStrings } from "./en/behaviour";
import { exceptionsStrings } from "./en/exceptions";
import { signinStrings } from "./en/signin";
import { backendTlsStrings } from "./en/backendtls";
import { inspectionStrings } from "./en/inspection";
import { signinSecStrings } from "./en/signinsec";
import { enSecurity } from "./security.en";
import { enUsers } from "./users.en";
import type { ko } from "./ko";
import { enAlerts } from "./alerts.en";

export const en: Record<keyof typeof ko, string> = {
  // common
  save: "Save", cancel: "Cancel", delete: "Delete", edit: "Edit", close: "Close", back: "Back", next: "Next", remove: "Remove",
  enabled: "Enabled", disabled: "Disabled", on: "On", off: "Off", actions: "Actions", status: "Status", name: "Name", message: "Message",
  search: "Search", clear: "Clear", copy: "Copy", copied: "Copied to clipboard", copyFailed: "Couldn't copy to the clipboard", copyAll: "Copy all", download: "Download",
  upload: "Upload", select: "Select", selectAll: "Select all", selectNone: "Clear selection", details: "Details", when: "Time", who: "Actor",
  action: "Action", target: "Target", host: "Host", request: "Request", size: "Size", rows: "Rows", category: "Category",
  allCategories: "All categories", nItems: "{n} items", lastN: "Last {n}", unavailable: "Unavailable", range: "Range", ranges: "ranges",
  viewAll: "View all", requestFailed: "The request could not be completed",
  serverUnreachable: "The Corvus server did not answer. Check that the container is running and that this computer can reach it, then try again.",
  validationFailed: "Please check your input",
  rateLimited: "Too many requests. Please try again shortly", configRejected: "The gateway rejected the configuration",
  configRejectedDesc: "Nothing was changed. Review the nginx output below and fix your input.",
  noResults: "No results", noResultsDesc: "Try a different search term or filter.",
  comingSoon: "Coming soon", comingSoonDesc: "The connected control server does not support this feature yet. It will turn on automatically once the server is updated.",
  skipToContent: "Skip to content", apiUnreachable: "Server unreachable", userMenu: "User menu", language: "Language", theme: "Theme",
  themeSystem: "System", themeLight: "Light", themeDark: "Dark", expandSidebar: "Expand sidebar", collapseSidebar: "Collapse sidebar",
  saveAndDeploy: "Save & deploy", savedDeployed: "Saved and deployed", deletedDeployed: "Deleted and deployed", versionN: "Version #{n}",
  confirmDelete: "Delete this item? The change is deployed to the gateway immediately.",
  deleteHostsChecking: "Checking which proxy hosts use this item…",
  deleteHostsUnavailable: "Could not check which proxy hosts use this item. Close this dialog and try again.",
  deleteHostsInUse: "Remove this item from these proxy hosts before deleting it: {hosts}.",
  // nav
  navGroupOverview: "Overview", navGroupTraffic: "Traffic", navGroupSecurity: "Security", navGroupSystem: "System",
  navDashboard: "Dashboard", navHosts: "Proxy hosts", navRooms: "Access queues", navTraffic: "Traffic monitor", navRateLimits: "Rate limits",
  navAccessLists: "Basic auth", navCerts: "Certificates", navNetwork: "Network", navDeploy: "Deployments", navAudit: "Audit log",
  navImport: "Import from NPM", navAccount: "Account security",
  // status pills
  gateway: "Gateway", running: "Running", stopped: "Stopped", connected: "Connected", disconnected: "Disconnected",
  appliedVersion: "Applied #{n}", noVersion: "No deployment", appliedVersionLabel: "Applied version",
  dirtyTitle: "The saved configuration is not what the gateway is running",
  dirtyBanner: "After a rollback (or similar), the running configuration differs from the saved one. Redeploy to apply the saved configuration.",
  redeploy: "Redeploy", deployed: "Deployed",
  // auth
  ckServer: "Server", ckHint: "Sign in with your Corvus administrator account.", ckOtherOptions: "Other options",
  ckShowPassword: "Show password", ckHidePassword: "Hide password", ckSigningIn: "Signing in…",
  loginTitle: "Sign in", loginSub: "Sign in with your administrator account.", login: "Sign in", logout: "Sign out",
  email: "Email", password: "Password", passwordHint: "At least 10 characters", setupTitle: "Initial setup", setupLead: "Create the first administrator account to get started with Corvus.",
  setupToken: "Setup token", setupTokenHint: "Find it in the corvus container logs (docker compose logs corvus).", createAdmin: "Create administrator",
  mfaTitle: "Two-step verification", mfaSub: "Enter the 6-digit code from your authenticator app.", mfaRecoverySub: "Enter one of your saved recovery codes.",
  recoveryCode: "Recovery code", verify: "Verify", useRecovery: "Use a recovery code", useAuthenticator: "Use authenticator code",
  brandHeadline: "Protect, route, and observe your traffic.", brandSub: "From proxy and TLS management to real-time monitoring, rate limiting and an access queue, run it all from a single gateway.",
  valueTrafficTitle: "Real-time traffic monitoring", valueTrafficDesc: "See requests, errors and latency by the second and spot anomalies instantly.",
  valueRoomTitle: "Virtual access queue", valueRoomDesc: "Stay up under sudden surges by admitting visitors within your capacity.",
  valueSecTitle: "Enterprise-grade security", valueSecDesc: "Security rules, rate limits, automatic certificate renewal and an audit trail of every change.",
  brandFoot: "Corvus · Open-source reverse proxy gateway",
  // dashboard
  dashboardDesc: "Gateway health and traffic at a glance.", liveUpdating: "Live",
  kpiRps: "Requests / s", kpiRequests: "Requests", kpiErrorRate: "Error rate", kpiP95: "p95 latency", kpiBlocked: "Blocked", kpiWaiting: "Waiting",
  uniqueIps: "Unique IPs", blockedHint: "Rate limit & exploit paths", waitingHint: "Across all access queues", enabledOfTotal: "Enabled / total",
  expiringN: "{n} expiring", allHealthy: "All healthy",
  liveTraffic: "Live traffic", liveTrafficDesc: "Requests by status class", perStep: "{s}s buckets", noTrafficYet: "No traffic recorded yet",
  noTrafficYetDesc: "Requests to your proxy hosts will show up here.",
  liveRooms: "Access queues", activeLabel: "Active", waitingLabel: "Waiting", capacityLabel: "Capacity", occupancy: "full", liveUnavailable: "Live state unavailable (check the cache DB)",
  noRooms: "No access queues", noRoomsDesc: "Create an access queue to see its live status here.",
  systemHealth: "System health", controlPlane: "Control server",
  redisDown: "Cannot reach the cache DB. Access queues follow their own failure policy (fail-open / fail-closed).",
  redisNoScripts: "Scripts unavailable", redisScriptingDown: "The cache DB answers but cannot run the access queue script (Lua), so access queues do not queue: fail-open queues let every visitor in, fail-closed queues refuse everyone. With the built-in cache DB, upgrade Corvus; with an external one, enable Lua scripting on that server.",
  logDropsNote: "{n} access log records could not be delivered to corvus-control in the last hour. Security events in them (attack detections, sign-in failures) were not counted for automatic bans and alerts.",
  cacheDb: "Cache DB",
  recentActivity: "Recent activity", noActivity: "No activity yet", expiringCerts: "Expiring certificates", noExpiring: "No certificates expiring soon",
  noExpiringDesc: "We will flag certificates that expire within 30 days.", daysLeft: "{n} days left", expired: "Expired", manageCerts: "Manage certificates",
  // hosts
  hostsDesc: "Configure upstreams, TLS and protection per domain. Changes are deployed to the gateway as soon as you save.",
  addHost: "Add proxy host", editHost: "Edit proxy host", hostSheetDesc: "Set the domains, forward target and security options.",
  searchHosts: "Search domain or target", noHosts: "No proxy hosts", noHostsDesc: "Add your first host to forward a domain to an upstream.",
  domains: "Domains", domainsHint: "Press Enter or comma to add. Wildcards (*.example.com) are supported.", forwardTo: "Forwards to", protection: "Protection & features",
  noTls: "No TLS", copyDomain: "Copy domain", hostEnabled: "Host enabled", hostDisabled: "Host disabled",
  deleteHostTitle: "Delete proxy host", secDomains: "Domains", secForward: "Forward target", scheme: "Scheme", forwardHost: "Host / IP", forwardPort: "Port",
  websocket: "WebSocket support", websocketDesc: "Pass the Upgrade header to allow WebSocket and SSE connections.",
  secTls: "TLS", certificate: "Certificate", noneHttpOnly: "None (HTTP only)", noCertsHint: "Upload or issue one on the Certificates page.",
  sslForced: "Force HTTPS", sslForcedDesc: "Redirect HTTP requests to HTTPS. Requires a certificate.", http2Desc: "Use HTTP/2 on HTTPS connections.",
  secClientIp: "Client IP", clientIpDesc: "Where to read the real client IP from, used by rate limits, access lists and logs.",
  ipDirect: "Direct", ipTrusted: "Trusted proxies", ipDirectDesc: "Use the address of whoever connects to the gateway.",
  ipCloudflareDesc: "Trust the CF-Connecting-IP header only for requests coming from Cloudflare's official IP ranges.",
  ipTrustedDesc: "Trust the configured header (e.g. X-Forwarded-For) only for requests coming from the trusted proxies set on the Network page.",
  trustedProxiesShort: "Trusted proxies", exploitShort: "Exploit block",
  secProtection: "Protection", rateLimitPolicy: "Rate limit policy", noneUnlimited: "None (unlimited)", accessList: "Basic auth", nonePublic: "None (no auth)",
  blockExploits: "Block known exploit paths", blockExploitsDesc: "Block common attack patterns such as SQL injection, path traversal and scanner probes.",
  basicAuthProtect: "Password protection", basicAuthProtectDesc: "Asks for a username and password before the site opens (HTTP Basic auth). Useful for internal tools without their own login and for staging sites. To let certain IPs in without a password, use an allow security rule with \"Also skip Basic auth\".", basicAuthBadge: "Password",
  bodyInspection: "Request body inspection", bodyInspectionDesc: "Inspects request headers, cookies and JSON, form, multipart and XML request bodies for known exploit payloads (Log4Shell, React2Shell, PHP object injection, prototype pollution …). Only the start of uploaded files is checked, by a few signatures; requests matched by an allow rule are skipped.", bodyOff: "Off", bodyLog: "Log only", bodyBlock: "Block", bodyMaxKb: "Inspection size limit (KiB)", bodyMaxKbHint: "Larger bodies are not inspected. In block mode they are refused or let through as set below; in log-only mode they pass and are logged as not inspected.", bodyEventPrefix: "Body inspection",
  secWaitroom: "Access queue", waitroom: "Access queue", noneNoWaiting: "Disabled", waitroomPath: "Protected path",
  waitroomPathHint: "Every request under this path (pages, assets, API) requires an admission ticket.",
  secAdvanced: "Advanced", advanced: "Advanced nginx config", advancedHint: "Inserted verbatim inside the server block. Defining `location / {}` replaces the default location. The host's rate limit, password protection and access queue also apply to the locations defined here.",
  hostEnabledDesc: "When off, the configuration is kept but excluded from the gateway.",
  // rooms
  roomsDesc: "During sudden surges, admit only up to your capacity and queue the rest in order.",
  addRoom: "Add access queue", editRoom: "Edit access queue", viewRoom: "View access queue", roomSheetDesc: "Set capacity, admission rate and expiry times.", noRoomsDescLong: "Create an access queue and attach it to a proxy host to handle events and flash sales safely.",
  roomActive: "Active", roomReleasedBadge: "Released", roomEnabled: "Access queue turned back on", roomReleased: "Access queue released. All requests now pass without waiting",
  noAttachedHosts: "No hosts attached", secBasic: "Basics", roomName: "Name", roomNameHint: "Lowercase letters, digits and hyphens. Cannot be changed after creation.",
  roomNameImmutable: "The name cannot be changed after creation.", roomDisabledNote: "When off, everyone passes without waiting (emergency release).",
  secCapacity: "Capacity & admission", secCapacityDesc: "How many visitors can be inside at once and how fast new ones are admitted.",
  capacity: "Max concurrent visitors", unitPeople: "ppl", admitRate: "Admission rate", admitRateHint: "0 admits as soon as a slot frees up.", unitPerSec: "/sec", unitSec: "sec",
  secTiming: "Expiry times", secTimingDesc: "Values that are too short may drop legitimate visitors from the queue.",
  activeTTL: "Inactivity expiry", activeTTLHint: "Release the slot after this long without activity.",
  refresh: "Ticket refresh interval", refreshHint: "At most {n}s (half of the inactivity expiry)", refreshTooHigh: "Must be at most half of the inactivity expiry.",
  grantTTL: "Turn validity", grantTTLHint: "A visitor whose turn has come must enter within this time.",
  queueTTL: "Queue abandonment", queueTTLHint: "Remove visitors who have not checked in for this long.",
  secFailure: "Failure handling", failMode: "When the cache DB is down", failOpenShort: "Let everyone in", failClosedShort: "Block access", failOpenBadge: "Fail-open", failClosedBadge: "Fail-closed",
  failOpenDesc: "fail-open: if the cache DB is unreachable, skip the access queue and let all requests through. Favors availability.",
  failClosedDesc: "fail-closed: if the cache DB is unreachable, block new visitors. Favors protecting capacity but can lock users out during an outage.",
  secAbuse: "Abuse protection", secAbuseDesc: "Stops bots from flooding the queue or sharing admission tokens.",
  maxQueue: "Max queue length", maxQueueHint: "Beyond this, new visitors are asked to retry later (0 = unlimited)",
  maxNewPerIp: "Queue joins per IP", maxNewPerIpHint: "New queue entries one IP may create per minute (0 = unlimited)", unitPerMin: "/min",
  bindIp: "Bind admission to the client network", bindIpDesc: "Admission tokens only work from the same network (IPv4 /24, IPv6 /48), preventing sharing. Visitors who change networks must queue again.",
  turnOn: "Turn back on", previewWaitPage: "Preview waiting page", emergencyOff: "Emergency release", emergencyOffTitle: "Release this access queue?",
  emergencyOffDesc: "Every visitor will pass straight through without waiting. A sudden surge may hit your upstream hard.", deleteRoomTitle: "Delete access queue",
  // rate limits
  rateLimitsDesc: "Cap requests per second and concurrent connections per IP to protect your upstream from abuse.",
  addRateLimit: "Add policy", editRateLimit: "Edit policy", viewRateLimit: "View policy", viewStream: "View stream", viewRedirect: "View redirection", rateLimitSheetDesc: "Set the thresholds, the response status and exempt ranges.",
  noRateLimits: "No rate limit policies", searchRateLimits: "Search policy name", noRateLimitsDesc: "Create a policy and attach it to a proxy host. Start in observe mode to see the impact first.",
  rpsLimit: "Requests / s", burst: "Burst", maxConn: "Connections", mode: "Mode", dryRunBadge: "Observe", enforcing: "Enforce · {code}", exemptN: "{n} exempt ranges",
  deleteRateLimitTitle: "Delete policy",
  rlRate: "Allowed requests", rlRateHint: "Average allowed rate per IP. Use per minute for slow limits such as sign-in.", rlUnit: "Per", rlPerSecond: "Second", rlPerMinute: "Minute",
  rlBurstMode: "Burst handling", rlBurstNoDelay: "Serve at once", rlBurstDelay: "Slow down to the rate",
  rlBurstNoDelayHint: "Requests within the burst are served at once; beyond the burst they are refused.",
  rlBurstDelayHint: "Requests within the burst are slowed down to the allowed rate; beyond the burst they are refused.",
  rlDelay: "Served without delay", rlDelayHint: "This many requests of the burst are served at once (0 = slow all of them down).",
  rlPaths: "Rate limits by path", rlPathsDesc: "Apply one more policy to requests whose path starts with this prefix (any case). The host's policy above applies as well. Policies used on one host must have the same status code and observe mode.",
  rlPath: "Path", rlChoosePolicy: "Choose a policy", rlAddPath: "Add path", rlRemovePath: "Remove the rate limit for {path}",
  uaCookieDomain: "Share the pass with sibling hosts (optional)", uaCookieDomainHint: "A parent domain of all this host's names, e.g. example.com. Visitors who pass here are not challenged again on other hosts with the same setting. Leave empty to keep the pass for this host only.",
  actSkip: "Skip checks", skipNone: "None", skipChallenge: "Challenge", skipChallengeDesc: "No under-attack challenge and no Challenge rules for matching requests. Use it for API paths and webhooks that cannot solve a challenge.",
  skipExploits: "Attack-pattern blocking", skipExploitsDesc: "Requests that match a pattern are neither blocked nor recorded as detections.", skipAllPatterns: "All patterns", skipSomeCategories: "Some categories",
  skipBody: "Body inspection", skipBodyDesc: "The request body is not inspected, or not against the chosen signatures.", skipAllBody: "All of it", skipSomeSignatures: "Some signatures",
  skipSignatures: "Signature ids", skipSignaturesHint: "Separate with commas, e.g. react2shell. Ids are shown in the security events of body detections.",
  skipNote: "Matching requests leave out only the checks chosen here and go on to the next rule. Bans, block rules, rate limits, the login page and everything not chosen still apply.",
  skipRequired: "Choose at least one check to skip.", skipBadSignature: "Signature ids are lower-case letters, digits and hyphens.",
  secThreshold: "Thresholds", secThresholdDesc: "Limits a single IP cannot exceed.", rpsHint: "Average allowed rate per IP", burstHint: "Extra requests allowed in a short spike",
  maxConnPerIp: "Concurrent connections per IP", maxConnHint: "0 disables the limit.", statusCode: "Status when limited", statusCodeHint: "Sent to clients that exceed the limit. 429 is the usual choice.",
  secMode: "Behavior", dryRun: "Observe mode (log only, don't block)", dryRunDesc: "Nothing is blocked; would-be blocks are recorded in traffic monitoring.",
  dryRunNote: "Use this to measure impact before enforcing. Turn it off once you are confident.",
  secExempt: "Exempt ranges", secExemptDesc: "IPs in these ranges are never limited (office network, monitoring, etc.).", exemptCidrs: "Exempt CIDRs",
  // access lists
  accessListsDesc: "Manage users who can sign in through the browser login prompt (Basic auth). Attach a list to proxy hosts.",
  addAccessList: "Add auth list", editAccessList: "Edit auth list", accessListSheetDesc: "Set Basic auth users and passwords.",
  noAccessLists: "No Basic auth lists", noAccessListsDesc: "Use them to put a simple login in front of staging sites or internal tools.",
  satisfy: "Satisfy", satisfyAny: "Any rule", satisfyAll: "All rules", allow: "Allow", deny: "Deny",
  satisfyAnyDesc: "Access is granted if either the IP rules or Basic auth pass.", satisfyAllDesc: "Both the IP rules and Basic auth must pass.",
  deleteAccessListTitle: "Delete auth list", secIpRules: "IP rules", secIpRulesDesc: "Evaluated in order. 'all' matches every IP.",
  allowHint: "e.g. 192.168.0.0/16, 203.0.113.7", denyHint: "Usually add 'all' last to block everything else.",
  basicAuthUsers: "Basic auth users", basicAuthDesc: "Adding users prompts visitors with a browser login dialog.", username: "Username", keepPassword: "Leave blank to keep current password",
  addUser: "Add user", basicAuthWarn: "With 'All rules' and no allowed IPs, nobody can get in.",
  // certificates
  certsDesc: "Upload TLS certificates or issue and auto-renew them with Let's Encrypt (ACME).", uploadCert: "Upload certificate", issueAcme: "Issue with ACME",
  noCerts: "No certificates", searchCerts: "Search name or domain", noCertsDesc: "Upload one or get a free certificate from Let's Encrypt.", expires: "Expires", autoRenew: "Auto-renew",
  selfSigned: "Self-signed", custom: "Uploaded", certValid: "Valid", certPending: "Issuing", certError: "Error", expiringSoon: "Expiring soon",
  renewNow: "Renew now", renewStarted: "Renewal started", certDeleted: "Certificate deleted", certUploaded: "Certificate uploaded",
  deleteCertTitle: "Delete certificate", deleteCertUnused: "No proxy host, redirection host or stream uses this certificate.", deleteCertChecking: "Checking which hosts and streams use this certificate…",
  deleteCertUnavailable: "Could not check which hosts and streams use this certificate. Close this dialog and try again.", deleteCertInUse: "Remove this certificate from these hosts and streams before deleting it: {items}.", uploadCertDesc: "Paste a PEM certificate (with chain) and its private key.",
  secPem: "PEM", certPem: "Certificate (PEM, with chain)", keyPem: "Private key (PEM)", keyPemHint: "It will not be shown again after saving.",
  acmeWizardTitle: "Issue an ACME certificate", acmeWizardDesc: "Get a free certificate from Let's Encrypt that renews automatically before it expires.",
  acmeStepDomains: "Domains", acmeStepChallenge: "Validation", acmeStepReview: "Review", acmeDomainsHint: "List every domain to include. Wildcards require DNS-01.",
  acmeEmail: "Notification email", acmeEmailHint: "Where expiry and renewal-failure notices are sent.", acmeChallengeDesc: "Choose how to prove you control the domain.",
  http01Desc: "Answers validation requests on port 80. The domain must already point to this server.",
  dns01Title: "DNS-01", dns01Desc: "Creates a TXT record with your DNS provider (Cloudflare, DigitalOcean, Hetzner, …). Best for wildcard certificates and private servers.",
  wildcardNeedsDns: "Wildcard domains can only be issued with DNS-01.", cfApiToken: "Cloudflare API token", cfApiTokenHint: "Needs Zone:DNS:Edit. Used for renewals and never displayed again.",
  acmeStaging: "Use the staging environment", acmeStagingDesc: "For testing without hitting rate limits. Issued certificates are not trusted by browsers.", acmeEnvStaging: "Staging", acmeEnvProduction: "Production",
  acmeReviewDesc: "Issuance will start with the details below.", acmeAsyncNote: "Issuance runs in the background. It may take a few minutes for 'Issuing' to turn into 'Valid' in the list.",
  http01Precheck: "Before issuing: the domain's DNS must point to this server and port 80 must be reachable from the internet.", issueNow: "Start issuing", acmeStarted: "Certificate issuance started",
  // network
  networkDesc: "Make the gateway identify real client IPs correctly when a proxy or CDN sits in front of it.",
  trustedProxies: "Trusted proxies", trustedProxiesDesc: "Forwarded headers are only trusted from these ranges.", trustedProxyCidrs: "Trusted proxy CIDRs",
  trustedProxyHint: "Enter the IP ranges of your load balancers or upstream proxies.", realIpHeader: "Real IP header", realIpHeaderHint: "The header your trusted proxy uses to pass the client IP.",
  maskIps: "Mask IPs in logs", maskIpsDesc: "Hides the last octet of IPv4 addresses and shortens IPv6 addresses to their /48 network in traffic logs and exports.",
  newCertOption: "Request a new certificate (Let's Encrypt)", certStatusPending: "Issuing", certNone: "None", dnsChallenge: "Use DNS challenge", dnsChallengeDesc: "Validate the domain with a DNS TXT record. Required for wildcard domains.", dnsChallengeLocked: "A wildcard domain is present, so the DNS challenge is required.",
  dnsProvider: "DNS provider", dnsCredentials: "Credentials", dnsCredentialsHint: "Create an API token with permission to edit DNS records at your provider, then replace the example values. The comment in the template says what is needed. Used for renewals and never displayed again. Instead of a value, file:/run/secrets/<name> reads it from a mounted secret file each time it is used.",
  httpChallengeHint: "The domain must point to this server and port 80 must be reachable from the internet.", agreeTos: "I agree to the Let's Encrypt Terms of Service", autoRenewNote: "Renews automatically 30 days before expiry. The host keeps serving HTTP while issuing; HTTPS turns on automatically once done.",
  savedIssuing: "Saved · issuing certificate", sslCol: "SSL", sslLetsEncrypt: "Let's Encrypt", sslCustom: "Custom", sslNone: "None",
  customHeader: "Custom…", trustedProxyWarn: "A wrong trusted-proxy setting lets clients spoof their IP and bypass rate limits and access lists.",
  cloudflareRealIp: "Cloudflare real IP", cloudflareRealIpDesc: "CF-Connecting-IP is only trusted for requests from Cloudflare's official ranges.",
  refreshList: "Refresh list", cfRefreshed: "Cloudflare IP list refreshed", listSource: "List source", sourceRemote: "Cloudflare official (refreshed)", sourceBuiltin: "Built-in list",
  lastUpdated: "Last updated", cfNoInfo: "Cloudflare IP list information is unavailable.", cfUsageHint: "Used when a proxy host's 'Client IP' is set to Cloudflare.",
  // traffic
  trafficDesc: "Watch requests, errors and latency in real time, and search or export logs.", allHosts: "All hosts", live: "Live", tabOverview: "Overview", tabLogs: "Request logs", tabEvents: "Events",
  queuedRequests: "Queued", queuedHint: "New places in an access queue", egress: "Egress", requestsByStatus: "Requests by status", latency: "Response latency", latencyDesc: "Percentiles",
  byHost: "By host", topPaths: "Top paths", searchLogs: "Search path, IP, referrer or UTM", allStatus: "All statuses", noLogs: "No logs to show", noLogsDesc: "Change the filters or widen the range.",
  responseTime: "Response time", eventType: "Event type", allEvents: "All events", noEvents: "No events", noEventsDesc: "Blocks, errors and queueing show up here in chronological order.",
  evRateLimited: "Rate limited", evBlockedExploit: "Exploit path blocked", evServerError: "Server error (5xx)", evWaitroomQueue: "Visitors waiting in access queue", evWaitroomFail: "Access queue failure policy applied",
  // deployments
  deployDesc: "Every deployment is versioned. Inspect the generated configuration and roll back when needed.", deployNow: "Deploy now", deployNowDesc: "Deploy the saved configuration to the gateway as a new version.",
  messagePlaceholder: "Briefly describe the change (optional)", noDeployments: "No deployments yet", noDeploymentsDesc: "Saving a proxy host creates the first version.",
  deploySystemAuthor: "System", statusActive: "Active", statusSuperseded: "Superseded", statusFailed: "Failed", noMessage: "No message", rollbackOf: "Rollback to #{n}", viewFiles: "Config files", viewFailure: "Failure output",
  rollback: "Roll back", rollbackTitle: "Roll back to version #{n}", confirmRollback: "The gateway will run this version's configuration. Your saved configuration is kept, and you can return with 'Redeploy'.",
  rolledBack: "Rolled back", generatedFiles: "Generated config files", generatedFilesDesc: "The nginx configuration applied to the gateway in this version.", deployFailed: "Deployment failed",
  deployFailedDesc: "The gateway rejected the generated configuration. The previous configuration is still running.", noOutput: "No output.",
  // audit
  auditDesc: "Every administrative action is recorded: who changed what, and when.", searchAudit: "Search actor, target or IP", noAudit: "No audit entries", noAuditDesc: "Administrative actions will be recorded here.",
  // import
  importDesc: "Read an Nginx Proxy Manager data folder and import proxy hosts, redirection hosts, certificates and access lists. The source is never modified.",
  npmDb: "NPM database", npmDbSqlite: "SQLite (default)", npmDbMysql: "MySQL / MariaDB", npmDbHost: "Host", npmDbHostHint: "Corvus must be able to reach NPM's database, e.g. join Corvus to NPM's Docker network and use the service name (db).", npmDbPort: "Port", npmDbName: "Database", npmDbUser: "User", npmDbPassword: "Password", npmDbPasswordHint: "Used only for this import and never stored. Certificate files are still read from the mounted NPM volumes.",
  npmPath: "NPM data path", npmPathHint: "The NPM /data path mounted read-only into the container.", preview: "Preview",
  importEmptyTitle: "Enter a path to import from", importEmptyDesc: "Review conflicts in the preview, then pick exactly what to import.", importNothing: "Nothing to import.",
  conflict: "Conflict", importable: "Ready", warningOne: "1 warning", warningsN: "{n} warnings", importSelected: "{n} selected", importNow: "Import selected",
  importDone: "Import complete", importDoneDesc: "Imported items were deployed to the gateway.", skippedN: "{n} skipped",
  // account
  accountDesc: "Protect your administrator account with a password and two-step verification.", role: "Role", lastLogin: "Last sign-in",
  changePassword: "Change password", changePasswordDesc: "Change it regularly and never reuse it elsewhere.", currentPassword: "Current password", newPassword: "New password",
  confirmPassword: "Confirm new password", passwordMismatch: "Passwords do not match.", passwordChanged: "Password changed",
  passwordChangeNote: "Other sessions will be signed out.",
  mfaCardTitle: "Two-step verification (TOTP)", mfaCardDesc: "Use an authenticator app such as Google Authenticator or 1Password.", mfaOnTitle: "Two-step verification is on",
  mfaOnDesc: "You enter a 6-digit authenticator code along with your password when signing in.", mfaOffTitle: "Two-step verification is off", mfaOffDesc: "We recommend turning it on so a leaked password alone cannot compromise the account.",
  mfaEnable: "Set up two-step verification", mfaDisable: "Turn off two-step verification", mfaDisableDesc: "Confirm with your password and an authenticator (or recovery) code.", mfaDisabled: "Two-step verification turned off",
  mfaSetupTitle: "Set up two-step verification", mfaSetupDesc: "Scan the QR code with your authenticator app, then enter the code it shows.", mfaStep1: "Scan this QR code in your authenticator app",
  mfaManualKey: "Can't scan? Enter this key manually", mfaStep2: "Enter the 6-digit code from the app", verifyAndEnable: "Verify & turn on",
  mfaRecoveryTitle: "Save your recovery codes", mfaRecoveryDesc: "One-time codes you can use if you lose access to your authenticator app.", mfaRecoveryWarnTitle: "You will only see these once",
  mfaRecoveryWarn: "Store them somewhere safe, like a password manager. They cannot be shown again, and each code works only once.", mfaSavedCodes: "I've saved them",
  mfaCodeOrRecovery: "Authenticator or recovery code",
  ...enAlerts,
  ...enUsers,
  ...enSecurity,
  ...bansStrings,
  ...tokensStrings,
  ...redirectsStrings,
  ...streamsStrings,
  ...notesStrings,
  ...crashStrings,
  ...connCheckStrings,
  ...proxyProtocolStrings,
  ...updateStrings,
  ...headersStrings,
  ...locationsStrings,
  ...staticPageStrings,
  ...limitsStrings,
  ...certReplaceStrings,
  ...dnsCredsStrings,
  ...listFeedsStrings,
  ...ssoStrings,
  ...hintsStrings,
  ...retentionStrings,
  ...templatesStrings,
  ...backupStrings,
  ...pagesStrings,
  ...consoleHostStrings,
  ...challengeStrings,
  ...underAttackStrings,
  ...botsStrings,
  ...http3Strings,
  ...behaviourStrings,
  ...exceptionsStrings,
  ...signinStrings,
  ...backendTlsStrings,
  ...inspectionStrings,
  ...signinSecStrings,
  ...consoleStrings,
  ...a11yStrings,
};

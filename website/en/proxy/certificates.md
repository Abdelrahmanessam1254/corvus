---
description: "Free Let's Encrypt certificates with automatic renewal, including DNS challenges for wildcards, or upload your own certificates in Corvus."
---

# Certificates

Corvus gets free certificates from Let's Encrypt and renews them automatically, or uses certificates
you upload.

![Certificates](../img/certificates.png){ .shot }

The quickest way is to request the certificate right in the proxy host form
(**TLS → Certificate → Request a new certificate**). The **Certificates** page lists every
certificate with its expiry date and lets you issue, upload, renew and replace them. Click the
**Name** or **Expires** header to sort the list.

## Let's Encrypt

Click **Issue with ACME** and follow the three steps (domains, validation, review). Issuing runs in
the background; after a minute or two the status changes from **Issuing** to **Valid**.
Certificates renew automatically 30 days before they expire (short-lived certificates in the last
third of their lifetime). Up to two orders run at a time; the others wait their turn.

### HTTP-01 (default)

Let's Encrypt checks the domain through port 80. The domain's DNS must already point at this server
and port 80 must be reachable from the internet.

### DNS-01

Corvus creates a TXT record with your DNS provider. Use it for **wildcard certificates**
(`*.example.com`) and for servers that are not reachable from the internet.

The credentials box takes `key = value` lines (lines starting with `#` or `;`, and section lines such as `[default]`, are ignored). The keys match certbot and Nginx Proxy Manager, so values copied from NPM work. Replace the example placeholder in the template before saving (`replace the example value of … with your … credentials`). Credentials are stored encrypted and never shown again.

| Provider | Keys | Note |
|---|---|---|
| **Amazon Route 53** | `aws_access_key_id` + `aws_secret_access_key`; optional `aws_region`, `aws_hosted_zone_id`, `aws_role_arn`, `aws_external_id` | See [Amazon Route 53](#amazon-route-53) below |
| **Cloudflare** | `dns_cloudflare_api_token`, or `dns_cloudflare_email` + `dns_cloudflare_api_key` (global API key) | Token needs **Zone → DNS → Edit** and **Zone → Read** for the zone |
| **deSEC** | `dns_desec_token` | Token from desec.io (Token management); NPM's `dns_desec_endpoint` line can stay |
| **DigitalOcean** | `dns_digitalocean_token` | Read & write token |
| **DuckDNS** | `dns_duckdns_token` | |
| **Gandi** | `dns_gandi_token` (personal access token), or legacy `dns_gandi_api_key` | PAT needs *Domain · Manage technical configurations* |
| **GoDaddy** | `dns_godaddy_key` + `dns_godaddy_secret` | Production key, not an OTE (test) key |
| **Google Cloud DNS** | `dns_google_credentials` (service account key JSON, or its file); optional `dns_google_project` | See [Google Cloud DNS](#google-cloud-dns) below |
| **Hetzner** | `dns_hetzner_cloud_token` (Hetzner Cloud, read & write), or legacy DNS Console `dns_hetzner_api_token` | |
| **Namecheap** | `dns_namecheap_username` + `dns_namecheap_api_key` | The server's public IP must be whitelisted at Namecheap |
| **RFC2136** (BIND9, Knot, PowerDNS…) | `dns_rfc2136_server` + `dns_rfc2136_name` + `dns_rfc2136_secret`; optional `dns_rfc2136_port` (53), `dns_rfc2136_algorithm` (HMAC-SHA512), `dns_rfc2136_zone` | See [RFC2136 (BIND9)](#rfc2136-bind9) below |
| **TransIP** | `dns_transip_username` (account name) + `dns_transip_key` (API private key), or `dns_transip_key_file` | See [TransIP](#transip) below |

After creating the record, Corvus waits until the domain's authoritative name servers return it
before Let's Encrypt checks it, for up to 10 minutes (Gandi and Namecheap, whose updates can take
longer: up to 20 minutes and 1 hour). Most records appear within a minute or two; until then the
certificate shows **Issuing**.

#### TransIP

TransIP signs in with a private key instead of a token. In the TransIP control panel, open
**Account → API**, turn the API on and generate a key pair (leave *Only accept IP addresses from the
whitelist* off, or add the server's public IP), then paste the key below the account name. The key
may span several lines:

```ini
dns_transip_username = myaccount
dns_transip_key = -----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASC...
-----END PRIVATE KEY-----
```

Keys in the older `BEGIN RSA PRIVATE KEY` form are converted when you save. When Corvus orders or
renews a certificate it writes the key to a new file only the Corvus user can read, in
`run/acme-keys` in the data directory, and deletes it as soon as the TransIP client has read it.

You can also keep the key in a file (see [Secrets from a file](#secrets-from-a-file)):
`dns_transip_key = file:/run/secrets/transip.key`. Corvus then passes that file to the TransIP
client directly; it must hold the key in the `BEGIN PRIVATE KEY` form
(`openssl pkcs8 -topk8 -nocrypt -in old.key -out transip.key` converts an older one).
`dns_transip_key_file`, the key name of certbot's TransIP plugin, takes the file's path and is read
the same way, so it too must point into `/run/secrets`. A TransIP certificate imported from Nginx
Proxy Manager usually refers to a file inside NPM's container, so it is imported without automatic
renewal and the import lists it with a warning.

#### Amazon Route 53

Create an IAM user for Corvus with an access key, and give it only what DNS-01 needs. Replace
`Z0123456789ABCDEFGHIJ` with your hosted zone's ID (or list several zones):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["route53:ListHostedZones", "route53:ListHostedZonesByName"],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": "route53:GetChange",
      "Resource": "arn:aws:route53:::change/*"
    },
    {
      "Effect": "Allow",
      "Action": ["route53:ChangeResourceRecordSets", "route53:ListResourceRecordSets"],
      "Resource": "arn:aws:route53:::hostedzone/Z0123456789ABCDEFGHIJ",
      "Condition": {
        "ForAllValues:StringEquals": { "route53:ChangeResourceRecordSetsRecordTypes": ["TXT"] }
      }
    }
  ]
}
```

The `Condition` is optional; it keeps the key from changing anything but TXT records. Then enter the
key (Nginx Proxy Manager's Route 53 credentials, which start with `[default]`, work as they are):

```ini
aws_access_key_id = AKIA...
aws_secret_access_key = ...
```

Optional lines:

- `aws_hosted_zone_id = Z0123456789ABCDEFGHIJ` skips the zone lookup (useful when the same domain
  exists as a public and a private zone).
- `aws_role_arn = arn:aws:iam::123456789012:role/corvus-dns` makes Corvus assume that role with the
  key when it orders a certificate, for example a role in the account that owns the zone. The role's
  trust policy must allow the key's user (`sts:AssumeRole`); give the role the policy above. If the
  trust policy requires an external ID, add `aws_external_id = ...`.
- `aws_region`: Route 53 is global and the default `us-east-1` works everywhere except the separate
  AWS partitions: use `cn-north-1` or `cn-northwest-1` for AWS China and `us-gov-west-1` for
  GovCloud (with an `arn:aws-cn:` or `arn:aws-us-gov:` role ARN).

Only long-term keys (`AKIA…`) are accepted: temporary keys (`ASIA…`) expire. Corvus always uses the
key you enter and never falls back to the host's instance role or to `AWS_*` environment variables.
The secret can come from a file (`aws_secret_access_key = file:/run/secrets/aws_secret`, see
[Secrets from a file](#secrets-from-a-file)).

#### Google Cloud DNS

In the Google Cloud console, create a service account for Corvus in the project that holds the DNS
zone (**IAM & Admin → Service accounts → Create service account**). Give it a custom role
(**IAM & Admin → Roles → Create role**) with these permissions:

- `dns.managedZones.list`
- `dns.resourceRecordSets.list`, `dns.resourceRecordSets.create`, `dns.resourceRecordSets.update`,
  `dns.resourceRecordSets.delete`
- `dns.changes.create`, `dns.changes.get`

The predefined **DNS Administrator** role (`roles/dns.admin`) works too but allows much more. Then
open the service account, **Keys → Add key → Create new key → JSON**, and paste the downloaded file
into the credentials box, either alone (as Nginx Proxy Manager keeps it) or after
`dns_google_credentials =`:

```ini
dns_google_credentials = {
  "type": "service_account",
  "project_id": "my-project",
  "private_key": "-----BEGIN PRIVATE KEY-----\n...",
  "client_email": "corvus-dns@my-project.iam.gserviceaccount.com",
  ...
}
```

Corvus checks the key when you save and uses the `project_id` from it. A key whose `token_uri` is
not Google's (`https://oauth2.googleapis.com/token`) is refused; keys from Google always have that
one. Add `dns_google_project = other-project` when the zone is in another project the service account can
manage. To keep the key out of the database, mount it as a Docker secret and enter its path
instead (certbot's Google plugin takes a path here too):

```yaml
services:
  corvus:
    secrets:
      - gcp-dns.json
secrets:
  gcp-dns.json:
    file: ./secrets/gcp-dns.json   # readable by the container user (PUID)
```

```ini
dns_google_credentials = /run/secrets/gcp-dns.json
```

#### RFC2136 (BIND9)

RFC2136 updates the zone on your own DNS server (BIND9, Knot, PowerDNS and others), signed with a
TSIG key. On a BIND9 server, create a key and allow it to change only the challenge record:

```sh
tsig-keygen -a hmac-sha256 acme-key > /etc/bind/acme-key.conf
```

```text
include "/etc/bind/acme-key.conf";

zone "example.com" {
    type primary;
    file "/var/lib/bind/example.com.db";
    update-policy {
        grant acme-key. name _acme-challenge.example.com. TXT;
    };
};
```

This rule covers `example.com` and the wildcard `*.example.com` (both use the record
`_acme-challenge.example.com`). For names further down, such as `www.example.com` or
`*.dev.example.com`, add their `_acme-challenge` names, or use `grant acme-key. zonesub TXT;` to let
the key change TXT records anywhere in the zone. Then enter the server and the key (the `secret` from
`acme-key.conf`):

```ini
dns_rfc2136_server = 192.0.2.1
dns_rfc2136_port = 53
dns_rfc2136_name = acme-key.
dns_rfc2136_secret = 0FzXtq...base64...=
dns_rfc2136_algorithm = HMAC-SHA256
```

The keys are certbot's, so Nginx Proxy Manager's RFC2136 credentials work as they are.
`dns_rfc2136_server` is an IP address or a host name (`ns1.example.com:5353` sets the port too);
the algorithm is HMAC-SHA1, -SHA224, -SHA256, -SHA384 or -SHA512 (default HMAC-SHA512, as in
certbot). HMAC-MD5 keys are refused: create a new key with `tsig-keygen -a hmac-sha256`. The
secret can come from a file (`dns_rfc2136_secret = file:/run/secrets/tsig`).

Corvus sends the update over TCP port 53 (or the port you set) from the corvus-control container,
so the server must be reachable from it and must accept updates from the container's address
(check `allow-update`/`update-policy` and any firewall). Private network addresses are fine; as for
alert webhooks and single sign-on, loopback (`127.0.0.1`, `::1`), link-local (including the cloud
metadata address `169.254.169.254`), unspecified and multicast addresses are refused, also when a
host name resolves to one.

Corvus finds the zone by asking public DNS for the SOA record. If the server is a hidden primary
(not listed in the zone's NS records) or the zone is not visible from the internet, add
`dns_rfc2136_zone = example.com.`. Let's Encrypt still checks the record on the zone's public name
servers, so they must receive the change (by zone transfer) within the 10-minute wait.

#### Saved DNS credentials

You enter a token only once. The first time, it is saved as a **DNS credential** named after the
provider (*Cloudflare*, then *Cloudflare 2*, …). Next time, the form shows a **DNS credential**
list: pick the saved one, or choose **Enter new credentials** and optionally give them a
**Credential name**. If you type a token that is already saved without giving a name, the saved
credential is used instead of a copy. This works the same on the Certificates page and when you request a
certificate from a proxy or redirection host form.

![DNS credential in the request form](../img/certificate-dns.png){ .shot .panel }

![DNS credentials card](../img/dns-credentials.png){ .shot }

The **DNS credentials** card at the bottom of the Certificates page lists them with the provider
and how many certificates use each one. From the row menu:

- **Replace secret**: enter a new token, for example after rotating it at your provider. Every
  certificate using the credential renews with the new token; nothing is re-issued right away.
- **Rename**.
- **Delete**: only for credentials that no certificate uses.

**Add credential** saves one in advance. Certificates from older versions and DNS certificates
imported from Nginx Proxy Manager get saved credentials automatically, one per provider and token.

#### Secrets from a file

Instead of the token itself you can enter a reference to a file, for example
`dns_cloudflare_api_token = file:/run/secrets/cloudflare_token`. Corvus stores only the reference
and reads the file each time it orders or renews a certificate, so replacing the file rotates the
token without changing anything in Corvus. Mount the file as a Docker secret:

```yaml
services:
  corvus:
    secrets:
      - cloudflare_token
secrets:
  cloudflare_token:
    file: ./secrets/cloudflare_token   # only the token; readable by the container user (PUID)
```

The file must be inside `/run/secrets` (or the directory set in
[`CORVUS_SECRETS_DIR`](../reference/configuration.md)). A file elsewhere, an empty one or one that
cannot be read is refused when you save. The same works for the
[SSO client secret](../operations/users.md#single-sign-on-oidc) and
[alert channel secrets](../operations/alerts.md#1-add-a-channel).

!!! tip "Testing"
    Turn on **Use the staging environment** while you experiment. It has no rate limits, but browsers
    don't trust its certificates.

## Upload your own

Click **Upload certificate** and paste the certificate (PEM, with the chain) and its private key.
Put the server certificate first and the intermediate certificates after it. The private key must
belong to the server certificate and must not have a passphrase.
If your CA gave you a `.p7b` (PKCS#7) bundle, convert it to PEM first, for example with
`openssl pkcs7 -print_certs -in cert.p7b -out cert.pem`.

When the certificate is renewed, open the row menu and choose **Replace**. The certificate keeps its
ID and its hosts; they are redeployed with the new one.

## Another ACME CA

To use a CA other than Let's Encrypt (for example a private step-ca), set
`CORVUS_ACME_DIRECTORY`, and `LEGO_CA_CERTIFICATES` if the CA is private. See
[Configuration](../reference/configuration.md).

To use the other CA only for internal names and keep Let's Encrypt for the rest, also set
`CORVUS_ACME_DIRECTORY_SUFFIX`:

```yaml
environment:
  CORVUS_ACME_DIRECTORY: https://ca.home.arpa/acme/acme/directory
  CORVUS_ACME_DIRECTORY_SUFFIX: .home.arpa
  LEGO_CA_CERTIFICATES: /data/ca.pem
  LEGO_CA_SYSTEM_CERT_POOL: "true"
```

Here a certificate for `nas.home.arpa` comes from the private CA and one for `photos.example.com`
from Let's Encrypt.

- The other CA is used only when **every** domain of the certificate ends with the suffix. A
  certificate with both internal and public names goes to Let's Encrypt.
- Write the suffix with a leading dot. It is compared as plain text (upper and lower case are the
  same), so `home.arpa` would also match `evilhome.arpa`.
- With `.home.arpa`, neither the bare name `home.arpa` nor the wildcard `*.home.arpa` matches; both
  go to Let's Encrypt. `*.lab.home.arpa` does match.
- For matching certificates the other CA is used even if **Use the staging environment** is on.
- `LEGO_CA_CERTIFICATES` alone replaces the system's CAs, and connections to Let's Encrypt then
  fail. `LEGO_CA_SYSTEM_CERT_POOL: "true"` keeps them trusted.

## Expiry warnings and failed renewals

The dashboard lists certificates that expire within 30 days, and the
[alert](../operations/alerts.md) for certificate problems notifies you when a renewal fails.

When issuing or renewing fails, Corvus keeps the CA's full error message, for example which domain
failed validation and what the CA received. You see it in three places:

- **Certificates page**: a certificate that could not be issued shows **Error**. A certificate whose
  renewal failed while it is still valid shows **Renewal failed**; it stays in use until it
  expires. The first line of the error is shown under the badge; hover over the badge for all of it.
- **Container log** (`docker compose logs corvus`): `ACME issuance failed` with the certificate ID
  and the error.
- **Alerts**: the certificate problem alert includes the error.

A failed order is retried automatically: after 1 hour, then with doubling waits up to every
12 hours, until it succeeds. **Renew now** retries right away.

To retry without counting against Let's Encrypt's rate limits, issue a test certificate with the
**Use the staging environment** option first.

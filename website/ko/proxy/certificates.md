---
description: "Let's Encrypt 무료 인증서를 자동 갱신으로 발급하거나(와일드카드용 DNS 인증 포함), 가진 인증서를 Corvus에 업로드합니다."
---

# 인증서

Corvus는 Let's Encrypt에서 무료 인증서를 받아 자동으로 갱신하거나, 직접 올린 인증서를 사용합니다.

![인증서](../img/certificates.png){ .shot }

가장 빠른 방법은 프록시 호스트 입력 화면에서 바로 인증서를 요청하는 것입니다
(**TLS → 인증서 → 새 인증서 요청**). **인증서** 페이지에서는 모든 인증서와 만료일을 보고,
발급·업로드·갱신·교체할 수 있습니다. 이름이나 만료일 열 제목을 누르면 목록이 정렬됩니다.

## Let's Encrypt

**ACME 발급**을 누르고 세 단계(도메인, 검증, 확인)를 따라갑니다. 발급은 백그라운드에서 진행되며,
1~2분 뒤 상태가 **발급 중**에서 **정상**으로 바뀝니다. 인증서는 만료 30일 전에 자동으로
갱신됩니다(유효 기간이 짧은 인증서는 남은 기간이 3분의 1이 될 때). 한 번에 두 건까지 발급하고, 나머지는
차례를 기다립니다.

### HTTP-01 (기본값)

Let's Encrypt가 80 포트로 도메인을 확인합니다. 도메인의 DNS가 이미 이 서버를 가리키고 있어야
하며, 인터넷에서 80 포트로 접속할 수 있어야 합니다.

### DNS-01 { #dns-01 }

Corvus가 DNS 업체에 TXT 레코드를 만듭니다. **와일드카드 인증서**(`*.example.com`)나 인터넷에서
접속할 수 없는 서버에 사용하세요.

인증 정보 입력란은 `key = value` 형식을 받으며(`#` 또는 `;`로 시작하는 줄과 `[default]` 같은 섹션 줄은 무시), certbot 및 Nginx Proxy Manager와 같은 키 이름을 사용하므로 NPM에서 복사한 값을 그대로 쓸 수 있습니다. 저장하기 전에 템플릿의 예시 값은 반드시 실제 값으로 바꾸세요(`replace the example value of … with your … credentials`). 인증 정보는 암호화해 저장하며 다시 보여 주지 않습니다.

| 업체 | 키 | 참고 |
|---|---|---|
| **Amazon Route 53** | `aws_access_key_id` + `aws_secret_access_key`. 선택: `aws_region`, `aws_hosted_zone_id`, `aws_role_arn`, `aws_external_id` | 아래 [Amazon Route 53](#amazon-route-53) 참고 |
| **Cloudflare** | `dns_cloudflare_api_token`, 또는 `dns_cloudflare_email` + `dns_cloudflare_api_key` (Global API Key) | 토큰에 해당 영역의 **Zone → DNS → Edit** 및 **Zone → Read** 권한 필요 |
| **deSEC** | `dns_desec_token` | desec.io의 Token management에서 만든 토큰. NPM의 `dns_desec_endpoint` 줄은 그대로 둬도 됨 |
| **DigitalOcean** | `dns_digitalocean_token` | 읽기/쓰기 토큰 |
| **DuckDNS** | `dns_duckdns_token` | |
| **Gandi** | `dns_gandi_token` (개인 액세스 토큰), 또는 구형 `dns_gandi_api_key` | PAT에 *Domain · Manage technical configurations* 권한 필요 |
| **GoDaddy** | `dns_godaddy_key` + `dns_godaddy_secret` | OTE(테스트) 키가 아닌 운영 키 |
| **Google Cloud DNS** | `dns_google_credentials`(서비스 계정 키 JSON 또는 그 파일). 선택: `dns_google_project` | 아래 [Google Cloud DNS](#google-cloud-dns) 참고 |
| **Hetzner** | `dns_hetzner_cloud_token` (Hetzner Cloud, 읽기/쓰기), 또는 구형 DNS Console `dns_hetzner_api_token` | |
| **Namecheap** | `dns_namecheap_username` + `dns_namecheap_api_key` | 서버의 공인 IP를 Namecheap 화이트리스트에 등록해야 함 |
| **RFC2136** (BIND9, Knot, PowerDNS 등) | `dns_rfc2136_server` + `dns_rfc2136_name` + `dns_rfc2136_secret`. 선택: `dns_rfc2136_port`(53), `dns_rfc2136_algorithm`(HMAC-SHA512), `dns_rfc2136_zone` | 아래 [RFC2136 (BIND9)](#rfc2136-bind9) 참고 |
| **TransIP** | `dns_transip_username`(계정 이름) + `dns_transip_key`(API 개인 키), 또는 `dns_transip_key_file` | 아래 [TransIP](#transip) 참고 |

레코드를 만든 뒤 Corvus는 도메인의 권한 네임서버가 그 레코드를 돌려줄 때까지 기다렸다가 Let's Encrypt에
확인을 요청합니다. 최대 10분까지 기다리며, 반영이 더 오래 걸릴 수 있는 Gandi와 Namecheap은 각각 최대
20분과 1시간까지 기다립니다. 대부분은 1~2분 안에 반영되며, 그동안 인증서는 **발급 중**으로 표시됩니다.

#### TransIP { #transip }

TransIP는 토큰 대신 개인 키로 로그인합니다. TransIP 제어판의 **Account → API**에서 API를 켜고 키
쌍을 만든 다음(*Only accept IP addresses from the whitelist*는 끄거나 서버의 공인 IP를 추가),
계정 이름 아래에 키를 붙여 넣으세요. 키는 여러 줄이어도 됩니다.

```ini
dns_transip_username = myaccount
dns_transip_key = -----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASC...
-----END PRIVATE KEY-----
```

예전 형식(`BEGIN RSA PRIVATE KEY`)의 키는 저장할 때 변환됩니다. Corvus는 인증서를 발급하거나 갱신할
때 데이터 디렉터리의 `run/acme-keys`에 Corvus 사용자만 읽을 수 있는 새 파일로 키를 쓰고, TransIP
클라이언트가 읽고 나면 바로 지웁니다.

키를 파일로 둘 수도 있습니다([파일에서 비밀 값 읽기](#secrets-from-a-file) 참고):
`dns_transip_key = file:/run/secrets/transip.key`. 이때 Corvus는 그 파일을 TransIP 클라이언트에
그대로 넘기므로 키가 `BEGIN PRIVATE KEY` 형식이어야 합니다(예전 형식은
`openssl pkcs8 -topk8 -nocrypt -in old.key -out transip.key`로 변환). certbot TransIP 플러그인의 키
이름인 `dns_transip_key_file`에는 파일 경로를 적으며, 같은 방식으로 읽으므로 이것도 `/run/secrets`
안을 가리켜야 합니다. Nginx Proxy Manager에서 가져온 TransIP 인증서는 보통 NPM 컨테이너 안의 파일을
가리키므로 자동 갱신 없이 가져오고, 가져오기 결과에 경고로 표시됩니다.

#### Amazon Route 53 { #amazon-route-53 }

Corvus용 IAM 사용자를 만들어 액세스 키를 발급하고, DNS-01에 필요한 권한만 주세요.
`Z0123456789ABCDEFGHIJ`는 호스팅 영역 ID로 바꾸세요(여러 영역을 나열해도 됩니다).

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

`Condition`은 선택 사항이며, 키가 TXT 레코드 말고는 바꾸지 못하게 합니다. 그다음 키를 입력하세요
(`[default]`로 시작하는 Nginx Proxy Manager의 Route 53 인증 정보도 그대로 쓸 수 있습니다).

```ini
aws_access_key_id = AKIA...
aws_secret_access_key = ...
```

선택 항목:

- `aws_hosted_zone_id = Z0123456789ABCDEFGHIJ`: 영역 조회를 건너뜁니다(같은 도메인이 공개 영역과
  비공개 영역에 모두 있을 때 유용).
- `aws_role_arn = arn:aws:iam::123456789012:role/corvus-dns`: 인증서를 주문할 때 이 키로 해당 역할을
  맡습니다(assume role). 예를 들어 영역을 가진 다른 계정의 역할을 쓸 수 있습니다. 역할의 신뢰 정책이
  키의 사용자에게 `sts:AssumeRole`을 허용해야 하며, 역할에는 위 정책을 붙이세요. 신뢰 정책이 외부 ID를
  요구하면 `aws_external_id = ...`를 추가하세요.
- `aws_region`: Route 53은 글로벌 서비스라 기본값 `us-east-1`로 어디서나 동작합니다. 별도 파티션만
  예외로, AWS 중국은 `cn-north-1` 또는 `cn-northwest-1`, GovCloud는 `us-gov-west-1`을 쓰세요(역할
  ARN도 `arn:aws-cn:` 또는 `arn:aws-us-gov:`).

장기 키(`AKIA…`)만 받습니다. 임시 키(`ASIA…`)는 만료되기 때문입니다. Corvus는 항상 입력한 키를 쓰며,
호스트의 인스턴스 역할이나 `AWS_*` 환경 변수로 대신하지 않습니다. 비밀 키는 파일에서 읽을 수도
있습니다(`aws_secret_access_key = file:/run/secrets/aws_secret`, [파일에서 비밀 값 읽기](#secrets-from-a-file) 참고).

#### Google Cloud DNS { #google-cloud-dns }

Google Cloud 콘솔에서 DNS 영역이 있는 프로젝트에 Corvus용 서비스 계정을 만드세요
(**IAM 및 관리자 → 서비스 계정 → 서비스 계정 만들기**). 그리고 다음 권한을 가진 커스텀 역할을
만들어(**IAM 및 관리자 → 역할 → 역할 만들기**) 부여하세요.

- `dns.managedZones.list`
- `dns.resourceRecordSets.list`, `dns.resourceRecordSets.create`, `dns.resourceRecordSets.update`,
  `dns.resourceRecordSets.delete`
- `dns.changes.create`, `dns.changes.get`

미리 정의된 **DNS 관리자** 역할(`roles/dns.admin`)도 동작하지만 훨씬 많은 권한을 줍니다. 그다음
서비스 계정의 **키 → 키 추가 → 새 키 만들기 → JSON**으로 키 파일을 받아, 그 내용을 인증 정보 입력란에
그대로 붙여 넣거나(Nginx Proxy Manager가 저장하는 방식) `dns_google_credentials =` 뒤에 붙여 넣으세요.

```ini
dns_google_credentials = {
  "type": "service_account",
  "project_id": "my-project",
  "private_key": "-----BEGIN PRIVATE KEY-----\n...",
  "client_email": "corvus-dns@my-project.iam.gserviceaccount.com",
  ...
}
```

Corvus는 저장할 때 키를 확인하고 키의 `project_id`를 씁니다. `token_uri`가 Google의 주소
(`https://oauth2.googleapis.com/token`)가 아닌 키는 거부합니다(Google이 발급한 키는 항상 이 주소입니다). 서비스 계정이 관리할 수 있는 다른
프로젝트에 영역이 있다면 `dns_google_project = other-project`를 추가하세요. 키를 데이터베이스에
두지 않으려면 Docker secret으로 마운트하고 그 경로를 입력하세요(certbot Google 플러그인도 여기에
경로를 받습니다).

```yaml
services:
  corvus:
    secrets:
      - gcp-dns.json
secrets:
  gcp-dns.json:
    file: ./secrets/gcp-dns.json   # 컨테이너 사용자(PUID)가 읽을 수 있어야 함
```

```ini
dns_google_credentials = /run/secrets/gcp-dns.json
```

#### RFC2136 (BIND9) { #rfc2136-bind9 }

RFC2136은 직접 운영하는 DNS 서버(BIND9, Knot, PowerDNS 등)의 영역을 TSIG 키로 서명한 동적
업데이트로 바꿉니다. BIND9 서버에서 키를 만들고, 그 키가 챌린지 레코드만 바꿀 수 있게 허용하세요.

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

이 규칙으로 `example.com`과 와일드카드 `*.example.com`을 모두 받을 수 있습니다(둘 다
`_acme-challenge.example.com` 레코드를 씁니다). `www.example.com`이나 `*.dev.example.com`처럼 더 아래
이름은 그 `_acme-challenge` 이름을 추가하거나, `grant acme-key. zonesub TXT;`로 영역 전체의 TXT
레코드를 바꿀 수 있게 하세요. 그다음 서버와 키(`acme-key.conf`의 `secret`)를 입력하세요.

```ini
dns_rfc2136_server = 192.0.2.1
dns_rfc2136_port = 53
dns_rfc2136_name = acme-key.
dns_rfc2136_secret = 0FzXtq...base64...=
dns_rfc2136_algorithm = HMAC-SHA256
```

certbot과 같은 키 이름이므로 Nginx Proxy Manager의 RFC2136 인증 정보를 그대로 쓸 수 있습니다.
`dns_rfc2136_server`는 IP 주소나 호스트 이름이며(`ns1.example.com:5353`처럼 포트를 함께 적어도
됩니다), 알고리즘은 HMAC-SHA1, -SHA224, -SHA256, -SHA384, -SHA512 중 하나입니다(기본값은 certbot과
같은 HMAC-SHA512). HMAC-MD5 키는 받지 않으니 `tsig-keygen -a hmac-sha256`으로 새 키를 만드세요.
비밀 값은 파일에서 읽을 수도 있습니다(`dns_rfc2136_secret = file:/run/secrets/tsig`).

Corvus는 corvus-control 컨테이너에서 TCP 53 포트(또는 지정한 포트)로 업데이트를 보냅니다. 따라서
서버가 컨테이너에서 접속 가능해야 하고, 컨테이너 주소에서 오는 업데이트를 받아야 합니다
(`allow-update`/`update-policy`와 방화벽 확인). 사설 네트워크 주소는 쓸 수 있지만, 알림 웹훅이나
SSO와 마찬가지로 루프백(`127.0.0.1`, `::1`), 링크 로컬(클라우드 메타데이터 주소 `169.254.169.254`
포함), 미지정 주소와 멀티캐스트 주소는 거부합니다. 호스트 이름이 그런 주소로 풀릴 때도 마찬가지입니다.

Corvus는 공개 DNS에 SOA 레코드를 물어 영역을 찾습니다. 서버가 숨겨진 주 서버(영역의 NS 레코드에 없는
서버)이거나 영역이 인터넷에서 보이지 않으면 `dns_rfc2136_zone = example.com.`을 추가하세요. Let's
Encrypt는 여전히 영역의 공개 네임서버에서 레코드를 확인하므로, 변경 사항이 10분 대기 시간 안에 (영역
전송으로) 그 서버들에 전달되어야 합니다.

#### 저장된 DNS 인증 정보 { #saved-dns-credentials }

토큰은 한 번만 입력하면 됩니다. 처음 입력한 토큰은 업체 이름(*Cloudflare*, 그다음은
*Cloudflare 2* …)으로 **DNS 인증 정보**에 저장됩니다. 다음부터는 입력 화면에 **DNS 인증 정보**
목록이 나타나므로 저장된 것을 고르거나, **새 인증 정보 입력**을 골라 새 토큰을 넣고 필요하면
**인증 정보 이름**을 정하세요. 이미 저장된 토큰을 이름 없이 다시 입력하면 복사본을 만들지 않고
저장된 인증 정보를 씁니다. 인증서 화면뿐 아니라 프록시 호스트·리디렉션 호스트 폼에서
인증서를 요청할 때도 똑같이 동작합니다.

![요청 폼의 DNS 인증 정보](../img/certificate-dns.png){ .shot .panel }

![DNS 인증 정보 카드](../img/dns-credentials.png){ .shot }

인증서 화면 아래쪽의 **DNS 인증 정보** 카드에서 저장된 인증 정보와 DNS 공급자, 각각을 쓰는
인증서 수(**사용 인증서**)를 볼 수 있습니다. 행 메뉴에서 할 수 있는 일은 다음과 같습니다.

- **비밀 값 교체**: DNS 업체에서 토큰을 새로 발급했을 때 새 토큰을 넣습니다. 이 인증 정보를 쓰는
  모든 인증서가 다음 갱신부터 새 토큰을 쓰며, 지금 바로 다시 발급하지는 않습니다.
- **이름 변경**
- **삭제**: 어떤 인증서도 쓰지 않는 인증 정보만 삭제할 수 있습니다.

**인증 정보 추가**로 미리 저장해 둘 수도 있습니다. 이전 버전에서 만든 인증서와 Nginx Proxy
Manager에서 가져온 DNS 인증서도 업체·토큰별로 하나씩 자동으로 저장된 인증 정보로 옮겨집니다.

#### 파일에서 비밀 값 읽기 { #secrets-from-a-file }

토큰 대신 파일 참조를 입력할 수도 있습니다. 예: `dns_cloudflare_api_token = file:/run/secrets/cloudflare_token`.
Corvus는 참조만 저장하고 인증서를 발급하거나 갱신할 때마다 파일을 읽으므로, 파일만 교체하면 Corvus에서
아무것도 바꾸지 않고 토큰을 교체할 수 있습니다. 파일은 Docker secret으로 마운트합니다.

```yaml
services:
  corvus:
    secrets:
      - cloudflare_token
secrets:
  cloudflare_token:
    file: ./secrets/cloudflare_token   # 토큰만 넣고, 컨테이너 사용자(PUID)가 읽을 수 있게 둡니다
```

파일은 `/run/secrets`(또는 [`CORVUS_SECRETS_DIR`](../reference/configuration.md)에 지정한 디렉터리) 안에
있어야 합니다. 다른 곳의 파일, 빈 파일, 읽을 수 없는 파일은 저장할 때 거부됩니다.
[SSO 클라이언트 시크릿](../operations/users.md)과 [알림 채널의 비밀 값](../operations/alerts.md)도
같은 방법으로 입력할 수 있습니다.

!!! tip "테스트"
    이것저것 시험해 볼 때는 **테스트 환경(staging) 사용**을 켜세요. 발급 횟수 제한이 없지만,
    브라우저가 이 인증서를 신뢰하지 않습니다.

## 직접 올리기

**인증서 업로드**를 누르고 인증서(PEM, 체인 포함)와 개인 키를 붙여 넣습니다.
서버 인증서를 맨 앞에, 중간 인증서를 그 뒤에 넣습니다. 개인 키는 서버 인증서의 키여야 하며
암호(passphrase)가 걸려 있으면 안 됩니다.
CA에서 `.p7b`(PKCS#7) 번들을 받았다면 먼저 PEM으로 변환합니다. 예:
`openssl pkcs7 -print_certs -in cert.p7b -out cert.pem`.

인증서를 새로 받았다면 행 메뉴에서 **교체**를 고릅니다. 인증서의 ID와 연결된 호스트는 그대로
유지되며, 호스트는 새 인증서로 다시 배포됩니다.

## 다른 ACME CA { #another-acme-ca }

Let's Encrypt가 아닌 CA(예: 사설 step-ca)를 쓰려면 `CORVUS_ACME_DIRECTORY`를 설정하고, 사설 CA라면
`LEGO_CA_CERTIFICATES`도 설정합니다. [환경 변수](../reference/configuration.md)를 참고하세요.

내부 이름에만 다른 CA를 쓰고 나머지는 Let's Encrypt를 계속 쓰려면 `CORVUS_ACME_DIRECTORY_SUFFIX`도
설정합니다.

```yaml
environment:
  CORVUS_ACME_DIRECTORY: https://ca.home.arpa/acme/acme/directory
  CORVUS_ACME_DIRECTORY_SUFFIX: .home.arpa
  LEGO_CA_CERTIFICATES: /data/ca.pem
  LEGO_CA_SYSTEM_CERT_POOL: "true"
```

이 예에서 `nas.home.arpa` 인증서는 사설 CA에서, `photos.example.com` 인증서는 Let's Encrypt에서
발급됩니다.

- 인증서의 **모든** 도메인이 접미사로 끝날 때만 다른 CA를 사용합니다. 내부 이름과 공개 이름이 섞인
  인증서는 Let's Encrypt에서 발급됩니다.
- 접미사는 점으로 시작하게 쓰세요. 단순 문자열로 비교하므로(대소문자는 구분하지 않음) `home.arpa`라고
  쓰면 `evilhome.arpa`도 일치합니다.
- `.home.arpa`로 설정하면 `home.arpa` 자체와 와일드카드 `*.home.arpa`는 일치하지 않아 Let's Encrypt에서
  발급됩니다. `*.lab.home.arpa`는 일치합니다.
- 일치하는 인증서는 **테스트 환경(staging) 사용**이 켜져 있어도 다른 CA를 사용합니다.
- `LEGO_CA_CERTIFICATES`만 설정하면 시스템 CA 대신 이 CA만 신뢰하므로 Let's Encrypt 연결이
  실패합니다.
  `LEGO_CA_SYSTEM_CERT_POOL: "true"`를 설정하면 시스템 CA도 계속 신뢰합니다.

## 만료 경고와 갱신 실패

대시보드에 30일 안에 만료되는 인증서가 표시되며, 인증서 문제 [알림](../operations/alerts.md)이
갱신에 실패했을 때 알려 줍니다.

발급이나 갱신에 실패하면 Corvus는 CA가 돌려준 오류 원문을 보관합니다. 예를 들어 어느 도메인이 검증에
실패했고 CA가 무엇을 받았는지가 들어 있습니다. 오류는 세 곳에서 볼 수 있습니다.

- **인증서 화면**: 발급하지 못한 인증서는 **오류**로 표시됩니다. 아직 유효한 인증서의 갱신이 실패하면
  **갱신 실패**로 표시되며, 만료될 때까지 기존 인증서를 계속 사용합니다. 배지 아래에 오류 첫 줄이
  보이고, 배지에 마우스를 올리면 전체 내용이 나옵니다.
- **컨테이너 로그**(`docker compose logs corvus`): 인증서 ID와 오류가 담긴 `ACME issuance failed`.
- **알림**: 인증서 문제 알림에 오류가 포함됩니다.

실패한 발급은 자동으로 다시 시도합니다. 1시간 뒤에 처음 시도하고, 성공할 때까지 간격을 두 배씩 늘려
최대 12시간마다 시도합니다. **지금 갱신**을 누르면 바로 다시 시도합니다.

Let's Encrypt 발급 한도를 쓰지 않고 다시 시도하려면 먼저 **테스트 환경(staging) 사용**을 켜고
발급해 보세요.

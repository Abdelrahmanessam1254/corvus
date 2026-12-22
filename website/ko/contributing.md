---
description: "Corvus AWPG 기여 가이드입니다. 게이트웨이·컨트롤 플레인·콘솔의 구조, CI와 같은 방법으로 빌드하고 테스트하는 법, 풀 리퀘스트 절차, 콘솔 번역 방법을 다룹니다."
---

# 기여하기

버그 신고, 오탐 신고, 아이디어, 번역, 문서 수정, 코드까지 어떤 도움이든 환영합니다. 작고
완벽하지 않은 기여도 괜찮습니다. 마무리는 함께 하면 됩니다. 이 가이드는
[CONTRIBUTING.md](https://github.com/corvus-gateway/corvus/blob/main/CONTRIBUTING.md)에 더해, 처음
기여할 때 필요한 내용을 자세히 설명합니다.

무엇부터 할지 모르겠다면
[good first issue](https://github.com/corvus-gateway/corvus/labels/good%20first%20issue) 라벨이
붙은 이슈를 보세요. 작고 범위가 분명한 일들입니다. 다른 사람과 겹치지 않도록 시작하기 전에
이슈에 댓글을 남겨 주세요.

## Corvus의 구조

Corvus는 컨테이너 하나에서 세 부분이 함께 동작합니다.

```
 인터넷 ──80/443──▶ gateway/        OpenResty(nginx + LuaJIT): 요청마다 검사, proxy_pass
                      │   ▲ policy.json을 읽음, 대기열 상태는 내장 Redis(127.0.0.1)
       접근 로그 ─────┘   │ nginx.conf + hosts/*.conf + policy.json 생성, 리로드
     (Unix 소켓)      ▼   │
                    control/        corvus-control(Go): API, 설정 컴파일러, 배포,
                      ▲             ACME, 트래픽 통계, 알림, 자동 차단, SQLite(또는 PostgreSQL)
                      │ :9443의 JSON API
                    web/            관리 콘솔(React + TypeScript), Go 바이너리에 내장
```

- **게이트웨이(데이터 플레인, Lua).** 모든 요청은 OpenResty가 처리합니다.
  `gateway/lua/corvus/`의 Lua 모듈이 정해진 순서로 검사합니다. IP 차단, 보안 규칙, 공격 경로와
  본문 검사, 공격 대응 모드의 챌린지, Rate Limit, 로그인 페이지, 접속 대기열을 거친 뒤 서비스로
  프록시합니다. 접속 대기열은 컨테이너에 내장된 Redis에 상태를 저장합니다(`gateway/redis/`에
  Lua 스크립트가 있습니다). 요청마다 한 번씩 Unix 데이터그램 소켓으로 컨트롤 플레인에 접근
  로그를 보냅니다. 게이트웨이가 직접 보여 주는 페이지(차단, 오류, 챌린지, 로그인, 대기실)는
  `gateway/html/`에 있습니다.
- **컨트롤 플레인(Go).** `control/cmd/corvus-control`이 Redis와 OpenResty를 실행·감시하고
  콘솔을 제공합니다. 설정은 데이터베이스(`control/internal/store`, 기본은 SQLite)에 저장됩니다.
  **설정 컴파일러**(`control/internal/compiler`, 템플릿은 `templates/`)는 저장된 설정을 독립된
  버전 디렉터리로 만듭니다. `nginx.conf`, `hosts/*.conf`, 그리고 Lua 코드가 규칙·목록·제한값을
  읽는 `policy.json`입니다. `control/internal/deploy`가 이 디렉터리를 `openresty -t`로 검사하고,
  전환하고, 리로드한 뒤 확인합니다. 어느 단계든 실패하면 변경을 되돌리고 실행 중인 설정은 그대로
  둡니다.
- **콘솔(React).** `web/`이 관리 콘솔입니다. JSON API(`control/internal/api`,
  [docs/API.md](https://github.com/corvus-gateway/corvus/blob/main/docs/API.md))만 사용하며,
  `control/internal/webui/dist`로 빌드되어 Go 바이너리 안에 들어갑니다.

| 경로 | 내용 |
|---|---|
| `gateway/lua/corvus/` | 요청 검사: `rules.lua`, `body.lua`, `challenge.lua`, `waitroom.lua`(접속 대기열), `login.lua`, `accesslog.lua` 등 |
| `gateway/test/` | Lua 단위 테스트(`*_test.lua`) |
| `control/internal/api` | HTTP API, 세션, 권한 확인, 입력 검증 |
| `control/internal/compiler` | 설정 → nginx 설정과 `policy.json` |
| `control/internal/store` | 데이터베이스와 마이그레이션 |
| `control/internal/…` | `acme`, `certs`, `traffic`, `history`, `alerts`, `autoban`, `sigs`, `feeds`, `npmimport` 등 기능별 패키지 |
| `web/src/` | 콘솔 화면, 컴포넌트, `locales/` |
| `deploy/` | Dockerfile, compose 파일, `deploy/dev/`의 테스트 스택과 통합 검사 |
| `website/` | 이 문서(`en/`, `ko/`)와 홈페이지(`landing/`) |

설정 변경이 단계별로 어떻게 적용되는지 등 더 자세한 내용은
[docs/ARCHITECTURE.md](https://github.com/corvus-gateway/corvus/blob/main/docs/ARCHITECTURE.md)에
있습니다.

## 로컬 개발

필요한 것: Go(`go.mod`에 적힌 버전), Node.js 22.18 이상(콘솔 테스트가 `.ts` 모듈을 직접 불러오기 때문), 전체 이미지를 빌드하려면 Docker.
`web/.nvmrc`에 버전이 적혀 있어 `web/`에서 `nvm use`(또는 `fnm use`)를 실행하면 맞는 버전이 선택됩니다. 아래
명령은 CI가 실행하는 것과 같으므로, 로컬에서 통과하면 CI도 대부분 통과합니다.

### 콘솔과 컨트롤 플레인

```bash
npm --prefix web ci && npm --prefix web run build      # 콘솔 → control/internal/webui/dist
go build -o bin/corvus-control ./control/cmd/corvus-control
CORVUS_GATEWAY=0 CORVUS_ADMIN_TLS=0 CORVUS_DATA_DIR=./tmp bin/corvus-control   # 콘솔만, OpenResty 없이
```

콘솔은 9443 포트에서 열립니다(`CORVUS_ADMIN_TLS=0`이면 HTTP). 콘솔이 요구하는 설정 토큰은 `corvus-control` 로그에 `setup_token=...`으로 출력됩니다. 화면 작업을 빠르게 하려면
`CORVUS_API=http://localhost:9443 npm --prefix web run dev`를 쓰세요. Vite가 http://localhost:5173 에서 핫 리로드로 콘솔을 띄우고 `/api` 요청은 컨트롤
플레인(`CORVUS_API`, 기본값 `https://localhost:9443`)으로 넘깁니다.

### 테스트

| 검사(CI 작업) | 명령 |
|---|---|
| Go(`go`) | `gofmt -l control tools`(아무것도 출력되지 않아야 함), `go vet ./...`, `go test -race ./...` |
| Go 커버리지 | `go test -race -coverpkg=./... -coverprofile=cover.out ./...` 후 `go tool cover -func=cover.out`. 모든 Go 코드(컨트롤 플레인과 tools/)의 합계는 80% 이상을 유지해야 합니다 |
| 콘솔(`web`) | `npm --prefix web run lint`(ESLint: 린트 규칙과 서식. `npm --prefix web run format`으로 서식 정리), `npm --prefix web test`(단위 테스트) 후 `npm --prefix web run build`. TypeScript strict 모드라 타입 오류가 있으면 실패합니다 |
| 콘솔 종단 간 검사(`console-e2e`) | `web/e2e/run.sh`를 CI와 같이 `COVERAGE_MIN=80`으로 실행: Playwright, axe-core, `web/src`의 구문 커버리지. 아래 참고 |
| Lua(`lua`) | `gateway/test/run.sh`. 모든 모듈은 컴파일되어야 합니다: `luajit -bl gateway/lua/corvus/<파일>.lua > /dev/null`. 스타일: `luacheck gateway`, `stylua --check gateway`(`stylua gateway`로 정리) |
| 통합(`integration`) | 아래 참고 |

Go 테스트는 콘솔 빌드 디렉터리가 있어야 합니다. 콘솔을 빌드하지 않았다면 먼저 만들어 두세요.
`mkdir -p control/internal/webui/dist && touch control/internal/webui/dist/.gitkeep`

콘솔 테스트는 Node에 들어 있는 테스트 도구를 쓰므로 따로 설치할 것이 없습니다. 검사할 로직을
`web/src/lib/` 아래의 작은 순수 함수로 떼어 내고(`alertHistory.ts` 참고),
`web/tests/<이름>.test.mjs`에서 `node:test`와 `node:assert`로 검사하세요. 테스트 파일은
`.ts` 모듈을 그대로 import합니다. `web/tests/`의 모든 `*.test.mjs` 파일이 CI에서 실행됩니다.

Lua 테스트는 `ngx`를 흉내 낸 스텁(`gateway/test/stub.lua`)으로 순수 함수만 검사하므로 LuaJIT만
있으면 됩니다. OpenResty는 필요 없습니다.

### 콘솔 종단 간 검사

Playwright가 실제 `corvus-control`이 제공하는 관리 콘솔을 구동하며, CI와 같은 접근성 및 키보드 검사를
수행합니다. 저장소 루트에서 다음 명령을 실행합니다:

```sh
npm --prefix web ci                                                   # 콘솔, 체크아웃당 한 번
(cd web/e2e && npm ci && npx playwright install --with-deps chromium) # 테스트 도구와 Chromium, 한 번
web/e2e/run.sh                                                        # 모든 스펙, 그다음 커버리지 표
COVERAGE_MIN=80 web/e2e/run.sh                                        # 같은 실행, 구문 커버리지가 80% 미만이면 실패(CI)
web/e2e/run.sh 20-proxy-hosts                                         # 스펙 파일 하나, 커버리지 기준 없음
```

`run.sh`는 `node_modules`가 없으면 `npm ci`를 직접 실행하지만, Chromium 설치에는 `web/e2e`의 의존성이
먼저 필요하므로 새로 받은 체크아웃에서는 첫 실행 전에 그 단계를 먼저 하세요. 스펙 파일 하나는
`web/src`의 일부만 검사하므로 80% 기준은 전체 실행에서만 의미가 있습니다.

`run.sh`는 `control/internal/webui/dist`에 계측된 콘솔을 남깁니다. 실제로 쓸 바이너리를 빌드하기 전에
저장소 루트에서 `npm --prefix web run build`를 다시 실행하세요.

실패한 테스트의 트레이스는 `web/e2e/.tmp/results/<테스트>/trace.zip`에 있습니다(`web/e2e`에서
`npx playwright show-trace`로 엽니다). 커버리지 보고서는 `web/e2e/coverage/index.html`이고, 요약은
`web/e2e/coverage/coverage-summary.json`입니다. CI는 두 가지를 `console-e2e` 아티팩트로 올립니다.
검사의 세부 내용은 [`web/e2e/README.md`](https://github.com/corvus-gateway/corvus/blob/main/web/e2e/README.md)에 있습니다.

### 전체 이미지와 통합 검사

```sh
docker build -f deploy/Dockerfile -t corvus/gateway:ci .   # OpenResty를 컴파일하므로 시간이 걸립니다
CORVUS_IMAGE=corvus/gateway:ci deploy/dev/ci-itest.sh
deploy/dev/upgrade-test.sh ghcr.io/corvus-gateway/gateway:latest corvus/gateway:ci
```

`deploy/dev/ci-itest.sh`는 CI와 똑같이 동작합니다. 테스트 데이터를 준비하고, `deploy/dev/`의
테스트 스택(Pebble ACME 테스트 CA, 데모 백엔드)을 띄우고, 관리자와 첫 프록시 호스트를 만든 뒤
`deploy/dev/itest.sh`를 실행합니다. `KEEP_STACK=1`을 주면 끝난 뒤에도 스택을 남겨 둡니다.
남겨진 스택의 관리자 계정 정보는 `deploy/dev/itest-admin.txt`(모드 600)에 저장됩니다. 해당 파일의
이메일과 비밀번호로 콘솔에 로그인할 수 있고,
`CORVUS_HOST=localhost CORVUS_ADMIN_FILE=deploy/dev/itest-admin.txt deploy/dev/itest.sh`로
검사를 다시 실행하고, `docker compose -p itestci down -v`로 스택을 중지할 수 있습니다.
Docker 데몬이 IPv6 네트워크를 만들 수 있는 환경(IPv6가 있는 호스트의 Docker 27 이상)에서는
게이트웨이가 IPv6 네트워크에도 연결되고 HTTP/3 검사를 IPv6로 한 번 더 실행합니다. 그렇지 않은
환경이거나 `CORVUS_ITEST_IPV6=off`를 주면 해당 검사는 건너뛰고 건너뛰었다고 표시합니다.
`upgrade-test.sh`는 같은 데이터 볼륨에서 최신 릴리스로부터 업그레이드해 봅니다. Docker(compose
v2), curl, python3, openssl이 필요합니다.

### 문서

```sh
pip install --require-hashes -r website/requirements.txt
sh website/build.sh                      # 홈페이지와 영어·한국어 문서를 site/에 빌드(strict 모드)
mkdocs serve -f website/mkdocs.yml       # 영어 문서 미리 보기(한국어는 mkdocs.ko.yml)
```

`build.sh`는 먼저 `website/en/`과 `website/ko/`의 마크다운 페이지 목록과 `nav:` 순서가
일치하는지 검사한 뒤 MkDocs를 strict 모드로 실행하므로, 빠진 번역 페이지나 깨진 내부 링크가
있으면 CI처럼 빌드가 실패합니다.

CI는 빌드한 사이트의 접근성도 검사합니다(모든 페이지에 axe-core로 WCAG 2.1 A·AA, 키보드 조작, 포커스
표시, 320px 폭에서의 리플로). 빌드 후 `website/tools/a11y/run.sh`로 같은 검사를 실행할 수 있습니다
(Docker 필요). 이미지에는 무엇을 보여 주는지 알 수 있는 대체 텍스트를 넣고, 제목은 순서대로
(`#` 하나, 그다음 `##`, `###`) 사용하세요.

## 풀 리퀘스트

1. 오타 수정보다 큰 변경이라면 **먼저 이슈를 만들거나** 기존 이슈에 댓글을 남겨 주세요. 코드를
   쓰기 전에 방향을 맞출 수 있습니다. 새 기능, 설정 형식, API, 보안 모델에 관한 큰 변경은 항상
   이슈나 Discussions에서 시작합니다.
2. 저장소를 포크하고 브랜치를 만드세요. 한 PR에는 한 가지 주제만 담아 주세요.
3. 풀 리퀘스트 설명에 `Fixes #123`처럼 적으면 병합될 때 이슈가 자동으로 닫힙니다. 일찍 의견을
   받고 싶다면 초안(draft)도 괜찮습니다.
4. 필수 검사는 `go`, `web`, `lua`, `integration`이고, 의존성·보안 검사도 함께 돌아갑니다. 왜
   실패했는지 모르겠으면 PR에서 물어보세요.
5. 풀 리퀘스트는 **squash 병합**하므로 PR 제목이 `main`의 커밋 메시지가 됩니다.

메인테이너의 변경을 포함해 모든 변경이 이 절차로 `main`에 들어갑니다.

리뷰에서 보는 것(어느 것이든 도와드릴 수 있습니다):

- **테스트.** 새 동작에는 자동 테스트(Go 단위 테스트, 파서용 퍼즈 테스트, Lua 테스트, 또는
  `deploy/dev/itest.sh`의 검사 항목)가 따라옵니다. 버그 수정에는 수정 전에는 실패하는 테스트를
  더해 주세요. 규칙 엔진, 인증, 설정 생성에 관한 변경은 테스트 없이 병합하지 않습니다.
  [테스트 정책](https://github.com/corvus-gateway/corvus/blob/main/CONTRIBUTING.md#test-policy)
  참고.
- **스타일.** 언어마다 따르는 스타일 가이드가 있고 CI가 검사합니다. Go는 Effective Go와 `gofmt`,
  콘솔은 typescript-eslint와 ESLint Stylistic 규칙(ESLint), Lua는 LuaRocks 스타일 가이드(luacheck,
  StyLua)입니다. 가이드와 도구 버전, 명령은
  [Coding style](https://github.com/corvus-gateway/corvus/blob/main/CONTRIBUTING.md#coding-style)에 있습니다.
- **업그레이드.** 생성되는 설정이 유효하고, 기존 설치가 업그레이드 후에도 그대로 동작해야 합니다.
- **문서와 문구.** 사용자에게 보이는 변경은 문서(`website/en`, `website/ko`)와 콘솔 문구를 함께
  고칩니다.
- **라이선스와 서명(sign-off).** 기여한 내용은 Apache License 2.0으로 배포됩니다. 커밋마다
  `git commit -s`로 서명해 주세요. `Signed-off-by` 줄은
  [Developer Certificate of Origin](https://developercertificate.org/)에 따라 이 변경을 기여할 권한이
  있다는 뜻입니다. 서명이 없으면 풀 리퀘스트의 `dco` 검사가 실패합니다. 브랜치의 모든 커밋에 한 번에
  넣으려면 `git rebase --signoff origin/main`을 쓰세요. 자세한 내용은
  [CONTRIBUTING.md](https://github.com/corvus-gateway/corvus/blob/main/CONTRIBUTING.md#developer-certificate-of-origin)에
  있습니다.

## 번역 { #translating }

콘솔은 영어, 한국어, 중국어(간체), 일본어, 러시아어, 프랑스어, 독일어, 스페인어, 네덜란드어의 9개 언어를
지원합니다. 사용자는 사용자 메뉴의 **언어**나 로그인 화면에서 언어를 바꿉니다. 기본 언어는
영어이며, 번역이 없는 문구도 영어로 표시됩니다.

### 문구가 있는 곳

콘솔의 모든 문구는 `web/src/locales/`에 있습니다.

| 파일 | 내용 |
|---|---|
| `ko.ts`, `*.i18n.ts`, `security.ts`, `users.ts`, `alerts.ts` | 한국어 원문. 키를 정의합니다 |
| `en.ts`, `en/*.ts`, `security.en.ts`, `users.en.ts`, `alerts.en.ts` | 영어. 모든 키가 있어야 합니다(타입 검사가 확인) |
| `<언어>.ts` | 그 밖의 언어(`zh`, `ja`, `ru`, `fr`, `de`, `es`, `nl`). 빠진 키는 영어로 표시됩니다 |
| `<언어>/*.ts` | 그 밖의 언어의 기능별 모듈. `en/`에 있는 모든 모듈은 각 언어 폴더에 파일을 두고 `<언어>.ts`에서 가져와 전개해야 하며(`web/tests/localeModules.test.mjs`가 검사, `KNOWN_GAPS`에 임시로 적힌 파일은 예외), 존재하는 파일은 해당 모듈의 모든 키를 가져야 합니다(타입 검사가 확인) |

기능마다 모듈이 따로 있습니다. 예를 들어 메모 기능의 한국어 문구는 `notes.i18n.ts`, 영어는
`en/notes.ts`, 독일어는 `de/notes.ts`에 있습니다. 공통으로 쓰는 큰 사전은 `ko.ts` / `en.ts` /
`<언어>.ts` 자체에 있습니다. 언어별 규칙 필드와 감사 로그 라벨은 `<언어>.ts`에서 내보냅니다
(`deRuleLabels`, `deAuditLabels` 등).

`{n}`, `{name}`처럼 중괄호로 된 자리 표시자는 콘솔이 값을 채웁니다. 그대로 두세요.

### 문구 고치기

1. 고칠 문구를 찾습니다. `web/src/locales/`에서 지금 문구로 검색하세요. 예:
   `grep -rn "규칙 이벤트" web/src/locales/`
2. 그 파일에서 문구를 고칩니다. 키와 `{자리 표시자}`는 그대로 둡니다.
3. 가능하면 `npm --prefix web run build`로 다른 곳이 깨지지 않았는지 확인하고 풀 리퀘스트를
   엽니다. 한 줄 수정이라면 GitHub 웹 편집기에서 바로 PR을 만들어도 됩니다.

### 언어 검수하기

영어와 한국어를 제외한 번역은 아직 원어민 검수를 받지 않았습니다. 검수는 이슈
[#93](https://github.com/corvus-gateway/corvus/issues/93)에서 진행합니다. 콘솔을 해당 언어로
사용해 보고 고칠 부분을 풀 리퀘스트로 보내거나, 파일을 직접 고치기 어렵다면 #93에 댓글로
(화면, 지금 문구, 더 나은 문구) 남겨 주세요.

### 게이트웨이가 보여 주는 페이지

방문자가 보는 페이지 중 일부는 콘솔이 아니라 게이트웨이가 보여 줍니다. 방문자의 브라우저 언어를
골라 표시하며, 문구가 페이지 안에 들어 있습니다.

- `gateway/html/blocked.html`, `error.html`, `challenge.html`, `login.html`, `wait.html`:
  각 페이지 스크립트의 `var L = { ko: [...], zh: [...], … }` 표
- `control/internal/compiler/staticpage.go`: 기본 제공 파킹·준비 중·점검 중 페이지(`pageTexts`)

### 새 언어 추가하기

계속 관리해 줄 수 있는 사람이 있다면 새 언어도 환영합니다. 먼저 이슈를 열어 주세요. 언어 코드를
`xx`라고 하면 추가할 곳은 다음과 같습니다.

1. `web/src/locales/xx.ts`(`de.ts` 같은 기존 언어를 복사하고, 규칙·감사 로그 라벨인
   `xxRuleLabels`, `xxAuditLabels`도 함께)와 기능 모듈별 파일이 들어갈 `web/src/locales/xx/`
2. `web/src/i18n.tsx`: `LANGS`에 `xx`, `LANG_NAMES`에 그 언어로 쓴 이름, `LOCALE_TAG`에 BCP 47
   태그, `loaders`에 로더. 언어를 키로 쓰는 표 가운데 새 언어가 빠진 곳은
   `npm --prefix web run build`가 알려 줍니다.
3. `web/tests/localeModules.test.mjs`: `LANGS`에 `xx`를 추가해 `npm --prefix web test`가 새
   언어의 모듈 파일 존재 여부와 `xx.ts`의 import·전개를 검사하도록 합니다.
4. 위의 게이트웨이 페이지(`gateway/html/*.html`)와 `control/internal/compiler/staticpage.go`의
   `pageTexts`
5. README(모든 언어판)와 문서에서 "9개 언어"라고 적은 곳

### 문서

문서는 영어(`website/en/`)와 한국어(`website/ko/`)로 쓰며, 두 언어의 파일 이름이 같습니다. 페이지를
고치면 두 언어 모두 고칩니다. 한 언어만 쓸 수 있다면 PR에 적어 주세요. 나머지는 메인테이너가
맡습니다. 문서는 다른 언어로 번역하지 않습니다. README는 9개 언어(`README.md`와 `docs/readme/`)로
있습니다. 문서 페이지 위쪽의 **이 페이지를 편집** 버튼을 누르면 GitHub 웹
편집기에서 그 페이지의 원본 파일이 열립니다. 오타를 고칠 때 가장 빠른 방법입니다.

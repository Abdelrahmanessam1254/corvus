import { koA11y } from "./a11y.i18n";
import { koConsole } from "./console.i18n";
import { koTemplates } from "./templates.i18n";
import { koRetention } from "./retention.i18n";
import { koSso } from "./sso.i18n";
import { koHints } from "./hints.i18n";
import { koTokens } from "./tokens.i18n";
import { koRedirects } from "./redirects.i18n";
import { koStreams } from "./streams.i18n";
import { koNotes } from "./notes.i18n";
import { koCrash } from "./crash.i18n";
import { koConnCheck } from "./conncheck.i18n";
import { koProxyProtocol } from "./proxyprotocol.i18n";
import { koUpdate } from "./update.i18n";
import { koHeaders } from "./headers.i18n";
import { koLocations } from "./locations.i18n";
import { koStaticPage } from "./staticpage.i18n";
import { koLimits } from "./limits.i18n";
import { koCertReplace } from "./certreplace.i18n";
import { koDnsCreds } from "./dnscreds.i18n";
import { koListFeeds } from "./listfeeds.i18n";
import { koBans } from "./bans.i18n";
import { koBackup } from "./backup.i18n";
import { koPages } from "./pages.i18n";
import { koConsoleHost } from "./consolehost.i18n";
import { koChallenge } from "./challenge.i18n";
import { koUnderAttack } from "./underattack.i18n";
import { koBots } from "./bots.i18n";
import { koHttp3 } from "./http3.i18n";
import { koBehaviour } from "./behaviour.i18n";
import { koExceptions } from "./exceptions.i18n";
import { koSignin } from "./signin.i18n";
import { koBackendTls } from "./backendtls.i18n";
import { koInspection } from "./inspection.i18n";
import { koSigninSec } from "./signinsec.i18n";
import { koSecurity } from "./security";
import { koUsers } from "./users";
import { koAlerts } from "./alerts";
export const ko = {
  // common
  save: "저장", cancel: "취소", delete: "삭제", edit: "편집", close: "닫기", back: "이전", next: "다음", remove: "제거",
  enabled: "사용", disabled: "사용 안 함", on: "켜짐", off: "꺼짐", actions: "작업", status: "상태", name: "이름", message: "메시지",
  search: "검색", clear: "지우기", copy: "복사", copied: "클립보드에 복사했습니다", copyFailed: "클립보드에 복사하지 못했습니다", copyAll: "모두 복사", download: "다운로드",
  upload: "업로드", select: "선택", selectAll: "모두 선택", selectNone: "선택 해제", details: "상세", when: "시각", who: "작업자",
  action: "작업", target: "대상", host: "호스트", request: "요청", size: "크기", rows: "표시 개수", category: "분류",
  allCategories: "모든 분류", nItems: "{n}개", lastN: "최근 {n}건", unavailable: "조회 불가", range: "기간", ranges: "대역",
  viewAll: "전체 보기", requestFailed: "요청을 처리하지 못했습니다",
  serverUnreachable: "Corvus 서버가 응답하지 않습니다. 컨테이너가 실행 중인지, 이 컴퓨터에서 서버에 연결할 수 있는지 확인한 뒤 다시 시도해 주세요.",
  validationFailed: "입력값을 확인해 주세요",
  rateLimited: "요청이 너무 많습니다. 잠시 후 다시 시도해 주세요", configRejected: "게이트웨이가 설정을 거부했습니다",
  configRejectedDesc: "아무것도 변경되지 않았습니다. 아래 nginx 출력을 확인하고 입력을 수정해 주세요.",
  noResults: "검색 결과가 없습니다", noResultsDesc: "다른 검색어나 필터로 다시 시도해 보세요.",
  comingSoon: "준비 중입니다", comingSoonDesc: "연결된 컨트롤 서버가 아직 이 기능을 지원하지 않습니다. 서버를 업데이트하면 자동으로 활성화됩니다.",
  skipToContent: "본문으로 건너뛰기", apiUnreachable: "서버 연결 끊김", userMenu: "사용자 메뉴", language: "언어", theme: "테마",
  themeSystem: "시스템 설정", themeLight: "라이트", themeDark: "다크", expandSidebar: "사이드바 펼치기", collapseSidebar: "사이드바 접기",
  saveAndDeploy: "저장 및 배포", savedDeployed: "저장 및 배포 완료", deletedDeployed: "삭제 및 배포 완료", versionN: "버전 #{n}",
  confirmDelete: "정말 삭제할까요? 변경 사항은 즉시 게이트웨이에 배포됩니다.",
  deleteHostsChecking: "이 항목을 사용하는 프록시 호스트를 확인하는 중입니다…",
  deleteHostsUnavailable: "이 항목을 사용하는 프록시 호스트를 확인하지 못했습니다. 이 창을 닫고 다시 시도하세요.",
  deleteHostsInUse: "삭제하려면 다음 프록시 호스트에서 이 항목을 먼저 해제하세요: {hosts}.",
  // nav
  navGroupOverview: "개요", navGroupTraffic: "트래픽", navGroupSecurity: "보안", navGroupSystem: "시스템",
  navDashboard: "대시보드", navHosts: "프록시 호스트", navRooms: "접속 대기열", navTraffic: "트래픽 관제", navRateLimits: "Rate Limit 정책",
  navAccessLists: "Basic 인증", navCerts: "인증서", navNetwork: "네트워크", navDeploy: "배포 이력", navAudit: "감사 로그",
  navImport: "NPM 가져오기", navAccount: "계정 보안",
  // status pills
  gateway: "게이트웨이", running: "실행 중", stopped: "중지됨", connected: "연결됨", disconnected: "연결 끊김",
  appliedVersion: "적용 버전 #{n}", noVersion: "배포 이력 없음", appliedVersionLabel: "적용 중인 버전",
  dirtyTitle: "저장된 설정이 게이트웨이에 적용되어 있지 않습니다",
  dirtyBanner: "롤백 등으로 현재 적용된 설정과 저장된 설정이 다릅니다. 다시 배포하면 저장된 설정이 적용됩니다.",
  redeploy: "다시 배포", deployed: "배포 완료",
  // auth
  ckServer: "서버", ckHint: "Corvus 관리자 계정으로 로그인하세요.", ckOtherOptions: "기타 옵션",
  ckShowPassword: "비밀번호 표시", ckHidePassword: "비밀번호 숨기기", ckSigningIn: "로그인 중…",
  loginTitle: "로그인", loginSub: "관리자 계정으로 로그인하세요.", login: "로그인", logout: "로그아웃",
  email: "이메일", password: "비밀번호", passwordHint: "10자 이상", setupTitle: "초기 설정", setupLead: "첫 관리자 계정을 만들어 Corvus를 시작합니다.",
  setupToken: "설정 토큰", setupTokenHint: "corvus 컨테이너 로그에서 확인하세요 (docker compose logs corvus).", createAdmin: "관리자 만들기",
  mfaTitle: "2단계 인증", mfaSub: "인증 앱에 표시된 6자리 코드를 입력하세요.", mfaRecoverySub: "저장해 둔 복구 코드 중 하나를 입력하세요.",
  recoveryCode: "복구 코드", verify: "확인", useRecovery: "복구 코드로 로그인", useAuthenticator: "인증 앱 코드로 로그인",
  brandHeadline: "트래픽을 지키고, 보내고, 지켜봅니다.", brandSub: "프록시·TLS 관리부터 실시간 트래픽 관제, 접속 제한, 접속 대기열까지 하나의 게이트웨이에서 운영하세요.",
  valueTrafficTitle: "실시간 트래픽 관제", valueTrafficDesc: "요청·오류·지연을 초 단위로 보고, 이상 징후를 즉시 확인합니다.",
  valueRoomTitle: "접속 대기열", valueRoomDesc: "순간 트래픽이 몰려도 서비스는 정원 안에서 안정적으로 유지됩니다.",
  valueSecTitle: "엔터프라이즈급 보안", valueSecDesc: "보안 규칙, Rate Limit, 자동 인증서 갱신, 모든 변경의 감사 기록.",
  brandFoot: "Corvus · Open-source reverse proxy gateway",
  // dashboard
  dashboardDesc: "게이트웨이 상태와 트래픽을 한눈에 확인합니다.", liveUpdating: "실시간 갱신 중",
  kpiRps: "초당 요청", kpiRequests: "요청 수", kpiErrorRate: "오류율", kpiP95: "p95 지연", kpiBlocked: "차단", kpiWaiting: "대기 인원",
  uniqueIps: "고유 IP", blockedHint: "Rate Limit·공격 경로", waitingHint: "모든 접속 대기열의 대기 인원 합계", enabledOfTotal: "사용 중 / 전체",
  expiringN: "만료 임박 {n}건", allHealthy: "모두 정상",
  liveTraffic: "실시간 트래픽", liveTrafficDesc: "상태 코드별 요청 수", perStep: "{s}초 단위", noTrafficYet: "아직 수집된 트래픽이 없습니다",
  noTrafficYetDesc: "프록시 호스트로 요청이 들어오면 이곳에 표시됩니다.",
  liveRooms: "접속 대기열 현황", activeLabel: "입장", waitingLabel: "대기", capacityLabel: "정원", occupancy: "점유", liveUnavailable: "실시간 상태를 조회할 수 없습니다 (캐시 DB 확인)",
  noRooms: "접속 대기열이 없습니다", noRoomsDesc: "접속 대기열을 만들면 현황이 여기에 표시됩니다.",
  systemHealth: "시스템 상태", controlPlane: "컨트롤 서버",
  redisDown: "캐시 DB에 연결할 수 없습니다. 접속 대기열은 각 접속 대기열의 장애 정책(fail-open/closed)에 따라 동작합니다.",
  redisNoScripts: "스크립트 실행 불가", redisScriptingDown: "캐시 DB가 연결은 되지만 접속 대기열 스크립트(Lua)를 실행하지 못해 접속 대기열이 대기시키지 않습니다. fail-open 대기열은 모든 방문자를 들여보내고 fail-closed 대기열은 모두 거부합니다. 내장 캐시 DB라면 Corvus를 업그레이드하고, 외부 캐시 DB라면 해당 서버에서 Lua 스크립팅을 켜세요.",
  logDropsNote: "최근 1시간 동안 접근 로그 {n}건이 corvus-control에 전달되지 못했습니다. 그 요청의 보안 이벤트(공격 탐지, 로그인 실패)는 자동 차단과 알림에 집계되지 않았습니다.",
  cacheDb: "캐시 DB",
  recentActivity: "최근 활동", noActivity: "활동 기록이 없습니다", expiringCerts: "만료 임박 인증서", noExpiring: "만료가 임박한 인증서가 없습니다",
  noExpiringDesc: "30일 이내 만료되는 인증서가 있으면 알려드립니다.", daysLeft: "{n}일 남음", expired: "만료됨", manageCerts: "인증서 관리",
  // hosts
  hostsDesc: "도메인별로 업스트림 서버, TLS, 보호 정책을 설정합니다. 저장하면 즉시 게이트웨이에 배포됩니다.",
  addHost: "프록시 호스트 추가", editHost: "프록시 호스트 편집", hostSheetDesc: "도메인과 전달 대상, 보안 옵션을 설정합니다.",
  searchHosts: "도메인 또는 대상 검색", noHosts: "프록시 호스트가 없습니다", noHostsDesc: "첫 호스트를 추가해 도메인 트래픽을 업스트림으로 전달하세요.",
  domains: "도메인", domainsHint: "Enter 또는 쉼표로 추가합니다. 와일드카드(*.example.com)도 사용할 수 있습니다.", forwardTo: "전달 대상", protection: "보호·기능",
  noTls: "TLS 없음", copyDomain: "도메인 복사", hostEnabled: "호스트를 사용 설정했습니다", hostDisabled: "호스트를 사용 중지했습니다",
  deleteHostTitle: "프록시 호스트 삭제", secDomains: "도메인", secForward: "전달 대상", scheme: "프로토콜", forwardHost: "호스트 / IP", forwardPort: "포트",
  websocket: "WebSocket 지원", websocketDesc: "Upgrade 헤더를 전달해 WebSocket·SSE 연결을 허용합니다.",
  secTls: "TLS", certificate: "인증서", noneHttpOnly: "없음 (HTTP만)", noCertsHint: "인증서 메뉴에서 업로드하거나 발급하세요.",
  sslForced: "HTTPS로 강제 이동", sslForcedDesc: "HTTP 요청을 HTTPS로 리다이렉트합니다. 인증서가 필요합니다.", http2Desc: "HTTPS 연결에서 HTTP/2를 사용합니다.",
  secClientIp: "클라이언트 IP", clientIpDesc: "Rate Limit·접근 목록·로그에 사용할 실제 클라이언트 IP를 어디서 가져올지 정합니다.",
  ipDirect: "직접 연결", ipTrusted: "신뢰 프록시", ipDirectDesc: "게이트웨이에 연결한 상대의 IP를 그대로 사용합니다.",
  ipCloudflareDesc: "Cloudflare 공식 IP 대역에서 온 요청만 CF-Connecting-IP 헤더를 신뢰합니다.",
  ipTrustedDesc: "네트워크 메뉴에 등록한 신뢰 프록시에서 온 요청만 지정한 헤더(예: X-Forwarded-For)를 신뢰합니다.",
  trustedProxiesShort: "신뢰 프록시", exploitShort: "공격 차단",
  secProtection: "보호", rateLimitPolicy: "Rate Limit 정책", noneUnlimited: "없음 (제한 없음)", accessList: "Basic 인증", nonePublic: "없음 (인증 안 함)",
  blockExploits: "알려진 공격 경로 차단", blockExploitsDesc: "SQL 인젝션·경로 순회·스캐너 패턴 등 알려진 공격성 요청을 차단합니다.",
  basicAuthProtect: "비밀번호 보호", basicAuthProtectDesc: "사이트에 접속할 때 아이디·비밀번호를 묻습니다(HTTP Basic 인증). 자체 로그인이 없는 내부 도구나 스테이징 사이트에 적합합니다. 특정 IP만 비밀번호 없이 들어오게 하려면 보안 규칙의 허용 동작에서 \"Basic 인증도 건너뛰기\"를 쓰세요.", basicAuthBadge: "비밀번호 보호",
  bodyInspection: "요청 본문 검사", bodyInspectionDesc: "요청 헤더·쿠키와 JSON·폼·multipart·XML 요청 본문에서 알려진 공격 페이로드(Log4Shell, React2Shell, PHP 객체 주입, 프로토타입 오염 등)를 검사합니다. 업로드 파일은 앞부분만 일부 시그니처로 검사하며, 허용 규칙에 해당하는 요청은 건너뜁니다.", bodyOff: "끄기", bodyLog: "기록만", bodyBlock: "차단", bodyMaxKb: "검사 크기 한도(KiB)", bodyMaxKbHint: "이보다 큰 본문은 검사하지 않습니다. 차단 모드에서는 아래 설정에 따라 거부하거나 통과시키고, 기록만 모드에서는 통과시키고 \"미검사\"로 기록합니다.", bodyEventPrefix: "본문 검사",
  secWaitroom: "접속 대기열", waitroom: "접속 대기열", noneNoWaiting: "사용 안 함", waitroomPath: "접속 대기열 적용 경로",
  waitroomPathHint: "이 경로 아래 모든 요청(페이지·이미지·API)이 입장권을 요구합니다.",
  secAdvanced: "고급", advanced: "고급 nginx 설정", advancedHint: "server 블록 안에 그대로 삽입됩니다. `location / {}`를 정의하면 기본 location을 대체합니다. 호스트의 Rate Limit, 비밀번호 보호, 접속 대기열은 여기서 정의한 location에도 적용됩니다.",
  hostEnabledDesc: "끄면 설정은 보존되지만 게이트웨이에서 제외됩니다.",
  // rooms
  roomsDesc: "순간적으로 트래픽이 몰릴 때 정원만큼만 입장시키고 나머지는 순서대로 대기시킵니다.",
  addRoom: "접속 대기열 추가", editRoom: "접속 대기열 편집", viewRoom: "접속 대기열 보기", roomSheetDesc: "정원과 입장 속도, 만료 시간을 설정합니다.", noRoomsDescLong: "접속 대기열을 만든 뒤 프록시 호스트에 연결하면 이벤트·세일 트래픽을 안전하게 받을 수 있습니다.",
  roomActive: "운영 중", roomReleasedBadge: "긴급 해제됨", roomEnabled: "접속 대기열을 다시 켰습니다", roomReleased: "접속 대기열을 해제했습니다. 모든 요청이 대기 없이 통과합니다",
  noAttachedHosts: "연결된 호스트 없음", secBasic: "기본", roomName: "이름", roomNameHint: "영문 소문자·숫자·하이픈. 만든 뒤에는 바꿀 수 없습니다.",
  roomNameImmutable: "이름은 만든 뒤 바꿀 수 없습니다.", roomDisabledNote: "끄면 대기 없이 모두 통과합니다 (긴급 해제).",
  secCapacity: "정원과 입장 속도", secCapacityDesc: "동시에 입장할 수 있는 사람 수와 초당 신규 입장 속도입니다.",
  capacity: "최대 동시 입장자 수", unitPeople: "명", admitRate: "초당 입장 제한", admitRateHint: "0이면 정원이 빌 때마다 즉시 입장시킵니다.", unitPerSec: "명/초", unitSec: "초",
  secTiming: "만료 시간", secTimingDesc: "시간 값이 너무 짧으면 정상 사용자가 대기열에서 이탈될 수 있습니다.",
  activeTTL: "무활동 만료", activeTTLHint: "이 시간 동안 활동이 없으면 입장 자리를 반납합니다.",
  refresh: "입장권 재확인 주기", refreshHint: "최대 {n}초 (무활동 만료의 절반 이하)", refreshTooHigh: "무활동 만료의 절반 이하여야 합니다.",
  grantTTL: "입장 차례 유효 시간", grantTTLHint: "차례가 된 사용자가 이 시간 안에 입장해야 합니다.",
  queueTTL: "대기 이탈 판정", queueTTLHint: "대기 중 이 시간 동안 응답이 없으면 대기열에서 제외합니다.",
  secFailure: "장애 대응", failMode: "캐시 DB 장애 시", failOpenShort: "모두 통과", failClosedShort: "접속 차단", failOpenBadge: "장애 시 통과", failClosedBadge: "장애 시 차단",
  failOpenDesc: "fail-open: 캐시 DB에 연결할 수 없으면 접속 대기열을 건너뛰고 모든 요청을 통과시킵니다. 서비스 가용성을 우선합니다.",
  failClosedDesc: "fail-closed: 캐시 DB에 연결할 수 없으면 신규 접속을 차단합니다. 정원 초과 방지를 우선하지만 장애 시 서비스가 막힐 수 있습니다.",
  secAbuse: "남용 방지", secAbuseDesc: "봇이 대기열을 채우거나 입장권을 돌려 쓰는 것을 막습니다.",
  maxQueue: "최대 대기 인원", maxQueueHint: "이 인원을 넘으면 새 방문자에게 '잠시 후 다시' 안내 (0 = 제한 없음)",
  maxNewPerIp: "IP당 대기열 진입", maxNewPerIpHint: "한 IP에서 1분에 새로 줄 설 수 있는 횟수 (0 = 제한 없음)", unitPerMin: "회/분",
  bindIp: "입장권을 접속 네트워크에 묶기", bindIpDesc: "입장권을 같은 네트워크(IPv4 /24, IPv6 /48)에서만 쓸 수 있게 해 공유를 막습니다. 이동 중 네트워크가 바뀌면 다시 줄을 서야 합니다.",
  turnOn: "다시 켜기", previewWaitPage: "대기 화면 미리보기", emergencyOff: "긴급 해제", emergencyOffTitle: "접속 대기열을 긴급 해제할까요?",
  emergencyOffDesc: "해제하면 모든 방문자가 대기 없이 곧바로 통과합니다. 트래픽이 급증하면 업스트림에 부하가 몰릴 수 있습니다.", deleteRoomTitle: "접속 대기열 삭제",
  // rate limits
  rateLimitsDesc: "IP별 초당 요청 수와 동시 연결 수를 제한해 과도한 요청으로부터 업스트림을 보호합니다.",
  addRateLimit: "정책 추가", editRateLimit: "정책 편집", viewRateLimit: "정책 보기", viewStream: "스트림 보기", viewRedirect: "리디렉션 보기", rateLimitSheetDesc: "임계값을 넘는 요청에 반환할 상태 코드와 예외 대역을 설정합니다.",
  noRateLimits: "Rate Limit 정책이 없습니다", searchRateLimits: "정책 이름 검색", noRateLimitsDesc: "정책을 만든 뒤 프록시 호스트에 연결하세요. 처음에는 관찰 모드로 영향을 확인할 수 있습니다.",
  rpsLimit: "초당 요청 수", burst: "버스트", maxConn: "동시 연결", mode: "모드", dryRunBadge: "관찰 모드", enforcing: "차단 · {code}", exemptN: "예외 대역 {n}건",
  deleteRateLimitTitle: "정책 삭제",
  rlRate: "허용 요청 수", rlRateHint: "IP당 평균 허용 속도. 로그인처럼 느린 한도는 분당으로 정하세요.", rlUnit: "단위", rlPerSecond: "초당", rlPerMinute: "분당",
  rlBurstMode: "버스트 처리", rlBurstNoDelay: "바로 처리", rlBurstDelay: "속도에 맞춰 늦춤",
  rlBurstNoDelayHint: "버스트 안의 요청을 기다리지 않고 바로 처리하고, 버스트를 넘으면 거부합니다.",
  rlBurstDelayHint: "버스트 안의 요청을 허용 속도에 맞춰 늦춰서 처리합니다. 버스트를 넘으면 거부합니다.",
  rlDelay: "바로 처리할 요청 수", rlDelayHint: "버스트 중 이 수만큼은 늦추지 않고 처리합니다(0이면 모두 늦춤).",
  rlPaths: "경로별 Rate Limit", rlPathsDesc: "이 경로로 시작하는 요청에 정책을 하나 더 적용합니다(대소문자 구분 없음). 위의 호스트 정책도 함께 적용됩니다. 한 호스트에 쓰는 정책들은 상태 코드와 관찰 모드가 같아야 합니다.",
  rlPath: "경로", rlChoosePolicy: "정책 선택", rlAddPath: "경로 추가", rlRemovePath: "{path} 경로 Rate Limit 삭제",
  uaCookieDomain: "다른 호스트와 통과 공유(선택)", uaCookieDomainHint: "이 호스트의 모든 도메인 이름의 상위 도메인입니다(예: example.com). 여기서 통과한 방문자는 같은 설정을 쓰는 다른 호스트에서 다시 챌린지를 받지 않습니다. 비워 두면 이 호스트에서만 통과가 유지됩니다.",
  actSkip: "검사 건너뛰기", skipNone: "안 함", skipChallenge: "챌린지", skipChallengeDesc: "조건에 맞는 요청에는 공격 대응 모드 챌린지와 챌린지 규칙을 적용하지 않습니다. 챌린지를 풀 수 없는 API 경로나 웹훅에 사용하세요.",
  skipExploits: "공격 패턴 차단", skipExploitsDesc: "패턴에 걸린 요청을 차단하지 않고 탐지로도 기록하지 않습니다.", skipAllPatterns: "모든 패턴", skipSomeCategories: "일부 분류",
  skipBody: "본문 검사", skipBodyDesc: "요청 본문을 검사하지 않거나, 선택한 시그니처로는 검사하지 않습니다.", skipAllBody: "전체", skipSomeSignatures: "일부 시그니처",
  skipSignatures: "시그니처 ID", skipSignaturesHint: "쉼표로 구분합니다(예: react2shell). ID는 본문 탐지 보안 이벤트에서 볼 수 있습니다.",
  skipNote: "조건에 맞는 요청은 여기서 고른 검사만 건너뛰고 다음 규칙으로 넘어갑니다. 차단 목록, 차단 규칙, Rate Limit, 로그인 페이지와 고르지 않은 검사는 그대로 적용됩니다.",
  skipRequired: "건너뛸 검사를 하나 이상 고르세요.", skipBadSignature: "시그니처 ID는 영문 소문자, 숫자, 하이픈으로 이루어집니다.",
  secThreshold: "임계값", secThresholdDesc: "IP 하나가 넘을 수 없는 한도입니다.", rpsHint: "IP당 평균 허용 속도", burstHint: "순간적으로 허용하는 추가 요청 수",
  maxConnPerIp: "IP당 동시 연결", maxConnHint: "0이면 사용하지 않습니다.", statusCode: "차단 시 상태 코드", statusCodeHint: "보통 429",
  secMode: "동작", dryRun: "관찰 모드 (차단하지 않고 기록만)", dryRunDesc: "실제로 막지 않고, 막혔을 요청만 트래픽 관제에 기록합니다.",
  dryRunNote: "정책 도입 전 영향 범위를 확인하는 용도입니다. 충분히 관찰한 뒤 끄면 실제로 차단합니다.",
  secExempt: "예외 대역", secExemptDesc: "이 대역의 IP는 제한을 받지 않습니다 (사내망, 모니터링 서버 등).", exemptCidrs: "예외 CIDR",
  // access lists
  accessListsDesc: "브라우저 로그인 창(Basic 인증)으로 접근할 수 있는 사용자를 관리합니다. 프록시 호스트에 연결해 사용합니다.",
  addAccessList: "인증 목록 추가", editAccessList: "인증 목록 편집", accessListSheetDesc: "Basic 인증 사용자와 비밀번호를 설정합니다.",
  noAccessLists: "Basic 인증 목록이 없습니다", noAccessListsDesc: "스테이징 사이트나 내부 도구에 간단한 로그인 보호를 걸 때 사용합니다.",
  satisfy: "조건 충족 방식", satisfyAny: "하나라도 충족", satisfyAll: "모두 충족", allow: "허용", deny: "차단",
  satisfyAnyDesc: "IP 규칙 또는 Basic 인증 중 하나만 통과하면 접근할 수 있습니다.", satisfyAllDesc: "IP 규칙과 Basic 인증을 모두 통과해야 접근할 수 있습니다.",
  deleteAccessListTitle: "인증 목록 삭제", secIpRules: "IP 규칙", secIpRulesDesc: "위에서부터 순서대로 평가합니다. 'all'은 모든 IP를 뜻합니다.",
  allowHint: "예: 192.168.0.0/16, 203.0.113.7", denyHint: "보통 마지막에 all을 두어 나머지를 차단합니다.",
  basicAuthUsers: "Basic 인증 사용자", basicAuthDesc: "사용자를 추가하면 브라우저 로그인 창으로 인증합니다.", username: "사용자명", keepPassword: "비워 두면 기존 비밀번호 유지",
  addUser: "사용자 추가", basicAuthWarn: "'모두 충족'에서 허용 IP가 비어 있으면 아무도 접근할 수 없습니다.",
  // certificates
  certsDesc: "TLS 인증서를 업로드하거나 Let's Encrypt(ACME)로 자동 발급·갱신합니다.", uploadCert: "인증서 업로드", issueAcme: "ACME 발급",
  noCerts: "인증서가 없습니다", searchCerts: "이름 또는 도메인 검색", noCertsDesc: "인증서를 업로드하거나 Let's Encrypt로 무료 발급받으세요.", expires: "만료일", autoRenew: "자동 갱신",
  selfSigned: "자체 서명", custom: "업로드", certValid: "정상", certPending: "발급 중", certError: "오류", expiringSoon: "만료 임박",
  renewNow: "지금 갱신", renewStarted: "갱신을 시작했습니다", certDeleted: "인증서를 삭제했습니다", certUploaded: "인증서를 업로드했습니다",
  deleteCertTitle: "인증서 삭제", deleteCertUnused: "이 인증서를 사용하는 프록시 호스트, 리디렉션 호스트 또는 스트림이 없습니다.", deleteCertChecking: "이 인증서를 사용하는 호스트와 스트림을 확인하는 중입니다…",
  deleteCertUnavailable: "이 인증서를 사용하는 호스트와 스트림을 확인하지 못했습니다. 이 창을 닫고 다시 시도하세요.", deleteCertInUse: "삭제하려면 다음 호스트와 스트림에서 이 인증서를 먼저 해제하세요: {items}.", uploadCertDesc: "PEM 형식의 인증서(체인 포함)와 개인키를 입력합니다.",
  secPem: "PEM", certPem: "인증서 (PEM, 체인 포함)", keyPem: "개인키 (PEM)", keyPemHint: "저장 후에는 다시 표시되지 않습니다.",
  acmeWizardTitle: "ACME 인증서 발급", acmeWizardDesc: "Let's Encrypt에서 무료 인증서를 발급받고 만료 전에 자동으로 갱신합니다.",
  acmeStepDomains: "도메인", acmeStepChallenge: "검증 방식", acmeStepReview: "확인", acmeDomainsHint: "발급할 도메인을 모두 입력하세요. 와일드카드는 DNS-01만 가능합니다.",
  acmeEmail: "알림 이메일", acmeEmailHint: "만료·갱신 실패 알림을 받을 주소입니다.", acmeChallengeDesc: "도메인 소유를 증명하는 방법을 선택하세요.",
  http01Desc: "80 포트로 들어오는 검증 요청에 응답합니다. 도메인이 이 서버를 가리키고 있어야 합니다.",
  dns01Title: "DNS-01", dns01Desc: "DNS 업체(Cloudflare, DigitalOcean, Hetzner 등)에 TXT 레코드를 만듭니다. 와일드카드 인증서나 외부에서 접속할 수 없는 서버에 적합합니다.",
  wildcardNeedsDns: "와일드카드 도메인은 DNS-01로만 발급할 수 있습니다.", cfApiToken: "Cloudflare API 토큰", cfApiTokenHint: "Zone:DNS:Edit 권한이 필요합니다. 인증서 갱신에 사용되며 외부로 표시되지 않습니다.",
  acmeStaging: "테스트 환경(staging) 사용", acmeStagingDesc: "발급 한도에 영향을 주지 않는 테스트용입니다. 발급된 인증서는 브라우저에서 신뢰되지 않습니다.", acmeEnvStaging: "테스트", acmeEnvProduction: "운영",
  acmeReviewDesc: "입력한 내용으로 발급을 시작합니다.", acmeAsyncNote: "발급은 비동기로 진행됩니다. 목록에서 '발급 중' 상태가 '정상'으로 바뀔 때까지 몇 분 걸릴 수 있습니다.",
  http01Precheck: "발급 전 확인: 도메인 DNS가 이 서버를 가리키고, 80 포트가 외부에서 열려 있어야 합니다.", issueNow: "발급 시작", acmeStarted: "인증서 발급을 시작했습니다",
  // network
  networkDesc: "게이트웨이 앞단에 프록시나 CDN이 있을 때 실제 클라이언트 IP를 올바르게 식별하도록 설정합니다.",
  trustedProxies: "신뢰 프록시", trustedProxiesDesc: "이 대역에서 온 요청의 전달 헤더만 신뢰합니다.", trustedProxyCidrs: "신뢰 프록시 CIDR",
  trustedProxyHint: "로드밸런서·상위 프록시의 IP 대역을 입력하세요.", realIpHeader: "실제 IP 헤더", realIpHeaderHint: "신뢰 프록시가 클라이언트 IP를 담아 보내는 헤더입니다.",
  maskIps: "로그에서 IP 마스킹", maskIpsDesc: "트래픽 로그와 내보내기에서 IPv4 주소는 마지막 구간을 가리고, IPv6 주소는 /48 네트워크까지만 표시합니다.",
  newCertOption: "새 인증서 요청 (Let's Encrypt)", certStatusPending: "발급 중", certNone: "없음", dnsChallenge: "DNS 챌린지 사용", dnsChallengeDesc: "DNS TXT 레코드로 도메인을 검증합니다. 와일드카드 도메인에 필요합니다.", dnsChallengeLocked: "와일드카드 도메인이 있어 DNS 챌린지가 필수입니다.",
  dnsProvider: "DNS 공급자", dnsCredentials: "인증 정보", dnsCredentialsHint: "DNS 업체에서 DNS 레코드 편집 권한이 있는 API 토큰을 만든 뒤 예시 값을 바꿔 넣으세요. 필요한 항목은 템플릿의 주석에 적혀 있습니다. 갱신에 사용되며 다시 표시되지 않습니다. 값 대신 file:/run/secrets/<이름>을 입력하면 쓸 때마다 마운트된 시크릿 파일에서 읽어 옵니다.",
  httpChallengeHint: "도메인이 이 서버를 가리키고 80 포트가 외부에서 열려 있어야 합니다.", agreeTos: "Let's Encrypt 이용약관에 동의합니다", autoRenewNote: "발급 후 만료 30일 전에 자동 갱신됩니다. 발급되는 동안은 HTTP로 계속 서비스되며, 완료되면 HTTPS가 자동으로 켜집니다.",
  savedIssuing: "저장 완료 · 인증서 발급 중", sslCol: "SSL", sslLetsEncrypt: "Let's Encrypt", sslCustom: "사용자 인증서", sslNone: "없음",
  customHeader: "직접 입력…", trustedProxyWarn: "신뢰 프록시를 잘못 지정하면 클라이언트가 IP를 위조해 Rate Limit과 접근 목록을 우회할 수 있습니다.",
  cloudflareRealIp: "Cloudflare 실제 IP", cloudflareRealIpDesc: "Cloudflare 공식 IP 대역에서 온 요청만 CF-Connecting-IP를 신뢰합니다.",
  refreshList: "목록 갱신", cfRefreshed: "Cloudflare IP 목록을 갱신했습니다", listSource: "목록 출처", sourceRemote: "Cloudflare 공식 (갱신됨)", sourceBuiltin: "내장 목록",
  lastUpdated: "마지막 갱신", cfNoInfo: "Cloudflare IP 목록 정보를 불러올 수 없습니다.", cfUsageHint: "프록시 호스트의 '클라이언트 IP'를 Cloudflare로 지정하면 이 목록이 사용됩니다.",
  // traffic
  trafficDesc: "요청·오류·지연을 실시간으로 관찰하고 로그를 검색·내보냅니다.", allHosts: "모든 호스트", live: "실시간", tabOverview: "개요", tabLogs: "요청 로그", tabEvents: "이벤트",
  queuedRequests: "대기 처리", queuedHint: "접속 대기열에 새로 줄을 선 방문자", egress: "송신량", requestsByStatus: "상태별 요청", latency: "응답 지연", latencyDesc: "백분위수 (ms)",
  byHost: "호스트별", topPaths: "상위 경로", searchLogs: "경로·IP·유입 출처·UTM 검색", allStatus: "모든 상태", noLogs: "표시할 로그가 없습니다", noLogsDesc: "조건을 바꾸거나 기간을 늘려 보세요.",
  responseTime: "응답 시간", eventType: "이벤트 종류", allEvents: "모든 이벤트", noEvents: "이벤트가 없습니다", noEventsDesc: "차단·오류·대기 이벤트가 발생하면 시간순으로 표시됩니다.",
  evRateLimited: "Rate Limit 차단", evBlockedExploit: "공격 경로 차단", evServerError: "서버 오류 (5xx)", evWaitroomQueue: "접속 대기열 대기 발생", evWaitroomFail: "접속 대기열 장애 정책 적용",
  // deployments
  deployDesc: "설정이 배포될 때마다 버전이 기록됩니다. 생성된 설정을 확인하고 이전 버전으로 되돌릴 수 있습니다.", deployNow: "지금 배포", deployNowDesc: "저장된 설정을 게이트웨이에 새 버전으로 배포합니다.",
  messagePlaceholder: "변경 내용을 간단히 적어 두세요 (선택)", noDeployments: "배포 이력이 없습니다", noDeploymentsDesc: "프록시 호스트를 저장하면 첫 버전이 만들어집니다.",
  deploySystemAuthor: "시스템", statusActive: "적용 중", statusSuperseded: "이전 버전", statusFailed: "실패", noMessage: "메시지 없음", rollbackOf: "#{n}로 롤백", viewFiles: "설정 파일", viewFailure: "실패 원인",
  rollback: "롤백", rollbackTitle: "버전 #{n}(으)로 롤백", confirmRollback: "이 버전의 설정으로 게이트웨이를 되돌립니다. 현재 저장된 설정은 유지되며, 롤백 후 '다시 배포'로 복귀할 수 있습니다.",
  rolledBack: "롤백했습니다", generatedFiles: "생성된 설정 파일", generatedFilesDesc: "이 버전에서 게이트웨이에 적용된 nginx 설정입니다.", deployFailed: "배포 실패",
  deployFailedDesc: "게이트웨이가 생성된 설정을 거부했습니다. 기존 설정은 그대로 유지됩니다.", noOutput: "출력이 없습니다.",
  // audit
  auditDesc: "누가 언제 무엇을 바꿨는지 모든 관리 작업이 기록됩니다.", searchAudit: "작업자·대상·IP 검색", noAudit: "감사 기록이 없습니다", noAuditDesc: "관리 작업이 수행되면 이곳에 기록됩니다.",
  // import
  importDesc: "Nginx Proxy Manager의 데이터 폴더를 읽어 프록시 호스트·리디렉션 호스트·인증서·접근 목록을 가져옵니다. 원본은 변경되지 않습니다.",
  npmDb: "NPM 데이터베이스", npmDbSqlite: "SQLite (기본)", npmDbMysql: "MySQL / MariaDB", npmDbHost: "호스트", npmDbHostHint: "Corvus가 NPM 데이터베이스에 접속할 수 있어야 합니다. 예: Corvus를 NPM의 Docker 네트워크에 연결하고 서비스 이름(db)을 입력하세요.", npmDbPort: "포트", npmDbName: "데이터베이스", npmDbUser: "사용자", npmDbPassword: "비밀번호", npmDbPasswordHint: "이번 가져오기에만 사용되며 저장되지 않습니다. 인증서 파일은 마운트한 NPM 볼륨에서 읽습니다.",
  npmPath: "NPM 데이터 경로", npmPathHint: "컨테이너에 읽기 전용으로 마운트한 NPM /data 경로입니다.", preview: "미리보기",
  importEmptyTitle: "가져올 경로를 입력하세요", importEmptyDesc: "미리보기에서 충돌 여부를 확인한 뒤 원하는 항목만 선택해 가져올 수 있습니다.", importNothing: "가져올 항목이 없습니다.",
  conflict: "충돌", importable: "가져올 수 있음", warningOne: "경고 1건", warningsN: "경고 {n}건", importSelected: "{n}개 항목 선택됨", importNow: "선택 항목 가져오기",
  importDone: "가져오기 완료", importDoneDesc: "가져온 항목은 즉시 게이트웨이에 배포되었습니다.", skippedN: "건너뜀 {n}건",
  // account
  accountDesc: "비밀번호와 2단계 인증으로 관리자 계정을 보호합니다.", role: "권한", lastLogin: "마지막 로그인",
  changePassword: "비밀번호 변경", changePasswordDesc: "주기적으로 변경하고 다른 서비스와 같은 비밀번호를 쓰지 마세요.", currentPassword: "현재 비밀번호", newPassword: "새 비밀번호",
  confirmPassword: "새 비밀번호 확인", passwordMismatch: "비밀번호가 일치하지 않습니다.", passwordChanged: "비밀번호를 변경했습니다",
  passwordChangeNote: "변경하면 다른 기기의 세션은 로그아웃됩니다.",
  mfaCardTitle: "2단계 인증 (TOTP)", mfaCardDesc: "Google Authenticator, 1Password 등 인증 앱을 사용합니다.", mfaOnTitle: "2단계 인증이 켜져 있습니다",
  mfaOnDesc: "로그인할 때 비밀번호와 함께 인증 앱의 6자리 코드를 입력합니다.", mfaOffTitle: "2단계 인증이 꺼져 있습니다", mfaOffDesc: "비밀번호가 유출되어도 계정을 지킬 수 있도록 켜 두기를 권장합니다.",
  mfaEnable: "2단계 인증 설정", mfaDisable: "2단계 인증 끄기", mfaDisableDesc: "비밀번호와 인증 앱 코드(또는 복구 코드)로 본인을 확인합니다.", mfaDisabled: "2단계 인증을 껐습니다",
  mfaSetupTitle: "2단계 인증 설정", mfaSetupDesc: "인증 앱으로 QR 코드를 스캔한 뒤 표시되는 코드를 입력하세요.", mfaStep1: "인증 앱에서 QR 코드를 스캔하세요",
  mfaManualKey: "스캔이 안 되면 키를 직접 입력", mfaStep2: "앱에 표시된 6자리 코드를 입력하세요", verifyAndEnable: "확인 후 켜기",
  mfaRecoveryTitle: "복구 코드를 저장하세요", mfaRecoveryDesc: "인증 앱을 쓸 수 없을 때 사용할 일회용 코드입니다.", mfaRecoveryWarnTitle: "이 화면에서만 확인할 수 있습니다",
  mfaRecoveryWarn: "코드를 안전한 곳(비밀번호 관리자 등)에 보관하세요. 창을 닫으면 다시 볼 수 없고, 각 코드는 한 번만 사용할 수 있습니다.", mfaSavedCodes: "저장했습니다",
  mfaCodeOrRecovery: "인증 코드 또는 복구 코드",
  ...koAlerts,
  ...koUsers,
  ...koSecurity,
  ...koBans,
  ...koTokens,
  ...koRedirects,
  ...koStreams,
  ...koNotes,
  ...koCrash,
  ...koConnCheck,
  ...koProxyProtocol,
  ...koUpdate,
  ...koHeaders,
  ...koLocations,
  ...koStaticPage,
  ...koLimits,
  ...koCertReplace,
  ...koDnsCreds,
  ...koListFeeds,
  ...koSso,
  ...koHints,
  ...koRetention,
  ...koTemplates,
  ...koBackup,
  ...koPages,
  ...koConsoleHost,
  ...koChallenge,
  ...koUnderAttack,
  ...koBots,
  ...koHttp3,
  ...koBehaviour,
  ...koExceptions,
  ...koSignin,
  ...koBackendTls,
  ...koInspection,
  ...koSigninSec,
  ...koConsole,
  ...koA11y,
} as const;

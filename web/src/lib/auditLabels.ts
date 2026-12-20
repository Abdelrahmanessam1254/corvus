import type { Lang } from "../i18n";

export const areaLabels: Partial<Record<Lang, Record<string, string>>> = {
  ko: {
    ban: "IP 차단", autoban: "자동 차단", sso: "SSO",
    proxy_host: "프록시 호스트", redirection_host: "리디렉션 호스트", stream: "스트림", waitroom: "접속 대기열", certificate: "인증서", dns_credential: "DNS 인증 정보", deploy: "배포", auth: "인증", setup: "초기 설정",
    rate_limit: "Rate Limit", access_list: "Basic 인증", security_rule: "보안 규칙", ip_list: "IP 목록", geoip: "국가 DB", settings: "설정", network: "네트워크", import: "가져오기", mfa: "MFA", user: "계정", token: "API 토큰", alert_channel: "알림 채널", alert_rules: "알림 규칙", backup: "백업", managed_rules: "관리형 규칙", page: "페이지", retention: "데이터 보존", unknown_hosts: "알 수 없는 호스트", bots: "검증된 봇",
    traffic: "트래픽", under_attack: "공격 대응 모드", signin_user: "로그인 사용자", signin_group: "로그인 사용자 그룹", exception: "보안 예외", scenario: "행동 시나리오",
  },
  en: {
    ban: "IP ban", autoban: "Auto ban", sso: "SSO",
    proxy_host: "Proxy host", redirection_host: "Redirection host", stream: "Stream", waitroom: "Access queue", certificate: "Certificate", dns_credential: "DNS credential", deploy: "Deployment", auth: "Auth", setup: "Setup",
    rate_limit: "Rate limit", access_list: "Basic auth", security_rule: "Security rule", ip_list: "IP list", geoip: "Country DB", settings: "Settings", network: "Network", import: "Import", mfa: "MFA", user: "Account", token: "API token", alert_channel: "Alert channel", alert_rules: "Alert rules", backup: "Backup", managed_rules: "Managed rules", page: "Page", retention: "Data retention", unknown_hosts: "Unknown hosts", bots: "Verified bots",
    traffic: "Traffic", under_attack: "Under attack mode", signin_user: "Sign-in user", signin_group: "Sign-in group", exception: "Security exception", scenario: "Behaviour scenario",
  },
};

export const verbLabels: Partial<Record<Lang, Record<string, string>>> = {
  ko: {
    create: "생성", update: "수정", delete: "삭제", upload: "업로드", apply: "적용", rollback: "롤백", login: "로그인", logout: "로그아웃",
    login_failed: "로그인 실패", password_changed: "비밀번호 변경", admin_created: "관리자 생성", renew: "갱신", issue: "발급",
    enable: "활성화", disable: "비활성화", refresh: "새로고침", mfa_enabled: "MFA 활성화", mfa_disabled: "MFA 비활성화", acme: "ACME 발급", reorder: "순서 변경", auto: "(자동)", test: "테스트", reset: "초기화", restore_upload: "복원 파일 업로드", restore_confirm: "복원 확정", restore_discard: "복원 취소", restore_rejected: "복원 거부",
    forbidden: "권한 없음", login_locked: "로그인 잠김", mfa_failed: "MFA 실패", mfa_setup_started: "MFA 설정 시작", mfa_disable_failed: "MFA 해제 실패",
    password_change_failed: "비밀번호 변경 실패", sso_login: "SSO 로그인", sso_failed: "SSO 로그인 실패", download: "다운로드", permanent: "영구 차단",
    acme_requested: "ACME 발급 요청", acme_renew: "ACME 갱신", replace: "교체", files_viewed: "설정 파일 조회", npm: "NPM에서 가져오기", check: "업데이트 확인",
    cloudflare_refresh: "Cloudflare IP 갱신", log_download: "로그 다운로드", logs_viewed: "로그 조회", activate: "켜짐", deactivate: "꺼짐",
    mfa_reset: "MFA 초기화", password_reset: "비밀번호 재설정", sso_unlinked: "SSO 연결 해제", reset_local: "서버에서 비밀번호 재설정", end_sessions: "로그인 끊기", reset_mfa: "2단계 인증 초기화",
    totp_enrolled: "2단계 인증 등록", recovery_code_used: "복구 코드로 로그인", enroll_code: "등록 코드 발급",
  },
  en: {
    create: "created", update: "updated", delete: "deleted", upload: "uploaded", apply: "applied", rollback: "rolled back", login: "signed in", logout: "signed out",
    login_failed: "sign-in failed", password_changed: "password changed", admin_created: "admin created", renew: "renewed", issue: "issued",
    enable: "enabled", disable: "disabled", refresh: "refreshed", mfa_enabled: "MFA enabled", mfa_disabled: "MFA disabled", acme: "ACME issued", reorder: "reordered", auto: "(automatic)", test: "tested", reset: "reset", restore_upload: "restore uploaded", restore_confirm: "restore confirmed", restore_discard: "restore discarded", restore_rejected: "restore rejected",
    forbidden: "access denied", login_locked: "sign-in locked", mfa_failed: "MFA failed", mfa_setup_started: "MFA setup started", mfa_disable_failed: "MFA disable failed",
    password_change_failed: "password change failed", sso_login: "SSO sign-in", sso_failed: "SSO sign-in failed", download: "downloaded", permanent: "made permanent",
    acme_requested: "ACME requested", acme_renew: "ACME renewal", replace: "replaced", files_viewed: "files viewed", npm: "from NPM", check: "update check",
    cloudflare_refresh: "Cloudflare IPs refreshed", log_download: "logs downloaded", logs_viewed: "logs viewed", activate: "turned on", deactivate: "turned off",
    mfa_reset: "MFA reset", password_reset: "password reset", sso_unlinked: "SSO unlinked", reset_local: "password reset on the server", end_sessions: "signed out everywhere", reset_mfa: "two-step reset",
    totp_enrolled: "two-step enrolled", recovery_code_used: "signed in with a recovery code", enroll_code: "enrolment code issued",
  },
};

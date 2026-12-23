<div align="center">

[English](../../README.md) · [한국어](README_ko.md) · [简体中文](README_zh.md) · **日本語** · [Русский](README_ru.md) · [Français](README_fr.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Nederlands](README_nl.md)

<br>

<h1>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../../assets/brand/corvus-logo-dark.svg">
  <img src="../../assets/brand/corvus-logo.svg" alt="Corvus AWPG" width="420">
</picture>
</h1>

**Active Web Protection Gateway**

<a href="https://github.com/corvus-gateway/corvus/releases/latest"><img src="https://img.shields.io/github/v/release/corvus-gateway/corvus?label=version&color=2ea44f&style=for-the-badge" alt="Latest release"></a>
<a href="../../LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg?style=for-the-badge" alt="License: Apache-2.0"></a>
<a href="https://github.com/corvus-gateway/corvus/pkgs/container/gateway"><img src="https://img.shields.io/badge/ghcr.io-corvus--gateway%2Fgateway-24292f.svg?style=for-the-badge&logo=docker&logoColor=white" alt="Container image: ghcr.io/corvus-gateway/gateway"></a>
<a href="https://hub.docker.com/r/corvusgateway/gateway"><img src="https://img.shields.io/badge/docker.io-corvusgateway%2Fgateway-1d63ed.svg?style=for-the-badge&logo=docker&logoColor=white" alt="Container image: docker.io/corvusgateway/gateway"></a>
<a href="https://github.com/corvus-gateway/corvus/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/corvus-gateway/corvus/ci.yml?branch=main&label=CI&style=for-the-badge" alt="CI status"></a>

<img src="https://img.shields.io/badge/OpenResty-1.31-00b140?style=flat-square" alt="OpenResty 1.31">
<img src="https://img.shields.io/badge/Go-1.27-00add8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27">
<img src="https://img.shields.io/badge/React-18-61dafb?style=flat-square&logo=react&logoColor=black" alt="React 18">
<img src="https://img.shields.io/badge/i18n-9_languages-8250df?style=flat-square" alt="Console in 9 languages">
<img src="https://img.shields.io/badge/platform-amd64_|_arm64-555?style=flat-square&logo=docker&logoColor=white" alt="Platforms: amd64 and arm64">
<a href="https://scorecard.dev/viewer/?uri=github.com/corvus-gateway/corvus"><img src="https://api.scorecard.dev/projects/github.com/corvus-gateway/corvus/badge?style=flat-square" alt="OpenSSF Scorecard"></a>
<a href="https://www.bestpractices.dev/projects/16315"><img src="https://www.bestpractices.dev/projects/16315/badge" alt="OpenSSF Best Practices"></a>
<a href="https://corvusgateway.org/docs/reference/hardened/"><img src="https://slsa.dev/images/gh-badge-level3.svg" alt="SLSA Build Level 3"></a>
<a href="https://deepwiki.com/corvus-gateway/corvus"><img src="https://deepwiki.com/badge.svg" alt="Ask DeepWiki"></a>
<a href="https://www.bestpractices.dev/projects/16315/baseline-1"><img src="https://www.bestpractices.dev/projects/16315/baseline" alt="OpenSSF Baseline"></a>

</div>

Corvus は、**Web アプリケーションファイアウォール（WAF）を内蔵した**、無料でオープンソース（Apache-2.0）の
セルフホスト型**リバースプロキシ**です。Nginx Proxy Manager と同じくらい手軽に運用でき、Web コンソールで
ドメイン、フォワーディング、無料の Let's Encrypt SSL を数クリックで設定できます。さらに、通過する
トラフィックを**監視し、保護し、制御**します。既定で有効な攻撃ブロック、IP の自動 BAN、レート制限、
ボットチャレンジ、リアルタイム監視、アクセス集中に備えたアクセスキューを備えています。Docker コンテナ
1 つで動作し、すべての機能が無料で、トラフィックがサードパーティのクラウドに送信されることはありません。
Nginx Proxy Manager、Caddy、Traefik、BunkerWeb、SafeLine などとの[比較](https://corvusgateway.org/docs/compare/)もご覧ください。

<p align="center"><img src="../../assets/demo/corvus-demo.gif" alt="Corvus demo" width="900"></p>
<p align="center"><a href="https://youtu.be/wtd2yBssBUk"><img src="https://img.shields.io/badge/YouTube-FF0000?style=flat-square&logo=youtube&logoColor=white" alt="YouTube"></a> <a href="https://youtu.be/wtd2yBssBUk"><b>2 分の紹介動画を見る（英語）</b></a></p>

- [クイックセットアップ](#クイックセットアップ)
- [ドキュメント](https://corvusgateway.org/docs/)
- [スクリーンショット](#スクリーンショット)

## プロジェクトの目標

小規模なチームでは、TLS 用のリバースプロキシと、チューニングされないままの WAF を別々に運用し、
ローンチや攻撃の際に何が起きているのかも把握できない、という状況によく陥ります。Corvus はこれらを
安全なデフォルト設定とともに 1 つにまとめました。ホストを追加した時点で、ルールを 1 行も書かなくても
基本的な攻撃検知が動作し、高度なオプションはすべて任意です。5 分でインストールでき、トラフィックが
10 倍に膨らんだ日にも信頼できるゲートウェイを目指しています。

Corvus は Nginx Proxy Manager のフォークではありません。既存の NPM 設定を**インポートできる**、
新規実装(OpenResty のデータプレーン、Go のコントロールプレーン、React のコンソール)です。

## 主な機能

**プロキシと TLS**
- ワイルドカード、WebSocket などのアップグレード(例: Headscale)、HTTP/2、HTTPS 強制、カスタム Nginx スニペットに対応したプロキシホスト([gRPC サービス](https://corvusgateway.org/docs/proxy/proxy-hosts/#grpc-services)にも対応)
- プロキシホストごとの HTTP/3(QUIC)、既定ではオフ: 証明書が必要で、TCP 443 と並べて UDP 443 を公開する必要があります([ドキュメント](https://corvusgateway.org/docs/proxy/http3/))
- プロキシホストごとに複数のバックエンド：リクエストをラウンドロビンで分散し、失敗したバックエンドは 30 秒間スキップ（パッシブフェイルオーバー）
- バックエンド不要のページ：プロキシホストで近日公開・メンテナンス・パーキングのページ（または独自の HTML）を任意のステータスで返せます。保護機能はそのまま適用され、カスタムロケーションは転送を続けます（例：メンテナンス中も `/api` は転送）
- ホストとストリームごとに用途を書いておけるメモ（検索可能）
- 接続の確認：保存する前にゲートウェイからホストの転送先をテスト（DNS、ポート、ファイアウォール、TLS）。訪問者が 502/504 を受けた理由もホスト一覧に表示
- HTTPS バックエンド: バックエンドの証明書を検証(新しいホストでは既定で有効)。証明書名の指定と独自の信頼済み CA も設定可能
- カスタムロケーション: パス（例: `/api`）ごとに別のアップストリームへ転送し、ホストの保護をそのまま適用
- リダイレクトホスト: ドメインを別のドメインへ転送(301/302/303/307/308、パスの維持も可能)。TLS と保護機能も同じように適用
- 自動更新される無料の Let's Encrypt 証明書(HTTP-01、または DNS-01: Amazon Route 53, Cloudflare, deSEC, DigitalOcean, DuckDNS, Gandi, GoDaddy, Google Cloud DNS, Hetzner, Namecheap, RFC2136 (BIND9), TransIP、プロバイダーの認証情報は保存して再利用可能)、または独自証明書のアップロード(更新時はそのまま置き換え可能)
- ストリーム: TCP/UDP ポート(データベース、SSH、MQTT、ゲームサーバー)を別のホストへ転送。TCP では TLS 終端と PROXY protocol(受信・送信)も可能
- 未登録のホスト名への応答を選択: 404 ページ、接続の切断、リダイレクト
- Cloudflare、信頼できるプロキシ、PROXY protocol(FRP、HAProxy、ロードバランサー)の背後でも実際のクライアント IP を取得、ホストごとのパスワード保護(任意)
- ホストごとのセキュリティヘッダーのプリセット(基本 / 厳格: nosniff、フレーム・リファラーポリシー、レポート専用 CSP、HttpOnly/SameSite/Secure Cookie フラグ)。アプリがすでに送っているヘッダーは上書きしません
- テキスト応答の圧縮: gzip(既定で有効)、有効にすれば Brotli と Zstandard も使用可能(`CORVUS_COMPRESSION`)、ホストごとのアップロードサイズ上限とアップストリームのタイムアウト
- すべての変更は `openresty -t` で検証され、アトミックに適用され、ロールバックも可能
- 新しい Corvus のリリースが出るとコンソールに表示され、リリースノートを開けます（無効化可能）

**Corvus Sentinel — セキュリティエンジン**
- セキュリティルール: IP、IP リスト、国、パス、クエリ、メソッド、ヘッダー、User-Agent リストで照合し、ブロック・許可・ログ記録・チャレンジ。グローバルまたはホスト単位で適用
- URL から最新の状態に保たれる IP リストと User-Agent リスト(例: Tor の出口ノード、悪質なボットのリスト。プリセット付き)。バックグラウンドで更新され、内容が変わったときだけ再デプロイ
- URL から取得する数百万件規模の大きな IP ブロックリスト(例: 約 400 万アドレスのコミュニティリスト)。アドレス範囲にまとめたコンパクトなファイルをすべてのゲートウェイワーカーで共有するため、小型機器でもメモリ使用量を抑えられます
- 外部サービスを使わないブラウザチャレンジ: JavaScript のプルーフ・オブ・ワーク(難易度を調整可能)または軽量な Cookie チェック。署名付きで IP に紐づいた通過 Cookie を発行
- ホストごとの「攻撃対応モード」: すべての訪問者にチャレンジを課します。手動でオンにするか、1 秒あたりのリクエスト数またはブロックされたリクエストの割合がしきい値を超えている間は自動でオン(オン・オフ時に通知)
- JSON、フォーム、multipart のリクエストボディ検査(ログ記録またはブロック)
- 最新の CVE(React2Shell、wp2shell、PHP-CGI、Vite、n8n …)に対応するワンクリックの**仮想パッチ**
- 署名済みで、かつより新しい場合のみ受け入れるマネージド署名アップデート(改ざん・ダウングレードを防止)
- 繰り返し違反する IP の自動 BAN(段階的な厳格化と除外設定に対応、TCP/UDP ストリームにも適用)。不正な振る舞いに対する即時 BAN も可能(IP とサイトごとの 4xx 応答が多すぎる場合)
- 振る舞いシナリオ: 存在しないパスを次々に要求したり、機密ファイル(`/.env`、`/.git/config` …)を探し回ったりするクライアントを BAN します。最初はシミュレーションで動くため、誰が BAN されるかを先に確認できます([ドキュメント](https://corvusgateway.org/docs/security/behaviour/))
- 確認済みの検索エンジンと監視サービス(Googlebot、Bingbot、UptimeRobot …)は攻撃対応モードを通過し、User-Agent だけを装ったクライアントは記録・チャレンジ・ブロックのいずれかで扱えます([ドキュメント](https://corvusgateway.org/docs/security/bots/))
- 誤検知のためのセキュリティ例外: 選んだホスト・パス・アドレスについて、単一の検知、カテゴリ、チャレンジ、アクセスキューなどをスキップします。理由、有効期限、監査記録が残ります([ドキュメント](https://corvusgateway.org/docs/security/exceptions/))
- リクエストログには、リクエストが拒否された理由が表示されます。それを通す最も狭い例外が提案され、その例外が過去 7 日間に何を変えていたかを事前に確認できます
- ドライランモード付きのレート制限、標準で有効なエクスプロイトパスのブロック
- プロキシホストの前にログインページ: 共有の PIN ひとつ、またはグループ単位のサインインユーザーと任意の 2 段階認証 ([ドキュメント](https://corvusgateway.org/docs/security/login-page/))

**アクセスキュー(Access Queue)**
- 収容上限まで訪問者を入場させ、アクセスが集中した際は残りを公平に待機させます
- 入場レート、fail-open / fail-closed ポリシー、リアルタイムの入場中/待機中の人数、緊急解放
- 9 言語にローカライズされた待機ページ

**監視とアラート**
- リアルタイムのリクエスト数/秒、ステータスコード、p50/p95/p99 レイテンシ、ホスト別・パス別の内訳
- リクエストログの検索と CSV/JSON エクスポート、セキュリティイベント、保持期間とログローテーションを備えた永続的な履歴
- 秘密情報を残さない流入元の記録（リファラーのオリジンと UTM 値のみ）と、GoAccess で訪問者統計を出せる nginx combined 形式のエクスポート
- Slack、Mattermost、Discord、Teams、Telegram、または署名付き Webhook へのアラート通知
- Prometheus `/metrics`、ロードバランサー・keepalived・コンテナのヘルスチェック向けの任意のヘルスリスナー(`/healthz`、`/readyz`)

**管理**
- ロール、MFA(TOTP + リカバリーコード)、OIDC シングルサインオン、API トークン、コマンドラインでの管理者復旧(`reset-admin`)
- 管理コンソールの IP 許可リスト、監査ログ、デプロイ履歴
- 標準は SQLite、PostgreSQL にも対応。ライト/ダークテーマ対応の 9 言語管理コンソール

**デフォルトから堅牢**
- 読み取り専用のルートファイルシステムで Linux ケーパビリティなし、非 root で動作するコンテナ
- 自動生成されたパスワードと最小限の ACL で保護された Redis
- 署名検証済みのソースからビルドした OpenResty
- 秘密情報はファイルで渡すことも可能(Docker や Kubernetes の Secret): データベース URL、Redis パスワード、DNS 認証情報、SSO とアラートのシークレット
- 署名済みイメージ(GHCR と Docker Hub)、SLSA Build Level 3 の来歴証明、再現可能なビルド、署名付きソースアーカイブ([ドキュメント](https://corvusgateway.org/docs/reference/hardened/))

## スクリーンショット

<p align="center">
  <img src="../../assets/screenshots/dashboard.png" alt="Dashboard" width="900">
</p>

| トラフィック監視 | セキュリティルール |
|:---:|:---:|
| <img src="../../assets/screenshots/traffic.png" alt="Traffic monitor"> | <img src="../../assets/screenshots/security-rules.png" alt="Security rules"> |
| **プロキシホスト** | **アクセスキュー** |
| <img src="../../assets/screenshots/proxy-host.png" alt="Proxy host"> | <img src="../../assets/screenshots/access-queues.png" alt="Access queues"> |

## クイックセットアップ

1. Compose プラグイン付きで [Docker をインストール](https://docs.docker.com/engine/install/)します。
2. 次のような `docker-compose.yml` ファイルを作成します。

```yml
services:
  corvus:
    image: 'ghcr.io/corvus-gateway/gateway:latest'
    restart: unless-stopped
    ports:
      - '80:80'
      - '443:443'
      - '443:443/udp'   # HTTP/3
      - '9443:9443'
    volumes:
      - ./data:/data
```

これでインストールは完了です。ゲートウェイ、管理コンソール、アクセス待機列ストアは、この 1 つの
コンテナ内で動作します。オプションについては[ドキュメント](https://corvusgateway.org/docs/)を参照してください。

3. 次のコマンドでスタックを起動します。

```bash
docker compose up -d
```

4. 一度だけ使用するセットアップトークンを確認します。

```bash
docker compose logs corvus | grep setup_token
```

5. `https://<your-server>:9443` で管理コンソールにログインし、トークンを入力して最初の管理者を作成します。
   独自の証明書を設定するまで、コンソールは自己署名証明書を使用します。

> [!TIP]
> ドメインの DNS をサーバーに向け、プロキシホストを追加して、同じフォームで Let's Encrypt 証明書を
> 取得してください。

### アップグレード

```bash
docker compose pull
docker compose up -d
```

`./data` 内の設定、証明書、履歴は保持されます。データベースの変更は起動時に自動的に適用されます。

## ドキュメント

設定、ハードニング済みインストール、転送先ホスト、ストリーム、バックアップ、Nginx Proxy Manager からの移行、
セキュリティルール、アクセス待機列、トラブルシューティングは **[ドキュメント](https://corvusgateway.org/docs/)**(英語・韓国語)で説明しています。

手順を追って学べる韓国語のチュートリアル本が [WikiDocs](https://wikidocs.net/book/22096) にあります。

## パフォーマンス

2026 年 12 月 22 日に、GitHub ホストの `ubuntu-24.04` ランナー(4 vCPU Intel Xeon 6975P-C)で
[ベンチマークワークフロー](../benchmark.md)を使い、コミット `522c6ab` を測定しました。各ゲートウェイは
**2 vCPU** に固定し、wrk とバックエンドは残りの 2 つで実行、keep-alive 接続 64 本、シナリオごとに 20 秒、
3 バイトの応答を返す `GET /` を送っています。すべての行は 1 回の実行から取っています。

| シナリオ | req/s | p50 | p99 | メモリ |
|---|---:|---:|---:|---:|
| nginx 1.28 リバースプロキシ(ベースライン) | 149,976 | 0.41 ms | 1.02 ms | 20 MB |
| Corvus、デフォルトのホスト | 82,961 | 0.69 ms | 2.50 ms | 94 MB |
| Corvus、デフォルトのホスト、ブラウザーのリクエストヘッダーと Cookie | 54,226 | 1.12 ms | 3.12 ms | 95 MB |
| Corvus、エクスプロイトブロック有効(ルールなし) | 79,372 | 0.73 ms | 2.61 ms | 96 MB |
| Corvus、ルール 30 件 + 1,000 CIDR のリスト + エクスプロイトブロック + ヘッダー + レート制限 | 64,729 | 0.91 ms | 2.78 ms | 99 MB |
| Corvus、HTTPS(ECDSA P-256)、keep-alive | 68,348 | 0.85 ms | 2.63 ms | 100 MB |
| Corvus、HTTPS、リクエストごとに新しい TLS ハンドシェイク | 3,788 handshakes/s | 4.05 ms | 12.24 ms | 109 MB |
| Corvus、アクセスキュー(入場済みの訪問者) | 64,094 | 0.92 ms | 2.80 ms | 107 MB |
| Corvus、チャレンジルール(通過 Cookie を持つ訪問者) | 69,761 | 0.84 ms | 2.72 ms | 108 MB |
| Nginx Proxy Manager 2.17、デフォルトのホスト | 14,941 | 1.76 ms | 54.01 ms | 132 MB |
| Nginx Proxy Manager 2.17、Block Common Exploits 有効 | 14,984 | 1.50 ms | 49.81 ms | 135 MB |
| Traefik 3.8、デフォルトのルーター | 29,564 | 1.91 ms | 8.24 ms | 50 MB |
| Traefik 3.8、レート制限 + ヘッダーのミドルウェア(WAF なし) | 28,556 | 2.02 ms | 7.96 ms | 53 MB |
| Traefik 3.8、HTTPS(ECDSA P-256)、keep-alive | 27,934 | 2.02 ms | 7.93 ms | 55 MB |
| Traefik 3.8、HTTPS、リクエストごとに新しい TLS ハンドシェイク | 4,171 handshakes/s | 3.83 ms | 12.97 ms | 54 MB |
| nginx + ModSecurity 3.0.18 + OWASP CRS 4.31.0(PL1)、検知のみ | 2,696 | 25.42 ms | 28.06 ms | 47 MB |
| nginx + ModSecurity 3.0.18 + OWASP CRS 4.31.0(PL1)、ブロック | 2,717 | 23.61 ms | 26.71 ms | 46 MB |
| OpenResty + CrowdSec バウンサー 1.2.5 + ローカル API、判定リストは空 | 89,524 | 0.69 ms | 4.18 ms | 54 MB |

WAF の行は役割で比較したもので、検知範囲の比較ではありません。パラノイアレベル 1 の OWASP CRS は
Corvus 内蔵のエクスプロイトパターンよりはるかに多くの攻撃の種類を扱い、応答も検査します。CrowdSec
バウンサーはクライアントのアドレスだけを確認します。CrowdSec の行は OpenResty とローカル API の
コンテナの合計です。Coraza WAF プラグインを使った Traefik は表に含めていません。64 接続でメモリが
足りなくなったためです([詳細](../benchmark.md#how-the-waf-scenarios-are-set-up))。

デフォルトのホストでは、Corvus は素の nginx のスループットの約 55 % を出します。ブラウザーが送る
ヘッダーと Cookie を付けると約 36 % になります。Corvus はエクスプロイトパターンをすべてのヘッダー値と
Cookie に対して照合しますが、nginx はこれらのヘッダーでは測定していないため(ほかの行は `Host` だけを
送っています)、このようなリクエストでの nginx との差は測定されていません。エクスプロイトブロックだけなら数 %
の低下で、保護機能一式(1,000 CIDR のリストを含むルール 30 件、エクスプロイトブロック、セキュリティ
ヘッダー、レート制限)を有効にすると nginx の約 43 % になります。

同じ実行で Nginx Proxy Manager は nginx の約 10 %(リクエストごとにバックエンドへの接続を新しく開く
ため)、Traefik は約 20 % でした。つまりデフォルト設定の Corvus は、Nginx Proxy Manager の約 5.5 倍、
Traefik の約 2.8 倍のリクエストを処理しました。メモリは Traefik のほうが少なく済みました(50 MB に対し
94 MB)。ModSecurity と CRS を使った nginx は約 2,700 req/s で、エクスプロイトブロックを有効にした
Corvus はその約 30 倍でしたが、検知範囲はずっと狭いものです。CrowdSec バウンサーはクライアントの
アドレスを引くだけなので、Corvus のデフォルトのホストより約 8 % 多くのリクエストを処理しました。

**注意:** GitHub ランナーの 1 種類だけで、負荷生成ツールも同じマシン上で動き、応答もごく小さいため、
各行はリクエストあたりのオーバーヘッドを測っています。nginx より多くの処理をするものにとって最も
不利な条件です。比率は CPU によって変わります。同じ CPU モデルでの 2 回の実行のスループットは約
2 % 以内で一致しました。数値はシナリオやバージョンの比較のためのもので、処理能力を保証するものではありません。
メモリには Corvus のコントロールプレーンと内蔵の Valkey が含まれます。方法と全結果:
[docs/benchmark.md](../benchmark.md)。

## 開発

```bash
npm --prefix web ci && npm --prefix web run build      # admin UI → embedded into the Go binary
go test ./control/...                                   # unit tests
go build -o bin/corvus-control ./control/cmd/corvus-control
CORVUS_GATEWAY=0 CORVUS_ADMIN_TLS=0 CORVUS_DATA_DIR=./tmp bin/corvus-control   # console only, no OpenResty
```

| パス | 内容 |
|---|---|
| `gateway/` | データプレーン: OpenResty + Lua(ルール、ボディ検査、アクセスキュー) |
| `control/` | コントロールプレーン(Go): 設定 DB、設定生成、デプロイ/ロールバック、API |
| `web/` | 管理コンソール(React + Vite + TypeScript) |
| `deploy/` | Dockerfile、検証済み OpenResty ビルド、Compose ファイル、結合テスト |
| `tools/` | 負荷テストおよびルールバンドル署名ツール |

質問、バグ報告、アイデア、コントリビューションについては、[コミュニティ案内](https://corvusgateway.org/docs/community/)と[コントリビューターガイド](https://corvusgateway.org/docs/contributing/)(英語)をご覧ください。

## セキュリティ

脆弱性は非公開でご報告ください。詳細は [SECURITY.md](../../SECURITY.md) をご覧ください。

## AI の利用

Corvus は AI コーディングアシスタントの助けを借りて開発しています。どこにどの程度使っているか、すべての変更をどう検証しているかは [AI-DECLARATION.md](../../AI-DECLARATION.md)（英語）にまとめています。

## ライセンス

[Apache License 2.0](../../LICENSE) © 2026 Jikwang Moon.
IP から国への対応データは [DB-IP](https://db-ip.com)(CC BY 4.0)によるものです。[NOTICE](../../NOTICE) を参照してください。

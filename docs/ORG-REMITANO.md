# Org remitano — quét thật và triage

Ghi lại lần chạy thật read-only đầu tiên của Heimdall lên org `remitano` và tiến độ triage bằng AI agent qua MCP. Assessment của agent là **chưa xác minh**: không đổi `status`/`priority` của finding; muốn ẩn finding thì suppress (có lý do + hạn) trên web UI.

Kế hoạch nâng Ruby < 3 / Rails < 8: [RUBY-RAILS-UPGRADE.md](RUBY-RAILS-UPGRADE.md).

## 1. Cấu hình target

File `heimdall.yaml` (local, gitignored). Không có secret trong tài liệu này.

| Target | Kind | Auth | Ghi chú |
|---|---|---|---|
| `remitano/dax-be` | repo | `dax` (SSH key read-only riêng) | `branches: [develop, staging, "release/*"]`, `max_branches: 3`, `poll: @every 1h` |
| `remitano/remitano` | repo | `ssh` | chỉ default branch (`master`) |
| `remitano/remitano-lite` | repo | `ssh` | chỉ default branch |
| `remitano` | org | `ssh` + `list_auth: gh-list` (token read-only chỉ để list repo) | `filters.exclude: [dax-be, remitano, remitano-lite]` để không trùng với 3 target repo ở trên |

- `exclude` so khớp **đúng tên** (không phải substring): `dax-be-sim`, `remitano-*` vẫn thuộc org target.
- Thêm/bỏ một target repo lẻ thì phải sửa `exclude` tương ứng, nếu không sẽ quét trùng hoặc bỏ sót.
- `max_branches: 3` của dax-be hiện bị lấp bởi `develop`, `release/1.0.10`, `release/1.0.10-temp-build` → `staging` có thể bị cắt (chưa xác minh nhánh có tồn tại không).
- Đề xuất: bật `skip_archived` / `skip_forks` cho org target — nhiều repo là fork bên thứ ba (vd `super-agi`, `mermaid-preview`) hoặc không commit từ 2017–2022, gây nhiễu.

## 2. Lần quét org (run 7, 2026-11-25)

| | |
|---|---|
| Repo quét | 287 |
| Thời gian | ~27 phút (05:27 → 05:54 UTC) |
| Finding mở | CRITICAL 2197 · HIGH 14169 · MEDIUM 15178 · LOW 4594 · UNKNOWN 158 |
| Mirror | bare mirror partial clone (`blob:none`) trong `workspace.dir`; muốn đọc code để triage thì clone nông riêng, không đọc qua mirror (lazy-fetch rất chậm) |

## 3. Quy trình triage

1. Lấy hàng đợi: `triage_queue` (KEV, malicious, CRITICAL trước; một item = một advisory + version, phủ mọi repo dùng version đó).
2. Đọc advisory (`get_finding` → references) để biết **điều kiện khai thác** cụ thể.
3. Clone nông repo qua SSH (`git clone --depth 1 --filter=blob:limit=2m git@github.com:remitano/<repo>.git`) vào scratchpad, không sửa/push gì.
4. Kiểm tra reachability: Go dùng `go list -deps ./...` (với `GOPRIVATE=github.com/remitano/*` + `insteadOf` SSH); Ruby/npm dùng `git grep` theo đúng điều kiện của advisory; xem repo còn hoạt động không (`git log -1`).
5. `submit_assessment` kèm rationale + evidence https; `repo_specific=true` khi kết luận phụ thuộc code của repo đó.

Quyết định: `fix-now` chỉ khi có đường khai thác cụ thể trên service đang chạy; bump rẻ (patch/minor) vẫn ghi khuyến nghị bump dù `not-affected`.

## 4. Kết quả theo repo

Trạng thái: ✅ đã chấm các nhóm ưu tiên (KEV / malicious / CRITICAL nêu trong cột) · ⏳ đang chấm.

| Repo | Advisory đã chấm | Kết luận | Việc nên làm |
|---|---|---|---|
| dax-be (+3 nhánh) | brotli GO-2026-6888 (KEV), pgx, x/crypto/ssh, Go stdlib | not-affected / monitor | Bump brotli 1.2.7, pgx 5.9.x, x/crypto ≥0.52, Go 1.26.11 (đều patch/minor) |
| remitano | npm HIGH (p2p-frontend, yarn.lock gốc) | not-affected / monitor, không có CRITICAL | Gom bump npm build-tooling vào 1 đợt |
| azasend-za-be, dax-be-sim, dax-bot-service, dax-external-liquidity-balance-manager, dax-fiat-service, finance-admin-tool, go-base-portal, lpex-reporting-service, marketing-service, remitano-pro-be | brotli (KEV) | not-affected: brotli không được compile (`go list -deps`) | Bump brotli 1.2.7 khi tiện |
| fiat-service, lpex-bankgw-simulation | brotli (KEV) | not-affected (confidence medium, `go list` không resolve hết) | fiat-service: `replace` trỏ `remitano-pro-admin v0.0.3` — tag **không tồn tại** trên remote |
| dax-admin, remitano-pro-admin (fork GoAdmin) | brotli (KEV) | schedule: brotli vào qua `adapter/gofiber`; service chỉ dùng `adapter/gin` | Bump brotli/fiber trong lib, tag release |
| azasend | Next.js GHSA-9qr9 (RCE RSC), CVE-2025-29927, `fs` placeholder, Active Storage | not-affected (Pages Router, không middleware) / false-positive | Bump next ≥15.0.5; xoá dep `fs` |
| pamo-fe, savi-fe, super-agi | Next.js CVE-2025-29927 | not-affected (không có middleware) | savi-fe: xoá dep `http` (cả `"http": "*"` trong packages/remitano-plus) |
| azasend-za-fe, dax-fe, remitano-pro-fe | `fs@0.0.1-security` (MAL) | false-positive: package giữ chỗ rỗng của npm | Xoá dep `fs` trong tools/scripts |
| mermaid-preview, react-mde | fsevents 1.2.9 (MAL) | schedule (chỉ máy dev macOS) | Pin fsevents ≥1.2.11 hoặc archive |
| btc-wallet, fiat-wallet | actionview CVE-2019-5418 (KEV) | not-affected (không `render file:`) | Rails 4.2 EOL: xác nhận còn deploy không, nếu không thì archive |
| work_shift, activeadmin_addons, after_commit_queue, fix-db-schema-conflicts | actionpack/actionview (KEV) | not-affected (gem, lockfile chỉ dev/test) | Archive nếu không dùng |
| go | Go 1.13 CurveBall (KEV) | not-affected (chỉ Windows, image alpine) | Go 1.13 EOL |
| ~40 repo Rails (wallet, bitgo, KYC, portal…) | Active Storage CVE-2026-66066 | not-affected: không repo nào có `has_*_attached`/Blob/direct upload | ai-portal, staff-portal đã dùng vips mặc định + Rails 7.1 (không có bản vá): thêm upload ảnh là lộ ngay |
| marketing-service (admin-portal) | Next.js GHSA-2464 (RCE Image Optimization, sharp <0.35.5) | **schedule (45)**: glibc (oven/bun) + sharp 0.34.5 + optimizer bật; giảm nhẹ: không có remotePatterns | Bump next ≥16.4.1 (minor) hoặc `images.unoptimized: true` |
| erp-portal | Next.js GHSA-2464 | not-affected: image node:22-alpine (musl), advisory chỉ nói glibc | Bump next ≥16.4.1 |
| 19 app Rails chạy puma <5.6.7: azasend, cold-wallet-portal (32); erp-portal, staff-portal, mesh-banking, remi-pro-mesh-banking, remitano-pro-verify-portal, savi-be, pamo-be (30); aml-screening-portal, anomaly-detection-portal, automate, kyc-service, onchain-risk-service, pm-portal, remitano-pro-admin-sso, remitano-pro-kyc-service (28); vndax-blockchain-foundation, pull-request-portal (25) | puma CVE-2023-40175 (request smuggling) | **schedule**: puma là web server production; phía trước là Cloudflare/k8s ingress nên rủi ro thấp (chưa xác minh proxy thật) | Bump puma ≥5.6.7 (patch với repo đang ở 5.6.x) |

### Lượt 1 (2026-11-25): 100 nhóm CRITICAL, 4 agent song song

| Lô | Assessment | fix-now | schedule | monitor | not-affected | false-positive |
|---|---|---|---|---|---|---|
| Go stdlib | 26 | 0 | 0 | 8 (GO-2026-5026 idna, chỉ client) | 17 | 1 |
| Go libs (x/crypto, pgx, x/net, fiber, go-git, beego, echo) | 71 | 0 | 0 | 0 | 70 | 1 |
| Ruby (puma, activesupport, omniauth, rack, nokogiri…) | 73 | 0 | 19 | 13 | 41 | 0 |
| npm (immutable, vm2, next, ejs, jquery, bitcoinjs-lib…) | 34 + 3 | 0 | 1 | 5 | 31 | 0 |

Kết luận chính của lượt 1:
- **pgx** CVE-2026-33815/33816: lỗi nằm ở `pgproto3.Backend` (khi pgx đóng vai server/proxy Postgres). Mọi repo chỉ dùng pgx làm client → not-affected. Vẫn nên bump 5.9.2 (minor).
- **x/crypto/ssh**: không binary nào compile `x/crypto/ssh` (`go list -deps`).
- **omniauth**: mọi app thay failure handler bằng `OauthSessionsController#error` → code lỗi không chạy.
- **activesupport** CVE-2020-8165: không có cache store dùng `raw: true`.
- **vm2/ejs/webpack**: chỉ nằm trong tooling build (appcenter-cli, code-push, webpack-bundle-analyzer, workbox).

Phát hiện phụ (cần người quyết):
- **Nguồn advisory mâu thuẫn**: GO-2026-5023 (Go vulndb) ghi `introduced 0.43.0`, còn alias GHSA-x527-x647-q7gg ghi `introduced 0` → Heimdall gộp theo phần hợp nên x/crypto < 0.43 vẫn bị gắn finding. Có thể cân nhắc ưu tiên range của Go vulndb cho ecosystem Go.
- **Go 1.24.2 EOL** đang là image build production của azasend-za-be, go-base-portal, lpex-bankgw-simulation, lpex-reporting-service, marketing-service, trading-engine.
- **dax-admin, remitano-pro-admin**: Dockerfile cũ của GoAdmin dùng `golang:latest` + `GOPROXY` qua mirror Trung Quốc (aliyun, goproxy.cn) → xoá nếu không dùng.
- **remitano/go**: grpc-go v1.31.1 (HTTP/2 rapid reset riêng, fix 1.56.3), Go 1.13.5, không commit từ 2024-11.
- **fiat-wallet**: `angular/directives/inline_dialog` dựng HTML từ dữ liệu không escape rồi chèn bằng jQuery → XSS bất kể version jQuery.
- **base-portal** là template khởi tạo portal, vẫn pin puma 4.3.12 → portal mới copy từ đây sẽ kế thừa.
- Procfile cũ ghi `thin` nhưng convox/k8s thực tế chạy puma (coin-wallet-audit, liquidity, remitano-pro-admin-sso, vndax-blockchain-foundation).
- Dependency thừa nên xoá: `next` ở pamo-fe, savi-fe, root remitano-pro-fe; `swiper` ở remitano-pro-fe; `immutable` ở azasend-za-fe; `jquery` ở mobile-app; `underscore` ở azasend/websocket. azasend/websocket còn pin socket.io 1.7.2, jsonwebtoken ^4.2.1.
- Repo nên xác nhận còn deploy hay archive: screening, btc-wallet, fiat-wallet, swap-maker, pr-scoring, *-apk, work_shift, bc-phone-number, react-native-callkeep, mobile-app, id-detection, liveness-detection, dax-liveness-detection, super-agi, rpl-token-registry, remitano/go.

### Lượt 2 (2026-11-26): 100 nhóm CRITICAL tiếp theo, 4 agent song song

| Lô | Assessment | fix-now | schedule | monitor | not-affected | false-positive |
|---|---|---|---|---|---|---|
| Go stdlib | 74 | 0 | 0 | 1 (remitano/go, GO-2025-3563) | 70 | 3 (toolchain thật mới hơn dòng `go`) |
| Go libs (x/crypto ssh, grpc, x/net, gin, beego/v2) | 39 | 0 | 0 | 0 | 38 | 1 (gin GO-2024-2955: Go vulndb chỉ ghi gin-contrib/cors) |
| Ruby (nokogiri, rack, puma) | 32 | 0 | 0 | 6 (puma/rack ở repo có thể đã ngừng deploy) | 26 | 0 |
| npm (next, vm2, url-parse, lodash, crypto-js) | 21 | 0 | 1 (marketing-service, GHSA-2xp9 AVIF, 45) | 0 | 20 | 0 |

Kết luận chính của lượt 2:
- **x/crypto/ssh** (GO-2026-5005/5006/5017/5019/5020): không binary nào compile `ssh`/`ssh/agent`/`ssh/knownhosts`; aml-transaction-monitoring có kéo `ssh` gián tiếp nhưng đã ở x/crypto v0.58.0 (đã vá).
- **grpc** GO-2026-4762 (path không có `/` lách authz): chỉ 3 repo chạy grpc server (aml-transaction-monitoring: HMAC + allow-list; execution-engine: ký mọi call; remitano/go: không có authz theo method). Nên bump grpc ≥1.79.3 (minor).
- **Go stdlib** GO-2026-6612 (HTTP/2 server): không repo nào tự phục vụ TLS/h2c bằng net/http; GO-2026-4337: không đổi CA pool giữa các handshake.
- **nokogiri**: không có XSLT/XInclude/Schematron, chỉ parse HTML cố định.
- quoting-engine (x/crypto) chấm bằng module cache vì SSH lỗi DNS → confidence medium, nên kiểm tra lại.

Phát hiện phụ của lượt 2 (đã kiểm tra lại):
- **azasend-za-trading-engine**: `go_services/external_liquidity_price_ladder_listener/internal/binance_listener/socket_processor.go:115,122` đặt `InsecureSkipVerify: true` cho HTTP client và WebSocket tới Binance khi đi qua proxy (agent báo KuCoin tương tự) → MITM được dữ liệu giá. Nghiêm trọng hơn các CVE ở trên, nên sửa (dùng CA của proxy thay vì tắt verify).
- **banking**: `zenith_bank/lib/banking/zenith_bank.rb:852` ghép mật khẩu ngân hàng vào chuỗi lệnh `node ...` chạy qua shell (`Open3.popen3`) → lộ mật khẩu trên process list, vỡ lệnh/khả năng chèn lệnh nếu có ký tự shell. Nên truyền tham số dạng mảng hoặc qua stdin. zenith_bank còn commit `node_modules/`.
- **Go EOL**: azasend-za-trading-engine build trên golang:1.24.6; dax-bot-service, dax-fiat-service, finance-admin-tool deploy trên tag trôi `golang:1.25` (EOL, không có bản vá GO-2026-6612). aml-transaction-monitoring, dax-be-sim, fiat-service, lpex-trading-engine-explorer chỉ cần bump patch lên ≥1.26.9.
- **shorten-link** (còn hoạt động) chạy thin nhưng lockfile còn puma cũ → xoá hoặc bump.
- smart-otp-intermediary-server dùng `open(url)` (open-uri) → đổi sang `URI.open`.
- Repo nên xác nhận deploy/archive thêm: trading-engine (idle từ 2025-08), poc-key-portal-v2, bitcore-wallet-client (fork BitPay, idle 2018), netverify, stress-tests.

### Lượt 3: 100 nhóm CRITICAL, 108 assessment

| Lô | Nhóm | Assessment | fix-now | schedule | monitor | not-affected | false-positive |
|---|---|---|---|---|---|---|---|
| go-r3 (x/crypto GO-2026-5023) | 12 | 12 | 0 | 0 | 0 | 3 | 9 |
| vm2-r3 | 23 | 23 | 0 | 0 | 0 | 23 | 0 |
| npm-r3 | 31 | 31 | 0 | 0 | 1 | 30 | 0 |
| rails-r3 (activerecord, activestorage) | 21 | 29 | 0 | 0 | 10 | 19 | 0 |
| ruby-r3 (rack, jmespath, rubyzip…) | 13 | 13 | 0 | 0 | 0 | 13 | 0 |
| **Tổng** | **100** | **108** | **0** | **0** | **11** | **88** | **9** |

Kết luận chính:
- **x/crypto GO-2026-5023**: Go vulndb ghi introduced 0.43.0 (`VerifiedPublicKeyCallback` chỉ có từ v0.43.0), GHSA-x527-x647-q7gg ghi introduced 0 → mọi bản < 0.43 là false-positive do Heimdall hợp nhất range. Ba repo trong range (azasend-za-trading-engine v0.46.0, marketing-service v0.47.0, lpex-trading-core v0.51.0) không build `x/crypto/ssh`. Bump v0.52.0 tuỳ chọn.
- **vm2 (23 advisory, chỉ mobile-app)**: vào qua `appcenter-cli`/`code-push-cli` (proxy-agent → pac-resolver → degenerator, chỉ dùng `new VM()` chạy PAC của chính mình) — tool release chạy trên CI, không vào app bundle. Heimdall gắn `scope: prod` vì hai CLI nằm trong `dependencies`. Dọn rẻ: chuyển sang devDependencies hoặc appcenter-cli 3.x.
- **activerecord CVE-2022-32224 (monitor, 10 app)**: chỉ khai thác được khi đã ghi được vào DB (cột YAML đọc bằng `YAML.unsafe_load`); mọi app có `serialize :omniauth_hash`. Chưa audit SQL injection nên confidence medium. Bump patch cùng dòng Rails (5.2.8.1 / 6.0.5.1 / 6.1.6.1), có thể cần thêm `OmniAuth::AuthHash` vào `yaml_column_permitted_classes`; btc-wallet/fiat-wallet (Rails 4.2) không có bản vá.
- **activestorage CVE-2022-21831**: không repo nào dùng attachment/variant; img upload qua CarrierWave.
- **hermes-engine**: app chỉ chạy bundle của chính mình; bản 0.4.3 chỉ ở example app của react-native-callkeep.
- **fsevents 1.2.9 (monitor)**: rủi ro lúc `yarn install` trên macOS (bucket S3 bỏ hoang), dev-only.

Phát hiện phụ của lượt 3:
- **img**: carrierwave 2.1.0 có 5 finding HIGH/MEDIUM chưa chấm (CVE-2021-21305 code injection, CVE-2021-21288 SSRF qua `remote_attachment_url` mà admin gửi được, các bypass content-type). Heimdall ghi `bump: no-fix-available` dù đã có 2.1.1/2.2.x → cần xem vì sao.
- **work_shift** (engine, idle 2017) có `serialize :missed_chats/:missed_calls` YAML → host app nào còn mount thì thuộc phạm vi CVE-2022-32224.
- mobile-app: `firebase@^8` JS không được import → xoá để bỏ protobufjs/grpc. Nhánh `master` commit cuối 2022-09-23.
- Repo idle nên xác nhận deploy/archive: bitcore-wallet-client (2018), mermaid-preview (2022), react-native-callkeep (2021), screening (2020), arbitrage (2021), btc-wallet (2020), pr-scoring (2020).

### Lượt 4: 100 nhóm CRITICAL, 125 assessment

| Lô | Nhóm | Assessment | fix-now | schedule | monitor | not-affected | false-positive |
|---|---|---|---|---|---|---|---|
| as-r4 (activestorage GHSA-f3w6, GHSA-r4mg) | 42 | 42 | 0 | 0 | 0 | 42 | 0 |
| go-r4 (x/net, pgx/v5, activerecord, rack-session) | 20 | 41 | 0 | 0 | 26 | 15 | 0 |
| npm-r4a (vm2, protobufjs) | 18 | 20 | 0 | 0 | 0 | 20 | 0 |
| npm-r4b (form-data, socket.io-parser, koa, immutable…) | 20 | 22 | 0 | 0 | 1 | 21 | 0 |
| **Tổng** | **100** | **125** | **0** | **0** | **27** | **98** | **0** |

Kết luận chính:
- **activestorage GHSA-f3w6 / GHSA-r4mg (52 repo)**: không repo nào có attachment, variant/representation hay bảng `active_storage_*`; engine bị tắt ở nhiều app (mesh-banking, p2p-banking, remitano-pro-admin-sso, multisig-portal, vndax-key-portal, onchain-risk-service, dax-admin-sso…). Bump patch rẻ khi chạm tới: 8.0.2 → 8.0.5.2, 7.1.3.4 → 7.1.5.2, 7.2.x → 7.2.2.2.
- **x/net GO-2026-5026 (monitor, 26 repo)**: `x/net/idna` được build (qua http2/grpc) nhưng không code nào ra quyết định allow/deny theo hostname IDNA. Bản vá 0.57.0 cần Go ≥ 1.25 → đi kèm nâng toolchain (dax-admin, remitano-pro-admin đang Go 1.22.10).
- **pgx/v5 GO-2026-4771/4772**: chỉ ảnh hưởng khi pgx đóng vai server/proxy PostgreSQL (`pgproto3.Backend`); mọi repo dùng pgx làm client qua gorm.
- **protobufjs GHSA-xq3m**: cần schema `.proto` do kẻ tấn công kiểm soát; ở các frontend protobufjs chỉ vào qua firebase → `@grpc/proto-loader`, không repo nào import Firestore/protobufjs.
- **socket.io-parser 2.3.1 (monitor 25, azasend `websocket/`)**: server socket.io 1.7.2 public trên node:9.11.1-alpine; bug parser reachable nhưng handler chỉ đọc `data.room`/`data.token` và kiểm JWT. Sửa = nâng socket.io ≥ 2.5 + Node được hỗ trợ, nên gộp vào đợt nâng cấp service này.

Phát hiện phụ của lượt 4:
- **Lỗi Heimdall: `bump: no-fix-available` sai** (img carrierwave 2.1.0, remitano-pro-be x/net v0.47.0). `recommend.Apply` ([pipeline.go](../internal/core/pipeline.go)) chạy trên finding của *mọi repo* trong run, còn `group` ([recommend.go](../internal/core/recommend/recommend.go)) gom theo `manifest + package` (không có repo/branch) → mọi `Gemfile.lock` chứa carrierwave ở mọi repo rơi vào một nhóm, version "hiện tại" lấy từ finding đầu tiên; nếu repo đó đã ở bản cao hơn bản fix thì `minFixAbove` trả rỗng. **Đã sửa**: khoá nhóm thêm repo/branch (`ScopeKey`), test `TestApplyGroupsPerRepoAndBranch`; nhãn bump trong DB chỉ đúng lại sau lần scan kế tiếp.
- **ImageMagick qua CarrierWave**: img, kyc-service, remitano-pro-kyc-service, savi-be xử lý ảnh upload không tin cậy bằng ImageMagick → nên có `policy.xml` hạn chế trong image.
- azasend `websocket/` chạy Node 9 (EOL từ 2018).
- Clone `scratchpad/src/remitano-marketing-games` và `banking-apk*` có working tree trống (staged deletions) từ lúc clone; các agent đọc qua `git show HEAD:`.

### Còn lại

Hàng đợi CRITICAL vẫn còn ≥100 nhóm (lấy lúc kết thúc lượt 4): nokogiri (25), x/crypto (20, các phiên bản/advisory khác), @babel/traverse (14), pbkdf2 (6), fast-xml-parser (6), elliptic (4), form-data (3), basic-ftp (3), websocket-driver, sha.js, lodash, graphql, grpc, echo/v4… Ngoài ra chưa thuộc lô nào: azasend-za-trading-engine `transaction_monitoring` (x/crypto v0.39.0, có compile ssh), url-parse 1.4.7/1.5.3 ở 8 repo, koa@2.11.0 ở savi-fe, các vm2 HIGH của mobile-app.

Chưa động tới: ~14k finding HIGH.

## 5. Nhật ký triage (append-only)

Mỗi dòng ghi ngay khi chấm xong một nhóm (advisory + version) hoặc một repo, để công việc dừng giữa chừng vẫn giữ được tiến độ. Định dạng: `- <UTC time> | <lô> | <package@version> <advisory> | <repo(s)> | <decision> (<score>) | <ghi chú ngắn>`

- 12:34Z | go-stdlib | stdlib@1.13.5 GO-2023-1703 | remitano/go | not-affected (5) | no html/template use; repo inactive since 2024-11, candidate to archive
- 12:34Z | go-stdlib | stdlib@1.13.5 GO-2024-2887 | remitano/go | false-positive (2) | net/netip does not exist before Go 1.18; repo inactive
- 12:34Z | go-stdlib | stdlib@1.13.5 GO-2023-1752 | remitano/go | not-affected (5) | no html/template use; repo inactive since 2024-11
- 12:34Z | go-stdlib | stdlib@1.13.5 GO-2026-6604 | remitano/go | not-affected (1) | Windows-only os.Root bug; os.Root absent in 1.13; linux build
- 12:35Z | go-stdlib | stdlib@1.22.10 GO-2026-6604 | dax-admin remitano-pro-admin | not-affected (1) | Windows-only os.Root bug; os.Root absent before 1.24
- 12:35Z | go-stdlib | stdlib@1.23.3 GO-2026-6604 | 7 repos (aml-transaction-monitoring ...) | not-affected (1) | Windows-only os.Root bug; os.Root absent before 1.24
- 12:35Z | go-stdlib | stdlib@1.24.0 GO-2026-6604 | finance-ledger-portal | not-affected (2) | Windows-only os.Root bug; Linux builds
- 12:35Z | go-stdlib | stdlib@1.24.2 GO-2026-6604 | 10+ repos (azasend-za-be ...) | not-affected (2) | Windows-only os.Root bug; Linux builds
- 12:35Z | go-stdlib | stdlib@1.24.6 GO-2026-6604 | 5 repos (azasend-za-trading-engine ...) | not-affected (2) | Windows-only os.Root bug; Linux builds
- 12:35Z | go-stdlib | stdlib@1.25.0 GO-2026-6604 | finance-ledger-portal | not-affected (1) | Windows-only os.Root bug; e2e test module
- 12:35Z | go-stdlib | stdlib@1.26.1 GO-2026-6604 | lpex-trading-engine-explorer | not-affected (2) | Windows-only os.Root bug; Linux builds
- 12:35Z | go-stdlib | stdlib@1.26.2 GO-2026-6604 | dax-be-sim dax-fe | not-affected (2) | Windows-only os.Root bug; Linux builds
- 12:35Z | go-stdlib | stdlib@1.26.6 GO-2026-6604 | aml-transaction-monitoring remitano-pro-admin | not-affected (1) | Windows-only os.Root bug; Linux builds
- 12:35Z | go-stdlib | stdlib@1.26.8 GO-2026-6604 | fiat-service | not-affected (1) | Windows-only os.Root bug; Linux builds
- 12:35Z | go-stdlib | stdlib@1.27.0 GO-2026-6604 | ledger-balance-engine market-data-service | not-affected (1) | Windows-only os.Root bug; Linux builds
- 12:36Z | npm | next@13.4.2 GHSA-2464-fhr4-w9xw | super-agi | not-affected (5) | no sharp, no images config, alpine; inactive since 2023-08
- 12:36Z | npm | next@14.1.4 GHSA-2464-fhr4-w9xw | pamo-fe | not-affected (5) | no Next app (no next.config, no next/* imports)
- 12:36Z | npm | next@14.2.5 GHSA-2464-fhr4-w9xw | savi-fe | not-affected (5) | no Next app, no sharp in lockfile
- 12:36Z | npm | next@14.2.35 GHSA-2464-fhr4-w9xw | remitano-pro-fe | not-affected (8) | stale root dep; web app on next 16.4.3, sharp 0.35.5
- 12:36Z | go-libs | golang.org/x/net@v0.0.0-20201110031124 GHSA-qppj-fm5r-hxr3 | remitano/go | not-affected (15) | x/net http2.Server unused; grpc 1.31.1 has own rapid-reset CVE; repo inactive since 2024-11
- 12:36Z | go-libs | golang.org/x/net@v0.0.0-20210326060303 GHSA-qppj-fm5r-hxr3 | remitano/rpl-token-registry | not-affected (5) | automerge is a CI CLI, no HTTP/2 server; repo inactive since 2023-04
- 12:36Z | go-libs | golang.org/x/net@v0.0.0-20210326060303 GO-2026-5026 | remitano/rpl-token-registry | not-affected (5) | no idna use or hostname authz in automerge CLI; inactive since 2023-04
- 12:36Z | go-libs | golang.org/x/net@v0.0.0-20201110031124 GO-2026-5026 | remitano/go | not-affected (8) | no idna use or hostname authz; repo inactive since 2024-11
- 12:36Z | go-stdlib | stdlib@1.13.5 GO-2026-5026 | remitano/go | monitor (5) | no idna use; repo inactive since 2024-11, candidate to archive
- 12:36Z | go-stdlib | stdlib@1.22.10 GO-2026-5026 | dax-admin | not-affected (5) | go directive only; CI builds with setup-go stable
- 12:36Z | go-stdlib | stdlib@1.22.10 GO-2026-5026 | remitano-pro-admin | not-affected (5) | go directive only; CI pins Go 1.26.6 (fixed)
- 12:36Z | go-stdlib | stdlib@1.23.3 GO-2026-5026 | 7 repos (aml-transaction-monitoring signer ...) | monitor (15) | net/http client reachable but needs attacker hostname + ASCII allowlist; bump EOL 1.23
- 12:36Z | go-stdlib | stdlib@1.24.0 GO-2026-5026 | finance-ledger-portal | monitor (12) | low practical risk; bump with routine upgrade
- 12:36Z | go-stdlib | stdlib@1.24.2 GO-2026-5026 | 10+ repos (azasend-za-be trading-engine ...) | monitor (18) | pinned golang:1.24.2 images in 6 repos; low practical risk; bump EOL 1.24
- 12:36Z | go-stdlib | stdlib@1.24.6 GO-2026-5026 | 5 repos (azasend-za-trading-engine ...) | monitor (10) | mostly loadtest/infra-check modules; low practical risk
- 12:36Z | go-stdlib | stdlib@1.25.0 GO-2026-5026 | finance-ledger-portal | not-affected (3) | e2e test module only
- 12:36Z | go-stdlib | stdlib@1.26.1 GO-2026-5026 | lpex-trading-engine-explorer | monitor (12) | low practical risk; patch bump to 1.26.6
- 12:36Z | go-stdlib | stdlib@1.26.2 GO-2026-5026 | dax-be-sim dax-fe | monitor (15) | real builder golang:1.26.2; low practical risk; patch bump to 1.26.6
- 12:36Z | go-libs | github.com/go-git/go-git/v5@v5.4.2 GO-2024-2456 | remitano/rpl-token-registry | not-affected (10) | clone into memfs from local file:// checkout in CI; inactive since 2023-04
- 12:36Z | go-libs | github.com/go-git/go-git/v5@v5.4.2 GO-2025-3368 | remitano/rpl-token-registry | not-affected (8) | clone URL is constant file://cwd, not user input; inactive since 2023-04
- 18:28Z | go-libs | golang.org/x/crypto@v0.31.0 GO-2026-5023 | remitano/dax-admin remitano/remitano-pro-admin | false-positive (0) | v0.31.0 below affected range 0.43.0-0.52.0; only bcrypt imported
- 18:29Z | go-libs | github.com/astaxie/beego@v1.12.1 GO-2022-0463 | remitano/dax-admin | not-affected (12) | GoAdmin fork; beego only in adapter/examples; consumers use adapter/gin
- 18:29Z | go-libs | github.com/astaxie/beego@v1.12.1 GO-2022-0463 | remitano/remitano-pro-admin | not-affected (12) | GoAdmin fork; beego only in adapter/examples; consumers use adapter/gin
- 18:29Z | go-libs | github.com/astaxie/beego@v1.12.1 GO-2022-0569 | remitano/dax-admin | not-affected (10) | GoAdmin fork; beego router not compiled into services; drop beego adapter
- 18:29Z | go-libs | github.com/astaxie/beego@v1.12.1 GO-2022-0569 | remitano/remitano-pro-admin | not-affected (10) | GoAdmin fork; beego router not compiled into services; drop beego adapter
- 18:29Z | go-libs | github.com/gofiber/fiber/v2@v2.52.4 GO-2024-2959 | remitano/dax-admin | not-affected (8) | fiber only in GoAdmin adapter/examples, no session middleware; bump 2.52.14
- 18:29Z | go-libs | github.com/gofiber/fiber/v2@v2.52.4 GO-2026-4471 | remitano/dax-admin | not-affected (5) | utils.UUID never called; fiber not in consumer binaries; bump 2.52.14
- 18:29Z | go-libs | github.com/labstack/echo/v4@v4.11.4 GO-2026-6839 | remitano/dax-admin | not-affected (8) | echo only in GoAdmin adapter/examples, no echo middleware; bump 4.16.3
- 18:29Z | go-libs | github.com/gofiber/fiber/v2@v2.52.4 GO-2024-2959 | remitano/remitano-pro-admin | not-affected (8) | fiber only in GoAdmin adapter/examples, no session middleware; bump 2.52.14
- 18:29Z | go-libs | github.com/gofiber/fiber/v2@v2.52.4 GO-2026-4471 | remitano/remitano-pro-admin | not-affected (5) | utils.UUID never called; fiber not in consumer binaries; bump 2.52.14
- 18:29Z | go-libs | github.com/labstack/echo/v4@v4.11.4 GO-2026-6839 | remitano/remitano-pro-admin | not-affected (8) | echo only in GoAdmin adapter/examples, no echo middleware; bump 4.16.3
- 18:30Z | npm | immutable@3.8.2 GHSA-wf6x-7x77-mvgw | microtraining | not-affected (8) | only Immutable.List in admin reducers; no merge/toJS
- 18:30Z | npm | immutable@3.8.2 GHSA-wf6x-7x77-mvgw | mobile-app | not-affected (5) | transitive via tab-navigator/memcache-plus; inactive since 2022-09
- 18:30Z | npm | immutable@4.3.0 GHSA-wf6x-7x77-mvgw | azasend | monitor (15) | fe client redux; one merge of own persisted state
- 18:30Z | npm | immutable@4.3.0 GHSA-wf6x-7x77-mvgw | heybanhmi | not-affected (3) | only via sass (build-time)
- 18:30Z | npm | immutable@4.3.5 GHSA-wf6x-7x77-mvgw | pamo-fe | not-affected (3) | only via sass (build-time)
- 18:30Z | npm | immutable@4.3.5 GHSA-wf6x-7x77-mvgw | savi-fe | monitor (15) | client redux fromJS/merge on own API data; bump 4.3.8/5.1.5
- 18:30Z | npm | immutable@5.0.3 GHSA-wf6x-7x77-mvgw | azasend | monitor (10) | ssr toObject on code-defined form keys only
- 18:30Z | npm | immutable@5.1.1 GHSA-wf6x-7x77-mvgw | azasend | not-affected (5) | remittance-app uses types/List only
- 18:30Z | npm | immutable@5.1.3 GHSA-wf6x-7x77-mvgw | azasend-za-fe | not-affected (3) | declared but never imported
- 18:30Z | go-libs | golang.org/x/crypto@v0.31.0 GO-2026-5021 | remitano/dax-admin | not-affected (8) | only x/crypto/bcrypt imported, no ssh/knownhosts; bump >=0.52.0
- 18:30Z | go-libs | golang.org/x/crypto@v0.31.0 GO-2026-5021 | remitano/remitano-pro-admin | not-affected (8) | only x/crypto/bcrypt imported, no ssh/knownhosts; bump >=0.52.0
- 18:30Z | npm | jquery@2.1.4 GHSA-jpcq-cgw6-v4j6 | bc-phone-number | not-affected (5) | lib never calls jQuery; inactive since 2017, archive candidate
- 18:30Z | npm | jquery@2.2.2 GHSA-jpcq-cgw6-v4j6 | mobile-app | not-affected (3) | RN app, jquery declared but never imported
- 18:30Z | npm | vm2@3.9.3 GHSA-ch3r-j5x3-6q2m | mobile-app | not-affected (3) | via appcenter-cli/code-push PAC resolver, dev tooling only
- 18:30Z | npm | vm2@3.9.3 GHSA-7jxr-cg7f-gpgv | mobile-app | not-affected (3) | via appcenter-cli/code-push PAC resolver, dev tooling only
- 18:30Z | npm | vm2@3.9.3 GHSA-mrgp-mrhc-5jrq | mobile-app | not-affected (3) | via appcenter-cli/code-push PAC resolver, dev tooling only
- 18:30Z | npm | vm2@3.9.3 GHSA-cchq-frgv-rjh5 | mobile-app | not-affected (3) | via appcenter-cli/code-push PAC resolver, dev tooling only
- 18:31Z | npm | ejs@2.7.4 GHSA-phwq-j96m-2c2q | dax-liveness-detection | not-affected (3) | via webpack-bundle-analyzer (build); inactive since 2023-07
- 18:31Z | npm | ejs@2.7.4 GHSA-phwq-j96m-2c2q | id-detection | not-affected (3) | via webpack-bundle-analyzer (build); inactive since 2022-07
- 18:31Z | npm | ejs@2.7.4 GHSA-phwq-j96m-2c2q | liveness-detection | not-affected (3) | via webpack-bundle-analyzer (build); inactive since 2023-07
- 18:31Z | npm | ejs@2.7.4 GHSA-phwq-j96m-2c2q | microtraining | not-affected (3) | via workbox rollup plugin (build); no ejs rendering
- 18:31Z | npm | ejs@2.7.4 GHSA-phwq-j96m-2c2q | remigpt | not-affected (3) | via workbox rollup plugin (build); no ejs rendering
- 18:32Z | npm | underscore@1.5.2 GHSA-cf4h-3jhx-xvhq | azasend | not-affected (5) | websocket/ declares underscore but never requires it
- 18:32Z | npm | expo@34.0.3 GHSA-wr5g-q49g-548w | react-native-callkeep | not-affected (2) | only example/ demo app; fork inactive since 2021
- 18:32Z | npm | webpack@5.75.0 GHSA-hc6q-2mpp-qw7j | remitano-marketing-games | not-affected (3) | build-time bundler only
- 18:32Z | go-libs | golang.org/x/crypto@v0.45.0 GO-2026-5023 | remitano/azasend-za-trading-engine | not-affected (8) | go list -deps: no x/crypto/ssh in 29 go_services modules
- 18:32Z | go-libs | golang.org/x/crypto@v0.45.0 GO-2026-5023 | remitano/dax-bot-service | not-affected (8) | go list -deps: no x/crypto/ssh in build graph
- 18:32Z | go-libs | golang.org/x/crypto@v0.45.0 GO-2026-5023 | remitano/dax-fiat-service | not-affected (5) | loadtest module only; no x/crypto/ssh in build graph
- 18:32Z | go-libs | golang.org/x/crypto@v0.45.0 GO-2026-5023 | remitano/finance-admin-tool | not-affected (5) | loadtest module only; no x/crypto/ssh in build graph
- 18:32Z | go-libs | golang.org/x/crypto@v0.45.0 GO-2026-5023 | remitano/finance-ledger-portal | not-affected (8) | ledger_orchestrator/sample: no x/crypto/ssh in build graph
- 18:32Z | go-libs | golang.org/x/crypto@v0.45.0 GO-2026-5023 | remitano/go-base-portal | not-affected (5) | loadtest module only; no x/crypto/ssh in build graph
- 18:32Z | go-libs | golang.org/x/crypto@v0.45.0 GO-2026-5023 | remitano/remitano-pro-be | not-affected (8) | go list -deps: no x/crypto/ssh (main + loadtest)
- 18:32Z | go-libs | golang.org/x/crypto@v0.48.0 GO-2026-5023 | remitano/dax-be-sim | not-affected (8) | go list -deps: no x/crypto/ssh (main + loadtest)
- 18:32Z | go-libs | golang.org/x/crypto@v0.48.0 GO-2026-5023 | remitano/execution-engine | not-affected (8) | go list -deps: no x/crypto/ssh in build graph
- 18:32Z | go-libs | golang.org/x/crypto@v0.48.0 GO-2026-5023 | remitano/finance-ledger-portal | not-affected (8) | ledger_service/e2e: no x/crypto/ssh in build graph
- 18:32Z | go-libs | golang.org/x/crypto@v0.48.0 GO-2026-5023 | remitano/lpex-reporting-service | not-affected (8) | go list -deps: no x/crypto/ssh in build graph
- 18:32Z | go-libs | golang.org/x/crypto@v0.49.0 GO-2026-5023 | remitano/market-data-service | not-affected (8) | go list -deps: no x/crypto/ssh in build graph
- 18:33Z | npm | @casl/ability@5.4.4 GHSA-x9vf-53q3-cvx6 | microtraining | monitor (10) | client-side UI gating, rules from own backend; trigger unverified
- 18:33Z | npm | swiper@11.2.10 GHSA-hmx5-qpq5-p643 | remitano-pro-fe | not-affected (3) | declared, never imported
- 18:33Z | npm | swiper@11.2.4 GHSA-hmx5-qpq5-p643 | azasend | not-affected (5) | ssr carousel only, no extendDefaults
- 18:33Z | npm | swiper@11.2.6 GHSA-hmx5-qpq5-p643 | azasend | not-affected (5) | fe carousel only, no extendDefaults
- 18:33Z | go-libs | golang.org/x/crypto@v0.45.0 GO-2026-5021 | remitano/azasend-za-trading-engine | not-affected (8) | go list -deps: no x/crypto/ssh/knownhosts in 29 modules
- 18:33Z | go-libs | golang.org/x/crypto@v0.45.0 GO-2026-5021 | remitano/dax-bot-service | not-affected (8) | go list -deps: no x/crypto/ssh/knownhosts
- 18:33Z | go-libs | golang.org/x/crypto@v0.45.0 GO-2026-5021 | remitano/dax-fiat-service | not-affected (5) | loadtest module only; no x/crypto/ssh
- 18:33Z | go-libs | golang.org/x/crypto@v0.45.0 GO-2026-5021 | remitano/finance-admin-tool | not-affected (5) | loadtest module only; no x/crypto/ssh
- 18:33Z | go-libs | golang.org/x/crypto@v0.45.0 GO-2026-5021 | remitano/finance-ledger-portal | not-affected (8) | ledger_orchestrator/sample: no x/crypto/ssh
- 18:33Z | go-libs | golang.org/x/crypto@v0.45.0 GO-2026-5021 | remitano/go-base-portal | not-affected (5) | loadtest module only; no x/crypto/ssh
- 18:33Z | go-libs | golang.org/x/crypto@v0.45.0 GO-2026-5021 | remitano/remitano-pro-be | not-affected (8) | go list -deps: no x/crypto/ssh (main + loadtest)
- 18:33Z | go-libs | golang.org/x/crypto@v0.48.0 GO-2026-5021 | remitano/dax-be-sim | not-affected (8) | go list -deps: no x/crypto/ssh (main + loadtest)
- 18:33Z | go-libs | golang.org/x/crypto@v0.48.0 GO-2026-5021 | remitano/execution-engine | not-affected (8) | go list -deps: no x/crypto/ssh
- 18:33Z | go-libs | golang.org/x/crypto@v0.48.0 GO-2026-5021 | remitano/finance-ledger-portal | not-affected (8) | ledger_service/e2e: no x/crypto/ssh
- 18:33Z | go-libs | golang.org/x/crypto@v0.48.0 GO-2026-5021 | remitano/lpex-reporting-service | not-affected (8) | go list -deps: no x/crypto/ssh
- 18:33Z | go-libs | golang.org/x/crypto@v0.49.0 GO-2026-5021 | remitano/market-data-service | not-affected (8) | go list -deps: no x/crypto/ssh
- 18:33Z | npm | bitcoinjs-lib@3.3.2 GHSA-8vv3-6qpc-gpw6 | gangpay | not-affected (5) | only ECPair/address/Transaction; no Block/merkle validation
- 18:33Z | npm | bitcoinjs-lib@5.2.0 GHSA-8vv3-6qpc-gpw6 | cold-wallet-portal | not-affected (5) | nested under @ledgerhq/hw-app-btc in signer-agent; no Block use
- 18:33Z | npm | bitcoinjs-lib@7.0.1 GHSA-8vv3-6qpc-gpw6 | cold-wallet-portal | not-affected (5) | PSBT/payments/address only; no Block/merkle validation
- 18:35Z | ruby | mustache@1.1.1 GHSA-5hrj-7fc3-cmx9 | remitano/proxy | not-affected (5) | static site generator; templates are committed files; inactive since 2021
- 18:35Z | ruby | mustache@1.1.1 GHSA-5hrj-7fc3-cmx9 | remitano/remitano.github.io | not-affected (5) | static site generator; templates are committed files; inactive since 2021
- 18:35Z | ruby | paperclip@4.3.0 GHSA-5jcf-c5rg-rmm8 | remitano/activeadmin_addons | not-affected (3) | gem dev dependency only; lockfile not deployed
- 18:35Z | ruby | activerecord@5.2.0 GHSA-3hhc-qp5v-9p2j | remitano/ahoy_email | not-affected (3) | gem dev dependency only; no serialize columns
- 18:35Z | ruby | nokogiri@1.8.2 GHSA-cr5j-953j-xw5p | remitano/btc-wallet | not-affected (3) | rexical tokenizer load_file not used by apps; repo inactive since 2020
- 18:35Z | ruby | nokogiri@1.8.2 GHSA-qxcg-xjjg-66mj | remitano/btc-wallet | not-affected (5) | no XSLT usage; repo inactive since 2020
- 18:35Z | npm | next@15.0.4 GHSA-2464-fhr4-w9xw | azasend | not-affected (5) | output export + images.unoptimized, no image optimizer
- 18:35Z | npm | next@16.0.10 GHSA-2464-fhr4-w9xw | erp-portal | not-affected (20) | node:22-alpine (musl), advisory needs glibc; sharp 0.34.5, bump next 16.4.1+
- 18:35Z | npm | next@16.1.6 GHSA-2464-fhr4-w9xw | marketing-service | schedule (45) | admin-portal glibc + sharp 0.34.5 + optimizer on; no remotePatterns; bump next 16.4.1+
- 18:35Z | ruby | jquery-rails@3.1.4 GHSA-jpcq-cgw6-v4j6 | remitano/activeadmin_addons | not-affected (5) | gem dev lockfile only
- 18:35Z | ruby | jquery-rails@4.3.1 GHSA-jpcq-cgw6-v4j6 | remitano/work_shift | not-affected (5) | engine gem dev lockfile only; inactive since 2017
- 18:35Z | ruby | jquery-rails@4.3.1 GHSA-jpcq-cgw6-v4j6 | remitano/btc-wallet | monitor (15) | jQuery 1.12.4 in staff-only admin; no untrusted HTML sink found; inactive since 2020
- 18:35Z | ruby | jquery-rails@4.3.1 GHSA-jpcq-cgw6-v4j6 | remitano/fiat-wallet | monitor (18) | jQuery 1.12.4 admin; inline_dialog concatenates unescaped HTML; inactive since 2022
- 18:35Z | ruby | jquery-rails@4.3.5 GHSA-jpcq-cgw6-v4j6 | remitano/screening | monitor (10) | jQuery 3.4.1 admin; no dynamic html sinks; inactive since 2020
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.2 GO-2026-4771 | remitano/dax-admin | not-affected (8) | pgx client only; vuln is pgproto3.Backend (server side); bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.5 GO-2026-4771 | remitano/dax-be-sim | not-affected (8) | pgx client only; no pgproto3 importer outside pgx; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4771 | remitano/aml-transaction-monitoring | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4771 | remitano/azasend-za-be | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4771 | remitano/dax-bot-service | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4771 | remitano/dax-fiat-service | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4771 | remitano/execution-engine | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4771 | remitano/fiat-service | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4771 | remitano/finance-admin-tool | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4771 | remitano/go-base-portal | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4771 | remitano/marketing-service | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4771 | remitano/remitano-pro-be | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4771 | remitano/lpex-bankgw-simulation | not-affected (8) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4771 | remitano/lpex-reporting-service | not-affected (8) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.2 GO-2026-4772 | remitano/dax-admin | not-affected (8) | pgx client only; vuln is pgproto3.Backend (server side); bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.5 GO-2026-4772 | remitano/dax-be-sim | not-affected (8) | pgx client only; no pgproto3 importer outside pgx; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4772 | remitano/aml-transaction-monitoring | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4772 | remitano/azasend-za-be | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4772 | remitano/dax-bot-service | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4772 | remitano/dax-fiat-service | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4772 | remitano/execution-engine | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4772 | remitano/fiat-service | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4772 | remitano/finance-admin-tool | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4772 | remitano/go-base-portal | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4772 | remitano/marketing-service | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4772 | remitano/remitano-pro-be | not-affected (10) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4772 | remitano/lpex-bankgw-simulation | not-affected (8) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | go-libs | github.com/jackc/pgx/v5@v5.7.4 GO-2026-4772 | remitano/lpex-reporting-service | not-affected (8) | pgx client only; no pgproto3.Backend use; bump 5.9.2
- 18:36Z | ruby | activesupport@5.1.5 GHSA-2p68-f74v-9wc6 | remitano/matching-engine | not-affected (3) | gem dev lockfile; no cache store raw: true
- 18:36Z | ruby | activesupport@5.1.5 GHSA-2p68-f74v-9wc6 | remitano/redis_lua_balance | not-affected (3) | gem dev lockfile; no cache store raw: true
- 18:36Z | ruby | activesupport@5.2.2 GHSA-2p68-f74v-9wc6 | remitano/swap-maker | not-affected (3) | plain Ruby worker; no cache store; inactive since 2019
- 18:36Z | ruby | activesupport@5.2.3 GHSA-2p68-f74v-9wc6 | remitano/pr-scoring | not-affected (2) | local script; no cache store; inactive since 2020
- 18:36Z | ruby | activesupport@5.2.3 GHSA-2p68-f74v-9wc6 | remitano/automate-apk | not-affected (2) | APK tooling; no cache store; inactive since 2020
- 18:36Z | ruby | activesupport@5.2.3 GHSA-2p68-f74v-9wc6 | remitano/banking-apk | not-affected (2) | APK tooling; no cache store; inactive since 2021
- 18:36Z | ruby | activesupport@5.2.3 GHSA-2p68-f74v-9wc6 | remitano/banking-apk-tpbank | not-affected (2) | worker; no cache store; inactive since 2021
- 18:36Z | ruby | activesupport@5.2.3 GHSA-2p68-f74v-9wc6 | remitano/banking-apk-vcb | not-affected (2) | APK tooling; no cache store; inactive since 2020
- 18:36Z | ruby | activesupport@5.2.3 GHSA-2p68-f74v-9wc6 | remitano/screening | not-affected (5) | no mem/redis cache store in production; no raw: true; inactive since 2020
- 18:36Z | ruby | activesupport@6.0.2.1 GHSA-2p68-f74v-9wc6 | remitano/lambda-vivifyscrum | not-affected (3) | Lambda; no cache store; inactive since 2021
- 18:36Z | ruby | activesupport@5.2.4.2 GHSA-2p68-f74v-9wc6 | remitano/capital_reporter | not-affected (3) | engine gem dev lockfile; cache fetch without raw: true
- 18:37Z | ruby | rack@2.0.7 GHSA-wq4h-7r42-5hrr | remitano/pr-scoring | not-affected (2) | local script; no Rack server
- 18:37Z | ruby | rack@2.0.7 GHSA-wq4h-7r42-5hrr | remitano/automate-apk | not-affected (2) | APK tooling; no Rack server
- 18:37Z | ruby | rack@2.0.7 GHSA-wq4h-7r42-5hrr | remitano/banking-apk-vcb | not-affected (2) | APK tooling; no Rack server
- 18:37Z | ruby | rack@2.0.7 GHSA-wq4h-7r42-5hrr | remitano/lambda-vivifyscrum | not-affected (3) | Lambda handler; no Rack server; logs to CloudWatch
- 18:37Z | ruby | rack@2.0.7 GHSA-wq4h-7r42-5hrr | remitano/rails-settings-cached | not-affected (2) | gem test lockfile only
- 18:37Z | ruby | rack@2.0.7 GHSA-wq4h-7r42-5hrr | remitano/screening | monitor (8) | thin + Rails logger; log-escape impact minimal; inactive since 2020
- 18:38Z | ruby | omniauth@1.9.1 GHSA-pm55-qfxr-h247 | remitano/ai-portal | not-affected (5) | custom on_failure (OauthSessionsController#error) replaces FailureEndpoint
- 18:38Z | ruby | omniauth@1.9.1 GHSA-pm55-qfxr-h247 | remitano/arbitrage | not-affected (5) | custom on_failure (OauthSessionsController#error) replaces FailureEndpoint
- 18:38Z | ruby | omniauth@1.9.1 GHSA-pm55-qfxr-h247 | remitano/erp-portal | not-affected (5) | custom on_failure (OauthSessionsController#error) replaces FailureEndpoint
- 18:38Z | ruby | omniauth@1.9.1 GHSA-pm55-qfxr-h247 | remitano/img | not-affected (5) | custom on_failure (OauthSessionsController#error) replaces FailureEndpoint
- 18:38Z | ruby | omniauth@1.9.1 GHSA-pm55-qfxr-h247 | remitano/liquidity | not-affected (5) | custom on_failure (OauthSessionsController#error) replaces FailureEndpoint
- 18:38Z | ruby | omniauth@1.9.1 GHSA-pm55-qfxr-h247 | remitano/messenger-portal | not-affected (5) | custom on_failure (OauthSessionsController#error) replaces FailureEndpoint
- 18:38Z | ruby | omniauth@1.9.1 GHSA-pm55-qfxr-h247 | remitano/microtraining | not-affected (5) | custom on_failure (OauthSessionsController#error) replaces FailureEndpoint
- 18:38Z | ruby | omniauth@1.9.1 GHSA-pm55-qfxr-h247 | remitano/remitano-social | not-affected (5) | custom on_failure (OauthSessionsController#error) replaces FailureEndpoint
- 18:38Z | ruby | omniauth@1.9.1 GHSA-pm55-qfxr-h247 | remitano/shorten-link | not-affected (5) | custom on_failure (OauthSessionsController#error) replaces FailureEndpoint
- 18:38Z | ruby | omniauth@1.9.1 GHSA-pm55-qfxr-h247 | remitano/staff-portal | not-affected (5) | custom on_failure (OauthSessionsController#error) replaces FailureEndpoint
- 18:38Z | ruby | omniauth@1.8.1 GHSA-pm55-qfxr-h247 | remitano/btc-wallet | not-affected (5) | custom on_failure (OauthSessionsController#error) replaces FailureEndpoint
- 18:38Z | ruby | omniauth@1.8.1 GHSA-pm55-qfxr-h247 | remitano/fiat-wallet | not-affected (5) | custom on_failure (OauthSessionsController#error) replaces FailureEndpoint
- 18:38Z | ruby | omniauth@1.9.0 GHSA-pm55-qfxr-h247 | remitano/screening | not-affected (5) | custom on_failure (OauthSessionsController#error) replaces FailureEndpoint
- 18:38Z | ruby | puma@3.12.6 GHSA-68xg-gqqm-vgj8 | remitano/img | not-affected (5) | production web runs thin (convox.js), puma unused
- 18:38Z | ruby | puma@3.12.1 GHSA-68xg-gqqm-vgj8 | remitano/screening | not-affected (5) | production web runs thin (convox.js); inactive since 2020
- 18:38Z | ruby | puma@3.12.6 GHSA-68xg-gqqm-vgj8 | remitano/shorten-link | not-affected (5) | production web runs thin (convox.js), puma unused
- 18:38Z | ruby | puma@6.0.0 GHSA-68xg-gqqm-vgj8 | remitano/microtraining | not-affected (5) | production web runs thin (convox.js/Procfile), puma unused
- 18:39Z | ruby | puma@4.3.12 GHSA-68xg-gqqm-vgj8 | remitano/erp-portal | schedule (30) | puma in prod behind Cloudflare + k8s ingress; low practical risk
- 18:39Z | ruby | puma@4.3.12 GHSA-68xg-gqqm-vgj8 | remitano/staff-portal | schedule (30) | puma in prod behind ingress-nginx; low practical risk
- 18:39Z | ruby | puma@4.3.12 GHSA-68xg-gqqm-vgj8 | remitano/aml-screening-portal | schedule (28) | puma in prod behind k8s ingress; low practical risk
- 18:39Z | ruby | puma@4.3.12 GHSA-68xg-gqqm-vgj8 | remitano/anomaly-detection-portal | schedule (28) | puma web + cable behind Cloudflare; low practical risk
- 18:39Z | ruby | puma@5.6.4 GHSA-68xg-gqqm-vgj8 | remitano/automate | schedule (28) | puma in prod behind traefik; patch bump in 5.6 line
- 18:39Z | ruby | puma@4.3.12 GHSA-68xg-gqqm-vgj8 | remitano/azasend | schedule (32) | public remittance API on puma behind Cloudflare + ingress
- 18:39Z | ruby | puma@4.3.12 GHSA-68xg-gqqm-vgj8 | remitano/cold-wallet-portal | schedule (32) | high-value wallet portal on puma behind ingress
- 18:39Z | ruby | puma@4.3.12 GHSA-68xg-gqqm-vgj8 | remitano/kyc-service | schedule (28) | puma in prod; proxy config not in repo
- 18:39Z | ruby | puma@5.6.5 GHSA-68xg-gqqm-vgj8 | remitano/mesh-banking | schedule (30) | puma behind Cloudflare; patch bump in 5.6 line
- 18:39Z | ruby | puma@4.3.12 GHSA-68xg-gqqm-vgj8 | remitano/onchain-risk-service | schedule (28) | puma behind k8s ingress; low practical risk
- 18:40Z | ruby | puma@4.3.12 GHSA-68xg-gqqm-vgj8 | remitano/pamo-be | schedule (30) | puma web + cable behind Cloudflare; low practical risk
- 18:40Z | ruby | puma@4.3.12 GHSA-68xg-gqqm-vgj8 | remitano/pm-portal | schedule (28) | puma behind Cloudflare + k8s ingress
- 18:40Z | ruby | puma@5.6.5 GHSA-68xg-gqqm-vgj8 | remitano/remi-pro-mesh-banking | schedule (30) | puma behind Cloudflare; patch bump in 5.6 line
- 18:40Z | ruby | puma@5.6.5 GHSA-68xg-gqqm-vgj8 | remitano/remitano-pro-admin-sso | schedule (28) | admin SSO on puma behind Cloudflare
- 18:40Z | ruby | puma@4.3.12 GHSA-68xg-gqqm-vgj8 | remitano/remitano-pro-kyc-service | schedule (28) | KYC service on puma behind ingress
- 18:40Z | ruby | puma@5.6.5 GHSA-68xg-gqqm-vgj8 | remitano/remitano-pro-verify-portal | schedule (30) | public postback endpoint on puma behind ingress
- 18:40Z | ruby | puma@4.3.12 GHSA-68xg-gqqm-vgj8 | remitano/savi-be | schedule (30) | customer-facing backend on puma behind Cloudflare
- 18:40Z | ruby | puma@4.3.12 GHSA-68xg-gqqm-vgj8 | remitano/vndax-blockchain-foundation | schedule (25) | puma behind k8s ingress
- 18:40Z | ruby | puma@4.3.12 GHSA-68xg-gqqm-vgj8 | remitano/pull-request-portal | schedule (25) | internal portal on puma behind Cloudflare
- 18:40Z | ruby | puma@4.3.12 GHSA-68xg-gqqm-vgj8 | remitano/ai-portal | monitor (18) | puma in prod; idle since 2024-10; confirm if deployed
- 18:40Z | ruby | puma@4.3.6 GHSA-68xg-gqqm-vgj8 | remitano/arbitrage | monitor (15) | puma; inactive since 2021; confirm if deployed
- 18:40Z | ruby | puma@4.3.8 GHSA-68xg-gqqm-vgj8 | remitano/auto-quoter | monitor (15) | puma; inactive since 2023; confirm if deployed
- 18:40Z | ruby | puma@4.3.12 GHSA-68xg-gqqm-vgj8 | remitano/base-portal | monitor (12) | template portal; inactive since 2023
- 18:40Z | ruby | puma@3.12.6 GHSA-68xg-gqqm-vgj8 | remitano/checklist | monitor (15) | puma behind traefik; inactive since 2023
- 18:40Z | ruby | puma@4.3.12 GHSA-68xg-gqqm-vgj8 | remitano/coin-wallet-audit | monitor (18) | puma; idle since 2024-04; confirm if deployed
- 18:40Z | ruby | puma@5.6.2 GHSA-68xg-gqqm-vgj8 | remitano/liquidity | monitor (15) | puma; inactive since 2023; confirm if deployed
- 18:40Z | ruby | puma@4.3.5 GHSA-68xg-gqqm-vgj8 | remitano/messenger-portal | monitor (18) | puma; idle since 2024-11; confirm if deployed
- 18:40Z | ruby | puma@5.6.5 GHSA-68xg-gqqm-vgj8 | remitano/p2p-banking | monitor (20) | puma behind Cloudflare; idle since 2024-07; confirm if deployed
- 18:47Z | ruby-r2 | nokogiri@1.12.5 GHSA-353f-x4gh-cqq8 | remitano/smart-otp-intermediary-server | not-affected (8) | only HTML-parses Google Play page; no Schematron/XML ns input; idle since 2023
- 18:47Z | ruby-r2 | nokogiri@1.13.10 GHSA-353f-x4gh-cqq8 | remitano/microtraining | not-affected (6) | HTML parse in offline rake task only; no Schematron/XML
- 18:47Z | ruby-r2 | nokogiri@1.8.2 GHSA-353f-x4gh-cqq8 | remitano/btc-wallet | not-affected (3) | no Nokogiri usage in code; inactive since 2020
- 18:47Z | npm-r2 | next@13.4.2 GHSA-2xp9-vwfh-vxw4 | super-agi | not-affected (5) | alpine, no sharp/images config; idle fork since 2023-08
- 18:47Z | npm-r2 | next@14.1.4 GHSA-2xp9-vwfh-vxw4 | pamo-fe | not-affected (5) | no Next app (no next.config, no next/* imports)
- 18:47Z | npm-r2 | next@14.2.35 GHSA-2xp9-vwfh-vxw4 | remitano-pro-fe | not-affected (8) | stale root dep; web app on next 16.4.3, sharp 0.35.5
- 18:47Z | npm-r2 | next@14.2.5 GHSA-2xp9-vwfh-vxw4 | savi-fe | not-affected (5) | no Next app, no sharp in lockfile
- 18:47Z | npm-r2 | next@15.0.4 GHSA-2xp9-vwfh-vxw4 | azasend | not-affected (5) | ssr output export + images.unoptimized
- 18:47Z | npm-r2 | next@16.0.10 GHSA-2xp9-vwfh-vxw4 | erp-portal | not-affected (20) | node:22-alpine (musl), sharp 0.34.5; bump next 16.4.5
- 18:47Z | npm-r2 | next@16.1.6 GHSA-2xp9-vwfh-vxw4 | marketing-service | schedule (45) | admin-portal glibc + sharp 0.34.5 + optimizer on; bump next 16.4.5 or unoptimized
- 18:48Z | npm-r2 | next@16.0.10 GHSA-673q-mjm6-r5xr | erp-portal | not-affected (15) | no use cache, no cacheComponents; bump next 16.4.5
- 18:48Z | npm-r2 | next@16.1.6 GHSA-673q-mjm6-r5xr | marketing-service | not-affected (15) | no use cache, no cacheComponents; bump next 16.4.5
- 18:48Z | npm-r2 | next@13.4.2 GHSA-p293-qw3h-jr36 | super-agi | not-affected (2) | Windows-only; node:18-alpine; idle fork
- 18:48Z | npm-r2 | next@14.1.4 GHSA-p293-qw3h-jr36 | pamo-fe | not-affected (2) | Windows-only; no Next app
- 18:48Z | npm-r2 | next@14.2.35 GHSA-p293-qw3h-jr36 | remitano-pro-fe | not-affected (2) | Windows-only; stale root dep, web app on 16.4.3
- 18:48Z | npm-r2 | next@14.2.5 GHSA-p293-qw3h-jr36 | savi-fe | not-affected (2) | Windows-only; no Next app
- 18:48Z | npm-r2 | next@15.0.4 GHSA-p293-qw3h-jr36 | azasend | not-affected (2) | Windows-only; ssr output export
- 18:48Z | npm-r2 | next@16.0.10 GHSA-p293-qw3h-jr36 | erp-portal | not-affected (3) | Windows-only; node:22-alpine
- 18:48Z | npm-r2 | next@16.1.6 GHSA-p293-qw3h-jr36 | marketing-service | not-affected (3) | Windows-only; oven/bun:1 Linux
- 18:48Z | ruby-r2 | nokogiri@1.6.6.2 GHSA-fr52-4hqw-p27f | remitano/activeadmin_addons | not-affected (2) | gem dev lockfile; no XInclude/XPointer
- 18:48Z | ruby-r2 | nokogiri@1.6.7.2 GHSA-fr52-4hqw-p27f | remitano/fix-db-schema-conflicts | not-affected (2) | gem spec/test-app lockfile; never deployed
- 18:48Z | ruby-r2 | nokogiri@1.7.0.1 GHSA-fr52-4hqw-p27f | remitano/stress-tests | not-affected (2) | local ruby-jmeter DSL; not deployed; idle since 2019
- 18:48Z | ruby-r2 | nokogiri@1.10.3 GHSA-cr5j-953j-xw5p | remitano/pr-scoring | not-affected (2) | CSS::Tokenizer#load_file never called; local script
- 18:48Z | ruby-r2 | nokogiri@1.10.3 GHSA-cr5j-953j-xw5p | remitano/screening | not-affected (2) | CSS::Tokenizer#load_file never called; inactive since 2020
- 18:48Z | ruby-r2 | nokogiri@1.6.6.2 GHSA-cr5j-953j-xw5p | remitano/activeadmin_addons | not-affected (2) | gem dev lockfile; load_file unused
- 18:48Z | ruby-r2 | nokogiri@1.6.7.2 GHSA-cr5j-953j-xw5p | remitano/fix-db-schema-conflicts | not-affected (2) | gem test-app lockfile; load_file unused
- 18:48Z | ruby-r2 | nokogiri@1.7.0.1 GHSA-cr5j-953j-xw5p | remitano/stress-tests | not-affected (2) | local jmeter DSL; load_file unused
- 18:48Z | ruby-r2 | nokogiri@1.8.0 GHSA-cr5j-953j-xw5p | remitano/work_shift | not-affected (2) | gem dev lockfile; load_file unused; idle since 2017
- 18:48Z | ruby-r2 | nokogiri@1.6.6.2 GHSA-qxcg-xjjg-66mj | remitano/activeadmin_addons | not-affected (2) | gem dev lockfile; no XSLT
- 18:48Z | ruby-r2 | nokogiri@1.6.7.2 GHSA-qxcg-xjjg-66mj | remitano/fix-db-schema-conflicts | not-affected (2) | gem test-app lockfile; no XSLT
- 18:48Z | ruby-r2 | nokogiri@1.7.0.1 GHSA-qxcg-xjjg-66mj | remitano/stress-tests | not-affected (2) | local jmeter DSL; no XSLT
- 18:48Z | ruby-r2 | nokogiri@1.8.0 GHSA-qxcg-xjjg-66mj | remitano/work_shift | not-affected (2) | gem dev lockfile; no XSLT
- 18:49Z | ruby-r2 | puma@3.12.1 GHSA-h99w-9q5r-gjq9 | remitano/screening | not-affected (5) | production web runs thin (convox.js); inactive since 2020
- 18:49Z | ruby-r2 | puma@3.12.6 GHSA-h99w-9q5r-gjq9 | remitano/img | not-affected (5) | production web runs thin (convox.js), puma unused
- 18:49Z | ruby-r2 | puma@3.12.6 GHSA-h99w-9q5r-gjq9 | remitano/shorten-link | not-affected (5) | production web runs thin (convox.js); active repo, drop or bump puma
- 18:49Z | ruby-r2 | puma@3.12.6 GHSA-h99w-9q5r-gjq9 | remitano/checklist | monitor (15) | puma behind traefik; inactive since 2023
- 18:49Z | ruby-r2 | puma@4.3.5 GHSA-h99w-9q5r-gjq9 | remitano/messenger-portal | monitor (18) | puma; idle since 2024-11; confirm if deployed
- 18:49Z | ruby-r2 | puma@4.3.6 GHSA-h99w-9q5r-gjq9 | remitano/arbitrage | monitor (15) | puma; inactive since 2021; confirm if deployed
- 18:49Z | ruby-r2 | puma@4.3.8 GHSA-h99w-9q5r-gjq9 | remitano/auto-quoter | monitor (15) | puma; inactive since 2023; confirm if deployed
- 18:49Z | ruby-r2 | puma@5.6.2 GHSA-h99w-9q5r-gjq9 | remitano/liquidity | monitor (15) | puma; inactive since 2023; patch bump to 5.6.9 if live
- 18:49Z | ruby-r2 | rack@1.5.2 GHSA-wq4h-7r42-5hrr | remitano/after_commit_queue | not-affected (2) | gem dev lockfile; no CommonLogger/Lint
- 18:49Z | ruby-r2 | rack@1.5.5 GHSA-wq4h-7r42-5hrr | remitano/activeadmin_addons | not-affected (2) | gem dev lockfile; no CommonLogger/Lint
- 18:49Z | ruby-r2 | rack@1.6.13 GHSA-wq4h-7r42-5hrr | remitano/fiat-wallet | monitor (8) | thin + Rails 4.2 logger, no CommonLogger/Lint; inactive since 2022
- 18:49Z | ruby-r2 | rack@1.6.13 GHSA-wq4h-7r42-5hrr | remitano/http_compact_log | not-affected (2) | gem; requires rack but no CommonLogger/Lint
- 18:49Z | ruby-r2 | rack@1.6.13 GHSA-wq4h-7r42-5hrr | remitano/reduce_scout_transactions | not-affected (2) | gem dev lockfile; no CommonLogger/Lint
- 18:49Z | ruby-r2 | rack@1.6.4 GHSA-wq4h-7r42-5hrr | remitano/fix-db-schema-conflicts | not-affected (2) | gem spec/test-app lockfile; never deployed
- 18:49Z | ruby-r2 | rack@1.6.5 GHSA-wq4h-7r42-5hrr | remitano/netverify | not-affected (2) | API-client gem; rack only in dev lockfile
- 18:49Z | ruby-r2 | rack@1.6.8 GHSA-wq4h-7r42-5hrr | remitano/work_shift | not-affected (2) | gem dev lockfile; no CommonLogger/Lint
- 18:49Z | npm-r2 | lodash@0.9.2 GHSA-jf85-cpcp-j695 | bitcore-wallet-client | not-affected (2) | dev-only via grunt/grunt-jsdox; idle since 2018-05
- 18:49Z | npm-r2 | vm2@3.9.3 GHSA-whpj-8f3w-67p5 | mobile-app | not-affected (3) | via appcenter-cli/code-push PAC resolver, dev tooling only
- 18:49Z | npm-r2 | url-parse@1.5.1 GHSA-hgjh-723h-mx2j | mobile-app | not-affected (5) | pinned but never imported; allow-list uses own parser
- 18:49Z | npm-r2 | url-parse@1.5.1 GHSA-hgjh-723h-mx2j | remigpt | not-affected (3) | only via sockjs-client (CRA dev server)
- 18:49Z | npm-r2 | crypto-js@4.1.1 GHSA-xwcq-pm8m-c4vf | banking | not-affected (5) | zenith_bank AES with explicit key, no PBKDF2
- 18:50Z | go-stdlib-r2 | stdlib@1.13.5 GO-2021-0319 | go | not-affected (5) | no crypto/elliptic use in repo code; EOL Go 1.13.5, idle since 2024-11
- 18:50Z | go-stdlib-r2 | stdlib@1.13.5 GO-2025-3563 | go | monitor (15) | real golang:1.13.5 net/http server; needs bad front proxy; confirm deploy or archive
- 18:50Z | go-stdlib-r2 | stdlib@1.22.10 GO-2025-3563 | dax-admin | not-affected (5) | library go directive; stdlib comes from consuming service toolchain
- 18:50Z | go-stdlib-r2 | stdlib@1.22.10 GO-2025-3563 | remitano-pro-admin | not-affected (5) | library go directive; stdlib comes from consuming service toolchain
- 18:50Z | go-stdlib-r2 | stdlib@1.23.3 GO-2025-3563 | aml-transaction-monitoring | not-affected (3) | contract lib go directive; service built on golang:1.26.6
- 18:50Z | go-stdlib-r2 | stdlib@1.23.3 GO-2025-3563 | execution-engine | not-affected (3) | contract lib go directive; service built on golang:1.27.3
- 18:50Z | go-libs-r2 | golang.org/x/crypto@v0.31.0 GO-2026-5006 | dax-admin, remitano-pro-admin | not-affected (3) | go list -deps: only x/crypto/acme compiled, no ssh/*
- 18:50Z | go-libs-r2 | golang.org/x/crypto@v0.31.0 GO-2026-5017 | dax-admin, remitano-pro-admin | not-affected (3) | go list -deps: only x/crypto/acme compiled, no ssh/*
- 18:50Z | go-libs-r2 | golang.org/x/crypto@v0.31.0 GO-2026-5020 | dax-admin, remitano-pro-admin | not-affected (3) | go list -deps: only x/crypto/acme compiled, no ssh/*
- 18:50Z | go-libs-r2 | golang.org/x/crypto@v0.31.0 GO-2026-5005 | dax-admin, remitano-pro-admin | not-affected (3) | go list -deps: only x/crypto/acme compiled, no ssh/*
- 18:50Z | go-libs-r2 | golang.org/x/crypto@v0.31.0 GO-2026-5019 | dax-admin, remitano-pro-admin | not-affected (3) | go list -deps: only x/crypto/acme compiled, no ssh/*
- 18:50Z | go-stdlib-r2 | stdlib@1.23.3 GO-2025-3563 | crypto-wallet-coordinator | not-affected (2) | lbe_golden is a dev fixture generator, no net/http
- 18:50Z | go-stdlib-r2 | stdlib@1.23.3 GO-2025-3563 | fireblocks-services | not-affected (2) | lbe_golden is a dev fixture generator, no net/http
- 18:50Z | go-stdlib-r2 | stdlib@1.23.3 GO-2025-3563 | dax-signer | not-affected (2) | HMAC library, no net/http, no binary
- 18:50Z | go-stdlib-r2 | stdlib@1.23.3 GO-2025-3563 | signer | not-affected (2) | signing library, no net/http, no binary
- 18:50Z | go-stdlib-r2 | stdlib@1.24.0 GO-2025-3563 | finance-ledger-portal | false-positive (2) | built via go.work go 1.25.0 on golang:1.25, outside range
- 18:50Z | go-stdlib-r2 | stdlib@1.23.3 GO-2025-3563 | poc-key-portal-v2 | not-affected (2) | local SoftHSM PoC, not deployed; idle since 2025-12
- 18:51Z | go-libs-r2 | golang.org/x/crypto@v0.45.0 GO-2026-5006 | azasend-za-trading-engine, dax-bot-service, dax-fiat-service, finance-admin-tool, finance-ledger-portal, go-base-portal, remitano-pro-be | not-affected (3) | go list -deps on all v0.45.0 modules: no x/crypto/ssh*
- 18:51Z | go-libs-r2 | golang.org/x/crypto@v0.45.0 GO-2026-5017 | azasend-za-trading-engine, dax-bot-service, dax-fiat-service, finance-admin-tool, finance-ledger-portal, go-base-portal, remitano-pro-be | not-affected (3) | go list -deps on all v0.45.0 modules: no x/crypto/ssh*
- 18:51Z | go-libs-r2 | golang.org/x/crypto@v0.45.0 GO-2026-5020 | azasend-za-trading-engine, dax-bot-service, dax-fiat-service, finance-admin-tool, finance-ledger-portal, go-base-portal, remitano-pro-be | not-affected (3) | go list -deps on all v0.45.0 modules: no x/crypto/ssh*
- 18:51Z | go-libs-r2 | golang.org/x/crypto@v0.45.0 GO-2026-5005 | azasend-za-trading-engine, dax-bot-service, dax-fiat-service, finance-admin-tool, finance-ledger-portal, go-base-portal, remitano-pro-be | not-affected (3) | go list -deps on all v0.45.0 modules: no x/crypto/ssh*
- 18:51Z | go-libs-r2 | golang.org/x/crypto@v0.45.0 GO-2026-5019 | azasend-za-trading-engine, dax-bot-service, dax-fiat-service, finance-admin-tool, finance-ledger-portal, go-base-portal, remitano-pro-be | not-affected (3) | go list -deps on all v0.45.0 modules: no x/crypto/ssh*
- 18:51Z | go-stdlib-r2 | stdlib@1.13.5 GO-2026-4337 | go | not-affected (5) | no TLS config mutation or GetConfigForClient; EOL Go 1.13.5 idle repo
- 18:51Z | go-stdlib-r2 | stdlib@1.22.10 GO-2026-4337 | dax-admin | not-affected (5) | library go directive; no TLS config code
- 18:51Z | go-stdlib-r2 | stdlib@1.22.10 GO-2026-4337 | remitano-pro-admin | not-affected (5) | library go directive; no TLS config code
- 18:51Z | go-stdlib-r2 | stdlib@1.23.3 GO-2026-4337 | aml-transaction-monitoring | not-affected (2) | contract lib; service on golang:1.26.6 (fixed)
- 18:51Z | go-stdlib-r2 | stdlib@1.23.3 GO-2026-4337 | execution-engine | not-affected (2) | contract lib; service on golang:1.27.3 (fixed)
- 18:51Z | go-stdlib-r2 | stdlib@1.23.3 GO-2026-4337 | crypto-wallet-coordinator | not-affected (2) | dev fixture generator, no TLS
- 18:51Z | go-stdlib-r2 | stdlib@1.23.3 GO-2026-4337 | fireblocks-services | not-affected (2) | dev fixture generator, no TLS
- 18:51Z | go-stdlib-r2 | stdlib@1.23.3 GO-2026-4337 | dax-signer | not-affected (2) | HMAC library, no TLS
- 18:51Z | go-stdlib-r2 | stdlib@1.23.3 GO-2026-4337 | signer | not-affected (2) | signing library, no TLS
- 18:51Z | go-stdlib-r2 | stdlib@1.23.3 GO-2026-4337 | poc-key-portal-v2 | not-affected (2) | local SoftHSM PoC, not deployed
- 18:51Z | go-libs-r2 | golang.org/x/crypto@v0.48.0 GO-2026-5006 | dax-be-sim, execution-engine, finance-ledger-portal, lpex-reporting-service | not-affected (3) | go list -deps on all v0.48.0 modules: no x/crypto/ssh*
- 18:51Z | go-libs-r2 | golang.org/x/crypto@v0.48.0 GO-2026-5017 | dax-be-sim, execution-engine, finance-ledger-portal, lpex-reporting-service | not-affected (3) | go list -deps on all v0.48.0 modules: no x/crypto/ssh*
- 18:51Z | go-libs-r2 | golang.org/x/crypto@v0.48.0 GO-2026-5020 | dax-be-sim, execution-engine, finance-ledger-portal, lpex-reporting-service | not-affected (3) | go list -deps on all v0.48.0 modules: no x/crypto/ssh*
- 18:51Z | go-libs-r2 | golang.org/x/crypto@v0.48.0 GO-2026-5005 | dax-be-sim, execution-engine, finance-ledger-portal, lpex-reporting-service | not-affected (3) | go list -deps on all v0.48.0 modules: no x/crypto/ssh*
- 18:51Z | go-libs-r2 | golang.org/x/crypto@v0.48.0 GO-2026-5019 | dax-be-sim, execution-engine, finance-ledger-portal, lpex-reporting-service | not-affected (3) | go list -deps on all v0.48.0 modules: no x/crypto/ssh*
- 18:51Z | go-libs-r2 | golang.org/x/crypto@v0.49.0 GO-2026-5006 | market-data-service | not-affected (3) | go list -deps (scratch modfile, go1.27 lowered): no x/crypto/ssh*
- 18:51Z | go-libs-r2 | golang.org/x/crypto@v0.49.0 GO-2026-5017 | market-data-service | not-affected (3) | go list -deps (scratch modfile, go1.27 lowered): no x/crypto/ssh*
- 18:51Z | go-libs-r2 | golang.org/x/crypto@v0.49.0 GO-2026-5020 | market-data-service | not-affected (3) | go list -deps (scratch modfile, go1.27 lowered): no x/crypto/ssh*
- 18:51Z | go-libs-r2 | golang.org/x/crypto@v0.49.0 GO-2026-5005 | market-data-service | not-affected (3) | go list -deps (scratch modfile, go1.27 lowered): no x/crypto/ssh*
- 18:51Z | go-libs-r2 | golang.org/x/crypto@v0.49.0 GO-2026-5019 | market-data-service | not-affected (3) | go list -deps (scratch modfile, go1.27 lowered): no x/crypto/ssh*
- 18:52Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-4337 | azasend-za-be | not-affected (8) | real golang:1.24.2 but no CA mutation/GetConfigForClient; EOL Go bump
- 18:52Z | go-stdlib-r2 | stdlib@1.24.6 GO-2026-4337 | azasend-za-trading-engine | not-affected (8) | no CA mutation; side issue InsecureSkipVerify on exchange proxy conns
- 18:52Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-4337 | dax-bot-service | not-affected (4) | deployed on golang:1.25 floating; static CA pools only
- 18:52Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-4337 | dax-external-liquidity-balance-manager | not-affected (6) | no tls.Config at all; build toolchain unverified
- 18:52Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-4337 | dax-fiat-service | not-affected (4) | deployed on golang:1.25 floating; static CA pools only
- 18:52Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-4337 | finance-admin-tool | not-affected (4) | deployed on golang:1.25 floating; no TLS config code
- 18:52Z | go-stdlib-r2 | stdlib@1.24.0 GO-2026-4337 | finance-ledger-portal | not-affected (3) | built via go.work 1.25.0 on golang:1.25; no TLS config
- 18:52Z | go-stdlib-r2 | stdlib@1.25.0 GO-2026-4337 | finance-ledger-portal | not-affected (2) | e2e test module, dropped from runtime build
- 18:52Z | go-libs-r2 | google.golang.org/grpc@v1.75.0 GO-2026-4762 | 11 repos (azasend-za-be ... remitano-pro-be) | not-affected (5) | grpc client-only, no grpc.NewServer anywhere
- 18:52Z | go-libs-r2 | google.golang.org/grpc@v1.67.3 GO-2026-4762 | aml-transaction-monitoring | not-affected (10) | server has HMAC auth + FullMethod allow-list, fails closed on slash-less path
- 18:52Z | go-libs-r2 | google.golang.org/grpc@v1.67.3 GO-2026-4762 | dax-external-liquidity-balance-manager | not-affected (3) | indirect grpc client only, no server
- 18:52Z | go-libs-r2 | google.golang.org/grpc@v1.67.1 GO-2026-4762 | aml-transaction-monitoring (contract) | not-affected (5) | library module, no FullMethod logic, root pins v1.67.3
- 18:52Z | go-libs-r2 | google.golang.org/grpc@v1.67.1 GO-2026-4762 | execution-engine (contract) | not-affected (5) | generated stubs library, no server
- 18:52Z | go-stdlib-r2 | stdlib@1.24.6 GO-2026-4337 | dax-be-sim | not-affected (2) | mongodb-bench operator tool, no TLS config
- 18:52Z | go-stdlib-r2 | stdlib@1.24.6 GO-2026-4337 | dax-fiat-service | not-affected (2) | loadtest client module, no TLS config
- 18:52Z | go-stdlib-r2 | stdlib@1.24.6 GO-2026-4337 | finance-admin-tool | not-affected (2) | loadtest client module, no TLS config
- 18:52Z | go-stdlib-r2 | stdlib@1.24.6 GO-2026-4337 | go-base-portal | not-affected (2) | loadtest client module, no TLS config
- 18:52Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-4337 | go-base-portal | not-affected (8) | real golang:1.24.2, no CA mutation; EOL Go bump
- 18:52Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-4337 | lpex-bankgw-simulation | not-affected (6) | simulator on golang:1.24.2, no TLS config
- 18:52Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-4337 | lpex-reporting-service | not-affected (8) | golang:1.24.2, static CA pools only; EOL Go bump
- 18:52Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-4337 | marketing-service | not-affected (8) | golang:1.24.2, no TLS config; EOL Go bump
- 18:52Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-4337 | trading-engine | not-affected (5) | golang:1.24.2, no TLS config; idle since 2025-08, confirm deploy
- 18:52Z | go-libs-r2 | google.golang.org/grpc@v1.67.1 GO-2026-4762 | market-data-service | not-affected (3) | grpc client only (quoting-engine stubs), no server
- 18:52Z | go-libs-r2 | google.golang.org/grpc@v1.67.1 GO-2026-4762 | quoting-engine (contract) | not-affected (5) | stubs lib, checked v1.0.2 from modcache; clone failed (SSH DNS)
- 18:52Z | go-libs-r2 | google.golang.org/grpc@v1.67.1 GO-2026-4762 | quoting-engine (qe-client/go) | not-affected (5) | client lib; clone failed (SSH DNS), medium confidence
- 18:52Z | go-libs-r2 | google.golang.org/grpc@v1.78.0 GO-2026-4762 | execution-engine | not-affected (10) | server auth is method-agnostic HMAC signer; bump to 1.79.3 cheap
- 18:52Z | go-libs-r2 | google.golang.org/grpc@v1.31.1 GO-2026-4762 | go | not-affected (5) | no FullMethod authz; repo idle since 2024-11, confirm deploy/archive
- 18:53Z | go-stdlib-r2 | stdlib@1.13.5 GO-2026-6612 | go | not-affected (5) | plaintext HTTP/1.1 server, no TLS/h2c; EOL Go 1.13.5 idle repo
- 18:53Z | go-stdlib-r2 | stdlib@1.22.10 GO-2026-6612 | dax-admin | not-affected (5) | library go directive; consumers choose toolchain
- 18:53Z | go-stdlib-r2 | stdlib@1.22.10 GO-2026-6612 | remitano-pro-admin | not-affected (5) | library go directive; consumers choose toolchain
- 18:53Z | go-stdlib-r2 | stdlib@1.26.6 GO-2026-6612 | remitano-pro-admin | not-affected (2) | CI publish workflow pin only; bump to 1.26.9+
- 18:53Z | go-stdlib-r2 | stdlib@1.23.3 GO-2026-6612 | aml-transaction-monitoring | not-affected (2) | contract lib go directive
- 18:53Z | go-stdlib-r2 | stdlib@1.23.3 GO-2026-6612 | execution-engine | not-affected (2) | contract lib; service on golang:1.27.3 (fixed)
- 18:53Z | go-stdlib-r2 | stdlib@1.27.0 GO-2026-6612 | market-data-service | false-positive (1) | contract lib; service on golang:1.27.3 (fixed)
- 18:53Z | go-stdlib-r2 | stdlib@1.27.0 GO-2026-6612 | ledger-balance-engine | false-positive (1) | go.work toolchain go1.27.3 and golang:1.27.3 image (fixed)
- 18:53Z | go-libs-r2 | golang.org/x/net@v0.0.0-20201110031124 GO-2026-6612 | go | not-affected (5) | no x/net http2.Server/h2c use; repo idle since 2024-11
- 18:53Z | go-libs-r2 | golang.org/x/net@v0.0.0-20210326060303 GO-2026-6612 | rpl-token-registry | not-affected (2) | automerge CLI, http client only; idle since 2023-04
- 18:53Z | go-libs-r2 | github.com/beego/beego/v2@v2.2.0 GO-2025-3585 | dax-admin, remitano-pro-admin | not-affected (5) | RenderForm never called; beego only in optional adapter/beego2
- 18:53Z | go-libs-r2 | github.com/gin-gonic/gin@v1.3.0 GO-2024-2955 | aml-transaction-monitoring, dax-admin, remitano-pro-admin | false-positive (2) | Go vulndb: only gin-contrib/cors affected; GHSA adds gin
- 18:53Z | go-stdlib-r2 | stdlib@1.23.3 GO-2026-6612 | crypto-wallet-coordinator | not-affected (2) | dev fixture generator, no HTTP server
- 18:53Z | go-stdlib-r2 | stdlib@1.23.3 GO-2026-6612 | fireblocks-services | not-affected (2) | dev fixture generator, no HTTP server
- 18:53Z | go-stdlib-r2 | stdlib@1.23.3 GO-2026-6612 | dax-signer | not-affected (2) | HMAC library, no net/http
- 18:53Z | go-stdlib-r2 | stdlib@1.23.3 GO-2026-6612 | signer | not-affected (2) | signing library, no net/http
- 18:53Z | go-stdlib-r2 | stdlib@1.23.3 GO-2026-6612 | poc-key-portal-v2 | not-affected (2) | local PoC, plaintext HTTP/1.1
- 18:53Z | go-stdlib-r2 | stdlib@1.24.6 GO-2026-6612 | dax-be-sim | not-affected (2) | mongodb-bench operator tool
- 18:53Z | go-stdlib-r2 | stdlib@1.24.6 GO-2026-6612 | dax-fiat-service | not-affected (2) | loadtest client module
- 18:53Z | go-stdlib-r2 | stdlib@1.24.6 GO-2026-6612 | finance-admin-tool | not-affected (2) | loadtest client module
- 18:53Z | go-stdlib-r2 | stdlib@1.24.6 GO-2026-6612 | go-base-portal | not-affected (2) | loadtest client module
- 18:53Z | go-stdlib-r2 | stdlib@1.25.0 GO-2026-6612 | finance-ledger-portal | not-affected (2) | e2e test module, dropped from runtime build
- 18:53Z | go-stdlib-r2 | stdlib@1.26.2 GO-2026-6612 | dax-fe | not-affected (2) | CI e2e runner image only
- 18:54Z | go-stdlib-r2 | stdlib@1.26.6 GO-2026-6612 | aml-transaction-monitoring | not-affected (10) | real golang:1.26.6; grpc-go + plaintext HTTP/1.1 only; patch bump 1.26.9+
- 18:54Z | go-stdlib-r2 | stdlib@1.26.2 GO-2026-6612 | dax-be-sim | not-affected (10) | real golang:1.26.2; no TLS/h2c server; patch bump 1.26.9+
- 18:54Z | go-stdlib-r2 | stdlib@1.26.8 GO-2026-6612 | fiat-service | not-affected (10) | real golang:1.26.8; no TLS/h2c server; patch bump 1.26.9+
- 18:54Z | go-stdlib-r2 | stdlib@1.26.1 GO-2026-6612 | lpex-trading-engine-explorer | not-affected (8) | toolchain go1.26.4; no TLS/h2c server; bump toolchain
- 18:55Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-6612 | azasend-za-be | not-affected (8) | real golang:1.24.2; no TLS/h2c server; EOL Go bump
- 18:55Z | go-stdlib-r2 | stdlib@1.24.6 GO-2026-6612 | azasend-za-trading-engine | not-affected (8) | real golang:1.24.6; no TLS/h2c server; EOL Go bump
- 18:55Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-6612 | dax-bot-service | not-affected (8) | deployed golang:1.25 (no fix); no TLS/h2c server; bump to 1.26.9+
- 18:55Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-6612 | dax-external-liquidity-balance-manager | not-affected (7) | no TLS/h2c server; build toolchain unverified
- 18:55Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-6612 | dax-fiat-service | not-affected (8) | deployed golang:1.25 (no fix); no TLS/h2c server
- 18:55Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-6612 | finance-admin-tool | not-affected (8) | deployed golang:1.25 (no fix); no TLS/h2c server
- 18:55Z | go-stdlib-r2 | stdlib@1.24.0 GO-2026-6612 | finance-ledger-portal | not-affected (7) | built on golang:1.25 (no fix); no TLS/h2c server
- 18:55Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-6612 | go-base-portal | not-affected (8) | real golang:1.24.2; no TLS/h2c server; EOL Go bump
- 18:55Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-6612 | lpex-bankgw-simulation | not-affected (6) | simulator; no TLS/h2c server
- 18:55Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-6612 | lpex-reporting-service | not-affected (8) | real golang:1.24.2; no TLS/h2c server; EOL Go bump
- 18:55Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-6612 | marketing-service | not-affected (8) | real golang:1.24.2; no TLS/h2c server; EOL Go bump
- 18:55Z | go-stdlib-r2 | stdlib@1.24.2 GO-2026-6612 | trading-engine | not-affected (5) | no TLS/h2c server; idle since 2025-08, confirm deploy
- 02:38Z | go-r3 | golang.org/x/crypto@v0.0.0-20200820211705 GO-2026-5023 | remitano/go | false-positive (3) | below Go vulndb introduced 0.43.0 (GHSA says 0)
- 02:38Z | vm2-r3 | vm2@3.9.3 GHSA-47x8-96vw-5wg6 | remitano/mobile-app | not-affected (8) | release CLI chain (appcenter-cli/code-push) via PAC proxy only; not in app bundle
- 02:39Z | go-r3 | golang.org/x/crypto@v0.0.0-20210817164053 GO-2026-5023 | remitano/rpl-token-registry | false-positive (3) | below Go vulndb introduced 0.43.0 (GHSA says 0)
- 02:39Z | go-r3 | golang.org/x/crypto@v0.0.0-20220622213112 GO-2026-5023 | remitano/poc-key-portal-v2 | false-positive (3) | below Go vulndb introduced 0.43.0 (GHSA says 0)
- 02:39Z | go-r3 | golang.org/x/crypto@v0.26.0 GO-2026-5023 | remitano/dax-be-sim | false-positive (3) | below Go vulndb introduced 0.43.0 (GHSA says 0)
- 02:39Z | go-r3 | golang.org/x/crypto@v0.37.0 GO-2026-5023 | remitano/trading-engine | false-positive (3) | below Go vulndb introduced 0.43.0 (GHSA says 0)
- 02:39Z | go-r3 | golang.org/x/crypto@v0.38.0 GO-2026-5023 | remitano/dax-external-liquidity-balance-manager | false-positive (3) | below Go vulndb introduced 0.43.0 (GHSA says 0)
- 02:39Z | go-r3 | golang.org/x/crypto@v0.39.0 GO-2026-5023 | remitano/azasend-za-trading-engine (amm_engine) | false-positive (3) | below Go vulndb introduced 0.43.0 (GHSA says 0)
- 02:39Z | go-r3 | golang.org/x/crypto@v0.41.0 GO-2026-5023 | remitano/azasend-za-be | false-positive (3) | below Go vulndb introduced 0.43.0 (GHSA says 0)
- 02:39Z | go-r3 | golang.org/x/crypto@v0.42.0 GO-2026-5023 | remitano/dax-fiat-service,fiat-service,finance-admin-tool,go-base-portal,lpex-bankgw-simulation | false-positive (3) | below Go vulndb introduced 0.43.0 (GHSA says 0)
- 02:39Z | rails-r3 | activestorage@5.2.3 GHSA-w749-p3v6-hccq | remitano/screening | not-affected (3) | no has_*_attached or variant calls; idle since 2020
- 02:39Z | rails-r3 | activestorage@5.2.4.2 GHSA-w749-p3v6-hccq | remitano/capital_reporter | not-affected (2) | engine gem dev lockfile; no attachments
- 02:39Z | rails-r3 | activestorage@5.2.4.4 GHSA-w749-p3v6-hccq | remitano/shorten-link | not-affected (6) | AS loaded but no attachments or variants; bump to 5.2.6.3+ when touched
- 02:39Z | rails-r3 | activestorage@5.2.4.5 GHSA-w749-p3v6-hccq | remitano/remitano-social | not-affected (3) | no attachments or variants; idle since 2021
- 02:39Z | rails-r3 | activestorage@6.0.3.6 GHSA-w749-p3v6-hccq | remitano/arbitrage | not-affected (3) | no attachments or variants; idle since 2021
- 02:39Z | rails-r3 | activestorage@6.0.3.6 GHSA-w749-p3v6-hccq | remitano/messenger-portal | not-affected (5) | AS engine loaded but no attachments or variants
- 02:39Z | rails-r3 | activestorage@6.0.3.7 GHSA-w749-p3v6-hccq | remitano/img | not-affected (6) | uploads via CarrierWave MiniMagick, not Active Storage
- 02:39Z | rails-r3 | activestorage@6.0.3.7 GHSA-w749-p3v6-hccq | remitano/liquidity | not-affected (3) | active_storage/engine require commented out
- 02:39Z | rails-r3 | activestorage@6.1.3.2 GHSA-w749-p3v6-hccq | remitano/auto-quoter | not-affected (4) | AS engine loaded but no attachments or variants
- 02:39Z | rails-r3 | activestorage@6.1.3.2 GHSA-w749-p3v6-hccq | remitano/statistics | not-affected (2) | gem dev lockfile; no attachments
- 02:39Z | vm2-r3 | vm2@3.9.3 GHSA-76w7-j9cq-rx2j | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:39Z | vm2-r3 | vm2@3.9.3 GHSA-rp36-8xq3-r6c4 | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:39Z | vm2-r3 | vm2@3.9.3 GHSA-88hf-g992-jg85 | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:39Z | vm2-r3 | vm2@3.9.3 GHSA-g644-9gfx-q4q4 | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:39Z | vm2-r3 | vm2@3.9.3 GHSA-j3hm-6rg5-mchv | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:39Z | vm2-r3 | vm2@3.9.3 GHSA-qcp4-v2jj-fjx8 | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:39Z | vm2-r3 | vm2@3.9.3 GHSA-v6mx-mf47-r5wg | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:39Z | go-r3 | golang.org/x/crypto@v0.46.0 GO-2026-5023 | remitano/azasend-za-trading-engine (finance_ledger,ledger_service) | not-affected (8) | x/crypto/ssh not in go list -deps; bump to v0.52.0 optional
- 02:39Z | go-r3 | golang.org/x/crypto@v0.47.0 GO-2026-5023 | remitano/marketing-service | not-affected (8) | x/crypto/ssh not in go list -deps; bump to v0.52.0 optional
- 02:39Z | go-r3 | golang.org/x/crypto@v0.51.0 GO-2026-5023 | remitano/lpex-trading-core (pkg/partition_pin) | not-affected (8) | x/crypto/ssh not in go list -deps; bump to v0.52.0 optional
- 02:40Z | rails-r3 | activerecord@4.1.13 GHSA-3hhc-qp5v-9p2j | remitano/activeadmin_addons | not-affected (2) | gem dev lockfile; no serialized columns
- 02:40Z | rails-r3 | activerecord@6.0.3.4 GHSA-3hhc-qp5v-9p2j | remitano/activeadmin_simplemde | not-affected (2) | gem dev lockfile; no serialized columns
- 02:40Z | rails-r3 | activerecord@4.0.0 GHSA-3hhc-qp5v-9p2j | remitano/after_commit_queue | not-affected (2) | gem dev lockfile; no serialized columns
- 02:40Z | rails-r3 | activerecord@5.2.4.2 GHSA-3hhc-qp5v-9p2j | remitano/capital_reporter | not-affected (2) | engine gem dev lockfile; no serialized columns
- 02:40Z | rails-r3 | activerecord@4.2.5.2 GHSA-3hhc-qp5v-9p2j | remitano/fix-db-schema-conflicts | not-affected (1) | spec test-app fixture lockfile
- 02:40Z | rails-r3 | activerecord@4.2.11.1 GHSA-3hhc-qp5v-9p2j | remitano/reduce_scout_transactions | not-affected (2) | gem dev lockfile; no serialized columns
- 02:40Z | rails-r3 | activerecord@6.1.3.2 GHSA-3hhc-qp5v-9p2j | remitano/statistics | not-affected (2) | gem dev lockfile; no serialized columns
- 02:40Z | rails-r3 | activerecord@4.2.8 GHSA-3hhc-qp5v-9p2j | remitano/work_shift | not-affected (3) | engine dev lockfile; engine has YAML serialize, host apps in scope; idle 2017
- 02:40Z | rails-r3 | activerecord@5.2.3 GHSA-3hhc-qp5v-9p2j | remitano/pr-scoring | not-affected (2) | Jets script, AR transitive only, no models; idle 2020
- 02:40Z | vm2-r3 | vm2@3.9.3 GHSA-5h3f-q97h-ccvc | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:40Z | vm2-r3 | vm2@3.9.3 GHSA-fcqc-726x-5wfc | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:40Z | vm2-r3 | vm2@3.9.3 GHSA-m5w8-4gq2-6f8x | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:40Z | vm2-r3 | vm2@3.9.3 GHSA-pq68-rvw4-xp4r | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:40Z | vm2-r3 | vm2@3.9.3 GHSA-xj72-wvfv-8985 | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:40Z | vm2-r3 | vm2@3.9.3 GHSA-489w-w794-jq94 | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:40Z | vm2-r3 | vm2@3.9.3 GHSA-m4wx-m65x-ghrr | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:40Z | vm2-r3 | vm2@3.9.3 GHSA-rjf2-j2r6-q8gr | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:41Z | rails-r3 | activerecord@6.0.3.6 GHSA-3hhc-qp5v-9p2j | remitano/arbitrage | monitor (12) | YAML omniauth_hash column; needs DB write; idle 2021
- 02:41Z | rails-r3 | activerecord@6.0.3.6 GHSA-3hhc-qp5v-9p2j | remitano/messenger-portal | monitor (22) | YAML omniauth_hash column; needs DB write; bump 6.0.5.1+
- 02:41Z | rails-r3 | activerecord@6.1.3.2 GHSA-3hhc-qp5v-9p2j | remitano/auto-quoter | monitor (18) | YAML omniauth_hash column; needs DB write; bump 6.1.6.1+
- 02:41Z | rails-r3 | activerecord@4.2.10 GHSA-3hhc-qp5v-9p2j | remitano/btc-wallet | monitor (15) | YAML details and omniauth_hash columns; no 4.2 fix; idle 2020
- 02:41Z | rails-r3 | activerecord@4.2.10 GHSA-3hhc-qp5v-9p2j | remitano/fiat-wallet | monitor (15) | YAML Array and omniauth_hash columns; no 4.2 fix; idle 2022
- 02:41Z | rails-r3 | activerecord@6.0.3.7 GHSA-3hhc-qp5v-9p2j | remitano/img | monitor (22) | YAML omniauth_hash column; needs DB write; bump 6.0.5.1+
- 02:41Z | rails-r3 | activerecord@6.0.3.7 GHSA-3hhc-qp5v-9p2j | remitano/liquidity | monitor (18) | YAML omniauth_hash column; needs DB write; bump 6.0.5.1+
- 02:41Z | rails-r3 | activerecord@5.2.4.5 GHSA-3hhc-qp5v-9p2j | remitano/remitano-social | monitor (12) | YAML omniauth_hash on admin_user and auth_id; idle 2021
- 02:41Z | rails-r3 | activerecord@5.2.3 GHSA-3hhc-qp5v-9p2j | remitano/screening | monitor (10) | YAML omniauth_hash column; idle 2020
- 02:41Z | rails-r3 | activerecord@5.2.4.4 GHSA-3hhc-qp5v-9p2j | remitano/shorten-link | monitor (22) | YAML omniauth_hash column; active repo, bump 5.2.8.1+
- 02:41Z | vm2-r3 | vm2@3.9.3 GHSA-6pw2-5hjv-9pf7 | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:41Z | vm2-r3 | vm2@3.9.3 GHSA-8686-vhfx-7r3j | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:41Z | vm2-r3 | vm2@3.9.3 GHSA-c48m-32m9-vx93 | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:41Z | vm2-r3 | vm2@3.9.3 GHSA-m283-3h24-438v | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:41Z | vm2-r3 | vm2@3.9.3 GHSA-4w2j-2rg4-5mjw | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:41Z | vm2-r3 | vm2@3.9.3 GHSA-6j2x-vhqr-qr7q | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:41Z | vm2-r3 | vm2@3.9.3 GHSA-99p7-6v5w-7xg8 | remitano/mobile-app | not-affected (8) | release CLI chain via degenerator VM (PAC only); not in app bundle
- 02:41Z | ruby-r3 | rack@2.2.3 GHSA-wq4h-7r42-5hrr | 12 repos (banking etc.) | not-affected (3) | no CommonLogger/Lint mounted; logs to aggregator; cheap patch bump
- 02:41Z | ruby-r3 | rack@2.2.2 GHSA-wq4h-7r42-5hrr | capital_reporter | not-affected (2) | engine gem dev lockfile
- 02:41Z | ruby-r3 | rack@1.6.9 GHSA-wq4h-7r42-5hrr | btc-wallet | not-affected (3) | no CommonLogger; idle since 2020 confirm deploy
- 02:42Z | ruby-r3 | git@1.8.1 GHSA-69p6-wvmq-27gg | remitano-ruby, statistics | not-affected (2) | via jeweler dev tooling only
- 02:42Z | ruby-r3 | jmespath@1.4.0 GHSA-5c5f-7vfq-3732 | anomaly-detection, pr-scoring | not-affected (3) | aws-sdk-core internal expressions only
- 02:42Z | ruby-r3 | jmespath@1.3.1 GHSA-5c5f-7vfq-3732 | microtraining | not-affected (4) | aws-sdk transitive only; cheap bump
- 02:42Z | ruby-r3 | jmespath@1.5.0 GHSA-5c5f-7vfq-3732 | mobile-app | not-affected (2) | fastlane build tooling
- 02:43Z | npm-r3 | xmlhttprequest-ssl@1.5.3 GHSA-h4j5-c7cj-74xg | azasend, bitcore-wallet-client | not-affected (8) | via socket.io-client, server never makes sync XHR
- 02:43Z | npm-r3 | minimist@0.0.8 GHSA-xvch-5gv4-984h | automate, checklist, gangpay, +7 | not-affected (5) | build tooling only, no argv from users
- 02:43Z | npm-r3 | minimist@1.1.3 GHSA-xvch-5gv4-984h | 40+ repos (webpacker/eslint chains) | not-affected (5) | build tooling only, no direct import
- 02:43Z | npm-r3 | minimist@1.2.0 GHSA-xvch-5gv4-984h | azasend | not-affected (5) | transitive in websocket, no argv parsing
- 02:43Z | npm-r3 | minimist@1.2.5 GHSA-xvch-5gv4-984h | mobile-app, mesh-banking, +13 | not-affected (5) | RN/babel/jest tooling only
- 02:43Z | ruby-r3 | redis-store@1.3.0 GHSA-2w67-526p-gm73 | btc-wallet, microtraining | not-affected (3) | redis-store not the prod cache/session store; needs Redis write access
- 02:43Z | ruby-r3 | image_processing@1.12.0 GHSA-cxf7-qrc5-9446 | img | not-affected (5) | carrierwave transitive; no process/apply; carrierwave 2.1.0 bump advised
- 02:43Z | npm-r3 | remark-html@8.0.0 GHSA-9q5w-79cv-947m | mermaid-preview | not-affected (4) | local diagram CLI gem, no untrusted markdown, idle since 2022
- 02:43Z | npm-r3 | shell-quote@1.7.2 GHSA-g4rg-993r-mgx7 | mobile-app, microtraining, +6 | not-affected (5) | react-dev-utils/RN CLI dev tooling only
- 02:43Z | npm-r3 | json-schema@0.2.3 GHSA-896r-f27r-55mw | arbitrage, mobile-app, +12 | not-affected (5) | via request/jsprim, never validates attacker schemas
- 02:43Z | npm-r3 | loader-utils@1.2.3 GHSA-76p3-8jx3-jpfq | auto-quoter, messenger-portal, react-mde, remigpt | not-affected (4) | webpack build-time only
- 02:43Z | npm-r3 | loader-utils@1.4.0 GHSA-76p3-8jx3-jpfq | arbitrage, mobile-app, +2 | not-affected (4) | webpack/metro build-time only
- 02:43Z | npm-r3 | loader-utils@2.0.0 GHSA-76p3-8jx3-jpfq | microtraining, remitano-ui-kit | not-affected (4) | webpack build-time only
- 02:43Z | npm-r3 | loader-utils@2.0.2 GHSA-76p3-8jx3-jpfq | remitano-minigame, remitano-ui-kit | not-affected (4) | webpack build-time only
- 02:43Z | ruby-r3 | kramdown@2.1.0 GHSA-mqm2-cgpr-p4m6 | pr-scoring | not-affected (2) | jets transitive; no markdown rendering; idle since 2020
- 02:43Z | ruby-r3 | kramdown@2.1.0 GHSA-52p9-v744-mwjj | pr-scoring | not-affected (2) | jets transitive; no markdown rendering; idle since 2020
- 02:43Z | ruby-r3 | rubyzip@1.1.7 GHSA-vqcq-mrmw-mcmg | activeadmin_addons | not-affected (2) | selenium test dep in gem dev lockfile
- 02:43Z | ruby-r3 | rubyzip@1.1.7 GHSA-gcqq-w6gr-h9j9 | activeadmin_addons | not-affected (2) | selenium test dep in gem dev lockfile
- 02:44Z | npm-r3 | jsrsasign@8.0.6 GHSA-q3gh-5r98-j4h3 | bitcore-wallet-client | not-affected (5) | BIP70 uses PKCS1 v1.5 not PSS, repo idle since 2018
- 02:44Z | npm-r3 | jsrsasign@8.0.6 GHSA-xxxq-chmp-67g4 | bitcore-wallet-client | not-affected (4) | no RSA decryption, repo idle since 2018
- 02:44Z | npm-r3 | cryptiles@3.1.2 GHSA-rq8g-5pc5-wrhr | bitcore-wallet-client | not-affected (4) | devDep chain, randomDigits unused, idle since 2018
- 02:44Z | npm-r3 | hermes-engine@0.4.3 GHSA-327c-qx3v-h673 | react-native-callkeep | not-affected (3) | example app only, needs untrusted JS
- 02:44Z | npm-r3 | hermes-engine@0.4.3 GHSA-f5x2-xv93-4p23 | react-native-callkeep | not-affected (3) | example app only, needs untrusted JS
- 02:44Z | npm-r3 | hermes-engine@0.4.3 GHSA-mph8-6787-r8hw | react-native-callkeep | not-affected (3) | example app only, needs untrusted JS
- 02:44Z | npm-r3 | hermes-engine@0.4.3 GHSA-7mhc-prgv-r3q4 | react-native-callkeep | not-affected (3) | example app only, needs untrusted JS
- 02:44Z | npm-r3 | hermes-engine@0.9.0 GHSA-7mhc-prgv-r3q4 | mobile-app | not-affected (10) | Hermes runs only own bundle, no eval, fix needs RN bump
- 02:45Z | npm-r3 | plist@3.0.1 GHSA-4cpg-3vgw-4877 | react-native-callkeep | not-affected (3) | example app build tooling only
- 02:45Z | npm-r3 | plist@3.0.2 GHSA-4cpg-3vgw-4877 | mobile-app | not-affected (4) | RN CLI/code-push build tooling parsing own plists
- 02:45Z | npm-r3 | simple-plist@1.0.0 GHSA-gff7-g5r8-mg8m | react-native-callkeep | not-affected (3) | example app xcode tooling only
- 02:45Z | npm-r3 | simple-plist@1.1.1 GHSA-gff7-g5r8-mg8m | mobile-app | not-affected (4) | xcode pkg build tooling only
- 02:45Z | npm-r3 | @xmldom/xmldom@0.7.4 GHSA-crh6-fp67-6883 | mobile-app | not-affected (4) | @expo/plist + appcenter-cli build tooling
- 02:45Z | npm-r3 | xmldom@0.1.27 GHSA-crh6-fp67-6883 | react-native-callkeep | not-affected (3) | example app plist tooling only
- 02:45Z | npm-r3 | xmldom@0.5.0 GHSA-crh6-fp67-6883 | mobile-app | not-affected (4) | plist/@expo/plist build tooling
- 02:45Z | npm-r3 | protobufjs@6.11.2 GHSA-h755-8qp9-cq85 | mobile-app | not-affected (6) | via firebase JS grpc loader, firebase JS not imported
- 02:45Z | npm-r3 | immer@8.0.1 GHSA-33f9-j839-rf8h | microtraining, remigpt, remitano-ui-kit | not-affected (4) | react-dev-utils dev server only
- 02:45Z | npm-r3 | parse-url@3.0.2 GHSA-7f3x-x4pr-wqhj | mermaid-preview | not-affected (3) | local diagram CLI, idle since 2022
- 02:45Z | npm-r3 | fsevents@1.2.9 GHSA-8r6j-v8pm-fqw3 | mermaid-preview, react-mde | monitor (15) | install-time S3 bucket risk on macOS, cheap bump to 1.2.13
- 03:14Z | npm-r4a | vm2@3.9.3 GHSA-v37h-5mfm-c47c | remitano/mobile-app | not-affected (8) | VM-only breakout; degenerator runs own PAC script in CI CLIs only; idle since 2022
- 03:14Z | npm-r4a | vm2@3.9.3 GHSA-9qj6-qjgg-37qq | remitano/mobile-app | not-affected (8) | VM-only breakout; degenerator runs own PAC script in CI CLIs only; idle since 2022
- 03:14Z | npm-r4a | vm2@3.9.3 GHSA-9vg3-4rfj-wgcm | remitano/mobile-app | not-affected (8) | VM-only breakout; degenerator runs own PAC script in CI CLIs only; idle since 2022
- 03:14Z | npm-r4a | vm2@3.9.3 GHSA-cfcw-xp6x-25gj | remitano/mobile-app | not-affected (8) | VM-only breakout; degenerator runs own PAC script in CI CLIs only; idle since 2022
- 03:14Z | npm-r4a | vm2@3.9.3 GHSA-ffh4-j6h5-pg66 | remitano/mobile-app | not-affected (5) | VM-only breakout; degenerator runs own PAC script in CI CLIs only; idle since 2022
- 03:14Z | npm-r4a | vm2@3.9.3 GHSA-grj5-jjm8-h35p | remitano/mobile-app | not-affected (8) | VM-only breakout; degenerator runs own PAC script in CI CLIs only; idle since 2022
- 03:14Z | npm-r4a | vm2@3.9.3 GHSA-qvjj-29qf-hp7p | remitano/mobile-app | not-affected (8) | VM-only breakout; degenerator runs own PAC script in CI CLIs only; idle since 2022
- 03:14Z | npm-r4a | vm2@3.9.3 GHSA-55hx-c926-fr95 | remitano/mobile-app | not-affected (5) | VM-only breakout; degenerator runs own PAC script in CI CLIs only; idle since 2022
- 03:14Z | npm-r4a | vm2@3.9.3 GHSA-248r-7h7q-cr24 | remitano/mobile-app | not-affected (8) | VM-only breakout; degenerator runs own PAC script in CI CLIs only; idle since 2022
- 03:15Z | go-r4 | activerecord@4.0.0 GHSA-f57c-hx33-hvh8 | after_commit_queue | not-affected (5) | gem dev lockfile only, idle since 2021, archive candidate
- 03:15Z | go-r4 | activerecord@4.1.13 GHSA-f57c-hx33-hvh8 | activeadmin_addons | not-affected (5) | gem dev/dummy-app lockfile only, idle since 2022
- 03:15Z | go-r4 | rack-session@2.1.0 GHSA-33qg-7wpp-89cq | coin-node-bch | not-affected (8) | Sinatra app without sessions, no Rack::Session::Cookie
- 03:15Z | go-r4 | rack-session@2.1.1 GHSA-33qg-7wpp-89cq | dax-key-portal | not-affected (8) | Rails uses ActionDispatch CookieStore, no Rack::Session::Cookie
- 03:15Z | go-r4 | rack-session@2.1.1 GHSA-33qg-7wpp-89cq | vndax-coin-nodes | not-affected (8) | Sinatra system_info_app without sessions
- 03:16Z | npm-r4a | protobufjs@5.0.1 GHSA-xq3m-2v4x-88gg | remitano/bitcore-wallet-client | not-affected (3) | via bitcore-payment-protocol; decodes msgs with bundled BIP70 schema; idle since 2018
- 03:16Z | npm-r4a | protobufjs@6.11.2 GHSA-xq3m-2v4x-88gg | remitano/mobile-app | not-affected (3) | firebase8 firestore grpc chain; firestore not imported; no untrusted schema; idle 2022
- 03:16Z | npm-r4a | protobufjs@6.11.4 GHSA-xq3m-2v4x-88gg | remitano/remitano-minigame | not-affected (5) | firebase8 firestore grpc chain; firestore not imported; no untrusted schema
- 03:16Z | npm-r4a | protobufjs@7.2.5 GHSA-xq3m-2v4x-88gg | remitano/loyalty | not-affected (5) | firebase10 firestore grpc chain; firestore not imported; no untrusted schema
- 03:16Z | npm-r4a | protobufjs@7.2.5 GHSA-xq3m-2v4x-88gg | remitano/remitano-marketing-games | not-affected (5) | firebase10 firestore grpc chain; firestore not imported; no untrusted schema
- 03:16Z | npm-r4a | protobufjs@7.2.6 GHSA-xq3m-2v4x-88gg | remitano/savi-fe | not-affected (5) | firebase10 firestore grpc chain; firestore not imported; no untrusted schema
- 03:16Z | npm-r4a | protobufjs@7.3.2 GHSA-xq3m-2v4x-88gg | remitano/pamo-fe | not-affected (5) | via @react-native-firebase/app -> firebase; firestore not imported
- 03:16Z | npm-r4a | protobufjs@7.4.0 GHSA-xq3m-2v4x-88gg | remitano/azasend (fe) | not-affected (5) | firebase11 firestore grpc chain; firestore not imported; no untrusted schema
- 03:16Z | npm-r4a | protobufjs@7.5.0 GHSA-xq3m-2v4x-88gg | remitano/azasend (remittance-app) | not-affected (5) | firebase11 firestore grpc chain; firestore not imported; no untrusted schema
- 03:16Z | npm-r4a | protobufjs@7.5.4 GHSA-xq3m-2v4x-88gg | remitano/azasend-za-fe | not-affected (5) | firebase12 firestore grpc chain; patch bump to 7.5.5 cheap
- 03:16Z | npm-r4a | protobufjs@7.5.4 GHSA-xq3m-2v4x-88gg | remitano/remitano-pro-fe | not-affected (5) | firebase12 firestore grpc chain; patch bump to 7.5.5 cheap
- 03:16Z | go-r4 | github.com/jackc/pgx/v5@v5.7.1 GO-2026-4771 | dax-external-liquidity-balance-manager | not-affected (10) | client-only via gorm, no pgproto3.Backend use
- 03:16Z | go-r4 | github.com/jackc/pgx/v5@v5.6.0 GO-2026-4771 | dax-fiat-service (loadtest) | not-affected (5) | K6 loadtest seeding module, client-only, not deployed
- 03:16Z | go-r4 | github.com/jackc/pgx/v5@v5.6.0 GO-2026-4771 | finance-admin-tool (loadtest) | not-affected (5) | K6 loadtest seeding module, client-only, not deployed
- 03:16Z | go-r4 | github.com/jackc/pgx/v5@v5.6.0 GO-2026-4771 | go-base-portal (loadtest) | not-affected (5) | K6 loadtest seeding module, client-only, not deployed
- 03:16Z | go-r4 | github.com/jackc/pgx/v5@v5.6.0 GO-2026-4771 | remitano-pro-be (loadtest) | not-affected (5) | K6 loadtest seeding module, client-only, not deployed
- 03:16Z | go-r4 | github.com/jackc/pgx/v5@v5.7.1 GO-2026-4772 | dax-external-liquidity-balance-manager | not-affected (10) | client-only via gorm, no pgproto3.Backend use
- 03:16Z | go-r4 | github.com/jackc/pgx/v5@v5.6.0 GO-2026-4772 | dax-fiat-service (loadtest) | not-affected (5) | K6 loadtest seeding module, client-only, not deployed
- 03:16Z | go-r4 | github.com/jackc/pgx/v5@v5.6.0 GO-2026-4772 | finance-admin-tool (loadtest) | not-affected (5) | K6 loadtest seeding module, client-only, not deployed
- 03:16Z | go-r4 | github.com/jackc/pgx/v5@v5.6.0 GO-2026-4772 | go-base-portal (loadtest) | not-affected (5) | K6 loadtest seeding module, client-only, not deployed
- 03:16Z | go-r4 | github.com/jackc/pgx/v5@v5.6.0 GO-2026-4772 | remitano-pro-be (loadtest) | not-affected (5) | K6 loadtest seeding module, client-only, not deployed
- 03:17Z | as-r4 | activestorage@5.2.3 GHSA-f3w6-w445-fwh9 | remitano/screening | not-affected (2) | no attachments or AS tables; mini_magick absent; idle since 2020
- 03:17Z | as-r4 | activestorage@5.2.3 GHSA-r4mg-4433-c7g3 | remitano/screening | not-affected (2) | no variant calls or AS tables; idle since 2020
- 03:17Z | as-r4 | activestorage@5.2.4.2 GHSA-f3w6-w445-fwh9 | remitano/capital_reporter | not-affected (2) | gem dev lockfile; no attachments
- 03:17Z | as-r4 | activestorage@5.2.4.2 GHSA-r4mg-4433-c7g3 | remitano/capital_reporter | not-affected (2) | gem dev lockfile; no variant calls
- 03:17Z | as-r4 | activestorage@5.2.4.4 GHSA-f3w6-w445-fwh9 | remitano/shorten-link | not-affected (8) | no attachments or AS tables; mini_magick absent
- 03:17Z | as-r4 | activestorage@5.2.4.4 GHSA-r4mg-4433-c7g3 | remitano/shorten-link | not-affected (8) | no variant calls or AS tables
- 03:17Z | as-r4 | activestorage@5.2.4.5 GHSA-f3w6-w445-fwh9 | remitano/remitano-social | not-affected (2) | no attachments or AS tables; idle since 2021
- 03:17Z | as-r4 | activestorage@5.2.4.5 GHSA-r4mg-4433-c7g3 | remitano/remitano-social | not-affected (2) | no variant calls; idle since 2021
- 03:17Z | as-r4 | activestorage@5.2.8.1 GHSA-f3w6-w445-fwh9 | remitano/checklist | not-affected (2) | no attachments or AS tables; idle since 2023-07
- 03:17Z | as-r4 | activestorage@5.2.8.1 GHSA-r4mg-4433-c7g3 | remitano/checklist | not-affected (2) | no variant calls or AS tables; idle
- 03:17Z | as-r4 | activestorage@6.0.0.rc1 GHSA-f3w6-w445-fwh9 | remitano/rails-settings-cached | not-affected (2) | gem dev lockfile; idle since 2020
- 03:17Z | as-r4 | activestorage@6.0.0.rc1 GHSA-r4mg-4433-c7g3 | remitano/rails-settings-cached | not-affected (2) | gem dev lockfile; idle since 2020
- 03:17Z | as-r4 | activestorage@6.0.3.6 GHSA-f3w6-w445-fwh9 | remitano/arbitrage,remitano/messenger-portal | not-affected (2) | no attachments or AS tables; both idle 2y+
- 03:17Z | as-r4 | activestorage@6.0.3.6 GHSA-r4mg-4433-c7g3 | remitano/arbitrage,remitano/messenger-portal | not-affected (2) | no variant calls; both idle 2y+
- 03:17Z | as-r4 | activestorage@6.0.3.7 GHSA-f3w6-w445-fwh9 | remitano/img,remitano/liquidity | not-affected (8) | img uploads via CarrierWave not AS; liquidity AS engine commented out
- 03:17Z | as-r4 | activestorage@6.0.3.7 GHSA-r4mg-4433-c7g3 | remitano/img,remitano/liquidity | not-affected (8) | no AS variant calls; liquidity engine off
- 03:18Z | npm-r4b | minimist@0.0.8 GHSA-xvch-5gv4-984h | checklist,convox-assistant,gangpay,heybanhmi,keeper | not-affected (4) | no minimist import, build/CLI tooling only; recheck of stale group
- 03:18Z | as-r4 | activestorage@6.1.3.2 GHSA-f3w6-w445-fwh9 | remitano/auto-quoter,remitano/statistics | not-affected (2) | no attachments; statistics gem lockfile; auto-quoter idle
- 03:18Z | as-r4 | activestorage@6.1.3.2 GHSA-r4mg-4433-c7g3 | remitano/auto-quoter,remitano/statistics | not-affected (2) | no variant calls; statistics gem lockfile
- 03:18Z | as-r4 | activestorage@7.0.3.1 GHSA-f3w6-w445-fwh9 | 8 repos (coin-wallet-audit,mesh-banking,...,vndax-blockchain-foundation) | not-affected (8) | no attachments or AS tables in any; engine off in 4
- 03:18Z | as-r4 | activestorage@7.0.3.1 GHSA-r4mg-4433-c7g3 | 8 repos (coin-wallet-audit,mesh-banking,...,vndax-blockchain-foundation) | not-affected (8) | no variant calls or AS tables
- 03:18Z | as-r4 | activestorage@7.0.4.1 GHSA-f3w6-w445-fwh9 | remitano/aml-screening-portal,base-portal,cold-wallet-portal | not-affected (8) | no attachments or AS tables; mini_magick absent
- 03:18Z | as-r4 | activestorage@7.0.4.1 GHSA-r4mg-4433-c7g3 | remitano/aml-screening-portal,base-portal,cold-wallet-portal | not-affected (8) | no variant calls or AS tables
- 03:18Z | as-r4 | activestorage@7.0.4.3 GHSA-f3w6-w445-fwh9 | remitano/kyc-service,remitano-pro-kyc-service,savi-be | not-affected (8) | uploads via CarrierWave not AS; no AS tables
- 03:18Z | as-r4 | activestorage@7.0.4.3 GHSA-r4mg-4433-c7g3 | remitano/kyc-service,remitano-pro-kyc-service,savi-be | not-affected (8) | no AS variant calls; CarrierWave uploads
- 03:18Z | npm-r4b | loader-utils@1.4.0 GHSA-76p3-8jx3-jpfq | mobile-app | not-affected (4) | babel-loader/coffee-loader build tooling only; idle since 2022
- 03:18Z | npm-r4b | webpack@5.74.0 GHSA-hc6q-2mpp-qw7j | remitano-minigame | not-affected (3) | via react-scripts 5 build only; static bundle deployed
- 03:18Z | npm-r4b | socket.io-parser@2.2.4 GHSA-qm95-pgcg-qqfq | mobile-app | not-affected (3) | socket.io-client declared but never imported; client-side decoder anyway
- 03:19Z | go-r4 | golang.org/x/net@v0.21.0 GO-2026-5026 | dax-admin | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.21.0 GO-2026-5026 | remitano-pro-admin | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.28.0 GO-2026-5026 | aml-transaction-monitoring | monitor (10) | idna built via http2/grpc only, no first-party idna use; non-deployed/idle/tooling module
- 03:19Z | go-r4 | golang.org/x/net@v0.28.0 GO-2026-5026 | execution-engine | monitor (10) | idna built via http2/grpc only, no first-party idna use; non-deployed/idle/tooling module
- 03:19Z | go-r4 | golang.org/x/net@v0.28.0 GO-2026-5026 | quoting-engine | monitor (10) | idna built via http2/grpc only, no first-party idna use; non-deployed/idle/tooling module
- 03:19Z | go-r4 | golang.org/x/net@v0.39.0 GO-2026-5026 | trading-engine | monitor (10) | idna built via http2/grpc only, no first-party idna use; non-deployed/idle/tooling module
- 03:19Z | go-r4 | golang.org/x/net@v0.40.0 GO-2026-5026 | dax-external-liquidity-balance-manager | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.41.0 GO-2026-5026 | azasend-za-trading-engine | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.43.0 GO-2026-5026 | azasend-za-be | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.43.0 GO-2026-5026 | dax-fiat-service | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.43.0 GO-2026-5026 | fiat-service | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.43.0 GO-2026-5026 | finance-admin-tool | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.43.0 GO-2026-5026 | go-base-portal | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.43.0 GO-2026-5026 | lpex-bankgw-simulation | monitor (10) | idna built via http2/grpc only, no first-party idna use; non-deployed/idle/tooling module
- 03:19Z | go-r4 | golang.org/x/net@v0.47.0 GO-2026-5026 | azasend-za-trading-engine | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.47.0 GO-2026-5026 | dax-bot-service | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.47.0 GO-2026-5026 | finance-ledger-portal | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.47.0 GO-2026-5026 | remitano-pro-be | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.48.0 GO-2026-5026 | azasend-za-trading-engine | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.48.0 GO-2026-5026 | marketing-service | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.49.0 GO-2026-5026 | lpex-reporting-service | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.50.0 GO-2026-5026 | dax-be-sim | monitor (10) | idna built via http2/grpc only, no first-party idna use; non-deployed/idle/tooling module
- 03:19Z | go-r4 | golang.org/x/net@v0.51.0 GO-2026-5026 | execution-engine | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.51.0 GO-2026-5026 | finance-ledger-portal | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.51.0 GO-2026-5026 | market-data-service | monitor (15) | idna built via http2/grpc only, no first-party idna use or IDNA auth; bump x/net>=0.57
- 03:19Z | go-r4 | golang.org/x/net@v0.55.0 GO-2026-5026 | lpex-trading-engine-explorer | monitor (10) | idna built via http2/grpc only, no first-party idna use; non-deployed/idle/tooling module
- 03:19Z | npm-r4b | socket.io-parser@2.3.1 GHSA-qm95-pgcg-qqfq | azasend | monitor (25) | websocket/ socket.io 1.7.2 server internet-facing; handlers tolerate it; needs socket.io 2.5+ upgrade
- 03:19Z | npm-r4b | socket.io-parser@2.3.1 GHSA-qm95-pgcg-qqfq | bitcore-wallet-client | not-affected (2) | dev-only test dep; idle since 2018
- 03:19Z | npm-r4b | xmlhttprequest-ssl@1.5.3 GHSA-72mh-269x-7mh5 | azasend | not-affected (5) | websocket server makes no outbound client conn; only test-server.js
- 03:19Z | npm-r4b | xmlhttprequest-ssl@1.5.3 GHSA-72mh-269x-7mh5 | bitcore-wallet-client | not-affected (2) | dev-only test dep; idle since 2018
- 03:19Z | as-r4 | activestorage@7.0.7.2 GHSA-f3w6-w445-fwh9 | remitano/automate | not-affected (8) | no attachments or AS tables
- 03:19Z | as-r4 | activestorage@7.0.7.2 GHSA-r4mg-4433-c7g3 | remitano/automate | not-affected (8) | no variant calls or AS tables
- 03:19Z | as-r4 | activestorage@7.0.8 GHSA-f3w6-w445-fwh9 | remitano/key-portal-audit,remitano/multisig-portal | not-affected (4) | AS engine commented out; no attachments
- 03:19Z | as-r4 | activestorage@7.0.8 GHSA-r4mg-4433-c7g3 | remitano/key-portal-audit,remitano/multisig-portal | not-affected (4) | AS engine commented out
- 03:19Z | as-r4 | activestorage@7.1.3.4 GHSA-f3w6-w445-fwh9 | remitano/ai-portal,anomaly-detection-portal,pamo-be,staff-portal | not-affected (8) | no attachments or AS tables
- 03:19Z | as-r4 | activestorage@7.1.3.4 GHSA-r4mg-4433-c7g3 | remitano/ai-portal,anomaly-detection-portal,pamo-be,staff-portal | not-affected (8) | no variant calls; cheap patch to 7.1.5.2
- 03:19Z | as-r4 | activestorage@7.2.1.1 GHSA-f3w6-w445-fwh9 | remitano/coin-wallet-v2 | not-affected (8) | no attachments or AS tables
- 03:19Z | as-r4 | activestorage@7.2.1.1 GHSA-r4mg-4433-c7g3 | remitano/coin-wallet-v2 | not-affected (8) | no variant calls; cheap patch to 7.2.2.2
- 03:19Z | as-r4 | activestorage@7.2.1.2 GHSA-f3w6-w445-fwh9 | remitano/bitgo-approver-service,bitgo-listener-service,bitgo-main-service,dax-coin-wallet | not-affected (8) | no attachments or AS tables; mini_magick absent
- 03:19Z | as-r4 | activestorage@7.2.1.2 GHSA-r4mg-4433-c7g3 | remitano/bitgo-approver-service,bitgo-listener-service,bitgo-main-service,dax-coin-wallet | not-affected (8) | no variant calls; cheap patch to 7.2.2.2
- 03:19Z | as-r4 | activestorage@7.2.2.1 GHSA-f3w6-w445-fwh9 | remitano/vndax-key-portal | not-affected (4) | AS engine commented out
- 03:19Z | as-r4 | activestorage@7.2.2.1 GHSA-r4mg-4433-c7g3 | remitano/vndax-key-portal | not-affected (4) | AS engine commented out; cheap patch to 7.2.2.2
- 03:19Z | as-r4 | activestorage@7.2.2.2 GHSA-f3w6-w445-fwh9 | remitano/onchain-risk-service | not-affected (4) | AS engine commented out
- 03:19Z | as-r4 | activestorage@7.2.3 GHSA-f3w6-w445-fwh9 | remitano/dax-key-portal | not-affected (8) | no attachments or AS tables
- 03:19Z | as-r4 | activestorage@7.2.3.2 GHSA-f3w6-w445-fwh9 | remitano/console,dax-kyc-service,k8s-console,keeper,pull-request-portal | not-affected (8) | no attachments or AS tables
- 03:19Z | as-r4 | activestorage@7.2.4 GHSA-f3w6-w445-fwh9 | remitano/crypto-wallet-coordinator,dax-admin-sso,dax-verify-portal | not-affected (8) | no attachments or AS tables
- 03:19Z | as-r4 | activestorage@8.0.2 GHSA-f3w6-w445-fwh9 | remitano/azasend,erp-portal,pm-portal | not-affected (8) | no attachments; cheap 8.0.5.2 patch recommended
- 03:19Z | as-r4 | activestorage@8.0.2 GHSA-r4mg-4433-c7g3 | remitano/azasend,erp-portal,pm-portal | not-affected (8) | no variant calls; cheap 8.0 patch
- 03:19Z | npm-r4b | immutable@4.1.0 GHSA-wf6x-7x77-mvgw | remitano-marketing-games | not-affected (3) | via sass compiler (build only); no immutable import
- 03:19Z | npm-r4b | immutable@4.3.7 GHSA-wf6x-7x77-mvgw | azasend-landingpage,erp-portal,staff-portal | not-affected (3) | via sass compiler (build only); no immutable import
- 03:19Z | npm-r4b | immutable@5.1.4 GHSA-wf6x-7x77-mvgw | console,k8s-console | not-affected (3) | via sass compiler (build only); no immutable import
- 03:19Z | npm-r4b | koa@2.13.0 GHSA-593f-38f6-jp5m | automate | not-affected (4) | via markmap-cli run as one-shot CLI; no koa listener
- 03:19Z | npm-r4b | koa@2.15.3 GHSA-593f-38f6-jp5m | azasend | not-affected (3) | via @module-federation/dts-plugin dev tooling in RN app
- 03:19Z | npm-r4b | tinypool@1.1.1 GHSA-5gmw-xhrv-c9v3 | developer-docs | not-affected (3) | docusaurus build only; prod is nginx static
- 03:19Z | npm-r4b | swiper@9.4.1 GHSA-hmx5-qpq5-p643 | azasend,azasend-za-fe,loyalty,pamo-fe,remitano-marketing-games,remitano-pro-kyc-sdk | not-affected (3) | via ui-kit Carousel with fixed params; bump ui-kit (main pins 12.1.2)
- 03:21Z | npm-r4b | form-data@2.3.3 GHSA-fjxv-7rqg-78g4 | arbitrage,auto-quoter,azasend,gangpay,mobile-app,+32 more | not-affected (4) | request/webpacker/jsdom tooling chains; no server multipart with user fields
- 03:21Z | npm-r4b | form-data@2.1.4 GHSA-fjxv-7rqg-78g4 | bitcore-wallet-client,rpl-token-registry | not-affected (3) | tooling chains in idle repos; no multipart building
- 03:21Z | npm-r4b | form-data@2.5.1 GHSA-fjxv-7rqg-78g4 | heybanhmi | not-affected (5) | api posts multipart to Slack with only server token field
- 03:21Z | npm-r4b | form-data@2.5.3 GHSA-fjxv-7rqg-78g4 | azasend | not-affected (3) | RN remittance-app via superagent tooling; no server
- 03:21Z | npm-r4b | form-data@3.0.1 GHSA-fjxv-7rqg-78g4 | codepush-server,heybanhmi,kyc-sdk,loyalty,remitano-minigame,+2 | not-affected (3) | jsdom test env and @types/node-fetch
- 03:21Z | npm-r4b | form-data@4.0.0 GHSA-fjxv-7rqg-78g4 | codepush-server,kyc-sdk,remitano-ui-kit,super-agi,+4 | not-affected (4) | axios in browser/RN or Azure SDK; no user multipart fields
- 03:21Z | npm-r4b | form-data@4.0.1 GHSA-fjxv-7rqg-78g4 | azasend | not-affected (4) | ssr via axios; no FormData built server-side

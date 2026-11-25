# Org remitano — quét thật và triage

Ghi lại lần chạy thật read-only đầu tiên của Heimdall lên org `remitano` và tiến độ triage bằng AI agent qua MCP. Assessment của agent là **chưa xác minh**: không đổi `status`/`priority` của finding; muốn ẩn finding thì suppress (có lý do + hạn) trên web UI.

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
| ⏳ các repo còn lại | ~100 nhóm CRITICAL: Go stdlib, x/crypto, pgx, x/net, fiber, go-git, beego, echo, puma, activesupport, nokogiri, rack, omniauth, immutable, vm2, next, swiper, bitcoinjs-lib, jquery, ejs… | đang chấm bởi 4 agent song song | xem §5 |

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

# Ruby < 3 và Rails < 8 trong org remitano: hiện trạng và kế hoạch upgrade

Cập nhật 2026-11-29, đối chiếu với scan lại 29/11 (run 13–15: org 287 repo, 146 finding mới, 367 đã sửa). Nguồn: dữ liệu Heimdall (runtime findings + inventory `rails`/`railties`) lọc ra 102 repo. Sau đó 5 agent clone nông (SSH, read-only) từng repo để xác minh version thật, mức độ còn hoạt động và blocker. Tín hiệu deploy chỉ là sự có mặt của file (k8s/helm/convox/Procfile/CI), **chưa xác minh deploy thật**.

## 1. Mốc hỗ trợ (endoflife.date)

| | Còn hỗ trợ | Đã EOL |
|---|---|---|
| Rails | **8.1** (security tới 2027-10-10) | 8.0 (2026-11-07), 7.2 (2026-08-09), 7.1, 7.0, 6.x, 5.x, 4.x |
| Ruby | 4.0, **3.4** (tới 2028-03), 3.3 (tới 2027-03) | 3.2 (2026-03-31), 3.1, 3.0, 2.x |

→ Target: **Ruby 3.4 + Rails 8.1**. Mọi Rails < 8.1 hiện đều không còn bản vá bảo mật, nên "Rails < 8" thực tế là toàn bộ app chưa ở 8.1.

## 2. Tổng quan 102 repo

| Khuyến nghị | Số repo | Ý nghĩa |
|---|---|---|
| upgrade | 35 app/script | còn hoạt động, cần nâng |
| gem-bump | 22 | gem/engine nội bộ: nới gemspec, bump Ruby dev/CI |
| archive | 22 | không commit 2+ năm, không có dấu hiệu deploy |
| confirm-owner | 21 | còn file deploy nhưng im lặng lâu, hoặc không rõ còn chạy |
| không phải project Ruby | 2 | `kyc-sdk`, `remitano-ui-kit`: Heimdall nhận nhầm |

Effort: S 54 · M 24 · L 20 · XL 4 (S <1 tuần, M 1–3 tuần, L nhiều major Rails hoặc Ruby 2→3 có blocker, XL Rails 4/5 + Ruby 2.x, gần như viết lại).

### Heimdall báo sai ở đâu

Cột Ruby của Heimdall gộp mọi manifest trong repo, nên hay sai với repo nhiều thư mục:
- `remitano/remitano`: app thật là **Rails 8.1.4.1 + Ruby 3.3.14**. Con số 2.7.8 đến từ `mobile/.ruby-version` (fastlane).
- `mesh-banking` (nay Rails 8.1.4 + Ruby 3.3.14) và `cold-wallet-portal` (nay Ruby 3.4.13) chỉ là dữ liệu cũ: hai repo được nâng sau scan 25/11, scan lại 29/11 (run 15) đã đúng.
- `coin-wallet-audit`, `vndax-blockchain-foundation` có một `FROM ruby:2.7.6` lạc trong Dockerfile phụ.
- `ai-portal`, `staff-portal`: Heimdall không thấy Ruby (thật là 3.3.x).
- Gem/engine: version Rails là của dev lockfile/Appraisals, không phải ràng buộc thật.

Đề xuất cho Heimdall: chọn **runtime chính** của repo theo thứ tự `Gemfile.lock RUBY VERSION` → `Dockerfile.production` → `.ruby-version` ở gốc, và đánh dấu riêng manifest trong thư mục con/CI.

## 3. Thứ tự và cách làm chung

Thứ tự nâng mỗi app (Rails 7.0/7.1 chưa chạy ổn trên Ruby 3.4, vì 3.4 bỏ `mutex_m`, `bigdecimal`, `base64` khỏi default gems):
1. Ruby lên **3.3** (app Ruby 2.x: 2.7 → 3.0 xử lý kwargs → 3.1 xử lý Psych 4/`YAML.load` → 3.3).
2. Rails từng hop một: 7.0 → 7.1 → 7.2 → 8.0 → 8.1. Mỗi hop chạy `rails app:update`, chạy test với `new_framework_defaults_*`, sau đó mới tăng `config.load_defaults`.
3. Ruby **3.4**.

Dùng dual boot (`next_rails`, `Gemfile.next`) để CI chạy song song version cũ/mới. Mỗi hop là một PR deploy được.

Blocker lặp lại ở hầu hết app, nên làm thành **playbook chung** (giải một lần, áp dụng nhiều repo):

| Blocker | Hướng xử lý |
|---|---|
| activeadmin 1.x/2.x | lên activeadmin 3.2+ (cần cho Rails 7.2+) |
| resque 1.27 / sidekiq 5–6 | resque 2.6+ / sidekiq 7+; các app có cả hai nên gom về một |
| mimemagic (bản bị yank) | bỏ, dùng `marcel` (Rails đã kèm) |
| puma 4.3.12, thin | puma 6.x (puma 4 còn CVE-2023-40175 đang ở trạng thái schedule) |
| webpacker | jsbundling-rails hoặc shakapacker |
| sprockets 3 / sass-rails / coffee-rails / uglifier | sprockets 4 + dartsass-rails, hoặc propshaft |
| `load_defaults` 5.2–6.0 | nâng dần theo từng hop |
| `serialize` YAML | Rails 7.1+: `serialize :x, coder: YAML`, khai báo `yaml_column_permitted_classes` |
| `config.autoloader = :classic` (auto-quoter) | chuyển sang zeitwerk trước Rails 7 |
| devise < 4.9, carrierwave 1.x, rails-settings-cached cũ | bump cùng hop Rails tương ứng |

`base-portal` là template khởi tạo portal: archive hoặc nâng nó trước, để portal mới không kế thừa stack cũ.

## 4. Kế hoạch theo đợt

### Đợt 0 (tuần 1–2): dọn và mở đường
- **Owner xác nhận 21 repo confirm-owner** + đồng ý archive 22 repo (danh sách ở mục 5). Không tốn công code, giảm 40% danh sách.
- **Gem nội bộ chặn Rails 8.1**: phải làm trước vì app phụ thuộc vào chúng.

| Repo | Ruby thật | Rails thật | Commit cuối | Effort | Blocker chính |
|---|---|---|---|---|---|
| carrierwave_backgrounder | n/a (no required_ruby_version, no lock) | gemspec: rails > 6.0, < 8.1 | 2025-04-16 | S | gemspec caps rails < 8.1 (excludes 8.1) |
| dax-portal-connectors | 2.7.6 | gemspec activesupport > 7.0, <= 8.0.2 | 2026-11-07 | S | activesupport cap <= 8.0.2 excludes 8.1; dev Ruby 2.7.6 while activesupport 7+ requires Ruby >= 2.7 |
| activeadmin_hstore_editor | 2.7.3 (dev only) | gemspec railties >= 6.0 | 2022-08-18 | S | no tests; no upper bound; untested on activeadmin 3+/Rails 7+ |
| activeadmin_simplemde | 2.7.1 (dev only) | gemspec activeadmin > 1.0 | 2021-09-15 | S | no tests (spec dir absent); dev lock on activeadmin 2.x |
| capital_reporter | unspecified | gemspec rails >=5.2 | 2022-09-21 | S | mimemagic 0.3.5 in dev lock (yanked); coffee-rails/sass deps |
| omniauth-sso | 2.5.8 | none | 2026-10-19 | S | no Gemfile.lock; gemspec Ruby floor 1.9.3 too lax |
| remitano-ruby | 2.4.3 | gemspec activesupport >= 4.2.10 | 2024-11-12 | S | no upper bound issue; dev Ruby 2.4.3 |
| banking-info | 2.4.5 | none | 2026-11-12 | S | dev pins Ruby 2.4.5 |
| matching-engine | 2.7.6 | none | 2025-06-30 | S | conflicting .ruby-version 2.4.3 vs .tool-versions 2.7.6 |
| coin-address-validators | 2.7.1 | none | 2025-06-23 | S | - |

### Đợt 1 (tuần 2–3): app đã gần đích
Đã ở Rails 7.2/8.1 hoặc Ruby 3.4, chỉ còn 1–2 bước. Thêm hai Lambda và repo chỉ dùng Ruby cho fastlane.

| Repo | Ruby thật | Rails thật | Commit cuối | Effort | Blocker chính |
|---|---|---|---|---|---|
| remitano | 3.3.14 | 8.1.4.1 | 2026-11-27 | S | load_defaults 7.0 (lag behind 8.1); resque/sidekiq/shoryuken mix; activeadmin; sprockets/sass-rails/coffee-rails/turb… |
| mesh-banking | 3.3.14 | 8.1.4 | 2026-11-26 | S | load_defaults 6.0 (should step to 8.1); mimemagic 0.3.10 in lock; resque 1.27.4; rails-settings-cached 0.7.2; sprocke… |
| dax-key-portal | 3.4.13 | 7.2.3 | 2026-11-25 | S | - |
| dax-coin-wallet | 3.4.13 | 7.2.1.2 | 2026-11-25 | M | load_defaults 7.0; activeadmin; sprockets/sassc/coffee-rails/turbolinks; sidekiq-unique-jobs; Rails patch 7.2.1.2 is old |
| vndax-key-portal | 3.2.8 | 7.2.2.1 | 2025-10-24 | S | - |
| remitano-lite | 3.2.2 | none | 2026-11-20 | S | Ruby 3.2 near EOL; stray ruby:2.7.8 reference in CI |
| pamo-fe | 3.2.0 | none | 2025-07-25 | S | Ruby 3.2 is EOL-soon/near EOL (needs 3.3+; 3.4 target) |
| sls-cloudwatch-dashboard-updater | 2.7.3 (Lambda runtime ruby2.7) | activesupport 6.0.3.7 only | 2023-11-16 | S | Lambda ruby2.7 runtime deprecated/unsupported by AWS; must move to ruby3.3/3.4; activesupport pinned 6.0.3.7; no tests |

`lambda-aws-cloudwatch` (Lambda ruby2.7) cũng vào đợt này nếu owner xác nhận còn chạy.

### Đợt 2 (tuần 3–8): Rails 7.x → 8.1 cho service ví/KYC/portal đang chạy
Ưu tiên theo mức nhạy cảm: ví (cold-wallet, bitgo, coordinator) → KYC/verify → công cụ nội bộ.

| Repo | Ruby thật | Rails thật | Commit cuối | Effort | Blocker chính |
|---|---|---|---|---|---|
| cold-wallet-portal | 3.4.13 | 7.0.4.1 | 2026-11-26 | L | activeadmin 2.13.1; devise 4.8.1; puma 4.3.12; sprockets/sass-rails/turbolinks; load_defaults 6.0 |
| bitgo-approver-service | 3.2.8 | 7.2.1.2 | 2026-11-09 | M | load_defaults 6.0 (lag); sprockets/sassc/uglifier/coffee-rails/turbolinks asset stack; mimemagic in Gemfile; activead… |
| bitgo-listener-service | 3.2.8 | 7.2.1.2 | 2026-10-20 | M | load_defaults 6.0 (lag); sprockets/sassc/uglifier/coffee-rails/turbolinks asset stack; mimemagic in Gemfile; activead… |
| bitgo-main-service | 3.2.8 | 7.2.1.2 | 2026-11-09 | M | load_defaults 6.0 (lag); sprockets/sassc/uglifier/coffee-rails/turbolinks asset stack; mimemagic in Gemfile; activead… |
| crypto-wallet-coordinator | 3.3.13 | 7.2.4 | 2026-10-29 | M | load_defaults 6.0; sprockets/sassc/uglifier/coffee-rails/turbolinks; mimemagic in Gemfile; activeadmin+devise; ddtrac… |
| dax-kyc-service | 3.2.11 | 7.2.3.2 | 2026-10-30 | M | load_defaults 6.0; activeadmin; sass-rails/turbolinks; resque and sidekiq both present; rails-settings-cached |
| dax-verify-portal | 3.2.10 | 7.2.4 | 2026-10-30 | M | load_defaults 6.0; sass-rails/uglifier/coffee-rails; activeadmin; resque-scheduler/retry; rails-settings-cached |
| dax-admin-sso | 3.2.10 | 7.2.4 | 2026-10-30 | M | thin server gem; sass-rails/uglifier/coffee-rails; load_defaults 6.1; activeadmin; resque+resque-web; devise-two-fact… |
| keeper | 3.3.14 | 7.2.3.2 | 2026-11-20 | M | thin; sass-rails/coffee-rails; resque stack; activeadmin; ddtrace; one before_filter |
| console | 3.3.12 | 7.2.3.2 | 2026-11-06 | M | webpacker (dead; migrate to jsbundling/shakapacker/importmap); load_defaults 5.2 (very lagged); sprockets-rails; resq… |
| k8s-console | 3.3.12 | 7.2.3.2 | 2026-11-10 | M | webpacker (dead); load_defaults 5.2; sprockets-rails; resque; activeadmin |
| pull-request-portal | 3.3.14 | 7.2.3.2 | 2026-11-27 | M | webpacker (dead); Node 13.13.0 Docker stage (EOL); load_defaults 6.0; sass-rails/coffee-rails/turbolinks; resque stac… |
| staff-portal | 3.3.14 | 7.1.3.4 | 2026-11-26 | M | puma 4.3.12; sprockets 3.7/sass-rails/coffee-rails/turbolinks; load_defaults 7.0; 3 serialize |
| pamo-be | 3.2.0 | 7.1.3.4 | 2026-03-23 | M | mimemagic 0.4.3; activeadmin 3.2.2 (ok); resque 2.6; sidekiq 7.2; puma 4.3.12; sprockets/sass-rails/coffee-rails/turb… |
| savi-be | 3.2.2 | 7.0.4.3 | 2026-11-07 | M | puma 4.3.12; devise 4.8.1; sprockets/sass-rails/turbolinks; load_defaults 6.0; 1 serialize |

### Đợt 3 (tuần 6–12): Rails 7.0 stack nặng và app còn chạy trên Ruby 2.7
`remitano-pro-verify-portal` và `remi-pro-mesh-banking` vẫn đang commit trên **Ruby 2.7**: ưu tiên cao nhất trong đợt. `remi-pro-mesh-banking` có thể đi theo diff của `mesh-banking` (cùng codebase, đã lên Rails 8.1).

| Repo | Ruby thật | Rails thật | Commit cuối | Effort | Blocker chính |
|---|---|---|---|---|---|
| remitano-pro-verify-portal | 2.7.3 | 7.0.3.1 | 2026-11-12 | L | Ruby 2.7.3; mimemagic 0.4.3; activeadmin 2.13.1; sidekiq 5.2.9; resque 1.27.4; carrierwave 2.2.3; sprockets 3.7/uglif… |
| remi-pro-mesh-banking | 2.7.6 | 7.0.3.1 | 2026-11-13 | L | Ruby 2.7; mimemagic 0.3.10 (yanked); activeadmin 2.13.1; resque 1.27.4; rails-settings-cached 0.6.5; sprockets/sass-r… |
| kyc-service | 3.2.11 | 7.0.4.3 | 2026-09-22 | L | activeadmin 2.13.1; carrierwave 1.3.3; sidekiq 5.2.9; resque 1.27.4; puma 4.3.12; sprockets/sass-rails/turbolinks; lo… |
| remitano-pro-kyc-service | 3.2.0 (lock) / Dockerfile ruby:3.2-bookworm | 7.0.4.3 | 2026-11-25 | L | activeadmin 2.13.1; carrierwave 1.3.3; sidekiq 5.2.9; resque 1.27.4; puma 4.3.12; sprockets/sass-rails/turbolinks; lo… |
| remitano-pro-admin-sso | 3.1.1 | 7.0.3.1 | 2025-09-10 | L | thin 1.8.1; activeadmin 2.13.1; carrierwave 2.2.2; rspec-rails 4.0.2; sass-rails 5.1/sprockets 3.7/uglifier/coffee-ra… |
| vndax-blockchain-foundation | 3.2.8 | 7.0.3.1 | 2025-10-24 | L | mimemagic 0.3.10 (yanked); activeadmin 2.13.1; resque 1.27.4; puma 4.3.12; sprockets 3.7/uglifier/coffee-rails/turbol… |
| automate | 3.2.0 | 7.0.7.2 | 2026-03-20 | L | activeadmin 2.14; resque 1.27.4; sidekiq 6.5; sass-rails 5.1/sprockets 3.7/uglifier/coffee-rails; rails-settings-cach… |

### Đợt 4 (quý sau): app Rails 5.x/6.x còn sống
Nhiều major Rails, test mỏng (`img` 16 spec, `shorten-link` 14 spec): viết thêm test trước khi nâng.

| Repo | Ruby thật | Rails thật | Commit cuối | Effort | Blocker chính |
|---|---|---|---|---|---|
| shorten-link | 2.6.3 | 5.2.4.4 | 2026-10-14 | L | Ruby 2.6; Rails 5.2; activeadmin 1.4.3; mimemagic 0.3.10; thin; sass-rails 6/sprockets 4; pg 1.2.3; load_defaults 5.2 |
| img | 2.6.3 | 6.0.3.7 | 2025-03-11 | L | mimemagic 0.4.3 (yanked); thin 1.8.1; activeadmin 2.8.1; devise 4.7.3; Ruby 2.6; load_defaults 5.2 |
| messenger-portal | 2.6.6 | 6.0.3.6 | 2024-11-22 | L | webpacker 4.2; activeadmin 2.7; devise 4.7.1; rails-settings-cached 0.7.2; resque 1.27; sass-rails/sprockets; Ruby 2.… |
| auto-quoter | 2.7.3 | 6.1.3.2 | 2023-11-09 | L | config.autoloader = :classic (must move to zeitwerk); webpacker 4.3; sass-rails/sprockets; activeadmin 2.9; sidekiq 6… |
| checklist | 2.7.3 | 5.2.8.1 | 2023-07-21 | L | Ruby 2.7 EOL; Rails 5.2 EOL; pg 0.19; puma 3.12; resque 1.27; activeadmin 2.9 -> 3+; rails-settings-cached 0.6.5; ugl… |

`fiat-wallet` (Rails 4.2 + Ruby 2.6, commit cuối 2022, XL): chỉ làm nếu owner xác nhận còn deploy; nếu không thì archive.

## 5. Danh sách chờ quyết định

**Archive** (không commit 2+ năm, không thấy deploy):

`ai-portal`, `asset_sync`, `automate-apk`, `banking-apk`, `banking-apk-vcb`, `base-portal`, `coin-wallet-audit`, `crypto-recovery`, `format-fiat-amount`, `gtbank`, `international-banking`, `key-portal-audit`, `lambda-vivifyscrum`, `maps`, `microtraining`, `p2p-banking`, `pr-scoring`, `rails-settings-cached`, `remitano-circleci-image`, `swap-maker`, `tneakearyon`, `work_shift`

**Xác nhận owner** (còn file deploy, hoặc im lặng lâu): repo XL `btc-wallet`, `remitano-social`, `screening`, `fiat-wallet` gần như viết lại, nên quyết định archive/thay thế thay vì upgrade.

`aml-screening-portal`, `anomaly-detection-portal`, `arbitrage`, `banking-apk-tpbank`, `btc-wallet`, `cloudformation`, `coin-wallet-v2`, `exchange-listener`, `go`, `grape-cache`, `lambda-aws-cloudwatch`, `liquidity`, `mail-server`, `mobile-app`, `multisig-portal`, `onchain-risk-service`, `remitano-ci`, `remitano-social`, `screening`, `smart-otp-intermediary-server`, `fiat-wallet`

**Gem nội bộ còn lại** (bump Ruby dev/CI khi tiện, không chặn app):

`activeadmin_addons`, `after_commit_queue`, `auto-p2p-service`, `background-job-monitor`, `fix-db-schema-conflicts`, `http_compact_log`, `name-comparator`, `reduce_scout_transactions`, `single-increase-by`, `statistics`, `twilio-bot`, `watch-resque`

## 6. Theo dõi

- Sau mỗi đợt, chạy lại scan Heimdall và truy vấn ở phụ lục để cập nhật danh sách.
- Dữ liệu chi tiết từng repo (blocker, lộ trình, tín hiệu deploy) nằm ở [data/ruby-rails-audit-2026-11-29.json](data/ruby-rails-audit-2026-11-29.json).

### Phụ lục: truy vấn

```sql
-- Ruby < 3 (open runtime findings) and Rails < 8 (inventory rails/railties), one row per repo.
with ruby as (
  select repo,
         string_agg(distinct data->'Runtime'->'Runtime'->>'Version', ', ') as ruby_versions,
         min(data->'Runtime'->>'Cycle') as ruby_min_cycle
  from heimdall.findings
  where kind='runtime' and status='open' and branch=''
    and data->'Runtime'->'Runtime'->>'Name'='ruby'
  group by repo
), rails as (
  select repo,
         string_agg(distinct version, ', ') as rails_versions,
         min(string_to_array(rtrim(substring(version from '^[0-9]+(?:\.[0-9]+)*'),'.'),'.')::int[]) as rails_min
  from heimdall.inventory
  where ecosystem='rubygems' and name in ('rails','railties') and version ~ '^[0-9]'
  group by repo
), j as (
  select coalesce(r.repo, a.repo) repo, r.ruby_versions, r.ruby_min_cycle,
         a.rails_versions, array_to_string(a.rails_min,'.') rails_min
  from ruby r full join rails a on a.repo=r.repo
), filt as (
  select * from j
  where (ruby_min_cycle is not null and nullif(split_part(ruby_min_cycle,'.',1),'')::int < 3)
     or (rails_min is not null and nullif(split_part(rails_min,'.',1),'')::int < 8)
)
select f.repo, coalesce(f.ruby_versions,'-') ruby, coalesce(f.rails_versions,'-') rails,
       (rp.data->>'Archived')::bool archived,
       to_char(rp.last_scanned_at,'YYYY-MM-DD') scanned,
       (select count(*) from heimdall.findings x where x.repo=f.repo and x.status='open' and x.branch='' and x.severity in ('CRITICAL','HIGH') and x.ecosystem='rubygems') ruby_crit_high
from filt f left join heimdall.repos rp on rp.full_name=f.repo
order by split_part(coalesce(f.rails_min,'99'),'.',1)::int, f.repo;
```

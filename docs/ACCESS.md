# Truy cập: login web, MCP token, token GitHub, Slack channel

Tài liệu vận hành cho mọi thứ liên quan tới "ai vào được Heimdall" và "Heimdall dùng credential gì để ghi ra ngoài". Thiết kế web app chung: [WEBAPP.md](WEBAPP.md). Review bằng agent: [AGENT-REVIEW.md](AGENT-REVIEW.md).

## 1. Login web (`heimdall serve`)

Một tài khoản, khai báo bằng biến môi trường. Không đặt thì **không có login** (như trước: giữ loopback hoặc đặt sau SSO proxy).

| Biến | Ý nghĩa |
|---|---|
| `HEIMDALL_AUTH_USERNAME` | Tên đăng nhập |
| `HEIMDALL_AUTH_PASSWORD` | Mật khẩu. Tối thiểu 12 ký tự, **trừ khi** `server.listen` là loopback (`127.0.0.1`, `localhost`, `::1`): khi đó cho phép mật khẩu ngắn (vd `admin`) và log cảnh báo |
| `HEIMDALL_SESSION_SECRET` | Khoá ký cookie (≥ 32 ký tự). Không đặt thì sinh ngẫu nhiên: restart là mất session, nhiều replica không dùng chung được |

Phải đặt **cả username lẫn password**, thiếu một trong hai thì `serve` từ chối chạy.

```bash
export HEIMDALL_AUTH_USERNAME=admin
export HEIMDALL_AUTH_PASSWORD='...'                          # 12+ ký tự khi mở ra mạng
export HEIMDALL_SESSION_SECRET="$(openssl rand -base64 32)"
bin/heimdall serve --listen 0.0.0.0:8080
```

Hành vi:

- Session là cookie `heimdall_session` ký HMAC-SHA256 (khoá = secret + mật khẩu), sống **12 giờ**. `HttpOnly`, `SameSite=Lax`, `Secure` khi `server.public_url` là https hoặc request đến qua TLS. Đổi mật khẩu thì mọi session cũ hết hiệu lực. Logout chỉ xoá cookie (session không lưu phía server).
- Khi bật login, mọi endpoint `/api/v1/*` trả **401** nếu chưa đăng nhập, trừ `/session`. `/healthz`, `/readyz` và file tĩnh của SPA vẫn mở. UI tự chuyển về trang đăng nhập khi gặp 401.
- Đăng nhập sai **10 lần trong 15 phút** từ một địa chỉ IP → 429. Sau proxy thì mọi người chung IP của proxy: đặt giới hạn ở proxy nếu cần.
- Người đăng nhập là **actor** trong audit log (thay cho `trusted_user_header`).
- API: `GET /session` (`auth_enabled`, `username`), `POST /session` (`username`, `password`), `DELETE /session`.

Chạy local qua `.claude/launch.json`: config `heimdall` đặt sẵn `admin`/`admin` bằng `env` (file đã gitignore).

## 2. MCP token (`heimdall mcp --transport http`)

Transport HTTP bắt buộc header `Authorization: Bearer <token>`. Transport stdio không cần token (process chạy dưới quyền người dùng).

- Tạo/thu hồi trong web: **Settings → MCP tokens**. Mỗi token có tên (là actor trong audit: `mcp:<tên>`) và hạn **1–365 ngày**.
- Token dạng `hmcp_…` (32 byte ngẫu nhiên), **chỉ hiện một lần** lúc tạo. DB chỉ lưu SHA-256, không ai xem lại được.
- **Revoke**: token ngừng hoạt động, vẫn nằm trong danh sách (trạng thái Revoked, ghi người thu hồi). **Delete**: xoá hẳn. Trạng thái hiển thị: Active / Expired / Revoked; có cột "Last used" (cập nhật tối đa 1 lần/phút).
- Kiểm tra token có cache trong RAM **15 giây** (`internal/cache`). Revoke/delete trong cùng process có hiệu lực ngay; process `heimdall mcp` riêng nhận ra trong tối đa 15 giây.
- Process MCP phải **dùng chung Postgres** với `heimdall serve` (token tạo trên web nằm trong DB). Với store `memory`, không token nào dùng được.
- Ra khỏi loopback thì đặt TLS proxy phía trước, để token không đi dạng rõ.

```bash
bin/heimdall mcp -c heimdall.yaml --transport http --listen 127.0.0.1:8090
claude mcp add --transport http heimdall https://mcp.example.internal/mcp \
  --header "Authorization: Bearer hmcp_..."
```

API: `GET/POST /mcp-tokens`, `POST /mcp-tokens/{id}/revoke`, `DELETE /mcp-tokens/{id}`.

## 3. Token GitHub

| Profile | Dùng cho | Quyền cần |
|---|---|---|
| `list_auth` của target | Liệt kê repo của org/user | Đọc metadata repo, `read:org` |
| `auth` của target (token/App/SSH) | Đọc code để scan | Đọc nội dung repo |
| `issues.auth` | Heimdall đăng review lên GitHub issue ([AGENT-REVIEW.md §4](AGENT-REVIEW.md#4-đăng-lên-github-issue)) | **Issues: Read and write** |

- Auth profile khai báo trong config (`token_env` / `token_file` / `token_ref`) hoặc tạo trên web (secret lưu mã hoá, cần master key).
- Khuyến nghị cho `issues.auth`: fine-grained token chỉ quyền Issues trên các repo cần. Token của `gh` CLI (`gh auth token`, scope `repo`, `workflow`…) dùng được nhưng quyền rộng hơn nhiều, và issue đứng tên tài khoản cá nhân.
- Agent **không** dùng các token này: agent tự clone code bằng quyền read-only của nó (SSH hoặc `gh`).

## 4. Slack channel quản lý trên web

Ngoài notifier khai báo trong config (`notify:`, chỉ đọc trên web), có thể thêm **Slack Incoming Webhook** trong **Settings → Notifiers**:

- Tên duy nhất (không trùng notifier trong config; `notification-channels` là tên dành riêng), nhãn kênh (chỉ để hiển thị, vd `#security`), các loại sự kiện nhận (không chọn = tất cả), bật/tắt, nút **Test** (gửi được cả khi kênh đang tắt).
- Sự kiện: `scan.summary`, `finding.new`, `finding.sla_breached`, `runtime.eol_soon`, `agent.message` (`notify_user` của MCP).
- URL webhook chỉ chấp nhận `https://hooks.slack.com/...` (hoặc `hooks.slack-gov.com`), **lưu mã hoá** trong bảng `secrets`, không bao giờ trả về qua API, log hay audit; UI chỉ hiện fingerprint. Sửa kênh mà để trống URL thì giữ URL cũ.
- Thêm/sửa cần master key (`HEIMDALL_MASTER_KEY`); thiếu thì API trả 503 và UI khoá nút. Xem danh sách và xoá vẫn được.
- Các kênh nhận thông báo từ `serve`, `worker`, `scan` (khi có master key) và tin `notify_user`. Danh sách kênh cache **30 giây**: sửa trong cùng process có hiệu lực ngay, process khác nhận trong tối đa 30 giây.
- API: `GET/POST /notification-channels`, `PATCH/DELETE /notification-channels/{id}`, `POST /notification-channels/{id}/test`.

## 5. Kiểm tra nhanh khi mở Heimdall ra ngoài

1. Đặt `HEIMDALL_AUTH_*` và `HEIMDALL_SESSION_SECRET`, hoặc đặt sau SSO proxy.
2. HTTPS ở proxy, `server.public_url: https://...` để cookie có cờ `Secure`.
3. `HEIMDALL_MASTER_KEY` cố định (secret trên web và Slack channel phụ thuộc nó).
4. MCP HTTP: chỉ qua TLS, token hạn ngắn, mỗi người/agent một token, revoke khi không dùng.
5. `issues.auth`: token quyền hẹp; giữ `mcp.allow_issues: false` trừ khi thật sự muốn agent tự đăng.
6. Theo dõi **Settings → Audit log**: token, kênh Slack, review, đăng issue đều có dấu vết. Đăng nhập (thành công và thất bại, kèm IP) nằm trong log của server, không nằm trong audit log.

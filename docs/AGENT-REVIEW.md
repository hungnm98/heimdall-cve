# Review bảo mật repo bằng AI agent

Heimdall quét được dependency có CVE và runtime EOL. Phần còn thiếu là **đọc chính code**: logic phân quyền, injection, luồng tiền, secret. Việc đó giao cho AI agent (Claude Code, Claude Desktop, MCP client bất kỳ) thông qua MCP. Heimdall lưu kết quả, hiển thị trên trang repo và đăng lên GitHub issue khi người dùng bấm.

Routine cho agent: [`prompts/review-repo.md`](../prompts/review-repo.md) (cũng expose thành MCP prompt `review-repo`).

## 1. Luồng

```
repo_review_queue ──► get_repo_review_context ──► agent checkout code (read-only)
        ▲                       │                         │
        │                       ▼                         ▼
   scan mới / CVE mới     findings, deps, delta     review code + findings
        │                                                 │
        └──────── Heimdall (Postgres) ◄── submit_repo_review
                          │
                          ├──► trang repo: panel "AI security review — unverified"
                          └──► GitHub issue (nút trên UI, hoặc publish_repo_review nếu được bật)
```

1. **`repo_review_queue(limit)`**: repo cần review, rủi ro cao nhất trước (KEV, critical, high…).
   - `full`: chưa review lần nào, có finding mở (thêm `include_clean` để lấy cả repo sạch).
   - `delta`: đã review nhưng có thay đổi: finding mới/đã đóng, direct dependency thêm/bớt, hoặc **head commit đổi** (`code_changed`).
   - Repo chưa scan hoặc đã archive không vào hàng đợi.
2. **`get_repo_review_context(repo)`**: mọi thứ cần cho một repo, cắt theo khối lượng việc:
   - `clone_url` (SSH), `head_sha`, `html_url`.
   - `full`: open findings (tệ nhất trước, tối đa 50, kèm agent assessment nếu có), số direct dependency.
   - `delta`: `since_sha..head_sha`, `code_changed`, finding mới, finding đã đóng, dependency thêm/bớt, `compare_url`.
   - `latest_review` và `previous_reviews` (kèm `code_issues`) để agent kế thừa.
   - `fresh`: không có gì đổi, bỏ qua.
3. **Agent checkout code**, read-only, vào thư mục tạm, xoá khi xong:
   - Lần đầu: toàn bộ repo tại `head_sha` (`code_scope: full`).
   - Các lần sau: chỉ `git diff since_sha..head_sha` và code liên quan (`code_scope: diff`).
4. **`submit_repo_review`**: verdict, risk score, summary (Markdown), evidence, confidence, `code_scope`, `code_issues`.
5. **Đăng GitHub issue** (tuỳ chọn, §4).

## 2. Quyền hạn

| Ai | Được làm | Không được làm |
|---|---|---|
| Agent | Đọc dữ liệu Heimdall qua MCP; clone/fetch code **read-only** bằng quyền SSH hoặc `gh` của chính nó; ghi review vào Heimdall (`--allow-agent-writes` / `mcp.allow_agent_writes`) | Ghi lên GitHub; push code; mở PR; suppress finding; đổi config |
| Heimdall | Lưu review (lịch sử, audit); đăng review lên GitHub issue bằng token riêng (`issues.auth`) | — |
| Người dùng (web) | Xem review; bấm "Create GitHub issue" (có xác nhận) | — |

- Agent **không bao giờ cầm token ghi GitHub**. Mọi quyền ghi nằm ở Heimdall, có audit (`agent.repo_review.submit`, `agent.repo_review.publish`).
- `publish_repo_review` qua MCP chỉ chạy khi `mcp.allow_issues: true` (mặc định tắt). Khuyến nghị để tắt: người xem review trên Heimdall rồi mới đăng.
- Code không rời tổ chức: agent không dán code, tên nội bộ hay secret vào web search hoặc dịch vụ ngoài. Gặp secret trong code thì chỉ báo vị trí và loại, không báo giá trị.
- Mọi review và code issue đều là **"AI, unverified"**: không đổi finding, không suppress gì.

## 3. Dữ liệu một review

| Trường | Ý nghĩa |
|---|---|
| `head_sha`, `base_sha` | Commit được review; commit của review trước (rỗng = review đầu) |
| `verdict` | `ok` · `watch` · `action-required` |
| `score` | 0–100, rủi ro theo đánh giá của agent |
| `summary` | Markdown, ~10 dòng, 20–4000 ký tự: việc cần làm trước, điều gì đổi so với review trước |
| `evidence` | URL https (advisory, KEV, CWE…) |
| `confidence` | `low` · `medium` · `high` |
| `code_scope` | `none` (chỉ finding/dependency) · `full` · `diff` (cần có review trước) |
| `code_issues` | Tối đa 100: `title`, `severity`, `file` (đường dẫn tương đối), `line` (0 = cả file), `cwe` (`CWE-n` hoặc rỗng), `detail`, `fix` (Markdown, ≤ 4000 ký tự), `status` |
| Snapshot | ID các open finding và direct dependency (`ecosystem/name@version`) lúc review, để lần sau tính delta |

`status` của code issue so với review trước: `new` (mới thấy), `open` (đã báo, vẫn còn), `resolved` (đã báo, đã sửa). Ở `diff`, agent liệt kê lại mọi issue của review trước với `open` hoặc `resolved`. Heimdall sắp xếp tệ nhất trước, `resolved` xuống cuối.

Review là **append-only**: review mới thành `latest`, review cũ vào "Earlier reviews". Bảng `repo_reviews` (migration `0012`, `0016`).

## 4. Đăng lên GitHub issue

- Mỗi repo **một issue**: lần đăng đầu mở issue (label `issues.labels`, mặc định `heimdall-security`), các review sau thêm **comment**. Issue bị đóng hoặc xoá thì lần sau mở issue mới.
- Mỗi review chỉ đăng một lần (409 nếu đã đăng). Bảng `repo_issues` (migration `0017`) nhớ số issue và review đã đăng.
- Nội dung: verdict, risk, confidence, commit (link), người review, ghi chú "AI review, unverified", summary, danh sách code issue (link tới file:line tại commit, CWE, chi tiết, cách sửa), evidence, link về trang repo trong Heimdall (khi có `server.public_url`).
  - `@` trong text của agent được chèn zero-width space để không ping ai.
  - Body giới hạn 65536 ký tự: cắt bớt chi tiết code issue trước, cuối cùng mới cắt body.
- Đăng **không retry**: tạo issue/comment không idempotent, retry có thể đăng trùng. Lỗi GitHub → 502, không ghi gì.
- Issue hiện cho **mọi người có quyền đọc repo**. Review chứa lỗ hổng chưa vá; repo nhạy cảm thì cân nhắc trước khi bấm.

Cấu hình:

```yaml
auth_profiles:
  gh-issues: { type: token, token_file: .local/gh-token }   # hoặc tạo trên web (Auth profiles), token lưu mã hoá
issues:
  auth: gh-issues
  labels: [heimdall-security]     # chỉ gắn được khi token có quyền push
mcp:
  allow_issues: false             # true = agent được gọi publish_repo_review
```

Token nên là **fine-grained, chỉ "Issues: Read and write"** trên các repo cần. Token `gh` CLI (scope `repo`) dùng được nhưng quyền rộng hơn nhiều và issue đứng tên tài khoản cá nhân.

API: `POST /api/v1/repos/{owner}/{name}/review/issue` → `{number, url, created}`; `GET …/review` trả `issues_enabled` và `issue {number, url, last_review_id, published_latest}`.

## 5. Chạy một lượt review

```bash
# Postgres dùng chung với heimdall serve; agent cần ghi review
bin/heimdall mcp -c heimdall.yaml            # stdio, config có mcp.allow_agent_writes: true
```

Trong Claude Code: dùng prompt `review-repo` của server `heimdall`, hoặc yêu cầu "review repo owner/name qua heimdall". Agent sẽ gọi `get_repo_review_context`, checkout `clone_url` tại `head_sha`, review rồi `submit_repo_review`.

Repo lớn có thể chia nhiều agent theo vùng code (lớp truy cập, logic tiền, dữ liệu, hạ tầng…), gộp kết quả, bỏ trùng và tự kiểm lại các phát hiện nặng trong code trước khi submit.

## 6. Hạn chế

- Review chỉ đúng tại `head_sha`; code đổi thì review thành `outdated` cho tới lượt sau.
- Agent không chạy code: lỗi chỉ thấy khi chạy (cấu hình môi trường, dữ liệu thật) cần người xác minh. Mỗi code issue ghi rõ độ tin cậy trong `detail`.
- Heimdall không tự gọi agent: lịch review do agent/cron bên ngoài chạy (ví dụ scheduled task gọi prompt `review-repo`).

# KẾ HOẠCH NGHIỆP VỤ & YÊU CẦU BẢO MẬT - HỆ THỐNG QUẢN LÝ CHUNG CƯ MINI (9 PHÒNG)

Tài liệu này mô tả chi tiết các luồng nghiệp vụ (Business Flow) cốt lõi và yêu cầu bảo mật/toàn vẹn dữ liệu của hệ thống, chia theo trình tự thời gian thực tế của một vòng đời thuê phòng và đồng bộ với cấu trúc CSDL tại `db/initialDB.sql`.

---

## 1. Luồng Khởi tạo (Setup ban đầu)
**Actor:** Admin (Chủ nhà)

1. Tài khoản Admin ban đầu được khởi tạo an toàn qua script/biến môi trường (không hardcode mật khẩu yếu trong mã nguồn hay SQL). Ở lần đăng nhập đầu tiên bằng số điện thoại Admin, hệ thống **bắt buộc đổi mật khẩu** (`must_change_password = true`).
2. Truy cập màn hình **Quản lý phòng**, khởi tạo danh sách 9 phòng (VD: P.101 đến P.303). Hệ thống lưu vào bảng `rooms` với trạng thái mặc định `AVAILABLE` (Đang trống).
   - Với phòng chưa có hợp đồng đang hoạt động, Admin có thể chuyển trạng thái qua lại giữa `AVAILABLE` và `MAINTENANCE` (Đang bảo trì). Không thể tự ý đổi trạng thái phòng sang `AVAILABLE`/`MAINTENANCE` khi đang có hợp đồng `ACTIVE`.
3. Truy cập màn hình **Cài đặt thanh toán**, cấu hình tài khoản ngân hàng nhận tiền VietQR vào bảng `payment_accounts` (chỉ có 1 tài khoản `is_active = true` tại một thời điểm, chỉ `ADMIN` có quyền cập nhật và mọi thay đổi đều ghi vào `audit_logs`).

---

## 2. Luồng Khách vào ở (Check-in / Onboarding)
**Actor:** Admin

1. Khi có khách đồng ý thuê, Admin chọn một phòng đang trống (`AVAILABLE`) và bấm **"Tạo hợp đồng mới"**. Hệ thống chặn tạo hợp đồng trên phòng `OCCUPIED` hoặc `MAINTENANCE`.
2. Nhập thông tin khách thuê (Họ tên, SĐT, CCCD):
   - **Khách thuê mới:** Hệ thống mã hóa CCCD ở tầng ứng dụng (`id_number_encrypted`), tạo mã băm `id_number_hash` (HMAC-SHA256) để chống trùng lặp và lưu `id_number_last4` để hiển thị che bớt. Tạo tài khoản trong bảng `users` với quyền `TENANT`, `must_change_password = true`, đồng thời phát hành **token kích hoạt một lần có thời hạn ngắn** (`auth_tokens`, loại `ACCOUNT_ACTIVATION`) để khách tự thiết lập mật khẩu. **Tuyệt đối không dùng mật khẩu mặc định dễ đoán** (như SĐT, CCCD, `123456`).
   - **Khách cũ quay lại hoặc khách thuê thêm phòng thứ 2:** Hệ thống tra cứu theo SĐT hoặc `id_number_hash`. Nếu tài khoản cũ đang bị khóa (`is_active = false`), Admin xác nhận kích hoạt lại kèm buộc đặt lại mật khẩu mới (`PASSWORD_RESET`) và tăng `token_version`; nếu khách đang thuê phòng khác thì liên kết hợp đồng mới vào cùng `tenant_id` hiện có (tránh lỗi trùng `UNIQUE`).
3. Nhập các thông số hợp đồng: Ngày bắt đầu/kết thúc dự kiến, Tiền cọc, Tiền phòng hàng tháng, Đơn giá điện, Đơn giá nước, Phí dịch vụ cố định (rác, mạng, vệ sinh), Chỉ số điện/nước bàn giao ban đầu (`initial_electric_index`, `initial_water_index`).
4. Hệ thống lưu hợp đồng vào bảng `contracts` (`created_by = admin_id`), DB trigger tự động chuyển trạng thái phòng sang `OCCUPIED` (Đang ở) và ghi nhận `audit_logs`.

---

## 3. Luồng Vận hành Hàng tháng (Core Flow)
Đây là luồng quan trọng nhất, thường diễn ra vào cuối tháng (ngày 28–30).

### 3.1. Chốt chỉ số điện nước (Actor: Admin)
1. Admin mở ứng dụng, truy cập tính năng **Chốt số tháng này**.
2. Hệ thống hiển thị danh sách các hợp đồng đang ở trạng thái `ACTIVE`.
3. Admin điền số điện/nước mới (hệ thống tự động lấy chỉ số kỳ trước hoặc chỉ số bàn giao ban đầu làm số cũ và validate `số mới >= số cũ`). Có thể đính kèm ảnh chụp công tơ; ảnh sau khi kiểm tra định dạng và xóa EXIF được lưu trên private object storage dưới dạng `electric_photo_key` / `water_photo_key`.
4. Bấm **"Lưu"**, dữ liệu được ghi vào bảng `meter_readings` (`reading_type = 'MONTHLY'`, `recorded_by = admin_id`, `is_billed = false`).
5. **Khóa bằng chứng đối soát:** Khi chỉ số đã được xuất hóa đơn (`is_billed = true`), tầng DB tự động khóa không cho chỉnh sửa để bảo toàn chứng từ đối soát với khách thuê.

### 3.2. Phát hành hóa đơn (Actor: Hệ thống / Admin)
1. Admin chuyển sang tab **Hóa đơn**, chọn **"Tạo hóa đơn đồng loạt"**.
2. **Hệ thống xử lý ngầm trong Transaction (có `SELECT ... FOR UPDATE` để chống race condition):**
   - Quét các bản ghi `meter_readings` của hợp đồng `ACTIVE` chưa lên bill (`is_billed = false`).
   - Tính tiền điện, nước: `(Số mới - Số cũ) * Đơn giá (từ hợp đồng)`, áp dụng một quy tắc làm tròn thống nhất ở backend về số nguyên VND (`BIGINT`), đồng thời lưu snapshot `electric_unit_price` và `water_unit_price` vào hóa đơn để không bị sai lệch nếu sau này điều chỉnh đơn giá hợp đồng.
   - Cộng tiền phòng (`room_fee`), phí dịch vụ cố định (`service_fee`), phụ phí khác nếu có (`other_fee`).
   - **Cộng dồn nợ cũ (`CARRIED_OVER`):** Nếu hợp đồng có hóa đơn kỳ trước đang ở trạng thái `UNPAID` hoặc `PARTIAL`, cộng số dư nợ còn lại (`total_amount - paid_amount`) vào `debt_from_prev` của hóa đơn mới. Sau khi tạo hóa đơn mới thành công, chuyển hóa đơn cũ sang trạng thái `CARRIED_OVER` và gán `carried_over_to_invoice_id` trỏ tới hóa đơn mới. Hóa đơn đã `CARRIED_OVER` bị khóa vĩnh viễn và **không được nhận thêm thanh toán**.
   - Tạo bản ghi mới trong bảng `invoices` với `invoice_code` chuẩn `[A-Z0-9]` (không chứa SĐT/CCCD), `created_by = admin_id`. Nếu `total_amount > 0` trạng thái là `UNPAID`; nếu `total_amount = 0` trạng thái là `PAID` (`paid_at = NOW()`).
   - DB trigger tự động cập nhật `meter_readings.is_billed = true`, gửi thông báo `INVOICE_CREATED` cho khách thuê và ghi `audit_logs`.

### 3.3. Xem và Thanh toán (Actor: Tenant & Admin)
1. **Tenant (Khách thuê):**
   - Mở app web, nhận thông báo hóa đơn mới. Chỉ được xem hóa đơn, chỉ số công tơ và lịch sử thanh toán thuộc hợp đồng của chính mình.
   - Với hóa đơn đang `UNPAID` hoặc `PARTIAL`, hệ thống **tự sinh mã VietQR từ backend** dựa trên tài khoản ngân hàng trong `payment_accounts`, số tiền còn nợ thực tế (`total_amount - paid_amount`) và nội dung chuyển khoản là `invoice_code`. Không hiển thị mã QR thanh toán cho hóa đơn đã `PAID` hoặc `CARRIED_OVER`.
2. **Admin (Chủ nhà):**
   - Khi nhận được tiền qua ngân hàng hoặc tiền mặt, Admin mở hóa đơn tương ứng và tạo giao dịch thanh toán mới vào bảng `payments` (`transaction_type = 'PAYMENT'`, `amount`, `payment_method`, `transaction_ref`, `recorded_by = admin_id`).
   - Trường `transaction_ref` có ràng buộc `UNIQUE` (khi không null) để chống bấm đúp hoặc chống ghi trùng khi tích hợp webhook ngân hàng.
   - Bảng `payments` là **append-only** (không cho sửa/xóa bản ghi đã ghi nhận).
3. **Hệ thống xử lý tự động tại DB Trigger:**
   - Khóa dòng hóa đơn (`FOR UPDATE`), kiểm tra hóa đơn đang ở trạng thái `UNPAID` hoặc `PARTIAL` và số tiền không vượt quá dư nợ còn lại.
   - Tự động cập nhật `invoices.paid_amount = paid_amount + amount`:
     - Nếu `paid_amount == total_amount` → chuyển `status = 'PAID'`, ghi `paid_at`.
     - Nếu `paid_amount < total_amount` → chuyển `status = 'PARTIAL'` (số nợ còn lại sẽ tự động cộng dồn vào kỳ hóa đơn kế tiếp).
   - **Trường hợp khách chuyển dư tiền (Overpayment):** DB chặn `paid_amount > total_amount`; Admin chỉ ghi nhận đúng phần dư nợ vào hóa đơn hiện tại và hoàn trả phần chuyển dư trực tiếp cho khách (hoặc lập ghi chú cấn trừ minh bạch).
   - *Lưu ý nếu tích hợp Webhook ngân hàng tự động sau này:* Bắt buộc xác thực chữ ký HMAC/API Key của nhà cung cấp, đối chiếu số tiền thực nhận, chống replay qua `transaction_ref` và bỏ qua nếu hóa đơn đã `PAID`/`CARRIED_OVER`.

---

## 4. Luồng Xử lý Sự cố (Ticketing)
**Actor:** Tenant & Admin

1. **Tenant:** Khi có sự cố (VD: hỏng điều hòa, bóng đèn), mở app chọn **"Báo hỏng"**, điền mô tả (tối đa 2.000 ký tự) và tải lên tối đa 5 ảnh (`image_keys`). Hệ thống tự động gắn ticket với `contract_id` đang `ACTIVE` của khách tại phòng tương ứng để chặn gửi nhầm/giả mạo phòng người khác và tách biệt hoàn toàn lịch sử sự cố giữa các đời khách thuê. Trạng thái mặc định là `PENDING`.
2. **Admin:** Nhận thông báo (`MAINTENANCE_CREATED`), có thể chuyển trạng thái sang `IN_PROGRESS` trong lúc điều phối thợ sửa chữa. Sau khi hoàn tất, Admin nhập `resolution_note` và bấm **"Đã xử lý"**, hệ thống cập nhật `status = 'RESOLVED'`, `resolved_by = admin_id`, `resolved_at = NOW()` và gửi thông báo `MAINTENANCE_RESOLVED` cho khách.
3. Tenant chỉ có quyền tạo mới và xem lịch sử ticket của chính mình, không thể sửa/xóa hoặc tự đánh dấu đã xử lý.

---

## 5. Luồng Trả phòng (Check-out) & Hoàn cọc
**Actor:** Admin

1. Khách thông báo trả phòng, Admin vào chi tiết hợp đồng đang `ACTIVE` và chọn **"Thanh lý hợp đồng"**.
2. Hệ thống yêu cầu chốt chỉ số điện/nước lần cuối (`meter_readings`, `reading_type = 'CHECKOUT'`) để xuất hóa đơn dứt điểm (`invoices`, `invoice_type = 'CHECKOUT'`).
3. **Đối trừ tiền cọc và hoàn tiền (`deposit_deduction + refund_amount <= contracts.deposit_amount`):**
   - Mọi khoản khấu trừ hư hỏng/phí phát sinh (nếu có) phải ghi rõ vào `other_fee` kèm giải trình ở `note`.
   - **Trường hợp tổng chi phí > tiền cọc:** `deposit_deduction = deposit_amount`, `total_amount = tổng chi phí - deposit_deduction > 0`, `refund_amount = 0`, `refund_status = 'NONE'`. Khách đóng thêm phần chênh lệch và Admin ghi nhận qua `payments` (`transaction_type = 'PAYMENT'`).
   - **Trường hợp tổng chi phí <= tiền cọc:** `deposit_deduction = tổng chi phí`, `total_amount = 0` (`status = 'PAID'`, `paid_at = NOW()`), `refund_amount = tiền cọc hoàn lại`. Nếu `refund_amount > 0`, `refund_status = 'PENDING'`; khi chủ nhà chuyển/trả tiền hoàn cọc cho khách, Admin ghi giao dịch vào `payments` (`transaction_type = 'REFUND'`, kèm `transaction_ref`), DB tự động cập nhật `refunded_amount` và chuyển `refund_status = 'REFUNDED'`, gửi thông báo `REFUND_RECORDED`.
4. Admin xác nhận hoàn tất thanh lý: cập nhật hợp đồng sang `TERMINATED` (`terminated_at = NOW()`), DB trigger tự động chuyển trạng thái phòng về `AVAILABLE`. Không cho mở lại hợp đồng đã `TERMINATED`.
5. **Thu hồi quyền truy cập sau Check-out:** Nếu khách không còn hợp đồng `ACTIVE` nào khác, hệ thống tăng `token_version`, thu hồi toàn bộ phiên đăng nhập hiện có trong `user_sessions` và vô hiệu hóa tài khoản (`is_active = false`, trừ khi chủ nhà cấu hình chế độ chỉ xem hóa đơn cũ trong thời hạn nhất định).

---

## 6. Yêu cầu Bảo mật & Kiểm soát Hệ thống (Security Requirements)

1. **Xác thực & Quản lý phiên (Authentication & Session):**
   - Mật khẩu lưu bằng thuật toán băm mạnh (**Argon2id** hoặc **bcrypt** cost >= 12), yêu cầu độ dài tối thiểu >= 8 ký tự.
   - Chống brute-force đăng nhập bằng rate-limit theo IP + khóa tạm tài khoản qua `failed_login_attempts` và `locked_until`; trả thông báo lỗi đăng nhập chung chung (không tiết lộ SĐT có tồn tại hay không để chống Account Enumeration).
   - Refresh token lưu dạng SHA-256 hash trong `user_sessions`, xoay vòng token khi làm mới (refresh token rotation); Access token ngắn hạn (10–15 phút) luôn đối chiếu `token_version` và `is_active`.
2. **Phân quyền đa lớp & Chống IDOR (Authorization & RLS):**
   - Mọi endpoint phải kiểm tra rõ vai trò (`ADMIN` / `TENANT`) và quyền sở hữu bản ghi ở tầng ứng dụng.
   - Không coi khóa chính `uuidv7()` là bí mật (vì 48 bit đầu chứa timestamp).
   - Mỗi transaction ứng dụng sử dụng kết nối `APP_DB_USER` (không dùng Superuser) và bắt buộc thiết lập ngữ cảnh PostgreSQL Row-Level Security (RLS):
     ```sql
     SET LOCAL app.current_user_id = '<user-uuid>';
     SET LOCAL app.current_user_role = 'ADMIN'; -- hoặc 'TENANT'
     ```
     RLS mặc định ở chế độ **fail-closed** (không set role sẽ không đọc/ghi được các bảng nghiệp vụ).
3. **Bảo vệ dữ liệu cá nhân (PII Protection):**
   - CCCD (`id_number_encrypted`) được mã hóa bằng AES-256-GCM với khóa quản lý qua biến môi trường/KMS (`PII_ENCRYPTION_KEY`) và mã băm tra cứu bằng HMAC-SHA256 (`PII_HMAC_PEPPER`).
   - Không ghi mật khẩu, token, hoặc số CCCD vào application logs hay nội dung `notifications.message`.
   - Khi Admin bấm xem số CCCD đầy đủ của khách, bắt buộc ghi nhận sự kiện vào `audit_logs`.
4. **Bảo mật tải lên & lưu trữ ảnh (File Upload Security):**
   - Chỉ chấp nhận ảnh JPEG/PNG/WebP xác thực bằng **magic bytes** (chặn `.svg`, `.html`, file thực thi); giới hạn dung lượng mỗi ảnh (VD: <= 5MB) và tối đa 5 ảnh/ticket.
   - Re-encode ảnh và **xóa toàn bộ EXIF metadata** (tránh lộ tọa độ GPS/thiết bị).
   - Lưu ảnh trong private storage, chỉ lưu object key đã chuẩn hóa (`electric_photo_key`, `water_photo_key`, `image_keys`, được DB kiểm tra regex chặn path traversal/URL độc hại) và trả ảnh về client qua **signed URL thời hạn ngắn**.
5. **Nhật ký kiểm toán (Audit Logging) & Hạ tầng DB:**
   - Mọi thao tác nhạy cảm (đăng nhập thất bại, đổi/reset mật khẩu, xem CCCD, thay đổi `payment_accounts`, tạo/sửa/thanh lý hợp đồng, chốt số, xuất hóa đơn, ghi nhận thanh toán/hoàn cọc) phải được ghi vào bảng `audit_logs` (append-only, không cho `UPDATE`/`DELETE`).
   - Cổng PostgreSQL chỉ bind `127.0.0.1` ở môi trường dev và ẩn hoàn toàn sau mạng nội bộ ở production; bật TLS/SSL khi giao tiếp qua mạng và quản lý thay đổi schema bằng migration có versioning (tuyệt đối không chạy script `DROP TABLE ... CASCADE`).

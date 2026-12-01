# KẾ HOẠCH NGHIỆP VỤ - HỆ THỐNG QUẢN LÝ CHUNG CƯ MINI (9 PHÒNG)

Tài liệu này mô tả chi tiết các luồng nghiệp vụ (Business Flow) cốt lõi của hệ thống, chia theo trình tự thời gian thực tế của một vòng đời thuê phòng.

---

## 1. Luồng Khởi tạo (Setup ban đầu)
**Actor:** Admin (Chủ nhà)

1. Đăng nhập lần đầu vào hệ thống bằng số điện thoại Admin.
2. Truy cập màn hình **Quản lý phòng**.
3. Khởi tạo danh sách 9 phòng (Ví dụ: P.101 đến P.303). Hệ thống lưu dữ liệu vào bảng `rooms` với trạng thái mặc định là `AVAILABLE` (Đang trống).

---

## 2. Luồng Khách vào ở (Check-in / Onboarding)
**Actor:** Admin

1. Khi có khách đồng ý thuê, Admin chọn một phòng đang trống (`AVAILABLE`) và bấm **"Tạo hợp đồng mới"**.
2. Nhập thông tin khách thuê (Họ tên, SĐT, CCCD). Hệ thống tự động khởi tạo tài khoản cho khách vào bảng `users` với quyền `TENANT`.
3. Nhập các thông số hợp đồng: Tiền cọc, Tiền phòng hàng tháng, Đơn giá điện, Đơn giá nước, Phí dịch vụ cố định (rác, mạng, vệ sinh).
4. Hệ thống lưu thông tin vào bảng `contracts` và tự động cập nhật trạng thái phòng thành `OCCUPIED` (Đang ở).

---

## 3. Luồng Vận hành Hàng tháng (Core Flow)
Đây là luồng quan trọng nhất, thường diễn ra vào cuối tháng (ngày 28-30).

### 3.1. Chốt chỉ số điện nước (Actor: Admin)
1. Admin mở ứng dụng, truy cập tính năng **Chốt số tháng này**.
2. Hệ thống hiển thị danh sách các phòng đang có người ở.
3. Admin điền số điện/nước mới (hệ thống tự động lấy số tháng trước làm số cũ và validate yêu cầu số mới $\ge$ số cũ). Có thể đính kèm ảnh chụp công tơ.
4. Bấm "Lưu", dữ liệu được ghi vào bảng `meter_readings`.

### 3.2. Phát hành hóa đơn (Actor: Hệ thống / Admin)
1. Admin chuyển sang tab **Hóa đơn**, chọn **"Tạo hóa đơn đồng loạt"**.
2. **Hệ thống xử lý ngầm:**
   - Quét các phòng đã chốt số nhưng chưa lên bill (`is_billed = false`).
   - Tính tiền điện, nước: `(Số mới - Số cũ) * Đơn giá (từ hợp đồng)`.
   - Cộng tiền phòng, phí dịch vụ cố định (từ hợp đồng).
   - Kiểm tra và cộng dồn nợ từ tháng trước (nếu có).
   - Tạo bản ghi mới trong bảng `invoices` với trạng thái `UNPAID` và cập nhật `is_billed = true`.

### 3.3. Xem và Thanh toán (Actor: Tenant & Admin)
1. **Tenant (Khách thuê):** Mở app web, nhận thông báo hóa đơn mới. Xem chi tiết bảng kê. Sử dụng mã **VietQR** (được tạo tự động với sẵn số tiền và nội dung chuyển khoản) để thanh toán.
2. **Admin (Chủ nhà):** Khi nhận được tiền qua tài khoản ngân hàng, mở ứng dụng, tìm hóa đơn tương ứng và nhập số tiền khách đã chuyển (Cột `paid_amount`).
3. **Hệ thống xử lý:** 
   - Nếu `paid_amount == total_amount` $\rightarrow$ Cập nhật trạng thái thành `PAID`.
   - Nếu `paid_amount < total_amount` $\rightarrow$ Cập nhật thành `PARTIAL` (đóng thiếu) và lưu lại khoản nợ để tự động cộng vào tháng sau.

---

## 4. Luồng Xử lý Sự cố (Ticketing)
**Actor:** Tenant & Admin

1. **Tenant:** Khi có sự cố (VD: hỏng điều hòa, bóng đèn), mở app chọn **"Báo hỏng"**, điền mô tả và tải ảnh lên. Trạng thái ticket là `PENDING`.
2. **Admin:** Nhận thông báo, điều phối thợ sửa chữa. Sau khi hoàn tất, Admin bấm "Đã xử lý", hệ thống chuyển trạng thái ticket thành `RESOLVED`.

---

## 5. Luồng Trả phòng (Check-out)
**Actor:** Admin

1. Khách thông báo trả phòng, Admin vào chi tiết phòng và chọn **"Thanh lý hợp đồng"**.
2. Hệ thống yêu cầu chốt số điện/nước lần cuối để xuất hóa đơn dứt điểm.
3. Admin thực hiện đối trừ tiền cọc với các khoản phí chưa thanh toán và xác nhận hoàn tất.
4. Hệ thống cập nhật trạng thái hợp đồng trong `contracts` thành `TERMINATED`, đồng thời chuyển trạng thái phòng trong `rooms` về lại `AVAILABLE` để sẵn sàng đón khách mới.
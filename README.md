# JWT Demo - WEBPR330479

**Sinh viên:** Đào Nguyên Phương Thảo — **MSSV:** 24110056

Ứng dụng minh họa JWT bằng Java 21, Spring Boot 4.2.0, Spring Security, JPA và Microsoft SQL Server. Ứng dụng chạy mặc định tại cổng `8005`, dùng database `jwt_springboot3`; cấu hình kiểm thử sử dụng H2.

## Yêu cầu

- JDK 21 và Maven (hoặc Maven Wrapper đi kèm).
- Microsoft SQL Server và database `jwt_springboot3` khi chạy ứng dụng thật.
- Không cần cài SQL Server để chạy integration test; test dùng H2.

## Cấu hình môi trường

Ứng dụng đọc `DB_SERVER`, `DB_NAME`, `DB_USERNAME`, `DB_PASSWORD` và `JWT_SECRET` từ biến môi trường. Không lưu mật khẩu cơ sở dữ liệu hoặc JWT key trong source control. `.env.example` chỉ chứa giá trị giả; Spring Boot không tự nạp file `.env`.

PowerShell (mở cửa sổ terminal mới trong mỗi lần chạy):

```powershell
$env:DB_SERVER = "localhost:1433"
$env:DB_NAME = "jwt_springboot3"
$env:DB_USERNAME = "sa"
$securePassword = Read-Host "SQL Server password" -AsSecureString
$passwordPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
try {
    $env:DB_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($passwordPointer)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordPointer)
}
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 32
$rng.GetBytes($bytes)
$env:JWT_SECRET = [Convert]::ToBase64String($bytes)
$rng.Dispose()
```

`JWT_SECRET` phải là Base64 của ít nhất 32 byte ngẫu nhiên. Không dùng secret ví dụ trong slide. Bật SQL Server TCP/IP, tạo database `jwt_springboot3` trong SSMS và cấp quyền cho login đã cấu hình.

## Chạy

```powershell
.\mvnw.cmd clean test
.\mvnw.cmd spring-boot:run
```

Mở `http://localhost:8005/login`; đăng nhập thành công sẽ chuyển đến `/user/profile`. Hibernate dùng `ddl-auto=update`; không đổi datasource sang hệ quản trị khác.

## API

| Method | Đường dẫn | Yêu cầu | Mô tả |
|---|---|---|---|
| POST | `/auth/signup` | Không | Tạo tài khoản; email đã dùng trả 409 |
| POST | `/auth/login` | Không | Kiểm tra email/mật khẩu, trả access token và thời hạn |
| GET | `/users/me` | Bearer access token | Trả thông tin người dùng hiện tại |
| GET | `/users` hoặc `/users/` | Bearer access token | Trả danh sách người dùng |

JSON đăng ký:

```json
{"email":"student@example.test","password":"change-this","fullName":"JWT Student"}
```

JSON đăng nhập:

```json
{"email":"student@example.test","password":"change-this"}
```

## JWT và bảo mật

Giai đoạn 1 dùng JJWT 0.12.6; giai đoạn 2 thay bằng Nimbus JOSE + JWT 10.11.1. JWT dùng `JWSHeader` HS256 với `typ=JWT`, claims `sub=email`, `iss=jwt-demo`, `iat`, `exp` và `jti=UUID`. Filter tự viết đọc `Authorization: Bearer ...`, xác minh token và nạp người dùng; không dùng `oauth2ResourceServer`. Xác minh Nimbus thực hiện lần lượt: parse `SignedJWT`, bắt buộc thuật toán HS256, xác minh chữ ký với `MACVerifier`, xác nhận `exp` tồn tại/còn hạn rồi kiểm tra `iss`. `SignedJWT.verify()` chỉ xác minh chữ ký nên hạn token được kiểm tra riêng. Mọi lỗi token trả 401. Mật khẩu lưu bằng BCrypt và bị loại khỏi JSON qua `@JsonIgnore`. Khi thiếu Bearer token ở API bảo vệ, ứng dụng trả 403.

Slide 14 cảnh báo XSS khi lưu token trong `localStorage` hoặc `sessionStorage`. Ví dụ giao diện giai đoạn 1 vẫn dùng `localStorage` để bám sát bài giảng; bất kỳ JavaScript cùng nguồn chạy do XSS cũng có thể đọc token. Với triển khai thực tế nên ưu tiên giảm nguy cơ XSS và cân nhắc lưu credential trong cookie `HttpOnly`, `Secure`, `SameSite` theo mô hình triển khai.

## Điểm khác so với slide

1. Gán ảnh mặc định `/images/default-avatar.svg` khi signup; file SVG thực có trong `static/images`, tránh vi phạm `images NOT NULL`.
2. Thời hạn JWT lấy từ `security.jwt.expiration-time` (3600000 ms), đồng nhất với `expiresIn`; không còn giá trị cứng 30 giờ.
3. Ẩn trường `password` khỏi JSON bằng `@JsonIgnore`.
4. `GET /users` và `GET /users/` đều được map.
5. Endpoint hồ sơ API là `/users/me` (không phải `/user/me`).
6. Áp dụng status theo bảng slide 30: sai thông tin đăng nhập 401; tài khoản bị khóa/không đủ quyền 403; JWT sai chữ ký/định dạng/hết hạn 401. Thiếu Bearer token vẫn trả 403 như slide 29.
7. JavaScript chỉ tải `/users/me` tại `/user/profile`, callback lỗi nhận đối số `e`, và cả hai trang có `#feedback`.
8. Dùng `requestMatchers("/images/**", "/js/**")` dạng chuỗi, không dùng `AntPathRequestMatcher`.
9. Email đăng ký trùng trả 409 thay vì lỗi 500.

## Kiểm thử

Integration tests chạy qua MockMvc với H2, không cần thông tin đăng cá nhân hay SQL Server. Chạy `.\mvnw.cmd clean test`; kết quả cần được xác nhận từ lần chạy thực tế.

## Ảnh chụp cần bổ sung khi chạy trên máy có SQL Server

- Trang `/login` trước đăng nhập.
- Response thành công của `/auth/signup` và `/auth/login` (che email/token nếu chia sẻ).
- Trang `/user/profile` sau đăng nhập.
- `/users/me`: không token (403), token hợp lệ (200), token sai/hết hạn (401).
- Refresh thành công, refresh token reuse, logout và logout-all sau khi hoàn tất giai đoạn quản lý token.

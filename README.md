# JWT Demo - WEBPR330479

**Sinh viên:** Đào Nguyên Phương Thảo — **MSSV:** 24110056

Demo JWT theo bài giảng Lập trình Web, chạy trên JDK 21, Spring Boot 4.2.0, Spring Security, Spring Data JPA và Microsoft SQL Server. Ứng dụng mặc định dùng cổng `8005` và database `jwt_springboot3`; integration tests dùng H2.

## Yêu cầu và cài đặt

- JDK 21; Maven Wrapper có sẵn (`mvnw.cmd`).
- Microsoft SQL Server, SSMS và database `jwt_springboot3` để chạy ứng dụng thật.
- Không cần SQL Server để chạy integration tests.

Tạo database bằng SSMS (New Query):

```sql
CREATE DATABASE jwt_springboot3;
```

Bật TCP/IP cho SQL Server, khởi động lại dịch vụ, và dùng SQL Server Authentication có quyền truy cập database. JDBC URL mã hóa kết nối (`encrypt=true`) và bật `trustServerCertificate=true` cho môi trường demo/local.

## Biến môi trường

`application.properties` lấy cấu hình từ `DB_SERVER`, `DB_USERNAME`, `DB_PASSWORD`, `JWT_SECRET` (và `DB_NAME`, `REFRESH_COOKIE_SECURE`). Không ghi credential hay key vào source. `.env.example` chỉ chứa placeholder giả; Spring Boot không tự đọc file `.env`. `.gitignore` loại `.env`, `target/`, file IDE và `docs/*.pdf`.

PowerShell (giữ cùng cửa sổ terminal để chạy ứng dụng):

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
$env:REFRESH_COOKIE_SECURE = "false"
```

`JWT_SECRET` phải giải mã Base64 thành tối thiểu 32 byte ngẫu nhiên. Không dùng key trong slide. Đặt `REFRESH_COOKIE_SECURE=true` khi phục vụ qua HTTPS; giữ `false` khi chạy HTTP localhost. `DB_SERVER` có mặc định `localhost:1433`, `DB_NAME` có mặc định `jwt_springboot3`.

## Chạy và kiểm thử

```powershell
.\mvnw.cmd clean test
.\mvnw.cmd spring-boot:run
```

Trong lần chạy đã kiểm tra: `mvnw.cmd clean test` hoàn tất với **12 tests, 0 failures, 0 errors** trên H2. Chưa xác minh kết nối tới SQL Server thật (cần cấu hình instance và credential của người dùng).

Mở `http://localhost:8005/login`, đăng nhập rồi truy cập `/user/profile`. Hibernate dùng `ddl-auto=update`; không chuyển hệ quản trị CSDL.

## Các giai đoạn Git

| Nhánh | Tag | Nội dung |
|---|---|---|
| `feature/1-jwt-demo-jjwt` | `v1-jjwt` | Bản demo JJWT 0.12.6 |
| `feature/2-nimbus-jwt` | `v2-nimbus` | Thay JJWT bằng Nimbus JOSE + JWT |
| `feature/3-token-management` | `v3-token-management` | Refresh rotation, blacklist, logout |
| `main` | — | Bản hoàn chỉnh sau khi merge giai đoạn 3 |

## API

| Method | Đường dẫn | Auth | Hành vi |
|---|---|---|---|
| POST | `/auth/signup` | Không | Tạo user; email trùng trả 409 |
| POST | `/auth/login` | Không | Trả access JWT, đặt refresh cookie HttpOnly |
| POST | `/auth/refresh` | Refresh cookie | Xoay refresh token; trả access token mới |
| POST | `/auth/logout` | Refresh cookie | Thu hồi phiên hiện tại, xóa cookie |
| POST | `/auth/logout-all` | Bearer access token | Thu hồi mọi phiên của user |
| GET | `/users/me` | Bearer access token | Thông tin user hiện tại |
| GET | `/users` hoặc `/users/` | Bearer access token | Danh sách user |

Đăng ký:

```json
{"email":"student@example.test","password":"change-this","fullName":"JWT Student"}
```

Đăng nhập trả `{ "token": "...", "expiresIn": 3600000 }`. Refresh token **không** nằm trong JSON; trình duyệt nhận token đó trong cookie `refresh_token` (`HttpOnly`, `SameSite=Strict`, `Path=/auth`, `Secure` theo cấu hình). Refresh token là 32 byte ngẫu nhiên, hạn 7 ngày; DB chỉ lưu SHA-256 hash. Access token là JWT, mặc định hạn một giờ và gửi bằng `Authorization: Bearer`.

## Cách tạo và xác thực JWT

- Nhánh giai đoạn 1 dùng JJWT `0.12.6`; nhánh giai đoạn 2/3 thay bằng Nimbus JOSE + JWT `10.11.1`.
- Tạo JWT bằng `JWSHeader` (`HS256`, `typ=JWT`), `JWTClaimsSet` (`sub=email`, `iss=jwt-demo`, `iat`, `exp`, `jti=UUID`), `SignedJWT` và `MACSigner`.
- Filter tự viết phân tích bằng `SignedJWT.parse`, yêu cầu đúng HS256, xác minh chữ ký bằng `MACVerifier`, kiểm tra `exp` tồn tại/còn hạn, rồi xác minh `iss`. `SignedJWT.verify()` chỉ xác minh chữ ký; nó không kiểm tra thời hạn. Lỗi parse, JOSE, chữ ký, issuer hoặc hết hạn trả 401. Không dùng `oauth2ResourceServer`.
- Mật khẩu được BCrypt hash; `User.password` bị loại khỏi JSON. Refresh rotation khóa hàng DB; token refresh đã thu hồi bị dùng lại sẽ thu hồi cả family và trả 401. Hành động family revoke được commit dù response là lỗi. Blacklist lưu `jti` access token và được filter kiểm tra ở mọi request có Bearer token.
- `refresh_tokens` gồm hash duy nhất, FK `user_id`, family, access JTI/thời hạn, thời hạn refresh, thời điểm tạo/thu hồi và `replaced_by_id`. `revoked_access_tokens` lưu JTI duy nhất cùng thời điểm hết hạn. Job `@Scheduled` xóa bản ghi hết hạn.

### Luồng login / refresh / logout

```mermaid
sequenceDiagram
    actor Browser
    participant App as Spring Boot
    participant DB as SQL Server
    Browser->>App: POST /auth/login (email, password)
    App->>DB: Verify BCrypt; save refresh-token SHA-256 hash
    App-->>Browser: access JWT in JSON; refresh token in HttpOnly cookie
    Browser->>App: API + Bearer access JWT
    App->>DB: Check access jti blacklist
    App-->>Browser: Protected response
    Browser->>App: POST /auth/refresh (cookie)
    App->>DB: Lock old refresh row; revoke old refresh + access jti
    App->>DB: Save replacement in same family
    App-->>Browser: New access JWT + rotated HttpOnly cookie
    Browser->>App: POST /auth/logout (cookie)
    App->>DB: Revoke refresh row + paired access jti
    App-->>Browser: 204; expire refresh cookie
```

## Trạng thái HTTP

- Sai email/mật khẩu: 401.
- Tài khoản bị khóa/disabled hoặc không đủ quyền: 403.
- Token Bearer thiếu ở API bảo vệ: 403 (theo slide 29).
- JWT sai định dạng, sai chữ ký/alg, hết hạn, sai issuer hoặc đã bị thu hồi: 401.
- Refresh thiếu/sai/hết hạn hoặc bị replay: 401; logout thành công: 204.

## Lưu ý XSS

Access token vẫn được đặt trong `localStorage` theo yêu cầu bám sát UI AJAX của slide; mã giao diện cần access token để gửi header Bearer. Đây là lựa chọn cho demo/đối chiếu bài, **không phải khuyến nghị lưu credential cho ứng dụng production**: JavaScript cùng nguồn bị khai thác XSS có thể đọc và đánh cắp access token. Refresh token không được đưa vào `localStorage` hay response JSON mà chỉ nằm trong cookie HttpOnly, giảm khả năng đọc trộm token dài hạn; tuy vậy XSS đang hoạt động vẫn có thể gọi endpoint refresh thay mặt người dùng. Cần phòng chống XSS (escaping, CSP, kiểm soát script) và chỉ triển khai qua HTTPS.

## Điểm khác so với slide

1. Gán ảnh mặc định `/images/default-avatar.svg` khi signup; file ảnh thực có trong `static/images`, tránh lỗi cột `images NOT NULL`.
2. Thời hạn JWT lấy từ `security.jwt.expiration-time` (`3600000` ms), đồng nhất `expiresIn`; không còn hạn cứng 30 giờ.
3. Ẩn password hash từ JSON bằng `@JsonIgnore`.
4. Cả `GET /users` và `GET /users/` đều map.
5. Đường dẫn chính xác là `/users/me`, không phải `/user/me`.
6. Sửa status theo bảng slide 30: mật khẩu sai 401; tài khoản khóa/không đủ quyền 403; JWT sai chữ ký, định dạng hoặc hết hạn 401. Thiếu Bearer token vẫn 403 như slide 29.
7. `mainjs.js` chỉ gọi `/users/me` tại `/user/profile`, callback lỗi nhận `e`, trang có `#feedback`; 401 refresh một lần rồi mới chuyển về `/login`.
8. Dùng `requestMatchers("/images/**", "/js/**")` dạng String thay cho `AntPathRequestMatcher`.
9. Email đăng ký trùng trả 409 thay vì 500.

## Postman

Import [JWT-Demo.postman_collection.json](postman/JWT-Demo.postman_collection.json). Collection lưu access token trong collection variable sau login; Postman cookie jar giữ refresh cookie theo host/path. Không chia sẻ cookie hay token trong ảnh chụp.

## Ảnh chụp cần bổ sung khi chạy SQL Server thật

1. SSMS có database `jwt_springboot3` và app khởi động cổng 8005 (không chụp mật khẩu).
2. `/login` trước đăng nhập và `/user/profile` sau đăng nhập.
3. Signup thành công, duplicate email 409, login thành công (che email/token/cookie).
4. `/users/me`: thiếu token 403; token đúng 200; token sai/hết hạn/đã logout 401.
5. Refresh thành công: response không có refresh token trong body; cookie có HttpOnly/SameSite/Path.
6. Refresh token reuse 401 và token mới trong family cũng bị từ chối.
7. Logout, logout-all thành công; các access token tương ứng bị từ chối.
8. Báo cáo `mvnw.cmd clean test` với số test, failures và errors.

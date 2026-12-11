# Thành viên 1: Data Fetcher & Cryptography

Thư mục này chứa script thu thập dữ liệu lãi suất thị trường liên ngân hàng (từ Ngân hàng Nhà nước - SBV) và đóng gói gửi đến Backend API.

## 1. Cài đặt môi trường

```bash
cd fetcher
python -m venv venv

# Kích hoạt môi trường ảo:
# Windows (PowerShell):
.\venv\Scripts\Activate.ps1
# Linux / macOS:
source venv/bin/activate

# Cài đặt thư viện:
pip install -r requirements.txt
```

## 2. Cấu hình (.env)

Sao chép `.env.example` thành `.env`:
```bash
cp .env.example .env
```

Các thông số:
- `BACKEND_URL`: Địa chỉ API NestJS (`http://localhost:3001/api/rates/sync`)
- `SECRET_KEY`: Khóa bí mật dùng chung để sinh mã băm HMAC-SHA256
- `CRAWL_INTERVAL_SECONDS`: Chu kỳ gửi dữ liệu (mặc định 10 giây)
- `ENABLE_SECURITY`: `false` (Giai đoạn 1) hoặc `true` (Giai đoạn 3)

## 3. Khởi chạy Script

### Chế độ Giai đoạn 1: Lỗ hổng (Vulnerable - Plaintext)
```bash
python client.py --vulnerable
```
*Đặc điểm:* Gửi HTTP POST thuần, không có Header chữ ký, không có Timestamp hay Nonce.

### Chế độ Giai đoạn 3: An toàn (Protected - Defense in Depth)
```bash
python client.py --protected
```
*Đặc điểm:* Đính kèm 3 Headers an ninh:
1. `x-signature`: Mã băm HMAC-SHA256 (`SECRET_KEY` + `timestamp` + `nonce` + `canonical_body`)
2. `x-timestamp`: Unix Timestamp (Server chỉ chấp nhận độ lệch <= 30 giây)
3. `x-nonce`: Chuỗi ngẫu nhiên UUIDv4 dùng một lần duy nhất (Server kiểm tra trùng lặp trên Redis)

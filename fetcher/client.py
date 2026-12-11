"""
DATA FETCHER PRODUCER AGENT (PYTHON + CRONJOB)
Nghiên cứu rủi ro ATTT trong đồng bộ dữ liệu Fintech & Phòng vệ toàn diện.

Tính năng:
1. Thu thập dữ liệu lãi suất thị trường (Semi-Mock: dao động thực tế theo phút/giây).
2. Chữ ký số bất đối xứng ECDSA (SECP256R1 / prime256v1 + SHA256) bằng Private Key.
3. Cặp khóa chống phát lại (Unix Timestamp 30s + UUID Nonce).
4. Cơ chế Đa đường truyền dự phòng (Multi-Channel Redundancy: Primary Wi-Fi vs Backup 4G).
5. Tuân thủ định dạng Log Terminal bản quyền:
   TELE: @knddqh [<TIMESTAMP>] [<THREAD/TAG>] <NỘI DUNG LOG CHI TIẾT> TELE: @knddqh
"""
import os
import sys
import time
import uuid
import json
import base64
import argparse
from datetime import datetime, timezone
import requests
from dotenv import load_dotenv

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from crawler import fetch_interbank_rates

load_dotenv()

BACKEND_URL = os.getenv("BACKEND_URL", "http://localhost:3001/api/rates/sync")
CRAWL_INTERVAL = int(os.getenv("CRAWL_INTERVAL_SECONDS", "10"))
ENABLE_SECURITY_ENV = os.getenv("ENABLE_SECURITY", "false").lower() == "true"
KEY_PATH = os.path.join(os.path.dirname(__file__), "keys", "ecdsa_private_key.pem")
LOG_FILE = os.path.join(os.path.dirname(__file__), "..", "batch_progress.log")

private_key = None


def log_wm(tag: str, msg: str):
    """
    Ghi log ra Terminal và batch_progress.log tuân thủ quy tắc watermark:
    TELE: @knddqh [<TIMESTAMP>] [<THREAD/TAG>] <NỘI DUNG LOG CHI TIẾT> TELE: @knddqh
    """
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    formatted = f"TELE: @knddqh [{ts}] [{tag}] {msg} TELE: @knddqh"
    print(formatted)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(formatted + "\n")
    except Exception:
        pass


def load_ecdsa_private_key():
    """
    Tải Private Key ECDSA từ tệp hoặc sinh tự động nếu chưa có
    """
    global private_key
    if os.path.exists(KEY_PATH):
        try:
            with open(KEY_PATH, "rb") as f:
                private_key = serialization.load_pem_private_key(f.read(), password=None)
            log_wm("CRYPTO_INIT", f"Đã nạp ECDSA Private Key thành công từ: {KEY_PATH}")
            return
        except Exception as e:
            log_wm("CRYPTO_ERR", f"Lỗi khi đọc file Private Key ({e}) -> Đang sinh khóa mới.")

    log_wm("CRYPTO_GEN", "Sinh cặp khóa ECDSA SECP256R1 mới...")
    private_key = ec.generate_private_key(ec.SECP256R1())
    os.makedirs(os.path.dirname(KEY_PATH), exist_ok=True)
    with open(KEY_PATH, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    # Ghi cả Public Key cho Backend
    pub_path = os.path.join(os.path.dirname(__file__), "keys", "ecdsa_public_key.pem")
    backend_pub_path = os.path.join(os.path.dirname(__file__), "..", "backend", "keys", "ecdsa_public_key.pem")
    pub_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(pub_path, "wb") as f:
        f.write(pub_bytes)
    os.makedirs(os.path.dirname(backend_pub_path), exist_ok=True)
    with open(backend_pub_path, "wb") as f:
        f.write(pub_bytes)
    log_wm("CRYPTO_INIT", "Đã tạo và đồng bộ Public Key cho Backend.")


def sign_payload_ecdsa(timestamp: int, nonce: str, canonical_body: str) -> str:
    """
    Ký số bất đối xứng bằng ECDSA (SECP256R1 + SHA256) trên chuỗi:
    message = f"{timestamp}:{nonce}:{canonical_body}"
    """
    global private_key
    if private_key is None:
        load_ecdsa_private_key()

    message = f"{timestamp}:{nonce}:{canonical_body}".encode("utf-8")
    signature = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(signature).decode("utf-8")


def send_sync_request(payload: dict, protected: bool = False, channel: str = "PRIMARY_WIFI"):
    """
    Đóng gói dữ liệu và gửi sang Backend API với kênh truyền xác định.
    """
    # Chuẩn hóa JSON: sắp xếp alphabet các khóa và xóa khoảng trắng dư thừa
    canonical_body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "x-channel": channel,
    }

    if protected:
        timestamp = int(time.time())
        nonce = str(uuid.uuid4())
        signature = sign_payload_ecdsa(timestamp, nonce, canonical_body)

        headers["x-signature"] = signature
        headers["x-timestamp"] = str(timestamp)
        headers["x-nonce"] = nonce
        headers["x-enforce-security"] = "true"

        log_wm(
            "SECURE_PUSH",
            f"[{channel}] Đóng gói gói tin bảo mật: Time={timestamp} | Nonce={nonce[:8]}... | ECDSA_Sig={signature[:16]}...",
        )
    else:
        headers["x-enforce-security"] = "false"
        log_wm("VULN_PUSH", f"[{channel}] Gửi dữ liệu thô Plaintext (Không chữ ký, Không Nonce, Không Timestamp)...")

    try:
        response = requests.post(
            BACKEND_URL,
            data=canonical_body.encode("utf-8"),
            headers=headers,
            timeout=5,
        )

        if response.status_code == 200:
            log_wm(
                "SYNC_SUCCESS",
                f"[{channel}] Backend chấp nhận (HTTP {response.status_code}). Dữ liệu lãi suất đã được cập nhật.",
            )
        else:
            log_wm(
                "SYNC_REJECTED",
                f"[{channel}] Backend từ chối (HTTP {response.status_code}): {response.text[:120]}",
            )
    except requests.exceptions.ConnectionError:
        log_wm("CONN_FAIL", f"[{channel}] Không thể kết nối tới Backend tại: {BACKEND_URL}")
    except Exception as e:
        log_wm("ERR", f"[{channel}] Lỗi khi truyền gói tin: {e}")


def run_producer_loop(protected: bool, redundant: bool):
    mode_name = "PHASE 3 (ACTIVE DEFENSE: ECDSA + NONCE + TIMESTAMP)" if protected else "PHASE 1 (VULNERABLE BASELINE)"
    log_wm("AGENT_START", f"DATA FETCHER ĐANG KHỞI CHẠY - Chế độ: {mode_name} | Chu kỳ: {CRAWL_INTERVAL}s")
    if redundant:
        log_wm("REDUNDANCY", "Kích hoạt chế độ Đa đường truyền dự phòng (Dual-Channel: Primary + Backup 4G)")

    while True:
        try:
            payload = fetch_interbank_rates()

            # 1. Gửi qua kênh truyền chính (Primary Wi-Fi)
            send_sync_request(payload, protected=protected, channel="PRIMARY_WIFI")

            # 2. Nếu bật chế độ dự phòng (Redundancy): Gửi song song qua kênh phụ (Backup 4G)
            if redundant:
                time.sleep(0.5)  # Giả lập độ trễ vi sai mạng
                send_sync_request(payload, protected=protected, channel="BACKUP_4G")

            time.sleep(CRAWL_INTERVAL)
        except KeyboardInterrupt:
            log_wm("AGENT_STOP", "Dừng Data Fetcher Producer Agent.")
            sys.exit(0)
        except Exception as e:
            log_wm("EXCEPTION", f"Lỗi không xác định trong chu trình cào: {e}")
            time.sleep(CRAWL_INTERVAL)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Data Fetcher Producer Agent cho Fintech Data Sync")
    parser.add_argument("--protected", action="store_true", help="Chạy ở Phase 3: Ký số ECDSA + Nonce + Timestamp")
    parser.add_argument("--vulnerable", action="store_true", help="Chạy ở Phase 1: Plaintext không mã hóa")
    parser.add_argument("--redundant", action="store_true", help="Kích hoạt đa đường truyền dự phòng (Primary + 4G)")

    args = parser.parse_args()

    load_ecdsa_private_key()

    is_protected = ENABLE_SECURITY_ENV
    if args.protected:
        is_protected = True
    elif args.vulnerable:
        is_protected = False

    run_producer_loop(protected=is_protected, redundant=args.redundant)

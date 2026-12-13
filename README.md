# ml_attacker — bộ sinh traffic tấn công (chạy trên Kali)

## Chạy

```bash
# trên Kali, trong thư mục này
pip3 install -r requirements.txt

python3 run_attacks.py --app dvwa  --target http://192.168.148.128:8081
python3 run_attacks.py --app juice --target http://192.168.148.128:3001

# chọn loại tấn công
python3 run_attacks.py --app dvwa --target http://192.168.148.128:8081 --types sqli,xss,bruteforce

# xem kế hoạch, KHÔNG gửi
python3 run_attacks.py --app dvwa --target http://192.168.148.128:8081 --dry-run

# DVWA đã login: truyền cookie để payload vào đúng trang (không bị redirect login)
python3 run_attacks.py --app dvwa --target http://192.168.148.128:8081 \
  --types sqli,xss,cmdi,path_traversal \
  --cookie "PHPSESSID=...; security=low"
```

Loại hỗ trợ: `sqli, xss, cmdi, path_traversal, anomalous` (recon/scan), `bruteforce`.
Mỗi lần chạy ghi thêm vào `campaigns.jsonl` (có `attacker_ip`, mốc `start/end` từng đợt).

## Quy trình thu dữ liệu đầy đủ

1. **Trên Ubuntu:** đặt ModSecurity `SecRuleEngine DetectionOnly` (nếu để `On`, CRS chặn trước,
   ML không thấy tấn công), rồi chạy `ml-waf-engine/deploy/run_lab.sh`.
2. **Trên Kali:** chạy `run_attacks.py` cho cả hai app. Muốn có dữ liệu `normal` thật: từ **một máy
   khác IP** (vd host `192.168.148.1`) duyệt web bình thường trong lúc đó.
3. **Chép ngược về Ubuntu:** `campaigns.jsonl` từ Kali.
4. **Gán nhãn** (trên Ubuntu, trong `ml-waf-engine/`):
   ```bash
   python ../RESULT/integration/label_capture.py \
     --capture data/01_raw/captured \
     --campaigns /duong/dan/campaigns.jsonl \
     --out data/01_raw/csv/custom_real.csv --source real \
     --skip-unmatched
   ```
   Nhãn theo **cửa sổ thời gian + IP**: request trong khung giờ một campaign *và* đúng `attacker_ip`
   mới nhận nhãn tấn công; traffic cùng giờ nhưng khác IP (trình duyệt máy victim) vẫn là `normal`.
5. **Train lại:** `python -m src.data.parser && ... && python -m src.models.train` (hoặc `make data train`).
   File `custom_real.csv` tự được gộp (nguồn `custom` trong `data_config.yaml`).

Dữ liệu brute-force (model hành vi) aggregate riêng bằng `RESULT/integration/make_sessions.py`.

## Kiểm tra nhanh

```bash
python3 run_attacks.py --selftest     # kiểm tra plan, không cần mạng
```

Quan hệ với các script khác: `RESULT/integration/{dvwa,juice}_bruteforce.py` là bản brute-force
độc lập, chi tiết hơn (tùy chọn); `label_capture.py` + `make_sessions.py` chạy **trên máy WAF**, không
phải Kali.

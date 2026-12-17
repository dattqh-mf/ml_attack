# ml_attacker — bộ sinh traffic tấn công (chạy trên Kali)

Thư mục này copy sang **Kali `192.168.148.129`** để tấn công hai web sau WAF Ubuntu
`192.168.148.128`, nhằm **thu dữ liệu thật có nhãn** cho model ML.

> ⚠️ Chỉ dùng trong lab của bạn (DVWA + Juice Shop trong VMware). Mọi payload nhắm vào
> máy bạn tự dựng, không ảnh hưởng cá nhân/tổ chức nào. Mục đích: đồ án môn An toàn thông tin.

## Vì sao phải chạy từ Kali?

Dashboard lấy IP nguồn từ `X-Real-IP` do nginx đặt (`$remote_addr`). Khi bạn duyệt web bằng
Firefox **trên chính máy Ubuntu**, IP nguồn là `192.168.148.128` (hoặc `127.0.0.1`) — đó là lý do
traffic trong ảnh đều mang IP victim, và phần lớn là `/socket.io/...` (polling của Juice Shop,
**không phải tấn công**).

Chạy tấn công từ **Kali** thì mọi request mang IP `192.168.148.129`. Lúc bảo vệ, bạn chỉ vào
dashboard, lọc theo IP: **tấn công = `.129`, truy cập bình thường = `.128`** — tách bạch, dễ giải thích.

## Chạy

```bash
# trên Kali, trong thư mục này
pip3 install -r requirements.txt

# 1) payload/recon trước — KHÔNG kèm bruteforce
python3 run_attacks.py --app dvwa  --target http://192.168.148.128:8081
python3 run_attacks.py --app juice --target http://192.168.148.128:3001

# 2) bruteforce chạy riêng, sau cùng (hoặc restart ML rồi mới chạy)
python3 run_attacks.py --app dvwa  --target http://192.168.148.128:8081 --types bruteforce
python3 run_attacks.py --app juice --target http://192.168.148.128:3001 --types bruteforce

# xem kế hoạch, KHÔNG gửi
python3 run_attacks.py --app dvwa --target http://192.168.148.128:8081 --dry-run

# DVWA đã login: truyền cookie để payload vào đúng trang (không bị redirect login)
python3 run_attacks.py --app dvwa --target http://192.168.148.128:8081 \
  --types sqli,xss,cmdi,path_traversal \
  --cookie "PHPSESSID=...; security=low"
```

Loại hỗ trợ: `sqli, xss, cmdi, path_traversal, anomalous` (recon/scan),
`extra` (SSTI/NoSQLi/LDAP/CRLF/XXE/SSRF — gộp nhãn `anomalous`), `bruteforce`.
Mặc định **không chạy bruteforce** để tránh model brute-force (cửa sổ 60s/IP) che mất
SQLi/XSS/CMDi ngay sau đó. Mỗi lần chạy ghi thêm vào `campaigns.jsonl`
(có `attacker_ip`, mốc `start/end` từng đợt).

> Juice Shop SQLi dùng GET `/rest/products/search?q=...` để không trộn với login.
> Login SQLi (`/rest/user/login` JSON) nên test riêng bằng `curl`/SQLMap sau khi
> restart ML, vì vài lần POST login có thể bị nhãn `bruteforce`.

## Quy trình thu dữ liệu đầy đủ

1. **Trên Ubuntu:** đặt ModSecurity `SecRuleEngine DetectionOnly` (nếu để `On`, CRS chặn trước,
   ML không thấy tấn công), rồi chạy `ml-waf-engine/deploy/run_lab.sh`.
2. **Trên Kali:** chạy payload/recon trước (`sqli,xss,cmdi,path_traversal,anomalous`), **không kèm
   bruteforce**. Bruteforce chạy riêng sau cùng (hoặc restart ML) để cửa sổ 60s/IP không che
   SQLi/XSS/CMDi. Muốn có dữ liệu `normal` thật: từ **một máy khác IP** (vd host `192.168.148.1`)
   duyệt web bình thường trong lúc đó.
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

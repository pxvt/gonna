# Chạy gonna: hai chế độ

| | Online | Blockchain test |
|---|---|---|
| `GONNA_MODE` | `online` | `chaintest` |
| Chạy ở | Render free | máy bạn, Docker |
| Luồng | Front-end → gonna → Back-end | gonna ↔ chain (+ Back-end giả + test) |
| Blockchain | không chạy | Anvil (EVM cục bộ) + 4 contract trong `chain/` |
| Danh tính | file `registry.json` | contract `IdentityRegistry` |
| Evidence | trạng thái `local`, in ra log | neo lên chain |

Không đặt `GONNA_MODE` thì vẫn là lab một tiến trình như cũ (`CHAIN_MODE=dev`, `BACKEND_MODE=memory`).

## A. Online trên Render

### A.1 Tạo khoá (trên máy bạn, một lần)

```bash
make keys                                   # keys/registry.json + keys/<user>.jwk.json
openssl ecparam -name prime256v1 -genkey -noout -out keys/token.pem
openssl ecparam -name prime256v1 -genkey -noout -out keys/evidence.pem
openssl ec -in keys/token.pem -pubout -out keys/host-token-pub.pem   # đưa cho Back-end
openssl rand -hex 32                        # BACKEND_API_KEY
```

`keys/` không commit. Các `.jwk.json` là khoá riêng người dùng, không đưa lên Render.

### A.2 Tạo service `gonna`

1. Render → **New → Blueprint** → chọn repo `gonna` (đọc `render.yaml`).
2. Nhập `BACKEND_URL` (`https://...`), `BACKEND_API_KEY`, `CORS_ALLOW_ORIGINS` (origin của front-end, không có `/` cuối).
   Chưa có Back-end: đổi `BACKEND_MODE` thành `memory` (dữ liệu mẫu trong RAM).
3. Service → **Environment → Secret Files**: thêm `registry.json`, `token.pem`, `evidence.pem`.
   Lần deploy đầu sẽ lỗi vì chưa có file; thêm xong thì **Manual Deploy**.
4. Kiểm tra:

```bash
python3 -I tests/e2e/smoke.py . https://<gonna>.onrender.com     # chạy ở thư mục gốc repo, phải ra SMOKE OK
```

### A.3 Back-end

- `bdatlogistics`: cài [BACKEND-API.md](BACKEND-API.md), nhận `BACKEND_API_KEY` và `host-token-pub.pem`.
- Muốn thử đủ đường khi chưa có: tạo thêm web service free từ repo `gonna`, Dockerfile path
  `deploy/render/Dockerfile.mockbackend`, biến `BACKEND_API_KEY`, `HOST_TOKEN_PUBKEY=/etc/secrets/host-token-pub.pem`,
  secret file `host-token-pub.pem`.

### A.4 Front-end

Chép `deploy/render/fteslogistics.render.yaml` sang `fteslogistics/render.yaml`, tạo static site,
đặt `VITE_HOST_URL=https://<gonna>.onrender.com`. Sau đó cập nhật `CORS_ALLOW_ORIGINS` ở gonna.

### A.5 Giới hạn của gói free ([Render docs](https://render.com/docs/free), xem 2026-12-30)

- Ngủ sau 15 phút không có request, thức mất khoảng 1 phút. Request đầu sau khi ngủ có thể lỗi
  (`STALE_TIMESTAMP`, timeout, hoặc `503` khi Back-end cũng đang thức). Thử lại.
- Mỗi lần ngủ, restart hay deploy: **mất phiên, sổ evidence, trạng thái thu hồi và luật đã tắt** (luật bật lại hết).
  Muốn khoá hẳn một người: xoá họ khỏi secret file `registry.json` rồi deploy lại.
- Evidence được in ra log của Render; log chỉ được giữ có thời hạn, không phải sổ lưu trữ.
- 750 giờ instance/tháng dùng chung cho các web service free trong workspace.
- Chỉ chạy một instance. Đừng đưa dữ liệu thật: posture/MFA do client tự khai, chưa có blockchain.

## B. Blockchain test mode

Cần Docker + Compose v2.

```bash
make chaintest        # dựng, chạy test, dọn sạch; mã thoát khác 0 nếu test fail
make chaintest-up     # giữ chạy, Host ở http://127.0.0.1:8443, CORS http://localhost:5173
make chaintest-down
```

Thứ tự trong mạng Docker: `chain` → `keys` → `deploy` (deploy contract, đăng ký 9 danh tính) → `host` → `backend` → `test`.

Test (`tests/integration`): front-end → Host → Back-end, ghi dữ liệu, thu hồi qua chain, thu hồi trực tiếp
trên chain, publish chính sách, neo và đối chiếu evidence.

Lấy khoá người dùng để đăng nhập từ front-end local khi đang `chaintest-up`:

```bash
docker compose -f deploy/chaintest/compose.yml cp host:/shared/keys ./chaintest-keys
```

### Giới hạn

- Chain là **Anvil** với tài khoản do node giữ khoá. **Chưa chạy được với Besu** của `lidan`:
  cần thêm phần ký giao dịch secp256k1 trong Host.
- Contract trong `chain/` là bản để test, không phải bản production. `PolicyContract.disabled()` là hàm
  thêm ngoài phụ lục F.1. Sửa contract thì chạy `node chain/compile.js`.

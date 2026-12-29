# Hướng dẫn deploy — 4 repo

`gonna` (Host) · `fteslogistics` (front-end) · `bdatlogistics` (back-end) · `lidan` (blockchain)

## 0. Hiện tích hợp được gì (đọc trước)

| Kết nối | Trạng thái |
|---|---|
| `fteslogistics` → `gonna` (login, phân quyền, dữ liệu, evidence) | **Chạy được**, chế độ lab |
| `gonna` → `bdatlogistics` (gRPC) | **Chưa.** `gonna` đang dùng dữ liệu trong RAM (`BACKEND_MODE=memory`) |
| `gonna` → `lidan` (Besu) | **Chưa.** `gonna` đang dùng chain giả ghi file (`CHAIN_MODE=dev`) |
| Vault/SoftHSM, mTLS từ `gonna` đi ra | **Chưa.** Khoá là file PEM |

Vì vậy deploy được cả 4 máy, nhưng dữ liệu đi qua hai đường đứt ở trên cho đến khi viết 2 adapter (mục 7).

Ở chế độ lab, mỗi Host có **dữ liệu, chain giả và sổ evidence riêng**; Redis chung chỉ giữ nonce, phiên, hạn mức và trạng thái chính sách/thu hồi.

## 1. Gộp repo GBUILD vào 4 repo

| Repo GBUILD | Gộp vào | Thư mục |
|---|---|---|
| `trustchain-host` | `gonna` | gốc |
| `trustchain-observability` | `gonna` | `ops/observability/` |
| `trustchain-tests` | `gonna` | `tests/e2e`, `tests/load` |
| `trustchain-blockchain` | `lidan` | gốc (`contracts/`, `network/`) |
| `trustchain-pki` | `lidan` | `pki/` |
| `trustchain-backend` | `bdatlogistics` | gốc |
| `trustchain-frontend` | `fteslogistics` | gốc |

Quy tắc giữ nguyên: repo không import code của nhau, chỉ trao đổi file có phiên bản (mục 5).
Observability chạy bằng compose project riêng, tắt đi không ảnh hưởng Host.

**Chưa có trong phần gộp:** Grafana, Alertmanager, ship log/SIEM, công cụ `integrity-check`
(tạm dùng `GET /api/evidence/verify`).

## 2. Đưa file vào repo

- `gonna`: giải nén `gonna.zip` làm nội dung repo.
- 3 repo kia: giải nén `integration-kit.zip`, chép **nội dung** thư mục cùng tên vào gốc repo.
  Tôi không đọc được 3 repo này, nên đây là **mẫu theo GBUILD**. Đối chiếu trước khi chép, đừng ghi đè file đang có:

| Repo | Giả định cần kiểm tra |
|---|---|
| `fteslogistics` | dùng npm, có `package-lock.json`, `npm run build` ra `dist/` |
| `bdatlogistics` | Go, có `go.mod`, `Dockerfile`, `migrations/`, API nghe `:8443` (repo chưa có các file này thì CI sẽ fail) |
| `lidan` | Hardhat, tên contract `IdentityRegistry`, `PolicyContract`, `EvidenceLog`, `RevocationList` |

`lidan/gitignore.add`: nối nội dung vào `.gitignore`.

## 3. Máy và cổng (lab)

| Máy | Chạy | Cổng mở | Ai được vào |
|---|---|---|---|
| host1 `192.168.56.11` | gonna, Redis, Prometheus | 8443 · 6379 | trình duyệt · 2 Host |
| host2 `192.168.56.12` | gonna, Prometheus | 8443 | trình duyệt |
| app1, app2 | Nginx + SPA | 443 | trình duyệt |
| backend | API, Postgres, Redis | 8443 | chỉ 2 Host |
| blockchain | Besu, step-ca | 8545 · 9000 | chỉ 2 Host · mạng lab |

Đổi IP theo mạng của bạn (trong `pki/firewall/*.nft` và `host.env`). Trỏ DNS hoặc `/etc/hosts`
cho `host1.lab.local`, `host2`, `app1`, `app2`, `backend`, `blockchain`, `ca`.
Mỗi VM cần Docker + Compose v2, `curl`.

## 4. Deploy theo thứ tự

### 4.1 CA và chứng chỉ (`lidan`, máy blockchain)

```bash
step ca init --name "TrustChain Lab CA" --dns ca.lab.local --address :9000 --provisioner admin
# mặc định step-ca chỉ cấp cert 24h; nâng trần lên 30 ngày
step ca provisioner update admin --x509-max-dur=720h --x509-default-dur=720h --ca-config "$(step path)/config/ca.json"
step-ca "$(step path)/config/ca.json"        # chạy dạng service
pki/scripts/issue.sh host1.lab.local         # lặp cho host2, app1, app2, backend, blockchain
```

Chép `out/<tên>/` sang đúng máy qua kênh an toàn. Cert hết hạn thì cấp lại (hoặc `step ca renew`)
và **restart container** vì `gonna` chỉ đọc cert lúc khởi động.

### 4.2 Blockchain (`lidan`)

Theo GBUILD §6: sinh cấu hình QBFT, `docker compose up -d` trong `network/`, deploy contract,
commit `deployments/deployments-lab.json` (chỉ địa chỉ + chain ID), rồi `git tag v1.0.0 && git push --tags`.
CI đính `abi-v1.0.0.tgz` vào release. Contract phải khớp `contracts/interfaces/IGonnaHost.sol`.

### 4.3 Back-end (`bdatlogistics`)

Bước này cần khoá công khai token của Host, nên lần đầu **làm sau 4.4** (hiện `gonna` cũng chưa gọi back-end).

```
/opt/backend/backend.env   POSTGRES_PASSWORD=...           (chỉ chữ và số, chmod 600)
/opt/backend/certs/        backend.crt backend.key ca.crt  (đổi tên từ tls.crt, tls.key)
/opt/backend/keys/         host-token-pub.pem
```

Lấy khoá trên mỗi Host: `docker cp gonna-gonna-1:/data/host-token-pub.pem .` **Mỗi Host một khoá khác nhau**: back-end phải nhận cả hai.

`proto/backend.proto` là hợp đồng `gonna` đề xuất; back-end cài `DataService` theo file này.

### 4.4 Host (`gonna`)

Trên **máy quản trị** (một lần):

```bash
make keys     # keys/<user>.jwk.json = khoá riêng người dùng; keys/registry.json = khoá công khai
```

Chỉ chép `registry.json` lên server. File `.jwk.json` phát cho người thử, không đưa lên server hay git.

Trên mỗi Host:

```
/opt/gonna/host.env              từ deploy/host.env.example, chmod 600, thuộc user chạy runner
/opt/gonna/certs/                host.crt host.key ca.crt
/opt/gonna/redis-certs/          (host1) redis.crt redis.key ca.crt  — dùng lại cert của host1
/opt/gonna/keys/registry.json
```

```bash
sudo chown 65532 /opt/gonna/certs/host.key        # container gonna
sudo chown 999 /opt/gonna/redis-certs/redis.key   # container redis
```

Deploy: tag `v0.1.0` → CI đẩy image `ghcr.io/<owner>/gonna:v0.1.0` → Actions → **deploy** → nhập `v0.1.0`.
Workflow làm host1 trước, host1 khoẻ mới sang host2.

Deploy tay (không dùng runner):

```bash
export GONNA_IMAGE=ghcr.io/<owner>/gonna:v0.1.0
docker network create gonna-metrics
docker compose -p gonna --env-file /opt/gonna/host.env -f deploy/compose.prod.yml --profile redis up -d   # host2: bỏ --profile redis
```

### 4.5 Giám sát (`gonna/ops`)

```bash
docker compose -p gonna-obs -f ops/observability/compose.yml up -d
ssh -L 9091:127.0.0.1:9091 host1     # xem http://localhost:9091
```

Alert chỉ hiện trong Prometheus, chưa gửi đi đâu.

### 4.6 Front-end (`fteslogistics`)

1. Repo variables: `APP1_HOST_URL=https://host1.lab.local:8443`, `APP2_HOST_URL=https://host2.lab.local:8443`.
2. Mỗi máy app: `/opt/frontend/certs/tls.crt`, `tls.key`.
3. Tag → CI build 2 image (`-app1`, `-app2`) → chạy workflow **deploy**.
4. `CORS_ALLOW_ORIGINS` ở Host phải đúng origin của app (không có `/` cuối).
5. Máy người dùng phải tin `ca.crt`.

CSP trong `nginx/default.conf` chỉ cho gọi đúng Host; nếu SPA tải font/script ngoài thì sẽ bị chặn.

### 4.7 Firewall (làm sau cùng)

```bash
sudo nft -c -f pki/firewall/host.nft && sudo nft -f pki/firewall/host.nft
```

**Sửa `ADMIN` trước**, giữ console mở, kẻo tự khoá SSH. Rule chỉ xử lý IPv4 và mặc định chặn
mọi cổng Docker publish không liệt kê. Kiểm trên từng máy, rồi mới thêm vào service khởi động.

### 4.8 Kiểm thử (máy test)

```bash
python3 -I tests/e2e/smoke.py <thư mục chứa keys/> https://host1.lab.local:8443 ca.crt   # phải ra SMOKE OK
k6 run -e HOST=https://host1.lab.local:8443 tests/load/flood.js   # máy test phải tin ca.crt
```

## 5. File trao đổi giữa các repo

| Từ → Đến | File | Cách đưa |
|---|---|---|
| lidan → gonna | `abi-vX.tgz`, `deployments-lab.json` | release của lidan; pin `ABI_VERSION` trong `deps.env` |
| lidan (pki) → mọi máy | `ca.crt`, cert, key | chép tay, không qua git |
| bdatlogistics → gonna | `proto-vX.tgz` | release; pin `BACKEND_PROTO_VERSION` |
| gonna → bdatlogistics | `host-token-pub.pem` (mỗi Host) | chép tay |
| gonna → giám sát/test | evidence schema, `metrics.txt` | release của gonna |
| fteslogistics ↔ gonna | `VITE_HOST_URL` ↔ `CORS_ALLOW_ORIGINS` | biến cấu hình |

## 6. Cài đặt GitHub

- **Runner self-hosted** (Settings → Actions → Runners): `gonna` nhãn `host1`, `host2`; `fteslogistics` nhãn `app1`, `app2`;
  `bdatlogistics` nhãn `backend`. `lidan` không tự deploy. Chỉ dùng runner cho repo **private**.
  User chạy runner cần quyền Docker (tương đương root trên máy đó).
- **Environments** `host1`, `host2`, `backend`: có thể thêm người duyệt nếu gói GitHub của bạn hỗ trợ.
- **Packages (GHCR):** image thuộc repo nào thì `GITHUB_TOKEN` của repo đó kéo được.
- **Branch protection** cho `main`: bắt CI đạt.
- Không đưa khoá, mật khẩu vào repo. Deploy không cần secret nào ngoài `GITHUB_TOKEN`; bí mật nằm trên máy.
- Rollback: chạy **deploy** với tag cũ (migration DB không tự lùi).

## 7. Việc còn lại để nối đủ 4 repo

1. `lidan`: viết 4 contract theo interface, publish ABI.
2. `gonna`: adapter Besu trong `internal/chainclient` (thay `DevChain`).
3. `bdatlogistics`: `DataService` gRPC, xác minh JWT của cả hai Host, publish proto.
4. `gonna`: client gRPC + mTLS trong `internal/backendclient`.
5. Vault/SoftHSM cho khoá ký.

Trước khi xong 2 và 4, **không** dùng cho dữ liệu thật.

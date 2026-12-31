# gonna (Host)

Host gateway của TrustChain Zero Trust Access Lab: xác thực, PEP/PDP, token, evidence.
Go 1.22+, **chỉ dùng thư viện chuẩn**. Hợp đồng: `gonna-host-spec.md`, phụ lục, `openapi.yaml`.

**Hai chế độ (Render online / blockchain test): [docs/RENDER.md](docs/RENDER.md).**

**Deploy và nối 4 repo (`gonna`, `fteslogistics`, `bdatlogistics`, `lidan`): [docs/DEPLOY.md](docs/DEPLOY.md).**

## Chạy lab

```bash
make keys                # keys/<user>.jwk.json (đưa cho front-end) + keys/registry.json
cp .env.example .env
make run                 # http://127.0.0.1:8443 , metrics :9090/metrics
make test                # thêm TEST_REDIS_URL=redis://127.0.0.1:6379 để test Redis
```

Front-end: `VITE_API_MODE=http VITE_HOST_URL=http://127.0.0.1:8443`, origin phải nằm trong
`CORS_ALLOW_ORIGINS`. Demo luật ngoài giờ cần `ALLOW_HOUR_OVERRIDE=true`.

## Đã có / chưa có

| Phần | Trạng thái |
|---|---|
| Login ES256-RAW, JWT ES256, phiên, renew/logout, nonce/ts, gắn thiết bị | Có |
| RBAC+ABAC (bundle v7), lọc dòng, che trường | Có (47 ca conformance) |
| Rate limit, load shed, circuit breaker, fail-closed | Có |
| Evidence: hash-chain, chữ ký, lô Merkle, verify | Có |
| Store dùng chung Redis (2 Host) | Có (client RESP tự viết) |
| `/api/policy`, `/api/users`, `/api/monitor`, `/metrics` | Có |
| **Blockchain Besu** | **Chưa.** `DevChain` ghi ra file, không chống sửa đổi |
| **Back-end gRPC** | **Chưa.** Dữ liệu trong RAM, mất khi khởi động lại |
| **Vault/SoftHSM** | **Chưa.** Khoá là file PEM |
| mTLS tới chain/Back-end | Chưa (chưa có client ra ngoài) |
| OIDC, WebAuthn, phân trang | Ngoài phạm vi |

Host từ chối khởi động nếu không đặt rõ `CHAIN_MODE=dev` và `BACKEND_MODE=memory`.

## Khác với đặc tả (có chủ ý)

1. **Đơn hàng chỉ thành `APPROVED` qua `/approve`.** `create`/`PATCH` với `status=APPROVED` trả `400`,
   vì nếu không sẽ lách được hạn mức và phân tách nhiệm vụ. Gỡ ở `approvalBypass`.
2. `create`/`update` kiểm kiểu dữ liệu (ví dụ `valueUSD` dạng chuỗi sẽ lách luật hạn mức).
3. Không dùng `chi`, Redis Streams, bbolt, pub/sub: router chuẩn, hàng đợi trong tiến trình với
   sổ cái JSONL append-only, và khoá dùng chung trong Redis để đồng bộ thu hồi/chính sách.
4. `resource` và `admin` nằm chung package `gateway`.

## Vấn đề trong đặc tả cần chủ dự án quyết

- §11 ghi `u-mgr` duyệt `PO-1001` thành công, nhưng §5.4 nói chính `u-mgr` tạo đơn đó, nên luật
  `abac.separation-of-duties` từ chối (ví dụ trong `examples.json` cũng 403). Host theo luật.
- `PATCH status=IN_TRANSIT` cho phép vai trò chỉ có `shipment:update` (kho, nhà vận chuyển) làm việc
  tương đương `dispatch` mà không cần quyền `shipment:dispatch`. Host hiện **giữ theo đặc tả**.
- Posture và `mfa` do client tự khai; production cần nguồn xác thực thật.

## Fixture

- `testdata/conformance.json`, `signature-vectors.json`: chép lại từ tài liệu dự án; thay bằng file gốc khi có.
- `internal/backendclient/seed.json`: không có `seed.ts`, nên ngoài các dòng xuất hiện trong
  `examples.json`, phần còn lại (SHP-2405, PO-1003/1005/1006, một số SKU, xe, nhà cung cấp) là **dữ liệu tự đặt**.

## Giới hạn vận hành

Sổ cái nằm trọn trong RAM và `verify` đọc lại toàn bộ file: đủ cho lab, không cho tải lớn.
JWT chỉ được Host phát hành nó chấp nhận (mỗi front-end gắn một Host).

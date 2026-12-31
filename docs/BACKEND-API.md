# Hợp đồng gonna → Back-end (REST/HTTPS)

Thay cho đề xuất gRPC trước đây (`proto/backend.proto`): dùng REST để chạy được giữa hai web service Render free.
`bdatlogistics` cài đúng bảng dưới. Mẫu tham chiếu: `cmd/mockbackend`.

## Xác thực (cả hai đều bắt buộc, trừ `/healthz`)

| Header | Kiểm tra |
|---|---|
| `X-Host-Key` | bằng `BACKEND_API_KEY` (so sánh thời gian hằng): chứng minh người gọi là Host |
| `Authorization: Bearer <JWT>` | JWT ES256, xác minh offline bằng khoá công khai token của Host, kiểm `exp`; `sub` là người thực hiện |
| `X-Actor-Name` | tên hiển thị, percent-encoded |
| `X-Request-Id` | để ghi log |

`/healthz` chỉ có `X-Host-Key`; không chạm database.

## Endpoint

`{type}` ∈ `shipment, order, inventory, vehicle, supplier`.

| Method, path | Body | Trả về |
|---|---|---|
| `GET /v1/{type}` | | `{"rows":[...]}` |
| `GET /v1/{type}/{id}` | | một dòng |
| `POST /v1/{type}` | dòng mới | dòng đã tạo; Back-end sinh `id` (`SHP-`, `PO-`, `SKU-`, `VH-`, `SUP-`), đặt `createdBy` = `sub` |
| `PATCH /v1/{type}/{id}` | các trường đổi | dòng sau đổi |
| `DELETE /v1/{type}/{id}` | | dòng đã xoá |
| `POST /v1/{type}/{id}/approve` | | `status=APPROVED`, `approvedBy` = `sub` |
| `POST /v1/{type}/{id}/dispatch` | | `status=IN_TRANSIT`, thêm vào `events` `{ts, text:"Dispatched by <tên>"}` |

- Không có dòng → `404`. Lỗi khác 2xx được Host tính vào circuit breaker.
- Trả dòng **đầy đủ, chưa che**; Host lọc và che. Không theo redirect.

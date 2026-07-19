# Hướng dẫn chạy Task 1: Đánh giá BridgeSentry trên các giao thức thực tế (Live Protocols)

Mục tiêu của tài liệu này là cung cấp các bước chính xác để bạn có thể sao chép và thực thi trực tiếp trên máy ảo Ubuntu nhằm chạy fuzzer cho 3 bridge mới.

## 1. Chuẩn bị Smart Contract (Cần làm thủ công)

CrossLLM yêu cầu phải có ít nhất 1 file `.sol` trong thư mục `contracts/` của mỗi benchmark để Module 1 (LLM) phân tích. Đối với 3 bridge mới này, bạn cần lên Etherscan lấy code của các contract chính và lưu thành file `.sol`:

1. **Stargate V2:**
   - Lên Etherscan tìm địa chỉ `0x933597a323Eb81cAe705C5bC29985172fd5A3973`
   - Copy source code (hoặc các file chính như `StargatePool.sol`, `TokenMessaging.sol`)
   - Paste vào thư mục `benchmarks/stargate_v2/contracts/StargatePool.sol`

2. **Across V3:**
   - Lên Etherscan tìm địa chỉ `0x5c7BCd6E7De5423a257D81B442095A1a6ced35C5`
   - Copy source code (như `SpokePool.sol`, `HubPool.sol`)
   - Paste vào thư mục `benchmarks/across_v3/contracts/SpokePool.sol`

3. **Celer cBridge:**
   - Lên Etherscan tìm địa chỉ `0x5427FEFA711Eff984124bFBB1AB6fbf5E3DA1820`
   - Copy source code (như `Bridge.sol`)
   - Paste vào thư mục `benchmarks/celer_cbridge/contracts/Bridge.sol`

---

## 2. Thiết lập Môi trường trên Ubuntu

Mở Terminal trong thư mục gốc của dự án `CrossLLM` trên máy ảo Ubuntu và chạy các lệnh sau:

```bash
# 1. Kích hoạt môi trường ảo Python
source .venv/bin/activate

# 2. Thiết lập các biến môi trường RPC URL (có thể dùng node public hoặc Alchemy/Infura)
export ETH_RPC_URL="https://eth.llamarpc.com"
export ARB_RPC_URL="https://arbitrum.llamarpc.com"
export OPT_RPC_URL="https://optimism.llamarpc.com"
export BSC_RPC_URL="https://binance.llamarpc.com"

# Lưu ý: Đảm bảo file .env đã có OPENAI_API_KEY hợp lệ.
```

---

## 3. Chạy Test Module 1 & 2 (Phân tích Semantic & RAG)

Bước này chỉ chạy Module 1 và 2 để LLM đọc source code và sinh ra đồ thị (`atg.json`) cùng kịch bản tấn công (`hypotheses.json`). Cờ `--skip-fuzzer` giúp bỏ qua Module 3 để tiết kiệm thời gian và kiểm tra lỗi logic.

```bash
# 1. Test Stargate V2
python -m src.orchestrator --benchmark benchmarks/stargate_v2/ --time-budget 60 --runs 1 --skip-fuzzer --output results/stargate_v2/

# 2. Test Across V3
python -m src.orchestrator --benchmark benchmarks/across_v3/ --time-budget 60 --runs 1 --skip-fuzzer --output results/across_v3/

# 3. Test Celer cBridge
python -m src.orchestrator --benchmark benchmarks/celer_cbridge/ --time-budget 60 --runs 1 --skip-fuzzer --output results/celer_cbridge/
```

*Mẹo: Nếu hệ thống báo lỗi JSON schema, bạn có thể thêm tham số `--strict-schema` để xem chi tiết lỗi.*

---

## 4. Chạy Toàn Bộ Pipeline (Bao gồm Dual-EVM Fuzzer)

Nếu Bước 3 thành công (các file JSON được sinh ra đầy đủ trong thư mục `results/`), hãy tiến hành chạy toàn bộ pipeline với thời gian fuzzer là 10 phút (600s) cho mỗi bridge:

```bash
# 1. Chạy Fuzzer cho Stargate V2
python -m src.orchestrator --benchmark benchmarks/stargate_v2/ --time-budget 600 --runs 1 --rag-k 5 --beta 0.4 --output results/stargate_v2/

# 2. Chạy Fuzzer cho Across V3
python -m src.orchestrator --benchmark benchmarks/across_v3/ --time-budget 600 --runs 1 --rag-k 5 --beta 0.4 --output results/across_v3/

# 3. Chạy Fuzzer cho Celer cBridge
python -m src.orchestrator --benchmark benchmarks/celer_cbridge/ --time-budget 600 --runs 1 --rag-k 5 --beta 0.4 --output results/celer_cbridge/
```

---

## 5. Thu thập & Phân tích Kết quả

Khi các tiến trình hoàn tất, hệ thống sẽ tạo ra các file `report.json` trong từng thư mục `results/<bridge_name>/`.

Hãy cung cấp nội dung của 3 file `report.json` này lại cho tôi. Từ đó, tôi sẽ thực hiện:
- Trích xuất các số liệu cụ thể (TTE, Iterations, Violations, Coverage).
- Viết bổ sung thêm một tiểu mục (Section 4.x - *Evaluation on In-The-Wild Protocols*) vào bản thảo LaTeX của báo cáo.
- Thiết kế bảng tổng hợp kết quả (Table) theo chuẩn học thuật.


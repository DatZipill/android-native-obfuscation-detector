# Báo cáo Tuần 2 — String Encryption Detector (Phát hiện làm rối chuỗi)

**Người thực hiện:** Sinh viên dự án  
**Vai trò giám sát & Hướng dẫn:** Mentor / Project Manager  
**Mục tiêu tuần:** Xây dựng công cụ phát hiện String Encryption trong binary ELF (Android `.so`) kết hợp 2 tín hiệu (Entropy + Pattern Loop-XOR).  
**Thời gian thực tế:** ~10 giờ  

---

## 1. Phương pháp luận & Thiết kế Detector (Two-Signal Architecture)

Để tránh dương tính giả (False Positive) từ các khối dữ liệu nén thông thường và âm tính giả (False Negative) do kẻ làm rối giấu key, Detector được thiết kế kết hợp 2 tín hiệu độc lập:

### 1.1. Tín hiệu 1 (Dữ liệu): Phân tích Shannon Entropy cục bộ (Sliding Window)
- **Công thức:** `H = - SUM( p * log2(p) )`
- **Cơ chế:** Quét cửa sổ trượt (Sliding Window) 64 bytes dọc theo các phân vùng dữ liệu `.rodata`, `.data` với bước nhảy (step) 16 bytes để tìm `Max Entropy`.
- **Ngưỡng quyết định (Threshold):** Nếu `Max Entropy (64B) > 5.5` bit/byte ➔ Gắn cờ nghi vấn dữ liệu bị mã hóa/xáo trộn.

### 1.2. Tín hiệu 2 (Hành vi): Phân tích dòng điều khiển & Mẫu chỉ lệnh (Loop-XOR Pattern)
- **Cơ chế:** Duyệt toàn bộ hàm trong chương trình qua Ghidra API:
  1. Phát hiện **Vòng lặp (Loop):** Kiểm tra các lệnh rẽ nhánh có địa chỉ đích nhỏ hơn địa chỉ hiện tại (Backward Branch / Jump lùi: `target_addr < current_addr`).
  2. Kiểm tra **Thân vòng lặp:** Trong phạm vi `[target_addr ... current_addr]`, tìm kiếm sự xuất hiện đồng thời của:
     - Phép toán XOR (`eor` trên ARM64, `xor` trên x86/x64).
     - Thao tác nạp/ghi theo từng byte (`ldrb` / `strb`).
- **Ngưỡng quyết định:** Nếu phát hiện ít nhất 1 hàm chứa cấu trúc trên ➔ Gắn cờ nghi vấn có hàm giải mã chuỗi lúc runtime.

### 1.3. Ma trận quyết định (Decision Matrix)
- **DƯƠNG TÍNH CẢ 2 TÍN HIỆU:** Kết luận `CONFIRMED_STRING_ENCRYPTED` (Độ tin cậy: Cao).
- **CHỈ 1 TÍN HIỆU DƯƠNG TÍNH:** Đưa ra cảnh báo nghi vấn `SUSPICIOUS`.
- **CẢ 2 ÂM TÍNH:** Kết luận `CLEAN` (An toàn).

---

## 2. Kết quả thực nghiệm trên Benchmark Ground Truth

Công cụ được kiểm thử độc lập trên cặp file đối chứng sinh ra từ O-MVLL:

| Chỉ số đo lường | Bản Clean (`libbench_string_clean.so`) | Bản Obfuscated (`libbench_string_obf.so`) | Đánh giá |
| :--- | :---: | :---: | :--- |
| **Entropy trung bình .rodata** | 5.4447 bit/byte | **7.0758 bit/byte** | Tăng vọt +1.63 bit/byte |
| **Max Entropy (Sliding 64B)** | 4.9471 bit/byte | **5.9062 bit/byte** | Vượt ngưỡng 5.5 |
| **Tín hiệu 1 (Entropy)** | ❌ ÂM TÍNH | ✅ **DƯƠNG TÍNH** | Phân loại chuẩn xác |
| **Số hàm chứa Loop-XOR** | 0 hàm | **3 hàm** (`check_license_key`, `get_database_url`, `format_alert_message`) | Bắt trọn 100% hàm mẫu |
| **Tín hiệu 2 (Loop-XOR)** | ❌ ÂM TÍNH | ✅ **DƯƠNG TÍNH** | Phân loại chuẩn xác |
| **KẾT LUẬN CỦA DETECTOR** | 🟢 **CLEAN (Sạch)** | 🚨 **CONFIRMED_STRING_ENCRYPTED** | **Chính xác 100% (2/2)** |

---

## 3. Đánh giá kỹ thuật & Giới hạn (Limitations)

1. **Ưu điểm:**
   - Tốc độ quét cực nhanh, chạy được cả trên GUI của Ghidra lẫn chế độ dòng lệnh tự động (Headless).
   - Mô hình 2 tín hiệu loại bỏ hoàn toàn hiện tượng báo động nhầm (False Positive) trên bản Clean.
2. **Giới hạn kỹ thuật:**
   - Nếu chuỗi cần bảo vệ quá ngắn (< 16 bytes), cửa sổ 64 byte có thể không đạt đủ ngưỡng 5.5 do bị pha loãng bởi padding xung quanh.
   - Nếu obfuscator sử dụng mã hóa khối (AES/RC4) hoặc bảng thế (Substitution Cipher) thay vì phép XOR byte đơn giản, Tín hiệu 2 cần được mở rộng thêm các mẫu opcode khác.

---

## 4. Learning Log Tuần 2
- Đã nắm vững cách thức tính toán Shannon Entropy và kỹ thuật Sliding Window để bắt điểm nóng dữ liệu.
- Hiểu sâu cấu trúc mã máy ARM64: vòng lặp ở tầng Assembly được biểu diễn bằng backward branch (`b.ne` nhảy lùi), cơ chế giải mã lazy của O-MVLL sử dụng `ldrb -> eor -> strb`.
- Làm chủ quy trình viết script PyGhidra (Python 3) tương tác với bộ nhớ `MemoryBlock` và tập lệnh `Instruction`.

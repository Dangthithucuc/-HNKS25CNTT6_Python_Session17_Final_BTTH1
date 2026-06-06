raw_logs = []
processed_logs = []
def clean_logs(log_input):
    remove_chars = "!@#$"

    translation_table = str.maketrans("", "", remove_chars)

    cleaned_text = log_input.translate(translation_table)

    logs = [
        log.strip()
        for log in cleaned_text.split(";")
        if log.strip() != ""
    ]

    return logs


def filter_warning_logs(log_list):
    warnings = [
        log
        for log in log_list
        if "error" in log.lower()
        or "critical" in log.lower()
    ]

    return warnings


def mask_ip(log_list):
    masked_logs = []

    for log in log_list:
        words = log.split()

        for index, word in enumerate(words):
            if "." in word:
                ip_parts = word.split(".")

                if len(ip_parts) == 4:
                    words[index] = ".".join(
                        ip_parts[:2] + ["*", "*"]
                    )

        masked_logs.append(" ".join(words))

    return masked_logs


def display_logs(log_list):
    if len(log_list) == 0:
        print("Không có dữ liệu để hiển thị.")
        return

    for index, log in enumerate(log_list, start=1):
        print(f"{index}. {log}")


while True:
    print("""
============= SECURITY LOG ANALYZER =============
1. Nhập và làm sạch dữ liệu Log thô
2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)
3. Mã hóa địa chỉ IP (Masking)
4. Đóng hệ thống
=================================================
""")

    choice = input("Chọn chức năng (1-4): ").strip()

    match choice:
        case "1":
            print("----- NẠP DỮ LIỆU LOG -----")

            log_input = input(
                "Nhập chuỗi log thô (cách nhau bởi dấu ;): "
            )

            raw_logs = clean_logs(log_input)

            print(
                f"Đã làm sạch và lưu {len(raw_logs)} dòng log vào hệ thống."
            )

        case "2":
            print("----- LỌC CẢNH BÁO -----")

            if len(raw_logs) == 0:
                print(
                    "Chưa có dữ liệu log, vui lòng thực hiện chức năng 1"
                )
                continue

            processed_logs = filter_warning_logs(raw_logs)

            if len(processed_logs) == 0:
                print("Không tìm thấy cảnh báo nguy hiểm.")
            else:
                print(
                    f"Tìm thấy {len(processed_logs)} cảnh báo nguy hiểm:"
                )

                for log in processed_logs:
                    print(f"- {log}")

        case "3":
            print("----- MÃ HÓA IP -----")

            if len(raw_logs) == 0:
                print(
                    "Chưa có dữ liệu log, vui lòng thực hiện chức năng 1"
                )
                continue

            if len(processed_logs) == 0:
                print(
                    "Chưa có log nguy hiểm để mã hóa."
                )
                continue

            safe_logs = mask_ip(processed_logs)

            print("Báo cáo log an toàn:")

            display_logs(safe_logs)

        case "4":
            print("Hệ thống đã đóng!")
            break

        case _:
            print(
                "Lựa chọn không hợp lệ, vui lòng nhập từ 1 đến 4."
            )
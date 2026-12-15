#include <cstdint>

// Hàm 1: Máy trạng thái (State Machine) với vòng lặp và switch-case
// Số bước lặp phụ thuộc tham số steps nên trình biên dịch không thể tối ưu hóa trước
extern "C" int cff_state_machine(int initial_state, int steps) {
    int state = initial_state % 4;
    int accumulator = 0;

    for (int step = 0; step < steps; ++step) {
        switch (state) {
            case 0:
                accumulator += (step * 2 + 1);
                state = 1;
                break;
            case 1:
                accumulator = (accumulator * 3) ^ step;
                state = 2;
                break;
            case 2:
                accumulator -= (step + 5);
                state = 3;
                break;
            case 3:
                accumulator ^= (step + 7);
                state = 0;
                break;
            default:
                accumulator += 1;
                state = 0;
                break;
        }
    }
    return accumulator;
}

// Hàm 2: Vòng lặp Collatz-like với điều kiện rẽ nhánh while-loop
// Cấu trúc luồng gồm nhiều khối cơ bản (basic blocks) phụ thuộc vào tính chẵn/lẻ của n
extern "C" int cff_collatz_stepper(int n, int max_iter) {
    int count = 0;
    int current = n;

    while (current > 1 && count < max_iter) {
        if (current % 2 == 0) {
            current = current / 2;
        } else {
            current = current * 3 + 1;
        }
        count++;
    }
    return count + current;
}

// Hàm 3: Duyệt mảng và phân loại giá trị bằng chuỗi if - else if - else
extern "C" int cff_array_classifier(const int* arr, int length, int threshold) {
    if (arr == nullptr || length <= 0) {
        return 0;
    }

    int score = 0;
    for (int i = 0; i < length; ++i) {
        int val = arr[i];
        if (val > threshold) {
            score += (val - threshold);
        } else if (val < -threshold) {
            score += (val + threshold);
        } else if (val == 0) {
            score += 10;
        } else {
            score ^= val;
        }
    }
    return score;
}

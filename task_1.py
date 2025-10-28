import hashlib

# Очищаємо консоль перед запуском
print("\033c", end="")

class BloomFilter:
    def __init__(self, size, num_hashes):
        self.size = size
        self.num_hashes = num_hashes
        self.bit_array = [0] * size

    def add(self, item):
        for i in range(self.num_hashes):
            index = self._hash_by_index(item, i)
            self.bit_array[index] = 1

    def contains(self, item):
        for i in range(self.num_hashes):
            index = self._hash_by_index(item, i)
            if self.bit_array[index] == 0:
                return False
        return True

    def _hash_by_index(self, item, i) -> int:
        return int(hashlib.sha256(f'{item}{i}'.encode()).hexdigest(), 16) % self.size


def check_password_uniqueness(bloom: BloomFilter, new_passwords_to_check: list[str]) -> dict[str, str]:
    results = {}
    for password in new_passwords_to_check:
        if bloom.contains(password):
            # Пароль МОЖЛИВО існує.
            # (в рамках цього ДЗ ми вважаємо, що він "вже використаний")
            results[password] = "вже використаний"
        else:
            # Фільтр каже, що пароль ТОЧНО відсутній.
            results[password] = "унікальний"
    return results


if __name__ == "__main__":
    # Ініціалізація фільтра Блума
    bloom = BloomFilter(size=1000, num_hashes=3)

    # Додавання існуючих паролів
    existing_passwords = ["password123", "admin123", "qwerty123"]
    for password in existing_passwords:
        bloom.add(password)

    # Перевірка нових паролів
    new_passwords_to_check = ["password123", "newpassword", "admin123", "guest"]
    results = check_password_uniqueness(bloom, new_passwords_to_check)

    # Виведення результатів
    for password, status in results.items():
        print(f"Пароль '{password}' - {status}.")

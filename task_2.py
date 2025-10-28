from datasketch import HyperLogLog
import json
import re
from collections import defaultdict
import time
from typing import Dict, List, Any, Tuple, Optional

# --- Конфігурація ---

# Ключі-константи
PATH   = 'path'
METHOD = 'method'
LABEL  = 'label'
# Оновлена конфігурація типів IP
# Ключі (напр., 'client_ips') використовуються для результатів.
# PATH - це кортеж ключів для доступу до вкладеного JSON.
# METHOD - вказує, як обробляти значення.
# LABEL - для дружнього виводу.
IP_TYPES_CONFIG = {
    'client_ips': {
        PATH  : ('remote_addr',),
        METHOD: 'simple',
        LABEL : 'від клієнтів'
    },
    'server_ips': {
        PATH  : ('host',),
        METHOD: 'simple',
        LABEL : 'до серверів'
    },
    'upstream_ips': {
        PATH  : ('upstream_addr',),
        METHOD: 'split_port',
        LABEL : 'до потокових сервісів'
    },
    'location_ips': {
        PATH  : ('headersResponse', 'Location'),
        METHOD: 'findall',
        LABEL : 'по редиректу'
    }
}

CONSOLE_RESET = '\033c'

# Кольори
RESET  = '\033[0m'
BOLD   = '\033[1m'
DIM    = '\033[2m'
ITALIC = '\033[3m'
ULINE  = '\033[4m'
UN_B_D = '\033[22m'
RED    = '\033[31m'
GREEN  = '\033[38;2;103;191;103m'
YELLOW = '\033[38;2;255;255;127m'
CYAN   = '\033[38;2;127;207;255m'

# --- Допоміжна функція ---

def _get_nested(log_dict: Dict[str, Any], path_tuple: Tuple[str, ...]) -> Optional[str]:
    """
    Безпечно отримує вкладене значення з словника за кортежем шляхів.
    """
    value = log_dict
    for key in path_tuple:
        if isinstance(value, dict):
            value = value.get(key)
        else:
            return None
    return value if isinstance(value, str) else None

# --- Основна логіка ---

def get_parsed_data_from_log() -> Dict[str, List[str]]:
    # Регулярний вираз для точної валідації/пошуку IPv4-адрес (діапазони 0-255).
    # \b (word boundary) дозволяє знаходити IP всередині рядка (для findall).
    IP_REGEX = re.compile(
        R"\b(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]?|0)\.){3}"
        R"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]?|0)\b"
    )
    
    results = defaultdict(list)
    file_path = R'.\lms-stage-access.log'

    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            for line in f:
                try:
                    log_entry = json.loads(line)

                    for key, config in IP_TYPES_CONFIG.items():
                        
                        raw_value = _get_nested(log_entry, config[PATH])
                        if not raw_value:
                            continue

                        method = config[METHOD]
                        
                        if method == 'simple':
                            # Перевіряємо, чи весь рядок є валідним IP
                            if IP_REGEX.fullmatch(raw_value):
                                results[key].append(raw_value)
                        
                        elif method == 'split_port':
                            ip = raw_value.split(':')[0].strip()
                            if IP_REGEX.fullmatch(ip):
                                results[key].append(ip)
                        
                        elif method == 'findall':
                            # Знаходимо всі валідні IP всередині рядка (напр. URL)
                            found_ips = IP_REGEX.findall(raw_value)
                            results[key].extend(found_ips)

                except (json.JSONDecodeError, AttributeError):
                    # Ігноруємо рядки, які не є валідним JSON
                    # print(f"Пропуск пошкодженого рядка: {line[:50]}...")
                    pass
                    
    except FileNotFoundError:
        print(CONSOLE_RESET, end='')
        print(f"{RED}ПОМИЛКА: Файл '{file_path}' не знайдено.{RESET}")
        print(f"{YELLOW}Будь ласка, переконайся, що файл знаходиться у тій самій директорії, що і скрипт.{RESET}")
        return {} 

    return results


if __name__ == "__main__":
    
    print(CONSOLE_RESET, end='')
    print(f"{ITALIC}Парсинг лог-файлу...{RESET}")
    parsed_data = get_parsed_data_from_log()

    if not parsed_data:
        print(f"\nПарсинг не вдався. Завершення роботи.")
    else:
        print(CONSOLE_RESET, end='')
        keys = list(parsed_data.keys())
        print(f'{BOLD}Наразі в конфігурації визначено пошук IP-адрес за такими ключами:{RESET}')
        print(f'  {ITALIC}{keys}{RESET}\n')
        
        # Аналіз IP-адрес, що зібрані у окремі списки
        for key, ip_list in parsed_data.items():
            # Отримуємо описову мітку з конфігурації
            label = IP_TYPES_CONFIG.get(key, {}).get(LABEL)
            path  = "'>'".join(IP_TYPES_CONFIG.get(key, {}).get(PATH))
            
            print(f"Знайдено {BOLD}{len(ip_list):,}{RESET} запитів {ULINE}{label}{RESET}. {DIM+ITALIC}(ключ: '{path}'){RESET}".replace(",", "'"))

            # 1. Підрахунок з 'HyperLogLog'
            hll_clients = HyperLogLog(p=14)
            time_hll_start = time.perf_counter()
            for ip in ip_list:
                hll_clients.update(ip.encode('utf-8'))
            cardinality_by_hll = hll_clients.count()
            time_hll = (time.perf_counter() - time_hll_start) * 1000
            
            # 2. Підрахунок з 'set'
            time_set_start = time.perf_counter()
            cardinality_by_set = len(set(ip_list))
            time_set = (time.perf_counter() - time_set_start) * 1000
            
            # 3. Вивід результатів
            print(f"{CYAN}Результати порівняння швидкості пошуку IP-адрес:")
            print(f"{'':>20}{DIM}{'Точний підрахунок':>20}{'HyperLogLog':>15}{RESET}")
            print(f"{GREEN}Унікальні елементи  {cardinality_by_set:>20,}{cardinality_by_hll:>15.1f}{RESET}".replace(",", "'"))
            print(f"{YELLOW}Час виконання (мсек){time_set:>20.1f}{time_hll:>15.1f}{RESET}\n")


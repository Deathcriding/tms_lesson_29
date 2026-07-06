# Практическое занятие: Кодинг и уязвимости. Часть 2

## Шифрование, хеширование и инъекции

---

# ЧАСТЬ 1: СЛАБОЕ ШИФРОВАНИЕ И КЛЮЧИ В КОДЕ

## Демонстрация 1: Слабые алгоритмы шифрования

**Создайте файл `weak_crypto_demo.py`:**

```python
#!/usr/bin/env python3

import base64

# НЕБЕЗОПАСНО: слабое шифрование
def weak_encrypt(data):
    return base64.b64encode(data.encode()).decode()

def weak_decrypt(data):
    return base64.b64decode(data.encode()).decode()

# НЕБЕЗОПАСНО: ключ в коде
SECRET_KEY = "hardcoded_key_123"

# НЕБЕЗОПАСНО: XOR "шифрование"
def xor_encrypt(data, key):
    result = ""
    for i, char in enumerate(data):
        result += chr(ord(char) ^ ord(key[i % len(key)]))
    return result

if __name__ == "__main__":
    print("=== ДЕМОНСТРАЦИЯ СЛАБОГО ШИФРОВАНИЯ ===")
    print()
    
    password = "my_secret_password"
    encoded = weak_encrypt(password)
    print(f"1. Base64 - ЭТО НЕ ШИФРОВАНИЕ!")
    print(f"   Исходные данные: {password}")
    print(f"   Закодировано: {encoded}")
    print(f"   Расшифровано: {weak_decrypt(encoded)}")
    print()
    
    xor_result = xor_encrypt(password, "key")
    print(f"2. XOR - очень слабое шифрование!")
    print(f"   Исходные данные: {password}")
    print(f"   XOR с ключом: {xor_result}")
```

---

## 🎯 Задание 1: Поиск hardcoded ключей в файле

**Создайте скрипт `key_checker.py` который:**
- Принимает путь к файлу с кодом
- Ищет строки содержащие key, secret, password, token
- Выводит найденные строки с номерами

**Вход:** путь к файлу

**Выход:** список строк с ключами

**Пример запуска:**
```
python key_checker.py config.py
```

**Пример выхода:**
```
=== HARDCODED КЛЮЧИ В ФАЙЛЕ: config.py ===
Строка 5: SECRET_KEY = "123"
Строка 8: password = "qwerty"
Строка 12: token = "abc"
```

---

# ЧАСТЬ 2: ХЕШИРОВАНИЕ ПАРОЛЕЙ

## Демонстрация 2: Правильное хеширование

**Создайте файл `hashing_demo.py`:**

```python
#!/usr/bin/env python3

import hashlib
import bcrypt

# НЕБЕЗОПАСНО: MD5 - устаревший
def unsafe_md5(password):
    return hashlib.md5(password.encode()).hexdigest()

# НЕБЕЗОПАСНО: SHA1 - устаревший
def unsafe_sha1(password):
    return hashlib.sha1(password.encode()).hexdigest()

# БЕЗОПАСНО: bcrypt
def safe_bcrypt(password):
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode(), salt)

if __name__ == "__main__":
    print("=== ХЕШИРОВАНИЕ ПАРОЛЕЙ ===")
    print()
    
    password = "my_password_123"
    
    print("1. НЕБЕЗОПАСНЫЕ АЛГОРИТМЫ:")
    print(f"   MD5:  {unsafe_md5(password)}")
    print(f"   SHA1: {unsafe_sha1(password)}")
    print("   ❌ MD5 и SHA1 легко взламываются!")
    print()
    
    print("2. БЕЗОПАСНЫЙ АЛГОРИТМ:")
    hashed = safe_bcrypt(password)
    print(f"   bcrypt: {hashed}")
    print(f"   Проверка: {bcrypt.checkpw(password.encode(), hashed)}")
```

---

## 🎯 Задание 2: Менеджер паролей

**Создайте скрипт `password_manager.py` который:**
- Хранит пароли в словаре (сайт -> хеш)
- Регистрирует новый пароль (хеширует через bcrypt)
- Проверяет пароль при входе

**Вход:** команды пользователя (добавить/проверить/список/выход)

**Выход:** результат операции

**Пример запуска:**
```
=== МЕНЕДЖЕР ПАРОЛЕЙ ===

МЕНЮ:
1. Добавить пароль
2. Проверить пароль
3. Список сайтов
4. Выход

Выберите действие (1-4): 1
Введите название сайта: github
Введите пароль: myPass123
✅ Пароль для github сохранен

Выберите действие (1-4): 2
Введите название сайта: github
Введите пароль: myPass123
✅ Пароль верный!
```

---

# ЧАСТЬ 3: SQL ИНЪЕКЦИИ

## Демонстрация 3: Уязвимость SQL инъекций

**Создайте файл `sql_injection_demo.py`:**

```python
#!/usr/bin/env python3

import sqlite3

def setup_db():
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    
    c.execute('''CREATE TABLE IF NOT EXISTS users
                 (id INTEGER, username TEXT, password TEXT)''')
    c.execute("DELETE FROM users")
    c.executemany("INSERT INTO users VALUES (?, ?, ?)",
                  [(1, 'admin', 'admin123'),
                   (2, 'user1', 'pass1'),
                   (3, 'user2', 'pass2')])
    conn.commit()
    conn.close()

# НЕБЕЗОПАСНО: прямая подстановка
def unsafe_login():
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    
    username = input("Введите имя пользователя: ")
    password = input("Введите пароль: ")
    
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    print(f"Запрос: {query}")
    
    c.execute(query)
    result = c.fetchone()
    
    if result:
        print(f"✅ Добро пожаловать, {result[1]}!")
    else:
        print("❌ Неверный логин или пароль")
    
    conn.close()

# БЕЗОПАСНО: параметризованный запрос
def safe_login():
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    
    username = input("Введите имя пользователя: ")
    password = input("Введите пароль: ")
    
    query = "SELECT * FROM users WHERE username = ? AND password = ?"
    print(f"Запрос: {query}")
    
    c.execute(query, (username, password))
    result = c.fetchone()
    
    if result:
        print(f"✅ Добро пожаловать, {result[1]}!")
    else:
        print("❌ Неверный логин или пароль")
    
    conn.close()

if __name__ == "__main__":
    setup_db()
    
    print("=== ДЕМОНСТРАЦИЯ SQL ИНЪЕКЦИЙ ===")
    print("Пример атаки: ' OR '1'='1")
    print()
    
    print("--- НЕБЕЗОПАСНЫЙ ВХОД ---")
    unsafe_login()
    
    print("\n--- БЕЗОПАСНЫЙ ВХОД ---")
    safe_login()
```

---

## 🎯 Задание 3: Безопасный вход в систему

**Создайте скрипт `secure_login.py` который:**
- Создает таблицу users с полями id, username, password_hash
- Хранит пароли в виде bcrypt хешей
- Использует параметризованные запросы
- Проверяет пароль через bcrypt

**Вход:** логин и пароль от пользователя

**Выход:** сообщение об успешном/неуспешном входе

**Пример запуска:**
```
=== БЕЗОПАСНЫЙ ВХОД ===

МЕНЮ:
1. Регистрация
2. Вход
3. Выход

Выберите действие (1-3): 1
Введите имя пользователя: alex
Введите пароль: mySecurePass
✅ Пользователь alex зарегистрирован

Выберите действие (1-3): 2
Введите имя пользователя: alex
Введите пароль: mySecurePass
✅ Добро пожаловать, alex!
```

---

# ЧАСТЬ 4: САМОСТОЯТЕЛЬНАЯ РАБОТА

## 🎯 Задание 4: Безопасное хранилище паролей

**Создайте скрипт `password_vault.py` который:**

1. Хранит пароли в зашифрованном виде в SQLite базе
2. Использует bcrypt для хеширования мастер-пароля
3. Использует параметризованные запросы для защиты от SQL инъекций
4. Позволяет добавлять, просматривать и удалять пароли

**Вход:** команды пользователя (добавить/получить/удалить/список)

**Выход:** результат операции

**Пример запуска:**
```
=== ХРАНИЛИЩЕ ПАРОЛЕЙ ===

Установите мастер-пароль:
Введите мастер-пароль: myMasterPass123
Повторите мастер-пароль: myMasterPass123
✅ Мастер-пароль установлен

Введите мастер-пароль: myMasterPass123
✅ Доступ разрешен

МЕНЮ:
1. Добавить пароль
2. Получить пароль
3. Список сайтов
4. Удалить пароль
5. Выход

Выберите действие (1-5): 1
Введите название сайта: google
Введите имя пользователя: user@gmail.com
Введите пароль: myGooglePass
✅ Пароль для google сохранен

Выберите действие (1-5): 2
Введите название сайта: google
👤 Логин: user@gmail.com
🔑 Пароль: myGooglePass
```

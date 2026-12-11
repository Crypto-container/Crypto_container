import argparse   # Чтение команд из консоли | قراءة الأوامر من التيرمينال
import getpass    # Скрытый ввод пароля | إدخال كلمة المرور بشكل مخفي
import logging    # Запись логов | تسجيل الأحداث والأخطاء
import secrets    # Безопасная генерация паролей | توليد عشوائي آمن
import string     # Наборы букв и цифр | مجموعات الحروف والأرقام
import sys        # Выход из программы при ошибке | الخروج عند حدوث خطأ

# ==========================================================
# МОДУЛИ КОМАНДЫ (подставьте ваши реальные названия функций)
# ملفات الفريق (ضعوا هنا أسماء دوالكم الحقيقية)
# ==========================================================

# [ДАНЯ / دانيا] Криптография и контейнер | التشفير والحاوية
# from crypto import encrypt_container, decrypt_container

# [КИРИЛЛ / كيريل] Файлы и архивация | الملفات والضغط
# from files import validate_path, pack_folder, unpack_folder, read_file_bytes, write_file_bytes


# Настройка логов (пароли и данные файлов сюда НЕ пишутся)
# إعداد ملف السجل (لا نحفظ فيه كلمات المرور أو محتوى الملفات أبداً)
logging.basicConfig(
    filename="app.log",
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    encoding="utf-8",
)

SYMBOLS = "!@#$%^&*()-_=+"


def check_password(password):
    """Проверка надёжности пароля | فحص قوة كلمة المرور"""
    if len(password) < 8:
        return False

    has_upper = False   # Есть заглавная буква | هل يوجد حرف كبير
    has_lower = False   # Есть строчная буква | هل يوجد حرف صغير
    has_digit = False   # Есть цифра | هل يوجد رقم
    has_symbol = False  # Есть спецсимвол | هل يوجد رمز خاص

    for c in password:
        if c.isupper():
            has_upper = True
        elif c.islower():
            has_lower = True
        elif c.isdigit():
            has_digit = True
        elif c in SYMBOLS:
            has_symbol = True

    return has_upper and has_lower and has_digit and has_symbol


def generate_password(length=12):
    """Генерация надёжного пароля | توليد كلمة مرور قوية"""
    if length < 8:
        length = 8

    all_chars = string.ascii_letters + string.digits + SYMBOLS

    # Генерируем, пока пароль не пройдёт проверку
    # نولّد كلمة مرور حتى تنجح في فحص القوة
    while True:
        password = ""
        for _ in range(length):
            password += secrets.choice(all_chars)

        if check_password(password):
            return password


def ask_password(need_confirm=False, auto_generate=False):
    """Ввод или генерация пароля | طلب كلمة المرور من المستخدم أو توليدها"""
    if auto_generate:
        password = generate_password()
        print("Сгенерированный пароль (сохраните его!):", password)
        logging.info("Сгенерирован новый пароль.")
        return password

    # Ввод пароля без отображения на экране | إدخال مخفي
    password = getpass.getpass("Введите пароль: ")
    if not password:
        print("Ошибка: пароль не может быть пустым.")
        logging.warning("Пользователь ввёл пустой пароль.")
        sys.exit(1)

    # При шифровании проверяем качество и просим повторить пароль
    # عند التشفير نفحص القوة ونطلب تأكيد كلمة المرور
    if need_confirm:
        if not check_password(password):
            print("Внимание: пароль слабый (нужны 8+ символов, A-Z, a-z, 0-9 и символ).")
            answer = input("Продолжить с этим паролем? (y/n): ")
            if answer.lower() != "y":
                print("Операция отменена.")
                sys.exit(1)

        password_2 = getpass.getpass("Повторите пароль: ")
        if password != password_2:
            print("Ошибка: пароли не совпадают.")
            logging.warning("Пароли не совпали.")
            sys.exit(1)

    return password


def run_pack(args):
    """Упаковка и шифрование | الضغط والتشفير"""
    logging.info("Запуск pack, уровень защиты: %s", args.level)

    try:
        # 1. [КИРИЛЛ / كيريل] Проверка пути | التحقق من وجود المسار
        validate_path(args.source)

        # 2. [АЛИ / علي] Получение пароля | أخذ كلمة المرور
        password = ask_password(need_confirm=True, auto_generate=args.generate)

        # 3. [КИРИЛЛ / كيريل] Чтение keyfile, если указан | قراءة ملف المفتاح إن وجد
        keyfile_bytes = None
        if args.keyfile:
            validate_path(args.keyfile)
            keyfile_bytes = read_file_bytes(args.keyfile)

        # 4. [КИРИЛЛ / كيريل] Упаковка папки в байты | ضغط المجلد إلى بايتات
        print("Упаковка файлов...")
        archive_bytes = pack_folder(args.source)

        # 5. [ДАНЯ / دانيا] Шифрование и сборка контейнера | التشفير وتكوين الحاوية
        print("Шифрование (уровень:", args.level, ")...")
        container_bytes = encrypt_container(archive_bytes, password, args.level, keyfile_bytes)

        # 6. [КИРИЛЛ / كيريل] Сохранение файла на диск | حفظ الحاوية على الجهاز
        write_file_bytes(args.output, container_bytes)

        print("Готово! Контейнер сохранён:", args.output)
        logging.info("Команда pack завершена успешно.")

    except FileNotFoundError:
        print("Ошибка: файл или папка не найдены.")
        logging.error("Ошибка pack: файл не найден.")
        sys.exit(1)
    except PermissionError:
        print("Ошибка: нет прав доступа к файлу.")
        logging.error("Ошибка pack: нет прав доступа.")
        sys.exit(1)
    except Exception as e:
        print("Ошибка при упаковке:", e)
        logging.error("Ошибка pack: %s", type(e).__name__)
        sys.exit(1)


def run_unpack(args):
    """Расшифровка и распаковка | فك التشفير والاستخراج"""
    logging.info("Запуск unpack.")

    try:
        # 1. [КИРИЛЛ / كيريل] Проверка контейнера | التحقق من وجود الحاوية
        validate_path(args.source)

        # 2. [АЛИ / علي] Ввод пароля | إدخال كلمة المرور
        password = ask_password(need_confirm=False, auto_generate=False)

        # 3. [КИРИЛЛ / كيريل] Чтение keyfile, если указан | قراءة ملف المفتاح إن وجد
        keyfile_bytes = None
        if args.keyfile:
            validate_path(args.keyfile)
            keyfile_bytes = read_file_bytes(args.keyfile)

        # 4. [КИРИЛЛ / كيريل] Чтение байтов контейнера | قراءة بايتات الحاوية من الملف
        container_bytes = read_file_bytes(args.source)

        # 5. [ДАНЯ / دانيا] Расшифровка и проверка пароля/AAD | فك التشفير والتحقق من السلامة
        print("Расшифровка...")
        archive_bytes = decrypt_container(container_bytes, password, keyfile_bytes)

        # 6. [КИРИЛЛ / كيريل] Распаковка в папку | استخراج الملفات للمجلد
        print("Распаковка...")
        unpack_folder(archive_bytes, args.output)

        print("Готово! Файлы распакованы в:", args.output)
        logging.info("Команда unpack завершена успешно.")

    except FileNotFoundError:
        print("Ошибка: файл контейнера не найден.")
        logging.error("Ошибка unpack: файл не найден.")
        sys.exit(1)
    except ValueError:
        print("Ошибка: неверный пароль, keyfile или повреждённый контейнер.")
        logging.error("Ошибка unpack: неверный пароль или повреждён файл.")
        sys.exit(1)
    except Exception as e:
        print("Ошибка при распаковке:", e)
        logging.error("Ошибка unpack: %s", type(e).__name__)
        sys.exit(1)


def main():
    """Главная функция: настройка команд консоли | الدالة الرئيسية لقراءة أوامر الكونسول"""
    parser = argparse.ArgumentParser(description="Утилита для шифрования папок")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Команда pack | أمر الضغط والتشفير
    pack_p = subparsers.add_parser("pack", help="Упаковать и зашифровать")
    pack_p.add_argument("source", help="Папка или файл")
    pack_p.add_argument("-o", "--output", required=True, help="Выходной файл")
    pack_p.add_argument("-l", "--level", choices=["fast", "normal", "paranoid"], default="normal")
    pack_p.add_argument("-g", "--generate", action="store_true", help="Сгенерировать пароль")
    pack_p.add_argument("-k", "--keyfile", default=None, help="Путь к keyfile (опционально)")

    # Команда unpack | أمر فك التشفير
    unpack_p = subparsers.add_parser("unpack", help="Расшифровать и распаковать")
    unpack_p.add_argument("source", help="Файл контейнера")
    unpack_p.add_argument("-o", "--output", required=True, help="Папка для распаковки")
    unpack_p.add_argument("-k", "--keyfile", default=None, help="Путь к keyfile (если был)")

    # Команда genpass | أمر توليد كلمة مرور فقط
    gen_p = subparsers.add_parser("genpass", help="Сгенерировать пароль")
    gen_p.add_argument("-l", "--length", type=int, default=12, help="Длина пароля")

    # Читаем команду и вызываем нужную функцию | نقرأ الأمر ونشغّل الدالة المناسبة
    args = parser.parse_args()

    if args.command == "pack":
        run_pack(args)
    elif args.command == "unpack":
        run_unpack(args)
    elif args.command == "genpass":
        print("Пароль:", generate_password(args.length))
        logging.info("Выполнена команда genpass.")


if __name__ == "__main__":
    main()

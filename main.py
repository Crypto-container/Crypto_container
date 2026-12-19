"""
Crypto Container Launcher: 
Реализует выбор для пользователя между использованием CLI через CMD 
и удобным интерактивным меню с навигацией цифрами.
"""
import sys
import os

# Импортируем основной CLI из твоего модуля
from crypto_container_cli import main as cli_main

def print_main_menu():
    print("\n" + "="*45)
    print("       CRYPTO CONTAINER LAUNCHER")
    print("="*45)
    print("1. Режим CMD (ввод команд вручную)")
    print("2. Интерактивное меню (выбор цифрами)")
    print("0. Выход")
    print("="*45)

def list_current_files():
    """Возвращает список файлов в текущей директории для меню."""
    files = [f for f in os.listdir('.') if os.path.isfile(f)]
    # Исключаем системные и служебные файлы для удобства
    excluded = {'main.py', 'loader.py', '.gitignore', 'requirements.txt'}
    return [f for f in files if f not in excluded]

def interactive_pack():
    """Меню упаковки (Pack) без ввода команд."""
    print("\n--- 📦 Упаковка файлов (Pack) ---")
    files = list_current_files()
    if not files:
        print("⚠️ В текущей папке нет файлов для упаковки.")
        return
        
    print("Доступные файлы:")
    for i, f in enumerate(files, 1):
        print(f"  {i}. {f}")
        
    print("\nВведите номера файлов через пробел (например: 1 3 5):")
    choices = input("> ").strip().split()
    selected_files = []
    for c in choices:
        if c.isdigit():
            idx = int(c) - 1
            if 0 <= idx < len(files):
                selected_files.append(files[idx])
            else:
                print(f"⚠️ Номер {c} вне диапазона.")
                return
        else:
            print(f"⚠️ Неверный ввод: {c}")
            return
            
    if not selected_files:
        print("⚠️ Не выбрано ни одного файла.")
        return

    print("\nВведите имя контейнера (без расширения, по умолчанию 'archive'):")
    name = input("> ").strip()
    if not name:
        name = "archive"
        
    print("\nВыберите уровень шифрования:")
    print("  1. FAST (ChaCha20-Poly1305)")
    print("  2. NORMAL (AES-256-GCM) - рекомендуется")
    print("  3. PARANOID (AES-256-GCM + keyfile)")
    level = input("Уровень [1-3] (Enter - 2): ").strip()
    if not level:
        level = "2"
    if level not in ("1", "2", "3"):
        print("⚠️ Неверный уровень.")
        return
        
    gen_pwd = input("\nСгенерировать надежный пароль автоматически? (y/n, Enter - n): ").strip().lower()
    delete_src = input("Удалить исходные файлы после успешной упаковки? (y/n, Enter - n): ").strip().lower()
    
    print("\nВыберите формат архива:")
    print("  1. ZIP (по умолчанию)")
    print("  2. TAR")
    fmt_choice = input("Формат [1-2] (Enter - 1): ").strip()
    fmt = "tar" if fmt_choice == "2" else "zip"

    keyfile_args = []
    if level == "3":
        kf = input("Введите путь к keyfile файлу: ").strip()
        if kf:
            keyfile_args = ["--keyfile", kf]
        else:
            print("⚠️ Для уровня 3 требуется keyfile.")
            return

    # Формируем список аргументов для CLI
    args = ["pack"] + selected_files + ["-n", name, "-l", level, "-f", fmt] + keyfile_args
    if gen_pwd in ("y", "yes", "д", "да"):
        args.append("--generate")
    if delete_src in ("y", "yes", "д", "да"):
        args.append("--delete-source")
        
    print(f"\n▶️ Выполняем: python main.py {' '.join(args)}\n")
    run_cli_safe(args)

def interactive_unpack():
    """Меню распаковки (Unpack) без ввода команд."""
    print("\n--- 🔓 Распаковка контейнера (Unpack) ---")
    
    exts = ('.cnt', '.enc', '.vault', '.pkg', '.bin')
    containers = [f for f in os.listdir('.') if os.path.isfile(f) and f.endswith(exts)]
    
    if not containers:
        print("⚠️ В текущей папке не найдено контейнеров.")
        cont_path = input("Введите путь к контейнеру вручную (или Enter для отмены): ").strip()
        if not cont_path:
            return
        containers = [cont_path]
    else:
        print("Найденные контейнеры:")
        for i, c in enumerate(containers, 1):
            print(f"  {i}. {c}")
        
        choice = input("\nВыберите номер контейнера (или Enter для ручного ввода пути): ").strip()
        if not choice:
            cont_path = input("Введите путь к контейнеру вручную: ").strip()
            if not cont_path:
                return
        elif choice.isdigit():
            idx = int(choice) - 1
            if 0 <= idx < len(containers):
                cont_path = containers[idx]
            else:
                print("⚠️ Неверный номер.")
                return
        else:
            print("⚠️ Неверный ввод.")
            return

    print("\nЧто вы хотите сделать?")
    print("  1. Показать список файлов в контейнере (Index)")
    print("  2. Найти файл по имени (Search)")
    print("  3. Распаковать весь контейнер (Extract All)")
    print("  4. Распаковать конкретные файлы по номерам")
    
    action = input("Ваш выбор [1-4] (Enter - 3): ").strip()
    if not action:
        action = "3"
        
    args = ["unpack", cont_path]
    
    if action == "1":
        args.append("--list")
    elif action == "2":
        query = input("Введите поисковый запрос: ").strip()
        if not query:
            print("⚠️ Пустой запрос.")
            return
        args.extend(["--search", query])
    elif action == "3":
        args.append("--extract")
    elif action == "4":
        print("Сначала будет показан список файлов. Запомните их порядковые номера.")
        list_args = ["unpack", cont_path, "--list"]
        kf = input("Если контейнер уровня 3 (Paranoid), введите путь к keyfile (или Enter): ").strip()
        if kf:
            list_args.extend(["--keyfile", kf])
        print(f"\n▶️ Выполняем: python main.py {' '.join(list_args)}\n")
        exit_code = run_cli_safe(list_args)
        if exit_code != 0:
            return
        
        nums = input("\nВведите номера файлов для распаковки через пробел: ").strip()
        if not nums:
            return
        args = ["unpack", cont_path, "--extract", "--index-nums"] + nums.split()
    else:
        print("⚠️ Неверный выбор.")
        return

    out_dir = input("Введите папку для распаковки (Enter - 'unpacked'): ").strip()
    if out_dir:
        args.extend(["-d", out_dir])
        
    if action != "4":
        kf = input("Если контейнер уровня 3 (Paranoid), введите путь к keyfile (или Enter): ").strip()
        if kf:
            args.extend(["--keyfile", kf])

    print(f"\n▶️ Выполняем: python main.py {' '.join(args)}\n")
    run_cli_safe(args)

def run_cli_safe(args):
    """Безопасно запускает CLI, перехватывая возможные sys.exit от argparse."""
    try:
        exit_code = cli_main(args)
        if exit_code == 0:
            print("✅ Операция успешно завершена!")
        else:
            print(f"❌ Ошибка при выполнении (код {exit_code}).")
        return exit_code
    except SystemExit as e:
        if e.code != 0:
            print(f"❌ Ошибка в аргументах или критический сбой (код {e.code}).")
            return e.code if e.code else 1
        print("✅ Операция успешно завершена!")
        return 0
    except Exception as e:
        print(f"❌ Непредвиденная ошибка: {e}")
        return 1

def interactive_mode():
    """Основной цикл интерактивного меню."""
    while True:
        print("\n--- Интерактивное меню ---")
        print("  1. Упаковать файлы (Pack)")
        print("  2. Открыть/Распаковать контейнер (Unpack)")
        print("  0. Вернуться в главное меню")
        
        choice = input("Ваш выбор: ").strip()
        
        if choice == "1":
            interactive_pack()
        elif choice == "2":
            interactive_unpack()
        elif choice == "0":
            break
        else:
            print("⚠️ Неверный выбор, попробуйте снова.")

def cmd_mode():
    """Эмуляция терминала для ручного ввода команд."""
    print("\nЗапущен режим CMD.")
    print("Введите команду без 'python main.py' (например: pack file.txt -o out.cnt).")
    print("Для выхода введите 'exit'.")
    import shlex
    while True:
        try:
            cmd = input("CMD> ").strip()
            if cmd.lower() == 'exit':
                break
            if not cmd:
                continue
                
            args = shlex.split(cmd)
            run_cli_safe(args)
        except EOFError:
            break
        except KeyboardInterrupt:
            print("\nВыход из CMD режима.")
            break

if __name__ == "__main__":
    # Если скрипт запущен с аргументами (например, в CI/CD или старыми скриптами), 
    # пропускаем меню и сразу запускаем CLI.
    if len(sys.argv) > 1:
        sys.exit(cli_main())
        
    # Иначе показываем пользователю лаунчер для выбора режима.
    try:
        while True:
            print_main_menu()
            choice = input("Ваш выбор: ").strip()
            
            if choice == "1":
                cmd_mode()
            elif choice == "2":
                interactive_mode()
            elif choice == "0":
                print("Выход...")
                sys.exit(0)
            else:
                print("⚠️ Неверный выбор, попробуйте снова.")
    except KeyboardInterrupt:
        print("\nПринудительный выход...")
        sys.exit(0)


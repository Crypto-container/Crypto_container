# Crypto Container

Crypto Container упаковывает файлы и папки в зашифрованный архив. После ввода пароля можно найти отдельные файлы или восстановить весь архив.

## Первый контейнер

Откройте терминал в корне проекта. Для первой проверки упакуйте файл README и восстановите его в отдельную папку.

```sh
python -m pip install -r requirements.txt
python main.py pack README.md -o example.cnt
python main.py unpack example.cnt --list
python main.py unpack example.cnt -d restored
```

При упаковке нажмите Enter, чтобы выбрать уровень 2. Задайте пароль длиной от 12 символов с тремя цифрами, заглавной буквой и спецсимволом. Для просмотра и восстановления введите тот же пароль. Сравните `restored/README.md` с оригиналом.

```{toctree}
:caption: Руководство пользователя
:maxdepth: 1

cli
crypto
files
```

```{toctree}
:caption: Справочник Python API
:maxdepth: 1

api/cli
api/crypto
api/files
```

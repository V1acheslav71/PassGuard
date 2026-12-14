# PassGuard 1.1 · Сторонние компоненты

Учебное приложение использует Qt for Python (PySide6 Essentials и Shiboken6) 6.12.1 как отдельные динамические библиотеки по LGPL 3.0. Их можно заменить совместимыми версиями и отлаживать свои изменения. Тексты LGPL и GPL находятся в licenses. Исходный код доступен у [Qt](https://download.qt.io/official_releases/QtForPython/) и в [репозитории PySide](https://code.qt.io/cgit/pyside/pyside-setup.git/). Пакет приложения включает тексты лицензий поставляемых библиотек в каталоге licenses.

Криптографические константы и развёртка ключей получены из gostcrypto 1.2.5, © 2020 Дроботун Евгений, MIT. В проекте добавлены ускоренные преобразования на C, режим MGM, логика управления ключами и интерфейс с Python. Для контроля использованы [RFC 9058, приложение A.1.1](https://www.rfc-editor.org/rfc/rfc9058.html#section-a.1.1) и [RFC 7801](https://www.rfc-editor.org/rfc/rfc7801.html).

## Данные

- Фильтр построен из [HIBP Tiny](https://github.com/united-nodes/hibp-tiny) 12 декабря 2026 года. Авторы обозначают набор как public domain. Первоисточник — [Pwned Passwords, Have I Been Pwned](https://haveibeenpwned.com/Passwords). Набор охватывает подмножество базы HIBP. PassGuard не связан с HIBP. Для отдельной ручной проверки используется [API диапазонов HIBP](https://haveibeenpwned.com/API/v3#SearchingPwnedPasswordsByRange).
- Точный стоп-лист содержит только SHA-256 в исходном порядке из проекта [SecLists, выпуск 2024.1](https://github.com/danielmiessler/SecLists/tree/2024.1), Daniel Miessler и участники. Ранг означает позицию в этом списке.
- Файлы ru.txt и en.txt получены отбором 7 776 слов соответствующего алфавита длиной 4–10 букв из [wordfreq 3.1.1](https://pypi.org/project/wordfreq/3.1.1/), Robyn Speer. Словари распространяются на условиях [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). Источники включают Google Books Ngrams, Wikipedia, OpenSubtitles, Leeds Corpus, ParaCrawl и SUBTLEX. Подробнее в licenses/wordfreq-attribution.txt.
- Примеры распространённых паролей и автоматическая разметка при обучении получены с помощью [zxcvbn-python](https://github.com/dwolfhub/zxcvbn-python) 4.5.0, Daniel Wolf, MIT. Модель обучена в рамках проекта.
- Отчёты измерений и снимки интерфейса получены на искусственно созданных учётных записях. Персональные данные пользователя для обучения и тестов не использовались.

Перед публичным распространением проверьте условия для конкретных версий данных и зависимостей. Независимая юридическая проверка комплекта не проводилась.

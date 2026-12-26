# Machine-assisted translation - native review pending

common-app-name = Keenetic Control Center
common-yes = Так
common-no = Ні
common-ok = ОК
common-cancel = Скасувати
common-save = Зберегти
common-apply = Застосувати
common-delete = Видалити
common-edit = Змінити
common-close = Закрити
common-back = Назад
common-enabled = Увімкнено
common-disabled = Вимкнено
common-unknown = Невідомо
common-language = Мова
common-items-count =
    { $count ->
        [one] { $count } елемент
        [few] { $count } елементи
        [many] { $count } елементів
       *[other] { $count } елемента
    }
common-unit-bytes = { $value } Б
common-unit-kilobytes = { $value } КБ
common-unit-megabytes = { $value } МБ
common-unit-gigabytes = { $value } ГБ
common-unit-terabytes = { $value } ТБ
common-unit-bits = { $value } біт/с
common-unit-kilobits = { $value } Кбіт/с
common-unit-megabits = { $value } Мбіт/с
common-unit-gigabits = { $value } Гбіт/с
common-percent = { $value }%
common-duration-days = { $count } дн.
common-duration-hours = { $count } год
common-duration-minutes = { $count } хв
common-duration-seconds = { $count } с

management-disarm-failed = Зміну керування застосовано, але її таймер відновлення не вдалося вимкнути. Вважайте таймер ввімкненим: роутер може повернутися до конфігурації, збереженої в стартовій, і скасувати всі зміни, які застосовано, але не збережено. Перевірте роутер, перш ніж вносити інші зміни. Щоб вимкнути його, виконайте на роутері: no system configuration fail-safe timer (не в режимі роутера: no system reboot).

management-outcome-unknown-armed = Зміну керування могло бути застосовано, а могло й ні. Її таймер відновлення залишається ввімкненим і поверне роутер до конфігурації, збереженої в стартовій, скасувавши всі зміни, які застосовано, але не збережено. Щоб вимкнути його, виконайте на роутері: no system configuration fail-safe timer (не в режимі роутера: no system reboot).

management-mode-unknown = kcc не може визначити, як цей роутер відновиться після втрати зв’язку: він не повідомляє ні придатного режиму роботи, ні таймера відкату. Нічого не надіслано.

management-not-sent-armed = Нічого не змінено, але роутер, можливо, досі веде зворотний відлік до відкату або перезавантаження. Перевірте таймер відновлення, перш ніж пробувати знову. Щоб вимкнути його, виконайте на роутері: no system configuration fail-safe timer (не в режимі роутера: no system reboot).

management-not-applied = Нічого не застосовано, таймер відновлення вимкнено.

audit-entry-pending = Готово. Журнал аудиту зайнятий; запис про цю зміну буде додано, щойно він звільниться.

management-timer-in-use = Нічого не змінено: режим fail-safe на роутері вже був увімкнений або тривав таймер відновлення, заданий не цією зміною. kcc залишає його увімкненим. Щоб вимкнути, виконайте на роутері: no system configuration fail-safe timer.

management-countdown-started = kcc запросив свій таймер і лише тоді дізнався, що режим fail-safe на роутері вже був увімкнений, тому більше нічого не надіслано. Триває зворотний відлік: після нього (300 секунд для однієї зміни, типово 900 для перенесення чи пресета) роутер перезавантажиться і втратить незбережені зміни, якщо не виконати на ньому: no system configuration fail-safe timer (нічого не зберігає, вимикає режим) або system configuration fail-safe commit (зберігає поточну конфігурацію, залишає режим увімкненим).

notify-router-down = [kcc] Роутер { $router } недоступний з { $time }.
notify-router-up = [kcc] Роутер { $router } знову доступний; він був недоступний { $duration }.
notify-router-login = [kcc] Роутер { $router } відхилив вхід kcc. Перевірте збережений для нього пароль.
notify-firmware = [kcc] Для роутера { $router } доступна прошивка { $version }.
notify-new-devices = [kcc] Нові незареєстровані пристрої на роутері { $router }: { $devices }.
notify-client-details = { $name } ({ $address })
notify-change-failed = [kcc] Зміну { $action } на роутері { $router } ({ $actor }) не виконано.
notify-change-failed-fleet = [kcc] Зміну { $action } ({ $actor }) не виконано.
notify-change-fail-safe = Таймер захисту роутера досі ввімкнено: якщо зміну не підтвердити, роутер повертається до конфігурації, збереженої в стартовій.
notify-account-locked = [kcc] Обліковий запис { $user } заблоковано після невдалих входів до { $time }.
notify-audit-repaired = [kcc] Журнал аудиту відновлено: обірваний останній запис перенесено до { $file }.
notify-audit-stopped = [kcc] Запис журналу аудиту зупинився. kcc serve завершує роботу.
notify-job-failed = [kcc] Завдання { $kind } на роутері { $router } завершилося помилкою.
notify-job-failed-fleet = [kcc] Завдання { $kind } завершилося помилкою.
notify-dropped = [kcc] Сповіщення, які не вдалося вчасно доставити, відкинуто: { $count }.
notify-test = [kcc] Тестове повідомлення: сповіщення доходять до цього чату.
notify-scheduled-done-policy = [kcc] Запланована дія «{ $name }» на роутері { $router } увімкнула політику підключення { $policy }.
notify-scheduled-done-backup = [kcc] Запланована дія «{ $name }» на роутері { $router } зберегла резервну копію стартової конфігурації.
notify-scheduled-done-reboot = [kcc] Запланована дія «{ $name }» перезапустила роутер { $router }; він знову відповідає.
notify-scheduled-failed = [kcc] Запланована дія «{ $name }» на роутері { $router } завершилася помилкою: { $reason }.
notify-scheduled-skipped = [kcc] Запланована дія «{ $name }» на роутері { $router } не виконана: { $reason }.
notify-scheduled-missed = [kcc] Заплановану дію «{ $name }» на роутері { $router } не вдалося виконати вчасно; пропущено запусків: { $count }, останній о { $time }. Пропущені запуски не надолужуються.
notify-scheduled-paused = [kcc] Заплановану дію «{ $name }» на роутері { $router } призупинено: { $reason }.
notify-scheduled-interrupted = [kcc] Заплановану дію «{ $name }» на роутері { $router } перервано зупинкою kcc, і повторно вона не виконується.
notify-scheduled-unsaved = Застосовано на роутері, не збережено в стартову конфігурацію: перезавантаження скасує це.
notify-scheduled-reason-router-busy = роутер був зайнятий ще десять хвилин після запланованого часу
notify-scheduled-reason-client-unknown = клієнт не зареєстрований на роутері
notify-scheduled-reason-policy-unknown = на роутері немає політики підключення з такою назвою
notify-scheduled-reason-did-not-come-back = роутер не відповів знову протягом 15 хвилин
notify-scheduled-reason-preset-unavailable = шаблон неможливо застосувати
notify-scheduled-reason-owner-unavailable = її власник відсутній, вимкнений або більше не охоплює цей роутер
notify-scheduled-reason-forbidden = роль власника більше не дозволяє цю дію
notify-scheduled-reason-router-removed = роутер видалено з kcc
notify-scheduled-reason-other = помилка { $reason }
notify-scheduled-done-preset = [kcc] Запланована дія «{ $name }» на роутері { $router } застосувала шаблон { $preset } і перевірила його.
notify-scheduled-reason-firmware = прошивка роутера старіша, ніж у шаблону, або не підтримується
notify-scheduled-reason-documentation-tier = роутер працює на лінійці прошивки, підтриманій лише за документацією, а розклад цього не підтверджує
notify-scheduled-reason-not-ready = шаблону потрібні дані або він конфліктує з конфігурацією роутера
notify-scheduled-reason-management-lines = шаблон змінює те, як kcc підключається до роутера або входить у нього
notify-scheduled-reason-wireguard-key = шаблон задає закритий ключ WireGuard
notify-scheduled-reason-preset-failed = шаблон не вдалося застосувати
notify-scheduled-reason-preset-stopped-unsaved = шаблон зупинився до перевірки всіх налаштувань; надіслане лишається на роутері, не збереженим у стартову конфігурацію
notify-scheduled-reason-preset-state-unknown = запуск не вдалося завершити, і стан роутера невідомий; перевірте роутер

write-cause-refused = Причина: роутер відхилив зміну.
write-cause-not-applied = Причина: роутер прийняв зміну, але повторне читання не показало, що її застосовано.
write-cause-unreadable = Причина: kcc не зміг прочитати відповідь роутера на зміну.
password-not-read-back = Роутер прийняв пароль. Ця прошивка не повідомляє паролі, тому прочитати його назад неможливо.

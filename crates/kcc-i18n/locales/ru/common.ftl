# Machine-assisted translation - native review pending

common-app-name = Keenetic Control Center
common-yes = Да
common-no = Нет
common-ok = ОК
common-cancel = Отмена
common-save = Сохранить
common-apply = Применить
common-delete = Удалить
common-edit = Изменить
common-close = Закрыть
common-back = Назад
common-enabled = Включено
common-disabled = Выключено
common-unknown = Неизвестно
common-language = Язык
common-items-count =
    { $count ->
        [one] { $count } элемент
        [few] { $count } элемента
        [many] { $count } элементов
       *[other] { $count } элемента
    }
common-unit-bytes = { $value } Б
common-unit-kilobytes = { $value } КБ
common-unit-megabytes = { $value } МБ
common-unit-gigabytes = { $value } ГБ
common-unit-terabytes = { $value } ТБ
common-unit-bits = { $value } бит/с
common-unit-kilobits = { $value } Кбит/с
common-unit-megabits = { $value } Мбит/с
common-unit-gigabits = { $value } Гбит/с
common-percent = { $value } %
common-duration-days = { $count } дн.
common-duration-hours = { $count } ч
common-duration-minutes = { $count } мин
common-duration-seconds = { $count } с

management-disarm-failed = Изменение управления применено, но его таймер восстановления не удалось отключить. Считайте таймер включённым: роутер может вернуться к конфигурации, сохранённой в стартовой, и отменить все изменения, которые применены, но не сохранены. Проверьте роутер, прежде чем вносить другие изменения. Чтобы отключить его, выполните на роутере: no system configuration fail-safe timer (не в режиме роутера: no system reboot).

management-outcome-unknown-armed = Изменение управления могло быть применено, а могло и нет. Его таймер восстановления остаётся включённым и вернёт роутер к конфигурации, сохранённой в стартовой, отменив все изменения, которые применены, но не сохранены. Чтобы отключить его, выполните на роутере: no system configuration fail-safe timer (не в режиме роутера: no system reboot).

management-mode-unknown = kcc не может определить, как этот роутер восстановится после потери связи: он не сообщает ни подходящего режима работы, ни таймера отката. Ничего не отправлено.

management-not-sent-armed = Ничего не изменено, но роутер, возможно, всё ещё ведёт обратный отсчёт до отката или перезагрузки. Проверьте таймер восстановления, прежде чем пробовать снова. Чтобы отключить его, выполните на роутере: no system configuration fail-safe timer (не в режиме роутера: no system reboot).

management-not-applied = Ничего не применено, таймер восстановления выключен.

audit-entry-pending = Готово. Журнал аудита занят; запись об этом изменении будет добавлена, как только он освободится.

management-timer-in-use = Ничего не изменено: режим fail-safe на роутере уже был включён или шёл таймер восстановления, заданный не этим изменением. kcc оставляет его включённым. Чтобы выключить, выполните на роутере: no system configuration fail-safe timer.

management-countdown-started = kcc запросил свой таймер и лишь тогда узнал, что режим fail-safe на роутере уже был включён, поэтому больше ничего не отправлено. Идёт обратный отсчёт: по его окончании (300 секунд для одного изменения, по умолчанию 900 для переноса или пресета) роутер перезагрузится и потеряет несохранённые изменения, если не выполнить на нём: no system configuration fail-safe timer (ничего не сохраняет, выключает режим) или system configuration fail-safe commit (сохраняет текущую конфигурацию, оставляет режим включённым).

notify-router-down = [kcc] Роутер { $router } недоступен с { $time }.
notify-router-up = [kcc] Роутер { $router } снова доступен; он был недоступен { $duration }.
notify-router-login = [kcc] Роутер { $router } отклонил вход kcc. Проверьте сохранённый для него пароль.
notify-firmware = [kcc] Для роутера { $router } доступна прошивка { $version }.
notify-new-devices = [kcc] Новые незарегистрированные устройства на роутере { $router }: { $devices }.
notify-client-details = { $name } ({ $address })
notify-change-failed = [kcc] Изменение { $action } на роутере { $router } ({ $actor }) не выполнено.
notify-change-failed-fleet = [kcc] Изменение { $action } ({ $actor }) не выполнено.
notify-change-fail-safe = Таймер защиты роутера всё ещё включён: если изменение не подтвердить, роутер возвращается к конфигурации, сохранённой в стартовой.
notify-account-locked = [kcc] Учётная запись { $user } заблокирована после неудачных входов до { $time }.
notify-audit-repaired = [kcc] Журнал аудита восстановлен: оборванная последняя запись перенесена в { $file }.
notify-audit-stopped = [kcc] Запись журнала аудита остановилась. kcc serve завершает работу.
notify-job-failed = [kcc] Задание { $kind } на роутере { $router } завершилось ошибкой.
notify-job-failed-fleet = [kcc] Задание { $kind } завершилось ошибкой.
notify-dropped = [kcc] Уведомления, которые не удалось вовремя доставить, отброшены: { $count }.
notify-test = [kcc] Тестовое сообщение: уведомления доходят до этого чата.
notify-scheduled-done-policy = [kcc] Запланированное действие «{ $name }» на роутере { $router } включило политику подключения { $policy }.
notify-scheduled-done-backup = [kcc] Запланированное действие «{ $name }» на роутере { $router } сохранило резервную копию стартовой конфигурации.
notify-scheduled-done-reboot = [kcc] Запланированное действие «{ $name }» перезапустило роутер { $router }; он снова отвечает.
notify-scheduled-failed = [kcc] Запланированное действие «{ $name }» на роутере { $router } завершилось ошибкой: { $reason }.
notify-scheduled-skipped = [kcc] Запланированное действие «{ $name }» на роутере { $router } не выполнено: { $reason }.
notify-scheduled-missed = [kcc] Запланированное действие «{ $name }» на роутере { $router } не удалось выполнить вовремя; пропущено запусков: { $count }, последний в { $time }. Пропущенные запуски не наверстываются.
notify-scheduled-paused = [kcc] Запланированное действие «{ $name }» на роутере { $router } приостановлено: { $reason }.
notify-scheduled-interrupted = [kcc] Запланированное действие «{ $name }» на роутере { $router } прервано остановкой kcc и повторно не выполняется.
notify-scheduled-unsaved = Применено на роутере, не сохранено в стартовую конфигурацию: перезагрузка отменит это.
notify-scheduled-reason-router-busy = роутер был занят ещё десять минут после запланированного времени
notify-scheduled-reason-client-unknown = клиент не зарегистрирован на роутере
notify-scheduled-reason-policy-unknown = на роутере нет политики подключения с таким именем
notify-scheduled-reason-did-not-come-back = роутер не ответил снова в течение 15 минут
notify-scheduled-reason-preset-unavailable = шаблон нельзя применить
notify-scheduled-reason-owner-unavailable = его владелец отсутствует, отключён или больше не охватывает этот роутер
notify-scheduled-reason-forbidden = роль владельца больше не разрешает это действие
notify-scheduled-reason-router-removed = роутер удалён из kcc
notify-scheduled-reason-other = ошибка { $reason }
notify-scheduled-done-preset = [kcc] Запланированное действие «{ $name }» на роутере { $router } применило шаблон { $preset } и проверило его.
notify-scheduled-reason-firmware = прошивка роутера старше, чем у шаблона, или не поддерживается
notify-scheduled-reason-documentation-tier = роутер работает на линейке прошивки, поддержанной только по документации, а расписание этого не подтверждает
notify-scheduled-reason-not-ready = шаблону нужны данные или он конфликтует с конфигурацией роутера
notify-scheduled-reason-management-lines = шаблон меняет то, как kcc подключается к роутеру или входит в него
notify-scheduled-reason-wireguard-key = шаблон задаёт закрытый ключ WireGuard
notify-scheduled-reason-preset-failed = шаблон не удалось применить
notify-scheduled-reason-preset-stopped-unsaved = шаблон остановился до проверки всех настроек; отправленное остаётся на роутере, не сохранённым в стартовую конфигурацию
notify-scheduled-reason-preset-state-unknown = запуск не удалось завершить, и состояние роутера неизвестно; проверьте роутер

write-cause-refused = Причина: роутер отклонил изменение.
write-cause-not-applied = Причина: роутер принял изменение, но повторное чтение не показало, что оно применено.
write-cause-unreadable = Причина: kcc не смог прочитать ответ роутера на изменение.
password-not-read-back = Роутер принял пароль. Эта прошивка не сообщает пароли, поэтому прочитать его обратно нельзя.

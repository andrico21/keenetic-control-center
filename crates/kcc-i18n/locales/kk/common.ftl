# Machine-assisted translation - native review pending

common-app-name = Keenetic Control Center
common-yes = Иә
common-no = Жоқ
common-ok = ОК
common-cancel = Бас тарту
common-save = Сақтау
common-apply = Қолдану
common-delete = Жою
common-edit = Өңдеу
common-close = Жабу
common-back = Артқа
common-enabled = Қосулы
common-disabled = Өшірулі
common-unknown = Белгісіз
common-language = Тіл
common-items-count =
    { $count ->
        [one] { $count } элемент
       *[other] { $count } элемент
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
common-percent = { $value }%
common-duration-days = { $count } күн
common-duration-hours = { $count } сағ
common-duration-minutes = { $count } мин
common-duration-seconds = { $count } с

management-disarm-failed = Басқару өзгерісі қолданылды, бірақ оның қалпына келтіру таймерін өшіру мүмкін болмады. Таймерді қосулы деп есептеңіз: роутер бастапқы конфигурацияда сақталған конфигурацияға оралып, қолданылған, бірақ сақталмаған барлық өзгерісті жоюы мүмкін. Келесі өзгерістерді енгізбес бұрын роутерді тексеріңіз. Оны өшіру үшін роутерде орындаңыз: no system configuration fail-safe timer (роутер режимінен тыс: no system reboot).

management-outcome-unknown-armed = Басқару өзгерісі қолданылған болуы да, қолданылмаған болуы да мүмкін. Оның қалпына келтіру таймері қосулы күйде қалады және роутерді бастапқы конфигурацияда сақталған конфигурацияға қайтарады, қолданылған, бірақ сақталмаған барлық өзгерісті жояды. Оны өшіру үшін роутерде орындаңыз: no system configuration fail-safe timer (роутер режимінен тыс: no system reboot).

management-mode-unknown = kcc байланыс үзілгеннен кейін бұл роутердің қалай қалпына келетінін анықтай алмайды: ол жарамды жұмыс режимін де, қайтару таймерін де хабарламайды. Ештеңе жіберілмеді.

management-not-sent-armed = Ештеңе өзгертілмеді, бірақ роутер әлі де кері қайтаруға немесе қайта жүктеуге дейін кері санақ жүргізіп жатуы мүмкін. Қайта әрекет етпес бұрын қалпына келтіру таймерін тексеріңіз. Оны өшіру үшін роутерде орындаңыз: no system configuration fail-safe timer (роутер режимінен тыс: no system reboot).

management-not-applied = Ештеңе қолданылмады, қалпына келтіру таймері өшірулі.

audit-entry-pending = Дайын. Аудит журналы бос емес; бұл өзгеріс туралы жазба ол босаған бойда жазылады.

management-timer-in-use = Ештеңе өзгертілмеді: роутердегі fail-safe режимі әлдеқашан қосулы болды немесе осы өзгеріс орнатпаған қалпына келтіру таймері жүріп тұрды. kcc оны қосулы қалдырады. Өшіру үшін роутерде орындаңыз: no system configuration fail-safe timer.

management-countdown-started = kcc өз таймерін сұрады да, роутердегі fail-safe режимі әлдеқашан қосулы екенін сонда ғана білді, сондықтан басқа ештеңе жіберілмеді. Қазір кері санақ жүріп жатыр: ол біткенде (бір өзгеріс үшін 300 секунд, көшіру немесе пресет үшін әдепкі 900) роутер қайта жүктеліп, сақталмаған өзгерістерді жоғалтады, егер роутерде мынаны орындамасаңыз: no system configuration fail-safe timer (ештеңе сақтамайды, режимді өшіреді) немесе system configuration fail-safe commit (ағымдағы конфигурацияны сақтайды, режимді қосулы қалдырады).

notify-router-down = [kcc] { $router } роутері { $time } бастап қолжетімсіз.
notify-router-up = [kcc] { $router } роутері қайта қолжетімді; ол { $duration } бойы қолжетімсіз болды.
notify-router-login = [kcc] { $router } роутері kcc кіруінен бас тартты. Ол үшін сақталған құпиясөзді тексеріңіз.
notify-firmware = [kcc] { $router } роутері үшін { $version } микробағдарламасы қолжетімді.
notify-new-devices = [kcc] { $router } роутеріндегі тіркелмеген жаңа құрылғылар: { $devices }.
notify-client-details = { $name } ({ $address })
notify-change-failed = [kcc] { $router } роутеріндегі { $action } өзгерісі ({ $actor }) орындалмады.
notify-change-failed-fleet = [kcc] { $action } өзгерісі ({ $actor }) орындалмады.
notify-change-fail-safe = Роутердің қорғаныс таймері әлі қосулы: өзгерісті растамасаңыз, роутер бастапқы конфигурацияда сақталған конфигурацияға оралады.
notify-account-locked = [kcc] { $user } тіркелгісі сәтсіз кірулерден кейін { $time } дейін бұғатталды.
notify-audit-repaired = [kcc] Аудит журналы қалпына келтірілді: үзілген соңғы жазба { $file } файлына жылжытылды.
notify-audit-stopped = [kcc] Аудит журналын жазу тоқтады. kcc serve жұмысын аяқтап жатыр.
notify-job-failed = [kcc] { $router } роутеріндегі { $kind } тапсырмасы қатемен аяқталды.
notify-job-failed-fleet = [kcc] { $kind } тапсырмасы қатемен аяқталды.
notify-dropped = [kcc] Уақытында жеткізілмеген хабарландырулар тасталды: { $count }.
notify-test = [kcc] Сынақ хабары: хабарландырулар осы чатқа жетеді.
notify-scheduled-done-policy = [kcc] { $router } роутеріндегі «{ $name }» жоспарланған әрекеті { $policy } қосылу саясатын орнатты.
notify-scheduled-done-backup = [kcc] { $router } роутеріндегі «{ $name }» жоспарланған әрекеті іске қосу конфигурациясының сақтық көшірмесін жасады.
notify-scheduled-done-reboot = [kcc] «{ $name }» жоспарланған әрекеті { $router } роутерін қайта іске қосты; ол қайта жауап береді.
notify-scheduled-failed = [kcc] { $router } роутеріндегі «{ $name }» жоспарланған әрекеті қатемен аяқталды: { $reason }.
notify-scheduled-skipped = [kcc] { $router } роутеріндегі «{ $name }» жоспарланған әрекеті орындалмады: { $reason }.
notify-scheduled-missed = [kcc] { $router } роутеріндегі «{ $name }» жоспарланған әрекетін уақытында орындау мүмкін болмады; өткізіп алынған іске қосулар: { $count }, соңғысы { $time }. Өткізіп алынған іске қосулар кейін орындалмайды.
notify-scheduled-paused = [kcc] { $router } роутеріндегі «{ $name }» жоспарланған әрекеті тоқтатылды: { $reason }.
notify-scheduled-interrupted = [kcc] { $router } роутеріндегі «{ $name }» жоспарланған әрекеті kcc тоқтағанда үзілді және қайта орындалмайды.
notify-scheduled-unsaved = Роутерде қолданылған, бастапқы конфигурацияға сақталмаған: қайта жүктеу мұны жояды.
notify-scheduled-reason-router-busy = роутер жоспарланған уақыттан кейін он минут бойы бос болмады
notify-scheduled-reason-client-unknown = клиент роутерде тіркелмеген
notify-scheduled-reason-policy-unknown = роутерде мұндай атаулы қосылу саясаты жоқ
notify-scheduled-reason-did-not-come-back = роутер 15 минут ішінде қайта жауап бермеді
notify-scheduled-reason-preset-unavailable = үлгіні қолдану мүмкін емес
notify-scheduled-reason-owner-unavailable = оның иесі жоқ, өшірілген немесе бұл роутерді енді қамтымайды
notify-scheduled-reason-forbidden = иесінің рөлі бұл әрекетке енді рұқсат бермейді
notify-scheduled-reason-router-removed = роутер kcc ішінен жойылды
notify-scheduled-reason-other = қате { $reason }
notify-scheduled-done-preset = [kcc] { $router } роутеріндегі «{ $name }» жоспарланған әрекеті { $preset } үлгісін қолданып, оны тексерді.
notify-scheduled-reason-firmware = роутердің микробағдарламасы үлгінікінен ескі немесе қолдау көрсетілмейді
notify-scheduled-reason-documentation-tier = роутер тек құжаттама бойынша қолдау көрсетілетін микробағдарлама желісінде жұмыс істейді, ал кесте мұны растамайды
notify-scheduled-reason-not-ready = үлгіге деректер қажет немесе ол роутер конфигурациясына қайшы келеді
notify-scheduled-reason-management-lines = үлгі kcc роутерге қалай қосылатынын немесе кіретінін өзгертеді
notify-scheduled-reason-wireguard-key = үлгі WireGuard жабық кілтін орнатады
notify-scheduled-reason-preset-failed = үлгіні қолдану мүмкін болмады
notify-scheduled-reason-preset-stopped-unsaved = үлгі барлық баптау тексерілмей тоқтады; жіберілгені роутерде бастапқы конфигурацияға сақталмай қалады
notify-scheduled-reason-preset-state-unknown = іске қосуды аяқтау мүмкін болмады, роутердің күйі белгісіз; роутерді тексеріңіз

write-cause-refused = Себебі: роутер өзгерісті қабылдамады.
write-cause-not-applied = Себебі: роутер өзгерісті қабылдады, бірақ қайта оқу оның қолданылғанын көрсетпеді.
write-cause-unreadable = Себебі: kcc роутердің өзгеріске берген жауабын оқи алмады.
password-not-read-back = Роутер құпиясөзді қабылдады. Бұл микробағдарлама құпиясөздерді хабарламайды, сондықтан оны кері оқу мүмкін емес.

# Machine-assisted translation - native review pending

common-app-name = Keenetic Control Center
common-yes = Ja
common-no = Nein
common-ok = OK
common-cancel = Abbrechen
common-save = Speichern
common-apply = Übernehmen
common-delete = Löschen
common-edit = Bearbeiten
common-close = Schließen
common-back = Zurück
common-enabled = Aktiviert
common-disabled = Deaktiviert
common-unknown = Unbekannt
common-language = Sprache
common-items-count =
    { $count ->
        [one] { $count } Element
       *[other] { $count } Elemente
    }
common-unit-bytes = { $value } B
common-unit-kilobytes = { $value } KB
common-unit-megabytes = { $value } MB
common-unit-gigabytes = { $value } GB
common-unit-terabytes = { $value } TB
common-unit-bits = { $value } bit/s
common-unit-kilobits = { $value } kbit/s
common-unit-megabits = { $value } Mbit/s
common-unit-gigabits = { $value } Gbit/s
common-percent = { $value } %
common-duration-days = { $count } Tg.
common-duration-hours = { $count } Std.
common-duration-minutes = { $count } Min.
common-duration-seconds = { $count } Sek.

management-disarm-failed = Die Verwaltungsänderung wurde angewendet, aber ihr Wiederherstellungstimer ließ sich nicht abschalten. Betrachten Sie den Timer als weiter aktiv: Der Router kann zur in der Startkonfiguration gespeicherten Konfiguration zurückkehren und alle Änderungen verwerfen, die angewendet, aber nicht gespeichert sind. Prüfen Sie den Router, bevor Sie weitere Änderungen vornehmen. Zum Abschalten führen Sie auf dem Router aus: no system configuration fail-safe timer (außerhalb des Routermodus: no system reboot).

management-outcome-unknown-armed = Die Verwaltungsänderung wurde möglicherweise angewendet, möglicherweise nicht. Ihr Wiederherstellungstimer bleibt aktiv und setzt den Router auf die in der Startkonfiguration gespeicherte Konfiguration zurück; alle Änderungen, die angewendet, aber nicht gespeichert sind, gehen verloren. Zum Abschalten führen Sie auf dem Router aus: no system configuration fail-safe timer (außerhalb des Routermodus: no system reboot).

management-mode-unknown = kcc kann nicht erkennen, wie sich dieser Router nach einem Verbindungsverlust wiederherstellen würde: Er meldet weder einen verwendbaren Betriebsmodus noch einen Fail-safe-Timer. Es wurde nichts gesendet.

management-not-sent-armed = Es wurde nichts geändert, aber der Router zählt möglicherweise noch bis zu einem Rollback oder Neustart herunter. Prüfen Sie den Wiederherstellungstimer, bevor Sie es erneut versuchen. Zum Abschalten führen Sie auf dem Router aus: no system configuration fail-safe timer (außerhalb des Routermodus: no system reboot).

management-not-applied = Es wurde nichts übernommen, und der Wiederherstellungstimer ist aus.

audit-entry-pending = Erledigt. Das Audit-Protokoll ist belegt; der Eintrag zu dieser Änderung wird geschrieben, sobald es frei ist.

management-timer-in-use = Nichts wurde geändert: Der Fail-safe-Modus des Routers war bereits eingeschaltet oder ein nicht von dieser Änderung gesetzter Wiederherstellungstimer lief. kcc lässt ihn an. Zum Ausschalten auf dem Router ausführen: no system configuration fail-safe timer.

management-countdown-started = kcc hat seinen Timer angefordert und erst dann erfahren, dass der Fail-safe-Modus des Routers bereits eingeschaltet war; sonst wurde nichts gesendet. Jetzt läuft ein Countdown: Nach seinem Ablauf (300 Sekunden bei einer Änderung, standardmäßig 900 bei Migration oder Vorlage) startet der Router neu und verwirft ungespeicherte Änderungen, außer Sie führen auf dem Router aus: no system configuration fail-safe timer (speichert nichts, schaltet den Modus aus) oder system configuration fail-safe commit (speichert die laufende Konfiguration, lässt den Modus an).

notify-router-down = [kcc] Router { $router } ist seit { $time } nicht erreichbar.
notify-router-up = [kcc] Router { $router } ist wieder erreichbar; er war { $duration } nicht erreichbar.
notify-router-login = [kcc] Router { $router } hat die Anmeldung von kcc abgelehnt. Prüfen Sie das für ihn gespeicherte Passwort.
notify-firmware = [kcc] Für Router { $router } ist die Firmware { $version } verfügbar.
notify-new-devices = [kcc] Neue nicht registrierte Geräte an Router { $router }: { $devices }.
notify-client-details = { $name } ({ $address })
notify-change-failed = [kcc] Die Änderung { $action } an Router { $router } durch { $actor } ist fehlgeschlagen.
notify-change-failed-fleet = [kcc] Die Änderung { $action } durch { $actor } ist fehlgeschlagen.
notify-change-fail-safe = Der Fail-Safe-Timer des Routers ist noch aktiv: Wird die Änderung nicht bestätigt, kehrt zur in der Startkonfiguration gespeicherten Konfiguration zurück der Router.
notify-account-locked = [kcc] Das Konto { $user } ist nach fehlgeschlagenen Anmeldungen bis { $time } gesperrt.
notify-audit-repaired = [kcc] Das Audit-Protokoll wurde repariert: Ein abgeschnittener letzter Eintrag wurde nach { $file } verschoben.
notify-audit-stopped = [kcc] Der Audit-Schreiber wurde beendet. kcc serve fährt herunter.
notify-job-failed = [kcc] Der Auftrag { $kind } an Router { $router } ist fehlgeschlagen.
notify-job-failed-fleet = [kcc] Der Auftrag { $kind } ist fehlgeschlagen.
notify-dropped = [kcc] Benachrichtigungen, die nicht rechtzeitig zugestellt werden konnten, wurden verworfen: { $count }.
notify-test = [kcc] Testnachricht: Benachrichtigungen erreichen diesen Chat.
notify-scheduled-done-policy = [kcc] Die geplante Aktion „{ $name }“ hat an Router { $router } die Verbindungsrichtlinie { $policy } gesetzt.
notify-scheduled-done-backup = [kcc] Die geplante Aktion „{ $name }“ hat die Startkonfiguration von Router { $router } gesichert.
notify-scheduled-done-reboot = [kcc] Die geplante Aktion „{ $name }“ hat Router { $router } neu gestartet; er antwortet wieder.
notify-scheduled-failed = [kcc] Die geplante Aktion „{ $name }“ an Router { $router } ist fehlgeschlagen: { $reason }.
notify-scheduled-skipped = [kcc] Die geplante Aktion „{ $name }“ an Router { $router } wurde nicht ausgeführt: { $reason }.
notify-scheduled-missed = [kcc] Die geplante Aktion „{ $name }“ an Router { $router } konnte nicht rechtzeitig laufen; verpasste Läufe: { $count }, der letzte um { $time }. Verpasste Läufe werden nicht nachgeholt.
notify-scheduled-paused = [kcc] Die geplante Aktion „{ $name }“ an Router { $router } wurde angehalten: { $reason }.
notify-scheduled-interrupted = [kcc] Die geplante Aktion „{ $name }“ an Router { $router } wurde beim Beenden von kcc unterbrochen und wird nicht wiederholt.
notify-scheduled-unsaved = Auf dem Router angewendet, nicht in der Startkonfiguration gespeichert: Ein Neustart macht es rückgängig.
notify-scheduled-reason-router-busy = der Router war bis zehn Minuten nach der geplanten Zeit belegt
notify-scheduled-reason-client-unknown = der Client ist am Router nicht registriert
notify-scheduled-reason-policy-unknown = der Router hat keine Verbindungsrichtlinie dieses Namens
notify-scheduled-reason-did-not-come-back = der Router hat innerhalb von 15 Minuten nicht wieder geantwortet
notify-scheduled-reason-preset-unavailable = die Vorlage kann nicht angewendet werden
notify-scheduled-reason-owner-unavailable = ihr Besitzer fehlt, ist deaktiviert oder umfasst den Router nicht mehr
notify-scheduled-reason-forbidden = die Rolle ihres Besitzers erlaubt die Aktion nicht mehr
notify-scheduled-reason-router-removed = der Router wurde aus kcc entfernt
notify-scheduled-reason-other = Fehler { $reason }
notify-scheduled-done-preset = [kcc] Die geplante Aktion „{ $name }“ hat an Router { $router } die Vorlage { $preset } angewendet und geprüft.
notify-scheduled-reason-firmware = die Firmware des Routers ist älter als die der Vorlage oder wird nicht unterstützt
notify-scheduled-reason-documentation-tier = der Router läuft mit einer nur nach Dokumentation unterstützten Firmware-Linie, die der Zeitplan nicht bestätigt
notify-scheduled-reason-not-ready = die Vorlage braucht Eingaben oder widerspricht der Konfiguration des Routers
notify-scheduled-reason-management-lines = die Vorlage ändert, wie kcc den Router erreicht oder sich dort anmeldet
notify-scheduled-reason-wireguard-key = die Vorlage setzt einen privaten WireGuard-Schlüssel
notify-scheduled-reason-preset-failed = die Vorlage konnte nicht angewendet werden
notify-scheduled-reason-preset-stopped-unsaved = die Vorlage hielt an, bevor alle Einstellungen geprüft waren; das Gesendete bleibt ungespeichert auf dem Router
notify-scheduled-reason-preset-state-unknown = der Lauf konnte nicht abgeschlossen werden, und der Zustand des Routers ist unbekannt; prüfen Sie den Router

write-cause-refused = Ursache: Der Router hat die Änderung abgelehnt.
write-cause-not-applied = Ursache: Der Router hat die Änderung angenommen, aber das erneute Auslesen zeigt sie nicht als übernommen.
write-cause-unreadable = Ursache: kcc konnte die Antwort des Routers auf die Änderung nicht lesen.
password-not-read-back = Der Router hat das Passwort angenommen. Diese Firmware meldet keine Passwörter, daher kann es nicht zurückgelesen werden.

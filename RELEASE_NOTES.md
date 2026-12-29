# 0.2.1 – Stable

- Inhaltlich wie 0.2.0: keine Änderung am Modul, an den Sicherheits- und Kompatibilitätseigenschaften oder an den Update-Wegen. Der Abschnitt zu 0.2.0 gilt unverändert.
- Grund für die neue Nummer: Beim Veröffentlichen von 0.2.0 bestand bereits ein Git-Tag `0.2.0` auf einem älteren Commit. Die Images von 0.2.0 stammen vom geprüften Stand, der Git-Tag verweist aber nicht darauf. Bitte 0.2.1 verwenden.
- Die Veröffentlichung bricht jetzt vor dem ersten Schreibzugriff ab, wenn der Git-Tag oder ein Release der Version schon existiert oder sich das nicht prüfen lässt.

# 0.2.0 – Stable

Erste stabile Version der 0.2-Reihe. Das Modul entspricht funktional 0.2.0-rc.6; die Änderungen der Release Candidates stehen darunter.

- Gegenüber 0.1.3 entfallen die Anwendungsgeräte, die zentrale MFA, die Zertifikatsanmeldung, föderierte IdPs und das Konto-Theme `ns8`.
- **Update:** Von 0.1.3 direkt auf 0.2.0. War die Zertifikatsanmeldung aktiv, werden beim ersten Start ihr Login-Ablauf, die Geräte-Zertifikate und die Routen-Einstellungen entfernt; die Anmeldung läuft wieder über den Standard-Ablauf mit Passwort. Vorabversionen 0.1.4-rc.1 bis rc.12 mit zentraler MFA zuerst auf 0.1.4-rc.18 aktualisieren.
- Beim Update von einer Version vor 0.2.0-rc.3 wird die Datenbank einmalig auf das neue PostgreSQL-Image überführt.

# 0.2.0-rc.6 – Datenbank-Umzug und Guardian-Status

- **Datenbank-Umzug auf Alpine-PostgreSQL (Update-Hook `75postgres-alpine`) abgesichert:** Vor dem letzten Dump werden Keycloak und Keycloak-Init stillgelegt und am Neustart gehindert, der alte Datenbankserver bleibt für den Dump erhalten. Der Dump wird vor jedem Eingriff als unveränderliches Original gesichert (`state/idp.pg_dump.original*`); eine dauerhafte Phasendatei hält fest, ob das Modul vorher lief. Nach einem Abbruch (auch bei fehlendem oder teilweise angelegtem Datenverzeichnis, auch wiederholt) setzt der nächste Lauf aus dem Original fort; die Marke wird erst nach geprüftem Import gesetzt. Ein vor dem Update gestopptes Modul bleibt auch nach einem Fehlversuch und Wiederholung gestoppt.
- **Guardian-Status zeigt den Zustand der Ausgangswarteschlange:** Belegung des Producer-Ordners, ungültige Dateien und Rückstand erscheinen im Status; eine Kapazitätsstörung setzt den Zustand auf `degraded`. Das Hilfsprogramm `runagent guardian-outbox-recover` verschiebt ungültige Dateien begrenzt (je Lauf und insgesamt, auch innerhalb eines Laufs) in den Ordner `idp-guardian-outbox-invalid` neben dem Producer-Ordner, ohne zu löschen oder Zeitstempel zu ändern.

# 0.2.0-rc.5 – Digest-Pins

- Das PostgreSQL-Runtime-Image und das Maven-Build-Image sind per Digest gepinnt (Renovate-Pins). Keine Änderung am Verhalten.

# 0.2.0-rc.4 – Renovate

- Renovate pinnt die Basis-Images (PostgreSQL-Runtime, Keycloak) per Digest und meldet damit auch neue Builds desselben Tags mit Sicherheitsupdates. Keine Änderung am Modul selbst.

# 0.2.0-rc.3 – PostgreSQL auf Alpine, Keycloak mit Sicherheitsupdates

- PostgreSQL 18.7 läuft auf Alpine (statt Debian) mit aktuellen Alpine-Updates. Bestehende Instanzen werden beim Update einmalig per logischem Dump in ein neues Datenverzeichnis überführt (Update-Hook `75postgres-alpine`); der Dump bleibt bis zum erfolgreichen Restore als `state/idp.pg_dump.before-alpine` erhalten. Grund: andere C-Bibliothek, die Sortierung der Indizes unterscheidet sich, ein Datenverzeichnis darf nicht weiterverwendet werden. Backup und Restore (Dump) sind unverändert und lesen auch Sicherungen früherer Versionen.
- Das Keycloak-Image erhält die Sicherheitsupdates der RPM-Pakete (nss, nspr, sqlite), die das Upstream-Image noch nicht enthält; eine UBI-Build-Stufe installiert sie in das Upstream-Dateisystem. Keycloak selbst bleibt unverändert.

# 0.2.0-rc.2 – ehrliche Guardian-Statusanzeige, PostgreSQL-Runtime

- `get-guardian-status` und `configure-guardian` melden, was der Sender wirklich weiß: `state` (`disabled`, `configured_unverified`, `delivering`, `degraded`), `end_to_end_verified` (wahr, sobald Guardian mindestens ein Ereignis mit der aktuellen Konfiguration bestätigt hat), Zeitpunkte von letztem Versuch und letzter Zustellung, Zähler, wartende und abgelehnte Ereignisse und die Fehlerklasse des letzten Laufs. Eine neue Konfiguration beginnt die Prüfung neu. Ob eine Adresse gesperrt wurde, entscheidet und zeigt Guardian.
- PostgreSQL läuft aus einem eigenen Runtime-Image (`idp-reworked-runtime/postgres`): das gepinnte Upstream-Image 18.7 ohne gnupg-Reste, mit `setpriv`-Wrapper statt des veralteten gosu-Binarys und mit aktuellen Debian-Sicherheitsupdates. Version, Datenverzeichnis und Locale-Dateien bleiben unverändert.

# 0.2.0-rc.1 – Neuaufbau: nur benötigte Funktionen

- **Entfallen:** Anwendungsgeräte (Geräteseite der Account-Konsole, Geräte-Bridge, Aktion/Attribut `app_devices_url` – wird beim Registrieren noch angenommen und ignoriert), die Aufräumcodes für zentrale MFA, Zertifikatsanmeldung und externe Identitätsanbieter, der Prototyp-Ordner und alte Release-Berichte.
- **Bleibt:** Client-Gruppenregel, Guardian-Anbindung, Site-Policies, Backup/Restore, Gitea- und Vaultwarden-Registrierung (Vertragsflächen unverändert).
- **Update:** Realms mit dem Account-Theme `ns8` werden beim ersten Start auf die Standard-Account-Konsole zurückgesetzt. Instanzen vor 0.1.4-rc.13 zuerst auf 0.1.4-rc.18 aktualisieren.
- Altstand als Tag `legacy-0.1.4-rc.18`.

# 0.1.4-rc.18 – Build-Abhängigkeiten

- Node.js 26.15.1, Maven 3.10.3 (Build-Images), `tar` 8.2.1 und `axios` 1.23.0 (UI-Build), Renovate-Runner 45.54.4 in der CI. Keine Laufzeitänderung des Moduls.

# 0.1.4-rc.17 – Keycloak 26.8.4

- Keycloak 26.8.3 → 26.8.4 (Laufzeit-Image, Provider-Abhängigkeiten, Account-Konsole mit neu geprüfter Archiv-Prüfsumme).

# 0.1.4-rc.16 – UI-Abhängigkeiten

- Build-Abhängigkeiten der Verwaltungsoberfläche: `undici` 6.29.2, `immutable` 5.2.1, `source-map-js` 1.3.0 (zusammen mit den von Renovate zusammengeführten Updates `postcss` 8.5.35, `nanoid` 3.3.20). Keine Laufzeitänderung des Moduls.

# 0.1.4-rc.15 – UI-Abhängigkeiten

- Sicherheits-Updates der Build-Abhängigkeiten der Verwaltungsoberfläche: `tar` 8.1.12, `undici` 6.29.1, `immutable` 5.1.8, `loader-utils` 1.4.2, `minimist`, `json5`, `semver`, `postcss`, `nanoid`, `source-map-js`, `postcss-selector-parser`. Keine Laufzeitänderung des Moduls. `vue` und `vue-i18n` bleiben: die Korrekturen gibt es nur für Vue 3.

# 0.1.4-rc.14 – Keycloak 26.8.3 und UI-Abhängigkeiten

- Keycloak 26.8.2 → 26.8.3 (Laufzeit-Image, Provider-Abhängigkeiten, Account-Konsole mit neu geprüfter Archiv-Prüfsumme), `@carbon/icons-vue` 10.143.0, `core-js` 3.52.0.

# 0.1.4-rc.13 – Zentrale MFA entfernt

- Die zentrale Passwort-+-TOTP-Anmeldung (MFA) ist entfernt. Zwei-Faktor-Anmeldung gehört in die jeweilige Anwendung (z. B. Gitea, Vaultwarden) und wird dort vom Benutzer selbst aktiviert. Weg fallen: Keycloak-Authenticatoren und Token-Gate, die Aktionen `get-mfa-policy`/`alter-mfa-policy`/`get-mfa-users`/`reset-user-mfa`, die Seite **MFA**, das Feld `mfa` in `get-client-access` und die zugehörigen Rollenfreigaben.
- Beim Update (und beim Wiederherstellen einer älteren Sicherung) räumt der nächste Keycloak-Start auf: Realm-Attribute `ns8.mfa.*`, die Anmeldeabläufe „ns8 password totp v1“ und „ns8 mfa forms v1“ (vorher zurück auf `browser`), die Required Action „ns8-mfa-completion“, die Token-Gate-Mapper aller Clients sowie die TOTP-Zugangsdaten und offenen TOTP-Einrichtungen der Benutzer. Der Realm bleibt dabei geschlossen und wird erst nach vollständigem Aufräumen wieder geöffnet.
- Reihenfolge: Anwendungen, die die zentrale MFA verlangen (Gitea `central_auth=idp_mfa`), vorher auf ihre eigene Anmeldung umstellen, sonst ist deren SSO danach blockiert.

# 0.1.4-rc.12 – Zertifikatsanmeldung entfernt: Aufräumen bei deaktivierter Route

- Wurde Traefik vor dem IdP aktualisiert oder die Admin-Route zuerst umgeschrieben, deaktiviert Traefik die Haupt-Route wegen abweichender TLS-Optionen, und `get-route` liefert nichts. Das Aufräumen baut die Haupt-Route dann wie `configure-module` aus Hostname, Port und Let's-Encrypt-Einstellung neu auf, ohne Zertifikatsoptionen.

# 0.1.4-rc.11 – Zertifikatsanmeldung entfernt: Routen-Aufräumen korrigiert

- rc.10 räumte die Realm-Einstellungen auf, ließ aber die Routen (`client_certificates`, Zertifikats-Header, TLS-Option) stehen, weil Traefik `set-route` die gespeicherten Werte beibehält, wenn ein Feld fehlt. Jetzt wird die Option ausdrücklich auf `false` gesetzt und die Header werden vollständig ersetzt.

# 0.1.4-rc.10 – Zertifikatsanmeldung entfernt

- Die optionale Anmeldung mit Gerätezertifikat ist entfernt: Keycloak-Authenticator, Aktionen `get-certificates`/`alter-certificates`, Seite **Zertifikate** und der Traefik-Eintrag `client_certificates` fallen weg. Passwort-Anmeldung, zentrale MFA, Gruppenregeln und Anwendungsgeräte sind unverändert.
- Beim Update (und beim Wiederherstellen einer älteren Sicherung) räumt der nächste Keycloak-Start auf: Realm-Attribute `ns8.x509.*` einschließlich registrierter Gerätezertifikate, den Browser-Flow „ns8 certificate browser“ (vorher zurück auf `browser`), den LDAP-Mapper `ns8-account-state`, die drei Zertifikats-Header der IdP-Routen, `client_certificates` an den Routen und die Datei `x509-proxy-secret`.
- Wer die Funktion nutzt, sollte das Update zuerst auf dem IdP einspielen und danach Traefik (traefik-reworked ab 4.2.10 kennt `client_certificates` nicht mehr).

# 0.1.4-rc.8 – Anwendungsgeräte: SSO-Sitzung beenden, neues Layout

- Neuer Button **Widerrufen und SSO-Sitzung beenden**: widerruft das Gerät und beendet zusätzlich alle SSO-Sitzungen des Benutzers, damit z. B. die Webvault nicht sofort wieder stillschweigend angemeldet wird. Der Benutzer wird danach auch von der Kontoseite und anderen SSO-Anwendungen abgemeldet. Der bisherige Button **Widerrufen** bleibt unverändert. API: optionales boolesches `end_sso` im Widerrufs-Request; die Antwort enthält `sso_ended`.
- Geräteseite als Karten statt unformatierter Liste: Gerätename, Gerätetyp als Label (statt Zahl), lokal formatierte Zeitangaben.

# 0.1.4-rc.7 – Geräte-Bridge für Anwendungen auf demselben Knoten

Behebt „Device management is currently unavailable for this application.“, wenn Vaultwarden (oder eine andere Anwendung mit Geräte-Bridge) auf demselben NS8-Knoten wie der IdP läuft: Der Keycloak-Pod (pasta) erreichte die öffentliche Adresse des eigenen Knotens nicht. Der Bridge-Host wird jetzt für Module auf demselben Knoten auf den Host-Gateway abgebildet (Vorgabe `--add-host … :host-gateway` am Pod, vor dem Pod-Start durch `idp-prepare-network` aus dem gespeicherten Zustand erzeugt). Nach Registrierung oder Update wird bei geänderter Zuordnung einmalig ein verzögerter Pod-Neustart eingeplant (kurze Keycloak-Unterbrechung); ohne Änderung kein Neustart.

# Vorbereitung 0.1.4-rc.6 – Anwendungsgeräte

Noch kein veröffentlichtes Release und keine Rolloutfreigabe. Begleitänderung: Vaultwarden Reworked mit Geräte-Bridge (Vorbereitung 0.1.7-rc.2).

- Neue native Kontoseite **Anwendungsgeräte** (Deutsch/Englisch), getrennt von den aktiven Keycloak-SSO-Sitzungen. Zeigt registrierte Geräte unterstützter Anwendungen, letzte bekannte Aktivität und Einzelwiderruf.
- Serverseitige Identitätszuordnung aus dem authentifizierten Konto, keine E-Mail-Zuordnung und keine Anwendungstokens im Browser. Eng begrenzte HTTPS/HMAC-Verbindung mit festen registrierten Endpunkten, strikter Zertifikatsprüfung, Antwortgrößen- und Zeitlimits.
- Gerätebezeichnungen werden begrenzt und als Text dargestellt; Gerätekennungen bleiben unverändert. Drittanbieter-Kontothemes werden nicht überschrieben; deren Integration ist separat erforderlich.
- Zentrale MFA-Policy, vorhandene SSO-Sitzungsgrenzen, Zertifikatsanmeldung und die bisherige Gruppenprüfung werden durch die Geräteübersicht nicht verändert.

Prüfstand: lokale Python-/Java-Tests, vollständiger Runtimebuild, echte native Kontoseite einschließlich Berechtigungs-/TLS-Negativfällen sowie kombinierter Browser-/PostgreSQL-/Vaultwarden-Test gegen veröffentlichte unveränderliche Testkandidaten erfolgreich. Geänderte Runtimes bestehen außerdem die bestehenden Samba/LDAP/OIDC-Protokolltests. Laufende vollständige Hosted-/NS8-Abnahme bleibt separat; keine pauschale Restore-/Android-Abnahme daraus ableiten.

Bei später freigegebener Aktualisierung zuerst dieses IdP-Modul, danach das passende Vaultwarden-Modul aktualisieren. Bestehende Instanzen aktualisieren, keine zweite Instanz anlegen. Registrierte Anwendungsgeräte sind kein Online-Präsenzsignal; lokale Offline-Tresorkopien können nicht aus der Ferne gelöscht werden.

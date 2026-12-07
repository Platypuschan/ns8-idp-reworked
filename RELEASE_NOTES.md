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

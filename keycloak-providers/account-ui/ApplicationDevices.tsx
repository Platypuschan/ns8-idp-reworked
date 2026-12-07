import { useEnvironment } from "@keycloak/keycloak-ui-shared";
import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Alert, Button, Card, CardBody, CardTitle, DescriptionList, DescriptionListDescription, DescriptionListGroup, DescriptionListTerm, Label, Modal, PageSection, Title } from "@patternfly/react-core";
import type { AccountEnvironment } from "../index";

type Device = { id: string; name: string; type: string | number; createdAt: string; lastActiveAt: string; status: "registered" };
type Application = { id: string; name: string; available: boolean; devices: Device[] };
const TYPES: Record<number, string> = { 0: "Android", 1: "iOS", 2: "Chrome extension", 3: "Firefox extension", 4: "Opera extension", 5: "Edge extension",
  6: "Windows desktop", 7: "macOS desktop", 8: "Linux desktop", 9: "Chrome", 10: "Firefox", 11: "Opera", 12: "Edge", 13: "Internet Explorer",
  14: "Web browser", 15: "Android (Amazon)", 16: "Windows (UWP)", 17: "Safari", 18: "Vivaldi", 19: "Vivaldi extension", 20: "Safari extension",
  21: "SDK", 22: "Server", 23: "Windows CLI", 24: "macOS CLI", 25: "Linux CLI", 26: "DuckDuckGo" };
const typeLabel = (type: string | number) => typeof type === "number" && TYPES[type] ? TYPES[type] : String(type);
const when = (value: string, language: string) => {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString(language, { dateStyle: "medium", timeStyle: "short" });
};
const en = {
  title: "Application devices", intro: "Registered application devices are separate from your single sign-on sessions. Revoking a device does not sign you out of other devices or applications.",
  empty: "No registered devices.", noApps: "No applications support device management.", unavailable: "Device management is currently unavailable for this application.",
  error: "The request could not be completed. Refresh the list and try again.", reload: "Refresh", revoke: "Revoke", confirm: "Revoke device", cancel: "Cancel",
  revokeSso: "Revoke and end SSO session", confirmSso: "Revoke device and end SSO sessions",
  explanationSso: "This revokes the device and also ends all your single sign-on sessions, so web applications cannot sign you in again silently. You will be signed out of this page and of every other application that uses single sign-on. Local locked or offline copies of a vault cannot be erased remotely.",
  ssoFailed: "The device was revoked, but your single sign-on sessions could not be ended. Sign out manually.",
  explanation: "This revokes this application's device authorization. Local locked or offline copies of a vault cannot be erased remotely.",
  created: "Registered", active: "Last active", type: "Device type", status: "Registered", loading: "Loading…",
};
const de: typeof en = {
  title: "Anwendungsgeräte", intro: "Registrierte Anwendungsgeräte sind von Ihren Single-Sign-on-Sitzungen getrennt. Der Widerruf eines Geräts meldet andere Geräte oder Anwendungen nicht ab.",
  empty: "Keine registrierten Geräte.", noApps: "Keine Anwendung unterstützt die Geräteverwaltung.", unavailable: "Die Geräteverwaltung dieser Anwendung ist derzeit nicht verfügbar.",
  error: "Die Anfrage konnte nicht abgeschlossen werden. Aktualisieren Sie die Liste und versuchen Sie es erneut.", reload: "Aktualisieren", revoke: "Widerrufen", confirm: "Gerät widerrufen", cancel: "Abbrechen",
  revokeSso: "Widerrufen und SSO-Sitzung beenden", confirmSso: "Gerät widerrufen und SSO-Sitzungen beenden",
  explanationSso: "Dies widerruft das Gerät und beendet zusätzlich alle Ihre Single-Sign-on-Sitzungen, damit Web-Anwendungen Sie nicht stillschweigend erneut anmelden. Sie werden auf dieser Seite und in jeder anderen Anwendung mit Single Sign-on abgemeldet. Lokale gesperrte oder offline gespeicherte Tresorkopien können nicht aus der Ferne gelöscht werden.",
  ssoFailed: "Das Gerät wurde widerrufen, aber Ihre Single-Sign-on-Sitzungen konnten nicht beendet werden. Melden Sie sich manuell ab.",
  explanation: "Dies widerruft die Geräteautorisierung dieser Anwendung. Lokale gesperrte oder offline gespeicherte Tresorkopien können nicht aus der Ferne gelöscht werden.",
  created: "Registriert", active: "Zuletzt aktiv", type: "Gerätetyp", status: "Registriert", loading: "Wird geladen…",
};

/** Linked into the upstream account bundle: exactly the same environment context. */
export default function ApplicationDevices() {
  const { keycloak, environment } = useEnvironment<AccountEnvironment>();
  const { i18n } = useTranslation();
  const text = i18n.language.startsWith("de") ? de : en;
  const [applications, setApplications] = useState<Application[]>();
  const [error, setError] = useState(false);
  const [busy, setBusy] = useState(false);
  const [ssoFailed, setSsoFailed] = useState(false);
  const [selected, setSelected] = useState<{ app: Application; device: Device; endSso: boolean }>();
  const generation = useRef(0);
  const mounted = useRef(true);
  const endpoint = `${environment.serverBaseUrl}/realms/${encodeURIComponent(environment.realm)}/ns8-app-devices`;
  const call = useCallback(async (path: string, body?: object, signal?: AbortSignal) => {
    await keycloak.updateToken(30);
    if (!keycloak.authenticated || !keycloak.token) throw new Error("Authentication required");
    const response = await fetch(endpoint + path, {
      method: body ? "POST" : "GET", credentials: "omit", cache: "no-store", redirect: "error", signal,
      headers: { Authorization: `Bearer ${keycloak.token}`, ...(body ? { "Content-Type": "application/json" } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!response.ok) throw new Error("Device request failed");
    return response.json();
  }, [keycloak, endpoint]);
  const reload = useCallback(async (signal?: AbortSignal) => {
    const current = ++generation.current;
    setBusy(true); setError(false);
    try {
      const result = await call("", undefined, signal);
      if (mounted.current && current === generation.current) setApplications(result.applications);
    } catch {
      if (mounted.current && current === generation.current && !signal?.aborted) { setApplications(undefined); setError(true); }
    } finally { if (mounted.current && current === generation.current) setBusy(false); }
  }, [call]);
  useEffect(() => {
    mounted.current = true;
    const controller = new AbortController(); void reload(controller.signal);
    return () => { mounted.current = false; generation.current++; controller.abort(); };
  }, [reload]);
  const revoke = async () => {
    if (!selected || busy) return;
    const target = selected; setBusy(true); setError(false); setSsoFailed(false); generation.current++;
    try {
      const result = await call(`/${encodeURIComponent(target.app.id)}/revoke`,
        target.endSso ? { device_id: target.device.id, end_sso: true } : { device_id: target.device.id });
      if (result.revoked !== true || result.device_id !== target.device.id) throw new Error("Unconfirmed revocation");
      if (target.endSso && result.sso_ended === true) { void keycloak.logout(); return; }
      if (mounted.current) {
        setSelected(undefined); await reload();
        if (target.endSso) setSsoFailed(true);
      }
    } catch {
      if (mounted.current) { setError(true); setSelected(undefined); setApplications(undefined); }
    } finally { if (mounted.current) setBusy(false); }
  };
  const language = i18n.language;
  return <PageSection>
    <Title headingLevel="h1" size="2xl">{text.title}</Title>
    <p style={{ maxWidth: "60rem", margin: "0.5rem 0 1rem" }}>{text.intro}</p>
    {error && <Alert variant="danger" isInline title={text.error} style={{ marginBottom: "1rem" }} />}
    {ssoFailed && <Alert variant="warning" isInline title={text.ssoFailed} style={{ marginBottom: "1rem" }} />}
    <Button type="button" variant="secondary" isDisabled={busy} onClick={() => void reload()}>{text.reload}</Button>
    {busy && <p role="status">{text.loading}</p>}
    {applications?.length === 0 && <p style={{ marginTop: "1rem" }}>{text.noApps}</p>}
    {applications?.map(app => <section key={app.id} style={{ marginTop: "2rem" }}>
      <Title headingLevel="h2" size="xl" style={{ marginBottom: "1rem" }}>{app.name}</Title>
      {!app.available ? <p>{text.unavailable}</p> : app.devices.length === 0 ? <p>{text.empty}</p> :
        <ul style={{ listStyle: "none", padding: 0, margin: 0, display: "grid", gap: "1rem", gridTemplateColumns: "repeat(auto-fill, minmax(20rem, 1fr))" }}>
        {app.devices.map(device => <li key={device.id}>
          <Card isFullHeight>
            <CardTitle>{device.name}</CardTitle>
            <CardBody>
              <Label color="blue" isCompact style={{ marginBottom: "0.75rem" }}>{typeLabel(device.type)}</Label>
              <DescriptionList isCompact isHorizontal>
                <DescriptionListGroup><DescriptionListTerm>{text.created}</DescriptionListTerm><DescriptionListDescription>{when(device.createdAt, language)}</DescriptionListDescription></DescriptionListGroup>
                <DescriptionListGroup><DescriptionListTerm>{text.active}</DescriptionListTerm><DescriptionListDescription>{when(device.lastActiveAt, language)}</DescriptionListDescription></DescriptionListGroup>
              </DescriptionList>
              <div style={{ display: "flex", flexWrap: "wrap", gap: "0.5rem", marginTop: "1rem" }}>
                <Button type="button" variant="danger" isDisabled={busy} onClick={() => setSelected({ app, device, endSso: false })}>{text.revoke}</Button>
                <Button type="button" variant="secondary" isDanger isDisabled={busy} onClick={() => setSelected({ app, device, endSso: true })}>{text.revokeSso}</Button>
              </div>
            </CardBody>
          </Card>
        </li>)}
      </ul>}
    </section>)}
    <Modal title={selected?.endSso ? text.confirmSso : text.confirm} isOpen={!!selected} onClose={() => !busy && setSelected(undefined)}
      actions={[
        <Button type="button" key="revoke" variant="danger" isDisabled={busy} onClick={() => void revoke()}>{selected?.endSso ? text.confirmSso : text.confirm}</Button>,
        <Button type="button" key="cancel" variant="link" isDisabled={busy} onClick={() => setSelected(undefined)}>{text.cancel}</Button>,
      ]}>
      <p>{selected?.app.name}: {selected?.device.name}</p><p>{selected?.endSso ? text.explanationSso : text.explanation}</p>
    </Modal>
  </PageSection>;
}

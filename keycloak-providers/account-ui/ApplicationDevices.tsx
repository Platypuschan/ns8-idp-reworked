import { useEnvironment } from "@keycloak/keycloak-ui-shared";
import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Alert, Button, Modal, PageSection, Title } from "@patternfly/react-core";
import type { AccountEnvironment } from "../index";

type Device = { id: string; name: string; type: string | number; createdAt: string; lastActiveAt: string; status: "registered" };
type Application = { id: string; name: string; available: boolean; devices: Device[] };
const en = {
  title: "Application devices", intro: "Registered application devices are separate from your single sign-on sessions. Revoking a device does not sign you out of other devices or applications.",
  empty: "No registered devices.", noApps: "No applications support device management.", unavailable: "Device management is currently unavailable for this application.",
  error: "The request could not be completed. Refresh the list and try again.", reload: "Refresh", revoke: "Revoke", confirm: "Revoke device", cancel: "Cancel",
  explanation: "This revokes this application's device authorization. Local locked or offline copies of a vault cannot be erased remotely.",
  created: "Registered", active: "Last active", type: "Device type", status: "Registered", loading: "Loading…",
};
const de: typeof en = {
  title: "Anwendungsgeräte", intro: "Registrierte Anwendungsgeräte sind von Ihren Single-Sign-on-Sitzungen getrennt. Der Widerruf eines Geräts meldet andere Geräte oder Anwendungen nicht ab.",
  empty: "Keine registrierten Geräte.", noApps: "Keine Anwendung unterstützt die Geräteverwaltung.", unavailable: "Die Geräteverwaltung dieser Anwendung ist derzeit nicht verfügbar.",
  error: "Die Anfrage konnte nicht abgeschlossen werden. Aktualisieren Sie die Liste und versuchen Sie es erneut.", reload: "Aktualisieren", revoke: "Widerrufen", confirm: "Gerät widerrufen", cancel: "Abbrechen",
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
  const [selected, setSelected] = useState<{ app: Application; device: Device }>();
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
    const target = selected; setBusy(true); setError(false); generation.current++;
    try {
      const result = await call(`/${encodeURIComponent(target.app.id)}/revoke`, { device_id: target.device.id });
      if (result.revoked !== true || result.device_id !== target.device.id) throw new Error("Unconfirmed revocation");
      if (mounted.current) { setSelected(undefined); await reload(); }
    } catch {
      if (mounted.current) { setError(true); setSelected(undefined); setApplications(undefined); }
    } finally { if (mounted.current) setBusy(false); }
  };
  return <PageSection>
    <Title headingLevel="h1" size="2xl">{text.title}</Title>
    <p>{text.intro}</p>
    {error && <Alert variant="danger" isInline title={text.error} />}
    <Button type="button" variant="secondary" isDisabled={busy} onClick={() => void reload()}>{text.reload}</Button>
    {busy && <p role="status">{text.loading}</p>}
    {applications?.length === 0 && <p>{text.noApps}</p>}
    {applications?.map(app => <section key={app.id} style={{ marginTop: "1.5rem" }}>
      <Title headingLevel="h2">{app.name}</Title>
      {!app.available ? <p>{text.unavailable}</p> : app.devices.length === 0 ? <p>{text.empty}</p> : <ul>
        {app.devices.map(device => <li key={device.id} style={{ marginBottom: "1rem" }}>
          <strong>{device.name}</strong><dl>
            <dt>{text.type}</dt><dd>{device.type}</dd><dt>{text.created}</dt><dd>{device.createdAt}</dd>
            <dt>{text.active}</dt><dd>{device.lastActiveAt}</dd>
          </dl><p>{text.status}</p>
          <Button type="button" variant="danger" isDisabled={busy} onClick={() => setSelected({ app, device })}>{text.revoke}</Button>
        </li>)}
      </ul>}
    </section>)}
    <Modal title={text.confirm} isOpen={!!selected} onClose={() => !busy && setSelected(undefined)}
      actions={[
        <Button type="button" key="revoke" variant="danger" isDisabled={busy} onClick={() => void revoke()}>{text.confirm}</Button>,
        <Button type="button" key="cancel" variant="link" isDisabled={busy} onClick={() => setSelected(undefined)}>{text.cancel}</Button>,
      ]}>
      <p>{selected?.app.name}: {selected?.device.name}</p><p>{text.explanation}</p>
    </Modal>
  </PageSection>;
}

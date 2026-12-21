export type Severity = "critica" | "alta" | "media" | "baja";
export interface Problem { code: string; where: string; detail: string; meaning: string }
export interface Verify { ok: boolean; entries: number; evidence: number; anchors: number; head: string; problems: Problem[] }
export interface Tamper { case: string; what: string; detected: boolean; codes: string[]; exact: boolean }
export interface LabReport {
  tp: number; fn: number; fp: number; tn: number; exact: number; tampers: Tamper[]; known_limit_undetected: boolean;
  correlation: { alerts: number; incidents: number; tp: number; fp: number; fn: number; tn: number };
}
export interface Summary {
  incidents: number; open: number; by_severity: Record<Severity, number>; evidence: number; verify: Verify;
  latest_run: { created_at: string; label: string; report: LabReport } | null;
}
export interface Incident {
  id: number; code: string; title: string; severity: Severity; status: string; owner: string | null; next: string[]; personal_data: boolean; sic_deadline: string | null;
  root_cause: string; created_at: string; closed_at: string | null; entities: Record<string, string[]>; techniques: { id: string; name: string; tactic: string }[];
}
export interface Evidence { id: number; name: string; description: string; source: string; sha256: string; size: number; collected_by: string; collected_at: string; custodian: string }
export interface Item { ts: string; until: string; kind: string; count: number; who: string; text: string; raw: string; ref: string }
export interface Entry { seq: number; ts: string; actor: string; action: string; evidence: number | null; hash: string; detail: Record<string, unknown> }
export interface Detail {
  incident: Incident; alerts: { id: number; sentinel_id: number; title: string; level: string }[]; unreadable_alerts: number[]; evidence: Evidence[]; timeline: Item[]; custody: Entry[];
  metrics: { attack_start: string | null; attack_end: string | null; contained_at: string | null; minutes_to_contain: number | null };
}

async function send(path: string, init?: RequestInit): Promise<Response> {
  const r = await fetch(path, init);
  if (!r.ok) {
    let msg = `${r.status}`;
    try { const j = await r.json(); msg = typeof j.detail === "string" ? j.detail : "Revisa los datos del formulario."; } catch { /* sin cuerpo */ }
    throw new Error(msg);
  }
  return r;
}
const get = async <T,>(path: string, token?: string): Promise<T> => (await send(path, token ? { headers: { authorization: `Bearer ${token}` } } : undefined)).json();
const write = async <T,>(method: string, path: string, token: string, body: unknown = {}): Promise<T> => (await send(path, {
  method, headers: { "content-type": "application/json", authorization: `Bearer ${token}` }, body: JSON.stringify(body),
})).json();

export const api = {
  whoami: (t: string) => get<{ name: string; analysts: string[] }>("/api/whoami", t),
  summary: () => get<Summary>("/api/summary"),
  incidents: () => get<Incident[]>("/api/incidents"),
  incident: (id: number) => get<Detail>(`/api/incidents/${id}`),
  create: (t: string, b: unknown) => write<Incident>("POST", "/api/incidents", t, b),
  patch: (t: string, id: number, b: unknown) => write<Incident>("PATCH", `/api/incidents/${id}`, t, b),
  status: (t: string, id: number, b: unknown) => write<Incident>("POST", `/api/incidents/${id}/status`, t, b),
  note: (t: string, id: number, b: unknown) => write("POST", `/api/incidents/${id}/notes`, t, b),
  upload: (t: string, id: number, b: unknown) => write("POST", `/api/incidents/${id}/evidence`, t, b),
  report: (t: string, id: number) => write("POST", `/api/incidents/${id}/report`, t),
  transfer: (t: string, id: number, b: unknown) => write("POST", `/api/evidence/${id}/transfer`, t, b),
  download: async (t: string, e: Evidence): Promise<void> => {
    const blob = await (await send(`/api/evidence/${e.id}/download`, { headers: { authorization: `Bearer ${t}` } })).blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = e.name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
  },
};

export const toBase64 = (f: File): Promise<string> => new Promise((ok, fail) => {
  const r = new FileReader();
  r.onload = () => ok(String(r.result).split(",", 2)[1] ?? "");
  r.onerror = () => fail(new Error("no se pudo leer el archivo"));
  r.readAsDataURL(f);
});

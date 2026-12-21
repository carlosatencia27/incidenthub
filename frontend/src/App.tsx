import { FormEvent, useCallback, useEffect, useState } from "react";
import { api, Detail, Evidence, Incident, Summary, toBase64, Verify } from "./api";

const STATUS: Record<string, string> = { nuevo: "Nuevo", en_analisis: "En análisis", contenido: "Contenido", erradicado: "Erradicado", recuperado: "Recuperado", cerrado: "Cerrado", descartado: "Descartado", unido: "Unido a otro" };
const SEV: Record<string, string> = { critica: "Crítica", alta: "Alta", media: "Media", baja: "Baja" };
const KIND: Record<string, string> = { ataque: "Ataque", deteccion: "Detección", equipo: "Equipo", evidencia: "Evidencia", hallazgo: "Hallazgo", contencion: "Contención", erradicacion: "Erradicación", recuperacion: "Recuperación", comunicacion: "Comunicación" };
const NOTES = ["hallazgo", "contencion", "erradicacion", "recuperacion", "comunicacion"];
const ACTION: Record<string, string> = { incidente_creado: "Incidente creado", alerta_recibida: "Alerta recibida", evidencia_recolectada: "Evidencia recolectada", evidencia_accedida: "Evidencia descargada", evidencia_transferida: "Custodia entregada", estado: "Cambio de estado", nota: "Nota", actualizacion: "Actualización", informe_generado: "Informe generado", ancla: "Ancla externa" };
const when = (iso: string | null) => iso ? new Date(iso).toLocaleString("es-CO", { dateStyle: "short", timeStyle: "medium" }) : "—";

type Act = (p: Promise<unknown>, ok: string) => Promise<boolean>;
interface Session { token: string; name: string; analysts: string[] }

function Custody({ v }: { v: Verify }) {
  return v.ok ? (
    <div className="banner good"><b>✔ Cadena de custodia íntegra.</b> Se revisaron {v.entries} entradas, {v.evidence} evidencias y {v.anchors} {v.anchors === 1 ? "ancla externa" : "anclas externas"}.</div>
  ) : (
    <div className="banner bad" role="alert"><b>✘ La cadena de custodia tiene {v.problems.length} problema(s).</b>
      <ul>{v.problems.slice(0, 8).map((p, i) => <li key={i}>{p.where}: {p.meaning}{p.detail && ` (${p.detail})`}</li>)}</ul></div>
  );
}

function Login({ session, onLogin }: { session: Session | null; onLogin: (s: Session | null) => void }) {
  const [token, setToken] = useState("");
  const [err, setErr] = useState("");
  if (session) return <div className="row small"><span>Sesión de <b>{session.name}</b></span><button className="ghost" onClick={() => onLogin(null)}>Salir</button></div>;
  const go = (e: FormEvent) => {
    e.preventDefault();
    api.whoami(token).then((w) => { onLogin({ token, ...w }); setToken(""); setErr(""); }).catch((x: Error) => setErr(x.message));
  };
  return <form className="row" onSubmit={go}><input type="password" aria-label="Token de analista" placeholder="Token de analista" value={token} onChange={(e) => setToken(e.target.value)} />
    <button disabled={!token}>Entrar</button>{err && <span className="err">{err}</span>}</form>;
}

function Work({ d, s, act }: { d: Detail; s: Session; act: Act }) {
  const i = d.incident;
  const closed = ["cerrado", "descartado", "unido"].includes(i.status);
  const [comment, setComment] = useState("");
  const [cause, setCause] = useState(i.root_cause);
  const [note, setNote] = useState({ kind: "hallazgo", text: "", at: "" });
  const [file, setFile] = useState<File | null>(null);
  const [source, setSource] = useState("");
  return (
    <div className="card">
      <h2>Acciones</h2>
      <div className="row">
        <input aria-label="Comentario del cambio de estado" placeholder="Comentario (obligatorio al descartar o reabrir)" size={44} value={comment} onChange={(e) => setComment(e.target.value)} />
        {i.next.map((n) => <button key={n} className={n === "descartado" ? "ghost" : ""} onClick={() => void act(api.status(s.token, i.id, { to: n, comment }), `Estado: ${STATUS[n]}`).then((ok) => ok && setComment(""))}>{closed ? "Reabrir" : `Pasar a ${STATUS[n].toLowerCase()}`}</button>)}
      </div>
      {!closed && <>
        <div className="row small">
          <label>Responsable <select value={i.owner ?? ""} onChange={(e) => void act(api.patch(s.token, i.id, { owner: e.target.value }), "Responsable actualizado")}><option value="" disabled>sin asignar</option>{s.analysts.map((a) => <option key={a}>{a}</option>)}</select></label>
          <label><input type="checkbox" checked={i.personal_data} onChange={(e) => void act(api.patch(s.token, i.id, { personal_data: e.target.checked }), "Actualizado")} /> Afecta datos personales</label>
          <button className="ghost" onClick={() => void act(api.report(s.token, i.id), "Informe de avance generado: está en Evidencias")}>Generar informe de avance</button>
        </div>
        <details><summary>Causa raíz (obligatoria para cerrar)</summary><div className="form">
          <textarea rows={2} aria-label="Causa raíz" value={cause} onChange={(e) => setCause(e.target.value)} />
          <button disabled={!cause.trim()} onClick={() => void act(api.patch(s.token, i.id, { root_cause: cause }), "Causa raíz guardada")}>Guardar</button></div></details>
        <details><summary>Agregar nota a la línea de tiempo</summary><div className="form">
          <select aria-label="Tipo de nota" value={note.kind} onChange={(e) => setNote({ ...note, kind: e.target.value })}>{NOTES.map((k) => <option key={k} value={k}>{KIND[k]}</option>)}</select>
          <input type="datetime-local" step="1" aria-label="Cuándo ocurrió" value={note.at} onChange={(e) => setNote({ ...note, at: e.target.value })} />
          <textarea rows={2} aria-label="Texto de la nota" placeholder="Qué pasó o qué se hizo" value={note.text} onChange={(e) => setNote({ ...note, text: e.target.value })} />
          <button disabled={note.text.trim().length < 3} onClick={() => void act(api.note(s.token, i.id, { kind: note.kind, text: note.text, occurred_at: note.at ? new Date(note.at).toISOString() : null }), "Nota agregada").then((ok) => ok && setNote({ ...note, text: "" }))}>Agregar</button></div></details>
        <details><summary>Subir evidencia (máx. 3 MB)</summary><div className="form">
          <input type="file" aria-label="Archivo" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
          <input aria-label="Origen" placeholder="De dónde salió (equipo, sistema)" value={source} onChange={(e) => setSource(e.target.value)} />
          <button disabled={!file || source.trim().length < 2} onClick={() => file && void act(toBase64(file).then((content_b64) => api.upload(s.token, i.id, { name: file.name, source, content_b64 })), "Evidencia registrada")}>Subir</button></div></details>
      </>}
    </div>
  );
}

function EvidenceTable({ rows, s, act }: { rows: Evidence[]; s: Session | null; act: Act }) {
  const give = (e: Evidence) => {
    const to = s?.analysts.find((a) => a !== e.custodian);
    const reason = to && window.prompt(`Entregar «${e.name}» a ${to}. ¿Por qué?`);
    if (s && to && reason) void act(api.transfer(s.token, e.id, { to, reason }), `Custodia entregada a ${to}`);
  };
  return (
    <div className="card"><h2>Evidencias<span className="tag">{rows.length}</span></h2>
      <div className="tbl-scroll"><table><thead><tr><th>#</th><th>Archivo</th><th>Origen</th><th>SHA-256</th><th>Custodio</th><th></th></tr></thead>
        <tbody>{rows.map((e) => <tr key={e.id}><td className="num">{e.id}</td><td title={e.description}>{e.name}</td><td>{e.source}</td><td className="mono nowrap" title={e.sha256}>{e.sha256.slice(0, 16)}…</td><td>{e.custodian}</td>
          <td className="nowrap">{s && <><button className="ghost" onClick={() => void act(api.download(s.token, e), "Descarga registrada en la cadena")}>Descargar</button> {[s.name, "sentinelsoc"].includes(e.custodian) && <button className="ghost" onClick={() => give(e)}>Entregar</button>}</>}</td></tr>)}
          {rows.length === 0 && <tr><td colSpan={6} className="muted">Sin evidencias.</td></tr>}</tbody></table></div>
      {!s && <p className="small muted">Para descargar hay que entrar con un token: cada descarga queda registrada.</p>}</div>
  );
}

function View({ d, s, act }: { d: Detail; s: Session | null; act: Act }) {
  const i = d.incident, m = d.metrics;
  return (
    <>
      <div className="card">
        <h2><span className={`sev sev-${i.severity}`}>{SEV[i.severity]}</span>{i.code} · {i.title}</h2>
        <div className="facts">
          <div><span>Estado</span><b>{STATUS[i.status]}</b></div><div><span>Responsable</span>{i.owner ?? "sin asignar"}</div>
          <div><span>Inicio del ataque</span>{when(m.attack_start)}</div><div><span>Contención</span>{when(m.contained_at)}{m.minutes_to_contain !== null && ` (${m.minutes_to_contain} min)`}</div>
          <div><span>IP del atacante</span>{i.entities.ip?.join(", ") || "—"}</div><div><span>Usuarios y equipos</span>{[...(i.entities.usuario ?? []), ...(i.entities.equipo ?? [])].join(", ") || "—"}</div>
          {i.sic_deadline && <div><span>Límite para reportar a la SIC</span><b>{i.sic_deadline}</b></div>}
          {i.closed_at && <div><span>Cerrado</span>{when(i.closed_at)}</div>}
        </div>
        {i.root_cause && <p className="small"><b>Causa raíz:</b> {i.root_cause}</p>}
        <div className="chips">{i.techniques.map((t) => <span className="chip" key={t.id}>{t.id} · {t.name}</span>)}</div>
        {d.unreadable_alerts.length > 0 && <p className="err">Alertas con el archivo alterado (no se muestran): {d.unreadable_alerts.join(", ")}</p>}
      </div>
      {s && <Work key={i.id} d={d} s={s} act={act} />}
      <div className="two">
        <div className="card"><h2>Línea de tiempo</h2><ol className="line">{d.timeline.map((x, n) => (
          <li key={n} className={x.kind}><span className="muted small">{when(x.ts)} · {KIND[x.kind] ?? x.kind} · {x.who}</span><br />{x.text}{x.count > 1 && <b> ×{x.count}</b>}{x.raw && <code className="raw">{x.raw}</code>}</li>))}</ol></div>
        <div className="card"><h2>Cadena de custodia<span className="tag">{d.custody.length} entradas</span></h2>
          <div className="tbl-scroll"><table><thead><tr><th>#</th><th>Cuándo</th><th>Quién</th><th>Acción</th><th>Hash</th></tr></thead>
            <tbody>{d.custody.map((e) => <tr key={e.seq}><td className="num">{e.seq}</td><td>{when(e.ts)}</td><td>{e.actor}</td><td>{ACTION[e.action] ?? e.action}{e.evidence ? ` (#${e.evidence})` : ""}</td><td className="mono nowrap" title={e.hash}>{e.hash.slice(0, 8)}…</td></tr>)}</tbody></table></div></div>
      </div>
      <EvidenceTable rows={d.evidence} s={s} act={act} />
    </>
  );
}

export default function App() {
  const [sum, setSum] = useState<Summary | null>(null);
  const [list, setList] = useState<Incident[]>([]);
  const [sel, setSel] = useState<number | null>(null);
  const [d, setD] = useState<Detail | null>(null);
  const [session, setSession] = useState<Session | null>(null);
  const [msg, setMsg] = useState("");
  const [form, setForm] = useState({ title: "", severity: "media" });

  const load = useCallback(async (id: number | null) => {
    try {
      const [a, b] = await Promise.all([api.summary(), api.incidents()]);
      const target = id ?? b[0]?.id ?? null;
      setSum(a); setList(b); setSel(target);
      setD(target ? await api.incident(target) : null);
    } catch (e) { setMsg(`Error: ${(e as Error).message}`); }
  }, []);
  useEffect(() => { void load(Number(new URLSearchParams(window.location.search).get("i")) || null); }, [load]);

  const act: Act = async (p, ok) => {
    try { await p; setMsg(ok); await load(sel); return true; } catch (e) { setMsg(`Error: ${(e as Error).message}`); return false; }
  };
  const run = sum?.latest_run?.report;

  return (
    <div className="page">
      <div className="row between">
        <div><h1>IncidentHub</h1><p className="muted">Acme Andina · incidentes de seguridad con evidencia que se puede comprobar</p></div>
        <div className="row"><Login session={session} onLogin={setSession} /><button className="ghost" onClick={() => void load(sel)}>Verificar ahora</button></div>
      </div>
      {msg && <p className={msg.startsWith("Error") ? "err" : "small"} role="status">{msg}</p>}
      {sum && <Custody v={sum.verify} />}
      <div className="side">
        <div>
          <div className="card"><h2>Incidentes<span className="tag">{sum?.open ?? 0} abiertos de {sum?.incidents ?? 0}</span></h2>
            {list.map((i) => <button key={i.id} className={`inc ${sel === i.id ? "sel" : ""}`} onClick={() => void load(i.id)}>
              <span className="row"><span className={`sev sev-${i.severity}`}>{SEV[i.severity]}</span><span className="small muted">{i.code} · {STATUS[i.status]}</span></span>{i.title}</button>)}
            {list.length === 0 && <p className="muted small">Aún no hay incidentes. Ejecuta <code>docker compose run --build --rm lab</code>.</p>}
            {session && <details><summary>Abrir un incidente a mano</summary><div className="form">
              <input className="full" aria-label="Título" placeholder="Título (mín. 5 letras)" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />
              <select aria-label="Severidad" value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>{Object.entries(SEV).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
              <button disabled={form.title.trim().length < 5} onClick={() => void act(api.create(session.token, form), "Incidente abierto").then((ok) => ok && setForm({ ...form, title: "" }))}>Abrir</button></div></details>}
          </div>
          {run && <div className="card"><h2>Prueba de alteraciones</h2>
            <p className="small">Alguien de adentro cambió la base de datos, los archivos o las anclas de {run.tampers.length} formas. Detectadas: <b>{run.tp}/{run.tampers.length}</b>. Falsas alarmas en {run.tn + run.fp} pasos legítimos: <b>{run.fp}</b>.</p>
            <table><tbody>{run.tampers.map((t) => <tr key={t.case}><td>{t.what}</td><td className="nowrap">{t.detected ? "✔ detectada" : "✘ no detectada"}</td></tr>)}
              <tr><td>Cortar lo escrito después de la última ancla</td><td className="nowrap">{run.known_limit_undetected ? "✘ límite conocido" : "✔ detectada"}</td></tr></tbody></table></div>}
        </div>
        <div>{d ? <View d={d} s={session} act={act} /> : <div className="card muted">Elige un incidente.</div>}</div>
      </div>
    </div>
  );
}

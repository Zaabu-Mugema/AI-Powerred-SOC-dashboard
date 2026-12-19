import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  ShieldCheck,
  LayoutDashboard,
  BellRing,
  ScanSearch,
  Monitor,
  BriefcaseBusiness,
  Sparkles,
  RefreshCw,
  Clock3,
  ArrowUpRight,
  ArrowRight,
  ChevronRight,
  ChevronLeft,
  ShieldAlert,
  Fingerprint,
  Activity,
  Database,
  BookOpen,
  X,
  Search,
  Menu,
  CalendarDays,
  Radio,
  Check,
  AlertTriangle,
  FileText,
  Server,
  ChevronDown,
} from "lucide-react";
import "@fontsource-variable/inter";
import "./style.css";

const nav = [
  ["Overview", LayoutDashboard],
  ["Security alerts", BellRing],
  ["Threat intelligence", ScanSearch],
  ["Endpoints", Monitor],
  ["Incidents", BriefcaseBusiness],
  ["AI analyst", Sparkles],
];
const levels = ["critical", "high", "medium", "low"],
  colors = ["#ff627f", "#ff9957", "#f6cf61", "#669eff"];
const num = (n) => (n == null ? "—" : n.toLocaleString("en-US"));
const date = (t) =>
  t ? new Date(t).toISOString().slice(0, 19).replace("T", " ") : "—";
const time = (t) => date(t).slice(11);
const iso = (t) => date(t).slice(0, 10);
const pct = (n, total) => (total ? ((100 * n) / total).toFixed(1) + "%" : "0%");
async function api(path, body) {
  const r = await fetch("/api/" + path, {
    signal: AbortSignal.timeout(path === "ai/analyze" ? 70000 : 20000),
    ...(body
      ? {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        }
      : {}),
  });
  if (!r.ok) {
    const e = await r.json().catch(() => ({}));
    throw new Error(
      typeof e.detail === "string"
        ? e.detail
        : "Request failed (" + r.status + ")",
    );
  }
  return {
    data: await r.json(),
    total: Number(r.headers.get("X-Total-Count")),
    partial: r.headers.get("X-SOC-Truncated") === "true",
  };
}
function useData(path, tick) {
  const [state, set] = useState({});
  useEffect(() => {
    let valid = true;
    if (!path) return;
    set({ path, busy: true });
    api(path)
      .then((r) => {
        if (valid) set({ ...r, path });
      })
      .catch((e) => {
        if (valid) set({ path, error: e.message });
      });
    return () => {
      valid = false;
    };
  }, [path, tick]);
  return state.path === path ? state : { busy: true };
}
function Notice({ r, empty = "No results for these filters." }) {
  return (
    <div className="notice" role="status">
      {r.busy ? "Loading…" : r.error || empty}
    </div>
  );
}
function Badge({ value }) {
  return (
    <span className={"badge " + value}>
      <i />
      {value}
    </span>
  );
}
function Trend({ rows }) {
  const [hours, set] = useState(24),
    [hover, point] = useState(null);
  const data = rows?.slice(-hours * 4 - 1) || [];
  const max = Math.max(1, ...data.map((x) => x[1])),
    unit = 10 ** Math.floor(Math.log10(max)),
    top = (Math.ceil((max / unit) * 2) * unit) / 2;
  const pts = data.map(([, n], i) => [
    (1000 * i) / Math.max(data.length - 1, 1),
    196 - (192 * n) / top,
  ]);
  const d = pts.map(([x, y], i) => (i ? "L" : "M") + x + " " + y).join(" ");
  return (
    <section className="trend">
      <header>
        <h2>Alert volume</h2>
        <div className="tabs">
          {[1, 6, 24].map((h) => (
            <button
              key={h}
              className={hours === h ? "chosen" : ""}
              onClick={() => {
                set(h);
                point(null);
              }}
            >
              {h}h
            </button>
          ))}
        </div>
      </header>
      {!data.length ? (
        <div className="notice">Timeline unavailable</div>
      ) : (
        <div className="plot">
          {[0, 1, 2, 3, 4].map((i) => (
            <div key={i} className="line" style={{ top: i * 25 + "%" }}>
              <span>{num(Math.round((top * (4 - i)) / 4))}</span>
            </div>
          ))}
          <svg
            viewBox="0 0 1000 200"
            preserveAspectRatio="none"
            onPointerMove={(e) => {
              let b = e.currentTarget.getBoundingClientRect();
              point(
                Math.round(
                  ((e.clientX - b.left) / b.width) * (data.length - 1),
                ),
              );
            }}
            onPointerLeave={() => point(null)}
          >
            <defs>
              <linearGradient id="shade" x1="0" x2="0" y1="0" y2="1">
                <stop stopColor="#21dbbd" stopOpacity=".37" />
                <stop offset="1" stopColor="#21dbbd" stopOpacity=".01" />
              </linearGradient>
            </defs>
            <path d={d + " L1000 200 L0 200Z"} fill="url(#shade)" />
            <path
              d={d}
              stroke="var(--mint)"
              vectorEffect="non-scaling-stroke"
              fill="none"
              strokeWidth="2.3"
              strokeLinejoin="round"
            />
          </svg>
          {data.map(
            ([t, n], i) =>
              i % Math.max(1, Math.round((data.length - 1) / 4)) === 0 && (
                <small key={t} style={{ left: pts[i][0] / 10 + "%" }}>
                  {time(t).slice(0, 5)}
                </small>
              ),
          )}
          {data[hover] && (
            <div
              className="tip"
              style={{
                left: Math.max(15, Math.min(85, pts[hover][0] / 10)) + "%",
              }}
            >
              {time(data[hover][0]).slice(0, 5)} UTC · {num(data[hover][1])}{" "}
              alerts
            </div>
          )}
        </div>
      )}
      <footer>
        <i /> Alerts per 15 min <span>UTC</span>
      </footer>
    </section>
  );
}
function Severity({ stats: s, filter }) {
  let start = 0;
  const segments = levels.map((l, i) => {
    let a = start;
    start += ((s?.by_severity[l] || 0) / (s?.alerts || 1)) * 100;
    return colors[i] + " " + a + "% " + start + "%";
  });
  return (
    <section>
      <header>
        <h2>Severity breakdown</h2>
      </header>
      <div className="breakdown">
        <div
          className="ring"
          style={{
            background: s?.alerts
              ? "conic-gradient(" + segments.join(",") + ")"
              : "#273140",
          }}
        >
          <div>
            <strong>{num(s?.alerts)}</strong>
            <small>Total alerts</small>
          </div>
        </div>
        <div className="legend">
          {levels.map((l, i) => (
            <button key={l} onClick={() => filter({ severity: l })}>
              <i style={{ background: colors[i] }} />
              {l}
              <b>{num(s ? s.by_severity[l] || 0 : null)}</b>
            </button>
          ))}
        </div>
      </div>
    </section>
  );
}
function Ranking({
  title,
  rows,
  action,
  label = (x) => x,
  empty = "No matches in this window",
}) {
  return (
    <section>
      <header>
        <h2>{title}</h2>
      </header>
      {rows?.length ? (
        rows.map(([key, n]) => (
          <button
            className="rank"
            key={key}
            disabled={!action}
            onClick={() => action(key)}
          >
            <span>{label(key)}</span>
            <b>{num(n)}</b>
            <em style={{ width: (n / rows[0][1]) * 100 + "%" }} />
          </button>
        ))
      ) : (
        <div className="notice">{rows ? empty : "Data unavailable"}</div>
      )}
    </section>
  );
}
function Table({ result, open, limit = 200 }) {
  if (!result.data?.length) return <Notice r={result} />;
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            {[
              "Time (UTC)",
              "Severity",
              "Description",
              "Endpoint",
              "Rule ID",
              "Event ID",
              "",
            ].map((t) => (
              <th key={t}>{t}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {result.data.slice(0, limit).map((a) => (
            <tr key={a.id} onClick={() => open(a)}>
              <td className="mono" title={date(a.timestamp)}>
                {date(a.timestamp).slice(5)}
              </td>
              <td>
                <Badge value={a.severity} />
              </td>
              <td>
                <button className="desc">{a.description}</button>
              </td>
              <td>{a.agent_name || a.hostname}</td>
              <td className="mono">{a.rule_id}</td>
              <td className="mono">{a.event_id || "—"}</td>
              <td>
                <ChevronRight size={15} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
function Details({ a, close, saved, tick, reload, go, live, review }) {
  const c =
    saved?.find((c) => c.alert_id === (a.alert_id || a.id)) ||
    (a.alert_id ? a : null);
  const hist = useData(c ? "cases/" + c.id : null, tick);
  const [msg, set] = useState(""),
    [busy, wait] = useState(false);
  async function submit(e) {
    e.preventDefault();
    const form = e.currentTarget,
      v = Object.fromEntries(new FormData(form));
    if (!v.notes.trim()) return set("Please enter investigation notes.");
    wait(true);
    try {
      await api(c ? "cases/" + c.id + "/notes" : "cases", {
        ...v,
        assigned_to: v.assigned_to.trim() || null,
        ...(!c ? { alert_id: a.id } : {}),
      });
      reload();
      close();
      go(4);
    } catch (err) {
      set(err.message);
    } finally {
      wait(false);
    }
  }
  useEffect(() => {
    const key = (e) => {
      if (e.key === "Escape") close();
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);
  return (
    <div className="veil" onClick={close}>
      <aside
        role="dialog"
        aria-modal="true"
        aria-label="Investigation"
        onClick={(e) => e.stopPropagation()}
      >
        <header>
          <h2>{c ? "Case #" + c.id : "Alert details"}</h2>
          <button onClick={close} aria-label="Close">
            <X />
          </button>
        </header>
        {a.severity && <Badge value={a.severity} />}
        <h3>{a.description}</h3>
        <button className="link" onClick={() => review(a)}>
          <Sparkles /> Review with AI analyst
        </button>
        {Object.entries({
          "Time (UTC)": date(a.timestamp || a.event_time),
          Endpoint: a.agent_name || a.hostname,
          "Agent ID": a.agent_id,
          "Rule ID": a.rule_id,
          "Event ID": a.event_id,
          "Record ID": a.record_id,
          "Source IP": a.source_ip,
          "MITRE ATT&CK": a.techniques?.join(", "),
          "Alert ID": a.alert_id || a.id,
        }).map(([k, v]) => (
          <div className="pair" key={k}>
            <small>{k}</small>
            {v || "—"}
          </div>
        ))}
        {c && (
          <>
            <h3>Investigation history</h3>
            {hist.data?.history.map((n) => (
              <article key={n.id}>
                <small>
                  {date(n.created_at)} UTC · {n.status} ·{" "}
                  {n.assigned_to || "Unassigned"}
                </small>
                <p>{n.notes}</p>
              </article>
            ))}
            {!hist.data && <Notice r={hist} />}
          </>
        )}
        {live && saved ? (
          <form onSubmit={submit}>
            <h3>{c ? "Update case" : "Create incident"}</h3>
            <label>
              Assign to
              <input
                name="assigned_to"
                maxLength={80}
                defaultValue={c?.assigned_to || ""}
                placeholder="Analyst name"
              />
            </label>
            <label>
              Status
              <select name="status" defaultValue={c?.status || "investigating"}>
                {["open", "investigating", "closed"].map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </select>
            </label>
            <label>
              Investigation notes
              <textarea
                name="notes"
                required
                maxLength={4000}
                placeholder="What did you observe?"
              />
            </label>
            {msg && <p role="alert">{msg}</p>}
            <button className="primary" disabled={busy}>
              {busy ? "Saving…" : c ? "Save update" : "Create incident"}
            </button>
          </form>
        ) : (
          <p>Case editing requires live mode and PostgreSQL.</p>
        )}
      </aside>
    </div>
  );
}
function App() {
  const [pinned, pin] = useState(null);
  const [page, setPage] = useState(0),
    [menu, toggle] = useState(false),
    [tick, refresh] = useState(0),
    [selected, open] = useState(null);
  const [f, filters] = useState({}),
    [term, setTerm] = useState(""),
    [offset, move] = useState(0),
    [auto, poll] = useState(true);
  const reload = () => refresh((x) => x + 1);
  useEffect(() => {
    if (auto && !selected && page !== 5) {
      let id = setInterval(() => {
        if (!document.hidden) reload();
      }, 60000);
      return () => clearInterval(id);
    }
  }, [auto, selected, page]);
  const go = (p) => {
    setPage(p);
    toggle(false);
    window.scrollTo(0, 0);
  };
  function filter(values) {
    filters(values);
    setTerm(values.q || "");
    move(0);
    go(1);
  }
  const stats = useData("statistics", tick),
    s = stats.data,
    analytics = useData("analytics", tick),
    z = analytics.data;
  const agents = useData("agents", tick),
    cases = useData("cases", tick),
    db = useData("database", tick);
  const incidents = useData(page === 4 ? "incidents" : null, tick);
  const alerts = useData(
    page === 1
      ? "alerts?" +
          new URLSearchParams({
            ...Object.fromEntries(Object.entries(f).filter(([, v]) => v)),
            offset,
            limit: 20,
          })
      : page === 0 || page === 5
        ? "alerts?limit=8"
        : null,
    tick,
  );
  const sources = useData(page === 4 ? "database/alerts" : null, tick);
  const live = s?.source === "indexer",
    busy = stats.busy || (alerts.busy && [0, 1, 5].includes(page));
  const active = agents.data?.filter((a) => a.status === "active").length;
  const rules = Object.entries(s?.by_rule || {}).sort((a, b) => b[1] - a[1]);
  const host = (id) =>
    agents.data?.find((x) => x.id === id)?.name ||
    (id === "000" ? "Wazuh manager" : "Agent " + id);
  const metrics = [
    [
      "Total alerts",
      s?.alerts,
      Activity,
      "#36ddbe",
      () => filter({}),
      "All severities",
    ],
    [
      "Critical alerts",
      s ? s.by_severity.critical || 0 : null,
      ShieldAlert,
      "#ff6884",
      () => filter({ severity: "critical" }),
      "Rule level 12–16",
    ],
    [
      "Failed logins",
      s?.failed_logons,
      Fingerprint,
      "#ffad60",
      () => filter({ event_id: "4625" }),
      "Windows · 4625",
    ],
    [
      "Endpoints",
      agents.data?.length,
      Monitor,
      "#8d9cff",
      () => go(3),
      active == null ? "Monitoring" : active + " active",
    ],
  ];
  return (
    <div className={menu ? "open" : ""}>
      {menu && <div className="shade" onClick={() => toggle(false)} />}
      <nav>
        <div className="brand">
          <ShieldCheck size={32} strokeWidth={2.3} />
          Sentinel
        </div>
        <small>WORKSPACE</small>
        {nav.map(([name, Icon], i) => (
          <button
            key={i}
            className={page === i ? "current" : ""}
            onClick={() => go(i)}
          >
            <Icon />
            {name}
          </button>
        ))}
        <small>RESOURCES</small>
        <a href="/database">
          <Database />
          Casebook
          <ArrowUpRight />
        </a>
        <a href="/docs">
          <BookOpen />
          API docs
          <ArrowUpRight />
        </a>
        <div className="profile">
          <b>SO</b>
          <div>
            Sentinel<small>SOC analyst</small>
          </div>
        </div>
      </nav>
      <main>
        <div className="bar">
          <button
            className="hamb"
            aria-label="Menu"
            onClick={() => toggle(true)}
          >
            <Menu />
          </button>
          <div className={"status " + (live ? "ok" : "")}>
            <i />
            {live
              ? "Wazuh live"
              : stats.busy
                ? "Connecting…"
                : s
                  ? s.source
                  : "Wazuh offline"}
          </div>
          <span className="db">
            <Database size={15} />{" "}
            {db.data ? "PostgreSQL" : db.busy ? "Connecting" : "DB offline"}
          </span>
          <div className="flex" />
          <button
            className={"auto " + (auto ? "on" : "")}
            onClick={() => poll(!auto)}
          >
            <span />
            {page === 5 ? "Paused" : auto ? "Auto · 60s" : "Auto off"}
          </button>
          <button
            className="refresh"
            aria-label="Refresh data"
            title="Refresh data"
            onClick={reload}
          >
            <RefreshCw size={16} className={busy ? "spin" : ""} />
          </button>
        </div>
        <div className="body">
          <div className="heading">
            <h1>{page === 0 ? "Security overview" : nav[page][0]}</h1>
            <div className="window">
              <Clock3 size={15} />
              {page === 4
                ? "Saved cases"
                : live
                  ? "Last 24 hours"
                  : s
                    ? "Loaded records"
                    : "Live window"}
            </div>
          </div>
          {stats.error && (
            <p className="warn">
              Wazuh is unreachable. Check Soc-Server and refresh. Saved evidence
              remains under Incidents when PostgreSQL is online.
            </p>
          )}
          {s?.truncated && (
            <p className="warn">Some results reached the API limit.</p>
          )}
          {page === 0 && (
            <>
              <div className="metrics">
                {metrics.map(([title, n, Icon, color, action, sub]) => (
                  <button
                    key={title}
                    onClick={action}
                    style={{ "--accent": color }}
                  >
                    <div>
                      <span>
                        <Icon size={18} />
                      </span>
                      {title}
                    </div>
                    <strong>{num(n)}</strong>
                    <small>{sub}</small>
                    <ArrowUpRight className="arrow" size={16} />
                  </button>
                ))}
              </div>
              <div className="charts">
                <Trend rows={z?.trend} />
                <Severity stats={s} filter={filter} />
              </div>
              <section className="table">
                <header>
                  <h2>Recent alerts</h2>
                  <button className="link" onClick={() => filter({})}>
                    View all <ArrowRight size={15} />
                  </button>
                </header>
                <Table result={alerts} open={open} limit={5} />
              </section>
              <div className="two">
                <Ranking
                  title="Most frequent rules"
                  rows={rules.slice(0, 5)}
                  label={(x) => "Rule " + x}
                  action={(rule_id) => filter({ rule_id })}
                />
                <Ranking
                  title="Top affected endpoints"
                  rows={z?.hosts.slice(0, 5)}
                  label={host}
                  action={(agent_id) => filter({ agent_id })}
                />
              </div>
              <button className="summary" onClick={() => go(4)}>
                {num(s?.incidents)} failed-login clusters ·{" "}
                {num(cases.data?.filter((x) => x.status !== "closed").length)}{" "}
                open or investigating cases <ChevronRight />
              </button>
            </>
          )}
          {page === 1 && (
            <section className="table">
              <form
                className="filters"
                onSubmit={(e) => {
                  e.preventDefault();
                  filter({ ...f, q: term.trim() });
                }}
              >
                <label className="search">
                  <Search size={16} />
                  <input
                    aria-label="Search alerts"
                    placeholder="Description, host, rule or event ID"
                    maxLength={80}
                    value={term}
                    onChange={(e) => setTerm(e.target.value)}
                  />
                </label>
                <select
                  aria-label="Severity"
                  value={f.severity || ""}
                  onChange={(e) =>
                    filter({ ...f, severity: e.target.value, q: term })
                  }
                >
                  <option value="">All severities</option>
                  {levels.map((l) => (
                    <option key={l}>{l}</option>
                  ))}
                </select>
                <label>
                  UTC{" "}
                  <input
                    type="date"
                    aria-label="UTC date"
                    min={live ? iso(Date.now() - 86400000) : undefined}
                    max={live ? iso(Date.now()) : undefined}
                    value={f.day || ""}
                    onChange={(e) =>
                      filter({ ...f, day: e.target.value, q: term })
                    }
                  />
                </label>
                <button className="primary">Search</button>
                <button type="button" onClick={() => filter({})}>
                  Clear
                </button>
              </form>
              <header>
                <h2>{num(alerts.total)} alerts</h2>
                {Object.entries(f)
                  .filter(
                    ([k, v]) => v && !["day", "severity", "q"].includes(k),
                  )
                  .map(([k, v]) => (
                    <button key={k} onClick={() => filter({ ...f, [k]: "" })}>
                      {k} = {v}
                      <X size={14} />
                    </button>
                  ))}
              </header>
              <Table result={alerts} open={open} />
              <footer>
                {alerts.total > 0 && (
                  <span>
                    {offset + 1}–{offset + alerts.data.length} of{" "}
                    {num(alerts.total)}{" "}
                    {alerts.total > 9820 ? "· Refine search beyond 9,820" : ""}
                  </span>
                )}
                <button disabled={!offset} onClick={() => move(offset - 20)}>
                  <ChevronLeft />
                  Previous
                </button>
                <button
                  disabled={!alerts.partial || offset >= 9800}
                  onClick={() => move(offset + 20)}
                >
                  Next
                  <ChevronRight />
                </button>
              </footer>
            </section>
          )}
          {page === 2 && (
            <>
              <p>
                Wazuh rule mappings · Select a technique or category to inspect
                the matching alerts. One alert can have multiple mappings.
              </p>
              {analytics.error ? (
                <Notice r={analytics} />
              ) : (
                <div className="two">
                  <Ranking
                    title="MITRE ATT&CK techniques"
                    rows={z?.techniques}
                    action={(technique) => filter({ technique })}
                  />
                  <Ranking title="ATT&CK tactics" rows={z?.tactics} />
                  <Ranking
                    title="Detection categories"
                    rows={z?.groups}
                    action={(group) => filter({ group })}
                  />
                  <Ranking
                    title="Top detection rules"
                    rows={rules.slice(0, 20)}
                    label={(k) => "Rule " + k}
                    action={(rule_id) => filter({ rule_id })}
                  />
                </div>
              )}
            </>
          )}
          {page === 3 && (
            <>
              {agents.data?.length ? (
                agents.data.map((a) => (
                  <section key={a.id}>
                    <header>
                      <h2>
                        <Monitor /> {a.name}
                      </h2>
                      <Badge value={a.status} />
                    </header>
                    <p>
                      {a.os || "OS unavailable"} · Agent {a.id}
                    </p>
                    <p>Last seen {date(a.last_seen)} UTC</p>
                    <button
                      className="link"
                      onClick={() => filter({ agent_id: a.id })}
                    >
                      Inspect alerts <ArrowRight />
                    </button>
                  </section>
                ))
              ) : (
                <Notice r={agents} empty="No monitored agents reported." />
              )}
            </>
          )}
          {page === 4 && (
            <>
              <section>
                <header>
                  <h2>Saved incidents</h2>
                  <button className="link" onClick={() => filter({})}>
                    Investigate alerts <ArrowRight />
                  </button>
                </header>
                {cases.data?.length ? (
                  cases.data.map((c) => (
                    <button className="case" key={c.id} onClick={() => open(c)}>
                      <FileText />
                      <div>
                        #{c.id} · {c.description}
                        <small>
                          {c.hostname} · {c.assigned_to || "Unassigned"} ·{" "}
                          {date(c.updated_at)} UTC
                        </small>
                      </div>
                      <Badge value={c.status} />
                      <ChevronRight />
                    </button>
                  ))
                ) : (
                  <Notice
                    r={cases}
                    empty="Select an alert to create your first case."
                  />
                )}
              </section>
              <section>
                <header>
                  <h2>Failed-login clusters · 24h live</h2>
                </header>
                {incidents.data?.length ? (
                  incidents.data.map((i) => (
                    <button
                      className="case"
                      key={i.id}
                      onClick={() =>
                        filter({ agent_id: i.agent_id, event_id: "4625" })
                      }
                    >
                      {i.description} · {host(i.agent_id)} · {i.source_ip}{" "}
                      <ChevronRight />
                    </button>
                  ))
                ) : (
                  <Notice
                    r={incidents}
                    empty="No clusters of five or more failed logins in five minutes."
                  />
                )}
              </section>
              <section className="table">
                <header>
                  <h2>Saved alerts · PostgreSQL</h2>
                  <a href="/database" className="link">
                    Import alerts <ArrowUpRight />
                  </a>
                </header>
                <Table result={sources} open={open} />
              </section>
            </>
          )}
          {page === 5 && (
            <Analyst
              pinned={pinned}
              pin={pin}
              alerts={alerts}
              open={open}
              filter={filter}
              tick={tick}
            />
          )}
        </div>
      </main>
      {selected && (
        <Details
          review={(a) => {
            pin(a);
            open(null);
            go(5);
          }}
          a={selected}
          close={() => open(null)}
          saved={cases.data}
          tick={tick}
          reload={reload}
          go={go}
          live={live}
        />
      )}
    </div>
  );
}
const demo = {
  id: "demo-4625",
  demo: true,
  description: "Synthetic · One failed Windows logon",
  event_id: "4625",
};
const sshDemo = {
  id: "demo-ssh-5763",
  demo: true,
  description: "Synthetic · Repeated SSH login failures",
};
const windowsDemo = {
  id: "demo-windows-60204",
  demo: true,
  description: "Replay · Repeated Windows logon failures",
};
function WindowsReplay() {
  const result = useData("ai/windows-replay", 0);
  const [step, pick] = useState(8);
  if (!result.data) return <Notice r={result} />;
  const { alerts, summary } = result.data;
  const row = alerts[step - 1];
  return (
    <>
      <p>
        Isolated Wazuh 4.14.11 · {alerts.length} synthetic Security events ·{" "}
        {summary.sample_span_seconds.toFixed(2)} seconds · One simulated network
        source
      </p>
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(9,minmax(0,1fr))",
          gap: 4,
        }}
      >
        {alerts.map((r, i) => (
          <button
            key={r.id}
            onClick={() => pick(i + 1)}
            aria-pressed={step === i + 1}
            style={{
              display: "block",
              background: step === i + 1 ? "#21403e" : "#0c121b",
              borderRadius: 6,
              borderTop:
                "4px solid " +
                (r.rule_id === "60204"
                  ? "#ff9957"
                  : i + 1 === summary.dashboard_first_trigger
                    ? "#44dfbf"
                    : "#669eff"),
              padding: "10px 0",
            }}
          >
            #{i + 1}
          </button>
        ))}
      </div>
      <article>
        <b>
          Record {row.record_id} · {row.description}
        </b>
        <p>
          {time(row.timestamp)} UTC · Rule {row.rule_id} · Level {row.level} ·{" "}
          {row.agent_name} · {row.source_ip}
        </p>
      </article>
      <p>
        Failure {summary.dashboard_first_trigger} opened a dashboard cluster.
        Failure {summary.triggered_on_failure} triggered Wazuh rule{" "}
        {summary.wazuh_rule} (T1110). Select any event above to compare the two
        detectors.
      </p>
      <small>
        Training evidence only. No actual sign-in attempts or live incidents.
        The AI preview summarizes all nine records.
      </small>
    </>
  );
}
function Analyst({ pinned, pin, alerts, open, filter, tick }) {
  const a = pinned || demo;
  const rows =
    pinned && !pinned.demo
      ? [
          pinned,
          ...(alerts.data || []).filter(
            (r) => r.id !== (pinned.alert_id || pinned.id),
          ),
        ]
      : [...(alerts.data || [])];
  rows.unshift(demo, windowsDemo, sshDemo);
  const [running, run] = useState(false);
  if (!a) return <Notice r={alerts} />;
  const key = a.alert_id || a.id;
  return (
    <>
      <section>
        <header>
          <h2>
            <ScanSearch /> Select evidence
          </h2>
          <button
            className="link"
            disabled={running}
            onClick={() => filter({})}
          >
            Search all alerts <ArrowRight />
          </button>
        </header>
        <p>
          Choose a recent alert, or open any alert or saved case and select
          “Review with AI analyst”. Auto refresh pauses during review.
        </p>
        <select
          aria-label="Alert for review"
          value={key}
          disabled={running}
          onChange={(e) =>
            pin(rows.find((x) => (x.alert_id || x.id) === e.target.value))
          }
        >
          {rows.map((x) => (
            <option key={x.alert_id || x.id} value={x.alert_id || x.id}>
              {x.demo
                ? x.description
                : date(x.timestamp || x.event_time) +
                  " UTC · " +
                  x.description +
                  " · " +
                  (x.record_id || x.id)}
            </option>
          ))}
        </select>
        <div
          style={{ marginTop: 14, display: "flex", gap: 18, flexWrap: "wrap" }}
        >
          <button
            className="link"
            disabled={running}
            onClick={() => pin(windowsDemo)}
          >
            Review Windows replay <ArrowRight />
          </button>
          <button
            className="link"
            disabled={running}
            onClick={() => pin(sshDemo)}
          >
            Phase 9 · Review SSH simulation <ArrowRight />
          </button>
        </div>
        <h3>{a.description}</h3>
        {a.id === windowsDemo.id ? (
          <WindowsReplay />
        ) : a.id === sshDemo.id ? (
          <>
            <p>
              Wazuh Ruleset Test · 9 failures in 24 seconds · One simulated
              source and account · No successful login in the sample
            </p>
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(9,minmax(0,1fr))",
                gap: 4,
              }}
              aria-label="Simulated login timeline"
            >
              {Array.from({ length: 9 }, (_, i) => (
                <div
                  key={i}
                  style={{
                    textAlign: "center",
                    borderTop: "4px solid " + (i === 7 ? "#ff9957" : "#669eff"),
                    paddingTop: 8,
                    background: "#0c121b",
                    borderRadius: 4,
                    paddingBottom: 8,
                  }}
                >
                  <b style={{ color: i === 7 ? "#ff9957" : "inherit" }}>
                    #{i + 1}
                  </b>
                  <small>+{3 * i}s</small>
                </div>
              ))}
            </div>
            <p>
              First failure · Rule 5760, level 5. On failure 8, Wazuh matched
              rule 5763, level 10, mapped to T1110 (Brute Force).
            </p>
            <small>
              This is a saved training example. It does not create a live alert
              or a case.
            </small>
          </>
        ) : a.demo ? (
          <p>
            Training example · Windows Security 4625 · No real lab records
            included.
          </p>
        ) : (
          <>
            <p>
              {a.agent_name || a.hostname} · Rule {a.rule_id} · Event{" "}
              {a.event_id || "unknown"} · Record {a.record_id || "unknown"}
            </p>
            <button className="link" onClick={() => open(a)}>
              View evidence and case notes <ArrowRight />
            </button>
          </>
        )}
      </section>
      <Analysis
        key={key}
        a={a}
        tick={tick}
        running={running}
        run={run}
        filter={filter}
      />
    </>
  );
}
function Analysis({ a, tick, running, run, filter }) {
  const [preview, set] = useState(null),
    [error, fail] = useState(""),
    [report, show] = useState(null),
    [retry, check] = useState(0);
  const selection = {
    alert_id: a.alert_id || a.id,
    source: a.demo ? "demo" : a.alert_id || a.saved_at ? "saved" : "live",
  };
  useEffect(() => {
    let active = true;
    set(null);
    fail("");
    api("ai/preview", selection)
      .then((r) => {
        if (active) set(r.data);
      })
      .catch((e) => {
        if (active) fail(e.message);
      });
    return () => {
      active = false;
    };
  }, [retry, tick]);
  async function send() {
    run(true);
    fail("");
    try {
      const r = await api("ai/analyze", {
        ...selection,
        fingerprint: preview.fingerprint,
        confirmed: true,
      });
      show(r.data);
    } catch (e) {
      fail(e.message);
    } finally {
      run(false);
    }
  }
  return (
    <>
      <div className="two">
        <section>
          <header>
            <h2>
              <ShieldCheck /> Local preview
            </h2>
            <small>
              {a.demo
                ? "Synthetic"
                : selection.source === "saved"
                  ? "PostgreSQL"
                  : "Wazuh"}
            </small>
          </header>
          <p>
            Only these alert fields accompany the fixed analysis instructions.
            Host, IP, notes and raw logs stay local.
          </p>
          {preview ? (
            <pre
              style={{
                whiteSpace: "pre-wrap",
                overflowWrap: "anywhere",
                fontSize: 12,
                color: "var(--mint)",
                lineHeight: 1.6,
              }}
            >
              {JSON.stringify(preview.fields, null, 2)}
            </pre>
          ) : (
            !error && <p>Preparing preview…</p>
          )}
        </section>
        <section>
          <header>
            <h2>
              <Sparkles /> OpenAI assessment
            </h2>
          </header>
          {preview && (
            <>
              <p>
                {preview.model} ·{" "}
                {preview.configured ? "Key configured" : "Setup required"}
              </p>
              {!preview.configured && (
                <article>
                  <b>Connect your project key</b>
                  <p>
                    Open “Connect OpenAI.cmd” in the backend folder, save the
                    key in the Windows dialog, then check again.
                  </p>
                  <button className="link" onClick={() => check(retry + 1)}>
                    Check again <RefreshCw />
                  </button>
                </article>
              )}
              <p>
                One click sends the preview to OpenAI. API charges may apply. No
                automatic requests or case updates.
              </p>
              <button
                className="primary"
                disabled={!preview.configured || running || !!report}
                onClick={send}
              >
                <Sparkles />
                {running
                  ? "Analyzing…"
                  : report
                    ? "Analysis complete"
                    : "Send to OpenAI"}
              </button>
            </>
          )}
          {error && (
            <p role="alert" className="warn">
              {error}
            </p>
          )}
          {!preview && error && (
            <button onClick={() => check(retry + 1)}>
              Retry local preview
            </button>
          )}
        </section>
      </div>
      {report && (
        <section>
          <header>
            <h2>Analyst review · {report.model}</h2>
            <Badge value={report.assessment.priority} />
          </header>
          <h3>{report.assessment.summary}</h3>
          <p>{report.assessment.rationale}</p>
          <article>
            <b>Evidence limits</b>
            <p>{report.assessment.limitations}</p>
          </article>
          <h3>Recommended checks</h3>
          {report.assessment.checks.map((c, i) => (
            <p key={i}>
              {i + 1}. {c}
            </p>
          ))}
          <h3>When to escalate</h3>
          <p>{report.assessment.escalate_if}</p>
          <small>
            AI-generated guidance. Verify before acting. This report clears when
            you leave this view.
          </small>
        </section>
      )}
      {!a.demo && (
        <section>
          <header>
            <h2>Local checklist</h2>
            <small>Works offline with saved evidence</small>
          </header>
          <p>
            1. Verify record {a.record_id || "details"} at{" "}
            {date(a.timestamp || a.event_time)} UTC on the endpoint.
          </p>
          <p>
            2.{" "}
            {a.event_id === "4625"
              ? "Compare failed sign-ins with successful logins from the same source."
              : a.event_id === "4616"
                ? "Compare the time offset and process with authorized clock synchronization."
                : "Check the provider, event channel and frequency against normal activity."}
          </p>
          <p>3. Confirm authorization and document findings in the case.</p>
          <button
            className="link"
            onClick={() => filter({ rule_id: a.rule_id, agent_id: a.agent_id })}
          >
            Review matching live alerts <ArrowRight />
          </button>
        </section>
      )}
    </>
  );
}
createRoot(document.getElementById("root")).render(<App />);

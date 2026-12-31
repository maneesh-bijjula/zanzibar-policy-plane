import { useMemo, useState } from 'react';
import type { TupleItem } from '../types';

interface NodePos {
  id: string;
  label: string;
  ns: string;
  x: number;
  y: number;
}

const NS_COL: Record<string, number> = {
  user: 90,
  group: 310,
  org: 310,
  folder: 560,
  doc: 820,
  dataset: 820,
};

const NS_STYLE: Record<string, { fill: string; stroke: string; text: string }> = {
  user: { fill: '#0c1f2e', stroke: '#38bdf8', text: '#bae6fd' },
  group: { fill: '#172033', stroke: '#818cf8', text: '#c7d2fe' },
  org: { fill: '#1a1f2e', stroke: '#a78bfa', text: '#ddd6fe' },
  folder: { fill: '#162426', stroke: '#2dd4bf', text: '#99f6e4' },
  doc: { fill: '#0f2922', stroke: '#34d399', text: '#a7f3d0' },
  dataset: { fill: '#2a1f10', stroke: '#fbbf24', text: '#fde68a' },
};

function stripUserset(s: string): string {
  const idx = s.indexOf('#');
  return idx >= 0 ? s.slice(0, idx) : s;
}

function nsOf(id: string): string {
  const idx = id.indexOf(':');
  return idx >= 0 ? id.slice(0, idx) : 'user';
}

export function RelationGraph({ tuples, tenant }: { tuples: TupleItem[]; tenant: string }) {
  const [hoverEdge, setHoverEdge] = useState<TupleItem | null>(null);

  const { nodes, edges, height } = useMemo(() => {
    const filtered = tuples.filter((t) => t.tenant_id === tenant);
    const ids = new Set<string>();
    for (const t of filtered) {
      ids.add(t.object);
      ids.add(stripUserset(t.subject));
    }
    const cols: Record<number, string[]> = {};
    for (const id of Array.from(ids).sort()) {
      const col = NS_COL[nsOf(id)] ?? 560;
      cols[col] = cols[col] ?? [];
      cols[col].push(id);
    }
    const nodeMap = new Map<string, NodePos>();
    let maxRows = 4;
    for (const colStr of Object.keys(cols)) {
      const x = Number(colStr);
      const list = cols[x];
      maxRows = Math.max(maxRows, list.length);
      list.forEach((id, i) => {
        const y = 78 + i * 64;
        const short = id.includes(':') ? id.split(':')[1] : id;
        nodeMap.set(id, { id, label: short, ns: nsOf(id), x, y });
      });
    }
    const h = Math.max(420, 120 + maxRows * 64);
    return { nodes: Array.from(nodeMap.values()), edges: filtered, height: h, nodeMap };
  }, [tuples, tenant]);

  const byId = useMemo(() => {
    const m = new Map<string, NodePos>();
    for (const n of nodes) m.set(n.id, n);
    return m;
  }, [nodes]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
        <div className="flex flex-wrap items-center gap-4">
          <span className="inline-flex items-center gap-1.5"><span className="inline-block h-0.5 w-5 bg-slate-500" /> Direct / Grant</span>
          <span className="inline-flex items-center gap-1.5"><span className="inline-block h-0.5 w-5 bg-cyan-400" /> Parent / Org Arrow</span>
          <span className="inline-flex items-center gap-1.5"><span className="inline-block h-0.5 w-5 border-t-2 border-dashed border-amber-400" /> Caveated ABAC</span>
          <span className="inline-flex items-center gap-1.5"><span className="inline-block h-0.5 w-5 border-t-2 border-dashed border-rose-400" /> Banned / Embargo</span>
        </div>
        <span className="font-mono text-[10.5px] text-cyan-300">
          {hoverEdge
            ? `${hoverEdge.object}#${hoverEdge.relation}@${hoverEdge.subject}${hoverEdge.caveat_name ? ` [caveat:${hoverEdge.caveat_name}]` : ''}`
            : 'Hover any edge to inspect tuple'}
        </span>
      </div>

      <div className="overflow-auto rounded-xl border border-slate-800 bg-[#060a12] p-2">
        <svg viewBox={`0 0 940 ${height}`} className="h-[460px] w-full min-w-[780px]">
          <defs>
            <marker id="arr-slate" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
              <path d="M0,0 L6,3 L0,6 Z" fill="#64748b" />
            </marker>
            <marker id="arr-cyan" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
              <path d="M0,0 L6,3 L0,6 Z" fill="#22d3ee" />
            </marker>
            <marker id="arr-amber" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
              <path d="M0,0 L6,3 L0,6 Z" fill="#fbbf24" />
            </marker>
            <marker id="arr-rose" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
              <path d="M0,0 L6,3 L0,6 Z" fill="#fb7185" />
            </marker>
          </defs>

          {[
            { x: 90, label: 'SUBJECTS (user)' },
            { x: 310, label: 'GROUPS & ORGS' },
            { x: 560, label: 'FOLDERS' },
            { x: 820, label: 'DOCS & DATASETS' },
          ].map((hdr) => (
            <text key={hdr.label} x={hdr.x} y={30} textAnchor="middle" fill="#64748b" fontSize="10" fontFamily="monospace">
              {hdr.label}
            </text>
          ))}

          {edges.map((e) => {
            const src = byId.get(stripUserset(e.subject));
            const dst = byId.get(e.object);
            if (!src || !dst) return null;
            const isBan = e.relation === 'banned' || e.relation === 'embargo';
            const isCav = Boolean(e.caveat_name);
            const isArrow = e.relation === 'parent' || e.relation === 'org';
            const stroke = isBan ? '#fb7185' : isCav ? '#fbbf24' : isArrow ? '#22d3ee' : '#475569';
            const marker = isBan ? 'url(#arr-rose)' : isCav ? 'url(#arr-amber)' : isArrow ? 'url(#arr-cyan)' : 'url(#arr-slate)';
            const isSameCol = src.x === dst.x;
            const x1 = isSameCol ? src.x + 68 : src.x + 68;
            const x2 = isSameCol ? dst.x + 68 : dst.x - 68;
            const dx = isSameCol ? 55 : (x2 - x1) * 0.45;
            const d = isSameCol
              ? `M ${x1} ${src.y} C ${x1 + dx} ${src.y}, ${x2 + dx} ${dst.y}, ${x2} ${dst.y}`
              : `M ${x1} ${src.y} C ${x1 + dx} ${src.y}, ${x2 - dx} ${dst.y}, ${x2} ${dst.y}`;
            const active = hoverEdge?.id === e.id;
            return (
              <path
                key={e.id}
                d={d}
                fill="none"
                stroke={stroke}
                strokeWidth={active ? 2.6 : 1.5}
                strokeOpacity={active ? 1 : isBan || isCav ? 0.9 : 0.65}
                strokeDasharray={isBan || isCav ? '5 4' : undefined}
                markerEnd={marker}
                className="cursor-pointer transition-opacity"
                onMouseEnter={() => setHoverEdge(e)}
                onMouseLeave={() => setHoverEdge(null)}
              />
            );
          })}

          {nodes.map((n) => {
            const st = NS_STYLE[n.ns] ?? NS_STYLE.group;
            return (
              <g key={n.id} transform={`translate(${n.x - 66}, ${n.y - 17})`}>
                <rect width="132" height="34" rx="8" fill={st.fill} stroke={st.stroke} strokeWidth="1.2" />
                <text x="66" y="13" textAnchor="middle" fill={st.stroke} fontSize="8" fontFamily="monospace" opacity="0.85">
                  {n.ns}
                </text>
                <text x="66" y="26" textAnchor="middle" fill={st.text} fontSize="10.5" fontFamily="monospace" fontWeight="600">
                  {n.label}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}

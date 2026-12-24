(function(){
const D = JSON.parse(document.getElementById('data').textContent);
const A = D.architecture || {nodes:[],edges:[],lanes:[]};
const C = D.catalogue.checks, S = D.catalogue.standards, stds = D.meta.standards;
const $ = id => document.getElementById(id);
const esc = s => String(s==null?'':s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const NS = 'http://www.w3.org/2000/svg';
const svg = $('mapsvg');
const params = new URLSearchParams(location.search);
const CAPTURE = params.has('capture');
const sevIcon = window.nfrMagicSevIcon, confBars = window.nfrMagicConf, cite = window.nfrMagicCite, provTags = window.nfrMagicProvTags;
if(!A.nodes.length){ $('mapwrap').innerHTML = '<div class="empty-state">No components found. Add IaC, or write architecture.json from the design document (see the skill instructions).</div>'; return; }
$('mapsub').textContent = (A.title ? A.title + ' · ' : '') + 'Click a component for detail. Drag to pan, scroll to zoom.';

const SEVS = ['critical','high','medium','low','info'];
const SW = {critical:100, high:30, medium:8, low:2, info:1};
let P = {};
function palette(){
  const css = getComputedStyle(document.body), V = n => css.getPropertyValue(n).trim();
  P = {void:V('--void'), surface:V('--surface'), raised:V('--raised'), raised2:V('--raised2'), ink:V('--ink'), ink2:V('--ink2'), ink3:V('--ink3'),
    hair:V('--hair'), edge:V('--edge'), accent:V('--accent'), abst:V('--abst'), noev:V('--st-noev'),
    critical:V('--crit'), high:V('--high'), medium:V('--med'), low:V('--low'), info:V('--low'), pass:V('--pass'), review:V('--accent'), clean:V('--pass')};
}
palette();

// ---------- finding index and lenses ----------
const FIND = {};
D.results.forEach(r => r.findings.forEach(f => FIND[f.id] = {f, r}));
(D.external||[]).forEach(f => FIND[f.id] = {f, r:{id:'EXTERNAL', status:'fail'}});
const RES = {}; D.results.forEach(r => RES[r.id] = r);
const LENSES = [
  ['all','All findings',null,'◇'], ['security','Security',['SEC'],'⛨'], ['resilience','Resilience',['RES','PERF'],'↻'],
  ['privacy','Privacy & data',['PRIV','PAY'],'◉'], ['ops','Operations',['OBS','OPS','MAINT','COST'],'⚙'],
  ['supply','Supply chain',['SUP'],'⛓'], ['ai','AI',['AI'],'✦'], ['access','Accessibility',['ACC'],'◐']
];
let lens = 'all';
function inLens(checkId){
  const L = LENSES.find(l=>l[0]===lens)[2];
  if(!L) return true;
  if(checkId==='EXTERNAL') return L.includes('SEC');
  return C[checkId] && L.includes(C[checkId].category);
}
function nodeState(n){
  const items = [];
  n.findings.forEach(x => { const h = FIND[x.id]; if(h && inLens(x.check)) items.push({kind:'finding', check:x.check, f:h.f}); });
  n.checks.forEach(cid => { const r = RES[cid]; if(r && inLens(cid)) items.push({kind:'check', check:cid, r}); });
  let worst = null, review = 0, open = 0, score = 0;
  const ring = {det:0, agent:0, abst:0, open:0};
  items.forEach(it => {
    const st = it.kind==='finding' ? it.f.status : it.r.status;
    const sev = it.kind==='finding' ? it.f.severity : (it.r.effective_severity||it.r.severity);
    const src = it.kind==='finding' ? String(it.f.source||'detector') : (it.r.review ? 'agent' : 'detector');
    if(st==='not_determinable') ring.abst++;
    else if(st==='needs_review' || st==='not_found') ring.open++;
    else if(src.indexOf('agent')>=0 || src==='assumption') ring.agent++;
    else ring.det++;
    if(st==='fail'){ open++; score += SW[sev]||1; if(worst===null || SEVS.indexOf(sev) < SEVS.indexOf(worst)) worst = sev; }
    else if(st==='needs_review' || st==='not_found' || st==='partial' || st==='not_determinable'){ review++; score += 0.5; }
  });
  return {items, worst, review, open, score, ring, status: worst || (review ? 'review' : 'clean')};
}

// ---------- layout ----------
const NW = 224, NH = 64, GY = 18, LGAP = A.lanes.length > 5 ? 72 : 96, TOP = 70, PADX = 44;
const usedLanes = A.lanes.filter(l => A.nodes.some(n => n.tier===l.id));
const lanes = usedLanes.map(l => l.id);
const laneOf = {}; A.nodes.forEach(n => laneOf[n.id] = Math.max(0, lanes.indexOf(n.tier)));
const nbr = {}; A.nodes.forEach(n => nbr[n.id] = new Set());
A.edges.forEach(e => { if(nbr[e.from] && nbr[e.to]){ nbr[e.from].add(e.to); nbr[e.to].add(e.from); } });
const cols = lanes.map((_,i) => A.nodes.filter(n => laneOf[n.id]===i));
const KORDER = ['actor','external','gateway','network','service','function','queue','ai','database','storage','identity','key','monitor','process'];
cols.forEach(c => c.sort((a,b) => (KORDER.indexOf(a.kind)-KORDER.indexOf(b.kind)) || String(a.label).localeCompare(String(b.label))));
const pos = {};
function place(){
  const maxN = Math.max(...cols.map(c=>c.length)), Hc = maxN*(NH+GY);
  cols.forEach((c,i) => { const off = (Hc - c.length*(NH+GY))/2; c.forEach((n,j) => pos[n.id] = {x: PADX + i*(NW+LGAP), y: TOP + off + j*(NH+GY)}); });
}
place();
for(let it=0; it<8; it++){
  cols.forEach(c => {
    const key = n => { const ys = [...nbr[n.id]].filter(m => laneOf[m]!==laneOf[n.id]).map(m => pos[m].y); return ys.length ? ys.reduce((a,b)=>a+b,0)/ys.length : pos[n.id].y; };
    const k = new Map(c.map(n => [n.id, key(n)]));
    c.sort((a,b) => k.get(a.id) - k.get(b.id));
  });
  place();
}
const W = PADX*2 + lanes.length*NW + (lanes.length-1)*LGAP;
const H = TOP + Math.max(...cols.map(c=>c.length))*(NH+GY) + 36;

// ---------- glyphs ----------
const GLYPH = {
  gateway:'M-7 -6h14M-7 0h14M-7 6h14M7 -9l3 3-3 3M7 -3l3 3-3 3M7 3l3 3-3 3',
  network:'M0 -9l8 4v5c0 5-4 8-8 9-4-1-8-4-8-9v-5z',
  service:'M-8 -8h16v16h-16zM-4 -4h8v8h-8z',
  function:'M1 -10l-8 12h7l-2 8 9-12h-7z',
  queue:'M-9 -6h18M-9 0h18M-9 6h18',
  database:'M-8 -6a8 3 0 1 0 16 0a8 3 0 1 0 -16 0M-8 -6v12a8 3 0 0 0 16 0v-12M-8 0a8 3 0 0 0 16 0',
  storage:'M-9 -5l9-5 9 5-9 5zM-9 -5v10l9 5 9-5v-10M0 0v10',
  identity:'M0 -9a4 4 0 1 0 0.01 0M-8 9c0-5 4-7 8-7s8 2 8 7',
  key:'M-3 0a5 5 0 1 0 -0.01 0M2 0h8M7 0v4M10 0v3',
  monitor:'M-9 4l5-6 4 4 5-8 4 5',
  process:'M-8 -8h16M-8 -2h16M-8 4h10M-8 10h6',
  ai:'M0 -9l2.5 6.5 6.5 2.5-6.5 2.5-2.5 6.5-2.5-6.5-6.5-2.5 6.5-2.5z',
  actor:'M0 -9a4 4 0 1 0 0.01 0M-7 9c0-5 3-7 7-7s7 2 7 7M8 -4h4M10 -6v4',
  external:'M-9 0a9 9 0 1 0 18 0a9 9 0 1 0 -18 0M-9 0h18M0 -9c-4 4-4 14 0 18M0 -9c4 4 4 14 0 18'
};
function sevShape(sev, cx, cy, r){
  if(sev==='critical'){ const k = r*0.414; return `M${cx-k} ${cy-r}H${cx+k}L${cx+r} ${cy-k}V${cy+k}L${cx+k} ${cy+r}H${cx-k}L${cx-r} ${cy+k}V${cy-k}Z`; }
  if(sev==='high') return `M${cx} ${cy-r}L${cx+r} ${cy}L${cx} ${cy+r}L${cx-r} ${cy}Z`;
  if(sev==='medium') return `M${cx} ${cy-r}L${cx+r} ${cy+r*0.8}H${cx-r}Z`;
  return `M${cx-r} ${cy}a${r} ${r} 0 1 0 ${2*r} 0a${r} ${r} 0 1 0 ${-2*r} 0`;
}
const el = (t, a={}, parent) => { const e = document.createElementNS(NS, t); for(const k in a) e.setAttribute(k, a[k]); if(parent) parent.appendChild(e); return e; };
const trunc = (s,n) => { s = String(s||''); return s.length>n ? s.slice(0,n-1)+'…' : s; };
const colorFor = st => P[st] || P.ink3;
const FONT = 'Inter,-apple-system,"Segoe UI",system-ui,sans-serif', MONO = 'ui-monospace,Menlo,Consolas,monospace';

// orthogonal path with rounded corners
function orth(pts, r){
  let d = `M${pts[0][0]} ${pts[0][1]}`;
  for(let i=1;i<pts.length-1;i++){
    const [x0,y0]=pts[i-1],[x1,y1]=pts[i],[x2,y2]=pts[i+1];
    const d1 = Math.hypot(x1-x0,y1-y0), d2 = Math.hypot(x2-x1,y2-y1), rr = Math.min(r, d1/2, d2/2);
    if(rr < 0.5){ d += ` L${x1} ${y1}`; continue; }
    const ax = x1 - (x1-x0)/d1*rr, ay = y1 - (y1-y0)/d1*rr, bx = x1 + (x2-x1)/d2*rr, by = y1 + (y2-y1)/d2*rr;
    d += ` L${ax} ${ay} Q${x1} ${y1} ${bx} ${by}`;
  }
  const L = pts[pts.length-1]; return d + ` L${L[0]} ${L[1]}`;
}
function route(e){
  const a = pos[e.from], b = pos[e.to]; if(!a||!b) return null;
  const la = laneOf[e.from], lb = laneOf[e.to];
  const y1 = a.y+NH/2, y2 = b.y+NH/2;
  if(la===lb){ const x = a.x+NW, ox = x + 26 + Math.min(20, Math.abs(y2-y1)*0.04); return {pts:[[x,y1],[ox,y1],[ox,y2],[x,y2]], lx:ox, ly:(y1+y2)/2}; }
  const fwd = la < lb, x1 = fwd ? a.x+NW : a.x, x2 = fwd ? b.x : b.x+NW;
  const mx = fwd ? x2 - LGAP/2 : x2 + LGAP/2;
  if(Math.abs(y1-y2) < 1) return {pts:[[x1,y1],[x2,y2]], lx:(x1+x2)/2, ly:y1};
  return {pts:[[x1,y1],[mx,y1],[mx,y2],[x2,y2]], lx:mx, ly:(y1+y2)/2};
}

// ---------- draw ----------
let VB = {x:0, y:0, w:W, h:H};
let nodeEls = {}, edgeEls = [], topIds = [];
const root = el('g', {}, svg);
function topRisks(){ return A.nodes.map(n => ({n, s:nodeState(n)})).filter(x => x.s.open).sort((a,b) => SEVS.indexOf(a.s.worst)-SEVS.indexOf(b.s.worst) || b.s.score-a.s.score).slice(0,6); }

function build(){
  palette();
  while(root.firstChild) root.removeChild(root.firstChild);
  [...svg.querySelectorAll('defs')].forEach(d => d.remove());
  const defs = el('defs', {}, null); svg.insertBefore(defs, root);
  ['critical','high'].forEach(s => {
    const f = el('filter', {id:'glow-'+s, x:'-30%', y:'-40%', width:'160%', height:'180%'}, defs);
    el('feDropShadow', {dx:0, dy:0, stdDeviation:7, 'flood-color':P[s], 'flood-opacity':.55}, f);
  });
  const mk = el('marker', {id:'arr', viewBox:'0 0 8 8', refX:7, refY:4, markerWidth:7, markerHeight:7, orient:'auto-start-reverse'}, defs);
  el('path', {d:'M0 0L8 4L0 8z', fill:P.edge}, mk);
  const mk2 = el('marker', {id:'arrHot', viewBox:'0 0 8 8', refX:7, refY:4, markerWidth:7, markerHeight:7, orient:'auto-start-reverse'}, defs);
  el('path', {d:'M0 0L8 4L0 8z', fill:P.accent}, mk2);

  const gLanes = el('g', {}, root), gEdges = el('g', {}, root), gNodes = el('g', {}, root);
  lanes.forEach((id,i) => {
    const x = PADX + i*(NW+LGAP) - 16, n = cols[i].length;
    el('rect', {x, y:18, width:NW+32, height:H-36, rx:14, fill:P.raised, 'fill-opacity':.42, stroke:P.hair, 'stroke-dasharray':'2 4'}, gLanes);
    const t = el('text', {x:x+16, y:44, 'font-size':10.5, 'font-weight':800, 'letter-spacing':'.14em', fill:P.ink3, 'font-family':FONT}, gLanes);
    t.textContent = usedLanes[i].label.toUpperCase();
    const c = el('text', {x:x+NW+16, y:44, 'text-anchor':'end', 'font-size':10.5, fill:P.ink3, 'font-family':MONO}, gLanes);
    c.textContent = String(n).padStart(2,'0');
  });
  edgeEls = [];
  const hasFlows = A.edges.some(e => e.kind && e.kind !== 'ref');
  A.edges.forEach(e => {
    const rt = route(e); if(!rt) return;
    const g = el('g', {class:'edge'}, gEdges);
    const isFlow = e.kind !== 'ref' || !hasFlows;
    const line = el('path', {d:orth(rt.pts, 10), fill:'none', stroke:P.edge, 'stroke-width': isFlow ? 1.6 : 1, class:'line',
      'stroke-linejoin':'round', opacity: isFlow ? .9 : .4, 'marker-end': isFlow ? 'url(#arr)' : ''}, g);
    if(e.kind==='async') line.setAttribute('stroke-dasharray','5 4');
    if(e.label){
      const tw = Math.min(150, 6.6*e.label.length+16);
      const lg = el('g', {class:'elabel'}, g);
      el('rect', {x:rt.lx-tw/2, y:rt.ly-10, width:tw, height:20, rx:6, fill:P.surface, stroke:P.hair}, lg);
      const t = el('text', {x:rt.lx, y:rt.ly+4, 'text-anchor':'middle', 'font-size':10.5, fill:P.ink2, 'font-family':MONO}, lg);
      t.textContent = trunc(e.label, 22);
    }
    edgeEls.push({e, g, line, isFlow});
  });
  nodeEls = {};
  A.nodes.forEach(n => {
    const p = pos[n.id];
    const g = el('g', {class:'node', transform:`translate(${p.x} ${p.y})`, tabindex:0, role:'button', 'aria-label':n.label}, gNodes);
    const card = el('rect', {class:'card', width:NW, height:NH, rx:10, fill:P.surface, stroke:P.hair, 'stroke-width':1.2}, g);
    const strip = el('rect', {x:0, y:10, width:3, height:NH-20, rx:1.5, fill:P.hair}, g);
    const ringG = el('g', {transform:`translate(32 ${NH/2})`}, g);
    el('circle', {r:18, fill:P.raised2}, ringG);
    const gp = el('path', {d:GLYPH[n.kind]||GLYPH.service, fill:'none', stroke:P.ink2, 'stroke-width':1.6, 'stroke-linejoin':'round', 'stroke-linecap':'round'}, ringG);
    const t1 = el('text', {class:'t1', x:60, y:28, 'font-size':13.5, 'font-weight':700, fill:P.ink, 'font-family':FONT}, g); t1.textContent = trunc(n.label, 18);
    const t2 = el('text', {class:'t2', x:60, y:46, 'font-size':11, fill:P.ink3, 'font-family':MONO}, g); t2.textContent = trunc(n.type || n.tier, 24);
    const badge = el('g', {transform:`translate(${NW-14} 14)`}, g);
    const bp = el('path', {class:'', fill:'none', 'stroke-width':2, opacity:0}, badge);
    const bs = el('path', {}, badge);
    const bt = el('text', {x:-14, y:4.5, 'text-anchor':'end', 'font-size':12, 'font-weight':800, 'font-family':MONO}, badge);
    const ti = el('title', {}, g); ti.textContent = n.label + (n.type? ' · '+n.type : '');
    nodeEls[n.id] = {g, card, strip, ringG, gp, bp, bs, bt};
    g.addEventListener('click', ev => { ev.stopPropagation(); select(n.id); });
    g.addEventListener('keydown', ev => { if(ev.key==='Enter' || ev.key===' '){ ev.preventDefault(); select(n.id); } });
    g.addEventListener('mouseenter', () => hover(n.id));
    g.addEventListener('mouseleave', () => hover(null));
  });
  paint();
  if(selected) select(selected, true);
  drawMini();
}

function arcPath(r, a0, a1){
  const p = a => [r*Math.cos(a - Math.PI/2), r*Math.sin(a - Math.PI/2)];
  const [x0,y0] = p(a0), [x1,y1] = p(a1);
  return `M${x0} ${y0}A${r} ${r} 0 ${a1-a0>Math.PI?1:0} 1 ${x1} ${y1}`;
}
function paint(){
  topIds = topRisks().slice(0,3).map(x => x.n.id);
  A.nodes.forEach(n => {
    const s = nodeState(n), E = nodeEls[n.id], c = colorFor(s.status);
    E.strip.setAttribute('fill', s.items.length ? c : P.hair);
    E.gp.setAttribute('stroke', s.worst ? c : P.ink2);
    // coverage ring: deterministic, agent, abstained, not assessed
    E.ringG.querySelectorAll('.cov').forEach(x => x.remove());
    const tot = s.ring.det + s.ring.agent + s.ring.abst + s.ring.open;
    if(tot){
      let a = 0; const gap = 0.07;
      [['det',P.accent],['agent',P.pass],['abst',P.abst],['open',P.noev]].forEach(([k,cc]) => {
        if(!s.ring[k]) return;
        const span = 2*Math.PI*s.ring[k]/tot, a0 = a + (tot>1?gap/2:0), a1 = a + span - (tot>1?gap/2:0) - (tot===1?0.0001:0);
        const pth = el('path', {class:'cov', d:arcPath(21.5, a0, a1), fill:'none', stroke:cc, 'stroke-width':3, 'stroke-linecap':'round'}, E.ringG);
        if(k==='open') pth.setAttribute('stroke-dasharray','2 3');
        el('title', {}, pth).textContent = {det:'Deterministic',agent:'Agent-judged',abst:'Abstained',open:'Not yet assessed'}[k] + ': ' + s.ring[k];
        a += span;
      });
    }
    const cnt = s.open || s.review;
    if(s.open){
      E.bs.setAttribute('d', sevShape(s.worst, 0, 0, 7.5)); E.bs.setAttribute('fill', c);
      E.bt.textContent = s.open; E.bt.setAttribute('fill', c);
    } else if(s.review){
      E.bs.setAttribute('d', sevShape('low', 0, 0, 6.5)); E.bs.setAttribute('fill', 'none'); E.bs.setAttribute('stroke', P.accent); E.bs.setAttribute('stroke-width', 1.5);
      E.bt.textContent = '?'; E.bt.setAttribute('fill', P.accent);
    } else { E.bs.setAttribute('d', ''); E.bt.textContent = ''; }
    E.bp.setAttribute('d', s.worst ? sevShape(s.worst, 0, 0, 9) : '');
    E.bp.setAttribute('stroke', c);
    E.bp.classList.toggle('pulse', s.worst==='critical');
    E.bp.setAttribute('opacity', s.worst==='critical' ? .6 : 0);
    const isTop = topIds.includes(n.id) && (s.worst==='critical' || s.worst==='high');
    E.card.setAttribute('filter', isTop ? `url(#glow-${s.worst})` : '');
    E.card.setAttribute('stroke', n.id===selected ? P.accent : (isTop ? c : P.hair));
    E.card.setAttribute('stroke-opacity', isTop && n.id!==selected ? .7 : 1);
    n._s = s;
  });
  $('legend2').innerHTML = [['critical','Critical'],['high','High'],['medium','Medium'],['low','Low']]
    .map(([k,l]) => `<div>${sevIcon(k,13)}${l}</div>`).join('') +
    `<div style="margin-top:6px;color:var(--ink3);font-size:11px;letter-spacing:.1em;text-transform:uppercase;font-weight:800">Coverage ring</div>` +
    [['--accent','Deterministic',''],['--pass','Agent-judged',''],['--abst','Abstained',''],['--st-noev','Not assessed','dashed']]
    .map(([v,l,d]) => `<div><svg width="14" height="6"><line x1="1" y1="3" x2="13" y2="3" stroke="var(${v})" stroke-width="3" stroke-linecap="round" ${d?'stroke-dasharray="2 3"':''}/></svg>${l}</div>`).join('');
  if(typeof drawMini === 'function') drawMini();
}

// ---------- view box, pan, zoom, minimap ----------
let animId = 0;
function setVB(v, animate){
  if(!animate || CAPTURE || !document.body.classList.contains('motion')){ VB = v; svg.setAttribute('viewBox', `${v.x} ${v.y} ${v.w} ${v.h}`); afterVB(); return; }
  const from = {...VB}, t0 = performance.now(), dur = 600, id = ++animId;
  const step = now => { if(id!==animId) return; const k = Math.min(1,(now-t0)/dur), e = 1-Math.pow(1-k,3);
    VB = {x:from.x+(v.x-from.x)*e, y:from.y+(v.y-from.y)*e, w:from.w+(v.w-from.w)*e, h:from.h+(v.h-from.h)*e};
    svg.setAttribute('viewBox', `${VB.x} ${VB.y} ${VB.w} ${VB.h}`); afterVB();
    if(k<1) requestAnimationFrame(step); };
  requestAnimationFrame(step);
}
function afterVB(){
  const r = svg.getBoundingClientRect();
  svg.classList.toggle('far', r.width / VB.w < 0.55);
  const vp = $('minimap').querySelector('.vp');
  if(vp){ vp.setAttribute('x', VB.x); vp.setAttribute('y', VB.y); vp.setAttribute('width', VB.w); vp.setAttribute('height', VB.h); }
}
function aspect(){ const r = svg.getBoundingClientRect(); return r.width/Math.max(1,r.height); }
function fitBox(x0, y0, x1, y1, animate, pad){
  pad = pad==null ? 60 : pad;
  const ar = aspect(); let w = (x1-x0)+pad*2, h = (y1-y0)+pad*2+70;
  if(w/h < ar) w = h*ar; else h = w/ar;
  setVB({x:(x0+x1)/2-w/2, y:(y0+y1)/2-h/2-20, w, h}, animate);
}
function fit(animate){ fitBox(0, 0, W, H, animate, 10); }
function fitRisks(){
  const ids = new Set();
  topRisks().slice(0,3).forEach(x => { ids.add(x.n.id); nbr[x.n.id].forEach(m => ids.add(m)); });
  if(!ids.size){ fit(true); return; }
  const ps = [...ids].map(i => pos[i]);
  fitBox(Math.min(...ps.map(p=>p.x)), Math.min(...ps.map(p=>p.y)), Math.max(...ps.map(p=>p.x+NW)), Math.max(...ps.map(p=>p.y+NH)), true);
}
window.nfrMagicFitRisks = fitRisks;
function zoom(f, cx, cy){
  cx = cx ?? VB.x+VB.w/2; cy = cy ?? VB.y+VB.h/2;
  const w = Math.min(W*3, Math.max(260, VB.w*f)), h = w*VB.h/VB.w;
  setVB({x: cx-(cx-VB.x)*w/VB.w, y: cy-(cy-VB.y)*h/VB.h, w, h});
}
function toSvg(ev){ const r = svg.getBoundingClientRect(); return {x: VB.x + (ev.clientX-r.left)*VB.w/r.width, y: VB.y + (ev.clientY-r.top)*VB.h/r.height}; }
svg.addEventListener('wheel', ev => { ev.preventDefault(); const p = toSvg(ev); zoom(ev.deltaY>0?1.12:1/1.12, p.x, p.y); }, {passive:false});
let drag = null;
svg.addEventListener('pointerdown', ev => { if(ev.target.closest('.node')) return; drag = {x:ev.clientX, y:ev.clientY, vb:{...VB}}; svg.classList.add('grabbing'); svg.setPointerCapture(ev.pointerId); });
svg.addEventListener('pointermove', ev => { if(!drag) return; const r = svg.getBoundingClientRect();
  setVB({...drag.vb, x: drag.vb.x - (ev.clientX-drag.x)*VB.w/r.width, y: drag.vb.y - (ev.clientY-drag.y)*VB.h/r.height}); });
svg.addEventListener('pointerup', ev => { if(drag && Math.abs(ev.clientX-drag.x)+Math.abs(ev.clientY-drag.y) < 4) select(null); drag = null; svg.classList.remove('grabbing'); });
$('zin').onclick = () => zoom(1/1.25); $('zout').onclick = () => zoom(1.25); $('zfit').onclick = () => fit(true);
$('fitRiskBtn').onclick = fitRisks;
window.addEventListener('resize', () => { sizeWrap(); fit(false); });

function drawMini(){
  const m = $('minimap'); if(!m) return;
  let s = `<svg viewBox="${-20} ${-20} ${W+40} ${H+40}" preserveAspectRatio="xMidYMid meet">`;
  A.edges.forEach(e => { const a = pos[e.from], b = pos[e.to]; if(a&&b) s += `<line x1="${a.x+NW/2}" y1="${a.y+NH/2}" x2="${b.x+NW/2}" y2="${b.y+NH/2}" stroke="${P.hair}" stroke-width="4"/>`; });
  A.nodes.forEach(n => { const p = pos[n.id], st = n._s || {}; s += `<rect x="${p.x}" y="${p.y}" width="${NW}" height="${NH}" rx="10" fill="${st.worst ? colorFor(st.worst) : (st.review ? P.accent : P.edge)}" opacity="${st.items&&st.items.length?0.9:0.35}"/>`; });
  s += `<rect class="vp" x="${VB.x}" y="${VB.y}" width="${VB.w}" height="${VB.h}" fill="${P.accent}" fill-opacity=".08" stroke="${P.accent}" stroke-width="8" rx="12"/></svg>`;
  m.innerHTML = s;
}
$('minimap').addEventListener('click', ev => {
  const r = $('minimap').getBoundingClientRect(), sw = W+40, sh = H+40, k = Math.min(r.width/sw, r.height/sh);
  const ox = (r.width - sw*k)/2, oy = (r.height - sh*k)/2;
  const x = (ev.clientX - r.left - ox)/k - 20, y = (ev.clientY - r.top - oy)/k - 20;
  setVB({...VB, x: x-VB.w/2, y: y-VB.h/2}, true);
});

// ---------- hover and select ----------
let selected = null;
function hover(id){
  const focus = id || selected;
  A.nodes.forEach(n => nodeEls[n.id].g.classList.toggle('dim', !!focus && n.id!==focus && !nbr[focus].has(n.id)));
  edgeEls.forEach(x => {
    const on = !!focus && (x.e.from===focus || x.e.to===focus);
    x.g.classList.toggle('dim', !!focus && !on); x.g.classList.toggle('hot', on);
    if(x.isFlow) x.line.setAttribute('marker-end', on ? 'url(#arrHot)' : 'url(#arr)');
  });
}
function provBlock(cid){
  if(!C[cid]) return '';
  const rows = [];
  stds.forEach(s => (C[cid].mappings[s]||[]).forEach(id => rows.push([s,id])));
  if(!rows.length) return '';
  const show = rows.slice(0,6);
  return `<div class="prov">${show.map(([s,id]) => `<div><span class="cite">${esc(cite(s,id))}</span>${provTags(cid,s,id)}</div>`).join('')}${rows.length>6?`<div class="meta2">+${rows.length-6} more controls in the checks table</div>`:''}</div>`;
}
function select(id, quiet){
  selected = id;
  A.nodes.forEach(n => nodeEls[n.id].g.classList.toggle('sel', n.id===id));
  if(!quiet) paint();
  hover(null);
  if(!id){ $('drawer').classList.remove('open'); return; }
  const n = A.nodes.find(x=>x.id===id), s = nodeState(n);
  $('dtitle').textContent = n.label;
  $('dmeta').innerHTML = [esc(n.type||''), esc((A.lanes.find(l=>l.id===n.tier)||{}).label||''), n.file? `<span class="loc">${esc(n.file)}${n.line?':'+esc(n.line):''}</span>`:'', n.parts&&n.parts.length? 'includes '+n.parts.map(esc).join(', '):'', n.source==='authored'||n.source==='derived+authored'?'from design':''].filter(Boolean).join(' · ')
    + (n.description? `<div style="margin-top:6px">${esc(n.description)}</div>`:'')
    + `<div class="meta2" style="margin-top:6px">${s.ring.det} deterministic · ${s.ring.agent} agent-judged · ${s.ring.abst} abstained · ${s.ring.open} not assessed</div>`;
  const byCheck = {};
  s.items.forEach(it => (byCheck[it.check] = byCheck[it.check] || []).push(it));
  const order = Object.keys(byCheck).sort((a,b) => {
    const w = k => Math.min(...byCheck[k].map(it => it.kind==='finding' && it.f.status==='fail' ? SEVS.indexOf(it.f.severity) : 9));
    return w(a)-w(b);
  });
  const LAB = {needs_review:'needs review', not_found:'no evidence', not_determinable:'abstained', partial:'partial', pass:'pass', fail:'fail'};
  $('dbody').innerHTML = order.length ? order.map(cid => {
    const its = byCheck[cid], c = C[cid];
    const title = cid==='EXTERNAL' ? 'Imported scanner findings' : c.title;
    const rows = its.map(it => {
      if(it.kind==='check'){
        const r = it.r, v = r.review, sev = r.effective_severity||r.severity;
        const head = r.status==='fail' ? `<span class="sev" style="color:${colorFor(sev)}">${sevIcon(sev,12)}${esc(sev)}</span>` : `<span class="tag">${esc(LAB[r.status]||r.status)}</span>`;
        return `<div class="fl"><div class="top">${head}<span class="meta2">repo-wide check</span>${v?confBars(v.confidence):''}</div>${v?`<div>${v.file?`<span class="loc">${esc(v.file)}${v.line?':'+esc(v.line):''}</span> `:''}${esc(v.rationale||v.evidence||'')}</div>${v.quote?`<div class="ev">“${esc(v.quote)}”</div>`:''}`:''}</div>`;
      }
      const f = it.f;
      const head = f.status==='fail' ? `<span class="sev" style="color:${colorFor(f.severity)}">${sevIcon(f.severity,12)}${esc(f.severity)}</span>` : `<span class="tag">${esc(LAB[f.status]||f.status)}</span>`;
      return `<div class="fl"><div class="top">${head}${f.file?`<span class="loc">${esc(f.file)}${f.line?':'+esc(f.line):''}</span>`:''}${confBars(f.confidence)}</div><div>${esc(f.message||'')}</div><div class="meta2">${esc(f.id||'')} · ${esc(f.source||'detector')}</div></div>`;
    }).join('');
    return `<div class="grp"><div class="gh"><span class="cid">${esc(cid)}</span><span class="gt">${esc(title)}</span></div>${rows}${c?`<div class="fx"><b>Fix:</b> ${esc(c.fix)}</div>`:''}${provBlock(cid)}</div>`;
  }).join('') : `<div class="grp"><div class="fx">No open findings ${lens==='all'?'':'in this lens'} for this component.</div></div>`;
  $('drawer').classList.add('open');
}
$('dclose').onclick = () => select(null);

// ---------- lenses ----------
function lensCount(L){ return D.results.filter(r => (!L || L.includes(C[r.id].category)) && r.status==='fail').length; }
$('lens').innerHTML = LENSES.filter(l => !l[2] || D.results.some(r => l[2].includes(C[r.id].category) && r.status!=='na'))
  .map(l => `<button class="lens ${l[0]==='all'?'on':''}" data-l="${l[0]}"><span aria-hidden="true">${l[3]}</span>${l[1]}<span class="c">${lensCount(l[2])}</span></button>`).join('');
$('lens').querySelectorAll('button').forEach(b => b.onclick = () => { lens = b.dataset.l; $('lens').querySelectorAll('button').forEach(x=>x.classList.toggle('on', x===b)); paint(); if(selected) select(selected); });

// ---------- story ----------
let storyIdx = -1, storyTimer = null, steps = [];
function storyShow(i){
  steps = topRisks(); if(!steps.length) return;
  storyIdx = (i+steps.length)%steps.length;
  const {n, s} = steps[storyIdx], p = pos[n.id];
  const fails = s.items.filter(it => it.kind==='finding' && it.f.status==='fail').sort((a,b)=>SEVS.indexOf(a.f.severity)-SEVS.indexOf(b.f.severity));
  const top = fails[0], c = top && C[top.check];
  const ctrls = [];
  fails.forEach(it => { if(C[it.check]) stds.forEach(st => (C[it.check].mappings[st]||[]).forEach(id => { const k = cite(st,id); if(!ctrls.includes(k)) ctrls.push(k); })); });
  const ar = aspect(); let w = Math.min(W*1.1, Math.max(NW*4.6, 1000)), h = w/ar;
  if(h < NH*6){ h = NH*6; w = h*ar; }
  setVB({x: p.x+NW/2-w*0.62, y: p.y+NH/2-h*0.3, w, h}, true);
  select(n.id); $('drawer').classList.remove('open');
  A.nodes.forEach(m => nodeEls[m.id].g.classList.toggle('dim', m.id!==n.id && !nbr[n.id].has(m.id)));
  const sc = colorFor(s.worst);
  $('story').style.borderLeftColor = sc;
  $('story').innerHTML = `<div class="sk">${sevIcon(s.worst,12)} Risk ${storyIdx+1} of ${steps.length} · ${esc(s.worst)} · ${s.open} open finding${s.open>1?'s':''}</div>
    <div class="st">${esc(n.label)}: ${esc(c? c.title : 'scanner finding')}</div>
    <div class="sb">${esc(top? top.f.message : '')}${top&&top.f.file?` <span class="loc">${esc(top.f.file)}${top.f.line?':'+esc(top.f.line):''}</span>`:''}</div>
    ${c?`<div class="sf"><b>Fix:</b> ${esc(c.fix)}</div>`:''}
    <div class="cc">${ctrls.slice(0,8).map(k=>`<span>${esc(k)}</span>`).join('')}${ctrls.length>8?`<span>+${ctrls.length-8} more</span>`:''}</div>
    <div class="sc"><button class="tb" id="sprev">←</button><button class="tb" id="splay">${storyTimer?'❚❚ Pause':'▶ Auto'}</button><div class="dots">${steps.map((_,j)=>`<i class="${j===storyIdx?'on':''}"></i>`).join('')}</div><button class="tb" id="sdetail">Details</button><button class="tb" id="snext">→</button><button class="tb" id="sclose" aria-label="Close">✕</button></div>`;
  $('story').classList.add('open');
  $('sprev').onclick = () => { stopAuto(); storyShow(storyIdx-1); };
  $('snext').onclick = () => { stopAuto(); storyShow(storyIdx+1); };
  $('sclose').onclick = storyEnd;
  $('sdetail').onclick = () => { stopAuto(); select(n.id); };
  $('splay').onclick = () => { if(storyTimer){ stopAuto(); storyShow(storyIdx); } else startAuto(); };
}
function startAuto(){ stopAuto(); storyTimer = setInterval(() => { if(!document.hidden) storyShow(storyIdx+1); }, 6500); storyShow(Math.max(0,storyIdx)); }
function stopAuto(){ if(storyTimer){ clearInterval(storyTimer); storyTimer = null; } }
function storyEnd(){ stopAuto(); storyIdx = -1; $('story').classList.remove('open'); select(null); fit(true); }
window.nfrMagicStory = storyShow;
$('storyBtn').onclick = () => { if(!topRisks().length){ $('storyBtn').textContent = 'No open risks'; return; } storyShow(0); };
document.addEventListener('keydown', ev => {
  const t = ev.target; if(t && (t.tagName==='INPUT' || t.tagName==='TEXTAREA')) return;
  if(ev.metaKey || ev.ctrlKey || ev.altKey) return;
  if(ev.key==='j'){ stopAuto(); storyShow(storyIdx+1); }
  else if(ev.key==='k'){ stopAuto(); storyShow(storyIdx<0 ? -1 : storyIdx-1); }
  else if(ev.key==='f'){ fitRisks(); }
  else if(ev.key==='p'){ $('presentBtn').click(); }
  else if(storyIdx>=0 && ev.key==='ArrowRight'){ stopAuto(); storyShow(storyIdx+1); }
  else if(storyIdx>=0 && ev.key==='ArrowLeft'){ stopAuto(); storyShow(storyIdx-1); }
  else if(ev.key==='Escape'){ if(storyIdx>=0) storyEnd(); else select(null); }
});
document.addEventListener('visibilitychange', () => { if(document.hidden) animId++; });

// ---------- present ----------
$('presentBtn').onclick = () => { const w = $('mapwrap'); if(document.fullscreenElement) document.exitFullscreen(); else if(w.requestFullscreen) w.requestFullscreen(); };
document.addEventListener('fullscreenchange', () => setTimeout(() => fit(false), 60));

// ---------- exports ----------
function download(name, href){ const a = document.createElement('a'); a.download = name; a.href = href; document.body.appendChild(a); a.click(); a.remove(); }
$('svgBtn').onclick = () => {
  const clone = svg.cloneNode(true);
  clone.setAttribute('viewBox', `0 0 ${W} ${H}`); clone.setAttribute('width', W); clone.setAttribute('height', H);
  clone.classList.remove('far', 'grabbing');
  clone.querySelectorAll('.dim').forEach(x => x.classList.remove('dim'));
  const bg = document.createElementNS(NS, 'rect'); bg.setAttribute('width', W); bg.setAttribute('height', H); bg.setAttribute('fill', P.void);
  clone.insertBefore(bg, clone.querySelector('g'));
  download('nfr-magic-map.svg', 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(new XMLSerializer().serializeToString(clone)));
};
function shareCard(){ const keep = lens; lens = 'all'; try { return drawCard(); } finally { lens = keep; } }
function cardShape(x, sev, cx, cy, r, colr){
  x.fillStyle = colr; x.beginPath();
  if(sev==='critical'){ const k = r*0.414; x.moveTo(cx-k,cy-r); x.lineTo(cx+k,cy-r); x.lineTo(cx+r,cy-k); x.lineTo(cx+r,cy+k); x.lineTo(cx+k,cy+r); x.lineTo(cx-k,cy+r); x.lineTo(cx-r,cy+k); x.lineTo(cx-r,cy-k); }
  else if(sev==='high'){ x.moveTo(cx,cy-r); x.lineTo(cx+r,cy); x.lineTo(cx,cy+r); x.lineTo(cx-r,cy); }
  else if(sev==='medium'){ x.moveTo(cx,cy-r); x.lineTo(cx+r,cy+r*0.8); x.lineTo(cx-r,cy+r*0.8); }
  else x.arc(cx,cy,r,0,Math.PI*2);
  x.closePath(); x.fill();
}
function drawCard(){
  const K = {void:'#07090d', surface:'#0d1117', raised:'#141b25', ink:'#e6edf3', ink2:'#9aa7b4', ink3:'#7b8794', hair:'#2a3544', accent:'#6ea8ff',
    critical:'#ff6b7a', high:'#ff9f43', medium:'#f2d04b', low:'#5bc0ff', pass:'#3ddc97'};
  const cv = document.createElement('canvas'); cv.width = 1200; cv.height = 630; const x = cv.getContext('2d');
  x.fillStyle = K.void; x.fillRect(0,0,1200,630);
  x.strokeStyle = 'rgba(110,168,255,.05)'; x.lineWidth = 1;
  for(let i=0;i<=1200;i+=24){ x.beginPath(); x.moveTo(i+.5,0); x.lineTo(i+.5,630); x.stroke(); }
  for(let j=0;j<=630;j+=24){ x.beginPath(); x.moveTo(0,j+.5); x.lineTo(1200,j+.5); x.stroke(); }
  const gr = x.createRadialGradient(600,315,200,600,315,760); gr.addColorStop(0,'rgba(0,0,0,0)'); gr.addColorStop(1,'rgba(0,0,0,.6)'); x.fillStyle = gr; x.fillRect(0,0,1200,630);
  x.strokeStyle = K.accent; x.lineWidth = 2.4; x.beginPath();
  [[0,-14],[12,-7],[12,7],[0,14],[-12,7],[-12,-7]].forEach(([a,b],i)=> i? x.lineTo(70+a,64+b) : x.moveTo(70+a,64+b)); x.closePath(); x.stroke();
  x.fillStyle = K.ink; x.font = '800 20px Inter,system-ui,sans-serif'; x.fillText('NFR Magic', 94, 71);
  x.fillStyle = K.ink3; x.font = '600 14px ui-monospace,Menlo,monospace'; x.fillText('run ' + (D.meta.run_id||'') + ' · ' + (D.meta.generated||'').slice(0,10), 210, 71);
  x.fillStyle = K.ink; x.font = '800 48px Inter,system-ui,sans-serif'; x.fillText(trunc(A.title || D.meta.repo, 24), 56, 146);
  const sc = D.summary.score, scol = sc>=80? K.pass : sc>=50? K.medium : K.critical;
  x.lineCap = 'round'; x.lineWidth = 14; x.strokeStyle = K.hair; x.beginPath(); x.arc(126, 262, 62, Math.PI*0.75, Math.PI*2.25); x.stroke();
  x.strokeStyle = scol; x.shadowColor = scol; x.shadowBlur = 14; x.beginPath(); x.arc(126, 262, 62, Math.PI*0.75, Math.PI*0.75 + Math.PI*1.5*(sc||0)/100); x.stroke(); x.shadowBlur = 0;
  x.fillStyle = K.ink; x.font = '800 38px Inter,system-ui,sans-serif'; x.textAlign = 'center'; x.fillText((sc==null?'–':sc)+'%', 126, 276); x.textAlign = 'left';
  const fs = D.summary.findings_by_severity;
  ['critical','high','medium','low'].forEach((k,i) => { const bx = 232 + i*92;
    cardShape(x, k, bx+9, 222, 9, K[k]);
    x.fillStyle = (fs[k]||0) ? K[k] : K.ink3; x.font = '800 36px Inter,system-ui,sans-serif'; x.fillText(String(fs[k]||0), bx, 274);
    x.fillStyle = K.ink2; x.font = '700 12px Inter,system-ui,sans-serif'; x.fillText(k.toUpperCase(), bx, 296); });
  const gate = document.querySelector('#gatebox .gate'), bad = gate && gate.classList.contains('bad');
  x.fillStyle = bad ? K.critical : K.pass; x.font = '800 13px Inter,system-ui,sans-serif'; x.fillText(bad ? '● GATE FAIL' : '● GATE PASS', 56, 352);
  x.fillStyle = K.ink3; x.font = '800 12px Inter,system-ui,sans-serif'; x.fillText('TOP RISKS', 56, 390);
  topRisks().slice(0,3).forEach((t,i) => {
    const f = t.s.items.filter(it=>it.kind==='finding'&&it.f.status==='fail').sort((a,b)=>SEVS.indexOf(a.f.severity)-SEVS.indexOf(b.f.severity))[0];
    cardShape(x, t.s.worst, 64, 416+i*50, 7, K[t.s.worst]||K.ink3);
    x.fillStyle = K.ink; x.font = '700 19px Inter,system-ui,sans-serif'; x.fillText(trunc(t.n.label, 26), 82, 422+i*50);
    x.fillStyle = K.ink2; x.font = '400 14px Inter,system-ui,sans-serif'; x.fillText(trunc(f? (C[f.check]? C[f.check].title : f.f.message) : '', 40), 82, 441+i*50);
  });
  const mx = 620, my = 92, mw = 530, mh = 430, s = Math.min(mw/W, mh/H), ox = mx + (mw - W*s)/2, oy = my + (mh - H*s)/2;
  x.fillStyle = 'rgba(13,17,23,.9)'; x.strokeStyle = K.hair; x.lineWidth = 1; x.beginPath(); x.roundRect ? x.roundRect(mx-18, my-18, mw+36, mh+36, 16) : x.rect(mx-18, my-18, mw+36, mh+36); x.fill(); x.stroke();
  x.strokeStyle = '#3a4a5e'; x.lineWidth = 1.2;
  A.edges.forEach(e => { const rt = route(e); if(!rt) return; x.beginPath(); rt.pts.forEach(([px,py],i) => i ? x.lineTo(ox+px*s, oy+py*s) : x.moveTo(ox+px*s, oy+py*s)); x.stroke(); });
  A.nodes.forEach(n => { const p = pos[n.id], st = nodeState(n), c2 = st.worst ? K[st.worst] : (st.review ? K.accent : K.pass);
    x.globalAlpha = st.items.length ? 1 : .3; x.fillStyle = K.raised; x.strokeStyle = c2; x.lineWidth = 1.5;
    if(st.worst==='critical'){ x.shadowColor = c2; x.shadowBlur = 16; }
    x.beginPath(); x.roundRect ? x.roundRect(ox+p.x*s, oy+p.y*s, NW*s, NH*s, 5) : x.rect(ox+p.x*s, oy+p.y*s, NW*s, NH*s); x.fill(); x.stroke(); x.shadowBlur = 0;
    x.fillStyle = c2; x.fillRect(ox+p.x*s, oy+p.y*s+3, 3, NH*s-6); x.globalAlpha = 1; });
  x.fillStyle = K.ink3; x.font = '500 13px ui-monospace,Menlo,monospace';
  x.fillText(trunc(stds.length + ' standards · ' + stds.join(' · '), 84), 56, 596);
  x.fillStyle = K.ink3; x.textAlign = 'right'; x.font = '600 12px Inter,system-ui,sans-serif'; x.fillText('Advisory review, not a certification', 1150, 596); x.textAlign = 'left';
  return cv;
}
$('cardBtn').onclick = () => download('nfr-magic-share-card.png', shareCard().toDataURL('image/png'));
window.nfrMagicShareCard = shareCard;

// ---------- public hooks ----------
window.nfrMagicFocus = id => {
  if(!pos[id]) return;
  $('secConsole').scrollIntoView({behavior:'smooth'});
  const ar = aspect(), w = Math.max(NW*3.4, Math.min(W, 800)), h = w/ar, p = pos[id];
  setTimeout(() => { setVB({x:p.x+NW/2-w/2, y:p.y+NH/2-h/2, w, h}, true); select(id); }, 350);
};
window.nfrMagicRepaint = () => { build(); afterVB(); };

function sizeWrap(){
  const wrap = $('mapwrap'); if(document.fullscreenElement) return;
  const ideal = wrap.clientWidth * H / W + 140;
  wrap.style.height = Math.round(Math.max(520, Math.min(ideal, window.innerHeight*0.78))) + 'px';
}
sizeWrap(); build(); fit(false);
if(svg.getBoundingClientRect().width / VB.w < 0.72 && topRisks().length){ // too small to read: open at a readable scale on the top risk
  const r = svg.getBoundingClientRect(), w = r.width/0.9, h = w*r.height/r.width, p0 = pos[topRisks()[0].n.id];
  setVB({x: Math.max(-20, Math.min(W-w+20, p0.x+NW/2-w/2)), y: H/2-h/2, w, h});
}
if(location.hash === '#story' || params.has('autoplay')) setTimeout(() => { params.has('autoplay') ? startAuto() : storyShow(0); }, CAPTURE ? 0 : 500);
})();

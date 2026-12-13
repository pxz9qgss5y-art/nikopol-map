'use strict';
// Карта повітряних загроз — Нікопольщина (один або кілька Telegram-каналів).
// Node 18+, без залежностей. Поруч мають лежати: channels.json, local.json, public/index.html
const http = require('http'), fs = require('fs'), path = require('path');
const DIR = __dirname, rd = f => JSON.parse(fs.readFileSync(path.join(DIR, f), 'utf8'));
const cfg = rd('channels.json'), loc = rd('local.json');
const CHANNELS = [].concat(cfg.channel || cfg.channels || [])
  .map(s => String(s).trim().replace(/^https?:\/\/t\.me\/(s\/)?/, '').replace(/^@/, '').replace(/[/?#].*$/, ''))
  .filter(c => /^[A-Za-z0-9_]{4,}$/.test(c));
const TTL = (cfg.ttlMinutes || 120) * 60000, POLL = Math.max(2, cfg.pollSeconds || 15) * 1000;
const [W, N, E, S] = String(loc.viewbox || '33.75,47.95,35.0,47.40').split(',').map(Number); // захід,північ,схід,південь
const CENTER = { lat: (N + S) / 2, lon: (W + E) / 2 };
const UA = 'nikopol-threatmap/2.0 (self-hosted; data © OpenStreetMap)';
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const R = Math.PI / 180;
const km = (a, b) => 6371 * Math.hypot((b.lon - a.lon) * R * Math.cos((a.lat + b.lat) / 2 * R), (b.lat - a.lat) * R);

// ---------- Нормалізація: українські й російські написання зводяться до однієї форми ----------
const norm = s => String(s || '').toLowerCase().replace(/ё/g, 'е').replace(/[ʼ’'`‘´ьъ]/g, '')
  .replace(/[іїы]/g, 'и').replace(/[єэ]/g, 'е').replace(/ґ/g, 'г').replace(/[^a-zа-я0-9]+/g, ' ').trim();
const stem = w => { if (w.length <= 3 || /^\d+$/.test(w)) return w; const s = w.replace(/[аеиоуюяй]{1,2}$/, ''); return s.length >= 3 ? s : w; };
// Відмінки: Марганець/у Марганці, Новопавлівка/у Новопавлівці, Нікополь/Никополе
const wordPat = w => (w.length <= 3 || /^\d+$/.test(w)) ? w :
  stem(w).replace(/ец$/, '(?:е)?ц').replace(/ок$/, '(?:о)?к').replace(/к$/, '[кц]').replace(/г$/, '[гз]').replace(/х$/, '[хс]') + '[а-я]{0,4}';
function makeRe(name, min = 4) {
  const ws = norm(name).split(' ').filter(Boolean);
  if (!ws.length || ws.join('').length < min) return null;
  return new RegExp('(?:^| )' + ws.map(w => w.length < 4 && min < 4 ? w : wordPat(w)).join(' ') + '(?= |$)');
}

const STYPE = new Set(['вулиця', 'вул', 'улица', 'ул', 'проспект', 'просп', 'пр', 'провулок', 'пров', 'переулок', 'пер', 'бульвар', 'бульв', 'б', 'р',
  'площа', 'площадь', 'пл', 'шосе', 'шоссе', 'узвиз', 'спуск', 'произд', 'проезд', 'тупик', 'набережна', 'набережная', 'майдан', 'алея', 'аллея',
  'дорога', 'линия', 'квартал', 'микрорайон', 'мкр', 'мкрн']);
const TYPEW = /^(вулиц|вул$|улиц|ул$|просп|пр$|провул|пров$|переул|пер$|бульв|площ|пл$|шос|узв|спуск|произд|проезд|тупик|набережн|майдан|але|линия|квартал|мкр|микрорайон)/;
const coreOf = n => norm(n).split(' ').filter(w => !STYPE.has(w)).join(' ');

// ---------- Типи загроз, завершення, і що свідомо не показуємо ----------
const TYPES = [
  ['kab', /(?:^| )(?:каб|каби|кабы|кабив|кабов|кабами|кабах)(?= |$)|авиабомб|умпк|(?:^| )фаб ?\d/],
  ['missile', /ракет|калибр|искандер|(?:^| )х ?(?:101|59|22|69|31)(?= |$)|кинджал|кинжал|циркон|балистик|крилат|крылат|оникс/],
  ['fpv', /fpv|фпв|ланцет|lancet|молни|блискавк/],
  ['recon', /орлан|zala|суперкам|supercam|розвидувальн|разведывательн|розвидник|разведчик|мавик|mavic|скид|сброс/],
  ['drone', /шахед|шахеед|герань|гербер|бпла|дрон|безпилотн|беспилотн|мопед|пташк|птичк/],
];
const typeOf = nb => (TYPES.find(([, r]) => r.test(nb)) || [])[0] || null;
const END = /(?:за межи|за пределы)|транзит|впав|упал|детонац|сигнал зник|сигнал пропал|(?:^| )зник(?= |$)|(?:^| )пропал|видбий|отбой|збит|сбит|збил|знищен|уничтож|приземл|минув|миновал|(?:^| )чисто(?= |$)/;
// Влучання, наслідки, робота ППО — не показуємо: це допомагає коригувати удари.
const SKIP = /прилит|прилет|влучан|влучил|попадан|вибух|взрыв|наслидк|загинул|загибл|погиб|постражд|пострада|поранен|ранен|пошкодж|повреж|(?:^| )ппо(?= |$)|(?:^| )пво(?= |$)|руйнув|зруйн|пожеж|пожар|горит|працюють наши|работают наши|наши працюють|наши работают|(?:^| )вихид|(?:^| )выход|артобстрил|артобстрел|обстрил|обстрел|артилер|артиллер/;
// Артобстріл, «працюють наші», «вихід» — увесь розділ не показуємо.
const SKIPSEC = /артобстрил|артобстрел|обстрил|обстрел|артилер|артиллер|працюють наши|работают наши|(?:^| )вихид|(?:^| )выход/;
const VAGUE = /сумижн|сумежн|по всьому району|по всему району|весь район/;
const DIRW = /курс|напрям|в бик|у бик|в сторону|летит|летить|рухаеть|движет|прямуе|з боку|со сторон/;
const countOf = nb => {
  const m = nb.match(/(?:^| )(\d{1,2}) ?(?:х )?(?:шт )?(?:шахед|бпла|дрон|ракет|каб|fpv|фпв|мопед|герань|гербер|орлан|ланцет|мавик)/) ||
    nb.match(/(?:шахед|бпла|дрон|ракет|каб|fpv|фпв|мопед)[а-я]* ?(?:х|x) ?(\d{1,2})(?= |$)/);
  return m ? Math.max(1, Math.min(+m[1], 99)) : 1;
};

// ---------- База місць з OpenStreetMap (населені пункти, вулиці, об'єкти, громади) ----------
const OVERPASS = ['https://overpass-api.de/api/interpreter', 'https://overpass.kumi.systems/api/interpreter'];
const BB = `(${S},${W},${N},${E})`;
const OQ = `[out:json][timeout:180];(
node["place"~"^(city|town|village|hamlet|suburb|quarter|neighbourhood|locality|isolated_dwelling)$"]${BB};
way["highway"]["name"]${BB};
nwr["amenity"~"^(hospital|clinic|school|college|university|kindergarten|marketplace|bus_station|townhall|police|fire_station|place_of_worship|fuel|cinema|theatre|community_centre|post_office)$"]["name"]${BB};
nwr["landuse"="industrial"]["name"]${BB};
nwr["man_made"~"^(works|water_tower|pier)$"]["name"]${BB};
nwr["leisure"~"^(park|stadium)$"]["name"]${BB};
nwr["railway"~"^(station|halt)$"]["name"]${BB};
nwr["shop"]["name"]${BB};
nwr["landuse"~"^(cemetery|farmyard)$"]${BB};
nwr["amenity"~"^(grave_yard|rescue_station)$"]${BB};
nwr["man_made"~"^(pumping_station|water_works|wastewater_plant)$"]${BB};
nwr["natural"="beach"]${BB};
nwr["emergency"~"^(water_rescue|lifeguard_base|lifeguard)$"]${BB};
nwr["power"="plant"]["name"]${BB};
relation["boundary"="administrative"]["admin_level"~"^(6|7|8|9)$"]${BB};
);out tags center qt;`;
const NAMEKEYS = ['name', 'name:uk', 'name:ru', 'old_name', 'old_name:uk', 'old_name:ru', 'alt_name', 'alt_name:uk', 'alt_name:ru', 'loc_name', 'short_name', 'official_name'];
const namesOf = tg => [...new Set(NAMEKEYS.flatMap(k => String(tg[k] || '').split(';')).map(s => s.trim()).filter(Boolean))];
// Об'єкти без назви отримують загальну: «кладовище», «ферма», «пляж», «насосна»…
const GENERIC = tg => tg.landuse === 'cemetery' || tg.amenity === 'grave_yard' ? 'кладовище' : tg.landuse === 'farmyard' ? 'ферма' :
  tg.natural === 'beach' ? 'пляж' : /pumping_station|water_works/.test(tg.man_made || '') ? 'насосна' : tg.man_made === 'wastewater_plant' ? 'очисні' :
  tg.amenity === 'rescue_station' || /lifeguard|water_rescue/.test(tg.emergency || '') ? 'рятувальна станція' : null;
const PRANK = { city: 5, town: 4, village: 3, hamlet: 2, suburb: 2, quarter: 2, neighbourhood: 2, locality: 1, isolated_dwelling: 1 };
const GZFILE = path.join(DIR, 'gazetteer.json');

function extract(els) {
  const g = { at: Date.now(), places: [], streets: [], pois: [], admins: [] };
  for (const e of els || []) {
    const tg = e.tags || {}, lat = e.lat ?? (e.center && e.center.lat), lon = e.lon ?? (e.center && e.center.lon);
    if (lat == null || lon == null) continue;
    const gen = GENERIC(tg), n = namesOf(tg); if (gen) n.push(gen); if (!n.length) continue;
    const o = { name: tg['name:uk'] || tg.name || n[0], n, g: !!gen && !tg.name, lat: +(+lat).toFixed(5), lon: +(+lon).toFixed(5) };
    if (tg.place && PRANK[tg.place]) g.places.push({ ...o, r: PRANK[tg.place] });
    else if (tg.boundary === 'administrative') g.admins.push(o);
    else if (tg.highway) g.streets.push(o);
    else g.pois.push(o);
  }
  return g;
}

let GZ = { places: [], towns: [], streets: [], pois: [], admins: [], points: [], aliases: [] };
let DEF = { name: loc.default || 'Нікополь', ...CENTER };
const gzInfo = { at: 0, err: null, places: 0, streets: 0, pois: 0 };
const AMB = new Set((loc.ambiguous || []).map(norm));

function compile(g) {
  const places = (g.places || []).map(p => ({ kind: 'place', ...p, res: p.n.map(x => makeRe(x)).filter(Boolean), amb: AMB.has(norm(p.name)) }));
  for (const [name, v] of Object.entries(loc.fallback || {}))   // якщо OSM недоступний — хоча б великі міста
    if (!places.some(p => p.n.some(x => norm(x) === norm(name))))
      places.push({ kind: 'place', name, n: [name], lat: v[0], lon: v[1], r: 4, res: [makeRe(name)].filter(Boolean), amb: false });
  for (const [name, townName] of Object.entries(loc.near || {})) {
    const nn = norm(name), tn = norm(townName);
    const town = places.find(p => p.r >= 3 && p.n.some(x => norm(x) === tn));
    if (!town) continue;
    const same = places.filter(p => p.n.some(x => norm(x) === nn));
    const inside = same.filter(p => km(p, town) < 12);
    for (const p of same) if (!inside.includes(p)) places.splice(places.indexOf(p), 1);
    for (const p of inside) { p.r = Math.min(p.r, 2); p.name = name + ', ' + town.name; }
    if (!inside.length) places.push({ kind: 'place', name: name + ', ' + town.name, n: [name], lat: town.lat, lon: town.lon, r: 2, res: [makeRe(name)].filter(Boolean), amb: false, approx: true });
  }
  const towns = places.filter(p => p.r >= 3);
  const nearTown = p => { let b = null, d = 1e9; for (const t of towns) { const x = km(p, t); if (x < d) { d = x; b = t; } } return b && d < 10 ? b : null; };
  const sm = new Map();
  for (const s of g.streets || []) {
    const cores = [...new Set(s.n.map(coreOf))].filter(c => c.replace(/ /g, '').length >= 5 && /[а-я]{4}/.test(c));
    if (!cores.length) continue;
    const town = nearTown(s), key = cores[0] + '|' + (town ? town.name : '');
    let x = sm.get(key);
    if (!x) sm.set(key, x = { name: s.name, cores: new Set(), la: 0, lo: 0, c: 0, town });
    cores.forEach(c => x.cores.add(c)); x.la += s.lat; x.lo += s.lon; x.c++;
  }
  const streets = [...sm.values()].map(x => ({ kind: 'street', name: x.name, lat: x.la / x.c, lon: x.lo / x.c, town: x.town,
    res: [...x.cores].map(c => ({ re: makeRe(c), multi: c.includes(' ') })).filter(o => o.re) }));
  const pois = (g.pois || []).map(p => ({ kind: 'poi', ...p, town: nearTown(p),
    toks: [...new Set(p.n.flatMap(x => toks(x)))],
    res: p.n.filter(x => norm(x).split(' ').length >= 2).map(x => makeRe(x)).filter(Boolean) }));
  const admins = (g.admins || []).map(a => ({ kind: 'admin', ...a, adj: a.n.map(x => norm(x).split(' ')[0]) }));
  // «СЕС | Нікополь»: [47.5, 34.4] — назва і (необов'язково) місто, щоб розрізняти однакові назви
  // «Назва | Місто»: місто/громада потрібні, щоб розрізняти однакові назви («СЕС», «Ферма»)
  const pt = (raw, lat, lon, extra) => { const [key, town] = raw.split('|').map(x => x.trim());
    return { kind: 'point', key, town: town || null, name: town ? key + ', ' + town : key, lat, lon, res: [makeRe(key, 2)].filter(Boolean), ...extra }; };
  const points = [
    ...Object.entries(loc.points || {}).filter(([, v]) => Array.isArray(v)).map(([raw, v]) => pt(raw, +v[0], +v[1])),
    ...Object.entries(loc.areas || {}).filter(([, v]) => Array.isArray(v) && v.length).map(([raw, v]) =>   // район: центр меж
      pt(raw, v.reduce((a, p) => a + +p[0], 0) / v.length, v.reduce((a, p) => a + +p[1], 0) / v.length, { area: v })),
    ...Object.entries(loc.routes || {}).filter(([, v]) => Array.isArray(v) && v.length === 2).map(([raw, v]) =>  // траса: відрізок
      pt(raw, (+v[0][0] + +v[1][0]) / 2, (+v[0][1] + +v[1][1]) / 2, { seg: v.map(p => ({ lat: +p[0], lon: +p[1] })) })),
  ];
  const aliases = Object.entries(loc.aliases || {}).map(([k, target]) => ({ re: makeRe(k, 2), target })).filter(a => a.re);
  GZ = { places, towns, streets, pois, admins, points, aliases };
  const d = norm(loc.default || 'Нікополь');
  const dt = towns.find(t => t.n.some(x => norm(x) === d)) || points.find(p => norm(p.name) === d);
  if (dt) DEF = dt;
  Object.assign(gzInfo, { places: places.length, streets: streets.length, pois: pois.length });
  buildHroms();
  for (const p of posts.values()) p.dirty = true;
}

async function loadGazetteer(force) {
  if (!force) try {
    const g = JSON.parse(fs.readFileSync(GZFILE, 'utf8'));
    if (Date.now() - g.at < 7 * 864e5 && g.places.length) { compile(g); gzInfo.at = g.at; log('база з кешу:', gzInfo.places, 'н.п.,', gzInfo.streets, 'вулиць'); return; }
  } catch { }
  for (const ep of OVERPASS) {
    try {
      log('завантажую базу OSM…', ep);
      const r = await fetch(ep, { method: 'POST', headers: { 'user-agent': UA, 'content-type': 'application/x-www-form-urlencoded' },
        body: 'data=' + encodeURIComponent(OQ), signal: AbortSignal.timeout(240000) });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const g = extract((await r.json()).elements);
      if (!g.places.length) throw new Error('порожня відповідь');
      fs.writeFile(GZFILE, JSON.stringify(g), () => { });
      compile(g); gzInfo.at = g.at; gzInfo.err = null;
      log('база OSM:', gzInfo.places, 'н.п.,', gzInfo.streets, 'вулиць,', gzInfo.pois, "об'єктів");
      return;
    } catch (e) { gzInfo.err = e.message; log('overpass', ep, e.message); }
  }
  setTimeout(() => loadGazetteer(true), 5 * 60000);   // повторити через 5 хв
}

// ---------- Громади: склад (local.json, з decentralization.gov.ua) і межі (OpenStreetMap) ----------
const BQ = `[out:json][timeout:180];relation["boundary"="administrative"]["admin_level"="7"]${BB};out geom;`;
const BFILE = path.join(DIR, 'boundaries.json');
let BND = [], HROMS = [], curHroms = new Set();
// точка всередині межі (метод променя; порядок відрізків межі не важливий)
function pip(pt, lines) {
  let inside = false;
  for (const ln of lines) for (let i = 1; i < ln.length; i++) {
    const [y1, x1] = ln[i - 1], [y2, x2] = ln[i];
    if ((y1 > pt.lat) !== (y2 > pt.lat) && pt.lon < (x2 - x1) * (pt.lat - y1) / (y2 - y1) + x1) inside = !inside;
  }
  return inside;
}
function buildHroms() {
  const list = Object.entries(loc.hromadas || {}).map(([label, v]) => {
    const m = norm(label).match(/^([а-я]+) (мтг|стг|сгт|тг|сг)/);
    return { key: label, label, adj: m ? m[1] : norm(label).split(' ')[0], kind: m ? hrKind(m[2]) : '', centreName: v.centre,
      members: new Set((v.settlements || []).map(norm)) };
  });
  for (const h of list) {
    const b = BND.find(x => x.n.some(y => { const ny = norm(y);
      return ny.slice(0, 6) === h.adj.slice(0, 6) && (h.kind === 'm' ? /миска/.test(ny) : h.kind === 's' ? /селищна|силска/.test(ny) : true); }));
    h.lines = b ? b.lines : null;
    const cands = GZ.places.filter(p => p.r >= 2 && p.n.some(x => norm(x) === norm(h.centreName || '')));
    const fit = p => h.kind === 'm' ? p.r >= 4 : h.kind === 's' ? p.r === 3 || p.r === 4 : true;   // МТГ — місто, СТГ — село/селище
    h.centre = (h.lines && cands.find(p => pip(p, h.lines))) || cands.sort((a, b) => fit(b) - fit(a))[0] || null;
    if (!h.centre && h.lines) { const all = h.lines.flat(); h.centre = { name: h.label, lat: all.reduce((a, q) => a + q[0], 0) / all.length, lon: all.reduce((a, q) => a + q[1], 0) / all.length, r: 3 }; }
  }
  HROMS = list; gzInfo.hroms = list.filter(h => h.lines).length;
  // до якої громади належить кожен населений пункт: спершу за межею, інакше за офіційним складом (найближча до центру громади)
  for (const p of GZ.places) {
    const inB = HROMS.find(h => h.lines && pip(p, h.lines));
    if (inB) { p.hrom = inB.key; continue; }
    const byList = HROMS.filter(h => h.centre && p.n.some(x => h.members.has(norm(x))) && km(p, h.centre) < 40).sort((a, b) => km(p, a.centre) - km(p, b.centre))[0];
    p.hrom = byList ? byList.key : null;
  }
}
async function loadBoundaries(force) {
  if (!force) try {
    const b = JSON.parse(fs.readFileSync(BFILE, 'utf8'));
    if (Date.now() - b.at < 30 * 864e5 && b.list.length) { BND = b.list; buildHroms(); for (const p of posts.values()) p.dirty = true; log('межі громад з кешу:', BND.length); return; }
  } catch { }
  for (const ep of OVERPASS) {
    try {
      const r = await fetch(ep, { method: 'POST', headers: { 'user-agent': UA, 'content-type': 'application/x-www-form-urlencoded' },
        body: 'data=' + encodeURIComponent(BQ), signal: AbortSignal.timeout(240000) });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const els = (await r.json()).elements || [];
      const list = els.filter(e => e.tags && e.tags.name).map(e => ({ name: e.tags['name:uk'] || e.tags.name, n: namesOf(e.tags),
        lines: (e.members || []).filter(m => m.type === 'way' && m.geometry && m.role !== 'inner')
          .map(m => m.geometry.filter((q, i, a) => i % 2 === 0 || i === a.length - 1).map(q => [+q.lat.toFixed(5), +q.lon.toFixed(5)])) }))
        .filter(x => x.lines.length);
      if (!list.length) throw new Error('порожня відповідь');
      BND = list; fs.writeFile(BFILE, JSON.stringify({ at: Date.now(), list }), () => { });
      buildHroms(); for (const p of posts.values()) p.dirty = true;
      gzInfo.hroms = HROMS.filter(h => h.lines).length; log('межі громад:', list.length);
      return;
    } catch (e) { log('межі громад', ep, e.message); }
  }
  setTimeout(() => loadBoundaries(true), 10 * 60000);
}

// ---------- Колишнє Каховське водосховище: звідки заходять дрони ----------
// Лінія русла Дніпра береться з OpenStreetMap; її можна замінити своєю в local.json ("reservoir": [[ш, д], …]).
const RQ = `[out:json][timeout:120];way["waterway"="river"]["name"~"Дніпро|Днепр|Dnipro|Dnieper"]${BB};out geom;`;
const RFILE = path.join(DIR, 'river.json');
let RIVER = Array.isArray(loc.reservoir) && loc.reservoir.length > 1 ? [loc.reservoir.map(q => [+q[0], +q[1]])] : [];
function nearestOnRiver(p) {
  let best = null;
  for (const ln of RIVER) for (let i = 1; i < ln.length; i++) {
    const a = { lat: ln[i - 1][0], lon: ln[i - 1][1] }, b = { lat: ln[i][0], lon: ln[i][1] };
    const kx = Math.cos(a.lat * R), dx = (b.lon - a.lon) * kx, dy = b.lat - a.lat;
    let u = ((p.lon - a.lon) * kx * dx + (p.lat - a.lat) * dy) / (dx * dx + dy * dy || 1); u = Math.max(0, Math.min(1, u));
    const q = { lat: a.lat + dy * u, lon: a.lon + (b.lon - a.lon) * u }; q.d = km(p, q);
    if (!best || q.d < best.d) best = q;
  }
  return best;
}
async function loadRiver(force) {
  if (Array.isArray(loc.reservoir) && loc.reservoir.length > 1) return;
  if (!force) try { const r = JSON.parse(fs.readFileSync(RFILE, 'utf8')); if (r.lines && r.lines.length) { RIVER = r.lines; log('русло з кешу'); return; } } catch { }
  for (const ep of OVERPASS) {
    try {
      const r = await fetch(ep, { method: 'POST', headers: { 'user-agent': UA, 'content-type': 'application/x-www-form-urlencoded' },
        body: 'data=' + encodeURIComponent(RQ), signal: AbortSignal.timeout(180000) });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const lines = ((await r.json()).elements || []).filter(e => e.geometry).map(e => e.geometry.map(q => [+q.lat.toFixed(5), +q.lon.toFixed(5)]));
      if (!lines.length) throw new Error('порожня відповідь');
      RIVER = lines; fs.writeFile(RFILE, JSON.stringify({ at: Date.now(), lines }), () => { });
      for (const p of posts.values()) p.dirty = true; log('русло Дніпра:', lines.length, 'ліній'); return;
    } catch (e) { log('русло', ep, e.message); }
  }
  setTimeout(() => loadRiver(true), 10 * 60000);
}
// Перша точка загрози, названа лише громадою / містом / селом біля води, ставиться навпроти — над водосховищем.
const FROM_WATER = { fpv: 1, recon: 1, drone: 1, other: 1 }, WHOLE = ['громада', 'місто', 'село', 'центр'];
function startOverWater(tr) {
  const p = tr.pts[0];
  if (!p || !FROM_WATER[tr.type] || !WHOLE.includes(p.acc) || !RIVER.length) return;
  const q = nearestOnRiver(p);
  if (!q || q.d > (loc.reservoirKm || 15)) return;
  Object.assign(p, { lat: q.lat, lon: q.lon, label: p.label + ' — над водосховищем', acc: 'водосховище' });
}

// ---------- Пошук місця в рядку ----------
const wordBefore = (t, i) => t.slice(0, i).trim().split(' ').pop() || '';
const wordAfter = (t, i, len) => t.slice(i + len).trim().split(' ')[0] || '';
const blank = (t, h) => t.slice(0, h.i) + ' '.repeat(h.len) + t.slice(h.i + h.len);
function hitsIn(t, list, accept) {
  const out = [];
  for (const e of list) for (const x of e.res) {
    const re = x.re || x, m = re.exec(t);
    if (!m) continue;
    const h = { e, i: m.index + (m[0][0] === ' ' ? 1 : 0), len: m[0].trim().length, multi: !!x.multi };
    if (!accept || accept(h)) { out.push(h); break; }
  }
  return out;
}
const close = (h, t) => { const w = t.slice(h.i, h.i + h.len); let b = 0;
  for (const x of h.e.n || [h.e.name]) { const nx = norm(x); let k = 0; while (k < nx.length && nx[k] === w[k]) k++; b = Math.max(b, k - Math.abs(nx.length - w.length) / 10); } return b; };
const rankHits = (hits, t) => hits.sort((a, b) => b.len - a.len || close(b, t) - close(a, t) || (b.e.r || 0) - (a.e.r || 0));
const noOverlap = (hits, t) => {
  const keep = [];
  for (const h of rankHits(hits, t))
    if (!keep.some(k => h.i < k.i + k.len && k.i < h.i + h.len)) keep.push(h);
  return keep;
};
// Слова для пошуку об'єктів: «СШ №16» = школа 16, «ЦРЛ» = лікарня, «кладбище» = кладовище…
const SYN = [[/^(школ|лице|лици|гимназ|сш$|зош$|нвк$|гимн)/, 'школ'], [/^(ликарн|больниц|црл$|лечебн|шпитал)/, 'ликарн'],
  [/^(кладовищ|кладбищ|цвинтар)/, 'кладов'], [/^(пляж)/, 'пляж'], [/^(насосн)/, 'насосн'], [/^(садоч|садик|дитсад|дс$|днз$)/, 'садоч'],
  [/^(ринок|рынок|базар)/, 'ринок'], [/^(вокзал|автовокзал|автостанц)/, 'вокзал'], [/^(рятувальн|спасательн)/, 'рятувальн']];
const STOPT = new Set(['прат', 'пат', 'тов', 'ват', 'зат', 'ооо', 'оао', 'пп', 'кп', 'комунальне', 'коммунальное', 'имени', 'имени', 'номер', 'ступенив', 'ступеней']);
const toks = s => norm(String(s).replace(/корп\S*\s*№?\s*\d+/gi, ' ')).split(' ')
  .filter(w => w && !STOPT.has(w)).map(w => { for (const [r, v] of SYN) if (r.test(w)) return v; return w; })
  .filter(w => /^\d+$/.test(w) || w.length >= 4).map(w => /^\d+$/.test(w) ? w : stem(w));
const accOf = p => p.seg ? 'траса' : p.area ? 'район' : p.approx ? 'місто' : p.kind === 'street' ? 'вулиця' : p.kind === 'poi' ? "об'єкт" : p.kind === 'point' ? 'точка' :
  p.kind === 'admin' ? 'громада' : p.r >= 4 ? 'місто' : p.r === 3 ? 'село' : 'місцевість';
const mk = (p, label) => ({ lat: p.lat, lon: p.lon, acc: accOf(p), hrom: p.hrom || undefined,
  label: label || ((p.kind === 'street' || p.kind === 'poi') && p.town ? (p.g ? p.name[0].toUpperCase() + p.name.slice(1) : p.name) + ', ' + p.town.name : p.name) });

function poiMatch(n, ctx) {
  const bt = toks(n);
  if (!bt.length || bt.every(b => /^\d+$/.test(b))) return null;
  const found = [];
  for (const p of GZ.pois) {
    if (!bt.every(b => /^\d+$/.test(b) ? p.toks.includes(b) : p.toks.some(x => !/^\d+$/.test(x) && (x.startsWith(b) || b.startsWith(x))))) continue;
    const d = km(p, ctx); if (d < (p.g ? 6 : 15)) found.push([d, p]);
  }
  if (!found.length) return null;
  found.sort((a, b) => a[0] - b[0]);
  const r = mk(found[0][1]);
  if (found.length > 1) r.alts = found.slice(0, 6).map(([d, p]) => ({ ...mk(p), bias: 0 }));
  return r;
}
function nearestStreet(cands, ctx, maxKm = 15) {
  let best = null, bd = 1e9;
  for (const s of cands) { const d = km(s, ctx); if (d < bd) { bd = d; best = s; } }
  return best && bd < maxKm ? best : null;
}
function resolveTarget(target, ctx) {
  if (target === '@town') return { lat: ctx.lat, lon: ctx.lon, label: 'центр, ' + ctx.name, acc: 'центр' };
  const n = norm(target);
  const p = GZ.points.find(x => norm(x.name) === n) || GZ.places.find(x => x.n.some(y => norm(y) === n));
  if (p) return mk(p);
  const c = ' ' + coreOf(target) + ' ', s = nearestStreet(GZ.streets.filter(x => x.res.some(o => o.re.test(c))), ctx);
  if (s) return mk(s);
  return poiMatch(n, ctx);
}
const HR = /(?:^| )([а-я]{4,}) (мтг|стг|сгт|сг|тг|отг|миска громада|селищна громада|силска громада|громада|громади)(?= |$)/;
// Тип громади важливий: «Покровська МТГ» — місто Покров, «Покровська СТГ» — громада з центром у селі/селищі.
const hrKind = k => /^м/.test(k) ? 'm' : /^(с|селищн|силск)/.test(k) ? 's' : '';
function hromadaTown(adj, kind) {
  let best = null, score = -1;
  for (const t of GZ.towns) for (const x of t.n) {
    const nx = norm(x); let k = 0; while (k < nx.length && nx[k] === adj[k]) k++;
    if (k < 5) continue;
    const fits = kind === 'm' ? t.r >= 4 : kind === 's' ? t.r <= 4 && !(t.r === 5) : true;  // місто для МТГ; село/селище для СТГ
    const sc = (fits ? 100 : 0) + k;
    if (sc > score) { score = sc; best = t; }
  }
  return best;
}
function hromadaInfo(adj, kind) {
  return HROMS.find(h => h.adj.slice(0, 6) === adj.slice(0, 6) && (!kind || !h.kind || h.kind === kind) && h.centre) || null;
}
function hromada(adj, kindWord) {
  const hi = hromadaInfo(adj, hrKind(kindWord));
  if (hi) return { lat: hi.centre.lat, lon: hi.centre.lon, label: hi.label, acc: 'громада', area: hi.lines ? hi.key : undefined, hrom: hi.key };
  const kind = hrKind(kindWord), want = kind === 'm' ? /миска/ : kind === 's' ? /селищна|силска/ : /./;
  const same = x => x.adj.some(y => y.length >= 6 && y.slice(0, 6) === adj.slice(0, 6));
  const a = GZ.admins.find(x => same(x) && x.n.some(y => want.test(norm(y)))) || (kind ? null : GZ.admins.find(same));
  if (a) return mk(a);
  const best = hromadaTown(adj, kind);
  return best && { lat: best.lat, lon: best.lon, label: best.name + ' (громада)', acc: 'громада' };
}

// Nominatim — запасний пошук для назв, яких немає в базі (1 запит/с, кеш на диску)
const GCF = path.join(DIR, 'geocache.json');
let GEO = {}; try { GEO = JSON.parse(fs.readFileSync(GCF, 'utf8')); } catch { }
const gq = new Map(); let gbusy = false;
function geocodeLater(key, q) { if (key in GEO || gq.has(key) || gq.size > 100) return; gq.set(key, q); drainGeo(); }
async function drainGeo() {
  if (gbusy) return; gbusy = true;
  while (gq.size) {
    const [key, q] = gq.entries().next().value; gq.delete(key);
    try {
      const u = 'https://nominatim.openstreetmap.org/search?format=json&limit=1&countrycodes=ua&accept-language=uk&bounded=1&viewbox=' +
        [W, N, E, S].join(',') + '&q=' + encodeURIComponent(q);
      const r = await fetch(u, { headers: { 'user-agent': UA }, signal: AbortSignal.timeout(15000) });
      if (r.ok) {
        const a = await r.json();
        GEO[key] = a[0] ? { lat: +a[0].lat, lon: +a[0].lon, name: String(a[0].display_name).split(',')[0] } : null;
        fs.writeFile(GCF, JSON.stringify(GEO), () => { });
        for (const p of posts.values()) if (p.pending) p.dirty = true;
      }
    } catch (e) { log('nominatim', e.message); }
    await new Promise(r => setTimeout(r, 1200));
  }
  gbusy = false;
}

function locate(body, isItem, ctx, hint) {
  let t = norm(body);
  const T0 = t, res = [];
  if (VAGUE.test(t)) return { locs: [], town: null, pending: false, vague: true };
  const placeOk = h => !h.e.amb || /^(с|село|сел|смт|селище|селищ)$/.test(wordBefore(t, h.i)) || (isItem && h.len >= T0.length - 3);
  const tw = rankHits(hitsIn(t, GZ.towns, placeOk), t)[0];
  const lctx = tw ? tw.e : ctx;
  { // Свої точки. Якщо точка прив'язана до міста/громади, вона береться, коли це місто є в повідомленні
    // або точка ближче 10 км до місця з повідомлення; з кількох однакових — та, що відповідає повідомленню, потім найближча.
    const hintOk = e => !e.town || (hint || '').includes(norm(e.town).slice(0, 6));
    const byName = new Map();
    for (const h of hitsIn(t, GZ.points)) { const k = norm(h.e.key); if (!byName.has(k)) byName.set(k, []); byName.get(k).push(h); }
    for (const hs of byName.values()) {
      const ok = hs.filter(h => hintOk(h.e) || km(h.e, lctx) < 10)
        .sort((a, b) => hintOk(b.e) - hintOk(a.e) || km(a.e, lctx) - km(b.e, lctx));
      if (!ok.length) continue;
      const h = ok[0];
      const vill = GZ.places.filter(p => p.r >= 3 && !p.approx && p.n.some(x => norm(x) === norm(h.e.key)));
      if (vill.length && /^(с|село|сел|смт|селище|селищ)$/.test(wordBefore(t, h.i))) continue;   // «с. Новопавлівка» — село, не район міста
      // запасні варіанти з тією ж назвою поблизу (напр. Нікопольська і Покровська СЕС) — остаточно вибере маршрут
      const alts = [h, ...hs.filter(o => o !== h && (hintOk(o.e) || km(o.e, lctx) < 25))].map(o => ({ ...mk(o.e), bias: hintOk(o.e) ? 0 : 1.5 }));
      for (const p of vill) if (km(p, lctx) < 40) alts.push({ ...mk(p), bias: 2 });
      if (alts.length > 1 && alts[0].label !== mk(h.e).label) alts.unshift({ ...mk(h.e), bias: 0 });
      res.push({ ...mk(h.e), seg: h.e.seg, alts: alts.length > 1 ? alts : undefined, i: h.i }); t = blank(t, h);
    }
  }
  for (const a of GZ.aliases) {
    const m = a.re.exec(t); if (!m) continue;
    const h = { i: m.index + (m[0][0] === ' ' ? 1 : 0), len: m[0].trim().length };
    const r = resolveTarget(a.target, lctx); if (r) res.push({ ...r, i: h.i });
    t = blank(t, h);
  }
  const hm = HR.exec(t);
  if (hm) { const r = hromada(hm[1], hm[2]); if (r) res.push({ ...r, i: hm.index }); t = blank(t, { i: hm.index, len: hm[0].length }); }
  // вулиці: якщо поруч слово «вул./просп./пров.» тощо, або назва з кількох слів, або весь рядок — це назва
  const sh = hitsIn(t, GZ.streets, h => TYPEW.test(wordBefore(t, h.i)) || TYPEW.test(wordAfter(t, h.i, h.len)) || h.multi ||
    (isItem && h.len >= t.trim().length * 0.6));
  const groups = new Map();
  for (const h of sh) { const k = h.i + ':' + h.len; if (!groups.has(k)) groups.set(k, { h, c: [] }); groups.get(k).c.push(h.e); }
  for (const { h, c } of [...groups.values()].sort((a, b) => b.h.len - a.h.len)) {
    if (res.some(r => r.span && h.i < r.span[1] && r.span[0] < h.i + h.len)) continue;
    const s = nearestStreet(c, lctx);
    if (s) { res.push({ ...mk(s), i: h.i, span: [h.i, h.i + h.len] }); t = blank(t, h); }
  }
  // населені пункти, мікрорайони
  const ph = hitsIn(t, GZ.places, placeOk);
  const inH = o => !!(o.e.hrom && curHroms.has(o.e.hrom));
  const score = o => (/^(с|село|сел|смт|селище|селищ)$/.test(wordBefore(t, o.i)) && o.e.r >= 3 ? 1000 : 0) + (inH(o) ? 100 : 0) - km(o.e, lctx);
  for (const h of ph) { h.twins = ph.filter(o => o.i === h.i && o.len === h.len && norm(o.e.name) === norm(h.e.name)); h.dup = h.twins.some(o => o !== h && score(o) > score(h)); }
  for (const h of noOverlap(ph.filter(h => !h.dup), t)) {
    const tw = h.twins.filter(o => o !== h && km(o.e, lctx) < 40);
    if (tw.length) h.alts = [h, ...tw].map(o => ({ ...mk(o.e), bias: curHroms.size && !inH(o) ? 3 : 0 }));
    if (h.e.r >= 3 && res.some(r => km(r, h.e) < 8 && r.acc !== 'громада')) continue;  // уже є точніше місце в цьому місті
    res.push({ ...mk(h.e), alts: h.alts, i: h.i });
  }
  if (!res.length) for (const h of hitsIn(t, GZ.pois)) res.push({ ...mk(h.e), i: h.i });
  let pending = false;
  if (!res.length && isItem && T0.length >= 4 && T0.length <= 60) {
    const r = poiMatch(T0, lctx);
    if (r) res.push({ ...r, i: 0 });
    else {
      const q = body.replace(/(^|\s)(с|смт|м|с-ще|сел)\.\s*/gi, '$1').replace(/(^|\s)МТГ(?=\s|$)/gi, '$1міська громада')
        .replace(/(^|\s)СТГ(?=\s|$)/gi, '$1селищна громада').replace(/(^|\s)(ОТГ|ТГ)(?=\s|$)/gi, '$1громада').trim();
      const key = norm(q);
      if (key in GEO) { const g = GEO[key]; if (g && km(g, lctx) < 35) res.push({ lat: g.lat, lon: g.lon, label: body.trim(), acc: 'пошук OSM', i: 0 }); }
      else { geocodeLater(key, q); pending = true; }
    }
  }
  res.sort((a, b) => a.i - b.i);
  return { locs: res.map(({ i, span, ...x }) => x), town: tw && !tw.e.amb ? tw.e : null, pending };
}

// ---------- Час «14:46» у повідомленні → мітка часу (за Києвом) ----------
let TZ = 'Europe/Kyiv'; try { new Intl.DateTimeFormat('en', { timeZone: TZ }); } catch { TZ = 'Europe/Kiev'; }
const FMT = new Intl.DateTimeFormat('en-GB', { timeZone: TZ, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
function kyivOffset(t) { const p = Object.fromEntries(FMT.formatToParts(new Date(t)).map(x => [x.type, x.value])); return Date.UTC(+p.year, p.month - 1, +p.day, +p.hour, +p.minute, +p.second) - Math.floor(t / 1000) * 1000; }
function itemTime(postT, hh, mm) {
  if (hh > 23 || mm > 59) return postT;
  const off = kyivOffset(postT), d = new Date(postT + off);
  let x = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate(), hh, mm) - off;
  if (x > Date.now() + 5 * 60000) x -= 864e5;
  if (x < postT - 12 * 3600e3) x += 864e5;
  return x;
}

// Яке одне місто/село названо в рядку (Покров і Покровське в одному слові — це одне); «Червоногр. СТГ» → Червоногригорівка
function townOfLine(l) {
  let t = norm(l);
  for (const h of hitsIn(t, GZ.points)) t = blank(t, h);          // «траса на Марганець» — не Марганець
  const hs = noOverlap(hitsIn(t, GZ.towns, h => !h.e.amb), t);
  if (hs.length === 1) return hs[0].e;
  if (hs.length > 1) return undefined;                               // «Нікополь/Марганець» — заголовок, не контекст
  const m = HR.exec(t); if (!m) return null;
  const hi = hromadaInfo(m[1], hrKind(m[2]));
  return hi && hi.centre && hi.centre.n ? hi.centre : hromadaTown(m[1], hrKind(m[2]));
}
// ---------- Вибір маршруту серед усіх варіантів ----------
// Кожен неоднозначний пункт має кілька варіантів (дві СЕС, кілька кладовищ…). Перебираються ВСІ комбінації варіантів
// (динамічним програмуванням — результат той самий, що й при повному переборі, але миттєво) і береться найправдоподібніший
// маршрут: найкоротший, і такий, що дрон встигає пролетіти відстань за час між рядками.
const VMAX = { fpv: 120, recon: 120, drone: 220, kab: 1000, missile: 5000, other: 200 };   // км/год
function bestPath(pts, type) {
  const n = pts.length; if (!pts.some(p => p.alts && p.alts.length > 1)) return;
  const C = pts.map(p => p.alts && p.alts.length > 1 ? p.alts : [p]), v = VMAX[type] || 200;
  const node = c => c.bias || 0;
  const step = (a, b, dt) => { const d = km(a, b), lim = v * Math.max(dt, 60000) / 3600e3 + 1; return d + (d > lim ? 50 + (d - lim) * 5 : 0); };
  const F = C.map(c => c.map(() => 0)), Bk = C.map(c => c.map(() => 0)), P = C.map(c => c.map(() => 0));
  C[0].forEach((c, j) => F[0][j] = node(c));
  for (let i = 1; i < n; i++) C[i].forEach((c, j) => {
    let best = Infinity, bi = 0;
    C[i - 1].forEach((q, k) => { const x = F[i - 1][k] + step(q, c, pts[i].t - pts[i - 1].t); if (x < best) { best = x; bi = k; } });
    F[i][j] = best + node(c); P[i][j] = bi;
  });
  for (let i = n - 2; i >= 0; i--) C[i].forEach((c, j) => { Bk[i][j] = Math.min(...C[i + 1].map((q, k) => Bk[i + 1][k] + node(q) + step(c, q, pts[i + 1].t - pts[i].t))); });
  const total = Math.min(...F[n - 1]);
  let j = F[n - 1].indexOf(total); const pick = [];
  for (let i = n - 1; i >= 0; i--) { pick[i] = j; j = P[i][j]; }
  pts.forEach((p, i) => {
    if (C[i].length < 2) return;
    const c = C[i][pick[i]];
    Object.assign(p, { lat: c.lat, lon: c.lon, label: c.label, acc: c.acc });
    // інший варіант, що дає майже такий самий маршрут (до +30 %) і лежить поруч — показуємо як «або»
    const close = C[i].filter((q, k) => k !== pick[i] && km(q, c) < 12 && F[i][k] + Bk[i][k] <= total * 1.3 + 1.5);
    if (close.length) { p.acc = 'неточно'; p.label += ' (або ' + close.slice(0, 2).map(q => q.label).join(', ') + ')'; }
  });
}

// ---------- Розбір повідомлення каналу ----------
// Формат: «🔴 Загроза FPV» + рядки «⬜ 14:46 с. Добра Надія» (нові зверху), «🔺» — поточне місце,
// «🟢 … Впав / Сигнал зник» — загроза завершена. Також розуміє звичайний текст («3 шахеди курсом на Марганець»).
const posts = new Map(), chanCtx = new Map();
function parsePost(post, postT, text) {
  const ch = post.split('/')[0];
  const lines = text.split('\n').map(s => s.trim()).filter(Boolean);
  let ctx = null;
  for (const l of lines) { const tw = townOfLine(l); if (tw) { ctx = tw; break; } }
  const cc = chanCtx.get(ch);
  if (ctx) { if (!cc || postT >= cc.t) chanCtx.set(ch, { town: ctx, t: postT }); }
  else if (cc && Math.abs(postT - cc.t) < 3 * 3600e3) ctx = cc.town;
  ctx = ctx || DEF;
  const lineTown = lines.map(townOfLine);
  curHroms = new Set();   // громади, названі в повідомленні (явно «… СТГ» або через місто/село)
  for (const l of lines) { const m = HR.exec(norm(l)); if (m) { const hi = hromadaInfo(m[1], hrKind(m[2])); if (hi) curHroms.add(hi.key); } }
  for (const tw of lineTown) if (tw && tw.hrom) curHroms.add(tw.hrom);
  const hint = lines.filter((l, k) => lineTown[k] !== undefined).map(norm).join(' ') + ' ' + norm(DEF.name || '');
  const ctxAt = k => { for (let d = 0; d < lines.length; d++) { if (lineTown[k - d]) return lineTown[k - d]; if (lineTown[k + d]) return lineTown[k + d]; } return ctx; };
  const tracks = [], dbg = [], unres = [];
  let cur = null, pending = false;
  const newTrack = (type, status, header) => { cur = { type, status, count: 1, pts: [], header: header || '' }; tracks.push(cur); return cur; };
  const addPt = (tr, x, at, isCur) => { const l = tr.pts[tr.pts.length - 1]; if (!l || l.label !== x.label) tr.pts.push({ ...x, t: at, cur: !!isCur }); };
  for (let li = 0; li < lines.length; li++) {
    const raw = lines[li];
    const st0 = /🟢|✅|☑/u.test(raw) ? 'ended' : /🔴|🟠|🟡|🚨|⚠|❗|‼/u.test(raw) ? 'active' : null;
    const s = raw.replace(/^[^\p{L}\p{N}]+/u, '').trim();
    const tm = s.match(/^(\d{1,2})[:.](\d{2})\s*[-–—:]?\s*(.*)$/);
    const body = (tm ? tm[3] : s).trim(), nb = norm(body);
    if (!nb) continue;
    const ty = typeOf(nb), isEnd = END.test(nb), isSkip = SKIP.test(nb);
    const at = tm ? itemTime(postT, +tm[1], +tm[2]) : postT;
    if (isEnd && !(ty && !tm)) { if (cur) cur.status = 'ended'; dbg.push([raw, 'завершення загрози']); continue; }
    if (!tm && SKIPSEC.test(nb)) { cur = { skip: true }; dbg.push([raw, 'розділ не показується (артилерія / наші сили)']); continue; }
    if (cur && cur.skip && !(ty && !tm)) { dbg.push([raw, 'не показується']); continue; }
    if (isSkip) { dbg.push([raw, 'не показується (влучання/наслідки/ППО/наші сили)']); continue; }
    if (!tm && ty) {
      const L = isEnd ? { locs: [] } : locate(body, false, ctx, hint);
      if (L.town) ctx = L.town;
      if (L.locs.length) {   // звичайний текст з місцем
        const groups = DIRW.test(nb) && L.locs.length > 1 ? [L.locs] : L.locs.map(x => [x]);
        for (const g of groups) { const tr = newTrack(ty, st0 || 'active', body); tr.count = countOf(nb); g.forEach((x, k) => addPt(tr, x, at + k, k === g.length - 1)); }
        dbg.push([raw, TYPESN[ty] + ' → ' + L.locs.map(x => x.label + ' (' + x.acc + ')').join(', ')]);
      } else {               // заголовок «Загроза FPV»
        newTrack(ty, st0 || (isEnd ? 'ended' : 'active'), body).count = countOf(nb);
        dbg.push([raw, 'заголовок: ' + TYPESN[ty] + (cur.status === 'ended' ? ' (завершено)' : '')]);
      }
      continue;
    }
    if (!tm && !cur) { dbg.push([raw, '—']); continue; }
    if (!cur || cur.skip) newTrack(ty || cfg.defaultType || 'other', st0 || 'active');
    const bodyMain = body.replace(/\([^)]*\)/g, ' ').replace(/\s+/g, ' ').trim() || body;
    let L = locate(bodyMain, !!tm, tm ? ctxAt(li) : ctx, hint);
    if (!L.locs.length && bodyMain !== body) { const inner = (body.match(/\(([^)]*)\)/) || [])[1]; if (inner) { const L2 = locate(inner, !!tm, tm ? ctxAt(li) : ctx, hint); if (L2.locs.length) L = L2; } }
    if (L.town) ctx = L.town;
    if (L.vague) { dbg.push([raw, 'загальне місце — без точки']); continue; }
    if (L.locs.length) { addPt(cur, L.locs[0], at, /🔺|▲|📍|➡|🔻/u.test(raw)); dbg.push([raw, '→ ' + L.locs[0].label + ' (' + L.locs[0].acc + ')']); }
    else if (tm) { pending = pending || L.pending; unres.push(body); dbg.push([raw, L.pending ? 'шукаю в OpenStreetMap…' : 'НЕ ЗНАЙДЕНО']); }
    else dbg.push([raw, '—']);
  }
  const onSeg = (p, a, b) => { const kx = Math.cos(a.lat * R), dx = (b.lon - a.lon) * kx, dy = b.lat - a.lat;
    let u = ((p.lon - a.lon) * kx * dx + (p.lat - a.lat) * dy) / (dx * dx + dy * dy || 1); u = Math.max(0, Math.min(1, u));
    return { lat: a.lat + dy * u, lon: a.lon + (b.lon - a.lon) * u }; };
  const out = tracks.filter(tr => tr.pts.length).map((tr, k) => {
    tr.pts.sort((a, b) => a.t - b.t);
    tr.pts.forEach((p, j) => {
      if (!p.seg) return;
      const nb = [tr.pts[j - 1], tr.pts[j + 1]].filter(q => q && !q.seg);
      if (nb.length) Object.assign(p, onSeg({ lat: nb.reduce((a, q) => a + q.lat, 0) / nb.length, lon: nb.reduce((a, q) => a + q.lon, 0) / nb.length }, p.seg[0], p.seg[1]));
    });
    bestPath(tr.pts, tr.type);
    startOverWater(tr);
    tr.pts = tr.pts.map(({ seg, alts, hrom, ...p }) => p);
    return { id: post + '#' + k, type: tr.type, status: tr.status, count: tr.count, t: tr.pts[tr.pts.length - 1].t, pts: tr.pts,
      header: tr.header, src: ch, link: 'https://t.me/' + post };
  });
  return { tracks: out, dbg, unres, pending };
}
const TYPESN = { kab: 'КАБ', missile: 'ракета', fpv: 'FPV', recon: 'розвідка/скиди', drone: 'шахед/БпЛА', other: 'загроза' };

// ---------- Читання каналу (публічна веб-версія t.me/s/…) ----------
function clean(h) {
  return h.replace(/<br\s*\/?>/g, '\n').replace(/<[^>]+>/g, '')
    .replace(/&quot;/g, '"').replace(/&#0?39;/g, "'").replace(/&nbsp;/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&')
    .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(+n)).replace(/[ \t]+/g, ' ').replace(/\s*\n\s*/g, '\n').trim();
}
const chStat = {};
async function poll(ch) {
  try {
    const r = await fetch('https://t.me/s/' + ch, { headers: { 'user-agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15', 'accept-language': 'uk,ru;q=0.8' },
      signal: AbortSignal.timeout(20000) });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const html = await r.text();
    if (!/tgme_widget_message/.test(html)) throw new Error('канал не знайдено або в нього вимкнено веб-перегляд');
    let n = 0;
    for (const part of html.split('data-post="').slice(1)) {
      const post = part.slice(0, part.indexOf('"'));
      const t = Date.parse((part.match(/<time[^>]*datetime="([^"]+)"/) || [])[1]);
      const m = part.match(/js-message_text[^>]*>([\s\S]*?)<\/div>/);
      if (!t || !m || Date.now() - t > TTL) continue;
      n++;
      const text = clean(m[1]), old = posts.get(post);
      if (old && old.text === text && !old.dirty) continue;
      posts.set(post, { t, text, ch, ...parsePost(post, t, text), dirty: false });
    }
    chStat[ch] = { ok: true, at: Date.now(), posts: n, every: POLL / 1000 };
    return true;
  } catch (e) { chStat[ch] = { ok: false, at: Date.now(), err: e.message }; log(ch, e.message); return false; }
}
// Опитування кожні POLL мс; якщо Telegram відповідає помилкою (напр. 429 «забагато запитів»),
// інтервал для цього каналу подвоюється до 60 с, а після успіху знову стає звичайним.
async function pollLoop(ch, delay = POLL) {
  const t0 = Date.now(), ok = await poll(ch);
  const next = ok ? POLL : Math.min(60000, Math.max(POLL, delay) * 2);
  if (!ok) chStat[ch].retryIn = next / 1000;
  setTimeout(() => pollLoop(ch, next), Math.max(0, next - (Date.now() - t0)));
}
setInterval(() => { for (const [k, p] of posts) if (Date.now() - p.t > TTL + 30 * 60000) posts.delete(k); }, 60000);

// ---------- HTTP ----------
// Одна загроза з кількох каналів → один маркер (той самий тип, ±6 хв, спільне місце в межах 1,5 км)
function events() {
  const ev = [...posts.values()].flatMap(p => p.tracks).filter(tr => Date.now() - tr.t < TTL).sort((a, b) => b.pts.length - a.pts.length || b.t - a.t);
  const out = [];
  for (const e of ev) {
    const share = o => o.pts.some(p => e.pts.some(q => p.label === q.label || km(p, q) < 1.5));
    const m = out.find(o => o.type === e.type && !o.srcs.includes(e.src) && Math.abs(o.t - e.t) < 6 * 60000 && share(o));
    if (!m) { out.push({ ...e, srcs: [e.src], links: [e.link] }); continue; }
    m.srcs.push(e.src); m.links.push(e.link);
    if (e.t > m.t + 60000) { m.status = e.status; m.t = e.t; if (km(e.pts[e.pts.length - 1], m.pts[m.pts.length - 1]) > 0.2) m.pts = m.pts.concat(e.pts.slice(-1)); }
    else if (e.status === 'ended' && Math.abs(e.t - m.t) <= 60000) m.status = 'ended';
  }
  return out.sort((a, b) => b.t - a.t);
}
const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
function debugPage() {
  const list = [...posts.entries()].sort((a, b) => b[1].t - a[1].t).slice(0, 40);
  const st = Object.entries(chStat).map(([c, s]) => `<p><b>@${esc(c)}</b>: ${s.ok ? 'OK, повідомлень: ' + s.posts : 'ПОМИЛКА: ' + esc(s.err)} · ${new Date(s.at).toLocaleTimeString('uk-UA', { timeZone: TZ })}</p>`).join('');
  return `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Що розпізнано</title>
<style>body{font:14px system-ui;background:#0e0e14;color:#ececf4;margin:0;padding:12px}.p{background:#1a1a24;border-radius:10px;padding:10px;margin:10px 0}
.l{display:flex;gap:8px;padding:3px 0;border-bottom:1px solid #26263a}.l span:first-child{flex:1;white-space:pre-wrap}.l span:last-child{flex:1;color:#9ad}
.bad{color:#ff6b81!important}a{color:#9ad}</style><h3>Що розпізнано</h3>
<p>База OSM: ${gzInfo.places} н.п., ${gzInfo.streets} вулиць, ${gzInfo.pois} об'єктів${gzInfo.err ? ' · помилка: ' + esc(gzInfo.err) : ''}</p>${CHANNELS.length ? st : '<p class="bad">У channels.json не вказано канал.</p>'}
<p><a href="api/unresolved">Список не знайдених назв</a></p>
${list.map(([k, p]) => `<div class="p"><a href="https://t.me/${esc(k)}" target="_blank">${new Date(p.t).toLocaleString('uk-UA', { timeZone: TZ })}</a>
${p.dbg.map(([a, b]) => `<div class="l"><span>${esc(a)}</span><span class="${/НЕ ЗНАЙДЕНО/.test(b) ? 'bad' : ''}">${esc(b)}</span></div>`).join('')}</div>`).join('') || '<p>Поки що немає повідомлень.</p>'}`;
}
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.svg': 'image/svg+xml', '.json': 'application/json' };
const PUB = path.join(DIR, 'public');
http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x'), p = u.pathname;
  const json = o => { res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }); res.end(JSON.stringify(o)); };
  if (p === '/api/events') return json(events());
  if (p === '/api/river') return json(RIVER);
  if (p === '/api/areas') return json(HROMS.filter(h => h.lines).map(h => ({ key: h.key, label: h.label, lines: h.lines })));
  if (p === '/api/hromadas') return json(HROMS.map(h => ({ name: h.label, centre: h.centre ? h.centre.name : null, boundary: !!h.lines,
    settlements: GZ.places.filter(q => q.hrom === h.key && q.r >= 2).map(q => q.name) })));
  if (p === '/api/config') return json({ center: [DEF.lat, DEF.lon], zoom: loc.zoom || 12, title: loc.title || 'Нікопольщина', channels: CHANNELS });
  if (p === '/api/status') return json({ now: Date.now(), channels: CHANNELS, chStat, gz: gzInfo, geoQueue: gq.size });
  if (p === '/api/unresolved') {
    const c = {}; for (const x of posts.values()) for (const n of x.unres) c[n] = (c[n] || 0) + 1;
    return json(Object.entries(c).sort((a, b) => b[1] - a[1]).map(([name, count]) => ({ name, count })));
  }
  if (p === '/debug') { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' }); return res.end(debugPage()); }
  if (p === '/healthz') { res.writeHead(200); return res.end('ok'); }
  const f = path.join(PUB, p === '/' ? 'index.html' : path.normalize(decodeURIComponent(p)));
  if (!f.startsWith(PUB)) { res.writeHead(403); return res.end(); }
  fs.readFile(f, (e, d) => {
    if (e) { res.writeHead(404); return res.end('not found'); }
    res.writeHead(200, { 'content-type': MIME[path.extname(f)] || 'application/octet-stream', 'cache-control': 'no-cache' }); res.end(d);
  });
}).listen(process.env.PORT || 3000, () => log('карта: http://localhost:' + (process.env.PORT || 3000)));

compile({});
loadGazetteer(false).catch(e => log(e.message)).then(() => loadBoundaries(false)).catch(e => log(e.message)).then(() => loadRiver(false)).catch(e => log(e.message));
if (!CHANNELS.length) log('УВАГА: у channels.json не вказано ім\'я каналу');
CHANNELS.forEach((ch, i) => setTimeout(() => pollLoop(ch), 1500 + i * Math.round(POLL / Math.max(1, CHANNELS.length))));

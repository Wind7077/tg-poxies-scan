import asyncio
import ipaddress
import time
from datetime import timedelta
from pathlib import Path

from . import log
from .cache import Cache
from .cfg import load
from .dedup import dedupe, split_uri
from .extract import TME_RE, clean_url, now_utc, sub_key
from .net import make_session
from .out import (guard, prev_count, unique_names, write_base64, write_issue,
                  write_live_sources, write_stats, write_txt, write_yaml)
from .parse import fail_reason, parse, sanitize, validate
from .sources import (as_web, classify_sources, subscription, telethon_channels,
                      web_channel)
from .verify import l0_tcp, l1_tls, l2_core
from .wl import Classifier

# Заглушки вроде 0.0.0.0:443 из панелей подписок: L0-пинг «подключается»
# к самому себе и считает их живыми. Выбрасываем до пинга.
_BAD_NETS = [ipaddress.ip_network(c) for c in (
    '0.0.0.0/8', '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12',
    '192.168.0.0/16', '169.254.0.0/16', '224.0.0.0/4', '255.255.255.255/32',
    '::1/128', 'fc00::/7', 'fe80::/10',
)]

_WATCH_DEFAULT = ('p.kfwl.lol', 'clippyx', 'kfwlsub')
_ALL_MAX_DEFAULT = 20000


def _bad_server(host):
    try:
        ip = ipaddress.ip_address(str(host))
    except ValueError:
        return False
    return any(ip in n for n in _BAD_NETS)


def _health_trackable(url):
    """Telegram-каналы не штрафуем: они возвращают [] из-за дедупликации
    по visited, а не потому что источник пустой."""
    return 't.me/' not in url and 'telegram.me/' not in url


def _l3_pass(mode, tg, yt):
    if tg is None and yt is None:
        return True
    if mode == 'both':
        return tg is True and yt is True
    if mode == 'any':
        return tg is True or yt is True
    if mode == 'telegram':
        return tg is True
    if mode == 'youtube':
        return yt is True
    return True  # off


def _mark(tg, yt):
    if tg is None and yt is None:
        return ''
    tg_ok, yt_ok = tg is True, yt is True
    if tg_ok and yt_ok:
        return '🟢'
    if tg_ok:
        return '🟡'
    if yt_ok:
        return '🔵'
    return '⚪️'


def _tag(u, p, delays, l3_tg, l3_yt, tag_l3):
    """Имя прокси: метка сервисов + задержка. 🔴 = ядро сказало «мёртв»."""
    q = dict(p)
    if tag_l3:
        mk = _mark(l3_tg.get(u), l3_yt.get(u))
        if u in delays and not delays[u]:
            mk = '🔴'
        if mk:
            q['name'] = f"{mk} {q.get('name', '')}".strip()
    if delays.get(u):
        q['name'] = f"{q.get('name', '')} · {delays[u]}ms".strip(' ·')
    return q


def _srv_key(p):
    return (p.get('type'), str(p.get('server', '')).lower(), p.get('port'),
            p.get('uuid') or p.get('password') or '', p.get('cipher') or '')


def _tier(u, delays, l3_tg, l3_yt):
    """0 — TG+YT, 1 — один сервис, 2 — только ядро, 3 — не проверен."""
    d = delays.get(u)
    tg, yt = l3_tg.get(u), l3_yt.get(u)
    if d and tg is True and yt is True:
        return 0
    if d and (tg is True or yt is True):
        return 1
    if d:
        return 2
    return 3


async def run(config_path='config.yaml'):
    cfg = load(config_path)
    log.init(cfg)
    start = time.time()
    o = cfg.outputs

    watch = tuple(getattr(cfg.logging, 'watch_sources', None) or _WATCH_DEFAULT)
    watch_report = {}

    if getattr(cfg.logging, 'diag_secrets', False):
        tg = cfg.telegram
        log.debug(f"секреты: api_id={'есть' if tg.api_id else 'ПУСТО'}, "
                  f"api_hash={len(tg.api_hash or '')} симв, "
                  f"session={len(tg.session_b64 or '')} симв")

    sf = Path(cfg.sources_file)
    if not sf.exists():
        log.info('sources.txt не найден!')
        return 1
    lines = [l.strip() for l in sf.read_text(encoding='utf-8').splitlines()
             if l.strip() and not l.startswith('#')]

    cache = Cache(cfg)
    cutoff_wl = now_utc() - timedelta(days=int(cfg.windows.wl_days))
    cutoff_all = now_utc() - timedelta(days=int(cfg.windows.all_days))

    web, embed, tg, subs = classify_sources(lines, cfg)
    use_tg = bool(cfg.telethon.all_channels) and cfg.telegram.session_b64
    if use_tg:
        tg = tg + web + embed
        web, embed = [], []
    log.info(f'Каналов web: {len(web)}, сообщений: {len(embed)}, Telethon: {len(tg)}, '
             f'подписок: {len(subs)}')

    items, visited = [], set()
    http_sem = asyncio.Semaphore(int(cfg.concurrency.http))
    ping_sem = asyncio.Semaphore(int(cfg.concurrency.ping))

    async with make_session(cfg) as session:
        if web or embed:
            p, urls = await _read_web(session, http_sem, web, embed, cutoff_wl, cfg)
            items.extend(p)
            subs.update(clean_url(x) for x in urls)
            for w in web:
                visited.add(sub_key(w))
            log.debug(f'Каналы: ссылок {len(items)}, найдено подписок {len(subs)}')

        if tg:
            p, urls, tg_failed = await telethon_channels(tg, cutoff_wl, cfg)
            items.extend(p)
            subs.update(clean_url(x) for x in urls)
            if tg_failed:
                log.info(f'⚠️ Telethon: {len(tg_failed)} источников не прочитаны — '
                         f'добираем через t.me/s/')
                for s in tg_failed[:20]:
                    log.debug(f'   ↳ fallback {s}')
                fb_web, fb_embed = as_web(tg_failed)
                p2, urls2 = await _read_web(session, http_sem, fb_web, fb_embed,
                                            cutoff_wl, cfg)
                items.extend(p2)
                subs.update(clean_url(x) for x in urls2)
                web += fb_web
                embed += fb_embed
                for w in fb_web:
                    visited.add(sub_key(w))
                log.info(f'↩️ fallback дал {len(p2)} ссылок, подписок {len(urls2)}')

        for w in watch:
            n = sum(1 for _, _, src in items if src and w in src)
            if n:
                watch_report.setdefault(w, {})['links_from_channel'] = n
                log.info(f'🔍 watch «{w}»: ссылок напрямую из источника {n}')

        known = set()
        for src in web + embed + tg:
            m = TME_RE.match(src)
            if m:
                known.add(m.group(1).lower())
        if known:
            n0 = len(subs)
            subs = {u for u in subs
                    if not ((m := TME_RE.match(u)) and m.group(1).lower() in known)}
            log.debug(f'⏭️ Пропущено ссылок на уже прочитанные каналы: {n0 - len(subs)}')

        empty_subs = []
        health_skipped = 0
        if subs:
            rows = sorted({u.rstrip('/') for u in subs if u})
            cap = int(cfg.limits.max_embed)
            if cap > 0:
                embeds = [u for u in rows if (m := TME_RE.match(u)) and m.group(2)]
                if len(embeds) > cap:
                    drop = set(embeds[cap:])
                    rows = [u for u in rows if u not in drop]
                    log.debug(f'⏭️ Embed-лимит: пропущено {len(drop)} чужих сообщений')

            if cache:
                fresh_rows = []
                for u in rows:
                    if _health_trackable(u) and cache.source_skip(u):
                        health_skipped += 1
                    else:
                        fresh_rows.append(u)
                rows = fresh_rows
            if health_skipped:
                log.info(f'💤 пропущено давно пустых подписок: {health_skipped}')

            log.info(f'[{time.time()-start:.1f}s] Подписок в очереди: {len(rows)}')
            results = await asyncio.gather(*(subscription(u, session, http_sem, visited,
                                                         cutoff_wl, cfg, cache) for u in rows))
            for u, r in zip(rows, results):
                items.extend(r)
                if not r:
                    empty_subs.append(u)
                if cache and _health_trackable(u):
                    cache.source_mark(u, not r)
            if empty_subs:
                log.debug(f'🈳 подписок без прокси: {len(empty_subs)} (первые 30):')
                for u in empty_subs[:30]:
                    log.debug(f'   ↳ {u}')

            for w in watch:
                hits = [(u, len(r)) for u, r in zip(rows, results) if w in u]
                if not hits:
                    log.info(f'🔍 watch «{w}»: НЕ попал в очередь подписок')
                    watch_report.setdefault(w, {})['queued'] = 0
                    continue
                tot = sum(n for _, n in hits)
                watch_report.setdefault(w, {}).update(
                    {'queued': len(hits), 'links': tot})
                log.info(f'🔍 watch «{w}»: в очереди {len(hits)} URL, ключей {tot}')
                for u, n in sorted(hits, key=lambda x: -x[1])[:6]:
                    log.info(f'   ↳ {n:>5}  {u}')

        # ---------- дедуп по URI ----------
        merged = {}
        for uri, dt, src in items:
            e = merged.get(uri)
            if e is None:
                merged[uri] = [dt, {src} if src else set()]
            else:
                if dt > e[0]:
                    e[0] = dt
                if src:
                    e[1].add(src)
        log.info(f'[{time.time()-start:.1f}s] Сырых прокси: {len(merged)}')

        # ---------- расклейка → дедуп → парсинг ----------
        fresh, origin, fallback, glued = [], {}, {}, 0
        for uri in merged:
            variants, tails = split_uri(uri)
            cand = variants[0]
            fresh.append(cand)
            origin.setdefault(cand, set()).add(uri)
            if len(variants) > 1:
                fallback[cand] = variants[1]
            if tails or len(variants) > 1:
                glued += 1
            for t in tails:
                fresh.append(t)
                origin.setdefault(t, set()).add(uri)

        reps, members = dedupe(fresh, cfg)
        log.debug(f'📦 кандидатов {len(fresh)} {log.scheme_hist(fresh)} → после дедупа {len(reps)}')
        if glued:
            log.debug(f'🧩 расклеено ссылок {glued}')

        parsed, prov, dates, fails, rescued, bogus = {}, {}, {}, {}, 0, 0
        for rep in reps:
            if rep.lower().startswith('happ://'):
                continue
            p = parse(rep)
            used = rep
            if p is None and rep in fallback:
                p2 = parse(fallback[rep])
                if p2 is not None:
                    p, used = p2, fallback[rep]
                    rescued += 1
            if p and p.get('server') and p.get('port'):
                if _bad_server(p['server']):
                    bogus += 1
                    continue
                p = sanitize(p)
                parsed[used] = p
                srcs, dts = set(), []
                for m in members.get(rep, [rep]):
                    for orig in origin.get(m, (m,)):
                        e = merged.get(orig)
                        if e:
                            srcs |= e[1]
                            dts.append(e[0])
                prov[used] = srcs
                dates[used] = max(dts) if dts else now_utc()
            else:
                r = fail_reason(rep)
                fails[r] = fails.get(r, 0) + 1

        if rescued:
            log.debug(f'🛟 спасено фолбэком на оригинал {rescued}')
        if bogus:
            log.debug(f'🚫 отброшено заглушек (0.0.0.0/localhost/LAN): {bogus}')
        if fails:
            log.debug(f'⚠️ не распарсено {sum(fails.values())} {log.hist(fails)}')
        log.debug(f'✅ распарсено {len(parsed)} {log.scheme_hist(parsed)}')

        # ---------- L0 ----------
        endpoints = {(p['server'], p['port']) for p in parsed.values()}
        ping_map = await l0_tcp(endpoints, cfg, cache, ping_sem)
        alive = [(u, p) for u, p in parsed.items()
                 if ping_map.get((p['server'], p['port'])) is not None]
        alive.sort(key=lambda up: (up[1]['type'], up[1]['server'], up[1]['port'], up[0]))
        log.info(f'[L0] живых endpoint-пар: {len(alive)}')

        for w in watch:
            n = sum(1 for u, _ in alive if any(w in s for s in prov.get(u, ())))
            log.info(f'🔍 watch «{w}»: живых прокси с этого источника {n}')
            watch_report.setdefault(w, {})['alive'] = n

        # ---------- WL: только L0 + классификатор + L1 ----------
        clf = Classifier(cfg)
        wl_proto = set(cfg.protocols.wl)
        wl_items, wl_reasons = [], {}
        for u, p in alive:
            if p.get('type') not in wl_proto:
                continue
            ok, why = clf.classify(p)
            if ok:
                wl_items.append((u, p))
                wl_reasons[why] = wl_reasons.get(why, 0) + 1
        log.debug(f'🎯 WL до проверки: {len(wl_items)} {log.hist(wl_reasons)}')

        level = int(cfg.verify.level)
        delays, geo, l3_tg, l3_yt = {}, {}, {}, {}
        core_checked = verify_cached = 0

        if level >= 1 and wl_items:
            tls_jobs = []
            for u, p in wl_items:
                if p.get('tls') and p.get('type') in ('vless', 'trojan', 'vmess'):
                    sni = p.get('server-name') or p.get('sni') or ''
                    tls_jobs.append((u, p['server'], p['port'], sni))
            if tls_jobs:
                tls_ok = await l1_tls(tls_jobs, cfg)
                wl_items = [(u, p) for u, p in wl_items if u not in tls_ok or tls_ok[u]]
                log.debug(f'🔐 после L1 осталось {len(wl_items)}')

        # ---------- L2 + L3: общий список ----------
        if level >= 2:
            all_proto = set(cfg.protocols.all)
            pool = {u: p for u, p in alive
                    if dates.get(u, now_utc()) >= cutoff_all
                    and p.get('type') in all_proto}

            # Кэш проверок: свежие результаты применяем без траты бюджета.
            # Отказ из кэша тоже применяем — известных мертвецов не перепроверяем.
            todo = []
            for u in pool:
                e = cache.verify_get(u) if cache else None
                if e is None:
                    todo.append(u)
                    continue
                verify_cached += 1
                delays[u] = e.get('d') or None
                if e.get('tg') is not None:
                    l3_tg[u] = bool(e['tg'])
                if e.get('yt') is not None:
                    l3_yt[u] = bool(e['yt'])
            if verify_cached:
                log.info(f'♻️ L2/L3 из кэша: {verify_cached} (бюджет ядра не тратится)')

            # Порядок — по реальному TCP-RTT. Дата у всех подписок одинаковая
            # (now в момент скачивания), сортировка по ней вырождается в
            # алфавит и нарезает пачки из одного источника: 0, 0, 0, 225.
            order = sorted(todo, key=lambda u: (
                ping_map.get((pool[u]['server'], pool[u]['port'])) or 9.9, u))
            cap = int(getattr(cfg.limits, 'core_max', 0) or 0)
            if cap > 0 and len(order) > cap:
                log.info(f'⚖️ ядро: лимит {cap} из {len(order)} новых кандидатов '
                         f'(быстрые TCP первыми)')
                order = order[:cap]

            if order:
                named = [(f'p{i}', dict(pool[u], name=f'p{i}'))
                         for i, u in enumerate(order)]
                idx = {f'p{i}': u for i, u in enumerate(order)}
                res = await l2_core(named, cfg, session)
                d, g, tg_raw, yt_raw = res if len(res) == 4 else (*res, {}, {})
                delays.update({idx[k]: v for k, v in d.items() if k in idx})
                geo.update({idx[k]: v for k, v in g.items() if k in idx})
                l3_tg.update({idx[k]: v for k, v in tg_raw.items() if k in idx})
                l3_yt.update({idx[k]: v for k, v in yt_raw.items() if k in idx})
                core_checked = len(order)
                if cache:
                    for u in order:
                        cache.verify_put(u, delays.get(u), l3_tg.get(u), l3_yt.get(u))

        cache.save()

    # ---------- сборка ALL ----------
    l3cfg = getattr(cfg.verify, 'l3', None)
    l3_on = bool(l3cfg and getattr(l3cfg, 'enabled', False))
    mode_all = getattr(l3cfg, 'require_mode_all', 'off') if l3cfg else 'off'
    mode_wl = getattr(l3cfg, 'require_mode_wl', 'off') if l3cfg else 'off'
    tag_l3 = bool(l3cfg and getattr(l3cfg, 'tag_names', True))
    keep_unchecked = bool(getattr(l3cfg, 'all_keep_unchecked', True)) if l3cfg else True
    drop_dead = bool(getattr(l3cfg, 'all_drop_dead', True)) if l3cfg else True

    all_proto = set(cfg.protocols.all)
    all_pool = [(u, p) for u, p in alive
                if dates.get(u, now_utc()) >= cutoff_all
                and p.get('type') in all_proto]
    n_before = len(all_pool)

    all_dead = all_dropped = all_unchecked = 0
    all_mode_used = mode_all

    if drop_dead and delays:
        kept = []
        for u, p in all_pool:
            if u in delays and not delays[u]:
                all_dead += 1
                continue
            kept.append((u, p))
        all_pool = kept
        log.info(f'[L2] ALL: выброшено мёртвых {all_dead}, осталось {len(all_pool)}')

    if l3_on and mode_all != 'off' and (l3_tg or l3_yt):
        checked = [(u, p) for u, p in all_pool
                   if l3_tg.get(u) is not None or l3_yt.get(u) is not None]
        floor = float(getattr(l3cfg, 'min_keep_pct', 15)) / 100.0
        for candidate in (mode_all, 'any', 'off'):
            kept_n = sum(1 for u, _ in checked
                         if _l3_pass(candidate, l3_tg.get(u), l3_yt.get(u)))
            if not checked or kept_n >= max(1, int(len(checked) * floor)) or candidate == 'off':
                all_mode_used = candidate
                break
        if all_mode_used != mode_all:
            log.info(f'⚠️ L3 ALL: режим смягчён {mode_all} → {all_mode_used} '
                     f'(страховка min_keep_pct)')
        kept = []
        for u, p in all_pool:
            is_checked = l3_tg.get(u) is not None or l3_yt.get(u) is not None
            if not is_checked:
                if keep_unchecked:
                    kept.append((u, p))
                else:
                    all_unchecked += 1
                continue
            if _l3_pass(all_mode_used, l3_tg.get(u), l3_yt.get(u)):
                kept.append((u, p))
            else:
                all_dropped += 1
        all_pool = kept
        log.info(f'[L3] ALL режим={all_mode_used}: отсеяно по сервисам {all_dropped}, '
                 f'непроверенных убрано {all_unchecked}, осталось {len(all_pool)}')

    all_verified_only = bool(getattr(cfg.limits, 'all_verified_only', False))
    all_not_verified = 0
    if all_verified_only:
        kept = [(u, p) for u, p in all_pool
                if _tier(u, delays, l3_tg, l3_yt) == 0]
        all_not_verified = len(all_pool) - len(kept)
        all_pool = kept
        log.info(f'🔒 ALL: только подтверждённые TG+YT — убрано {all_not_verified}, '
                 f'осталось {len(all_pool)}')

    # Непригодные для Clash отсекаем ДО лимита, иначе они занимают места
    all_invalid = 0
    kept = []
    for u, p in all_pool:
        if validate(p)[0]:
            kept.append((u, p))
        else:
            all_invalid += 1
    all_pool = kept
    if all_invalid:
        log.info(f'🧹 ALL: убрано невалидных для Clash {all_invalid}')

    all_max = int(getattr(cfg.limits, 'all_max', _ALL_MAX_DEFAULT) or 0)
    all_pool.sort(key=lambda up: (_tier(up[0], delays, l3_tg, l3_yt),
                                  delays.get(up[0]) or 10 ** 9,
                                  -dates.get(up[0], now_utc()).timestamp(),
                                  up[0]))
    all_capped = 0
    if all_max > 0 and len(all_pool) > all_max:
        all_capped = len(all_pool) - all_max
        all_pool = all_pool[:all_max]
        log.info(f'✂️ ALL: лимит {all_max}, отсечено {all_capped} худших')

    all_txt, all_clash, all_src = [], [], {}
    for u, p in all_pool:
        all_txt.append(u)
        all_clash.append(_tag(u, p, delays, l3_tg, l3_yt, tag_l3))
        for s in prov.get(u, ()):
            all_src[s] = all_src.get(s, 0) + 1

    # ---------- сборка WL (без фильтрации ядром) ----------
    wl_pairs, wl_src, wl_dropped = [], {}, 0
    for u, p in wl_items:
        if not validate(p)[0]:
            continue
        if l3_on and mode_wl != 'off' and not _l3_pass(mode_wl, l3_tg.get(u), l3_yt.get(u)):
            wl_dropped += 1
            continue
        q = _tag(u, p, delays, l3_tg, l3_yt, tag_l3)
        if u in geo:
            q['name'] = f"{geo[u]} · {q.get('name', '')}".strip(' ·')
        wl_pairs.append((u, q))
        for s in prov.get(u, ()):
            wl_src[s] = wl_src.get(s, 0) + 1
    if wl_dropped:
        log.info(f'[L3] WL режим={mode_wl}: отсеяно {wl_dropped}')

    all_clash = unique_names(all_clash)
    wl_clash = unique_names([p for _, p in wl_pairs])
    seen_u, all_uniq = set(), []
    for u in all_txt:
        if u not in seen_u:
            seen_u.add(u)
            all_uniq.append(u)
    all_txt = all_uniq
    wl_txt = sorted({u for u, _ in wl_pairs})

    for w in watch:
        nw = sum(1 for u, _ in wl_pairs if any(w in s for s in prov.get(u, ())))
        na = sum(1 for u in all_txt if any(w in s for s in prov.get(u, ())))
        log.info(f'🔍 watch «{w}»: в proxy.txt {nw}, в proxy-all.txt {na}')
        watch_report.setdefault(w, {}).update({'wl': nw, 'all': na})

    # ---------- best ----------
    best_source = str(getattr(cfg.limits, 'best_source', 'wl') or 'wl').lower()

    def _all_candidates():
        return [(u, _tag(u, p, delays, l3_tg, l3_yt, tag_l3)) for u, p in all_pool]

    if best_source == 'all':
        cand_best = _all_candidates()
    elif best_source == 'both':
        cand_best = list(wl_pairs)
        seen_b = {u for u, _ in cand_best}
        cand_best += [(u, q) for u, q in _all_candidates() if u not in seen_b]
    else:
        cand_best = list(wl_pairs)

    cand_best.sort(key=lambda up: (_tier(up[0], delays, l3_tg, l3_yt),
                                   delays.get(up[0]) or 10 ** 9,
                                   -dates.get(up[0], now_utc()).timestamp(),
                                   up[0]))
    best, seen_srv = [], set()
    limit_best = int(cfg.limits.best)
    for u, p in cand_best:
        k = _srv_key(p)
        if k in seen_srv:
            continue
        seen_srv.add(k)
        best.append((u, p))
        if len(best) >= limit_best:
            break
    best_txt = [u for u, _ in best]
    best_clash = unique_names([dict(p) for _, p in best])
    best_verified = sum(1 for u, _ in best if delays.get(u))
    log.info(f'⭐ best: источник={best_source}, отобрано {len(best)} '
             f'(подтверждено ядром {best_verified}, уникальных серверов {len(seen_srv)})')

    all_verified = sum(1 for u, _ in all_pool
                       if _tier(u, delays, l3_tg, l3_yt) == 0)
    log.info(f'📊 ALL: {len(all_txt)} строк, из них подтверждено TG+YT {all_verified}')

    wl_verified = sum(1 for u, _ in wl_pairs if delays.get(u))
    stats = {
        'ts': now_utc().isoformat(),
        'raw': len(merged), 'candidates': len(fresh), 'reps': len(reps),
        'parsed': len(parsed), 'parse_fails': fails, 'bogus_servers': bogus,
        'alive_l0': len(alive), 'core_checked': core_checked,
        'verify_cached': verify_cached,
        'all_before': n_before, 'all': len(all_txt), 'all_yaml': len(all_clash),
        'all_max': all_max, 'all_capped': all_capped,
        'all_verified': all_verified, 'all_verified_only': all_verified_only,
        'all_not_verified': all_not_verified, 'all_invalid': all_invalid,
        'wl': len(wl_txt), 'wl_yaml': len(wl_clash),
        'wl_reasons': wl_reasons, 'wl_verified': wl_verified,
        'best': len(best_txt), 'best_source': best_source,
        'best_verified': best_verified,
        'verify_level': level,
        'empty_subs': len(empty_subs), 'health_skipped': health_skipped,
        'watch': watch_report,
        'l3': {
            'checked_tg': len(l3_tg), 'checked_yt': len(l3_yt),
            'tg_ok': sum(1 for v in l3_tg.values() if v),
            'yt_ok': sum(1 for v in l3_yt.values() if v),
            'both_ok': sum(1 for u in l3_tg if l3_tg.get(u) and l3_yt.get(u)),
            'mode_all': mode_all, 'mode_all_used': all_mode_used,
            'mode_wl': mode_wl,
            'dropped_dead': all_dead, 'dropped_all': all_dropped,
            'dropped_unchecked': all_unchecked, 'dropped_wl': wl_dropped,
        },
        'http': dict(log.STATS), 'seconds': round(time.time() - start, 1),
        'sources_wl': len(wl_src), 'sources_all': len(all_src),
    }

    prev = {'wl': prev_count(o.wl_txt), 'all': prev_count(o.all_txt)}
    problems = guard(cfg, stats, prev)
    stats['guard_problems'] = problems
    log.debug(f'🛡️ parse_rate {stats.get("parse_rate")} '
              f'({stats.get("parse_attempts")} попыток, дедуп {len(fresh)}→{len(reps)}), '
              f'prev ALL={prev["all"]} WL={prev["wl"]}')
    write_stats(o.stats, stats)

    log.debug(f'📊 ALL: txt={len(all_txt)} yaml={len(all_clash)} | '
              f'WL: txt={len(wl_txt)} yaml={len(wl_clash)} | best={len(best_txt)}')

    if problems:
        log.info('🛑 CIRCUIT BREAKER: ' + '; '.join(problems))
        log.info('🛑 Файлы НЕ перезаписаны — остались прошлые хорошие списки.')
        log.live_sources('WL', wl_src)
        return 1

    write_txt(o.all_txt, all_txt, len(all_txt))
    write_yaml(o.all_yaml, all_clash)
    write_txt(o.wl_txt, wl_txt, len(wl_txt))
    write_yaml(o.wl_yaml, wl_clash)
    write_txt(o.best_txt, best_txt, len(best_txt))
    write_yaml(o.best_yaml, best_clash)
    write_base64(o.wl_base64, wl_txt)
    write_issue(o.issue)
    write_live_sources(o.live_sources, wl_src, all_src)

    log.live_sources('WL', wl_src)
    log.live_sources('ALL', all_src)
    log.info(f'✅ Готово за {time.time()-start:.1f} сек!')
    return 0


async def _read_web(session, sem, web, embed, cutoff, cfg):
    jobs = [(u, web_channel(session, sem, u, cutoff, cfg.limits.tme_pages, cfg)) for u in web]
    jobs += [(u, _one_embed(session, sem, u, cutoff, cfg)) for u in embed]
    if not jobs:
        return [], []
    items, urls = [], []
    for (src, _), (p, u) in zip(jobs, await asyncio.gather(*(c for _, c in jobs))):
        items.extend((uri, dt, src) for uri, dt in p)
        urls.extend(u)
    return items, urls


async def _one_embed(session, sem, src, cutoff, cfg):
    from .extract import messages
    from .net import fetch
    text, _ = await fetch(session, src + '?embed=1&mode=tme', sem, cfg)
    if not text:
        return [], []
    p, u, _ = messages(text, cutoff, cfg)
    return p, u

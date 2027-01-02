/* Статическое демо панели Veil для GitHub Pages.
 *
 * Подменяет fetch для /api/* и внешних проверок (globalping/ipify), чтобы
 * страница работала без сервера. Все имена, токены и адреса вымышлены;
 * IP — только документационные (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24,
 * 2001:db8::/32) и приватные.
 */
(function () {
  'use strict';

  var VERSION = '2.17.209';
  var DEMO_REPO = 'https://github.com/GurovNA/Veil';

  function isoAgo(minutes, days) {
    var ms = ((minutes || 0) * 60 + (days || 0) * 86400) * 1000;
    return new Date(Date.now() - ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
  }
  function epochNow(days) {
    return Math.floor(Date.now() / 1000) + Math.round((days || 0) * 86400);
  }
  function hexStr(s) {
    var out = '';
    for (var i = 0; i < s.length; i++) {
      var code = s.charCodeAt(i);
      if (code < 128) out += code.toString(16).padStart(2, '0');
    }
    return out;
  }
  function mskNow() {
    try {
      return new Intl.DateTimeFormat('ru-RU', {
        timeZone: 'Europe/Moscow',
        day: '2-digit', month: '2-digit', year: 'numeric',
        hour: '2-digit', minute: '2-digit'
      }).format(new Date());
    } catch (e) {
      return new Date().toLocaleString('ru-RU');
    }
  }

  function buildState() {
    return {
      version: VERSION,
      running: true,
      login: 'demo',
      favorites: ['reality', 'vless-xhttp-reality'],
      base_domain: 'panel.example.com',
      sub_url: 'https://panel.example.com/sub/',
      onboarding: null
    };
  }

  var PROTOCOLS = [
    ['reality', 'VLESS + Reality', 'reality', 'vless'],
    ['vless-xhttp-reality', 'VLESS + XHTTP + Reality', 'reality', 'vless'],
    ['vless-ws', 'VLESS + WebSocket', 'vless', 'vless'],
    ['vless-ws-tls', 'VLESS + WebSocket + TLS', 'vless', 'vless'],
    ['vless-tcp-tls', 'VLESS + TCP + TLS', 'vless', 'vless'],
    ['vless-grpc-tls', 'VLESS + gRPC + TLS', 'vless', 'vless'],
    ['vless-xhttp-tls', 'VLESS + XHTTP + TLS', 'vless', 'vless'],
    ['vmess-ws', 'VMess + WebSocket', 'vmess', 'vmess'],
    ['vmess-ws-tls', 'VMess + WebSocket + TLS', 'vmess', 'vmess'],
    ['vmess-tcp-tls', 'VMess + TCP + TLS', 'vmess', 'vmess'],
    ['trojan-ws-tls', 'Trojan + WebSocket + TLS', 'trojan', 'trojan'],
    ['trojan-tcp-tls', 'Trojan + TCP + TLS', 'trojan', 'trojan'],
    ['trojan-grpc-tls', 'Trojan + gRPC + TLS', 'trojan', 'trojan'],
    ['trojan-reality', 'Trojan + TCP + Reality', 'trojan', 'trojan'],
    ['hysteria2', 'Hysteria2', 'hy2', 'hy2'],
    ['wireguard', 'WireGuard', 'wg', 'wg'],
    ['amneziawg', 'AmneziaWG', 'awg', 'awg']
  ];
  var GROUP_LABELS = {
    reality: 'Reality', vless: 'VLESS', vmess: 'VMess', trojan: 'Trojan',
    hy2: 'Hysteria2', wg: 'WireGuard', awg: 'AmneziaWG'
  };
  var ENABLED = {
    reality: true, 'vless-xhttp-reality': true, 'vless-ws-tls': true,
    'trojan-ws-tls': true, hysteria2: true, wireguard: true, amneziawg: true
  };
  var PORTS = {
    reality: 443, 'vless-xhttp-reality': 443, 'vless-ws': 11443,
    'vless-ws-tls': 13443, 'vless-tcp-tls': 16443, 'vless-grpc-tls': 19443,
    'vless-xhttp-tls': 23443, 'vmess-ws': 10443, 'vmess-ws-tls': 14443,
    'vmess-tcp-tls': 17443, 'trojan-ws-tls': 15443, 'trojan-tcp-tls': 18443,
    'trojan-grpc-tls': 21443, 'trojan-reality': 25443, hysteria2: 443,
    wireguard: 28443, amneziawg: 28444
  };
  var PROTO_LABEL = {};
  PROTOCOLS.forEach(function (p) { PROTO_LABEL[p[0]] = p[1]; });

  function protocolsPayload() {
    var out = PROTOCOLS.map(function (p) {
      var has = !!ENABLED[p[0]];
      return {
        id: p[0], label: p[1], group: p[2], group_label: GROUP_LABELS[p[2]],
        ui_group: p[3], ui_group_label: GROUP_LABELS[p[3]],
        disabled: !has, has_inbound: has, cert: '',
        multi: false, dup: null, cap: 1
      };
    });
    return {
      current: 'reality', configured: true, selfsigned_tls: false,
      protocols: out
    };
  }

  var CLIENT_DEFS = [
    ['demo-uuid-0001', 'Анна Соколова', 'reality', true, 3.42, 11.87, 60, 24],
    ['demo-uuid-0002', 'Иван Петров', 'reality', true, 1.28, 6.44, 100, 8],
    ['demo-uuid-0003', 'Мария Орлова', 'vless-xhttp-reality', false, 0.74, 2.91, 50, 12],
    ['demo-uuid-0004', 'Алексей Морозов', 'hysteria2', true, 2.16, 9.08, 0, 0],
    ['demo-uuid-0005', 'Ольга Романова', 'wireguard', true, 0.52, 3.37, 75, 18],
    ['demo-uuid-0006', 'Дмитрий Волков', 'amneziawg', false, 0.31, 1.63, 0, 0]
  ];

  function clientsPayload() {
    var clients = CLIENT_DEFS.map(function (c, i) {
      var uid = c[0], name = c[1], proto = c[2], online = c[3];
      var up = c[4], down = c[5], limit = c[6], daysLeft = c[7];
      var port = PORTS[proto];
      var isWg = proto === 'wireguard' || proto === 'amneziawg';
      var addr = isWg ? '10.66.0.' + (11 + i) + '/32' : '';
      var link = isWg
        ? proto + '://demo-config-' + (i + 1) + '@panel.example.com:' + port
        : 'vless://' + uid + '@panel.example.com:' + port + '?security=reality&type=tcp#' + name.replace(/ /g, '%20');
      var tok = 'demo-token-' + String(101 + i);
      return {
        uuid: uid, name: name, link: link, sub_token: tok,
        sub_url: 'https://panel.example.com/sub/' + tok,
        sb_url: 'https://panel.example.com/sb/' + tok,
        up: Math.floor(up * 1073741824), down: Math.floor(down * 1073741824),
        limit_gb: limit, expiry: daysLeft ? epochNow(daysLeft) : 0,
        reset_cycle: limit ? 'month' : '',
        tg_proxy: false, tg_user: '', cycle: '',
        max_devices: i < 3 ? 3 : 0,
        family_of: i === 4 ? 'demo-uuid-0001' : '',
        fam_name: i === 4 ? 'Алексей Морозов' : '',
        used_gb: Math.round((up + down) * 100) / 100, ipv6: '', proto: proto,
        port: port, proto_label: PROTO_LABEL[proto],
        created: isoAgo(0, 30 + i * 7),
        online: online, address: addr,
        blocked: false, blocked_reason: ''
      };
    });
    return { clients: clients, configured: true, active: clients.length, ipv6: false };
  }

  function subsPayload() {
    var tokens = ['demo-anna-0001', 'demo-ivan-0002', 'demo-maria-0003', 'demo-alex-0004', 'demo-olga-0005'];
    var names = ['Анна Соколова', 'Иван Петров', 'Мария Орлова', 'Алексей Морозов', 'Ольга Романова'];
    var uuids = ['demo-sub-0001', 'demo-sub-0002', 'demo-sub-0003', 'demo-sub-0004', 'demo-sub-0005'];
    var limits = [0, 100, 50, 0, 75];
    var used = [15.29, 7.72, 3.65, 11.24, 3.89];
    var daysLeft = [24, 8, 12, null, 18];
    var tags = [['семья'], ['друг'], [], ['оплатил'], []];
    var protos3 = [
      { proto: 'reality', label: 'VLESS + Reality', port: 443 },
      { proto: 'hysteria2', label: 'Hysteria2', port: 443 },
      { proto: 'wireguard', label: 'WireGuard', port: 28443 }
    ];
    var clients3 = ['Streisand 2.4', 'Happ 3.1', 'v2rayNG 1.9'];
    var devs = [
      {
        client: 'Streisand 2.4', version: '', type: 'iPhone', ip: '203.0.113.21',
        ips: ['203.0.113.21', '198.51.100.7'], last_ts: isoAgo(18, 0), n: 4
      },
      {
        client: 'Happ 3.1', version: '', type: 'Android', ip: '192.0.2.44',
        ips: ['192.0.2.44'], last_ts: isoAgo(180, 0), n: 2
      }
    ];
    var links = {
      reality: 'vless://demo-sub@panel.example.com:443?security=reality&type=tcp#demo',
      hysteria2: 'hysteria2://demo-sub@panel.example.com:443#demo',
      wireguard: 'wireguard://demo-sub@panel.example.com:28443#demo'
    };
    var now = epochNow(0);
    var subs = tokens.map(function (tok, i) {
      var c = {
        uuid: uuids[i], name: names[i], sub_token: tok,
        created: isoAgo(0, 40 + i * 9),
        limit_gb: limits[i],
        expiry: daysLeft[i] ? epochNow(daysLeft[i]) : 0,
        reset_cycle: limits[i] ? 'month' : '', cycle: '',
        max_devices: 3 + (i % 2), blocked: false, blocked_reason: '',
        tags: tags[i], links: links, protos: protos3,
        up: Math.floor(used[i] * 0.28 * 1073741824),
        down: Math.floor(used[i] * 0.72 * 1073741824),
        used_gb: used[i],
        sub_url: 'https://panel.example.com/sub/' + tok,
        sb_url: 'https://panel.example.com/sb/' + tok,
        page_url: 'https://panel.example.com/p/' + tok,
        online: i < 2 ? 1 : 0, family_of: '', fam_name: '',
        conf_urls: {}, fmt: 'auto', devices: i < 2 ? devs : [],
        client: clients3[i % 3], client_version: '', client_os: '',
        client_device: '', client_old: false,
        usage: [
          { tag: 'reality', last: now - 12 * 60, n: 1840 },
          { tag: 'hysteria2', last: now - 95 * 60, n: 640 }
        ]
      };
      if (i === 0) {
        c.family = [
          {
            uuid: 'demo-fam-0001', name: 'Михаил Соколов',
            sub_token: 'demo-fam-0001', max_devices: 2, online: 1,
            up: Math.floor(0.4 * 1073741824), down: Math.floor(2.1 * 1073741824)
          },
          {
            uuid: 'demo-fam-0002', name: 'Елена Соколова',
            sub_token: 'demo-fam-0002', max_devices: 2, online: 0,
            up: Math.floor(0.2 * 1073741824), down: Math.floor(0.9 * 1073741824)
          }
        ];
      }
      return c;
    });
    return { subs: subs, configured: true, active: 5 };
  }

  function dashboardPayload() {
    var vals = [
      8.2, 7.4, 9.8, 10.6, 7.9, 8.8, 11.4, 9.1, 8.3, 12.2,
      10.7, 9.6, 13.1, 11.8, 8.9, 12.7, 14.2, 10.4, 9.3, 11.6,
      13.8, 12.1, 15.4, 11.2, 10.8, 13.6, 14.9, 12.8, 11.9, 14.6
    ];
    var days = vals.map(function (gb, i) {
      var d = new Date(Date.now() - (vals.length - 1 - i) * 86400000);
      return [d.toISOString().slice(0, 10), Math.floor(gb * 1073741824)];
    });
    var today = days[days.length - 1][1];
    var yesterday = days[days.length - 2][1];
    var week = days.slice(-7).reduce(function (a, x) { return a + x[1]; }, 0);
    var nowDate = new Date();
    var ym = nowDate.toISOString().slice(0, 7);
    var month = days.reduce(function (a, x) {
      return x[0].slice(0, 7) === ym ? a + x[1] : a;
    }, 0);
    return {
      days: days, today: today, yesterday: yesterday,
      week: week, month: month,
      clients: 12, online: 5,
      protos: [
        { proto: 'reality', label: 'VLESS + Reality', port: 443, clients: 6, state: 'on', running: true },
        { proto: 'vless', label: 'VLESS + XHTTP + Reality', port: 443, clients: 2, state: 'on', running: true },
        { proto: 'hy2', label: 'Hysteria2', port: 443, clients: 3, state: 'on', running: true },
        { proto: 'wg', label: 'WireGuard', port: 28443, clients: 4, state: 'on', running: true },
        { proto: 'awg', label: 'AmneziaWG', port: 28444, clients: 3, state: 'on', running: true },
        { proto: 'trojan', label: 'Trojan + WebSocket + TLS', port: 15443, clients: 0, state: 'off', running: false }
      ],
      active: 'reality', inbounds: 7, bans: 0, xray: true,
      uptime: 12 * 86400 + 6 * 3600 + 42 * 60,
      version: VERSION,
      proxy: { people_mp: 9, people_mp_max: 14, people_web: 4, people_web_max: 7 }
    };
  }

  function linksPayload() {
    return {
      legs: [
        {
          leg: 'awg4', mode: 'awg', active: true, measured: true, avail: true,
          ms: 18, peer_ms: 21, bridge: null, est: null, why: '',
          dir: 'фронт → бэк · AmneziaWG udp :443'
        },
        {
          leg: 'vless4', mode: 'vless', active: false, measured: true, avail: true,
          ms: 24, peer_ms: null, bridge: true, est: 12,
          why: 'мост держит 12 соединений', dir: 'фронт → бэк · VLESS tcp :443'
        },
        {
          leg: 'awg6', mode: 'awg', active: false, measured: false, avail: false,
          ms: null, peer_ms: null, bridge: null, est: null,
          why: 'у фронта нет глобального адреса IPv6',
          dir: 'фронт → бэк · AmneziaWG udp ipv6'
        },
        {
          leg: 'vless6', mode: 'vless', active: false, measured: false, avail: false,
          ms: null, peer_ms: null, bridge: null, est: null,
          why: 'у фронта нет глобального адреса IPv6',
          dir: 'фронт → бэк · VLESS tcp ipv6'
        }
      ],
      active: 'awg', fam: 4, dead: 0, dead_need: 3, cand: false,
      cand_leg: '', cool_left: 0, front_ok: true, watch: true, auto: true
    };
  }

  function facadeLink(secretHex) {
    var front = 'tg.panel.example.com';
    return 'tg://proxy?server=' + front + '&port=443&secret=ee' + secretHex + hexStr(front);
  }

  function tgStatusPayload() {
    var links = {
      demo_anna: facadeLink('11111111111111111111111111111111'),
      demo_ivan: facadeLink('22222222222222222222222222222222'),
      demo_maria: facadeLink('33333333333333333333333333333333')
    };
    var users = [
      {
        username: 'demo_anna', enabled: true, link: links.demo_anna,
        web_link: 'tg://webproxy?server=web.panel.example.com&port=443&secret=demo-web-1',
        ad_tag: '', connections: 2, max_ips: 3, conns: 4, total_octets: 2147483648
      },
      {
        username: 'demo_ivan', enabled: true, link: links.demo_ivan,
        web_link: '', ad_tag: '', connections: 1, max_ips: 2, conns: 2,
        total_octets: 1073741824
      },
      {
        username: 'demo_maria', enabled: true, link: links.demo_maria,
        web_link: '', ad_tag: '', connections: 0, max_ips: 2, conns: 0,
        total_octets: 536870912
      }
    ];
    return {
      installed: true,
      users: users,
      sni: {
        tls_domain: 'tg.panel.example.com',
        tls_domains: ['tg.panel.example.com', 'old.tg.panel.example.com'],
        mlkem: true
      },
      mtproto: { port: 443, up: true, note: '' },
      manual: [],
      mss: { want: false, listener: true, live: false },
      power: { off: false, up: true },
      online: {
        known: true, people: 9, people_src: 'local', why: 'по адресам устройств',
        mtproto: 14, webproxy: 4, keys_active: 2, keys_total: 3, hidden: false
      },
      web: {
        enabled: true, host: 'web.panel.example.com', carrier: 'https',
        profiles: ['demo_anna']
      }
    };
  }

  function tzPayload() {
    return {
      tz: 'Europe/Moscow',
      label: 'Москва (UTC+3)',
      local_now: mskNow(),
      ok: true,
      offset: 10800,
      zones: [
        { id: 'Europe/Kaliningrad', label: 'Калининград (UTC+2)' },
        { id: 'Europe/Moscow', label: 'Москва (UTC+3)' },
        { id: 'Asia/Yekaterinburg', label: 'Екатеринбург (UTC+5)' },
        { id: 'Asia/Novosibirsk', label: 'Новосибирск (UTC+7)' },
        { id: 'Asia/Vladivostok', label: 'Владивосток (UTC+10)' }
      ]
    };
  }

  var THEME_STATE = {
    bg: '#0b0d10', bg2: '#0e1114', card: '#14171c',
    card2: '#191d24', br: '#262b35', fg: '#e8ebf0',
    mut: '#8b93a3', acc: '#2f81f7', acc2: '#2dd4bf',
    font: 'system-ui,-apple-system,Segoe UI,Roboto,sans-serif',
    layout: 'auto', swipe: true, skin: ''
  };

  function handleGet(path, q) {
    q = q || new URLSearchParams();
    switch (path) {
      case '/api/state':
        return buildState();
      case '/api/me':
        return { owner: true, login: 'demo', perms: {} };
      case '/api/passkey/have':
        return { have: false };
      case '/api/dashboard':
        return dashboardPayload();
      case '/api/metrics':
        return {
          cpu_percent: 23.4, ram_percent: 41.2, disk_used_percent: 32.0,
          load1: 0.42, disk_free_gb: 40.8, disk_low: false,
          disk_free_mib: 41779, disk_warn_mib: 1024, xray_running: true,
          ports_status: { '443': true, '80': true, '8443': true, '8444': true, '7443': true, '9091': true }
        };
      case '/api/selftest':
        return {
          ok: true,
          _panel: { busy: 2, max: 16, refused: 0 },
          _notify: { queued: 0, max: 100, dropped: 0 },
          '443': { status: 'OK', label: 'Xray / VLESS Reality' },
          '80': { status: 'OK', label: 'HTTP → HTTPS' },
          '8443': { status: 'OK', label: 'Панель Veil' },
          '9091': { status: 'OK', label: 'Xray API' }
        };
      case '/api/audit':
        return {
          ok: true,
          items: [
            { ts: isoAgo(6, 0), ev: 'login_ok', user: 'demo', ip: '203.0.113.21', detail: 'вход в панель', ok: true },
            { ts: isoAgo(42, 0), ev: 'client_unblock', user: 'demo', detail: 'Мария Орлова', ok: true },
            { ts: isoAgo(95, 0), ev: 'device_ban', user: 'demo', detail: 'Android · 192.0.2.44', ok: true },
            { ts: isoAgo(140, 0), ev: 'session_revoke', user: 'demo', detail: 'Chrome · 203.0.113.21', ok: true },
            { ts: isoAgo(210, 0), ev: 'f2b_ban', user: 'demo', ip: '198.51.100.24', detail: 'fail2ban · SSH', ok: true }
          ]
        };
      case '/api/login/history':
        return {
          ok: true,
          items: [
            { ts: isoAgo(5, 0), ev: 'login_ok', user: 'demo', ip: '203.0.113.21', ua: 'Chrome 131 · Linux', ok: true },
            { ts: isoAgo(200, 0), ev: 'login_ok', user: 'demo', ip: '203.0.113.21', ua: 'Chrome 131 · Linux', ok: true },
            { ts: isoAgo(30, 1), ev: 'login_fail', user: 'demo', ip: '198.51.100.24', ua: 'Firefox 132 · Windows', ok: false, err: 'неверный пароль' }
          ]
        };
      case '/api/sessions':
        return {
          ok: true,
          items: [
            { sid: 'demo-session-0001', current: true, ip: '203.0.113.21', ua: 'Chrome 131 · Linux', created: isoAgo(120, 0), expires: epochNow(30), remember: true },
            { sid: 'demo-session-0002', current: false, ip: '192.0.2.44', ua: 'Safari · iPhone', created: isoAgo(0, 2), expires: epochNow(28), remember: true },
            { sid: 'demo-session-0003', current: false, ip: '198.51.100.24', ua: 'Firefox 132 · Windows', created: isoAgo(0, 5), expires: 0, remember: false }
          ]
        };
      case '/api/passkey/list':
        return { keys: [] };
      case '/api/ai':
        return {
          enabled: false, has_key: false,
          base: 'https://llm.example.com/v1', model: 'demo-model',
          providers: [
            {
              id: 'openai', name: 'OpenAI-совместимый', price: 'Демо-тариф',
              keypage: 'https://example.com/api-keys',
              how: ['Зарегистрируйся в демо-сервисе', 'Создай API-ключ', 'Вставь ключ и сохрани'],
              base: 'https://llm.example.com/v1', model: 'demo-model'
            },
            {
              id: 'local', name: 'Локальный сервер', price: 'Бесплатно',
              keypage: '',
              how: ['Запусти локальную модель', 'Укажи адрес и модель'],
              base: 'http://127.0.0.1:11434/v1', model: 'demo'
            }
          ]
        };
      case '/api/ssh/port':
        return {
          current: 22, ports: [22], socket_activation: false,
          guard_managed: false, guarded_ports: []
        };
      case '/api/bot/delivery':
        return {
          configured: true, disabled: false, mode: 'poll',
          bot: '12:ab:cd', chat_ids: ['100000001'],
          remote: { url: '', pending_update_count: 0 },
          warnings: [], webhook_default: '', secret_len: 32,
          paused: false, blind: false, queued: 0, queue_max: 100,
          retry_pending: 0, dropped: 0, retry_max: 5, off_letters: 0,
          tz: 'Europe/Moscow'
        };
      case '/api/logs/services':
        return {
          services: [
            { id: 'xray', label: 'Xray', available: true },
            { id: 'telemt', label: 'Telemt (Telegram-прокси)', available: true },
            { id: 'panel', label: 'Панель Veil', available: true },
            { id: 'nginx', label: 'nginx', available: true }
          ]
        };
      case '/api/logs': {
        var svc = q.get('svc') || 'xray';
        var want = parseInt(q.get('lines') || '300', 10) || 300;
        var flt = (q.get('q') || '').toLowerCase();
        var t = isoAgo(4, 0);
        var samples = {
          xray: [
            t + ' [Info] [demo] Xray 25.12.8 started',
            t + ' [Info] [demo] inbound reality:443 listening',
            t + ' [Info] [demo] inbound hysteria2:443 listening',
            t + ' [Info] [demo] client demo-uuid-0001 accepted from 203.0.113.21',
            t + ' [Info] [demo] client demo-uuid-0002 accepted from 192.0.2.44'
          ],
          telemt: [
            t + ' [INFO] telemt 1.4.2 started',
            t + ' [INFO] listener :443 up',
            t + ' [INFO] middle-proxy route ok (12 ms)'
          ],
          panel: [
            t + ' [INFO] vpnpanel started, version ' + VERSION,
            t + ' [INFO] login ok: demo (203.0.113.21)',
            t + ' [INFO] config loaded: 6 clients, 5 subscriptions'
          ],
          nginx: [
            t + ' [notice] nginx started',
            t + ' [notice] https server listening on 443'
          ]
        };
        var lines = (samples[svc] || samples.xray).filter(function (x) {
          return !flt || x.toLowerCase().indexOf(flt) >= 0;
        });
        if (lines.length > want) lines = lines.slice(lines.length - want);
        return { text: lines.join('\n'), count: lines.length };
      }
      case '/api/hosters':
        return {
          hosters: [
            { name: 'Example Cloud', vps_id: 'srv-001', status: { state: 'active' } },
            { name: 'Demo Host', vps_id: 'srv-002', status: { state: 'active' } }
          ]
        };
      case '/api/link/status':
        return linksPayload();
      case '/api/settings/timezone':
        return tzPayload();
      case '/api/settings':
        return {
          domain: 'panel.example.com', ipv4: '203.0.113.10',
          ipv6: '2001:db8::10', a: ['203.0.113.10'],
          aaaa: ['2001:db8::10'],
          addrs: [
            {
              iface: 'eth0', ipv4: ['203.0.113.10'],
              ipv6: ['2001:db8::10']
            }
          ]
        };
      case '/api/theme':
        return THEME_STATE;
      case '/api/vpn/protocols':
        return protocolsPayload();
      case '/api/clients':
        return clientsPayload();
      case '/api/subs':
        return subsPayload();
      case '/api/subscription/settings':
        return {
          update_hours: 24, tg_mode: 'off', tg_shared_user: 'common',
          brand: 'Veil VPN', support_url: 'https://t.me/example_support'
        };
      case '/api/tg/mtproto/preview':
        return {
          ok: true, server_port: 443, has_public_listener: true,
          public_port: 443, up: true, can_apply: false,
          marked: false, applied: false, blockers: [],
          mp_ipv6: true, ipv6: 'on', middle_proxy: true
        };
      case '/api/tg/status':
        return tgStatusPayload();
      case '/api/tg/dcs':
        return {
          dcs: [
            { dc: 1, rtt: 42, alive: 3, required: 3, coverage: 100, endpoints: 4, endpoint_total: 4 },
            { dc: 2, rtt: 28, alive: 3, required: 3, coverage: 100, endpoints: 4, endpoint_total: 4 },
            { dc: 3, rtt: 51, alive: 2, required: 3, coverage: 67, endpoints: 4, endpoint_total: 4 },
            { dc: 4, rtt: 33, alive: 3, required: 3, coverage: 100, endpoints: 4, endpoint_total: 4 },
            { dc: 5, rtt: 47, alive: 3, required: 3, coverage: 100, endpoints: 4, endpoint_total: 4 }
          ],
          me: {
            use_middle_proxy: true,
            gates: { route: true },
            map: { media_avail: 8, media_eps: 8, main_avail: 15, main_eps: 15 },
            me2dc_fallback: true, me2dc_fast: true
          },
          media_route: { want: false, up: false, ready: false, tunneled: [] },
          threshold: 80,
          totals: { coverage: 93, counted: 14, required: 15, alive: 14 },
          loss: { rows: [], lossy: [], healthy: ['DC1', 'DC2', 'DC4', 'DC5'] }
        };
      case '/api/tg/versions':
        return { current: '1.4.2', versions: ['1.4.2', '1.4.1'], pre: [] };
      case '/api/versions':
        return {
          current: { panel: VERSION, xray: '25.12.8', telemt: '1.4.2' },
          panel: [{ version: '2.17.208' }],
          xray: [{ version: '25.12.8' }],
          telemt: [{ version: '1.4.1' }]
        };
      case '/api/webproxy/status':
        return {
          installed: true, busy: [], domain_set: true,
          cert_ready: true, domain: 'web.panel.example.com'
        };
      case '/api/front/status':
        return {
          domain: 'tg.panel.example.com', main_front: 'tg.panel.example.com',
          active: true, cert_ok: true, nginx_ok: true, https_ok: true,
          expire: epochNow(64), tls_domain: 'tg.panel.example.com',
          mp_on443: true, blocker443: ''
        };
      case '/api/webmux':
        return {
          mp: {
            applied: true, domain: 'mp.panel.example.com', ours: true,
            listener_port: 443, listener_up: true, front_installed: true,
            mask_port: 18081,
            source: { mask_host: '127.0.0.1', mask_port: 18081 },
            source_local: true
          },
          tg_front: 'tg.panel.example.com'
        };
      case '/api/tg/mss':
        return { want: false, listener: true, live: false };
      case '/api/fix/status':
        return {
          active: true, backend: 'mtproxyl', installed: true,
          profiles: [
            { id: 'v1', label: 'Базовый' },
            { id: 'v2', label: 'Сбалансированный' },
            { id: 'v3', label: 'Агрессивный' }
          ],
          profile: 'v2', profile_label: 'Сбалансированный',
          profile_desc: 'Обход DPI без лишних разрывов: подходит большинству провайдеров.',
          smart: {
            active: false, available: true,
            desc: 'Ограничивает скорость подозрительным соединениям в час пик.'
          }
        };
      case '/api/stats':
        return {
          uptime_xray: '12 дн. 6 ч', clients_count: 12,
          disk_usage: { percent: 32, used: '19.2 ГБ', total: '60 ГБ' },
          memory_usage: { percent: 41, used_mb: 1680, total_mb: 4096 }
        };
      case '/api/xray/info':
        return {
          current: '25.12.8', versions: ['25.12.8', '25.11.2'], pre: [],
          sniff_tunnel: true, tun_inbounds: 2, tun_sniff_on: 2
        };
      case '/api/cert/status':
        return {
          cert: true, domain: 'panel.example.com', expire: epochNow(64),
          auto: true, email: 'admin@example.com',
          san: ['panel.example.com', 'web.panel.example.com', 'tg.panel.example.com', 'mp.panel.example.com'],
          san_next: ['panel.example.com', 'web.panel.example.com', 'tg.panel.example.com', 'mp.panel.example.com'],
          budget: { domain: 'panel.example.com', issued: 1, limit: 5, left: 4 }
        };
      case '/api/dynv6/status':
        return {
          host: 'panel.example.com', configured: true,
          updated: isoAgo(3, 0), ipv4: '203.0.113.10',
          ipv6: '2001:db8::10', response: 'ok'
        };
      case '/api/backups':
        return {
          settings: { enabled: true, send_tg: false, every_h: 24, keep: 7 },
          tg_ready: false, next_in: 3100,
          files: [{ ts: isoAgo(310, 0), size: 12582912, name: 'backup-demo-01.tar.gz' }]
        };
      case '/api/inbound/get':
        return {};
      case '/api/nodes':
        return { nodes: [] };
      case '/api/nodes/tokens':
        return { tokens: [] };
      case '/api/2fa/status':
        return { enabled: true };
      case '/api/bot/config':
        return {
          token_set: true, token_fp: '12:ab:cd', chat_ids: ['100000001'],
          disabled: false
        };
      case '/api/schedule':
        return { tz: 'Europe/Moscow', jobs: [], up: { xray: true, telemt: true } };
      case '/api/awg/signatures':
        return { want: false, live: false, listener: true, max_len: 512, clients: 0 };
      case '/api/tg/mp/selftest/status':
        return { done: true, ok: true, steps: [], checks: [] };
      case '/api/pay':
        return {
          enabled: false, notify: true, provider: 'manual',
          providers: [
            { key: 'manual', label: 'Вручную (без шлюза)' },
            { key: 'cryptobot', label: 'CryptoBot' },
            { key: 'yookassa', label: 'ЮKassa' },
            { key: 'generic', label: 'Свой шлюз' }
          ],
          secret_set: false, cb_set: false, yoo_shop: '', yoo_set: false,
          hook_cb: 'https://panel.example.com/pay/hook/cryptobot',
          hook_yoo: 'https://panel.example.com/pay/hook/yookassa',
          plans: [
            { id: 'demo-plan-30', title: 'Месяц', price: 300, currency: 'RUB', days: 30, gb: 0, reset: false, shop: true },
            { id: 'demo-plan-90', title: '3 месяца', price: 800, currency: 'RUB', days: 90, gb: 100, reset: true, shop: true }
          ],
          invoices: [
            { id: 'demo-inv-0001', applied: true, status: 'paid', created: isoAgo(0, 3), name: 'Анна Соколова', kind: 'subscription', title: 'Месяц', price: 300, currency: 'RUB', provider: 'manual' },
            { id: 'demo-inv-0002', applied: false, status: 'pending', created: isoAgo(35, 0), name: 'Иван Петров', kind: 'shop', title: '3 месяца', price: 800, currency: 'RUB', provider: 'manual' }
          ],
          unpaid: 1, paid_total: 300,
          subs: subsPayload().subs.map(function (s) {
            return { token: s.sub_token, name: s.name, expiry: s.expiry };
          })
        };
      case '/api/globalping/history':
        return { history: [] };
      default:
        return {};
    }
  }

  function handlePost(path, body) {
    if (path === '/api/tg/mp/selftest') {
      return {
        cached: {
          ok: true,
          checks: [
            { label: 'telemt слушает порт', detail: ':443', ok: true },
            { label: 'middle-proxy отвечает', detail: '12 мс', ok: true },
            { label: 'публичный listener', detail: ':443', ok: true }
          ]
        }
      };
    }
    if (path === '/api/tg/mp/selftest/status') {
      return { done: true, ok: true, steps: [], checks: [] };
    }
    if (path === '/api/passkey/have') {
      return { have: false };
    }
    if (path === '/api/theme') {
      try {
        var patch = JSON.parse(body || '{}');
        if (patch && typeof patch === 'object') {
          Object.keys(patch).forEach(function (k) {
            if (k !== 'logo_mime' && k !== 'wall_mime') THEME_STATE[k] = patch[k];
          });
        }
      } catch (e) {}
      return THEME_STATE;
    }
    if (path === '/api/logo/delete') {
      delete THEME_STATE.logo_mime;
      return {};
    }
    if (path === '/api/wallpaper/delete') {
      delete THEME_STATE.wall_mime;
      return {};
    }
    return {};
  }

  function jsonResponse(payload, status) {
    return new Response(JSON.stringify(payload), {
      status: status || 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store'
      }
    });
  }

  function globalpingResponse(url, method) {
    if (method === 'POST' && url.pathname === '/v1/measurements') {
      return jsonResponse({ id: 'demo-measurement' });
    }
    if (url.pathname.indexOf('/v1/measurements/') === 0) {
      return jsonResponse({
        id: 'demo-measurement',
        status: 'finished',
        results: [
          {
            probe: { country: 'RU', city: 'Москва', network: 'Example ISP', asn: 64500 },
            result: { statusCode: 200, timings: { total: 42 } }
          },
          {
            probe: { country: 'RU', city: 'Санкт-Петербург', network: 'Demo Net', asn: 64501 },
            result: { statusCode: 200, timings: { total: 57 } }
          }
        ]
      });
    }
    return jsonResponse({ error: 'demo' }, 404);
  }

  function apiPathOf(url) {
    var idx = url.pathname.indexOf('/api/');
    if (idx < 0) return '';
    return url.pathname.slice(idx);
  }

  function readBody(init, input) {
    var b = init && init.body;
    if (b == null && input && input.body) return '';
    if (typeof b === 'string') return b;
    if (b && typeof b.text === 'function') {
      try { return b.text(); } catch (e) {}
    }
    return '';
  }

  var nativeFetch = window.fetch ? window.fetch.bind(window) : null;
  window.fetch = function (input, init) {
    var urlStr = typeof input === 'string' ? input : (input && input.url) || String(input);
    var method = ((init && init.method) || (input && input.method) || 'GET').toUpperCase();
    var url;
    try { url = new URL(urlStr, location.href); } catch (e) { url = null; }
    if (!url) {
      return nativeFetch ? nativeFetch(input, init) : Promise.reject(new Error('fetch unavailable'));
    }

    if (url.hostname === 'api.ipify.org') {
      return Promise.resolve(jsonResponse({ ip: '203.0.113.21' }));
    }
    if (url.hostname === 'api6.ipify.org') {
      return Promise.resolve(jsonResponse({ ip: '2001:db8::21' }));
    }
    if (url.hostname === 'api.globalping.io') {
      return Promise.resolve(globalpingResponse(url, method));
    }
    if (url.origin === location.origin && url.pathname.indexOf('/api/') >= 0) {
      var apiPath = apiPathOf(url);
      var body = readBody(init, input);
      var payload = method === 'GET' ? handleGet(apiPath, url.searchParams) : handlePost(apiPath, body);
      return Promise.resolve(jsonResponse(payload, 200));
    }
    if (url.origin !== location.origin) {
      return Promise.resolve(jsonResponse({ error: 'demo: external request blocked' }, 503));
    }
    return nativeFetch ? nativeFetch(input, init) : Promise.reject(new Error('fetch unavailable'));
  };

  /* ---- вспомогательный UI демо-режима ---- */

  function demoToast(text) {
    if (typeof window.toast === 'function') {
      try { window.toast(text, 'ok'); return; } catch (e) {}
    }
  }

  function downloadSubsExport(fmt) {
    var subs = subsPayload().subs;
    var text, mime, ext;
    if (fmt === 'links') {
      var lines = [];
      subs.forEach(function (s) {
        Object.keys(s.links || {}).forEach(function (k) {
          lines.push(s.name + ' | ' + k + ' | ' + s.links[k]);
        });
      });
      text = lines.join('\n') + '\n';
      mime = 'text/plain;charset=utf-8';
      ext = 'txt';
    } else {
      var out = subs.map(function (s) {
        return {
          name: s.name, sub_url: s.sub_url, page_url: s.page_url,
          expiry: s.expiry, limit_gb: s.limit_gb, tags: s.tags,
          links: s.links, protos: s.protos
        };
      });
      text = JSON.stringify({ demo: true, subs: out }, null, 2) + '\n';
      mime = 'application/json;charset=utf-8';
      ext = 'json';
    }
    var blob = new Blob([text], { type: mime });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = 'veil-demo-subs.' + ext;
    a.setAttribute('data-demo-allow', '');
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
    demoToast('Демо-режим: выгружен файл с вымышленными подписчиками');
  }

  window.__demoBlockNav = function () {
    demoToast('Демо-режим: переходы по ссылкам отключены');
  };
  window.open = function () {
    demoToast('Демо-режим: переходы по ссылкам отключены');
    return null;
  };

  function baseDir() {
    try {
      return new URL('.', location.href).pathname;
    } catch (e) {
      return '/';
    }
  }

  document.addEventListener('click', function (ev) {
    var t = ev.target;
    if (!t || !t.closest) return;
    if (t.closest('#demoBanner')) return;
    var a = t.closest('a[href]');
    if (!a) return;
    if (a.hasAttribute('data-demo-allow')) return;
    if (a.hasAttribute('data-demo-link')) {
      ev.preventDefault();
      demoToast('Демо-режим: переходы по ссылкам отключены');
      return;
    }
    var href = a.getAttribute('href') || '';
    if (!href || href.charAt(0) === '#') return;
    var u;
    try { u = new URL(a.href, location.href); } catch (e) { return; }
    if (u.protocol === 'blob:' || u.protocol === 'data:') return;
    if (u.protocol !== 'http:' && u.protocol !== 'https:') {
      ev.preventDefault();
      demoToast('Демо-режим: переходы по ссылкам отключены');
      return;
    }
    if (u.origin === location.origin && u.pathname.indexOf('/api/subs/export') >= 0) {
      ev.preventDefault();
      downloadSubsExport(u.searchParams.get('format') || 'json');
      return;
    }
    if (u.origin !== location.origin || u.pathname.indexOf(baseDir()) !== 0) {
      ev.preventDefault();
      demoToast('Демо-режим: внешние переходы отключены');
    }
  }, true);

  (function initBanner() {
    var style = document.createElement('style');
    style.textContent =
      '#uiBar{display:none!important}' +
      '#demoBanner{position:fixed;left:50%;bottom:calc(10px + env(safe-area-inset-bottom,0px));' +
      'transform:translateX(-50%);z-index:2147483000;display:flex;align-items:center;gap:7px;' +
      'max-width:calc(100vw - 20px);padding:6px 12px;border-radius:999px;' +
      'border:1px solid #2a303b;background:rgba(20,23,28,.94);color:#e8ebf0;' +
      'font:12px/1.35 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;' +
      'box-shadow:0 8px 28px rgba(0,0,0,.45);backdrop-filter:blur(10px);white-space:nowrap}' +
      '#demoBanner .demo-b-sep{color:#8b93a3}' +
      '#demoBanner a{color:#2dd4bf;text-decoration:underline;text-underline-offset:2px}' +
      '@media(max-width:899px){#demoBanner{bottom:calc(66px + env(safe-area-inset-bottom,0px));' +
      'padding:5px 10px;font-size:11px}}';
    (document.head || document.documentElement).appendChild(style);

    function addBanner() {
      if (document.getElementById('demoBanner')) return;
      var b = document.createElement('div');
      b.id = 'demoBanner';
      b.setAttribute('data-noi18n', '');
      b.setAttribute('role', 'note');
      b.setAttribute('title', 'Статическое демо панели Veil: вымышленные данные, запросы к серверу не отправляются');
      b.innerHTML =
        '<span>Демо-режим</span>' +
        '<span class="demo-b-sep">·</span>' +
        '<span>данные вымышлены</span>' +
        '<span class="demo-b-sep">·</span>' +
        '<a href="' + DEMO_REPO + '" target="_blank" rel="noopener">GitHub ↗</a>';
      (document.body || document.documentElement).appendChild(b);
    }
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', addBanner);
    } else {
      addBanner();
    }
  })();
})();

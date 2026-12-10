// IP 健康小组件 · Egern 通用脚本 (generic) v17
// 中组件专用 (新库 kaifangshijie/Egern2, 从 v9 继续)。
// 只做中号: 不管加到哪个尺寸, 都显示中号布局。大号在老库 kaifangshijie/Egern, 不在这里。
// v17 (2026-12-10 中午): ① 上面“美国 · IP · AS”装进一个大的椭圆形方框
// (灰底圆角卡片, 圆角 14, 里面是地点行 + IP/信息行); ② 右边“机房”徽章也改
// 成椭圆 pill (和下面风险结果一样的椭圆配色, 不再是实色底白字); ③ 下面
// 本地/节点 IPv4/IPv6 四行都加上椭圆形框 (灰底椭圆 pill, 图标 + IP)。
// 排序没动。v16 的透明底 + 风险结果椭圆 pill 保留。
// 数据来源 (不走 ipx 报告接口):
//   主数据: IPPure https://my.ippure.com/v1/info (走代理一次拿到
//           节点 IP + 国家/城市 + ASN/运营商 + 原生住宅/商业机房 + fraudScore)
//   本地 IP: 直连测, 先用网页版“浏览器与出口-国内”那两个源 —
//           IPIP.net https://myip.ipip.net/json (读 data.ip) 和 Cloudflare 中国网络
//           https://www.qualcomm.cn/cdn-cgi/trace (读 ip= 行), 再备用
//           ipify / ip.sb / ifconfig.me; 按地址族校验 (IPv4 只收不含 : 的,
//           IPv6 只收含 : 的, 备用服务在 IPv6 连接下回 IPv6 也不会串到 IPv4 行)
//   节点 IPv6: 走代理依次试 api64.ipify.org → api6.ipify.org → api64.ip.sb/ip
//           → ifconfig.me/ip, 只收含 : 的
//   风险检测 (诚实说明, 不编分数):
//           6 家: IPPure (fraudScore, 手机上 IPv4 有, 云机房 IPv6 没有)、
//           ipapi (abuser_score, 复用 Net.Coffee 聚合的同一份数据 — ipapi.is
//           匿名接口自 2026-09-01 起把检测字段收进 key 后面了, 直接调拿不到)、
//           IP2Location.io (免 key 接口读 is_proxy 真标志, 免费版没有欺诈分)、
//           HProxy (v13 替代 Scamalytics: 免 key 接口 hproxy.com/api/ip/<IP>,
//           读 is_datacenter — 机房 IP 显示“机房”, 非机房显示“低危”; 不给欺诈分数。
//           v14 试过借 IPPure 分数加红色“高危”档, v15 拿掉了: IPPure 那行自己
//           已经有分数和红/橙档了, HProxy 再红一次是重复, 回到绿/黄两档)、
//           ipregistry (tryout key 读 security.is_threat / is_abuser / is_vpn /
//           is_proxy 等真标志, 失败用 Net.Coffee 的同类标志兜底)、
//           Net.Coffee (ip.net.coffee/api/iprisk 读 Claude
//           信任分 trust_score, 70+ 可信 / 50-70 一般 / 50 以下高危)。
//           别家小组件里 5 项全显示低危, 是因为 3 项写死、2 项读不到字段就掉回
//           默认值, 不是真测出来的。iptoushi 的综合评级要过人机验证, 小组件拿不到。
//
// 环境变量 (在小组件 / 模块的 Env 里改, 全部可选):
//   POLICY          - 走哪个策略组, 如 "美国节点" / "自动选择"; 留空 = 按 Egern 分流走
//   IP              - 中号不用 (IPPure 只查当前出口), 留空即可
//   MASK_IP         - "true" (默认) 遮住 IP 中间段, "false" 显示完整 IP
//   REFRESH_MINUTES - 刷新间隔(分钟), 默认 10

export default async function (ctx) {
  const env = (ctx && ctx.env) || {};
  const policy = (env.POLICY || '').trim();
  const fixedIp = (env.IP || '').trim();
  const maskIp = (env.MASK_IP || 'true') !== 'false';
  const refreshMin = Math.min(120, Math.max(5, parseInt(env.REFRESH_MINUTES || '10', 10) || 10));
  const now = new Date();
  const refreshAfter = new Date(now.getTime() + refreshMin * 60 * 1000).toISOString();
  const httpOpts = (timeout) => {
    const o = { timeout };
    if (policy) o.policy = policy;
    return o;
  };

  const COUNTRY = {
    US: '美国', CN: '中国', HK: '香港', TW: '台湾', JP: '日本', KR: '韩国',
    SG: '新加坡', GB: '英国', DE: '德国', FR: '法国', NL: '荷兰', AU: '澳大利亚',
    CA: '加拿大', RU: '俄罗斯', IN: '印度', BR: '巴西', ID: '印度尼西亚',
    MY: '马来西亚', TH: '泰国', VN: '越南', PH: '菲律宾', IT: '意大利',
    ES: '西班牙', SE: '瑞典', CH: '瑞士', NO: '挪威', FI: '芬兰', DK: '丹麦',
    PL: '波兰', TR: '土耳其', AE: '阿联酋', IL: '以色列', NZ: '新西兰',
    MX: '墨西哥', AR: '阿根廷', CL: '智利', ZA: '南非', EG: '埃及',
    UA: '乌克兰', IE: '爱尔兰', AT: '奥地利', BE: '比利时', CZ: '捷克',
    PT: '葡萄牙', GR: '希腊',
  };
  const TYPE_LABEL = { hosting: '机房/云', residential: '家宽', mobile: '移动', corporate: '企业', unknown: '未知类型' };
  const NATIVE_LABEL = { native: '原生', broadcast: '广播', unknown: '未知' };
  const GREEN = '#34C759', YELLOW = '#FF9500', RED = '#FF3B30', GRAY = { light: '#666666', dark: '#AAAAAA' };

  function flag(cc) {
    if (!cc || cc.length !== 2) return '';
    return String.fromCodePoint(...[...cc.toUpperCase()].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65));
  }
  function mask(ip) {
    if (!maskIp || !ip) return ip || '—';
    if (ip.includes(':')) {
      const p = ip.split(':').filter(Boolean);
      return p.length > 1 ? p[0] + '::' + p[p.length - 1] : ip;
    }
    const p = ip.split('.');
    return p.length === 4 ? p[0] + '.***.***.' + p[3] : ip;
  }
  function txt(text, size, weight, color, extra) {
    return Object.assign({ type: 'text', text: String(text), font: { size, weight: weight || 'regular' }, textColor: color || { light: '#000000', dark: '#FFFFFF' } }, extra || {});
  }
  function row(children, gap) {
    return { type: 'stack', direction: 'row', alignItems: 'center', gap: gap == null ? 6 : gap, children };
  }
  function col(children, gap) {
    return { type: 'stack', direction: 'column', alignItems: 'start', gap: gap == null ? 3 : gap, children };
  }
  function spacer(len) { return len ? { type: 'spacer', length: len } : { type: 'spacer' }; }
  // 上次更新时间 "12-09 19:14" (本地时间, 静态文字, 只在小组件刷新时变, 不每秒跳)
  function fmtUpdate(iso) {
    const d = new Date(iso);
    if (isNaN(d.getTime())) return '';
    const p = (n) => String(n).padStart(2, '0');
    return p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
  }

  // ---- 检测: 风险 (v1, 只在中号组件显示) ----
  // 每项: {label, text, color}。只写接口真返回的东西, 拿不到就显示“未检测”, 不编分数。
  //   IPPure: 免费接口 my.ippure.com/v1/info 不返回 fraudScore, 有才显示, 没有就“未检测”。
  //   ipapi.is: 匿名接口自 2026-09-01 起不返回 abuser_score (要 key), 有才显示, 没有就“未检测”。
  //   IP2Location.io: 免 key 接口返回 is_proxy 真标志 (免费版没有欺诈分)。
  //   HProxy: 免 key 接口 hproxy.com/api/ip/<IP> 读 is_datacenter (机房/非机房), 绿/黄两档。
  //   ipregistry: tryout key 读 security 真标志 (is_threat / is_abuser / is_vpn / is_proxy / is_tor)。
  // 图标 (v3, 照 mickeu 的做法用 SF Symbol): 风险行用盾牌图标, 绿勾 / 黄叹号 / 红叉 / 灰盾;
  // 本地/节点标题行用 house.fill / network 蓝图标。
  // ip2pre: 中号已查过一次 IP2Location (地点/ASN) 时传进来, 免得 10 分钟内重复调同一个免费接口
  // ippFraud: 中号主数据里已有的 IPPure fraudScore, 传进来就不再重复调 IPPure 接口
  // netcoffee: ip.net.coffee /api/iprisk/<IP> 的结果 (trust_score + abuser_score), 传进来复用
  async function checkRisk(ip, ippFraud, netcoffee) {
    const undetected = { text: '未检测', color: GRAY };
    const out = {
      ippure: { label: 'IPPure', ...undetected },
      ipapi: { label: 'ipapi', ...undetected },
      ip2location: { label: 'IP2Location', ...undetected },
      hproxy: { label: 'HProxy', ...undetected },
      ipregistry: { label: 'ipregistry', ...undetected },
      netcoffee: { label: 'Net.Coffee', ...undetected },
    };
    const jobs = [];
    // IPPure: 读 fraudScore; 中号主数据里已有就直接用, 否则现调接口
    jobs.push((async () => {
      try {
        let risk = (typeof ippFraud === 'number') ? ippFraud : null;
        if (risk === null) {
          const r = await ctx.http.get('https://my.ippure.com/v1/info', httpOpts(4000));
          const d = r ? await r.json() : null;
          risk = d && typeof d.fraudScore === 'number' ? Math.round(d.fraudScore) : null;
        }
        if (risk !== null) {
          if (risk >= 80) out.ippure = { label: 'IPPure', text: '极高 (' + risk + ')', color: RED };
          else if (risk >= 70) out.ippure = { label: 'IPPure', text: '高危 (' + risk + ')', color: '#FF6B00' };
          else if (risk >= 40) out.ippure = { label: 'IPPure', text: '中等 (' + risk + ')', color: YELLOW };
          else out.ippure = { label: 'IPPure', text: '低危 (' + risk + ')', color: GREEN };
        }
      } catch (e) {}
    })());
    // ipapi.is: 读 company.abuser_score (匿名接口已不返回, 要 key; 有就显示)。
    // net.coffee 的 /api/iprisk/ 聚合了 ipapi.is 的数据, 它的 abuser_score 字段就是同一份数据,
    // 所以先用 netcoffee 传进来的 abuser_score, 没有再调 ipapi.is。
    jobs.push((async () => {
      try {
        let ab = null;
        if (netcoffee && netcoffee.abuser_score) ab = netcoffee.abuser_score;
        else {
          const r = await ctx.http.get('https://api.ipapi.is/?q=' + encodeURIComponent(ip), httpOpts(4000));
          const j = r ? await r.json() : null;
          ab = j && j.company && j.company.abuser_score;
        }
        if (ab) {
          const m = String(ab).match(/([0-9.]+)\s*\(([^)]+)\)/);
          if (m) {
            const pct = Math.round(Number(m[1]) * 10000) / 100 + '%';
            const lv = m[2].trim();
            const high = /High/i.test(lv);
            out.ipapi = { label: 'ipapi', text: lv + ' (' + pct + ')', color: high ? '#FF6B00' : /Elevated/i.test(lv) ? YELLOW : GREEN };
          }
        }
      } catch (e) {}
    })());
    // IP2Location.io: 免 key, is_proxy 真标志
    jobs.push((async () => {
      try {
        const r = await ctx.http.get('https://api.ip2location.io/?ip=' + encodeURIComponent(ip), httpOpts(4000));
        const j = r ? await r.json() : null;
        if (j && typeof j.is_proxy === 'boolean') {
          out.ip2location = j.is_proxy
            ? { label: 'IP2Location', text: '代理', color: RED }
            : { label: 'IP2Location', text: '低危', color: GREEN };
        }
      } catch (e) {}
    })());
    // HProxy (v13 替代 Scamalytics: Scamalytics 要注册拿 key, Candy 不要注册):
    // 免 key 免注册, GET https://hproxy.com/api/ip/<IP>, 读 is_datacenter 真标志。
    // 注意它不给欺诈分数, 只有“是不是机房 IP”这一个信号:
    // 机房 IP → “机房” (黄), 非机房 → “低危” (绿)。拿不到就“未检测”。
    // v14 试过借 IPPure 分数加红色“高危”档, v15 拿掉了: IPPure 那行自己已经有
    // 分数和红/橙档了, HProxy 再红一次是重复 (Candy: “ipppure不是已经有了吗”)。
    // (hproxycheck.com 这个域名不存在/打不开, 免 key 的是 hproxy.com。)
    jobs.push((async () => {
      try {
        const r = await ctx.http.get('https://hproxy.com/api/ip/' + encodeURIComponent(ip), httpOpts(8000));
        const j = r ? await r.json() : null;
        if (j && typeof j.is_datacenter === 'boolean') {
          out.hproxy = j.is_datacenter
            ? { label: 'HProxy', text: '机房', color: YELLOW }
            : { label: 'HProxy', text: '低危', color: GREEN };
        }
      } catch (e) {}
    })());
    // ipregistry: tryout key, security 真标志 (v6 手机上 6s 超时显示未检测, 改 8s;
    // 还是失败就用 Net.Coffee 的同类标志兜底 — is_abuser/is_tor/is_vpn/is_proxy 都是真数据,
    // 不是编的, 只是来源换成 Net.Coffee 聚合的)
    jobs.push((async () => {
      try {
        const r = await ctx.http.get('https://api.ipregistry.co/' + encodeURIComponent(ip) + '?key=tryout&fields=security', httpOpts(8000));
        const j = r ? await r.json() : null;
        const s = j && j.security;
        if (s) {
          if (s.is_threat || s.is_abuser || s.is_attacker) out.ipregistry = { label: 'ipregistry', text: '威胁', color: RED };
          else if (s.is_tor) out.ipregistry = { label: 'ipregistry', text: 'Tor', color: RED };
          else if (s.is_proxy || s.is_vpn) out.ipregistry = { label: 'ipregistry', text: s.is_vpn ? 'VPN' : '代理', color: YELLOW };
          else out.ipregistry = { label: 'ipregistry', text: '低危', color: GREEN };
          return;
        }
      } catch (e) {}
      // ipregistry 没拿到, 用 Net.Coffee 的标志兜底
      const nc = netcoffee;
      if (nc && (nc.is_threat || nc.is_abuser || nc.is_attacker)) out.ipregistry = { label: 'ipregistry', text: '威胁', color: RED };
      else if (nc && nc.is_tor) out.ipregistry = { label: 'ipregistry', text: 'Tor', color: RED };
      else if (nc && (nc.is_proxy || nc.is_vpn)) out.ipregistry = { label: 'ipregistry', text: nc.is_vpn ? 'VPN' : '代理', color: YELLOW };
      else if (nc) out.ipregistry = { label: 'ipregistry', text: '低危', color: GREEN };
    })());
    // Net.Coffee (ip.net.coffee/claude): /api/iprisk/<IP> 返回 Claude 信任分 trust_score (0-100, 越高越可信)
    // 和 VPN/代理/Tor/爬虫/滥用标志。站内标准: 70+ 可放心, 50-70 偶有风控, 50 以下高概率触发验证/封禁。
    // netcoffee 已传进来就直接用, 否则现调接口。
    jobs.push((async () => {
      try {
        let nc = netcoffee || null;
        if (!nc) {
          const r = await ctx.http.get('https://ip.net.coffee/api/iprisk/' + encodeURIComponent(ip), httpOpts(6000));
          nc = r ? await r.json() : null;
        }
        const ts = nc && typeof nc.trust_score === 'number' ? Math.round(nc.trust_score) : null;
        if (ts !== null) {
          if (ts >= 70) out.netcoffee = { label: 'Net.Coffee', text: '可信 (' + ts + ')', color: GREEN };
          else if (ts >= 50) out.netcoffee = { label: 'Net.Coffee', text: '一般 (' + ts + ')', color: YELLOW };
          else if (ts >= 30) out.netcoffee = { label: 'Net.Coffee', text: '高危 (' + ts + ')', color: '#FF6B00' };
          else out.netcoffee = { label: 'Net.Coffee', text: '极高 (' + ts + ')', color: RED };
        } else if (nc && (nc.is_tor || nc.is_abuser)) {
          out.netcoffee = { label: 'Net.Coffee', text: nc.is_tor ? 'Tor' : '滥用', color: RED };
        } else if (nc && (nc.is_vpn || nc.is_proxy)) {
          out.netcoffee = { label: 'Net.Coffee', text: nc.is_vpn ? 'VPN' : '代理', color: YELLOW };
        }
      } catch (e) {}
    })());
    await Promise.all(jobs);
    return out;
  }
  // 风险行盾牌图标: 绿=勾盾, 红=叉盾, 灰(未检测)=灰盾, 黄/橙=叹号盾 (照 mickeu 的 sevIcon)
  const ICON_BLUE = { light: '#007AFF', dark: '#0A84FF' };
  function riskIconName(color) {
    if (color === GREEN) return 'checkmark.shield.fill';
    if (color === RED) return 'xmark.shield.fill';
    if (color === GRAY) return 'shield.fill';
    return 'exclamationmark.shield.fill';
  }
  // 椭圆结果 pill (v16): 照昨晚大号 AI/流媒体名字椭圆的绿/黄/红三色。
  // 绿: 浅底 #D9F2E3/字 #1E7A34, 深底 #234A2E/字 #34C759
  // 黄: 浅底 #FEF3C7/字 #B45309, 深底 #4A3A1E/字 #FF9500
  // 红: 浅底 #FADBD8/字 #C62828, 深底 #4A2320/字 #FF3B30
  // 灰(未检测): 浅底 #E5E5EA/字 #666666, 深底 #3A3A40/字 #AAAAAA
  // 橙 #FF6B00 (IPPure 高危 / Net.Coffee 高危) 并到黄椭圆 (昨晚只有绿黄红三色)
  function ovalColors(color) {
    if (color === GREEN) return { bg: { light: '#D9F2E3', dark: '#234A2E' }, fg: { light: '#1E7A34', dark: '#34C759' } };
    if (color === RED) return { bg: { light: '#FADBD8', dark: '#4A2320' }, fg: { light: '#C62828', dark: '#FF3B30' } };
    if (color === GRAY) return { bg: { light: '#E5E5EA', dark: '#3A3A40' }, fg: { light: '#666666', dark: '#AAAAAA' } };
    return { bg: { light: '#FEF3C7', dark: '#4A3A1E' }, fg: { light: '#B45309', dark: '#FF9500' } };
  }
  // 大椭圆方框底色 (v17 顶部卡片) 和 IP 椭圆 pill 底色 (v17 下面四行):
  // 都是中性灰, 在透明 widget 底上看得见; 里面文字仍用默认黑/白
  const TOPBOX_BG = { light: '#F2F2F7', dark: '#1C1C1E' };
  const IPPILL_BG = { light: '#E5E5EA', dark: '#2C2C2E' };
  // 一行风险检测: 盾牌图标 + 名字 …… 结果(椭圆 pill, v16 改: 原来是纯色文字)
  function riskRow(r) {
    const o = ovalColors(r.color);
    return {
      type: 'stack', direction: 'row', alignItems: 'center', gap: 4,
      children: [
        { type: 'image', src: 'sf-symbol:' + riskIconName(r.color), color: r.color, width: 11, height: 11 },
        txt(r.label, 11, 'semibold', undefined, { maxLines: 1, minScale: 0.8 }),
        spacer(),
        {
          type: 'stack', direction: 'row', alignItems: 'center',
          backgroundColor: o.bg, borderRadius: 'auto', padding: [1, 5],
          children: [txt(r.text, 10, 'semibold', o.fg, { maxLines: 1, minScale: 0.7 })],
        },
      ],
    };
  }

  // ---- 取数 ----
  // 主数据源 IPPure (my.ippure.com/v1/info, 走代理一次拿到
  // 节点 IP + 国家/城市 + ASN/运营商 + 原生住宅/商业机房 + fraudScore)。
  // 缓存 key ip-health-medium。
  let report = null, risk = null, fromCache = false;
  // 中号显示的 IP: 左边本地 (直连), 右边节点 (走代理)
  let localV4 = null, localV6 = null, nodeV4 = null, nodeV6 = null;
  // IPPure 的 fraudScore (中号主数据, 同时是 IPPure 风险项的分数); 大号不用
  let ippFraud = null;
  // 本地 IP 直连测 (v8 改: 用网页版“浏览器与出口-国内”那两个源, Candy 说很准;
  // v7 的 bug: 备用服务 api.ip.sb/ifconfig.me 在 IPv6 连接下会回 IPv6, 结果 IPv4 行显示了
  // “2408::bb82”。现在按要的地址族校验: IPv4 只收不含 : 的, IPv6 只收含 : 的)。
  // 国内源: IPIP.net https://myip.ipip.net/json (读 data.ip) 和 Cloudflare 中国网络
  // https://www.qualcomm.cn/cdn-cgi/trace (读 ip= 行); 再备用 ipify / ip.sb / ifconfig.me。
  function parseTraceIp(t) {
    const m = t && t.match(/^ip=(.+)$/m);
    return m ? m[1].trim() : null;
  }
  const ipTxt = async (u, direct) => {
    const isV6 = u.includes('api64') || u.includes('api6');
    const okFamily = (s) => s && (isV6 ? s.includes(':') : !s.includes(':'));
    const tryUrl = async (url, parse) => {
      try {
        const o = { timeout: 8000, headers: { 'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15' } };
        if (direct) o.policy = 'DIRECT'; else if (policy) o.policy = policy;
        const r = await ctx.http.get(url, o);
        const t = r ? (await r.text() || '').trim() : '';
        if (!t) return null;
        let ip = null;
        if (parse === 'ipip') { try { const j = JSON.parse(t); ip = j && j.data && j.data.ip; } catch (e) { ip = null; } }
        else if (parse === 'trace') { ip = parseTraceIp(t); }
        else { ip = t.split(/\s/)[0]; }
        return ip && okFamily(ip) && /[0-9a-fA-F:.]+/.test(ip) ? ip : null;
      } catch (e) { return null; }
    };
    if (direct) {
      // 先试网页版的两个国内源, 再试通用服务
      const order = isV6
        ? [['https://www.qualcomm.cn/cdn-cgi/trace', 'trace'], ['https://myip.ipip.net/json', 'ipip'], ['https://api64.ipify.org', 'plain'], ['https://api6.ipify.org', 'plain'], ['https://api64.ip.sb/ip', 'plain'], ['https://ifconfig.me/ip', 'plain']]
        : [['https://myip.ipip.net/json', 'ipip'], ['https://www.qualcomm.cn/cdn-cgi/trace', 'trace'], ['https://api.ipify.org', 'plain'], ['https://api.ip.sb/ip', 'plain'], ['https://ifconfig.me/ip', 'plain']];
      for (const [url, parse] of order) {
        const ip = await tryUrl(url, parse);
        if (ip) return ip;
      }
      return null;
    }
    // 节点 IPv6 (走代理): 依次试多个服务, 只收含 : 的 (v8 前只调 api64.ipify.org 一次,
    // 代理出口没 IPv6 或这个服务慢就直接显示“无 IPv6”; 现在换服务重试, 有 IPv6 就能显示出来)
    if (isV6) {
      for (const url of ['https://api64.ipify.org', 'https://api6.ipify.org', 'https://api64.ip.sb/ip', 'https://ifconfig.me/ip']) {
        const ip = await tryUrl(url, 'plain');
        if (ip) return ip;
      }
      return null;
    }
    return await tryUrl(u, 'plain');
  };
  try {
    // ---- 中号: IPPure 主数据 + 本地/节点 IP + 风险 6 项; 不测 AI/流媒体 ----
    const [ipp, lv4, lv6, nv6] = await Promise.all([
      (async () => {
        const r = await ctx.http.get('https://my.ippure.com/v1/info', httpOpts(8000));
        if (!r || r.status < 200 || r.status >= 300) throw new Error('IPPure HTTP ' + (r && r.status));
        const d = await r.json();
        if (!d || !d.ip) throw new Error('IPPure 为空');
        return d;
      })(),
      ipTxt('https://api.ipify.org', true),
      ipTxt('https://api64.ipify.org', true),
      ipTxt('https://api64.ipify.org', false),
    ]);
    // Net.Coffee /api/iprisk/<节点IP>: 先拿 (trust_score + abuser_score), 供风险项复用
    // (先拿再传给 checkRisk, 避免 ipapi 项和 Net.Coffee 项里各调一次、还可能抢跑)
    let netcoffee = null;
    try {
      const r = await ctx.http.get('https://ip.net.coffee/api/iprisk/' + encodeURIComponent(ipp.ip), httpOpts(6000));
      netcoffee = r ? await r.json() : null;
    } catch (e) { netcoffee = null; }
    localV4 = lv4;
    // api64 没 IPv6 时会回 IPv4, 只有带 : 的才是真 IPv6
    localV6 = lv6 && lv6.includes(':') ? lv6 : null;
    const ippIsV6 = ipp.ip.includes(':');
    nodeV4 = ippIsV6 ? null : ipp.ip;
    nodeV6 = ippIsV6 ? ipp.ip : (nv6 && nv6.includes(':') ? nv6 : null);
    ippFraud = (typeof ipp.fraudScore === 'number') ? Math.round(ipp.fraudScore) : null;
    // 归一化成报告同形的对象, 供下面共用显示变量 (health/network/categories 为空, 中号不用)
    report = {
      ip: ipp.ip,
      asn: ipp.asn || null,
      org: ipp.asOrganization || ipp.isp || '',
      location: { country: ipp.countryCode || '', city: ipp.city || '' },
      native: { verdict: ipp.isResidential === true ? 'native' : (ipp.isResidential === false ? 'hosting' : 'unknown') },
      type: { verdict: ipp.isResidential === true ? 'residential' : (ipp.isResidential === false ? 'hosting' : 'unknown') },
      health: null, network: null, categories: [],
      generatedAt: now.toISOString(),
    };
    // 风险 6 项: IPPure 用主数据里的 fraudScore (不再重复调), Net.Coffee 用刚拿到的 trust_score,
    // ipapi 的 abuser_score 也复用 Net.Coffee 的 (ipapi.is 匿名接口不给了), 其余 3 项照常调接口
    risk = await checkRisk(ipp.ip, ippFraud, netcoffee);
    try { ctx.storage.setJSON('ip-health-medium', { at: now.toISOString(), report, risk, ippFraud, netcoffee, ips: { localV4, localV6, nodeV4, nodeV6 } }); } catch (e) {}
  } catch (e) {
    try {
      const last = ctx.storage.getJSON('ip-health-medium');
      if (last && last.report) {
        report = last.report; risk = last.risk || null;
        ippFraud = (typeof last.ippFraud === 'number') ? last.ippFraud : null;
        const ips = last.ips || {};
        localV4 = ips.localV4 || null; localV6 = ips.localV6 || null; nodeV4 = ips.nodeV4 || null; nodeV6 = ips.nodeV6 || null;
        fromCache = true;
      }
    } catch (e2) {}
    if (!report) {
      return {
        type: 'widget', padding: 16, gap: 6, refreshAfter,
        children: [
          row([{ type: 'image', src: 'sf-symbol:exclamationmark.triangle.fill', width: 16, height: 16, color: '#FF9500' },
            txt('加载失败', 15, 'semibold')]),
          txt(String((e && e.message) || e).slice(0, 60), 12, 'regular', GRAY),
        ],
      };
    }
  }

  const loc = report.location || {};
  const cc = loc.country || '';
  const city = loc.city || '';
  const place = (COUNTRY[cc] || cc || '未知地区') + (city ? ' · ' + city : '');
  const ipShown = mask(report.ip);
  const asn = report.asn ? 'AS' + report.asn : '';
  const org = (report.org || '').split(' - ')[0];
  const typeLabel = TYPE_LABEL[(report.type && report.type.verdict) || 'unknown'] || '未知类型';
  const nativeLabel = NATIVE_LABEL[(report.native && report.native.verdict) || 'unknown'] || '';
  const humanPct = report.network && typeof report.network.humanPct === 'number' ? report.network.humanPct + '%' : null;
  const fetchedAt = report.generatedAt || now.toISOString();

  // 中号右上角: 更新时间 + 版本号 (v4 改: 原来是 date 元素显示“21秒”这种相对时间, 改成和大号一样的静态文字)
  const placeRow = row([
    txt(flag(cc) + ' ' + place, 15, 'semibold', undefined, { flex: 1, maxLines: 1, minScale: 0.8 }),
    txt('更新 ' + fmtUpdate(fetchedAt) + (fromCache ? ' · 缓存' : '') + ' · v17', 10, 'regular', '#888888'),
  ]);

  // 风险检测两列排 (左 3 项, 右 3 项), 每行盾牌图标 + 名字 …… 结果
  // risk 为空 (比如旧缓存里没有) 时 6 项都显示“未检测”, 不编分数
  const riskRows = (risk || {
    ippure: { label: 'IPPure', text: '未检测', color: GRAY },
    ipapi: { label: 'ipapi', text: '未检测', color: GRAY },
    ip2location: { label: 'IP2Location', text: '未检测', color: GRAY },
    hproxy: { label: 'HProxy', text: '未检测', color: GRAY },
    ipregistry: { label: 'ipregistry', text: '未检测', color: GRAY },
    netcoffee: { label: 'Net.Coffee', text: '未检测', color: GRAY },
  });
  const riskList = [riskRows.ippure, riskRows.ipapi, riskRows.ip2location, riskRows.hproxy, riskRows.ipregistry, riskRows.netcoffee];
  // ---- 主屏幕中 (v6): 地点行 + IP/风险徽章 + 本地/节点 IP + 风险检测 6 项 + 底部 ----
  // v6 改版: 风险加第 6 项 Net.Coffee (ip.net.coffee/claude, Claude 信任分 trust_score);
  // ipapi 的 abuser_score 复用 Net.Coffee 的 (ipapi.is 匿名接口不给了);
  // 主数据源 IPPure; AI/流媒体计数从中号拿掉;
  // 本地/节点 IP 每行前面一个 v4/v6 图标, 不再显示“本地/节点”文字;
  // 右上角徽章改成 6 项风险里最严重的一项 (不用 ipx 分数)。
  // 中号信息行只拼非空项 (IPPure 没给人类流量, 原生为空时不留双分隔符)
  const infoParts = [];
  if (asn) infoParts.push(asn);
  if (org) infoParts.push(org);
  if (nativeLabel) infoParts.push(nativeLabel);
  if (typeLabel && typeLabel !== '未知类型') infoParts.push(typeLabel);
  if (humanPct) infoParts.push('人类 ' + humanPct);
  const infoLine = infoParts.join(' · ');
  // 6 项风险里最严重的一项 (绿 0 < 黄 1 < 橙 2 < 红 3, 未检测 -1 不参与)
  function worstRisk(r) {
    const items = r ? [r.ippure, r.ipapi, r.ip2location, r.hproxy, r.ipregistry, r.netcoffee] : [];
    let best = { text: '未检测', color: GRAY, sev: -1 };
    for (const it of items) {
      if (!it) continue;
      let sev = -1;
      if (it.color === GREEN) sev = 0;
      else if (it.color === YELLOW) sev = 1;
      else if (it.color === '#FF6B00') sev = 2;
      else if (it.color === RED) sev = 3;
      if (sev > best.sev) best = { text: it.text, color: it.color, sev };
    }
    return best;
  }
  const worst = worstRisk(risk);
  // 右上角徽章 (v17 改: 和下面风险结果一样用椭圆配色, 不再是实色底白字)
  const worstOval = ovalColors(worst.color);
  const riskPill = {
    type: 'stack', direction: 'row', alignItems: 'center',
    backgroundColor: worstOval.bg, borderRadius: 'auto', padding: [2, 7],
    children: [txt(worst.text, 11, 'bold', worstOval.fg)],
  };
  // IP 地址行 (v17 改: 每行包一个灰底椭圆 pill, 图标 + IP; 不再用末尾 spacer
  // 撑满列宽, pill 按内容宽, 列里贴左。v7 的 spacer 是为了解决没 pill 时行被居中,
  // 现在 pill 本身就是内容, 列 alignItems start 会贴左。)
  function ipRow(v, isV6, emptyText) {
    return {
      type: 'stack', direction: 'row', alignItems: 'center', gap: 4,
      backgroundColor: IPPILL_BG, borderRadius: 'auto', padding: [2, 7],
      children: [
        { type: 'image', src: 'sf-symbol:' + (isV6 ? '6.circle.fill' : '4.circle.fill'), color: ICON_BLUE, width: 10, height: 10 },
        txt(v ? mask(v) : (emptyText || '—'), 10, 'regular', v ? undefined : GRAY, { maxLines: 1, minScale: 0.6 }),
      ],
    };
  }
  // 上面“美国 · IP · AS”装进一个大的椭圆形方框 (v17): 地点行 + IP/信息行
  // (含右边机房徽章) 一起包进灰底圆角卡片, 圆角 14
  const topBox = {
    type: 'stack', direction: 'column', alignItems: 'stretch', gap: 2,
    backgroundColor: TOPBOX_BG, borderRadius: 14, padding: [6, 10],
    children: [
      placeRow,
      {
        type: 'stack', direction: 'row', alignItems: 'start', gap: 12,
        children: [
          // IP 和信息行各包一层 row + 末尾 spacer, 撑满列宽贴左 (v12 修:
          // 直接放 col 里的 txt 会被 Egern 在列里居中, 看着比地点行和下面 IP 行缩进;
          // 和 v7 修 ipRow 一个道理)
          Object.assign(col([
            row([txt(ipShown, 17, 'bold', undefined, { maxLines: 1, minScale: 0.7 }), spacer()]),
            row([txt(infoLine, 10, 'regular', GRAY, { maxLines: 1, minScale: 0.7 }), spacer()]),
          ], 1), { flex: 1 }),
          row([spacer(), riskPill]),
        ],
      },
    ],
  };
  const mediumKids = [
    topBox,
    {
      type: 'stack', direction: 'row', alignItems: 'start', gap: 12,
      children: [
        Object.assign(col([
          ipRow(localV4, false, '—'),
          ipRow(localV6, true, '无 IPv6'),
        ], 1), { flex: 1 }),
        Object.assign(col([
          ipRow(nodeV4, false, '—'),
          ipRow(nodeV6, true, '无 IPv6'),
        ], 1), { flex: 1 }),
      ],
    },
    row([txt('风险检测', 11, 'semibold', GRAY)]),
    {
      type: 'stack', direction: 'row', alignItems: 'start', gap: 12,
      children: [
        Object.assign(col(riskList.slice(0, 3).map(riskRow), 1), { flex: 1 }),
        Object.assign(col(riskList.slice(3).map(riskRow), 1), { flex: 1 }),
      ],
    },
  ];
  // 中组件专用: 不管加到哪个尺寸, 都显示中号布局
  // v16: 边框取消 — 底色透明 (#00000000, 8 位 hex 透明), 不再是深灰卡片
  return { type: 'widget', padding: 10, gap: 2, refreshAfter, backgroundColor: '#00000000', children: mediumKids };
}

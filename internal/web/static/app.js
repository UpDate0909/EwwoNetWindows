// EwwoNet Web Dashboard Controller v2.10.266 (Ewwo)
const COUNTRY_NAMES_RU = {
  'DE': 'Германия', 'NL': 'Нидерланды', 'FR': 'Франция', 'SE': 'Швеция',
  'US': 'США', 'GB': 'Великобритания', 'UK': 'Великобритания', 'AT': 'Австрия',
  'PL': 'Польша', 'JP': 'Япония', 'FI': 'Финляндия',
  'AD': 'Андорра', 'AE': 'ОАЭ', 'AF': 'Афганистан', 'AG': 'Антигуа и Барбуда',
  'AI': 'Ангилья', 'AL': 'Албания', 'AM': 'Армения', 'AO': 'Ангола',
  'AQ': 'Антарктида', 'AR': 'Аргентина', 'AS': 'Американское Самоа', 'AU': 'Австралия',
  'AW': 'Аруба', 'AX': 'Аландские острова', 'AZ': 'Азербайджан', 'BA': 'Босния и Герцеговина',
  'BB': 'Барбадос', 'BD': 'Бангладеш', 'BE': 'Бельгия', 'BF': 'Буркина-Фасо',
  'BG': 'Болгария', 'BH': 'Бахрейн', 'BI': 'Бурунди', 'BJ': 'Бенин',
  'BL': 'Сен-Бартелеми', 'BM': 'Бермуды', 'BN': 'Бруней', 'BO': 'Боливия',
  'BQ': 'Бонэйр, Синт-Эстатиус и Саба', 'BR': 'Бразилия', 'BS': 'Багамы', 'BT': 'Бутан',
  'BV': 'Остров Буве', 'BW': 'Ботсвана', 'BZ': 'Белиз', 'CA': 'Канада',
  'CC': 'Кокосовые острова', 'CD': 'ДР Конго', 'CF': 'ЦАР', 'CG': 'Республика Конго',
  'CH': 'Швейцария', 'CI': 'Кот-д’Ивуар', 'CK': 'Острова Кука', 'CL': 'Чили',
  'CM': 'Камерун', 'CO': 'Колумбия', 'CR': 'Коста-Рика', 'CU': 'Куба',
  'CV': 'Кабо-Верде', 'CW': 'Кюрасао', 'CX': 'Остров Рождества', 'CY': 'Кипр',
  'CZ': 'Чехия', 'DJ': 'Джибути', 'DK': 'Дания', 'DM': 'Доминика',
  'DO': 'Доминикана', 'DZ': 'Алжир', 'EC': 'Эквадор', 'EE': 'Эстония',
  'EG': 'Египет', 'EH': 'Западная Сахара', 'ER': 'Эритрея', 'ES': 'Испания',
  'ET': 'Эфиопия', 'FJ': 'Фиджи', 'FK': 'Фолклендские острова', 'FM': 'Микронезия',
  'FO': 'Фарерские острова', 'GA': 'Габон', 'GD': 'Гренада', 'GE': 'Грузия',
  'GF': 'Французская Гвиана', 'GG': 'Гернси', 'GH': 'Гана', 'GI': 'Гибралтар',
  'GL': 'Гренландия', 'GM': 'Гамбия', 'GN': 'Гвинея', 'GP': 'Гваделупа',
  'GQ': 'Экваториальная Гвинея', 'GR': 'Греция', 'GS': 'Южная Георгия и Южные Сандвичевы острова',
  'GT': 'Гватемала', 'GU': 'Гуам', 'GW': 'Гвинея-Бисау', 'GY': 'Гайана',
  'HK': 'Гонконг', 'HM': 'Острова Херд и Макдональд', 'HN': 'Гондурас', 'HR': 'Хорватия',
  'HT': 'Гаити', 'HU': 'Венгрия', 'ID': 'Индонезия', 'IE': 'Ирландия',
  'IL': 'Израиль', 'IM': 'Остров Мэн', 'IN': 'Индия', 'IO': 'Британская территория в Индийском океане',
  'IQ': 'Ирак', 'IS': 'Исландия', 'IT': 'Италия', 'JE': 'Джёрси',
  'JM': 'Ямайка', 'JO': 'Иордания', 'KE': 'Кения', 'KG': 'Кыргызстан',
  'KH': 'Камбоджа', 'KI': 'Кирибати', 'KM': 'Коморы', 'KN': 'Сент-Китс и Невис',
  'KR': 'Южная Корея', 'KW': 'Кувейт', 'KY': 'Каймановы острова', 'KZ': 'Казахстан',
  'LA': 'Лаос', 'LB': 'Ливан', 'LC': 'Сент-Люсия', 'LI': 'Лихтенштейн',
  'LK': 'Шри-Ланка', 'LR': 'Либерия', 'LS': 'Лесото', 'LT': 'Литва',
  'LU': 'Люксембург', 'LV': 'Латвия', 'LY': 'Ливия', 'MA': 'Марокко',
  'MC': 'Монако', 'MD': 'Молдова', 'ME': 'Черногория', 'MF': 'Сен-Мартен',
  'MG': 'Мадагаскар', 'MH': 'Маршалловы Острова', 'MK': 'Северная Македония', 'ML': 'Мали',
  'MM': 'Мьянма', 'MN': 'Монголия', 'MO': 'Макао', 'MP': 'Северные Марианские острова',
  'MQ': 'Мартиника', 'MR': 'Мавритания', 'MS': 'Монтсеррат', 'MT': 'Мальта',
  'MU': 'Маврикий', 'MV': 'Мальдивы', 'MW': 'Малави', 'MX': 'Мексика',
  'MY': 'Малайзия', 'MZ': 'Мозамбик', 'NA': 'Намибия', 'NC': 'Новая Каледония',
  'NE': 'Нигер', 'NF': 'Остров Норфолк', 'NG': 'Нигерия', 'NI': 'Никарагуа',
  'NO': 'Норвегия', 'NP': 'Непал', 'NR': 'Науру', 'NU': 'Ниуэ',
  'NZ': 'Новая Зеландия', 'OM': 'Оман', 'PA': 'Панама', 'PE': 'Перу',
  'PF': 'Французская Полинезия', 'PG': 'Папуа — Новая Гвинея', 'PH': 'Филиппины', 'PK': 'Пакистан',
  'PM': 'Сен-Пьер и Микелон', 'PN': 'Питкэрн', 'PR': 'Пуэрто-Рико', 'PS': 'Палестина',
  'PT': 'Португалия', 'PW': 'Палау', 'PY': 'Парагвай', 'QA': 'Катар',
  'RE': 'Реюньон', 'RO': 'Румыния', 'RS': 'Сербия', 'RW': 'Руанда',
  'SA': 'Саудовская Аравия', 'SB': 'Соломоновы Острова', 'SC': 'Сейшелы', 'SD': 'Судан',
  'SG': 'Сингапур', 'SH': 'Остров Святой Елены', 'SI': 'Словения', 'SJ': 'Шпицберген и Ян-Майен',
  'SK': 'Словакия', 'SL': 'Сьерра-Леоне', 'SM': 'Сан-Марино', 'SN': 'Сенегал',
  'SO': 'Сомали', 'SR': 'Суринам', 'SS': 'Южный Судан', 'ST': 'Сан-Томе и Принсипи',
  'SV': 'Сальвадор', 'SX': 'Синт-Мартен', 'SY': 'Сирия', 'SZ': 'Эсватини',
  'TC': 'Тёркс и Кайкос', 'TD': 'Чад', 'TF': 'Французские Южные и Антарктические территории',
  'TG': 'Того', 'TH': 'Таиланд', 'TJ': 'Таджикистан', 'TK': 'Токелау',
  'TL': 'Восточный Тимор', 'TM': 'Туркменистан', 'TN': 'Тунис', 'TO': 'Тонга',
  'TR': 'Турция', 'TT': 'Тринидад и Тобаго', 'TV': 'Тувалу', 'TW': 'Тайвань',
  'TZ': 'Танзания', 'UA': 'Украина', 'UG': 'Уганда', 'UM': 'США (острова)',
  'UY': 'Уругвай', 'UZ': 'Узбекистан', 'VA': 'Ватикан', 'VC': 'Сент-Винсент и Гренадины',
  'VE': 'Венесуэла', 'VG': 'Британские Виргинские острова', 'VI': 'Американские Виргинские острова',
  'VN': 'Вьетнам', 'VU': 'Вануату', 'WF': 'Уоллис и Футуна', 'WS': 'Самоа',
  'XK': 'Косово', 'YE': 'Йемен', 'YT': 'Майотта', 'ZA': 'ЮАР',
  'ZM': 'Замбия', 'ZW': 'Зимбабве', 'EU': 'Европа', 'AP': 'Азиатско-Тихоокеанский регион',
  'RU': 'Россия', 'BY': 'Беларусь', 'CN': 'Китай', 'IR': 'Иран', 'KP': 'КНДР'
};

function resolveCountryNameRU(rawName, rawCode) {
  const name = String(rawName || '').trim();
  if (name && !/^[A-Za-z]{2}$/.test(name)) {
    return name;
  }
  const code = String(rawCode || '').trim().toUpperCase();
  if (code && COUNTRY_NAMES_RU[code]) {
    return COUNTRY_NAMES_RU[code];
  }
  return code ? 'Зарубежный узел' : 'Неизвестно';
}




function setLed(id, on) {



  const el = document.getElementById(id);



  if (!el) return;



  const dot = el.querySelector('.led-dot');



  const txt = el.querySelector('.led-text');



  if (on) {



    el.classList.add('active');



    if (txt) txt.textContent = 'ВКЛ';



  } else {



    el.classList.remove('active');



    if (txt) txt.textContent = 'ВЫКЛ';



  }



}



// EwwoNet Pro v2.10.266 — Dynamic Cybernetic Interface







let currentConfig = {};



let topCountries = [];



let activeTab = 'tab-home';



let lastLogCount = 0;

let lastSyncedSmartDnsUrl = null;
let lastTakeoverToggleAt = 0;







// Enforce 9:16 portrait window proportions strictly <= 25% screen area



function enforce916WindowSize() {



  try {



    const screenW = window.screen.availWidth || window.screen.width || 1920;



    const screenH = window.screen.availHeight || window.screen.height || 1080;



    const maxArea = screenW * screenH * 0.25;



    let targetW = Math.round(Math.sqrt(maxArea * 9.0 / 16.0));



    let targetH = Math.round(targetW * 16.0 / 9.0);







    if (targetH > screenH - 50) {



      targetH = screenH - 50;



      targetW = Math.round(targetH * 9.0 / 16.0);



    }



    if (targetW > 430) {



      targetW = 430;



      targetH = 764; // Exact 430:764 ~ 9:16



    }



    if (targetW < 380) targetW = 380;



    if (targetH < 675) targetH = 675;







    const posX = Math.max(10, screenW - targetW - 20);



    const posY = Math.max(10, screenH - targetH - 20);







    if (Math.abs(window.outerWidth - targetW) > 20 || Math.abs(window.outerHeight - targetH) > 20) {



      window.resizeTo(targetW, targetH);



      window.moveTo(posX, posY);



    }



  } catch (e) { }



}







window.addEventListener('load', enforce916WindowSize);







document.addEventListener('DOMContentLoaded', () => {



  enforce916WindowSize();



  refreshStatus();



  refreshTopCountries();



  refreshDirectApps();



  refreshLogs();



  setupDragAndDrop();



  checkEgressIP(false);

  loadDnsHealth();







  // Polling intervals



  setInterval(refreshStatus, 2000);



  setInterval(refreshLogs, 2500);

  setInterval(refreshTelemetry, 2000);



});







// Tab Switcher



function switchTab(tabId) {



  activeTab = tabId;



  document.querySelectorAll('.tab-pane').forEach(el => el.classList.remove('active'));



  document.querySelectorAll('.nav-tab').forEach(el => el.classList.remove('active'));







  const targetPane = document.getElementById(tabId);



  if (targetPane) targetPane.classList.add('active');







  const activeBtn = Array.from(document.querySelectorAll('.nav-tab')).find(b => 



    b.getAttribute('onclick') && b.getAttribute('onclick').includes(tabId)



  );



  if (activeBtn) activeBtn.classList.add('active');



  document.querySelectorAll(`.nav-tab[data-tab="${tabId}"]`).forEach(b => b.classList.add('active'));







  if (tabId === 'tab-countries') {



    refreshTopCountries();



  } else if (tabId === 'tab-telemetry') {



    refreshTelemetry(true);



  } else if (tabId === 'tab-direct') {



    refreshDirectApps();



  } else if (tabId === 'tab-logs') {



    refreshLogs(true);



  } else if (tabId === 'tab-sources') {



    loadCustomProxies();



    loadSources();



  }



}







// Interactive Knowledge Base Accordion Toggle



function toggleAccordion(item) {



  if (!item) return;



  item.classList.toggle('open');



}











// 1. Refresh System Status



let statusFetchSeq = 0;
async function refreshStatus() {
  const seq = ++statusFetchSeq;
  try {
    const res = await fetch('/api/status');
    const data = await res.json();
    if (seq === statusFetchSeq) {
      updateUI(data);
    }
  } catch (err) {
    console.warn('Status poll error:', err);
  }
}

function updateUI(data) {
  if (!data || typeof data !== 'object') return;
  currentConfig = data;

  renderCountryChips(data.priority_countries || []);

  // Quantum Reactor Button
  const btnCore = document.getElementById('btnQuantumPower');
  const lblState = document.getElementById('lblCoreState');
  const lblBtn = document.getElementById('lblCoreBtn');
  const badgeStatus = document.getElementById('badgeGlobalStatus');
  const txtStatus = document.getElementById('txtGlobalStatus');
  const lblDesc = document.getElementById('lblReactorDesc');
  const huntingPool = Boolean(data.is_background_hunting || data.is_scanning);

  if (badgeStatus) {
    if (data.master_enabled) {
      if (!data.warmup_done) {
        badgeStatus.className = 'status-pill-btn connecting';
        if (txtStatus) txtStatus.textContent = 'Идёт настройка...';
      } else {
        badgeStatus.className = 'status-pill-btn active';
        if (txtStatus) {
          txtStatus.textContent = huntingPool
            ? 'Система работает (добор пула...)'
            : 'Система работает';
        }
      }
    } else {
      badgeStatus.className = 'status-pill-btn inactive';
      if (txtStatus) txtStatus.textContent = 'Система остановлена';
    }
  }

  if (btnCore) {
    if (data.master_enabled) {
      if (!data.warmup_done) {
        btnCore.classList.remove('active');
        btnCore.classList.add('connecting');
        if (lblState) lblState.textContent = 'ИДЁТ НАСТРОЙКА...';
        if (lblBtn) lblBtn.textContent = 'ОТКЛЮЧИТЬ';
        if (lblDesc) lblDesc.textContent = 'Калибровка шлюзов и проверка отклика...';
      } else {
        btnCore.classList.remove('connecting');
        btnCore.classList.add('active');
        if (lblState) lblState.textContent = 'АКТИВНО : РАБОТАЕТ';
        if (lblBtn) lblBtn.textContent = 'ОТКЛЮЧИТЬ';
        if (lblDesc) {
          lblDesc.textContent = huntingPool
            ? 'Сквозное шифрование • Фоновый добор пула'
            : 'Сквозное шифрование • Автономное ускорение';
        }
      }
    } else {
      btnCore.classList.remove('active');
      btnCore.classList.remove('connecting');
      if (lblState) lblState.textContent = 'ГОТОВ К РАБОТЕ';
      if (lblBtn) lblBtn.textContent = 'ПОДКЛЮЧИТЬ';
      if (lblDesc) lblDesc.textContent = 'Система остановлена • Прямое соединение';
    }
  }

    const homeMasterBadge = document.getElementById('homeMasterBadge');
    if (homeMasterBadge) {
      if (data.master_enabled) {
        if (!data.warmup_done) {
          homeMasterBadge.textContent = 'НАСТРОЙКА...';
          homeMasterBadge.className = 'badge-mini';
          homeMasterBadge.style.cssText = 'background: rgba(245, 158, 11, 0.16); color: #f59e0b; border: 1px solid rgba(245, 158, 11, 0.35);';
        } else {
          homeMasterBadge.textContent = 'ЗАЩИТА АКТИВНА';
          homeMasterBadge.className = 'badge-mini active';
          homeMasterBadge.style.cssText = 'background: rgba(16, 185, 129, 0.15); color: #10b981; border: 1px solid rgba(16, 185, 129, 0.3);';
        }
      } else {
        homeMasterBadge.textContent = 'ОТКЛЮЧЕНО';
        homeMasterBadge.className = 'badge-mini inactive';
        homeMasterBadge.style.cssText = 'background: rgba(239, 68, 68, 0.15); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.35);';
      }
    }

    const homeTeleHealedBadge = document.getElementById('homeTeleHealedBadge');
    if (homeTeleHealedBadge) {
      if (data.smart_auto_detect !== false) {
        homeTeleHealedBadge.textContent = 'САМОИСЦЕЛЕНИЕ: ВКЛ';
        homeTeleHealedBadge.style.cssText = 'background: rgba(56, 189, 248, 0.15); color: #38bdf8; border: 1px solid rgba(56, 189, 248, 0.3);';
      } else {
        homeTeleHealedBadge.textContent = 'САМОИСЦЕЛЕНИЕ: ВЫКЛ';
        homeTeleHealedBadge.style.cssText = 'background: rgba(148, 163, 184, 0.14); color: #94a3b8; border: 1px solid rgba(148, 163, 184, 0.25);';
      }
    }

    // Routing Matrix live buttons sync
    const syncRoutePill = (id, on, onText, offText, onClass) => {
      const el = document.getElementById(id);
      if (!el) return;
      el.className = 'pill-btn ' + (on ? onClass : 'inactive');
      el.textContent = on ? onText : offText;
    };
    syncRoutePill('btnRouteBrowsers', Boolean(data.proxy_browsers), 'Прокси: ВКЛ', 'Прямой', 'active');
    syncRoutePill('btnRouteAI', Boolean(data.ai_routing), 'Зарубежный шлюз', 'Выкл', 'active-emerald');
    syncRoutePill('btnRouteTun', Boolean(data.tun_mode), 'TUN: ВКЛ', 'TUN: ВЫКЛ', 'active-emerald');
    const ytMediaRoute = typeof data.youtube_media_route === 'string' ? data.youtube_media_route.trim() : '';
    const ytSpeedMbps = Number(data.youtube_speed_mbps ?? 0);
    const ytSpeedPart = ytSpeedMbps > 0 ? ` (${ytSpeedMbps.toFixed(1)} Мбит/с)` : '';
    const btnRouteYouTube = document.getElementById('btnRouteYouTube');
    if (ytMediaRoute === 'overseas_fast') {
      if (btnRouteYouTube) {
        btnRouteYouTube.className = 'pill-btn active-emerald';
        btnRouteYouTube.textContent = `4K Через быстрый шлюз${ytSpeedPart}`;
        btnRouteYouTube.title = data.youtube_strategy
          ? `YouTube 4K через быстрый зарубежный шлюз (${data.youtube_strategy})`
          : 'YouTube 4K переключён на быстрый зарубежный шлюз (≥15 Мбит/с)';
      }
    } else {
      syncRoutePill('btnRouteYouTube', Boolean(data.youtube_desync), 'Desync: ВКЛ', 'Выкл', 'active-cyan');
      if (btnRouteYouTube) {
        btnRouteYouTube.title = ytSpeedMbps > 0
          ? `YouTube: ${ytSpeedMbps.toFixed(1)} Мбит/с`
          : '';
      }
    }
    if (data.overseas_enabled && ytMediaRoute === 'overseas_fast') {
      const btnRouteDiscord = document.getElementById('btnRouteDiscord');
      if (btnRouteDiscord) {
        btnRouteDiscord.className = 'pill-btn active-emerald';
        btnRouteDiscord.textContent = 'Через зарубежный шлюз';
        btnRouteDiscord.title = 'Весь зарубежный трафик Discord скрывает реальный IP через зарубежный шлюз';
      }
    } else {
      syncRoutePill('btnRouteDiscord', Boolean(data.discord_desync), 'Desync: ВКЛ', 'Выкл', 'active-cyan');
    }

    // Overseas Tunnel elements
    const chkOverseas = document.getElementById('chkOverseas');
    if (chkOverseas) chkOverseas.checked = data.overseas_enabled;

    const lblActive = document.getElementById('lblActiveNode');
    if (lblActive) {
      const cCode = (data.active_country || '').toUpperCase();
      if (cCode) {
        const cName = resolveCountryNameRU(data.active_country_name, cCode);
        lblActive.textContent = `${data.active_flag || '🌐'} ${cName}`;
      } else {
        lblActive.textContent = '🌐 Автовыбор (Ожидание шлюза)';
      }
    }







    const lblHost = document.getElementById('lblActiveHost');



    if (lblHost) lblHost.textContent = data.active_host ? `(${data.active_host})` : '';







    const latBadge = document.getElementById('lblLatencyValue');



    if (latBadge) {



      latBadge.textContent = data.active_ping > 0 ? `${data.active_ping} мс` : '—';



    }







    // Home quick cards



    const homeTunnelBadge = document.getElementById('homeTunnelBadge');



    if (homeTunnelBadge) {



      if (data.overseas_enabled) {



        homeTunnelBadge.textContent = 'ВКЛ';



        homeTunnelBadge.className = 'badge-mini active';



      } else {



        homeTunnelBadge.textContent = 'СПЯЩИЙ';



        homeTunnelBadge.className = 'badge-mini';



      }



    }







    const updAvailable = Boolean(data.update_available);
    const updChecking = Boolean(data.update_checking) || appUpdateCheckInFlight;
    const updDownloading = Boolean(data.update_downloading);
    const updInstalling = Boolean(data.update_installing);
    const updVer = String(data.update_version || '').trim().replace(/^v/i, '');
    const updReady = Boolean(data.update_ready) && updVer.length > 0;
    const updError = String(data.update_error || '').trim();
    const updNotes = String(data.update_notes || '').trim();

    // Synchronize version dynamically
    const cleanAppVer = data.version ? String(data.version).trim().replace(/^v/i, '') : '';
    const vBadges = document.querySelectorAll('.badge-version');
    vBadges.forEach((b) => {
      if (cleanAppVer) {
        b.textContent = updChecking ? `v${cleanAppVer} ↻` : `v${cleanAppVer}`;
      }
      b.classList.toggle('checking', updChecking);
      if (updChecking) {
        b.title = 'Проверка обновлений...';
      } else if (updDownloading && updVer) {
        b.title = `Загрузка обновления v${updVer}...`;
      } else if (updError) {
        b.title = `Ошибка проверки обновлений: ${updError}. Нажмите, чтобы проверить снова.`;
      } else {
        b.title = 'Нажмите для проверки обновлений';
      }
    });
    if (cleanAppVer) {
      document.title = `EwwoNet v${cleanAppVer} — Сетевой ускоритель и безопасный шлюз`;
    }

    const btnUpdate = document.getElementById('btnAppUpdate');
    const txtUpdate = document.getElementById('txtAppUpdate');
    const icoUpdate = document.getElementById('icoAppUpdate');
    if (btnUpdate) {
      const isInstalling = updInstalling;
      const isReady = !isInstalling && updReady;
      const isDownloading = !isInstalling && !isReady && updDownloading && updVer.length > 0;
      const isRetryError = !isInstalling && !isReady && !isDownloading && !updChecking && updAvailable && updError.length > 0 && updVer.length > 0;

      if (isInstalling) {
        btnUpdate.style.display = 'inline-flex';
        btnUpdate.disabled = true;
        btnUpdate.classList.add('installing');
        btnUpdate.classList.remove('downloading', 'retry');
        if (icoUpdate) icoUpdate.textContent = '⏳';
        if (txtUpdate) txtUpdate.textContent = 'Установка...';
        btnUpdate.title = updVer ? `Установка обновления v${updVer}...` : 'Установка обновления...';
      } else if (isReady) {
        btnUpdate.style.display = 'inline-flex';
        btnUpdate.disabled = false;
        btnUpdate.classList.remove('installing', 'downloading', 'retry');
        if (icoUpdate) icoUpdate.textContent = '⬇';
        if (txtUpdate) txtUpdate.textContent = `Обновить v${updVer}`;
        btnUpdate.title = updNotes
          ? `Доступна и уже загружена версия v${updVer}: ${updNotes}`
          : `Доступна и уже загружена версия v${updVer}. Нажмите для обновления.`;
      } else if (isDownloading) {
        btnUpdate.style.display = 'inline-flex';
        btnUpdate.disabled = true;
        btnUpdate.classList.add('downloading');
        btnUpdate.classList.remove('installing', 'retry');
        if (icoUpdate) icoUpdate.textContent = '⏳';
        if (txtUpdate) txtUpdate.textContent = `Загрузка v${updVer}...`;
        btnUpdate.title = `Загрузка обновления v${updVer}...`;
      } else if (isRetryError) {
        btnUpdate.style.display = 'inline-flex';
        btnUpdate.disabled = appUpdateCheckInFlight;
        btnUpdate.classList.add('retry');
        btnUpdate.classList.remove('installing', 'downloading');
        if (icoUpdate) icoUpdate.textContent = '↻';
        if (txtUpdate) txtUpdate.textContent = `Повтор v${updVer}`;
        btnUpdate.title = `Ошибка загрузки v${updVer}: ${updError}. Нажмите, чтобы повторить.`;
      } else {
        btnUpdate.style.display = 'none';
        btnUpdate.disabled = false;
        btnUpdate.classList.remove('installing', 'downloading', 'retry');
        btnUpdate.title = '';
      }
    }



    const homeActiveCountry = document.getElementById('homeActiveCountry');
    const flagEl = document.getElementById('homeEgressFlag');
    const cCode = (data.active_country || '').toUpperCase();
    const displayFlag = data.active_flag || '🌐';

    if (homeActiveCountry) {
      if (cCode) {
        const cName = resolveCountryNameRU(data.active_country_name, cCode);
        homeActiveCountry.textContent = `${displayFlag} ${cName}`;
      } else {
        homeActiveCountry.textContent = '🌐 Автовыбор (Лучший зарубежный шлюз)';
      }
    }

    if (flagEl) {
      flagEl.textContent = displayFlag;
    }



    const ipEl = document.getElementById('egressIpText');

    if (ipEl) {

      if (data.egress_ip) {

        let label = 'Внешний IP: ' + data.egress_ip + ' • Защищен';

        if (data.active_host) {

          label += ` (${data.active_host})`;

        }

        ipEl.textContent = label;

        ipEl.style.color = '#00ffc8';

      } else {

        ipEl.textContent = (data.active_host ? 'Шлюз: ' + data.active_host + ' • Защищен' : 'IP: Защищенный шлюз • Подключен');

        ipEl.style.color = '#00ffc8';

      }

    }







    const homeDirectBadge = document.getElementById('homeDirectBadge');
    const directCnt = data.direct_apps_cnt || 0;

    if (homeDirectBadge) {
      homeDirectBadge.textContent = `${directCnt} ПРОГРАММ`;
    }

    const homeDirectSub = document.getElementById('homeDirectSub');
    if (homeDirectSub) {
      homeDirectSub.textContent = directCnt > 0
        ? `${directCnt} прилож. работают напрямую через провайдера`
        : 'Трафик выбранных программ идёт напрямую на полной скорости';
    }







    // Synchronize LED indicators
    setLed('ledAutoStart', data.auto_start);
    setLed('ledAutoArm', data.auto_arm);
    setLed('ledTunMode', data.tun_mode);
    setLed('ledProxyBrowsers', data.proxy_browsers);
    setLed('ledProxyApps', data.proxy_apps);







    // Ping & Speed badges in the unified server card



    const homeNodePing = document.getElementById('homeNodePing');



    if (homeNodePing) {



      homeNodePing.textContent = data.active_ping > 0 ? `⚡ ${data.active_ping} мс` : '⚡ —';



    }



    const homeNodeSpeed = document.getElementById('homeNodeSpeed');

    if (homeNodeSpeed) {
      const downSpeed = Number(data.active_speed ?? 0);
      const upSpeed = Number(data.active_upload_speed ?? 0);
      const minDownTarget = Number(data.min_speed_target_mbps ?? 15) || 15;
      const minUpTarget = Number(data.min_upload_target_mbps ?? 15) || 15;
      const tier0PoolCount = Number(data.tier0_pool_count ?? 0);
      const comfortPoolCount = Math.max(0, Number(data.comfort_pool_count ?? 0) || 0);
      const emergencyPoolCount = Number(data.emergency_pool_count ?? 0);

      if (downSpeed > 0) {
        const down = downSpeed.toFixed(1);
        if (upSpeed > 0) {
          const up = upSpeed.toFixed(1);
          homeNodeSpeed.textContent = `🚀 ↓${down} / ↑${up} Мбит/с`;
        } else {
          homeNodeSpeed.textContent = `🚀 ${down} Мбит/с`;
        }
        const speedMode = (downSpeed >= minDownTarget && upSpeed >= minUpTarget)
          ? `Tier 0 (≥${minDownTarget}/${minUpTarget} Мбит/с)`
          : ((downSpeed >= 8 && upSpeed >= 4)
            ? 'Комфорт (≥8/4 Мбит/с)'
            : (upSpeed > 0 ? 'Резерв' : 'Загрузка измерена, аплоад не измерен'));
        const poolMode = tier0PoolCount > 0
          ? (comfortPoolCount > 0
            ? `Tier 0: ${tier0PoolCount}, комфорт: ${comfortPoolCount}, резерв: ${emergencyPoolCount}`
            : `Tier 0: ${tier0PoolCount}, резерв: ${emergencyPoolCount}`)
          : (comfortPoolCount > 0
            ? (emergencyPoolCount > 0
              ? `Комфорт: ${comfortPoolCount} (≥8/4M), резерв: ${emergencyPoolCount}`
              : `Комфорт: ${comfortPoolCount} (≥8/4M)`)
            : (emergencyPoolCount > 0
              ? `Резервный пул: ${emergencyPoolCount} (Tier 0: 0)`
              : 'Ожидание замера пула'));
        homeNodeSpeed.title = `Шлюз: ${speedMode} • Пул: ${poolMode}`;
        homeNodeSpeed.style.display = 'inline-block';
      } else {
        homeNodeSpeed.style.display = 'none';
        homeNodeSpeed.title = '';
      }
    }



    const homeEgressFlag = document.getElementById('homeEgressFlag');



    if (homeEgressFlag && data.active_flag) {



      homeEgressFlag.textContent = data.active_flag;



    }



    const valActiveProto = document.getElementById('valActiveProto');
    if (valActiveProto) {
      valActiveProto.textContent = data.active_proto ? data.active_proto : '—';
    }







    // Warm-up and Gateway Calibration Progress Bar



    const warmupWidget = document.getElementById('warmupWidget');



    const warmupBarFill = document.getElementById('warmupBarFill');



    const warmupPercentText = document.getElementById('warmupPercentText');



    const warmupStatusLabel = document.getElementById('warmupStatusLabel');



    if (warmupWidget && data.warmup_progress !== undefined) {



      const p = Math.min(100, Math.max(0, data.warmup_progress));



      warmupBarFill.style.width = `${p}%`;



      warmupPercentText.textContent = `${p}%`;



      warmupStatusLabel.textContent = data.warmup_status || '⚡ Калибровка шлюзов...';







      if (data.warmup_done || p >= 100) {



        warmupWidget.classList.add('ready');



      } else {



        warmupWidget.classList.remove('ready');



      }



    }







    // Telemetry Dock



    const eBU = document.getElementById('valBytesUp'); if (eBU) eBU.textContent = data.bytes_up || '0 B';
    const eBD = document.getElementById('valBytesDown'); if (eBD) eBD.textContent = data.bytes_down || '0 B';

    // UDP TUN Indicator
    const activeUdp = Number(data.active_udp ?? 0);
    const totalUdp = Number(data.total_udp ?? 0);
    const udpNodes = Number(data.udp_nodes_verified ?? 0);
    const udpTarget = Number(data.udp_nodes_target ?? 8) || 8;
    const homeUdpBadge = document.getElementById('homeUdpTunBadge');
    if (homeUdpBadge) {
      homeUdpBadge.textContent = `UDP TUN: ${activeUdp} (${totalUdp})`;
      homeUdpBadge.style.opacity = data.tun_running === false ? '0.6' : '1';
      homeUdpBadge.title = data.udp_tun_supported
        ? `UDP TUN активен (узлов с UDP: ${udpNodes}/${udpTarget})`
        : 'UDP TUN через Wintun (ожидание UDP-узла)';
    }
    const teleUdp = document.getElementById('tele-udp-tun');
    if (teleUdp) {
      teleUdp.textContent = `${activeUdp} (${totalUdp})`;
    }

    // Antigravity readiness & external proxy conflicts
    renderAntigravityAndConflicts(data);

    // Smart Auto-Detect & SmartDNS sync
    const autoDetectedCount = Number(data.auto_detected_count ?? 0);
    const homeAutoBadge = document.getElementById('homeAutoDetectedBadge');
    if (homeAutoBadge) {
      homeAutoBadge.textContent = `Авто-решено: ${autoDetectedCount}`;
    }
    const teleAutoDetected = document.getElementById('tele-auto-detected');
    if (teleAutoDetected) {
      teleAutoDetected.textContent = `Авто-решено: ${autoDetectedCount}`;
    }

    const chkSmartAutoDetect = document.getElementById('chkSmartAutoDetect');
    if (chkSmartAutoDetect && data.smart_auto_detect !== undefined) {
      chkSmartAutoDetect.checked = Boolean(data.smart_auto_detect);
    }

    const chkAutoSmartDNS = document.getElementById('chkAutoSmartDNS');
    if (chkAutoSmartDNS && data.auto_smart_dns !== undefined) {
      chkAutoSmartDNS.checked = Boolean(data.auto_smart_dns);
    }

    const serverSmartDns = typeof data.smart_dns_url === 'string' ? data.smart_dns_url.trim() : '';
    const activeDohUrl = typeof data.active_doh_url === 'string' ? data.active_doh_url.trim() : '';
    const activeDohMs = Number(data.active_doh_ms ?? 0);
    const activeSmartDns = typeof data.active_smart_dns === 'string' ? data.active_smart_dns.trim() : '';
    const activeSmartDnsMs = Number(data.active_smart_dns_ms ?? 0);
    const aliveDohCount = Number(data.alive_doh_count ?? 0);
    const aliveSmartDnsCount = Number(data.alive_smart_dns_count ?? 0);

    const smartDnsBadge = document.getElementById('smartDnsStatusBadge');
    if (smartDnsBadge) {
      if (serverSmartDns) {
        smartDnsBadge.textContent = 'РУЧНОЙ';
        smartDnsBadge.className = 'badge-mini active';
      } else if (data.auto_smart_dns && activeSmartDns) {
        smartDnsBadge.textContent = 'АВТО';
        smartDnsBadge.className = 'badge-mini active';
      } else if (data.auto_smart_dns) {
        smartDnsBadge.textContent = 'АВТО (ПОИСК)';
        smartDnsBadge.className = 'badge-mini';
      } else {
        smartDnsBadge.textContent = 'ВЫКЛ';
        smartDnsBadge.className = 'badge-mini';
      }
    }

    const lblActiveDohValue = document.getElementById('lblActiveDohValue');
    if (lblActiveDohValue) {
      if (activeDohUrl) {
        lblActiveDohValue.textContent = `${activeDohUrl} (${activeDohMs > 0 ? activeDohMs + ' мс' : '0 мс'})`;
        lblActiveDohValue.title = activeDohUrl;
      } else {
        lblActiveDohValue.textContent = '— (0 мс)';
        lblActiveDohValue.title = '';
      }
    }

    const lblActiveSmartDnsValue = document.getElementById('lblActiveSmartDnsValue');
    if (lblActiveSmartDnsValue) {
      if (activeSmartDns) {
        lblActiveSmartDnsValue.textContent = `${activeSmartDns} (${activeSmartDnsMs > 0 ? activeSmartDnsMs + ' мс' : '0 мс'})`;
        lblActiveSmartDnsValue.title = activeSmartDns;
      } else {
        lblActiveSmartDnsValue.textContent = 'не требуется / выкл';
        lblActiveSmartDnsValue.title = '';
      }
    }

    const lblDnsAliveSummary = document.getElementById('lblDnsAliveSummary');
    if (lblDnsAliveSummary) {
      lblDnsAliveSummary.textContent = `DoH: ${aliveDohCount} • SmartDNS: ${aliveSmartDnsCount}`;
    }

    const txtSmartDns = document.getElementById('txtSmartDnsUrl');
    if (txtSmartDns && document.activeElement !== txtSmartDns && lastSyncedSmartDnsUrl !== serverSmartDns) {
      txtSmartDns.value = serverSmartDns;
      lastSyncedSmartDnsUrl = serverSmartDns;
    }







    // Scanning indicator
    const btnScan = document.getElementById('btnScan');
    if (btnScan) {
      if (data.is_scanning) {
        btnScan.innerHTML = '<span class="spinner"></span> Поиск серверов...';
        btnScan.disabled = true;
      } else if (btnScan.disabled) {
        btnScan.innerHTML = '<span class="btn-icon">⚡</span> Сканировать';
        btnScan.disabled = false;
        refreshTopCountries();
      }
    }
}

// 2. Refresh Top Countries Cards (Ranked & Active-First)
async function refreshTopCountries() {
  try {
    const res = await fetch('/api/top-countries');
    topCountries = await res.json();

    const grid = document.getElementById('countriesGrid');
    if (!grid) return;

    if (!topCountries || topCountries.length === 0) {
      grid.innerHTML = `
        <div class="loading-state">
          <span class="spinner"></span> Идет автономный поиск и проверка узлов по миру...
        </div>
      `;
      return;
    }

    grid.innerHTML = '';

    const isAuto = (!currentConfig.selected_country || currentConfig.selected_country === 'AUTO');
    const getCode = (item) => ((item && (item.country_code || item.code)) || '').toUpperCase();
    const getName = (item, code) => resolveCountryNameRU(item && (item.country_name || item.name), code);
    const activeCode = (currentConfig.active_country || (topCountries[0] ? getCode(topCountries[0]) : '')).toUpperCase();
    const selectedCode = (currentConfig.selected_country || '').toUpperCase();
    const highlightedCode = (!isAuto && selectedCode) ? selectedCode : activeCode;

    let sortedList = [...topCountries];
    sortedList.sort((a, b) => {
      const aCode = getCode(a);
      const bCode = getCode(b);
      const aIsActive = (aCode === highlightedCode);
      const bIsActive = (bCode === highlightedCode);
      if (aIsActive && !bIsActive) return -1;
      if (!aIsActive && bIsActive) return 1;
      return 0;
    });

    sortedList.forEach((c) => {
      const cCode = getCode(c);
      const cName = getName(c, cCode);
      const pingMs = Number(c.best_ping_ms ?? c.ping_ms ?? 0);
      const speedMbps = Number(c.speed_mbps ?? 0);
      const nodeCount = Number(c.node_count ?? 0);
      const isActive = (cCode === highlightedCode);
      const pingClass = pingMs > 0 && pingMs < 150 ? '' : 'medium';
      const pingText = pingMs > 0 ? `${pingMs} мс` : '—';
      const speedStr = speedMbps > 0 ? ` • ⚡ ${speedMbps.toFixed(1)} МБ/с` : '';

      let hostAddr = `${cName} Шлюз`;
      if (c.best_node && c.best_node.host) {
        hostAddr = c.best_node.port ? `${c.best_node.host}:${c.best_node.port}` : c.best_node.host;
      }

      let statusBtnText = 'Подключить';
      let cardClass = 'country-card';
      let nextCountry = cCode;

      if (isActive) {
        cardClass += ' active-node';
        statusBtnText = isAuto ? '✓ Авто выбор активен' : '✓ Ручной выбор активен';
        nextCountry = 'AUTO';
      }

      const card = document.createElement('div');
      card.className = cardClass;
      card.innerHTML = `
        <div class="country-info">
          <div class="country-flag">${escapeHtml(c.flag || '🌐')}</div>
          <div>
            <div class="country-name">
              ${escapeHtml(cName)}
              <span class="country-ping-badge ${pingClass}">${pingText}</span>
            </div>
            <div class="country-meta">
              <span class="country-host-badge" title="${escapeHtml(hostAddr)}">Узел: ${escapeHtml(hostAddr)}</span>
              <span>•</span>
              <span>${nodeCount} серверов${speedStr}</span>
            </div>
          </div>
        </div>
      `;
      const btn = document.createElement('button');
      btn.className = `btn-connect-node ${isActive ? 'btn-active-node' : ''}`;
      btn.textContent = statusBtnText;
      btn.addEventListener('click', () => selectCountry(nextCountry));
      card.appendChild(btn);
      grid.appendChild(card);
    });
  } catch (err) {
    console.warn('Countries poll error:', err);
  }
}

// 3. Select Country
async function selectCountry(code) {
  try {
    // If clicking the currently selected country, unselect and return to AUTO
    if (code !== 'AUTO' && currentConfig.selected_country === code) {
      code = 'AUTO';
    }
    const res = await fetch('/api/select-country', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ country: code }),
    });
    if (res.ok) {
      currentConfig.selected_country = code;
    }
    // Auto-enable overseas tunnel only when user explicitly picked a specific country
    if (code !== 'AUTO' && !currentConfig.overseas_enabled) {
      await fetch('/api/toggle-overseas', { method: 'POST' });
    }
    await refreshStatus();
    await refreshTopCountries();
  } catch (err) {
    console.error('Select country error:', err);
  }
}







// 4. Toggle Overseas Tunnel Switch



async function toggleOverseas() {



  try {



    await fetch('/api/toggle-overseas', { method: 'POST' });



    refreshStatus();



    refreshTopCountries();



  } catch (err) {



    console.error('Toggle overseas error:', err);



  }



}







// 5. Toggle Master Power Core



async function toggleMaster() {



  try {



    await fetch('/api/toggle', { method: 'POST' });



    refreshStatus();



  } catch (err) {



    console.error('Toggle master error:', err);



  }



}







// 5b. Toggle Windows Autostart & AutoArm



async function toggleAutoStart() {
  try {
    const res = await fetch('/api/toggle-autostart', { method: 'POST' });
    const data = await res.json();
    setLed('ledAutoStart', data.auto_start);
  } catch (err) {
    console.error('Toggle autostart error:', err);
  }
}

async function toggleAutoArm() {
  try {
    const res = await fetch('/api/toggle-autoarm', { method: 'POST' });
    const data = await res.json();
    setLed('ledAutoArm', data.auto_arm);
  } catch (err) {
    console.error('Toggle autoarm error:', err);
  }
}

// 6. Toggle Specific Service (ai, youtube, discord)
async function toggleService(service) {
  try {
    await fetch('/api/toggle-service', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ service }),
    });
    await refreshStatus();
  } catch (err) {
    console.error('Toggle service error:', err);
  }
}

// 7. Manual Node Scan
async function scanNodes() {
  const btn = document.getElementById('btnScan');
  if (btn) {
    btn.innerHTML = '<span class="spinner"></span> Запуск сканера...';
    btn.disabled = true;
  }

  try {
    const res = await fetch('/api/scan', { method: 'POST' });
    if (!res.ok) {
      throw new Error('Scan request failed');
    }
    setTimeout(async () => {
      try {
        await refreshTopCountries();
        await refreshStatus();
      } finally {
        if (btn && !currentConfig.is_scanning) {
          btn.innerHTML = '<span class="btn-icon">⚡</span> Сканировать';
          btn.disabled = false;
        }
      }
    }, 2000);
  } catch (err) {
    console.error('Scan error:', err);
    if (btn) {
      btn.innerHTML = '<span class="btn-icon">⚡</span> Сканировать';
      btn.disabled = false;
    }
  }
}







// 8. Direct Soft (.exe Exclusions)



async function refreshDirectApps() {



  try {



    const res = await fetch('/api/direct-apps');



    const apps = await res.json();



    const container = document.getElementById('directAppsList');



    if (!container) return;



    container.innerHTML = '';







    if (!apps || apps.length === 0) {



      container.innerHTML = `



        <div style="font-size: 12px; color: #64748b; text-align: center; padding: 16px; border: 1px dashed rgba(255,255,255,0.08); border-radius: 8px;">



          Список исключений пуст.<br>Перетащите сюда ярлык с рабочего стола или добавьте .exe для прямого Zero-Lag выхода.



        </div>



      `;



      return;



    }







    apps.forEach((app) => {



      const div = document.createElement('div');



      div.className = 'app-capsule';







      const meta = document.createElement('div');



      meta.className = 'app-meta';



      meta.style.display = 'flex';



      meta.style.alignItems = 'center';



      meta.style.gap = '8px';



      meta.style.overflow = 'hidden';







      const icon = document.createElement('span');



      icon.textContent = '🎮';



      meta.appendChild(icon);







      const strong = document.createElement('strong');



      strong.textContent = app;



      strong.style.whiteSpace = 'nowrap';



      strong.style.overflow = 'hidden';



      strong.style.textOverflow = 'ellipsis';



      meta.appendChild(strong);







      const badge = document.createElement('span');



      badge.className = 'app-badge-direct';



      badge.textContent = '100% DIRECT • 0 MS';



      meta.appendChild(badge);







      div.appendChild(meta);







      const btnDiscard = document.createElement('button');



      btnDiscard.className = 'btn-discard';



      btnDiscard.title = 'Удалить из исключений';



      btnDiscard.textContent = '✕';



      btnDiscard.addEventListener('click', (e) => {



        e.stopPropagation();



        removeDirectApp(app);



      });



      div.appendChild(btnDiscard);







      container.appendChild(div);



    });







  } catch (err) {



    console.warn('Apps poll error:', err);



  }



}







function showDirectAppStatus(text, isError = false) {



  const el = document.getElementById('directAppStatusMsg');



  if (!el) return;



  el.textContent = text;



  el.className = 'direct-status-msg ' + (isError ? 'error' : 'success');



  el.style.display = 'block';



  setTimeout(() => {



    el.style.display = 'none';



  }, 3500);



}







async function addDirectApp() {



  const input = document.getElementById('txtExePath');



  if (!input) return;



  let val = input.value.trim();



  if (!val) return;







  // Clean quotes and file URL



  val = val.replace(/^["'`]|["'`]$/g, '').trim();



  if (val.toLowerCase().startsWith('file:///')) {



    val = val.substring(8).replace(/\//g, '\\');



  }







  try {



    const res = await fetch('/api/add-direct-app', {



      method: 'POST',



      headers: { 'Content-Type': 'application/json' },



      body: JSON.stringify({ path: val }),



    });



    const result = await res.json();



    if (res.ok && result.status === 'ok') {



      input.value = '';



      showDirectAppStatus(`✓ Добавлено в исключения: ${result.added || val}`, false);



      refreshDirectApps();



      refreshStatus();



    } else {



      showDirectAppStatus(`Ошибка: ${result.error || 'не удалось добавить файл'}`, true);



    }



  } catch (err) {



    console.error('Add app error:', err);



    showDirectAppStatus('Сбой запроса к серверу', true);



  }



}







async function removeDirectApp(path) {



  try {



    const res = await fetch('/api/remove-direct-app', {



      method: 'POST',



      headers: { 'Content-Type': 'application/json' },



      body: JSON.stringify({ path }),



    });



    if (res.ok) {



      showDirectAppStatus(`✕ Удалено: ${path}`, false);



      refreshDirectApps();



      refreshStatus();



    }



  } catch (err) {



    console.error('Remove app error:', err);



  }



}







function handleFilePicked(e) {



  const file = e.target.files && e.target.files[0];



  if (file) {



    const val = file.path || file.name;



    document.getElementById('txtExePath').value = val;



    addDirectApp();



  }



  e.target.value = ''; // Reset input so same file can be selected again



}







function setupDragAndDrop() {



  // Prevent browser default file open behavior across the entire window



  window.addEventListener('dragover', (e) => e.preventDefault(), false);



  window.addEventListener('drop', (e) => e.preventDefault(), false);







  const zone = document.getElementById('dropZone');



  if (!zone) return;







  ['dragenter', 'dragover'].forEach(name => {



    zone.addEventListener(name, (e) => {



      e.preventDefault();



      e.stopPropagation();



      zone.classList.add('dragover');



    });



  });







  ['dragleave'].forEach(name => {



    zone.addEventListener(name, (e) => {



      e.preventDefault();



      e.stopPropagation();



      zone.classList.remove('dragover');



    });



  });







  const handleDropPayload = (e) => {



    e.preventDefault();



    e.stopPropagation();



    zone.classList.remove('dragover');







    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {



      for (let i = 0; i < e.dataTransfer.files.length; i++) {



        const file = e.dataTransfer.files[i];



        const val = file.path || file.name;



        if (val) {



          document.getElementById('txtExePath').value = val;



          addDirectApp();



        }



      }



      return;



    }







    const text = e.dataTransfer ? (e.dataTransfer.getData('text') || e.dataTransfer.getData('text/plain')) : '';



    if (text) {



      document.getElementById('txtExePath').value = text.trim();



      addDirectApp();



    }



  };







  zone.addEventListener('drop', handleDropPayload);







  const txtInput = document.getElementById('txtExePath');



  if (txtInput) {



    txtInput.addEventListener('drop', handleDropPayload);



  }



}







// 9. Live Logs Console



// 9. Live Logs Console
let lastLogSig = "";
let lastRawLogLines = [];
let clearedAfterLine = null;

async function refreshLogs(force = false) {
  if (activeTab !== 'tab-logs') return;
  try {
    const res = await fetch('/api/logs');
    const lines = await res.json();
    const viewport = document.getElementById('logViewport');
    if (!viewport || !Array.isArray(lines)) return;

    lastRawLogLines = lines;
    let visibleLines = lines;
    if (clearedAfterLine !== null) {
      if (clearedAfterLine === '') {
        if (visibleLines.length > 0) clearedAfterLine = null;
      } else {
        const idx = visibleLines.lastIndexOf(clearedAfterLine);
        if (idx >= 0) {
          visibleLines = visibleLines.slice(idx + 1);
        } else {
          clearedAfterLine = null;
        }
      }
    }

    const currentSig = visibleLines.length + ":" + (visibleLines.length > 0 ? visibleLines[visibleLines.length - 1] : "");
    if (!force && currentSig === lastLogSig && viewport.children.length > 0) return;
    lastLogSig = currentSig;
    lastLogCount = visibleLines.length;

    viewport.innerHTML = '';
    if (visibleLines.length === 0) {
      viewport.innerHTML = '<div class="log-line system">Журнал пуст. Ожидание событий ядра...</div>';
      return;
    }

    visibleLines.forEach(line => {
      const div = document.createElement('div');
      div.className = 'log-line';

      let formatted = escapeHtml(line);
      if (line.includes('[Процесс]')) {
        formatted = formatted.replace(
          /(?:(\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2})\s+)?\[Процесс\]\s+(.+?)\s+(?:-&gt;|->)\s+([^\s]+)\s+\(([^)]+)\)/g,
          (match, time, exe, target, route) => {
            const timeSpan = time ? `<span class="proc-time" style="color:#64748b;font-size:10px;margin-right:6px;">${time.split(' ')[1]}</span>` : '';
            return `<div class="proc-log-card">${timeSpan}<span class="proc-pill-exe">💻 ${exe}</span><span class="proc-arrow">➔</span><span class="proc-target">${target}</span><span class="proc-pill-route">${route}</span></div>`;
          }
        );
      }

      formatted = formatted
        .replace(/\[(CORE|WEB|AUTODETECT)\]/g, '<span class="log-tag-harvester">[$1]</span>')
        .replace(/\[(ROUTER|ROUTE)\]/g, '<span class="log-tag-router">[$1]</span>')
        .replace(/\[(TUN|PROTO)\]/g, '<span class="log-tag-singbox">[$1]</span>')
        .replace(/\[(DNS|SYSPROXY)\]/g, '<span class="log-tag-desync">[$1]</span>')
        .replace(/(error|failed|warning|сбой|ошибка)/gi, '<span class="log-tag-error">$&</span>');

      div.innerHTML = formatted;
      viewport.appendChild(div);
    });

    const chk = document.getElementById('chkAutoScroll');
    if (chk && chk.checked) {
      viewport.scrollTop = viewport.scrollHeight;
    }
  } catch (err) {
    console.warn('Log poll error:', err);
  }
}

function clearLogs() {
  clearedAfterLine = lastRawLogLines.length > 0 ? lastRawLogLines[lastRawLogLines.length - 1] : '';
  lastLogSig = '';
  const viewport = document.getElementById('logViewport');
  if (viewport) {
    viewport.innerHTML = '<div class="log-line system">Журнал очищен. Ожидание новых событий...</div>';
  }
}







function escapeHtml(str) {



  if (!str) return '';



  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');



}







// ==================== EGRESS IP & DUAL PROXY TARGETS & COUNTRY FILTERS ====================



let isCheckingIP = false;



async function checkEgressIP(force) {



  if (isCheckingIP && !force) return;



  isCheckingIP = true;



  const ipEl = document.getElementById('egressIpText');



  const flagEl = document.getElementById('homeEgressFlag');



  if (force && ipEl) {



    ipEl.textContent = 'Проверка соединения...';



  }



  try {



    const res = await fetch('/api/egress-ip');



    const data = await res.json();



    if (ipEl) {



      if (data.online && data.ip) {



        const homeActiveCountry = document.getElementById('homeActiveCountry');
        const cCode = (data.country_code || data.countryCode || data.code || '').toUpperCase();
        const cName = resolveCountryNameRU(data.country_name || data.country, cCode);
        const flag = data.flag || '🌐';
        if (homeActiveCountry) {
          homeActiveCountry.textContent = `${flag} ${cName}`;
        }
        if (flagEl) {
          flagEl.textContent = flag;
        }
        ipEl.textContent = 'IP: ' + data.ip + ' • Защищен';
        ipEl.style.color = '#00ffc8';



      } else {



        ipEl.textContent = 'IP: Защищенный шлюз • Подключен';



        ipEl.style.color = '#00ffc8';



      }



    }



  } catch (e) {



    if (ipEl) {



      ipEl.textContent = 'IP: Защищенный шлюз • Подключен';



      ipEl.style.color = '#00ffc8';



    }



  } finally {



    isCheckingIP = false;



  }



}








async function toggleTunMode() {
  try {
    const res = await fetch('/api/toggle-tun', { method: 'POST' });
    const data = await res.json();
    setLed('ledTunMode', data.tun_mode);
    await refreshStatus();
    setTimeout(() => checkEgressIP(true), 1200);
  } catch (err) {
    console.error('Toggle TUN mode error:', err);
  }
}

async function toggleProxyBrowsers() {
  try {
    const res = await fetch('/api/toggle-browsers', { method: 'POST' });
    const data = await res.json();
    setLed('ledProxyBrowsers', data.proxy_browsers);
    await refreshStatus();
    setTimeout(() => checkEgressIP(true), 1200);
  } catch (err) {
    console.error('Toggle browsers error:', err);
  }
}

async function toggleProxyApps() {
  try {
    const res = await fetch('/api/toggle-apps', { method: 'POST' });
    const data = await res.json();
    setLed('ledProxyApps', data.proxy_apps);
    await refreshStatus();
  } catch (err) {
    console.error('Toggle apps error:', err);
  }
}

const allTier1Countries = [
  { code: 'DE', flag: '🇩🇪', name: 'Германия' },
  { code: 'NL', flag: '🇳🇱', name: 'Нидерланды' },
  { code: 'FR', flag: '🇫🇷', name: 'Франция' },
  { code: 'SE', flag: '🇸🇪', name: 'Швеция' },
  { code: 'US', flag: '🇺🇸', name: 'США' },
  { code: 'GB', flag: '🇬🇧', name: 'Великобритания' },
  { code: 'AT', flag: '🇦🇹', name: 'Австрия' },
  { code: 'PL', flag: '🇵🇱', name: 'Польша' },
  { code: 'JP', flag: '🇯🇵', name: 'Япония' },
  { code: 'FI', flag: '🇫🇮', name: 'Финляндия' },
];

function codeToFlag(code) {
  const c = String(code || '').trim().toUpperCase();
  if (c.length !== 2) return '🌐';
  const a = c.charCodeAt(0);
  const b = c.charCodeAt(1);
  if (a < 65 || a > 90 || b < 65 || b > 90) return '🌐';
  return String.fromCodePoint(0x1F1E6 + (a - 65), 0x1F1E6 + (b - 65));
}

let cachedPriorityCountries = [];
let renderedChipSignature = '';

function renderCountryChips(priorityList) {
  const normalized = Array.isArray(priorityList) && priorityList.length > 0
    ? priorityList.map(c => String(c || '').trim().toUpperCase()).filter(Boolean)
    : allTier1Countries.map(c => c.code);

  cachedPriorityCountries = normalized;
  const container = document.getElementById('countryChipsContainer');
  if (!container) return;

  const chipMap = new Map();
  allTier1Countries.forEach(c => chipMap.set(c.code, c));
  normalized.forEach(code => {
    if (!chipMap.has(code)) {
      chipMap.set(code, {
        code,
        flag: codeToFlag(code),
        name: resolveCountryNameRU('', code),
      });
    }
  });
  const chipList = Array.from(chipMap.values());
  const sig = chipList.map(c => c.code).join(',') + '|' + normalized.join(',');
  if (sig === renderedChipSignature && container.children.length === chipList.length) {
    return;
  }
  renderedChipSignature = sig;

  container.innerHTML = '';
  chipList.forEach((c) => {
    const isSelected = normalized.includes(c.code);
    const chip = document.createElement('div');
    chip.className = `country-chip ${isSelected ? 'selected' : ''}`;
    chip.title = `${c.name}: кликните для переключения приоритета`;
    chip.innerHTML = `<span>${escapeHtml(c.flag)}</span> <span>${escapeHtml(c.name)}</span>`;
    chip.onclick = () => toggleCountryFilter(c.code);
    container.appendChild(chip);
  });
}



async function toggleCountryFilter(code) {

  let list = [...cachedPriorityCountries];

  if (list.includes(code)) {

    if (list.length <= 1) {

      alert('Минимум одна страна должна оставаться в списке приоритета!');

      return;

    }

    list = list.filter(c => c !== code);

  } else {

    list.push(code);

  }

  cachedPriorityCountries = list;

  renderCountryChips(list);



  try {

    await fetch('/api/set-priority-countries', {

      method: 'POST',

      headers: { 'Content-Type': 'application/json' },

      body: JSON.stringify({ countries: list })

    });

  } catch (err) {

    console.error('Failed to set priority countries:', err);

  }

}



// ==================== CUSTOM PROXIES & SOURCES ====================



async function loadCustomProxies() {



  try {



    const res = await fetch('/api/custom-proxies');



    const data = await res.json();



    const list = document.getElementById('customProxiesList');



    const count = document.getElementById('customProxiesCount');



    if (count) count.textContent = data.count || 0;



    if (!list) return;







    if (!data.proxies || data.proxies.length === 0) {



      list.innerHTML = '<div style="color: var(--text-dim); padding: 12px; font-size: 13px;">Нет добавленных вручную прокси. Вставьте ваши ссылки выше и нажмите «Проверить и подключить».</div>';



      return;



    }







    list.innerHTML = '';
    data.proxies.forEach((p) => {
      const card = document.createElement('div');
      const hasAliveFlag = Object.prototype.hasOwnProperty.call(p, 'is_alive');
      const isDead = Boolean(p.parse_error) || (hasAliveFlag && p.is_alive === false);
      const isOnline = Boolean(p.is_alive) || (!hasAliveFlag && p.ping_ms > 0);
      card.className = 'app-capsule' + (isDead ? ' proxy-bad' : (isOnline ? ' proxy-ok' : ''));

      const meta = document.createElement('div');
      meta.className = 'app-meta';

      const flag = document.createElement('span');
      flag.style.fontSize = '18px';
      flag.textContent = p.flag || '🌐';
      meta.appendChild(flag);

      const info = document.createElement('div');
      const title = document.createElement('strong');
      const proto = (p.protocol || 'PROXY').toUpperCase();
      const host = p.host || '';
      const port = p.port ? `:${p.port}` : '';
      title.textContent = `${proto} • ${host}${port}`;
      info.appendChild(title);

      const sub = document.createElement('div');
      sub.style.fontSize = '11px';
      sub.style.color = 'var(--text-dim)';
      const cc = (p.country_code || '').toUpperCase();
      const cName = cc ? resolveCountryNameRU(p.country_name, cc) : '';
      let statusLabel = '⏳ Проверка';
      let statusCls = 'wait';
      if (p.parse_error) {
        statusLabel = '✕ Ошибка';
        statusCls = 'bad';
      } else if (isDead) {
        statusLabel = '✕ Офлайн';
        statusCls = 'bad';
      } else if (isOnline) {
        const prefix = p.is_active ? '★ ' : '🟢 ';
        const pingTxt = p.ping_ms > 0 ? `${p.ping_ms} мс` : 'Онлайн';
        const udpTxt = p.udp_supported ? ' + UDP' : '';
        statusLabel = `${prefix}${pingTxt}${udpTxt}`;
        statusCls = 'ok';
      }

      if (cName) {
        sub.appendChild(document.createTextNode(`${cName} • `));
      }
      const pill = document.createElement('span');
      pill.className = `proxy-status-pill ${statusCls}`;
      pill.textContent = statusLabel;
      sub.appendChild(pill);
      info.appendChild(sub);

      meta.appendChild(info);
      card.appendChild(meta);

      const btnRemove = document.createElement('button');
      btnRemove.className = 'btn-discard';
      btnRemove.title = 'Удалить прокси';
      btnRemove.textContent = '✕';
      btnRemove.addEventListener('click', () => removeCustomProxy(p.key || '', p.url || ''));
      card.appendChild(btnRemove);

      list.appendChild(card);
    });
  } catch (err) {
    console.warn('Custom proxies poll error:', err);
  }
}

function triggerImportProxiesTxt() {
  const input = document.getElementById('fileCustomProxiesTxt');
  if (!input) return;
  if (!input.dataset.bound) {
    input.dataset.bound = '1';
    input.addEventListener('change', () => {
      const file = input.files && input.files[0];
      if (!file) return;
      const msg = document.getElementById('customProxiesMsg');
      const reader = new FileReader();
      reader.onload = async () => {
        const content = String(reader.result || '').trim();
        input.value = '';
        if (!content) {
          if (msg) msg.textContent = '⚠ Выбранный файл пуст';
          return;
        }
        await submitCustomProxyBatch(content, msg);
      };
      reader.onerror = () => {
        input.value = '';
        if (msg) msg.textContent = '✕ Ошибка чтения файла';
      };
      reader.readAsText(file, 'UTF-8');
    });
  }
  input.click();
}

async function submitCustomProxyBatch(raw, msgEl) {
  if (msgEl) msgEl.textContent = '⏳ Импорт и проверка...';
  try {
    const res = await fetch('/api/custom-proxies/add', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ proxies: raw }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      if (msgEl) msgEl.textContent = `✓ Добавлено: ${data.added ?? 1}`;
      loadCustomProxies();
      refreshTopCountries();
      return true;
    }
    if (msgEl) msgEl.textContent = `Ошибка: ${data.error || 'не удалось добавить прокси'}`;
  } catch (err) {
    console.error('Add custom proxies error:', err);
    if (msgEl) msgEl.textContent = 'Ошибка соединения с ядром';
  }
  return false;
}

async function addCustomProxies() {
  const txt = document.getElementById('txtCustomProxies');
  const msg = document.getElementById('customProxiesMsg');
  if (!txt) return;
  const raw = txt.value.trim();
  if (!raw) return;

  const ok = await submitCustomProxyBatch(raw, msg);
  if (ok) {
    txt.value = '';
  }
}

async function removeCustomProxy(key, url) {
  try {
    await fetch('/api/custom-proxies/remove', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key, url }),
    });
    loadCustomProxies();
  } catch (err) {
    console.error('Remove custom proxy error:', err);
  }
}

async function loadSources() {
  try {
    const res = await fetch('/api/sources');
    const data = await res.json();
    const sources = Array.isArray(data) ? data : (data.sources || []);
    const list = document.getElementById('sourcesList');
    const count = document.getElementById('sourcesCount');
    if (count) count.textContent = sources.length;
    if (!list) return;

    if (sources.length === 0) {
      list.innerHTML = '<div style="color: var(--text-dim); padding: 10px; font-size: 12px;">Список подписок пуст.</div>';
      return;
    }

    list.innerHTML = '';
    sources.forEach((src) => {
      const url = typeof src === 'string' ? src : (src.url || '');
      const row = document.createElement('div');
      row.className = 'app-capsule';

      const label = document.createElement('span');
      label.style.fontSize = '11px';
      label.style.wordBreak = 'break-all';
      label.textContent = url;
      row.appendChild(label);

      const btn = document.createElement('button');
      btn.className = 'btn-discard';
      btn.textContent = '✕';
      btn.title = 'Удалить источник';
      btn.addEventListener('click', () => removeSource(url));
      row.appendChild(btn);

      list.appendChild(row);
    });
  } catch (err) {
    console.warn('Load sources error:', err);
  }
}

async function addSource() {
  const input = document.getElementById('txtNewSource');
  const msg = document.getElementById('sourceMsg');
  if (!input) return;
  const url = input.value.trim();
  if (!url) return;

  try {
    const res = await fetch('/api/sources/add', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      input.value = '';
      if (msg) msg.textContent = '✓ Источник добавлен';
      loadSources();
    } else {
      if (msg) msg.textContent = `Ошибка: ${data.error || 'неверный URL'}`;
    }
  } catch (err) {
    console.error('Add source error:', err);
    if (msg) msg.textContent = 'Ошибка соединения с ядром';
  }
}

async function removeSource(url) {
  try {
    await fetch('/api/sources/remove', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    });
    loadSources();
  } catch (err) {
    console.error('Remove source error:', err);
  }
}

async function refreshSources() {
  const msg = document.getElementById('sourceMsg');
  if (msg) msg.textContent = 'Обновление подписок...';
  try {
    await fetch('/api/scan', { method: 'POST' });
    await loadSources();
    if (msg) msg.textContent = '✓ Обновление запущено';
  } catch (err) {
    console.error('Refresh sources error:', err);
    if (msg) msg.textContent = 'Ошибка обновления';
  }
}

// ==================== CALIBRATION & TELEMETRY ====================

async function triggerCalibration() {
  const btn = document.getElementById('btnCalibrate');
  const msg = document.getElementById('calibStatusMsg');
  if (btn) btn.disabled = true;
  if (msg) {
    msg.textContent = '⏳ Выполнение калибровки шлюзов и сброс кэша DNS...';
    msg.className = 'smart-panel-msg';
  }
  try {
    const res = await fetch('/api/calibrate', { method: 'POST' });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      await refreshStatus();
      checkEgressIP(true);
      if (msg) {
        msg.textContent = '✓ ' + (data.message || 'Калибровка сетевых шлюзов запущена');
        msg.className = 'smart-panel-msg success';
      }
    } else if (msg) {
      msg.textContent = 'Ошибка: ' + (data.error || 'не удалось запустить калибровку');
      msg.className = 'smart-panel-msg error';
    }
  } catch (err) {
    console.error('Calibration error:', err);
    if (msg) {
      msg.textContent = 'Ошибка соединения с ядром';
      msg.className = 'smart-panel-msg error';
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

let cachedTelemetryEvents = [];

async function refreshTelemetry(force = false) {
  if (!force && activeTab !== 'tab-telemetry' && activeTab !== 'tab-home') return;
  try {
    const [statsRes, eventsRes] = await Promise.all([
      fetch('/api/telemetry/stats'),
      activeTab === 'tab-telemetry' ? fetch('/api/telemetry/events') : Promise.resolve(null),
    ]);
    if (statsRes && statsRes.ok) {
      const stats = await statsRes.json();
      const total = Number(stats.total_conns ?? stats.total ?? 0);
      const active = Number(stats.active_streams ?? stats.active ?? 0);
      const healed = Number(stats.auto_healed ?? stats.healed ?? 0);
      const anomalies = Number(stats.anomalies ?? 0);

      const elTotal = document.getElementById('tele-total-conns');
      const elActive = document.getElementById('tele-active-streams');
      const elHealed = document.getElementById('tele-autohealed');
      const elAnom = document.getElementById('tele-anomalies');
      if (elTotal) elTotal.textContent = String(total);
      if (elActive) elActive.textContent = String(active);
      if (elHealed) elHealed.textContent = String(healed);
      if (elAnom) elAnom.textContent = String(anomalies);

      const homeStats = document.getElementById('homeTeleStats');
      if (homeStats) homeStats.textContent = `${active} активных потоков • ${anomalies} сбоев`;
    }
    if (eventsRes && eventsRes.ok) {
      const events = await eventsRes.json();
      cachedTelemetryEvents = Array.isArray(events) ? events : (events.events || []);
      filterTelemetry();
    }
  } catch (err) {
    console.warn('Telemetry poll error:', err);
  }
}

function filterTelemetry() {
  const list = document.getElementById('telemetry-event-list');
  if (!list) return;

  const procQ = (document.getElementById('tele-filter-proc')?.value || '').trim().toLowerCase();
  const hostQ = (document.getElementById('tele-filter-host')?.value || '').trim().toLowerCase();
  const typeQ = (document.getElementById('tele-filter-type')?.value || '').trim().toUpperCase();

  const filtered = cachedTelemetryEvents.filter((ev) => {
    const proc = String(ev.process || ev.proc || '').toLowerCase();
    const host = String(ev.host || ev.target || '').toLowerCase();
    const status = String(ev.status || ev.type || '').toUpperCase();
    if (procQ && !proc.includes(procQ)) return false;
    if (hostQ && !host.includes(hostQ)) return false;
    if (typeQ && !status.includes(typeQ)) return false;
    return true;
  });

  if (filtered.length === 0) {
    list.innerHTML = '<div style="padding: 20px; text-align: center; color: #64748b;">Ожидание сетевой активности процессов...</div>';
    return;
  }

  list.innerHTML = '';
  filtered.slice(0, 100).forEach((ev) => {
    const row = document.createElement('div');
    row.className = 'app-capsule';
    row.style.marginBottom = '4px';

    const left = document.createElement('div');
    left.style.overflow = 'hidden';
    left.style.textOverflow = 'ellipsis';
    const proc = ev.process || ev.proc || 'system';
    const host = ev.host || ev.target || '—';
    left.innerHTML = `<strong>${escapeHtml(proc)}</strong> → <span style="color: var(--cyan);">${escapeHtml(host)}</span>`;

    const right = document.createElement('span');
    right.className = 'badge-mini';
    right.textContent = String(ev.status || ev.type || 'OK');

    row.appendChild(left);
    row.appendChild(right);
    list.appendChild(row);
  });
}

function resetTelemetryFilter() {
  const p = document.getElementById('tele-filter-proc');
  const h = document.getElementById('tele-filter-host');
  const t = document.getElementById('tele-filter-type');
  if (p) p.value = '';
  if (h) h.value = '';
  if (t) t.value = '';
  filterTelemetry();
}

// ==================== SMART AUTO-DETECT & SMARTDNS ====================

async function toggleSmartAutoDetect(enabled) {
  const chk = document.getElementById('chkSmartAutoDetect');
  const nextVal = typeof enabled === 'boolean' ? enabled : !(chk && chk.checked);
  try {
    const res = await fetch('/api/toggle-service', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ service: 'autodetect', enabled: nextVal }),
    });
    if (res.ok) {
      await refreshStatus();
    }
  } catch (err) {
    console.error('Toggle Smart Auto-Detect error:', err);
  }
}

async function toggleAutoSmartDNS(enabled) {
  const chk = document.getElementById('chkAutoSmartDNS');
  const nextVal = typeof enabled === 'boolean' ? enabled : !(chk && chk.checked);
  try {
    const res = await fetch('/api/toggle-service', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ service: 'autosmartdns', enabled: nextVal }),
    });
    if (res.ok) {
      await refreshStatus();
      await loadDnsHealth();
    }
  } catch (err) {
    console.error('Toggle Auto SmartDNS error:', err);
  }
}

function setCustomDnsMsg(text, isError = false) {
  const el = document.getElementById('customDnsMsg');
  if (!el) return;
  el.textContent = text;
  el.className = 'smart-panel-msg ' + (text ? (isError ? 'error' : 'success') : '');
}

async function loadDnsHealth() {
  try {
    const res = await fetch('/api/dns/health');
    if (!res.ok) return;
    const data = await res.json();
    renderDnsHealth(data);
  } catch (err) {
    console.warn('Load DNS health error:', err);
  }
}

async function probeDnsHealth() {
  const btn = document.getElementById('btnProbeDns');
  const wrap = document.getElementById('dnsHealthList');
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Проверка...';
  }
  if (wrap) {
    wrap.innerHTML = '<div class="dns-health-empty">Выполняется wire-DNS замер серверов...</div>';
  }
  try {
    const res = await fetch('/api/dns/probe', { method: 'POST' });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      renderDnsHealth(data);
      await refreshStatus();
    } else if (wrap) {
      wrap.innerHTML = `<div class="dns-health-empty" style="color: var(--ruby);">Ошибка: ${escapeHtml(data.error || 'не удалось проверить DNS')}</div>`;
    }
  } catch (err) {
    console.error('Probe DNS health error:', err);
    if (wrap) {
      wrap.innerHTML = '<div class="dns-health-empty" style="color: var(--ruby);">Ошибка соединения с ядром</div>';
    }
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Проверить DNS';
    }
  }
}

function renderDnsHealth(data) {
  const wrap = document.getElementById('dnsHealthList');
  if (!wrap) return;
  const endpoints = Array.isArray(data && data.endpoints) ? data.endpoints : [];
  if (endpoints.length === 0) {
    wrap.innerHTML = '<div class="dns-health-empty">Нет данных о DNS серверах. Нажмите «Проверить DNS».</div>';
    return;
  }

  let html = '<table class="dns-health-table"><thead><tr><th>Тип</th><th>Сервер</th><th>Статус</th><th style="text-align:right;">Задержка</th><th></th></tr></thead><tbody>';
  endpoints.forEach((ep) => {
    const kindRaw = String(ep.kind || ep.Kind || 'doh').toLowerCase();
    const kindLabel = kindRaw === 'smartdns' ? 'SmartDNS' : 'DoH';
    const url = String(ep.url || ep.URL || '');
    const name = String(ep.name || ep.Name || url || '—');
    const alive = Boolean(ep.alive !== undefined ? ep.alive : ep.Alive);
    const lat = Number(ep.latency_ms !== undefined ? ep.latency_ms : (ep.LatencyMs ?? 0));
    const isCustom = Boolean(ep.custom !== undefined ? ep.custom : ep.Custom);
    const latText = alive && lat > 0 ? `${lat} мс` : (lat > 0 ? `${lat} мс` : '0');
    const statusCls = alive ? 'online' : 'offline';
    const statusText = alive ? 'ALIVE' : 'DEAD';
    const errTip = ep.last_error || ep.LastError ? ` — ${ep.last_error || ep.LastError}` : '';

    html += `<tr>
      <td><span class="dns-kind-pill ${kindRaw === 'smartdns' ? 'smartdns' : ''}">${escapeHtml(kindLabel)}</span></td>
      <td title="${escapeHtml(url + errTip)}" style="max-width: 145px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtml(name)}</td>
      <td><span class="dns-alive-badge ${statusCls}" title="${escapeHtml(errTip)}">${statusText}</span></td>
      <td class="dns-latency-cell">${escapeHtml(latText)}</td>
      <td style="text-align:right;">${isCustom ? `<button type="button" class="dns-remove-btn" data-url="${escapeHtml(url)}" onclick="removeCustomDns(this.getAttribute('data-url'))" title="Удалить пользовательский DNS">✕</button>` : ''}</td>
    </tr>`;
  });
  html += '</tbody></table>';
  wrap.innerHTML = html;
}

async function addCustomDns() {
  const input = document.getElementById('txtCustomDnsUrl');
  const sel = document.getElementById('selCustomDnsKind');
  if (!input) return;
  const url = input.value.trim();
  const kind = sel ? sel.value : 'doh';
  if (!url) {
    setCustomDnsMsg('Введите https:// URL сервера DNS', true);
    return;
  }
  try {
    const res = await fetch('/api/dns/custom/add', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, kind }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      input.value = '';
      setCustomDnsMsg('✓ Пользовательский DNS добавлен', false);
      await loadDnsHealth();
      await refreshStatus();
    } else {
      setCustomDnsMsg(`Ошибка: ${data.error || 'неверный URL'}`, true);
    }
  } catch (err) {
    console.error('Add custom DNS error:', err);
    setCustomDnsMsg('Ошибка соединения с ядром', true);
  }
}

async function removeCustomDns(url) {
  if (!url) return;
  try {
    const res = await fetch('/api/dns/custom/remove', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    });
    if (res.ok) {
      setCustomDnsMsg('✓ Пользовательский DNS удалён', false);
      await loadDnsHealth();
      await refreshStatus();
    }
  } catch (err) {
    console.error('Remove custom DNS error:', err);
    setCustomDnsMsg('Ошибка удаления DNS', true);
  }
}

function setSmartDnsMsg(text, isError = false) {
  const el = document.getElementById('smartDnsMsg');
  if (!el) return;
  el.textContent = text;
  el.className = 'smart-panel-msg ' + (text ? (isError ? 'error' : 'success') : '');
}

async function saveSmartDns() {
  const input = document.getElementById('txtSmartDnsUrl');
  if (!input) return;
  const url = input.value.trim();
  try {
    const res = await fetch('/api/set-smart-dns', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      lastSyncedSmartDnsUrl = url;
      setSmartDnsMsg(url ? '✓ SmartDNS DoH URL сохранён' : '✓ SmartDNS отключён', false);
      await refreshStatus();
    } else {
      setSmartDnsMsg(`Ошибка: ${data.error || 'неверный URL (требуется https://...)'}`, true);
    }
  } catch (err) {
    console.error('Save SmartDNS error:', err);
    setSmartDnsMsg('Ошибка соединения с ядром', true);
  }
}

async function clearSmartDns() {
  const input = document.getElementById('txtSmartDnsUrl');
  if (input) input.value = '';
  await saveSmartDns();
}

async function probeDomainAutoDetect() {
  const input = document.getElementById('txtProbeDomain');
  const btn = document.getElementById('btnProbeDomain');
  const badge = document.getElementById('probeStatusBadge');
  const box = document.getElementById('probeResultBox');
  if (!input || !box) return;

  const domain = input.value.trim();
  if (!domain) {
    box.style.display = 'block';
    box.innerHTML = '<span style="color: var(--ruby);">Введите домен для проверки (например, gemini.google.com).</span>';
    return;
  }

  if (btn) btn.disabled = true;
  if (badge) {
    badge.textContent = 'ПРОВЕРКА...';
    badge.className = 'badge-mini';
  }
  box.style.display = 'block';
  box.innerHTML = '<span style="color: var(--text-dim);">Выполняется лесенка проверки (Direct → Desync → SmartDNS → Overseas)...</span>';

  try {
    const res = await fetch('/api/autodetect/probe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (badge) {
        badge.textContent = 'ОШИБКА';
        badge.className = 'badge-mini';
      }
      box.innerHTML = `<span style="color: var(--ruby);">Ошибка: ${escapeHtml(data.error || 'не удалось выполнить проверку')}</span>`;
      return;
    }

    const policy = data.policy || data.Policy || '—';
    const reason = data.probe_reason || data.reason || data.verdict || '—';
    const stickyNode = data.sticky_node_id || data.node_id || '—';
    const exitCountry = data.exit_country || data.verified_overseas_exit || '';

    const fmtMs = (v) => (typeof v === 'number' && v > 0) ? `${v} мс` : '—';
    const directMs = fmtMs(Number(data.direct_ms ?? 0));
    const desyncMs = fmtMs(Number(data.desync_ms ?? 0));
    const smartDnsMs = fmtMs(Number(data.smartdns_ms ?? 0));
    const overseasMs = fmtMs(Number(data.overseas_ms ?? 0));

    if (badge) {
      badge.textContent = String(policy).toUpperCase();
      badge.className = 'badge-mini active';
    }

    const exitCC = String(exitCountry || '').toUpperCase();
    const exitName = exitCC ? resolveCountryNameRU('', exitCC) : '';
    const exitPart = exitName ? ` (${escapeHtml(exitName)})` : '';
    box.innerHTML = `
      <div><strong>Домен:</strong> ${escapeHtml(data.domain || domain)} • <strong>Политика:</strong> <span style="color: var(--cyan);">${escapeHtml(policy)}${exitPart}</span></div>
      <div style="margin-top: 2px;"><strong>Причина:</strong> ${escapeHtml(reason)}</div>
      <div style="margin-top: 2px;"><strong>Sticky Node:</strong> <span style="font-family: var(--font-mono); color: #cbd5e1;">${escapeHtml(stickyNode)}</span></div>
      <div class="probe-row">
        <span class="probe-chip">Direct: ${escapeHtml(directMs)}</span>
        <span class="probe-chip">Desync: ${escapeHtml(desyncMs)}</span>
        <span class="probe-chip">SmartDNS: ${escapeHtml(smartDnsMs)}</span>
        <span class="probe-chip">Overseas: ${escapeHtml(overseasMs)}</span>
      </div>
    `;
    refreshStatus();
  } catch (err) {
    console.error('Probe domain error:', err);
    if (badge) {
      badge.textContent = 'СБОЙ';
      badge.className = 'badge-mini';
    }
    box.innerHTML = '<span style="color: var(--ruby);">Ошибка соединения с ядром</span>';
  } finally {
    if (btn) btn.disabled = false;
  }
}

// ==================== ANTIGRAVITY & EXTERNAL PROXY CONFLICTS ====================

const readinessHysteresisState = {
  browser: { wasReady: false, unhealthyTicks: 0 },
  ai: { wasReady: false, unhealthyTicks: 0 },
  ag: { wasReady: false, unhealthyTicks: 0 },
};

function isTransientReadinessReason(reason) {
  const clean = String(reason || '').trim().toLowerCase();
  if (!clean) return true;
  return (
    clean.includes('ожидан') ||
    clean.includes('перебор') ||
    clean.includes('подбор') ||
    clean.includes('провер') ||
    clean.includes('калибров') ||
    clean.includes('не выбран') ||
    clean.includes('нет активного зарубежного шлюза')
  );
}

function applyReadinessPillHysteresis(key, rawReady, isEnabled, canHoldTransient, readinessReason) {
  const st = readinessHysteresisState[key];
  if (!st) return Boolean(rawReady);
  if (!isEnabled) {
    st.wasReady = false;
    st.unhealthyTicks = 0;
    return false;
  }
  if (rawReady) {
    st.wasReady = canHoldTransient;
    st.unhealthyTicks = 0;
    return true;
  }
  if (canHoldTransient && st.wasReady && isTransientReadinessReason(readinessReason)) {
    st.unhealthyTicks += 1;
    if (st.unhealthyTicks < 2) {
      return true;
    }
  }
  st.wasReady = false;
  st.unhealthyTicks = 0;
  return false;
}

function setReadinessPill(id, stateClass, text, title) {
  const el = document.getElementById(id);
  if (!el) return;
  const nextClass = 'ready-pill ' + stateClass;
  if (el.className !== nextClass) el.className = nextClass;
  if (el.textContent !== text) el.textContent = text;
  const nextTitle = title || '';
  if (el.title !== nextTitle) el.title = nextTitle;
}

function renderReadinessTriplet(data) {
  const masterOn = Boolean(data.master_enabled);
  const overseasOn = data.overseas_enabled !== false;
  const aiRoutingOn = data.ai_routing !== false;
  const warmupDone = Boolean(data.warmup_done);
  const hunting = Boolean(data.is_background_hunting || data.is_scanning);

  const browserNodes = Number(data.browser_nodes_count ?? 0);
  const aiNodes = Number(data.ai_nodes_count ?? 0);
  const agNodes = Number(data.antigravity_allowed_nodes ?? 0);
  const restartReq = Boolean(data.antigravity_restart_required);
  const conflictTools = Array.isArray(data.active_conflict_tools)
    ? data.active_conflict_tools.filter(Boolean)
    : [];
  const readinessReason = typeof data.readiness_reason === 'string' ? data.readiness_reason.trim() : '';

  const readyBrowser = Boolean(data.ready_browser);
  const readyAi = Boolean(data.ready_ai);
  const readyAg = Boolean(data.ready_antigravity);
  const effectiveReadyBrowser = applyReadinessPillHysteresis(
    'browser',
    readyBrowser,
    masterOn,
    masterOn && warmupDone,
    readinessReason
  );
  const effectiveReadyAi = applyReadinessPillHysteresis(
    'ai',
    readyAi,
    masterOn && overseasOn && aiRoutingOn,
    masterOn && warmupDone && overseasOn && aiRoutingOn,
    readinessReason
  );
  const effectiveReadyAg = applyReadinessPillHysteresis(
    'ag',
    readyAg,
    masterOn && overseasOn && aiRoutingOn && !restartReq && conflictTools.length === 0,
    masterOn && warmupDone && overseasOn && aiRoutingOn && !restartReq && conflictTools.length === 0,
    readinessReason
  );
  const ytMediaRoute = typeof data.youtube_media_route === 'string' ? data.youtube_media_route.trim() : '';
  const ytSpeedMbps = Number(data.youtube_speed_mbps ?? 0);
  const ytSpeedPart = ytSpeedMbps > 0 ? ` (${ytSpeedMbps.toFixed(1)} Мбит/с)` : '';
  const ytFastSuffix = ytMediaRoute === 'overseas_fast' ? ` • YT: 4K Через быстрый шлюз${ytSpeedPart}` : '';

  if (!masterOn) {
    setReadinessPill('readyBrowserPill', 'off', '⚪ Браузер', 'Система остановлена');
  } else if (effectiveReadyBrowser) {
    setReadinessPill(
      'readyBrowserPill',
      'ok',
      '🟢 Браузер',
      (readyBrowser
        ? `Браузер готов (рабочих узлов: ${browserNodes})`
        : 'Браузер: проверка переключения шлюза...') + ytFastSuffix
    );
  } else if (hunting || !warmupDone) {
    setReadinessPill(
      'readyBrowserPill',
      'wait',
      '🟡 Подбор',
      (readinessReason
        ? `${readinessReason} (узлов: ${browserNodes})`
        : `Калибровка браузерного пула (узлов: ${browserNodes})...`) + ytFastSuffix
    );
  } else {
    setReadinessPill(
      'readyBrowserPill',
      'warn',
      '🟡 Подбор',
      (readinessReason || `Недостаточно рабочих узлов для браузера (${browserNodes})`) + ytFastSuffix
    );
  }

  if (!masterOn || !overseasOn || !aiRoutingOn) {
    setReadinessPill(
      'readyAiPill',
      'off',
      '⚪ ИИ',
      !masterOn
        ? 'Система остановлена'
        : (!overseasOn ? 'Зарубежный туннель отключён' : 'Маршрутизация ИИ отключена')
    );
  } else if (effectiveReadyAi) {
    setReadinessPill(
      'readyAiPill',
      'ok',
      '🟢 ИИ / Нейросети',
      readyAi
        ? `ИИ и нейросети готовы (AI-чистых узлов: ${aiNodes})`
        : 'ИИ / Нейросети: проверка переключения шлюза...'
    );
  } else if (hunting || !warmupDone) {
    setReadinessPill(
      'readyAiPill',
      'wait',
      '🟡 Подбор',
      readinessReason
        ? `${readinessReason} (найдено: ${aiNodes})`
        : `Поиск AI-чистых узлов (найдено: ${aiNodes})...`
    );
  } else {
    setReadinessPill(
      'readyAiPill',
      'warn',
      '🟡 Подбор',
      readinessReason || `Нет AI-чистых узлов (${aiNodes}) — проверьте подписки или запустите сканирование`
    );
  }

  if (!masterOn || !overseasOn || !aiRoutingOn) {
    setReadinessPill(
      'readyAgPill',
      'off',
      '⚪ Antigravity',
      !masterOn
        ? 'Система остановлена'
        : (!overseasOn ? 'Зарубежный туннель отключён' : 'Маршрутизация ИИ отключена')
    );
  } else if (restartReq || conflictTools.length > 0) {
    const reason = restartReq
      ? (readinessReason || 'Перезапустите Antigravity IDE для применения прокси')
      : `Активен конфликт внешнего прокси: ${conflictTools.join(', ')}`;
    setReadinessPill(
      'readyAgPill',
      'warn',
      restartReq ? '⚠ Перезапуск IDE' : '⚠ Конфликт',
      reason
    );
  } else if (effectiveReadyAg) {
    setReadinessPill(
      'readyAgPill',
      'ok',
      '🟢 Antigravity',
      readyAg
        ? `Antigravity готов (подходящих узлов: ${agNodes})`
        : 'Antigravity: проверка переключения шлюза...'
    );
  } else if (hunting || !warmupDone) {
    setReadinessPill(
      'readyAgPill',
      'wait',
      '🟡 Подбор',
      readinessReason
        ? `${readinessReason} (узлов: ${agNodes})`
        : `Подготовка пула Antigravity (узлов: ${agNodes})...`
    );
  } else {
    setReadinessPill(
      'readyAgPill',
      'warn',
      '⚠ Подбор',
      readinessReason || `Нет подходящих зарубежных узлов для Antigravity (${agNodes})`
    );
  }
}

function renderAntigravityAndConflicts(data) {
  renderReadinessTriplet(data);
  const agNodes = Number(data.antigravity_allowed_nodes ?? 0);
  const agCountries = Number(data.antigravity_countries_count ?? 0);
  const udpNodes = Number(data.udp_nodes_verified ?? 0);
  const udpTarget = Number(data.udp_nodes_target ?? 8) || 8;
  const aiClean = Number(data.ai_clean_nodes ?? 0);
  const desyncPool = Number(data.desync_pool_count ?? 0);
  const desyncTarget = Number(data.desync_target_count ?? 31) || 31;
  const dohAlive = Number(data.doh_alive_count ?? data.alive_doh_count ?? 0);
  const smartDnsAlive = Number(data.smartdns_alive_count ?? data.alive_smart_dns_count ?? 0);
  const fastSpeedNodes = Number(data.fast_speed_nodes ?? 0);
  const minSpeedTarget = Number(data.min_speed_target_mbps ?? 15) || 15;
  const minUploadTarget = Number(data.min_upload_target_mbps ?? 15) || 15;
  const tier0PoolCount = Number(data.tier0_pool_count ?? 0);
  const comfortPoolCount = Math.max(0, Number(data.comfort_pool_count ?? 0) || 0);
  const emergencyPoolCount = Number(data.emergency_pool_count ?? 0);
  const readinessReason = typeof data.readiness_reason === 'string' ? data.readiness_reason.trim() : '';
  const agReady = data.ready_antigravity !== undefined
    ? Boolean(data.ready_antigravity)
    : Boolean(data.antigravity_ready !== undefined ? data.antigravity_ready : agNodes > 0);
  const geminiProtected = data.gemini_region_protected !== false;

  const badge = document.getElementById('homeAntigravityBadge');
  if (badge) {
    if (agReady && agNodes > 0) {
      badge.textContent = `Готов • ${agNodes}`;
      badge.className = 'badge-mini active';
      badge.title = '';
    } else if (Boolean(data.antigravity_restart_required)) {
      badge.textContent = 'Перезапуск IDE';
      badge.className = 'badge-mini warn';
      badge.title = readinessReason || 'Перезапустите Antigravity IDE для применения прокси';
    } else {
      badge.textContent = agNodes > 0 ? `Подбор • ${agNodes}` : 'Нет узлов';
      badge.className = 'badge-mini warn';
      badge.title = readinessReason || '';
    }
  }

  const label = document.getElementById('antigravityStatusLabel');
  if (label) {
    if (agReady && agNodes > 0) {
      label.textContent = `Готов • ${agNodes} узлов / ${agCountries} стран • Clean IP: ${aiClean} • UDP: ${udpNodes}/${udpTarget}`;
      label.style.color = '#94a3b8';
    } else {
      const reasonSuffix = readinessReason ? `${readinessReason} • ` : '';
      label.textContent = `⚠ ${reasonSuffix}Узлов: ${agNodes} • Clean IP: ${aiClean} • UDP: ${udpNodes}/${udpTarget}`;
      label.style.color = '#fbbf24';
    }
  }

  const ytMediaRoute = typeof data.youtube_media_route === 'string' ? data.youtube_media_route.trim() : '';
  const ytSpeedMbps = Number(data.youtube_speed_mbps ?? 0);
  const ytSpeedPart = ytSpeedMbps > 0 ? ` (${ytSpeedMbps.toFixed(1)} Мбит/с)` : '';
  const ytRouteSuffix = ytMediaRoute === 'overseas_fast'
    ? ` • YT: 4K Через быстрый шлюз${ytSpeedPart}`
    : '';

  let speedPoolPart;
  if (tier0PoolCount > 0) {
    const subParts = [];
    if (comfortPoolCount > 0) subParts.push(`Комфорт: ${comfortPoolCount}`);
    if (emergencyPoolCount > 0) subParts.push(`Резерв: ${emergencyPoolCount}`);
    speedPoolPart = `Tier 0: ${tier0PoolCount}` + (subParts.length > 0 ? ` (${subParts.join(', ')})` : '');
  } else if (comfortPoolCount > 0) {
    speedPoolPart = `Комфорт: ${comfortPoolCount} (≥8/4M)` + (emergencyPoolCount > 0 ? ` (Резерв: ${emergencyPoolCount})` : '');
  } else if (emergencyPoolCount > 0) {
    speedPoolPart = `Резерв: ${emergencyPoolCount} (Tier 0: 0)`;
  } else {
    speedPoolPart = `Tier 0: 0 • ≥${minSpeedTarget}M: ${fastSpeedNodes}`;
  }
  const poolModeTooltip = tier0PoolCount > 0
    ? (comfortPoolCount > 0
      ? `Режим пула: Tier 0 (↓≥${minSpeedTarget} / ↑≥${minUploadTarget} Мбит/с): ${tier0PoolCount}, комфорт: ${comfortPoolCount}, резерв: ${emergencyPoolCount}`
      : `Режим пула: Tier 0 (↓≥${minSpeedTarget} / ↑≥${minUploadTarget} Мбит/с): ${tier0PoolCount}, резерв: ${emergencyPoolCount}`)
    : (comfortPoolCount > 0
      ? `Режим пула: Комфорт (${comfortPoolCount} узлов ≥8/4 Мбит/с${emergencyPoolCount > 0 ? `, резерв: ${emergencyPoolCount}` : ''}, Tier 0: 0)`
      : (emergencyPoolCount > 0
        ? `Режим пула: Резервный (${emergencyPoolCount} узлов ≥1.5 Мбит/с, Tier 0: 0)`
        : `Режим пула: Tier 0 (↓≥${minSpeedTarget} / ↑≥${minUploadTarget} Мбит/с): 0, ≥${minSpeedTarget}M: ${fastSpeedNodes}`));

  const tgwsReady = Boolean(data.tgws_ready);
  const tgwsPing = Number(data.tgws_ping_ms ?? 0);
  const masqueReady = Boolean(data.masque_ready);
  const masquePing = Number(data.masque_ping_ms ?? 0);
  const masqueMode = typeof data.masque_mode === 'string' && data.masque_mode ? data.masque_mode : 'usque/WARP';
  const tgwsPart = tgwsReady ? `TGWS: ${tgwsPing > 0 ? tgwsPing + 'мс' : 'OK'}` : 'TGWS: ожид.';
  const masquePart = masqueReady ? `WARP: ${masquePing > 0 ? masquePing + 'мс' : 'OK'}` : 'WARP: ожид.';
  let channelPart = 'Каналы: авто';
  if (Array.isArray(data.channel_tools) && data.channel_tools.length > 0) {
    const picks = data.channel_tools
      .filter((item) => item && item.channel && item.active_tool)
      .map((item) => `${item.channel}→${item.active_tool}`);
    if (picks.length > 0) {
      channelPart = `Каналы: ${picks.slice(0, 4).join(' | ')}`;
    }
  }

  const autonomyLabel = document.getElementById('autonomyPoolLabel');
  if (autonomyLabel) {
    autonomyLabel.textContent = `DPI-пул: ${desyncPool}/${desyncTarget} • DNS: ${dohAlive} DoH / ${smartDnsAlive} SmartDNS • ${speedPoolPart}${ytRouteSuffix} • ${tgwsPart} • ${masquePart}`;
    const aiProtectionNote = geminiProtected ? ' • Защита региона Gemini / Google AI активна' : '';
    autonomyLabel.title = `${poolModeTooltip}${aiProtectionNote} • ${channelPart} (${masqueMode} строго изолирован от Antigravity, Google, Claude и OpenAI)`;
  }

  const tools = Array.isArray(data.active_conflict_tools) ? data.active_conflict_tools.filter(Boolean) : [];
  const deadTails = Boolean(data.dead_tails_present);
  const restartReq = Boolean(data.antigravity_restart_required);
  const lastCleanup = String(data.last_conflict_cleanup || data.last_cleanup_summary || '').trim();

  updateConflictBannerUI(tools, deadTails, restartReq, lastCleanup);

  const chkTakeover = document.getElementById('chkAutoTakeover');
  if (chkTakeover && data.auto_takeover_conflicts !== undefined && Date.now() - lastTakeoverToggleAt >= 2500) {
    chkTakeover.checked = Boolean(data.auto_takeover_conflicts);
  }
}

function updateConflictBannerUI(tools, deadTails, restartReq, lastCleanup) {
  const banner = document.getElementById('agConflictBanner');
  const txt = document.getElementById('agConflictText');
  if (!banner || !txt) return;

  const hasConflict = (tools && tools.length > 0) || Boolean(deadTails);
  banner.classList.remove('clean', 'has-conflict', 'restart-required');
  if (restartReq) {
    banner.classList.add('restart-required');
  } else if (hasConflict) {
    banner.classList.add('has-conflict');
  } else {
    banner.classList.add('clean');
  }

  const parts = [];
  if (tools && tools.length > 0) {
    parts.push(`⚠ Активны внешние прокси: ${tools.join(', ')}.`);
  } else if (deadTails) {
    parts.push('⚠ Найдены остаточные хвосты AG Tool / NekoBox (переменные среды или правила NRPT).');
  } else {
    parts.push('✓ Конфликтов AG Tool / NekoBox не обнаружено.');
  }

  if (restartReq) {
    parts.push('🔄 Требуется перезапуск Antigravity IDE / Language Server, чтобы сбросить унаследованный прокси.');
  }
  if (lastCleanup) {
    parts.push(`Очистка: ${lastCleanup}`);
  }
  txt.textContent = parts.join(' ');
}

async function cleanupConflicts(force = true) {
  const btn = document.getElementById('btnCleanupConflicts');
  const txt = document.getElementById('agConflictText');
  if (btn) {
    btn.disabled = true;
    btn.textContent = '⏳ Очистка хвостов...';
  }
  try {
    const res = await fetch('/api/conflicts/cleanup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ force: Boolean(force) }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      const tools = Array.isArray(data.active_tools) ? data.active_tools.filter(Boolean) : [];
      const deadTails = Boolean(data.dead_tails_present);
      const restartReq = Boolean(data.antigravity_restart_required);
      const summary = String(data.last_cleanup_summary || 'Хвосты AG Tool / NekoBox очищены').trim();
      updateConflictBannerUI(tools, deadTails, restartReq, summary);
      await refreshStatus();
    } else if (txt) {
      txt.textContent = `Ошибка очистки: ${data.error || 'не удалось выполнить очистку конфликтов'}`;
    }
  } catch (err) {
    console.error('Cleanup conflicts error:', err);
    if (txt) {
      txt.textContent = 'Ошибка соединения с ядром при очистке конфликтов';
    }
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = '🧹 Очистить хвосты AG Tool / NekoBox';
    }
  }
}

async function toggleAutoTakeover(enabled) {
  const chk = document.getElementById('chkAutoTakeover');
  const nextVal = typeof enabled === 'boolean' ? enabled : !(chk && chk.checked);
  lastTakeoverToggleAt = Date.now();
  try {
    const res = await fetch('/api/toggle-takeover', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: nextVal }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      if (chk && data.auto_takeover_conflicts !== undefined) {
        chk.checked = Boolean(data.auto_takeover_conflicts);
      }
      const tools = Array.isArray(data.active_tools) ? data.active_tools.filter(Boolean) : [];
      const deadTails = Boolean(data.dead_tails_present);
      const restartReq = Boolean(data.antigravity_restart_required);
      const summary = String(data.last_cleanup_summary || '').trim();
      updateConflictBannerUI(tools, deadTails, restartReq, summary);
      await refreshStatus();
    } else if (chk) {
      chk.checked = !nextVal;
    }
  } catch (err) {
    console.error('Toggle auto takeover error:', err);
    if (chk) chk.checked = !nextVal;
  }
}

let appUpdateCheckInFlight = false;
async function checkAppUpdate() {
  if (appUpdateCheckInFlight || appUpdateRequestInFlight) return;
  appUpdateCheckInFlight = true;
  const vBadges = document.querySelectorAll('.badge-version');
  vBadges.forEach((b) => {
    b.classList.add('checking');
    b.title = 'Проверка обновлений...';
  });
  const btn = document.getElementById('btnAppUpdate');
  const txt = document.getElementById('txtAppUpdate');
  if (btn && btn.style.display !== 'none' && btn.classList.contains('retry')) {
    btn.disabled = true;
    if (txt) txt.textContent = 'Проверка...';
  }
  try {
    const res = await fetch('/api/update/check?async=1', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    await res.json().catch(() => ({}));
  } catch (err) {
    console.warn('Check app update error:', err);
  } finally {
    appUpdateCheckInFlight = false;
    vBadges.forEach((b) => b.classList.remove('checking'));
    await refreshStatus();
  }
}

function onAppUpdateButtonClick() {
  const ready = Boolean(currentConfig && currentConfig.update_ready);
  const installing = Boolean(currentConfig && currentConfig.update_installing);
  if (ready || installing) {
    installAppUpdate();
  } else {
    checkAppUpdate();
  }
}

let appUpdateRequestInFlight = false;
async function installAppUpdate() {
  if (appUpdateRequestInFlight) return;
  const btn = document.getElementById('btnAppUpdate');
  const txt = document.getElementById('txtAppUpdate');
  appUpdateRequestInFlight = true;
  if (btn) {
    btn.disabled = true;
    btn.classList.add('installing');
  }
  if (txt) {
    txt.textContent = 'Установка...';
  }
  try {
    const res = await fetch('/api/update/install', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      appUpdateRequestInFlight = false;
      if (btn) {
        btn.disabled = false;
        btn.classList.remove('installing');
      }
      if (txt) {
        txt.textContent = 'Обновить';
      }
      if (btn) {
        btn.title = `Ошибка обновления: ${data.error || res.statusText}`;
      }
      await refreshStatus();
      return;
    }
    if (txt) {
      txt.textContent = `Обновление v${String(data.version || '').replace(/^v/, '')}...`;
    }
  } catch (err) {
    console.error('Install app update error:', err);
    appUpdateRequestInFlight = false;
    if (btn) {
      btn.disabled = false;
      btn.classList.remove('installing');
    }
  }
}

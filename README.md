# EwwoNet для Windows — Автономный ускоритель интернета и умной маршрутизации

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D6?style=flat-square&logo=windows)](#)
[![Version](https://img.shields.io/badge/Version-v2.10.266-22C55E?style=flat-square)](https://github.com/UpDate0909/EwwoNetWindows/releases)
[![Core](https://img.shields.io/badge/Core-Go%201.27%20%2B%20C%23%20WinForms-00ADD8?style=flat-square)](#стек-технологий-и-инженерные-решения)
[![Telegram](https://img.shields.io/badge/Telegram-%40UpDate0909-26A5E4?style=flat-square&logo=telegram)](https://t.me/UpDate0909)
[![Donate](https://img.shields.io/badge/%D0%9F%D0%BE%D0%B1%D0%BB%D0%B0%D0%B3%D0%BE%D0%B4%D0%B0%D1%80%D0%B8%D1%82%D1%8C-%D0%9D%D0%B0%20%D0%BA%D0%BE%D1%84%D0%B5-FF6B6B?style=flat-square)](https://ewwonet.ewwo.workers.dev/donate/)

> **Официальный репозиторий релизов Windows-версии EwwoNet.**  
> **Мобильная версия для Android:** [UpDate0909/EwwoNetAndroid](https://github.com/UpDate0909/EwwoNetAndroid)  
> **Официальный сайт:** [ewwonet.ewwo.workers.dev](https://ewwonet.ewwo.workers.dev/)  
> **Разработчик:** [@UpDate0909](https://t.me/UpDate0909) · [Поблагодарить / На кофе ☕](https://ewwonet.ewwo.workers.dev/donate/)

> *Исходный код открыт по лицензии **Source-Available** ([LICENSE](LICENSE)): можно свободно изучать архитектуру, запускать тесты и собирать для личного некоммерческого использования. Коммерческое использование, перебрендирование и перепродажа запрещены.*

---

## Что это за проект

**EwwoNet** — кроссплатформенный программный комплекс сетевой оптимизации, ускорения соединений, интеллектуальной маршрутизации и защиты DNS, полностью спроектированный и реализованный **одним разработчиком**.

Программа работает по принципу «установил и забыл»: автоматически исследует сетевую среду пользователя, подбирает оптимальные каналы и DNS-резолверы, разделяет локальный и внешний трафик по независимым полосам (lanes), обходит деградацию соединений и сама поддерживает себя в актуальном состоянии.

---

## Скачивание и автообновление

- **Актуальный установщик Windows x64:** [Releases → EwwoNet_v2.10.266_Setup.exe](https://github.com/UpDate0909/EwwoNetWindows/releases/latest)
- **Установка:** запустите `EwwoNet_v2.10.266_Setup.exe` — мастер сам настроит службу, ярлыки, запись в «Программах и компонентах» и запустит программу.
- **Обновление по воздуху (OTA):**
  - В фоне проверяет манифест `/api/latest`, скачивает новую версию из GitHub Releases / официального сайта и проверяет `SHA-256`, размер и PE-заголовок `MZ`.
  - Показывает уведомление с кнопкой **«Обновить»**.
  - Если пользователь не нажал кнопку сразу, при **следующем запуске** программа повторно проверяет файл `updates/pending_update.json` и безопасно применяет обновление автоматически (`/silent /install /launch`, с защитой от зацикливания до 2 попыток).

---

## Какие программы и сервисы работают стабильно

EwwoNet автоматически подбирает независимые маршруты и стратегии для разных классов трафика:

- **Видео и стриминг:** `YouTube` (веб, `Shorts`, прямые эфиры, `4K`), медиа-потоки `googlevideo.com` — с самообучающимся подбором стратегий TCP/TLS-сегментации и автоматическим переключением при зависании.
- **ИИ-сервисы и инструменты разработки:** `Google Gemini` (включая десктопное приложение `Gemini.exe`), `Antigravity` / `CloudCode`, `ChatGPT` / `OpenAI`, `Claude` / `Anthropic`, `Perplexity`, `Grok`, `DeepSeek`, `Qwen` — с изоляцией OAuth-сессий Google от сторонних ИИ-сервисов.
- **Браузеры и веб-приложения:** `Chrome`, `Edge`, `Firefox`, `Yandex`, `ZennoBrowser` и др. — с корректным исключением локальных адресов (`localhost`, `[::1]`, `.local`, LAN) и резервным копированием/откатом системных настроек.
- **Мессенджеры и приложения:** `Telegram` (разделение MTProto `tgws` и обычного HTTPS), `Discord`, `WhatsApp` и любые другие программы на ПК.
- **Универсальный Compatibility-релей:** автоматическое обнаружение «мёртвых» локальных портов от ранее установленных сетевых утилит/патчеров (`*_PROXY`, `--proxy-server`, маркеры в профиле) и прозрачный приём их трафика без правки чужих файлов.
- **Российские и локальные ресурсы:** сайты РФ (`ya.ru`, банки, госуслуги, локальная сеть) идут напрямую без замедления.

---

## Архитектура системы

```mermaid
flowchart TD
    Apps["Приложения Windows<br/>(Браузеры, YouTube, Gemini.exe, ИИ, Telegram, игры)"] --> Entry["Точки захвата трафика<br/>WinTUN / gVisor Netstack · Mixed Proxy :9090 · Compatibility Relays"]
    Entry --> Classify["Классификатор трафика и DNS<br/>DoH/SmartDNS :53 · NRPT · Reverse DNS Cache · SNI Peek (ML-KEM)"]
    Classify --> Direct["Прямой канал (Direct)<br/>РФ-сайты, LAN, mDNS/LLMNR/NBNS"]
    Classify --> Desync["Канал оптимизации TLS/TCP<br/>WinDivert Kernel DPI · ByeDPI Socket Pool (31 стратегия)"]
    Classify --> Oversea["Защищённый внешний пул<br/>VLESS / Reality / VMess / Trojan / Hysteria2 / TUIC v5 / AnyTLS / SS2022 / AmneziaWG / MASQUE"]
    Classify --> AI["Изолированный канал ИИ и OAuth<br/>Отдельные пулы Google/Gemini и сторонних ИИ-провайдеров"]
    Core["Подсистемы автономности"] --> KB["База знаний с TTL 20 мин<br/>(исключение ложных банов)"]
    Core --> Harvester["Параллельный сбор и E2E-проверка узлов<br/>(TCP ping + TLS/uTLS + GeoIP + скорость + AI/CF/Gemini probes)"]
    Core --> Updater["Фоновый OTA-обновлятор<br/>GitHub Releases + SHA-256 + PE MZ + Auto-Apply on Launch"]
```

---

## Стек технологий и инженерные решения

Проект объединяет несколько языков и низкоуровневых сетевых стеков, созданных одним инженером:

| Слой | Языки и технологии | Что реализовано |
| --- | --- | --- |
| **Сетевое ядро** | `Go 1.27`, `gVisor Netstack`, `WinTUN` | Полноценный userspace TCP/UDP-стек, перехват пакетов, Zero-Leak IPv6-обработка, потоковое проксирование HTTP/HTTPS/SOCKS5 |
| **Протоколы транспорта** | `uTLS`, `QUIC / HTTP3`, `AmneziaWG`, `MASQUE (CONNECT-IP)` | Поддержка `VLESS` (XHTTP/gRPC/WS/Reality), `VMess`, `Trojan`, `Hysteria2`, `TUIC v5`, `AnyTLS`, `Shadowsocks / SS2022`, `AmneziaWG / WireGuard`, `SOCKS5`, `HTTP`, `TGWS` |
| **Оптимизация DPI / TLS** | `WinDivert 2.2`, `IP_TTL` Disorder, `MSG_OOB`, `TLS Record Split` | Ранжированный пул из 31 стратегии с автоматической ротацией при зависании медиа-потоков и фоновым аудитом |
| **DNS-подсистема** | `DoH` (RFC 8484), `SmartDNS`, `NRPT`, `LLMNR / mDNS / NBNS` | Гонка резолверов, защита от циклических дедлоков (bootstrap-IP без OS `GetAddrInfoW`), корректный откат DNS при выходе и `/uninstall` |
| **Автообнаружение и совместимость** | `WinAPI`, `WinInet`, `Toolhelp32`, `Registry` | Динамический Compatibility-релей мёртвых локальных портов, безопасное резервное копирование/восстановление прокси и политик браузера |
| **Настольный UI и инсталлятор** | `C#`, `.NET Framework / WinForms` | Системный трей с watchdog, нативное окно без лагов, встроенный веб-дашборд (`HTML/CSS/JS`), единый графический установщик и чистый деинсталлятор |
| **Обновление и инфраструктура** | `Cloudflare Workers`, `D1`, `GitHub Releases` | Стриминг релизов без лимита размера статических файлов, проверка `SHA-256`, фоновая загрузка с резервным каналом и авто-применением |

### Политика маршрутизации по странам
- **Чёрный список (строго исключаются):** `RU`, `BY`, `CN`, `IR`, `KP`.
- **Приоритетные страны:** `DE`, `NL`, `FR`, `SE`, `US`, `GB`, `AT`, `PL`, `JP`, `FI`.
- **Принцип безотказности:** никаких жёстких «белых списков» — при нехватке приоритетных узлов используются любые доступные узлы мира вне чёрного списка.

---

## Связанные проекты и контакты

- 📱 **Android-версия:** [UpDate0909/EwwoNetAndroid](https://github.com/UpDate0909/EwwoNetAndroid)
- 🌐 **Официальный сайт:** [https://ewwonet.ewwo.workers.dev/](https://ewwonet.ewwo.workers.dev/)
- 💬 **Telegram разработчика:** [@UpDate0909](https://t.me/UpDate0909)
- ☕ **Поблагодарить / На кофе:** [https://ewwonet.ewwo.workers.dev/donate/](https://ewwonet.ewwo.workers.dev/donate/)

---

*© 2026 EwwoNet · Разработано соло-инженером [@UpDate0909](https://t.me/UpDate0909). Публикуется как официальная витрина релизов и инженерное портфолио.*

---

## Сборка из исходников и тесты

Требования: **Go 1.27+**, **Windows 10/11 x64**, **.NET Framework / csc.exe** (встроен в Windows).

```powershell
# Проверка и юнит-тесты Go-ядра
go vet ./...
go test ./...

# Сборка установщика dist\EwwoNet_v2.10.266_Setup.exe
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\package_setup.ps1
```

## Лицензия
Распространяется под лицензией [EwwoNet Source-Available License v1.0](LICENSE).  
Автор и разработчик: **[@UpDate0909](https://t.me/UpDate0909)** · [Поблагодарить / На кофе ☕](https://ewwonet.ewwo.workers.dev/donate/)
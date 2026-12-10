# PryWarp — WARP for Android (WARP для Android)

**Выборочный Cloudflare WARP для Android без root.** Направляет выбранные сайты и приложения через локальный **Cloudflare WARP** в `user-space` на базе **AmneziaWG (`mihomo`)** — без ручной настройки конфигов, сторонних серверов и влияния на пинг в играх или банковских приложениях.

Например, при лагах или буферизации **Twitch** (стримы 1080p60, клипы, записи VOD), **Spotify**, **ChatGPT**, **Gemini** или других сервисов их можно добавить в список в один тап — и они будут стабильно работать. Остальной трафик смартфона продолжает идти напрямую.

> Есть также десктопная версия для браузера на Windows: **[PryWarp — WARP for Browser](https://github.com/pryanus/PryWarp-WARP-for-Browser)** (формат экспорта/импорта JSON полностью совместим между ПК и Android).

---

## Основные возможности

- **Чистый список по умолчанию:** приложение не навязывает предвключённые сайты — вы сами выбираете нужные сервисы из «Рекомендованных» (ChatGPT, Twitch, Spotify, Gemini и др.) или добавляете любой домен вручную.
- **Любые сайты и автоматические CDN:** при добавлении одного корневого домена все поддомены и медиа-CDN подтягиваются автоматически (офлайн-база на 274 сервиса, включая 27+ точных узлов Twitch VOD и аудио-CDN Spotify + кнопка сканера `CDN` для редких сайтов).
- **Маршрутизация по приложениям:** выберите любое установленное приложение с телефона — направить через WARP (с автоматическим подключением его API-доменов) или полностью исключить из VPN (например, банки, локальные сервисы и онлайн-игры).
- **Переключение режимов в 1 тап:** «Только избранные сайты» ↔ «Все сайты через WARP» на главном экране, из шторки уведомлений и через плитку быстрых настроек (Quick Settings).
- **Автоматическая стабильность:** 4 профиля `AmneziaWG 1.5` (включая высокоэнтропийные профили без статических сигнатур), пул из 18 проверенных узлов Cloudflare WARP с автовыбором самого быстрого, автоматический `MTU 1280`, keepalive и быстрое переподключение при смене `Wi-Fi ↔ 4G/LTE`.
- **Обновления с GitHub:** встроенная автопроверка новых версий через GitHub Releases (с подбором подходящего APK под архитектуру устройства).

---

## Скачать и установить v1.0.0

> **[Скачать готовый APK (Releases → v1.0.0)](https://github.com/pryanus/PryWarp-WARP-for-Android/releases/tag/v1.0.0)** — сборка и ручная регистрация аккаунтов не требуются.

| Файл | Для каких устройств | Размер | SHA-256 |
| --- | --- | --- | --- |
| **`PryWarp-Android-v1.0.0-arm64.apk`** | Большинство современных смартфонов Android (`arm64-v8a`, Android 8.0+) | ~29.4 МБ | `4D9C73DE84F01761E5297485ECC1ACA625E53DC8E6F69FF17F47F0273985E17E` |
| **`PryWarp-Android-v1.0.0-universal.apk`** | Универсальная сборка (`arm64-v8a` + 32-bit `armeabi-v7a`) | ~52.8 МБ | `662D600C0EF9FB62A5E4396973F20391D37B290FEB450CC71F2F8B37EC228F11` |

1. Скачайте **`PryWarp-Android-v1.0.0-arm64.apk`** (если на старом 32-битном устройстве система напишет «Приложение не установлено», используйте `universal`).
2. Установите APK и нажмите **«Включить»** — приложение само зарегистрирует анонимный ключ Cloudflare WARP и поднимет локальный туннель.
3. Выберите нужные сервисы из «Рекомендованных» (например, **Spotify**, **Twitch**, **ChatGPT**, **Gemini**) или введите домен вручную.

> **Совет для Xiaomi / Redmi / MIUI:** чтобы оболочка MIUI не завершала фоновый VPN через 10–15 минут при выключенном экране, откройте в **Настройках PryWarp → Фоновая работа 24/7 → Настроить** и выберите *«Контроль активности → Нет ограничений»*.

---

## Как это работает (под капотом)

### 1. Ядро Cloudflare WARP (`MetaCubeX/mihomo`, AmneziaWG 1.5)
- В приложение встроено нативное Go-ядро на базе **[MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)** (`MIT License`), собранное через `gomobile` с Android-флагами `with_gvisor,cmfa` (работает полностью в `user-space` без root).
- При первом запуске приложение само генерирует пару ключей `X25519` локально на устройстве (приватный ключ никогда не покидает телефон) и анонимно регистрирует бесплатное устройство в официальном API Cloudflare (`api.devices.cloudflare.com` / `zero-trust-client.cloudflareclient.com` / `api.cloudflareclient.com` по пулу из 24+ официальных Anycast-адресов и 5 HTTPS-портов + динамический DNS).
- Используются 4 профиля `AmneziaWG 1.5` и пул из **18 проверенных узлов** по 11 подсетям с автоматическим `url-test` (сам выбирает самый быстрый узел по реальной задержке и держит стабильное соединение).

### 2. Локальный `VpnService` без root и точечный Split Tunneling
- Android `VpnService` передаёт файловый дескриптор TUN напрямую в `gVisor`-стек ядра `mihomo`.
- **`FakeIP` + `SNI Sniffer` (TLS / HTTP / QUIC):** маршрутизация работает точно по доменам, даже если приложение использует DoH или сторонний DNS.
- **Per-App маршрутизация (`PROCESS-NAME` + `addDisallowedApplication`):** выбранные приложения идут через WARP вместе с их API-доменами, а исключённые приложения полностью обходят VPN на уровне ОС (нулевое влияние на локальные банки и игры).
- **Устойчивость в фоне:** сервис помечен `stopWithTask="false"`, отслеживает переключения сети (`Wi-Fi ↔ 4G/LTE`) через `ConnectivityManager.NetworkCallback`, держит `persistent-keepalive: 20` и автоматически восстанавливает узел при обрыве.

### 3. Приватность и минимальные разрешения
- Никаких сторонних серверов, аккаунтов, аналитики или телеметрии (подробности в [PRIVACY.md](PRIVACY.md)).
- Минимальные права в `AndroidManifest.xml`: без `QUERY_ALL_PACKAGES`, без доступа к хранилищу, контактам, камере и геолокации.

---

## Сборка из исходников (для разработчиков)

Требования: **Go 1.24+**, `gomobile`, **JDK 17**, **Android SDK 35**, **Android NDK 27**, **Gradle 8.11+**.

```bash
git clone https://github.com/pryanus/PryWarp-WARP-for-Android.git
cd PryWarp-WARP-for-Android

# 1. Собрать Go-ядро (mihomo + gVisor + Android cmfa)
cd core
go test -v ./...
gomobile bind -target="android/arm64,android/arm" -androidapi 26 -tags "with_gvisor,cmfa" -ldflags "-s -w" -o ../app/libs/prywarpcore.aar .

# 2. Прогнать Android-тесты, lint и собрать APK
cd ..
gradle testDebugUnitTest lintRelease assembleRelease
```

---

## Благодарности и использованные компоненты

- **[MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)** (`MIT`) — сетевое ядро user-space, поддержка `AmneziaWG 1.5`, `FakeIP`, `SNI Sniffer`, `url-test` и Android `cmfa` TUN.
- **[amnezia-vpn/amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go)** (в составе `mihomo`) — реализация протокола `AmneziaWG 1.5`.
- **[google/gvisor](https://github.com/google/gvisor)** (в составе `mihomo`) — user-space TCP/IP стек для работы `VpnService` без root.
- **[golang.org/x/mobile (`gomobile`)](https://pkg.go.dev/golang.org/x/mobile)** (`BSD-3-Clause`) — компиляция Go-ядра в Android AAR (`arm64-v8a` и `armeabi-v7a`).
- **[Android Jetpack Compose & Material 3](https://developer.android.com/compose)** (`Apache-2.0`) — нативный интерфейс приложения.
- **[PryWarp — WARP for Browser](https://github.com/pryanus/PryWarp-WARP-for-Browser)** (`MIT`) — база доменов/CDN (274 сервиса, включая узлы Twitch VOD и Spotify), архитектура ротации узлов и совместимый формат JSON-правил.

---

## Популярные сценарии и теги поиска

- **WARP для Android:** варп для андроид, WARP for Android, PryWarp Android, Cloudflare WARP для Android без root, AmneziaWG для Android, mihomo Android, локальный WARP клиент на телефон, бесплатный Cloudflare WARP APK, авторегистрация ключа WARP на телефоне.
- **Twitch, Spotify и AI без лагов на Android:** лагает Твич на телефоне, тормозит Twitch на Android, буферизация стримов Twitch 1080p60, фикс лагов Твича, Twitch lag fix Android, Spotify через WARP на Android, ChatGPT на Android через WARP, Gemini на Android через WARP, SoundCloud, Notion.
- **Выборочный VPN и split tunneling:** выборочный VPN для Android, раздельное туннелирование на Android (split tunneling), прокси только для выбранных сайтов и приложений, VPN только для нужных приложений без влияния на банки и игры, исключение приложений из VPN, точечная маршрутизация доменов на Android.

[English](README.md) | **Русский** | [中文](README.zh-CN.md)

# WinMaster — Портативный очиститель ПК, глубокая проверка и активная защита Windows 10/11

**WinMaster** — это открытый, доказательный инструмент **очистки ПК, глубокой диагностики и активной защиты Windows 10/11** на базе PowerShell 5.1 и сценариев для ИИ-ассистентов. Разверните его на **любом** ПК, чтобы находить скрытый мусор, устаревшие пакеты DriverStore, предустановленный хлам Windows, майнеры и скрытый автозапуск — и безопасно всё исправлять со **100% автоматическими бэкапами и скриптами отката**.

---

## Быстрый старт

### Установка в 1 команду (на любом ПК с Windows 10/11)

```powershell
irm https://raw.githubusercontent.com/artemka121212/winmaster/main/install.ps1 | iex
```

В выбранную папку (по умолчанию `%USERPROFILE%\WinMaster`):

```powershell
$env:WINMASTER_DIR = "C:\WinMaster"
irm https://raw.githubusercontent.com/artemka121212/winmaster/main/install.ps1 | iex
```

### Ручная установка через Git

```powershell
git clone https://github.com/artemka121212/winmaster.git C:\WinMaster
cd C:\WinMaster
.\Setup-WinMaster.cmd
```

---

## Главный сценарий: «Запусти проверку» -> Обратимый Admin Fix

1. **Глубокая 5-уровневая проверка (Read-Only):**
   - Запустите **`Run-Checkup.cmd`**, выполните `Invoke-WinMasterCheckup` или напишите ИИ-ассистенту: **`Запусти проверку`** / **`Run a check`**
   - Проверяет 5 слоёв без изменения ОС:
     1. **Безопасность, вирусы и майнеры:** неподписанные процессы в рискованных каталогах, GPU-вычисления, порты Stratum, LOLBins, нестандартные WMI-подписки, отладчики IFEO, `hosts`/прокси/принудительные расширения браузеров, неподписанные драйверы ядра, Defender и Брандмауэр.
     2. **Скрытый автозапуск и хлам Windows:** ключи автозагрузки, UWP `State=2`, сторонние задачи Планировщика, сироты `TaskCache`, сторонние службы и предустановленные Appx-пакеты.
     3. **Глубокий мусор и DriverStore:** системный/пользовательский Temp, WER, CrashDumps, кэш Windows Update, Delivery Optimization, архивы установщиков GPU (`ota-artifacts`/`Downloader`), забытые папки `*-updater`, **только кэши** браузеров (cookies/пароли не трогаются), Корзина, устаревшие неактивные дубликаты OEM-драйверов, логи CBS/WinSxS и опциональные кэши разработки.
     4. **Железо, SSD и стабильность:** SMART-статус дисков, расписание SSD ReTrim (`ScheduledDefrag`), пулы памяти ядра, критические события Event Log за 7 дней (`KP41`, `WHEA`, `TDR 4101`, `BugCheck`, реальные падения приложений).
     5. **Дрейф эталона и QA скриптов:** сверка с эталонной конфигурацией + проверка синтаксиса PS 5.1 AST и контракта безопасности.
2. **Обратимое исправление в 1 клик (от имени Администратора):**
   - Запустите **`Fix-Checkup.cmd`** (самоповышение UAC PowerShell), чтобы проверить скрытые исключения Defender и активные угрозы, безопасно освободить место и удалить дубликаты OEM-драйверов, восстановить настройки, по желанию очистить dev-кэши / выполнить `DISM /StartComponentCleanup` и интерактивно поместить подозрительные файлы в карантин `.\backups\CheckupFix_<ts>\quarantine\`.
   - Каждый запуск сохраняет бэкапы ключей/задач и автоматически генерирует **`Rollback-CheckupFix_<ts>.ps1`**.

---

## Практические результаты (какие действия к чему приводят)

| Действие | Типичный измеримый результат |
|---|---|
| Очистка архивов установщиков GPU (`ota-artifacts` / `Downloader`) и забытых папок `*-updater` | Освобождение **5–15+ ГБ** на системном диске без влияния на программы |
| Очистка кэшей браузеров (без cookies) + Temp/WER/WU/Корзина + дубликаты OEM-драйверов + `DISM /StartComponentCleanup` | Освобождение **3–12 ГБ** без потери паролей и без статтеров в играх (шейдеры сохраняются) |
| Опциональная очистка кэшей разработки (`npm`, `pip`, `uv`, conda/rattler, NuGet, Go) | Освобождение **5–30+ ГБ** на машинах разработчиков |
| Включение отключённого еженедельного TRIM (`ScheduledDefrag`) + запуск NVMe ReTrim | Поддерживает скорость записи SLC-кэша и низкий износ SSD |
| Удаление ненужных Appx-лент/виджетов Win11 + отключение веб-поиска WebView2 и Edge Startup Boost | На **400–600 МБ** меньше фоновой RAM после перезагрузки; быстрее отклик Пуска/Поиска |
| Устранение двойного автозапуска, мёртвых служб и перевод неиспользуемых драйверов автозагрузки в `Demand` | Быстрее загрузка, меньше фоновых пробуждений, меньше поверхность атаки |
| Отключение энергосбережения PHY на проводной сетевой карте (`EEE`, `PowerSavingMode`, `GigaLite`) | Устранение микрозадержек и джиттера сети при выходе адаптера из сна |

Подробный разбор и сравнение с плацебо-твиками: **[docs/ru/RESULTS_AND_IMPACT.md](docs/ru/RESULTS_AND_IMPACT.md)** · [English](docs/RESULTS_AND_IMPACT.md) · [中文](docs/zh-CN/RESULTS_AND_IMPACT.md)

---

## Контракт безопасности (`AGENTS.md` + `safety-guard.mjs`)

1. **Без потери данных и 100% обратимость:** перед изменением реестра делается экспорт `.reg`, подозрительные файлы переносятся в карантин `.\backups\*\quarantine\*.quarantined`, а шейдерные кэши GPU (`DXCache`/`GLCache`) и cookies/пароли браузеров сохраняются по умолчанию.
2. **Никаких опасных «твиков»:** запрещено отключать Windows Defender, добавлять широкие исключения на корень диска/`.exe`/`.ps1`, отключать Брандмауэр Windows, Изоляцию ядра (VBS/HVCI), Windows Update (`wuauserv`), `BITS`, `CryptSvc` и файл подкачки.
3. **Независимость от локали и совместимость с PS 5.1:** никакого парсинга локализованного текста; Pure-ASCII скрипты на GUID, hex-значениях и CIM/WMI.

---

## Документация

- **Результаты и влияние действий:** [Русский](docs/ru/RESULTS_AND_IMPACT.md) · [English](docs/RESULTS_AND_IMPACT.md) · [中文](docs/zh-CN/RESULTS_AND_IMPACT.md)
- **Playbook:** [Русский](docs/ru/WINMASTER_PLAYBOOK.md) · [English](docs/WINMASTER_PLAYBOOK.md) · [中文](docs/zh-CN/WINMASTER_PLAYBOOK.md)
- **Разбор BSOD:** [Русский](docs/ru/bsod_troubleshooting.md) · [English](docs/bsod_troubleshooting.md) · [中文](docs/zh-CN/bsod_troubleshooting.md)
- **Коды Event Viewer:** [Русский](docs/ru/event_ids.md) · [English](docs/event_ids.md) · [中文](docs/zh-CN/event_ids.md)
- **Шпаргалка сисадмина:** [Русский](docs/ru/sysadmin_cheatsheet.md) · [English](docs/sysadmin_cheatsheet.md) · [中文](docs/zh-CN/sysadmin_cheatsheet.md)

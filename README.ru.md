[English](README.md) | **Русский** | [中文](README.zh-CN.md)

# WinMaster — Портативное рабочее пространство ИИ-сисадмина для Windows 10/11

**WinMaster** — это портативный инженерный проект, который превращает ИИ-ассистента в системного администратора уровня Enterprise Windows Sysadmin. Разверните его на **любом** ПК с Windows 10/11, чтобы автоматически создать профиль локального железа, провести глубокий read-only аудит в 10 слоях, применять только доказанные и 100% обратимые оптимизации и всегда получать свежие улучшения через Git.

---

## Быстрая установка (1 команда на любом новом ПК)

Откройте **PowerShell** на новом компьютере с Windows 10/11 и выполните:

```powershell
irm https://raw.githubusercontent.com/artemka121212/winmaster/main/install.ps1 | iex
```

Установка в выбранную папку (по умолчанию используется `%USERPROFILE%\WinMaster`):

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

Что автоматически делает установщик (строго **без изменения** настроек ОС):
1. Клонирует или скачивает WinMaster в выбранную директорию.
2. Определяет CPU, RAM, GPU, диски, активные сетевые адаптеры, статус VBS/HVCI, HAGS и текущую схему питания, создавая локальный файл `.agents/rules/01_workstation_profile.md`.
3. Запускает `scripts/diagnostics/Invoke-DeepSystemAudit.ps1` и сохраняет первичный 10-слойный снимок системы в `.\logs\DeepAudit_*.json`.

---

## Первый промпт для ИИ-агента

Откройте установленную папку WinMaster в Antigravity (или другой ИИ-IDE) и напишите:

> `Прочитай START.ru.md и проведи первичный аудит системы без внесения изменений.`

---

## Постоянное обновление без потери настроек вашего ПК

Локальный профиль и артефакты конкретного ПК добавлены в `.gitignore`:
- `.agents/rules/01_workstation_profile.md` — карта железа и применённых твиков именно этого ПК
- `.\backups\` — локальные `.reg`-экспорты и бэкапы конфигураций
- `.\logs\` — локальные отчёты аудита, логи и ETW-трассировки

Чтобы получить новые навыки, проверки безопасности и диагностические скрипты на любом ПК, просто обновитесь через Git:

```powershell
git pull --ff-only
.\scripts\Initialize-WinMaster.ps1 -SkipAudit -NoPause
```

*(Повторный запуск `Initialize-WinMaster.ps1` обновит данные о железе, сохранив раздел `Applied Tweaks` нетронутым.)*

---

## Архитектура проекта

```text
<winmaster_root>/
├── .agents/
│   ├── plugins/winmaster-suite/ # Хук SessionStart, PreToolUse safety-guard и 2 субагента по запросу
│   ├── rules/                   # Автогенерируемый локальный 01_workstation_profile.md (в gitignore)
│   └── skills/                  # 6 специализированных навыков + справочники references/
│       ├── win-diagnostics/     # BSOD, KP41, WHEA, SMART, сигнал/шум Event Log, ETW/WPR
│       ├── win-hardware-internals/ # Скрытые powercfg GUID, GPU MSI-X/HAGS, NVMe/NTFS, фильтр плацебо
│       ├── win-bloat-hygiene/   # Матрица автозапуска, сироты TaskCache, службы, DriverStore
│       ├── win-network/         # Свойства NIC, TCP-стек, VPN-туннели, триаж сети
│       ├── win-repair/          # DISM, SFC, сброс кэша Windows Update, режимы UAC
│       └── win-tweak-factory/   # Стандарт обратимых Apply/Rollback скриптов и PS 5.1 AST QA
├── docs/                        # База знаний (EN в корне, ru/, zh-CN/)
├── scripts/
│   ├── diagnostics/             # Read-only движки аудита и SessionStart-телеметрия
│   ├── maintenance/             # Безопасная очистка и настройка UAC
│   ├── optimization/            # Dry-run оптимизатор и скрипты отката
│   ├── Initialize-WinMaster.ps1 # Универсальный профилировщик и инициализатор ПК
│   └── WinMaster.psm1           # Корневой PowerShell-модуль
├── templates/                   # Шаблон профиля рабочей станции
├── backups/                     # Локальные бэкапы реестра (в gitignore)
├── logs/                        # Локальные логи и JSON-отчёты (в gitignore)
├── AGENTS.md                    # Системный контракт безопасности
├── START.md / START.ru.md / START.zh-CN.md # Инструкции запуска для ИИ-агента
└── install.ps1                  # Установщик и обновлятор в 1 команду
```

---

## Контракт безопасности (`AGENTS.md` + `safety-guard.mjs`)

1. **Read-Only по умолчанию:** никаких изменений ОС без явного подтверждения пользователя.
2. **100% обратимость:** перед изменением реестра выполняется `reg export` в `.\backups\`, а каждый твик оформляется парой `Apply-*.ps1` и `Rollback-*.ps1` / `.cmd`.
3. **Запрет плацебо и опасных твиков:** контролируется правилами `AGENTS.md` и хуком `PreToolUse` (`safety-guard.mjs`) — запрещено отключать `wuauserv`, `BITS`, `CryptSvc`, Windows Defender, Core Isolation (VBS/HVCI) и Windows Firewall.
4. **Независимость от локали и PS 5.1:** никакого парсинга локализованного текста из `powercfg`, `netsh` или `schtasks` — только GUID, hex-значения, CIM/WMI и Pure-ASCII скрипты.

---

## Командлеты PowerShell (`scripts/WinMaster.psm1`)

```powershell
Import-Module .\scripts\WinMaster.psm1 -Force
```

- `Get-WinMasterHealth` — быстрый неразрушающий аудит (диски, RAM, службы, Delivery Optimization).
- `Invoke-WinMasterDeepAudit` — полный 10-слойный read-only аудит (`.\logs\DeepAudit_*.json`).
- `Get-WinMasterPowerHidden` — чтение скрытых `powercfg`-параметров по GUID/hex (`AC`/`DC`).
- `Get-WinMasterEventSummary` — группировка ошибок/предупреждений `System` (сигнал против шума).
- `Test-WinMasterNetwork` — проверка адаптеров, DNS и доступности сети.
- `Invoke-WinMasterCleanup` — безопасная очистка кэшей и CrashDumps (`-IncludeWindowsUpdateCache` по желанию).
- `Optimize-WinMasterStorage` — автоопределение SSD/NVMe дисков и запуск `-ReTrim`.
- `Test-WinMasterAdmin` — проверка прав администратора.

---

## Документация

- **Playbook:** [English](docs/WINMASTER_PLAYBOOK.md) · [Русский](docs/ru/WINMASTER_PLAYBOOK.md) · [中文](docs/zh-CN/WINMASTER_PLAYBOOK.md)
- **Разбор BSOD:** [English](docs/bsod_troubleshooting.md) · [Русский](docs/ru/bsod_troubleshooting.md) · [中文](docs/zh-CN/bsod_troubleshooting.md)
- **Коды Event Viewer:** [English](docs/event_ids.md) · [Русский](docs/ru/event_ids.md) · [中文](docs/zh-CN/event_ids.md)
- **Шпаргалка сисадмина:** [English](docs/sysadmin_cheatsheet.md) · [Русский](docs/ru/sysadmin_cheatsheet.md) · [中文](docs/zh-CN/sysadmin_cheatsheet.md)

[English](README.md) | **Русский** | [中文](README.zh-CN.md)

# WinMaster v3 — Read-Only-First агентный инструментарий диагностики, оптимизации и обратимого обслуживания Windows 10/11

[![WinMaster CI](https://github.com/artemka121212/winmaster/actions/workflows/winmaster-ci.yml/badge.svg)](https://github.com/artemka121212/winmaster/actions/workflows/winmaster-ci.yml)
[![Release](https://img.shields.io/github/v/release/artemka121212/winmaster?include_prereleases&label=Release)](https://github.com/artemka121212/winmaster/releases)
[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-blue)](SECURITY.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **Сначала только отчёт — без изменений системы.** Права администратора **не запрашиваются** на этапе диагностики — только если вы сами решите запустить исправление или твик, **после** предварительного просмотра списка изменений (`-WhatIfPlan` / `-PreviewOnly`) и с автоматическими бэкапами и откатом.

**WinMaster** — это открытый, свободный от телеметрии и основанный на фактах **агентный инструментарий системного администратора Windows 10/11** на базе Pure-ASCII PowerShell (5.1 и 7+), 15 модульных CIM/WMI-движков анализа, 100% офлайнового 15-панельного дашборда и структурированных сценариев для ИИ-ассистентов (`AGENTS.md` / `GEMINI.md`, 8 навыков, 3 read-only субагента и fail-closed хук безопасности `PreToolUse`).

Работает с любым ИИ-ассистентом (Antigravity, Codex, Claude Code, Cursor, Gemini CLI) **или полностью автономно без ИИ-аккаунта**.

---

## Доверие и проверка — чего WinMaster никогда не делает

Не верьте на слово — **проверяйте каждый шаг** ([SECURITY.md](SECURITY.md)):

- **Ноль телеметрии и отправки данных:** WinMaster не собирает и никуда не отправляет отчёты, логи, дампы, конфигурацию железа или статистику использования.
- **Прозрачный минимум сети:** read-only проверки (`Check-PC.cmd`), все 19 маршрутов диагностики и 15-панельный офлайн-дашборд (`Open-Dashboard.cmd`) делают **ноль исходящих сетевых запросов** (без CDN, внешних скриптов и автообновлений). Сеть используется только при явной загрузке из GitHub (`install.ps1`), диагностике доступности (`Test-WinMasterNetwork`) или явно одобренном обслуживании Windows Update / `winget`.
- **Не трогает личные файлы и кэш шейдеров:** не затрагивает cookies, сохранённые пароли, закладки, личные папки `Documents`/`Pictures`/`Desktop` и шейдерные кэши GPU (`DXCache`/`GLCache`). Поиск установщиков по умолчанию ограничен только `Downloads` и известными кэшами обновлений.
- **Никогда не ослабляет защиту Windows:** запрещено отключать Defender (`WinDefend`/`MDCoreSvc`), добавлять широкие исключения на корень диска/`.exe`/`.ps1`, отключать Брандмауэр (`mpssvc`), Изоляцию ядра (`VBS`/`HVCI`), Windows Update (`wuauserv`/`BITS`/`CryptSvc`) и системный `pagefile.sys` (контролируется в коде, CI и fail-closed хуке `safety-guard.mjs`).
- **Удаляется одной папкой:** никаких фоновых демонов, скрытых служб и автозапуска после read-only проверок. Удалите папку WinMaster — в системе ничего не останется.
- **Проверяемые релизы и CI:** каждый коммит проходит двойной AST-анализ (PS 5.1 + PS 7+), `PSScriptAnalyzer`, `-StrictRelease` и 100+ изолированных поведенческих тестов в GitHub Actions. Релизы содержат чистый ZIP, `SHA256SUMS.txt`, ссылку на хеш в VirusTotal и криптографическую **аттестацию сборки GitHub Actions** (`actions/attest-build-provenance`).

---

## Установка (сначала проверяемые способы)

### Вариант 1 (Рекомендуется) — ZIP из GitHub Releases с проверкой хеша/аттестации или `git clone`

Скачайте архив и `SHA256SUMS.txt` из **[GitHub Releases](https://github.com/artemka121212/winmaster/releases)**, проверьте целостность и начните с read-only отчёта:

```powershell
# 1. Сверьте SHA-256 с SHA256SUMS.txt со страницы релиза
(Get-FileHash .\WinMaster-v3.0.0.zip -Algorithm SHA256).Hash.ToLower()

# 2. Опционально: криптографическая проверка сборки GitHub Actions
gh attestation verify .\WinMaster-v3.0.0.zip --owner artemka121212
```

Или клонируйте открытый текстовый исходный код через Git:

```powershell
git clone https://github.com/artemka121212/winmaster.git C:\WinMaster
cd C:\WinMaster
.\Check-PC.cmd          # Сначала только read-only отчёт (без прав администратора)
```

*(Опционально запустите `.\Setup-WinMaster.cmd` один раз, чтобы создать локальный gitignored-профиль железа `.agents/rules/01_workstation_profile.md` и локальный `config/baseline.json`.)*

### Вариант 2 — «Сначала посмотреть, потом запустить» (`install.ps1`)

```powershell
irm https://raw.githubusercontent.com/artemka121212/winmaster/main/install.ps1 -OutFile install.ps1
notepad install.ps1     # прочитайте скрипт перед запуском
.\install.ps1
```

### Вариант 3 — Короткая команда (для тех, кто уже проверил скрипт)

```powershell
irm https://raw.githubusercontent.com/artemka121212/winmaster/main/install.ps1 | iex
# Произвольная папка: $env:WINMASTER_DIR = "C:\WinMaster"
```

---

## Порядок работы: Read-Only отчёт -> Dry-Run предпросмотр -> Обратимый Fix -> Откат

1. **Read-Only отчёт (без UAC и изменений):** запустите **`Check-PC.cmd`**, откройте **`Open-Dashboard.cmd`** (100% офлайн 15-панельный RU/EN дашборд) или напишите ИИ-ассистенту обычным языком («Проверь ПК», «Быстро проверь ПК», «Проверь ПК, но пропусти телеметрию», «Проверь память», «Проверь автозагрузку», «Что такое HAGS?»).
2. **Dry-Run предпросмотр до любых изменений:**
```powershell
.\scripts\maintenance\Invoke-WinMasterFix.ps1 -ReportPath .\logs\Checkup_<id>.json -ExpectedScanId <id> -ExpectedPlanSha256 <sha256> -WhatIfPlan
.\scripts\Apply-HardwareOptimization.ps1 -PreviewOnly
```
3. **Явное исправление и откат с защитой от перезаписи ваших правок:** **`Fix-Checkup.cmd`** проверяет `ScanId`, `PlanSha256`, SID и свежесть отчёта, пишет бэкапы и `journal.json` в `backups\`, а **`Invoke-WinMasterJournalRollback.ps1`** безопасно откатывает изменения (`-DryRun` поддерживается).

---

## Ключевые подсистемы WinMaster v3

- **19 независимых лёгких маршрутов диагностики + 43 read-only ИИ-интента** с ленивой загрузкой модулей, изоляцией сбоев провайдеров и прямым CIM (без тяжёлых CDXML-модулей).
- **Единая модель инвентаризации и 5-корзинный учёт процессов:** стабильный `AppId`, разделение самостоятельных приложений, SDK/рантаймов и библиотек `npm`/`pip`, нулевой двойной счёт RAM, атомарное SHA-256 хранилище снимков и анти-ложные удаления.
- **Гранулярная автозагрузка и интеллект ресурсов:** `StartupApproved`, атрибуция дубликатов автозапуска, согласование VRAM (WDDM + `nvidia-smi`), опциональный лёгкий продольный сэмплер и контролируемые A/B-замеры.
- **Приватность и опциональная телеметрия приложений:** 43 записи каталога (31 документированный opt-out, 9 защищённых границ безопасности, 3 честных `Unsupported`/`ManualVerification` — ноль выдуманных адаптеров), приоритет групповых политик, отслеживание дрейфа после обновлений и аккуратное редактирование JSON/INI/XML/`prefs.js`.
- **Глубокий поиск установщиков (NTFS `FileId`/жёсткие ссылки/без гидратации облачных файлов) и 6-уровневое безопасное хранилище** с карантинным откатом.
- **Доказательный системный тюнинг (18 областей, 7 отклонённых мифов-плацебо, 8 профилей), 23 класса инцидентов, 12 исходов ремонта и планировщик, где безопасность всегда выше оценки оптимизации.**

---

## Документация

- **Безопасность, доверие и проверка:** [SECURITY.md](SECURITY.md)
- **Справочник команд и откатов:** [docs/COMMAND_REFERENCE.md](docs/COMMAND_REFERENCE.md)
- **Быстрый старт:** [Русский](START.ru.md) · [English](START.md) · [中文](START.zh-CN.md)
- **Результаты и влияние действий:** [Русский](docs/ru/RESULTS_AND_IMPACT.md) · [English](docs/RESULTS_AND_IMPACT.md) · [中文](docs/zh-CN/RESULTS_AND_IMPACT.md)
- **Playbook:** [Русский](docs/ru/WINMASTER_PLAYBOOK.md) · [English](docs/WINMASTER_PLAYBOOK.md) · [中文](docs/zh-CN/WINMASTER_PLAYBOOK.md)
- **BSOD / Event IDs / Шпаргалка:** [BSOD](docs/ru/bsod_troubleshooting.md) · [Event IDs](docs/ru/event_ids.md) · [Cheatsheet](docs/ru/sysadmin_cheatsheet.md)

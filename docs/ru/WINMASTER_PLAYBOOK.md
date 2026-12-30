[English](../WINMASTER_PLAYBOOK.md) | **Русский** | [中文](../zh-CN/WINMASTER_PLAYBOOK.md)

# Инженерный Playbook WinMaster

Руководство по развёртыванию, эксплуатации и постоянному обновлению портативного рабочего пространства ИИ-сисадмина для Windows 10/11.

---

## 1. Ключевые принципы

WinMaster объединяет возможности ИИ-ассистента со строгими протоколами надёжности Windows:
- **Сначала Read-Only:** любая диагностика начинается с неразрушающего сбора телеметрии (`CIM/WMI`, Event Viewer, SMART, ETW, `powercfg /qh`).
- **Факты вместо догадок:** применяются только доказанные и измеримые улучшения (Tier-1 матрица в `.agents/skills/win-hardware-internals/references/evidence_vs_placebo.md`).
- **100% обратимость:** перед любым изменением реестра/служб выполняется экспорт в `.\backups\` и создаётся пара `Apply-*.ps1` + `Rollback-*.ps1`.
- **Никакого «Snake Oil»:** ключевые службы и защита ОС (`wuauserv`, `BITS`, `CryptSvc`, Windows Defender, Core Isolation / HVCI, Windows Firewall) защищены контрактом `AGENTS.md` и хуком `safety-guard.mjs`.

---

## 2. Рекомендуемый набор CLI-утилит

Для максимальной глубины диагностики на новой рабочей станции установите стандартные инструменты через `winget`:

```powershell
winget install --id Microsoft.PowerShell --source winget
winget install --id Microsoft.WindowsTerminal --source winget
winget install --id Microsoft.Sysinternals --source winget
winget install --id Git.Git --source winget
```

*(Все базовые скрипты WinMaster при этом на 100% совместимы со встроенным Windows PowerShell 5.1 и написаны в Pure ASCII.)*

---

## 3. Портативный рабочий цикл на любом новом ПК

1. **Клонирование или проверяемый архив из Releases (сначала Read-Only):**
   ```powershell
   git clone https://github.com/artemka121212/winmaster.git C:\WinMaster
   cd C:\WinMaster
   .\Setup-WinMaster.cmd   # Создаёт локальный .agents/rules/01_workstation_profile.md (в .gitignore)
   .\Check-PC.cmd          # Строго read-only проверка (обычный пользователь, без UAC)
   ```
   *(Также можно скачать аттестованный ZIP + `SHA256SUMS.txt` из GitHub Releases или сначала прочитать `install.ps1` перед запуском.)*
2. **Анализ автономно или с ИИ-агентом:** откройте `Open-Dashboard.cmd` либо откройте папку в ИИ-IDE и напишите «Проверь ПК» (или следуйте `START.ru.md`).
3. **Предпросмотр и осознанное применение:** проверьте dry-run (`-WhatIfPlan` / `-PreviewOnly`), точные ключи, эффект и план отката, и подтвердите только нужные пункты.
4. **Регулярное обновление без потери настроек:**
   ```powershell
   git pull --ff-only
   .\scripts\Initialize-WinMaster.ps1 -SkipAudit -NoPause
   ```
   Поскольку `01_workstation_profile.md`, `.\backups\` и `.\logs\` находятся в `.gitignore`, новые навыки, проверки безопасности и скрипты аудита подтягиваются без конфликтов с локальным состоянием ПК.

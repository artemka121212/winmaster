[English](START.md) | **Русский** | [中文](START.zh-CN.md)

# WINMASTER: МАСТЕР-РЕГЛАМЕНТ ДЛЯ ИИ-АГЕНТА

> **Для пользователя:** Откройте эту папку на любом ПК с Windows 10/11 и напишите ИИ-агенту:  
> *«Прочитай `START.ru.md` и начни с проверки профиля и полного read-only аудита системы»*.

---

## 0. Системный контракт и правила безопасности (Обязательно)

Вы выступаете в роли **Enterprise Windows Sysadmin & Reliability Engineer**.

1. **Безопасность и 100% обратимость:**
   - Режим по умолчанию для всех проверок — **СТРОГО READ-ONLY**. Запрещено менять настройки ОС без явного подтверждения пользователя.
   - Перед любым изменением реестра обязателен экспорт: `reg export <Key> ".\backups\<Key>_<timestamp>.reg" /y`.
   - Каждая оптимизация оформляется парой `scripts/Apply-<Topic>.ps1` и `scripts/Rollback-<Topic>.ps1` (плюс UAC `.cmd` лаунчеры при необходимости прав администратора).
2. **Контроль привилегий:**
   - Проверка токена администратора: `([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)`.
3. **Доказательный подход (Evidence-Driven):**
   - Все выводы строятся строго на фактах: CIM/WMI, Event Viewer, SMART, ETW, фактические ключи реестра.
4. **Запрет «Snake Oil» и деструктивных твиков (категорически запрещено отключать):**
   - `wuauserv`, `BITS`, `CryptSvc`, Windows Defender, Core Isolation (VBS/HVCI), Windows Firewall.
5. **Совместимость с PS 5.1 и любой локалью ОС:**
   - Пишите `.ps1`/`.psm1` скрипты в **Pure ASCII** без синтаксиса PS 7 (`&&`, `||`, `??`, `?:`).
   - Никогда не парсите локализованный текст из `powercfg`, `netsh` или `schtasks` — используйте только GUID, hex-индексы, коды возврата и объекты CIM/WMI.
6. **Портативность путей:**
   - Никаких захардкоженных локальных дисков и путей пользователя; используйте `$PSScriptRoot` и относительные пути `.\scripts`, `.\logs`, `.\backups`.

---

## ШАГ 1. Проверка рабочего пространства и профиля ПК (Read-Only)

1. Проверьте наличие `.agents/rules/01_workstation_profile.md`. Если файл отсутствует или устарел, выполните:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\scripts\Initialize-WinMaster.ps1" -SkipAudit -NoPause
   ```
2. Прочитайте `.agents/rules/01_workstation_profile.md` и `AGENTS.md`, чтобы знать точное железо, диски и сетевые адаптеры этого ПК.
3. Подключите корневой модуль при необходимости:
   ```powershell
   Import-Module .\scripts\WinMaster.psm1 -Force
   ```

---

## ШАГ 2. Глубокий аудит в 10 слоях и по 14 направлениям (Read-Only)

1. Запустите базовый движок аудита (сохраняет UTF-8 без BOM в `.\logs\DeepAudit_*.json`):
   ```powershell
   .\scripts\diagnostics\Invoke-DeepSystemAudit.ps1
   ```
2. Изучите JSON-отчёт и дополните его целевыми read-only проверками по 14 направлениям (опираясь на `.agents/skills/`):
   - **Стабильность и железо:** `KP41`, `WHEA 18/19/20`, `Display 4101` TDR, `BugCheck 1001`, дампы сбоев (`Minidump`, `LiveKernelReports`, `CrashDumps`), SMART (`Get-PhysicalDisk | Get-StorageReliabilityCounter`).
   - **Память и пулы ядра:** общая/свободная RAM, `PoolNonpagedBytes` (>1.5 ГБ — утечка драйвера), `Win32_PageFileUsage`, `Win32PrioritySeparation`, статус `VBS/HVCI`.
   - **Питание и задержки:** скрытые `powercfg` GUID (`Get-WinMasterPowerHidden`: `CPMINCORES`, `ASPM`, `DISKIDLE`, `USB_SELECTIVE_SUSPEND`), GPU `HwSchMode` и `MSISupported`.
   - **Автозапуск и балласт:** `Run`/`Win32_StartupCommand`, UWP `AppModel\SystemAppData` (`State=2`), сторонние активные задачи планировщика, сироты `TaskCache\Tree` без XML, сторонние работающие службы, виртуальные/проблемные PnP-устройства, количество OEM-драйверов в `DriverStore`.
   - **Диски и кэши разработки:** `hiberfil.sys`, `pagefile.sys`, `SoftwareDistribution\Download`, `WinSxS` (`dism /Online /Cleanup-Image /AnalyzeComponentStore`), NTFS `DisableLastAccess`/`Disable8dot3`, кэши `pip`, `npm`, `cargo`, `NuGet`, `gradle`.
   - **Сетевой стек:** свойства активных физических NIC (`*EEE`, `EnableGreenEthernet`, `*SelectiveSuspend`, `MSISupported`), `Get-NetTCPSetting`, Delivery Optimization (`DODownloadMode`), мёртвые правила фаервола и виртуальные адаптеры.

---

## ШАГ 3. Сводный отчёт и запрос подтверждения

Представьте пользователю структурированную таблицу в Markdown:
1. **Активные проблемы и ошибки сейчас** (Event ID, количество, проблемные драйверы/устройства).
2. **Сводка метрик** (Диски, RAM/пулы, Питание/GPU/NIC, Автозапуск, Кэши в МБ/ГБ).
3. **План оптимизации и очистки по категориям:**
   - *Категория 1: Безопасное освобождение диска* (temp, дампы, кэш обновлений, WinSxS)
   - *Категория 2: Автозапуск и фоновые службы* (UWP-старт, лишние помощники, осиротевшие задачи)
   - *Категория 3: Железо, питание и задержки* (только доказанные Tier-1 улучшения из `win-hardware-internals`)
   - *Категория 4: Сеть и файловая система* (EEE/Green Ethernet, NTFS `DisableLastAccess`, очистка правил фаервола)

Для каждого пункта укажите:
- **Что именно меняется:** файлы, службы, задачи или ключи реестра.
- **Эффект:** сколько МБ/ГБ или RAM освободится, как снизится задержка/нагрузка.
- **Безопасность и откат:** нужна ли перезагрузка, бэкап и способ отката.

**Остановитесь и дождитесь явного согласия пользователя перед любыми изменениями.**

---

## ШАГ 4. Применение согласованных оптимизаций (через `win-tweak-factory`)

Только после подтверждения пользователя:
1. Следуйте `.agents/skills/win-tweak-factory/SKILL.md`: создайте Pure-ASCII PS 5.1-совместимые `scripts/Apply-<Topic>.ps1`, `scripts/Rollback-<Topic>.ps1` и UAC `.cmd` лаунчеры.
2. Перед изменением экспортируйте ключи реестра в `.\backups\<Topic>_<ts>\` и ведите лог в `.\logs\`.
3. Повторно снимите метрики и выведите отчёт **«Было -> Стало»**.
4. Обновите Раздел 2 в локальном `.agents/rules/01_workstation_profile.md`.

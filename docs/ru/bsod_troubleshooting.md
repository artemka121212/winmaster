[English](../bsod_troubleshooting.md) | **Русский** | [中文](../zh-CN/bsod_troubleshooting.md)

# Руководство по анализу и устранению BSOD (Bug Check Troubleshooting)

Инженерное руководство по поиску аварийных дампов памяти Windows, идентификации проблемных драйверов и аппаратных сбоев.

---

## 1. Где искать дампы памяти

- **Малые дампы (Minidumps):** `C:\Windows\Minidump\*.dmp` (контекст потока, стек вызовов, список загруженных драйверов).
- **Полный дамп ядра:** `C:\Windows\MEMORY.DMP`.
- **Отчёты LiveKernelReports:** `C:\Windows\LiveKernelReports\*.dmp`.
- **Дампы сбоев пользовательских приложений:** `%LOCALAPPDATA%\CrashDumps\*.dmp`.

---

## 2. Распространённые коды Bug Check

| Код Bug Check | Шестнадцатеричный | Типовые причины | Стратегия устранения |
|---|---|---|---|
| `CRITICAL_PROCESS_DIED` | `0x000000EF` | Завершён критический системный процесс (`csrss.exe`, `wininit.exe`, `services.exe`). | Проверить SMART накопителей, выполнить `sfc /scannow` и `DISM /RestoreHealth`. |
| `SYSTEM_SERVICE_EXCEPTION` | `0x0000003B` | Исключение в привилегированном коде драйвера. | Проверить стек вызовов; чаще всего драйвер GPU, антивируса или VPN. |
| `KMODE_EXCEPTION_NOT_HANDLED` | `0x0000001E` | Необработанное исключение режима ядра. | Изучить имя драйвера в 3-м/4-м параметре дампа. |
| `PAGE_FAULT_IN_NONPAGED_AREA` | `0x00000050` | Обращение к недопустимой памяти в невыгружаемом пуле. | Проверить RAM (Windows Memory Diagnostic / MemTest86), проверить драйверы-фильтры. |
| `DPC_WATCHDOG_VIOLATION` | `0x00000133` | Драйвер слишком долго выполнялся на повышенном IRQL. | Драйвер NVMe/SATA, Wi-Fi, сетевой карты или GPU; обновить драйверы. |
| `DRIVER_IRQL_NOT_LESS_OR_EQUAL` | `0x000000D1` | Обращение драйвера к выгружаемой памяти на высоком IRQL. | Обновить или откатить проблемный сторонний драйвер. |
| `UNEXPECTED_STORE_EXCEPTION` | `0x00000154` | Ошибка чтения виртуальной памяти из хранилища. | Аппаратный сбой SSD/HDD или контакт кабеля/M.2; срочно проверить SMART. |
| `WHEA_UNCORRECTABLE_ERROR` | `0x00000124` | Неустранимая аппаратная ошибка CPU, RAM или PCIe. | Сбросить разгон/андервольтинг, проверить охлаждение, обновить BIOS. |
| `VIDEO_TDR_FAILURE` | `0x00000116` | Невосстановимое зависание GPU. | Переустановить драйвер GPU или откатить агрессивный андервольтинг/разгон. |

---

## 3. Быстрый поиск дампов через PowerShell

```powershell
Get-ChildItem -Path "$env:SystemRoot\Minidump", "$env:SystemRoot\LiveKernelReports", "$env:LOCALAPPDATA\CrashDumps" -Filter *.dmp -Recurse -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending |
    Select-Object FullName, @{N='Size_MB';E={[math]::Round($_.Length/1MB,2)}}, LastWriteTime
```

---

## 4. Разбор через WinDbg (Windows SDK / Microsoft Store)

```cmd
windbg -z C:\Windows\Minidump\example.dmp
```

Базовые команды отладчика:
- `!analyze -v` — комплексный автоматический анализ стека падения.
- `lmvm <driver_name>` — подробная информация о драйвере (версия, дата сборки, путь).
- `k` или `kn` — трассировка стека потока, вызвавшего сбой.

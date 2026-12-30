(function () {
  "use strict";

  const state = {
    lang: "ru",
    activeTab: "overview",
    sidebarCollapsed: false,
    bundle: null,
    snapshots: [],
    diffs: {},
    activeSnapshotId: "",
    baselineSnapshotId: "",
    selectedAppId: null,
    page: 1,
    pageSize: 100,
    installerPage: 1,
    installerSearch: "",
    privacyFilter: "",
    selectedWorkload: "GeneralDesktop",
    selectedProfileId: "Gaming",
    profileKeepUnchanged: {},
    simItem: null,
    simStep: "preview",
    simApproved: false,
    appMemIndex: new Map(),
    appProbMemIndex: new Map(),
    lastRenderMs: 0
  };

  function dict() {
    return (window.WINMASTER_I18N && window.WINMASTER_I18N[state.lang]) || {};
  }
  function t(key) { return dict()[key] || key; }
  function lbl(code) {
    if (code === null || code === undefined || code === "") return "—";
    const labels = dict().labels || {};
    return labels[code] || String(code);
  }
  function srcLbl(sourceKey) {
    const sources = dict().sources || {};
    return sources[sourceKey] || String(sourceKey || "—");
  }
  function fmtReason(code, args, fallback) {
    if (typeof window.WINMASTER_FORMAT_REASON === "function" && code) {
      const out = window.WINMASTER_FORMAT_REASON(state.lang, code, args, fallback);
      if (out) return out;
    }
    return fallback || (code ? lbl(code) : "—");
  }
  function esc(val) {
    if (val === null || val === undefined) return "";
    return String(val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }
  function asArr(val) {
    if (val === null || val === undefined) return [];
    return Array.isArray(val) ? val : [val];
  }
  function fmtYesNo(val) { return val ? t("lblYes") : t("lblNo"); }
  function fmtMiBFromBytes(bytes) {
    const n = Number(bytes || 0);
    if (!isFinite(n) || n <= 0) return "0 B";
    if (n < 1024) return Math.round(n) + " B";
    if (n < 1048576) return (Math.round((n / 1024) * 100) / 100) + " KiB";
    if (n < 1073741824) return (Math.round((n / 1048576) * 100) / 100) + " MiB";
    return (Math.round((n / 1073741824) * 100) / 100) + " GiB";
  }
  function fmtDate(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      if (isNaN(d.getTime())) return esc(iso);
      return new Intl.DateTimeFormat(state.lang === "ru" ? "ru-RU" : "en-US", {
        dateStyle: "medium",
        timeStyle: "medium",
        timeZone: "UTC"
      }).format(d) + " UTC";
    } catch (_) {
      return esc(iso);
    }
  }
  function fmtShortTime(iso) {
    if (!iso) return "";
    return String(iso).slice(5, 16).replace("T", " ") + " UTC";
  }
  function fmtRuPlural(n, one, few, many) {
    const num = Math.abs(Number(n || 0));
    const m10 = num % 10, m100 = num % 100;
    if (m10 === 1 && m100 !== 11) return `${n} ${one}`;
    if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return `${n} ${few}`;
    return `${n} ${many}`;
  }
  function fmtStepsCount(n) {
    return state.lang === "ru" ? fmtRuPlural(n, "шаг", "шага", "шагов") : `${n} ${Number(n) === 1 ? "step" : "steps"}`;
  }
  function fmtIncidentsWord(n) {
    return state.lang === "ru" ? fmtRuPlural(n, "инцидент", "инцидента", "инцидентов") : `${n} ${Number(n) === 1 ? "incident" : "incidents"}`;
  }
  function fmtRamSystemReason(ram) {
    const raw = (ram && ram.SystemMemoryReason) || "";
    if (state.lang !== "ru" || !raw) return raw;
    if (/standby|file cache|abundant available RAM|Not a memory defect|Healthy physical headroom|productive cache/i.test(raw)) {
      return `Большой объём Standby (${ram.Standby_MiB ?? "—"} MiB) и файлового кэша (${ram.FileCache_MiB ?? "—"} MiB) при свободном запасе ОЗУ (${ram.AvailablePhysical_MiB ?? "—"} MiB / ${ram.AvailablePhysical_Pct ?? "—"}%) и запасе коммита (${ram.CommitHeadroom_MiB ?? "—"} MiB). Это нормальная работа кэша, а не дефект памяти.`;
    }
    if (/Sustained memory pressure/i.test(raw)) return "Зафиксировано устойчивое давление на оперативную память и запас коммита.";
    if (/Resource exhaustion|2004/i.test(raw)) return "Обнаружены события исчерпания памяти Windows (Event 2004).";
    return raw;
  }
  function fmtAppMemExplanation(a, ram) {
    const raw = (a && a.Explanation) || "";
    if (state.lang !== "ru" || !raw) return raw;
    if (/Allocated|abundant available RAM|high allocation alone is not a defect/i.test(raw)) {
      const freePct = (ram && ram.AvailablePhysical_Pct != null) ? ram.AvailablePhysical_Pct : "—";
      return `Выделено ${a.ConfirmedExclusivePrivate_MiB ?? 0} MiB при достаточном запасе ОЗУ (${freePct}% свободно); само по себе высокое выделение не является дефектом.`;
    }
    if (/Single snapshot/i.test(raw) || /Observed allocation/i.test(raw)) {
      return "Одиночный замер без признаков утечки; выделенная память соответствует наблюдаемым процессам приложения.";
    }
    if (/Idle retained/i.test(raw)) return "Процесс удерживает память в простое при минимальной активности ЦП.";
    if (/Active workload/i.test(raw)) return "Активное потребление памяти рабочей нагрузкой.";
    if (/Shared/i.test(raw)) return "Включает вероятную/общую память дочерних runtime-процессов (без двойного подсчёта).";
    return raw;
  }
  function fmtDisplayName(name) {
    if (name === null || name === undefined || name === "") return "—";
    const s = String(name);
    if (state.lang !== "ru") return s;
    if (/^Unknown$/i.test(s.trim())) return "Неизвестное приложение";
    return s.replace(/\(Shared:\s*(\d+)\s*apps?\)/gi, "(общий: $1 прил.)");
  }
  function fmtStorageProtectedReason(raw) {
    if (!raw) return "";
    if (state.lang !== "ru") return raw;
    const instMatch = String(raw).match(/Installer discovery classification '([^']+)' is protected from automated cleanup/i);
    if (instMatch) return `Классификация установщика «${lbl(instMatch[1])}» защищена от автоматической очистки`;
    if (/hardlink|LinkCount/i.test(raw)) return t("lblHardlinkStorageBlock");
    if (/Crash|Hold|Minidump|investigation/i.test(raw)) return "Заблокировано на время активного расследования сбоев (дамп является диагностическим доказательством)";
    if (/Virtual machine|WSL|container disk|VM|ProtectedApp|personal/i.test(raw)) return "Образ ВМ, WSL или защищённые данные пользователя строго защищены от очистки";
    if (/Downloads|installers|Recycle Bin|explicit owner review/i.test(raw)) return "Загрузки, установщики, остатки ПО и корзина требуют явной проверки владельцем";
    if (/Irreversible|WinSxS|Servicing/i.test(raw)) return "Необратимое обслуживание ОС — требуется отдельное явное разрешение";
    return raw;
  }
  function fmtTrialName(name) {
    if (!name || state.lang !== "ru") return name || "—";
    if (/^Disable CloudSyncTray Only$/i.test(name)) return "Отключение только CloudSyncTray";
    if (/^Disable Both CloudSync Triggers$/i.test(name)) return "Отключение обоих триггеров CloudSync";
    return name;
  }
  function fmtPrivacyCoverageNote(cov) {
    const instTotal = cov.InstalledAppsCount ?? cov.ApplicableAppsCount ?? 0;
    const suppApps = cov.SupportedControlsAppsCount ?? 0;
    const unsupApps = cov.UnsupportedAppsCount ?? 0;
    const osCnt = cov.OsTargetsCount ?? 0;
    if (state.lang !== "ru") return (cov && cov.CoverageNote) || t("simBanner");
    return `Покрытие приватности рассчитано строго по установленным приложениям (${suppApps} из ${instTotal} с поддерживаемыми адаптерами, ${cov.CoveragePct ?? 0}%; неподдерживаемых: ${unsupApps}; цели ОС отдельно: ${osCnt}). Неподдерживаемые приложения НЕ считаются проверенными на телеметрию.`;
  }
  function fmtPrivacySettingDesc(o) {
    if (!o) return "";
    if (state.lang !== "ru") return o.CollectionPurpose || "";
    const map = dict().privacySettingDesc || {};
    if (o.SettingKey && map[o.SettingKey]) return map[o.SettingKey];
    if (o.Classification === "Unsupported") return "Нет документированной внешней схемы опт-аута; требуется ручная проверка в настройках приложения.";
    if (o.ProtectedFromAutoDisable) return `Защищённая функциональная область (${lbl(o.ProtectedDomain || "Protected")}) — автоматическое отключение запрещено.`;
    return o.CollectionPurpose || "";
  }
  function fmtTuningCtrl(c) {
    const map = dict().tuningControls || {};
    const m = (state.lang === "ru" && c && map[c.ControlId]) ? map[c.ControlId] : null;
    return {
      name: (m && m.name) || (c && c.DisplayName) || "",
      area: (m && m.area) || (c && c.Area) || "",
      hyp: (m && m.hyp) || (c && (c.Hypothesis || c.ReasonToChange)) || "",
      succ: (m && m.succ) || (c && c.MeasurableSuccessCondition) || ""
    };
  }
  function fmtFolklore(f) {
    const map = dict().folklore || {};
    const m = (state.lang === "ru" && f && map[f.FolkloreId]) ? map[f.FolkloreId] : null;
    return {
      name: (m && m.name) || (f && (f.DisplayName || f.FolkloreId)) || "",
      reason: (m && m.reason) || (f && (f.RejectionReason || f.Reason)) || ""
    };
  }
  function fmtProfileDesc(p) {
    if (!p) return "";
    const map = dict().profileDesc || {};
    return (state.lang === "ru" && map[p.ProfileId]) ? map[p.ProfileId] : (p.Description || "");
  }
  function fmtKnowledgeNote(id, fallback) {
    const map = dict().knowledgeNotes || {};
    return (state.lang === "ru" && id && map[id]) ? map[id] : (fallback || "");
  }
  function fmtIncidentRu(d) {
    if (state.lang !== "ru" || !d) {
      return {
        plain: (d && d.PlainLanguageExplanation) || "",
        lead: (d && d.LeadingHypothesis && (d.LeadingHypothesis.Statement || d.LeadingHypothesis)) || "—",
        alts: asArr(d && d.AlternativeHypotheses).map(h => h.Statement || h),
        contra: asArr(d && d.ContradictingEvidence),
        exp: (d && d.SmallestNextDiagnosticExperiment) || "—"
      };
    }
    const app = d.RelatedAppName || lbl(d.FailureClass);
    const fc = d.FailureClass;
    let plain = d.PlainLanguageExplanation || "";
    let lead = (d.LeadingHypothesis && (d.LeadingHypothesis.Statement || d.LeadingHypothesis)) || "—";
    let exp = d.SmallestNextDiagnosticExperiment || "—";
    if (fc === "RepeatedCrashBurst" || fc === "ApplicationCrash") {
      plain = `Зафиксировано ${d.RawEventCount ?? 0} записей журнала сбоев для «${app}» (оценка видимых пользователю инцидентов: ${d.EstimatedUserVisibleIncidentCount ?? 1}). Корреляция с недавними изменениями не доказывает причину без проверки.`;
      lead = `Сбой модуля приложения «${app}» (возможная регрессия после обновления или повреждение локального кэша GPU).`;
      exp = `Запустить «${app}» с временно изолированным кэшем GPU или отключённым аппаратным ускорением и проверить воспроизводимость события 1000.`;
    } else if (fc === "ApplicationUpdateRegression") {
      plain = `Сбои «${app}» совпали по времени с обновлением версии приложения; требуется проверка без автоматического удаления предыдущего установщика.`;
      lead = `Изменение поведения или несовместимость кэша/плагинов после обновления «${app}».`;
      exp = `Сравнить поведение «${app}» в чистом профиле без расширений; при сохранении сбоя рассмотреть откат к сохранённому установщику.`;
    } else if (fc === "GpuVramContention") {
      plain = `Выделение видеопамяти кэшированной AI-моделью снижает запас VRAM для выбранного игрового/3D-сценария (учитывается расхождение счётчиков WDDM и nvidia-smi).`;
      lead = `Удержание неактивной AI-модели в VRAM конкурирует за бюджет видеопамяти при запуске тяжёлой 3D-нагрузки.`;
      exp = `Вручную выгрузить неактивную AI-модель в интерфейсе AI-приложения и сравнить запас VRAM и время кадра в 3 контрольных замерах.`;
    } else if (fc === "UnexpectedRestart") {
      plain = `Зафиксирована неожиданная перезагрузка (Kernel-Power 41) без кода ошибки BugCheck и дампа; первопричина честно оставлена невыясненной.`;
      lead = `Недостаточно данных (BugCheck=0): возможна потеря питания, аппаратный сброс или сбой драйвера без записи дампа.`;
      exp = `Проверить наличие минидампа и сопоставить время события с журналом WHEA и электропитанием ПК.`;
    }
    const alts = asArr(d.AlternativeHypotheses).map((h, i) => {
      const s = String((h && h.Statement) || h || "");
      if (h && h.HypothesisClass === "ApplicationUpdateRegression") return "Регрессия после обновления версии приложения (несовместимость кэша/настроек или повторная регистрация компонентов; точное время установки уточняется по интервалу снимков).";
      if (/cache|corrupt/i.test(s)) return "Повреждение локального кэша или пользовательского профиля конфигурации.";
      if (/driver|gpu|hardware/i.test(s)) return "Взаимодействие с видеодрайвером или аппаратным ускорением GPU.";
      if (/extension|plugin|add-on/i.test(s)) return "Конфликт стороннего расширения или плагина с новой версией.";
      if (/memory|vram|resource/i.test(s)) return "Временный дефицит видеопамяти или системного коммита под нагрузкой.";
      if (/power|thermal|psu/i.test(s)) return "Внешнее отключение питания, перегрев или аппаратный сброс.";
      return `Альтернативная гипотеза #${i + 1}: требуется проверка контрольным экспериментом.`;
    });
    const contra = asArr(d.ContradictingEvidence).map(c => {
      const s = String(c || "");
      if (/no dump|missing|incomplete/i.test(s)) return "Отсутствует полный дамп сбоя — причина не подтверждена окончательно.";
      if (/Exact install\/change timestamp unavailable/i.test(s)) return "Точное время установки обновления недоступно; изменение обнаружено при сравнении снимков в интервале наблюдения — предшествование сбою вероятно, но не доказано.";
      if (/occurred AFTER incident/i.test(s)) return "Изменение произошло ПОСЛЕ окончания сбоя и не может быть его причиной.";
      if (/correlation|coincide/i.test(s)) return "Временное совпадение с обновлением является корреляцией, а не доказанной причиной.";
      return s;
    });
    return { plain, lead, alts, contra, exp };
  }
  function fmtRepairRu(p) {
    const map = dict().repairsRu || {};
    const m = (state.lang === "ru" && p && map[p.RepairId]) ? map[p.RepairId] : null;
    const proc = (p && p.Procedure) || {};
    const propOp = Array.isArray(proc.ProposedOperation) ? proc.ProposedOperation.join(" ") : (proc.ProposedOperation || (p && p.ProposedOperation) || "");
    return {
      name: (m && m.name) || proc.DisplayName || (p && (p.DisplayName || p.RepairId)) || "",
      summary: (m && m.summary) || (p && (p.Summary || p.BlockReason || p.BlockedReason)) || propOp || "",
      recovery: (m && m.recovery) || proc.RecoveryInstructions || (p && p.RecoveryInstructions) || "",
      verification: proc.VerificationRequirements || (p && p.VerificationRequirements) || ""
    };
  }
  function fmtBootOffset(sec) {
    if (sec === null || sec === undefined || isNaN(Number(sec))) return "—";
    const total = Math.max(0, Math.round(Number(sec)));
    const hrs = Math.floor(total / 3600);
    const mins = Math.floor((total % 3600) / 60);
    const rem = total % 60;
    const parts = [];
    if (hrs > 0) parts.push(`${hrs}${state.lang === "ru" ? " " : ""}${t("hrShort")}`);
    if (mins > 0) parts.push(`${mins}${state.lang === "ru" ? " " : ""}${t("minShort")}`);
    if (parts.length === 0 || (hrs === 0 && rem > 0)) parts.push(`${rem}${state.lang === "ru" ? " " : ""}${t("secShort")}`);
    return `+${parts.join(" ")} (+${total} ${t("secShort")})`;
  }
  function fmtGapCount(n) {
    const num = Number(n || 0);
    if (state.lang !== "ru") return num === 1 ? "1 gap" : `${num} gaps`;
    const m10 = num % 10, m100 = num % 100;
    if (m10 === 1 && m100 !== 11) return `${num} пропуск`;
    if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return `${num} пропуска`;
    return `${num} пропусков`;
  }
  function fmtSourceStatusToken(val) {
    if (!val) return "—";
    const str = String(val);
    const m1 = /^Source:([^=]+)=(.+)$/.exec(str);
    if (m1) return `${srcLbl(m1[1])}: ${lbl(m1[2])}`;
    const m2 = /^([A-Za-z0-9_]+):(Pass|Empty|Partial|Blocked|Unavailable|Canceled)$/.exec(str);
    if (m2) return `${srcLbl(m2[1])}: ${lbl(m2[2])}`;
    return lbl(str);
  }
  function fmtChangeSummary(c) {
    if (!c) return "—";
    if (state.lang !== "ru") return c.Summary || "—";
    const target = c.Target || "—";
    const before = c.Before ? lbl(c.Before) : "—";
    const after = c.After ? lbl(c.After) : "—";
    switch (c.ChangeType) {
      case "SourceBecameInaccessible":
      case "SourceRecovered": return `${srcLbl(target)}: ${before} → ${after}`;
      case "AppUpdated":
      case "AppDowngraded": return `${target}: версия ${c.Before || "—"} → ${c.After || "—"}`;
      case "AppSourceInaccessible": return `${target}: источник временно недоступен (удаление не зафиксировано)`;
      case "AppSourcePartiallyEnumerated": return `${target}: источник собран частично (удаление не зафиксировано)`;
      case "AppSourceCanceled": return `${target}: сбор источника отменён (удаление не зафиксировано)`;
      case "AppSourceStillInaccessible": return `${target}: источник по-прежнему недоступен`;
      case "AppObservedAfterSourceRecovery": return `${target} (v${c.After || "—"}): наблюдение восстановлено после открытия источника`;
      case "AppRemoved": return `${target} (v${c.Before || "—"}): подтверждено удаление`;
      case "AppRemovedDuringObservationGap": return `${target}: отсутствовало после восстановления источника`;
      case "AppInstalled": return `${target} (v${c.After || "—"}): новая установка`;
      case "AppReinstalled": return `${target} (v${c.After || "—"}): повторная установка`;
      case "AppRenamed": return `Переименовано: ${c.Before || "—"} → ${c.After || "—"}`;
      case "AppLocationChanged": return `${target}: изменён путь установки`;
      case "StartupReEnabled": return `${target}: автозапуск снова включён (${before} → ${after})`;
      case "StartupStateChanged": return `${target}: изменён статус автозапуска (${before} → ${after})`;
      case "TaskDefinitionChanged": return `${target}: изменено определение задачи (XML-отпечаток)`;
      case "DriverChanged": return `${target}: драйвер обновлён (${c.Before || "—"} → ${c.After || "—"})`;
      case "VolumeDriveLetterChanged": return `${target}: изменена буква тома (${c.Before || "—"} → ${c.After || "—"})`;
      default: return c.Summary || "—";
    }
  }
  function fmtInstallerNote(m) {
    const raw = (m && (m.UncertaintyNote || m.DispositionNote || m.HoldReason || m.ClassificationReason)) || "";
    if (!raw) return "—";
    if (state.lang !== "ru") return raw;
    if (/never auto-deleted|manual review/i.test(raw)) {
      if (/Superseded|older/i.test(raw)) return "Версия установщика старше установленной. Требуется ручная проверка; автоудаление отключено.";
      if (/incomplete/i.test(raw)) return "Инвентаризация неполная — установщик сохранён для ручной проверки.";
      return "Сопоставлен с установленным приложением. Требуется ручная проверка; автоудаление отключено.";
    }
    if (/No matching installed application/i.test(raw)) return "Соответствующее установленное приложение не подтверждено; требуется ручная проверка.";
    if (/Identical SHA-256|duplicate/i.test(raw)) return "Точное совпадение SHA-256 с другим файлом; требуется ручная проверка.";
    if (/Protected|rollback|investigation/i.test(raw)) return "Защищено для возможного отката или активного расследования.";
    if (/Portable/i.test(raw)) return "Портативное приложение — не рассматривается как временный установщик.";
    if (/Archive package recognized without extraction/i.test(raw)) return "Архивный пакет распознан без распаковки (требуется проверка владельцем).";
    if (/Active or staged application update package/i.test(raw)) return "Активный или подготовленный пакет обновления приложения — очистка запрещена.";
    if (/update staging|ActiveUpdate/i.test(raw)) return "Активный пакет/этап обновления — автоматическая очистка запрещена.";
    return raw;
  }

  function badgeClass(status) {
    const s = String(status || "").toLowerCase();
    if (["pass", "full", "confirmed", "confirmedchange", "complete", "enabled", "ok", "healthy", "verified", "clean", "sourcerecovered", "matchedcurrentboot", "running", "ready", "up", "activeconnected", "confirmedlaunched", "observedexecution", "productivecachedmemory", "activeworkloadmemory", "verified_improvement", "improved", "decliningaftergc", "workloadthenidle", "stableidle", "observedallocationonly", "standard", "explicitlydisabled", "effectivedisabled", "fullyreversible", "rolledback", "confirmedcause", "routinedisposablecache", "recommended"].includes(s)) return "badge-ok";
    if (["probable", "probablechange", "shareddependency", "limited", "completewithlimitations", "aging", "notrequested", "presentinactive", "supersededinstallercandidate", "currentinstalledversioninstaller", "currentversioninstaller", "historicalincident", "isolatedincident", "matchedhistoricalboot", "preservedfrompriorsnapshot", "correlation", "appreinstalled", "appupdated", "driverchanged", "enableddelayed", "estimated_recoverable", "predicted_improvement", "measured_current_usage", "activeinference", "gpucompute", "graphicsrendering", "mixedgraphicsandcompute", "desktopcomposition", "videodecodeencode", "allocationreleasecycle", "shortcpuburst", "inferredexecution", "optionalregenerablecache", "applied", "awaitingapproval", "probablecauseidentified", "partiallyreversible", "historicalresolvedorinactive"].includes(s)) return "badge-info";
    if (["ambiguous", "partial", "incompleteobservation", "previouslyobservednowinaccessible", "appsourceinaccessible", "appsourcepartiallyenumerated", "appsourcecanceled", "appsourcestillinaccessible", "disabled", "disabledbystartupapproved", "disconnectedhistorical", "protectedrecoveryorrepairpackage", "protectedrepairorrecoverypackage", "sourcebecameinaccessible", "appobservedaftersourcerecovery", "historicalbootsessionunknown", "drift", "notobservedrunning", "runningviaothermechanism", "possiblelaunchorigin", "configuredregistrationonly", "cachedaimodels", "workloadconflictcandidate", "idleretainedallocations", "potentialmemorygrowth", "no_measurable_improvement", "insufficient_evidence", "insufficientevidence", "insufficientsamples", "protectedsecurity", "protectedsecurityorupdate", "protectedupdateinfra", "protectedvpn", "protectedessentialdriver", "protectedownerutility", "protectedownerpreference", "sharedupdaterreviewrecommended", "reviewonly", "managedbypolicy", "defaultbehaviordocumented", "potentialcapability", "unsupported", "ownerrevieweddownloads", "protectedapporrecoverydata", "diagnosticevidence", "pendingapplicationrestart", "pendingsystemreboot", "unresolved", "recentunresolved", "incompleteclassification", "medium", "low"].includes(s)) return "badge-warn";
    if (["blocked", "unavailable", "canceled", "incomplete", "failed", "currentunresolvedsymptom", "burstrepeatederrors", "crosssessionrecurrence", "missingeventlogcoverage", "appremoved", "appremovedduringobservationgap", "appdowngraded", "brokentargetmissing", "down", "sustainedmemorypressure", "suspectedmemoryleak", "confirmedresourceexhaustion", "sustainedcpuloop", "sustainedmemorygrowth", "demonstratedworkloadcontention", "regression_detected", "regressed", "reviewonlyunusualpersistence", "excludedproductheld", "excessivebackgroundconsumption", "explicitlyenabled", "effectiveenabled", "activecollectionobserved", "irreversibleosservicing", "irreversibleservicing", "conflictdetected", "changedbutsymptomunresolved", "recoveryincomplete", "critical", "high", "activecurrentsession"].includes(s)) return "badge-danger";
    if (["portableapplication", "exactduplicate", "exactcontentduplicate", "differentapplicationversion", "apprenamed", "applocationchanged", "volumedriveletterchanged", "sharedallocations", "mixed_tradeoff", "offlineinstallationarchive", "activeupdatepackage"].includes(s)) return "badge-purple";
    return "badge-neutral";
  }

  function renderSvgLineChart(seriesList, labels, unit, yMaxHint) {
    const W = 560, H = 166, padL = 46, padR = 36, padT = 14, padB = 26;
    const plotW = W - padL - padR, plotH = H - padT - padB;
    const allVals = [];
    for (const sr of seriesList) {
      for (const v of asArr(sr.values)) {
        if (v !== null && v !== undefined && !isNaN(Number(v))) allVals.push(Number(v));
      }
    }
    if (allVals.length === 0) return `<div class="muted" style="padding:16px 0;">${esc(t("noneWord"))}</div>`;
    const rawMax = Math.max(yMaxHint || 0, ...allVals, 1);
    const stepBase = rawMax / 4;
    const mag = Math.pow(10, Math.floor(Math.log10(Math.max(0.01, stepBase))));
    const norm = stepBase / mag;
    const niceStep = (norm <= 1 ? 1 : (norm <= 2 ? 2 : (norm <= 2.5 ? 2.5 : (norm <= 5 ? 5 : 10)))) * mag;
    const maxVal = niceStep * 4;
    const nPts = Math.max(2, labels.length);
    const xAt = idx => padL + (labels.length <= 1 ? plotW / 2 : (idx / (nPts - 1)) * plotW);
    const yAt = val => padT + plotH - (Math.max(0, Number(val || 0)) / maxVal) * plotH;

    let grid = "";
    for (let g = 0; g <= 4; g++) {
      const y = padT + (plotH * g) / 4;
      const vLbl = Math.round((niceStep * (4 - g)) * 10) / 10;
      grid += `<line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="#263449" stroke-dasharray="3 3" stroke-width="1"/>`;
      grid += `<text x="${padL - 6}" y="${(y + 4).toFixed(1)}" text-anchor="end" fill="#93a7be" font-size="10.5" font-family="ui-monospace,Consolas,monospace">${esc(vLbl)}</text>`;
    }
    const tickIdxs = labels.length <= 4 ? labels.map((_, i) => i) : [0, Math.floor((labels.length - 1) / 2), labels.length - 1];
    let xTicks = "";
    for (let k = 0; k < tickIdxs.length; k++) {
      const ti = tickIdxs[k];
      const anchor = (k === tickIdxs.length - 1 && tickIdxs.length > 1) ? "end" : (k === 0 && tickIdxs.length > 1 ? "start" : "middle");
      xTicks += `<text x="${xAt(ti).toFixed(1)}" y="${H - 6}" text-anchor="${anchor}" fill="#93a7be" font-size="10.5" font-family="ui-monospace,Consolas,monospace">${esc(labels[ti] || "")}</text>`;
    }
    let paths = "";
    for (const sr of seriesList) {
      const vals = asArr(sr.values);
      if (!vals.length) continue;
      const pts = vals.map((v, i) => `${xAt(i).toFixed(1)},${yAt(v).toFixed(1)}`).join(" ");
      const dashAttr = sr.dashed ? ` stroke-dasharray="6 4"` : "";
      paths += `<polyline fill="none" stroke="${esc(sr.color)}" stroke-width="2.2"${dashAttr} stroke-linejoin="round" stroke-linecap="round" points="${pts}"/>`;
      for (let i = 0; i < vals.length; i++) {
        paths += `<circle cx="${xAt(i).toFixed(1)}" cy="${yAt(vals[i]).toFixed(1)}" r="3.2" fill="${esc(sr.color)}"><title>${esc(sr.label)}: ${esc(vals[i])} ${esc(unit)} (${esc(labels[i] || "")})</title></circle>`;
      }
    }
    return `<svg class="svg-chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(unit)}">${grid}${xTicks}${paths}</svg>`;
  }

  function getActiveSnapshot() {
    return state.snapshots.find(s => s.SnapshotId === state.activeSnapshotId) || state.snapshots[0] || null;
  }
  function getBaselineSnapshot() {
    if (!state.baselineSnapshotId) return null;
    return state.snapshots.find(s => s.SnapshotId === state.baselineSnapshotId) || null;
  }
  function rebuildAppMemIndex(snap) {
    state.appMemIndex = new Map();
    state.appProbMemIndex = new Map();
    if (!snap) return;
    const usage = asArr(snap.Ownership && snap.Ownership.ResourceAccounting && snap.Ownership.ResourceAccounting.PerAppExclusiveUsage);
    for (const u of usage) {
      if (u && u.AppId) {
        state.appMemIndex.set(u.AppId, Number(u.ConfirmedExclusivePrivate_MiB !== undefined ? u.ConfirmedExclusivePrivate_MiB : (u.ExclusivePrivate_MiB || 0)));
        state.appProbMemIndex.set(u.AppId, Number(u.ProbableAttributedPrivate_MiB || 0));
      }
    }
    if (snap.WorkloadAssessment && snap.WorkloadAssessment.Workload) state.selectedWorkload = snap.WorkloadAssessment.Workload;
  }
  function getAppExclusiveMem(appId) { return state.appMemIndex.get(appId) || 0; }
  function getAppProbableMem(appId) { return state.appProbMemIndex.get(appId) || 0; }

  function getActiveDiff() {
    const base = getBaselineSnapshot();
    const cur = getActiveSnapshot();
    if (!base || !cur || base.SnapshotId === cur.SnapshotId) return null;
    const key = base.SnapshotId + "->" + cur.SnapshotId;
    if (state.diffs[key]) return state.diffs[key];
    return computeClientDiff(base, cur);
  }
  function computeClientDiff(base, cur) {
    const changes = [];
    const baseCov = base.SourceCoverage || {};
    const curCov = cur.SourceCoverage || {};
    for (const sk of Array.from(new Set([...Object.keys(baseCov), ...Object.keys(curCov)])).sort()) {
      const bOk = baseCov[sk] === "Pass" || baseCov[sk] === "Empty";
      const cOk = curCov[sk] === "Pass" || curCov[sk] === "Empty";
      if (bOk && !cOk) changes.push({ Category: "Coverage", ChangeType: "SourceBecameInaccessible", Certainty: "IncompleteObservation", Target: sk, Before: baseCov[sk], After: curCov[sk], Summary: `${sk}: ${baseCov[sk]} -> ${curCov[sk]}` });
      else if (!bOk && cOk) changes.push({ Category: "Coverage", ChangeType: "SourceRecovered", Certainty: "ConfirmedChange", Target: sk, Before: baseCov[sk], After: curCov[sk], Summary: `${sk}: ${baseCov[sk]} -> ${curCov[sk]}` });
    }
    const bApps = new Map(asArr(base.Applications).map(a => [a.AppId, a]));
    const cApps = new Map(asArr(cur.Applications).map(a => [a.AppId, a]));
    for (const [id, ca] of cApps.entries()) {
      if (!bApps.has(id)) {
        const blockedBefore = asArr(ca.SourceNames).some(s => baseCov[s] && baseCov[s] !== "Pass" && baseCov[s] !== "Empty");
        changes.push({ Category: "Application", ChangeType: blockedBefore ? "AppObservedAfterSourceRecovery" : "AppInstalled", Certainty: blockedBefore ? "IncompleteObservation" : "ConfirmedChange", AppId: id, Target: ca.DisplayName, Before: "", After: ca.InstalledVersion, Summary: `${ca.DisplayName} v${ca.InstalledVersion}` });
      } else {
        const ba = bApps.get(id);
        if (ba.InstalledVersion !== ca.InstalledVersion) changes.push({ Category: "Application", ChangeType: "AppUpdated", Certainty: "ConfirmedChange", AppId: id, Target: ca.DisplayName, Before: ba.InstalledVersion, After: ca.InstalledVersion, Summary: `${ca.DisplayName}: ${ba.InstalledVersion} -> ${ca.InstalledVersion}` });
      }
    }
    for (const [id, ba] of bApps.entries()) {
      if (cApps.has(id)) continue;
      const blocked = asArr(ba.SourceNames).some(s => curCov[s] && curCov[s] !== "Pass" && curCov[s] !== "Empty");
      changes.push({ Category: "Application", ChangeType: blocked ? "AppSourceInaccessible" : "AppRemoved", Certainty: blocked ? "PreviouslyObservedNowInaccessible" : "ConfirmedChange", AppId: id, Target: ba.DisplayName, Before: ba.InstalledVersion, After: blocked ? "Inaccessible" : "Absent", Summary: blocked ? `${ba.DisplayName}: source inaccessible` : `${ba.DisplayName} removed` });
    }
    return {
      BaselineSnapshotId: base.SnapshotId,
      CurrentSnapshotId: cur.SnapshotId,
      TotalChanges: changes.length,
      ConfirmedCount: changes.filter(c => c.Certainty === "ConfirmedChange").length,
      IncompleteCount: changes.filter(c => c.Certainty === "IncompleteObservation").length,
      InaccessibleCount: changes.filter(c => c.Certainty === "PreviouslyObservedNowInaccessible").length,
      FalseRemovalsPrevented: changes.filter(c => c.Certainty === "PreviouslyObservedNowInaccessible").length,
      Changes: changes
    };
  }

  function normalizeLoadedPayload(data) {
    if (!data) return;
    if (Array.isArray(data.Snapshots) && data.Snapshots.length > 0) {
      state.bundle = data;
      state.snapshots = data.Snapshots;
      state.diffs = {};
      for (const d of asArr(data.Diffs)) {
        if (d && d.BaselineSnapshotId && d.CurrentSnapshotId) state.diffs[d.BaselineSnapshotId + "->" + d.CurrentSnapshotId] = d;
      }
      state.activeSnapshotId = data.ActiveSnapshotId || state.snapshots[state.snapshots.length - 1].SnapshotId;
      state.baselineSnapshotId = data.DefaultBaselineSnapshotId || (state.snapshots.length > 1 ? state.snapshots[state.snapshots.length - 2].SnapshotId : "");
    } else if (data.SnapshotId && data.Applications) {
      state.bundle = { GeneratedAtUtc: data.TimestampUtc, IsLiveState: false, PrivacyClean: !!(data.InventoryMetrics && data.InventoryMetrics.PrivacyVerifiedClean), Snapshots: [data], Diffs: [] };
      state.snapshots = [data];
      state.diffs = {};
      state.activeSnapshotId = data.SnapshotId;
      state.baselineSnapshotId = "";
    }
    state.page = 1;
    state.installerPage = 1;
    rebuildAppMemIndex(getActiveSnapshot());
    populateSelectors();
    renderAll();
  }

  function populateSelectors() {
    const snapSel = document.getElementById("snapshotSelect");
    const baseSel = document.getElementById("baselineSelect");
    snapSel.innerHTML = "";
    baseSel.innerHTML = `<option value="">—</option>`;
    for (const s of state.snapshots) {
      const label = `${s.SnapshotId} (${fmtShortTime(s.TimestampUtc).replace(" UTC", "")})`;
      const o1 = document.createElement("option");
      o1.value = s.SnapshotId; o1.textContent = label;
      if (s.SnapshotId === state.activeSnapshotId) o1.selected = true;
      snapSel.appendChild(o1);
      const o2 = document.createElement("option");
      o2.value = s.SnapshotId; o2.textContent = label;
      if (s.SnapshotId === state.baselineSnapshotId) o2.selected = true;
      baseSel.appendChild(o2);
    }
    populateAppFilters();
  }

  function populateAppFilters() {
    const snap = getActiveSnapshot();
    const scopeSel = document.getElementById("filterScope");
    const methodSel = document.getElementById("filterMethod");
    const curScope = scopeSel.value, curMethod = methodSel.value;
    scopeSel.innerHTML = `<option value="">${esc(t("allScopes"))}</option>`;
    methodSel.innerHTML = `<option value="">${esc(t("allMethods"))}</option>`;
    if (!snap) return;
    for (const sc of Array.from(new Set(asArr(snap.Applications).map(a => a.InstallScope).filter(Boolean))).sort()) {
      const o = document.createElement("option"); o.value = sc; o.textContent = lbl(sc);
      if (sc === curScope) o.selected = true; scopeSel.appendChild(o);
    }
    for (const mt of Array.from(new Set(asArr(snap.Applications).map(a => a.InstallMethod).filter(Boolean))).sort()) {
      const o = document.createElement("option"); o.value = mt; o.textContent = lbl(mt);
      if (mt === curMethod) o.selected = true; methodSel.appendChild(o);
    }
  }

  function applyStaticI18n() {
    document.documentElement.lang = state.lang;
    document.querySelectorAll("[data-i18n]").forEach(el => {
      el.textContent = t(el.getAttribute("data-i18n"));
    });
    const searchEl = document.getElementById("appSearch");
    if (searchEl) searchEl.placeholder = t("searchPlaceholder");
    document.getElementById("btnLangRu").classList.toggle("active", state.lang === "ru");
    document.getElementById("btnLangEn").classList.toggle("active", state.lang === "en");
    populateAppFilters();
  }

  function updateTabCounts(snap, diff) {
    const sum = (snap && snap.Summary) || {};
    const setCount = (id, val) => { const e = document.getElementById(id); if (e) e.textContent = String(val); };
    const uap = snap && snap.UnifiedActionPlan;
    const planCnt = uap ? (asArr(uap.EligibleRecommendations).length + asArr(uap.BlockedRecommendations).length) : ((snap && snap.ResourceRecommendations && snap.ResourceRecommendations.TotalRecommendations) || 0);
    const smCnt = snap && snap.StartupManager ? snap.StartupManager.TotalEntries : 0;
    const privCnt = snap && snap.PrivacyAssessment ? asArr(snap.PrivacyAssessment.Observations).length : 0;
    const storCnt = snap && snap.StorageIntelligence ? asArr(snap.StorageIntelligence.Items).length : 0;
    const instCnt = snap && snap.InstallerDiscovery ? snap.InstallerDiscovery.TotalDiscoveredCount : (sum.InstallerEvidenceCount ?? 0);
    const tuneCnt = snap && snap.SystemTuning ? asArr(snap.SystemTuning.Controls).length : 0;
    const diagCnt = (snap && snap.IncidentAnalysis ? asArr(snap.IncidentAnalysis.Incidents).length : 0) || (sum.IncidentClusterCount ?? 0);
    const repCnt = snap ? asArr(snap.RepairPlans).length : 0;
    const recovCnt = (snap ? asArr(snap.RecoveryJournals).length : 0) + (snap ? asArr(snap.CoverageGaps).length : 0);

    setCount("tc-overview", (asArr(snap && snap.CoverageGaps).length) + diagCnt);
    setCount("tc-planner", planCnt);
    setCount("tc-apps", sum.ApplicationCount ?? 0);
    setCount("tc-res", sum.RunningProcessCount ?? 0);
    setCount("tc-gpu", snap && snap.GpuVramIntelligence ? asArr(snap.GpuVramIntelligence.GpuProcesses).length : 0);
    setCount("tc-startup", smCnt);
    setCount("tc-privacy", privCnt);
    setCount("tc-storage", storCnt);
    setCount("tc-installers", instCnt);
    setCount("tc-tuning", tuneCnt);
    setCount("tc-incidents", diagCnt);
    setCount("tc-repairs", repCnt);
    setCount("tc-hw", sum.DriverCount ?? 0);
    setCount("tc-changes", (diff ? diff.TotalChanges : 0) + (snap ? asArr(snap.OptimizationComparisons).length : 0));
    setCount("tc-recovery", recovCnt);
  }

  function renderBanner(snap) {
    const realEl = document.getElementById("badgeRealSnapshot");
    const baseEl = document.getElementById("badgeBaselineClass");
    const synEl = document.getElementById("badgeSynthetic");
    const freshEl = document.getElementById("badgeFreshness");
    const covEl = document.getElementById("badgeCoverage");
    const privEl = document.getElementById("badgePrivacy");
    const metaEl = document.getElementById("bannerMeta");
    if (!snap) {
      if (realEl) realEl.classList.add("hidden");
      if (baseEl) baseEl.classList.add("hidden");
      if (synEl) synEl.classList.add("hidden");
      freshEl.textContent = "—"; covEl.textContent = "—"; privEl.textContent = "—"; metaEl.textContent = "";
      return;
    }
    const isDemo = !!(snap.IsSyntheticDemo || (state.bundle && state.bundle.IsSyntheticDemo));
    if (synEl) synEl.classList.toggle("hidden", !isDemo);
    if (realEl) {
      realEl.classList.toggle("hidden", isDemo);
      realEl.textContent = t("badgeRealSnapshot");
    }
    if (baseEl) {
      const bCls = String(snap.BaselineClassification || (snap.IsPinnedKnownGood ? "KnownGood" : "CANDIDATE_BASELINE"));
      baseEl.classList.remove("hidden");
      baseEl.className = "pill " + (snap.IsPinnedKnownGood ? "pill-ok" : "pill-warn");
      baseEl.textContent = `${bCls} (${lbl(bCls)})`;
    }
    const nowMs = state.bundle && state.bundle.ReferenceNowUtc ? Date.parse(state.bundle.ReferenceNowUtc) : Date.now();
    const ageMin = Math.max(0, Math.round(((nowMs - Date.parse(snap.TimestampUtc)) / 60000) * 10) / 10);
    const fLabel = ageMin <= 60 ? t("freshLabel") : (ageMin <= 1440 ? t("agingLabel") : t("staleLabel"));
    freshEl.className = "pill " + (ageMin <= 60 ? "pill-ok" : (ageMin <= 1440 ? "pill-warn" : "pill-danger"));
    freshEl.textContent = `${fLabel} (${ageMin} ${t("minShort")})`;

    const tier = String(snap.CoverageTier || "Incomplete");
    const isFull = tier === "Full" || tier === "Complete";
    const isLim = tier === "CompleteWithLimitations" || tier === "Limited";
    covEl.className = "pill " + (isFull ? "pill-ok" : (isLim ? "pill-warn" : "pill-danger"));
    const gapCnt = asArr(snap.CoverageGaps).length;
    covEl.textContent = (isFull ? t("covComplete") : (isLim ? t("covLimited") : t("covIncomplete"))) + (gapCnt > 0 ? ` · ${gapCnt} ${t("lblCoverageGaps").toLowerCase()}` : "");

    const privOk = !!(snap.InventoryMetrics && snap.InventoryMetrics.PrivacyVerifiedClean);
    privEl.className = "pill " + (privOk ? "pill-ok" : "pill-danger");
    privEl.textContent = privOk ? t("privacyClean") : t("privacyFlag");

    metaEl.textContent = `${snap.SnapshotId} · ${fmtDate(snap.TimestampUtc)} · ${t("bootPrefix")} ${snap.BootSessionId || "—"}`;
  }

  /* ==================== 1. MAIN OVERVIEW ==================== */
  function renderOverview(snap) {
    const el = document.getElementById("panel-overview");
    const sum = snap.Summary || {};
    const acc = (snap.Ownership && snap.Ownership.ResourceAccounting) || {};
    const hw = (snap.HardwareAndSystem && snap.HardwareAndSystem.CurrentObservations) || {};
    const os = hw.OperatingSystem || {};
    const cpu = asArr(hw.Cpu)[0] || {};
    const mem = hw.Memory || {};
    const gpus = asArr(hw.GpuAndDisplays);
    const blChecks = asArr(hw.BaselineChecks && hw.BaselineChecks.Checks);
    const prefs = (snap.HardwareAndSystem && snap.HardwareAndSystem.OwnerPreferences) || {};
    const gaps = asArr(snap.CoverageGaps);
    const inaccApps = asArr(snap.HistoricalApplicationLedger).filter(x => x && x.ObservationStatus === "TemporarilyInaccessible");
    const diff = getActiveDiff();
    const sm = snap.StartupManager || {};
    const ram = snap.RamIntelligence || {};
    const gpu = snap.GpuVramIntelligence || {};
    const uap = snap.UnifiedActionPlan || null;
    const rr = snap.ResourceRecommendations || {};
    const ia = snap.IncidentAnalysis || null;
    const diagIncidents = ia ? asArr(ia.Incidents) : [];
    const activeProblems = diagIncidents.filter(x => x.Severity === "Critical" || x.Severity === "High").length + (ram.SystemMemoryClass === "ConfirmedResourceExhaustion" ? 1 : 0);
    const eligibleActions = uap ? asArr(uap.EligibleRecommendations).length : asArr(rr.Recommendations).length;
    const blockedActions = uap ? asArr(uap.BlockedRecommendations).length : asArr(rr.Conflicts).length;

    const totM = Math.max(0.01, Number(acc.TotalObservedPrivate_MiB || 0));
    const confM = Number(acc.TotalConfirmedExclusive_MiB !== undefined ? acc.TotalConfirmedExclusive_MiB : 0);
    const probM = Number(acc.TotalProbableAttributed_MiB || 0);
    const shM = Number(acc.TotalSharedPools_MiB || 0);
    const ambM = Number(acc.TotalAmbiguous_MiB || 0);
    const unwM = Number(acc.TotalUnowned_MiB || 0);
    const pEx = Math.round((confM / totM) * 100), pPr = Math.round((probM / totM) * 100), pSh = Math.round((shM / totM) * 100), pAm = Math.round((ambM / totM) * 100);
    const pUn = Math.max(0, 100 - pEx - pPr - pSh - pAm);

    const vramDisp = gpu.TotalDedicatedVramRange_MiB ? `${gpu.TotalDedicatedVramRange_MiB} MiB` : `${gpu.TotalDedicatedVram_MiB ?? 0} MiB`;

    // Build 6 immediate answers (Section 14 Main Overview)
    const qaCards = [
      { tab: "diagnostics", cls: activeProblems > 0 || (sum.IncidentClusterCount ?? 0) > 0 ? "qa-danger" : "qa-ok", q: t("qaWrongQ"), a: (activeProblems > 0 || (sum.IncidentClusterCount ?? 0) > 0) ? `${t("qaNeedsAttention")}: ${diagIncidents.length || sum.IncidentClusterCount}` : t("qaNoCritical"), sub: diagIncidents[0] ? `${lbl(diagIncidents[0].FailureClass)} · ${diagIncidents[0].RelatedAppName || ""}` : lbl(ram.SystemMemoryClass || "ProductiveCachedMemory") },
      { tab: "resources", cls: gpu.DiscrepancyDetected ? "qa-warn" : "qa-ok", q: t("qaResourcesQ"), a: `${sum.TotalPrivateMemory_MiB ?? 0} MiB RAM · ${vramDisp} VRAM`, sub: `${lbl("Confirmed")}: ${confM} · ${lbl("Probable")}: ${probM} MiB${gpu.DiscrepancyDetected ? " · WDDM≠NV" : ""}` },
      { tab: "changes", cls: diff && diff.TotalChanges > 0 ? "qa-warn" : "qa-ok", q: t("qaChangedQ"), a: diff ? `${diff.TotalChanges} (${lbl("ConfirmedChange")}: ${diff.ConfirmedCount})` : t("qaNoChangesYet"), sub: diff && diff.FalseRemovalsPrevented > 0 ? `${t("kpiFalseRemovals")}: ${diff.FalseRemovalsPrevented}` : (diff ? `${diff.BaselineSnapshotId} → ${diff.CurrentSnapshotId}` : "—") },
      { tab: "diagnostics", cls: (diagIncidents.length > 0 || Number(sm.DuplicateMechanismCount || 0) > 0) ? "qa-warn" : "qa-ok", q: t("qaInvestigateQ"), a: diagIncidents.length > 0 ? fmtIncidentsWord(diagIncidents.length) : (Number(sm.DuplicateMechanismCount || 0) > 0 ? `${t("secDuplicateStartup")}: ${sm.DuplicateMechanismCount}` : t("qaNothingToInvestigate")), sub: (snap.PrivacyAssessment && asArr(snap.PrivacyAssessment.DriftEvents).length > 0) ? `${t("secPrivacyDrift")}: ${asArr(snap.PrivacyAssessment.DriftEvents).length}` : lbl(gpu.ContentionState || "ObservedAllocationOnly") },
      { tab: "planner", cls: eligibleActions > 0 ? "qa-ok" : "qa-warn", q: t("qaImproveQ"), a: eligibleActions > 0 ? `${eligibleActions} (${(uap && uap.SavingsSummary ? uap.SavingsSummary.DeduplicatedRam_MiB : rr.DeduplicatedRecoverable_MiB) ?? 0} MiB RAM)` : t("qaNoSafeChange"), sub: blockedActions > 0 ? `${t("secBlockedSafety")}: ${blockedActions}` : `${t("tabStorage")}: ${sum.StorageReclaimable_MiB ?? 0} MiB` },
      { tab: "recovery", cls: gaps.length > 0 || (sum.PrivacyUnverifiedAppsCount ?? 0) > 0 ? "qa-warn" : "qa-ok", q: t("qaUnknownQ"), a: gaps.length > 0 ? `${gaps.length} ${t("lblCoverageGaps").toLowerCase()}` : t("qaAllSourcesAvail"), sub: `${t("tabPrivacy")}: ${sum.PrivacyUnverifiedAppsCount ?? 0} ${t("lblUnverifiedShort")}${inaccApps.length ? " · " + inaccApps.length + " " + lbl("AppSourceInaccessible") : ""}` }
    ];

    const priorityItems = [];
    if (gaps.length) priorityItems.push({ sev: "sev-warn", badge: t("covIncomplete"), text: `${gaps.map(srcLbl).join(", ")}${inaccApps.length ? " · " + t("secLedgerGaps") + ": " + inaccApps.length : ""}` });
    if (ram.SystemMemoryClass === "SustainedMemoryPressure" || ram.SystemMemoryClass === "ConfirmedResourceExhaustion") priorityItems.push({ sev: "sev-danger", badge: lbl(ram.SystemMemoryClass), text: ram.SystemMemoryReason || "" });
    if (gpu.ContentionState === "DemonstratedWorkloadContention" || gpu.ContentionState === "WorkloadConflictCandidate") {
      const f0 = asArr(gpu.ContentionFindings)[0];
      priorityItems.push({ sev: gpu.ContentionState === "DemonstratedWorkloadContention" ? "sev-danger" : "sev-warn", badge: lbl(gpu.ContentionState), text: f0 ? fmtReason(f0.ReasonCode, f0.TemplateArgs, f0.Explanation) : "" });
    }
    if (Number(sm.DuplicateMechanismCount || 0) > 0) {
      priorityItems.push({ sev: "sev-warn", badge: t("secDuplicateStartup"), text: asArr(sm.DuplicateLaunchMechanisms).map(d => fmtReason(d.ReasonCode, d.TemplateArgs, d.Warning)).join(" · ") });
    }
    if (uap && asArr(uap.BlockedRecommendations).length > 0) {
      priorityItems.push({ sev: "sev-warn", badge: `${t("secBlockedSafety")}: ${asArr(uap.BlockedRecommendations).length}`, text: asArr(uap.BlockedRecommendations).slice(0, 2).map(b => fmtReason(b.ReasonCode, b.TemplateArgs, b.BlockedReason)).join(" · ") });
    }
    if (diagIncidents.length > 0) {
      priorityItems.push({ sev: "sev-danger", badge: `${t("tabDiagnostics")}: ${fmtIncidentsWord(diagIncidents.length)}`, text: diagIncidents.slice(0, 3).map(x => `${x.RelatedAppName || ""} (${lbl(x.FailureClass)}) — ${lbl(x.DiagnosisStatus)}`).join(" · ") });
    }

    el.innerHTML = `
      <div class="qa-grid">
        ${qaCards.map(c => `<div class="qa-card ${c.cls}" data-jump-tab="${esc(c.tab)}" tabindex="0" role="button">
          <div class="qa-q">${esc(c.q)}</div>
          <div class="qa-a">${esc(c.a)}</div>
          <div class="qa-sub">${esc(c.sub)}</div>
        </div>`).join("")}
      </div>

      <div class="card">
        <h2>${esc(t("secPriorityOverview"))}</h2>
        ${priorityItems.length ? `<div class="priority-list">${priorityItems.map(pi => `<div class="priority-item ${pi.sev}"><div><span class="badge ${pi.sev === "sev-danger" ? "badge-danger" : "badge-warn"}">${esc(pi.badge)}</span> <span style="margin-left:6px;">${esc(pi.text)}</span></div></div>`).join("")}</div>` : `<div class="callout callout-ok" style="margin-bottom:0;">${esc(t("noPriorityIssues"))}</div>`}
      </div>

      <div class="kpi-grid">
        <div class="kpi-card accent-info"><div class="kpi-label">${esc(t("kpiApps"))}</div><div class="kpi-value">${esc(sum.ApplicationCount ?? 0)}</div><div class="kpi-sub">${inaccApps.length ? `+${inaccApps.length} ${esc(lbl("AppSourceInaccessible"))}` : esc(t("kpiAppsSubNormal"))}</div></div>
        <div class="kpi-card accent-ok"><div class="kpi-label">${esc(t("kpiMemory"))}</div><div class="kpi-value">${esc(sum.TotalPrivateMemory_MiB ?? 0)} MiB</div><div class="kpi-sub">${esc(lbl("Confirmed"))}: ${esc(confM)} · ${esc(lbl("Probable"))}: ${esc(probM)} MiB</div></div>
        <div class="kpi-card ${(sum.PrivacyOptionalEnabledCount ?? 0) > 0 ? "accent-warn" : "accent-ok"}"><div class="kpi-label">${esc(t("tabPrivacy"))}</div><div class="kpi-value">${esc(sum.PrivacyOptionalEnabledCount ?? 0)}</div><div class="kpi-sub">${esc(lbl("ExplicitlyEnabled"))} · ${esc(sum.PrivacyUnverifiedAppsCount ?? 0)} ${esc(lbl("Unknown"))}</div></div>
        <div class="kpi-card accent-info"><div class="kpi-label">${esc(t("tabStorage"))}</div><div class="kpi-value">${esc(sum.StorageReclaimable_MiB ?? 0)} MiB</div><div class="kpi-sub">${esc(t("tabInstallers"))}: ${esc(sum.DeepInstallerCount ?? sum.InstallerEvidenceCount ?? 0)}</div></div>
      </div>

      <div class="section-grid">
        <div class="card">
          <h2>${esc(t("secResourceAccounting"))}</h2>
          <div class="callout ${acc.ReconciledExact ? "callout-ok" : "callout-warn"}">
            ${acc.ReconciledExact ? esc(t("reconciledExact")) : esc(t("deltaDetected"))} · <strong>${esc(acc.UniqueProcessInstanceCount ?? 0)}</strong> PID · <strong>${esc(acc.TotalObservedPrivate_MiB ?? 0)} MiB</strong>
          </div>
          <div class="mem-bar"><div class="mem-seg-exclusive" style="width:${pEx}%"></div><div class="mem-seg-probable" style="width:${pPr}%"></div><div class="mem-seg-shared" style="width:${pSh}%"></div><div class="mem-seg-ambiguous" style="width:${pAm}%"></div><div class="mem-seg-unowned" style="width:${pUn}%"></div></div>
          <div class="kv-list">
            <div class="kv-key">${esc(t("exclusiveMem"))}</div><div class="kv-val mono">${esc(confM)} MiB (${pEx}%)</div>
            <div class="kv-key">${esc(t("probableMem"))}</div><div class="kv-val mono">${esc(probM)} MiB (${pPr}%)</div>
            <div class="kv-key">${esc(t("sharedPoolMem"))}</div><div class="kv-val mono">${esc(shM)} MiB (${pSh}%)</div>
            <div class="kv-key">${esc(t("ambiguousMem"))}</div><div class="kv-val mono">${esc(ambM)} MiB (${pAm}%)</div>
            <div class="kv-key">${esc(t("unownedMem"))}</div><div class="kv-val mono">${esc(unwM)} MiB (${pUn}%)</div>
          </div>
        </div>

        <div class="card">
          <h2>${esc(t("secSystemOverview"))}</h2>
          <div class="kv-list">
            <div class="kv-key">${esc(t("lblOs"))}</div><div class="kv-val">${esc(os.Caption || "—")} <span class="muted">(${esc(t("lblBuild"))} ${esc(os.BuildNumber || "—")}, ${esc(os.Architecture || "—")})</span></div>
            <div class="kv-key">${esc(t("lblLastBoot"))}</div><div class="kv-val mono">${fmtDate(os.LastBootUtc)}</div>
            <div class="kv-key">${esc(t("lblCpu"))}</div><div class="kv-val">${esc(cpu.Name || "—")} <span class="muted">(${esc(cpu.Cores ?? "—")} ${esc(t("lblCores"))} / ${esc(cpu.LogicalProcessors ?? "—")} ${esc(t("lblThreads"))})</span></div>
            <div class="kv-key">${esc(t("lblRam"))}</div><div class="kv-val mono">${esc(mem.TotalPhysical_GiB ?? "—")} GiB</div>
            <div class="kv-key">${esc(t("lblGpu"))}</div><div class="kv-val">${gpus.map(g => {
              const vramM = g.DedicatedMemory_MiB ?? g.AdapterRam_MB;
              const vramStr = (vramM !== null && vramM !== undefined) ? ` · ${vramM} MiB` : "";
              return `${esc(g.Name)} <span class="mono muted">(v${esc(g.DriverVersion || "?")}${esc(vramStr)})</span>`;
            }).join("; ") || "—"}</div>
          </div>
        </div>
      </div>

      <div class="card">
        <h2>${esc(t("secBaselineVsObs"))}</h2>
        <div class="kv-list" style="margin-bottom:12px;">
          <div class="kv-key">${esc(t("lblTaskbarMonitor"))}</div><div class="kv-val">${esc(prefs.UnifiedTaskbarMonitor || "—")}</div>
          <div class="kv-key">${esc(t("lblExcludedProducts"))}</div><div class="kv-val">${esc(asArr(prefs.ExcludedProducts).join(", ") || "—")}</div>
        </div>
        ${blChecks.length ? `<div class="table-wrap"><table class="data-table">
          <thead><tr><th>${esc(t("colCheck"))}</th><th>${esc(t("colExpected"))}</th><th>${esc(t("colActual"))}</th><th>${esc(t("colStatus"))}</th></tr></thead>
          <tbody>${blChecks.map(c => `<tr><td><strong>${esc(lbl(c.Name))}</strong></td><td class="mono">${esc(lbl(c.Expected))}</td><td class="mono">${esc(lbl(c.Actual))}</td><td><span class="badge ${badgeClass(c.Status)}">${esc(lbl(c.Status))}</span></td></tr>`).join("")}</tbody>
        </table></div>` : `<p class="muted">${esc(t("noneWord"))}</p>`}
      </div>
    `;
    el.querySelectorAll("[data-jump-tab]").forEach(card => {
      const go = () => setTab(card.getAttribute("data-jump-tab"));
      card.addEventListener("click", go);
      card.addEventListener("keydown", ev => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); go(); } });
    });
  }

  /* ==================== 2. UNIFIED ACTION PLANNER & CONFLICTS ==================== */
  function renderPlanner(snap) {
    const el = document.getElementById("panel-planner");
    const uap = snap.UnifiedActionPlan || null;
    const rr = snap.ResourceRecommendations || {};
    const eligible = uap ? asArr(uap.EligibleRecommendations) : asArr(rr.Recommendations);
    const blocked = uap ? asArr(uap.BlockedRecommendations) : [];
    const conflicts = uap ? asArr(uap.Conflicts) : asArr(rr.Conflicts);
    const mutex = uap ? asArr(uap.MutuallyExclusivePairs) : [];
    const sav = (uap && uap.SavingsSummary) || { RawRam_MiB: rr.RawOverlappingSaving_MiB || 0, DeduplicatedRam_MiB: rr.DeduplicatedRecoverable_MiB || 0, RawStorageBytes: 0, DeduplicatedStorageBytes: 0 };
    const workloads = ["GeneralDesktop", "Gaming", "LocalAiInference", "SoftwareDevelopment", "CompilationBuild", "Multitasking", "Modeling3D", "Slicing3DPrinting"];
    const gpu = snap.GpuVramIntelligence || {};
    const aiRange = gpu.CachedAiModelVramRange_MiB || String(gpu.CachedAiModelVram_MiB || 0);
    const wlAdvisory = Number(gpu.CachedAiModelVram_MiB || 0) >= 1024
      ? (state.selectedWorkload === "LocalAiInference"
          ? fmtReason("WL_CACHED_AI_BENEFICIAL", { Range: aiRange }, "")
          : (["Gaming", "Modeling3D", "Slicing3DPrinting"].includes(state.selectedWorkload)
              ? fmtReason("WL_CACHED_AI_HEADROOM_LOSS", { Range: aiRange, Workload: state.selectedWorkload }, "")
              : `${lbl(state.selectedWorkload)}: ${aiRange} MiB ${lbl("CachedAiModels")}`))
      : `${lbl(state.selectedWorkload)} · ${t("lblNoImplicitConsent")}`;

    el.innerHTML = `
      <div class="callout callout-info">${esc(t("simBanner"))}</div>
      <div class="workload-bar">
        <div><strong>${esc(t("secWorkloadLens"))}</strong><div class="muted">${esc(wlAdvisory)}</div></div>
        <select id="workloadLensSelect" aria-label="Workload lens">
          ${workloads.map(w => `<option value="${esc(w)}" ${w === state.selectedWorkload ? "selected" : ""}>${esc(lbl(w))}</option>`).join("")}
        </select>
      </div>

      <div class="kpi-grid">
        <div class="kpi-card accent-ok"><div class="kpi-label">${esc(t("kpiRecsCount"))} (${esc(lbl("Recommended"))})</div><div class="kpi-value">${esc(eligible.length)}</div><div class="kpi-sub">${uap ? `${esc(uap.ActionReadyCount ?? eligible.length)} ${esc(lbl("ReadyForApprovalPreview"))} · ${esc(uap.AdvisoryManualReviewCount ?? 0)} ${esc(lbl("AdvisoryManualReviewOnly"))}` : (uap && uap.NoChangeRecommended ? esc(t("qaNoSafeChange")) : esc(lbl("FullyReversible")))}</div></div>
        <div class="kpi-card ${blocked.length > 0 ? "accent-danger" : "accent-ok"}"><div class="kpi-label">${esc(t("secBlockedSafety"))}</div><div class="kpi-value">${esc(blocked.length)}</div><div class="kpi-sub">${esc(t("kpiConflictsCount"))}: ${esc(conflicts.length)}</div></div>
        <div class="kpi-card accent-info"><div class="kpi-label">${esc(t("lblSelectedActionRam"))}</div><div class="kpi-value">${esc(sav.EstimatedSelectedActionsRam_MiB ?? sav.DeduplicatedRam_MiB ?? 0)} MiB</div><div class="kpi-sub">${esc(t("lblConditionalRam"))}: ${esc(sav.ConditionalRecoverableRam_MiB ?? sav.RawRam_MiB ?? 0)} MiB${Number(sav.VerifiedMeasuredRamImprovement_MiB || 0) > 0 ? ` · ${esc(t("lblVerifiedTrialRam"))}: ${esc(sav.VerifiedMeasuredRamImprovement_MiB)} MiB` : ""}</div></div>
        <div class="kpi-card accent-info"><div class="kpi-label">${esc(t("kpiDedupSaving"))} (${esc(t("tabStorage"))})</div><div class="kpi-value">${esc(fmtMiBFromBytes(sav.DeduplicatedStorageBytes || 0))}</div><div class="kpi-sub">${esc(t("kpiRawOverlap"))}: ${esc(fmtMiBFromBytes(sav.RawStorageBytes || 0))}</div></div>
      </div>

      ${mutex.length ? `<div class="callout callout-danger"><strong>${esc(t("secMutuallyExclusive"))} (${mutex.length}):</strong> ${mutex.map(m => `${esc(m.RecommendationIdA || m.FirstId || m.RecommendationA || "")} ↔ ${esc(m.RecommendationIdB || m.SecondId || m.RecommendationB || "")}: ${esc(fmtReason(m.ReasonCode, m.TemplateArgs, m.Reason))}`).join(" · ")}</div>` : ""}

      <div class="card">
        <h2>${esc(t("secUnifiedPlan"))} (${eligible.length})</h2>
        ${eligible.length ? `<div class="table-wrap"><table class="data-table">
          <thead><tr><th>${esc(t("colRankScore"))}</th><th>${esc(t("colTargetObj"))}</th><th>${esc(t("colSummary"))}</th><th>${esc(t("colBenefitClass"))}</th><th>${esc(t("colActionSim"))}</th></tr></thead>
          <tbody>${eligible.map((r, idx) => {
            const desc = r.SourceReasonCode
              ? fmtReason(r.SourceReasonCode, r.SourceTemplateArgs, r.ObservedBehavior || r.Summary || "")
              : (state.lang === "ru" && r.ReasonCode && dict().reasons && dict().reasons[r.ReasonCode]
                  ? fmtReason(r.ReasonCode, r.TemplateArgs, r.ObservedBehavior || r.Summary || "")
                  : (r.ObservedBehavior || r.Summary || fmtReason(r.ReasonCode, r.TemplateArgs, "")));
            const benCls = r.BenefitClassification || r.BenefitClass || "UNKNOWN";
            const subCat = lbl(r.ActionType || r.Category || r.Domain || r.SourceModule || "");
            const readySt = r.ExecutionReadiness || (r.ActionReady === false ? "AdvisoryManualReviewOnly" : "ReadyForApprovalPreview");
            const readyBadgeCls = r.ActionReady === false ? "badge-warn" : "badge-ok";
            const trialHtml = r.LinkedTrialOutcome ? `<div style="margin-top:4px;"><span class="badge ${badgeClass(r.LinkedTrialOutcome)}">${esc(lbl(r.LinkedTrialOutcome))}</span>${r.VerifiedMeasuredImprovement_MiB !== null && r.VerifiedMeasuredImprovement_MiB !== undefined ? ` <span class="mono muted">${esc(r.VerifiedMeasuredImprovement_MiB)} MiB</span>` : ""}</div>` : "";
            const memDetailHtml = (Number(r.ConditionalRecoverableAllocation_MiB || 0) > 0 || Number(r.EstimatedSavingForSelectedAction_MiB || 0) > 0)
              ? `<div class="mono muted" style="margin-top:3px;">${esc(t("lblSelectedActionRam"))}: <strong>${esc(r.EstimatedSavingForSelectedAction_MiB ?? r.EstimatedRamSaving_MiB ?? 0)} MiB</strong> · ${esc(t("lblConditionalRam"))}: ${esc(r.ConditionalRecoverableAllocation_MiB ?? 0)} MiB</div>`
              : "";
            return `<tr>
              <td class="mono"><strong>#${esc(r.EffectiveRank || (idx + 1))}</strong>${r.PriorityScore !== undefined ? `<div class="muted">${esc(r.PriorityScore)}</div>` : ""}</td>
              <td><strong>${esc(r.TargetApp || r.Title || r.Id)}</strong><div class="muted">${esc(subCat)}</div><div style="margin-top:4px;"><span class="badge ${readyBadgeCls} badge-wrap">${esc(lbl(readySt))}</span></div></td>
              <td><div>${esc(desc)}</div>${memDetailHtml}${(state.lang !== "ru" && r.ExpectedBenefit) ? `<div class="muted" style="margin-top:3px;">${esc(r.ExpectedBenefit)}</div>` : ""}
                <details class="tech-details"><summary>${esc(t("techDetailsToggle"))}</summary><div class="tech-details-body">
                  <div>Id: ${esc(r.Id || "—")} · AppId: ${esc(r.AppId || "—")} · TargetBinding: ${esc(r.TargetBindingId || "—")}</div>
                  <div>Control/Startup: ${esc(r.ControlId || r.StartupId || "—")} · Path: ${esc(r.TargetPath || "—")}</div>
                  <div>State: ${esc(r.ObservedPreviousState || "—")} → ${esc(r.IntendedState || "—")} · Reversibility: ${esc(r.Reversibility || "—")}</div>
                  <div>Evidence: ${esc(r.EvidenceId || "—")} @ ${esc(r.EvidenceTimestampUtc || "—")} · Verification: ${esc(r.VerificationProcedure || "—")}</div>
                  <div>Consequences: ${esc(r.Consequences || "—")}${asArr(r.MissingTargetMetadata).length ? ` · Missing: ${esc(asArr(r.MissingTargetMetadata).join(", "))}` : ""}</div>
                </div></details>
              </td>
              <td><span class="badge ${badgeClass(benCls)}">${esc(lbl(benCls))}</span><div class="muted" style="margin-top:3px;">${esc(lbl(r.Confidence || "Medium"))}</div>${trialHtml}</td>
              <td><button type="button" class="btn-sim" data-sim-kind="planner" data-sim-idx="${idx}">${esc(t("btnPreviewSim"))}</button></td>
            </tr>`;
          }).join("")}</tbody>
        </table></div>` : `<p class="muted">${esc(t("noRecsData"))}</p>`}
      </div>

      ${blocked.length ? `<div class="card">
        <h2>${esc(t("secBlockedSafety"))} (${blocked.length})</h2>
        <div class="table-wrap"><table class="data-table">
          <thead><tr><th>${esc(t("colTargetObj"))}</th><th>${esc(t("colPolicyGuard"))}</th><th>${esc(t("colSummary"))}</th></tr></thead>
          <tbody>${blocked.map(b => `<tr>
            <td><strong>${esc(b.TargetApp || b.Title || b.Id)}</strong><div class="muted">${esc(lbl(b.ConflictRuleId || b.ConflictType || "Protected"))}</div></td>
            <td><span class="badge badge-danger">${esc(lbl("Blocked"))}</span>${b.PriorityScore !== undefined ? `<div class="muted mono">${esc(b.PriorityScore)} → ${esc(lbl("Blocked"))}</div>` : ""}</td>
            <td><div>${esc(fmtReason(b.ReasonCode, b.TemplateArgs, b.BlockedReason || b.Reason || ""))}</div></td>
          </tr>`).join("")}</tbody>
        </table></div>
      </div>` : ""}
    `;
    const wlSel = document.getElementById("workloadLensSelect");
    if (wlSel) wlSel.onchange = e => { state.selectedWorkload = e.target.value; renderPlanner(snap); };
    el.querySelectorAll("button[data-sim-kind='planner']").forEach(btn => {
      btn.addEventListener("click", () => {
        const item = eligible[Number(btn.getAttribute("data-sim-idx"))];
        if (item) {
          openSimDrawer({
            title: item.TargetApp || item.Title || item.Id,
            targetBinding: item.TargetBindingId || item.ComponentId || item.TargetPath || item.Id,
            action: lbl(item.ActionType) || t("simActionReviewApply"),
            beforeState: item.ObservedPreviousState || "—",
            afterState: item.IntendedState || "—",
            rollback: item.RollbackProcedure || lbl(item.Reversibility || "UnverifiedReversibility"),
            verification: item.VerificationProcedure || "—",
            consequences: item.Consequences || "—",
            evidence: item.EvidenceTimestampUtc ? `${item.EvidenceId || "—"} · ${fmtDate(item.EvidenceTimestampUtc)}` : (item.EvidenceId || "—"),
            approval: item.ApprovalRequirements || "—",
            actionReady: item.ActionReady !== false,
            readiness: item.ExecutionReadiness || (item.ActionReady === false ? "AdvisoryManualReviewOnly" : "ReadyForApprovalPreview"),
            missingMeta: asArr(item.MissingTargetMetadata)
          });
        }
      });
    });
  }

  /* ==================== 3. APPLICATIONS + DRAWER ==================== */
  function renderApplications(snap) {
    const q = (document.getElementById("appSearch").value || "").trim().toLowerCase();
    const sc = document.getElementById("filterScope").value;
    const mt = document.getElementById("filterMethod").value;
    const feat = document.getElementById("filterFeature").value;
    const sortBy = document.getElementById("sortApps").value;
    const psEl = document.getElementById("pageSizeApps");
    state.pageSize = Number((psEl && psEl.value) || 100);

    const allApps = asArr(snap.Applications);
    const filtered = [];
    for (let i = 0; i < allApps.length; i++) {
      const a = allApps[i];
      if (sc && a.InstallScope !== sc) continue;
      if (mt && a.InstallMethod !== mt) continue;
      if (feat === "startup" && asArr(a.RelatedStartupEntries).length === 0) continue;
      if (feat === "runtime" && !asArr(a.RelatedProcesses).some(p => p.IsSharedHost)) continue;
      if (feat === "incidents" && asArr(a.RelatedCrashesAndFindings).length === 0) continue;
      if (feat === "running" && asArr(a.RelatedProcesses).length === 0) continue;
      if (q) {
        const hay = `${a.DisplayName || ""} ${a.Publisher || ""} ${a.ProductFamily || ""} ${a.AppId || ""} ${a.InstallLocation || ""} ${a.Channel || ""}`.toLowerCase();
        if (!hay.includes(q)) continue;
      }
      filtered.push(a);
    }
    filtered.sort((a, b) => {
      if (sortBy === "memory") return getAppExclusiveMem(b.AppId) - getAppExclusiveMem(a.AppId);
      if (sortBy === "processes") return asArr(b.RelatedProcesses).length - asArr(a.RelatedProcesses).length;
      if (sortBy === "incidents") return asArr(b.RelatedCrashesAndFindings).length - asArr(a.RelatedCrashesAndFindings).length;
      if (sortBy === "version") return String(b.InstalledVersion || "").localeCompare(String(a.InstalledVersion || ""));
      return String(a.DisplayName || "").localeCompare(String(b.DisplayName || ""), state.lang);
    });
    const totalPages = Math.max(1, Math.ceil(filtered.length / state.pageSize));
    if (state.page > totalPages) state.page = totalPages;
    const startIdx = (state.page - 1) * state.pageSize;
    const pageRows = filtered.slice(startIdx, startIdx + state.pageSize);
    document.getElementById("appResultCount").textContent = `${t("shownPrefix")} ${filtered.length} ${t("ofWord")} ${allApps.length}`;
    const tbody = document.getElementById("appsTableBody");
    tbody.innerHTML = pageRows.map(a => {
      const procs = asArr(a.RelatedProcesses), mem = getAppExclusiveMem(a.AppId), probMem = getAppProbableMem(a.AppId);
      const startups = asArr(a.RelatedStartupEntries), crashes = asArr(a.RelatedCrashesAndFindings);
      const crashEvents = crashes.reduce((acc, c) => acc + Number(c.TotalEventEntries || 0), 0);
      return `<tr class="clickable-row" data-appid="${esc(a.AppId)}">
        <td><div class="cell-title" title="${esc(fmtDisplayName(a.DisplayName))}">${esc(fmtDisplayName(a.DisplayName))}</div><div class="muted">${esc(lbl(a.Channel || "Stable"))}</div></td>
        <td><div>${esc(a.Publisher ? lbl(a.Publisher) : "—")}</div><div class="muted">${esc(a.ProductFamily ? lbl(a.ProductFamily) : "")}</div></td>
        <td class="mono nowrap">${esc(a.InstalledVersion || "—")}<div class="muted">${esc(a.Architecture ? lbl(a.Architecture) : "")}</div></td>
        <td><span class="badge badge-neutral">${esc(lbl(a.InstallScope))}</span> <span class="badge badge-info">${esc(lbl(a.InstallMethod))}</span></td>
        <td class="mono">${procs.length} / ${mem} MiB${probMem > 0 ? `<div class="muted">+${probMem} MiB (${esc(lbl("Probable"))})</div>` : ""}</td>
        <td>${startups.length ? startups.map(s => `<span class="badge ${badgeClass(s.EffectiveState)}">${esc(lbl(s.EffectiveState))}</span>`).join(" ") : `<span class="muted">—</span>`}</td>
        <td>${crashes.length ? `<span class="badge badge-danger">${crashes.length} (${crashEvents})</span>` : `<span class="muted">0</span>`}</td>
        <td><span class="badge ${badgeClass(a.RelationshipConfidence)}">${esc(lbl(a.RelationshipConfidence))}</span></td>
      </tr>`;
    }).join("");

    const pagEl = document.getElementById("appsPagination");
    if (totalPages > 1) {
      pagEl.classList.remove("hidden");
      pagEl.innerHTML = `<span>${startIdx + 1}–${Math.min(startIdx + state.pageSize, filtered.length)} ${esc(t("ofWord"))} ${filtered.length}</span><div><button type="button" class="page-btn" id="btnPrevPage" ${state.page <= 1 ? "disabled" : ""}>${esc(t("prevPage"))}</button><span class="mono" style="margin:0 8px;">${state.page} / ${totalPages}</span><button type="button" class="page-btn" id="btnNextPage" ${state.page >= totalPages ? "disabled" : ""}>${esc(t("nextPage"))}</button></div>`;
      const prevBtn = document.getElementById("btnPrevPage"), nextBtn = document.getElementById("btnNextPage");
      if (prevBtn) prevBtn.onclick = () => { if (state.page > 1) { state.page--; renderApplications(snap); } };
      if (nextBtn) nextBtn.onclick = () => { if (state.page < totalPages) { state.page++; renderApplications(snap); } };
    } else {
      pagEl.classList.add("hidden"); pagEl.innerHTML = "";
    }
  }

  function openAppDrawer(appId) {
    const snap = getActiveSnapshot();
    if (!snap) return;
    const app = asArr(snap.Applications).find(a => a.AppId === appId);
    if (!app) return;
    state.selectedAppId = appId;
    state.simItem = null;
    document.getElementById("drawerTitle").textContent = app.DisplayName;
    document.getElementById("drawerSub").textContent = `${app.Publisher || lbl("Unknown")} · v${app.InstalledVersion || "—"} · ${lbl(app.InstallScope)} / ${lbl(app.InstallMethod)}`;
    const procs = asArr(app.RelatedProcesses), startups = asArr(app.RelatedStartupEntries), svcs = asArr(app.RelatedServices);
    const tasks = asArr(app.RelatedScheduledTasks), updaters = asArr(app.RelatedUpdaters), installers = asArr(app.RelatedPackageAndInstallerEvidence), crashes = asArr(app.RelatedCrashesAndFindings);

    document.getElementById("drawerBody").innerHTML = `
      <div class="drawer-section"><h4>${esc(t("drawerIdentity"))}</h4><div class="kv-list">
        <div class="kv-key">${esc(t("colPublisher"))}</div><div class="kv-val">${esc(app.Publisher || "—")}</div>
        <div class="kv-key">${esc(t("lblFamilyChannel"))}</div><div class="kv-val">${esc(app.ProductFamily || "—")} · ${esc(lbl(app.Channel || "Stable"))}</div>
        <div class="kv-key">${esc(t("lblInstallLocation"))}</div><div class="kv-val mono">${esc(app.InstallLocation || "—")}</div>
        <div class="kv-key">${esc(t("lblExecutables"))}</div><div class="kv-val mono">${esc(asArr(app.ExecutableIdentities).join(", ") || "—")}</div>
      </div></div>
      <div class="drawer-section"><h4>${esc(t("drawerLineage"))}</h4><div class="kv-list">
        <div class="kv-key">${esc(t("lblFirstObserved"))}</div><div class="kv-val mono">${fmtDate(app.FirstObservedUtc)}</div>
        <div class="kv-key">${esc(t("lblLastObserved"))}</div><div class="kv-val mono">${fmtDate(app.LastObservedUtc)}</div>
        <div class="kv-key">${esc(t("lblVersionHistory"))}</div><div class="kv-val mono">${esc(asArr(app.VersionHistory).join(" → ") || "—")}</div>
      </div></div>
      <div class="drawer-section"><h4>${esc(t("drawerComponents"))}</h4>
        ${procs.map(p => `<div class="sub-item"><span class="badge ${badgeClass(p.OwnershipClass)}">${esc(lbl(p.OwnershipClass))}</span> <strong>${esc(p.ProcessName)}</strong> <span class="mono muted">PID ${esc(p.PID)} · ${esc(p.Private_MiB)} MiB</span></div>`).join("") || `<div class="muted">${esc(t("noneWord"))}</div>`}
        ${startups.map(s => `<div class="sub-item"><span class="badge ${badgeClass(s.EffectiveState)}">${esc(lbl(s.EffectiveState))}</span> <strong>${esc(s.Name)}</strong><div class="cell-path">${esc(s.CanonicalStore)}</div></div>`).join("")}
        ${svcs.map(s => `<div class="sub-item"><span class="badge ${badgeClass(s.OwnershipClass)}">${esc(lbl(s.OwnershipClass))}</span> ${esc(t("lblService"))}: <strong>${esc(s.Name)}</strong> (${esc(lbl(s.StartMode))})</div>`).join("")}
        ${tasks.map(tk => `<div class="sub-item"><span class="badge ${badgeClass(tk.OwnershipClass)}">${esc(lbl(tk.OwnershipClass))}</span> ${esc(t("lblTask"))}: <span class="mono">${esc(tk.TaskId)}</span></div>`).join("")}
      </div>
      <div class="drawer-section"><h4>${esc(t("drawerUpdatersInstallers"))}</h4>
        ${updaters.map(u => `<div class="sub-item"><strong>${esc(u.Name)}</strong> (${esc(u.ServedAppCount)} ${esc(t("lblAppsServedSuffix"))})</div>`).join("")}
        ${installers.map(i => `<div class="sub-item"><span class="badge ${badgeClass(i.Classification)}">${esc(lbl(i.Classification))}</span> <strong>${esc(i.Name)}</strong></div>`).join("") || `<div class="muted">${esc(t("noneWord"))}</div>`}
      </div>
      <div class="drawer-section"><h4>${esc(t("drawerIncidents"))}</h4>
        ${crashes.map(c => `<div class="sub-item"><span class="badge ${badgeClass(c.IncidentClassification)}">${esc(lbl(c.IncidentClassification))}</span> <strong>${esc(c.FaultingModule)}</strong> <span class="mono">${esc(c.ExceptionCode)}</span> (${esc(c.TotalEventEntries)})</div>`).join("") || `<div class="muted">${esc(t("noneWord"))}</div>`}
      </div>
      <details class="tech-details"><summary>${esc(t("techDetailsToggle"))}</summary><div class="tech-details-body"><div>AppId: ${esc(app.AppId)}</div><div>Sources: ${esc(asArr(app.SourceNames).join(", "))}</div></div></details>
    `;
    showDrawer();
  }

  /* ==================== INTERACTIVE SIMULATION SANDBOX DRAWER ==================== */
  function openSimDrawer(item) {
    state.simItem = item;
    state.simStep = "preview";
    state.simApproved = false;
    state.selectedAppId = null;
    renderSimDrawer();
    showDrawer();
  }
  function renderSimDrawer() {
    const it = state.simItem;
    if (!it) return;
    document.getElementById("drawerTitle").textContent = `${t("btnPreviewSim")}: ${it.title}`;
    document.getElementById("drawerSub").textContent = it.targetBinding || "";
    const isApplied = state.simStep === "applied";
    const isRolled = state.simStep === "rolledback";
    const canExecSim = it.actionReady !== false;
    const missList = asArr(it.missingMeta);
    document.getElementById("drawerBody").innerHTML = `
      <div class="callout callout-warn"><strong>${esc(t("simBanner"))}</strong></div>
      ${!canExecSim ? `<div class="callout callout-danger"><strong>${esc(lbl(it.readiness || "AdvisoryManualReviewOnly"))}:</strong> ${esc(t("lblActionIncompleteBlock"))}${missList.length ? ` (${esc(t("lblMissingFields"))}: ${esc(missList.join(", "))})` : ""}</div>` : ""}
      <div class="sim-stepper">
        <span class="badge ${state.simStep === "preview" ? "badge-info" : "badge-ok"}">${esc(t("simStepPreview"))}</span>
        <span class="badge ${state.simApproved ? "badge-ok" : "badge-neutral"}">${esc(t("simStepApprove"))}</span>
        <span class="badge ${isApplied ? "badge-ok" : "badge-neutral"}">${esc(t("simStepApply"))}</span>
        <span class="badge ${isRolled ? "badge-ok" : "badge-neutral"}">${esc(t("simStepRollback"))}</span>
      </div>
      <div class="drawer-section">
        <div class="kv-list">
          <div class="kv-key">${esc(t("colTargetObj"))}</div><div class="kv-val mono">${esc(it.targetBinding || "—")}</div>
          <div class="kv-key">${esc(t("colActionSim"))}</div><div class="kv-val">${esc(it.action || "—")}</div>
          <div class="kv-key">${esc(t("colBeforeAfter"))}</div><div class="kv-val"><span>${esc(it.beforeState || "—")}</span> → <strong>${esc(it.afterState || "—")}</strong></div>
          ${it.evidence ? `<div class="kv-key">${esc(t("lblEvidenceFreshness"))}</div><div class="kv-val mono">${esc(it.evidence)}</div>` : ""}
          <div class="kv-key">${esc(t("colRollback"))}</div><div class="kv-val">${esc(it.rollback || "—")}</div>
          ${it.consequences ? `<div class="kv-key">${esc(t("colConsequences"))}</div><div class="kv-val">${esc(it.consequences)}</div>` : ""}
          <div class="kv-key">${esc(t("lblVerificationProc"))}</div><div class="kv-val">${esc(it.verification || "—")}</div>
          ${it.approval ? `<div class="kv-key">${esc(t("lblApprovalReq"))}</div><div class="kv-val">${esc(it.approval)}</div>` : ""}
        </div>
      </div>
      <div class="drawer-section">
        <label class="sim-approve-lbl">
          <input type="checkbox" id="chkSimApprove" ${state.simApproved ? "checked" : ""} ${!canExecSim ? "disabled" : ""}>
          <span>${esc(t("simStepApprove"))}: <span class="mono">${esc(it.targetBinding || it.title)}</span></span>
        </label>
        <div style="display:flex;flex-wrap:wrap;gap:8px;">
          <button type="button" class="btn-sim btn-sim-ok" id="btnSimApply" ${(!canExecSim || !state.simApproved || isApplied) ? "disabled" : ""}>${esc(t("simStepApply"))}</button>
          <button type="button" class="btn-sim btn-sim-warn" id="btnSimRollback" ${(!isApplied) ? "disabled" : ""}>${esc(t("simStepRollback"))}</button>
        </div>
      </div>
      ${isApplied ? `<div class="callout callout-ok">${esc(t("simAppliedOk"))}</div>` : ""}
      ${isRolled ? `<div class="callout callout-info">${esc(t("simRolledBackOk"))}</div>` : ""}
    `;
    const chk = document.getElementById("chkSimApprove");
    if (chk) chk.onchange = e => { state.simApproved = !!e.target.checked; renderSimDrawer(); };
    const bApp = document.getElementById("btnSimApply");
    if (bApp) bApp.onclick = () => { state.simStep = "applied"; renderSimDrawer(); };
    const bRb = document.getElementById("btnSimRollback");
    if (bRb) bRb.onclick = () => { state.simStep = "rolledback"; renderSimDrawer(); };
  }
  function showDrawer() {
    document.getElementById("drawerBackdrop").classList.remove("hidden");
    const d = document.getElementById("appDrawer");
    d.classList.remove("hidden"); d.setAttribute("aria-hidden", "false");
  }
  function closeDrawer() {
    document.getElementById("drawerBackdrop").classList.add("hidden");
    const d = document.getElementById("appDrawer");
    d.classList.add("hidden"); d.setAttribute("aria-hidden", "true");
    state.selectedAppId = null; state.simItem = null;
  }

  /* ==================== 4. RAM, CPU & PROCESS TREE ==================== */
  function renderResources(snap) {
    const el = document.getElementById("panel-resources");
    const ram = snap.RamIntelligence || {};
    const samp = snap.ResourceSampling || null;
    const ts = samp ? asArr(samp.TimeSeries) : [];
    const perApp = asArr(ram.PerAppMemoryAssessment);
    const tree = asArr(snap.Ownership && snap.Ownership.ProcessTree);
    const tsLabels = ts.map(x => String(x.TimestampUtc || "").slice(11, 19));

    el.innerHTML = `
      <div class="section-grid">
        <div class="card">
          <h2>${esc(t("secRamOverview"))}</h2>
          <div class="callout ${ram.SystemMemoryClass === "SustainedMemoryPressure" || ram.SystemMemoryClass === "ConfirmedResourceExhaustion" ? "callout-danger" : "callout-ok"}">
            <span class="badge ${badgeClass(ram.SystemMemoryClass)}">${esc(lbl(ram.SystemMemoryClass || "InsufficientEvidence"))}</span>
            <span style="margin-left:6px;">${esc(fmtRamSystemReason(ram))}</span>
          </div>
          <div class="kv-list">
            <div class="kv-key">${esc(t("lblInstalledRam"))}</div><div class="kv-val mono">${esc(ram.InstalledPhysical_MiB ?? "—")} MiB</div>
            <div class="kv-key">${esc(t("lblAvailableRam"))}</div><div class="kv-val mono">${ram.AvailablePhysical_MiB != null ? `${esc(ram.AvailablePhysical_MiB)} MiB (${esc(ram.AvailablePhysical_Pct)}%)` : "—"}</div>
            <div class="kv-key">${esc(t("lblSystemCommit"))}</div><div class="kv-val mono">${ram.SystemCommit_MiB != null ? `${esc(ram.SystemCommit_MiB)} / ${esc(ram.CommitLimit_MiB)} MiB (${esc(ram.CommitHeadroom_MiB)} MiB ${esc(t("lblFreeShort"))})` : "—"}</div>
            <div class="kv-key">${esc(t("lblStandbyCache"))}</div><div class="kv-val mono">${ram.Standby_MiB != null ? `${esc(ram.Standby_MiB)} / ${esc(ram.FileCache_MiB)} / ${esc(ram.CompressedMemory_MiB)} MiB` : "—"}</div>
            <div class="kv-key">${esc(t("lblKernelPools"))}</div><div class="kv-val mono">${ram.KernelPagedPool_MiB != null ? `${esc(ram.KernelPagedPool_MiB)} / ${esc(ram.KernelNonPagedPool_MiB)} MiB` : "—"}</div>
            <div class="kv-key">${esc(t("lblPagefile"))}</div><div class="kv-val mono">${ram.PagefileUsage_MiB != null ? `${esc(ram.PagefileUsage_MiB)} / ${esc(ram.PagefileTotal_MiB)} MiB` : "—"}</div>
            <div class="kv-key">${esc(t("lblEvent2004"))}</div><div class="kv-val mono">${esc(ram.ResourceExhaustionCount ?? 0)}</div>
          </div>
          <div class="muted" style="margin-top:8px;">${esc(t("lblAntiPlaceboNote"))}</div>
        </div>
        <div class="card">
          <h2>${esc(t("secCpuRamCharts"))}</h2>
          ${ts.length ? `
            <div class="chart-box" style="margin-bottom:10px;"><div class="chart-header"><span class="chart-title">${esc(t("lblCpuSeries"))}</span><div class="chart-legend"><span><span class="legend-dot" style="background:#58a6ff;"></span>${esc(t("lblCpuSeries"))}</span><span>${esc(samp.SampleCount)} · ${esc(samp.ActualElapsedSeconds)} ${esc(t("secShort"))} · ${esc(lbl(samp.MeasurementConfidence))}</span></div></div>
              ${renderSvgLineChart([{ label: t("lblCpuSeries"), color: "#58a6ff", values: ts.map(x => x.SystemCpuPct) }], tsLabels, "%", 25)}</div>
            <div class="chart-box"><div class="chart-header"><span class="chart-title">${esc(t("lblRamSeries"))} / ${esc(t("lblCommitSeries"))}</span><div class="chart-legend"><span><span class="legend-dot" style="background:#34d399;"></span>${esc(t("lblRamSeries"))}</span><span><span class="legend-dot" style="background:#b794f4;"></span>${esc(t("lblCommitSeries"))}</span></div></div>
              ${renderSvgLineChart([{ label: t("lblRamSeries"), color: "#34d399", values: ts.map(x => x.InUseRam_GiB) }, { label: t("lblCommitSeries"), color: "#b794f4", values: ts.map(x => x.SystemCommit_GiB) }], tsLabels, "GiB", 16)}</div>
            ${samp.SelfOverhead ? `<div class="muted" style="margin-top:8px;">${esc(t("lblSelfOverhead"))}: ${esc(state.lang === "ru" ? "ЦП" : "CPU")} ${esc(samp.SelfOverhead.SamplingCpuPctTotalSystem)}%, ΔRAM ${esc(samp.SelfOverhead.MedianIncrementalPrivate_MiB)} MiB, ${esc(t("lblLatencyShort"))} ${esc(samp.SelfOverhead.AvgSampleLatencyMs)} ${esc(t("msShort"))}</div>` : ""}
          ` : `<p class="muted">${esc(t("noSamplingData"))}</p>`}
        </div>
      </div>

      <div class="card"><h2>${esc(t("secAppMemoryBreakdown"))} (${perApp.length})</h2>
        ${perApp.length ? `<div class="table-wrap"><table class="data-table">
          <thead><tr><th>${esc(t("colApp"))}</th><th>${esc(t("colConfirmedProbable"))}</th><th>${esc(t("colWsShared"))}</th><th>${esc(t("colTrendClass"))}</th><th>${esc(t("colNote"))}</th></tr></thead>
          <tbody>${perApp.map(a => `<tr>
            <td><strong>${esc(a.DisplayName)}</strong><div class="muted">${esc(a.ProcessCount)} PID · H=${esc(a.HandleCount)} / T=${esc(a.ThreadCount)}</div></td>
            <td class="mono"><strong>${esc(a.ConfirmedExclusivePrivate_MiB)}</strong> / ${esc(a.ProbableAttributedPrivate_MiB)} MiB</td>
            <td class="mono">${esc(a.WorkingSet_MiB)} / ${esc(a.SharedEstimate_MiB)} MiB</td>
            <td><span class="badge ${badgeClass(a.Classification)}">${esc(lbl(a.Classification))}</span><div class="muted" style="margin-top:3px;">${esc(lbl(a.MemoryTrendClass))}</div></td>
            <td>${esc(fmtAppMemExplanation(a, ram))}</td>
          </tr>`).join("")}</tbody>
        </table></div>` : `<p class="muted">${esc(t("noneWord"))}</p>`}
      </div>

      <div class="card"><h2>${esc(t("secProcessTree"))} (${tree.length})</h2>
        ${tree.length ? `<div class="table-wrap"><table class="data-table">
          <thead><tr><th>${esc(t("colProcessNode"))}</th><th>${esc(t("colRoleOrigin"))}</th><th>${esc(t("colOwnershipMem"))}</th></tr></thead>
          <tbody>${tree.slice(0, 120).map(n => {
            const indent = n.TreeDepth > 0 ? `${"  ".repeat(Math.min(5, n.TreeDepth))}└─ ` : "";
            return `<tr><td><span class="tree-indent">${esc(indent)}</span><strong>${esc(n.ProcessName)}</strong> <span class="mono muted">PID ${esc(n.PID)}${n.RuntimeName ? " · " + esc(n.RuntimeName) : ""}</span></td>
              <td><span class="badge badge-neutral">${esc(lbl(n.ComponentRole))}</span> <span class="muted">${esc(lbl(n.LaunchOrigin))}</span></td>
              <td><span class="badge ${badgeClass(n.OwnershipClass)}">${esc(lbl(n.OwnershipClass))}</span> <span class="mono" style="margin-left:6px;">${esc(n.Private_MiB)} MiB · ${esc(n.CpuPct)}%</span></td></tr>`;
          }).join("")}</tbody>
        </table></div>` : `<p class="muted">${esc(t("noneWord"))}</p>`}
      </div>
    `;
  }

  /* ==================== 5. GPU & VRAM (Section 4.2 Range Honesty!) ==================== */
  function renderGpu(snap) {
    const el = document.getElementById("panel-gpu");
    const gpu = snap.GpuVramIntelligence || {};
    const procs = asArr(gpu.GpuProcesses);
    const disc = asArr(gpu.CounterDiscrepancies);
    const cont = asArr(gpu.ContentionFindings);
    const samp = snap.ResourceSampling || null;
    const ts = samp ? asArr(samp.TimeSeries) : [];
    const tsLabels = ts.map(x => String(x.TimestampUtc || "").slice(11, 19));
    const totDisp = gpu.TotalDedicatedVramRange_MiB || String(gpu.TotalDedicatedVram_MiB ?? 0);
    const aiDisp = gpu.CachedAiModelVramRange_MiB || String(gpu.CachedAiModelVram_MiB ?? 0);

    el.innerHTML = `
      ${disc.length ? `<div class="callout callout-warn"><strong>${esc(t("secGpuDiscrepancy"))}:</strong> ${disc.map(d => esc(fmtReason(d.ReasonCode, d.TemplateArgs, d.Reason))).join(" · ")}<div class="mono muted" style="margin-top:4px;">${esc(gpu.ObservedAtUtc || "")} · WDDM vs nvidia-smi</div></div>` : ""}
      ${cont.length ? `<div class="callout ${gpu.ContentionState === "DemonstratedWorkloadContention" ? "callout-danger" : "callout-warn"}"><strong>${esc(t("secGpuContention"))}:</strong> ${cont.map(c => esc(fmtReason(c.ReasonCode, c.TemplateArgs, c.Explanation))).join(" · ")}</div>` : ""}

      <div class="kpi-grid">
        <div class="kpi-card ${gpu.DiscrepancyDetected ? "accent-warn" : "accent-info"}"><div class="kpi-label">${esc(t("lblDedicatedVram"))}</div><div class="kpi-value">${esc(totDisp)} MiB</div><div class="kpi-sub">${gpu.DiscrepancyDetected ? "WDDM / nvidia-smi" : `${esc(gpu.DedicatedVramUtilization_Pct ?? 0)}% / ${esc(gpu.DedicatedVramBudget_MiB ?? 0)} MiB`}</div></div>
        <div class="kpi-card"><div class="kpi-label">${esc(t("lblSharedGpuMem"))}</div><div class="kpi-value">${esc(gpu.TotalSharedGpuMemory_MiB ?? 0)} MiB</div></div>
        <div class="kpi-card ${(gpu.CachedAiModelVram_MiB ?? 0) > 0 ? "accent-warn" : ""}"><div class="kpi-label">${esc(lbl("CachedAiModels"))}</div><div class="kpi-value">${esc(aiDisp)} MiB</div></div>
        <div class="kpi-card ${gpu.ContentionState === "DemonstratedWorkloadContention" ? "accent-danger" : (gpu.ContentionState === "WorkloadConflictCandidate" ? "accent-warn" : "accent-ok")}"><div class="kpi-label">${esc(t("secGpuContention"))}</div><div class="kpi-value" style="font-size:14px;margin-top:8px;"><span class="badge ${badgeClass(gpu.ContentionState)}">${esc(lbl(gpu.ContentionState || "ObservedAllocationOnly"))}</span></div></div>
      </div>

      ${ts.length ? (() => {
        const vramSeries = [{ label: gpu.DiscrepancyDetected ? t("lblVramWddmSeries") : t("lblVramSeries"), color: "#58a6ff", values: ts.map(x => x.DedicatedVram_GiB) }];
        const rngMatch = /^(\d+(?:\.\d+)?)\.\.(\d+(?:\.\d+)?)$/.exec(String(gpu.TotalDedicatedVramRange_MiB || ""));
        if (gpu.DiscrepancyDetected && rngMatch) {
          const nvGiB = Math.round((Number(rngMatch[1]) / 1024) * 100) / 100;
          vramSeries.push({ label: t("lblVramNvSeries"), color: "#f5b942", dashed: true, values: ts.map(() => nvGiB) });
        }
        return `<div class="section-grid">
        <div class="card"><h2>${esc(t("lblGpuSeries"))}</h2><div class="chart-box">${renderSvgLineChart([{ label: t("lblGpuSeries"), color: "#f5b942", values: ts.map(x => x.GpuUtilPct) }], tsLabels, "%", 20)}</div></div>
        <div class="card"><h2>${esc(t("lblVramSeries"))}</h2><div class="chart-box"><div class="chart-header"><div class="chart-legend">${vramSeries.map(sr => `<span><span class="legend-dot" style="background:${esc(sr.color)};"></span>${esc(sr.label)}</span>`).join("")}</div></div>${renderSvgLineChart(vramSeries, tsLabels, "GiB", Math.max(12, Math.ceil(Number(gpu.DedicatedVramBudget_MiB || 16384) / 1024)))}</div></div>
      </div>`;
      })() : ""}

      <div class="card"><h2>${esc(t("secGpuOverview"))} (${procs.length})</h2>
        ${procs.length ? `<div class="table-wrap"><table class="data-table">
          <thead><tr><th>${esc(t("colApp"))}</th><th>${esc(t("colGpuClass"))}</th><th>${esc(t("colVramShared"))}</th><th>${esc(t("colEngines"))}</th><th>${esc(t("colConfidence"))}</th></tr></thead>
          <tbody>${procs.map(p => `<tr>
            <td><strong>${esc(p.AppDisplayName)}</strong><div class="mono muted">${esc(p.ProcessName)} (PID ${esc(p.PID)}) · ${esc(p.PrimarySource || "WDDM")}</div></td>
            <td><span class="badge ${badgeClass(p.GpuWorkloadClass)}">${esc(lbl(p.GpuWorkloadClass))}</span></td>
            <td class="mono"><strong>${esc(p.VramRange_MiB || p.DedicatedVram_MiB)} MiB</strong>${p.VramDisputed ? ` <span class="badge badge-warn">WDDM≠NV</span>` : ""}<div class="muted">${esc(p.SharedGpuMemory_MiB)} MiB ${esc(t("lblSharedShort"))}</div></td>
            <td class="mono">${esc(p.Engine3D_Pct)}% / ${esc(p.EngineCompute_Pct)}% / ${esc(p.EngineVideo_Pct)}%</td>
            <td><span class="badge ${badgeClass(p.OwnershipClass)}">${esc(lbl(p.OwnershipClass))}</span></td>
          </tr>`).join("")}</tbody>
        </table></div>` : `<p class="muted">${esc(t("noGpuData"))}</p>`}
      </div>
    `;
  }

  /* ==================== 6. STARTUP MANAGER (Section 4.3 Zero Double-Counting!) ==================== */
  function renderStartup(snap) {
    const el = document.getElementById("panel-startup");
    const sm = snap.StartupManager || {};
    const smEntries = asArr(sm.Entries);
    const dups = asArr(sm.DuplicateLaunchMechanisms);
    const attrSum = sm.ResourceAttributionSummary || null;
    const cat = snap.ComponentCatalog || {};
    const runtimes = asArr(cat.SharedRuntimes), services = asArr(cat.Services), tasks = asArr(cat.ScheduledTasks), updaters = asArr(cat.Updaters);
    const ranked = [...smEntries].sort((a, b) => Number((b.ResourceMeasurements && b.ResourceMeasurements.GroupTotal_MiB) || (b.ResourceMeasurements && b.ResourceMeasurements.Private_MiB) || 0) - Number((a.ResourceMeasurements && a.ResourceMeasurements.GroupTotal_MiB) || (a.ResourceMeasurements && a.ResourceMeasurements.Private_MiB) || 0));

    el.innerHTML = `
      <div class="callout">${esc(t("startupReadOnlyBanner"))}</div>
      ${attrSum ? `<div class="callout ${attrSum.ZeroDoubleCountingVerified ? "callout-ok" : "callout-warn"}">${esc(t("reconciledExact"))}: ${esc(attrSum.UniqueStartupProcessesCount)} PID · ${esc(attrSum.UniqueStartupProcesses_MiB)} MiB (${esc(lbl("Confirmed"))}: ${esc(attrSum.SumOfIndividualExclusive_MiB)} MiB + ${esc(t("secDuplicateStartup"))}: ${esc(attrSum.SumOfDuplicateGroupUnique_MiB)} MiB)</div>` : ""}
      ${dups.length ? `<div class="callout callout-warn"><strong>${esc(t("secDuplicateStartup"))} (${dups.length}):</strong> ${dups.map(d => esc(fmtReason(d.ReasonCode, d.TemplateArgs, d.Warning))).join(" · ")}</div>` : ""}

      <div class="card"><h2>${esc(t("secStartupManager"))} (${ranked.length})</h2>
        <div class="table-wrap"><table class="data-table">
          <thead><tr><th>${esc(t("colName"))}</th><th>${esc(t("colSourceTrigger"))}</th><th>${esc(t("colConfiguredEffective"))}</th><th>${esc(t("colLaunchEvidence"))}</th><th>${esc(t("colImpact"))}</th><th>${esc(t("colProtection"))}</th><th>${esc(t("colActionSim"))}</th></tr></thead>
          <tbody>${ranked.map((e, idx) => {
            const rm = e.ResourceMeasurements || {};
            const attrLbl = e.LaunchAttributionClass || e.ObservedLaunchEvidence;
            const memTxt = rm.SharedAcrossMechanisms
              ? `<span class="muted">0 MiB (${esc(t("lblGroupShort"))}: ${esc(rm.GroupTotal_MiB ?? rm.Private_MiB)} MiB)</span>`
              : (rm.Measured ? `${esc(rm.CpuPct)}% / ${esc(rm.ExclusiveAttributed_MiB ?? rm.Private_MiB)} MiB` : `<span class="muted">—</span>`);
            return `<tr>
              <td><strong>${esc(e.Name)}</strong>${e.AppDisplayName && e.AppDisplayName !== e.Name ? `<div class="muted">${esc(fmtDisplayName(e.AppDisplayName))}</div>` : ""}
                <div class="tag-list" style="margin-top:4px;">${e.IsDuplicateMechanism ? `<span class="badge badge-warn">${esc(t("secDuplicateStartup"))}</span>` : ""}${e.RecreatedAfterUpdate ? `<span class="badge badge-danger">${esc(t("lblRecreatedBadge"))}</span>` : ""}</div>
              </td>
              <td><div>${esc(lbl(e.RegistrationSource))}</div><div class="muted">${esc(lbl(e.Trigger))} · ${esc(lbl(e.Scope))}</div></td>
              <td><span class="badge ${badgeClass(e.EffectiveEnabledState)}">${esc(lbl(e.EffectiveEnabledState))}</span></td>
              <td><span class="badge ${badgeClass(attrLbl)}">${esc(lbl(attrLbl))}</span></td>
              <td class="mono">${memTxt}</td>
              <td><span class="badge ${badgeClass(e.ProtectionStatus)}">${esc(lbl(e.ProtectionStatus))}</span></td>
              <td>${e.Modifiable ? `<button type="button" class="btn-sim" data-sim-kind="startup" data-sim-idx="${idx}">${esc(t("btnPreviewSim"))}</button>` : `<span class="muted">—</span>`}</td>
            </tr>`;
          }).join("") || `<tr><td colspan="7" class="muted">${esc(t("noneWord"))}</td></tr>`}</tbody>
        </table></div>
      </div>

      <div class="section-grid">
        <div class="card"><h2>${esc(t("secSharedRuntimes"))} (${runtimes.length})</h2>
          <div class="table-wrap"><table class="data-table"><thead><tr><th>${esc(t("colRuntime"))}</th><th>${esc(t("colAppCount"))}</th><th>${esc(t("colDependentApps"))}</th></tr></thead>
          <tbody>${runtimes.map(r => `<tr><td><strong>${esc(r.RuntimeName)}</strong></td><td class="mono">${esc(r.AppCount ?? 0)}</td><td>${asArr(r.AppNames).map(a => `<span class="badge badge-info">${esc(a)}</span>`).join(" ")}</td></tr>`).join("") || `<tr><td colspan="3" class="muted">${esc(t("noneWord"))}</td></tr>`}</tbody></table></div>
        </div>
        <div class="card"><h2>${esc(t("secUpdaters"))} (${updaters.length}) · ${esc(t("secServices"))} (${services.length}) · ${esc(t("secTasks"))} (${tasks.length})</h2>
          <div class="table-wrap"><table class="data-table"><thead><tr><th>${esc(t("colName"))}</th><th>${esc(t("colClass"))}</th><th>${esc(t("colState"))}</th></tr></thead>
          <tbody>
            ${services.slice(0, 25).map(s => `<tr><td><strong>${esc(s.Name)}</strong></td><td>${esc(t("lblService"))} (${esc(lbl(s.StartMode))})</td><td><span class="badge ${badgeClass(s.State)}">${esc(lbl(s.State))}</span></td></tr>`).join("")}
            ${tasks.slice(0, 25).map(tk => `<tr><td class="cell-path">${esc((tk.TaskPath || "") + (tk.TaskName || ""))}</td><td>${esc(t("lblTask"))}</td><td><span class="badge ${badgeClass(tk.State)}">${esc(lbl(tk.State))}</span></td></tr>`).join("")}
          </tbody></table></div>
        </div>
      </div>
    `;
    el.querySelectorAll("button[data-sim-kind='startup']").forEach(btn => {
      btn.addEventListener("click", () => {
        const e = ranked[Number(btn.getAttribute("data-sim-idx"))];
        if (e) openSimDrawer({
          title: e.Name,
          targetBinding: e.TargetBindingId,
          action: e.EffectiveEnabledState === "Enabled" ? t("simActionStartupDisable") : t("simActionStartupEnable"),
          beforeState: lbl(e.EffectiveEnabledState),
          afterState: e.EffectiveEnabledState === "Enabled" ? lbl("DisabledByStartupApproved") : lbl("Enabled"),
          rollback: t("simRollbackDefault"),
          verification: (state.lang !== "ru" && e.DisableConsequences) ? e.DisableConsequences : t("simVerifyDefault")
        });
      });
    });
  }

  /* ==================== 7. APPLICATION PRIVACY & TELEMETRY ==================== */
  function renderPrivacy(snap) {
    const el = document.getElementById("panel-privacy");
    const pa = snap.PrivacyAssessment || null;
    if (!pa) { el.innerHTML = `<div class="card"><p class="muted">${esc(t("noPrivacyData"))}</p></div>`; return; }
    const cov = pa.Coverage || {};
    const obsAll = asArr(pa.Observations);
    const getObsCls = o => (o && (o.Classification || o.ObservationClass)) || "Unknown";
    const drift = asArr(pa.DriftEvents && pa.DriftEvents.length ? pa.DriftEvents : pa.RevertedAfterAppUpdate);
    const obs = state.privacyFilter ? obsAll.filter(o => getObsCls(o) === state.privacyFilter) : obsAll;

    el.innerHTML = `
      <div class="callout callout-info">${esc(fmtPrivacyCoverageNote(cov))}</div>
      ${drift.length ? `<div class="callout callout-danger"><strong>${esc(t("secPrivacyDrift"))} (${drift.length}):</strong> ${drift.map(d => {
        const bCls = lbl(d.BeforeClassification || d.BeforeClass);
        const aCls = lbl(d.AfterClassification || d.AfterClass);
        const valTrans = (d.BeforeValue !== undefined && d.AfterValue !== undefined && String(d.BeforeValue) !== "" && String(d.AfterValue) !== "") ? ` (${d.BeforeValue} → ${d.AfterValue})` : "";
        return `${esc(d.AppDisplayName || d.SettingId)}: ${esc(bCls)} → ${esc(aCls)}${esc(valTrans)}`;
      }).join(" · ")}</div>` : ""}

      <div class="kpi-grid">
        <div class="kpi-card accent-info"><div class="kpi-label">${esc(t("secPrivacyCoverage"))}</div><div class="kpi-value">${esc(cov.CoveragePct ?? 0)}%</div><div class="kpi-sub">${esc(cov.SupportedControlsAppsCount ?? 0)} / ${esc(cov.InstalledAppsCount ?? cov.ApplicableAppsCount ?? 0)} ${state.lang === "ru" ? "прил." : "apps"} · ${esc(t("lblOsTargetsSeparate"))}: ${esc(cov.OsTargetsCount ?? 0)}</div></div>
        <div class="kpi-card ${(cov.ExplicitlyEnabledCount ?? (pa.ClassificationCounts && pa.ClassificationCounts.ExplicitlyEnabled) ?? 0) > 0 ? "accent-danger" : "accent-ok"}"><div class="kpi-label">${esc(lbl("ExplicitlyEnabled"))}</div><div class="kpi-value">${esc(cov.ExplicitlyEnabledCount ?? (pa.ClassificationCounts && pa.ClassificationCounts.ExplicitlyEnabled) ?? 0)}</div><div class="kpi-sub">${esc(t("lblDefaultsEnabledShort"))}: ${esc(cov.DocumentedDefaultEnabledCount ?? 0)} · ${esc(t("lblOptionalTotalShort"))}: ${esc(cov.OptionalEnabledCount ?? 0)}</div></div>
        <div class="kpi-card accent-ok"><div class="kpi-label">${esc(lbl("Verified"))} / ${esc(lbl("ManagedByPolicy"))}</div><div class="kpi-value">${esc(cov.VerifiedEffectiveAppsCount ?? 0)} / ${esc(cov.ManagedByPolicyCount ?? (pa.ClassificationCounts && pa.ClassificationCounts.ManagedByPolicy) ?? 0)}</div><div class="kpi-sub">${esc(lbl("ActiveCollectionObserved"))}: ${esc(cov.ActualObservedCollectionCount ?? (pa.ClassificationCounts && pa.ClassificationCounts.ActiveCollectionObserved) ?? 0)}</div></div>
        <div class="kpi-card ${(cov.UnsupportedAppsCount ?? cov.RemainingUnverifiedAppsCount ?? 0) > 0 ? "accent-warn" : "accent-ok"}"><div class="kpi-label">${esc(lbl("Unsupported"))} / ${esc(lbl("Unavailable"))}</div><div class="kpi-value">${esc(cov.UnsupportedAppsCount ?? 0)} / ${esc(cov.UnavailableAppsCount ?? 0)}</div><div class="kpi-sub">${esc(t("kpiApps"))}: ${esc(cov.RemainingUnverifiedAppsCount ?? 0)} ${state.lang === "ru" ? "не проверено" : "unverified"}</div></div>
      </div>

      <div class="card">
        <div class="card-header">
          <h2>${esc(t("secPrivacyOverview"))} (${obs.length})</h2>
          <select id="privacyClassFilter">
            <option value="">${esc(t("allRowsOption"))}</option>
            ${Array.from(new Set(obsAll.map(getObsCls).filter(Boolean))).map(c => `<option value="${esc(c)}" ${c === state.privacyFilter ? "selected" : ""}>${esc(lbl(c))}</option>`).join("")}
          </select>
        </div>
        <div class="table-wrap"><table class="data-table">
          <thead><tr><th>${esc(t("colApp"))}</th><th>${esc(t("colSetting"))}</th><th>${esc(t("colObservationClass"))}</th><th>${esc(t("colPolicyGuard"))}</th><th>${esc(t("colActionSim"))}</th></tr></thead>
          <tbody>${obs.map((o, idx) => {
            const cls = getObsCls(o);
            const canOpt = !o.ProtectedFromAutoDisable && ["ExplicitlyEnabled", "EffectiveEnabled", "DefaultBehaviorDocumented", "ActiveCollectionObserved"].includes(cls);
            const rawKey = o.SettingKey || o.SettingId || "";
            const isSentinel = !o.SettingKey || /^(unmatched_unsupported|unsupported_|manual_)/i.test(rawKey);
            const settingTitle = isSentinel ? t("lblUnsupportedSettingTitle") : rawKey;
            return `<tr>
              <td><strong>${esc(fmtDisplayName(o.AppDisplayName || o.Family))}</strong><div class="mono muted nowrap">v${esc(o.AppVersion || o.InstalledVersion || "—")} · ${esc(lbl(o.ConfigFormat || "None"))}</div></td>
              <td><div>${esc(settingTitle)}</div><div class="muted">${esc(fmtPrivacySettingDesc(o))}</div></td>
              <td><span class="badge ${badgeClass(cls)}">${esc(lbl(cls))}</span><div class="mono muted">${esc(o.CurrentValue !== undefined && o.CurrentValue !== null ? String(o.CurrentValue) : (o.EffectiveValue !== undefined && o.EffectiveValue !== null ? String(o.EffectiveValue) : ""))}</div></td>
              <td>${o.ProtectedFromAutoDisable ? `<span class="badge badge-warn">${esc(lbl(o.ProtectedDomain || "Protected"))}</span>` : `<span class="badge badge-neutral">${esc(lbl(o.PolicyPrecedence || o.Scope || "User"))}</span>`}</td>
              <td>${canOpt ? `<button type="button" class="btn-sim" data-sim-kind="privacy" data-sim-idx="${idx}">${esc(t("btnPreviewSim"))}</button>` : `<span class="muted">—</span>`}</td>
            </tr>`;
          }).join("")}</tbody>
        </table></div>
      </div>
    `;
    const pf = document.getElementById("privacyClassFilter");
    if (pf) pf.onchange = e => { state.privacyFilter = e.target.value; renderPrivacy(snap); };
    el.querySelectorAll("button[data-sim-kind='privacy']").forEach(btn => {
      btn.addEventListener("click", () => {
        const o = obs[Number(btn.getAttribute("data-sim-idx"))];
        if (o) openSimDrawer({
          title: `${o.AppDisplayName || o.Family} — ${o.SettingKey || o.SettingId}`,
          targetBinding: o.SettingObservationId || o.ObservationId || o.SettingId,
          action: t("simActionOptOut"),
          beforeState: String(o.CurrentValue ?? o.ExplicitValue ?? o.EffectiveValue ?? lbl(getObsCls(o))),
          afterState: String(o.DesiredOptOutValue ?? lbl("ExplicitlyDisabled")),
          rollback: t("simRollbackDefault"),
          verification: t("simVerifyPrivacy")
        });
      });
    });
  }

  /* ==================== 8. SAFE STORAGE MANAGEMENT (6 Tiers + Hardlinks) ==================== */
  function renderStorage(snap) {
    const el = document.getElementById("panel-storage");
    const si = snap.StorageIntelligence || null;
    if (!si) { el.innerHTML = `<div class="card"><p class="muted">${esc(t("noStorageData"))}</p></div>`; return; }
    const acc = si.StorageAccounting || {};
    const items = asArr(si.Items);

    el.innerHTML = `
      <div class="callout callout-info">${esc(t("simBanner"))}</div>
      <div class="kpi-grid">
        <div class="kpi-card accent-info"><div class="kpi-label">${esc(t("lblLogicalSize"))}</div><div class="kpi-value">${esc(fmtMiBFromBytes(acc.ObservedLogicalBytes))}</div><div class="kpi-sub">${esc(t("lblUniquePhysical"))}: ${esc(fmtMiBFromBytes(acc.UniquePhysicalBytes))}</div></div>
        <div class="kpi-card accent-ok"><div class="kpi-label">${esc(t("lblEstReclaimable"))}</div><div class="kpi-value">${esc(fmtMiBFromBytes(acc.EstimatedReclaimableBytes))}</div><div class="kpi-sub">${esc(lbl("ESTIMATED_RECOVERABLE"))}</div></div>
        <div class="kpi-card accent-warn"><div class="kpi-label">${esc(t("lblProtectedBytes"))}</div><div class="kpi-value">${esc(fmtMiBFromBytes(acc.ProtectedBytes))}</div><div class="kpi-sub">${esc(t("lblHardlinkExcluded"))}: ${esc(acc.ExternalHardlinkExcludedCount ?? 0)}</div></div>
        <div class="kpi-card"><div class="kpi-label">${esc(t("lblUnknownBytes"))}</div><div class="kpi-value">${esc(fmtMiBFromBytes(acc.UnknownBytes))}</div></div>
      </div>

      <div class="card"><h2>${esc(t("secStorageOverview"))} (${items.length})</h2>
        <div class="table-wrap"><table class="data-table">
          <thead><tr><th class="col-target-min">${esc(t("colTargetObj"))}</th><th>${esc(t("colTier"))}</th><th>${esc(t("colPhysicalAlloc"))}</th><th>${esc(t("colPolicyGuard"))}</th><th>${esc(t("colActionSim"))}</th></tr></thead>
          <tbody>${items.map((it, idx) => {
            const obsLogical = it.ObservedLogicalBytes ?? it.LogicalBytes ?? 0;
            const isLocked = !!(it.ActiveProcessLock || it.LockedByActiveProcess);
            const isExtHardlink = !!(it.HasExternalHardlink || it.ExcludedDueToExternalHardlink || Number(it.LinkCount || 1) > 1 || (Number(obsLogical) > 0 && Number(it.EstimatedReclaimableBytes || 0) === 0 && !it.ProtectedReason && !isLocked));
            const elig = (it.Tier === "RoutineDisposableCache" || it.Tier === "OptionalRegenerableCache") && Number(it.EstimatedReclaimableBytes || 0) > 0 && !it.ProtectedReason && !isLocked && !isExtHardlink;
            const policyBadge = it.ProtectedReason
              ? `<span class="badge badge-warn badge-wrap">${esc(fmtStorageProtectedReason(it.ProtectedReason))}</span>`
              : (isLocked
                  ? `<span class="badge badge-danger">${esc(lbl("ActiveProcessLock"))}</span>`
                  : (isExtHardlink
                      ? `<span class="badge badge-warn badge-wrap">${esc(t("lblHardlinkStorageBlock"))}</span>`
                      : `<span class="badge badge-ok">${esc(lbl("FullyReversible"))}</span>`));
            return `<tr>
              <td class="col-target-min"><strong>${esc(it.Name || it.Category || it.ItemId)}</strong><div class="cell-path">${esc(it.SanitizedPath || "—")}</div></td>
              <td><span class="badge ${badgeClass(it.Tier)}">${esc(lbl(it.Tier))}</span></td>
              <td class="mono nowrap">${esc(fmtMiBFromBytes(it.UniquePhysicalBytes ?? obsLogical))} / <strong>${esc(fmtMiBFromBytes(it.EstimatedReclaimableBytes))}</strong></td>
              <td>${policyBadge}</td>
              <td>${elig ? `<button type="button" class="btn-sim" data-sim-kind="storage" data-sim-idx="${idx}">${esc(t("btnPreviewSim"))}</button>` : `<span class="muted">${esc(t("manualReviewOnly"))}</span>`}</td>
            </tr>`;
          }).join("")}</tbody>
        </table></div>
      </div>
    `;
    el.querySelectorAll("button[data-sim-kind='storage']").forEach(btn => {
      btn.addEventListener("click", () => {
        const it = items[Number(btn.getAttribute("data-sim-idx"))];
        if (it) openSimDrawer({
          title: it.Name || it.ItemId,
          targetBinding: it.SanitizedPath || it.ItemId,
          action: t("simActionStorage"),
          beforeState: `${fmtMiBFromBytes(it.ObservedLogicalBytes ?? it.LogicalBytes)} (${lbl(it.Tier)})`,
          afterState: `0 B (${t("lblEstReclaimable")}: ${fmtMiBFromBytes(it.EstimatedReclaimableBytes)})`,
          rollback: t("simRollbackQuarantine"),
          verification: t("simVerifyStorage")
        });
      });
    });
  }

  /* ==================== 9. DEEP INSTALLER DISCOVERY (Cap5) ==================== */
  function renderInstallers(snap) {
    const el = document.getElementById("panel-installers");
    const idisc = snap.InstallerDiscovery || null;
    if (idisc) {
      const acc = idisc.StorageAccounting || {};
      const allItems = asArr(idisc.AllItems && idisc.AllItems.length ? idisc.AllItems : idisc.Items);
      const q = (state.installerSearch || "").trim().toLowerCase();
      const filtered = q ? allItems.filter(x => `${x.Name || ""} ${x.SanitizedPath || ""} ${x.Classification || ""} ${x.MatchedAppName || ""}`.toLowerCase().includes(q)) : allItems;
      const pSize = 25, totalPages = Math.max(1, Math.ceil(filtered.length / pSize));
      if (state.installerPage > totalPages) state.installerPage = totalPages;
      const slice = filtered.slice((state.installerPage - 1) * pSize, state.installerPage * pSize);
      const skipped = asArr(idisc.SkippedLocations);

      el.innerHTML = `
        <div class="kpi-grid">
          <div class="kpi-card accent-info"><div class="kpi-label">${esc(t("kpiInstallers"))}</div><div class="kpi-value">${esc(idisc.TotalDiscoveredCount ?? allItems.length)}</div><div class="kpi-sub">${esc(t("manualReviewOnly"))} · ${esc(t("lblZeroExecShort"))}: ${esc(fmtYesNo(idisc.ZeroInstallersExecuted !== false))}</div></div>
          <div class="kpi-card accent-info"><div class="kpi-label">${esc(t("lblLogicalSize"))}</div><div class="kpi-value">${esc(fmtMiBFromBytes(acc.ObservedLogicalBytes))}</div><div class="kpi-sub">${esc(t("lblUniquePhysical"))}: ${esc(fmtMiBFromBytes(acc.UniquePhysicalBytes))}</div></div>
          <div class="kpi-card accent-ok"><div class="kpi-label">${esc(t("lblEstReclaimable"))}</div><div class="kpi-value">${esc(fmtMiBFromBytes(acc.EstimatedReclaimableBytes))}</div><div class="kpi-sub">${esc(t("lblHardlinkExcluded"))}: ${esc(acc.ExternalHardlinkExcludedCount ?? 0)}</div></div>
          <div class="kpi-card ${skipped.length > 0 ? "accent-warn" : "accent-ok"}"><div class="kpi-label">${esc(t("secSkippedLocations"))}</div><div class="kpi-value">${esc(skipped.length)}</div><div class="kpi-sub">${esc(t("lblProtectedBytes"))}: ${esc(fmtMiBFromBytes(acc.ProtectedBytes))}</div></div>
        </div>
        ${skipped.length ? `<div class="callout callout-warn"><strong>${esc(t("secSkippedLocations"))}:</strong> ${skipped.map(s => `${esc(s.SanitizedPath)} (${esc(lbl(s.Reason))})`).join(" · ")}</div>` : ""}
        <div class="card">
          <div class="card-header">
            <h2>${esc(t("secDeepInstallers"))} (${filtered.length})</h2>
            <input type="search" id="installerSearchInput" class="search-input" value="${esc(state.installerSearch)}" placeholder="${esc(t("searchPlaceholder"))}">
          </div>
          <div class="table-wrap"><table class="data-table">
            <thead><tr><th>${esc(t("colInstaller"))}</th><th>${esc(t("colVersion"))}</th><th>${esc(t("colMatchedApp"))}</th><th>${esc(t("colClassification"))}</th><th>${esc(t("colPhysicalAlloc"))}</th><th>${esc(t("colNote"))}</th></tr></thead>
            <tbody>${slice.map(m => {
              const isExtHl = !!(m.HasExternalHardlink || m.ExcludedDueToExternalHardlink || Number(m.LinkCount || 1) > 1);
              const isProt = ["ProtectedRepairOrRecoveryPackage", "ActiveUpdatePackage", "PortableApplication", "IncompleteClassification"].includes(m.Classification);
              const reclaimTxt = isExtHl ? t("lblHardlinkNoReclaim") : (isProt ? t("lblProtectedNoReclaim") : fmtMiBFromBytes(m.EstimatedReclaimableBytes !== undefined ? m.EstimatedReclaimableBytes : (m.AllocatedBytes ?? m.LogicalBytes)));
              return `<tr>
              <td><strong title="${esc(m.Name)}">${esc(m.Name)}</strong>${m.IsHidden ? ` <span class="badge badge-warn">${esc(lbl("Hidden"))}</span>` : ""}<div class="cell-path">${esc(m.SanitizedPath || "—")}</div></td>
              <td class="mono nowrap">${esc(m.InstallerVersion || "—")}</td>
              <td>${esc(m.MatchedAppName || "—")}</td>
              <td><span class="badge ${badgeClass(m.Classification)}">${esc(lbl(m.Classification))}</span></td>
              <td class="mono nowrap">${esc(fmtMiBFromBytes(m.AllocatedBytes ?? m.LogicalBytes))} / <strong>${esc(reclaimTxt)}</strong></td>
              <td>${esc(fmtInstallerNote(m))}</td>
            </tr>`;
            }).join("") || `<tr><td colspan="6" class="muted">${esc(t("noInstallers"))}</td></tr>`}</tbody>
          </table></div>
          ${totalPages > 1 ? `<div class="pagination"><span>${state.installerPage} / ${totalPages}</span><div><button type="button" class="page-btn" id="btnInstPrev" ${state.installerPage <= 1 ? "disabled" : ""}>${esc(t("prevPage"))}</button> <button type="button" class="page-btn" id="btnInstNext" ${state.installerPage >= totalPages ? "disabled" : ""}>${esc(t("nextPage"))}</button></div></div>` : ""}
        </div>
      `;
      const isEl = document.getElementById("installerSearchInput");
      if (isEl) isEl.oninput = e => { state.installerSearch = e.target.value; state.installerPage = 1; renderInstallers(snap); };
      const bp = document.getElementById("btnInstPrev"), bn = document.getElementById("btnInstNext");
      if (bp) bp.onclick = () => { state.installerPage--; renderInstallers(snap); };
      if (bn) bn.onclick = () => { state.installerPage++; renderInstallers(snap); };
      return;
    }
    const im = snap.InstallerMatches || {};
    const matches = asArr(im.Matches);
    el.innerHTML = `<div class="card"><h2>${esc(t("secInstallersTitle"))} (${matches.length})</h2>
      ${matches.length ? `<div class="table-wrap"><table class="data-table">
        <thead><tr><th>${esc(t("colInstaller"))}</th><th>${esc(t("colVersion"))}</th><th>${esc(t("colMatchedApp"))}</th><th>${esc(t("colClassification"))}</th><th>${esc(t("colNote"))}</th></tr></thead>
        <tbody>${matches.map(m => `<tr><td><strong>${esc(m.Name)}</strong><div class="cell-path">${esc(m.SanitizedPath || "—")}</div></td><td class="mono">${esc(m.InstallerVersion || "—")}</td><td>${esc(m.MatchedAppName || "—")}</td><td><span class="badge ${badgeClass(m.Classification)}">${esc(lbl(m.Classification))}</span></td><td>${esc(fmtInstallerNote(m))}</td></tr>`).join("")}</tbody>
      </table></div>` : `<p class="muted">${esc(t("noInstallers"))}</p>`}
    </div>`;
  }

  /* ==================== 10. SYSTEM TUNING & WORKLOAD PROFILES (M05) ==================== */
  function renderTuning(snap) {
    const el = document.getElementById("panel-tuning");
    const st = snap.SystemTuning || null;
    const wp = snap.WorkloadProfiles || null;
    if (!st && !wp) { el.innerHTML = `<div class="card"><p class="muted">${esc(t("noTuningData"))}</p></div>`; return; }
    const controls = asArr(st && st.Controls);
    const folklore = asArr(st && st.RejectedFolklore);
    const profiles = asArr(wp && wp.Profiles);
    const curProf = profiles.find(p => p.ProfileId === state.selectedProfileId) || profiles[0] || null;

    el.innerHTML = `
      <div class="callout callout-warn"><strong>${esc(t("lblNoImplicitConsent"))}</strong> ${esc(t("simBanner"))}</div>

      ${profiles.length ? `<div class="card">
        <div class="card-header">
          <h2>${esc(t("secWorkloadProfiles"))} (${profiles.length})</h2>
          <select id="tuningProfileSelect">${profiles.map(p => `<option value="${esc(p.ProfileId)}" ${curProf && p.ProfileId === curProf.ProfileId ? "selected" : ""}>${esc(lbl(p.ProfileId) || p.DisplayName)}</option>`).join("")}</select>
        </div>
        ${curProf ? `<div class="profile-card">
          <div style="margin-bottom:8px;"><strong>${esc(lbl(curProf.ProfileId) || curProf.DisplayName)}</strong> <span class="muted">· ${esc(fmtProfileDesc(curProf))}</span></div>
          ${asArr(curProf.IndividualSettings).map(s => {
            const key = `${curProf.ProfileId}|${s.ControlId}`;
            const keep = state.profileKeepUnchanged[key] !== undefined ? state.profileKeepUnchanged[key] : !!s.KeepUnchanged;
            const tc = fmtTuningCtrl({ ControlId: s.ControlId, DisplayName: s.DisplayName || s.ControlId });
            return `<div class="profile-setting-row">
              <div><strong>${esc(tc.name)}</strong> <span class="mono muted">→ ${esc(lbl(String(s.ProposedValue)))}</span>
                ${s.ConflictsWithOwnerPreference ? `<div class="badge badge-danger badge-wrap" style="margin-top:3px;">${esc(lbl("ConflictDetected"))}</div>` : ""}
              </div>
              <label style="display:flex;align-items:center;gap:6px;font-size:12px;cursor:pointer;">
                <input type="checkbox" class="chk-keep-unchanged" data-keep-key="${esc(key)}" ${keep ? "checked" : ""}> ${esc(t("lblKeepUnchanged"))}
              </label>
            </div>`;
          }).join("")}
        </div>` : ""}
      </div>` : ""}

      <div class="card"><h2>${esc(t("secTuningCatalog"))} (${controls.length})</h2>
        <div class="table-wrap"><table class="data-table">
          <thead><tr><th class="col-target-min">${esc(t("colSetting"))}</th><th>${esc(t("colBeforeAfter"))}</th><th>${esc(t("colHypothesis"))}</th><th>${esc(t("colPolicyGuard"))}</th><th>${esc(t("colActionSim"))}</th></tr></thead>
          <tbody>${controls.map((c, idx) => {
            const tc = fmtTuningCtrl(c);
            return `<tr>
            <td class="col-target-min"><strong>${esc(tc.name)}</strong><div class="muted">${esc(tc.area)}</div><div class="mono muted" style="font-size:11px;">${esc(c.ControlId)}</div></td>
            <td><span class="badge badge-neutral">${esc(lbl(String(c.CurrentConfiguredValue ?? "NotProbed")))}</span><div class="muted" style="margin-top:3px;">${esc(t("lblDefaultShort"))}: ${esc(lbl(String(c.DocumentedDefault ?? "—")))}</div></td>
            <td><div>${esc(tc.hyp)}</div><div class="muted" style="margin-top:3px;">${esc(tc.succ)}</div></td>
            <td>${c.HoldDomain ? `<span class="badge badge-warn badge-wrap">${esc(t("lblHoldPrefix"))}: ${esc(lbl(c.HoldDomain))}</span>` : `<span class="badge badge-ok">${esc(lbl("Standard"))}</span>`}</td>
            <td>${c.Modifiable && !c.HoldDomain ? `<button type="button" class="btn-sim" data-sim-kind="tuning" data-sim-idx="${idx}">${esc(t("btnPreviewSim"))}</button>` : `<span class="muted">—</span>`}</td>
          </tr>`;
          }).join("")}</tbody>
        </table></div>
      </div>

      ${folklore.length ? `<div class="card"><h2>${esc(t("secRejectedFolklore"))} (${folklore.length})</h2>
        <div class="table-wrap"><table class="data-table">
          <thead><tr><th>${esc(t("colSetting"))}</th><th>${esc(t("colPolicyGuard"))}</th><th>${esc(t("colSummary"))}</th></tr></thead>
          <tbody>${folklore.map(f => {
            const fk = fmtFolklore(f);
            return `<tr><td><strong>${esc(fk.name)}</strong></td><td><span class="badge badge-danger">${esc(lbl("Blocked"))}</span></td><td>${esc(fk.reason)}</td></tr>`;
          }).join("")}</tbody>
        </table></div>
      </div>` : ""}
    `;
    const ps = document.getElementById("tuningProfileSelect");
    if (ps) ps.onchange = e => { state.selectedProfileId = e.target.value; renderTuning(snap); };
    el.querySelectorAll(".chk-keep-unchanged").forEach(chk => {
      chk.onchange = e => { state.profileKeepUnchanged[chk.getAttribute("data-keep-key")] = !!e.target.checked; };
    });
    el.querySelectorAll("button[data-sim-kind='tuning']").forEach(btn => {
      btn.addEventListener("click", () => {
        const c = controls[Number(btn.getAttribute("data-sim-idx"))];
        if (c) {
          const tc = fmtTuningCtrl(c);
          openSimDrawer({
            title: tc.name,
            targetBinding: c.ControlId,
            action: t("simActionTuning"),
            beforeState: lbl(String(c.CurrentConfiguredValue ?? "NotProbed")),
            afterState: lbl(String(asArr(c.SupportedChoices)[0] ?? "Proposed")),
            rollback: t("simRollbackDefault"),
            verification: tc.succ || t("simVerifyDefault")
          });
        }
      });
    });
  }

  /* ==================== 11. DIAGNOSTICS & INCIDENT TIMELINES ==================== */
  function renderDiagnostics(snap) {
    const el = document.getElementById("panel-diagnostics");
    const ia = snap.IncidentAnalysis || null;
    const diagList = ia ? asArr(ia.Incidents) : [];
    const inc = snap.IncidentTimelines || {};
    const tls = asArr(inc.Timelines);
    const archived = asArr(inc.ArchivedHistoricalTimelines);

    el.innerHTML = `
      <div class="callout ${inc.EventLogStatus === "Pass" || inc.EventLogStatus === "Empty" ? "" : "callout-warn"}">
        <strong>${esc(t("lblEventLog"))}:</strong> <span class="badge ${badgeClass(inc.EventLogStatus)}">${esc(lbl(inc.EventLogStatus || "Unknown"))}</span> · ${esc(t("eventLogDisclaimer"))}
      </div>

      ${diagList.length ? `<div class="card">
        <div class="card-header">
          <h2>${esc(t("secIncidentAnalysis"))} (${diagList.length})</h2>
          <span class="mono muted">${esc(t("lblRawEventsShort"))}=${esc(ia.TotalRawEvents ?? 0)} · ${esc(t("lblUniqueClusters"))}=${esc(ia.UniqueUnderlyingClusterCount ?? diagList.length)} · ${esc(t("lblUserEstShort"))}=${esc(ia.TotalEstimatedUserVisibleIncidents ?? diagList.length)}</span>
        </div>
        ${diagList.map(d => {
          const ir = fmtIncidentRu(d);
          const secCls = asArr(d.SecondaryClassifications);
          const chron = d.ChangeChronology || null;
          return `<div class="profile-card">
          <div class="card-header">
            <div><span class="badge ${badgeClass(d.Severity)}">${esc(lbl(d.Severity))}</span> <strong style="margin-left:6px;">${esc(d.RelatedAppName || lbl(d.FailureClass))}</strong> <span class="badge badge-neutral" style="margin-left:4px;">${esc(lbl(d.FailureClass))}</span>${secCls.map(sc => ` <span class="badge badge-purple" style="margin-left:4px;">+${esc(lbl(sc))}</span>`).join("")}</div>
            <div><span class="badge ${badgeClass(d.DiagnosisStatus)}">${esc(lbl(d.DiagnosisStatus))}</span> <span class="badge ${badgeClass(d.TemporalStatus)}" style="margin-left:4px;">${esc(lbl(d.TemporalStatus))}</span></div>
          </div>
          <div style="margin-bottom:8px;">${esc(ir.plain)}</div>
          <div class="kv-list">
            <div class="kv-key">${esc(t("lblLeadingHyp"))}</div><div class="kv-val">${esc(ir.lead)}</div>
            <div class="kv-key">${esc(t("lblAltHyp"))}</div><div class="kv-val">${ir.alts.map(esc).join(" · ") || "—"}</div>
            <div class="kv-key">${esc(t("lblContraEvidence"))}</div><div class="kv-val">${ir.contra.map(esc).join(" · ") || esc(t("noneWord"))}</div>
            ${chron ? `<div class="kv-key">${esc(t("lblChangeChronology"))}</div><div class="kv-val"><span class="badge badge-warn">${esc(lbl(chron.ChronologyStatus))}</span>${chron.ObservationIntervalUtc ? ` <span class="mono muted">[${esc(chron.ObservationIntervalUtc)}]</span>` : ""}${chron.DetectedAtUtc ? ` <span class="mono muted">(${esc(fmtShortTime(chron.DetectedAtUtc))})</span>` : ""}</div>` : ""}
            <div class="kv-key">${esc(t("lblNextExperiment"))}</div><div class="kv-val">${esc(ir.exp)}</div>
            <div class="kv-key">${esc(t("colEvents"))}</div><div class="kv-val mono">${esc(t("lblRawEventsShort"))}=${esc(d.RawEventCount ?? 0)} · ${esc(t("lblUserEstShort"))}=${esc(d.EstimatedUserVisibleIncidentCount ?? 0)} · ${esc(t("colConfidence"))}: ${esc(lbl(d.Confidence))}</div>
          </div>
        </div>`;
        }).join("")}
      </div>` : ""}

      <div class="card"><h2>${esc(t("secIncidentsTitle"))} (${tls.length})</h2>
        ${tls.length ? `<div class="table-wrap"><table class="data-table">
          <thead><tr><th>${esc(t("colApp"))}</th><th>${esc(t("colModuleException"))}</th><th>${esc(t("colEvents"))}</th><th>${esc(t("colClassification"))}</th><th>${esc(t("colBootTiming"))}</th><th>${esc(t("colCorrelations"))}</th></tr></thead>
          <tbody>${tls.map(x => {
            const hist = asArr(x.HistoricalCorrelations), curr = asArr(x.CurrentIntervalCorrelations);
            const corrHtml = [...hist.map(h => `<span class="badge badge-info">${esc(lbl(h.ChangeType))}</span>`), ...curr.map(c => `<span class="badge badge-purple">${esc(lbl(c.ChangeType))}</span>`)].join(" ") || `<span class="muted">—</span>`;
            return `<tr>
              <td><strong>${esc(x.AppDisplayName)}</strong> <span class="mono muted">v${esc(x.Version || "—")}</span></td>
              <td class="mono">${esc(x.FaultingModule)}<div class="muted">${esc(x.ExceptionCode)}</div></td>
              <td class="mono">${esc(x.TotalEventEntries)} (${esc(x.BurstCount ?? 1)} ${esc(t("lblBurstShort"))})</td>
              <td><span class="badge ${badgeClass(x.IncidentClassification)}">${esc(lbl(x.IncidentClassification))}</span></td>
              <td class="mono">${esc(fmtBootOffset(x.BootRelativeSeconds))}<div class="muted">${esc(lbl(x.BootTimingStatus))}</div></td>
              <td>${corrHtml}</td>
            </tr>`;
          }).join("")}</tbody>
        </table></div>` : `<p class="muted">${esc(t("noIncidents"))}</p>`}
      </div>
      ${archived.length ? `<div class="card"><h2>${esc(t("secArchivedIncidents"))} (${archived.length})</h2><p class="muted">${archived.map(a => `${a.AppDisplayName} (${a.FaultingModule})`).join(", ")}</p></div>` : ""}
    `;
  }

  /* ==================== 12. CONTROLLED REPAIR PLANS ==================== */
  function renderRepairs(snap) {
    const el = document.getElementById("panel-repairs");
    const plans = asArr(snap.RepairPlans);
    el.innerHTML = `
      <div class="callout callout-warn">${esc(t("simBanner"))}</div>
      <div class="card"><h2>${esc(t("secRepairPlans"))} (${plans.length})</h2>
        ${plans.length ? `<div class="table-wrap"><table class="data-table">
          <thead><tr><th>${esc(t("colTargetObj"))}</th><th>${esc(t("colRepairOutcome"))}</th><th>${esc(t("colSummary"))}</th><th>${esc(t("colActionSim"))}</th></tr></thead>
          <tbody>${plans.map((p, idx) => {
            const rp = fmtRepairRu(p);
            return `<tr>
            <td><strong>${esc(rp.name)}</strong><div class="mono muted">${esc(p.ExactTargetId || p.TargetType || "—")}</div></td>
            <td><span class="badge ${badgeClass(p.Outcome || p.Status)}">${esc(lbl(p.Outcome || p.Status))}</span><div style="margin-top:4px;"><span class="badge ${badgeClass(p.ReversibilityClass)}">${esc(lbl(p.ReversibilityClass || "FullyReversible"))}</span></div></td>
            <td><div>${esc(rp.summary)}</div><div class="muted" style="margin-top:3px;">${esc(rp.recovery)}</div></td>
            <td>${["Recommended", "AwaitingApproval"].includes(p.Status) ? `<button type="button" class="btn-sim" data-sim-kind="repair" data-sim-idx="${idx}">${esc(t("btnPreviewSim"))}</button>` : `<span class="muted">—</span>`}</td>
          </tr>`;
          }).join("")}</tbody>
        </table></div>` : `<p class="muted">${esc(t("noRepairData"))}</p>`}
      </div>
    `;
    el.querySelectorAll("button[data-sim-kind='repair']").forEach(btn => {
      btn.addEventListener("click", () => {
        const p = plans[Number(btn.getAttribute("data-sim-idx"))];
        if (p) {
          const rp = fmtRepairRu(p);
          openSimDrawer({
            title: rp.name,
            targetBinding: p.ExactTargetId || p.RepairId,
            action: t("simActionRepair"),
            beforeState: t("simBeforeDefault"),
            afterState: t("simAfterDefault"),
            rollback: rp.recovery || t("simRollbackDefault"),
            verification: t("simVerifyRepair")
          });
        }
      });
    });
  }

  /* ==================== 13. HARDWARE & DRIVERS ==================== */
  function renderHardware(snap) {
    const el = document.getElementById("panel-hardware");
    const hw = (snap.HardwareAndSystem && snap.HardwareAndSystem.CurrentObservations) || {};
    const st = hw.StorageAndVolumes || {};
    const gpus = asArr(hw.GpuAndDisplays);
    const displays = asArr(hw.Displays);
    const disks = asArr(st.PhysicalDisks), vols = asArr(st.Volumes), nics = asArr(hw.NetworkAdapters), bt = asArr(hw.BluetoothAndPeripherals), drivers = asArr(hw.Drivers);
    const pCov = hw.PeripheralsCoverage || null;
    const pCovTxt = pCov ? `${pCov.ReturnedCount ?? bt.length} / ${pCov.TotalDiscoveredCount ?? bt.length}` : `${bt.length}`;
    el.innerHTML = `
      ${(gpus.length || displays.length) ? `<div class="section-grid">
        <div class="card"><h2>${esc(t("secGpuDisplays"))} (${gpus.length})</h2>
          <div class="table-wrap"><table class="data-table"><thead><tr><th>${esc(t("lblGpu"))}</th><th>${esc(t("colAdapterKind"))}</th><th>${esc(t("colVramSource"))}</th></tr></thead>
          <tbody>${gpus.map(g => {
            const vramM = g.DedicatedMemory_MiB ?? g.AdapterRam_MB;
            const vramTxt = (vramM !== null && vramM !== undefined) ? `${vramM} MiB` : esc(lbl("Unavailable"));
            const discHtml = g.DiscrepancyDetected ? `<div class="muted" style="margin-top:3px;"><span class="badge badge-warn">Δ</span> ${esc(g.DiscrepancyNote || "")}</div>` : "";
            return `<tr>
              <td><strong>${esc(g.Name)}</strong><div class="mono muted">v${esc(g.DriverVersion || "—")}${g.CurrentResolution ? " · " + esc(g.CurrentResolution) + (g.CurrentRefreshRateHz ? " @" + esc(g.CurrentRefreshRateHz) + "Hz" : "") : ""}</div></td>
              <td><span class="badge badge-info">${esc(lbl(g.AdapterKind || "DiscretePhysical"))}</span><div class="mono" style="margin-top:3px;"><strong>${esc(vramTxt)}</strong></div></td>
              <td><span class="badge ${g.MemoryConfidence === "High" ? "badge-ok" : (g.MemoryConfidence === "Medium" ? "badge-info" : "badge-warn")}">${esc(lbl(g.MemorySource || "Unknown"))}</span>${discHtml}</td>
            </tr>`;
          }).join("") || `<tr><td colspan="3" class="muted">${esc(t("noneWord"))}</td></tr>`}</tbody></table></div>
        </div>
        <div class="card"><h2>${esc(t("lblDisplays"))} (${displays.length})</h2>
          <div class="table-wrap"><table class="data-table"><thead><tr><th>${esc(t("colDevice"))}</th><th>${esc(t("colConnection"))}</th><th>${esc(t("colResolutionHz"))}</th></tr></thead>
          <tbody>${displays.map(d => `<tr>
            <td><strong>${esc(d.Model || "—")}</strong><div class="mono muted">${esc(d.Manufacturer || "—")}${d.DiagonalCm ? " · " + esc(d.DiagonalCm) + " cm" : ""}</div></td>
            <td><span class="badge ${badgeClass(d.ConnectionState)}">${esc(lbl(d.ConnectionState || (d.Active ? "ActiveConnected" : "DisconnectedHistorical")))}</span><div class="mono muted" style="margin-top:3px;">${esc(d.ConnectionType || "—")}</div></td>
            <td class="mono">${esc(d.Resolution || "—")}${d.RefreshRateHz ? " · " + esc(d.RefreshRateHz) + " Hz" : ""}</td>
          </tr>`).join("") || `<tr><td colspan="3" class="muted">${esc(t("noneWord"))}</td></tr>`}</tbody></table></div>
        </div>
      </div>` : ""}
      <div class="section-grid">
        <div class="card"><h2>${esc(t("secStorage"))}</h2>
          <div class="table-wrap"><table class="data-table"><thead><tr><th>${esc(t("colDrive"))}</th><th>${esc(t("colFs"))}</th><th>${esc(t("colSizeFreeGiB"))}</th><th>${esc(t("colVolumeKey"))}</th></tr></thead>
          <tbody>${vols.map(v => `<tr><td><strong>${esc(v.DriveLetter || "—")}</strong></td><td>${esc(v.FileSystem || "—")}</td><td class="mono">${esc(v.Size_GiB ?? "—")} / ${esc(v.Free_GiB ?? "—")}</td><td class="mono muted">${esc(v.VolumeKey)}</td></tr>`).join("") || `<tr><td colspan="4" class="muted">${esc(t("noneWord"))}</td></tr>`}</tbody></table></div>
          ${disks.length ? `<div class="sub-block"><div class="sub-block-title">${esc(t("lblPhysicalDisks"))}</div><div class="info-chip-list">${disks.map(d => `<div class="info-chip"><strong>${esc(d.FriendlyName || d.Model)}</strong> <span class="mono muted">${esc(d.BusType)} · ${esc(d.Size_GiB)} GiB</span> <span class="badge ${badgeClass(d.HealthStatus)}">${esc(lbl(d.HealthStatus))}</span></div>`).join("")}</div></div>` : ""}
        </div>
        <div class="card"><h2>${esc(t("secNetwork"))}</h2>
          <div class="table-wrap"><table class="data-table"><thead><tr><th>${esc(t("colAdapter"))}</th><th>${esc(t("colStatus"))}</th><th>${esc(t("colSpeed"))}</th></tr></thead>
          <tbody>${nics.map(n => `<tr><td><strong>${esc(n.InterfaceAlias || n.Name)}</strong><div class="muted">${esc(n.InterfaceDescription || "")}</div></td><td><span class="badge ${badgeClass(n.Status)}">${esc(lbl(n.Status))}</span></td><td class="mono">${esc(n.LinkSpeed || "—")}</td></tr>`).join("") || `<tr><td colspan="3" class="muted">${esc(t("noneWord"))}</td></tr>`}</tbody></table></div>
          ${bt.length ? `<div class="sub-block"><div class="sub-block-title">${esc(t("lblPeripherals"))} (${esc(pCovTxt)})${pCov && pCov.Truncated ? ` <span class="badge badge-warn">${esc(t("lblTruncatedBadge"))}</span>` : ""}</div><div class="info-chip-list">${bt.map(b => `<div class="info-chip"><strong>${esc(b.Name || b.FriendlyName)}</strong> <span class="badge ${badgeClass(b.Status)}">${esc(lbl(b.Status))}</span>${b.IsDisabled ? ` <span class="badge badge-warn">${esc(t("lblDisabledShort"))}</span>` : ""}${b.HasProblem ? ` <span class="badge badge-danger">${esc(t("lblProblemShort"))} (${esc(b.ConfigErr)})</span>` : ""}</div>`).join("")}</div></div>` : ""}
        </div>
      </div>
      <div class="card"><h2>${esc(t("secDrivers"))} (${drivers.length})</h2>
        <div class="table-wrap"><table class="data-table"><thead><tr><th>${esc(t("colDevice"))}</th><th>${esc(t("colClass"))}</th><th>${esc(t("colProvider"))}</th><th>${esc(t("colVersion"))}</th><th>${esc(t("colSignature"))}</th></tr></thead>
        <tbody>${drivers.slice(0, 150).map(d => `<tr><td><strong>${esc(d.DeviceName)}</strong></td><td>${esc(d.DeviceClass)}</td><td>${esc(d.ProviderName || d.DriverProvider)}</td><td class="mono">${esc(d.DriverVersion)}</td><td><span class="badge ${d.IsSigned ? "badge-ok" : "badge-warn"}">${d.IsSigned ? esc(t("lblSigned")) : esc(t("lblUnsigned"))}</span></td></tr>`).join("") || `<tr><td colspan="5" class="muted">${esc(t("noneWord"))}</td></tr>`}</tbody></table></div>
      </div>
    `;
  }

  /* ==================== 14. CHANGES & BEFORE/AFTER TRIALS (Sec. 4.5 Materiality!) ==================== */
  function renderChanges(snap) {
    const el = document.getElementById("panel-changes");
    const diff = getActiveDiff();
    const cmps = asArr(snap.OptimizationComparisons);
    const changes = diff ? asArr(diff.Changes) : [];

    el.innerHTML = `
      ${diff ? `
        <div class="callout callout-warn">${esc(t("secAntiFalseRemoval"))}</div>
        <div class="kpi-grid">
          <div class="kpi-card accent-info"><div class="kpi-label">${esc(t("kpiChangesTotal"))}</div><div class="kpi-value">${esc(diff.TotalChanges)}</div><div class="kpi-sub mono">${esc(diff.BaselineSnapshotId)} → ${esc(diff.CurrentSnapshotId)}</div></div>
          <div class="kpi-card accent-ok"><div class="kpi-label">${esc(t("kpiConfirmedChanges"))}</div><div class="kpi-value">${esc(diff.ConfirmedCount)}</div></div>
          <div class="kpi-card accent-warn"><div class="kpi-label">${esc(t("kpiIncompleteChanges"))}</div><div class="kpi-value">${esc(diff.IncompleteCount)}</div></div>
          <div class="kpi-card accent-ok"><div class="kpi-label">${esc(t("kpiFalseRemovals"))}</div><div class="kpi-value">${esc(diff.FalseRemovalsPrevented)}</div></div>
        </div>
        <div class="card"><h2>${esc(t("secChangesTitle"))} (${changes.length})</h2>
          ${changes.length ? `<div class="table-wrap"><table class="data-table">
            <thead><tr><th>${esc(t("colChange"))}</th><th>${esc(t("colCertainty"))}</th><th>${esc(t("colTargetObj"))}</th><th>${esc(t("colBeforeAfter"))}</th><th>${esc(t("colSummary"))}</th></tr></thead>
            <tbody>${changes.map(c => `<tr>
              <td><span class="badge ${badgeClass(c.ChangeType)}">${esc(lbl(c.ChangeType))}</span></td>
              <td><span class="badge ${badgeClass(c.Certainty)}">${esc(lbl(c.Certainty))}</span></td>
              <td><strong>${esc(c.Category === "Coverage" ? srcLbl(c.Target) : c.Target)}</strong></td>
              <td class="mono">${esc(fmtSourceStatusToken(c.Before))} → ${esc(fmtSourceStatusToken(c.After))}</td>
              <td>${esc(fmtChangeSummary(c))}</td>
            </tr>`).join("")}</tbody>
          </table></div>` : `<p class="muted">${esc(t("noChanges"))}</p>`}
        </div>
      ` : `<div class="card"><p class="muted">${esc(t("noDiffSelected"))}</p></div>`}

      ${cmps.map(c => `
        <div class="card">
          <div class="card-header">
            <h2>${esc(t("secComparisonsTitle"))}: ${esc(fmtTrialName(c.OptimizationName))}</h2>
            <div><span class="badge ${badgeClass(c.OutcomeClass)}">${esc(lbl(c.OutcomeClass))}</span> <span class="badge badge-neutral" style="margin-left:5px;">${esc(t("lblTrials"))}: ${esc(c.BaselineTrialCount)} / ${esc(c.AfterTrialCount)}</span></div>
          </div>
          <div class="callout ${c.OutcomeClass === "VERIFIED_IMPROVEMENT" ? "callout-ok" : (c.OutcomeClass === "REGRESSION_DETECTED" ? "callout-danger" : "callout-warn")}">${esc(fmtReason(c.ReasonCode, c.TemplateArgs, c.Summary))}</div>
          <div class="table-wrap"><table class="data-table">
            <thead><tr><th>${esc(t("colMetric"))}</th><th>${esc(t("colBeforeMed"))}</th><th>${esc(t("colAfterMed"))}</th><th>${esc(t("colDelta"))}</th><th>${esc(t("colVerdict"))}</th></tr></thead>
            <tbody>${asArr(c.MetricComparisons).map(m => {
              const matTxt = fmtReason(m.MaterialityReasonCode, { Delta: m.Delta, Threshold: m.MaterialityThreshold, Noise: m.NoiseGuardThreshold }, m.MaterialityExplanation || "");
              return `<tr>
                <td><strong>${esc(lbl(m.Metric))}</strong></td>
                <td class="mono">${esc(m.BeforeMedian)} <span class="muted">(${esc(m.BeforeRange)})</span></td>
                <td class="mono">${esc(m.AfterMedian)} <span class="muted">(${esc(m.AfterRange)})</span></td>
                <td class="mono">${m.Delta > 0 ? "+" : ""}${esc(m.Delta)} (${m.DeltaPct > 0 ? "+" : ""}${esc(m.DeltaPct)}%)</td>
                <td><span class="badge ${badgeClass(m.Direction)}">${esc(lbl(m.Direction))}</span>${matTxt ? `<div class="muted" style="margin-top:3px;">${esc(matTxt)}</div>` : ""}</td>
              </tr>`;
            }).join("")}</tbody>
          </table></div>
        </div>
      `).join("")}
    `;
  }

  /* ==================== 15. RECOVERY JOURNALS, KNOWLEDGE & COVERAGE ==================== */
  function renderRecovery(snap) {
    const el = document.getElementById("panel-recovery");
    const cov = snap.SourceCoverage || {};
    const statusOrder = { Failed: 0, Blocked: 1, Unavailable: 2, Canceled: 3, Unsupported: 4, Partial: 5, NotRequested: 6, Pass: 7, Empty: 8 };
    const rows = Object.keys(cov).map(k => ({ source: k, status: cov[k] })).sort((a, b) => (statusOrder[a.status] ?? 9) - (statusOrder[b.status] ?? 9) || a.source.localeCompare(b.source));
    const metrics = snap.InventoryMetrics || {};
    const phaseProfiles = asArr(metrics.PhaseProfiles);
    const boots = asArr(snap.BootSessionHistory);
    const gapApps = asArr(snap.HistoricalApplicationLedger).filter(x => x && x.ObservationStatus === "TemporarilyInaccessible");
    const wk = snap.WorkstationKnowledge || null;
    const journals = asArr(snap.RecoveryJournals);

    el.innerHTML = `
      ${gapApps.length ? `<div class="callout callout-warn"><strong>${esc(t("secLedgerGaps"))} (${gapApps.length}):</strong> ${gapApps.map(a => `${esc(a.DisplayName)} (${esc(fmtGapCount(a.ConsecutiveInaccessibleCount))})`).join(" · ")}</div>` : ""}

      <div class="grid-knowledge-journal">
        <div class="card"><h2>${esc(t("secWorkstationKnowledge"))}</h2>
          ${wk ? `
            <div class="kv-list" style="margin-bottom:10px;">
              <div class="kv-key">${esc(t("lblExcludedProducts"))}</div><div class="kv-val"><div class="tag-list">${asArr(wk.ExcludedProducts).map(x => `<span class="badge badge-danger">${esc(x)}</span>`).join("") || "—"}</div></div>
              <div class="kv-key">${esc(t("colPolicyGuard"))}</div><div class="kv-val"><div class="tag-list">${asArr(wk.ProtectedApplications).slice(0, 8).map(x => `<span class="badge badge-info">${esc(x)}</span>`).join("")}</div></div>
            </div>
            <div class="table-wrap"><table class="data-table"><thead><tr><th class="col-target-sm">${esc(t("colTargetObj"))}</th><th>${esc(t("colClass"))}</th><th>${esc(t("colSummary"))}</th></tr></thead>
            <tbody>
              ${asArr(wk.TemporaryInvestigationHolds).map(h => `<tr><td class="col-target-sm nowrap"><strong>${esc(h.Target || h.Domain)}</strong></td><td><span class="badge badge-warn badge-wrap">${esc(lbl(h.HoldType || "StandingOwnerHold"))}</span></td><td>${esc(fmtKnowledgeNote(h.HoldId, h.Reason || ""))}</td></tr>`).join("")}
              ${asArr(wk.ExplicitOwnerDecisions).map(d => `<tr><td class="col-target-sm nowrap"><strong>${esc(d.Target)}</strong></td><td><span class="badge badge-ok badge-wrap">${esc(lbl("ExplicitOwnerDecision"))}</span></td><td>${esc(fmtKnowledgeNote(d.DecisionId, d.Notes || d.Preference || ""))}</td></tr>`).join("")}
            </tbody></table></div>
          ` : `<p class="muted">${esc(t("noKnowledgeData"))}</p>`}
        </div>

        <div class="card"><h2>${esc(t("secJournalViewer"))} (${journals.length})</h2>
          ${journals.length ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>${esc(t("colTargetObj"))}</th><th>${esc(t("colStatus"))}</th><th>${esc(t("colRollback"))}</th></tr></thead>
          <tbody>${journals.map(j => `<tr><td><strong>${esc(lbl(j.Operation || j.JournalId))}</strong><div class="mono muted">${esc(j.TimestampUtc || "")}</div></td><td><span class="badge ${badgeClass(j.Status)}">${esc(lbl(j.Status))}</span></td><td class="mono nowrap">${esc(fmtStepsCount(asArr(j.Entries).length))}</td></tr>`).join("")}</tbody></table></div>` : `<p class="muted">${esc(t("noJournalData"))}</p>`}
        </div>
      </div>

      <div class="section-grid">
        <div class="card"><h2>${esc(t("secCoverageTitle"))}</h2>
          <div class="table-wrap"><table class="data-table"><thead><tr><th>${esc(t("colSource"))}</th><th>${esc(t("colStatus"))}</th></tr></thead>
          <tbody>${rows.map(r => `<tr><td><strong>${esc(srcLbl(r.source))}</strong><div class="mono muted" style="font-size:11px;">${esc(r.source)}</div></td><td><span class="badge ${badgeClass(r.status)}">${esc(lbl(r.status))}</span></td></tr>`).join("")}</tbody></table></div>
        </div>
        <div class="card"><h2>${esc(t("secPrivacyTitle"))}</h2>
          <div class="kv-list">
            <div class="kv-key">${esc(t("lblCoverageTier"))}</div><div class="kv-val"><span class="badge ${badgeClass(snap.CoverageTier)}">${esc(lbl(snap.CoverageTier))}</span></div>
            <div class="kv-key">${esc(t("lblPrivacyGate"))}</div><div class="kv-val"><span class="badge badge-wrap ${metrics.PrivacyVerifiedClean ? "badge-ok" : "badge-danger"}" title="${esc(metrics.PrivacyVerifiedClean ? t("privacyClean") : t("privacyFlag"))}">${metrics.PrivacyVerifiedClean ? esc(t("privacyCleanShort") || t("privacyClean")) : esc(t("privacyFlagShort") || t("privacyFlag"))}</span></div>
            <div class="kv-key">${esc(t("lblGenerationTime"))}</div><div class="kv-val mono">${esc(metrics.GenerationMs ?? "—")} ${esc(t("msShort"))}</div>
            <div class="kv-key">${esc(t("lblBootSessionsTitle"))}</div><div class="kv-val mono">${esc(boots.length)}</div>
          </div>
          <details class="tech-details" style="margin-top:12px;"><summary>${esc(t("techDetailsToggle"))}</summary><div class="tech-details-body">
            <div>CoverageComplete: ${esc(String(!!snap.CoverageComplete))} · FullyVerified: ${esc(String(!!snap.FullyVerified))}</div>
            <div>ContentHash: ${esc(metrics.ContentHash || "—")}</div>
            <div>CoverageGaps: ${esc(asArr(snap.CoverageGaps).join(", ") || "None")}</div>
          </div></details>
        </div>
      </div>
      ${phaseProfiles.length ? `<div class="card"><h2>${esc(t("lblPhaseProfiles"))} (${phaseProfiles.length})</h2>
        <div class="table-wrap"><table class="data-table"><thead><tr><th>${esc(t("colPhase"))}</th><th>${esc(t("colElapsedMs"))}</th><th>${esc(t("colRecords"))}</th><th>${esc(t("colStatus"))}</th></tr></thead>
        <tbody>${phaseProfiles.map(ph => `<tr><td class="mono"><strong>${esc(ph.Phase)}</strong></td><td class="mono">${esc(ph.ElapsedMs ?? 0)} ${esc(t("msShort"))}</td><td class="mono">${esc(ph.InputCount ?? 0)} / ${esc(ph.OutputCount ?? 0)}</td><td><span class="badge ${badgeClass(ph.CoverageStatus)}">${esc(lbl(ph.CoverageStatus || "Pass"))}</span></td></tr>`).join("")}</tbody></table></div>
      </div>` : ""}
    `;
  }

  function renderAll() {
    const t0 = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
    applyStaticI18n();
    const snap = getActiveSnapshot();
    const diff = getActiveDiff();
    const emptyEl = document.getElementById("emptyState");
    renderBanner(snap);
    updateTabCounts(snap, diff);

    if (!snap) {
      emptyEl.classList.remove("hidden");
      document.querySelectorAll(".panel").forEach(p => p.classList.add("hidden"));
      return;
    }
    emptyEl.classList.add("hidden");
    document.querySelectorAll(".panel").forEach(p => {
      p.classList.toggle("hidden", p.id !== "panel-" + state.activeTab);
    });
    renderOverview(snap);
    renderPlanner(snap);
    renderApplications(snap);
    renderResources(snap);
    renderGpu(snap);
    renderStartup(snap);
    renderPrivacy(snap);
    renderStorage(snap);
    renderInstallers(snap);
    renderTuning(snap);
    renderDiagnostics(snap);
    renderRepairs(snap);
    renderHardware(snap);
    renderChanges(snap);
    renderRecovery(snap);
    const t1 = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
    state.lastRenderMs = Math.round((t1 - t0) * 100) / 100;
  }

  function setTab(tabName) {
    state.activeTab = tabName;
    let activeBtn = null;
    document.querySelectorAll(".nav-item").forEach(b => {
      const active = b.getAttribute("data-tab") === tabName;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
      if (active) activeBtn = b;
    });
    if (activeBtn) {
      const parentGroup = activeBtn.closest && activeBtn.closest("details.nav-group");
      if (parentGroup) parentGroup.open = true;
      if (typeof activeBtn.scrollIntoView === "function") {
        try { activeBtn.scrollIntoView({ block: "nearest" }); } catch (_) {}
      }
    }
    renderAll();
  }

  function bindEvents() {
    const navItems = Array.from(document.querySelectorAll(".nav-item"));
    navItems.forEach((btn, idx) => {
      btn.addEventListener("click", () => setTab(btn.getAttribute("data-tab")));
      btn.addEventListener("keydown", e => {
        if (e.key === "ArrowDown") { e.preventDefault(); navItems[(idx + 1) % navItems.length].focus(); }
        if (e.key === "ArrowUp") { e.preventDefault(); navItems[(idx - 1 + navItems.length) % navItems.length].focus(); }
      });
    });

    const btnSide = document.getElementById("btnToggleSidebar");
    if (btnSide) {
      btnSide.addEventListener("click", () => {
        state.sidebarCollapsed = !state.sidebarCollapsed;
        document.getElementById("workspaceBody").classList.toggle("sidebar-collapsed", state.sidebarCollapsed);
        btnSide.setAttribute("aria-expanded", state.sidebarCollapsed ? "false" : "true");
      });
    }

    document.getElementById("appsTableBody").addEventListener("click", e => {
      const tr = e.target && e.target.closest ? e.target.closest("tr[data-appid]") : null;
      if (tr) openAppDrawer(tr.getAttribute("data-appid"));
    });

    document.getElementById("snapshotSelect").addEventListener("change", e => {
      state.activeSnapshotId = e.target.value;
      state.page = 1; state.installerPage = 1;
      closeDrawer();
      rebuildAppMemIndex(getActiveSnapshot());
      populateAppFilters();
      renderAll();
    });
    document.getElementById("baselineSelect").addEventListener("change", e => {
      state.baselineSnapshotId = e.target.value; renderAll();
    });
    document.getElementById("btnLangRu").addEventListener("click", () => { state.lang = "ru"; renderAll(); });
    document.getElementById("btnLangEn").addEventListener("click", () => { state.lang = "en"; renderAll(); });

    ["appSearch", "filterScope", "filterMethod", "filterFeature", "sortApps", "pageSizeApps"].forEach(id => {
      const el = document.getElementById(id);
      if (!el) return;
      const handler = () => { state.page = 1; const snap = getActiveSnapshot(); if (snap) renderApplications(snap); };
      el.addEventListener("input", handler);
      el.addEventListener("change", handler);
    });

    document.getElementById("closeDrawerBtn").addEventListener("click", closeDrawer);
    document.getElementById("drawerBackdrop").addEventListener("click", closeDrawer);
    document.addEventListener("keydown", e => { if (e.key === "Escape") closeDrawer(); });

    document.getElementById("jsonFileInput").addEventListener("change", e => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        try { normalizeLoadedPayload(JSON.parse(String(reader.result || "{}"))); }
        catch (err) { alert("Invalid JSON: " + err.message); }
      };
      reader.readAsText(file, "utf-8");
    });
  }

  function boot() {
    bindEvents();
    window.__WINMASTER_DASHBOARD_STATE__ = state;
    window.__WINMASTER_SET_TAB__ = setTab;
    window.__WINMASTER_SET_LANG__ = l => { state.lang = l; renderAll(); };
    if (window.__WINMASTER_DASHBOARD_DATA__) {
      normalizeLoadedPayload(window.__WINMASTER_DASHBOARD_DATA__);
      return;
    }
    if (window.location.protocol.startsWith("http")) {
      fetch("/api/data", { cache: "no-store" })
        .then(r => r.ok ? r.json() : null)
        .then(d => { if (d) normalizeLoadedPayload(d); else renderAll(); })
        .catch(() => renderAll());
    } else {
      renderAll();
    }
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();

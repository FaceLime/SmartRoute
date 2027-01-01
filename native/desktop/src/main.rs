#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use smartroute_native::{
    state::{self, Mode, State},
    subscription,
    vault::Vault,
};
use std::{
    cell::RefCell,
    path::Path,
    rc::Rc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
slint::include_modules!();
mod ipc;
mod owner;
mod worker;
mod full_update;
use worker::{Command, Event};
struct Runtime {
    state: State,
    vault: Option<ipc::Client>,
    preview: Option<String>,
    results: std::collections::BTreeMap<String, String>,
    remote: Option<subscription::RemoteImport>,
    inventory: Vec<smartroute_native::apps::App>,
    pending_direct: Option<String>,
}
fn txt(s: impl AsRef<str>) -> SharedString {
    s.as_ref().into()
}
fn error(e: smartroute_native::Error) -> SharedString {
    use smartroute_native::Error::*;
    txt(match e {
        Invalid => "Некорректные данные",
        Unsupported => "Не все записи поддерживаются нативным кодом",
        Insecure => "Небезопасный файл или параметры",
        Limit => "Превышен допустимый размер",
        Missing => "Файл отсутствует",
        Access => "Не удалось безопасно прочитать или сохранить данные",
        Platform => "DPAPI доступен только на Windows",
        Io => "Ошибка записи",
        Conflict => "Конфликт данных, маршрутов или сетевого состояния",
        Recovery => "Восстановление сети не подтверждено; запустите диагностику",
    })
}
fn mode(m: Mode) -> &'static str {
    match m {
        Mode::Direct => "DIRECT",
        Mode::Vpn => "VPN",
        Mode::DirectFirst => "Сначала DIRECT",
        Mode::VpnFirst => "Сначала VPN",
        Mode::Latency => "Минимум задержки",
        Mode::Stable => "Стабильный",
        Mode::Fixed => "Закреплён",
        Mode::Region => "Регион",
        Mode::Auto => "Авто",
        Mode::Block => "REJECT",
    }
}
fn probe_kind(s: &str) -> i32 {
    if s.starts_with("Ответ соответствует ожидаемому: API требует авторизацию") || s.starts_with("Регион?") {
        4
    } else if s.starts_with("Ответ соответствует") {
        1
    } else if s.starts_with("Региональное ограничение") {
        2
    } else if s.starts_with("Сетевое соединение не подтверждено") || s.starts_with("Ошибка сервиса")
    {
        3
    } else if s.starts_with("Правовое ограничение")
        || s.starts_with("Доступ/частота")
        || s.starts_with("Требуется авторизация")
        || s.starts_with("Требуется API-ключ")
        || s.starts_with("TCP/TLS подтверждены; HTTP-ответ не получен")
        || s.starts_with("Доступ ограничен")
        || s.starts_with("Слишком много запросов")
        || s.starts_with("Метод не поддержан")
        || s.starts_with("Неожиданный")
    {
        4
    } else {
        0
    }
}
// Mark James' public-domain FAMFAMFAM flag icons, arranged as a sprite by
// https://github.com/tkrotoff/famfamfam_flags (README: any purpose, no
// attribution requirement). Crop offsets come from its famfamfam-flags.css.
// ISO alpha-2 filtering prevents interpreting arbitrary aliases as countries.
// No country is derived from the node label. Older or missing flag artwork
// is deliberately omitted rather than shown as though up to date.
fn flag_cell(country: &str) -> (i32,i32,i32,i32) {
    match country {
        "AD" => (208, 121, 16, 11),
        "AE" => (208, 110, 16, 11),
        "AG" => (208, 88, 16, 11),
        "AI" => (208, 77, 16, 11),
        "AL" => (208, 66, 16, 11),
        "AM" => (208, 55, 16, 11),
        "AO" => (208, 33, 16, 11),
        "AR" => (208, 22, 16, 11),
        "AS" => (208, 11, 16, 11),
        "AT" => (208, 0, 16, 11),
        "AU" => (192, 188, 16, 11),
        "AW" => (176, 188, 16, 11),
        "AX" => (160, 188, 16, 11),
        "AZ" => (144, 188, 16, 11),
        "BA" => (128, 188, 16, 11),
        "BB" => (112, 188, 16, 11),
        "BD" => (96, 188, 16, 11),
        "BE" => (80, 188, 16, 11),
        "BF" => (64, 188, 16, 11),
        "BG" => (48, 188, 16, 11),
        "BH" => (32, 188, 16, 11),
        "BI" => (16, 188, 16, 11),
        "BJ" => (0, 188, 16, 11),
        "BL" => (176, 44, 16, 11),
        "BM" => (192, 176, 16, 11),
        "BN" => (192, 165, 16, 11),
        "BO" => (192, 154, 16, 11),
        "BQ" => (192, 143, 16, 11),
        "BR" => (192, 132, 16, 11),
        "BS" => (192, 121, 16, 11),
        "BT" => (192, 110, 16, 11),
        "BV" => (0, 110, 16, 11),
        "BW" => (192, 99, 16, 11),
        "BY" => (192, 88, 16, 11),
        "BZ" => (192, 77, 16, 11),
        "CA" => (192, 66, 16, 11),
        "CC" => (192, 44, 16, 11),
        "CD" => (192, 33, 16, 11),
        "CF" => (192, 22, 16, 11),
        "CG" => (192, 11, 16, 11),
        "CH" => (208, 143, 11, 11),
        "CI" => (192, 0, 16, 11),
        "CK" => (176, 177, 16, 11),
        "CL" => (160, 177, 16, 11),
        "CM" => (144, 177, 16, 11),
        "CN" => (128, 177, 16, 11),
        "CO" => (112, 177, 16, 11),
        "CR" => (96, 177, 16, 11),
        "CU" => (64, 177, 16, 11),
        "CV" => (48, 177, 16, 11),
        "CW" => (32, 177, 16, 11),
        "CX" => (16, 177, 16, 11),
        "CY" => (0, 177, 16, 11),
        "CZ" => (176, 166, 16, 11),
        "DE" => (160, 166, 16, 11),
        "DJ" => (144, 166, 16, 11),
        "DK" => (128, 166, 16, 11),
        "DM" => (112, 166, 16, 11),
        "DO" => (96, 166, 16, 11),
        "DZ" => (80, 166, 16, 11),
        "EC" => (64, 166, 16, 11),
        "EE" => (48, 166, 16, 11),
        "EG" => (32, 166, 16, 11),
        "EH" => (16, 166, 16, 11),
        "ER" => (176, 154, 16, 11),
        "ES" => (176, 143, 16, 11),
        "ET" => (176, 132, 16, 11),
        "FI" => (176, 99, 16, 11),
        "FJ" => (176, 88, 16, 11),
        "FK" => (176, 77, 16, 11),
        "FM" => (176, 66, 16, 11),
        "FO" => (176, 55, 16, 11),
        "FR" => (176, 44, 16, 11),
        "GA" => (176, 33, 16, 11),
        "GB" => (176, 22, 16, 11),
        "GD" => (176, 11, 16, 11),
        "GE" => (176, 0, 16, 11),
        "GF" => (176, 44, 16, 11),
        "GG" => (160, 155, 16, 11),
        "GH" => (144, 155, 16, 11),
        "GI" => (128, 155, 16, 11),
        "GL" => (112, 155, 16, 11),
        "GM" => (96, 155, 16, 11),
        "GN" => (80, 155, 16, 11),
        "GP" => (64, 155, 16, 11),
        "GQ" => (48, 155, 16, 11),
        "GR" => (32, 155, 16, 11),
        "GS" => (16, 155, 16, 11),
        "GT" => (0, 155, 16, 11),
        "GU" => (160, 141, 16, 11),
        "GW" => (160, 130, 16, 11),
        "GY" => (160, 119, 16, 11),
        "HK" => (160, 108, 16, 11),
        "HM" => (192, 188, 16, 11),
        "HN" => (160, 97, 16, 11),
        "HR" => (160, 86, 16, 11),
        "HT" => (160, 75, 16, 11),
        "HU" => (160, 64, 16, 11),
        "ID" => (160, 53, 16, 11),
        "IE" => (160, 42, 16, 11),
        "IL" => (160, 31, 16, 11),
        "IM" => (160, 22, 16, 9),
        "IN" => (160, 11, 16, 11),
        "IO" => (160, 0, 16, 11),
        "IQ" => (144, 144, 16, 11),
        "IR" => (128, 144, 16, 11),
        "IS" => (112, 144, 16, 11),
        "IT" => (96, 144, 16, 11),
        "JE" => (80, 144, 16, 11),
        "JM" => (64, 144, 16, 11),
        "JO" => (48, 144, 16, 11),
        "JP" => (32, 144, 16, 11),
        "KE" => (16, 144, 16, 11),
        "KG" => (0, 144, 16, 11),
        "KH" => (144, 132, 16, 11),
        "KI" => (144, 121, 16, 11),
        "KM" => (144, 110, 16, 11),
        "KN" => (144, 99, 16, 11),
        "KP" => (144, 88, 16, 11),
        "KR" => (144, 77, 16, 11),
        "KW" => (144, 66, 16, 11),
        "KY" => (144, 55, 16, 11),
        "KZ" => (144, 44, 16, 11),
        "LA" => (144, 33, 16, 11),
        "LB" => (144, 22, 16, 11),
        "LC" => (144, 11, 16, 11),
        "LI" => (144, 0, 16, 11),
        "LK" => (128, 132, 16, 11),
        "LR" => (112, 132, 16, 11),
        "LS" => (96, 132, 16, 11),
        "LT" => (80, 132, 16, 11),
        "LU" => (64, 132, 16, 11),
        "LV" => (48, 132, 16, 11),
        "MA" => (16, 132, 16, 11),
        "MC" => (128, 121, 16, 11),
        "MD" => (112, 121, 16, 11),
        "ME" => (0, 132, 16, 12),
        "MF" => (176, 44, 16, 11),
        "MG" => (96, 121, 16, 11),
        "MH" => (80, 121, 16, 11),
        "MK" => (64, 121, 16, 11),
        "ML" => (48, 121, 16, 11),
        "MN" => (16, 121, 16, 11),
        "MO" => (0, 121, 16, 11),
        "MP" => (128, 110, 16, 11),
        "MQ" => (128, 99, 16, 11),
        "MS" => (128, 77, 16, 11),
        "MT" => (128, 66, 16, 11),
        "MU" => (128, 55, 16, 11),
        "MV" => (128, 44, 16, 11),
        "MX" => (128, 22, 16, 11),
        "MY" => (128, 11, 16, 11),
        "MZ" => (128, 0, 16, 11),
        "NA" => (112, 110, 16, 11),
        "NC" => (96, 110, 16, 11),
        "NE" => (80, 110, 16, 11),
        "NF" => (64, 110, 16, 11),
        "NG" => (48, 110, 16, 11),
        "NI" => (32, 110, 16, 11),
        "NL" => (16, 110, 16, 11),
        "NO" => (0, 110, 16, 11),
        "NP" => (208, 132, 9, 11),
        "NR" => (112, 99, 16, 11),
        "NU" => (112, 88, 16, 11),
        "NZ" => (112, 77, 16, 11),
        "OM" => (112, 66, 16, 11),
        "PA" => (112, 55, 16, 11),
        "PE" => (112, 44, 16, 11),
        "PF" => (112, 33, 16, 11),
        "PG" => (112, 22, 16, 11),
        "PH" => (112, 11, 16, 11),
        "PK" => (112, 0, 16, 11),
        "PL" => (96, 99, 16, 11),
        "PM" => (80, 99, 16, 11),
        "PN" => (64, 99, 16, 11),
        "PR" => (48, 99, 16, 11),
        "PS" => (32, 99, 16, 11),
        "PT" => (16, 99, 16, 11),
        "PW" => (0, 99, 16, 11),
        "PY" => (96, 88, 16, 11),
        "QA" => (80, 88, 16, 11),
        "RE" => (176, 44, 16, 11),
        "RO" => (64, 88, 16, 11),
        "RS" => (48, 88, 16, 11),
        "RU" => (32, 88, 16, 11),
        "RW" => (16, 88, 16, 11),
        "SA" => (0, 88, 16, 11),
        "SB" => (96, 77, 16, 11),
        "SC" => (96, 66, 16, 11),
        "SD" => (96, 44, 16, 11),
        "SE" => (96, 33, 16, 11),
        "SG" => (96, 22, 16, 11),
        "SH" => (96, 11, 16, 11),
        "SI" => (96, 0, 16, 11),
        "SJ" => (0, 110, 16, 11),
        "SK" => (80, 77, 16, 11),
        "SL" => (64, 77, 16, 11),
        "SM" => (48, 77, 16, 11),
        "SN" => (32, 77, 16, 11),
        "SO" => (16, 77, 16, 11),
        "SR" => (0, 77, 16, 11),
        "SS" => (80, 66, 16, 11),
        "ST" => (80, 55, 16, 11),
        "SV" => (80, 44, 16, 11),
        "SX" => (80, 33, 16, 11),
        "SY" => (80, 22, 16, 11),
        "SZ" => (80, 11, 16, 11),
        "TC" => (80, 0, 16, 11),
        "TD" => (64, 66, 16, 11),
        "TF" => (48, 66, 16, 11),
        "TG" => (32, 66, 16, 11),
        "TH" => (16, 66, 16, 11),
        "TJ" => (0, 66, 16, 11),
        "TK" => (64, 55, 16, 11),
        "TL" => (48, 55, 16, 11),
        "TM" => (32, 55, 16, 11),
        "TN" => (16, 55, 16, 11),
        "TO" => (0, 55, 16, 11),
        "TR" => (64, 44, 16, 11),
        "TT" => (64, 33, 16, 11),
        "TV" => (64, 22, 16, 11),
        "TW" => (64, 11, 16, 11),
        "TZ" => (64, 0, 16, 11),
        "UA" => (48, 44, 16, 11),
        "UG" => (32, 44, 16, 11),
        "UM" => (16, 44, 16, 11),
        "US" => (16, 44, 16, 11),
        "UY" => (0, 44, 16, 11),
        "UZ" => (48, 33, 16, 11),
        "VA" => (48, 22, 16, 11),
        "VC" => (48, 11, 16, 11),
        "VE" => (48, 0, 16, 11),
        "VG" => (32, 33, 16, 11),
        "VI" => (16, 33, 16, 11),
        "VN" => (0, 33, 16, 11),
        "VU" => (32, 22, 16, 11),
        "WF" => (0, 22, 16, 11),
        "WS" => (32, 11, 16, 11),
        "YE" => (32, 0, 16, 11),
        "YT" => (16, 11, 16, 11),
        "ZA" => (0, 11, 16, 11),
        "ZM" => (16, 0, 16, 11),
        "ZW" => (0, 0, 16, 11),
        _ => (0,0,0,0),
    }
}
fn exit_country(result: &str) -> &str {
    // The owner appends only a safe two-letter geolocation code; older
    // compatible owners omit the suffix. Never infer IP location from labels.
    let Some(country) = result.lines().find_map(|line| line.strip_prefix("Выход: ")) else {
        return "—";
    };
    if country.len() == 2 && country.bytes().all(|b| b.is_ascii_uppercase())
        && !matches!(country, "XX" | "ZZ")
    {
        country
    } else {
        "—"
    }
}
fn compact_probe(result: &str) -> String {
    let line = result.lines().next().unwrap_or("");
    if line.starts_with("Регион?") { return "Регион?".into(); }
    if line.starts_with("REJECT") { return "Заблокирован".into(); }
    let http = line.split('·').find_map(|piece| {
        piece.trim().strip_prefix("HTTP ")?.parse::<u16>().ok()
    });
    let connect = line.split('·').find_map(|piece| {
        piece.trim().strip_prefix("TCP+TLS ")?.strip_suffix(" мс")?.parse::<u64>().ok()
    });
    let delay = line.split('·').find_map(|piece| {
        let piece=piece.trim();
        piece.strip_prefix("HTTPS ").unwrap_or(piece).strip_suffix(" мс")?.parse::<u64>().ok()
    });
    if line.starts_with("TCP/TLS подтверждены; HTTP-ответ не получен") {
        return connect.map(|c| format!("TLS {c} мс · нет HTTP")).unwrap_or_else(|| "TLS есть · нет HTTP".into());
    }
    if line.starts_with("Требуется API-ключ") {
        return "403 · API-ключ".into();
    }
    match probe_kind(line) {
        1 => match (connect,delay) {
            (Some(c), Some(d)) => format!("TLS {c} · HTTPS {d} мс"),
            (None, Some(d)) => format!("HTTPS {d} мс"),
            (Some(c), None) => format!("TLS {c} мс"),
            _ => "Доступен".into(),
        },
        2 => "Регион".into(),
        3 if line.starts_with("Сетевое соединение") => "Нет связи".into(),
        3 => http.map(|h| format!("HTTP {h}")).unwrap_or_else(|| "Ошибка".into()),
        4 => match http {
            Some(401) => "401 · Вход".into(),
            Some(403) => "403 · Доступ".into(),
            Some(429) => "429 · Лимит".into(),
            Some(451) => "451 · Запрет".into(),
            Some(405) => "405 · Метод".into(),
            Some(h) => format!("HTTP {h}"),
            None => "Ограничение".into(),
        },
        _ if line == "Не проверен" || line.is_empty() => "Не проверен".into(),
        _ => "Не завершён".into(),
    }
}
fn diagnostic_label(d: &smartroute_native::history::DiagnosticContext) -> String {
    use smartroute_native::{Error, windows_network::{Observation, Reason}};
    let mut parts=Vec::new();
    if let Some(e)=d.error {
        let label=match e {
            Error::Invalid=>"Некорректная конфигурация",Error::Unsupported=>"Не поддерживается",
            Error::Insecure=>"Небезопасная конфигурация",Error::Limit=>"Превышен лимит",
            Error::Missing=>"Нет данных",Error::Access=>"Нет доступа",Error::Platform=>"Платформа не поддерживается",
            Error::Io=>"Сбой ввода-вывода / ядра",Error::Conflict=>"Конфликт состояния",
            Error::Recovery=>"Восстановление не подтверждено",
        };
        parts.push(format!("{label} ({e:?})"));
    }
    if let Some(o)=d.observation {
        let label=match o {
            Observation::Ready=>"Перехват подтверждён",
            Observation::AdapterMissing=>"Адаптер TUN не обнаружен",
            Observation::Identity=>"Идентификатор адаптера не подтверждён",
            Observation::IdentityPreviousAlias=>"Совпадение имени с предыдущим адаптером",
            Observation::IdentityPreviousLuid=>"Совпадение LUID с предыдущим адаптером",
            Observation::IdentityPreviousGuid=>"Совпадение GUID с предыдущим адаптером",
            Observation::IdentityPreviousIndex=>"Совпадение индекса с предыдущим адаптером",
            Observation::IdentityAddress=>"Адрес адаптера не подтверждён",
            Observation::Ipv4Capture=>"Перехват IPv4 не подтверждён",
            Observation::Ipv6Capture=>"Перехват IPv6 не подтверждён",
            Observation::Dns=>"DNS не подтверждён",
            Observation::ForeignConflict=>"Конфликт другого интерфейса",
            Observation::NewWarning=>"Новое сетевое предупреждение",
            Observation::PhysicalChanged=>"Изменилась физическая сеть",
            Observation::Forwarding=>"Обнаружена пересылка пакетов",
            Observation::NotRestored=>"Исходная сеть не подтверждена",
        };
        parts.push(format!("{label} ({o:?})"));
    }
    if let Some(stage)=d.prepare_stage {
        use smartroute_native::tun::PrepareStage::*;
        let label=match stage {
            Snapshot=>"Снимок сети Windows",Configuration=>"Валидация настроек",WindowsBlockers=>"Блокирующие условия Windows",
            PhysicalAdapter=>"Физический адаптер",EligibleNodes=>"Нет допустимых узлов",RoutePlan=>"План маршрутизации",
        };
        parts.push(format!("Подготовка: {label} ({stage:?})"));
    }
    if let Some(r)=d.route_review.as_ref(){parts.push(format!("Допущено узлов: {}, Xray: {}, непроверено групп: {}, заблокировано: {}",r.eligible_nodes,r.xray_resolved,r.unverified_groups,r.blocked_groups));}
    if let Some(ms)=d.elapsed_ms {parts.push(format!("Операция: {ms} мс"));}
    if let Some(ms)=d.capture_ms {parts.push(format!("Ожидание TUN: {ms} мс"));}
    if let Some(ok)=d.rollback_confirmed {parts.push(if ok {"Восстановление сети подтверждено".into()} else {"Восстановление сети НЕ подтверждено".into()});}
    if let Some(stage)=d.original_stage {parts.push(format!("Первичный этап: {stage:?}"));}
    if let Some(error)=d.original_error {parts.push(format!("Первичная ошибка: {error:?}"));}
    if let Some(recover)=d.recovery_scheduled {parts.push(if recover {"Запланировано восстановление".into()} else {"Автовосстановление не запланировано".into()});}
    if let Some(r)=d.readiness.as_ref() {
        fn reason(r: &Reason) -> &'static str {
            match r {
                Reason::Admin=>"права администратора",Reason::SystemProxy=>"системный прокси",
                Reason::DefaultRoute=>"маршрут по умолчанию",Reason::SplitRoute=>"split-маршрут",
                Reason::Forwarding=>"пересылка пакетов",Reason::WeakHost=>"WeakHost",
                Reason::UnknownIdentity=>"идентичность интерфейса",Reason::PublicRoute=>"нелокальный маршрут",
                Reason::AdapterDns=>"DNS адаптера",Reason::AdapterUnknown=>"неизвестный адаптер",
                Reason::LocalDns=>"локальный DNS",Reason::OtherVpn=>"сторонний VPN-процесс",Reason::Ipv6Egress=>"IPv6-выход",
            }
        }
        if !r.blockers.is_empty(){parts.push(format!("Препятствия: {}",r.blockers.iter().map(reason).collect::<Vec<_>>().join(", ")));}
        if !r.warnings.is_empty(){parts.push(format!("Предупреждения: {}",r.warnings.iter().map(reason).collect::<Vec<_>>().join(", ")));}
        if r.blockers.is_empty() && r.warnings.is_empty(){parts.push("Нет сетевых препятствий".into());}
        if !r.network {parts.push("Сетевая конфигурация не подтверждена".into());}
        if r.ipv4_only {parts.push("IPv4-only".into());}
    }
    parts.join(" · ")
}
fn journal_action(entry: &smartroute_native::history::Entry, state: &State) -> String {
    let base = match entry.action.as_str() {
        "core_install" => "Установка сетевого ядра",
        "isolated_start" => "Запуск ядра без TUN",
        "tun_prepare" => "Подготовка системного подключения",
        "tun_start" => "Включение TUN",
        "tun_start_preflight" => "TUN: проверка готовности",
        "tun_start_recovery_marker" => "TUN: проверка восстановления",
        "tun_start_compile" => "TUN: создание конфигурации",
        "tun_start_core_bootstrap" => "TUN: запуск ядра",
        "tun_start_post_bootstrap" => "TUN: проверка адаптеров",
        "tun_start_route_selection" => "TUN: проверка маршрутов",
        "tun_start_enable" => "TUN: включение адаптера",
        "tun_start_capture" => "TUN: проверка перехвата трафика",
        "tun_start_rollback" => "TUN: откат сети",
        "tun_stop_observation" => "TUN: изменение сети",
        "stop" => "Остановка / восстановление сети",
        "route_select" => "Выбор маршрута",
        "auto_switch" => "Автоматическая смена маршрута",
        "probe" => "Проверка сервиса",
        "node_probe" => "Проверка узла",
        "chatgpt_region_probe" => "ChatGPT: проверка региона",
        "anthropic_api_probe" => "Claude API: проверка без ключа",
        "gemini_api_probe" => "Gemini API: проверка без ключа",
        "subscription_fetch" => "Загрузка подписки",
        "network_recovery" => "Восстановление подключения",
        "windows_snapshot" => "Проверка сети Windows",
        "history_import" => "Импорт истории",
        "updater" => "Проверка / установка обновления",
        _ => "Системное событие",
    };
    if let Some(d)=entry.diagnostic.as_ref() {
        return format!("{base} · {}", diagnostic_label(d));
    }
    let Some(ctx)=entry.context.as_ref() else {
        return if entry.action=="probe" { "Проверка (старый журнал: сервис не сохранён)".into() } else { base.into() };
    };
    let group = state::presets().iter().find(|p|p.0==ctx.group).map(|p|p.1.as_str()).unwrap_or("Сервис");
    let route = match ctx.node.as_str() {
        "DIRECT" => "DIRECT".to_owned(),
        "REJECT" => "REJECT".to_owned(),
        id => state.all_nodes().into_iter().find(|n|n.id==id)
            .map(|n| n.label.chars().filter(|c|!c.is_control()).take(80).collect::<String>())
            .filter(|s|!s.is_empty()).unwrap_or_else(||"VPN-узел (нет в подписке)".into()),
    };
    let mut desc = if entry.action=="node_probe" { format!("{base}: {route}") }
        else if matches!(entry.action.as_str(),"anthropic_api_probe"|"gemini_api_probe"|"chatgpt_region_probe") { format!("{base} · {route}") }
        else { format!("{base}: {group} · {route}") };
    if let Some(p)=ctx.probe.as_ref() { desc.push_str(" · ");desc.push_str(&worker::probe_detail(p)); }
    desc
}
fn set_probe_result(row: &mut GroupRow, result: &str) {
    row.result = txt(result);
    row.result_kind = probe_kind(result);
    row.compact_result = txt(compact_probe(result));
    let country = exit_country(result);
    row.country_code = txt(country);
    let (x,y,w,h) = flag_cell(country);
    row.flag_x = x;
    row.flag_y = y;
    row.flag_width = w;
    row.flag_height = h;
}
#[cfg(test)]
mod service_card_tests {
    use super::*;
    #[test]
    fn gemini_connector_only_and_api_auth_are_amber_not_offline() {
        let no_http="TCP/TLS подтверждены; HTTP-ответ не получен · TCP+TLS 450 мс · Gemini Web\nAPI (без ключа, не генерация): Требуется API-ключ · HTTP 403";
        assert_eq!(probe_kind(no_http),4);
        assert_eq!(compact_probe(no_http),"TLS 450 мс · нет HTTP");
        assert_eq!(probe_kind("Требуется API-ключ · HTTP 403"),4);
        assert_eq!(compact_probe("Требуется API-ключ · HTTP 403"),"403 · API-ключ");
    }
    #[test]
    fn cards_show_only_confirmed_exit_country() {
        let ok = "Ответ соответствует ожидаемому · HTTP 200 · 142 мс · 17:20:30\nВыход: FI";
        assert_eq!(compact_probe(ok), "HTTPS 142 мс");
        assert_eq!(compact_probe("Ответ соответствует ожидаемому · HTTP 200 · TCP+TLS 61 мс · HTTPS 329 мс · 18:36:40"), "TLS 61 · HTTPS 329 мс");
        assert_eq!(exit_country(ok), "FI");
        assert_eq!(flag_cell("FI"), (176,99,16,11));
        assert_eq!(flag_cell("CH"), (208,143,11,11));
        assert_eq!(exit_country("Ответ соответствует ожидаемому · HTTP 204 · 9 мс"), "—");
        assert_eq!(exit_country("HTTP 403\nВыход: —"), "—");
        assert_eq!(exit_country("HTTP 403\nВыход: US IP address"), "—");
        assert_eq!(exit_country("HTTP 403\nВыход: zz"), "—");
        assert_eq!(exit_country("HTTP 403\nВыход: ZZ"), "—");
        assert_eq!(flag_cell("—"), (0,0,0,0));
    }
    #[test]
    fn journal_exposes_capture_failure_and_rollback() {
        use smartroute_native::{Error,history::{DiagnosticContext,Entry},windows_network::Observation};
        let entry=Entry{timestamp:"2027-01-01T12:00:00Z".into(),action:"tun_start_capture".into(),outcome:"error".into(),context:None,
            diagnostic:Some(DiagnosticContext{error:Some(Error::Conflict),observation:Some(Observation::Dns),capture_ms:Some(8051),rollback_confirmed:Some(true),..DiagnosticContext::default()})};
        let label=journal_action(&entry,&State::initial());
        assert!(label.contains("DNS не подтверждён") && label.contains("8051") && label.contains("Восстановление сети подтверждено"));
    }
    #[test]
    fn journal_distinguishes_new_context_from_old_generic_events() {
        let mut entry=smartroute_native::history::Entry {timestamp:"2027-01-01T12:00:00Z".into(),action:"probe".into(),outcome:"ok".into(),context:None,diagnostic:None};
        assert!(journal_action(&entry,&State::initial()).contains("сервис не сохранён"));
        entry.context=Some(smartroute_native::history::EventContext {group:"ru".into(),node:"DIRECT".into(),probe:Some(smartroute_native::policy::Probe {status:"ok".into(),reason:Some("expected_http_status".into()),http_code:Some(200),delay:Some(329.),connect_delay:Some(61.)})});
        let label=journal_action(&entry,&State::initial());
        assert!(label.contains("Россия") && label.contains("DIRECT") && label.contains("TCP+TLS 61 мс") && label.contains("HTTPS 329 мс"));
    }
    #[test]
    fn card_status_does_not_conflate_login_with_region() {
        assert_eq!(compact_probe("Требуется авторизация · HTTP 401 · 101 мс\nВыход: PL"), "401 · Вход");
        assert_eq!(compact_probe("Доступ ограничен · HTTP 403 · 93 мс"), "403 · Доступ");
        assert_eq!(compact_probe("Слишком много запросов · HTTP 429"), "429 · Лимит");
        assert_eq!(compact_probe("Региональное ограничение · HTTP 403"), "Регион");
        assert_eq!(compact_probe("Регион? · IP не входит в опубликованный список"), "Регион?");
        assert_eq!(compact_probe("Ответ соответствует ожидаемому: API требует авторизацию · HTTP 401 · 101 мс"), "401 · Вход");
        assert_eq!(compact_probe("Сетевое соединение не подтверждено"), "Нет связи");
    }
}
fn update_probe(ui: &AppWindow, id: &str, result: &str) {
    let model = ui.get_groups();
    for i in 0..model.row_count() {
        if let Some(mut row) = model.row_data(i) {
            if row.id.as_str() == id {
                set_probe_result(&mut row, result);
                model.set_row_data(i, row);
                break;
            }
        }
    }
}
// Measurements belong to the route and policy that were tested, not merely
// to the name of a service. Draft/owner changes invalidate affected cards.
fn invalidate_changed_results(
    results: &mut std::collections::BTreeMap<String, String>,
    previous: &State,
    next: &State,
) {
    results.retain(|id, _| {
        previous.groups.get(id).zip(next.groups.get(id)).is_some_and(|(a,b)| {
            a.mode == b.mode && a.pin == b.pin && a.selected == b.selected
                && a.region == b.region && a.allow_direct == b.allow_direct
                && a.paused == b.paused
        })
    });
}
fn clear_session_results(ui: &AppWindow, runtime: &mut Runtime) {
    runtime.results.clear();
    let nodes = ui.get_nodes();
    for i in 0..nodes.row_count() {
        if let Some(mut row) = nodes.row_data(i) {
            if !row.excluded {
                row.state = txt("Не проверен");
                nodes.set_row_data(i, row);
            }
        }
    }
    render(ui, &runtime.state, &runtime.results);
}
fn sync_rows<T: Clone + 'static>(
    old: ModelRc<T>,
    rows: Vec<T>,
    key: impl Fn(&T) -> SharedString,
    replace: impl FnOnce(ModelRc<T>),
) {
    if old.row_count() == rows.len()
        && rows
            .iter()
            .enumerate()
            .all(|(i, r)| old.row_data(i).is_some_and(|x| key(&x) == key(r)))
    {
        for (i, row) in rows.into_iter().enumerate() {
            old.set_row_data(i, row)
        }
    } else {
        replace(ModelRc::new(VecModel::from(rows)))
    }
}
fn render(ui: &AppWindow, state: &State, results: &std::collections::BTreeMap<String, String>) {
    let s = state.summary();
    ui.set_subscriptions(s.subscriptions as i32);
    let subs = state
        .subs
        .iter()
        .map(|s| SubscriptionRow {
            id: txt(&s.id),
            name: txt(&s.name),
            nodes: s.nodes.len() as i32,
            remote: !s.url.is_empty(),
            auto_refresh: s.auto,
            summary: txt(format!(
                "Принято: {} · Отклонено: {} · Дубликаты: {}",
                s.nodes.len(),
                s.report
                    .get("rejected")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
                s.report
                    .get("duplicates")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0)
            )),
            expiry: txt(s
                .expiry
                .map(|v| format!("Срок: {}", v))
                .unwrap_or_else(|| "Срок не указан".into())),
        })
        .collect::<Vec<_>>();
    sync_rows(ui.get_subs(), subs, |r| r.id.clone(), |m| ui.set_subs(m));
    ui.set_count_nodes(s.nodes as i32);
    ui.set_available_nodes(s.nodes.saturating_sub(s.excluded) as i32);
    ui.set_mihomo(s.mihomo as i32);
    ui.set_xray(s.xray as i32);
    ui.set_count_groups(s.groups as i32);
    let all_nodes = state.all_nodes();
    let existing = ui.get_nodes();
    let existing_node_status: std::collections::BTreeMap<String, SharedString> = (0..existing
        .row_count())
        .filter_map(|i| existing.row_data(i))
        .filter(|r| !r.excluded)
        .map(|r| (r.id.to_string(), r.state))
        .collect();
    let node_rows = all_nodes
        .iter()
        .map(|n| NodeRow {
            id: txt(&n.id),
            name: txt(&n.label),
            protocol: txt(n.protocol()),
            backend: txt(if n.is_xray() { "Xray" } else { "Mihomo" }),
            state: if n.excluded {
                txt("Исключён")
            } else {
                existing_node_status
                    .get(&n.id)
                    .cloned()
                    .unwrap_or_else(|| txt("Не проверен"))
            },
            excluded: n.excluded,
        })
        .collect::<Vec<_>>();
    sync_rows(
        ui.get_nodes(),
        node_rows,
        |r| r.id.clone(),
        |m| ui.set_nodes(m),
    );
    let labels: std::collections::BTreeMap<&str, &str> = all_nodes
        .iter()
        .map(|n| (n.id.as_str(), n.label.as_str()))
        .collect();
    let rows = state::presets()
        .iter()
        .map(|p| {
            let g = &state.groups[&p.0];
            let id = if ui.get_running() || g.pin.is_empty() {
                &g.selected
            } else {
                &g.pin
            };
            let route = if id.is_empty() {
                "Не выбран"
            } else {
                labels.get(id.as_str()).copied().unwrap_or(id)
            };
            let opts = smartroute_native::policy::allowed(g, &all_nodes, &p.0);
            let selected_index = opts.iter().position(|v| v == id).map(|p| p as i32).unwrap_or(-1);
            let labels = opts
                .iter()
                .map(|id| txt(labels.get(id.as_str()).copied().unwrap_or(id)))
                .collect::<Vec<_>>();
            let mut row = GroupRow {
                id: txt(&p.0),
                name: txt(&p.1),
                mode: txt(mode(g.mode)),
                route: txt(route),
                options: ModelRc::new(VecModel::from(labels)),
                selected_index,
                mode_index: modes().iter().position(|v| *v == g.mode).unwrap_or(0) as i32,
                region: txt(&g.region),
                allow_direct: g.allow_direct,
                paused: g.paused,
                ..Default::default()
            };
            set_probe_result(&mut row, results.get(&p.0).map(String::as_str).unwrap_or("Не проверен"));
            row
        })
        .collect::<Vec<_>>();
    sync_rows(
        ui.get_groups(),
        rows,
        |r| r.id.clone(),
        |m| ui.set_groups(m),
    );
}
fn modes() -> &'static [Mode] {
    &[
        Mode::Direct,
        Mode::Vpn,
        Mode::DirectFirst,
        Mode::VpnFirst,
        Mode::Latency,
        Mode::Stable,
        Mode::Fixed,
        Mode::Region,
        Mode::Auto,
        Mode::Block,
    ]
}
fn render_settings(ui: &AppWindow, state: &State) {
    let s = &state.settings;
    ui.set_auto_check(s.auto);
    ui.set_active_secs(s.active as i32);
    ui.set_reserve_secs(s.reserve as i32);
    ui.set_timeout_secs(s.timeout as i32);
    ui.set_cooldown_secs(s.cooldown as i32);
    ui.set_error_limit(s.errors as i32);
    ui.set_success_limit(s.successes as i32);
    ui.set_rules(ModelRc::new(VecModel::from(
        state
            .rules
            .iter()
            .map(|r| RuleRow {
                id: txt(&r.id),
                kind: txt(&r.kind),
                value: txt(&r.value),
                group: txt(&r.group),
            })
            .collect::<Vec<_>>(),
    )));
}
fn save_state(ui: &AppWindow, r: &mut Runtime, candidate: State) {
    match r
        .vault
        .as_ref()
        .ok_or(smartroute_native::Error::Access)
        .and_then(|v| v.save(&candidate))
    {
        Ok(()) => {
            invalidate_changed_results(&mut r.results, &r.state, &candidate);
            r.state = candidate;
            render(ui, &r.state, &r.results);
            render_settings(ui, &r.state);
            ui.set_status(txt("Настройки сохранены"));
        }
        Err(e) => ui.set_status(error(e)),
    }
}
fn app_choices() -> Vec<(String, String)> {
    let mut choices = vec![
        ("inherit".into(), "По общим правилам".into()),
        ("DIRECT".into(), "DIRECT (без VPN)".into()),
    ];
    choices.extend(
        state::presets()
            .into_iter()
            .map(|p| (p.0.clone(), p.1.clone())),
    );
    choices
}
fn render_apps(ui: &AppWindow, r: &Runtime) {
    let choices = app_choices();
    let mut rows = r.inventory.clone();
    for id in r.state.app_routes.keys() {
        if !rows.iter().any(|a| &a.id == id) {
            rows.push(smartroute_native::apps::App {
                id: id.clone(),
                name: "Ранее настроенное приложение".into(),
                path: None,
                source: "saved".into(),
                reason: Some("missing_executable".into()),
            });
        }
    }
    let app_rows = rows
        .iter()
        .map(|a| {
            let chosen = r
                .state
                .app_routes
                .get(&a.id)
                .and_then(|v| v.get("choice"))
                .and_then(|v| v.as_str())
                .unwrap_or("inherit");
            let is_new = r
                .state
                .apps_inventory
                .as_ref()
                .is_some_and(|k| k.new_ids.contains(&a.id));
            AppRow {
                id: txt(&a.id),
                name: txt(&a.name),
                state: txt(if is_new {
                    "Новое приложение"
                } else if a.path.is_none() {
                    "Путь не подтверждён"
                } else {
                    "Путь подтверждён"
                }),
                options: ModelRc::new(VecModel::from(
                    choices.iter().map(|(_, v)| txt(v)).collect::<Vec<_>>(),
                )),
                selected_index: choices.iter().position(|(id, _)| id == chosen).unwrap_or(0) as i32,
                available: a.path.is_some(),
            }
        })
        .collect::<Vec<_>>();
    sync_rows(
        ui.get_apps(),
        app_rows,
        |r| r.id.clone(),
        |m| ui.set_apps(m),
    );
}
fn save_app(ui: &AppWindow, r: &mut Runtime, id: &str, choice: &str, confirm: bool) {
    let app = r
        .inventory
        .iter()
        .find(|a| a.id == id)
        .cloned()
        .or_else(|| {
            if choice == "inherit" && r.state.app_routes.contains_key(id) {
                Some(smartroute_native::apps::App {
                    id: id.into(),
                    name: String::new(),
                    path: None,
                    source: "saved".into(),
                    reason: None,
                })
            } else {
                None
            }
        });
    let Some(app) = app else { return };
    let mut candidate = r.state.clone();
    match smartroute_native::apps::assign(&mut candidate, &app, choice, confirm).and_then(|_| {
        r.vault
            .as_ref()
            .ok_or(smartroute_native::Error::Access)?
            .save(&candidate)
    }) {
        Ok(()) => {
            r.state = candidate;
            ui.set_status(txt(if ui.get_running() {
                "Правило приложения сохранено в черновике; текущая сессия не изменена"
            } else {
                "Правило приложения сохранено"
            }));
        }
        Err(e) => ui.set_status(error(e)),
    }
    render_apps(ui, r);
}
// Offline --ui-smoke visual regression: inspect the actual rendered RGBA
// pixels, not just component properties.  The SVG strokes intentionally use
// distinct colors, so a blank or clipped button is detectable without OCR.
#[derive(Clone, Debug)]
struct IconBounds {
    left: usize,
    top: usize,
    right: usize,
    bottom: usize,
    pixels: usize,
}
fn near_rgb(pixel: &[u8], rgb: [u8; 3], tolerance: u8) -> bool {
    pixel.len() == 4 && pixel[3] >= 220
        && (0..3).all(|ch| pixel[ch].abs_diff(rgb[ch]) <= tolerance)
}
fn icon_bounds(bytes: &[u8], width: usize, color: [u8; 3], scale: f32) -> Vec<IconBounds> {
    let gap = (20.0 * scale).ceil() as usize;
    let mut boxes: Vec<IconBounds> = Vec::new();
    for (i,p) in bytes.chunks_exact(4).enumerate() {
        if !near_rgb(p,color,12) {
            continue;
        }
        let (x,y) = (i % width, i / width);
        if let Some(b) = boxes.iter_mut().find(|b| {
            x >= b.left.saturating_sub(gap) && x <= b.right.saturating_add(gap)
                && y >= b.top.saturating_sub(gap) && y <= b.bottom.saturating_add(gap)
        }) {
            b.left = b.left.min(x);
            b.right = b.right.max(x);
            b.top = b.top.min(y);
            b.bottom = b.bottom.max(y);
            b.pixels += 1;
        } else {
            boxes.push(IconBounds { left:x, right:x, top:y, bottom:y, pixels:1 });
        }
    }
    // Fluent's blue selected navigation/button background may share the
    // refresh stroke's RGB tolerance. Such large regions are not glyphs.
    // Keep only icon-sized clusters; truncated glyphs remain here and
    // still fail the minimum width/height and circular-border assertions.
    let max_side = (22.0 * scale).ceil() as usize;
    boxes.retain(|b| b.pixels >= 5
        && b.right-b.left+1 <= max_side
        && b.bottom-b.top+1 <= max_side);
    boxes.sort_by_key(|b| (b.top,b.left));
    boxes
}
#[cfg(test)]
#[test]
fn icon_color_detector_ignores_large_matching_button_backgrounds() {
    let (w,h)=(100,100);
    let mut rgba=vec![0u8;w*h*4];
    // Simulate the accent-colored primary button and a matching SVG glyph
    // elsewhere. A tiny clipped icon must remain in the result.
    for (x0,y0,x1,y1) in [(0,0,39,29),(65,60,74,70),(65,95,67,97)] {
        for y in y0..=y1 {
            for x in x0..=x1 {
                rgba[(y*w+x)*4..(y*w+x)*4+4].copy_from_slice(&[0x78,0xcb,0xff,255]);
            }
        }
    }
    let b=icon_bounds(&rgba,w,[0x78,0xcb,0xff],1.);
    assert_eq!(b.len(),2);
    assert_eq!((b[0].left,b[0].top,b[0].right,b[0].bottom),(65,60,74,70));
    assert_eq!((b[1].left,b[1].top,b[1].right,b[1].bottom),(65,95,67,97));
}
fn has_round_border(bytes: &[u8], w: usize, h: usize, b: &IconBounds, scale: f32, top: bool) -> bool {
    let cx = ((b.left+b.right)/2) as isize;
    let cy = ((b.top+b.bottom)/2) as isize;
    let half = (6.0*scale).ceil() as isize;
    let near = (10.0*scale).floor() as isize;
    let far = (19.0*scale).ceil() as isize;
    let (a,z) = if top { (cy-far,cy-near) } else { (cy+near,cy+far) };
    (a..=z).any(|y| (cx-half..=cx+half).any(|x| {
        if x < 0 || y < 0 || x >= w as isize || y >= h as isize {
            return false;
        }
        let at = (y as usize*w+x as usize)*4;
        let p=&bytes[at..at+4];
        // Normal enabled border, or the keyboard-focus border.
        near_rgb(p,[0x58,0x76,0x95],42) || near_rgb(p,[0x84,0xe2,0xc1],42)
    }))
}
fn record_icon_snapshot(ui: &AppWindow, label: &str, disabled: bool) {
    let snapshot = ui.window().take_snapshot().expect("software renderer UI screenshot");
    let (w,h) = (snapshot.width() as usize,snapshot.height() as usize);
    let scale = ui.window().scale_factor();
    let data = snapshot.as_bytes();
    assert!(w>0 && h>0 && data.len()==w*h*4);
    let refresh = icon_bounds(data,w,[0x78,0xcb,0xff],scale);
    let route = icon_bounds(data,w,[0xdc,0xc7,0xff],scale);
    // Diagnostic screenshot/report are produced exclusively in offline smoke
    // mode and only when CI provides a destination. They contain demo rows.
    if let Some(dir) = std::env::var_os("SMARTROUTE_UI_SMOKE_DIR") {
        let dir = std::path::PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("test-{label}-bounds.txt")),
            format!("{label} {w}x{h} scale {scale} disabled={disabled}\nrefresh={refresh:?}\nroute={route:?}\n")).unwrap();
        write_smoke_bmp(&dir.join(format!("test-{label}.bmp")),w,h,data).unwrap();
    }
    let assert_row = |boxes: &[IconBounds], name: &str, min_w: f32, min_h: f32| {
        assert!(boxes.len() >= 3, "{label}: {name} legend and first row icons missing: {boxes:?}");
        let legend = &boxes[0];
        let first = &boxes[1];
        // The legend precedes the grid; a missing first row leaves a gap of
        // at least one tile height (80px). Keep that failure distinguishable.
        let delta = first.top.saturating_sub(legend.top) as f32 / scale;
        assert!((8.0..76.0).contains(&delta), "{label}: {name} first icon row is missing: {boxes:?}");
        let first_row: Vec<_> = boxes[1..].iter().filter(|b| b.top.abs_diff(first.top) <= (4.0*scale).ceil() as usize).collect();
        assert!(first_row.len() >= 2, "{label}: {name} first row incomplete: {boxes:?}");
        for b in first_row {
            let bw=(b.right-b.left+1) as f32/scale;
            let bh=(b.bottom-b.top+1) as f32/scale;
            assert!(bw>=min_w && bh>=min_h && bw<=22.0 && bh<=22.0,
                "{label}: {name} glyph clipped ({bw}x{bh}): {b:?}");
            assert!(has_round_border(data,w,h,b,scale,true) && has_round_border(data,w,h,b,scale,false),
                "{label}: {name} circle clipped above or below: {b:?}");
        }
    };
    assert_row(&route,"route",9.0,6.0);
    if disabled {
        // The legend remains saturated, but every disabled test control is
        // dimmed; it must not look like an enabled action.
        assert_eq!(refresh.len(),1,"{label}: disabled refresh icons look enabled: {refresh:?}");
    } else {
        assert_row(&refresh,"refresh",8.0,8.0);
    }
}
fn record_update_snapshot(ui:&AppWindow,label:&str){
    let snapshot=ui.window().take_snapshot().expect("update screenshot");
    let (w,h)=(snapshot.width() as usize,snapshot.height() as usize);
    assert!(w>0&&h>0);
    if let Some(dir)=std::env::var_os("SMARTROUTE_UI_SMOKE_DIR"){
        let path=std::path::PathBuf::from(dir).join(format!("updates-{label}.bmp"));
        write_smoke_bmp(&path,w,h,snapshot.as_bytes()).unwrap();
    }
}
fn write_smoke_bmp(path: &std::path::Path, width: usize, height: usize, rgba: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let stride=(width*3+3)&!3;
    let size=stride*height;
    let mut header=[0u8;54];
    header[0..2].copy_from_slice(b"BM");
    header[2..6].copy_from_slice(&((54+size) as u32).to_le_bytes());
    header[10..14].copy_from_slice(&54u32.to_le_bytes());
    header[14..18].copy_from_slice(&40u32.to_le_bytes());
    header[18..22].copy_from_slice(&(width as i32).to_le_bytes());
    header[22..26].copy_from_slice(&(-(height as i32)).to_le_bytes());
    header[26..28].copy_from_slice(&1u16.to_le_bytes());
    header[28..30].copy_from_slice(&24u16.to_le_bytes());
    header[34..38].copy_from_slice(&(size as u32).to_le_bytes());
    let mut out=std::fs::File::create(path)?;
    out.write_all(&header)?;
    let mut row=vec![0u8;stride];
    for y in 0..height {
        for x in 0..width {
            let i=(y*width+x)*4;
            row[x*3..x*3+3].copy_from_slice(&[rgba[i+2],rgba[i+1],rgba[i]]);
        }
        out.write_all(&row)?;
    }
    Ok(())
}
fn app(
    runtime: Runtime,
    initial_status: &str,
    smoke: bool,
    connection: Option<ipc::ChildConnection>,
) -> Result<(), Box<dyn std::error::Error>> {
    let ui = AppWindow::new()?;
    let runtime = Rc::new(RefCell::new(runtime));
    if let Some(c) = connection.as_ref() {
        ui.set_running(c.hello.running);
        ui.set_busy(c.hello.busy);
        ui.set_tun_active(c.hello.tun);
        ui.set_tun_pending(c.hello.pending);
        ui.set_admin(c.hello.admin);
        ui.set_preview_supported(c.hello.full_update);
    }
    ui.set_status(txt(initial_status));
    ui.set_version_label(txt(ipc::VERSION.to_string()));
    ui.set_ready(runtime.borrow().vault.is_some());
    {
        let r = runtime.borrow();
        render(&ui, &r.state, &r.results);
    }
    {
        let r = runtime.borrow();
        let pref = r.state.native_tun.unwrap_or_default();
        ui.set_quad9(pref.quad9);
        ui.set_hybrid(pref.hybrid);
        ui.set_auto_recover(pref.auto_recover);
        render_settings(&ui, &r.state);
    }
    let r = runtime.clone();
    let weak = ui.as_weak();
    ui.on_save_tun_options(move || {
        if let Some(ui) = weak.upgrade() {
            if ui.get_running() || ui.get_busy() || ui.get_tun_pending() {
                return;
            }
            let mut r = r.borrow_mut();
            let mut candidate = r.state.clone();
            candidate.native_tun = Some(state::TunPreferences {
                quad9: ui.get_quad9(),
                hybrid: ui.get_hybrid(),
                auto_recover: ui.get_auto_recover(),
            });
            save_state(&ui, &mut r, candidate);
        }
    });
    let r = runtime.clone();
    let weak = ui.as_weak();
    ui.on_save_settings(move || {
        if let Some(ui) = weak.upgrade() {
            if ui.get_running() || ui.get_busy() || ui.get_tun_pending() {
                return;
            }
            let mut r = r.borrow_mut();
            let mut candidate = r.state.clone();
            let a = &mut candidate.settings;
            a.auto = ui.get_auto_check();
            a.active = ui.get_active_secs() as u32;
            a.reserve = ui.get_reserve_secs() as u32;
            a.timeout = ui.get_timeout_secs() as u32;
            a.cooldown = ui.get_cooldown_secs() as u32;
            a.errors = ui.get_error_limit() as usize;
            a.successes = ui.get_success_limit() as usize;
            save_state(&ui, &mut r, candidate);
        }
    });
    let r = runtime.clone();
    let weak = ui.as_weak();
    ui.on_edit_group(move |id, index, region, direct, paused| {
        if let Some(ui) = weak.upgrade() {
            if ui.get_running() || ui.get_busy() || ui.get_tun_pending() {
                return;
            }
            let mut r = r.borrow_mut();
            let mut candidate = r.state.clone();
            let Some(mode) = usize::try_from(index)
                .ok()
                .and_then(|i| modes().get(i))
                .copied()
            else {
                return;
            };
            if let Some(g) = candidate.groups.get_mut(id.as_str()) {
                g.mode = mode;
                g.region = region.to_string();
                g.paused = paused;
                g.allow_direct = direct;
                if mode == Mode::Fixed {
                    g.pin = g.selected.clone()
                } else {
                    g.pin.clear()
                }
                let allowed = smartroute_native::policy::allowed(g, &r.state.all_nodes(), &id);
                if !allowed.contains(&g.selected) {
                    g.selected = "REJECT".into();
                    if mode == Mode::Fixed {
                        g.pin = "REJECT".into();
                    }
                }
                save_state(&ui, &mut r, candidate);
            }
        }
    });
    let r = runtime.clone();
    let weak = ui.as_weak();
    ui.on_add_rule(move |kind, value, group, confirm| {
        if let Some(ui) = weak.upgrade() {
            if ui.get_running() || ui.get_busy() || ui.get_tun_pending() {
                return;
            }
            if group == "DIRECT" && !confirm {
                ui.set_status(txt("Подтверди прямое подключение явно"));
                return;
            }
            let mut r = r.borrow_mut();
            let mut candidate = r.state.clone();
            match candidate.add_rule(&kind, &value, &group, 100) {
                Ok(()) => save_state(&ui, &mut r, candidate),
                Err(e) => ui.set_status(error(e)),
            }
        }
    });
    let r = runtime.clone();
    let weak = ui.as_weak();
    ui.on_remove_rule(move |id| {
        if let Some(ui) = weak.upgrade() {
            if ui.get_running() || ui.get_busy() || ui.get_tun_pending() {
                return;
            }
            let mut r = r.borrow_mut();
            let mut candidate = r.state.clone();
            match candidate.remove_rule(&id) {
                Ok(()) => save_state(&ui, &mut r, candidate),
                Err(e) => ui.set_status(error(e)),
            }
        }
    });
    let weak = ui.as_weak();
    let r = runtime.clone();
    ui.on_auto_refresh(move |id, on| {
        if let Some(ui) = weak.upgrade() {
            if ui.get_busy() || ui.get_tun_pending() {
                return;
            }
            let mut r = r.borrow_mut();
            let mut candidate = r.state.clone();
            if let Some(s) = candidate
                .subs
                .iter_mut()
                .find(|s| s.id == id.as_str() && !s.url.is_empty())
            {
                s.auto = on;
                save_state(&ui, &mut r, candidate);
            }
        }
    });
    let r = runtime.clone();
    let weak = ui.as_weak();
    ui.on_preview_import(move |links| {
        if let Some(ui) = weak.upgrade() {
            let mut r = r.borrow_mut();
            r.preview = None;
            r.remote = None;
            ui.set_import_ready(false);
            ui.set_import_partial(false);
            ui.set_accept_partial(false);
            match subscription::parse(&links) {
                Ok(v) => {
                    ui.set_status(txt(format!(
                        "Принято: {}; отклонено: {}; дубликаты: {}",
                        v.report.accepted, v.report.rejected, v.report.duplicates
                    )));
                    ui.set_import_partial(v.report.rejected > 0);
                    if v.report.accepted > 0 {
                        r.preview = Some(links.to_string());
                        ui.set_import_ready(true);
                    }
                }
                Err(e) => ui.set_status(error(e)),
            }
        }
    });
    let r = runtime.clone();
    let weak = ui.as_weak();
    ui.on_save_import(move |name, links| {
        if let Some(ui) = weak.upgrade() {
            let mut r = r.borrow_mut();
            if r.preview.as_deref() != Some(links.as_str())
                && r.remote
                    .as_ref()
                    .is_none_or(|v| v.url != links.as_str().trim())
            {
                ui.set_import_ready(false);
                ui.set_status(txt("Текст изменился. Проверь подписку снова."));
                return;
            }
            let mut candidate = r.state.clone();
            let result = (|| {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| smartroute_native::Error::Invalid)?
                    .as_secs_f64();
                if ui.get_remote_mode() {
                    let remote = r.remote.take().ok_or(smartroute_native::Error::Invalid)?;
                    if remote.url != links.as_str().trim() {
                        return Err(smartroute_native::Error::Conflict);
                    }
                    candidate.add_remote_reviewed(&name, remote, now, ui.get_accept_partial())?;
                } else {
                    let parsed = subscription::parse(&links)?;
                    candidate.add_subscription_reviewed(
                        &name,
                        parsed,
                        now,
                        ui.get_accept_partial(),
                    )?;
                }
                r.vault
                    .as_ref()
                    .ok_or(smartroute_native::Error::Access)?
                    .save(&candidate)
            })();
            match result {
                Ok(()) => {
                    r.state = candidate;
                    r.preview = None;
                    ui.set_import_ready(false);
                    ui.set_links(txt(""));
                    ui.set_status(txt("Подписка сохранена в новом хранилище"));
                    render(&ui, &r.state, &r.results)
                }
                Err(e) => ui.set_status(error(e)),
            }
        }
    });
    let r = runtime.clone();
    let weak = ui.as_weak();
    ui.on_migrate(move |path| {
        if let Some(ui) = weak.upgrade() {
            let mut r = r.borrow_mut();
            let result = (|| {
                if r.state.json()? != State::initial().json()? {
                    return Err(smartroute_native::Error::Conflict);
                }
                let state = smartroute_native::vault::inspect_legacy(Path::new(path.as_str()))?;
                r.vault
                    .as_ref()
                    .ok_or(smartroute_native::Error::Access)?
                    .save(&state)?;
                Ok(state)
            })();
            match result {
                Ok(state) => {
                    r.state = state;
                    ui.set_legacy_path(txt(""));
                    ui.set_status(txt(
                        "Копия старых подписок и правил импортирована; ядра не запускались.",
                    ));
                    render(&ui, &r.state, &r.results)
                }
                Err(e) => ui.set_status(error(e)),
            }
        }
    });
    let weak = ui.as_weak();
    let elevation_client = runtime.borrow().vault.clone();
    ui.on_elevate(move || {
        if let Some(ui) = weak.upgrade() {
            if ui.get_running() || ui.get_busy() || ui.get_tun_pending() {
                return;
            }
            match elevation_client
                .as_ref()
                .ok_or(smartroute_native::Error::Access)
                .and_then(|v| v.send(ipc::Request::Elevation(false)))
            {
                Ok(()) => {
                    ui.set_busy(true);
                }
                Err(e) => ui.set_status(error(e)),
            }
        }
    });
    let retired = Rc::new(std::cell::Cell::new(false));
    let timer = slint::Timer::default();
    let close_client = runtime.borrow().vault.clone();
    if let Some(connection) = connection {
        connection.ready()?;
        ui.show()?;
        connection.shown()?;
        let tx = connection.commands;
        let rx = connection.events;
        let retired_event = retired.clone();
        let weak = ui.as_weak();
        let c = connection.client.clone();
        ui.on_check_update(move || {
            if let Some(ui) = weak.upgrade() {
                if ui.get_update_busy() || ui.get_preview_busy() || ui.get_preview_install_busy() {
                    return;
                }
                // Owner protocol and compatible UI handoff stay unchanged.
                ui.set_update_busy(true);
                ui.set_update_offer(txt(""));
                ui.set_update_notes(txt(""));
                ui.set_update_status(txt("Проверяются официальные метаданные GitHub…"));
                if c.send(ipc::Request::CheckUpdate).is_err() {
                    ui.set_update_busy(false);
                    ui.set_update_status(txt("Не удалось передать запрос владельцу сессии"));
                }
                // Metadata check stays independent from full installation.
                ui.set_preview_confirm(false);
                ui.set_preview_install_status(txt(""));
                ui.set_preview_busy(true);
                ui.set_preview_new(false);
                ui.set_preview_version(txt(""));
                ui.set_preview_release_url(txt(""));
                ui.set_preview_sha(txt(""));
                ui.set_preview_size(txt(""));
                ui.set_preview_status(txt("Проверяется список официальных релизов GitHub…"));
                let preview_weak = ui.as_weak();
                if std::thread::Builder::new().name("sr-preview-check".into()).spawn(move || {
                    let result = smartroute_native::update::discover_preview();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = preview_weak.upgrade() {
                            ui.set_preview_busy(false);
                            match result {
                                Ok(Some(p)) => {
                                    let newer = p.version() > ipc::VERSION;
                                    ui.set_preview_new(newer);
                                    ui.set_preview_version(txt(p.version().to_string()));
                                    ui.set_preview_release_url(txt(p.release_page()));
                                    ui.set_preview_sha(txt(p.sha256()));
                                    ui.set_preview_size(txt(format!("{:.1} МиБ", p.size() as f64 / (1024.0 * 1024.0))));
                                    ui.set_preview_status(txt(if newer {
                                        "Доступен новый полный Rust Preview"
                                    } else {
                                        "Более нового полного Preview относительно интерфейса нет"
                                    }));
                                }
                                Ok(None) => ui.set_preview_status(txt("Подтверждённый полный Rust Preview для этой архитектуры не найден")),
                                Err(_) => ui.set_preview_status(txt("Не удалось проверить официальные метаданные полного Rust Preview")),
                            }
                        }
                    });
                }).is_err() {
                    ui.set_preview_busy(false);
                    ui.set_preview_status(txt("Не удалось запустить проверку полного Rust Preview"));
                }
            }
        });
        let weak = ui.as_weak();
        let c = connection.client.clone();
        ui.on_apply_update(move |version, source| {
            if let Some(ui) = weak.upgrade() {
                use smartroute_native::update::{Mirror, Preference, Source, Version};
                if ui.get_update_busy() || ui.get_preview_busy() {
                    return;
                }
                if let Ok(v) = Version::parse(&version) {
                    let pref = Preference {
                        source: match source {
                            1 => Source::Auto,
                            2 => Source::Mirror,
                            _ => Source::Official,
                        },
                        mirror: Mirror::GhProxyCom,
                    };
                    ui.set_update_busy(true);
                    ui.set_update_status(txt("Проверяется и подготавливается обновление интерфейса…"));
                    if c.send(ipc::Request::ApplyUpdate(v, pref)).is_err() {
                        ui.set_update_busy(false);
                        ui.set_update_status(txt("Не удалось передать запрос установки владельцу сессии"));
                    }
                } else {
                    ui.set_update_status(txt("Некорректная версия совместимого интерфейса"));
                }
            }
        });

        let weak=ui.as_weak();
        let c=connection.client.clone();
        ui.on_install_preview(move||{
            if let Some(ui)=weak.upgrade(){
                if !ui.get_preview_can_install(){return}
                let Ok(version)=smartroute_native::update::Version::parse(&ui.get_preview_version()) else{return};
                let sha=ui.get_preview_sha().to_string();
                if c.send(ipc::Request::ApplyPreview(version,sha)).is_ok(){
                    ui.set_preview_confirm(false);
                    ui.set_preview_install_busy(true);
                    ui.set_preview_install_status(txt("Начата подготовка полного обновления…"));
                    ui.set_ready(false);
                    ui.set_busy(true);
                }else{ui.set_preview_install_status(txt("Владелец сессии недоступен"));}
            }
        });

        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_fetch_subscription(move |url| {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                ui.set_import_ready(false);
                if t.send(Command::FetchSubscription(url.to_string(), None))
                    .is_err()
                {
                    ui.set_busy(false);
                }
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        let r = runtime.clone();
        ui.on_refresh_subscription(move |id| {
            if let Some(ui) = weak.upgrade() {
                if let Some(s) = r.borrow().state.subs.iter().find(|s| s.id == id.as_str()) {
                    ui.set_busy(true);
                    if t.send(Command::FetchSubscription(
                        s.url.clone(),
                        Some(s.id.clone()),
                    ))
                    .is_err()
                    {
                        ui.set_busy(false);
                    }
                }
            }
        });
        let weak = ui.as_weak();
        let r = runtime.clone();
        ui.on_remove_subscription(move |id| {
            if let Some(ui) = weak.upgrade() {
                let mut r = r.borrow_mut();
                let mut candidate = r.state.clone();
                match candidate.remove_subscription(id.as_str()).and_then(|_| {
                    r.vault
                        .as_ref()
                        .ok_or(smartroute_native::Error::Access)?
                        .save(&candidate)
                }) {
                    Ok(()) => {
                        r.state = candidate;
                        render(&ui, &r.state, &r.results);
                        ui.set_status(txt("Подписка удалена из нового хранилища"));
                    }
                    Err(e) => ui.set_status(error(e)),
                }
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_install_core(move |x| {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                ui.set_status(txt("Загрузка официального архива…"));
                if t.send(Command::Install(x)).is_err() {
                    ui.set_busy(false);
                    ui.set_status(txt("Рабочий процесс недоступен"));
                }
            }
        });
        let weak = ui.as_weak();
        let r = runtime.clone();
        let t = tx.clone();
        ui.on_toggle_core(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                let cmd = if ui.get_running() {
                    Command::Stop
                } else {
                    Command::Start(r.borrow().state.clone())
                };
                if t.send(cmd).is_err() {
                    ui.set_busy(false);
                    ui.set_status(txt("Рабочий процесс недоступен"));
                }
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        let r = runtime.clone();
        ui.on_prepare_tun(move || {
            if let Some(ui) = weak.upgrade() {
                {
                    let mut r = r.borrow_mut();
                    let mut candidate = r.state.clone();
                    candidate.native_tun = Some(state::TunPreferences {
                        quad9: ui.get_quad9(),
                        hybrid: ui.get_hybrid(),
                        auto_recover: ui.get_auto_recover(),
                    });
                    if r.vault.as_ref().is_none_or(|v| v.save(&candidate).is_err()) {
                        ui.set_status(txt("Не удалось сохранить параметры TUN"));
                        return;
                    }
                    r.state = candidate;
                }
                if !ui.get_admin() {
                    if ui.get_running() {
                        ui.set_status(txt("Сначала останови изолированное ядро"));
                        return;
                    }
                    match r
                        .borrow()
                        .vault
                        .as_ref()
                        .ok_or(smartroute_native::Error::Access)
                        .and_then(|v| v.send(ipc::Request::Elevation(true)))
                    {
                        Ok(()) => {
                            ui.set_busy(true);
                            ui.set_status(txt("Запрашиваются права администратора"));
                        }
                        Err(e) => ui.set_status(error(e)),
                    }
                    return;
                }
                ui.set_busy(true);
                ui.set_running(false);
                ui.set_tun_active(false);
                ui.set_status(txt("Проверка Windows и защищённых адресов…"));
                if t.send(Command::PrepareTun(
                    r.borrow().state.clone(),
                    ui.get_quad9(),
                    ui.get_hybrid(),
                ))
                .is_err()
                {
                    ui.set_busy(false);
                }
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_confirm_tun(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                ui.set_tun_pending(false);
                ui.set_status(txt("Включение TUN и проверка маршрутов…"));
                if t.send(Command::ConfirmTun).is_err() {
                    ui.set_busy(false);
                }
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_cancel_tun(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_tun_pending(false);
                let _ = t.send(Command::CancelTun);
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_check_windows(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                if t.send(Command::Readiness).is_err() {
                    ui.set_busy(false);
                }
            }
        });
        let weak = ui.as_weak();
        let r = runtime.clone();
        let t = tx.clone();
        ui.on_probe_group(move |g| {
            if let Some(ui) = weak.upgrade() {
                let r = r.borrow();
                if let Some(group) = r.state.groups.get(g.as_str()) {
                    let n = &group.selected;
                    if n.is_empty() || n == "REJECT" {
                        ui.set_status(txt("Сначала выберите маршрут"));
                        return;
                    }
                    ui.set_busy(true);
                    if t.send(Command::Probe(
                        g.to_string(),
                        n.clone(),
                        r.state.settings.timeout,
                    ))
                    .is_err()
                    {
                        ui.set_busy(false);
                    }
                }
            }
        });
        let weak = ui.as_weak();
        let r = runtime.clone();
        let t = tx.clone();
        ui.on_probe_node(move |id| {
            if let Some(ui) = weak.upgrade() {
                if !ui.get_running() || ui.get_busy() {
                    return;
                }
                ui.set_busy(true);
                let timeout = r.borrow().state.settings.timeout;
                if t.send(Command::ProbeNode(id.to_string(), timeout)).is_err() {
                    ui.set_busy(false);
                }
            }
        });
        let weak = ui.as_weak();
        let r = runtime.clone();
        let t = tx.clone();
        ui.on_choose_route(move |g, index| {
            if let Some(ui) = weak.upgrade() {
                let mut r = r.borrow_mut();
                let Some(group) = r.state.groups.get(g.as_str()) else {
                    return;
                };
                let opts =
                    smartroute_native::policy::allowed(group, &r.state.all_nodes(), g.as_str());
                let Some(n) = usize::try_from(index)
                    .ok()
                    .and_then(|i| opts.get(i))
                    .cloned()
                else {
                    return;
                };
                if ui.get_running() {
                    r.results.remove(g.as_str());
                    update_probe(&ui, &g, "Не проверен");
                    ui.set_busy(true);
                    if t.send(Command::Select(g.to_string(), n)).is_err() {
                        ui.set_busy(false);
                    }
                } else {
                    let mut s = r.state.clone();
                    let group = s.groups.get_mut(g.as_str()).unwrap();
                    group.selected = n;
                    if group.mode == Mode::Fixed {
                        group.pin = group.selected.clone();
                    }
                    match r
                        .vault
                        .as_ref()
                        .ok_or(smartroute_native::Error::Access)
                        .and_then(|v| v.save(&s))
                    {
                        Ok(()) => {
                            r.state = s;
                            r.results.remove(g.as_str());
                            ui.set_status(txt("Маршрут сохранён"));
                            render(&ui, &r.state, &r.results)
                        }
                        Err(e) => ui.set_status(error(e)),
                    }
                }
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_scan_apps(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_status(txt("Сканирование приложений…"));
                let _ = t.send(Command::ScanApps);
            }
        });
        let weak = ui.as_weak();
        let r = runtime.clone();
        ui.on_choose_app(move |id, index| {
            if let Some(ui) = weak.upgrade() {
                if ui.get_busy() || ui.get_tun_pending() {
                    return;
                }
                let mut r = r.borrow_mut();
                let choices = app_choices();
                if let Some((choice, _)) = usize::try_from(index).ok().and_then(|i| choices.get(i))
                {
                    if choice == "DIRECT" {
                        r.pending_direct = Some(id.to_string());
                        ui.set_app_confirm(true);
                        ui.set_status(txt(
                            "DIRECT отправит трафик приложения без VPN. Подтверди явно.",
                        ));
                        render_apps(&ui, &r);
                    } else {
                        r.pending_direct = None;
                        ui.set_app_confirm(false);
                        save_app(&ui, &mut r, &id, choice, false);
                    }
                }
            }
        });
        let weak = ui.as_weak();
        let r = runtime.clone();
        ui.on_confirm_app(move |accept| {
            if let Some(ui) = weak.upgrade() {
                let mut r = r.borrow_mut();
                let id = r.pending_direct.take();
                ui.set_app_confirm(false);
                if accept && !ui.get_busy() && !ui.get_tun_pending() {
                    if let Some(id) = id {
                        save_app(&ui, &mut r, &id, "DIRECT", true);
                    }
                } else {
                    render_apps(&ui, &r);
                }
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_history(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                let _ = t.send(Command::History);
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_export_diagnostics(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                let _ = t.send(Command::ExportDiagnostics);
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_import_history(move |path| {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                let _ = t.send(Command::ImportHistory(path.to_string()));
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        ui.on_recover(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                let _ = t.send(Command::Recover);
            }
        });
        let weak = ui.as_weak();
        let t = tx.clone();
        let r = runtime.clone();
        ui.on_check_all(move || {
            if let Some(ui) = weak.upgrade() {
                ui.set_busy(true);
                if t.send(Command::CheckAll(r.borrow().state.clone())).is_err() {
                    ui.set_busy(false);
                    ui.set_status(txt("Владелец сессии недоступен"));
                }
            }
        });
        let _ = tx.send(Command::ScanApps);
        let _ = tx.send(Command::CheckCores);
        let weak = ui.as_weak();
        let r = runtime.clone();
        let rx = std::cell::RefCell::new(rx);
        timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(100),
            move || {
                if let Some(ui) = weak.upgrade() {
                    while let Ok(event) = rx.borrow_mut().try_recv() {
                        if !matches!(
                            &event,
                            Event::Inventory(_)
                                | Event::AutoSelected(..)
                                | Event::BackgroundProbe(..)
                                | Event::UpdateStatus(_)
                                | Event::UpdateOffer(..)
                                | Event::PreviewInstallStatus(..)
                                | Event::FullUpdateReady(..)
                                | Event::StateReplaced(..)
                                | Event::CoreAvailability(..)
                                | Event::ScanStarted
                        ) {
                            ui.set_busy(false);
                        }
                        match event {
                            Event::ScanStarted => ui.set_apps_note(txt("Сканирование…")),
                            Event::CoreAvailability(m, x) => {
                                ui.set_mihomo_installed(m);
                                ui.set_xray_installed(x);
                                ui.set_core_checked(true);
                            }
                            Event::StateReplaced(state, rev, status) => {
                                let mut r = r.borrow_mut();
                                let Runtime { results, state: old_state, .. } = &mut *r;
                                invalidate_changed_results(results, old_state, &state);
                                r.state = state;
                                if let Some(c) = r.vault.as_ref() {
                                    c.adopt(rev);
                                }
                                render(&ui, &r.state, &r.results);
                                render_apps(&ui, &r);
                                if !status.is_empty() {
                                    ui.set_status(txt(status));
                                }
                            }
                            Event::Freeze(n) => {
                                ui.set_ready(false);
                                ui.set_busy(true);
                                if let Some(c) = r.borrow().vault.as_ref() {
                                    let _ = c.send(ipc::Request::Quiesced(n));
                                }
                            }
                            Event::Resume => {
                                ui.set_ready(true);
                                ui.set_busy(false);
                            }
                            Event::Retire => {
                                retired_event.set(true);
                                let _ = slint::quit_event_loop();
                            }
                            Event::OwnerGone => {
                                retired_event.set(true);
                                ui.set_status(txt("Владелец сессии завершился"));
                                let _ = slint::quit_event_loop();
                            }
                            Event::UpdateOffer(version, notes) => {
                                ui.set_update_busy(false);
                                ui.set_update_offer(txt(version));
                                ui.set_update_notes(txt(notes));
                                ui.set_update_status(txt("Новая версия доступна"));
                            }
                            Event::UpdateStatus(s) => {
                                ui.set_update_busy(false);
                                ui.set_update_status(txt(s));
                            }
                            Event::PreviewInstallStatus(busy,s)=>{
                                ui.set_preview_install_busy(busy);
                                ui.set_preview_install_status(txt(&s));
                                ui.set_status(txt(s));
                                ui.set_ready(!busy);
                                ui.set_busy(busy);
                                if !busy{ui.set_preview_confirm(false);}
                            }
                            Event::FullUpdateReady(..)=>(),
                            Event::Done(s) => ui.set_status(txt(s)),
                            Event::Inventory(scan) => {
                                let mut r = r.borrow_mut();
                                let mut candidate = r.state.clone();
                                let merged = candidate
                                    .apps_inventory
                                    .clone()
                                    .unwrap_or_default()
                                    .merge(&scan);
                                if candidate.apps_inventory.as_ref() != Some(&merged)
                                    && scan.supported
                                {
                                    candidate.apps_inventory = Some(merged);
                                    if r.vault.as_ref().is_some_and(|v| v.save(&candidate).is_ok())
                                    {
                                        r.state = candidate;
                                    }
                                }
                                let changed = r.inventory != scan.apps;
                                r.inventory = scan.apps;
                                ui.set_apps_note(txt(if !scan.supported {
                                    "Инвентаризация доступна на Windows"
                                } else if !scan.complete {
                                    "Часть реестра недоступна"
                                } else {
                                    "Сканирование завершено"
                                }));
                                if changed || ui.get_apps().row_count() == 0 {
                                    render_apps(&ui, &r);
                                }
                            }
                            Event::History(rows) => {
                                let r = r.borrow();
                                ui.set_entries(ModelRc::new(VecModel::from(
                                    rows.iter()
                                        .map(|v| EventRow {
                                            timestamp: txt(smartroute_native::history::event_local_time(&v.timestamp)),
                                            action: txt(journal_action(v, &r.state)),
                                            outcome: txt(&v.outcome),
                                        })
                                        .collect::<Vec<_>>(),
                                )));
                                ui.set_status(txt("Журнал загружен"));
                            }
                            Event::Diagnostic(path) => {
                                ui.set_report_path(txt(&path));
                                ui.set_status(txt("Диагностический отчёт сохранён"));
                            }
                            Event::AutoSelected(g, _n, reason) => {
                                r.borrow_mut().results.remove(&g);
                                update_probe(&ui, &g, "Не проверен");
                                ui.set_status(txt(format!(
                                    "Автоматически переключён {g}: {reason}"
                                )));
                            }
                            Event::BackgroundProbe(g, s) => {
                                let mut r = r.borrow_mut();
                                update_probe(&ui, &g, &s);
                                r.results.insert(g, s);
                            }
                            Event::Fetched(remote, id) => {
                                let mut r = r.borrow_mut();
                                if let Some(id) = id {
                                    let mut candidate = r.state.clone();
                                    let now = SystemTime::now()
                                        .duration_since(UNIX_EPOCH)
                                        .map(|d| d.as_secs_f64())
                                        .unwrap_or(0.);
                                    match candidate.refresh_remote(&id, remote, now).and_then(
                                        |_| {
                                            r.vault
                                                .as_ref()
                                                .ok_or(smartroute_native::Error::Access)?
                                                .save(&candidate)
                                        },
                                    ) {
                                        Ok(()) => {
                                            r.state = candidate;
                                            render(&ui, &r.state, &r.results);
                                            ui.set_status(txt("Подписка обновлена"));
                                        }
                                        Err(e) => ui.set_status(error(e)),
                                    }
                                } else {
                                    let report = &remote.import.report;
                                    ui.set_status(txt(format!(
                                        "Принято: {}; отклонено: {}; дубликаты: {}",
                                        report.accepted, report.rejected, report.duplicates
                                    )));
                                    ui.set_import_partial(report.rejected > 0);
                                    ui.set_accept_partial(false);
                                    ui.set_import_ready(
                                        report.accepted > 0
                                            && ui.get_links().as_str().trim() == remote.url,
                                    );
                                    r.preview = None;
                                    r.remote = Some(remote);
                                }
                            }
                            Event::Running(running, s) => {
                                ui.set_running(running);
                                clear_session_results(&ui, &mut r.borrow_mut());
                                ui.set_status(txt(s));
                            }
                            Event::Stopped => {
                                ui.set_running(false);
                                ui.set_tun_active(false);
                                clear_session_results(&ui, &mut r.borrow_mut());
                                ui.set_status(txt("Собственные ядра остановлены"));
                            }
                            Event::TunPrepared(s) => {
                                ui.set_running(false);
                                ui.set_tun_pending(true);
                                ui.set_readiness(txt(s));
                                ui.set_status(txt("Требуется подтверждение маршрутов"));
                            }
                            Event::TunCancelled => {
                                ui.set_tun_pending(false);
                                ui.set_status(txt("Запуск TUN отменён"));
                            }
                            Event::TunRunning(s, _routes) => {
                                ui.set_running(true);
                                ui.set_tun_active(true);
                                ui.set_tun_pending(false);
                                clear_session_results(&ui, &mut r.borrow_mut());
                                ui.set_status(txt(s));
                            }
                            Event::TunStopped(s) => {
                                ui.set_running(false);
                                ui.set_tun_active(false);
                                ui.set_tun_pending(false);
                                clear_session_results(&ui, &mut r.borrow_mut());
                                ui.set_status(txt(s));
                            }
                            Event::Readiness(s) => {
                                ui.set_readiness(txt(s));
                                ui.set_status(txt("Проверка Windows выполнена"));
                            }
                            Event::Failed(e) => {
                                // Restore the selection displayed in case a hot switch was rejected.
                                let r = r.borrow();
                                render(&ui, &r.state, &r.results);
                                ui.set_status(error(e));
                            }
                            Event::NodeProbe(id, result) => {
                                let model = ui.get_nodes();
                                for i in 0..model.row_count() {
                                    if let Some(mut row) = model.row_data(i) {
                                        if row.id.as_str() == id {
                                            row.state = txt(&result);
                                            model.set_row_data(i, row);
                                            break;
                                        }
                                    }
                                }
                            }
                            Event::Probe(g, s) => {
                                let mut r = r.borrow_mut();
                                update_probe(&ui, &g, &s);
                                r.results.insert(g, s);
                            }
                            Event::Selected(g, _n) => {
                                let mut r = r.borrow_mut();
                                r.results.remove(&g);
                                ui.set_status(txt("Маршрут переключён ядром"));
                                update_probe(&ui, &g, "Не проверен")
                            }
                        }
                    }
                }
            },
        );
    }
    let smoke_timer = slint::Timer::default();
    if smoke {
        // A panic inside a native GUI callback otherwise risks opening an
        // invisible Windows error dialog in CI. This process is offline-only;
        // record the exact assertion and terminate, rather than hanging.
        std::panic::set_hook(Box::new(|info| {
            if let Some(dir)=std::env::var_os("SMARTROUTE_UI_SMOKE_DIR") {
                let dir=std::path::PathBuf::from(dir);
                let _=std::fs::create_dir_all(&dir);
                let _=std::fs::write(dir.join("smoke-failure.txt"),format!("{info}\n"));
            }
            eprintln!("UI smoke failed: {info}");
            std::process::exit(1);
        }));
        // Offline UI-only fixtures: render all pages at the reported narrow
        // width, then exercise the wider, two-column service test layout.
        ui.window().set_size(slint::LogicalSize::new(694.0, 556.0));
        ui.set_ready(true);
        ui.set_running(true);
        ui.set_tun_active(true);
        ui.set_readiness(txt("Проверка Windows: активные маршруты и DNS. Предупреждение: очень длинное имя виртуального интерфейса для проверки переноса строки. Необходимо показать весь текст, без горизонтального прокручивания.\nОбнаружены локальные адаптеры."));
        ui.set_nodes(ModelRc::new(VecModel::from(vec![NodeRow {
            id: txt("smoke-node"),
            name: txt("Тестовый сервер · длинное название для проверки узкого окна · IPv4-only"),
            protocol: txt("vless"),
            backend: txt("Xray"),
            state: txt("Ответ соответствует ожидаемому · HTTP 204 · 142 мс"),
            excluded: false,
        }])));
        ui.set_apps(ModelRc::new(VecModel::from((0..12).map(|i| AppRow {
            id: txt(format!("demo-{i}")), name: txt(format!("Приложение {i} с длинным названием")),
            state: txt(if i % 2 == 0 { "Путь подтверждён" } else { "Путь не подтверждён" }),
            options: ModelRc::new(VecModel::from(vec![txt("По общим правилам"),txt("DIRECT"),txt("VPN")])),
            selected_index: 0, available: i % 2 == 0,
        }).collect::<Vec<_>>())));
        ui.set_entries(ModelRc::new(VecModel::from(vec![EventRow {
            timestamp:txt("01.01.2027 18:36:40"), action:txt("Проверка сервиса: Steam · DIRECT · HTTP 200 · TCP+TLS 61 мс · HTTPS 329 мс"), outcome:txt("ok")
        },EventRow { timestamp:txt("01.01.2027 18:36:41"),action:txt("Проверка: Claude Web · региональное ограничение"),outcome:txt("uncertain") },
        EventRow { timestamp:txt("01.01.2027 18:36:42"), action:txt("TUN не запущен · диагностическая запись\nЭтап: проверка маршрутов\nОшибка: конфликт сетевой конфигурации\nНаблюдение: маршрут по умолчанию не подтверждён; проверены адаптер, DNS и состояние пересылки пакетов\nВосстановление исходной сети: подтверждено"),outcome:txt("error") }])));
        let group_model = ui.get_groups();
        for i in 0..group_model.row_count() {
            if let Some(mut row) = group_model.row_data(i) {
                row.route = txt("Синтетический тестовый маршрут · очень длинное название");
                row.options = ModelRc::new(VecModel::from(vec![row.route.clone(), txt("DIRECT")]));
                row.selected_index = 0;
                let label = match i % 5 {
                    0 => "Ответ соответствует ожидаемому · HTTP 200 · TCP+TLS 61 мс · HTTPS 329 мс · 17:20:30\nВыход: FI",
                    1 => "Требуется авторизация · HTTP 401 · 101 мс\nВыход: PL",
                    2 => "Доступ ограничен · HTTP 403 · 93 мс\nВыход: CH",
                    3 => "TCP/TLS подтверждены; HTTP-ответ не получен · TCP+TLS 450 мс · Gemini Web\nAPI (без ключа, не генерация): Требуется API-ключ · HTTP 403\nВыход: FI",
                    _ => "Региональное ограничение · HTTP 403 · 88 мс\nВыход: —",
                };
                set_probe_result(&mut row, label);
                group_model.set_row_data(i, row);
            }
        }
        let weak = ui.as_weak();
        let step = std::cell::Cell::new(0);
        smoke_timer.start(slint::TimerMode::Repeated, Duration::from_millis(90), move || {
            if let Some(ui) = weak.upgrade() {
                let i = step.get();
                step.set(i+1);
                match i {
                    0..=8 => ui.set_page(i),
                    9 => { record_icon_snapshot(&ui,"narrow",false); ui.set_page(8); ui.set_test_detail_index(0); }
                    10 => { ui.set_test_detail_index(-1); ui.set_test_view(1); }
                    11 => { ui.set_test_view(2); }
                    12 => { assert_eq!(ui.get_test_columns(), 1); ui.set_page(5); ui.set_apps_view(1); }
                    13 => { ui.set_apps_view(2); }
                    14 => { assert_eq!(ui.get_app_columns(), 1); ui.set_page(8); assert_eq!(ui.get_test_view(),2); ui.set_test_view(0); }
                    15 => { ui.window().set_size(slint::LogicalSize::new(1120.0, 760.0)); }
                    16 => { ui.set_test_view(1); }
                    17 => { ui.window().set_size(slint::LogicalSize::new(2048.0, 1110.0)); ui.set_test_view(0); }
                    18 => { record_icon_snapshot(&ui,"wide",false); ui.set_test_detail_index(0); }
                    19 => { ui.set_test_detail_index(-1); ui.set_page(5); assert_eq!(ui.get_apps_view(),2); ui.set_apps_view(0); }
                    20 => { ui.set_apps_view(1); }
                    21 => { ui.set_page(6); }
                    22 => { ui.set_page(7); }
                    23 => {
                        ui.set_settings_section(1);
                        ui.set_update_source(1);
                        ui.set_update_offer(txt("0.3.9"));
                        ui.set_update_status(txt("Новая версия доступна"));
                        ui.set_update_notes(txt("Синтетическое примечание об обновлении интерфейса.\nДлительное описание для проверки переноса строки."));
                        ui.set_preview_version(txt("0.4.0"));
                        ui.set_preview_new(true);
                        ui.set_preview_status(txt("Доступен новый полный Rust Preview"));
                        ui.set_preview_release_url(txt("https://github.com/FaceLime/SmartRoute/releases/tag/v0.4.0-rust-preview"));
                        ui.set_preview_sha(txt("a".repeat(64)));
                        ui.set_preview_size(txt("12.0 МиБ"));
                        ui.set_preview_supported(true);
                        ui.set_preview_confirm(true);
                        assert!(!ui.get_preview_can_install()); // Active TUN and running core
                    }
                    24 => {
                        ui.window().set_size(slint::LogicalSize::new(694.0,556.0));
                        ui.set_running(false);
                        ui.set_tun_active(false);
                        assert!(ui.get_preview_can_install());
                        ui.set_admin(true);
                        assert!(!ui.get_preview_can_install());
                        ui.set_admin(false);
                        ui.set_preview_confirm(false);
                        assert!(!ui.get_preview_can_install());
                        ui.set_preview_confirm(true);
                        ui.set_tun_pending(true);
                        assert!(!ui.get_preview_can_install());
                        ui.set_tun_pending(false);
                        ui.set_preview_supported(false);
                        assert!(!ui.get_preview_can_install());
                        ui.set_preview_supported(true);
                        ui.set_preview_install_busy(true);
                        assert!(!ui.get_preview_can_install());
                        ui.set_preview_install_busy(false);
                        ui.set_update_busy(true);
                        ui.set_preview_busy(true);
                    }
                    25 => {
                        ui.set_update_busy(false);
                        ui.set_preview_busy(false);
                        ui.set_preview_confirm(false);
                        ui.set_update_offer(txt(""));
                        ui.set_update_notes(txt(""));
                        ui.set_update_status(txt("Совместимого нового Rust-интерфейса нет"));
                        ui.set_preview_new(false);
                        ui.set_preview_version(txt(""));
                        ui.set_preview_release_url(txt(""));
                        ui.set_preview_sha(txt(""));
                        ui.set_preview_size(txt(""));
                        ui.set_preview_status(txt("Не удалось проверить официальные метаданные полного Rust Preview"));
                    }
                    26 => {
                        ui.set_page(1);
                        ui.set_remote_mode(true);
                        ui.set_links(txt("https://example.invalid/subscription"));
                    }
                    27 => {
                        ui.set_remote_mode(false);
                        ui.set_links(txt("vless://…\nss://…\nhy2://…"));
                        ui.set_import_expanded(true);
                    }
                    28 => {
                        ui.set_import_expanded(false);
                        assert_eq!(ui.get_links().as_str(), "vless://…\nss://…\nhy2://…");
                        ui.set_page(7);
                        assert_eq!(ui.get_settings_section(), 1);
                        assert_eq!(ui.get_update_source(), 1);
                    }
                    29 => { ui.set_page(6); }
                    30 => { ui.set_page(8); ui.set_test_view(0); ui.set_busy(true); }
                    31 => { record_icon_snapshot(&ui,"disabled",true); ui.set_busy(false); }
                    32 => {
                        ui.set_page(7);ui.set_settings_section(1);
                        ui.set_preview_new(true);ui.set_preview_version(txt("0.4.0"));ui.set_preview_supported(true);ui.set_preview_confirm(true);
                        ui.set_preview_status(txt("Доступен новый полный Rust Preview"));ui.set_preview_release_url(txt("https://github.com/FaceLime/SmartRoute/releases/tag/v0.4.0-rust-preview"));
                        ui.set_preview_sha(txt("a".repeat(64)));ui.set_preview_size(txt("12.0 МиБ"));
                        ui.window().set_size(slint::LogicalSize::new(2048.0,1110.0));
                        assert!(ui.get_preview_can_install());
                    }
                    33 => { record_update_snapshot(&ui,"wide");ui.window().set_size(slint::LogicalSize::new(694.0,556.0)); }
                    34 => { record_update_snapshot(&ui,"narrow");assert!(ui.get_preview_can_install());ui.set_preview_install_busy(true);ui.set_preview_install_status(txt("Проверяется полный пакет…")); }
                    35 => {assert!(!ui.get_preview_can_install());record_update_snapshot(&ui,"busy");}
                    _ => { let _ = slint::quit_event_loop(); }
                }
            }
        });
    }
    ui.run()?;
    if !retired.get() {
        if let Some(c) = close_client {
            let _ = c.send(ipc::Request::Close);
        }
    }
    Ok(())
}
fn runtime(state: State, vault: Option<ipc::Client>) -> Runtime {
    Runtime {
        state,
        vault,
        preview: None,
        results: Default::default(),
        remote: None,
        inventory: vec![],
        pending_direct: None,
    }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args == ["--ui-smoke"] {
        return app(runtime(State::initial(), None), "Проверка окна", true, None);
    }
    let exe = std::env::current_exe()?;
    if args == ["--full-update-helper"] || args==["--full-update-smoke-helper"] {return full_update::helper(&exe,args==["--full-update-smoke-helper"]).map_err(Into::into);}
    if args.len()==3 && args[0]=="--full-update-health" {
        return full_update::health_entry(&exe,args[1].to_str().ok_or("Invalid version")?,args[2].to_str().ok_or("Invalid nonce")?).map_err(Into::into);
    }
    if args == ["--full-update-smoke-hold"] {return full_update::smoke_hold(&exe).map_err(Into::into);}
    if args == ["--full-update-smoke"] {return full_update::smoke(&exe).map_err(Into::into);}
    if args == ["--owner-smoke"] {
        return owner::smoke(&exe, false).map_err(Into::into);
    }
    if args == ["--owner-tun-smoke"] {
        return owner::smoke(&exe, true).map_err(Into::into);
    }
    if args == ["--owned-peer-test"] {
        let c = ipc::ChildConnection::connect()?;
        c.ready()?;
        c.shown()?;
        loop {
            match c.events.recv_timeout(Duration::from_secs(30)) {
                Ok(Event::Retire | Event::OwnerGone) | Err(_) => return Ok(()),
                Ok(Event::Freeze(n)) => {
                    c.client.send(ipc::Request::Quiesced(n))?;
                }
                _ => (),
            }
        }
    }
    if args == ["--owned-ui"] {
        let connection = ipc::ChildConnection::connect()?;
        return app(
            runtime(
                connection.hello.state.clone(),
                Some(connection.client.clone()),
            ),
            &connection.hello.status.clone(),
            false,
            Some(connection),
        );
    }
    let data = exe
        .parent()
        .ok_or("Missing application directory")?
        .join("data");
    let full_restart=args.len()==3 && (args[0]=="--full-update-restart" || args[0]=="--full-update-smoke-restart");
    let mut startup_ack=None;
    let mut startup_status=None;
    if full_restart {
        let nonce=args[1].to_str().ok_or("Invalid nonce")?;
        let status=args[2].to_str().ok_or("Invalid status")?;
        let smoke=args[0]=="--full-update-smoke-restart";
        if !full_update::valid_restart(nonce,status)||(smoke&&!full_update::smoke_root(exe.parent().ok_or("Missing root")?)){return Err("Invalid update restart".into())}
        startup_ack=Some((nonce,smoke));
        startup_status=Some(if status=="rollback"{"Обновление не прошло проверку; предыдущая версия восстановлена"}else{"Полное обновление установлено. TUN выключен"});
    }
    let auto_connect =
        args.len() == 3 && args[0] == "--elevated-user" && args[2] == "--connect-tun";
    let restart = (args.len() == 2 && args[0] == "--elevated-user") || auto_connect;
    if !args.is_empty() && !restart && !full_restart {
        return Err("Unsupported invocation".into());
    }
    if restart
        && args[1]
            .to_str()
            .is_none_or(|sid| smartroute_native::elevation::verify_elevated_user(sid).is_err())
    {
        return app(
            runtime(State::initial(), None),
            "Повышение прав отклонено: должна быть та же учётная запись Windows",
            false,
            None,
        );
    }
    if args.is_empty(){smartroute_native::update::full::cleanup_completed(exe.parent().ok_or("Missing root")?);}
    let mut opened = Vault::open(&data);
    if restart {
        let start = std::time::Instant::now();
        while matches!(opened, Err(smartroute_native::Error::Conflict))
            && start.elapsed() < Duration::from_secs(8)
        {
            std::thread::sleep(Duration::from_millis(150));
            opened = Vault::open(&data);
        }
    }
    match opened {
        Ok(v) => match v.load() {
            Ok(state) => owner::run(
                exe,
                data,
                v,
                state,
                if auto_connect {
                    "Проверка TUN после повышения прав".into()
                } else {
                    startup_status.unwrap_or("Локальные данные загружены").into()
                },
                auto_connect,
                startup_ack,
            )
            .map_err(Into::into),
            Err(e) if full_restart=>Err(e.into()),
            Err(e) => app(runtime(State::initial(), None), &error(e), false, None),
        },
        Err(e) if full_restart=>Err(e.into()),
        Err(e) => app(runtime(State::initial(), None), &error(e), false, None),
    }
}

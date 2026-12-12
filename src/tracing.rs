use crate::*;
use ferrisetw::{
    UserTrace,
    parser::{Parser, Pointer},
    provider::Provider,
};
use std::{
    net::IpAddr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
};
pub static SELECTED: AtomicU32 = AtomicU32::new(0);
pub static DROPPED: AtomicU64 = AtomicU64::new(0);

pub fn start(tx: mpsc::SyncSender<Entry>) -> Result<UserTrace, String> {
    let mut trace = UserTrace::new().named(format!("TraceDesk-{}", std::process::id()));
    for (kind, guid, flags) in [
        ("DNS", "1c95126e-7eea-49a9-a3fe-a378b03ddb4d", 0),
        ("Network", "7dd42a49-5329-4832-8dfd-43d979153a88", 0),
        ("Registry", "70eb4f03-c1de-4f73-a051-33d13d5413bd", 0xff00),
        ("Files", "edd08927-9cc4-4e65-b970-c2560fb5c289", 0x1f90),
    ] {
        let out = tx.clone();
        let mut last_pid = 0;
        let mut paths = HashMap::<usize, String>::new();
        let provider = Provider::by_guid(guid)
            .any(flags)
            .add_callback(move |r, schemas| {
                let mut pid = r.process_id();
                let id = r.event_id();
                if kind == "DNS" && id != 3008 {
                    return;
                }
                let selected = SELECTED.load(Relaxed);
                if matches!(kind, "Registry" | "Files") && (selected == 0 || pid != selected) {
                    return;
                }
                if kind == "Files" && last_pid != selected {
                    paths.clear();
                    last_pid = selected;
                }
                if kind == "Network" && !matches!(id, 12 | 15 | 28 | 31 | 42 | 43 | 58 | 59) {
                    return;
                }
                let Ok(schema) = schemas.event_schema(r) else {
                    return;
                };
                let p = Parser::create(r, &schema);
                let s = |key: &str| p.try_parse::<String>(key).unwrap_or_default();
                let num = |key: &str| p.try_parse::<u32>(key).ok();
                let mut detail = String::new();
                let mut status = None;
                let (op, target) = match kind {
                    "DNS" => {
                        detail = format!(
                            "DNS type: {:?}\nAnswers: {}",
                            num("QueryType"),
                            s("QueryResults")
                        );
                        status = num("QueryStatus");
                        ("DNS query", s("QueryName"))
                    }
                    "Network" => {
                        let Some(owner) = num("PID") else { return };
                        pid = owner;
                        let (op, addr, port) = match id {
                            12 | 28 => ("TCP connect", "daddr", "dport"),
                            15 | 31 => ("TCP accept", "saddr", "sport"),
                            42 | 58 => ("UDP sent", "daddr", "dport"),
                            _ => ("UDP received", "saddr", "sport"),
                        };
                        let (Ok(ip), Ok(port)) =
                            (p.try_parse::<IpAddr>(addr), p.try_parse::<u16>(port))
                        else {
                            return;
                        };
                        detail = format!(
                            "ETW network event {id}\nSize: {} B",
                            num("size").unwrap_or_default()
                        );
                        (
                            op,
                            std::net::SocketAddr::new(ip, u16::from_be(port)).to_string(),
                        )
                    }
                    "Registry" => {
                        let op = match id {
                            1 => "Create key",
                            2 => "Open key",
                            3 => "Delete key",
                            4 => "Query key",
                            5 => "Set value",
                            6 => "Delete value",
                            7 => "Query value",
                            8 => "List keys",
                            _ => return,
                        };
                        let mut path = s("KeyName");
                        if path.is_empty() {
                            path = format!("{}\\{}", s("BaseName"), s("RelativeName"));
                        }
                        let name = s("ValueName");
                        if !name.is_empty() {
                            path.push('\\');
                            path.push_str(&name);
                        }
                        status = num("Status");
                        (op, path)
                    }
                    _ => {
                        let ptr = |name: &str| {
                            p.try_parse::<Pointer>(name).map(|v| *v).unwrap_or_default()
                        };
                        let key = ptr("FileKey");
                        let obj = ptr("FileObject");
                        let op = match id {
                            10 => "File name",
                            11 => {
                                paths.remove(&key);
                                return;
                            }
                            12 => "Open / create",
                            15 => "Read",
                            16 => "Write",
                            26 => "Delete",
                            27 => "Rename",
                            28 => "Link",
                            30 => "New file",
                            _ => return,
                        };
                        let mut path = s("FileName");
                        if path.is_empty() {
                            path = s("FilePath")
                        }
                        if paths.len() > 20000 {
                            paths.clear()
                        }
                        if !path.is_empty() {
                            for k in [key, obj] {
                                if k != 0 {
                                    paths.insert(k, path.clone());
                                }
                            }
                        } else {
                            path = paths
                                .get(&obj)
                                .or_else(|| paths.get(&key))
                                .cloned()
                                .unwrap_or_else(|| format!("Unresolved file 0x{obj:X}"));
                        }
                        if let Some(bytes) = num("IOSize") {
                            detail = format!("{bytes} bytes requested");
                        }
                        (op, path)
                    }
                };
                if pid == std::process::id() || target.is_empty() {
                    return;
                }
                let result = match status {
                    Some(0) => "Success".into(),
                    Some(n) => format!("0x{n:X}"),
                    None => "Observed".into(),
                };
                let mut e = Entry::new(kind, "", pid, op, target, &result);
                let stamp = r.raw_timestamp() / 10000 - 11644473600000;
                if (e.time - stamp).abs() < 86400000 {
                    e.time = stamp
                }
                e.detail = detail;
                if out.try_send(e).is_err() {
                    DROPPED.fetch_add(1, Relaxed);
                }
            })
            .build();
        trace = trace.enable(provider);
    }
    trace.start_and_process().map_err(|err| format!("{err:?}"))
}

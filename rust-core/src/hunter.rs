// ============================================================================
//  HUNTER (Rust Core) — probe TCP nativo de alvos de config VPN publica.
//  A UI JS coleta + parseia (CORS aberto nos CDNs) e manda aqui so os alvos;
//  o Rust faz o que o JS do WebView nao faz: socket TCP cru com RTT real.
// ============================================================================
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Um alvo host:porta.
#[derive(Clone, Debug)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

/// Varre um JSON simples e extrai pares host/port.
/// Aceita: {"targets":[{"host":"a","port":443},...]}
pub fn parse_targets(body: &str) -> Vec<Target> {
    let mut out: Vec<Target> = Vec::new();
    let bytes: Vec<char> = body.chars().collect();
    let mut i = 0usize;

    while i < bytes.len() {
        // procura a chave "host"
        if bytes[i] == '"' && i + 6 <= bytes.len() {
            let rest: String = bytes[i..(i + 6).min(bytes.len())].iter().collect();
            if rest == "\"host\"" {
                if let Some(v) = read_string_value(&bytes, i + 6) {
                    let host = v.trim().to_string();
                    // acha o "port" seguinte, ate 160 chars adiante
                    let mut port: u16 = 0;
                    let limit = (i + 200).min(bytes.len());
                    let mut j = i + 6;
                    while j < limit {
                        if bytes[j] == '"' {
                            let seg: String = bytes[j..(j + 6).min(bytes.len())].iter().collect();
                            if seg == "\"port\"" {
                                if let Some(p) = read_number_value(&bytes, j + 6) {
                                    port = p;
                                }
                                break;
                            }
                        }
                        j += 1;
                    }
                    if !host.is_empty() && port > 0 {
                        out.push(Target { host, port });
                    }
                    i = j.max(i + 6);
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

fn read_string_value(chars: &[char], from: usize) -> Option<String> {
    let mut i = from;
    // pula ate o ':'
    while i < chars.len() && chars[i] != ':' {
        i += 1;
    }
    if i >= chars.len() {
        return None;
    }
    i += 1;
    while i < chars.len() && (chars[i] == ' ' || chars[i] == '\n' || chars[i] == '\r' || chars[i] == '\t') {
        i += 1;
    }
    if i >= chars.len() || chars[i] != '"' {
        return None;
    }
    i += 1;
    let mut s = String::new();
    while i < chars.len() && chars[i] != '"' {
        if chars[i] == '\\' && i + 1 < chars.len() {
            i += 1;
        }
        s.push(chars[i]);
        i += 1;
    }
    Some(s)
}

fn read_number_value(chars: &[char], from: usize) -> Option<u16> {
    let mut i = from;
    while i < chars.len() && chars[i] != ':' {
        i += 1;
    }
    if i >= chars.len() {
        return None;
    }
    i += 1;
    let mut digits = String::new();
    while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == ' ') {
        if chars[i].is_ascii_digit() {
            digits.push(chars[i]);
        }
        i += 1;
    }
    digits.parse::<u16>().ok()
}

/// Probe TCP com RTT e IP resolvido.
pub fn probe(host: &str, port: u16, timeout_ms: u64) -> (bool, u64, String, String) {
    let start = Instant::now();
    let target = format!("{}:{}", host, port);
    if let Ok(addrs) = target.to_socket_addrs() {
        if let Some(addr) = addrs.into_iter().next() {
            let ip = addr.ip().to_string();
            if let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)) {
                let _ = s.shutdown(Shutdown::Both);
                return (true, start.elapsed().as_millis() as u64, ip, String::new());
            }
            return (false, start.elapsed().as_millis() as u64, ip, "REFUSED".to_string());
        }
        return (false, start.elapsed().as_millis() as u64, "-".to_string(), "DNS".to_string());
    }
    (false, start.elapsed().as_millis() as u64, "-".to_string(), "DNS".to_string())
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Roda o pool e devolve JSON: {"ok":true,"results":[{"host","port","alive","ms","ip","err"}]}
pub fn probe_pool_json(targets: &[Target], concurrency: usize, timeout_ms: u64) -> String {
    let n = targets.len();
    if n == 0 {
        return r#"{"ok":true,"results":[]}"#.to_string();
    }

    let cursor = Arc::new(AtomicUsize::new(0));
    // (idx, host, port, alive, ms, ip, err) — o idx mantem a ordem de entrada,
    // senao o pool devolve na ordem de conclusao e o front casa errado.
    let out: Arc<Mutex<Vec<(usize, String, u16, bool, u64, String, String)>>> =
        Arc::new(Mutex::new(Vec::with_capacity(n)));
    let done = Arc::new(AtomicBool::new(false));
    let workers = concurrency.clamp(1, 64).min(n);

    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let cursor = Arc::clone(&cursor);
        let out = Arc::clone(&out);
        let list = targets.to_vec();
        let done = Arc::clone(&done);
        handles.push(thread::spawn(move || {
            loop {
                if done.load(Ordering::Relaxed) {
                    return;
                }
                let idx = cursor.fetch_add(1, Ordering::SeqCst);
                if idx >= list.len() {
                    return;
                }
                let t = &list[idx];
                let (alive, ms, ip, err) = probe(&t.host, t.port, timeout_ms);
                if let Ok(mut g) = out.lock() {
                    g.push((idx, t.host.clone(), t.port, alive, ms, ip, err));
                }
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }

    let items = match out.lock() {
        Ok(mut g) => {
            g.sort_by_key(|r| r.0);
            g
        }
        Err(_) => return r#"{"ok":false,"error":"lock"}"#.to_string(),
    };

    let mut json = String::with_capacity(items.len() * 110 + 24);
    json.push_str(r#"{"ok":true,"results":["#);
    for (i, (_idx, host, port, alive, ms, ip, err)) in items.iter().enumerate() {
        if i > 0 {
            json.push(',');
        }
        json.push_str(&format!(
            r#"{{"host":"{}","port":{},"alive":{},"ms":{},"ip":"{}","err":{}}}"#,
            esc(host),
            port,
            alive,
            ms,
            esc(ip),
            if err.is_empty() {
                "null".to_string()
            } else {
                format!("\"{}\"", esc(err))
            }
        ));
    }
    json.push_str("]}");
    json
}

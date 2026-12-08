//! Wąski JSON: tyle, ile trzeba do rozmowy z nadzorcą.
//!
//! Napis jest ciągiem bajtów, bo nazwy plików na Linuksie nie muszą być poprawnym UTF-8.
//! Bajt spoza UTF-8 wychodzi jako `\udcXX` i tak samo wraca: tak nazwy plików zapisuje
//! Python po stronie nadzorcy.

use std::fmt::Write;

#[derive(Clone, Debug, PartialEq)]
pub enum J {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(Vec<u8>),
    List(Vec<J>),
    Obj(Vec<(String, J)>),
}

const DEPTH: usize = 64;

impl J {
    pub fn get(&self, key: &str) -> &J {
        match self {
            J::Obj(items) => items.iter().find(|(k, _)| k == key).map_or(&J::Null, |(_, v)| v),
            _ => &J::Null,
        }
    }

    pub fn bytes(&self) -> Option<&[u8]> {
        match self {
            J::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn str(&self) -> Option<&str> {
        self.bytes().and_then(|b| std::str::from_utf8(b).ok())
    }

    pub fn int(&self) -> Option<i64> {
        match self {
            J::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn list(&self) -> Option<&[J]> {
        match self {
            J::List(items) => Some(items),
            _ => None,
        }
    }

    /// Obiekt z dopisanym polem.
    pub fn with(self, key: &str, value: impl Into<J>) -> J {
        self.and(J::Obj(vec![(key.to_string(), value.into())]))
    }

    /// Obiekt z dopisanymi polami drugiego obiektu.
    pub fn and(mut self, other: J) -> J {
        if let (J::Obj(items), J::Obj(more)) = (&mut self, other) {
            items.extend(more);
        }
        self
    }

    /// Porządek list z napisów i liczb, taki jak w Pythonie po stronie nadzorcy.
    pub fn order(&self, other: &J) -> std::cmp::Ordering {
        match (self, other) {
            (J::Int(a), J::Int(b)) => a.cmp(b),
            (J::Str(a), J::Str(b)) => a.cmp(b),
            (J::List(a), J::List(b)) => {
                let differing = a.iter().zip(b).map(|(x, y)| x.order(y)).find(|o| o.is_ne());
                differing.unwrap_or(a.len().cmp(&b.len()))
            }
            _ => std::cmp::Ordering::Equal,
        }
    }

    /// Tekst JSON, sam ASCII, klucze w porządku alfabetycznym.
    pub fn dump(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        match self {
            J::Null => out.push_str("null"),
            J::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            J::Int(n) => write!(out, "{}", n).unwrap(),
            J::Float(x) => write!(out, "{:?}", x).unwrap(),
            J::Str(s) => write_str(s, out),
            J::List(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            J::Obj(items) => {
                let mut sorted: Vec<&(String, J)> = items.iter().collect();
                sorted.sort_by(|a, b| a.0.cmp(&b.0));
                out.push('{');
                for (i, (k, v)) in sorted.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_str(k.as_bytes(), out);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_str(s: &[u8], out: &mut String) {
    out.push('"');
    for chunk in s.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                ' '..='~' => out.push(c),
                _ => {
                    for unit in c.encode_utf16(&mut [0; 2]) {
                        write!(out, "\\u{:04x}", unit).unwrap();
                    }
                }
            }
        }
        for b in chunk.invalid() {
            write!(out, "\\udc{:02x}", b).unwrap();
        }
    }
    out.push('"');
}

impl From<&str> for J {
    fn from(s: &str) -> J {
        J::Str(s.as_bytes().to_vec())
    }
}

impl From<String> for J {
    fn from(s: String) -> J {
        J::Str(s.into_bytes())
    }
}

impl From<Vec<u8>> for J {
    fn from(s: Vec<u8>) -> J {
        J::Str(s)
    }
}

impl From<i64> for J {
    fn from(n: i64) -> J {
        J::Int(n)
    }
}

impl From<bool> for J {
    fn from(b: bool) -> J {
        J::Bool(b)
    }
}

impl From<Vec<J>> for J {
    fn from(items: Vec<J>) -> J {
        J::List(items)
    }
}

impl<T: Into<J>> From<Option<T>> for J {
    fn from(v: Option<T>) -> J {
        v.map_or(J::Null, Into::into)
    }
}

/// Obiekt z par klucz-wartość: `obj![("pid", 1), ("exe", path)]`.
#[macro_export]
macro_rules! obj {
    ($(($k:expr, $v:expr)),* $(,)?) => {
        $crate::json::J::Obj(vec![$(($k.to_string(), $crate::json::J::from($v))),*])
    };
}

/// Lista z wartości różnych typów: `list!["tcp", addr, port]`.
#[macro_export]
macro_rules! list {
    ($($v:expr),* $(,)?) => {
        $crate::json::J::List(vec![$($crate::json::J::from($v)),*])
    };
}

pub fn parse(data: &[u8]) -> Option<J> {
    let mut p = Parser { data, at: 0 };
    let value = p.value(0)?;
    p.space();
    (p.at == data.len()).then_some(value)
}

struct Parser<'a> {
    data: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn space(&mut self) {
        while matches!(self.data.get(self.at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, word: &[u8]) -> Option<()> {
        self.data[self.at..].starts_with(word).then(|| self.at += word.len())
    }

    fn value(&mut self, depth: usize) -> Option<J> {
        if depth > DEPTH {
            return None;
        }
        self.space();
        match *self.data.get(self.at)? {
            b'n' => self.eat(b"null").map(|_| J::Null),
            b't' => self.eat(b"true").map(|_| J::Bool(true)),
            b'f' => self.eat(b"false").map(|_| J::Bool(false)),
            b'"' => self.string().map(J::Str),
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                self.space();
                if self.eat(b"]").is_some() {
                    return Some(J::List(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.space();
                    if self.eat(b"]").is_some() {
                        return Some(J::List(items));
                    }
                    self.eat(b",")?;
                }
            }
            b'{' => {
                self.at += 1;
                let mut items = Vec::new();
                self.space();
                if self.eat(b"}").is_some() {
                    return Some(J::Obj(items));
                }
                loop {
                    self.space();
                    let key = String::from_utf8(self.string()?).ok()?;
                    self.space();
                    self.eat(b":")?;
                    items.push((key, self.value(depth + 1)?));
                    self.space();
                    if self.eat(b"}").is_some() {
                        return Some(J::Obj(items));
                    }
                    self.eat(b",")?;
                }
            }
            _ => self.number(),
        }
    }

    fn number(&mut self) -> Option<J> {
        let start = self.at;
        while matches!(self.data.get(self.at), Some(b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')) {
            self.at += 1;
        }
        let text = std::str::from_utf8(&self.data[start..self.at]).ok()?;
        match text.parse::<i64>() {
            Ok(n) => Some(J::Int(n)),
            Err(_) => text.parse::<f64>().ok().map(J::Float),
        }
    }

    fn hex4(&mut self) -> Option<u32> {
        let text = std::str::from_utf8(self.data.get(self.at..self.at + 4)?).ok()?;
        self.at += 4;
        u32::from_str_radix(text, 16).ok()
    }

    fn string(&mut self) -> Option<Vec<u8>> {
        self.eat(b"\"")?;
        let mut out = Vec::new();
        loop {
            let c = *self.data.get(self.at)?;
            self.at += 1;
            match c {
                b'"' => return Some(out),
                b'\\' => {
                    let e = *self.data.get(self.at)?;
                    self.at += 1;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let mut code = self.hex4()?;
                            if (0xD800..0xDC00).contains(&code) {
                                self.eat(b"\\u")?;
                                let low = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&low) {
                                    return None;
                                }
                                code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                            } else if (0xDC80..0xDD00).contains(&code) {
                                out.push((code - 0xDC00) as u8); // bajt spoza UTF-8
                                continue;
                            }
                            let ch = char::from_u32(code)?;
                            out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                        }
                        _ => return None,
                    }
                }
                0..=0x1f => return None,
                _ => out.push(c),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_name_outside_utf8_survives_the_round_trip() {
        let name = b"a\xff\"\\\n\xc5\xbc".to_vec();
        let text = obj![("n", name.clone()), ("a", list![1i64, J::Null, true])].dump();
        assert_eq!(text, r#"{"a":[1,null,true],"n":"a\udcff\"\\\u000a\u017c"}"#);
        assert_eq!(parse(text.as_bytes()).unwrap().get("n").bytes(), Some(&name[..]));
    }

    #[test]
    fn broken_input_is_refused() {
        for bad in ["", "{", "[1,]", "{\"a\":1}x", "\"\\ud800\"", "nul", &"[".repeat(100)] {
            assert_eq!(parse(bad.as_bytes()), None, "{}", bad);
        }
    }
}

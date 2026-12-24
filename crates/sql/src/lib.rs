//! A minimal SQL executor port (SQLite dialect). The server runs it on rusqlite; keeping it a
//! port keeps the store's SQL independent of the runtime.
//!
//! Reads return positional rows; writes go in atomic batches. There are no interactive
//! transactions, so "read first, then one guarded batch" is the pattern.

use serde::{Deserialize, Serialize};
use std::future::Future;

/// A SQLite value. As JSON: null / integer / float / string.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SqlValue {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
}

impl From<&str> for SqlValue {
    fn from(v: &str) -> Self {
        SqlValue::Text(v.to_string())
    }
}
impl From<String> for SqlValue {
    fn from(v: String) -> Self {
        SqlValue::Text(v)
    }
}
impl From<&String> for SqlValue {
    fn from(v: &String) -> Self {
        SqlValue::Text(v.clone())
    }
}
impl From<i64> for SqlValue {
    fn from(v: i64) -> Self {
        SqlValue::Int(v)
    }
}
impl From<u32> for SqlValue {
    fn from(v: u32) -> Self {
        SqlValue::Int(v as i64)
    }
}
impl From<u64> for SqlValue {
    fn from(v: u64) -> Self {
        SqlValue::Int(v as i64)
    }
}
impl From<usize> for SqlValue {
    fn from(v: usize) -> Self {
        SqlValue::Int(v as i64)
    }
}
impl From<f64> for SqlValue {
    fn from(v: f64) -> Self {
        SqlValue::Real(v)
    }
}
/// Booleans are stored as 0/1.
impl From<bool> for SqlValue {
    fn from(v: bool) -> Self {
        SqlValue::Int(v as i64)
    }
}
impl<T: Into<SqlValue>> From<Option<T>> for SqlValue {
    fn from(v: Option<T>) -> Self {
        v.map_or(SqlValue::Null, Into::into)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stmt {
    pub sql: String,
    #[serde(default)]
    pub params: Vec<SqlValue>,
}

impl Stmt {
    pub fn new(sql: impl Into<String>, params: Vec<SqlValue>) -> Self {
        Self {
            sql: sql.into(),
            params,
        }
    }
}

/// Build a parameter list: `params![a, b, c]`.
#[macro_export]
macro_rules! params {
    ($($v:expr),* $(,)?) => { vec![$($crate::SqlValue::from($v)),*] };
}

#[derive(Debug, thiserror::Error)]
pub enum SqlError {
    #[error("database: {0}")]
    Db(String),
    #[error("column {index}: {msg}")]
    Column { index: usize, msg: String },
}

pub trait Sql {
    /// Run one read statement; rows are positional (column order of the SELECT).
    fn query(&self, stmt: Stmt) -> impl Future<Output = Result<Vec<Row>, SqlError>>;
    /// Run statements atomically (all or nothing). Returns rows changed per statement.
    fn batch(&self, stmts: Vec<Stmt>) -> impl Future<Output = Result<Vec<u64>, SqlError>>;
}

/// A result row with typed accessors.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Row(pub Vec<SqlValue>);

impl Row {
    fn at(&self, i: usize) -> Result<&SqlValue, SqlError> {
        self.0.get(i).ok_or(SqlError::Column {
            index: i,
            msg: "missing".into(),
        })
    }
    fn bad(i: usize, want: &str, got: &SqlValue) -> SqlError {
        SqlError::Column {
            index: i,
            msg: format!("expected {want}, got {got:?}"),
        }
    }
    pub fn opt_str(&self, i: usize) -> Result<Option<String>, SqlError> {
        match self.at(i)? {
            SqlValue::Null => Ok(None),
            SqlValue::Text(s) => Ok(Some(s.clone())),
            SqlValue::Int(n) => Ok(Some(n.to_string())),
            v => Err(Self::bad(i, "text", v)),
        }
    }
    pub fn str(&self, i: usize) -> Result<String, SqlError> {
        self.opt_str(i)?
            .ok_or_else(|| Self::bad(i, "text", &SqlValue::Null))
    }
    pub fn opt_i64(&self, i: usize) -> Result<Option<i64>, SqlError> {
        match self.at(i)? {
            SqlValue::Null => Ok(None),
            SqlValue::Int(n) => Ok(Some(*n)),
            // Integral reals read as integers.
            SqlValue::Real(f) if f.fract() == 0.0 => Ok(Some(*f as i64)),
            v => Err(Self::bad(i, "integer", v)),
        }
    }
    pub fn i64(&self, i: usize) -> Result<i64, SqlError> {
        self.opt_i64(i)?
            .ok_or_else(|| Self::bad(i, "integer", &SqlValue::Null))
    }
    pub fn u64(&self, i: usize) -> Result<u64, SqlError> {
        Ok(self.i64(i)?.max(0) as u64)
    }
    pub fn u32(&self, i: usize) -> Result<u32, SqlError> {
        Ok(self.i64(i)? as u32)
    }
    pub fn opt_f64(&self, i: usize) -> Result<Option<f64>, SqlError> {
        match self.at(i)? {
            SqlValue::Null => Ok(None),
            SqlValue::Int(n) => Ok(Some(*n as f64)),
            SqlValue::Real(f) => Ok(Some(*f)),
            v => Err(Self::bad(i, "number", v)),
        }
    }
    pub fn f64(&self, i: usize) -> Result<f64, SqlError> {
        self.opt_f64(i)?
            .ok_or_else(|| Self::bad(i, "number", &SqlValue::Null))
    }
    pub fn opt_bool(&self, i: usize) -> Result<Option<bool>, SqlError> {
        Ok(self.opt_i64(i)?.map(|n| n != 0))
    }
    pub fn bool(&self, i: usize) -> Result<bool, SqlError> {
        Ok(self.opt_bool(i)?.unwrap_or(false))
    }
    /// A JSON text column.
    pub fn json<T: serde::de::DeserializeOwned>(&self, i: usize) -> Result<T, SqlError> {
        let s = self.str(i)?;
        serde_json::from_str(&s).map_err(|e| SqlError::Column {
            index: i,
            msg: e.to_string(),
        })
    }
    pub fn opt_json<T: serde::de::DeserializeOwned>(
        &self,
        i: usize,
    ) -> Result<Option<T>, SqlError> {
        match self.opt_str(i)? {
            None => Ok(None),
            Some(s) => serde_json::from_str(&s)
                .map(Some)
                .map_err(|e| SqlError::Column {
                    index: i,
                    msg: e.to_string(),
                }),
        }
    }
}

/// Split a migration file into statements: `--` comment lines dropped, split on `;` at the end
/// of a line (so `;` inside string literals mid-line is safe). `CREATE TRIGGER … END;` blocks
/// stay whole.
pub fn split_statements(sql: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for line in sql.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("--") || trimmed.is_empty() && cur.is_empty() {
            continue;
        }
        // Drop trailing `-- comment` only when it's outside a string (no quotes after `--`).
        let line = match line.find(" -- ") {
            Some(i) if !line[i..].contains('\'') => &line[..i],
            _ => line,
        };
        cur.push_str(line);
        cur.push('\n');
        let in_trigger = cur
            .trim_start()
            .to_ascii_uppercase()
            .starts_with("CREATE TRIGGER");
        let ends = if in_trigger {
            line.trim().eq_ignore_ascii_case("END;")
        } else {
            line.trim_end().ends_with(';')
        };
        if ends {
            let stmt = cur.trim().trim_end_matches(';').trim().to_string();
            if !stmt.is_empty() {
                out.push(stmt);
            }
            cur.clear();
        }
    }
    let rest = cur.trim();
    if !rest.is_empty() {
        out.push(rest.to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_roundtrip_json() {
        let v = params![1i64, 2.5f64, "x", None::<String>, true];
        let j = serde_json::to_string(&v).unwrap();
        assert_eq!(j, r#"[1,2.5,"x",null,1]"#);
        let back: Vec<SqlValue> = serde_json::from_str(&j).unwrap();
        assert_eq!(back, v);
    }

    #[test]
    fn row_accessors_convert_values() {
        let r: Row = serde_json::from_str(r#"[3.0, 0.82, "a", null, "{\"k\":1}"]"#).unwrap();
        assert_eq!(r.i64(0).unwrap(), 3);
        assert_eq!(r.f64(1).unwrap(), 0.82);
        assert!(r.i64(1).is_err());
        assert_eq!(r.str(2).unwrap(), "a");
        assert_eq!(r.opt_str(3).unwrap(), None);
        assert_eq!(r.json::<serde_json::Value>(4).unwrap()["k"], 1);
        assert!(r.bool(0).unwrap());
    }

    #[test]
    fn splits_statements() {
        let sql = "-- header\nCREATE TABLE a (\n  x TEXT, -- note\n  y INTEGER\n);\n\nINSERT INTO a VALUES ('p; q', 1),\n('r', 2);\nCREATE INDEX i ON a (x)";
        let s = split_statements(sql);
        assert_eq!(s.len(), 3);
        assert!(s[0].starts_with("CREATE TABLE a") && !s[0].contains("note"));
        assert!(s[1].contains("'p; q'") && s[1].ends_with("('r', 2)"));
        assert_eq!(s[2], "CREATE INDEX i ON a (x)");
        let t = split_statements(
            "CREATE TRIGGER t AFTER INSERT ON a BEGIN\n  UPDATE m SET v = v + 1;\nEND;\nSELECT 1;",
        );
        assert_eq!(t.len(), 2);
        assert!(t[0].ends_with("END") && t[0].contains("v + 1;"));
    }
}

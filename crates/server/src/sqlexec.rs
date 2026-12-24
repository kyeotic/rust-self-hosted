//! The `myapp_sql::Sql` executor for the server: a local SQLite file (WAL), the system of
//! record, or an in-memory database in tests.

use myapp_sql::{Row, Sql, SqlError, SqlValue, Stmt};
use rusqlite::types::{ToSqlOutput, Value, ValueRef};
use rusqlite::{Connection, ToSql};
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

struct Param<'a>(&'a SqlValue);

impl ToSql for Param<'_> {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(match self.0 {
            SqlValue::Null => ToSqlOutput::Owned(Value::Null),
            SqlValue::Int(n) => ToSqlOutput::Owned(Value::Integer(*n)),
            SqlValue::Real(f) => ToSqlOutput::Owned(Value::Real(*f)),
            SqlValue::Text(s) => ToSqlOutput::Borrowed(ValueRef::Text(s.as_bytes())),
        })
    }
}

fn db_err(e: rusqlite::Error) -> SqlError {
    SqlError::Db(e.to_string())
}

impl Db {
    pub fn open(path: &Path) -> Result<Self, SqlError> {
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        Self::init(Connection::open(path).map_err(db_err)?)
    }

    #[cfg(test)]
    pub fn in_memory() -> Result<Self, SqlError> {
        Self::init(Connection::open_in_memory().map_err(db_err)?)
    }

    fn init(conn: Connection) -> Result<Self, SqlError> {
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(db_err)?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(db_err)?;
        conn.pragma_update(None, "busy_timeout", 5000)
            .map_err(db_err)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn run_query(conn: &Connection, stmt: &Stmt) -> Result<Vec<Row>, SqlError> {
        let mut st = conn.prepare(&stmt.sql).map_err(db_err)?;
        let n = st.column_count();
        let params: Vec<Param> = stmt.params.iter().map(Param).collect();
        let mut rows = st
            .query(rusqlite::params_from_iter(params.iter()))
            .map_err(db_err)?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().map_err(db_err)? {
            let mut row = Vec::with_capacity(n);
            for i in 0..n {
                row.push(match r.get_ref(i).map_err(db_err)? {
                    ValueRef::Null => SqlValue::Null,
                    ValueRef::Integer(v) => SqlValue::Int(v),
                    ValueRef::Real(v) => SqlValue::Real(v),
                    ValueRef::Text(t) => SqlValue::Text(String::from_utf8_lossy(t).into_owned()),
                    ValueRef::Blob(_) => {
                        return Err(SqlError::Column {
                            index: i,
                            msg: "blobs aren't supported".into(),
                        });
                    }
                });
            }
            out.push(Row(row));
        }
        Ok(out)
    }
}

impl Sql for Db {
    async fn query(&self, stmt: Stmt) -> Result<Vec<Row>, SqlError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        Self::run_query(&conn, &stmt)
    }

    async fn batch(&self, stmts: Vec<Stmt>) -> Result<Vec<u64>, SqlError> {
        let mut conn = self.conn.lock().expect("sqlite mutex poisoned");
        let tx = conn.transaction().map_err(db_err)?;
        let mut changes = Vec::with_capacity(stmts.len());
        for s in &stmts {
            let params: Vec<Param> = s.params.iter().map(Param).collect();
            let n = tx
                .execute(&s.sql, rusqlite::params_from_iter(params.iter()))
                .map_err(db_err)?;
            changes.push(n as u64);
        }
        tx.commit().map_err(db_err)?;
        Ok(changes)
    }
}

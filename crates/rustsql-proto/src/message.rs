use rustsql_common::{CdcBatch, CdcStatus, EngineHint, EngineKind, QueryParams, SqlValue};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    AuthHello = 0x01,
    AuthChallenge = 0x02,
    AuthResponse = 0x03,
    AuthOk = 0x04,

    Query = 0x10,
    Prepare = 0x11,
    PrepareOk = 0x12,
    Execute = 0x13,
    CloseStmt = 0x14,

    ResultHeader = 0x20,
    RowChunk = 0x21,
    ResultEnd = 0x22,

    Error = 0x30,

    Ping = 0x40,
    Pong = 0x41,
    UseDb = 0x42,
    DumpDb = 0x43,
    DumpChunk = 0x44,

    CdcStatus = 0x50,
    CdcStatusResp = 0x51,
    CdcFetch = 0x52,
    CdcBatch = 0x53,
}

impl MsgType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::AuthHello),
            0x02 => Some(Self::AuthChallenge),
            0x03 => Some(Self::AuthResponse),
            0x04 => Some(Self::AuthOk),
            0x10 => Some(Self::Query),
            0x11 => Some(Self::Prepare),
            0x12 => Some(Self::PrepareOk),
            0x13 => Some(Self::Execute),
            0x14 => Some(Self::CloseStmt),
            0x20 => Some(Self::ResultHeader),
            0x21 => Some(Self::RowChunk),
            0x22 => Some(Self::ResultEnd),
            0x30 => Some(Self::Error),
            0x40 => Some(Self::Ping),
            0x41 => Some(Self::Pong),
            0x42 => Some(Self::UseDb),
            0x43 => Some(Self::DumpDb),
            0x44 => Some(Self::DumpChunk),
            0x50 => Some(Self::CdcStatus),
            0x51 => Some(Self::CdcStatusResp),
            0x52 => Some(Self::CdcFetch),
            0x53 => Some(Self::CdcBatch),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnDef {
    pub name: String,
    pub decl_type: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RowChunkData {
    CompactRows(Vec<Vec<SqlValue>>),
    ArrowIpc(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    AuthHello {
        proto_version: u16,
        username: String,
        database: String,
        client_caps: u32,
    },
    AuthChallenge {
        nonce: [u8; 32],
        server_version: String,
        server_caps: u32,
    },
    AuthResponse {
        auth_mac: [u8; 32],
    },
    AuthOk {
        session_id: u64,
        database: String,
    },
    Query {
        hint: EngineHint,
        sql: String,
        params: QueryParams,
    },
    Prepare {
        sql: String,
    },
    PrepareOk {
        stmt_id: u32,
        param_count: u32,
    },
    Execute {
        stmt_id: u32,
        hint: EngineHint,
        params: QueryParams,
    },
    CloseStmt {
        stmt_id: u32,
    },
    ResultHeader {
        engine: EngineKind,
        columns: Vec<ColumnDef>,
    },
    RowChunk {
        data: RowChunkData,
        more: bool,
    },
    ResultEnd {
        engine: EngineKind,
        rows_affected: u64,
        last_insert_rowid: i64,
        total_rows: u64,
        elapsed_us: u64,
    },
    Error {
        code: u32,
        sqlite_code: i32,
        message: String,
    },
    Ping,
    Pong,
    UseDb {
        database: String,
    },
    DumpDb,
    DumpChunk {
        data: Vec<u8>,
        more: bool,
    },
    CdcStatus,
    CdcStatusResp(CdcStatus),
    CdcFetch {
        after_event_id: u64,
        tables: Vec<String>,
        limit: u32,
        wait_ms: u32,
    },
    CdcBatch(CdcBatch),
}

impl Message {
    pub fn msg_type(&self) -> MsgType {
        match self {
            Self::AuthHello { .. } => MsgType::AuthHello,
            Self::AuthChallenge { .. } => MsgType::AuthChallenge,
            Self::AuthResponse { .. } => MsgType::AuthResponse,
            Self::AuthOk { .. } => MsgType::AuthOk,
            Self::Query { .. } => MsgType::Query,
            Self::Prepare { .. } => MsgType::Prepare,
            Self::PrepareOk { .. } => MsgType::PrepareOk,
            Self::Execute { .. } => MsgType::Execute,
            Self::CloseStmt { .. } => MsgType::CloseStmt,
            Self::ResultHeader { .. } => MsgType::ResultHeader,
            Self::RowChunk { .. } => MsgType::RowChunk,
            Self::ResultEnd { .. } => MsgType::ResultEnd,
            Self::Error { .. } => MsgType::Error,
            Self::Ping => MsgType::Ping,
            Self::Pong => MsgType::Pong,
            Self::UseDb { .. } => MsgType::UseDb,
            Self::DumpDb => MsgType::DumpDb,
            Self::DumpChunk { .. } => MsgType::DumpChunk,
            Self::CdcStatus => MsgType::CdcStatus,
            Self::CdcStatusResp(_) => MsgType::CdcStatusResp,
            Self::CdcFetch { .. } => MsgType::CdcFetch,
            Self::CdcBatch(_) => MsgType::CdcBatch,
        }
    }
}

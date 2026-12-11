pub mod binary_result;
pub mod compat;
pub mod packet;
pub mod server;

pub use server::{
    handle_mysql_connection, handle_mysql_connection_with_backend,
    handle_mysql_connection_with_tls, handle_mysql_connection_with_tls_and_shutdown,
};

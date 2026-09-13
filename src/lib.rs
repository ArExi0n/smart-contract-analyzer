pub mod ast;
pub mod compiler;
pub mod context;
pub mod detectors;
pub mod ingestion;
pub mod printers;
pub mod reporting;

pub use crate::ast::*;
pub use crate::compiler::*;
pub use crate::context::*;
pub use crate::detectors::*;
pub use crate::ingestion::*;
pub use crate::printers::*;
pub use crate::reporting::*;

#[derive(Debug, thiserror::Error)]
pub enum SentinelError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Compilation error: {0}")]
    Compilation(String),
    #[error("Analysis error: {0}")]
    Analysis(String),
    #[error("Configuration error: {0}")]
    Config(String),
    #[error("Parse error: {0}")]
    Parse(String),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

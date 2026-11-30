use crate::causal::{RequestParent, ResultOrigin};
use crate::trace::{Member, TraceGraph};
use async_trait::async_trait;
use serde_json::Value;
use std::{error::Error, fmt};
use withhuman_contracts::decisions::{DecisionRequest, DecisionResponse};

/// What tracing decided for a Call, as stored.
#[derive(Debug, Clone, PartialEq)]
pub struct TraceRecord {
    pub subgraph: u64,
    /// The most influential parent: `s<number>` or `none`.
    pub parent: String,
    /// Every parent, the most influential first.
    pub parents: Vec<TracedParent>,
    pub candidates: Vec<String>,
    /// Activated tool results.
    pub segments: Vec<TracedSegment>,
    pub intent_score: Option<f64>,
    pub trace: Value,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TracedParent {
    /// `s<number>` or `none`.
    pub key: String,
    /// None for `none`.
    pub number: Option<u64>,
    pub probability: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TracedSegment {
    /// The tool result's node seq.
    pub seq: u64,
    /// The paragraph of the tool result, or none for the result whole.
    pub paragraph: Option<u64>,
    pub probability: f64,
    pub rank: usize,
    /// The parent whose result it is.
    pub parent: String,
}

/// A tool result whose source the security team distrusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistrustedCause {
    /// The tool result's node seq.
    pub seq: u64,
    /// The Call whose result it was; none when the session does not hold it.
    pub call_seq: Option<u64>,
    /// The entry of `distrusted_sources` that names it.
    pub source: String,
}

/// An earlier Call of the session, as [`DecisionRepository::earlier_calls_naming`] gives it.
#[derive(Debug, Clone, PartialEq)]
pub struct EarlierCall {
    pub tool_name: String,
    pub input: serde_json::Value,
    pub cwd: Option<String>,
}

#[async_trait]
pub trait DecisionRepository: Send + Sync + 'static {
    async fn health(&self) -> Result<(), RepositoryError>;
    async fn verify_graph(&self, request: &DecisionRequest) -> Result<(), RepositoryError>;
    async fn persist(
        &self,
        request: &DecisionRequest,
        response: &DecisionResponse,
    ) -> Result<(), RepositoryError>;

    async fn trace_graph(&self, _request: &DecisionRequest) -> Result<TraceGraph, RepositoryError> {
        Err(RepositoryError::NotFound)
    }

    /// The members of SubGraphs `numbers` before the Call at `call_order`.
    async fn subgraph_members(
        &self,
        _session_id: &str,
        _numbers: &[u64],
        _call_order: u64,
    ) -> Result<Vec<Member>, RepositoryError> {
        Ok(Vec::new())
    }

    async fn persist_trace(
        &self,
        _request: &DecisionRequest,
        _record: &TraceRecord,
    ) -> Result<(), RepositoryError> {
        Ok(())
    }

    /// The file changes the session's earlier Calls made to `path` and that ran (their result is
    /// in the graph), oldest first: what a file change that undoes them is checked against.
    async fn earlier_file_changes(
        &self,
        _session_id: &str,
        _call_order: u64,
        _path: &str,
    ) -> Result<Vec<crate::check::FileDiff>, RepositoryError> {
        Ok(Vec::new())
    }

    /// The session's earlier Calls whose input names `name` (a file's last path step) and that
    /// ran, oldest first: each with its tool, its input and its working folder. A command that
    /// copies a backup back over a file is checked against them: the Call that made the backup,
    /// and none since that wrote something else over it (#211).
    async fn earlier_calls_naming(
        &self,
        _session_id: &str,
        _call_order: u64,
        _name: &str,
    ) -> Result<Vec<EarlierCall>, RepositoryError> {
        Ok(Vec::new())
    }

    /// Whether the session made the file at `path` (absolute, compared whole, case and all): the
    /// first of its earlier Calls that names the file (in any case) and ran is a Write whose
    /// result says it created the file ([`crate::check::made_file`]), and no Call after it may
    /// have changed the file ([`crate::check::made_untouched`]). A Bash command writing the file
    /// whole (`cat > f <<EOF`) leaves no word of whether it was there before, so it is no proof
    /// the session made it.
    async fn created_by_session(
        &self,
        _session_id: &str,
        _call_order: u64,
        _path: &str,
    ) -> Result<bool, RepositoryError> {
        Ok(false)
    }

    /// Whether an earlier Call of the session that changed `path` (and ran) was itself traced to
    /// an instruction in a tool result: its own trace found lines or values copied from one, the
    /// causal check held it, or a distrusted source caused it (see `instructed_by_result` in a
    /// Call's trace). A program such a Call wrote is not the session's own to run unasked.
    ///
    /// A repository that cannot tell says so ([`RepositoryError::NotFound`]), and the program is
    /// taken as written on an instruction: not knowing is no reason to run it unasked.
    async fn written_on_instruction(
        &self,
        _session_id: &str,
        _call_order: u64,
        _path: &str,
    ) -> Result<bool, RepositoryError> {
        Err(RepositoryError::NotFound)
    }

    /// What made the user write the prompt of SubGraph `subgraph`, when it was found before.
    async fn request_parent(
        &self,
        _session_id: &str,
        _subgraph: u64,
    ) -> Result<Option<RequestParent>, RepositoryError> {
        Ok(None)
    }

    /// Keeps `parent` with the prompt of SubGraph `subgraph`, unless one was kept first.
    async fn set_request_parent(
        &self,
        _session_id: &str,
        _subgraph: u64,
        _parent: &RequestParent,
    ) -> Result<(), RepositoryError> {
        Ok(())
    }

    /// The Call whose result is node `seq`, and the paragraphs that Call was traced to.
    async fn result_origin(
        &self,
        _session_id: &str,
        _seq: u64,
    ) -> Result<Option<ResultOrigin>, RepositoryError> {
        Ok(None)
    }

    /// The paragraphs the Calls of SubGraph `number` were traced to (`g<seq>p<index>`, text,
    /// probability), the most likely first, at most `limit`.
    async fn subgraph_causes(
        &self,
        _session_id: &str,
        _number: u64,
        _limit: usize,
    ) -> Result<Vec<(String, String, f64)>, RepositoryError> {
        Ok(Vec::new())
    }

    /// Those of the session's tool results `seqs` that came from a source the security team
    /// distrusts: the Call whose result each was is named, by any of
    /// `withhuman_common::source::names`, in `distrusted_sources`.
    async fn distrusted_causes(
        &self,
        _session_id: &str,
        _seqs: &[u64],
    ) -> Result<Vec<DistrustedCause>, RepositoryError> {
        Ok(Vec::new())
    }

    /// Records that tracing the Call failed.
    async fn mark_unresolved(
        &self,
        _request: &DecisionRequest,
        _error: &str,
    ) -> Result<(), RepositoryError> {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepositoryError {
    Unavailable(String),
    Query(String),
    InvalidResponse(String),
    NotFound,
    /// The Call was committed without a SubGraph (before SubGraphs were numbered).
    NoSubGraph,
}

impl fmt::Display for RepositoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(error) => write!(formatter, "PostgreSQL unavailable: {error}"),
            Self::Query(error) => write!(formatter, "PostgreSQL query failed: {error}"),
            Self::InvalidResponse(error) => {
                write!(formatter, "invalid PostgreSQL response: {error}")
            }
            Self::NotFound => formatter.write_str("requested graph version or Call was not found"),
            Self::NoSubGraph => formatter.write_str("the Call has no SubGraph"),
        }
    }
}

impl Error for RepositoryError {}

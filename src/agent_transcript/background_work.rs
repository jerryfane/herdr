//! The background work an omp or agy agent still runs: its running
//! subagents, its queued or running gitmoot reviews, and its queued or running
//! CI checks (`AgentInfo.background_work`).
//!
//! Counts come from the same lists a transcript page carries, so they share
//! the page's caches, caps and pollers. Every owner page read records its
//! counts for free ([`record_page`]); a [`BackgroundWorkProbe`] recounts a
//! session only when it changed, when forced, or while work still runs or may
//! just have started.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, SystemTime};

use crate::api::schema::{
    AgentBackgroundWork, TranscriptCiCheck, TranscriptCiCheckStatus, TranscriptReview,
    TranscriptReviewStatus, TranscriptSubagent, TranscriptSubagentStatus,
};

use super::{Page, PageRequest, TranscriptError};

/// While work runs its statuses change without the session growing (a
/// subagent's own file, gitmoot, GitHub): recount this often. Under the
/// pollers' 60 s "wanted" window, so they keep answering.
pub(crate) const RUNNING_RECOUNT: Duration = Duration::from_secs(15);
/// After a session changes (or its agent's status does) its new reviews and
/// CI checks start `unknown` until their pollers first answer: keep recounting
/// every [`RUNNING_RECOUNT`] this long even while nothing counts yet.
const SETTLE_WATCH: Duration = Duration::from_secs(120);
/// Sessions whose newest page counts are remembered.
const SUMMARIES: usize = 64;

pub(crate) fn counts_subagent(status: TranscriptSubagentStatus) -> bool {
    status == TranscriptSubagentStatus::Running
}

pub(crate) fn counts_review(status: TranscriptReviewStatus) -> bool {
    matches!(
        status,
        TranscriptReviewStatus::Queued | TranscriptReviewStatus::Running
    )
}

pub(crate) fn counts_ci_check(status: TranscriptCiCheckStatus) -> bool {
    matches!(
        status,
        TranscriptCiCheckStatus::Queued | TranscriptCiCheckStatus::Running
    )
}

/// The running work among a page's lists.
pub(super) fn count(
    subagents: &[TranscriptSubagent],
    reviews: &[TranscriptReview],
    ci_checks: &[TranscriptCiCheck],
) -> AgentBackgroundWork {
    fn running<T>(items: &[T], counts: impl Fn(&T) -> bool) -> u32 {
        u32::try_from(items.iter().filter(|item| counts(item)).count()).unwrap_or(u32::MAX)
    }
    AgentBackgroundWork {
        subagents: running(subagents, |subagent| counts_subagent(subagent.status)),
        reviews: running(reviews, |review| counts_review(review.status)),
        ci_checks: running(ci_checks, |check| counts_ci_check(check.status)),
    }
}

/// The background work the omp session at `path` still runs; nothing for a
/// session omp named but has not written yet.
pub(crate) fn omp_background_work(path: &Path) -> Result<AgentBackgroundWork, TranscriptError> {
    let counted = super::with_index(path, |view| {
        Ok(count(
            view.current_subagents()?.as_deref().unwrap_or_default(),
            view.current_reviews()?.as_deref().unwrap_or_default(),
            &view.current_ci_checks()?,
        ))
    });
    match counted {
        Err(TranscriptError::Unavailable(error)) if super::not_written_yet(path, &error) => {
            Ok(AgentBackgroundWork::default())
        }
        counted => counted,
    }
}

type Summaries = Mutex<HashMap<PathBuf, (SystemTime, AgentBackgroundWork)>>;

/// The counts each session's newest owner page showed, and when it was read.
static SUMMARIES_BY_PATH: LazyLock<Summaries> = LazyLock::new(Default::default);

fn summaries() -> &'static Summaries {
    &SUMMARIES_BY_PATH
}

/// Remembers the counts an owner's page of the session at `path` showed.
/// Guest, topic, subagent and review pages list other work, or none.
pub(super) fn record_page(path: &Path, request: &PageRequest, page: &Page) {
    if request.guest
        || request.topic.is_some()
        || request.subagent.is_some()
        || request.review.is_some()
    {
        return;
    }
    let work = count(
        page.subagents.as_deref().unwrap_or_default(),
        page.reviews.as_deref().unwrap_or_default(),
        &page.ci_checks,
    );
    let mut summaries = summaries()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if summaries.len() >= SUMMARIES && !summaries.contains_key(path) {
        let oldest = summaries
            .iter()
            .min_by_key(|(_, (at, _))| *at)
            .map(|(path, _)| path.clone());
        if let Some(oldest) = oldest {
            summaries.remove(&oldest);
        }
    }
    summaries.insert(path.to_path_buf(), (SystemTime::now(), work));
}

/// When the newest owner page of `path` was read, and the counts it showed.
pub(crate) fn page_summary(path: &Path) -> Option<(SystemTime, AgentBackgroundWork)> {
    summaries()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(path)
        .copied()
}

/// Where an agent's session lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SessionSource {
    /// An omp session `.jsonl`.
    Omp(PathBuf),
    /// An agy conversation `.db` (with its `-wal` beside it).
    Agy(PathBuf),
}

impl SessionSource {
    fn path(&self) -> &Path {
        match self {
            Self::Omp(path) | Self::Agy(path) => path,
        }
    }

    fn signature(&self) -> Signature {
        fn stat(path: &Path) -> Option<(u64, Option<SystemTime>)> {
            let metadata = std::fs::metadata(path).ok()?;
            Some((metadata.len(), metadata.modified().ok()))
        }
        match self {
            Self::Omp(path) => Signature {
                file: stat(path),
                wal: None,
            },
            Self::Agy(path) => {
                let mut wal = path.as_os_str().to_owned();
                wal.push("-wal");
                Signature {
                    file: stat(path),
                    wal: stat(Path::new(&wal)),
                }
            }
        }
    }

    fn count(&self) -> Result<AgentBackgroundWork, TranscriptError> {
        match self {
            Self::Omp(path) => omp_background_work(path),
            Self::Agy(path) => super::agy::background_work(path),
        }
    }
}

/// Size and modification time of a session's files: a change means it grew.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Signature {
    file: Option<(u64, Option<SystemTime>)>,
    wal: Option<(u64, Option<SystemTime>)>,
}

impl Signature {
    fn modified(&self) -> Option<SystemTime> {
        let file = self.file.and_then(|(_, modified)| modified);
        let wal = self.wal.and_then(|(_, modified)| modified);
        file.max(wal)
    }
}

/// One agent's last count and the session state it was taken from.
#[derive(Debug, Default)]
pub(crate) struct BackgroundWorkProbe {
    source: Option<SessionSource>,
    signature: Option<Signature>,
    counted_at: Option<SystemTime>,
    /// When the session last changed or a recount was forced.
    changed_at: Option<SystemTime>,
    work: Option<AgentBackgroundWork>,
    computations: u64,
}

impl BackgroundWorkProbe {
    /// The agent's background work now: the last count while the session is
    /// unchanged, nothing runs at it and it settled, a page's newer count when
    /// one was read since, and otherwise a recount. `force` recounts regardless
    /// (the agent's status changed). `None` when the session cannot be read.
    pub(crate) fn refresh(
        &mut self,
        source: &SessionSource,
        force: bool,
    ) -> Option<AgentBackgroundWork> {
        if self.source.as_ref() != Some(source) {
            *self = Self {
                source: Some(source.clone()),
                computations: self.computations,
                ..Self::default()
            };
        }
        let signature = source.signature();
        let unchanged = self.work.is_some() && self.signature == Some(signature);
        if force || !unchanged {
            self.changed_at = Some(SystemTime::now());
        }
        let older_than = |at: Option<SystemTime>, age: Duration| {
            at.is_none_or(|at| at.elapsed().map_or(true, |elapsed| elapsed >= age))
        };
        let watching = self.work.is_some_and(|work| work.total() > 0)
            || !older_than(self.changed_at, SETTLE_WATCH);
        let recount_due = watching && older_than(self.counted_at, RUNNING_RECOUNT);
        if !force && unchanged && !recount_due {
            return self.work;
        }

        // A page read after the session last changed, and after the last
        // count, already counted it.
        let page = page_summary(source.path()).filter(|(read_at, _)| {
            signature
                .modified()
                .is_some_and(|modified| *read_at >= modified)
                && self.counted_at.is_none_or(|at| *read_at > at)
        });
        let (counted_at, work) = match page {
            Some((read_at, work)) => (read_at, Some(work)),
            None => {
                self.computations += 1;
                let work = match source.count() {
                    Ok(work) => Some(work),
                    Err(error) => {
                        tracing::debug!(
                            path = %source.path().display(),
                            error = ?error,
                            "agent background work: session unreadable"
                        );
                        None
                    }
                };
                (SystemTime::now(), work)
            }
        };
        self.signature = Some(signature);
        self.counted_at = Some(counted_at);
        self.work = work;
        work
    }

    /// How many times this probe counted a session itself.
    #[cfg(test)]
    pub(crate) fn computations(&self) -> u64 {
        self.computations
    }
}

//! What is tried: a work that is written, and a look at it after a cut.
use crate::{on_files, on_sqlite, on_store, plan};
use std::path::Path;

/// What can be wrong with a disk that a cut left.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Wrong {
    /// Something that was confirmed is not there.
    Lost,
    /// A text that was confirmed as erased, replaced or removed is given again.
    ErasedIsBack,
    /// Something of it is in a file of the folder.
    ErasedText,
    /// Something is given that was never there.
    WrongBytes,
    /// A part of a step is there and another is not.
    HalfStep,
    DoesNotOpen,
    CallFails,
    /// An open tells of damage. There is none: the power was cut, nothing else.
    TellsOfDamage,
    /// The index is not as the log says.
    Index,
    /// More work, a close and an open did not do what they should.
    DoesNotGoOn,
    /// The file system gave an error for the store's files.
    FileError,
    /// Only for the work on bare files. A deleted file is there again.
    DeletedIsBack,
    /// Only for the work on bare files. Bytes that nobody wrote into this file and that are no zeros, where a write was not synced.
    Foreign,
    /// It panicked.
    Panic,
    /// What kind the wrong is. The newest confirmed steps are missing and the rest is whole; an open told of it, or said nothing.
    KindTailTold,
    KindTailSilent,
    /// Something confirmed earlier is gone or other, and later things are there.
    KindHoleTold,
    KindHoleSilent,
    /// Nothing at all is left of the statements, the facts or the pieces, and there were some.
    KindAllGone,
    /// An open tells of damage, and all is there.
    KindAlarmOnly,
}

/// What a look found.
#[derive(Default)]
pub struct Look {
    pub wrong: Vec<(Wrong, String)>,
    /// How many names, rows or files were lost.
    pub lost: usize,
    /// The step that was under way when the power went is there.
    pub later: bool,
    /// Bytes that the store cut off.
    pub cut: u64,
}

impl Look {
    pub fn wrong(&mut self, what: Wrong, words: String) {
        self.wrong.push((what, words));
    }
}

pub enum Work {
    Store {
        plan: plan::Plan,
        traces: plan::Traces,
    },
    /// The file layer alone, against its own words.
    Files(on_files::Plan),
    Sqlite(on_sqlite::Plan),
}

impl Work {
    pub fn new(name: &str, seed: u64, steps: usize) -> Self {
        match name {
            "store" => {
                let plan = plan::Plan::new(seed, steps);
                Work::Store { traces: on_store::traces(&plan), plan }
            }
            "files" => Work::Files(on_files::Plan::new(seed, steps, false)),
            "files-big" => Work::Files(on_files::Plan::new(seed, steps, true)),
            "append-big" => Work::Files(on_files::Plan::append_big(seed, steps, false)),
            "append-blocks" => Work::Files(on_files::Plan::append_big(seed, steps, true)),
            "append" => Work::Files(on_files::Plan::append(seed, steps)),
            "sqlite-normal" => Work::Sqlite(on_sqlite::Plan::new(seed, steps, false)),
            "sqlite-full" => Work::Sqlite(on_sqlite::Plan::new(seed, steps, true)),
            _ => panic!("no such work: {name}"),
        }
    }

    pub fn write(&self, mounted: &Path, confirmed: &mut dyn FnMut(usize)) {
        let folder = on_store::folder(mounted);
        match self {
            Work::Store { plan, .. } => on_store::write(plan, &folder, confirmed).expect("the store's work"),
            Work::Files(plan) => plan.write(&folder, confirmed).expect("the work on files"),
            Work::Sqlite(plan) => plan.write(&folder, confirmed).expect("the work on SQLite"),
        }
    }

    /// `steps`: the last one that was confirmed, and the last one that can have been begun.
    pub fn look(&self, mounted: &Path, steps: (usize, usize)) -> Look {
        let folder = on_store::folder(mounted);
        match self {
            Work::Store { plan, traces } => on_store::look(plan, traces, &folder, steps),
            Work::Files(plan) => plan.look(&folder, steps.0),
            Work::Sqlite(plan) => plan.look(&folder, steps.0),
        }
    }

    /// Open what is there, and say after which step it is. Bare files are not opened: to mount them is enough. Of them and of SQLite nothing
    /// is known of the step that was under way.
    pub fn open_only(
        &self,
        mounted: &Path,
        steps: (usize, usize),
        opened: &dyn Fn(),
    ) -> ceg_store::Result<Option<usize>> {
        match self {
            Work::Store { plan, .. } => on_store::open_only(plan, &on_store::folder(mounted), steps, opened),
            Work::Sqlite(plan) => {
                // what does not open was found by the look before this one
                if plan.open_only(&on_store::folder(mounted)).is_err() {
                    return Ok(None);
                }
                opened();
                Ok(Some(steps.0))
            }
            Work::Files(_) => {
                opened();
                Ok(Some(steps.0))
            }
        }
    }

    /// What each step is, for the count of cuts.
    pub fn step(&self, n: usize) -> &'static str {
        match self {
            Work::Store { plan, .. } => plan.steps.get(n.wrapping_sub(1)).map_or("-", |s| s.name()),
            Work::Files(plan) => plan.step(n),
            Work::Sqlite(_) => "rows",
        }
    }
}

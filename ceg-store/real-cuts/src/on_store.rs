//! The store at work, and the one who reads it after a cut.
use crate::{
    plan::{id, ByBytes, Do, Is, Name, Plan, State, Traces, SPACE},
    sys,
    work::{Look, Wrong},
};
use ceg_store::{
    files::SystemFiles,
    index::RedbIndex,
    log::Change,
    store::{Opening, Settings, Store, Text},
    types::Put,
    Error, Result,
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

type Open = Store<SystemFiles, RedbIndex<SystemFiles>, ByBytes>;

fn open(folder: &Path, settings: Settings) -> Result<(Open, Opening)> {
    Store::open_folder(folder, ByBytes, settings)
}

/// Do all of the plan. `confirmed` is called after each step with its number.
pub fn write(plan: &Plan, folder: &Path, confirmed: &mut dyn FnMut(usize)) -> Result<()> {
    let mut store = None;
    for (i, step) in plan.steps.iter().enumerate() {
        let bytes = |v: &usize| &plan.values[*v].bytes[..];
        if matches!(step, Do::Open) {
            store = Some(open(folder, plan.settings)?.0);
        }
        let s = store.as_ref().unwrap();
        match step {
            Do::Open => {}
            Do::Put(puts) => {
                let put = |p: &_| -> Put {
                    let (statement, row, v): &(_, _, _) = p;
                    Put { statement: *statement, row: *row, first_held: 5, bytes: bytes(v) }
                };
                assert!(s.put(&puts.iter().map(put).collect::<Vec<_>>())?.iter().all(|k| k.new));
            }
            Do::Erase(row) => assert!(s.erase(row)? > 0),
            Do::EraseVoice(statement) => assert!(s.erase_voice(statement)?),
            Do::Change(changes) => {
                let all = changes.iter().map(|(key, v)| Change { space: SPACE, key, value: v.as_ref().map(bytes) });
                s.change(&all.collect::<Vec<_>>())?;
            }
            Do::Piece(hash, v) => assert!(s.put_piece(hash, bytes(v).len() as u64, &mut bytes(v))?),
            Do::PieceGivenUp(hash, v) => {
                let mut w = s.begin_piece(hash, bytes(v).len() as u64)?;
                w.write(&bytes(v)[..bytes(v).len() / 2])?;
                s.give_up_piece(w)?;
            }
            Do::RemovePiece(hash) => assert!(s.remove_piece(hash)?),
            Do::Tidy(n) => {
                if s.segments() > 1 {
                    s.tidy(1 + (n % u64::from(s.segments() - 1)) as u32)?;
                }
            }
            Do::TidyFacts => _ = s.tidy_facts(false)?,
            Do::Flush => s.flush()?,
            Do::NoteTheEnd => s.note_the_end()?,
            Do::Close => {
                store.take().unwrap().close()?;
                store = Some(open(folder, plan.settings)?.0);
            }
            Do::Drop => {
                drop(store.take());
                store = Some(open(folder, plan.settings)?.0);
            }
        }
        confirmed(i + 1);
    }
    store.unwrap().close()
}

pub fn traces(plan: &Plan) -> Traces {
    Traces::new(plan.values.iter().map(|v| (&v.bytes[..], v.text)))
}

type Seen = BTreeMap<Name, Option<Vec<u8>>>;

/// Everything the store has: a name, and its bytes or that it is erased. What it says is damaged is not in it.
fn content(s: &Open) -> Result<Seen> {
    let mut seen = Seen::new();
    for held in s.feed(0, usize::MAX)? {
        match s.read(&held)?.text {
            Text::Whole(b) => _ = seen.insert(('s', held.statement.to_vec()), Some(b)),
            Text::Erased => _ = seen.insert(('s', held.statement.to_vec()), None),
            Text::Damaged => {}
        }
    }
    for key in s.facts(SPACE, &[], usize::MAX)? {
        match s.fact(SPACE, &key) {
            Ok(Some(b)) => _ = seen.insert(('f', key), Some(b)),
            Ok(None) => return Err(Error::Invalid("a list with a fact that is not there")),
            Err(Error::Damaged { .. }) => {}
            Err(e) => return Err(e),
        }
    }
    for hash in s.pieces(&[0; 32], usize::MAX)? {
        match s.read_piece(&hash, 0, usize::MAX) {
            Ok(Some(b)) => _ = seen.insert(('p', hash.to_vec()), Some(b)),
            Ok(None) => return Err(Error::Invalid("a list with a piece that is not there")),
            Err(Error::Damaged { .. }) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(seen)
}

fn same(plan: &Plan, is: Option<&Is>, found: Option<&Option<Vec<u8>>>) -> bool {
    match (is, found) {
        (None, None) | (Some(Is::Erased), Some(None)) => true,
        (Some(Is::Value(v)), Some(Some(b))) => plan.values[*v].bytes == *b,
        _ => false,
    }
}

fn fits(plan: &Plan, state: &State, seen: &Seen) -> bool {
    state.len() == seen.len() && state.iter().all(|(n, is)| same(plan, Some(is), seen.get(n)))
}

/// Something of a value that is gone, in any file of the folder.
fn left(plan: &Plan, traces: &Traces, folder: &Path, gone: &dyn Fn(usize) -> bool) -> std::io::Result<Option<String>> {
    let (mut files, mut first) = (vec![], None);
    if folder.exists() {
        sys::read_all(folder, &mut files)?;
    }
    for (path, bytes) in files {
        traces.find(&bytes, |v, at| {
            if first.is_none() && gone(v) {
                let name = path.strip_prefix(folder).unwrap_or(&path).display().to_string();
                first = Some(format!("value {v} of step {} in {name} at {at}", plan.values[v].born));
            }
        });
    }
    Ok(first)
}

fn is_live(state: &State, v: usize) -> bool {
    state.values().any(|is| *is == Is::Value(v))
}

/// The values that are written by then and in none of these states.
fn gone(plan: &Plan, by: usize, states: &[&State]) -> Vec<bool> {
    let gone = |(v, value): (usize, &crate::plan::Value)| value.born <= by && !states.iter().any(|s| is_live(s, v));
    plan.values.iter().enumerate().map(gone).collect()
}

/// Open the store and say after which step it is, if it is as after one of these.
pub fn open_only(plan: &Plan, folder: &Path, steps: (usize, usize), opened: &dyn Fn()) -> Result<Option<usize>> {
    let (store, _) = open(folder, plan.settings)?;
    let seen = content(&store)?;
    opened();
    Ok((steps.0..=steps.1).find(|n| fits(plan, plan.state(*n), &seen)))
}

/// Look at what a cut has left. The store must be as after step `from`, which was confirmed, or a later one up to `to`.
pub fn look(plan: &Plan, traces: &Traces, folder: &Path, (from, to): (usize, usize)) -> Look {
    let mut look = Look::default();
    let states: Vec<_> = (from..=to).map(|n| plan.state(n)).collect();
    // what was confirmed as erased is so before anything is opened
    let before = gone(plan, from, &states);
    match left(plan, traces, folder, &|v| before[v]) {
        Ok(None) => {}
        Ok(Some(what)) => look.wrong(Wrong::ErasedText, format!("before the store was opened: {what}")),
        Err(e) => look.wrong(Wrong::FileError, e.to_string()),
    }
    let (store, opening) = match open(folder, plan.settings) {
        Ok(opened) => opened,
        Err(e) => {
            look.wrong(Wrong::DoesNotOpen, e.to_string());
            return look;
        }
    };
    look.cut = opening.cut;
    let told = !opening.damage.is_empty() || opening.index_broke.is_some() || opening.facts_lost;
    if told || opening.statements_lost || opening.facts_named > 0 || !opening.aside.is_empty() {
        let (damage, broke) = (&opening.damage, &opening.index_broke);
        look.wrong(Wrong::TellsOfDamage, format!("{damage:?}, {broke:?}, facts lost {}", opening.facts_lost));
    }
    let seen = match content(&store) {
        Ok(seen) => seen,
        Err(e) => {
            look.wrong(Wrong::CallFails, e.to_string());
            return look;
        }
    };
    let Some(at) = (from..=to).find(|n| fits(plan, plan.state(*n), &seen)) else {
        classify(plan, &seen, from, to, &mut look);
        let told = look.wrong.iter().any(|w| w.0 == Wrong::TellsOfDamage);
        kind(plan, &seen, from, to, told, &mut look);
        return look;
    };
    if look.wrong.iter().any(|w| w.0 == Wrong::TellsOfDamage) {
        look.wrong(Wrong::KindAlarmOnly, format!("as after step {at}"));
    }
    look.later = at > from;
    match store.check() {
        Ok(c) if c.found_nothing() && c.damage.is_empty() => {}
        Ok(c) => look.wrong(Wrong::Index, format!("{:?} {:?}", c.answer.differences.first(), c.damage.first())),
        Err(e) => look.wrong(Wrong::Index, e.to_string()),
    }
    // what the cut left of a step that never was is gone now too
    let after = gone(plan, at, &[plan.state(at)]);
    match left(plan, traces, folder, &|v| after[v]) {
        Ok(None) => {}
        Ok(Some(what)) => look.wrong(Wrong::ErasedText, format!("after the store was opened: {what}")),
        Err(e) => look.wrong(Wrong::FileError, e.to_string()),
    }
    if let Err(e) = go_on(plan, traces, folder, store, at, seen, &after) {
        look.wrong(Wrong::DoesNotGoOn, e);
    }
    look
}

/// What is wrong with a store that is as after none of the steps it may be at.
fn classify(plan: &Plan, seen: &Seen, from: usize, to: usize, look: &mut Look) {
    let mut names: Vec<&Name> = seen.keys().collect();
    names.extend((from..=to).flat_map(|n| plan.state(n).keys()));
    names.sort();
    names.dedup();
    let (mut lost, mut half) = (vec![], false);
    for name in names {
        let found = seen.get(name);
        if (from..=to).any(|n| same(plan, plan.state(n).get(name), found)) {
            half = true;
            continue;
        }
        let once = (0..from).rev().find(|n| same(plan, plan.state(*n).get(name), found));
        let word = format!("{} {:?}", name.0, String::from_utf8_lossy(&name.1[..name.1.len().min(8)]));
        let should = plan.state(from).get(name);
        match (should, found) {
            (None | Some(Is::Erased), Some(Some(_))) if once.is_some() => {
                look.wrong(Wrong::ErasedIsBack, format!("{word}, as after step {once:?}"))
            }
            _ if once.is_some() => lost.push(word),
            _ => look.wrong(Wrong::WrongBytes, word),
        }
    }
    if !lost.is_empty() {
        look.lost = lost.len();
        look.wrong(Wrong::Lost, format!("{} names, first {}", lost.len(), lost[0]));
    } else if half && look.wrong.is_empty() {
        look.wrong(Wrong::HalfStep, format!("between step {from} and {to}"));
    }
}

/// Which kind of loss it is. Statements, facts and pieces are looked at apart, for they are in different files.
fn kind(plan: &Plan, seen: &Seen, from: usize, to: usize, told: bool, look: &mut Look) {
    let (mut back, mut hole, mut all_gone) = (0, vec![], vec![]);
    for class in ['s', 'f', 'p'] {
        let of = |n: usize| plan.state(n).iter().filter(move |(name, _)| name.0 == class);
        let here = seen.keys().filter(|name| name.0 == class).count();
        // each name is as after step k, or as after the next one: then only newer steps are missing
        let as_after = |k: usize| {
            let next = (k + 1).min(to);
            let fits = |name: &Name| {
                let found = seen.get(name);
                same(plan, plan.state(k).get(name), found) || same(plan, plan.state(next).get(name), found)
            };
            of(k).chain(of(next)).all(|(name, _)| fits(name)) && seen.keys().filter(|n| n.0 == class).all(fits)
        };
        if here == 0 && of(from).count() > 2 {
            all_gone.push(class);
        } else if let Some(k) = (0..=to).rev().find(|k| as_after(*k)) {
            back = back.max(from.saturating_sub(k));
        } else {
            hole.push(class);
        }
    }
    let born = |v: usize| plan.values[v].born;
    let missing = plan.state(from).iter().filter(|(n, is)| !same(plan, Some(is), seen.get(*n)));
    let missing: Vec<String> = missing
        .take(6)
        .map(|(n, is)| match is {
            Is::Value(v) => format!("{} of step {}", n.0, born(*v)),
            Is::Erased => format!("{} erased", n.0),
        })
        .collect();
    let words = format!("{back} steps back, holes in {hole:?}, all gone of {all_gone:?}, step {from}, not as then: {missing:?}");
    let kind = match (all_gone.is_empty(), hole.is_empty(), told) {
        (false, ..) => Wrong::KindAllGone,
        (_, false, true) => Wrong::KindHoleTold,
        (_, false, false) => Wrong::KindHoleSilent,
        (_, _, true) => Wrong::KindTailTold,
        (_, _, false) => Wrong::KindTailSilent,
    };
    look.wrong(kind, words);
}

/// More work on what was found, a close, and all of it again.
fn go_on(
    plan: &Plan,
    traces: &Traces,
    folder: &Path,
    store: Open,
    at: usize,
    mut seen: Seen,
    gone: &[bool],
) -> std::result::Result<(), String> {
    let mut gone = gone.to_vec();
    let (statement, text) = (id(0xEE, 1), [&[0, 0, 0][..], &[77; 900]].concat());
    let words = |what: &'static str| move |e: Error| format!("{what}: {e}");
    store.put(&[Put { statement, row: id(0xEE, 2), first_held: 6, bytes: &text }]).map_err(words("a put"))?;
    seen.insert(('s', statement.to_vec()), Some(text));
    let fact = Change { space: SPACE, key: b"new", value: Some(&[78; 700]) };
    store.change(&[fact]).map_err(words("a fact"))?;
    seen.insert(('f', b"new".to_vec()), Some(vec![78; 700]));
    let state = plan.state(at);
    let live = state.iter().find_map(|(n, is)| match is {
        Is::Value(v) if n.0 == 's' => Some((n.clone(), *v)),
        _ => None,
    });
    if let Some((name, v)) = live {
        store.erase_voice(&name.1[..].try_into().unwrap()).map_err(words("an erasure"))?;
        seen.insert(name, None);
        gone[v] = true;
    }
    if store.segments() > 1 {
        store.tidy(1).map_err(words("a tidying"))?;
    }
    store.close().map_err(words("a close"))?;
    let (store, opening) = open(folder, plan.settings).map_err(words("the next open"))?;
    if opening.cut > 0 || !opening.damage.is_empty() || opening.index_made_again {
        return Err(format!("the next open found {} bytes to cut, {:?}", opening.cut, opening.damage));
    }
    if content(&store).map_err(words("reading it again"))? != seen {
        return Err("the next open has other things than there were".into());
    }
    match left(plan, traces, folder, &|v| gone[v]) {
        Ok(None) => Ok(()),
        Ok(Some(what)) => Err(format!("erased text after more work: {what}")),
        Err(e) => Err(e.to_string()),
    }
}

/// Of how many values that are gone something is still on the medium itself, in blocks that are no file's any more.
pub fn on_the_medium(plan: &Plan, traces: &Traces, disk: &std::fs::File) -> std::io::Result<(usize, usize)> {
    use std::os::unix::fs::FileExt;
    let gone = gone(plan, plan.steps.len(), &[plan.state(plan.steps.len())]);
    let mut there = vec![false; gone.len()];
    for (from, end) in sys::parts(disk) {
        for at in (from..end).step_by(1 << 20) {
            let mut b = vec![0; ((end - at) as usize).min((1 << 20) + 7)];
            disk.read_exact_at(&mut b, at)?;
            traces.find(&b, |v, _| there[v] |= gone[v]);
        }
    }
    Ok((there.iter().filter(|t| **t).count(), gone.iter().filter(|g| **g).count()))
}

pub fn folder(mounted: &Path) -> PathBuf {
    mounted.join("app").join("store")
}

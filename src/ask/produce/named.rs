//! **The producers that write a key into a seat, over a store** (Kernel 0.22.1, `seat::name_for`;
//! CC 4.5.4: "A room names a person by the first key of their list (CC 3.3.6.4), and a producer
//! MUST name them so"). Each asks [`name_to_write`] for the name of every key it seats and drafts
//! the row with the answers. A name that is not the key the caller gave is told beside the draft
//! ([`Written::names`]): show the person, not the device. Where there is no answer, nothing is
//! drafted ([`NameError`]).

use super::{Change, Draft, DutyConferral, FoundedRoom, Founder, Founding, Pen, Proposal};
use super::{RecordChange, RosterMember, TargetRow, Value};
use crate::ask::elections::{self, Counted, ElectionAct};
use crate::ask::seats::{name_to_write, NameError};
use crate::federation::FederationDirectory;
use crate::present::Key;
use ciris_verify_core::edition2::Digest32;
use std::collections::{BTreeMap, BTreeSet};

/// What was drafted, and the names in it that are not the keys the caller gave.
#[derive(Clone, Debug)]
pub struct Written<T> {
    /// The draft.
    pub drafted: T,
    /// The key as given, to the name written for it: its person's first key. Empty where every key
    /// was written as it was given.
    pub names: BTreeMap<Key, Key>,
}

/// The names asked for so far.
#[derive(Default)]
struct Names(BTreeMap<Key, Key>);

impl Names {
    async fn of<D>(&mut self, dir: &D, key: &str) -> Result<Key, NameError>
    where
        D: FederationDirectory + ?Sized,
    {
        if let Some(name) = self.0.get(key) {
            return Ok(name.clone());
        }
        let key = key.to_owned();
        let name = name_to_write(dir, &key).await?;
        self.0.insert(key, name.clone());
        Ok(name)
    }

    fn with<T>(self, drafted: T) -> Written<T> {
        let names = self.0.into_iter().filter(|(k, name)| k != name).collect();
        Written { drafted, names }
    }
}

/// [`super::found_room`], each founder and duty holder under their person's name. The signer signs
/// with that person's first key, as there.
///
/// # Errors
/// [`NameError`]; as [`super::found_room`].
pub async fn found_room<D>(
    dir: &D,
    pen: &Pen,
    founding: &Founding<'_>,
) -> Result<Written<FoundedRoom>, NameError>
where
    D: FederationDirectory + ?Sized,
{
    let mut names = Names::default();
    let mut founders = Vec::with_capacity(founding.founders.len());
    for f in founding.founders {
        founders.push(Founder {
            key: names.of(dir, &f.key).await?,
            role: f.role.clone(),
        });
    }
    let mut holders: Vec<(&str, Vec<Key>)> = Vec::new();
    for (duty, who) in founding.duty_holders {
        let mut named = Vec::with_capacity(who.len());
        for k in *who {
            named.push(names.of(dir, k).await?);
        }
        holders.push((duty, named));
    }
    let pen = Pen {
        kid: pen.kid,
        iss: names.of(dir, &pen.iss).await?,
    };
    let refs: Vec<(&str, Vec<&str>)> = holders
        .iter()
        .map(|(duty, who)| (*duty, who.iter().map(String::as_str).collect()))
        .collect();
    let duty_holders: Vec<(&str, &[&str])> = refs.iter().map(|(d, w)| (*d, &w[..])).collect();
    let room = super::found_room(
        &pen,
        &Founding {
            founders: &founders,
            duty_holders: &duty_holders,
            ..*founding
        },
    )?;
    Ok(names.with(room))
}

/// [`super::propose_member`], the invitee under their person's name.
///
/// # Errors
/// [`NameError`]; as [`super::propose_member`].
pub async fn propose_member<D>(
    dir: &D,
    pen: &Pen,
    invitee: &str,
    p: &Proposal<'_>,
) -> Result<Written<Draft>, NameError>
where
    D: FederationDirectory + ?Sized,
{
    let mut names = Names::default();
    let invitee = names.of(dir, invitee).await?;
    Ok(names.with(super::propose_member(pen, &invitee, p)?))
}

/// [`super::counted_widening`], the member under their person's name.
///
/// # Errors
/// [`NameError`]; as [`super::counted_widening`].
pub async fn counted_widening<D>(
    dir: &D,
    pen: &Pen,
    change: &Change<'_>,
    acceptance: &Digest32,
    role: Option<&str>,
    joined_at_ms: u64,
) -> Result<Written<Draft>, NameError>
where
    D: FederationDirectory + ?Sized,
{
    let mut names = Names::default();
    let member = names.of(dir, change.member).await?;
    let change = Change {
        member: &member,
        ..*change
    };
    let draft = super::counted_widening(pen, &change, acceptance, role, joined_at_ms)?;
    Ok(names.with(draft))
}

/// [`super::roster_version`], each member that the head does not list under their person's name.
/// One that it lists is restated as it stands there: another name would be another seat.
///
/// # Errors
/// [`NameError`]; as [`super::roster_version`].
pub async fn roster_version<D>(
    dir: &D,
    pen: &Pen,
    change: &RecordChange<'_>,
) -> Result<Written<Draft>, NameError>
where
    D: FederationDirectory + ?Sized,
{
    let head = TargetRow::read(change.head_statement)?;
    let listed: BTreeSet<&str> = head
        .payload
        .get_text("members")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|m| m.get_text("key")?.as_text())
        .collect();
    let mut names = Names::default();
    let mut members = Vec::with_capacity(change.members.len());
    for m in change.members {
        let key = match listed.contains(m.key.as_str()) {
            true => m.key.clone(),
            false => names.of(dir, &m.key).await?,
        };
        members.push(RosterMember { key, ..m.clone() });
    }
    let change = RecordChange {
        members: &members,
        ..*change
    };
    Ok(names.with(super::roster_version(pen, &change)?))
}

/// [`super::duty_conferral`], the new holder under their person's name.
///
/// # Errors
/// [`NameError`]; as [`super::duty_conferral`].
pub async fn duty_conferral<D>(
    dir: &D,
    pen: &Pen,
    d: &DutyConferral<'_>,
) -> Result<Written<Draft>, NameError>
where
    D: FederationDirectory + ?Sized,
{
    let mut names = Names::default();
    let delegate = names.of(dir, d.delegate).await?;
    let d = DutyConferral {
        delegate: &delegate,
        ..*d
    };
    Ok(names.with(super::duty_conferral(pen, &d)?))
}

/// [`elections::acceptance`], which seats its signer, under their person's name.
///
/// # Errors
/// [`NameError`]; as [`elections::acceptance`].
pub async fn election_acceptance<D>(
    dir: &D,
    pen: &Pen,
    act: &ElectionAct<'_>,
    counted: &Counted<'_>,
) -> Result<Written<Draft>, NameError>
where
    D: FederationDirectory + ?Sized,
{
    let mut names = Names::default();
    let pen = Pen {
        kid: pen.kid,
        iss: names.of(dir, &pen.iss).await?,
    };
    Ok(names.with(elections::acceptance(&pen, act, counted)?))
}

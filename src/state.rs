//! Account layouts and PDA seeds.
//!
//! Everything is fixed-size, little-endian and `#[repr(C)]` with explicit
//! padding, so the same bytes can be read on-chain (zero-copy) and off-chain
//! (`getProgramAccounts` with `memcmp` filters) without a schema library.
//!
//! Every account this program owns begins with an [`AccountHeader`]: what kind
//! of account it is, then which version of that kind's layout the rest is in.
//! An account is recognised by those two numbers and never by its size.

use bytemuck::{Pod, Zeroable};
use pinocchio::pubkey::Pubkey;

use crate::error::GreenlightError;

/// Seed prefix of the delegate PDA: `["delegate", trader_account]`.
///
/// The delegate is the address the owner records as the trader account's
/// `position_authority`; this program signs Phoenix CPIs for it. One delegate
/// serves every agent policy on that trader account.
///
/// An account lives at that address too: a [`Delegate`], which this program
/// creates with the trader account's first policy. Phoenix only compares the
/// address and checks the signature, so it does not mind what the address
/// holds. Every order already names the delegate, so what the account holds
/// costs an order no extra account.
pub const DELEGATE_SEED: &[u8] = b"delegate";

/// Seed prefix of a policy PDA: `["policy", trader_account, agent]`.
pub const POLICY_SEED: &[u8] = b"policy";

/// The first eight bytes of every account this program owns.
///
/// The program's id on an account already says it is ours, so the type only
/// has to tell our own kinds of account apart. The version is a number of its
/// own, because an account keeps its type for life and moves through versions
/// when its layout changes.
///
/// These eight bytes are the same in every version of every account type. So
/// are the keys an account is searched by, which follow them. One search then
/// finds every account of a type, whatever its version and however long it is.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct AccountHeader {
    /// One of the `ACCOUNT_TYPE_` values. Zero is never a type: it is what an
    /// account holds when it was just created, or was wiped on closing.
    pub account_type: u32,
    /// Which layout of that type the bytes after the header are in. Counted
    /// from 1, separately for each account type.
    pub version: u32,
}

impl AccountHeader {
    pub const LEN: usize = core::mem::size_of::<Self>();

    /// Byte offsets for `getProgramAccounts` `memcmp` filters.
    pub const ACCOUNT_TYPE_OFFSET: usize = 0;
    pub const VERSION_OFFSET: usize = 4;

    /// The header an account's bytes begin with, or `None` when there are too
    /// few bytes to hold one.
    pub fn read(data: &[u8]) -> Option<Self> {
        data.get(..Self::LEN).map(bytemuck::pod_read_unaligned)
    }

    /// Check that an account's bytes are of this type and in this version of
    /// its layout. The caller has already checked that the program owns the
    /// account, and checks the length next, against what the version takes.
    ///
    /// It goes by the header: the type says what the account is, and the
    /// version says how the rest is laid out. Only then is the length looked
    /// at. So an account in a newer layout is told apart from bytes that are
    /// something else, whatever its size.
    fn check_kind(
        self,
        data: &[u8],
        not_this: GreenlightError,
        other_version: GreenlightError,
    ) -> Result<(), GreenlightError> {
        let found = Self::read(data).ok_or(not_this)?;
        if found.account_type != self.account_type {
            return Err(not_this);
        }
        if found.version != self.version {
            return Err(other_version);
        }
        Ok(())
    }

    /// [`Self::check_kind`], for a layout that is exactly `len` bytes long.
    fn check(
        self,
        data: &[u8],
        len: usize,
        not_this: GreenlightError,
        other_version: GreenlightError,
    ) -> Result<(), GreenlightError> {
        self.check_kind(data, not_this, other_version)?;
        if data.len() != len {
            return Err(not_this);
        }
        Ok(())
    }
}

/// The account type of a [`Policy`].
pub const ACCOUNT_TYPE_POLICY: u32 = 1;

/// The policy layout this program writes and reads.
pub const POLICY_VERSION: u32 = 1;

/// The account type of a [`Delegate`].
pub const ACCOUNT_TYPE_DELEGATE: u32 = 2;

/// The delegate layout this program writes and reads.
pub const DELEGATE_VERSION: u32 = 1;

/// Maximum number of markets one policy can allow.
pub const MAX_ASSET_LIMITS: usize = 8;

/// The most orders one policy can let its agent leave resting at once.
pub const MAX_RESTING_ORDERS: usize = 16;

/// One order an agent has left resting on Phoenix's book, as its policy
/// remembers it.
///
/// A resting order fills later, in somebody else's transaction, where this
/// program is not there to check anything. So the checks are made when the
/// order is placed, for the worst case, and for that the program has to know
/// what the agent already has resting. Phoenix does not say: on its book the
/// owner's orders and every agent's are one trader account's, with no mark of
/// who placed them. Hence this record, which is also what lets an agent cancel
/// its own orders and nobody else's.
///
/// An entry is written when an order is left resting and cleared when it is
/// cancelled through this program. Nothing tells the program that an order
/// has filled, so a filled order stays listed until its last valid slot has
/// passed. That counts it twice for a while, once in the position and once
/// here, which makes the position check stricter and never looser.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct RestingOrder {
    /// Phoenix's id for the order, first half: its price in ticks.
    pub price_in_ticks: u64,
    /// Phoenix's id for the order, second half: the number its book gave it.
    pub order_sequence_number: u64,
    /// What was left resting when the order was placed, in base lots.
    pub num_base_lots: u64,
    /// The last slot Phoenix may fill the order in. Every order an agent
    /// leaves resting has one. Zero marks an entry that is free.
    pub last_valid_slot: u64,
    /// Phoenix perp asset id of the order's market.
    pub asset_id: u32,
    /// 0 = bid (buy), 1 = ask (sell).
    pub side: u8,
    /// 1 when the order can only shrink a position, and so adds nothing to
    /// the worst case.
    pub reduce_only: u8,
    pub _padding: [u8; 2],
}

impl RestingOrder {
    pub const LEN: usize = core::mem::size_of::<Self>();

    /// Whether Phoenix could still fill the order at `slot`, for all this
    /// program knows.
    pub const fn is_live(&self, slot: u64) -> bool {
        self.last_valid_slot != 0 && self.last_valid_slot >= slot
    }
}

/// The list of [`RestingOrder`]s that follows a [`Policy`] in its account.
///
/// Entries are read and written one at a time by copying, so the bytes need
/// no alignment.
pub mod resting {
    use super::RestingOrder;

    /// How many entries the list has room for.
    pub const fn capacity(list: &[u8]) -> usize {
        list.len() / RestingOrder::LEN
    }

    pub fn get(list: &[u8], index: usize) -> RestingOrder {
        bytemuck::pod_read_unaligned(&list[index * RestingOrder::LEN..][..RestingOrder::LEN])
    }

    pub fn set(list: &mut [u8], index: usize, order: &RestingOrder) {
        list[index * RestingOrder::LEN..][..RestingOrder::LEN]
            .copy_from_slice(bytemuck::bytes_of(order));
    }

    pub fn iter(list: &[u8]) -> impl Iterator<Item = RestingOrder> + '_ {
        (0..capacity(list)).map(|index| get(list, index))
    }

    /// The first entry that is free, or whose order can no longer fill.
    pub fn free_entry(list: &[u8], slot: u64) -> Option<usize> {
        (0..capacity(list)).find(|index| !get(list, *index).is_live(slot))
    }

    /// How many entries hold an order that could still fill at `slot`.
    pub fn live(list: &[u8], slot: u64) -> usize {
        iter(list).filter(|order| order.is_live(slot)).count()
    }

    /// The base lots this agent could still be filled for on one side of one
    /// market, leaving out orders that can only shrink a position.
    pub fn exposure(list: &[u8], asset_id: u32, side: u8, slot: u64) -> u64 {
        iter(list)
            .filter(|order| {
                order.is_live(slot)
                    && order.asset_id == asset_id
                    && order.side == side
                    && order.reduce_only == 0
            })
            .fold(0u64, |sum, order| sum.saturating_add(order.num_base_lots))
    }
}

/// One allowed market and its size caps.
///
/// Caps are per market because Phoenix base lots are a per-market unit.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct AssetLimit {
    /// Phoenix perp asset id (`OrderbookHeader::asset_id`).
    pub asset_id: u32,
    pub _padding: [u8; 4],
    /// Largest single order, in base lots.
    pub max_order_base_lots: u64,
    /// Largest absolute position after an order, in base lots.
    pub max_position_base_lots: u64,
}

/// The owner-settable part of a policy. Sent as instruction data to
/// `init_policy` and `update_policy`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct PolicyParams {
    /// Unix timestamp (seconds) after which the agent can no longer trade.
    pub expires_at: i64,
    /// Post-trade `free_collateral_quote_lots` must be at or above this.
    pub min_free_collateral: i64,
    /// Post-trade `effective_collateral_quote_lots` must be at or above this.
    /// This is the loss cap.
    pub collateral_floor: i64,
    /// 1 forces every order to be reduce-only.
    pub reduce_only: u8,
    /// Number of used entries in `limits`.
    pub limit_count: u8,
    /// How many orders the agent may leave resting on the book at once, up to
    /// [`MAX_RESTING_ORDERS`]. Zero, and it may leave none: its orders fill at
    /// once or fail.
    pub max_resting_orders: u8,
    pub _padding: u8,
    /// The longest one of those orders may wait, in minutes. It has to be set
    /// when `max_resting_orders` is.
    pub max_order_minutes: u16,
    pub _padding2: [u8; 2],
    pub limits: [AssetLimit; MAX_ASSET_LIMITS],
}

/// One agent's permission to trade one Phoenix trader account. This is
/// version 1 of its layout.
///
/// The header and the three keys after it, `owner`, `trader_account` and
/// `agent`, stay where they are in every later version.
///
/// This struct is the fixed part of the account, [`Policy::LEN`] bytes. After
/// it come `max_resting_orders` entries of [`RestingOrder`], which is none
/// unless the owner lets the agent leave orders resting. So a policy's length
/// depends on that one field, and is checked against it.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct Policy {
    /// [`ACCOUNT_TYPE_POLICY`] and [`POLICY_VERSION`].
    pub header: AccountHeader,
    /// The trader account's `authority`. Only this key edits or closes.
    pub owner: Pubkey,
    /// The Phoenix trader account this policy applies to.
    pub trader_account: Pubkey,
    /// The key that may call `execute_order` under this policy.
    pub agent: Pubkey,
    /// The trader account's delegate PDA, stored so `execute_order` can check
    /// it with a compare instead of a derivation. That compare also pins the
    /// one account the trader account's generation is read from: see
    /// [`Delegate`].
    pub delegate: Pubkey,
    pub expires_at: i64,
    pub min_free_collateral: i64,
    pub collateral_floor: i64,
    /// Bump of this policy PDA.
    pub bump: u8,
    /// Bump of the trader account's delegate PDA.
    pub delegate_bump: u8,
    pub reduce_only: u8,
    pub limit_count: u8,
    /// How many orders the agent may leave resting on the book at once. The
    /// account is this many [`RestingOrder`]s longer than [`Policy::LEN`].
    /// Zero in every policy from before limit orders, where these four bytes
    /// were padding.
    pub max_resting_orders: u8,
    pub _padding: u8,
    /// The longest one of those orders may wait, in minutes.
    pub max_order_minutes: u16,
    /// The trader account's generation when this policy was granted or last
    /// renewed: see [`Delegate`]. An order goes through only while it is still
    /// the account's generation.
    pub generation: u64,
    pub limits: [AssetLimit; MAX_ASSET_LIMITS],
}

impl Policy {
    /// The fixed part of a policy account. The whole account is this, plus
    /// its list of resting orders: see [`Policy::account_len`].
    pub const LEN: usize = core::mem::size_of::<Self>();

    /// Byte offsets for `getProgramAccounts` `memcmp` filters.
    pub const OWNER_OFFSET: usize = 8;
    pub const TRADER_ACCOUNT_OFFSET: usize = 40;
    pub const AGENT_OFFSET: usize = 72;
    /// Where `max_resting_orders` sits, which the account's length goes by.
    pub const MAX_RESTING_ORDERS_OFFSET: usize = 164;

    /// The header a policy is written with.
    pub const HEADER: AccountHeader = AccountHeader {
        account_type: ACCOUNT_TYPE_POLICY,
        version: POLICY_VERSION,
    };

    /// How long a policy account is when its agent may leave this many orders
    /// resting.
    pub const fn account_len(max_resting_orders: u8) -> usize {
        Self::LEN + max_resting_orders as usize * RestingOrder::LEN
    }

    /// Check that an account's bytes are a policy in a layout this program
    /// reads: by its type, then its version, then its length. The caller has
    /// already checked that the program owns the account.
    ///
    /// Version 1 is the fixed part and then room for as many resting orders
    /// as the policy says the agent may have, so the length is checked against
    /// that field and is not what says the account is a policy.
    pub fn check(data: &[u8]) -> Result<(), GreenlightError> {
        Self::HEADER.check_kind(
            data,
            GreenlightError::InvalidPolicyAccount,
            GreenlightError::UnsupportedPolicyVersion,
        )?;
        let max_resting_orders = *data
            .get(Self::MAX_RESTING_ORDERS_OFFSET)
            .ok_or(GreenlightError::InvalidPolicyAccount)?;
        if max_resting_orders as usize > MAX_RESTING_ORDERS
            || data.len() != Self::account_len(max_resting_orders)
        {
            return Err(GreenlightError::InvalidPolicyAccount);
        }
        Ok(())
    }

    /// Borrow the fixed part of an account's bytes as a policy, after
    /// [`Policy::check`].
    pub fn from_bytes(data: &[u8]) -> Result<&Self, GreenlightError> {
        Self::split(data).map(|(policy, _)| policy)
    }

    /// The same, for editing.
    pub fn from_bytes_mut(data: &mut [u8]) -> Result<&mut Self, GreenlightError> {
        Self::split_mut(data).map(|(policy, _)| policy)
    }

    /// A policy and the list of resting orders after it: see [`resting`].
    pub fn split(data: &[u8]) -> Result<(&Self, &[u8]), GreenlightError> {
        Self::check(data)?;
        let (fixed, list) = data.split_at(Self::LEN);
        let policy =
            bytemuck::try_from_bytes(fixed).map_err(|_| GreenlightError::InvalidPolicyAccount)?;
        Ok((policy, list))
    }

    /// The same, for editing.
    pub fn split_mut(data: &mut [u8]) -> Result<(&mut Self, &mut [u8]), GreenlightError> {
        Self::check(data)?;
        let (fixed, list) = data.split_at_mut(Self::LEN);
        let policy = bytemuck::try_from_bytes_mut(fixed)
            .map_err(|_| GreenlightError::InvalidPolicyAccount)?;
        Ok((policy, list))
    }

    /// Set what the owner sets. `max_resting_orders` is not among it here: it
    /// decides the account's length, so `init_policy` and `update_policy` set
    /// it themselves, when they size the account.
    pub fn apply(&mut self, params: &PolicyParams) {
        self.expires_at = params.expires_at;
        self.min_free_collateral = params.min_free_collateral;
        self.collateral_floor = params.collateral_floor;
        self.reduce_only = params.reduce_only;
        self.limit_count = params.limit_count;
        self.max_order_minutes = params.max_order_minutes;
        // Entries past `limit_count` are stored as zero, whatever was sent.
        self.limits = [AssetLimit::zeroed(); MAX_ASSET_LIMITS];
        let used = params.limit_count as usize;
        self.limits[..used].copy_from_slice(&params.limits[..used]);
    }

    pub fn limits(&self) -> &[AssetLimit] {
        &self.limits[..(self.limit_count as usize).min(MAX_ASSET_LIMITS)]
    }
}

/// The account at a trader account's delegate address, and what "stop all"
/// turns. One per Phoenix trader account. This is version 1 of its layout.
///
/// It holds the trader account's generation, a number that starts at zero. A
/// policy records the generation it was granted in, and an order goes through
/// only while the two are the same. To stop every agent at once, the owner
/// raises the generation. Every policy there is then belongs to an earlier
/// one, and stays stopped whatever the trader account's position authority is
/// set to on Phoenix. A policy granted or renewed afterwards takes the new
/// number.
///
/// It is created with the trader account's first policy and never closed. It
/// sits at the delegate address, which a policy stores, so an order finds it
/// with the compare it already makes and names no account it did not name
/// before.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct Delegate {
    /// [`ACCOUNT_TYPE_DELEGATE`] and [`DELEGATE_VERSION`].
    pub header: AccountHeader,
    /// The trader account's `authority` when this was created. Only this key
    /// stops every agent.
    pub owner: Pubkey,
    /// The Phoenix trader account this is the delegate of.
    pub trader_account: Pubkey,
    /// Raised by one each time the owner stops every agent. A `u64`, so it
    /// cannot run out.
    pub generation: u64,
    /// Unix time in seconds of the last stop. Zero while there has been none.
    pub stopped_at: i64,
    /// Bump of the delegate PDA.
    pub bump: u8,
    pub _padding: [u8; 7],
}

impl Delegate {
    pub const LEN: usize = core::mem::size_of::<Self>();

    /// Byte offsets for `getProgramAccounts` `memcmp` filters, the same as a
    /// policy's.
    pub const OWNER_OFFSET: usize = 8;
    pub const TRADER_ACCOUNT_OFFSET: usize = 40;

    /// The header a delegate account is written with.
    pub const HEADER: AccountHeader = AccountHeader {
        account_type: ACCOUNT_TYPE_DELEGATE,
        version: DELEGATE_VERSION,
    };

    /// Check that an account's bytes are a delegate account in the layout this
    /// program reads: by its type, then its version, then its length. The
    /// caller has already checked that the program owns the account.
    pub fn check(data: &[u8]) -> Result<(), GreenlightError> {
        Self::HEADER.check(
            data,
            Self::LEN,
            GreenlightError::InvalidDelegate,
            GreenlightError::InvalidDelegate,
        )
    }

    /// Borrow an account's bytes as a delegate account, after [`Delegate::check`].
    pub fn from_bytes(data: &[u8]) -> Result<&Self, GreenlightError> {
        Self::check(data)?;
        bytemuck::try_from_bytes(data).map_err(|_| GreenlightError::InvalidDelegate)
    }

    /// The same, for editing.
    pub fn from_bytes_mut(data: &mut [u8]) -> Result<&mut Self, GreenlightError> {
        Self::check(data)?;
        bytemuck::try_from_bytes_mut(data).map_err(|_| GreenlightError::InvalidDelegate)
    }
}

const _: () = assert!(AccountHeader::LEN == 8);
const _: () = assert!(core::mem::offset_of!(AccountHeader, version) == AccountHeader::VERSION_OFFSET);
const _: () = assert!(core::mem::offset_of!(Policy, owner) == Policy::OWNER_OFFSET);
const _: () = assert!(core::mem::offset_of!(Policy, trader_account) == Policy::TRADER_ACCOUNT_OFFSET);
const _: () = assert!(core::mem::offset_of!(Policy, agent) == Policy::AGENT_OFFSET);
const _: () = assert!(core::mem::offset_of!(Policy, generation) == 168);
const _: () = assert!(
    core::mem::offset_of!(Policy, max_resting_orders) == Policy::MAX_RESTING_ORDERS_OFFSET
);
const _: () = assert!(core::mem::offset_of!(Policy, max_order_minutes) == 166);
const _: () = assert!(core::mem::offset_of!(PolicyParams, max_resting_orders) == 26);
const _: () = assert!(core::mem::offset_of!(PolicyParams, max_order_minutes) == 28);
const _: () = assert!(core::mem::offset_of!(PolicyParams, limits) == 32);
const _: () = assert!(RestingOrder::LEN == 40);
const _: () = assert!(core::mem::offset_of!(Policy, limits) == 176);
const _: () = assert!(core::mem::offset_of!(Delegate, owner) == Delegate::OWNER_OFFSET);
const _: () = assert!(core::mem::offset_of!(Delegate, trader_account) == Delegate::TRADER_ACCOUNT_OFFSET);
const _: () = assert!(core::mem::offset_of!(Delegate, generation) == 72);
const _: () = assert!(Delegate::LEN == 96);
const _: () = assert!(core::mem::size_of::<AssetLimit>() == 24);
const _: () = assert!(core::mem::size_of::<PolicyParams>() == 224);
const _: () = assert!(Policy::LEN == 368);
